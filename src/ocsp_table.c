#include "ocsp_table.h"

#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "foreign/uthash.h"

#define OCSP_ROW_MAGIC			0x4f435257
#define OCSP_SNAPSHOT_MAGIC		0x4f43534e

struct ocsp_staple_snapshot {
	unsigned			magic;
	unsigned char			*response;
	size_t				response_len;
	double				valid_from;
	double				valid_until;
	int				cert_status;
	int				reason;
	uint64_t			revision;
};

struct ocsp_binding_row {
	unsigned			magic;
	char				*certificate;
	struct ocsp_staple_snapshot	*staple;
	ocsp_binding_state		reported_state;
	uint64_t			updates;
	unsigned			refcount;
	UT_hash_handle			hh;
};

typedef struct ocsp_binding_row ocsp_binding_row;

struct ocsp_table_s {
	unsigned			magic;
	ocsp_logical_clock_fn		now;
	void				*clock_cookie;
	pthread_rwlock_t		lock;
	struct ocsp_binding_row		*rows;
};

static void
snapshot_free(struct ocsp_staple_snapshot *snapshot)
{
	if (snapshot == NULL)
		return;
	free(snapshot->response);
	free(snapshot);
}

static void
row_free(struct ocsp_binding_row *row)
{
	if (row == NULL)
		return;
	snapshot_free(row->staple);
	free(row->certificate);
	free(row);
}

static ocsp_binding_state
binding_evaluate(const struct ocsp_staple_snapshot *snapshot,
    ocsp_binding_state reported, double logical_now)
{
	if (snapshot == NULL || snapshot->response == NULL ||
	    snapshot->response_len == 0)
		return (OCSP_BINDING_EMPTY);

	if (reported == OCSP_BINDING_INVALID)
		return (OCSP_BINDING_INVALID);

	if (snapshot->valid_until >= 0.0 &&
	    logical_now >= snapshot->valid_until)
		return (OCSP_BINDING_EXPIRED);

	if (snapshot->valid_from >= 0.0 &&
	    logical_now < snapshot->valid_from)
		return (OCSP_BINDING_NOT_YET_VALID);

	if (snapshot->cert_status == OCSP_CERT_STATUS_REVOKED)
		return (OCSP_BINDING_REVOKED);
	if (snapshot->cert_status == OCSP_CERT_STATUS_UNKNOWN)
		return (OCSP_BINDING_UNKNOWN);

	return (OCSP_BINDING_GOOD);
}

ocsp_table *
HOCSP_table_new(ocsp_logical_clock_fn now, void *clock_cookie)
{
	ocsp_table *table;

	table = calloc(1, sizeof(*table));
	if (table == NULL)
		return (NULL);

	table->magic = OCSP_TABLE_MAGIC;
	table->now = now;
	table->clock_cookie = clock_cookie;
	if (pthread_rwlock_init(&table->lock, NULL) != 0) {
		free(table);
		return (NULL);
	}

	return (table);
}

void
HOCSP_table_free(ocsp_table *table)
{
	ocsp_binding_row *row, *next;

	if (table == NULL)
		return;

	(void) pthread_rwlock_wrlock(&table->lock);
	row = table->rows;
	while (row != NULL) {
		next = row->hh.next;
		HASH_DEL(table->rows, row);
		row_free(row);
		row = next;
	}
	(void) pthread_rwlock_unlock(&table->lock);
	(void) pthread_rwlock_destroy(&table->lock);
	free(table);
}

double
HOCSP_table_now(ocsp_table *table)
{
	if (table == NULL || table->now == NULL)
		return (-1.0);
	return (table->now(table->clock_cookie));
}

static ocsp_binding_row *
row_find_locked(ocsp_table *table, const char *certificate)
{
	ocsp_binding_row *row;

	HASH_FIND_STR(table->rows, certificate, row);
	return (row);
}

int
HOCSP_table_ensure(ocsp_table *table, const char *certificate)
{
	ocsp_binding_row *row;
	char *key;

	if (table == NULL || table->magic != OCSP_TABLE_MAGIC ||
	    certificate == NULL || certificate[0] == '\0')
		return (-1);

	(void) pthread_rwlock_wrlock(&table->lock);
	row = row_find_locked(table, certificate);
	if (row != NULL) {
		row->refcount++;
		(void) pthread_rwlock_unlock(&table->lock);
		return (0);
	}

	row = calloc(1, sizeof(*row));
	key = strdup(certificate);
	if (row == NULL || key == NULL) {
		free(row);
		free(key);
		(void) pthread_rwlock_unlock(&table->lock);
		return (-1);
	}

	row->magic = OCSP_ROW_MAGIC;
	row->certificate = key;
	row->reported_state = OCSP_BINDING_EMPTY;
	row->refcount = 1;
	HASH_ADD_KEYPTR(hh, table->rows, row->certificate,
	    strlen(row->certificate), row);
	(void) pthread_rwlock_unlock(&table->lock);
	return (0);
}

int
HOCSP_table_release(ocsp_table *table, const char *certificate)
{
	ocsp_binding_row *row;

	if (table == NULL || table->magic != OCSP_TABLE_MAGIC ||
	    certificate == NULL)
		return (-1);

	(void) pthread_rwlock_wrlock(&table->lock);
	row = row_find_locked(table, certificate);
	if (row == NULL) {
		(void) pthread_rwlock_unlock(&table->lock);
		return (-1);
	}

	if (row->refcount > 0)
		row->refcount--;
	if (row->refcount == 0) {
		HASH_DEL(table->rows, row);
		row_free(row);
	}
	(void) pthread_rwlock_unlock(&table->lock);
	return (0);
}

int
HOCSP_table_publish(ocsp_table *table, const char *certificate,
    const ocsp_staple_info *info)
{
	ocsp_binding_row *row;
	struct ocsp_staple_snapshot *snapshot, *old_snapshot;
	char *key = NULL;

	if (table == NULL || table->magic != OCSP_TABLE_MAGIC ||
	    certificate == NULL || certificate[0] == '\0' ||
	    info == NULL)
		return (-1);

	snapshot = calloc(1, sizeof(*snapshot));
	if (snapshot == NULL)
		return (-1);

	snapshot->magic = OCSP_SNAPSHOT_MAGIC;
	snapshot->valid_from = info->valid_from;
	snapshot->valid_until = info->valid_until;
	snapshot->cert_status = info->cert_status;
	snapshot->reason = info->reason;

	if (info->response != NULL && info->response_len > 0) {
		snapshot->response = malloc(info->response_len);
		if (snapshot->response == NULL) {
			free(snapshot);
			return (-1);
		}
		memcpy(snapshot->response, info->response,
		    info->response_len);
		snapshot->response_len = info->response_len;
	}

	(void) pthread_rwlock_wrlock(&table->lock);
	row = row_find_locked(table, certificate);
	if (row == NULL) {
		row = calloc(1, sizeof(*row));
		key = strdup(certificate);
		if (row == NULL || key == NULL) {
			free(row);
			free(key);
			snapshot_free(snapshot);
			(void) pthread_rwlock_unlock(&table->lock);
			return (-1);
		}
		row->magic = OCSP_ROW_MAGIC;
		row->certificate = key;
		row->reported_state = info->reported_state;
		HASH_ADD_KEYPTR(hh, table->rows, row->certificate,
		    strlen(row->certificate), row);
	}

	old_snapshot = row->staple;
	row->staple = snapshot;
	row->reported_state = info->reported_state;
	row->updates++;
	snapshot->revision = row->updates;
	(void) pthread_rwlock_unlock(&table->lock);

	snapshot_free(old_snapshot);
	return (0);
}

int
HOCSP_table_remove(ocsp_table *table, const char *certificate)
{
	ocsp_binding_row *row;

	if (table == NULL || table->magic != OCSP_TABLE_MAGIC ||
	    certificate == NULL)
		return (-1);

	(void) pthread_rwlock_wrlock(&table->lock);
	row = row_find_locked(table, certificate);
	if (row != NULL) {
		HASH_DEL(table->rows, row);
		row_free(row);
	}
	(void) pthread_rwlock_unlock(&table->lock);
	return (0);
}

size_t
HOCSP_table_count(ocsp_table *table)
{
	size_t count;

	if (table == NULL || table->magic != OCSP_TABLE_MAGIC)
		return (0);

	(void) pthread_rwlock_rdlock(&table->lock);
	count = (size_t) HASH_COUNT(table->rows);
	(void) pthread_rwlock_unlock(&table->lock);
	return (count);
}

void
HOCSP_check_clear(ocsp_check *result)
{
	if (result == NULL)
		return;
	free(result->response);
	memset(result, 0, sizeof(*result));
}

int
HOCSP_table_check(ocsp_table *table, const char *certificate,
    double logical_now, ocsp_check *result)
{
	ocsp_binding_row *row;
	const struct ocsp_staple_snapshot *snapshot;
	double now;

	if (table == NULL || table->magic != OCSP_TABLE_MAGIC ||
	    certificate == NULL || result == NULL)
		return (-1);

	memset(result, 0, sizeof(*result));
	now = logical_now;
	if (now < 0.0)
		now = HOCSP_table_now(table);

	(void) pthread_rwlock_rdlock(&table->lock);
	row = row_find_locked(table, certificate);
	if (row == NULL) {
		result->state = OCSP_BINDING_EMPTY;
		(void) pthread_rwlock_unlock(&table->lock);
		return (0);
	}

	snapshot = row->staple;
	result->state = binding_evaluate(snapshot, row->reported_state, now);
	if (snapshot != NULL) {
		result->cert_status = snapshot->cert_status;
		result->reason = snapshot->reason;
		result->valid_from = snapshot->valid_from;
		result->valid_until = snapshot->valid_until;
		result->response_len = snapshot->response_len;
	}

	if (result->state == OCSP_BINDING_GOOD &&
	    snapshot != NULL && snapshot->response != NULL &&
	    snapshot->response_len > 0) {
		result->response = malloc(snapshot->response_len);
		if (result->response == NULL) {
			(void) pthread_rwlock_unlock(&table->lock);
			return (-1);
		}
		memcpy(result->response, snapshot->response,
		    snapshot->response_len);
	}
	(void) pthread_rwlock_unlock(&table->lock);
	return (0);
}

int
HOCSP_table_validate_all(ocsp_table *table, double logical_now,
    size_t *good, size_t *expired, size_t *missing, size_t *invalid)
{
	ocsp_binding_row *row, *row_tmp;
	double now;
	size_t good_count = 0, expired_count = 0;
	size_t missing_count = 0, invalid_count = 0;

	if (table == NULL || table->magic != OCSP_TABLE_MAGIC)
		return (-1);

	now = logical_now;
	if (now < 0.0)
		now = HOCSP_table_now(table);

	(void) pthread_rwlock_rdlock(&table->lock);
	HASH_ITER(hh, table->rows, row, row_tmp) {
		switch (binding_evaluate(row->staple, row->reported_state, now)) {
		case OCSP_BINDING_GOOD:
			good_count++;
			break;
		case OCSP_BINDING_EXPIRED:
			expired_count++;
			break;
		case OCSP_BINDING_EMPTY:
			missing_count++;
			break;
		default:
			invalid_count++;
			break;
		}
	}
	(void) pthread_rwlock_unlock(&table->lock);

	if (good != NULL)
		*good = good_count;
	if (expired != NULL)
		*expired = expired_count;
	if (missing != NULL)
		*missing = missing_count;
	if (invalid != NULL)
		*invalid = invalid_count;
	return (0);
}

const char *
HOCSP_binding_state_str(ocsp_binding_state state)
{
	switch (state) {
	case OCSP_BINDING_EMPTY:
		return ("missing");
	case OCSP_BINDING_GOOD:
		return ("good");
	case OCSP_BINDING_EXPIRED:
		return ("expired");
	case OCSP_BINDING_NOT_YET_VALID:
		return ("not-yet-valid");
	case OCSP_BINDING_REVOKED:
		return ("revoked");
	case OCSP_BINDING_INVALID:
		return ("invalid");
	case OCSP_BINDING_UNKNOWN:
		return ("unknown");
	}
	return ("unknown");
}

int
HOCSP_expiry_policy_parse(const char *value, int *policy)
{
	if (value == NULL || policy == NULL)
		return (0);

	if (strcasecmp(value, "soft") == 0 ||
	    strcasecmp(value, "warn") == 0 ||
	    strcasecmp(value, "continue") == 0 ||
	    strcasecmp(value, "fail-open") == 0) {
		*policy = OCSP_EXPIRY_SOFT;
		return (1);
	}

	if (strcasecmp(value, "reject") == 0 ||
	    strcasecmp(value, "drop") == 0 ||
	    strcasecmp(value, "disconnect") == 0 ||
	    strcasecmp(value, "fatal") == 0 ||
	    strcasecmp(value, "hard") == 0 ||
	    strcasecmp(value, "fail-closed") == 0) {
		*policy = OCSP_EXPIRY_REJECT;
		return (1);
	}

	return (0);
}

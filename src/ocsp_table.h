/*
 * OCSP binding table: certificate -> staple response -> validity -> state.
 */

#ifndef OCSP_TABLE_H_INCLUDED
#define OCSP_TABLE_H_INCLUDED

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define OCSP_TABLE_MAGIC		0x4f435442

typedef enum {
	OCSP_BINDING_EMPTY = 0,
	OCSP_BINDING_GOOD,
	OCSP_BINDING_EXPIRED,
	OCSP_BINDING_NOT_YET_VALID,
	OCSP_BINDING_REVOKED,
	OCSP_BINDING_INVALID,
	OCSP_BINDING_UNKNOWN
} ocsp_binding_state;

typedef enum {
	OCSP_EXPIRY_SOFT = 0,
	OCSP_EXPIRY_REJECT
} ocsp_expiry_policy;

typedef enum {
	OCSP_CERT_STATUS_GOOD = 0,
	OCSP_CERT_STATUS_REVOKED = 1,
	OCSP_CERT_STATUS_UNKNOWN = 2
} ocsp_cert_status;

typedef double (*ocsp_logical_clock_fn)(void *cookie);

typedef struct ocsp_table_s ocsp_table;

typedef struct ocsp_staple_info {
	const unsigned char	*response;
	size_t			response_len;
	double			valid_from;
	double			valid_until;
	int			cert_status;
	int			reason;
	ocsp_binding_state	reported_state;
} ocsp_staple_info;

typedef struct ocsp_check_s {
	ocsp_binding_state	state;
	int			cert_status;
	int			reason;
	double			valid_from;
	double			valid_until;
	size_t			response_len;
	unsigned char		*response;
} ocsp_check;

ocsp_table *HOCSP_table_new(ocsp_logical_clock_fn now, void *clock_cookie);
void HOCSP_table_free(ocsp_table *table);
double HOCSP_table_now(ocsp_table *table);

int HOCSP_table_ensure(ocsp_table *table, const char *certificate);
int HOCSP_table_release(ocsp_table *table, const char *certificate);
int HOCSP_table_publish(ocsp_table *table, const char *certificate,
    const ocsp_staple_info *info);
int HOCSP_table_remove(ocsp_table *table, const char *certificate);
size_t HOCSP_table_count(ocsp_table *table);

int HOCSP_table_check(ocsp_table *table, const char *certificate,
    double logical_now, ocsp_check *result);
void HOCSP_check_clear(ocsp_check *result);

int HOCSP_table_validate_all(ocsp_table *table, double logical_now,
    size_t *good, size_t *expired, size_t *missing, size_t *invalid);

const char *HOCSP_binding_state_str(ocsp_binding_state state);
int HOCSP_expiry_policy_parse(const char *value, int *policy);

#ifdef __cplusplus
}
#endif

#endif /* OCSP_TABLE_H_INCLUDED */

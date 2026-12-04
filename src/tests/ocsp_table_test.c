#include "ocsp_table.h"

#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static pthread_mutex_t test_lock = PTHREAD_MUTEX_INITIALIZER;
static unsigned test_failures;

#define CHECK(condition)						\
	do {								\
		if (!(condition)) {					\
			pthread_mutex_lock(&test_lock);			\
			fprintf(stderr, "FAIL %s:%d: %s\n",		\
			    __FILE__, __LINE__, #condition);	\
			test_failures++;				\
			pthread_mutex_unlock(&test_lock);		\
		}							\
	} while (0)

static void
record_failure(void)
{
	pthread_mutex_lock(&test_lock);
	test_failures++;
	pthread_mutex_unlock(&test_lock);
}

struct fake_clock {
	double now;
};

static double
fake_clock_now(void *cookie)
{
	return (((struct fake_clock *)cookie)->now);
}

static double
monotonic_seconds(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ((double)ts.tv_sec + (double)ts.tv_nsec * 1e-9);
}

static void
test_policy_parse(void)
{
	int policy = -1;

	CHECK(HOCSP_expiry_policy_parse("soft", &policy) != 0);
	CHECK(policy == OCSP_EXPIRY_SOFT);
	CHECK(HOCSP_expiry_policy_parse("warn", &policy) != 0);
	CHECK(policy == OCSP_EXPIRY_SOFT);
	CHECK(HOCSP_expiry_policy_parse("continue", &policy) != 0);
	CHECK(policy == OCSP_EXPIRY_SOFT);
	CHECK(HOCSP_expiry_policy_parse("REJECT", &policy) != 0);
	CHECK(policy == OCSP_EXPIRY_REJECT);
	CHECK(HOCSP_expiry_policy_parse("disconnect", &policy) != 0);
	CHECK(policy == OCSP_EXPIRY_REJECT);
	CHECK(HOCSP_expiry_policy_parse("drop", &policy) != 0);
	CHECK(policy == OCSP_EXPIRY_REJECT);
	CHECK(HOCSP_expiry_policy_parse("invalid", &policy) == 0);
}

static void
test_exact_expiry_boundary(void)
{
	struct fake_clock clock = { .now = 1000.0 };
	ocsp_table *table;
	ocsp_staple_info info;
	ocsp_check check;
	unsigned char response[4] = { 0x10, 0x20, 0x30, 0x40 };

	table = HOCSP_table_new(fake_clock_now, &clock);
	CHECK(table != NULL);

	memset(&info, 0, sizeof(info));
	info.response = response;
	info.response_len = sizeof(response);
	info.valid_from = 900.0;
	info.valid_until = 1000.0;
	info.cert_status = OCSP_CERT_STATUS_GOOD;
	info.reported_state = OCSP_BINDING_GOOD;
	CHECK(HOCSP_table_publish(table, "cert-exact", &info) == 0);

	memset(&check, 0, sizeof(check));
	CHECK(HOCSP_table_check(table, "cert-exact", 999.999999,
	    &check) == 0);
	CHECK(check.state == OCSP_BINDING_GOOD);
	CHECK(check.response_len == sizeof(response));
	CHECK(check.response != NULL);
	CHECK(memcmp(check.response, response, sizeof(response)) == 0);
	HOCSP_check_clear(&check);

	memset(&check, 0, sizeof(check));
	CHECK(HOCSP_table_check(table, "cert-exact", 1000.0,
	    &check) == 0);
	CHECK(check.state == OCSP_BINDING_EXPIRED);
	CHECK(check.response == NULL);
	HOCSP_check_clear(&check);

	clock.now = 1000.0;
	memset(&check, 0, sizeof(check));
	CHECK(HOCSP_table_check(table, "cert-exact", -1.0, &check) == 0);
	CHECK(check.state == OCSP_BINDING_EXPIRED);
	HOCSP_check_clear(&check);

	memset(&check, 0, sizeof(check));
	CHECK(HOCSP_table_check(table, "cert-exact", 1000.000001,
	    &check) == 0);
	CHECK(check.state == OCSP_BINDING_EXPIRED);
	HOCSP_check_clear(&check);

	HOCSP_table_free(table);
}

static void
test_missing_staple(void)
{
	ocsp_table *table;
	ocsp_check check;
	ocsp_staple_info info;

	table = HOCSP_table_new(NULL, NULL);
	CHECK(table != NULL);

	memset(&check, 0, sizeof(check));
	CHECK(HOCSP_table_check(table, "cert-without-staple", 1.0,
	    &check) == 0);
	CHECK(check.state == OCSP_BINDING_EMPTY);
	CHECK(check.response == NULL);
	HOCSP_check_clear(&check);

	CHECK(HOCSP_table_ensure(table, "cert-registered-empty") == 0);
	memset(&check, 0, sizeof(check));
	CHECK(HOCSP_table_check(table, "cert-registered-empty", 1.0,
	    &check) == 0);
	CHECK(check.state == OCSP_BINDING_EMPTY);
	HOCSP_check_clear(&check);

	memset(&info, 0, sizeof(info));
	info.reported_state = OCSP_BINDING_GOOD;
	CHECK(HOCSP_table_publish(table, "cert-empty-snapshot", &info) == 0);
	memset(&check, 0, sizeof(check));
	CHECK(HOCSP_table_check(table, "cert-empty-snapshot", 1.0,
	    &check) == 0);
	CHECK(check.state == OCSP_BINDING_EMPTY);
	HOCSP_check_clear(&check);

	HOCSP_table_free(table);
}

static void
test_invalid_signature_state(void)
{
	ocsp_table *table;
	ocsp_staple_info info;
	ocsp_check check;
	unsigned char corrupted[32];

	memset(corrupted, 0x5a, sizeof(corrupted));
	table = HOCSP_table_new(NULL, NULL);
	CHECK(table != NULL);

	memset(&info, 0, sizeof(info));
	info.response = corrupted;
	info.response_len = sizeof(corrupted);
	info.valid_from = 1.0;
	info.valid_until = 1000000.0;
	info.cert_status = OCSP_CERT_STATUS_GOOD;
	info.reported_state = OCSP_BINDING_INVALID;
	CHECK(HOCSP_table_publish(table, "cert-bad-signature", &info) == 0);

	memset(&check, 0, sizeof(check));
	CHECK(HOCSP_table_check(table, "cert-bad-signature", 100.0,
	    &check) == 0);
	CHECK(check.state == OCSP_BINDING_INVALID);
	CHECK(check.response == NULL);
	HOCSP_check_clear(&check);

	HOCSP_table_free(table);
}

static void
test_reference_counting(void)
{
	ocsp_table *table;
	ocsp_check check;

	table = HOCSP_table_new(NULL, NULL);
	CHECK(table != NULL);
	CHECK(HOCSP_table_ensure(table, "shared-cert") == 0);
	CHECK(HOCSP_table_ensure(table, "shared-cert") == 0);
	CHECK(HOCSP_table_count(table) == 1);

	memset(&check, 0, sizeof(check));
	CHECK(HOCSP_table_check(table, "shared-cert", 1.0, &check) == 0);
	CHECK(check.state == OCSP_BINDING_EMPTY);
	HOCSP_check_clear(&check);

	CHECK(HOCSP_table_release(table, "shared-cert") == 0);
	CHECK(HOCSP_table_count(table) == 1);
	CHECK(HOCSP_table_release(table, "shared-cert") == 0);
	CHECK(HOCSP_table_count(table) == 0);
	CHECK(HOCSP_table_release(table, "shared-cert") != 0);

	HOCSP_table_free(table);
}

#define CONCURRENCY_KEYS	8
#define CONCURRENCY_READERS	6

struct concurrency_context {
	ocsp_table		*table;
	pthread_mutex_t		stop_lock;
	int			stop;
};

static int
concurrency_stopped(struct concurrency_context *context)
{
	int stopped;

	pthread_mutex_lock(&context->stop_lock);
	stopped = context->stop;
	pthread_mutex_unlock(&context->stop_lock);
	return (stopped);
}

static void
concurrency_request_stop(struct concurrency_context *context)
{
	pthread_mutex_lock(&context->stop_lock);
	context->stop = 1;
	pthread_mutex_unlock(&context->stop_lock);
}

static const char *concurrency_keys[CONCURRENCY_KEYS] = {
	"concurrency-cert-0", "concurrency-cert-1",
	"concurrency-cert-2", "concurrency-cert-3",
	"concurrency-cert-4", "concurrency-cert-5",
	"concurrency-cert-6", "concurrency-cert-7"
};

static void *
concurrency_reader(void *argument)
{
	struct concurrency_context *context = argument;
	ocsp_check check;
	unsigned i, j;

	while (!concurrency_stopped(context)) {
		for (i = 0; i < CONCURRENCY_KEYS; i++) {
			memset(&check, 0, sizeof(check));
			if (HOCSP_table_check(context->table,
			    concurrency_keys[i], 100000.0, &check) != 0) {
				record_failure();
				return (NULL);
			}
			if (check.state == OCSP_BINDING_GOOD) {
				if (check.response == NULL ||
				    check.response_len == 0 ||
				    check.response_len > 4096) {
					record_failure();
				} else {
					for (j = 1; j < check.response_len; j++) {
						if (check.response[j] !=
						    check.response[0]) {
							record_failure();
							break;
						}
					}
				}
			}
			HOCSP_check_clear(&check);
		}
	}
	return (NULL);
}

static void *
concurrency_writer(void *argument)
{
	struct concurrency_context *context = argument;
	ocsp_staple_info info;
	unsigned char *body;
	uint64_t revision = 0;
	unsigned i;
	size_t length;

	while (!concurrency_stopped(context)) {
		for (i = 0; i < CONCURRENCY_KEYS; i++) {
			length = 128 + (size_t)(revision % 256);
			body = malloc(length);
			if (body == NULL) {
				record_failure();
				return (NULL);
			}
			memset(body, (int)(revision & 0xffU), length);
			memset(&info, 0, sizeof(info));
			info.response = body;
			info.response_len = length;
			info.valid_from = 0.0;
			info.valid_until = 1000000000.0;
			info.cert_status = OCSP_CERT_STATUS_GOOD;
			info.reported_state = OCSP_BINDING_GOOD;
			if (HOCSP_table_publish(context->table,
			    concurrency_keys[i], &info) != 0)
				record_failure();
			free(body);
			revision++;
		}
	}
	return (NULL);
}

static void
test_refresh_and_validation_concurrency(void)
{
	struct concurrency_context context;
	pthread_t readers[CONCURRENCY_READERS];
	pthread_t writer;
	unsigned i;

	memset(&context, 0, sizeof(context));
	CHECK(pthread_mutex_init(&context.stop_lock, NULL) == 0);
	context.stop = 0;
	context.table = HOCSP_table_new(NULL, NULL);
	CHECK(context.table != NULL);

	CHECK(pthread_create(&writer, NULL, concurrency_writer,
	    &context) == 0);
	for (i = 0; i < CONCURRENCY_READERS; i++)
		CHECK(pthread_create(&readers[i], NULL,
		    concurrency_reader, &context) == 0);

	struct timespec wait = { .tv_sec = 0, .tv_nsec = 300000000L };
	(void) nanosleep(&wait, NULL);
	concurrency_request_stop(&context);

	CHECK(pthread_join(writer, NULL) == 0);
	for (i = 0; i < CONCURRENCY_READERS; i++)
		CHECK(pthread_join(readers[i], NULL) == 0);
	CHECK(pthread_mutex_destroy(&context.stop_lock) == 0);

	HOCSP_table_free(context.table);
}

static void
test_five_thousand_certificate_performance(void)
{
	ocsp_table *table;
	ocsp_staple_info info;
	ocsp_check check;
	char key[32];
	unsigned char response[2048];
	size_t good, expired, missing, invalid;
	double started, elapsed;
	unsigned i;

	table = HOCSP_table_new(NULL, NULL);
	CHECK(table != NULL);
	memset(response, 0x5a, sizeof(response));
	memset(&info, 0, sizeof(info));
	info.response = response;
	info.response_len = sizeof(response);
	info.valid_from = 1000000000.0;
	info.valid_until = 3000000000.0;
	info.cert_status = OCSP_CERT_STATUS_GOOD;
	info.reported_state = OCSP_BINDING_GOOD;

	for (i = 0; i < 5000; i++) {
		snprintf(key, sizeof(key), "performance-cert-%05u", i);
		CHECK(HOCSP_table_publish(table, key, &info) == 0);
	}
	CHECK(HOCSP_table_count(table) == 5000);

	started = monotonic_seconds();
	CHECK(HOCSP_table_validate_all(table, 2000000000.0,
	    &good, &expired, &missing, &invalid) == 0);
	elapsed = (monotonic_seconds() - started) * 1000.0;
	CHECK(good == 5000);
	CHECK(expired == 0);
	CHECK(missing == 0);
	CHECK(invalid == 0);
	printf("ocsp_table_test: validate 5000 bindings in %.3f ms\n",
	    elapsed);
	CHECK(elapsed <= 300.0);

	started = monotonic_seconds();
	for (i = 0; i < 5000; i++) {
		snprintf(key, sizeof(key), "performance-cert-%05u", i);
		memset(&check, 0, sizeof(check));
		CHECK(HOCSP_table_check(table, key, 2000000000.0,
		    &check) == 0);
		CHECK(check.state == OCSP_BINDING_GOOD);
		CHECK(check.response_len == sizeof(response));
		HOCSP_check_clear(&check);
	}
	elapsed = (monotonic_seconds() - started) * 1000.0;
	printf("ocsp_table_test: lookup/copy 5000 staples in %.3f ms\n",
	    elapsed);

	HOCSP_table_free(table);
}

int
main(void)
{
	test_policy_parse();
	test_exact_expiry_boundary();
	test_missing_staple();
	test_invalid_signature_state();
	test_reference_counting();
	test_refresh_and_validation_concurrency();
	test_five_thousand_certificate_performance();

	pthread_mutex_lock(&test_lock);
	if (test_failures != 0) {
		fprintf(stderr, "ocsp_table_test: %u check(s) failed\n",
		    test_failures);
		pthread_mutex_unlock(&test_lock);
		return (1);
	}
	pthread_mutex_unlock(&test_lock);

	puts("ocsp_table_test: all OCSP table checks passed");
	return (0);
}

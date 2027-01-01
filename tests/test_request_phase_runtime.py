"""Run the access handler's request phases (P1) with small NGINX/SDK doubles.

The access handler from src/ is compiled with doubles for NGINX and
libModSecurity, so that msc_process_connection(), msc_process_uri() and
msc_process_request_headers() can return any value.  The released
libModSecurity versions always return 1 from them, so their failure paths
cannot be reached by the native suites (modsecurity*.t).

Run from the repository root with GCC or Clang:

    CC=gcc python3 -m unittest discover -s tests -p test_request_phase_runtime.py -v

Or from a Visual Studio developer command prompt with MSVC:

    set CC=cl
    python -m unittest discover -s tests -p test_request_phase_runtime.py -v
"""

from __future__ import annotations

from pathlib import Path
import subprocess
import unittest

from runtime_harness import build_program, function_definition

ROOT = Path(__file__).resolve().parents[1]
ACCESS = ROOT / "src" / "ngx_http_modsecurity_access.c"


PREAMBLE = r"""
#ifdef _MSC_VER
#define _CRT_SECURE_NO_WARNINGS
#endif
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
typedef unsigned char u_char;
typedef intptr_t ngx_int_t;
typedef uintptr_t ngx_uint_t;
typedef struct { size_t len; u_char *data; } ngx_str_t;
typedef struct ngx_pool_cleanup_s {
    void (*handler)(void *data); void *data; struct ngx_pool_cleanup_s *next;
} ngx_pool_cleanup_t;
typedef struct { ngx_pool_cleanup_t *cleanup; } ngx_pool_t;
typedef struct { int unused; } Transaction;
typedef struct { int unused; } ngx_sockaddr_t;
typedef struct ngx_http_request_s ngx_http_request_t;
typedef struct ngx_list_part_s {
    void *elts; ngx_uint_t nelts; struct ngx_list_part_s *next;
} ngx_list_part_t;
typedef struct { ngx_list_part_t part; } ngx_list_t;
typedef struct { ngx_str_t key, value; } ngx_table_elt_t;
typedef struct { int fd; ngx_str_t name; off_t offset; } ngx_file_t;
typedef struct {
    u_char *pos, *last; off_t file_pos, file_last;
    int last_buf, in_file; ngx_file_t *file;
} ngx_buf_t;
typedef struct ngx_chain_s { ngx_buf_t *buf; struct ngx_chain_s *next; } ngx_chain_t;
typedef struct { ngx_file_t file; } ngx_temp_file_t;
typedef struct { ngx_temp_file_t *temp_file; ngx_chain_t *bufs; } ngx_http_request_body_t;
typedef struct {
    ngx_sockaddr_t *sockaddr, *local_sockaddr; void *log; ngx_str_t addr_text;
} ngx_connection_t;
/* A copy of ngx_http_modsecurity_ctx_t in src/ngx_http_modsecurity_common.h
 * (without the sanity check headers): the handler is compiled against it,
 * so add a field here when the handler starts to use a new one. */
typedef struct {
    ngx_http_request_t *r;
    Transaction *modsec_transaction;
    void *delayed_intervention;
    unsigned waiting_more_body:1;
    unsigned body_requested:1;
    unsigned processed:1;
    unsigned logged:1;
    unsigned intervention_triggered:1;
    unsigned request_body_processed:1;
    unsigned request_body_error:1;
    unsigned intervention_redirect:1;
    unsigned request_headers_processed:1;
    unsigned log_interventions_only:1;
    unsigned response_body_processed:1;
    unsigned access_fallback:1;
    unsigned intervention_named:1;
    void *rules_origin;
    ngx_int_t intervention_status;
} ngx_http_modsecurity_ctx_t;
typedef struct {
    int enable, enable_in_location; void *rules_origin; int response_body;
} ngx_http_modsecurity_conf_t;
typedef struct { ngx_uint_t satisfy; } ngx_http_core_loc_conf_t;
typedef struct { ngx_str_t server_name; } ngx_http_core_srv_conf_t;
struct ngx_http_request_s {
    ngx_pool_t *pool; ngx_connection_t *connection; ngx_http_request_t *main;
    int count, http_version, http_major, http_minor, header_sent, error_page, post_action;
    int internal, discard_body, expect_tested, keepalive, lingering_close, filter_finalize;
    int reading_body;
    ngx_uint_t method;
    u_char *request_start, *request_end, *method_end, *host_start, *host_end;
    void *v3_parse;
    ngx_str_t request_line, http_protocol, unparsed_uri, method_name;
    struct {
        ngx_str_t server; ngx_list_t headers;
        ngx_table_elt_t *host, *transfer_encoding, *content_length;
        ngx_table_elt_t *range, *if_range;
        long long content_length_n; int chunked;
    } headers_in;
    ngx_http_request_body_t *request_body;
    int request_body_in_single_buf, request_body_in_persistent_file;
    int request_body_in_file_only, request_body_in_clean_file;
    void (*write_event_handler)(ngx_http_request_t *);
    ngx_http_modsecurity_ctx_t *ctx;
    ngx_http_modsecurity_conf_t *modsecurity_conf;
    ngx_http_core_loc_conf_t *core_conf;
    ngx_http_core_srv_conf_t *core_srv_conf;
};
#define NGX_OK 0
#define NGX_ERROR (-1)
#define NGX_AGAIN (-2)
#define NGX_DONE (-4)
#define NGX_DECLINED (-5)
#define NGX_HTTP_UNAUTHORIZED 401
#define NGX_HTTP_FORBIDDEN 403
#define NGX_HTTP_PROXY_AUTH_REQUIRED 407
#define NGX_HTTP_INTERNAL_SERVER_ERROR 500
#define NGX_HTTP_SPECIAL_RESPONSE 300
#define NGX_HTTP_SATISFY_ALL 0
#define NGX_HTTP_SATISFY_ANY 1
#define NGX_HTTP_VERSION_9 9
#define NGX_HTTP_VERSION_10 1000
#define NGX_HTTP_VERSION_11 1001
#define NGX_HTTP_VERSION_20 2000
#define NGX_HTTP_VERSION_30 3000
#define ngx_string(str) { sizeof(str) - 1, (u_char *) str }
#define NGX_HTTP_UNKNOWN 0x00000001
#define NGX_HTTP_GET 0x00000002
#define NGX_HTTP_HEAD 0x00000004
#define NGX_HTTP_POST 0x00000008
#define NGX_HTTP_PUT 0x00000010
#define NGX_HTTP_DELETE 0x00000020
#define NGX_HTTP_MKCOL 0x00000040
#define NGX_HTTP_COPY 0x00000080
#define NGX_HTTP_MOVE 0x00000100
#define NGX_HTTP_OPTIONS 0x00000200
#define NGX_HTTP_PROPFIND 0x00000400
#define NGX_HTTP_PROPPATCH 0x00000800
#define NGX_HTTP_LOCK 0x00001000
#define NGX_HTTP_UNLOCK 0x00002000
#define NGX_HTTP_PATCH 0x00004000
#define NGX_HTTP_TRACE 0x00008000
#define NGX_HTTP_CONNECT 0x00010000
#define NGX_SOCKADDR_STRLEN 64
#define NGX_INVALID_FILE (-1)
#define ngx_memzero(buf, n) (void) memset(buf, 0, n)
#define NGX_HTTP_UNKNOWN 0x00000001
#define NGX_HTTP_GET 0x00000002
#define NGX_HTTP_HEAD 0x00000004
#define NGX_HTTP_POST 0x00000008
#define NGX_HTTP_PUT 0x00000010
#define NGX_HTTP_DELETE 0x00000020
#define NGX_HTTP_MKCOL 0x00000040
#define NGX_HTTP_COPY 0x00000080
#define NGX_HTTP_MOVE 0x00000100
#define NGX_HTTP_OPTIONS 0x00000200
#define NGX_HTTP_PROPFIND 0x00000400
#define NGX_HTTP_PROPPATCH 0x00000800
#define NGX_HTTP_LOCK 0x00001000
#define NGX_HTTP_UNLOCK 0x00002000
#define NGX_HTTP_PATCH 0x00004000
#define NGX_HTTP_TRACE 0x00008000
#define NGX_HTTP_CONNECT 0x00010000
#define ngx_string(str) { sizeof(str) - 1, (u_char *) str }
#define ngx_strncmp(s1, s2, n) strncmp((const char *) (s1), (const char *) (s2), n)
static u_char *ngx_strlchr(u_char *p, u_char *last, u_char c)
{
    for (; p < last; p++) if (*p == c) return p;
    return NULL;
}
/* As nginx.h and modsecurity.h define them in a current build, so that the
 * handler is compiled with the same conditional code as there. */
#define nginx_version 1030000
#define MODSECURITY_VERSION_NUM 30140100
#define MODSECURITY_CHECK_VERSION(a) (MODSECURITY_VERSION_NUM <= a)
#define NGX_LOG_ALERT 2
#define NGX_LOG_ERR 4
#define NGX_LOG_WARN 5
#define NGX_LOG_DEBUG_HTTP 0x100
#define ngx_log_debug0(level, log, err, fmt) ((void)(log))
#define ngx_log_debug1(level, log, err, fmt, arg1) ((void)(log), (void)(arg1))
#define dd(...) ((void)0)
#define CHECK(condition) do { if (!(condition)) { \
    fprintf(stderr, "line %d: %s\n", __LINE__, #condition); return 1; \
} } while (0)

/* The request every case starts from; the doubles check that the handler
 * hands exactly these values to libModSecurity. */
#define CLIENT_ADDRESS "192.0.2.10"
#define CLIENT_PORT 50000
#define SERVER_ADDRESS "198.51.100.20"
#define SERVER_PORT 8080
#define REQUEST_URI "/index.html?a=b"
#define REQUEST_METHOD "POST"
#define REQUEST_VERSION "1.1"
#define REQUEST_HOST "localhost"
#define SERVER_NAME "example.test"
#define REQUEST_BODY "a=b"

enum { CONNECTION, URI, REQUEST_HEADERS, REQUEST_BODY_PHASE, PHASES };

static int ngx_http_modsecurity_module, ngx_http_core_module;
static ngx_sockaddr_t client_sockaddr, server_sockaddr;
static Transaction transaction;
static ngx_http_modsecurity_ctx_t created;
static ngx_pool_t previous_pcre_pool;
static ngx_pool_t *pcre_pool = &previous_pcre_pool;
static int pcre_inits, pcre_dones, pcre_misuse, bad_arguments;
static int native_results[PHASES] = {1, 1, 1, 1};
static int native_calls[PHASES], intervention_results[PHASES], intervention_calls[PHASES];
static int active_phase = -1, headers_added, body_reads, body_appends, body_files;
static int finalize_calls, error_log_calls, error_log_level;
static ngx_int_t finalized_with;
static size_t expected_body_size = sizeof(REQUEST_BODY) - 1;
static const char *expected_host = REQUEST_HOST, *expected_version = REQUEST_VERSION;
static const char *expected_uri = REQUEST_URI, *expected_method = REQUEST_METHOD;
static int logged_only;
static int refused_header = -1;
static int hostnames_set;
static char error_log_message[256];

static void *loc_conf(ngx_http_request_t *r, int *module)
{
    if (module == &ngx_http_core_module) return r->core_conf;
    return r->modsecurity_conf;
}
#define ngx_http_get_module_loc_conf(r, module) loc_conf((r), &(module))
#define ngx_http_get_module_srv_conf(r, module) ((r)->core_srv_conf)

static void ngx_http_core_run_phases(ngx_http_request_t *r) { (void)r; }
static int log_calls;
static ngx_int_t ngx_http_modsecurity_log_handler(ngx_http_request_t *r)
{
    (void)r; ++log_calls;
    return NGX_OK;
}
static void ngx_http_finalize_request(ngx_http_request_t *r, ngx_int_t rc)
{
    (void)r; ++finalize_calls; finalized_with = rc;
}
static void ngx_log_error(ngx_uint_t level, void *log, int error, const char *format, ...)
{
    va_list arguments;
    (void)log; (void)error;
    ++error_log_calls; error_log_level = (int)level;
    va_start(arguments, format);
    vsnprintf(error_log_message, sizeof(error_log_message), format, arguments);
    va_end(arguments);
}
/* the module's ngx_http_modsecurity_flush_body_variables() */
static int flushed_variables;
static void ngx_http_modsecurity_flush_body_variables(ngx_http_request_t *r)
{
    (void) r;
    ++flushed_variables;
}
static ngx_http_modsecurity_ctx_t *ngx_http_modsecurity_get_module_ctx(ngx_http_request_t *r)
{
    return r->ctx;
}
static ngx_http_modsecurity_ctx_t *ngx_http_modsecurity_create_ctx(ngx_http_request_t *r)
{
    memset(&created, 0, sizeof(created));
    created.r = r; created.modsec_transaction = &transaction;
    created.rules_origin = r->modsecurity_conf->rules_origin;
    r->ctx = &created;
    return &created;
}
/* Like the module's: NULL for an empty string.  The values handed in are
 * NUL-terminated already. */
static char *ngx_str_to_char(ngx_str_t value, ngx_pool_t *pool)
{
    /* a NUL-terminated copy, as the module's: the method may be a part of
     * the request line */
    static char copies[4][256];
    static int next;
    char *copy;
    (void)pool;
    if (value.len == 0) return NULL;
    if (value.len >= sizeof(copies[0])) {
        fprintf(stderr, "ngx_str_to_char: %zu bytes, too long\n", value.len);
        abort();
    }
    copy = copies[next++ % 4];
    memcpy(copy, value.data, value.len);
    copy[value.len] = '\0';
    return copy;
}
static int ngx_inet_get_port(ngx_sockaddr_t *address)
{
    return address == &client_sockaddr ? CLIENT_PORT : SERVER_PORT;
}
static ngx_int_t ngx_connection_local_sockaddr(ngx_connection_t *c, ngx_str_t *out, int port)
{
    (void)c; (void)port;
    out->data = (u_char *)SERVER_ADDRESS; out->len = sizeof(SERVER_ADDRESS) - 1;
    return NGX_OK;
}
/* The PCRE1 build points pcre_malloc at the request pool around each native
 * call; the previous pool must be back on every path. */
static ngx_pool_t *ngx_http_modsecurity_pcre_malloc_init(ngx_pool_t *pool)
{
    ngx_pool_t *old = pcre_pool;
    ++pcre_inits; pcre_pool = pool;
    return old;
}
static void ngx_http_modsecurity_pcre_malloc_done(ngx_pool_t *old)
{
    ++pcre_dones;
    if (old != &previous_pcre_pool) pcre_misuse = 1;
    pcre_pool = old;
}
static int native(int phase)
{
    if (pcre_pool == &previous_pcre_pool) pcre_misuse = 1;
    active_phase = phase; ++native_calls[phase];
    return native_results[phase];
}
static int msc_set_request_hostname(Transaction *t, const unsigned char *host)
{
    if (t != &transaction || strcmp((const char *)host, expected_host) != 0) bad_arguments = 1;
    ++hostnames_set;
    return 1;
}
static int msc_process_connection(Transaction *t, const char *client, int client_port,
    const char *server, int server_port)
{
    if (t != &transaction || strcmp(client, CLIENT_ADDRESS) != 0 || client_port != CLIENT_PORT
        || strcmp(server, SERVER_ADDRESS) != 0 || server_port != SERVER_PORT)
    {
        bad_arguments = 1;
    }
    return native(CONNECTION);
}
static int msc_process_uri(Transaction *t, const char *uri, const char *method,
    const char *version)
{
    if (t != &transaction || strcmp(uri, expected_uri) != 0
        || strcmp(method, expected_method) != 0 || strcmp(version, expected_version) != 0)
    {
        bad_arguments = 1;
    }
    return native(URI);
}
static ngx_table_elt_t headers[] = {
    {{4, (u_char *)"Host"}, {9, (u_char *)"localhost"}},
    {{6, (u_char *)"Accept"}, {3, (u_char *)"*/*"}},
};
static int msc_add_n_request_header(Transaction *t, const u_char *key, size_t key_len,
    const u_char *value, size_t value_len)
{
    ngx_table_elt_t *header = &headers[headers_added++];
    /* the name by content: the connector names the Host of an HTTP/3 request */
    if (t != &transaction || key_len != header->key.len
        || memcmp(key, header->key.data, key_len) != 0
        || value != header->value.data || value_len != header->value.len)
    {
        bad_arguments = 1;
    }
    return header - headers != refused_header;
}
static int msc_process_request_headers(Transaction *t)
{
    if (t != &transaction) bad_arguments = 1;
    return native(REQUEST_HEADERS);
}
/* 0: the library takes no more of the body (ProcessPartial over the limit) */
static int append_result = 1;
static int msc_append_request_body(Transaction *t, const u_char *data, size_t size)
{
    (void)data;
    if (t != &transaction || size != expected_body_size) bad_arguments = 1;
    active_phase = REQUEST_BODY_PHASE; ++body_appends;
    return append_result;
}
/* Stands in for the helper that passes a body buffer saved to a file; its
 * own reads are not modelled here. */
static ngx_int_t body_file_result = NGX_OK;
static ngx_int_t ngx_http_modsecurity_append_request_body_file(ngx_http_request_t *r,
    ngx_http_modsecurity_ctx_t *ctx, ngx_buf_t *b)
{
    if (r->ctx != ctx || ctx->modsec_transaction != &transaction || !b->in_file) {
        bad_arguments = 1;
    }
    active_phase = REQUEST_BODY_PHASE; ++body_files;
    return body_file_result;
}
static int msc_process_request_body(Transaction *t)
{
    if (t != &transaction) bad_arguments = 1;
    return native(REQUEST_BODY_PHASE);
}
static int status_updates, updated_status;
static int msc_update_status_code(Transaction *t, int status)
{
    if (t != &transaction) bad_arguments = 1;
    ++status_updates; updated_status = status;
    return 1;
}
/* Like the module's: a status to enforce marks the transaction, for a
 * request line nginx rejected (log_interventions_only) the verdict is only
 * logged, and once the header is sent it cannot be applied.  The module's
 * function also records the status (msc_update_status_code()); this double
 * does not, so status_updates counts only what the handler records. */
static int ngx_http_modsecurity_process_intervention(Transaction *t, ngx_http_request_t *r,
    ngx_int_t early_log)
{
    (void)early_log;
    if (t != &transaction || active_phase < 0) abort();
    ++intervention_calls[active_phase];
    if (intervention_results[active_phase] > 0 && r->ctx->log_interventions_only) {
        ++logged_only;
        return 0;
    }
    if (intervention_results[active_phase] > 0 && r->header_sent) return NGX_ERROR;
    if (intervention_results[active_phase] > 0) r->ctx->intervention_triggered = 1;
    return intervention_results[active_phase];
}
/* NGX_AGAIN: the body is still on its way, the post handler resumes. */
static ngx_int_t body_read_result = NGX_OK;
static ngx_int_t ngx_http_read_client_request_body(ngx_http_request_t *r,
    void (*post_handler)(ngx_http_request_t *))
{
    (void)r; (void)post_handler; ++body_reads;
    return body_read_result;
}
"""

CASES = r"""
#define SERVED 200

/*
 * What the client gets once ngx_http_core_access_phase() (nginx 1.31) has
 * the handler's rc, if the next access module (allow, auth_basic,
 * auth_request) admits the client.  SERVED: the request reaches the content
 * phase, for a proxied location the upstream.
 */
static ngx_int_t access_phase(ngx_http_request_t *r, ngx_int_t rc)
{
    if (rc == NGX_DECLINED || rc == NGX_OK) return SERVED;
    if (rc == NGX_DONE) return finalize_calls == 1 ? finalized_with : NGX_AGAIN;
    if (r->core_conf->satisfy == NGX_HTTP_SATISFY_ANY
        && (rc == NGX_HTTP_FORBIDDEN || rc == NGX_HTTP_UNAUTHORIZED
            || rc == NGX_HTTP_PROXY_AUTH_REQUIRED))
    {
        return SERVED;
    }
    return rc;
}

static int processing_count(void)
{
    int phase, count = pcre_inits + headers_added + body_reads + body_appends + body_files
                       + hostnames_set;
    for (phase = CONNECTION; phase < PHASES; ++phase) {
        count += native_calls[phase] + intervention_calls[phase];
    }
    return count;
}

static const char *phase_names[] = {"connection", "URI", "request headers"};

static void reset_counters(void)
{
    int phase;
    for (phase = CONNECTION; phase < PHASES; ++phase) {
        native_calls[phase] = 0; intervention_calls[phase] = 0;
    }
    pcre_inits = pcre_dones = headers_added = body_reads = body_appends = body_files = 0;
    hostnames_set = finalize_calls = 0; active_phase = -1;
}

/* Every phase once, with the body read in one go: what an allowed request
 * costs. */
static int ran_every_phase_once(void)
{
    int phase;
    for (phase = CONNECTION; phase < PHASES; ++phase) {
        if (native_calls[phase] != 1) return 0;
    }
    return headers_added == 2 && body_reads == 1 && body_appends == 1
           && pcre_inits == pcre_dones && !pcre_misuse && !bad_arguments;
}

/*
 * ngx_http_modsecurity_precontent_handler(): the request phases run there
 * only when the access phase handler did not run for the main request.
 */
static int cleanup_calls;
static void count_cleanup(void *data)
{
    (void)data; ++cleanup_calls;
}

static int precontent_cases(ngx_http_request_t *request)
{
    static int first_rules, other_rules, third_rules;
    ngx_pool_cleanup_t cleanup;
    ngx_http_request_t parent = *request, subrequest = *request;
    ngx_int_t result;

    /* A subrequest: the access phase skips it, so does this handler. */
    subrequest.main = &parent; subrequest.ctx = NULL;
    reset_counters();
    CHECK(ngx_http_modsecurity_precontent_handler(&subrequest) == NGX_DECLINED);
    CHECK(processing_count() == 0 && subrequest.ctx == NULL);

    /* ModSecurity off in the location: nothing to do. */
    request->modsecurity_conf->enable = 0;
    reset_counters();
    CHECK(ngx_http_modsecurity_precontent_handler(request) == NGX_DECLINED);
    CHECK(processing_count() == 0 && request->ctx == NULL);
    request->modsecurity_conf->enable = 1;

    /* The access phase handler ran: the precontent handler leaves it. */
    reset_counters();
    CHECK(ngx_http_modsecurity_access_handler(request) == NGX_DECLINED);
    CHECK(ran_every_phase_once() && !created.access_fallback);
    reset_counters();
    CHECK(ngx_http_modsecurity_precontent_handler(request) == NGX_DECLINED);
    CHECK(processing_count() == 0);

    /* On an error page the access phase handler runs every phase, as on
     * any other pass (GHSA-278m); the precontent handler leaves it. */
    request->ctx = NULL;
    request->error_page = 1;
    reset_counters();
    CHECK(ngx_http_modsecurity_access_handler(request) == NGX_DECLINED);
    CHECK(ran_every_phase_once() && !created.access_fallback);
    reset_counters();
    CHECK(ngx_http_modsecurity_precontent_handler(request) == NGX_DECLINED);
    CHECK(processing_count() == 0);
    request->error_page = 0;

    /* The access phase ended before the access phase handler ran ("satisfy
     * any"): the precontent handler runs every phase once. */
    request->ctx = NULL;
    reset_counters();
    CHECK(ngx_http_modsecurity_precontent_handler(request) == NGX_DECLINED);
    CHECK(request->ctx == &created && created.access_fallback);
    CHECK(ran_every_phase_once() && created.request_body_processed);

    /* Entered again (try_files, an internal redirect): no phase repeats,
     * neither from the precontent nor from the access phase handler. */
    reset_counters();
    CHECK(ngx_http_modsecurity_precontent_handler(request) == NGX_DECLINED);
    CHECK(ngx_http_modsecurity_access_handler(request) == NGX_DECLINED);
    CHECK(processing_count() == 0);

    /* The body arrives later: the precontent handler waits for it, and when
     * the post handler resumes the phase handlers, it goes on with the
     * transaction it started and inspects the body once. */
    request->ctx = NULL;
    reset_counters();
    body_read_result = NGX_AGAIN;
    /* the reference ngx_http_read_client_request_body() takes is given
     * back by the handler itself, not by the post handler (GHSA-7748) */
    request->count = 1;
    result = ngx_http_modsecurity_precontent_handler(request);
    body_read_result = NGX_OK;
    CHECK(result == NGX_DONE && created.waiting_more_body && created.access_fallback);
    CHECK(native_calls[REQUEST_HEADERS] == 1 && native_calls[REQUEST_BODY_PHASE] == 0);
    CHECK(request->count == 0);
    ngx_http_modsecurity_request_read(request);
    CHECK(!created.waiting_more_body && request->count == 0);
    CHECK(ngx_http_modsecurity_precontent_handler(request) == NGX_DECLINED);
    CHECK(ran_every_phase_once() && created.request_body_processed);

    /* A rule of the request headers phase: the intervention is enforced
     * from the precontent phase too, under either "satisfy" mode. */
    request->ctx = NULL;
    reset_counters();
    intervention_results[REQUEST_HEADERS] = NGX_HTTP_FORBIDDEN;
    request->core_conf->satisfy = NGX_HTTP_SATISFY_ANY;
    result = ngx_http_modsecurity_precontent_handler(request);
    CHECK(result == NGX_DONE && finalize_calls == 1 && finalized_with == NGX_HTTP_FORBIDDEN);
    CHECK(created.intervention_triggered && body_reads == 0);
    request->ctx = NULL;
    reset_counters();
    request->core_conf->satisfy = NGX_HTTP_SATISFY_ALL;
    CHECK(ngx_http_modsecurity_precontent_handler(request) == NGX_HTTP_FORBIDDEN);
    CHECK(finalize_calls == 0 && body_reads == 0);
    intervention_results[REQUEST_HEADERS] = 0;
    request->core_conf->satisfy = NGX_HTTP_SATISFY_ANY;

    /* An internal redirect (try_files) into a location with other rules,
     * where the access phase ended before the access phase handler ran
     * ("satisfy any"): the precontent handler replaces the transaction the
     * access phase handler started in the first location, and runs every
     * phase once with the rules of this one. */
    request->ctx = NULL;
    request->modsecurity_conf->rules_origin = &first_rules;
    reset_counters();
    CHECK(ngx_http_modsecurity_access_handler(request) == NGX_DECLINED);
    CHECK(!created.access_fallback && created.rules_origin == &first_rules);
    request->modsecurity_conf->rules_origin = &other_rules;
    reset_counters();
    /* the transaction of the first location, in the pool cleanup list as
     * ngx_http_modsecurity_create_ctx() leaves it */
    cleanup.handler = count_cleanup; cleanup.data = &created; cleanup.next = NULL;
    request->pool->cleanup = &cleanup;
    log_calls = cleanup_calls = 0;
    CHECK(ngx_http_modsecurity_precontent_handler(request) == NGX_DECLINED);
    request->pool->cleanup = NULL;
    /* the old transaction is logged and freed once, before the new one */
    CHECK(log_calls == 1 && cleanup_calls == 1 && cleanup.handler == NULL);
    CHECK(request->ctx == &created && created.access_fallback);
    CHECK(created.rules_origin == &other_rules);
    CHECK(ran_every_phase_once() && created.request_body_processed);

    /* Entered again: no phase repeats. */
    reset_counters();
    CHECK(ngx_http_modsecurity_precontent_handler(request) == NGX_DECLINED);
    CHECK(processing_count() == 0);

    /* The same rules in both locations: the transaction goes on. */
    request->ctx = NULL;
    request->modsecurity_conf->rules_origin = &first_rules;
    reset_counters();
    CHECK(ngx_http_modsecurity_access_handler(request) == NGX_DECLINED);
    reset_counters();
    CHECK(ngx_http_modsecurity_precontent_handler(request) == NGX_DECLINED);
    CHECK(processing_count() == 0 && !created.access_fallback);

    /* ModSecurity off in the second location: nothing to do. */
    request->modsecurity_conf->rules_origin = &other_rules;
    request->modsecurity_conf->enable = 0;
    reset_counters();
    CHECK(ngx_http_modsecurity_precontent_handler(request) == NGX_DECLINED);
    CHECK(processing_count() == 0 && created.rules_origin == &first_rules);
    request->modsecurity_conf->enable = 1;

    /* A transaction that intervened, or a request whose header was sent,
     * is not replaced, as in the access phase handler. */
    created.intervention_triggered = 1;
    reset_counters();
    CHECK(ngx_http_modsecurity_precontent_handler(request) == NGX_DECLINED);
    CHECK(processing_count() == 0 && created.rules_origin == &first_rules);
    created.intervention_triggered = 0;
    request->header_sent = 1;
    reset_counters();
    CHECK(ngx_http_modsecurity_precontent_handler(request) == NGX_DECLINED);
    CHECK(processing_count() == 0 && created.rules_origin == &first_rules);
    request->header_sent = 0;

    /* The body arrives later: the replacement waits for it, and the post
     * handler resumes the new transaction in the precontent phase. */
    request->ctx = NULL;
    request->modsecurity_conf->rules_origin = &first_rules;
    reset_counters();
    CHECK(ngx_http_modsecurity_access_handler(request) == NGX_DECLINED);
    request->modsecurity_conf->rules_origin = &other_rules;
    reset_counters();
    body_read_result = NGX_AGAIN;
    request->count = 1;
    result = ngx_http_modsecurity_precontent_handler(request);
    body_read_result = NGX_OK;
    CHECK(result == NGX_DONE && created.waiting_more_body && created.access_fallback);
    CHECK(created.rules_origin == &other_rules);
    ngx_http_modsecurity_request_read(request);
    CHECK(ngx_http_modsecurity_precontent_handler(request) == NGX_DECLINED);
    CHECK(ran_every_phase_once() && created.request_body_processed);

    /* A transaction the precontent handler started, redirected again into
     * a third set of rules: replaced as well. */
    request->modsecurity_conf->rules_origin = &third_rules;
    reset_counters();
    CHECK(ngx_http_modsecurity_precontent_handler(request) == NGX_DECLINED);
    CHECK(created.rules_origin == &third_rules && created.access_fallback);
    CHECK(ran_every_phase_once());

    /* A rule of the destination denies in the request headers phase: the
     * intervention is enforced from the precontent phase. */
    request->ctx = NULL;
    request->modsecurity_conf->rules_origin = &first_rules;
    reset_counters();
    CHECK(ngx_http_modsecurity_access_handler(request) == NGX_DECLINED);
    request->modsecurity_conf->rules_origin = &other_rules;
    reset_counters();
    intervention_results[REQUEST_HEADERS] = NGX_HTTP_FORBIDDEN;
    result = ngx_http_modsecurity_precontent_handler(request);
    intervention_results[REQUEST_HEADERS] = 0;
    CHECK(result == NGX_DONE && finalize_calls == 1 && finalized_with == NGX_HTTP_FORBIDDEN);
    CHECK(created.intervention_triggered && body_reads == 0);

    request->modsecurity_conf->rules_origin = NULL;
    request->core_conf->satisfy = NGX_HTTP_SATISFY_ALL;
    return 0;
}

int main(int argc, char **argv)
{
    ngx_pool_t pool = {0};
    ngx_connection_t connection = {0};
    ngx_http_modsecurity_conf_t modsecurity_conf = {1, 0, NULL, 1};
    ngx_http_core_loc_conf_t core_conf = {NGX_HTTP_SATISFY_ALL};
    ngx_http_core_srv_conf_t core_srv_conf = {{sizeof(SERVER_NAME) - 1, (u_char *)SERVER_NAME}};
    u_char bytes[] = REQUEST_BODY;
    ngx_buf_t buffer = {0}, second = {0};
    ngx_file_t body_file = {0, {0, NULL}, 0};
    ngx_chain_t next = {0};
    ngx_chain_t chain = {0};
    ngx_http_request_body_t body = {0};
    ngx_http_request_t request = {0};
    const char *scenario, *state;
    int phase, value, failed, intervened, enforced, rejected, earlier, later, before;
    int header_count = 2;
    ngx_int_t result, outcome;
    char expected[128];

    CHECK(argc == 6 || argc == 2);
    scenario = argv[1];

    buffer.pos = bytes; buffer.last = bytes + sizeof(REQUEST_BODY) - 1; buffer.last_buf = 1;
    chain.buf = &buffer; body.bufs = &chain;
    request.pool = &pool; request.connection = &connection; request.main = &request;
    request.modsecurity_conf = &modsecurity_conf; request.core_conf = &core_conf;
    request.core_srv_conf = &core_srv_conf;
    request.headers_in.server.data = (u_char *)REQUEST_HOST;
    request.headers_in.server.len = sizeof(REQUEST_HOST) - 1;
    request.request_body = &body; request.http_version = NGX_HTTP_VERSION_11;
    request.unparsed_uri.data = (u_char *)REQUEST_URI;
    request.unparsed_uri.len = sizeof(REQUEST_URI) - 1;
    request.method_name.data = (u_char *)REQUEST_METHOD;
    request.method_name.len = sizeof(REQUEST_METHOD) - 1;
    request.method = NGX_HTTP_POST;
    request.headers_in.headers.part.elts = headers;
    request.headers_in.headers.part.nelts = header_count;
    connection.sockaddr = &client_sockaddr; connection.local_sockaddr = &server_sockaddr;
    connection.addr_text.data = (u_char *)CLIENT_ADDRESS;
    connection.addr_text.len = sizeof(CLIENT_ADDRESS) - 1;

    if (argc == 2) {
        return strcmp(scenario, "precontent") == 0 ? precontent_cases(&request) : 2;
    }

    phase = atoi(argv[2]); value = atoi(argv[3]); state = argv[5];
    CHECK(phase >= CONNECTION && phase <= REQUEST_HEADERS);

    if (strcmp(argv[4], "any") == 0) core_conf.satisfy = NGX_HTTP_SATISFY_ANY;
    else if (strcmp(argv[4], "all") != 0) return 2;

    if (strcmp(state, "header-sent") == 0) request.header_sent = 1;
    else if (strcmp(state, "error-page") == 0) request.error_page = 1;
    else if (strcmp(state, "no-headers") == 0) {
        request.headers_in.headers.part.elts = NULL;
        request.headers_in.headers.part.nelts = 0;
        header_count = 0;
    }
    else if (strcmp(state, "empty-header-value") == 0) headers[1].value.len = 0;
    else if (strcmp(state, "empty-body") == 0) { buffer.last = buffer.pos; expected_body_size = 0; }
    else if (strcmp(state, "no-host") == 0) {
        request.headers_in.server.len = 0; expected_host = SERVER_NAME;
    }
    else if (strcmp(state, "http2") == 0) {
        request.http_version = NGX_HTTP_VERSION_20; expected_version = "2.0";
    }
    else if (strcmp(state, "http10-absolute-uri") == 0) {
        /* nginx sets r->host_start .. r->host_end from the request line too:
         * no Host is made from it */
        request.http_version = NGX_HTTP_VERSION_10; expected_version = "1.0";
        request.host_start = (u_char *)REQUEST_HOST;
        request.host_end = request.host_start + sizeof(REQUEST_HOST) - 1;
    }
    else if (strstr(state, "http3") != NULL) {
        /* nginx keeps the raw :authority in r->host_start .. r->host_end and
         * adds no Host to the header list: headers[0] is what the connector
         * adds, not the normalized r->headers_in.server */
        request.http_version = NGX_HTTP_VERSION_30; expected_version = "3.0";
        request.v3_parse = &request;
        request.http_protocol.data = (u_char *)"HTTP/3.0"; request.http_protocol.len = 8;
        headers[0].value.data = (u_char *)"LocalHost:8080"; headers[0].value.len = 14;
        request.host_start = headers[0].value.data;
        request.host_end = headers[0].value.data + headers[0].value.len;
        if (strcmp(state, "http3-host") == 0) {
            /* the client sent Host too: only the one of the list */
            request.headers_in.host = &headers[0];
        } else {
            request.headers_in.headers.part.elts = headers + 1;
            request.headers_in.headers.part.nelts = 1;
        }
        if (strcmp(state, "http3-host-refused") == 0) refused_header = 0;
        if (strncmp(state, "post-action", 11) == 0) {
            request.post_action = 1; request.http_version = NGX_HTTP_VERSION_9;
        }
        if (strcmp(state, "post-action-http3-rejected") == 0) {
            /* a missing pseudo-header: nginx has not set the protocol yet */
            request.http_protocol.len = 0;
        }
    }
    else if (strcmp(state, "post-action-http10") == 0) {
        request.post_action = 1; request.http_version = NGX_HTTP_VERSION_9;
        request.http_major = 1; request.http_minor = 1;
        request.http_protocol.data = (u_char *)"HTTP/1.0";
        request.http_protocol.len = 8; expected_version = "1.0";
    }
    else if (strcmp(state, "post-action-http102") == 0) {
        /* a version nginx does not know: its digits, as in the first pass */
        request.post_action = 1; request.http_version = NGX_HTTP_VERSION_9;
        request.http_major = 1; request.http_minor = 1;
        request.http_protocol.data = (u_char *)"HTTP/1.02 ";
        request.http_protocol.len = 10; expected_version = "1.02";
    }
    else if (strcmp(state, "post-action-rejected-line") == 0) {
        /* nginx sets r->http_protocol.data before it rejects the line, but
         * its length only once the line parsed */
        request.post_action = 1; request.http_version = NGX_HTTP_VERSION_9;
        request.http_major = 1; request.http_minor = 1;
        request.http_protocol.data = (u_char *)"HTTP/1.1";
        expected_version = "0.9";
    }
    else if (strncmp(state, "post-action", 11) == 0) {
        /* ngx_http_post_action() sets r->http_version to HTTP/0.9 and leaves
         * r->http_protocol, which is empty for an HTTP/0.9 request */
        request.post_action = 1; request.http_version = NGX_HTTP_VERSION_9;
        if (strcmp(state, "post-action") == 0) {
            request.http_protocol.data = (u_char *)"HTTP/1.1"; request.http_protocol.len = 8; expected_version = "1.1";
        } else if (strcmp(state, "post-action-spaces") == 0) {
            /* r->http_protocol keeps the spaces after the version */
            request.http_protocol.data = (u_char *)"HTTP/1.1  "; request.http_protocol.len = 10; expected_version = "1.1";
        } else if (strcmp(state, "post-action-http2") == 0) {
            request.http_protocol.data = (u_char *)"HTTP/2.0"; request.http_protocol.len = 8; expected_version = "2.0";
        } else {
            expected_version = "0.9";
        }
    }
    else if (strcmp(state, "rejected-line") == 0) {
        /* the error page pass of a request line nginx did not accept (see
         * the module's ngx_http_modsecurity_request_line_rejected()): no
         * URI, and the method of the line.  A HEAD keeps r->method, and
         * r->method_name stays empty, as the line never parsed. */
        static u_char line[] = "HEAD /\x01 HTTP/1.1";
        request.internal = 1;
        request.request_start = line; request.method_end = line + 3;
        request.unparsed_uri.len = 0; expected_uri = "";
        request.method_name.len = 0; request.method = NGX_HTTP_HEAD;
        expected_method = "HEAD";
    }
    else if (strcmp(state, "rejected-line-get") == 0) {
        /* any other method: the error_page to a URI has changed r->method
         * and r->method_name to GET, the line keeps the client's method */
        static u_char line[] = "DELETE /x Y";
        request.internal = 1;
        request.request_start = line; request.method_end = line + 5;
        request.unparsed_uri.len = 0; expected_uri = "";
        request.method = NGX_HTTP_GET;
        request.method_name.data = (u_char *)"GET"; request.method_name.len = 3;
        expected_method = "DELETE";
    }
    else if (strcmp(state, "rejected-line-unknown-method") == 0) {
        /* as above, with a method nginx does not know */
        static u_char line[] = "FOO /\x01 HTTP/1.1";
        request.internal = 1;
        request.request_start = line; request.method_end = line + 2;
        request.unparsed_uri.len = 0; expected_uri = "";
        request.method = NGX_HTTP_GET;
        request.method_name.data = (u_char *)"GET"; request.method_name.len = 3;
        expected_method = "FOO";
    }
    else if (strcmp(state, "rejected-line-no-method-end") == 0) {
        /* the line ended before the space after the method: the method
         * nginx set for the error page */
        static u_char line[] = "FO\x01";
        request.internal = 1;
        request.request_start = line;
        request.unparsed_uri.len = 0; expected_uri = "";
        request.method = NGX_HTTP_GET;
        request.method_name.data = (u_char *)"GET"; request.method_name.len = 3;
        expected_method = "GET";
    }
    /* an empty URI that is not a rejected request line: an HTTP/1.x request
     * on its first pass, or an HTTP/2 or HTTP/3 one (no request_start) on an
     * internal redirect */
    else if (strcmp(state, "not-internal") == 0) request.request_start = (u_char *)"POST";
    else if (strcmp(state, "no-request-start") == 0) request.internal = 1;
    else if (strcmp(state, "none") != 0 && strcmp(scenario, "parsed-method") != 0) return 2;
    rejected = strncmp(state, "rejected-line", 13) == 0;

    /* "native": the phase returns value; "intervention": a rule of the
     * phase asks for status value; "native-intervention": both, the phase
     * returns 0 after a rule asked for status value. */
    failed = strcmp(scenario, "native") == 0 || strcmp(scenario, "native-intervention") == 0;
    intervened = strcmp(scenario, "intervention") == 0
                 || strcmp(scenario, "native-intervention") == 0;
    if (strcmp(scenario, "native") == 0) native_results[phase] = value;
    else if (failed) { native_results[phase] = 0; intervention_results[phase] = value; }
    else if (intervened) intervention_results[phase] = value;
    else if (strcmp(scenario, "empty-uri") == 0) {
        request.unparsed_uri.len = 0; expected_uri = "";
    }
    else if (strcmp(scenario, "body-file") == 0) {
        /* the body is in a file; its helper returns value */
        buffer.in_file = 1; buffer.file = &body_file; body_file_result = value;
    }
    else if (strcmp(scenario, "body-stop") == 0) {
        /* Over the limit with ProcessPartial, the library takes no more of
         * the body after the first buffer, in memory (value 0) or in a file
         * (value 1).  A second buffer follows in memory. */
        second = buffer; buffer.last_buf = 0;
        next.buf = &second; chain.next = &next;
        if (value) {
            buffer.in_file = 1; buffer.file = &body_file; body_file_result = NGX_DONE;
        } else {
            append_result = 0;
        }
    }
    else if (strcmp(scenario, "parsed-method") == 0) {
        /* nginx parsed the method but did not store its name: value is
         * r->method, and the state is the name expected ("none": empty). */
        request.method_name.len = 0; request.method = (ngx_uint_t)value;
        expected_method = strcmp(state, "none") == 0 ? "" : state;
    }
    else if (strcmp(scenario, "allow") != 0) return 2;
    enforced = intervened && !rejected;

    result = ngx_http_modsecurity_access_handler(&request);
    outcome = access_phase(&request, result);
    /* the header and body filters must not see the access phase's flag */
    CHECK(!created.log_interventions_only);

    CHECK(pcre_inits == pcre_dones && !pcre_misuse && pcre_pool == &previous_pcre_pool);
    CHECK(!bad_arguments && request.ctx == &created && hostnames_set == 1);

    if (strcmp(scenario, "allow") == 0 || strcmp(scenario, "empty-uri") == 0
        || strcmp(scenario, "parsed-method") == 0
        || (rejected && intervened && !failed))
    {
        /* An empty URI or method reaches the URI phase as "", and every
         * phase runs.  Nothing is enforced for a rejected request line:
         * a rule's verdict there is only logged. */
        CHECK(logged_only == (intervened ? 1 : 0));
        CHECK(result == NGX_DECLINED && outcome == SERVED);
        CHECK(finalize_calls == 0 && status_updates == 0);
        if (refused_header < 0) {
            CHECK(error_log_calls == 0);
        } else {
            /* the library did not take the Host made from :authority: a
             * warning, and the request goes on */
            CHECK(error_log_calls == 1 && error_log_level == NGX_LOG_WARN);
            CHECK(strcmp(error_log_message, "ModSecurity: failed to add request "
                         "header \"Host\" for inspection") == 0);
        }
        CHECK(!created.intervention_triggered && created.request_body_processed);
        for (later = CONNECTION; later < REQUEST_BODY_PHASE; ++later) {
            CHECK(native_calls[later] == 1 && intervention_calls[later] == 1);
        }
        /* The body is asked for its intervention after its one buffer as
         * well as after the phase. */
        CHECK(native_calls[REQUEST_BODY_PHASE] == 1);
        CHECK(intervention_calls[REQUEST_BODY_PHASE] == 2);
        CHECK(headers_added == header_count && body_reads == 1 && body_appends == 1);
        CHECK(body_files == 0);
        return 0;
    }

    if (strcmp(scenario, "body-file") == 0) {
        for (later = CONNECTION; later < REQUEST_BODY_PHASE; ++later) {
            CHECK(native_calls[later] == 1 && intervention_calls[later] == 1);
        }
        CHECK(body_reads == 1 && body_files == 1 && body_appends == 0);
        if (value == NGX_OK) {
            CHECK(result == NGX_DECLINED && outcome == SERVED);
            CHECK(native_calls[REQUEST_BODY_PHASE] == 1 && created.request_body_processed);
            CHECK(status_updates == 0 && !created.intervention_triggered);
            return 0;
        }
        /* NGX_ERROR: the file could not be read.  The body phase does not
         * run, and the request ends with a 500 that the audit log records;
         * after the header NGX_ERROR closes it and the sent status stands. */
        CHECK(native_calls[REQUEST_BODY_PHASE] == 0 && !created.request_body_processed);
        CHECK(created.request_body_error && created.intervention_triggered);
        CHECK(result == (request.header_sent ? NGX_ERROR : NGX_HTTP_INTERNAL_SERVER_ERROR));
        CHECK(outcome == result && finalize_calls == 0);
        if (request.header_sent) CHECK(status_updates == 0);
        else CHECK(status_updates == 1 && updated_status == NGX_HTTP_INTERNAL_SERVER_ERROR);
        /* A later run, for nginx's 500 page, ends it the same way without
         * reading the body again. */
        before = processing_count();
        CHECK(ngx_http_modsecurity_access_handler(&request) == NGX_HTTP_INTERNAL_SERVER_ERROR);
        CHECK(processing_count() == before && status_updates == (request.header_sent ? 0 : 1));
        return 0;
    }

    if (strcmp(scenario, "body-stop") == 0) {
        /* The second buffer is not passed, and the body phase runs on what
         * the library kept. */
        CHECK(result == NGX_DECLINED && outcome == SERVED);
        CHECK(body_reads == 1 && body_files == value && body_appends == !value);
        CHECK(native_calls[REQUEST_BODY_PHASE] == 1 && created.request_body_processed);
        CHECK(status_updates == 0 && !created.intervention_triggered);
        return 0;
    }

    CHECK(native_calls[phase] == 1);
    for (earlier = CONNECTION; earlier < phase; ++earlier) {
        CHECK(native_calls[earlier] == 1 && intervention_calls[earlier] == 1);
    }
    for (later = phase + 1; later < PHASES; ++later) {
        CHECK(native_calls[later] == 0 && intervention_calls[later] == 0);
    }
    CHECK(headers_added == (phase == REQUEST_HEADERS ? header_count : 0));
    /* The request body is neither read nor inspected. */
    CHECK(body_reads == 0 && body_appends == 0 && body_files == 0);
    CHECK(!created.request_body_processed);

    CHECK(created.intervention_triggered);
    /* The phase is asked for its intervention once, a failed one too: a rule
     * may have matched before the failure. */
    CHECK(intervention_calls[phase] == 1);

    if (failed) {
        CHECK(error_log_calls == 1 && error_log_level == NGX_LOG_ERR);
        if (native_results[phase] == 0) {
            snprintf(expected, sizeof(expected),
                     "ModSecurity: %s phase processing failed", phase_names[phase]);
        } else {
            snprintf(expected, sizeof(expected),
                     "ModSecurity: %s phase processing returned an unexpected result: %d",
                     phase_names[phase], native_results[phase]);
        }
        CHECK(strcmp(error_log_message, expected) == 0);
    } else {
        CHECK(error_log_calls == 0);
    }

    CHECK(logged_only == (intervened && rejected ? 1 : 0));

    if (enforced) {
        /* The rule's verdict is enforced, after a failure too, and on an
         * error page, and an error_page for it applies; the handler records
         * no status itself (ngx_http_modsecurity_process_intervention()
         * does). */
        CHECK(status_updates == 0);
        CHECK(request.error_page == (strcmp(state, "error-page") == 0));
        if (core_conf.satisfy == NGX_HTTP_SATISFY_ANY) {
            /* #410: under "satisfy any" the handler finalizes it itself. */
            CHECK(result == NGX_DONE && finalize_calls == 1 && finalized_with == value);
        } else {
            CHECK(result == value && finalize_calls == 0);
        }
        CHECK(outcome == value);
    } else {
        /* A failed phase without a verdict ends with a 500 under both
         * "satisfy" modes and on an error page; after the header NGX_ERROR
         * closes the request and the sent status stands. */
        CHECK(result == (request.header_sent ? NGX_ERROR : NGX_HTTP_INTERNAL_SERVER_ERROR));
        CHECK(outcome == result && finalize_calls == 0);
        if (request.header_sent) CHECK(status_updates == 0 && !request.error_page);
        else CHECK(status_updates == 1 && updated_status == NGX_HTTP_INTERNAL_SERVER_ERROR);
        /* nginx answers the 500 with its own page: an error_page would pass
         * the request that was not inspected on */
        if (!request.header_sent) CHECK(request.error_page);
        /* the status a later pass ends the request with again */
        CHECK(created.intervention_status == NGX_HTTP_INTERNAL_SERVER_ERROR);
    }

    /* A later run of the handler for this request, for an error page after
     * an internal redirect, repeats no phase and reads no body. */
    before = processing_count();
    CHECK(ngx_http_modsecurity_access_handler(&request) == NGX_DECLINED);
    CHECK(processing_count() == before && pcre_pool == &previous_pcre_pool);

    if (!enforced) {
        /* A post_action pass ends the request again with the 500, without
         * an error_page, and repeats no phase either. */
        request.post_action = 1;
        request.error_page = 0;
        finalize_calls = 0;
        result = ngx_http_modsecurity_access_handler(&request);
        if (core_conf.satisfy == NGX_HTTP_SATISFY_ANY) {
            CHECK(result == NGX_DONE && finalize_calls == 1
                  && finalized_with == NGX_HTTP_INTERNAL_SERVER_ERROR);
        } else {
            CHECK(result == NGX_HTTP_INTERNAL_SERVER_ERROR);
        }
        CHECK(request.error_page && processing_count() == before);

        /* The same where "modsecurity off" is only inherited from the
         * server level, from the access phase handler and from the
         * precontent phase fallback ... */
        request.modsecurity_conf->enable = 0;
        request.modsecurity_conf->enable_in_location = 0;
        request.internal = 1;
        request.error_page = 0;
        finalize_calls = 0;
        result = ngx_http_modsecurity_access_handler(&request);
        CHECK(result == (core_conf.satisfy == NGX_HTTP_SATISFY_ANY
                         ? NGX_DONE : NGX_HTTP_INTERNAL_SERVER_ERROR));
        CHECK(request.error_page && processing_count() == before);
        request.error_page = 0;
        result = ngx_http_modsecurity_precontent_handler(&request);
        CHECK(result == (core_conf.satisfy == NGX_HTTP_SATISFY_ANY
                         ? NGX_DONE : NGX_HTTP_INTERNAL_SERVER_ERROR));
        CHECK(request.error_page && processing_count() == before);

        /* ... but not where the location sets "modsecurity off" itself. */
        request.modsecurity_conf->enable_in_location = 1;
        request.error_page = 0;
        CHECK(ngx_http_modsecurity_access_handler(&request) == NGX_DECLINED);
        CHECK(ngx_http_modsecurity_precontent_handler(&request) == NGX_DECLINED);
        CHECK(!request.error_page && processing_count() == before);

        /* An error_page to a URI there: served, without the body. */
        request.post_action = 0;
        request.request_body = &body;
        body.bufs = &chain;
        request.headers_in.content_length_n = 7;
        flushed_variables = 0;
        CHECK(ngx_http_modsecurity_access_handler(&request) == NGX_DECLINED);
        CHECK(body.bufs == NULL && request.headers_in.content_length_n == 0);
        CHECK(flushed_variables == 1);
        CHECK(!request.error_page && processing_count() == before);

        /* ... also from the precontent phase fallback, when the access
         * phase ended before the access phase handler ran. */
        body.bufs = &chain;
        request.headers_in.content_length_n = 7;
        CHECK(ngx_http_modsecurity_precontent_handler(&request) == NGX_DECLINED);
        CHECK(body.bufs == NULL && request.headers_in.content_length_n == 0);
        CHECK(!request.error_page && processing_count() == before);
    }
    return 0;
}
"""


def program(access: str) -> str:
    helpers = ""
    for name, result in (
        ("ngx_http_modsecurity_request_read", "void"),
        ("ngx_http_modsecurity_method_name", "static ngx_str_t"),
        ("ngx_http_modsecurity_access_intervention", "static ngx_int_t"),
        ("ngx_http_modsecurity_internal_error", "static ngx_int_t"),
        ("ngx_http_modsecurity_request_line_rejected", "static ngx_uint_t"),
        ("ngx_http_modsecurity_body_refused", "static ngx_uint_t"),
        ("ngx_http_modsecurity_access_process_intervention", "static int"),
        ("ngx_http_modsecurity_request_phase_failed", "static ngx_int_t"),
        ("ngx_http_modsecurity_rules_changed", "static ngx_uint_t"),
        ("ngx_http_modsecurity_intervention_rc", "static ngx_int_t"),
        ("ngx_http_modsecurity_drop_unread_body", "static void"),
        ("ngx_http_modsecurity_off_in_location", "static ngx_uint_t"),
        ("ngx_http_modsecurity_served_again", "static ngx_int_t"),
        ("ngx_http_modsecurity_drop_range", "static void"),
        ("ngx_http_modsecurity_request_phases", "static ngx_int_t"),
        ("ngx_http_modsecurity_access_handler", "ngx_int_t"),
        ("ngx_http_modsecurity_precontent_handler", "ngx_int_t"),
    ):
        helpers += "\n" + result + "\n" + function_definition(access, name) + "\n"
    return PREAMBLE + helpers + CASES


PHASES = {"connection": 0, "uri": 1, "request headers": 2}
SATISFY = ("all", "any")
METHODS = {
    0x00000002: "GET", 0x00000004: "HEAD", 0x00000008: "POST",
    0x00000010: "PUT", 0x00000020: "DELETE", 0x00000040: "MKCOL",
    0x00000080: "COPY", 0x00000100: "MOVE", 0x00000200: "OPTIONS",
    0x00000400: "PROPFIND", 0x00000800: "PROPPATCH", 0x00001000: "LOCK",
    0x00002000: "UNLOCK", 0x00004000: "PATCH", 0x00008000: "TRACE",
    0x00010000: "CONNECT",
}


class RequestPhaseRuntimeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.binary = build_program(cls, program(ACCESS.read_text(encoding="utf-8")),
                                   "request_phase")

    def case(self, scenario: str, phase: int, value: int, satisfy: str,
             state: str = "none") -> None:
        result = subprocess.run(
            [str(self.binary), scenario, str(phase), str(value), satisfy, state],
            capture_output=True, text=True, check=False, timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_allowed_request_runs_every_phase_once(self):
        for state in ("none", "no-headers", "empty-header-value", "empty-body",
                      "no-host", "http2", "http3", "http3-host", "http3-host-refused",
                      "http10-absolute-uri", "post-action-http3", "post-action-http3-rejected",
                      "post-action", "post-action-spaces", "post-action-http2",
                      "post-action-http09", "post-action-http10", "post-action-http102",
                      "post-action-rejected-line"):
            for satisfy in SATISFY:
                with self.subTest(state=state, satisfy=satisfy):
                    self.case("allow", 0, 0, satisfy, state)

    def test_intervention_before_a_native_failure_is_enforced(self):
        for name, phase in PHASES.items():
            for status in (302, 403):
                for satisfy in SATISFY:
                    with self.subTest(phase=name, status=status, satisfy=satisfy):
                        self.case("native-intervention", phase, status, satisfy)

    def test_intervention_before_a_native_failure_on_an_error_page(self):
        for satisfy in SATISFY:
            with self.subTest(satisfy=satisfy):
                self.case("native-intervention", PHASES["request headers"], 403, satisfy,
                          "error-page")

    def test_native_failure_ends_the_request_with_500(self):
        for name, phase in PHASES.items():
            for satisfy in SATISFY:
                with self.subTest(phase=name, satisfy=satisfy):
                    self.case("native", phase, 0, satisfy)

    def test_unexpected_native_result_ends_the_request_with_500(self):
        for name, phase in PHASES.items():
            for value in (-1, 2, 42):
                for satisfy in SATISFY:
                    with self.subTest(phase=name, value=value, satisfy=satisfy):
                        self.case("native", phase, value, satisfy)

    def test_request_headers_failure_without_header_values(self):
        for state in ("no-headers", "empty-header-value"):
            with self.subTest(state=state):
                self.case("native", PHASES["request headers"], 0, "all", state)

    def test_native_failure_after_the_header_closes_the_request(self):
        for name, phase in PHASES.items():
            for satisfy in SATISFY:
                with self.subTest(phase=name, satisfy=satisfy):
                    self.case("native", phase, 0, satisfy, "header-sent")

    def test_error_page_does_not_hide_a_native_failure(self):
        for name, phase in PHASES.items():
            with self.subTest(phase=name):
                self.case("native", phase, 0, "all", "error-page")

    def test_empty_uri_is_passed_to_the_uri_phase(self):
        for state in ("none", "not-internal", "no-request-start"):
            for satisfy in SATISFY:
                with self.subTest(state=state, satisfy=satisfy):
                    self.case("empty-uri", 0, 0, satisfy, state)

    def test_rejected_request_line_method(self):
        for state in ("rejected-line", "rejected-line-get",
                      "rejected-line-unknown-method",
                      "rejected-line-no-method-end"):
            with self.subTest(state=state):
                self.case("allow", 0, 0, "all", state)

    def test_body_file_is_passed(self):
        for satisfy in SATISFY:
            with self.subTest(satisfy=satisfy):
                self.case("body-file", 0, 0, satisfy)

    def test_body_file_read_error_ends_the_request_with_500(self):
        for state in ("none", "header-sent"):
            for satisfy in SATISFY:
                with self.subTest(state=state, satisfy=satisfy):
                    self.case("body-file", 0, -1, satisfy, state)

    def test_body_stops_when_the_library_takes_no_more(self):
        for value, where in ((0, "memory"), (1, "file")):
            with self.subTest(first=where):
                self.case("body-stop", 0, value, "all")

    def test_method_name_comes_from_the_parsed_method(self):
        # NGX_HTTP_* from ngx_http_request.h
        for method, name in METHODS.items():
            with self.subTest(method=name):
                self.case("parsed-method", 0, method, "all", name)

    def test_unknown_method_without_a_name_is_passed_empty(self):
        # NGX_HTTP_UNKNOWN, e.g. HTTP/2 without :method
        self.case("parsed-method", 0, 0x1, "all")

    def test_interventions_are_enforced_as_before(self):
        for name, phase in PHASES.items():
            for status in (302, 401, 403):
                for satisfy in SATISFY:
                    with self.subTest(phase=name, status=status, satisfy=satisfy):
                        self.case("intervention", phase, status, satisfy)

    def test_precontent_handler_runs_the_phases_only_without_the_access_handler(self):
        result = subprocess.run(
            [str(self.binary), "precontent"],
            capture_output=True, text=True, check=False, timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_error_page_intervention_is_enforced(self):
        for name, phase in PHASES.items():
            for satisfy in SATISFY:
                with self.subTest(phase=name, satisfy=satisfy):
                    self.case("intervention", phase, 403, satisfy, "error-page")

    def test_rejected_request_line_intervention_is_logged_only(self):
        for name, phase in PHASES.items():
            for satisfy in SATISFY:
                with self.subTest(phase=name, satisfy=satisfy):
                    self.case("intervention", phase, 403, satisfy, "rejected-line")

    def test_rejected_request_line_native_failure_ends_with_500(self):
        for scenario in ("native", "native-intervention"):
            for name, phase in PHASES.items():
                with self.subTest(scenario=scenario, phase=name):
                    self.case(scenario, phase, 403 if scenario != "native" else 0,
                              "all", "rejected-line")


if __name__ == "__main__":
    unittest.main()

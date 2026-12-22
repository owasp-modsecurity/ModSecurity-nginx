"""Exercise the request body inspection of the access handler.

The access handler and its request body helpers are compiled from
src/ngx_http_modsecurity_access.c with small NGINX and libModSecurity
doubles. The doubles model what the connector relies on: libModSecurity
enforces SecRequestBodyLimit while the body is appended, ProcessPartial
returns 0, and Reject returns 1 and leaves an intervention in the
transaction. The connector must check that intervention before appending
another chunk or running phase 2: a later small chunk can otherwise be
stored past a rejected chunk, and the first phase 2 rule can replace the
pending rejection.

These cases cover what a native test cannot provoke: invalid descriptors,
failed and short reads, a file that changes while it is read and failed
allocations. tests/modsecurity-request-body-file.t covers the same code
through NGINX and libModSecurity.

Run from the repository root with GCC or Clang:

    CC=gcc python3 -m unittest discover -s tests -p test_request_body_runtime.py -v

Or from a Visual Studio developer command prompt with MSVC:

    set CC=cl
    python -m unittest discover -s tests -p test_request_body_runtime.py -v
"""

from __future__ import annotations

from pathlib import Path
import re
import subprocess
import unittest

from runtime_harness import build_program, function_definition

ROOT = Path(__file__).resolve().parents[1]


PREAMBLE = r"""
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _MSC_VER
/* Match NGINX's Windows file offsets and pointer-sized signed sizes. */
typedef int64_t off_t;
typedef intptr_t ssize_t;
#else
#include <sys/types.h>
#endif

#define nginx_version 1031010
#define dd(...) ((void) 0)

typedef unsigned char u_char;
typedef intptr_t ngx_int_t;
typedef uintptr_t ngx_uint_t;
typedef int ngx_fd_t;
typedef struct { size_t len; u_char *data; } ngx_str_t;
typedef struct ngx_pool_cleanup_s {
    void (*handler)(void *data); void *data; struct ngx_pool_cleanup_s *next;
} ngx_pool_cleanup_t;
typedef struct { ngx_pool_cleanup_t *cleanup; } ngx_pool_t;
typedef struct { int unused; } Transaction;
typedef struct ngx_http_request_s ngx_http_request_t;
typedef struct ngx_file_s ngx_file_t;

typedef struct ngx_list_part_s {
    void *elts; ngx_uint_t nelts; struct ngx_list_part_s *next;
} ngx_list_part_t;
typedef struct { ngx_list_part_t part; } ngx_list_t;
typedef struct { ngx_str_t key, value; } ngx_table_elt_t;

typedef struct {
    u_char *pos, *last;
    off_t file_pos, file_last;
    ngx_file_t *file;
    unsigned temporary:1, memory:1, mmap:1, in_file:1;
    unsigned flush:1, sync:1, last_buf:1;
} ngx_buf_t;
typedef struct ngx_chain_s { ngx_buf_t *buf; struct ngx_chain_s *next; } ngx_chain_t;
struct ngx_file_s { ngx_fd_t fd; ngx_str_t name; off_t offset; };
typedef struct { off_t size; int regular; } ngx_file_info_t;
typedef struct { ngx_file_t file; off_t offset; } ngx_temp_file_t;
typedef struct { ngx_temp_file_t *temp_file; ngx_chain_t *bufs; } ngx_http_request_body_t;

typedef struct {
    void *sockaddr, *local_sockaddr, *log; ngx_str_t addr_text;
} ngx_connection_t;

typedef struct {
    ngx_http_request_t *r;
    Transaction *modsec_transaction;
    unsigned waiting_more_body:1;
    unsigned body_requested:1;
    unsigned request_body_error:1;
    unsigned intervention_triggered:1;
    unsigned request_body_processed:1;
    unsigned logged:1, intervention_redirect:1, request_headers_processed:1;
    unsigned log_interventions_only:1, access_fallback:1;
    unsigned intervention_named:1;
    void *rules_origin;
    ngx_int_t intervention_status;
} ngx_http_modsecurity_ctx_t;

typedef struct {
    int enable, enable_in_location; void *rules_origin;
} ngx_http_modsecurity_conf_t;
typedef struct { int satisfy; } ngx_http_core_loc_conf_t;

struct ngx_http_request_s {
    ngx_pool_t *pool; ngx_connection_t *connection; ngx_http_request_t *main;
    int count, http_version, http_major, http_minor, header_sent, error_page;
    int post_action, internal, discard_body, expect_tested, keepalive;
    int lingering_close, filter_finalize;
    int reading_body;
    ngx_uint_t method;
    u_char *request_start, *request_end, *method_end;
    ngx_str_t request_line;
    ngx_str_t http_protocol, unparsed_uri, method_name;
    struct {
        ngx_list_t headers;
        ngx_table_elt_t *transfer_encoding, *content_length, *range, *if_range;
        off_t content_length_n; int chunked;
    } headers_in;
    ngx_http_request_body_t *request_body;
    unsigned request_body_in_single_buf:1, request_body_in_persistent_file:1;
    unsigned request_body_in_file_only:1, request_body_in_clean_file:1;
    void (*write_event_handler)(ngx_http_request_t *);
    ngx_http_modsecurity_ctx_t *ctx;
    ngx_http_modsecurity_conf_t *conf;
    ngx_http_core_loc_conf_t *core;
};

enum { ngx_http_modsecurity_module = 1, ngx_http_core_module = 2 };

#define NGX_OK 0
#define NGX_ERROR (-1)
#define NGX_AGAIN (-2)
#define NGX_DONE (-4)
#define NGX_DECLINED (-5)
#define NGX_HTTP_SPECIAL_RESPONSE 300
#define NGX_HTTP_INTERNAL_SERVER_ERROR 500
#define NGX_HTTP_SATISFY_ALL 0
#define NGX_HTTP_SATISFY_ANY 1
#define NGX_HTTP_VERSION_9 9
#define NGX_HTTP_VERSION_10 1000
#define NGX_HTTP_VERSION_11 1001
#define NGX_HTTP_VERSION_20 2000
#define NGX_SOCKADDR_STRLEN 64
#define NGX_LOG_ERR 4
#define NGX_LOG_WARN 5
#define NGX_LOG_ALERT 2
#define NGX_LOG_INFO 7
#define NGX_LOG_DEBUG_HTTP 0x100
#define ngx_log_debug0(level, log, err, fmt) ((void) (log))
#define ngx_log_debug1(level, log, err, fmt, arg) ((void) (log))
#define ngx_read_file_n "pread()"
#define ngx_min(a, b) ((a) < (b) ? (a) : (b))
#define ngx_memzero(buf, n) (void) memset(buf, 0, n)
#define ngx_string(str) { sizeof(str) - 1, (u_char *) str }
#define ngx_strncmp(s1, s2, n) strncmp((const char *) (s1), (const char *) (s2), n)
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
#define NGX_INVALID_FILE (-1)
#define NGX_FILE_ERROR (-1)
#define ngx_errno 0
#define ngx_fd_info_n "fstat()"
#define ngx_is_file(fi) ((fi)->regular)
#define ngx_file_size(fi) ((fi)->size)
#define ngx_buf_in_memory(b) ((b)->temporary || (b)->memory || (b)->mmap)
#define ngx_buf_special(b) \
    (((b)->flush || (b)->last_buf || (b)->sync) \
     && !ngx_buf_in_memory(b) && !(b)->in_file)
#define ngx_http_get_module_loc_conf(r, module) \
    ((module) == ngx_http_core_module ? (void *) (r)->core : (void *) (r)->conf)

#define CHECK(condition) do { if (!(condition)) { \
    fprintf(stderr, "line %d: %s\n", __LINE__, #condition); exit(1); \
} } while (0)

#define FILE_FD 7
#define CHUNK 65536

/* libModSecurity: the body it keeps, its limit and the intervention it holds */
static u_char kept[3 * CHUNK + 16];
static size_t kept_len, limit;
static int reject_limit, pending_status, forced_append_result, forced_append_at;
static int append_calls, p2_calls, p2_status, interventions_after_p2;
static int interventions_before_p2, finalized_status;

/* NGINX: the temporary file, its descriptor and the request pool */
static u_char disk[3 * CHUNK + 16], scratch[CHUNK];
static off_t disk_size;
static int fd_info_calls, fd_info_fails, not_regular, shrink_after_final_read;
static int read_calls, fail_read_at, short_read_at, final_read_completed;
static size_t largest_read;
static int alloc_calls, fail_alloc, freed, error_logs;
static int flushed_variables;

static ngx_http_modsecurity_ctx_t context;
static Transaction transaction;

static void ngx_log_error(int level, void *log, int err, const char *fmt, ...)
{
    (void) level; (void) log; (void) err; (void) fmt;
    ++error_logs;
}

static void ngx_http_core_run_phases(ngx_http_request_t *r) { (void) r; }
static void ngx_http_modsecurity_flush_body_variables(ngx_http_request_t *r)
{
    (void) r; ++flushed_variables;
}
static ngx_int_t ngx_http_modsecurity_log_handler(ngx_http_request_t *r)
{
    (void) r; return NGX_OK;
}
static u_char *ngx_strlchr(u_char *p, u_char *last, u_char c)
{
    for (; p < last; p++) if (*p == c) return p;
    return NULL;
}
static void ngx_http_finalize_request(ngx_http_request_t *r, ngx_int_t rc)
{
    (void) r; finalized_status = (int) rc;
}
void ngx_http_modsecurity_request_read(ngx_http_request_t *r) { (void) r; }

static ngx_http_modsecurity_ctx_t *ngx_http_modsecurity_get_module_ctx(ngx_http_request_t *r)
{
    return r->ctx;
}
static ngx_http_modsecurity_ctx_t *ngx_http_modsecurity_create_ctx(ngx_http_request_t *r)
{
    memset(&context, 0, sizeof(context));
    context.modsec_transaction = &transaction;
    context.r = r;
    context.rules_origin = r->conf->rules_origin;
    r->ctx = &context;
    return &context;
}
static char *ngx_str_to_char(ngx_str_t a, ngx_pool_t *p)
{
    static char copy[64];
    (void) p;
    if (a.len == 0) return NULL;
    memcpy(copy, a.data, a.len); copy[a.len] = '\0';
    return copy;
}
static int ngx_inet_get_port(void *sa) { (void) sa; return 80; }
static ngx_int_t ngx_connection_local_sockaddr(ngx_connection_t *c, ngx_str_t *s, ngx_uint_t port)
{
    (void) c; (void) port; s->data = (u_char *) "127.0.0.1"; s->len = 9;
    return NGX_OK;
}
static ngx_pool_t *ngx_http_modsecurity_pcre_malloc_init(ngx_pool_t *p) { return p; }
static void ngx_http_modsecurity_pcre_malloc_done(ngx_pool_t *p) { (void) p; }
static ngx_int_t ngx_http_read_client_request_body(ngx_http_request_t *r,
    void (*post_handler)(ngx_http_request_t *))
{
    (void) r; (void) post_handler; return NGX_OK;
}

static int msc_process_connection(Transaction *t, const char *ca, int cp, const char *sa, int sp)
{
    (void) t; (void) ca; (void) cp; (void) sa; (void) sp; return 1;
}
static int msc_process_uri(Transaction *t, const char *uri, const char *m, const char *v)
{
    (void) t; (void) uri; (void) m; (void) v; return 1;
}
static int msc_add_n_request_header(Transaction *t, const u_char *k, size_t kl,
    const u_char *v, size_t vl)
{
    (void) t; (void) k; (void) kl; (void) v; (void) vl; return 1;
}
static int msc_process_request_headers(Transaction *t) { (void) t; return 1; }
static int msc_update_status_code(Transaction *t, int status)
{
    (void) t; (void) status; return 1;
}

/* Transaction::appendRequestBody(), with a test hook for undefined results */
static int msc_append_request_body(Transaction *t, const u_char *data, size_t len)
{
    (void) t;
    ++append_calls;
    if (forced_append_at == append_calls) return forced_append_result;
    if (limit > 0 && kept_len + len > limit) {
        if (!reject_limit) {
            memcpy(kept + kept_len, data, limit - kept_len);
            kept_len = limit;
            return 0;
        }
        pending_status = 403;
        return 1;
    }
    CHECK(kept_len + len <= sizeof(kept));
    memcpy(kept + kept_len, data, len);
    kept_len += len;
    return 1;
}

/*
 * The first phase 2 rule matches "BAD" and can replace a pending Reject.
 * RulesSet::evaluate() checks for disruption only after evaluating a rule.
 */
static int msc_process_request_body(Transaction *t)
{
    size_t i;
    (void) t;
    ++p2_calls;
    if (p2_status != 0) {
        for (i = 0; i + 3 <= kept_len; i++) {
            if (memcmp(kept + i, "BAD", 3) == 0) { pending_status = p2_status; break; }
        }
    }
    return 1;
}

/* reads, and so clears, the intervention the transaction holds */
static int ngx_http_modsecurity_process_intervention(Transaction *t,
    ngx_http_request_t *r, ngx_int_t early_log)
{
    int status = pending_status;
    (void) t; (void) r; (void) early_log;
    if (p2_calls > 0) ++interventions_after_p2;
    else if (append_calls > 0 && status > 0) ++interventions_before_p2;
    pending_status = 0;
    if (status > 0) {
        r->ctx->intervention_triggered = 1;
        r->ctx->intervention_status = status;
    }
    return status;
}

static int ngx_fd_info(ngx_fd_t fd, ngx_file_info_t *fi)
{
    ++fd_info_calls;
    if (fd != FILE_FD || fd_info_fails) return NGX_FILE_ERROR;
    fi->size = disk_size
               - (shrink_after_final_read && final_read_completed ? 1 : 0);
    fi->regular = !not_regular;
    return 0;
}

/* ngx_read_file(), which advances file->offset like the real one */
static ssize_t ngx_read_file(ngx_file_t *file, u_char *buf, size_t size, off_t offset)
{
    size_t n = size;
    CHECK(file->fd == FILE_FD && buf == scratch && size <= CHUNK && offset >= 0);
    ++read_calls;
    if (size > largest_read) largest_read = size;
    if (fail_read_at == read_calls) return NGX_ERROR;
    if (short_read_at == read_calls) n = size - 1;
    if ((off_t) n > disk_size - offset) n = (size_t) (disk_size - offset);
    memcpy(buf, disk + offset, n);
    file->offset += (off_t) n;
    /* Only the metadata check after the last read observes the shrink. */
    if (shrink_after_final_read && offset + (off_t) n == disk_size) {
        final_read_completed = 1;
    }
    return (ssize_t) n;
}

/* a failed allocation is logged by ngx_alloc() */
static void *ngx_palloc(ngx_pool_t *pool, size_t size)
{
    (void) pool;
    ++alloc_calls;
    CHECK(size == CHUNK);
    if (fail_alloc) { ++error_logs; return NULL; }
    return scratch;
}
static ngx_int_t ngx_pfree(ngx_pool_t *pool, void *p)
{
    (void) pool;
    CHECK(p == scratch);
    ++freed;
    return NGX_OK;
}
"""


CASES = r"""
enum { MEMORY, FILE_BODY, NO_BODY };

static ngx_pool_t pool;
static ngx_connection_t connection;
static ngx_http_modsecurity_conf_t conf = {1, 0, NULL};
static ngx_http_core_loc_conf_t core = {NGX_HTTP_SATISFY_ALL};
static ngx_http_request_body_t body;
static ngx_temp_file_t temp_file;
static ngx_http_request_t request;
static ngx_buf_t buffers[4];
static ngx_chain_t chain[4];

static void fill_disk(off_t size)
{
    off_t i;
    CHECK((size_t) size <= sizeof(disk));
    for (i = 0; i < size; i++) disk[i] = (u_char) ('a' + i % 26);
    disk_size = size;
}

static void setup(int kind, off_t size)
{
    request.pool = &pool; request.connection = &connection; request.main = &request;
    request.conf = &conf; request.core = &core;
    request.http_version = NGX_HTTP_VERSION_11;
    request.unparsed_uri.data = (u_char *) "/"; request.unparsed_uri.len = 1;
    request.method_name.data = (u_char *) "POST"; request.method_name.len = 4;
    connection.addr_text.data = (u_char *) "127.0.0.1"; connection.addr_text.len = 9;
    fill_disk(size);
    if (kind == NO_BODY) return;
    request.request_body = &body;
    if (kind == FILE_BODY) {
        temp_file.file.fd = FILE_FD;
        temp_file.file.name.data = (u_char *) "body"; temp_file.file.name.len = 4;
        temp_file.file.offset = size;
        temp_file.offset = size;
        body.temp_file = &temp_file;
        buffers[0].in_file = 1;
        buffers[0].file = &temp_file.file;
        buffers[0].file_last = size;
        chain[0].buf = &buffers[0];
        body.bufs = &chain[0];
    }
}

/* the body in memory as one data buffer per piece and a last_buf marker */
static void memory_body(const char *first, const char *second, const char *third)
{
    int n = 0;
    const char *piece[3] = {first, second, third};
    int i;
    for (i = 0; i < 3; i++) {
        if (piece[i] == NULL) continue;
        buffers[n].pos = (u_char *) piece[i];
        buffers[n].last = (u_char *) piece[i] + strlen(piece[i]);
        buffers[n].temporary = 1;
        n++;
    }
    buffers[n].last_buf = 1;
    for (i = 0; i <= n; i++) {
        chain[i].buf = &buffers[i];
        chain[i].next = i < n ? &chain[i + 1] : NULL;
    }
    body.bufs = &chain[0];
}

static ngx_int_t run(void) { return ngx_http_modsecurity_access_handler(&request); }

/* the body was inspected: P2 ran once, after the whole body was appended */
static void inspected(ngx_int_t rc, ngx_int_t expected)
{
    CHECK(rc == expected);
    CHECK(p2_calls == 1 && context.request_body_processed);
    CHECK(!context.request_body_error);
    CHECK(interventions_before_p2 == 0 && interventions_after_p2 == 1);
    CHECK(context.intervention_status ==
          (expected == NGX_DECLINED ? 0
           : expected == NGX_DONE ? finalized_status : expected));
}

/* Reject stops feeding the body and cannot be replaced by a phase 2 rule. */
static void rejected(ngx_int_t rc, ngx_int_t expected)
{
    CHECK(rc == expected);
    CHECK(context.intervention_triggered && !context.request_body_processed);
    CHECK(!context.request_body_error && p2_calls == 0);
    CHECK(interventions_before_p2 == 1 && interventions_after_p2 == 0);
    CHECK(pending_status == 0);
    CHECK(context.intervention_status == 403);
}

/* a technical failure: 500, P2 never runs, and the failure sticks */
static void failed(ngx_int_t rc)
{
    CHECK(rc == NGX_HTTP_INTERNAL_SERVER_ERROR);
    CHECK(context.request_body_error && !context.request_body_processed);
    CHECK(p2_calls == 0 && interventions_before_p2 == 0 && error_logs > 0);
    CHECK(context.intervention_status == NGX_HTTP_INTERNAL_SERVER_ERROR);
}

/* NGINX's view of the file is unchanged, and the scratch buffer is freed */
static void file_untouched(off_t size)
{
    CHECK(body.temp_file == &temp_file && body.bufs == &chain[0]);
    CHECK(buffers[0].file == &temp_file.file && buffers[0].file_pos == 0);
    CHECK(buffers[0].file_last == size);
    CHECK(temp_file.offset == size && temp_file.file.offset == size);
    CHECK(freed == alloc_calls);
}

/* Check re-entry after all first-pass buffer/descriptor assertions. */
static void verify_repeated_access(void)
{
    int appends = append_calls, reads = read_calls, phases = p2_calls;
    int flushes = flushed_variables, finalized = finalized_status;
    unsigned processed = context.request_body_processed;
    unsigned error = context.request_body_error;
    unsigned triggered = context.intervention_triggered;
    ngx_int_t status = context.intervention_status;
    ngx_chain_t *bufs = body.bufs;
    ngx_temp_file_t *file = body.temp_file;
    off_t offset = temp_file.file.offset;
    off_t written = temp_file.offset;

    CHECK(run() == (error ? NGX_HTTP_INTERNAL_SERVER_ERROR : NGX_DECLINED));
    CHECK(append_calls == appends && read_calls == reads && p2_calls == phases);
    CHECK(context.request_body_processed == processed);
    CHECK(context.request_body_error == error);
    CHECK(context.intervention_triggered == triggered);
    CHECK(context.intervention_status == status && finalized_status == finalized);
    CHECK(temp_file.file.offset == offset && temp_file.offset == written);

    if (status > 0) {
        CHECK(body.bufs == NULL && body.temp_file == NULL);
        CHECK(request.headers_in.content_length == NULL);
        CHECK(request.headers_in.content_length_n == 0 && !request.headers_in.chunked);
        CHECK(flushed_variables == flushes + 1);
    } else {
        CHECK(body.bufs == bufs && body.temp_file == file);
        CHECK(flushed_variables == flushes);
    }
}

int main(int argc, char **argv)
{
    const char *name;
    int parameter;

    CHECK(argc == 3);
    name = argv[1];
    parameter = atoi(argv[2]);

    if (strcmp(name, "memory") == 0) {
        setup(MEMORY, 0); memory_body("GOOD ", "BODY", NULL);
        inspected(run(), NGX_DECLINED);
        CHECK(append_calls == 2 && kept_len == 9 && memcmp(kept, "GOOD BODY", 9) == 0);

    } else if (strcmp(name, "memory-deny") == 0) {
        setup(MEMORY, 0); memory_body("VERY ", "BAD BODY", NULL); p2_status = 418;
        inspected(run(), 418);

    } else if (strcmp(name, "memory-invalid") == 0) {
        setup(MEMORY, 0); memory_body("GOOD", NULL, NULL);
        if (parameter == 0) chain[0].buf = NULL;
        if (parameter == 1) { buffers[0].pos += 2; buffers[0].last = buffers[0].pos - 1; }
        if (parameter == 2) buffers[0].pos = NULL;
        failed(run());
        CHECK(append_calls == 0);

    } else if (strcmp(name, "append-result") == 0) {
        setup(parameter < 10 ? MEMORY : FILE_BODY, 3 * CHUNK);
        if (parameter < 10) memory_body("GOOD ", "BODY", NULL);
        forced_append_at = 2; forced_append_result = parameter % 10 - 1;
        if (forced_append_result == 0 || forced_append_result == 1) {
            inspected(run(), NGX_DECLINED);
        } else {
            failed(run());
            CHECK(append_calls == 2);
        }
        if (parameter >= 10) file_untouched(3 * CHUNK);

    } else if (strcmp(name, "partial") == 0) {
        /* the kept prefix is inspected, the rest is not, no error */
        setup(parameter ? FILE_BODY : MEMORY, 2 * CHUNK + 10);
        if (!parameter) memory_body("0123456789", "BAD BODY", NULL);
        limit = parameter ? CHUNK + 5 : 10; p2_status = 418;
        if (parameter) memcpy(disk + CHUNK + 5, "BAD", 3);
        inspected(run(), NGX_DECLINED);
        CHECK(kept_len == limit);
        if (parameter) {
            CHECK(memcmp(kept, disk, limit) == 0);
            file_untouched(2 * CHUNK + 10);
        }

    } else if (strcmp(name, "partial-deny") == 0) {
        setup(parameter ? FILE_BODY : MEMORY, 2 * CHUNK + 10);
        if (!parameter) memory_body("01BAD6789", "tail", NULL);
        limit = parameter ? CHUNK + 5 : 10; p2_status = 418;
        if (parameter) memcpy(disk + CHUNK, "BAD", 3);
        inspected(run(), 418);

    } else if (strcmp(name, "reject") == 0) {
        /* A later small chunk would fit after a discarded oversized chunk. */
        ngx_int_t rc;
        setup(parameter ? FILE_BODY : MEMORY, 3 * CHUNK + 1);
        if (!parameter) memory_body("0123456789", "abcdef", "Z");
        limit = parameter ? CHUNK + 7232 : 12; reject_limit = 1;
        disk[3 * CHUNK] = 'Z';
        rc = run();
        CHECK(kept_len == (parameter ? CHUNK : 10));
        CHECK(memcmp(kept, parameter ? disk : (u_char *) "0123456789", kept_len) == 0);
        CHECK(append_calls == 2);
        rejected(rc, 403);
        if (parameter) {
            CHECK(read_calls == 2);
            file_untouched(3 * CHUNK + 1);
        }

    } else if (strcmp(name, "reject-redirect") == 0) {
        int in_file = parameter % 2, satisfy_any = parameter / 2;
        ngx_int_t rc;
        setup(in_file ? FILE_BODY : MEMORY, 3 * CHUNK + 1);
        if (!in_file) memory_body("BAD BODY", "overflow", "Z");
        else memcpy(disk, "BAD", 3);
        limit = in_file ? CHUNK + 7232 : 10; reject_limit = 1; p2_status = 302;
        core.satisfy = satisfy_any ? NGX_HTTP_SATISFY_ANY : NGX_HTTP_SATISFY_ALL;
        rc = run();
        CHECK(finalized_status == (satisfy_any ? 403 : 0));
        rejected(rc, satisfy_any ? NGX_DONE : 403);
        CHECK(append_calls == 2);
        if (in_file) {
            CHECK(read_calls == 2);
            file_untouched(3 * CHUNK + 1);
        }

    } else if (strcmp(name, "reject-satisfy-any") == 0) {
        setup(parameter ? FILE_BODY : MEMORY, 2 * CHUNK);
        if (!parameter) memory_body("BAD BODY", "tail", NULL);
        limit = 2; reject_limit = 1; core.satisfy = NGX_HTTP_SATISFY_ANY;
        rejected(run(), NGX_DONE);
        CHECK(finalized_status == 403 && append_calls == 1 && kept_len == 0);
        if (parameter) {
            CHECK(read_calls == 1);
            file_untouched(2 * CHUNK);
        }

    } else if (strcmp(name, "redirect") == 0) {
        int in_file = parameter % 2, satisfy_any = parameter / 2;
        setup(in_file ? FILE_BODY : MEMORY, CHUNK + 10);
        if (!in_file) memory_body("BAD ", "BODY", NULL);
        else memcpy(disk, "BAD", 3);
        limit = in_file ? CHUNK + 7232 : 10; reject_limit = 1; p2_status = 302;
        core.satisfy = satisfy_any ? NGX_HTTP_SATISFY_ANY : NGX_HTTP_SATISFY_ALL;
        inspected(run(), satisfy_any ? NGX_DONE : 302);
        CHECK(finalized_status == (satisfy_any ? 302 : 0));
        if (in_file) file_untouched(CHUNK + 10);

    } else if (strcmp(name, "file") == 0) {
        /* bounded reads at increasing offsets: the engine gets the file */
        off_t size = (off_t) parameter;
        setup(FILE_BODY, size);
        inspected(run(), NGX_DECLINED);
        CHECK(kept_len == (size_t) size && memcmp(kept, disk, kept_len) == 0);
        CHECK(read_calls == (int) ((size + CHUNK - 1) / CHUNK));
        CHECK(append_calls == read_calls && largest_read <= CHUNK);
        CHECK(fd_info_calls == (size > 0 ? 2 : 1));
        CHECK(alloc_calls == (size > 0 ? 1 : 0));
        file_untouched(size);

    } else if (strcmp(name, "file-range") == 0) {
        off_t first = parameter ? CHUNK + 3 : 0;
        off_t last = 2 * CHUNK + 7;
        setup(FILE_BODY, 3 * CHUNK);
        buffers[0].file_pos = first;
        buffers[0].file_last = last;
        inspected(run(), NGX_DECLINED);
        CHECK(kept_len == (size_t) (last - first));
        CHECK(memcmp(kept, disk + first, kept_len) == 0);
        CHECK(buffers[0].file_pos == first && buffers[0].file_last == last);
        CHECK(temp_file.file.offset == 3 * CHUNK && freed == 1);
        CHECK(fd_info_calls == 2 && largest_read <= CHUNK);

    } else if (strcmp(name, "file-tail") == 0) {
        setup(FILE_BODY, CHUNK);
        memset(buffers, 0, sizeof(buffers));
        memory_body("TAIL", NULL, NULL);
        inspected(run(), NGX_DECLINED);
        CHECK(kept_len == CHUNK + 4);
        CHECK(memcmp(kept, disk, CHUNK) == 0);
        CHECK(memcmp(kept + CHUNK, "TAIL", 4) == 0);
        CHECK(temp_file.file.offset == CHUNK && temp_file.offset == CHUNK);
        CHECK(append_calls == 2 && read_calls == 1 && freed == 1);

    } else if (strcmp(name, "no-body") == 0) {
        setup(parameter ? MEMORY : NO_BODY, 0);
        inspected(run(), NGX_DECLINED);
        CHECK(append_calls == 0);

    } else if (strcmp(name, "file-error") == 0) {
        setup(FILE_BODY, 3 * CHUNK);
        switch (parameter) {
        case 0: temp_file.file.fd = NGX_INVALID_FILE; break;
        case 1: buffers[0].file_last = -1; break;
        case 2: fd_info_fails = 1; break;
        case 3: not_regular = 1; break;
        case 4: disk_size = 3 * CHUNK - 1; break;
        case 5: short_read_at = 2; break;
        case 6: fail_read_at = 3; break;
        case 7: shrink_after_final_read = 1; break;
        case 8: fail_alloc = 1; break;
        default: return 2;
        }
        failed(run());
        CHECK(alloc_calls == (parameter >= 5 ? 1 : 0));
        CHECK(freed == (parameter >= 5 && parameter != 8 ? 1 : 0));
        if (parameter >= 5) CHECK(temp_file.file.offset == 3 * CHUNK);
        if (parameter == 5 || parameter == 6) CHECK(append_calls == read_calls - 1);
        if (parameter == 7) {
            CHECK(final_read_completed && read_calls == 3);
            CHECK(append_calls == 3 && fd_info_calls == 2);
        }

    } else {
        return 2;
    }

    verify_repeated_access();
    return 0;
}
"""


def program(access: str) -> str:
    # the production chunk size: the doubles fail on reads above CHUNK
    chunk = re.search(r"^#define NGX_HTTP_MODSECURITY_FILE_READ_SIZE .*$",
                      access, re.MULTILINE)
    if chunk is None:
        raise AssertionError("NGX_HTTP_MODSECURITY_FILE_READ_SIZE not found")
    helpers = "\n" + chunk.group(0) + "\n"
    for result, name in (
        ("static ngx_str_t", "ngx_http_modsecurity_method_name"),
        ("static ngx_int_t", "ngx_http_modsecurity_access_intervention"),
        ("static ngx_uint_t", "ngx_http_modsecurity_request_line_rejected"),
        ("static ngx_uint_t", "ngx_http_modsecurity_body_refused"),
        ("static int", "ngx_http_modsecurity_access_process_intervention"),
        ("static ngx_int_t", "ngx_http_modsecurity_append_request_chunk"),
        ("static ngx_int_t", "ngx_http_modsecurity_check_request_body_file"),
        ("static ngx_int_t", "ngx_http_modsecurity_read_request_body_chunk"),
        ("static ngx_int_t", "ngx_http_modsecurity_append_request_body_file"),
        ("static ngx_int_t", "ngx_http_modsecurity_internal_error"),
        ("static ngx_int_t", "ngx_http_modsecurity_request_phase_failed"),
        ("static ngx_uint_t", "ngx_http_modsecurity_rules_changed"),
        ("static ngx_int_t", "ngx_http_modsecurity_intervention_rc"),
        ("static ngx_int_t", "ngx_http_modsecurity_buffer_intervention"),
        ("static void", "ngx_http_modsecurity_drop_unread_body"),
        ("static ngx_uint_t", "ngx_http_modsecurity_off_in_location"),
        ("static ngx_int_t", "ngx_http_modsecurity_served_again"),
        ("static ngx_int_t", "ngx_http_modsecurity_request_phases"),
        ("ngx_int_t", "ngx_http_modsecurity_access_handler"),
    ):
        helpers += "\n" + result + "\n" + function_definition(access, name) + "\n"
    return PREAMBLE + helpers + CASES


class RequestBodyRuntimeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        access = (ROOT / "src/ngx_http_modsecurity_access.c").read_text(encoding="utf-8")
        cls.binary = build_program(cls, program(access), "request_body")

    def case(self, name: str, parameter: int = 0) -> None:
        result = subprocess.run(
            [str(self.binary), name, str(parameter)],
            capture_output=True, text=True, check=False, timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_memory_body_is_appended_whole_before_the_request_body_phase(self):
        self.case("memory")

    def test_memory_body_rule_decision_is_enforced(self):
        self.case("memory-deny")

    def test_invalid_memory_buffers_fail_closed(self):
        for invalid in range(3):
            with self.subTest(invalid=invalid):
                self.case("memory-invalid", invalid)

    def test_append_results_other_than_zero_and_one_fail_closed(self):
        # memory (0..3) and file (10..13) bodies, results -1, 0, 1 and 2
        for parameter in (0, 1, 2, 3, 10, 11, 12, 13):
            with self.subTest(parameter=parameter):
                self.case("append-result", parameter)

    def test_process_partial_is_not_a_failure(self):
        for in_file in (0, 1):
            with self.subTest(in_file=in_file):
                self.case("partial", in_file)
                self.case("partial-deny", in_file)

    def test_reject_stops_appending_before_a_later_small_chunk(self):
        for in_file in (0, 1):
            with self.subTest(in_file=in_file):
                self.case("reject", in_file)

    def test_reject_is_not_replaced_by_a_phase_two_redirect(self):
        # Memory and file bodies, with satisfy all and satisfy any.
        for parameter in range(4):
            with self.subTest(parameter=parameter):
                self.case("reject-redirect", parameter)

    def test_reject_at_the_first_chunk_is_enforced_under_satisfy_any(self):
        for in_file in (0, 1):
            with self.subTest(in_file=in_file):
                self.case("reject-satisfy-any", in_file)

    def test_phase_two_redirect_still_runs_below_the_reject_limit(self):
        for parameter in range(4):
            with self.subTest(parameter=parameter):
                self.case("redirect", parameter)

    def test_file_is_read_in_bounded_chunks(self):
        for size in (0, 1, 65535, 65536, 65537, 131072, 3 * 65536 + 1):
            with self.subTest(size=size):
                self.case("file", size)

    def test_missing_and_empty_bodies_still_run_the_request_body_phase(self):
        for in_memory in (0, 1):
            with self.subTest(in_memory=in_memory):
                self.case("no-body", in_memory)

    def test_file_buffer_ranges_preserve_the_file_and_inspect_only_the_range(self):
        for start_after_zero in (0, 1):
            with self.subTest(start_after_zero=start_after_zero):
                self.case("file-range", start_after_zero)

    def test_spilled_file_prefix_precedes_the_remaining_memory_body(self):
        self.case("file-tail")

    def test_file_errors_fail_closed(self):
        for failure in range(9):
            with self.subTest(failure=failure):
                self.case("file-error", failure)


if __name__ == "__main__":
    unittest.main()

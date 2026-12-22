"""Check ngx_http_modsecurity_process_intervention() against msc_intervention().

msc_intervention() returns the C++ bool of Transaction::intervention(), so 0
or 1, and writes to the structure only when it returns 1. "url" and "log"
are strdup() copies the caller frees. Up to libModSecurity 3.0.12 it returns
the "disruptive" field it was given and writes "url" and "log" only when the
rule set them.

The function and ngx_http_modsecurity_get_module_ctx() are compiled from
src/ with NGINX and libModSecurity doubles, with and without
MODSECURITY_SANITY_CHECKS. The nginx-tests suites cover the module in NGINX.

The double allocates "url" and "log" with malloc() and counts what is not
freed, so a leak, a double free or a free of another pointer fails a case. The
cases also run built with AddressSanitizer and UndefinedBehaviorSanitizer when
the compiler supports them, which catches a Location header that still points
at the freed "url". Set INTERVENTION_RUNNER to run the plain builds under a
tool, for example INTERVENTION_RUNNER="valgrind --error-exitcode=99
--leak-check=full".

Run from the repository root with Python 3 and GCC, Clang or MSVC (CC=cl):

    CC=gcc python3 -m unittest discover -s tests -p 'test_native_intervention_runtime.py' -v
"""

from __future__ import annotations

import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest

from runtime_harness import MSVC_NGINX_WARNINGS, find_compiler, function_definition

ROOT = Path(__file__).resolve().parents[1]
MODULE = ROOT / "src" / "ngx_http_modsecurity_module.c"


PREAMBLE = r"""
#ifdef _MSC_VER
#define _CRT_SECURE_NO_WARNINGS
#endif
#include <limits.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* As nginx.h and modsecurity.h define them in a current build, so that the
 * function is compiled with the same conditional code as there. */
#define nginx_version 1030000
#define MODSECURITY_VERSION_NUM 30140100
#define MODSECURITY_CHECK_VERSION(a) (MODSECURITY_VERSION_NUM <= a)
#define dd(...) ((void)0)

typedef unsigned char u_char;
typedef intptr_t ngx_int_t;
typedef uintptr_t ngx_uint_t;
typedef struct { size_t len; u_char *data; } ngx_str_t;
typedef struct ngx_table_elt_s ngx_table_elt_t;
struct ngx_table_elt_s {
    ngx_uint_t hash;
    ngx_str_t key, value;
    u_char *lowcase_key;
    ngx_table_elt_t *next;
};
typedef struct { ngx_table_elt_t elts[4]; ngx_uint_t nelts; } ngx_list_t;
typedef struct ngx_pool_cleanup_s {
    void (*handler)(void *);
    void *data;
    struct ngx_pool_cleanup_s *next;
} ngx_pool_cleanup_t;
typedef struct {
    ngx_pool_cleanup_t *cleanup;
    u_char storage[1024];
    size_t used;
} ngx_pool_t;
typedef struct { int unused; } ngx_log_t;
typedef struct { ngx_log_t *log; } ngx_connection_t;
typedef struct { int unused; } Transaction;
/* The layout of libModSecurity's headers/modsecurity/intervention.h */
typedef struct {
    int status;
    int pause;
    char *url;
    char *log;
    int disruptive;
} ModSecurityIntervention;
typedef struct ngx_http_request_s ngx_http_request_t;
/* A copy of ngx_http_modsecurity_ctx_t in src/ngx_http_modsecurity_common.h
 * (without the sanity check headers): the function is compiled against it,
 * so add a field here when the function starts to use a new one. */
typedef struct {
    ngx_http_request_t *r;
    Transaction *modsec_transaction;
    ModSecurityIntervention *delayed_intervention;
    unsigned waiting_more_body:1;
    unsigned body_requested:1;
    unsigned processed:1;
    unsigned logged:1;
    unsigned intervention_triggered:1;
    unsigned request_body_processed:1;
    unsigned intervention_redirect:1;
    unsigned request_headers_processed:1;
    unsigned log_interventions_only:1;
    unsigned response_body_processed:1;
    ngx_int_t intervention_status;
} ngx_http_modsecurity_ctx_t;
typedef struct { ngx_int_t use_error_log; ngx_uint_t phase4_mode; } ngx_http_modsecurity_conf_t;
struct ngx_http_request_s {
    ngx_pool_t *pool;
    ngx_connection_t *connection;
    ngx_http_request_t *main;
    ngx_http_modsecurity_ctx_t *ctx;
    ngx_http_modsecurity_conf_t *conf;
    unsigned header_sent:1;
    unsigned error_page:1;
    unsigned post_action:1;
    struct { ngx_list_t headers; ngx_table_elt_t *location; } headers_out;
};

#define NGX_OK 0
#define NGX_ERROR (-1)
#define NGX_LOG_ERR 4
#define NGX_HTTP_INTERNAL_SERVER_ERROR 500
#define NGX_HTTP_MODSECURITY_PHASE4_OFF 0
#define NGX_HTTP_MODSECURITY_PHASE4_SAFE 1
#define NGX_HTTP_MODSECURITY_PHASE4_STRICT 2
#define ngx_inline inline
#define ngx_http_modsecurity_module 0
#define ngx_http_get_module_ctx(r, module) ((r)->ctx)
#define ngx_http_get_module_loc_conf(r, module) ((r)->conf)
#define ngx_memzero(buf, n) (void) memset(buf, 0, n)
#define ngx_memcpy(dst, src, n) (void) memcpy(dst, src, n)
#define ngx_strlen(s) strlen((const char *) (s))
#define ngx_str_set(str, text) \
    (str)->len = sizeof(text) - 1; (str)->data = (u_char *) text
static int clear_calls;
#define ngx_http_clear_location(r) \
    ++clear_calls; \
    if ((r)->headers_out.location) { \
        (r)->headers_out.location->hash = 0; \
        (r)->headers_out.location = NULL; \
    }

/* libModSecurity double, see Transaction::intervention() */
#define NO_OVERRIDE INT_MIN
static int lib_pending, lib_status = 403, lib_legacy;
static int lib_return = NO_OVERRIDE, lib_disruptive = 1;
static const char *lib_url;
static const char *lib_log = "native intervention message";
static Transaction *expected_transaction;
static int native_calls, native_initialized;
static uintptr_t native_url, native_log;
/* Live copies, stored inverted so that leak checkers do not see them. */
static uintptr_t live[8];
static int live_count, free_calls, bad_free;

static char *native_strdup(const char *s)
{
    char *copy = malloc(strlen(s) + 1);
    if (copy == NULL || live_count == 8) abort();
    strcpy(copy, s);
    live[live_count++] = ~(uintptr_t) copy;
    return copy;
}
static void tracked_free(void *p)
{
    int i;
    for (i = 0; i < live_count; ++i) {
        if (live[i] == ~(uintptr_t) p) {
            live[i] = live[--live_count];
            ++free_calls;
            free(p);
            return;
        }
    }
    ++bad_free;
}
#define free(p) tracked_free(p)

static int msc_intervention(Transaction *transaction, ModSecurityIntervention *it)
{
    int disruptive = lib_pending;
    ++native_calls;
    if (transaction != expected_transaction) abort();
    native_initialized = it->status == 200 && it->pause == 0 &&
        it->url == NULL && it->log == NULL && it->disruptive == 0;
    if (lib_pending) {
        if (lib_url != NULL) it->url = native_strdup(lib_url);
        else if (!lib_legacy) it->url = NULL;
        it->disruptive = lib_disruptive;
        it->status = lib_status;
        if (lib_log != NULL) it->log = native_strdup(lib_log);
        else if (!lib_legacy) it->log = NULL;
        native_url = (uintptr_t) it->url;
        native_log = (uintptr_t) it->log;
        lib_pending = 0;
    }
    if (lib_return != NO_OVERRIDE) return lib_return;
    return lib_legacy ? it->disruptive != 0 : disruptive;
}
static int status_calls, updated_status;
static void msc_update_status_code(Transaction *transaction, int status)
{
    if (transaction != expected_transaction) abort();
    ++status_calls;
    updated_status = status;
}

/* NGINX and connector doubles */
static int alloc_calls, fail_alloc, push_calls, fail_push;
static void *ngx_pnalloc(ngx_pool_t *pool, size_t size)
{
    void *p;
    ++alloc_calls;
    if (fail_alloc || size > sizeof(pool->storage) - pool->used) return NULL;
    p = pool->storage + pool->used;
    pool->used += size;
    return p;
}
static void *ngx_list_push(ngx_list_t *list)
{
    ngx_table_elt_t *elt;
    ++push_calls;
    if (fail_push || list->nelts == 4) return NULL;
    elt = &list->elts[list->nelts++];
    memset(elt, 0xa5, sizeof(*elt));
    return elt;
}
static int log_calls, error_calls;
static char last_log[256], last_error[256];
static void ngx_log_error(ngx_uint_t level, ngx_log_t *log, int err, const char *fmt, ...)
{
    va_list args;
    (void) level; (void) log; (void) err;
    va_start(args, fmt);
    if (strcmp(fmt, "%s") == 0) {
        ++log_calls;
        vsnprintf(last_log, sizeof(last_log), fmt, args);
    } else {
        ++error_calls;
        vsnprintf(last_error, sizeof(last_error), fmt, args);
    }
    va_end(args);
}
static int early_log_calls;
static ngx_http_modsecurity_ctx_t *ngx_http_modsecurity_get_module_ctx(ngx_http_request_t *r);
/*
 * Like the real handler, it marks the transaction as logged itself, before
 * the native logging phase, so that the LOG phase does not run it again.
 */
static ngx_int_t ngx_http_modsecurity_log_handler(ngx_http_request_t *r)
{
    ngx_http_modsecurity_ctx_t *ctx = ngx_http_modsecurity_get_module_ctx(r);
    ++early_log_calls;
    if (ctx != NULL) {
        ctx->logged = 1;
    }
    return NGX_OK;
}
static int event_calls;
static ngx_int_t event_status;
/* it gets the intervention before its strings are freed */
static void ngx_http_modsecurity_phase4_event(ngx_http_request_t *r,
    ngx_http_modsecurity_ctx_t *ctx, const ModSecurityIntervention *intervention,
    ngx_int_t status)
{
    if (ctx != r->ctx || !ctx->response_body_processed) abort();
    if (!intervention->disruptive || free_calls != 0) abort();
    ++event_calls;
    event_status = status;
}
static void ngx_http_modsecurity_cleanup(void *data) { (void) data; }
#if MODSECURITY_SANITY_CHECKS
static int sanity_calls;
static ngx_int_t ngx_http_modsecurity_store_ctx_header(ngx_http_request_t *r,
    ngx_str_t *name, ngx_str_t *value)
{
    (void) r;
    if (name->len != 8 || memcmp(name->data, "Location", 8) != 0) abort();
    if (value->len != strlen(lib_url) || memcmp(value->data, lib_url, value->len) != 0) abort();
    ++sanity_calls;
    return NGX_OK;
}
#endif
"""

CASES = r"""
#define CHECK(condition) do { if (!(condition)) { \
    fprintf(stderr, "%s line %d: %s\n", name, __LINE__, #condition); return 1; \
} } while (0)

static void reset_counters(void)
{
    native_calls = 0; native_initialized = 0; status_calls = 0; updated_status = 0;
    alloc_calls = 0; push_calls = 0; clear_calls = 0; log_calls = 0; error_calls = 0;
    early_log_calls = 0; free_calls = 0; event_calls = 0;
    last_log[0] = '\0'; last_error[0] = '\0';
}

static void arm(int status, const char *url, const char *log)
{
    lib_pending = 1; lib_status = status; lib_url = url; lib_log = log;
}

int main(int argc, char **argv)
{
    /* static: the doubles keep pointers to them */
    static ngx_pool_t pool;
    static ngx_log_t log;
    static ngx_connection_t connection = {&log};
    static Transaction transaction;
    static ngx_http_modsecurity_ctx_t ctx;
    static ngx_http_modsecurity_conf_t conf;
    static ngx_http_request_t request;
    static ngx_table_elt_t previous;
    static ngx_pool_cleanup_t cleanup = {ngx_http_modsecurity_cleanup, &ctx, NULL};
    const char *message = "native intervention message";
    const char *target = "https://example.test/new-location";
    const char *name;
    ngx_table_elt_t *location;
    int result;

    if (argc != 2) return 2;
    name = argv[1];
    request.pool = &pool;
    request.connection = &connection;
    request.main = &request;
    request.ctx = &ctx;
    request.conf = &conf;
    ctx.modsec_transaction = &transaction;
    expected_transaction = &transaction;
    conf.use_error_log = 1;
    previous.hash = 1;
    ngx_str_set(&previous.key, "Location");
    ngx_str_set(&previous.value, "/previous");
    request.headers_out.location = &previous;

#define UNCHANGED_RESPONSE() do { \
    CHECK(request.headers_out.location == &previous && previous.hash == 1); \
    CHECK(alloc_calls == 0 && push_calls == 0 && clear_calls == 0); \
} while (0)
#define NO_ACTION() do { \
    UNCHANGED_RESPONSE(); \
    CHECK(status_calls == 0 && early_log_calls == 0 && !ctx.logged); \
} while (0)

    if (strcmp(name, "no-intervention") == 0) {
        int early_log;
        ctx.intervention_redirect = 1;
        for (early_log = 0; early_log <= 1; ++early_log) {
            result = ngx_http_modsecurity_process_intervention(&transaction, &request, early_log);
            CHECK(result == 0);
        }
        CHECK(native_calls == 2 && native_initialized);
        CHECK(ctx.intervention_redirect == 0);
        CHECK(log_calls == 0 && error_calls == 0 && free_calls == 0);
        NO_ACTION();
    } else if (strcmp(name, "deny-precommit") == 0) {
        arm(403, NULL, message);
        result = ngx_http_modsecurity_process_intervention(&transaction, &request, 1);
        CHECK(result == 403 && native_initialized);
        CHECK(status_calls == 1 && updated_status == 403);
        CHECK(early_log_calls == 1 && ctx.logged);
        CHECK(log_calls == 1 && strcmp(last_log, message) == 0 && error_calls == 0);
        CHECK(free_calls == 1);
        /* an enforced status: nothing more to inspect on an error_page pass */
        CHECK(ctx.intervention_triggered && !request.error_page);
        /* and the status to end the request with again */
        CHECK(ctx.intervention_status == 403);
        UNCHANGED_RESPONSE();
    } else if (strcmp(name, "log-only") == 0) {
        /* a request line nginx rejected: logged, not enforced */
        ctx.log_interventions_only = 1;
        arm(403, target, message);
        result = ngx_http_modsecurity_process_intervention(&transaction, &request, 1);
        CHECK(result == 0 && free_calls == 2);
        CHECK(log_calls == 0 && error_calls == 1);
        CHECK(strncmp(last_error, message, strlen(message)) == 0);
        CHECK(strstr(last_error, "(not enforced: nginx did not accept the request line)") != NULL);
        CHECK(!ctx.intervention_triggered && !ctx.intervention_redirect && !request.error_page);
        NO_ACTION();
    } else if (strcmp(name, "phase4-safe") == 0) {
        /* a phase 4 rule after the header: logged, not enforced */
        int redirect;
        conf.phase4_mode = NGX_HTTP_MODSECURITY_PHASE4_SAFE;
        ctx.response_body_processed = 1;
        request.header_sent = 1;
        for (redirect = 0; redirect <= 1; ++redirect) {
            reset_counters();
            arm(redirect ? 302 : 403, redirect ? target : NULL, message);
            result = ngx_http_modsecurity_process_intervention(&transaction, &request, 0);
            CHECK(result == 0 && free_calls == 1 + redirect);
            CHECK(log_calls == 0 && error_calls == 1);
            CHECK(strncmp(last_error, message, strlen(message)) == 0);
            CHECK(strstr(last_error, "(not enforced: the response header has already been sent)") != NULL);
            CHECK(!ctx.intervention_triggered && ctx.intervention_status == 0);
            CHECK(!ctx.intervention_redirect && !request.error_page);
            CHECK(event_calls == 1 && event_status == 0);
            NO_ACTION();
        }
        reset_counters();
        conf.use_error_log = 0;
        arm(403, NULL, message);
        result = ngx_http_modsecurity_process_intervention(&transaction, &request, 0);
        CHECK(result == 0 && log_calls == 0 && error_calls == 0 && free_calls == 1);
        CHECK(event_calls == 1);
        NO_ACTION();
        /* no intervention, or one that is not disruptive: no event */
        reset_counters();
        result = ngx_http_modsecurity_process_intervention(&transaction, &request, 0);
        CHECK(result == 0 && event_calls == 0);
        arm(403, NULL, message);
        lib_disruptive = 0;
        result = ngx_http_modsecurity_process_intervention(&transaction, &request, 0);
        CHECK(result == 0 && event_calls == 0);
    } else if (strcmp(name, "phase4-safe-enforced") == 0) {
        /* everything else is enforced in "safe" as well */
        conf.phase4_mode = NGX_HTTP_MODSECURITY_PHASE4_SAFE;
        /* the limit on the size of the body: the phase has not run yet */
        request.header_sent = 1;
        arm(403, NULL, message);
        result = ngx_http_modsecurity_process_intervention(&transaction, &request, 0);
        CHECK(result == NGX_ERROR && log_calls == 1 && error_calls == 0);
        CHECK(event_calls == 0);
        /* no valid result */
        ctx.response_body_processed = 1;
        lib_return = -1;
        result = ngx_http_modsecurity_process_intervention(&transaction, &request, 0);
        CHECK(result == NGX_ERROR && error_calls == 1 && event_calls == 0);
        lib_return = NO_OVERRIDE;
        /* the pass of a post_action */
        reset_counters();
        request.post_action = 1;
        arm(403, NULL, message);
        result = ngx_http_modsecurity_process_intervention(&transaction, &request, 0);
        CHECK(result == 403 && ctx.intervention_triggered);
        CHECK(event_calls == 1 && event_status == 403);
        /* the header has not been sent yet */
        reset_counters();
        ctx.intervention_triggered = 0;
        request.post_action = 0;
        request.header_sent = 0;
        arm(403, NULL, message);
        result = ngx_http_modsecurity_process_intervention(&transaction, &request, 0);
        CHECK(result == 403 && ctx.intervention_triggered && ctx.intervention_status == 403);
        CHECK(event_calls == 1 && event_status == 403);
    } else if (strcmp(name, "phase4-off-strict") == 0) {
        const ngx_uint_t modes[] = {NGX_HTTP_MODSECURITY_PHASE4_OFF, NGX_HTTP_MODSECURITY_PHASE4_STRICT};
        size_t i;
        ctx.response_body_processed = 1;
        request.header_sent = 1;
        for (i = 0; i < 2; ++i) {
            reset_counters();
            conf.phase4_mode = modes[i];
            arm(403, NULL, message);
            result = ngx_http_modsecurity_process_intervention(&transaction, &request, 0);
            CHECK(result == NGX_ERROR && log_calls == 1 && error_calls == 0);
            CHECK(status_calls == 1 && updated_status == 403);
            CHECK(event_calls == 1 && event_status == NGX_ERROR);
        }
    } else if (strcmp(name, "deny-committed") == 0) {
        request.header_sent = 1;
        arm(403, NULL, message);
        result = ngx_http_modsecurity_process_intervention(&transaction, &request, 0);
        CHECK(result == NGX_ERROR);
        CHECK(status_calls == 1 && updated_status == 403 && early_log_calls == 0);
        CHECK(log_calls == 1 && error_calls == 0 && free_calls == 1);
        CHECK(!ctx.intervention_triggered && !request.error_page);
        CHECK(ctx.intervention_status == 0);
        UNCHANGED_RESPONSE();
    } else if (strcmp(name, "deny-post-action") == 0) {
        /* the header sent is the one of the response before post_action */
        request.header_sent = 1;
        request.post_action = 1;
        arm(403, NULL, message);
        result = ngx_http_modsecurity_process_intervention(&transaction, &request, 0);
        CHECK(result == 403);
        CHECK(status_calls == 1 && updated_status == 403);
        CHECK(ctx.intervention_triggered && ctx.intervention_status == 403);
        UNCHANGED_RESPONSE();
    } else if (strcmp(name, "redirect-post-action") == 0) {
        request.header_sent = 1;
        request.post_action = 1;
        arm(302, target, message);
        result = ngx_http_modsecurity_process_intervention(&transaction, &request, 0);
        CHECK(result == 302 && ctx.intervention_redirect);
        CHECK(ctx.intervention_triggered && ctx.intervention_status == 302);
    } else if (strcmp(name, "status-200") == 0) {
        arm(200, NULL, message);
        result = ngx_http_modsecurity_process_intervention(&transaction, &request, 1);
        CHECK(result == 0 && log_calls == 1 && free_calls == 1);
        NO_ACTION();
    } else if (strcmp(name, "nondisruptive-result") == 0) {
        arm(302, target, message);
        lib_return = 1; lib_disruptive = 0;
        result = ngx_http_modsecurity_process_intervention(&transaction, &request, 1);
        CHECK(result == 0 && native_calls == 1);
        CHECK(log_calls == 0 && error_calls == 0 && free_calls == 2);
        NO_ACTION();
    } else if (strcmp(name, "no-result-owned-outputs") == 0) {
        arm(302, target, message);
        lib_return = 0;
        result = ngx_http_modsecurity_process_intervention(&transaction, &request, 1);
        CHECK(result == 0 && native_calls == 1);
        CHECK(log_calls == 0 && error_calls == 0 && free_calls == 2);
        NO_ACTION();
    } else if (strcmp(name, "invalid-native-results") == 0) {
        const int invalid[] = {INT_MIN + 1, -2, -1, 2, 99, INT_MAX};
        size_t i;
        int committed, outputs;
        char expected[64];
        for (i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i) {
            for (committed = 0; committed <= 1; ++committed) {
                for (outputs = 0; outputs <= 1; ++outputs) {
                    reset_counters();
                    ctx.intervention_triggered = 0;
                    ctx.intervention_status = 0;
                    request.header_sent = committed;
                    request.error_page = 0;
                    lib_return = invalid[i];
                    if (outputs) arm(302, target, message);
                    result = ngx_http_modsecurity_process_intervention(&transaction, &request, 1);
                    CHECK(result == (committed ? NGX_ERROR : NGX_HTTP_INTERNAL_SERVER_ERROR));
                    CHECK(native_calls == 1 && native_initialized);
                    snprintf(expected, sizeof(expected),
                             "ModSecurity: invalid intervention result %d", invalid[i]);
                    CHECK(error_calls == 1 && strcmp(last_error, expected) == 0);
                    CHECK(log_calls == 0 && free_calls == 2 * outputs);
                    /* a 500 is kept, and ends the transaction, as any status */
                    UNCHANGED_RESPONSE();
                    CHECK(early_log_calls == 0 && !ctx.logged);
                    if (committed) {
                        CHECK(status_calls == 0 && !request.error_page);
                    } else {
                        CHECK(status_calls == 1 && updated_status == 500);
                        CHECK(ctx.intervention_triggered
                              && ctx.intervention_status == NGX_HTTP_INTERNAL_SERVER_ERROR);
                        /* nginx's own 500, not an error_page, as for
                         * ngx_http_modsecurity_redirect_failed() */
                        CHECK(request.error_page);
                    }
                }
            }
        }
    } else if (strcmp(name, "redirect-owned") == 0) {
        arm(302, target, message);
        result = ngx_http_modsecurity_process_intervention(&transaction, &request, 1);
        CHECK(result == 302 && ctx.intervention_redirect == 1);
        location = request.headers_out.location;
        CHECK(location != NULL && location != &previous && previous.hash == 0);
        CHECK(location == &request.headers_out.headers.elts[0]);
        CHECK(location->hash == 1 && location->next == NULL && clear_calls == 1);
        CHECK(location->key.len == 8 && memcmp(location->key.data, "Location", 8) == 0);
        CHECK((uintptr_t) location->value.data != native_url);
        CHECK(location->value.data >= pool.storage && location->value.data < pool.storage + pool.used);
        CHECK(location->value.len == strlen(target));
        CHECK(memcmp(location->value.data, target, location->value.len) == 0);
        /*
         * the redirect path records its status for the audit log (the header
         * filter skips the transaction now) and does not run the log phase
         */
        CHECK(status_calls == 1 && updated_status == 302 && early_log_calls == 0);
        CHECK(ctx.intervention_triggered && !request.error_page);
        CHECK(log_calls == 1 && strcmp(last_log, message) == 0 && error_calls == 0);
        CHECK(free_calls == 2);
#if MODSECURITY_SANITY_CHECKS
        CHECK(sanity_calls == 1);
#endif
    } else if (strcmp(name, "redirect-status") == 0) {
        arm(301, target, NULL);
        result = ngx_http_modsecurity_process_intervention(&transaction, &request, 0);
        CHECK(result == 301 && free_calls == 1);
        CHECK(status_calls == 1 && updated_status == 301);
        CHECK(strcmp(last_log, "(no log message was specified)") == 0);
        CHECK(memcmp(request.headers_out.location->value.data, target, strlen(target)) == 0);
    } else if (strcmp(name, "redirect-encoded-crlf") == 0) {
        const char *encoded = "https://example.test/a%0d%0a";
        arm(302, encoded, message);
        result = ngx_http_modsecurity_process_intervention(&transaction, &request, 0);
        CHECK(result == 302 && ctx.intervention_redirect == 1);
        CHECK(request.headers_out.location != &previous && free_calls == 2);
        CHECK(request.headers_out.location->value.len == strlen(encoded));
        CHECK(memcmp(request.headers_out.location->value.data,
                     encoded, strlen(encoded)) == 0);
    } else if (strcmp(name, "redirect-actual-crlf") == 0 ||
               strcmp(name, "redirect-actual-crlf-committed") == 0) {
        request.header_sent = strcmp(name, "redirect-actual-crlf-committed") == 0;
        arm(302, "https://example.test/ok\r\nX-Injected: yes", message);
        result = ngx_http_modsecurity_process_intervention(&transaction, &request, 0);
        CHECK(result == (request.header_sent ? NGX_ERROR : NGX_HTTP_INTERNAL_SERVER_ERROR));
        CHECK(ctx.intervention_redirect == 0 && free_calls == 2);
        CHECK(error_calls == 1 && strstr(last_error, "CR or LF") != NULL);
        UNCHANGED_RESPONSE();
        CHECK(early_log_calls == 0 && !ctx.logged);
        if (request.header_sent) {
            CHECK(status_calls == 0 && !ctx.intervention_triggered && !request.error_page);
        } else {
            /* nginx's own 500, not an error_page: ngx_http_modsecurity_redirect_failed() */
            CHECK(status_calls == 1 && updated_status == NGX_HTTP_INTERNAL_SERVER_ERROR);
            CHECK(ctx.intervention_triggered && request.error_page);
        }
    } else if (strcmp(name, "redirect-committed") == 0) {
        request.header_sent = 1;
        arm(302, target, message);
        result = ngx_http_modsecurity_process_intervention(&transaction, &request, 0);
        CHECK(result == NGX_ERROR && free_calls == 2 && log_calls == 1);
        CHECK(!ctx.intervention_triggered && !request.error_page);
        NO_ACTION();
    } else if (strcmp(name, "redirect-allocation-failure") == 0) {
        fail_alloc = 1;
        arm(302, target, message);
        result = ngx_http_modsecurity_process_intervention(&transaction, &request, 0);
        CHECK(result == NGX_HTTP_INTERNAL_SERVER_ERROR && alloc_calls == 1);
        CHECK(push_calls == 0 && clear_calls == 0 && free_calls == 2);
        CHECK(request.headers_out.location == &previous && previous.hash == 1);
        CHECK(status_calls == 1 && updated_status == NGX_HTTP_INTERNAL_SERVER_ERROR);
        CHECK(ctx.intervention_triggered && request.error_page);
    } else if (strcmp(name, "redirect-list-failure") == 0) {
        fail_push = 1;
        arm(302, target, message);
        result = ngx_http_modsecurity_process_intervention(&transaction, &request, 0);
        CHECK(result == NGX_HTTP_INTERNAL_SERVER_ERROR);
        CHECK(alloc_calls == 1 && push_calls == 1 && clear_calls == 0 && free_calls == 2);
        CHECK(request.headers_out.location == &previous && previous.hash == 1);
        CHECK(status_calls == 1 && updated_status == NGX_HTTP_INTERNAL_SERVER_ERROR);
        CHECK(ctx.intervention_triggered && request.error_page);
    } else if (strcmp(name, "missing-log") == 0) {
        arm(403, NULL, NULL);
        result = ngx_http_modsecurity_process_intervention(&transaction, &request, 0);
        CHECK(result == 403 && free_calls == 0);
        CHECK(log_calls == 1 && strcmp(last_log, "(no log message was specified)") == 0);
    } else if (strcmp(name, "error-log-disabled") == 0) {
        conf.use_error_log = 0;
        arm(403, NULL, message);
        result = ngx_http_modsecurity_process_intervention(&transaction, &request, 0);
        CHECK(result == 403 && log_calls == 0 && error_calls == 0 && free_calls == 1);
    } else if (strcmp(name, "missing-config-precommit") == 0 ||
               strcmp(name, "missing-config-committed") == 0 ||
               strcmp(name, "missing-context-precommit") == 0 ||
               strcmp(name, "missing-context-committed") == 0 ||
               strcmp(name, "missing-transaction-precommit") == 0 ||
               strcmp(name, "missing-transaction-committed") == 0) {
        Transaction *argument = &transaction;
        request.header_sent = strstr(name, "-committed") != NULL;
        if (strncmp(name, "missing-config", 14) == 0) request.conf = NULL;
        else if (strncmp(name, "missing-context", 15) == 0) request.ctx = NULL;
        else argument = NULL;
        arm(403, target, message);
        ctx.intervention_redirect = 1;
        result = ngx_http_modsecurity_process_intervention(argument, &request, 1);
        CHECK(result == (request.header_sent ? NGX_ERROR : NGX_HTTP_INTERNAL_SERVER_ERROR));
        /* a context that exists no longer reports an earlier redirect */
        CHECK((ctx.intervention_redirect != 0) == (request.ctx == NULL));
        CHECK(native_calls == 0 && error_calls == 1 && log_calls == 0);
        CHECK(strncmp(last_error, "ModSecurity: no context", 23) == 0);
        NO_ACTION();
        lib_pending = 0;
    } else if (strcmp(name, "context-recovery") == 0) {
        request.ctx = NULL;
        pool.cleanup = &cleanup;
        arm(403, NULL, message);
        result = ngx_http_modsecurity_process_intervention(&transaction, &request, 1);
        CHECK(result == 403 && native_calls == 1 && ctx.logged && free_calls == 1);
    } else if (strcmp(name, "repeated-calls") == 0) {
        arm(403, NULL, message);
        CHECK(ngx_http_modsecurity_process_intervention(&transaction, &request, 0) == 403);
        CHECK(ngx_http_modsecurity_process_intervention(&transaction, &request, 0) == 0);
        CHECK(native_initialized && free_calls == 1 && status_calls == 1);
        reset_counters();
        arm(302, target, message);
        CHECK(ngx_http_modsecurity_process_intervention(&transaction, &request, 0) == 302);
        location = request.headers_out.location;
        CHECK(ngx_http_modsecurity_process_intervention(&transaction, &request, 0) == 0);
        CHECK(ctx.intervention_redirect == 0);
        CHECK(native_initialized && native_calls == 2 && free_calls == 2);
        CHECK(request.headers_out.location == location && push_calls == 1);
        CHECK(memcmp(location->value.data, target, strlen(target)) == 0);
    } else if (strcmp(name, "legacy-library") == 0) {
        /* libModSecurity 3.0.12 and older */
        lib_legacy = 1;
        CHECK(ngx_http_modsecurity_process_intervention(&transaction, &request, 0) == 0);
        CHECK(native_initialized && log_calls == 0);
        arm(403, NULL, message);
        CHECK(ngx_http_modsecurity_process_intervention(&transaction, &request, 0) == 403);
        /* the rule has no URL: the one copy freed is the log */
        CHECK(native_initialized && native_url == 0 && native_log != 0 && free_calls == 1);
        CHECK(request.headers_out.location == &previous && push_calls == 0);
    } else {
        return 2;
    }

    CHECK(live_count == 0 && bad_free == 0 && !lib_pending);
    return 0;
}
"""


def unit_program(module: str) -> str:
    return (
        PREAMBLE
        + "\nstatic ngx_http_modsecurity_ctx_t *\n"
        + function_definition(module, "ngx_http_modsecurity_get_module_ctx")
        + "\nstatic ngx_int_t\n"
        + function_definition(module, "ngx_http_modsecurity_redirect_failed")
        + "\nstatic int\n"
        + function_definition(module, "ngx_http_modsecurity_process_intervention")
        + CASES
    )


SANITIZERS = ["-fsanitize=address,undefined", "-fno-sanitize-recover=all",
              "-fno-omit-frame-pointer", "-g"]


class NativeInterventionRuntimeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        compiler, msvc = find_compiler()
        temporary =tempfile.TemporaryDirectory(prefix="nginx-native-intervention-")
        cls.addClassCleanup(temporary.cleanup)
        directory = Path(temporary.name)
        source = directory / "native_intervention.c"
        source.write_text(unit_program(MODULE.read_text(encoding="utf-8")), encoding="utf-8")
        suffix = ".exe" if os.name == "nt" else ""
        cls.binaries = {}
        cls.sanitized = {}
        cls.sanitizer_failures = {}
        cls.sanitizer_supported = False
        cls.sanitizer_error = "not supported by the native MSVC compiler" if msvc else ""

        if not msvc:
            # Distinguish unsupported sanitizer toolchains from a failure
            # compiling this harness with a particular sanity-check mode.
            probe_source = directory / "sanitizer_probe.c"
            probe_source.write_text("int main(void) { return 0; }\n", encoding="utf-8")
            probe_binary = directory / f"sanitizer_probe{suffix}"
            probe_flags = ["-std=c17", "-Wall", "-Wextra", "-Werror",
                           str(probe_source), *SANITIZERS, "-o", str(probe_binary)]
            probe = subprocess.run([*compiler, *probe_flags], cwd=directory,
                                   capture_output=True, text=True, timeout=60, check=False)
            cls.sanitizer_supported = probe.returncode == 0
            if not cls.sanitizer_supported:
                cls.sanitizer_error = (
                    "compiler/linker cannot build an ASan/UBSan probe:\n"
                    + probe.stdout + probe.stderr
                )

        for sanity in (0, 1):
            binary = directory / f"native-intervention-{sanity}{suffix}"
            if msvc:
                flags = ["/nologo", "/std:c17", "/W4", "/WX", *MSVC_NGINX_WARNINGS,
                         f"/DMODSECURITY_SANITY_CHECKS={sanity}", str(source),
                         f"/Fe{binary}", f"/Fo{directory / ('native-' + str(sanity) + '.obj')}"]
            else:
                flags = ["-std=c17", "-Wall", "-Wextra", "-Werror",
                         f"-DMODSECURITY_SANITY_CHECKS={sanity}", str(source),
                         "-o", str(binary)]
            build = subprocess.run([*compiler, *flags], cwd=directory,
                                   capture_output=True, text=True, timeout=60, check=False)
            if build.returncode:
                raise AssertionError(f"build (sanity={sanity}) failed:\n{build.stdout}{build.stderr}")
            cls.binaries[sanity] = binary
            if not cls.sanitizer_supported:
                continue
            sanitized = directory / f"native-intervention-asan-{sanity}{suffix}"
            sanitizer_flags = ["-std=c17", "-Wall", "-Wextra", "-Werror",
                               f"-DMODSECURITY_SANITY_CHECKS={sanity}", str(source),
                               *SANITIZERS, "-o", str(sanitized)]
            build = subprocess.run([*compiler, *sanitizer_flags], cwd=directory,
                                   capture_output=True, text=True, timeout=60, check=False)
            if build.returncode:
                cls.sanitizer_failures[sanity] = build.stdout + build.stderr
            else:
                cls.sanitized[sanity] = sanitized

    def run_binary(self, command: list[str], name: str) -> None:
        result = subprocess.run([*command, name], capture_output=True, text=True,
                                timeout=60, check=False)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def run_case(self, name: str) -> None:
        runner = shlex.split(os.environ.get("INTERVENTION_RUNNER", ""))
        for sanity, binary in self.binaries.items():
            with self.subTest(sanity=sanity, build="plain"):
                self.run_binary([*runner, str(binary)], name)
        for sanity, binary in self.sanitized.items():
            with self.subTest(sanity=sanity, build="sanitizers"):
                self.run_binary([str(binary)], name)

    def test_sanitizer_builds(self) -> None:
        if not self.sanitizer_supported:
            self.skipTest("AddressSanitizer/UBSan unavailable:\n" + self.sanitizer_error)
        for sanity in (0, 1):
            with self.subTest(sanity=sanity):
                self.assertIn(
                    sanity, self.sanitized,
                    f"sanitizer harness build failed for sanity={sanity}:\n"
                    + self.sanitizer_failures.get(sanity, "build was not attempted"),
                )


def case_test(name: str):
    def test(self: NativeInterventionRuntimeTests) -> None:
        self.run_case(name)
    return test


for case in (
    "no-intervention", "deny-precommit", "log-only", "deny-committed",
    "phase4-safe", "phase4-safe-enforced", "phase4-off-strict",
    "deny-post-action", "redirect-post-action", "status-200",
    "nondisruptive-result", "no-result-owned-outputs", "invalid-native-results",
    "redirect-owned", "redirect-status", "redirect-encoded-crlf",
    "redirect-actual-crlf", "redirect-actual-crlf-committed", "redirect-committed",
    "redirect-allocation-failure", "redirect-list-failure",
    "missing-log", "error-log-disabled",
    "missing-config-precommit", "missing-config-committed",
    "missing-context-precommit", "missing-context-committed",
    "missing-transaction-precommit", "missing-transaction-committed",
    "context-recovery", "repeated-calls", "legacy-library",
):
    setattr(NativeInterventionRuntimeTests, "test_" + case.replace("-", "_"), case_test(case))


if __name__ == "__main__":
    unittest.main()

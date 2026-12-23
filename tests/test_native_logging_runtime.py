"""Exercise the native logging phase through the production source.

ngx_http_modsecurity_log_handler(), ngx_http_modsecurity_process_intervention(),
the PCRE1 memory helpers and the context struct are compiled from src/ with
small NGINX and libModSecurity doubles. The doubles let msc_process_logging()
return any value and re-enter the handler, which a real libModSecurity does
not do; modsecurity-audit-log-once.t covers the native NGINX behaviour.

Run from the repository root with GCC or Clang:

    CC=gcc python3 -m unittest discover -s tests -p test_native_logging_runtime.py -v

Or from a Visual Studio developer command prompt with MSVC:

    set CC=cl
    python -m unittest discover -s tests -p test_native_logging_runtime.py -v

CFLAGS adds compiler flags (for example -fsanitize=address,undefined) and
TEST_RUNTIME_WRAPPER runs each case through a tool such as valgrind.
"""

from __future__ import annotations

import os
from pathlib import Path
import shlex
import subprocess
import unittest

from runtime_harness import build_program, function_definition

ROOT = Path(__file__).resolve().parents[1]


def context_struct(header: str) -> str:
    end = header.index("} ngx_http_modsecurity_ctx_t;")
    start = header.rindex("typedef struct {", 0, end)
    return header[start:end] + "} ngx_http_modsecurity_ctx_t;\n"


PREAMBLE = r"""
#ifdef _MSC_VER
#define _CRT_SECURE_NO_WARNINGS
#endif
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define MODSECURITY_SANITY_CHECKS 0
typedef unsigned char u_char;
typedef intptr_t ngx_int_t;
typedef uintptr_t ngx_uint_t;
typedef struct { size_t len; u_char *data; } ngx_str_t;
typedef struct { int unused; } ngx_log_t;
typedef struct { int unused; } ngx_open_file_t;
typedef struct { int unused; } ngx_pool_t;
typedef struct { int unused; } Transaction;
typedef struct {
    int status; int pause; char *url; char *log; int disruptive;
} ModSecurityIntervention;
typedef struct { ngx_uint_t hash; ngx_str_t key; ngx_str_t value; } ngx_table_elt_t;
typedef struct { ngx_table_elt_t *elts; ngx_uint_t nelts; } ngx_list_t;
typedef struct { ngx_log_t *log; int error; } ngx_connection_t;
typedef struct ngx_http_request_s ngx_http_request_t;
typedef struct { int use_error_log; ngx_uint_t phase4_mode; } ngx_http_modsecurity_conf_t;
"""

DOUBLES = r"""
struct ngx_http_request_s {
    ngx_pool_t *pool;
    ngx_connection_t *connection;
    ngx_http_request_t *main;
    unsigned header_sent:1;
    unsigned error_page:1;
    unsigned header_only:1;
    unsigned post_action:1;
    struct {
        ngx_uint_t status; ngx_list_t headers; ngx_table_elt_t *location;
    } headers_out;
    /* the module context slot */
    ngx_http_modsecurity_ctx_t *ctx;
    ngx_http_modsecurity_conf_t *conf;
};
#define NGX_OK 0
#define NGX_ERROR (-1)
#define NGX_LOG_ERR 4
#define NGX_LOG_WARN 5
#define NGX_HTTP_SWITCHING_PROTOCOLS 101
#define NGX_HTTP_INTERNAL_SERVER_ERROR 500
#define NGX_HTTP_MODSECURITY_PHASE4_OFF 0
#define NGX_HTTP_MODSECURITY_PHASE4_SAFE 1
#define dd(...) ((void) 0)
#define ngx_string(str) { sizeof(str) - 1, (u_char *) str }
#define ngx_str_set(str, text) \
    (str)->len = sizeof(text) - 1; (str)->data = (u_char *) text
#define ngx_http_get_module_loc_conf(r, module) ((r)->conf)
#define ngx_http_clear_location(r) ((r)->headers_out.location = NULL)
#define ngx_strlen(s) strlen((const char *) (s))
#define ngx_memcpy(dst, src, n) (void) memcpy(dst, src, n)
#define ngx_memzero(buf, n) (void) memset(buf, 0, n)
#define CHECK(condition) do { if (!(condition)) { \
    fprintf(stderr, "line %d: %s\n", __LINE__, #condition); return 1; \
} } while (0)

/* not "transaction": it would hide a parameter of process_intervention() (C4459) */
static Transaction native_transaction;
static ngx_table_elt_t pushed_header;
static ngx_http_request_t *active_request;
static int log_result = 1, log_calls, log_reenter, error_calls, failure_messages;
static int body_calls, body_reenter, body_log_calls, rule_messages, not_applied_messages;
static int intervention_status, update_calls, updated_status;
static int event_calls, event_valid;
static const char *intervention_url;
static ngx_int_t nested_log_result = 12345;

static ngx_int_t ngx_http_modsecurity_log_handler(ngx_http_request_t *r);

static ngx_http_modsecurity_ctx_t *
ngx_http_modsecurity_get_module_ctx(ngx_http_request_t *r)
{
    return r->ctx;
}

static void
ngx_log_error(ngx_uint_t level, ngx_log_t *log, int err, const char *fmt, ...)
{
    char message[256];
    va_list args;
    (void) log; (void) err;
    va_start(args, fmt);
    vsnprintf(message, sizeof(message), fmt, args);
    va_end(args);
    ++error_calls;
    if (level == NGX_LOG_ERR && strcmp(message, "matched") == 0) ++rule_messages;
    if (level == NGX_LOG_WARN
        && strstr(message, "the intervention could not be applied") != NULL)
    {
        ++not_applied_messages;
    }
    if (strncmp(message, "ModSecurity: the logging phase ", 31) == 0
        || strncmp(message, "ModSecurity: no transaction ", 28) == 0)
    {
        ++failure_messages;
    }
}

static void
ngx_http_modsecurity_phase4_event(ngx_http_request_t *r,
    ngx_http_modsecurity_ctx_t *ctx, const ModSecurityIntervention *intervention,
    ngx_int_t status)
{
    (void) r; (void) ctx;
    ++event_calls;
    event_valid = status == 0 && intervention->status == intervention_status
        && (intervention->url != NULL) == (intervention_url != NULL)
        && intervention->log != NULL;
}

static void *ngx_list_push(ngx_list_t *list) { (void) list; return &pushed_header; }

/* the redirect URL is copied into the request pool; the case frees it */
static void *ngx_pnalloc(ngx_pool_t *pool, size_t size)
{
    (void) pool;
    return malloc(size != 0 ? size : 1);
}

static int
msc_intervention(Transaction *t, ModSecurityIntervention *it)
{
    (void) t;
    if (intervention_status == 0) return 0;
    it->status = intervention_status;
    it->disruptive = 1;
    it->log = malloc(8);
    if (it->log != NULL) memcpy(it->log, "matched", 8);
    if (intervention_url != NULL) {
        size_t size = strlen(intervention_url) + 1;
        it->url = malloc(size);
        if (it->url != NULL) memcpy(it->url, intervention_url, size);
    }
    return 1;
}

static int
msc_update_status_code(Transaction *t, int status)
{
    (void) t; ++update_calls; updated_status = status;
    return 1;
}
"""

PCRE1 = r"""
/*
 * Own defaults instead of malloc and free: with the DLL runtime (/MD) the
 * address of an imported function in an initializer differs from the one
 * that the function name yields in an expression.
 */
static void *default_pcre_malloc(size_t size) { return malloc(size); }
static void default_pcre_free(void *p) { free(p); }
static void *(*pcre_malloc)(size_t) = default_pcre_malloc;
static void (*pcre_free)(void *) = default_pcre_free;
static void *(*old_pcre_malloc)(size_t);
static void (*old_pcre_free)(void *ptr);
static ngx_pool_t *ngx_http_modsec_pcre_pool = NULL;
static int pcre_swapped_during_call;
static void *ngx_palloc(ngx_pool_t *pool, size_t size) { (void) pool; (void) size; return NULL; }
static void ngx_pfree(ngx_pool_t *pool, void *p) { (void) pool; (void) p; }
"""

PCRE2 = r"""
#define ngx_http_modsecurity_pcre_malloc_init(x) NULL
#define ngx_http_modsecurity_pcre_malloc_done(x) (void)x
"""

NATIVE = r"""
/* the response body phase the log handler runs for a response cut short */
static int
msc_process_response_body(Transaction *t)
{
    (void) t; ++body_calls;
    /* the logging phase must not have run yet */
    body_log_calls = log_calls;
    if (body_reenter && body_calls == 1) {
        nested_log_result = ngx_http_modsecurity_log_handler(active_request);
    }
    return 1;
}

static int
msc_process_logging(Transaction *t)
{
    (void) t; ++log_calls;
#if TEST_PCRE1
    pcre_swapped_during_call = pcre_malloc == ngx_http_modsec_pcre_malloc
        && pcre_free == ngx_http_modsec_pcre_free
        && ngx_http_modsec_pcre_pool == active_request->pool;
#endif
    if (log_reenter && log_calls == 1) {
        nested_log_result = ngx_http_modsecurity_log_handler(active_request);
    }
    return log_result;
}
"""

CASES = r"""
static int
pcre_restored(void)
{
#if TEST_PCRE1
    CHECK(pcre_malloc == default_pcre_malloc && pcre_free == default_pcre_free);
    CHECK(ngx_http_modsec_pcre_pool == NULL);
    CHECK(log_calls == 0 || pcre_swapped_during_call);
#endif
    return 0;
}

static void
setup(ngx_http_request_t *request, ngx_pool_t *pool, ngx_connection_t *connection,
    ngx_http_modsecurity_ctx_t *ctx, ngx_http_modsecurity_conf_t *conf)
{
    memset(ctx, 0, sizeof(*ctx));
    request->pool = pool; request->connection = connection;
    request->ctx = ctx; request->conf = conf;
    request->main = request;
    request->headers_out.status = 200;
    ctx->modsec_transaction = &native_transaction;
    active_request = request;
}

static int
run_logging(const char *scenario, int parameter)
{
    ngx_pool_t pool = {0};
    ngx_connection_t connection = {0};
    ngx_http_modsecurity_conf_t conf = {1, NGX_HTTP_MODSECURITY_PHASE4_OFF};
    ngx_http_modsecurity_ctx_t ctx;
    ngx_http_request_t request = {0};
    ngx_int_t result;
    setup(&request, &pool, &connection, &ctx, &conf);
    log_result = parameter;
    if (strcmp(scenario, "log-missing") == 0) ctx.modsec_transaction = NULL;
    if (strcmp(scenario, "log-no-context") == 0) request.ctx = NULL;
    if (strcmp(scenario, "log-reenter") == 0) log_reenter = 1;
    result = ngx_http_modsecurity_log_handler(&request);
    if (strcmp(scenario, "log-no-context") == 0) {
        CHECK(result == NGX_OK && log_calls == 0 && error_calls == 0);
        CHECK(!ctx.logged && !ctx.native_logging_failed);
        return pcre_restored();
    }
    CHECK(ctx.logged && result == (parameter == 1 && ctx.modsec_transaction != NULL ? NGX_OK : NGX_ERROR));
    CHECK((ctx.native_logging_failed != 0) == (result != NGX_OK));
    CHECK(log_calls == (ctx.modsec_transaction != NULL ? 1 : 0));
    CHECK(failure_messages == (result != NGX_OK) && error_calls == failure_messages);
    if (log_reenter) CHECK(nested_log_result == NGX_ERROR);
    CHECK(pcre_restored() == 0);
    /* a repeated call returns the stored result without a native call */
    CHECK(ngx_http_modsecurity_log_handler(&request) == result);
    CHECK(log_calls == (ctx.modsec_transaction != NULL ? 1 : 0));
    CHECK(failure_messages == (result != NGX_OK) && error_calls == failure_messages);
    CHECK(ctx.logged && (ctx.native_logging_failed != 0) == (result != NGX_OK));
    CHECK(!connection.error && !request.header_sent && request.headers_out.location == NULL);
    return pcre_restored();
}

/*
 * A response that was sent without its last buffer: the log handler runs the
 * response body phase before the logging phase, at most once, and only for
 * a main request that sent a response with a body.
 */
static int
run_late_body(const char *scenario, int parameter)
{
    ngx_pool_t pool = {0};
    ngx_connection_t connection = {0};
    ngx_http_modsecurity_conf_t conf = {1, NGX_HTTP_MODSECURITY_PHASE4_OFF};
    ngx_http_modsecurity_ctx_t ctx;
    ngx_http_request_t request = {0}, main_request = {0};
    ngx_int_t result;
    int runs = 1;
    setup(&request, &pool, &connection, &ctx, &conf);
    ctx.processed = 1;
    ctx.use_error_log = 1;
    request.header_sent = 1;
    log_result = 1;
    if (strcmp(scenario, "body-deny") == 0) intervention_status = 403;
    else if (strcmp(scenario, "body-redirect") == 0) {
        intervention_status = 302; intervention_url = "http://example.test/";
    }
    else if (strcmp(scenario, "body-deny-quiet") == 0) {
        intervention_status = 403; ctx.use_error_log = 0;
    }
    else if (strcmp(scenario, "body-reenter") == 0) body_reenter = 1;
    /*
     * The log handler decides on what the header filter recorded, not on
     * r->header_only or the status, which a post_action changes.
     */
    else if (strcmp(scenario, "body-post-action") == 0) {
        request.header_only = 1; request.post_action = 1;
    }
    else if (strcmp(scenario, "body-header-only") == 0) { ctx.no_response_body = 1; runs = 0; }
    else if (strcmp(scenario, "body-post-action-header-only") == 0) {
        request.header_only = 1; request.post_action = 1;
        ctx.no_response_body = 1; runs = 0;
    }
    else if (strcmp(scenario, "body-upgrade") == 0) {
        request.headers_out.status = NGX_HTTP_SWITCHING_PROTOCOLS;
        ctx.no_response_body = 1; runs = 0;
    }
    else if (strcmp(scenario, "body-post-action-upgrade") == 0) {
        /* the post_action answered 200 after the 101 */
        request.headers_out.status = 200; request.header_only = 1;
        request.post_action = 1; ctx.no_response_body = 1; runs = 0;
    }
    else if (strcmp(scenario, "body-not-sent") == 0) { request.header_sent = 0; runs = 0; }
    else if (strcmp(scenario, "body-not-processed") == 0) { ctx.processed = 0; runs = 0; }
    else if (strcmp(scenario, "body-done") == 0) { ctx.response_body_processed = 1; runs = 0; }
    else if (strcmp(scenario, "body-intervention") == 0) { ctx.intervention_triggered = 1; runs = 0; }
    else if (strcmp(scenario, "body-subrequest") == 0) { request.main = &main_request; runs = 0; }
    else if (strcmp(scenario, "body-missing") == 0) { ctx.modsec_transaction = NULL; runs = 0; }
    else if (strcmp(scenario, "body") != 0) return 2;
    (void) parameter;

    result = ngx_http_modsecurity_log_handler(&request);
    CHECK(body_calls == runs && (ctx.response_body_processed != 0) == (runs || strcmp(scenario, "body-done") == 0));
    /* the response body phase runs before the logging phase */
    CHECK(body_log_calls == 0);
    CHECK(log_calls == (ctx.modsec_transaction != NULL ? 1 : 0));
    CHECK(result == (ctx.modsec_transaction != NULL ? NGX_OK : NGX_ERROR));
    /* a call re-entering from the response body phase runs nothing */
    if (body_reenter) CHECK(nested_log_result == NGX_ERROR && log_calls == 1);
    /* the intervention is logged, but it cannot change the status */
    CHECK(update_calls == 0 && request.headers_out.location == NULL);
    CHECK(rule_messages == (intervention_status != 0 && ctx.use_error_log));
    CHECK(not_applied_messages == (intervention_status != 0));
    /* the phase 4 event does not depend on modsecurity_use_error_log */
    CHECK(event_calls == (intervention_status != 0) && event_valid == event_calls);
    CHECK(pcre_restored() == 0);
    /* a repeated call runs neither phase again */
    CHECK(ngx_http_modsecurity_log_handler(&request) == result);
    CHECK(body_calls == runs && log_calls == (ctx.modsec_transaction != NULL ? 1 : 0));
    return pcre_restored();
}

static int
run_nested_pool(void)
{
#if TEST_PCRE1
    ngx_pool_t pool = {0}, outer = {0};
    ngx_connection_t connection = {0};
    ngx_http_modsecurity_conf_t conf = {1, NGX_HTTP_MODSECURITY_PHASE4_OFF};
    ngx_http_modsecurity_ctx_t ctx;
    ngx_http_request_t request = {0};
    ngx_pool_t *saved;
    setup(&request, &pool, &connection, &ctx, &conf);
    saved = ngx_http_modsecurity_pcre_malloc_init(&outer);
    CHECK(saved == NULL && ngx_http_modsec_pcre_pool == &outer);
    CHECK(ngx_http_modsecurity_log_handler(&request) == NGX_OK);
    /* the handler puts back the pool that was active before it */
    CHECK(pcre_swapped_during_call && log_calls == 1);
    CHECK(ngx_http_modsec_pcre_pool == &outer && pcre_malloc == ngx_http_modsec_pcre_malloc);
    ngx_http_modsecurity_pcre_malloc_done(saved);
    log_calls = 0;
#endif
    return pcre_restored();
}

static int
run_intervention(const char *scenario, int parameter)
{
    ngx_pool_t pool = {0};
    ngx_connection_t connection = {0};
    ngx_http_modsecurity_conf_t conf = {1, NGX_HTTP_MODSECURITY_PHASE4_OFF};
    ngx_http_modsecurity_ctx_t ctx;
    ngx_http_request_t request = {0};
    int result, early = 1, expected = 403, logged_early = 1;
    setup(&request, &pool, &connection, &ctx, &conf);
    log_result = parameter;
    intervention_status = 403;
    if (strcmp(scenario, "early-sent") == 0) { request.header_sent = 1; expected = -1; }
    else if (strcmp(scenario, "late") == 0) { early = 0; logged_early = 0; }
    else if (strcmp(scenario, "redirect") == 0) {
        intervention_status = 302; intervention_url = "http://example.test/";
        expected = 302; logged_early = 0;
    } else if (strcmp(scenario, "none") == 0) {
        intervention_status = 0; expected = 0; logged_early = 0;
    } else if (strcmp(scenario, "early") != 0) return 2;

    result = ngx_http_modsecurity_process_intervention(&native_transaction, &request, early);
    /* the logging result never changes the intervention */
    CHECK(result == expected);
    CHECK(log_calls == logged_early && (ctx.logged != 0) == logged_early);
    CHECK((ctx.native_logging_failed != 0) == (logged_early && parameter != 1));
    CHECK(failure_messages == (logged_early && parameter != 1));
    if (intervention_status == 403) CHECK(update_calls == 1 && updated_status == 403);
    /* a redirect records its status for the audit log, without early logging */
    else if (intervention_status == 302) CHECK(update_calls == 1 && updated_status == 302);
    else CHECK(update_calls == 0);
    if (intervention_url != NULL) {
        CHECK(request.headers_out.location == &pushed_header);
        CHECK(pushed_header.value.len == strlen(intervention_url));
        free(pushed_header.value.data);
    } else {
        CHECK(request.headers_out.location == NULL);
    }
    CHECK(pcre_restored() == 0);
    /* a second intervention check logs nothing more */
    if (intervention_status == 403) {
        result = ngx_http_modsecurity_process_intervention(&native_transaction, &request, early);
        CHECK(result == expected && log_calls == logged_early);
    }
    /* the LOG phase runs the logging phase only if early logging did not */
    result = (int) ngx_http_modsecurity_log_handler(&request);
    CHECK(result == (parameter == 1 ? NGX_OK : NGX_ERROR));
    CHECK(log_calls == 1 && ctx.logged && (ctx.native_logging_failed != 0) == (parameter != 1));
    CHECK(failure_messages == (parameter != 1));
    /* the response body phase has not run: these are not phase 4 rules */
    CHECK(event_calls == 0);
    return pcre_restored();
}

int
main(int argc, char **argv)
{
    CHECK(argc == 3);
    if (strcmp(argv[1], "log-nested-pool") == 0) return run_nested_pool();
    if (strncmp(argv[1], "body", 4) == 0) return run_late_body(argv[1], atoi(argv[2]));
    if (strncmp(argv[1], "log-", 4) == 0) return run_logging(argv[1], atoi(argv[2]));
    return run_intervention(argv[1], atoi(argv[2]));
}
"""


def program(pcre1: bool) -> str:
    header = (ROOT / "src/ngx_http_modsecurity_common.h").read_text(encoding="utf-8")
    module = (ROOT / "src/ngx_http_modsecurity_module.c").read_text(encoding="utf-8")
    logging = (ROOT / "src/ngx_http_modsecurity_log.c").read_text(encoding="utf-8")
    source = PREAMBLE + context_struct(header) + DOUBLES
    if pcre1:
        source += "#define TEST_PCRE1 1\n" + PCRE1
        for name, result in (
            ("ngx_http_modsec_pcre_malloc", "static void *"),
            ("ngx_http_modsec_pcre_free", "static void"),
            ("ngx_http_modsecurity_pcre_malloc_init", "static ngx_pool_t *"),
            ("ngx_http_modsecurity_pcre_malloc_done", "static void"),
        ):
            source += "\n" + result + "\n" + function_definition(module, name) + "\n"
    else:
        source += "#define TEST_PCRE1 0\n" + PCRE2
    source += NATIVE
    source += "\nstatic ngx_int_t\n" + function_definition(
        logging, "ngx_http_modsecurity_log_handler") + "\n"
    source += "\nstatic ngx_int_t\n" + function_definition(
        module, "ngx_http_modsecurity_redirect_failed") + "\n"
    source += "\nstatic int\n" + function_definition(
        module, "ngx_http_modsecurity_process_intervention") + "\n"
    return source + CASES


class NativeLoggingRuntimeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        flags = shlex.split(os.environ.get("CFLAGS", ""))
        cls.wrapper = shlex.split(os.environ.get("TEST_RUNTIME_WRAPPER", ""))
        cls.binaries = {
            variant: build_program(cls, program(variant == "pcre1"),
                                   f"native-logging-{variant}", flags)
            for variant in ("pcre1", "pcre2")
        }

    def case(self, name: str, parameter: int = 1) -> None:
        for variant, binary in self.binaries.items():
            with self.subTest(variant=variant):
                result = subprocess.run(
                    [*self.wrapper, str(binary), name, str(parameter)],
                    capture_output=True, text=True, check=False, timeout=60,
                )
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    # The four cases below are the native logging cases of #377's
    # tests/test_lifecycle_runtime.py, without its transaction owner changes.

    def test_audit_result_is_checked_and_attempted_once(self):
        for result in (-1, 0, 1, 2):
            with self.subTest(result=result):
                self.case("log-result", result)

    def test_audit_reentry_cannot_repeat_native_call(self):
        for result in (0, 1):
            with self.subTest(result=result):
                self.case("log-reenter", result)

    def test_missing_native_transaction_does_not_call_audit(self):
        self.case("log-missing", 1)

    def test_disabled_context_does_not_call_audit(self):
        self.case("log-no-context", 1)

    def test_pcre_pool_of_the_caller_is_restored(self):
        self.case("log-nested-pool")

    def test_early_logging_runs_once_and_keeps_the_status(self):
        for scenario in ("early", "early-sent"):
            for result in (-1, 0, 1, 2):
                with self.subTest(scenario=scenario, result=result):
                    self.case(scenario, result)

    def test_late_redirect_and_no_intervention_log_in_the_log_phase(self):
        for scenario in ("late", "redirect", "none"):
            for result in (0, 1):
                with self.subTest(scenario=scenario, result=result):
                    self.case(scenario, result)

    # The response body phase that the log handler runs for a response
    # which was sent without its last buffer (GHSA-jqxg).

    def test_late_response_body_phase_runs_once_before_logging(self):
        for scenario in ("body", "body-reenter", "body-post-action"):
            with self.subTest(scenario=scenario):
                self.case(scenario)

    def test_late_response_body_intervention_is_logged_not_applied(self):
        for scenario in ("body-deny", "body-redirect", "body-deny-quiet"):
            with self.subTest(scenario=scenario):
                self.case(scenario)

    def test_late_response_body_phase_is_skipped(self):
        for scenario in ("body-header-only", "body-post-action-header-only",
                         "body-upgrade", "body-post-action-upgrade",
                         "body-not-sent",
                         "body-not-processed", "body-done",
                         "body-intervention", "body-subrequest",
                         "body-missing"):
            with self.subTest(scenario=scenario):
                self.case(scenario)


if __name__ == "__main__":
    unittest.main()

"""Exercise the decisions of the response body filter through its source.

ngx_http_modsecurity_body_filter() and its helpers are compiled from src/ with
small NGINX and libModSecurity doubles. The double of
ngx_http_modsecurity_process_intervention() returns any result at any call, so
the cases include the ones nginx's own filters do not produce: an intervention
in the body filter while the response header is still held back.
modsecurity-phase4-mode*.t cover the native NGINX behaviour.

Run from the repository root with GCC or Clang:

    CC=gcc python3 -m unittest discover -s tests -p test_response_body_phase_runtime.py -v

Or from a Visual Studio developer command prompt with MSVC:

    set CC=cl
    python -m unittest discover -s tests -p test_response_body_phase_runtime.py -v

CFLAGS adds compiler flags, for example -fsanitize=address,undefined.
"""

from __future__ import annotations

import os
from pathlib import Path
import shlex
import subprocess
import unittest

from runtime_harness import build_program, function_definition

ROOT = Path(__file__).resolve().parents[1]

PREAMBLE = r"""
#ifdef _MSC_VER
#define _CRT_SECURE_NO_WARNINGS
#endif
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define MODSECURITY_SANITY_CHECKS 0
typedef unsigned char u_char;
typedef intptr_t ngx_int_t;
typedef uintptr_t ngx_uint_t;
typedef struct { int unused; } ngx_log_t;
typedef struct { int unused; } ngx_pool_t;
typedef struct { int unused; } Transaction;
typedef struct { int unused; } ModSecurityIntervention;
typedef struct { ngx_log_t *log; unsigned buffered; } ngx_connection_t;
typedef struct { unsigned cacheable:1; } ngx_http_upstream_t;
typedef struct { int unused; } ngx_open_file_t;
typedef struct ngx_http_request_s ngx_http_request_t;
typedef struct {
    u_char *pos, *last;
    long file_pos, file_last;
    unsigned last_buf:1;
} ngx_buf_t;
typedef struct ngx_chain_s { ngx_buf_t *buf; struct ngx_chain_s *next; } ngx_chain_t;
"""

DOUBLES = r"""
struct ngx_http_request_s {
    ngx_pool_t *pool;
    ngx_connection_t *connection;
    ngx_http_upstream_t *upstream;
    ngx_http_modsecurity_ctx_t *ctx;
    ngx_int_t (*content_handler)(ngx_http_request_t *r);
    struct { ngx_uint_t status; } headers_out;
    unsigned header_sent:1;
    unsigned header_only:1;
    unsigned error_page:1;
    unsigned filter_finalize:1;
};
#define NGX_OK 0
#define NGX_ERROR (-1)
#define NGX_AGAIN (-2)
#define NGX_LOG_ERR 4
#define NGX_HTTP_PRECONDITION_FAILED 412
#define NGX_HTTP_INTERNAL_SERVER_ERROR 500
#define dd(...) ((void) 0)
#define ngx_log_debug0(level, log, err, fmt) ((void) 0)
#define ngx_http_modsecurity_pcre_malloc_init(x) NULL
#define ngx_http_modsecurity_pcre_malloc_done(x) (void)x
#define CHECK(condition) do { if (!(condition)) { \
    fprintf(stderr, "line %d: %s\n", __LINE__, #condition); return 1; \
} } while (0)

static int ngx_http_modsecurity_module;

/* results[n] is the result of the call n + 1 */
static int results[4], intervention_calls, redirect;
static int append_calls, append_result = 1, phase_calls, phase_result = 1;
static size_t appended;
static int next_calls, page_calls, redirect_calls, status_calls, error_calls;
static ngx_int_t page_status, page_result = NGX_ERROR;
static int updated_status;
static ngx_chain_t *next_chain;

static void
ngx_log_error(ngx_uint_t level, ngx_log_t *log, int err, const char *fmt)
{
    (void) level; (void) log; (void) err; (void) fmt;
    ++error_calls;
}

static ngx_http_modsecurity_ctx_t *
ngx_http_modsecurity_get_module_ctx(ngx_http_request_t *r)
{
    return r->ctx;
}

static ngx_uint_t
ngx_http_modsecurity_cache_hit(ngx_http_request_t *r)
{
    (void) r;
    return 0;
}

static int
ngx_http_modsecurity_process_intervention(Transaction *t, ngx_http_request_t *r,
    ngx_int_t early_log)
{
    int result = results[intervention_calls++];
    (void) t; (void) early_log;
    r->ctx->intervention_redirect = result > 0 && redirect ? 1 : 0;
    return result;
}

static int
msc_append_response_body(Transaction *t, const u_char *data, size_t size)
{
    (void) t; (void) data;
    ++append_calls; appended += size;
    return append_result;
}

static int
msc_process_response_body(Transaction *t)
{
    (void) t; ++phase_calls;
    return phase_result;
}

static void
msc_update_status_code(Transaction *t, int status)
{
    (void) t; ++status_calls; updated_status = status;
}

static ngx_int_t
next_body_filter(ngx_http_request_t *r, ngx_chain_t *in)
{
    (void) r; ++next_calls; next_chain = in;
    return NGX_OK;
}
static ngx_int_t (*ngx_http_next_body_filter)(ngx_http_request_t *r,
    ngx_chain_t *in) = next_body_filter;

static ngx_int_t
ngx_http_filter_finalize_request(ngx_http_request_t *r, void *module, ngx_int_t status)
{
    (void) r; (void) module; ++page_calls; page_status = status;
    return page_result;
}

static ngx_int_t
ngx_http_modsecurity_finalize_redirect(ngx_http_request_t *r, ngx_int_t status)
{
    (void) r; ++redirect_calls; page_status = status;
    return page_result;
}
"""

CASES = r"""
/*
 * More of the response comes after it has ended or been replaced: it is
 * neither inspected nor sent.  If a part of what was sent before is pending,
 * the next filter is called for that, without a buffer.
 */
static int
drops_the_rest(ngx_http_request_t *r, ngx_chain_t *in)
{
    int next = next_calls, appends = append_calls, phases = phase_calls;

    r->connection->buffered = 0;
    CHECK(ngx_http_modsecurity_body_filter(r, in) == NGX_OK);
    CHECK(next_calls == next && in->buf->pos == in->buf->last);

    r->connection->buffered = 1;
    next_chain = in;
    CHECK(ngx_http_modsecurity_body_filter(r, in) == NGX_OK);
    CHECK(next_calls == next + 1 && next_chain == NULL);

    CHECK(append_calls == appends && phase_calls == phases);
    return 0;
}

/*
 * The chain has a data buffer and the last one. The filter checks for an
 * intervention three times: after each append (1, 2) and after the response
 * body phase (3). "at" is the check that finds one; 0 is for none.
 */
static int
run(int at, int result, int header_sent, int phase)
{
    static u_char data[] = "response body";
    ngx_log_t log = {0};
    ngx_connection_t connection = {0};
    ngx_pool_t pool = {0};
    ngx_http_upstream_t upstream = {0};
    ngx_http_modsecurity_ctx_t ctx;
    ngx_http_request_t request = {0};
    ngx_buf_t first = {0}, last = {0};
    ngx_chain_t end = {0}, chain = {0};
    ngx_int_t rc;
    int ended = at != 0 || phase != 1;

    memset(&ctx, 0, sizeof(ctx));
    connection.log = &log;
    upstream.cacheable = 1;
    request.pool = &pool;
    request.connection = &connection;
    request.upstream = &upstream;
    request.ctx = &ctx;
    request.header_sent = header_sent ? 1 : 0;
    request.headers_out.status = 200;
    first.pos = data;
    first.last = data + sizeof(data) - 1;
    last.last_buf = 1;
    chain.buf = &first;
    chain.next = &end;
    end.buf = &last;
    if (at != 0) results[at - 1] = result;
    phase_result = phase;

    rc = ngx_http_modsecurity_body_filter(&request, &chain);

    /* nothing after the intervention is given to the library */
    CHECK(append_calls == (at == 1 ? 1 : 2));
    CHECK(appended == sizeof(data) - 1);
    CHECK(phase_calls == (at == 1 || at == 2 ? 0 : 1));
    CHECK(ctx.response_body_processed == (unsigned) phase_calls);
    CHECK(intervention_calls == (at != 0 ? at : 3));
    CHECK(error_calls == (at == 0 && phase != 1));
    CHECK(ctx.intervention_triggered == (unsigned) ended);

    if (!ended) {
        CHECK(rc == NGX_OK && next_calls == 1 && next_chain == &chain);
        CHECK(first.pos == data && upstream.cacheable && !request.error_page);
        CHECK(page_calls == 0 && redirect_calls == 0 && status_calls == 0);
        return drops_the_rest(&request, &chain);
    }

    /* the buffers of this call are not sent */
    CHECK(next_calls == 0);

    if (at == 0) {
        result = NGX_HTTP_INTERNAL_SERVER_ERROR;
        CHECK(ctx.intervention_status == result);
        CHECK(request.error_page == (header_sent ? 0U : 1U));
        CHECK(status_calls == !header_sent);
        CHECK(header_sent || updated_status == result);
    } else {
        CHECK(!request.error_page && status_calls == 0);
    }

    if (result > 0 && !header_sent) {
        /* the response is replaced */
        CHECK(page_calls == !redirect && redirect_calls == redirect);
        CHECK(page_status == result && rc == page_result);
        CHECK(ctx.response_replaced == (page_result == NGX_AGAIN ? 1U : 0U));
        CHECK(upstream.cacheable);
        if (ctx.response_replaced) return drops_the_rest(&request, &chain);
    } else {
        /* the response is ended where it is */
        CHECK(rc == NGX_ERROR && !upstream.cacheable);
        CHECK(page_calls == 0 && redirect_calls == 0 && !ctx.response_replaced);
    }
    return 0;
}

int
main(int argc, char **argv)
{
    CHECK(argc == 7);
    redirect = atoi(argv[5]);
    page_result = atoi(argv[6]);
    return run(atoi(argv[1]), atoi(argv[2]), atoi(argv[3]), atoi(argv[4]));
}
"""


def context_struct(header: str) -> str:
    name = "} ngx_http_modsecurity_ctx_t;"
    end = header.index(name)
    return header[header.rindex("typedef struct {", 0, end):end] + name + "\n"


def program() -> str:
    header = (ROOT / "src/ngx_http_modsecurity_common.h").read_text(encoding="utf-8")
    source = (ROOT / "src/ngx_http_modsecurity_body_filter.c").read_text(encoding="utf-8")
    code = PREAMBLE + context_struct(header) + DOUBLES
    for name, result in (
        ("ngx_http_modsecurity_body_intervention", "static ngx_int_t"),
        ("ngx_http_modsecurity_body_internal_error", "static ngx_int_t"),
        ("ngx_http_modsecurity_drop_body", "static ngx_int_t"),
        ("ngx_http_modsecurity_header_only_after_page", "static void"),
        ("ngx_http_modsecurity_body_filter", "static ngx_int_t"),
    ):
        code += f"\n{result}\n{function_definition(source, name)}\n"
    return code + CASES


class ResponseBodyPhaseRuntimeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.binary = build_program(cls, program(), "response-body-phase",
                                   shlex.split(os.environ.get("CFLAGS", "")))

    def case(self, at: int, result: int, header_sent: bool, phase: int = 1,
             redirect: bool = False, page: int = -1) -> None:
        arguments = [at, result, int(header_sent), phase, int(redirect), page]
        with self.subTest(at=at, result=result, header_sent=header_sent,
                          phase=phase, redirect=redirect, page=page):
            done = subprocess.run(
                [str(self.binary), *map(str, arguments)],
                capture_output=True, text=True, check=False, timeout=60)
            self.assertEqual(done.returncode, 0, done.stdout + done.stderr)

    def test_no_intervention_forwards_the_whole_chain(self) -> None:
        for header_sent in (False, True):
            self.case(0, 0, header_sent)

    def test_intervention_after_the_header_ends_the_response(self) -> None:
        # the limit on the body size (1, 2) and a phase 4 rule (3)
        for at in (1, 2, 3):
            self.case(at, -1, True)

    def test_intervention_before_the_header_replaces_the_response(self) -> None:
        for at in (1, 2, 3):
            for page in (-1, -2):
                self.case(at, 403, False, page=page)
                self.case(at, 302, False, redirect=True, page=page)

    def test_status_after_the_header_ends_the_response(self) -> None:
        # the phase 4 of a post_action
        for at in (1, 2, 3):
            self.case(at, 403, True)

    def test_failed_phase_ends_the_response(self) -> None:
        for phase in (0, -1, 2):
            for header_sent in (False, True):
                self.case(0, 0, header_sent, phase=phase)

    def test_intervention_comes_before_a_failed_phase(self) -> None:
        self.case(3, 403, False, phase=0)
        self.case(3, -1, True, phase=0)


if __name__ == "__main__":
    unittest.main()

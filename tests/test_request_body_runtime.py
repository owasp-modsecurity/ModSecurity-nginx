"""Read a request body from its file with small NGINX/SDK doubles.

ngx_http_modsecurity_append_request_body_file() from src/ is compiled with
doubles for NGINX and libModSecurity.  They let a read fail or end early, an
allocation fail, or the descriptor be closed.  The body must not pass
uninspected then, but the native suites (modsecurity*.t) cannot cause this.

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
ACCESS = ROOT / "src" / "ngx_http_modsecurity_access.c"


PREAMBLE = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _MSC_VER
typedef int64_t off_t;
typedef intptr_t ssize_t;
#else
#include <sys/types.h>
#endif
typedef unsigned char u_char;
typedef intptr_t ngx_int_t;
typedef uintptr_t ngx_uint_t;
typedef struct { size_t len; u_char *data; } ngx_str_t;
typedef struct { int unused; } ngx_pool_t;
typedef struct { int unused; } Transaction;
typedef struct { void *log; } ngx_connection_t;
typedef struct { int fd; ngx_str_t name; } ngx_file_t;
typedef struct { off_t file_pos, file_last; ngx_file_t *file; } ngx_buf_t;
typedef struct { Transaction *modsec_transaction; } ngx_http_modsecurity_ctx_t;
typedef struct {
    ngx_pool_t *pool; ngx_connection_t *connection; int header_sent;
} ngx_http_request_t;
#define NGX_OK 0
#define NGX_ERROR (-1)
#define NGX_DONE (-4)
#define NGX_HTTP_FORBIDDEN 403
#define NGX_INVALID_FILE (-1)
#define NGX_LOG_ALERT 2
#define NGX_LOG_INFO 7
#define ngx_read_file_n "pread()"
#define ngx_min(val1, val2) ((val1 > val2) ? (val2) : (val1))
#define CHECK(condition) do { if (!(condition)) { \
    fprintf(stderr, "line %d: %s\n", __LINE__, #condition); return 1; \
} } while (0)
"""

DOUBLES = r"""
#define CHUNK NGX_HTTP_MODSECURITY_FILE_READ_SIZE
#define FILE_SIZE (3 * CHUNK + 1)

/* the file, and what libModSecurity got of it */
static u_char disk[FILE_SIZE], inspected[FILE_SIZE], scratch[CHUNK];
static size_t inspected_len;

/* the call, counted from 1, at which something happens; 0: never */
static int read_error_at, read_short_at, append_stops_at, intervention_at;
static int alloc_fails, intervention;
static ssize_t short_size;

static int reads, appends, allocs, frees, alerts, bad_arguments;

static void
ngx_log_error(ngx_uint_t level, void *log, int err, const char *fmt, ...)
{
    (void) log; (void) err; (void) fmt;
    if (level == NGX_LOG_ALERT) ++alerts;
}

static void *
ngx_palloc(ngx_pool_t *pool, size_t size)
{
    (void) pool;
    if (alloc_fails) return NULL;
    if (size != sizeof(scratch)) bad_arguments = 1;
    ++allocs;
    return scratch;
}

static ngx_int_t
ngx_pfree(ngx_pool_t *pool, void *p)
{
    (void) pool;
    if (p != scratch) bad_arguments = 1;
    ++frees;
    return NGX_OK;
}

static ssize_t
ngx_read_file(ngx_file_t *file, u_char *buf, size_t size, off_t offset)
{
    (void) file;
    ++reads;
    if (buf != scratch || size == 0 || size > sizeof(scratch) || offset < 0
        || (size_t) offset + size > sizeof(disk))
    {
        bad_arguments = 1;
        return NGX_ERROR;
    }
    if (reads == read_error_at) return NGX_ERROR;
    if (reads == read_short_at) size = (size_t) short_size;
    memcpy(buf, disk + offset, size);
    return (ssize_t) size;
}

static int
msc_append_request_body(Transaction *t, const u_char *data, size_t size)
{
    (void) t;
    ++appends;
    if (inspected_len + size > sizeof(inspected)) {
        bad_arguments = 1;
        return 1;
    }
    memcpy(inspected + inspected_len, data, size);
    inspected_len += size;
    return appends == append_stops_at ? 0 : 1;
}

static int
ngx_http_modsecurity_access_process_intervention(ngx_http_request_t *r,
    ngx_http_modsecurity_ctx_t *ctx, ngx_int_t early_log)
{
    (void) r; (void) ctx; (void) early_log;
    return appends == intervention_at ? intervention : 0;
}
"""

CASES = r"""
/* The part of the file before "end" was inspected, and nothing after it. */
static int
inspected_up_to(off_t start, off_t end)
{
    return !bad_arguments && inspected_len == (size_t) (end - start)
           && memcmp(inspected, disk + start, inspected_len) == 0;
}

int
main(int argc, char **argv)
{
    ngx_pool_t pool = {0};
    ngx_connection_t connection = {0};
    Transaction transaction = {0};
    ngx_http_modsecurity_ctx_t ctx = {0};
    ngx_http_request_t request = {0};
    ngx_file_t file = {0};
    ngx_buf_t buffer = {0};
    const char *scenario;
    ngx_int_t rc;
    long value;
    size_t i;

    CHECK(argc == 3);
    scenario = argv[1];
    value = atol(argv[2]);

    /* no two chunks are the same */
    for (i = 0; i < sizeof(disk); ++i) disk[i] = (u_char) (i % 251);

    ctx.modsec_transaction = &transaction;
    request.pool = &pool;
    request.connection = &connection;
    file.fd = 3;
    buffer.file = &file;
    buffer.file_last = FILE_SIZE;

#define APPEND_FILE() \
    ngx_http_modsecurity_append_request_body_file(&request, &ctx, &buffer)

    if (strcmp(scenario, "size") == 0) {
        buffer.file_last = (off_t) value;
        CHECK(APPEND_FILE() == NGX_OK);
        CHECK(inspected_up_to(0, buffer.file_last));
        CHECK(reads == (value + CHUNK - 1) / CHUNK && appends == reads);

    } else if (strcmp(scenario, "start") == 0) {
        buffer.file_pos = (off_t) value;
        CHECK(APPEND_FILE() == NGX_OK);
        CHECK(inspected_up_to(buffer.file_pos, FILE_SIZE));

    } else if (strcmp(scenario, "read-error") == 0) {
        read_error_at = (int) value;
        CHECK(APPEND_FILE() == NGX_ERROR);
        CHECK(reads == value && inspected_up_to(0, (off_t) (value - 1) * CHUNK));

    } else if (strcmp(scenario, "short-read") == 0) {
        /* the second read gets less than it asked for: the file has ended */
        read_short_at = 2;
        short_size = (ssize_t) value;
        CHECK(APPEND_FILE() == NGX_ERROR);
        CHECK(reads == 2 && alerts == 1 && inspected_up_to(0, CHUNK));

    } else if (strcmp(scenario, "no-memory") == 0) {
        alloc_fails = 1;
        CHECK(APPEND_FILE() == NGX_ERROR);
        CHECK(reads == 0 && appends == 0);

    } else if (strcmp(scenario, "closed") == 0) {
        /* only after the response header there is nothing left to enforce */
        file.fd = NGX_INVALID_FILE;
        request.header_sent = (int) value;
        CHECK(APPEND_FILE() == (value ? NGX_DONE : NGX_ERROR));
        CHECK(reads == 0 && appends == 0 && alerts == !value);

    } else if (strcmp(scenario, "partial") == 0) {
        /* ProcessPartial: the library takes no more of the body */
        append_stops_at = (int) value;
        CHECK(APPEND_FILE() == NGX_DONE);
        CHECK(reads == value && appends == value);

    } else if (strcmp(scenario, "intervention") == 0) {
        /* a status to answer with, or a negative one after the header */
        intervention_at = 2;
        intervention = (int) value;
        rc = APPEND_FILE();
        CHECK(rc == (value > 0 ? value : NGX_ERROR));
        CHECK(reads == 2 && appends == 2);

    } else {
        return 2;
    }

    CHECK(!bad_arguments && allocs == frees);
    return 0;
}
"""


def program(access: str) -> str:
    size = re.search(r"^#define NGX_HTTP_MODSECURITY_FILE_READ_SIZE .*$", access, re.MULTILINE)
    if size is None:
        raise AssertionError("NGX_HTTP_MODSECURITY_FILE_READ_SIZE is not defined")
    function = function_definition(access, "ngx_http_modsecurity_append_request_body_file")
    return f"{PREAMBLE}{size.group()}\n{DOUBLES}\nstatic ngx_int_t\n{function}\n{CASES}"


class RequestBodyRuntimeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.binary = build_program(cls, program(ACCESS.read_text(encoding="utf-8")),
                                   "request_body")

    def case(self, scenario: str, *values: int) -> None:
        for value in values:
            with self.subTest(scenario=scenario, value=value):
                result = subprocess.run(
                    [str(self.binary), scenario, str(value)],
                    capture_output=True, text=True, check=False, timeout=10,
                )
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_file_is_read_in_chunks(self):
        self.case("size", 0, 1, 65535, 65536, 65537, 131072, 3 * 65536 + 1)

    def test_only_the_part_in_the_buffer_is_read(self):
        self.case("start", 1, 65536, 70000)

    def test_read_error_is_not_ignored(self):
        self.case("read-error", 1, 2, 4)

    def test_file_that_ends_early_is_not_ignored(self):
        self.case("short-read", 0, 1, 65535)

    def test_failed_allocation_is_not_ignored(self):
        self.case("no-memory", 0)

    def test_closed_file_is_ignored_only_after_the_response_header(self):
        self.case("closed", 0, 1)

    def test_reading_stops_when_the_library_takes_no_more(self):
        self.case("partial", 1, 3)

    def test_reading_stops_at_an_intervention(self):
        self.case("intervention", 403, 302, -1)


if __name__ == "__main__":
    unittest.main()

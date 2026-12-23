# Tests

Those are nginx test files. You can copy those files into yours nginx test
tree, to perform the tests using the "prove" utility.

For more information about those tests, read the subsection "Testing your
patch" on the project's README file.

The official NGINX test suite has moved from Mercurial to GitHub. Use these
maintained sources:

- [NGINX test suite](https://github.com/nginx/nginx-tests)
- [How to run nginx-tests](https://github.com/nginx/nginx-tests/blob/master/README)
- [Official HTTP/2 tests](https://github.com/nginx/nginx-tests/blob/master/h2_http2.t)
- [Official HTTP/3 request-body tests](https://github.com/nginx/nginx-tests/blob/master/h3_request_body.t)
- [Official HTTP/3 client library](https://github.com/nginx/nginx-tests/blob/master/lib/Test/Nginx/HTTP3.pm)

## HTTP protocol regression coverage

The nginx integration tests deliberately cover all supported HTTP versions:

- **HTTP/1.0 and HTTP/1.1:** `modsecurity-http1-protocols.t` sends
  requests of both versions to rules on `REQUEST_PROTOCOL`, so it checks
  the protocol version the connector passes to libmodsecurity.
- **HTTP/2:** the `modsecurity-h2*.t`, `modsecurity-proxy-h2.t`,
  `modsecurity-request-body-h2.t`, `modsecurity-incomplete-request-line.t`,
  `modsecurity-phase4-mode-h2.t`, response-header and response-location
  suites use
  `listen 127.0.0.1:PORT;` with `http2 on;` in the relevant server. The
  `http2` directive exists since nginx 1.25.1 (our CI starts at 1.28);
  with an older nginx these suites are skipped.
  `http2 on;` applies to every listener of the server, so a listener next
  to the HTTP/2 one also accepts HTTP/2 with prior knowledge, and HTTP/1.x
  remains available on all of them.
- **HTTP/3:** `modsecurity-h3-connection-headers.t` uses a QUIC UDP
  listener, explicit `http3 on;`, TLS 1.3, and nginx-tests' real HTTP/3
  client. Along with response headers, it covers the request protocol,
  phase-1 and phase-2 decisions, GET/POST handling, request-body
  inspection (with an upstream that echoes the body it received), and
  redirects. `modsecurity-phase4-mode-h3.t` covers interventions that come
  after the response header has been sent. They require
  nginx built with `http_v3` (and the default proxy, rewrite and ssi
  modules), the CryptX Perl module, and the `openssl` command.
- **Native Windows:** nginx for Windows accepts only TCP connections, so it
  cannot serve a QUIC listener, and the Windows CI builds nginx without
  `http_v3`. The HTTP/3 suites therefore skip there; the HTTP/1.0,
  HTTP/1.1 and HTTP/2 tests still run.
  A skip is not evidence that HTTP/3 works on Windows.

Official documentation:
- https://nginx.org/en/docs/http/ngx_http_v2_module.html
- https://nginx.org/en/docs/http/ngx_http_v3_module.html
- https://nginx.org/en/docs/quic.html
- https://nginx.org/en/docs/windows.html

## Native intervention regressions

test_native_intervention_runtime.py is not an nginx test. It compiles
ngx_http_modsecurity_process_intervention() with stand-ins for nginx and
libModSecurity, and needs only Python 3 and a C compiler. Run it from the
top of the repository:

    CC=gcc python3 -m unittest discover -s tests -p 'test_native_intervention_runtime.py' -v

On Windows, run it from a Visual Studio Developer Command Prompt:

    set CC=cl
    python -m unittest discover -s tests -p test_native_intervention_runtime.py -v

## Response body phase regressions

test_response_body_phase_runtime.py compiles
ngx_http_modsecurity_body_filter() in the same way. It covers what the body
filter does with an intervention or a failed phase, before and after the
response header has been sent:

    CC=gcc python3 -m unittest discover -s tests -p 'test_response_body_phase_runtime.py' -v

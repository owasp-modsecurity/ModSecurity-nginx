#!/usr/bin/perl

#
# ModSecurity connector for nginx, http://www.modsecurity.org/
# Copyright (c) 2026 OWASP Foundation (http://www.owasp.org/)
#
# You may not use this file except in compliance with
# the License.  You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# If any of the files related to licensing are missing or if you have any
# other questions related to licensing please contact OWASP.
#

# Tests for ModSecurity module with error_page for a request whose request
# line nginx did not accept (400, 414): the rules run and log on the error
# page pass, but their phase 1 and 2 interventions are not enforced, and the
# client gets nginx's response with the custom error page.  The rules of
# phases 3 and 4 inspect that response and are enforced as for any other
# response.  A request whose request line nginx accepted and that it
# rejected later (no Host header, a "return" in the rewrite phase) is
# inspected and blocked like any other.

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http rewrite/);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    client_header_buffer_size 128;
    large_client_header_buffers 2 512;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        error_page 400 414 494 505 /err.html;

        modsecurity on;
        modsecurity_rules '
            SecRuleEngine On
            SecRule &REQUEST_HEADERS:Host "@eq 0" "id:11,phase:1,deny,status:403,log,msg:\'no Host\'"
            SecRule REQUEST_URI "@rx ^$" "id:12,phase:2,deny,status:403,log,msg:\'empty URI, method [%{REQUEST_METHOD}]\'"
            SecRule REQUEST_HEADERS:X-Attack "@contains attack" "id:13,phase:1,deny,status:403,log"
        ';

        location = /err.html {
            root %%TESTDIR%%/http;
        }

        # rejected in the rewrite phase, after nginx accepted the request
        # line
        location = /reject {
            return 400;
        }
    }

    # with recursive_error_pages, nginx does not set r->error_page
    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        recursive_error_pages on;
        error_page 400 /err.html;

        modsecurity on;
        modsecurity_rules '
            SecRuleEngine On
            SecRule REQUEST_URI "@rx ^$" "id:20,phase:1,deny,status:403,log,msg:\'recursive\'"
        ';

        location = /err.html {
            root %%TESTDIR%%/http;
        }
    }

    # a phase 3 rule on the error page response is enforced
    server {
        listen       127.0.0.1:8082;
        server_name  localhost;

        error_page 400 /err.html;

        modsecurity on;
        modsecurity_rules '
            SecRuleEngine On
            SecRule REQUEST_URI "@rx ^$" "id:30,phase:2,deny,status:403,log,msg:\'empty URI\'"
            SecRule RESPONSE_HEADERS:X-Leak "@contains leak" "id:31,phase:3,deny,status:406,log,msg:\'response rule\'"
        ';

        location = /err.html {
            add_header X-Leak leak always;
            root %%TESTDIR%%/http;
        }
    }

    # a phase 1 redirect is logged, not applied: no Location
    server {
        listen       127.0.0.1:8083;
        server_name  localhost;

        error_page 400 /err.html;

        modsecurity on;
        modsecurity_rules '
            SecRuleEngine On
            SecRule REQUEST_URI "@rx ^$" "id:40,phase:1,status:302,redirect:http://www.example.com/r,log,msg:\'redirect\'"
        ';

        location = /err.html {
            root %%TESTDIR%%/http;
        }
    }
}

EOF

my $custom_txt = "This is a custom error page.";

mkdir($t->testdir() . '/http');
$t->write_file("/http/err.html", $custom_txt);

$t->run()->plan(30);

###############################################################################

# a URI nginx rejects: the rules run and log, the client gets nginx's 400

like(http(<<EOF), qr/^HTTP\/1\.1 400 .*$custom_txt/s, 'invalid URI: 400');
GET /../x HTTP/1.1
Host: localhost
Connection: close

EOF

# a request line too long for the buffers: the client gets nginx's 414

like(http_get('/' . 'x' x 1200), qr/^HTTP\/1\.1 414 .*$custom_txt/s,
	'too long URI: 414');

# a request line nginx cannot parse

like(http("GET /x HTTP/1.1 junk\r\nHost: localhost\r\n\r\n"),
	qr/^HTTP\/1\.1 400 .*$custom_txt/s, 'malformed request line: 400');

# the same with HEAD

like(http("HEAD /" . ('x' x 1200) . " HTTP/1.1\r\nHost: localhost\r\n\r\n"),
	qr/^HTTP\/1\.1 414 /, 'too long URI, HEAD: 414');

# a version nginx does not support, and a line nginx stops parsing after
# the URI; nginx changes any method but HEAD to GET for the error page, the
# rules get the method of the line however far nginx parsed it

like(http("DELETE /x HTTP/2.0\r\nHost: localhost\r\n\r\n"),
	qr/^HTTP\/1\.1 505 /, 'unsupported version: 505');
like(http("DELETE /x Y\r\nHost: localhost\r\n\r\n"),
	qr/^HTTP\/1\.1 400 .*$custom_txt/s, 'unparsed protocol: 400');
like(http("DELETE /../y HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"),
	qr/^HTTP\/1\.1 400 .*$custom_txt/s, 'invalid URI, DELETE: 400');
like(http("DELETE /" . ('y' x 1200) . " HTTP/1.1\r\nHost: localhost\r\n\r\n"),
	qr/^HTTP\/1\.1 414 /, 'too long URI, DELETE: 414');
like(http("FOO /z Y\r\nHost: localhost\r\n\r\n"),
	qr/^HTTP\/1\.1 400 .*$custom_txt/s, 'unknown method, unparsed protocol: 400');

# recursive_error_pages

like(http("GET /../x HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
	socket => IO::Socket::INET->new('127.0.0.1:' . port(8081))),
	qr/^HTTP\/1\.1 400 .*$custom_txt/s, 'recursive_error_pages: 400');

# the phase 1 and 2 interventions are not enforced, but a phase 3 rule on
# the response of the error page is (its own status shows which rule
# answered)

like(http("GET /../x HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
	socket => IO::Socket::INET->new('127.0.0.1:' . port(8082))),
	qr/^HTTP\/1\.1 406 /, 'rejected request line: phase 3 rule enforced');

# a phase 1 redirect: nginx's 400 with the custom page, no Location

my $r = http("GET /../x HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
	socket => IO::Socket::INET->new('127.0.0.1:' . port(8083)));
like($r, qr/^HTTP\/1\.1 400 .*$custom_txt/s,
	'rejected request line: redirect not applied');
unlike($r, qr/^Location:/mi, 'rejected request line: no Location');

# the request line was accepted: a missing Host header is blocked

like(http(<<EOF), qr/^HTTP\/1\.1 403 /, 'no Host: 403');
GET /x HTTP/1.1
Connection: close

EOF

# the request line was accepted, a header too large for the buffers: nginx
# has not read the Host header after it, and the rule on a missing Host
# blocks the request

like(http("GET /x HTTP/1.1\r\nX-Big: " . ('a' x 600) . "\r\nHost: localhost\r\n"
	. "Connection: close\r\n\r\n"), qr/^HTTP\/1\.1 403 /,
	'header too large: 403');

# the request line was accepted, the request rejected in the rewrite phase:
# a header rule blocks it

like(http(<<EOF), qr/^HTTP\/1\.1 403 /, 'rewrite-phase 400: header blocked');
GET /reject HTTP/1.1
Host: localhost
X-Attack: attack
Connection: close

EOF

like(http(<<EOF), qr/^HTTP\/1\.1 400 .*$custom_txt/s,
GET /reject HTTP/1.1
Host: localhost
Connection: close

EOF
	'rewrite-phase 400: clean request, custom page');

$t->stop();

my $log = $t->read_file('error.log');

# nginx has read no header of the request: the rule on a missing Host
# matches in phase 1, and the rules of phase 2 run too

like($log, qr/id "11".*no Host.*request: "GET \/\.\.\/x /,
	'rejected request line: phase 1 logged');
like($log, qr/id "12".*method \[GET\].*not enforced.*request: "GET \/\.\.\/x /,
	'rejected request line: phase 2 logged, not enforced');
like($log, qr/id "12".*method \[HEAD\].*request: "HEAD \/x/,
	'rejected request line, HEAD: method of the line');
like($log, qr/id "12".*method \[DELETE\].*request: "DELETE \/x Y"/,
	'unparsed protocol: method of the line');
like($log, qr/id "12".*method \[DELETE\].*request: "DELETE \/x HTTP\/2\.0"/,
	'unsupported version: method of the line');
like($log, qr/id "12".*method \[DELETE\].*request: "DELETE \/\.\.\/y /,
	'invalid URI, DELETE: method of the line');
like($log, qr/id "12".*method \[DELETE\].*request: "DELETE \/y/,
	'too long URI, DELETE: method of the line');
like($log, qr/id "12".*method \[FOO\].*request: "FOO \/z Y"/,
	'unknown method: method of the line');
like($log, qr/id "20".*recursive.*not enforced/, 'recursive_error_pages: logged');
like($log, qr/id "30".*empty URI.*not enforced.*request: "GET \/\.\.\/x /,
	'phase 3 server: phase 2 rule not enforced');
like($log, qr/id "31".*response rule.*request: "GET \/\.\.\/x /,
	'phase 3 rule: logged');
unlike($log, qr/id "31".*not enforced/, 'phase 3 rule: enforced, not marked');
like($log, qr/id "40".*redirect.*not enforced.*request: "GET \/\.\.\/x /,
	'rejected request line: redirect logged, not enforced');

###############################################################################

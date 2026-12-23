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

# Tests for ModSecurity module with error_page for a request whose body
# framing nginx refused: Content-Length with Transfer-Encoding, or
# Transfer-Encoding on HTTP/1.0 (400), an unknown Transfer-Encoding (501),
# or the request itself: TRACE, CONNECT with a body (405, or 400 since nginx
# 1.31.3).
# The error page pass does not read the body (it would wait for the length
# nginx has refused until client_body_timeout, and the client would get no
# response), and the body does not reach a named location either.  A
# chunked body nginx accepted is still inspected.

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

use IO::Select;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy/);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    client_body_timeout 5s;
    lingering_timeout 1s;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        error_page 400 405 501 /err.html;

        modsecurity on;
        modsecurity_rules '
            SecRuleEngine On
            SecRequestBodyAccess On
            SecRule REQUEST_BODY "@contains attack" "id:11,phase:2,deny,status:403,log,msg:\'body attack\'"
        ';

        location = /err.html {
            root %%TESTDIR%%/http;
        }

        location / {
            proxy_pass http://127.0.0.1:8081;
        }

        # an internal redirect of an accepted request
        location = /redirect {
            error_page 418 = @inspect;
            return 418;
        }

        location @inspect {
            proxy_pass http://127.0.0.1:8081;
        }
    }

    # the error_page target is a proxied named location
    server {
        listen       127.0.0.1:8082;
        server_name  localhost;

        error_page 400 405 501 = @backend;

        modsecurity on;
        modsecurity_rules '
            SecRuleEngine On
            SecRequestBodyAccess On
            SecRule REQUEST_BODY "@contains attack" "id:21,phase:2,deny,status:403,log,msg:\'body attack\'"
        ';

        location @backend {
            proxy_pass http://127.0.0.1:8081;
        }
    }

    # recursive_error_pages, after a phase 1 block
    server {
        listen       127.0.0.1:8083;
        server_name  localhost;

        recursive_error_pages on;
        error_page 400 403 501 = @backend;

        modsecurity on;
        modsecurity_rules '
            SecRuleEngine On
            SecRequestBodyAccess On
            SecRule REQUEST_HEADERS:Transfer-Encoding "@rx gzip" "id:31,phase:1,deny,status:403,log"
        ';

        location @backend {
            proxy_pass http://127.0.0.1:8081;
        }
    }

    # recursive_error_pages, after a phase 1 block, to a proxied URI
    server {
        listen       127.0.0.1:8087;
        server_name  localhost;

        recursive_error_pages on;
        error_page 400 403 501 /proxied;

        modsecurity on;
        modsecurity_rules '
            SecRuleEngine On
            SecRequestBodyAccess On
            SecRule REQUEST_HEADERS:Transfer-Encoding "@rx gzip" "id:41,phase:1,deny,status:403,log"
        ';

        location = /proxied {
            proxy_pass http://127.0.0.1:8081;
        }
    }

    # recursive_error_pages, a 413 for the refused length
    server {
        listen       127.0.0.1:8084;
        server_name  localhost;

        recursive_error_pages on;
        error_page 400 405 413 501 /err.html;

        modsecurity on;
        modsecurity_rules '
            SecRuleEngine On
            SecRequestBodyAccess On
        ';

        location = /err.html {
            root %%TESTDIR%%/http;
        }
    }

    # the first error_page target reads the body, without the module
    server {
        listen       127.0.0.1:8085;
        server_name  localhost;

        recursive_error_pages on;
        error_page 400 501 = @first;

        modsecurity on;
        modsecurity_rules '
            SecRuleEngine On
            SecRequestBodyAccess On
        ';

        location @first {
            modsecurity off;
            proxy_pass http://127.0.0.1:8086;
            proxy_intercept_errors on;
            error_page 404 = @second;
        }

        location @second {
            proxy_pass http://127.0.0.1:8081;
        }
    }

    server {
        listen       127.0.0.1:8086;
        server_name  localhost;

        location / {
            return 404;
        }
    }

}

EOF

my $custom_txt = "This is a custom error page.";

mkdir($t->testdir() . '/http');
$t->write_file("/http/err.html", $custom_txt);

$t->run_daemon(\&backend);
$t->run()->waitforsocket('127.0.0.1:' . port(8081))
	or die "backend did not start";
$t->plan(20);

###############################################################################

# nginx refuses the framing and announces a body it will not read: the
# client gets the error page at once, not nothing after client_body_timeout

TODO: {
local $TODO = 'nginx accepts it' unless $t->has_version('1.21.1');

like(http(<<EOF), qr/^HTTP\/1\.1 400 .*$custom_txt/s, 'CL and TE: 400');
POST / HTTP/1.1
Host: localhost
Content-Length: 1000
Transfer-Encoding: chunked
Connection: close

EOF

}

TODO: {
local $TODO = 'nginx accepts it' unless $t->has_version('1.21.2');

like(http(<<EOF), qr/^HTTP\/1\.1 400 .*$custom_txt/s, 'HTTP/1.0 TE: 400');
POST / HTTP/1.0
Content-Length: 1000
Transfer-Encoding: chunked

EOF

}

like(http(<<EOF), qr/^HTTP\/1\.1 501 .*$custom_txt/s, 'unknown TE: 501');
POST / HTTP/1.1
Host: localhost
Content-Length: 1000
Transfer-Encoding: gzip
Connection: close

EOF

# the client sends a chunked body: the module does not read it by the
# Content-Length nginx refused

TODO: {
local $TODO = 'nginx accepts it' unless $t->has_version('1.21.1');

like(http("POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 12\r\n"
	. "Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
	. "6\r\nattack\r\n0\r\n\r\n"),
	qr/^HTTP\/1\.1 400 .*$custom_txt/s, 'CL and TE, chunked body: 400');

}

# nginx refuses the method after it has parsed Content-Length

like(http(<<EOF), qr/^HTTP\/1\.1 405 .*$custom_txt/s, 'TRACE: 405');
TRACE / HTTP/1.1
Host: localhost
Content-Length: 1000
Connection: close

EOF

like(http("TRACE / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 6\r\n"
	. "Connection: close\r\n\r\nattack"),
	qr/^HTTP\/1\.1 405 .*$custom_txt/s, 'TRACE, body sent: 405');

TODO: {
local $TODO = 'nginx serves it' unless $t->has_version('1.21.1');

like(http(<<EOF), qr/^HTTP\/1\.1 40[05] .*$custom_txt/s, 'CONNECT: refused');
CONNECT localhost:80 HTTP/1.1
Host: localhost
Content-Length: 1000
Connection: close

EOF

}

# the same with a chunked body: nginx refuses the method after it has
# accepted the framing

like(http(<<EOF), qr/^HTTP\/1\.1 405 .*$custom_txt/s, 'TRACE, chunked: 405');
TRACE / HTTP/1.1
Host: localhost
Transfer-Encoding: chunked
Connection: close

EOF

# a named location gets neither the body nor its length, whether the body
# comes with the header or after it

my $r = http("POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 6\r\n"
	. "Transfer-Encoding: gzip\r\nConnection: close\r\n\r\nattack",
	socket => IO::Socket::INET->new('127.0.0.1:' . port(8082)));
like($r, qr/GOT:\nPOST /, 'named location: request passed on');
unlike($r, qr/attack|Content-Length: [1-9]/i, 'named location: no body');

my $s = IO::Socket::INET->new('127.0.0.1:' . port(8082));
$s->print("POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 6\r\n"
	. "Transfer-Encoding: gzip\r\nConnection: close\r\n\r\n");
select undef, undef, undef, 0.5;
ok(backend_clean(http('attack', socket => $s),
	qr/attack|Content-Length: [1-9]/i),
	'named location, body sent later: no body, no length');

ok(backend_clean(http("TRACE / HTTP/1.1\r\nHost: localhost\r\n"
	. "Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
	. "6\r\nattack\r\n0\r\n\r\n",
	socket => IO::Socket::INET->new('127.0.0.1:' . port(8082))),
	qr/attack|Transfer-Encoding|Content-Length: [1-9]/i),
	'named location, TRACE with a chunked body: no body');

# no "100 Continue" for a body nginx refused

$r = http("POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 6\r\n"
	. "Transfer-Encoding: gzip\r\nExpect: 100-continue\r\n"
	. "Connection: close\r\n\r\n",
	socket => IO::Socket::INET->new('127.0.0.1:' . port(8082)));
ok($r =~ /GOT:/ && $r !~ /100 Continue/, 'named location: no 100 Continue');

# recursive_error_pages: a further error_page pass after a phase 1 block
# does not read the body either, and is answered at once: the block is
# enforced again in the named location, and the request is not passed on

$r = http("POST / HTTP/1.1\r\nHost: localhost\r\n"
	. "Content-Length: 1000\r\nTransfer-Encoding: gzip\r\n"
	. "Connection: close\r\n\r\nattack",
	socket => IO::Socket::INET->new('127.0.0.1:' . port(8083)));
ok($r =~ /^HTTP\/1\.1 403 / && $r !~ /GOT:/,
	'recursive, after a phase 1 block: blocked again');

# the same to a proxied URI: the error page is served, without the body

ok(backend_clean(http("POST / HTTP/1.1\r\nHost: localhost\r\n"
	. "Content-Length: 1000\r\nTransfer-Encoding: gzip\r\n"
	. "Connection: close\r\n\r\nattack",
	socket => IO::Socket::INET->new('127.0.0.1:' . port(8087))),
	qr/attack|Content-Length: [1-9]/i),
	'recursive to a URI, after a phase 1 block: no body');

# the 413 of client_max_body_size on a recursive error_page pass: nginx
# discards the body by its length, which the module leaves alone

$s = IO::Socket::INET->new('127.0.0.1:' . port(8084));
$s->print("POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2000000\r\n"
	. "Transfer-Encoding: gzip\r\nConnection: close\r\n\r\n" . ('A' x 100));
select undef, undef, undef, 0.3;
{
	local $SIG{PIPE} = 'IGNORE';
	$s->print('B' x 65536) for 1 .. 4;
}
like(http('', socket => $s), qr/^HTTP\/1\.1 413 .*$custom_txt/s,
	'recursive, 413 while discarding: custom page');

# a body that the error_page target has already read (no module there)
# keeps its length when a further error_page pass reaches the module

my $smuggled = "GET /smuggled HTTP/1.1\r\nHost: x\r\n\r\n";
like(http("POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: "
	. length($smuggled) . "\r\nTransfer-Encoding: gzip\r\n"
	. "Connection: close\r\n\r\n" . $smuggled,
	socket => IO::Socket::INET->new('127.0.0.1:' . port(8085))),
	qr/GOT:\nPOST [^\n]*\n(?:[^\n]+\n)*Content-Length: @{[ length $smuggled ]}\n/,
	'body read before: length kept');

# a chunked body nginx accepted is inspected on an internal redirect

like(http("POST /redirect HTTP/1.1\r\nHost: localhost\r\n"
	. "Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
	. "6\r\nattack\r\n0\r\n\r\n"),
	qr/^HTTP\/1\.1 403 /, 'chunked body: inspected');

like(http("POST /redirect HTTP/1.1\r\nHost: localhost\r\n"
	. "Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
	. "5\r\nhello\r\n0\r\n\r\n"),
	qr/GOT:.*\nhello/s, 'chunked body: passed on');

$t->stop();

unlike($t->read_file('error.log'), qr/id "21"/,
	'named location: no body inspected');

###############################################################################

# the backend got the request, and none of it matches $bad

sub backend_clean {
	my ($r, $bad) = @_;
	return $r =~ /GOT:\n(.*)/s && $1 !~ $bad;
}

# echoes the request it gets

sub backend {
	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalHost => '127.0.0.1:' . port(8081),
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	while (my $client = $server->accept()) {
		$client->autoflush(1);

		my $req = '';
		my $sel = IO::Select->new($client);

		while ($sel->can_read(1)) {
			last unless sysread($client, my $buf, 65536);
			$req .= $buf;
		}

		$req =~ s/\r//g;

		print $client "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n"
			. "GOT:\n$req";
		close $client;
	}
}

###############################################################################

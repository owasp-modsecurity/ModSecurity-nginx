#!/usr/bin/perl

# Tests for ModSecurity-nginx connector (request body rejected by nginx
# while the access handler is waiting for it, then redirected by error_page
# or post_action back to a location with modsecurity on).

###############################################################################

use warnings;
use strict;

use Test::More;
use Socket qw/ CRLF /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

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

    lingering_timeout 1s;
    client_body_timeout 1s;

    modsecurity on;
    modsecurity_rules '
        SecRuleEngine On
        SecRequestBodyAccess On
        SecRule REQUEST_BODY "@contains attack" "id:1,phase:2,deny,status:403"
    ';

    # custom error page
    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        client_max_body_size 16;
        error_page 400 413 /error.html;

        location / {
            root %%TESTDIR%%;
        }
    }

    # error_page that hands the request to a backend
    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        client_body_buffer_size 16;
        client_header_buffer_size 1k;
        error_page 400 = @backend;

        location / {
        }

        location @backend {
            proxy_pass http://127.0.0.1:8083;
        }
    }

    # post_action
    server {
        listen       127.0.0.1:8082;
        server_name  localhost;

        location / {
            post_action /post;
        }

        location /post {
        }
    }

    # A truncated body may fail to parse.  The phase 2 verdict on it is
    # enforced, and replaces the configured error page.  The rule is
    # 200002 from modsecurity.conf-recommended.
    server {
        listen       127.0.0.1:8084;
        server_name  localhost;

        client_max_body_size 1k;
        error_page 413 /too-large.html;

        modsecurity_rules '
            SecRule REQBODY_ERROR "!@eq 0" \
                "id:200002,phase:2,t:none,deny,status:400"
        ';

        location / {
            root %%TESTDIR%%;
        }
    }

    server {
        listen       127.0.0.1:8083;
        server_name  localhost;

        modsecurity off;

        location / {
            return 200 "BACKEND";
        }
    }
}
EOF

$t->write_file('error.html', 'CUSTOM-ERROR-PAGE');
$t->write_file('too-large.html', 'TOO-LARGE-PAGE');
$t->run();

$t->plan(18);

###############################################################################

# The body is sent only once nginx has answered "100 Continue", which it does
# from ngx_http_read_client_request_body() called by the access handler, so
# the body always arrives after the handler has returned NGX_AGAIN.  nginx
# then rejects it and redirects the request, which reaches the access handler
# again: it must not keep waiting for a body that nobody will read.

like(http_late_body('/malformed', 'zz' . CRLF),
	qr/^HTTP.*400.*CUSTOM-ERROR-PAGE/s, 'malformed chunk, error page');
like(http_late_body('/large', '20' . CRLF . 'x'),
	qr/^HTTP.*413.*CUSTOM-ERROR-PAGE/s, 'too large chunk, error page');

# The partial body is inspected on the redirected pass, and a deny is
# enforced although the request is an error_page pass: the backend must not
# receive a body the rules have denied.  The invalid chunk is sent in a
# separate write: in the same read, nginx rejects the body before it keeps
# the valid chunk, and neither the rules nor the backend would see it.

like(http_late_body('/benign', [chunk('abc'), 'zz' . CRLF], 8081),
	qr/^HTTP.*200.*BACKEND/s, 'partial body, error_page to backend');
like(http_late_body('/attack', [chunk('attack'), 'zz' . CRLF], 8081),
	qr/^HTTP.*403/, 'partial attack body, error_page to backend, denied');

# The same when the read fails within the first call of the access handler:
# the headers fill the 1k header buffer up to the end of the valid chunk, so
# it is the preread part of the body, and the read that follows at once
# brings the invalid chunk.

my $head = 'POST /sync HTTP/1.1' . CRLF
	. 'Host: localhost' . CRLF
	. 'Connection: close' . CRLF
	. 'Transfer-Encoding: chunked' . CRLF
	. 'X-Pad: ';
my $tail = CRLF . CRLF . chunk('attack');

like(http($head . ('a' x (1024 - length($head) - length($tail))) . $tail
	. 'zz' . CRLF, PeerAddr => '127.0.0.1:' . port(8081)),
	qr/^HTTP.*403/, 'partial attack body, failed at once, denied');

# The same when the body has spilled to a temporary file.  nginx reads a
# chunked body into a buffer of client_body_buffer_size (16) and writes the
# data to the file each time the buffer is full.  The padding chunk is 32
# bytes on the wire, so it fills the buffer twice and all of it goes to the
# file.  The payload chunk then starts in an empty buffer and is still in
# memory when the read fails.  It is what the backend would receive, so it
# must be inspected too.

my $pad = chunk('x' x 26);

like(http_late_body('/spilled-attack',
	[$pad, chunk('attack'), 'zz' . CRLF], 8081),
	qr/^HTTP.*403/, 'partial attack body after temp file, denied');
like(http_late_body('/spilled-benign',
	[$pad, chunk('abc'), 'zz' . CRLF], 8081),
	qr/^HTTP.*200.*BACKEND/s, 'partial body after temp file, to backend');

# the payload in the part written to the file

like(http_late_body('/spilled-file',
	[chunk('attack' . 'x' x 20), chunk('abc'), 'zz' . CRLF], 8081),
	qr/^HTTP.*403/, 'partial attack body in temp file, denied');

# A body over client_max_body_size declared by Content-Length is discarded,
# not read: the error page is served.

like(http('POST /length HTTP/1.1' . CRLF
	. 'Host: localhost' . CRLF
	. 'Connection: close' . CRLF
	. 'Content-Length: 100' . CRLF . CRLF
	. 'x' x 100),
	qr/^HTTP.*413.*CUSTOM-ERROR-PAGE/s, 'too large Content-Length, error page');

# A multipart body cut short by a too large chunk lacks its final boundary.
# The deny of REQBODY_ERROR replaces the 413 page.  A body that parses gets
# the page.

my $mp = '--XX' . CRLF
	. 'Content-Disposition: form-data; name="a"' . CRLF . CRLF
	. 'value' . CRLF;

like(http_late_body('/multipart', [chunk($mp), '800' . CRLF . 'x'], 8084,
	ctype => 'multipart/form-data; boundary=XX'),
	qr/^HTTP\S* 400 /, 'truncated multipart, deny replaces error page');
like(http_late_body('/octets', [chunk('abc'), '800' . CRLF . 'x'], 8084),
	qr/^HTTP.*413.*TOO-LARGE-PAGE/s, 'too large body, error page');

# with post_action, a client that goes away in the middle of the body must
# not leave its request parked; "no alerts" catches a connection left open

http_late_body('/aborted', '10' . CRLF . 'abc', 8082, aborted => 1);
select undef, undef, undef, 1.5;

$t->stop();

my $log = $t->read_file('access.log');

like($log, qr!"POST /malformed HTTP/1\.1" 400 !, 'malformed chunk, logged');
like($log, qr!"POST /large HTTP/1\.1" 413 !, 'too large chunk, logged');
like($log, qr!"POST /benign HTTP/1\.1" 200 !, 'partial body, logged');
like($log, qr!"POST /attack HTTP/1\.1" 403 !, 'partial attack body, logged');
like($log, qr!"POST /spilled-attack HTTP/1\.1" 403 !,
	'partial attack body after temp file, logged');
like($log, qr!"POST /multipart HTTP/1\.1" 400 !,
	'truncated multipart, logged');
like($log, qr!"POST /aborted HTTP/1\.1" !, 'aborted body, logged');

###############################################################################

sub chunk {
	my ($data) = @_;
	return sprintf('%x', length $data) . CRLF . $data . CRLF;
}

sub http_late_body {
	my ($uri, $body, $port, %extra) = @_;

	my $s = http(
		"POST $uri HTTP/1.1" . CRLF
		. 'Host: localhost' . CRLF
		. 'Content-Type: '
		. ($extra{ctype} // 'application/octet-stream') . CRLF
		. 'Transfer-Encoding: chunked' . CRLF
		. 'Expect: 100-continue' . CRLF . CRLF,
		start => 1, PeerAddr => '127.0.0.1:' . port($port // 8080)
	) or return;

	my $continue;

	eval {
		local $SIG{ALRM} = sub { die "timeout\n" };
		alarm(8);
		$continue = $s->getline();
		$s->getline();
		alarm(0);
	};
	alarm(0);

	return unless defined $continue && $continue =~ /^HTTP\/1.1 100/;

	my @parts = ref $body ? @$body : ($body);

	while (defined(my $part = shift @parts)) {
		$s->print($part);
		select undef, undef, undef, 0.2 if @parts;
	}

	if ($extra{aborted}) {
		$s->close();
		return;
	}

	return Test::Nginx::http_end($s);
}

###############################################################################

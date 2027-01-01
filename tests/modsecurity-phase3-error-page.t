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


# Tests for ModSecurity-nginx connector (phase 3 intervention answered with
# an error_page that is not sent at once: a proxied, a slow or a large page.
# The content handler of the denied response must not end it.)

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP2;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()
	->has(qw/http http_v2 proxy cache rewrite ssi autoindex empty_gif/);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    proxy_cache_path %%TESTDIR%%/cache keys_zone=one:1m;

    log_format response '$request_uri $status $body_bytes_sent';

    modsecurity on;
    modsecurity_rules '
        SecRuleEngine On
        SecResponseBodyAccess On
        SecRule ARGS:what "@streq deny" "id:1,phase:3,deny,log,status:403"
        SecRule ARGS:what "@streq redirect" "id:2,phase:3,log,status:302,redirect:http://www.example.com/blocked"
        SecRule RESPONSE_BODY "@contains ERROR-PAGE" "id:3,phase:4,log,pass"
    ';

    server {
        listen       127.0.0.1:8080;
        listen       127.0.0.1:8081 http2;
        server_name  localhost;

        error_page 403 302 /proxied;

        # the denied responses

        location / {
            add_header X-Denied yes;
            access_log %%TESTDIR%%/response.log response;
        }

        location /list/ {
            autoindex on;
        }

        location /ssi/ {
            alias %%TESTDIR%%/;
            ssi on;
        }

        location /cached {
            proxy_pass http://127.0.0.1:8082/file.html;
            proxy_cache one;
            proxy_cache_key cached;
            proxy_cache_valid 200 1h;
        }

        location /accel {
            proxy_pass http://127.0.0.1:8082/accel;
        }

        # content handlers that the error page does not wait for: an
        # upstream response, and a handler of a module, with a page that is
        # sent at once

        location /proxy/ {
            proxy_pass http://127.0.0.1:8082/;
        }

        location /gif {
            empty_gif;
            error_page 403 /errpage;
        }

        location = /proxied {
            internal;
            access_log %%TESTDIR%%/response.log response;
            proxy_pass http://127.0.0.1:8082/errpage;
        }

        # other error pages for the same response

        location /named/ {
            alias %%TESTDIR%%/;
            error_page 403 @named;
        }

        location @named {
            modsecurity off;
            rewrite ^ /errpage break;
            proxy_pass http://127.0.0.1:8082;
        }

        location /ok/ {
            alias %%TESTDIR%%/;
            error_page 403 =200 /proxied;
        }

        location /slow/ {
            alias %%TESTDIR%%/;
            error_page 403 /limited;
        }

        location = /limited {
            internal;
            alias %%TESTDIR%%/bigpage;
            limit_rate 64k;
        }

        location /include/ {
            alias %%TESTDIR%%/;
            error_page 403 /include.html;
        }

        location = /include.html {
            internal;
            ssi on;
        }

        location /down/ {
            alias %%TESTDIR%%/;
            error_page 403 /unreachable;
        }

        location = /unreachable {
            internal;
            proxy_pass http://127.0.0.1:8083;
        }

        location /url/ {
            alias %%TESTDIR%%/;
            error_page 403 http://www.example.com/sorry;
        }

        location /post_action/ {
            alias %%TESTDIR%%/;
            error_page 403 /with_post_action;
        }

        location = /with_post_action {
            internal;
            proxy_pass http://127.0.0.1:8082/errpage;
            post_action /after;
        }

        location = /after {
            internal;
            modsecurity off;
            proxy_pass http://127.0.0.1:8082;
        }
    }

    server {
        listen       127.0.0.1:8082;
        server_name  localhost;

        modsecurity off;

        location / {
        }

        location /accel {
            add_header X-Accel-Redirect /file.html?$args;
            return 200;
        }

        location /after {
            access_log %%TESTDIR%%/after.log response;
            return 204;
        }
    }

    # nothing answers here

    server {
        listen       127.0.0.1:8083;
        server_name  localhost;

        modsecurity off;
        return 444;
    }
}
EOF

mkdir($t->testdir() . '/list') or die "Can't create directory: $!\n";

$t->write_file('file.html', 'DENIED-RESPONSE' x 100);
$t->write_file('list/DENIED-RESPONSE', '');
$t->write_file('errpage', 'ERROR-PAGE');
$t->write_file('include.html', '<!--#include virtual="/proxied" -->:SSI-PAGE');

my $big = join '', map { sprintf "ERROR-PAGE%06d\n", $_ } (1 .. 5000);

$t->write_file('bigpage', $big);
$t->run()->plan(98);

###############################################################################

my ($r, $uri, $get);

like(http_get('/cached'), qr/DENIED-RESPONSE/, 'response cached');

for $get (\&get_http1, \&get_h2) {
	my $proto = $get == \&get_h2 ? 'HTTP/2' : 'HTTP/1.1';

	# the error page arrives whole, whatever sent the denied response

	for $uri ('/file.html', '/list/', '/ssi/file.html', '/cached', '/accel',
		'/proxy/file.html', '/gif')
	{
		$r = $get->("$uri?what=deny");
		is($r->{status}, 403, "$proto $uri - status");
		is($r->{body}, 'ERROR-PAGE', "$proto $uri - error page");
		ok($r->{end}, "$proto $uri - complete");
	}

	$r = $get->('/file.html');
	like($r->{headers}, qr/^x-denied: yes/mi, "$proto no intervention");

	$r = $get->('/file.html?what=deny');
	unlike($r->{headers}, qr/^x-denied/mi, "$proto no denied header");

	$r = $get->('/file.html?what=redirect');
	is($r->{status}, 302, "$proto redirect - status");
	like($r->{headers}, qr!^location: http://www\.example\.com/blocked\x0d?$!mi,
		"$proto redirect - location");
	unlike($r->{headers}, qr/^x-denied/mi, "$proto redirect - no denied header");
	is($r->{body}, 'ERROR-PAGE', "$proto redirect - error page");

	$r = $get->('/file.html?what=deny', 'HEAD');
	is($r->{status}, 403, "$proto HEAD - status");
	is($r->{body}, '', "$proto HEAD - no body");
	ok($r->{end}, "$proto HEAD - complete");

	# other error pages

	$r = $get->('/named/file.html?what=deny');
	is($r->{status}, 403, "$proto named location - status");
	is($r->{body}, 'ERROR-PAGE', "$proto named location - error page");

	$r = $get->('/ok/file.html?what=deny');
	is($r->{status}, 200, "$proto changed status - status");
	is($r->{body}, 'ERROR-PAGE', "$proto changed status - error page");

	$r = $get->('/slow/file.html?what=deny');
	is($r->{status}, 403, "$proto large page - status");
	is(length($r->{body}), length($big), "$proto large page - length");
	ok($r->{body} eq $big, "$proto large page - content");
	ok($r->{end}, "$proto large page - complete");

	$r = $get->('/include/file.html?what=deny');
	is($r->{status}, 403, "$proto page with SSI - status");
	is($r->{body}, 'ERROR-PAGE:SSI-PAGE', "$proto page with SSI - error page");

	$r = $get->('/down/file.html?what=deny');
	is($r->{status}, 502, "$proto page not available - status");
	like($r->{body}, qr/502 Bad Gateway.*<\/html>/s,
		"$proto page not available - nginx page");

	$r = $get->('/url/file.html?what=deny');
	is($r->{status}, 302, "$proto URL - status");
	like($r->{headers}, qr!^location: http://www\.example\.com/sorry\x0d?$!mi,
		"$proto URL - location");
	unlike($r->{body}, qr/DENIED-RESPONSE/, "$proto URL - no denied body");
}

# the connection is kept open for the next request

$r = http(<<EOF);
GET /file.html?what=deny HTTP/1.1
Host: localhost

GET /file.html HTTP/1.1
Host: localhost
Connection: close

EOF

like($r, qr!^HTTP/1\.1 403 .*ERROR-PAGEHTTP/1\.1 200 .*DENIED-RESPONSE!s,
	'connection kept');

# a post_action runs once, after the error page

$r = get_http1('/post_action/file.html?what=deny');
is($r->{body}, 'ERROR-PAGE', 'post_action - error page');

$t->stop();

is(scalar(() = $t->read_file('after.log') =~ m!^/after!mg), 1,
	'post_action - runs once');

# the access log has the page, not the denied response

$r = $t->read_file('response.log');
like($r, qr!^/file\.html\?what=deny 403 10$!m, 'log - deny');
like($r, qr!^/file\.html\?what=redirect 302 10$!m, 'log - redirect');

# the error page is not inspected

$r = $t->read_file('error.log');
like($r, qr/\[id "1"\]/, 'phase 3 logged');
unlike($r, qr/\[id "3"\]/, 'error page not inspected');

###############################################################################

sub get_http1 {
	my ($uri, $method) = @_;
	$method //= 'GET';

	my $raw = http(<<EOF) // '';
$method $uri HTTP/1.1
Host: localhost
Connection: close

EOF

	my ($headers, $body) = split /\x0d\x0a\x0d\x0a/, $raw, 2;
	$headers //= '';
	$body //= '';

	my ($status) = $headers =~ m!^HTTP/1\.1 (\d+)!;
	my ($length) = $headers =~ /^Content-Length: (\d+)/mi;
	my $end = defined $status;

	if ($method ne 'HEAD' && $headers =~ /^Transfer-Encoding: chunked/mi) {
		$end = $body =~ /\x0d\x0a0\x0d\x0a\x0d\x0a$/;
		$body = Test::Nginx::http_content($raw);

	} elsif ($method ne 'HEAD' && defined $length) {
		$end = $length == length($body);
	}

	return { status => $status, headers => $headers, body => $body,
		end => $end };
}

sub get_h2 {
	my ($uri, $method) = @_;
	$method //= 'GET';

	my $s = Test::Nginx::HTTP2->new(port(8081));
	my $sid = $s->new_stream({ path => $uri, method => $method });

	# a page of more than 64k needs a window update
	$s->h2_window(2 ** 20);
	$s->h2_window(2 ** 20, $sid);

	# read up to the end of the stream or its reset

	my ($header, $body, $end) = (undef, '', 0);

	while (my $frame = $s->read()->[0]) {
		last if $frame->{type} eq 'RST_STREAM';

		$header = $frame if $frame->{type} eq 'HEADERS';
		$body .= $frame->{data} if $frame->{type} eq 'DATA';

		$end = $frame->{type} =~ /^(HEADERS|DATA)$/ && $frame->{flags} & 1;
		last if $end;
	}

	my $headers = $header ? $header->{headers} : {};

	return { status => $headers->{':status'},
		headers => join("\n", map { "$_: $headers->{$_}" } keys %$headers),
		body => $body, end => $end };
}

###############################################################################

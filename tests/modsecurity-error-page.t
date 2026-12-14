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


# Tests for ModSecurity module with error_page: a request that reaches the
# module for the first time while nginx serves an error_page for it (an error
# raised before the access phase) must be inspected like any other, and the
# error page of a block raised by the module itself must still be served.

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

my $t = Test::Nginx->new()->has(qw/http proxy rewrite limit_req/);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    limit_req_zone $binary_remote_addr zone=one:1m rate=1r/m;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        modsecurity on;
        modsecurity_rules '
            SecRuleEngine On
            SecRequestBodyAccess On
            SecRule REQUEST_HEADERS:X-Attack "@contains attack" "id:1,phase:1,deny,status:403"
            SecRule ARGS|REQUEST_BODY "@contains attack" "id:2,phase:2,deny,status:403"
            SecRule RESPONSE_HEADERS:X-Leak "@contains leak" "id:3,phase:3,deny,status:403"
            SecRule REQUEST_METHOD "@streq DELETE" "id:4,phase:1,deny,status:403"
        ';

        location /direct {
            proxy_pass http://127.0.0.1:8081;
        }

        # error raised in the rewrite phase, for every request
        location /routed {
            error_page 418 = @backend;
            return 418;
        }

        # the same, routed to a URI: nginx changes the method to GET
        location /routed-uri {
            error_page 418 = /backend-uri;
            return 418;
        }

        # a backend response reached through error_page: phase 3 applies
        location /fb/ {
            root %%TESTDIR%%/http;
            error_page 404 = @backend;
        }

        location /backend-uri {
            proxy_pass http://127.0.0.1:8081;
        }

        # error raised in the preaccess phase, once the client is over the rate
        location /limited {
            limit_req zone=one;
            error_page 503 = @backend;
            proxy_pass http://127.0.0.1:8081;
        }

        # error raised in the find config phase, while the body is still
        # being received (and discarded)
        location /big {
            client_max_body_size 10;
            error_page 413 /413.html;
        }

        location /413.html {
            root %%TESTDIR%%/http;
        }

        # custom error page for a block raised by the module itself
        location /custom {
            error_page 403 /403.html;
            proxy_pass http://127.0.0.1:8081;
        }

        # a request body limit hit in the second buffer of the body, with
        # a custom error page for the block
        location /limit/ {
            modsecurity_rules '
                SecRequestBodyLimit 16
                SecRequestBodyLimitAction Reject
            ';
            error_page 403 /403.html;
            alias %%TESTDIR%%/http/;
        }

        location /403.html {
            root %%TESTDIR%%/http;
            internal;
        }

        location @backend {
            proxy_pass http://127.0.0.1:8081;
        }
    }
}

EOF

my $custom_txt = "This is a custom error page.";
my $toolarge_txt = "This is a custom 413 page.";

mkdir($t->testdir() . '/http');
$t->write_file("/http/403.html", $custom_txt);
$t->write_file("/http/413.html", $toolarge_txt);

$t->run_daemon(\&http_daemon);
$t->run()->waitforsocket('127.0.0.1:' . port(8081));
$t->plan(27);

###############################################################################

# the rules work on a plain proxied location

like(http_get('/direct?q=1'), qr/BACKEND GOT GET \/direct\?q=1 /,
	'direct: clean request proxied');
like(http_get('/direct?q=attack'), qr/^HTTP.*403/, 'direct: args blocked');
like(http_get_attack_header('/direct'), qr/^HTTP.*403/,
	'direct: header blocked');
like(http_post('/direct', 'body=attack'), qr/^HTTP.*403/,
	'direct: body blocked');

# the same requests routed to the backend through error_page

like(http_get('/routed?q=1'), qr/BACKEND GOT GET \/routed\?q=1 /,
	'routed: clean request proxied');
like(http_get('/routed?q=attack'), qr/^HTTP.*403/, 'routed: args blocked');
like(http_get_attack_header('/routed'), qr/^HTTP.*403/,
	'routed: header blocked');
like(http_post('/routed', 'body=attack'), qr/^HTTP.*403/,
	'routed: body blocked');

# routed to a URI: the rules see the method the client sent, not the GET
# nginx uses for the error page

like(http_method('DELETE', '/direct'), qr/^HTTP.*403/, 'direct: method blocked');
like(http_get('/routed-uri?q=1'), qr/BACKEND GOT GET \/backend-uri /,
	'routed to a URI: clean request proxied');
like(http_method('DELETE', '/routed-uri'), qr/^HTTP.*403/,
	'routed to a URI: method blocked');

# a backend response on the error_page pass goes through phase 3

like(http_get('/fb/missing?q=1'), qr/BACKEND GOT GET \/fb\/missing\?q=1 /,
	'routed response: clean response proxied');
like(http_get('/fb/missing?leak=1'), qr/^HTTP.*403/,
	'routed response: response header blocked');

# the same requests once the client has used up its limit_req rate: the
# first request of the zone is let through without error_page

http_get('/limited?q=0');

like(http_get('/limited?q=1'), qr/BACKEND GOT GET \/limited\?q=1 /,
	'limited: clean request proxied');
like(http_get('/limited?q=attack'), qr/^HTTP.*403/, 'limited: args blocked');
like(http_get_attack_header('/limited'), qr/^HTTP.*403/,
	'limited: header blocked');
like(http_post('/limited', 'body=attack'), qr/^HTTP.*403/,
	'limited: body blocked');

# a request whose body is being discarded has no body to inspect, but is
# inspected otherwise, and the custom 413 page is served

like(http_post_partial('/big', ''), qr/^HTTP.*413.*$toolarge_txt/s,
	'too large: custom error page');
like(http_post_partial('/big?q=attack', ''), qr/^HTTP.*403/,
	'too large: args blocked');
like(http_post_partial('/big', "X-Attack: attack\n"), qr/^HTTP.*403/,
	'too large: header blocked');

# the error page of a block raised by the module is served, once, and is not
# blocked again

like(http_get('/custom?q=1'), qr/BACKEND GOT GET \/custom\?q=1 /,
	'custom: clean request proxied');
like(http_get_attack_header('/custom'), qr/^HTTP.*403.*$custom_txt/s,
	'custom: phase 1 error page');
like(http_get('/custom?q=attack'), qr/^HTTP.*403.*$custom_txt/s,
	'custom: phase 2 error page');
like(http_get('/custom?leak=1'), qr/^HTTP.*403.*$custom_txt/s,
	'custom: phase 3 error page');
unlike(http_get('/custom?leak=1'), qr/BACKEND GOT/,
	'custom: phase 3 response not sent');

# the error page of a phase 2 block raised while the body is being read is
# served once: the body is not read and inspected again for it

like(http_post_split('/limit/403.html', 'body=' . 'x' x 32, 'x' x 32),
	qr/^HTTP.*403.*$custom_txt/s, 'limit: phase 2 error page, two buffers');

# a chunked body that goes over client_max_body_size while the module is
# waiting for the rest of it: the custom 413 page must be served, not left
# waiting for a body nginx no longer reads

TODO: {
local $TODO = 'error_page re-entry while waiting for the body returns NGX_DONE';

like(http_post_chunked_over('/big'), qr/^HTTP.*413.*$toolarge_txt/s,
	'too large, chunked: custom error page');

}

###############################################################################

sub http_method {
	my ($method, $url) = @_;
	return http(<<EOF);
$method $url HTTP/1.0
Host: localhost

EOF
}

sub http_get_attack_header {
	my ($url) = @_;
	return http(<<EOF);
GET $url HTTP/1.0
Host: localhost
X-Attack: attack

EOF
}

sub http_post {
	my ($url, $body) = @_;
	my $len = length($body);
	return http(<<EOF);
POST $url HTTP/1.0
Host: localhost
Content-Type: application/x-www-form-urlencoded
Content-Length: $len

$body
EOF
}

# a body larger than client_max_body_size, of which only the first part has
# arrived when nginx starts serving the error page; the rest follows so that
# nginx can finish discarding it and close the connection

sub http_post_partial {
	my ($url, $headers) = @_;
	my $body = 'x' x 2000;
	my $len = length($body);
	my $request = "POST $url HTTP/1.0\nHost: localhost\n"
		. "${headers}Content-Length: $len\n\n" . substr($body, 0, 1000);
	return http($request, sleep => 0.5, body => substr($body, 1000));
}

# a chunked body whose first chunk is within client_max_body_size, so the
# module starts waiting for the rest, and whose second chunk goes over it

sub http_post_chunked_over {
	my ($url) = @_;
	my $request = "POST $url HTTP/1.1\r\nHost: localhost\r\n"
		. "Connection: close\r\nTransfer-Encoding: chunked\r\n\r\n"
		. "3\r\na=b\r\n";
	my $chunk = 'x' x 300;
	return http($request, sleep => 0.5,
		body => sprintf("%x\r\n%s\r\n0\r\n\r\n", length($chunk), $chunk));
}

# a body sent in two parts, so that nginx reads it into two buffers

sub http_post_split {
	my ($url, $first, $rest) = @_;
	my $len = length($first) + length($rest);
	my $request = "POST $url HTTP/1.0\nHost: localhost\n"
		. "Content-Type: application/x-www-form-urlencoded\n"
		. "Content-Length: $len\n\n" . $first;
	return http($request, sleep => 0.3, body => $rest);
}

sub http_daemon {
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

		my $headers = '';
		my $method = '';
		my $uri = '';

		while (<$client>) {
			$headers .= $_;
			last if (/^\x0d?\x0a?$/);
		}

		($method, $uri) = ($1, $2)
			if $headers =~ /^(\S+)\s+([^ ]+)\s+HTTP/i;

		my $len = $headers =~ /Content-Length: (\d+)/i ? $1 : 0;
		my $body = '';
		read($client, $body, $len) if $len;

		my $leak = $uri =~ /leak=/ ? "X-Leak: leak\n" : "";

		print $client <<"EOF";
HTTP/1.1 200 OK
Connection: close
$leak
BACKEND GOT $method $uri BODY=$body
EOF
		close $client;
	}
}

###############################################################################

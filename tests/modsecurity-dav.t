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


# Tests for ModSecurity-nginx connector (the dav module of nginx).
#
# The dav module needs the body of a PUT in a file, but the connector reads
# the body before it: the file has to be there whatever the size of the body.

###############################################################################

use warnings;
use strict;

use Test::More;
use Socket qw/ CRLF /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP2;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_dav http_v2 proxy/);

plan(skip_all => 'no "http2" directive before nginx 1.25.1')
	unless $t->has_version('1.25.1');

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        http2 on;
        server_name  localhost;

        client_body_buffer_size 1k;

        modsecurity on;
        modsecurity_rules '
            SecRuleEngine On
            SecRequestBodyAccess On
            SecRule REQUEST_BODY "@contains EVIL" "id:1,phase:2,deny,status:403,log"
        ';

        location / {
            dav_methods PUT DELETE;
        }

        location /only/ {
            client_body_in_file_only on;
            dav_methods PUT DELETE;
        }

        location /access/ {
            dav_methods PUT DELETE;
            dav_access group:rw all:r;
        }

        location /phase3/ {
            dav_methods PUT DELETE;
            modsecurity_rules '
                SecRule ARGS:deny "@streq 1" "id:2,phase:3,deny,status:403"
                SecRule ARGS:redirect "@streq 1" \
                    "id:3,phase:3,status:302,redirect:http://example.com/"
            ';

            location /phase3/page/ {
                error_page 403 /403.html;
                dav_methods PUT DELETE;
            }
        }

        location /static/ {
        }

        # try_files finds the file, and the dav module replaces it

        location /tried/ {
            try_files $uri =404;
            dav_methods PUT DELETE;
        }

        # try_files passes the request on

        location /app/ {
            try_files /none @app;
        }

        location @app {
            proxy_pass http://127.0.0.1:8081;
            add_header X-Body "$request_body";
        }

        # the directory is removed after the start

        location /error/ {
            client_body_temp_path %%TESTDIR%%/gone;
            dav_methods PUT DELETE;
        }

        location /proxy/ {
            proxy_pass http://127.0.0.1:8081/;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        location / {
            dav_methods PUT DELETE;
        }

        location /app/ {
            return 200;
        }
    }
}
EOF

mkdir($t->testdir() . "/$_") for qw/access error only phase3 phase3\/page static proxy tried/;
$t->write_file('403.html', 'CUSTOM 403');
$t->write_file('tried/a.txt', 'OLD');

$t->run()->plan(33);

rmdir($t->testdir() . '/gone') or die "Can't remove directory: $!\n";

###############################################################################

my $big = ('x' x 4000) . 'END';

like(put('/small.txt', 'SEE-THIS'), qr/^HTTP\/1\.1 201 /, 'small - created');
is(content($t, 'small.txt'), 'SEE-THIS', 'small - file');
like(put('/small.txt', 'SEE-MORE'), qr/^HTTP\/1\.1 204 /, 'small - replaced');
is(content($t, 'small.txt'), 'SEE-MORE', 'small - new file');

like(put('/big.txt', $big), qr/^HTTP\/1\.1 201 /, 'big - created');
is(content($t, 'big.txt'), $big, 'big - file');

like(put('/empty.txt', ''), qr/^HTTP\/1\.1 201 /, 'empty - created');
is(content($t, 'empty.txt'), '', 'empty - file');

like(put('/chunked.txt', 'SEE-THIS', 1), qr/^HTTP\/1\.1 201 /,
	'chunked - created');
is(content($t, 'chunked.txt'), 'SEE-THIS', 'chunked - file');

like(http('PUT /later.txt HTTP/1.0' . CRLF . 'Content-Length: 8' . CRLF . CRLF,
	sleep => 0.2, body => 'SEE-THIS'), qr/^HTTP\/1\.1 201 /,
	'body sent later - created');
is(content($t, 'later.txt'), 'SEE-THIS', 'body sent later - file');

like(put('/only/a.txt', 'SEE-THIS'), qr/^HTTP\/1\.1 201 /,
	'client_body_in_file_only - created');

# the access of the file is the one the dav module gives it

like(put('/access/a.txt', 'SEE-THIS'), qr/^HTTP\/1\.1 201 /,
	'dav_access - created');

SKIP: {
	skip 'no access bits on Windows', 2 if $^O eq 'MSWin32';

	is(access_bits($t, 'small.txt'), '0600', 'default access');
	is(access_bits($t, 'access/a.txt'), '0664', 'dav_access');
}

is(h2_put('/h2.txt', 'SEE-THIS'), 201, 'HTTP/2 - created');
is(content($t, 'h2.txt'), 'SEE-THIS', 'HTTP/2 - file');

# the body in the file is inspected

like(put('/evil.txt', 'EVIL'), qr/^HTTP\/1\.1 403 /, 'denied');
ok(!-e $t->testdir() . '/evil.txt', 'denied - no file');

# a phase 3 rule replaces the response of the dav module, which has no body,
# with a page that has one

my $page = qr/Content-Length: (\d+)\x0d\x0a.*?\x0d\x0a\x0d\x0a(.*)$/s;

my $r = put('/phase3/a.txt?deny=1', 'SEE-THIS');
like($r, qr/^HTTP\/1\.1 403 .*403 Forbidden<\/h1>/s, 'phase 3 deny');
ok($r =~ $page && $1 == length $2, 'phase 3 deny - whole page');

$r = put('/phase3/b.txt?redirect=1', 'SEE-THIS');
like($r, qr/^HTTP\/1\.1 302 .*302 Found<\/h1>/s, 'phase 3 redirect');
ok($r =~ $page && $1 == length $2, 'phase 3 redirect - whole page');

like(put('/phase3/page/c.txt?deny=1', 'SEE-THIS'),
	qr/^HTTP\/1\.1 403 .*CUSTOM 403$/s, 'phase 3 deny, error_page');

# other locations

like(put('/static/a.txt', 'SEE-THIS'), qr/^HTTP\/1\.1 405 /,
	'no dav_methods - not allowed');
like(put('/proxy/proxied.txt', 'SEE-THIS'), qr/^HTTP\/1\.1 201 /,
	'proxied - created');

like(put('/tried/a.txt', 'SEE-THIS'), qr/^HTTP\/1\.1 204 /,
	'try_files - replaced');
is(content($t, 'tried/a.txt'), 'SEE-THIS', 'try_files - file');

# $request_body is empty for a body in a file

like(put('/app/a', 'SEE-THIS'), qr/^HTTP\/1\.1 200 .*^X-Body: SEE-THIS\x0d$/ms,
	'try_files to a proxy - body in memory');

# the file cannot be created

like(put('/error/a.txt', 'SEE-THIS'), qr/^HTTP\/1\.1 500 /, 'write error');
ok(!-e $t->testdir() . '/error/a.txt', 'write error - no file');

# no file is left behind

is(join(' ', glob $t->testdir() . '/client_body_temp/*'), '',
	'temporary files removed');

###############################################################################

# the file, or undef if there is none

sub content {
	my ($t, $name) = @_;

	return -e $t->testdir() . "/$name" ? $t->read_file($name) : undef;
}

sub access_bits {
	my ($t, $name) = @_;

	my @stat = stat($t->testdir() . "/$name") or return 'no file';
	return sprintf('%04o', $stat[2] & 0777);
}

sub put {
	my ($uri, $body, $chunked) = @_;

	my $length = 'Content-Length: ' . length $body;

	if ($chunked) {
		$length = 'Transfer-Encoding: chunked';
		$body = sprintf('%x', length $body) . CRLF . $body . CRLF
			. '0' . CRLF . CRLF;
	}

	return http("PUT $uri HTTP/1.1" . CRLF
		. 'Host: localhost' . CRLF
		. 'Connection: close' . CRLF
		. $length . CRLF . CRLF
		. $body);
}

sub h2_put {
	my ($uri, $body) = @_;

	my $s = Test::Nginx::HTTP2->new();
	my $sid = $s->new_stream({ method => 'PUT', path => $uri,
		body => $body });
	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);

	my ($frame) = grep { $_->{type} eq 'HEADERS' } @$frames;
	return $frame->{headers}->{':status'};
}

###############################################################################

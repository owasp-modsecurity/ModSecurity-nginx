#!/usr/bin/perl

# (C) Tom Sommer

# Tests for ModSecurity module (range requests with modsecurity_response_body).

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

my $t = Test::Nginx->new()->has(qw/http proxy cache rewrite slice/);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    default_type text/plain;

    proxy_cache_path %%TESTDIR%%/cache levels=1:2 keys_zone=range:1m;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        modsecurity on;
        modsecurity_rules '
            SecRuleEngine On
            SecResponseBodyAccess On
            SecResponseBodyMimeType text/plain
            SecRule REQUEST_HEADERS:Range "@streq bytes=0-98" "id:901,phase:1,deny,status:403"
            SecRule RESPONSE_BODY "@contains SECRET-LEAK" "id:911,phase:4,pass,log"
        ';

        location /on/ {
            alias %%TESTDIR%%/files/;
        }

        location /off/ {
            modsecurity_response_body off;
            alias %%TESTDIR%%/files/;
        }

        location /cached/ {
            modsecurity_response_body off;
            proxy_pass http://127.0.0.1:8081/files/;
            proxy_cache range;
            proxy_cache_valid 200 1h;
        }

        location /slice/ {
            modsecurity_response_body off;
            slice 64;
            proxy_pass http://127.0.0.1:8081/files/;
            proxy_cache range;
            proxy_cache_key $uri$slice_range;
            proxy_set_header Range $slice_range;
            proxy_cache_valid 200 206 1h;
        }

        location /proxy/ {
            modsecurity_response_body off;
            proxy_pass http://127.0.0.1:8081/files/;
        }

        # from "off" into a location that inspects the body, and back
        location /off-to-on/ {
            modsecurity_response_body off;
            try_files /nonexistent /on/redirected;
        }

        location /off-to-slice/ {
            modsecurity_response_body off;
            try_files /nonexistent /slice-on/redirslice;
        }

        location /slice-on/ {
            slice 64;
            proxy_pass http://127.0.0.1:8081/files/;
            proxy_set_header Range $slice_range;
        }

        location /on-to-off/ {
            try_files /nonexistent /off/file;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        location / {
        }
    }
}
EOF

# the string that the rule matches is at bytes 100-110
my $body = ('a' x 100) . 'SECRET-LEAK' . ('b' x 100);
mkdir($t->testdir() . '/files');
$t->write_file("files/$_", $body) for qw/file redirected redirslice/;

$t->run();
$t->plan(24);

###############################################################################

sub get_range {
	my ($uri, $range, $extra) = @_;
	$extra = '' unless defined $extra;
	return http(<<EOF);
GET $uri HTTP/1.0
Host: localhost
Range: bytes=$range
$extra
EOF
}

my $r = http_get('/off/file');
like($r, qr/^HTTP\/1\.1 200/, 'off: 200 without a range');
like($r, qr/^Accept-Ranges: bytes\r?$/mi, 'off: Accept-Ranges');

$r = get_range('/off/file', '0-99');
like($r, qr/^HTTP\/1\.1 206/, 'off: 206');
like($r, qr/^Content-Range: bytes 0-99\/211\r?$/mi, 'off: Content-Range');
like($r, qr/\r\n\r\na{100}$/, 'off: only the range');
like(get_range('/off/file', '0-1,5-6'), qr/multipart\/byteranges/, 'off: several ranges');

my ($etag) = http_head('/off/file') =~ /^ETag: (.*?)\r?$/mi;
like(get_range('/off/file', '0-99', "If-Range: $etag\n"), qr/^HTTP\/1\.1 206/,
	'off: If-Range that matches');
like(get_range('/off/file', '0-99', "If-Range: \"x\"\n"), qr/^HTTP\/1\.1 200/,
	'off: If-Range that does not match');

like(get_range('/off/file', '0-98'), qr/^HTTP\/1\.1 403/, 'off: rules see the Range header');

http_get('/cached/file');
like(http_get('/cached/file'), qr/^Accept-Ranges: bytes\r?$/mi, 'cached: Accept-Ranges');
like(get_range('/cached/file', '0-99'), qr/^HTTP\/1\.1 206.*\r\n\r\na{100}$/s, 'cached: 206');

like(get_range('/slice/file', '90-109'), qr/^HTTP\/1\.1 206.*\r\n\r\na{10}SECRET-LEA$/s,
	'slice: 206');

like(http_get('/proxy/file'), qr/^Accept-Ranges: bytes\r?$/mi, 'proxied: Accept-Ranges');
like(get_range('/proxy/file', '0-99'), qr/^HTTP\/1\.1 206/, 'proxied: 206');

# "on" is not changed
$r = http_get('/on/file');
unlike($r, qr/^Accept-Ranges/mi, 'on: no Accept-Ranges');
like(get_range('/on/file', '0-99'), qr/^HTTP\/1\.1 200.*\r\n\r\na{100}SECRET-LEAK/s,
	'on: full response');
like(get_range('/on/file', '0-98'), qr/^HTTP\/1\.1 403/, 'on: rules see the Range header');

# the location that sends the response decides
$r = get_range('/off-to-on/x', '0-99');
like($r, qr/^HTTP\/1\.1 200/, 'off to on: full response');
unlike($r, qr/^Accept-Ranges/mi, 'off to on: no Accept-Ranges');
$r = get_range('/off-to-slice/x', '120-130');
like($r, qr/^HTTP\/1\.1 200.*\r\n\r\na{100}SECRET-LEAKb{100}$/s,
	'off to on with slice: full response');
$r = get_range('/on-to-off/x', '0-99');
like($r, qr/^HTTP\/1\.1 200/, 'on to off: the range is gone');

$t->stop();

my $log = $t->read_file('error.log');
like($log, qr/\[id "911"\][^\n]*\[uri "\/off-to-on\/x"\]/, 'off to on: body inspected');
like($log, qr/\[id "911"\][^\n]*\[uri "\/off-to-slice\/x"\]/,
	'off to on with slice: body inspected');
unlike($log, qr/\[id "911"\][^\n]*\[uri "\/off\/file"\]/, 'off: body not inspected');

###############################################################################

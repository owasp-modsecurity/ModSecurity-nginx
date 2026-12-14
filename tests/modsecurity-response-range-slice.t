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


# Tests for ModSecurity module (range requests through the slice module).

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

my $t = Test::Nginx->new()->has(qw/http proxy cache slice/);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    default_type text/plain;

    proxy_cache_path %%TESTDIR%%/cache levels=1:2 keys_zone=slice:1m;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            modsecurity on;
            modsecurity_rules '
                SecRuleEngine On
                SecResponseBodyAccess On
                SecResponseBodyMimeType text/plain
                SecResponseBodyLimit 4194304
                SecRule RESPONSE_BODY "@contains SECRET-LEAK" "id:911,phase:4,pass,log"
            ';

            slice 1m;
            proxy_pass http://127.0.0.1:%%PORT_8081%%/;
            proxy_cache slice;
            proxy_cache_key $uri$is_args$args$slice_range;
            proxy_set_header Range $slice_range;
            proxy_cache_valid 200 206 1h;
        }

        location /gone/ {
            modsecurity on;
            error_page 404 = /file2;
            return 404;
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

# a 3 MiB file, the matched string at byte 1500000 (in the second slice)
my $size = 3 * 1024 * 1024;
my $body = ('x' x 1500000) . 'SECRET-LEAK';
$body .= 'y' x ($size - length($body));
$t->write_file('file', $body);
$t->write_file('file2', $body);

$t->run();
$t->plan(7);

###############################################################################

my $r = http(<<EOF);
GET /file HTTP/1.0
Host: localhost
Range: bytes=1500000-1500010

EOF

like($r, qr/^HTTP\/1\.1 200/, 'slice: full response');
like($r, qr/^Content-Length: $size\r?$/mi, 'slice: full length');
my ($got) = $r =~ /\r\n\r\n(.*)/s;
ok(defined $got && $got eq $body, 'slice: whole body from byte 0');

# error_page into the slice location: the access handler runs there with
# r->error_page set
$r = http(<<EOF);
GET /gone/x HTTP/1.0
Host: localhost
Range: bytes=1500000-1500010

EOF

like($r, qr/^HTTP\/1\.1 200/, 'slice after error_page: full response');
($got) = $r =~ /\r\n\r\n(.*)/s;
ok(defined $got && $got eq $body, 'slice after error_page: whole body from byte 0');

my $log = $t->read_file('error.log');
like($log, qr/\[id "911"\][^\n]*\[uri "\/file"\]/, 'slice: rule matched');
like($log, qr/\[id "911"\][^\n]*\[uri "\/gone\/x"\]/,
	'slice after error_page: rule matched');

###############################################################################

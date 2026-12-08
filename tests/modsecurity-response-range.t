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


# Tests for ModSecurity module (range requests and response body inspection).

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

my $t = Test::Nginx->new()->has(qw/http/);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    default_type text/plain;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location /inspect/ {
            modsecurity on;
            modsecurity_rules '
                SecRuleEngine On
                SecResponseBodyAccess On
                SecResponseBodyMimeType text/plain
                SecRule RESPONSE_BODY "@contains SECRET-LEAK" "id:911,phase:4,pass,log"
            ';
        }

        location /off/ {
            modsecurity off;
        }
    }
}
EOF

# the matched string sits at bytes 100-110
my $body = ('a' x 100) . 'SECRET-LEAK' . ('b' x 100);

mkdir($t->testdir() . '/inspect');
mkdir($t->testdir() . '/off');
$t->write_file("inspect/$_", $body) for qw/plain before after multi/;
$t->write_file('off/file', $body);

$t->run();
$t->plan(10);

###############################################################################

sub get_range {
	my ($uri, $range) = @_;
	return http(<<EOF);
GET $uri HTTP/1.0
Host: localhost
Range: bytes=$range

EOF
}

sub matched {
	my ($log, $uri) = @_;
	return $log =~ /\[id "911"\][^\n]*\[uri "\Q$uri\E"\]/;
}

like(http_get('/inspect/plain'), qr/^HTTP.*200.*SECRET-LEAK/s, 'plain: 200');

# a range that leaves out the matched string
my $r = get_range('/inspect/before', '0-99');
like($r, qr/^HTTP\/1\.1 200/, 'range before the match: full response');
like($r, qr/SECRET-LEAK/, 'range before the match: whole body sent');

$r = get_range('/inspect/after', '111-210');
like($r, qr/^HTTP\/1\.1 200/, 'range after the match: full response');

# two ranges whose part boundary would fall inside the matched string
$r = get_range('/inspect/multi', '0-104,105-210');
like($r, qr/^HTTP\/1\.1 200/, 'multipart range: full response');
unlike($r, qr/multipart\/byteranges/, 'multipart range: no byteranges');

# locations without ModSecurity keep range support
like(get_range('/off/file', '0-99'), qr/^HTTP\/1\.1 206/, 'off: 206');

my $log = $t->read_file('error.log');
ok(matched($log, '/inspect/before'), 'range before the match: rule matched');
ok(matched($log, '/inspect/after'), 'range after the match: rule matched');
ok(matched($log, '/inspect/multi'), 'multipart range: rule matched');

###############################################################################

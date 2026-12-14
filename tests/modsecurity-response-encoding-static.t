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


# Tests for ModSecurity module (gzip_static responses).

###############################################################################

use warnings;
use strict;

use Test::More;
use IO::Compress::Gzip qw(gzip);

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http gzip_static/);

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

        modsecurity on;
        modsecurity_rules '
            SecRuleEngine On
            SecResponseBodyAccess On
            SecResponseBodyMimeType text/plain
            SecDebugLog %%TESTDIR%%/debug.log
            SecDebugLogLevel 9
            SecRule RESPONSE_BODY "@contains SECRET-LEAK" "id:911,phase:4,pass,log"
        ';

        location / {
            gzip_static on;
            gzip_http_version 1.0;
        }
    }
}
EOF

my $body = ('a' x 100) . 'SECRET-LEAK' . ('b' x 100);
my $gz;
gzip(\$body => \$gz);

$t->write_file('page', $body);
$t->write_file('page.gz', $gz);

$t->run();
$t->plan(5);

###############################################################################

like(http_get('/page'), qr/^HTTP.*200.*SECRET-LEAK/s, 'plain file: delivered');

my $log = $t->read_file('error.log');
ok($log =~ /\[id "911"\]/, 'plain file: rule matched');

like(http("GET /page HTTP/1.0\r\nHost: localhost\r\nAccept-Encoding: gzip\r\n\r\n"),
	qr/^Content-Encoding: gzip/mi, 'gzip_static: .gz file served');

$log = $t->read_file('error.log');
my @n = $log =~ /\[id "911"\]/g;
is(scalar @n, 1, 'gzip_static: rule not matched');
@n = $log =~ /ModSecurity: response body not inspected, Content-Encoding is "gzip"/g;
is(scalar @n, 1, 'gzip_static: logged once as not inspected');

###############################################################################

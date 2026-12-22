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


# Tests for ModSecurity-nginx connector (interventions that come after the
# response header has been sent).
#
# The responses come from a proxied server, unbuffered and chunked, so that
# nginx has sent the header and data of the body before the intervention:
#
# - a phase 4 rule matches at the end of the response, when all the data has
#   been forwarded: only the last chunk is missing in what the client gets;
# - SecResponseBodyLimitAction Reject ends the response in the middle.
#
# Neither can change the status any more: the connection is closed.
# SecResponseBodyLimitAction ProcessPartial is no intervention: only a rule
# that matches in the part up to the limit is one.

###############################################################################

use warnings;
use strict;

use Test::More;
use Socket qw/ CRLF /;
use Time::HiRes qw/time/;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy ssi/);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        proxy_http_version 1.1;
        proxy_buffering off;

        modsecurity on;
        modsecurity_rules_file %%TESTDIR%%/rules.conf;

        location / {
            proxy_pass http://127.0.0.1:8081/;
        }

        location /limit/ {
            modsecurity_rules '
                SecResponseBodyLimit 32768
                SecResponseBodyLimitAction Reject
            ';
            proxy_pass http://127.0.0.1:8081/;
        }

        location /partial/ {
            modsecurity_rules '
                SecResponseBodyLimit 32768
                SecResponseBodyLimitAction ProcessPartial
            ';
            proxy_pass http://127.0.0.1:8081/;
        }

        location /static/ {
            alias %%TESTDIR%%/;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        # the ssi filter removes Content-Length: the response is chunked
        location / {
            root %%TESTDIR%%;
            ssi on;
            ssi_types text/plain;
        }
    }
}
EOF

$t->write_file_expand('rules.conf', <<'EOF');
SecRuleEngine On
SecResponseBodyAccess On
SecResponseBodyMimeType text/plain
SecRule RESPONSE_BODY "@contains LEAK" "id:1,phase:4,deny,status:403,log,auditlog"
SecRule RESPONSE_BODY "@contains MOVE" "id:2,phase:4,redirect:http://example.com/,status:302,log,auditlog"
SecAuditEngine RelevantOnly
SecAuditLogParts AFHZ
SecAuditLog %%TESTDIR%%/audit.log
SecAuditLogType Serial
SecAuditLogStorageDir %%TESTDIR%%/
EOF

my $size = 128 * 1024;

$t->write_file('clean.txt', ('x' x $size) . 'NONE');
$t->write_file('deny.txt', ('x' x $size) . 'LEAK');
$t->write_file('redirect.txt', ('x' x $size) . 'MOVE');
$t->write_file('early.txt', 'LEAK' . ('x' x $size));
$t->write_file('small.txt', 'LEAK');

$t->run()->plan(21);

###############################################################################

my ($r, $body, $complete, $time);

# without an intervention, the connection is kept alive

($r, $body, $complete) = get('/clean.txt', 'close');
like($r, qr/^HTTP\/1\.1 200 /, 'no intervention - status');
ok($complete && length($body) == $size + 4, 'no intervention - whole body');

# a deny and a redirect at the end of the response

($r, $body, $complete, $time) = get('/deny.txt');
like($r, qr/^HTTP\/1\.1 200 /, 'deny - status already sent');
is(length($body), $size + 4, 'deny - body already sent');
ok(!$complete, 'deny - response not completed');
cmp_ok($time, '<', 4, 'deny - connection closed');

($r, $body, $complete, $time) = get('/redirect.txt');
like($r, qr/^HTTP\/1\.1 200 /, 'redirect - status already sent');
unlike($r, qr/^Location:/mi, 'redirect - no location');
ok(!$complete, 'redirect - response not completed');
cmp_ok($time, '<', 4, 'redirect - connection closed');

# the limit on the size of the body, in the middle of the response

($r, $body, $complete, $time) = get('/limit/clean.txt');
like($r, qr/^HTTP\/1\.1 200 /, 'limit - status already sent');
ok(length($body) > 0 && length($body) <= 32768, 'limit - body cut short');
ok(!$complete, 'limit - response not completed');
cmp_ok($time, '<', 4, 'limit - connection closed');

# ProcessPartial: the rules see the body up to the limit

($r, $body, $complete) = get('/partial/deny.txt', 'close');
ok($complete && length($body) == $size + 4,
	'partial - match after the limit, whole body');

($r, $body, $complete, $time) = get('/partial/early.txt');
is(length($body), $size + 4, 'partial - match before the limit, body sent');
ok(!$complete, 'partial - match before the limit, response not completed');
cmp_ok($time, '<', 4, 'partial - match before the limit, connection closed');

# all in one buffer: nginx has passed the header to its write filter, which
# still holds it back for the data, so that the client gets nothing

is(http_get('/static/small.txt'), '', 'nothing written - no response');

$t->stop();

# the audit log has the status of the rule, not the one the client got

like(audit($t->read_file('audit.log'), '/deny.txt'), qr/^HTTP\/1\.1 403/m,
	'deny - status in audit log');

unlike($t->read_file('error.log'), qr/header already sent|not enforced/,
	'error log');

###############################################################################

# Requests $uri over HTTP/1.1 and reads until the connection is closed, which
# http() waits for 8 seconds at most.  Returns the response, its body without
# the chunk headers, whether the last chunk has come, and the time it took.

sub get {
	my ($uri, $connection) = @_;

	my $start = time();
	my $r = http("GET $uri HTTP/1.1" . CRLF
		. 'Host: localhost' . CRLF
		. ($connection ? "Connection: $connection" . CRLF : '')
		. CRLF) // '';
	my $time = time() - $start;

	my (undef, $data) = split /\x0d\x0a\x0d\x0a/, $r, 2;
	my ($body, $complete) = ('', 0);

	while (defined $data && $data =~ s/^([0-9a-f]+)\x0d\x0a//i) {
		my $len = hex($1);

		if ($len == 0) {
			$complete = 1;
			last;
		}

		$body .= substr($data, 0, $len + 2, '');
		$body =~ s/\x0d\x0a\z//;
	}

	return ($r, $body, $complete, $time);
}

# the record of the request for $uri in the audit log $log

sub audit {
	my ($log, $uri) = @_;

	my ($record) = grep { /\[uri "\Q$uri\E"\]/ }
		split /-{3}\w+-{3}Z--/, $log;

	return $record // '';
}

###############################################################################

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


# Tests for ModSecurity-nginx connector (modsecurity_phase4_mode safe).
#
# A phase 4 rule that denies or redirects the response after its header has
# been sent is logged, and the client gets the whole response.  Everything
# else is as with "off", see modsecurity-phase4-mode.t.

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

    proxy_http_version 1.1;
    proxy_buffering off;

    modsecurity on;
    modsecurity_rules_file %%TESTDIR%%/rules.conf;
    modsecurity_phase4_mode safe;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            proxy_pass http://127.0.0.1:8081/;
        }

        location /quiet/ {
            modsecurity_use_error_log off;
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

        location /strict/ {
            modsecurity_phase4_mode strict;
            proxy_pass http://127.0.0.1:8081/;

            location /strict/safe/ {
                modsecurity_phase4_mode safe;
                proxy_pass http://127.0.0.1:8081/;
            }
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        modsecurity off;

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
SecRule REQUEST_HEADERS:X-Phase "@streq 3" "id:3,phase:3,deny,status:403,log"
SecRule RESPONSE_BODY "@contains LEAK" "id:1,phase:4,deny,status:403,log,auditlog"
SecRule RESPONSE_BODY "@contains MOVE" "id:2,phase:4,redirect:http://example.com/,status:302,log,auditlog"
SecRule REQUEST_URI "@streq /deny.txt" "id:5,phase:5,pass,log,auditlog"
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

$t->run()->plan(26);

###############################################################################

my ($r, $body, $complete, $time);

# a deny and a redirect at the end of the response: it is sent as it is, and
# the connection can be used for the next request

($r, $body, $complete) = get('/deny.txt', '/redirect.txt', '/static/small.txt');
like($r->[0], qr/^HTTP\/1\.1 200 /, 'deny - status');
is(length($body->[0]), $size + 4, 'deny - whole body');
ok($complete->[0], 'deny - response completed');

like($r->[1] // '', qr/^HTTP\/1\.1 200 /, 'redirect - status');
unlike($r->[1] // '', qr/^Location:/mi, 'redirect - no location');
is(length($body->[1] // ''), $size + 4, 'redirect - whole body');
ok($complete->[1], 'redirect - response completed');

# all in one buffer: nginx still holds the header back in its write filter

like($r->[2] // '', qr/^HTTP\/1\.1 200 .*\x0d\x0a\x0d\x0aLEAK\z/s,
	'static, one buffer - response');

# ProcessPartial with a match before the limit

($r, $body, $complete) = get('/partial/early.txt');
is(length($body->[0]), $size + 4, 'partial - whole body');
ok($complete->[0], 'partial - response completed');

# the limit on the size of the body is no rule

($r, $body, $complete, $time) = get('/limit/clean.txt');
like($r->[0], qr/^HTTP\/1\.1 200 /, 'limit - status already sent');
ok(length($body->[0]) > 0 && length($body->[0]) <= 32768,
	'limit - body cut short');
ok(!$complete->[0], 'limit - response not completed');
cmp_ok($time, '<', 4, 'limit - connection closed');

# nor is a rule of phase 3, which runs before the header is sent

like(http('GET /clean.txt HTTP/1.0' . CRLF . 'X-Phase: 3' . CRLF . CRLF),
	qr/^HTTP\/1\.1 403 /, 'phase 3 - denied');

# the setting of the location counts

($r, $body, $complete) = get('/strict/deny.txt');
ok(!$complete->[0], 'location with strict - response not completed');
($r, $body, $complete) = get('/strict/safe/deny.txt');
ok($complete->[0], 'nested location with safe - response completed');

get('/quiet/deny.txt');

$t->stop();

my $log = $t->read_file('error.log');
my $reason = 'not enforced: the response header has already been sent';

like($log, qr/\[id "1"\].*\($reason\).*GET \/deny\.txt /, 'deny - error log');
like($log, qr/\[id "2"\].*\($reason\).*GET \/redirect\.txt /,
	'redirect - error log');
unlike($log, qr/\($reason\).*GET \/(?:limit|strict\/deny)/,
	'limit and strict - enforced');
unlike($log, qr/\[error\].*GET \/quiet\//, 'modsecurity_use_error_log off');
unlike($log, qr/header already sent/, 'no "header already sent"');

# the audit log has the status the client got, and phase 5 has run

my $audit = $t->read_file('audit.log');

like(audit($audit, '/deny.txt'), qr/^HTTP\/1\.1 200/m,
	'deny - status in audit log');
like(audit($audit, '/deny.txt'), qr/\[id "1"\].*\[id "5"\]/s,
	'deny - logging phase');
like(audit($audit, '/redirect.txt'), qr/^HTTP\/1\.1 200/m,
	'redirect - status in audit log');
like(audit($audit, '/strict/deny.txt'), qr/^HTTP\/1\.1 403/m,
	'location with strict - status in audit log');

###############################################################################

# Requests each @uri over HTTP/1.1, one after the other on one connection,
# and reads until it is closed, as the last request asks for unless the
# response is cut short; http() waits for 8 seconds at most.  Returns the
# responses, the bodies without the chunk headers, whether the bodies are
# complete, and the time it took.

sub get {
	my @uri = @_;

	my $start = time();
	my $in = http(join('', map {
		"GET $uri[$_] HTTP/1.1" . CRLF
		. 'Host: localhost' . CRLF
		. ($_ == $#uri && $uri[$_] !~ /limit|strict\/deny/
			? 'Connection: close' . CRLF : '')
		. CRLF } 0 .. $#uri)) // '';
	my $time = time() - $start;

	my (@r, @body, @complete);

	while ($in =~ s/^(HTTP.*?\x0d\x0a\x0d\x0a)//s) {
		my ($r, $body, $complete) = ($1, '', 0);

		if ($r !~ /^Transfer-Encoding: chunked/mi) {
			push @r, $r . $in;
			last;
		}

		while ($in =~ s/^([0-9a-f]+)\x0d\x0a//i) {
			my $len = hex($1);
			my $chunk = substr($in, 0, $len + 2, '');

			if ($len == 0) {
				$complete = 1;
				last;
			}

			$chunk =~ s/\x0d\x0a\z//;
			$body .= $chunk;
		}

		push @r, $r;
		push @body, $body;
		push @complete, $complete;
	}

	return (\@r, \@body, \@complete, $time);
}

# the record of the request for $uri in the audit log $log

sub audit {
	my ($log, $uri) = @_;

	my ($record) = grep { /\[uri "\Q$uri\E"\]/ }
		split /-{3}\w+-{3}Z--/, $log;

	return $record // '';
}

###############################################################################

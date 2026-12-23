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


# Tests for ModSecurity module: the audit log records the status that the
# client gets when a rule in phase 1 or 2 intervenes, for a redirect as well
# as for a deny.  The header filter skips such a transaction, so the status
# has to reach the library when the intervention is applied.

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

my $t = Test::Nginx->new()->has(qw/http/);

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

        root %%TESTDIR%%;

        modsecurity on;
        modsecurity_rules '
            SecRuleEngine On
            SecRequestBodyAccess On
            SecAuditEngine On
            SecAuditLogParts ABFZ
            SecAuditLogType Serial
            SecAuditLogFormat Native
            SecRule ARGS:p1 "@streq redirect" "id:11,phase:1,status:302,redirect:http://example.com/one"
            SecRule ARGS:p1 "@streq deny" "id:12,phase:1,deny,status:403"
            SecRule ARGS:p2 "@streq redirect" "id:21,phase:2,status:302,redirect:http://example.com/two"
            SecRule ARGS:p2 "@streq deny" "id:22,phase:2,deny,status:403"
            SecRule ARGS:p1 "@streq crlf" "id:13,phase:1,status:302,redirect:http://example.com/%{ARGS.next}"
            SecRule ARGS:p2 "@streq crlf" "id:23,phase:2,status:302,redirect:http://example.com/%{ARGS.next}"
        ';

        location /p1r {
            modsecurity_rules 'SecAuditLog %%TESTDIR%%/audit-p1r.log';
        }

        location /p1d {
            modsecurity_rules 'SecAuditLog %%TESTDIR%%/audit-p1d.log';
        }

        location /p2r {
            modsecurity_rules 'SecAuditLog %%TESTDIR%%/audit-p2r.log';
        }

        location /p2d {
            modsecurity_rules 'SecAuditLog %%TESTDIR%%/audit-p2d.log';
        }

        # the redirect URL gets a CR LF from ARGS: the connector answers 500
        location /p1c {
            modsecurity_rules 'SecAuditLog %%TESTDIR%%/audit-p1c.log';
        }

        location /p2c {
            modsecurity_rules 'SecAuditLog %%TESTDIR%%/audit-p2c.log';
        }

        location /pass {
            modsecurity_rules 'SecAuditLog %%TESTDIR%%/audit-pass.log';
        }
    }
}
EOF

$t->write_file('pass', 'PASSED');

$t->run();

$t->plan(14);

###############################################################################

like(http_get('/p1r?p1=redirect'), qr/^HTTP.*302/, 'phase 1 redirect');
like(http_get('/p1d?p1=deny'), qr/^HTTP.*403/, 'phase 1 deny');
like(http_post('/p2r', 'p2=redirect'), qr/^HTTP.*302/, 'phase 2 redirect');
like(http_post('/p2d', 'p2=deny'), qr/^HTTP.*403/, 'phase 2 deny');
like(http_get('/pass'), qr/^HTTP.*200.*PASSED/s, 'pass');
like(http_get('/p1c?p1=crlf&next=a%0d%0aX-Injected:%20yes'), qr/^HTTP.*500/,
	'phase 1 redirect with CR LF');
like(http_post('/p2c', 'p2=crlf&next=a%0d%0aX-Injected:%20yes'), qr/^HTTP.*500/,
	'phase 2 redirect with CR LF');

is(audit_status($t, 'p1r'), 302, 'phase 1 redirect, audit log status');
is(audit_status($t, 'p1d'), 403, 'phase 1 deny, audit log status');
is(audit_status($t, 'p2r'), 302, 'phase 2 redirect, audit log status');
is(audit_status($t, 'p2d'), 403, 'phase 2 deny, audit log status');
is(audit_status($t, 'pass'), 200, 'pass, audit log status');
is(audit_status($t, 'p1c'), 500, 'phase 1 redirect with CR LF, audit log status');
is(audit_status($t, 'p2c'), 500, 'phase 2 redirect with CR LF, audit log status');

###############################################################################

sub http_post {
	my ($uri, $body) = @_;

	return http('POST ' . $uri . ' HTTP/1.0' . CRLF
		. 'Host: localhost' . CRLF
		. 'Content-Type: application/x-www-form-urlencoded' . CRLF
		. 'Content-Length: ' . length($body) . CRLF . CRLF
		. $body);
}

# the status in part F; the entry is written in the log phase, after the
# response is sent

sub audit_status {
	my ($t, $name) = @_;
	my $log = '';

	for (1 .. 50) {
		$log = $t->read_file("audit-$name.log") if -e $t->testdir() . "/audit-$name.log";
		last if $log =~ /-Z--/;
		select undef, undef, undef, 0.1;
	}

	return $log =~ /-F--\n(?:[^\n]*\n)*?HTTP\/[\d.]+ (\d+)/ ? $1 : undef;
}

###############################################################################

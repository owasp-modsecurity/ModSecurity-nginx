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


# Tests for ModSecurity-nginx connector (IPv4-mapped IPv6 addresses).
#
# A socket on [::] with ipv6only=off gets IPv4 clients as ::ffff:127.0.0.1.
# The rules and the audit log must get 127.0.0.1, as on an IPv4 socket and as
# in "allow", "deny" and "geo" of nginx.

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

plan(skip_all => 'no socket for both IPv6 and IPv4') unless eval {
	require IO::Socket::IP;
	my $s = IO::Socket::IP->new(
		Proto => 'tcp',
		LocalAddr => '::',
		V6Only => 0,
		Listen => 1
	);
	IO::Socket::INET->new(
		Proto => 'tcp',
		PeerAddr => '127.0.0.1',
		PeerPort => $s->sockport()
	);
};

my $t = Test::Nginx->new()->has(qw/http access/);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:%%PORT_8081%%;
        server_name  localhost;

        include %%TESTDIR%%/locations.conf;
    }

    server {
        listen       [::]:%%PORT_8080%% ipv6only=off;
        server_name  localhost;

        include %%TESTDIR%%/locations.conf;

        location /audit {
            modsecurity on;
            modsecurity_rules '
                SecRuleEngine On
                SecAuditEngine On
                SecAuditLogParts AZ
                SecAuditLogType Serial
                SecAuditLog %%TESTDIR%%/audit.log
                SecAction "id:20,phase:1,pass,log"
            ';
        }
    }
}
EOF

$t->write_file_expand('locations.conf', <<'EOF');

location /nginx {
    deny 127.0.0.0/8;
}

location /remote-ipmatch {
    modsecurity on;
    modsecurity_rules '
        SecRuleEngine On
        SecRule REMOTE_ADDR "@ipMatch 127.0.0.0/8" "id:1,phase:1,deny,status:403"
    ';
}

location /remote-streq {
    modsecurity on;
    modsecurity_rules '
        SecRuleEngine On
        SecRule REMOTE_ADDR "@streq 127.0.0.1" "id:2,phase:1,deny,status:403"
    ';
}

location /server-ipmatch {
    modsecurity on;
    modsecurity_rules '
        SecRuleEngine On
        SecRule SERVER_ADDR "@ipMatch 127.0.0.0/8" "id:3,phase:1,deny,status:403"
    ';
}

location /server-streq {
    modsecurity on;
    modsecurity_rules '
        SecRuleEngine On
        SecRule SERVER_ADDR "@streq 127.0.0.1" "id:4,phase:1,deny,status:403"
    ';
}

location /only {
    modsecurity on;
    modsecurity_rules '
        SecRuleEngine On
        SecRule REMOTE_ADDR "!@ipMatch 127.0.0.0/8" "id:5,phase:1,deny,status:403"
    ';
}

location /mapped {
    modsecurity on;
    modsecurity_rules '
        SecRuleEngine On
        SecRule REMOTE_ADDR "@ipMatch ::ffff:127.0.0.0/104" \
            "id:6,phase:1,deny,status:403"
    ';
}

location /ipv6 {
    modsecurity on;
    modsecurity_rules '
        SecRuleEngine On
        SecRule REMOTE_ADDR "@streq ::1" "id:7,phase:1,deny,status:403,chain"
        SecRule SERVER_ADDR "@ipMatch ::1" "t:none"
    ';
}

location /realip {
    include %%TESTDIR%%/realip.conf;

    modsecurity on;
    modsecurity_rules '
        SecRuleEngine On
        SecRule REMOTE_ADDR "@streq 192.0.2.9" "id:8,phase:1,deny,status:403"
    ';
}
EOF

my $realip = $t->has_module('realip');

$t->write_file('realip.conf', $realip ? <<'EOF' : '');
set_real_ip_from 127.0.0.0/8;
real_ip_header X-Real-IP;
EOF

$t->write_file($_, 'SEE-THIS') for qw/nginx remote-ipmatch remote-streq
	server-ipmatch server-streq only mapped ipv6 realip audit/;

$t->run()->plan(20);

###############################################################################

foreach my $socket ([8081, 'IPv4 socket'], [8080, 'socket for both']) {
	my ($port, $name) = @$socket;

	is(status('/nginx', $port), 403, "$name - deny of nginx");
	is(status('/remote-ipmatch', $port), 403, "$name - REMOTE_ADDR ipMatch");
	is(status('/remote-streq', $port), 403, "$name - REMOTE_ADDR streq");
	is(status('/server-ipmatch', $port), 403, "$name - SERVER_ADDR ipMatch");
	is(status('/server-streq', $port), 403, "$name - SERVER_ADDR streq");
	is(status('/only', $port), 200, "$name - only this network");
	is(status('/mapped', $port), 200, "$name - mapped network");

	SKIP: {
		skip 'no realip', 1 unless $realip;

		is(status('/realip', $port, undef, 'X-Real-IP: ::ffff:192.0.2.9'),
			403, "$name - mapped address in the header for realip");
	}
}

is(status('/audit', 8080), 200, 'audit log - request');

SKIP: {
	my $s = eval {
		require IO::Socket::IP;
		IO::Socket::IP->new(
			Proto => 'tcp',
			PeerAddr => '::1',
			PeerPort => port(8080)
		);
	};
	skip 'no IPv6', 2 unless $s;

	is(status('/ipv6', 8080, $s), 403, 'socket for both - IPv6 client');
	is(status('/ipv6', 8080), 200, 'socket for both - no IPv6 client');
}

$t->stop();

like($t->read_file('audit.log'),
	qr/^\[[^\]]+\] \S+ 127\.0\.0\.1 \d+ 127\.0\.0\.1 \d+/m,
	'audit log - IPv4 addresses');

###############################################################################

sub status {
	my ($uri, $port, $socket, $header) = @_;

	$socket ||= IO::Socket::INET->new(
		Proto => 'tcp',
		PeerAddr => '127.0.0.1:' . port($port)
	)
		or die "Can't connect to nginx: $!\n";

	my $r = http("GET $uri HTTP/1.0" . CRLF
		. 'Host: localhost' . CRLF
		. ($header ? $header . CRLF : '') . CRLF, socket => $socket) || '';

	return $r =~ m!^HTTP/1\.1 (\d+)! ? $1 : 'no response';
}

###############################################################################

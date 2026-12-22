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


# Tests for ModSecurity-nginx connector (IPv6).
#
# The rules must get the addresses and ports of a connection over IPv6, in
# the notation nginx uses, and the Location that is sent for a host that is
# an IPv6 address.  The audit log names the same addresses.

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP2;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

plan(skip_all => 'no IPv6') unless eval {
	require IO::Socket::IP;
	IO::Socket::IP->new(LocalAddr => '::1', Proto => 'tcp', Listen => 1);
};

my $t = Test::Nginx->new()->has(qw/http http_v2/);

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
        listen       [::1]:%%PORT_8080%%;
        http2 on;
        server_name  localhost;

        modsecurity on;

        location /network {
            modsecurity_rules '
                SecRuleEngine On
                SecRule REMOTE_ADDR "@ipMatch 0:0:0:0::/64" \
                    "id:1,phase:1,deny,status:403"
            ';
        }

        location /other-network {
            modsecurity_rules '
                SecRuleEngine On
                SecRule REMOTE_ADDR "@ipMatch 2001:db8::/32,127.0.0.0/8" \
                    "id:2,phase:1,deny,status:403"
            ';
        }

        location /only {
            modsecurity_rules '
                SecRuleEngine On
                SecRule REMOTE_ADDR "!@ipMatch 0:0:0:0:0:0:0:1" \
                    "id:3,phase:1,deny,status:403"
            ';
        }

        location /server {
            modsecurity_rules '
                SecRuleEngine On
                SecRule SERVER_ADDR "@streq ::1" \
                    "id:4,phase:1,deny,status:403,chain"
                SecRule SERVER_PORT "@streq %%PORT_8080%%" "t:none"
            ';
        }

        # The redirect from /location/dir to /location/dir/.
        location /location/ {
            modsecurity_rules '
                SecRuleEngine On
                SecAction "id:5,phase:3,pass,log,msg:\'LOCATION <%{RESPONSE_HEADERS.Location}> %{QUERY_STRING}\'"
            ';
        }

        location /audit {
            modsecurity_rules '
                SecRuleEngine On
                SecAuditEngine On
                SecAuditLogParts AZ
                SecAuditLogType Serial
                SecAuditLog %%TESTDIR%%/audit.log
                SecAction "id:6,phase:1,pass,log"
            ';
        }
    }
}
EOF

my $d = $t->testdir();

$t->write_file($_, 'SEE-THIS') for qw/network other-network only server audit/;
mkdir("$d/location");
mkdir("$d/location/dir");

$t->run()->plan(18);

###############################################################################

foreach my $n (1, 2) {
	my $get = $n == 1 ? \&get : \&get2;

	is($get->('/network')->{':status'}, 403, "HTTP/$n - network");
	is($get->('/other-network')->{':status'}, 200, "HTTP/$n - other network");
	is($get->('/only')->{':status'}, 200, "HTTP/$n - only this address");
	is($get->('/server')->{':status'}, 403, "HTTP/$n - server address");
}

# what is sent, and what the rule must have seen

my $p = port(8080);
my %sent = (
	address => get('/location/dir?address', "[::1]:$p")->{location},
	other => get('/location/dir?other', '[2001:db8::1]')->{location},
	none => get('/location/dir?none')->{location},
	http2 => get2('/location/dir?http2', "[::1]:$p")->{location}
);

is($sent{address}, "http://[::1]:$p/location/dir/?address",
	'HTTP/1 - Location with an address');
is($sent{http2}, "http://[::1]:$p/location/dir/?http2",
	'HTTP/2 - Location with an address');
is($sent{other}, "http://[2001:db8::1]:$p/location/dir/?other",
	'Location with another address');

# nginx takes the address of the socket, and up to now without the brackets

like($sent{none}, qr!^http://.*::1.*:$p/location/dir/\?none$!,
	'Location without a Host');

# the audit log has the addresses and the ports of the connection

my $s = connected();
my $audit = '::1 ' . $s->sockport() . " ::1 $p";
is(get('/audit', 'localhost', $s)->{':status'}, 200, 'audit log');

$t->stop();

like($t->read_file('audit.log'), qr/^\[[^]]*\] \S+ \Q$audit\E\x0d?$/m,
	'audit log - addresses and ports');

my %seen = reverse $t->read_file('error.log')
	=~ /\[msg "LOCATION <([^>"]*)> (\w+)"\]/g;

is($seen{$_}, $sent{$_}, "Location - seen, $_") for sort keys %sent;

###############################################################################

sub connected {
	return IO::Socket::IP->new(
		Proto => 'tcp', PeerAddr => '::1', PeerPort => port(8080))
		|| die "Can't connect to nginx: $!\n";
}

# the status and the Location of a response; no Host without $host

sub get {
	my ($uri, $host, $s) = @_;

	my $r = http("GET $uri HTTP/1.0\x0d\x0a"
		. (defined $host ? "Host: $host\x0d\x0a" : '') . "\x0d\x0a",
		socket => $s || connected()) // '';

	my ($status) = $r =~ m!^HTTP/1\.\d (\d+)!;
	my ($location) = $r =~ /^Location: (.*?)\x0d?$/m;

	return { ':status' => $status, location => $location };
}

sub get2 {
	my ($uri, $host) = @_;

	my $s = Test::Nginx::HTTP2->new(undef, socket => connected());
	my $sid = $s->new_stream({ headers => [
		{ name => ':method', value => 'GET' },
		{ name => ':scheme', value => 'http' },
		{ name => ':path', value => $uri },
		{ name => ':authority', value => $host || 'localhost' }]});
	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);
	my ($frame) = grep { $_->{type} eq "HEADERS" } @$frames;

	return $frame ? $frame->{headers} : {};
}

###############################################################################

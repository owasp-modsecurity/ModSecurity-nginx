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


# Tests for ModSecurity-nginx connector (IPv6, HTTP/3).
#
# As modsecurity-ipv6.t.  A request over HTTP/3 has a connection of its own
# in nginx, with the addresses of the QUIC connection.

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP3;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

plan(skip_all => 'no IPv6') unless eval {
	require IO::Socket::IP;
	IO::Socket::IP->new(LocalAddr => '::1', Proto => 'udp');
};

my $t = Test::Nginx->new()->has(qw/http http_v3 cryptx/)
	->has_daemon('openssl');

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate_key localhost.key;
    ssl_certificate localhost.crt;

    server {
        listen       [::1]:%%PORT_8980_UDP%% quic;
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

        location /server {
            modsecurity_rules '
                SecRuleEngine On
                SecRule SERVER_ADDR "@streq ::1" \
                    "id:3,phase:1,deny,status:403,chain"
                SecRule SERVER_PORT "@streq %%PORT_8980_UDP%%" "t:none"
            ';
        }

        # The redirect from /location/dir to /location/dir/.
        location /location/ {
            modsecurity_rules '
                SecRuleEngine On
                SecRule RESPONSE_HEADERS:Location \
                    "@streq https://[::1]:%%PORT_8980_UDP%%/location/dir/" \
                    "id:4,phase:3,deny,status:403"
            ';
        }

        location /wire/ {
        }

        location /audit {
            modsecurity_rules '
                SecRuleEngine On
                SecAuditEngine On
                SecAuditLogParts AZ
                SecAuditLogType Serial
                SecAuditLog %%TESTDIR%%/audit.log
                SecAction "id:5,phase:1,pass,log"
            ';
        }
    }
}
EOF

$t->write_file('openssl.conf', <<EOF);
[ req ]
default_bits = 2048
encrypt_key = no
distinguished_name = req_distinguished_name
[ req_distinguished_name ]
EOF

my $d = $t->testdir();

foreach my $name ('localhost') {
	system('openssl req -x509 -new '
		. "-config $d/openssl.conf -subj /CN=$name/ "
		. "-out $d/$name.crt -keyout $d/$name.key "
		. ">>$d/openssl.out 2>&1") == 0
		or die "Can't create certificate for $name: $!\n";
}

$t->write_file($_, 'SEE-THIS') for qw/network other-network server audit/;

for my $dir (qw/location wire/) {
	mkdir("$d/$dir");
	mkdir("$d/$dir/dir");
}

$t->run()->plan(7);

###############################################################################

my $s = connect6();
my $p = port(8980);

is(get('/network')->{':status'}, 403, 'network');
is(get('/other-network')->{':status'}, 200, 'other network');
is(get('/server')->{':status'}, 403, 'server address');

is(get('/wire/dir')->{location}, "https://[::1]:$p/wire/dir/",
	'Location with an address');
is(get('/location/dir')->{':status'}, 403, 'Location - seen');

my $audit = '::1 ' . $s->{socket}->sockport() . " ::1 $p";
is(get('/audit')->{':status'}, 200, 'audit log');

undef $s;
$t->stop();

like($t->read_file('audit.log'), qr/^\[[^]]*\] \S+ \Q$audit\E\x0d?$/m,
	'audit log - addresses and ports');

###############################################################################

# Test::Nginx::HTTP3 connects to 127.0.0.1 only

sub connect6 {
	no warnings 'redefine';

	local *IO::Socket::INET::new = sub {
		return IO::Socket::IP->new(
			Proto => 'udp', PeerAddr => '::1', PeerPort => port(8980))
			|| die "Can't connect to nginx: $!\n";
	};

	return Test::Nginx::HTTP3->new() || die "No QUIC connection\n";
}

sub get {
	my ($path) = @_;

	my $sid = $s->new_stream({ path => $path, host => "[::1]:$p" });
	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);
	my ($frame) = grep { $_->{type} eq "HEADERS" } @$frames;

	return $frame ? $frame->{headers} : {};
}

###############################################################################

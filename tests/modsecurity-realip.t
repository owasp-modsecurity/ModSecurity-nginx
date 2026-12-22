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


# Tests for ModSecurity-nginx connector (realip module).
#
# The rules must get the client a trusted proxy names in a header or with
# the PROXY protocol, not the proxy, as $remote_addr and $remote_port do.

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

my $t = Test::Nginx->new()->has(qw/http realip/);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    # what nginx has, to compare with what the rules get
    add_header X-Addr "<$remote_addr> <$remote_port> <$server_addr> <$server_port>" always;

    modsecurity on;
    modsecurity_rules '
        SecRuleEngine On
        SecAction "id:1,phase:1,pass,log,msg:\'ADDR %{REQUEST_FILENAME} <%{REMOTE_ADDR}> <%{REMOTE_PORT}> <%{SERVER_ADDR}> <%{SERVER_PORT}>\'"
        SecRule REMOTE_ADDR "@ipMatch 192.0.2.0/24,2001:db8::/32" \
            "id:2,phase:1,deny,status:403"
    ';

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        set_real_ip_from 127.0.0.1;

        location / {
        }
    }

    server {
        listen       127.0.0.1:8081 proxy_protocol;
        server_name  localhost;

        set_real_ip_from 127.0.0.1;
        real_ip_header proxy_protocol;

        location / {
        }
    }

    server {
        listen       127.0.0.1:8082;
        server_name  localhost;

        set_real_ip_from 192.0.2.0/24;

        location / {
        }
    }
}
EOF

$t->write_file($_, 'SEE-THIS')
	for qw/none v4-other v6-other untrusted pp-v6-other/;

$t->run()->plan(22);

###############################################################################

my %nginx;

is(get('/none'), 200, 'no header');
is(get('/v4', '192.0.2.1'), 403, 'IPv4');
is(get('/v4-other', '198.51.100.1'), 200, 'other IPv4');
is(get('/v4-port', '192.0.2.1:1234'), 403, 'IPv4 with a port');
is(get('/v6', '2001:DB8:0:0::1'), 403, 'IPv6');
is(get('/v6-other', '2001:db9::1'), 200, 'other IPv6');
is(get('/v6-port', '[2001:db8::1]:1234'), 403, 'IPv6 with a port');
is(get('/untrusted', '192.0.2.1', 8082), 200, 'not a trusted proxy');

is(get_pp('/pp-v4', 'TCP4 192.0.2.1 192.0.2.2 1234 80'), 403,
	'PROXY protocol, IPv4');
is(get_pp('/pp-v6', 'TCP6 2001:db8::1 2001:db8::2 1234 80'), 403,
	'PROXY protocol, IPv6');
is(get_pp('/pp-v6-other', 'TCP6 2001:db9::1 2001:db8::2 1234 80'), 200,
	'PROXY protocol, other IPv6');

$t->stop();

my %seen = $t->read_file('error.log')
	=~ m!\[msg "ADDR (/[\w-]+) (<[^"]*)"\]!g;

foreach (sort keys %nginx) {

	# a header without a port: the library has a number

	$nginx{$_} =~ s/<>/<0>/ if defined $nginx{$_};
	is($seen{$_}, $nginx{$_} // 'no X-Addr', "addresses, $_");
}

###############################################################################

sub get {
	my ($uri, $addr, $port) = @_;

	return request($uri, $port || 8080, "GET $uri HTTP/1.0\x0d\x0a"
		. "Host: localhost\x0d\x0a"
		. ($addr ? "X-Real-IP: $addr\x0d\x0a" : '') . "\x0d\x0a");
}

sub get_pp {
	my ($uri, $line) = @_;

	return request($uri, 8081, "PROXY $line\x0d\x0aGET $uri HTTP/1.0\x0d\x0a"
		. "Host: localhost\x0d\x0a\x0d\x0a");
}

# the status of the response; keeps the addresses nginx has for the request

sub request {
	my ($uri, $port, $request) = @_;

	my $s = IO::Socket::INET->new(
		Proto => 'tcp', PeerAddr => '127.0.0.1:' . port($port))
		or die "Can't connect to nginx: $!\n";

	my $r = http($request, socket => $s) // '';
	($nginx{$uri}) = $r =~ /^X-Addr: (.*?)\x0d?$/m;

	return $r =~ m!^HTTP/1\.\d (\d+)! ? $1 : undef;
}

###############################################################################

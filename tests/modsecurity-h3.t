#!/usr/bin/perl

# Tests for ModSecurity module (HTTP/3).
# Tests that the :authority pseudo-header is exposed to ModSecurity as
# REQUEST_HEADERS:Host, exactly once and with the value the client sent.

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
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
        server_name  localhost;

        location / {
            modsecurity on;
            modsecurity_rules '
                SecRuleEngine On
                SecRule ARGS "@streq whee" "id:10,phase:2"
            ';
        }

        location /check-host {
            modsecurity on;
            modsecurity_rules '
                SecRuleEngine On
                SecRule &REQUEST_HEADERS:Host "@eq 0" "id:100,phase:1,deny,status:403,msg:Missing Host Header"
                SecRule &REQUEST_HEADERS:Host "@gt 1" "id:101,phase:1,deny,status:409,msg:Duplicate Host Header"
            ';
        }

        location /inspect-host {
            modsecurity on;
            modsecurity_rules '
                SecRuleEngine On
                SecRule REQUEST_HEADERS:Host "!@streq localhost" "id:102,phase:1,deny,status:400,msg:Host header mismatch"
            ';
        }

        location /inspect-port {
            modsecurity on;
            modsecurity_rules '
                SecRuleEngine On
                SecRule REQUEST_HEADERS:Host "!@streq Example.COM:8443" "id:103,phase:1,deny,status:400,msg:Host header not raw"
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

$t->write_file('index.html', 'OK');
$t->write_file('check-host', 'OK');
$t->write_file('inspect-host', 'OK');
$t->write_file('inspect-port', 'OK');

$t->run();
$t->plan(8);

###############################################################################

is(get('/', 'localhost'), 200, 'basic HTTP/3 request');
is(get('/check-host', 'localhost'), 200,
	'Host header from :authority visible to ModSecurity');
is(get('/check-host', 'localhost', 'localhost'), 200,
	':authority and Host both sent, exactly one Host header');
# the connector passes a client-sent Host through instead of adding one from
# :authority; this relies on nginx rejecting requests where the two differ
is(get('/check-host', 'localhost', 'example.com'), 400,
	':authority and Host with different values rejected');
is(get('/inspect-host', 'localhost'), 200,
	'Host header value matches :authority');
is(get('/inspect-host', 'example.com'), 400,
	'Host header rule denies a non-matching :authority');
is(get('/inspect-port', 'Example.COM:8443'), 200,
	'Host header keeps :authority case and port');
is(get('/inspect-port', 'example.com:8443'), 400,
	'Host header is not normalized');

###############################################################################

sub get {
	my ($path, $authority, $host) = @_;

	my $s = Test::Nginx::HTTP3->new();
	my $sid = $s->new_stream({ headers => [
		{ name => ':method', value => 'GET', mode => 0 },
		{ name => ':scheme', value => 'https', mode => 0 },
		{ name => ':path', value => $path, mode => 4 },
		{ name => ':authority', value => $authority, mode => 4 },
		defined $host ? { name => 'host', value => $host, mode => 4 } : (),
	]});

	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);
	my ($frame) = grep { $_->{type} eq "HEADERS" } @$frames;
	return $frame->{headers}->{':status'};
}

###############################################################################

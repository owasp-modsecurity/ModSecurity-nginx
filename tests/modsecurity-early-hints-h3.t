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


# Tests for ModSecurity and 103 Early Hints responses of a proxied server
# (HTTP/3).

###############################################################################

use warnings;
use strict;

use Test::More;
use Socket qw/ CRLF /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP3;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_v3 proxy cryptx/)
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

        early_hints 1;
        proxy_http_version 1.1;

        modsecurity_rules '
            SecRuleEngine On
            SecRule RESPONSE_HEADERS:X-Internal-Token "@rx ." "id:1,phase:3,deny,status:403,log"
        ';

        location / {
            modsecurity on;
            proxy_pass http://127.0.0.1:8081;
        }

        location /pass/ {
            modsecurity on;
            modsecurity_early_hints pass;
            proxy_pass http://127.0.0.1:8081;
        }

        location /modsecurity-off/ {
            modsecurity off;
            proxy_pass http://127.0.0.1:8081;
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

$t->run_daemon(\&http_daemon, port(8081));
$t->try_run('no early_hints')->plan(6);
$t->waitforsocket('127.0.0.1:' . port(8081));

###############################################################################

my $s = Test::Nginx::HTTP3->new();

my @h = headers('/');
is(scalar(grep { $_->{':status'} eq '103' } @h), 0, 'drop: no early hints');
is($h[-1]->{':status'}, '200', 'drop: final response');

@h = headers('/pass/');
is($h[0]->{':status'}, '103', 'pass: early hints forwarded');
is($h[0]->{'x-internal-token'}, 's3cr3t-token',
	'pass: early hints uninspected');
is($h[-1]->{':status'}, '200', 'pass: final response');

@h = headers('/modsecurity-off/');
is($h[0]->{':status'}, '103', 'modsecurity off: early hints');

###############################################################################

sub headers {
	my ($path) = @_;

	my $sid = $s->new_stream({ path => $path });
	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);

	return map { $_->{headers} } grep { $_->{type} eq 'HEADERS' } @$frames;
}

sub http_daemon {
	my ($port) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => "127.0.0.1:$port",
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	while (my $client = $server->accept()) {
		$client->autoflush(1);

		while (<$client>) {
			last if /^\x0d?\x0a?$/;
		}

		print $client 'HTTP/1.1 103 Early Hints' . CRLF
			. 'Link: </style.css>; rel=preload; as=style' . CRLF
			. 'X-Internal-Token: s3cr3t-token' . CRLF . CRLF
			. 'HTTP/1.1 200 OK' . CRLF
			. 'Content-Type: text/html' . CRLF
			. 'Connection: close' . CRLF . CRLF
			. 'SEE-THIS';

		close $client;
	}
}

###############################################################################

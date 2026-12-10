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


# Tests for ModSecurity-nginx connector over HTTP/3.
#
# HTTP/3 forbids connection-specific header fields and nginx never sends
# them there, so a rule on them must not match an HTTP/3 response (issue
# #415).  The response protocol handed to the library must be HTTP/3, not
# HTTP/1.1.
#
# The same QUIC listener also carries the request protocol, phase 1 and
# phase 2 decisions, a method check, request body inspection (with an
# upstream that echoes the body it received) and a redirect.
#
# Needs nginx built with --with-http_v3_module, the CryptX Perl module and
# the openssl command (for the test certificate); skipped otherwise.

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

my $t = Test::Nginx->new()->has(qw/http http_v3 proxy rewrite cryptx/)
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
        http3 on;
        ssl_protocols TLSv1.3;

        modsecurity on;
        keepalive_timeout 75 60;

        location /connection {
            modsecurity_rules '
                SecRuleEngine On
                SecRule &RESPONSE_HEADERS:Connection "!@eq 0" \
                    "id:1,phase:3,deny,status:403"
            ';
        }

        location /keep-alive {
            modsecurity_rules '
                SecRuleEngine On
                SecRule &RESPONSE_HEADERS:Keep-Alive "!@eq 0" \
                    "id:2,phase:3,deny,status:403"
            ';
        }

        location /protocol {
            modsecurity_rules '
                SecRuleEngine On
                SecRule RESPONSE_PROTOCOL "@streq HTTP 3.0" \
                    "id:3,phase:3,deny,status:403"
            ';
        }

        location /request-protocol {
            modsecurity_rules '
                SecRuleEngine On
                SecRule REQUEST_PROTOCOL "@streq HTTP/3.0" \
                    "id:9,phase:1,deny,status:403"
            ';
        }

        location /phase1 {
            modsecurity_rules '
                SecRuleEngine On
                SecRule ARGS:attack "@streq block" \
                    "id:4,phase:1,deny,status:403"
            ';
        }

        location /phase2 {
            modsecurity_rules '
                SecRuleEngine On
                SecRule ARGS:attack "@streq block" \
                    "id:5,phase:2,deny,status:403"
            ';
        }

        location /body {
            modsecurity_rules '
                SecRuleEngine On
                SecRequestBodyAccess On
                SecRule REQUEST_BODY "@contains BAD BODY" \
                    "id:6,phase:request,deny,status:403"
            ';
            proxy_pass http://127.0.0.1:8081/;
        }

        location /method {
            modsecurity_rules '
                SecRuleEngine On
                SecRule REQUEST_METHOD "@streq POST" \
                    "id:7,phase:1,deny,status:403"
            ';
        }

        location /redirect {
            modsecurity_rules '
                SecRuleEngine On
                SecAction "id:8,phase:1,status:302,redirect:https://example.test/next?q=1"
            ';
        }
    }

    # The upstream of /body: proxy_pass reads the request body, so
    # $request_body holds what arrived here, and the header echoes it.

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        location / {
            proxy_pass http://127.0.0.1:8082/;
            add_header X-Upstream-Body $request_body;
        }
    }

    server {
        listen       127.0.0.1:8082;
        server_name  localhost;

        location / {
            return 200 'UPSTREAM';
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

$t->write_file('connection', 'SEE-THIS');
$t->write_file('keep-alive', 'SEE-THIS');
$t->write_file('protocol', 'SEE-THIS');
$t->write_file('request-protocol', 'SEE-THIS');
$t->write_file('phase1', 'ALLOWED');
$t->write_file('phase2', 'ALLOWED');
$t->write_file('method', 'ALLOWED');
$t->run()->plan(16);

###############################################################################

# Neither header is sent over HTTP/3, so neither may be seen.

is(h3_status('/connection'), 200, 'Connection not seen over HTTP/3');
is(h3_status('/keep-alive'), 200, 'Keep-Alive not seen over HTTP/3');

# Also shows that the rules run for HTTP/3 responses, so the two above do
# not pass vacuously.

is(h3_status('/protocol'), 403, 'response protocol over HTTP/3');

# HTTP/3 takes the default branch of the connector's version switch, which
# takes the version from r->http_protocol.

is(h3_status('/request-protocol'), 403, 'request protocol over HTTP/3');

# Real QUIC streams for phase 1, phase 2, request bodies and redirect headers.

is(h3_status('/phase1?attack=block'), 403, 'HTTP/3 phase 1 denies');
is(h3_status('/phase1?attack=ok'), 200, 'HTTP/3 phase 1 allows');
is(h3_status('/phase2?attack=block'), 403, 'HTTP/3 phase 2 denies');
is(h3_status('/phase2?attack=ok'), 200, 'HTTP/3 phase 2 allows');

is(h3_status('/method', method => 'POST', body => 'x=1'), 403,
	'HTTP/3 POST method rejected');
is(h3_status('/method'), 200, 'HTTP/3 GET method allowed');

is(h3_status('/body', method => 'POST', body => 'BAD BODY'), 403,
	'HTTP/3 POST request body rejected in phase 2');
my ($headers, $data) = h3_request('/body', method => 'POST',
	body => 'SAFE BODY');
is($headers->{':status'}, 200, 'HTTP/3 POST request body allowed');
is($data, 'UPSTREAM', 'HTTP/3 allowed request reached the upstream');
is($headers->{'x-upstream-body'}, 'SAFE BODY',
	'HTTP/3 request body reached the upstream unchanged');

my ($redirect) = h3_request('/redirect');
is($redirect->{':status'}, 302, 'HTTP/3 redirect status');
is($redirect->{'location'}, 'https://example.test/next?q=1',
	'HTTP/3 redirect Location');

###############################################################################

sub h3_status {
	my ($path, %extra) = @_;

	my ($headers) = h3_request($path, %extra);
	return $headers->{':status'};
}

sub h3_request {
	my ($path, %extra) = @_;

	my $s = Test::Nginx::HTTP3->new();
	my $sid = $s->new_stream({ path => $path, %extra });
	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);
	my ($frame) = grep { $_->{type} eq "HEADERS" } @$frames;
	my $data = join '', map { $_->{data} }
		grep { $_->{type} eq "DATA" } @$frames;

	return ($frame ? $frame->{headers} : {}, $data);
}

###############################################################################

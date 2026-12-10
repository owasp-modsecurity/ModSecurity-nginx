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


# Tests for ModSecurity-nginx connector (Connection and Keep-Alive response
# headers are HTTP/1 only).
#
# The connector builds Connection and Keep-Alive for the rules, since nginx
# only adds them in its terminal HTTP/1 header filter.  HTTP/2 forbids
# connection-specific header fields and nginx never sends them there, so a
# rule on them must not match an HTTP/2 response (issue #415).
#
# An HTTP/2 stream stays HTTP/2 when nginx downgrades the response to
# HTTP/0.9 because the upstream sent no status line; and for an HTTP/0.9
# response over HTTP/1, nginx sends no header at all.
#
# The response protocol handed to the library follows the request's version.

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

my $t = Test::Nginx->new()->has(qw/http http_v2 proxy/);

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
        listen       127.0.0.1:8080;
        listen       127.0.0.1:8081;

        # "http2 on" applies to both listeners: the first one is not
        # HTTP/1-only, it accepts HTTP/2 with prior knowledge as well.
        # The HTTP/2 tests use the second one.
        http2 on;
        server_name  localhost;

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
                SecRule RESPONSE_PROTOCOL "@streq HTTP 2.0" \
                    "id:3,phase:3,deny,status:403"
            ';
        }

        location /protocol11 {
            modsecurity_rules '
                SecRuleEngine On
                SecRule RESPONSE_PROTOCOL "!@streq HTTP 1.1" \
                    "id:5,phase:3,deny,status:403"
            ';
        }

        location /h09-protocol {
            proxy_pass http://127.0.0.1:8082;
            modsecurity_rules '
                SecRuleEngine On
                SecRule RESPONSE_PROTOCOL "@streq HTTP 2.0" \
                    "id:6,phase:3,deny,status:403"
            ';
        }

        location /h09 {
            proxy_pass http://127.0.0.1:8082;
            modsecurity_rules '
                SecRuleEngine On
                SecRule &RESPONSE_HEADERS:Connection "!@eq 0" \
                    "id:4,phase:3,deny,status:403"
            ';
        }
    }
}
EOF

$t->write_file('connection', 'SEE-THIS');
$t->write_file('keep-alive', 'SEE-THIS');
$t->write_file('protocol', 'SEE-THIS');
$t->write_file('protocol11', 'SEE-THIS');
$t->run_daemon(\&http09_daemon);
$t->run()->waitforsocket('127.0.0.1:' . port(8082));
$t->plan(13);

###############################################################################

# HTTP/1: both headers are sent, and seen.

like(http_get('/connection'), qr/^HTTP.* 403/,
	'Connection seen over HTTP/1.0');
like(http(<<'EOF'), qr/^HTTP.* 403/, 'Connection seen over HTTP/1.1');
GET /connection HTTP/1.1
Host: localhost
Connection: close

EOF
# A keepalive request, followed by one that closes the connection so that
# http() does not wait for a timeout.
like(http(<<'EOF'), qr/^HTTP.* 403/, 'Keep-Alive seen over HTTP/1');
GET /keep-alive HTTP/1.1
Host: localhost

GET /keep-alive HTTP/1.1
Host: localhost
Connection: close

EOF

# HTTP/2: neither is sent, so neither may be seen.

is(h2_status('/connection'), 200, 'Connection not seen over HTTP/2');

# nginx never sets keepalive on an HTTP/2 stream, so this one only guards
# against a regression.
is(h2_status('/keep-alive'), 200, 'Keep-Alive not seen over HTTP/2');

# The upstream sends no status line: nginx answers with HTTP/0.9, and
# r->http_version says so even on an HTTP/2 stream.  (nginx leaves the
# status unset on this path, so its HTTP/2 filter sends ":status: 000";
# only a 403 would mean the rule matched.)

like(h2_status('/h09') // 'none', qr/^(?!403)\d{3}$/,
	'Connection not seen over HTTP/2, HTTP/0.9 upstream');

# Over HTTP/1, nginx sends no header at all for HTTP/0.9.

my $r = http_get('/h09');
like($r, qr/^NO-STATUS-LINE/, 'HTTP/0.9 upstream over HTTP/1 - no header sent');
unlike($r, qr/403/, 'Connection not seen over HTTP/1, HTTP/0.9 upstream');

# The response protocol handed to the library: HTTP/1.1 for HTTP/1.0 and
# HTTP/1.1 requests, HTTP/2.0 on an HTTP/2 stream, also when nginx
# downgrades the response to HTTP/0.9.

like(http_get('/protocol11'), qr/^HTTP.* 200/,
	'response protocol HTTP 1.1 for an HTTP/1.0 request');
like(http(<<'EOF'), qr/^HTTP.* 200/,
GET /protocol11 HTTP/1.1
Host: localhost
Connection: close

EOF
	'response protocol HTTP 1.1 for an HTTP/1.1 request');
is(h2_status('/protocol11'), 403, 'response protocol not HTTP 1.1 over HTTP/2');
is(h2_status('/protocol'), 403, 'response protocol HTTP 2.0 over HTTP/2');
is(h2_status('/h09-protocol'), 403,
	'response protocol HTTP 2.0 over HTTP/2, HTTP/0.9 upstream');

###############################################################################

sub h2_status {
	my ($path) = @_;

	my $s = Test::Nginx::HTTP2->new(port(8081));
	my $sid = $s->new_stream({ path => $path });
	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);
	my ($frame) = grep { $_->{type} eq "HEADERS" } @$frames;

	return $frame ? $frame->{headers}->{':status'} : undef;
}

# An upstream that answers without a status line.

sub http09_daemon {
	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalHost => '127.0.0.1:' . port(8082),
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	while (my $client = $server->accept()) {
		$client->autoflush(1);

		while (<$client>) {
			last if (/^\x0d?\x0a?$/);
		}

		print $client "NO-STATUS-LINE-BODY\n";
		close $client;
	}
}

###############################################################################

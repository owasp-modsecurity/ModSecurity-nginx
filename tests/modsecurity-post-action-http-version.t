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

# Tests for ModSecurity module: in a post_action pass the rules see the HTTP
# version of the client's request line, not the HTTP/0.9 that nginx sets for
# that pass, nor the version of the response of an upstream that the first
# location passed the request to.  A rule that denies any other version than
# HTTP/1.0, HTTP/1.1 and HTTP/2.0 lets the post_action of such requests
# through, and still denies the one of an HTTP/0.9 request.

###############################################################################

use warnings;
use strict;

use Test::More;
use Socket qw/ CRLF /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP2;

use IO::Select;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy rewrite/);

my $h2 = $t->has_module('http_v2') && $t->has_version('1.25.1');

my $h2_server = $h2 ? <<'EOF' : '';
    server {
        listen       127.0.0.1:8082;
        http2 on;
        server_name  localhost;

        location /go {
            post_action @click;
            return 302 http://example.com/;
        }

        location /proxied {
            modsecurity off;
            post_action @click;
            proxy_pass http://127.0.0.1:8081;
        }

        location @click {
            proxy_pass http://127.0.0.1:8081;
        }
    }
EOF

$t->write_file_expand('nginx.conf', <<"EOF");

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    modsecurity on;
    modsecurity_rules '
        SecRuleEngine On
        SecRule REQUEST_PROTOCOL "!\@within HTTP/1.0 HTTP/1.1 HTTP/2.0" "id:1,phase:1,deny,status:403,log"
        SecRule ARGS_GET:m "\@beginsWith deny10" "id:2,phase:1,deny,status:403,log,chain"
            SecRule REQUEST_PROTOCOL "\@streq HTTP/1.0" "t:none"
        SecRule ARGS_GET:m "\@beginsWith deny11" "id:4,phase:1,deny,status:403,log,chain"
            SecRule REQUEST_PROTOCOL "\@streq HTTP/1.1" "t:none"
        SecRule ARGS_GET:m "\@beginsWith allow2" "id:3,phase:1,deny,status:403,log,chain"
            SecRule REQUEST_PROTOCOL "!\@streq HTTP/2.0" "t:none"
    ';

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location /go {
            post_action \@click;
            return 302 http://example.com/;
        }

        # the first location passes the request to an upstream that
        # answers with HTTP/1.1, and does not inspect it

        location /proxied {
            modsecurity off;
            post_action \@click;
            proxy_pass http://127.0.0.1:8081;
        }

        location \@click {
            proxy_pass http://127.0.0.1:8081;
        }
    }

$h2_server
}

EOF

$t->run_daemon(\&backend, $t->testdir() . '/backend.log');
$t->run()->waitforsocket('127.0.0.1:' . port(8081))
	or die "backend did not start";

$t->plan(9);

###############################################################################

like(http('GET /go?m=v11 HTTP/1.1' . CRLF . 'Host: localhost' . CRLF
	. 'Connection: close' . CRLF . CRLF), qr/^HTTP\/1\.1 302 /,
	'HTTP/1.1: redirected');
http('GET /go?m=v10 HTTP/1.0' . CRLF . 'Host: localhost' . CRLF . CRLF);

# nginx keeps the spaces after the version in r->http_protocol

http('GET /go?m=v11sp HTTP/1.1  ' . CRLF . 'Host: localhost' . CRLF
	. 'Connection: close' . CRLF . CRLF);

http('GET /go?m=v09' . CRLF);

# the exact version: HTTP/1.1, not HTTP/1.0, with spaces after it

http('GET /go?m=deny11sp HTTP/1.1  ' . CRLF . 'Host: localhost' . CRLF
	. 'Connection: close' . CRLF . CRLF);

# an HTTP/1.0 request after a proxied first location: the post_action pass
# sees HTTP/1.0, not the HTTP/1.1 of the upstream's response

http('GET /proxied?m=deny10 HTTP/1.0' . CRLF . 'Host: localhost' . CRLF . CRLF);

if ($h2) {
	my $s = Test::Nginx::HTTP2->new(port(8082));
	my $sid = $s->new_stream({ path => '/go?m=h2' });
	$s->read(all => [{ sid => $sid, fin => 1 }]);

	$s = Test::Nginx::HTTP2->new(port(8082));
	$sid = $s->new_stream({ path => '/proxied?m=allow2' });
	$s->read(all => [{ sid => $sid, fin => 1 }]);
	select undef, undef, undef, 0.3;
}

$t->stop();

my $log = $t->read_file('backend.log');
my @n;

like($log, qr/m=v11 /, 'post_action, HTTP/1.1: proxied');
like($log, qr/m=v10 /, 'post_action, HTTP/1.0: proxied');
like($log, qr/m=v11sp /, 'post_action, HTTP/1.1 with spaces: proxied');

SKIP: {
skip 'no HTTP/2', 2 unless $h2;

like($log, qr/m=h2 /, 'post_action, HTTP/2: proxied');

# once by the first location, once by the post_action

@n = $log =~ /m=allow2 /g;
is(scalar @n, 2, 'post_action after a proxied location, HTTP/2: proxied');

}

# an HTTP/0.9 request is seen as such and denied, in the post_action pass
# too (there is no first pass of the connector: the location returns)

unlike($log, qr/m=v09/, 'post_action, HTTP/0.9: not proxied');
unlike($log, qr/m=deny11sp/,
	'post_action, HTTP/1.1 with spaces: seen as HTTP/1.1');

# only by the first location

@n = $log =~ /m=deny10 /g;
is(scalar @n, 1, 'post_action after a proxied location, HTTP/1.0: denied');

###############################################################################

# logs the request it gets

sub backend {
	my ($logfile) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalHost => '127.0.0.1:' . port(8081),
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	while (my $client = $server->accept()) {
		$client->autoflush(1);

		my $req = '';
		my $sel = IO::Select->new($client);

		while ($req !~ /\x0d\x0a\x0d\x0a/ && $sel->can_read(1)) {
			last unless sysread($client, my $buf, 65536);
			$req .= $buf;
		}

		$req =~ s/\r//g;

		open my $fh, '>>', $logfile or die "Can't open $logfile: $!\n";
		print $fh "$req\n";
		close $fh;

		print $client "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nok";
		close $client;
	}
}

###############################################################################

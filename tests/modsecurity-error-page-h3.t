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


# Tests for ModSecurity-nginx connector (error_page and post_action, HTTP/3).
#
# When a phase 3 intervention has replaced a response, and an error_page or a
# post_action serves the request again, nginx ends the request as one with a
# failed connection.  Over HTTP/3 it then resets the stream, and the client
# does not get the end of the page.

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP3;

use IO::Socket::INET;
use Socket qw/ CRLF /;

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

        modsecurity on;
        modsecurity_rules '
            SecRuleEngine On
            SecRule ARGS:deny "@streq 1" "id:1,phase:1,deny,status:403"
            SecRule ARGS:deny "@streq 3" "id:2,phase:3,deny,status:403"
            SecRule ARGS:redirect "@streq 3" "id:3,phase:3,redirect:/to"
        ';

        location / {
        }

        location /page {
            error_page 403 /403.html;
        }

        location /named {
            proxy_pass http://127.0.0.1:8081;
            error_page 403 @named;
        }

        location @named {
            modsecurity off;
            proxy_pass http://127.0.0.1:8081;
        }

        location /named-again {
            error_page 403 @again;
        }

        location @again {
            proxy_pass http://127.0.0.1:8081;
        }

        location /proxied {
            proxy_pass http://127.0.0.1:8081;
            error_page 403 /backend/page;
        }

        location /post {
            post_action /action;
        }

        location /backend/ {
            proxy_pass http://127.0.0.1:8081;
        }

        location /action {
            proxy_pass http://127.0.0.1:8081;
        }

        location /cut {
            proxy_pass http://127.0.0.1:8081;
            error_page 403 /cut-page;
        }

        location /cut-page {
            proxy_pass http://127.0.0.1:8082;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        location / {
            return 200 BACKEND;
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

$t->write_file($_, 'SEE-THIS') for qw/ index.html page named-again post /;
$t->write_file('403.html', 'PAGE');

$t->run_daemon(\&http_daemon, port(8082));
$t->run()->plan(11);

$t->waitforsocket('127.0.0.1:' . port(8082));

###############################################################################

my $s = Test::Nginx::HTTP3->new();

is(h3('/page'), '200 SEE-THIS end', 'no intervention');
is(h3('/page?deny=1'), '403 PAGE end', 'phase 1, error_page');
is(h3('/?deny=3'), '403 nginx end', 'phase 3, no error_page');

is(h3('/page?deny=3'), '403 PAGE end', 'error_page');
is(h3('/page?deny=3', method => 'HEAD'), '403  end', 'error_page, HEAD');
is(h3('/named?deny=3'), '403 BACKEND end', 'error_page to a named location');
is(h3('/named-again?deny=3'), '403 nginx end',
	'error_page to a named location, ended again');
is(h3('/proxied?deny=3'), '403 BACKEND end', 'proxied, error_page');

is(h3('/post?deny=3'), '403 nginx end', 'post_action');
is(h3('/post?redirect=3'), '302 nginx end', 'post_action, redirect');

# a page that is not whole does not become a complete response: what was sent
# of it before the reset may get lost

like(h3('/cut?deny=3'), qr/^403 .* reset$/, 'error_page cut short');

###############################################################################

# the status, the body (the one of nginx is just "nginx"), and how the stream
# has ended

sub h3 {
	my ($path, %extra) = @_;

	my $sid = $s->new_stream({ path => $path, %extra });
	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }], wait => 1);
	$frames = [grep { defined $_->{sid} && $_->{sid} == $sid } @$frames];

	my ($headers) = grep { $_->{type} eq 'HEADERS' } @$frames;
	my $body = join '', map { $_->{data} }
		grep { $_->{type} eq 'DATA' } @$frames;
	$body = 'nginx' if $body =~ /<center>nginx/;

	my $end = (grep { $_->{type} eq 'RESET_STREAM' } @$frames) ? 'reset'
		: (grep { $_->{flags} } @$frames) ? 'end' : 'open';

	return join ' ', $headers ? $headers->{headers}{':status'} : 'none',
		$body, $end;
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

		print $client 'HTTP/1.1 200 OK' . CRLF
			. 'Content-Length: 100' . CRLF
			. 'Connection: close' . CRLF . CRLF . 'CUT';
		close $client;
	}
}

###############################################################################

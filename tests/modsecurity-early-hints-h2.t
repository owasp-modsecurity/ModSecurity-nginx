#!/usr/bin/perl

# Tests for ModSecurity and 103 Early Hints responses of a proxied server
# (HTTP/2).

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
        http2 on;
        server_name  localhost;

        early_hints 1;

        modsecurity_rules '
            SecRuleEngine On
            SecRule RESPONSE_HEADERS:X-Internal-Token "@rx ." "id:1,phase:3,deny,status:403,log"
        ';

        location / {
            modsecurity on;
            proxy_pass http://127.0.0.1:8081;
            proxy_http_version 1.1;
        }

        location /pass/ {
            modsecurity on;
            modsecurity_early_hints pass;
            proxy_pass http://127.0.0.1:8081;
            proxy_http_version 1.1;
        }

        location /modsecurity-off/ {
            modsecurity off;
            proxy_pass http://127.0.0.1:8081;
            proxy_http_version 1.1;
        }
    }
}
EOF

$t->run_daemon(\&http_daemon);
$t->try_run('no early_hints')->plan(5);
$t->waitforsocket('127.0.0.1:' . port(8081));

###############################################################################

my @h = headers('/in-early-hints');
is(scalar(grep { $_->{':status'} eq '103' } @h), 0, 'drop: no early hints');
is($h[-1]->{':status'}, '200', 'drop: final response');

@h = headers('/pass/in-early-hints');
is($h[0]->{':status'}, '103', 'pass: early hints forwarded');
is($h[0]->{'x-internal-token'}, 's3cr3t-token',
	'pass: early hints uninspected');

@h = headers('/modsecurity-off/in-early-hints');
is($h[0]->{':status'}, '103', 'modsecurity off: early hints');

###############################################################################

sub headers {
	my ($path) = @_;

	my $s = Test::Nginx::HTTP2->new();
	my $sid = $s->new_stream({ path => $path });
	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);

	return map { $_->{headers} } grep { $_->{type} eq 'HEADERS' } @$frames;
}

sub http_daemon {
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

		my $headers = '';

		while (<$client>) {
			$headers .= $_;
			last if (/^\x0d?\x0a?$/);
		}

		my $CRLF = "\x0d\x0a";

		print $client "HTTP/1.1 103 Early Hints" . $CRLF
			. "Link: </style.css>; rel=preload; as=style" . $CRLF
			. "X-Internal-Token: s3cr3t-token" . $CRLF . $CRLF
			. "HTTP/1.1 200 OK" . $CRLF
			. "Content-Type: text/html" . $CRLF
			. "Connection: close" . $CRLF . $CRLF
			. "TEST-OK-IF-YOU-SEE-THIS";

		close $client;
	}
}

###############################################################################

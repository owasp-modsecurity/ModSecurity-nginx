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


# Tests for ModSecurity-nginx connector (phase 3 intervention answered with
# an error_page that is not sent at once, HTTP/3).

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

my $t = Test::Nginx->new()->has(qw/http http_v3 proxy cache rewrite cryptx/)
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

    proxy_cache_path %%TESTDIR%%/cache keys_zone=one:1m;

    server {
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
        server_name  localhost;

        modsecurity on;
        modsecurity_rules '
            SecRuleEngine On
            SecRule ARGS:what "@streq deny" "id:1,phase:3,deny,log,status:403"
            SecRule ARGS:what "@streq redirect" "id:2,phase:3,log,status:302,redirect:http://www.example.com/blocked"
        ';

        error_page 403 302 /proxied;

        location / {
        }

        location /cached {
            proxy_pass http://127.0.0.1:8081/file.html;
            proxy_cache one;
            proxy_cache_key cached;
            proxy_cache_valid 200 1h;
        }

        location = /proxied {
            internal;
            proxy_pass http://127.0.0.1:8081/errpage;
        }

        location /named/ {
            alias %%TESTDIR%%/;
            error_page 403 @named;
        }

        location @named {
            modsecurity off;
            rewrite ^ /errpage break;
            proxy_pass http://127.0.0.1:8081;
        }

        location /slow/ {
            alias %%TESTDIR%%/;
            error_page 403 /limited;
        }

        location = /limited {
            internal;
            alias %%TESTDIR%%/bigpage;
            limit_rate 64k;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        location / {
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

$t->write_file('file.html', 'DENIED-RESPONSE' x 100);
$t->write_file('errpage', 'ERROR-PAGE');

my $big = join '', map { sprintf "ERROR-PAGE%06d\n", $_ } (1 .. 5000);

$t->write_file('bigpage', $big);
$t->run()->plan(10);

###############################################################################

my $s = Test::Nginx::HTTP3->new();

is(h3('/cached'), '200 ' . 'DENIED-RESPONSE' x 100 . ' end', 'cached');

is(h3('/file.html?what=deny'), '403 ERROR-PAGE end', 'proxied page');
is(h3('/file.html?what=redirect'), '302 ERROR-PAGE end',
	'proxied page, redirect');
is(h3('/file.html?what=deny', method => 'HEAD'), '403  end',
	'proxied page, HEAD');
is(h3('/cached?what=deny'), '403 ERROR-PAGE end',
	'proxied page, cached response');
is(h3('/named/file.html?what=deny'), '403 ERROR-PAGE end', 'named location');

my $r = h3('/slow/file.html?what=deny');
like($r, qr/^403 .* end$/s, 'large page - complete');
is(length($r), length("403 $big end"), 'large page - length');
ok($r eq "403 $big end", 'large page - content');

# the connection still works

is(h3('/errpage'), '200 ERROR-PAGE end', 'next request');

###############################################################################

# the status, the body, and how the stream has ended

sub h3 {
	my ($path, %extra) = @_;

	my $sid = $s->new_stream({ path => $path, %extra });
	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);
	$frames = [grep { defined $_->{sid} && $_->{sid} == $sid } @$frames];

	my ($headers) = grep { $_->{type} eq 'HEADERS' } @$frames;
	my $status = $headers ? $headers->{headers}{':status'} : 'none';
	my $body = join '', map { $_->{data} }
		grep { $_->{type} eq 'DATA' } @$frames;

	my $end = (grep { $_->{type} eq 'RESET_STREAM' } @$frames) ? 'reset'
		: (grep { $_->{flags} } @$frames) ? 'end' : 'open';

	return "$status $body $end";
}

###############################################################################

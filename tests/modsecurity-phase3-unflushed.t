#!/usr/bin/perl

# Tests for ModSecurity-nginx connector (phase 3 intervention while the error
# page cannot be flushed at once: the denied response body must not follow it).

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

my $t = Test::Nginx->new()->has(qw/http http_v2/);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        listen       127.0.0.1:8081 http2;
        server_name  localhost;

        modsecurity on;
        modsecurity_rules '
            SecRuleEngine On
            SecRule ARGS "@streq block403" "id:1,phase:3,deny,log,status:403"
        ';

        location / {
        }

        location /limit_rate/ {
            alias %%TESTDIR%%/;
            limit_rate 100;
        }
    }
}
EOF

$t->write_file("phase3", "should be blocked before this.");
$t->run();
$t->plan(8);

###############################################################################

my ($uri, $window, $s, $sid, $frames, $frame, $data);

for $uri ('/phase3', '/limit_rate/phase3') {
	$data = http_get("$uri?what=block403");
	like($data, qr/^HTTP.*403/, "block 403 - $uri");
	unlike($data, qr/should be blocked/, "no body - $uri");
}

for $window (65535, 0) {
	$s = Test::Nginx::HTTP2->new(port(8081));
	$s->h2_settings(0, 0x4 => $window);
	$sid = $s->new_stream({ path => '/phase3?what=block403' });
	$frames = $s->read(all => [{ sid => $sid, fin => 0x4 }]);
	($frame) = grep { $_->{type} eq "HEADERS" } @$frames;
	is($frame->{headers}->{':status'}, 403, "block 403 - window $window");

	$s->h2_window(65535, $sid);
	push @$frames, @{$s->read(all => [{ sid => $sid, fin => 1 }], wait => 1)};
	$data = join '', map { $_->{data} } grep { $_->{type} eq "DATA" } @$frames;
	unlike($data, qr/should be blocked/, "no body - window $window");
}

###############################################################################

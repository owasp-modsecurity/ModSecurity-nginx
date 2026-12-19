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


# Tests for ModSecurity-nginx connector (response data after the last
# buffer): without If-Match, the phase 4 rule denies the responses that
# modsecurity-response-body-after-last-buf.t replaces with a 412 page.  Each
# denial comes after the response header has been sent, and nginx logs
# "header already sent" at alert level, so the alerts check of this file is
# a TODO; the other file keeps it.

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

my $t = Test::Nginx->new()->has(qw/http http_v2 proxy cache autoindex/);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    proxy_cache_path %%TESTDIR%%/cache keys_zone=one:1m;

    log_format cache '$request_uri $upstream_cache_status';

    server {
        listen       127.0.0.1:8080;
        listen       127.0.0.1:8081 http2;
        server_name  localhost;

        modsecurity on;
        modsecurity_rules '
            SecRuleEngine On
            SecResponseBodyAccess On
            SecRule RESPONSE_BODY "@contains SECRET" "id:1,phase:4,deny,log,status:403"
        ';

        location / {
        }

        location /files/ {
            autoindex on;
        }

        location /app/ {
            proxy_pass http://127.0.0.1:8082;
            proxy_cache one;
            proxy_cache_valid 200 1h;
            access_log %%TESTDIR%%/cache.log cache;
        }
    }

    server {
        listen       127.0.0.1:8082;
        server_name  localhost;

        location / {
            default_type text/html;
            return 200 "The page of the application, SECRET";
        }
    }
}
EOF

$t->write_file('report.html', "A static file, SECRET\n");

mkdir($t->testdir() . '/files');
$t->write_file('files/SECRET.sql', '');

$t->run()->plan(4);

# every phase 4 denial after the header leaves a "header already sent" alert

$t->todo_alerts();

###############################################################################

my ($status, $data);

# fill the cache, so that the request for /app/ below is a cache hit

http_get('/app/');

for my $path ('/report.html', '/files/', '/app/') {
	($status, $data) = h2_get($path, 0);
	ok($status == 200 && $data eq '', "$path: denied in phase 4");
}

like($t->read_file('cache.log'), qr!^/app/ MISS\n/app/ HIT$!m,
	'/app/: cache hit');

###############################################################################

# GET over HTTP/2, with $window as SETTINGS_INITIAL_WINDOW_SIZE; the stream
# window is opened once the response header has been read.  Returns the
# status and the body that arrived before END_STREAM or RST_STREAM.

sub h2_get {
	my ($path, $window) = @_;

	my $s = Test::Nginx::HTTP2->new(port(8081));
	$s->h2_settings(0, 0x4 => $window);

	my $sid = $s->new_stream({ headers => [
		{ name => ':method', value => 'GET', mode => 0 },
		{ name => ':scheme', value => 'http', mode => 0 },
		{ name => ':path', value => $path, mode => 1 },
		{ name => ':authority', value => 'localhost', mode => 1 }]});
	my $frames = $s->read(all => [{ sid => $sid, fin => 0x4 }]);

	$s->h2_window(65535, $sid);

	until (grep { $_->{sid} == $sid
		&& ($_->{type} eq 'RST_STREAM'
			|| ($_->{type} eq 'DATA' && $_->{flags} & 0x1)) } @$frames)
	{
		my $got = $s->read(all => [{ sid => $sid, fin => 1 }], wait => 2);
		last unless @$got;
		push @$frames, @$got;
	}

	my ($frame) = grep { $_->{type} eq "HEADERS" } @$frames;
	my $status = $frame ? $frame->{headers}->{':status'} : 0;

	my $data = join '', map { $_->{data} }
		grep { $_->{type} eq "DATA" && $_->{sid} == $sid } @$frames;

	return ($status, $data);
}

###############################################################################

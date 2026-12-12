#!/usr/bin/perl

# Tests for the configuration-time warning about "early_hints" together with
# "modsecurity on": "modsecurity_early_hints" at the http{} level, which is
# never merged itself, silences it in every server and location.

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy/);

# without "modsecurity_early_hints drop" at the http{} level, each location
# below that proxies would match the warning (logged once per configuration,
# for the first match); the proxied port is never connected to

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    modsecurity_early_hints drop;

    server {
        listen       127.0.0.1:8080;
        server_name  location-level;

        early_hints 1;

        location /eh/ {
            modsecurity on;
            proxy_pass http://127.0.0.1:8081;
        }
    }

    server {
        listen       127.0.0.1:8080;
        server_name  server-level;

        early_hints 1;
        modsecurity on;

        location /eh/ {
            proxy_pass http://127.0.0.1:8081;
        }

        location /nested/ {
            location /nested/eh/ {
                proxy_pass http://127.0.0.1:8081;
            }
        }
    }
}

EOF

$t->try_run('no early_hints')->plan(1);

###############################################################################

my @warnings = grep { /\[warn\].*"early_hints" has no effect/ }
	split /\n/, $t->read_file('error.log');

is(scalar @warnings, 0, 'no warning with the http{} level setting');

###############################################################################

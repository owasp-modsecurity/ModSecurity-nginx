#!/usr/bin/perl

# Tests for the configuration-time warning about "early_hints" together with
# "modsecurity on", where 103 responses are dropped by default.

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

my $t = Test::Nginx->new()->has(qw/http/);

# the servers and locations that must not warn come first, and a second
# match follows the first one: the warning names only the first match; the
# server{} level itself never matches (it proxies nothing), not even with
# "early_hints" and "modsecurity on" both at that level

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  no-early-hints;

        modsecurity on;

        location / {
            return 204;
        }
    }

    server {
        listen       127.0.0.1:8080;
        server_name  quiet;

        early_hints 1;

        location /modsecurity-off/ {
            return 204;
        }

        location /pass/ {
            modsecurity on;
            modsecurity_early_hints pass;
            return 204;
        }

        location /explicit-drop/ {
            modsecurity on;
            modsecurity_early_hints drop;
            return 204;
        }
    }

    server {
        listen       127.0.0.1:8080;
        server_name  explicit-server;

        early_hints 1;
        modsecurity on;
        modsecurity_early_hints drop;

        location /inherited-drop/ {
            location /inherited-drop/nested/ {
                return 204;
            }
        }
    }

    server {
        listen       127.0.0.1:8080;
        server_name  server-level;

        early_hints 1;
        modsecurity on;

        location /server-level/ {
            modsecurity off;
            return 204;
        }
    }

    server {
        listen       127.0.0.1:8080;
        server_name  default-drop;

        early_hints 1;

        location /default-drop/ {
            modsecurity on;
            return 204;
        }

        location /default-drop-second/ {
            modsecurity on;
            return 204;
        }
    }
}

EOF

$t->try_run('no early_hints')->plan(4);

###############################################################################

# on Windows each worker process reads the configuration again, so every
# configuration-time message, nginx's own included, is logged once more by
# each worker: count only the messages of the first process that logged one,
# without the time stamp and the pid

my @lines = map { /\[warn\] (\d+)#\d+: (.*)$/ ? [$1, $2] : () }
	grep { /\[warn\].*"early_hints" has no effect/ }
	split /\n/, $t->read_file('error.log');
my @warnings = map { $_->[1] } grep { $_->[0] == $lines[0][0] } @lines;

is(scalar @warnings, 1, 'one warning');
like($warnings[0] // '', qr/location "\/default-drop\/"/,
	'first location with the default drop');

# the line of "server {" just before "server_name  default-drop"

my @conf = split /\n/, $t->read_file('nginx.conf');
my ($line) = grep { $conf[$_] =~ /server_name\s+default-drop;/ } 0 .. $#conf;
$line-- while $line > 0 && $conf[$line] !~ /^\s*server\s*\{/;
$line++;

like($warnings[0] // '', qr/server at \S*nginx\.conf:$line /,
	'server position');
unlike($warnings[0] // '', qr/second|nested/, 'no later match');

###############################################################################

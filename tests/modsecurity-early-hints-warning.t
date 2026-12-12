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

my $t = Test::Nginx->new()->has(qw/http proxy/);

# the servers and locations that must not warn come first, and a second
# match follows the first one: the warning names only the first match; a
# location without a content handler (a container of nested locations,
# "return") and the server{} level itself never match, as they send no 103,
# and neither does a location whose "early_hints" values are all constant
# "0" or ""; the first match has a constant value that is not, and the
# second configuration below has one with a variable; the proxied port is
# never connected to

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
            proxy_pass http://127.0.0.1:8081;
        }

        location /explicit-drop/ {
            modsecurity on;
            modsecurity_early_hints drop;
            proxy_pass http://127.0.0.1:8081;
        }

        location /eh-zero/ {
            modsecurity on;
            early_hints 0;
            proxy_pass http://127.0.0.1:8081;
        }

        location /eh-empty/ {
            modsecurity on;
            early_hints "" 0;
            proxy_pass http://127.0.0.1:8081;
        }
    }

    server {
        listen       127.0.0.1:8080;
        server_name  no-handler;

        early_hints 1;
        modsecurity on;

        location /container/ {
            location /container/v1/ {
                modsecurity_early_hints pass;
                proxy_pass http://127.0.0.1:8081;
            }
        }

        location /return/ {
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
                proxy_pass http://127.0.0.1:8081;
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
            proxy_pass http://127.0.0.1:8081;
        }
    }

    server {
        listen       127.0.0.1:8080;
        server_name  default-drop;

        early_hints 1;

        location /default-drop/ {
            modsecurity on;
            early_hints 0 01;
            proxy_pass http://127.0.0.1:8081;
        }

        location /default-drop-second/ {
            modsecurity on;
            proxy_pass http://127.0.0.1:8081;
        }
    }
}

EOF

$t->try_run('no early_hints')->plan(6);

###############################################################################

# on Windows each worker process reads the configuration again, so every
# configuration-time message, nginx's own included, is logged once more by
# each worker: count only the messages of the first process that logged one,
# without the time stamp and the pid

sub eh_warnings {
	my ($log) = @_;

	my @lines = map { /\[warn\] (\d+)#\d+: (.*)$/ ? [$1, $2] : () }
		grep { /\[warn\].*"early_hints" has no effect/ }
		split /\n/, $log;

	return map { $_->[1] } grep { $_->[0] == $lines[0][0] } @lines;
}

my @warnings = eh_warnings($t->read_file('error.log'));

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

# a value with variables is not evaluated: the location warns; only the
# messages logged after the restart count

$t->stop();

my $offset = length $t->read_file('error.log');

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location /variable/ {
            modsecurity on;
            early_hints 0 $arg_hints;
            proxy_pass http://127.0.0.1:8081;
        }
    }
}

EOF

$t->run();

@warnings = eh_warnings(substr($t->read_file('error.log'), $offset));

is(scalar @warnings, 1, 'one warning, early_hints with a variable');
like($warnings[0] // '', qr/location "\/variable\/"/,
	'location with a variable');

###############################################################################

#!/usr/bin/perl

# Tests for ModSecurity-nginx connector (modsecurity_transaction_id keeps
# the numbered regex captures of the request).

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

my $t = Test::Nginx->new()->has(qw/http proxy map rewrite/);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    # the request id of the client if it looks like one, a new one if not

    map $http_x_request_id $id_group {
        "~^([\w.-]{8,64})$"  $1;
        default              $request_id;
    }

    map $http_x_request_id $id_named {
        "~^(?<tid>[\w.-]{8,64})$"  $tid;
        default                    $request_id;
    }

    map $http_x_request_id $id_nogroup {
        "~^[\w.-]{8,64}$"  $http_x_request_id;
        default            $request_id;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost "~^(\w+)\.example\.net$";

        modsecurity on;
        modsecurity_rules '
            SecRuleEngine On
            SecRule ARGS "@streq block403" "id:1,phase:1,log,deny,status:403"
        ';

        location ~ ^/group/(\w+)$ {
            modsecurity_transaction_id $id_group;
            proxy_set_header X-Request-ID $id_group;
            proxy_pass http://127.0.0.1:8081/$1;
        }

        location ~ ^/named/(\w+)$ {
            modsecurity_transaction_id $id_named;
            proxy_set_header X-Cap $tid;
            proxy_pass http://127.0.0.1:8081/$1;
        }

        location ~ ^/nogroup/(\w+)$ {
            modsecurity_transaction_id $id_nogroup;
            proxy_pass http://127.0.0.1:8081/$1;
        }

        location ~ ^/own/(\w+)$ {
            modsecurity_transaction_id "tid-$1";
            proxy_pass http://127.0.0.1:8081/$1;
        }

        # a $1 after a map in the id; the map's regex (with a group) runs
        # on a header that does not match it (an empty one is not tried)

        location ~ ^/mix/(\w+)$ {
            modsecurity_transaction_id "$id_group-$1";
            proxy_pass http://127.0.0.1:8081/$1;
        }

        location ~ ^/plain/(\w+)$ {
            modsecurity_transaction_id "plain-$request_id";
            proxy_pass http://127.0.0.1:8081/$1;
        }

        # the regex locations with groups were tried, none matched: the
        # request has a capture vector, but no captures

        location /prefix/ {
            modsecurity_transaction_id $id_group;
            proxy_set_header X-Cap $1;
            proxy_pass http://127.0.0.1:8081;
        }

        # "^~" skips the regex locations: the request has no captures

        location ^~ /nocap/ {
            modsecurity_transaction_id $id_group;
            proxy_set_header X-Cap $1;
            proxy_pass http://127.0.0.1:8081;
        }

        # captures of the server_name regex and of an "if" regex

        location /sn/ {
            modsecurity_transaction_id $id_group;
            proxy_set_header X-Cap $1;
            proxy_pass http://127.0.0.1:8081;
        }

        location /if/ {
            modsecurity_transaction_id $id_group;
            proxy_set_header X-Cap $1;

            if ($uri ~ "^/if/(\w+)$") {
                proxy_pass http://127.0.0.1:8081;
            }
        }
    }

    # the backend answers with the URI and the request id it got

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        location / {
            return 200 "uri=$request_uri id=$http_x_request_id cap=$http_x_cap\n";
        }
    }
}
EOF

$t->run()->plan(17);

###############################################################################

my $id = 'abcd.efgh-1234';

# a map with a capture group in the id; the location's $1 is "about"

like(get('/group/about', $id), qr!^uri=/about id=\Q$id\E !m,
	'map with a capture group');

# the map does not match: no captures change, with or without the fix

like(get('/group/about'), qr!^uri=/about id=\w+ !m,
	'map with a capture group, no header');

# the named capture of the map is a variable and stays available

like(get('/named/about', $id), qr!^uri=/about id=\S* cap=\Q$id\E$!m,
	'map with a named group');
like(get('/nogroup/about', $id), qr!^uri=/about !m, 'map without a group');

# an id made of the location's own capture

like(get('/own/about', $id), qr!^uri=/about !m, 'location capture in the id');
like(get('/own/about?a=block403', $id), qr/^HTTP\S+ 403 /, 'own: blocked');

# a $1 after a map in the id: the map's capture if it matched, the
# location's if not, as in nginx itself

like(get('/mix/about?a=block403', $id), qr/^HTTP\S+ 403 /,
	'map and $1 in the id: blocked');
like(get('/mix/about?a=block403', 'bad!id'), qr/^HTTP\S+ 403 /,
	'map and $1 in the id, map not matching: blocked');
like(get('/mix/about', 'bad!id'), qr!^uri=/about !m,
	'map and $1 in the id, map not matching');

# an id without a regex, and a location without captures

like(get('/plain/about', $id), qr!^uri=/about !m, 'id without a regex');
like(get('/prefix/about', $id), qr!^uri=/prefix/about .* cap=$!m,
	'location without captures');
like(get('/prefix/about?a=block403', $id), qr/^HTTP\S+ 403 /,
	'prefix: blocked');

# no captures before the id: the map's capture is not left in $1

like(get('/nocap/about', $id), qr!^uri=/nocap/about .* cap=$!m,
	'no captures before the id');

like(get('/sn/x', $id, 'www.example.net'), qr!^uri=/sn/x .* cap=www$!m,
	'server_name capture');
like(get('/if/about', $id), qr!^uri=/if/about .* cap=about$!m,
	'if capture');

$t->stop();

my $log = $t->read_file('error.log');

like($log, qr/unique_id "tid-about".*unique_id "\Q$id\E"/s,
	'transaction ids in the log');
like($log, qr/unique_id "\Q$id-$id\E".*unique_id "[0-9a-f]{32}-about"/s,
	'transaction ids with a map and $1 in the log');

###############################################################################

sub get {
	my ($uri, $id, $host) = @_;

	$host = 'localhost' unless defined $host;

	return http(<<EOF . ($id ? "X-Request-ID: $id\n" : '') . "\n");
GET $uri HTTP/1.0
Host: $host
EOF
}

###############################################################################

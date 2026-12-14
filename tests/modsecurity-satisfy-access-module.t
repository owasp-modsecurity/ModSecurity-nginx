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


# Tests for ModSecurity module ("satisfy any" with an access module whose
# handler runs before the connector's).
#
# The test access module, tests/modules/access, admits every request in a
# location with "modsecurity_test_access on".  Loaded with "load_module", its
# access phase handler runs before the connector's, so under "satisfy any"
# it ends the access phase before ModSecurity has seen the request; the
# request phases must then run in the precontent phase.  The module is
# looked for next to the nginx binary (objs/ after "make modules"), or at
# TEST_NGINX_ACCESS_MODULE; the tests are skipped without it.

###############################################################################

use warnings;
use strict;

use Test::More;
use File::Spec;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $module = $ENV{TEST_NGINX_ACCESS_MODULE};

if (!defined $module) {
	($module = $Test::Nginx::NGINX) =~ s![^/\\]*$!!;
	$module .= 'ngx_http_modsecurity_test_access_module.so';
}

# nginx takes a relative load_module path from its prefix, the test
# directory

$module = File::Spec->rel2abs($module);
$module =~ s!\\!/!g;

plan(skip_all => "no test access module ($module)") unless -f $module;

my $t = Test::Nginx->new()->has(qw/http limit_req auth_request/);

$t->write_file_expand('nginx.conf', <<"EOF");

load_module $module;

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    limit_req_zone \$binary_remote_addr zone=one:1m rate=1r/m;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        modsecurity on;
        modsecurity_rules '
            SecRuleEngine On
            SecRequestBodyAccess On
            SecRule ARGS "\@streq attack1" "id:11,phase:1,deny,status:403,log"
            SecRule ARGS "\@streq attack2" "id:12,phase:2,deny,status:403,log"
            SecRule ARGS:a "\@streq countme" "id:13,phase:1,pass,log"
        ';

        satisfy any;
        modsecurity_test_access on;

        location /any {
        }

        location /all {
            satisfy all;
        }

        location /noaccess {
            modsecurity_test_access off;
            allow all;
        }

        location /limited {
            limit_req zone=one nodelay;
            limit_req_status 503;
        }

        location /tried {
            try_files \$uri /any;
        }

        # the auth_request subrequest has the URI and the arguments of the
        # main request: rule 13 logs once per inspected request

        location /sub {
            modsecurity_test_access off;
            auth_request /auth;
        }

        location = /auth {
            modsecurity_test_access off;
        }
    }
}
EOF

$t->write_file('any', 'served');
$t->write_file('all', 'served');
$t->write_file('noaccess', 'served');
$t->write_file('limited', 'served');
$t->write_file('sub', 'served');
$t->write_file('auth', 'auth');
$t->run();
$t->plan(18);

###############################################################################

# Request headers phase: the test access module admitted the client before
# the connector's access phase handler ran

like(http_get('/any?a=attack1'), qr/^HTTP.*403/, 'phase 1 deny');
like(http_get('/any?a=nothing'), qr/^HTTP.*200.*served$/s, 'phase 1 allow');

# Request body phase, in one buffer and in two (the precontent handler is
# resumed from the request body post handler)

like(http_get('/any?a=attack2'), qr/^HTTP.*403/, 'phase 2 deny, args');
like(http_post('/any', 'a=attack2'), qr/^HTTP.*403/, 'phase 2 deny, body');
like(http_post_split('/any', 'a=atta', 'ck2'), qr/^HTTP.*403/,
	'phase 2 deny, body in two buffers');
like(http_post('/any', 'a=nothing'), qr/^HTTP.*405/,
	'phase 2 allow, body');
like(http_post_split('/any', 'a=noth', 'ing'), qr/^HTTP.*405/,
	'phase 2 allow, body in two buffers');

# The same rules where the connector's access phase handler runs

like(http_get('/all?a=attack1'), qr/^HTTP.*403/, 'satisfy all, phase 1');
like(http_post('/all', 'a=attack2'), qr/^HTTP.*403/, 'satisfy all, phase 2');
like(http_get('/noaccess?a=attack1'), qr/^HTTP.*403/,
	'no test access, phase 1');
like(http_post('/noaccess', 'a=attack2'), qr/^HTTP.*403/,
	'no test access, phase 2');

# limit_req, in the preaccess phase, still runs before ModSecurity: the
# second request is limited, not inspected

like(http_get('/limited?a=attack1'), qr/^HTTP.*403/, 'limit_req, first');
like(http_get('/limited?a=attack1'), qr/^HTTP.*503/, 'limit_req, second');

# A location with try_files

like(http_get('/tried?a=attack1'), qr/^HTTP.*403/, 'try_files, deny');
like(http_get('/tried?a=nothing'), qr/^HTTP.*200.*served$/s,
	'try_files, allow');

# Subrequests are not inspected

like(http_get('/sub?a=countme'), qr/^HTTP.*200.*served$/s, 'subrequest');

# The denials are logged

$t->stop();

my $log = $t->read_file('error.log');
my @phase1 = $log =~ /\[id "11"\]/g;
my @phase2 = $log =~ /\[id "12"\]/g;
my @inspected = $log =~ /\[id "13"\]/g;

is(scalar(@phase1) . ' ' . scalar(@phase2), '5 5', 'denials logged');
is(scalar(@inspected), 1, 'subrequest not inspected');

###############################################################################

sub http_post {
	my ($uri, $body) = @_;

	return http(<<EOF . $body);
POST $uri HTTP/1.0
Host: localhost
Content-Type: application/x-www-form-urlencoded
Content-Length: @{[ length($body) ]}

EOF
}

sub http_post_split {
	my ($uri, $first, $rest) = @_;

	return http(<<EOF . $first, sleep => 0.2, body => $rest);
POST $uri HTTP/1.0
Host: localhost
Content-Type: application/x-www-form-urlencoded
Content-Length: @{[ length($first . $rest) ]}

EOF
}

###############################################################################

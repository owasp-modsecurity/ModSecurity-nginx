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


# Tests for ModSecurity-nginx connector (request protocol over HTTP/1.0 and
# HTTP/1.1).
#
# The connector turns r->http_version into the protocol version it passes
# to the library, and the rules see it as REQUEST_PROTOCOL.  A rule on one
# version must match the requests of that version, and only those.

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

        modsecurity on;

        location /http10 {
            modsecurity_rules '
                SecRuleEngine On
                SecRule REQUEST_PROTOCOL "@streq HTTP/1.0" \
                    "id:101,phase:1,deny,status:403"
            ';
        }

        location /http11 {
            modsecurity_rules '
                SecRuleEngine On
                SecRule REQUEST_PROTOCOL "@streq HTTP/1.1" \
                    "id:102,phase:1,deny,status:403"
            ';
        }
    }
}
EOF

$t->write_file('http10', 'SEE-THIS');
$t->write_file('http11', 'SEE-THIS');
$t->run()->plan(4);

###############################################################################

like(request('/http10', '1.0'), qr/^HTTP.* 403 /,
	'HTTP/1.0 request seen as HTTP/1.0');
like(request('/http10', '1.1'), qr/^HTTP.* 200 .*SEE-THIS/s,
	'HTTP/1.1 request not seen as HTTP/1.0');

like(request('/http11', '1.1'), qr/^HTTP.* 403 /,
	'HTTP/1.1 request seen as HTTP/1.1');
like(request('/http11', '1.0'), qr/^HTTP.* 200 .*SEE-THIS/s,
	'HTTP/1.0 request not seen as HTTP/1.1');

###############################################################################

sub request {
	my ($uri, $version) = @_;

	return http("GET $uri HTTP/$version\r\n"
		. "Host: localhost\r\n"
		. "Connection: close\r\n\r\n");
}

###############################################################################

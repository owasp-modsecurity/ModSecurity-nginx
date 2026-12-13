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


# Tests for ModSecurity-nginx connector (Content-Length of the response when
# a module also adds it to the header list).
#
# The test header module, tests/modules/headers, sets the response length the
# way headers-more does: it sets headers_out.content_length_n and adds a
# Content-Length entry to the header list that headers_out.content_length
# points to.  The length is submitted by its own resolver, so the walk over
# the header list must not submit that entry as well, as it does not for
# Server, Date and Last-Modified.
#
# * The rules see one Content-Length, with the value nginx sends.
# * With trailers nginx sends the response chunked and drops the length
#   after the connector ran: the rules must not see the length (the
#   resolver decides alone, as it does without the module).
# * A second Content-Length header, one headers_out.content_length does not
#   point to, is sent by nginx too and is still seen.
#
# The module is looked for next to the nginx binary (objs/ after
# "make modules"), or at TEST_NGINX_HEADERS_MODULE; the tests are skipped
# without it.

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

my $module = $ENV{TEST_NGINX_HEADERS_MODULE};

if (!defined $module) {
	($module = $Test::Nginx::NGINX) =~ s![^/\\]*$!!;
	$module .= 'ngx_http_modsecurity_test_headers_module.so';
}

# nginx takes a relative load_module path from its prefix, the test
# directory

$module = File::Spec->rel2abs($module);
$module =~ s!\\!/!g;

plan(skip_all => "no test headers module ($module)") unless -f $module;

my $t = Test::Nginx->new()->has(qw/http/);

$t->write_file_expand('nginx.conf', <<"EOF");

load_module $module;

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

        # No module: one Content-Length, the one nginx sends.
        location /plain/ {
            modsecurity_rules '
                SecRuleEngine On
                SecRule &RESPONSE_HEADERS:Content-Length "!\@eq 1" \\
                    "id:1,phase:3,deny,status:403"
                SecRule RESPONSE_HEADERS:Content-Length "!\@streq 8" \\
                    "id:2,phase:3,deny,status:403"
            ';
        }

        # The module sets the length in both places.
        location /module/ {
            modsecurity_test_content_length 8;
            modsecurity_rules '
                SecRuleEngine On
                SecRule &RESPONSE_HEADERS:Content-Length "!\@eq 1" \\
                    "id:3,phase:3,deny,status:403"
                SecRule RESPONSE_HEADERS:Content-Length "!\@streq 8" \\
                    "id:4,phase:3,deny,status:403"
            ';
        }

        # With trailers nginx sends chunked and no length.
        location /trailer/ {
            modsecurity_test_content_length 8;
            add_trailer X-Trailer value;
            modsecurity_rules '
                SecRuleEngine On
                SecRule &RESPONSE_HEADERS:Content-Length "!\@eq 0" \\
                    "id:5,phase:3,deny,status:403"
                SecRule RESPONSE_HEADERS:Transfer-Encoding "!\@streq chunked" \\
                    "id:6,phase:3,deny,status:403"
            ';
        }

        # Another Content-Length header is sent as well, and is seen.
        location /second/ {
            modsecurity_test_content_length 8;
            add_header Content-Length 8;
            modsecurity_rules '
                SecRuleEngine On
                SecRule &RESPONSE_HEADERS:Content-Length "!\@eq 2" \\
                    "id:7,phase:3,deny,status:403"
            ';
        }

        # What nginx sends, so that the tests below do not pass vacuously.
        location /wire/ {
            modsecurity_test_content_length 8;
        }

        location /wire-trailer/ {
            modsecurity_test_content_length 8;
            add_trailer X-Trailer value;
        }
    }
}

EOF

for my $dir (qw/plain module trailer second wire wire-trailer/) {
	mkdir($t->testdir() . "/$dir");
	$t->write_file("$dir/index.html", 'SEE-THIS');
}

$t->run()->plan(9);

###############################################################################

# What nginx sends

like(get11('/wire/'), qr/Content-Length: 8\x0d\x0a/, 'wire: length');
unlike(get11('/wire/'), qr/Content-Length.*Content-Length/si,
	'wire: sent once');
unlike(get11('/wire-trailer/'), qr/Content-Length/i,
	'wire: trailer has no length');
like(get11('/wire-trailer/'), qr/Transfer-Encoding: chunked/,
	'wire: trailer chunked');

# What the rules see

like(get11('/plain/'), qr/^HTTP.* 200/, 'length without the module');
like(get11('/module/'), qr/^HTTP.* 200/, 'length set by a module seen once');
like(get11('/trailer/'), qr/^HTTP.* 200/,
	'length dropped by trailers not seen');
like(get11('/second/'), qr/^HTTP.* 200/, 'second Content-Length seen');

# The rules above deny when what they check differs, so the status 200 is
# the answer, not a missing rule

like(get11('/module/'), qr/SEE-THIS/, 'response served');

###############################################################################

sub get11 {
	my ($uri) = @_;

	return http(<<EOF);
GET $uri HTTP/1.1
Host: localhost
Connection: close

EOF
}

###############################################################################

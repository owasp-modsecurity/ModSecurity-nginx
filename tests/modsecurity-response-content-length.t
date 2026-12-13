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
# * The rules see one Content-Length, with the value nginx sends: when there
#   is an entry in the list, nginx sends that one as it was written ("008"),
#   not the number.
# * With trailers nginx sends the response chunked and drops the length and
#   the entry after the connector ran: the rules must not see them.
# * On a 204 nginx drops the number but not the entry, which is sent: the
#   rules see it (HTTP/1.1 and HTTP/2).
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
use Test::Nginx::HTTP2;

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

my $t = Test::Nginx->new()->has(qw/http http_v2/);

plan(skip_all => 'no "http2" directive before nginx 1.25.1')
	unless $t->has_version('1.25.1');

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
        listen       127.0.0.1:8081;

        # "http2 on" applies to both listeners: the HTTP/2 tests use the
        # second one.
        http2 on;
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

        # The entry is sent as it was written, not as the number.
        location /zeros/ {
            modsecurity_test_content_length 008;
            modsecurity_rules '
                SecRuleEngine On
                SecRule &RESPONSE_HEADERS:Content-Length "!\@eq 1" \\
                    "id:8,phase:3,deny,status:403"
                SecRule RESPONSE_HEADERS:Content-Length "!\@streq 008" \\
                    "id:9,phase:3,deny,status:403"
            ';
        }

        # nginx drops the number of a 204, the entry is sent.
        location /nocontent/ {
            modsecurity_test_content_length 8;
            modsecurity_rules '
                SecRuleEngine On
                SecRule &RESPONSE_HEADERS:Content-Length "!\@eq 1" \\
                    "id:10,phase:3,deny,status:403"
                SecRule RESPONSE_HEADERS:Content-Length "!\@streq 8" \\
                    "id:11,phase:3,deny,status:403"
            ';
            try_files /nothing =204;
        }

        location /wire-zeros/ {
            modsecurity_test_content_length 008;
        }

        location /wire-nocontent/ {
            modsecurity_test_content_length 8;
            try_files /nothing =204;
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

for my $dir (qw/plain module trailer second zeros wire wire-trailer wire-zeros/) {
	mkdir($t->testdir() . "/$dir");
	$t->write_file("$dir/index.html", 'SEE-THIS');
}

$t->run()->plan(15);

###############################################################################

# What nginx sends

like(get11('/wire/'), qr/Content-Length: 8\x0d\x0a/, 'wire: length');
unlike(get11('/wire/'), qr/Content-Length.*Content-Length/si,
	'wire: sent once');
like(get11('/wire-zeros/'), qr/Content-Length: 008\x0d\x0a/,
	'wire: entry as written');
like(get11('/wire-nocontent/'), qr/^HTTP.* 204.*Content-Length: 8\x0d\x0a/s,
	'wire: 204 entry sent');
is(h2_headers('/wire-nocontent/')->{'content-length'}, 8,
	'wire: HTTP/2 204 entry sent');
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
like(get11('/zeros/'), qr/^HTTP.* 200/, 'entry seen as written');
like(get11('/nocontent/'), qr/^HTTP.* 204/, '204 entry seen');
is(h2_headers('/nocontent/')->{':status'}, 204, 'HTTP/2 204 entry seen');

# The rules above deny when what they check differs, so the status 200 is
# the answer, not a missing rule

like(get11('/module/'), qr/SEE-THIS/, 'response served');

###############################################################################

sub h2_headers {
	my ($path) = @_;

	my $s = Test::Nginx::HTTP2->new(port(8081));
	my $sid = $s->new_stream({ path => $path });
	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);
	my ($frame) = grep { $_->{type} eq "HEADERS" } @$frames;

	return $frame ? $frame->{headers} : {};
}

sub get11 {
	my ($uri) = @_;

	return http(<<EOF);
GET $uri HTTP/1.1
Host: localhost
Connection: close

EOF
}

###############################################################################

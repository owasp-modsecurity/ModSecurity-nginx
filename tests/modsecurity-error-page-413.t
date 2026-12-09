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

# Tests for ModSecurity-nginx connector (error_page for a 413 nginx raises on
# Content-Length, where the error page takes a further internal redirect).

###############################################################################

use warnings;
use strict;

use Test::More;
use IO::Select;
use Socket qw/ CRLF /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy/);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    modsecurity on;
    modsecurity_rules '
        SecRuleEngine On
        SecRequestBodyAccess On
    ';

    client_max_body_size 16;

    server {
        listen       127.0.0.1:8080;
        server_name  try_files;

        error_page 413 /errors/too-large;

        location / {
            try_files $uri @app;
        }

        location @app {
            proxy_pass http://127.0.0.1:%%PORT_8081%%;
        }
    }

    server {
        listen       127.0.0.1:8080;
        server_name  index;

        error_page 413 /;

        location / {
            index index.html;
        }
    }

    server {
        listen       127.0.0.1:8080;
        server_name  recursive;

        recursive_error_pages on;
        error_page 413 /index.html;

        location / {
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        modsecurity off;
        client_max_body_size 0;

        location / {
            return 200 "SEE-THIS";
        }
    }
}

EOF

$t->write_file('index.html', 'SEE-THIS');
$t->run();
$t->plan(3);

###############################################################################

# the body is sent only after the error page has been answered, so nginx
# is still discarding it (r->discard_body) when the access phase runs for
# the error page, however slow nginx is

like(http_too_large('try_files'), qr/^HTTP.*413.*SEE-THIS/s,
	'413 error page, try_files fallback');
like(http_too_large('index'), qr/^HTTP.*413.*SEE-THIS/s,
	'413 error page, index');
like(http_too_large('recursive'), qr/^HTTP.*413.*SEE-THIS/s,
	'413 error page, recursive_error_pages');

###############################################################################

sub http_too_large {
	my ($host) = @_;
	my ($reply, $buf) = ('', '');

	local $SIG{PIPE} = 'IGNORE';

	my $s = http(
		'POST /upload HTTP/1.1' . CRLF
		. "Host: $host" . CRLF
		. 'Connection: close' . CRLF
		. 'Content-Length: 17' . CRLF . CRLF,
		start => 1
	) or return undef;

	# read the error page, then send the body: without the body, nginx
	# keeps the connection open for lingering_timeout; with no error page,
	# the body is not sent, so a pass always comes from the discarding path

	my $sel = IO::Select->new($s);
	while ($reply !~ /SEE-THIS/ && $sel->can_read(5)) {
		last unless $s->sysread($buf, 4096);
		$reply .= $buf;
	}

	if ($reply !~ /SEE-THIS/) {
		$s->close();
		log_in($reply);
		return $reply;
	}

	$s->syswrite('x' x 17);

	while ($sel->can_read(5)) {
		last unless $s->sysread($buf, 4096);
		$reply .= $buf;
	}

	$s->close();

	log_in($reply);
	return $reply;
}

###############################################################################

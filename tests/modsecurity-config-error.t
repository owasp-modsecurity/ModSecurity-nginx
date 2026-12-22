#!/usr/bin/perl

# Tests for ModSecurity-nginx connector (configuration error reporting).
#
# "nginx -t" on configurations whose rules fail to load or merge.  The emerg
# line must carry libmodsecurity's message complete and NUL-terminated.
#
# The leak checks only have an effect on an ASan/LSan build with symbols for
# libmodsecurity: they fail if LeakSanitizer reports a leaked block allocated
# in msc_rules_*(), in the connector's ngx_conf_set_rules*() handlers or in
# its merge_conf().  On other builds they always pass.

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

my $t = Test::Nginx->new()->has(qw/http/)->plan(17);

$t->write_file('error.log', '');

$t->write_file('bad-rules.conf', <<'EOF');
SecRuleEngine On
SecRule REQUEST_HEADERS:User-Agent "@rx bad-ua" "id:4242,phase:1,deny,nosuchaction"
EOF

$t->write_file_expand('bad-inline.conf', <<'EOF');

%%TEST_GLOBALS%%

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:%%PORT_8080%%;
        server_name  localhost;

        location / {
            modsecurity on;
            modsecurity_rules '
                SecRuleEngine On
                SecRule ARGS "@rx attack" "id:4141,phase:1,deny,nosuchaction"
            ';
        }
    }
}

EOF

$t->write_file_expand('bad-file.conf', <<'EOF');

%%TEST_GLOBALS%%

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:%%PORT_8080%%;
        server_name  localhost;

        location / {
            modsecurity on;
            modsecurity_rules_file %%TESTDIR%%/bad-rules.conf;
        }
    }
}

EOF

$t->write_file_expand('bad-merge.conf', <<'EOF');

%%TEST_GLOBALS%%

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:%%PORT_8080%%;
        server_name  localhost;

        modsecurity on;
        modsecurity_rules '
            SecRuleEngine On
            SecRule ARGS "@rx parent" "id:7777,phase:1,deny,status:403"
        ';

        location /child {
            modsecurity_rules '
                SecRule ARGS "@rx child" "id:7777,phase:1,deny,status:403"
            ';
        }
    }
}

EOF

$t->write_file_expand('bad-phase4-mode.conf', <<'EOF');

%%TEST_GLOBALS%%

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:%%PORT_8080%%;
        server_name  localhost;

        location / {
            modsecurity on;
            modsecurity_phase4_mode on;
        }
    }
}

EOF

$t->write_file_expand('dup-phase4-mode.conf', <<'EOF');

%%TEST_GLOBALS%%

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:%%PORT_8080%%;
        server_name  localhost;

        location / {
            modsecurity on;
            modsecurity_phase4_mode off;
            modsecurity_phase4_mode off;
        }
    }
}

EOF

$t->write_file_expand('bad-phase4-log.conf', <<'EOF');

%%TEST_GLOBALS%%

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:%%PORT_8080%%;
        server_name  localhost;

        location / {
            modsecurity on;
            modsecurity_phase4_log %%TESTDIR%%/missing/events.json;
        }
    }
}

EOF

$t->write_file_expand('dup-phase4-log.conf', <<'EOF');

%%TEST_GLOBALS%%

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:%%PORT_8080%%;
        server_name  localhost;

        location / {
            modsecurity on;
            modsecurity_phase4_log off;
            modsecurity_phase4_log %%TESTDIR%%/events.json;
        }
    }
}

EOF

###############################################################################

# Run "nginx -t" on one of the configurations above, the way Test::Nginx's own
# dump_config() builds its command line, and return the exit code together with
# everything the test printed on stdout/stderr.

sub nginx_t {
	my ($t, $conf) = @_;
	my $testdir = $t->testdir();

	# No -g here: every configuration above was written with
	# write_file_expand(), so %%TEST_GLOBALS%% already put "pid" and
	# "error_log" into the file itself.
	my $command = "$Test::Nginx::NGINX -t -p $testdir/ -c $conf "
		. "-e error.log";

	my $out = qx/$command 2>&1/;

	return ($?, $out);
}

sub no_leak {
	my ($out, $name) = @_;

	unlike($out, qr/^\s+\#\d+\s0x[0-9a-f]+\sin\s
		(?:msc_rules_\w+|ngx_conf_set_rules\w*|ngx_http_modsecurity_merge_conf)\b/mx,
		$name);
}

###############################################################################

my ($rc, $out);

($rc, $out) = nginx_t($t, 'bad-inline.conf');
isnt($rc, 0, 'inline rules syntax error rejected');
like($out, qr/Rules error\..*got:\s+nosuchaction" in \S*bad-inline\.conf:\d+$/m,
	'inline rules error message intact');
no_leak($out, 'inline rules error released');

($rc, $out) = nginx_t($t, 'bad-file.conf');
isnt($rc, 0, 'rules file syntax error rejected');
like($out, qr/Rules error\..*bad-rules\.conf.*got:\s+nosuchaction" in \S*bad-file\.conf:\d+$/m,
	'rules file error message intact');
no_leak($out, 'rules file error released');

($rc, $out) = nginx_t($t, 'bad-merge.conf');
isnt($rc, 0, 'duplicated rule id rejected on merge');
like($out, qr/Rule id: 7777 is duplicated\s+in \S*bad-merge\.conf:\d+$/m,
	'merge error message intact');
no_leak($out, 'merge error released');

($rc, $out) = nginx_t($t, 'bad-phase4-mode.conf');
isnt($rc, 0, 'unknown modsecurity_phase4_mode rejected');
like($out, qr/invalid value "on" in \S*bad-phase4-mode\.conf:\d+$/m,
	'unknown modsecurity_phase4_mode error message');

($rc, $out) = nginx_t($t, 'dup-phase4-mode.conf');
isnt($rc, 0, 'duplicate modsecurity_phase4_mode rejected');
like($out, qr/"modsecurity_phase4_mode" directive is duplicate in \S*dup-phase4-mode\.conf:\d+$/m,
	'duplicate modsecurity_phase4_mode error message');

($rc, $out) = nginx_t($t, 'bad-phase4-log.conf');
isnt($rc, 0, 'modsecurity_phase4_log that cannot be opened rejected');
like($out, qr/open\(\) "\S*missing\/events\.json" failed|CreateFile\(\) "\S*missing\/events\.json" failed/,
	'modsecurity_phase4_log that cannot be opened error message');

($rc, $out) = nginx_t($t, 'dup-phase4-log.conf');
isnt($rc, 0, 'duplicate modsecurity_phase4_log rejected');
like($out, qr/"modsecurity_phase4_log" directive is duplicate in \S*dup-phase4-log\.conf:\d+$/m,
	'duplicate modsecurity_phase4_log error message');

###############################################################################

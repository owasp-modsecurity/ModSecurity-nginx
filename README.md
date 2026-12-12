
<img src="https://github.com/owasp-modsecurity/ModSecurity/raw/v3/master/others/modsec.png" width="50%">

[![Quality Assurance](https://github.com/owasp-modsecurity/ModSecurity-nginx/actions/workflows/test.yml/badge.svg)](https://github.com/owasp-modsecurity/ModSecurity-nginx/actions/workflows/test.yml)


The ModSecurity-nginx connector is the connection point between nginx and libmodsecurity (ModSecurity v3). Said another way, this project provides a communication channel between nginx and libmodsecurity. This connector is required to use LibModSecurity with nginx. 

The ModSecurity-nginx connector takes the form of an nginx module. The module simply serves as a layer of communication between nginx and ModSecurity.

Notice that this project depends on libmodsecurity rather than ModSecurity (version 2.9 or less).

### What is the difference between this project and the old ModSecurity add-on for nginx?

The old version uses ModSecurity standalone, which is a wrapper for
Apache internals to link ModSecurity to nginx. This current version is closer
to nginx, consuming the new libmodsecurity which is no longer dependent on
Apache. As a result, this current version has less dependencies, fewer bugs, and is faster. In addition, some new functionality is also provided - such as the possibility of use of global rules configuration with per directory/location customizations (e.g. SecRuleRemoveById).


# Compilation

Before compile this software make sure that you have libmodsecurity installed.
You can download it from the [ModSecurity git repository](https://github.com/owasp-modsecurity/ModSecurity). For information pertaining to the compilation and installation of libmodsecurity please consult the documentation provided along with it.

With libmodsecurity installed, you can proceed with the installation of the ModSecurity-nginx connector, which follows the nginx third-party module installation procedure. From the nginx source directory:

```
./configure --add-module=/path/to/ModSecurity-nginx
```

Or, to build a dynamic module:

```
./configure --add-dynamic-module=/path/to/ModSecurity-nginx --with-compat
```

Note that when building a dynamic module, your nginx source version
needs to match the version of nginx you're compiling this for.

If libmodsecurity is not installed in the system library path or in
`/usr/local/modsecurity`, point the build at it with the `MODSECURITY_INC` and
`MODSECURITY_LIB` environment variables. If libyajl is also in a non-standard
location, set `YAJL_LIB` to the directory that contains it (not to the library
file); `YAJL_LIB` is only honoured together with `MODSECURITY_INC` /
`MODSECURITY_LIB` and is ignored when the library is auto-discovered (including
from `/usr/local/modsecurity`). `config` turns it into `-L`/`-lyajl` linker
flags, so it does not work for MSVC builds. On Linux, set
`NGX_IGNORE_RPATH=YES` to avoid embedding the library path in the resulting
binary; the dynamic loader then has to find libmodsecurity at runtime, for
example through `ld.so.conf` or `LD_LIBRARY_PATH`. On platforms where nginx
uses `-R` (such as Solaris), the path is always embedded.

For building on Windows with MSVC, see [win32/README.md](win32/README.md).

Further information about building nginx third-party modules is available [here](https://nginx.org/en/docs/dev/development_guide.html#adding_new_modules).


# Usage

ModSecurity for nginx extends your nginx configuration directives.
It adds the following directives:

modsecurity
-----------
**syntax:** *modsecurity on | off*

**context:** *http, server, location*

**default:** *off*

Turns on or off ModSecurity functionality.
Note that this configuration directive is no longer related to the SecRule state.
Instead, it now serves solely as an nginx flag to enable or disable the module.

ModSecurity inspects the request (phases 1 and 2) in the access phase of nginx, after `limit_req` and `limit_conn`.
With `satisfy any`, an access module whose handler runs before the connector's can admit the client and end the access phase first; an access module loaded with `load_module` usually does, whatever the order of the `load_module` lines.
ModSecurity then inspects the request in the precontent phase, before `try_files` and `mirror`, unless another module loaded with `load_module` ends that phase or the request in its own precontent handler first.
nginx versions older than 1.13.4 have no precontent phase: there, under `satisfy any`, such a module can admit a request ModSecurity has not inspected.

modsecurity_rules_file
----------------------
**syntax:** *modsecurity_rules_file &lt;path to rules file&gt;*

**context:** *http, server, location*

**default:** *no*

Specifies the location of the modsecurity configuration file, e.g.:

```nginx
server {
    modsecurity on;
    location / {
        root /var/www/html;
        modsecurity_rules_file /etc/my_modsecurity_rules.conf;
    }
}
```

modsecurity_rules_remote
------------------------
**syntax:** *modsecurity_rules_remote &lt;key&gt; &lt;URL to rules&gt;*

**context:** *http, server, location*

**default:** *no*

Specifies from where (on the internet) a modsecurity configuration file will be downloaded.
It also specifies the key that will be used to authenticate to that server:

```nginx
server {
    modsecurity on;
    location / {
        root /var/www/html;
        modsecurity_rules_remote my-server-key https://my-own-server/rules/download;
    }
}
```

modsecurity_rules
-----------------
**syntax:** *modsecurity_rules &lt;modsecurity rule&gt;*

**context:** *http, server, location*

**default:** *no*

Allows for the direct inclusion of a ModSecurity rule into the nginx configuration.
The following example is loading rules from a file and injecting specific configurations per directory/alias:

```nginx
server {
    modsecurity on;
    location / {
        root /var/www/html;
        modsecurity_rules_file /etc/my_modsecurity_rules.conf;
    }
    location /ops {
        root /var/www/html/opts;
        modsecurity_rules '
          SecRuleEngine On
          SecDebugLog /path/to/modsec_debug.log
          SecDebugLogLevel 9
          SecRuleRemoveById 10
        ';
    }
}
```

Replace `/path/to/modsec_debug.log` with a real path. The directory must
already exist, otherwise the rules fail to load and nginx refuses to start, or,
on a reload, rejects the new configuration and keeps running with the old one.
The debug log is opened by the nginx master process (usually running as root)
when the configuration is loaded, so unless the log file already exists, the
directory must be writable by the user nginx is started as. Neither the
directory nor any of its parent directories may be writable by anyone else (in
particular not by the worker user, for example `www-data` or `nginx`, nor
through a group or ACL): anyone who can write there could replace the log file,
or a directory on its path, with a symlink and have root append request data to
any file. The debug log contains request data, so also keep the directory and
file unreadable by unprivileged users (see the
[Hardening Notes](SECURITY.md#hardening-notes)).

modsecurity_transaction_id
--------------------------
**syntax:** *modsecurity_transaction_id string*

**context:** *http, server, location*

**default:** *no*

Allows to pass transaction ID from nginx instead of generating it in the library.
This can be useful for tracing purposes, e.g. consider this configuration:

```nginx
log_format extended '$remote_addr - $remote_user [$time_local] '
                    '"$request" $status $body_bytes_sent '
                    '"$http_referer" "$http_user_agent" $request_id';

server {
    server_name host1;
    modsecurity on;
    modsecurity_transaction_id "host1-$request_id";
    access_log logs/host1-access.log extended;
    error_log logs/host1-error.log;
    location / {
        ...
    }
}

server {
    server_name host2;
    modsecurity on;
    modsecurity_transaction_id "host2-$request_id";
    access_log logs/host2-access.log extended;
    error_log logs/host2-error.log;
    location / {
        ...
    }
}
```

Using a combination of log_format and modsecurity_transaction_id you will
be able to find correlations between access log and error log entries
using the same unique identificator.

String can contain variables.

modsecurity_use_error_log
-------------------------
**syntax:** *modsecurity_use_error_log on | off*

**context:** *http, server, location*

**default:** *on*

Turns on or off ModSecurity error log functionality.

modsecurity_request_body
------------------------
**syntax:** *modsecurity_request_body on | off*

**context:** *http, server, location*

**default:** *on*

Turns on or off the request body inspection.

When turned off, the connector does not read and buffer the request body and
does not feed it to ModSecurity, so `REQUEST_BODY`, `ARGS_POST`, `FILES` and
the other body related variables are empty.  Phase 2 rules are still executed
(with `SecRequestBodyAccess On`; libmodsecurity skips phase 2 entirely when it
is `Off`), hence rules matching on `ARGS`, `REQUEST_HEADERS` and friends keep
working.  The request body is then read by the content handler with nginx's
own settings, which means that directives such as `proxy_request_buffering off`
are effective again.

As no body reaches ModSecurity, `SecRequestBodyLimit`,
`SecRequestBodyNoFilesLimit` and `SecRequestBodyLimitAction` are not enforced
in such a location; only nginx's `client_max_body_size` limits the body size.

The body processors still run, on an empty body.  The URLENCODED, MULTIPART
and JSON processors accept it, but the XML processor fails to parse an empty
document and sets `REQBODY_ERROR`, so with the recommended rules 200000 and
200002 every XML request to such a location is rejected with 400.  Remove rule
200000 there: `modsecurity_rules 'SecRuleRemoveById 200000';`.

The setting of the location where the access phase first runs applies to the
whole request: an internal redirect (for example `try_files`, `index` or a
named location) to a location with `on` does not re-enable body inspection,
so set `off` only where every redirect target may also skip it.

This is useful for locations handling large uploads, encrypted payloads, or
for locations where `SecRequestBodyAccess Off` is already set: libmodsecurity
copies the request body regardless of `SecRequestBodyAccess`, so turning this
directive off is the only way to avoid that cost.

This directive is a per-location opt-out.  It does not make the connector
inspect the body while it is streamed to the backend: with `on`, the whole
body is still buffered before inspection.

```nginx
server {
    modsecurity on;
    modsecurity_rules_file /etc/my_modsecurity_rules.conf;

    location /upload {
        modsecurity_request_body off;
        proxy_request_buffering off;
        proxy_pass http://backend;
    }
}
```

# Contributing

As an open source project we invite (and encourage) anyone from the community to contribute to our project. This may take the form of: new
functionality, bug fixes, bug reports, beginners user support, and anything else that you
are willing to help with. Thank you.


## Providing Patches

We prefer to have your patch within the GitHub infrastructure to facilitate our
review work, and our QA integration. GitHub provides an excellent
documentation on how to perform “Pull Requests”. More information available
here: https://docs.github.com/en/pull-requests/collaborating-with-pull-requests/proposing-changes-to-your-work-with-pull-requests/creating-a-pull-request

Please respect the coding style in use. Pull requests can include various commits, so
provide one fix or one functionality per commit. Do not change anything outside
the scope of your target work (e.g. coding style in a function that you have
passed by). 

### Don’t know where to start?

Within our code there are various items marked as TODO or FIXME that may need
your attention. Check the list of items by performing a grep:

```
$ cd /path/to/modsecurity-nginx
$ egrep -Rin "TODO|FIXME" -R *
```

You may also take a look at recent bug reports and open issues to get an idea of what kind of help we are looking for.

### Testing your patch

Along with the manual testing, we strongly recommend that you to use the nginx test
utility to make sure that you patch does not adversely affect the behavior or performance of nginx. 

The nginx tests are available on: https://github.com/nginx/nginx-tests

To use those tests, make sure you have the Perl utility prove (part of Perl 5)
and proceed with the following commands:

```
$ cp -r /path/to/ModSecurity-nginx/tests/* /path/to/nginx/test/repository
$ cd /path/to/nginx/test/repository
$ TEST_NGINX_BINARY=/path/to/your/nginx prove .
```

`modsecurity-satisfy-access-module.t` needs the test access module in `tests/modules/access`, built next to nginx with `--add-dynamic-module=/path/to/ModSecurity-nginx/tests/modules/access` and `make modules`; it is skipped otherwise. The module is for the tests only: do not load it in production.

If you are facing problems getting your added functionality to pass all the nginx tests, feel free to open a GitHub issue.

### Debugging 

We respect the nginx debugging schema. By using the configuration option
"--with-debug" during the nginx configuration you will also be enabling the
connector's debug messages, see https://nginx.org/en/docs/debugging_log.html.
Core dumps and crashes are expected to be debugged in the same fashion that is
used to debug nginx; to get a core dump from a worker, set
[`worker_rlimit_core`](https://nginx.org/en/docs/ngx_core_module.html#worker_rlimit_core)
and
[`working_directory`](https://nginx.org/en/docs/ngx_core_module.html#working_directory).


## Reporting Issues

If you are facing a configuration issue or if something is not working as you
expect it to be, please open an issue on
[GitHub](https://github.com/owasp-modsecurity/ModSecurity-nginx/issues).
Don’t forget to look for an existing issue before opening a new one.

Lastly, If you are planning to open an issue on GitHub, please don’t forget to tell us the
version of your libmodsecurity and the version of the nginx connector you are running.

### Security issue

Please do not report security issues publicly. See [SECURITY.md](SECURITY.md)
for how to report them privately.


## Feature Request

We would love to discuss any ideas that you may have for a new feature. Please keep in mind this is a community driven project, so feel free to open
GitHub issues requesting new features and to gather feedback there. Before opening a new issue, please check if there is an existing feature request for the desired functionality.


## Packaging

Having our packages in distros on time is something we highly desire. Let us know if
there is anything we can do to facilitate your work as a packager.

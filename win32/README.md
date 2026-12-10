# ModSecurity-nginx Windows build information <!-- omit from toc -->

## Contents <!-- omit from toc -->

- [References](#references)
- [Prerequisites](#prerequisites)
- [Build](#build)
  - [Docker container](#docker-container)
- [Tests](#tests)
- [Miscellaneous](#miscellaneous)

## References

 * [Building nginx on the Win32 platform with Visual C](https://nginx.org/en/docs/howto_build_on_win32.html)
 * [libModSecurity Windows build information](https://github.com/owasp-modsecurity/ModSecurity/blob/v3/master/build/win32/README.md)
 * [ModSecurity-nginx - Compilation](https://github.com/owasp-modsecurity/ModSecurity-nginx#compilation)

## Prerequisites

 * [Build Tools for Visual Studio 2022](https://aka.ms/vs/17/release/vs_buildtools.exe)
   * Install *Desktop development with C++* workload, which includes:
     * MSVC C++ compiler
     * Windows SDK
     * CMake
   * NOTE: The build steps assume this has been installed in `C:\BuildTools`.
   * NOTE: Use Visual Studio 2022: libModSecurity's `vcbuild.bat` uses the `Visual Studio 17 2022` CMake generator.
 * [MSYS2](https://github.com/msys2/msys2-installer/releases/latest)
   * For nginx build on Windows
   * NOTE: The build steps assume this has been installed in `C:\msys64`.
 * [Conan package manager 2.35.0](https://github.com/conan-io/conan/releases/download/2.35.0/conan-2.35.0-windows-x86_64-installer.exe)
   * Required to build libModSecurity v3 on Windows.
   * Install and then setup the default Conan profile to use the MSVC C++ compiler:
     1. Open a command-prompt and set the MSVC C++ compiler environment by executing: `C:\BuildTools\VC\Auxiliary\Build\vcvars64.bat`
     2. Execute: `conan profile detect --force`
 * [Git for Windows 2.56.1](https://github.com/git-for-windows/git/releases/download/v2.56.1.windows.2/Git-2.56.1.2-64-bit.exe)
   * NOTE: nginx's `auto/configure` and the scripts in `.github/scripts` run in bash, which fails on CRLF line endings (`$'\r': command not found`). Git for Windows checks out with CRLF by default (`core.autocrlf=true`), so the build steps clone nginx and ModSecurity-nginx with `-c core.autocrlf=false`. The Docker image installs Git with LF checkout (see `docker/git.inf`).
 * [Strawberry Perl for Windows 5.42.3.1](https://github.com/StrawberryPerl/Perl-Dist-Strawberry/releases/download/SP_54231_64bit/strawberry-perl-5.42.3.1-64bit.msi)
   * nginx build on Windows requires a native Perl build. The one included in MSYS2 triggers the following error:
        ```
        This perl implementation doesn't produce Windows like paths (with backward slash directory separators).  Please use an implementation that matches your building platform.
        ```
   * NOTE: The build steps assume this has been installed in `C:\Strawberry\perl`.

## Build

 1. Open a command prompt
 2. Set up MSVC C++ compiler environment by executing:
    ```shell
    C:\BuildTools\VC\Auxiliary\Build\vcvars64.bat
    ```
 3. From this command prompt, launch a `MSYS2 UCRT64 Shell` that inherits the MSVC C++ compiler environment and the Windows `PATH`, so that it finds `cl`, `nmake`, `git` and `conan`. Without `MSYS2_PATH_TYPE=inherit`, MSYS2 replaces `PATH` with the Windows system directories. Run the following build steps in this shell (not in the command prompt).
    ```shell
    set MSYS2_PATH_TYPE=inherit
    c:\msys64\ucrt64.exe
    ```
 4. Checkout nginx source code
    ```shell
    git clone -c advice.detachedHead=false -c core.autocrlf=false --depth 1 https://github.com/nginx/nginx.git
    cd nginx
    ```
 5. Checkout ModSecurity-nginx
    ```shell
    mkdir -p objs/lib
    git clone -c advice.detachedHead=false -c core.autocrlf=false --depth 1 https://github.com/owasp-modsecurity/ModSecurity-nginx.git objs/lib/ModSecurity-nginx
    ```
 6. Download third-party libraries
    * The CI scripts of ModSecurity-nginx pick the PCRE2, zlib and OpenSSL versions that the Windows CI jobs use (OpenSSL 4, or OpenSSL 3.5 LTS for nginx older than 1.29.8), download them from their GitHub releases and check their SHA-256 sums. `resolve-nginx-ref.sh` writes the versions to the file named by `GITHUB_ENV`, which sets them in the shell for the following steps.
    ```shell
    export NGINX_VERSION=release-$(sed -n 's/^#define NGINX_VERSION *"\([0-9.]*\)".*/\1/p' src/core/nginx.h)
    export GITHUB_OUTPUT=/dev/null
    export GITHUB_ENV=objs/lib/versions.env

    bash objs/lib/ModSecurity-nginx/.github/scripts/resolve-nginx-ref.sh
    set -a; . $GITHUB_ENV; set +a

    bash objs/lib/ModSecurity-nginx/.github/scripts/fetch-nginx-libs.sh objs/lib
    ```
 7. Checkout and build libModSecurity v3
    * For more information on libModSecurity v3 build options, see [libModSecurity Windows build information](https://github.com/owasp-modsecurity/ModSecurity/blob/v3/master/build/win32/README.md).
    ```shell
    cd objs/lib

    git clone -c advice.detachedHead=false --depth 1 https://github.com/owasp-modsecurity/ModSecurity.git

    cd ModSecurity

    # recursively: the build needs mbedtls' own tf-psa-crypto submodule
    git submodule update --init --recursive

    # vcbuild.bat is a cmd script, and bash does not search the current directory
    cmd //c vcbuild.bat

    cd ../../..
    ```
 8. Setup environment variables for nginx build
    ```shell
    # remove (or move) /usr/bin/link conflicting with MSVC link.exe
    rm -f /usr/bin/link

    # nginx build on windows requires a native perl build (see prerequisites)
    export PATH=/c/Strawberry/perl/bin:$PATH
    # avoid perl 'Setting locale failed.' warnings
    export LC_ALL=C

    # provide location of libModsecurity headers & libraries for
    # the ModSecurity-nginx module build
    export MODSECURITY_INC=objs/lib/ModSecurity/headers
    export MODSECURITY_LIB=objs/lib/ModSecurity/build/win32/build/Release
    ```
 9. Configure nginx build
    ```shell
    auto/configure \
        --with-cc=cl \
        --with-debug \
        --prefix= \
        --conf-path=conf/nginx.conf \
        --pid-path=logs/nginx.pid \
        --http-log-path=logs/access.log \
        --error-log-path=logs/error.log \
        --sbin-path=nginx.exe \
        --http-client-body-temp-path=temp/client_body_temp \
        --http-proxy-temp-path=temp/proxy_temp \
        --http-fastcgi-temp-path=temp/fastcgi_temp \
        --http-scgi-temp-path=temp/scgi_temp \
        --http-uwsgi-temp-path=temp/uwsgi_temp \
        --with-cc-opt=-DFD_SETSIZE=1024 \
        --with-pcre=objs/lib/pcre2-${PCRE2_VERSION} \
        --with-zlib=objs/lib/zlib-${ZLIB_VERSION} \
        --with-openssl=objs/lib/openssl-${OPENSSL_VERSION} \
        --with-openssl-opt=no-asm \
        --with-http_ssl_module \
        --with-http_v2_module \
        --with-http_auth_request_module \
        --add-module=objs/lib/ModSecurity-nginx
    ```
 10. Build nginx
        ```shell
        nmake
        ```

### Docker container

A `Dockerfile` configuration file is provided in the `docker` subdir that creates a Windows container image which installs the [prerequisites](#prerequisites) and builds libModSecurity v3 and nginx w/ModSecurity-nginx.

NOTE: Windows containers are supported in Docker Desktop for Windows, using the *Switch to Windows containers...* option on the context menu of the system tray icon.

To build the docker image, execute the following command (from the `win32\docker` directory):

 * `docker build -t modsecurity_nginx:latest -m 4GB .`

The build runs the ModSecurity-nginx tests. These build arguments (`--build-arg NAME=value`) change what it builds:

 * `MOD_SECURITY_TAG`: the libModSecurity branch or tag (default `v3/master`).
 * `MOD_SECURITY_NGINX_REPO`: the ModSecurity-nginx repository (default `https://github.com/owasp-modsecurity/ModSecurity-nginx.git`).
 * `MOD_SECURITY_NGINX_TAG`: a branch, tag or commit SHA of that repository (default `master`).
 * `RUN_TESTS=0`: skips the tests, to run them in a container of the image instead.

NOTE: On Windows the test run sometimes hangs, in the suites that use `run_daemon()`, and then the `docker build` does not finish. To run the tests with a time limit of your own, build with `--build-arg RUN_TESTS=0` and run them in a container of the image:

 * `docker run --rm -w C:\src\nginx\test -e TEST_NGINX_BINARY=..\objs\nginx.exe --entrypoint cmd modsecurity_nginx:latest /S /C prove modsecurity*.t`

NOTE: `build-nginx.sh` fetches PCRE2, zlib and OpenSSL with the `.github/scripts` of the ModSecurity-nginx checkout, so `MOD_SECURITY_NGINX_TAG` must name a version that has `.github/scripts/fetch-nginx-libs.sh` (v1.0.4 and older do not).

The `win32` workflow in `.github/workflows/win32.yml` builds this image and tests it, and it also follows the [build](#build) and [tests](#tests) steps of this README on a Windows Server 2022 runner.

Once the image is generated, the built binaries are located in the `C:\src\nginx\objs` directory.

To extract the built binaries from the image, you can execute the following commands:

 * `docker container create --name [container_name] modsecurity_nginx`
 * `docker cp [container_name]:C:\src\nginx\objs\nginx.exe .`
 * `docker cp [container_name]:C:\src\nginx\objs\libModSecurity.dll .`

Additionally, the image can be used interactively for additional development work by executing:

 * `docker run -it modsecurity_nginx`

## Tests

In order to validate the nginx w/ModSecurity-nginx binary it's recommended that you set up and run ModSecurity-nginx tests following these steps:

 1. Open a command prompt and go to the directory where `nginx` was built.
 2. Clone nginx-tests
    ```shell
    git clone -c advice.detachedHead=false --depth 1 https://github.com/nginx/nginx-tests.git test
    ```
 3. Copy `libModSecurity.dll` to the directory where `nginx.exe` is located.
    ```shell
    copy objs\lib\ModSecurity\build\win32\build\Release\libModSecurity.dll objs
    ```
 4. Copy ModSecurity-nginx tests to the nginx tests directory.
    ```shell
    cd test
    copy ..\objs\lib\ModSecurity-nginx\tests\*.*
    ```
 5. Run ModSecurity-nginx tests
    ```shell
    set TEST_NGINX_BINARY=..\objs\nginx.exe
    prove modsecurity*.t
    ```

NOTES

 * `TEST_NGINX_BINARY` requires path with backslashes. nginx won't work with path with slashes.
 * The tests generate nginx configuration and associated files (such as log files) on the temp directory indicated by the `TEMP` environment variable. nginx won't work if the path contains spaces or short path names with the `~`  character. You may need to set the `TEMP` environment variable to a path that respects these limitations (such as `C:\TEMP`).

## Miscellaneous

The ModSecurity-nginx connector is built as a static nginx module. It looks as if there's currently no support for dynamic modules on nginx for Windows using MSVC.

It may be possible to cross-compile for Windows using gcc/clang, which may enable building using dynamic modules too.
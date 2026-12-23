"""Code shared by the test_*_runtime.py harnesses that compile the handler.

Such a harness copies functions from src/ into a C program, next to small
doubles for NGINX and libModSecurity, and builds it with the compiler CC
names: GCC or Clang with -std=c17 -Wall -Wextra -Werror, or MSVC cl with
/std:c17 /W4 /WX (with C4244 and C4267 off, as nginx has them).  unittest
discovery with -s tests puts this directory on sys.path, so the harnesses
import it as runtime_harness.
"""

from __future__ import annotations

from collections.abc import Sequence
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tempfile
import unittest


def function_definition(source: str, name: str) -> str:
    """Return the definition of name(), from its name to its closing brace.

    The return type, which NGINX style puts on the line before, is not
    included. Comments, strings and character constants are skipped when
    the braces are counted.
    """
    match = re.search(rf"^{re.escape(name)}\s*\(", source, re.MULTILINE)
    if match is None:
        raise AssertionError(f"{name}() is not defined")
    depth = 0
    i = source.index("{", match.end())
    while i < len(source):
        if source.startswith("//", i):
            i = source.index("\n", i)
        elif source.startswith("/*", i):
            i = source.index("*/", i) + 1
        elif source[i] in "\"'":
            quote = source[i]
            i += 1
            while source[i] != quote:
                i += 2 if source[i] == "\\" else 1
        elif source[i] == "{":
            depth += 1
        elif source[i] == "}":
            depth -= 1
            if depth == 0:
                return source[match.start():i + 1]
        i += 1
    raise AssertionError(f"{name}() has no end")


def find_compiler() -> tuple[list[str], bool]:
    """Return the command line of the compiler CC names, and whether it is cl."""
    cc = os.environ.get("CC", "cc")
    # A complete executable path may contain Windows backslashes or spaces.
    executable = shutil.which(cc)
    compiler = [cc] if executable is not None else shlex.split(cc)
    if executable is None and compiler:
        executable = shutil.which(compiler[0])
    if executable is None:
        raise RuntimeError("set CC to GCC, Clang or MSVC cl")
    msvc = Path(compiler[0]).name.lower() in {"cl", "cl.exe"}
    # Preserve invocation names such as gcc -> ccache symlinks.
    compiler[0] = os.path.abspath(executable)
    return compiler, msvc


# The warnings nginx disables for MSVC in src/os/win32/ngx_win32_config.h
# that the module's code can raise.
MSVC_NGINX_WARNINGS = ("/wd4244", "/wd4267")


def build_program(test_class: type[unittest.TestCase], program: str,
                  name: str, flags: Sequence[str] = ()) -> Path:
    """Build program as name in a directory removed after test_class.

    flags go on the compiler's command line before the source file, for
    example sanitizer options from CFLAGS.
    """
    compiler, msvc = find_compiler()
    workspace = tempfile.TemporaryDirectory(prefix=f"modsec-{name}-")
    test_class.addClassCleanup(workspace.cleanup)
    directory = Path(workspace.name)
    source = directory / f"{name}.c"
    source.write_text(program, encoding="utf-8")
    binary = directory / (f"{name}.exe" if os.name == "nt" else name)
    if msvc:
        # nginx compiles with -W4 -WX, but src/os/win32/ngx_win32_config.h
        # disables C4244 and C4267 (possible loss of data in a conversion);
        # the programs here use their own nginx doubles, so disable them here.
        options = ["/nologo", "/std:c17", "/W4", "/WX", *MSVC_NGINX_WARNINGS,
                   *flags, str(source),
                   f"/Fe{binary}", f"/Fo{directory / (name + '.obj')}"]
    else:
        options = ["-std=c17", "-Wall", "-Wextra", "-Werror", *flags,
                   str(source), "-o", str(binary)]
    build = subprocess.run(
        [*compiler, *options], cwd=directory,
        capture_output=True, text=True, check=False, timeout=60,
    )
    if build.returncode:
        raise AssertionError(f"{name} build failed:\n{build.stdout}{build.stderr}")
    return binary

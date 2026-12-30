"""Run a test tool without large Linux core dumps, preserving its exit signal."""

import os
import sys
from pathlib import Path


def without_core(command):
    # Keep the runner's limits intact. Avoid preexec_fn in threaded test runners.
    if sys.platform != "linux":
        return command
    return [sys.executable, "-I", "-S", str(Path(__file__).resolve()), *command]


def main():
    if len(sys.argv) < 2:
        sys.exit("usage: without_core.py PROGRAM [ARG ...]")
    if sys.platform == "linux":
        import resource

        # Linux ignores zero for piped core handlers (including WSL). Exactly
        # one byte skips the pipe and is too small to create an ELF core file.
        _, hard = resource.getrlimit(resource.RLIMIT_CORE)
        if hard != 0:
            resource.setrlimit(resource.RLIMIT_CORE, (1, 1))
        try:
            Path("/proc/self/coredump_filter").write_text("0x0", encoding="ascii")
        except OSError:
            if hard == 0:
                # An inherited hard zero cannot be raised. Do not start the
                # tool if we cannot even exclude its memory pages.
                raise
    os.execvp(sys.argv[1], sys.argv[1:])


if __name__ == "__main__":
    main()

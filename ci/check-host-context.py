"""Probe only children of this process running the packaged reference host."""

import ctypes
import errno
import os
from pathlib import Path
import resource
import signal
import subprocess
import sys


host = Path(sys.argv[1]).resolve(strict=True)
environment = {"PATH": "/usr/bin:/bin", "LD_LIBRARY_PATH": str(host.parent)}


def start(mode):
    return subprocess.Popen(
        [str(host), mode],
        env=environment,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )


def live_context():
    child = start("live-context")
    try:
        assert child.stdout.readline() == "PASS pre-key policy dumpable=0 SIGUSR1=blocked\n"
        assert child.stdout.readline() == "READY live synthetic Child SA\n"
        libc = ctypes.CDLL(None, use_errno=True)
        libc.ptrace.restype = ctypes.c_long
        ptrace_attach = 16
        ctypes.set_errno(0)
        assert libc.ptrace(ptrace_attach, child.pid, None, None) == -1
        assert ctypes.get_errno() == errno.EPERM
        os.kill(child.pid, signal.SIGUSR1)
        output, _ = child.communicate("check\n", timeout=30)
        assert child.returncode == 0
        assert "PASS host consumed pending SIGUSR1 with worker mask intact" in output
        assert "PASS linked negotiation, ESP, both rekeys and delete" in output
    finally:
        if child.poll() is None:
            child.kill()
            child.wait()
    print("linked host: same-UID debugger denied with live SA; SIGUSR1 deferred and consumed; lifecycle passed")


def crash_context():
    _, hard = resource.getrlimit(resource.RLIMIT_CORE)
    size = 16 * 1024 * 1024
    assert hard == resource.RLIM_INFINITY or hard >= size
    resource.setrlimit(resource.RLIMIT_CORE, (size, hard))
    child = start("synthetic-crash")
    try:
        assert child.stdout.readline() == "PASS pre-key policy dumpable=0 SIGUSR1=blocked\n"
        assert child.stdout.readline() == "READY synthetic live SA crash with nonzero core limit\n"
        _, status = os.waitpid(child.pid, 0)
        child.returncode = os.waitstatus_to_exitcode(status)
        assert os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGABRT
        assert not os.WCOREDUMP(status)
        assert not Path(f"core.{child.pid}").exists()
    finally:
        if child.poll() is None:
            child.kill()
            child.wait()
    print("linked host: synthetic crash produced no core with a nonzero limit")


def deadline(_signum, _frame):
    raise TimeoutError("linked host context probe exceeded its deadline")


assert Path("/proc/sys/kernel/core_pattern").read_text().strip() == "core.%p"
signal.signal(signal.SIGALRM, deadline)
signal.alarm(40)
try:
    live_context()
    crash_context()
finally:
    signal.alarm(0)

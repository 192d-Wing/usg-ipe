"""Open the packaged UDP daemon's Linux descriptors for a disposable test."""
import fcntl
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys

LOCAL = "192.0.2.1"
PEER = "192.0.2.2"


def connected(kind, protocol, port):
    descriptor = socket.socket(socket.AF_INET, kind, protocol)
    if kind != socket.SOCK_RAW:
        descriptor.bind((LOCAL, port))
    descriptor.connect((PEER, port))
    if descriptor.getsockname()[0] != LOCAL or descriptor.getpeername()[0] != PEER:
        raise RuntimeError("fixture socket endpoints did not match")
    return descriptor


def main():
    uid, gid = map(int, sys.argv[1:])
    if not uid or not gid:
        raise ValueError("daemon requires a non-root identity")
    ike = connected(socket.SOCK_DGRAM, socket.IPPROTO_UDP, 500)
    floated = connected(socket.SOCK_DGRAM, socket.IPPROTO_UDP, 4500)
    direct = connected(socket.SOCK_RAW, 50, 50)
    tun = os.open("/dev/net/tun", os.O_RDWR | os.O_CLOEXEC)
    fcntl.ioctl(tun, 0x400454CA, struct.pack("16sH22x", b"tun0", 0x1001))
    control, broker = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    descriptors = (ike.fileno(), tun, floated.fileno(), direct.fileno(), broker.fileno())
    sources = [fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 32) for fd in descriptors]

    def attach():
        for target, source in enumerate(sources, 3):
            os.dup2(source, target)
            os.close(source)
        os.setgroups([])
        os.setgid(gid)
        os.setuid(uid)

    child = subprocess.Popen(["./usg-iped", "serve", "--config", "service.toml"],
                             env={}, close_fds=False, preexec_fn=attach)
    for fd in sources:
        os.close(fd)
    os.close(tun)
    for descriptor in (ike, floated, direct, broker):
        descriptor.close()
    Path("../control/pid").write_text(str(child.pid))
    control.settimeout(0.2)
    with Path("../control/events").open("wb", buffering=0) as events:
        for _ in range(2000):
            try:
                record = control.recv(192)
            except TimeoutError:
                continue
            if not record:
                return child.wait(timeout=3)
            events.write(record + b"\n")
    child.kill()
    child.wait()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

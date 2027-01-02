"""Open the packaged UDP daemon's Linux descriptors for a disposable test."""
import fcntl
from array import array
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
    uid, gid = map(int, sys.argv[1:3])
    transport = sys.argv[3]
    if not uid or not gid:
        raise ValueError("daemon requires a non-root identity")
    config = Path("service.toml")
    listener = None
    if transport == "tcp":
        listener = socket.socket()
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((LOCAL, 4500))
        listener.listen(1)
        listener.settimeout(10)
        Path("../control/listening").touch()
        ike, (host, port) = listener.accept()
        listener.setblocking(False)
        text = config.read_text().replace('remote = "192.0.2.2:500"', f'remote = "{host}:{port}"')
        config = Path("../control/tcp.toml")
        config.write_text(text)
        extra = []
    elif transport == "udp":
        ike = connected(socket.SOCK_DGRAM, socket.IPPROTO_UDP, 500)
        extra = [connected(socket.SOCK_DGRAM, socket.IPPROTO_UDP, 4500),
                 connected(socket.SOCK_RAW, 50, 50)]
    else:
        raise ValueError("unsupported fixture transport")
    tun = os.open("/dev/net/tun", os.O_RDWR | os.O_CLOEXEC)
    fcntl.ioctl(tun, 0x400454CA, struct.pack("16sH22x", b"tun0", 0x1001))
    control, broker = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    descriptors = (ike.fileno(), tun, *(sock.fileno() for sock in extra), broker.fileno())
    sources = [fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 32) for fd in descriptors]

    def attach():
        for target, source in enumerate(sources, 3):
            os.dup2(source, target)
            os.close(source)
        os.setgroups([])
        os.setgid(gid)
        os.setuid(uid)

    child = subprocess.Popen(["./usg-iped", "serve", "--config", str(config)],
                             env={}, close_fds=False, preexec_fn=attach)
    for fd in sources:
        os.close(fd)
    os.close(tun)
    for descriptor in (ike, *extra, broker):
        descriptor.close()
    Path("../control/pid").write_text(str(child.pid))
    control.settimeout(0.2)
    with Path("../control/events").open("wb", buffering=0) as events:
        for _ in range(2000):
            if listener is not None:
                try:
                    candidate, _ = listener.accept()
                except BlockingIOError:
                    pass
                else:
                    with candidate:
                        control.sendmsg([b"\x80"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS,
                                                   array("i", [candidate.fileno()]))])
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

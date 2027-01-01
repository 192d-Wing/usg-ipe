//! Isolated A0 acceptance fixture. See apps/usg-iped/README.md.
//! Run as an unprivileged account inside the disposable namespace only.
#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("requires Linux");
    std::process::exit(1);
}

#[cfg(target_os = "linux")]
fn main() -> std::io::Result<()> {
    match std::env::args().nth(1).as_deref() {
        Some("lab-hub") => service::mesh(0),
        Some("lab-branch") => service::mesh(1),
        Some("lab-third") => service::mesh(2),
        Some("lab-keys") => service::keys(),
        Some("lab-left") => service::node(true),
        Some("lab-right") => service::node(false),
        _ => lab::exercise(),
    }
}

#[cfg(any(target_os = "linux", test))]
fn wrong_mtu(config: &str) -> String {
    config.replace("mtu = 1400", "mtu = 1399")
}

#[test]
fn mtu_case_keeps_endpoint_port() {
    assert_eq!(
        wrong_mtu("remote = '127.0.0.1:41400'\nmtu = 1400"),
        "remote = '127.0.0.1:41400'\nmtu = 1399"
    );
}

#[cfg(target_os = "linux")]
mod lab {
    use std::{
        fs::{self, File, OpenOptions},
        io::{self, Write},
        net::{TcpListener, TcpStream},
        os::{
            fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
            unix::process::CommandExt,
        },
        process::Command,
    };

    pub(super) fn attach(name: &str, flags: i32) -> io::Result<File> {
        let tun = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/net/tun")?;
        assert!(name.len() < libc::IFNAMSIZ);
        // SAFETY: zero is a valid initial ifreq. The interface name has
        // room for the terminator and the ioctl borrows the struct only.
        unsafe {
            let mut req: libc::ifreq = std::mem::zeroed();
            for (slot, byte) in req.ifr_name.iter_mut().zip(name.bytes()) {
                *slot = libc::c_char::from_ne_bytes([byte]);
            }
            req.ifr_ifru.ifru_flags = flags as libc::c_short;
            if libc::ioctl(tun.as_raw_fd(), libc::TUNSETIFF, &mut req) != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(tun)
    }

    pub(super) fn high_fd(raw: RawFd) -> io::Result<OwnedFd> {
        // SAFETY: only take ownership of a fresh duplicate. Keep all
        // sources outside the child's fd 3..=6 destination range.
        unsafe {
            let fd = libc::fcntl(raw, libc::F_DUPFD_CLOEXEC, 16);
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(OwnedFd::from_raw_fd(fd))
        }
    }

    #[track_caller]
    fn run(text: &str, raw: [RawFd; 4], expected: &str) -> io::Result<()> {
        let [a, b, c, d] = raw.map(high_fd);
        let fds = [a?, b?, c?, d?];
        let mut config = File::create_new("fixture.toml")?;
        config.write_all(text.as_bytes())?;
        drop(config);
        let mut child = Command::new("./usg-iped");
        child.env_clear().args(["run", "--config", "fixture.toml"]);
        // SAFETY: only async-signal-safe dup2 calls in the child. All
        // four owned sources remain open until exec closes the copies.
        unsafe {
            child.pre_exec(move || {
                for (offset, fd) in fds.iter().enumerate() {
                    if libc::dup2(fd.as_raw_fd(), 3 + offset as i32) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        let result = child.output();
        fs::remove_file("fixture.toml")?;
        let out = result?;
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        let actual = match out.stderr.as_slice() {
            b"invalid supervisor socket\n" => "socket",
            b"invalid supervisor TUN\n" => "TUN",
            b"credential access denied\n" => "credential",
            b"required process controls unavailable\n" => "process",
            b"startup checks passed but session loop unavailable\n" => "preflight",
            _ => "other",
        };
        assert!(
            out.stderr == format!("{expected}\n").as_bytes(),
            "got {actual}, expected {expected}"
        );
        Ok(())
    }

    pub(super) fn channel() -> io::Result<[OwnedFd; 2]> {
        let mut pair = [-1; 2];
        // SAFETY: socketpair writes two fresh descriptors to the array.
        unsafe {
            if libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                0,
                pair.as_mut_ptr(),
            ) != 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(pair.map(|fd| OwnedFd::from_raw_fd(fd)))
        }
    }

    fn read_init(mut server: &TcpStream) -> io::Result<u64> {
        use std::io::Read;
        server.set_nonblocking(false)?;
        server.set_read_timeout(Some(std::time::Duration::from_secs(3)))?;
        let mut header = [0; 8];
        server.read_exact(&mut header)?;
        assert_eq!(&header[..6], usg_ipe::transport::TCP_PREFIX);
        let size = usize::from(u16::from_be_bytes([header[6], header[7]]));
        let mut packet = vec![0; size - 2];
        server.read_exact(&mut packet)?;
        assert_eq!(&packet[..4], &[0; 4]);
        assert_eq!(
            usg_ipe::wire::MessageView::parse(&packet[4..])
                .unwrap()
                .header
                .exchange,
            34
        );
        Ok(u64::from_be_bytes(packet[4..12].try_into().unwrap()))
    }

    pub(super) fn handoff(control: &OwnedFd, fd: RawFd, mut index: u8) -> io::Result<()> {
        // SAFETY: aligned ancillary storage for one borrowed descriptor.
        // Both buffers stay live until sendmsg returns.
        unsafe {
            let mut msg: libc::msghdr = std::mem::zeroed();

            let mut iov = libc::iovec {
                iov_base: std::ptr::addr_of_mut!(index).cast(),
                iov_len: 1,
            };
            let mut data = [0usize; 8];
            msg.msg_control = data.as_mut_ptr().cast();
            msg.msg_controllen = libc::CMSG_SPACE(4) as _;
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            let h = libc::CMSG_FIRSTHDR(&msg);
            assert!(!h.is_null());
            (*h).cmsg_len = libc::CMSG_LEN(4) as _;
            (*h).cmsg_level = libc::SOL_SOCKET;
            (*h).cmsg_type = libc::SCM_RIGHTS;
            libc::CMSG_DATA(h).cast::<RawFd>().write_unaligned(fd);
            if libc::sendmsg(control.as_raw_fd(), &msg, 0) != 1 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    fn replace(
        server: TcpStream,
        listener: &TcpListener,
        control: &OwnedFd,
        events: &mut impl Iterator<Item = io::Result<String>>,
    ) -> io::Result<TcpStream> {
        let port = server.peer_addr()?.port();
        let linger = libc::linger {
            l_onoff: 1,
            l_linger: 0,
        };
        // SAFETY: reset only the test connection. Bind a fresh owned socket
        // to its old loopback port, using live sockaddr_in storage throughout.
        unsafe {
            assert_eq!(
                libc::setsockopt(
                    server.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_LINGER,
                    std::ptr::addr_of!(linger).cast(),
                    size_of_val(&linger) as _
                ),
                0
            );
            drop(server);
            assert_eq!(events.next().unwrap()?, "outer binding retired");
        }
        let client = reconnect(
            port,
            [127, 0, 0, 1],
            [127, 0, 0, 1],
            listener.local_addr()?.port(),
        )?;
        handoff(control, client.as_raw_fd(), 0)?;
        Ok(listener.accept()?.0)
    }

    pub(super) fn reconnect(
        port: u16,
        local: [u8; 4],
        remote: [u8; 4],
        destination: u16,
    ) -> io::Result<TcpStream> {
        // SAFETY: bind the original local tuple on a fresh owned lab socket.
        // The stack sockaddr remains live throughout each synchronous call.
        unsafe {
            let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let client = OwnedFd::from_raw_fd(fd);
            let mut addr: libc::sockaddr_in = std::mem::zeroed();
            addr.sin_family = libc::AF_INET as _;
            addr.sin_addr.s_addr = u32::from_ne_bytes(local);
            addr.sin_port = port.to_be();
            let n = size_of_val(&addr) as _;
            if libc::bind(fd, std::ptr::addr_of!(addr).cast(), n) < 0 {
                return Err(io::Error::last_os_error());
            }
            addr.sin_addr.s_addr = u32::from_ne_bytes(remote);
            addr.sin_port = destination.to_be();
            if libc::connect(fd, std::ptr::addr_of!(addr).cast(), n) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(client.into())
        }
    }

    fn outer(
        text: &str,
        raw: [RawFd; 4],
        server: TcpStream,
        listener: &TcpListener,
    ) -> io::Result<()> {
        use std::io::BufRead;
        let [control, broker] = channel()?;
        let [client, _, a, b] = raw;
        let fds = [
            high_fd(client)?,
            high_fd(a)?,
            high_fd(b)?,
            high_fd(broker.as_raw_fd())?,
        ];
        let (first, _) = text.rsplit_once("[[peers]]").unwrap();
        let mut config = File::create_new("outer.toml")?;
        config.write_all(first.as_bytes())?;
        drop(config);
        let mut child = Command::new("./usg-iped");
        child.env_clear().args(["outer", "--config", "outer.toml"]);
        // SAFETY: async-signal-safe duplication from disjoint owned sources.
        unsafe {
            child.pre_exec(move || {
                for (i, fd) in fds.iter().enumerate() {
                    if libc::dup2(fd.as_raw_fd(), 3 + i as i32) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        let mut child = child.stderr(std::process::Stdio::piped()).spawn()?;
        let mut events = std::io::BufReader::new(child.stderr.take().unwrap()).lines();
        let first_spi = read_init(&server)?;
        handoff(&control, client, 0)?;
        assert_eq!(events.next().unwrap()?, "replacement rejected");
        let next = replace(server, listener, &control, &mut events)?;
        assert_ne!(first_spi, read_init(&next)?);
        drop(control);
        let status = child.wait()?;
        fs::remove_file("outer.toml")?;
        assert_eq!(status.code(), Some(1));
        println!("PASS supervised outer TCP prefix, framed INIT and fresh reconnect");
        Ok(())
    }

    pub fn exercise() -> io::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:4500")?;
        let client = TcpStream::connect(listener.local_addr()?)?;
        let (server, remote) = listener.accept()?;
        assert_eq!(remote, client.local_addr()?);
        let input = include_str!("../config/example.toml")
            .replacen("192.0.2.1:4500", &remote.to_string(), 1)
            .replace("192.0.2.1:4500", "127.0.0.1:4500")
            .replace("198.51.100.1:4500", "127.0.0.1:4500")
            .replace("198.51.100.2:4500", &remote.to_string())
            .replacen("tun0", "tun1", 1);
        let a = attach("tun0", libc::IFF_TUN | libc::IFF_NO_PI)?;
        let b = attach("tun1", libc::IFF_TUN | libc::IFF_NO_PI)?;
        let wrong = attach("tunpi", libc::IFF_TUN)?;
        let fds = [
            client.as_raw_fd(),
            server.as_raw_fd(),
            a.as_raw_fd(),
            b.as_raw_fd(),
        ];
        let [left, right, first, last] = fds;
        let denied = input.replace("branch2-pin", "denied");
        run(
            &denied,
            [right, left, first, last],
            "invalid supervisor socket",
        )?;
        run(
            &denied,
            [left, right, last, first],
            "invalid supervisor TUN",
        )?;
        run(&super::wrong_mtu(&denied), fds, "invalid supervisor TUN")?;
        run(
            &denied.replace("tun1", "tunpi"),
            [left, right, first, wrong.as_raw_fd()],
            "invalid supervisor TUN",
        )?;
        run(&denied, fds, "credential access denied")?;
        run(
            &input,
            fds,
            "startup checks passed but session loop unavailable",
        )?;
        for stream in [&client, &server] {
            stream.set_nonblocking(true)?;
            assert_eq!(
                stream.peek(&mut [0]).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
        }
        println!(
            "PASS connected sockets, ordered TUNs, MTU, PI refusal, credential denial, preflight and silent sockets"
        );
        outer(&input, fds, server, &listener)
    }
}

#[cfg(target_os = "linux")]
#[path = "fixtures/service.rs"]
mod service;

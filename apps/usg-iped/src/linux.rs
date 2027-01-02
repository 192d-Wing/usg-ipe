//! Single-threaded, pre-key Linux startup. The supervisor drops privileges
//! before exec and supplies connected sockets followed by TUN descriptors.
#![allow(unsafe_code)]
use super::{
    Check, Config, Transport, credentials,
    session::{
        Registry,
        network::{Link, Sockets},
    },
};
use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::Read,
    net::{TcpStream, UdpSocket},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::Path,
};

const POLICY: &str = "required process controls unavailable";
const SOCKET: &str = "invalid supervisor socket";
const TUN: &str = "invalid supervisor TUN";
const HANDLE: &str = "credential access denied";

fn controls() -> Check<()> {
    check_status(&fs::read_to_string("/proc/self/status").map_err(|_| POLICY)?)?;
    restrict()
}

fn check_status(status: &str) -> Check<()> {
    for field in [
        "Uid:",
        "Gid:",
        "CapInh:",
        "CapPrm:",
        "CapEff:",
        "CapAmb:",
        "TracerPid:",
        "Threads:",
    ] {
        let value = status
            .lines()
            .find_map(|line| line.strip_prefix(field))
            .ok_or(POLICY)?
            .trim();
        let ok = match field {
            "Uid:" | "Gid:" => {
                let mut ids = value.split_whitespace();
                let id = ids.next().ok_or(POLICY)?;
                id != "0" && ids.clone().count() == 3 && ids.all(|other| other == id)
            }
            "Threads:" => value == "1",
            _ => u64::from_str_radix(value, 16) == Ok(0),
        };
        if !ok {
            return Err(POLICY);
        }
    }
    Ok(())
}

fn restrict() -> Check<()> {
    // SAFETY: scalar prctl options, initialized kernel structures and
    // valid pointers for the current thread only. No pointers retained.
    unsafe {
        let limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        let mut core_limit = limit;
        let mut mask: libc::sigset_t = std::mem::zeroed();
        let mut effective: libc::sigset_t = std::mem::zeroed();
        if libc::prctl(
            libc::PR_SET_NO_NEW_PRIVS,
            1 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        ) != 0
            || libc::prctl(
                libc::PR_GET_NO_NEW_PRIVS,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            ) != 1
            || libc::prctl(libc::PR_SET_DUMPABLE, 0 as libc::c_ulong) != 0
            || libc::prctl(libc::PR_GET_DUMPABLE) != 0
            || libc::setrlimit(libc::RLIMIT_CORE, &limit) != 0
            || libc::getrlimit(libc::RLIMIT_CORE, &mut core_limit) != 0
            || core_limit.rlim_cur != 0
            || core_limit.rlim_max != 0
            || libc::sigemptyset(&mut mask) != 0
            || libc::sigaddset(&mut mask, libc::SIGUSR1) != 0
            || libc::sigaddset(&mut mask, libc::SIGTERM) != 0
            || libc::sigaddset(&mut mask, libc::SIGINT) != 0
            || libc::pthread_sigmask(libc::SIG_BLOCK, &mask, std::ptr::null_mut()) != 0
            || libc::pthread_sigmask(libc::SIG_BLOCK, std::ptr::null(), &mut effective) != 0
            || libc::sigismember(&effective, libc::SIGUSR1) != 1
            || libc::sigismember(&effective, libc::SIGTERM) != 1
            || libc::sigismember(&effective, libc::SIGINT) != 1
        {
            return Err(POLICY);
        }
    }
    Ok(())
}

fn duplicate(index: usize, kind: i32) -> Check<OwnedFd> {
    let raw = i32::try_from(index + 3).map_err(|_| SOCKET)?;
    // SAFETY: kernel validates the numeric descriptor. Only a successful,
    // fresh duplicate becomes owned. The caller drops it before the next
    // lookup, so missing supervisor descriptors cannot be filled by us.
    unsafe {
        let fd = libc::fcntl(raw, libc::F_DUPFD_CLOEXEC, 3);
        if fd < 0 {
            return Err(SOCKET);
        }
        let owned = OwnedFd::from_raw_fd(fd);
        verify(fd, kind)?;
        Ok(owned)
    }
}

fn verify(fd: i32, kind: i32) -> Check<()> {
    // SAFETY: each getsockopt receives a live c_int and its actual size.
    unsafe {
        let protocol = if kind == libc::SOCK_STREAM {
            libc::IPPROTO_TCP
        } else if kind == libc::SOCK_SEQPACKET {
            0
        } else if kind == libc::SOCK_RAW {
            50
        } else {
            libc::IPPROTO_UDP
        };
        let options = [
            (libc::SO_TYPE, kind),
            (libc::SO_PROTOCOL, protocol),
            (libc::SO_DOMAIN, libc::AF_UNIX),
        ];
        let count = if kind == libc::SOCK_SEQPACKET { 3 } else { 2 };
        for (opt, expected) in options.iter().take(count).copied() {
            let mut value: libc::c_int = 0;
            let mut len = std::mem::size_of_val(&value) as libc::socklen_t;
            if libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                opt,
                (&mut value as *mut libc::c_int).cast(),
                &mut len,
            ) != 0
                || value != expected
            {
                return Err(SOCKET);
            }
        }
        Ok(())
    }
}

pub(super) fn direct(
    s: &UdpSocket,
    local: std::net::IpAddr,
    remote: std::net::IpAddr,
) -> Check<()> {
    verify(s.as_raw_fd(), libc::SOCK_RAW)?;
    if s.local_addr().map_err(|_| SOCKET)?.ip() != local
        || s.peer_addr().map_err(|_| SOCKET)?.ip() != remote
    {
        return Err(SOCKET);
    }
    Ok(())
}

// Linux if_tun.h assigns 0x1000 to both IFF_NO_PI and IFF_NOFILTER.
// TUNGETIFF may OR in the latter, so consult the device flags exported
// by tun_flags_show in the supervisor's network namespace as well.
fn device_flags(name: &str) -> Check<()> {
    let flags = fs::read_to_string(format!("/sys/class/net/{name}/tun_flags")).map_err(|_| TUN)?;
    let bits =
        i32::from_str_radix(flags.trim().strip_prefix("0x").ok_or(TUN)?, 16).map_err(|_| TUN)?;
    if bits & (libc::IFF_TUN | libc::IFF_TAP | libc::IFF_NO_PI | libc::IFF_VNET_HDR)
        != libc::IFF_TUN | libc::IFF_NO_PI
    {
        return Err(TUN);
    }
    Ok(())
}

fn tun(fd: i32, name: &str, mtu: u16) -> Check<()> {
    // SAFETY: ifreq is zero-initialized plain data. Each ioctl writes
    // the union member read immediately after success. Bound the name.
    unsafe {
        let mut req: libc::ifreq = std::mem::zeroed();
        if libc::ioctl(fd, libc::TUNGETIFF, &mut req) != 0 {
            return Err(TUN);
        }
        let flags = i32::from(req.ifr_ifru.ifru_flags);
        let bytes = req.ifr_name.map(|c| c.to_ne_bytes()[0]);
        if bytes.get(..name.len()) != Some(name.as_bytes())
            || bytes.get(name.len()) != Some(&0)
            || flags & (libc::IFF_TUN | libc::IFF_TAP | libc::IFF_DETACH_QUEUE | libc::IFF_VNET_HDR)
                != libc::IFF_TUN
            || libc::ioctl(3, libc::SIOCGIFMTU as _, &mut req) != 0
            || req.ifr_ifru.ifru_mtu != i32::from(mtu)
        {
            return Err(TUN);
        }
    }
    device_flags(name)
}

fn descriptors(cfg: &Config) -> Check<()> {
    let mut interfaces = BTreeMap::new();
    for (index, peer) in cfg.peers.iter().enumerate() {
        let (local, remote) = match peer.transport {
            Transport::Tcp => {
                let s = TcpStream::from(duplicate(index, libc::SOCK_STREAM)?);
                (s.local_addr(), s.peer_addr())
            }
            Transport::Udp => {
                let s = UdpSocket::from(duplicate(index, libc::SOCK_DGRAM)?);
                (s.local_addr(), s.peer_addr())
            }
        };
        if local.ok() != Some(peer.local) || remote.ok() != Some(peer.remote) {
            return Err(SOCKET);
        }
        for t in &peer.tunnels {
            interfaces.insert(&t.interface, t.mtu);
        }
    }
    for (index, (name, mtu)) in interfaces.into_iter().enumerate() {
        tun(
            i32::try_from(3 + cfg.peers.len() + index).map_err(|_| TUN)?,
            name,
            mtu,
        )?;
    }
    Ok(())
}

fn read_handle(name: &str, output: &mut [u8]) -> Check<()> {
    let path = Path::new("/run/credentials/usg-iped").join(name);
    read_restricted(&path, output)
}

fn read_restricted(path: &Path, output: &mut [u8]) -> Check<()> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)
        .map_err(|_| HANDLE)?;
    let meta = file.metadata().map_err(|_| HANDLE)?;
    // SAFETY: geteuid takes no arguments and has no failure return.
    if !meta.is_file()
        || meta.uid() != unsafe { libc::geteuid() }
        || meta.mode() & 0o7777 != 0o400
        || meta.nlink() != 1
        || meta.len() != output.len() as u64
    {
        return Err(HANDLE);
    }
    file.read_exact(output).map_err(|_| HANDLE)
}

pub(super) fn preflight(cfg: &Config) -> Check<()> {
    credentials::startup(cfg, controls, descriptors, &mut read_handle)?;
    Ok(())
}

fn extra_start(cfg: &Config) -> usize {
    let interfaces = cfg
        .peers
        .iter()
        .flat_map(|p| p.tunnels.iter().map(|t| &t.interface))
        .collect::<std::collections::BTreeSet<_>>();
    cfg.peers.len() + interfaces.len()
}
fn udp_sockets(cfg: &Config, i: usize) -> Check<Sockets> {
    let p = &cfg.peers[i];
    let extra = extra_start(cfg)
        + 2 * cfg.peers[..i]
            .iter()
            .filter(|p| p.transport == Transport::Udp)
            .count();
    let ike = UdpSocket::from(duplicate(i, libc::SOCK_DGRAM)?);
    let floated = UdpSocket::from(duplicate(extra, libc::SOCK_DGRAM)?);
    let raw = UdpSocket::from(duplicate(extra + 1, libc::SOCK_RAW)?);

    direct(&raw, p.local.ip(), p.remote.ip())?;
    let port = |mut a: std::net::SocketAddr| {
        a.set_port(4500);
        a
    };
    if floated.local_addr().ok() != Some(port(p.local))
        || floated.peer_addr().ok() != Some(port(p.remote))
    {
        return Err(SOCKET);
    }
    Ok(Sockets::Udp {
        ike,
        floated,
        direct: Some(raw),
    })
}

// Outer mode adds a floated UDP socket and a direct ESP socket per UDP
// binding after the common preflight descriptors, then one supervisor channel.
fn sockets(cfg: &Config) -> Check<(Vec<Sockets>, OwnedFd)> {
    let extra = extra_start(cfg);
    let last = extra
        + 2 * cfg
            .peers
            .iter()
            .filter(|p| p.transport == Transport::Udp)
            .count();
    // Validate the full range before keeping duplicates. A duplicate must
    // never occupy a missing supervisor descriptor.
    for index in 0..=last {
        // SAFETY: F_GETFD only queries an integer descriptor.
        if unsafe { libc::fcntl((index + 3) as i32, libc::F_GETFD) } < 0 {
            return Err(SOCKET);
        }
    }
    let broker = duplicate(last, libc::SOCK_SEQPACKET)?;
    let mut all = Vec::with_capacity(cfg.peers.len());
    for (i, p) in cfg.peers.iter().enumerate() {
        all.push(match p.transport {
            Transport::Tcp => Sockets::Tcp(TcpStream::from(duplicate(i, libc::SOCK_STREAM)?)),
            Transport::Udp => udp_sockets(cfg, i)?,
        })
    }
    Ok((all, broker))
}

// A trusted supervisor supplies a replacement connection for a retired slot.
// Accept one index byte (high bit requests SA continuation) and one descriptor.
fn replacement(channel: &OwnedFd) -> Check<Option<(usize, OwnedFd)>> {
    // SAFETY: the sole iovec is writable for one byte. Storage is aligned
    // for cmsghdr, with msg_controllen limited to exactly one int of data.
    // Linux closes excess descriptors on truncation. Adopt the delivered
    // descriptor before checking the remaining fields so errors drop it.
    unsafe {
        let mut index = 0u8;
        let mut iov = libc::iovec {
            iov_base: std::ptr::addr_of_mut!(index).cast(),
            iov_len: 1,
        };
        let mut control = [0usize; 8];
        let mut msg: libc::msghdr = std::mem::zeroed();
        let size = libc::CMSG_LEN(size_of::<i32>() as u32) as usize;
        if size > size_of_val(&control) {
            return Err(SOCKET);
        }
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = size as _;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        let n = libc::recvmsg(
            channel.as_raw_fd(),
            &mut msg,
            libc::MSG_DONTWAIT | libc::MSG_CMSG_CLOEXEC,
        );
        if n < 0 {
            return match std::io::Error::last_os_error().kind() {
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted => Ok(None),
                _ => Err(SOCKET),
            };
        }
        let c = libc::CMSG_FIRSTHDR(&msg);
        if c.is_null()
            || (*c).cmsg_level != libc::SOL_SOCKET
            || (*c).cmsg_type != libc::SCM_RIGHTS
            || (*c).cmsg_len as usize != size
        {
            return Err(SOCKET);
        }
        let fd = OwnedFd::from_raw_fd(libc::CMSG_DATA(c).cast::<i32>().read_unaligned());
        if n != 1 || msg.msg_flags & (libc::MSG_CTRUNC | libc::MSG_TRUNC) != 0 {
            return Err(SOCKET);
        }
        Ok(Some((usize::from(index), fd)))
    }
}

fn attach(cfg: &Config, r: &mut Registry, index: usize, sockets: Sockets) -> Check<Link> {
    let (c, iv) = credentials::load(&cfg.peers[index], &mut read_handle)?;
    let k = r.admit(index, c, iv)?;
    match Link::attach(r, k, sockets) {
        Ok(link) => Ok(link),
        Err(e) => {
            r.remove(k)?;
            Err(e)
        }
    }
}

fn reconnect(
    cfg: &Config,
    registry: &mut Registry,
    links: &mut [Option<Link>],
    request: usize,
    fd: OwnedFd,
) -> Check<()> {
    let index = request & 0x7f;
    let resume = request & 0x80 != 0;
    let peer = cfg.peers.get(index).ok_or(SOCKET)?;
    if peer.transport != Transport::Tcp {
        return Err(SOCKET);
    }
    verify(fd.as_raw_fd(), libc::SOCK_STREAM)?;
    let stream = TcpStream::from(fd);
    if resume {
        return links[index]
            .as_mut()
            .ok_or(SOCKET)?
            .offer_resume(registry, stream);
    }
    if stream.local_addr().ok() != Some(peer.local) || stream.peer_addr().ok() != Some(peer.remote)
    {
        return Err(SOCKET);
    }
    if let Some(link) = &links[index] {
        if link.connected() {
            return Err(SOCKET);
        }
        registry.remove(link.key())?;
        links[index] = None;
    }
    links[index] = Some(attach(cfg, registry, index, Sockets::Tcp(stream))?);
    Ok(())
}

use super::session::tun::{Devices, Pump};
use usg_ipe::ike_fsm::Audit;

fn interface(index: usize) -> Check<fs::File> {
    // SAFETY: the inherited TUN was validated before any descriptors were
    // retained. Only the fresh duplicate is owned. Set nonblocking once.
    unsafe {
        let fd = libc::fcntl((3 + index) as i32, libc::F_DUPFD_CLOEXEC, 3);
        if fd < 0 {
            return Err(TUN);
        }
        let file = fs::File::from_raw_fd(fd);
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags < 0 || libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err(TUN);
        }
        Ok(file)
    }
}

fn stopping() -> Check<bool> {
    // SAFETY: the process is single-threaded. Read the pending blocked
    // signals without installing asynchronous handlers.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        if libc::sigpending(&mut set) != 0 {
            return Err(POLICY);
        }
        match (
            libc::sigismember(&set, libc::SIGTERM),
            libc::sigismember(&set, libc::SIGINT),
        ) {
            (0, 0) => Ok(false),
            (1, _) | (_, 1) => Ok(true),
            _ => Err(POLICY),
        }
    }
}

// One best-effort, nonblocking event per record. No application log files.
fn event(
    channel: &OwnedFd,
    id: u64,
    category: &'static str,
    direction: &'static str,
    outcome: &'static str,
) {
    export(channel, id, category, direction, outcome, 0);
}

fn export(
    channel: &OwnedFd,
    id: u64,
    category: &'static str,
    direction: &'static str,
    outcome: &'static str,
    overwrites: u64,
) {
    use std::sync::atomic::{AtomicU64, Ordering};
    static LOST: AtomicU64 = AtomicU64::new(0);
    let lost = LOST.load(Ordering::Relaxed);
    let utc = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    use std::io::Write;
    let mut buf = [0u8; 192];
    let mut out = &mut buf[..];
    if write!(
        out,
        "utc={utc} id={id:016x} category={category} direction={direction} outcome={outcome} overwritten={overwrites} export_lost={lost}"
    )
    .is_err()
    {
        return;
    }
    let n = 192 - out.len();
    // SAFETY: send borrows the initialized prefix during the call only.
    // Lost diagnostics must never block the scheduler.
    let sent = unsafe {
        libc::send(
            channel.as_raw_fd(),
            buf.as_ptr().cast(),
            n,
            libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
        )
    };
    if sent != n as isize {
        LOST.store(lost.saturating_add(1), Ordering::Relaxed);
    }
}

fn report(r: &mut Registry, link: &Link, channel: &OwnedFd) {
    let key = link.key();
    for _ in 0..32 {
        let Ok((Some(a), dropped)) = r.audit(key) else {
            break;
        };
        let (category, direction, outcome) = match a {
            Audit::InvalidKem | Audit::AuthenticationFailed => ("authentication", "in", "rejected"),
            Audit::ChildRejected(_) | Audit::InstallFailed => ("child", "local", "rejected"),
            Audit::StateNotFound => ("state", "in", "missing"),
            Audit::FragmentExpired => ("fragment", "in", "expired"),
            Audit::SoftQueued => ("lifetime", "local", "queued"),
            Audit::ChildActivated => ("child", "local", "active"),
            Audit::ChildErased => ("child", "local", "erased"),
            Audit::ChildExpiredErased => ("lifetime", "local", "erased"),
            Audit::ChildKeymatErased => ("keymat", "local", "erased"),
            Audit::RekeyInputsErased => ("rekey-inputs", "local", "erased"),
            Audit::SessionErased => ("session", "local", "erased"),
            Audit::IkeRotated => ("ike", "local", "rotated"),
        };
        export(
            channel,
            link.correlation(),
            category,
            direction,
            outcome,
            dropped,
        );
    }
}

fn poll_links(
    cfg: &Config,
    r: &mut Registry,
    links: &mut [Option<Link>],
    channel: &OwnedFd,
    draining: bool,
    forwarding: bool,
) {
    for (index, slot) in links.iter_mut().enumerate() {
        let Some(link) = slot else { continue };
        if forwarding {
            report(r, link, channel)
        }
        let was_connected = link.connected();
        let path_changes = link.path_changes();
        if link.poll(r).is_ok() {
            if was_connected && !link.connected() {
                if forwarding {
                    event(channel, link.correlation(), "binding", "local", "detached");
                } else {
                    eprintln!("outer binding detached");
                }
            } else if path_changes != link.path_changes() && forwarding {
                event(channel, link.correlation(), "binding", "local", "resumed");
            }
            continue;
        }
        if forwarding {
            event(channel, link.correlation(), "binding", "local", "retired")
        } else {
            eprintln!("outer binding retired")
        }
        *slot = None;
        if !draining && cfg.peers[index].transport == Transport::Udp {
            match udp_sockets(cfg, index).and_then(|s| attach(cfg, r, index, s)) {
                Ok(link) => *slot = Some(link),
                Err(_) => event(channel, 0, "admission", "local", "failed"),
            }
        }
    }
}

fn begin_drain(
    deadline: &mut Option<u64>,
    ms: u64,
    registry: &mut Registry,
    pump: &mut Option<Pump>,
    channel: &OwnedFd,
) -> Check<bool> {
    if deadline.is_none() && stopping()? {
        *deadline = Some(ms.saturating_add(2000));
        registry.drain();
        *pump = None;
        event(channel, 0, "service", "local", "draining");
    }
    Ok(deadline.is_some_and(|end| ms >= end))
}

fn install_tuns(cfg: &Config, registry: &mut Registry, forwarding: bool) -> Check<Option<Pump>> {
    if !forwarding {
        return Ok(None);
    }
    let devices = Devices::compile(cfg, |i| interface(cfg.peers.len() + i))?;
    Ok(Some(Pump::install(registry, devices)))
}

pub(super) fn outer(cfg: &Config, forwarding: bool) -> Check<()> {
    controls()?;
    descriptors(cfg)?;
    let (all, channel) = sockets(cfg)?;
    let mut registry = Registry::new(cfg)?;
    let mut pump = install_tuns(cfg, &mut registry, forwarding)?;
    let mut links = Vec::with_capacity(all.len());
    for (i, s) in all.into_iter().enumerate() {
        if stopping()? {
            return Ok(());
        }
        links.push(Some(attach(cfg, &mut registry, i, s)?));
    }
    let clock = std::time::Instant::now();
    let mut deadline = None;
    loop {
        let ms = u64::try_from(clock.elapsed().as_millis()).map_err(|_| POLICY)?;
        if begin_drain(&mut deadline, ms, &mut registry, &mut pump, &channel)?
            || (deadline.is_some() && links.iter().all(Option::is_none))
        {
            drop(links);
            drop(registry);
            event(&channel, 0, "service", "local", "stopped");
            return Ok(());
        }
        for _ in 0..links.len() {
            match registry.step(ms) {
                Ok(None) => break,
                Ok(Some(_)) => (),
                Err(_) => event(&channel, 0, "session", "local", "retired"),
            }
        }
        poll_links(
            cfg,
            &mut registry,
            &mut links,
            &channel,
            deadline.is_some(),
            forwarding,
        );
        if let Some(p) = &mut pump {
            p.poll(&mut registry, &mut links)?
        }
        if deadline.is_none()
            && let Some((index, fd)) = replacement(&channel)?
            && reconnect(cfg, &mut registry, &mut links, index, fd).is_err()
        {
            if forwarding {
                event(&channel, 0, "replacement", "in", "rejected")
            } else {
                eprintln!("replacement rejected")
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;

    #[test]
    fn restricted_file_modes_and_length() {
        use std::io::Write;
        use std::os::unix::fs::PermissionsExt;
        let path = std::env::temp_dir().join(format!("ipe-synthetic-{}", std::process::id()));
        let mut file = fs::File::create_new(&path).unwrap();
        file.write_all(&[7; 32]).unwrap();
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .unwrap();
        let mut buf = [0; 32];
        assert_eq!(read_restricted(&path, &mut buf), Err(HANDLE));
        assert_eq!(buf, [0; 32]);
        file.set_permissions(fs::Permissions::from_mode(0o400))
            .unwrap();
        assert_eq!(read_restricted(&path, &mut buf[..31]), Err(HANDLE));
        read_restricted(&path, &mut buf).unwrap();
        assert_eq!(buf, [7; 32]);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn status_and_wrong_descriptor() {
        let status = "Uid: 10 10 10 10\nGid: 11 11 11 11\nCapInh: 0\nCapPrm: 0\nCapEff: 0\nCapAmb: 0\nTracerPid: 0\nThreads: 1";
        check_status(status).unwrap();
        for invalid in [
            status.replace("10", "0"),
            status.replace("CapEff: 0", "CapEff: 1"),
            status.replace("Threads: 1", "Threads: 2"),
        ] {
            assert_eq!(check_status(&invalid), Err(POLICY));
        }
        let wrong = fs::File::open("/dev/null").unwrap();
        assert!(duplicate(wrong.as_raw_fd() as usize - 3, libc::SOCK_STREAM).is_err());
        assert_eq!(tun(wrong.as_raw_fd(), "tun0", 1400), Err(TUN));
    }
}

#[cfg(test)]
#[test]
fn supervisor_replacement_owns_one_descriptor() {
    // SAFETY: a private socketpair, one borrowed send descriptor and a
    // suitably aligned control buffer. The kernel copies the descriptor.
    unsafe {
        let mut fds = [-1; 2];
        assert_eq!(
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                0,
                fds.as_mut_ptr()
            ),
            0
        );
        let [a, b] = fds.map(|n| OwnedFd::from_raw_fd(n));
        verify(b.as_raw_fd(), libc::SOCK_SEQPACKET).unwrap();
        assert!(replacement(&b).unwrap().is_none());
        let mut msg: libc::msghdr = std::mem::zeroed();
        let mut index = 7u8;
        let mut iov = libc::iovec {
            iov_base: std::ptr::addr_of_mut!(index).cast(),
            iov_len: 1,
        };
        let mut control = [0usize; 8];
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = libc::CMSG_SPACE(4) as _;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        let header = libc::CMSG_FIRSTHDR(&msg);
        assert!(!header.is_null());
        (*header).cmsg_len = libc::CMSG_LEN(4) as _;
        (*header).cmsg_type = libc::SCM_RIGHTS;
        (*header).cmsg_level = libc::SOL_SOCKET;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        libc::CMSG_DATA(header)
            .cast::<i32>()
            .write_unaligned(stream.as_raw_fd());
        assert_eq!(libc::sendmsg(a.as_raw_fd(), &msg, 0), 1);
        let (slot, fd) = replacement(&b).unwrap().unwrap();
        assert_eq!(slot, 7);
        verify(fd.as_raw_fd(), libc::SOCK_STREAM).unwrap();
        assert_eq!(libc::fcntl(fd.as_raw_fd(), libc::F_GETFD), libc::FD_CLOEXEC);
        drop(stream);
        assert_eq!(
            TcpStream::from(fd).peer_addr().unwrap(),
            listener.local_addr().unwrap()
        );
    }
}

//! Private namespace acceptance fixture. Test keys never leave the lab tmpfs.
use super::lab::{attach, channel, high_fd};
use std::{
    fs::{self, File},
    io::{self, Write},
    net::{TcpListener, TcpStream},
    os::{
        fd::AsRawFd,
        unix::{
            fs::OpenOptionsExt,
            process::{CommandExt, ExitStatusExt},
        },
    },
    process::Command,
};
use usg_ipe::crypto::{Provider, RustCrypto, Scheme, Secret};

pub fn keys() -> io::Result<()> {
    for side in ["left", "right", "third"] {
        let mut key = Secret::random(32).unwrap();
        let pin = RustCrypto.signing_key_into(Scheme::Ml87, &mut key).unwrap();
        for (kind, data) in [("seed", key.expose()), ("pin", pin.as_slice())] {
            File::options()
                .write(true)
                .create_new(true)
                .mode(0o400)
                .open(format!("/run/credentials/usg-iped/{side}-{kind}"))?
                .write_all(data)?;
        }
    }
    Ok(())
}

fn configuration(a: usize, b: usize, s: &TcpStream, profile: &str) -> io::Result<String> {
    let names = ["left", "right", "third"];
    let (side, other) = (names[a], names[b]);
    let role = if a == 1 || b == 2 {
        "responder"
    } else {
        "initiator"
    };
    let mut text = format!(
        "[[peers]]
id = '{other}'
profile = '{profile}'
role = '{role}'
local = '{}'
remote = '{}'
transport = 'tcp'
local_id = '{side}'
peer_id = '{other}'
signing_ref = '{side}-seed'
pin_ref = '{other}-pin'
",
        s.local_addr()?,
        s.peer_addr()?
    );
    if a == 2 {
        text.push_str("ike_rekey_secs = 2\n");
    }
    let (soft, hard) = if std::path::Path::new("expire").exists() {
        if a == 1 { (2, 4) } else { (10, 30) }
    } else {
        (3, 30)
    };
    for (id, local, remote) in [
        ("v4", format!("10.{a}.0.0/24"), format!("10.{b}.0.0/24")),
        (
            "v6",
            format!("2001:db8:{a}::/64"),
            format!("2001:db8:{b}::/64"),
        ),
    ] {
        text.push_str(&format!(
            "
[[peers.tunnels]]
id = '{id}'
interface = 'tun0'
local = '{local}'
remote = '{remote}'
mtu = 1400
soft_secs = {soft}
hard_secs = {hard}
soft_bytes = 10000000
hard_bytes = 20000000
"
        ));
    }
    Ok(text)
}

fn connect(addr: &str, local: [u8; 4], remote: [u8; 4]) -> io::Result<TcpStream> {
    if let Ok(port) = fs::read_to_string("old-port") {
        return super::lab::reconnect(port.parse().unwrap(), local, remote, 4500);
    }
    let stream = TcpStream::connect(addr)?;
    fs::write("port", stream.local_addr()?.port().to_string())?;
    // SAFETY: ensure abrupt death of the lab client resets its test
    // connection. The option references a live linger structure.
    let opt = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    if unsafe {
        libc::setsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            std::ptr::addr_of!(opt).cast(),
            size_of_val(&opt) as _,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(stream)
}

pub fn node(left: bool) -> io::Result<()> {
    let addr = "192.0.2.2:4500";
    let listener = if left {
        None
    } else {
        Some(TcpListener::bind(addr)?)
    };
    let stream = if let Some(l) = &listener {
        File::create_new("ready")?;
        l.accept()?.0
    } else {
        connect(addr, [192, 0, 2, 1], [192, 0, 2, 2])?
    };
    let (a, b) = if left { (0, 1) } else { (1, 0) };
    run(
        configuration(a, b, &stream, "pure")?,
        vec![stream],
        listener,
    )
}

pub fn mesh(a: usize) -> io::Result<()> {
    let mut text = String::new();
    let mut streams = Vec::new();
    let mut recovery = None;
    for &b in if a == 0 { &[1, 2][..] } else { &[0][..] } {
        let endpoint = if a == 1 || b == 1 {
            "192.0.2.2:4500"
        } else {
            "198.51.100.1:4500"
        };
        let stream = if a == 1 || b == 2 {
            let listener = TcpListener::bind(endpoint)?;
            File::create_new("ready")?;
            let stream = listener.accept()?.0;
            if b == 2 {
                recovery = Some(listener);
            }
            stream
        } else if a == 2 {
            connect(endpoint, [198, 51, 100, 2], [198, 51, 100, 1])?
        } else {
            TcpStream::connect(endpoint)?
        };
        let profile = if std::path::Path::new("mixed").exists() && (a == 2 || b == 2) {
            "hybrid"
        } else {
            "pure"
        };
        text.push_str(&configuration(a, b, &stream, profile)?);
        streams.push(stream);
    }
    run(text, streams, recovery)
}

fn run(config: String, streams: Vec<TcpStream>, listener: Option<TcpListener>) -> io::Result<()> {
    let sample = include_str!("../../config/example.toml");
    let limits = sample.split_once("[[peers]]").unwrap().0;
    File::create_new("service.toml")?.write_all(format!("{limits}{config}").as_bytes())?;
    let dev = attach("tun0", libc::IFF_TUN | libc::IFF_NO_PI)?;
    let [control, broker] = channel()?;
    let index = u8::try_from(streams.len() - 1).unwrap();
    let mut fds = Vec::new();
    for s in &streams {
        fds.push(high_fd(s.as_raw_fd())?);
    }
    fds.push(high_fd(dev.as_raw_fd())?);
    fds.push(high_fd(broker.as_raw_fd())?);
    let daemon = std::env::current_exe()?.with_file_name("usg-iped");
    let mut cmd = Command::new(daemon);
    cmd.env_clear().args(["serve", "--config", "service.toml"]);
    // SAFETY: use only async-signal-safe duplication of distinct descriptors.
    unsafe {
        cmd.pre_exec(move || {
            for (i, f) in fds.iter().enumerate() {
                if libc::dup2(f.as_raw_fd(), 3 + i as i32) < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn()?;
    drop((cmd, broker, streams, dev));
    File::create_new("pid")?.write_all(child.id().to_string().as_bytes())?;
    let mut records = Vec::new();
    if let Some(l) = listener
        && std::path::Path::new("recover").exists()
    {
        let fresh = l.accept()?.0;
        collect(&control, &mut records)?;
        assert!(
            std::str::from_utf8(&records)
                .unwrap()
                .contains("outcome=detached")
        );
        super::lab::handoff(&control, fresh.as_raw_fd(), index)?;
    }
    if std::path::Path::new("expire").exists() {
        let mut live = File::create_new("events-live")?;
        for _ in 0..1000 {
            let written = records.len();
            collect(&control, &mut records)?;
            if records.len() > 128 * 192 {
                return Err(io::Error::other("expiry fixture audit limit exceeded"));
            }
            live.write_all(&records[written..])?;
            if child.try_wait()?.is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }
    let status = child.wait()?;
    collect(&control, &mut records)?;
    fs::write("events", records)?;
    if let Some(signal) = status.signal() {
        fs::write(
            "termination",
            format!("signal={signal} core={}\n", status.core_dumped()),
        )?;
    }
    if !status.success() {
        return Err(io::Error::other("lab service exited unsuccessfully"));
    }
    Ok(())
}
fn collect(control: &std::os::fd::OwnedFd, records: &mut Vec<u8>) -> io::Result<()> {
    for _ in 0..128 {
        let mut buf = [0u8; 192];
        // SAFETY: bounded, nonblocking read into a live byte array.
        let n = unsafe {
            libc::recv(
                control.as_raw_fd(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                libc::MSG_DONTWAIT,
            )
        };
        if n <= 0 {
            break;
        }
        records.extend_from_slice(&buf[..n as usize]);
        records.push(b'\n');
    }
    Ok(())
}

// Test adapter. Frames opaque packets using RFC 9329 sections 3 and 4.
use std::{
    io::{self, Read, Write},
    net::{TcpStream, UdpSocket},
    path::Path,
    time::{Duration, Instant},
};

const LOCAL: &str = "192.0.2.1";
const PEER: &str = "192.0.2.2";
const MARKER: [u8; 4] = [0; 4];

fn datagram(port: u16) -> io::Result<UdpSocket> {
    let socket = UdpSocket::bind((LOCAL, port))?;
    socket.connect((PEER, port))?;
    socket.set_nonblocking(true)?;
    Ok(socket)
}

#[cfg(target_os = "linux")]
fn replacement() -> io::Result<TcpStream> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    let address = |last, port: u16| libc::sockaddr_in {
        sin_family: libc::AF_INET as _,
        sin_port: port.to_be(),
        sin_addr: libc::in_addr {
            s_addr: u32::from_ne_bytes([192, 0, 2, last]),
        },
        sin_zero: [0; 8],
    };
    let (local, remote) = (address(3, 0), address(1, 4500));
    let size = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    // SAFETY: socket creates a new descriptor. Each subsequent address is an
    // initialized sockaddr_in with its actual size.
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let socket = OwnedFd::from_raw_fd(fd);
        if libc::bind(socket.as_raw_fd(), (&raw const local).cast(), size) != 0
            || libc::connect(socket.as_raw_fd(), (&raw const remote).cast(), size) != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(socket.into())
    }
}

#[cfg(not(target_os = "linux"))]
fn replacement() -> io::Result<TcpStream> {
    Err(io::Error::other("reconnect fixture requires Linux"))
}

fn start_stream(stream: &mut TcpStream) -> io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_millis(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(1)))?;
    stream.write_all(b"IKETCP")
}

fn main() -> io::Result<()> {
    let ike = datagram(500)?;
    let floated = datagram(4500)?;
    let mut stream = TcpStream::connect((LOCAL, 4500))?;
    start_stream(&mut stream)?;
    let mut udp_floated = false;
    let mut seen = [[0_u64; 2]; 2];
    let mut scratch = [0_u8; 65535];
    let mut pending = Vec::with_capacity(65535 * 2);
    let mut last_esp = Vec::new();
    let mut last_ike = Vec::new();
    let mut last_reply = Vec::new();
    let mut expected_duplicate = None;
    let mut displaced = None;
    let mut detached = false;
    let mut held_fragment: Option<Vec<u8>> = None;
    let deadline = Instant::now() + Duration::from_secs(170);
    while Instant::now() < deadline {
        if Path::new("detach-esp").exists() {
            std::fs::remove_file("detach-esp")?;
            stream.write_all(&[0])?;
            stream.shutdown(std::net::Shutdown::Both)?;
            detached = true;
        }
        if Path::new("use-displaced").exists() {
            std::fs::remove_file("use-displaced")?;
            let old = displaced
                .as_mut()
                .ok_or_else(|| io::Error::other("no overlapping stream"))?;
            std::mem::swap(&mut stream, old);
            pending.clear();
            println!("TCP fixture reused the displaced stream");
        }
        for flag in ["resume-esp", "resume-ike"] {
            if !Path::new(flag).exists() {
                continue;
            }
            std::fs::remove_file(flag)?;
            let old = stream.local_addr()?;
            let prior = std::mem::replace(&mut stream, replacement()?);
            if flag == "resume-ike" {
                displaced = Some(prior);
            }
            detached = false;
            let next = stream.local_addr()?;
            if old.port() == next.port() || (flag == "resume-esp" && old.ip() == next.ip()) {
                return Err(io::Error::other("fixture source tuple did not change"));
            }
            pending.clear();
            start_stream(&mut stream)?;
            if flag == "resume-esp" {
                if last_esp.is_empty() {
                    return Err(io::Error::other("missing prior ESP fixture packet"));
                }
                write_record(&mut stream, &last_esp, true)?;
            } else {
                if last_ike.is_empty() || last_reply.is_empty() || !udp_floated {
                    return Err(io::Error::other("missing prior protected IKE exchange"));
                }
                write_record(&mut stream, &last_ike, true)?;
                expected_duplicate = Some(last_reply.clone());
            }
            println!("TCP fixture opened {flag} from {old} to {next}");
        }
        if detached {
            std::thread::sleep(Duration::from_millis(5));
            continue;
        }
        if !Path::new("hold-final").exists()
            && let Some(fragment) = held_fragment.take()
        {
            write_record(&mut stream, &fragment, true)?;
        }
        for (socket, floated_port) in [(&ike, false), (&floated, true)] {
            let length = match socket.recv(&mut scratch) {
                Ok(length) => length,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                Err(error) => return Err(error),
            };
            let packet = &scratch[..length];
            if packet == [0xff] {
                continue;
            }
            let control = !floated_port || packet.starts_with(&MARKER);
            if control {
                udp_floated = floated_port;
                last_ike.clear();
                last_ike.extend_from_slice(packet);
            } else {
                last_esp.clear();
                last_esp.extend_from_slice(packet);
            }
            if control
                && floated_port
                && Path::new("hold-final").exists()
                && packet.get(20) == Some(&53)
                && packet.get(36..38) == packet.get(38..40)
            {
                if held_fragment.is_none() {
                    println!("TCP fixture withheld the final protected IKE fragment");
                }
                held_fragment = Some(packet.to_vec());
            } else {
                write_record(&mut stream, packet, floated_port)?;
            }
            seen[0][usize::from(!control)] += 1;
        }

        match stream.read(&mut scratch) {
            Ok(0) if pending.is_empty() => {
                println!(
                    "TCP records to responder: IKE={} ESP={}; from responder: IKE={} ESP={}",
                    seen[0][0], seen[0][1], seen[1][0], seen[1][1]
                );
                return Ok(());
            }
            Ok(0) => return Err(io::Error::other("truncated response record")),
            Ok(count) => pending.extend_from_slice(&scratch[..count]),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(error) => return Err(error),
        }
        let mut consumed = 0;
        while let Some(header) = pending[consumed..].first_chunk::<2>() {
            let length = usize::from(u16::from_be_bytes(*header));
            if length < 2 {
                return Err(io::Error::other("invalid TCP record length"));
            }
            let Some(record) = pending.get(consumed + 2..consumed + length) else {
                break;
            };
            consumed += length;
            if record.is_empty() {
                continue;
            }
            let control = record.starts_with(&MARKER);
            if control {
                if let Some(expected) = expected_duplicate.take() {
                    if expected != record {
                        return Err(io::Error::other("cached IKE reply differed"));
                    }
                    println!("PASS identical cached IKE reply on candidate TCP stream");
                }
                last_reply.clear();
                last_reply.extend_from_slice(record);
            }
            if control && !udp_floated {
                ike.send(&record[4..])?;
            } else {
                floated.send(record)?;
            }
            seen[1][usize::from(!control)] += 1;
        }
        pending.drain(..consumed);
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "framing lab timed out",
    ))
}

fn write_record(stream: &mut TcpStream, packet: &[u8], marker_present: bool) -> io::Result<()> {
    let length = u16::try_from(2 + packet.len() + if marker_present { 0 } else { 4 })
        .map_err(|_| io::Error::other("record exceeds RFC 9329 length"))?;
    stream.write_all(&length.to_be_bytes())?;
    if !marker_present {
        stream.write_all(&MARKER)?;
    }
    stream.write_all(packet)
}

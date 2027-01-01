// Test adapter. Frames opaque packets using RFC 9329 sections 3 and 4.
use std::{
    io::{self, Read, Write},
    net::{TcpStream, UdpSocket},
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

fn main() -> io::Result<()> {
    let ike = datagram(500)?;
    let floated = datagram(4500)?;
    let mut stream = TcpStream::connect((LOCAL, 4500))?;
    stream.set_read_timeout(Some(Duration::from_millis(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(1)))?;
    stream.write_all(b"IKETCP")?;
    let mut udp_floated = false;
    let mut seen = [[0_u64; 2]; 2];
    let mut scratch = [0_u8; 65535];
    let mut pending = Vec::with_capacity(65535 * 2);
    let deadline = Instant::now() + Duration::from_secs(90);
    while Instant::now() < deadline {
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
            }
            let record_len = u16::try_from(2 + length + if floated_port { 0 } else { 4 })
                .map_err(|_| io::Error::other("record exceeds RFC 9329 length"))?;
            stream.write_all(&record_len.to_be_bytes())?;
            if !floated_port {
                stream.write_all(&MARKER)?;
            }
            stream.write_all(packet)?;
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

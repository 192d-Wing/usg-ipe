//! RFC 7296 §2.23, RFC 3948 and RFC 9329. The caller owns the sockets.
use crate::crypto::{Error, Result};
use std::net::SocketAddr;
pub fn nat_detection(i: u64, r: u64, addr: SocketAddr) -> [u8; 20] {
    use sha1::{Digest, Sha1};
    let mut d = Sha1::new();
    d.update(i.to_be_bytes());
    d.update(r.to_be_bytes());
    match addr.ip() {
        std::net::IpAddr::V4(a) => d.update(a.octets()),
        std::net::IpAddr::V6(a) => d.update(a.octets()),
    }
    d.update(addr.port().to_be_bytes());
    d.finalize().into()
}
#[derive(PartialEq, Debug)]
pub enum Frame<'a> {
    Ike(&'a [u8]),
    Esp(&'a [u8]),
    Keepalive,
}
pub fn udp4500(data: &[u8]) -> Result<Frame<'_>> {
    match data {
        [255] => Ok(Frame::Keepalive),
        [0, 0, 0, 0, rest @ ..] if rest.len() >= 28 => Ok(Frame::Ike(rest)),
        _ if data.len() >= 8 && data[..4] != [0; 4] => Ok(Frame::Esp(data)),
        _ => Err(Error),
    }
}
impl Frame<'_> {
    pub fn udp(&self) -> Vec<u8> {
        match self {
            Self::Ike(b) => [&[0; 4][..], b].concat(),
            Self::Esp(b) => b.to_vec(),
            Self::Keepalive => vec![255],
        }
    }
    pub fn tcp(&self) -> Result<Vec<u8>> {
        let body = self.udp();
        let len = u16::try_from(body.len() + 2).map_err(|_| Error)?;
        Ok([&len.to_be_bytes()[..], &body].concat())
    }
}
pub const TCP_PREFIX: &[u8; 6] = b"IKETCP";
/// Accept arbitrarily split records. Close the connection on any error.
pub struct Stream {
    prefix: bool,
    buf: Vec<u8>,
}
impl Stream {
    pub fn new(originator: bool) -> Self {
        Self {
            prefix: !originator,
            buf: Vec::with_capacity(65535),
        }
    }
    pub fn feed(&mut self, mut data: &[u8], mut emit: impl FnMut(Frame<'_>)) -> Result<()> {
        while !data.is_empty() {
            let n = if self.prefix {
                6
            } else if self.buf.len() < 2 {
                2
            } else {
                u16::from_be_bytes([self.buf[0], self.buf[1]]) as usize
            };
            if n < 2 {
                return Err(Error);
            }
            let take = (n - self.buf.len()).min(data.len());
            self.buf.extend(&data[..take]);
            data = &data[take..];
            if self.buf.len() < n {
                break;
            }
            if self.prefix {
                if self.buf != TCP_PREFIX {
                    return Err(Error);
                }
                self.prefix = false
            } else if n == 2 {
                match u16::from_be_bytes([self.buf[0], self.buf[1]]) {
                    0 | 1 => return Err(Error),
                    2 => (),
                    _ => continue,
                }
            } else {
                emit(udp4500(&self.buf[2..])?)
            }
            self.buf.clear()
        }
        Ok(())
    }
}

impl Stream {
    /// Maximum next read that cannot consume bytes from a second record.
    pub fn read_limit(&self) -> usize {
        let n = if self.prefix {
            TCP_PREFIX.len()
        } else if self.buf.len() < 2 {
            2
        } else {
            usize::from(u16::from_be_bytes([self.buf[0], self.buf[1]]))
        };
        n.saturating_sub(self.buf.len())
    }
}

impl Frame<'_> {
    /// RFC 9329 and RFC 3948 framing into a caller-owned buffer.
    pub fn write_into(&self, tcp: bool, out: &mut [u8]) -> Result<usize> {
        let (data, marker) = match self {
            Self::Ike(b) if b.len() >= 28 => (*b, 4),
            Self::Esp(b) if b.len() >= 8 && b[..4] != [0; 4] => (*b, 0),
            Self::Keepalive if !tcp => (&[255][..], 0),
            _ => return Err(Error),
        };
        let prefix = if tcp { 2 } else { 0 };
        let len = prefix + marker + data.len();
        let n = u16::try_from(len).map_err(|_| Error)?;
        let out = out.get_mut(..len).ok_or(Error)?;
        if tcp {
            out[..2].copy_from_slice(&n.to_be_bytes())
        }
        out[prefix..prefix + marker].fill(0);
        out[prefix + marker..].copy_from_slice(data);
        Ok(len)
    }
}

//! RFC 7296 section 3. Views borrow packet bytes. Structural validation
//! alone never authorizes a proposal, identity or traffic selector.
use crate::crypto::Scheme;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u16)]
pub enum NotifyError {
    UnsupportedCritical = 1,
    InvalidMajorVersion = 5,
    InvalidSyntax = 7,
    NoProposalChosen = 14,
    InvalidKePayload = 17,
    AuthenticationFailed = 24,
    TsUnacceptable = 38,
}
use NotifyError::*;
pub type Result<T> = std::result::Result<T, NotifyError>;
fn require(ok: bool) -> Result<()> {
    ok.then_some(()).ok_or(InvalidSyntax)
}
fn take<'a>(b: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
    b.split_off(..n).ok_or(InvalidSyntax)
}
fn read<const N: usize>(b: &mut &[u8]) -> Result<[u8; N]> {
    take(b, N)?.try_into().map_err(|_| InvalidSyntax)
}
fn word(b: &mut &[u8]) -> Result<u16> {
    Ok(u16::from_be_bytes(read(b)?))
}
fn size(n: usize) -> Result<[u8; 2]> {
    Ok(u16::try_from(n).map_err(|_| InvalidSyntax)?.to_be_bytes())
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Header {
    pub initiator: u64,
    pub responder: u64,
    pub exchange: u8,
    pub flags: u8,
    pub id: u32,
}
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Payload<'a> {
    pub kind: u8,
    pub critical: bool,
    pub body: &'a [u8],
    pub inner: u8,
}
impl<'a> Payload<'a> {
    pub fn new(kind: u8, body: &'a [u8]) -> Self {
        Self {
            kind,
            body,
            critical: false,
            inner: 0,
        }
    }
}
#[derive(Debug, PartialEq)]
pub struct Message<'a> {
    pub header: Header,
    pub payloads: Vec<Payload<'a>>,
}
impl<'a> Message<'a> {
    pub fn parse(mut b: &'a [u8]) -> Result<Self> {
        let total = b.len();
        require(total <= 65535)?;
        let initiator = u64::from_be_bytes(read(&mut b)?);
        let responder = u64::from_be_bytes(read(&mut b)?);
        let [first, version, exchange, flags] = read(&mut b)?;
        if version >> 4 != 2 {
            return Err(InvalidMajorVersion);
        }
        let id = u32::from_be_bytes(read(&mut b)?);
        require(u32::from_be_bytes(read(&mut b)?) as usize == total)?;
        require(initiator != 0 && matches!(exchange, 34..=37 | 43 | 44))?;
        let header = Header {
            initiator,
            responder,
            exchange,
            flags,
            id,
        };
        let payloads = parse_chain(first, b, false)?;
        Ok(Self { header, payloads })
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        let h = self.header;
        let mut v = Vec::from(h.initiator.to_be_bytes());
        v.extend(h.responder.to_be_bytes());
        v.extend([
            self.payloads.first().map_or(0, |p| p.kind),
            0x20,
            h.exchange,
            h.flags & 0x38,
        ]);
        v.extend(h.id.to_be_bytes());
        v.extend([0; 4]);
        append_chain(&mut v, &self.payloads)?;
        let n = u32::try_from(v.len()).map_err(|_| InvalidSyntax)?;
        v[24..28].copy_from_slice(&n.to_be_bytes());
        Message::parse(&v)?;
        Ok(v)
    }
}
pub fn parse_chain(mut kind: u8, mut b: &[u8], inside: bool) -> Result<Vec<Payload<'_>>> {
    let mut out = vec![];
    while kind != 0 {
        let [next, flags] = read(&mut b)?;
        let len = word(&mut b)?.checked_sub(4).ok_or(InvalidSyntax)?;
        let body = take(&mut b, len as usize)?;
        let encrypted = matches!(kind, 46 | 53);
        if encrypted {
            require(!inside && b.is_empty())?
        }
        let p = Payload {
            kind,
            critical: flags & 128 != 0,
            body,
            inner: if encrypted { next } else { 0 },
        };
        validate(p)?;
        out.push(p);
        kind = if encrypted { 0 } else { next };
    }
    require(b.is_empty())?;
    Ok(out)
}
pub fn append_chain(out: &mut Vec<u8>, ps: &[Payload]) -> Result<()> {
    for (i, p) in ps.iter().enumerate() {
        let enc = matches!(p.kind, 46 | 53);
        require(p.kind != 0 && if enc { i + 1 == ps.len() } else { p.inner == 0 })?;
        validate(*p)?;
        let next = if enc {
            p.inner
        } else {
            ps.get(i + 1).map_or(0, |q| q.kind)
        };
        let len = size(p.body.len().checked_add(4).ok_or(InvalidSyntax)?)?;
        out.extend([next, u8::from(p.critical) << 7]);
        out.extend(len);
        out.extend(p.body)
    }
    Ok(())
}
fn validate(p: Payload) -> Result<()> {
    let mut b = p.body;
    match p.kind {
        33 => {
            proposals(b)?;
        }
        34 => {
            key_exchange(b)?;
        }
        35 | 36 => {
            let [ty, _, _, _] = read(&mut b)?;
            require(match ty {
                1 => b.len() == 4,
                5 => b.len() == 16,
                2 | 3 | 9..=11 => !b.is_empty(),
                _ => false,
            })?;
        }
        37 => require(b.len() > 1)?,
        38 => require(!b.is_empty() && (b[0] != 4 || (b.len() - 1).is_multiple_of(20)))?,
        39 => {
            authentication(b)?;
        }
        40 => require((16..=256).contains(&b.len()))?,
        41 => {
            notification(b)?;
        }
        42 => {
            let [proto, n] = read(&mut b)?;
            let count = word(&mut b)? as usize;
            require(match proto {
                1 => n == 0 && count == 0 && b.is_empty(),
                3 => n == 4 && count > 0 && b.len() == count * 4,
                _ => false,
            })?;
        }
        44 | 45 => {
            selectors(b)?;
        }
        46 => require(b.len() >= 25)?,
        53 => {
            let n = word(&mut b)?;
            let total = word(&mut b)?;
            require(n != 0 && n <= total && (n == 1 || p.inner == 0) && b.len() >= 26)?;
        }
        _ if p.critical => return Err(UnsupportedCritical),
        _ => (),
    }
    Ok(())
}

#[derive(Debug)]
pub struct Proposal<'a> {
    pub number: u8,
    pub protocol: u8,
    pub spi: &'a [u8],
    pub transforms: Vec<Transform<'a>>,
}
#[derive(Debug)]
pub struct Transform<'a> {
    pub kind: u8,
    pub id: u16,
    pub attributes: &'a [u8],
}
fn record<'a>(b: &mut &'a [u8], more: u8) -> Result<&'a [u8]> {
    let [last, _] = read(b)?;
    let n = word(b)?.checked_sub(4).ok_or(InvalidSyntax)?;
    let body = take(b, n as usize)?;
    require(last == if b.is_empty() { 0 } else { more })?;
    Ok(body)
}
pub fn proposals(mut b: &[u8]) -> Result<Vec<Proposal<'_>>> {
    let mut out = vec![];
    while !b.is_empty() {
        let mut r = record(&mut b, 2)?;
        let [number, protocol, n, count] = read(&mut r)?;
        require(
            number != 0
                && count > 0
                && (out.is_empty() || number as usize == out.len() + 1)
                && (b.is_empty() || number as usize == out.len() + 1),
        )?;
        if !matches!(protocol, 1 | 3) {
            return Err(NoProposalChosen);
        }
        require(matches!((protocol, n), (1, 0 | 8) | (3, 4)))?;
        let spi = take(&mut r, n as usize)?;
        let mut transforms = vec![];
        for _ in 0..count {
            let mut t = record(&mut r, 3)?;
            let [kind, _] = read(&mut t)?;
            let id = word(&mut t)?;
            let attributes = t;
            while !t.is_empty() {
                let ty = word(&mut t)?;
                let value = word(&mut t)?;
                if ty & 0x8000 == 0 {
                    take(&mut t, value as usize)?;
                }
            }
            transforms.push(Transform {
                kind,
                id,
                attributes,
            });
        }
        require(r.is_empty())?;
        out.push(Proposal {
            number,
            protocol,
            spi,
            transforms,
        })
    }
    require(!out.is_empty())?;
    Ok(out)
}
impl Proposal<'_> {
    pub fn encode(&self, more: bool) -> Result<Vec<u8>> {
        let mut v = vec![
            if more { 2 } else { 0 },
            0,
            0,
            0,
            self.number,
            self.protocol,
            u8::try_from(self.spi.len()).map_err(|_| InvalidSyntax)?,
            u8::try_from(self.transforms.len()).map_err(|_| InvalidSyntax)?,
        ];
        v.extend(self.spi);
        for (i, t) in self.transforms.iter().enumerate() {
            v.extend([if i + 1 == self.transforms.len() { 0 } else { 3 }, 0]);
            v.extend(size(8 + t.attributes.len())?);
            v.extend([t.kind, 0]);
            v.extend(t.id.to_be_bytes());
            v.extend(t.attributes)
        }
        let n = size(v.len())?;
        v[2..4].copy_from_slice(&n);
        Ok(v)
    }
}
pub fn key_exchange(mut b: &[u8]) -> Result<(u16, &[u8])> {
    let group = word(&mut b)?;
    take(&mut b, 2)?;
    if !matches!(
        (group, b.len()),
        (20, 96) | (31, 32) | (36, 1184 | 1088) | (37, 1568)
    ) {
        return Err(InvalidKePayload);
    }
    Ok((group, b))
}
#[derive(Debug)]
pub struct Notify<'a> {
    pub protocol: u8,
    pub spi: &'a [u8],
    pub code: u16,
    pub data: &'a [u8],
}
pub fn notification(mut b: &[u8]) -> Result<Notify<'_>> {
    let [protocol, n] = read(&mut b)?;
    let code = word(&mut b)?;
    let spi = take(&mut b, n as usize)?;
    require(matches!((protocol, n), (0 | 1, 0) | (3, 4)))?;
    if matches!(
        code,
        16388 | 16389 | 16390 | 16430 | 16431 | 16435..=16438 | 16441
    ) {
        require(protocol == 0)?
    }
    require(match code {
        16388 | 16389 => b.len() == 20,
        16390 => (1..=64).contains(&b.len()),
        16430 | 16435 | 16438 => b.is_empty(),
        16431 => !b.is_empty() && b.len().is_multiple_of(2),
        16437 | 16441 => !b.is_empty(),
        17 => b.len() == 2,
        _ => true,
    })?;
    Ok(Notify {
        protocol,
        spi,
        code,
        data: b,
    })
}
impl Notify<'_> {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut v = vec![
            self.protocol,
            u8::try_from(self.spi.len()).map_err(|_| InvalidSyntax)?,
        ];
        v.extend(self.code.to_be_bytes());
        v.extend(self.spi);
        v.extend(self.data);
        notification(&v)?;
        Ok(v)
    }
    pub fn supports_identity(&self) -> bool {
        self.code == 16431 && self.data.as_chunks::<2>().0.contains(&[0, 5])
    }
}

fn identifier(s: Scheme) -> ([u8; 13], usize) {
    let (id, n) = match s {
        Scheme::Ml65 => (18, 3309),
        Scheme::Ml87 => (19, 4627),
        Scheme::SlhSha2_256s => (24, 29792),
    };
    ([0x30, 11, 6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, id], n)
}
pub fn encode_auth(s: Scheme, sig: &[u8]) -> Result<Vec<u8>> {
    let (der, n) = identifier(s);
    require(sig.len() == n)?;
    let mut v = vec![14, 0, 0, 0, 13];
    v.extend(der);
    v.extend(sig);
    Ok(v)
}
pub fn authentication(mut b: &[u8]) -> Result<(Scheme, &[u8])> {
    let [method, _, _, _, n] = read(&mut b)?;
    let der = take(&mut b, n as usize)?;
    for s in [Scheme::Ml65, Scheme::Ml87, Scheme::SlhSha2_256s] {
        let (expected, len) = identifier(s);
        if method == 14 && der == expected && b.len() == len {
            return Ok((s, b));
        }
    }
    Err(AuthenticationFailed)
}
#[derive(Debug)]
pub struct Selector<'a> {
    pub protocol: u8,
    pub start_port: u16,
    pub end_port: u16,
    pub start: &'a [u8],
    pub end: &'a [u8],
}
pub fn selectors(mut b: &[u8]) -> Result<Vec<Selector<'_>>> {
    let [count, _, _, _] = read(&mut b)?;
    require(count != 0)?;
    let mut out = vec![];
    for _ in 0..count {
        let [ty, protocol] = read(&mut b)?;
        let n = word(&mut b)?;
        let width = match ty {
            7 => 4,
            8 => 16,
            _ => return Err(TsUnacceptable),
        };
        require(n as usize == 8 + 2 * width)?;
        let start_port = word(&mut b)?;
        let end_port = word(&mut b)?;
        let start = take(&mut b, width)?;
        let end = take(&mut b, width)?;
        if start > end
            || (start_port > end_port && (start_port, end_port) != (65535, 0))
            || (protocol == 0 && (start_port, end_port) != (0, 65535))
        {
            return Err(TsUnacceptable);
        }
        out.push(Selector {
            protocol,
            start_port,
            end_port,
            start,
            end,
        });
    }
    require(b.is_empty())?;
    Ok(out)
}
pub fn encode_selectors(ts: &[Selector]) -> Result<Vec<u8>> {
    let mut v = vec![u8::try_from(ts.len()).map_err(|_| InvalidSyntax)?, 0, 0, 0];
    for t in ts {
        require(t.start.len() == t.end.len())?;
        v.extend([
            match t.start.len() {
                4 => 7,
                16 => 8,
                _ => return Err(InvalidSyntax),
            },
            t.protocol,
        ]);
        v.extend(size(8 + 2 * t.start.len())?);
        v.extend(t.start_port.to_be_bytes());
        v.extend(t.end_port.to_be_bytes());
        v.extend(t.start);
        v.extend(t.end);
    }
    selectors(&v)?;
    Ok(v)
}

/// ML-KEM draft §2.2. The initiator supplies the public key and the
/// responder supplies the ciphertext, even during protected follow-ups.
pub fn check_kem(group: u16, response: bool, bytes: &[u8]) -> Result<()> {
    let expected = match (group, response) {
        (36, false) => 1184,
        (36, true) => 1088,
        (37, _) => 1568,
        _ => return Err(InvalidKePayload),
    };
    require(bytes.len() == expected)
}

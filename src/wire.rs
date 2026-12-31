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
    pub fn parse(b: &'a [u8]) -> Result<Self> {
        let view = MessageView::parse(b)?;
        Ok(Self {
            header: view.header,
            payloads: view.payloads.iter().collect(),
        })
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        let payloads = self.payloads.iter().copied();
        let mut bytes = vec![0; message_len(payloads.clone())?];
        encode_into(self.header, payloads, &mut bytes)?;
        Ok(bytes)
    }
}

/// Validated IKE message and payload chain borrowing the input.
pub struct MessageView<'a> {
    pub header: Header,
    pub payloads: Payloads<'a>,
}
impl<'a> MessageView<'a> {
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
        let header = Header {
            initiator,
            responder,
            exchange,
            flags,
            id,
        };
        check_header(header)?;
        Ok(Self {
            header,
            payloads: Payloads::parse(first, b, false)?,
        })
    }
}

#[derive(Clone, Copy)]
pub struct Payloads<'a> {
    first: u8,
    bytes: &'a [u8],
    count: usize,
}
impl<'a> Payloads<'a> {
    pub fn parse(first: u8, bytes: &'a [u8], inside: bool) -> Result<Self> {
        let mut b = bytes;
        let mut kind = first;
        let mut count = 0;
        while kind != 0 {
            let (payload, next) = read_payload(kind, &mut b, inside)?;
            validate(payload)?;
            count += 1;
            kind = next;
        }
        require(b.is_empty())?;
        Ok(Self {
            first,
            bytes,
            count,
        })
    }
    pub fn iter(self) -> impl Iterator<Item = Payload<'a>> {
        let Self {
            first: mut kind,
            bytes: mut b,
            ..
        } = self;
        std::iter::from_fn(move || {
            if kind == 0 {
                return None;
            }
            let (payload, next) = read_payload(kind, &mut b, false).ok()?;
            kind = next;
            Some(payload)
        })
    }
    pub fn len(self) -> usize {
        self.count
    }
    pub fn is_empty(self) -> bool {
        self.count == 0
    }
    pub fn first(self) -> Option<Payload<'a>> {
        self.iter().next()
    }
}
fn read_payload<'a>(kind: u8, b: &mut &'a [u8], inside: bool) -> Result<(Payload<'a>, u8)> {
    let [next, flags] = read(b)?;
    let len = word(b)?.checked_sub(4).ok_or(InvalidSyntax)?;
    let body = take(b, len as usize)?;
    let encrypted = matches!(kind, 46 | 53);
    if encrypted {
        require(!inside && b.is_empty())?;
    }
    let payload = Payload {
        kind,
        critical: flags & 128 != 0,
        body,
        inner: if encrypted { next } else { 0 },
    };
    Ok((payload, if encrypted { 0 } else { next }))
}
pub fn parse_chain(kind: u8, b: &[u8], inside: bool) -> Result<Vec<Payload<'_>>> {
    Ok(Payloads::parse(kind, b, inside)?.iter().collect())
}

fn check_header(h: Header) -> Result<()> {
    require(h.initiator != 0 && matches!(h.exchange, 34..=37 | 43 | 44))
}
pub(crate) fn write_header(h: Header, first: u8, length: usize, output: &mut [u8]) -> Result<()> {
    check_header(h)?;
    require((28..=65535).contains(&length))?;
    let out = output.get_mut(..28).ok_or(InvalidSyntax)?;
    out[..8].copy_from_slice(&h.initiator.to_be_bytes());
    out[8..16].copy_from_slice(&h.responder.to_be_bytes());
    out[16..20].copy_from_slice(&[first, 0x20, h.exchange, h.flags & 0x38]);
    out[20..24].copy_from_slice(&h.id.to_be_bytes());
    out[24..].copy_from_slice(&(length as u32).to_be_bytes());
    Ok(())
}
fn message_len<'a>(ps: impl Iterator<Item = Payload<'a>>) -> Result<usize> {
    let len = 28 + chain_len(ps)?;
    require(len <= 65535)?;
    Ok(len)
}
pub(crate) fn chain_len<'a>(mut ps: impl Iterator<Item = Payload<'a>>) -> Result<usize> {
    ps.try_fold(0_usize, |n, p| {
        n.checked_add(payload_len(p)?).ok_or(InvalidSyntax)
    })
}
fn payload_len(p: Payload<'_>) -> Result<usize> {
    let len = p.body.len().checked_add(4).ok_or(InvalidSyntax)?;
    size(len)?;
    Ok(len)
}
/// Encode a complete message in caller-owned storage.
pub fn encode_into<'a>(
    h: Header,
    ps: impl Iterator<Item = Payload<'a>> + Clone,
    out: &mut [u8],
) -> Result<usize> {
    let length = message_len(ps.clone())?;
    let first = ps.clone().next().map_or(0, |p| p.kind);
    let out = out.get_mut(..length).ok_or(InvalidSyntax)?;
    write_header(h, first, length, out)?;
    encode_chain_into(ps, &mut out[28..])?;
    Ok(length)
}
pub fn encode_chain_into<'a>(
    ps: impl Iterator<Item = Payload<'a>>,
    mut out: &mut [u8],
) -> Result<usize> {
    let capacity = out.len();
    let mut ps = ps.peekable();
    while let Some(p) = ps.next() {
        let encrypted = matches!(p.kind, 46 | 53);
        require(
            p.kind != 0
                && if encrypted {
                    ps.peek().is_none()
                } else {
                    p.inner == 0
                },
        )?;
        validate(p)?;
        let next = if encrypted {
            p.inner
        } else {
            ps.peek().map_or(0, |q| q.kind)
        };
        let len = payload_len(p)?;
        let (encoded, remaining) = out.split_at_mut_checked(len).ok_or(InvalidSyntax)?;
        encoded[..2].copy_from_slice(&[next, u8::from(p.critical) << 7]);
        encoded[2..4].copy_from_slice(&size(len)?);
        encoded[4..].copy_from_slice(p.body);
        out = remaining;
    }
    Ok(capacity - out.len())
}
pub fn append_chain(out: &mut Vec<u8>, ps: &[Payload]) -> Result<()> {
    let start = out.len();
    let length = chain_len(ps.iter().copied())?;
    out.resize(start.checked_add(length).ok_or(InvalidSyntax)?, 0);
    if let Err(err) = encode_chain_into(ps.iter().copied(), &mut out[start..]) {
        out.truncate(start);
        return Err(err);
    }
    Ok(())
}
fn validate(p: Payload) -> Result<()> {
    let mut b = p.body;
    match p.kind {
        33 => {
            visit_proposals(b, |_, _, _, _| {})?;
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
            visit_selectors(b, |_| {})?;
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
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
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
pub fn proposals(b: &[u8]) -> Result<Vec<Proposal<'_>>> {
    let mut proposals = Vec::new();
    visit_proposals(b, |number, protocol, spi, transforms| {
        proposals.push(Proposal {
            number,
            protocol,
            spi,
            transforms: transforms.iter().collect(),
        })
    })?;
    Ok(proposals)
}
pub(crate) struct Transforms<'a>(&'a [u8]);
impl<'a> Transforms<'a> {
    pub(crate) fn iter(&self) -> impl Iterator<Item = Transform<'a>> {
        let mut b = self.0;
        std::iter::from_fn(move || {
            if b.is_empty() {
                return None;
            }
            let mut t = record(&mut b, 3).ok()?;
            let [kind, _] = read(&mut t).ok()?;
            let id = word(&mut t).ok()?;
            Some(Transform {
                kind,
                id,
                attributes: t,
            })
        })
    }
}
pub(crate) fn visit_proposals<'a>(
    mut b: &'a [u8],
    mut visit: impl FnMut(u8, u8, &'a [u8], Transforms<'a>),
) -> Result<()> {
    let mut index = 0;
    while !b.is_empty() {
        let mut r = record(&mut b, 2)?;
        let [number, protocol, n, count] = read(&mut r)?;
        require(
            number != 0
                && count > 0
                && (index == 0 && b.is_empty() || number as usize == index + 1),
        )?;
        if !matches!(protocol, 1 | 3) {
            return Err(NoProposalChosen);
        }
        require(matches!((protocol, n), (1, 0 | 8) | (3, 4)))?;
        let spi = take(&mut r, n as usize)?;
        let transforms = Transforms(r);
        for _ in 0..count {
            let mut t = record(&mut r, 3)?;
            take(&mut t, 4)?;
            while !t.is_empty() {
                let ty = word(&mut t)?;
                let value = word(&mut t)?;
                if ty & 0x8000 == 0 {
                    take(&mut t, value as usize)?;
                }
            }
        }
        require(r.is_empty())?;
        visit(number, protocol, spi, transforms);
        index += 1;
    }
    require(index != 0)
}
impl Proposal<'_> {
    pub fn encode(&self, more: bool) -> Result<Vec<u8>> {
        let mut output = vec![0; proposal_len(self.spi, &self.transforms)?];
        encode_proposal_into(
            self.number,
            self.protocol,
            self.spi,
            &self.transforms,
            more,
            &mut output,
        )?;
        Ok(output)
    }
}
fn proposal_len(spi: &[u8], transforms: &[Transform<'_>]) -> Result<usize> {
    u8::try_from(spi.len()).map_err(|_| InvalidSyntax)?;
    u8::try_from(transforms.len()).map_err(|_| InvalidSyntax)?;
    let length = transforms.iter().try_fold(8 + spi.len(), |sum, t| {
        let len = 8_usize
            .checked_add(t.attributes.len())
            .ok_or(InvalidSyntax)?;
        size(len)?;
        sum.checked_add(len).ok_or(InvalidSyntax)
    })?;
    size(length)?;
    Ok(length)
}
pub fn encode_proposal_into(
    number: u8,
    protocol: u8,
    spi: &[u8],
    transforms: &[Transform<'_>],
    more: bool,
    out: &mut [u8],
) -> Result<usize> {
    let length = proposal_len(spi, transforms)?;
    let out = out.get_mut(..length).ok_or(InvalidSyntax)?;
    out[..2].copy_from_slice(&[if more { 2 } else { 0 }, 0]);
    out[2..4].copy_from_slice(&size(length)?);
    out[4..8].copy_from_slice(&[number, protocol, spi.len() as u8, transforms.len() as u8]);
    let (encoded_spi, mut tail) = out[8..].split_at_mut(spi.len());
    encoded_spi.copy_from_slice(spi);
    for (index, t) in transforms.iter().enumerate() {
        let len = 8 + t.attributes.len();
        let (encoded, rest) = tail.split_at_mut(len);
        encoded[..2].copy_from_slice(&[if index + 1 == transforms.len() { 0 } else { 3 }, 0]);
        encoded[2..4].copy_from_slice(&size(len)?);
        encoded[4..6].copy_from_slice(&[t.kind, 0]);
        encoded[6..8].copy_from_slice(&t.id.to_be_bytes());
        encoded[8..].copy_from_slice(t.attributes);
        tail = rest;
    }
    Ok(length)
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
    // RFC 7296 §3.10 ignores Protocol ID on receipt when no SPI is present.
    require(n == 0 || (protocol, n) == (3, 4))?;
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
pub(crate) fn auth_algorithm(s: Scheme) -> ([u8; 14], usize) {
    let (der, len) = identifier(s);
    let mut algorithm = [13; 14];
    algorithm[1..].copy_from_slice(&der);
    (algorithm, len)
}
pub fn authentication(mut b: &[u8]) -> Result<(Scheme, &[u8])> {
    let [method, _, _, _] = read(&mut b)?;
    if method != 14 {
        return Err(AuthenticationFailed);
    }
    authentication_data(b)
}
pub(crate) fn authentication_data(mut b: &[u8]) -> Result<(Scheme, &[u8])> {
    let [n] = read(&mut b)?;
    let der = take(&mut b, n as usize)?;
    for s in [Scheme::Ml65, Scheme::Ml87, Scheme::SlhSha2_256s] {
        let (expected, len) = identifier(s);
        if der == expected && b.len() == len {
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
pub fn selectors(b: &[u8]) -> Result<Vec<Selector<'_>>> {
    let mut out = vec![];
    visit_selectors(b, |selector| out.push(selector))?;
    Ok(out)
}
pub(crate) fn visit_selectors<'a>(
    mut b: &'a [u8],
    mut visit: impl FnMut(Selector<'a>),
) -> Result<()> {
    let [count, _, _, _] = read(&mut b)?;
    require(count != 0)?;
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
        visit(Selector {
            protocol,
            start_port,
            end_port,
            start,
            end,
        });
    }
    require(b.is_empty())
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

/// One SK or SKF packet from a serialized inner payload chain.
pub struct EncryptedPart<'a> {
    inner: u8,
    fragment: Option<(u16, u16)>,
    plaintext: &'a [u8],
}
impl EncryptedPart<'_> {
    pub fn encoded_len(&self) -> usize {
        (if self.fragment.is_some() { 61 } else { 57 }) + self.plaintext.len()
    }

    /// Build the authenticated header and the AEAD body in caller-owned storage.
    /// The caller supplies a unique explicit IV and seals the body and tag in place.
    pub fn encode_into<'a>(
        &self,
        header: Header,
        iv: &[u8; 8],
        output: &'a mut [u8],
    ) -> Result<(&'a [u8], &'a mut [u8])> {
        let length = self.encoded_len();
        let packet = output.get_mut(..length).ok_or(InvalidSyntax)?;
        let kind = if self.fragment.is_some() { 53 } else { 46 };
        write_header(header, kind, length, packet)?;
        packet[28..30].copy_from_slice(&[self.inner, 0]);
        packet[30..32].copy_from_slice(&size(length - 28)?);
        let aad_len = if let Some((index, count)) = self.fragment {
            packet[32..34].copy_from_slice(&index.to_be_bytes());
            packet[34..36].copy_from_slice(&count.to_be_bytes());
            36
        } else {
            32
        };
        let (aad, rest) = packet.split_at_mut(aad_len);
        rest[..8].copy_from_slice(iv);
        let body = &mut rest[8..];
        body[..self.plaintext.len()].copy_from_slice(self.plaintext);
        body[self.plaintext.len()..].fill(0);
        Ok((aad, body))
    }
}
pub(crate) const MAX_FRAGMENTS: usize = 128;
pub(crate) const MAX_OUTBOUND_PLAIN: usize = 65535 - 32;

/// Plan IKE SK/SKF packet boundaries for the configured datagram budget.
/// Passing no datagram budget selects unfragmented stream framing.
pub fn encrypted_parts(
    inner: u8,
    plain: &[u8],
    datagram_limit: Option<usize>,
    allow_fragments: bool,
) -> Result<impl ExactSizeIterator<Item = EncryptedPart<'_>>> {
    require(plain.len() <= MAX_OUTBOUND_PLAIN)?;
    let max = datagram_limit.unwrap_or(65535).min(65535);
    let fragment = plain.len() + 57 > max;
    require(!fragment || (datagram_limit.is_some() && allow_fragments && max > 61))?;
    let limit = if fragment {
        max - 61
    } else {
        plain.len().max(1)
    };
    let count = plain.len().div_ceil(limit).max(1);
    require(count <= MAX_FRAGMENTS)?;
    Ok((0..count).map(move |index| EncryptedPart {
        inner: if index == 0 { inner } else { 0 },
        fragment: fragment.then_some(((index + 1) as u16, count as u16)),
        plaintext: &plain[index * limit..((index + 1) * limit).min(plain.len())],
    }))
}

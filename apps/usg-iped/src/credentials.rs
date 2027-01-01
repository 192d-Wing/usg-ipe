//! Runs only after host policy and all descriptor bindings have been checked.
use super::{Check, Config, Peer, Prefix, Role};
use usg_ipe::{
    crypto::{Cipher, Prf, RustCrypto, Scheme, Secret},
    ike_fsm::{Config as Session, EspIvPolicy},
    wire::{Selector, encode_selectors},
};

const SEED: usize = 32;
const PUBLIC: usize = 2592;
type Reader<'a> = dyn FnMut(&str, &mut [u8]) -> Check<()> + 'a;

impl Prefix {
    fn selector(&self, protocol: u8, port: Option<u16>) -> Check<Vec<u8>> {
        let (start, end) = match self.network {
            std::net::IpAddr::V4(ip) => (
                ip.octets().to_vec(),
                (ip.to_bits() | u32::MAX.checked_shr(self.length.into()).unwrap_or(0))
                    .to_be_bytes()
                    .to_vec(),
            ),
            std::net::IpAddr::V6(ip) => (
                ip.octets().to_vec(),
                (ip.to_bits() | u128::MAX.checked_shr(self.length.into()).unwrap_or(0))
                    .to_be_bytes()
                    .to_vec(),
            ),
        };
        encode_selectors(&[Selector {
            protocol,
            start_port: port.unwrap_or(0),
            end_port: port.unwrap_or(65535),
            start: &start,
            end: &end,
        }])
        .map_err(|_| "invalid tunnel selector")
    }
}

impl super::Tunnel {
    pub(super) fn selectors(&self) -> Check<(Vec<u8>, Vec<u8>)> {
        let p = self.policy()?;
        Ok((
            p.local.selector(self.protocol, self.local_port)?,
            p.remote.selector(self.protocol, self.remote_port)?,
        ))
    }
    fn oriented(&self, role: &Role) -> Check<(Vec<u8>, Vec<u8>)> {
        let (l, r) = self.selectors()?;
        Ok(match role {
            Role::Initiator => (l, r),
            Role::Responder => (r, l),
        })
    }
}

pub(super) fn policies(peer: &Peer) -> Check<Vec<usg_ipe::ike_fsm::TunnelPolicy>> {
    peer.tunnels
        .iter()
        .skip(1)
        .map(|t| {
            let (tsi, tsr) = t.oriented(&peer.role)?;
            Ok(usg_ipe::ike_fsm::TunnelPolicy { tsi, tsr })
        })
        .collect()
}
pub(super) fn template(peer: &Peer) -> Check<Box<Session>> {
    let (tsi, tsr) = peer
        .tunnels
        .first()
        .ok_or("missing tunnel")?
        .oriented(&peer.role)?;
    Ok(Box::new(Session {
        provider: Box::new(RustCrypto),
        cipher: Cipher::Aes256Gcm,
        prf: Prf::Sha384,
        groups: peer.profile.suites()[0].to_vec(),
        scheme: Scheme::Ml87,
        signing: Secret::empty(),
        peer_key: vec![0; PUBLIC],
        local_id: peer.local_id.as_bytes().to_vec(),
        peer_id: peer.peer_id.as_bytes().to_vec(),
        tsi,
        tsr,
        ppk: None,
        cookie_key: Secret::empty(),
        half_open_limit: 1,
    }))
}

pub(super) fn startup(
    cfg: &Config,
    controls: impl FnOnce() -> Check<()>,
    descriptors: impl FnOnce(&Config) -> Check<()>,
    read: &mut Reader<'_>,
) -> Check<()> {
    controls()?;
    descriptors(cfg)?;
    let mut registry = super::session::Registry::new(cfg)?;
    for (index, (session, iv)) in prepare(cfg, read)?.into_iter().enumerate() {
        registry.admit(index, session, iv)?;
    }
    Ok(())
}

fn prepare(cfg: &Config, read: &mut Reader<'_>) -> Check<Vec<(Box<Session>, EspIvPolicy)>> {
    cfg.peers.iter().map(|peer| load(peer, read)).collect()
}
pub(super) fn load(peer: &Peer, read: &mut Reader<'_>) -> Check<(Box<Session>, EspIvPolicy)> {
    let mut session = template(peer)?;
    read(&peer.pin_ref, &mut session.peer_key)?;
    read(
        &peer.signing_ref,
        session
            .signing
            .inline_output(SEED)
            .map_err(|_| "invalid signing_ref")?,
    )?;
    session.cookie_key = Secret::random(32).map_err(|_| "entropy unavailable")?;
    Ok((session, EspIvPolicy::ExplicitOnly))
}

#[cfg(test)]
mod tests {
    use super::*;
    use usg_ipe::crypto::Group;
    const SAMPLE: &str = include_str!("../config/example.toml");

    #[test]
    fn pre_key_failures() {
        let v = super::super::validate(SAMPLE).unwrap();
        let mut never_read =
            |_: &str, _: &mut [u8]| -> Check<()> { panic!("unexpected credential access") };
        assert_eq!(
            startup(&v.config, || Err("controls"), |_| panic!(), &mut never_read),
            Err("controls")
        );
        assert_eq!(
            startup(&v.config, || Ok(()), |_| Err("descriptor"), &mut never_read),
            Err("descriptor")
        );
        assert_eq!(
            startup(&v.config, || Ok(()), |_| Ok(()), &mut |_, _| Err("denied")),
            Err("denied")
        );
    }

    #[test]
    fn boxed_policy_and_denied_credential() {
        let validated = super::super::validate(SAMPLE).unwrap();
        let cfg = &validated.config;
        let mut calls = 0;
        let result = prepare(cfg, &mut |_, out| {
            calls += 1;
            if calls == 4 {
                return Err("denied");
            }
            out.fill(1);
            Ok(())
        });
        assert!(matches!(result, Err("denied")));
        assert_eq!(calls, 4);
        let sessions = prepare(cfg, &mut |name, out| {
            assert_eq!(out.len(), if name == "hub-signing" { 32 } else { 2592 });
            out.fill(if name == "branch2-pin" { 2 } else { 1 });
            Ok(())
        })
        .unwrap();
        for (index, (s, iv)) in sessions.iter().enumerate() {
            assert!(matches!(
                (s.scheme, s.prf, s.cipher),
                (Scheme::Ml87, Prf::Sha384, Cipher::Aes256Gcm)
            ));
            assert_eq!(*iv, EspIvPolicy::ExplicitOnly);
            assert_eq!(s.groups, [Group::Kem1024]);
            assert_eq!(s.peer_key, [index as u8 + 1; 2592]);
            assert_eq!(s.signing.expose(), [1; 32]);
            let ts = usg_ipe::wire::selectors(&s.tsi).unwrap();
            assert_eq!(
                ts[0].start,
                if index == 0 {
                    [10, 0, 0, 0]
                } else {
                    [10, 2, 0, 0]
                }
            );
        }
    }
}

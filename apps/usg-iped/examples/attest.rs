//! Local build witness only. No persistent signing identity.
#![forbid(unsafe_code)]
use std::{env, fs, io::Write, path::Path};
use usg_ipe::crypto::{Provider, RustCrypto, Scheme, Secret};

fn main() -> std::io::Result<()> {
    let args: Vec<_> = env::args_os().collect();
    assert_eq!(args.len(), 3);
    let dir = Path::new(&args[2]);
    let mut message = b"usg-iped local build v1\0".to_vec();
    message.extend(fs::read(dir.join("manifest.json"))?);
    let scheme = Scheme::Ml87;
    if args[1] == "sign" {
        let mut seed = Secret::empty();
        let public = RustCrypto
            .signing_key_into(scheme, &mut seed)
            .expect("generate witness");
        let signature = RustCrypto.sign(scheme, &seed, &message).expect("sign");
        for (name, data) in [("public", public), ("signature", signature)] {
            fs::File::create_new(dir.join(name))?.write_all(&data)?;
        }
    } else {
        assert_eq!(args[1], "verify");
    }
    RustCrypto
        .verify(
            scheme,
            &fs::read(dir.join("public"))?,
            &message,
            &fs::read(dir.join("signature"))?,
        )
        .map_err(|_| std::io::Error::other("invalid local attestation"))
}

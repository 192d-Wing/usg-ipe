use std::{
    fs,
    process::{Command, Output},
};

const SAMPLE: &str = include_str!("../config/example.toml");

fn check(input: &str) -> Output {
    let path = std::env::temp_dir().join(format!(
        "usg-iped-{}-{}.toml",
        std::process::id(),
        std::thread::current().name().unwrap()
    ));
    let mut file = fs::File::create_new(&path).unwrap();
    std::io::Write::write_all(&mut file, input.as_bytes()).unwrap();
    drop(file);
    let result = Command::new(env!("CARGO_BIN_EXE_usg-iped"))
        .args(["check", "--config"])
        .arg(&path)
        .output()
        .unwrap();
    fs::remove_file(path).unwrap();
    result
}

#[test]
fn default_and_explicit_profiles() {
    for (input, expected) in [
        (SAMPLE.to_owned(), "2 pure PQC, 0 hybrid"),
        (
            SAMPLE.replacen("role =", "profile = \"hybrid\"\nrole =", 1),
            "1 pure PQC, 1 hybrid",
        ),
    ] {
        let out = check(&input);
        assert!(out.status.success(), "{:?}", out.stderr);
        assert_eq!(
            String::from_utf8(out.stdout).unwrap(),
            format!("valid configuration: 2 peers, 4 tunnels, {expected}\n")
        );
    }
}

#[test]
fn rejects_invalid_policies_and_limits() {
    for (field, value) in [
        ("version = 1", "version = 2"),
        ("site2", "site1"),
        ("198.51.100.2:4500", "198.51.100.1:4500"),
        ("branch2", "branch1"),
        ("net2", "net1"),
        ("10.2.0.0/24", "10.1.0.128/25"),
        ("2001:db8:2::/64", "2001:db8::/32"),
        ("10.2.0.0/24", "10.2.0.1/24"),
        ("10.2.0.0/24", "10.2.0.0/33"),
        ("2001:db8:2::/64", "2001:db8:2::/129"),
        ("child_slots = 8", "child_slots = 7"),
        ("tcp_connections = 2", "tcp_connections = 1"),
        ("4194304", "1024"),
        ("3000", "3600"),
        ("1400", "1500"),
        ("198.51.100.1:4500", "198.51.100.1:500"),
        ("role =", "profile = \"classical\"\nrole ="),
        ("role =", "profile = \"pure\"\nprofile = \"hybrid\"\nrole ="),
        ("signing_ref", "private_key"),
    ] {
        let out = check(&SAMPLE.replacen(field, value, 1));
        assert!(!out.status.success(), "{field}");
        assert!(out.stdout.is_empty());
        assert!(
            !String::from_utf8(out.stderr)
                .unwrap()
                .contains("hub-signing")
        );
    }
}

#[test]
fn bounded_input_and_offline_only() {
    assert!(!check(&" ".repeat(262145)).status.success());
    let out = Command::new(env!("CARGO_BIN_EXE_usg-iped"))
        .args(["run", "--config", "secret-file"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        !String::from_utf8(out.stderr)
            .unwrap()
            .contains("secret-file")
    );
}

#[test]
fn exact_input_limit_and_control_reserve() {
    let mut padded = format!("{SAMPLE}{}", " ".repeat(262144 - SAMPLE.len()));
    assert!(check(&padded).status.success());
    padded.push(' ');
    let out = check(&padded);
    assert!(!out.status.success());
    assert_eq!(out.stderr, b"configuration exceeds size limit\n");
    // Four slots, each with four scratch, eight work and two control buffers.
    assert!(
        check(&SAMPLE.replace("4194304", "3670016"))
            .status
            .success()
    );
    for (from, to) in [
        ("4194304", "3670015"),
        ("half_open = 2", "half_open = 1"),
        ("queue_per_peer = 8", "queue_per_peer = 257"),
    ] {
        assert!(!check(&SAMPLE.replace(from, to)).status.success());
    }
}

#[test]
fn independent_domains_and_credential_roles() {
    let first = SAMPLE
        .replacen("local_id = \"hub\"", "local_id = \"alt\"", 1)
        .replacen("hub-signing", "alt-signing", 1);
    assert!(check(&first).status.success());
    for invalid in [
        first.replace("branch2-pin", "alt-signing"),
        first.replace("branch1-pin", "hub-signing"),
        first.replace("branch2-pin", "branch1-pin"),
        first.replace("branch1-pin", "../forbidden"),
        first.replace("branch2\"", "alt\""),
        SAMPLE.replacen("hub-signing", "alt-signing", 1),
    ] {
        let out = check(&invalid);
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
        let msg = String::from_utf8(out.stderr).unwrap();
        assert!(
            !["alt-signing", "hub-signing", "branch1-pin", "../forbidden"]
                .iter()
                .any(|v| msg.contains(v))
        );
    }
    let overlap = SAMPLE.replace("10.2.0.0/24", "10.1.0.0/24");
    assert!(!check(&overlap).status.success());
    assert!(check(&overlap.replacen("tun0", "tun1", 1)).status.success());
}

#[test]
fn explicit_both_and_run_is_fail_closed() {
    let out = check(&SAMPLE.replacen("role =", "profile = \"both\"\nrole =", 1));
    assert!(out.status.success());
    assert!(
        String::from_utf8(out.stdout)
            .unwrap()
            .ends_with("1 pure PQC, 0 hybrid, 1 pure-first\n")
    );
    let out = Command::new(env!("CARGO_BIN_EXE_usg-iped"))
        .args([
            "run",
            "--config",
            concat!(env!("CARGO_MANIFEST_DIR"), "/config/example.toml"),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    assert!(!String::from_utf8(out.stderr).unwrap().contains("hub"));
}

#[test]
fn assurance_cli_requires_exact_target() {
    let check = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_usg-iped"))
            .arg("assure")
            .args(args)
            .output()
            .unwrap()
    };
    for args in [&[][..], &["unknown"], &["arm64", "extra"]] {
        assert!(!check(args).status.success());
    }
    for profile in ["arm64", "sse2", "avx512"] {
        let expected = match profile {
            #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
            "arm64" => std::arch::is_aarch64_feature_detected!("neon"),
            #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
            "sse2" => cfg!(chacha20_backend = "sse2") && std::is_x86_feature_detected!("sse2"),
            #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
            "avx512" => {
                !cfg!(chacha20_backend = "sse2")
                    && std::is_x86_feature_detected!("avx")
                    && std::is_x86_feature_detected!("avx512f")
            }
            _ => false,
        };
        let result = check(&[profile]);
        assert_eq!(result.status.success(), expected);
        assert_eq!(result.stdout.starts_with(b"PASS "), expected);
    }
}

#[test]
fn ike_rekey_interval_requires_a_bounded_initiator() {
    let sample = include_str!("../config/example.toml");
    assert!(check(sample).status.success());
    for (role, seconds, valid) in [
        ("initiator", 1, false),
        ("initiator", 2, true),
        ("initiator", 86400, true),
        ("initiator", 86401, false),
        ("responder", 2, false),
    ] {
        let changed = sample.replacen(
            "role = \"initiator\"",
            &format!("role = \"{role}\"\nike_rekey_secs = {seconds}"),
            1,
        );
        assert_eq!(check(&changed).status.success(), valid);
    }
}

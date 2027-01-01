#![deny(unsafe_code)]

mod assurance;
mod config;

use std::{
    env,
    fs::File,
    io::{self, Read, Write},
    process::ExitCode,
};

fn execute() -> Result<(), &'static str> {
    let mut args = env::args_os().skip(1);
    let usage =
        "usage: usg-iped (check|run|outer|serve) --config FILE or assure (arm64|sse2|avx512)";
    let command = args.next().ok_or(usage)?;
    if command == "assure" {
        let profile = args.next().ok_or(usage)?;
        if args.next().is_some() {
            return Err(usage);
        }
        return assurance::run(profile.to_str().ok_or(usage)?);
    }
    let (Some(option), Some(path), None) = (args.next(), args.next(), args.next()) else {
        return Err(usage);
    };
    if (command != "check" && command != "run" && command != "outer" && command != "serve")
        || option != "--config"
    {
        return Err(usage);
    }
    let mut text = String::new();
    File::open(path)
        .and_then(|file| file.take(config::MAX_BYTES + 1).read_to_string(&mut text))
        .map_err(|_| "cannot read UTF-8 configuration")?;
    let validated = config::validate(&text)?;
    if command == "outer" || command == "serve" {
        return validated.outer(command == "serve");
    }
    if command == "run" {
        return validated.run();
    }
    let mut stdout = io::stdout().lock();
    write!(
        stdout,
        "valid configuration: {} peers, {} tunnels, {} pure PQC, {} hybrid",
        validated.peers(),
        validated.tunnels,
        validated.pure,
        validated.peers() - validated.pure - validated.both
    )
    .map_err(|_| "output failed")?;
    if validated.both > 0 {
        write!(stdout, ", {} pure-first", validated.both).map_err(|_| "output failed")?;
    }
    writeln!(stdout).map_err(|_| "output failed")
}

fn main() -> ExitCode {
    match execute() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            if writeln!(io::stderr().lock(), "{message}").is_err() {
                return ExitCode::from(2);
            }
            ExitCode::FAILURE
        }
    }
}

#[cfg(any(target_os = "linux", test))]
pub use config::session;

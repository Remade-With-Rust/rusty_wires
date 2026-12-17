//! `rusty-wires`: a WireGuard tunnel, and the tool to set one up. It takes the place of two programs:
//!
//! - of a userspace WireGuard: `rusty-wires wg0` makes the interface `wg0` and listens where `wg(8)`
//!   and `wg-quick(8)` look for it (`WG_QUICK_USERSPACE_IMPLEMENTATION=rusty-wires`);
//! - of `wg` itself: `rusty-wires wg show`, or any name ending in `wg` that links to it.

#![forbid(unsafe_code)]

mod tool;
#[cfg(target_os = "linux")]
mod tunnel;

use std::process::ExitCode;

const USAGE: &str = "usage:
  rusty-wires [-f | --foreground] INTERFACE    make a tunnel interface
  rusty-wires wg COMMAND ...                   what wg(8) does: show, showconf, set, setconf,
                                               addconf, syncconf, genkey, genpsk, pubkey
  rusty-wires --version";

fn main() -> ExitCode {
    let mut args = std::env::args();
    let called = args.next().unwrap_or_default();
    let args: Vec<String> = args.collect();
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let as_wg = std::path::Path::new(&called).file_stem().is_some_and(|n| n == "wg");
    let done = match words.as_slice() {
        rest if as_wg => tool::run(rest),
        ["wg", rest @ ..] => tool::run(rest),
        ["--version"] => {
            println!("rusty-wires {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        ["-f" | "--foreground", name] => start(name, true),
        [name] if !name.starts_with('-') => start(name, false),
        _ => Err(USAGE.into()),
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(target_os = "linux")]
fn start(name: &str, foreground: bool) -> Result<(), String> {
    if foreground { tunnel::run(name) } else { tunnel::spawn(name) }
}

#[cfg(not(target_os = "linux"))]
fn start(_: &str, _: bool) -> Result<(), String> {
    Err("rusty-wires makes tunnels on Linux only, so far".into())
}

/// Bytes from the system's random source. There is no going on without them.
pub(crate) fn random(out: &mut [u8]) {
    if let Err(e) = getrandom::fill(out) {
        eprintln!("no random source: {e}");
        std::process::abort();
    }
}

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

use rusty_wires_engine::PostQuantum;

const USAGE: &str = "usage:
  rusty-wires [-f | --foreground] [--post-quantum prefer | require | off] INTERFACE
                                               make a tunnel interface
  rusty-wires status [INTERFACE]               which peers are protected by a post-quantum key
  rusty-wires wg COMMAND ...                   what wg(8) does: show, showconf, set, setconf,
                                               addconf, syncconf, genkey, genpsk, pubkey
  rusty-wires --version";

fn main() -> ExitCode {
    let mut args = std::env::args();
    let called = args.next().unwrap_or_default();
    let args: Vec<String> = args.collect();
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let (policy, words) = match post_quantum(&words, std::env::var("RUSTY_WIRES_POST_QUANTUM").ok().as_deref()) {
        Ok(found) => found,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    let as_wg = std::path::Path::new(&called).file_stem().is_some_and(|n| n == "wg");
    let done = match words.as_slice() {
        rest if as_wg => tool::run(rest),
        ["wg", rest @ ..] => tool::run(rest),
        ["--version"] => {
            println!("rusty-wires {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        ["status"] => tool::status(None),
        ["status", name] => tool::status(Some(name)),
        ["-f" | "--foreground", name] => start(name, true, policy),
        [name] if !name.starts_with('-') => start(name, false, policy),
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
fn start(name: &str, foreground: bool, policy: PostQuantum) -> Result<(), String> {
    if foreground { tunnel::run(name, policy) } else { tunnel::spawn(name, policy) }
}

#[cfg(not(target_os = "linux"))]
fn start(_: &str, _: bool, _: PostQuantum) -> Result<(), String> {
    Err("rusty-wires makes tunnels on Linux only, so far".into())
}

/// The words for [`PostQuantum`], as the option and the variable take them.
pub(crate) const POLICIES: [(&str, PostQuantum); 3] = [("prefer", PostQuantum::Prefer), ("require", PostQuantum::Require), ("off", PostQuantum::Off)];

/// Whether to agree on post-quantum keys, and the words without the option that says it. The variable is
/// for `wg-quick`, which gives a program nothing but the interface's name.
fn post_quantum<'a>(words: &[&'a str], variable: Option<&str>) -> Result<(PostQuantum, Vec<&'a str>), String> {
    let mut words = words.to_vec();
    let option = words.iter().position(|w| *w == "--post-quantum").map(|at| {
        words.remove(at);
        if at < words.len() { words.remove(at) } else { "" }
    });
    let Some(said) = option.or(variable.filter(|v| !v.is_empty())) else { return Ok((PostQuantum::default(), words)) };
    // a misspelt "require" must not pass for less
    let policy = POLICIES.iter().find(|p| p.0 == said).ok_or_else(|| format!("--post-quantum is prefer, require or off, not {said:?}"))?.1;
    Ok((policy, words))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_option_comes_before_the_variable_and_neither_is_guessed_at() {
        let of = |words: &[&'static str], variable| post_quantum(words, variable);
        assert_eq!(of(&["wg0"], None), Ok((PostQuantum::Prefer, vec!["wg0"])));
        assert_eq!(of(&["wg0"], Some("require")), Ok((PostQuantum::Require, vec!["wg0"])));
        assert_eq!(of(&["-f", "--post-quantum", "off", "wg0"], Some("require")), Ok((PostQuantum::Off, vec!["-f", "wg0"])));
        assert!(of(&["--post-quantum", "Require", "wg0"], None).is_err());
        assert!(of(&["wg0"], Some("yes")).is_err() && of(&["wg0", "--post-quantum"], None).is_err());
    }
}

/// Bytes from the system's random source. There is no going on without them.
pub(crate) fn random(out: &mut [u8]) {
    if let Err(e) = getrandom::fill(out) {
        eprintln!("no random source: {e}");
        std::process::abort();
    }
}

//! A folder that holds a file whose name is not UTF-8 (a Linux file name can be any bytes but
//! `/` and NUL) leaves the Bash gates' verdicts as they are: a wildcard is expanded with such a
//! name passed over. Before, expanding a wildcard there panicked in the `glob` crate, and the
//! panic's answer made every such command ask (issue #84). macOS file systems refuse such names,
//! so there only the rows without one run.
#![cfg(unix)]

mod common;

use common::{BashWorld, Tier};

/// Everyday commands with a wildcard: no opinion, at every tier.
const SILENT: &[&str] = &[
    "ls *",
    "ls -la *.txt",
    "cat *.txt",
    "wc -l *.txt *.md",
    "grep -n TODO *.txt",
    "head -n 3 *.md",
];

/// Reading an env file through a wildcard keeps its verdict.
const ENV_READ: &str = "cat config/*.env";

fn world(tag: &str) -> BashWorld {
    let w = BashWorld::new(tag);
    std::fs::create_dir(w.proj.join("config")).unwrap();
    for (name, text) in [
        ("notes.txt", "TODO: write\n"),
        ("README.md", "# x\n"),
        ("config/prod.env", "API_KEY=sk-live-0123456789abcdef\n"),
    ] {
        std::fs::write(w.proj.join(name), text).unwrap();
    }
    w
}

/// Every verdict this file checks, at every tier.
fn verdicts(w: &BashWorld) -> Vec<String> {
    let mut out = Vec::new();
    for tier in [Tier::Relaxed, Tier::Medium, Tier::High] {
        for command in SILENT.iter().chain([&ENV_READ]) {
            out.push(format!("{tier:?} {command}: {}", w.verdict(tier, command)));
        }
    }
    out
}

#[test]
fn a_name_that_is_not_utf8_changes_no_verdict() {
    use std::os::unix::ffi::OsStrExt;

    let plain = world("names-plain");
    let want = verdicts(&plain);
    let wrong: Vec<&String> = want
        .iter()
        .filter(|line| match line.contains(ENV_READ) {
            true => line.ends_with(": "),
            false => !SILENT.iter().any(|c| line.ends_with(&format!(" {c}: "))),
        })
        .collect();
    assert!(wrong.is_empty(), "{wrong:#?}\nall: {want:#?}");

    let odd = world("names-odd");
    let name = std::ffi::OsStr::from_bytes(b"caf\xe9.txt");
    let made = std::fs::write(odd.proj.join(name), "x")
        .and_then(|()| std::fs::create_dir(odd.proj.join(std::ffi::OsStr::from_bytes(b"d\xff"))));
    if let Err(e) = made {
        if cfg!(target_os = "linux") {
            panic!("{e}");
        }
        return;
    }
    assert_eq!(verdicts(&odd), want);
}

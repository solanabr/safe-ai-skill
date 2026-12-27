//! A delete or a move of what a finder prints in a `$(…)` gets the answer of the same finder that does it
//! itself: `rm -rf $(find -L . -name dist)` that of `find -L . -name dist -exec rm -rf {} +`. One that follows
//! links, starts in a guarded folder or from where the line does not show was refused whatever it looks for.

#![cfg(unix)]

mod common;
mod linkworld;

use common::Tier;
use linkworld::{Call, Setting, World, DECIDING};
use std::os::unix::fs::symlink;
use std::path::PathBuf;

fn put(path: PathBuf) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, "{}\n").unwrap();
}

/// A project of two packages with a build each, in a home with keys, transcripts and old documents. `lk` in
/// the project leads to `to`, a path from the home.
fn world(tag: &str, to: Option<&str>) -> World {
    let w = World::new(tag);
    for rel in ["packages/a/dist/a.js", "packages/b/dist/b.js", "app/a.log"] {
        put(w.proj.join(rel));
    }
    for rel in [
        "Documents/notes/a.md",
        ".config/solana/id.json",
        ".claude/projects/-p/s.jsonl",
        ".claude/settings.json",
        ".ssh/id_ed25519",
    ] {
        put(w.home.join(rel));
    }
    // A folder made within the day may go.
    let old = std::process::Command::new("touch")
        .args(["-t", "202001010000"])
        .arg(w.home.join("Documents"))
        .status();
    assert!(old.unwrap().success());
    if let Some(to) = to {
        symlink(w.home.join(to), w.proj.join("lk")).unwrap();
    }
    w
}

fn at(tier: Tier) -> Setting {
    Setting {
        tier,
        ..DECIDING[1]
    }
}

/// Everyday cleanups say nothing at Relaxed, with a link in the project to a folder in it, and one that leads
/// back up.
#[test]
fn everyday_cleanups_of_what_a_finder_lists_are_silent() {
    let w = world("subst-everyday", None);
    symlink("packages", w.proj.join("in")).unwrap();
    symlink("..", w.proj.join("app/up")).unwrap();
    let mut wrong = Vec::new();
    for line in [
        "rm -rf $(find -L . -name dist)",
        "rm -rf $(find -L packages -type d -name dist -prune)",
        "rm -rf $(find . -follow -name node_modules)",
        "rm -rf $(find -L . -name dist | head -5)",
        "rm -rf $(find . -type f | head -3)",
        "rm -rf $(find . -name '*.log' -printf '%p\\n')",
        "rm -rf $(find \"$DIR\" -name dist)",
        "D=app; rm -rf $(find \"$D\" -name '*.log')",
        "rm -rf $(find \"$PWD\" -name dist)",
        "rm -rf $(find \"$(git rev-parse --show-toplevel)\" -name dist)",
        "rm -rf $(find ~/Documents -name '*.tmp')",
        "rm -rf $(fd -L dist)",
        "rm -f $(find -L . -name '*.log')",
        "rm -f $(find packages/a/dist -type f)",
        "mv $(find -L . -name '*.log') out/",
        "mv $(find ~/.claude -name 'set*') old/",
    ] {
        let (said, why) = w.decide(at(Tier::Relaxed), &Call::bash(line));
        if !said.is_empty() {
            wrong.push(format!("{line}: {said}: {why}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Through a link to a folder with keys, transcripts, our own files or documents, and from a start there,
/// what the finder itself is refused for is refused in a `$(…)`.
#[test]
fn a_guarded_file_that_a_finder_lists_stays_refused() {
    let mut wrong = Vec::new();
    let mut refused = |w: &World, line: &str| {
        let said = w.verdict(at(Tier::Relaxed), &Call::bash(line));
        if said != "deny" {
            wrong.push(format!("{line}: `{said}`"));
        }
    };
    for (tag, to, picks) in [
        ("subst-ssh", ".ssh", &["id_ed25519", "'id_*'"][..]),
        ("subst-claude", ".claude", &["plugins", "'*.jsonl'"]),
        ("subst-wallet", ".config/solana", &["id.json", "'*.json'"]),
        ("subst-home", "", &["Documents", "'D*'", ".ssh"]),
    ] {
        let w = world(tag, Some(to));
        for pick in picks {
            for line in [
                format!("rm -rf $(find -L . -name {pick})"),
                format!("mv $(find -L . -name {pick}) out/"),
                format!("find -L . -name {pick} -exec rm -rf {{}} +"),
            ] {
                refused(&w, &line);
            }
        }
    }
    let w = world("subst-starts", None);
    for line in [
        "rm -rf $(find ~ -maxdepth 1 -name 'D*')",
        "rm -rf $(find ~/.ssh -name 'id_*')",
        "rm -rf $(find ~/.config/solana -name '*.json')",
        "rm -rf $(find \"$(cat d.txt)\" -name 'D*')",
        "rm -rf $(find -L . -mindepth 1)",
        "rm -f $(find -L . -type f)",
        "rm -f $(find . -type f)",
        // It prints what the line does not show.
        "rm -rf $(find . -name d.txt -exec cat {} +)",
        "rm -rf $(find . -name d.txt -printf .ssh)",
        "rm -rf $(find . -files0-from d.txt -name dist)",
        "find() { cat d.txt; }; rm -rf $(find -L . -name dist)",
    ] {
        refused(&w, line);
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// With a link to a folder too large to look through, the line gets no more than the finder itself: nothing
/// at Relaxed.
#[test]
fn a_link_to_a_very_large_folder_refuses_nothing_at_relaxed() {
    let w = world("subst-large", None);
    let large = common::kept("transcripts-1", 40_000, |n| {
        (format!("p{}/{n}.jsonl", n / 1000), String::new())
    });
    symlink(large.path(), w.proj.join("lk")).unwrap();
    for tier in [Tier::Relaxed, Tier::Medium] {
        let by_itself = "find -L . -name dist -exec rm -rf {} +";
        let by_itself = w.verdict(at(tier), &Call::bash(by_itself));
        let line = "rm -rf $(find -L . -name dist)";
        assert_eq!(w.verdict(at(tier), &Call::bash(line)), by_itself, "{line}");
        assert!(tier != Tier::Relaxed || by_itself.is_empty(), "{by_itself}");
    }
}

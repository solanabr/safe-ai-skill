//! A local tar the line unpacks is read for its link entries only where a later command of the line
//! reads what it took out. One the hook cannot read, not a tar here, is one it cannot see: such a read
//! is silent at Relaxed, headless too, asked at Medium and High, and silent at Off. A tar's files are
//! passed over, so a large one is read. The unpack alone, a read elsewhere, and a read of an archive
//! with no link stay silent; so does another compression, a known limit. An archive that is not on disk
//! yet is in `unpack_links.rs`. `archives_through_links.rs` holds the link rows. The verdicts print with
//! `--nocapture`. Owner: secrets.rs.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{rank, shown, Call, World, DECIDING};

/// The world, with folders `d` and `e` in the project, `bad.tar` that is no tar, `big.tar`, an
/// empty one of 32 MB, `pkg.tgz` holding `README.md` and no link, and `pkg.txz` that starts as xz does.
fn world(tag: &str) -> World {
    let w = World::new(tag);
    for dir in ["d", "e", "src"] {
        std::fs::create_dir_all(w.proj.join(dir)).unwrap();
    }
    std::fs::write(w.proj.join("bad.tar"), "not a tar\n").unwrap();
    let big = std::fs::File::create(w.proj.join("big.tar")).unwrap();
    big.set_len((32 << 20) + 1).unwrap();
    std::fs::write(w.proj.join("src/README.md"), "# pkg\n").unwrap();
    let packed = std::process::Command::new("tar")
        .arg("-czf")
        .arg(w.proj.join("pkg.tgz"))
        .arg("-C")
        .arg(w.proj.join("src"))
        .arg("README.md")
        .status()
        .is_ok_and(|status| status.success());
    assert!(packed, "pkg.tgz");
    std::fs::write(w.proj.join("pkg.txz"), b"\xfd7zXZ\0rest").unwrap();
    w
}

/// Reads below where the line unpacks an archive the hook cannot read.
fn unread() -> Vec<Call> {
    [
        "tar -xf bad.tar -C d; cat d/x",
        "tar -xf bad.tar -C d; grep -R key .",
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

/// Unpacks read by nothing, reads elsewhere, an archive with no link, and the known limits.
fn ordinary() -> Vec<Call> {
    [
        "tar -xf bad.tar -C d",
        "tar -xf big.tar -C d",
        "tar -xf bad.tar -C d; cat e/x",
        "tar -xf big.tar -C d && cat d/x",
        "tar -xzf pkg.tgz -C d && cat d/README.md",
        "tar -xzf pkg.tgz && cat README.md",
        "tar -xJf pkg.txz -C d && cat d/README.md",
        "cp pkg.tgz p.tgz && tar -xzf p.tgz -C d && cat d/README.md",
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

#[test]
fn a_read_below_an_unpack_the_hook_cannot_read_is_asked_but_at_relaxed() {
    let w = world("tar-unread");
    let mut wrong = Vec::new();
    for call in unread() {
        for setting in DECIDING {
            let (got, why) = w.decide(setting, &call);
            println!("{:<18} {got:<5} {call}", shown(setting));
            let quiet = setting.tier == common::Tier::Relaxed;
            if quiet != got.is_empty() || (!quiet && rank(&got) < rank("ask")) {
                wrong.push(format!("{}: {call} is `{got}` ({why})", shown(setting)));
            }
        }
    }
    assert!(wrong.is_empty(), "not as expected:\n{}", wrong.join("\n"));
    w.assert_off_silent(&unread());
}

#[test]
fn unpacks_read_by_nothing_or_holding_no_link_stay_silent() {
    let w = world("tar-unread-ordinary");
    w.assert_silent(&ordinary());
    w.assert_off_silent(&ordinary());
}

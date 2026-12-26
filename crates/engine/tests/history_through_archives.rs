//! Integration item 19, the history guard: the links an archive on disk holds are read, so a history
//! file reached through one the line unpacks is the user's (`tar -xzf x.tgz -C d && cat
//! d/k/.zsh_history`, with `k` a link to the home). A file of that name below a folder the archive
//! holds, or through a link to elsewhere, is not. Through the hooks Claude Code runs, at every deciding
//! setting; silent at Off.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

/// The world, with `x.tgz` and `x.tar` in the project: `k`, a link to the home, `f` to a tool's
/// folder in it, `o` to a folder outside it, `again` to `k`, and `plain`, a folder.
fn world(tag: &str) -> World {
    let w = World::new(tag);
    let packed = w.base.join("packed");
    std::fs::create_dir_all(packed.join("plain")).unwrap();
    std::fs::create_dir_all(w.home.join(".local/share/fish")).unwrap();
    std::fs::create_dir_all(w.base.join("elsewhere")).unwrap();
    for file in [
        w.home.join(".zsh_history"),
        w.home.join(".local/share/fish/fish_history"),
        packed.join("plain/.zsh_history"),
    ] {
        std::fs::write(file, "x\n").unwrap();
    }
    for (link, to) in [
        ("k", w.home.clone()),
        ("f", w.home.join(".local/share/fish")),
        ("o", w.base.join("elsewhere")),
        ("again", "k".into()),
    ] {
        std::os::unix::fs::symlink(to, packed.join(link)).unwrap();
    }
    for (flags, archive) in [("-czf", "x.tgz"), ("-cf", "x.tar")] {
        let made = std::process::Command::new("tar")
            .arg(flags)
            .arg(w.proj.join(archive))
            .arg("-C")
            .arg(&packed)
            .args(["k", "f", "o", "again", "plain"])
            .status()
            .unwrap();
        assert!(made.success(), "{archive}");
    }
    w
}

#[test]
fn a_history_file_through_a_link_an_archive_holds_is_refused() {
    let w = world("history-archive");
    let plain = Call::bash("cat ~/.zsh_history");
    let rows: Vec<(Call, Call)> = [
        "tar -xzf x.tgz -C d && cat d/k/.zsh_history",
        "tar -xf x.tar && tail -5 k/.zsh_history",
        "mkdir -p d && tar -xf x.tar -C d && cd d && head k/.zsh_history",
        "tar -xzf x.tgz -C d && cat d/f/fish_history",
        "tar -xzf x.tgz -C d && cat d/again/.zsh_history",
        "tar -xzf x.tgz -C d && cp d/k/.zsh_history notes.txt",
    ]
    .into_iter()
    .map(|line| (Call::bash(line), plain.clone()))
    .collect();
    w.assert_refused(&rows);
}

#[test]
fn other_files_an_archive_holds_stay_silent() {
    let w = world("history-archive-quiet");
    let calls: Vec<Call> = [
        "tar -xzf x.tgz -C d && cat d/k/notes.txt",
        "tar -xzf x.tgz -C d && cat d/plain/README.md",
        "tar -xzf x.tgz -C d && ls d",
        "tar -xf x.tar && cat README.md",
    ]
    .into_iter()
    .map(Call::bash)
    .collect();
    w.assert_silent(&calls);
    w.assert_off_silent(&calls);
    w.assert_off_silent(&[Call::bash("tar -xzf x.tgz -C d && cat d/k/.zsh_history")]);
}

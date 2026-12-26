//! The default wallet and the home reached in ways a line spells less directly: GNU find's comma
//! operator, which runs what follows it on every file (`find ~ -name x , -delete` deletes all under
//! the start; BSD find rejects it; bfs, which Claude Code runs as `find` on macOS, and GNU find
//! run it); a brace pattern whose word leads through a link (`"$TMPDIR"/{sl,a}/`); a source pattern
//! that names the wallet's file, copied or moved into a link to its folder; and a name only partly
//! known before a slash (`s$(printf l)/`). Each is refused as the same spelled out is. `ln -sf`
//! onto a link to the wallet replaces the link and stays silent. The verdicts print with
//! `--nocapture`. Owners: the find reader (finddelete.rs, wallet.rs, wipe.rs) and the wallet's
//! link reading (wallet.rs, targets.rs).

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World, UNSET};

/// The world, with a default wallet, `sl` in the temporary folder a link to its folder and `wl` a
/// link to its file, and files named like it and not in the project.
fn world(tag: &str) -> World {
    let w = World::new(tag);
    let solana = w.home.join(".config/solana");
    std::fs::create_dir_all(&solana).unwrap();
    std::fs::write(solana.join("id.json"), "[1,2,3]\n").unwrap();
    std::os::unix::fs::symlink(&solana, w.temp.join("sl")).unwrap();
    std::os::unix::fs::symlink(solana.join("id.json"), w.temp.join("wl")).unwrap();
    std::fs::write(w.proj.join("id.json"), "[9]\n").unwrap();
    std::fs::write(w.proj.join("notes.txt"), "x\n").unwrap();
    w
}

/// Each line, against the same spelled out.
fn reached_other_ways(w: &World) -> Vec<(Call, Call)> {
    let home = w.home.display();
    let pairs: Vec<(String, String)> = vec![
        // GNU find's comma: what follows it runs on every file.
        (
            "find ~ -name x.bak , -delete".into(),
            format!("find {home} -delete"),
        ),
        (
            "find ~ \\( -name x.bak , -delete \\)".into(),
            format!("find {home} -delete"),
        ),
        (
            "find ~/.config -name x.bak , -delete".into(),
            format!("rm {home}/.config/solana/id.json"),
        ),
        // A brace pattern whose word leads through the link.
        (
            "rm -rf \"$TMPDIR\"/{sl,a}/".into(),
            "rm -rf \"$TMPDIR\"/sl/".into(),
        ),
        (
            "rm -rf \"$TMPDIR\"/{sl,a}/*".into(),
            "rm -rf \"$TMPDIR\"/sl/*".into(),
        ),
        // A source pattern that names the wallet's file, into a link to its folder.
        (
            "cp *.json \"$TMPDIR\"/sl".into(),
            "cp id.json \"$TMPDIR\"/sl".into(),
        ),
        (
            "mv id.* \"$TMPDIR\"/sl".into(),
            "mv id.json \"$TMPDIR\"/sl".into(),
        ),
        (
            "mv -f *.json \"$TMPDIR\"/sl".into(),
            "mv -f id.json \"$TMPDIR\"/sl".into(),
        ),
        // A name only partly known before a slash.
        (
            "rm -rf \"$TMPDIR\"/s$(printf l)/".into(),
            "rm -rf \"$TMPDIR\"/sl/".into(),
        ),
        (
            format!("rm -rf \"$TMPDIR\"/s{UNSET}/"),
            "rm -rf \"$TMPDIR\"/sl/".into(),
        ),
    ];
    pairs
        .into_iter()
        .map(|(line, target)| (Call::bash(line), Call::bash(target)))
        .collect()
}

/// Lines that leave the wallet as it is.
fn wallet_kept() -> Vec<Call> {
    [
        "find \"$TMPDIR\"/a -name x , -delete",
        "rm -rf \"$TMPDIR\"/{a,b}/",
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

/// At Off, a comma before a delete that reaches the plugin's own files.
fn own_files_by_comma(w: &World) -> Vec<(Call, Call)> {
    let home = w.home.display();
    vec![(
        Call::bash("find ~/.claude -name x.bak , -delete"),
        Call::bash(format!("find {home}/.claude -delete")),
    )]
}

#[test]
fn the_wallet_reached_other_ways_is_refused_as_spelled_out() {
    let w = world("wallet-other-ways");
    w.assert_refused(&reached_other_ways(&w));
}

#[test]
fn what_leaves_the_wallet_as_it_is_stays_silent() {
    let w = world("wallet-kept");
    w.assert_silent(&wallet_kept());
}

/// `ln -sf` over a link to the wallet puts another link in its place.
#[test]
fn a_link_put_in_place_of_a_link_to_the_wallet_is_silent() {
    let w = world("wallet-link-replaced");
    w.assert_silent(
        &[
            "ln -sf /dev/null \"$TMPDIR\"/wl",
            "ln -sfn /dev/null \"$TMPDIR\"/wl",
        ]
        .map(Call::bash),
    );
}

/// The wallet's folder is a credential store: files put in it through a link are judged as spelled out.
#[test]
fn files_put_beside_the_wallet_through_a_link_are_judged_as_spelled_out() {
    let w = world("wallet-files-beside");
    w.assert_refused(&[(
        Call::bash("cp *.txt \"$TMPDIR\"/sl"),
        Call::bash("cp *.txt ~/.config/solana/"),
    )]);
}

#[test]
fn at_off_a_comma_before_a_delete_of_own_files_is_refused() {
    let w = world("comma-own-off");
    w.assert_off_like_targets(&own_files_by_comma(&w));
}

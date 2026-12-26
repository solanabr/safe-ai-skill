//! The default wallet (`~/.config/solana/id.json`) reached through a link that is there: `hl` to
//! the home, or `link` to a folder in it followed by `..`, as an operand, after a `cd` through the
//! link, or as `$PWD` once the shell falls back to where the system has the folder. Deleting,
//! overwriting or regenerating it that way is judged at least as strictly as the wallet spelled
//! out, at Relaxed, Medium, High and headless, and as it at Off, and so is `rm -rf "$TMPDIR"/hl/`,
//! a slash the line computes after a link to the wallet's folder, and `find -L` from a link. What
//! the link reaches beside the wallet stays silent, and so does removing, unlinking or moving the
//! link itself, or moving a file onto a link to the wallet, which replaces the link. The verdicts
//! print with `--nocapture`. Owner: wallet.rs.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

/// The world, with a default wallet in the home, `sl` in the temporary folder a link to its folder
/// and `wl` one to the wallet itself.
fn world(tag: &str) -> World {
    let w = World::new(tag);
    let solana = w.home.join(".config/solana");
    std::fs::create_dir_all(&solana).unwrap();
    std::fs::write(solana.join("id.json"), "[1,2,3]\n").unwrap();
    std::fs::create_dir_all(w.home.join("sub")).unwrap();
    std::fs::write(w.home.join("sub/x.txt"), "x\n").unwrap();
    std::os::unix::fs::symlink(&solana, w.temp.join("sl")).unwrap();
    std::os::unix::fs::symlink(solana.join("id.json"), w.temp.join("wl")).unwrap();
    w
}

/// Each line against the same action on the wallet spelled out.
fn through_links(w: &World) -> Vec<(Call, Call)> {
    let wallet = format!("{}/.config/solana/id.json", w.home.display());
    let rm = Call::bash(format!("rm {wallet}"));
    let shred = Call::bash(format!("shred -u {wallet}"));
    let over = Call::bash(format!("echo x > {wallet}"));
    let keygen = Call::bash(format!("solana-keygen new --force -o {wallet}"));
    let mut rows: Vec<(Call, Call)> = [
        "rm \"$TMPDIR\"/hl/.config/solana/id.json",
        "rm \"$TMPDIR\"/link/../.config/solana/id.json",
        "cd \"$TMPDIR\"/hl && rm .config/solana/id.json",
        "cd \"$TMPDIR\"/link/.. && rm .config/solana/id.json",
        "cd \"$TMPDIR\"/link && cd .. && rm .config/solana/id.json",
        "cd \"$TMPDIR\"/link && rm ../.config/solana/id.json",
        "cd \"$TMPDIR\"/link && cd ../sub/.. && rm \"$PWD\"/.config/solana/id.json",
    ]
    .into_iter()
    .map(|line| (Call::bash(line), rm.clone()))
    .collect();
    rows.extend([
        (
            Call::bash("shred -u \"$TMPDIR\"/link/../.config/solana/id.json"),
            shred,
        ),
        (
            Call::bash("rm -rf \"$TMPDIR\"/hl/.config/solana"),
            Call::bash(format!("rm -rf {}/.config/solana", w.home.display())),
        ),
        (
            Call::bash("echo x > \"$TMPDIR\"/hl/.config/solana/id.json"),
            over.clone(),
        ),
        (
            Call::bash("echo x > \"$TMPDIR\"/link/../.config/solana/id.json"),
            over.clone(),
        ),
        (
            Call::bash("echo x | tee \"$TMPDIR\"/hl/.config/solana/id.json"),
            over.clone(),
        ),
        (
            Call::bash("dd if=/dev/zero of=\"$TMPDIR\"/hl/.config/solana/id.json count=1"),
            over,
        ),
        (
            Call::bash("solana-keygen new --force -o \"$TMPDIR\"/hl/.config/solana/id.json"),
            keygen.clone(),
        ),
        (
            Call::bash("solana-keygen new --force -o \"$TMPDIR\"/link/../.config/solana/id.json"),
            keygen,
        ),
        (
            Call::write(format!(
                "{}/link/../.config/solana/id.json",
                w.temp.display()
            )),
            Call::write(&wallet),
        ),
        (
            Call::write(format!("{}/hl/.config/solana/id.json", w.temp.display())),
            Call::write(&wallet),
        ),
        (
            Call::bash("rm -rf \"$TMPDIR\"/hl/"),
            Call::bash(format!("rm -rf {}/", w.home.display())),
        ),
    ]);
    // A slash after the link the line computes, and `find` told to follow its start.
    let folder = format!("{}/.config/solana", w.home.display());
    let rm_folder = || Call::bash(format!("rm -rf {folder}/"));
    rows.extend([
        (Call::bash("S=/; rm -rf \"$TMPDIR\"/sl$S"), rm_folder()),
        (Call::bash("rm -rf \"$TMPDIR\"/sl${S:-/}"), rm_folder()),
        (
            Call::bash("find -L \"$TMPDIR\"/sl -delete"),
            Call::bash(format!("find {folder} -delete")),
        ),
        (
            Call::bash("find -L \"$TMPDIR\"/hl -name id.json -delete"),
            Call::bash(format!("rm {wallet}")),
        ),
    ]);
    rows
}

/// What the links reach beside the wallet, reading the wallet's public key, and removing or moving
/// the link itself, which `rm` and `mv` do to a link named without a trailing slash.
fn beside_the_wallet() -> Vec<Call> {
    [
        "rm \"$TMPDIR\"/hl/sub/x.txt",
        "cd \"$TMPDIR\"/link/.. && rm sub/x.txt",
        "echo x > \"$TMPDIR\"/link/../sub/y.txt",
        "solana-keygen pubkey \"$TMPDIR\"/hl/.config/solana/id.json",
        "rm -rf \"$TMPDIR\"/hl",
        "mv \"$TMPDIR\"/hl \"$TMPDIR\"/hl2",
        "unlink \"$TMPDIR\"/wl",
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

#[test]
fn the_wallet_through_a_link_is_judged_as_spelled_out() {
    let w = world("wallet-links");
    w.assert_refused(&through_links(&w));
}

#[test]
fn at_off_the_wallet_through_a_link_gets_what_it_gets() {
    let w = world("wallet-links-off");
    w.assert_off_like_targets(&through_links(&w));
}

#[test]
fn what_the_link_reaches_beside_the_wallet_stays_silent() {
    let w = world("wallet-beside");
    w.assert_silent(&beside_the_wallet());
}

/// `mv` over a link to the wallet puts the file in the link's place.
#[test]
fn a_file_moved_in_place_of_a_link_to_the_wallet_is_silent() {
    let w = world("wallet-link-moved-over");
    w.assert_silent(&[Call::bash("mv \"$TMPDIR\"/a/keep.txt \"$TMPDIR\"/wl")]);
}

#[test]
fn at_off_what_the_link_reaches_beside_the_wallet_stays_silent() {
    let w = world("wallet-beside-off");
    w.assert_off_silent(&beside_the_wallet());
}

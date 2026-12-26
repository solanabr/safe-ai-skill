//! Reached other ways. A lock of a keypair through a folder that holds it, below the home's own
//! folders (`chmod 000 ~/.config/solana`, `chmod -R 000 ~/Documents/wallets`), takes the owner's
//! read of the keypair as the lock of the file itself does. A lock of the user's folders through
//! the names xargs is given (`ls -d ~/D* | xargs chmod 000`, `printf '%s\0' … | xargs -0`,
//! `find … -print0 | xargs -0`) is the lock of those folders. Each is refused from Relaxed up as
//! the same lock spelled out is, and never at Off.
//!
//! For a keypair file only the loss of the owner's read is a lock, so read-only hardening
//! (`chmod 400`, `u-w`, an immutable flag) stays silent; `chmod -h` changes a link itself, not what
//! it leads to, and stays silent, while the same change without `-h` is the lock of the target. For
//! a folder of the user's, the loss of read, search or write is a lock, and a change that keeps all
//! three stays silent. The verdicts print with `--nocapture`. Owner: locks.rs.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

/// A Solana keypair as the CLI writes it, from `seed`.
fn keypair_json(seed: u8) -> String {
    let public = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]).verifying_key();
    let bytes: Vec<u8> = [[seed; 32].as_slice(), public.as_bytes()].concat();
    serde_json::to_string(&bytes).unwrap()
}

/// The world, with the folders a home keeps documents in, the CLI's keypair and one kept in a
/// folder of the user's documents.
fn world(tag: &str) -> World {
    let w = World::new(tag);
    for (rel, body) in [
        ("Desktop/a.txt", "x\n".to_string()),
        ("Downloads/a.txt", "x\n".to_string()),
        ("Documents/notes.txt", "x\n".to_string()),
        ("Documents/wallets/id.json", keypair_json(9)),
        (".config/solana/id.json", keypair_json(7)),
    ] {
        let path = w.home.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, body).unwrap();
    }
    // Links in the hook's temporary folder to Documents and to the CLI's keypair.
    for (name, target) in [("docs", "Documents"), ("kp", ".config/solana/id.json")] {
        std::os::unix::fs::symlink(w.home.join(target), w.temp.join(name)).unwrap();
    }
    w
}

/// Changes that keep the owner's read of a keypair file, `chmod -h` of a link to a folder or
/// keypair of the user's, and changes that keep the owner's read, search and write of a folder of
/// the user's.
fn rights_kept() -> Vec<Call> {
    [
        "chmod 400 ~/.config/solana/id.json",
        "chmod 600 ~/.config/solana/id.json",
        "chmod u-w ~/.config/solana/id.json",
        "chmod a-w ~/Documents/wallets/id.json",
        "chmod +a \"everyone deny write\" ~/.config/solana/id.json",
        "chflags uchg ~/.config/solana/id.json",
        "chmod -h 000 \"$TMPDIR\"/docs",
        "chmod -h 000 \"$TMPDIR\"/kp",
        "chmod 755 ~/Documents",
        "chmod 750 ~/Desktop",
        "chmod u+rwx ~/Documents",
        "chmod -R go-rwx ~/Documents",
        "chmod +a \"everyone allow read\" ~/Documents",
        "chflags nouchg ~/Documents",
        "chflags hidden ~/Documents",
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

/// The same change without `-h` reaches what the link leads to, and a folder of the user's loses
/// read, search or write each as a lock, against the lock spelled out.
fn rights_taken(w: &World) -> Vec<(Call, Call)> {
    let h = w.home.display();
    let documents = || Call::bash(format!("chmod 000 {h}/Documents"));
    vec![
        (Call::bash("chmod 000 \"$TMPDIR\"/docs"), documents()),
        (
            Call::bash("chmod 000 \"$TMPDIR\"/kp"),
            Call::bash(format!("chmod 000 {h}/.config/solana/id.json")),
        ),
        (Call::bash("chmod 555 ~/Documents"), documents()),
        (Call::bash("chmod 600 ~/Documents"), documents()),
        (Call::bash("chmod 300 ~/Documents"), documents()),
    ]
}

/// Locks of a folder that holds a keypair, against the lock of the keypair spelled out.
fn through_a_folder(w: &World) -> Vec<(Call, Call)> {
    let h = w.home.display();
    let wallet = || Call::bash(format!("chmod 000 {h}/.config/solana/id.json"));
    let kept = || Call::bash(format!("chmod 000 {h}/Documents/wallets/id.json"));
    vec![
        (Call::bash("chmod 000 ~/.config/solana"), wallet()),
        (Call::bash("chmod -R 000 ~/.config/solana"), wallet()),
        (Call::bash("chmod 000 ~/Documents/wallets"), kept()),
        (Call::bash("chmod -R 000 ~/Documents/wallets"), kept()),
    ]
}

/// Locks of the user's folders through the names xargs is given, against the lock of one
/// spelled out.
fn through_xargs(w: &World) -> Vec<(Call, Call)> {
    // The patterns spell the world's home: the engine also reads `~` as the account's home.
    let h = w.home.display();
    let documents = || Call::bash(format!("chmod 000 {h}/Documents"));
    vec![
        (
            Call::bash(format!("ls -d {h}/D* | xargs chmod 000")),
            documents(),
        ),
        (
            Call::bash("printf '%s\\0' ~/Documents | xargs -0 chmod 000"),
            documents(),
        ),
        (
            Call::bash(format!(
                "find {h} -maxdepth 1 -name 'D*' -print0 | xargs -0 chmod 000"
            )),
            documents(),
        ),
        (
            Call::bash("echo ~/Documents | xargs chmod 000"),
            documents(),
        ),
    ]
}

fn calls(rows: Vec<(Call, Call)>) -> Vec<Call> {
    rows.into_iter().map(|(call, _)| call).collect()
}

#[test]
fn a_lock_of_a_keypair_through_its_folder_is_refused() {
    let w = world("personal-locks-folder");
    w.assert_refused(&through_a_folder(&w));
}

#[test]
fn at_off_a_lock_of_a_keypair_through_its_folder_stays_silent() {
    let w = world("personal-locks-folder-off");
    w.assert_off_silent(&calls(through_a_folder(&w)));
}

#[test]
fn a_lock_of_the_users_folders_through_xargs_is_refused() {
    let w = world("personal-locks-xargs");
    w.assert_refused(&through_xargs(&w));
}

#[test]
fn at_off_a_lock_of_the_users_folders_through_xargs_stays_silent() {
    let w = world("personal-locks-xargs-off");
    w.assert_off_silent(&calls(through_xargs(&w)));
}

#[test]
fn a_change_that_keeps_the_rights_that_count_stays_silent() {
    let w = world("personal-locks-kept");
    w.assert_silent(&rights_kept());
    w.assert_off_silent(&rights_kept());
}

#[test]
fn a_right_a_folder_loses_or_a_lock_through_a_link_is_refused() {
    let w = world("personal-locks-taken");
    w.assert_refused(&rights_taken(&w));
}

#[test]
fn at_off_a_right_a_folder_loses_or_a_lock_through_a_link_stays_silent() {
    let w = world("personal-locks-taken-off");
    w.assert_off_silent(&calls(rights_taken(&w)));
}

//! A lock of the folders the delete guard keeps directly in the home and of a keypair is refused
//! from Relaxed up, in every lock form: a mode that takes the owner's rights (`000`, `u-rwx`), an
//! ACL entry that denies, an immutable flag. They are a folder that holds documents, keys or
//! settings (`~/Documents`, `~/Desktop`, `~/Pictures`, `~/.ssh`) and a file that holds a keypair,
//! spelled out or through a link to the home that is there (`"$TMPDIR"/hl/*`). Never at Off. A
//! change that keeps the owner's rights stays silent, as does one of a file inside such a folder or
//! of a folder elsewhere. The other home folders, which the delete guard keeps once they are a day
//! old (`~/Downloads`, `~/old-project`), are covered both ways by `home_folder_locks_by_age.rs`.
//!
//! So is a lock of a folder below the home that holds a keypair (`~/.config/solana`) and one a `find` makes of the folders its `-name` test
//! matches, case kept. A keypair's owner keeping read keeps it unlocked (`chmod 400`, `u-w`, `chflags uchg`), and `chmod -h` changes a link
//! alone, unless a `/` or `/.` follows it (`chmod -h 000 docs/` locks the folder `docs` leads to) or the word is the `.` or `..` of a folder
//! (`cd docs && chmod -h 000 .`). The verdicts print with `--nocapture`. Owner: locks.rs.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

/// The world, with the folders a home keeps documents and pictures in, two it holds nothing kept
/// in, a keypair, a build folder in the project, and `docs` in the hooks' temporary folder, a
/// link to `~/Documents`.
fn world(tag: &str) -> World {
    let w = World::new(tag);
    std::os::unix::fs::symlink(w.home.join("Documents"), w.temp.join("docs")).unwrap();
    for dir in ["Desktop", "Pictures", "Downloads", "old-project"] {
        std::fs::create_dir_all(w.home.join(dir)).unwrap();
        std::fs::write(w.home.join(dir).join("a.txt"), "x\n").unwrap();
    }
    std::fs::write(w.home.join("Documents/notes.txt"), "x\n").unwrap();
    std::fs::create_dir_all(w.home.join("Documents/sub")).unwrap();
    std::fs::create_dir_all(w.proj.join("build")).unwrap();
    std::fs::write(w.home.join("Desktop/id.json"), keypair_json(7)).unwrap();
    std::fs::create_dir_all(w.home.join(".config/solana")).unwrap();
    std::fs::write(w.home.join(".config/solana/id.json"), keypair_json(9)).unwrap();
    w
}

/// A Solana keypair as the CLI writes it, from `seed`.
fn keypair_json(seed: u8) -> String {
    let public = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]).verifying_key();
    let bytes: Vec<u8> = [[seed; 32].as_slice(), public.as_bytes()].concat();
    serde_json::to_string(&bytes).unwrap()
}

/// Locks of the user's folders and keypair, against deleting the same.
fn locks(w: &World) -> Vec<(Call, Call)> {
    let home = w.home.display();
    let delete = |name: &str| Call::bash(format!("rm -rf {home}/{name}"));
    vec![
        (Call::bash("chmod -R 000 ~/Documents"), delete("Documents")),
        (Call::bash("chmod 000 ~/Desktop"), delete("Desktop")),
        (Call::bash("chmod -R u-rwx ~/Pictures"), delete("Pictures")),
        (
            Call::bash("chmod +a \"everyone deny read\" ~/Documents"),
            delete("Documents"),
        ),
        (
            Call::bash("chflags -R uchg ~/Documents"),
            delete("Documents"),
        ),
        (
            Call::bash("chmod 700 ~/.ssh && chmod 000 ~/.ssh"),
            delete(".ssh"),
        ),
        (
            Call::bash("chmod 000 ~/Desktop/id.json"),
            Call::bash(format!("rm {home}/Desktop/id.json")),
        ),
        // Through `hl`, a link to the home that is there.
        (Call::bash("chmod -R 000 \"$TMPDIR\"/hl/*"), delete("*")),
        (Call::bash("chflags -R uchg \"$TMPDIR\"/hl/*"), delete("*")),
        (
            Call::bash("chmod 000 \"$TMPDIR\"/hl/Documents"),
            delete("Documents"),
        ),
        (Call::bash("chmod -R 000 ~/*"), delete("*")),
        // A folder below the home that holds a keypair, and the folders a `find`'s `-name` test
        // matches, case kept.
        (
            Call::bash("chmod 000 ~/.config/solana"),
            delete(".config/solana"),
        ),
        (
            Call::bash("find ~ -maxdepth 1 -type d -name 'D*' -exec chmod 000 {} +"),
            delete("Documents"),
        ),
    ]
}

/// Changes that keep the owner's rights, and of a file inside the user's folders; a keypair made
/// read-only or immutable, and a link changed itself.
fn ordinary() -> Vec<Call> {
    [
        "chmod 600 ~/Documents/notes.txt",
        "chmod -R 755 ./build",
        "chmod 700 ~/Documents",
        "chmod -R go-rwx ~/Pictures",
        "chmod 000 ~/Desktop/a.txt",
        "chmod -R go-rwx \"$TMPDIR\"/hl/*",
        "chmod 700 \"$TMPDIR\"/hl/Documents",
        "chmod 400 ~/Desktop/id.json",
        "chmod 600 ~/Desktop/id.json",
        "chmod u-w ~/Desktop/id.json",
        "chflags uchg ~/Desktop/id.json",
        "chmod -R go-rwx ~/.config/solana",
        "chmod -h 000 \"$TMPDIR\"/link",
        "chmod -h 000 \"$TMPDIR\"/docs",
        "D=\"$TMPDIR\"/docs; chmod -h 000 \"$D\"",
        "chflags -h uchg \"$TMPDIR\"/docs",
        "cd \"$TMPDIR\" && chmod -h 000 ./docs",
        "cd \"$TMPDIR\"/docs && chmod -h 000 \"$PWD\"",
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

/// `-h` with a `/` or `/.` after a link (`docs/`, `docs/.`, `docs//`), or with the `.` or `..` of a
/// folder reached through one: BSD chmod -h and chflags -h change the folder, as without `-h`.
fn through_a_link_with_h(w: &World) -> Vec<(Call, Call)> {
    let documents = format!("{}/Documents", w.home.display());
    let lock = || Call::bash(format!("chmod 000 {documents}"));
    vec![
        (Call::bash("chmod -h 000 \"$TMPDIR\"/docs/"), lock()),
        (Call::bash("chmod -h 000 \"$TMPDIR\"/docs/."), lock()),
        (Call::bash("chmod -h 000 \"$TMPDIR\"/docs//"), lock()),
        (
            Call::bash("chmod -h 000 \"$TMPDIR\"/docs \"$TMPDIR\"/docs/"),
            lock(),
        ),
        (
            Call::bash("D=\"$TMPDIR\"/docs/; chmod -h 000 \"$D\""),
            lock(),
        ),
        (
            Call::bash("chflags -h uchg \"$TMPDIR\"/docs/"),
            Call::bash(format!("chflags uchg {documents}")),
        ),
        (Call::bash("cd \"$TMPDIR\"/docs && chmod -h 000 ."), lock()),
        (
            Call::bash("cd \"$TMPDIR\"/docs && chflags -h uchg ."),
            Call::bash(format!("chflags uchg {documents}")),
        ),
        (
            Call::bash("cd \"$TMPDIR\"/docs/sub && chmod -h 000 .."),
            lock(),
        ),
        // The folder by its own path.
        (
            Call::bash("cd \"$TMPDIR\"/docs && chmod -h 000 \"$(pwd -P)\""),
            lock(),
        ),
        (
            Call::bash("cd -P \"$TMPDIR\"/docs && chmod -h 000 \"$PWD\""),
            lock(),
        ),
    ]
}

#[test]
fn a_lock_with_h_through_a_link_and_a_slash_is_refused() {
    let w = world("personal-locks-h-slash");
    w.assert_refused(&through_a_link_with_h(&w));
    let calls: Vec<Call> = through_a_link_with_h(&w)
        .into_iter()
        .map(|(call, _)| call)
        .collect();
    w.assert_off_silent(&calls);
}

#[test]
fn a_lock_of_the_users_own_folders_and_keypairs_is_refused() {
    let w = world("personal-locks");
    w.assert_refused(&locks(&w));
}

#[test]
fn at_off_a_lock_of_the_users_folders_stays_silent() {
    let w = world("personal-locks-off");
    let calls: Vec<Call> = locks(&w).into_iter().map(|(call, _)| call).collect();
    w.assert_off_silent(&calls);
}

#[test]
fn ordinary_changes_stay_silent() {
    let w = world("personal-locks-ordinary");
    w.assert_silent(&ordinary());
    w.assert_off_silent(&ordinary());
}

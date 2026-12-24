//! A folder a pattern looks in that the hook cannot list whole counts at its worst. A recursive
//! reader, copy or archive of what the pattern matches there is judged as the folder itself spelled
//! out, at every deciding setting: the command may list what the hook cannot (a line that makes the
//! folder listable first, a command run as another user). A pattern in such a folder with nothing
//! guarded in it, and a listing or sizing of the pattern, stay silent; at Off each line gets what
//! the folder spelled out gets. Every row spells the world's home: the gate also globs `~` and
//! `$HOME` in the account's own home, which a test cannot move. The verdicts print with
//! `--nocapture`. Owner: creddump.rs.

#![cfg(unix)]

mod common;
mod linkworld;

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use linkworld::{Call, World};

/// Folders the test makes unlistable (`-wx--x--x`), listable again when it ends so that the world's
/// folder can be removed. Run as root, they stay listable and the rows test the plain reading.
struct Unlisted(Vec<PathBuf>);

impl Unlisted {
    fn make(folders: Vec<PathBuf>) -> Unlisted {
        for folder in &folders {
            std::fs::create_dir_all(folder).unwrap();
            std::fs::set_permissions(folder, std::fs::Permissions::from_mode(0o311)).unwrap();
            let listable = std::fs::read_dir(folder).is_ok();
            println!("{} listable: {listable}", folder.display());
        }
        Unlisted(folders)
    }
}

impl Drop for Unlisted {
    fn drop(&mut self) {
        for folder in &self.0 {
            let _ = std::fs::set_permissions(folder, std::fs::Permissions::from_mode(0o755));
        }
    }
}

/// The world, with a folder holding nothing guarded, `locked`.
fn world(tag: &str) -> World {
    let w = World::new(tag);
    let notes = w.home.join("locked/notes.txt");
    std::fs::create_dir_all(notes.parent().unwrap()).unwrap();
    std::fs::write(notes, "x\n").unwrap();
    w
}

/// Reads, copies and archives of a pattern in `.config`, which holds a store and which the hook
/// cannot list, against the folder spelled out.
fn in_an_unlisted_folder(w: &World) -> Vec<(Call, Call)> {
    let h = w.home.display();
    let rows: Vec<(String, String)> = vec![
        (
            format!("grep -rh x {h}/.config/*"),
            format!("grep -rh x {h}/.config"),
        ),
        (
            format!("tar -czf o.tgz {h}/.config/*"),
            format!("tar -czf o.tgz {h}/.config"),
        ),
        (
            format!("cp -r {h}/.config/* d/"),
            format!("cp -r {h}/.config d/"),
        ),
        (
            format!("zip -qr o.zip {h}/.config/g*"),
            format!("zip -qr o.zip {h}/.config/gh"),
        ),
        (
            format!("grep -rh x {h}/.con*/*"),
            format!("grep -rh x {h}/.config"),
        ),
        (
            format!("chmod 755 {h}/.config && grep -rh x {h}/.config/*"),
            format!("chmod 755 {h}/.config && grep -rh x {h}/.config"),
        ),
    ];
    rows.into_iter()
        .map(|(line, twin)| (Call::bash(line), Call::bash(twin)))
        .collect()
}

/// A pattern in a folder the hook cannot list that holds nothing guarded, and listings.
fn harmless(w: &World) -> Vec<Call> {
    let h = w.home.display();
    vec![
        Call::bash(format!("grep -rh x {h}/locked/*")),
        Call::bash(format!("tar -czf o.tgz {h}/locked/*")),
        Call::bash(format!("ls -d {h}/.config/*")),
        Call::bash(format!("du -sh {h}/.config/*")),
        Call::bash(format!("grep -rh x {h}/Documents/*")),
    ]
}

#[test]
fn a_pattern_in_a_folder_the_hook_cannot_list_is_judged_as_the_folder() {
    let w = world("glob-unlisted");
    let _unlisted = Unlisted::make(vec![w.home.join(".config")]);
    w.assert_refused(&in_an_unlisted_folder(&w));
}

#[test]
fn a_pattern_in_an_unlisted_folder_with_nothing_guarded_stays_silent() {
    let w = world("glob-unlisted-other");
    let _unlisted = Unlisted::make(vec![w.home.join(".config"), w.home.join("locked")]);
    w.assert_silent(&harmless(&w));
}

#[test]
fn at_off_a_pattern_in_an_unlisted_folder_gets_what_the_folder_gets() {
    let w = world("glob-unlisted-off");
    let _unlisted = Unlisted::make(vec![w.home.join(".config")]);
    w.assert_off_like_targets(&in_an_unlisted_folder(&w));
}

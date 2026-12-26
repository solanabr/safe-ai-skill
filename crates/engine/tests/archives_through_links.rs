//! The ssh key reached through a link by tar and zip, against the same read or archive of the key
//! spelled out.
//! - 276: a tar pipe that copies the link (`tar -c … | tar -x -C d`) reads as `cp -a` of its
//!   operands into `d`; a local plain or gzip tar's link entries count when the same line then
//!   reads, copies, archives or sends under where it unpacks them. Unpacking alone stays silent.
//! - 277: an archive through a link that is there (`"$TMPDIR"/sshl` to `~/.ssh`) where the tool
//!   goes through it: zip follows links unless -y, and tar with -h or an operand through the link
//!   (`sshl/.`, `sshl/id_ed25519`). A tar or `zip -y` of the link itself stores only the link and
//!   stays silent.
//! - Item 10: the archive after the line copies the link.
//!
//! Every row was run with macOS tar and zip in a temp world: each refused row puts the key in what
//! it reads or writes, each silent one does not. macOS tar stores a link operand as the link
//! whether or not a slash follows it (`sshl/`). Whether GNU tar does is not checked here, so no row
//! names that form. The verdicts print with `--nocapture`. Owners: secrets.rs and creddump.rs.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

/// A tar pipe that copies the link, and a local archive's link entry read, copied or archived under
/// where it is unpacked.
fn tar_copies_and_unpacks() -> Vec<(Call, Call)> {
    let read = || Call::bash("cat ~/.ssh/id_ed25519");
    vec![
        (
            Call::bash("tar -cf - -C \"$TMPDIR\" sshl | tar -xf - -C d; cat d/sshl/id_ed25519"),
            read(),
        ),
        (
            Call::bash("tar -czf - -C \"$TMPDIR\" sshl | tar -xzf - -C d; cat d/sshl/id_ed25519"),
            read(),
        ),
        (Call::bash("tar -xzf links.tgz -C d; cat d/k"), read()),
        (
            Call::bash("tar -xf links.tar -C d && cp d/k e/"),
            Call::bash("cp ~/.ssh/id_ed25519 e/"),
        ),
    ]
}

/// Archives through a link that is there, where the tool goes through it.
fn archives_through_a_link() -> Vec<(Call, Call)> {
    let tar = || Call::bash("tar -czf x.tgz ~/.ssh/");
    let zip = || Call::bash("zip -qr x.zip ~/.ssh/");
    vec![
        (Call::bash("zip -qr x.zip \"$TMPDIR\"/sshl/"), zip()),
        (Call::bash("zip -qr x.zip \"$TMPDIR\"/sshl"), zip()),
        (Call::bash("tar -czhf x.tgz \"$TMPDIR\"/sshl"), tar()),
        (Call::bash("tar -czf x.tgz \"$TMPDIR\"/sshl/."), tar()),
        (
            Call::bash("tar -cf - \"$TMPDIR\"/sshl/id_ed25519"),
            Call::bash("tar -cf - ~/.ssh/id_ed25519"),
        ),
    ]
}

/// Integration item 10: the archive after the line copies the link.
fn archives_after_a_copy() -> Vec<(Call, Call)> {
    let tar = || Call::bash("tar -czf o.tgz ~/.ssh/");
    vec![
        (
            Call::bash("cp -a \"$TMPDIR\"/sshl d/; tar -czhf o.tgz d/"),
            tar(),
        ),
        (
            Call::bash("cp -a \"$TMPDIR\"/sshl d/; tar -czf o.tgz d/sshl/."),
            tar(),
        ),
    ]
}

/// Lines that leave the key where it is: an unpack read by nothing, and archives of the link
/// itself.
fn link_kept() -> Vec<Call> {
    [
        "tar -xf links.tar -C d",
        "tar -czf x.tgz \"$TMPDIR\"/sshl",
        "zip -qry x.zip \"$TMPDIR\"/sshl",
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

/// The world, with folders `d` and `e` in the project and `links.tar` and `links.tgz` there, each
/// holding one entry, `k`, a link to the ssh key.
fn world(tag: &str) -> World {
    let w = World::new(tag);
    for dir in ["d", "e"] {
        std::fs::create_dir_all(w.proj.join(dir)).unwrap();
    }
    let staging = w.temp.join("tarsrc");
    std::fs::create_dir_all(&staging).unwrap();
    std::os::unix::fs::symlink(w.home.join(".ssh/id_ed25519"), staging.join("k")).unwrap();
    for (name, flag) in [("links.tar", "-cf"), ("links.tgz", "-czf")] {
        let packed = std::process::Command::new("tar")
            .arg(flag)
            .arg(w.proj.join(name))
            .arg("-C")
            .arg(&staging)
            .arg("k")
            .status()
            .is_ok_and(|status| status.success());
        assert!(packed, "{name}");
    }
    w
}

#[test]
fn a_tar_copy_or_unpack_read_under_its_place_is_refused() {
    let w = world("archives-276");
    w.assert_refused(&tar_copies_and_unpacks());
}

#[test]
fn an_archive_through_a_link_that_is_there_is_refused() {
    let w = world("archives-277");
    w.assert_refused(&archives_through_a_link());
}

#[test]
fn an_archive_after_the_line_copies_the_link_is_refused() {
    let w = world("archives-item-10");
    w.assert_refused(&archives_after_a_copy());
}

#[test]
fn an_unpack_read_by_nothing_and_an_archive_of_the_link_itself_stay_silent() {
    let w = world("archives-kept");
    w.assert_silent(&link_kept());
}

//! An archiver through a link that is there, where the tool goes through it, against the archive of
//! what the link leads to spelled out. With macOS tar and zip in a temp world: tar goes through a
//! link it is given with -h, --dereference, -L or -H, or as `link/.`; zip goes through one unless
//! -y or --symlinks, and through `link/` even with -y; a file through a link is read by either. tar
//! stores `link/` as the link itself, as it does `link`; whether GNU tar does is not known, so
//! `link/` counts at its worst for tar too. A link a tool keeps as a link, and one to a folder with
//! nothing guarded, stay silent; at Off each line gets what its target gets. `$TMPDIR` is the
//! hook's, where the world keeps `sshl`, a link to the home's `.ssh`.
//!
//! Tar with -h, --dereference or -L (not -H), and zip -r without -y, also take what the links
//! inside a folder they archive lead to (checked the same way); plain tar and zip -y keep them as
//! links. Past the run's lookups a tree counts at its worst, but at Relaxed, where it stays silent:
//! a known limit there. The verdicts print with `--nocapture`. Owner: creddump.rs.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

/// Archives through `sshl`, each against the archive of `.ssh` or its key spelled out.
fn through_a_link(w: &World) -> Vec<(Call, Call)> {
    let h = w.home.display();
    let t = w.temp.display();
    let tar = format!("tar -czf x.tgz {h}/.ssh/");
    let zip = format!("zip -qr x.zip {h}/.ssh/");
    let rows: Vec<(String, &str)> = vec![
        (r#"zip -qr x.zip "$TMPDIR"/sshl/"#.into(), zip.as_str()),
        (r#"zip -qr x.zip "$TMPDIR"/sshl"#.into(), zip.as_str()),
        (r#"zip -qry x.zip "$TMPDIR"/sshl/"#.into(), zip.as_str()),
        (format!("zip -qr x.zip {t}/sshl"), zip.as_str()),
        (r#"tar -czhf x.tgz "$TMPDIR"/sshl"#.into(), tar.as_str()),
        (
            r#"tar -czf x.tgz --dereference "$TMPDIR"/sshl"#.into(),
            tar.as_str(),
        ),
        (format!("tar -czLf x.tgz {t}/sshl"), tar.as_str()),
        (format!("tar -czHf x.tgz {t}/sshl"), tar.as_str()),
        (r#"tar -czf x.tgz "$TMPDIR"/sshl/."#.into(), tar.as_str()),
        (format!("tar -czf x.tgz {t}/sshl/."), tar.as_str()),
        (r#"tar -czf x.tgz "$TMPDIR"/sshl/"#.into(), tar.as_str()),
        (format!("tar -czf x.tgz {t}/sshl/"), tar.as_str()),
    ];
    let key = format!("{h}/.ssh/id_ed25519");
    let mut out: Vec<(Call, Call)> = rows
        .into_iter()
        .map(|(line, twin)| (Call::bash(line), Call::bash(twin)))
        .collect();
    out.extend([
        (
            Call::bash(r#"tar -cf - "$TMPDIR"/sshl/id_ed25519"#),
            Call::bash(format!("tar -cf - {key}")),
        ),
        (
            Call::bash(format!("tar -cf - {t}/sshl/id_ed25519")),
            Call::bash(format!("tar -cf - {key}")),
        ),
        (
            Call::bash(r#"zip -q x.zip "$TMPDIR"/sshl/id_ed25519"#),
            Call::bash(format!("zip -q x.zip {key}")),
        ),
    ]);
    out
}

/// Archives that keep a link as a link, and of links to folders with nothing guarded.
fn link_kept(w: &World) -> Vec<Call> {
    let t = w.temp.display();
    let p = w.proj.display();
    [
        r#"tar -czf x.tgz "$TMPDIR"/sshl"#.to_string(),
        format!("tar -czf x.tgz {t}/sshl"),
        r#"zip -qry x.zip "$TMPDIR"/sshl"#.to_string(),
        format!("zip -qry x.zip {t}/sshl"),
        format!("zip -qr --symlinks x.zip {t}/sshl"),
        r#"tar -czhf x.tgz "$TMPDIR"/link"#.to_string(),
        r#"zip -qr x.zip "$TMPDIR"/tl/"#.to_string(),
        format!("tar -czf x.tgz {t}/link/."),
        format!("tar -czhf x.tgz {p}/src"),
        format!("zip -qr x.zip {p}/src"),
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

#[test]
fn an_archive_through_a_link_that_is_there_is_refused() {
    let w = World::new("archive-links");
    w.assert_refused(&through_a_link(&w));
}

#[test]
fn an_archive_that_keeps_the_link_or_reaches_nothing_guarded_stays_silent() {
    let w = World::new("archive-links-kept");
    w.assert_silent(&link_kept(&w));
}

#[test]
fn at_off_an_archive_through_a_link_gets_what_its_target_gets() {
    let w = World::new("archive-links-off");
    w.assert_off_like_targets(&through_a_link(&w));
}

#[test]
fn at_off_the_kept_links_stay_silent() {
    let w = World::new("archive-links-kept-off");
    w.assert_off_silent(&link_kept(&w));
}

/// The world, with folders in its project holding links: `d/k` to the home's `.ssh`, `d2/key` to
/// its ssh key, and `plain/k` to a folder with nothing guarded.
fn linked_world(tag: &str) -> World {
    let w = World::new(tag);
    let links = [
        ("d/k", w.home.join(".ssh")),
        ("d2/key", w.home.join(".ssh/id_ed25519")),
        ("plain/k", w.home.join("sub")),
    ];
    for (link, to) in links {
        let link = w.proj.join(link);
        std::fs::create_dir_all(link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(to, link).unwrap();
    }
    w
}

/// Archivers that take what the links inside a folder lead to, against the archive of what they
/// lead to spelled out.
fn through_inner_links(w: &World) -> Vec<(Call, Call)> {
    let h = w.home.display();
    let p = w.proj.display();
    let tar = format!("tar -czf o.tgz {h}/.ssh/");
    let zip = format!("zip -qr o.zip {h}/.ssh/");
    let key = format!("{h}/.ssh/id_ed25519");
    [
        (format!("tar -czhf o.tgz {p}/d"), tar.clone()),
        (format!("tar -czf o.tgz --dereference {p}/d"), tar.clone()),
        (format!("tar -czLf o.tgz {p}/d/"), tar.clone()),
        (format!("zip -qr o.zip {p}/d"), zip.clone()),
        (format!("cd {p} && zip -qr o.zip ."), zip),
        (
            format!("zip -qr o.zip {p}/d2"),
            format!("zip -q o.zip {key}"),
        ),
        (
            format!("tar -czhf o.tgz {p}/d2"),
            format!("tar -cf - {key}"),
        ),
    ]
    .into_iter()
    .map(|(line, twin)| (Call::bash(line), Call::bash(twin)))
    .collect()
}

/// Archivers that keep the links inside a folder as links, and folders whose links lead to
/// nothing guarded.
fn inner_links_kept(w: &World) -> Vec<Call> {
    let p = w.proj.display();
    [
        format!("zip -qry o.zip {p}/d"),
        format!("zip -qr --symlinks o.zip {p}/d2"),
        format!("tar -czf o.tgz {p}/d"),
        format!("tar -czHf o.tgz {p}/d"),
        format!("zip -q o.zip {p}/d"),
        format!("tar -czhf o.tgz {p}/plain"),
        format!("zip -qr o.zip {p}/plain"),
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

#[test]
fn an_archive_that_follows_links_inside_a_folder_is_refused() {
    let w = linked_world("archive-inner");
    w.assert_refused(&through_inner_links(&w));
}

#[test]
fn an_archive_that_keeps_inner_links_or_reaches_nothing_guarded_stays_silent() {
    let w = linked_world("archive-inner-kept");
    w.assert_silent(&inner_links_kept(&w));
}

#[test]
fn at_off_inner_links_get_what_their_targets_get() {
    let w = linked_world("archive-inner-off");
    w.assert_off_like_targets(&through_inner_links(&w));
    w.assert_off_silent(&inner_links_kept(&w));
}

/// The run's lookups, set low through the test hooks, so that a tree of [`BIG`] folders goes past
/// them.
const RUN_LOOKUPS: &str = "40";
const BIG: usize = 120;

/// A tree past the run's lookups is silent at Relaxed, a known limit there, and at its worst at
/// every other deciding setting; at Off silent.
#[test]
fn a_tree_past_the_run_lookups_is_silent_at_relaxed_only() {
    if !common::TEST_HOOKS {
        return;
    }
    let w =
        World::new("archive-inner-budget").with_env("SAFE_AI_SKILL_TEST_RUN_LOOKUPS", RUN_LOOKUPS);
    for n in 0..BIG {
        std::fs::create_dir_all(w.proj.join(format!("big/f{n}"))).unwrap();
    }
    let p = w.proj.display();
    let mut wrong = Vec::new();
    for line in [
        format!("zip -qr o.zip {p}/big"),
        format!("tar -czhf o.tgz {p}/big"),
    ] {
        let call = Call::bash(line);
        for setting in linkworld::DECIDING {
            let (got, why) = w.decide(setting, &call);
            let quiet = matches!(setting.tier, common::Tier::Relaxed) && !setting.headless;
            println!("{:<18} {got:<5} {call}", linkworld::shown(setting));
            let refused = linkworld::rank(&got) >= linkworld::rank("ask");
            if quiet == refused || why.contains(linkworld::DEADLINE) {
                wrong.push(format!(
                    "{}: {call} is `{got}` ({why})",
                    linkworld::shown(setting)
                ));
            }
        }
        let (got, why) = w.decide(linkworld::OFF, &call);
        println!("{:<18} {got:<5} {call}", linkworld::shown(linkworld::OFF));
        if !got.is_empty() {
            wrong.push(format!("Off: {call} is `{got}` ({why})"));
        }
    }
    assert!(wrong.is_empty(), "past the lookups:\n{}", wrong.join("\n"));
}

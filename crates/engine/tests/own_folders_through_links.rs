//! A delete of one of the plugin's folders, or of a folder between Claude Code's config folder and
//! them, through a link that is there or a `..` the kernel takes (`rm -rf pp/`,
//! `find "$TMPDIR"/p/ -delete`, `rm -rf "$TMPDIR"/../home/.claude`), with `pp` and `p` links to the
//! plugins' data folder, `cc` to their cache and `hh` to the home, is refused like the folder
//! spelled out, at every setting, Off included. A link a delete does not enter is itself:
//! `rm -rf pp`, and a `find` start that is a link with no `-H`, `-L` or slash after it, delete the
//! link alone and stay silent. So does a `find` whose name tests cannot match our files. The
//! verdicts print with `--nocapture`. Owner: tamper.rs.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

/// The world with links in the project: `pp` to the plugins' data folder, `cc` to their cache and
/// `hh` to the home, and `n.txt` naming the data folder.
fn world(tag: &str) -> World {
    let w = World::new(tag);
    let link = |to: std::path::PathBuf, name: &str| {
        std::os::unix::fs::symlink(to, w.proj.join(name)).unwrap()
    };
    link(w.home.join(".claude/plugins/data"), "pp");
    link(w.home.join(".claude/plugins/cache"), "cc");
    link(w.home.clone(), "hh");
    std::fs::write(w.proj.join("n.txt"), "data\n").unwrap();
    w
}

/// Deletes of the plugins' data folder, their cache and the config folder through links and `..`,
/// each against the same delete spelled out.
fn through_links(w: &World) -> Vec<(Call, Call)> {
    let claude = format!("{}/.claude", w.home.display());
    let data = format!("{claude}/plugins/data");
    let cache = format!("{claude}/plugins/cache");
    let own = w.data.display().to_string();
    let all_in = |path: &str| Call::bash(format!("rm -rf {path}/*"));
    let rm = |path: &str| Call::bash(format!("rm -rf {path}/"));
    let find = |path: &str| Call::bash(format!("find {path}/ -delete"));
    let rows: Vec<(&str, Call)> = vec![
        ("rm -rf pp/", rm(&data)),
        ("rm -rf cc/", rm(&cache)),
        ("find pp/ -delete", find(&data)),
        ("find -H pp -delete", find(&data)),
        ("cd pp && find . -delete", find(&data)),
        ("find \"$PWD\"/pp/ -delete", find(&data)),
        ("find cc/ -delete", find(&cache)),
        ("rm -rf \"$TMPDIR\"/p/", rm(&data)),
        ("find \"$TMPDIR\"/p/ -delete", find(&data)),
        ("find \"$TMPDIR\"/p/. -delete", find(&data)),
        ("find \"$TMPDIR\"/p/ -exec rm -rf {} +", find(&data)),
        ("find \"$TMPDIR\"/p/ -size 32c -delete", find(&data)),
        ("cd -P \"$TMPDIR\"/p && find . -delete", find(&data)),
        ("gfind \"$TMPDIR\"/p/ -delete", find(&data)),
        ("find -L \"$TMPDIR\"/p -delete", find(&data)),
        ("rm -rf \"$TMPDIR\"/../home/.claude/plugins/data", rm(&data)),
        (
            "find \"$TMPDIR\"/../home/.claude/plugins/data -delete",
            find(&data),
        ),
        (
            "T=\"$TMPDIR\"/..; rm -rf \"$T\"/home/.claude/plugins/data",
            rm(&data),
        ),
        ("find hh/.claude -delete", find(&claude)),
        ("rm -rf hh/.claude", rm(&claude)),
        ("rm -rf \"$TMPDIR\"/../home/.claude", rm(&claude)),
        ("mv pp/ \"$TMPDIR\"/a/gone", rm(&data)),
        // A part the hook cannot know in the plugins' folder.
        (
            "find \"$HOME\"/.claude/plugins/$(cat n.txt) -delete",
            find(&data),
        ),
        // `ddir`, a link to the data dir itself, entered with a slash, by a `cd` or by a pattern
        // below it (all silent at Off on v1.3.12, the first two at every setting).
        ("rm -rf \"$TMPDIR\"/ddir/", rm(&own)),
        ("find \"$TMPDIR\"/ddir/ -delete", find(&own)),
        ("cd \"$TMPDIR\"/ddir && rm -rf ./*", all_in(&own)),
        ("rm -rf \"$TMPDIR\"/ddir/*", all_in(&own)),
    ];
    rows.into_iter()
        .map(|(line, twin)| (Call::bash(line), twin))
        .collect()
}

/// Deletes of a link alone, a `find` that does not enter a start that is a link, and one whose
/// name tests cannot match our files.
fn ordinary() -> Vec<Call> {
    [
        "rm \"$TMPDIR\"/ddir",
        "rm -rf \"$TMPDIR\"/p",
        "rm -rf pp",
        "find pp -delete",
        "find \"$TMPDIR\"/ddir -delete",
        "find \"$TMPDIR\"/ddir -name key -delete",
        "find pp/ -name '*.pyc' -delete",
        "mv pp \"$TMPDIR\"/a/gone",
    ]
    .map(Call::bash)
    .to_vec()
}

#[test]
fn a_delete_of_our_folders_through_a_link_or_dotdot_is_refused_as_spelled() {
    let w = world("own-folders-links");
    w.assert_refused(&through_links(&w));
}

#[test]
fn at_off_a_delete_of_our_folders_through_a_link_gets_what_its_target_gets() {
    let w = world("own-folders-links-off");
    w.assert_off_like_targets(&through_links(&w));
}

#[test]
fn a_link_a_delete_does_not_enter_is_itself() {
    let w = world("own-folders-links-ordinary");
    w.assert_silent(&ordinary());
    w.assert_off_silent(&ordinary());
}

/// `n` words `"$TMPDIR"/a/../x`, with `a` a folder in the hooks' temporary folder.
fn padding(n: usize) -> String {
    vec!["\"$TMPDIR\"/a/../x"; n].join(" ")
}

/// A long line of `..` after folders alone stays silent, here with Claude Code's temporary folder
/// another folder than the hooks' own, as in a session, so each word reads in both: a place read
/// again costs no second lookup. With a delete through a link the line points at a place it does
/// not spell out, or through `ddir/..`, among them, the line is still refused, Off included.
#[test]
fn a_long_line_of_dotdots_after_folders_stays_silent_with_two_temporary_folders() {
    let w = world("own-folders-padding");
    let alone = [Call::bash(format!("rm -rf {}", padding(600)))];
    w.assert_silent(&alone);
    w.assert_off_silent(&alone);
    let t = w.temp.display();
    let settings = linkworld::DECIDING
        .into_iter()
        .chain(common::TEST_HOOKS.then_some(linkworld::OFF));
    let mut wrong = Vec::new();
    for setting in settings {
        for line in [
            format!("rm -rf {} {t}/ddir/../*", padding(600)),
            format!(
                "ln -sfn \"$(cat d.txt)\" {t}/tl && rm -rf {} {t}/tl/../*",
                padding(600)
            ),
        ] {
            let (got, why) = w.decide(setting, &Call::bash(line));
            if got != "deny" {
                wrong.push(format!("{}: `{got}` ({why})", linkworld::shown(setting)));
            }
        }
    }
    assert!(wrong.is_empty(), "not refused:\n{}", wrong.join("\n"));
}

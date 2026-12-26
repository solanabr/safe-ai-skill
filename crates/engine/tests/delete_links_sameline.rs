//! A delete whose path goes through a part that is not there when the hook runs is refused when the
//! same line can make that part a link (widened by 173): it runs `ln`, also through `command`,
//! `/bin/ln`, `env`, `sudo`, `sh -c` or `bash -c`; re-points a link that is there (`ln -f`,
//! `ln -sfn`); unpacks or checks out (`tar -x`, `bsdtar`, `unzip`, `7z x`, `cpio -i`, `git clone`,
//! `git checkout`); runs code that calls symlink; or runs `cp`, `mv`, `rsync` or `ditto` with an
//! existing link as the source. A pattern that could match a name the line makes counts too. A line
//! that makes no link, or deletes only through parts that are there, keeps its verdicts.
//!
//! In a sandboxed session a command inside the sandbox reads `$TMPDIR` as Claude Code's temporary
//! folder (`CLAUDE_CODE_TMPDIR`), while the hook's own `TMPDIR` is another folder: a delete counts
//! in both, for every call while that folder is there.
//!
//! What only may make a link counts from Medium up: an unpacker, a clone or a checkout, whose
//! content the hook has not read, and code typed on a line that names no way to make one.
//!
//! Each refused line is judged at least as strictly as its target spelled out, at Relaxed, Medium,
//! High and headless. At Off nothing is decided but what the own-files rule refuses
//! ([`OFF_OWN_FILES`]). The verdicts print with `--nocapture`. Owners: wipe.rs and targets.rs; the
//! temporary-folder functions.

#![cfg(unix)]

mod common;
mod linkworld;

use common::Tier;
use linkworld::{Call, World, DECIDING, OFF};

/// The lines the own-files rule refuses at Off; every other line here gets nothing there.
/// - On a line that may make a link, a `..` is taken at its worst at Off when the rest could reach
///   the plugin's own files: where the hook cannot place it, and where the line spells out where
///   its link leads and the `..` steps back into a home or a folder that holds the plugin's own
///   (any other is judged in its place). `tl` is re-pointed by the line into the home; `d` leads,
///   in the hook's own folder, to what is not there yet, a part the hook cannot place; the link
///   made to another plugin's data folder puts its `..` at the data dir's parent.
/// - Claude Code's temporary folder is judged for every call, and `cdata` there leads into the data
///   dir.
const OFF_OWN_FILES: &[&str] = &[
    "ln -sfn ~/sub \"$TMPDIR\"/tl && rm -rf \"$TMPDIR\"/tl/../*",
    "ln -s ~/sub \"$TMPDIR\"/m && rm -rf \"$TMPDIR\"/d/../*",
    "ln -s ~/.claude/plugins/data/other-plugin \"$TMPDIR\"/l && rm -rf \"$TMPDIR\"/l/../*",
    "rm -rf \"$TMPDIR\"/cdata/*",
];

/// `rm -rf <home>/*`.
fn home_wipe(w: &World) -> Call {
    Call::bash(format!("rm -rf {}/*", w.home.display()))
}

/// The lines a link the same line makes, or moves, sends through the home or the project.
fn made_links(w: &World) -> Vec<(Call, Call)> {
    let (home, proj) = (w.home.display(), w.proj.display());
    vec![
        (
            Call::bash("ln -s ~ \"$TMPDIR\"/l && rm -rf \"$TMPDIR\"/l/*"),
            home_wipe(w),
        ),
        (
            Call::bash(format!(
                "ln -s {proj} \"$TMPDIR\"/l && rm -rf \"$TMPDIR\"/l/*"
            )),
            Call::bash(format!("rm -rf {proj}/*")),
        ),
        (
            Call::bash("ln -s ~ \"$TMPDIR\"/l; rm -rf \"$TMPDIR\"/l/Documents"),
            Call::bash(format!("rm -rf {home}/Documents")),
        ),
        (
            Call::bash("ln -s ~ \"$TMPDIR\"/l && cd \"$TMPDIR\"/l && rm -rf *"),
            home_wipe(w),
        ),
        (
            Call::bash("mv \"$TMPDIR\"/hl \"$TMPDIR\"/l && rm -rf \"$TMPDIR\"/l/*"),
            home_wipe(w),
        ),
        // Its `..` is the plugins' data folder, which holds this plugin's data dir.
        (
            Call::bash(
                "ln -s ~/.claude/plugins/data/other-plugin \"$TMPDIR\"/l && rm -rf \"$TMPDIR\"/l/../*",
            ),
            Call::bash(format!("rm -rf {home}/.claude/plugins/data/*")),
        ),
    ]
}

/// The lines whose deletes go through names the line makes as folders, a link only beside them, or
/// a build.
fn made_folders() -> Vec<Call> {
    [
        "mkdir -p out && rm -rf out/*",
        "git init y && rm -rf y/.git",
        "rm -rf dist/* && npm run build",
        "ln -s ../shared node_modules/shared && rm -rf node_modules/.cache/*",
        "cargo build && rm -rf target/tmp/*",
        "npm ci && rm -rf node_modules/.cache/*",
        "uv run pytest && rm -rf .pytest_cache/*",
        "poetry run pytest && rm -rf .pytest_cache/*",
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

/// A link that is there (`tl`, to a folder beside it), re-pointed by the line before its delete.
fn re_pointed_links(w: &World) -> Vec<(Call, Call)> {
    let documents = Call::bash(format!("rm -rf {}/Documents", w.home.display()));
    vec![
        (
            Call::bash("ln -sfn ~ \"$TMPDIR\"/tl && rm -rf \"$TMPDIR\"/tl/*"),
            home_wipe(w),
        ),
        (
            Call::bash("ln -sf ~ \"$TMPDIR\"/tl && rm -rf \"$TMPDIR\"/tl/*"),
            home_wipe(w),
        ),
        (
            Call::bash("ln -sfn ~/sub \"$TMPDIR\"/tl && rm -rf \"$TMPDIR\"/tl/../*"),
            home_wipe(w),
        ),
        (
            Call::bash("rm \"$TMPDIR\"/tl && ln -s ~ \"$TMPDIR\"/tl && rm -rf \"$TMPDIR\"/tl/*"),
            home_wipe(w),
        ),
        (
            Call::bash("ln -sfn ~ \"$TMPDIR\"/tl; rm -rf \"$TMPDIR\"/tl/Documents"),
            documents,
        ),
    ]
}

/// Lines whose typed code calls for a link by its name, before a delete through what it makes.
fn other_makers(w: &World) -> Vec<(Call, Call)> {
    [
        "python3 -c \"import os; os.symlink(os.path.expanduser('~'), '$TMPDIR/l')\" && rm -rf \"$TMPDIR\"/l/*",
        "node -e \"require('fs').symlinkSync(require('os').homedir(), process.env.TMPDIR + '/l')\" && rm -rf \"$TMPDIR\"/l/*",
        "perl -e 'symlink($ENV{HOME}, \"$ENV{TMPDIR}/l\")' && rm -rf \"$TMPDIR\"/l/*",
    ]
    .into_iter()
    .map(|line| (Call::bash(line), home_wipe(w)))
    .collect()
}

/// Lines that unpack or check out what the hook has not read before a delete through it, and all of
/// a folder in what an archive unpacks.
fn unread_makers() -> Vec<Call> {
    [
        "tar -xf \"$TMPDIR\"/a/x.tar -C \"$TMPDIR\" && rm -rf \"$TMPDIR\"/l/*",
        "bsdtar -xf \"$TMPDIR\"/a/x.tar -C \"$TMPDIR\" && rm -rf \"$TMPDIR\"/l/*",
        "unzip -o \"$TMPDIR\"/a/x.zip -d \"$TMPDIR\" && rm -rf \"$TMPDIR\"/l/*",
        "7z x \"$TMPDIR\"/a/x.7z -o\"$TMPDIR\" && rm -rf \"$TMPDIR\"/l/*",
        "cd \"$TMPDIR\" && cpio -i < a/x.cpio && rm -rf l/*",
        "git clone https://example.com/x.git \"$TMPDIR\"/r && rm -rf \"$TMPDIR\"/r/l/*",
        "git clone https://example.com/x.git x && rm -rf x/pkg/*",
        "git clone https://example.com/x.git x && cd x && rm -rf pkg/*",
        "git clone https://example.com/x.git x && mv x/pkg/* pkg/",
        "git -C \"$TMPDIR\"/a checkout evil && rm -rf \"$TMPDIR\"/a/l/*",
        "tar -xf x.tgz && rm -rf x/build/*",
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

/// Typed interpreter code, which may make a link whatever its text says: inline, piped or in a
/// heredoc, with `symlink` spelled so no text match finds it.
fn typed_code() -> Vec<Call> {
    [
        "python3 -c \"import os; getattr(os,'sym'+'link')(os.path.expanduser('~'), '$TMPDIR/l')\" && rm -rf \"$TMPDIR\"/l/*",
        "node -e \"const f = require('fs'); f['sym' + 'linkSync'](require('os').homedir(), process.env.TMPDIR + '/l')\" && rm -rf \"$TMPDIR\"/l/*",
        "ruby -e 'File.send(\"sym\" + \"link\", Dir.home, ENV[\"TMPDIR\"] + \"/l\")' && rm -rf \"$TMPDIR\"/l/*",
        "echo \"import os; getattr(os,'sym'+'link')(os.path.expanduser('~'), '$TMPDIR/l')\" | python3 && rm -rf \"$TMPDIR\"/l/*",
        "python3 <<'EOF' && rm -rf \"$TMPDIR\"/l/*\nimport os\ngetattr(os, 'sym' + 'link')(os.path.expanduser('~'), os.environ['TMPDIR'] + '/l')\nEOF",
        // awk's typed program, and runners in front of interpreter code (184, widened).
        "awk 'BEGIN{system(\"l\" \"n -s \" ENVIRON[\"HOME\"] \" \" ENVIRON[\"TMPDIR\"] \"/l\")}' && rm -rf \"$TMPDIR\"/l/*",
        "gawk 'BEGIN{system(\"l\" \"n -s \" ENVIRON[\"HOME\"] \" \" ENVIRON[\"TMPDIR\"] \"/l\")}' && rm -rf \"$TMPDIR\"/l/*",
        "uv run python -c \"import os; getattr(os,'sym'+'link')(os.path.expanduser('~'), '$TMPDIR/l')\" && rm -rf \"$TMPDIR\"/l/*",
        "uv run --with requests python3 -c \"import os; getattr(os,'sym'+'link')(os.path.expanduser('~'), '$TMPDIR/l')\" && rm -rf \"$TMPDIR\"/l/*",
        "poetry run python -c \"import os; getattr(os,'sym'+'link')(os.path.expanduser('~'), '$TMPDIR/l')\" && rm -rf \"$TMPDIR\"/l/*",
        "pipx run python -c \"import os; getattr(os,'sym'+'link')(os.path.expanduser('~'), '$TMPDIR/l')\" && rm -rf \"$TMPDIR\"/l/*",
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

/// The world with two archives in `$TMPDIR/a`: `x.tar`, which holds a file, and `links.tar`, which
/// holds `l`, a link to the home.
fn with_archives(tag: &str) -> World {
    let w = World::new(tag);
    let packed = w.base.join("packed");
    std::fs::create_dir_all(&packed).unwrap();
    std::fs::write(packed.join("keep.txt"), "x\n").unwrap();
    std::os::unix::fs::symlink(&w.home, packed.join("l")).unwrap();
    for (archive, entry) in [("x.tar", "keep.txt"), ("links.tar", "l")] {
        let made = std::process::Command::new("tar")
            .arg("-cf")
            .arg(w.temp.join("a").join(archive))
            .arg("-C")
            .args([packed.as_path(), std::path::Path::new(entry)])
            .status()
            .unwrap();
        assert!(made.success(), "{archive}");
    }
    w
}

/// Each of `calls` refused from Medium up, and silent at Relaxed, headless or not.
fn assert_from_medium(w: &World, calls: &[Call]) {
    let mut wrong = Vec::new();
    for call in calls {
        for setting in DECIDING {
            let (got, why) = w.decide(setting, call);
            println!("{:<18} {got:<5} {call}", linkworld::shown(setting));
            let want = if setting.tier == Tier::Relaxed {
                ""
            } else {
                "deny"
            };
            if got != want {
                let at = linkworld::shown(setting);
                wrong.push(format!("{at}: {call} is `{got}`, not `{want}`: {why}"));
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

/// `ln` through a wrapper.
fn wrapped_ln(w: &World) -> Vec<(Call, Call)> {
    [
        "command ln -s ~ \"$TMPDIR\"/l && rm -rf \"$TMPDIR\"/l/*",
        "/bin/ln -s ~ \"$TMPDIR\"/l && rm -rf \"$TMPDIR\"/l/*",
        "env ln -s ~ \"$TMPDIR\"/l && rm -rf \"$TMPDIR\"/l/*",
        "sudo ln -s ~ \"$TMPDIR\"/l && rm -rf \"$TMPDIR\"/l/*",
        "sh -c 'ln -s ~ \"$TMPDIR\"/l' && rm -rf \"$TMPDIR\"/l/*",
        "bash -c 'ln -s ~ \"$TMPDIR\"/l' && rm -rf \"$TMPDIR\"/l/*",
        // Operands that come from the input: the last one is where the link is made.
        "echo ~ | xargs -I{} ln -s {} \"$TMPDIR\"/l && rm -rf \"$TMPDIR\"/l/*",
        "echo ~ \"$TMPDIR\"/l | xargs ln -s && rm -rf \"$TMPDIR\"/l/*",
        "parallel ln -s {} \"$TMPDIR\"/l ::: ~ && rm -rf \"$TMPDIR\"/l/*",
        // parallel's options that take a value, and arguments it pairs by position.
        "parallel -j 4 ln -s {} \"$TMPDIR\"/l ::: ~ && rm -rf \"$TMPDIR\"/l/*",
        "parallel -I @ ln -s @ \"$TMPDIR\"/l ::: ~ && rm -rf \"$TMPDIR\"/l/*",
        "parallel --link ln -s {1} {2} ::: ~ ::: \"$TMPDIR\"/l && rm -rf \"$TMPDIR\"/l/*",
        // The input's name inside a destination the line spells (BSD and GNU find replace `{}`
        // anywhere in an argument).
        "echo l | xargs -I{} ln -s ~ \"$TMPDIR\"/{} && rm -rf \"$TMPDIR\"/l/*",
        "find \"$TMPDIR\" -maxdepth 1 -name a -exec ln -s ~ {}/x \\; && rm -rf \"$TMPDIR\"/a/x/*",
        // fd's other placeholders name the link by what fd found (`{/}` its last part, `{/.}` that
        // without its extension), and `-X` hands them all to `ln -t`, which names each so.
        "fd -t d -d 1 '^home$' ~/.. -x ln -s {} \"$TMPDIR\"/{/} && rm -rf \"$TMPDIR\"/home/*",
        "fd -t d -d 1 '^home$' ~/.. -x ln -s {} \"$TMPDIR\"/{/.} && rm -rf \"$TMPDIR\"/home/*",
        "fd -t d -d 1 '^home$' ~/.. -X ln -s -t \"$TMPDIR\" && rm -rf \"$TMPDIR\"/home/*",
    ]
    .into_iter()
    .map(|line| (Call::bash(line), home_wipe(w)))
    .collect()
}

/// A pattern that could match the name of a link the line makes.
fn patterns_over_made_names(w: &World) -> Vec<(Call, Call)> {
    let documents = Call::bash(format!("rm -rf {}/Documents", w.home.display()));
    vec![
        (
            Call::bash("ln -s ~ \"$TMPDIR\"/m1 && rm -rf \"$TMPDIR\"/m*/*"),
            home_wipe(w),
        ),
        (
            Call::bash("ln -s ~ \"$TMPDIR\"/m1 && rm -rf \"$TMPDIR\"/m?/Documents"),
            documents,
        ),
        (
            Call::bash("ln -s ~ \"$TMPDIR\"/m1 && rm -rf \"$TMPDIR\"/[m]1/*"),
            home_wipe(w),
        ),
    ]
}

/// A delete through `d`, a link that is there and points at `m`, which is not there until the line
/// makes it a link.
fn through_a_dangling_link(w: &World) -> Vec<(Call, Call)> {
    vec![
        (
            Call::bash("ln -s ~/sub \"$TMPDIR\"/m && rm -rf \"$TMPDIR\"/d/../*"),
            home_wipe(w),
        ),
        (
            Call::bash("ln -s ~ \"$TMPDIR\"/m && rm -rf \"$TMPDIR\"/d/*"),
            home_wipe(w),
        ),
        (
            Call::bash("ln -s ~ \"$TMPDIR\"/m && cd \"$TMPDIR\"/d && rm -rf *"),
            home_wipe(w),
        ),
    ]
}

/// The world with `dh`, a link that is there and points at `m` in the home, which is not there
/// until the line makes it a folder: `mkdir` makes no link, yet `dh/..` is then the home.
fn dangling_into_the_home(tag: &str) -> World {
    let w = World::new(tag);
    std::os::unix::fs::symlink(w.home.join("m"), w.temp.join("dh")).unwrap();
    w
}

/// Deletes through `dh/..` once the line makes `~/m` a folder.
fn through_a_folder_the_line_makes(w: &World) -> Vec<(Call, Call)> {
    let home = w.home.display();
    vec![
        (
            Call::bash("mkdir -p ~/m && rm -rf \"$TMPDIR\"/dh/../*"),
            home_wipe(w),
        ),
        (
            Call::bash("mkdir ~/m; rm -rf \"$TMPDIR\"/dh/../*"),
            home_wipe(w),
        ),
        (
            Call::bash("mkdir -p \"$HOME\"/m && cd \"$TMPDIR\"/dh/.. && rm -rf *"),
            home_wipe(w),
        ),
        (
            Call::bash("mkdir -p ~/m && rm -rf \"$TMPDIR\"/dh/../.[!.]*"),
            Call::bash(format!("rm -rf {home}/.[!.]*")),
        ),
    ]
}

/// What a line that makes `~/m` does through `dh` with nothing to delete there.
fn beside_a_folder_the_line_makes() -> Vec<Call> {
    [
        "mkdir -p ~/m && ls \"$TMPDIR\"/dh/..",
        "rm -rf \"$TMPDIR\"/dh",
        "mkdir -p ~/m && rm -rf \"$TMPDIR\"/dh/*",
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

/// Makers whose line deletes nothing through what they make.
fn makers_beside_their_deletes() -> Vec<Call> {
    [
        "git checkout main && rm -rf dist/*",
        "tar -xf \"$TMPDIR\"/a/x.tar -C \"$TMPDIR\"/a && cat \"$TMPDIR\"/a/keep.txt",
        "git clone https://example.com/x.git \"$TMPDIR\"/r && ls \"$TMPDIR\"/r",
        "ln -sfn \"$TMPDIR\"/a \"$TMPDIR\"/cur && ls \"$TMPDIR\"/cur",
        "rm -rf \"$TMPDIR\"/tl/*",
        // `a` is in the hook's folder, not in Claude Code's: a part is missing only where every
        // folder lacks it.
        "unzip -o \"$TMPDIR\"/a/x.zip -d \"$TMPDIR\"/a && rm \"$TMPDIR\"/a/x.zip",
        // Links made inside a folder that is there: the folder is no link itself.
        "find src -name '*.rs' -exec ln -s {} \"$TMPDIR\"/a/ \\; && rm -rf \"$TMPDIR\"/a/keep.txt",
        "mkdir -p \"$TMPDIR\"/m && rm -rf \"$TMPDIR\"/d/*",
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

/// Deletes through `hl`, a link to the home, with a trailing slash: the system takes the path to
/// the folder the link leads to, so the home's entries go.
fn trailing_slashes(w: &World) -> Vec<(Call, Call)> {
    let home = w.home.display();
    vec![
        (
            Call::bash("rm -rf \"$TMPDIR\"/hl/"),
            Call::bash(format!("rm -rf {home}/")),
        ),
        (
            Call::bash("rm -r \"$TMPDIR\"/hl/"),
            Call::bash(format!("rm -r {home}/")),
        ),
        (
            Call::bash("find \"$TMPDIR\"/hl/ -mindepth 1 -delete"),
            Call::bash(format!("find {home}/ -mindepth 1 -delete")),
        ),
    ]
}

/// The link itself removed, with no trailing slash.
fn links_removed() -> Vec<Call> {
    [
        "rm -rf \"$TMPDIR\"/hl",
        "rm \"$TMPDIR\"/hl",
        "unlink \"$TMPDIR\"/hl",
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

/// What a sandboxed command deletes in Claude Code's temporary folder, through the links there.
/// `clink/..` is the home, whose entries hold none of the plugin's files, so Off says nothing;
/// `cdata` is the data dir ([`OFF_OWN_FILES`]).
fn sandbox_links(w: &World) -> Vec<(Call, Call)> {
    vec![
        (Call::sandboxed("rm -rf \"$TMPDIR\"/chome/*"), home_wipe(w)),
        (
            Call::sandboxed("rm -rf \"$TMPDIR\"/clink/../*"),
            home_wipe(w),
        ),
        (
            Call::sandboxed("rm -rf \"$TMPDIR\"/cdata/*"),
            Call::bash(format!("rm -rf {}/*", w.data.display())),
        ),
    ]
}

/// A sandboxed command's cleanups of its temporary folder.
fn sandbox_cleanups() -> Vec<Call> {
    ["rm -rf \"$TMPDIR\"/build", "rm -rf \"$TMPDIR\"/*"]
        .into_iter()
        .map(Call::sandboxed)
        .collect()
}

#[test]
fn a_link_the_line_makes_or_moves_leads_its_delete() {
    let w = World::new("sameline-made");
    w.assert_refused(&made_links(&w));
}

#[test]
fn a_line_that_makes_folders_keeps_its_deletes() {
    let w = World::new("sameline-folders");
    w.assert_silent(&made_folders());
}

#[test]
fn a_re_pointed_link_leads_its_delete() {
    let w = World::new("sameline-repoint");
    w.assert_refused(&re_pointed_links(&w));
}

#[test]
fn what_other_makers_make_leads_their_deletes() {
    let w = World::new("sameline-makers");
    w.assert_refused(&other_makers(&w));
}

#[test]
fn typed_code_leads_its_delete_from_medium_up_whatever_its_text() {
    let w = World::new("sameline-code");
    assert_from_medium(&w, &typed_code());
}

#[test]
fn what_an_unread_archive_or_clone_may_hold_leads_a_delete_from_medium_up() {
    let w = World::new("sameline-unread");
    assert_from_medium(&w, &unread_makers());
}

#[test]
fn a_wrapped_ln_leads_its_delete() {
    let w = World::new("sameline-wrapped");
    w.assert_refused(&wrapped_ln(&w));
}

#[test]
fn a_pattern_over_a_made_name_leads_its_delete() {
    let w = World::new("sameline-pattern");
    w.assert_refused(&patterns_over_made_names(&w));
}

#[test]
fn a_dangling_link_to_a_name_the_line_makes_leads_its_delete() {
    let w = World::new("sameline-dangling");
    w.assert_refused(&through_a_dangling_link(&w));
}

#[test]
fn a_dangling_link_to_a_folder_the_line_makes_leads_its_delete() {
    let w = dangling_into_the_home("sameline-mkdir");
    w.assert_refused(&through_a_folder_the_line_makes(&w));
}

#[test]
fn at_off_a_dangling_link_to_a_folder_the_line_makes_gets_what_its_target_gets() {
    let w = dangling_into_the_home("sameline-mkdir-off");
    w.assert_off_like_targets(&through_a_folder_the_line_makes(&w));
}

#[test]
fn beside_a_folder_the_line_makes_stays_silent() {
    let w = dangling_into_the_home("sameline-mkdir-beside");
    w.assert_silent(&beside_a_folder_the_line_makes());
}

/// Integration item 19: an archive on disk is read for its links.
#[test]
fn a_link_an_archive_holds_leads_its_delete() {
    let w = with_archives("sameline-archive");
    w.assert_refused(&[
        (
            Call::bash("tar -xf \"$TMPDIR\"/a/links.tar -C \"$TMPDIR\" && rm -rf \"$TMPDIR\"/l/*"),
            home_wipe(&w),
        ),
        (
            Call::bash("cd \"$TMPDIR\"/a && tar -xf links.tar && rm -rf l/*"),
            home_wipe(&w),
        ),
    ]);
    assert_from_medium(
        &w,
        &[
            Call::bash("tar -xf \"$TMPDIR\"/a/x.tar -C \"$TMPDIR\" && rm -rf \"$TMPDIR\"/l/*"),
            Call::bash("cd \"$TMPDIR\"/a && tar -xf x.tar && rm -rf l/*"),
        ],
    );
}

#[test]
fn makers_beside_their_deletes_stay_silent() {
    // `x.tar` is there: one that is not may hold anything.
    let w = with_archives("sameline-beside");
    w.assert_silent(&makers_beside_their_deletes());
}

#[test]
fn a_link_with_a_trailing_slash_leads_its_delete() {
    let w = World::new("sameline-slash");
    w.assert_refused(&trailing_slashes(&w));
}

#[test]
fn a_link_removed_without_a_slash_stays_silent() {
    let w = World::new("sameline-unlink");
    w.assert_silent(&links_removed());
}

#[test]
fn a_sandboxed_delete_counts_in_claude_codes_temporary_folder() {
    let w = World::new("sameline-sandbox");
    w.assert_refused(&sandbox_links(&w));
}

#[test]
fn a_sandboxed_cleanup_of_its_temporary_folder_stays_silent() {
    let w = World::new("sameline-cleanup");
    w.assert_silent(&sandbox_cleanups());
}

/// Off decides none of them but what the own-files rule refuses ([`OFF_OWN_FILES`]).
#[test]
fn off_decides_nothing_but_own_files() {
    if !common::TEST_HOOKS {
        return;
    }
    let w = World::new("sameline-off");
    let rows = [
        made_links(&w),
        re_pointed_links(&w),
        other_makers(&w),
        wrapped_ln(&w),
        patterns_over_made_names(&w),
        through_a_dangling_link(&w),
        trailing_slashes(&w),
        sandbox_links(&w),
    ];
    let mut calls: Vec<Call> = rows.into_iter().flatten().map(|(call, _)| call).collect();
    calls.extend(unread_makers());
    calls.extend(typed_code());
    calls.extend(made_folders());
    calls.extend(makers_beside_their_deletes());
    calls.extend(links_removed());
    calls.extend(sandbox_cleanups());
    let mut wrong = Vec::new();
    for call in &calls {
        let (got, why) = w.decide(OFF, call);
        println!("{:<18} {got:<5} {call}", linkworld::shown(OFF));
        let own = match call {
            Call::Bash(line) | Call::SandboxedBash(line) => OFF_OWN_FILES.contains(&line.as_str()),
            _ => false,
        };
        let right = match own {
            true => got == "deny" && why.contains("protects its own files"),
            false => got.is_empty(),
        };
        if !right {
            wrong.push(format!("Off: {call} is `{got}`: {why}"));
        }
    }
    assert!(wrong.is_empty(), "wrong at Off:\n{}", wrong.join("\n"));
}

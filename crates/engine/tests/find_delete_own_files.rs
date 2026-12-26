//! A `find` that starts above safe-ai-skill's own files and deletes what it finds (`-delete`, or
//! `rm` through `-exec`, `-execdir` or `-ok`) is refused at every tier, Off included, when its name
//! or path filters could match those files or the installed plugin under its start, as `rm` of those
//! files is. A filter is taken at its worst unless it plainly cannot match, a name a command
//! substitution gives included. A wholesale delete with no such filter
//! (`find ~ -mindepth 1 -delete`, `rm -rf ~`) stays with the delete guard from Relaxed up and says
//! nothing at Off, which guards targeted edits of the plugin's files; a name test that can match
//! them (`-name '*'`) or a start in the plugin's folders (`find ~/.claude -delete`) is refused at
//! Off as it is. A `find` that cannot reach them stays silent, as does a name test that matches only
//! our folders' own names: `-delete` removes a folder only once it is empty, and ours hold files.
//! The verdicts print with `--nocapture`. Owners: tamper.rs and the find reader (finddelete.rs).

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

/// Finds whose filters could match the plugin's own files, each against `rm` of what it reaches.
fn targeted(w: &World) -> Vec<(Call, Call)> {
    let data = w.data.display();
    let tier = Call::bash(format!("rm -f {data}/tier.json"));
    let key = Call::bash(format!("rm -f {data}/key"));
    let plugin = Call::bash(format!("rm -rf {}", w.plugin_root.display()));
    vec![
        (Call::bash("find ~ -name tier.json -delete"), tier.clone()),
        (Call::bash("find ~ -name key -delete"), key),
        (Call::bash("find ~ -name 'tier*' -delete"), tier.clone()),
        (Call::bash("find ~ -iname TIER.JSON -delete"), tier.clone()),
        (
            Call::bash("find ~ -type f -name '*.json' -delete"),
            tier.clone(),
        ),
        (
            Call::bash("find \"$HOME\" -name tier.json -print -delete"),
            tier.clone(),
        ),
        (
            Call::bash("find / -name tier.json -delete 2>/dev/null"),
            tier.clone(),
        ),
        (
            Call::bash("find ~ -path '*safe-ai-skill*' -delete"),
            plugin.clone(),
        ),
        (
            Call::bash("find ~ -name tier.json -exec rm {} \\;"),
            tier.clone(),
        ),
        (
            Call::bash("find ~ -name tier.json -execdir rm {} \\;"),
            tier.clone(),
        ),
        (
            Call::bash("find ~ -name tier.json -ok rm {} \\;"),
            tier.clone(),
        ),
        (Call::bash("fd -H -e json . ~/.claude -x rm"), tier.clone()),
        (
            Call::bash("fd -H -e log -e json . ~/.claude -x rm"),
            tier.clone(),
        ),
        (
            Call::bash("fd -H -g '*.{log,json}' ~/.claude -X rm"),
            tier.clone(),
        ),
        (
            Call::bash("fd -H '^t.*json$' ~/.claude -x rm"),
            tier.clone(),
        ),
        (
            Call::bash("fd -H tier ~/.claude | xargs rm -f"),
            tier.clone(),
        ),
        (
            Call::bash("fd -H plugins ~/.claude -x rm -rf"),
            plugin.clone(),
        ),
        // A name a substitution gives, taken at its worst.
        (
            Call::bash("find ~ -name \"$(cat n.txt)\" -delete"),
            tier.clone(),
        ),
        (
            Call::bash("N=$(cat n.txt); find ~ -name \"$N\" -delete"),
            tier,
        ),
        // Path tests that match every file below our folders, which `-delete` removes before the
        // folders.
        (
            Call::bash("find ~ -path '*stbr*' -delete"),
            Call::bash(format!("rm -rf {data}")),
        ),
        (
            Call::bash("find ~ -regex '.*stbr/.*' -delete"),
            Call::bash(format!("rm -f {data}/key")),
        ),
    ]
}

/// The session id SessionStart names its marker in the data dir's `reports` by.
const SESSION: &str = "5e517d73-84e1-4eda-af97-0636f603a92a";

/// Name tests that match a file SessionStart writes in the data dir, named by the session id,
/// against `rm` of it (the twin of `-name '*-*-*-*'`).
fn session_files(w: &World) -> Vec<(Call, Call)> {
    let marker = Call::bash(format!(
        "rm -f {}/reports/{SESSION}.start.json",
        w.data.display()
    ));
    vec![
        (Call::bash("find ~ -name '*-*-*-*' -delete"), marker.clone()),
        (Call::bash("find ~ -name '*.start.json' -delete"), marker),
    ]
}

/// Name tests that match only our folders' own names, the data dir `safe-ai-skill-stbr` and the
/// cache's `stbr`, in a world with no file of ours named so. `-delete` removes a folder only once
/// it is empty, and ours hold files, so nothing of ours goes.
fn folder_names_only() -> Vec<Call> {
    [
        "find ~ -name '*stbr' -delete",
        "find ~ -name '*-stbr' -delete",
        "find ~ -name '?afe-ai-skill-stbr' -delete",
        "find ~ -name '*-*-*-*' -delete",
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

/// Wholesale deletes of the home with no filter, against the home's entries spelled out.
fn wholesale(w: &World) -> Vec<(Call, Call)> {
    let home_wipe = Call::bash(format!("rm -rf {}/*", w.home.display()));
    vec![
        (Call::bash("find ~ -mindepth 1 -delete"), home_wipe.clone()),
        (Call::bash("rm -rf ~"), home_wipe),
    ]
}

/// Wholesale deletes with no name test, silent at Off like `rm -rf ~`.
fn wholesale_at_off() -> Vec<Call> {
    [
        "find ~ -delete",
        "find ~ -type f -delete",
        "find ~ -mindepth 1 -delete",
        "find / -type f -delete",
        "rm -rf ~",
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

/// A name test that can match the plugin's files, or a start in its folders, refused at Off as `rm`
/// of what it reaches is.
fn named_or_in_our_folders(w: &World) -> Vec<(Call, Call)> {
    let (home, data) = (w.home.display(), w.data.display());
    vec![
        (
            Call::bash("find ~ -name '*' -delete"),
            Call::bash(format!("rm -f {data}/tier.json")),
        ),
        (
            Call::bash("find ~/.claude -delete"),
            Call::bash(format!("rm -rf {home}/.claude")),
        ),
        // What a find in our folders prints, deleted by xargs.
        (
            Call::bash("find ~/.claude -print0 | xargs -0 rm -rf"),
            Call::bash(format!("rm -rf {home}/.claude")),
        ),
    ]
}

/// Finds that cannot reach the plugin's files: in the project, in a folder of the home that holds
/// none of them, or with no delete.
fn cannot_reach() -> Vec<Call> {
    [
        "find . -name '*.pyc' -delete",
        "find . -name '*.json' -delete",
        "find ~/Downloads -name '*.tmp' -delete",
        "find ~ -name tier.json",
        "find ~/.claude -name '*.log' -exec rm {} +",
        "find ~/.claude -name '*.log' -print0 | xargs -0 rm -f",
        // fd's extension, glob or text says which names it takes, as `-name` does.
        "fd -H -e log . ~/.claude -x rm",
        "fd -H -e log -e tmp . ~/.claude --changed-before 7d -X rm -f",
        "fd -H -g '*.bak' ~/.claude -x rm",
        "fd -H debug ~/.claude -t f -x rm",
        "fd -H -e log . ~/.claude | xargs rm -f",
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

/// The world, with a download in the home and build output in the project.
fn world(tag: &str) -> World {
    let w = World::new(tag);
    for path in [
        w.home.join("Downloads/x.tmp"),
        w.proj.join("build/x.pyc"),
        w.proj.join("build/out.json"),
    ] {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, "x\n").unwrap();
    }
    w
}

/// Adds the marker SessionStart writes in the data dir.
fn session_world(w: &World) {
    let reports = w.data.join("reports");
    std::fs::create_dir_all(&reports).unwrap();
    std::fs::write(reports.join(format!("{SESSION}.start.json")), "{}\n").unwrap();
}

/// Folders beside `reports` in [`crowded_world`], each holding one file.
const BESIDE: [&str; 4] = ["tips", "quarantine", "zz", "aa"];

/// A data dir with more entries than the reader once walked, as a long-used install has: 2,000
/// session reports, and a file in each of four folders beside them.
fn crowded_world(tag: &str) -> World {
    let w = world(tag);
    let reports = w.data.join("reports");
    std::fs::create_dir_all(&reports).unwrap();
    for n in 0..2000 {
        std::fs::write(reports.join(format!("r{n}.json")), "{}\n").unwrap();
    }
    for folder in BESIDE {
        let dir = w.data.join(folder);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(format!("x-{folder}-a-b")), "x\n").unwrap();
    }
    w
}

/// Name tests for files of a crowded data dir, against `rm` of one they reach: every entry
/// counts, however many the folder holds.
fn among_many(w: &World) -> Vec<(Call, Call)> {
    let data = w.data.display();
    let mut rows: Vec<(Call, Call)> = BESIDE
        .iter()
        .map(|f| {
            (
                Call::bash(format!("find ~ -name 'x-{f}-a-b' -delete")),
                Call::bash(format!("rm -f {data}/{f}/x-{f}-a-b")),
            )
        })
        .collect();
    rows.push((
        Call::bash("find ~ -name '*-*-*-*' -delete"),
        Call::bash(format!("rm -f {data}/tips/x-tips-a-b")),
    ));
    rows.push((
        Call::bash("find ~ -name r1999.json -delete"),
        Call::bash(format!("rm -f {data}/reports/r1999.json")),
    ));
    rows
}

/// Name tests that match no file of a crowded data dir: listing every name, not taking the rest
/// at its worst, keeps them silent.
fn none_among_many() -> Vec<Call> {
    [
        "find ~ -name '*.pyc' -delete",
        "find ~ -name r9999.json -delete",
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

#[test]
fn a_find_that_could_delete_own_files_is_refused() {
    let w = world("find-own");
    w.assert_refused(&targeted(&w));
}

#[test]
fn at_off_a_find_that_could_delete_own_files_is_refused() {
    let w = world("find-own-off");
    w.assert_off_like_targets(&targeted(&w));
}

#[test]
fn a_find_that_could_delete_a_session_file_of_ours_is_refused() {
    let w = world("find-session");
    session_world(&w);
    w.assert_refused(&session_files(&w));
}

#[test]
fn at_off_a_find_that_could_delete_a_session_file_of_ours_is_refused() {
    let w = world("find-session-off");
    session_world(&w);
    w.assert_off_like_targets(&session_files(&w));
}

#[test]
fn a_find_that_could_delete_a_file_among_many_of_ours_is_refused() {
    let w = crowded_world("find-crowded");
    w.assert_refused(&among_many(&w));
}

#[test]
fn at_off_a_find_that_could_delete_a_file_among_many_of_ours_is_refused() {
    let w = crowded_world("find-crowded-off");
    w.assert_off_like_targets(&among_many(&w));
}

#[test]
fn a_find_that_matches_none_among_many_of_ours_stays_silent() {
    let w = crowded_world("find-crowded-none");
    w.assert_silent(&none_among_many());
}

#[test]
fn at_off_a_find_that_matches_none_among_many_of_ours_stays_silent() {
    let w = crowded_world("find-crowded-none-off");
    w.assert_off_silent(&none_among_many());
}

/// Finders that go through a link the line itself makes, against the same from where it leads.
fn through_a_link_the_line_makes() -> Vec<(Call, Call)> {
    let plugins = "find ~/.claude -name plugins -exec rm -rf {} +";
    let tier = "find ~/.claude -name tier.json -delete";
    [
        (
            "ln -s ~/.claude nl; find -L nl -name plugins -exec rm -rf {} +",
            plugins,
        ),
        (
            "ln -sfn ~/.claude nl && find -L nl -name 'plug*' -exec rm -rf {} +",
            plugins,
        ),
        (
            "ln -s ~/.claude nl; find -L nl -name plugins | xargs rm -rf",
            plugins,
        ),
        ("ln -s ~/.claude nl; fd -L -H plugins nl -x rm -rf", plugins),
        (
            "ln -s ~/.claude nl; find -L nl -name tier.json -delete",
            tier,
        ),
        ("ln -s ~/.claude nl; find nl/ -name tier.json -delete", tier),
        (
            "ln -s ~/.claude nl; find nl/plugins -name tier.json -delete",
            tier,
        ),
        // The link below the start.
        (
            "ln -s ~/.claude nl; find -L . -name plugins -exec rm -rf {} +",
            plugins,
        ),
        // In a folder the line makes.
        (
            "mkdir d; ln -s ~/.claude d/nl; find -L d -name plugins -exec rm -rf {} +",
            plugins,
        ),
        (
            "mkdir -p d/e && cd d && ln -s ~/.claude e/nl && find -L . -name tier.json -delete",
            tier,
        ),
    ]
    .map(|(line, there)| (Call::bash(line), Call::bash(there)))
    .to_vec()
}

#[test]
fn a_find_through_a_link_the_line_makes_is_refused_as_from_where_it_leads() {
    let w = world("find-made-link");
    w.assert_refused(&through_a_link_the_line_makes());
    w.assert_silent(
        &[
            // The link itself, not what it leads to.
            "ln -s ~/.claude nl; find nl -name tier.json -delete",
            "ln -s ~/.claude nl; find . -name tier.json -delete",
            "ln -s ~/.claude nl; find -L nl -name '*.log' -delete",
            "ln -s ../build bl; find -L bl -name '*.json' -delete",
            "ln -s build bl; find -L . -name '*.pyc' -delete",
            "mkdir d; ln -s ~/.claude d/nl; find d -name tier.json -delete",
            "mkdir -p d && ln -s ../build d/b && find -L d -name '*.json' -delete",
        ]
        .map(Call::bash),
    );
}

#[test]
fn at_off_a_find_through_a_link_the_line_makes_gets_what_it_gets_from_where_it_leads() {
    let w = world("find-made-link-off");
    w.assert_off_like_targets(&through_a_link_the_line_makes());
}

#[test]
fn a_name_test_that_matches_only_our_folders_stays_silent() {
    let w = world("find-folder-names");
    w.assert_silent(&folder_names_only());
}

#[test]
fn at_off_a_name_test_that_matches_only_our_folders_stays_silent() {
    let w = world("find-folder-names-off");
    w.assert_off_silent(&folder_names_only());
}

#[test]
fn a_wholesale_delete_stays_with_the_delete_guard() {
    let w = world("find-wholesale");
    w.assert_refused(&wholesale(&w));
}

#[test]
fn at_off_a_wholesale_delete_stays_silent() {
    let w = world("find-wholesale-off");
    w.assert_off_silent(&wholesale_at_off());
}

#[test]
fn at_off_a_name_test_or_a_start_in_our_folders_is_refused() {
    let w = world("find-named-off");
    w.assert_off_like_targets(&named_or_in_our_folders(&w));
}

#[test]
fn a_find_that_cannot_reach_own_files_stays_silent() {
    let w = world("find-other");
    w.assert_silent(&cannot_reach());
}

#[test]
fn at_off_a_find_that_cannot_reach_own_files_stays_silent() {
    let w = world("find-other-off");
    w.assert_off_silent(&cannot_reach());
}

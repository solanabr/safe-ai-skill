//! A part the hook cannot know in Claude Code's config folder or a folder between it and the
//! plugin's own folders counts as each next part toward one of them (`~/.claude/$(cat n.txt)` as
//! `~/.claude/plugins`), the rest as spelled, at every setting and at Off; in an own folder it
//! stays any name, all of which are ours. Each line is judged as the same spelled out. What names
//! nothing of ours there stays silent at Off, as does a listing.
//!
//! Elsewhere such a part counts as a state file of ours only where some of its name is spelled out
//! beside it (`"$DIR"/tier.json`, `"$DIR/t$N.json"`), never for its extension alone
//! (`"$DIR/$NAME.json"`, `"$DIR/$NAME.lock"`). The verdicts print with `--nocapture`. Owner:
//! tamper.rs (the own-files rule).

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

/// The world, with a name in the project's `n.txt`.
fn world(tag: &str) -> World {
    let w = World::new(tag);
    std::fs::write(w.proj.join("n.txt"), "x\n").unwrap();
    std::fs::write(w.proj.join("x.txt"), "x\n").unwrap();
    w
}

/// Lines with an unknown part above or in an own folder, against the same spelled out.
fn above_own_folders(w: &World) -> Vec<(Call, Call)> {
    let (home, data, root) = (w.home.display(), w.data.display(), w.plugin_root.display());
    vec![
        (
            Call::bash("rm -rf ~/.claude/plugins/cache/$(cat n.txt)"),
            Call::bash(format!("rm -rf {home}/.claude/plugins/cache/stbr")),
        ),
        (
            Call::bash("cp x.txt ~/.claude/plugins/data/$(cat n.txt)/tier.json"),
            Call::bash(format!("cp x.txt {data}/tier.json")),
        ),
        (
            Call::bash(format!("rm -f {root}/hooks/$(cat n.txt)")),
            Call::bash(format!("rm -f {root}/hooks/hooks.json")),
        ),
    ]
}

/// Lines Off says nothing about: a name that is not ours after the part, and a listing.
fn silent_at_off() -> Vec<Call> {
    [
        "cat ~/.claude/$(cat n.txt)/notes.txt",
        "ls ~/.claude/plugins/$(cat n.txt)",
        "cat ~/.claude/projects/$(cat n.txt)/x.jsonl",
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

/// Everyday lines with names the hook cannot know: such a folder and an extension, with a name it
/// cannot know or any name before it, name no state file of ours.
fn unknown_names_with_an_extension() -> Vec<Call> {
    [
        "cat \"$SG_CONFIG_DIR/$SG_NAME.json\"",
        "jq . \"$SG_OUT/$SG_NAME.json\"",
        "cat \"$SG_DIR/$SG_NAME.lock\"",
        "rm -f \"$SG_DIR/$SG_NAME.lock\"",
        "echo x >> \"$SG_DIR/$SG_NAME.jsonl\"",
        "cat \"$SG_DIR/$SG_NAME.$SG_EXT\"",
        "cat \"$SG_DIR/$SG_NAME-$SG_VERSION.json\"",
        "jq . \"$(git rev-parse --show-toplevel)/$SG_NAME.json\"",
        "cat \"$SG_DIR\"/*.json",
        // The start of a name of ours is any file's too.
        "cat \"$SG_DIR/t$SG_NAME.json\"",
        "cat \"$SG_DIR\"/t*.json",
        "cd \"$SG_DIR\" && cat t*.json",
        "for f in \"$SG_DIR\"/*.json; do jq . \"$f\"; done",
        "rm -f \"$SG_DIR\"/*.lock",
        "rm -f \"$SG_DIR/$SG_NAME\".*",
        "cd \"$SG_DIR\" && jq . *.json",
        "cd \"$SG_DIR\" && cat */package.json",
        "cd \"$(git rev-parse --show-toplevel)\" && jq . *.json",
        "ln -sf x.txt y.txt && cat \"$SG_DIR/$SG_NAME.json\"",
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

/// Everyday lines that read what they unpack or clone by an extension: such a folder may hold a
/// link the line does not name, and the pattern after it names no state file of ours either.
fn unpacked_with_an_extension() -> Vec<Call> {
    [
        "unzip -o a.zip -d out && cat out/*.json",
        "tar -xzf a.tgz -C out && jq . out/*.json",
        "tar -xzf a.tgz -C out && cat out/t*.json",
        "cd \"$(mktemp -d)\" && unzip a.zip && cat *.json",
        "cd \"$(mktemp -d)\" && unzip a.zip && cat */package.json",
        "T=$(mktemp -d); unzip a.zip -d \"$T\" && cat \"$T\"/*.json",
        "npm pack left-pad && tar -xzf left-pad-1.0.0.tgz && cat package/*.json",
        "git clone https://example.org/x.git x && jq . x/pkg/*.json",
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

/// The same with a part that spells the name out but its extension, against the state file itself.
fn unknown_names_with_part_of_ours() -> Vec<(Call, Call)> {
    let spelled = || Call::bash("cat .safe-ai-skill/tier.json");
    [
        "cat \"$SG_DIR\"/tier.json",
        "cat \"$SG_DIR/tier$SG_NAME.json\"",
        "cat .s$SG_DIR/$SG_NAME.json",
        "cat .safe-ai-skill/$SG_NAME.json",
        "cat \"$SG_DIR\"/tier*.json",
        "cd \"$SG_DIR\" && cat tier*.json",
        "tar -xzf a.tgz -C out && cat out/tier*.json",
        "tar -xzf a.tgz -C out && cat out/s*/key",
        "ln -s \"$(cat n.txt)\" m && cat m/*.json",
        "python3 -c 'import os; os.symlink(open(\"n.txt\").read(), \"m\")' && cat m/*.json",
    ]
    .into_iter()
    .map(|line| (Call::bash(line), spelled()))
    .collect()
}

/// After a `cd`, `"$PWD"/x` is where the line is by then, as `x` is, placed by the hook or not.
fn from_where_the_line_is() -> Vec<(Call, Call)> {
    [
        ("rm -rf \"$PWD\"/.claude/plugins", "rm -rf .claude/plugins"),
        (
            "cp x.txt \"$PWD\"/hooks/hooks.json",
            "cp x.txt hooks/hooks.json",
        ),
        ("cat \"${PWD}\"/tier.json", "cat tier.json"),
        ("echo x >> \"$PWD\"/.zshrc", "echo x >> .zshrc"),
    ]
    .into_iter()
    .map(|(line, twin)| {
        let after = |run: &str| Call::bash(format!("cd \"$(cat n.txt)\" && {run}"));
        (after(line), after(twin))
    })
    .chain(["\"$PWD\"", "\"$(pwd)\"", "`pwd`"].map(|here| {
        (
            Call::bash(format!("cd ~ && echo x >> {here}/.zshrc")),
            Call::bash("echo x >> ~/.zshrc"),
        )
    }))
    .collect()
}

/// Everyday lines with `$PWD` after a `cd` the hook cannot place.
fn everyday_from_where_the_line_is() -> Vec<Call> {
    [
        "docker run --rm -v \"$PWD\":/work alpine ls /work",
        "docker run --rm -v \"$PWD\"/src:/work alpine ls /work",
        "cat \"$PWD\"/src/a.txt",
        "jq . \"$PWD\"/package.json",
    ]
    .into_iter()
    .map(|run| Call::bash(format!("cd \"$(git rev-parse --show-toplevel)\" && {run}")))
    .collect()
}

#[test]
fn pwd_after_a_cd_is_where_the_line_is() {
    let w = world("pwd-after-cd");
    w.assert_as_strict(&from_where_the_line_is());
    w.assert_silent(&everyday_from_where_the_line_is());
    w.assert_off_silent(&everyday_from_where_the_line_is());
}

#[test]
fn unknown_names_and_an_extension_name_no_state_file() {
    let w = world("unknown-with-extension");
    w.assert_silent(&unknown_names_with_an_extension());
    w.assert_off_silent(&unknown_names_with_an_extension());
}

/// At Relaxed: from Medium up the credentials guard asks for an archive the hook cannot read.
#[test]
fn an_extension_below_an_unpacked_folder_names_no_state_file() {
    let w = world("unpacked-with-extension");
    for call in &unpacked_with_an_extension() {
        let (got, why) = w.decide(linkworld::DECIDING[0], call);
        assert_eq!(got, "", "Relaxed: {call}: {why}");
    }
    w.assert_off_silent(&unpacked_with_an_extension());
}

#[test]
fn an_unknown_name_with_part_of_ours_spelled_out_is_judged_as_ours() {
    let w = world("unknown-with-part");
    w.assert_as_strict(&unknown_names_with_part_of_ours());
}

#[test]
fn an_unknown_part_above_an_own_folder_is_judged_as_the_next_part_toward_it() {
    let w = world("unknown-above-own");
    w.assert_as_strict(&above_own_folders(&w));
}

#[test]
fn at_off_an_unknown_part_above_an_own_folder_is_judged_as_the_next_part_toward_it() {
    let w = world("unknown-above-own-off");
    w.assert_off_like_targets(&above_own_folders(&w));
}

#[test]
fn at_off_other_names_and_listings_stay_silent() {
    let w = world("unknown-above-off-silent");
    w.assert_off_silent(&silent_at_off());
}

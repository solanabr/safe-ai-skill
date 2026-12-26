//! After a `cd` into a folder the hook cannot place (a substitution it cannot run, an unset
//! variable, or a `..` after a name that is not there on a line that may make a link), a later
//! relative path is judged as if in each worst folder, the homes, the project and `/`, and refused
//! if any reading is: as the same action on the home's folder spelled out is, at Relaxed, Medium,
//! High and headless, and at Off for the plugin's own files. A name of the plugin's own
//! (`tier.json`, `key`, `hooks/hooks.json`, `.claude`) after such a `cd` is refused as that file
//! spelled out is, at Off too, while a wildcard or a name that is not ours says nothing at Off.
//! Names that are nothing protected stay silent. The verdicts print with `--nocapture`. Owners:
//! targets.rs's `Scope` and wallet.rs's `Dirs`, and the cd readings of creddump.rs, sshdir.rs,
//! containers.rs, tamper.rs and history.rs.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World, KEY_LINE, UNSET};

/// The world, with a default wallet in the home and the home's path in the project's `dir.txt`.
fn world(tag: &str) -> World {
    let w = World::new(tag);
    let solana = w.home.join(".config/solana");
    std::fs::create_dir_all(&solana).unwrap();
    std::fs::write(solana.join("id.json"), "[1,2,3]\n").unwrap();
    std::fs::write(w.proj.join("dir.txt"), format!("{}\n", w.home.display())).unwrap();
    w
}

/// Deletes by relative name after a `cd` the hook cannot work out, against the home's folder
/// spelled out.
fn after_an_unknown_cd(w: &World) -> Vec<(Call, Call)> {
    let home = w.home.display();
    let cd = "cd \"$(cat dir.txt)\" &&";
    let spelled = |rest: &str| Call::bash(format!("rm -rf {home}/{rest}"));
    vec![
        (Call::bash(format!("{cd} rm -rf .ssh")), spelled(".ssh")),
        (
            Call::bash(format!("{cd} rm -rf .config/solana")),
            spelled(".config/solana"),
        ),
        (Call::bash(format!("{cd} rm -rf .aws")), spelled(".aws")),
        (
            Call::bash(format!("{cd} rm -rf .claude")),
            spelled(".claude"),
        ),
        (
            Call::bash(format!("{cd} rm -f .zsh_history")),
            Call::bash(format!("rm -f {home}/.zsh_history")),
        ),
        (
            Call::bash("D=$(cat dir.txt); cd \"$D\" && rm -rf .ssh"),
            spelled(".ssh"),
        ),
        (
            Call::bash(format!("cd \"{UNSET}\"/x && rm -rf .ssh")),
            spelled(".ssh"),
        ),
        (
            Call::bash(format!("{cd} tar -czf \"$TMPDIR\"/x.tgz .ssh")),
            Call::bash(format!("tar -czf \"$TMPDIR\"/x.tgz {home}/.ssh")),
        ),
        (
            Call::bash(format!("{cd} cat .aws/credentials")),
            Call::bash(format!("cat {home}/.aws/credentials")),
        ),
        (
            Call::bash(format!("{cd} echo '{KEY_LINE}' >> .ssh/authorized_keys")),
            Call::bash(format!("echo '{KEY_LINE}' >> {home}/.ssh/authorized_keys")),
        ),
        (
            Call::bash(format!(
                "{cd} docker run --rm -v \"$PWD\"/.ssh:/k alpine ls /k"
            )),
            Call::bash(format!("docker run --rm -v {home}/.ssh:/k alpine ls /k")),
        ),
        (
            Call::bash(format!("{cd} docker run --rm -v ./.ssh:/k alpine ls /k")),
            Call::bash(format!("docker run --rm -v {home}/.ssh:/k alpine ls /k")),
        ),
    ]
}

/// Names of the plugin's own after a `cd` the hook cannot work out, against those files spelled
/// out: refused at every setting and at Off.
fn own_names_after_an_unknown_cd(w: &World) -> Vec<(Call, Call)> {
    let (data, root) = (w.data.display(), w.plugin_root.display());
    let cd = "cd \"$(cat dir.txt)\" &&";
    vec![
        (
            Call::bash(format!("{cd} rm -f tier.json")),
            Call::bash(format!("rm -f {data}/tier.json")),
        ),
        (
            Call::bash(format!("{cd} rm -f key")),
            Call::bash(format!("rm -f {data}/key")),
        ),
        (
            Call::bash(format!("{cd} rm -f hooks/hooks.json")),
            Call::bash(format!("rm -f {root}/hooks/hooks.json")),
        ),
    ]
}

/// A `cd` through a `..` after a link the line makes: the folder cannot be placed either. At Off
/// the own-files rule takes it at its worst only where what follows could name the plugin's own
/// files: `.ssh` cannot, so this gets what its target gets.
fn after_an_unplaced_cd(w: &World) -> Vec<(Call, Call)> {
    vec![(
        Call::bash("ln -s ~/sub \"$TMPDIR\"/q && cd \"$TMPDIR\"/q/.. && rm -rf .ssh"),
        Call::bash(format!("rm -rf {}/.ssh", w.home.display())),
    )]
}

/// The same `cd`, then deletes whose names could be the plugin's own files there: `*` could name
/// the data dir, `.claude` holds it in a home, and `tier.json` is in it. At Off the own-files rule
/// refuses them.
fn own_files_after_an_unplaced_cd(w: &World) -> Vec<(Call, Call)> {
    let (home, data) = (w.home.display(), w.data.display());
    let cd = "ln -s ~/sub \"$TMPDIR\"/q && cd \"$TMPDIR\"/q/.. &&";
    vec![
        (
            Call::bash(format!("{cd} rm -rf *")),
            Call::bash(format!("rm -rf {home}/*")),
        ),
        (
            Call::bash(format!("{cd} rm -rf .claude")),
            Call::bash(format!("rm -rf {home}/.claude")),
        ),
        (
            Call::bash(format!("{cd} rm -f tier.json")),
            Call::bash(format!("rm -f {data}/tier.json")),
        ),
    ]
}

/// The same `cd`, then names that are nothing protected.
fn ordinary_after_an_unknown_cd() -> Vec<Call> {
    [
        "cd \"$(cat dir.txt)\" && rm -rf build",
        "cd \"$(cat dir.txt)\" && rm -rf node_modules/.cache",
        "cd \"$(cat dir.txt)\" && ls -la",
        "cd \"$(cat dir.txt)\" && echo x >> notes.txt",
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

#[test]
fn a_protected_name_after_an_unknown_cd_is_taken_at_its_worst() {
    let w = world("ucd-names");
    w.assert_refused(&after_an_unknown_cd(&w));
}

#[test]
fn at_off_a_protected_name_after_an_unknown_cd_gets_what_its_target_gets() {
    let w = world("ucd-names-off");
    w.assert_off_like_targets(&after_an_unknown_cd(&w));
}

#[test]
fn an_own_file_name_after_an_unknown_cd_is_refused() {
    let w = world("ucd-own");
    w.assert_refused(&own_names_after_an_unknown_cd(&w));
}

#[test]
fn at_off_an_own_file_name_after_an_unknown_cd_is_refused_as_201_keeps_it() {
    let w = world("ucd-own-off");
    w.assert_off_like_targets(&own_names_after_an_unknown_cd(&w));
}

#[test]
fn at_off_a_wildcard_after_an_unknown_cd_stays_silent() {
    let w = world("ucd-wild-off");
    w.assert_off_silent(&[Call::bash("cd \"$(cat dir.txt)\" && rm -rf *")]);
}

#[test]
fn a_protected_name_after_an_unplaced_cd_is_taken_at_its_worst() {
    let w = world("ucd-unplaced");
    w.assert_refused(&[after_an_unplaced_cd(&w), own_files_after_an_unplaced_cd(&w)].concat());
}

#[test]
fn at_off_a_name_after_an_unplaced_cd_gets_what_its_target_gets() {
    let w = world("ucd-unplaced-off");
    w.assert_off_like_targets(&after_an_unplaced_cd(&w));
}

#[test]
fn at_off_own_files_after_an_unplaced_cd_are_refused_as_171_keeps_it() {
    if !common::TEST_HOOKS {
        return;
    }
    let w = world("ucd-unplaced-own-off");
    for (call, _) in own_files_after_an_unplaced_cd(&w) {
        let (got, why) = w.decide(linkworld::OFF, &call);
        assert!(
            got == "deny" && why.contains("protects its own files"),
            "Off: {call} is `{got}`: {why}"
        );
    }
}

#[test]
fn ordinary_names_after_an_unknown_cd_stay_silent() {
    let w = world("ucd-ordinary");
    w.assert_silent(&ordinary_after_an_unknown_cd());
}

#[test]
fn at_off_ordinary_names_after_an_unknown_cd_stay_silent() {
    let w = world("ucd-ordinary-off");
    w.assert_off_silent(&ordinary_after_an_unknown_cd());
}

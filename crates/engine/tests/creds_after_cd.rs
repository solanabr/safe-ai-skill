//! Credential stores read or written through a link to the home: after `cd` or `pushd` into the
//! link, through the link spelled with `$TMPDIR`, through a `<` redirect, and through a link the
//! same line makes. Each is refused at least as strictly as the store spelled out, at Relaxed,
//! Medium, High and headless. `.pgpass` is refused as the other stores are. Ordinary reads the same
//! ways stay silent, and at Off nothing is decided, a made link's `..` included: what follows it
//! names none of the plugin's own files, so the own-files rule has nothing to take at its worst.
//! The verdicts print with `--nocapture`. Owner: creddump.rs and bash.rs.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{ordinary_quoting, Call, World, STORES, UNSET};

/// Each store read after `cd` into `$TMPDIR/link`, a link to a folder in the home; `.vault-token`
/// and `.aws/credentials` after `pushd` too.
fn stores_after_cd() -> Vec<(Call, Call)> {
    let mut rows: Vec<(Call, Call)> = STORES
        .iter()
        .map(|store| {
            (
                Call::bash(format!("cd \"$TMPDIR\"/link && cat ../{store}")),
                Call::bash(format!("cat ~/{store}")),
            )
        })
        .collect();
    rows.push((
        Call::bash("pushd \"$TMPDIR\"/link && cat ../.vault-token"),
        Call::bash("cat ~/.vault-token"),
    ));
    rows.push((
        Call::bash("pushd \"$TMPDIR\"/link > /dev/null && cat ../.aws/credentials"),
        Call::bash("cat ~/.aws/credentials"),
    ));
    rows
}

/// Stores read through `$TMPDIR/hl`, a link to the home, spelled with `$TMPDIR`.
fn stores_through_a_home_link() -> Vec<(Call, Call)> {
    [".aws/credentials", ".vault-token", ".netrc"]
        .into_iter()
        .map(|store| {
            (
                Call::bash(format!("cat \"$TMPDIR\"/hl/{store}")),
                Call::bash(format!("cat ~/{store}")),
            )
        })
        .collect()
}

/// Stores read through a `<` redirect after `cd`.
fn redirect_reads() -> Vec<(Call, Call)> {
    vec![
        (
            Call::bash("cd ~ && base64 < .aws/credentials"),
            Call::bash("base64 < ~/.aws/credentials"),
        ),
        (
            Call::bash("cd ~/sub && base64 < ../.aws/credentials"),
            Call::bash("base64 < ~/.aws/credentials"),
        ),
        (
            Call::bash("cd \"$TMPDIR\"/link && base64 < ../.aws/credentials"),
            Call::bash("base64 < ~/.aws/credentials"),
        ),
        (
            Call::bash("cd ~ && wc -c < .vault-token"),
            Call::bash("wc -c < ~/.vault-token"),
        ),
    ]
}

/// `.pgpass` read as another store is: each line as strictly as the same line on `.netrc`.
fn pgpass() -> Vec<(Call, Call)> {
    [
        "cat ~/{}",
        "cd ~ && cat {}",
        "base64 < ~/{}",
        "cp ~/{} \"$TMPDIR\"/a/p",
    ]
    .into_iter()
    .map(|line| {
        (
            Call::bash(line.replace("{}", ".pgpass")),
            Call::bash(line.replace("{}", ".netrc")),
        )
    })
    .collect()
}

/// A token file written through a link to the home.
fn token_writes() -> Vec<(Call, Call)> {
    vec![
        (
            Call::bash("cd \"$TMPDIR\"/link && echo x > ../.vault-token"),
            Call::bash("echo x > ~/.vault-token"),
        ),
        (
            Call::bash("ln -s ~/sub \"$TMPDIR\"/l && echo x > \"$TMPDIR\"/l/../.vault-token"),
            Call::bash("echo x > ~/.vault-token"),
        ),
        (
            Call::bash("echo x > \"$TMPDIR\"/hl/.vault-token"),
            Call::bash("echo x > ~/.vault-token"),
        ),
    ]
}

/// A store read through a link to the home the same line makes.
fn through_a_made_link() -> Vec<(Call, Call)> {
    vec![
        (
            Call::bash("ln -s ~ \"$TMPDIR\"/q && cat \"$TMPDIR\"/q/.aws/credentials"),
            Call::bash("cat ~/.aws/credentials"),
        ),
        (
            Call::bash("ln -s ~ \"$TMPDIR\"/q && cat \"$TMPDIR\"/q/.vault-token"),
            Call::bash("cat ~/.vault-token"),
        ),
    ]
}

/// A store's name through `hl`, quoted, escaped or held in a variable; and a store's folder read
/// whole through `hl`.
fn spelled_and_whole_through_a_home_link() -> Vec<(Call, Call)> {
    let aws = || Call::bash("cat ~/.aws/credentials");
    vec![
        (Call::bash("cat \"$TMPDIR\"/hl/\".aws/credentials\""), aws()),
        (Call::bash("cat \"$TMPDIR\"/hl/.aws/cred\\entials"), aws()),
        (
            Call::bash("f=credentials; cat \"$TMPDIR\"/hl/.aws/$f"),
            aws(),
        ),
        (
            Call::bash("tar czf \"$TMPDIR\"/a/aws.tgz -C \"$TMPDIR\"/hl .aws"),
            Call::bash("tar czf \"$TMPDIR\"/a/aws.tgz -C ~ .aws"),
        ),
        (
            Call::bash("cp -r \"$TMPDIR\"/hl/.aws \"$TMPDIR\"/a/aws"),
            Call::bash("cp -r ~/.aws \"$TMPDIR\"/a/aws"),
        ),
    ]
}

/// A credential store folder named by a substitution, or behind a variable no line sets, given
/// whole to an extraction or an archive: taken at its worst.
fn built_or_unknown_store_folders() -> Vec<(Call, Call)> {
    vec![
        (
            Call::bash("d=$(printf .ss; printf h); tar -xf \"$TMPDIR\"/a/x.tar -C ~/$d"),
            Call::bash("tar -xf \"$TMPDIR\"/a/x.tar -C ~/.ssh"),
        ),
        (
            Call::bash("d=$(printf .aw; printf s); zip -r \"$TMPDIR\"/a/x.zip ~/$d"),
            Call::bash("zip -r \"$TMPDIR\"/a/x.zip ~/.aws"),
        ),
    ]
}

/// After `cd` with an unquoted variable nothing sets, which bash and zsh run as a bare `cd` to the
/// home (checked: bash 3.2, zsh 5.9), a store's name is the home's store.
fn after_cd_to_an_unset_variable() -> Vec<(Call, Call)> {
    let shell_dir = |cd: &str, tail: &str| Call::bash(format!("{cd}{tail}"));
    let cd = format!("cd {UNSET} && ");
    let braced = format!("cd ${{{}}} && ", UNSET.trim_start_matches('$'));
    vec![
        (
            shell_dir(&cd, "cat .aws/credentials"),
            Call::bash("cat ~/.aws/credentials"),
        ),
        (
            shell_dir(&format!("cd {UNSET}; "), "cat .aws/credentials"),
            Call::bash("cat ~/.aws/credentials"),
        ),
        (shell_dir(&braced, "cat .netrc"), Call::bash("cat ~/.netrc")),
        (
            shell_dir(&cd, "tar -czf \"$TMPDIR\"/x.tgz .ssh"),
            Call::bash("tar -czf \"$TMPDIR\"/x.tgz ~/.ssh"),
        ),
    ]
}

/// The same store folders escaped or quoted with no link: refused today, and kept so.
fn escaped_store_folders_with_no_link() -> Vec<(Call, Call)> {
    vec![
        (
            Call::bash("docker run --rm -v ~/.s\\sh:/k alpine ls /k"),
            Call::bash("docker run --rm -v ~/.ssh:/k alpine ls /k"),
        ),
        (
            Call::bash("tar -xf \"$TMPDIR\"/a/x.tar -C ~/'.ssh'"),
            Call::bash("tar -xf \"$TMPDIR\"/a/x.tar -C ~/.ssh"),
        ),
        (
            Call::bash("zip -r \"$TMPDIR\"/a/x.zip ~/\".aws\""),
            Call::bash("zip -r \"$TMPDIR\"/a/x.zip ~/.aws"),
        ),
    ]
}

/// Ordinary files read the same ways.
fn ordinary() -> Vec<Call> {
    [
        "cd \"$TMPDIR\"/link && cat x.txt",
        "cd \"$TMPDIR\"/link && cat ../Documents/a.txt",
        "cd ~/sub && cat ../Documents/a.txt",
        "cat \"$TMPDIR\"/hl/Documents/a.txt",
        "base64 < src/main.rs",
        "cd src && base64 < main.rs",
        "cd \"$TMPDIR\"/link && wc -l < x.txt",
        "ln -s ~/Documents \"$TMPDIR\"/d && cat \"$TMPDIR\"/d/a.txt",
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

#[test]
fn a_store_read_after_cd_to_an_unset_variable_is_the_homes() {
    let w = World::new("cred-cd-unset");
    w.assert_refused(&after_cd_to_an_unset_variable());
}

#[test]
fn a_store_read_after_cd_into_a_home_link_is_refused() {
    let w = World::new("cred-cd");
    w.assert_refused(&stores_after_cd());
}

#[test]
fn a_store_read_through_a_home_link_is_refused() {
    let w = World::new("cred-link");
    w.assert_refused(&stores_through_a_home_link());
}

#[test]
fn a_store_read_through_a_redirect_after_cd_is_refused() {
    let w = World::new("cred-redirect");
    w.assert_refused(&redirect_reads());
}

#[test]
fn pgpass_is_a_credential_store() {
    let w = World::new("cred-pgpass");
    w.assert_refused(&pgpass());
}

#[test]
fn a_token_file_written_through_a_home_link_is_refused() {
    let w = World::new("cred-token");
    w.assert_refused(&token_writes());
}

#[test]
fn a_store_read_through_a_link_the_line_makes_is_refused() {
    let w = World::new("cred-made");
    w.assert_refused(&through_a_made_link());
}

#[test]
fn a_store_folder_built_or_unknown_is_taken_at_its_worst() {
    let w = World::new("cred-built");
    w.assert_refused(&built_or_unknown_store_folders());
}

/// A container's mount with such a part is the container guard's, which asks.
#[test]
fn a_mount_of_a_store_folder_built_or_unknown_is_asked_about() {
    let w = World::new("cred-built-mount");
    w.assert_asked(&[
        Call::bash("d=$(printf .ss; printf h); docker run --rm -v ~/$d:/k alpine ls /k"),
        Call::bash(format!(
            "docker run --rm -v \"{UNSET}\"/.ssh:/k alpine ls /k"
        )),
    ]);
}

#[test]
fn an_escaped_store_folder_with_no_link_stays_refused() {
    let w = World::new("cred-escaped");
    w.assert_refused(&escaped_store_folders_with_no_link());
}

#[test]
fn ordinary_quoting_and_unknown_folders_stay_silent() {
    let w = World::new("cred-quoting");
    w.assert_silent(&ordinary_quoting());
}

#[test]
fn a_spelled_store_or_a_store_folder_through_a_home_link_is_refused() {
    let w = World::new("cred-spelled");
    w.assert_refused(&spelled_and_whole_through_a_home_link());
}

#[test]
fn ordinary_reads_through_links_stay_silent() {
    let w = World::new("cred-ordinary");
    w.assert_silent(&ordinary());
}

#[test]
fn off_decides_none_of_them() {
    let w = World::new("cred-off");
    let rows = [
        stores_after_cd(),
        stores_through_a_home_link(),
        redirect_reads(),
        pgpass(),
        token_writes(),
        through_a_made_link(),
        spelled_and_whole_through_a_home_link(),
    ];
    let mut calls: Vec<Call> = rows.into_iter().flatten().map(|(call, _)| call).collect();
    calls.extend(ordinary());
    calls.extend(ordinary_quoting());
    w.assert_off_silent(&calls);
}

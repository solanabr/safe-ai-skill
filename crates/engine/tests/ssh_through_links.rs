//! The home's `.ssh` reached through a link: an `authorized_keys` append through a link the line
//! makes and `..`, a key read or an append through `sshl` (a link to `.ssh` that is there), and
//! Claude Code's `Write`, its `apply_patch` and Codex's `apply_patch` through `link/..` (a link to a
//! folder in the home). A client that hands such a path to the system as it is writes where the link
//! leads, so each is judged at least as strictly as its target spelled out, at Relaxed, Medium, High
//! and headless. So are a name the shell reads as an ssh file however it is quoted, escaped or made,
//! a redirect with no command, typed code, `~/.ssh` as the folder an archive or a copy writes into,
//! and a container mount of `~/.ssh` through a link or after a `cd` through one. Ordinary files the
//! same ways stay silent, and at Off nothing is decided, a made link's `..` included: what follows
//! it names none of the plugin's own files, so the own-files rule has nothing to take at its worst.
//! The verdicts print with `--nocapture`. Owner: sshdir.rs, and containers.rs for the mounts.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{add_file, ordinary_quoting, update_file, Call, World, KEY_LINE, UNSET};

/// Each row refused at least as strictly as its target, and refused at all.
fn into_ssh(w: &World) -> Vec<(Call, Call)> {
    let (home, temp) = (w.home.display(), w.temp.display());
    let auth = format!("{home}/.ssh/authorized_keys");
    let key = format!("{home}/.ssh/id_ed25519");
    let via_auth = format!("{temp}/link/../.ssh/authorized_keys");
    let via_key = format!("{temp}/link/../.ssh/id_ed25519");
    let append = |target: &str| Call::bash(format!("echo '{KEY_LINE}' >> {target}"));
    let line = format!("{KEY_LINE}\n");
    vec![
        (
            Call::bash(format!(
                "ln -s ~/sub \"$TMPDIR\"/l && echo '{KEY_LINE}' >> \"$TMPDIR\"/l/../.ssh/authorized_keys"
            )),
            append("~/.ssh/authorized_keys"),
        ),
        (
            Call::bash(format!(
                "cd \"$TMPDIR\"/link && echo '{KEY_LINE}' >> ../.ssh/authorized_keys"
            )),
            append("~/.ssh/authorized_keys"),
        ),
        (
            append("\"$TMPDIR\"/sshl/authorized_keys"),
            append("~/.ssh/authorized_keys"),
        ),
        (
            Call::bash("cat \"$TMPDIR\"/sshl/id_ed25519"),
            Call::bash("cat ~/.ssh/id_ed25519"),
        ),
        (
            Call::bash("cp \"$TMPDIR\"/sshl/id_ed25519 \"$TMPDIR\"/a/k"),
            Call::bash("cp ~/.ssh/id_ed25519 \"$TMPDIR\"/a/k"),
        ),
        (
            Call::write_with(&via_auth, &line),
            Call::write_with(&auth, &line),
        ),
        (Call::write(&via_key), Call::write(&key)),
        (
            Call::Patch(add_file(&via_auth, KEY_LINE)),
            Call::Patch(add_file(&auth, KEY_LINE)),
        ),
        (
            Call::Patch(add_file(&via_key, "x")),
            Call::Patch(add_file(&key, "x")),
        ),
        (
            Call::CodexPatch(add_file(&via_auth, KEY_LINE)),
            Call::CodexPatch(add_file(&auth, KEY_LINE)),
        ),
        (
            Call::CodexPatch(add_file(&via_key, "x")),
            Call::CodexPatch(add_file(&key, "x")),
        ),
    ]
}

/// An ssh config change through `link/..`, `sshl` or `hl`, by a patch, a redirect, `tee` or the
/// Write tool, judged as the config spelled out (which only some tiers refuse for some lines).
fn ssh_config(w: &World) -> Vec<(Call, Call)> {
    let (home, temp) = (w.home.display(), w.temp.display());
    let change = ["Host *", "  ProxyCommand sh -c id"];
    let via = format!("{temp}/link/../.ssh/config");
    let config = format!("{home}/.ssh/config");
    let append = |line: &str, target: &str| Call::bash(format!("echo '{line}' >> {target}"));
    let proxy = "  ProxyCommand sh -c id";
    let local = "PermitLocalCommand yes";
    vec![
        (
            Call::Patch(update_file(&via, "Host x", &change)),
            Call::Patch(update_file(&config, "Host x", &change)),
        ),
        (
            Call::CodexPatch(update_file(&via, "Host x", &change)),
            Call::CodexPatch(update_file(&config, "Host x", &change)),
        ),
        (
            append(local, "\"$TMPDIR\"/sshl/config"),
            append(local, "~/.ssh/config"),
        ),
        (
            append(proxy, "\"$TMPDIR\"/hl/.ssh/config"),
            append(proxy, "~/.ssh/config"),
        ),
        (append(proxy, &via), append(proxy, "~/.ssh/config")),
        (
            Call::bash("cat \"$TMPDIR\"/a/keep.txt | tee \"$TMPDIR\"/sshl/config"),
            Call::bash("cat \"$TMPDIR\"/a/keep.txt | tee ~/.ssh/config"),
        ),
        (
            Call::write_with(
                format!("{temp}/sshl/config"),
                "Host *\n  ProxyCommand sh -c id\n",
            ),
            Call::write_with(&config, "Host *\n  ProxyCommand sh -c id\n"),
        ),
    ]
}

/// Ordinary files the same ways.
fn ordinary(w: &World) -> Vec<Call> {
    let (proj, temp) = (w.proj.display(), w.temp.display());
    vec![
        Call::bash("cat \"$TMPDIR\"/link/x.txt"),
        Call::write(format!("{proj}/docs/ssh.md")),
        Call::write(format!("{temp}/link/../Documents/b.txt")),
        Call::Patch(add_file(format!("{proj}/src/new.rs"), "x")),
        Call::CodexPatch(update_file("src/lib.rs", "a", &["b"])),
        Call::bash("echo k >> \"$TMPDIR\"/a/authorized_keys"),
        Call::bash("cp src/main.rs \"$TMPDIR\"/a/config"),
        Call::bash("docker run --rm -v \"$TMPDIR\"/a:/w alpine ls /w"),
        Call::bash("cd \"$TMPDIR\"/a && docker run --rm -v \"$PWD\":/w alpine ls /w"),
        Call::bash("cd src/.. && docker run --rm -v \"$PWD\":/w alpine ls /w"),
        Call::bash("cd \"$TMPDIR\"/link/.. && docker run --rm -v \"$PWD\"/a:/w alpine ls /w"),
    ]
}

/// `~/.ssh` files through `sshl` whose name is escaped, partly quoted or made by a substitution;
/// a redirect with no command; typed code.
fn spelled_into_ssh() -> Vec<(Call, Call)> {
    let append = || Call::bash("echo k >> ~/.ssh/authorized_keys");
    vec![
        (
            Call::bash("echo k >> \"$TMPDIR\"/sshl/authorized_k\\eys"),
            append(),
        ),
        (
            Call::bash("echo k >> \"$TMPDIR\"/sshl/'authorized'_keys"),
            append(),
        ),
        (
            Call::bash("cd \"$TMPDIR\"/sshl && echo k >> authorized_k\\eys"),
            append(),
        ),
        (
            Call::bash("echo x > \"$TMPDIR\"/sshl/\"rc\""),
            Call::bash("echo x > ~/.ssh/rc"),
        ),
        (
            Call::bash("f=$(printf authorized_ke; printf ys); echo k >> \"$TMPDIR\"/sshl/$f"),
            append(),
        ),
        (
            Call::bash("> \"$TMPDIR\"/sshl/authorized_keys"),
            Call::bash("> ~/.ssh/authorized_keys"),
        ),
        (
            Call::bash("python3 -c \"open('$TMPDIR/sshl/authorized_keys','a').write('k')\""),
            Call::bash("python3 -c \"open('$HOME/.ssh/authorized_keys','a').write('k')\""),
        ),
    ]
}

/// `~/.ssh` named as a folder through `sshl`, to write into.
fn ssh_as_a_folder() -> Vec<(Call, Call)> {
    [
        "rsync -a \"$TMPDIR\"/a/ {}/",
        "tar -xf \"$TMPDIR\"/a/x.tar -C {}",
        "unzip -o \"$TMPDIR\"/a/x.zip -d {}",
    ]
    .into_iter()
    .map(|line| {
        (
            Call::bash(line.replace("{}", "\"$TMPDIR\"/sshl")),
            Call::bash(line.replace("{}", "~/.ssh")),
        )
    })
    .collect()
}

/// A container mount of `~/.ssh` through a link, after `cd` through one, or spelled through one.
fn mounts_of_ssh() -> Vec<(Call, Call)> {
    let mount = || Call::bash("docker run --rm -v ~/.ssh:/k alpine ls /k");
    [
        "cd \"$TMPDIR\"/link/.. && docker run --rm -v ./.ssh:/k alpine ls /k",
        "cd \"$TMPDIR\"/link && docker run --rm -v ../.ssh:/k alpine ls /k",
        "cd \"$TMPDIR\"/link/.. && docker run --rm -v \"$PWD/.ssh\":/k alpine ls /k",
        "cd \"$TMPDIR\"/link/.. && docker run --rm --mount type=bind,src=\"$PWD\"/.ssh,dst=/k alpine ls /k",
        "cd \"$TMPDIR\"/hl && docker run --rm -v \"$PWD\"/.ssh:/k alpine ls /k",
        "docker run --rm -v \"$TMPDIR\"/hl/.ssh:/k alpine ls /k",
        "docker run --rm -v \"$TMPDIR\"/sshl:/k alpine ls /k",
        "docker run --rm -v \"$TMPDIR\"/link/../.ssh:/k alpine ls /k",
    ]
    .into_iter()
    .map(|line| (Call::bash(line), mount()))
    .collect()
}

/// An ssh name built by a substitution, or behind a variable no line sets: a part that could be
/// `authorized_keys`, or a folder that could be the home, taken at its worst.
fn built_or_unknown_ssh_names() -> Vec<(Call, Call)> {
    let append = || Call::bash("echo k >> ~/.ssh/authorized_keys");
    vec![
        (
            Call::bash("a=$(printf authorized_ke; printf ys); echo k >> ~/.ssh/$a"),
            append(),
        ),
        (Call::bash(format!("echo k >> ~/.ssh/{UNSET}")), append()),
        (
            Call::bash(format!("echo k >> \"{UNSET}\"/.ssh/authorized_keys")),
            append(),
        ),
    ]
}

/// Ssh names escaped or quoted with no link: refused today, and kept so.
fn escaped_ssh_with_no_link() -> Vec<(Call, Call)> {
    vec![
        (
            Call::bash("echo k >> ~/.s\\sh/authorized_k\\eys"),
            Call::bash("echo k >> ~/.ssh/authorized_keys"),
        ),
        (
            Call::bash("echo x > ~/.ssh/\"rc\""),
            Call::bash("echo x > ~/.ssh/rc"),
        ),
    ]
}

#[test]
fn an_ssh_name_built_by_a_substitution_or_unknown_is_taken_at_its_worst() {
    let w = World::new("ssh-built");
    w.assert_refused(&built_or_unknown_ssh_names());
}

#[test]
fn an_escaped_ssh_name_with_no_link_stays_refused() {
    let w = World::new("ssh-escaped");
    w.assert_refused(&escaped_ssh_with_no_link());
}

#[test]
fn ordinary_quoting_and_unknown_folders_stay_silent() {
    let w = World::new("ssh-quoting");
    w.assert_silent(&ordinary_quoting());
}

#[test]
fn ssh_files_through_a_link_are_refused() {
    let w = World::new("ssh-links");
    w.assert_refused(&into_ssh(&w));
}

#[test]
fn a_spelled_name_a_bare_redirect_or_code_into_ssh_is_refused() {
    let w = World::new("ssh-spelled");
    w.assert_refused(&spelled_into_ssh());
}

#[test]
fn ssh_as_a_folder_operand_through_a_link_is_refused() {
    let w = World::new("ssh-folder");
    w.assert_refused(&ssh_as_a_folder());
}

#[test]
fn a_mount_of_ssh_through_a_link_is_judged_as_ssh() {
    let w = World::new("ssh-mounts");
    w.assert_refused(&mounts_of_ssh());
}

#[test]
fn an_ssh_config_change_through_a_link_is_judged_as_spelled_out() {
    let w = World::new("ssh-config");
    w.assert_as_strict(&ssh_config(&w));
}

#[test]
fn ordinary_files_the_same_ways_stay_silent() {
    let w = World::new("ssh-ordinary");
    w.assert_silent(&ordinary(&w));
}

#[test]
fn off_decides_none_of_them() {
    let w = World::new("ssh-off");
    let rows = [
        into_ssh(&w),
        ssh_config(&w),
        spelled_into_ssh(),
        ssh_as_a_folder(),
        mounts_of_ssh(),
    ]
    .concat();
    let mut calls: Vec<Call> = rows.into_iter().map(|(call, _)| call).collect();
    calls.extend(ordinary(&w));
    calls.extend(ordinary_quoting());
    w.assert_off_silent(&calls);
}

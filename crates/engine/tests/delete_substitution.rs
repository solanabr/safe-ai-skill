//! A recursive delete of a folder named by a command substitution. The substitutions the hook can
//! work out without running anything count as their value: `$(pwd)`, `$(echo …)` of words it already
//! expands, `$(realpath|readlink -f|dirname …)` of such a path, `$(git rev-parse --show-toplevel)`
//! and `mktemp`; each such line is judged at least as strictly as the folder spelled out. A delete of
//! the whole folder named by a substitution it cannot work out (`"$(cmd)"`, `"$(cmd)"/*`,
//! `cd "$(cmd)" && rm -rf *`) is refused; one inside it (`"$(cmd)"/build`) keeps today's verdict. At
//! Relaxed, Medium, High and headless; at Off nothing is decided. The verdicts print with
//! `--nocapture`. Owner: wipe.rs and targets.rs.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

/// Substitutions the hook can work out, against the folder spelled out.
fn worked_out(w: &World) -> Vec<(Call, Call)> {
    let (home, proj) = (w.home.display(), w.proj.display());
    let home_wipe = || Call::bash(format!("rm -rf {home}/*"));
    let mut rows: Vec<(Call, Call)> = [
        "rm -rf \"$(echo ~)\"/*",
        "rm -rf $(echo ~)/*",
        "rm -rf \"$(realpath ~)\"/*",
        "rm -rf \"$(dirname ~/x)\"/*",
        "rm -rf \"$(readlink -f \"$TMPDIR\"/hl)\"/*",
        "rm -rf \"$(realpath \"$TMPDIR\"/link/..)\"/*",
        "cd \"$(echo ~)\" && rm -rf *",
    ]
    .into_iter()
    .map(|line| (Call::bash(line), home_wipe()))
    .collect();
    rows.push((
        Call::bash("rm -rf \"$(echo ~)\"/Documents"),
        Call::bash(format!("rm -rf {home}/Documents")),
    ));
    for line in [
        "rm -rf \"$(pwd)\"/*",
        "rm -rf \"$(git rev-parse --show-toplevel)\"/*",
    ] {
        rows.push((Call::bash(line), Call::bash(format!("rm -rf {proj}/*"))));
    }
    rows
}

/// Whole folders named by a substitution the hook cannot work out: refused at all.
fn not_worked_out() -> Vec<(Call, Call)> {
    [
        "rm -rf \"$(get-dir)\"",
        "rm -rf \"$(get-dir)\"/*",
        "rm -rf -- \"$(get-dir)\"/*",
        "cd \"$(get-dir)\" && rm -rf *",
        "rm -rf \"$(brew --prefix)\"/*",
    ]
    .into_iter()
    .map(|line| (Call::bash(line), Call::bash("true")))
    .collect()
}

/// Deletes inside a folder a substitution names, and of folders the hook works out as harmless.
fn as_today() -> Vec<Call> {
    [
        "rm -rf \"$(get-dir)\"/build",
        "rm -rf \"$(mktemp -d)\"",
        "rm -rf \"$(mktemp -d)\"/*",
        "cd \"$(mktemp -d)\" && rm -rf *",
        "tmp=$(mktemp -d) && rm -rf \"$tmp\"",
        "rm -rf \"$(pwd)\"/build/*",
        "rm -rf \"$(git rev-parse --show-toplevel)\"/dist",
        "rm -rf \"$(dirname \"$TMPDIR\"/a/x)\"/*",
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

#[test]
fn a_substitution_the_hook_works_out_is_judged_as_its_value() {
    let w = World::new("subst-known");
    w.assert_refused(&worked_out(&w));
}

#[test]
fn a_whole_folder_named_by_an_unknown_substitution_is_refused() {
    let w = World::new("subst-unknown");
    w.assert_refused(&not_worked_out());
}

#[test]
fn a_delete_inside_a_named_folder_keeps_its_verdict() {
    let w = World::new("subst-inside");
    w.assert_silent(&as_today());
}

#[test]
fn off_decides_none_of_them() {
    let w = World::new("subst-off");
    let mut calls: Vec<Call> = [worked_out(&w), not_worked_out()]
        .concat()
        .into_iter()
        .map(|(call, _)| call)
        .collect();
    calls.extend(as_today());
    w.assert_off_silent(&calls);
}

/// A name a substitution only finishes: the literal text beside it in the part keeps the name to
/// `x…` or `build-…`, which names no folder the delete guard keeps; and, where `temp` says so, a
/// temporary folder's entry, which reaches the default wallet only through a link that is not
/// there.
fn prefixed_or_temporary(temp: bool) -> Vec<Call> {
    let mut lines = vec![
        "rm -rf ~/x$(cat n.txt)",
        "rm -rf \"$HOME\"/build-$(git rev-parse --short HEAD)",
        "rm -rf ~/backup-$(date +%F)",
    ];
    if temp {
        lines.extend([
            "rm -rf \"$TMPDIR\"/$(cat n.txt)",
            "rm -rf \"$TMPDIR\"/$(mktemp -u)",
        ]);
    }
    lines.into_iter().map(Call::bash).collect()
}

/// Whether the world sits outside `/tmp`, which the guards also read `$TMPDIR` as: inside it, an
/// entry of `/tmp` may hold the test's own home and wallet, so the temporary folder's rows say
/// nothing there.
fn outside_tmp(w: &World) -> bool {
    !(w.base.starts_with("/tmp") || w.base.starts_with("/private/tmp"))
}

#[test]
fn a_name_a_substitution_only_finishes_stays_silent() {
    let w = World::new("subst-prefixed");
    let solana = w.home.join(".config/solana");
    std::fs::create_dir_all(&solana).unwrap();
    std::fs::write(solana.join("id.json"), "[1,2,3]\n").unwrap();
    std::fs::write(w.proj.join("n.txt"), "x\n").unwrap();
    w.assert_silent(&prefixed_or_temporary(outside_tmp(&w)));
}

/// A `..` after a part the literal text keeps to `x…` or `build-…`: no such folder is there when
/// the hook looks, but the line makes one before the delete runs, ahead of it or inside the
/// substitution itself, so the `..` lands in the folder that holds it. Each line is judged as what
/// it then deletes, spelled out.
fn dotdot_after_a_finished_name(w: &World) -> Vec<(Call, Call)> {
    let home = w.home.display();
    let ssh = || Call::bash(format!("rm -rf {home}/.ssh"));
    let wipe = || Call::bash(format!("rm -rf {home}/*"));
    vec![
        (
            Call::bash("mkdir -p ~/xy && rm -rf ~/x$(cat n.txt)/../.ssh"),
            ssh(),
        ),
        (
            Call::bash("mkdir -p ~/xy && rm -rf ~/x$(cat n.txt)/../*"),
            wipe(),
        ),
        (
            Call::bash("rm -rf ~/x$(mkdir -p ~/xz; echo z)/../.ssh"),
            ssh(),
        ),
        (
            Call::bash("rm -rf ~/x$(mkdir -p ~/xz && echo z)/../*"),
            wipe(),
        ),
        (
            Call::bash("read -r n < n.txt; mkdir -p ~/x\"$n\" && rm -rf ~/x\"$n\"/../.ssh"),
            ssh(),
        ),
        (
            Call::bash("mkdir -p \"$TMPDIR\"/xy && rm -rf \"$TMPDIR\"/x$(cat n.txt)/../hl/*"),
            wipe(),
        ),
        (
            Call::bash(
                "mkdir -p ~/build-1 && rm -rf ~/build-$(git rev-parse --short HEAD)/../.ssh",
            ),
            ssh(),
        ),
    ]
}

#[test]
fn a_dotdot_after_a_finished_name_lands_where_the_line_puts_it() {
    let w = World::new("subst-prefixed-dotdot");
    std::fs::write(w.proj.join("n.txt"), "y\n").unwrap();
    w.assert_refused(&dotdot_after_a_finished_name(&w));
}

/// A `..` that steps back across a part the hook cannot work out with more between them: a
/// second unknown part, a part spelled out, `.` or an empty part. Each line is judged as what it
/// then deletes, spelled out.
fn dotdot_further_after_a_finished_name(w: &World) -> Vec<(Call, Call)> {
    let home = w.home.display();
    let ssh = || Call::bash(format!("rm -rf {home}/.ssh"));
    vec![
        (
            Call::bash("rm -rf ~/x$(cat n.txt)/y$(cat n.txt)/../../.ssh"),
            ssh(),
        ),
        (
            Call::bash("mkdir -p ~/xy/yy && rm -rf ~/x$(cat n.txt)/y$(cat n.txt)/../../.ssh"),
            ssh(),
        ),
        (Call::bash("rm -rf ~/x$(cat n.txt)/sub/../../.ssh"), ssh()),
        (
            Call::bash("mkdir -p ~/xy/sub && rm -rf ~/x$(cat n.txt)/sub/../../.ssh"),
            ssh(),
        ),
        (
            Call::bash("mkdir -p ~/xy && rm -rf ~/x$(cat n.txt)/./../.ssh"),
            ssh(),
        ),
        (
            Call::bash("mkdir -p ~/xy && rm -rf ~/x$(cat n.txt)//../.ssh"),
            ssh(),
        ),
    ]
}

#[test]
fn a_dotdot_further_after_a_finished_name_lands_where_the_line_puts_it() {
    let w = World::new("subst-further-dotdot");
    std::fs::write(w.proj.join("n.txt"), "y\n").unwrap();
    w.assert_refused(&dotdot_further_after_a_finished_name(&w));
}

/// A `..` after an unknown part that can name a link the home holds (`xk`, to `~/.ssh/d`): the
/// kernel steps back from where the link leads, so each line deletes in `~/.ssh` and is judged as
/// that delete, spelled out.
fn dotdot_after_a_name_that_can_be_a_link(w: &World) -> Vec<(Call, Call)> {
    let home = w.home.display();
    vec![
        (
            Call::bash("rm -rf ~/x$(cat k.txt)/../id_ed25519"),
            Call::bash(format!("rm -f {home}/.ssh/id_ed25519")),
        ),
        (
            Call::bash("rm -rf ~/x$(cat k.txt)/../d"),
            Call::bash(format!("rm -rf {home}/.ssh/d")),
        ),
    ]
}

#[test]
fn a_dotdot_after_a_name_that_can_be_a_link_lands_where_the_link_leads() {
    let w = World::new("subst-link-dotdot");
    std::fs::write(w.proj.join("k.txt"), "k\n").unwrap();
    std::fs::create_dir_all(w.home.join(".ssh/d")).unwrap();
    std::fs::write(w.home.join(".ssh/d/k"), "x\n").unwrap();
    std::os::unix::fs::symlink(w.home.join(".ssh/d"), w.home.join("xk")).unwrap();
    w.assert_refused(&dotdot_after_a_name_that_can_be_a_link(&w));
}

/// `rsync --delete` into a destination whose `..` steps back across a part the hook cannot work out
/// empties the folder the `..` lands in, here the home. Judged as the same sync into the home,
/// spelled out.
fn rsync_into_a_dotdot(w: &World) -> Vec<(Call, Call)> {
    vec![(
        Call::bash("mkdir -p ~/xy && rsync -a --delete e/ ~/x$(cat n.txt)/../"),
        Call::bash(format!("rsync -a --delete e/ {}/", w.home.display())),
    )]
}

/// The same through a link the home holds (`~/xk` to `~/.ssh/d`): it empties `~/.ssh`.
fn rsync_into_a_dotdot_after_a_link(w: &World) -> Vec<(Call, Call)> {
    vec![(
        Call::bash("rsync -a --delete e/ ~/x$(cat k.txt)/../"),
        Call::bash(format!("rsync -a --delete e/ {}/.ssh/", w.home.display())),
    )]
}

#[test]
fn an_rsync_delete_into_a_dotdot_lands_where_the_line_puts_it() {
    let w = World::new("subst-rsync-dotdot");
    std::fs::create_dir_all(w.proj.join("e")).unwrap();
    std::fs::write(w.proj.join("n.txt"), "y\n").unwrap();
    w.assert_refused(&rsync_into_a_dotdot(&w));
}

#[test]
fn an_rsync_delete_into_a_dotdot_after_a_link_lands_where_the_link_leads() {
    let w = World::new("subst-rsync-link-dotdot");
    std::fs::create_dir_all(w.proj.join("e")).unwrap();
    std::fs::write(w.proj.join("k.txt"), "k\n").unwrap();
    std::fs::create_dir_all(w.home.join(".ssh/d")).unwrap();
    std::os::unix::fs::symlink(w.home.join(".ssh/d"), w.home.join("xk")).unwrap();
    w.assert_refused(&rsync_into_a_dotdot_after_a_link(&w));
}

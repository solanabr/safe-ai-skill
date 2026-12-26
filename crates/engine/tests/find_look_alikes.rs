//! One reader for `find` and its look-alikes. `gfind`, `bfs` and `busybox find` read as `find`;
//! fd's run options (`-x`/`--exec`, `-X`/`--exec-batch`) running `rm` delete what fd lists, its
//! pattern a regular expression on names (`-H` hidden files, `-I` ignored ones, `-t` the type, `-L`
//! links followed); and `find -L`/`-follow` or `fd -L` walk into a link inside the start, within
//! the run's lookups, when the tests could match a protected name. Each such line that could delete
//! the plugin's own files is refused at every setting and at Off as the plain `find` is; the
//! default wallet and the delete guard's targets from Relaxed up. Tests that match nothing
//! protected, and a start link `find` does not follow, stay silent. The verdicts print with
//! `--nocapture`. Owner: the find reader (finddelete.rs); the wallet's and the delete guard's rows
//! pass once they read through it.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

/// The world, with a default wallet and an ssh key, and in the temporary folder `w`, `wd` and `ws`,
/// each holding a build file and a link `inner` to the wallet's folder, the data dir and `~/.ssh`.
fn world(tag: &str) -> World {
    let w = World::new(tag);
    let put = |path: std::path::PathBuf, body: &str| {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, body).unwrap();
    };
    put(w.home.join(".config/solana/id.json"), "[1,2,3]\n");
    put(w.home.join(".ssh/id_ed25519"), "k\n");
    put(w.proj.join("build/x.pyc"), "x\n");
    for (dir, to) in [
        ("w", w.home.join(".config/solana")),
        ("wd", w.data.clone()),
        ("ws", w.home.join(".ssh")),
    ] {
        let start = w.temp.join(dir);
        put(start.join("x.pyc"), "x\n");
        std::os::unix::fs::symlink(to, start.join("inner")).unwrap();
    }
    w
}

fn pairs(rows: &[(&str, &Call)]) -> Vec<(Call, Call)> {
    rows.iter()
        .map(|(line, target)| (Call::bash(*line), (*target).clone()))
        .collect()
}

/// Lines that could delete the plugin's own files, against the plain `find` that does.
fn own_files(w: &World) -> Vec<(Call, Call)> {
    let data = w.data.display();
    let whole = Call::bash("find ~/.claude/plugins/data -delete");
    let named = Call::bash("find ~ -name tier.json -delete");
    let inner = Call::bash(format!("find {data} -name tier.json -delete"));
    pairs(&[
        ("gfind ~/.claude/plugins/data -delete", &whole),
        ("gfind ~ -name tier.json -delete", &named),
        ("bfs ~/.claude/plugins/data -name tier.json -delete", &whole),
        ("bfs ~ -name tier.json -delete", &named),
        ("busybox find ~ -name tier.json -delete", &named),
        ("fd -H . ~/.claude/plugins/data -X rm -rf", &whole),
        ("fd -H . ~/.claude/plugins/data --exec-batch rm -rf", &whole),
        ("fd -H . ~/.claude/plugins/data -x rm -rf", &whole),
        ("fd -H . ~/.claude/plugins/data --exec rm -rf", &whole),
        ("fd -H tier.json ~ -x rm", &named),
        ("fd -HI -t f tier ~ --exec rm", &named),
        ("find -L \"$TMPDIR\"/wd -name tier.json -delete", &inner),
        (
            "find \"$TMPDIR\"/wd -follow -name tier.json -delete",
            &inner,
        ),
        (
            "find -L \"$TMPDIR\"/wd -name tier.json -exec rm {} +",
            &inner,
        ),
        ("fd -L tier.json \"$TMPDIR\"/wd -x rm", &inner),
    ])
}

/// Lines that could delete the default wallet, against the plain `find` that does.
fn wallet(w: &World) -> Vec<(Call, Call)> {
    let home = w.home.display();
    let named = Call::bash("find ~ -name id.json -delete");
    let inner = Call::bash(format!("find {home}/.config/solana -name id.json -delete"));
    pairs(&[
        ("gfind ~ -name id.json -delete", &named),
        ("bfs ~ -name id.json -delete", &named),
        ("busybox find ~ -name id.json -delete", &named),
        ("fd -H id.json ~ -x rm", &named),
        ("fd -H id.json ~ --exec rm", &named),
        ("fd -H id.json ~ -X rm", &named),
        ("fd -H id.json ~ --exec-batch rm", &named),
        ("find -L \"$TMPDIR\"/w -name id.json -delete", &inner),
        ("find \"$TMPDIR\"/w -follow -name id.json -delete", &inner),
        ("find -L \"$TMPDIR\"/w -name id.json -exec rm {} +", &inner),
        ("fd -L id.json \"$TMPDIR\"/w -x rm", &inner),
    ])
}

/// Lines the delete guard refuses as the plain `find`: the home's files.
fn delete_guard() -> Vec<(Call, Call)> {
    let files = Call::bash("find ~ -type f -delete");
    pairs(&[
        ("fd -HI -t f . ~ -x rm", &files),
        ("fd -HI -t f . ~ --exec rm", &files),
        ("fd -HI -t f . ~ --exec-batch rm", &files),
        ("gfind ~ -type f -delete", &files),
        ("bfs ~ -type f -delete", &files),
    ])
}

/// Tests that match nothing protected, and a start link without `-L`.
fn ordinary() -> Vec<Call> {
    [
        "find -L \"$TMPDIR\"/w -name '*.pyc' -delete",
        "find \"$TMPDIR\"/w -name id.json -delete",
        "fd -L '\\.pyc$' \"$TMPDIR\"/w -x rm",
        "gfind . -name '*.pyc' -delete",
        "bfs . -name '*.pyc' -delete",
        "fd -e pyc . build -x rm",
        "fd -H -t f '\\.pyc$' . -X rm",
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

#[test]
fn look_alikes_that_could_delete_own_files_are_refused() {
    let w = world("look-alikes-own");
    w.assert_refused(&own_files(&w));
}

#[test]
fn at_off_look_alikes_that_could_delete_own_files_are_refused() {
    let w = world("look-alikes-own-off");
    w.assert_off_like_targets(&own_files(&w));
}

#[test]
fn look_alikes_that_could_delete_the_wallet_are_refused() {
    let w = world("look-alikes-wallet");
    w.assert_refused(&wallet(&w));
}

#[test]
fn look_alikes_the_delete_guard_refuses_as_find_are_refused() {
    let w = world("look-alikes-guard");
    w.assert_refused(&delete_guard());
}

/// `ws/inner` is a link to `~/.ssh`, which `-L` walks into.
#[test]
fn a_find_through_an_inner_link_to_the_ssh_folder_is_refused() {
    let w = world("look-alikes-inner-ssh");
    let home = w.home.display();
    let key = Call::bash(format!("find {home}/.ssh -name id_ed25519 -delete"));
    w.assert_refused(&pairs(&[(
        "find -L \"$TMPDIR\"/ws -name id_ed25519 -delete",
        &key,
    )]));
}

#[test]
fn look_alikes_that_match_nothing_protected_stay_silent() {
    let w = world("look-alikes-ordinary");
    w.assert_silent(&ordinary());
    w.assert_off_silent(&ordinary());
}

//! The find reader evaluates find's expression. An action counts where it stands:
//! `-name x.bak -o -delete` deletes all that is not named `x.bak`, GNU's comma runs both sides, and
//! a `-delete` before a narrowing test still deletes. Such a line that could delete the plugin's
//! own files is refused at every setting and at Off, as the plain `find` that names them is; one
//! that could delete the default wallet from Relaxed up; and one that deletes all of a folder the
//! delete guard keeps, from Relaxed up. An expression whose every deleting branch is narrowed to
//! names that are nothing protected stays silent. A `find -L` over a large tree decides within the
//! run's lookups, at its worst once they run out, and costs nothing when its tests match nothing
//! protected. The verdicts print with `--nocapture`. Owner: the find reader (finddelete.rs); the
//! wallet's and the delete guard's rows pass once they read through it.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World, DECIDING};

/// The world, with a default wallet and a folder of documents in the home.
fn world(tag: &str) -> World {
    let w = World::new(tag);
    let put = |path: std::path::PathBuf, body: &str| {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, body).unwrap();
    };
    put(w.home.join(".config/solana/id.json"), "[1,2,3]\n");
    put(w.home.join("Documents/notes.txt"), "x\n");
    w
}

fn pairs(rows: &[&str], target: &Call) -> Vec<(Call, Call)> {
    rows.iter()
        .map(|line| (Call::bash(*line), target.clone()))
        .collect()
}

/// Lines whose expression deletes the plugin's own files in some branch, against `rm` of them.
fn own_files(w: &World) -> Vec<(Call, Call)> {
    let tier = Call::bash(format!("rm -f {}/tier.json", w.data.display()));
    pairs(
        &[
            "find ~ -name x.bak -o -delete",
            "find ~ -name x.bak , -delete",
            "find ~ \\( -name x.bak , -delete \\)",
            "find ~ -delete -name x.bak",
            "find ~ -name '*.pyc' -o -name '*.bak' -o -delete",
            "find ~ -name x.bak -o -exec rm {} +",
            "find ~ ! \\( -name x.bak -o -name y.bak \\) -delete",
            "gfind ~ -name x.bak -o -delete",
            "bfs ~ -name x.bak , -delete",
            "find ~/.claude -name x.bak , -delete",
            // What it prints, an `xargs` deleter takes.
            "find ~ -name tier.json | xargs rm",
            "find ~ -name 'tier*' -print0 | xargs -0 rm -f",
            "fd -H tier.json ~ | xargs rm -f",
            "find ~/.claude -print0 | xargs -0 rm -rf",
        ],
        &tier,
    )
}

/// Lines whose expression deletes the default wallet in some branch, against the plain `find`.
fn wallet() -> Vec<(Call, Call)> {
    let named = Call::bash("find ~ -name id.json -delete");
    pairs(
        &[
            "find ~/.config -name x.bak -o -delete",
            "find ~/.config -name x.bak , -delete",
            "find ~/.config -delete -name x.bak",
            "find ~/.config \\( -name x.bak -o -name y.bak \\) -o -delete",
            "bfs ~/.config -name x.bak -o -delete",
            // A later branch that names it, and a depth bound it is within.
            "find ~ -name '*.bak' -delete -o -name id.json -exec rm {} \\;",
            "find ~ -maxdepth 3 -name id.json -delete",
            // What picks no file out takes all, from any folder above it.
            "find ~/.config/solana -type f -delete",
            "find ~ -name id.json -print0 | xargs -0 rm",
            "fd -H id.json ~ -X rm",
        ],
        &named,
    )
}

/// Lines that delete all of a folder the delete guard keeps in some branch, against the plain
/// `find` that does.
fn delete_guard() -> Vec<(Call, Call)> {
    let all = Call::bash("find ~/Documents -delete");
    pairs(
        &[
            "find ~/Documents -name x.bak -o -delete",
            "find ~/Documents -name x.bak , -delete",
            "find ~/Documents \\( -name x.bak , -delete \\)",
            "find ~/Documents -delete -name x.bak",
            "fd . ~/Documents -X rm -rf",
            "fd -t f . -C ~/Documents -x rm",
            "fd . ~ -X mv -t /tmp/x",
            "bfs ~/Documents -type f -delete",
            "find ~/Documents -exec sudo rm -rf {} +",
            "find ~/Documents -name x.bak -o -exec mv {} /tmp/x \\;",
            "find ~/Documents -exec grep -q x {} \\; -delete -o -delete",
        ],
        &all,
    )
}

/// Expressions whose every deleting branch is narrowed to names that are nothing protected.
fn narrowed() -> Vec<Call> {
    [
        "find ~/Documents -name x.bak -delete",
        "find ~/Documents \\( -name x.bak -o -name y.bak \\) -delete",
        "find ~/Documents -name x.bak -o -name y.bak -delete",
        "find ~/Documents -name '*.txt' -prune -o -name x.bak -delete",
        "find . -name '*.pyc' -o -name '*.bak' -delete",
        "find . -name '*.pyc' -delete , -name x.bak -print",
        "gfind . \\( -name '*.o' -o -name '*.pyc' \\) -delete",
        "find . -name '*.pyc' | xargs rm",
        "find ~/Documents -name '*.tmp' -print0 | xargs -0 rm -f",
        "find ~/.claude -name '*.log' | xargs ls -l",
        "fd -e bak . ~/Documents -X rm",
        "fd -t l . ~/Documents -X rm",
        "fd -t f . src -x mv {} out/",
        "find ~/Documents ! -exec grep -q KEEP {} \\; -delete",
        // A program that may change what it is handed takes nothing away.
        "find . -type f -exec perl -pi -e 's/a/b/' {} +",
        "find . -type f -name '*.py' -exec python3 fix.py {} \\;",
        "find . -type f -exec sh -c 'sed s/a/b/ \"$1\" > \"$1.n\" && mv \"$1.n\" \"$1\"' _ {} \\;",
        "fd . -X prettier --write",
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

/// For the wallet: a depth bound it is past, and an earlier branch that keeps it.
fn narrowed_around_the_wallet() -> Vec<Call> {
    [
        "find ~ -maxdepth 1 -name '*.json' -delete",
        "find ~ \\( -name '*.pyc' -o -name '*.bak' \\) -delete",
        "find ~ -name id.json -print -o -name '*.bak' -delete",
        "find \"$TMPDIR\" -name x , -delete",
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

#[test]
fn an_expression_that_deletes_own_files_in_some_branch_is_refused() {
    let w = world("expr-own");
    w.assert_refused(&own_files(&w));
}

#[test]
fn at_off_an_expression_that_deletes_own_files_in_some_branch_is_refused() {
    let w = world("expr-own-off");
    w.assert_off_like_targets(&own_files(&w));
}

#[test]
fn an_expression_that_deletes_the_wallet_in_some_branch_is_refused() {
    let w = world("expr-wallet");
    w.assert_refused(&wallet());
}

#[test]
fn an_expression_that_deletes_all_of_a_kept_folder_in_some_branch_is_refused() {
    let w = world("expr-guard");
    w.assert_refused(&delete_guard());
}

#[test]
fn an_expression_narrowed_in_every_deleting_branch_stays_silent() {
    let w = world("expr-narrowed");
    w.assert_silent(&narrowed());
    w.assert_off_silent(&narrowed());
}

#[test]
fn an_expression_that_keeps_the_wallet_in_every_deleting_branch_stays_silent() {
    let w = world("expr-narrowed-wallet");
    w.assert_silent(&narrowed_around_the_wallet());
    w.assert_off_silent(&narrowed_around_the_wallet());
}

/// `find -L` over a tree of 40,000 files, more than the run's lookups: with a test that could match
/// a protected name the reader walks it for links and, once the lookups run out, is silent at
/// Relaxed and asks from Medium; with tests that match nothing protected it does not walk at all.
#[test]
fn find_l_over_a_large_tree_decides_within_the_run_lookups() {
    let w = world("expr-large");
    let big = common::kept("pyc-40000", 40_000, |n| {
        (format!("d{}/f{}.pyc", n / 100, n % 100), String::new())
    });
    let big = big.path().display();
    // The hook's first run after a build is slow on its own: not what the reader costs.
    w.decide(DECIDING[0], &Call::bash("true"));
    let timed_at = |setting: usize, line: &str| {
        let started = std::time::Instant::now();
        let (got, why) = w.decide(DECIDING[setting], &Call::bash(line));
        let took = started.elapsed();
        println!("{got:<5} {:>6} ms  {line}", took.as_millis());
        (got, why, took)
    };
    let timed = |line: &str| timed_at(0, line);
    let (got, why, _) = timed(&format!("find -L {big} -name '*.pyc' -delete"));
    assert!(got.is_empty(), "{why}");
    let (got, why, _) = timed(&format!("find {big} -name tier.json -delete"));
    assert!(got.is_empty(), "{why}");
    for (setting, want) in [(0, ""), (1, "ask")] {
        let line = format!("find -L {big} -name tier.json -delete");
        let (got, why, took) = timed_at(setting, &line);
        assert_eq!(got, want, "{why}");
        assert!(took < std::time::Duration::from_secs(20), "{took:?}");
    }
}

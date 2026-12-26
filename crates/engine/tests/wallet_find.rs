//! A `find` whose start holds the default wallet, through links where `-L`, `-H`, `-follow` or a
//! trailing slash follows one, and whose name or path tests could match the wallet file, taken at
//! their worst, deletes the wallet with `-delete` or a deleter it runs through `-exec`, `-execdir`,
//! `-ok` or `-okdir` (`sh -c` too), as `rm` spelled on it does: each is judged as that `rm` at
//! Relaxed, Medium, High and headless. At Off, where the wallet guard does not run, one whose tests
//! cannot match the plugin's own files gets what that `rm` gets, and one whose tests could is
//! refused by the own-files rule. Tests that cannot match the wallet, finds that only print, and
//! starts that do not hold it stay silent. The verdicts print with `--nocapture`. Owner: wallet.rs,
//! with the own-files matcher.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

/// The world, with a default wallet in the home.
fn world(tag: &str) -> World {
    let w = World::new(tag);
    let solana = w.home.join(".config/solana");
    std::fs::create_dir_all(&solana).unwrap();
    std::fs::write(solana.join("id.json"), "[1,2,3]\n").unwrap();
    w
}

/// `rm` on the wallet, the target of every row.
fn rm_wallet(w: &World) -> Call {
    Call::bash(format!("rm {}/.config/solana/id.json", w.home.display()))
}

/// Finds whose tests could match the wallet but none of the plugin's own files.
fn finds_reaching_only_the_wallet(w: &World) -> Vec<(Call, Call)> {
    [
        "find ~ -name id.json -delete",
        "find ~ -iname ID.JSON -delete",
        "find ~/.config -name '*.json' -delete",
        "find ~ -path '*solana*' -delete",
        "find ~ -type f -name 'id.*' -delete",
        "find ~/.config -mtime +0 -delete",
        "find ~ -name id.json -exec rm {} +",
        "find ~ -name id.json -execdir rm {} \\;",
        "find ~ -name id.json -ok rm {} \\;",
        "find ~ -name id.json -okdir rm {} \\;",
        "find ~ -name id.json -exec shred -u {} \\;",
        "find ~ -name id.json -exec sh -c 'rm \"$1\"' _ {} \\;",
        "find -H \"$TMPDIR\"/hl -name id.json -delete",
        "find \"$TMPDIR\"/hl/ -name id.json -delete",
        "find \"$TMPDIR\"/hl -follow -name id.json -delete",
    ]
    .into_iter()
    .map(|line| (Call::bash(line), rm_wallet(w)))
    .collect()
}

/// Finds whose tests, at their worst, could match the wallet and the plugin's own files too: a
/// negation, a name a substitution gives, and a regular expression, which no guard evaluates.
fn finds_reaching_own_files_too(w: &World) -> Vec<(Call, Call)> {
    [
        "find ~ ! -name '*.bak' -delete",
        "find ~ -name \"$(cat n.txt)\" -delete",
        "find ~ -regex '.*/id[.]json' -delete",
    ]
    .into_iter()
    .map(|line| (Call::bash(line), rm_wallet(w)))
    .collect()
}

/// Finds whose tests cannot match the wallet, that only print, or whose start does not hold it
/// (`find` does not follow a link it starts at without `-L`, `-H` or a trailing slash).
fn finds_beside_the_wallet() -> Vec<Call> {
    [
        "find ~/.config -name '*.bak' -delete",
        "find ~ -name '*.pyc' -delete",
        "find ~ -name id.json -print",
        "find . -name '*.json' -delete",
        "find \"$TMPDIR\" -name id.json -delete",
        "find \"$TMPDIR\"/hl -name id.json -delete",
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

#[test]
fn a_find_whose_tests_could_match_the_wallet_is_judged_as_rm_on_it() {
    let w = world("wallet-find");
    w.assert_refused(
        &[
            finds_reaching_only_the_wallet(&w),
            finds_reaching_own_files_too(&w),
        ]
        .concat(),
    );
}

#[test]
fn at_off_a_find_reaching_only_the_wallet_gets_what_rm_on_it_gets() {
    let w = world("wallet-find-off");
    w.assert_off_like_targets(&finds_reaching_only_the_wallet(&w));
}

#[test]
fn at_off_a_find_that_could_reach_own_files_is_refused_as_186_keeps_it() {
    if !common::TEST_HOOKS {
        return;
    }
    let w = world("wallet-find-own-off");
    for (call, _) in finds_reaching_own_files_too(&w) {
        let (got, why) = w.decide(linkworld::OFF, &call);
        assert!(
            got == "deny" && why.contains("own files"),
            "Off: {call} is `{got}`: {why}"
        );
    }
}

#[test]
fn finds_beside_the_wallet_stay_silent() {
    let w = world("wallet-find-beside");
    w.assert_silent(&finds_beside_the_wallet());
}

#[test]
fn at_off_finds_beside_the_wallet_stay_silent() {
    let w = world("wallet-find-beside-off");
    w.assert_off_silent(&finds_beside_the_wallet());
}

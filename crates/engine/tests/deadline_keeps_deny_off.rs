//! A deny that a Bash hook's checks reached is kept when its deadline answers. On a slow line (a
//! Solana command whose CLI config `test-hooks` reads slowly), a credential read, an
//! authorized_keys append, a wallet delete or a home wipe, before or after the Solana command, is a
//! deny at every deciding setting, interactively the deny its check reached. At Off, where only the
//! plugin's own files are guarded, a deny no Off check gives does not come back through the
//! deadline, while a delete of the plugin's own files is still refused. The verdicts print with
//! `--nocapture`. Owner: reached.rs and the hooks' deadline.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

/// A Solana line `gate-bash-secrets` decides itself, which reads the CLI config.
const SLOW: &str = "solana transfer \"$DEST\" 0.5";

/// The world, with a default wallet, a git project, a 200 ms deadline and the CLI config's read
/// 30 s long.
fn world(tag: &str) -> World {
    let w = World::new(tag)
        .with_env("SAFE_AI_SKILL_DEADLINE_MS", "200")
        .with_env("SAFE_AI_SKILL_TEST_CLI_CONFIG_SLEEP_MS", "30000");
    let solana = w.home.join(".config/solana");
    std::fs::create_dir_all(&solana).unwrap();
    std::fs::write(solana.join("id.json"), "[1,2,3]\n").unwrap();
    std::fs::create_dir_all(w.proj.join(".git")).unwrap();
    w
}

/// Slow lines with a delete Off does not guard, against the same delete alone.
fn not_guarded_at_off(w: &World) -> Vec<(Call, Call)> {
    let wallet = format!("rm {}/.config/solana/id.json", w.home.display());
    let wipe = format!("rm -rf {}/*", w.home.display());
    vec![
        (Call::bash(format!("{wallet} ; {SLOW}")), Call::bash(wallet)),
        (Call::bash(format!("{wipe} ; {SLOW}")), Call::bash(wipe)),
    ]
}

/// A slow line with a delete of the plugin's own files, against that delete alone.
fn own_files(w: &World) -> Vec<(Call, Call)> {
    let tier = format!("rm -f {}/tier.json", w.data.display());
    vec![(Call::bash(format!("{tier} ; {SLOW}")), Call::bash(tier))]
}

/// A Solana line `gate-bash` reads the CLI config for, before it decides.
const SLOW_BASH: &str = "solana transfer 9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin 0.5";

/// Slow lines with a deny another check reaches, in either order on the line, against that
/// action alone.
fn denied_beside_a_slow_check(w: &World) -> Vec<(Call, Call)> {
    let aws = w.home.join(".aws");
    std::fs::create_dir_all(&aws).unwrap();
    std::fs::write(aws.join("credentials"), "[default]\n").unwrap();
    let wallet = format!("rm {}/.config/solana/id.json", w.home.display());
    let append = "echo k >> ~/.ssh/authorized_keys";
    vec![
        (
            Call::bash(format!("cat ~/.aws/credentials ; {SLOW}")),
            Call::bash("cat ~/.aws/credentials"),
        ),
        (Call::bash(format!("{append} ; {SLOW}")), Call::bash(append)),
        (
            Call::bash(format!("{wallet} ; {SLOW_BASH}")),
            Call::bash(wallet),
        ),
        (
            Call::bash(format!("{SLOW} ; rm -rf ~/*")),
            Call::bash("rm -rf ~/*"),
        ),
    ]
}

/// Each line is a deny at every deciding setting. Interactive, the deny is the one the check
/// reached, not the deadline's ask; headless, a hook with no deny of its own gives the deadline's
/// deny, which the strictest of the hooks may show.
#[test]
fn a_deny_beside_a_slow_check_is_what_the_deadline_gives() {
    if !common::TEST_HOOKS {
        return;
    }
    let w = world("deadline-deciding");
    let mut wrong = Vec::new();
    for (call, _) in denied_beside_a_slow_check(&w) {
        for setting in linkworld::DECIDING {
            let (got, why) = w.decide(setting, &call);
            println!("{:<18} {got:<5} {call}", linkworld::shown(setting));
            let deadline_ask = !setting.headless && why.contains(linkworld::DEADLINE);
            if got != "deny" || deadline_ask {
                wrong.push(format!(
                    "{}: {call} is `{got}`: {why}",
                    linkworld::shown(setting)
                ));
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "not the reached deny:\n{}",
        wrong.join("\n")
    );
}

#[test]
fn at_off_the_deadline_gives_no_deny_off_does_not_make() {
    let w = world("deadline-off");
    w.assert_off_like_targets(&not_guarded_at_off(&w));
}

#[test]
fn at_off_the_deadline_keeps_the_own_files_deny() {
    let w = world("deadline-off-own");
    w.assert_off_like_targets(&own_files(&w));
}

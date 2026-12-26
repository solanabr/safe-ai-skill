//! A finder that goes through links (`find -L`, `-follow`, `fd -L`) in a folder with more entries than
//! a run looks up. What its links lead to is then not known: silent at Off and Relaxed, asked from
//! Medium up, denied headless there, as the other commands that follow links. The lookups are lowered
//! through the test hooks, so these rows need such a build.

#![cfg(unix)]

mod common;
mod linkworld;

use common::Tier;
use linkworld::{shown, Call, World, DECIDING, OFF};

/// The lookups of a run, for a tree of [`BIG`] folders to go past.
const RUN_LOOKUPS: &str = "40";
const BIG: usize = 120;

/// A project with a folder `big` past the lookups, with no link in it, and a small one beside it.
fn world(tag: &str) -> World {
    let w = World::new(tag).with_env("SAFE_AI_SKILL_TEST_RUN_LOOKUPS", RUN_LOOKUPS);
    for n in 0..BIG {
        std::fs::create_dir_all(w.proj.join(format!("big/f{n}"))).unwrap();
    }
    std::fs::create_dir_all(w.proj.join("small")).unwrap();
    std::fs::write(w.proj.join("big/a.txt"), "x\n").unwrap();
    std::fs::write(w.proj.join("small/a.txt"), "x\n").unwrap();
    // A store that is a folder, with what a real one has beside its keys.
    std::fs::create_dir_all(w.home.join(".config/gcloud/logs/empty")).unwrap();
    std::fs::write(w.home.join(".config/gcloud/logs/a.log"), "x\n").unwrap();
    std::fs::write(w.home.join(".config/gcloud/credentials.db"), "x\n").unwrap();
    w
}

/// Every row gets `want` at each deciding setting and nothing at Off.
fn assert_each(w: &World, lines: &[&str], want: &dyn Fn(linkworld::Setting) -> &'static str) {
    let mut wrong = Vec::new();
    for setting in std::iter::once(OFF).chain(DECIDING) {
        for line in lines {
            let (got, why) = w.decide(setting, &Call::bash(*line));
            println!("{:<18} {got:<5} {line}", shown(setting));
            let want = match setting.tier {
                Tier::Off => "",
                _ => want(setting),
            };
            if got != want {
                wrong.push(format!(
                    "{}: `{line}` is `{got}`, not `{want}`: {why}",
                    shown(setting)
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

#[test]
fn a_finder_past_the_lookups_asks_from_medium() {
    if !common::TEST_HOOKS {
        return;
    }
    let w = world("finders-past");
    let lines = [
        "find -L big -type f -exec grep -l x {} +",
        "find -L big -type f | xargs wc -l",
        "find big -follow -type f -exec cat {} +",
        "fd -L . big -x cat",
        "cat $(find -L big -type f)",
        "find -L big -type f -mtime +30 -delete",
        "find -L big -name '*.json' -delete",
        "find -L big -name id.json -exec rm {} +",
        // What comes after it on the line is judged as before.
        "find -L big -type f | xargs wc -l > out.txt",
        "cd small && find -L ../big -type f -exec grep -l x {} + && cat a.txt",
        "find -L big -type f -exec grep -l x {} + && cp small/a.txt small/b.txt",
    ];
    assert_each(
        &w,
        &lines,
        &|setting| match (setting.tier, setting.headless) {
            (Tier::Relaxed, _) => "",
            (_, false) => "ask",
            (_, true) => "deny",
        },
    );
}

/// With no -L, with a test that no guarded name passes, or with fewer entries it is as silent as ever.
#[test]
fn a_finder_that_needs_no_look_through_links_is_silent() {
    if !common::TEST_HOOKS {
        return;
    }
    let w = world("finders-plain");
    let lines = [
        "find big -type f -exec grep -l x {} +",
        "find big -type f | xargs wc -l",
        "find -L big -name '*.log' -delete",
        "find -L big -type d -empty -delete",
        "find -L small -type f -exec cat {} +",
        "find -L small -type f -delete",
    ];
    assert_each(&w, &lines, &|_| "");
}

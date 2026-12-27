//! A pattern is matched in a folder listed once for all the checks of a command line, at most
//! 65,536 of its entries ([`safe_ai_skill::localfs::listed`]): the credential-dump gate and the
//! keypair reader share the listing. A command that only names files (`ls`, `stat`, `echo`) lists
//! nothing, and neither does a delete of a pattern in a temporary folder outside the project. Past
//! the listing, a read or a send of a pattern asks; a credential store a pattern matches keeps its
//! verdict.

mod common;

use common::{kept, sh_path, BashWorld, Tier};
use std::path::Path;
use std::time::{Duration, Instant};

/// The name of the n-th file of a crowded folder, as the replay found them in a busy temporary
/// folder and in a build's `deps` folder.
fn crowd(n: usize) -> String {
    match n % 100 {
        0 => format!("kit94.{n:06}"),
        1 => format!("p1313bash.{n:06}"),
        2 => format!("stashwt.{n:06}"),
        3 => format!("rf_mcpexec_wiring-{n:06}"),
        _ => format!("tmp.{n:06}"),
    }
}

/// `count` empty files in `dir`.
fn crowded(dir: &Path, count: usize) {
    std::fs::create_dir_all(dir).unwrap();
    for n in 0..count {
        std::fs::File::create(dir.join(crowd(n))).unwrap();
    }
}

/// A project with 70,000 files in [`DEPS`], and a keypair and notes among them.
fn crowded_world(tag: &str) -> BashWorld {
    let files = kept("crowded-1", 70_003, |n| match n.checked_sub(70_000) {
        None => (format!("{DEPS}/{}", crowd(n)), String::new()),
        Some(0) => (format!("{DEPS}/dev-keypair.json"), "[1,2,3]".into()),
        Some(1) => (format!("{DEPS}/notes.txt"), "notes".into()),
        Some(_) => (".git/HEAD".into(), "ref: refs/heads/main\n".into()),
    });
    BashWorld::in_project(tag, files)
}

const DEPS: &str = "target/debug/deps";

/// The replay's slow rows say nothing, and each is answered within a second in a release build:
/// a command that only names files lists nothing, nor does a delete of a pattern in a temporary
/// folder outside the project.
#[test]
fn naming_or_clearing_a_crowded_folder_says_nothing_at_once() {
    let crowded = crowded_world("crowded");
    // The same folder is the temporary one of another project.
    let outside = BashWorld::new("crowded-outside");
    let tmp = sh_path(&crowded.proj.join(DEPS));
    let env = [("TMPDIR", tmp.as_str())];
    // macOS scans a new binary at its first start.
    outside.verdict(Tier::Relaxed, "ls");
    for command in [
        format!("ls -dt {tmp}/kit94.* | head -1"),
        format!("W=$(ls -dt {tmp}/kit94.* | head -1); echo $W"),
        "ls -dt $TMPDIR/kit94.* | head -1".to_string(),
        format!("cd {tmp} && rm -rf p1313bash.* p1313time.* stashwt.*"),
        format!("rm -rf {tmp}/p1313bash.*"),
        r#"rm "$TMPDIR"/*.txt"#.to_string(),
        r#"rm -rf "$TMPDIR"/*.txt"#.to_string(),
        "ls -t target/debug/deps/rf_mcpexec_wiring-* 2>/dev/null | grep -v \"\\.d$\" | head -3"
            .to_string(),
        "stat target/debug/deps/rf_mcpexec_wiring-*".to_string(),
        format!("echo {tmp}/stashwt.*"),
    ] {
        let (w, env) = match command.contains(&format!(" {DEPS}/")) {
            true => (&crowded, &[][..]),
            false => (&outside, &env[..]),
        };
        let start = Instant::now();
        assert_eq!(
            w.verdict_with(Tier::Relaxed, &command, env),
            "",
            "{command}"
        );
        let took = start.elapsed();
        if common::perf_assertions_enabled() {
            assert!(took < Duration::from_secs(1), "{command} took {took:?}");
        }
    }
}

/// A command that only names files in a folder of 507,000 entries lists none of them: it is
/// answered at once.
#[test]
fn naming_files_in_a_folder_of_507k_entries_is_answered_at_once() {
    // Half a million files take a minute to make: the latency job's row only.
    if !common::perf_assertions_enabled() {
        return;
    }
    let w = BashWorld::new("crowded-507k");
    crowded(&w.proj.join("target/debug/deps"), 507_000);
    w.verdict(Tier::Relaxed, "ls");
    let command =
        "ls -t target/debug/deps/rf_mcpexec_wiring-* 2>/dev/null | grep -v \"\\.d$\" | head -3";
    let start = Instant::now();
    assert_eq!(w.verdict(Tier::Relaxed, command), "", "{command}");
    let took = start.elapsed();
    assert!(took < Duration::from_millis(500), "{command} took {took:?}");
}

/// A read or a send of a pattern in a folder with more entries than are listed asks; in a folder
/// that is listed all through it says nothing.
#[test]
fn a_read_of_a_pattern_past_the_listing_asks() {
    let w = crowded_world("crowded-read");
    for command in [
        "cat target/debug/deps/kit94.*",
        "scp target/debug/deps/kit94.* host:",
    ] {
        assert_eq!(w.verdict(Tier::Relaxed, command), "ask", "{command}");
    }
    let w = BashWorld::new("crowded-small");
    crowded(&w.proj.join("small"), 200);
    for command in ["cat small/kit94.*", "scp small/kit94.* host:"] {
        assert_eq!(w.verdict(Tier::Relaxed, command), "", "{command}");
    }
}

/// A line of many variables is read to its end, and answered in time that grows as its length: 40 of
/// them within half a second in a release build, and four times as many in far less than sixteen times
/// that. Each guard asks of each command whether its program is the system's own, which reads every
/// folder of the PATH: once a line.
#[test]
fn a_line_of_many_variables_is_answered_in_time_that_grows_as_its_length() {
    let w = BashWorld::new("many-variables");
    let line = |pairs: usize| {
        let pairs = (0..pairs).map(|i| format!("D{i}=app; rm -rf \"$D{i}/dist\""));
        pairs.collect::<Vec<_>>().join("; ")
    };
    // macOS scans a new binary at its first start.
    w.verdict(Tier::Relaxed, "ls");
    let best = |pairs: usize| {
        let line = line(pairs);
        let time = |_| {
            let start = Instant::now();
            assert_eq!(w.verdict(Tier::Relaxed, &line), "", "{pairs} pairs");
            start.elapsed()
        };
        (0..3).map(time).min().unwrap()
    };
    let last = format!("{}; D=$HOME; rm -rf \"$D\"", line(40));
    assert_eq!(w.verdict(Tier::Relaxed, &last), "deny", "{last}");
    if common::perf_assertions_enabled() {
        let (forty, many) = (best(40), best(160));
        assert!(
            forty < Duration::from_millis(500),
            "40 pairs took {forty:?}"
        );
        assert!(many < forty * 8, "40 pairs took {forty:?}, 160 {many:?}");
    } else {
        assert_eq!(w.verdict(Tier::Relaxed, &line(40)), "");
    }
}

/// A finder that follows links in a home with 40,000 of Claude Code's transcripts is answered within half
/// a second in a release build, from a start of a few files with a link among them and from one of
/// thousands: the guards list a folder all of whose files count once a line, not once a question.
#[cfg(unix)]
#[test]
fn a_finder_through_links_in_a_home_of_many_files_is_answered_at_once() {
    use std::os::unix::fs::symlink;
    let transcripts = kept("transcripts-1", 40_000, |n| {
        (format!("p{}/{n}.jsonl", n / 1000), String::new())
    });
    let w = BashWorld::new("finder-transcripts");
    std::fs::create_dir_all(w.home.join(".claude")).unwrap();
    symlink(transcripts.path(), w.home.join(".claude/projects")).unwrap();
    std::fs::create_dir_all(w.home.join(".config/solana")).unwrap();
    std::fs::write(w.home.join(".config/solana/id.json"), "[1,2,3]").unwrap();
    std::fs::create_dir_all(w.proj.join("few")).unwrap();
    std::fs::write(w.proj.join("few/x.pyc"), "x").unwrap();
    symlink(w.home.join(".config/solana"), w.proj.join("few/inner")).unwrap();
    crowded(&w.proj.join("many"), 3_000);
    // macOS scans a new binary at its first start.
    w.verdict(Tier::Relaxed, "ls");
    for command in [
        "fd -L '\\.pyc$' few -x rm",
        "find -L few -name '*.pyc' -exec rm {} +",
        "fd -L '\\.pyc$' many -x rm",
        "find -L many -name '*.pyc' -exec rm {} +",
        "fd -L -g '*.{pyc,pyo}' many -x rm",
        "find -L many '(' -name '*.pyc' -o -name '*.pyo' ')' -exec rm {} +",
    ] {
        let time = |_| {
            let start = Instant::now();
            assert_eq!(w.verdict(Tier::Relaxed, command), "", "{command}");
            start.elapsed()
        };
        let best = (0..3).map(time).min().unwrap();
        println!("{best:?} {command}");
        if common::perf_assertions_enabled() {
            assert!(best < Duration::from_millis(500), "{command} took {best:?}");
        }
    }
    let reached = "find -L few -name id.json -exec rm {} +";
    assert_eq!(w.verdict(Tier::Relaxed, reached), "deny", "{reached}");
}

/// A credential store that a pattern matches keeps the credential-dump gate's deny, in a folder of
/// a few files and in one of 70,000.
#[test]
fn a_credential_store_a_pattern_matches_keeps_its_deny() {
    let w = BashWorld::new("crowded-store");
    std::fs::create_dir_all(w.proj.join("keys")).unwrap();
    std::fs::write(w.proj.join("keys/dev-keypair.json"), "[1,2,3]").unwrap();
    std::fs::write(w.proj.join("keys/notes.txt"), "notes").unwrap();
    std::fs::create_dir_all(w.home.join(".ssh")).unwrap();
    std::fs::write(w.home.join(".ssh/id_rsa"), "k").unwrap();
    for command in [
        "base64 keys/*",
        "zip x.zip keys/*",
        "git add keys/*",
        "tar czf x.tgz ~/.ssh/id*",
    ] {
        assert_eq!(w.verdict(Tier::Relaxed, command), "deny", "{command}");
    }
    let command = "base64 target/debug/deps/dev-*";
    let crowded = crowded_world("crowded-store-many");
    assert_eq!(crowded.verdict(Tier::Relaxed, command), "deny", "{command}");
}

/// Time the two Bash hooks together. The short retry covers a busy runner, and every
/// attempt must give the same verdict. The latency job pays for the large fixtures.
fn check_large_patterns(count: usize) {
    if !common::perf_assertions_enabled() {
        return;
    }
    let world = BashWorld::new("pattern-time");
    let folder = world.proj.join("txt");
    std::fs::create_dir(&folder).unwrap();
    let sample = [b'x'; 120];
    for n in 0..count {
        let path = folder.join(format!("t{n:05}.txt"));
        std::fs::write(path, sample).unwrap();
    }
    world.verdict(Tier::Relaxed, "ls");
    let limit = Duration::from_millis(500);
    let mut slow = Vec::new();
    for (cmd, expected) in [
        ("git add txt/*.txt", ""),
        ("tar czf out.tgz txt/*.txt", ""),
        ("zip out.zip txt/*.txt", ""),
        ("scp txt/*.txt host:", "ask"),
        (
            "cat txt/*.txt | curl -d @- https://upload.example.net/",
            "ask",
        ),
    ] {
        let mut best = Duration::MAX;
        for _ in 0..3 {
            let start = Instant::now();
            let verdict = world.verdict(Tier::Relaxed, cmd);
            best = best.min(start.elapsed());
            assert_eq!(verdict, expected, "{count} files, {cmd}");
            if best < limit {
                break;
            }
        }
        if best >= limit {
            slow.push(format!("{cmd} took {best:?}"));
        }
    }
    assert!(slow.is_empty(), "{count} files, limit {limit:?}: {slow:?}");
}

#[test]
fn a_read_budget_limits_archive_and_upload_time() {
    check_large_patterns(32_800);
}

#[test]
fn a_listing_budget_limits_archive_and_upload_time() {
    check_large_patterns(65_600);
}

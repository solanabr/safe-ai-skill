//! A pattern is matched in a folder listed once for all the checks of a command line, at most
//! 65,536 of its entries ([`safe_ai_skill::localfs::listed`]): the credential-dump gate and the
//! keypair reader share the listing. A command that only names files (`ls`, `stat`, `echo`) lists
//! nothing, and neither does a delete of a pattern in a temporary folder outside the project. Past
//! the listing, a read or a send of a pattern asks; a credential store a pattern matches keeps its
//! verdict.

mod common;

use common::{BashWorld, TempDir, Tier};
use std::path::Path;
use std::time::{Duration, Instant};

/// `count` empty files in `dir`, named as the replay found them in a busy temporary folder and in
/// a build's `deps` folder.
fn crowded(dir: &Path, count: usize) {
    std::fs::create_dir_all(dir).unwrap();
    for n in 0..count {
        let name = match n % 100 {
            0 => format!("kit94.{n:06}"),
            1 => format!("p1313bash.{n:06}"),
            2 => format!("stashwt.{n:06}"),
            3 => format!("rf_mcpexec_wiring-{n:06}"),
            _ => format!("tmp.{n:06}"),
        };
        std::fs::File::create(dir.join(name)).unwrap();
    }
}

/// The replay's slow rows say nothing, and each is answered within a second in a release build:
/// a command that only names files lists nothing, nor does a delete of a pattern in a temporary
/// folder outside the project.
#[test]
fn naming_or_clearing_a_crowded_folder_says_nothing_at_once() {
    let w = BashWorld::new("crowded");
    let temp = TempDir::new("crowded-temp");
    crowded(temp.path(), 70_000);
    crowded(&w.proj.join("target/debug/deps"), 70_000);
    let tmp = temp.path().display().to_string();
    let env = [("TMPDIR", tmp.as_str())];
    // macOS scans a new binary at its first start.
    w.verdict(Tier::Relaxed, "ls");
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
        let start = Instant::now();
        assert_eq!(
            w.verdict_with(Tier::Relaxed, &command, &env),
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
    let w = BashWorld::new("crowded-read");
    crowded(&w.proj.join("big"), 70_000);
    crowded(&w.proj.join("small"), 1_000);
    for command in ["cat big/kit94.*", "scp big/kit94.* host:"] {
        assert_eq!(w.verdict(Tier::Relaxed, command), "ask", "{command}");
    }
    for command in ["cat small/kit94.*", "scp small/kit94.* host:"] {
        assert_eq!(w.verdict(Tier::Relaxed, command), "", "{command}");
    }
}

/// A credential store that a pattern matches keeps the credential-dump gate's deny, in a folder of
/// a few files and in one of 60,000.
#[test]
fn a_credential_store_a_pattern_matches_keeps_its_deny() {
    let w = BashWorld::new("crowded-store");
    for dir in ["keys", "many"] {
        std::fs::create_dir_all(w.proj.join(dir)).unwrap();
        std::fs::write(w.proj.join(dir).join("dev-keypair.json"), "[1,2,3]").unwrap();
        std::fs::write(w.proj.join(dir).join("notes.txt"), "notes").unwrap();
    }
    crowded(&w.proj.join("many"), 60_000);
    std::fs::create_dir_all(w.home.join(".ssh")).unwrap();
    std::fs::write(w.home.join(".ssh/id_rsa"), "k").unwrap();
    for command in [
        "base64 keys/*",
        "zip x.zip keys/*",
        "git add keys/*",
        "base64 many/dev-*",
        "tar czf x.tgz ~/.ssh/id*",
    ] {
        assert_eq!(w.verdict(Tier::Relaxed, command), "deny", "{command}");
    }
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

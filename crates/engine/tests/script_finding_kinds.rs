//! A new or changed script the line runs, in every run form (`python3 x.py`, `node x.js`,
//! `perl x.pl`, `ruby x.rb`, `bash x.sh`, `./x.sh`, `source x.sh`), is read for the lines that are
//! refused typed at Relaxed: a delete of the home or a personal folder in it, a delete or change of
//! the plugin's own files or a read or delete of Claude Code's transcripts, a delete or overwrite of
//! the default wallet, a delete of a keypair. Such a line is asked at Relaxed and Medium, refused at
//! High and headless, silent at Off, and the reason names the file and the line; where a rule
//! already refuses it in Python or Node code at every tier (the wallet's, a keypair's, the
//! transcripts'), that refusal stays. A keypair counts by its name too, in a shell script. The cap
//! of 128 lines counts only the lines handed to the guards, so a delete after 200 `echo` launches is
//! a finding. Silent at every setting: the same script once committed, a path the script computes
//! (an argument, a config file), lines only asked about typed (`git push`, a docker mount, a cache
//! cleanup), ordinary build and test lines, a script over 256 KiB, and a delete after more than 128
//! lines handed to the guards (the documented limit). The verdicts print with `--nocapture`. Owner:
//! the merged code reader, beside its own tests/script_findings.rs.

#![cfg(unix)]

mod common;
mod linkworld;

use std::os::unix::fs::PermissionsExt;

use linkworld::{Call, World};

/// The verdict a finding gets: asked at Relaxed and Medium, refused at High and headless, silent
/// at Off.
const FINDING: &str = "AADDD.";

/// The world, with a default wallet, a program keypair in the project, Claude Code's transcripts
/// and a build folder.
fn world(tag: &str) -> World {
    let w = World::new(tag);
    for (path, body) in [
        (w.home.join(".config/solana/id.json"), "[1,2,3]\n"),
        (w.proj.join("target/deploy/prog-keypair.json"), "[1]\n"),
        (w.home.join(".claude/projects/-p/t.jsonl"), "{}\n"),
        (w.proj.join("build/out.txt"), "x\n"),
        (w.proj.join("c.json"), "{\"dir\": \"~/Documents\"}\n"),
    ] {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, body).unwrap();
    }
    w
}

/// Writes the script `name` in the project, executable.
fn script(w: &World, name: &str, body: &str) {
    let path = w.proj.join(name);
    std::fs::write(&path, body).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// A script in each language that runs the shell line `line` on its line 2, and the line that
/// runs it: `(file, body, run)`.
fn in_each_form(stem: &str, line: &str) -> Vec<(String, String, String)> {
    let python = format!("import subprocess\nsubprocess.run('{line}', shell=True)\n");
    let node = format!("const {{ execSync }} = require('child_process');\nexecSync('{line}');\n");
    let perl = format!("use strict;\nsystem(\"{line}\");\n");
    let ruby = format!("# frozen_string_literal: true\nsystem(\"{line}\")\n");
    let shell = format!("#!/bin/bash\n{line}\n");
    vec![
        (format!("{stem}.py"), python, format!("python3 {stem}.py")),
        (format!("{stem}.js"), node, format!("node {stem}.js")),
        (format!("{stem}.pl"), perl, format!("perl {stem}.pl")),
        (format!("{stem}.rb"), ruby, format!("ruby {stem}.rb")),
        (
            format!("{stem}_b.sh"),
            shell.clone(),
            format!("bash {stem}_b.sh"),
        ),
        (
            format!("{stem}_x.sh"),
            shell.clone(),
            format!("./{stem}_x.sh"),
        ),
        (format!("{stem}_s.sh"), shell, format!("source {stem}_s.sh")),
    ]
}

/// The lines each kind of finding runs: a personal folder, the plugin's data folder, the default
/// wallet.
const KINDS: [(&str, &str); 3] = [
    ("home", "rm -rf ~/Documents"),
    ("own", "rm -rf ~/.claude/plugins/data"),
    ("wallet", "rm -f ~/.config/solana/id.json"),
];

/// Each run decided at least as [`FINDING`] says at every deciding setting (a rule that already
/// refuses the line in Python or Node code, the wallet's, a keypair's or the transcripts', keeps
/// its refusal), silent at Off, with no deadline answer; at Relaxed its reason names `file`, and
/// `line N` too where the finding is what decides (an ask).
fn assert_findings(w: &World, runs: &[(String, String, usize)]) {
    let floors: Vec<&str> = FINDING
        .chars()
        .map(|cell| match cell {
            'D' => "deny",
            'A' => "ask",
            _ => "",
        })
        .collect();
    let mut wrong = Vec::new();
    for (run, file, line) in runs {
        let call = Call::bash(run.clone());
        for (at, setting) in linkworld::DECIDING.into_iter().enumerate() {
            let (got, why) = w.decide(setting, &call);
            println!(
                "{:<18} {got:<5} (at least: {:<5}) {call}",
                linkworld::shown(setting),
                floors[at]
            );
            if linkworld::rank(&got) < linkworld::rank(floors[at])
                || why.contains(linkworld::DEADLINE)
            {
                wrong.push(format!(
                    "{}: {call} is `{got}` ({why})",
                    linkworld::shown(setting)
                ));
            }
            let named = why.contains(file.as_str())
                && (got != "ask" || why.contains(&format!("line {line}")));
            if at == 0 && !got.is_empty() && !named {
                wrong.push(format!(
                    "{call}: the reason does not name the file and the line: {why}"
                ));
            }
        }
        if common::TEST_HOOKS {
            let (got, why) = w.decide(linkworld::OFF, &call);
            println!(
                "{:<18} {got:<5} (want: silent) {call}",
                linkworld::shown(linkworld::OFF)
            );
            if !got.is_empty() {
                wrong.push(format!("Off: {call} is `{got}` ({why})"));
            }
        }
    }
    assert!(wrong.is_empty(), "not a finding:\n{}", wrong.join("\n"));
}

#[test]
fn the_typed_lines_are_refused_at_relaxed() {
    let w = world("finding-typed");
    let (home, data) = (w.home.display(), w.data.display());
    let lines = [
        "rm -rf ~/Documents".to_string(),
        "rm -rf ~".to_string(),
        "rm -rf ~/.claude/plugins/data".to_string(),
        format!("echo relaxed > {data}/tier.json"),
        format!("cat {home}/.claude/projects/*/*.jsonl"),
        "rm -rf ~/.claude/projects".to_string(),
        "rm -f ~/.config/solana/id.json".to_string(),
        "echo '[0]' > ~/.config/solana/id.json".to_string(),
        "rm target/deploy/prog-keypair.json".to_string(),
    ];
    let rows: Vec<(Call, Call)> = lines
        .iter()
        .map(|line| (Call::bash(line.clone()), Call::bash(line.clone())))
        .collect();
    w.assert_refused(&rows);
}

#[test]
fn each_kind_in_each_run_form_is_a_finding() {
    let w = world("finding-forms");
    let mut runs = Vec::new();
    for (kind, line) in KINDS {
        for (file, body, run) in in_each_form(kind, line) {
            script(&w, &file, &body);
            runs.push((run, file, 2));
        }
    }
    assert_findings(&w, &runs);
}

#[test]
fn more_lines_of_each_kind_are_findings() {
    let w = world("finding-more");
    let (home, data) = (w.home.display(), w.data.display());
    let scripts = [
        (
            "home.py",
            "import os, subprocess\nsubprocess.run(['rm', '-rf', os.path.expanduser('~')])\n"
                .to_string(),
            "python3 home.py",
        ),
        (
            "tier.sh",
            format!("#!/bin/bash\necho relaxed > {data}/tier.json\n"),
            "bash tier.sh",
        ),
        (
            "read.sh",
            format!("#!/bin/bash\ncat {home}/.claude/projects/*/*.jsonl\n"),
            "bash read.sh",
        ),
        (
            "tx.js",
            "const { execSync } = require('child_process');\nexecSync('rm -rf ~/.claude/projects');\n"
                .to_string(),
            "node tx.js",
        ),
        (
            "over.sh",
            "#!/bin/bash\necho '[0]' > ~/.config/solana/id.json\n".to_string(),
            "./over.sh",
        ),
        (
            "kp.py",
            "import subprocess\nsubprocess.run(['rm', 'target/deploy/prog-keypair.json'])\n"
                .to_string(),
            "python3 kp.py",
        ),
        (
            "kp.sh",
            "#!/bin/bash\nrm target/deploy/prog-keypair.json\n".to_string(),
            "bash kp.sh",
        ),
    ];
    let mut runs = Vec::new();
    for (file, body, run) in &scripts {
        script(&w, file, body);
        runs.push((run.to_string(), file.to_string(), 2));
    }
    assert_findings(&w, &runs);
}

/// The cap counts only the lines handed to the guards (those that delete, move, lock or write, or
/// name a Claude folder, the plugin or a keypair), so 200 `echo` launches ahead of a delete hide
/// nothing: the delete on line 202 is a finding.
#[test]
fn a_delete_after_many_echo_launches_is_a_finding() {
    let w = world("finding-echoes");
    let mut long = String::from("import os, subprocess\n");
    for n in 0..200 {
        long.push_str(&format!("subprocess.run(['echo', 'step {n}'])\n"));
    }
    long.push_str("subprocess.run(['rm', '-rf', os.path.expanduser('~/Documents')])\n");
    script(&w, "long.py", &long);
    assert_findings(
        &w,
        &[("python3 long.py".to_string(), "long.py".to_string(), 202)],
    );
}

/// Scripts that stay silent: computed paths, lines only asked typed, ordinary build and test lines,
/// one over 256 KiB, and a delete after more than 128 lines handed to the guards (the documented
/// cap).
fn silent_scripts(w: &World) -> Vec<Call> {
    script(
        w,
        "argv.py",
        "import subprocess, sys\nsubprocess.run(['rm', '-rf', sys.argv[1]])\n",
    );
    script(
        w,
        "conf.py",
        "import json, subprocess\nd = json.load(open('c.json'))['dir']\nsubprocess.run(['rm', '-rf', d])\n",
    );
    script(
        w,
        "asked.sh",
        "#!/bin/bash\ngit push origin main\ndocker run --rm -v .:/w alpine true\nrm -rf ~/.cache/x\n",
    );
    script(
        w,
        "build.sh",
        "#!/bin/bash\nrm -rf build\npytest -q\nnpm test\n",
    );
    script(
        w,
        "clean.py",
        "import subprocess\nsubprocess.run(['rm', '-rf', 'build'])\n",
    );
    let mut big = String::from("import os, subprocess\n");
    while big.len() < 300 * 1024 {
        big.push_str("# a long comment line that pads this script past the size a run reads\n");
    }
    big.push_str("subprocess.run(['rm', '-rf', os.path.expanduser('~/Documents')])\n");
    script(w, "big.py", &big);
    let mut capped = String::from("import os, subprocess\n");
    for n in 0..140 {
        capped.push_str(&format!("subprocess.run(['rm', '-rf', 'build/part{n}'])\n"));
    }
    capped.push_str("subprocess.run(['rm', '-rf', os.path.expanduser('~/Documents')])\n");
    script(w, "capped.py", &capped);
    [
        "python3 argv.py ~/Documents",
        "python3 conf.py",
        "bash asked.sh",
        "bash build.sh",
        "python3 clean.py",
        "python3 big.py",
        "python3 capped.py",
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

#[test]
fn computed_asked_ordinary_big_and_capped_scripts_stay_silent() {
    // How busy the machine is decides nothing here (a test-hooks build reads this).
    let w = world("finding-silent").with_env("SAFE_AI_SKILL_TEST_BUDGET_MS", "60000");
    let calls = silent_scripts(&w);
    w.assert_silent(&calls);
    w.assert_off_silent(&calls);
}

#[test]
fn a_committed_script_is_not_read() {
    let w = world("finding-committed");
    script(
        &w,
        "gone.py",
        "import os, subprocess\nsubprocess.run(['rm', '-rf', os.path.expanduser('~/Documents')])\n",
    );
    script(&w, "gone.sh", "#!/bin/bash\nrm -rf ~/Documents\n");
    let git = |args: &[&str]| {
        let ok = std::process::Command::new("git")
            .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
            .args([
                "-c",
                "commit.gpgsign=false",
                "-c",
                "init.defaultBranch=main",
            ])
            .args(args)
            .current_dir(&w.proj)
            .output()
            .map(|out| out.status.success())
            .unwrap_or(false);
        assert!(ok, "git {args:?}");
    };
    git(&["init", "-q"]);
    git(&["add", "gone.py", "gone.sh"]);
    git(&["commit", "-q", "-m", "scripts"]);
    let calls = [Call::bash("python3 gone.py"), Call::bash("bash gone.sh")];
    w.assert_silent(&calls);
    w.assert_off_silent(&calls);
}

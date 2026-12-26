//! `targets::walk` passes over a line once for each word of a loop it reads word by word, and once
//! for each temporary folder `$TMPDIR` may name. Where a line's last `cd` went says nothing of where its
//! first command runs: each pass starts where the line does, for every guard. A `cd` at the end the
//! hook cannot place leaves the commands before it silent; one in a loop still counts after it. Through
//! both Bash hooks, at every deciding setting.

mod common;

use common::{decision_label, BashWorld, Invocation, TempDir, Tier};

/// The settings that decide: each tier, and Relaxed and High headless.
const SETTINGS: [(Tier, bool); 5] = [
    (Tier::Relaxed, false),
    (Tier::Medium, false),
    (Tier::High, false),
    (Tier::Relaxed, true),
    (Tier::High, true),
];

#[test]
fn each_pass_over_a_line_starts_where_the_line_does() {
    let w = BashWorld::new("passes");
    for (path, text) in [
        (w.home.join(".aws/credentials"), "[default]\n"),
        (w.home.join("Documents/report.pdf"), "x\n"),
        (w.proj.join("state.json"), "{}\n"),
        (w.proj.join("config.json"), "{}\n"),
        (w.proj.join("dist/app.js"), "x\n"),
        (w.proj.join("app/x.log"), "x\n"),
        (w.proj.join("site/x.log"), "x\n"),
    ] {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    let data = TempDir::new("passes-data");
    let (temp, claude_temp) = (TempDir::new("passes-temp"), TempDir::new("passes-claude"));
    let steps = [
        "cat state.json",
        "cat config.json",
        "rm -rf dist",
        "tar czf x.tgz .",
        "find . -name '*.log' -delete",
        "chmod -R a-w dist",
    ];
    let mut rows: Vec<(String, &str)> = Vec::new();
    for step in steps {
        for line in [
            // A loop that leaves its folder, one read word by word, and a line that reads `$TMPDIR`.
            format!("for d in a b; do {step}; cd \"$SAS_TEST_UNSET\"/x; done"),
            format!(
                "{step}; for d in app site; do (cd \"$d\" && ls); done; cd \"$SAS_TEST_UNSET\"/x"
            ),
            format!("{step}; ls \"$TMPDIR\"; cd \"$SAS_TEST_UNSET\"/x"),
        ] {
            rows.push((line, ""));
        }
    }
    // Past a `cd` into a folder a substitution names, or through a `..` a link may stand before.
    for step in [
        "find . -empty -delete",
        "find dist -type f -delete",
        "find . -name '*.tmp' -exec rm {} +",
        "chmod -R a-w dist",
        "chmod 600 state.json",
        "cat state.json",
    ] {
        for end in ["cd \"$(cat d.txt)\"", "cd gone/../x"] {
            rows.push((format!("make; {step}; ls \"$TMPDIR\"; {end}"), ""));
            rows.push((
                format!("make; {step}; for d in app site; do (cd \"$d\" && ls); done; {end}"),
                "",
            ));
        }
    }
    // From its second round on, a loop that leaves its folder runs its first command where the last one
    // went; what follows the loop runs where a round ended, and a subshell's `cd` ends with it.
    for line in [
        "for d in app site; do rm -rf Documents; cd \"$(cat d.txt)\"; done",
        "while read -r d; do rm -rf Documents; cd \"$d\"; done < d.txt",
        "for d in app site; do rm -rf Documents; cd ~; done",
        // The first round's folder counts as the second's does.
        "for d in ~ x; do cd \"$d\" && rm -rf Documents; done",
        "for d in x ~; do cd \"$d\" && rm -rf Documents; done",
        "until test -f x; do cat .aws/credentials; cd ~; done",
        "(for d in app site; do rm -rf Documents; cd ~; done); ls",
    ] {
        rows.push((line.to_string(), "deny"));
    }
    for line in [
        "for d in app site; do rm -rf dist; cd \"$(cat d.txt)\"; done",
        "for d in app site; do rm -rf Documents; (cd ~ && ls); done",
        "for d in app site; do rm -rf Documents; cd \"$d\"; cd ..; done",
        "while read -r d; do rm -rf dist; cd \"$d\"; done < d.txt",
        "for d in app site; do (cd \"$d\" && rm -rf dist); done; rm -rf dist",
    ] {
        rows.push((line.to_string(), ""));
    }
    for line in [
        "for d in a; do cd ~; done; cat .aws/credentials",
        "for d in a b; do cd ~; done; cat .aws/credentials",
        "ls \"$TMPDIR\"; cd ~; cat .aws/credentials",
    ] {
        rows.push((line.to_string(), "deny"));
    }
    let mut wrong = Vec::new();
    for (command, want) in &rows {
        for (tier, headless) in SETTINGS {
            let input = serde_json::json!({
                "hook_event_name": "PreToolUse",
                "cwd": w.proj.path(),
                "tool_name": "Bash",
                "tool_input": { "command": command },
            });
            let hook = |sub: &str| {
                let inv = Invocation::new(&[sub])
                    .plugin_data(data.path())
                    .home(w.home.path())
                    .cwd(w.proj.path())
                    .tier(tier)
                    .headless(headless)
                    .env("TMPDIR", &temp.path().to_string_lossy())
                    .env("CLAUDE_CODE_TMPDIR", &claude_temp.path().to_string_lossy());
                let ran = inv.stdin(input.to_string()).run();
                (
                    decision_label(&ran),
                    ran.stdout.chars().take(420).collect::<String>(),
                )
            };
            let decisions = [hook("gate-bash"), hook("gate-bash-secrets")];
            let found = ["deny", "ask", "allow"].into_iter();
            let found = found.filter_map(|d| decisions.iter().find(|(got, _)| got == d));
            let (got, why) = found.clone().next().cloned().unwrap_or_default();
            println!("{tier:?} headless={headless} {got:<5} {command}");
            if got != *want {
                wrong.push(format!(
                    "{tier:?} headless={headless} want {want:?}, got {got:?}: {command}\n    {why}"
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

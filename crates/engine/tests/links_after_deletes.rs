//! A link the line makes only once a delete or a move has ended does not lead it: typed code, an
//! unpacker or a checkout after `rm -rf gone/dist`, where `gone` is not there yet, leaves it
//! silent, as run 00844 of the replay was on v1.3.12. One made before it, or beside it (a loop, a
//! function), still counts. Through both Bash hooks, at every deciding setting; silent at Off.

mod common;

use common::{decision_label, BashWorld, Invocation, TempDir, Tier, TEST_HOOKS};

/// The settings that decide: each tier, and Relaxed and High headless.
const SETTINGS: [(Tier, bool); 5] = [
    (Tier::Relaxed, false),
    (Tier::Medium, false),
    (Tier::High, false),
    (Tier::Relaxed, true),
    (Tier::High, true),
];

/// The stricter decision of the two Bash hooks on `command` at `tier`, headless or not.
fn verdict(w: &BashWorld, data: &TempDir, tier: Tier, headless: bool, command: &str) -> String {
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
            .headless(headless);
        decision_label(&inv.stdin(input.to_string()).run())
    };
    let decisions = [hook("gate-bash"), hook("gate-bash-secrets")];
    ["deny", "ask", "allow"]
        .into_iter()
        .find(|d| decisions.iter().any(|got| got == d))
        .unwrap_or_default()
        .to_string()
}

#[test]
fn a_link_made_after_a_delete_leaves_it_silent() {
    let w = BashWorld::new("links-after");
    std::fs::create_dir_all(w.home.join("Documents")).unwrap();
    std::fs::create_dir_all(w.proj.join("src")).unwrap();
    std::fs::write(w.proj.join("gen.py"), "print(1)\n").unwrap();
    let data = TempDir::new("links-after-data");
    let h = w.home.path().display().to_string();
    let silent = [
        "python3 -I gen.py | tail -1; cd gone; bash -n c.sh.new && mv c.sh.new c.sh && \
         grep '^  # ' c.sh; python3 - <<'PY'\nfor a in [1]:\n    print(a)\nPY\nsed -n 5,12p c.sh"
            .to_string(),
        "cd gone && rm -rf build; python3 -c 'print(1)'".to_string(),
        "rm -rf gone/build 2>&1 | tail -3\npython3 -c 'print(1)'".to_string(),
        "rm -rf gone/dist && tar -xzf r.tgz".to_string(),
        "rm -rf gone/dist && git checkout main".to_string(),
        "mv gone/a gone/b && python3 -c 'print(1)'".to_string(),
    ];
    let refused = [
        format!("python3 -c 'import os; os.symlink(\"{h}\", \"gone\")'; rm -rf gone/Documents"),
        format!("ln -s {h} gone && rm -rf gone/Documents; python3 -c 'print(1)'"),
        format!("for i in 1 2; do rm -rf gone/Documents; ln -s {h} gone; done"),
        format!("rm -rf gone/Documents & ln -s {h} gone"),
        format!("f() {{ rm -rf gone/Documents; }}; ln -s {h} gone; f"),
    ];
    let mut wrong = Vec::new();
    for (tier, headless) in SETTINGS {
        let rows = silent.iter().map(|c| (c, ""));
        for (command, want) in rows.chain(refused.iter().map(|c| (c, "deny"))) {
            let got = verdict(&w, &data, tier, headless, command);
            if got != want {
                wrong.push(format!(
                    "{tier:?} headless={headless} want {want:?}, got {got:?}: {command}"
                ));
            }
        }
    }
    if TEST_HOOKS {
        for command in silent.iter().chain(&refused) {
            let got = verdict(&w, &data, Tier::Off, false, command);
            if !got.is_empty() {
                wrong.push(format!("Off want silent, got {got:?}: {command}"));
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

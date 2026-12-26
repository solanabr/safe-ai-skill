//! Code that writes over a Solana keypair that is there: refused where it is typed, as `echo x > p` is, and a
//! finding in a script. What the file held cannot be had back, so the call does more than tell its path. A
//! keypair written where none is, or only where the code found none, is silent.

mod common;

use common::{decision_label, Invocation, TempDir, Tier};

struct World {
    home: TempDir,
    proj: TempDir,
    data: TempDir,
}

/// A keypair as the CLI writes one, its second half the public key of its first.
fn keypair_json(seed: u8) -> String {
    let public = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]).verifying_key();
    let bytes: Vec<u8> = [[seed; 32].as_slice(), public.as_bytes()].concat();
    serde_json::to_string(&bytes).unwrap()
}

impl World {
    fn new(tag: &str) -> World {
        let w = World {
            home: TempDir::new(&format!("{tag}-home")),
            proj: TempDir::new(&format!("{tag}-proj")),
            data: TempDir::new(&format!("{tag}-data")),
        };
        std::fs::create_dir_all(w.proj.join(".git")).unwrap();
        for path in [
            w.home.join(".config/solana/id.json"),
            w.proj.join("target/deploy/app-keypair.json"),
            w.proj.join("keys/main.json"),
        ] {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, keypair_json(7)).unwrap();
        }
        std::fs::create_dir_all(w.proj.join("out")).unwrap();
        w
    }

    /// The stricter decision of the two Bash hooks on `command`, and its reason.
    fn decide(&self, tier: Tier, headless: bool, command: &str) -> (String, String) {
        let input = serde_json::json!({
            "hook_event_name": "PreToolUse",
            "cwd": self.proj.path(),
            "tool_name": "Bash",
            "tool_input": { "command": command },
        });
        let mut best = (String::new(), String::new());
        for sub in ["gate-bash", "gate-bash-secrets"] {
            let run = Invocation::new(&[sub])
                .plugin_data(self.data.path())
                .home(self.home.path())
                .tier(tier)
                .headless(headless)
                .stdin(input.to_string())
                .run();
            let label = decision_label(&run);
            if label == "deny" || (label == "ask" && best.0 != "deny") {
                let json = run.json();
                let reason = &json["hookSpecificOutput"]["permissionDecisionReason"];
                best = (label, reason.as_str().unwrap_or_default().to_string());
            }
        }
        best
    }
}

/// The wallet, a program's keypair and one with a plain name, as Python and Node spell them.
const KEYS: &[(&str, &str)] = &[
    (
        "os.path.expanduser('~/.config/solana/id.json')",
        "os.homedir() + '/.config/solana/id.json'",
    ),
    (
        "'target/deploy/app-keypair.json'",
        "'target/deploy/app-keypair.json'",
    ),
    ("'keys/main.json'", "'keys/main.json'"),
];

const PY_HEAD: &str = "import json, os, pathlib";
const JS_HEAD: &str = "const fs = require('fs'), os = require('os');";

/// `@P`: the key.
const PYTHON: &[&str] = &[
    "open(@P, 'w').write('x')",
    "open(@P, 'a').write('x')",
    "open(@P, 'w').close()",
    "with open(@P, 'w') as f: f.write('x')",
    "p = @P; open(p, 'w').write('x')",
    "p = @P\nwith open(p, mode='wb') as f:\n    f.write(b'x')",
    "json.dump({}, open(@P, 'w'))",
    "pathlib.Path(@P).write_text('x')",
    "pathlib.Path(@P).open('w').write('x')",
    "os.truncate(@P, 0)",
    "print('x', file=open(@P, 'w'))",
    "def save(p, t):\n    with open(p, 'w') as f:\n        f.write(t)\nsave(@P, 'x')",
    // A check of another file, or one that does not keep the write from it.
    "if not os.path.exists('a.txt'):\n    open(@P, 'w').write('x')",
    "if os.path.exists(@P):\n    print('there')\nopen(@P, 'w').write('x')",
];

const NODE: &[&str] = &[
    "fs.writeFileSync(@P, 'x')",
    "fs.appendFileSync(@P, 'x')",
    "fs.truncateSync(@P, 0)",
    "fs.createWriteStream(@P).end('x')",
    "fs.writeSync(fs.openSync(@P, 'w'), 'x')",
    "fs.writeFile(@P, 'x', () => {})",
    "fs.promises.writeFile(@P, 'x')",
    "const p = @P; fs.writeFileSync(p, JSON.stringify([1]))",
    "const save = (p, t) => fs.writeFileSync(p, t); save(@P, 'x')",
    "require('fs-extra'); fs.outputJsonSync(@P, [1])",
    "if (fs.existsSync(@P)) fs.writeFileSync(@P, 'x')",
];

const CELLS: &[(Tier, bool, bool)] = &[
    (Tier::Relaxed, false, true),
    (Tier::Medium, false, true),
    (Tier::High, false, false),
    (Tier::Relaxed, true, false),
];

#[test]
fn code_that_writes_over_a_keypair_is_refused_typed_and_a_finding_in_a_script() {
    let w = World::new("over");
    let mut wrong = Vec::new();
    let mut check = |command: &str, tier: Tier, headless: bool, want: &str| {
        let (got, reason) = w.decide(tier, headless, command);
        if got != want {
            wrong.push(format!(
                "{tier:?} headless {headless}: want {want:?}, got {got:?} {reason:?}: {command}"
            ));
        }
    };
    let mut scripts = 0;
    for (python, node) in KEYS {
        let forms = PYTHON.iter().map(|form| (form, python, PY_HEAD, "py"));
        let forms = forms.chain(NODE.iter().map(|form| (form, node, JS_HEAD, "js")));
        for (form, key, head, kind) in forms {
            let code = format!("{head}\n{}\n", form.replace("@P", key));
            let typed = match kind {
                "py" => format!("python3 - <<'PY'\n{code}PY"),
                _ => format!("node - <<'JS'\n{code}JS"),
            };
            for (tier, headless, _) in CELLS {
                check(&typed, *tier, *headless, "deny");
            }
            if common::TEST_HOOKS {
                check(&typed, Tier::Off, false, "");
            }
            scripts += 1;
            let name = format!("s{scripts}.{kind}");
            std::fs::write(w.proj.join(&name), &code).unwrap();
            let runner = if kind == "py" { "python3" } else { "node" };
            for (tier, headless, asks) in CELLS {
                let want = if *asks { "ask" } else { "deny" };
                check(&format!("{runner} {name}"), *tier, *headless, want);
            }
        }
    }
    assert!(wrong.is_empty(), "{}\n{}", wrong.len(), wrong.join("\n"));
}

/// Shell scripts: `(text, what the reason says)`.
const SHELL: &[(&str, &str)] = &[
    (
        "echo x > target/deploy/app-keypair.json",
        "line 2 writes over `target/deploy/app-keypair.json`",
    ),
    (
        "printf '%s' \"$KEY\" > keys/main.json",
        "line 2 writes over `keys/main.json`",
    ),
    (
        "cat > target/deploy/app-keypair.json <<'E'\n[1]\nE",
        "line 2 writes over",
    ),
    (
        "if [ -f target/deploy/app-keypair.json ]; then\n  echo x > target/deploy/app-keypair.json\nfi",
        "line 3 writes over",
    ),
    (
        "perl -e 'open(my $f, \">\", glob(\"~/.config/solana/id.json\")); print $f \"x\"'",
        "line 2 writes over `~/.config/solana/id.json`",
    ),
    (
        "ruby -e 'File.write(\"target/deploy/app-keypair.json\", \"x\")'",
        "app-keypair.json",
    ),
    (
        "docker run --rm -v ~/.config/solana:/k alpine sh",
        "it gives a container `~/.config/solana`",
    ),
    (
        "docker run --mount type=bind,source=\"$HOME/.config/solana\",target=/k alpine sh",
        "it gives a container",
    ),
    (
        "tar czf \"$OUT\" ~/.config/solana",
        "it copies or archives `~/.config/solana`",
    ),
];

#[test]
fn a_shell_script_that_writes_over_a_keypair_or_hands_on_its_folder_is_a_finding() {
    let w = World::new("over-sh");
    let mut wrong = Vec::new();
    for (at, (text, says)) in SHELL.iter().enumerate() {
        let name = format!("s{at}.sh");
        std::fs::write(w.proj.join(&name), format!("#!/bin/bash\n{text}\n")).unwrap();
        for (tier, headless, asks) in CELLS {
            let want = if *asks { "ask" } else { "deny" };
            let (got, reason) = w.decide(*tier, *headless, &format!("bash {name}"));
            if got != want || !reason.contains(says) {
                wrong.push(format!(
                    "{tier:?} headless {headless}: want {want} with {says:?}, got {got:?} {reason:?}: {text}"
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

/// Everyday scripts, by their ending: a key made where none is, or only where the code found none, one
/// that is told, and the folder made or listed.
const SILENT: &[(&str, &str)] = &[
    (
        "js",
        "const f = 'out/new-keypair.json';\nfs.writeFileSync(f, JSON.stringify([1]));\n",
    ),
    (
        "js",
        "const f = 'target/deploy/app-keypair.json';\nif (!fs.existsSync(f)) {\n  const kp = make();\n  fs.writeFileSync(f, JSON.stringify(kp));\n}\n",
    ),
    (
        "js",
        "const f = 'target/deploy/app-keypair.json';\nif (fs.existsSync(f)) { console.log('there'); } else { fs.writeFileSync(f, make()); }\n",
    ),
    (
        "js",
        "function create(p) {\n  if (fs.existsSync(p)) return null;\n  fs.writeFileSync(p, make());\n}\ncreate('target/deploy/app-keypair.json');\n",
    ),
    (
        "js",
        "const save = (p, k) => fs.writeFileSync(p, k);\nif (!fs.existsSync('target/deploy/app-keypair.json')) save('target/deploy/app-keypair.json', make());\n",
    ),
    (
        "js",
        "fs.writeFileSync('target/deploy/app-keypair.json', make(), { flag: 'wx' });\n",
    ),
    (
        "js",
        "const wallet = os.homedir() + '/.config/solana/id.json';\nfs.writeFileSync('out/cfg.json', JSON.stringify({ wallet }));\nprocess.stdout.write(wallet);\n",
    ),
    (
        "py",
        "p = 'target/deploy/app-keypair.json'\nif not os.path.exists(p):\n    with open(p, 'w') as f:\n        json.dump(make(), f)\n",
    ),
    (
        "py",
        "p = 'target/deploy/app-keypair.json'\nopen('out/a.txt', 'w').write(p)\nopen(p, 'x')\n",
    ),
    (
        "sh",
        "[ -f target/deploy/app-keypair.json ] || echo \"$KEY\" > target/deploy/app-keypair.json\n",
    ),
    (
        "sh",
        "if [ ! -f target/deploy/app-keypair.json ]; then\n  echo \"$KEY\" > target/deploy/app-keypair.json\nfi\necho \"$KEY\" > out/new-keypair.json\n",
    ),
    (
        "sh",
        "mkdir -p ~/.config/solana\nls ~/.config/solana\ndocker run -v \"$PWD:/app\" node:20 npm test\ndocker run -v ~/.config/solana/cli:/c alpine ls /c\n",
    ),
];

#[test]
fn a_keypair_written_where_none_is_stays_silent() {
    let w = World::new("over-everyday");
    let mut wrong = Vec::new();
    for (at, (kind, text)) in SILENT.iter().enumerate() {
        let (head, runner, typed) = match *kind {
            "js" => (JS_HEAD, "node", true),
            "py" => (PY_HEAD, "python3", true),
            _ => ("#!/bin/bash", "bash", false),
        };
        let name = format!("e{at}.{kind}");
        let code = format!("{head}\n{text}");
        std::fs::write(w.proj.join(&name), &code).unwrap();
        let mut commands = vec![format!("{runner} {name}")];
        if typed {
            commands.push(format!("{runner} - <<'E'\n{code}E"));
        }
        for command in commands {
            let (got, reason) = w.decide(Tier::Relaxed, false, &command);
            if !got.is_empty() {
                wrong.push(format!("want none, got {got} {reason:?}: {command}"));
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

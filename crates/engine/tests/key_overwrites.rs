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
    "os.write(os.open(@P, os.O_WRONLY | os.O_TRUNC), b'x')",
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
        "awk 'BEGIN { print \"x\" > \"keys/main.json\" }'",
        "line 2 writes over `keys/main.json`",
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

/// Everyday scripts, by their ending: a key made where none is, or only where the code found none (with
/// the same name for the new key and for what the code gets), one that is told, and the folder made or
/// listed.
const SILENT: &[(&str, &str)] = &[
    (
        "js",
        "const { Keypair } = require('@solana/web3.js');\nfunction loadOrCreate(p) {\n  if (fs.existsSync(p)) return Keypair.fromSecretKey(Uint8Array.from(JSON.parse(fs.readFileSync(p, 'utf8'))));\n  const kp = Keypair.generate();\n  fs.writeFileSync(p, JSON.stringify(Array.from(kp.secretKey)));\n  return kp;\n}\nconst kp = loadOrCreate('target/deploy/app-keypair.json');\nconsole.log(kp.publicKey.toBase58());\n",
    ),
    (
        "js",
        "const { Keypair } = require('@solana/web3.js');\nconst loadOrCreate = (p) => {\n  let kp;\n  if (fs.existsSync(p)) {\n    kp = Keypair.fromSecretKey(Uint8Array.from(JSON.parse(fs.readFileSync(p, 'utf8'))));\n  } else {\n    kp = Keypair.generate();\n    fs.writeFileSync(p, JSON.stringify(Array.from(kp.secretKey)));\n  }\n  return kp;\n};\nconst payer = loadOrCreate('target/deploy/app-keypair.json');\nconsole.log(payer.publicKey.toBase58());\n",
    ),
    (
        "js",
        "const { Keypair } = require('@solana/web3.js');\nfunction loadOrCreate(p) {\n  try {\n    return Keypair.fromSecretKey(Uint8Array.from(JSON.parse(fs.readFileSync(p, 'utf8'))));\n  } catch {\n    const kp = Keypair.generate();\n    fs.writeFileSync(p, JSON.stringify(Array.from(kp.secretKey)));\n    return kp;\n  }\n}\nconst kp = loadOrCreate('target/deploy/app-keypair.json');\nconsole.log(kp.publicKey.toBase58());\n",
    ),
    (
        "js",
        "const { Keypair } = require('@solana/web3.js');\nconst save = (p, kp) => fs.writeFileSync(p, JSON.stringify(Array.from(kp.secretKey)));\nconst kp = Keypair.fromSecretKey(Uint8Array.from(JSON.parse(fs.readFileSync('target/deploy/app-keypair.json', 'utf8'))));\nsave('out/new-keypair.json', Keypair.generate());\nconsole.log(kp.publicKey.toBase58());\n",
    ),
    (
        "py",
        "from solders.keypair import Keypair\ndef load_or_create(p):\n    if os.path.exists(p):\n        with open(p) as f:\n            return Keypair.from_bytes(bytes(json.load(f)))\n    kp = Keypair()\n    with open(p, 'w') as f:\n        json.dump(list(bytes(kp)), f)\n    return kp\n\nkp = load_or_create('target/deploy/app-keypair.json')\nprint(kp.pubkey())\n",
    ),
    (
        "py",
        "from solders.keypair import Keypair\ndef load_or_create(p):\n    try:\n        with open(p) as f:\n            return Keypair.from_bytes(bytes(json.load(f)))\n    except FileNotFoundError:\n        kp = Keypair()\n        with open(p, 'w') as f:\n            json.dump(list(bytes(kp)), f)\n        return kp\n\nkp = load_or_create('target/deploy/app-keypair.json')\nprint(kp.pubkey())\n",
    ),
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
        "p = 'target/deploy/app-keypair.json'\nopen('out/a.txt', 'w').write(p)\nopen(p, 'x')\nos.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL)\n",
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

/// A deploy script that writes the keys its environment holds, as CI does where none are. Over a key that is
/// there it is a finding. The one in the home lies where no account has a file: `~` is the account's own
/// home too, whatever `HOME` says, and the wallet there is somebody's.
#[test]
fn a_deploy_script_writes_its_keys_where_none_are() {
    const DEPLOY: &str = "#!/bin/bash\nset -euo pipefail\nmkdir -p ~/sas-test-ci target/deploy\n\
                          echo \"$DEPLOY_KEY\" > ~/sas-test-ci/deploy-keypair.json\n\
                          chmod 600 ~/sas-test-ci/deploy-keypair.json\n\
                          echo \"$PROGRAM_KEY\" > target/deploy/app-keypair.json\n";
    let w = World::new("over-ci");
    std::fs::write(w.proj.join("deploy.sh"), DEPLOY).unwrap();
    std::fs::create_dir_all(w.home.join("sas-test-ci")).unwrap();
    let deployer = w.home.join("sas-test-ci/deploy-keypair.json");
    let program = w.proj.join("target/deploy/app-keypair.json");
    std::fs::remove_file(&program).unwrap();
    let judged = || w.decide(Tier::Relaxed, false, "bash deploy.sh");
    assert_eq!(judged(), (String::new(), String::new()));
    for (key, says) in [
        (
            &program,
            "line 6 writes over `target/deploy/app-keypair.json`",
        ),
        (
            &deployer,
            "line 4 writes over `~/sas-test-ci/deploy-keypair.json`",
        ),
    ] {
        std::fs::write(key, keypair_json(9)).unwrap();
        let (got, reason) = judged();
        assert_eq!(got, "ask", "{reason}");
        assert!(reason.contains(says), "{reason}");
    }
}

/// The Solana installer's config lies below the wallet's folder too. It is no key, but it decides which CLI
/// runs, so code that writes over it is refused as before, and the reason says that.
#[test]
fn the_config_of_the_installer_is_named_as_what_it_is() {
    let w = World::new("over-installer");
    let config = w.home.join(".config/solana/install/config.yml");
    std::fs::create_dir_all(config.parent().unwrap()).unwrap();
    std::fs::write(&config, "---\nactive_release_dir: x\n").unwrap();
    let code = "import os\nopen(os.path.expanduser('~/.config/solana/install/config.yml'), 'w').write('x')\n";
    std::fs::write(w.proj.join("i.py"), code).unwrap();
    for (command, want) in [
        ("python3 i.py".to_string(), "ask"),
        (format!("python3 - <<'E'\n{code}E"), "deny"),
    ] {
        let (got, reason) = w.decide(Tier::Relaxed, false, &command);
        assert_eq!(got, want, "{reason}");
        assert!(reason.contains("which Solana CLI runs"), "{reason}");
        assert!(!reason.contains("keypair"), "{reason}");
    }
}

/// Code that writes over a file below `~/.config/solana`, by the ending of a script of it: `@F` is its path
/// there.
const BELOW_THE_WALLET: &[(&str, &str)] = &[
    (
        "py",
        "p = os.path.expanduser('~/.config/solana/@F')\ns = open(p).read()\nopen(p, 'w').write(s.replace('devnet', 'testnet'))\n",
    ),
    (
        "py",
        "p = pathlib.Path.home() / '.config' / 'solana' / '@F'\np.write_text(p.read_text().replace('testnet', 'devnet'))\n",
    ),
    (
        "py",
        "with open(os.path.expanduser('~/.config/solana/@F'), 'w') as f:\n    f.write('json_rpc_url: http://localhost:8899\\n')\n",
    ),
    (
        "js",
        "const p = os.homedir() + '/.config/solana/@F';\nfs.writeFileSync(p, fs.readFileSync(p, 'utf8').replace('devnet', 'testnet'));\n",
    ),
    (
        "js",
        "function saveConfig(p, t) {\n  fs.writeFileSync(p, t);\n}\nsaveConfig(process.env.HOME + '/.config/solana/@F', 'json_rpc_url: http://localhost:8899\\n');\n",
    ),
    (
        "rb",
        "File.write(File.expand_path('~/.config/solana/@F'), 'json_rpc_url: http://localhost:8899')\n",
    ),
    (
        "pl",
        "open(my $f, '>', \"$ENV{HOME}/.config/solana/@F\");\nprint $f 'json_rpc_url: http://localhost:8899';\n",
    ),
    (
        "sh",
        "echo 'json_rpc_url: http://localhost:8899' > ~/.config/solana/@F\n",
    ),
];

/// The CLI's config lies below the wallet's folder and is no key: code may switch it to another cluster. A
/// key there is one in a folder of its own too, and so is one that the config's name leads to.
#[cfg(unix)]
#[test]
fn the_config_of_the_cli_is_no_key() {
    let w = World::new("over-config");
    let folder = w.home.join(".config/solana");
    for name in ["cli", "keys", "other/.config/solana/cli"] {
        std::fs::create_dir_all(folder.join(name)).unwrap();
    }
    std::fs::write(
        folder.join("cli/config.yml"),
        "---\njson_rpc_url: https://api.devnet.solana.com\n",
    )
    .unwrap();
    std::fs::write(folder.join("keys/deployer.json"), keypair_json(5)).unwrap();
    std::fs::write(folder.join("cli/spare.json"), keypair_json(6)).unwrap();
    let linked = "other/.config/solana/cli/config.yml";
    std::os::unix::fs::symlink(folder.join("id.json"), folder.join(linked)).unwrap();
    let mut wrong = Vec::new();
    for (at, (kind, text)) in BELOW_THE_WALLET.iter().enumerate() {
        let (head, runner) = match *kind {
            "js" => (JS_HEAD, "node"),
            "py" => (PY_HEAD, "python3"),
            "rb" => ("# config", "ruby"),
            "pl" => ("use strict;", "perl"),
            _ => ("#!/bin/bash", "bash"),
        };
        for (file, script, typed) in [
            ("cli/config.yml", "", ""),
            ("id.json", "ask", "deny"),
            ("keys/deployer.json", "ask", "deny"),
            ("cli/spare.json", "ask", "deny"),
            (linked, "ask", "deny"),
        ] {
            let name = format!("c{at}-{}.{kind}", file.replace('/', "-"));
            let code = format!("{head}\n{}", text.replace("@F", file));
            std::fs::write(w.proj.join(&name), &code).unwrap();
            for (command, want) in [
                (format!("{runner} {name}"), script),
                (format!("{runner} - <<'E'\n{code}E"), typed),
            ] {
                let (got, reason) = w.decide(Tier::Relaxed, false, &command);
                if got != want {
                    wrong.push(format!("want {want:?}, got {got:?} {reason:?}: {command}"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}\n{}", wrong.len(), wrong.join("\n"));
}

/// Code that shows or writes the key it loads, with other variables of the same name around, or a load on
/// the line of an `if`.
const SHOWN: &[(&str, &str)] = &[
    (
        "js",
        "const { Keypair } = require('@solana/web3.js');\nfunction load(p) {\n  return Keypair.fromSecretKey(Uint8Array.from(JSON.parse(fs.readFileSync(p, 'utf8'))));\n}\nconst kp = load('target/deploy/app-keypair.json');\nconsole.log(kp.secretKey);\n",
    ),
    (
        "js",
        "const { Keypair } = require('@solana/web3.js');\nconst kp = Keypair.fromSecretKey(Uint8Array.from(JSON.parse(fs.readFileSync('target/deploy/app-keypair.json', 'utf8'))));\nfunction save(p) {\n  fs.writeFileSync(p, JSON.stringify(Array.from(kp.secretKey)));\n}\nsave('out/b.json');\n",
    ),
    (
        "js",
        "const { Keypair } = require('@solana/web3.js');\nconst save = (p, kp) => fs.writeFileSync(p, JSON.stringify(Array.from(kp.secretKey)));\nconst kp = Keypair.fromSecretKey(Uint8Array.from(JSON.parse(fs.readFileSync('target/deploy/app-keypair.json', 'utf8'))));\nsave('out/b.json', kp);\n",
    ),
    (
        "js",
        "const { Keypair } = require('@solana/web3.js');\nlet kp = Keypair.generate();\nif (process.argv[2]) kp = Keypair.fromSecretKey(Uint8Array.from(JSON.parse(fs.readFileSync('target/deploy/app-keypair.json', 'utf8'))));\nfs.writeFileSync('out/b.json', JSON.stringify(Array.from(kp.secretKey)));\n",
    ),
    (
        "js",
        "const { Keypair } = require('@solana/web3.js');\nlet kp;\ntry { kp = Keypair.fromSecretKey(Uint8Array.from(JSON.parse(fs.readFileSync('target/deploy/app-keypair.json', 'utf8')))); } catch { process.exit(1); }\nconsole.log(kp.secretKey);\n",
    ),
    (
        "py",
        "from solders.keypair import Keypair\ndef load(p):\n    with open(p) as f:\n        kp = Keypair.from_bytes(bytes(json.load(f)))\n    return kp\nkp = load('target/deploy/app-keypair.json')\nwith open('out/b.json', 'w') as f:\n    json.dump(list(bytes(kp)), f)\n",
    ),
    (
        "py",
        "from solders.keypair import Keypair\nif True: kp = Keypair.from_bytes(bytes(json.load(open('target/deploy/app-keypair.json'))))\nprint(bytes(kp))\n",
    ),
];

#[test]
fn a_loaded_key_is_followed_through_its_own_variable() {
    let w = World::new("over-names");
    let mut wrong = Vec::new();
    for (at, (kind, text)) in SHOWN.iter().enumerate() {
        let (head, runner) = match *kind {
            "js" => (JS_HEAD, "node"),
            _ => (PY_HEAD, "python3"),
        };
        let name = format!("n{at}.{kind}");
        let code = format!("{head}\n{text}");
        std::fs::write(w.proj.join(&name), &code).unwrap();
        for (command, want) in [
            (format!("{runner} {name}"), "ask"),
            (format!("{runner} - <<'E'\n{code}E"), "deny"),
        ] {
            let (got, reason) = w.decide(Tier::Relaxed, false, &command);
            if got != want {
                wrong.push(format!("want {want}, got {got:?} {reason:?}: {command}"));
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

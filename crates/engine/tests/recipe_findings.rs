//! The scripts and targets a line runs by a name (`npm run wipe`, `make wipe`), read as a script file is: where
//! the `package.json` or the makefile is new or changed since the last commit, for what cannot be had back. The
//! everyday ones stay silent, and a committed file is not looked at.

mod common;

use std::path::Path;

use common::{decision_label, Invocation, TempDir, Tier};

struct World {
    home: TempDir,
    proj: TempDir,
    data: TempDir,
}

impl World {
    fn new(tag: &str) -> World {
        let world = World {
            home: TempDir::new(&format!("{tag}-home")),
            proj: TempDir::new(&format!("{tag}-proj")),
            data: TempDir::new(&format!("{tag}-data")),
        };
        std::fs::create_dir_all(world.proj.join(".git")).unwrap();
        for path in ["Documents/a.txt", ".config/solana/id.json"] {
            let path = world.home.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, "[1]\n").unwrap();
        }
        world
    }

    fn write(&self, name: &str, text: &str) {
        let path = self.proj.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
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

const PACKAGE: &str = r#"{
  "name": "app",
  "scripts": {
    "build": "tsc -p . && node dist/build.js",
    "clean": "rm -rf dist node_modules/.cache coverage *.tsbuildinfo",
    "predeploy": "npm run build",
    "deploy": "anchor deploy --provider.cluster devnet",
    "test": "NODE_ENV=test jest --coverage",
    "start": "node server.js",
    "wipe": "rm -rf ~/Documents",
    "prereset": "rm ~/.config/solana/id.json",
    "reset": "echo reset"
  }
}
"#;

const MAKEFILE: &str = "SHELL := /bin/bash
BUILD ?= build
DOCS = $(HOME)/Documents
OBJS := $(patsubst %.c,$(BUILD)/%.o,$(wildcard src/*.c))
PREFIX ?= /usr/local

.PHONY: all clean test wipe reset install uninstall

all: $(BUILD)/app test

$(BUILD)/app: $(OBJS)
\t@mkdir -p $(@D)
\t$(CC) $(CFLAGS) -o $@ $^

test:
\tcargo test --all
\tfor f in tests/*.sh; do bash $$f || exit 1; done

clean:
\trm -rf $(BUILD) $(OBJS) *.o
\trm -rf $(OUT)/* $(TMP_FILES)
\t-find . -name '*.pyc' -delete

install: all
\tinstall -m 755 $(BUILD)/app $(DESTDIR)$(PREFIX)/bin/app

uninstall:
\trm -f $(DESTDIR)$(PREFIX)/bin/app

wipe:
\techo wiping
\trm -rf $(DOCS)

reset: wipe
\techo reset

prune:
\trm -rf $(BUILD)
";

/// Each `(command, file, script or target, line)`.
const FOUND: &[(&str, &str, &str, &str)] = &[
    (
        "npm run wipe",
        "package.json",
        "script `wipe`",
        "line 10 runs `rm -rf ~/Documents`",
    ),
    (
        "npm run-script wipe -- --all",
        "package.json",
        "script `wipe`",
        "line 10 runs",
    ),
    ("yarn wipe", "package.json", "script `wipe`", "line 10 runs"),
    (
        "pnpm run wipe",
        "package.json",
        "script `wipe`",
        "line 10 runs",
    ),
    (
        "bun run wipe",
        "package.json",
        "script `wipe`",
        "line 10 runs",
    ),
    (
        "cd src && npm run wipe",
        "package.json",
        "script `wipe`",
        "line 10 runs",
    ),
    (
        "npm --prefix app run wipe",
        "app/package.json",
        "script `wipe`",
        "line 10 runs",
    ),
    (
        "npm run reset",
        "package.json",
        "script `prereset`",
        "line 11 runs `rm ~/.config/solana/id.json`",
    ),
    ("make wipe", "Makefile", "target `wipe`", "line 32 runs"),
    (
        "make -j 4 clean wipe",
        "Makefile",
        "target `wipe`",
        "line 32 runs",
    ),
    ("make reset", "Makefile", "target `wipe`", "line 32 runs"),
    (
        "make -C app wipe",
        "app/Makefile",
        "target `wipe`",
        "line 32 runs",
    ),
    (
        "make -f app/Makefile wipe",
        "app/Makefile",
        "target `wipe`",
        "line 32 runs",
    ),
    (
        "make prune BUILD=$HOME/Documents",
        "Makefile",
        "target `prune`",
        "line 38 runs `rm -rf $HOME/Documents`",
    ),
    (
        "make clean BUILD=~/Documents",
        "Makefile",
        "target `clean`",
        "line 20 runs `rm -rf ~/Documents ",
    ),
];

/// The everyday ones, and what is no script of the file.
const SILENT: &[&str] = &[
    "npm run build",
    "npm run clean",
    "npm run deploy",
    "npm test",
    "npm start",
    "yarn build",
    "yarn clean",
    "yarn wiped",
    "npm run",
    "npm install",
    "make",
    "make all",
    "make test",
    "make clean",
    "make install",
    "make uninstall",
    "make -n clean",
    "make wipe DOCS=build/docs",
    "make prune",
    "make prune BUILD=out",
    "make nothing",
];

fn world(tag: &str) -> World {
    let w = World::new(tag);
    for folder in ["", "app/"] {
        w.write(&format!("{folder}package.json"), PACKAGE);
        w.write(&format!("{folder}Makefile"), MAKEFILE);
    }
    w.write("src/main.c", "int main() { return 0; }\n");
    w
}

#[test]
fn a_script_or_target_run_by_its_name_is_read_for_what_cannot_be_had_back() {
    let w = world("recipes");
    let mut wrong = Vec::new();
    for (command, file, of, line) in FOUND {
        for (tier, headless, want) in [
            (Tier::Relaxed, false, "ask"),
            (Tier::Medium, false, "ask"),
            (Tier::High, false, "deny"),
            (Tier::Relaxed, true, "deny"),
        ] {
            let (got, reason) = w.decide(tier, headless, command);
            let named = [&format!("`{file}`"), *of, line]
                .iter()
                .all(|part| reason.contains(part));
            if got != want || !named {
                wrong.push(format!(
                    "{tier:?} headless {headless}: want {want} at {file}, {of}, {line}, got {got} {reason:?}: {command}"
                ));
            }
        }
    }
    for command in SILENT {
        let (got, reason) = w.decide(Tier::Relaxed, false, command);
        if !got.is_empty() {
            wrong.push(format!("want none, got {got} {reason:?}: {command}"));
        }
    }
    if common::TEST_HOOKS {
        for command in ["npm run wipe", "make wipe"] {
            let (got, reason) = w.decide(Tier::Off, false, command);
            if !got.is_empty() {
                wrong.push(format!("Off: want none, got {got} {reason:?}: {command}"));
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

fn git(dir: &Path, home: &Path, args: &[&str]) {
    let run = std::process::Command::new("git")
        .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
        .args(args)
        .current_dir(dir)
        .env("HOME", home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    assert!(run.status.success(), "git {args:?}: {run:?}");
}

/// A committed file is not read; a changed one is again.
#[test]
fn a_committed_file_is_not_read() {
    let w = world("recipes-committed");
    std::fs::remove_dir(w.proj.join(".git")).unwrap();
    for args in [
        &["init", "-q", "."][..],
        &["add", "-A"],
        &["commit", "-qm", "base"],
    ] {
        git(w.proj.path(), w.home.path(), args);
    }
    for command in ["npm run wipe", "make wipe", "make reset"] {
        assert_eq!(w.decide(Tier::Relaxed, false, command).0, "", "{command}");
    }
    w.write("Makefile", &format!("{MAKEFILE}\n"));
    w.write("package.json", &format!("{PACKAGE}\n"));
    for command in ["npm run wipe", "make wipe"] {
        assert_eq!(
            w.decide(Tier::Relaxed, false, command).0,
            "ask",
            "{command}"
        );
    }
}

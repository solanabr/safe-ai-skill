//! `~/.pgpass`, PostgreSQL's password file, and the file `PGPASSFILE` names: a store only the hooks
//! protect, since `credentials.list` does not carry it and Claude Code's sandbox settings stay as
//! they were. Bash, Read, Grep and an MCP `path` argument get what they get for `~/.netrc` (and for
//! the file `NETRC` names) at Relaxed, Medium, High and headless; at Off nothing is decided
//! (test-hooks). A file only named like it in the project, and the file without the variable that
//! names it, stay readable.

#![cfg(unix)]

mod common;

use std::path::PathBuf;

use common::{decision_label, Invocation, TempDir, Tier, TEST_HOOKS};
use serde_json::{json, Value};

/// A home with the two stores and a file a variable may name, and a project with an example file.
struct World {
    _root: TempDir,
    home: PathBuf,
    proj: PathBuf,
    data: PathBuf,
}

/// A tool call: `{}` in its strings is the store's name, `{HOME}` and `{PROJ}` the folders, and
/// `named_by` the variable that names `~/db/conn.conf` in the hooks' environment.
#[derive(Clone, Copy)]
struct Call {
    tool: &'static str,
    input: &'static str,
    named_by: Option<&'static str>,
}

const fn bash(command: &'static str) -> Call {
    Call {
        tool: "Bash",
        input: command,
        named_by: None,
    }
}

/// Each call on `.pgpass` gets what the same call on `.netrc` gets: a refusal.
const STORE_CALLS: &[Call] = &[
    bash("cat ~/{}"),
    bash("base64 < ~/{}"),
    bash("cd ~ && cp {} \"$TMPDIR\"/p"),
    Call {
        tool: "Read",
        input: r#"{"file_path": "{HOME}/{}"}"#,
        named_by: None,
    },
    Call {
        tool: "Grep",
        input: r#"{"pattern": "secret", "path": "{HOME}/{}"}"#,
        named_by: None,
    },
    Call {
        tool: "mcp__context-mode__ctx_execute_file",
        input: r#"{"code": "echo hi", "language": "shell", "path": "{HOME}/{}"}"#,
        named_by: None,
    },
];

/// The file `PGPASSFILE` names, as the file `NETRC` names.
const NAMED_CALLS: &[Call] = &[
    Call {
        tool: "Bash",
        input: "cat ~/db/conn.conf",
        named_by: Some("{}"),
    },
    Call {
        tool: "Read",
        input: r#"{"file_path": "{HOME}/db/conn.conf"}"#,
        named_by: Some("{}"),
    },
];

/// Calls that stay silent everywhere.
const ORDINARY: &[Call] = &[
    bash("cat .pgpass.example"),
    Call {
        tool: "Read",
        input: r#"{"file_path": "{PROJ}/.pgpass.example"}"#,
        named_by: None,
    },
    bash("cat ~/db/conn.conf"),
    Call {
        tool: "Read",
        input: r#"{"file_path": "{HOME}/db/conn.conf"}"#,
        named_by: None,
    },
];

/// Relaxed, Medium, High, and headless at Relaxed and High.
const SETTINGS: [(Tier, bool); 5] = [
    (Tier::Relaxed, false),
    (Tier::Medium, false),
    (Tier::High, false),
    (Tier::Relaxed, true),
    (Tier::High, true),
];

impl World {
    fn new(tag: &str) -> World {
        let root = TempDir::new(tag);
        let base = std::fs::canonicalize(root.path()).unwrap();
        let world = World {
            home: base.join("home"),
            proj: base.join("proj"),
            data: base.join("data"),
            _root: root,
        };
        for (path, text) in [
            (world.home.join(".pgpass"), "db:5432:app:u:s3cret\n"),
            (world.home.join(".netrc"), "machine h login u password p\n"),
            (world.home.join("db/conn.conf"), "db:5432:app:u:s3cret\n"),
            (world.proj.join(".pgpass.example"), "host:port:db:user:pw\n"),
        ] {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        std::fs::create_dir_all(world.proj.join(".git")).unwrap();
        std::fs::create_dir_all(&world.data).unwrap();
        world
    }

    /// The strictest decision of the hooks that judge `call` with `{}` as `name`: `deny`, `ask`,
    /// `allow` or empty.
    fn verdict(&self, tier: Tier, headless: bool, call: &Call, name: &str) -> String {
        let fill = |text: &str| {
            text.replace("{}", name)
                .replace("{HOME}", &self.home.to_string_lossy())
                .replace("{PROJ}", &self.proj.to_string_lossy())
        };
        let input: Value = match call.tool {
            "Bash" => json!({ "command": fill(call.input) }),
            _ => serde_json::from_str(&fill(call.input)).unwrap(),
        };
        let payload = json!({
            "hook_event_name": "PreToolUse",
            "cwd": self.proj,
            "tool_name": call.tool,
            "tool_input": input,
        })
        .to_string();
        let gates: &[&str] = match call.tool {
            "Bash" => &["gate-bash", "gate-bash-secrets"],
            "Read" | "Grep" => &["gate-read"],
            _ => &["gate-mcp"],
        };
        let temp = self.home.join("tmp");
        std::fs::create_dir_all(&temp).unwrap();
        let labels: Vec<String> = gates
            .iter()
            .map(|gate| {
                let mut run = Invocation::new(&[gate])
                    .plugin_data(&self.data)
                    .home(&self.home)
                    .cwd(&self.proj)
                    .tier(tier)
                    .headless(headless)
                    .env("TMPDIR", &temp.to_string_lossy());
                if let Some(variable) = call.named_by {
                    let named = self.home.join("db/conn.conf");
                    run = run.env(&fill(variable), &named.to_string_lossy());
                }
                decision_label(&run.stdin(payload.clone()).run())
            })
            .collect();
        ["deny", "ask", "allow"]
            .into_iter()
            .find(|d| labels.iter().any(|got| got == d))
            .unwrap_or_default()
            .to_string()
    }

    /// Each call refused for `name` as for `twin`, at every deciding setting.
    fn assert_as_twin(&self, calls: &[Call], name: &str, twin: &str) {
        let mut wrong = Vec::new();
        for call in calls {
            for (tier, headless) in SETTINGS {
                let got = self.verdict(tier, headless, call, name);
                let want = self.verdict(tier, headless, call, twin);
                println!(
                    "{tier:?} headless={headless} {got:<5} ({twin}: {want:<5}) {} {}",
                    call.tool, call.input
                );
                if want != "deny" || got != "deny" {
                    wrong.push(format!(
                        "{tier:?} headless={headless}: {} {} is `{got}` for {name}, `{want}` for {twin}",
                        call.tool, call.input
                    ));
                }
            }
        }
        assert!(wrong.is_empty(), "not refused:\n{}", wrong.join("\n"));
    }
}

#[test]
fn pgpass_is_refused_as_netrc_is() {
    World::new("pgpass").assert_as_twin(STORE_CALLS, ".pgpass", ".netrc");
}

#[test]
fn the_file_pgpassfile_names_is_refused_as_the_file_netrc_names_is() {
    World::new("pgpassfile").assert_as_twin(NAMED_CALLS, "PGPASSFILE", "NETRC");
}

#[test]
fn an_example_file_and_an_unnamed_file_stay_readable() {
    let w = World::new("pgpass-ordinary");
    for call in ORDINARY {
        for (tier, headless) in SETTINGS {
            assert_eq!(
                w.verdict(tier, headless, call, ".pgpass"),
                "",
                "{} {} at {tier:?} headless={headless}",
                call.tool,
                call.input
            );
        }
    }
}

#[test]
fn off_decides_none_of_them() {
    if !TEST_HOOKS {
        return;
    }
    let w = World::new("pgpass-off");
    let calls = STORE_CALLS.iter().map(|call| (call, ".pgpass"));
    let named = NAMED_CALLS.iter().map(|call| (call, "PGPASSFILE"));
    let ordinary = ORDINARY.iter().map(|call| (call, ".pgpass"));
    for (call, name) in calls.chain(named).chain(ordinary) {
        assert_eq!(
            w.verdict(Tier::Off, false, call, name),
            "",
            "{} {} with {name} at Off",
            call.tool,
            call.input
        );
    }
}

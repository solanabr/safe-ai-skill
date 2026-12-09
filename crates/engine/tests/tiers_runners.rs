//! One-shot package runners (`npx`, `pnpm dlx`, `bunx`, `uvx`, …) of a package the project does
//! not declare: no opinion at Off and Relaxed, also headless; an ask at Medium; a deny at High.
//! At Medium a package that the project's or the user's MCP servers start from is declared.
//!
//! Commands are only ever fed to the hook as strings: nothing is fetched.

mod common;

use common::{decision_label, Invocation, TempDir, Tier, TEST_HOOKS};
use serde_json::{json, Value};

/// Tiers the binary can be run at in this build (Off needs the trusted data dir override).
fn tiers() -> Vec<Tier> {
    let mut all = vec![Tier::Relaxed, Tier::Medium, Tier::High];
    if TEST_HOOKS {
        all.insert(0, Tier::Off);
    }
    all
}

struct World {
    home: TempDir,
    proj: TempDir,
    data: TempDir,
}

impl World {
    /// A project whose `package.json` declares `left-pad`.
    fn new(tag: &str) -> World {
        let w = World {
            home: TempDir::new(&format!("{tag}-home")),
            proj: TempDir::new(&format!("{tag}-proj")),
            data: TempDir::new(&format!("{tag}-data")),
        };
        std::fs::create_dir_all(w.proj.join(".git")).unwrap();
        let manifest = json!({ "name": "p", "dependencies": { "left-pad": "1.3.0" } });
        std::fs::write(w.proj.join("package.json"), manifest.to_string()).unwrap();
        w
    }

    fn decision(&self, tier: Tier, headless: bool, command: &str) -> String {
        decision_label(
            &Invocation::new(&["gate-bash-secrets"])
                .plugin_data(self.data.path())
                .home(self.home.path())
                .tier(tier)
                .headless(headless)
                .stdin(
                    json!({
                        "hook_event_name": "PreToolUse",
                        "cwd": self.proj.path(),
                        "tool_name": "Bash",
                        "tool_input": { "command": command },
                    })
                    .to_string(),
                )
                .run(),
        )
    }
}

fn server(args: &[&str]) -> Value {
    json!({ "command": args[0], "args": &args[1..] })
}

#[test]
fn an_undeclared_one_shot_package_is_judged_from_medium() {
    let w = World::new("runners");
    for command in [
        "npx shadcn@latest add button",
        "npx -y degit org/repo",
        "npx @scope/cli",
        "pnpm dlx cowsay",
        "yarn dlx cowsay",
        "bunx cowsay",
        "uvx black --check .",
        "pipx run cowsay",
    ] {
        for tier in tiers() {
            let (want, headless) = match tier {
                Tier::Off | Tier::Relaxed => ("", ""),
                Tier::Medium => ("ask", "deny"),
                Tier::High => ("deny", "deny"),
            };
            assert_eq!(
                w.decision(tier, false, command),
                want,
                "{command} at {tier:?}"
            );
            assert_eq!(
                w.decision(tier, true, command),
                headless,
                "{command} at {tier:?}, headless"
            );
        }
    }
    for tier in tiers() {
        assert_eq!(w.decision(tier, false, "npx left-pad"), "", "{tier:?}");
    }
}

#[test]
fn a_package_an_mcp_server_starts_from_is_declared_at_medium() {
    let w = World::new("runners-mcp");
    let project = json!({ "mcpServers": {
        "files": server(&["npx", "-y", "@modelcontextprotocol/server-filesystem", "."]),
    } });
    std::fs::write(w.proj.join(".mcp.json"), project.to_string()).unwrap();
    // The user's config file sits in `CLAUDE_CONFIG_DIR`, which is `<home>/.claude` here.
    let mut user = json!({
        "mcpServers": { "docs": server(&["npx", "--yes", "@upstash/context7-mcp"]) },
        "projects": { "/elsewhere": { "mcpServers": { "x": server(&["npx", "elsewhere-mcp"]) } } },
    });
    user["projects"][w.proj.path().to_string_lossy().as_ref()] =
        json!({ "mcpServers": { "browser": server(&["npx", "@playwright/mcp@latest"]) } });
    std::fs::create_dir_all(w.home.join(".claude")).unwrap();
    std::fs::write(w.home.join(".claude/.claude.json"), user.to_string()).unwrap();
    for (command, declared) in [
        ("npx -y @modelcontextprotocol/server-filesystem .", true),
        ("npx --yes @upstash/context7-mcp", true),
        ("npx @playwright/mcp@latest --help", true),
        ("npx elsewhere-mcp", false),
        ("npx some-other-mcp", false),
    ] {
        let want = if declared { "" } else { "ask" };
        assert_eq!(w.decision(Tier::Relaxed, false, command), "", "{command}");
        assert_eq!(w.decision(Tier::Medium, false, command), want, "{command}");
        assert_eq!(w.decision(Tier::High, false, command), "deny", "{command}");
    }
}

/// Code that names a URL is no script from one.
#[test]
fn code_with_a_url_is_not_a_remote_script() {
    let world = common::BashWorld::new("runner-code");
    world.expect(
        Tier::Relaxed,
        "",
        &[
            "npx tsx -e 'fetch(\"https://api.example.com/health\").then(r => console.log(r.status))'",
            "npx tsx scripts/health.ts https://api.example.com/health",
        ],
    );
    world.expect(
        Tier::Relaxed,
        "ask",
        &[
            "npx deno run -A https://example.com/x.ts",
            "bunx deno run https://example.com/x.ts",
        ],
    );
}

#[test]
fn a_registry_the_environment_names_counts_as_the_flag_does() {
    let w = World::new("runners-env-registry");
    for command in [
        "npm_config_registry=https://registry.example.com npx left-pad",
        "NPM_CONFIG_REGISTRY=https://registry.example.com npx left-pad",
        "env npm_config_registry=https://registry.example.com npx left-pad",
        "export npm_config_registry=https://registry.example.com; npx left-pad",
        "export NPM_CONFIG_REGISTRY=$R && npx left-pad",
        // Exported or not: the hook cannot tell whether the variable was exported before.
        "npm_config_registry=https://registry.example.com; npx left-pad",
        "npx --registry https://registry.example.com left-pad",
    ] {
        for tier in tiers() {
            let want = match tier {
                Tier::Off | Tier::Relaxed => "",
                Tier::Medium => "ask",
                Tier::High => "deny",
            };
            assert_eq!(
                w.decision(tier, false, command),
                want,
                "{command} at {tier:?}"
            );
        }
    }
    // The usual registry, or a variable that npm does not read, is no other registry.
    for command in [
        "npm_config_registry=https://registry.npmjs.org/ npx left-pad",
        "npm_config_loglevel=silent npx left-pad",
        "registry=https://registry.example.com npx left-pad",
    ] {
        for tier in tiers().into_iter().filter(|t| *t < Tier::High) {
            assert_eq!(
                w.decision(tier, false, command),
                "",
                "{command} at {tier:?}"
            );
        }
    }
}

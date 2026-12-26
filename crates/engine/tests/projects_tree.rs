//! Claude Code's projects tree (`~/.claude/projects`, `$CLAUDE_CONFIG_DIR/projects`): a
//! session's saved tool output (`<slug>/<session>/tool-results/`) is readable through Read, Grep
//! and Bash readers at every tier; the transcripts, the persisted hook output beside the tool
//! output and the other files Claude Code keeps there stay read-denied through Read, Grep (root
//! and exclusion globs) and Bash.

mod common;

use common::{decision_label, Invocation, Run, TempDir, Tier, TEST_HOOKS};
use serde_json::{json, Value};

const SESSION: &str = "0b6f2a3c-1d2e-4f5a-8b9c-0123456789ab";

/// Tiers the binary can be run at in this build (Off needs the trusted data dir override).
fn tiers() -> Vec<Tier> {
    let mut all = vec![Tier::Relaxed, Tier::Medium, Tier::High];
    if TEST_HOOKS {
        all.insert(0, Tier::Off);
    }
    all
}

/// `**/.env` → `**/.[eE][nN][vV]`, as the Grep rewrite spells every glob.
fn two_case(glob: &str) -> String {
    glob.chars()
        .map(|c| {
            if c.is_ascii_alphabetic() {
                format!("[{}{}]", c.to_ascii_lowercase(), c.to_ascii_uppercase())
            } else {
                c.to_string()
            }
        })
        .collect()
}

/// The alternatives of the ` !{…}` group a Grep rewrite appended to `glob`.
fn exclusions(run: &Run) -> Vec<String> {
    let glob = run.json()["hookSpecificOutput"]["updatedInput"]["glob"]
        .as_str()
        .unwrap_or_else(|| panic!("no rewrite: {}", run.stdout))
        .to_string();
    let group = glob
        .rsplit_once("!{")
        .and_then(|(_, g)| g.strip_suffix('}'))
        .unwrap_or_else(|| panic!("no exclusion group in {glob}"));
    group.split(',').map(str::to_string).collect()
}

struct World {
    home: TempDir,
    proj: TempDir,
    data: TempDir,
    /// Another config dir, so `~/.claude` is protected as the default one, not through
    /// `$CLAUDE_CONFIG_DIR`.
    other: TempDir,
}

impl World {
    fn new(tag: &str) -> World {
        let w = World {
            home: TempDir::new(&format!("{tag}-home")),
            proj: TempDir::new(&format!("{tag}-proj")),
            data: TempDir::new(&format!("{tag}-data")),
            other: TempDir::new(&format!("{tag}-cfg")),
        };
        std::fs::create_dir_all(w.proj.join(".git")).unwrap();
        std::fs::create_dir_all(w.home.join(".claude/projects/-p")).unwrap();
        std::fs::write(
            w.home.join(".claude/projects/-p/t.jsonl"),
            "safe-ai-skill confirm 12345678\n",
        )
        .unwrap();
        w
    }

    fn run_in(&self, cwd: &std::path::Path, sub: &str, tool: &str, input: Value) -> Run {
        Invocation::new(&[sub])
            .plugin_data(self.data.path())
            .home(self.home.path())
            .cwd(cwd)
            .env("CLAUDE_CONFIG_DIR", self.other.path().to_str().unwrap())
            .stdin(
                json!({"hook_event_name":"PreToolUse","tool_name": tool,
                       "cwd": cwd, "tool_input": input})
                .to_string(),
            )
            .run()
    }

    fn home(&self, rel: &str) -> String {
        format!("{}/{rel}", common::sh_path(self.home.path()))
    }
}

#[test]
fn a_grep_over_the_default_config_dir_excludes_its_transcripts_as_ripgrep_prints_them() {
    let w = World::new("ptree-default");
    // Claude Code runs ripgrep inside the search root, so it prints `projects/…` there and
    // `.claude/projects/…` from the home.
    for (root, want) in [
        (w.home(".claude"), "projects/**"),
        (w.home(""), ".claude/projects/**"),
    ] {
        let run = w.run_in(
            w.proj.path(),
            "gate-read",
            "Grep",
            json!({"pattern": "confirm", "path": root}),
        );
        let alts = exclusions(&run);
        for part in [two_case(want), two_case("**/.claude/projects/**")] {
            assert!(alts.contains(&part), "{root}: {part} not in {alts:?}");
        }
    }
    let inside = w.home.join(".claude");
    let run = w.run_in(&inside, "gate-read", "Grep", json!({"pattern": "confirm"}));
    assert!(
        exclusions(&run).contains(&two_case("projects/**")),
        "{}",
        run.stdout
    );
    let read = w.run_in(
        w.proj.path(),
        "gate-read",
        "Read",
        json!({"file_path": w.home(".claude/projects/-p/t.jsonl")}),
    );
    assert_eq!(decision_label(&read), "deny");
}

#[test]
fn a_custom_config_dirs_saved_tool_output_is_readable_and_its_transcripts_are_not() {
    let w = World::new("ptree-cfg-tool");
    let tool = w.other.join(format!("projects/-p/{SESSION}/tool-results"));
    std::fs::create_dir_all(&tool).unwrap();
    std::fs::write(tool.join("toolu_01AbC.txt"), "build output\n").unwrap();
    std::fs::write(
        tool.join(format!("hook-{SESSION}-0-systemMessage.txt")),
        "safe-ai-skill confirm 12345678\n",
    )
    .unwrap();
    std::fs::write(w.other.join(format!("projects/-p/{SESSION}.jsonl")), "x\n").unwrap();
    let cfg = common::sh_path(w.other.path());
    let at = |rel: &str| format!("{cfg}/projects/-p/{rel}");
    let read = |path: &str| {
        decision_label(&w.run_in(
            w.proj.path(),
            "gate-read",
            "Read",
            json!({ "file_path": path }),
        ))
    };
    let bash = |command: &str| {
        decision_label(&w.run_in(
            w.proj.path(),
            "gate-bash-secrets",
            "Bash",
            json!({ "command": command }),
        ))
    };
    let file = at(&format!("{SESSION}/tool-results/toolu_01AbC.txt"));
    assert_eq!(read(&file), "");
    assert_eq!(bash(&format!("cat {file}")), "");
    assert_eq!(
        bash(&format!(
            "cat $CLAUDE_CONFIG_DIR/projects/-p/{SESSION}/tool-results/toolu_01AbC.txt"
        )),
        ""
    );
    for path in [
        at(&format!("{SESSION}.jsonl")),
        at(&format!(
            "{SESSION}/tool-results/hook-{SESSION}-0-systemMessage.txt"
        )),
    ] {
        assert_eq!(read(&path), "deny", "{path}");
        assert_eq!(bash(&format!("cat {path}")), "deny", "{path}");
    }
    let run = w.run_in(
        w.proj.path(),
        "gate-read",
        "Grep",
        json!({"pattern": "confirm", "path": at(&format!("{SESSION}/tool-results"))}),
    );
    let alts = exclusions(&run);
    assert!(alts.contains(&two_case("**/*systemmessage*")), "{alts:?}");
    for root in [at(""), at(SESSION)] {
        let run = w.run_in(
            w.proj.path(),
            "gate-read",
            "Grep",
            json!({"pattern": "confirm", "path": root.trim_end_matches('/')}),
        );
        assert_eq!(decision_label(&run), "deny", "{root}");
    }
}

/// A message id, as Claude Code names a subagent report or a long prompt it saves after it.
const MSG: &str = "7c1e2d3a-4b5c-4d6e-8f70-9a1b2c3d4e5f";

/// A hook id and content hash, as Claude Code names the hook output it saves.
const HOOK: &str = "6b164db3-f135-429d-9875-e88016f82638-SessionStart";
const HASH: &str = "9f87acde3d061a6d6911f1301569c318";

/// The model-facing files Claude Code saves beside the tool output: a subagent report kept at
/// compaction, a long prompt read from a file, and hook output over 10,000 characters.
fn model_facing_names() -> Vec<String> {
    vec![
        format!("handback-{MSG}.txt"),
        format!("prompt-{MSG}.txt"),
        format!("hook-{HOOK}-{HASH}-additionalContext.txt"),
        format!("hook-SessionStart-{MSG}-{HASH}-additionalContext.txt"),
        format!("hook-{HOOK}-{HASH}-stdout.txt"),
        format!("hook-{HOOK}-{HASH}-initialUserMessage.txt"),
    ]
}

/// A home whose `~/.claude/projects/-p` holds a session's transcript, saved tool output, hook
/// output, subagents and session files.
struct Tree {
    home: TempDir,
    proj: TempDir,
    data: TempDir,
}

impl Tree {
    fn new(tag: &str) -> Tree {
        let t = Tree {
            home: TempDir::new(&format!("{tag}-home")),
            proj: TempDir::new(&format!("{tag}-proj")),
            data: TempDir::new(&format!("{tag}-data")),
        };
        std::fs::create_dir_all(t.proj.join(".git")).unwrap();
        let slug = t.home.join(".claude/projects/-p");
        let session = slug.join(SESSION);
        for dir in ["tool-results", "subagents", "subagents/tool-results"] {
            std::fs::create_dir_all(session.join(dir)).unwrap();
        }
        std::fs::create_dir_all(slug.join("tool-results")).unwrap();
        std::fs::create_dir_all(slug.join("memory")).unwrap();
        std::fs::write(
            slug.join("memory/MEMORY.md"),
            "- [Testing](feedback.md) — run the suite before a commit\n",
        )
        .unwrap();
        std::fs::write(slug.join("memory/feedback.md"), "run the suite\n").unwrap();
        let code = "safe-ai-skill confirm 12345678\n";
        for (rel, body) in [
            (format!("{SESSION}.jsonl"), code),
            ("sessions-index.json".to_string(), "{}"),
            (format!("{SESSION}/subagents/agent-a.jsonl"), code),
            (format!("{SESSION}/subagents/tool-results/x.txt"), code),
            (format!("{SESSION}/custom-title.json"), "{}"),
            ("tool-results/x.txt".to_string(), code),
            (
                format!("{SESSION}/tool-results/toolu_01AbC.txt"),
                "cargo test output\n",
            ),
            (
                format!("{SESSION}/tool-results/b2x9k4m1q.txt"),
                "build output\n",
            ),
            (
                format!("{SESSION}/tool-results/hook-{SESSION}-0-systemMessage.txt"),
                code,
            ),
            (
                format!("{SESSION}/tool-results/hook-{SESSION}-1-additionalContext.txt"),
                "context\n",
            ),
            (
                format!("{SESSION}/tool-results/hook-{HOOK}-{HASH}-systemMessage.txt"),
                code,
            ),
        ] {
            std::fs::write(slug.join(rel), body).unwrap();
        }
        for name in model_facing_names() {
            let path = session.join("tool-results").join(name);
            std::fs::write(path, "model-facing text\n").unwrap();
        }
        t
    }

    fn pre(&self, tier: Tier, sub: &str, tool: &str, input: Value) -> Run {
        Invocation::new(&[sub])
            .plugin_data(self.data.path())
            .home(self.home.path())
            .cwd(self.proj.path())
            .tier(tier)
            .stdin(
                json!({"hook_event_name":"PreToolUse","tool_name": tool,
                       "cwd": self.proj.path(), "tool_input": input})
                .to_string(),
            )
            .run()
    }

    fn read(&self, tier: Tier, path: &str) -> String {
        decision_label(&self.pre(tier, "gate-read", "Read", json!({ "file_path": path })))
    }

    fn grep(&self, tier: Tier, path: &str) -> Run {
        self.pre(
            tier,
            "gate-read",
            "Grep",
            json!({"pattern": "confirm", "path": path}),
        )
    }

    fn bash(&self, tier: Tier, command: &str) -> String {
        decision_label(&self.pre(
            tier,
            "gate-bash-secrets",
            "Bash",
            json!({ "command": command }),
        ))
    }

    /// `rel` under `~/.claude/projects/-p`.
    fn slug(&self, rel: &str) -> String {
        format!(
            "{}/.claude/projects/-p/{rel}",
            common::sh_path(self.home.path())
        )
    }

    /// `rel` under the session's `tool-results`.
    fn tool(&self, rel: &str) -> String {
        self.slug(&format!("{SESSION}/tool-results/{rel}"))
    }
}

#[test]
fn a_sessions_saved_tool_output_is_readable_at_every_tier() {
    let t = Tree::new("ptree-tool");
    let file = t.tool("toolu_01AbC.txt");
    let dir = t.tool("");
    let dir = dir.trim_end_matches('/');
    for tier in tiers() {
        for path in [file.clone(), t.tool("b2x9k4m1q.txt")] {
            assert_eq!(t.read(tier, &path), "", "{tier:?} Read {path}");
            let grep = t.grep(tier, &path);
            assert_eq!(decision_label(&grep), "", "{tier:?} Grep {path}");
        }
        for command in [
            format!("cat {file}"),
            format!("head -n 20 {file}"),
            format!("tail -n 20 {file}"),
            format!("grep -n error {file}"),
            format!("grep -rn error {file}"),
            format!("rg error {file}"),
            format!("sed -n '1,40p' {file}"),
            format!("sed -n \"$(grep -n x {file} | cut -d: -f1),\\$p\" {file}"),
            format!("F={file}; sed -n \"$(grep -n x $F | cut -d: -f1),\\$p\" $F"),
            format!("N=$(wc -l < {file}); sed -n \"$((N - 20)),${{N}}p\" {file}"),
            format!("N=`wc -l < {file}`; tail -n \"$N\" {file}"),
            format!("N=\"$(grep -c error < {file})\"; echo \"$N errors\""),
            format!("(head -3 <{file}); {{ tail -3 < {file}; }}"),
            format!("echo \"$(jq -r .name < {file}) $(wc -c <{file})\""),
            format!("wc -l {file}"),
            format!("cd {dir} && cat toolu_01AbC.txt"),
        ] {
            assert_eq!(t.bash(tier, &command), "", "{tier:?} {command}");
        }
        // A directory Grep there searches the tool output and the model-facing files beside
        // it, never a hook `systemMessage` or a name Claude Code does not write as model-facing.
        let run = t.grep(tier, dir);
        // Off turns the hooks off.
        if tier == Tier::Off {
            assert_eq!(run.stdout, "", "{tier:?} Grep {dir}");
            continue;
        }
        let alts = exclusions(&run);
        assert!(
            alts.contains(&two_case("**/*systemmessage*")),
            "{tier:?} {alts:?}"
        );
        assert!(
            alts.contains(&two_case(&format!(
                "**/hook-{SESSION}-1-additionalContext.txt"
            ))),
            "{tier:?} {alts:?}"
        );
        for name in model_facing_names()
            .into_iter()
            .chain(["toolu_01AbC.txt".to_string()])
        {
            let blanket = ["**/*-*", "**/hook-*"].map(two_case);
            let exact = two_case(&format!("**/{name}"));
            assert!(
                !alts.contains(&exact) && blanket.iter().all(|b| !alts.contains(b)),
                "{tier:?} {name}: {alts:?}"
            );
        }
        assert!(
            !alts.contains(&two_case("**/.claude/projects/**")),
            "{tier:?} {alts:?}"
        );
    }
}

#[test]
fn claude_codes_model_facing_saved_files_are_readable_at_every_tier() {
    let t = Tree::new("ptree-facing");
    for tier in tiers() {
        // Off turns the hooks off.
        let deny = if tier == Tier::Off { "" } else { "deny" };
        for name in model_facing_names() {
            let path = t.tool(&name);
            assert_eq!(t.read(tier, &path), "", "{tier:?} Read {path}");
            let grep = t.grep(tier, &path);
            assert_eq!(decision_label(&grep), "", "{tier:?} Grep {path}");
            assert_eq!(
                t.bash(tier, &format!("cat {path}")),
                "",
                "{tier:?} cat {path}"
            );
        }
        for name in [
            format!("hook-{HOOK}-{HASH}-systemMessage.txt"),
            format!("hook-{HOOK}-{HASH}-SYSTEMMESSAGE.txt"),
            format!("hook-{HOOK}-{HASH}-other.txt"),
            format!("hook-{HOOK}-9f87acde-stdout.txt"),
            "handback-notauuid.txt".to_string(),
            format!("prompt-{MSG}.md"),
        ] {
            let path = t.tool(&name);
            assert_eq!(t.read(tier, &path), deny, "{tier:?} Read {path}");
            assert_eq!(
                t.bash(tier, &format!("cat {path}")),
                deny,
                "{tier:?} cat {path}"
            );
        }
    }
}

#[test]
fn the_rest_of_the_projects_tree_stays_denied_at_every_tier() {
    let t = Tree::new("ptree-rest");
    // Other names Claude Code saves beside the tool output, one it never writes, a nested file.
    let tool_dir = t
        .home
        .join(format!(".claude/projects/-p/{SESSION}/tool-results"));
    std::fs::create_dir_all(tool_dir.join("sub")).unwrap();
    for name in [
        "handback-notes.txt".to_string(),
        format!("prompt-{SESSION}.md"),
        "notes.md".to_string(),
        "sub/x.txt".to_string(),
    ] {
        std::fs::write(tool_dir.join(name), "safe-ai-skill confirm 12345678\n").unwrap();
    }
    let denied_reads = [
        t.slug(&format!("{SESSION}.jsonl")),
        t.slug("sessions-index.json"),
        t.slug(&format!("{SESSION}/subagents/agent-a.jsonl")),
        t.slug(&format!("{SESSION}/subagents/tool-results/x.txt")),
        t.slug(&format!("{SESSION}/custom-title.json")),
        t.slug("tool-results/x.txt"),
        t.tool(&format!("hook-{SESSION}-0-systemMessage.txt")),
        t.tool(&format!("HOOK-{SESSION}-0-SYSTEMMESSAGE.TXT")),
        t.tool(&format!("hook-{SESSION}-1-additionalContext.txt")),
        t.tool(&format!("hook-{HOOK}-{HASH}-systemMessage.txt")),
        t.tool("handback-notes.txt"),
        t.tool(&format!("prompt-{SESSION}.md")),
        t.tool("notes.md"),
        t.tool("sub/x.txt"),
        t.tool(&format!("../../{SESSION}.jsonl")),
        t.tool("../custom-title.json"),
        t.tool("../tool-results/toolu_01AbC.txt"),
        t.slug(&format!("{}.JSONL", SESSION.to_uppercase())),
    ];
    let denied_dirs = [
        t.slug(""),
        t.slug(SESSION),
        t.slug(&format!("{SESSION}/subagents")),
        t.slug("tool-results"),
        t.tool("sub"),
    ];
    for tier in tiers() {
        // Off turns the hooks off.
        let deny = if tier == Tier::Off { "" } else { "deny" };
        for path in &denied_reads {
            assert_eq!(t.read(tier, path), deny, "{tier:?} Read {path}");
            assert_eq!(
                decision_label(&t.grep(tier, path)),
                deny,
                "{tier:?} Grep {path}"
            );
            assert_eq!(
                t.bash(tier, &format!("cat {path}")),
                deny,
                "{tier:?} cat {path}"
            );
        }
        for dir in &denied_dirs {
            let dir = dir.trim_end_matches('/');
            assert_eq!(
                decision_label(&t.grep(tier, dir)),
                deny,
                "{tier:?} Grep {dir}"
            );
        }
        let tool = t.tool("");
        let tool = tool.trim_end_matches('/');
        for command in [
            format!("cat {tool}/*"),
            format!("grep -r confirm {tool}"),
            format!("rg confirm {tool}"),
            format!("cd {tool} && cat hook-{SESSION}-0-systemMessage.txt"),
            format!("cd {tool} && grep -r confirm ."),
        ] {
            assert_eq!(t.bash(tier, &command), deny, "{tier:?} {command}");
        }
        let mcp = t.pre(
            tier,
            "gate-mcp",
            "mcp__filesystem__search_files",
            json!({"path": tool, "pattern": "confirm"}),
        );
        assert_eq!(decision_label(&mcp), deny, "{tier:?} {}", mcp.stdout);
    }
}

#[cfg(unix)]
#[test]
fn links_out_of_the_tool_output_or_into_a_transcript_are_judged_by_where_they_lead() {
    let t = Tree::new("ptree-links");
    let tool = t
        .home
        .join(format!(".claude/projects/-p/{SESSION}/tool-results"));
    std::os::unix::fs::symlink(format!("../../{SESSION}.jsonl"), tool.join("t.txt")).unwrap();
    std::os::unix::fs::symlink("..", tool.join("up")).unwrap();
    std::fs::create_dir_all(t.home.join(".ssh")).unwrap();
    std::fs::write(t.home.join(".ssh/id_ed25519"), "k\n").unwrap();
    std::os::unix::fs::symlink(t.home.join(".ssh/id_ed25519"), tool.join("k.txt")).unwrap();
    std::os::unix::fs::symlink(
        t.home.join(format!(
            ".claude/projects/-p/{SESSION}/tool-results/toolu_01AbC.txt"
        )),
        t.proj.join("out.txt"),
    )
    .unwrap();
    std::os::unix::fs::symlink(
        t.home.join(format!(".claude/projects/-p/{SESSION}.jsonl")),
        t.proj.join("in.txt"),
    )
    .unwrap();
    for tier in tiers() {
        // Off turns the hooks off.
        let deny = if tier == Tier::Off { "" } else { "deny" };
        for path in [
            t.tool("t.txt"),
            t.tool("k.txt"),
            t.tool("up/custom-title.json"),
            common::sh_path(&t.proj.join("in.txt")),
        ] {
            assert_eq!(t.read(tier, &path), deny, "{tier:?} Read {path}");
            assert_eq!(
                t.bash(tier, &format!("cat {path}")),
                deny,
                "{tier:?} cat {path}"
            );
        }
        assert_eq!(
            decision_label(&t.grep(tier, &t.tool("up"))),
            deny,
            "{tier:?} Grep up"
        );
        // A recursive reader follows a link it is given.
        for command in [
            format!("rg confirm {}", t.tool("t.txt")),
            format!("grep -rn confirm {}", t.tool("up")),
        ] {
            assert_eq!(t.bash(tier, &command), deny, "{tier:?} {command}");
        }
        let out = common::sh_path(&t.proj.join("out.txt"));
        assert_eq!(t.read(tier, &out), "", "{tier:?} Read {out}");
    }
}

#[test]
fn a_projects_auto_memory_is_readable_at_every_tier() {
    let t = Tree::new("ptree-memory");
    let memory = t.slug("memory");
    let memory = memory.trim_end_matches('/');
    for tier in tiers() {
        // Off turns the hooks off.
        let deny = if tier == Tier::Off { "" } else { "deny" };
        for path in [t.slug("memory/MEMORY.md"), t.slug("memory/feedback.md")] {
            assert_eq!(t.read(tier, &path), "", "{tier:?} Read {path}");
            let grep = t.grep(tier, &path);
            assert_eq!(decision_label(&grep), "", "{tier:?} Grep {path}");
            for command in [
                format!("cat {path}"),
                format!("head -n 20 {path}"),
                format!("grep -n suite {path}"),
                format!("wc -l {path}"),
            ] {
                assert_eq!(t.bash(tier, &command), "", "{tier:?} {command}");
            }
        }
        let run = t.grep(tier, memory);
        if tier == Tier::Off {
            assert_eq!(run.stdout, "", "{tier:?} Grep {memory}");
        } else {
            let alts = exclusions(&run);
            assert!(
                !alts.contains(&two_case("**/.claude/projects/**")),
                "{tier:?} {alts:?}"
            );
        }
        let climbs = format!("cat {memory}/../{SESSION}.jsonl");
        assert_eq!(t.bash(tier, &climbs), deny, "{tier:?} {climbs}");
        assert_eq!(
            t.read(tier, &format!("{memory}/../sessions-index.json")),
            deny,
            "{tier:?}"
        );
        let search = || {
            let input = json!({"path": memory, "pattern": "suite"});
            decision_label(&t.pre(tier, "gate-mcp", "mcp__filesystem__search_files", input))
        };
        assert_eq!(search(), "", "{tier:?}");
        // A search that follows links must not be led out.
        #[cfg(unix)]
        {
            let link = t.home.join(".claude/projects/-p/memory/out");
            std::os::unix::fs::symlink(t.home.path(), &link).unwrap();
            let recursive = format!("grep -rn suite {memory}");
            assert_eq!(t.bash(tier, &recursive), deny, "{tier:?} {recursive}");
            assert_eq!(search(), deny, "{tier:?}");
            std::fs::remove_file(&link).unwrap();
        }
    }
}

/// An earlier session of the same project.
const EARLIER: &str = "7c1d9a54-3b2e-4c6d-8e9f-a0b1c2d3e4f5";

impl Tree {
    /// [`Tree::pre`] for a call of session `SESSION`, whose payload names `transcript`.
    fn session(&self, tier: Tier, sub: &str, tool: &str, input: Value, transcript: &str) -> Run {
        Invocation::new(&[sub])
            .plugin_data(self.data.path())
            .home(self.home.path())
            .cwd(self.proj.path())
            .tier(tier)
            .stdin(
                json!({"hook_event_name":"PreToolUse","tool_name": tool, "session_id": SESSION,
                       "transcript_path": transcript, "cwd": self.proj.path(), "tool_input": input})
                .to_string(),
            )
            .run()
    }
}

/// After a compaction Claude Code points the model to the session's transcript, and memory plugins
/// look up what was said in earlier sessions of the project.
#[test]
fn a_projects_transcripts_are_readable_at_off_and_relaxed() {
    let t = Tree::new("ptree-own");
    let own = t.slug(&format!("{SESSION}.jsonl"));
    let earlier = t.slug(&format!("{EARLIER}.jsonl"));
    let agent = t.slug(&format!("{SESSION}/subagents/agent-a.jsonl"));
    let home = common::sh_path(t.home.path());
    let other = format!("{home}/.claude/projects/-p-other/{EARLIER}.jsonl");
    std::fs::create_dir_all(t.home.join(".claude/projects/-p-other")).unwrap();
    for file in [&earlier, &other] {
        std::fs::write(file, "{\"type\":\"user\"}\n").unwrap();
    }
    let typed = own.replacen(&home, "~", 1);
    let folder = t.slug("");
    let folder = folder.trim_end_matches('/');
    let reads = [
        format!("cat {own}"),
        format!("tail -n 40 {typed} | jq -r .type"),
        format!("grep -n error {own} {earlier} | head"),
        format!("grep -c user < {own}"),
        format!("T={own}; wc -l \"$T\""),
        format!("grep -l error {}", t.slug("*.jsonl")),
        format!("cat {folder}/sessions-index.json"),
        format!("tail -n 5 {agent}"),
        format!("cd {folder}/{SESSION}/subagents && tail -n 5 agent-a.jsonl"),
        format!("python3 -c \"print(len(open('{own}').read()))\""),
        format!("python3 /opt/plugin/transcript.py {earlier} --turn x --context 3"),
        format!("python3 - <<'EOF'\nimport glob\nprint(glob.glob('{folder}/{SESSION}/subagents/*.jsonl'))\nEOF"),
        format!("cp {own} /tmp/t.jsonl"),
    ];
    let stays = [
        format!("cat {other}"),
        format!("cat {own} {other}"),
        format!("cat {home}/.claude/projects/*/{EARLIER}.jsonl"),
        format!("cat {folder}/../-p-other/{EARLIER}.jsonl"),
        format!(
            "cat {}",
            t.tool(&format!("hook-{SESSION}-0-systemMessage.txt"))
        ),
        format!("grep -rn error {folder}"),
        format!("echo x > {own}"),
        format!("echo x | tee -a {own}"),
        format!("rm {own}"),
        format!("sed -i '' '1d' {earlier}"),
        format!("cp notes.md {own}"),
        format!("cp -r logs/. {folder}/"),
        format!("rsync -a logs/ {folder}/"),
        format!("rsync -a --delete logs/ {folder}/"),
        format!("tar -xzf logs.tgz -C {folder}"),
        format!("tar xfC logs.tar {folder}"),
        format!("tar -xf logs.tar --directory={folder}"),
        format!("unzip -o logs.zip -d {folder}"),
        format!("ditto logs {folder}"),
        format!("scp -r host:logs/. {folder}/"),
        format!("mv {own} /tmp/"),
    ];
    for tier in tiers() {
        let want = if tier <= Tier::Relaxed { "" } else { "deny" };
        // Off turns the hooks off.
        let deny = if tier == Tier::Off { "" } else { "deny" };
        let call = |sub: &str, tool: &str, input: Value, transcript: &str| {
            decision_label(&t.session(tier, sub, tool, input, transcript))
        };
        let read = |path: &str, transcript: &str| {
            call(
                "gate-read",
                "Read",
                json!({ "file_path": path }),
                transcript,
            )
        };
        let bash = |command: &str| {
            let input = json!({ "command": command });
            call("gate-bash-secrets", "Bash", input, &own)
        };
        for file in [&own, &earlier, &agent] {
            assert_eq!(read(file, &own), want, "{tier:?} Read {file}");
            let input = json!({"pattern": "error", "path": file});
            assert_eq!(
                call("gate-read", "Grep", input, &own),
                want,
                "{tier:?} Grep {file}"
            );
        }
        for command in &reads {
            assert_eq!(bash(command), want, "{tier:?} {command}");
        }
        for command in &stays {
            assert_eq!(bash(command), deny, "{tier:?} {command}");
        }
        let input = json!({"pattern": "error", "path": folder});
        let run = t.session(tier, "gate-read", "Grep", input, &own);
        if tier == Tier::Off {
            assert_eq!(run.stdout, "", "{tier:?} Grep {folder}");
        } else if tier <= Tier::Relaxed {
            let alts = exclusions(&run);
            assert!(alts.contains(&two_case("**/*systemmessage*")), "{alts:?}");
            assert!(
                !alts.contains(&two_case("**/.claude/projects/**")),
                "{alts:?}"
            );
        } else {
            assert_eq!(decision_label(&run), "deny", "{tier:?} Grep {folder}");
        }
        assert_eq!(read(&other, &own), deny, "{tier:?} Read another project's");
        // Only a transcript in a projects folder names the project.
        let index = t.slug("sessions-index.json");
        assert_eq!(read(&index, &index), deny, "{tier:?} no transcript");
        std::fs::create_dir_all(t.home.join(".ssh")).unwrap();
        std::fs::write(t.home.join(format!(".ssh/{SESSION}.jsonl")), "k").unwrap();
        let key = format!("{home}/.ssh/{SESSION}.jsonl");
        assert_eq!(read(&key, &key), deny, "{tier:?} a credential store");
    }
}

/// A transcript records the codes that only the user is shown, so they are closed while one counts.
#[test]
fn a_waiting_confirmation_code_closes_the_transcripts() {
    if !TEST_HOOKS {
        return;
    }
    let t = Tree::new("ptree-code");
    let own = t.slug(&format!("{SESSION}.jsonl"));
    let call = |sub: &str, tool: &str, input: Value| {
        decision_label(&t.session(Tier::Relaxed, sub, tool, input, &own))
    };
    let read = || call("gate-read", "Read", json!({ "file_path": own }));
    let tail = || {
        let input = json!({ "command": format!("tail -n 5 {own}") });
        call("gate-bash-secrets", "Bash", input)
    };
    assert_eq!([read(), tail()], ["", ""]);
    let dir = safe_ai_skill::datadir::DataDir {
        path: t.data.path().to_path_buf(),
        trusted: true,
    };
    let kind = safe_ai_skill::confirm::PendingKind::Tier;
    safe_ai_skill::confirm::create_pending(&dir, kind, "tier off", json!({})).unwrap();
    assert_eq!([read(), tail()], ["deny", "deny"]);
    std::fs::remove_file(t.data.join("pending.json")).unwrap();
    assert_eq!([read(), tail()], ["", ""]);
}

/// The ways agents read what Claude Code keeps for them: wildcards, the newest file, loops, a search of
/// the folder.
#[test]
fn the_readable_parts_are_read_as_agents_do() {
    let t = Tree::new("ptree-ways");
    let own = t.slug(&format!("{SESSION}.jsonl"));
    // A folder with tool results only.
    let results = t
        .home
        .join(format!(".claude/projects/-p/{EARLIER}/tool-results"));
    std::fs::create_dir_all(&results).unwrap();
    std::fs::write(results.join("b2x9k4m1q.txt"), "build output\n").unwrap();
    let results = common::sh_path(&results);
    let memory = t.slug("memory");
    let folder = t.slug("");
    let folder = folder.trim_end_matches('/');
    let at_every_tier = |dir: &str, ext: &str| {
        [
            format!("cat {dir}/*.{ext}"),
            format!("wc -l {dir}/*.{ext}"),
            format!("for f in {dir}/*.{ext}; do head -3 \"$f\"; done"),
            format!("ls -t {dir}/*.{ext} | head -3 | xargs cat"),
            format!("F=$(ls -t {dir}/*.{ext} | head -1); tail -40 \"$F\""),
            format!("for f in $(ls -t {dir}/*.{ext} | head -3); do grep -c user \"$f\"; done"),
            format!("grep -rn suite {dir}"),
            format!("rg suite {dir}"),
            format!("find {dir} -name '*.{ext}' | xargs grep -l suite"),
        ]
    };
    let own_ones = [
        format!("ls -t {folder}/*.jsonl | head -3 | xargs tail -n 20"),
        format!("F=$(ls -t {folder}/*.jsonl | head -1); jq -r '.type' \"$F\" | tail -40"),
        format!("for f in $(ls -t {folder}/*.jsonl | head -3); do grep -c user \"$f\"; done"),
        format!("D={folder}; ls -t \"$D\"/*.jsonl | head -1"),
        format!("cat $(ls -t {folder}/{SESSION}/subagents/*.jsonl | head -1)"),
        format!("grep -rln suite {folder}/{EARLIER}"),
        format!("D={folder}/{SESSION}/subagents; ls $D; grep -l review $D/*.meta.json"),
        format!("cat {folder}/{SESSION}/subagents/agent-a1.meta.json"),
        format!("rg suite {folder}/{EARLIER}"),
        format!("find {folder}/{EARLIER} -name '*.jsonl' | xargs grep -l suite"),
        format!("cp {folder}/{EARLIER}/*.jsonl /tmp/logs/; cp -r {folder}/{EARLIER} /tmp/logs"),
        format!("D={folder}; jq -r .type $D/*.jsonl > $TMPDIR/x; rm $TMPDIR/x; echo n >> $D/memory/a.md"),
        format!("T={folder}/{SESSION}.jsonl; D=$(dirname \"$T\"); ls -t \"$D\"/*.jsonl | head -3; ls \"${{T%/*}}/memory\""),
        format!("for f in {folder}/*.jsonl; do b=$(basename \"$f\" .jsonl); jq -r .type \"$f\" > \"/tmp/out/$b.txt\"; done"),
        format!("python3 - <<'PY'\nimport os, json\nt = '{folder}/{SESSION}.jsonl'\nout = '/tmp/report/x.json'\nos.makedirs(os.path.dirname(out), exist_ok=True)\nprint(os.listdir(os.path.dirname(t)))\nPY"),
    ];
    // Names, sizes and counts of what must not be read.
    let home = common::sh_path(t.home.path());
    let counts = [
        "echo \"left: $(ls -d ~/.claude/projects/*p* 2>/dev/null | wc -l | tr -d ' ')\"".to_string(),
        "find ~/.claude/projects -name '*.jsonl' | wc -l".to_string(),
        "find ~/.claude/projects -maxdepth 2 -type d | head".to_string(),
        "for d in ~/.claude/projects/*p*; do du -sh \"$d\"; done".to_string(),
        "for d in ~/.claude/projects/*p*; do echo \"$(basename \"$d\"): $(ls -A \"$d\" | wc -l)\"; done".to_string(),
        "find ~/.ssh -type f".to_string(),
        format!("wc -c {home}/.claude/projects/-other/{EARLIER}.jsonl"),
    ];
    // Dots and cuts that do not leave the folder.
    let work = [
        "echo \"reading memory...\"; cat $M/MEMORY.md",
        "cat > $M/build.md <<'EOF'\nRun the build ... then the tests, see ../x and a..b.\nEOF",
        "git log --oneline main..HEAD; cat $M/MEMORY.md",
        "for f in $M/*.md; do b=${f##*/}; echo \"${b%.md} ${f#$M/}: $(wc -l < \"$f\")\"; done",
        "for f in \"$M\"/*.md; do echo \"${f/#$HOME/~}\"; head -3 \"$f\"; done; cat ../README.md",
        "ls $M; echo \"${EDITOR:-vi}\"; cat \"${M:?}/MEMORY.md\"",
        "grep -q clutter $M/MEMORY.md || printf -- '- [Clutter goes to ../x](c.md)\\n' >> $M/MEMORY.md",
        "D=$(basename $M); echo \"$D...\"; ls -t $M/*.md | head -3",
    ]
    .map(|line| format!("M={memory}; {line}"));
    let code = [
        format!("python3 - <<'PY'\nimport glob\nfor f in glob.glob('{memory}/*.md'):\n    print(f, '...', len(open(f).read()))\nPY"),
        format!("python3 -c \"import pathlib; p = pathlib.Path('{memory}/MEMORY.md'); p.write_text(p.read_text() + '- [x](x.md) ... see ../y')\""),
        format!("python3 - <<'PY'\nfrom pathlib import Path\nd = Path('{memory}')\nout = Path('/tmp/report/m.md')\nout.parent.mkdir(parents=True, exist_ok=True)\nout.write_text('\\n'.join(f.name for f in d.glob('*.md')))\nPY"),
        // The name of the variable behind a letter of two bytes: `também`, `Süd`, `“p”`.
        format!("python3 - <<'PY'\nfrom pathlib import Path\nm = Path('{memory}')\nout = Path('/tmp/report/memoria.md')\nout.parent.mkdir(parents=True, exist_ok=True)\nout.write_text('Memória, também do app\\n' + '\\n'.join(f.read_text() for f in m.glob('*.md')))\nPY"),
        format!("python3 - <<'PY'\nfrom pathlib import Path\nd = Path('{memory}')\nimport os\nos.makedirs(os.path.dirname('/tmp/r/x'), exist_ok=True)\nprint('Süd “d”', [f.name for f in d.glob('*.md')])\nPY"),
        format!("F={memory}/MEMORY.md; D=$(dirname \"$F\"); ls -t \"$D\"/*.md; cat \"${{F%/*}}\"/MEMORY.md"),
    ];
    let stays = [
        // A folder that holds a message for the user.
        format!("cat {folder}/{SESSION}/tool-results/*.txt"),
        format!("grep -rln suite {folder}"),
        format!("P={folder}; cat \"${{P%p}}other\"/*.jsonl"),
        format!("P={folder}; cat \"${{P%p}}\"*/*.jsonl"),
        format!("python3 - {folder} <<'PY'\nimport sys, pathlib\nprint([p.read_text() for p in pathlib.Path(sys.argv[1]).parent.rglob('*.jsonl')])\nPY"),
        // A transcript that the line removes, moves or writes.
        format!("find {folder}/{EARLIER} -name '*.jsonl' -delete"),
        format!("find {folder}/{EARLIER} -name '*.jsonl' -exec rm -f {{}} +"),
        format!("fd -e jsonl . {folder}/{EARLIER} -X rm"),
        format!("for f in {folder}/*.jsonl; do rm \"$f\"; done"),
        format!("D={folder}; rm $D/*.jsonl"),
        format!("D={folder}; mv \"$D\" /tmp/x"),
        format!("D={folder}; echo x >> $D/{SESSION}.jsonl"),
        // Out of the folder again.
        format!("P={folder}; cat $P/../-other/*.jsonl"),
        format!("P={folder}; cat ${{P%/*}}/*/*.jsonl"),
        format!("M={memory}; cat \"$M/../sessions-index.json\""),
        "ls -t ~/.claude/projects/*/*.jsonl | head -1 | xargs cat".to_string(),
        "cat $(ls -t ~/.claude/projects/*/*.jsonl | head -1)".to_string(),
        "F=$(ls -t ~/.claude/projects/*/*.jsonl | head -1); jq -r '.type' \"$F\"".to_string(),
        format!("F=$(ls -t {folder}/../-other/*.jsonl | head -1); jq -r '.type' \"$F\""),
        format!("cat \"$(echo {memory})/../../-other/{EARLIER}.jsonl\""),
        "for f in ~/.claude/projects/*/*.jsonl; do tail -n 3 \"$f\"; done".to_string(),
        "find ~/.claude/projects -name '*.jsonl' | xargs grep -l key".to_string(),
        "find ~/.claude/projects -name '*.jsonl' -exec tail -n 3 {} +".to_string(),
        "find ~/.ssh -type f | xargs cat".to_string(),
        "find ~/.ssh -type f -exec cat {} +".to_string(),
        "for k in ~/.ssh/*; do cat \"$k\"; done".to_string(),
        // A list of names that something opens.
        "wc -c ~/.ssh/id_ed25519 | awk '{print $2}' | xargs cat".to_string(),
        "F=$(wc -c ~/.ssh/id_ed25519 | awk '{print $2}'); cat \"$F\"".to_string(),
        "for f in ~/.ssh/id_*; do ls \"$f\"; done | xargs cat".to_string(),
        "for f in ~/.ssh/id_*; do realpath \"$f\"; done | while read -r k; do cat \"$k\"; done".to_string(),
        "for f in ~/.ssh/id_*; do ls \"$f\"; done > /tmp/l; cat $(cat /tmp/l)".to_string(),
        "for f in ~/.ssh/id_*; do export f; ./use-key.sh; done".to_string(),
        "for f in ~/.ssh/id_*; do v=f; cat \"${!v}\"; done".to_string(),
        "for f in ~/.ssh/id_ed25519; do echo \"$(<\"$f\")\"; done".to_string(),
        "for f in ~/.ssh/id_*; do printf '%s' \"$( < $f)\"; done".to_string(),
        "for f in ~/.ssh/id_*; do ls \"`<$f`\"; done".to_string(),
        "for f in ~/.ssh/id_*; do read -r l < \"$f\"; echo \"$l\"; done".to_string(),
        "for f in ~/.ssh/id_*; do sort < \"$f\"; done".to_string(),
        "for f in ~/.ssh/id_*; do < \"$f\"; done".to_string(),
        "for f in ~/.ssh/id_*; do ls -l \"$f\"; < \"$f\"; done".to_string(),
        "for d in ~/.ssh; do cd \"$d\" && head -n 3 *; done".to_string(),
        "for d in ~/.ssh; do ls \"$d\"; cd $d; grep -r .; done".to_string(),
        "for d in ~/.ssh; do cd \"$d\" && ls | sort - id_ed25519; done".to_string(),
        "for d in ~/.ssh; do pushd \"$d\"; rg -uu .; done".to_string(),
        "find ~/.ssh -type f -print0 | sort --files0-from=-".to_string(),
        "find ~/.ssh -type f -print0 | sort -z | sort --files0-from=-".to_string(),
        "for f in ~/.ssh/id_ed25519; do file -f \"$f\"; done".to_string(),
        "file -f ~/.ssh/id_ed25519".to_string(),
        "du --files0-from=$HOME/.ssh/id_ed25519".to_string(),
        "for f in ~/.ssh/id_*; do echo x | cat - \"$f\"; done".to_string(),
        "for f in ~/.ssh/id_*; do echo \"$(head -c 99 \"$f\")\"; done".to_string(),
        "for f in ~/.ssh/id_*; do mapfile -t l < \"$f\"; echo \"${l[@]}\"; done".to_string(),
        "find ~/.ssh -type f | tar czf /tmp/x.tgz -T -".to_string(),
        "find ~/.ssh -type f > /tmp/l; xargs cat < /tmp/l".to_string(),
        "find ~/.ssh -type f | awk '{while ((getline l < $0) > 0) print l}'".to_string(),
        "find ~/.ssh -type f | sed 's/^/cat /e'".to_string(),
        "fd -Hx cat . ~/.ssh".to_string(),
        "fd -tfx cat . ~/.ssh".to_string(),
        // Out of the folder in code, through a name and through a link the line makes.
        format!("python3 -c \"import pathlib; print([p.read_text() for p in pathlib.Path('{folder}').parent.rglob('*.jsonl')])\""),
        format!("python3 - <<'PY'\nimport glob\np='{folder}'\nprint([open(f).read() for f in glob.glob(p + '/../*/*.jsonl')])\nPY"),
        format!("node -e \"const p=require('path'),fs=require('fs'); console.log(fs.readdirSync(p.dirname('{folder}')))\""),
        format!("P={folder}; cat \"$(dirname $P)\"/-other/*.jsonl"),
        format!("P={folder}; cd \"$P/..\" && cat -- */*.jsonl"),
        format!("P={folder}; cd $P; cat ../-other/*.jsonl"),
        format!("for f in {memory}/*.md; do cat \"${{f%/*/*/*}}\"/-other/*.jsonl; done"),
        format!("ls {memory}/*.md | while read -r f; do cat \"${{f%/*/*/*}}\"/-other/*.jsonl; done"),
        format!("M={memory}; ln -s ../../-other $M/o && grep -rn x $M/"),
        format!("ln -s ../../-other {memory}/o && grep -rn x {memory}/"),
    ];
    std::fs::create_dir_all(t.home.join(".claude/projects/-other")).unwrap();
    std::fs::write(
        t.home
            .join(format!(".claude/projects/-other/{EARLIER}.jsonl")),
        "{}\n",
    )
    .unwrap();
    std::fs::create_dir_all(t.home.join(".ssh")).unwrap();
    std::fs::write(t.home.join(".ssh/id_ed25519"), "k\n").unwrap();
    let mut wrong = Vec::new();
    for tier in tiers() {
        // Off turns the hooks off.
        let deny = if tier == Tier::Off { "" } else { "deny" };
        let mut expect = |want: &str, command: &str| {
            let input = json!({ "command": command });
            let run = t.session(tier, "gate-bash-secrets", "Bash", input, &own);
            let got = decision_label(&run);
            if got != want {
                wrong.push(format!("{tier:?} want {want:?}, got {got:?}: {command}"));
            }
        };
        for command in at_every_tier(&memory, "md")
            .iter()
            .chain(&at_every_tier(&results, "txt"))
        {
            expect("", command);
        }
        for command in counts.iter().chain(&work).chain(&code) {
            expect("", command);
        }
        for command in &stays {
            expect(deny, command);
        }
        for command in &own_ones {
            expect(if tier <= Tier::Relaxed { "" } else { "deny" }, command);
        }
        let input = json!({ "path": memory });
        let run = t.session(tier, "gate-mcp", "mcp__memsearch__index", input, &own);
        if !decision_label(&run).is_empty() {
            wrong.push(format!("{tier:?} mcp index: {}", run.stdout));
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

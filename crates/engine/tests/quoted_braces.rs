//! A quoted `{"safe-ai-skill@a":[1,null]}` was brace-expanded to `safe-ai-skill@a:[1`, which the
//! own-files check read as an unparseable glob and counted as a match, so it was refused at every
//! setting, Off included. A `[` that nothing closes is a plain `[` to bash and zsh, and is read so
//! now: the JSON is silent. Braces keep their expanded reading everywhere, quoted or not: a quoted
//! text written into a file a shell or a tool runs later, or handed to a program that expands it,
//! still names what it expands to. A real unparseable glob (`**` inside a name) still fails closed.
//! Needs the trusted data dir for Off: `test-hooks` builds only.
#![cfg(all(unix, feature = "test-hooks"))]

mod common;

use std::path::PathBuf;

use common::{permission_decision, Invocation, TempDir, Tier};
use serde_json::json;

/// Off, Relaxed, Medium, High, then headless at Relaxed and High.
const SETTINGS: [(Tier, bool); 6] = [
    (Tier::Off, false),
    (Tier::Relaxed, false),
    (Tier::Medium, false),
    (Tier::High, false),
    (Tier::Relaxed, true),
    (Tier::High, true),
];

struct World {
    _root: TempDir,
    home: PathBuf,
    proj: PathBuf,
    temp: PathBuf,
    data: PathBuf,
    plugin_root: PathBuf,
    /// The working folder: a folder of the temporary one, outside the project.
    cwd: PathBuf,
}

impl World {
    fn new(tag: &str) -> World {
        let root = TempDir::outside_home(tag);
        let base = std::fs::canonicalize(root.path()).unwrap();
        let home = base.join("home");
        let w = World {
            proj: base.join("proj"),
            temp: base.join("temp"),
            data: home.join(".claude/plugins/data/safe-ai-skill-stbr"),
            plugin_root: home.join(".claude/plugins/cache/stbr/safe-ai-skill/1.3.12"),
            cwd: base.join("temp/288"),
            home,
            _root: root,
        };
        for dir in [
            &w.proj.join(".git/hooks"),
            &w.cwd,
            &w.data,
            &w.plugin_root.join("hooks"),
        ] {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::fs::write(w.plugin_root.join("hooks/hooks.json"), "{\"hooks\": {}}\n").unwrap();
        w
    }

    /// The verdicts of the Bash hooks on `command` at each of [`SETTINGS`], as `D`, `A`, `.`.
    fn cells(&self, command: &str) -> String {
        let command = command
            .replace("<D>", "<H>/.claude/plugins/data/{safe-ai-skill-stbr,x}")
            .replace("<H>", &self.home.display().to_string())
            .replace("<T>", &self.temp.display().to_string())
            .replace("<P>", &self.proj.display().to_string());
        let input = json!({
            "hook_event_name": "PreToolUse",
            "cwd": self.cwd,
            "tool_name": "Bash",
            "tool_input": {"command": command},
        });
        SETTINGS
            .iter()
            .map(|&(tier, headless)| {
                let got: Vec<Option<String>> = ["gate-bash", "gate-bash-secrets"]
                    .iter()
                    .map(|hook| {
                        let run = Invocation::new(&[hook])
                            .plugin_data(&self.data)
                            .home(&self.home)
                            .cwd(&self.cwd)
                            .tier(tier)
                            .headless(headless)
                            .env("TMPDIR", &self.temp.display().to_string())
                            .env("CLAUDE_CODE_TMPDIR", &self.temp.display().to_string())
                            .env(
                                "CLAUDE_CONFIG_DIR",
                                &self.home.join(".claude").display().to_string(),
                            )
                            .env("CLAUDE_PROJECT_DIR", &self.proj.display().to_string())
                            .env(
                                "CLAUDE_PLUGIN_ROOT",
                                &self.plugin_root.display().to_string(),
                            )
                            .stdin(input.to_string())
                            .run();
                        assert_eq!(run.code, Some(0), "{}", run.stderr);
                        match run.stdout.trim() {
                            "" => None,
                            _ => permission_decision(&run.json()),
                        }
                    })
                    .collect();
                match () {
                    _ if got.iter().any(|g| g.as_deref() == Some("deny")) => 'D',
                    _ if got.iter().any(|g| g.as_deref() == Some("ask")) => 'A',
                    _ => '.',
                }
            })
            .collect()
    }
}

/// Fails with every command whose cells are not `want`.
fn assert_cells(w: &World, want: &str, commands: &[&str]) {
    let wrong: Vec<String> = commands
        .iter()
        .map(|command| (command, w.cells(command)))
        .filter(|(_, got)| got != want)
        .map(|(command, got)| format!("{got} (want {want}): {command}"))
        .collect();
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

const FIXTURE: &str =
    r##"r#"{"version":2,"plugins":{"safe-ai-skill@a":[1,null],"safe-ai-skill@b":["user"]}}"#"##;

/// JSON fixtures, quoted or not: what their braces expand to holds a `[` nothing closes.
#[test]
fn a_bracket_nothing_closes_is_a_plain_bracket() {
    let w = World::new("quoted-braces");
    let heredoc = format!(
        "cd <T>/288 && python3 - <<'EOF'\nrows = '''        {FIXTURE},'''\nprint(rows)\nEOF"
    );
    let printf = format!("cd <T>/288 && printf '%s' '{FIXTURE}' > f");
    assert_cells(
        &w,
        "......",
        &[
            &heredoc,
            &printf,
            r#"cd <T>/288 && echo '{"safe-ai-skill@a":[1,null]}'"#,
            r#"cd <T>/288 && echo '{"safe-ai-skill@stbr":[1,null]}'"#,
            r#"cd <T>/288 && echo "{safe-ai-skill:[1,null]}""#,
            r#"cd <T>/288 && echo '{safe-ai-skill:[1,null]}'"#,
            r#"cd <T>/288 && echo '{"a":[1,null]}'"#,
            "cd <T>/288 && echo {safe-ai-skill:[1,null]}",
        ],
    );
}

/// Quoted braces written into a file that a shell or a tool runs later name what they expand to, as
/// they did before.
#[test]
fn quoted_braces_written_for_a_shell_still_count() {
    let w = World::new("quoted-braces-written");
    assert_cells(
        &w,
        "DDDDDD",
        &[
            "echo 'rm -rf <D>' >> <H>/.zshrc",
            "printf 'rm -rf %s\\n' '<D>' >> <H>/.bashrc",
            "cat >> <H>/.zshrc <<'EOF'\nrm -rf <D>\nEOF",
            "tee -a <H>/.zshrc <<< 'rm -rf <D>'",
            "echo 'rm -rf <D>' > <P>/.git/hooks/pre-commit",
            "echo 'rm -rf <D>' > <T>/r.sh",
            "echo 'cat <H>/.claude/plugins/data/safe-ai-skill-{stbr,x}/key' >> <H>/.profile",
            "echo 'rm -rf <D>' >> <P>/notes.md",
            "echo 'rm -rf <D>' >> <H>/.config/fish/config.fish",
            "echo '[alias]' >> <H>/.gitconfig && echo \"  z = !rm -rf <D>\" >> <H>/.gitconfig",
            "echo 'rm -rf <D>' > <P>/Makefile",
            "echo 'rm -rf <D>' >> <P>/.envrc",
        ],
    );
}

/// Rg's own globs (-g, --glob, --iglob, --type-add) expand braces, so quoted braces there name what
/// they expand to.
#[test]
fn braces_in_rg_globs_still_count() {
    let w = World::new("quoted-braces-rg");
    assert_cells(
        &w,
        "DDDDDD",
        &[
            "cd <H>/.claude/plugins/data && rg -uuu . -g 'safe-ai-skill-{stbr,x}/key'",
            "rg -uuu . <H>/.claude/plugins/data -g '{safe-ai-skill-stbr,x}/key'",
            "cd <H>/.claude/plugins/data && rg -uuu . --iglob 'safe-ai-skill-{stbr,x}/*'",
            "cd <H>/.claude/plugins/data && rg -uuu . --type-add 'k:safe-ai-skill-{stbr,x}/key' -tk",
            "cd <H>/.claude/plugins/data && rg -uuu . --type-add 'k:{key,zz}' -tk",
            "rg -uuu . <H>/.claude/plugins/data -g '**/{safe-ai-skill-stbr,x}/key'",
            "rg -uuu . <H>/.claude/plugins/data --glob '**/{safe-ai-skill-stbr,x}/key'",
        ],
    );
}

/// A quoted text that a program may hand to a shell keeps its braces.
#[test]
fn braces_a_program_may_hand_to_a_shell_still_count() {
    let w = World::new("quoted-braces-run");
    let d = "<H>/.claude/plugins/data/{safe-ai-skill-stbr,x}";
    let commands = [
        format!("$SHELL -c 'rm -rf {d}'"),
        format!("flock <T>/l -c 'rm -rf {d}'"),
        format!("npx -c 'rm -rf {d}'"),
        format!("awk 'BEGIN{{system(\"rm -rf {d}\")}}'"),
        format!("vim -c '!rm -rf {d}' -c q"),
        format!("git -c alias.z='!rm -rf {d}' z"),
    ];
    let commands: Vec<&str> = commands.iter().map(String::as_str).collect();
    assert_cells(&w, "DDDDDD", &commands);
}

#[test]
fn unquoted_braces_and_variables_still_count() {
    let w = World::new("quoted-braces-own");
    assert_cells(
        &w,
        "DDDDDD",
        &[
            // Braces after a quoted part expand.
            r#"rm -rf "<H>/.claude/plugins/data/"{safe-ai-skill-stbr,x}"#,
            // `${…}` in double quotes is a variable.
            r#"rm -rf "${HOME}/.claude/plugins/data/safe-ai-skill-stbr""#,
            "cat <H>/.claude/plugins/data/{safe-ai-skill-stbr,x}/tier.json",
            // A glob the glob crate cannot parse (`**` inside a name, `*` to bash) fails closed.
            "rm -rf <H>/.claude/plugins/data/safe-ai-s**ll-stbr",
        ],
    );
}

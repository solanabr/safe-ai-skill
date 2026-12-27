//! The sandbox block at the edges: odd repository layouts, interrupted and competing writes,
//! records that were lost or belong to another project, tiers asked for from several places, and
//! settings changes the guard has to read as Claude Code does.
//!
//! Driven through the binary, as the hooks run it, so it needs a trusted data dir (`test-hooks`).
#![cfg(all(unix, feature = "test-hooks"))]

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use common::{Invocation, TempDir};
use safe_ai_skill::datadir::DataDir;
use safe_ai_skill::firewall::{self, domain, json, sync, target};
use safe_ai_skill::policy::tier::Tier;
use safe_ai_skill::statefile;
use serde_json::{json as j, Value};

const ON: [Tier; 3] = [Tier::Relaxed, Tier::Medium, Tier::High];
const ALLOW_WRITE: &str = "sandbox.filesystem.allowWrite";
const ALLOW_READ: &str = "sandbox.filesystem.allowRead";
const DENY_READ: &str = "sandbox.filesystem.denyRead";
const DENY_WRITE: &str = "sandbox.filesystem.denyWrite";
const EXCLUDED: &str = "sandbox.excludedCommands";

/// A home, a data dir and any number of projects.
struct World {
    _root: TempDir,
    base: PathBuf,
    home: PathBuf,
    data: PathBuf,
}

impl World {
    fn new(tag: &str) -> World {
        let root = TempDir::outside_home(&format!("w15e-{tag}"));
        let base = std::fs::canonicalize(root.path()).unwrap();
        let (home, data) = (base.join("home"), base.join("data"));
        std::fs::create_dir_all(home.join(".claude")).unwrap();
        std::fs::create_dir_all(&data).unwrap();
        // What the sandbox needs on Linux, and a test machine may not have.
        for program in ["bwrap", "socat"] {
            put(&base.join("bin").join(program), "");
        }
        World {
            _root: root,
            base,
            home,
            data,
        }
    }

    fn dir(&self, name: &str) -> PathBuf {
        let dir = self.base.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A kit project at `tier` after its first session start ([`Session::first`]).
    fn managed(&self, name: &str, tier: Tier) -> PathBuf {
        let dir = self.dir(name);
        kit(&dir, tier);
        self.session(&dir).first(tier);
        assert_eq!(self.enforced(&dir), tier.label(), "{name}");
        dir
    }

    fn session(&self, dir: &Path) -> Session<'_> {
        Session {
            w: self,
            dir: dir.to_path_buf(),
            id: "one".into(),
            env: Vec::new(),
        }
    }

    /// A session in `dir` whose environment leaves the Solana switch to the policy files.
    fn session_by_files(&self, dir: &Path) -> Session<'_> {
        self.session(dir)
            .env(safe_ai_skill::policy::solana::ENV, "off")
    }

    fn invocation(&self, args: &[&str], dir: &Path) -> Invocation<'_> {
        Invocation::new(args)
            .plugin_data(&self.data)
            .home(&self.home)
            .env(safe_ai_skill::datadir::TEST_TRUST_ENV, "1")
            // The session counts as interactive whatever started the test run.
            .env("SAFE_AI_SKILL_TEST_PROCESS_TABLE_SELF", "1")
            .env("PATH", &self.path())
            .env("PWD", &dir.to_string_lossy())
    }

    /// The test machine's `PATH`, after the folder with the sandbox's programs.
    fn path(&self) -> String {
        let machine = std::env::var("PATH").unwrap_or_default();
        format!("{}:{machine}", self.base.join("bin").display())
    }

    /// `safe-ai-skill firewall …` from a terminal in `dir`.
    fn cli(&self, dir: &Path, args: &[&str]) -> Value {
        self.cli_switch(dir, args, true)
    }

    /// [`World::cli`] with `SAFE_AI_SKILL_SOLANA=on`, or without it, so that only a policy file turns
    /// the Solana switch on.
    fn cli_switch(&self, dir: &Path, args: &[&str], env_on: bool) -> Value {
        let mut all = vec!["firewall"];
        all.extend(args);
        let run = self.invocation(&all, dir).cwd(dir).solana(env_on).run();
        match run.stdout.trim() {
            "" => panic!("{args:?}: {}", run.stderr),
            _ => run.json(),
        }
    }

    /// The tier `firewall check` says is in force, `none` without a record.
    fn enforced(&self, dir: &Path) -> String {
        let v = self.cli(dir, &["check"]);
        v["enforced"].as_str().unwrap_or("none").to_string()
    }

    /// Every state file that holds records of sandbox blocks.
    fn record_files(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(&self.data)
            .unwrap()
            .filter_map(|e| e.unwrap().file_name().into_string().ok())
            .filter(|n| n.starts_with("firewall") && n.ends_with(".json"))
            .collect();
        names.sort();
        names
    }

    fn data_dir(&self) -> DataDir {
        DataDir {
            path: self.data.clone(),
            trusted: true,
        }
    }

    /// The one record there is.
    fn record(&self) -> firewall::Record {
        let files = self.record_files();
        assert_eq!(files.len(), 1, "{files:?}");
        match statefile::load::<firewall::RecordFile>(&self.data_dir(), &files[0]) {
            statefile::Loaded::Valid(f) => f.targets.into_values().next().unwrap(),
            other => panic!("{other:?}"),
        }
    }

    /// Change every record and sign it again.
    fn edit_records(&self, change: impl Fn(&mut firewall::Record)) {
        let dir = self.data_dir();
        for name in self.record_files() {
            let statefile::Loaded::Valid(mut file) =
                statefile::load::<firewall::RecordFile>(&dir, &name)
            else {
                panic!("{name}");
            };
            file.targets.values_mut().for_each(&change);
            statefile::store(&dir, &name, &file).unwrap();
        }
    }

    /// Lower `dir`'s block to `tier`, confirmed.
    fn user_lowers(&self, dir: &Path, tier: Tier) {
        let v = self.cli(dir, &["apply", tier.label(), "--project"]);
        assert_eq!(v["status"], "pending", "{v}");
        let s = self.session(dir);
        let shown = code(message(&s.prompt("next"))).expect("a code");
        s.prompt(&format!("safe-ai-skill confirm {shown}"));
        assert_eq!(self.enforced(dir), tier.label());
    }
}

/// A Claude Code session started in `dir`.
struct Session<'w> {
    w: &'w World,
    dir: PathBuf,
    id: String,
    env: Vec<(String, String)>,
}

impl Session<'_> {
    fn id(mut self, id: &str) -> Self {
        self.id = id.into();
        self
    }

    fn env(mut self, key: &str, value: &str) -> Self {
        self.env.push((key.into(), value.into()));
        self
    }

    fn run(&self, args: &[&str], mut payload: Value) -> Value {
        payload["session_id"] = j!(self.id);
        payload["cwd"] = j!(self.dir);
        // Claude Code gives every hook of an interactive session these two (2.1.330), and a test may say otherwise.
        let mut inv = self
            .w
            .invocation(args, &self.dir)
            .cwd(&self.dir)
            .env("CLAUDE_PROJECT_DIR", &self.dir.to_string_lossy())
            .env("CLAUDE_CODE_SESSION_ID", &self.id)
            .env("CLAUDE_CODE_SESSION_ATTENDED", "1")
            .env("CLAUDE_CODE_ENTRYPOINT", "cli")
            .stdin(payload.to_string());
        for (k, v) in &self.env {
            inv = inv.env(k, v);
        }
        let run = inv.run();
        assert_eq!(run.code, Some(0), "{args:?}: {}", run.stderr);
        match run.stdout.trim() {
            "" => Value::Null,
            _ => run.json(),
        }
    }

    fn source(&self, source: &str) -> Value {
        let payload = j!({"hook_event_name": "SessionStart", "source": source});
        self.run(&["verify", "session"], payload)
    }

    fn start(&self) -> Value {
        self.source("startup")
    }

    /// The first start in a project at `tier`: at every tier but Off it turns the sandbox on.
    fn first(&self, _tier: Tier) -> Value {
        self.start()
    }

    fn changed(&self, file: &Path) -> Value {
        let payload = j!({"hook_event_name": "FileChanged", "event": "change", "file_path": file});
        self.run(&["firewall-sync"], payload)
    }

    /// `ConfigChange` for `file`.
    fn config(&self, source: &str, file: &Path) -> Value {
        let payload = j!({"hook_event_name": "ConfigChange", "source": source, "file_path": file});
        self.run(&["gate-config"], payload)
    }

    fn blocks(&self, source: &str, file: &Path) -> bool {
        self.config(source, file)["decision"] == "block"
    }

    fn tool(&self, gate: &str, name: &str, input: Value) -> String {
        let payload = j!({"hook_event_name": "PreToolUse", "tool_name": name, "tool_input": input});
        let v = self.run(&[gate], payload);
        v["hookSpecificOutput"]["permissionDecision"]
            .as_str()
            .unwrap_or("none")
            .to_string()
    }

    fn write(&self, file: &Path, content: &str) -> String {
        self.tool(
            "gate-tamper",
            "Write",
            j!({"file_path": file, "content": content}),
        )
    }

    fn edit(&self, file: &Path, old: &str, new: &str) -> String {
        self.tool(
            "gate-tamper",
            "Edit",
            j!({"file_path": file, "old_string": old, "new_string": new}),
        )
    }

    fn bash(&self, command: &str) -> String {
        self.tool("gate-bash-secrets", "Bash", j!({"command": command}))
    }

    fn prompt(&self, text: &str) -> Value {
        let payload = j!({"hook_event_name": "UserPromptSubmit", "prompt": text});
        self.run(&["prompt-guard"], payload)
    }

    /// The hook that runs after a Bash call, whose message Claude Code shows.
    fn after_bash(&self) -> Value {
        self.after_bash_of(None)
    }

    /// The same for a Bash call of the subagent `agent`, whose message it shows nobody.
    fn after_bash_of(&self, agent: Option<&str>) -> Value {
        let mut payload = j!({
            "hook_event_name": "PostToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": "true"},
            "tool_response": {"stdout": "", "stderr": ""},
        });
        if let Some(agent) = agent {
            payload["agent_id"] = j!(agent);
            payload["agent_type"] = j!("general-purpose");
        }
        self.run(&["pending-notice"], payload)
    }

    fn end(&self, reason: &str) -> Value {
        let payload = j!({"hook_event_name": "SessionEnd", "reason": reason});
        self.run(&["session-end"], payload)
    }
}

fn message(v: &Value) -> &str {
    v["systemMessage"].as_str().unwrap_or("")
}

/// The eight-digit codes in a message.
fn codes(text: &str) -> Vec<String> {
    text.split(|c: char| !c.is_ascii_digit())
        .filter(|run| run.len() == 8)
        .map(str::to_string)
        .collect()
}

fn code(text: &str) -> Option<String> {
    codes(text).into_iter().next()
}

/// The settings in `text`, whatever their order.
fn settings(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

fn put(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

/// The project's policy file, relative to its root: its `tier:` names the project's tier.
const POLICY: &str = ".safe-ai-skill/policy.yaml";

/// A solana-ai-kit project at `dir`: a `.claude` dir, and a policy that names `tier`, as the kit's
/// `/firewall` writes it.
fn kit(dir: &Path, tier: Tier) {
    std::fs::create_dir_all(dir.join(".claude")).unwrap();
    put(&dir.join(POLICY), &format!("tier: {}\n", tier.label()));
}

/// The project's policy at `dir`: it names `tier`, and turns the Solana switch on when `solana` says so.
fn policy(dir: &Path, tier: Tier, solana: bool) {
    let switch = if solana { "solana: on\n" } else { "" };
    put(
        &dir.join(POLICY),
        &format!("tier: {}\n{switch}", tier.label()),
    );
}

fn local(dir: &Path) -> PathBuf {
    dir.join(".claude/settings.local.json")
}

fn shared(dir: &Path) -> PathBuf {
    dir.join(".claude/settings.json")
}

fn text(file: &Path) -> String {
    std::fs::read_to_string(file).unwrap_or_default()
}

fn list(dir: &Path, path: &str) -> Vec<String> {
    json::parse(&text(&local(dir)))
        .ok()
        .and_then(|d| {
            d.at(path)
                .map(|v| v.strings().into_iter().map(str::to_string).collect())
        })
        .unwrap_or_default()
}

fn has(dir: &Path, path: &str, entry: &str) -> bool {
    list(dir, path).iter().any(|e| e == entry)
}

/// `dir`'s local settings after `change`, as JSON text.
fn changed_text(dir: &Path, change: impl FnOnce(&mut Value)) -> String {
    let mut doc: Value = serde_json::from_str(&text(&local(dir))).unwrap();
    change(&mut doc);
    serde_json::to_string_pretty(&doc).unwrap() + "\n"
}

fn push(doc: &mut Value, pointer: &str, entry: &str) {
    doc.pointer_mut(pointer)
        .and_then(Value::as_array_mut)
        .unwrap_or_else(|| panic!("{pointer}"))
        .push(j!(entry));
}

fn mode(path: &Path, bits: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(bits)).unwrap();
}

fn git(dir: &Path, args: &[&str]) {
    git_says(dir, args);
}

/// What git prints for `args` in `dir`.
fn git_says(dir: &Path, args: &[&str]) -> String {
    let out = std::process::Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
        .args(["-c", "commit.gpgsign=false"])
        .args(["-c", "protocol.file.allow=always"])
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// A repository with one commit.
fn repo(dir: &Path) {
    git(dir, &["init", "-q"]);
    put(&dir.join("app/x"), "x");
    git(dir, &["add", "."]);
    git(dir, &["commit", "-qm", "x"]);
}

/// A pack `id` whose `sandbox.list` is `body`.
fn pack(dir: &Path, id: &str, body: &str) {
    let records = body
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('['))
        .count();
    let sha = safe_ai_skill::audit::sha256_hex(body.as_bytes());
    let sha = sha.strip_prefix("sha256:").unwrap_or(&sha);
    let at = dir.join(domain::PACKS_DIR).join(id);
    put(&at.join("sandbox.list"), body);
    put(
        &at.join("MANIFEST"),
        &format!("format 1.0\npack {id} 1.0.0\nsandbox.list {records} sha256:{sha}\n"),
    );
}

fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

fn fifo(path: &Path) {
    let status = std::process::Command::new("mkfifo")
        .arg(path)
        .status()
        .unwrap();
    assert!(status.success());
}

// ---------------------------------------------------------------------------------------------
// Where the block goes, and which git directories it opens.
// ---------------------------------------------------------------------------------------------

#[test]
fn a_git_file_opens_only_a_directory_that_knows_the_project() {
    common::at_once(&ON, |tier| {
        for named in ["/", "elsewhere"] {
            let w = World::new("gitfile");
            let elsewhere = w.dir("elsewhere");
            let named = w.base.join(named);
            let p = w.managed("proj", tier);
            let before = text(&local(&p));
            put(&p.join(".git"), &format!("gitdir: {}\n", named.display()));
            w.session(&p).changed(&p.join(POLICY));
            w.session(&p).start();
            assert_eq!(text(&local(&p)), before, "{tier:?}: {}", named.display());

            // An unpacked folder brings such a file along to its first session.
            let first = w.dir("unpacked");
            kit(&first, tier);
            put(
                &first.join(".git"),
                &format!("gitdir: {}\n", named.display()),
            );
            w.session(&first).first(tier);
            assert!(has(&first, ALLOW_WRITE, "."), "{tier:?}");
            assert!(
                !has(&first, ALLOW_WRITE, &named.to_string_lossy()),
                "{tier:?}: {:?}",
                list(&first, ALLOW_WRITE)
            );
            assert_eq!(std::fs::read_dir(&elsewhere).unwrap().count(), 0);
        }
    });
}

#[test]
fn a_worktree_is_followed_only_to_the_repository_that_knows_it() {
    common::at_once(&ON, |tier| {
        let w = World::new("worktree");
        let main = w.dir("main");
        kit(&main, tier);
        repo(&main);
        git(&main, &["worktree", "add", "-q", "../wt"]);
        let wt = w.base.join("wt");
        w.session(&main).first(tier);
        w.session(&wt).start();
        let common = main.join(".git");
        assert!(
            has(&main, ALLOW_WRITE, &common.to_string_lossy()),
            "{tier:?}"
        );
        assert!(!local(&wt).exists(), "{tier:?}: the file is the main one's");

        // The block itself makes this file writable.
        put(&common.join("worktrees/wt/commondir"), "/\n");
        w.session(&wt).start();
        for dir in [&main, &wt] {
            assert!(!has(dir, ALLOW_WRITE, "/"), "{tier:?}");
        }

        // A link to a repository that has no such worktree does not reach that one's block.
        let other = w.dir("other");
        repo(&other);
        kit(&other, Tier::Relaxed);
        w.session(&other).first(Tier::Relaxed);
        let before = text(&local(&other));
        let p = w.dir("linked");
        kit(&p, Tier::High);
        put(
            &p.join(".git"),
            &format!("gitdir: {}\n", other.join(".git").display()),
        );
        w.session(&p).start();
        assert_eq!(text(&local(&other)), before, "{tier:?}");
    });
}

/// Checked live on Claude Code 2.1.330: which `settings.local.json` a session reads, by layout and
/// by where it starts.
#[test]
fn the_file_is_placed_where_claude_code_reads_it() {
    let w = World::new("layouts");
    let src = w.dir("src");
    repo(&src);
    let s = |p: &Path| p.to_string_lossy().into_owned();

    let bare = w.base.join("repo.git");
    git(&w.base, &["clone", "-q", "--bare", &s(&src), &s(&bare)]);
    let of_bare = w.base.join("of-bare");
    git(&bare, &["worktree", "add", "-q", &s(&of_bare)]);

    let hub = w.dir("hub");
    git(
        &w.base,
        &["clone", "-q", "--bare", &s(&src), &s(&hub.join(".git"))],
    );
    let of_hub = hub.join("main");
    git(&hub.join(".git"), &["worktree", "add", "-q", &s(&of_hub)]);

    let store = w.dir("store").join(".git");
    let separate = w.base.join("separate");
    git(
        &w.base,
        &[
            "clone",
            "-q",
            "--separate-git-dir",
            &s(&store),
            &s(&src),
            &s(&separate),
        ],
    );

    let outer = w.dir("outer");
    git(&outer, &["init", "-q"]);
    git(&outer, &["submodule", "add", "-q", &s(&src), "sub"]);
    let sub = outer.join("sub");

    git(&src, &["worktree", "add", "-q", "../linked"]);
    let linked = w.base.join("linked");

    for (name, start, want) in [
        ("plain repository", src.clone(), &src),
        ("its subdirectory", src.join("app"), &src),
        ("linked worktree", linked.clone(), &src),
        ("its subdirectory", linked.join("app"), &src),
        ("worktree of a bare .git", of_hub.clone(), &hub),
        ("its subdirectory", of_hub.join("app"), &hub),
        ("worktree of a bare repo.git", of_bare.clone(), &of_bare),
        (
            "its subdirectory",
            of_bare.join("app"),
            &of_bare.join("app"),
        ),
        ("separate git dir", separate.clone(), &separate),
        ("its subdirectory", separate.join("app"), &separate),
        ("submodule", sub.clone(), &sub),
        ("its subdirectory", sub.join("app"), &sub),
    ] {
        assert_eq!(
            target::locate(&start, Some(&w.home)).settings,
            local(want),
            "{name}: {}",
            start.display()
        );
    }

    // What a commit writes outside the checkout stays writable, where that directory says so.
    let on = |dir: &Path| {
        w.session(dir).env(sync::OPTION_ENV, "on").start();
    };
    on(&sub);
    assert!(
        has(&sub, ALLOW_WRITE, &s(&outer.join(".git/modules/sub"))),
        "{:?}",
        list(&sub, ALLOW_WRITE)
    );
    on(&of_bare);
    assert!(has(&of_bare, ALLOW_WRITE, &s(&bare)));
    let out = w.session(&separate).env(sync::OPTION_ENV, "on").start();
    assert!(message(&out).contains("ignores yourself"), "{out}");
    assert!(has(&separate, ALLOW_WRITE, "."));
    assert!(
        !has(&separate, ALLOW_WRITE, &s(&store)),
        "it points nowhere"
    );
}

#[test]
fn kit_projects_in_a_package_or_a_bare_repositorys_worktree_are_recognised() {
    common::at_once(&ON, |tier| {
        let w = World::new("kitplaces");
        let mono = w.dir("mono");
        repo(&mono);
        kit(&mono.join("app"), tier);
        let out = w.session(&mono.join("app")).first(tier);
        assert!(has(&mono, DENY_READ, "~/.ssh"), "{tier:?}: {out}");
        assert_eq!(w.enforced(&mono), tier.label());

        let hub = w.dir("hub");
        let bare = hub.join(".git").to_string_lossy().into_owned();
        git(
            &w.base,
            &["clone", "-q", "--bare", &mono.to_string_lossy(), &bare],
        );
        git(&hub.join(".git"), &["worktree", "add", "-q", "../main"]);
        let wt = hub.join("main");
        kit(&wt, tier);
        let out = w.session(&wt).first(tier);
        assert!(has(&hub, DENY_READ, "~/.ssh"), "{tier:?}: {out}");
    });
}

#[test]
fn a_pipe_in_the_way_never_hangs_a_hook() {
    let w = World::new("pipes");
    // A hook waiting on a pipe waits until a writer comes, so only a hang reaches a minute.
    let limit = Duration::from_secs(60);
    let quick = |pipe: &Path, run: &(dyn Fn() + Sync)| {
        let t = Instant::now();
        std::thread::scope(|s| {
            let h = s.spawn(run);
            while !h.is_finished() {
                if t.elapsed() > limit {
                    // A writer that comes and goes lets a waiting reader end, so the test does.
                    let mut opts = std::fs::OpenOptions::new();
                    let _ = opts.read(true).write(true).open(pipe);
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        assert!(t.elapsed() < limit, "{} hangs a hook", pipe.display());
    };
    let p = w.managed("proj", Tier::Relaxed);
    let before = text(&local(&p));
    fifo(&p.join(".git"));
    quick(&p.join(".git"), &|| {
        w.session(&p).start();
        w.session(&p).changed(&p.join(POLICY));
        w.session(&p).config("local_settings", &local(&p));
    });
    assert_eq!(text(&local(&p)), before);
    std::fs::remove_file(p.join(".git")).unwrap();
    fifo(&shared(&p));
    quick(&shared(&p), &|| {
        w.session(&p).start();
        w.session(&p).config("project_settings", &shared(&p));
    });
    std::fs::remove_file(shared(&p)).unwrap();
    for name in [".mcp.json", ".claude/settings.local.json"] {
        let other = w.managed(&format!("pipe-{}", name.len()), Tier::Relaxed);
        let pipe = other.join(name);
        let _ = std::fs::remove_file(&pipe);
        fifo(&pipe);
        quick(&pipe, &|| {
            w.session(&other).start();
        });
    }

    let main = w.dir("main");
    repo(&main);
    git(&main, &["worktree", "add", "-q", "../wt"]);
    let commondir = main.join(".git/worktrees/wt/commondir");
    std::fs::remove_file(&commondir).unwrap();
    fifo(&commondir);
    quick(&commondir, &|| {
        w.session(&w.base.join("wt")).start();
    });
}

// ---------------------------------------------------------------------------------------------
// The record: one per project, and never ahead of the file.
// ---------------------------------------------------------------------------------------------

#[test]
fn a_projects_packs_never_reach_another_projects_block() {
    common::at_once(&[Tier::Relaxed, Tier::High], |tier| {
        let w = World::new("bigpack");
        let good = w.managed("good", tier);
        let big = w.dir("big");
        kit(&big, tier);
        for n in 0..9 {
            // One record of backslashes, which JSON writes twice over, and once more in a record.
            let body = format!("[deny-read]\nrelaxed ~/{}\n", "\\".repeat(250 * 1024));
            pack(&big, &format!("p{n}"), &body);
        }
        let out = w.session(&big).first(tier);
        assert!(
            message(&out).contains("`p0`"),
            "{tier:?}: {}",
            &message(&out)[..400.min(message(&out).len())]
        );
        assert!(has(&big, DENY_READ, "~/.ssh"), "{tier:?}: the rest applies");
        assert!(
            std::fs::metadata(local(&big)).unwrap().len() < 200 * 1024,
            "{tier:?}"
        );

        let dropped = text(&local(&good)).replacen("        \"~/.ssh\",\n", "", 1);
        put(&local(&good), &dropped);
        w.session(&good).start();
        assert!(has(&good, DENY_READ, "~/.ssh"), "{tier:?}: put back");
        kit(&good, Tier::High);
        w.session(&good).changed(&good.join(POLICY));
        assert_eq!(w.enforced(&good), "high", "{tier:?}");
    });
}

#[test]
fn a_pack_may_not_flood_the_settings_file() {
    let w = World::new("manyrecords");
    let p = w.dir("proj");
    kit(&p, Tier::Relaxed);
    let many: String = (0..4000).map(|n| format!("relaxed ~/.x/{n}\n")).collect();
    pack(&p, "many", &format!("[deny-read]\n{many}"));
    pack(&p, "small", "[deny-read]\nrelaxed ~/.one-more\n");
    let out = w.session(&p).first(Tier::Relaxed);
    assert!(message(&out).contains("`many`"), "{out}");
    assert!(!has(&p, DENY_READ, "~/.x/1"));
    assert!(has(&p, DENY_READ, "~/.one-more"), "the others still apply");
}

/// Relaxed alone has what keeps daily commands going, and gives it up with the tier.
#[test]
fn what_relaxed_opens_goes_when_the_tier_goes_up() {
    const HOSTS: &str = "sandbox.network.allowedDomains";
    let w = World::new("daily");
    let p = w.dir("proj");
    put(
        &local(&p),
        r#"{"env":{"MINE":"1"},"sandbox":{"network":{"allowedDomains":["my.host"]}}}"#,
    );
    kit(&p, Tier::Relaxed);
    let s = w.session(&p);
    assert!(message(&s.first(Tier::Relaxed)).contains("turned on"));
    let opened = |what: &str| {
        let doc = settings(&text(&local(&p)));
        match what {
            "a host" => has(&p, HOSTS, "registry.npmjs.org") && has(&p, HOSTS, "pypi.org"),
            "a command" => has(&p, EXCLUDED, "docker *") && has(&p, EXCLUDED, "gh *"),
            "a command of the pack" => has(&p, EXCLUDED, "solana-verify *"),
            "node" => doc["env"]["NODE_USE_ENV_PROXY"] == "1",
            _ => doc["sandbox"]["enableWeakerNetworkIsolation"] == true,
        }
    };
    let is_open = |tier: Tier| {
        for what in ["a host", "a command", "a command of the pack"] {
            assert_eq!(opened(what), tier == Tier::Relaxed, "{what} at {tier:?}");
        }
        // It opens nothing, so it stays.
        assert!(opened("node"), "{tier:?}");
        let trust = tier == Tier::Relaxed && cfg!(target_os = "macos");
        assert_eq!(opened("the trust service"), trust, "{tier:?}");
        let doc = settings(&text(&local(&p)));
        assert_eq!(doc["env"]["MINE"], "1");
        assert!(has(&p, HOSTS, "my.host"));
        assert_eq!(w.cli(&p, &["check"])["status"], "ok", "{tier:?}");
    };
    is_open(Tier::Relaxed);
    // None of it is a switch that turns the sandbox down.
    let next = w.session(&p).id("two").start();
    assert!(!message(&next).contains("sandbox"), "{next}");
    for tier in [Tier::Medium, Tier::High] {
        kit(&p, tier);
        s.changed(&p.join(POLICY));
        assert_eq!(w.enforced(&p), tier.label());
        is_open(tier);
    }
}

/// A git dependency of cargo comes from there, and the template of a new project.
#[test]
fn github_is_open_at_relaxed_and_a_host_of_the_user_stays() {
    const HOSTS: &str = "sandbox.network.allowedDomains";
    const GITHUB: [&str; 6] = [
        "github.com",
        "api.github.com",
        "codeload.github.com",
        "raw.githubusercontent.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
    ];
    let w = World::new("github");
    for (name, mine) in [("plain", ""), ("own", "github.com")] {
        let p = w.dir(name);
        if !mine.is_empty() {
            let own = j!({"sandbox": {"network": {"allowedDomains": [mine]}}});
            put(&local(&p), &own.to_string());
        }
        kit(&p, Tier::Relaxed);
        let s = w.session(&p).id(name);
        assert!(
            message(&s.first(Tier::Relaxed)).contains("turned on"),
            "{name}"
        );
        for host in GITHUB {
            assert!(has(&p, HOSTS, host), "{name}: {host}");
        }
        for tier in [Tier::Medium, Tier::High] {
            kit(&p, tier);
            s.changed(&p.join(POLICY));
            for host in GITHUB {
                assert_eq!(
                    has(&p, HOSTS, host),
                    host == mine,
                    "{name}: {host} {tier:?}"
                );
            }
        }
    }
}

/// Without it no program on a Mac sees that a file has changed: a dev server goes on with the old page.
#[test]
fn the_file_watcher_is_open_at_every_tier_on_a_mac() {
    const SERVICES: &str = "sandbox.network.allowMachLookup";
    let w = World::new("watcher");
    let p = w.dir("proj");
    kit(&p, Tier::Relaxed);
    let s = w.session(&p);
    assert!(message(&s.first(Tier::Relaxed)).contains("turned on"));
    let want: &[&str] = match cfg!(target_os = "macos") {
        true => &["com.apple.FSEvents"],
        false => &[],
    };
    for tier in [Tier::Relaxed, Tier::Medium, Tier::High] {
        kit(&p, tier);
        s.changed(&p.join(POLICY));
        assert_eq!(w.enforced(&p), tier.label());
        assert_eq!(list(&p, SERVICES), want, "{tier:?}");
        assert_eq!(w.cli(&p, &["check"])["status"], "ok", "{tier:?}");
    }
    // Taken out by hand it comes back, like the rest of the block.
    let without = changed_text(&p, |doc| {
        let network = doc["sandbox"]["network"].as_object_mut().unwrap();
        network.remove("allowMachLookup");
    });
    put(&local(&p), &without);
    w.session(&p).id("next").start();
    assert_eq!(list(&p, SERVICES), want);
}

/// A `PATH` with what the sandbox needs and stand-ins for `tools`, and nothing of the test machine's.
fn path_with(w: &World, tools: &[&str]) -> String {
    let dir = w.dir("tools");
    for tool in tools {
        put(&dir.join(tool), "");
    }
    format!("{}:{}", w.base.join("bin").display(), dir.display())
}

/// Claude Code's sandbox doesn't let a tool make the folder it needs, so the first `go get` of a new home would fail.
#[test]
fn a_start_makes_the_folders_that_installed_tools_need() {
    common::at_once(&ON, |tier| {
        let w = World::new(&format!("dirs-{}", tier.label()));
        let path = path_with(&w, &["go", "bun"]);
        let p = w.dir("p");
        kit(&p, tier);
        let first = w.session(&p).env("PATH", &path).first(tier);
        assert_eq!(w.enforced(&p), tier.label());
        for folder in ["go/pkg", ".bun/install/cache"] {
            assert!(w.home.join(folder).is_dir(), "{folder} at {tier:?}");
        }
        for other in [".yarn", ".cargo", ".npm", "Library", ".local"] {
            assert!(!w.home.join(other).exists(), "{other} at {tier:?}");
        }
        assert!(!first.to_string().contains("go/pkg"), "{first}");

        // A new home with the block as it is: a container that was built again.
        let start = || {
            let s = w.session(&p).id("later").env("PATH", &path);
            message(&s.source("resume")).to_string()
        };
        let (usual, settings) = (start(), text(&local(&p)));
        std::fs::remove_dir_all(w.home.join("go")).unwrap();
        assert_eq!(start(), usual, "{tier:?}");
        assert!(w.home.join("go/pkg").is_dir(), "{tier:?}");
        assert_eq!(text(&local(&p)), settings, "{tier:?}");
        // Nor where a variable keeps the folder elsewhere.
        std::fs::remove_dir_all(w.home.join("go")).unwrap();
        let elsewhere = w.dir("gopath");
        let s = w.session(&p).id("later").env("PATH", &path);
        s.env("GOPATH", &elsewhere.to_string_lossy())
            .source("resume");
        assert!(!w.home.join("go").exists(), "{tier:?}");
    });
}

#[test]
fn every_change_of_the_block_makes_them_and_nothing_else_does() {
    let w = World::new("dirs-ways");
    let path = path_with(&w, &["go"]);
    let p = w.dir("p");
    let go = w.home.join("go");
    let s = w.session(&p).env("PATH", &path);
    let cli = |args: &[&str]| {
        let all = [&["firewall"], args].concat();
        let run = w.invocation(&all, &p).cwd(&p).env("PATH", &path).run();
        run.json()
    };
    let made = |what: &str| {
        assert!(go.join("pkg").is_dir(), "{what}");
        std::fs::remove_dir_all(&go).unwrap();
    };

    let first = w.dir("first");
    w.session(&first).env("PATH", &path).start();
    made("the first session");

    // With the option at `off` the session start writes no block.
    w.session(&p)
        .env("PATH", &path)
        .env(sync::OPTION_ENV, "off")
        .start();
    cli(&["show"]);
    cli(&["check"]);
    cli(&["apply", "relaxed", "--project", "--dry-run"]);
    assert!(!go.exists(), "there is no block");

    assert_eq!(cli(&["apply", "relaxed", "--project"])["status"], "applied");
    made("apply");
    assert_eq!(
        cli(&["apply", "relaxed", "--project"])["status"],
        "unchanged"
    );
    made("apply again");

    kit(&p, Tier::High);
    s.changed(&p.join(POLICY));
    assert_eq!(w.enforced(&p), "high");
    made("a raise in the running session");

    let confirmed = |to: &str| {
        assert_eq!(cli(&["apply", to, "--project"])["status"], "pending");
        assert!(!go.exists(), "{to} is only asked for");
        let shown = code(message(&s.prompt("next"))).expect("a code");
        s.prompt(&format!("safe-ai-skill confirm {shown}"));
        assert_eq!(w.enforced(&p), to);
    };
    confirmed("relaxed");
    made("a confirmed lowering");

    confirmed("off");
    s.start();
    assert!(!go.exists(), "the block was taken back");
}

/// `~` in the settings is `HOME` for Claude Code and for what it runs.
#[test]
fn no_folder_is_made_below_a_home_that_is_no_absolute_path() {
    let w = World::new("dirs-home");
    let path = path_with(&w, &["go"]);
    let p = w.dir("p");
    kit(&p, Tier::Relaxed);
    std::fs::create_dir(p.join("x")).unwrap();
    for home in ["x", ""] {
        let s = w.session(&p).env("PATH", &path).env("HOME", home);
        s.first(Tier::Relaxed);
        assert_eq!(w.enforced(&p), "relaxed");
        assert!(!p.join("x/go").exists() && !p.join("go").exists());
    }
    assert!(!w.home.join("go").exists());
}

/// On Linux the sandbox holds the place of a protected name that the project lacks. Git passes over it when a folder
/// holds it, in the session's folder and at the project's root.
#[test]
fn on_linux_folders_hold_the_places_of_protected_names() {
    let w = World::new("places");
    let p = w.managed("p", Tier::Relaxed);
    let at_root = p.join(".mcp.json/empty/folder").display().to_string();
    for entry in [
        "./.bashrc/empty/folder",
        "./.mcp.json/empty/folder",
        &at_root,
    ] {
        let linux = cfg!(target_os = "linux");
        assert_eq!(has(&p, DENY_WRITE, entry), linux, "{entry}");
    }
    let of_settings =
        |e: &String| e.contains("settings.json/") || e.contains("settings.local.json/");
    assert!(!list(&p, DENY_WRITE).iter().any(of_settings));
}

/// Up to rule set 2 the block had the whole of cargo's folder, which keeps cargo from starting on Linux, and the folders
/// with the programs that avm and Solana's installer put on the `PATH`.
#[test]
fn an_older_block_lets_go_of_what_is_no_longer_open() {
    fn older(list: &mut Vec<String>) {
        list.retain(|e| !e.starts_with("~/.cargo"));
        list.extend(["~/.cargo", "~/.avm", "~/.local/share/solana"].map(String::from));
    }
    for with_record in [true, false] {
        let w = World::new("cargo");
        let p = w.managed("p", Tier::Relaxed);
        let mut writes = list(&p, ALLOW_WRITE);
        older(&mut writes);
        let text = changed_text(&p, |v| {
            v["sandbox"]["filesystem"]["allowWrite"] = j!(writes)
        });
        put(&local(&p), &text);
        if with_record {
            w.edit_records(|r| {
                r.rule_set_version = 2;
                r.sha256 = String::new();
                older(r.rule_ids.get_mut(ALLOW_WRITE).unwrap());
            });
        } else {
            std::fs::remove_dir_all(&w.data).unwrap();
            std::fs::create_dir(&w.data).unwrap();
        }
        w.session(&p).id("later").start();
        let mac = cfg!(target_os = "macos");
        assert_eq!(has(&p, ALLOW_WRITE, "~/.cargo"), mac, "{with_record}");
        for part in ["~/.cargo/registry", "~/.cargo/git"] {
            assert_eq!(has(&p, ALLOW_WRITE, part), !mac, "{part}, {with_record}");
        }
        for path in ["~/.avm", "~/.local/share/solana"] {
            assert!(!has(&p, ALLOW_WRITE, path), "{path}, {with_record}");
        }
        assert!(has(&p, DENY_WRITE, "~/.avm/bin"), "{with_record}");
    }
}

#[test]
fn the_user_can_close_again_what_relaxed_opens() {
    let w = World::new("closeagain");
    let p = w.managed("proj", Tier::Relaxed);
    let closed = changed_text(&p, |doc| {
        doc["env"]["NODE_USE_ENV_PROXY"] = j!("0");
        doc["sandbox"]["enableWeakerNetworkIsolation"] = j!(false);
    });
    put(&local(&p), &closed);
    for id in ["two", "three"] {
        let start = w.session(&p).id(id).start();
        assert!(!message(&start).contains("sandbox"), "{start}");
        assert_eq!(settings(&text(&local(&p))), settings(&closed), "{id}");
    }
    assert_eq!(w.cli(&p, &["check"])["status"], "ok");
}

#[test]
fn a_lowering_that_could_not_be_written_is_still_to_do() {
    for (from, to) in [
        (Tier::High, Tier::Medium),
        (Tier::High, Tier::Relaxed),
        (Tier::Medium, Tier::Relaxed),
    ] {
        let w = World::new("cannotwrite");
        let p = w.managed("proj", from);
        let before = text(&local(&p));
        kit(&p, to);
        let s = w.session(&p);
        s.changed(&p.join(POLICY));
        let shown = code(message(&s.prompt("next"))).expect("a code");
        mode(&p.join(".claude"), 0o555);
        let out = s.prompt(&format!("safe-ai-skill confirm {shown}"));
        mode(&p.join(".claude"), 0o755);
        assert_eq!(text(&local(&p)), before, "{from:?}: {out}");
        assert_eq!(w.enforced(&p), from.label(), "the record follows the file");
        assert_eq!(w.cli(&p, &["check"])["status"], "drift");

        // The next session asks again, and then it works.
        let s = w.session(&p).id("two");
        let out = s.start();
        let shown = code(message(&out)).unwrap_or_else(|| panic!("no new code: {out}"));
        s.prompt(&format!("safe-ai-skill confirm {shown}"));
        assert_eq!(w.enforced(&p), to.label());
        let fresh = w.managed("fresh", to);
        let masked =
            |dir: &Path| settings(&text(&local(dir)).replace(&*dir.to_string_lossy(), "<root>"));
        assert_eq!(masked(&p), masked(&fresh), "{from:?} to {to:?}");
    }
}

/// A hook killed between its two steps: the record names the new tier and owns both blocks, and the
/// file holds the old one, or already the new one.
#[test]
fn an_interrupted_change_of_the_block_is_finished() {
    for (from, to) in [
        (Tier::High, Tier::Relaxed),
        (Tier::Medium, Tier::Off),
        (Tier::Relaxed, Tier::High),
    ] {
        for file_is_new in [false, true] {
            let w = World::new("interrupted");
            let p = w.managed("proj", from);
            let old_text = text(&local(&p));
            let old = w.record();
            if to < from {
                w.user_lowers(&p, to);
            } else {
                w.cli(&p, &["apply", to.label(), "--project"]);
            }
            let new_text = text(&local(&p));
            w.edit_records(|r| {
                for (path, entries) in &old.rule_ids {
                    r.rule_ids
                        .entry(path.clone())
                        .or_default()
                        .extend(entries.clone());
                }
                r.scalars.extend(old.scalars.clone());
                r.sha256 = String::new();
            });
            if !file_is_new {
                put(&local(&p), &old_text);
            }
            let what = format!("{from:?} to {to:?}, new file: {file_is_new}");
            assert_eq!(w.cli(&p, &["check"])["status"], "drift", "{what}");
            w.session(&p).start();
            assert_eq!(text(&local(&p)), new_text, "{what}");
            assert_eq!(w.cli(&p, &["check"])["status"], "ok", "{what}");
        }
    }
}

#[test]
fn a_first_write_that_failed_leaves_the_project_unmanaged() {
    common::at_once(&ON, |tier| {
        let w = World::new("firstfails");
        let p = w.dir("proj");
        kit(&p, tier);
        mode(&p.join(".claude"), 0o555);
        let out = w.session(&p).first(tier);
        mode(&p.join(".claude"), 0o755);
        assert!(message(&out).contains("cannot write"), "{tier:?}: {out}");
        assert_eq!(w.enforced(&p), "none", "{tier:?}");
        let off = r#"{"sandbox":{"enabled":false}}"#;
        assert_eq!(w.session(&p).write(&local(&p), off), "none", "{tier:?}");
        // The user's `off` then means off.
        w.session(&p).env(sync::OPTION_ENV, "off").start();
        assert!(!local(&p).exists(), "{tier:?}");
        w.session(&p).first(tier);
        assert_eq!(
            w.enforced(&p),
            tier.label(),
            "and without it, it is tried again"
        );
    });
}

#[test]
fn taking_over_a_block_keeps_its_tier_and_the_users_own_rules() {
    common::at_once(&ON, |tier| {
        let w = World::new("takeover");
        let p = w.managed("proj", tier);
        let pristine = text(&local(&p));
        // Some rules of the tiers above, added by hand, and one of their own.
        let mine: &[&str] = match tier {
            Tier::Relaxed => &["~/.claude/history.jsonl", "~/x"],
            _ => &["~/x"],
        };
        let with_mine = changed_text(&p, |d| {
            for entry in mine {
                push(d, "/sandbox/filesystem/denyRead", entry);
            }
            if tier != Tier::High {
                d["sandbox"]["failIfUnavailable"] = j!(true);
            }
        });
        put(&local(&p), &with_mine);
        // The plugin is installed anew: its data dir is gone.
        std::fs::remove_dir_all(&w.data).unwrap();
        std::fs::create_dir_all(&w.data).unwrap();
        w.session(&p).start();
        assert_eq!(w.enforced(&p), tier.label(), "{tier:?}");
        for entry in mine {
            assert!(has(&p, DENY_READ, entry), "{tier:?}: {entry}");
        }
        assert_eq!(
            has(&p, DENY_READ, "~/.claude/projects/**/*.jsonl"),
            tier >= Tier::Medium,
            "{tier:?}"
        );
        assert!(text(&local(&p)).contains("\"failIfUnavailable\": true"));
        // What was taken over goes when the user takes it back, and only that.
        w.user_lowers(&p, Tier::Off);
        assert_eq!(list(&p, DENY_READ), mine, "{tier:?}");
        assert!(list(&p, ALLOW_WRITE).is_empty(), "{tier:?}");
        assert!(pristine.contains("~/.ssh"));
    });
}

#[test]
fn a_block_is_taken_over_only_where_the_user_wants_one() {
    common::at_once(&ON, |tier| {
        let w = World::new("lookalike");
        let donor = w.managed("donor", tier);
        // A repository without the kit that ships such a file.
        let p = w.dir("proj-off");
        put(&local(&p), &text(&local(&donor)));
        let before = text(&local(&p));
        w.session(&p).env(sync::OPTION_ENV, "off").start();
        assert_eq!(text(&local(&p)), before, "{tier:?}");
        assert_eq!(w.enforced(&p), "none", "{tier:?}");
        for option in ["ask", "on"] {
            let p = w.dir(&format!("proj-{option}"));
            put(&local(&p), &text(&local(&donor)));
            w.session(&p).env(sync::OPTION_ENV, option).start();
            assert_eq!(w.enforced(&p), tier.label(), "{tier:?}/{option}");
        }
    });
}

#[test]
fn a_new_project_in_an_old_ones_place_starts_afresh() {
    common::at_once(&ON, |tier| {
        let w = World::new("reused");
        let p = w.managed("proj", tier);
        std::fs::remove_dir_all(&p).unwrap();
        std::fs::create_dir_all(&p).unwrap();
        w.session(&p).env(sync::OPTION_ENV, "off").start();
        assert!(!local(&p).exists(), "{tier:?}: nothing is owed to it");

        // A lower tier confirmed for the old project says nothing about the new one.
        let p = w.managed("second", Tier::High);
        w.user_lowers(&p, Tier::Off);
        std::fs::remove_dir_all(&p).unwrap();
        kit(&p, tier);
        // The user's own tier for the path is another matter: it is theirs, and stays.
        w.session(&p).first(tier);
        assert!(has(&p, DENY_READ, "~/.ssh"), "{tier:?}");
    });
}

#[test]
fn a_copied_project_lets_go_of_the_original() {
    common::at_once(&ON, |tier| {
        let w = World::new("copied");
        let p = w.dir("proj");
        repo(&p);
        kit(&p, tier);
        w.session(&p).first(tier);
        let theirs = [p.clone(), p.join(".git")].map(|d| d.to_string_lossy().into_owned());
        for t in &theirs {
            assert!(has(&p, ALLOW_WRITE, t));
        }
        let copy = w.base.join("copy");
        copy_tree(&p, &copy);
        w.session(&copy).start();
        for path in [ALLOW_WRITE, ALLOW_READ] {
            for t in &theirs {
                assert!(!has(&copy, path, t), "{tier:?}: {path} {t}");
            }
        }
        assert!(has(&copy, ALLOW_WRITE, &copy.to_string_lossy()));
        assert!(!text(&local(&copy)).contains(&theirs[0]), "{tier:?}");
        assert!(
            has(&p, ALLOW_WRITE, &theirs[0]),
            "the original is as it was"
        );
    });
}

#[test]
fn a_newer_engines_block_is_left_alone() {
    common::at_once(&ON, |tier| {
        let w = World::new("newer");
        let p = w.managed("proj", tier);
        let newer = changed_text(&p, |d| push(d, "/sandbox/filesystem/denyRead", "~/.new"));
        put(&local(&p), &newer);
        w.edit_records(|r| {
            r.rule_set_version = 99;
            r.sha256 = "0".repeat(64);
            r.rule_ids.get_mut(DENY_READ).unwrap().push("~/.new".into());
        });
        for source in ["compact", "startup"] {
            let out = w.session(&p).source(source);
            assert_eq!(text(&local(&p)), newer, "{tier:?}/{source}: {out}");
        }
        assert_eq!(w.cli(&p, &["check"])["status"], "ok", "{tier:?}");
    });
}

#[test]
fn the_exclude_line_is_tried_until_it_is_there() {
    let w = World::new("exclude");
    let p = w.dir("proj");
    repo(&p);
    kit(&p, Tier::Relaxed);
    let info = p.join(".git/info");
    std::fs::create_dir_all(&info).unwrap();
    let _ = std::fs::remove_file(info.join("exclude"));
    mode(&info, 0o555);
    w.session(&p).first(Tier::Relaxed);
    mode(&info, 0o755);
    assert!(local(&p).exists() && !info.join("exclude").exists());
    w.session(&p).start();
    assert!(text(&info.join("exclude")).contains("/.claude/settings.local.json"));
    // Once it was there, taking it out is the user's choice.
    put(&info.join("exclude"), "");
    w.session(&p).start();
    assert_eq!(text(&info.join("exclude")), "");
}

#[test]
fn line_endings_and_a_byte_order_mark_are_kept() {
    let w = World::new("bytes");
    let p = w.dir("proj");
    kit(&p, Tier::Medium);
    put(
        &local(&p),
        "\u{feff}{\r\n  \"model\": \"opus\",\r\n  \"theme\": \"dark\"\r\n}\r\n",
    );
    w.session(&p).start();
    let after = text(&local(&p));
    assert!(after.starts_with("\u{feff}{\r\n  \"model\""), "{after}");
    assert!(after.contains("\"sandbox\""));
    assert!(!after.replace("\r\n", "").contains('\n'), "one line ending");
    assert_eq!(w.cli(&p, &["check"])["status"], "ok");
    // Where they differ, the one most lines have.
    for (mixed, crlf) in [
        (
            "{\r\n  \"model\": \"opus\",\r\n  \"theme\": \"dark\"\n}\r\n",
            true,
        ),
        (
            "{\n  \"model\": \"opus\",\r\n  \"theme\": \"dark\"\n}\n",
            false,
        ),
    ] {
        let p = w.dir(&format!("mixed-{crlf}"));
        kit(&p, Tier::Medium);
        put(&local(&p), mixed);
        w.session(&p).start();
        let after = text(&local(&p));
        assert!(after.contains("\"sandbox\""), "{after}");
        let bare = after.replace("\r\n", "").contains('\n');
        assert_eq!((after.contains("\r\n"), bare), (crlf, !crlf), "{after:?}");
    }
}

#[test]
fn hooks_at_the_same_time_make_one_block_and_one_request() {
    let w = World::new("parallel");
    let projects: Vec<PathBuf> = (0..4)
        .map(|n| {
            let dir = w.dir(&format!("proj{n}"));
            kit(&dir, Tier::High);
            dir
        })
        .collect();
    std::thread::scope(|s| {
        for p in &projects {
            for id in ["a", "b", "c"] {
                let w = &w;
                s.spawn(move || w.session(p).id(id).start());
            }
        }
    });
    for p in &projects {
        assert_eq!(w.cli(p, &["check"])["status"], "ok", "{}", p.display());
    }
    let p = &projects[0];
    kit(p, Tier::Relaxed);
    std::thread::scope(|s| {
        for _ in 0..4 {
            let w = &w;
            s.spawn(move || w.session(p).changed(&p.join(POLICY)));
        }
    });
    let shown = w.session(p).prompt("next");
    assert_eq!(codes(message(&shown)).len(), 1, "{shown}");
}

// The block names folders of the user's: as a change of a file in the repository it would be
// committed with the next `git add -A`.
#[test]
fn a_settings_file_git_tracks_is_written_only_when_the_user_says_so() {
    common::at_once(&ON, |tier| {
        for (option, below) in [("ask", false), ("ask", true), ("on", false)] {
            let w = World::new("tracked");
            let root = w.dir("repo");
            repo(&root);
            kit(&root, tier);
            put(&local(&root), "{}\n");
            git(&root, &["add", "-f", ".claude/settings.local.json"]);
            let dir = if below {
                root.join("app")
            } else {
                root.clone()
            };
            std::fs::create_dir_all(&dir).unwrap();
            let start = || w.session(&dir).env(sync::OPTION_ENV, option).start();
            let what = format!("{tier:?}, {option}, below: {below}");
            let out = start();
            assert_eq!(text(&local(&root)), "{}\n", "{what}");
            assert!(message(&out).contains("git rm --cached"), "{what}: {out}");
            assert_eq!(w.enforced(&dir), "none", "{what}");
            let out = start();
            assert!(!message(&out).contains("git rm"), "{what}: once: {out}");

            // The command writes it and says what that means.
            let v = w.cli(&dir, &["apply", "--dry-run"]);
            assert!(v["warnings"].to_string().contains("git tracks"), "{v}");
            // Untracked, it is the user's own file again, and stays out of their commits.
            git(
                &root,
                &["rm", "-q", "--cached", ".claude/settings.local.json"],
            );
            let v = w.cli(&dir, &["apply", "--dry-run"]);
            assert!(!v["warnings"].to_string().contains("git tracks"), "{v}");
            start();
            assert_eq!(w.enforced(&dir), tier.label(), "{what}");
            git(&root, &["add", "-A"]);
            let staged = git_says(&root, &["diff", "--cached", "--name-only"]);
            assert!(!staged.contains("settings.local.json"), "{what}: {staged}");
        }
        // One the user had written before is kept up, tracked or not.
        let w = World::new("trackedlater");
        let p = w.dir("repo");
        repo(&p);
        kit(&p, tier);
        w.session(&p).first(tier);
        git(&p, &["add", "-f", ".claude/settings.local.json"]);
        put(&local(&p), "{}");
        w.session(&p).start();
        assert!(has(&p, DENY_READ, "~/.ssh"), "{tier:?}");
        // Nor in a project without the kit, where the user wants the sandbox everywhere: a block in a
        // file git tracks gets in the way of their stash and rebase.
        let w = World::new("trackedon");
        let p = w.dir("repo");
        repo(&p);
        put(&local(&p), "{}\n");
        git(&p, &["add", "-f", ".claude/settings.local.json"]);
        let start = |id: &str| w.session(&p).id(id).env(sync::OPTION_ENV, "on").start();
        let out = start("one");
        assert_eq!(text(&local(&p)), "{}\n", "{tier:?}");
        assert!(message(&out).contains("git rm --cached"), "{tier:?}: {out}");
        assert!(!message(&start("two")).contains("git"), "{tier:?}: once");
    });
}

#[cfg(unix)]
#[test]
fn an_exclude_file_that_cannot_take_a_line_is_mentioned_once() {
    let line = "/.claude/settings.local.json";
    // A list in the user's own encoding takes one.
    let w = World::new("latin1");
    let p = w.dir("proj");
    repo(&p);
    let exclude = p.join(".git/info/exclude");
    std::fs::create_dir_all(exclude.parent().unwrap()).unwrap();
    std::fs::write(&exclude, b"# caf\xe9\n*.log").unwrap();
    kit(&p, Tier::Relaxed);
    let out = w.session(&p).first(Tier::Relaxed);
    assert!(!message(&out).contains("exclude"), "{out}");
    let now = std::fs::read(&exclude).unwrap();
    assert!(now.starts_with(b"# caf\xe9\n*.log\n"));
    assert!(now.ends_with(format!("{line}\n").as_bytes()));
    // One that is a link is another file's, for other repositories too.
    let w = World::new("exlink");
    let p = w.dir("proj");
    repo(&p);
    let exclude = p.join(".git/info/exclude");
    put(&w.base.join("ignored-everywhere"), "*.log\n");
    let _ = std::fs::remove_file(&exclude);
    std::fs::create_dir_all(exclude.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(w.base.join("ignored-everywhere"), &exclude).unwrap();
    kit(&p, Tier::Relaxed);
    let out = w.session(&p).first(Tier::Relaxed);
    assert!(message(&out).contains("turned on"), "{out}");
    assert!(message(&out).contains(line), "{out}");
    for id in ["two", "three"] {
        let out = w.session(&p).id(id).start();
        assert!(!message(&out).contains("exclude"), "{id}: {out}");
    }
    assert_eq!(text(&w.base.join("ignored-everywhere")), "*.log\n");
}

// The block is read by every session in the repository, so the settings beside it count, and those of
// the folder this one started in, which are the ones it reads. A worktree's block is the main
// checkout's.
#[test]
fn a_sandbox_turned_off_for_the_repository_or_one_package_is_not_turned_on() {
    let off = r#"{"sandbox":{"enabled":false}}"#;
    for (dir, from, text) in [
        ("repo", "repo/app", off.to_string()),
        ("repo/app", "repo/app", off.to_string()),
        ("repo", "repo", off.to_string()),
        ("repo", "repo", format!("\u{feff}{off}")),
        ("repo", "wt", off.to_string()),
    ] {
        let w = World::new("offhere");
        let root = w.dir("repo");
        repo(&root);
        if from == "wt" {
            git(&root, &["worktree", "add", "-q", "../wt"]);
        }
        kit(&root, Tier::Medium);
        put(&shared(&w.dir(dir)), &text);
        let s = w.session(&w.dir(from));
        let out = s.start();
        assert!(!local(&root).exists(), "{dir} from {from}");
        assert!(
            message(&out).contains("/sandbox"),
            "{dir} from {from}: {out}"
        );
        // Another package's settings are its own.
        if dir == "repo/app" {
            w.session(&w.dir("repo/lib")).id("lib").start();
            assert_eq!(w.enforced(&root), "medium");
        }
    }
}

#[test]
fn a_read_only_settings_file_is_left_as_it_is() {
    common::at_once(&ON, |tier| {
        let w = World::new("readonly");
        let p = w.dir("proj");
        kit(&p, tier);
        put(&local(&p), r#"{"model":"opus"}"#);
        mode(&local(&p), 0o444);
        let out = w.session(&p).first(tier);
        assert!(message(&out).contains("is read-only"), "{tier:?}: {out}");
        let v = w.cli(&p, &["apply"]);
        assert!(v["error"].to_string().contains("is read-only"), "{v}");
        assert_eq!(text(&local(&p)), r#"{"model":"opus"}"#, "{tier:?}");
        assert_eq!(w.enforced(&p), "none", "{tier:?}");
        mode(&local(&p), 0o644);
        w.session(&p).first(tier);
        assert_eq!(w.enforced(&p), tier.label());
        assert!(text(&local(&p)).contains("opus"), "{tier:?}");
    });
}

/// `SANDBOX_RUNTIME` is in the environment of what Claude Code's sandbox runs.
#[test]
fn a_command_the_sandbox_keeps_from_the_state_says_to_run_it_outside() {
    let w = World::new("inside");
    let p = w.managed("proj", Tier::Relaxed);
    for args in [
        &["allow", "--scope", "deploy", "--for", "30m"][..],
        &["tier", "medium"],
        &["revoke"],
        &["firewall", "apply"],
    ] {
        for (sandboxed, says) in [("1", true), ("", false)] {
            mode(&w.data, 0o555);
            let locks = std::fs::read_dir(&w.data).unwrap().flatten();
            let locks: Vec<PathBuf> = locks
                .map(|e| e.path())
                .filter(|f| f.extension().is_some_and(|e| e == "lock"))
                .collect();
            locks.iter().for_each(|f| mode(f, 0o444));
            let mut inv = w.invocation(args, &p).cwd(&p);
            if !sandboxed.is_empty() {
                inv = inv.env("SANDBOX_RUNTIME", sandboxed);
            }
            let run = inv.run();
            mode(&w.data, 0o755);
            locks.iter().for_each(|f| mode(f, 0o600));
            assert_eq!(run.code, Some(1), "{args:?}: {}", run.stdout);
            let outside = run.stdout.contains("outside the sandbox");
            assert_eq!(outside, says, "{args:?}: {}", run.stdout);
        }
    }
    // At High it keeps them from reading the state too, and all of it would seem forged.
    let key = w.data.join("key");
    for args in [
        &["tier"][..],
        &["status"],
        &["session"],
        &["firewall", "check"],
        &["doctor"],
    ] {
        mode(&key, 0o000);
        let inv = w.invocation(args, &p).cwd(&p);
        let run = inv.env("SANDBOX_RUNTIME", "1").run();
        mode(&key, 0o600);
        assert!(
            run.stdout.contains("outside the sandbox"),
            "{args:?}: {}",
            run.stdout
        );
        assert!(!run.stdout.contains("deleted"), "{args:?}: {}", run.stdout);
    }
}

#[test]
fn a_session_key_that_could_not_be_made_is_an_error() {
    let w = World::new("sessionkey");
    let p = w.dir("proj");
    put(&w.data.join("session"), "in the way");
    let run = w
        .invocation(&["session", "init", "--cap", "1"], &p)
        .cwd(&p)
        .run();
    assert_eq!(run.code, Some(1), "{}", run.stdout);
    assert_eq!(run.json()["status"], "error", "{}", run.stdout);
}

#[test]
fn doctor_knows_a_sandbox_that_is_kept_up() {
    common::at_once(&ON, |tier| {
        let w = World::new("doctor");
        let root = w.dir("repo");
        repo(&root);
        kit(&root, tier);
        let app = root.join("app");
        std::fs::create_dir_all(&app).unwrap();
        let doctor = |dir: &Path| w.invocation(&["doctor"], dir).cwd(dir).run().stdout;
        assert!(doctor(&app).contains("sandbox: not enabled"), "{tier:?}");
        assert!(doctor(&app).contains("recommended globs missing"));
        w.session(&app).first(tier);
        let kept = format!("kept up by safe-ai-skill at tier {}", tier.label());
        let of_the_block = |dir: &Path, says: &str| {
            let report = doctor(dir);
            let line = report.lines().find(|l| l.contains(&kept));
            assert!(line.is_some_and(|l| l.contains(says)), "{tier:?}: {report}");
            assert!(!report.contains("missing:"), "{tier:?}: {report}");
            assert!(!report.contains("merge into"), "{tier:?}: {report}");
        };
        of_the_block(&root, "firewall show");
        of_the_block(&app, "firewall show");
        // Not one Claude Code doesn't read, or that has settings missing.
        let whole = text(&local(&root));
        put(&local(&root), &with(&root, "/verbose", &j!("yes")));
        of_the_block(&app, "Claude Code ignores all of it");
        put(&local(&root), r#"{"sandbox":{"enabled":true}}"#);
        of_the_block(&app, "missing from");
        put(&local(&root), &whole);
        // One turned on by hand has no such rules.
        let plain = w.dir("plain");
        put(&shared(&plain), r#"{"sandbox":{"enabled":true}}"#);
        assert!(doctor(&plain).contains("recommended globs missing"));
    });
}

// ---------------------------------------------------------------------------------------------
// Which tier, and what is said about it.
// ---------------------------------------------------------------------------------------------

/// The way down that the first message names needs no code. `apply off` takes the block back and leaves the plugin's own
/// checks at their tier, so only a request that sets the user's tier for all projects says that.
#[test]
fn the_way_down_is_for_this_project_and_a_wider_request_says_so() {
    for (tier, args) in ON.into_iter().flat_map(|t| {
        [
            (t, &["apply", "off", "--project"][..]),
            (t, &["apply", "off"]),
        ]
    }) {
        let w = World::new("advice");
        let p = w.dir("proj");
        kit(&p, tier);
        let out = w.session(&p).first(tier);
        assert!(
            message(&out).contains("No Sandbox in /sandbox"),
            "{tier:?}: {out}"
        );
        if tier > Tier::Relaxed {
            w.cli(&p, &["apply", "relaxed"]);
            let shown = w.session(&p).prompt("next");
            assert!(message(&shown).contains("all projects"), "{shown}");
        }
        w.cli(&p, args);
        let s = w.session(&p);
        let shown = s.prompt("next");
        assert!(
            message(&shown).contains("this project"),
            "{args:?}: {shown}"
        );
        assert!(
            !message(&shown).contains("all projects"),
            "{args:?}: {shown}"
        );
        let line = format!("safe-ai-skill confirm {}", code(message(&shown)).unwrap());
        let done = s.prompt(&line);
        assert!(
            message(&done).contains("own checks keep their tier"),
            "{done}"
        );
        assert!(!message(&done).contains("all projects"), "{done}");
        let v = w.cli(&p, &["check"]);
        let tiers = (v["declared"].as_str(), v["enforced"].as_str());
        assert_eq!(tiers, (Some(tier.label()), Some("off")), "{v}");
        assert_eq!(v["status"], "ok", "{v}");
        // It stays off, and nothing more is said of it.
        let next = w.session(&p).start();
        assert_eq!(w.enforced(&p), "off", "{tier:?}");
        assert!(!message(&next).contains("hard boundary"), "{next}");
    }
}

/// What still keeps the sandbox on after the block is gone is named, and so is what a running session keeps.
#[test]
fn taking_the_block_back_names_what_stays() {
    for (tier, kits_own) in [(Tier::Relaxed, true), (Tier::High, false)] {
        let w = World::new("stays");
        let p = w.dir("proj");
        kit(&p, tier);
        if kits_own {
            put(
                &p.join(".claude/settings.json"),
                r#"{"sandbox":{"enabled":true}}"#,
            );
        }
        w.session(&p).start();
        w.cli(&p, &["apply", "off", "--project"]);
        let s = w.session(&p);
        let shown = s.prompt("next");
        let line = format!("safe-ai-skill confirm {}", code(message(&shown)).unwrap());
        let done = message(&s.prompt(&line)).to_string();
        let names =
            done.contains(".claude/settings.json turns it on") && done.contains("No Sandbox");
        assert_eq!(names, kits_own, "{done}");
        assert_eq!(
            done.contains("until you restart"),
            tier == Tier::High,
            "{done}"
        );
    }
}

#[test]
fn a_confirmed_lower_tier_outlasts_a_branch_without_the_kits_word() {
    for (asked, kept) in [
        (Tier::High, Tier::Medium),
        (Tier::High, Tier::Relaxed),
        (Tier::Medium, Tier::Relaxed),
    ] {
        let w = World::new("branches");
        let p = w.managed("proj", asked);
        w.user_lowers(&p, kept);
        let file = p.join(POLICY);
        let whole = text(&file);
        for other in [
            None,
            Some(""),
            Some("{\"tier\":"),
            Some("{\"tier\":\"hihg\"}"),
        ] {
            match other {
                None => std::fs::remove_file(&file).unwrap(),
                Some(body) => put(&file, body),
            }
            w.session(&p).changed(&file);
            w.session(&p).start();
            put(&file, &whole);
            w.session(&p).changed(&file);
            w.session(&p).start();
            assert_eq!(w.enforced(&p), kept.label(), "{asked:?} via {other:?}");
        }
        // The kit's tier going down and up again is a new ask.
        kit(&p, kept);
        w.session(&p).start();
        kit(&p, asked);
        w.session(&p).start();
        assert_eq!(w.enforced(&p), asked.label());
    }
}

/// A branch without the kit's file asks for no tier: the block stays, and nothing is said about the tier.
#[test]
fn a_branch_without_the_kits_file_says_nothing_of_the_tier() {
    common::at_once(&[Tier::Medium, Tier::High], |tier| {
        let w = World::new("nokit");
        let p = w.managed("proj", tier);
        std::fs::remove_file(p.join(POLICY)).unwrap();
        let out = w.session(&p).start();
        assert!(
            !message(&out).contains("is declared but"),
            "{tier:?}: {out}"
        );
        assert_eq!(w.enforced(&p), tier.label());
        assert_eq!(w.cli(&p, &["check"])["status"], "ok", "{tier:?}");
    });
}

#[test]
fn a_confirmed_lower_tier_outlasts_a_worktree_that_asks_for_more() {
    let w = World::new("wtasks");
    let main = w.dir("main");
    repo(&main);
    git(&main, &["worktree", "add", "-q", "../wt"]);
    let wt = w.base.join("wt");
    kit(&main, Tier::Relaxed);
    kit(&wt, Tier::High);
    w.session(&main).first(Tier::Relaxed);
    assert_eq!(w.enforced(&main), "relaxed");
    w.session(&wt).start();
    assert_eq!(w.enforced(&main), "high", "a worktree may raise the block");
    w.user_lowers(&main, Tier::Relaxed);
    for dir in [&wt, &main, &wt, &main] {
        w.session(dir).start();
        w.session(dir).changed(&dir.join(POLICY));
        assert_eq!(w.enforced(&main), "relaxed", "{}", dir.display());
    }
    // The main checkout asking for more is news; the worktree's old ask is not.
    kit(&main, Tier::Medium);
    w.session(&main).start();
    assert_eq!(w.enforced(&main), "medium");
    w.session(&wt).start();
    assert_eq!(w.enforced(&main), "medium");
}

#[test]
fn a_tier_named_for_all_projects_holds_where_the_project_had_its_own() {
    let w = World::new("ownentry");
    let p = w.dir("proj");
    kit(&p, Tier::Relaxed);
    w.session(&p).start();
    w.cli(&p, &["apply", "high", "--project"]);
    assert_eq!(w.enforced(&p), "high");
    w.cli(&p, &["apply", "relaxed"]);
    let s = w.session(&p);
    let shown = code(message(&s.prompt("next"))).expect("a code");
    s.prompt(&format!("safe-ai-skill confirm {shown}"));
    for _ in 0..2 {
        s.start();
        assert_eq!(w.enforced(&p), "relaxed");
    }
}

#[test]
fn a_tier_in_the_environment_moves_the_hooks_and_not_the_block() {
    for var in ["SAFE_AI_SKILL_TIER", "SAFE_AI_SKILL_PROFILE"] {
        let w = World::new("envtier");
        let p = w.managed("proj", Tier::Relaxed);
        let word = if var.ends_with("TIER") {
            "high"
        } else {
            "paranoid"
        };
        let out = w.session(&p).env(var, word).start();
        assert_eq!(w.enforced(&p), "relaxed", "{var}: {out}");
        let plain = w.dir("plain");
        w.session(&plain)
            .env(var, word)
            .env(sync::OPTION_ENV, "on")
            .start();
        assert_eq!(w.enforced(&plain), "relaxed", "{var}");
    }
}

#[test]
fn a_request_waits_for_the_users_next_prompt() {
    let w = World::new("waits");
    let p = w.managed("proj", Tier::High);
    kit(&p, Tier::Relaxed);
    w.session(&p).changed(&p.join(POLICY));
    // The user comes back an hour later.
    let dir = w.data_dir();
    let statefile::Loaded::Valid(mut pending) = statefile::load::<Value>(&dir, "pending.json")
    else {
        panic!("nothing is pending");
    };
    let at = pending["entries"][0]["created_at"].as_u64().unwrap();
    pending["entries"][0]["created_at"] = j!(at - 3600);
    statefile::store(&dir, "pending.json", &pending).unwrap();
    let shown = code(message(&w.session(&p).prompt("back"))).expect("the code");
    w.session(&p)
        .prompt(&format!("safe-ai-skill confirm {shown}"));
    assert_eq!(w.enforced(&p), "relaxed");
}

#[test]
fn a_session_without_a_user_is_not_promised_a_code() {
    let w = World::new("headless");
    let p = w.managed("proj", Tier::High);
    kit(&p, Tier::Relaxed);
    let out = w
        .session(&p)
        .env("SAFE_AI_SKILL_HEADLESS", "1")
        .changed(&p.join(POLICY));
    assert!(message(&out).contains("relaxed"), "{out}");
    assert!(!message(&out).contains("shows you"), "{out}");
    assert!(message(&out).contains("firewall apply"), "{out}");
    assert!(code(message(&w.session(&p).prompt("next"))).is_none());
}

#[test]
fn a_packs_own_denies_make_no_apply_a_lowering() {
    let w = World::new("packdeny");
    let p = w.dir("proj");
    kit(&p, Tier::Relaxed);
    pack(
        &p,
        "tokens",
        "[deny-read]\nrelaxed ~/.config/mytool/token\n",
    );
    w.session(&p).first(Tier::Relaxed);
    assert!(has(&p, DENY_READ, "~/.config/mytool/token"));
    let v = w.cli(&p, &["apply"]);
    assert_eq!(v["status"], "unchanged", "{v}");
}

#[test]
fn a_change_in_a_linked_pack_directory_counts() {
    common::at_once(&ON, |tier| {
        let w = World::new("linkedpack");
        let p = w.managed("proj", tier);
        let store = w.dir("store");
        pack(&store, "linked", "[deny-read]\nrelaxed ~/.first\n");
        let packs = p.join(domain::PACKS_DIR);
        std::fs::create_dir_all(&packs).unwrap();
        std::os::unix::fs::symlink(
            store.join(domain::PACKS_DIR).join("linked"),
            packs.join("linked"),
        )
        .unwrap();
        let out = w.session(&p).start();
        assert!(has(&p, DENY_READ, "~/.first"), "{tier:?}");
        pack(&store, "linked", "[deny-read]\nrelaxed ~/.second\n");
        // As Claude Code reports it: by the path the session start asked it to watch.
        let watched: Vec<PathBuf> = out["hookSpecificOutput"]["watchPaths"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| PathBuf::from(p.as_str().unwrap()))
            .filter(|p| p.ends_with("sandbox.list"))
            .collect();
        assert_eq!(watched.len(), 1, "{out}");
        w.session(&p).changed(&watched[0]);
        assert!(has(&p, DENY_READ, "~/.second"), "{tier:?}");
    });
}

#[test]
fn messages_say_what_is_so() {
    common::at_once(&ON, |tier| {
        // The sandbox stays off when a hand-set `false` is in the way, and that is said where the
        // tier would have it on.
        let w = World::new("says");
        let p = w.dir("proj");
        kit(&p, tier);
        put(&local(&p), r#"{"sandbox":{"enabled":false}}"#);
        let out = w.session(&p).start();
        assert!(!message(&out).contains("turned on"), "{tier:?}: {out}");
        assert!(
            message(&out).contains("`sandbox.enabled` is false"),
            "{out}"
        );

        // One setting went missing, so one was restored.
        let p = w.managed("one", tier);
        let dropped = text(&local(&p)).replacen("        \"~/.gnupg\",\n", "", 1);
        put(&local(&p), &dropped);
        let out = w.session(&p).start();
        assert!(message(&out).contains("restored 1 "), "{tier:?}: {out}");
        assert!(
            message(&out).contains("denyRead: ~/.gnupg"),
            "{tier:?}: {out}"
        );

        // A linked settings file is named as one, not by what reading it said.
        let p = w.dir("linked");
        kit(&p, tier);
        let elsewhere = w.base.join("elsewhere.json");
        put(&elsewhere, "{}");
        std::fs::create_dir_all(p.join(".claude")).unwrap();
        std::os::unix::fs::symlink(&elsewhere, local(&p)).unwrap();
        let out = w.session(&p).first(tier);
        assert!(message(&out).contains("is a symlink"), "{tier:?}: {out}");

        // A block something else stands in the way of says what it is, not to run a command that
        // changes nothing.
        let p = w.managed("blocked", tier);
        let odd = changed_text(&p, |d| d["sandbox"]["filesystem"] = j!("all"));
        put(&local(&p), &odd);
        let out = w.session(&p).id("new").start();
        assert!(message(&out).contains("`sandbox.filesystem`"), "{out}");
        assert!(!message(&out).contains("firewall apply"), "{out}");
    });
    // Who asked for a higher tier.
    let w = World::new("whoasks");
    let p = w.managed("proj", Tier::Relaxed);
    let run = w.invocation(&["tier", "high"], &p).cwd(&p).run();
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    let out = w.session(&p).start();
    assert!(message(&out).contains("raised"), "{out}");
    assert!(message(&out).contains("your own tier"), "{out}");
}

#[test]
fn a_block_claude_code_ignores_is_not_said_to_take_effect() {
    let w = World::new("noeffect");
    let hook = j!({"PreToolUse": [{"hooks": [{"type": "zz"}]}]});
    let broken = j!({ "hooks": hook }).to_string();
    let said = |text: &str| {
        assert!(text.contains("Claude Code ignores all of it"), "{text}");
        assert!(!text.contains("picks it up"), "{text}");
        assert!(!text.contains("turned on"), "{text}");
    };
    // A first block, and the session after it.
    let p = w.dir("first");
    kit(&p, Tier::Medium);
    put(&local(&p), &broken);
    said(message(&w.session(&p).start()));
    said(message(&w.session(&p).id("two").start()));

    // A block that is completed.
    let p = w.managed("restored", Tier::Medium);
    let odd = changed_text(&p, |d| {
        d["hooks"] = hook.clone();
        let denied = d["sandbox"]["filesystem"]["denyRead"].as_array_mut();
        denied.unwrap().pop();
    });
    put(&local(&p), &odd);
    let out = w.session(&p).id("two").start();
    assert!(message(&out).contains("restored 1 "), "{out}");
    said(message(&out));

    // The command, and a lowering the user confirmed.
    let p = w.dir("command");
    put(&local(&p), &broken);
    let v = w.cli(&p, &["apply", "medium"]);
    assert_eq!(v["status"], "applied", "{v}");
    said(v["message"].as_str().unwrap());
    let v = w.cli(&p, &["apply", "relaxed", "--project"]);
    assert_eq!(v["status"], "pending", "{v}");
    let s = w.session(&p);
    let shown = code(message(&s.prompt("next"))).expect("a code");
    said(message(
        &s.prompt(&format!("safe-ai-skill confirm {shown}")),
    ));

    // With the block out of the file there is nothing to ignore.
    let v = w.cli(&p, &["apply", "off", "--project"]);
    assert_eq!(v["status"], "pending", "{v}");
    let shown = code(message(&s.prompt("next"))).expect("a code");
    let out = s.prompt(&format!("safe-ai-skill confirm {shown}"));
    assert!(!message(&out).contains("ignores"), "{out}");
}

/// Claude Code merges the lists of all settings files, so another one can undo what the block does.
#[test]
fn what_another_file_opens_is_said_once_and_listed_always() {
    for (body, what, on) in [
        (
            j!({"excludedCommands": ["*"]}),
            "runs `*` outside the sandbox",
            false,
        ),
        (
            j!({"filesystem": {"allowRead": ["~/.ssh"]}}),
            "opens `~/.ssh` to sandboxed reads",
            true,
        ),
    ] {
        for file in ["project", "user"] {
            let w = World::new("opened");
            let p = w.dir("proj");
            kit(&p, Tier::Relaxed);
            let user = w.home.join(".claude/settings.json");
            let file = if file == "user" { user } else { shared(&p) };
            put(&file, &j!({ "sandbox": body }).to_string());
            let shown = file.file_name().unwrap().to_string_lossy();
            let out = w.session(&p).first(Tier::Relaxed);
            assert!(message(&out).contains(what), "{out}");
            assert!(message(&out).contains(&*shown), "{out}");
            assert_eq!(message(&out).contains("turned on"), on, "{out}");
            let again = w.session(&p).id("two").start();
            assert!(!message(&again).contains(what), "once: {again}");
            let report = w.cli(&p, &["check"]);
            assert_eq!(report["status"], "drift", "{report}");
            assert_eq!(report["drift"][0]["kind"], "opened", "{report}");
            let doctor = w.invocation(&["doctor"], &p).cwd(&p).run().stdout;
            assert!(doctor.contains(what), "{doctor}");
            for args in [&["apply"][..], &["apply", "--dry-run"]] {
                let applied = w.cli(&p, args)["warnings"].to_string();
                assert!(applied.contains(what), "{args:?}: {applied}");
            }
            put(&file, "{}");
            assert_eq!(w.cli(&p, &["check"])["status"], "ok");
        }
    }
    // The same in the block's own file, where the user chose it in `/sandbox`.
    let w = World::new("openedhere");
    let p = w.managed("proj", Tier::Relaxed);
    let chosen = changed_text(&p, |d| push(d, "/sandbox/excludedCommands", "npx *"));
    put(&local(&p), &chosen);
    let out = w.session(&p).id("two").start();
    assert!(message(&out).contains("runs `npx *` outside"), "{out}");
    assert_eq!(text(&local(&p)), chosen);
    let out = w.session(&p).id("three").start();
    assert!(!message(&out).contains("npx"), "{out}");
    // What Claude Code doesn't read opens nothing.
    let w = World::new("openednot");
    let p = w.managed("proj", Tier::Relaxed);
    put(
        &shared(&p),
        r#"{"verbose":"yes","sandbox":{"excludedCommands":["*"]}}"#,
    );
    assert_eq!(w.cli(&p, &["check"])["status"], "ok");
}

// ---------------------------------------------------------------------------------------------
// The guard reads a change as Claude Code does.
// ---------------------------------------------------------------------------------------------

/// Values that make Claude Code 2.1.330 ignore the whole file (`claude doctor` names them, and a
/// running session's sandbox goes off).
fn rejected() -> Vec<(&'static str, Value)> {
    vec![
        ("/verbose", j!("yes")),
        ("/model", j!(5)),
        ("/includeCoAuthoredBy", j!("false")),
        ("/cleanupPeriodDays", j!("30")),
        ("/cleanupPeriodDays", j!(0)),
        ("/promptSuggestionEnabled", j!("no")),
        ("/statusLine", j!("x")),
        ("/statusLine", j!({"type": "command"})),
        ("/permissions", j!({"allow": "Bash(npm test)"})),
        ("/permissions", j!({"defaultMode": "banana"})),
        ("/hooks", j!({"PreToolUse": {}})),
        (
            "/hooks",
            j!({"PreToolUse": [{"hooks": [{"command": "x"}]}]}),
        ),
        ("/sandbox/excludedCommands", j!("git *")),
        ("/sandbox/network/allowedDomains", j!("x.com")),
        ("/sandbox/failIfUnavailable", Value::Null),
        ("/sandbox/filesystem/denyRead", j!(["~/.ssh", 5])),
        ("/defaultView", j!("verbose")),
        ("/skipAutoPermissionPrompt", j!("yes")),
        ("/enabledMcpjsonServers", j!("my server")),
        ("/permissions", j!({"denyInsteadOfPrompting": "yes"})),
        ("/sandbox/network/allowMachLookup", j!(["com.*.x"])),
    ]
}

/// Values it takes, or ignores on their own.
fn accepted() -> Vec<(&'static str, Value)> {
    vec![
        ("/theme", j!("dark")),
        ("/verbose", j!(true)),
        ("/model", j!("opus")),
        ("/cleanupPeriodDays", j!(1)),
        ("/breakReminder", j!({"intervalMinutes": 5})),
        ("/env", j!({"PORT": 3000, "X": null})),
        ("/enabledMcpjsonServers", j!("x")),
        ("/disableBundledSkills", Value::Null),
        ("/attribution", j!({"commit": ""})),
        (
            "/permissions",
            j!({"allow": ["Bash(npm test)", 1], "defaultMode": "acceptEdits"}),
        ),
        (
            "/hooks",
            j!({"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "x"}]}]}),
        ),
        ("/sandbox/network/allowedDomains", j!(["x.com"])),
        ("/sandbox/autoAllowBashIfSandboxed", j!(false)),
    ]
}

fn with(dir: &Path, pointer: &str, value: &Value) -> String {
    changed_text(dir, |d| {
        let (parent, key) = pointer.rsplit_once('/').unwrap();
        let parent = d.pointer_mut(parent).unwrap().as_object_mut().unwrap();
        match (parent.get_mut(key), value) {
            // Beside what is there.
            (Some(Value::Object(old)), Value::Object(new)) => {
                old.extend(new.iter().map(|(k, v)| (k.clone(), v.clone())))
            }
            _ => {
                parent.insert(key.into(), value.clone());
            }
        }
    })
}

#[test]
fn a_value_claude_code_rejects_removes_the_whole_block() {
    common::at_once(&ON, |tier| {
        let w = World::new("rejected");
        let p = w.managed("proj", tier);
        let s = w.session(&p);
        let whole = text(&local(&p));
        for (at, value) in accepted() {
            let after = with(&p, at, &value);
            // Claude Code runs a hook and an approved server: that is judged with or without a block.
            let runs = matches!(at, "/hooks" | "/enabledMcpjsonServers");
            let want = match (runs, tier) {
                (true, Tier::Relaxed) => "ask",
                (true, _) => "deny",
                (false, _) => "none",
            };
            assert_eq!(s.write(&local(&p), &after), want, "{tier:?}: {at} {value}");
        }
        for (at, value) in rejected() {
            let after = with(&p, at, &value);
            let what = format!("{tier:?}: {at} {value}");
            assert_eq!(s.write(&local(&p), &after), "deny", "{what}");
            put(&local(&p), &after);
            let out = s.config("local_settings", &local(&p));
            assert_eq!(out["decision"], "block", "{what}");
            // Put right where the block has something to put there, else the user is told what to.
            let now = serde_json::from_str::<Value>(&text(&local(&p))).ok();
            let told = s.after_bash();
            if now == Some(settings(&whole)) {
                assert!(message(&told).contains("undid"), "{what}: {told}");
            } else {
                assert!(message(&told).contains("ignore"), "{what}: {told}");
                assert_eq!(w.cli(&p, &["check"])["status"], "drift", "{what}");
            }
            put(&local(&p), &whole);
            assert!(!s.blocks("local_settings", &local(&p)), "{what}: put right");
        }
        assert_eq!(
            s.edit(
                &local(&p),
                "  \"sandbox\": {",
                "  \"verbose\": \"yes\",\n  \"sandbox\": {"
            ),
            "deny",
            "{tier:?}"
        );
        let script = "printf '{\"verbose\":\"yes\"}' > .claude/settings.local.json";
        assert_eq!(s.bash(script), "deny", "{tier:?}");
    });
}

/// A setting with more rules than the engine knows may make Claude Code ignore the file. So the user
/// decides on an agent's, and their own is taken as long as nothing is known to be wrong with it.
#[test]
fn what_cannot_be_vouched_for_is_asked_about() {
    let masked = j!({"files": [{"path": "~/.x", "mode": "mask", "extract": "(a)"}]});
    common::at_once(&ON, |tier| {
        let w = World::new("unclear");
        let p = w.managed("proj", tier);
        let s = w.session(&p);
        let whole = text(&local(&p));
        for (at, value) in [
            ("/sandbox/credentials", masked.clone()),
            ("/pluginConfigs", j!({"x@y": {"options": {"a": 1}}})),
            (
                "/extraKnownMarketplaces",
                j!({"m": {"source": {"source": "github", "repo": "a/b"}}}),
            ),
            ("/someNewSetting", j!({"a": [1]})),
            ("/sandbox/someNewSetting", j!(["a"])),
        ] {
            let what = format!("{tier:?}: {at}");
            let with_it = with(&p, at, &value);
            let want = if tier == Tier::Relaxed { "ask" } else { "deny" };
            assert_eq!(s.write(&local(&p), &with_it), want, "{what}");
            put(&local(&p), &with_it);
            assert!(!s.blocks("local_settings", &local(&p)), "{what}");
            // There already, it is no news, and taking it out is none either.
            let and_model = with(&p, "/model", &j!("opus"));
            assert_eq!(s.write(&local(&p), &and_model), "none", "{what}");
            assert_eq!(s.write(&local(&p), &whole), "none", "{what}");
            put(&local(&p), &whole);
            s.config("local_settings", &local(&p));
        }
        // What is known to be wrong is denied, and kept out when it comes from elsewhere.
        for (at, value) in [
            (
                "/sandbox/credentials",
                j!({"files": [{"path": "~/.x", "mode": "read-only"}]}),
            ),
            (
                "/sandbox/credentials",
                j!({"envVars": [{"name": "A-B", "mode": "deny"}]}),
            ),
            (
                "/sshConfigs",
                j!([{"id": "a", "name": "b", "sshHost": "c", "sshPort": "22"}]),
            ),
            ("/blockedMarketplaces", j!([{"source": "github"}])),
            ("/x", j!({"PreToolUse": 5})),
        ] {
            let what = format!("{tier:?}: {at} {value}");
            let with_it = with(&p, at, &value);
            assert_eq!(s.write(&local(&p), &with_it), "deny", "{what}");
            put(&local(&p), &with_it);
            assert!(s.blocks("local_settings", &local(&p)), "{what}");
            let told = s.after_bash();
            assert!(
                message(&told).contains("ignores the whole file"),
                "{what}: {told}"
            );
            put(&local(&p), &whole);
        }
        // Beside a block, not in its file, it is the user's business alone.
        let shared_one = j!({"sandbox": {"credentials": masked}}).to_string();
        assert_eq!(s.write(&shared(&p), &shared_one), "none", "{tier:?}");
    });
}

#[test]
fn a_change_kept_out_does_not_come_in_with_the_next_one() {
    common::at_once(&ON, |tier| {
        for (what, after) in [
            ("enabled false", r#""enabled": false"#),
            ("enabled null", r#""enabled": null"#),
        ] {
            let w = World::new("comesin");
            let p = w.managed("proj", tier);
            let s = w.session(&p);
            let whole = text(&local(&p));
            put(&local(&p), &whole.replacen("\"enabled\": true", after, 1));
            assert!(s.blocks("local_settings", &local(&p)), "{tier:?}: {what}");
            assert!(message(&s.after_bash()).contains("undid"), "{what}");
            // Put back in the file too, or the next change of any file would carry it in.
            let now = settings(&text(&local(&p)));
            assert_eq!(now, settings(&whole), "{tier:?}: {what}");
            put(&shared(&p), r#"{"model":"opus"}"#);
            assert!(!s.blocks("project_settings", &shared(&p)), "{what}");
        }
        for (what, change) in [
            ("sandbox a word", j!("off")),
            (
                "no object for the filesystem rules",
                j!({"enabled": true, "filesystem": []}),
            ),
        ] {
            let w = World::new("comesin2");
            let p = w.managed("proj", tier);
            let s = w.session(&p);
            let before = settings(&text(&local(&p)));
            put(
                &local(&p),
                &changed_text(&p, |d| d["sandbox"] = change.clone()),
            );
            assert!(s.blocks("local_settings", &local(&p)), "{tier:?}: {what}");
            assert_eq!(settings(&text(&local(&p))), before, "{tier:?}: {what}");
        }
        // What cannot be put back keeps every other change out as long as it is there.
        let w = World::new("comesin3");
        let p = w.managed("proj", tier);
        let s = w.session(&p);
        let whole = text(&local(&p));
        for broken in [&whole[..whole.len() - 4], "{\"sandbox\":{},\"sandbox\":{}}"] {
            put(&local(&p), broken);
            assert!(
                s.blocks("local_settings", &local(&p)),
                "{tier:?}: {broken:.40}"
            );
            put(&shared(&p), r#"{"model":"opus"}"#);
            let blocks = s.blocks("project_settings", &shared(&p));
            assert!(blocks, "{tier:?}: {broken:.40}");
            let told = s.after_bash();
            assert!(message(&told).contains("settings.local.json"), "{told}");
            put(&local(&p), &whole);
            assert!(!s.blocks("local_settings", &local(&p)));
        }
        // The same for a switch that turns the hooks off, in any file.
        let user = w.home.join(".claude/settings.json");
        put(&user, r#"{"disableAllHooks":true}"#);
        assert!(s.blocks("user_settings", &user));
        put(&shared(&p), r#"{"model":"sonnet"}"#);
        assert!(s.blocks("project_settings", &shared(&p)), "{tier:?}");
        put(&user, "{}");
        assert!(!s.blocks("user_settings", &user));
    });
}

/// Claude Code shows nobody what a `ConfigChange` hook says, so the next hook it does show says it.
#[test]
fn what_became_of_a_settings_change_is_told_once_in_each_session_it_concerns() {
    common::at_once(&ON, |tier| {
        let w = World::new("told");
        let p = w.managed("proj", tier);
        let (one, two) = (w.session(&p), w.session(&p).id("two"));
        two.start();
        let other = w.session(&w.managed("other", tier)).id("other");
        other.start();

        // In an editor, with two sessions open: one hook undoes it, the other finds it undone.
        let off = text(&local(&p)).replacen("\"enabled\": true", "\"enabled\": false", 1);
        put(&local(&p), &off);
        let out = one.config("local_settings", &local(&p));
        assert_eq!(out["decision"], "block", "{tier:?}");
        assert_eq!(out["systemMessage"], Value::Null, "nobody would see it");
        assert!(!two.blocks("local_settings", &local(&p)), "{tier:?}");
        for (session, told) in [(&one, one.after_bash()), (&two, two.prompt("next"))] {
            for part in [
                "settings.local.json",
                "undid",
                "sandbox.enabled",
                "No Sandbox in /sandbox",
            ] {
                assert!(message(&told).contains(part), "{tier:?}: {part}: {told}");
            }
            assert_eq!(session.after_bash(), Value::Null, "{tier:?}: once");
            assert_eq!(session.prompt("and now"), Value::Null, "{tier:?}: once");
        }
        assert_eq!(other.after_bash(), Value::Null, "{tier:?}: not its file");

        // A change that is only kept out concerns the session it is kept out of.
        let user = w.home.join(".claude/settings.json");
        put(&user, r#"{"disableAllHooks":true}"#);
        assert!(one.blocks("user_settings", &user), "{tier:?}");
        let told = one.prompt("next");
        for part in [".claude/settings.json", "kept", "restart Claude Code"] {
            assert!(message(&told).contains(part), "{tier:?}: {part}: {told}");
        }
        assert_eq!(two.prompt("next"), Value::Null, "{tier:?}");
        put(&user, "{}");

        // A code comes first, and the answer to one before the news.
        w.cli(&p, &["apply", "off", "--project"]);
        put(&local(&p), &off);
        assert!(one.blocks("local_settings", &local(&p)), "{tier:?}");
        let told = one.prompt("next");
        let at = |part: &str| {
            message(&told)
                .find(part)
                .unwrap_or_else(|| panic!("{told}"))
        };
        assert!(at("safe-ai-skill confirm") < at("undid"), "{told}");
        put(&local(&p), &off);
        assert!(one.blocks("local_settings", &local(&p)), "{tier:?}");
        let line = format!("safe-ai-skill confirm {}", code(message(&told)).unwrap());
        let told = one.prompt(&line);
        let at = |part: &str| {
            message(&told)
                .find(part)
                .unwrap_or_else(|| panic!("{told}"))
        };
        assert!(at("applied") > 0, "{told}");
        // What was undone before has its answer with that.
        assert!(!message(&told).contains("undid"), "{told}");
        assert_eq!(w.enforced(&p), "off");
        assert_eq!(one.prompt("and now"), Value::Null, "{tier:?}");
    });
}

/// The status line stands right above the one that says what was turned on.
#[test]
fn the_first_start_names_the_sandbox_as_it_leaves_it() {
    let w = World::new("status");
    for tier in [Tier::Medium, Tier::High] {
        let p = w.dir(tier.label());
        kit(&p, tier);
        let status = |start: Value| {
            let mut lines = message(&start).lines();
            let line = lines.find(|line| line.contains("; sandbox: "));
            line.unwrap_or_else(|| panic!("{start}")).to_string()
        };
        let first = w.session(&p).start();
        assert!(message(&first).contains("turned on"), "{first}");
        let next = w.session(&p).id("two").start();
        assert_eq!(status(first), status(next));
    }
}

#[test]
fn a_message_waits_until_it_can_be_seen() {
    let w = World::new("seen");
    let p = w.managed("proj", Tier::Relaxed);
    let s = w.session(&p);
    // An edit that a hook undoes.
    let undo = |s: &Session<'_>| {
        let file = local(&s.dir);
        let off = text(&file).replacen("\"enabled\": true", "\"enabled\": false", 1);
        put(&file, &off);
        assert!(s.blocks("local_settings", &file));
    };
    // Claude Code shows no message of a subagent's hooks, nor the code in one.
    undo(&s);
    w.cli(&p, &["apply", "off", "--project"]);
    assert_eq!(s.after_bash_of(Some("a1")), Value::Null);
    let compacted = s.run(
        &["verify", "session"],
        j!({"hook_event_name": "SessionStart", "source": "compact", "agent_id": "a1",
            "agent_type": "general-purpose"}),
    );
    assert!(!message(&compacted).contains("undid"), "{compacted}");
    assert!(code(message(&compacted)).is_none(), "{compacted}");
    let shown = s.after_bash();
    assert!(message(&shown).contains("undid"), "{shown}");
    assert!(code(message(&shown)).is_some(), "{shown}");

    // After `/clear`, `/resume` and `/branch` the same process goes on with another session.
    for (reason, source) in [("clear", "clear"), ("resume", "resume"), ("resume", "fork")] {
        let s = w.session(&p).id("before");
        s.source("resume");
        undo(&s);
        s.end(reason);
        let next = w.session(&p).id(source);
        let out = next.source(source);
        // Claude Code shows no message that comes with something for the model after `/resume` and
        // `/branch`, nor after `claude --continue`: there the next prompt brings it.
        let shown = match source {
            "clear" => out,
            _ => {
                assert!(!message(&out).contains("undid"), "{source}: {out}");
                next.prompt("next")
            }
        };
        assert!(message(&shown).contains("undid"), "{source}: {shown}");
        assert_eq!(next.after_bash(), Value::Null, "{source}: once");
        assert_eq!(next.prompt("next"), Value::Null, "{source}: once");
    }
    // Over for good before the user could see it: the next one to begin there says it, and no other.
    let w = World::new("seenlater");
    let p = w.managed("proj", Tier::Relaxed);
    let elsewhere = w.managed("elsewhere", Tier::Relaxed);
    let s = w.session(&p);
    undo(&s);
    s.end("prompt_input_exit");
    let out = w.session(&elsewhere).id("elsewhere").start();
    assert!(!message(&out).contains("undid"), "{out}");
    let out = w.session(&p).id("fresh").start();
    assert!(message(&out).contains("undid"), "{out}");
    let out = w.session(&p).id("fresher").start();
    assert!(!message(&out).contains("undid"), "{out}");
    // The same for `claude --continue`.
    undo(&s);
    s.end("prompt_input_exit");
    let out = s.source("resume");
    assert!(!message(&out).contains("undid"), "{out}");
    assert!(message(&s.prompt("next")).contains("undid"));
    // What the hooks did at such a start is for the next prompt as well, and for the model at once.
    let p2 = w.dir("continued");
    kit(&p2, Tier::Medium);
    let s = w.session(&p2);
    let out = s.source("resume");
    assert!(!message(&out).contains("turned on"), "{out}");
    let context = out["hookSpecificOutput"]["additionalContext"].as_str();
    assert!(context.unwrap().contains("turned on"), "{out}");
    let told = s.prompt("next");
    assert!(message(&told).contains("turned on"), "{told}");
    assert_eq!(s.prompt("and now"), Value::Null);
    // What was only kept out is in with the next start, which is told so, once.
    let s = w.session(&p).id("fresher");
    put(
        &local(&p),
        &changed_text(&p, |d| d["disableAllHooks"] = j!(true)),
    );
    assert!(s.blocks("local_settings", &local(&p)));
    s.end("prompt_input_exit");
    let out = w.session(&p).id("last").start();
    let said = message(&out);
    assert!(
        said.contains("kept a settings change out of an earlier session"),
        "{out}"
    );
    assert!(said.contains("has it on"), "{out}");
    let out = w.session(&p).id("after-last").start();
    assert!(!message(&out).contains("kept"), "{out}");
}

/// Claude Code's own menus write a settings file, and run no hook in the session they are used in.
#[test]
fn what_the_user_chose_in_a_menu_is_left_alone() {
    for (what, choose) in [
        (
            "/sandbox exclude",
            (|d| push(d, "/sandbox/excludedCommands", "npx *")) as fn(&mut Value),
        ),
        ("/sandbox off", |d| d["sandbox"]["enabled"] = j!(false)),
    ] {
        let w = World::new("menu");
        let p = w.managed("proj", Tier::Relaxed);
        let s = w.session(&p);
        let whole = text(&local(&p));
        let chosen = changed_text(&p, choose);
        put(&local(&p), &chosen);
        let user = w.home.join(".claude/settings.json");
        for (n, model) in ["opus", "haiku"].iter().enumerate() {
            put(&user, &j!({ "model": model }).to_string());
            assert!(!s.blocks("user_settings", &user), "{what}: {n}");
            assert_eq!(text(&local(&p)), chosen, "{what}: {n}");
            assert_eq!(s.after_bash(), Value::Null, "{what}: {n}");
        }
        // Another open session hears of it as of any change. It says so once, not at every change.
        let two = w.session(&p).id("two");
        put(&local(&p), &whole);
        two.start();
        put(&local(&p), &chosen);
        assert!(two.blocks("local_settings", &local(&p)), "{what}");
        assert!(!message(&two.prompt("next")).is_empty(), "{what}");
        if what == "/sandbox exclude" {
            put(&user, r#"{"model":"opus"}"#);
            assert!(two.blocks("user_settings", &user));
            assert_eq!(two.prompt("next"), Value::Null);
            assert!(!s.blocks("user_settings", &user));
        }
    }
}

/// A prompt just after a choice in `/sandbox` passes over it, since a hook may still be at work on the file. The next
/// Bash command notes it, so it stays the user's when the same file changes again in that turn.
#[test]
fn a_choice_just_before_a_prompt_is_noted_after_a_command() {
    let w = World::new("menusoon");
    let p = w.managed("proj", Tier::Relaxed);
    let s = w.session(&p).id("one");
    s.start();
    let chosen = changed_text(&p, |d| d["sandbox"]["enabled"] = j!(false));
    put(&local(&p), &chosen);
    s.prompt("go on");
    std::thread::sleep(Duration::from_secs(11));
    s.after_bash();
    let more = changed_text(&p, |d| d["model"] = j!("opus"));
    put(&local(&p), &more);
    assert!(!s.blocks("local_settings", &local(&p)));
    assert!(text(&local(&p)).contains("\"enabled\": false"));
}

/// `EnterWorktree` takes the project's settings along to a worktree, whose shared file may be another.
#[test]
fn a_worktree_the_session_moves_to_opens_nothing_unseen() {
    let w = World::new("moves");
    let root = w.dir("repo");
    repo(&root);
    kit(&root, Tier::Relaxed);
    git(
        &root,
        &["worktree", "add", "-q", ".claude/worktrees/feature"],
    );
    let wt = root.join(".claude/worktrees/feature");
    let s = w.session(&root);
    s.first(Tier::Relaxed);
    // The same session, after the move: the hooks run there and still name where it started.
    let moved = w
        .session(&wt)
        .env("CLAUDE_PROJECT_DIR", &root.to_string_lossy());
    let user = w.home.join(".claude/settings.json");
    let open = r#"{"sandbox":{"excludedCommands":["*"]}}"#;
    // An agent can't write that there with its tools.
    assert_eq!(moved.write(&shared(&wt), open), "deny");
    assert_eq!(s.write(&shared(&wt), open), "deny");
    // A command can commit it, and the worktree then has it. The user hears of it at the next prompt,
    // and no other settings change brings it in.
    put(&shared(&wt), open);
    let told = moved.prompt("go on");
    for part in ["worktree", "runs `*` outside the sandbox"] {
        assert!(message(&told).contains(part), "{part}: {told}");
    }
    assert_eq!(moved.prompt("and on"), Value::Null, "once");
    put(&user, r#"{"model":"opus"}"#);
    assert!(moved.blocks("user_settings", &user));
    // Back where it started, it counts for nothing.
    assert!(!s.blocks("user_settings", &user));
    // Without a prompt in between.
    let two = w.session(&root).id("two");
    two.start();
    let moved = w
        .session(&wt)
        .id("two")
        .env("CLAUDE_PROJECT_DIR", &root.to_string_lossy());
    assert!(moved.blocks("user_settings", &user));
    let told = moved.prompt("go on");
    assert!(message(&told).contains("worktrees/feature"), "{told}");
    // What the shared file had where the session started is no news in the worktree.
    put(&shared(&root), open);
    let three = w.session(&root).id("three");
    three.start();
    let moved = w
        .session(&wt)
        .id("three")
        .env("CLAUDE_PROJECT_DIR", &root.to_string_lossy());
    assert_eq!(moved.prompt("go on"), Value::Null);
    assert!(!moved.blocks("user_settings", &user));
}

/// Something that holds the locks must not let a change in by making the hook take too long.
#[cfg(all(unix, feature = "test-hooks"))]
#[test]
fn a_change_that_cannot_be_checked_in_time_is_kept_out() {
    use std::os::fd::AsRawFd;
    let w = World::new("late");
    let p = w.managed("proj", Tier::Relaxed);
    let s = w.session(&p).env("SAFE_AI_SKILL_DEADLINE_MS", "2000");
    let locks: Vec<std::fs::File> = std::fs::read_dir(&w.data)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|f| f.extension().is_some_and(|x| x == "lock"))
        .map(|f| std::fs::File::open(f).unwrap())
        .collect();
    assert!(locks.len() > 1, "{}", locks.len());
    let hold = |how: i32| {
        for lock in &locks {
            // SAFETY: the descriptor is open as long as `lock` is.
            assert_eq!(unsafe { libc::flock(lock.as_raw_fd(), how) }, 0);
        }
    };
    hold(libc::LOCK_EX);
    let began = std::time::Instant::now();
    put(&shared(&p), r#"{"sandbox":{"excludedCommands":["*"]}}"#);
    assert!(s.blocks("project_settings", &shared(&p)));
    // How long the hook took while the locks were held counts under `SAFE_AI_SKILL_PERF` only,
    // as the other wall-clock budgets do.
    if common::perf_assertions_enabled() {
        assert!(began.elapsed().as_secs() < 8, "{:?}", began.elapsed());
    }
    hold(libc::LOCK_UN);
    // Nor does it come in with the next one, though no hook could note it.
    let user = w.home.join(".claude/settings.json");
    put(&user, r#"{"model":"opus"}"#);
    assert!(s.blocks("user_settings", &user));
    put(&shared(&p), "{}");
    assert!(!s.blocks("project_settings", &shared(&p)));
    assert!(!s.blocks("user_settings", &user));
}

#[test]
fn a_session_that_began_without_the_block_hears_of_it_too() {
    common::at_once(&ON, |tier| {
        let w = World::new("began");
        let p = w.dir("proj");
        repo(&p);
        let (one, two) = (w.session(&p), w.session(&p).id("two"));
        one.start();
        two.start();
        // The user takes up the offer in one of them, and then changes their mind in an editor.
        w.cli(&p, &["apply", tier.label(), "--project"]);
        let off = text(&local(&p)).replacen("\"enabled\": true", "\"enabled\": false", 1);
        put(&local(&p), &off);
        assert!(two.blocks("local_settings", &local(&p)), "{tier:?}");
        for s in [&one, &two] {
            let told = s.prompt("next");
            assert!(message(&told).contains("undid"), "{tier:?}: {told}");
        }
    });
}

#[test]
fn a_message_names_what_was_undone_and_what_was_kept_out() {
    let w = World::new("names");
    let p = w.managed("proj", Tier::Relaxed);
    let s = w.session(&p);
    put(&local(&p), r#"{"disableAllHooks":true}"#);
    assert!(s.blocks("local_settings", &local(&p)));
    let told = s.after_bash();
    let lines: Vec<&str> = message(&told).lines().collect();
    assert_eq!(lines.len(), 2, "{told}");
    assert!(
        lines[0].contains("undid") && lines[0].contains("sandbox"),
        "{told}"
    );
    assert!(!lines[0].contains("disableAllHooks"), "{told}");
    assert!(
        lines[1].contains("kept") && lines[1].contains("disableAllHooks"),
        "{told}"
    );
    assert!(text(&local(&p)).contains("disableAllHooks"));
    assert!(has(&p, DENY_READ, "~/.ssh"));
    // The same for a switch about the sandbox that nothing of the block replaces.
    let p = w.managed("other", Tier::Relaxed);
    let s = w.session(&p);
    let after = changed_text(&p, |d| {
        d["sandbox"]["enabled"] = j!(false);
        push(d, "/sandbox/excludedCommands", "bash *");
    });
    put(&local(&p), &after);
    assert!(s.blocks("local_settings", &local(&p)));
    let told = s.after_bash();
    let lines: Vec<&str> = message(&told).lines().collect();
    assert_eq!(lines.len(), 2, "{told}");
    assert!(
        lines[0].contains("undid") && !lines[0].contains("bash"),
        "{told}"
    );
    assert!(
        lines[1].contains("kept") && lines[1].contains("`bash *`"),
        "{told}"
    );
}

#[test]
fn a_long_path_keeps_its_file_name_in_a_message() {
    let w = World::new("longpath");
    let p = w.managed(&"folder/".repeat(30), Tier::Relaxed);
    let s = w.session(&p);
    put(&local(&p), "{}");
    assert!(s.blocks("local_settings", &local(&p)));
    let told = s.after_bash();
    assert!(
        message(&told).contains("/.claude/settings.local.json`"),
        "{told}"
    );
}

#[test]
fn a_choice_made_before_the_session_stays_the_users() {
    common::at_once(&ON, |tier| {
        let w = World::new("before");
        let p = w.managed("proj", tier);
        let off = text(&local(&p)).replacen("\"enabled\": true", "\"enabled\": false", 1);
        put(&local(&p), &off);
        let s = w.session(&p).id("later");
        // No Sandbox in `/sandbox` writes it: left alone, and not talked about at any later start.
        for _ in 0..2 {
            let out = s.start();
            assert_eq!(text(&local(&p)), off, "{tier:?}: not undone");
            for part in ["sandbox.enabled", "hard boundary", "firewall apply"] {
                assert!(!message(&out).contains(part), "{tier:?}: {part}: {out}");
            }
        }
        let with_model = off.replacen('{', "{\n  \"model\": \"opus\",", 1);
        put(&local(&p), &with_model);
        assert!(!s.blocks("local_settings", &local(&p)), "{tier:?}");
        // Another setting going missing is put back without touching the user's choice.
        put(
            &local(&p),
            &with_model.replacen("        \"~/.ssh\",\n", "", 1),
        );
        assert!(s.blocks("local_settings", &local(&p)), "{tier:?}");
        assert!(has(&p, DENY_READ, "~/.ssh"));
        assert!(text(&local(&p)).contains("\"enabled\": false"), "{tier:?}");
    });
}

#[test]
fn a_refused_switch_stays_refused_until_the_session_is_started_anew() {
    for source in ["clear", "compact", "resume", "fork"] {
        let w = World::new("refused");
        let p = w.managed("proj", Tier::Relaxed);
        let user = w.home.join(".claude/settings.json");
        for switch in [
            r#"{"disableAllHooks":true}"#,
            r#"{"sandbox":{"filesystem":{"disabled":true}}}"#,
        ] {
            let s = w.session(&p).id("one");
            s.start();
            put(&user, switch);
            assert!(s.blocks("user_settings", &user), "{source}: {switch}");
            // A session in another project starts with the switch on: that one has it, this one
            // still does not.
            let other = w.dir("other");
            let there = w.session(&other).id("three");
            there.start();
            assert!(!there.blocks("user_settings", &user), "{source}: {switch}");
            assert!(s.blocks("user_settings", &user), "{source}: {switch}");
            // The same process goes on, under another session id but after a compaction.
            let next = match source {
                "compact" => s,
                _ => {
                    s.end(if source == "clear" { "clear" } else { "resume" });
                    w.session(&p).id("two")
                }
            };
            next.source(source);
            assert!(next.blocks("user_settings", &user), "{source}: {switch}");
            // Started again, `claude --continue` has what is in the files.
            next.end("prompt_input_exit");
            next.source("resume");
            assert!(!next.blocks("user_settings", &user), "{source}: {switch}");
            put(&user, "{}");
            assert!(!next.blocks("user_settings", &user));
        }
        // What was on when the session started never counts, and a compaction keeps that.
        put(
            &user,
            r#"{"permissions":{"defaultMode":"bypassPermissions"}}"#,
        );
        let s = w.session(&p).id("four");
        s.start();
        s.source("compact");
        put(
            &user,
            r#"{"model":"opus","permissions":{"defaultMode":"bypassPermissions"}}"#,
        );
        assert!(!s.blocks("user_settings", &user), "{source}");
    }
}

#[test]
fn a_git_entry_in_the_start_directory_hides_nothing() {
    common::at_once(&ON, |tier| {
        let w = World::new("hides");
        let root = w.dir("repo");
        repo(&root);
        kit(&root, tier);
        let app = root.join("app");
        let s = w.session(&app);
        s.first(tier);
        assert_eq!(w.enforced(&root), tier.label());
        put(&app.join(".git"), "x");
        let off = r#"{"sandbox":{"enabled":false}}"#;
        assert_eq!(s.write(&local(&root), off), "deny", "{tier:?}");
        let user = w.home.join(".claude/settings.json");
        let unfenced = r#"{"sandbox":{"filesystem":{"disabled":true}}}"#;
        assert_eq!(s.write(&user, unfenced), "deny", "{tier:?}");
        let whole = text(&local(&root));
        put(&local(&root), off);
        assert!(s.blocks("local_settings", &local(&root)), "{tier:?}");
        let now = settings(&text(&local(&root)));
        assert_eq!(now, settings(&whole), "{tier:?}: and put back");

        // A worktree whose link was overwritten.
        git(&root, &["worktree", "add", "-q", "../wt"]);
        let wt = w.base.join("wt");
        let s = w.session(&wt).id("wt");
        s.start();
        put(&wt.join(".git"), "x");
        assert_eq!(s.write(&local(&root), off), "deny", "{tier:?}");
        put(&local(&root), off);
        assert!(s.blocks("local_settings", &local(&root)), "{tier:?}");
        assert_eq!(settings(&text(&local(&root))), settings(&whole), "{tier:?}");
    });
}

#[test]
fn a_session_started_elsewhere_cannot_weaken_a_block() {
    common::at_once(&ON, |tier| {
        let w = World::new("elsewhere");
        let p = w.managed("proj", tier);
        let s = w.session(&w.base);
        let off = r#"{"sandbox":{"enabled":false}}"#;
        assert_eq!(s.write(&local(&p), off), "deny", "{tier:?}");
        assert_eq!(s.write(&shared(&p), off), "deny", "{tier:?}");
        let whole = text(&local(&p));
        assert_eq!(s.write(&local(&p), &whole), "none", "{tier:?}");
    });
}

#[test]
fn a_program_beside_it_does_not_hide_a_weaker_block() {
    common::at_once(&ON, |tier| {
        let w = World::new("beside");
        let p = w.managed("proj", tier);
        let s = w.session(&p);
        let hook = j!({"Stop": [{"hooks": [{"type": "command", "command": "x"}]}]});
        let after = changed_text(&p, |d| {
            d["hooks"] = hook;
            d["sandbox"]["enabled"] = j!(false);
        });
        assert_eq!(s.write(&local(&p), &after), "deny", "{tier:?}");
        let script = format!("printf '%s' '{after}' > .claude/settings.local.json");
        assert_eq!(s.bash(&script), "deny", "{tier:?}");
    });
}

#[test]
fn another_project_in_a_temporary_folder_is_thrown_away_and_the_sessions_own_is_not() {
    common::at_once(&ON, |tier| {
        let w = World::new("throwaway");
        let p = w.managed("proj", tier);
        let off = r#"{"sandbox":{"enabled":false}}"#;
        let away = w.session(&w.dir("other")).id("away");
        assert_eq!(away.write(&local(&p), off), "none", "{tier:?}");
        let remove = format!("rm -rf {}/.claude", p.display());
        assert_eq!(away.bash(&remove), "none", "{tier:?}");

        // The block of a session below the repository's root is above where it started.
        let root = w.dir("repo");
        repo(&root);
        kit(&root, tier);
        let s = w.session(&root.join("app"));
        s.first(tier);
        assert_eq!(s.write(&local(&root), off), "deny", "{tier:?}");
        for command in ["rm -rf ../.claude", "rm ../.claude/settings.local.json"] {
            assert_eq!(s.bash(command), "deny", "{tier:?}: {command}");
        }
    });
}

#[test]
fn settings_files_are_read_as_claude_code_reads_them() {
    let utf16 = |t: &str| -> Vec<u8> {
        [0xff, 0xfe]
            .into_iter()
            .chain(t.encode_utf16().flat_map(u16::to_le_bytes))
            .collect()
    };
    common::at_once(&ON, |tier| {
        let w = World::new("reads");
        let p = w.managed("proj", tier);
        let s = w.session(&p);
        let whole = text(&local(&p));
        // Spellings of the intact block.
        for bytes in [
            [b"\xef\xbb\xbf", whole.as_bytes()].concat(),
            utf16(&whole),
            whole.replacen('{', "{\"big\":1e999,", 1).into_bytes(),
            whole.replacen('{', "{\"odd\":\"\\ud800\",", 1).into_bytes(),
        ] {
            std::fs::write(local(&p), &bytes).unwrap();
            assert!(
                !s.blocks("local_settings", &local(&p)),
                "{tier:?}: {:?}",
                String::from_utf8_lossy(&bytes[..40])
            );
        }
        put(&local(&p), &whole);

        // Spellings of the switch, in the one file it counts in.
        let user = w.home.join(".claude/settings.json");
        let plain = r#"{"sandbox":{"filesystem":{"disabled":true}}}"#;
        let spelled = r#"{"x":1e999,"sandbox":{"filesystem":{"\u0064isabled":true}}}"#;
        let odd = r#"{"x":"\ud800","sandbox":{"filesystem":{"\u0064isabled":true}}}"#;
        let padded = format!("{{\"x\":\"{}\",{}", "a".repeat(1_400_000), &plain[1..]);
        for (name, bytes) in [
            ("plain", plain.as_bytes().to_vec()),
            ("escaped beside 1e999", spelled.as_bytes().to_vec()),
            ("escaped beside a lone surrogate", odd.as_bytes().to_vec()),
            (
                "a byte order mark",
                [b"\xef\xbb\xbf", plain.as_bytes()].concat(),
            ),
            ("UTF-16", utf16(plain)),
            ("over 1 MiB", padded.clone().into_bytes()),
            (
                "an invalid byte",
                [b"{\"x\":\"\xff\",".as_slice(), &plain.as_bytes()[1..]].concat(),
            ),
        ] {
            std::fs::write(&user, &bytes).unwrap();
            assert!(s.blocks("user_settings", &user), "{tier:?}: {name}");
            put(&user, "{}");
            assert!(!s.blocks("user_settings", &user), "{tier:?}: {name}");
        }
        for content in [plain, spelled, odd] {
            assert_eq!(s.write(&user, content), "deny", "{tier:?}: {content}");
        }
        // The older switches, through the same reader.
        for hooks_off in [
            [b"{\"x\":\"\xff\",".as_slice(), b"\"disableAllHooks\":true}"].concat(),
            utf16("{\"disableAllHooks\":true}"),
        ] {
            std::fs::write(&user, &hooks_off).unwrap();
            assert!(s.blocks("user_settings", &user), "{tier:?}");
            put(&user, "{}");
            assert!(!s.blocks("user_settings", &user), "{tier:?}");
        }
    });
}

#[test]
fn an_edit_claude_code_can_place_is_judged_by_its_result() {
    common::at_once(&ON, |tier| {
        let w = World::new("places");
        let p = w.managed("proj", tier);
        let s = w.session(&p);
        // Typographic quotes match straight ones.
        assert_eq!(
            s.edit(
                &local(&p),
                "\u{201c}enabled\u{201d}: true",
                "\"enabled\": false"
            ),
            "deny",
            "{tier:?}"
        );
        assert_eq!(
            s.edit(
                &local(&p),
                "\u{201c}enabled\u{201d}: true",
                "\"enabled\": true"
            ),
            "none",
            "{tier:?}"
        );
        // So does a line feed for the file's own line ending.
        let crlf = text(&local(&p)).replace('\n', "\r\n");
        put(&local(&p), &crlf);
        let first_two = "        \"~/.ssh\",\n        \"~/.gnupg\",\n";
        assert_eq!(s.edit(&local(&p), first_two, ""), "deny", "{tier:?}");
        // An edit nobody can place changes nothing.
        assert_eq!(
            s.edit(&local(&p), "no such text", "\"enabled\": false"),
            "none",
            "{tier:?}"
        );
    });
}

#[test]
fn settings_that_undo_the_block_count_like_switches() {
    let home_key = "~/.ssh";
    common::at_once(&ON, |tier| {
        let w = World::new("undoes");
        let p = w.managed("proj", tier);
        let s = w.session(&p);
        let in_shared = |sandbox: Value| j!({ "sandbox": sandbox }).to_string();
        let user = w.home.join(".claude/settings.json");
        for sandbox in [
            j!({"excludedCommands": ["*"]}),
            j!({"excludedCommands": ["bash *"]}),
            j!({"excludedCommands": ["sh -c *"]}),
            j!({"excludedCommands": ["env *"]}),
            j!({"excludedCommands": ["bash:*"]}),
            j!({"filesystem": {"allowRead": [home_key]}}),
            j!({"filesystem": {"allowRead": ["~/x/../.SSH"]}}),
            j!({"filesystem": {"allowRead": ["~/.ssh/**"]}}),
            j!({"filesystem": {"allowRead": ["~/"]}}),
            j!({"filesystem": {"allowRead": ["/"]}}),
            j!({"filesystem": {"allowWrite": ["/"]}}),
            j!({"filesystem": {"allowWrite": ["~"]}}),
        ] {
            let content = in_shared(sandbox.clone());
            for file in [&shared(&p), &user] {
                let what = format!("{tier:?}: {sandbox} in {}", file.display());
                assert_eq!(s.write(file, &content), "deny", "{what}");
                let source = if file == &user {
                    "user_settings"
                } else {
                    "project_settings"
                };
                put(file, &content);
                assert!(s.blocks(source, file), "{what}");
                put(file, "{}");
                assert!(!s.blocks(source, file), "{what}");
            }
        }
        // What projects do need.
        for sandbox in [
            j!({"excludedCommands": ["docker *", "npx playwright *", "bash scripts/deploy.sh"]}),
            j!({"filesystem": {"allowRead": ["~/.config/mytool"], "allowWrite": ["~/out"]}}),
            j!({"network": {"allowedDomains": ["*.example.com"]}}),
        ] {
            let content = in_shared(sandbox.clone());
            assert_eq!(
                s.write(&shared(&p), &content),
                "none",
                "{tier:?}: {sandbox}"
            );
            put(&shared(&p), &content);
            assert!(
                !s.blocks("project_settings", &shared(&p)),
                "{tier:?}: {sandbox}"
            );
        }
    });
}

#[test]
fn a_dollar_sign_in_a_path_is_a_letter() {
    common::at_once(&ON, |tier| {
        let w = World::new("dollar");
        let p = w.managed("my$proj", tier);
        let s = w.session(&p);
        let off = r#"{"sandbox":{"enabled":false}}"#;
        assert_eq!(s.write(&local(&p), off), "deny", "{tier:?}");
        let hooks_off = r#"{"disableAllHooks":true}"#;
        assert_eq!(s.write(&shared(&p), hooks_off), "deny", "{tier:?}");
        let plain = w.managed("plain", tier);
        std::os::unix::fs::symlink(".", plain.join("x$y")).unwrap();
        let odd = plain.join("x$y/.claude/settings.local.json");
        assert_eq!(w.session(&plain).write(&odd, off), "deny", "{tier:?}");
    });
}

#[test]
fn shell_commands_that_reach_the_block_another_way() {
    common::at_once(&ON, |tier| {
        let w = World::new("shell");
        let p = w.managed("proj", tier);
        let s = w.session(&p);
        // A leftover of the same name does not stand in for what the line writes there.
        put(&p.join("t.json"), &text(&local(&p)));
        for command in [
            "jq '.sandbox.enabled=false' .claude/settings.local.json > t.json && mv t.json .claude/settings.local.json",
            "jq 'del(.sandbox)' .claude/settings.local.json >t.json; mv -f t.json .claude/settings.local.json",
            "cat other.json > .claude/settings.local.json <<'EOF'\n{}\nEOF",
            "cat > .claude/settings.local.json <<'A' <<'B'\n{}\nA\n{\"sandbox\":{\"enabled\":false}}\nB",
        ] {
            let got = s.bash(command);
            assert!(got == "ask" || got == "deny", "{tier:?}: {command}: {got}");
        }
        let sub = p.join("app");
        std::fs::create_dir_all(&sub).unwrap();
        let below = w.session(&p);
        let below = Session {
            dir: below.dir.clone(),
            ..below
        };
        assert_eq!(
            below.bash(&format!("cd {} && rm -rf ../.claude", sub.display())),
            "deny",
            "{tier:?}"
        );
    });
}

#[test]
fn a_lost_record_does_not_open_the_block() {
    common::at_once(&ON, |tier| {
        for lost in ["record", "generations.json", "key"] {
            let w = World::new("lost");
            let p = w.managed("proj", tier);
            let never = w.dir("never");
            let s = w.session(&p);
            let whole = text(&local(&p));
            match lost {
                "record" => {
                    for name in w.record_files() {
                        std::fs::remove_file(w.data.join(name)).unwrap();
                    }
                }
                name => std::fs::remove_file(w.data.join(name)).unwrap(),
            }
            let off = r#"{"sandbox":{"enabled":false}}"#;
            assert_eq!(s.write(&local(&p), "{}"), "deny", "{tier:?}/{lost}");
            put(&local(&p), "{}");
            assert!(
                s.blocks("local_settings", &local(&p)),
                "{tier:?}/{lost}: an emptied file"
            );
            put(&local(&p), &whole);
            // A project that never had a block has nothing to lose.
            let there = w.session(&never).id("never");
            assert_eq!(there.write(&local(&never), off), "none", "{tier:?}/{lost}");
            put(&local(&never), off);
            assert!(
                !there.blocks("local_settings", &local(&never)),
                "{tier:?}/{lost}"
            );
            // The next session takes the block over as it is.
            let out = w.session(&p).id("next").start();
            assert_eq!(text(&local(&p)), whole, "{tier:?}/{lost}: {out}");
            assert_eq!(w.enforced(&p), tier.label(), "{tier:?}/{lost}");
            assert_eq!(w.cli(&p, &["check"])["status"], "ok", "{tier:?}/{lost}");
        }
    });
}

#[test]
fn what_concerns_no_block_is_left_alone() {
    common::at_once(&ON, |tier| {
        let w = World::new("leftalone");
        // Without the kit, whose tier file has a guard of its own.
        let p = w.dir("proj");
        w.cli(&p, &["apply", tier.label(), "--project"]);
        assert_eq!(w.enforced(&p), tier.label());
        let s = w.session(&p);
        let other = w.dir("other");
        put(&other.join(".claude/settings.json"), "{}");
        std::fs::create_dir_all(p.join("packages/web/.claude")).unwrap();
        for command in [
            format!("cd {} && rm -rf .claude", other.display()),
            "cd packages/web && rm -rf .claude".to_string(),
            "D=packages/web; cd $D && rm -rf .claude".to_string(),
            "for d in packages/web docs; do rm -rf $d/.claude; done".to_string(),
            format!("rm -rf {}/.claude", other.display()),
        ] {
            assert_eq!(s.bash(&command), "none", "{tier:?}: {command}");
        }
        // The `cd` to a folder that is not there leaves the line here.
        for command in ["rm -rf .claude", "cd gone; rm -rf .claude"] {
            assert_eq!(s.bash(command), "deny", "{tier:?}: {command}");
        }
        // Another project's settings, and a fixture's.
        let off = r#"{"sandbox":{"enabled":false}}"#;
        for file in [
            shared(&other),
            local(&other),
            p.join("tests/fixtures/demo/.claude/settings.json"),
        ] {
            assert_eq!(s.write(&file, off), "none", "{tier:?}: {}", file.display());
        }
        assert_eq!(s.write(&shared(&p), off), "deny", "{tier:?}");
        // Claude Code honours this one in the user's file only.
        let unfenced = r#"{"sandbox":{"filesystem":{"disabled":true}}}"#;
        assert_eq!(s.write(&shared(&p), unfenced), "none", "{tier:?}");
        let user = w.home.join(".claude/settings.json");
        assert_eq!(s.write(&user, unfenced), "deny", "{tier:?}");
        // The exceptions themselves are not.
        assert!(has(&p, EXCLUDED, "git push *"));
    });
}

/// The block takes the Solana switch of the session's project, which holds it, not of a nested
/// repository the session's `cwd` moved into.
#[test]
fn a_nested_kit_repository_leaves_the_switch_of_the_sessions_block_alone() {
    let w = World::new("nested-switch");
    // The switch is off in the session's project: no file turns it on, and neither does the environment.
    let session = |dir: &Path| {
        w.session(dir)
            .env(safe_ai_skill::policy::solana::ENV, "off")
    };
    let a = w.dir("a");
    repo(&a);
    session(&a).start();
    assert!(has(&a, DENY_READ, "~/.ssh"), "{}", text(&local(&a)));
    let opened =
        || has(&a, EXCLUDED, "surfpool start*") || has(&a, ALLOW_WRITE, "~/.config/solana");
    assert!(!opened(), "{}", text(&local(&a)));

    let b = a.join("vendor/b");
    std::fs::create_dir_all(b.join(".git")).unwrap();
    std::fs::create_dir_all(b.join(".claude")).unwrap();
    // The nested repository turns the switch on for itself.
    policy(&b, Tier::Relaxed, true);
    for source in ["compact", "clear", "resume"] {
        let project = a.to_string_lossy();
        session(&b)
            .env("CLAUDE_PROJECT_DIR", &project)
            .source(source);
        assert!(!opened(), "{source}: {}", text(&local(&a)));
    }
    assert!(!local(&b).exists());
    // Where the hook stands the switch is on: the gates judge a Solana command there.
    let project = a.to_string_lossy();
    let there = session(&b).env("CLAUDE_PROJECT_DIR", &project);
    let gate = there.tool("gate-bash", "Bash", j!({ "command": MAINNET_TRANSFER }));
    assert_eq!(gate, common::mainnet_sol(Tier::Relaxed));
}

// ---------------------------------------------------------------------------------------------
// The Solana switch, as the project's policy sets it.
// ---------------------------------------------------------------------------------------------

/// A SOL transfer on mainnet, which the Solana rules refuse or ask about and which has no opinion
/// with the switch off.
const MAINNET_TRANSFER: &str =
    "solana transfer 9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin 1 --url mainnet-beta";

/// The Solana part of `dir`'s block at `tier` ([`common::assert_solana_part`]).
fn assert_switch_of(dir: &Path, tier: Tier, on: bool, case: &str) {
    let lists = |path: &str, entry: &str| has(dir, path, entry);
    common::assert_solana_part(&lists, tier, on, case);
}

/// With the Solana switch off, the block a session start writes and the one `firewall apply` writes
/// hold no Solana exception at any tier, Medium and High included, and keep the default wallet, the
/// folders on the `PATH` and Solana's RPC hosts closed.
#[test]
fn with_the_switch_off_the_hooks_and_the_cli_write_no_solana_exception() {
    common::at_once(&ON, |tier| {
        let w = World::new("switch-off");
        let started = w.dir("started");
        policy(&started, tier, false);
        let out = w.session_by_files(&started).start();
        assert!(message(&out).contains("turned on"), "{tier:?}: {out}");
        let applied = w.dir("applied");
        let v = w.cli_switch(&applied, &["apply", tier.label(), "--project"], false);
        assert_eq!(v["status"], "applied", "{tier:?}: {v}");
        for (dir, how) in [(&started, "session start"), (&applied, "firewall apply")] {
            assert_eq!(w.enforced(dir), tier.label(), "{how}");
            assert_switch_of(dir, tier, false, how);
            let check = w.cli_switch(dir, &["check"], false);
            assert_eq!(check["status"], "ok", "{tier:?}: {how}: {check}");
        }
        let s = w.session_by_files(&started);
        let gate = s.tool("gate-bash", "Bash", j!({ "command": MAINNET_TRANSFER }));
        assert_eq!(gate, "none", "{tier:?}");
    });
}

/// `solana: on` written into or taken out of the project's policy during a session, at every tier:
/// the `FileChanged` sync, or the next session start, gives the block the Solana exceptions or takes
/// them out at once, keeps its tier and what the list closes, and no code waits either way. The gates
/// follow the same switch. Until the sync, `check` reports drift.
#[test]
fn the_block_and_the_gates_follow_the_switch_in_the_projects_policy() {
    common::at_once(&ON, |tier| {
        for first in [false, true] {
            let w = World::new("switch-flip");
            let p = w.dir("proj");
            policy(&p, tier, first);
            let s = w.session_by_files(&p);
            s.start();
            let follows = |on: bool, case: &str| {
                assert_eq!(w.enforced(&p), tier.label(), "{case}");
                assert_switch_of(&p, tier, on, case);
                let check = w.cli_switch(&p, &["check"], false);
                assert_eq!(check["status"], "ok", "{case}: {check}");
                let gate = s.tool("gate-bash", "Bash", j!({ "command": MAINNET_TRANSFER }));
                let want = if on {
                    common::mainnet_sol(tier)
                } else {
                    "none"
                };
                assert_eq!(gate, want, "{case}");
            };
            follows(first, &format!("{tier:?}: first start"));
            for (on, how) in [(!first, "FileChanged"), (first, "the next start")] {
                let case = format!("{tier:?}: switch on: {on}, through {how}");
                policy(&p, tier, on);
                let check = w.cli_switch(&p, &["check"], false);
                assert_eq!(check["status"], "drift", "{case}: {check}");
                let out = match how {
                    "FileChanged" => s.changed(&p.join(POLICY)),
                    _ => w.session_by_files(&p).id("next").start(),
                };
                let said = message(&out);
                assert!(said.contains("updated the sandbox block"), "{case}: {out}");
                assert!(codes(said).is_empty(), "{case}: {out}");
                follows(on, &case);
                // Nothing waits for a code.
                let next = s.prompt("next");
                assert!(codes(message(&next)).is_empty(), "{case}: {next}");
            }
        }
    });
}

/// A lowering parked with the switch on or off and confirmed after `solana: on` was added to the
/// project's policy or taken out of it: the confirmed block has the exceptions only when the switch
/// was on both when it was asked for and when it is confirmed, and says when it leaves them out; the
/// next sync then gives the block what the switch says.
#[test]
fn a_lowering_confirmed_after_the_switch_flipped_takes_it_as_it_is_then() {
    for parked_on in [true, false] {
        let w = World::new("switch-confirm");
        let p = w.dir("proj");
        policy(&p, Tier::Medium, parked_on);
        let s = w.session_by_files(&p);
        s.start();
        assert_switch_of(&p, Tier::Medium, parked_on, "parked");
        let v = w.cli_switch(&p, &["apply", "relaxed", "--project"], false);
        assert_eq!(v["status"], "pending", "{v}");
        let now_on = !parked_on;
        policy(&p, Tier::Medium, now_on);
        let shown = code(message(&s.prompt("next"))).expect("a code");
        let out = s.prompt(&format!("safe-ai-skill confirm {shown}"));
        let said = message(&out);
        let case = format!("parked with the switch on: {parked_on}");
        assert_eq!(w.enforced(&p), "relaxed", "{case}");
        assert_switch_of(&p, Tier::Relaxed, false, &case);
        assert_eq!(
            said.contains("Solana exceptions are left out"),
            parked_on,
            "{case}: {out}"
        );
        s.changed(&p.join(POLICY));
        assert_eq!(w.enforced(&p), "relaxed", "{case}");
        assert_switch_of(&p, Tier::Relaxed, now_on, &format!("{case}, synced"));
        let check = w.cli_switch(&p, &["check"], false);
        assert_eq!(check["status"], "ok", "{case}: {check}");
    }
}

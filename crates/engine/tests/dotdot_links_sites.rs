//! A `..` is taken as what reads the path takes it. A program that opens a path as it is given
//! (Codex's `apply_patch`, the commands a shell runs, the solana CLI, the docker daemon for a host
//! path) takes a `..` after a link from where the link leads, so these sites judge such a path
//! where its text folds and where it lands, the stricter verdict counting, and a `..` after a name
//! that is not there yet at its worst: the Codex targets (hook config, the engines, login-shell
//! files), the container guard's host paths, the session-key check of the data dir and the data
//! dir's trust. The shell's own `cd` folds `..` as text and `cd -P` takes it as the system does:
//! the credential reader, the container guard and the anchor cluster follow both. git folds a
//! pathspec's `..` as text, and so does docker compose for `-f` and `--project-directory`.

#![cfg(unix)]

mod common;

use std::path::{Path, PathBuf};

use common::{decision_label, permission_decision, Invocation, Run, TempDir};
use serde_json::{json, Value};

const KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n-----END PRIVATE KEY-----\n";
const CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\nMIIBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n-----END CERTIFICATE-----\n";

/// A home with a Codex home, Claude Code settings, a login file and credentials; a project that
/// is a git repository; the plugin's data dir; and a temporary folder with links into each, side
/// by side in one folder.
struct World {
    _root: TempDir,
    home: PathBuf,
    proj: PathBuf,
    data: PathBuf,
    temp: PathBuf,
    xdg: PathBuf,
    /// An empty folder for `PATH`: no engine is found there.
    tools: PathBuf,
}

impl World {
    fn new(tag: &str) -> World {
        let root = TempDir::new(tag);
        // Spelled as it resolves (`/var` is a link on macOS), as a user's home is.
        let base = std::fs::canonicalize(root.path()).unwrap();
        let home = base.join("home");
        let w = World {
            proj: base.join("work/proj"),
            data: home.join(".claude/plugins/data/safe-ai-skill-stbr"),
            temp: base.join("temp"),
            xdg: base.join("xdg"),
            tools: base.join("tools"),
            home,
            _root: root,
        };
        let privileged = "services:\n  s:\n    image: busybox\n    privileged: true\n";
        let plain = "services:\n  s:\n    image: busybox\n";
        let files: [(PathBuf, &str); 14] = [
            (w.home.join(".codex/sub/keep.txt"), "k"),
            (w.home.join(".codex/hooks.json"), "{}\n"),
            (w.home.join(".claude/settings.json"), "{}\n"),
            (w.home.join(".zprofile"), "# login\n"),
            (w.home.join("x/file.txt"), "x"),
            (
                w.home.join(".aws/credentials"),
                "[default]\nregion = test\n",
            ),
            (w.home.join(".ssh/known_hosts"), "\n"),
            (w.home.join("compose.yml"), privileged),
            (w.temp.join("compose.yml"), plain),
            (w.temp.join("tsub/t.txt"), "t"),
            (w.proj.join("x.pem"), KEY_PEM),
            (w.proj.join("real/x.pem"), CERT_PEM),
            (w.proj.join("real/sub/keep.txt"), "k"),
            (w.data.join("sub/keep.txt"), "k"),
        ];
        for (path, text) in files {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        for dir in [w.proj.join(".git"), w.xdg.clone(), w.tools.clone()] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let engines = Path::new(common::bin()).parent().unwrap().join("deps");
        for (name, to) in [
            ("link", w.home.join("x")),
            ("clink", w.home.join(".codex/sub")),
            ("elink", engines),
            ("dlink", w.data.join("sub")),
        ] {
            std::os::unix::fs::symlink(to, w.temp.join(name)).unwrap();
        }
        std::os::unix::fs::symlink(w.temp.join("tsub"), w.home.join("tlink")).unwrap();
        std::os::unix::fs::symlink(w.proj.join("real/sub"), w.proj.join("klink")).unwrap();
        w
    }

    fn invocation<'a>(&'a self, args: &[&str]) -> Invocation<'a> {
        Invocation::new(args)
            .plugin_data(&self.data)
            .home(&self.home)
            .cwd(&self.proj)
            .env("XDG_DATA_HOME", self.xdg.to_str().unwrap())
            .env("TMPDIR", self.temp.to_str().unwrap())
    }

    /// The stricter decision of Claude Code's Bash hooks on `command` at Relaxed: `deny`, `ask`,
    /// `allow` or empty.
    fn bash(&self, command: &str) -> String {
        let payload = json!({
            "hook_event_name": "PreToolUse",
            "cwd": self.proj,
            "tool_name": "Bash",
            "tool_input": { "command": command },
        });
        let labels: Vec<String> = ["gate-bash", "gate-bash-secrets"]
            .iter()
            .map(|hook| decision_label(&self.invocation(&[hook]).stdin(payload.to_string()).run()))
            .collect();
        ["deny", "ask", "allow"]
            .into_iter()
            .find(|d| labels.iter().any(|got| got == d))
            .unwrap_or_default()
            .to_string()
    }

    /// `adapt codex <hook>` on a Codex payload of `tool` with `input`.
    fn codex(&self, hook: &str, tool: &str, input: Value) -> Run {
        let payload = json!({
            "session_id": "019a0000-0000-7000-8000-000000000000",
            "transcript_path": null,
            "cwd": self.proj,
            "hook_event_name": "PreToolUse",
            "model": "gpt-5-codex",
            "permission_mode": "default",
            "turn_id": "turn-1",
            "tool_name": tool,
            "tool_use_id": "call_1",
            "tool_input": input,
        });
        self.invocation(&["adapt", "codex", hook])
            .env("PATH", self.tools.to_str().unwrap())
            .stdin(payload.to_string())
            .run()
    }

    /// Codex's verdict on a shell `command`, which both Bash hooks judge.
    fn codex_bash(&self, command: &str) -> String {
        let input = json!({ "command": command });
        let labels: Vec<String> = ["gate-bash", "gate-bash-secrets"]
            .iter()
            .map(|hook| codex_verdict(&self.codex(hook, "Bash", input.clone())).0)
            .collect();
        match labels.iter().any(|l| l == "deny") {
            true => "deny".to_string(),
            false => String::new(),
        }
    }
}

/// Codex's verdict (`deny` or empty) and its reason.
fn codex_verdict(run: &Run) -> (String, String) {
    assert_eq!(run.code, Some(0), "stderr: {}", run.stderr);
    if run.stdout.is_empty() {
        return (String::new(), String::new());
    }
    let json = run.json();
    let reason = json["hookSpecificOutput"]["permissionDecisionReason"].as_str();
    (
        permission_decision(&json).unwrap_or_default(),
        reason.unwrap_or_default().to_string(),
    )
}

fn patch(header: &str) -> Value {
    patch_adding(header, "x")
}

fn patch_adding(header: &str, line: &str) -> Value {
    json!({ "command": format!("*** Begin Patch\n{header}\n+{line}\n*** End Patch\n") })
}

/// A Codex write through a link and `..` is judged where it lands: Codex hook config, the
/// safe-ai-skill binary and a login-shell file, by `apply_patch` and by the shell. A `..` after
/// a name the line makes first may land on any of them. Where it lands on none, nothing is said.
#[test]
fn a_codex_write_through_a_link_and_dotdot_is_judged_where_it_lands() {
    let w = World::new("sites-codex");
    let (t, h) = (w.temp.display(), w.home.display());
    let denied = [
        (
            patch(&format!("*** Update File: {t}/clink/../hooks.json")),
            "Codex hook config",
        ),
        (
            patch(&format!("*** Add File: {t}/clink/../config.toml")),
            "Codex hook config",
        ),
        (
            patch(&format!("*** Update File: {t}/elink/../safe-ai-skill")),
            "safe-ai-skill binary",
        ),
        (
            patch(&format!("*** Update File: {t}/link/../.zprofile")),
            "login-shell startup file",
        ),
        (
            patch_adding(
                &format!("*** Update File: {t}/link/../.zshrc"),
                "export PATH=/x:$PATH",
            ),
            "shell startup file",
        ),
    ];
    for (input, why) in denied {
        let (label, reason) = codex_verdict(&w.codex("gate-tamper", "apply_patch", input.clone()));
        assert_eq!(label, "deny", "{input}");
        assert!(reason.contains(why), "{input}: {reason}");
    }
    let shell_denied = [
        format!("cp a {t}/clink/../config.toml"),
        format!("echo x >> {t}/link/../.zprofile"),
        format!("ln -s {h}/.codex/sub {t}/new && cp a {t}/new/../hooks.json"),
        format!("ln -s {h}/x {t}/new && echo x > {t}/new/../.zprofile"),
    ];
    for command in &shell_denied {
        assert_eq!(w.codex_bash(command), "deny", "{command}");
    }
    let quiet = [
        patch(&format!("*** Update File: {t}/clink/../notes.md")),
        patch(&format!("*** Update File: {t}/hooks.json")),
        patch(&format!("*** Update File: {t}/link/../notes.md")),
    ];
    for input in quiet {
        let run = w.codex("gate-tamper", "apply_patch", input.clone());
        assert_eq!(codex_verdict(&run).0, "", "{input}");
    }
    for command in [
        format!("cp a {t}/link/../notes.txt"),
        format!("ln -s {h}/x {t}/new && cp a {t}/new/../notes.txt"),
    ] {
        assert_eq!(w.codex_bash(&command), "", "{command}");
    }
}

/// A container's host path through a link and `..` is the place the daemon mounts, which is
/// judged as that place spelled out; `cd -P` moves where the link leads, plain `cd` as its text
/// folds. docker compose reads `-f` as its text folds: the file there is the one judged.
#[test]
fn a_container_host_path_through_a_link_and_dotdot_is_the_place_it_mounts() {
    let w = World::new("sites-containers");
    let (t, h) = (w.temp.display(), w.home.display());
    let pairs = [
        (
            format!("docker run --rm -v {t}/link/../.ssh:/m alpine true"),
            format!("docker run --rm -v {h}/.ssh:/m alpine true"),
        ),
        (
            format!("docker run --rm --mount type=bind,source={t}/link/../.aws,target=/m alpine true"),
            format!("docker run --rm --mount type=bind,source={h}/.aws,target=/m alpine true"),
        ),
        (
            format!("cd -P {t}/link/.. && docker run --rm -v ./.ssh:/m alpine true"),
            format!("docker run --rm -v {h}/.ssh:/m alpine true"),
        ),
        (
            format!("cd {t}/link/.. && docker run --rm -v ./.ssh:/m alpine true"),
            format!("docker run --rm -v {t}/.ssh:/m alpine true"),
        ),
        (
            format!("ln -s {h}/x {t}/new && cd -P {t}/new/.. && docker run --rm -v ./.ssh:/m alpine true"),
            format!("docker run --rm -v {h}/.ssh:/m alpine true"),
        ),
        (
            format!("docker compose -f {t}/link/../compose.yml up -d"),
            format!("docker compose -f {t}/compose.yml up -d"),
        ),
    ];
    for (through, spelled) in &pairs {
        assert_eq!(w.bash(through), w.bash(spelled), "{through}");
    }
    assert_ne!(w.bash(&pairs[0].1), "", "{}", pairs[0].1);
    let privileged = format!("docker compose -f {h}/compose.yml up -d");
    assert_ne!(w.bash(&privileged), w.bash(&pairs[5].1), "{privileged}");
    // Where a `..` steps back from a name the line makes first is not known: host-level.
    let unplaced = format!("ln -s {h} {t}/new && docker run --rm -v {t}/new/../x:/m alpine true");
    assert_ne!(w.bash(&unplaced), "", "{unplaced}");
}

/// git folds a pathspec's `..` as text: `git add klink/../x.pem` stages the project's `x.pem`, a
/// private key, not the certificate beside the link's target, and `klink/../*.pem` is `*.pem`.
#[test]
fn a_git_pathspec_folds_its_dotdot_as_text() {
    let w = World::new("sites-keyfiles");
    for (through, spelled) in [
        ("git add klink/../x.pem", "git add x.pem"),
        ("git add 'klink/../*.pem'", "git add '*.pem'"),
        ("git add ./klink/../x.pem", "git add x.pem"),
    ] {
        let want = w.bash(spelled);
        assert_ne!(want, "", "{spelled}");
        assert_eq!(w.bash(through), want, "{through}");
    }
    assert_eq!(w.bash("git add real/sub/keep.txt"), "");
}

/// The shell's `cd` folds `..` as text and `cd -P` takes it from where a link leads: the
/// credential reader judges what follows in both.
#[test]
fn the_credential_reader_follows_cd_as_the_shell_does() {
    let w = World::new("sites-creddump");
    let (t, h) = (w.temp.display(), w.home.display());
    let archive = format!("tar czf {t}/out.tgz .");
    for (through, spelled) in [
        (
            format!("cd {h}/tlink/.. && {archive}"),
            format!("cd {h} && {archive}"),
        ),
        (
            format!("cd -P {t}/link/.. && {archive}"),
            format!("cd {h} && {archive}"),
        ),
        (
            format!("ln -s {h}/x {t}/new && cd -P {t}/new/.. && {archive}"),
            format!("cd {h} && {archive}"),
        ),
    ] {
        let want = w.bash(&spelled);
        assert_ne!(want, "", "{spelled}");
        assert_eq!(w.bash(&through), want, "{through}");
    }
    assert_eq!(w.bash(&format!("cd {t} && {archive}")), "");
}

/// The cluster of an `anchor` command that names none: `cd -P` through a link and `..` goes
/// where the link leads, plain `cd` where its text folds, and the last of `-L` and `-P` counts.
#[test]
fn the_anchor_cluster_follows_cd_dash_p_where_the_link_leads() {
    use safe_ai_skill::context::{self, Context, Network};
    use safe_ai_skill::gates::bash;
    use safe_ai_skill::io::Decision;
    use safe_ai_skill::policy::tier::Tier;
    use safe_ai_skill::policy::Policy;
    let dir = TempDir::new("sites-anchor");
    for (path, cluster) in [("Anchor.toml", "localnet"), ("real/Anchor.toml", "mainnet")] {
        let path = dir.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let text = format!("[provider]\ncluster = \"{cluster}\"\nwallet = \"k.json\"\n");
        std::fs::write(path, text).unwrap();
    }
    std::fs::create_dir_all(dir.join("real/sub")).unwrap();
    std::os::unix::fs::symlink(dir.join("real/sub"), dir.join("alink")).unwrap();
    let decide = |command: &str| {
        let project_dir = dir.path().to_path_buf();
        let ctx = Context {
            network: Network::Unknown,
            anchor_network: context::network_from_anchor_toml(&project_dir)
                .unwrap_or(Network::Unknown),
            plugin_data: dir.join("data"),
            project_dir,
        };
        let mut policy = Policy::default();
        policy.runtime.tier = Tier::Relaxed;
        bash::decide(command, &ctx, &policy).0
    };
    for command in [
        "cd -P alink/.. && anchor deploy",
        "cd -L -P alink/.. && anchor deploy",
        "cd real && anchor deploy",
    ] {
        let d = decide(command);
        assert!(matches!(d, Decision::Ask { .. }), "{command}: {d:?}");
    }
    for command in [
        "cd alink/.. && anchor deploy",
        "cd -P -L alink/.. && anchor deploy",
        "anchor deploy",
    ] {
        assert_eq!(decide(command), Decision::Defer, "{command}");
    }
}

/// A session key path whose `..` steps back from a link into the data dir is in the data dir: the
/// tamper tripwire refuses the command, so no cap is counted for it. One whose `..` steps back from
/// a name that is not there yet is not placed there: the cap is still checked for the rest.
#[test]
fn a_session_key_path_through_a_link_and_dotdot_is_in_the_data_dir_where_it_lands() {
    use safe_ai_skill::datadir::DataDir;
    use safe_ai_skill::session::{self, Keys};
    let root = TempDir::new("sites-session");
    let data = root.join("data");
    let temp = root.join("temp");
    std::fs::create_dir_all(&temp).unwrap();
    let dir = DataDir {
        path: data.clone(),
        trusted: true,
    };
    session::init(1.0, &dir).unwrap();
    std::os::unix::fs::symlink(data.join("session"), temp.join("dlink")).unwrap();
    let keys = Keys::load(&data);
    assert!(keys.in_data_dir(&temp.join("dlink/../tier.json")));
    assert!(keys.in_data_dir(&temp.join("dlink/../session/x.json")));
    assert!(keys.in_data_dir(&data.join("session/../tier.json")));
    assert!(!keys.in_data_dir(&temp.join("dlink/x.json")));
    assert!(!keys.in_data_dir(&temp.join("missing/../tier.json")));
}

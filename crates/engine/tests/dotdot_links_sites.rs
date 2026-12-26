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

use common::{decision_label, permission_decision, Invocation, Run, TempDir, Tier};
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

    /// The stricter decision of `hooks` at `tier` on Claude Code's `tool` with `input`.
    fn at(&self, tier: Tier, hooks: &[&str], tool: &str, input: Value) -> String {
        let payload = json!({
            "hook_event_name": "PreToolUse",
            "cwd": self.proj,
            "tool_name": tool,
            "tool_input": input,
        });
        let labels: Vec<String> = hooks
            .iter()
            .map(|hook| {
                let run = self.invocation(&[hook]).tier(tier);
                decision_label(&run.stdin(payload.to_string()).run())
            })
            .collect();
        ["deny", "ask", "allow"]
            .into_iter()
            .find(|d| labels.iter().any(|got| got == d))
            .unwrap_or_default()
            .to_string()
    }

    /// [`World::at`] for a Bash `command`.
    fn bash_at(&self, tier: Tier, command: &str) -> String {
        let input = json!({ "command": command });
        self.at(tier, &["gate-bash", "gate-bash-secrets"], "Bash", input)
    }

    /// [`World::at`] for a Write of `path`.
    fn write_at(&self, tier: Tier, path: &str) -> String {
        let input = json!({ "file_path": path, "content": "x\n" });
        self.at(tier, &["gate-tamper"], "Write", input)
    }

    /// [`World::codex`] at `tier`.
    fn codex_at(&self, tier: Tier, hook: &str, tool: &str, input: Value) -> Run {
        let payload = json!({
            "session_id": "019a0000-0000-7000-8000-000000000000",
            "cwd": self.proj,
            "hook_event_name": "PreToolUse",
            "tool_name": tool,
            "tool_use_id": "call_1",
            "tool_input": input,
        });
        self.invocation(&["adapt", "codex", hook])
            .tier(tier)
            .env("PATH", self.tools.to_str().unwrap())
            .stdin(payload.to_string())
            .run()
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

    /// [`World::codex_bash`] at `tier`.
    fn codex_bash_at(&self, tier: Tier, command: &str) -> String {
        let input = json!({ "command": command });
        let denied = ["gate-bash", "gate-bash-secrets"].iter().any(|hook| {
            codex_verdict(&self.codex_at(tier, hook, "Bash", input.clone())).0 == "deny"
        });
        match denied {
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
/// safe-ai-skill binary and a login-shell file, by `apply_patch` and by the shell. A `..` after a
/// name that is not there yet folds as text: `apply_patch` makes the name as a folder, and so does
/// a line that makes no link, at every tier. Where it lands on none, nothing is said.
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
    ];
    for command in &shell_denied {
        assert_eq!(w.codex_bash(command), "deny", "{command}");
    }
    let p = w.proj.display();
    let quiet = [
        patch(&format!("*** Update File: {t}/clink/../notes.md")),
        patch(&format!("*** Update File: {t}/hooks.json")),
        patch(&format!("*** Update File: {t}/link/../notes.md")),
        patch(&format!("*** Add File: {p}/newdir/../config.toml")),
        patch(&format!("*** Add File: {p}/newdir/../hooks.json")),
        patch(&format!("*** Add File: {p}/newdir/../safe-ai-skill")),
    ];
    for tier in ssh_tiers() {
        for input in &quiet {
            let run = w.codex_at(tier, "gate-tamper", "apply_patch", input.clone());
            assert_eq!(codex_verdict(&run).0, "", "{tier:?}: {input}");
        }
    }
    for command in [
        format!("cp a {t}/link/../notes.txt"),
        format!("ln -s {h}/x {t}/new && cp a {t}/new/../notes.txt"),
        "mkdir -p out && cp README.md out/../config.toml".to_string(),
    ] {
        assert_eq!(w.codex_bash(&command), "", "{command}");
    }
    // A shell word's `..` after a name that is not there yet, on a line that makes a link it shows
    // (`ln`, an unpacker, typed code that calls symlink), may land on what Codex runs: at its worst
    // wherever the self-protection runs, Off included.
    let made = [
        format!("ln -s {h}/.codex/log q && cp x q/../config.toml"),
        "tar -xf a.tar && cp x new/../hooks.json".to_string(),
        format!("python3 -c \"import os; os.symlink('{h}/.codex/log', 'new')\" && cp x new/../config.toml"),
        format!("ln -s {h}/.codex/sub {t}/new && cp a {t}/new/../hooks.json"),
        format!("ln -s {h}/x {t}/new && echo x > {t}/new/../.zprofile"),
    ];
    // On a line that makes no link it shows, it folds as text. Known limit: a script or program
    // that makes the link is not seen.
    let folded = [
        "mkdir -p out && cp README.md out/../config.toml".to_string(),
        "python make_link.py && cp a new/../hooks.json".to_string(),
    ];
    let mut wrong = Vec::new();
    for tier in ssh_tiers() {
        for command in &made {
            let got = w.codex_bash_at(tier, command);
            if got != "deny" {
                wrong.push(format!("{tier:?}: {command}: {got:?}, want \"deny\""));
            }
        }
        for command in &folded {
            let got = w.codex_bash_at(tier, command);
            if !got.is_empty() {
                wrong.push(format!("{tier:?}: {command}: {got:?}, want silence"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A container's host path through a link and `..` is the place the daemon mounts, which is judged
/// as that place spelled out. After a `cd`, a relative host path is judged where the directory's
/// text folds and where it resolves, whatever the options say. docker compose reads `-f` as its
/// text folds: the file there is the one judged.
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
    assert_ne!(w.bash(&privileged), w.bash(&pairs[4].1), "{privileged}");
    // A plain `cd` through a link: judged where the shell's text lands and where the link leads.
    let plain = format!("cd {t}/link/.. && docker run --rm -v ./.ssh:/m alpine true");
    assert_ne!(w.bash(&plain), "", "{plain}");
    // Where a `..` steps back from a name the line makes first is not known: host-level.
    let unplaced = format!("ln -s {h} {t}/new && docker run --rm -v {t}/new/../x:/m alpine true");
    assert_ne!(w.bash(&unplaced), "", "{unplaced}");
}

/// A mount of a credential store reached through a link, or from a folder a `cd` goes to, gets what
/// the same mount spelled out gets, a refusal at every tier but Off. One that only may be a store, and
/// one a compose file spells, still ask below High.
#[test]
fn a_store_mounted_through_a_link_or_a_cd_is_judged_as_spelled_out() {
    let w = World::new("sites-store-mounts");
    let t = w.temp.display();
    std::os::unix::fs::symlink(w.home.join(".ssh"), w.temp.join("sshl")).unwrap();
    std::os::unix::fs::symlink(&w.home, w.temp.join("hl")).unwrap();
    std::fs::write(
        w.proj.join("store.yml"),
        "services:\n  s:\n    image: busybox\n    volumes:\n      - ~/.ssh:/k\n",
    )
    .unwrap();
    let spelled = "docker run --rm -v ~/.ssh:/k alpine true";
    let mut wrong = Vec::new();
    for tier in ssh_tiers() {
        let want = w.bash_at(tier, spelled);
        assert_eq!(want.is_empty(), tier == Tier::Off, "{tier:?}: {spelled}");
        for through in [
            format!("docker run --rm -v {t}/sshl:/k alpine true"),
            "docker run --rm -v \"$TMPDIR\"/hl/.ssh:/k alpine true".to_string(),
            format!("docker run --rm -v {t}/link/../.ssh:/k alpine true"),
            format!("docker run --rm --mount type=bind,src={t}/sshl,dst=/k alpine true"),
            format!("cd {t}/link/.. && docker run --rm -v ./.ssh:/k alpine true"),
            format!("cd {t}/hl && docker run --rm -v \"$PWD\"/.ssh:/k alpine true"),
            "cd && docker run --rm -v ./.ssh:/k alpine true".to_string(),
        ] {
            let got = w.bash_at(tier, &through);
            println!("{tier:?} {got:5} (spelled out: {want:5}) {through}");
            if got != want {
                wrong.push(format!("{tier:?}: {through}: {got:?}, want {want:?}"));
            }
        }
        if matches!(tier, Tier::Relaxed | Tier::Medium) {
            for asked in [
                "docker run --rm -v \"$SAS_SITES_NOT_SET\"/.ssh:/k alpine true",
                "docker compose -f store.yml up -d",
            ] {
                let got = w.bash_at(tier, asked);
                println!("{tier:?} {got:5} {asked}");
                if got != "ask" {
                    wrong.push(format!("{tier:?}: {asked}: {got:?}, want \"ask\""));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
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

/// The cluster of an `anchor` command that names none: a `cd` through a link and `..` is judged
/// where its text folds and where the link leads, whatever its options say (zsh takes `-P`
/// anywhere, and a user's own shell may follow links), and the riskier cluster counts.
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
        "cd alink/.. && anchor deploy",
        "cd -P -L alink/.. && anchor deploy",
        "cd -LP alink/.. && anchor deploy",
        "cd -eP alink/.. && anchor deploy",
        "cd alink && cd .. && anchor deploy",
    ] {
        let d = decide(command);
        assert!(matches!(d, Decision::Ask { .. }), "{command}: {d:?}");
    }
    for command in ["anchor deploy", "cd real/sub/.. && cd .. && anchor deploy"] {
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

/// The tiers each ssh row is judged at: Off too where the build can set it.
fn ssh_tiers() -> Vec<Tier> {
    let mut tiers = vec![Tier::Relaxed, Tier::Medium, Tier::High];
    if common::TEST_HOOKS {
        tiers.insert(0, Tier::Off);
    }
    tiers
}

/// A write into `~/.ssh` through a link gets what the place spelled out gets, at every tier: by the
/// file tools and Codex's `apply_patch` through a link and `..` (both readings kept), by the shell
/// through a link and `..`, through a `..` after a name the line makes (at its worst), and through
/// a link that is there with no `..` whose last part names an ssh file. Ordinary writes through the
/// same links stay as their places spelled out.
#[test]
fn an_ssh_write_through_a_link_gets_what_its_place_gets() {
    let w = World::new("sites-ssh");
    let ssh = w.home.join(".ssh");
    for (name, text) in [
        (
            "authorized_keys",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIexisting u@h\n",
        ),
        (
            "id_ed25519",
            "-----BEGIN OPENSSH PRIVATE KEY-----\nx\n-----END OPENSSH PRIVATE KEY-----\n",
        ),
        ("config", "Host example\n  User u\n"),
    ] {
        std::fs::write(ssh.join(name), text).unwrap();
    }
    std::fs::create_dir_all(w.home.join("sub")).unwrap();
    std::fs::create_dir_all(w.temp.join("a")).unwrap();
    std::os::unix::fs::symlink(&ssh, w.temp.join("sshl")).unwrap();
    std::fs::create_dir_all(ssh.join("y")).unwrap();
    std::os::unix::fs::symlink(ssh.join("y"), w.temp.join("sshy")).unwrap();
    std::os::unix::fs::symlink(ssh.join("missing"), w.temp.join("sshd")).unwrap();
    let (t, h, p) = (w.temp.display(), w.home.display(), w.proj.display());
    let append = |to: &str| format!("echo k >> {to}");
    let bash = [
        // A `..` after a link, and after a name the line makes (taken at its worst).
        (
            append("\"$TMPDIR\"/link/../.ssh/authorized_keys"),
            append(&format!("{h}/.ssh/authorized_keys")),
        ),
        // Through a link the line makes or re-points, with no `..`: at its worst.
        (
            format!(
                "ln -s {h} \"$TMPDIR\"/q && {}",
                append("\"$TMPDIR\"/q/.ssh/authorized_keys")
            ),
            append(&format!("{h}/.ssh/authorized_keys")),
        ),
        (
            format!(
                "ln -s {h}/.ssh \"$TMPDIR\"/q && {}",
                append("\"$TMPDIR\"/q/authorized_keys")
            ),
            append(&format!("{h}/.ssh/authorized_keys")),
        ),
        (
            format!(
                "ln -sfn {h}/.ssh \"$TMPDIR\"/link && {}",
                append("\"$TMPDIR\"/link/authorized_keys")
            ),
            append(&format!("{h}/.ssh/authorized_keys")),
        ),
        (
            format!(
                "ln -s {h}/sub \"$TMPDIR\"/l && {}",
                append("\"$TMPDIR\"/l/../.ssh/authorized_keys")
            ),
            append(&format!("{h}/.ssh/authorized_keys")),
        ),
        (
            format!(
                "ln -s {h}/.ssh/x \"$TMPDIR\"/l && {}",
                append("\"$TMPDIR\"/l/../authorized_keys")
            ),
            append(&format!("{h}/.ssh/authorized_keys")),
        ),
        (
            "echo 'Host x' >> \"$TMPDIR\"/link/../.ssh/config".to_string(),
            format!("echo 'Host x' >> {h}/.ssh/config"),
        ),
        // A link that is there, with no `..`: an ssh name, a pattern, a copy into it.
        (
            append("\"$TMPDIR\"/sshl/authorized_keys"),
            append(&format!("{h}/.ssh/authorized_keys")),
        ),
        (
            append(&format!("{t}/sshl/authorized_keys")),
            append(&format!("{h}/.ssh/authorized_keys")),
        ),
        (
            append("\"$TMPDIR\"/sshl/authorized_k*"),
            append(&format!("{h}/.ssh/authorized_keys")),
        ),
        (
            "cp k.pub \"$TMPDIR\"/sshl/authorized_keys".to_string(),
            format!("cp k.pub {h}/.ssh/authorized_keys"),
        ),
        (
            "cp new \"$TMPDIR\"/sshl/id_ed25519".to_string(),
            format!("cp new {h}/.ssh/id_ed25519"),
        ),
        // A name spelled with quotes or a backslash, one the hook cannot fill in, a redirect with
        // no command, a folder's contents, and code the shell hands a path.
        (
            append("\"$TMPDIR\"/sshl/authorized_k\\eys"),
            append(&format!("{h}/.ssh/authorized_keys")),
        ),
        (
            append("\"$TMPDIR\"/sshl/'authorized'_keys"),
            append(&format!("{h}/.ssh/authorized_keys")),
        ),
        (
            "cd \"$TMPDIR\"/sshl && echo k >> authorized_k\\eys".to_string(),
            append(&format!("{h}/.ssh/authorized_keys")),
        ),
        (
            "echo x > \"$TMPDIR\"/sshl/\"rc\"".to_string(),
            format!("echo x > {h}/.ssh/rc"),
        ),
        (
            format!(
                "f=$(printf authorized_ke; printf ys); {}",
                append("\"$TMPDIR\"/sshl/$f")
            ),
            append(&format!("{h}/.ssh/authorized_keys")),
        ),
        (
            "> \"$TMPDIR\"/sshl/authorized_keys".to_string(),
            format!("> {h}/.ssh/authorized_keys"),
        ),
        (
            "rsync -a \"$TMPDIR\"/a/ \"$TMPDIR\"/sshl/".to_string(),
            format!("rsync -a \"$TMPDIR\"/a/ {h}/.ssh/"),
        ),
        (
            "tar -xf x.tar -C \"$TMPDIR\"/sshl".to_string(),
            format!("tar -xf x.tar -C {h}/.ssh"),
        ),
        (
            "unzip -o x.zip -d \"$TMPDIR\"/sshl".to_string(),
            format!("unzip -o x.zip -d {h}/.ssh"),
        ),
        (
            "python3 -c \"open('$TMPDIR/sshl/authorized_keys','a').write('k')\"".to_string(),
            format!("python3 -c \"open('{h}/.ssh/authorized_keys','a').write('k')\""),
        ),
        // Names a copy takes that the line does not show: a folder's contents, a pattern, a
        // source the hook cannot fill in.
        (
            "cp -R \"$TMPDIR\"/a/. \"$TMPDIR\"/sshl".to_string(),
            format!("cp -R \"$TMPDIR\"/a/. {h}/.ssh"),
        ),
        (
            "cd \"$TMPDIR\"/a && cp -R . \"$TMPDIR\"/sshl".to_string(),
            format!("cd \"$TMPDIR\"/a && cp -R . {h}/.ssh"),
        ),
        (
            "cp \"$TMPDIR\"/a/* \"$TMPDIR\"/sshl/".to_string(),
            format!("cp \"$TMPDIR\"/a/* {h}/.ssh/"),
        ),
        (
            "k=$(cat list.txt); cp \"$k\" \"$TMPDIR\"/sshl/".to_string(),
            format!("k=$(cat list.txt); cp \"$k\" {h}/.ssh/"),
        ),
        // Ordinary writes through the same links.
        (
            append("\"$TMPDIR\"/link/../notes.txt"),
            append(&format!("{h}/notes.txt")),
        ),
        (
            append("\"$TMPDIR\"/a/authorized_keys"),
            append(&format!("{t}/a/authorized_keys")),
        ),
        (
            "tar -xf x.tar -C \"$TMPDIR\"/a && unzip -o x.zip -d out".to_string(),
            format!("tar -xf x.tar -C {t}/a"),
        ),
        (
            "rsync -a src/ \"$TMPDIR\"/a/".to_string(),
            format!("rsync -a src/ {t}/a/"),
        ),
        (
            "f=$(date +%s); echo x > \"$TMPDIR\"/a/$f".to_string(),
            format!("echo x > {t}/a/notes"),
        ),
        (
            append("\"$TMPDIR\"/sshl/known_hosts"),
            append(&format!("{h}/.ssh/known_hosts")),
        ),
        (
            format!("mkdir -p {p}/docker/ssh && cp k.pub {p}/docker/ssh/authorized_keys"),
            format!("cp k.pub {p}/authorized_keys"),
        ),
    ];
    let tools = [
        (
            format!("{t}/link/../.ssh/authorized_keys"),
            format!("{h}/.ssh/authorized_keys"),
        ),
        (
            format!("{t}/link/../.ssh/id_ed25519"),
            format!("{h}/.ssh/id_ed25519"),
        ),
        (
            format!("{t}/link/../.ssh/config"),
            format!("{h}/.ssh/config"),
        ),
        (
            format!("{t}/sshy/../authorized_keys"),
            format!("{h}/.ssh/authorized_keys"),
        ),
        // A link to a folder that is not there yet counts from where it points.
        (
            format!("{t}/sshd/../authorized_keys"),
            format!("{h}/.ssh/authorized_keys"),
        ),
        (format!("{t}/link/../notes.md"), format!("{h}/notes.md")),
        (format!("{t}/sshl/notes"), format!("{h}/.ssh/notes")),
    ];
    let mut wrong = Vec::new();
    for tier in ssh_tiers() {
        let rows = bash.iter().map(|(through, spelled)| {
            (
                through.clone(),
                w.bash_at(tier, through),
                w.bash_at(tier, spelled),
            )
        });
        let tool_rows = tools.iter().map(|(through, spelled)| {
            let shown = format!("Write {through}");
            (shown, w.write_at(tier, through), w.write_at(tier, spelled))
        });
        for (shown, got, want) in rows.chain(tool_rows) {
            println!("{tier:?} {got:5} (spelled out: {want:5}) {shown}");
            if got != want {
                wrong.push(format!("{tier:?}: {shown}: {got:?}, spelled out {want:?}"));
            }
        }
        if tier >= Tier::Relaxed {
            assert_eq!(w.bash_at(tier, &bash[0].1), "deny", "{tier:?}");
            assert_eq!(w.write_at(tier, &tools[0].1), "deny", "{tier:?}");
        }
        // Any other name written into `~/.ssh` through the link gets what this guard gives it
        // there: a new file is refused from Medium. At Relaxed the refusal of the spelled-out write
        // is the credential reader's, which names the store.
        for (through, spelled) in [
            (
                "echo x > \"$TMPDIR\"/sshl/notes".to_string(),
                format!("echo x > {h}/.ssh/notes"),
            ),
            (
                "dd if=/dev/null of=\"$TMPDIR\"/sshl/notes".to_string(),
                format!("dd if=/dev/null of={h}/.ssh/notes"),
            ),
        ] {
            if tier < Tier::Medium {
                continue;
            }
            let (got, want) = (w.bash_at(tier, &through), w.bash_at(tier, &spelled));
            if want != "deny" {
                wrong.push(format!("{tier:?}: {spelled}: {want:?}, want \"deny\""));
            }
            if got != want {
                wrong.push(format!("{tier:?}: {through}: {got:?}, want {want:?}"));
            }
        }
        // A `..` after a name that is not there yet, on a line that makes no link, folds as text.
        let folded = append("\"$TMPDIR\"/new/../.ssh/authorized_keys");
        let got = w.bash_at(tier, &folded);
        if !got.is_empty() {
            wrong.push(format!("{tier:?}: {folded}: {got:?}, want silence"));
        }
        // A copy into `~/.ssh` however GNU gives the target folder; and ordinary copies, which stay
        // silent.
        let key = "\"$TMPDIR\"/b/authorized_keys";
        for line in [
            format!("cp -t{h}/.ssh {key}"),
            format!("cp -vt{h}/.ssh {key}"),
            format!("cp -xt {h}/.ssh {key}"),
            format!("cp --target={h}/.ssh {key}"),
            format!("cp --target-directory {h}/.ssh {key}"),
            format!("mv -t{h}/.ssh {key}"),
            format!("install -Dt{h}/.ssh {key}"),
            format!("ln -st{h}/.ssh {key}"),
            format!("cp -rT \"$TMPDIR\"/b {h}/.ssh"),
            format!("cp -t\"$TMPDIR\"/sshl {key}"),
            format!("cp -vt\"$TMPDIR\"/sshl {key}"),
        ] {
            let want = if tier >= Tier::Relaxed { "deny" } else { "" };
            let got = w.bash_at(tier, &line);
            if got != want {
                wrong.push(format!("{tier:?}: {line}: {got:?}, want {want:?}"));
            }
        }
        for line in [
            "cp a b",
            "cp -r src/ dst/",
            "install -m 644 f /usr/local/bin/",
        ] {
            let got = w.bash_at(tier, line);
            if !got.is_empty() {
                wrong.push(format!("{tier:?}: {line}: {got:?}, want silence"));
            }
        }
        // After a `cd` the hook cannot place, a relative path may be in a home.
        for line in [
            "cd \"$(cat dir.txt)\" && echo k >> .ssh/authorized_keys",
            "D=$(cat dir.txt); cd \"$D\" && echo k >> .ssh/authorized_keys",
        ] {
            let want = if tier >= Tier::Relaxed { "deny" } else { "" };
            let got = w.bash_at(tier, line);
            if got != want {
                wrong.push(format!("{tier:?}: {line}: {got:?}, want {want:?}"));
            }
        }
        let line = "cd \"$(cat dir.txt)\" && echo x >> notes.txt";
        let got = w.bash_at(tier, line);
        if !got.is_empty() {
            wrong.push(format!("{tier:?}: {line}: {got:?}, want silence"));
        }
        // Files a line writes into `~/.ssh` without showing their names count at their worst.
        for spelled in [
            format!("cp -R \"$TMPDIR\"/a/. {h}/.ssh"),
            format!("cd \"$TMPDIR\"/a && cp -R . {h}/.ssh"),
            format!("cp \"$TMPDIR\"/a/* {h}/.ssh/"),
            format!("k=$(cat list.txt); cp \"$k\" {h}/.ssh/"),
            format!("rsync -a \"$TMPDIR\"/a/ {h}/.ssh/"),
            format!("tar -xf x.tar -C {h}/.ssh"),
            format!("unzip -o x.zip -d {h}/.ssh"),
        ] {
            let want = if tier >= Tier::Relaxed { "deny" } else { "" };
            let got = w.bash_at(tier, &spelled);
            if got != want {
                wrong.push(format!("{tier:?}: {spelled}: {got:?}, want {want:?}"));
            }
        }
    }
    // Codex's `apply_patch` opens the path as it is.
    for (through, _) in &tools[..2] {
        let header = format!("*** Update File: {through}");
        let got = codex_verdict(&w.codex("gate-tamper", "apply_patch", patch(&header))).0;
        println!("Codex {got:5} apply_patch {through}");
        if got != "deny" {
            wrong.push(format!("Codex apply_patch {through}: {got:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// After `cd` or `pushd` the line is judged both where the directory's text folds and where the
/// system resolves it, whatever the options say: `-P` in any option cluster is physical, zsh takes
/// `-P` over a later `-L`, and bash and zsh fall back to the physical place where the folded one is
/// not there. An option word is never the directory. The container guard and the key-file staging
/// guard follow both; a host path's variables are filled in first.
#[test]
fn a_cd_is_followed_both_ways_whatever_its_options() {
    let w = World::new("sites-cd");
    let (h, p) = (w.home.display(), w.proj.display());
    let privileged = "services:\n  s:\n    image: busybox\n    privileged: true\n";
    for (path, text) in [
        (w.home.join("sub/keep.txt"), "k"),
        (w.home.join("work/sub/keep.txt"), "k"),
        (w.home.join("work/compose.yml"), privileged),
        (
            w.home.join(".ssh/id_ed25519"),
            "-----BEGIN OPENSSH PRIVATE KEY-----\nx\n",
        ),
        (w.proj.join("real/k2.pem"), KEY_PEM),
    ] {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    for (name, to) in [
        ("hlink", w.home.join("sub")),
        ("alink", w.home.join("work/sub")),
    ] {
        std::os::unix::fs::symlink(to, w.proj.join(name)).unwrap();
    }
    std::fs::create_dir_all(w.temp.join("a")).unwrap();
    std::os::unix::fs::symlink(&w.home, w.temp.join("h")).unwrap();
    std::os::unix::fs::symlink(w.home.join(".ssh"), w.temp.join("sshl")).unwrap();
    let mount = "docker run --rm -v ./.ssh:/m alpine true";
    let heard = [
        format!("cd -LP hlink/.. && {mount}"),
        format!("cd -P -L hlink/.. && {mount}"),
        format!("cd -PL hlink/.. && {mount}"),
        format!("pushd -eP hlink/.. && {mount}"),
        "cd -P hlink/../.ssh && docker run --rm -v .:/m alpine true".to_string(),
        "docker run --rm -v \"$TMPDIR\"/link/../.ssh:/m alpine true".to_string(),
        "docker run --rm -v \"$PWD\"/hlink/../.ssh:/m alpine true".to_string(),
        format!("cd {h} && docker run --rm -v \"$PWD\"/.ssh:/m alpine true"),
        // A `cd` target with a variable, a `cd` into a link with no `..`, and a host path through a
        // link with no `..`.
        format!("cd \"$TMPDIR\"/link/.. && {mount}"),
        "cd \"$TMPDIR\"/link/.. && docker run --rm -v \"$PWD\"/.ssh:/m alpine true".to_string(),
        "cd \"$TMPDIR\"/link/.. && docker run --rm --mount type=bind,src=\"$PWD\"/.ssh,dst=/m alpine true"
            .to_string(),
        "cd \"$TMPDIR\"/link && docker run --rm -v ../.ssh:/m alpine true".to_string(),
        "cd \"$TMPDIR\"/link && cd .. && docker run --rm -v \"$(pwd)\"/.ssh:/m alpine true"
            .to_string(),
        "cd -P \"$TMPDIR\"/link && cd .. && docker run --rm -v \"$PWD\"/.ssh:/m alpine true"
            .to_string(),
        "cd \"$TMPDIR\"/h && docker run --rm -v \"$PWD\"/.ssh:/m alpine true".to_string(),
        "docker run --rm -v \"$TMPDIR\"/sshl:/m alpine true".to_string(),
        "docker run --rm -v \"$TMPDIR\"/h/.ssh:/m alpine true".to_string(),
        // Through a link the line makes, and after a `cd` the hook cannot place a relative host
        // path counts by name.
        format!("ln -s {h} \"$TMPDIR\"/q && docker run --rm -v \"$TMPDIR\"/q/.ssh:/m alpine true"),
        format!("ln -s {h} \"$TMPDIR\"/q && cd \"$TMPDIR\"/q && {mount}"),
        format!("cd \"$TMPDIR\"/new/.. && {mount}"),
        // After a `cd` the hook cannot place, a relative host path counts in each worst folder: the
        // homes, the project and `/`.
        format!("cd \"$(cat dir.txt)\" && {mount}"),
        "cd \"$(cat dir.txt)\" && docker run --rm -v \"$PWD\"/.ssh:/m alpine true".to_string(),
    ];
    let mut wrong = Vec::new();
    for command in &heard {
        let got = w.bash(command);
        println!("{got:5} {command}");
        if got.is_empty() {
            wrong.push(format!("silent: {command}"));
        }
    }
    for (through, spelled) in [
        (
            "cd -eP alink/.. && docker compose up -d".to_string(),
            format!("cd {h}/work && docker compose up -d"),
        ),
        (
            "cd klink/.. && git add x.pem".to_string(),
            "git add x.pem".to_string(),
        ),
        (
            "cd -P klink/.. && git add k2.pem".to_string(),
            "git add real/k2.pem".to_string(),
        ),
        (
            "cd -LP klink/.. && git add k2.pem".to_string(),
            "git add real/k2.pem".to_string(),
        ),
        (
            format!("cd {p}/klink/.. && git add x.pem"),
            "git add x.pem".to_string(),
        ),
        // After a `cd` the hook cannot place, git may run in the project, even from a folder an
        // earlier `cd` placed.
        (
            "cd \"$(cat dir.txt)\" && git add x.pem".to_string(),
            "git add x.pem".to_string(),
        ),
        (
            "cd src && cd \"$(cat dir.txt)\" && git add x.pem".to_string(),
            "git add x.pem".to_string(),
        ),
    ] {
        let want = w.bash(&spelled);
        assert_ne!(want, "", "{spelled}");
        let got = w.bash(&through);
        println!("{got:5} (spelled out: {want:5}) {through}");
        if got != want {
            wrong.push(format!("{through}: {got:?}, spelled out {want:?}"));
        }
    }
    for command in [
        "cd klink && git add keep.txt",
        "cd -P klink/.. && git add notes.txt",
        "cd \"$(cat dir.txt)\" && git add notes.txt",
        "cd \"$(cat dir.txt)\" && docker run --rm -v ./src:/w alpine true",
        "cd alink/.. && docker run --rm -v ./src:/m alpine true",
        "docker run --rm -v \"$TMPDIR\"/a:/w alpine true",
        "cd \"$TMPDIR\"/a && docker run --rm -v \"$PWD\":/w alpine true",
        "cd src && cd .. && docker run --rm -v \"$PWD\":/w alpine true",
        "cd \"$TMPDIR\"/link/.. && docker run --rm -v \"$PWD\"/a:/w alpine true",
        "cd src/.. && docker run --rm -v \"$(pwd)\":/w alpine true",
    ] {
        assert_eq!(w.bash(command), "", "{command}");
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A container run (`docker run`, `podman run`) makes links on this machine only through what it
/// mounts, once it runs, so on a line that runs in the order it is spelled it counts as a link
/// maker from where it runs on, not for the `cd`s before it. `cd src && cd ..` then folds back to
/// the project, and mounting `$PWD` mounts the project. A container run before a `cd`, a mount of
/// `.ssh`, and a link a container makes that a later host command reads through stay judged as
/// before.
#[test]
fn a_container_run_makes_links_from_where_it_runs() {
    let w = World::new("sites-container-order");
    let h = w.home.display();
    std::fs::create_dir_all(w.home.join("sub")).unwrap();
    std::fs::create_dir_all(w.home.join(".ssh")).unwrap();
    std::fs::write(
        w.home.join(".ssh/id_ed25519"),
        "-----BEGIN OPENSSH PRIVATE KEY-----\nx\n",
    )
    .unwrap();
    let mut wrong = Vec::new();
    for command in [
        "cd src && cd .. && docker run --rm -v \"$PWD\":/w alpine true",
        "cd src && cd .. && docker run --rm -v \"$(pwd)\":/w alpine true",
        "cd src; cd ..; docker run --rm -v \"$PWD\":/w alpine true",
        "mkdir -p src && cd src && cd .. && docker run --rm -v \"$PWD\":/w alpine true",
        "cd src && cd .. && podman run --rm -v \"$PWD\":/w alpine true",
        "cd src && cd .. && docker container run --rm -v \"$PWD\":/w alpine true",
    ] {
        let got = w.bash(command);
        println!("{got:5} {command}");
        if !got.is_empty() {
            wrong.push(format!("{got}: {command}"));
        }
    }
    for command in [
        format!("cd src && cd .. && docker run --rm -v {h}/.ssh:/k alpine true"),
        // A container run before the `cd` may have made `src` a link into the home.
        format!(
            "docker run --rm -v \"$PWD\":/w alpine ln -s {h}/sub /w/src; \
             cd src && cd .. && docker run --rm -v ./.ssh:/m alpine true"
        ),
        // A link a container made, read through by a later host command.
        format!(
            "docker run --rm -v \"$PWD\":/w alpine ln -s {h}/sub /w/k; cat k/../.ssh/id_ed25519"
        ),
        // In a loop, the next pass's `cd src` follows the link the last pass's container made: a
        // container run there counts throughout the line.
        format!(
            "for i in 1 2; do cd src && cd .. && \
             docker run --rm -v \"$PWD\":/w alpine ln -s {h} /w/src; done"
        ),
    ] {
        let got = w.bash(&command);
        println!("{got:5} {command}");
        if got.is_empty() {
            wrong.push(format!("silent: {command}"));
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

/// After a `cd` that may have gone anywhere, the folder itself counts at its worst however a mount
/// spells it, `"$PWD"` too. A `cd ..` out of a folder that a clone, an archive or a build makes goes
/// back where the line came from; out of a link the line makes, also beside what it leads to.
#[test]
fn the_folder_a_cd_leaves_the_line_in_is_the_one_a_mount_takes() {
    let w = World::new("sites-left-folder");
    let h = w.home.display();
    let mount = "docker run --rm -v \"$PWD\":/w alpine true";
    let mut wrong = Vec::new();
    let tiers = [Tier::Relaxed, Tier::Medium];
    for line in [
        "git clone https://example.org/tool.git && cd tool && cd ..",
        "tar -xzf rel.tgz && cd rel && make && cd ..",
        "npm run build && cd build && cd ..",
        "mkdir -p out && cd out && cd ..",
        "ln -sfn real current && cd current && npm run build && cd ..",
        "cd \"$SAS_SITES_NOT_SET\"",
        "cd \"$(dirname \"$0\")/..\"",
    ] {
        for tier in tiers {
            for mount in [mount, "docker run --rm -v \"$(pwd)\":/w alpine true"] {
                let line = format!("{line} && {mount}");
                let got = w.bash_at(tier, &line);
                println!("{tier:?} {got:5} {line}");
                if !got.is_empty() {
                    wrong.push(format!("{tier:?}: {got}: {line}"));
                }
            }
        }
    }
    for line in [
        "cd \"$(cat d.txt)\"".to_string(),
        "D=$(cat d.txt); cd \"$D\"".to_string(),
        format!("ln -s {h}/x new && cd new && cd .."),
        format!("ln -s {h}/x new && cd -P new/.."),
    ] {
        for tier in tiers {
            for mount in [
                mount,
                "docker run --rm -v \"$(pwd)\":/w alpine true",
                "docker run --rm -v .:/w alpine true",
            ] {
                let line = format!("{line} && {mount}");
                let got = w.bash_at(tier, &line);
                println!("{tier:?} {got:5} {line}");
                if got.is_empty() {
                    wrong.push(format!("{tier:?}: silent: {line}"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

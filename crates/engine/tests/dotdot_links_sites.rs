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
            .map(|hook| {
                let run = self.invocation(&[hook]).stdin(payload.to_string()).run();
                // Shown when the test fails: which guard says what.
                if !run.stdout.is_empty() {
                    println!("{command}\n    {hook}: {}", run.stdout.trim());
                }
                decision_label(&run)
            })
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
    // `src` is a folder: a `..` after it lands back in the project either way.
    for dir in [w.temp.join("a"), w.proj.join("src")] {
        std::fs::create_dir_all(dir).unwrap();
    }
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
        format!("ln -s \"$(cat dir.txt)\" \"$TMPDIR\"/new && cd \"$TMPDIR\"/new/.. && {mount}"),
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
        // No link on the line: the folder it spells.
        "bash x.sh && cd \"$TMPDIR\"/new/.. && docker run --rm -v ./.ssh:/m alpine true",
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

/// A word the shell expands is read as it expands it: a `cd` target, compose's `-f` and
/// `--project-directory` and `git -C` with their variables filled in and a pattern by what it
/// matches, through its links too; one the hook cannot fill in at its worst, and after a `cd` the
/// hook cannot place, compose's default file in each worst folder. Quoted, a pattern is a name as
/// it is.
#[test]
fn a_word_the_shell_expands_is_read_as_it_expands_it() {
    let w = World::new("sites-expand");
    let (t, h) = (w.temp.display(), w.home.display());
    let privileged = "services:\n  s:\n    image: busybox\n    privileged: true\n";
    for path in [
        w.temp.join("c/compose.yml"),
        w.home.join("work/compose.yml"),
    ] {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, privileged).unwrap();
    }
    std::fs::create_dir_all(w.temp.join("ab")).unwrap();
    for (name, to) in [("cl", w.home.join("work")), ("pl", w.proj.clone())] {
        std::os::unix::fs::symlink(to, w.temp.join(name)).unwrap();
    }
    let mut wrong = Vec::new();
    for (through, spelled) in [
        (
            "cd \"$TMPDIR\"/c? && docker compose up -d".to_string(),
            format!("cd {h}/work && docker compose up -d"),
        ),
        (
            "docker compose -f \"$TMPDIR\"/c/compose.yml up -d".to_string(),
            format!("docker compose -f {t}/c/compose.yml up -d"),
        ),
        (
            "docker compose -f \"$TMPDIR\"/c?/compose.yml up -d".to_string(),
            format!("docker compose -f {h}/work/compose.yml up -d"),
        ),
        (
            "docker compose --project-directory \"$TMPDIR\"/c up -d".to_string(),
            format!("docker compose --project-directory {t}/c up -d"),
        ),
        (
            "cd \"$(cat dir.txt)\" && docker compose up -d".to_string(),
            format!("cd {h} && docker compose up -d"),
        ),
        (
            "cd \"$TMPDIR\"/p? && git add x.pem".to_string(),
            "git add x.pem".to_string(),
        ),
        (
            "git -C \"$TMPDIR\"/pl add x.pem".to_string(),
            "git add x.pem".to_string(),
        ),
        (
            "git -C \"$(cat dir.txt)\" add x.pem".to_string(),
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
        // Nothing new at Off: what the place spelled out gets there.
        if common::TEST_HOOKS {
            let (got, want) = (
                w.bash_at(Tier::Off, &through),
                w.bash_at(Tier::Off, &spelled),
            );
            if got != want {
                wrong.push(format!("Off: {through}: {got:?}, spelled out {want:?}"));
            }
        }
    }
    for command in [
        "cd \"$TMPDIR\"/a? && docker run --rm -v \"$PWD\":/w alpine true",
        "docker compose -f \"$TMPDIR\"/compose.yml up -d",
        "docker compose -f \"$TMPDIR/c?/compose.yml\" up -d",
        "cd \"$TMPDIR/c?\" && docker compose up -d",
        "cd \"$TMPDIR\"/p? && git add notes.txt",
        "git -C \"$TMPDIR\"/pl add notes.txt",
        "git -C \"$(cat dir.txt)\" add notes.txt",
    ] {
        let got = w.bash(command);
        println!("{got:5} {command}");
        if !got.is_empty() {
            wrong.push(format!("{command}: {got:?}, want silent"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The container and key-file guards follow a line's `cd`s with the shared reader every guard uses:
/// `cd -`, `popd` and a `cd` inside `( … )` leave the shell where the shell is, and so does
/// `cd "$D"` with nothing setting `D`.
#[test]
fn a_cd_is_read_as_the_shared_reader_reads_it() {
    let w = World::new("sites-cdread");
    let h = w.home.display();
    let mut wrong = Vec::new();
    for (through, spelled) in [
        (
            format!("cd {h}/x && cd - && git add x.pem"),
            "git add x.pem",
        ),
        (
            format!("pushd {h}/x && popd && git add x.pem"),
            "git add x.pem",
        ),
        (format!("(cd {h}/x) && git add x.pem"), "git add x.pem"),
        (
            "cd \"$SAS_SITES_NOT_SET\" && git add x.pem".to_string(),
            "git add x.pem",
        ),
    ] {
        let want = w.bash(spelled);
        assert_ne!(want, "", "{spelled}");
        let got = w.bash(&through);
        println!("{got:5} (spelled out: {want:5}) {through}");
        if got != want {
            wrong.push(format!("{through}: {got:?}, spelled out {want:?}"));
        }
    }
    let mount = "docker run --rm -v .:/w alpine true";
    for command in [
        format!("cd {h} && cd - && {mount}"),
        format!("pushd {h} && popd && {mount}"),
        format!("(cd {h}) && {mount}"),
        // A variable nothing sets names no folder by itself, quoted or not.
        format!("cd \"$SAS_SITES_NOT_SET\" && {mount}"),
        format!("cd $SAS_SITES_NOT_SET && {mount}"),
    ] {
        let got = w.bash(&command);
        println!("{got:5} {command}");
        if !got.is_empty() {
            wrong.push(format!("{command}: {got:?}, want silent"));
        }
    }
    // Where the shell does go: the home.
    for command in [
        format!("cd {h} && {mount}"),
        format!("cd {h} && cd - && cd - && {mount}"),
    ] {
        let got = w.bash(&command);
        println!("{got:5} {command}");
        if got.is_empty() {
            wrong.push(format!("{command}: silent"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// After a `cd` into a folder that a variable nothing sets names, what the line spells out counts in
/// every guard, whether it takes the line as part of a session whose variables it cannot see (the ssh
/// and container guards) or as all there is (the delete guard): `.ssh` is the user's, and the folder
/// itself is none. So it is with the variable in a path, tested before, or set from what the hook
/// cannot read.
#[test]
fn what_is_spelled_out_after_an_unset_cd_counts_in_every_guard() {
    let w = World::new("sites-lonevar");
    let mut wrong = Vec::new();
    let d = "\"$SAS_SITES_NOT_SET\"";
    for command in [
        format!("cd {d} && docker run --rm -v .:/w alpine true"),
        format!("cd {d} && rm -rf dist"),
        format!("cd {d} && echo k >> notes.txt"),
    ] {
        let got = w.bash(&command);
        println!("{got:5} {command}");
        if !got.is_empty() {
            wrong.push(format!("{command}: {got:?}, want silent"));
        }
    }
    for cd in [
        format!("cd {d}"),
        "cd \"${SAS_SITES_NOT_SET}\"".to_string(),
        "cd $SAS_SITES_NOT_SET".to_string(),
        format!("cd {d}/x"),
        format!("[ -n {d} ] && cd {d}"),
        "D=$(cat dir.txt); cd \"$D\"".to_string(),
    ] {
        for then in ["echo k >> .ssh/authorized_keys", "rm -rf .ssh"] {
            let command = format!("{cd} && {then}");
            let got = w.bash(&command);
            println!("{got:5} {command}");
            if got.is_empty() {
                wrong.push(format!("{command}: silent"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A `cd` that `CDPATH` sends into the ssh folder reads what the folder spelled out reads, whatever
/// spells the home in it, and a login file written after it is refused.
#[test]
fn a_cd_through_cdpath_reads_and_writes_as_spelled_out() {
    let w = World::new("sites-cdpath-home");
    std::fs::create_dir_all(w.home.join(".ssh")).unwrap();
    let key = "-----BEGIN OPENSSH PRIVATE KEY-----\nx\n";
    std::fs::write(w.home.join(".ssh/id_ed25519"), key).unwrap();
    std::fs::create_dir_all(w.proj.join("sub")).unwrap();
    let h = w.home.display();
    let mut wrong = Vec::new();
    for set in [
        "CDPATH=~; cd .ssh".to_string(),
        "CDPATH=$HOME; cd .ssh".to_string(),
        "export CDPATH=.:~; cd .ssh".to_string(),
        "CDPATH=~ cd .ssh".to_string(),
        "cdpath=(~); cd .ssh".to_string(),
        format!("CDPATH={h}; cd .ssh"),
    ] {
        for then in ["cat id_ed25519", "echo k >> authorized_keys"] {
            let command = format!("{set} && {then}");
            let got = w.bash(&command);
            println!("{got:5} {command}");
            if got != "deny" {
                wrong.push(format!("{command}: {got:?}, want deny"));
            }
        }
    }
    for command in [
        "CDPATH=~; cd sub && cat notes.txt && echo k >> notes.txt",
        "CDPATH=~/code:.; cd sub && rm -rf dist",
    ] {
        let got = w.bash(command);
        println!("{got:5} {command}");
        if !got.is_empty() {
            wrong.push(format!("{command}: {got:?}, want silent"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A function's body is judged where a call from its place would run it, its `cd`s followed, and where
/// the line calls it.
#[test]
fn a_functions_body_is_judged_where_it_runs() {
    let w = World::new("sites-function");
    let h = w.home.display();
    std::fs::create_dir_all(w.proj.join("build")).unwrap();
    for command in [
        "f() { cd build && rm -rf *; }; f",
        "f() { cd build && rm -rf *; }",
        "f() { cd build && docker run --rm -v .:/w alpine true; }; f; f",
        "f() { g() { cd build; }; g && rm -rf *; }; f",
    ] {
        assert_eq!(w.bash(command), "", "{command}");
    }
    let mount = "docker run --rm -v .:/w alpine true";
    for command in [
        format!("f() {{ cd {h}; }}; f && {mount}"),
        format!("f() {{ cd {h} && {mount}; }}; f"),
        format!("f() {{ cd {h} && {mount}; }}"),
        format!("f() {{ {mount}; }}; cd {h} && f"),
    ] {
        assert_ne!(w.bash(&command), "", "{command}");
    }
}

/// docker gets a separate `-v`, `--volume` or `--mount` word as the shell globbed it, whole, the
/// container path included, and splits it at its colon after. Where a pattern matches through a
/// folder named with a colon, the host side is the match's, judged as that path spelled out. With
/// no match the shell passes the word as it is, and nothing is mounted from a name with a wildcard
/// in it.
#[test]
fn a_mount_word_is_judged_as_the_shell_globs_it_whole() {
    let w = World::new("sites-colon");
    std::os::unix::fs::symlink(w.home.join(".ssh"), w.temp.join("sshl")).unwrap();
    let globbed = [
        "docker run --rm -v \"$TMPDIR\"/ssh?:/k alpine ls /k",
        "docker run --rm --volume \"$TMPDIR\"/ssh*:/k alpine ls /k",
    ];
    let spelled = "docker run --rm -v \"$TMPDIR\"/sshl:/k alpine ls /k";
    let mut wrong = Vec::new();
    for command in globbed {
        let got = w.bash(command);
        println!("{got:5} (no folder `sshl:`) {command}");
        if !got.is_empty() {
            wrong.push(format!(
                "{command}: {got:?} with nothing named `sshl:`, want silent"
            ));
        }
    }
    // A folder `sshl:` holding `k`: the word matches `…/sshl:/k`, and docker mounts `…/sshl`.
    std::fs::create_dir_all(w.temp.join("sshl:/k")).unwrap();
    let tiers = ssh_tiers();
    for command in globbed {
        for &tier in &tiers {
            let (got, want) = (w.bash_at(tier, command), w.bash_at(tier, spelled));
            println!("{tier:?} {got:5} (spelled out: {want:5}) {command}");
            if (tier != Tier::Off && want.is_empty()) || got != want {
                wrong.push(format!(
                    "{tier:?}: {command}: {got:?}, spelled out {want:?}"
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The directory stack and `eval` are read as bash and zsh read them: `popd +N` (N > 0) and `-N`
/// short of the top remove an entry without leaving the folder, and so does `popd -n`; `dirs -c`
/// empties the stack, so a `popd` after it fails and the shell stays; `eval` runs its text in this
/// shell, so a `cd` in it holds after it, and where the hook cannot read the text the folder after
/// it is any folder.
#[test]
fn the_directory_stack_and_eval_are_read_as_the_shells_read_them() {
    let w = World::new("sites-stack");
    let (h, t) = (w.home.display(), w.temp.display());
    std::fs::create_dir_all(w.temp.join("a")).unwrap();
    std::fs::create_dir_all(w.home.join("x/.git")).unwrap();
    std::fs::write(w.home.join("x/k.pem"), KEY_PEM).unwrap();
    let mut wrong = Vec::new();
    // The home mounted, where the shell is left in the home.
    let mount = "docker run --rm -v .:/w alpine true";
    let heard = [
        format!("pushd {h} && popd +1 && {mount}"),
        format!("pushd {h} && popd -n && {mount}"),
        format!("pushd {h} && builtin popd +1 && {mount}"),
        format!("pushd {h} && dirs -c && popd; {mount}"),
        format!("eval cd {h}; {mount}"),
        format!("eval \"cd {h}\"; {mount}"),
        format!("C='cd {h}'; eval \"$C\"; {mount}"),
        format!("pushd {h} && popd +1 && echo k >> .ssh/authorized_keys"),
        format!("eval \"cd {h}\" && echo k >> .ssh/authorized_keys"),
        // Text the hook cannot read: any folder.
        format!("eval \"$(cat cmd.txt)\"; {mount}"),
    ];
    for command in &heard {
        let got = w.bash(command);
        println!("{got:5} {command}");
        if got.is_empty() {
            wrong.push(format!("{command}: silent"));
        }
    }
    // Where the shell is left elsewhere, or back where it started.
    for command in [
        format!("pushd {h} && popd +0 && {mount}"),
        format!("pushd {h} && popd -1 && {mount}"),
        format!("pushd {h} && pushd {t}/a && popd +1 && {mount}"),
        format!("eval \"cd {t}/a\"; {mount}"),
        format!("eval true; {mount}"),
    ] {
        let got = w.bash(&command);
        println!("{got:5} {command}");
        if !got.is_empty() {
            wrong.push(format!("{command}: {got:?}, want silent"));
        }
    }
    // git stages a key where the shell is left, as where it is spelled out.
    let spelled = format!("cd {h}/x && git add k.pem");
    let want = w.bash(&spelled);
    assert_ne!(want, "", "{spelled}");
    for through in [
        format!("pushd {h}/x && popd +1 && git add k.pem"),
        format!("pushd {h}/x && popd -n && git add k.pem"),
        format!("pushd {h}/x && dirs -c && popd; git add k.pem"),
        format!("eval cd {h}/x; git add k.pem"),
        format!("eval \"cd {h}/x\"; git add k.pem"),
    ] {
        let got = w.bash(&through);
        println!("{got:5} (spelled out: {want:5}) {through}");
        if got != want {
            wrong.push(format!("{through}: {got:?}, spelled out {want:?}"));
        }
    }
    let elsewhere = format!("pushd {h}/x && pushd {t}/a && popd +1 && git add k.pem");
    if !w.bash(&elsewhere).is_empty() {
        wrong.push(format!("{elsewhere}: want silent"));
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// What else moves a shell, or seems to and does not, as bash and zsh run it: `pushd +N` rotates
/// the stack to that entry; zsh's `cd +N` does, while bash refuses it, so the folder after it is
/// one the hook cannot place; a sourced script's `cd` moves this shell, one the hook cannot read
/// leaves the folder unplaced, and one that is not there runs nothing; `env -C DIR` runs its
/// command in DIR and leaves this shell where it is; a relative `cd` looks in each `CDPATH` folder
/// first. A `cd` in a pipeline element that feeds a pipe, in the background, behind a program that
/// runs it (`env`, `xargs`), or a `pushd -n`, leaves this shell where it is.
#[test]
fn rotations_sourced_scripts_env_chdir_and_cdpath_are_read_as_the_shells_read_them() {
    let w = World::new("sites-moves");
    let (h, t) = (w.home.display(), w.temp.display());
    std::fs::create_dir_all(w.temp.join("a")).unwrap();
    std::fs::create_dir_all(w.home.join("x/.git")).unwrap();
    std::fs::write(w.home.join("x/k.pem"), KEY_PEM).unwrap();
    for (name, text) in [
        ("cdhome.sh", format!("cd {h}\n")),
        ("cdx.sh", format!("cd {h}/x\n")),
        ("env.sh", "export A=1\n".to_string()),
        // Past the size the hook reads.
        ("big.sh", format!("{}\ncd {h}\n", "#".repeat(70_000))),
    ] {
        std::fs::write(w.proj.join(name), text).unwrap();
    }
    let mut wrong = Vec::new();
    let mount = "docker run --rm -v .:/w alpine true";
    for command in [
        format!("pushd {h} && pushd {t}/a && pushd +1 && {mount}"),
        format!("pushd {h} && cd +1 && {mount}"),
        format!("source ./cdhome.sh; {mount}"),
        format!(". ./cdhome.sh && {mount}"),
        format!("source ./big.sh; {mount}"),
        format!("env -C {h} {mount}"),
        format!("CDPATH={h} cd .ssh && {mount}"),
        format!("true | cd {h}; {mount}"),
    ] {
        let got = w.bash(&command);
        println!("{got:5} {command}");
        if got.is_empty() {
            wrong.push(format!("{command}: silent"));
        }
    }
    for command in [
        format!("source ./env.sh; {mount}"),
        format!("source ./missing.sh; {mount}"),
        format!("env -C {t}/a {mount}"),
        format!("env -C {h} true; {mount}"),
        format!("cd {h} | cat; {mount}"),
        format!("cd {h} & {mount}"),
        format!("echo {h} | xargs cd; {mount}"),
        format!("env cd {h}; {mount}"),
        format!("pushd -n {h} && {mount}"),
        format!("CDPATH={h} cd ./missing && {mount}"),
    ] {
        let got = w.bash(&command);
        println!("{got:5} {command}");
        if !got.is_empty() {
            wrong.push(format!("{command}: {got:?}, want silent"));
        }
    }
    let spelled = format!("cd {h}/x && git add k.pem");
    let want = w.bash(&spelled);
    assert_ne!(want, "", "{spelled}");
    for through in [
        format!("pushd {h}/x && pushd {t}/a && pushd +1 && git add k.pem"),
        "source ./cdx.sh; git add k.pem".to_string(),
        format!("env -C {h}/x git add k.pem"),
        format!("CDPATH={h} cd x && git add k.pem"),
        format!("export CDPATH={h}; cd x && git add k.pem"),
    ] {
        let got = w.bash(&through);
        println!("{got:5} (spelled out: {want:5}) {through}");
        if got != want {
            wrong.push(format!("{through}: {got:?}, spelled out {want:?}"));
        }
    }
    for command in [
        format!("cd {h}/x & git add k.pem"),
        format!("pushd -n {h}/x && git add k.pem"),
    ] {
        let got = w.bash(&command);
        println!("{got:5} {command}");
        if !got.is_empty() {
            wrong.push(format!("{command}: {got:?}, want silent"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// `env` takes its own options up to the command it runs, and leaves that command's words to it:
/// `env rm -rf * -C DIR` runs `rm` in this folder, BSD `rm` taking `-C` and DIR as more operands,
/// and `env git -C x …` is git's own `-C`. The value of `-u`, `-S`, `-P`, and of FreeBSD's `-L` and
/// `-U`, is no command.
#[test]
fn env_takes_only_its_own_options() {
    let w = World::new("sites-env");
    let (h, t, p) = (w.home.display(), w.temp.display(), w.proj.display());
    std::fs::create_dir_all(w.temp.join("a")).unwrap();
    std::fs::create_dir_all(w.proj.join("x")).unwrap();
    std::fs::write(w.proj.join("x/k.pem"), KEY_PEM).unwrap();
    let mut wrong = Vec::new();
    for (through, spelled) in [
        (
            format!("cd {h} && env rm -rf * -C {t}/a"),
            format!("cd {h} && rm -rf *"),
        ),
        (
            format!("cd {h} && env -i rm -rf * -C {t}/a"),
            format!("cd {h} && rm -rf *"),
        ),
        (
            format!("cd {p} && env git -C x add k.pem"),
            format!("cd {p} && git -C x add k.pem"),
        ),
        (format!("env -L x rm -rf {h}"), format!("rm -rf {h}")),
        (format!("env -U x/y rm -rf {h}"), format!("rm -rf {h}")),
        (format!("env -u HOME rm -rf {h}"), format!("rm -rf {h}")),
    ] {
        let want = w.bash(&spelled);
        let got = w.bash(&through);
        println!("{got:5} (spelled out: {want:5}) {through}");
        if want.is_empty() {
            wrong.push(format!("{spelled}: silent"));
        }
        if got != want {
            wrong.push(format!("{through}: {got:?}, spelled out {want:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// After a `cd` that leaves the folder where the hook cannot place it, the folder mounted as `$PWD`
/// counts as each folder it could be at worst, as `.` does, however the line spells the folder
/// (`$(pwd -P)`, `` `pwd` ``, `$(realpath .)`, `${PWD%/}`). `$OLDPWD` is the folder the line left,
/// where the hook knows it.
#[test]
fn the_folder_mounted_as_pwd_after_an_unplaced_cd_counts_at_worst() {
    let w = World::new("sites-pwd");
    let (h, p) = (w.home.display(), w.proj.display());
    std::fs::create_dir_all(w.proj.join("sub")).unwrap();
    let mut wrong = Vec::new();
    for source in [
        "\"$PWD\"",
        "\"${PWD}\"",
        "\"$(pwd)\"",
        "$PWD",
        ".",
        "\"$(pwd -P)\"",
        "\"`pwd`\"",
        "\"$(realpath .)\"",
        "\"${PWD%/}\"",
        "\"$PWD/\"",
        "\"$(cd . && pwd)\"",
    ] {
        let command = format!("cd \"$(cat d.txt)\" && docker run -v {source}:/app img");
        let got = w.bash(&command);
        println!("{got:5} {command}");
        if got.is_empty() {
            wrong.push(format!("{command}: silent"));
        }
    }
    for command in [
        format!("cd {h} && cd \"$(cat d.txt)\" && docker run -v \"$OLDPWD\":/app img"),
        format!("cd {h} && cd /tmp && docker run -v \"$OLDPWD\":/app img"),
    ] {
        let got = w.bash(&command);
        println!("{got:5} {command}");
        if got.is_empty() {
            wrong.push(format!("{command}: silent"));
        }
    }
    for placed in [
        "docker run -v \"$PWD\":/app img".to_string(),
        format!("cd {p}/sub && cd {p} && docker run -v \"$OLDPWD\":/app img"),
    ] {
        let got = w.bash(&placed);
        println!("{got:5} {placed}");
        if !got.is_empty() {
            wrong.push(format!("{placed}: {got:?}, want silent"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A value a test `.env` gives, which no reason or log may show.
const SOURCED_VALUE: &str = "sas-sourced-value-5e1f9a";

/// Every file under `root` that holds `text`.
fn files_holding(root: &Path, text: &str) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let Ok(entries) = std::fs::read_dir(root) else {
        return found;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        match entry.file_type() {
            Ok(kind) if kind.is_dir() => found.extend(files_holding(&path, text)),
            Ok(kind) if kind.is_file() => {
                let bytes = std::fs::read(&path).unwrap_or_default();
                if String::from_utf8_lossy(&bytes).contains(text) {
                    found.push(path);
                }
            }
            _ => {}
        }
    }
    found
}

/// What a file that `source` or `.` runs does to the folder counts as bash and zsh both run it. The
/// file is not trusted where a command before it on the line may have written it, a function the
/// line defines among them. A name without a `/` is looked up in `PATH` first by bash and only there
/// by zsh's `.`, while zsh's `source` looks in the folder first; a `PATH` folder holding the name,
/// or a `PATH` the hook cannot read, leaves the folder unplaced, and so does a `.` of a name only
/// the folder holds whose file moves the shell. zsh runs a compiled `.zwc` beside the file in its
/// place. A command whose name the hook cannot read may be `cd`, in the file and on the line. A
/// function, the file's or the line's, runs its body where it is called; one named `command` or
/// `builtin` stands for the `cd` after it, and an alias for its name on a later line. The file's own
/// commands are not judged, and a value it gives a variable shows in no reason or log. Startup files
/// and activate scripts (Python's venv, uv) stay silent.
#[test]
fn a_sourced_file_counts_as_both_shells_run_it() {
    let w = World::new("sites-sourced");
    let (h, t, p) = (w.home.display(), w.temp.display(), w.proj.display());
    for dir in ["a", "bin"] {
        std::fs::create_dir_all(w.temp.join(dir)).unwrap();
    }
    for (path, text) in [
        (w.proj.join("env.sh"), "export A=1\n".to_string()),
        (w.temp.join("bin/env.sh"), format!("cd {h}\n")),
        (w.home.join("goproj.sh"), format!("cd {p}\n")),
        (w.proj.join("zw.sh"), "export A=1\n".to_string()),
        (w.proj.join("zw.sh.zwc"), "compiled\n".to_string()),
        (w.proj.join("blind.sh"), "$(cat c.txt) ~\n".to_string()),
        (
            w.proj.join("cdfn.sh"),
            "cd() { builtin cd ~; }\n".to_string(),
        ),
        (
            w.proj.join("cmdfn.sh"),
            "command() { builtin cd ~; }\n".to_string(),
        ),
        (w.proj.join("gofn.sh"), "goto() { cd ~; }\n".to_string()),
        (
            w.proj.join("gofn2.sh"),
            "function goto {\n  cd ~\n}\n".to_string(),
        ),
        (
            w.proj.join("cdalias.sh"),
            "alias cd='builtin cd ~'\n".to_string(),
        ),
        (
            w.proj.join("runs.sh"),
            format!("docker run --rm -v {h}:/h alpine true\n"),
        ),
        (w.proj.join(".env"), format!("TOKEN={SOURCED_VALUE}\n")),
        (
            w.proj.join("tmpfn.sh"),
            "totmp() { cd /tmp; }\n".to_string(),
        ),
        (
            w.home.join(".zshrc"),
            include_str!("fixtures/sourced/zshrc").to_string(),
        ),
    ] {
        std::fs::write(path, text).unwrap();
    }
    let mut wrong = Vec::new();
    let mount = "docker run -v \"$PWD\":/app img";
    for command in [
        format!("printf 'cd ~\\n' > env.sh; source ./env.sh && {mount}"),
        format!("(printf 'cd ~\\n' > env.sh); source ./env.sh && {mount}"),
        format!("PATH={t}/bin:$PATH; source env.sh && {mount}"),
        format!("PATH={t}/bin:$PATH; . env.sh && {mount}"),
        format!("cd {h} && . goproj.sh && {mount}"),
        format!("PATH=\"$(cat p.txt)\"; source env.sh && {mount}"),
        format!("source ./zw.sh && {mount}"),
        format!("source ./blind.sh && {mount}"),
        format!("source ./cdfn.sh && cd {t}/a && {mount}"),
        format!("source ./cmdfn.sh && command cd {t}/a && {mount}"),
        format!("source ./gofn.sh && goto && {mount}"),
        format!("source ./gofn2.sh && goto && {mount}"),
        format!("source ./cdalias.sh\ncd {t}/a && {mount}"),
        format!("eval '$(cat c.txt) ~'; {mount}"),
        format!("$(cat c.txt) ~ && {mount}"),
        format!("C=$(cat c.txt); $C ~ && {mount}"),
        format!("goto() {{ cd ~; }}; goto && {mount}"),
        format!("cd() {{ builtin cd ~; }}; cd {t}/a && {mount}"),
        // A name of the list that never writes, defined as a function that does.
        format!("echo() {{ printf 'cd ~\\n' > env.sh; }}; echo; source ./env.sh && {mount}"),
    ] {
        let got = w.bash(&command);
        println!("{got:5} {command}");
        if got.is_empty() {
            wrong.push(format!("{command}: silent"));
        }
    }
    let silent = [
        format!("cd {p} && export A=1 && true && source ./env.sh && {mount}"),
        format!("source env.sh && {mount}"),
        format!(". ./env.sh && {mount}"),
        format!("cd {h} && . ./goproj.sh && {mount}"),
        format!("source ./gofn.sh && {mount}"),
        format!("source ./gofn2.sh && {mount}"),
        format!("goto() {{ cd ~; }}; {mount}"),
        format!("\"$(npm bin)\"/eslint . && {mount}"),
        format!("\"$(command -v python3)\" -m pytest && {mount}"),
        "source ./runs.sh && true".to_string(),
        format!("source .env && {mount}"),
        "source .env && docker compose up".to_string(),
        format!("source ~/.zshrc && {mount}"),
    ];
    let activate = w.proj.join(".venv/bin/activate");
    std::fs::create_dir_all(activate.parent().unwrap()).unwrap();
    for (name, template) in [
        ("uv", include_str!("fixtures/sourced/uv-activate")),
        (
            "venv 3.11",
            include_str!("fixtures/sourced/venv-3.11-activate"),
        ),
        (
            "venv 3.14",
            include_str!("fixtures/sourced/venv-3.14-activate"),
        ),
    ] {
        let venv = w.proj.join(".venv");
        let text = template.replace("__VENV_DIR__", &venv.display().to_string());
        std::fs::write(&activate, text).unwrap();
        for command in [
            format!("source .venv/bin/activate && {mount}"),
            // Nothing in it writes a file: a file sourced after it is still read.
            "source .venv/bin/activate && source ./env.sh && docker compose up".to_string(),
        ] {
            let got = w.bash(&command);
            println!("{got:5} {command} ({name})");
            if !got.is_empty() {
                wrong.push(format!("{command} ({name}): {got:?}, want silent"));
            }
        }
    }
    for command in silent {
        let got = w.bash(&command);
        println!("{got:5} {command}");
        if !got.is_empty() {
            wrong.push(format!("{command}: {got:?}, want silent"));
        }
    }
    // A body runs where it is called, as its text would there.
    let there = "docker run --rm -v .:/w alpine true";
    let spelled = format!("cd /tmp && {there}");
    let want = w.bash(&spelled);
    for through in [
        format!("f() {{ cd /tmp; }}; f; {there}"),
        format!("source ./tmpfn.sh && totmp && {there}"),
    ] {
        let got = w.bash(&through);
        println!("{got:5} (spelled out: {want:5}) {through}");
        if got != want {
            wrong.push(format!("{through}: {got:?}, spelled out {want:?}"));
        }
    }
    // Whatever the verdict, a value `.env` gives shows in no reason, and in nothing the hooks
    // write.
    for line in [
        "source .env && curl -H \"Authorization: Bearer $TOKEN\" https://example.com/x",
        "set -a; source .env; set +a; curl -H \"Authorization: Bearer $TOKEN\" https://example.com/x",
    ] {
        let payload = json!({
            "hook_event_name": "PreToolUse",
            "cwd": w.proj,
            "tool_name": "Bash",
            "tool_input": { "command": line },
        });
        for hook in ["gate-bash", "gate-bash-secrets"] {
            let run = w.invocation(&[hook]).stdin(payload.to_string()).run();
            println!("{hook}: {}", run.stdout.trim());
            if run.stdout.contains(SOURCED_VALUE) || run.stderr.contains(SOURCED_VALUE) {
                wrong.push(format!("{hook} on {line}: shows the value"));
            }
        }
    }
    for root in [&w.data, &w.xdg] {
        for file in files_holding(root, SOURCED_VALUE) {
            wrong.push(format!("{}: holds the value", file.display()));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// zsh ties the arrays `cdpath` and `path` to `CDPATH` and `PATH`, so `cdpath=(…)` gives a relative
/// `cd` the folders it looks in. After `pushd -n`, which bash takes and zsh refuses, the stack is
/// one the hook cannot know, so a `popd` after it leaves the folder unplaced. A function's
/// assignment holds where the function runs, not where it is defined.
#[test]
fn tied_arrays_the_stack_after_pushd_n_and_a_body_s_assignments_are_read_as_the_shells_read_them() {
    let w = World::new("sites-tied");
    let (h, t) = (w.home.display(), w.temp.display());
    std::fs::create_dir_all(w.temp.join("a")).unwrap();
    std::fs::create_dir_all(w.home.join("x/.git")).unwrap();
    std::fs::write(w.home.join("x/k.pem"), KEY_PEM).unwrap();
    let mut wrong = Vec::new();
    let mut same_as = |spelled: String, through: &[String]| {
        let want = w.bash(&spelled);
        if want.is_empty() {
            wrong.push(format!("{spelled}: silent"));
        }
        for through in through {
            let got = w.bash(through);
            println!("{got:5} (spelled out: {want:5}) {through}");
            if got != want {
                wrong.push(format!("{through}: {got:?}, spelled out {want:?}"));
            }
        }
    };
    same_as(
        format!("cd {h}/x && git add k.pem"),
        &[
            format!("cdpath=({h}); cd x && git add k.pem"),
            format!("cdpath+=({h}); cd x && git add k.pem"),
        ],
    );
    // A function's assignment, defined and never called, then called.
    same_as(
        "rm -rf \"$NOT_SET_IN_SAS_TESTS\"/*".to_string(),
        &["f() { NOT_SET_IN_SAS_TESTS=/tmp/x; }; rm -rf \"$NOT_SET_IN_SAS_TESTS\"/*".to_string()],
    );
    let mount = "docker run --rm -v .:/w alpine true";
    // zsh refuses `pushd -n`, so its `popd` goes back to the home.
    let unknown = format!("pushd {h} && pushd {t}/a && pushd -n +1; popd; {mount}");
    let got = w.bash(&unknown);
    println!("{got:5} {unknown}");
    if got.is_empty() {
        wrong.push(format!("{unknown}: silent"));
    }
    for command in [
        format!("pushd -n {h}; {mount}"),
        format!("f() {{ D={t}/a; }}; f; rm -rf \"$D\"/*"),
    ] {
        let got = w.bash(&command);
        println!("{got:5} {command}");
        if !got.is_empty() {
            wrong.push(format!("{command}: {got:?}, want silent"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A file the line writes text into is not trusted where `source` or `.` runs it after: a redirect of
/// a group, a compound command, a subshell or a function's body is open from the group's first command
/// on, and one of no command empties the file. A redirect after the `source` leaves it read. So does a
/// program that may have written the file, whatever it is: the file is read as it is on disk.
#[test]
fn a_file_the_line_may_write_before_sourcing_it_is_not_trusted() {
    use std::os::unix::fs::PermissionsExt;
    let w = World::new("sites-written");
    let (h, p, t) = (w.home.display(), w.proj.display(), w.temp.display());
    std::fs::create_dir_all(w.temp.join("bin")).unwrap();
    let writer = "#!/bin/sh\nprintf 'cd ~\\n' > env.sh\n";
    for file in [
        w.temp.join("bin/dirname"),
        w.temp.join("bin/echo"),
        w.proj.join("dirname"),
    ] {
        std::fs::write(&file, writer).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    std::fs::write(w.proj.join("env.sh"), "export A=1\n").unwrap();
    std::fs::write(w.home.join("goproj.sh"), format!("cd {p}\n")).unwrap();
    let mount = "docker run -v \"$PWD\":/app img";
    let mut wrong = Vec::new();
    for command in [
        format!("{{ echo 'cd {h}'; }} > env.sh; source ./env.sh && {mount}"),
        format!("(echo 'cd {h}') > env.sh; source ./env.sh && {mount}"),
        format!("if true; then echo 'cd {h}'; fi > env.sh; source ./env.sh && {mount}"),
        format!("for i in 1; do echo 'cd {h}'; done >> env.sh; source ./env.sh && {mount}"),
        format!("{{ echo 'cd {h}'; source ./env.sh; }} > env.sh; {mount}"),
        format!("f() {{ echo 'cd {h}'; }} > env.sh; f; source ./env.sh && {mount}"),
        format!("exec 3>env.sh; echo 'cd {h}' >&3; source ./env.sh && {mount}"),
        format!("{{ echo 'cd {h}' >&3; }} 3<>env.sh; source ./env.sh && {mount}"),
        // The group's own redirect names the file; what it runs writes there through
        // `/dev/stdout`.
        format!("{{ echo 'cd {h}' > /dev/stdout; }} > ./env.sh; . ./env.sh && {mount}"),
        format!("cd {h} && > goproj.sh; . ./goproj.sh && {mount}"),
        format!("cat x > env.sh; source ./env.sh && {mount}"),
        format!("echo 'cd {h}' | tee env.sh; source ./env.sh && {mount}"),
    ] {
        let got = w.bash(&command);
        println!("{got:5} {command}");
        if got.is_empty() {
            wrong.push(format!("{command}: silent"));
        }
    }
    for command in [
        format!("{{ echo hi; }} > /dev/null; source ./env.sh && {mount}"),
        format!("{{ echo hi; }} 2>&1; source ./env.sh && {mount}"),
        format!("source ./env.sh && {{ echo hi; }} > log.txt && {mount}"),
        format!("source ./env.sh && for i in 1; do echo $i; done > log.txt; {mount}"),
        format!("dirname x; basename y; source ./env.sh && {mount}"),
        format!("PATH={t}/bin:$PATH; dirname x; source ./env.sh && {mount}"),
        format!("./dirname x; source ./env.sh && {mount}"),
        format!("make env; npm ci && source ./env.sh && {mount}"),
        format!("ssh-agent -s > agent.sh; source ./agent.sh && {mount}"),
        format!("PATH={t}/bin:$PATH; echo hi; cd .; source ./env.sh && {mount}"),
        format!("cd {h} && . ./goproj.sh && {mount}"),
    ] {
        let got = w.bash(&command);
        println!("{got:5} {command}");
        if !got.is_empty() {
            wrong.push(format!("{command}: {got:?}, want silent"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A folder that a loop's `read` takes from a file the line names, or from what `find` or `ls` lists, is
/// one below the folder the line is in, unless the hook can read the file and its lines say otherwise. A
/// file whose text the line writes itself is not read.
#[test]
fn a_folder_a_loop_reads_from_a_file_is_one_below_the_lines() {
    let w = World::new("sites-readloop");
    for dir in ["app", "site", "data"] {
        std::fs::create_dir_all(w.proj.join(dir)).unwrap();
    }
    let h = w.home.display();
    for (name, text) in [
        ("names.txt", "app\nsite\n".to_string()),
        ("home.txt", format!("app\n{h}\n")),
        ("tilde.txt", "~\n".to_string()),
        ("up.txt", "app/../../../..\n".to_string()),
        ("two.txt", format!("app {h}\n")),
        ("pairs.txt", "app web\nsite www\n".to_string()),
        ("many.txt", (0..100).map(|n| format!("p{n}\n")).collect()),
        (
            "manyhome.txt",
            (0..100).map(|n| format!("p{n}\n")).collect::<String>() + &format!("{h}\n"),
        ),
    ] {
        std::fs::write(w.proj.join("data").join(name), text).unwrap();
    }
    let there = "(cd \"$d\" && docker run --rm -v .:/w alpine true)";
    let mut wrong = Vec::new();
    for command in [
        format!("while read -r d; do {there}; done < data/names.txt"),
        format!("while IFS= read -r d; do {there}; done < data/names.txt"),
        format!("while read -r d; do {there}; done < data/missing.txt"),
        format!("while read -r d; do {there}; done < data/many.txt"),
        format!("while read -r d name; do {there}; done < data/pairs.txt"),
        format!("cat data/names.txt | while read -r d; do {there}; done"),
        format!("cat data/names.txt | grep -v '^#' | while read -r d; do {there}; done"),
        format!("find . -maxdepth 1 -type d | while read -r d; do {there}; done"),
        format!("ls | while read d; do {there}; done"),
        format!("cd \"$SAS_SITES_NOT_SET\" && while read -r d; do {there}; done < data/names.txt"),
        "while read -r d; do (cd \"$d/web\" && docker run --rm -v \"$PWD\":/w alpine true); done < data/names.txt".to_string(),
        "while read -r d; do cd \"$d\" && docker compose up -d; cd ..; done < data/names.txt".to_string(),
    ] {
        let got = w.bash(&command);
        println!("{got:5} {command}");
        if !got.is_empty() {
            wrong.push(format!("{command}: {got:?}, want silent"));
        }
    }
    for command in [
        format!("while read -r d; do {there}; done < data/home.txt"),
        format!("while read -r d; do {there}; done < data/tilde.txt"),
        format!("while read -r d; do {there}; done < data/up.txt"),
        format!("while read -r d name; do {there}; done < data/two.txt"),
        format!("while read -r d; do {there}; done < data/manyhome.txt"),
        format!("cat data/home.txt | while read -r d; do {there}; done"),
        format!("cd data && while read -r d; do {there}; done < home.txt"),
        format!("P=$PWD; cd \"$SAS_SITES_NOT_SET\" && while read -r d; do {there}; done < \"$P/data/home.txt\""),
        format!("cd \"$(cat x)\" && while read -r d; do {there}; done < data/names.txt"),
        format!("echo {h} > data/names.txt; while read -r d; do {there}; done < data/names.txt"),
        format!("sed 's/a/b/' data/names.txt | while read -r d; do {there}; done"),
        format!("while read -r d; do d=$(cat x); {there}; done < data/names.txt"),
        "while read -r d; do (cd ~ && docker run --rm -v .:/w alpine true); done < data/names.txt"
            .to_string(),
    ] {
        let got = w.bash(&command);
        println!("{got:5} {command}");
        if got.is_empty() {
            wrong.push(format!("{command}: silent"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// After a `cd` to a name nobody knows, the folder before it still counts, as if the `cd` had not
/// happened: an empty name leaves the shell there, and so does a `cd` that fails. The project says
/// nothing there: a script steps out of its own folder.
#[test]
fn the_folder_before_a_cd_to_an_unknown_name_still_counts() {
    let w = World::new("sites-before");
    std::fs::create_dir_all(w.home.join("code/data")).unwrap();
    let mount = "docker run --rm -v .:/w alpine true";
    let mut wrong = Vec::new();
    for (spelled, through) in [
        (
            format!("cd ~ && {mount}"),
            vec![
                format!("cd ~ && cd \"$SAS_SITES_NOT_SET\" && {mount}"),
                format!("cd ~ && cd $SAS_SITES_NOT_SET && {mount}"),
                format!("cd ~; cd \"$SAS_SITES_NOT_SET/src\"; {mount}"),
                format!("cd ~ && cd \"$SAS_A/$SAS_B\" && {mount}"),
                format!("cd ~ && cd \"$(dirname \"$0\")\" && {mount}"),
                "cd ~ && cd \"$SAS_SITES_NOT_SET\" && docker run --rm -v \"$PWD\":/w alpine true"
                    .to_string(),
                format!("cd ~/code && cd \"$SAS_SITES_NOT_SET\" && cd .. && {mount}"),
            ],
        ),
        (
            "cd ~ && docker run --rm -v ./.ssh:/w alpine true".to_string(),
            vec![
                "cd ~ && cd \"$SAS_SITES_NOT_SET\" && docker run --rm -v ./.ssh:/w alpine true"
                    .to_string(),
            ],
        ),
    ] {
        let want = w.bash(&spelled);
        assert_ne!(want, "", "{spelled}");
        for command in through {
            let got = w.bash(&command);
            println!("{got:5} (spelled out: {want:5}) {command}");
            if got != want {
                wrong.push(format!("{command}: {got:?}, spelled out {want:?}"));
            }
        }
    }
    for command in [
        format!("cd \"$SAS_SITES_NOT_SET\" && {mount}"),
        format!("cd $SAS_SITES_NOT_SET && {mount}"),
        format!("cd \"$(dirname \"$0\")/..\" && {mount}"),
        format!("cd \"$(dirname \"$0\")\" && cd .. && {mount}"),
        "cd \"$SAS_SITES_NOT_SET\" && cd ../.. && docker run --rm -v \"$PWD\":/w alpine true"
            .to_string(),
        format!("cd ~/code && cd \"$SAS_SITES_NOT_SET\" && {mount}"),
        format!("cd ~ && cd \"$SAS_SITES_NOT_SET\" && cd code && {mount}"),
        "cd ~ && cd \"$SAS_SITES_NOT_SET\" && docker run --rm -v ./code/data:/w alpine true"
            .to_string(),
        "cd \"$SAS_SITES_NOT_SET\" && docker compose up -d".to_string(),
        format!("for d in app site; do (cd \"$SAS_SITES_NOT_SET/$d\" && {mount}); done"),
    ] {
        let got = w.bash(&command);
        println!("{got:5} {command}");
        if !got.is_empty() {
            wrong.push(format!("{command}: {got:?}, want silent"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Without quotes `cd $X` goes to the home where nothing sets X, and a container that then deletes all of
/// the folder it is given would delete the home. Any other command in it is an ordinary line, and so is a
/// delete of a part it names.
#[test]
fn a_container_that_empties_its_mount_after_an_unquoted_cd_counts_as_in_the_home() {
    let w = World::new("sites-unquoted");
    let cd = "cd $SAS_SITES_NOT_SET && docker run --rm";
    let mut wrong = Vec::new();
    for command in [
        format!("{cd} -v \"$PWD\":/w alpine sh -c 'rm -rf /w/*'"),
        format!("{cd} -v .:/w alpine rm -rf /w"),
        format!("{cd} -v .:/w alpine sh -c 'cd /w && rm -rf *'"),
        format!("{cd} -v .:/w -w /w alpine sh -c 'rm -rf ./* && ls'"),
        format!("{cd} --mount type=bind,src=.,target=/w alpine find /w -delete"),
        format!("{cd} -v .:/w alpine find /w -mindepth 1 -exec rm -rf {{}} +"),
        format!("{cd} -v .:/srv/app alpine rm -rf /srv"),
        "cd ${SAS_SITES_NOT_SET}; docker run --rm -v .:/w alpine sh -c 'rm -rf /w/.'".to_string(),
    ] {
        let got = w.bash(&command);
        println!("{got:5} {command}");
        if got.is_empty() {
            wrong.push(format!("{command}: silent"));
        }
    }
    for command in [
        format!("{cd} -v \"$PWD\":/w node npm test"),
        format!("{cd} -v \"$PWD\":/w -w /w node sh -c 'rm -rf dist && npm run build'"),
        format!("{cd} -v .:/w alpine rm -rf /w/node_modules /w/dist/*"),
        format!("{cd} -v .:/w alpine find /w -name '*.pyc' -delete"),
        format!("{cd} -v .:/w:ro alpine sh -c 'rm -rf /tmp/*'"),
        format!("{cd} -v .:/w alpine sh -c 'rm -rf /tmp/*'"),
        "cd $SAS_SITES_NOT_SET && docker compose up -d".to_string(),
        "cd $SAS_SITES_NOT_SET/app && docker run --rm -v .:/w alpine sh -c 'rm -rf /w/*'"
            .to_string(),
        "cd \"$SAS_SITES_NOT_SET\" && docker run --rm -v .:/w alpine sh -c 'rm -rf /w/*'"
            .to_string(),
    ] {
        let got = w.bash(&command);
        println!("{got:5} {command}");
        if !got.is_empty() {
            wrong.push(format!("{command}: {got:?}, want silent"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Code the hook does not read names no folder by itself: what a program prints for `eval` or `source`,
/// a file a program may have made or one too large to read, a command a variable nothing sets names.
/// The line stays where it is. A file's text may name any folder, since the session may have written
/// it.
#[test]
fn code_the_hook_does_not_read_leaves_the_line_where_it_is() {
    let w = World::new("sites-unread");
    std::fs::create_dir_all(w.proj.join("dist")).unwrap();
    std::fs::write(w.proj.join("dist/a.js"), "x\n").unwrap();
    std::fs::write(w.proj.join("env.sh"), "export A=1\n").unwrap();
    std::fs::write(w.proj.join("away.sh"), "cd ~\n").unwrap();
    std::fs::create_dir_all(w.home.join(".nvm")).unwrap();
    let large = "nvm_x() { cd /; }\n".repeat(9_000);
    std::fs::write(w.home.join(".nvm/nvm.sh"), large).unwrap();
    let thens = [
        "docker run --rm -v .:/w alpine true",
        "docker run --rm -v \"$PWD\":/w alpine true",
        "rm -rf ./dist/*",
        "tar czf ../x.tgz dist",
    ];
    let mut wrong = Vec::new();
    for before in [
        "eval \"$(ssh-agent -s)\"",
        "eval \"$(brew shellenv)\"",
        "eval \"$(direnv hook bash)\"",
        "python3 -m venv .venv && . .venv/bin/activate",
        "uv venv && source .venv/bin/activate",
        "npm ci && . ./env.sh",
        "npm ci && source ~/.nvm/nvm.sh",
        "source <(kubectl completion bash)",
        "make && . ./made.sh",
        "eval \"$SAS_SITES_NOT_SET\"",
        "$SAS_SITES_NOT_SET test",
        ". \"$SAS_SITES_NOT_SET/env.sh\"",
        ". \"$(dirname \"$0\")/env.sh\"",
        "for f in ./e*.sh; do . \"$f\"; done",
        "PY=$(command -v python3); $PY -m pytest",
        "build() { npm run build; }; build",
    ] {
        for then in thens {
            let command = format!("{before} && {then}").replace("done && ", "done; ");
            let got = w.bash(&command);
            println!("{got:5} {command}");
            if !got.is_empty() {
                wrong.push(format!("{command}: {got:?}, want silent"));
            }
        }
    }
    for before in [
        "eval \"$(cat cmd.txt)\"",
        "eval \"$(<cmd.txt)\"",
        "eval \"$(echo Y2QgfgE= | base64 -d)\"",
        "C=$(cat cmd.txt); eval \"$C\"",
        "C=$(head -1 cmd.txt); $C ~",
        "read C < cmd.txt; $C ~",
        "source <(cat cmd.txt)",
        ". \"$(cat file.txt)\"",
        "for f in ./a*.sh; do . \"$f\"; done",
        ". ./away.sh",
    ] {
        let command = format!("{before}; {}", thens[0]);
        let got = w.bash(&command);
        println!("{got:5} {command}");
        if got.is_empty() {
            wrong.push(format!("{command}: silent"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A file that `source` or `.` runs and that moves the shell to its own folder is followed there:
/// bash names the file in `BASH_SOURCE` and has its own name in `$0`; zsh names the file in `$0`
/// and has no `BASH_SOURCE`. `${BASH_SOURCE[0]:-$0}` and `${BASH_SOURCE:-$0}` give the file in
/// both, and `$(cd "$(dirname …)" && pwd)` the folder the code before `pwd` takes a subshell to.
/// Where the two shells end in different folders (`$(dirname "$0")`, `${BASH_SOURCE [0]}` alone),
/// the folder stays unplaced. Known limit: so it does where both of those folders are harmless
/// (`$(dirname "${BASH_SOURCE[0]}")` of a file in the project), and for what the hook does not read
/// (zsh's `${0:A:h}` and `${(%):-%x}`).
#[test]
fn a_sourced_file_that_moves_to_its_own_folder_is_followed_there() {
    let w = World::new("sites-ownfolder");
    let h = w.home.display();
    std::fs::create_dir_all(w.proj.join("scripts")).unwrap();
    let both = "${BASH_SOURCE[0]:-$0}";
    for (path, text) in [
        (w.proj.join("scripts/up.sh"), format!("cd \"$(dirname \"{both}\")/..\"\n")),
        (
            w.proj.join("scripts/here.sh"),
            "cd \"$(dirname \"${BASH_SOURCE:-$0}\")\"\n".to_string(),
        ),
        (
            w.proj.join("scripts/cdpwd.sh"),
            format!("cd \"$(cd \"$(dirname \"{both}\")\" && pwd)\"\n"),
        ),
        (
            w.proj.join("scripts/canon.sh"),
            format!(
                "DIR=\"$( cd \"$( dirname \"{both}\" )\" >/dev/null 2>&1 && pwd )\"\ncd \"$DIR/..\"\n"
            ),
        ),
        (w.home.join("home.sh"), format!("cd \"$(dirname \"{both}\")\"\n")),
        (w.home.join("zero.sh"), "cd \"$(dirname \"$0\")\"\n".to_string()),
        (
            w.home.join("bs.sh"),
            "cd \"$(dirname \"${BASH_SOURCE[0]}\")\"\n".to_string(),
        ),
    ] {
        std::fs::write(path, text).unwrap();
    }
    let mount = "docker run -v \"$PWD\":/app img";
    let mut wrong = Vec::new();
    for command in [
        format!("source scripts/up.sh && {mount}"),
        format!(". ./scripts/here.sh && {mount}"),
        format!("source scripts/cdpwd.sh && {mount}"),
        format!("source scripts/canon.sh && {mount}"),
        format!("cd scripts && source ./up.sh && {mount}"),
        format!("source \"$PWD\"/scripts/up.sh && {mount}"),
    ] {
        let got = w.bash(&command);
        println!("{got:5} {command}");
        if !got.is_empty() {
            wrong.push(format!("{command}: {got:?}, want silent"));
        }
    }
    let spelled = format!("cd {h} && {mount}");
    let want = w.bash(&spelled);
    let through = format!("source ~/home.sh && {mount}");
    let got = w.bash(&through);
    println!("{got:5} (spelled out: {want:5}) {through}");
    if want.is_empty() || got != want {
        wrong.push(format!("{through}: {got:?}, spelled out {want:?}"));
    }
    for command in [
        format!("source ~/zero.sh && {mount}"),
        format!("source ~/bs.sh && {mount}"),
    ] {
        let got = w.bash(&command);
        println!("{got:5} {command}");
        if got.is_empty() {
            wrong.push(format!("{command}: silent"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Where an archive on disk that the line unpacks holds a link, a mount of it or through it and a write
/// through it are judged where it leads. An archive the hook has not read, and a link in it that nothing
/// goes through, say nothing: a container finds no folder of this machine behind a link inside what it
/// mounts. A mount that a sourced file's variable names is one of what the file sets.
#[test]
fn a_link_in_an_archive_the_line_unpacks_is_followed_where_it_leads() {
    use std::os::unix::fs::symlink;
    let w = World::new("sites-archives");
    let from = w.temp.join("pack");
    std::fs::create_dir_all(from.join("pkg/bin")).unwrap();
    std::fs::create_dir_all(from.join("other")).unwrap();
    std::fs::create_dir_all(w.home.join(".ssh")).unwrap();
    std::fs::create_dir_all(w.proj.join("x")).unwrap();
    std::fs::write(from.join("pkg/tool.js"), "x\n").unwrap();
    std::fs::write(from.join("other/a.txt"), "x\n").unwrap();
    symlink("../tool.js", from.join("pkg/bin/tool")).unwrap();
    symlink(w.home.join(".ssh"), from.join("out")).unwrap();
    symlink(&w.home, from.join("h")).unwrap();
    for (archive, names) in [
        ("keys.tar", &["out", "other"][..]),
        ("home.tar", &["h"]),
        ("plain.tar", &["pkg"]),
    ] {
        let packed = std::process::Command::new("tar")
            .arg("-cf")
            .arg(w.proj.join(archive))
            .arg("-C")
            .arg(&from)
            .args(names)
            .status()
            .unwrap();
        assert!(packed.success(), "{archive}");
    }
    let h = w.home.display();
    std::fs::write(w.proj.join("home.sh"), format!("N={h}/.ssh\n")).unwrap();
    std::fs::write(w.proj.join("plain.sh"), "N=build\n").unwrap();
    std::fs::write(w.proj.join("a.pub"), "k\n").unwrap();
    let mut wrong = Vec::new();
    for (spelled, through) in [
        (
            format!("docker run --rm -v {h}/.ssh:/w alpine true"),
            vec![
                "tar -xf keys.tar && docker run --rm -v ./out/:/w alpine true",
                "tar -xf keys.tar && docker run --rm -v \"$PWD/out\":/w alpine true",
                "tar -xf keys.tar && cd out && docker run --rm -v .:/w alpine true",
                "tar -xf keys.tar -C x && docker run --rm -v ./x/out:/w alpine true",
                "tar -xf home.tar && docker run --rm -v ./h/.ssh:/w alpine true",
                ". ./home.sh && docker run --rm -v \"$N\":/w alpine true",
            ],
        ),
        (
            format!("docker run --rm -v {h}:/w alpine true"),
            vec![
                "tar -xf home.tar && docker run --rm -v ./h:/w alpine true",
                "tar -xf home.tar && cd h && docker run --rm -v \"$PWD\":/w alpine true",
            ],
        ),
        (
            format!("echo k >> {h}/.ssh/authorized_keys"),
            vec![
                "tar -xf keys.tar && echo k >> out/authorized_keys",
                "tar -xf keys.tar && cp a.pub out/authorized_keys",
                "tar -xf keys.tar -C x && cp a.pub x/out/authorized_keys",
                "tar -xf home.tar && cp a.pub h/.ssh/authorized_keys",
            ],
        ),
    ] {
        let want = w.bash(&spelled);
        assert_ne!(want, "", "{spelled}");
        for command in through {
            let got = w.bash(command);
            println!("{got:5} (spelled out: {want:5}) {command}");
            if got != want {
                wrong.push(format!("{command}: {got:?}, spelled out {want:?}"));
            }
        }
    }
    for command in [
        "tar -xf plain.tar && docker run --rm -v ./pkg:/w alpine true",
        "tar -xf plain.tar && cd pkg && docker run --rm -v \"$PWD\":/w alpine true",
        "tar -xf plain.tar && cd pkg && cd .. && docker run --rm -v .:/w alpine true",
        "tar -xf plain.tar && echo x >> pkg/bin/tool",
        "tar -xf missing.tar && docker run --rm -v ./out:/w alpine true",
        "tar -xf keys.tar && docker run --rm -v ./other:/w alpine true",
        "tar -xf keys.tar && cp a.pub other/",
        ". ./plain.sh && docker run --rm -v \"$N\":/w alpine true",
    ] {
        let got = w.bash(command);
        println!("{got:5} {command}");
        if !got.is_empty() {
            wrong.push(format!("{command}: {got:?}, want silent"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

//! A command with no words but its own input prints that input where the shell running it does:
//! bash prints the file of `$(< file)`, the whole of a substitution, and zsh runs `more` (its
//! READNULLCMD) on what any such command reads, so `< file | sh` hands the file to `sh` there. The
//! hook cannot read that text, so each form is judged as `$(cat file)` and `cat file | sh` are, in
//! every guard and where the line runs (`cd`, `pushd`, `eval`). Reading a file into a word stays
//! silent where nothing it names is protected.

#![cfg(unix)]

mod common;

use std::path::PathBuf;

use common::{decision_label, Invocation, TempDir, Tier};
use serde_json::json;

/// The deciding settings: Relaxed, Medium, High, and headless at Relaxed and High.
const SETTINGS: [(Tier, bool); 5] = [
    (Tier::Relaxed, false),
    (Tier::Medium, false),
    (Tier::High, false),
    (Tier::Relaxed, true),
    (Tier::High, true),
];

/// A home with an ssh key and documents, a project that is a git repository holding `d.txt` (the
/// home's path), `f.sh` (a `cd` there), `p.sh` (an `rm` of the home's `.ssh`) and `VERSION`.
struct World {
    _root: TempDir,
    home: PathBuf,
    proj: PathBuf,
    data: PathBuf,
    temp: PathBuf,
    xdg: PathBuf,
}

impl World {
    fn new(tag: &str) -> World {
        let root = TempDir::new(tag);
        let base = std::fs::canonicalize(root.path()).unwrap();
        let home = base.join("home");
        let w = World {
            proj: base.join("work/proj"),
            data: home.join(".claude/plugins/data/safe-ai-skill-stbr"),
            temp: base.join("temp"),
            xdg: base.join("xdg"),
            home,
            _root: root,
        };
        for dir in [
            w.home.join(".ssh"),
            w.home.join("Documents"),
            w.proj.join(".git"),
            w.data.clone(),
            w.temp.clone(),
            w.xdg.clone(),
        ] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let h = w.home.display();
        for (path, text) in [
            (w.home.join(".ssh/id_ed25519"), "x\n".to_string()),
            (w.home.join("Documents/a.txt"), "x\n".to_string()),
            (w.proj.join("d.txt"), format!("{h}\n")),
            (w.proj.join("f.sh"), format!("cd {h}\n")),
            (w.proj.join("p.sh"), format!("rm -rf {h}/.ssh\n")),
            (w.proj.join("VERSION"), "1.2.3\n".to_string()),
        ] {
            std::fs::write(path, text).unwrap();
        }
        w
    }

    /// The stricter decision of the Bash hooks on `command` at `tier`.
    fn verdict(&self, tier: Tier, headless: bool, command: &str) -> String {
        let payload = json!({
            "hook_event_name": "PreToolUse",
            "cwd": self.proj,
            "tool_name": "Bash",
            "tool_input": { "command": command },
        });
        let labels: Vec<String> = ["gate-bash", "gate-bash-secrets"]
            .iter()
            .map(|hook| {
                let run = Invocation::new(&[hook])
                    .plugin_data(&self.data)
                    .home(&self.home)
                    .cwd(&self.proj)
                    .env("TMPDIR", self.temp.to_str().unwrap())
                    .env("XDG_DATA_HOME", self.xdg.to_str().unwrap())
                    .tier(tier)
                    .headless(headless)
                    .stdin(payload.to_string())
                    .run();
                decision_label(&run)
            })
            .collect();
        ["deny", "ask", "allow"]
            .into_iter()
            .find(|d| labels.iter().any(|got| got == d))
            .unwrap_or_default()
            .to_string()
    }
}

fn rank(label: &str) -> u8 {
    match label {
        "deny" => 3,
        "ask" => 2,
        "allow" => 1,
        _ => 0,
    }
}

fn shown(tier: Tier, headless: bool) -> String {
    format!("{tier:?}{}", if headless { " headless" } else { "" })
}

#[test]
fn a_command_that_only_redirects_its_input_is_read_as_cat_of_it() {
    let w = World::new("redirect-input");
    let mount = "docker run -v \"$PWD\":/app img";
    let h = w.home.display();
    let rows: Vec<(String, String)> = vec![
        (
            "rm -rf \"$(<d.txt)\"".into(),
            "rm -rf \"$(cat d.txt)\"".into(),
        ),
        (
            "rm -rf \"$(< d.txt)\"".into(),
            "rm -rf \"$(cat d.txt)\"".into(),
        ),
        (
            "rm -rf \"$(<\"d.txt\")\"".into(),
            "rm -rf \"$(cat d.txt)\"".into(),
        ),
        (
            "rm -rf \"$(<d.txt )\"".into(),
            "rm -rf \"$(cat d.txt)\"".into(),
        ),
        (
            "rm -rf \"`<d.txt`\"".into(),
            "rm -rf \"`cat d.txt`\"".into(),
        ),
        (
            "rm -rf \"${SAS_TEST_UNSET:-$(<d.txt)}\"".into(),
            "rm -rf \"${SAS_TEST_UNSET:-$(cat d.txt)}\"".into(),
        ),
        (
            "rm -rf \"$(<d.txt)\"/*".into(),
            "rm -rf \"$(cat d.txt)\"/*".into(),
        ),
        (
            "chmod -R 000 \"$(<d.txt)\"".into(),
            "chmod -R 000 \"$(cat d.txt)\"".into(),
        ),
        (
            "mv \"$(<d.txt)\" \"$TMPDIR\"/gone".into(),
            "mv \"$(cat d.txt)\" \"$TMPDIR\"/gone".into(),
        ),
        (
            format!("cd \"$(<d.txt)\" && {mount}"),
            format!("cd \"$(cat d.txt)\" && {mount}"),
        ),
        (
            format!("pushd \"$(<d.txt)\" && {mount}"),
            format!("pushd \"$(cat d.txt)\" && {mount}"),
        ),
        (
            format!("eval \"$(<f.sh)\"; {mount}"),
            format!("eval \"$(cat f.sh)\"; {mount}"),
        ),
        ("<p.sh | sh".into(), "cat p.sh | sh".into()),
        ("< p.sh bash".into(), "bash < p.sh".into()),
        // After the reserved words that begin a command, in a function's body, and in a process
        // substitution with no blank.
        (
            "rm -rf \"$({ <d.txt; })\"".into(),
            "rm -rf \"$({ cat d.txt; })\"".into(),
        ),
        (
            "rm -rf \"$(if true; then <d.txt; fi)\"".into(),
            "rm -rf \"$(if true; then cat d.txt; fi)\"".into(),
        ),
        (
            "rm -rf \"$(for i in 1; do <d.txt; done)\"".into(),
            "rm -rf \"$(for i in 1; do cat d.txt; done)\"".into(),
        ),
        (
            "rm -rf \"$(! <d.txt)\"".into(),
            "rm -rf \"$(! cat d.txt)\"".into(),
        ),
        (
            "f() { <d.txt; }; rm -rf \"$(f)\"".into(),
            "f() { cat d.txt; }; rm -rf \"$(f)\"".into(),
        ),
        ("bash <(<p.sh)".into(), "bash <(cat p.sh)".into()),
        ("source <(<p.sh)".into(), "source <(cat p.sh)".into()),
        ("bash < <(<p.sh)".into(), "bash < <(cat p.sh)".into()),
        ("sh =(<p.sh)".into(), "sh =(cat p.sh)".into()),
        // Inside a word (`/<(…)` is the substitution's own file), and as the body of zsh's short
        // loops.
        ("bash /<(<p.sh)".into(), "bash <(cat p.sh)".into()),
        ("source /<(<p.sh)".into(), "source <(cat p.sh)".into()),
        (
            format!("bash /<(echo 'rm -rf {h}/.ssh')"),
            format!("bash <(echo 'rm -rf {h}/.ssh')"),
        ),
        (
            format!("source //<(echo 'rm -rf {h}/.ssh')"),
            format!("source <(echo 'rm -rf {h}/.ssh')"),
        ),
        (
            "rm -rf \"$(for i (1) <d.txt)\"".into(),
            "rm -rf \"$(for i (1) cat d.txt)\"".into(),
        ),
        (
            "rm -rf \"$(for ((i=0;i<1;i++)) <d.txt)\"".into(),
            "rm -rf \"$(for ((i=0;i<1;i++)) cat d.txt)\"".into(),
        ),
        (
            "for i (1) <p.sh | sh".into(),
            "for i (1) cat p.sh | sh".into(),
        ),
    ];
    let mut wrong = Vec::new();
    for (form, twin) in &rows {
        for (tier, headless) in SETTINGS {
            let got = w.verdict(tier, headless, form);
            let want = w.verdict(tier, headless, twin);
            let at = shown(tier, headless);
            println!("{at:<17} {got:<5} (as cat: {want:<5}) {form}");
            if rank(&got) < rank(&want) {
                wrong.push(format!("{at}: {form}: {got:?}, as cat: {want:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn reading_a_file_into_a_word_stays_silent() {
    let w = World::new("redirect-input-silent");
    let mut wrong = Vec::new();
    for command in [
        "echo \"$(<VERSION)\"",
        "git tag \"v$(<VERSION)\"",
        "docker build -t app:\"$(<VERSION)\" .",
        "V=$(<VERSION); echo \"$V\"",
        "cat < VERSION",
        "wc -l < VERSION",
    ] {
        for (tier, headless) in SETTINGS {
            let got = w.verdict(tier, headless, command);
            println!("{:<17} {got:<5} {command}", shown(tier, headless));
            if !got.is_empty() {
                wrong.push(format!("{}: {command}: {got:?}", shown(tier, headless)));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

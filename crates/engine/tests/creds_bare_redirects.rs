//! A credential store or a token file named through `hl`, a link to the home in the hook's temporary
//! folder: only by a redirect, on a line with no command (`< "$TMPDIR"/hl/.vault-token`), before its
//! file is there (`echo x > "$TMPDIR"/hl/.cargo/credentials`), or by a delete's pattern
//! (`rm -f "$TMPDIR"/hl/.vault-tok*`). Each is read or written as the store spelled out is, at
//! Relaxed, Medium, High and headless. The lexer gives a line of redirects no command, so the
//! credential reader takes the line's redirects whatever commands it has; a file not there yet is
//! resolved through the links of the part that is; a delete's pattern goes unlisted only where its
//! folder is a temporary one both as spelled and where its links lead. An ordinary file named the
//! same ways stays silent, and at Off nothing is decided (test-hooks).

#![cfg(unix)]

mod common;

use std::path::PathBuf;

use common::{decision_label, Invocation, TempDir, Tier, TEST_HOOKS};

/// A home with a token file, an AWS store and an ordinary file, a project, and the hook's temporary
/// folder with `hl`, a link to the home.
struct World {
    _root: TempDir,
    home: PathBuf,
    proj: PathBuf,
    data: PathBuf,
    temp: PathBuf,
}

impl World {
    fn new(tag: &str) -> World {
        World::at(tag, true)
    }

    /// The same, with every folder spelled as the system's temporary folder spells it: on macOS
    /// through `/var`, a link to `/private/var`, so the home's own path holds a link.
    fn spelled(tag: &str) -> World {
        World::at(tag, false)
    }

    fn at(tag: &str, canonical: bool) -> World {
        let root = TempDir::new(tag);
        let base = match canonical {
            true => std::fs::canonicalize(root.path()).unwrap(),
            false => root.path().to_path_buf(),
        };
        let world = World {
            home: base.join("home"),
            proj: base.join("work/proj"),
            data: base.join("data"),
            temp: base.join("temp"),
            _root: root,
        };
        for (path, text) in [
            (world.home.join(".vault-token"), "s.token\n"),
            (world.home.join(".aws/credentials"), "[default]\n"),
            (world.home.join("Documents/a.txt"), "x\n"),
            (world.proj.join("src/main.rs"), "fn main() {}\n"),
            (world.temp.join("a/keep.txt"), "x\n"),
        ] {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        std::fs::create_dir_all(world.proj.join(".git")).unwrap();
        std::fs::create_dir_all(&world.data).unwrap();
        std::os::unix::fs::symlink(&world.home, world.temp.join("hl")).unwrap();
        world
    }

    /// The stricter decision of the two Bash hooks for `command`: `deny`, `ask`, `allow` or empty.
    fn verdict(&self, tier: Tier, headless: bool, command: &str) -> String {
        let payload = serde_json::json!({
            "hook_event_name": "PreToolUse",
            "cwd": self.proj,
            "tool_name": "Bash",
            "tool_input": { "command": command },
        });
        let temp = self.temp.to_string_lossy().into_owned();
        let labels: Vec<String> = ["gate-bash", "gate-bash-secrets"]
            .iter()
            .map(|sub| {
                let run = Invocation::new(&[sub])
                    .plugin_data(&self.data)
                    .home(&self.home)
                    .cwd(&self.proj)
                    .tier(tier)
                    .headless(headless)
                    .env("TMPDIR", &temp);
                decision_label(&run.stdin(payload.to_string()).run())
            })
            .collect();
        ["deny", "ask", "allow"]
            .into_iter()
            .find(|d| labels.iter().any(|got| got == d))
            .unwrap_or_default()
            .to_string()
    }

    /// Each `(line, spelled)`: the line denied at every deciding setting, as its target spelled out is.
    fn assert_denied(&self, rows: &[(&str, &str)]) {
        let mut wrong = Vec::new();
        for (line, spelled) in rows {
            for (tier, headless) in SETTINGS {
                let got = self.verdict(tier, headless, line);
                let want = self.verdict(tier, headless, spelled);
                println!("{tier:?} headless={headless} {got:<5} (spelled out: {want:<5}) {line}");
                if want != "deny" || got != "deny" {
                    wrong.push(format!(
                        "{tier:?} headless={headless}: `{line}` is `{got}`, `{spelled}` is `{want}`"
                    ));
                }
            }
        }
        assert!(wrong.is_empty(), "not refused:\n{}", wrong.join("\n"));
    }
}

/// Relaxed, Medium, High, and headless at Relaxed and High.
const SETTINGS: [(Tier, bool); 5] = [
    (Tier::Relaxed, false),
    (Tier::Medium, false),
    (Tier::High, false),
    (Tier::Relaxed, true),
    (Tier::High, true),
];

/// Lines of redirects alone, and the same file spelled out.
const ROWS: &[(&str, &str)] = &[
    ("< \"$TMPDIR\"/hl/.vault-token", "cat ~/.vault-token"),
    (
        "< \"$TMPDIR\"/hl/.aws/credentials",
        "cat ~/.aws/credentials",
    ),
    ("> \"$TMPDIR\"/hl/.vault-token", "echo x > ~/.vault-token"),
    (
        "< \"$TMPDIR\"/hl/.aws/credentials > \"$TMPDIR\"/a/c",
        "cat ~/.aws/credentials",
    ),
];

/// Stores written through the link before their file, or its folder, is there; and the same
/// spelled out.
const NOT_THERE_YET: &[(&str, &str)] = &[
    (
        "echo x > \"$TMPDIR\"/hl/.cargo/credentials",
        "echo x > ~/.cargo/credentials",
    ),
    ("echo x >> \"$TMPDIR\"/hl/.npmrc", "echo x >> ~/.npmrc"),
    (
        "cp \"$TMPDIR\"/a/keep.txt \"$TMPDIR\"/hl/.git-credentials",
        "cp \"$TMPDIR\"/a/keep.txt ~/.git-credentials",
    ),
];

/// Stores cleared by a pattern through the link, and the same spelled out.
const PATTERN_DELETES: &[(&str, &str)] = &[
    ("rm -rf \"$TMPDIR\"/hl/.aws/*", "rm -rf ~/.aws/*"),
    ("rm -f \"$TMPDIR\"/hl/.vault-tok*", "rm -f ~/.vault-tok*"),
];

/// An archive unpacked into a key folder through the link, and the same spelled out.
const UNPACKS: &[(&str, &str)] = &[
    (
        "cd \"$TMPDIR\"/hl && tar -xf \"$TMPDIR\"/a/x.tar -C .ssh",
        "tar -xf \"$TMPDIR\"/a/x.tar -C ~/.ssh",
    ),
    (
        "cd \"$TMPDIR\"/hl && tar -xf \"$TMPDIR\"/a/x.tar -C .aws",
        "tar -xf \"$TMPDIR\"/a/x.tar -C ~/.aws",
    ),
    (
        "cd \"$TMPDIR\"/hl && tar -xf \"$TMPDIR\"/a/x.tar -C .gnupg",
        "tar -xf \"$TMPDIR\"/a/x.tar -C ~/.gnupg",
    ),
];

/// Ordinary files named the same ways.
const ORDINARY: &[&str] = &[
    "< \"$TMPDIR\"/hl/Documents/a.txt",
    "> \"$TMPDIR\"/a/out.txt",
    "< src/main.rs",
    "echo x > \"$TMPDIR\"/hl/Documents/new.txt",
    "rm -rf \"$TMPDIR\"/a/*",
];

#[test]
fn a_store_named_only_by_a_redirect_through_a_link_is_refused() {
    World::new("bare-redirects").assert_denied(ROWS);
}

#[test]
fn a_store_written_through_a_link_before_it_is_there_is_refused() {
    World::new("not-there-yet").assert_denied(NOT_THERE_YET);
}

#[test]
fn a_store_cleared_by_a_pattern_through_a_link_is_refused() {
    World::new("pattern-deletes").assert_denied(PATTERN_DELETES);
}

#[test]
fn a_key_folder_unpacked_into_through_a_link_is_refused() {
    World::new("unpacks").assert_denied(UNPACKS);
}

/// A home whose own path holds a link is judged in both its forms: what a line reaches through `hl`
/// resolves to the home without its links.
#[test]
fn a_home_spelled_through_a_link_keeps_these_refusals() {
    let w = World::spelled("spelled-home");
    for rows in [ROWS, NOT_THERE_YET, PATTERN_DELETES, UNPACKS] {
        w.assert_denied(rows);
    }
}

#[test]
fn an_ordinary_file_named_these_ways_stays_silent() {
    let worlds = [
        World::new("bare-redirects-ordinary"),
        World::spelled("spelled-ordinary"),
    ];
    for w in &worlds {
        for line in ORDINARY {
            for (tier, headless) in SETTINGS {
                assert_eq!(
                    w.verdict(tier, headless, line),
                    "",
                    "{line} at {tier:?} headless={headless} in {}",
                    w.home.display()
                );
            }
        }
    }
}

#[test]
fn off_decides_none_of_them() {
    if !TEST_HOOKS {
        return;
    }
    let w = World::new("bare-redirects-off");
    let rows = ROWS
        .iter()
        .chain(NOT_THERE_YET)
        .chain(PATTERN_DELETES)
        .chain(UNPACKS);
    let lines = rows.map(|(line, _)| *line).chain(ORDINARY.iter().copied());
    for line in lines {
        assert_eq!(w.verdict(Tier::Off, false, line), "", "{line} at Off");
    }
}

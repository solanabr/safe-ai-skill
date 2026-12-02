//! Publish gate: a release published to a package registry cannot be taken back, and the
//! registry is a developer host the exfil list never blocks, so whatever the package holds
//! (a `.env`, a keypair) reaches a public mirror with no other layer in the way.
//!
//! | | Off | Relaxed | Medium | High |
//! |---|---|---|---|---|
//! | publish (below) | ask | ask | deny | deny |
//! | … with a dry-run flag, or to a registry on this machine | n/o | n/o | n/o | n/o |
//!
//! Headless turns the ask into a deny ([`crate::headless::apply`]); the one place a headless
//! escape would be honoured is [`crate::headless::escape_granted`], which honours none.
//!
//! Publishes: `npm publish` (and its abbreviations) and `npm unpublish`; `pnpm publish` (also
//! `-r`, `--filter`, `recursive`); `yarn publish`, `yarn npm publish` (also under `yarn
//! workspace`/`workspaces foreach`); `bun publish`; `cargo publish`, `cargo workspaces publish`,
//! `cargo release --execute`; `twine upload`; `uv`, `poetry`, `flit`, `hatch`, `pdm`, `rye`
//! publish; `maturin publish|upload`; `setup.py … upload`; `gem push`; `deno publish`,
//! `jsr publish`; `dart|flutter pub publish`; `mix hex.publish`; `dotnet nuget push`,
//! `nuget push`; `pod trunk push`; `vsce|ovsx publish`; `lerna publish`; `changeset publish`;
//! `semantic-release`; `release-it`; `np`. They are found behind package runners (`npx`,
//! `npm exec`, `pnpm exec|dlx`, `yarn dlx|exec`, `bunx`, `uvx`, `uv run`, `pipx run`,
//! `poetry run`, `hatch run`, `pdm run`, `python -m`) and in a `package.json` script that
//! `npm|pnpm|yarn|bun run <name>` (or `pnpm|yarn|bun <name>`) runs, with its `pre`/`post`
//! scripts, and in the version scripts `npm version` runs, three scripts deep.
//!
//! Not a publish: a dry run (`--dry-run`, `cargo publish -n`, `semantic-release -d`,
//! `np --preview`), a registry URL on this machine (`--registry http://localhost:4873`,
//! `npm_config_registry=…` on the line), `npm pack`, `cargo package`, and a command naming
//! `publish` as data (a commit message). Not covered: `docker push`, `gh release create`, a tag
//! push that starts a release workflow, and a publish inside a script file or Makefile.

use std::path::{Path, PathBuf};

use crate::context::shell::{self, base_name, SimpleCommand};
use crate::gate::Verdict;
use crate::gates::bash::MAX_PARSE_BYTES;
use crate::headless::{self, Escape};
use crate::policy::tier::Tier;
use crate::policy::Policy;

/// The largest `package.json` read.
const MAX_PACKAGE_BYTES: u64 = 512 * 1024;

/// How many scripts deep a `run` is followed.
const MAX_SCRIPT_DEPTH: usize = 3;

/// Decide a Bash `command`: an ask at Off and Relaxed, a deny at Medium and High, when it
/// publishes (see the module docs); `None` otherwise.
pub fn decide(command: &str, cwd: &Path, _policy: &Policy, tier: Tier) -> Option<Verdict> {
    if command.len() > MAX_PARSE_BYTES || !may_concern(command) {
        return None;
    }
    let found = find(command, cwd, 0)?;
    verdict(&found, tier)
}

/// The verdict on publish `what` at `tier`: the headless escape is decided in one place.
fn verdict(what: &str, tier: Tier) -> Option<Verdict> {
    match tier {
        Tier::Off | Tier::Relaxed => {
            if headless::detect() && headless::escape_granted(Escape::Publish) {
                return None;
            }
            Some(Verdict::Ask(format!(
                "safe-ai-skill publish gate: {what} publishes to a package registry, which cannot \
                 be taken back and puts whatever the package holds on a public mirror; approve it \
                 only if the package, the version and the registry are right."
            )))
        }
        Tier::Medium | Tier::High => Some(Verdict::Deny(format!(
            "safe-ai-skill publish gate: {what} publishes to a package registry, which tier {} \
             leaves to the user; if the user wants it, they run it themselves.",
            tier.label()
        ))),
    }
}

/// Whether `command` may publish at all (lowercase needles).
fn may_concern(command: &str) -> bool {
    let lower = command.to_ascii_lowercase();
    [
        "publish", "upload", "push", "release", "run", "version", "pub", " np", "np ",
    ]
    .iter()
    .any(|n| lower.contains(n))
        || lower.trim() == "np"
        || ["pnpm", "yarn", "bun"].iter().any(|p| lower.contains(p))
}

/// The publish `command` runs (the label for the reason), following package scripts `depth`
/// levels in, in a command running in `cwd`.
fn find(command: &str, cwd: &Path, depth: usize) -> Option<String> {
    let parsed = shell::parse(command);
    // `npm_config_registry=http://localhost:4873 npm publish`: a local registry on the line.
    if parsed.commands.len() == 1 && parsed.assigned_values.iter().any(|v| local_url(v)) {
        return None;
    }
    let mut dir = cwd.to_path_buf();
    for cmd in &parsed.commands {
        if cmd.program() == "cd" {
            match cmd.words.get(1) {
                Some(w) if !w.dynamic && cmd.words.len() == 2 => {
                    dir = crate::gates::targets::lexical(&dir.join(&w.text))
                }
                _ => {}
            }
            continue;
        }
        let words = unwrap_runners(&words_of(cmd));
        if let Some(label) = publish_label(&words) {
            return Some(format!("`{label}`"));
        }
        if depth < MAX_SCRIPT_DEPTH {
            if let Some(label) = script_publish(&words, &dir, depth) {
                return Some(label);
            }
        }
    }
    None
}

fn words_of(cmd: &SimpleCommand) -> Vec<String> {
    cmd.words.iter().map(|w| w.text.clone()).collect()
}

/// The program a package or binary word names: `@scope/name@1.2` → `name`, `name@1` →
/// `name`, a path → its base name; `@changesets/cli` → `changeset`, `@vscode/vsce` → `vsce`.
fn program_name(word: &str) -> String {
    let lower = word.to_ascii_lowercase();
    match lower.as_str() {
        w if w.starts_with("@changesets/cli") => return "changeset".into(),
        w if w.starts_with("@vscode/vsce") => return "vsce".into(),
        w if w.starts_with("@jsr/") || w == "jsr" => return "jsr".into(),
        _ => {}
    }
    let base = lower.rsplit('/').next().unwrap_or(&lower).to_string();
    let base = match base.split_once('@') {
        Some((name, _)) if !name.is_empty() => name.to_string(),
        _ => base,
    };
    base_name(&base)
}

/// Runners whose argv is a package or command to run: `(runner, subcommand)`, empty for none.
const RUNNERS: &[(&str, &str)] = &[
    ("npx", ""),
    ("pnpx", ""),
    ("bunx", ""),
    ("uvx", ""),
    ("npm", "exec"),
    ("npm", "x"),
    ("pnpm", "exec"),
    ("pnpm", "dlx"),
    ("yarn", "dlx"),
    ("yarn", "exec"),
    ("bun", "x"),
    ("uv", "run"),
    ("pipx", "run"),
    ("poetry", "run"),
    ("hatch", "run"),
    ("pdm", "run"),
    ("rye", "run"),
];

/// Runner flags that take the next word as their value.
const RUNNER_VALUE_FLAGS: &[&str] = &[
    "-p",
    "--package",
    "--with",
    "--python",
    "--from",
    "-e",
    "--env",
    "--spec",
    "--project",
    "--directory",
    "-w",
    "--workspace",
];

/// `words` with package runners peeled off, three deep: the words of the command they run.
fn unwrap_runners(words: &[String]) -> Vec<String> {
    let mut words: Vec<String> = words.to_vec();
    for _ in 0..3 {
        let Some(first) = words.first().map(|w| program_name(w)) else {
            return words;
        };
        if matches!(first.as_str(), "python" | "python3" | "py") || first.starts_with("python3.") {
            if let Some(i) = words.iter().position(|w| w == "-m") {
                words = words[i + 1..].to_vec();
                continue;
            }
            // `python setup.py sdist upload`: the script is the program.
            if words.get(1).is_some_and(|w| w.ends_with("setup.py")) {
                words = words[1..].to_vec();
                continue;
            }
            return words;
        }
        let second = words.get(1).map(String::as_str).unwrap_or("");
        let Some((_, sub)) = RUNNERS
            .iter()
            .find(|(r, s)| *r == first && (s.is_empty() || *s == second))
        else {
            return words;
        };
        let mut i = if sub.is_empty() { 1 } else { 2 };
        // `npx -p @changesets/cli changeset publish`: the binary follows the flags.
        while let Some(w) = words.get(i) {
            if w == "--" {
                i += 1;
                break;
            }
            if !w.starts_with('-') {
                break;
            }
            i += if RUNNER_VALUE_FLAGS.contains(&w.as_str()) {
                2
            } else {
                1
            };
        }
        if i >= words.len() {
            return words;
        }
        words = words[i..].to_vec();
    }
    words
}

/// The first `count` non-flag words of `words[1..]`, skipping the values of `value_flags`.
fn positionals<'a>(words: &'a [String], value_flags: &[&str]) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut i = 1;
    while let Some(w) = words.get(i) {
        if w == "--" {
            out.extend(words[i + 1..].iter().map(String::as_str));
            break;
        }
        if w.starts_with('-') || w.starts_with('+') {
            i += if value_flags.contains(&w.as_str()) {
                2
            } else {
                1
            };
            continue;
        }
        out.push(w.as_str());
        i += 1;
    }
    out
}

/// Whether `words` hold any of `flags` (an `=value` form included for long flags).
fn has(words: &[String], flags: &[&str]) -> bool {
    words.iter().any(|w| {
        flags.iter().any(|f| {
            w == f || (f.starts_with("--") && w.strip_prefix(f).is_some_and(|r| r == "=true"))
        })
    })
}

/// A URL whose host is this machine.
fn local_url(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    ["://localhost", "://127.0.0.1", "://[::1]", "://0.0.0.0"]
        .iter()
        .any(|h| lower.contains(h))
}

/// The publish `words` run, as a label; `None` for none, a dry run or a local registry.
fn publish_label(words: &[String]) -> Option<String> {
    let program = program_name(words.first()?);
    let pos = |flags: &[&str]| positionals(words, flags);
    let first = |flags: &[&str]| pos(flags).first().map(|s| s.to_string());
    let label = match program.as_str() {
        "npm" => {
            let sub = first(&[
                "-w",
                "--workspace",
                "--prefix",
                "-C",
                "--registry",
                "--tag",
                "--access",
                "--otp",
                "--userconfig",
                "--cache",
            ])?;
            if sub.len() >= 3 && "publish".starts_with(sub.as_str()) {
                "npm publish".to_string()
            } else if sub.len() >= 5 && "unpublish".starts_with(sub.as_str()) {
                "npm unpublish".to_string()
            } else {
                return None;
            }
        }
        "pnpm" => {
            let p = pos(&[
                "--filter",
                "-F",
                "-C",
                "--dir",
                "--registry",
                "--tag",
                "--access",
            ]);
            match p.as_slice() {
                ["publish", ..] | ["recursive" | "m" | "multi", "publish", ..] => {
                    "pnpm publish".to_string()
                }
                _ => return None,
            }
        }
        "yarn" => {
            let p = pos(&["--cwd", "--registry", "--tag", "--access"]);
            if p.first() == Some(&"publish") {
                "yarn publish".to_string()
            } else if p.windows(2).any(|w| w == ["npm", "publish"]) {
                "yarn npm publish".to_string()
            } else {
                return None;
            }
        }
        "bun" | "deno" | "jsr" | "uv" | "poetry" | "flit" | "hatch" | "pdm" | "rye" | "vsce"
        | "ovsx" | "lerna" | "changeset" => {
            if first(&[
                "--registry",
                "--index",
                "--publish-url",
                "-r",
                "--repository",
                "--cwd",
            ])
            .as_deref()
                != Some("publish")
            {
                return None;
            }
            format!("{program} publish")
        }
        "cargo" => {
            let p = pos(&[
                "-Z",
                "--config",
                "-C",
                "--manifest-path",
                "-p",
                "--package",
                "--registry",
                "--index",
                "--token",
                "--target",
                "--target-dir",
                "-j",
                "--jobs",
                "--features",
                "-F",
            ]);
            match p.as_slice() {
                ["publish", ..] => "cargo publish".to_string(),
                ["workspaces" | "ws", "publish", ..] => "cargo workspaces publish".to_string(),
                ["release", ..]
                    if has(words, &["--execute", "-x"]) && !has(words, &["--no-publish"]) =>
                {
                    "cargo release --execute".to_string()
                }
                _ => return None,
            }
        }
        "twine" => {
            if first(&["-r", "--repository", "--repository-url", "-u", "-p"]).as_deref()
                != Some("upload")
            {
                return None;
            }
            "twine upload".to_string()
        }
        "maturin" => match first(&[]).as_deref() {
            Some("publish" | "upload") => "maturin publish".to_string(),
            _ => return None,
        },
        "setup.py" => {
            if !words.iter().any(|w| w == "upload") {
                return None;
            }
            "setup.py upload".to_string()
        }
        "gem" => {
            if first(&["-k", "--key", "--host"]).as_deref() != Some("push") {
                return None;
            }
            "gem push".to_string()
        }
        "dart" | "flutter" => match pos(&[]).as_slice() {
            ["pub", "publish", ..] => format!("{program} pub publish"),
            _ => return None,
        },
        "pub" => {
            if first(&[]).as_deref() != Some("publish") {
                return None;
            }
            "pub publish".to_string()
        }
        "mix" => {
            if first(&[]).as_deref() != Some("hex.publish") {
                return None;
            }
            "mix hex.publish".to_string()
        }
        "dotnet" => match pos(&[]).as_slice() {
            ["nuget", "push", ..] => "dotnet nuget push".to_string(),
            _ => return None,
        },
        "nuget" => {
            if first(&[]).as_deref() != Some("push") {
                return None;
            }
            "nuget push".to_string()
        }
        "pod" => match pos(&[]).as_slice() {
            ["trunk", "push", ..] => "pod trunk push".to_string(),
            _ => return None,
        },
        "semantic-release" | "release-it" => {
            if has(words, &["-d"]) {
                return None;
            }
            program.clone()
        }
        "np" => {
            if has(words, &["--preview"]) {
                return None;
            }
            "np".to_string()
        }
        _ => return None,
    };
    if dry_run(&program, words) || words.iter().any(|w| local_url(w)) {
        return None;
    }
    Some(label)
}

/// Whether `words` ask `program` for a dry run.
fn dry_run(program: &str, words: &[String]) -> bool {
    if has(words, &["--dry-run", "--dryrun"]) {
        return true;
    }
    match program {
        "cargo" | "dart" | "flutter" | "pub" => has(words, &["-n"]),
        _ => false,
    }
}

/// The publish a `package.json` script that `words` runs holds, as a label.
fn script_publish(words: &[String], dir: &Path, depth: usize) -> Option<String> {
    let program = program_name(words.first()?);
    if !matches!(program.as_str(), "npm" | "pnpm" | "yarn" | "bun") {
        return None;
    }
    let p = positionals(
        words,
        &[
            "--prefix",
            "-C",
            "--dir",
            "--cwd",
            "-w",
            "--workspace",
            "--filter",
            "-F",
        ],
    );
    let names: Vec<String> = match (program.as_str(), p.as_slice()) {
        ("npm", ["run" | "run-script" | "rum" | "urn", name, ..]) => {
            vec![
                format!("pre{name}"),
                name.to_string(),
                format!("post{name}"),
            ]
        }
        ("npm", ["version", ..]) => {
            vec!["preversion".into(), "version".into(), "postversion".into()]
        }
        ("npm", _) => return None,
        (_, ["run", name, ..]) | (_, [name, ..]) => {
            vec![
                format!("pre{name}"),
                name.to_string(),
                format!("post{name}"),
            ]
        }
        _ => return None,
    };
    let package_dir = prefix_dir(words, dir);
    let scripts = scripts_of(&package_dir)?;
    for name in &names {
        let Some(body) = scripts.get(name).and_then(|v| v.as_str()) else {
            continue;
        };
        if let Some(inner) = find(body, &package_dir, depth + 1) {
            let shown = p.iter().take(2).copied().collect::<Vec<_>>().join(" ");
            return Some(format!(
                "`{program} {shown}` (its `{name}` script runs {inner})"
            ));
        }
    }
    None
}

/// The directory a package manager runs in: its `--prefix`/`-C`/`--dir`/`--cwd` value, else
/// `dir`.
fn prefix_dir(words: &[String], dir: &Path) -> PathBuf {
    for (i, w) in words.iter().enumerate() {
        for flag in ["--prefix", "-C", "--dir", "--cwd"] {
            let value = if w == flag {
                words.get(i + 1).cloned()
            } else {
                w.strip_prefix(&format!("{flag}=")).map(str::to_string)
            };
            if let Some(v) = value {
                return crate::gates::targets::lexical(&dir.join(v));
            }
        }
    }
    dir.to_path_buf()
}

/// The `scripts` object of `dir/package.json` (bounded read).
fn scripts_of(dir: &Path) -> Option<serde_json::Map<String, serde_json::Value>> {
    let path = dir.join("package.json");
    let meta = crate::localfs::metadata(&path).ok()?;
    if !meta.is_file() || meta.len() > MAX_PACKAGE_BYTES {
        return None;
    }
    let text = std::fs::read_to_string(&path).ok()?;
    let json: serde_json::Value = serde_json::from_str(&text).ok()?;
    json.get("scripts")?.as_object().cloned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn label(command: &str) -> Option<String> {
        let parsed = shell::parse(command);
        parsed
            .commands
            .iter()
            .find_map(|c| publish_label(&unwrap_runners(&words_of(c))))
    }

    #[test]
    fn spellings() {
        for (command, want) in [
            ("npm publish", "npm publish"),
            ("npm publ --tag next", "npm publish"),
            ("npm --workspace a publish", "npm publish"),
            ("pnpm -r publish", "pnpm publish"),
            ("pnpm --filter x publish", "pnpm publish"),
            ("yarn workspace a npm publish", "yarn npm publish"),
            ("cargo +nightly publish -p a", "cargo publish"),
            ("cargo ws publish", "cargo workspaces publish"),
            ("python3 -m twine upload dist/*", "twine upload"),
            ("uvx twine upload dist/*", "twine upload"),
            (
                "npx -p @changesets/cli changeset publish",
                "changeset publish",
            ),
            ("npx @vscode/vsce@2.0.0 publish", "vsce publish"),
            ("bunx semantic-release", "semantic-release"),
        ] {
            assert_eq!(label(command).as_deref(), Some(want), "{command}");
        }
        for command in [
            "npm pack",
            "npm run publish-docs",
            "npm view x",
            "npm pkg set publishConfig.access=public",
            "cargo package",
            "cargo release patch",
            "npm publish --dry-run",
            "cargo publish -n",
            "npx semantic-release -d",
            "np --preview",
            "pnpm publish --registry=http://localhost:4873",
            "twine check dist/*",
            "gem build x.gemspec",
        ] {
            assert_eq!(label(command), None, "{command}");
        }
    }

    #[test]
    fn verdict_by_tier() {
        assert!(matches!(
            verdict("`npm publish`", Tier::Off),
            Some(Verdict::Ask(_))
        ));
        assert!(matches!(
            verdict("`npm publish`", Tier::Relaxed),
            Some(Verdict::Ask(_))
        ));
        assert!(matches!(
            verdict("`npm publish`", Tier::Medium),
            Some(Verdict::Deny(_))
        ));
        assert!(matches!(
            verdict("`npm publish`", Tier::High),
            Some(Verdict::Deny(_))
        ));
    }
}

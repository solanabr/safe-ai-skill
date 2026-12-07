//! Package publish gate: a command that uploads a package version to a registry.
//!
//! A registry keeps a published version (npm never reuses one, and a yanked crates.io version
//! stays downloadable), and the registry is a host every other check lets through, so no host list
//! stops the upload.
//!
//! | What | Off / Relaxed | Medium | High |
//! |---|---|---|---|
//! | A publish (`PUBLISHERS`): `npm`, `pnpm`, `yarn` and `bun publish`, `yarn npm publish`, `npm unpublish`, `cargo publish`, `twine upload`, `gem push`, … | ask | deny | deny |
//!
//! Headless turns the ask into a deny upstream. A dry run (`--dry-run`, and `cargo publish -n`) is
//! not a publish, for the tools that have one. Nor is an upload to a registry on this machine
//! (`--registry http://localhost:4873`).
//!
//! Positions come from [`shell::parse`], so a commit message or a changelog line naming
//! `npm publish` is data. A publisher is also found behind a package runner the parser reads
//! through (`npx`, `pnpm dlx`, `uvx`, `yarn workspaces foreach`, …), a runner it does not strip
//! ([`shellcmd::peel`]: `flock`, `taskset`, …), what `find -exec` and `su -c` run, `python -m twine`, and a `yarn`, `pnpm` or `bun`
//! that runs a publisher's own binary (`pnpm changeset publish`). A `package.json` script that
//! publishes is a publish too, with its `pre` and `post` scripts (`npm run release`,
//! `pnpm release`).
//!
//! Known misses: a publish inside a Makefile target or a script file, a program or subcommand held
//! in a variable, and an upload by `curl`.

use std::path::{Path, PathBuf};

use crate::context::shell::{self, base_name, Word};
use crate::gate::Verdict;
use crate::gates::bash::MAX_PARSE_BYTES;
use crate::gates::targets::{self, Scope};
use crate::gates::{envread, fetchexec, shellcmd};
use crate::policy::tier::Tier;
use crate::policy::Policy;

/// Deepest chain of runners followed (`flock f npx lerna publish`), and of package scripts.
const MAX_DEPTH: usize = 4;

/// Publishers: the program, the subcommand words that make it upload, and its dry-run flags.
const PUBLISHERS: &[(&str, &[&str], &[&str])] = &[
    ("npm", &["publish"], &["--dry-run"]),
    ("npm", &["unpublish"], &["--dry-run"]),
    ("pnpm", &["publish"], &["--dry-run"]),
    ("yarn", &["publish"], &[]),
    ("yarn", &["npm", "publish"], &["--dry-run"]),
    ("bun", &["publish"], &["--dry-run"]),
    ("deno", &["publish"], &["--dry-run"]),
    ("jsr", &["publish"], &["--dry-run"]),
    ("lerna", &["publish"], &[]),
    ("changeset", &["publish"], &[]),
    ("cargo", &["publish"], &["--dry-run", "-n"]),
    ("cargo", &["workspaces", "publish"], &["--dry-run"]),
    ("cargo", &["ws", "publish"], &["--dry-run"]),
    ("cargo", &["release"], &["--no-publish"]),
    ("twine", &["upload"], &[]),
    ("poetry", &["publish"], &["--dry-run"]),
    ("uv", &["publish"], &["--dry-run"]),
    ("flit", &["publish"], &[]),
    ("hatch", &["publish"], &[]),
    ("pdm", &["publish"], &["--dry-run"]),
    ("rye", &["publish"], &[]),
    ("maturin", &["publish"], &[]),
    ("maturin", &["upload"], &[]),
    ("gem", &["push"], &[]),
    ("dotnet", &["nuget", "push"], &[]),
    ("nuget", &["push"], &[]),
    ("dart", &["pub", "publish"], &["--dry-run", "-n"]),
    ("flutter", &["pub", "publish"], &["--dry-run", "-n"]),
    ("mix", &["hex.publish"], &["--dry-run"]),
    ("pod", &["trunk", "push"], &[]),
    ("vsce", &["publish"], &[]),
    ("ovsx", &["publish"], &[]),
    // Release tools that publish when they run.
    ("semantic-release", &[], &["--dry-run", "-d"]),
    ("release-it", &[], &["--dry-run"]),
    ("np", &[], &["--preview"]),
];

fn is_publisher(program: &str) -> bool {
    PUBLISHERS.iter().any(|(name, _, _)| *name == program)
}

/// Decide a Bash `command` that runs in `cwd` against the publish gate (see the module docs).
/// `None` when it publishes nothing. Off asks as Relaxed does.
pub fn decide(command: &str, cwd: &Path, _policy: &Policy, tier: Tier) -> Option<Verdict> {
    if command.len() > MAX_PARSE_BYTES || !shell::either_spelling(command, may_concern) {
        return None;
    }
    let found = publish_in(command, cwd, 0)?;
    Some(if tier >= Tier::Medium {
        Verdict::Deny(format!(
            "safe-ai-skill publish gate: this runs `{found}`, which uploads a package to a \
             registry that keeps every published version; the {} tier denies it, so ask the user \
             to publish it themselves.",
            tier.label()
        ))
    } else {
        Verdict::Ask(format!(
            "safe-ai-skill publish gate: this runs `{found}`, which uploads a package to a \
             registry that keeps every published version; confirm the package, the version and \
             the registry before approving."
        ))
    })
}

/// The publish `command` runs in `cwd`, itself or through a package script.
fn publish_in(command: &str, cwd: &Path, depth: usize) -> Option<String> {
    if depth > MAX_DEPTH {
        return None;
    }
    let parsed = shell::parse(command);
    // `npm_config_registry=http://localhost:4873 npm publish`
    if parsed
        .assigned_values
        .iter()
        .any(|v| envread::all_local(&[v.as_str()]))
    {
        return None;
    }
    let env = |name: &str| std::env::var(name).ok();
    let homes = targets::session_homes();
    let start = Scope::new(&env, homes.first().map(PathBuf::as_path), None, cwd, false);
    let mut found = None;
    targets::walk(&parsed, start, &mut |cmd, _, scope| {
        if found.is_none() {
            found = publish(&cmd.words, 0)
                .or_else(|| script_publish(&cmd.words, scope.dir.as_deref()?, depth));
        }
    });
    found
}

/// The publish a `package.json` script runs, when `words` runs one (`npm run NAME`, `pnpm NAME`)
/// in `dir`, with its `pre` and `post` scripts.
fn script_publish(words: &[Word], dir: &Path, depth: usize) -> Option<String> {
    const DIR_OPTIONS: &[&str] = &["--prefix", "-C", "--dir", "--cwd"];
    const VALUE_OPTIONS: &[&str] = &["-w", "--workspace", "--filter", "-F"];
    let program = base_name(&words.first()?.text);
    if !matches!(program.as_str(), "npm" | "pnpm" | "yarn" | "bun") {
        return None;
    }
    let mut dir: PathBuf = dir.to_path_buf();
    let mut operands: Vec<&str> = Vec::new();
    let mut words = words.iter().skip(1).map(|w| w.text.as_str());
    while let Some(word) = words.next() {
        let (option, value) = word
            .split_once('=')
            .map_or((word, None), |(o, v)| (o, Some(v)));
        if DIR_OPTIONS.contains(&option) {
            dir.push(value.or_else(|| words.next())?);
        } else if VALUE_OPTIONS.contains(&option) && value.is_none() {
            words.next();
        } else if word == "--" {
            break;
        } else if !word.starts_with('-') {
            operands.push(word);
        }
    }
    let name = match (program.as_str(), operands.as_slice()) {
        (_, ["run" | "run-script", name, ..]) => name,
        // `npm release` is no script; the others run one by its name.
        ("pnpm" | "yarn" | "bun", [name, ..]) => name,
        _ => return None,
    };
    let scripts = fetchexec::package_json_scripts(&dir);
    [
        format!("pre{name}"),
        name.to_string(),
        format!("post{name}"),
    ]
    .iter()
    .find_map(|script| publish_in(scripts.get(script)?.as_str()?, &dir, depth + 1))
    .map(|found| format!("{found}` in the `{name}` script of `package.json"))
}

/// The byte prefilter: a word of a publish (`publish`, `upload`, `push`, `release`, `np`) or a
/// package manager that may run a script, in any case, with quotes and backslashes inside the word
/// skipped (`pub"l"ish`, `p\ush`), or ANSI-C quoting. Allocation-free.
pub fn may_concern(command: &str) -> bool {
    let b = command.as_bytes();
    if b.windows(2).any(|w| w == b"$'") {
        return true;
    }
    const NEEDLES: [&[u8]; 7] = [
        b"publish", b"upload", b"push", b"release", b"np", b"yarn", b"bun",
    ];
    let skip = |c: u8| matches!(c, b'\\' | b'\'' | b'"');
    for i in 0..b.len() {
        let first = b[i].to_ascii_lowercase();
        'needle: for needle in NEEDLES {
            if first != needle[0] {
                continue;
            }
            let mut j = i + 1;
            for &want in &needle[1..] {
                while j < b.len() && skip(b[j]) {
                    j += 1;
                }
                if b.get(j).map(u8::to_ascii_lowercase) != Some(want) {
                    continue 'needle;
                }
                j += 1;
            }
            return true;
        }
    }
    false
}

/// The publish `words` run, as `program subcommand` (`npm publish`), looking through runners;
/// `None` when they publish nothing.
fn publish(words: &[Word], depth: usize) -> Option<String> {
    if depth > MAX_DEPTH {
        return None;
    }
    let program = base_name(&words.first()?.text);
    for (name, sub, dry_run) in PUBLISHERS {
        if *name != program || !runs_subcommand(words, sub) {
            continue;
        }
        // A dry-run flag counts anywhere after the program (`npm --dry-run publish`).
        let dry = dry_run_of(&words[1..], dry_run);
        // `cargo release` only shows its plan without this.
        let plan = *sub == ["release"] && !dry_run_of(words, &["--execute", "-x"]);
        let texts: Vec<&str> = words.iter().map(|w| w.text.as_str()).collect();
        if dry || plan || envread::all_local(&texts) {
            return None;
        }
        return Some([&[*name], *sub].concat().join(" "));
    }
    // `yarn workspace <name> <command>` and `yarn workspaces foreach [options] <command>` run
    // `yarn <command>` in the workspaces.
    if program == "yarn" {
        if let Some(at) = yarn_workspace_command(words) {
            let mut inner = vec![words[0].clone()];
            inner.extend_from_slice(&words[at..]);
            return publish(&inner, depth + 1);
        }
    }
    let inner = runner_target(words, &program)?;
    publish(&words[inner..], depth + 1)
}

/// Value-taking options of `yarn workspaces foreach`.
const FOREACH_VALUE_OPTIONS: &[&str] = &["--from", "--include", "--exclude", "-j", "--jobs"];

/// Where the command `yarn workspace NAME …` or `yarn workspaces foreach [options] …` runs in
/// each workspace starts, if `words` is one.
fn yarn_workspace_command(words: &[Word]) -> Option<usize> {
    let mut i = match words.get(1)?.text.as_str() {
        "workspace" => 3,
        "workspaces" if words.get(2)?.text == "foreach" => 3,
        _ => return None,
    };
    if words[1].text == "workspaces" {
        while let Some(w) = words.get(i) {
            let t = w.text.as_str();
            if !t.starts_with('-') {
                break;
            }
            let o = t.split_once('=').map_or(t, |(o, _)| o);
            i += if FOREACH_VALUE_OPTIONS.contains(&o) && !t.contains('=') {
                2
            } else {
                1
            };
        }
    }
    (i < words.len()).then_some(i)
}

/// Whether `words` (program first) run subcommand `sub`: options and their values may come
/// before it (`npm --registry R publish`, `cargo +nightly publish`), and an expansion there may
/// be one.
fn runs_subcommand(words: &[Word], sub: &[&str]) -> bool {
    if sub.is_empty() {
        return true;
    }
    let mut matched = 0;
    let mut after_option = false;
    for (i, w) in words.iter().enumerate().skip(1) {
        let t = w.text.as_str();
        if t.starts_with('-') && t.len() > 1 && t != "--" {
            let long = t.starts_with("--") && !t.contains('=');
            after_option = matched == 0 && (long || t.len() == 2);
            continue;
        }
        if t == sub[matched] {
            matched += 1;
            after_option = false;
            if matched == sub.len() {
                return true;
            }
            continue;
        }
        let toolchain = i == 1 && t.starts_with('+');
        if matched == 0 && (after_option || toolchain || w.dynamic) {
            after_option = false;
            continue;
        }
        return false;
    }
    false
}

/// Whether `words` hold one of `flags`, a dry run.
fn dry_run_of(words: &[Word], flags: &[&str]) -> bool {
    words.iter().any(|w| {
        flags
            .iter()
            .any(|f| w.text == *f || w.text.strip_prefix(f) == Some("=true"))
    })
}

/// The index of the command a runner at `words[0]` (base name `program`) runs, if it is one: a
/// package runner the parser reads through ([`shell::carried_at`]), `python -m twine`, a `yarn`,
/// `pnpm` or `bun` that runs a publisher's binary, or a prefix program ([`shellcmd::peel`]).
fn runner_target(words: &[Word], program: &str) -> Option<usize> {
    if let Some(at) = shell::carried_at(words) {
        return Some(at);
    }
    if shell::is_interpreter(program) && program.starts_with("python") {
        let at = words.iter().position(|w| w.text == "-m")?;
        return (words.get(at + 1)?.text == "twine").then_some(at + 1);
    }
    let second = words.get(1).map(|w| base_name(&w.text)).unwrap_or_default();
    if matches!(program, "yarn" | "pnpm" | "bun") && is_publisher(&second) && second != program {
        return Some(1);
    }
    shellcmd::peel(words, |p| {
        is_publisher(p) || shell::is_interpreter(p) || matches!(p, "npx" | "pnpx" | "bunx" | "uvx")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(command: &str, tier: Tier) -> &'static str {
        match decide(command, Path::new("."), &Policy::default(), tier) {
            Some(Verdict::Ask(_)) => "A",
            Some(Verdict::Deny(_)) => "D",
            _ => "-",
        }
    }

    fn row(command: &str, want: [&str; 4]) {
        let got = Tier::ALL.map(|t| v(command, t));
        assert_eq!(got, want, "{command}");
    }

    #[test]
    fn publishes_ask_below_medium_and_deny_from_medium() {
        for cmd in [
            "npm publish",
            "npm publish --access public --tag next",
            "pnpm -r publish",
            "pnpm --filter ./pkg publish --no-git-checks",
            "yarn publish --new-version 1.2.3",
            "yarn npm publish",
            "bun publish",
            "cargo publish",
            "cargo +nightly publish -p my-crate",
            "cargo publish --manifest-path crates/x/Cargo.toml",
            "cargo ws publish --from-git",
            "npm --registry https://registry.npmjs.org publish",
            "npm -w packages/a publish",
            "deno publish",
            "twine upload dist/*",
            "python3 -m twine upload dist/*",
            "uvx twine upload dist/*",
            "poetry publish --build",
            "uv publish",
            "gem push x-1.0.gem",
            "dotnet nuget push x.nupkg --source https://api.nuget.org/v3/index.json",
            "dart pub publish --force",
            "mix hex.publish",
            "pod trunk push X.podspec",
            "vsce publish",
            "npx lerna publish from-package --yes",
            "npx changeset publish",
            "pnpm changeset publish",
            "yarn lerna publish",
            "npm exec -- lerna publish",
            "npx jsr publish",
            "yarn workspaces foreach -A --topological npm publish --tolerate-republish",
            "yarn workspaces foreach --include '@a/*' npm publish",
            "yarn workspace @a/b npm publish",
            "yarn workspace a publish",
            "npm unpublish pkg@1.2.3",
            "npm unpublish pkg --force",
            "maturin publish",
            "maturin upload dist/*",
            "rye publish",
            "cargo release patch --execute",
            "cargo release -x minor",
            "npx semantic-release",
            "npx release-it --ci",
            "npx np 1.2.3",
            "npm publish --registry https://registry.example.com",
        ] {
            row(cmd, ["A", "A", "D", "D"]);
        }
    }

    #[test]
    fn every_spelling_is_the_same_publish() {
        for cmd in [
            "env NODE_AUTH_TOKEN=x npm publish",
            "sudo -u ci cargo publish",
            "nice -n 5 npm publish",
            "timeout 600 cargo publish",
            "flock /tmp/l npm publish",
            "flock /tmp/l npx lerna publish",
            "flock -w 5 /tmp/l npm publish",
            "nice --adj 5 cargo publish",
            "find . -name package.json -execdir npm publish \\;",
            "find . -maxdepth 1 -name Cargo.toml -exec cargo publish --manifest-path {} \\;",
            "su -lc 'npm publish'",
            "su -c'cargo publish' ci",
            "trap 'npm publish' EXIT",
            "taskset 0x1 cargo publish",
            "arch -arm64 npm publish",
            "\"npm\" pub\"l\"ish",
            "n\\pm publish",
            "/usr/local/bin/npm publish",
            "bash -c 'npm publish'",
            "sh -c \"cd pkg && npm publish\"",
            "if true; then npm publish; fi",
            "echo $(npm publish)",
            "cd pkg && npm publish",
            "npm run build && npm publish",
            "watch 'npm publish'",
            "parallel npm publish ::: a b",
            "npm $FLAGS publish",
            "$'\\x6epm' publish",
        ] {
            assert_eq!(v(cmd, Tier::Relaxed), "A", "{cmd}");
            assert_eq!(v(cmd, Tier::High), "D", "{cmd}");
        }
    }

    #[test]
    fn dry_runs_reads_and_mentions_are_silent() {
        for cmd in [
            "npm publish --dry-run",
            "npm publish --dry-run=true",
            "npm --dry-run publish",
            "pnpm publish --dry-run",
            "cargo publish --dry-run",
            "cargo publish -n",
            "cargo publish --locked --dry-run",
            "deno publish --dry-run",
            "dart pub publish -n",
            "npm pack",
            "npm view my-pkg",
            "npm install publish",
            // No `package.json` here holds such a script.
            "npm run publish",
            "npm run release",
            "cargo build --release",
            "cargo package",
            "git push origin main",
            "git commit -m 'npm publish 1.2.3'",
            "echo npm publish",
            "grep -rn 'cargo publish' docs",
            "cat > notes.md <<'EOF'\nnpm publish\nEOF",
            "twine check dist/*",
            "gem build x.gemspec",
            "docker push img",
            "yarn add publish",
            "python3 -m build",
            "cargo release patch",
            "cargo release patch --execute --no-publish",
            "npx semantic-release --dry-run",
            "npx semantic-release -d",
            "npx np --preview",
            // A registry on this machine keeps nothing.
            "npm publish --registry http://localhost:4873",
            "pnpm publish --registry=http://127.0.0.1:4873",
            "npm_config_registry=http://localhost:4873 npm publish",
            "grep -rn 'np' docs",
        ] {
            row(cmd, ["-", "-", "-", "-"]);
        }
        // A dry run of one publish does not cover another on the line.
        row(
            "cargo publish --dry-run && cargo publish",
            ["A", "A", "D", "D"],
        );
        // A tool with no dry run publishes whatever the flag says.
        row("yarn publish --dry-run", ["A", "A", "D", "D"]);
    }

    #[test]
    fn reasons_name_the_publisher_and_end_in_a_remedy() {
        let ask = decide(
            "npx lerna publish",
            Path::new("."),
            &Policy::default(),
            Tier::Relaxed,
        );
        let Some(Verdict::Ask(reason)) = ask else {
            panic!("{ask:?}")
        };
        assert!(reason.contains("`lerna publish`"), "{reason}");
        let deny = decide(
            "cargo publish",
            Path::new("."),
            &Policy::default(),
            Tier::Medium,
        );
        let Some(Verdict::Deny(reason)) = deny else {
            panic!("{deny:?}")
        };
        assert!(reason.contains("the medium tier denies it"), "{reason}");
        assert!(reason.ends_with("themselves."), "{reason}");
    }

    #[test]
    fn prefilter() {
        assert!(may_concern("npm publish"));
        assert!(may_concern("npm pub\"l\"ish"));
        assert!(may_concern("git push"));
        assert!(may_concern("pnpm ship"));
        assert!(!may_concern("cargo build"));
        assert!(!may_concern("git status"));
    }
}

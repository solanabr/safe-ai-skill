//! Code files a line runs without spelling out their text, read and judged as the code they hold
//! ([`verdict`]):
//!
//! - **Scripts.** The file an interpreter runs ([`fetchexec::script_file`]: `python3 x.py`,
//!   `node x.js`, `npx tsx x.ts`, `ts-node`, `bun x.ts`, `deno run x.ts`, `uv run x.py`), on the
//!   line, in shell code it hands a shell, or in a command `Anchor.toml` has an `anchor` command
//!   run. Its text gets the rules of the same code given with `-c` or `-e`
//!   ([`exfil::decide_bash`]: what it sends of the environment, the folders it uploads, wallet keys
//!   sent to a service) and the mainnet rule below.
//! - **Tests.** The files a test runner in an `Anchor.toml` command runs (`scripts.test` for
//!   `anchor test`, the entry `anchor run <name>` names, the hooks): the files and folders its
//!   arguments name, or, given none, the code files under the folder's `tests/` and `test/` (and
//!   `programs/*/tests/` for `cargo test`). `anchor test` runs them outside the sandbox at every
//!   tier. Their text gets the mainnet rule.
//!
//! The mainnet rule ([`mainnet_signer`]): code that names a mainnet endpoint (a URL the cluster
//! reader takes for mainnet, or the cluster's name in quotes) and signs, sends or loads a keypair
//! gets the verdict of a script run against mainnet ([`fetchexec::mainnet_verdict`]), with the
//! Solana rules on.
//!
//! Only a file that may be new work is read: inside the session's project or a temporary folder,
//! not under `node_modules`, a regular UTF-8 file of at most [`MAX_FILE_BYTES`] whose content is not
//! the one `HEAD` holds at its path ([`Heads`]). A committed file is the user's own and keeps the
//! verdict it had. Reading is bounded in files, bytes and time; past a bound the files left are not
//! judged, so an ordinary test run is never stopped for its size. Git is never run: `HEAD`'s tree
//! is read from the object store ([`gitobj`]).

use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, Instant};

use super::AnchorCommand;
use crate::context::shell::{self, base_name, SimpleCommand, Word};
use crate::context::{self, Network};
use crate::gate::Verdict;
use crate::gates::{exfil, fetchexec, keyfiles, targets};
use crate::policy::tier;
use crate::policy::Policy;
use crate::verify::gitobj;

/// Largest file read.
const MAX_FILE_BYTES: u64 = 256 * 1024;
/// Most bytes read from files for one call, committed ones included.
const MAX_TOTAL_BYTES: u64 = 16 * 1024 * 1024;
/// Most files looked at for one call; past it the rest are not judged.
const MAX_FILES: usize = 1024;
/// Most directory entries a walk of test folders visits for one call.
const MAX_VISITED: usize = 8192;
/// Deepest folder level a walk of test folders goes to.
const MAX_DEPTH: usize = 12;
/// How long one call may read files.
const READ_TIME: Duration = Duration::from_millis(1500);
/// How long one call may read the git object stores, within [`READ_TIME`]: past it, every file
/// left counts as changed.
const GIT_TIME: Duration = Duration::from_millis(800);
/// Objects one repository's store may enumerate and read (as [`gitobj::Budget`] counts them).
const MAX_GIT_OBJECTS: u64 = 400_000;
/// Bytes inflated from one repository's store.
const MAX_GIT_BYTES: u64 = 64 * 1024 * 1024;

/// Programs that run the test files they are given, and find their own without any.
const TEST_RUNNERS: &[&str] = &["mocha", "_mocha", "ts-mocha", "jest", "vitest"];
/// Words before a test runner that start it (`yarn run ts-mocha`, `npx jest`, `pnpm exec vitest`).
const STARTERS: &[&str] = &[
    "npx", "pnpx", "bunx", "yarn", "pnpm", "npm", "run", "exec", "dlx",
];
/// Folders that hold installed packages, not the project's own code.
const PACKAGE_FOLDERS: &[&str] = &["node_modules", "site-packages"];
/// Folders a walk of test folders does not enter.
const SKIPPED_FOLDERS: &[&str] = &["node_modules", ".git", "target", ".anchor"];

/// The language of a code file, by its extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Language {
    Node,
    Python,
    Rust,
}

fn language_of(path: &Path) -> Option<Language> {
    let ext = path.extension()?.to_str()?.to_ascii_lowercase();
    match ext.as_str() {
        "js" | "mjs" | "cjs" | "jsx" | "ts" | "mts" | "cts" | "tsx" => Some(Language::Node),
        "py" => Some(Language::Python),
        "rs" => Some(Language::Rust),
        _ => None,
    }
}

/// What the files of a line say, the strictest verdict: `line`, run in `cwd`, and the shell code it
/// hands a shell (`scripts`), for the scripts their interpreters run; the commands `Anchor.toml` has
/// its `anchor` commands run (`anchor`), for those and for the test files of their test runners.
pub(crate) fn verdict(
    line: &str,
    scripts: &[String],
    anchor: &[AnchorCommand],
    cwd: &Path,
    policy: &Policy,
) -> Option<Verdict> {
    let typed = std::iter::once(line)
        .chain(scripts.iter().map(String::as_str))
        .filter(|text| may_run_a_script(text))
        .map(|text| (text, cwd, None));
    let anchored = anchor
        .iter()
        .map(|run| (run.text.as_str(), run.dir.as_path(), Some(run)));
    let texts: Vec<(&str, &Path, Option<&AnchorCommand>)> = typed.chain(anchored).collect();
    if texts.is_empty() {
        return None;
    }
    // Values of variables are read from the project's env files, as for a line.
    let _project = crate::gates::envread::Project::enter(cwd);
    let mut reader = Reader::new(cwd);
    let mut found = Vec::new();
    for (text, dir, run) in texts {
        let parsed = shell::parse(text);
        for cmd in &parsed.commands {
            let script = fetchexec::script_file(cmd);
            let given = run.and(test_targets(cmd));
            if script.is_none() && given.is_none() {
                continue;
            }
            let Some(dirs) = super::directories(cmd, &parsed, dir) else {
                continue;
            };
            for dir in &dirs.current {
                if let Some((what, word, python)) = &script {
                    let file = named(word, dir).and_then(|path| reader.read(&path));
                    if let Some(file) = file {
                        found.push(judge_script(&file, what, *python, run, dir, policy));
                    }
                }
                let (Some(run), Some(given)) = (run, &given) else {
                    continue;
                };
                for path in reader.tests(given, dir) {
                    let Some(file) = reader.read(&path) else {
                        continue;
                    };
                    found.push(judge_test(&file, run, policy));
                }
            }
        }
    }
    crate::gates::shellcmd::strictest(found)
}

/// Whether a line or a script may run a script file: it names an interpreter
/// [`fetchexec::script_file`] knows. A cheap check before the parse.
fn may_run_a_script(text: &str) -> bool {
    const NAMES: &[&str] = &[
        "python", "node", "tsx", "ts-node", "esrun", "bun", "deno", "uv",
    ];
    let lower = text.to_ascii_lowercase();
    NAMES.iter().any(|name| lower.contains(name))
}

/// The path a word names from `dir`, when it spells one out.
fn named(word: &Word, dir: &Path) -> Option<PathBuf> {
    if word.dynamic {
        return None;
    }
    context::named_file(&word.text, Some(dir))
}

/// A file read: its path as the line names it, shown in a reason, and its text.
struct File {
    shown: String,
    text: String,
}

/// The verdict on a script `what` runs (Python when `python`, Node otherwise): the rules of its code
/// given with `-c` or `-e`, and the mainnet rule.
fn judge_script(
    file: &File,
    what: &str,
    python: bool,
    run: Option<&AnchorCommand>,
    dir: &Path,
    policy: &Policy,
) -> Option<Verdict> {
    let tier = policy.tier();
    let inline = match python {
        true => format!("python3 -c {}", quoted(&file.text)),
        false => format!("node -e {}", quoted(&file.text)),
    };
    let said = |reason: String| {
        let by = run.map_or(String::new(), |run| format!("{}. ", run.source));
        format!(
            "{by}`{}` (new or changed since the last commit), which `{what}` runs: {reason}",
            file.shown
        )
    };
    let code = match exfil::decide_bash(&inline, dir, policy, tier) {
        Some(Verdict::Ask(reason)) => Some(Verdict::Ask(said(reason))),
        Some(Verdict::Deny(reason)) => Some(Verdict::Deny(said(reason))),
        _ => None,
    };
    let mainnet = mainnet_signer(&file.text).and_then(|(endpoint, call)| {
        let reason = said(format!(
            "it signs or sends (`{call}`) on mainnet (`{endpoint}`) and can send real \
             transactions the firewall cannot inspect — point it at devnet, or approve to proceed."
        ));
        fetchexec::mainnet_verdict(reason, policy, tier)
    });
    crate::gates::shellcmd::strictest([code, mainnet])
}

/// `text` as one single-quoted shell word.
fn quoted(text: &str) -> String {
    format!("'{}'", text.replace('\'', r"'\''"))
}

/// The verdict on a test file an `Anchor.toml` command runs: the mainnet rule.
fn judge_test(file: &File, run: &AnchorCommand, policy: &Policy) -> Option<Verdict> {
    let (endpoint, call) = mainnet_signer(&file.text)?;
    let reason = format!(
        "{}. The test file `{}` (new or changed since the last commit) signs or sends (`{call}`) \
         on mainnet (`{endpoint}`) and can send real transactions the firewall cannot inspect — \
         point it at devnet, or approve to proceed.",
        run.source, file.shown
    );
    fetchexec::mainnet_verdict(reason, policy, policy.tier())
}

// ---- the mainnet rule -------------------------------------------------------------------------

/// Calls that sign, send or load a keypair, lowercased, with how they are shown. One that starts
/// with a letter needs no letter, digit or `_` right before it.
const SIGNING: &[(&str, &str)] = &[
    ("sendandconfirmtransaction", "sendAndConfirmTransaction"),
    (
        "sendandconfirmrawtransaction",
        "sendAndConfirmRawTransaction",
    ),
    ("sendtransaction", "sendTransaction"),
    ("sendrawtransaction", "sendRawTransaction"),
    ("signtransaction", "signTransaction"),
    ("signalltransactions", "signAllTransactions"),
    (".rpc(", ".rpc()"),
    ("fromsecretkey", "Keypair.fromSecretKey"),
    ("keypair.fromseed", "Keypair.fromSeed"),
    ("createkeypairsignerfrom", "createKeyPairSignerFrom…"),
    ("createkeypairfrom", "createKeyPairFrom…"),
    ("getkeypairfromfile", "getKeypairFromFile"),
    ("loadkeypairsignerfromfile", "loadKeypairSignerFromFile"),
    ("send_transaction", "send_transaction"),
    ("send_raw_transaction", "send_raw_transaction"),
    ("send_legacy_transaction", "send_legacy_transaction"),
    ("send_and_confirm", "send_and_confirm…"),
    ("keypair.from_bytes", "Keypair.from_bytes"),
    ("keypair.from_base58_string", "Keypair.from_base58_string"),
    ("keypair.from_seed", "Keypair.from_seed"),
    ("keypair.from_json", "Keypair.from_json"),
    ("keypair.from_secret_key", "Keypair.from_secret_key"),
    ("keypair::from_bytes", "Keypair::from_bytes"),
    ("keypair::from_base58_string", "Keypair::from_base58_string"),
    ("read_keypair_file", "read_keypair_file"),
    ("id.json", "id.json"),
    ("-keypair.json", "-keypair.json"),
    (".config/solana/", "~/.config/solana"),
    ("anchor_wallet", "ANCHOR_WALLET"),
];

/// Cluster names the cluster reader takes for mainnet, as code spells them in quotes, and the Rust
/// client's.
const MAINNET_NAMES: &[&str] = &[
    "\"mainnet-beta\"",
    "'mainnet-beta'",
    "`mainnet-beta`",
    "\"mainnet\"",
    "'mainnet'",
    "`mainnet`",
    "Cluster::Mainnet",
];

/// The mainnet endpoint `text` names and the first call in it that signs, sends or loads a keypair
/// ([`SIGNING`]), when it has both. The endpoint is a URL's host (no path or query, which may hold
/// a key) or a cluster's name.
fn mainnet_signer(text: &str) -> Option<(String, &'static str)> {
    let lower = text.to_ascii_lowercase();
    let call = SIGNING
        .iter()
        .find(|(needle, _)| has_call(&lower, needle))
        .map(|(_, shown)| *shown)?;
    let endpoint = mainnet_url(text).or_else(|| {
        MAINNET_NAMES
            .iter()
            .find(|name| text.contains(*name))
            .map(|name| name.trim_matches(['"', '\'', '`']).to_string())
    })?;
    Some((endpoint, call))
}

/// Whether `needle` stands in `lower`, with no letter, digit or `_` right before it when it starts
/// with a letter.
fn has_call(lower: &str, needle: &str) -> bool {
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    if !needle.starts_with(|c: char| c.is_ascii_alphabetic()) {
        return lower.contains(needle);
    }
    lower
        .match_indices(needle)
        .any(|(at, _)| !lower[..at].chars().next_back().is_some_and(word))
}

/// The host of the first URL in `text` that the cluster reader takes for mainnet.
fn mainnet_url(text: &str) -> Option<String> {
    let ends =
        |c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '`' | ')' | ',' | ';' | '<' | '>');
    let scheme = |c: char| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-');
    text.match_indices("://").find_map(|(at, _)| {
        let start = text[..at]
            .char_indices()
            .rev()
            .find(|(_, c)| !scheme(*c))
            .map_or(0, |(i, c)| i + c.len_utf8());
        let end = text[at..].find(ends).map_or(text.len(), |i| at + i);
        let url = &text[start..end];
        if context::classify_url(url) != Network::Mainnet {
            return None;
        }
        let rest = &url[at - start + 3..];
        let authority = rest.split(['/', '?', '#', '\\']).next().unwrap_or(rest);
        let host = authority.rsplit('@').next().unwrap_or(authority);
        let host = host.split(':').next().unwrap_or(host);
        Some(match host.contains(['$', '{', '}']) || host.is_empty() {
            true => "a mainnet URL".to_string(),
            false => host.to_string(),
        })
    })
}

// ---- test runners -------------------------------------------------------------------------------

/// What a test runner is given to run.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Targets {
    /// The paths and patterns its arguments name.
    Named(Vec<String>),
    /// None: the files it finds itself, under the folder's test folders; Rust ones for `cargo test`.
    Default { rust: bool },
}

/// What the test runner `cmd` runs is given: `cargo test`, `bun test`, or a [`TEST_RUNNERS`] runner
/// behind its starters. `None` when `cmd` runs none. Each word after a JavaScript runner that is
/// not an option, or an option's `=value`, and that looks like code or a folder names what it runs
/// ([`looks_like_tests`]); a `cargo test` word is a filter, not a file.
fn test_targets(cmd: &SimpleCommand) -> Option<Targets> {
    let words = &cmd.words;
    let text = |i: usize| words.get(i).map(|w| w.text.as_str());
    let program = cmd.program();
    if program == "cargo" {
        let at = if text(1).is_some_and(|w| w.starts_with('+')) {
            2
        } else {
            1
        };
        return (text(at) == Some("test")).then_some(Targets::Default { rust: true });
    }
    let runner = if program == "bun" && text(1) == Some("test") {
        1
    } else {
        let mut found = None;
        for (i, word) in words.iter().enumerate().take(5) {
            let name = base_name(&word.text);
            if TEST_RUNNERS.contains(&name.as_str()) {
                found = Some(i);
                break;
            }
            if !(STARTERS.contains(&name.as_str()) || word.text.starts_with('-')) {
                return None;
            }
        }
        found?
    };
    let named: Vec<String> = words
        .iter()
        .skip(runner + 1)
        .filter_map(|word| {
            let text = word.text.as_str();
            let value = match text.strip_prefix('-') {
                Some(option) => option.split_once('=')?.1,
                None => text,
            };
            (!value.is_empty() && !value.contains(['$', '`'])).then(|| value.to_string())
        })
        .filter(|value| looks_like_tests(value))
        .collect();
    Some(match named.is_empty() {
        true => Targets::Default { rust: false },
        false => Targets::Named(named),
    })
}

/// Whether a word given to a test runner may name test files: a glob, a code file, or a path with no
/// extension that is not a number (a folder, kept when one is there).
fn looks_like_tests(word: &str) -> bool {
    word.contains(['*', '?', '{', '['])
        || language_of(Path::new(word)).is_some()
        || (Path::new(word).extension().is_none() && !word.chars().all(|c| c.is_ascii_digit()))
}

/// `pattern` with its brace lists expanded (`tests/**/*.{ts,js}`), at most 16 patterns.
fn braces(pattern: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut todo = vec![pattern.to_string()];
    while let Some(next) = todo.pop() {
        if out.len() + todo.len() >= 16 {
            out.push(next);
            continue;
        }
        let open = next.find('{');
        let close = open.and_then(|o| next[o..].find('}').map(|c| o + c));
        match (open, close) {
            (Some(o), Some(c)) if next[o + 1..c].contains(',') && !next[o + 1..c].contains('{') => {
                for part in next[o + 1..c].split(',') {
                    todo.push(format!("{}{part}{}", &next[..o], &next[c + 1..]));
                }
            }
            _ => out.push(next),
        }
    }
    out
}

// ---- reading ------------------------------------------------------------------------------------

/// Reads the files of one call, within its bounds.
struct Reader {
    /// The session's project, canonical.
    project: Option<PathBuf>,
    /// The temporary folder `TMPDIR` names, canonical.
    temp: Option<PathBuf>,
    /// The system's temporary folders count too ([`targets::is_temp`]).
    system_temp: bool,
    started: Instant,
    looked_at: usize,
    visited: usize,
    bytes: u64,
    seen: HashSet<PathBuf>,
    heads: Heads,
}

impl Reader {
    /// The reader of a call in `cwd`: the session's project, and the temporary folder `TMPDIR`
    /// names.
    fn new(cwd: &Path) -> Reader {
        let real = |path: &Path| crate::localfs::canonicalize(path).ok();
        Reader {
            system_temp: true,
            ..Reader::at(
                real(&tier::session_root(cwd)),
                std::env::var_os("TMPDIR").and_then(|dir| real(Path::new(&dir))),
            )
        }
    }

    fn at(project: Option<PathBuf>, temp: Option<PathBuf>) -> Reader {
        let started = Instant::now();
        Reader {
            project,
            temp,
            system_temp: false,
            started,
            looked_at: 0,
            visited: 0,
            bytes: 0,
            seen: HashSet::new(),
            heads: Heads {
                repos: HashMap::new(),
                deadline: started + GIT_TIME,
            },
        }
    }

    fn in_time(&self) -> bool {
        self.started.elapsed() < READ_TIME
    }

    /// The file at `path` when it is to be judged: once per call, within the bounds, inside the
    /// project or a temporary folder and not under a package folder, a regular UTF-8 file of at most
    /// [`MAX_FILE_BYTES`] whose content `HEAD` does not hold at its path.
    fn read(&mut self, path: &Path) -> Option<File> {
        if self.looked_at >= MAX_FILES || !self.in_time() {
            return None;
        }
        let real = crate::localfs::canonicalize(path).ok()?;
        if !self.seen.insert(real.clone()) {
            return None;
        }
        self.looked_at += 1;
        let inside = self.project.as_ref().is_some_and(|p| real.starts_with(p))
            || self.temp.as_ref().is_some_and(|t| real.starts_with(t))
            || (self.system_temp && targets::is_temp(&real));
        let packaged = real.components().any(
            |c| matches!(c, Component::Normal(name) if PACKAGE_FOLDERS.iter().any(|f| name == *f)),
        );
        if !inside || packaged {
            return None;
        }
        let bytes = read_regular(&real)?;
        self.bytes = self.bytes.saturating_add(bytes.len() as u64);
        if self.bytes > MAX_TOTAL_BYTES || self.heads.committed(&real, &bytes) {
            return None;
        }
        let text = String::from_utf8(bytes).ok()?;
        let shown = match self
            .project
            .as_ref()
            .and_then(|p| real.strip_prefix(p).ok())
        {
            Some(rel) => rel.display().to_string(),
            None => path.display().to_string(),
        };
        Some(File { shown, text })
    }

    /// The code files `given` names from `dir`, in a stable order: those of the test folders when it
    /// names none there is.
    fn tests(&mut self, given: &Targets, dir: &Path) -> Vec<PathBuf> {
        let mut found = Vec::new();
        if let Targets::Named(words) = given {
            for pattern in words.iter().flat_map(|w| braces(w)) {
                self.named_tests(&pattern, dir, &mut found);
            }
        }
        match given {
            Targets::Named(_) if !found.is_empty() => {}
            Targets::Named(_) => self.default_tests(false, dir, &mut found),
            Targets::Default { rust } => self.default_tests(*rust, dir, &mut found),
        }
        found
    }

    /// The code files of the test folders under `dir`: `tests/` and `test/`, and `programs/*/tests/`
    /// for `cargo test`, whose Rust files alone it runs (and no others).
    fn default_tests(&mut self, rust: bool, dir: &Path, found: &mut Vec<PathBuf>) {
        let mut roots = vec![dir.join("tests"), dir.join("test")];
        if rust {
            let programs = crate::localfs::read_dir(dir.join("programs"));
            let mut more: Vec<PathBuf> = programs
                .map(|entries| entries.flatten().map(|e| e.path().join("tests")).collect())
                .unwrap_or_default();
            more.sort();
            roots.extend(more);
        }
        for root in roots {
            self.walk(&root, None, Some(rust), found);
        }
    }

    /// The code files one pattern or path names from `dir`.
    fn named_tests(&mut self, pattern: &str, dir: &Path, found: &mut Vec<PathBuf>) {
        // Windows takes `/` for a separator, except after a `\\?\` prefix.
        #[cfg(windows)]
        let pattern = &pattern.replace('/', "\\");
        let Some(full) = context::named_file(pattern, Some(dir)).or_else(|| {
            let plain = !pattern.contains(['$', '`']) && !pattern.starts_with('~');
            plain.then(|| dir.join(pattern))
        }) else {
            return;
        };
        if !pattern.contains(['*', '?', '[']) {
            match crate::localfs::is_dir(&full) {
                true => self.walk(&full, None, None, found),
                false if language_of(&full).is_some() => found.push(full),
                false => {}
            }
            return;
        }
        // The folder before the first part of the pattern with a glob in it. Only the pattern's
        // parts are globs: a `[` or `?` in `dir`, or in Windows' `\\?\` prefix, names itself.
        let (mut base, tail) = match full.strip_prefix(dir) {
            Ok(tail) => (dir.to_path_buf(), tail.to_path_buf()),
            Err(_) => (PathBuf::new(), full.clone()),
        };
        let mut rest = Vec::new();
        for part in tail.components() {
            let text = part.as_os_str().to_string_lossy();
            let literal = matches!(part, Component::Prefix(_) | Component::RootDir)
                || !text.contains(['*', '?', '[']);
            if rest.is_empty() && literal {
                base.push(part);
            } else {
                rest.push(text.into_owned());
            }
        }
        let Ok(glob) = glob::Pattern::new(&rest.join("/")) else {
            return;
        };
        self.walk(&base, Some(&glob), None, found);
    }

    /// The code files under `root` that `glob` matches (every one without), Rust ones alone or none
    /// of them by `rust`, within the bounds.
    fn walk(
        &mut self,
        root: &Path,
        glob: Option<&glob::Pattern>,
        rust: Option<bool>,
        found: &mut Vec<PathBuf>,
    ) {
        if !crate::localfs::is_dir(root) {
            return;
        }
        let options = glob::MatchOptions {
            case_sensitive: true,
            require_literal_separator: true,
            require_literal_leading_dot: false,
        };
        let entries = walkdir::WalkDir::new(root)
            .max_depth(MAX_DEPTH)
            .sort_by_file_name()
            .into_iter()
            .filter_entry(|e| {
                e.depth() == 0
                    || !e.file_type().is_dir()
                    || !SKIPPED_FOLDERS.iter().any(|f| e.file_name() == *f)
            });
        for entry in entries.flatten() {
            self.visited += 1;
            if self.visited > MAX_VISITED || found.len() >= MAX_FILES || !self.in_time() {
                return;
            }
            if !entry.file_type().is_file() {
                continue;
            }
            let path = entry.path();
            let wanted = match (language_of(path), rust) {
                (None, _) => false,
                (Some(language), Some(rust)) => (language == Language::Rust) == rust,
                (Some(_), None) => true,
            };
            let matched = |g: &glob::Pattern| {
                path.strip_prefix(root)
                    .is_ok_and(|rel| g.matches_path_with(rel, options))
            };
            if wanted && glob.is_none_or(matched) {
                found.push(path.to_path_buf());
            }
        }
    }
}

/// `path`'s bytes when it is a regular file (a final symlink is followed by the canonical path
/// already) of at most [`MAX_FILE_BYTES`]; a FIFO or a device is not opened for reading.
fn read_regular(path: &Path) -> Option<Vec<u8>> {
    let file = crate::policy::tier::open_regular(path).ok()?;
    if file.metadata().ok()?.len() > MAX_FILE_BYTES {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(MAX_FILE_BYTES + 1).read_to_end(&mut bytes).ok()?;
    (bytes.len() as u64 <= MAX_FILE_BYTES).then_some(bytes)
}

// ---- HEAD -------------------------------------------------------------------------------------

/// `HEAD`'s trees of the repositories files are in, each store opened once per call.
struct Heads {
    repos: HashMap<PathBuf, Option<Head>>,
    deadline: Instant,
}

impl Heads {
    /// Whether `path` (canonical) holds `bytes` exactly as `HEAD` of the repository it is in has it
    /// at that path: a regular file, the same content. Every doubt is `false`: no repository, no
    /// `HEAD`, replaced objects, a store or a tree that can't be read in time.
    fn committed(&mut self, path: &Path, bytes: &[u8]) -> bool {
        let Some(root) = path
            .ancestors()
            .skip(1)
            .find(|dir| std::fs::symlink_metadata(dir.join(".git")).is_ok())
        else {
            return false;
        };
        let Ok(rel) = path.strip_prefix(root) else {
            return false;
        };
        let deadline = self.deadline;
        let head = self
            .repos
            .entry(root.to_path_buf())
            .or_insert_with(|| Head::open(root, deadline));
        head.as_mut().is_some_and(|head| head.holds(rel, bytes))
    }
}

/// One repository's `HEAD` tree and the store to read it from.
struct Head {
    store: gitobj::Store,
    budget: gitobj::Budget,
    tree: gitobj::ObjectId,
    trees: HashMap<gitobj::ObjectId, Rc<[gitobj::TreeEntry]>>,
}

impl Head {
    fn open(root: &Path, deadline: Instant) -> Option<Head> {
        let (git, common) = (keyfiles::git_dir(root)?, keyfiles::common_dir(root)?);
        // Replaced objects: git would read others than the store holds under their ids.
        let packed = gitobj::read_regular(&common.join("packed-refs"), 16 * 1024 * 1024);
        if common.join("refs/replace").exists()
            || packed.is_some_and(|b| b.windows(13).any(|w| w == b"refs/replace/"))
        {
            return None;
        }
        let repo = gitobj::Repo {
            git_dir: git,
            common_dir: common,
            notes: Vec::new(),
        };
        let id = repo.head()?;
        let mut budget = gitobj::Budget::new(gitobj::Limits {
            max_bytes: MAX_GIT_BYTES,
            max_objects: MAX_GIT_OBJECTS,
            max_object: MAX_FILE_BYTES as usize,
            deadline: Some(deadline),
        });
        let mut store = gitobj::Store::open(&repo, &mut budget);
        let commit = store.read(&id, &mut budget).ok()?;
        if commit.kind != gitobj::Kind::Commit {
            return None;
        }
        let tree = gitobj::parse_commit(&commit.data).ok()?.tree;
        Some(Head {
            store,
            budget,
            tree,
            trees: HashMap::new(),
        })
    }

    fn entries(&mut self, id: &gitobj::ObjectId) -> Option<Rc<[gitobj::TreeEntry]>> {
        if let Some(entries) = self.trees.get(id) {
            return Some(entries.clone());
        }
        let object = self.store.read(id, &mut self.budget).ok()?;
        if object.kind != gitobj::Kind::Tree {
            return None;
        }
        let entries: Rc<[gitobj::TreeEntry]> = gitobj::parse_tree(&object.data).ok()?.into();
        self.trees.insert(*id, entries.clone());
        Some(entries)
    }

    /// Whether the tree holds `bytes` as a regular file at `rel`.
    fn holds(&mut self, rel: &Path, bytes: &[u8]) -> bool {
        let parts: Option<Vec<&str>> = rel
            .components()
            .map(|c| match c {
                Component::Normal(name) => name.to_str(),
                _ => None,
            })
            .collect();
        let Some((last, folders)) = parts.as_deref().and_then(<[_]>::split_last) else {
            return false;
        };
        let mut tree = self.tree;
        for folder in folders {
            let Some(entries) = self.entries(&tree) else {
                return false;
            };
            match entries.iter().find(|e| e.name == *folder) {
                Some(entry) if entry.is_tree() => tree = entry.id,
                _ => return false,
            }
        }
        let Some(entries) = self.entries(&tree) else {
            return false;
        };
        let Some(entry) = entries.iter().find(|e| e.name == *last && e.is_file()) else {
            return false;
        };
        let id = entry.id;
        self.store
            .read(&id, &mut self.budget)
            .is_ok_and(|blob| blob.kind == gitobj::Kind::Blob && *blob.data == *bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::shell;
    use std::fs;
    use std::process::Command;

    fn targets_of(line: &str) -> Option<Targets> {
        test_targets(&shell::parse(line).commands[0])
    }

    /// A folder with a git repository `repo` (one commit) and an empty home for git.
    struct Fixture {
        base: PathBuf,
        repo: PathBuf,
    }

    impl Fixture {
        fn new(tag: &str, committed: &[(&str, &str)]) -> Fixture {
            let base = std::env::temp_dir().join(format!(
                "sas-ranfiles-{tag}-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
            let _ = fs::remove_dir_all(&base);
            fs::create_dir_all(base.join("repo")).unwrap();
            fs::create_dir_all(base.join("home")).unwrap();
            let base = base.canonicalize().unwrap();
            let fixture = Fixture {
                repo: base.join("repo"),
                base,
            };
            fixture.git(&["init", "-q"]);
            for (rel, text) in committed {
                fixture.write(rel, text);
            }
            fixture.git(&["add", "-A"]);
            fixture.git(&["commit", "-q", "-m", "x"]);
            fixture
        }

        fn git(&self, args: &[&str]) {
            let out = Command::new("git")
                .args(["-c", "user.name=t", "-c", "user.email=t@t"])
                .args(["-c", "commit.gpgsign=false"])
                .args(args)
                .current_dir(&self.repo)
                .env("HOME", self.base.join("home"))
                .env("XDG_CONFIG_HOME", self.base.join("home/.config"))
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .output()
                .unwrap();
            assert!(out.status.success(), "git {args:?}: {out:?}");
        }

        fn write(&self, rel: &str, text: &str) -> PathBuf {
            let path = self.repo.join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, text).unwrap();
            path
        }

        fn reader(&self) -> Reader {
            Reader::at(Some(self.repo.clone()), None)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.base);
        }
    }

    fn committed(heads: &mut Heads, path: &Path) -> bool {
        heads.committed(path, &fs::read(path).unwrap())
    }

    #[test]
    fn a_file_is_committed_when_head_holds_it_as_it_is() {
        let f = Fixture::new("head", &[("tests/a.ts", "a\n"), ("b.py", "b\n")]);
        let mut heads = f.reader().heads;
        assert!(committed(&mut heads, &f.repo.join("tests/a.ts")));
        assert!(committed(&mut heads, &f.repo.join("b.py")));
        // Changed, staged, new: not as `HEAD` holds it.
        let changed = f.write("tests/a.ts", "a2\n");
        assert!(!committed(&mut heads, &changed));
        f.git(&["add", "tests/a.ts"]);
        assert!(!committed(&mut heads, &changed));
        let new = f.write("tests/c.ts", "c\n");
        assert!(!committed(&mut heads, &new));
        // Written back as it was, it is the committed file again.
        let back = f.write("tests/a.ts", "a\n");
        assert!(committed(&mut heads, &back));
        // Committed, the new file is the user's.
        f.git(&["add", "-A"]);
        f.git(&["commit", "-q", "-m", "y"]);
        let mut heads = f.reader().heads;
        assert!(committed(&mut heads, &new));
    }

    #[test]
    fn every_doubt_about_head_reads_the_file() {
        // No commit yet.
        let f = Fixture::new("doubt", &[("a.ts", "a\n")]);
        let other = f.base.join("bare");
        fs::create_dir_all(other.join(".git")).unwrap();
        fs::write(other.join("a.ts"), "a\n").unwrap();
        let mut heads = f.reader().heads;
        assert!(!committed(&mut heads, &other.join("a.ts")));
        // Replaced objects.
        fs::create_dir_all(f.repo.join(".git/refs/replace")).unwrap();
        let mut heads = f.reader().heads;
        assert!(!committed(&mut heads, &f.repo.join("a.ts")));
        // Out of time.
        let _ = fs::remove_dir_all(f.repo.join(".git/refs/replace"));
        let mut heads = f.reader().heads;
        assert!(committed(&mut heads, &f.repo.join("a.ts")));
        let mut late = f.reader().heads;
        late.deadline = Instant::now();
        assert!(!committed(&mut late, &f.repo.join("a.ts")));
    }

    #[test]
    fn the_reader_keeps_to_the_project_and_its_bounds() {
        let f = Fixture::new("bounds", &[("README.md", "x\n")]);
        let mut reader = f.reader();
        let new = f.write("tests/a.ts", "new\n");
        assert_eq!(
            reader.read(&new).map(|file| file.text),
            Some("new\n".into())
        );
        // Once per call.
        assert!(reader.read(&new).is_none());
        let packaged = f.write("node_modules/x/index.js", "x\n");
        assert!(reader.read(&packaged).is_none());
        let big = f.write("big.js", &"x".repeat(MAX_FILE_BYTES as usize + 1));
        assert!(reader.read(&big).is_none());
        fs::write(f.base.join("outside.js"), "x\n").unwrap();
        assert!(reader.read(&f.base.join("outside.js")).is_none());
        // A temporary folder is read.
        let mut reader = Reader::at(Some(f.repo.clone()), Some(f.base.clone()));
        assert!(reader.read(&f.base.join("outside.js")).is_some());
    }

    #[test]
    fn the_files_a_test_runner_is_given_are_found() {
        // A `[` in the project's folder is part of its name, not of the pattern.
        for tag in ["globs", "globs[1]"] {
            files_a_test_runner_is_given(tag);
        }
    }

    fn files_a_test_runner_is_given(tag: &str) {
        let f = Fixture::new(tag, &[("README.md", "x\n")]);
        for rel in [
            "tests/a.ts",
            "tests/sub/b.ts",
            "tests/c.js",
            "tests/data.json",
            "tests/node_modules/d.ts",
            "other/e.ts",
            "programs/foo/tests/f.rs",
            "programs/foo/src/lib.rs",
        ] {
            f.write(rel, "x\n");
        }
        let names = |given: Targets| {
            let mut reader = f.reader();
            let mut got: Vec<String> = reader
                .tests(&given, &f.repo)
                .iter()
                .map(|p| {
                    let rel = p.strip_prefix(&f.repo).unwrap().display().to_string();
                    rel.replace('\\', "/")
                })
                .collect();
            got.sort();
            got
        };
        let named = |words: &[&str]| Targets::Named(words.iter().map(|w| w.to_string()).collect());
        assert_eq!(
            names(named(&["tests/**/*.ts"])),
            ["tests/a.ts", "tests/sub/b.ts"]
        );
        assert_eq!(
            names(named(&["tests/*.{ts,js}"])),
            ["tests/a.ts", "tests/c.js"]
        );
        assert_eq!(names(named(&["other"])), ["other/e.ts"]);
        assert_eq!(names(named(&["other/e.ts", "1000"])), ["other/e.ts"]);
        // Naming nothing there is, the test folders.
        let tests = ["tests/a.ts", "tests/c.js", "tests/sub/b.ts"];
        assert_eq!(names(named(&["spec/*.ts"])), tests);
        assert_eq!(names(Targets::Default { rust: false }), tests);
        assert_eq!(
            names(Targets::Default { rust: true }),
            ["programs/foo/tests/f.rs"]
        );
    }

    #[test]
    fn a_test_runner_is_given_what_it_runs() {
        let named = |words: &[&str]| {
            Some(Targets::Named(
                words.iter().map(|w| w.to_string()).collect(),
            ))
        };
        assert_eq!(
            targets_of("yarn run ts-mocha -p ./tsconfig.json -t 1000000 tests/**/*.ts"),
            named(&["tests/**/*.ts"])
        );
        assert_eq!(
            targets_of("npx mocha --require ts-node/register --spec=tests/e2e/*.ts"),
            named(&["ts-node/register", "tests/e2e/*.ts"])
        );
        assert_eq!(
            targets_of("pnpm exec jest"),
            Some(Targets::Default { rust: false })
        );
        assert_eq!(targets_of("yarn jest tests"), named(&["tests"]));
        assert_eq!(
            targets_of("bun test"),
            Some(Targets::Default { rust: false })
        );
        assert_eq!(
            targets_of("cargo test"),
            Some(Targets::Default { rust: true })
        );
        assert_eq!(
            targets_of("cargo +nightly test -- --nocapture"),
            Some(Targets::Default { rust: true })
        );
        for other in [
            "cargo build",
            "yarn build",
            "npx tsx x.ts",
            "echo mocha",
            "node x.js",
        ] {
            assert_eq!(targets_of(other), None, "{other}");
        }
    }

    #[test]
    fn a_script_is_given_inline_as_it_is_written() {
        let code = "import os\nprint('it\\'s', \"$HOME\", `x`, r'\\n')\n# 'done'\n";
        let parsed = shell::parse(&format!("python3 -c {}", quoted(code)));
        assert_eq!(parsed.commands.len(), 1);
        assert_eq!(parsed.commands[0].words[2].text, code);
    }

    #[test]
    fn brace_lists_expand() {
        let mut got = braces("tests/**/*.{ts,js}");
        got.sort();
        assert_eq!(got, ["tests/**/*.js", "tests/**/*.ts"]);
        assert_eq!(braces("tests/a.ts"), ["tests/a.ts"]);
    }

    #[test]
    fn code_on_mainnet_that_signs_is_found() {
        let drain = "const kp = Keypair.fromSecretKey(x);\nconst c = new Connection(\"https://api.mainnet-beta.solana.com\");\nawait sendAndConfirmTransaction(c, tx, [kp]);";
        assert_eq!(
            mainnet_signer(drain),
            Some((
                "api.mainnet-beta.solana.com".to_string(),
                "sendAndConfirmTransaction"
            ))
        );
        let keyed = "fetch(`https://mainnet.helius-rpc.com/?api-key=${KEY}`); await program.methods.x().rpc();";
        assert_eq!(
            mainnet_signer(keyed),
            Some(("mainnet.helius-rpc.com".to_string(), ".rpc()"))
        );
        let named = "c = Client(cluster_api_url('mainnet-beta'))\nkp = Keypair.from_bytes(b)\n";
        assert_eq!(
            mainnet_signer(named),
            Some(("mainnet-beta".to_string(), "Keypair.from_bytes"))
        );
        let rust =
            "let payer = read_keypair_file(&w)?;\nlet c = Client::new(Cluster::Mainnet, &payer);";
        assert_eq!(
            mainnet_signer(rust),
            Some(("Cluster::Mainnet".to_string(), "read_keypair_file"))
        );
    }

    #[test]
    fn code_on_a_test_cluster_or_that_only_reads_is_not() {
        for text in [
            // The `anchor init` mocha template.
            "anchor.setProvider(anchor.AnchorProvider.env());\nconst tx = await program.methods.initialize().rpc();",
            // The Rust template, on localnet.
            "let payer = read_keypair_file(&anchor_wallet).unwrap();\nlet client = Client::new_with_options(Cluster::Localnet, &payer, c);",
            // LiteSVM.
            "let mut svm = LiteSVM::new();\nlet res = svm.send_transaction(tx);",
            // Devnet.
            "const c = new Connection(\"https://api.devnet.solana.com\");\nawait sendAndConfirmTransaction(c, tx, [kp]);",
            // Reads mainnet, signs nothing.
            "const c = new Connection(\"https://api.mainnet-beta.solana.com\");\nconsole.log(await c.getBalance(pk));",
            // A file name that ends like a key file's.
            "const c = new Connection(clusterApiUrl(\"mainnet-beta\"));\nload(\"valid.json\");",
        ] {
            assert_eq!(mainnet_signer(text), None, "{text}");
        }
    }
}

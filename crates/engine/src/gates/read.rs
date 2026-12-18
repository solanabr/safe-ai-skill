//! Read / Grep / Glob / MCP-path secret gate.
//!
//! A path is judged on two candidates, the path as given (relative paths join the hook `cwd`)
//! and its symlink-resolved form, by the built-in classes of [`secretpath`] plus the policy's
//! `secrets` globs; the stricter verdict wins. Then a bounded content sniff catches keypairs and
//! private keys under any name. Precedence, strongest first:
//!
//! 1. hard-deny class or key-material content: `deny`, never relaxed by any glob or setting;
//! 2. `allow_read_globs` match: readable (a `.env.schema` still passes its content guard);
//! 3. env class (`.env`, `.env.*`, templates and schemas not allow-listed, …): the tier rule of
//!    [`envread`] (project `.env`/`.env.*` open at Off and Relaxed; other env files and `env_read: deny`
//!    denied, with the `safe-ai-skill env` commands);
//! 4. `deny_read_globs` match: `deny`;
//! 5. `id.json` / `*.pem` / `*.key` that cannot be read (or a `*.pem`/`*.key` too large to scan):
//!    `deny`;
//! 6. otherwise no opinion.
//!
//! Grep is judged on `path` and `glob`, never on its regex `pattern`. A directory Grep gets an
//! `updatedInput` that appends env/key exclusions to `glob`, with `allow` where Claude Code runs
//! the search without asking anyone ([`rewrite_runs_unasked`]) and with no permission decision
//! elsewhere. Glob is never gated. MCP tools get the path check on every single-line string
//! argument.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use glob::{MatchOptions, Pattern};
use serde_json::Value;

use crate::env::render::Shown;
use crate::env::schema::{self, Schema, ValueKind};
use crate::gates::secretpath::{self, Class, Sniffed, Suspect};
use crate::gates::{credpaths, envread};
use crate::io::Decision;
use crate::policy::Policy;
use crate::redact;

/// Names a Grep `glob` is tried against: one that matches a secret probe and no benign probe
/// is an explicit search of secret files.
const SECRET_PROBES: &[&str] = &[
    ".env",
    ".env.local",
    ".envrc",
    "prod.env",
    ".dev.vars",
    ".varlock-frozen-env",
    "wallet-keypair.json",
];
const BENIGN_PROBES: &[&str] = &[
    "main.rs",
    "src/main.rs",
    "README.md",
    "index.ts",
    "package.json",
    "config.yml",
    "Cargo.toml",
];

/// Most string arguments of one MCP call that are path-checked; more asks.
const MAX_MCP_PATHS: usize = 1024;
/// Longest MCP string argument treated as a path.
const MAX_MCP_PATH_LEN: usize = 4096;

/// A `gate-read` verdict: a permission decision, or a rewritten Grep input.
#[derive(Debug, Clone, PartialEq)]
pub enum ReadVerdict {
    Decide(Decision),
    /// Emit `updatedInput` with no permission decision.
    Rewrite(Value),
}

/// Judge one `Read|Grep|Glob` call (`tool_input` of tool `tool`).
pub fn decide_tool(tool: &str, input: Option<&Value>, cwd: &Path, policy: &Policy) -> ReadVerdict {
    let field = |k: &str| input.and_then(|i| i.get(k)).and_then(Value::as_str);
    match tool {
        "Glob" => ReadVerdict::Decide(Decision::Defer),
        "Grep" => decide_grep(input, cwd, policy),
        _ => {
            let path = field("file_path").or_else(|| field("path")).unwrap_or("");
            ReadVerdict::Decide(decide_path_by(By::Tool, path, cwd, policy))
        }
    }
}

/// What [`decide_tool`] guards of safe-ai-skill's own files, and nothing else: a Read of a data
/// dir's state key ([`secretpath::is_state_key`]), as given or resolved; a directory Grep inside a
/// data dir ([`credpaths::grep_in_data_dir`]); and one above a data dir, which gets the key's
/// exclusions alone ([`credpaths::data_key_globs`]). What tier Off keeps
/// (`crate::gates::ownfiles`).
pub fn decide_own(tool: &str, input: Option<&Value>, cwd: &Path) -> ReadVerdict {
    let field = |k: &str| input.and_then(|i| i.get(k)).and_then(Value::as_str);
    let homes = secretpath::homes_resolved();
    let key_read = |path: &str| ReadVerdict::Decide(own_path(path, cwd, false));
    match tool {
        "Glob" => ReadVerdict::Decide(Decision::Defer),
        "Grep" => {
            let path = field("path").unwrap_or("");
            let target = match path.trim().is_empty() {
                true => cwd.to_path_buf(),
                false => absolute(path, cwd, &homes),
            };
            let foreign = crate::localfs::is_foreign(&target);
            if !foreign && !crate::localfs::is_dir(&target) {
                return key_read(path);
            }
            let real = crate::localfs::canonicalize(&target).unwrap_or_else(|_| target.clone());
            if credpaths::grep_in_data_dir(&target, &real, &homes).is_some() {
                return ReadVerdict::Decide(Decision::Deny {
                    reason: "a search inside safe-ai-skill's data dir would read its state key, \
                             which an agent may not read"
                        .to_string(),
                });
            }
            let above = |p: &Path| secretpath::data_dir_reach(&p.to_string_lossy(), &homes);
            let (Some(input), true) = (
                input.and_then(Value::as_object),
                foreign || above(&target).is_some() || above(&real).is_some(),
            ) else {
                return ReadVerdict::Decide(Decision::Defer);
            };
            let globs: Vec<String> = credpaths::data_key_globs()
                .iter()
                .map(|g| case_insensitive(g))
                .collect();
            let exclusion = format!("!{{{}}}", globs.join(","));
            let glob = field("glob").unwrap_or("");
            let new_glob = match glob.trim().is_empty() {
                true => exclusion,
                false => format!("{} {exclusion}", glob.trim_end()),
            };
            let mut updated = input.clone();
            updated.insert("glob".into(), Value::String(new_glob));
            ReadVerdict::Rewrite(Value::Object(updated))
        }
        _ => key_read(field("file_path").or_else(|| field("path")).unwrap_or("")),
    }
}

/// What a read of `path` touches of safe-ai-skill's own files ([`decide_own`]): its state key, as
/// given or resolved, and with `dirs` (a search that cannot be given exclusions, as an MCP tool's)
/// a directory in, at or above a data dir ([`secretpath::data_dir_reach`]).
pub fn own_path(path: &str, cwd: &Path, dirs: bool) -> Decision {
    if path.trim().is_empty() {
        return Decision::Defer;
    }
    let homes = secretpath::homes_resolved();
    let raw = absolute(path, cwd, &homes);
    let real = crate::localfs::canonicalize(&raw).ok();
    let forms = || std::iter::once(raw.as_path()).chain(real.as_deref());
    if forms().any(|p| secretpath::is_state_key(&p.to_string_lossy(), &homes)) {
        return Decision::Deny {
            reason: format!(
                "`{path}` is {}, which signs its tier, grants and pins, so an agent may not read \
                 it",
                secretpath::STATE_KEY
            ),
        };
    }
    let reaches = |p: &Path| secretpath::data_dir_reach(&p.to_string_lossy(), &homes).is_some();
    if dirs && crate::localfs::is_dir(&raw) && forms().any(reaches) {
        return Decision::Deny {
            reason: format!(
                "`{path}` holds safe-ai-skill's data dir, and a search there cannot leave its \
                 state key out"
            ),
        };
    }
    Decision::Defer
}

/// The path arguments of an MCP call of `tool`, as [`decide_mcp`] reads them
/// ([`collect_path_strings`]): a sentence that names a path is left out, unless the tool reads
/// files or runs something. `false` when the walk was cut short.
pub fn mcp_paths(
    tool: &str,
    input: Option<&Value>,
    cwd: &Path,
    policy: &Policy,
) -> (Vec<String>, bool) {
    let Some(value) = input else {
        return (Vec::new(), true);
    };
    let acts = crate::gates::mcp::name_tokens(tool)
        .iter()
        .any(|word| ACTS.contains(&word.as_str()));
    let rest;
    let value = if acts {
        value
    } else {
        let docs = DOCS.iter().any(|server| tool.contains(server));
        let text = |text: &str| is_sentence(text, cwd) && (docs || !is_code(text, cwd, policy));
        rest = without_texts("path", value, 0, &text);
        &rest
    };
    let mut strings = Vec::new();
    let complete = collect_path_strings(value, 0, &mut strings);
    (strings.into_iter().map(str::to_string).collect(), complete)
}

/// Judge a read of `path` (see the module docs for precedence).
pub fn decide_path(path: &str, cwd: &Path, policy: &Policy) -> Decision {
    decide_path_by(By::Other, path, cwd, policy)
}

/// What reads a path.
#[derive(Clone, Copy, PartialEq, Eq)]
enum By {
    /// A Read, or a Grep in a file. Its output is redacted as a command's is.
    Tool,
    /// A Grep in a folder. The exclusions cover content on an unopened share.
    Folder,
    /// An MCP server, or code.
    Other,
}

fn decide_path_by(by: By, path: &str, cwd: &Path, policy: &Policy) -> Decision {
    if path.trim().is_empty() {
        return Decision::Defer;
    }
    let homes = secretpath::homes_resolved();
    let raw = absolute(path, cwd, &homes);
    let resolved = crate::localfs::canonicalize(&raw).ok();
    let mut candidates = vec![raw.to_string_lossy().into_owned()];
    if let Some(real) = &resolved {
        let real = real.to_string_lossy().into_owned();
        if !candidates.contains(&real) {
            candidates.push(real);
        }
    }

    // The Solana installer's config is open to a Read and a Grep in it, as named; what a link
    // there leads to keeps its own verdict.
    let verdicts: Vec<Verdict> = candidates
        .iter()
        .map(
            |c| match by == By::Tool && secretpath::is_release_config(c) {
                true => Verdict::Pass,
                false => name_verdict(c, &homes, policy),
            },
        )
        .collect();
    if let Some(Verdict::Hard(what)) = verdicts.iter().find(|v| matches!(v, Verdict::Hard(_))) {
        return hard_deny(what);
    }
    if credpaths::hard_link_to_store(&raw) {
        return hard_deny("a hard link to a credential store");
    }

    // Content: keypairs and private keys are hard denies under any name.
    let file = resolved.as_deref().unwrap_or(&raw);
    let pem = verdicts.contains(&Verdict::Suspect(Suspect::PemKey));
    let limit = if pem {
        secretpath::PEM_SCAN_BYTES
    } else {
        secretpath::SNIFF_BYTES
    };
    let sniffed = secretpath::sniff(file, limit);
    match sniffed {
        Sniffed::Keypair => return hard_deny("file content is a Solana keypair"),
        Sniffed::PrivateKey => return hard_deny("file content holds a private key"),
        _ => {}
    }

    if verdicts.contains(&Verdict::Env) {
        let project = envread::is_project_env(path, cwd);
        let open = |file: &String| envread::opens_cli_config(policy, file);
        let verdict = if by == By::Tool && candidates.iter().all(open) {
            Decision::Defer
        } else {
            env_verdict(path, project, policy, varlock_hint(cwd, &raw))
        };
        // A project env file the tier opens is still denied when it holds key material.
        if matches!(verdict, Decision::Defer) {
            if let Some(what) = envread::key_material_in(file) {
                return hard_deny(what);
            }
        }
        return verdict;
    }
    if let Some(Verdict::PolicyDeny(what)) = verdicts
        .iter()
        .find(|v| matches!(v, Verdict::PolicyDeny(_)))
    {
        return hard_deny(what);
    }
    let suspect = verdicts.iter().any(|v| matches!(v, Verdict::Suspect(_)));
    if suspect && sniffed == Sniffed::Unreadable {
        return hard_deny("possible key file that could not be checked");
    }
    // A file on a network share that is not looked up: its content is unknown, and it could be
    // a keypair under any name.
    if by != By::Folder
        && sniffed == Sniffed::Unreadable
        && (crate::localfs::is_foreign(&raw) || crate::localfs::is_foreign(file))
    {
        return unknown_content(policy);
    }
    if pem && sniffed == Sniffed::TooLarge {
        return hard_deny("key file too large to check (over 1 MiB)");
    }
    if verdicts.contains(&Verdict::Schema) {
        return guard_env_schema(file);
    }
    Decision::Defer
}

/// The verdict for a read whose content could not be checked because it is on a network share
/// that is not looked up ([`crate::localfs`]): ask, deny at tier High (headless turns the ask
/// into a deny downstream).
fn unknown_content(policy: &Policy) -> Decision {
    let reason = "safe-ai-skill: this file is on a network share safe-ai-skill does not open, so \
                  its content (a keypair or private key under any name) could not be checked";
    if policy.tier() == crate::policy::tier::Tier::High {
        Decision::Deny {
            reason: format!("{reason} — denied at tier high"),
        }
    } else {
        Decision::Ask {
            reason: format!("{reason} — approve to proceed"),
        }
    }
}

/// Whether the absolute `candidate` names a project env file whose raw read the env gate
/// decides: env class and not allow-listed (`.env.example`, `.env.schema` stay readable).
pub(crate) fn is_env_file(candidate: &str, homes: &[String], policy: &Policy) -> bool {
    name_verdict(candidate, homes, policy) == Verdict::Env
}

/// Name-level verdict for one candidate path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Hard(&'static str),
    Env,
    /// An allow-listed `.env.schema`: readable after [`guard_env_schema`].
    Schema,
    PolicyDeny(&'static str),
    Suspect(Suspect),
    Pass,
}

fn name_verdict(candidate: &str, homes: &[String], policy: &Policy) -> Verdict {
    let class = secretpath::classify_with_homes(candidate, homes);
    if let Class::HardDeny(what) = class {
        return Verdict::Hard(what);
    }
    let suspect_or_pass = match class {
        Class::Suspect(s) => Verdict::Suspect(s),
        _ => Verdict::Pass,
    };
    if allowed(candidate, policy) {
        return if class == Class::Schema {
            Verdict::Schema
        } else {
            suspect_or_pass
        };
    }
    if class.is_env_family() {
        return Verdict::Env;
    }
    if let Some(glob) = denied_by_glob(candidate, policy) {
        return Verdict::PolicyDeny(describe_class(glob));
    }
    suspect_or_pass
}

/// Whether the policy allow-list covers `candidate` (case-sensitive: an allow never widens
/// by case folding).
fn allowed(candidate: &str, policy: &Policy) -> bool {
    let text = fold_case_kept(candidate);
    policy
        .secrets
        .allow_read_globs
        .iter()
        .any(|g| glob_matches(g, &text, true))
}

/// The first `deny_read_globs` entry matching `candidate`, case-insensitively.
fn denied_by_glob<'a>(candidate: &str, policy: &'a Policy) -> Option<&'a str> {
    let text = fold_case_kept(candidate);
    policy
        .secrets
        .deny_read_globs
        .iter()
        .find(|g| glob_matches(g, &text, false))
        .map(String::as_str)
}

/// `candidate` with separators, streams, trailing dots and `.`/`..` normalised, case kept.
fn fold_case_kept(candidate: &str) -> String {
    secretpath::fold(candidate, None)
}

/// Match a glob `pattern` against `candidate`, expanding a leading `~`, and also against the
/// final component so that `**/foo` patterns match bare filenames.
fn glob_matches(pattern: &str, candidate: &str, case_sensitive: bool) -> bool {
    let expanded = expand_home(pattern);
    let Ok(compiled) = Pattern::new(&expanded) else {
        return false;
    };
    let options = MatchOptions {
        case_sensitive,
        require_literal_separator: false,
        require_literal_leading_dot: false,
    };
    if compiled.matches_with(candidate, options) {
        return true;
    }
    match candidate.rsplit('/').next() {
        Some(base) if base != candidate => compiled.matches_with(base, options),
        _ => false,
    }
}

/// Expand a leading `~` (or `~/`) to the home directory. Other `~` uses are left intact.
fn expand_home(path: &str) -> String {
    if let Some(rest) = path.strip_prefix("~/") {
        if let Ok(home) = std::env::var("HOME") {
            return format!("{}/{}", home.trim_end_matches('/'), rest);
        }
    } else if path == "~" {
        if let Ok(home) = std::env::var("HOME") {
            return home;
        }
    }
    path.to_string()
}

/// `path` with `~` expanded and, when relative, joined to `cwd`.
fn absolute(path: &str, cwd: &Path, homes: &[String]) -> PathBuf {
    let expanded = match (path.strip_prefix("~/"), homes.first()) {
        (Some(rest), Some(home)) => PathBuf::from(home).join(rest),
        (None, Some(home)) if path == "~" => PathBuf::from(home),
        _ => PathBuf::from(path),
    };
    if expanded.is_absolute() || is_windows_absolute(path) {
        expanded
    } else {
        cwd.join(expanded)
    }
}

fn is_windows_absolute(path: &str) -> bool {
    let b = path.as_bytes();
    (b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'\\' | b'/'))
        || path.starts_with("\\\\")
}

/// A short, non-sensitive description of the matched secret class for the deny reason.
fn describe_class(glob: &str) -> &'static str {
    let g = glob.to_ascii_lowercase();
    if g.contains("keypair") || g.contains("id.json") {
        "Solana keypair"
    } else if g.contains(".env") {
        "environment file"
    } else if g.contains(".pem") {
        "PEM private key"
    } else if g.contains("solana") {
        "Solana config directory"
    } else if g.contains("superstack") {
        "superstack config (credential token)"
    } else {
        "credential file"
    }
}

fn hard_deny(what: &str) -> Decision {
    Decision::Deny {
        reason: format!(
            "Protected secret file blocked ({what}): reading credential material is denied."
        ),
    }
}

/// The verdict for a raw read of an env-class file, by tier, `env_read` and whether it is a
/// project env file ([`envread::verdict`]); a deny names the `safe-ai-skill env` commands.
pub fn env_verdict(file: &str, project: bool, policy: &Policy, varlock: bool) -> Decision {
    envread::decision_for(policy, file, project, env_reason(file, varlock))
}

/// The actionable env-class message. `varlock` adds the varlock hint.
pub fn env_reason(file: &str, varlock: bool) -> String {
    let label = shell_label(file);
    let mut out = format!(
        "safe-ai-skill: {label} is an env file; this raw read is blocked so its secret values stay out of the transcript. Use instead:\n  \
         safe-ai-skill env keys {label}    (lists keys, values masked)\n  \
         printf %s '<value>' | safe-ai-skill env set {label} KEY    (value on stdin, never in argv)\n  \
         safe-ai-skill env unset {label} KEY"
    );
    if varlock {
        out.push_str(
            "\nThis project uses varlock: `varlock load --agent` shows the config redacted, and `varlock run -- <cmd>` runs a tool with the values injected.",
        );
    }
    out
}

/// `file` as a copy-pasteable shell word (single-quoted when needed), or its final component
/// when it is too long to be a real path.
fn shell_label(file: &str) -> String {
    let file = file.trim();
    let file = if file.len() > 256 {
        file.rsplit(['/', '\\']).next().unwrap_or("FILE")
    } else {
        file
    };
    let file = if file.is_empty() { ".env" } else { file };
    let plain = file
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"._-/~+@%,:".contains(&b));
    if plain {
        file.to_string()
    } else {
        format!("'{}'", file.replace('\'', r"'\''"))
    }
}

/// Whether the varlock hint applies: a `.env.schema` next to the file or in `cwd`, or a
/// `varlock` executable on `PATH`.
pub fn varlock_hint(cwd: &Path, file: &Path) -> bool {
    let schema_in = |dir: &Path| crate::localfs::is_file(dir.join(".env.schema"));
    if schema_in(cwd) || file.parent().is_some_and(schema_in) {
        return true;
    }
    let Some(path) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path).any(|dir| {
        ["varlock", "varlock.exe", "varlock.cmd"]
            .iter()
            .any(|name| crate::localfs::is_file(dir.join(name)))
    })
}

/// Content guard for an allow-listed `.env.schema`: denied when it resolves to a
/// file not itself named `.env.schema`, is not a regular file, is larger than 64 KiB, or holds key material, a high-confidence API key, or a
/// literal secret-looking value for a sensitive key. A missing schema is no opinion. The schema
/// is parsed natively ([`Schema`]); nothing in it is evaluated.
pub fn guard_env_schema(file: &Path) -> Decision {
    let meta = match crate::localfs::metadata(file) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Decision::Defer,
        Err(_) => return schema_denied("could not be resolved"),
    };
    // A schema name that resolves (symlink) to some other file is that file, not a schema.
    if !file
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(is_env_schema)
    {
        return schema_denied("resolves to a different file");
    }
    if !meta.is_file() {
        return schema_denied("is not a regular file");
    }
    let mut buf = Vec::new();
    let read = std::fs::File::open(file).and_then(|f| {
        use std::io::Read;
        f.take(schema::MAX_SCHEMA_BYTES as u64 + 1)
            .read_to_end(&mut buf)
    });
    if read.is_err() {
        return schema_denied("could not be read");
    }
    if buf.len() > schema::MAX_SCHEMA_BYTES {
        return schema_denied("is larger than 64 KiB");
    }
    let parsed = Schema::parse(&buf);
    for item in &parsed.items {
        let ValueKind::Literal(value) = &item.value else {
            continue;
        };
        let secret_looking = matches!(Shown::of(value), Shown::Set { len, .. } if len >= 16);
        if secret_looking && parsed.is_sensitive(&item.key) {
            return Decision::Deny {
                reason: format!(
                    "Protected secret file blocked (.env.schema): the schema contains a secret value for sensitive key {} at L{}. \
                     A schema holds keys and decorators only; move the value to `.env.local` \
                     (`printf %s '<value>' | safe-ai-skill env set .env.local {}`).",
                    item.key, item.line, item.key
                ),
            };
        }
    }
    let text = String::from_utf8_lossy(&buf);
    if redact::contains_key_material(&text) {
        return Decision::Deny {
            reason:
                "Protected secret file blocked (.env.schema): the schema contains a secret value. \
                     A schema holds keys and decorators only; move the value to `.env.local` \
                     (`printf %s '<value>' | safe-ai-skill env set .env.local KEY`)."
                    .into(),
        };
    }
    Decision::Defer
}

/// Whether a file name is `.env.schema` (case-insensitive: the same file on a case-insensitive
/// filesystem).
fn is_env_schema(name: &str) -> bool {
    name.eq_ignore_ascii_case(".env.schema")
}

fn schema_denied(why: &str) -> Decision {
    Decision::Deny {
        reason: format!("Protected secret file blocked (.env.schema): the schema {why}."),
    }
}

// ---------------------------------------------------------------------------------------
// Grep
// ---------------------------------------------------------------------------------------

/// Claude Code's `path` as its file tools read it: JavaScript's `trim()` (whitespace and U+FEFF,
/// not U+0085).
fn trimmed(path: &str) -> &str {
    path.trim_matches(|c: char| (c.is_whitespace() && c != '\u{85}') || c == '\u{feff}')
}

/// The directory a Grep of `path` (already [`trimmed`]) from `cwd` searches, as Claude Code finds
/// it: `~` expanded, made absolute, and `..` folded before any link is followed (Node's
/// `path.normalize`). An empty `path` is the hook `cwd`.
fn search_root(path: &str, cwd: &Path, homes: &[String]) -> PathBuf {
    match path.is_empty() {
        true => crate::adapt::lexical(cwd),
        false => crate::adapt::lexical(&absolute(path, cwd, homes)),
    }
}

fn decide_grep(input: Option<&Value>, cwd: &Path, policy: &Policy) -> ReadVerdict {
    let Some(input) = input.and_then(Value::as_object) else {
        return ReadVerdict::Decide(Decision::Defer);
    };
    let path = trimmed(input.get("path").and_then(Value::as_str).unwrap_or(""));
    let glob = input.get("glob").and_then(Value::as_str).unwrap_or("");
    let homes = secretpath::homes_resolved();
    let target = search_root(path, cwd, &homes);

    // A root on a network share that is not looked up may be a directory: it gets the full
    // exclusion list (ripgrep ignores `--glob` for a single file anyway).
    let foreign = crate::localfs::is_foreign(&target);
    if !foreign && !crate::localfs::is_dir(&target) {
        // A single file (or nothing): judged like a Read; the glob does not apply.
        if path.is_empty() {
            return ReadVerdict::Decide(Decision::Defer);
        }
        return ReadVerdict::Decide(decide_path_by(By::Tool, path, cwd, policy));
    }
    // It may be a file too: its name rules still deny (its unknown content is covered by the
    // exclusions when it is a directory, and asked about by a Read).
    if foreign {
        if let deny @ Decision::Deny { .. } = decide_path_by(By::Folder, path, cwd, policy) {
            return ReadVerdict::Decide(deny);
        }
    }

    let real = crate::localfs::canonicalize(&target).unwrap_or_else(|_| target.clone());
    if let Some(verdict) = credpaths::grep_root(&target, &real, &homes) {
        return ReadVerdict::Decide(verdict.into());
    }
    // The root with its links followed before `..` is folded, which opencode's `realpath`
    // searches: a store there is denied too.
    let unfolded = match path.is_empty() {
        true => target.clone(),
        false => absolute(path, cwd, &homes),
    };
    let resolved = crate::localfs::canonicalize(&unfolded).unwrap_or_else(|_| unfolded.clone());
    if let Some(verdict) = credpaths::grep_root(&unfolded, &resolved, &homes) {
        return ReadVerdict::Decide(verdict.into());
    }
    if !credpaths::lists_available() {
        return ReadVerdict::Decide(Decision::Ask {
            reason: "safe-ai-skill: the credential lists failed to load, so this directory \
                     search cannot exclude credential files — approve to proceed"
                .into(),
        });
    }
    // An env glob the tier leaves open (no opinion) still gets the key-material exclusion and
    // keeps excluding every env file that is not a project `.env`/`.env.*`. The root must be
    // inside the project: a search there cannot reach another project's env files.
    let mut keep_env = false;
    if glob_targets_secrets(glob) {
        let first = glob.split_whitespace().next().unwrap_or(glob);
        let project = envread::session_root(cwd).is_some_and(|root| real.starts_with(root));
        let verdict = env_verdict(first, project, policy, varlock_hint(cwd, &real));
        if !matches!(verdict, Decision::Defer) {
            return ReadVerdict::Decide(verdict);
        }
        keep_env = true;
    }

    let exclusion = if keep_env {
        grep_exclusion_keeping_env(&real, &target)
    } else {
        let schemas = schemas_searchable(&real, policy)
            && (resolved == real || schemas_searchable(&resolved, policy));
        grep_exclusion_searching_templates(&real, &target, policy, schemas)
    };
    let new_glob = if glob.trim().is_empty() {
        exclusion
    } else {
        format!("{} {exclusion}", glob.trim_end())
    };
    let mut updated = input.clone();
    updated.insert("glob".into(), Value::String(new_glob));
    ReadVerdict::Rewrite(Value::Object(updated))
}

/// Whether Claude Code runs the directory Grep `input` (from `cwd`) without asking anyone, so
/// that its rewrite may carry `allow`. Claude Code's file tools need no approval in their working
/// directory in any permission mode and prompt for paths outside it, so an `allow` there would
/// skip the user's own flow; a Grep anywhere else keeps a rewrite with no decision, and deny and
/// ask rules apply over an `allow` anyway. The working directory is the one the session started
/// in ([`crate::policy::tier::session_dir`]), neither a home nor above one, or the worktree under
/// its `.claude/worktrees/` that the hook `cwd` is in; the `cwd` must lie in it. The root
/// ([`search_root`]) must lie in it as spelled and as resolved, and so must the root with its links
/// followed before `..` is folded; no network share. A search aimed at env or key files
/// ([`glob_targets_secrets`]) gets no `allow`.
pub fn rewrite_runs_unasked(input: Option<&Value>, cwd: &Path) -> bool {
    let field = |k: &str| input.and_then(|i| i.get(k)).and_then(Value::as_str);
    if glob_targets_secrets(field("glob").unwrap_or("")) {
        return false;
    }
    let path = trimmed(field("path").unwrap_or(""));
    let homes = secretpath::homes_resolved();
    let target = search_root(path, cwd, &homes);
    let unfolded = match path.is_empty() {
        true => cwd.to_path_buf(),
        false => absolute(path, cwd, &homes),
    };
    let session = crate::policy::tier::session_dir(cwd);
    if [&target, &unfolded, &session, &cwd.to_path_buf()]
        .iter()
        .any(|p| crate::localfs::is_foreign(p))
    {
        return false;
    }
    let canonical = |p: &Path| crate::localfs::canonicalize(p).ok();
    let (Some(real), Some(resolved), Some(project), Some(here)) = (
        canonical(&target),
        canonical(&unfolded),
        canonical(&session),
        canonical(cwd),
    ) else {
        return false;
    };
    let broad = project.parent().is_none()
        || homes
            .iter()
            .filter_map(|h| canonical(Path::new(h)))
            .any(|home| home.starts_with(&project));
    if broad || !here.starts_with(&project) {
        return false;
    }
    // A cwd in a worktree under the project's `.claude/worktrees/` narrows it to that worktree.
    let worktrees = Path::new(".claude").join("worktrees");
    let inner = here
        .strip_prefix(project.join(&worktrees))
        .ok()
        .and_then(|rest| rest.components().next())
        .map(|name| worktrees.join(name));
    let (work, spelled) = match &inner {
        Some(rel) => (project.join(rel), crate::adapt::lexical(&session).join(rel)),
        None => (project.clone(), crate::adapt::lexical(&session)),
    };
    real.starts_with(&work)
        && resolved.starts_with(&work)
        && spelled_within(&target, &spelled, &work, cfg!(windows))
}

/// Whether the search root `target`, as the Grep spells it, lies in the working directory as the
/// session spells it (`spelled`) or as it resolves (`work`, canonical). On Windows (`windows`)
/// `work` carries the verbatim prefix `canonicalize` adds, which no spelled path has, so it is
/// also compared without it.
fn spelled_within(target: &Path, spelled: &Path, work: &Path, windows: bool) -> bool {
    let text = work.to_string_lossy();
    let plain = crate::localfs::without_verbatim_on(&text, windows);
    target.starts_with(spelled) || target.starts_with(work) || target.starts_with(&*plain)
}

/// The ` !{…}` negated brace group appended to a Grep's glob over `dir`
/// ([`credpaths::grep_exclusions`]).
pub fn grep_exclusion(dir: &Path) -> String {
    grep_exclusion_as(dir, dir)
}

/// [`grep_exclusion`] for the canonical root `dir` named `given` in the Grep.
fn grep_exclusion_as(dir: &Path, given: &Path) -> String {
    let alts: Vec<String> = credpaths::grep_exclusions_as(dir, given)
        .iter()
        .map(|g| case_insensitive(g))
        .collect();
    format!("!{{{}}}", alts.join(","))
}

/// [`grep_exclusion_as`] with the `**/.env.*` rule narrowed so the templates the policy keeps
/// readable stay searchable ([`searchable_templates`], [`credpaths::env_dot_exclusions`]), and
/// `.env.schema` too with `schemas` ([`schemas_searchable`] for every root the search may be).
fn grep_exclusion_searching_templates(
    dir: &Path,
    given: &Path,
    policy: &Policy,
    schemas: bool,
) -> String {
    let mut templates = searchable_templates(policy);
    if schemas {
        templates.push(SCHEMA);
    }
    let alts: Vec<String> = credpaths::grep_exclusions_as(dir, given)
        .into_iter()
        .flat_map(|g| {
            if g == "**/.env.*" {
                credpaths::env_dot_exclusions(&templates)
            } else {
                vec![g]
            }
        })
        .map(|g| case_insensitive(&g))
        .collect();
    format!("!{{{}}}", alts.join(","))
}

/// The env templates (`.env.example|.sample|.template|.dist`) a directory Grep may search: those
/// the policy's `allow_read_globs` keep readable wherever they sit ([`kept_readable`]). A
/// `.env.schema` can hold values, so it is searched only after its guard ([`schemas_searchable`]).
fn searchable_templates(policy: &Policy) -> Vec<&'static str> {
    secretpath::TEMPLATES
        .iter()
        .copied()
        .filter(|name| kept_readable(name, policy))
        .collect()
}

/// Whether the policy's `allow_read_globs` keep the file `name` readable wherever it sits,
/// matched as written (the allow-list is case-sensitive).
fn kept_readable(name: &str, policy: &Policy) -> bool {
    [format!("/p/{name}"), format!("/p/a/b/{name}")]
        .iter()
        .all(|probe| allowed(probe, policy))
}

/// varlock's schema, as written: the one spelling a directory Grep may search.
const SCHEMA: &str = ".env.schema";

/// Most entries under a directory Grep's root that [`schemas_searchable`] looks at.
const MAX_SCHEMA_SURVEY_ENTRIES: usize = 20_000;

/// Longest [`schemas_searchable`] looks.
const MAX_SCHEMA_SURVEY_TIME: Duration = Duration::from_millis(50);

/// Whether a directory Grep over `root` (resolved) may search `.env.schema`, as a Read may read
/// one: the policy keeps it readable ([`kept_readable`]) and every `.env.schema` under `root`
/// passes its content guard ([`guard_env_schema`]), followed to the file it names, and holds
/// nothing redaction would blank ([`redact::scrub`]) and no credential in a URL or a comment
/// ([`schema_holds_credentials`]). Links are not followed and ignore files are not read, so an
/// ignored schema counts. A walk that cannot see
/// everything (a link to a directory, an unreadable entry, a network share, past
/// [`MAX_SCHEMA_SURVEY_ENTRIES`] or [`MAX_SCHEMA_SURVEY_TIME`]) keeps every schema out.
fn schemas_searchable(root: &Path, policy: &Policy) -> bool {
    if !kept_readable(SCHEMA, policy) || crate::localfs::is_foreign(root) {
        return false;
    }
    let started = Instant::now();
    let walk = walkdir::WalkDir::new(root).follow_links(false);
    for (seen, entry) in walk.into_iter().enumerate() {
        let late = seen % 64 == 0 && started.elapsed() > MAX_SCHEMA_SURVEY_TIME;
        let Ok(entry) = entry else {
            return false;
        };
        if seen >= MAX_SCHEMA_SURVEY_ENTRIES || late {
            return false;
        }
        let path = entry.path();
        if entry.path_is_symlink() && crate::localfs::metadata(path).is_ok_and(|m| m.is_dir()) {
            return false;
        }
        if entry.file_name() != SCHEMA {
            continue;
        }
        let Ok(real) = crate::localfs::canonicalize(path) else {
            return false;
        };
        if guard_env_schema(&real) != Decision::Defer {
            return false;
        }
        // A search prints every match beside the others, so what the guard lets a Read show is
        // not enough here: nothing redaction would blank, and no credential in a URL or comment.
        let Ok(bytes) = std::fs::read(&real) else {
            return false;
        };
        let text = String::from_utf8_lossy(&bytes);
        if redact::scrub(&text).is_some() || schema_holds_credentials(&text) {
            return false;
        }
    }
    true
}

/// Query parameter names (any case, as parts) a URL carries a credential under.
const CREDENTIAL_PARAMS: &[&str] = &[
    "key",
    "token",
    "secret",
    "password",
    "passwd",
    "pwd",
    "auth",
    "sig",
    "credential",
];

/// Whether a schema `text` holds a credential its guard lets through: a URL with a password, or
/// with a value under a [`CREDENTIAL_PARAMS`] query name, anywhere in it; or a commented-out
/// `KEY=value` whose value looks secret (16 characters or more, no placeholder).
fn schema_holds_credentials(text: &str) -> bool {
    let url_secret = text
        .split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '`'))
        .filter_map(|token| {
            // The URL starts at its scheme: `RPC_URL=https://…` is `https://…`.
            let at = token.find("://")?;
            let scheme = |c: char| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.');
            let start = token[..at]
                .char_indices()
                .rev()
                .find(|(_, c)| !scheme(*c))
                .map_or(0, |(i, c)| i + c.len_utf8());
            url::Url::parse(token.get(start..)?).ok()
        })
        .any(|url| {
            url.password().is_some_and(|p| !p.is_empty())
                || url.query_pairs().any(|(name, value)| {
                    let name = name.to_ascii_lowercase();
                    !value.is_empty() && CREDENTIAL_PARAMS.iter().any(|w| name.contains(w))
                })
        });
    let commented_secret = text
        .lines()
        .filter_map(|line| line.trim_start().strip_prefix('#'))
        .filter_map(|rest| rest.split_once('='))
        .filter(|(key, _)| {
            let key = key.trim();
            !key.is_empty() && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        })
        .any(|(_, value)| {
            let value = value.trim().trim_matches(['"', '\'']);
            matches!(Shown::of(value.as_bytes()), Shown::Set { len, .. } if len >= 16)
        });
    url_secret || commented_secret
}

/// [`grep_exclusion`] without the project env globs (`**/.env`, `**/.env.*`), for an env Grep
/// the tier leaves open. The dotenvx key globs (`**/.env.keys`, …, from `credentials.list`)
/// and every other env glob stay.
fn grep_exclusion_keeping_env(dir: &Path, given: &Path) -> String {
    let alts: Vec<String> = credpaths::grep_exclusions_as(dir, given)
        .iter()
        .filter(|g| !matches!(g.as_str(), "**/.env" | "**/.env.*"))
        .map(|g| case_insensitive(g))
        .collect();
    format!("!{{{}}}", alts.join(","))
}

/// `**/.env` → `**/.[eE][nN][vV]`: letters become two-case classes (`rg --glob` is
/// case-sensitive and Claude Code never passes `--glob-case-insensitive`). A bracket expression
/// (`[e]`, `[!dest]`, `]` first in it taken literally) is kept as written: a glob that spells its
/// own classes is cased already.
fn case_insensitive(glob: &str) -> String {
    let chars: Vec<char> = glob.chars().collect();
    let mut out = String::with_capacity(glob.len() * 4);
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '[' {
            let mut end = i + 1;
            if matches!(chars.get(end), Some('!' | '^')) {
                end += 1;
            }
            if chars.get(end) == Some(&']') {
                end += 1;
            }
            if let Some(close) = chars[end.min(chars.len())..].iter().position(|&c| c == ']') {
                let close = end + close;
                out.extend(&chars[i..=close]);
                i = close + 1;
                continue;
            }
        }
        if c.is_ascii_alphabetic() {
            out.push('[');
            out.push(c.to_ascii_lowercase());
            out.push(c.to_ascii_uppercase());
            out.push(']');
        } else {
            out.push(c);
        }
        i += 1;
    }
    out
}

/// Whether a Grep `glob` explicitly targets secret files: some positive glob in it matches a
/// secret probe name and no benign one. Claude Code splits the field on whitespace and on
/// commas outside braces; braces are expanded here.
fn glob_targets_secrets(glob: &str) -> bool {
    glob.split_whitespace()
        .flat_map(|tok| {
            if tok.contains('{') && tok.contains('}') {
                vec![tok.to_string()]
            } else {
                tok.split(',').map(str::to_string).collect()
            }
        })
        .filter(|tok| !tok.is_empty() && !tok.starts_with('!'))
        .flat_map(|tok| expand_braces(&tok, 0))
        .any(|alt| {
            let Ok(p) = Pattern::new(&alt) else {
                return false;
            };
            let options = MatchOptions {
                case_sensitive: false,
                require_literal_separator: false,
                require_literal_leading_dot: false,
            };
            let hits = |names: &[&str]| {
                names.iter().any(|n| {
                    p.matches_with(n, options) || p.matches_with(&format!("sub/dir/{n}"), options)
                })
            };
            hits(SECRET_PROBES) && !hits(BENIGN_PROBES)
        })
}

/// Expand the first `{a,b}` group (recursively, bounded) into alternatives.
fn expand_braces(glob: &str, depth: usize) -> Vec<String> {
    if depth > 4 {
        return vec![glob.to_string()];
    }
    let Some(open) = glob.find('{') else {
        return vec![glob.to_string()];
    };
    let Some(close_rel) = glob[open..].find('}') else {
        return vec![glob.to_string()];
    };
    let close = open + close_rel;
    let (head, body, tail) = (&glob[..open], &glob[open + 1..close], &glob[close + 1..]);
    body.split(',')
        .take(32)
        .flat_map(|alt| expand_braces(&format!("{head}{alt}{tail}"), depth + 1))
        .collect()
}

// ---------------------------------------------------------------------------------------
// MCP
// ---------------------------------------------------------------------------------------

/// Run the read check on every path-like string argument of an MCP call: every
/// single-line string up to [`MAX_MCP_PATH_LEN`] bytes, spaces included. The first non-`Defer`
/// verdict wins. A payload with more strings than [`MAX_MCP_PATHS`], or nested deeper than
/// [`MAX_MCP_DEPTH`], cannot be checked whole: a hard-guard ask (deny at High).
pub fn decide_mcp_args(input: Option<&Value>, cwd: &Path, policy: &Policy) -> Decision {
    let mut strings = Vec::new();
    let mut complete = true;
    if let Some(value) = input {
        complete = collect_path_strings(value, 0, &mut strings);
    }
    for s in strings {
        let decision = decide_path(s, cwd, policy);
        if !matches!(decision, Decision::Defer) {
            return decision;
        }
        if holds_claude_state(s, cwd) {
            return hard_deny(
                "a directory holding Claude Code transcripts or safe-ai-skill state; an MCP \
                 tool's directory search cannot be given exclusions",
            );
        }
    }
    if let Some(value) = input {
        let mut dirs = Vec::new();
        complete &= collect_path_keys(value, 0, &mut dirs);
        if dirs.iter().any(|d| dir_reaches_store(d, cwd)) {
            return hard_deny(
                "a directory at or above a credential store, or linking into one; an MCP \
                 tool's directory search cannot be given exclusions",
            );
        }
    }
    if complete {
        return Decision::Defer;
    }
    let reason = "safe-ai-skill: this MCP call has too many or too deeply nested arguments to \
                  check for secret paths";
    if policy.tier() == crate::policy::tier::Tier::High {
        Decision::Deny {
            reason: format!("{reason} — denied at tier high"),
        }
    } else {
        Decision::Ask {
            reason: format!("{reason} — approve to proceed"),
        }
    }
}

/// [`decide_mcp_args`] for a call of `tool`. A sentence that names a path is text
/// ([`is_sentence`]), unless the tool reads files or runs something ([`ACTS`]), or the sentence has code
/// in it and goes to another server than one for documentation ([`DOCS`]).
pub fn decide_mcp(tool: &str, input: Option<&Value>, cwd: &Path, policy: &Policy) -> Decision {
    let decision = decide_mcp_args(input, cwd, policy);
    let acts = crate::gates::mcp::name_tokens(tool)
        .iter()
        .any(|word| ACTS.contains(&word.as_str()));
    match input {
        Some(value) if !matches!(decision, Decision::Defer) && !acts => {
            let docs = DOCS.iter().any(|server| tool.contains(server));
            let text = |text: &str| is_sentence(text, cwd) && (docs || !is_code(text, cwd, policy));
            let rest = without_texts("path", value, 0, &text);
            decide_mcp_args(Some(&rest), cwd, policy)
        }
        _ => decision,
    }
}

/// Servers that only look up documentation.
const DOCS: &[&str] = &["context7", "solana-dev"];

/// Words in the name of a tool that reads files or runs something.
const ACTS: &[&str] = &[
    "agent",
    "agents",
    "assistant",
    "bash",
    "cli",
    "cmd",
    "codex",
    "command",
    "commands",
    "console",
    "copilot",
    "ctx",
    "desktop",
    "directory",
    "duckdb",
    "eval",
    "evaluate",
    "exec",
    "execute",
    "file",
    "files",
    "filesystem",
    "folder",
    "fs",
    "gemini",
    "interpreter",
    "javascript",
    "js",
    "jupyter",
    "kernel",
    "llm",
    "notebook",
    "powershell",
    "python",
    "read",
    "repl",
    "run",
    "script",
    "shell",
    "spawn",
    "sql",
    "sqlite",
    "ssh",
    "terminal",
    "tmux",
    "upload",
];

/// Arguments that something is done with, in lower case and without `_` and `-`.
const DONE_WITH: &[&str] = &[
    "args",
    "argv",
    "arguments",
    "cmd",
    "code",
    "command",
    "commands",
    "cwd",
    "dest",
    "destination",
    "env",
    "expression",
    "function",
    "glob",
    "goal",
    "input",
    "instruction",
    "instructions",
    "js",
    "link",
    "params",
    "pattern",
    "prompt",
    "root",
    "script",
    "source",
    "sql",
    "src",
    "stdin",
    "target",
    "task",
    "template",
];

/// How the name of an argument ends that is a file, a folder or a URI.
const PATH_ENDS: &[&str] = &[
    "dir",
    "directory",
    "file",
    "filename",
    "files",
    "folder",
    "path",
    "paths",
    "uri",
    "uris",
    "url",
    "urls",
];

/// `value`, the argument `key` of an MCP call, without the strings that are `text`.
fn without_texts(key: &str, value: &Value, depth: usize, text: &dyn Fn(&str) -> bool) -> Value {
    let key = key.replace(['_', '-'], "").to_lowercase();
    let path = DONE_WITH.contains(&key.as_str()) || PATH_ENDS.iter().any(|end| key.ends_with(end));
    match value {
        Value::String(s) if !path && text(s) => Value::Null,
        Value::Array(items) if depth < MAX_MCP_DEPTH => {
            let items = items.iter();
            items
                .map(|v| without_texts(&key, v, depth + 1, text))
                .collect()
        }
        Value::Object(map) if depth < MAX_MCP_DEPTH => {
            let fields = map.iter();
            let fields = fields.map(|(k, v)| (k.clone(), without_texts(k, v, depth + 1, text)));
            Value::Object(fields.collect())
        }
        other => other.clone(),
    }
}

/// First words of SQL that can read a file.
const SQL: &[&str] = &[
    "attach", "copy", "create", "explain", "from", "import", "insert", "load", "select", "with",
];

/// What a call with a text, a template or a reference to a file has in it.
const CODE: &[&str] = &[
    "('",
    "(\"",
    "(`",
    "{%",
    "{{",
    "!include",
    "#include",
    "include::",
    "\\input",
    "file:",
    "@/",
    "@~",
    "@.",
    "@$",
];

/// Whether `text` is a command, or has code in it.
fn is_code(text: &str, cwd: &Path, policy: &Policy) -> bool {
    let first = text
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .to_lowercase();
    let sql = SQL.contains(&first.as_str()) && text.contains(['\'', '"']);
    sql || CODE.iter().any(|sign| text.contains(sign))
        || !matches!(
            crate::gates::secrets::decide(text, cwd, policy),
            Decision::Defer
        )
}

/// Whether `text` is a sentence, which may name a path: two of its words are words and no files, and it is
/// no path with blanks in it and no list that starts with a path.
fn is_sentence(text: &str, cwd: &Path) -> bool {
    let plain = |word: &&str| {
        let word = word.trim_start_matches(['"', '\'', '(', '[', '*', '`']);
        let word =
            word.trim_end_matches(['"', '\'', ')', ']', '*', '`', '.', ',', ':', ';', '!', '?']);
        let letters = |c: char| c.is_alphabetic() || matches!(c, '\'' | '’' | '-');
        word.chars().count() > 1
            && word.chars().all(letters)
            && !crate::localfs::exists(cwd.join(word))
    };
    let text = text.trim();
    let rooted = text.starts_with(['/', '\\', '~', '$', '%', '.']) || is_windows_absolute(text);
    let whole = cwd.join(text);
    let folder = whole.parent().filter(|dir| *dir != cwd);
    text.split_whitespace().filter(plain).count() > 1
        && !rooted
        && !crate::localfs::exists(&whole)
        && !folder.is_some_and(crate::localfs::is_dir)
}

/// Whether `arg` names a directory that is a Claude Code config dir (`<home>/.claude`,
/// `$CLAUDE_CONFIG_DIR`), lies in a transcript tree, or is in, at or above a safe-ai-skill data
/// dir (so `$HOME` and `/` too): an MCP tool searching there would reach transcripts or the
/// state key, and unlike Grep it cannot be given exclusions.
fn holds_claude_state(arg: &str, cwd: &Path) -> bool {
    let homes = secretpath::homes_resolved();
    let target = absolute(arg, cwd, &homes);
    if !crate::localfs::is_dir(&target) {
        return false;
    }
    let forms: Vec<String> = [
        Some(target.clone()),
        crate::localfs::canonicalize(&target).ok(),
    ]
    .into_iter()
    .flatten()
    .map(|p| {
        secretpath::normalize(&p.to_string_lossy(), None)
            .trim_end_matches('/')
            .to_string()
    })
    .collect();
    let configs: Vec<String> = homes
        .iter()
        .map(|h| {
            format!(
                "{}/.claude",
                secretpath::normalize(h, None).trim_end_matches('/')
            )
        })
        .chain(secretpath::config_dirs())
        .collect();
    forms.iter().any(|f| {
        configs.contains(f)
            || secretpath::data_dir_reach(f, &homes).is_some()
            || match secretpath::projects_place(f, &homes) {
                secretpath::Projects::Outside => false,
                place => !place.is_readable_part() || credpaths::reach(Path::new(f)).is_some(),
            }
    })
}

/// Most entries of a `path` directory looked at for a symlink into a credential store.
const MAX_DIR_ENTRIES: usize = 4096;

/// Whether the MCP `path` directory `arg` would let a recursive reader (context-mode's
/// `ctx_index`, a filesystem server's search) reach a credential store: it is at or above one
/// ([`credpaths::reaches_store`]), or an immediate child is a symlink resolving into or above
/// one (a stow-style `config/gh` link, which a symlink-following walk enters). A deeper link
/// is a residual, as in the kit.
fn dir_reaches_store(arg: &str, cwd: &Path) -> bool {
    let homes = secretpath::homes_resolved();
    let target = absolute(arg, cwd, &homes);
    if !crate::localfs::is_dir(&target) {
        return false;
    }
    if credpaths::reaches_store(&target) {
        return true;
    }
    let Ok(children) = crate::localfs::read_dir(&target) else {
        return false;
    };
    children
        .take(MAX_DIR_ENTRIES)
        .filter_map(Result::ok)
        .filter(|c| c.file_type().is_ok_and(|t| t.is_symlink()))
        .filter_map(|c| crate::localfs::canonicalize(c.path()).ok())
        .any(|real| {
            credpaths::is_credential(Path::new(&secretpath::normalize(
                &real.to_string_lossy(),
                None,
            ))) || (crate::localfs::is_dir(&real) && credpaths::reaches_store(&real))
                || credpaths::hard_link_to_store(&real)
        })
}

/// Collect the string values of `path` keys at any depth into `out` (bounded like
/// [`collect_path_strings`]); `false` when a limit cut the walk short.
fn collect_path_keys<'a>(value: &'a Value, depth: usize, out: &mut Vec<&'a str>) -> bool {
    if depth > MAX_MCP_DEPTH {
        return false;
    }
    match value {
        Value::Array(items) => items.iter().all(|v| collect_path_keys(v, depth + 1, out)),
        Value::Object(map) => map.iter().all(|(k, v)| {
            if let (true, Some(s)) = (k == "path", v.as_str()) {
                if s.len() <= MAX_MCP_PATH_LEN && !s.contains(['\n', '\r']) && !s.trim().is_empty()
                {
                    if out.len() >= MAX_MCP_PATHS {
                        return false;
                    }
                    out.push(s);
                }
                return true;
            }
            collect_path_keys(v, depth + 1, out)
        }),
        _ => true,
    }
}

/// Deepest MCP argument nesting that is path-checked.
const MAX_MCP_DEPTH: usize = 32;

/// Collect the path candidates of `value` into `out`; `false` when a limit cut the walk short.
fn collect_path_strings<'a>(value: &'a Value, depth: usize, out: &mut Vec<&'a str>) -> bool {
    if depth > MAX_MCP_DEPTH {
        return false;
    }
    match value {
        Value::String(s) => {
            // Multi-line text is code or prose, never a path (executor code is judged by
            // `mcpexec`); a string longer than any path is not one either.
            let looks_like_path =
                !s.trim().is_empty() && s.len() <= MAX_MCP_PATH_LEN && !s.contains(['\n', '\r']);
            if !looks_like_path {
                return true;
            }
            if out.len() >= MAX_MCP_PATHS {
                return false;
            }
            out.push(s);
            true
        }
        Value::Array(items) => items
            .iter()
            .all(|v| collect_path_strings(v, depth + 1, out)),
        // Shell code under an executor key (`code`, `command`, …) holding whitespace is judged
        // as code by `mcpexec`, not as one path (`cat .env` is not a file named so).
        Value::Object(map) => map
            .iter()
            .filter(|(k, v)| {
                !(matches!(k.as_str(), "code" | "command" | "cmd" | "script")
                    && v.as_str().is_some_and(|s| s.contains(char::is_whitespace)))
            })
            .all(|(_, v)| collect_path_strings(v, depth + 1, out)),
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::Policy;

    fn policy() -> Policy {
        Policy::default()
    }

    fn here() -> PathBuf {
        PathBuf::from("/nonexistent-cwd")
    }

    /// A Grep root spelled as the resolved working directory is in it on Windows too, where the
    /// resolved one carries the verbatim prefix (written with `/` here, which both systems split).
    #[test]
    fn a_root_spelled_as_the_resolved_working_directory_is_in_it() {
        let target = Path::new("C:/work/app/src");
        let spelled = Path::new("C:/link/app");
        let work = Path::new("//?/C:/work/app");
        assert!(spelled_within(target, spelled, work, true));
        assert!(!spelled_within(target, spelled, work, false));
        assert!(spelled_within(
            Path::new("C:/link/app/src"),
            spelled,
            work,
            true
        ));
        assert!(!spelled_within(
            Path::new("C:/work/other"),
            spelled,
            work,
            true
        ));
        let work = Path::new("/work/app");
        assert!(spelled_within(
            Path::new("/work/app/src"),
            spelled,
            work,
            false
        ));
        assert!(!spelled_within(
            Path::new("/work/apps"),
            spelled,
            work,
            false
        ));
    }

    /// A real project directory, canonical and unique to the test, removed on drop. A fake
    /// cwd like [`here`] has no drive letter on Windows, so it never holds a project env file.
    struct Project(PathBuf);

    impl Project {
        fn new(tag: &str) -> Self {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let dir =
                std::env::temp_dir().join(format!("sas-read-{tag}-{}-{nanos}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            Self(std::fs::canonicalize(&dir).unwrap())
        }
    }

    impl Drop for Project {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn decide(path: &str) -> Decision {
        decide_path(path, &here(), &policy())
    }

    /// A policy at tier High, where project env reads deny too.
    fn high() -> Policy {
        let mut p = policy();
        p.runtime.tier = crate::policy::tier::Tier::High;
        p
    }

    #[test]
    fn deny_solana_tree_and_keypairs() {
        assert!(matches!(
            decide("/Users/dev/.config/solana/id.json"),
            Decision::Deny { .. }
        ));
        assert!(matches!(
            decide("/home/me/wallet-keypair.json"),
            Decision::Deny { .. }
        ));
    }

    #[test]
    fn deny_dotenv_with_actionable_reason() {
        for p in [".env", "/srv/app/.env.local"] {
            let d = decide_path(p, &here(), &high());
            assert!(matches!(d, Decision::Deny { .. }), "{p}");
            assert!(
                d.reason().contains(&format!("safe-ai-skill env keys {p}")),
                "{}",
                d.reason()
            );
            assert!(
                d.reason().contains("safe-ai-skill env unset"),
                "{}",
                d.reason()
            );
        }
    }

    #[test]
    fn missing_id_json_outside_the_solana_tree_is_no_opinion() {
        assert_eq!(decide("/Users/dev/project/id.json"), Decision::Defer);
    }

    #[test]
    fn deny_superstack_config() {
        std::env::set_var("HOME", "/Users/tester");
        let d = decide("/Users/tester/.superstack/config.json");
        assert!(matches!(d, Decision::Deny { .. }));
    }

    #[test]
    fn allow_templates_and_schema_by_default() {
        for p in [
            ".env.example",
            "/proj/.env.example",
            ".env.sample",
            "/nope/.env.schema",
        ] {
            assert_eq!(decide(p), Decision::Defer, "{p}");
        }
    }

    #[test]
    fn allow_env_schema_but_not_its_siblings() {
        assert_eq!(decide(".env.schema"), Decision::Defer);
        assert_eq!(decide("/proj/sub/.env.schema"), Decision::Defer);
        for name in [".env.schema.bak", ".env.schema.local", ".env.local"] {
            assert!(
                matches!(decide_path(name, &here(), &high()), Decision::Deny { .. }),
                "{name}"
            );
        }
    }

    #[test]
    fn guard_ignores_missing_files() {
        for p in ["/nonexistent/.env.example", "/nonexistent/.env.schema"] {
            assert_eq!(guard_env_schema(Path::new(p)), Decision::Defer, "{p}");
        }
    }

    #[test]
    fn guard_denies_a_schema_name_resolving_elsewhere() {
        let dir = std::env::temp_dir().join(format!("sas-schema-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let other = dir.join("notes.txt");
        std::fs::write(&other, "HELLO=world\n").unwrap();
        assert!(matches!(guard_env_schema(&other), Decision::Deny { .. }));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn allow_normal_source_file() {
        assert_eq!(decide("/proj/src/main.rs"), Decision::Defer);
    }

    #[test]
    fn tilde_expansion_solana_config() {
        std::env::set_var("HOME", "/Users/tester");
        assert!(matches!(
            decide("~/.config/solana/id.json"),
            Decision::Deny { .. }
        ));
    }

    #[test]
    fn project_env_reads_follow_the_tier() {
        use crate::policy::tier::{EnvRead, Tier};
        let dir = std::env::temp_dir().join(format!("sas-envtier-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(".git")).unwrap();
        std::fs::write(dir.join(".env"), "K=v\n").unwrap();
        std::fs::write(dir.join(".envrc"), "export K=v\n").unwrap();
        let mut p = policy();
        for tier in [Tier::Off, Tier::Relaxed, Tier::Medium] {
            p.runtime.tier = tier;
            // From Medium a raw read of a project env file is denied.
            let want_deny = tier == Tier::Medium;
            let got = decide_path(".env", &dir, &p);
            assert_eq!(matches!(got, Decision::Deny { .. }), want_deny, "{tier:?}");
            assert!(want_deny || got == Decision::Defer, "{tier:?}");
            assert!(matches!(
                decide_path(".envrc", &dir, &p),
                Decision::Deny { .. }
            ));
            assert!(matches!(
                decide_path("x-keypair.json", &dir, &p),
                Decision::Deny { .. }
            ));
        }
        p.runtime.tier = Tier::High;
        assert!(matches!(
            decide_path(".env", &dir, &p),
            Decision::Deny { .. }
        ));
        p.runtime.tier = Tier::Relaxed;
        p.runtime.env_read = EnvRead::Deny;
        assert!(matches!(
            decide_path(".env", &dir, &p),
            Decision::Deny { .. }
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn user_allow_glob_never_reaches_hard_classes() {
        let mut p = policy();
        p.secrets.allow_read_globs.push("**".into());
        assert_eq!(decide_path(".env", &here(), &p), Decision::Defer);
        assert!(matches!(
            decide_path("~/.config/solana/id.json", &here(), &p),
            Decision::Deny { .. }
        ));
    }

    #[test]
    fn extra_deny_globs_apply_case_insensitively() {
        let mut p = policy();
        p.secrets.deny_read_globs.push("**/*.secret".into());
        assert!(matches!(
            decide_path("/a/B.SECRET", &here(), &p),
            Decision::Deny { .. }
        ));
    }

    #[test]
    fn shell_labels() {
        assert_eq!(shell_label(".env"), ".env");
        assert_eq!(shell_label("/a b/.env"), "'/a b/.env'");
        assert_eq!(shell_label("it's/.env"), r"'it'\''s/.env'");
        assert_eq!(shell_label(".env::$DATA"), "'.env::$DATA'");
    }

    #[test]
    fn exclusion_is_the_q10_recipe_extended() {
        let ex = grep_exclusion(Path::new("/"));
        assert!(
            ex.starts_with("!{**/.[eE][nN][vV],**/.[eE][nN][vV].*,"),
            "{ex}"
        );
        assert!(ex.ends_with('}'));
        assert!(!ex.contains(' '));
    }

    #[test]
    fn case_folding_leaves_bracket_expressions_as_written() {
        assert_eq!(case_insensitive("**/.env.*"), "**/.[eE][nN][vV].*");
        for glob in [
            "**/.[e][n][v].[!dest]*",
            "**/.[E][nN][vV].*",
            "[]a]",
            "[!]a]",
        ] {
            assert_eq!(case_insensitive(glob), glob, "{glob}");
        }
        assert_eq!(case_insensitive("[]a]x"), "[]a][xX]");
        assert_eq!(case_insensitive("a[b"), "[aA][[bB]");
        assert_eq!(case_insensitive("[x]y"), "[x][yY]");
    }

    #[test]
    fn a_directory_grep_searches_the_templates_the_policy_keeps_readable() {
        let p = Project::new("tmpl");
        let rewrite = |policy: &Policy| -> String {
            let input = serde_json::json!({"pattern": "KEY", "path": p.0.to_string_lossy()});
            match decide_tool("Grep", Some(&input), &p.0, policy) {
                ReadVerdict::Rewrite(v) => v["glob"].as_str().unwrap_or_default().to_string(),
                other => panic!("{other:?}"),
            }
        };
        let glob = rewrite(&policy());
        assert!(!glob.contains(",**/.[eE][nN][vV].*,"), "{glob}");
        assert!(glob.contains("**/.[e][n][v].[!dest]*"), "{glob}");
        assert!(
            glob.contains("**/.[e][n][v].[e][x][a][m][p][l][e]?*"),
            "{glob}"
        );
        // A template the policy no longer allows stays excluded, as does every other spelling.
        let mut narrowed = policy();
        narrowed
            .secrets
            .allow_read_globs
            .retain(|g| g != "**/.env.example");
        let glob = rewrite(&narrowed);
        assert!(glob.contains("**/.[e][n][v].[!dst]*"), "{glob}");
        let mut none = policy();
        none.secrets.allow_read_globs.clear();
        assert!(rewrite(&none).contains(",**/.[eE][nN][vV].*,"));
    }

    #[test]
    fn a_directory_grep_searches_schemas_only_when_each_passes_its_guard() {
        let p = Project::new("schema");
        let glob = |policy: &Policy| -> String {
            let input = serde_json::json!({"pattern": "KEY", "path": p.0.to_string_lossy()});
            match decide_tool("Grep", Some(&input), &p.0, policy) {
                ReadVerdict::Rewrite(v) => v["glob"].as_str().unwrap_or_default().to_string(),
                other => panic!("{other:?}"),
            }
        };
        // `.env.s` then neither `a` (sample) nor `c` (schema); `.env.schema` and nothing after.
        let searched = |g: &str| {
            g.contains("**/.[e][n][v].[s][!ac]*")
                && g.contains("**/.[e][n][v].[s][c][h][e][m][a]?*")
                && !g.contains("**/.[e][n][v].[s][c][h][e][m][a],")
        };
        let left_out = |g: &str| g.contains("**/.[e][n][v].[s][!a]*") && !g.contains("[s][c]");
        std::fs::write(p.0.join(".env.schema"), "# @required\nHELIUS_KEY=\n").unwrap();
        std::fs::create_dir_all(p.0.join("a/b")).unwrap();
        std::fs::write(p.0.join("a/b/.env.schema"), "K=placeholder\n").unwrap();
        let g = glob(&policy());
        assert!(searched(&g), "{g}");
        // One schema anywhere below with a value keeps them all out, as its Read is denied.
        let value = "# @sensitive\nK=abcdefghijklmnopqrstuvwxyz0123456789\n";
        std::fs::write(p.0.join("a/b/.env.schema"), value).unwrap();
        let g = glob(&policy());
        assert!(left_out(&g), "{g}");
        std::fs::write(p.0.join("a/b/.env.schema"), "K=\n").unwrap();
        assert!(searched(&glob(&policy())));
        // So does one the guard passes with a credential in a URL or a comment.
        let alone = Project::new("schema-alone");
        for body in [
            "RPC_URL=https://mainnet.helius-rpc.com/?api-key=3f1c2a9b-4e5f-6789-abcd-ef0123456789\n",
            "DATABASE_URL=postgres://admin:S3cr3tP4ssw0rdValue@db.internal:5432/app\n",
            "# @sensitive\nHELIUS_KEY=\n# HELIUS_KEY=Zq8vN3xK7pL2mR9tW4yB6cD1fH5jS0aE\n",
            "# RPC_URL=\"https://rpc.example/?token=Zq8vN3xK7pL2mR9t\"\nRPC_URL=\n",
        ] {
            std::fs::write(alone.0.join(".env.schema"), body).unwrap();
            let guard = guard_env_schema(&alone.0.join(".env.schema"));
            assert_eq!(guard, Decision::Defer, "{body}");
            std::fs::write(p.0.join("a/b/.env.schema"), body).unwrap();
            let g = glob(&policy());
            assert!(left_out(&g), "{body}: {g}");
        }
        std::fs::write(p.0.join("a/b/.env.schema"), "K=\n").unwrap();
        assert!(searched(&glob(&policy())));
        // So does a policy that no longer keeps `.env.schema` readable.
        let mut narrowed = policy();
        narrowed
            .secrets
            .allow_read_globs
            .retain(|g| g != "**/.env.schema");
        let g = glob(&narrowed);
        assert!(left_out(&g), "{g}");
        // Both roots `link/../out` may name are looked through: `out` (Claude Code folds `..`
        // first) and `a/out` (opencode's `realpath` follows `link` first), which has one with a
        // value.
        #[cfg(unix)]
        {
            let q = Project::new("schema-roots");
            for dir in ["out", "a/b", "a/out"] {
                std::fs::create_dir_all(q.0.join(dir)).unwrap();
            }
            std::os::unix::fs::symlink(q.0.join("a/b"), q.0.join("link")).unwrap();
            std::fs::write(q.0.join("a/out/.env.schema"), value).unwrap();
            let input = serde_json::json!({"pattern": "KEY", "path": "link/../out"});
            let g = match decide_tool("Grep", Some(&input), &q.0, &policy()) {
                ReadVerdict::Rewrite(v) => v["glob"].as_str().unwrap_or_default().to_string(),
                other => panic!("{other:?}"),
            };
            assert!(left_out(&g), "{g}");
        }
        // And a walk that cannot see all: a link to a folder.
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(p.0.join("a"), p.0.join("a-link")).unwrap();
            let g = glob(&policy());
            assert!(left_out(&g), "{g}");
        }
    }

    #[test]
    fn grep_glob_targeting() {
        for g in [
            ".env*",
            "**/.env",
            "*.env",
            "{.envrc,*.md}",
            ".ENV.local",
            "*-keypair.json",
        ] {
            assert!(glob_targets_secrets(g), "{g}");
        }
        for g in [
            "",
            "*",
            "**/*",
            "*.rs",
            "*.json",
            "*.{ts,tsx}",
            "!**/.env",
            "src/**",
        ] {
            assert!(!glob_targets_secrets(g), "{g}");
        }
    }

    #[test]
    fn brace_expansion() {
        assert_eq!(expand_braces("a{b,c}d", 0), vec!["abd", "acd"]);
        assert_eq!(expand_braces("{x,y}{1,2}", 0).len(), 4);
        assert_eq!(expand_braces("plain", 0), vec!["plain"]);
    }

    #[test]
    fn mcp_path_strings() {
        let v = serde_json::json!({
            "path": ".env",
            "code": "cat .env | head",
            "n": 3,
            "nested": {"list": ["a.txt", "b c"]},
        });
        let mut out = Vec::new();
        assert!(collect_path_strings(&v, 0, &mut out));
        out.sort_unstable();
        assert_eq!(out, vec![".env", "a.txt", "b c"]);
    }

    #[test]
    fn mcp_paths_with_spaces_are_checked() {
        let proj = Project::new("mcp-spaces");
        let v = serde_json::json!({ "path": "my dir/.env" });
        assert!(matches!(
            decide_mcp_args(Some(&v), &proj.0, &high()),
            Decision::Deny { .. }
        ));
        assert_eq!(
            decide_mcp_args(Some(&v), &proj.0, &policy()),
            Decision::Defer
        );
    }

    #[test]
    fn mcp_args_past_the_limits_ask() {
        let mut padded = serde_json::Map::new();
        padded.insert(
            "a".into(),
            Value::Array(vec![Value::String("x".into()); MAX_MCP_PATHS + 1]),
        );
        padded.insert("z".into(), Value::String("notes.txt".into()));
        let v = Value::Object(padded);
        assert!(matches!(
            decide_mcp_args(Some(&v), &here(), &policy()),
            Decision::Ask { .. }
        ));
        // A secret path inside the checked part still denies.
        let v = serde_json::json!({ "a": vec!["x"; MAX_MCP_PATHS + 1], "b": ".env" });
        let first = serde_json::json!({ "0": ".env", "a": vec!["x"; MAX_MCP_PATHS + 1] });
        assert!(matches!(
            decide_mcp_args(Some(&first), &here(), &high()),
            Decision::Deny { .. }
        ));
        assert!(!matches!(
            decide_mcp_args(Some(&v), &here(), &high()),
            Decision::Defer
        ));
        let mut deep = serde_json::json!(".env");
        for _ in 0..=MAX_MCP_DEPTH + 1 {
            deep = serde_json::json!([deep]);
        }
        assert!(matches!(
            decide_mcp_args(Some(&deep), &here(), &policy()),
            Decision::Ask { .. }
        ));
        let mut high = Policy::default();
        high.runtime.tier = crate::policy::tier::Tier::High;
        assert!(matches!(
            decide_mcp_args(Some(&deep), &here(), &high),
            Decision::Deny { .. }
        ));
    }
}

//! `safe-ai-skill env keys|set|unset`: read and edit env-class files without printing values
//! (#7).
//!
//! Raw reads of env files follow the env-read tier rule ([`crate::gates::envread`]): by default
//! the agent can read ordinary project `.env`/`.env.*` files at Off and Relaxed, and Medium and
//! High deny raw reads (the sandbox still lets builds load them below High); `env_read: deny`
//! and production env files are stricter, and other env files are denied. This subcommand is
//! the sanctioned path. `keys` lists keys with masked values ([`render`]); `set` takes the value
//! on stdin so it never appears in argv, the transcript or any output; `unset` removes a key.
//! Edits are byte-minimal ([`parse`] is lossless), verified by re-parsing, and atomic ([`write`]).
//! Only env-class files are accepted ([`is_env_class`]), so `env` is not a general file reader
//! or writer. `env keys` is never gated; an agent's `env set|unset` is denied at tier Medium
//! (and at High for env files other than the project's `.env`/`.env.*`) by the
//! `gate-bash-secrets` hook (the primary control), and refused here as a best-effort backstop
//! when a Claude Code marker env is present.
//!
//! An edit is planned on the file's bytes as read and written only if the file is still as read
//! (same file, bytes and mode) when the new bytes are synced and the rename is next; otherwise it
//! starts over, and refuses after [`EDIT_TRIES`] attempts, nothing written. So a file created,
//! edited, tightened or relinked while the value is typed is kept, not overwritten. Between that
//! last comparison and the rename a narrow window remains: this is no compare-and-swap against
//! other tools.
//!
//! Exit codes: 0 ok; 1 refused or missing file, rejected stdin value, I/O error; 3 usage error
//! (bad arguments or key name) or a `--require`d key that is missing, empty or a placeholder.

use std::fs;
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use crate::gates::secretpath::{self, Class, TEMPLATES};
use parse::{EnvFile, Format};
use render::{Shown, Unmet};
use write::Change;

pub mod parse;
pub mod render;
pub mod schema;
pub mod values;
pub mod write;

const EXIT_ERROR: u8 = 1;
const EXIT_USAGE: u8 = 3;

/// Largest file `env` reads.
const MAX_FILE_BYTES: usize = 8 << 20;

/// How much of an env file the output redaction reads ([`values`]): an edit that leaves the file
/// larger says so.
const REDACTED_BYTES: usize = 1 << 20;

/// How often an edit starts over when the file changes under it.
const EDIT_TRIES: usize = 8;

const USAGE: &str = "usage:
  safe-ai-skill env keys [FILE] [--json] [--require K1,K2]
  printf %s '<value>' | safe-ai-skill env set FILE KEY [--multiline] [--all]
  safe-ai-skill env unset FILE KEY
  safe-ai-skill env init-schema [FILE]

Lists, sets and unsets keys of an env-class file (.env, .env.*, *.env, .envrc, .dev.vars,
~/.config/solana/cli/config.yml) without printing values. FILE defaults to .env. `set` reads
the value from stdin (one trailing newline is stripped); --multiline allows line breaks and
--all updates every duplicate; its KEY is a shell variable name (no `.`), and it writes
KEY=value with no blank after `=`. `keys --require` exits 3 when a key is missing, empty or a
placeholder. `keys` reads a varlock .env.schema beside FILE and annotates each key;
`init-schema` writes that schema from FILE's keys (no values copied, never overwrites).
From a Claude Code session, `set` and `unset` are refused at tier medium (and at high for env
files other than the project's .env/.env.*; the session's hook denies them first).
";

/// Whether `path` names an env-class file (case-insensitive): `.env`, `.env.*`,
/// `*.env`, `.envrc`, `.dev.vars[.*]`, `.varlock-frozen-env`, or
/// `~/.config/solana/cli/config.yml`. Templates (`.env.example|.sample|.template|.dist`) and
/// the varlock `.env.schema` are not env-class. Windows separators, an NTFS `:stream` suffix
/// and trailing dots/spaces are normalised away first ([`secretpath::classify`]).
pub fn is_env_class(path: &Path) -> bool {
    secretpath::classify(&path.to_string_lossy()) == Class::Env
}

/// The one-time SessionStart tip for a project with env-class files and no `.env.schema`.
/// Shown once per project directory: a marker under
/// `<plugin_data>/tips/` records it, and when the marker cannot be written the tip is skipped
/// (a tip that repeats every session is noise). Only `cwd` itself is checked.
pub fn schema_tip(cwd: &Path, plugin_data: &Path) -> Option<String> {
    if cwd.join(".env.schema").exists() {
        return None;
    }
    let has_env = fs::read_dir(cwd)
        .ok()?
        .flatten()
        .any(|entry| entry.file_type().is_ok_and(|t| t.is_file()) && is_env_class(&entry.path()));
    if !has_env {
        return None;
    }
    let id = fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());
    let mut hash = crate::audit::sha256_hex(id.to_string_lossy().as_bytes());
    hash.truncate(16);
    let dir = plugin_data.join("tips");
    fs::create_dir_all(&dir).ok()?;
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dir.join(format!("env-schema-{hash}")))
        .ok()?;
    Some(
        "safe-ai-skill tip: add a .env.schema so the agent can see your config without reading secrets: `safe-ai-skill env init-schema` (keys only, no values copied). Plain .env keeps working; varlock is optional."
            .to_string(),
    )
}

fn is_template(path: &Path) -> bool {
    TEMPLATES.contains(&basename(path).as_str())
}

/// Lowercased final path component without an NTFS `:stream` suffix or trailing dots/spaces.
fn basename(path: &Path) -> String {
    let text = path.to_string_lossy();
    let base = text.rsplit(['/', '\\']).next().unwrap_or_default();
    let base = base.split(':').next().unwrap_or_default();
    base.trim_end_matches(['.', ' ']).to_ascii_lowercase()
}

/// Whether `path` is `$HOME/.config/solana/cli/config.yml` (case-insensitive; `$HOME` as set
/// or canonicalised, since resolved paths go through symlinked homes).
fn is_solana_cli_config(path: &Path) -> bool {
    const SUFFIX: &str = "/.config/solana/cli/config.yml";
    let candidate = normalize(&expand_tilde(&path.to_string_lossy()));
    if !candidate.ends_with(SUFFIX) {
        return false;
    }
    let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
        return false;
    };
    let matches = |h: &Path| format!("{}{SUFFIX}", normalize(h).trim_end_matches('/')) == candidate;
    matches(&home) || fs::canonicalize(&home).is_ok_and(|h| matches(&h))
}

fn normalize(path: &Path) -> String {
    path.to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase()
}

fn expand_tilde(arg: &str) -> PathBuf {
    match (arg.strip_prefix("~/"), std::env::var_os("HOME")) {
        (Some(rest), Some(home)) => PathBuf::from(home).join(rest),
        _ => PathBuf::from(arg),
    }
}

/// `KEY` is a shell variable name, as `env set` writes it: `[A-Za-z_][A-Za-z0-9_]*`.
fn is_shell_name(key: &str) -> bool {
    is_valid_key(key) && !key.contains('.')
}

/// `KEY` must match `[A-Za-z_][A-Za-z0-9_.]*`.
fn is_valid_key(key: &str) -> bool {
    let mut bytes = key.bytes();
    bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
}

/// Env vars that mark a process started from a Claude Code session (the agent's Bash tool, a
/// hook, or the user's `!` command): `CLAUDECODE`, `CLAUDE_PROJECT_DIR`, `CLAUDE_PLUGIN_ROOT`,
/// and any `CLAUDE_CODE_*`. An empty value does not count.
fn in_claude_code(vars: impl Iterator<Item = (std::ffi::OsString, std::ffi::OsString)>) -> bool {
    vars.into_iter().any(|(k, v)| {
        let k = k.to_string_lossy();
        !v.is_empty()
            && (k == "CLAUDECODE"
                || k == "CLAUDE_PROJECT_DIR"
                || k == "CLAUDE_PLUGIN_ROOT"
                || k.starts_with("CLAUDE_CODE_"))
    })
}

/// The tier check for `env set|unset` run from a Claude Code session (agent writes to project
/// `.env`/`.env.*` are denied at Medium, to other env files at Medium and High;
/// [`crate::gates::envwrite`]).
///
/// The `gate-bash-secrets` hook is the primary control: it denies the command before it runs.
/// This is a best-effort backstop for a form the hook did not recognise; a command that also
/// clears every Claude Code marker from its environment escapes it. The tier is resolved, as a
/// hook does (a repo or env can only raise it), for both the process cwd and the target file's
/// project, and the stricter applies. From the user's own terminal `env` is never refused.
fn agent_write_refusal(args: &[String]) -> Option<String> {
    let action = args.first().map(String::as_str)?;
    if !matches!(action, "set" | "unset") {
        return None;
    }
    if !in_claude_code(std::env::vars_os()) {
        return None;
    }
    let cwd = std::env::current_dir().ok()?;
    let mut dirs = vec![cwd.clone()];
    let file = args.iter().skip(1).find(|a| !a.starts_with('-'));
    let project = file.is_none_or(|f| {
        crate::gates::envread::is_project_env(&expand_tilde(f).to_string_lossy(), &cwd)
    });
    if let Some(file) = file {
        let path = cwd.join(expand_tilde(file));
        let parent = path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| cwd.clone());
        dirs.push(fs::canonicalize(&parent).unwrap_or(parent));
    }
    let tier = dirs.iter().map(|dir| tier_for(dir)).max()?;
    tier_refusal(action, tier, project)
}

/// The effective tier for a session rooted at `dir`.
fn tier_for(dir: &Path) -> crate::policy::tier::Tier {
    let data = crate::datadir::data_dir_with_cwd(Some(dir))
        .unwrap_or_else(|_| crate::datadir::unresolved());
    let root = crate::policy::tier::session_root(dir);
    let (policy, _) = crate::policy::load_runtime(
        dir,
        &data,
        &|k| std::env::var(k).ok(),
        crate::sandbox::state(&root),
        false,
    );
    policy.tier()
}

/// The refusal text for an agent's `env <action>` at `tier` on a project env file (`project`)
/// or another env file, if that tier denies it.
fn tier_refusal(action: &str, tier: crate::policy::tier::Tier, project: bool) -> Option<String> {
    use crate::policy::tier::Tier;
    let denied = tier == Tier::Medium || (!project && tier == Tier::High);
    denied.then(|| {
        format!(
            "refusing `env {action}` from a Claude Code session: tier {} denies agent writes to this env file. Run it in your own terminal, or edit the file yourself. `safe-ai-skill env keys` still works.",
            tier.label()
        )
    })
}

/// A failed command. Messages never contain a value or an argument that could be one.
#[derive(Debug)]
struct Failure {
    code: u8,
    message: String,
    show_usage: bool,
}

impl Failure {
    fn usage(message: impl Into<String>) -> Self {
        Failure {
            code: EXIT_USAGE,
            message: message.into(),
            show_usage: true,
        }
    }

    fn error(message: impl Into<String>) -> Self {
        Failure {
            code: EXIT_ERROR,
            message: message.into(),
            show_usage: false,
        }
    }

    fn unmet(message: impl Into<String>) -> Self {
        Failure {
            code: EXIT_USAGE,
            message: message.into(),
            show_usage: false,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Help,
    Keys {
        file: String,
        json: bool,
        require: Vec<String>,
    },
    Set {
        file: String,
        key: String,
        multiline: bool,
        all: bool,
    },
    Unset {
        file: String,
        key: String,
    },
    InitSchema {
        file: String,
    },
}

const BAD_KEY: &str = "invalid key name (keys match [A-Za-z_][A-Za-z0-9_.]*)";

/// Parse the arguments after `env`. Errors never echo an argument: a value pasted into argv
/// by mistake (`env set FILE KEY VALUE`, `KEY=VALUE`, `--value=…`) must not be printed back.
fn parse_args(args: &[String]) -> Result<Command, Failure> {
    let Some((action, rest)) = args.split_first() else {
        return Err(Failure::usage("missing action (keys, set or unset)"));
    };
    let action = match action.as_str() {
        "keys" => "keys",
        "set" => "set",
        "unset" => "unset",
        "init-schema" => "init-schema",
        "help" | "--help" | "-h" => return Ok(Command::Help),
        _ => {
            return Err(Failure::usage(
                "unknown action (expected keys, set, unset or init-schema)",
            ))
        }
    };
    let (mut json, mut multiline, mut all) = (false, false, false);
    let mut require = Vec::new();
    let mut positional = Vec::new();
    let mut iter = rest.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--json" if action == "keys" => json = true,
            "--multiline" if action == "set" => multiline = true,
            "--all" if action == "set" => all = true,
            "--require" if action == "keys" => {
                let list = iter
                    .next()
                    .ok_or_else(|| Failure::usage("--require needs a comma-separated key list"))?;
                require = parse_key_list(list)?;
            }
            other if action == "keys" && other.starts_with("--require=") => {
                require = parse_key_list(&other["--require=".len()..])?;
            }
            other if other.starts_with('-') && other.len() > 1 => {
                return Err(Failure::usage(format!("unknown option for `env {action}`")));
            }
            other => positional.push(other.to_string()),
        }
    }
    let extra = || {
        Failure::usage(
            "unexpected argument (the value is read from stdin, never from the command line)",
        )
    };
    match action {
        "init-schema" => {
            if positional.len() > 1 {
                return Err(extra());
            }
            let file = positional.pop().unwrap_or_else(|| ".env".to_string());
            Ok(Command::InitSchema { file })
        }
        "keys" => {
            if positional.len() > 1 {
                return Err(extra());
            }
            let file = positional.pop().unwrap_or_else(|| ".env".to_string());
            Ok(Command::Keys {
                file,
                json,
                require,
            })
        }
        _ => {
            if positional.len() > 2 {
                return Err(extra());
            }
            let mut positional = positional.into_iter();
            let (Some(file), Some(key)) = (positional.next(), positional.next()) else {
                return Err(Failure::usage(format!("`env {action}` needs FILE and KEY")));
            };
            if !is_valid_key(&key) {
                return Err(Failure::usage(BAD_KEY));
            }
            if action == "set" {
                Ok(Command::Set {
                    file,
                    key,
                    multiline,
                    all,
                })
            } else {
                Ok(Command::Unset { file, key })
            }
        }
    }
}

fn parse_key_list(list: &str) -> Result<Vec<String>, Failure> {
    let keys: Vec<String> = list
        .split(',')
        .map(str::trim)
        .filter(|k| !k.is_empty())
        .map(str::to_string)
        .collect();
    if keys.is_empty() {
        return Err(Failure::usage("--require needs at least one key"));
    }
    if !keys.iter().all(|k| is_valid_key(k)) {
        return Err(Failure::usage(format!("--require: {BAD_KEY}")));
    }
    Ok(keys)
}

/// A file `env` may operate on.
struct Target {
    /// Canonical path (symlinks resolved; for a new file, canonical parent plus name).
    path: PathBuf,
    /// How messages name the file: its basename, set only once it passed the env-class check.
    label: String,
    format: Format,
    /// Permission bits of the existing file; `None` when it does not exist yet.
    mode: Option<u32>,
}

/// Resolve FILE and check it is env-class. A symlink is followed and its target must be
/// env-class too, since that is the file read and written. Until a name has passed the check,
/// messages never name the file: a value pasted where FILE goes must not be printed back.
/// After it, they name only the basename.
fn resolve(file: &str) -> Result<Target, Failure> {
    let raw = expand_tilde(file);
    match fs::symlink_metadata(&raw) {
        Ok(meta) => {
            let link = meta.file_type().is_symlink();
            let path = match fs::canonicalize(&raw) {
                Ok(path) => path,
                Err(_) if link && is_env_class(&raw) => {
                    return Err(Failure::error(format!(
                        "refusing {}: its symlink target does not exist",
                        file_name(&raw)
                    )));
                }
                Err(e) if is_env_class(&raw) => {
                    return Err(Failure::error(format!("{}: {e}", file_name(&raw))));
                }
                Err(_) => return Err(refusal(&raw)),
            };
            if !is_env_class(&path) {
                return Err(if link && is_env_class(&raw) {
                    Failure::error(format!(
                        "refusing {}: its symlink target is not an env-class file",
                        file_name(&raw)
                    ))
                } else {
                    refusal(&path)
                });
            }
            let label = label_of(&raw, &path);
            let meta = fs::metadata(&path).map_err(|e| Failure::error(format!("{label}: {e}")))?;
            if !meta.is_file() {
                return Err(Failure::error(format!(
                    "refusing {label}: not a regular file"
                )));
            }
            Ok(Target {
                label,
                format: format_of(&path),
                mode: Some(mode_of(&meta)),
                path,
            })
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let Some(name) = raw.file_name() else {
                return Err(refusal(&raw));
            };
            let parent = match raw.parent() {
                Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
                _ => PathBuf::from("."),
            };
            let parent = match fs::canonicalize(&parent) {
                Ok(parent) => parent,
                Err(_) if is_env_class(&raw) => {
                    return Err(Failure::error(format!(
                        "{}: no such directory",
                        file_name(&raw)
                    )));
                }
                Err(_) => return Err(refusal(&raw)),
            };
            let path = parent.join(name);
            if !is_env_class(&path) {
                return Err(refusal(&path));
            }
            Ok(Target {
                label: label_of(&raw, &path),
                format: format_of(&path),
                mode: None,
                path,
            })
        }
        Err(e) => Err(Failure::error(format!(
            "refusing: cannot access the file ({e})"
        ))),
    }
}

/// The refusal for a file that is not env-class. It never names the file.
fn refusal(path: &Path) -> Failure {
    if basename(path) == ".env.schema" {
        Failure::error(
            "refusing: .env.schema holds keys and decorators, never values; read or edit it directly (env keys reads it next to the env file)",
        )
    } else if is_template(path) {
        Failure::error(
            "refusing: an env template (.env.example, .env.sample, .env.template, .env.dist) is not secret; read or edit it directly",
        )
    } else {
        Failure::error(
            "refusing: not an env-class file (env accepts .env, .env.*, *.env, .envrc, .dev.vars and ~/.config/solana/cli/config.yml)",
        )
    }
}

/// The final component of `path`, as given.
fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// The basename to print: FILE's own when it is env-class, else its symlink target's (also
/// env-class at this point).
fn label_of(raw: &Path, target: &Path) -> String {
    if is_env_class(raw) {
        file_name(raw)
    } else {
        file_name(target)
    }
}

fn format_of(path: &Path) -> Format {
    if is_solana_cli_config(path) {
        Format::Yaml
    } else {
        Format::Dotenv
    }
}

#[cfg(unix)]
fn mode_of(meta: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o777
}

#[cfg(not(unix))]
fn mode_of(_meta: &fs::Metadata) -> u32 {
    0o600
}

/// The bytes of the env file `target` (at most [`MAX_FILE_BYTES`]).
fn read_bytes(target: &Target) -> Result<Vec<u8>, Failure> {
    let label = &target.label;
    let bytes = read_prefix(&target.path, MAX_FILE_BYTES)
        .map_err(|e| Failure::error(format!("{label}: {e}")))?;
    if bytes.len() > MAX_FILE_BYTES {
        return Err(Failure::error(format!("{label}: larger than 8 MiB")));
    }
    Ok(bytes)
}

/// Up to `max + 1` bytes of the regular file at `path`, so that a longer file shows as one. The
/// open never waits (a FIFO swapped in after a check would block it), and the file it opened is
/// checked.
fn read_prefix(path: &Path, max: usize) -> io::Result<Vec<u8>> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    let mut bytes = Vec::new();
    file.take(max as u64 + 1).read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn read_env(target: &Target) -> Result<EnvFile, Failure> {
    Ok(EnvFile::parse_as(&read_bytes(target)?, target.format))
}

fn not_for_yaml(label: &str) -> Failure {
    Failure::error(format!(
        "refusing {label}: the Solana CLI config is changed with `solana config set`, not `env`"
    ))
}

fn reparse_refusal(label: &str) -> Failure {
    Failure::error(format!(
        "refusing to edit {label}: the change would alter how other lines parse (look for an unterminated quote); file unchanged"
    ))
}

fn changed_refusal(label: &str) -> Failure {
    Failure::error(format!(
        "refusing to edit {label}: the file changed while being edited; nothing written"
    ))
}

fn warn(err: &mut dyn Write, message: &str) {
    let _ = writeln!(err, "safe-ai-skill env: warning: {message}");
}

/// Why a schema is not read: `len` bytes are more than `env keys` and the read gate take.
fn schema_too_large(len: u64) -> String {
    format!("{len} bytes, over the 64 KiB that env keys and the read gate accept")
}

fn keys(file: &str, json: bool, require: &[String], out: &mut dyn Write) -> Result<u8, Failure> {
    let target = resolve(file)?;
    let label = target.label.as_str();
    if target.mode.is_none() {
        let mut message = format!("{label}: no such file");
        if require.is_empty() {
            return Err(Failure::error(message));
        }
        let missing: Vec<(String, Unmet)> = require
            .iter()
            .map(|k| (k.clone(), Unmet::Missing))
            .collect();
        message.push_str(&format!(
            "; required keys not usable: {}",
            render::unmet_text(&missing)
        ));
        return Err(Failure::unmet(message));
    }
    let parsed = read_env(&target)?;
    let unmet = render::unmet(&parsed, require);
    let beside = match target.format {
        Format::Dotenv => schema_beside(&target.path),
        Format::Yaml => Beside::Absent,
    };
    let (schema, ignored) = match &beside {
        Beside::Absent => (None, None),
        Beside::Used(schema) => (Some(schema), None),
        Beside::Ignored(why) => (None, Some(why.as_str())),
    };
    let view = schema.map(|schema| render::SchemaView {
        label: ".env.schema",
        schema,
    });
    let blanks: Vec<(usize, &str)> = match target.format {
        Format::Dotenv => parsed
            .entries()
            .filter(|(_, entry)| blank_after_equals(&parsed.body, entry))
            .map(|(line, entry)| (line, entry.key.as_str()))
            .collect(),
        Format::Yaml => Vec::new(),
    };
    let written = if json {
        let report = (!require.is_empty()).then_some(unmet.as_slice());
        let mut v = render::keys_json_with(label, &parsed, report, view);
        if let Some(why) = ignored {
            v["schema_ignored"] = why.into();
        }
        if !blanks.is_empty() {
            let list = blanks
                .iter()
                .map(|(line, key)| serde_json::json!({ "line": line, "key": key }));
            v["blank_after_equals"] = list.collect();
        }
        writeln!(out, "{v}")
    } else {
        let mut text = render::keys_text_with(label, &parsed, view);
        if let Some(why) = ignored {
            text.push_str(&format!("# .env.schema ignored: {why}\n"));
        }
        if !blanks.is_empty() {
            let list: Vec<String> = blanks.iter().map(|(l, k)| format!("L{l} {k}")).collect();
            text.push_str(&format!(
                "# blank after =: {}; a shell that sources the file reads the key as empty and, \
                 without export, runs what follows as a command (env set rewrites the line)\n",
                list.join(", ")
            ));
        }
        out.write_all(text.as_bytes())
    };
    written.map_err(|e| Failure::error(format!("cannot write output: {e}")))?;
    if unmet.is_empty() {
        return Ok(0);
    }
    Err(Failure::unmet(format!(
        "required keys not usable in {label}: {}",
        render::unmet_text(&unmet)
    )))
}

/// Whether a blank comes between the `=` of `entry` and its value, which a shell then does not
/// read: `K= old` leaves `K` empty and runs `old`. An empty value or a comment after it is fine.
fn blank_after_equals(body: &[u8], entry: &parse::Entry) -> bool {
    let raw = &body[entry.value_span.clone()];
    let rest = raw.trim_ascii_start();
    raw.first().is_some_and(|b| matches!(b, b' ' | b'\t'))
        && !rest.is_empty()
        && !rest.starts_with(b"#")
}

/// The `.env.schema` beside a listed file.
enum Beside {
    Absent,
    Used(schema::Schema),
    /// There, but not read: why, for `env keys` to say.
    Ignored(String),
}

/// The `.env.schema` in the directory of `path`: used when it is a regular file (a link is
/// followed) of at most [`schema::MAX_SCHEMA_BYTES`], the limit the read gate applies too.
fn schema_beside(path: &Path) -> Beside {
    let Some(dir) = path.parent() else {
        return Beside::Absent;
    };
    let schema_path = dir.join(".env.schema");
    match fs::symlink_metadata(&schema_path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Beside::Absent,
        Err(e) => Beside::Ignored(format!("cannot be read ({e})")),
        Ok(_) => match read_schema(&schema_path) {
            Ok(bytes) => Beside::Used(schema::Schema::parse(&bytes)),
            Err(why) => Beside::Ignored(why),
        },
    }
}

/// The bytes of the schema at `path`, or why they are not read. A FIFO is never opened, and a
/// file swapped for one after the check is not waited on.
fn read_schema(path: &Path) -> Result<Vec<u8>, String> {
    let unreadable = |e: io::Error| format!("cannot be read ({e})");
    let not_a_file = || "not a regular file".to_string();
    let meta = fs::metadata(path).map_err(unreadable)?;
    if !meta.is_file() {
        return Err(not_a_file());
    }
    if meta.len() > schema::MAX_SCHEMA_BYTES as u64 {
        return Err(schema_too_large(meta.len()));
    }
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options.open(path).map_err(unreadable)?;
    let meta = file.metadata().map_err(unreadable)?;
    if !meta.is_file() {
        return Err(not_a_file());
    }
    let mut bytes = Vec::new();
    file.take(schema::MAX_SCHEMA_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(unreadable)?;
    if bytes.len() > schema::MAX_SCHEMA_BYTES {
        return Err(schema_too_large(meta.len().max(bytes.len() as u64)));
    }
    Ok(bytes)
}

/// `env init-schema [FILE]`: write `.env.schema` beside FILE from its assigned keys. No value
/// is copied; every key is sensitive by default (`@defaultSensitive=true`, stricter than
/// `varlock init`); an existing schema is never overwritten, and none is written larger than
/// `env keys` and the read gate take ([`schema::MAX_SCHEMA_BYTES`]).
fn init_schema(file: &str, out: &mut dyn Write) -> Result<u8, Failure> {
    let target = resolve(file)?;
    let label = target.label.as_str();
    if target.format == Format::Yaml {
        return Err(Failure::error(format!(
            "refusing {label}: the Solana CLI config is not a dotenv file"
        )));
    }
    if target.mode.is_none() {
        return Err(Failure::error(format!("{label}: no such file")));
    }
    let parsed = read_env(&target)?;
    let mut keys: Vec<&str> = Vec::new();
    for (_, entry) in parsed.entries() {
        if !keys.contains(&entry.key.as_str()) {
            keys.push(&entry.key);
        }
    }
    let mut text = format!(
        "# env-spec schema generated by `safe-ai-skill env init-schema` from {label}.\n\
         # Keys only: no values were copied. Commit this file; keep values in {label} or .env.local.\n\
         # Every key is sensitive by default; mark a non-secret key with `# @public` above it.\n\
         # Format: https://varlock.dev/env-spec/ (varlock is optional; dotenv tools read this file too).\n\
         # @defaultSensitive=true\n\
         # ---\n\n"
    );
    for key in &keys {
        text.push_str(key);
        text.push_str("=\n");
    }
    if text.len() > schema::MAX_SCHEMA_BYTES {
        return Err(Failure::error(format!(
            "not writing .env.schema: it would be {}",
            schema_too_large(text.len() as u64)
        )));
    }
    let dir = target.path.parent().unwrap_or(Path::new("."));
    let dest = dir.join(".env.schema");
    match write::create_new_atomic(&dest, text.as_bytes(), 0o644) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            return Err(Failure::error(
                ".env.schema already exists beside the file; not overwritten (edit it directly)",
            ))
        }
        Err(e) => return Err(Failure::error(format!("cannot write .env.schema: {e}"))),
    }
    let _ = writeln!(
        out,
        "wrote .env.schema ({} keys, no values copied) from {label}",
        keys.len()
    );
    Ok(0)
}

/// Something another process may do to the file at the last moment, just before an edit renames
/// its new bytes into place or creates the file: tests act there.
type Race<'a> = &'a mut dyn FnMut(&Path);

/// An edit that went through: the file as the last attempt found it, that attempt's plan, and
/// the length of what it wrote (`None`: nothing needed writing).
struct Edited<P> {
    target: Target,
    plan: P,
    written: Option<usize>,
}

/// Plan an edit of FILE on its bytes as read and write it, starting over (at most
/// [`EDIT_TRIES`] times) when the file changes before the new bytes are in place. Each attempt
/// resolves FILE again, which must still be the file `first` resolved to (a link pointed
/// elsewhere is refused), and reads it; `plan` returns the new bytes, or `None` when nothing
/// needs writing. An existing file is replaced only if it is still as read
/// ([`replace_if_unchanged`]); a missing one is created only if nothing is there by then.
fn edit<P>(
    file: &str,
    first: &Target,
    mut plan: impl FnMut(&Target, &EnvFile) -> Result<(Option<Vec<u8>>, P), Failure>,
    race: Race<'_>,
) -> Result<Edited<P>, Failure> {
    for _ in 0..EDIT_TRIES {
        let target = resolve(file)?;
        if target.path != first.path {
            return Err(changed_refusal(&first.label));
        }
        let before = match target.mode {
            Some(_) => Some(read_bytes(&target)?),
            None => None,
        };
        let current = EnvFile::parse_as(before.as_deref().unwrap_or_default(), target.format);
        let (bytes, planned) = plan(&target, &current)?;
        let Some(bytes) = bytes else {
            return Ok(Edited {
                target,
                plan: planned,
                written: None,
            });
        };
        let done = match (target.mode, &before) {
            (Some(mode), Some(before)) => {
                replace_if_unchanged(file, &target, before, mode, &bytes, race)
            }
            _ => create_if_absent(&target, &bytes, race),
        };
        match done {
            Ok(true) => {
                return Ok(Edited {
                    target,
                    plan: planned,
                    written: Some(bytes.len()),
                })
            }
            Ok(false) => continue,
            Err(e) => {
                return Err(Failure::error(format!(
                    "cannot write {}: {e}",
                    target.label
                )));
            }
        }
    }
    Err(changed_refusal(&first.label))
}

/// Replace the file of `target` with `bytes` (`mode`) when, with them synced and only the
/// rename left, FILE still resolves to it and it is a regular file of `mode` holding `before`.
/// `Ok(false)`: it changed, and nothing was written.
fn replace_if_unchanged(
    file: &str,
    target: &Target,
    before: &[u8],
    mode: u32,
    bytes: &[u8],
    race: Race<'_>,
) -> io::Result<bool> {
    let mut same = true;
    let result = write::replace_with(&target.path, bytes, mode, &mut |stage| {
        if stage == write::Stage::Synced {
            race(&target.path);
            same = unchanged(file, target, before, mode);
        }
        if same {
            Ok(())
        } else {
            Err(io::ErrorKind::Interrupted.into())
        }
    });
    match result {
        Ok(()) => Ok(true),
        Err(_) if !same => Ok(false),
        Err(e) => Err(e),
    }
}

/// Whether FILE still resolves to `target`, a regular file of `mode` holding `before`.
fn unchanged(file: &str, target: &Target, before: &[u8], mode: u32) -> bool {
    let Ok(meta) = fs::symlink_metadata(&target.path) else {
        return false;
    };
    meta.is_file()
        && mode_of(&meta) == mode
        && resolve(file).is_ok_and(|now| now.path == target.path)
        && read_prefix(&target.path, MAX_FILE_BYTES).is_ok_and(|now| now == before)
}

/// Create the file of `target` holding `bytes`, mode 0600, unless something is there by then.
/// `Ok(false)`: something is.
fn create_if_absent(target: &Target, bytes: &[u8], race: Race<'_>) -> io::Result<bool> {
    race(&target.path);
    match write::create_new_atomic(&target.path, bytes, 0o600) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(false),
        Err(e) => Err(e),
    }
}

/// The warning for an edit that left a file of `len` bytes, when output redaction does not read
/// all of it ([`REDACTED_BYTES`]).
fn redaction_note(err: &mut dyn Write, label: &str, len: usize) {
    if len > REDACTED_BYTES {
        warn(
            err,
            &format!(
                "{label} is {len} bytes, over 1 MiB: output redaction reads only the complete lines in its first 1 MiB, so values after that are not redacted from tool output"
            ),
        );
    }
}

/// What `env set` was asked to do.
struct SetArgs<'a> {
    file: &'a str,
    key: &'a str,
    multiline: bool,
    all: bool,
}

fn set(
    args: SetArgs<'_>,
    stdin: Stdin<'_>,
    out: &mut dyn Write,
    err: &mut dyn Write,
    race: Race<'_>,
) -> Result<u8, Failure> {
    let SetArgs {
        file,
        key,
        multiline,
        all,
    } = args;
    // A shell runs `app.token=…` as a command, the value in its arguments.
    if !is_shell_name(key) {
        return Err(Failure::error(
            "refusing to set a key with `.`: it is no shell variable name, so a shell that \
             sources the file would run the line as a command, with the value in it; use \
             letters, digits and _ (env keys and env unset still take it)",
        ));
    }
    // Before the value is read: a file refused here never takes a typed secret.
    let first = resolve(file)?;
    if first.format == Format::Yaml {
        return Err(not_for_yaml(&first.label));
    }
    if stdin.is_tty {
        let _ = writeln!(
            err,
            "safe-ai-skill env: reading the value of {key} from stdin (end with Ctrl-D)"
        );
    }
    let mut raw = Vec::new();
    stdin
        .reader
        .take((write::MAX_VALUE_BYTES + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|e| Failure::error(format!("cannot read the value from stdin: {e}")))?;
    let value = write::normalize_value(&raw, multiline).map_err(|e| Failure::error(e.message()))?;

    let envrc = basename(&first.path) == ".envrc";
    let edited = edit(
        file,
        &first,
        |target, current| {
            let export = write::export_for_new(current, envrc);
            let plan = write::plan_set(current, key, &value, all, export).map_err(|e| match e {
                write::SetRefusal::Reparse => reparse_refusal(&target.label),
                write::SetRefusal::Readers(why) => Failure::error(format!(
                    "refusing to set {key} in {}: {why}; file unchanged",
                    target.label
                )),
            })?;
            let due = target.mode.is_none() || plan.bytes != current.to_bytes();
            Ok((due.then(|| plan.bytes.clone()), plan))
        },
        race,
    )?;
    let (label, plan) = (edited.target.label.as_str(), &edited.plan);

    if !plan.duplicates.is_empty() && !all {
        let lines: Vec<String> = plan.duplicates.iter().map(|l| format!("L{l}")).collect();
        warn(
            err,
            &format!(
                "{key} is assigned {} times ({}); updated the last one, which dotenv loaders and `source` use (dotenvy keeps the first). Pass --all to update every one.",
                plan.duplicates.len(),
                lines.join(", ")
            ),
        );
    }
    if let Some(warning) = plan.misread_warning(key) {
        warn(err, &warning);
    }
    if let Some(len) = edited.written {
        redaction_note(err, label, len);
    }
    let new_shown = Shown::of(&value);
    if edited.target.mode.is_none() {
        let _ = writeln!(out, "created {label} (mode 0600)");
    }
    for change in &plan.changes {
        let _ = match change {
            Change::Added { line } => writeln!(out, "added {key} L{line} {new_shown}"),
            Change::Updated { line, old } if *old == value => {
                writeln!(out, "requoted {key} L{line} (same value)")
            }
            Change::Updated { line, old } => {
                let old_shown = Shown::of(old);
                if let (Some(a), Some(b)) = (old_shown.host(), new_shown.host()) {
                    if a != b {
                        warn(err, &format!("{key}: URL host changed {a} → {b}"));
                    }
                }
                writeln!(out, "updated {key} L{line} {}", render::change(old, &value))
            }
            Change::Unchanged { line } => writeln!(out, "unchanged {key} L{line}"),
        };
    }
    Ok(0)
}

fn unset(
    file: &str,
    key: &str,
    out: &mut dyn Write,
    err: &mut dyn Write,
    race: Race<'_>,
) -> Result<u8, Failure> {
    let first = resolve(file)?;
    if first.format == Format::Yaml {
        return Err(not_for_yaml(&first.label));
    }
    if first.mode.is_none() {
        return Err(Failure::error(format!("{}: no such file", first.label)));
    }
    let edited = edit(
        file,
        &first,
        |target, current| {
            if target.mode.is_none() {
                return Err(Failure::error(format!("{}: no such file", target.label)));
            }
            let plan = write::plan_unset(current, key).map_err(|e| match e {
                write::SetRefusal::Reparse => reparse_refusal(&target.label),
                write::SetRefusal::Readers(why) => Failure::error(format!(
                    "refusing to unset {key} in {}: {why}; file unchanged",
                    target.label
                )),
            })?;
            Ok(((!plan.removed.is_empty()).then(|| plan.bytes.clone()), plan))
        },
        race,
    )?;
    let label = edited.target.label.as_str();
    if edited.plan.removed.is_empty() {
        let _ = writeln!(out, "{key} not set in {label} (no change)");
        return Ok(0);
    }
    if let Some(len) = edited.written {
        redaction_note(err, label, len);
    }
    let lines: Vec<String> = edited
        .plan
        .removed
        .iter()
        .map(|l| format!("L{l}"))
        .collect();
    let _ = writeln!(out, "removed {key} {}", lines.join(", "));
    Ok(0)
}

/// Where `env set` reads the value.
pub struct Stdin<'a> {
    pub reader: &'a mut dyn Read,
    /// A terminal gets a hint that `set` is waiting for the value.
    pub is_tty: bool,
}

/// Run `env` with the arguments after `env`; returns the exit code.
pub fn run(args: &[String], stdin: Stdin<'_>, out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    run_with(args, stdin, out, err, &mut |_| {})
}

/// [`run`], with `race` called on the file an edit is about to replace or create, just before it
/// does (tests make a concurrent change there).
fn run_with(
    args: &[String],
    stdin: Stdin<'_>,
    out: &mut dyn Write,
    err: &mut dyn Write,
    race: Race<'_>,
) -> u8 {
    let result = parse_args(args).and_then(|command| match command {
        Command::Help => {
            let _ = out.write_all(USAGE.as_bytes());
            Ok(0)
        }
        Command::Keys {
            file,
            json,
            require,
        } => keys(&file, json, &require, out),
        Command::Set {
            file,
            key,
            multiline,
            all,
        } => set(
            SetArgs {
                file: &file,
                key: &key,
                multiline,
                all,
            },
            stdin,
            out,
            err,
            race,
        ),
        Command::Unset { file, key } => unset(&file, &key, out, err, race),
        Command::InitSchema { file } => init_schema(&file, out),
    });
    match result {
        Ok(code) => code,
        Err(failure) => {
            let _ = writeln!(err, "safe-ai-skill env: {}", failure.message);
            if failure.show_usage {
                let _ = err.write_all(USAGE.as_bytes());
            }
            failure.code
        }
    }
}

/// `safe-ai-skill env …` entry point.
pub fn main(args: &[String]) -> ExitCode {
    if let Some(refusal) = agent_write_refusal(args) {
        let _ = writeln!(io::stderr().lock(), "safe-ai-skill env: {refusal}");
        return ExitCode::from(EXIT_ERROR);
    }
    let stdin = io::stdin();
    let is_tty = stdin.is_terminal();
    let stdin = Stdin {
        reader: &mut stdin.lock(),
        is_tty,
    };
    let code = run(
        args,
        stdin,
        &mut io::stdout().lock(),
        &mut io::stderr().lock(),
    );
    ExitCode::from(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_writes_follow_the_env_write_tier_rule() {
        use crate::policy::tier::Tier;
        for action in ["set", "unset"] {
            for project in [true, false] {
                assert!(tier_refusal(action, Tier::Off, project).is_none());
                assert!(tier_refusal(action, Tier::Relaxed, project).is_none());
                let why = tier_refusal(action, Tier::Medium, project).unwrap();
                assert!(why.contains("tier medium") && why.contains(action), "{why}");
            }
            assert!(tier_refusal(action, Tier::High, true).is_none());
            assert!(tier_refusal(action, Tier::High, false).is_some());
        }
        assert!(agent_write_refusal(&["keys".to_string()]).is_none());
        assert!(agent_write_refusal(&[]).is_none());
    }

    #[test]
    fn any_claude_code_marker_counts() {
        use std::ffi::OsString;
        let vars = |list: &[(&str, &str)]| {
            list.iter()
                .map(|(k, v)| (OsString::from(k), OsString::from(v)))
                .collect::<Vec<_>>()
                .into_iter()
        };
        for k in [
            "CLAUDECODE",
            "CLAUDE_PROJECT_DIR",
            "CLAUDE_PLUGIN_ROOT",
            "CLAUDE_CODE_ENTRYPOINT",
        ] {
            assert!(in_claude_code(vars(&[(k, "1")])), "{k}");
            assert!(!in_claude_code(vars(&[(k, "")])), "{k} empty");
        }
        assert!(!in_claude_code(vars(&[
            ("CLAUDE_CONFIG_DIR", "/x"),
            ("HOME", "/h")
        ])));
    }

    #[test]
    fn env_class_names() {
        for p in [
            ".env",
            "/a/b/.env",
            ".ENV",
            ".Env.Local",
            "prod.env",
            "PROD.ENV",
            ".envrc",
            ".dev.vars",
            ".env.production.local",
            ".env.example.local",
            "C:\\proj\\.env",
            "C:\\proj\\.env::$DATA",
            ".env.",
            "dir/sub/.envrc",
        ] {
            assert!(is_env_class(Path::new(p)), "{p}");
        }
        for p in [
            ".env.example",
            ".ENV.SAMPLE",
            ".env.template",
            ".env.dist",
            "env",
            ".envx",
            "environment",
            "notes.txt",
            "id.json",
            "wallet-keypair.json",
            ".env/x",
        ] {
            assert!(!is_env_class(Path::new(p)), "{p}");
        }
    }

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parse_args_accepts_the_three_forms() {
        assert_eq!(
            parse_args(&args(&["keys"])).unwrap(),
            Command::Keys {
                file: ".env".into(),
                json: false,
                require: vec![]
            }
        );
        assert_eq!(
            parse_args(&args(&["keys", "a.env", "--json", "--require=A, B"])).unwrap(),
            Command::Keys {
                file: "a.env".into(),
                json: true,
                require: vec!["A".into(), "B".into()]
            }
        );
        assert_eq!(
            parse_args(&args(&["set", "--all", "a.env", "K", "--multiline"])).unwrap(),
            Command::Set {
                file: "a.env".into(),
                key: "K".into(),
                multiline: true,
                all: true
            }
        );
        assert_eq!(
            parse_args(&args(&["unset", "a.env", "K"])).unwrap(),
            Command::Unset {
                file: "a.env".into(),
                key: "K".into()
            }
        );
    }

    fn scratch(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "safe-ai-skill-env-race-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// `env <args>` in process with `stdin`, `race` acting on the file just before an edit replaces
    /// or creates it: (exit code, stdout, stderr).
    fn edit_racing(
        args: &[&str],
        stdin: &[u8],
        race: &mut dyn FnMut(&Path),
    ) -> (u8, String, String) {
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let mut reader = stdin;
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let stdin = Stdin {
            reader: &mut reader,
            is_tty: false,
        };
        let code = run_with(&args, stdin, &mut out, &mut err, race);
        (
            code,
            String::from_utf8_lossy(&out).into_owned(),
            String::from_utf8_lossy(&err).into_owned(),
        )
    }

    fn temp_files(dir: &Path) -> Vec<String> {
        fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".tmp"))
            .collect()
    }

    fn text(path: &Path) -> String {
        fs::read_to_string(path).unwrap()
    }

    /// A `race` that runs `act` the first time only.
    fn once(mut act: impl FnMut(&Path)) -> impl FnMut(&Path) {
        let mut first = true;
        move |path| {
            if std::mem::take(&mut first) {
                act(path);
            }
        }
    }

    #[test]
    fn an_edit_made_at_the_last_moment_is_kept_by_set_and_unset() {
        let dir = scratch("last-edit");
        let file = dir.join(".env");
        let arg = file.to_string_lossy().into_owned();
        fs::write(&file, "A=1\n").unwrap();
        let mut race = once(|path| fs::write(path, "A=1\nB=2\n").unwrap());
        let (code, _, err) = edit_racing(&["set", &arg, "C"], b"v", &mut race);
        assert_eq!(code, 0, "{err}");
        assert_eq!(text(&file), "A=1\nB=2\nC=v\n");

        let mut race = once(|path| fs::write(path, "A=1\nB=2\nC=v\nD=4\n").unwrap());
        let (code, out, err) = edit_racing(&["unset", &arg, "A"], b"", &mut race);
        assert_eq!(code, 0, "{err}");
        assert_eq!(out, "removed A L1\n");
        assert_eq!(text(&file), "B=2\nC=v\nD=4\n");
        assert!(temp_files(&dir).is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_file_made_at_the_last_moment_is_kept() {
        let dir = scratch("last-create");
        let file = dir.join(".env");
        let arg = file.to_string_lossy().into_owned();
        let mut race = once(|path| fs::write(path, "B=1\n").unwrap());
        let (code, out, err) = edit_racing(&["set", &arg, "A"], b"v", &mut race);
        assert_eq!(code, 0, "{err}");
        assert_eq!(text(&file), "B=1\nA=v\n");
        assert!(!out.contains("created"), "{out}");
        assert!(temp_files(&dir).is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_mode_tightened_at_the_last_moment_is_kept() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        let chmod = |path: &Path, mode: u32| {
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap()
        };
        let dir = scratch("last-mode");
        let file = dir.join(".env");
        let arg = file.to_string_lossy().into_owned();
        fs::write(&file, "A=1\n").unwrap();
        chmod(&file, 0o644);
        let mut race = once(|path| chmod(path, 0o600));
        let (code, _, err) = edit_racing(&["set", &arg, "B"], b"v", &mut race);
        assert_eq!(code, 0, "{err}");
        assert_eq!(
            (text(&file), mode(&file)),
            ("A=1\nB=v\n".to_string(), 0o600)
        );

        chmod(&file, 0o644);
        let mut race = once(|path| chmod(path, 0o640));
        let (code, _, err) = edit_racing(&["unset", &arg, "A"], b"", &mut race);
        assert_eq!(code, 0, "{err}");
        assert_eq!((text(&file), mode(&file)), ("B=v\n".to_string(), 0o640));
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_file_turned_into_a_link_at_the_last_moment_is_refused() {
        let dir = scratch("last-link");
        let (file, other) = (dir.join(".env"), dir.join("other.env"));
        let arg = file.to_string_lossy().into_owned();
        for args in [["set", arg.as_str(), "K"], ["unset", arg.as_str(), "A"]] {
            fs::write(&file, "A=1\n").unwrap();
            fs::write(&other, "O=1\n").unwrap();
            let mut race = once(|path| {
                fs::remove_file(path).unwrap();
                std::os::unix::fs::symlink("other.env", path).unwrap();
            });
            let (code, out, err) = edit_racing(&args, b"v", &mut race);
            assert_eq!(code, 1, "{args:?}: {out}{err}");
            assert!(err.contains("changed while being edited"), "{err}");
            assert_eq!(text(&other), "O=1\n", "{args:?}");
            assert!(temp_files(&dir).is_empty(), "{args:?}");
            fs::remove_file(&file).unwrap();
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_file_that_keeps_changing_is_refused_with_nothing_written() {
        let dir = scratch("last-busy");
        let file = dir.join(".env");
        let arg = file.to_string_lossy().into_owned();
        for args in [["set", arg.as_str(), "K"], ["unset", arg.as_str(), "A"]] {
            fs::write(&file, "A=1\n").unwrap();
            let mut calls = 0;
            let mut race = |path: &Path| {
                calls += 1;
                let mut bytes = fs::read(path).unwrap();
                bytes.extend_from_slice(format!("X{calls}=1\n").as_bytes());
                fs::write(path, bytes).unwrap();
            };
            let (code, out, err) = edit_racing(&args, b"v", &mut race);
            assert_eq!(code, 1, "{args:?}: {out}{err}");
            assert!(
                err.contains("the file changed while being edited; nothing written"),
                "{err}"
            );
            assert_eq!(calls, 8, "{args:?}: one try per attempt");
            let after = text(&file);
            assert!(
                after.starts_with("A=1\nX1=1\n") && after.ends_with("X8=1\n"),
                "{after}"
            );
            assert!(!after.contains("K="), "{after}");
            assert!(temp_files(&dir).is_empty(), "{args:?}");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    /// A FIFO swapped in after the regular-file check is not waited on: the open does not
    /// block, and the handle it gives is checked.
    #[cfg(unix)]
    #[test]
    fn a_fifo_is_read_without_waiting_for_a_writer() {
        use std::os::unix::fs::OpenOptionsExt;
        let dir = scratch("fifo");
        let fifo = dir.join(".env");
        let spelled = std::ffi::CString::new(fifo.to_string_lossy().as_bytes()).unwrap();
        // SAFETY: `spelled` is a NUL-terminated path that outlives the call.
        assert_eq!(unsafe { libc::mkfifo(spelled.as_ptr(), 0o600) }, 0);
        let (send, receive) = std::sync::mpsc::channel();
        let reader = fifo.clone();
        std::thread::spawn(move || {
            let _ = send.send(read_prefix(&reader, 16).map(|bytes| bytes.len()));
        });
        let got = receive.recv_timeout(std::time::Duration::from_secs(5));
        if got.is_err() {
            // Let the blocked reader go before failing.
            let _ = fs::OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(&fifo);
        }
        let _ = fs::remove_dir_all(&dir);
        assert!(matches!(got, Ok(Err(_))), "{got:?}");
    }

    #[test]
    fn parse_args_errors_never_echo_arguments() {
        let secret = "sk_\x6cive_51Hx9QbF2eZvKYlo";
        let cases = [
            args(&[secret]),
            args(&["set", ".env", "K", secret]),
            args(&["set", ".env", &format!("K={secret}")]),
            args(&["set", ".env", "K", &format!("--value={secret}")]),
            args(&["keys", "--require", &format!("A,{secret}-x")]),
        ];
        for case in cases {
            let failure = parse_args(&case).unwrap_err();
            assert_eq!(failure.code, EXIT_USAGE);
            assert!(!failure.message.contains(secret), "{}", failure.message);
        }
    }
}

#[cfg(test)]
pub(crate) mod testgen {
    //! Deterministic generators for the env property tests (seeded LCG; no extra crates).

    /// Knuth MMIX linear congruential generator.
    pub struct Lcg(u64);

    impl Lcg {
        pub fn new(seed: u64) -> Self {
            Lcg(seed ^ 0x9e37_79b9_7f4a_7c15)
        }

        pub fn next_u32(&mut self) -> u32 {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (self.0 >> 33) as u32
        }

        /// Uniform in `0..n` (`n > 0`).
        pub fn below(&mut self, n: usize) -> usize {
            self.next_u32() as usize % n
        }

        /// True with probability `1 / n`.
        pub fn one_in(&mut self, n: usize) -> bool {
            self.below(n) == 0
        }

        pub fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
            &items[self.below(items.len())]
        }
    }

    /// Characters a value may contain (no NUL, no CR); `\n` only for multiline values.
    const VALUE_CHARS: &[&str] = &[
        "a", "Z", "q", "0", "7", "_", "-", ".", "/", ":", "@", "%", "+", ",", "=", "?", "&", "~",
        "$", "#", "'", "\"", "\\", "`", " ", "\t", "!", "*", "(", ")", "{", "}", ";", "|", "<",
        ">", "é", "✓",
    ];

    /// A random value; `multiline` allows line breaks.
    pub fn value(rng: &mut Lcg, multiline: bool) -> Vec<u8> {
        let len = rng.below(24);
        let mut out = Vec::new();
        for _ in 0..len {
            if multiline && rng.one_in(8) {
                out.push(b'\n');
            } else {
                out.extend_from_slice(rng.pick(VALUE_CHARS).as_bytes());
            }
        }
        out
    }

    /// A random high-entropy secret (never one of the verbatim words, never a URL).
    pub fn secret(rng: &mut Lcg) -> Vec<u8> {
        const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789_-+/";
        let len = 8 + rng.below(40);
        (0..len).map(|_| *rng.pick(ALPHABET)).collect()
    }

    pub const KEYS: &[&str] = &["A", "B_2", "HELIUS_API_KEY", "x.y", "_K", "DATABASE_URL"];

    /// A generated file and the assignments a correct parser must find in it.
    pub struct GenFile {
        pub bytes: Vec<u8>,
        /// `(key, value, export)` in file order.
        pub entries: Vec<(String, Vec<u8>, bool)>,
        pub commented: Vec<String>,
        /// No stray quotes: every edit must succeed.
        pub clean: bool,
    }

    const BARE_CHARS: &[u8] = b"aZq07_-./:@%+,=?&~$!*\"'\\#";
    const CLEAN_JUNK: &[&str] = &[
        "use nix",
        "source_up",
        "if true; then",
        "fi",
        "KEY",
        "1BAD=x",
        "MY-KEY=x",
        "=x",
        "",
        "   ",
        "# a comment",
        "#",
        "  # indented comment",
    ];
    const DIRTY_JUNK: &[&str] = &[
        "A=\"unterminated",
        "B='open",
        "\"stray",
        "C=\"x\" junk",
        "'",
        "D=\"a\\",
    ];

    /// Encode `value` as a bare dotenv value, or `None` if it can't be one.
    fn bare(value: &[u8]) -> Option<Vec<u8>> {
        let ok = value.iter().all(|b| BARE_CHARS.contains(b))
            && !matches!(value.first(), Some(b'\'' | b'"' | b'#'));
        ok.then(|| value.to_vec())
    }

    /// One `[indent][export ]KEY<sep>value[trailer]` line (without EOL) and its decoded value.
    fn entry_line(rng: &mut Lcg, eol: &[u8], key: &str, export: bool) -> (Vec<u8>, Vec<u8>) {
        let mut line = Vec::new();
        line.extend_from_slice(rng.pick(&["", " ", "\t"]).as_bytes());
        if export {
            line.extend_from_slice(rng.pick(&["export ", "export\t", "export  "]).as_bytes());
        }
        line.extend_from_slice(key.as_bytes());
        line.extend_from_slice(rng.pick(&["=", " = ", "= ", " ="]).as_bytes());
        let style = rng.below(3);
        let mut decoded = Vec::new();
        match style {
            0 => {
                // bare: no whitespace, never starts with a quote; `#` only right after a non-blank
                let len = rng.below(16);
                let raw: Vec<u8> = (0..len).map(|_| *rng.pick(BARE_CHARS)).collect();
                let raw = bare(&raw).unwrap_or_default();
                line.extend_from_slice(&raw);
                decoded = raw;
                if rng.one_in(3) {
                    line.extend_from_slice(rng.pick(&[" # note", "\t#x", "   "]).as_bytes());
                }
                return (line, decoded);
            }
            1 => {
                let value: Vec<u8> = value(rng, true)
                    .into_iter()
                    .filter(|&b| b != b'\'')
                    .collect();
                line.push(b'\'');
                for &b in &value {
                    if b == b'\n' {
                        line.extend_from_slice(eol);
                    } else {
                        line.push(b);
                    }
                }
                line.push(b'\'');
                decoded = value;
            }
            _ => {
                let value = value(rng, true);
                line.push(b'"');
                for &b in &value {
                    match b {
                        b'\\' => line.extend_from_slice(b"\\\\"),
                        b'"' => line.extend_from_slice(b"\\\""),
                        b'$' | b'`' if rng.one_in(2) => line.extend_from_slice(&[b'\\', b]),
                        b'\n' => line.extend_from_slice(eol),
                        _ => line.push(b),
                    }
                    decoded.push(b);
                    if rng.one_in(12) {
                        // A literal backslash pair: kept as written.
                        let c = *rng.pick(b"ntq0 ");
                        line.extend_from_slice(&[b'\\', c]);
                        decoded.extend_from_slice(&[b'\\', c]);
                    }
                }
                line.push(b'"');
            }
        }
        if rng.one_in(3) {
            line.extend_from_slice(rng.pick(&["  # note", " #x", "\t", " "]).as_bytes());
        }
        (line, decoded)
    }

    /// A random dotenv file built from grammar fragments. `allow_dirty` mixes in stray quotes.
    pub fn file(rng: &mut Lcg, allow_dirty: bool) -> GenFile {
        let crlf = rng.one_in(3);
        let mut out = Vec::new();
        if rng.one_in(5) {
            out.extend_from_slice(b"\xef\xbb\xbf");
        }
        let mut entries = Vec::new();
        let mut commented = Vec::new();
        let mut clean = true;
        let lines = rng.below(10);
        for _ in 0..lines {
            let eol: &[u8] = if crlf != rng.one_in(9) {
                b"\r\n"
            } else {
                b"\n"
            };
            match rng.below(10) {
                0..=5 => {
                    let key = *rng.pick(KEYS);
                    let export = rng.one_in(4);
                    let (line, value) = entry_line(rng, eol, key, export);
                    out.extend_from_slice(&line);
                    entries.push((key.to_string(), value, export));
                }
                6 => {
                    let key = *rng.pick(KEYS);
                    let line = rng.pick(&["#{k}=old", "# export {k}=x", "#  {k} = y"]);
                    out.extend_from_slice(line.replace("{k}", key).as_bytes());
                    commented.push(key.to_string());
                }
                7 if allow_dirty && rng.one_in(2) => {
                    out.extend_from_slice(rng.pick(DIRTY_JUNK).as_bytes());
                    clean = false;
                }
                _ => out.extend_from_slice(rng.pick(CLEAN_JUNK).as_bytes()),
            }
            out.extend_from_slice(eol);
        }
        if rng.one_in(3) {
            // No trailing newline.
            if out.ends_with(b"\r\n") {
                out.truncate(out.len() - 2);
            } else if out.ends_with(b"\n") {
                out.truncate(out.len() - 1);
            }
        }
        if !clean {
            // Stray quotes can capture later lines: only the bytes are meaningful.
            entries.clear();
            commented.clear();
        }
        GenFile {
            bytes: out,
            entries,
            commented,
            clean,
        }
    }

    /// Arbitrary bytes biased towards the grammar's special characters.
    pub fn bytes(rng: &mut Lcg) -> Vec<u8> {
        const SPECIAL: &[u8] = b"=\"'\\#\r\n \texport_AZ\x00\xef\xbb\xbf\xff$`";
        let len = rng.below(64);
        (0..len)
            .map(|_| {
                if rng.one_in(4) {
                    rng.next_u32() as u8
                } else {
                    *rng.pick(SPECIAL)
                }
            })
            .collect()
    }
}

//! Secret path classification, shared by the read gate, the Bash secrets
//! gate, MCP path arguments and `safe-ai-skill env`.
//!
//! [`classify`] is pure string work (it reads `$HOME`/`$XDG_CONFIG_HOME`/`$CLAUDE_CONFIG_DIR`,
//! expanding a literal `$CLAUDE_CONFIG_DIR` in the path from the hook's environment) so the
//! Bash gate can call it on every command. [`sniff`] is the bounded content check the read gate
//! adds for files whose name alone does not decide.
//!
//! Matching is case-insensitive (`.ENV` opens `.env` on macOS and Windows), works on `/`
//! separators and on `\` ones where they separate (Windows, or a drive or UNC prefix:
//! [`separators`]), drops an NTFS `:stream` suffix and trailing dots/spaces from each component,
//! and folds `.`/`..` lexically. Callers that can touch the filesystem also classify the resolved
//! (symlink-free) path and keep the stricter verdict.

use std::cell::RefCell;
use std::io::Read;
use std::path::Path;

/// Keypair sniff bound: a keypair file is a few hundred bytes, so anything larger is not one.
pub const SNIFF_BYTES: usize = 4 * 1024;

/// Private-key header scan bound for `*.pem`/`*.key` (a CA bundle can hold a key after many
/// certificates). A larger file of that name cannot be shown clean and is denied.
pub const PEM_SCAN_BYTES: usize = 1024 * 1024;

/// `.env.*` templates: no values, readable when the policy allow-list keeps them.
pub const TEMPLATES: &[&str] = &[".env.example", ".env.sample", ".env.template", ".env.dist"];

/// What a path name says about its content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// Never readable, by any profile, grant or allow glob. Carries a short description.
    HardDeny(&'static str),
    /// Name alone does not decide: [`sniff`] it (and deny when it cannot be read).
    Suspect(Suspect),
    /// Env class: raw reads by the env-read tier rule (`gates::envread`), served by `env`.
    Env,
    /// A varlock `.env.schema`: readable when allow-listed, after the content guard.
    Schema,
    /// `.env.example|.sample|.template|.dist`: readable when allow-listed.
    Template,
    /// Nothing special by name.
    Plain,
}

/// A name that may hold key material.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Suspect {
    /// `id.json`: the Solana CLI keypair name, but also a common data file name.
    IdJson,
    /// `*.pem` / `*.key`: certificates are fine, private keys are not.
    PemKey,
}

impl Class {
    /// Whether this class is never readable.
    pub fn is_hard(self) -> bool {
        matches!(self, Class::HardDeny(_))
    }

    /// The env-class family (env files proper, schemas and templates) that the allow-list
    /// decides on.
    pub fn is_env_family(self) -> bool {
        matches!(self, Class::Env | Class::Schema | Class::Template)
    }
}

/// Classify `path` against `$HOME` (and `$XDG_CONFIG_HOME` for the varlock key store).
pub fn classify(path: &str) -> Class {
    classify_with_homes(path, &homes())
}

/// Classify `path`, treating each of `homes` as the home directory (callers pass the
/// canonical home too, since resolved paths go through symlinked homes).
pub fn classify_with_homes(path: &str, homes: &[String]) -> Class {
    let full = normalize(
        &expand_config_dir_var(path),
        homes.first().map(String::as_str),
    );
    match classify_in_command(path, homes) {
        hard @ Class::HardDeny(_) => hard,
        _ if crate::gates::history::is_history(&full, homes) => {
            Class::HardDeny(crate::gates::history::CLASS)
        }
        class => class,
    }
}

/// [`classify_with_homes`] for a path in a Bash command, where shell history is the history gate's: it
/// knows which home and directory the line is in ([`crate::gates::history::decide_bash`]).
pub fn classify_in_command(path: &str, homes: &[String]) -> Class {
    let expanded = expand_config_dir_var(path);
    let full = normalize(&expanded, homes.first().map(String::as_str));
    if crate::gates::credpaths::is_credential(Path::new(&full)) {
        return Class::HardDeny("credential store");
    }
    // Claude Code transcripts record hook `systemMessage`s, which carry safe-ai-skill's
    // confirmation codes: the agent must not read them back.
    if place_in(&full, &expanded) == Projects::Transcripts && !readable_in_code(&expanded, homes) {
        return Class::HardDeny("Claude Code transcripts");
    }
    if let Some(class) = tree_class(&full) {
        return class;
    }
    let base = full.rsplit('/').next().unwrap_or_default();
    classify_name(base)
}

/// Key stores and password databases, by name: KeePass (`.kdbx`), PuTTY keys (`.ppk`), PKCS#12
/// (`.p12`, `.pfx`) and Java key stores (`.jks`, `.keystore`). A PKCS#12 file that holds only a
/// certificate can't be told apart by name, and counts as one with a key. Hook reads only: the
/// sandbox leaves them open, since signing builds (`gradlew`, `fastlane`, `xcodebuild`, `keytool`)
/// read them there.
const KEY_STORES: &[&str] = &[".kdbx", ".ppk", ".p12", ".pfx", ".jks", ".keystore"];

/// What a [`KEY_STORES`] name is called in a deny.
pub(crate) const KEY_STORE: &str = "key store or password database";

/// Classify a bare (already normalised, lowercased) file name.
fn classify_name(base: &str) -> Class {
    if base.ends_with("-keypair.json") {
        return Class::HardDeny("Solana keypair");
    }
    if KEY_STORES.iter().any(|ext| base.ends_with(ext)) {
        return Class::HardDeny(KEY_STORE);
    }
    if crate::gates::envread::is_dotenv_keys_name(base) {
        return Class::HardDeny("dotenvx private keys");
    }
    if base == ".env.schema" {
        return Class::Schema;
    }
    if TEMPLATES.contains(&base) {
        return Class::Template;
    }
    let env = matches!(
        base,
        ".env" | ".envrc" | ".dev.vars" | ".varlock-frozen-env"
    ) || base.starts_with(".env.")
        || base.starts_with(".dev.vars.")
        || base.ends_with(".env");
    if env {
        return Class::Env;
    }
    if base == "id.json" {
        return Class::Suspect(Suspect::IdJson);
    }
    if base.ends_with(".pem") || base.ends_with(".key") {
        return Class::Suspect(Suspect::PemKey);
    }
    Class::Plain
}

/// Whether the file name `name` may classify as [`Class::Env`] ([`classify`]): false only for a
/// name that cannot, so a walk that looks for env files may skip the rest
/// ([`crate::env::values::load`]). See [`env_name_clauses`].
pub(crate) fn may_be_env_name(name: &str) -> bool {
    env_name_clauses(name).contains(&true)
}

/// The ways a file name may classify as [`Class::Env`], one test each ([`may_be_env_name`]):
/// normalised as [`classify`] does it, it holds `env` or `.dev.vars` (every env name
/// [`classify_name`] knows does); or normalising may make another path of it, through a `\`
/// ([`separators`]), a `$` ([`expand_config_dir_var`]) or a leading `~` (the home folder).
fn env_name_clauses(name: &str) -> [bool; 5] {
    let base = normalize(name, None);
    [
        base.contains("env"),
        base.contains(".dev.vars"),
        name.contains('\\'),
        name.contains('$'),
        name.starts_with('~'),
    ]
}

/// Hard-deny trees, matched as a component sequence anywhere in the path (another user's
/// home is as secret as ours). Claude Code's projects tree is [`Projects`].
const HARD_TREES: &[&str] = &[
    ".config/solana",
    ".ssh",
    ".superstack",
    ".config/varlock",
    ".varlock",
];

/// Where a path stands in a Claude Code projects tree: `.claude/projects` anywhere, or
/// `$CLAUDE_CONFIG_DIR/projects`. Ordered from the least to the most protected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Projects {
    /// Outside every projects tree.
    Outside,
    /// A project's auto-memory ([`memory_rest`]): the `memory` directory or a path below it.
    Memory,
    /// A session's saved tool output ([`tool_output_rest`]): the `tool-results` directory or a
    /// path below it.
    ToolOutput,
    /// The transcripts of the session's own project, while the gates may read them
    /// ([`use_project_transcripts`]), and the folders they are in.
    OwnTranscripts,
    /// Anywhere else in the tree: the transcripts, and every other file Claude Code keeps
    /// there.
    Transcripts,
}

impl Projects {
    /// Whether this is a part of a projects tree the agent may read.
    pub fn is_readable_part(self) -> bool {
        self > Projects::Outside && self < Projects::Transcripts
    }
}

thread_local! {
    /// The folder of the projects directory whose transcripts this thread's gates may read.
    static OWN_PROJECT: RefCell<Option<String>> = const { RefCell::new(None) };
}

/// Lets this thread's gates read the transcripts of the project whose session writes `transcript`: after
/// a compaction Claude Code points the model to the session's own, and memory plugins look up what was
/// said in earlier ones. A path that is no transcript opens nothing. A transcript records the
/// confirmation codes only the user is shown, so the caller leaves them closed while one counts.
pub fn use_project_transcripts(transcript: &str) {
    let full = normalize(transcript, None);
    let folder = full
        .rsplit_once("/projects/")
        .and_then(|(_, rest)| rest.split_once('/'))
        .filter(|(folder, file)| {
            !folder.is_empty() && file.strip_suffix(".jsonl").is_some_and(is_uuid)
        });
    OWN_PROJECT.set(folder.map(|(folder, _)| folder.to_string()));
}

/// `judge` with every transcript closed, the project's own too: for what would change the file.
pub fn with_transcripts_closed<T>(judge: impl FnOnce() -> T) -> T {
    let own = OWN_PROJECT.take();
    let judged = judge();
    OWN_PROJECT.set(own);
    judged
}

/// [`Projects`] of `path` (`~` and `$CLAUDE_CONFIG_DIR` expanded as [`classify_with_homes`]
/// does).
pub fn projects_place(path: &str, homes: &[String]) -> Projects {
    let expanded = expand_config_dir_var(path);
    let full = normalize(&expanded, homes.first().map(String::as_str));
    place_in(&full, &expanded)
}

/// [`Projects`] of `full` (normalised) that `typed` spells. A `..` step in `typed` keeps the
/// tree's deny, even where it folds back into the tool output.
fn place_in(full: &str, typed: &str) -> Projects {
    match place_of(full) {
        place if place.is_readable_part() && steps_up(typed) => Projects::Transcripts,
        place => place,
    }
}

/// Whether `text` is one substitution, with nothing beside it, whose code names only parts of a projects
/// tree the agent may read (`"$(ls -t ~/.claude/projects/-p/*.jsonl | head -1)"`): each word of the code
/// is a path, not all of it. A `..` in it may lead out of such a part.
fn readable_in_code(text: &str, homes: &[String]) -> bool {
    let code = text.starts_with("$(") || text.starts_with('`');
    if !code || expansion_at(text) != Some(text) || steps_up(text) {
        return false;
    }
    let ends = |c: char| c.is_whitespace() || "|&;<>()`\"'".contains(c);
    let home = homes.first().map(String::as_str);
    text.split(ends).all(|word| {
        word.is_empty() || place_in(&normalize(word, home), word) != Projects::Transcripts
    })
}

/// Whether `typed` has a `..` component (or a longer run of dots only).
fn steps_up(typed: &str) -> bool {
    typed
        .split(['/', '\\'])
        .any(|c| c.len() > 1 && c.bytes().all(|b| b == b'.'))
}

/// [`Projects`] of the normalised `full`: judged after every projects directory in it (one may
/// sit inside another), the strictest answer wins.
fn place_of(full: &str) -> Projects {
    let rooted = if full.starts_with('/') {
        full.to_string()
    } else {
        format!("/{full}")
    };
    let mut rests: Vec<&str> = tree_rests(&rooted, ".claude/projects");
    let config_dirs = config_dirs();
    for dir in config_dirs.iter().map(|c| format!("{c}/projects")) {
        if full == dir {
            rests.push("");
        } else if let Some(rest) = full.strip_prefix(&format!("{dir}/")) {
            rests.push(rest);
        }
    }
    rests
        .iter()
        .map(|rest| rest_place(rest))
        .max()
        .unwrap_or(Projects::Outside)
}

/// [`Projects`] of `rest`, the part of a path after a projects directory.
fn rest_place(rest: &str) -> Projects {
    if tool_output_rest(rest) {
        Projects::ToolOutput
    } else if memory_rest(rest) {
        Projects::Memory
    } else if OWN_PROJECT
        .with_borrow(|own| own.as_deref().is_some_and(|p| transcript_rest(rest, p)))
    {
        Projects::OwnTranscripts
    } else {
        Projects::Transcripts
    }
}

/// Whether `rest`, the part of a path after a projects directory, is a transcript (`*.jsonl`) or a file about
/// one (`agent-….meta.json`) in the folder `project`, or that folder or one below it. Saved tool output and the memory have rules of
/// their own, and a component that starts with a dot could name `..` (`.?` does in some shells).
fn transcript_rest(rest: &str, project: &str) -> bool {
    let mut parts = rest.split('/');
    if parts.next() != Some(project) {
        return false;
    }
    let below: Vec<&str> = parts.collect();
    let other =
        |c: &&str| c.is_empty() || c.starts_with('.') || ["tool-results", "memory"].contains(c);
    !below.iter().any(other)
        && below.last().is_none_or(|last| {
            !last.contains('.') || last.ends_with(".jsonl") || last.ends_with(".json")
        })
}

/// Whether `rest`, the part of a path after a projects directory, is a project's auto-memory:
/// `<slug>/memory`, or a path or pattern below it. Those files are written through the agent's own
/// tools, and Claude Code saves no hook output there.
fn memory_rest(rest: &str) -> bool {
    let parts: Vec<&str> = rest.split('/').collect();
    let [slug, dir, below @ ..] = parts.as_slice() else {
        return false;
    };
    *dir == "memory"
        && is_plain_name(slug)
        && below.iter().all(|c| is_plain_name(c) || is_pattern(c))
}

/// Whether a path component is a name, not a pattern.
fn is_plain_name(component: &str) -> bool {
    !component.is_empty() && !component.contains(['*', '?', '['])
}

/// Whether a path component is a pattern for names in its folder. One that starts with a dot could
/// match `..` (`.?` does in some shells).
fn is_pattern(component: &str) -> bool {
    component.contains(['*', '?', '[']) && !component.starts_with('.')
}

/// Whether `rest`, the part of a path after a projects directory, is a session's saved tool
/// output: the directory `<slug>/<session uuid>/tool-results`, or a file directly in it named as
/// Claude Code names what it saves there for the model ([`is_tool_output_name`]), or a pattern, whose
/// matches are judged one by one. It also saves
/// a hook `systemMessage` over 10,000 characters there, which is for the user alone, so any
/// other name stays out, as does a nested path and a slug with a glob character (it could name
/// one of those).
fn tool_output_rest(rest: &str) -> bool {
    let parts: Vec<&str> = rest.split('/').collect();
    let (slug, session, dir, file) = match parts.as_slice() {
        [slug, session, dir] => (slug, session, dir, None),
        [slug, session, dir, file] => (slug, session, dir, Some(file)),
        _ => return false,
    };
    !slug.is_empty()
        && !slug.contains(['*', '?', '['])
        && is_uuid(session)
        && *dir == "tool-results"
        && file.is_none_or(|name| is_tool_output_name(name) || is_pattern(name))
}

/// Whether a (lowercased) name in a session's `tool-results` is one Claude Code saves there for
/// the model, as 2.1.330 names them:
/// - a tool result: letters, digits and `_`, then `.txt` or `.json` (`toolu_<id>.json`,
///   `b2x9k4m1q.txt`);
/// - a subagent report kept at compaction, `handback-<uuid>.txt`, or a long prompt the model
///   reads from a file, `prompt-<uuid>.txt`;
/// - hook output over 10,000 characters of a model-facing kind,
///   `hook-<id>-<32 hex>-<additionalContext|stdout|initialUserMessage>.txt`, the id being
///   `-`-separated letters and digits (`<uuid>-SessionStart`, `SessionStart-<uuid>`).
///
/// No name mentioning `systemmessage` counts: a hook `systemMessage` is for the user alone and
/// can carry confirmation codes. Anything else, a name Claude Code may use later included, is
/// not model-facing output.
pub(crate) fn is_tool_output_name(name: &str) -> bool {
    !name.contains("systemmessage")
        && (is_tool_result_name(name) || is_saved_text_name(name) || is_hook_output_name(name))
}

/// `<letters, digits, _>.txt|json`.
fn is_tool_result_name(name: &str) -> bool {
    let Some((stem, ext)) = name.rsplit_once('.') else {
        return false;
    };
    !stem.is_empty()
        && stem.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && matches!(ext, "txt" | "json")
}

/// `handback-<uuid>.txt` or `prompt-<uuid>.txt`.
fn is_saved_text_name(name: &str) -> bool {
    name.strip_suffix(".txt")
        .and_then(|stem| {
            stem.strip_prefix("handback-")
                .or_else(|| stem.strip_prefix("prompt-"))
        })
        .is_some_and(is_uuid)
}

/// `hook-<id>-<32 hex>-<additionalcontext|stdout|initialusermessage>.txt`.
fn is_hook_output_name(name: &str) -> bool {
    let Some(rest) = name
        .strip_prefix("hook-")
        .and_then(|rest| rest.strip_suffix(".txt"))
    else {
        return false;
    };
    let Some((rest, kind)) = rest.rsplit_once('-') else {
        return false;
    };
    let Some((id, hash)) = rest.rsplit_once('-') else {
        return false;
    };
    matches!(kind, "additionalcontext" | "stdout" | "initialusermessage")
        && hash.len() == 32
        && hash.bytes().all(|b| b.is_ascii_hexdigit())
        && id
            .split('-')
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric()))
}

/// A UUID in its 8-4-4-4-12 hex form (a Claude Code session id).
fn is_uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}

/// The Solana CLI's config, under any home.
const CLI_CONFIG: &str = "/.config/solana/cli/config.yml";

/// Whether `path` names the Solana CLI's config.
pub(crate) fn is_cli_config(path: &str) -> bool {
    let full = normalize(path, homes().first().map(String::as_str));
    format!("/{full}").ends_with(CLI_CONFIG)
}

/// The Solana installer's config, under any home: it names the active release and holds no
/// secret. It decides what lands on the `PATH`, so only a read of it is open: a Read, a Grep in it, and
/// a program that only shows it ([`shows_only`]). What a link there leads to is judged as itself, by
/// the callers that resolve it.
const RELEASE_CONFIG: &str = "/.config/solana/install/config.yml";

/// Programs that only show the files they are given: they write none and run nothing.
const SHOWS_ONLY: &[&str] = &[
    "cat", "head", "tail", "grep", "egrep", "fgrep", "nl", "tac", "cut", "diff", "wc", "jq",
];

/// Whether `program` only shows the files it is given ([`SHOWS_ONLY`]).
pub(crate) fn shows_only(program: &str) -> bool {
    SHOWS_ONLY.contains(&program)
}

/// Whether `path` names the Solana installer's config.
pub(crate) fn is_release_config(path: &str) -> bool {
    let full = normalize(path, homes().first().map(String::as_str));
    format!("/{full}").ends_with(RELEASE_CONFIG)
}

/// Rules for the Solana CLI tree, SSH identities, superstack and the varlock key store.
/// `full` is normalised (absolute when the caller expanded `~` or joined a cwd).
fn tree_class(full: &str) -> Option<Class> {
    let rooted = if full.starts_with('/') {
        full.to_string()
    } else {
        format!("/{full}")
    };
    if rooted.ends_with(CLI_CONFIG) {
        return Some(Class::Env);
    }
    if let Some(rest) = tree_rest(&rooted, ".config/solana") {
        let _ = rest;
        return Some(Class::HardDeny("Solana config directory"));
    }
    if let Some(name) = tree_rest(&rooted, ".ssh") {
        if name.starts_with("id_") && !name.contains('/') && !name.ends_with(".pub") {
            return Some(Class::HardDeny("SSH private key"));
        }
    }
    if rooted.ends_with("/.superstack/config.json") {
        return Some(Class::HardDeny("superstack config (credential token)"));
    }
    if tree_rest(&rooted, ".config/varlock").is_some() || tree_rest(&rooted, ".varlock").is_some() {
        return Some(Class::HardDeny("varlock key store"));
    }
    // The state MAC key of a safe-ai-skill data dir.
    let data_key = tree_rest(&rooted, "plugins/data").is_some_and(|rest| {
        rest.split_once('/')
            .is_some_and(|(dir, name)| dir.starts_with("safe-ai-skill-") && name == "key")
    });
    if data_key || under_env_dir(full, "CLAUDE_PLUGIN_DATA", "key") {
        return Some(Class::HardDeny(STATE_KEY));
    }
    if let Some(xdg) = std::env::var("XDG_CONFIG_HOME")
        .ok()
        .filter(|x| !x.is_empty())
    {
        let dir = format!("{}/varlock", normalize(&xdg, None).trim_end_matches('/'));
        if full == dir || full.starts_with(&format!("{dir}/")) {
            return Some(Class::HardDeny("varlock key store"));
        }
    }
    None
}

/// The Claude Code config dirs, normalised: `$CLAUDE_CONFIG_DIR` as the hook process has it (it
/// replaces `~/.claude`, which stays protected too) and its symlink-resolved form when that
/// differs (neither when unset, blank or not absolute), then the place each home's `.claude`
/// leads to when it is a link to a directory with another name (`~/.claude ->
/// ~/dotfiles/claude`): a `.claude` component is matched by name everywhere, that place is not.
pub fn config_dirs() -> Vec<String> {
    let mut out = config_dir_var_forms();
    for dir in linked_claude_dirs() {
        if !out.contains(&dir) {
            out.push(dir);
        }
    }
    out
}

/// The place each home's `.claude` ([`crate::gates::credpaths::home_dirs`]) leads to when it is
/// a link to a directory not named `.claude`, normalised; cached by the homes.
fn linked_claude_dirs() -> Vec<String> {
    type Cache = Option<(Vec<std::path::PathBuf>, Vec<String>)>;
    static CACHE: std::sync::Mutex<Cache> = std::sync::Mutex::new(None);
    let homes = crate::gates::credpaths::home_dirs();
    let resolve = |homes: &[std::path::PathBuf]| -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for home in homes {
            let Some(real) = crate::localfs::canonicalize(home.join(".claude"))
                .ok()
                .and_then(|p| p.to_str().map(|s| normalize(s, None)))
            else {
                continue;
            };
            let real = real.trim_end_matches('/').to_string();
            if !real.is_empty() && !real.ends_with("/.claude") && !out.contains(&real) {
                out.push(real);
            }
        }
        out
    };
    let Ok(mut cache) = CACHE.lock() else {
        return resolve(&homes);
    };
    match cache.as_ref() {
        Some((key, dirs)) if *key == homes => dirs.clone(),
        _ => {
            let dirs = resolve(&homes);
            *cache = Some((homes, dirs.clone()));
            dirs
        }
    }
}

/// [`config_dirs`] for `$CLAUDE_CONFIG_DIR` alone; cached by its value.
fn config_dir_var_forms() -> Vec<String> {
    static CACHE: std::sync::Mutex<Option<(String, Vec<String>)>> = std::sync::Mutex::new(None);
    let Some(raw) = std::env::var("CLAUDE_CONFIG_DIR")
        .ok()
        .filter(|v| !v.trim().is_empty())
    else {
        return Vec::new();
    };
    let Ok(mut cache) = CACHE.lock() else {
        return config_dir_forms(&raw);
    };
    match cache.as_ref() {
        Some((key, forms)) if *key == raw => forms.clone(),
        _ => {
            let forms = config_dir_forms(&raw);
            *cache = Some((raw, forms.clone()));
            forms
        }
    }
}

/// [`config_dirs`] for the value `raw` (one `canonicalize`).
fn config_dir_forms(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let given = normalize(raw, None).trim_end_matches('/').to_string();
    if given.starts_with('/') || given.as_bytes().get(1) == Some(&b':') {
        out.push(given);
    }
    if let Some(real) = crate::localfs::canonicalize(raw.trim())
        .ok()
        .and_then(|p| p.to_str().map(|s| normalize(s, None)))
    {
        let real = real.trim_end_matches('/').to_string();
        if !real.is_empty() && !out.contains(&real) {
            out.push(real);
        }
    }
    out
}

/// `word` with every `$CLAUDE_CONFIG_DIR` / `${CLAUDE_CONFIG_DIR…}` replaced by the value the
/// hook process has (else `~/.claude`, Claude Code's default), as the agent's shell would
/// expand it. Other text is kept.
pub fn expand_config_dir_var(word: &str) -> String {
    const NAME: &str = "CLAUDE_CONFIG_DIR";
    if !word.contains(NAME) {
        return word.to_string();
    }
    let value = std::env::var(NAME)
        .ok()
        .filter(|v| !v.trim().is_empty())
        .map(|v| v.trim().trim_end_matches(['/', '\\']).to_string())
        .unwrap_or_else(|| "~/.claude".to_string());
    let mut out = String::with_capacity(word.len());
    let mut rest = word;
    while let Some(i) = rest.find('$') {
        out.push_str(&rest[..i]);
        let tail = &rest[i..];
        let braced = tail
            .strip_prefix("${")
            .filter(|t| t.starts_with(NAME))
            .and_then(|t| t.find('}'))
            .and_then(|end| end.checked_add(3));
        let plain = tail
            .strip_prefix('$')
            .and_then(|t| t.strip_prefix(NAME))
            .filter(|after| !after.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_'))
            .map(|_| 1 + NAME.len());
        match braced.or(plain) {
            Some(len) => {
                out.push_str(&value);
                rest = &tail[len..];
            }
            None => {
                out.push('$');
                rest = &tail[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// Whether `full` is `$<var>/<entry>` or lies under it.
fn under_env_dir(full: &str, var: &str, entry: &str) -> bool {
    std::env::var(var)
        .ok()
        .filter(|v| !v.is_empty())
        .is_some_and(|v| {
            let dir = format!("{}/{entry}", normalize(&v, None).trim_end_matches('/'));
            full == dir || full.starts_with(&format!("{dir}/"))
        })
}

/// The part of `rooted` after the first `/<dir>/` component sequence, if any (`""` when the
/// path ends at `<dir>`).
fn tree_rest<'a>(rooted: &'a str, dir: &str) -> Option<&'a str> {
    let needle = format!("/{dir}/");
    if let Some(i) = rooted.find(&needle) {
        return Some(&rooted[i + needle.len()..]);
    }
    rooted.ends_with(&format!("/{dir}")).then_some("")
}

/// The part of `rooted` after every `/<dir>/` component sequence in it, overlapping ones too
/// (`""` when the path ends at `<dir>`).
fn tree_rests<'a>(rooted: &'a str, dir: &str) -> Vec<&'a str> {
    let needle = format!("/{dir}/");
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(i) = rooted.get(from..).and_then(|r| r.find(&needle)) {
        let at = from + i;
        out.push(&rooted[at + needle.len()..]);
        from = at + 1;
    }
    if rooted.ends_with(&format!("/{dir}")) {
        out.push("");
    }
    out
}

/// Whether `dir` is, or lies inside, a hard-deny tree (`.config/solana`, `.ssh`,
/// `.superstack`, the varlock key store, Claude Code transcripts under `~/.claude` or
/// `$CLAUDE_CONFIG_DIR`). A directory search there cannot be made safe by excluding file names.
/// A session's saved tool output is not one: the Grep tool does not follow links, and its
/// exclusions leave out the hook output there ([`Projects::ToolOutput`]).
pub fn is_hard_tree(dir: &str, homes: &[String]) -> bool {
    let expanded = expand_config_dir_var(dir);
    let full = normalize(&expanded, homes.first().map(String::as_str));
    if place_in(full.trim_end_matches('/'), &expanded) == Projects::Transcripts {
        return true;
    }
    let rooted = if full.starts_with('/') {
        full
    } else {
        format!("/{full}")
    };
    HARD_TREES
        .iter()
        .any(|tree| tree_rest(&rooted, tree).is_some())
}

/// Whether `dir` is, or lies inside, a Claude Code projects tree: `.claude/projects` anywhere,
/// or `$CLAUDE_CONFIG_DIR/projects`. A session's saved tool output counts: a recursive reader
/// that follows links could leave it for the transcripts.
pub fn is_transcript_tree(dir: &str, homes: &[String]) -> bool {
    projects_place(dir, homes) != Projects::Outside
}

/// The class of a safe-ai-skill data dir's state `key`, which signs its tier, grants and pins.
pub const STATE_KEY: &str = "safe-ai-skill state key";

/// Whether `path` is a safe-ai-skill data dir's state `key` ([`STATE_KEY`]).
pub fn is_state_key(path: &str, homes: &[String]) -> bool {
    classify_with_homes(path, homes) == Class::HardDeny(STATE_KEY)
}

/// Whether `path` is Claude Code or safe-ai-skill secret state by path: in a projects tree but in
/// no part the agent may read ([`Projects::Transcripts`]), or a data dir's state `key`.
pub fn is_claude_secret(path: &str, homes: &[String]) -> bool {
    projects_place(path, homes) == Projects::Transcripts || is_state_key(path, homes)
}

/// Where a directory stands relative to a safe-ai-skill data dir (whose `key` authenticates
/// the tier, grants and pending requests).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataDirReach {
    /// The directory is a data dir or lies inside one.
    Inside,
    /// The directory contains a data dir.
    Above,
}

/// [`DataDirReach`] of `dir`: data dirs are `<…>/plugins/data/safe-ai-skill-*` and
/// `$CLAUDE_PLUGIN_DATA`; the homes' (and `$CLAUDE_CONFIG_DIR`'s) `plugins/data` are known
/// parents. `None` when `dir` neither is in one nor contains one.
pub fn data_dir_reach(dir: &str, homes: &[String]) -> Option<DataDirReach> {
    // Every side is rooted the same way: a drive path (`c:/…`) gets a leading `/` too.
    let root = |p: &str| {
        let p = p.trim_end_matches('/');
        if p.starts_with('/') {
            p.to_string()
        } else {
            format!("/{p}")
        }
    };
    let rooted = root(&normalize(dir, homes.first().map(String::as_str)));
    let below = |parent: &str, child: &str| {
        parent == "/" || child == parent || child.starts_with(&format!("{parent}/"))
    };
    if let Some(rest) = tree_rest(&rooted, ".claude/plugins/data") {
        if rest
            .split('/')
            .next()
            .is_some_and(|d| d.starts_with("safe-ai-skill-"))
        {
            return Some(DataDirReach::Inside);
        }
        // `plugins/data` itself holds the data dirs.
        if rest.is_empty() {
            return Some(DataDirReach::Above);
        }
    }
    let env_dir = |var: &str| {
        std::env::var(var)
            .ok()
            .filter(|v| !v.trim().is_empty())
            .map(|v| root(&normalize(&v, None)))
    };
    if let Some(data) = env_dir("CLAUDE_PLUGIN_DATA") {
        if below(&data, &rooted) {
            return Some(DataDirReach::Inside);
        }
        if below(&rooted, &data) {
            return Some(DataDirReach::Above);
        }
    }
    for config in config_dirs().iter().map(|c| root(c)) {
        let inside = rooted
            .strip_prefix(&format!("{config}/plugins/data/"))
            .is_some_and(|rest| rest.starts_with("safe-ai-skill-"));
        if inside {
            return Some(DataDirReach::Inside);
        }
    }
    let parents = homes
        .iter()
        .map(|h| format!("{}/.claude/plugins/data", root(&normalize(h, None))))
        .chain(
            config_dirs()
                .into_iter()
                .map(|c| format!("{}/plugins/data", root(&c))),
        );
    for parent in parents {
        if below(&rooted, &parent) {
            return Some(DataDirReach::Above);
        }
    }
    None
}

/// `$HOME` (when set) as the classification home list.
pub fn homes() -> Vec<String> {
    std::env::var("HOME")
        .ok()
        .filter(|h| !h.is_empty())
        .into_iter()
        .collect()
}

/// `$HOME` plus its canonical form, for classifying resolved paths; cached by its value.
pub fn homes_resolved() -> Vec<String> {
    static CACHE: std::sync::Mutex<Option<(String, Vec<String>)>> = std::sync::Mutex::new(None);
    let mut out = homes();
    let Some(home) = out.first().cloned() else {
        return out;
    };
    if let Some((_, known)) = CACHE
        .lock()
        .ok()
        .and_then(|c| c.clone())
        .filter(|(h, _)| *h == home)
    {
        return known;
    }
    let real = crate::localfs::canonicalize(&home).ok();
    if let Some(real) = real.and_then(|p| p.to_str().map(str::to_string)) {
        if !out.contains(&real) {
            out.push(real);
        }
        // A home that does not exist yet can appear later.
        if let Ok(mut cache) = CACHE.lock() {
            *cache = Some((home, out.clone()));
        }
    }
    out
}

/// Lowercased, `/`-separated, lexically folded form of `path` (without a Windows verbatim
/// `\\?\` prefix) with a leading `~` expanded to `home`. Each component loses an NTFS `:stream` suffix (`.env::$DATA`) and trailing dots
/// and spaces (Windows ignores them). A drive letter (`C:`) keeps its colon. A `\` separates
/// as [`separators`] says.
pub fn normalize(path: &str, home: Option<&str>) -> String {
    fold(path, home).to_ascii_lowercase()
}

/// `path` with `\` read as a separator (turned into `/`) where it is one: on Windows, and in a
/// path with a drive (`C:\`, `C:/`) or UNC (`\\server\share`) prefix or a component that starts
/// with a cmd.exe variable (`%USERPROFILE%\`, also once a hook joined it to its cwd), which an
/// MCP server on Windows reads as one. Elsewhere a backslash is part of a name, so a search
/// pattern such as `a\|\.claude/projects` is not taken for a path.
pub fn separators(path: &str) -> String {
    let b = path.as_bytes();
    let drive =
        b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'\\' | b'/');
    let variable = path.split('/').any(|component| {
        component
            .strip_prefix('%')
            .and_then(|rest| rest.split_once('%'))
            .is_some_and(|(name, rest)| {
                !name.is_empty()
                    && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
                    && rest.starts_with('\\')
            })
    });
    if cfg!(windows) || drive || variable || path.starts_with(r"\\") {
        path.replace('\\', "/")
    } else {
        path.to_string()
    }
}

/// [`normalize`] without the lowercasing (for case-sensitive allow globs).
///
/// A `..` is folded as text: this compares spellings, of patterns and of paths that may not exist
/// or be on another system. A caller whose path the system opens as it is also judges where a
/// `..` after a link lands ([`crate::localfs::landing`], [`crate::gates::targets::readings`]).
pub fn fold(path: &str, home: Option<&str>) -> String {
    match is_folded(path) {
        true => path.to_string(),
        false => fold_parts(path, home),
    }
}

/// Whether [`fold`] has nothing to change in `path`, as in most paths of a line that names thousands of
/// files: visible ASCII but for `\`, `%` and `:`, no `~` at its start, no empty part and no slash at its
/// end, and no part that is or ends in dots.
fn is_folded(path: &str) -> bool {
    let bytes = path.as_bytes();
    let itself = |b: &u8| b.is_ascii_graphic() && !matches!(b, b'\\' | b'%' | b':');
    bytes.iter().all(itself)
        && bytes.first().is_some_and(|first| *first != b'~')
        && !matches!(bytes.last(), Some(b'/' | b'.'))
        && !bytes.windows(2).any(|two| matches!(two, b"//" | b"./"))
}

/// [`fold`], part by part.
fn fold_parts(path: &str, home: Option<&str>) -> String {
    // Case-insensitive filesystems fold these compatibility letters to ASCII (`.ſsh`, `.\u{212A}ey`).
    let text = separators(&crate::localfs::without_verbatim(path.trim()))
        .replace('\u{17F}', "s")
        .replace('\u{212A}', "k");
    let text = match (text.strip_prefix('~'), home) {
        (Some(rest), Some(home)) if rest.is_empty() || rest.starts_with('/') => {
            format!("{}{rest}", separators(home).trim_end_matches('/'))
        }
        _ => text,
    };
    let absolute = text.starts_with('/');
    let mut parts: Vec<String> = Vec::new();
    for (i, raw) in text.split('/').enumerate() {
        let drive = i == 0
            && raw.len() == 2
            && raw.as_bytes()[1] == b':'
            && raw.as_bytes()[0].is_ascii_alphabetic();
        let comp = if drive {
            raw.to_string()
        } else {
            let no_stream = raw.split(':').next().unwrap_or_default();
            no_stream.trim_end_matches(['.', ' ']).to_string()
        };
        // A component of only dots is `.`/`..` (or Windows-equivalent dots), kept as is.
        let comp = if !raw.is_empty() && raw.bytes().all(|b| b == b'.') {
            raw.to_string()
        } else {
            comp
        };
        match comp.as_str() {
            "" | "." => {}
            ".." => {
                if parts.last().is_some_and(|p| p != "..") {
                    parts.pop();
                } else if !absolute {
                    parts.push(comp);
                }
            }
            _ => parts.push(comp),
        }
    }
    let joined = parts.join("/");
    if absolute {
        format!("/{joined}")
    } else {
        joined
    }
}

#[cfg(test)]
thread_local! {
    /// Paths [`resolved_prefix`] looked up on this thread: tests show which words cost a lookup.
    pub static RESOLVED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Most paths one guard's look at a line reads through their links ([`resolved_prefix`], a few
/// lookups each): past them the line is too complex to read ([`lookups_spent`]).
const MAX_RESOLVED: usize = 1024;

thread_local! {
    /// What [`resolved_prefix`] may still look up while a [`Lookups`] lives; `None` outside one.
    static LOOKUPS_LEFT: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
    /// [`resolved_prefix`] was asked for more than [`MAX_RESOLVED`] paths.
    static LOOKUPS_SPENT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// What [`resolved_prefix`] found for each path while a [`Lookups`] lives: a path read again,
    /// by another word or another reading of the temporary folder, costs no lookup.
    static FOUND: std::cell::RefCell<Found> = std::cell::RefCell::new(Found::new());
}

/// Each path [`resolved_prefix`] looked up, with what it found.
type Found = std::collections::HashMap<std::path::PathBuf, Option<std::path::PathBuf>>;

/// While it lives, [`resolved_prefix`] reads at most [`MAX_RESOLVED`] paths, each once; past them
/// it reads each as spelled and [`lookups_spent`] says so, for the guard to find the line too
/// complex. Entered while another lives, it shares that one's count.
pub(crate) struct Lookups(Option<(Option<usize>, bool)>);

impl Lookups {
    pub(crate) fn enter() -> Lookups {
        if LOOKUPS_LEFT.with(std::cell::Cell::get).is_some() {
            return Lookups(None);
        }
        let before = (None, LOOKUPS_SPENT.with(|spent| spent.replace(false)));
        LOOKUPS_LEFT.with(|left| left.set(Some(MAX_RESOLVED)));
        FOUND.with(|found| found.borrow_mut().clear());
        Lookups(Some(before))
    }
}

impl Drop for Lookups {
    fn drop(&mut self) {
        if let Some((left, spent)) = self.0 {
            LOOKUPS_LEFT.with(|cell| cell.set(left));
            LOOKUPS_SPENT.with(|cell| cell.set(spent));
            FOUND.with(|found| found.borrow_mut().clear());
        }
    }
}

/// Whether [`resolved_prefix`] left a path unread for want of lookups ([`Lookups`]).
pub(crate) fn lookups_spent() -> bool {
    LOOKUPS_SPENT.with(std::cell::Cell::get)
}

/// A path left unread as [`resolved_prefix`] leaves one past its lookups ([`lookups_spent`]): below
/// where the line unpacks a tar the hook could not read.
pub(crate) fn leave_unread() {
    LOOKUPS_SPENT.with(|spent| spent.set(true));
}

/// The absolute `path` with the longest part of it that is there resolved where its links lead, and
/// the rest as spelled, a glob in it kept: where the system opens a path whose folders go through a
/// link, with no `..` to show it. The tamper, history and secret-read guards read a word this way
/// too when its last part could name what they protect, or it holds a glob; the stricter verdict
/// counts. The longest part is found by halving, so a long path costs a few lookups. `None` for a
/// relative path, and when it reads the same as `path`.
pub(crate) fn resolved_prefix(path: &Path) -> Option<std::path::PathBuf> {
    #[cfg(test)]
    RESOLVED.with(|n| n.set(n.get() + 1));
    if !path.has_root() {
        return None;
    }
    let counted = LOOKUPS_LEFT.with(std::cell::Cell::get).is_some();
    if counted {
        if let Some(found) = FOUND.with(|found| found.borrow().get(path).cloned()) {
            return found;
        }
    }
    match LOOKUPS_LEFT.with(std::cell::Cell::get) {
        Some(0) => {
            LOOKUPS_SPENT.with(|spent| spent.set(true));
            return None;
        }
        Some(left) => LOOKUPS_LEFT.with(|cell| cell.set(Some(left - 1))),
        None => {}
    }
    let found = looked_up(path);
    if counted {
        FOUND.with(|cell| cell.borrow_mut().insert(path.to_path_buf(), found.clone()));
    }
    found
}

/// [`resolved_prefix`] of the absolute `path`, looked up.
fn looked_up(path: &Path) -> Option<std::path::PathBuf> {
    use std::path::{Component, PathBuf};
    let parts: Vec<Component> = path.components().collect();
    let root = parts
        .iter()
        .take_while(|part| matches!(part, Component::Prefix(_) | Component::RootDir))
        .count();
    let prefix = |n: usize| parts[..n].iter().collect::<PathBuf>();
    let resolved = |n: usize| crate::localfs::canonicalize(prefix(n)).ok();
    // `there` parts resolve and `missing` do not: a part after one that is not there is not either.
    let (mut there, mut missing, mut real) = match resolved(parts.len()) {
        Some(real) => (parts.len(), parts.len(), real),
        None => (root, parts.len(), resolved(root)?),
    };
    while missing - there > 1 {
        let mid = there + (missing - there) / 2;
        match resolved(mid) {
            Some(found) => (there, real) = (mid, found),
            None => missing = mid,
        }
    }
    let real = parts[there..].iter().fold(real, |at, part| at.join(part));
    (!same_spelled(&real, path)).then_some(real)
}

/// Whether `a` and `b` name one place: the same text, on Windows but for the prefix that
/// `canonicalize` puts before a drive (`\\?\C:\x` is `C:\x`), or on macOS the same but for the
/// system's own links `/var`, `/tmp` and `/etc` into `/private` (`/private/var/folders/x` is
/// `/var/folders/x`), which only the system makes. Reading a path through them learns nothing, and
/// costs a second listing of each folder a pattern lists.
pub(crate) fn same_spelled(a: &Path, b: &Path) -> bool {
    same_spelled_on(a, b, cfg!(windows))
}

/// [`same_spelled`] as it reads on Windows (`windows`) or elsewhere, so a test on any system reaches both.
fn same_spelled_on(a: &Path, b: &Path, windows: bool) -> bool {
    let plain = |path: &Path| {
        let text = path.to_string_lossy();
        std::path::PathBuf::from(crate::localfs::without_verbatim_on(&text, windows).as_ref())
    };
    let (a, b) = (&plain(a), &plain(b));
    let unaliased = |path: &Path| -> Option<std::path::PathBuf> {
        if !cfg!(target_os = "macos") {
            return None;
        }
        let rest = path.strip_prefix("/private").ok()?;
        let first = rest.components().next()?.as_os_str();
        (first == "var" || first == "tmp" || first == "etc").then(|| Path::new("/").join(rest))
    };
    a == b || unaliased(a).as_ref() == Some(b) || unaliased(b).as_ref() == Some(a)
}

/// `scope` with its directory not known: after a `cd` the hook cannot place.
pub(crate) fn unplaced_scope<'a>(
    scope: &crate::gates::targets::Scope<'a>,
) -> crate::gates::targets::Scope<'a> {
    let mut unplaced = scope.clone();
    unplaced.dir = None;
    unplaced
}

/// Whether the line's directory is not known after the `cd` or `pushd` `cmd`, which sees `scope`
/// and runs where that was not known when `lost`: its folder names a variable the hook cannot know,
/// a substitution or a pattern, or holds a `..` after a part that is not there; a relative one from
/// a folder that is not known either.
pub(crate) fn cd_lost(
    cmd: &crate::context::shell::SimpleCommand,
    scope: &crate::gates::targets::Scope,
    lost: bool,
) -> bool {
    let args = cmd.words.get(1..).unwrap_or_default();
    let Some(target) = args
        .iter()
        .find(|w| !w.text.starts_with('-') || w.text == "-")
    else {
        return false;
    };
    if target.text == "-" {
        return lost;
    }
    let texts = scope.texts(target);
    let unknown = texts.is_empty()
        || texts
            .iter()
            .any(|text| !text.empty.is_empty() || text.pattern);
    let relative = !target.text.starts_with(['/', '~']) && !target.text.starts_with("$HOME");
    let landings = scope.landings(target);
    unknown || (lost && relative) || landings.iter().any(|landing| landing.is_unknown())
}

/// Where the matches of the pattern `text`, for a command in `dir`, lead through their links when
/// that is elsewhere ([`crate::gates::targets::matches`]): those readings alone, not the matches,
/// which a guard judges as spelled. Empty when no match goes through a link.
pub(crate) fn pattern_readings(text: &str, dir: Option<&Path>) -> Vec<std::path::PathBuf> {
    use crate::gates::targets;
    let all = targets::matches(text, dir);
    let matched = targets::matched(text, dir);
    if all.len() == matched.len() {
        return Vec::new();
    }
    let matched: std::collections::HashSet<std::path::PathBuf> = matched.into_iter().collect();
    all.into_iter()
        .filter(|path| !matched.contains(path))
        .collect()
}

/// [`pattern_readings`] for a command that takes a link at the end as itself (`rm`): each match
/// with its folder where that folder's links lead, only for a folder that goes through one. The
/// folder of each match is looked up once.
pub(crate) fn pattern_folder_readings(text: &str, dir: Option<&Path>) -> Vec<std::path::PathBuf> {
    use crate::gates::targets;
    let mut real_of: std::collections::HashMap<std::path::PathBuf, Option<std::path::PathBuf>> =
        std::collections::HashMap::new();
    let mut out = Vec::new();
    for found in targets::matched(text, dir) {
        let (Some(parent), Some(name)) = (found.parent(), found.file_name()) else {
            continue;
        };
        let real = real_of
            .entry(parent.to_path_buf())
            .or_insert_with(|| resolved_prefix(parent));
        if let Some(real) = real {
            out.push(real.join(name));
        }
    }
    out
}

/// Where the `cd` or `pushd` `cmd`, which sees `scope`, goes when that is through a `..` after a
/// part that is not there: the rest after that `..`, from wherever a link the line makes there
/// leads. `None` when it goes elsewhere.
pub(crate) fn cd_through_unplaced_dotdot(
    cmd: &crate::context::shell::SimpleCommand,
    scope: &crate::gates::targets::Scope,
) -> Option<std::path::PathBuf> {
    let args = cmd.words.get(1..).unwrap_or_default();
    let target = args.iter().find(|w| !w.text.starts_with('-'))?;
    let landings = scope.landings(target).into_iter();
    landings
        .filter_map(|landing| match landing {
            crate::localfs::Landing::Unknown { tail } => Some(tail),
            _ => None,
        })
        .next()
}

/// A word with parts the hook cannot know, read at its worst.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct AnyName {
    /// The word with each part it cannot know as any one name: `*`, and `.*` for a name with a
    /// leading dot, the known parts filled in. A protected folder with such a name in it, or a
    /// protected file such a name leads to, is taken as named.
    pub(crate) spellings: Vec<String>,
    /// When the word starts with such a part, which may stand for any folder: what follows the
    /// last one, judged as a protected file by itself wherever it is.
    pub(crate) rests: Vec<String>,
}

/// Most parts of one word read as any name; past them each reads as `*` alone.
const MAX_ANY_NAMES: usize = 3;

/// Most spellings [`any_name`] makes of one word.
const MAX_SPELLINGS: usize = 16;

/// `text`, a word as the parser keeps it (quotes taken out, its expansions spelled), with each part
/// the hook cannot know standing for any name: a command substitution, an arithmetic one, a
/// positional or special parameter, and a variable `known` gives nothing for (one the line does not
/// set and the hook's environment does not hold, or sets from a substitution). `known` gives what a
/// known expansion stands for. `None` when every part of it is known.
pub(crate) fn any_name(text: &str, known: &dyn Fn(&str) -> Option<Vec<String>>) -> Option<AnyName> {
    enum Piece {
        Text(String),
        Known(Vec<String>),
        Unknown,
    }
    let mut pieces: Vec<Piece> = Vec::new();
    let mut rest = text;
    while let Some(at) = rest.find(['$', '`']) {
        let (before, from) = rest.split_at(at);
        pieces.push(Piece::Text(before.to_string()));
        let Some(spelled) = expansion_at(from) else {
            pieces.push(Piece::Text(from[..1].to_string()));
            rest = &from[1..];
            continue;
        };
        pieces.push(match spelled {
            "$" => Piece::Text("$".to_string()),
            _ => match known(spelled) {
                Some(values) if !values.is_empty() => Piece::Known(values),
                _ => Piece::Unknown,
            },
        });
        rest = &from[spelled.len()..];
    }
    pieces.push(Piece::Text(rest.to_string()));
    let unknown = pieces
        .iter()
        .filter(|p| matches!(p, Piece::Unknown))
        .count();
    if unknown == 0 {
        return None;
    }
    let leading = pieces
        .iter()
        .find(|p| !matches!(p, Piece::Text(t) if t.is_empty()))
        .is_some_and(|p| matches!(p, Piece::Unknown));
    let mut spellings = vec![String::new()];
    let mut seen = 0;
    for piece in &pieces {
        let options: Vec<String> = match piece {
            Piece::Text(text) => vec![text.clone()],
            Piece::Known(values) => values.clone(),
            Piece::Unknown => {
                seen += 1;
                match seen <= MAX_ANY_NAMES {
                    true => vec!["*".to_string(), ".*".to_string()],
                    false => vec!["*".to_string()],
                }
            }
        };
        let next = spellings
            .iter()
            .flat_map(|done| options.iter().map(move |o| format!("{done}{o}")));
        spellings = next.take(MAX_SPELLINGS).collect();
    }
    let last = pieces.iter().rposition(|p| matches!(p, Piece::Unknown));
    let mut rests = Vec::new();
    if let Some(last) = last.filter(|_| leading) {
        rests.push(String::new());
        for piece in &pieces[last + 1..] {
            let options: Vec<String> = match piece {
                Piece::Text(text) => vec![text.clone()],
                Piece::Known(values) => values.clone(),
                Piece::Unknown => Vec::new(),
            };
            let next = rests
                .iter()
                .flat_map(|done| options.iter().map(move |o| format!("{done}{o}")));
            rests = next.take(MAX_SPELLINGS).collect();
        }
    }
    let rests = rests.iter().map(|rest| rest.trim_start_matches('/'));
    let rests = rests
        .filter(|rest| !rest.is_empty())
        .map(String::from)
        .collect();
    Some(AnyName { spellings, rests })
}

/// What the expansion `spelled` stands for in `scope`, for [`any_name`]: none when the hook cannot
/// know it, and none for a variable that reads as empty because nothing sets it in sight, which the
/// agent's shell may hold. A temporary folder's variable is known either way: what it may hold,
/// unset included, is each folder it may name.
pub(crate) fn known_in(scope: &crate::gates::targets::Scope, spelled: &str) -> Option<Vec<String>> {
    use crate::context::shell;
    let word = shell::Word {
        text: spelled.to_string(),
        dynamic: true,
        ..Default::default()
    };
    let texts = scope.texts(&word);
    let name = spelled.trim_start_matches('$').trim_start_matches('{');
    let name = name.trim_end_matches('}');
    let temp = shell::TEMP_VARS.contains(&name);
    if texts.is_empty() || (!temp && texts.iter().any(|t| !t.empty.is_empty())) {
        return None;
    }
    Some(texts.into_iter().map(|t| t.text).collect())
}

/// The expansion `text` starts with (`$NAME`, `${…}`, `$(…)`, `$((…))`, `` `…` ``, a positional or
/// special parameter), as spelled; `"$"` for a lone `$`; `None` when it does not close.
pub(crate) fn expansion_at(text: &str) -> Option<&str> {
    let closing = |open: char, close: char| {
        let mut depth = 0usize;
        for (i, c) in text.char_indices() {
            if c == open {
                depth += 1;
            } else if c == close {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(i);
                }
            }
        }
        None
    };
    if let Some(code) = text.strip_prefix('`') {
        return Some(&text[..code.find('`')? + 2]);
    }
    let after = &text[1..];
    if after.starts_with('(') {
        return Some(&text[..closing('(', ')')? + 1]);
    }
    if after.starts_with('{') {
        return Some(&text[..closing('{', '}')? + 1]);
    }
    let name = after
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(after.len());
    match after.chars().next() {
        Some(c) if c.is_ascii_digit() || "@*#?-$!".contains(c) => Some(&text[..2]),
        Some(c) if c.is_ascii_alphabetic() || c == '_' => Some(&text[..1 + name]),
        _ => Some("$"),
    }
}

/// The parts a line makes or points elsewhere before its later commands run, as far as the hook can
/// tell: a link `ln` makes (also `-f`, `-sfn` on one that is there), one `cp`, `mv`, `rsync` or
/// `ditto` copies or moves, what an unpacker or `git clone`/`checkout` writes, a link typed code
/// makes, behind a wrapper too. Where a path through one leads is not known, and a guard takes the
/// rest after it at its worst ([`Made::rest`]). The line's link makers are the delete guard's
/// ([`crate::gates::targets::line_links`]).
#[derive(Debug, Clone, Default)]
pub(crate) struct Made {
    links: crate::gates::targets::LineLinks,
    /// The line runs `ln` or names symlink in code: a link it makes where it does not say is its
    /// own, not one an archive or a clone may hold.
    own: bool,
    /// Something else than an `ln` could make a link too ([`crate::gates::targets::others_may_link`]).
    others: bool,
}

/// Whether `ln` command `cmd` spells where its links go: the place it names, and for links it puts into
/// a folder (`ln -s "$X" d/`) the names they get there.
fn spells_its_place(cmd: &crate::context::shell::SimpleCommand) -> bool {
    use crate::gates::copyargs::{copy_args, Dest};
    let spelled = |text: &str| !text.contains(['$', '`', '*', '?', '[', '{']);
    let Some(args) = copy_args(cmd) else {
        return false;
    };
    let (to, into) = match &args.dest {
        Some(Dest::Into(to)) => (&to.text, true),
        Some(Dest::Last(to)) => (&to.text, to.text.ends_with(['/', '.'])),
        Some(Dest::File(to)) => (&to.text, false),
        None => return false,
    };
    let here = ["$PWD/", "${PWD}/"]
        .iter()
        .find_map(|pwd| to.strip_prefix(pwd));
    let name = |source: &str| source.trim_end_matches('/').rsplit('/').next().map(spelled);
    let names = |source: &crate::context::shell::Word| name(&source.text) == Some(true);
    spelled(here.unwrap_or(to)) && (!into || args.sources.iter().all(names))
}

/// How many links the line makes are followed one after the other, and how many places in all, for
/// one path ([`Made::led`]).
const MAX_LEADS: usize = 4;
const MAX_LED: usize = 32;

impl Made {
    /// What the line `parsed`, which starts in `cwd`, makes ([`Made`]).
    pub(crate) fn of(parsed: &crate::context::shell::Parsed, cwd: &Path) -> Made {
        use crate::gates::targets;
        let env = |name: &str| std::env::var(name).ok();
        let homes = targets::session_homes();
        let home = homes.first().map(std::path::PathBuf::as_path);
        let start = targets::Scope::new(&env, home, None, cwd, false);
        Made::with_links(parsed, targets::line_links(parsed, &start))
    }

    /// [`Made::of`], where the caller has found the `links` that `parsed` makes.
    pub(crate) fn with_links(
        parsed: &crate::context::shell::Parsed,
        links: crate::gates::targets::LineLinks,
    ) -> Made {
        use crate::gates::targets;
        let names_ln = |text: &String| {
            let name = crate::context::shell::base_name(text);
            matches!(name.as_str(), "ln" | "gln") || text.contains("symlink")
        };
        // An `ln` that spells where its link goes makes it there and nowhere else.
        let own = |cmd: &crate::context::shell::SimpleCommand| {
            let is_ln = matches!(cmd.program().as_str(), "ln" | "gln");
            let mut args = cmd.words.iter().skip(usize::from(is_ln));
            args.any(|word| names_ln(&word.text)) || (is_ln && !spells_its_place(cmd))
        };
        // Asked only where a link's target is spelled out: reading a long line for it takes a while.
        let spelled = links.leads.iter().any(|leads| !leads.is_empty());
        Made {
            links,
            own: parsed.commands.iter().any(own) || parsed.stdin_code.iter().any(names_ln),
            others: spelled && targets::others_may_link(parsed),
        }
    }

    /// What a command finds of it that `links` has reached: what one that starts only once this one
    /// has ended makes leads it nowhere.
    pub(crate) fn by_then(&self, links: &crate::gates::targets::LinksByThen) -> Made {
        Made {
            links: links.now().clone(),
            own: self.own,
            others: self.others,
        }
    }

    /// The paths `text`, for a command running in `dir`, names through the links the line makes, where
    /// the line spells out where each of them leads: `ln -sfn dist current && cat current/key` reads
    /// `dist/key`. A guard reads them as it reads a path through a link that is there. Empty where it
    /// goes through no such link; `None` where one may lead elsewhere, or a `..` comes after a part
    /// that is not there and that something else could make a link: the rest then counts at its worst
    /// ([`Made::rest`]).
    pub(crate) fn led(
        &self,
        text: &crate::gates::targets::Text,
        dir: Option<&Path>,
    ) -> Option<Vec<crate::gates::targets::Text>> {
        let mut left = MAX_LED;
        let found = self.led_on(text, dir, 0, &mut left)?;
        let placed = |text: &crate::gates::targets::Text| {
            let unplaced = text.unplaced_of(None);
            unplaced.is_none_or(|(_, over_cap)| !over_cap && !self.others)
        };
        found.iter().all(placed).then_some(found)
    }

    /// [`Made::led`], `depth` links on, with `left` places still to follow.
    fn led_on(
        &self,
        text: &crate::gates::targets::Text,
        dir: Option<&Path>,
        depth: usize,
        left: &mut usize,
    ) -> Option<Vec<crate::gates::targets::Text>> {
        let mut found = Vec::new();
        for made in text.made_parts(dir, &self.links) {
            for to in made.leads.as_ref()? {
                *left = left.checked_sub(1).filter(|_| depth < MAX_LEADS)?;
                let next = crate::gates::targets::Text {
                    text: format!("{}/{}", to.to_string_lossy(), made.rest),
                    pattern: text.pattern,
                    ..crate::gates::targets::Text::default()
                };
                let on = self.led_on(&next, None, depth + 1, left)?;
                match on.is_empty() {
                    true if !found.contains(&next) => found.push(next),
                    true => {}
                    false => found.extend(on),
                }
            }
        }
        Some(found)
    }

    /// [`Made::rests_of`], the first alone.
    pub(crate) fn rest(&self, path: &Path) -> Option<std::path::PathBuf> {
        self.rests_of(path).into_iter().next().map(|made| made.rest)
    }

    /// Whether the line makes a link at the absolute `path` itself.
    pub(crate) fn makes_it(&self, path: &Path) -> bool {
        self.links.made.iter().any(|made| made == path)
    }

    /// The rest of the absolute `path` after the first part of it the line may make or point
    /// elsewhere ([`crate::gates::targets::Text::made_parts`]): one that is not there now where the
    /// line may make a link, a link the line makes or re-points, or in a pattern a part that may
    /// match one; and after each other part that is a link the line names (`mv a n`, with `n` a
    /// folder the line makes, puts one at `n/a`). None where nothing follows, or the line spells out
    /// where it leads ([`Made::led`]).
    pub(crate) fn rests_of(&self, path: &Path) -> Vec<MadeRest> {
        if !self.links.makes {
            return Vec::new();
        }
        let text = spelled_text(path);
        let parts = text.made_parts(None, &self.links);
        if parts.is_empty() || self.led(&text, None).is_some_and(|led| !led.is_empty()) {
            return Vec::new();
        }
        let mut found: Vec<MadeRest> = Vec::new();
        for (at, part) in parts.into_iter().map(|made| made.part).enumerate() {
            let made = self.links.made.contains(&part);
            if (at > 0 && !made) || found.iter().any(|rest| rest.part == part) {
                continue;
            }
            let Ok(rest) = path.strip_prefix(&part) else {
                continue;
            };
            if rest.as_os_str().is_empty() {
                continue;
            }
            let link = || crate::localfs::symlink_metadata(&part).is_ok_and(|m| m.is_symlink());
            let named = made || link();
            found.push(MadeRest {
                rest: rest.to_path_buf(),
                part,
                named,
                own: named || self.own,
            });
        }
        found
    }
}

impl Made {
    /// The links the line makes below `folder`, by the path after it, each with a place it leads to as
    /// the line spells it.
    pub(crate) fn below(&self, folder: &Path) -> Vec<(std::path::PathBuf, std::path::PathBuf)> {
        let links = self.links.made.iter().zip(&self.links.leads);
        let below = links.filter_map(|(link, leads)| {
            let rest = link.strip_prefix(folder).ok()?;
            Some((rest.to_path_buf(), leads.first()?.clone()))
        });
        below.collect()
    }

    /// Whether the line makes any link.
    pub(crate) fn any(&self) -> bool {
        self.links.makes
    }

    /// Whether the links it knows of are only what an archive, a clone or a checkout may hold: none
    /// the line makes itself.
    pub(crate) fn only_brought(&self) -> bool {
        self.links.makes && !self.own && self.links.made.is_empty()
    }

    /// Whether the line makes a link at `part` and spells out where each one it makes there leads,
    /// whatever else may make one there.
    pub(crate) fn spells_all(&self, part: &Path) -> bool {
        let made = self.links.made.iter().enumerate();
        let mut leads = made
            .filter(|(_, link)| *link == part)
            .map(|(at, _)| self.links.leads.get(at));
        let spelled = |leads: Option<&Vec<_>>| leads.is_some_and(|leads| !leads.is_empty());
        leads.next().is_some_and(spelled) && leads.all(spelled)
    }

    /// What follows the links of the line's own in `path` that lead where the line does not spell out
    /// (`ln -s "$(cat t.txt)" nl`, then `nl/x`).
    pub(crate) fn unseen_rests(&self, path: &Path) -> Vec<std::path::PathBuf> {
        let own = |made: &MadeRest| made.named && self.links.made.contains(&made.part);
        let rests = self.rests_of(path).into_iter().filter(own);
        rests.map(|made| made.rest).collect()
    }

    /// What follows a `..` of `path` that steps back from a link the line makes, or points elsewhere,
    /// to a place it does not spell out, and whether the link may be the line's own
    /// ([`MadeRest::own`]): one the path goes through (`tl/../x`), or one such a link leads through
    /// (`ln -s tl/.. z`, then `z/x`).
    pub(crate) fn steps_back(&self, path: &Path) -> Option<(std::path::PathBuf, bool)> {
        let after = |made: MadeRest| {
            let mut parts = made.rest.components();
            let back = parts.next() == Some(std::path::Component::ParentDir);
            back.then(|| (parts.as_path().to_path_buf(), made.own))
        };
        if let Some(found) = self.rests_of(path).into_iter().find_map(after) {
            return Some(found);
        }
        let mut parts = spelled_text(path).made_parts(None, &self.links).into_iter();
        parts.find_map(|part| {
            let mut leads = part.leads.iter().flatten();
            leads.find_map(|lead| {
                let mut rests = self.rests_of(lead).into_iter();
                let (rest, own) = rests.find_map(after)?;
                Some((rest.join(&part.rest), own))
            })
        })
    }

    /// Where `path` is through the links the line makes on its way, by each place the line spells for
    /// them: all it could be ([`Made::led`]), or some of it where something else on the line may make
    /// such a link too (`ln -s ~/.claude nl && tar -xf a.tar && mv nl/plugins k2`). None where the
    /// line spells none.
    pub(crate) fn spelled_places(&self, path: &Path) -> Vec<std::path::PathBuf> {
        let text = spelled_text(path);
        let led = self.led(&text, None).unwrap_or_default();
        let mut found: Vec<std::path::PathBuf> =
            led.into_iter().map(|led| led.text.into()).collect();
        if found.is_empty() {
            for part in text.made_parts(None, &self.links) {
                let made = self.links.made.iter().zip(&self.links.leads);
                let leads = made.filter(|(link, _)| **link == part.part);
                found.extend(
                    leads
                        .flat_map(|(_, leads)| leads)
                        .map(|to| to.join(&part.rest)),
                );
            }
        }
        let landed = found.into_iter().map(|place| {
            let landed = crate::localfs::landing_of(&place).landing;
            landed.moved().map(Path::to_path_buf).unwrap_or(place)
        });
        landed.collect()
    }
}

/// `path` as a word spells it.
fn spelled_text(path: &Path) -> crate::gates::targets::Text {
    let text = path.to_string_lossy().into_owned();
    crate::gates::targets::Text {
        pattern: crate::gates::targets::is_pattern(&text),
        text,
        ..crate::gates::targets::Text::default()
    }
}

/// The rest of a path after a part the line may make ([`Made::rests_of`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MadeRest {
    pub(crate) rest: std::path::PathBuf,
    /// That part, with the folders before it.
    pub(crate) part: std::path::PathBuf,
    /// It is a link the line names (what `ln` makes, a copy or move of one), or one that is there.
    pub(crate) named: bool,
    /// It may be a link the line itself makes, not one only an archive or a clone may hold.
    pub(crate) own: bool,
}

/// Whether `name`, the last part of a word (lowercase), could name a file the secret-read guard
/// knows by its name, so the guard also reads the word through its links
/// ([`resolved_prefix`]): a name [`classify_in_command`] marks by itself (an env file, a key
/// file, a keypair), an SSH key (`id_*`), or the last part of a credential store record
/// (`credentials`, `hosts.yml`, `.aws`, a browser's folder). A file in a store's folder whose
/// own name says nothing (`~/.gnupg/pubring.kbx`) is not one. Every name is one when the
/// embedded lists cannot be read.
pub(crate) fn may_name_secret(name: &str) -> bool {
    if matches!(name, "" | "." | "..") {
        return false;
    }
    let Some(records) = record_names() else {
        return true;
    };
    name.starts_with("id_")
        || !matches!(classify_in_command(name, &[]), Class::Plain)
        || records.iter().any(|record| record.matches(name))
}

/// The last parts of the credential store records, lowercase, as patterns; `None` when the
/// embedded lists cannot be read.
fn record_names() -> Option<&'static [glob::Pattern]> {
    static NAMES: std::sync::OnceLock<Option<Vec<glob::Pattern>>> = std::sync::OnceLock::new();
    let names = NAMES.get_or_init(|| {
        let records = crate::lists::credentials().ok()?;
        let names = records.iter().filter(|record| !record.exception);
        let last = names.filter_map(|record| {
            let last = record.glob.trim_end_matches('/').rsplit('/').next()?;
            let last = last.to_ascii_lowercase();
            let wide = last.is_empty() || last.chars().all(|c| matches!(c, '*' | '?'));
            (!wide).then(|| glob::Pattern::new(&last).ok()).flatten()
        });
        Some(last.collect())
    });
    names.as_deref()
}

/// What a bounded look at a file's bytes found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sniffed {
    /// The whole file is a Solana keypair (64-int array or 64-byte base58).
    Keypair,
    /// A `-----BEGIN … PRIVATE KEY-----` block within the scanned prefix.
    PrivateKey,
    /// Scanned and clean (or not a regular file / missing: nothing to read).
    Clean,
    /// Exists but could not be opened or read.
    Unreadable,
    /// Larger than the scan bound without a hit.
    TooLarge,
}

/// Look at up to `limit` bytes of `path`. Missing files and non-regular files (FIFOs,
/// devices, directories) are [`Sniffed::Clean`] and never opened, so a FIFO cannot hang a gate.
pub fn sniff(path: &Path, limit: usize) -> Sniffed {
    let meta = match crate::localfs::metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Sniffed::Clean,
        Err(_) => return Sniffed::Unreadable,
    };
    if !meta.is_file() {
        return Sniffed::Clean;
    }
    let mut buf = Vec::new();
    let read = std::fs::File::open(path).and_then(|f| {
        let cap = u64::try_from(limit).unwrap_or(u64::MAX).saturating_add(1);
        f.take(cap).read_to_end(&mut buf)
    });
    if read.is_err() {
        return Sniffed::Unreadable;
    }
    let over = buf.len() > limit;
    buf.truncate(limit);
    let text = String::from_utf8_lossy(&buf);
    if has_private_key_block(&text) || header_cut_off(&text, over) || has_dotenv_private_key(&text)
    {
        return Sniffed::PrivateKey;
    }
    if over {
        return Sniffed::TooLarge;
    }
    if is_keypair_content(&text) {
        return Sniffed::Keypair;
    }
    Sniffed::Clean
}

/// Whether `text` assigns a dotenvx private key: `DOTENV_PRIVATE_KEY[_SUFFIX]=` followed
/// (after optional blanks and a quote) by at least 32 hex digits. A mention without a value
/// (docs, `.env.example`) is not a key.
pub fn has_dotenv_private_key(text: &str) -> bool {
    text.match_indices("DOTENV_PRIVATE_KEY").any(|(i, m)| {
        let rest = &text[i.saturating_add(m.len())..];
        let rest = rest
            .trim_start_matches(|c: char| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
        let Some(value) = rest.trim_start_matches([' ', '\t']).strip_prefix('=') else {
            return false;
        };
        let value = value.trim_start_matches([' ', '\t', '"', '\'']);
        value.bytes().take_while(u8::is_ascii_hexdigit).count() >= 32
    })
}

/// Whether `text` holds a PEM / OpenSSH private-key block: a `-----BEGIN … PRIVATE KEY-----`
/// header line followed by a base64 body line. A header alone (detector source, docs) is not
/// a key.
pub fn has_private_key_block(text: &str) -> bool {
    text.match_indices("-----BEGIN").any(|(i, _)| {
        let mut lines = text[i..].lines();
        let header = lines.next().is_some_and(|l| l.contains("PRIVATE KEY-----"));
        header
            && lines
                .map(str::trim)
                .find(|l| !l.is_empty() && !l.contains(':'))
                .is_some_and(|body| {
                    body.len() >= 16
                        && body
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b))
                })
    })
}

/// A private-key header in the last 64 bytes of a window that was cut short: its body may lie
/// past the bound, so fail closed.
fn header_cut_off(text: &str, truncated: bool) -> bool {
    if !truncated {
        return false;
    }
    let Some(begin) = text.rfind("-----BEGIN") else {
        return false;
    };
    if begin + 64 < text.len() {
        return false;
    }
    let header = text[begin..].lines().next().unwrap_or_default().trim_end();
    // A private-key header, or a header cut before its closing dashes (it may be one).
    header.contains("PRIVATE KEY-----") || !header.ends_with("-----")
}

/// Whether the whole of `text` (trimmed) is a keypair: a JSON array of exactly 64 integers in
/// `0..=255`, or one base58 token that decodes to 64 bytes.
pub fn is_keypair_content(text: &str) -> bool {
    let t = text.trim();
    if let Some(inner) = t.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
        let nums: Vec<&str> = inner.split(',').map(str::trim).collect();
        return nums.len() == 64
            && nums.iter().all(|n| {
                !n.is_empty() && n.len() <= 3 && n.parse::<u16>().is_ok_and(|v| v <= 255)
            });
    }
    crate::redact::is_base58_secret_key(t)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A part the hook cannot know (a substitution, a parameter, a variable it cannot fill) stands
    /// for any name, with and without a leading dot; one at the start may be any folder, and what
    /// follows it is judged by itself. Known parts are filled in.
    #[test]
    fn a_part_the_hook_cannot_know_stands_for_any_name() {
        let known = |spelled: &str| match spelled {
            "$HOME" => Some(vec!["/home/u".to_string()]),
            "${F}" => Some(vec!["a".to_string(), "b".to_string()]),
            _ => None,
        };
        for known_only in ["/home/u/x", "$HOME/x", "a$/b", "${F}/c"] {
            assert_eq!(any_name(known_only, &known), None, "{known_only}");
        }
        let any = |text: &str| any_name(text, &known).unwrap();
        assert_eq!(any("~/$h").spellings, ["~/*", "~/.*"]);
        assert!(any("~/$h").rests.is_empty());
        assert_eq!(
            any("$HOME/$(printf .ss; printf h)/id_ed25519").spellings,
            ["/home/u/*/id_ed25519", "/home/u/.*/id_ed25519"]
        );
        assert_eq!(any("$D/.zsh_history").rests, [".zsh_history"]);
        assert_eq!(any("$D/${F}").rests, ["a", "b"]);
        assert_eq!(any("`pwd`/key").rests, ["key"]);
        assert!(!any("~/$1").spellings.is_empty());
        assert_eq!(any("$A/$B/$C/$E/x").spellings.len(), 8);
    }

    /// A path through a link reads where the link leads as far as it is there, the rest as
    /// spelled, a glob kept; a path spelled plainly reads as `None`. Past [`MAX_RESOLVED`] paths
    /// in one [`Lookups`] each reads as spelled, and the guard is told; a nested one shares the
    /// count.
    #[cfg(unix)]
    #[test]
    fn a_path_reads_through_its_links_within_a_count() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::env::temp_dir().join(format!("resolved-{}-{stamp}", std::process::id()));
        let base = {
            std::fs::create_dir_all(base.join("real/inner")).unwrap();
            std::fs::canonicalize(&base).unwrap()
        };
        std::os::unix::fs::symlink(base.join("real"), base.join("link")).unwrap();
        let real = base.join("real");
        let cases = [
            (
                base.join("link/inner/x.txt"),
                Some(real.join("inner/x.txt")),
            ),
            (base.join("link/s*/key"), Some(real.join("s*/key"))),
            (base.join("link"), Some(real.clone())),
            (base.join("real/inner/missing/deeper"), None),
            (base.join("plain"), None),
        ];
        for (path, want) in cases {
            assert_eq!(resolved_prefix(&path), want, "{}", path.display());
        }
        assert_eq!(resolved_prefix(Path::new("link/x")), None);
        let lookups = Lookups::enter();
        let path = |n: usize| base.join(format!("link/key{n}"));
        for n in 0..MAX_RESOLVED {
            assert!(resolved_prefix(&path(n)).is_some());
        }
        // A path read again costs no lookup.
        assert!(resolved_prefix(&path(0)).is_some());
        assert!(!lookups_spent());
        {
            let _nested = Lookups::enter();
            assert_eq!(resolved_prefix(&path(MAX_RESOLVED)), None);
        }
        assert!(lookups_spent());
        drop(lookups);
        assert!(!lookups_spent());
        assert!(resolved_prefix(&path(MAX_RESOLVED)).is_some());
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn the_system_links_into_private_name_no_other_place() {
        let mac = cfg!(target_os = "macos");
        let same = |a: &str, b: &str| same_spelled(Path::new(a), Path::new(b));
        assert_eq!(
            same("/private/var/folders/x/T/a", "/var/folders/x/T/a"),
            mac
        );
        assert_eq!(same("/tmp/a/p*", "/private/tmp/a/p*"), mac);
        assert_eq!(same("/private/etc/hosts", "/etc/hosts"), mac);
        assert!(same("/home/u/a", "/home/u/a"));
        for (a, b) in [
            ("/private/tmp/b", "/tmp/a"),
            ("/private/home/u", "/home/u"),
            ("/private/vars/x", "/vars/x"),
            ("/private", "/"),
            ("/home/u/private/tmp", "/home/u/tmp"),
        ] {
            assert!(!same(a, b), "{a} {b}");
        }
        let verbatim = (Path::new(r"\\?\C:\x\p*"), Path::new(r"C:\x\p*"));
        assert!(same_spelled_on(verbatim.0, verbatim.1, true));
        assert!(!same_spelled_on(verbatim.0, verbatim.1, false));
        assert!(!same_spelled_on(verbatim.0, Path::new(r"C:\y\p*"), true));
        // A temporary folder without a link in it reads as spelled: no second reading. Windows may spell
        // it with a short name (`C:\Users\RUNNER~1`), which does read as another place.
        let mut temp = std::env::temp_dir();
        if cfg!(windows) {
            let real = crate::localfs::canonicalize(&temp).unwrap();
            temp = std::path::PathBuf::from(&*crate::localfs::without_verbatim(
                &real.to_string_lossy(),
            ));
        }
        let temp = temp.join(format!("spelled-{}", std::process::id()));
        std::fs::create_dir_all(&temp).unwrap();
        assert_eq!(resolved_prefix(&temp.join("p*")), None);
        std::fs::remove_dir_all(&temp).unwrap();
    }

    const HOME: &str = "/home/u";

    fn class(path: &str) -> Class {
        classify_with_homes(path, &[HOME.to_string()])
    }

    #[test]
    fn transcripts_and_the_state_key_are_hard_denies() {
        for p in [
            "/home/u/.claude/projects/-home-u-proj/abc.jsonl",
            "/home/u/.claude/plugins/data/safe-ai-skill-stbr/key",
            "~/.claude/plugins/data/safe-ai-skill-safe-ai-skill/key",
        ] {
            assert!(class(p).is_hard(), "{p}");
        }
        for p in [
            "/home/u/.claude/plugins/data/safe-ai-skill-stbr/audit.jsonl",
            "/home/u/proj/src/key",
            "/home/u/.claude/settings.json",
        ] {
            assert!(!class(p).is_hard(), "{p}");
        }
        assert!(is_hard_tree("~/.claude/projects", &["/home/u".to_string()]));
    }

    const SESSION: &str = "0b6f2a3c-1d2e-4f5a-8b9c-0123456789ab";

    #[test]
    fn a_sessions_saved_tool_output_is_readable_and_the_rest_of_the_tree_is_not() {
        let homes = [HOME.to_string()];
        let tool = format!("/home/u/.claude/projects/-home-u-p/{SESSION}/tool-results");
        for p in [
            format!("{tool}/toolu_01AbC.txt"),
            format!("{tool}/b2x9k4m1q.txt"),
            format!("{tool}/toolu_01AbC.json"),
            format!("{tool}/Mixed_Case_1.TXT"),
            format!("~/.claude/projects/-home-u-p/{SESSION}/tool-results/x.txt"),
            format!(
                "/x/.CLAUDE/Projects/-p/{}/TOOL-RESULTS/x.txt",
                SESSION.to_uppercase()
            ),
        ] {
            assert_eq!(class(&p), Class::Plain, "{p}");
            assert!(!is_claude_secret(&p, &homes), "{p}");
        }
        assert!(!is_hard_tree(&tool, &homes));
        for p in [
            // The transcripts and every other file Claude Code keeps there.
            format!("/home/u/.claude/projects/-home-u-p/{SESSION}.jsonl"),
            format!("/home/u/.claude/projects/-home-u-p/{SESSION}/subagents/agent-a.jsonl"),
            format!("/home/u/.claude/projects/-home-u-p/{SESSION}/subagents/tool-results/x"),
            format!("/home/u/.claude/projects/-home-u-p/{SESSION}/custom-title.json"),
            "/home/u/.claude/projects/-home-u-p/sessions-index.json".to_string(),
            // A tool-results directory at another depth, or below a non-session name.
            "/home/u/.claude/projects/-home-u-p/tool-results/x.txt".to_string(),
            "/home/u/.claude/projects/tool-results/x.txt".to_string(),
            format!("/home/u/.claude/projects/-home-u-p/{SESSION}x/tool-results/x.txt"),
            format!("/home/u/.claude/projects/{SESSION}/tool-results/x.txt"),
            // Claude Code's persisted hook output (a `systemMessage` is the user's).
            format!("{tool}/hook-{SESSION}-0-systemMessage.txt"),
            format!("{tool}/HOOK-{SESSION}-0-SYSTEMMESSAGE.TXT"),
            format!("{tool}/hoo\u{212A}-{SESSION}-0-additionalContext.txt"),
            format!("{tool}/renamed_systemmessage.txt"),
            format!("{tool}/sub/hook-x.txt"),
            // A name Claude Code never writes there, or a nested path.
            format!("{tool}/handback-x.txt"),
            format!("{tool}/prompt-{SESSION}.md"),
            format!("{tool}/notes.md"),
            format!("{tool}/a.b.txt"),
            format!("{tool}/x"),
            format!("{tool}/.txt"),
            format!("{tool}/x y.txt"),
            format!("{tool}/sub/x.txt"),
            // A `..` step, even one that stays inside.
            format!("{tool}/../../{SESSION}.jsonl"),
            format!("{tool}/../custom-title.json"),
            format!("{tool}/../tool-results/x.txt"),
            format!("{tool}/a/../x.txt"),
            // This could name `..` in some shells.
            format!("{tool}/.?/.?/{SESSION}.jsonl"),
            format!("{tool}/.*"),
            format!("/home/u/.claude/projects/*/{SESSION}/tool-results/x.txt"),
            // Another projects tree below one.
            format!("{tool}/.claude/projects/-q/{SESSION}.jsonl"),
        ] {
            assert!(class(&p).is_hard(), "{p}: {:?}", class(&p));
            assert!(is_claude_secret(&p, &homes), "{p}");
        }
        for d in [
            "/home/u/.claude/projects".to_string(),
            "/home/u/.claude/projects/-home-u-p".to_string(),
            format!("/home/u/.claude/projects/-home-u-p/{SESSION}"),
            format!("/home/u/.claude/projects/-home-u-p/{SESSION}/subagents"),
            format!("{tool}/sub"),
        ] {
            assert!(is_hard_tree(&d, &homes), "{d}");
        }
        // A recursive reader that follows links could leave a tool-results directory.
        assert!(is_transcript_tree(&tool, &homes));
        assert_eq!(projects_place(&tool, &homes), Projects::ToolOutput);
        assert_eq!(projects_place("/home/u/proj", &homes), Projects::Outside);
    }

    #[test]
    fn claude_codes_model_facing_saved_files_are_readable_and_a_system_message_is_not() {
        let homes = [HOME.to_string()];
        let tool = format!("/home/u/.claude/projects/-home-u-p/{SESSION}/tool-results");
        // As Claude Code 2.1.330 names them: a subagent report kept at compaction, a long prompt
        // read from a file, and model-facing hook output over 10,000 characters.
        let msg = "7c1e2d3a-4b5c-4d6e-8f70-9a1b2c3d4e5f";
        let hook = "6b164db3-f135-429d-9875-e88016f82638-SessionStart";
        let hash = "9f87acde3d061a6d6911f1301569c318";
        for name in [
            format!("handback-{msg}.txt"),
            format!("prompt-{msg}.txt"),
            format!("hook-{hook}-{hash}-additionalContext.txt"),
            format!("hook-SessionStart-{msg}-{hash}-additionalContext.txt"),
            format!("hook-{hook}-late-2-{hash}-additionalContext.txt"),
            format!("hook-{hook}-{hash}-stdout.txt"),
            format!("hook-{hook}-{hash}-initialUserMessage.txt"),
            format!("HANDBACK-{}.TXT", msg.to_uppercase()),
        ] {
            let p = format!("{tool}/{name}");
            assert_eq!(class(&p), Class::Plain, "{p}");
            assert!(!is_claude_secret(&p, &homes), "{p}");
        }
        for name in [
            // A hook `systemMessage` is the user's, in any case and any shape.
            format!("hook-{hook}-{hash}-systemMessage.txt"),
            format!("hook-{hook}-{hash}-SYSTEMMESSAGE.txt"),
            format!("hook-add-dir-{msg}-0-{hash}-systemMessage.txt"),
            format!("handback-{msg}-systemmessage.txt"),
            // Shapes Claude Code does not write.
            format!("hook-{hook}-{hash}-other.txt"),
            format!("hook-{hook}-9f87acde-stdout.txt"),
            format!("hook-{hook}-{hash}x-stdout.txt"),
            format!("hook--{hash}-stdout.txt"),
            format!("hook-{hook}--{hash}-stdout.txt"),
            format!("hook-{hash}-stdout.txt"),
            format!("hook-{hook}-{hash}-stdout.txt.bak"),
            format!("hook-{hook}-{hash}-stdout.json"),
            format!("hook-{hook}.x-{hash}-stdout.txt"),
            "handback-notauuid.txt".to_string(),
            format!("handback-{msg}.json"),
            format!("handback-{msg}-x.txt"),
            format!("prompt-{msg}.md"),
            format!("xprompt-{msg}.txt"),
            format!("prompt-{}.txt", &msg[1..]),
        ] {
            let p = format!("{tool}/{name}");
            assert!(class(&p).is_hard(), "{p}: {:?}", class(&p));
            assert!(is_claude_secret(&p, &homes), "{p}");
        }
    }

    #[test]
    fn a_projects_auto_memory_is_readable() {
        let homes = [HOME.to_string()];
        let memory = "/home/u/.claude/projects/-home-u-p/memory";
        for p in [
            format!("{memory}/MEMORY.md"),
            format!("{memory}/feedback_testing.md"),
            format!("{memory}/sub/x.md"),
            format!("{memory}/tool-results/x.txt"),
            "~/.claude/projects/x/memory/MEMORY.md".to_string(),
            "/x/.CLAUDE/PROJECTS/-p/MEMORY/memory.MD".to_string(),
        ] {
            assert_eq!(class(&p), Class::Plain, "{p}");
            assert!(!is_claude_secret(&p, &homes), "{p}");
        }
        assert!(!is_hard_tree(memory, &homes));
        assert!(is_transcript_tree(memory, &homes));
        assert_eq!(projects_place(memory, &homes), Projects::Memory);
        for p in [
            format!("{memory}/../{SESSION}.jsonl"),
            format!("{memory}/../memory/MEMORY.md"),
            format!("{memory}/.?/{SESSION}.jsonl"),
            format!("{memory}/.*"),
            "/home/u/.claude/projects/memory/MEMORY.md".to_string(),
            format!("/home/u/.claude/projects/-home-u-p/{SESSION}/memory/MEMORY.md"),
            format!("{memory}/.claude/projects/-q/{SESSION}.jsonl"),
            format!("{memory}/x/{SESSION}.jsonl").replace("/memory/", "/memories/"),
        ] {
            assert!(class(&p).is_hard(), "{p}: {:?}", class(&p));
            assert!(is_claude_secret(&p, &homes), "{p}");
        }
    }

    #[test]
    fn env_class_names_any_case_and_dir() {
        for p in [
            ".env",
            ".ENV",
            ".Env.Local",
            "/srv/app/.env.production",
            "prod.env",
            "config/Staging.ENV",
            ".envrc",
            ".dev.vars",
            ".dev.vars.staging",
            ".varlock-frozen-env",
            "/home/u/.config/solana/cli/config.yml",
            "~/.config/solana/cli/config.yml",
        ] {
            assert_eq!(class(p), Class::Env, "{p}");
        }
    }

    /// The env walk's test never drops a name that classifies as env: every env form, in any case,
    /// the long `s` that folds to one, and the names normalising rewrites. Each of its tests alone
    /// keeps a name that classifies as env, so dropping any one of them drops that name.
    #[test]
    fn a_name_the_env_walk_skips_never_classifies_as_env() {
        for name in [
            ".env",
            ".envrc",
            ".dev.vars",
            ".varlock-frozen-env",
            ".env.local",
            ".dev.vars.prod",
            "prod.env",
            "PROD.ENV",
            ".Env.Local",
            ".dev.var\u{17F}",
            ".env.",
            ".env:stream",
            ".env.schema.bak",
        ] {
            assert_eq!(classify(name), Class::Env, "{name}");
            assert!(may_be_env_name(name), "{name}");
        }
        for name in [
            ".env.example",
            ".env.template",
            ".env.schema",
            ".ENV.SCHEMA",
        ] {
            assert_ne!(classify(name), Class::Env, "{name}");
            assert!(may_be_env_name(name), "{name}");
        }
        for (only, name) in [
            (0, ".env"),
            (1, ".dev.vars"),
            (2, r"C:\.config\solana\cli\config.yml"),
            (3, "$CLAUDE_CONFIG_DIR/../.config/solana/cli/config.yml"),
            (4, "~/.config/solana/cli/config.yml"),
        ] {
            assert_eq!(classify(name), Class::Env, "{name}");
            // Only this test holds: without it, the walk would skip an env name.
            let clauses = env_name_clauses(name);
            let held: Vec<usize> = (0..clauses.len()).filter(|i| clauses[*i]).collect();
            assert_eq!(held, vec![only], "{name}: {clauses:?}");
        }
        for name in [
            "f00001.json",
            "README.md",
            "Cargo.toml",
            "id.json",
            "app.key",
        ] {
            assert_ne!(classify(name), Class::Env, "{name}");
            assert!(!may_be_env_name(name), "{name}");
        }
    }

    #[test]
    fn windows_forms_normalise() {
        for p in [
            r"C:\p\.env",
            r"C:\p\.ENV.local",
            ".env::$DATA",
            ".env:stream",
            r"c:\p\.env. ",
            ".env.",
            "/a/b/../.env",
            "/a/.env/.",
        ] {
            assert_eq!(class(p), Class::Env, "{p}");
        }
    }

    #[test]
    fn a_backslash_separates_on_windows_or_after_a_drive_or_unc_prefix() {
        // Windows paths are recognised on every host.
        assert_eq!(normalize(r"C:\P\.Env", None), "c:/p/.env");
        assert_eq!(normalize(r"c:\a\..\.env", None), "c:/.env");
        assert_eq!(normalize(r"\\srv\share\.env", None), "/srv/share/.env");
        assert!(class(r"C:\Users\u\.ssh\id_rsa").is_hard());
        assert!(class(r"D:\x\.claude\projects\-p\t.jsonl").is_hard());
        assert!(class(r"%USERPROFILE%\.claude\projects\-p\t.jsonl").is_hard());
        // As a hook joins it to its cwd.
        assert!(class(r"/home/u/p/%USERPROFILE%\.aws\credentials").is_hard());
        // A search pattern holding backslashes is not a path elsewhere.
        let regex = r"transcript\|\.claude/projects\|memory";
        let in_project = format!("/home/u/p/{regex}");
        if cfg!(windows) {
            assert!(class(&in_project).is_hard());
        } else {
            assert_eq!(normalize(regex, None), regex.to_ascii_lowercase());
            assert_eq!(class(&in_project), Class::Plain);
            assert_eq!(class(r"/home/u/p/\.ssh/id_rsa"), Class::Plain);
            assert_eq!(normalize(r"a\..\b", None), r"a\..\b");
        }
    }

    #[cfg(windows)]
    #[test]
    fn every_backslash_separates_on_windows() {
        assert_eq!(normalize(r"a\b\..\.env", None), "a/.env");
        assert!(class(r"\Users\u\.claude\projects\-p\t.jsonl").is_hard());
        assert!(class(r"\Users\u\.ssh\id_rsa").is_hard());
    }

    #[test]
    fn templates_and_schema() {
        for p in [
            ".env.example",
            "/p/.ENV.SAMPLE",
            ".env.template",
            ".env.dist",
        ] {
            assert_eq!(class(p), Class::Template, "{p}");
        }
        assert_eq!(class(".env.schema"), Class::Schema);
        assert_eq!(class("/p/sub/.ENV.SCHEMA"), Class::Schema);
        for p in [".env.schema.bak", ".env.schema.local", ".env.local"] {
            assert_eq!(class(p), Class::Env, "{p}");
        }
    }

    #[test]
    fn data_dir_reach_of_directories() {
        let homes = ["/home/u".to_string()];
        let reach = |d: &str| data_dir_reach(d, &homes);
        for d in [
            "/home/u/.claude/plugins/data/safe-ai-skill-stbr",
            "/home/u/.claude/plugins/data/safe-ai-skill-stbr/sub",
            "/x/.claude/plugins/data/safe-ai-skill-a/",
        ] {
            assert_eq!(reach(d), Some(DataDirReach::Inside), "{d}");
        }
        for d in [
            "/home/u/.claude/plugins/data",
            "/home/u/.claude/plugins",
            "/home/u/.claude",
            "/home/u",
            "/",
        ] {
            assert_eq!(reach(d), Some(DataDirReach::Above), "{d}");
        }
        for d in [
            "/home/u/dev/app",
            "/home/u/.claude/plugins/data/other-plugin",
            "/home/u/dev/app/src/plugins/data",
            "/home/u/dev/app/plugins/data/safe-ai-skill-x",
        ] {
            assert_eq!(reach(d), None, "{d}");
        }
    }

    #[test]
    fn hard_deny_names_and_trees() {
        for p in [
            "wallet-keypair.json",
            "/x/Deploy-Keypair.JSON",
            "/home/u/.config/solana/id.json",
            "~/.config/solana/devnet.json",
            "/home/u/.config/solana/cli/other.yml",
            "/home/u/.ssh/id_ed25519",
            "~/.ssh/id_rsa",
            "/home/u/.superstack/config.json",
            "/home/u/.config/varlock/cache/x",
            "/home/u/.varlock/keys",
            "/home/u/.config/solana/../solana/id.json",
            "/root/.config/solana/id.json",
            ".config/solana/id.json",
            "/Users/x/.ssh/id_ecdsa",
            "/home/u/.\u{17F}sh/id_rsa",
            "wallet-\u{212A}eypair.json",
        ] {
            assert!(class(p).is_hard(), "{p}: {:?}", class(p));
        }
        assert_eq!(class("/home/u/.ssh/id_ed25519.pub"), Class::Plain);
        assert_eq!(class("/home/u/.ssh/known_hosts"), Class::Plain);
    }

    #[test]
    fn suspects_and_plain() {
        assert_eq!(class("/p/id.json"), Class::Suspect(Suspect::IdJson));
        assert_eq!(class("server.PEM"), Class::Suspect(Suspect::PemKey));
        assert_eq!(class("tls.key"), Class::Suspect(Suspect::PemKey));
        for p in [
            "/p/src/main.rs",
            "README.md",
            ".env/lib/site.py",
            "environment.ts",
            "dotenv.js",
            "",
        ] {
            assert_eq!(class(p), Class::Plain, "{p}");
        }
    }

    /// Every text of up to five of these characters that [`is_folded`] takes as it is stays as it is part
    /// by part too.
    #[test]
    fn a_path_with_nothing_to_fold_is_the_path_itself() {
        const MARKS: [char; 12] = [
            'a', 'B', '/', '.', '~', '$', '*', ' ', ':', '\\', '%', '\u{17F}',
        ];
        let mut texts = vec![String::new()];
        let mut plain = 0;
        for _ in 0..5 {
            let longer = texts
                .iter()
                .flat_map(|text| MARKS.map(|mark| format!("{text}{mark}")));
            texts = longer.collect();
            for text in texts.iter().filter(|text| is_folded(text)) {
                plain += 1;
                assert_eq!(fold_parts(text, Some("/home/u")), *text);
            }
        }
        assert!(plain > 5_000, "{plain}");
        assert!(is_folded("/Users/dev/app/src/f00001.min.js") && is_folded("src/.env"));
        for text in [
            "",
            "/",
            "~/x",
            "a/",
            "a//b",
            "a/./b",
            "a/../b",
            "a.",
            "C:/x",
            ".env::$DATA",
        ] {
            assert!(!is_folded(text), "{text}");
        }
    }

    #[test]
    fn normalize_folds_and_lowercases() {
        assert_eq!(normalize("/A/b/../C/./d", None), "/a/c/d");
        assert_eq!(normalize("~/x", Some("/home/u")), "/home/u/x");
        assert_eq!(normalize("~user/x", Some("/home/u")), "~user/x");
        assert_eq!(normalize("../../.env", None), "../../.env");
        assert_eq!(normalize("/../.env", None), "/.env");
        assert_eq!(normalize(r"C:\P\.Env", None), "c:/p/.env");
    }

    #[test]
    fn hard_trees_for_directory_searches() {
        let homes = [HOME.to_string()];
        for d in [
            "/home/u/.config/solana",
            "~/.ssh",
            "/home/u/.config/solana/cli",
        ] {
            assert!(is_hard_tree(d, &homes), "{d}");
        }
        for d in ["/home/u", "/home/u/.config", "/home/u/project"] {
            assert!(!is_hard_tree(d, &homes), "{d}");
        }
    }

    #[test]
    fn keypair_content_shapes() {
        let arr: Vec<String> = (0..64).map(|i| (i * 3 % 256).to_string()).collect();
        let json = format!("[{}]", arr.join(","));
        assert!(is_keypair_content(&json));
        assert!(is_keypair_content(&format!(
            "\n  {}\n",
            json.replace(',', ",\n ")
        )));
        let b58 = bs58::encode([7u8; 64]).into_string();
        assert!(is_keypair_content(&b58));
        let short: Vec<String> = (0..32).map(|i| i.to_string()).collect();
        assert!(!is_keypair_content(&format!("[{}]", short.join(","))));
        assert!(!is_keypair_content(&format!("{{\"k\": {json}}}")));
        assert!(!is_keypair_content(&bs58::encode([7u8; 32]).into_string()));
        let big: Vec<String> = (0..64).map(|_| "300".to_string()).collect();
        assert!(!is_keypair_content(&format!("[{}]", big.join(","))));
    }

    #[test]
    fn private_key_headers() {
        let body = "b3BlbnNzaC1rZXktdjEAAAAABG5vbmU=";
        assert!(has_private_key_block(&format!(
            "x\n-----BEGIN OPENSSH PRIVATE KEY-----\n{body}\n"
        )));
        assert!(has_private_key_block(&format!(
            "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\n{body}"
        )));
        assert!(!has_private_key_block("-----BEGIN RSA PRIVATE KEY-----"));
        assert!(!has_private_key_block(
            "const H = \"-----BEGIN PRIVATE KEY-----\";\nfn detect() {}"
        ));
        assert!(!has_private_key_block(
            "-----BEGIN CERTIFICATE-----\nPRIVATE KEY-----"
        ));
    }

    #[test]
    fn sniff_files() {
        let dir = std::env::temp_dir().join(format!("sp-sniff-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let arr: Vec<String> = (0..64).map(|i| i.to_string()).collect();
        let kp = dir.join("foo.json");
        std::fs::write(&kp, format!("[{}]", arr.join(","))).unwrap();
        assert_eq!(sniff(&kp, SNIFF_BYTES), Sniffed::Keypair);
        let pem = dir.join("k.pem");
        std::fs::write(
            &pem,
            "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0B\n",
        )
        .unwrap();
        assert_eq!(sniff(&pem, SNIFF_BYTES), Sniffed::PrivateKey);
        let cert = dir.join("c.pem");
        std::fs::write(&cert, "-----BEGIN CERTIFICATE-----\nMII\n").unwrap();
        assert_eq!(sniff(&cert, SNIFF_BYTES), Sniffed::Clean);
        let big = dir.join("big.json");
        std::fs::write(&big, vec![b' '; SNIFF_BYTES + 10]).unwrap();
        assert_eq!(sniff(&big, SNIFF_BYTES), Sniffed::TooLarge);
        let cut = dir.join("cut.md");
        let mut body = vec![b' '; SNIFF_BYTES - 40];
        body.extend_from_slice(
            b"\n-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0Z3VS5JJcds3xfn\n",
        );
        std::fs::write(&cut, body).unwrap();
        assert_eq!(sniff(&cut, SNIFF_BYTES), Sniffed::PrivateKey);
        assert_eq!(sniff(&dir.join("missing"), SNIFF_BYTES), Sniffed::Clean);
        assert_eq!(sniff(&dir, SNIFF_BYTES), Sniffed::Clean);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

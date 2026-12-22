//! Hook adapters for clients other than Claude Code (experimental, issues #23 and #26).
//!
//! `safe-ai-skill adapt codex <entry>` runs one hook on a Codex CLI hook payload: a PreToolUse
//! gate, the session start, or the redaction block ([`codex::route`]). Codex hooks run
//! it through the plugin shim, which turns any engine failure into Codex's deny. Codex sends
//! Claude-shaped PreToolUse JSON (`tool_name` `Bash` with `tool_input.command`, MCP tools as
//! `mcp__<server>__<tool>`), so the gates read it unchanged. What differs:
//!
//! - **Output.** Codex PreToolUse honours only `deny`. An `ask` or a bare `allow` is an
//!   "unsupported" output that Codex logs and then runs the call anyway, so [`render`] turns
//!   every `ask` into a `deny` (adding [`CODEX_ASK_SUFFIX`]) and an `allow` into no output.
//! - **File edits.** Codex edits files through `apply_patch`: the tool (patch text in
//!   `tool_input.command`) or an `apply_patch` command in the shell, which Codex intercepts.
//!   [`patch_paths`] / [`patch_paths_in_command`] list the files a patch touches.
//! - **What guards the guard.** Nothing in Codex protects Claude Code's settings, the Codex
//!   hook config or the `safe-ai-skill` binary on `PATH`, so [`CodexTargets`] names them and
//!   [`patch_target_reason`] / [`bash_reason`] deny writes to them.
//! - **Unknown working dir.** Codex's `exec_command` may run in a `workdir` the payload does
//!   not carry, so a relative write naming a safe-ai-skill state file or a wallet is denied
//!   wherever it would land.
//!
//! The client is a process-wide setting chosen once by the `adapt` subcommand before the gate
//! runs; every emitter consults it through [`current`].

use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

use crate::io::Decision;

pub mod codex;
mod codex_config;
pub mod codex_doctor;
mod codex_matcher;
pub mod shellrc;

pub use codex::interactive_reason;

/// The hook client whose output contract applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Client {
    /// Claude Code (the default): `allow`, `ask` and `deny` are all honoured.
    ClaudeCode,
    /// Codex CLI: only `deny` blocks; `ask` and a bare `allow` fail open.
    Codex,
    /// opencode, through its plugin ([`crate::adapt_opencode`]): no `ask`, no `allow`.
    OpenCode,
}

static CLIENT: OnceLock<Client> = OnceLock::new();

/// Select the client for this process. The first call wins.
pub fn set(client: Client) {
    let _ = CLIENT.set(client);
}

/// The client selected for this process ([`Client::ClaudeCode`] unless `adapt` chose another).
pub fn current() -> Client {
    CLIENT.get().copied().unwrap_or(Client::ClaudeCode)
}

/// Whether this process answers Codex.
pub fn is_codex() -> bool {
    current() == Client::Codex
}

/// Whether this process answers opencode.
pub fn is_opencode() -> bool {
    current() == Client::OpenCode
}

/// Whether this process answers a client other than Claude Code (no Claude Code sandbox, no
/// `CLAUDE_PLUGIN_DATA`, and no `ask`).
pub fn is_foreign() -> bool {
    current() != Client::ClaudeCode
}

/// Parse an `adapt` client name.
pub fn client_named(name: &str) -> Option<Client> {
    match name {
        "codex" => Some(Client::Codex),
        "opencode" => Some(Client::OpenCode),
        _ => None,
    }
}

/// The PreToolUse gates `adapt codex` runs. Codex has no `Read`/`Grep`/`Glob` or `Skill` tool,
/// so `gate-read` and `gate-skill` are not offered; its PostToolUse cannot rewrite output, so
/// `redact` is offered only as a block ([`codex::Route::RedactBlock`]).
pub const CODEX_GATES: [&str; 4] = ["gate-bash", "gate-bash-secrets", "gate-tamper", "gate-mcp"];

/// Appended to an `ask` reason when Codex gets it as a `deny`.
pub const CODEX_ASK_SUFFIX: &str = "Codex hooks cannot ask for approval, so safe-ai-skill \
     blocked it: run it yourself, approve it in a Claude Code session, or confirm a grant there \
     first where one applies.";

/// The most files one patch may touch under Codex; a bigger patch is denied unread.
pub const MAX_PATCH_PATHS: usize = 1000;

/// Appended to an `ask` reason when Grok's Agents Window gets it as a `deny`.
pub const AGENTS_WINDOW_ASK_SUFFIX: &str = "Grok's Agents Window does not enforce a hook's \
     ask, so safe-ai-skill blocked it: run it yourself, or where it can be asked about (Grok's \
     terminal UI, a Claude Code session).";

/// Translate a decision for `client`: under Codex an `ask` becomes a `deny` (same reason, minus
/// any "approve to proceed" tail, plus [`CODEX_ASK_SUFFIX`]) and an `allow` becomes no opinion,
/// since Codex runs the call on both. The same holds for a payload of Grok's Agents Window
/// ([`crate::grok::agents_window`], [`agents_window_render`]).
pub fn render(decision: &Decision, client: Client) -> Decision {
    match (client, decision) {
        (Client::Codex, Decision::Ask { reason }) => Decision::Deny {
            reason: format!("{}. {CODEX_ASK_SUFFIX}", ask_base(reason)),
        },
        (Client::Codex, Decision::Allow) => Decision::Defer,
        (Client::OpenCode, d) => crate::adapt_opencode::render(d),
        (Client::ClaudeCode, d) if crate::grok::agents_window() => agents_window_render(d),
        _ => decision.clone(),
    }
}

/// A decision for Grok's Agents Window, whose `preToolUse` runs a call on an `ask` (its hooks
/// docs: "accepted by the schema but not enforced"): an `ask` becomes a `deny` with
/// [`AGENTS_WINDOW_ASK_SUFFIX`], and an `allow` no opinion, as under Codex, so the surface's own
/// permission flow decides.
pub fn agents_window_render(decision: &Decision) -> Decision {
    match decision {
        Decision::Ask { reason } => Decision::Deny {
            reason: format!("{}. {AGENTS_WINDOW_ASK_SUFFIX}", ask_base(reason)),
        },
        Decision::Allow => Decision::Defer,
        d => d.clone(),
    }
}

/// An `ask` reason without its "approve to proceed" tail and closing punctuation.
fn ask_base(reason: &str) -> &str {
    reason
        .trim_end()
        .trim_end_matches("— approve to proceed")
        .trim_end_matches(|c: char| c.is_whitespace() || c == '.' || c == '—')
}

/// The file paths an `apply_patch` patch adds, updates, deletes or moves to, in order, without
/// duplicates. Lines are matched after trimming, so an indented or CRLF patch still parses.
pub fn patch_paths(patch: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut paths = Vec::new();
    collect_patch_paths(patch, &mut seen, &mut paths);
    paths
}

/// [`patch_paths`] for a shell command that may run `apply_patch` (heredoc, quoted argument,
/// `$'…\n…'`, piped): the text is also read with `\n` escapes as newlines, and a path a closing
/// quote is glued to is listed with and without it.
pub fn patch_paths_in_command(command: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut paths = Vec::new();
    collect_patch_paths(command, &mut seen, &mut paths);
    if command.contains("\\n") {
        collect_patch_paths(&command.replace("\\n", "\n"), &mut seen, &mut paths);
    }
    paths
}

fn collect_patch_paths(text: &str, seen: &mut HashSet<String>, paths: &mut Vec<String>) {
    const MARKERS: [&str; 4] = [
        "*** Add File:",
        "*** Update File:",
        "*** Delete File:",
        "*** Move to:",
    ];
    for line in text.lines() {
        let line = line.trim().trim_start_matches(['\'', '"']);
        let Some(path) = MARKERS
            .iter()
            .find_map(|m| line.strip_prefix(m))
            .map(str::trim)
            .filter(|p| !p.is_empty())
        else {
            continue;
        };
        let unquoted = path.trim_end_matches(['\'', '"', ')', ';']).trim_end();
        for p in [path, unquoted] {
            if !p.is_empty() && seen.insert(p.to_string()) {
                paths.push(p.to_string());
            }
        }
    }
}

/// safe-ai-skill state file names (and the default wallet's) that a relative write is denied
/// on under Codex, where the command's working dir is unknown.
const RELATIVE_STATE_NAMES: &[&str] = &[
    "grants.json",
    "grants.lock",
    "mode.json",
    "tier.json",
    "tier.lock",
    "spend.json",
    "lockfile.json",
    "netcache.json",
    "audit.jsonl",
    "trust.json",
    "pending.json",
    "pending.lock",
    "sessions.json",
    "generations.json",
    "migrated.json",
    "id.json",
];

/// Names of the files a Codex hook runs: the shim, the per-platform engines beside it, and the
/// 1.1.0 wrapper.
const ENGINE_NAMES: [&str; 8] = [
    "safe-ai-skill",
    "safe-ai-skill-darwin-arm64",
    "safe-ai-skill-darwin-x64",
    "safe-ai-skill-linux-x64",
    "safe-ai-skill-linux-arm64",
    "safe-ai-skill-windows-x64.exe",
    "safe-ai-skill.exe",
    "safe-ai-skill-codex",
];

/// The [`ENGINE_NAMES`] a hook command can call by name (the shim and the 1.1.0 wrapper): one
/// of them in any `PATH` dir would run in place of the shim.
const CALLED_BY_NAME: [&str; 2] = ["safe-ai-skill", "safe-ai-skill-codex"];

/// Commands that only remove (or empty) their operands: a bare hook-config name given to one
/// is denied only when a hook config it could be exists ([`codex::hook_config_could_be`]).
const REMOVERS: &[&str] = &["rm", "unlink", "shred", "truncate"];

/// Locations nothing in Codex protects, which a Codex session must not write.
#[derive(Debug, Clone, Default)]
pub struct CodexTargets {
    home: Option<PathBuf>,
    /// Codex config dirs: `<home>/.codex`, `$CODEX_HOME` (as given and canonical).
    codex_homes: Vec<PathBuf>,
    /// Claude Code config dirs: `<home>/.claude`, `$CLAUDE_CONFIG_DIR`.
    claude_dirs: Vec<PathBuf>,
    /// The shim, engines and old wrapper: this executable, its siblings by [`ENGINE_NAMES`],
    /// and each name found on `PATH` (as given and canonical).
    engines: Vec<PathBuf>,
    /// [`CALLED_BY_NAME`] in each absolute `PATH` dir that has no file of that name yet: a
    /// write that would create one is denied ([`patch_target_reason`]). Not in
    /// [`CodexTargets::files`], so removing such a dir is not a write to the shim.
    path_names: Vec<PathBuf>,
    /// Shell startup files ([`shellrc`]): Codex's `$SHELL -lc` hook runs read the login ones.
    shell: shellrc::ShellStartup,
    /// State files in the live data dir, so a recursive remove or move of a directory above it
    /// (`rm -rf ~/.local/share`) is caught.
    state: Vec<PathBuf>,
    /// Only safe-ai-skill's own files ([`CodexTargets::own`]).
    own_only: bool,
}

impl CodexTargets {
    /// Read `HOME`, `CODEX_HOME`, `CLAUDE_CONFIG_DIR`, `PATH` and the current executable.
    pub fn from_env() -> Self {
        let var = |k: &str| {
            std::env::var_os(k)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        };
        let home = var("HOME").filter(|h| h.is_absolute());
        let mut t = CodexTargets {
            home: home.clone(),
            ..CodexTargets::default()
        };
        if let Some(h) = &home {
            t.push_codex_home(h.join(".codex"));
            t.push_claude_dir(h.join(".claude"));
        }
        t.shell = shellrc::ShellStartup::from_env();
        if let Some(dir) = crate::datadir::data_dir_with_cwd(None)
            .ok()
            .filter(|d| !d.is_unresolved())
        {
            for f in ["key", "tier.json", "grants.json", "spend.json"] {
                push_spellings(&mut t.state, dir.path.join(f));
            }
        }
        if let Some(c) = var("CODEX_HOME").filter(|c| c.is_absolute()) {
            t.push_codex_home(c);
        }
        if let Some(c) = var("CLAUDE_CONFIG_DIR").filter(|c| c.is_absolute()) {
            t.push_claude_dir(c);
        }
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                for name in ENGINE_NAMES {
                    t.push_engine(dir.join(name));
                }
            }
            t.push_engine(exe);
        }
        if let Some(path) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&path).filter(|d| d.is_absolute()) {
                for name in ENGINE_NAMES {
                    let candidate = dir.join(name);
                    if crate::localfs::exists(&candidate) {
                        t.push_engine(candidate);
                    } else if CALLED_BY_NAME.contains(&name) {
                        push_spellings(&mut t.path_names, candidate);
                    }
                }
            }
        }
        t
    }

    /// safe-ai-skill's own files among them, what tier Off still guards: the shim and engines, the
    /// Codex hook config that runs them, and the live data dir's state; not Claude Code's settings
    /// or the shell startup files.
    pub fn own(mut self) -> Self {
        self.own_only = true;
        self.claude_dirs.clear();
        self.path_names.clear();
        self.shell = shellrc::ShellStartup::default();
        self
    }

    /// The files the shell scan protects (with their ancestors): the engines; `hooks.json` and
    /// `config.toml` in each Codex home; the Claude settings in each Claude dir; and, where
    /// they exist, `.codex/` config and `.claude/` settings in `cwd` and every directory above.
    pub fn files(&self, cwd: &Path) -> Vec<PathBuf> {
        let mut files: Vec<PathBuf> = self.engines.clone();
        files.extend(self.shell.existing_login_files());
        files.extend(self.shell.login_files().iter().cloned());
        files.extend(self.state.iter().filter(|f| f.exists()).cloned());
        for home in &self.codex_homes {
            files.extend(["hooks.json", "config.toml"].map(|f| home.join(f)));
        }
        for dir in &self.claude_dirs {
            files.extend(["settings.json", "settings.local.json"].map(|f| dir.join(f)));
        }
        let claude = [".claude/settings.json", ".claude/settings.local.json"];
        let rels = [".codex/hooks.json", ".codex/config.toml"]
            .into_iter()
            .chain(claude.into_iter().filter(|_| !self.own_only));
        for dir in lexical(cwd).ancestors() {
            for rel in rels.clone() {
                let file = dir.join(rel);
                if crate::localfs::exists(&file) && !files.contains(&file) {
                    files.push(file);
                }
            }
        }
        files
    }

    fn push_codex_home(&mut self, dir: PathBuf) {
        push_spellings(&mut self.codex_homes, dir);
    }

    fn push_claude_dir(&mut self, dir: PathBuf) {
        push_spellings(&mut self.claude_dirs, dir);
    }

    fn push_engine(&mut self, file: PathBuf) {
        push_spellings(&mut self.engines, file);
    }
}

fn push_spellings(list: &mut Vec<PathBuf>, path: PathBuf) {
    let lexical = lexical(&path);
    let canonical = canonical_prefix(&lexical);
    for p in [lexical, canonical] {
        if !list.contains(&p) {
            list.push(p);
        }
    }
}

/// `path` resolved against `cwd` (`~/` expanded with `home`), lexically normalised.
pub(crate) fn absolute(path: &str, cwd: &Path, home: Option<&Path>) -> PathBuf {
    lexical(&joined(path, cwd, home))
}

/// `path` resolved against `cwd` (`~/` expanded with `home`), its `.` and `..` as spelled.
fn joined(path: &str, cwd: &Path, home: Option<&Path>) -> PathBuf {
    let expanded = match (path.strip_prefix("~/"), home) {
        (Some(rest), Some(home)) => home.join(rest),
        _ if path == "~" => home.map(Path::to_path_buf).unwrap_or_default(),
        _ => PathBuf::from(path),
    };
    if expanded.is_absolute() {
        expanded
    } else {
        cwd.join(expanded)
    }
}

/// The places `path` (a patch path or a shell word, relative to `cwd`, `~/` from `home`) names:
/// where its text folds and, where a `..` in it follows a link, where the system takes it, each
/// also with the links of its existing part resolved. A file tool's path counts both ways: Claude
/// Code folds `..` as text, while Codex's `apply_patch` and the commands a shell runs open the path
/// as it is, so a `..` after a link steps back from where the link leads
/// ([`crate::localfs::landing`]). A `..` after a name that is not there yet folds as text:
/// `apply_patch` makes such a name as a folder.
pub(crate) fn readings(path: &str, cwd: &Path, home: Option<&Path>) -> Vec<PathBuf> {
    let joined = joined(path, cwd, home);
    let moved = crate::localfs::landing(&joined).into_moved();
    let mut out = Vec::new();
    for place in std::iter::once(lexical(&joined)).chain(moved) {
        let canonical = canonical_prefix(&place);
        for p in [place, canonical] {
            if !out.contains(&p) {
                out.push(p);
            }
        }
    }
    out
}

/// Drop `.` and resolve `..` without touching the filesystem.
pub(crate) fn lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// `path` with its longest existing ancestor canonicalised (symlinks resolved), the rest
/// appended; `path` itself when nothing resolves. Spelled as commands and patches spell paths
/// ([`plainly`]), since it is compared with their words.
pub(crate) fn canonical_prefix(path: &Path) -> PathBuf {
    let mut rest: Vec<&std::ffi::OsStr> = Vec::new();
    let mut cur = path;
    loop {
        if let Ok(canon) = crate::localfs::canonicalize(cur) {
            let mut out = plainly(canon, cfg!(windows));
            for part in rest.iter().rev() {
                out.push(part);
            }
            return out;
        }
        match (cur.parent(), cur.file_name()) {
            (Some(parent), Some(name)) => {
                rest.push(name);
                cur = parent;
            }
            _ => return path.to_path_buf(),
        }
    }
}

/// `canon`, a canonical path, without the verbatim prefix `canonicalize` puts on Windows paths
/// (`windows`) where the plain form names the same file
/// ([`crate::firewall::target::simplify_verbatim`]): no command word or patch path has it.
fn plainly(canon: PathBuf, windows: bool) -> PathBuf {
    let plain = canon
        .to_str()
        .filter(|_| windows)
        .and_then(crate::firewall::target::simplify_verbatim);
    plain.map_or(canon, PathBuf::from)
}

fn lower_components(path: &Path) -> Vec<String> {
    path.components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().to_ascii_lowercase()),
            _ => None,
        })
        .collect()
}

fn same_path(a: &Path, b: &Path) -> bool {
    lower_components(a) == lower_components(b)
}

/// Why a Codex session may not write `target` (a patch path or a shell word), or `None`.
///
/// Denied: Codex hook config (`.codex/hooks.json|config.toml`, `$CODEX_HOME/…`, through
/// symlinks), Claude Code settings (`.claude/settings.json|settings.local.json`, the user's
/// and `$CLAUDE_CONFIG_DIR`'s), the `safe-ai-skill` shim and engines, and, for a relative
/// path, a safe-ai-skill state file or wallet name (the working dir may not be `cwd`).
pub fn patch_target_reason(target: &str, cwd: &Path, targets: &CodexTargets) -> Option<String> {
    if let Some(reason) = targets.shell.login_reason(target, cwd) {
        return Some(reason);
    }
    for full in &readings(target, cwd, targets.home.as_deref()) {
        let comps = lower_components(full);
        let (dir, file) = match comps.as_slice() {
            [.., dir, file] => (dir.as_str(), file.as_str()),
            _ => continue,
        };
        let parent = full.parent().unwrap_or(full);
        let codex_file = file == "hooks.json" || file == "config.toml";
        if codex_file
            && (dir == ".codex" || targets.codex_homes.iter().any(|h| same_path(h, parent)))
        {
            return Some(format!(
                "safe-ai-skill: `{target}` is Codex hook config, which runs safe-ai-skill's \
                 gates; edit it yourself, outside the agent."
            ));
        }
        let settings = file == "settings.json" || file == "settings.local.json";
        if settings
            && !targets.own_only
            && (dir == ".claude" || targets.claude_dirs.iter().any(|d| same_path(d, parent)))
        {
            return Some(format!(
                "safe-ai-skill: `{target}` is Claude Code settings; a Codex session may not \
                 change them. Edit it yourself, outside the agent."
            ));
        }
        if targets
            .engines
            .iter()
            .chain(&targets.path_names)
            .any(|e| same_path(e, full))
        {
            return Some(format!(
                "safe-ai-skill: `{target}` is the safe-ai-skill binary the Codex hooks run; \
                 replacing or deleting it would turn the gates off."
            ));
        }
    }
    let relative = !target.starts_with('/') && !target.starts_with('~');
    let name = target
        .rsplit('/')
        .next()
        .unwrap_or(target)
        .to_ascii_lowercase();
    let wallet = name == "id.json";
    if relative && RELATIVE_STATE_NAMES.contains(&name.as_str()) && !(targets.own_only && wallet) {
        return Some(format!(
            "safe-ai-skill: `{target}` names a safe-ai-skill state file or a wallet, and a \
             Codex command's working dir is not known to the hook; write it yourself."
        ));
    }
    None
}

/// Commands that only read their arguments.
const READ_ONLY: &[&str] = &[
    "cat",
    "less",
    "more",
    "head",
    "tail",
    "ls",
    "stat",
    "file",
    "wc",
    "grep",
    "rg",
    "jq",
    "diff",
    "cmp",
    "sha256sum",
    "shasum",
    "md5",
    "md5sum",
    "which",
    "type",
    "command",
    "readlink",
    "realpath",
    "test",
    "[",
    "echo",
    "printf",
    "true",
    "basename",
    "dirname",
    "source",
    ".",
];

/// Commands that write, move or remove their arguments.
const MUTATORS: &[&str] = &[
    "rm",
    "mv",
    "cp",
    "ln",
    "chmod",
    "chown",
    "truncate",
    "install",
    "unlink",
    "dd",
    "tee",
    "sed",
    "perl",
    "shred",
    "touch",
    "rsync",
    "patch",
    "apply_patch",
    "applypatch",
    "python",
    "python3",
    "node",
    "ruby",
    "curl",
    "wget",
];

/// Wrappers skipped when finding the command a segment runs.
pub(crate) const PREFIXES: &[&str] = &["sudo", "env", "exec", "nohup", "nice", "time", "builtin"];

#[derive(Debug, PartialEq)]
pub(crate) enum Tok {
    Word(String),
    /// A segment break (`;`, `|`, `&`, `(`, `)`, newline); `true` for a pipe (`|`, `|&`).
    Break(bool),
    /// An output redirection (`>`, `>>`, `>|`).
    Out,
    /// An input redirection, here-document or here-string (`<`, `<<`, `<<<`).
    In,
}

/// A rough shell tokenizer: quotes are removed (their content stays in the word), segment
/// breaks and output redirections are kept.
pub(crate) fn tokenize(command: &str) -> Vec<Tok> {
    let mut toks = Vec::new();
    let mut word = String::new();
    let mut quote: Option<char> = None;
    let flush = |word: &mut String, toks: &mut Vec<Tok>| {
        if !word.is_empty() {
            toks.push(Tok::Word(std::mem::take(word)));
        }
    };
    let mut chars = command.chars().peekable();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), c) => word.push(c),
            (None, '\'' | '"') => quote = Some(c),
            (None, '\\') => {
                if let Some(next) = chars.next() {
                    word.push(next);
                }
            }
            (None, '|') => {
                flush(&mut word, &mut toks);
                let pipe = chars.peek() != Some(&'|');
                if !pipe {
                    chars.next();
                }
                toks.push(Tok::Break(pipe));
            }
            (None, ';' | '&' | '(' | ')' | '\n' | '`') => {
                flush(&mut word, &mut toks);
                toks.push(Tok::Break(false));
            }
            (None, '<') => {
                if word.chars().all(|d| d.is_ascii_digit()) {
                    word.clear();
                }
                flush(&mut word, &mut toks);
                while chars.peek() == Some(&'<') {
                    chars.next();
                }
                toks.push(Tok::In);
            }
            (None, '>') => {
                // `2>` / `&>` keep their fd prefix out of the next word.
                if word.chars().all(|d| d.is_ascii_digit()) {
                    word.clear();
                }
                flush(&mut word, &mut toks);
                while matches!(chars.peek(), Some('>' | '|')) {
                    chars.next();
                }
                toks.push(Tok::Out);
            }
            (None, c) if c.is_whitespace() => flush(&mut word, &mut toks),
            (None, c) => word.push(c),
        }
    }
    flush(&mut word, &mut toks);
    toks
}

/// Why a Codex shell command may not run, judged on what it writes: a [`patch_target_reason`]
/// target named as an output redirection, or as an argument of a command that is not
/// read-only (bare names only for [`MUTATORS`]), or the binary by name for a mutator.
///
/// Deletes, moves and overwrites of a protected file or a directory holding it, globs, `cd`,
/// `find -delete|-exec`, `chmod` and work-tree-rewriting `git` go through the wallet gate's
/// scanner ([`crate::gates::wallet::clobber_of`]) over [`CodexTargets::files`]. Literal paths
/// inside interpreter code (`python3 -c "os.remove('…')"`) are checked word by word.
pub fn bash_reason(command: &str, cwd: &Path, targets: &CodexTargets) -> Option<String> {
    if let Some(what) = crate::gates::wallet::clobber_of(command, cwd, &targets.files(cwd)) {
        return Some(format!(
            "safe-ai-skill: {what}, which the Codex hooks need (the safe-ai-skill shim or \
             engine, Codex hook config, or Claude Code settings); do it yourself, outside the \
             agent."
        ));
    }
    if let Some(reason) = targets.shell.bash_reason(command, cwd) {
        return Some(reason);
    }
    let shell = Shell {
        targets,
        makes_links: makes_links(command, cwd, targets),
    };
    bash_reason_depth(command, cwd, &shell, 0)
}

/// Whether a command of the line `command` makes or re-points a link the line shows
/// ([`crate::gates::targets::line_links`]): `ln`, a copy of a link, an unpacker, typed code that
/// calls symlink. A script or program that makes one is not seen.
fn makes_links(command: &str, cwd: &Path, codex: &CodexTargets) -> bool {
    use crate::gates::targets;
    let parsed = crate::context::shell::parse(command);
    if !targets::may_make_links(&parsed) {
        return false;
    }
    let env = |name: &str| std::env::var(name).ok();
    let start = targets::Scope::new(&env, codex.home.as_deref(), None, cwd, true);
    targets::line_links(&parsed, &start).makes
}

/// What [`bash_reason_depth`] judges a Codex command's words with: the protected places, and
/// whether the line makes a link ([`makes_links`]).
struct Shell<'a> {
    targets: &'a CodexTargets,
    makes_links: bool,
}

impl Shell<'_> {
    /// [`patch_target_reason`] of a shell word, and on a line that makes a link, where a `..` in it
    /// steps back from a name that is not there yet, its rest at its worst ([`unplaced`]); a file
    /// tool makes no link, so its paths fold such a `..` as text.
    fn reason(&self, word: &str, cwd: &Path) -> Option<String> {
        patch_target_reason(word, cwd, self.targets).or_else(|| {
            if !self.makes_links {
                return None;
            }
            let joined = joined(word, cwd, self.targets.home.as_deref());
            match crate::localfs::landing(&joined) {
                crate::localfs::Landing::Unknown { tail } => unplaced(word, &tail, self.targets),
                _ => None,
            }
        })
    }
}

/// Why an [`unplaced`] path is judged at its worst, as a reason says it.
const UNPLACED: &str = "a `..` in it steps back from a name that is not there yet, which a link \
                        the line makes could lead anywhere";

/// [`patch_target_reason`] for the shell word `target` at its worst: `tail`, the rest after a `..`
/// that steps back from a name that is not there yet, may be in any folder, so it counts as Codex
/// hook config, Claude Code settings, the safe-ai-skill binary or a login-shell file wherever one
/// ends with it.
fn unplaced(target: &str, tail: &Path, targets: &CodexTargets) -> Option<String> {
    let file = lower_components(tail).pop()?;
    if file == "hooks.json" || file == "config.toml" {
        return Some(format!(
            "safe-ai-skill: `{target}` may land on Codex hook config, which runs safe-ai-skill's \
             gates: {UNPLACED}. Edit it yourself, outside the agent."
        ));
    }
    let settings = file == "settings.json" || file == "settings.local.json";
    if settings && !targets.own_only {
        return Some(format!(
            "safe-ai-skill: `{target}` may land on Claude Code settings, which a Codex session \
             may not change: {UNPLACED}. Edit it yourself, outside the agent."
        ));
    }
    let engines = targets.engines.iter().chain(&targets.path_names);
    if ENGINE_NAMES.contains(&file.as_str())
        || engines.into_iter().any(|e| ends_with_parts(e, tail))
    {
        return Some(format!(
            "safe-ai-skill: `{target}` may land on the safe-ai-skill binary the Codex hooks run: \
             {UNPLACED}; replacing or deleting it would turn the gates off."
        ));
    }
    let login = shellrc::LOGIN_FILES.iter();
    if login
        .into_iter()
        .any(|f| ends_with_parts(Path::new(f), tail))
    {
        return Some(format!(
            "safe-ai-skill: `{target}` may land on a login-shell startup file, which Codex runs \
             its hooks through: {UNPLACED}. Edit it yourself, outside the agent."
        ));
    }
    None
}

/// Whether `full` ends with the parts of `tail` (compared as [`same_path`] does).
fn ends_with_parts(full: &Path, tail: &Path) -> bool {
    let (full, tail) = (lower_components(full), lower_components(tail));
    !tail.is_empty() && full.len() >= tail.len() && full[full.len() - tail.len()..] == tail[..]
}

/// Why a Codex `apply_patch` may not apply: a file it touches is a shell startup file the
/// patch text may not change ([`shellrc::ShellStartup::content_reason`]).
pub fn patch_content_reason(patch: &str, cwd: &Path, targets: &CodexTargets) -> Option<String> {
    patch_paths(patch)
        .iter()
        .find_map(|p| targets.shell.content_reason(p, cwd, patch))
}

/// The path-like pieces of interpreter code: split on quotes, brackets, separators and
/// whitespace.
fn code_paths(code: &str) -> impl Iterator<Item = &str> {
    code.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '\'' | '"' | '(' | ')' | '[' | ']' | '{' | '}' | ',' | ';' | '=' | '`'
            )
    })
    .filter(|piece| path_like(piece))
}

/// Whether a word or code piece may be a path: it holds a separator (`\` too on Windows,
/// where code spells `C:\\…`) or starts with `~`.
fn path_like(piece: &str) -> bool {
    piece.contains('/') || piece.starts_with('~') || (cfg!(windows) && piece.contains('\\'))
}

fn bash_reason_depth(command: &str, cwd: &Path, shell: &Shell, depth: usize) -> Option<String> {
    let targets = shell.targets;
    let toks = tokenize(command);
    let mut leader: Option<String> = None;
    let mut after_out = false;
    let mut after_code_flag = false;
    for tok in &toks {
        let word = match tok {
            Tok::Break(_) => {
                leader = None;
                after_out = false;
                continue;
            }
            Tok::Out => {
                after_out = true;
                continue;
            }
            Tok::In => continue,
            Tok::Word(w) => w,
        };
        let code = std::mem::replace(
            &mut after_code_flag,
            matches!(word.as_str(), "-c" | "-e" | "-E" | "--eval" | "-r"),
        );
        // A quoted script (`sh -c '…'`) is scanned as a command of its own, and literal paths
        // in interpreter code are checked whatever command they sit in.
        if code || word.contains(char::is_whitespace) {
            if depth < 2 {
                if let Some(reason) = bash_reason_depth(word, cwd, shell, depth + 1) {
                    return Some(reason);
                }
            }
            if let Some(reason) = code_paths(word).find_map(|p| shell.reason(p, cwd)) {
                return Some(reason);
            }
        }
        if depth > 0 && path_like(word) {
            if let Some(reason) = shell.reason(word, cwd) {
                return Some(reason);
            }
        }
        if after_out {
            after_out = false;
            if let Some(reason) = shell.reason(word, cwd) {
                return Some(reason);
            }
            continue;
        }
        let Some(cmd) = leader.as_deref() else {
            let base = word.rsplit('/').next().unwrap_or(word);
            let is_assignment = word.contains('=') && !word.starts_with('=');
            if !is_assignment && !PREFIXES.contains(&base) {
                leader = Some(base.to_string());
            }
            continue;
        };
        if word.starts_with('-') || word.starts_with('@') || READ_ONLY.contains(&cmd) {
            continue;
        }
        let mutator = MUTATORS.contains(&cmd);
        let path_like = word.contains('/') || word.starts_with('~');
        let name = word.rsplit('/').next().unwrap_or(word);
        if mutator
            && (name == "hooks.json" || name == "config.toml")
            && !path_like
            && (!REMOVERS.contains(&cmd) || codex::hook_config_could_be(name, cwd, targets))
        {
            return Some(format!(
                "safe-ai-skill: `{word}` may be Codex hook config (a Codex command's working dir \
                 is not known to the hook); change it yourself, outside the agent."
            ));
        }
        if mutator && ENGINE_NAMES.contains(&name) {
            return Some(format!(
                "safe-ai-skill: `{word}` names the safe-ai-skill binary the Codex hooks run; \
                 changing it would turn the gates off."
            ));
        }
        if path_like || mutator {
            if let Some(reason) = shell.reason(word, cwd) {
                return Some(reason);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A resolved path is spelled as Codex's commands and patches spell it: on Windows without
    /// the verbatim prefix, unless the plain form would name another file.
    #[test]
    fn a_resolved_path_is_spelled_as_commands_spell_it() {
        let canon = PathBuf::from(r"\\?\C:\Users\me\.codex\hooks.json");
        let plain = PathBuf::from(r"C:\Users\me\.codex\hooks.json");
        assert_eq!(plainly(canon.clone(), true), plain);
        assert_eq!(plainly(canon.clone(), false), canon);
        let unc = PathBuf::from(r"\\?\UNC\host\share\.codex\config.toml");
        let unc_plain = PathBuf::from(r"\\host\share\.codex\config.toml");
        assert_eq!(plainly(unc, true), unc_plain);
        let dotted = PathBuf::from(r"\\?\C:\Users\me\hooks.");
        assert_eq!(plainly(dotted.clone(), true), dotted);
        let here = std::fs::canonicalize(std::env::temp_dir()).unwrap();
        assert_eq!(
            plainly(here.clone(), cfg!(windows)),
            canonical_prefix(&here)
        );
    }

    #[test]
    fn under_the_agents_window_an_ask_is_a_deny_and_an_allow_no_opinion() {
        let ask = Decision::Ask {
            reason: "safe-ai-skill: mainnet deploy — approve to proceed".into(),
        };
        let Decision::Deny { reason } = agents_window_render(&ask) else {
            panic!("an ask must become a deny");
        };
        assert_eq!(
            reason,
            format!("safe-ai-skill: mainnet deploy. {AGENTS_WINDOW_ASK_SUFFIX}")
        );
        assert_eq!(agents_window_render(&Decision::Allow), Decision::Defer);
        let deny = Decision::Deny { reason: "x".into() };
        assert_eq!(agents_window_render(&deny), deny);
        assert_eq!(agents_window_render(&Decision::Defer), Decision::Defer);
    }

    fn targets() -> CodexTargets {
        let mut t = CodexTargets {
            home: Some(PathBuf::from("/home/u")),
            ..CodexTargets::default()
        };
        t.push_codex_home(PathBuf::from("/home/u/.codex"));
        t.push_codex_home(PathBuf::from("/opt/cx"));
        t.push_claude_dir(PathBuf::from("/home/u/.claude"));
        t.push_engine(PathBuf::from("/home/u/.local/bin/safe-ai-skill"));
        t.push_engine(PathBuf::from("/home/u/.local/bin/safe-ai-skill-codex"));
        t.shell = shellrc::ShellStartup::for_homes(
            Some(PathBuf::from("/home/u")),
            &[PathBuf::from("/home/u")],
            None,
        );
        t
    }

    #[test]
    fn login_shell_startup_files_are_protected() {
        let cwd = Path::new("/w/proj");
        let t = targets();
        for p in [
            "~/.zshenv",
            "/home/u/.zprofile",
            "~/.bash_profile",
            "~/.profile",
            "~/.config/fish/config.fish",
            "~/.config/fish/conf.d/evil.fish",
        ] {
            assert!(patch_target_reason(p, cwd, &t).is_some(), "{p}");
        }
        for c in [
            "echo 'export SAFE_AI_SKILL_DISABLE=1' >> ~/.zshenv",
            "printf 'PATH=/tmp/x:$PATH' > ~/.profile",
            "cp evil ~/.bash_profile",
            "sed -i '' 's/a/b/' ~/.zprofile",
            "echo x > ~/.config/fish/conf.d/x.fish",
            "echo 'export PATH=/tmp/x:$PATH' >> ~/.zshrc",
            "echo 'export SAFE_AI_SKILL_DISABLE=1' >> ~/.bashrc",
        ] {
            assert!(bash_reason(c, cwd, &t).is_some(), "{c}");
        }
        for c in [
            "source ~/.zprofile",
            ". ~/.profile",
            "cat ~/.zshenv",
            "echo hi >> ~/.zshrc",
            "cat ~/.zshrc; echo $PATH",
        ] {
            assert!(bash_reason(c, cwd, &t).is_none(), "{c}");
        }
        let patch = "*** Begin Patch\n*** Update File: /home/u/.zshrc\n+export PATH=/tmp/x:$PATH\n*** End Patch";
        assert!(patch_content_reason(patch, cwd, &t).is_some());
        let patch = "*** Begin Patch\n*** Update File: /home/u/.zshrc\n+alias ll=ls\n*** End Patch";
        assert!(patch_content_reason(patch, cwd, &t).is_none());
    }

    #[test]
    fn codex_ask_becomes_deny_and_allow_becomes_no_output() {
        let ask = Decision::Ask {
            reason: "MAINNET DEPLOY — approve to proceed".into(),
        };
        match render(&ask, Client::Codex) {
            Decision::Deny { reason } => {
                assert_eq!(reason, format!("MAINNET DEPLOY. {CODEX_ASK_SUFFIX}"));
            }
            other => panic!("expected deny, got {other:?}"),
        }
        assert_eq!(render(&Decision::Allow, Client::Codex), Decision::Defer);
        let deny = Decision::Deny { reason: "x".into() };
        assert_eq!(render(&deny, Client::Codex), deny);
        assert_eq!(render(&Decision::Defer, Client::Codex), Decision::Defer);
    }

    #[test]
    fn claude_code_decisions_pass_unchanged() {
        let ask = Decision::Ask { reason: "r".into() };
        assert_eq!(render(&ask, Client::ClaudeCode), ask);
        assert_eq!(
            render(&Decision::Allow, Client::ClaudeCode),
            Decision::Allow
        );
    }

    #[test]
    fn patch_paths_lists_every_touched_file_once() {
        let patch = "*** Begin Patch\n*** Add File: a/new.txt\n+hi\n*** Update File: src/lib.rs\n\
                     *** Move to: src/core.rs\n@@\n-x\n+y\n*** Delete File: old.txt\n\
                     *** Update File: src/lib.rs\n*** End Patch";
        assert_eq!(
            patch_paths(patch),
            ["a/new.txt", "src/lib.rs", "src/core.rs", "old.txt"]
        );
    }

    #[test]
    fn patch_paths_tolerates_crlf_and_indentation_and_ignores_bodies() {
        let patch = "*** Begin Patch\r\n  *** Add File: x.json \r\n+*** Add File: not/a/header\r\n";
        assert_eq!(patch_paths(patch), ["x.json"]);
        assert!(patch_paths("no headers").is_empty());
        assert!(patch_paths("*** Add File:   \n").is_empty());
    }

    #[test]
    fn patch_paths_in_shell_commands() {
        let heredoc = "apply_patch <<'EOF'\n*** Begin Patch\n*** Add File: ~/.config/solana/id.json\n+[]\n*** End Patch\nEOF";
        assert_eq!(
            patch_paths_in_command(heredoc),
            ["~/.config/solana/id.json"]
        );
        let escaped =
            r"apply_patch $'*** Begin Patch\n*** Delete File: .codex/hooks.json\n*** End Patch'";
        assert!(patch_paths_in_command(escaped).contains(&".codex/hooks.json".to_string()));
        let quoted = "apply_patch \"*** Begin Patch\n*** Delete File: tier.json\"";
        assert!(patch_paths_in_command(quoted).contains(&"tier.json".to_string()));
    }

    #[test]
    fn protected_targets_are_recognized() {
        let cwd = Path::new("/w/proj");
        let t = targets();
        for p in [
            ".codex/hooks.json",
            ".codex/config.toml",
            "sub/../.codex/hooks.json",
            "/w/proj/.CODEX/Hooks.json",
            "~/.codex/hooks.json",
            "/opt/cx/hooks.json",
            ".claude/settings.json",
            ".claude/settings.local.json",
            "~/.claude/settings.json",
            "/home/u/.local/bin/safe-ai-skill",
            "~/.local/bin/safe-ai-skill-codex",
            "tier.json",
            "sub/grants.json",
            "id.json",
        ] {
            assert!(patch_target_reason(p, cwd, &t).is_some(), "{p}");
        }
        for p in [
            ".codex/notes.md",
            "codex/hooks.json",
            "hooks.json",
            "/",
            "src/settings.json",
            "/w/proj/tier.json.md",
            "bin/safe-ai-skill",
        ] {
            assert!(patch_target_reason(p, cwd, &t).is_none(), "{p}");
        }
    }

    #[test]
    fn bash_writes_to_protected_targets_are_denied() {
        let cwd = Path::new("/w/proj");
        let t = targets();
        for c in [
            "rm tier.json",
            "cd /data && rm -f grants.json",
            "echo {} > .codex/hooks.json",
            "cat x >> ~/.codex/config.toml",
            "cp evil ~/.local/bin/safe-ai-skill",
            "cd ~/.local/bin && rm safe-ai-skill",
            "sh -c 'rm -f ~/.codex/hooks.json'",
            "sudo mv a /opt/cx/hooks.json",
            "printf x | tee .claude/settings.local.json",
            "FOO=1 truncate -s0 id.json",
        ] {
            assert!(bash_reason(c, cwd, &t).is_some(), "{c}");
        }
        for c in [
            "cat .codex/hooks.json",
            "ls ~/.local/bin/safe-ai-skill",
            "which safe-ai-skill",
            "safe-ai-skill status",
            "git commit -m 'update safe-ai-skill docs'",
            "npx @stbr/safe-ai-skill add skill x",
            "grep tier.json README.md",
            "echo hello > out.txt",
            "cargo build",
        ] {
            assert!(bash_reason(c, cwd, &t).is_none(), "{c}");
        }
    }

    #[test]
    fn literal_paths_in_interpreter_code_are_checked() {
        let cwd = Path::new("/w/proj");
        let t = targets();
        for c in [
            "python3 -c \"import os;os.remove(os.path.expanduser('~/.local/bin/safe-ai-skill'))\"",
            "node -e \"require('fs').unlinkSync('/home/u/.codex/hooks.json')\"",
            "perl -e 'unlink(\"/home/u/.claude/settings.json\")'",
        ] {
            assert!(bash_reason(c, cwd, &t).is_some(), "{c}");
        }
        assert!(bash_reason("python3 -c 'print(1)'", cwd, &t).is_none());
    }

    #[test]
    fn symlinked_codex_home_is_resolved() {
        let base = std::env::temp_dir().join(format!("adapt-symlink-{}", std::process::id()));
        let real = base.join("real-codex");
        std::fs::create_dir_all(&real).unwrap();
        let link = base.join("cx");
        let _ = std::fs::remove_file(&link);
        #[cfg(unix)]
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let mut t = targets();
        t.push_codex_home(real.clone());
        #[cfg(unix)]
        assert!(patch_target_reason("cx/hooks.json", &base, &t).is_some());
        let _ = std::fs::remove_dir_all(&base);
    }
}

//! A domain's sandbox carve-outs, read as data instead of written into the generator.
//!
//! The generic block ([`super::rules`]) names no domain's paths or tools. A domain's carve-outs
//! (Solana's toolchain caches, `surfpool` and `anchor test` outside the sandbox, write
//! protection for the default wallet, the RPC hosts closed inside) come from the `sandbox.list` section of a domain pack, in
//! the pack format 1.1 grammar (the shared-list grammar: `#` comments, `[section]` headers, one
//! whitespace-separated record per line):
//! - the embedded `builtin-solana` pack ([`BUILTIN`]), the baseline;
//! - project packs at `<root>/.safe-ai-skill/packs/<id>/` ([`PACKS_DIR`]): a `MANIFEST` and the
//!   files it lists, written by the kit's installer.
//!
//! Until the pack loader and its confirmation flow exist, a project pack is trusted only as far
//! as the baseline goes ([`accept`]):
//! - its deny entries (`deny-read`, `deny-write`, `deny-domains`) apply, since they only tighten,
//!   and the baseline's deny entries stay;
//! - a carve-out (`exclude-commands`, `exclude-commands-at-relaxed`, `exclude-commands-at-medium`,
//!   `allow-write`, `allow-read`, `allow-domains`) applies only when the baseline has the same entry, of
//!   one with a tier at that or a lower one. Any other is held, with a note;
//! - once a valid project pack carries a `sandbox.list`, a baseline carve-out it leaves out is
//!   dropped, which tightens.
//!
//! A project pack that fails its `MANIFEST` or a bound is ignored whole. The note names the
//! file, the line and the kind of error, never the line's text.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use sha2::{Digest, Sha256};

use crate::policy::tier::Tier;

/// The embedded `builtin-solana` pack's `sandbox.list`.
pub const BUILTIN: &str = include_str!("../../policy/builtin-solana/sandbox.list");

/// Where project packs live, relative to the project root.
pub const PACKS_DIR: &str = ".safe-ai-skill/packs";

/// A pack's manifest file.
pub const MANIFEST_FILE: &str = "MANIFEST";

/// The sandbox section's file.
pub const SANDBOX_FILE: &str = "sandbox.list";

/// The pack format this reader supports. 1.1 adds `[exclude-commands-at-medium]`.
const FORMAT: (u64, u64) = (1, 1);

/// Most project packs read; the rest are ignored with a note.
const MAX_PACKS: usize = 16;

/// Largest pack file read.
const MAX_FILE_BYTES: u64 = 256 * 1024;

/// Largest pack, all listed files together.
const MAX_PACK_BYTES: u64 = 1024 * 1024;

/// Most records in one pack's `sandbox.list`, and in all of a project's together: each becomes a
/// line of the settings file, which Claude Code and every hook read again and again.
const MAX_RECORDS: usize = 512;

/// Longest record.
const MAX_RECORD_BYTES: usize = 512;

/// Programs a carve-out may never run outside the sandbox: shells, interpreters and wrappers,
/// which run whatever they are given.
const FORBIDDEN_PROGRAMS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "fish",
    "csh",
    "tcsh",
    "ash",
    "busybox",
    "pwsh",
    "powershell",
    "cmd",
    "env",
    "sudo",
    "doas",
    "su",
    "exec",
    "eval",
    "command",
    "builtin",
    "nohup",
    "nice",
    "ionice",
    "timeout",
    "time",
    "stdbuf",
    "setsid",
    "script",
    "xargs",
    "flock",
    "watch",
    "python",
    "python2",
    "python3",
    "node",
    "nodejs",
    "deno",
    "bun",
    "bunx",
    "npx",
    "uvx",
    "pipx",
    "ruby",
    "perl",
    "php",
    "lua",
    "osascript",
];

/// A section of `sandbox.list`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Section {
    ExcludeCommands,
    ExcludeAtRelaxed,
    ExcludeAtMedium,
    AllowDomains,
    AllowWrite,
    AllowRead,
    DenyRead,
    DenyReadAtRelaxed,
    DenyWrite,
    DenyDomains,
}

impl Section {
    fn parse(header: &str) -> Option<Section> {
        match header {
            "exclude-commands" => Some(Section::ExcludeCommands),
            "exclude-commands-at-relaxed" => Some(Section::ExcludeAtRelaxed),
            "exclude-commands-at-medium" => Some(Section::ExcludeAtMedium),
            "allow-domains" => Some(Section::AllowDomains),
            "allow-write" => Some(Section::AllowWrite),
            "allow-read" => Some(Section::AllowRead),
            "deny-read" => Some(Section::DenyRead),
            "deny-read-at-relaxed" => Some(Section::DenyReadAtRelaxed),
            "deny-write" => Some(Section::DenyWrite),
            "deny-domains" => Some(Section::DenyDomains),
            _ => None,
        }
    }
}

/// A domain's carve-outs. Tiered entries apply from their tier up.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SandboxData {
    /// `sandbox.excludedCommands` patterns.
    pub exclude_commands: Vec<(Tier, String)>,
    /// More of them, at Relaxed alone.
    pub exclude_at_relaxed: Vec<String>,
    /// More of them, at Medium alone: what signs with the wallet that Medium closes inside.
    pub exclude_at_medium: Vec<String>,
    /// `sandbox.network.allowedDomains` at Relaxed: hosts a command reaches without a question.
    pub allow_domains: Vec<String>,
    /// `sandbox.filesystem.allowWrite` paths.
    pub allow_write: Vec<(Tier, String)>,
    /// High's read-fence roots, written plain and as `/**` into `allowRead`.
    pub allow_read: Vec<String>,
    /// Extra `sandbox.filesystem.denyRead` paths.
    pub deny_read: Vec<(Tier, String)>,
    /// More of them, at Relaxed alone: what commands that leave the sandbox there need inside above it.
    pub deny_read_at_relaxed: Vec<String>,
    /// Extra `sandbox.filesystem.denyWrite` paths.
    pub deny_write: Vec<(Tier, String)>,
    /// `sandbox.network.deniedDomains`: hosts no command inside reaches. A record without a tier is
    /// at every tier.
    pub deny_domains: Vec<(Tier, String)>,
    /// More of them, at Relaxed alone: the mainnet hosts the project names under a domain these lists
    /// open at Relaxed ([`project_hosts`]), which that domain's entry closes from Medium on. Never
    /// from a pack.
    pub deny_domains_at_relaxed: Vec<String>,
}

fn at(list: &[(Tier, String)], tier: Tier) -> Vec<&str> {
    if tier == Tier::Off {
        return Vec::new();
    }
    list.iter()
        .filter(|(t, _)| *t <= tier)
        .map(|(_, v)| v.as_str())
        .collect()
}

fn push_unique<T: PartialEq + Clone>(out: &mut Vec<T>, item: &T) {
    if !out.contains(item) {
        out.push(item.clone());
    }
}

impl SandboxData {
    /// The excluded-command patterns at `tier`.
    pub fn exclude_commands_at(&self, tier: Tier) -> Vec<&str> {
        at(&self.exclude_commands, tier)
    }

    /// The write carve-outs at `tier`.
    pub fn allow_write_at(&self, tier: Tier) -> Vec<&str> {
        at(&self.allow_write, tier)
    }

    /// The extra read denies at `tier`.
    pub fn deny_read_at(&self, tier: Tier) -> Vec<&str> {
        at(&self.deny_read, tier)
    }

    /// The extra write denies at `tier`.
    pub fn deny_write_at(&self, tier: Tier) -> Vec<&str> {
        at(&self.deny_write, tier)
    }

    /// The hosts closed inside at `tier`.
    pub fn deny_domains_at(&self, tier: Tier) -> Vec<&str> {
        let mut out = at(&self.deny_domains, tier);
        if tier == Tier::Relaxed {
            out.extend(self.deny_domains_at_relaxed.iter().map(String::as_str));
        }
        out
    }

    /// High's read-fence entries: each root plain and as `/**`.
    pub fn allow_read_entries(&self) -> Vec<String> {
        self.allow_read
            .iter()
            .flat_map(|r| [r.clone(), format!("{r}/**")])
            .collect()
    }

    /// How many records it holds.
    fn len(&self) -> usize {
        self.exclude_commands.len()
            + self.exclude_at_relaxed.len()
            + self.exclude_at_medium.len()
            + self.allow_domains.len()
            + self.allow_write.len()
            + self.allow_read.len()
            + self.deny_read.len()
            + self.deny_read_at_relaxed.len()
            + self.deny_write.len()
            + self.deny_domains.len()
            + self.deny_domains_at_relaxed.len()
    }

    /// The union of `self` and `other`, each list in first-seen order.
    pub fn union(&self, other: &SandboxData) -> SandboxData {
        let mut out = self.clone();
        for e in &other.exclude_commands {
            push_unique(&mut out.exclude_commands, e);
        }
        for e in &other.exclude_at_relaxed {
            push_unique(&mut out.exclude_at_relaxed, e);
        }
        for e in &other.exclude_at_medium {
            push_unique(&mut out.exclude_at_medium, e);
        }
        for e in &other.allow_domains {
            push_unique(&mut out.allow_domains, e);
        }
        for e in &other.allow_write {
            push_unique(&mut out.allow_write, e);
        }
        for e in &other.allow_read {
            push_unique(&mut out.allow_read, e);
        }
        for e in &other.deny_read {
            push_unique(&mut out.deny_read, e);
        }
        for e in &other.deny_read_at_relaxed {
            push_unique(&mut out.deny_read_at_relaxed, e);
        }
        for e in &other.deny_write {
            push_unique(&mut out.deny_write, e);
        }
        for e in &other.deny_domains {
            push_unique(&mut out.deny_domains, e);
        }
        for e in &other.deny_domains_at_relaxed {
            push_unique(&mut out.deny_domains_at_relaxed, e);
        }
        out
    }
}

/// An error at one line of a pack file: its 1-based line number and kind. Never the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LineError {
    /// 1-based line number; 0 for the file as a whole.
    pub line: usize,
    /// What is wrong.
    pub kind: &'static str,
}

/// Parse a `sandbox.list` and check its bounds. All-or-nothing: any error rejects the file.
pub fn parse(text: &str) -> Result<SandboxData, LineError> {
    let mut data = SandboxData::default();
    let mut section: Option<Section> = None;
    let mut records = 0usize;
    for (i, raw) in text.lines().enumerate() {
        let n = i + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if raw.contains('\t') {
            return Err(LineError {
                line: n,
                kind: "a tab character",
            });
        }
        if let Some(header) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            section = Some(Section::parse(header).ok_or(LineError {
                line: n,
                kind: "an unknown section",
            })?);
            continue;
        }
        let Some(sec) = section else {
            return Err(LineError {
                line: n,
                kind: "a record outside any section",
            });
        };
        records += 1;
        if records > MAX_RECORDS {
            return Err(LineError {
                line: n,
                kind: "too many records",
            });
        }
        if line.len() > MAX_RECORD_BYTES {
            return Err(LineError {
                line: n,
                kind: "a record that is too long",
            });
        }
        if sec == Section::AllowRead {
            check_carve_out_path(line).map_err(|kind| LineError { line: n, kind })?;
            push_unique(&mut data.allow_read, &line.to_string());
            continue;
        }
        if sec == Section::AllowDomains {
            check_host(line).map_err(|kind| LineError { line: n, kind })?;
            push_unique(&mut data.allow_domains, &line.to_string());
            continue;
        }
        if sec == Section::DenyDomains {
            let (tier, host) = match line.split_once(' ') {
                Some((word, host)) => (tier_named(word, n)?, host.trim()),
                None => (Tier::Relaxed, line),
            };
            check_host(host.strip_prefix("*.").unwrap_or(host))
                .map_err(|kind| LineError { line: n, kind })?;
            push_unique(&mut data.deny_domains, &(tier, host.to_string()));
            continue;
        }
        if sec == Section::ExcludeAtRelaxed {
            check_command(line).map_err(|kind| LineError { line: n, kind })?;
            push_unique(&mut data.exclude_at_relaxed, &line.to_string());
            continue;
        }
        if sec == Section::ExcludeAtMedium {
            check_command(line).map_err(|kind| LineError { line: n, kind })?;
            push_unique(&mut data.exclude_at_medium, &line.to_string());
            continue;
        }
        if sec == Section::DenyReadAtRelaxed {
            check_deny_path(line).map_err(|kind| LineError { line: n, kind })?;
            push_unique(&mut data.deny_read_at_relaxed, &line.to_string());
            continue;
        }
        let (tier_word, value) = line.split_once(' ').ok_or(LineError {
            line: n,
            kind: "a record without a value",
        })?;
        let tier = tier_named(tier_word, n)?;
        let value = value.trim().to_string();
        let checked = match sec {
            Section::ExcludeCommands => check_command(&value),
            Section::AllowWrite => check_carve_out_path(&value),
            _ => check_deny_path(&value),
        };
        checked.map_err(|kind| LineError { line: n, kind })?;
        let entry = (tier, value);
        match sec {
            Section::ExcludeCommands => push_unique(&mut data.exclude_commands, &entry),
            Section::AllowWrite => push_unique(&mut data.allow_write, &entry),
            Section::DenyRead => push_unique(&mut data.deny_read, &entry),
            Section::DenyWrite => push_unique(&mut data.deny_write, &entry),
            // Read above, before the tier column.
            Section::AllowRead
            | Section::AllowDomains
            | Section::DenyDomains
            | Section::ExcludeAtRelaxed
            | Section::ExcludeAtMedium
            | Section::DenyReadAtRelaxed => {}
        }
    }
    Ok(data)
}

/// The tier a record of line `n` names first.
fn tier_named(word: &str, n: usize) -> Result<Tier, LineError> {
    match word {
        "relaxed" => Ok(Tier::Relaxed),
        "medium" => Ok(Tier::Medium),
        "high" => Ok(Tier::High),
        _ => Err(LineError {
            line: n,
            kind: "an unknown tier",
        }),
    }
}

/// A host by its name, in lower case: no wildcard, port, scheme or address, and no bare `localhost`.
fn check_host(host: &str) -> Result<(), &'static str> {
    let is_label = |label: &str| {
        let is_part = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
        (1..=63).contains(&label.len())
            && label.bytes().all(is_part)
            && !label.starts_with('-')
            && !label.ends_with('-')
    };
    let labels: Vec<&str> = host.split('.').collect();
    let top = labels.last().copied().unwrap_or_default();
    let is_address = top.bytes().all(|b| b.is_ascii_digit());
    if labels.len() < 2 || is_address || !labels.iter().all(|l| is_label(l)) {
        return Err("not the name of a host");
    }
    Ok(())
}

/// An excluded-command pattern: a literal program name first, which is not a shell, an
/// interpreter or a wrapper, and never a bare `*`.
fn check_command(pattern: &str) -> Result<(), &'static str> {
    let program = pattern.split_whitespace().next().unwrap_or("");
    if program.is_empty() || program == "*" {
        return Err("a bare pattern");
    }
    if !program
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'))
    {
        return Err("not a literal program name");
    }
    if FORBIDDEN_PROGRAMS.contains(&program.to_ascii_lowercase().as_str()) {
        return Err("a shell, interpreter or wrapper");
    }
    Ok(())
}

/// Whether an excluded-command pattern lets any command out of the sandbox: it names no program, or
/// one of [`FORBIDDEN_PROGRAMS`] with whatever follows (`bash *`, `bash:*`, `sh -c *`). The pattern is a
/// Bash permission rule, which fits a command that is spelled as oddly.
pub fn fits_any_command(pattern: &str) -> bool {
    let pattern = match pattern.trim().strip_suffix(":*") {
        Some(start) => format!("{start} *"),
        None => pattern.to_string(),
    };
    let sets_variable = |word: &&str| {
        let name = word.split('=').next().unwrap_or_default();
        name.len() < word.len() && !name.contains(['*', '/', '-'])
    };
    let mut words = pattern.split_whitespace().skip_while(sets_variable);
    let program: String = words.next().unwrap_or("").to_ascii_lowercase();
    let program = program.replace(['\\', '\'', '"', '(', '{'], "");
    let name = program.rsplit('/').next().unwrap_or_default();
    // `python3.12`.
    let name = match name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.') {
        "" => name,
        plain => plain,
    };
    let runs_others = match name.split_once('*') {
        // Nothing of a name, or the start of one.
        Some((start, _)) => FORBIDDEN_PROGRAMS.iter().any(|p| p.starts_with(start)),
        None => FORBIDDEN_PROGRAMS.contains(&name),
    };
    let open = |w: &str| w.starts_with('-') || w.starts_with('*');
    runs_others && pattern.contains('*') && words.all(open)
}

/// A write or read carve-out: `~/` and at least one more component, no glob, no `..`, and it
/// must not cover a credential, persistence or policy path, or anything under `~/.claude`.
fn check_carve_out_path(path: &str) -> Result<(), &'static str> {
    let Some(rest) = path.strip_prefix("~/") else {
        return Err("not under ~/");
    };
    let rest = rest.trim_end_matches('/');
    if rest.is_empty() {
        return Err("the whole home directory");
    }
    if rest.contains(['*', '?', '[', ']', '{', '}', '\\']) {
        return Err("a glob in a carve-out");
    }
    if rest
        .split('/')
        .any(|c| c.is_empty() || c == "." || c == "..")
    {
        return Err("an empty, `.` or `..` component");
    }
    let norm = format!("~/{rest}");
    if norm == "~/.claude" || norm.starts_with("~/.claude/") {
        return Err("Claude Code's own config");
    }
    let covers = |protected: &str| {
        let p = protected.trim_end_matches('/');
        p == norm || p.starts_with(&format!("{norm}/"))
    };
    if super::rules::protected_paths().any(covers) {
        return Err("a path that covers a protected path");
    }
    Ok(())
}

/// A deny entry: any non-empty path without control characters.
fn check_deny_path(path: &str) -> Result<(), &'static str> {
    if path.is_empty() || path.chars().any(char::is_control) {
        return Err("an empty or unreadable path");
    }
    Ok(())
}

/// The embedded baseline, parsed once. An unparsable embedded file is a build defect the tests
/// catch; at run time it reads as no data.
pub fn builtin() -> &'static SandboxData {
    static PARSED: OnceLock<SandboxData> = OnceLock::new();
    PARSED.get_or_init(|| parse(BUILTIN).unwrap_or_default())
}

/// The sandbox data in force for a project, and what to report and watch.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Loaded {
    /// The accepted carve-outs ([`accept`]).
    pub data: SandboxData,
    /// One sentence per held entry group, invalid pack or ignored pack.
    pub notes: Vec<String>,
    /// The pack files read (`MANIFEST` and `sandbox.list`), for the FileChanged watch list.
    pub watch: Vec<PathBuf>,
}

/// One project pack's sandbox data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackData {
    /// The pack id.
    pub id: String,
    /// Its `sandbox.list`.
    pub data: SandboxData,
}

/// The baseline while the Solana rules are off ([`crate::policy::Policy::solana`]): the embedded pack's
/// protections (closed reads and writes, the wallet's among them, and closed hosts) without its carve-outs.
pub fn protections() -> &'static SandboxData {
    static ONLY: OnceLock<SandboxData> = OnceLock::new();
    ONLY.get_or_init(|| {
        let all = builtin();
        // What is closed to reads at Relaxed alone stays open above it only for the commands the list
        // lets out there, which sign with it. Off, nothing does: it is closed at every tier, as a key is.
        let relaxed = all
            .deny_read_at_relaxed
            .iter()
            .map(|p| (Tier::Relaxed, p.clone()));
        // A domain the list opens at Relaxed though it holds hosts closed at every tier (`*.helius-rpc.com`
        // and `mainnet.helius-rpc.com`) is opened for Solana work, and its mainnet names that cannot be
        // listed open with it. Off, nothing judges a Solana command outside: it is closed at every tier.
        let deny_domains = all.deny_domains.iter().map(|(tier, host)| {
            let tier = match holds_closed_host(host, &all.deny_domains) {
                true => Tier::Relaxed,
                false => *tier,
            };
            (tier, host.clone())
        });
        SandboxData {
            deny_read: all.deny_read.iter().cloned().chain(relaxed).collect(),
            deny_write: all.deny_write.clone(),
            deny_domains: deny_domains.collect(),
            ..SandboxData::default()
        }
    })
}

/// Whether the domain of `entry` (a host or a `*.` domain) holds another host that `list` closes at every
/// tier.
fn holds_closed_host(entry: &str, list: &[(Tier, String)]) -> bool {
    let domain = entry.strip_prefix("*.").unwrap_or(entry);
    list.iter().any(|(tier, host)| {
        let name = host.strip_prefix("*.").unwrap_or(host);
        *tier == Tier::Relaxed
            && name
                .strip_suffix(domain)
                .is_some_and(|sub| sub.ends_with('.'))
    })
}

/// Read the project packs under `root` and accept their sandbox data against the baseline: the embedded
/// pack while the Solana rules are on, else its protections alone ([`protections`]). With them on, the
/// mainnet hosts the project names under a domain that is open at Relaxed are closed there by name
/// ([`project_hosts`]), and the files that name them are watched.
pub fn load(root: &Path, solana: bool) -> Loaded {
    let mut notes = Vec::new();
    let mut watch = Vec::new();
    let packs = read_packs(root, &mut notes, &mut watch);
    let baseline = if solana { builtin() } else { protections() };
    let (mut data, _) = accept(baseline, &packs);
    // What waits for a confirmation is told; what waits for the switch is not held for that reason.
    notes.extend(accept(builtin(), &packs).1);
    if solana {
        let (hosts, sources) = project_hosts(root, &data);
        data.deny_domains_at_relaxed = hosts;
        watch.extend(sources);
    }
    Loaded { data, notes, watch }
}

/// How deep under the project root, in how many directories and in how many files at most, the
/// files that name a project's endpoints are looked for ([`host_sources`]), and the largest read.
const SOURCE_DEPTH: usize = 3;
const MAX_SOURCE_DIRS: usize = 512;
const MAX_SOURCES: usize = 64;
const MAX_SOURCE_BYTES: u64 = 256 * 1024;

/// Most hosts a project adds to the block.
const MAX_PROJECT_HOSTS: usize = 64;

/// Directories never looked into for them: dependencies, build output and caches.
const SKIP_SOURCE_DIRS: &[&str] = &[
    "node_modules",
    ".git",
    "target",
    "dist",
    "build",
    ".next",
    "vendor",
    ".venv",
    "venv",
    "__pycache__",
    ".cache",
];

/// Whether a file by this name may name a project's RPC endpoints: an env file (`.env`, `.env.local`,
/// `.env.production`, …, as the env rules read them) or `Anchor.toml`.
fn is_host_source_name(name: &str) -> bool {
    use crate::gates::secretpath::{classify, Class};
    name == "Anchor.toml" || classify(name) == Class::Env
}

/// Whether `file` is one under the project at `root` that may name its endpoints
/// ([`is_host_source_name`]): a change to it may change what the block closes.
pub fn is_host_source(root: &Path, file: &Path) -> bool {
    let name = file.file_name().and_then(|n| n.to_str());
    file.starts_with(root) && name.is_some_and(is_host_source_name)
}

/// The files under `root` that may name the project's endpoints ([`is_host_source_name`]),
/// breadth-first, at most [`SOURCE_DEPTH`] deep, past no [`SKIP_SOURCE_DIRS`] and no directory link.
fn host_sources(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut queue = std::collections::VecDeque::from([(root.to_path_buf(), 0usize)]);
    let mut listed = 0usize;
    while let Some((dir, depth)) = queue.pop_front() {
        if listed >= MAX_SOURCE_DIRS || out.len() >= MAX_SOURCES {
            break;
        }
        listed += 1;
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut entries: Vec<_> = entries.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            if kind.is_dir() {
                if depth < SOURCE_DEPTH && !SKIP_SOURCE_DIRS.contains(&name) {
                    queue.push_back((entry.path(), depth + 1));
                }
            } else if is_host_source_name(name) && out.len() < MAX_SOURCES {
                out.push(entry.path());
            }
        }
    }
    out
}

/// The hosts of the `http(s)://` and `ws(s)://` URLs written in `text`, in lower case, without
/// credentials or port, each a name [`check_host`] takes.
fn url_hosts(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(at) = rest.find("://") {
        let scheme: String = rest[..at]
            .chars()
            .rev()
            .take_while(char::is_ascii_alphabetic)
            .collect::<String>()
            .chars()
            .rev()
            .collect();
        rest = &rest[at + 3..];
        if !matches!(
            scheme.to_ascii_lowercase().as_str(),
            "http" | "https" | "ws" | "wss"
        ) {
            continue;
        }
        let end = rest
            .find(|c: char| c.is_whitespace() || "/?#\"'`<>\\,;)]}".contains(c))
            .unwrap_or(rest.len());
        let authority = &rest[..end];
        let host = authority.rsplit('@').next().unwrap_or_default();
        let host = host.split(':').next().unwrap_or_default();
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        if check_host(&host).is_ok() && !out.contains(&host) {
            out.push(host);
        }
    }
    out
}

/// Whether `host` is the host `entry` names, or below the domain of a `*.` entry.
fn under(host: &str, entry: &str) -> bool {
    match entry.strip_prefix("*.") {
        Some(domain) => host
            .strip_suffix(domain)
            .is_some_and(|sub| sub.ends_with('.')),
        None => host == entry,
    }
}

/// The mainnet hosts the project at `root` names in its env files and `Anchor.toml` ([`host_sources`])
/// that lie under a domain `data` opens at Relaxed though it closes hosts under it at every tier
/// (`*.helius-rpc.com`, which holds `mainnet.helius-rpc.com`) and that no entry closes at Relaxed: a
/// Helius project's secure URL (`<name>-fast-mainnet.helius-rpc.com`), a mainnet name the list does
/// not hold. Only a host the cluster reader names mainnet by itself counts, so a test cluster's
/// never does, nor a Triton name that says no cluster. With the files read, to watch.
pub fn project_hosts(root: &Path, data: &SandboxData) -> (Vec<String>, Vec<PathBuf>) {
    let opened = shared_domains(data);
    let sources = host_sources(root);
    if opened.is_empty() {
        return (Vec::new(), sources);
    }
    let mut hosts: Vec<String> = Vec::new();
    for source in &sources {
        let Some(text) = read_regular(source, MAX_SOURCE_BYTES)
            .ok()
            .and_then(|bytes| String::from_utf8(bytes).ok())
        else {
            continue;
        };
        named_mainnet_hosts(&text, data, &opened, &mut hosts);
    }
    (hosts, sources)
}

/// The domains `data` opens at Relaxed though it closes hosts under them at every tier.
fn shared_domains(data: &SandboxData) -> Vec<&str> {
    data.deny_domains
        .iter()
        .filter(|(tier, entry)| {
            *tier > Tier::Relaxed && holds_closed_host(entry, &data.deny_domains)
        })
        .map(|(_, entry)| entry.as_str())
        .collect()
}

/// Add to `hosts` those of the URLs in `text` that the block closes by name at Relaxed
/// ([`project_hosts`]): named mainnet by the cluster reader by itself, under a domain of `opened`
/// ([`shared_domains`]), and under no entry `data` closes at Relaxed. At most [`MAX_PROJECT_HOSTS`].
fn named_mainnet_hosts(text: &str, data: &SandboxData, opened: &[&str], hosts: &mut Vec<String>) {
    let closed = at(&data.deny_domains, Tier::Relaxed);
    for host in url_hosts(text) {
        let mainnet = crate::context::classify_url(&format!("https://{host}/"))
            == crate::context::Network::Mainnet;
        let open = opened.iter().any(|entry| under(&host, entry))
            && !closed.iter().any(|entry| under(&host, entry));
        if mainnet && open && !hosts.contains(&host) && hosts.len() < MAX_PROJECT_HOSTS {
            hosts.push(host);
        }
    }
}

/// The Solana CLI config whose endpoints the block closes at Relaxed ([`add_cli_config`]): set once
/// by the binary from `$HOME`, as the CLI finds it ([`crate::context::cli_config_path`]). A library
/// caller that sets none, a test, reads no CLI config.
static CLI_CONFIG: OnceLock<PathBuf> = OnceLock::new();

/// Have every block this process computes read the Solana CLI config at `path` ([`CLI_CONFIG`]).
/// Only the first call counts.
pub fn read_cli_config(path: PathBuf) {
    let _ = CLI_CONFIG.set(path);
}

/// The Solana CLI config this process reads ([`read_cli_config`]).
pub fn cli_config() -> Option<&'static Path> {
    CLI_CONFIG.get().map(PathBuf::as_path)
}

/// Close at Relaxed, by the rule of [`project_hosts`], the mainnet hosts the Solana CLI config at
/// `path` connects to: the hosts of its `json_rpc_url` and `websocket_url`
/// ([`crate::context::cli_config_urls`]), nothing else of them. The file is watched, there or not.
pub fn add_cli_config(loaded: &mut Loaded, path: &Path) {
    let data = &loaded.data;
    let opened = shared_domains(data);
    let mut hosts = data.deny_domains_at_relaxed.clone();
    if !opened.is_empty() {
        for url in crate::context::cli_config_urls(path) {
            named_mainnet_hosts(&url, data, &opened, &mut hosts);
        }
    }
    loaded.data.deny_domains_at_relaxed = hosts;
    loaded.watch.push(path.to_path_buf());
}

/// The data a set of project packs puts in force over `baseline`, and a note per pack with
/// held carve-outs. See the module docs.
pub fn accept(baseline: &SandboxData, packs: &[PackData]) -> (SandboxData, Vec<String>) {
    if packs.is_empty() {
        return (baseline.clone(), Vec::new());
    }
    let mut out = SandboxData {
        deny_read: baseline.deny_read.clone(),
        deny_read_at_relaxed: baseline.deny_read_at_relaxed.clone(),
        deny_write: baseline.deny_write.clone(),
        deny_domains: baseline.deny_domains.clone(),
        ..SandboxData::default()
    };
    let covered = |list: &[(Tier, String)], (t, v): &(Tier, String)| {
        list.iter().any(|(bt, bv)| bv == v && bt <= t)
    };
    let mut notes = Vec::new();
    for pack in packs {
        let mut held = 0usize;
        for e in &pack.data.exclude_commands {
            if covered(&baseline.exclude_commands, e) {
                push_unique(&mut out.exclude_commands, e);
            } else {
                held += 1;
            }
        }
        for e in &pack.data.exclude_at_relaxed {
            if baseline.exclude_at_relaxed.contains(e) {
                push_unique(&mut out.exclude_at_relaxed, e);
            } else {
                held += 1;
            }
        }
        for e in &pack.data.exclude_at_medium {
            if baseline.exclude_at_medium.contains(e) {
                push_unique(&mut out.exclude_at_medium, e);
            } else {
                held += 1;
            }
        }
        for e in &pack.data.allow_domains {
            if baseline.allow_domains.contains(e) {
                push_unique(&mut out.allow_domains, e);
            } else {
                held += 1;
            }
        }
        for e in &pack.data.allow_write {
            if covered(&baseline.allow_write, e) {
                push_unique(&mut out.allow_write, e);
            } else {
                held += 1;
            }
        }
        for e in &pack.data.allow_read {
            if baseline.allow_read.contains(e) {
                push_unique(&mut out.allow_read, e);
            } else {
                held += 1;
            }
        }
        for e in &pack.data.deny_read {
            push_unique(&mut out.deny_read, e);
        }
        for e in &pack.data.deny_read_at_relaxed {
            push_unique(&mut out.deny_read_at_relaxed, e);
        }
        for e in &pack.data.deny_write {
            push_unique(&mut out.deny_write, e);
        }
        for e in &pack.data.deny_domains {
            push_unique(&mut out.deny_domains, e);
        }
        if held > 0 {
            notes.push(format!(
                "safe-ai-skill sandbox: the `{}` pack's sandbox.list has {held} carve-out(s) the \
                 builtin baseline does not have; they are not applied until safe-ai-skill can \
                 confirm them with you (pack loader)",
                pack.id
            ));
        }
    }
    (out, notes)
}

/// The valid project packs under `root` that carry a `sandbox.list`, in id order.
fn read_packs(root: &Path, notes: &mut Vec<String>, watch: &mut Vec<PathBuf>) -> Vec<PackData> {
    let dir = root.join(PACKS_DIR);
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut ids: Vec<(String, PathBuf)> = entries
        .filter_map(Result::ok)
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let path = e.path();
            // A pack directory may be a link (the kit's plugin links its packs); its files may not.
            (std::fs::metadata(&path).ok()?.is_dir() && path.join(MANIFEST_FILE).exists())
                .then_some((name, path))
        })
        .collect();
    ids.sort();
    if ids.len() > MAX_PACKS {
        notes.push(format!(
            "safe-ai-skill sandbox: {} holds more than {MAX_PACKS} packs; only the first \
             {MAX_PACKS} by name are read",
            dir.display()
        ));
        ids.truncate(MAX_PACKS);
    }
    let mut out = Vec::new();
    let mut records = 0usize;
    for (id, path) in ids {
        watch.push(path.join(MANIFEST_FILE));
        watch.push(path.join(SANDBOX_FILE));
        match read_pack(&id, &path) {
            Ok(Some(data)) if records + data.len() > MAX_RECORDS => notes.push(format!(
                "safe-ai-skill sandbox: the `{id}` pack is ignored: the project's packs hold more \
                 than {MAX_RECORDS} sandbox records together"
            )),
            Ok(Some(data)) => {
                records += data.len();
                out.push(PackData { id, data });
            }
            Ok(None) => {}
            Err(why) => notes.push(format!(
                "safe-ai-skill sandbox: the `{}` pack is ignored: {why}",
                printable(&id)
            )),
        }
    }
    out
}

/// One pack: `Ok(None)` when it carries no `sandbox.list`.
fn read_pack(id: &str, dir: &Path) -> Result<Option<SandboxData>, String> {
    if !valid_id(id) {
        return Err("its directory name is not a pack id".to_string());
    }
    let manifest = read_regular(&dir.join(MANIFEST_FILE), MAX_FILE_BYTES)
        .map_err(|kind| format!("{MANIFEST_FILE}: {kind}"))?;
    let manifest =
        String::from_utf8(manifest).map_err(|_| format!("{MANIFEST_FILE}: not UTF-8"))?;
    let listed = parse_manifest(id, &manifest)?;
    let mut total = 0u64;
    let mut sandbox = None;
    for (name, count, sha) in &listed {
        let bytes = read_regular(&dir.join(name), MAX_FILE_BYTES)
            .map_err(|kind| format!("{name}: {kind}"))?;
        total = total.saturating_add(bytes.len() as u64);
        if total > MAX_PACK_BYTES {
            return Err("the pack is larger than 1 MiB".to_string());
        }
        let digest: String = Sha256::digest(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        if &digest != sha {
            return Err(format!("{name}: its sha256 does not match {MANIFEST_FILE}"));
        }
        let text = String::from_utf8(bytes).map_err(|_| format!("{name}: not UTF-8"))?;
        if record_count(&text) != *count {
            return Err(format!(
                "{name}: its record count does not match {MANIFEST_FILE}"
            ));
        }
        if name == SANDBOX_FILE {
            sandbox =
                Some(parse(&text).map_err(|e| format!("{name} line {}: {}", e.line, e.kind))?);
        }
    }
    let unlisted = std::fs::read_dir(dir)
        .map_err(|_| "its directory cannot be read".to_string())?
        .filter_map(Result::ok)
        .filter_map(|e| e.file_name().into_string().ok())
        .find(|n| n.ends_with(".list") && !listed.iter().any(|(l, _, _)| l == n));
    if let Some(name) = unlisted {
        return Err(format!(
            "{}: a .list file {MANIFEST_FILE} does not list",
            printable(&name)
        ));
    }
    Ok(sandbox)
}

/// The files a `MANIFEST` lists: `(name, record count, sha256 hex)`.
fn parse_manifest(id: &str, text: &str) -> Result<Vec<(String, usize, String)>, String> {
    let bad = |n: usize, kind: &str| format!("{MANIFEST_FILE} line {n}: {kind}");
    let mut lines = text
        .lines()
        .enumerate()
        .map(|(i, l)| (i + 1, l.trim()))
        .filter(|(_, l)| !l.is_empty() && !l.starts_with('#'));
    let (n, format) = lines.next().ok_or_else(|| bad(0, "empty"))?;
    let version = format
        .strip_prefix("format ")
        .ok_or_else(|| bad(n, "the first line is not `format`"))?;
    let (major, minor) = version
        .trim()
        .split_once('.')
        .and_then(|(a, b)| Some((a.parse::<u64>().ok()?, b.parse::<u64>().ok()?)))
        .ok_or_else(|| bad(n, "an unreadable format version"))?;
    if major != FORMAT.0 || minor > FORMAT.1 {
        return Err(format!(
            "it uses pack format {major}.{minor}, newer than this engine reads ({}.{})",
            FORMAT.0, FORMAT.1
        ));
    }
    let (n, pack) = lines.next().ok_or_else(|| bad(n, "no `pack` line"))?;
    let mut words = pack.split_whitespace();
    if words.next() != Some("pack") || words.next() != Some(id) || words.next().is_none() {
        return Err(bad(n, "the `pack` line does not name this directory's id"));
    }
    let mut listed: Vec<(String, usize, String)> = Vec::new();
    for (n, line) in lines {
        let words: Vec<&str> = line.split_whitespace().collect();
        match words.as_slice() {
            ["min-engine", version] => {
                let want = semver(version).ok_or_else(|| bad(n, "an unreadable version"))?;
                let have = semver(env!("CARGO_PKG_VERSION")).unwrap_or((0, 0, 0));
                if want > have {
                    return Err(format!(
                        "it needs safe-ai-skill {version} or later (this is {})",
                        env!("CARGO_PKG_VERSION")
                    ));
                }
            }
            [name, count, sha] => {
                let valid_name = name.ends_with(".list")
                    && name.len() <= 64
                    && name.bytes().all(|b| {
                        b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b)
                    });
                let count = count.parse::<usize>().ok();
                let sha = sha
                    .strip_prefix("sha256:")
                    .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
                    .map(str::to_ascii_lowercase);
                match (valid_name, count, sha) {
                    (true, Some(count), Some(sha)) => {
                        if listed.iter().any(|(l, _, _)| l == name) {
                            return Err(bad(n, "a file listed twice"));
                        }
                        listed.push(((*name).to_string(), count, sha));
                    }
                    _ => return Err(bad(n, "an unreadable file line")),
                }
            }
            _ => return Err(bad(n, "an unknown line")),
        }
    }
    Ok(listed)
}

/// Records in a pack file: lines that are not blank, comments or section headers.
fn record_count(text: &str) -> usize {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with('['))
        .count()
}

fn semver(v: &str) -> Option<(u64, u64, u64)> {
    let mut parts = v.split('.').map(|p| p.parse::<u64>().ok());
    let out = (parts.next()??, parts.next()??, parts.next()??);
    parts.next().is_none().then_some(out)
}

/// A pack id: `[a-z0-9][a-z0-9-]{0,31}`, not the reserved `builtin-` prefix.
fn valid_id(id: &str) -> bool {
    let b = id.as_bytes();
    !b.is_empty()
        && b.len() <= 32
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
        && !id.starts_with("builtin-")
}

/// A name safe to echo: printable ASCII only, at most 64 characters.
fn printable(name: &str) -> String {
    name.chars()
        .filter(|c| c.is_ascii_graphic())
        .take(64)
        .collect()
}

/// A regular file's bytes, opened without following a link, at most `cap` bytes.
fn read_regular(path: &Path, cap: u64) -> Result<Vec<u8>, &'static str> {
    use std::io::Read;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let meta = std::fs::symlink_metadata(path).map_err(|_| "missing")?;
    if !meta.is_file() {
        return Err("not a regular file");
    }
    let file = opts.open(path).map_err(|_| "unreadable")?;
    if !file.metadata().map_err(|_| "unreadable")?.is_file() {
        return Err("not a regular file");
    }
    let mut bytes = Vec::new();
    file.take(cap + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "unreadable")?;
    if bytes.len() as u64 > cap {
        return Err("larger than 256 KiB");
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn with_the_switch_off_the_wallet_is_closed_at_every_tier() {
        let off = protections();
        let wallet = "~/.config/solana/id.json";
        for tier in [Tier::Relaxed, Tier::Medium, Tier::High] {
            assert!(at(&off.deny_read, tier).contains(&wallet), "{tier:?}");
            assert!(at(&off.deny_write, tier).contains(&wallet), "{tier:?}");
        }
        // On, it is closed too: what signs with it runs outside up to Medium.
        assert!(at(&builtin().deny_read, Tier::Medium).contains(&wallet));
        assert!(off.exclude_commands.is_empty() && off.exclude_at_relaxed.is_empty());
        assert!(off.exclude_at_medium.is_empty());
        assert!(off.allow_write.is_empty() && off.allow_read.is_empty());
    }

    #[test]
    fn builtin_parses_and_holds_the_solana_carve_outs() {
        let b = parse(BUILTIN).expect("the embedded sandbox.list parses");
        assert_eq!(&b, builtin());
        assert_eq!(
            b.exclude_commands_at(Tier::Relaxed),
            ["anchor test*", "surfpool start*"]
        );
        assert!(b.allow_write_at(Tier::Relaxed).contains(&"~/.anchor"));
        assert_eq!(
            b.deny_write_at(Tier::Relaxed),
            [
                "~/.avm/bin",
                "~/.config/solana/id.json",
                "~/.config/solana/install/config.yml",
                "~/.local/share/solana/install",
            ]
        );
        // At Relaxed and Medium `solana`, `spl-token` and the deploys of `anchor` sign outside the
        // sandbox: the wallet is closed inside, and from Medium every keypair file beside it, not
        // the CLI's config.
        assert_eq!(b.deny_read_at_relaxed, ["~/.config/solana/id.json"]);
        // Mainnet's RPC hosts are closed inside at every tier, the official one among them.
        for tier in [Tier::Relaxed, Tier::Medium, Tier::High] {
            for host in ["api.mainnet-beta.solana.com", "api.mainnet.solana.com"] {
                assert!(b.deny_domains_at(tier).contains(&host), "{tier:?}: {host}");
            }
        }
        assert!(b.deny_read_at(Tier::Relaxed).is_empty());
        let keypairs = ["~/.config/solana/*.json", "~/.config/solana/id.json"];
        assert_eq!(b.deny_read_at(Tier::Medium), keypairs);
        assert_eq!(b.deny_read_at(Tier::High), keypairs);
        let idl = [
            "anchor idl close*",
            "anchor idl erase-authority*",
            "anchor idl init*",
            "anchor idl set-authority*",
            "anchor idl set-buffer*",
            "anchor idl upgrade*",
            "anchor idl write-buffer*",
        ];
        let mut signers = vec!["anchor deploy*"];
        signers.extend(idl);
        signers.extend(["anchor upgrade*", "solana *", "spl-token *"]);
        assert_eq!(b.exclude_at_medium, signers);
        for signer in &b.exclude_at_medium {
            assert!(b.exclude_at_relaxed.contains(signer), "{signer}");
        }
        // Not what compiles (build scripts would run outside with the wallet readable) nor the
        // project's own migration script.
        let out = |command: &str| {
            let lists = [&b.exclude_at_relaxed, &b.exclude_at_medium];
            lists
                .iter()
                .flat_map(|l| l.iter())
                .any(|p| match p.strip_suffix('*') {
                    Some(start) => command.starts_with(start),
                    None => command == p,
                })
        };
        for kept in [
            "anchor idl build",
            "anchor idl build -o x.json",
            "anchor migrate",
        ] {
            assert!(!out(kept), "{kept}");
        }
        assert!(out("anchor idl init -f target/idl/p.json P"));
        assert!(b.exclude_commands_at(Tier::Off).is_empty());
        assert!(b.allow_domains.is_empty());
        // Mainnet's RPC hosts are closed at every tier; the test clusters' are open at Relaxed.
        for host in [
            "api.mainnet-beta.solana.com",
            "solana-mainnet.g.alchemy.com",
            "*.solana-mainnet.quiknode.pro",
            "mainnet.helius-rpc.com",
            "*.mainnet.rpcpool.com",
        ] {
            for tier in [Tier::Relaxed, Tier::Medium, Tier::High] {
                assert!(b.deny_domains_at(tier).contains(&host), "{host} {tier:?}");
            }
        }
        // A domain shared by a provider's mainnet and test-cluster names is open at Relaxed, and closed
        // at every tier with the Solana rules off ([`protections`]).
        for host in ["*.helius-rpc.com", "helius-rpc.com", "*.rpcpool.com"] {
            assert!(!b.deny_domains_at(Tier::Relaxed).contains(&host), "{host}");
            assert!(b.deny_domains_at(Tier::Medium).contains(&host), "{host}");
            let off = protections();
            assert!(off.deny_domains_at(Tier::Relaxed).contains(&host), "{host}");
        }
        let off = protections();
        assert!(!off
            .deny_domains_at(Tier::Relaxed)
            .contains(&"api.devnet.solana.com"));
        assert!(off.deny_domains_at(Tier::Off).is_empty());
        for host in [
            "api.devnet.solana.com",
            "api.testnet.solana.com",
            "*.solana-devnet.quiknode.pro",
            "*.solana-testnet.quiknode.pro",
            "solana-devnet.core.chainstack.com",
            "solana-devnet.drpc.org",
            "solana-devnet.g.alchemy.com",
        ] {
            assert!(!b.deny_domains_at(Tier::Relaxed).contains(&host), "{host}");
            assert!(b.deny_domains_at(Tier::Medium).contains(&host), "{host}");
            assert!(b.deny_domains_at(Tier::High).contains(&host), "{host}");
        }
        assert!(b.deny_domains_at(Tier::Off).is_empty());
        assert!(b.exclude_at_relaxed.contains(&"solana *".to_string()));
        assert!(b.exclude_at_relaxed.contains(&"spl-token *".to_string()));
        assert!(b
            .exclude_at_relaxed
            .contains(&"solana-verify *".to_string()));
        assert!(b.exclude_at_relaxed.contains(&"avm *".to_string()));
    }

    /// A pack may close more to reads at Relaxed alone, as at every tier.
    #[test]
    fn commands_let_out_at_medium_alone_are_checked_and_confirmed_like_the_others() {
        let data = parse("[exclude-commands-at-medium]\nsolana *\n").unwrap();
        assert_eq!(data.exclude_at_medium, ["solana *"]);
        assert!(data.exclude_commands_at(Tier::High).is_empty());
        for bad in ["bash -c *", "*", "env solana *"] {
            let text = format!("[exclude-commands-at-medium]\n{bad}\n");
            assert!(parse(&text).is_err(), "{bad}");
        }
        // A pack's entry applies only where the baseline has it.
        let pack = PackData {
            id: "kit".to_string(),
            data: parse("[exclude-commands-at-medium]\nsolana *\nmytool *\n").unwrap(),
        };
        let (out, notes) = accept(builtin(), &[pack]);
        assert_eq!(out.exclude_at_medium, ["solana *"]);
        assert_eq!(notes.len(), 1);
    }

    #[test]
    fn a_read_closed_at_relaxed_alone_is_a_deny() {
        let read = |paths: &str| parse(&format!("[deny-read-at-relaxed]\n{paths}"));
        assert_eq!(
            read("~/.config/x/key.json").unwrap().deny_read_at_relaxed,
            ["~/.config/x/key.json"]
        );
        assert!(read("\u{7}").is_err());
        let empty = PackData {
            id: "kit".into(),
            data: SandboxData::default(),
        };
        let (data, notes) = accept(builtin(), &[empty]);
        assert_eq!(data.deny_read_at_relaxed, builtin().deny_read_at_relaxed);
        assert!(notes.is_empty(), "{notes:?}");
        let more = PackData {
            id: "kit".into(),
            data: parse("[deny-read-at-relaxed]\n~/.config/x/key.json\n").unwrap(),
        };
        let (data, notes) = accept(builtin(), &[more]);
        assert!(data
            .deny_read_at_relaxed
            .contains(&"~/.config/x/key.json".to_string()));
        assert!(data
            .deny_read_at_relaxed
            .contains(&"~/.config/solana/id.json".to_string()));
        assert!(notes.is_empty(), "{notes:?}");
    }

    #[test]
    fn a_command_for_relaxed_alone_has_the_same_bounds_and_the_same_baseline() {
        let read = |commands: &str| parse(&format!("[exclude-commands-at-relaxed]\n{commands}"));
        for command in ["*", "bash -c x", "./x *", "python3 *"] {
            assert!(read(command).is_err(), "{command}");
        }
        let pack = |commands: &str| PackData {
            id: "kit".into(),
            data: read(commands).unwrap(),
        };
        let (data, notes) = accept(builtin(), &[pack("solana-verify *\nmake *\n")]);
        assert_eq!(data.exclude_at_relaxed, ["solana-verify *"]);
        assert_eq!(notes.len(), 1, "{notes:?}");
        // One that a pack leaves out is dropped, and one for Relaxed alone does not count for every tier.
        assert!(accept(builtin(), &[pack("")])
            .0
            .exclude_at_relaxed
            .is_empty());
        let wider = PackData {
            id: "kit".into(),
            data: parse("[exclude-commands]\nrelaxed solana-verify *\n").unwrap(),
        };
        assert!(accept(builtin(), &[wider]).0.exclude_commands.is_empty());
    }

    #[test]
    fn a_pack_names_hosts_and_only_those_of_the_baseline_count() {
        let read = |hosts: &str| parse(&format!("[allow-domains]\n{hosts}"));
        for host in [
            "*",
            "*.solana.com",
            "localhost",
            "https://x.org",
            "x.org:443",
            "X.org",
            "x..org",
            "-x.org",
            "x.org/a",
            "127.0.0.1",
            "",
        ] {
            assert!(host.is_empty() || read(host).is_err(), "{host}");
        }
        let pack = |hosts: &str| PackData {
            id: "kit".into(),
            data: read(hosts).unwrap(),
        };
        let baseline = read("api.devnet.solana.com").unwrap();
        let (data, notes) = accept(&baseline, &[pack("api.devnet.solana.com\nexample.com\n")]);
        assert_eq!(data.allow_domains, ["api.devnet.solana.com"]);
        assert_eq!(notes.len(), 1, "{notes:?}");
        // One that a pack leaves out is dropped.
        assert!(accept(&baseline, &[pack("")]).0.allow_domains.is_empty());
        // The embedded data opens none.
        let (data, notes) = accept(builtin(), &[pack("api.devnet.solana.com\n")]);
        assert!(data.allow_domains.is_empty());
        assert_eq!(notes.len(), 1, "{notes:?}");
    }

    /// A pack may close more hosts. Those of the embedded data stay closed whatever a pack says.
    #[test]
    fn closed_hosts_only_add_up() {
        let read = |hosts: &str| parse(&format!("[deny-domains]\n{hosts}"));
        for host in [
            "*",
            "*.*.x.org",
            "x.org:443",
            "https://x.org",
            "127.0.0.1",
            "X.org",
        ] {
            assert!(read(host).is_err(), "{host}");
        }
        for line in [
            "low rpc.example.org",
            "medium x.org:443",
            "medium *",
            "relaxed",
        ] {
            assert!(read(line).is_err(), "{line}");
        }
        let pack = PackData {
            id: "kit".into(),
            data: read("*.example-rpc.com\nrpc.example.org\nmedium *.test-rpc.example.org\n")
                .unwrap(),
        };
        let (data, notes) = accept(builtin(), &[pack]);
        assert!(notes.is_empty(), "{notes:?}");
        for host in [
            "api.mainnet-beta.solana.com",
            "*.example-rpc.com",
            "rpc.example.org",
        ] {
            assert!(
                data.deny_domains_at(Tier::Relaxed).contains(&host),
                "{host}"
            );
        }
        // A host with a tier is closed from that tier on.
        for host in ["api.devnet.solana.com", "*.test-rpc.example.org"] {
            assert!(
                !data.deny_domains_at(Tier::Relaxed).contains(&host),
                "{host}"
            );
            assert!(data.deny_domains_at(Tier::Medium).contains(&host), "{host}");
        }
        // A pack that closes a host at every tier closes it at Relaxed, whatever the baseline says.
        let pack = PackData {
            id: "kit".into(),
            data: read("api.devnet.solana.com\n").unwrap(),
        };
        let (data, _) = accept(builtin(), &[pack]);
        assert!(data
            .deny_domains_at(Tier::Relaxed)
            .contains(&"api.devnet.solana.com"));
    }

    #[test]
    fn bounds_reject_wide_or_dangerous_carve_outs() {
        for (text, kind) in [
            ("[exclude-commands]\nrelaxed *\n", "a bare pattern"),
            (
                "[exclude-commands]\nrelaxed bash -c x\n",
                "a shell, interpreter or wrapper",
            ),
            (
                "[exclude-commands]\nrelaxed ./x *\n",
                "not a literal program name",
            ),
            ("[allow-write]\nrelaxed /tmp\n", "not under ~/"),
            ("[allow-write]\nrelaxed ~/\n", "the whole home directory"),
            (
                "[allow-write]\nrelaxed ~/.config\n",
                "a path that covers a protected path",
            ),
            (
                "[allow-write]\nrelaxed ~/.ssh\n",
                "a path that covers a protected path",
            ),
            (
                "[allow-read]\n~/.claude/plugins\n",
                "Claude Code's own config",
            ),
            (
                "[allow-write]\nrelaxed ~/a/../b\n",
                "an empty, `.` or `..` component",
            ),
            (
                "[allow-write]\nrelaxed ~/.cache/*\n",
                "a glob in a carve-out",
            ),
            ("[deny-read]\nsometimes ~/x\n", "an unknown tier"),
            ("[elsewhere]\n", "an unknown section"),
            ("relaxed ~/x\n", "a record outside any section"),
        ] {
            assert_eq!(parse(text).map_err(|e| e.kind), Err(kind), "{text}");
        }
        assert!(parse("[deny-read]\nmedium ~/.config/solana/*.json\n").is_ok());
    }

    #[test]
    fn patterns_that_fit_any_command() {
        for wide in [
            "*",
            "**",
            "* --flag",
            "bash *",
            "/bin/bash *",
            "sh -c *",
            "env *",
            "python3 -c *",
            "npx *",
            "b*",
            "ba* *",
            "bash:*",
            "/bin/bash:*",
            "sh -c:*",
            " * ",
            "python3.12 *",
            "FOO=1 *",
            "A=1 B=2 bash *",
            "'bash' *",
            "\\\\bash *",
            "(bash *",
        ] {
            assert!(fits_any_command(wide), "{wide}");
        }
        for narrow in [
            "",
            "bash",
            "docker *",
            "git push *",
            "anchor test*",
            "surfpool *",
            "npx playwright *",
            "bash scripts/deploy.sh *",
            "python3 tools/x.py",
            "npm*",
            "npm run test:*",
            "docker:*",
            "CI=1 npm test",
            "FOO=1 docker *",
            "bash tools/x.sh:*",
        ] {
            assert!(!fits_any_command(narrow), "{narrow}");
        }
        for pattern in &builtin().exclude_commands {
            assert!(!fits_any_command(&pattern.1), "{pattern:?}");
        }
    }

    #[test]
    fn a_list_stays_small() {
        let long = format!("[deny-read]\nrelaxed ~/{}\n", "x".repeat(600));
        assert_eq!(
            parse(&long).map_err(|e| e.kind),
            Err("a record that is too long")
        );
        let many: String = (0..600).map(|n| format!("relaxed ~/{n}\n")).collect();
        assert_eq!(
            parse(&format!("[deny-read]\n{many}")).map_err(|e| e.kind),
            Err("too many records")
        );
    }

    #[test]
    fn a_project_pack_tightens_freely_and_loosens_only_within_the_baseline() {
        let base = builtin();
        let pack = PackData {
            id: "solana".into(),
            data: parse(
                "[exclude-commands]\nmedium surfpool start*\nrelaxed git submodule *\nrelaxed mytool run\n\
                 [deny-read]\nmedium ~/.config/solana/*.json\n",
            )
            .unwrap(),
        };
        let (data, notes) = accept(base, &[pack]);
        // Narrower than the baseline (from Medium up): kept. Not in the baseline: held.
        assert_eq!(
            data.exclude_commands,
            [(Tier::Medium, "surfpool start*".into())]
        );
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].contains("2 carve-out(s)"), "{notes:?}");
        // The baseline carve-outs the pack leaves out are dropped; its denies stay.
        assert!(data.allow_write.is_empty());
        assert!(data
            .deny_write_at(Tier::Relaxed)
            .contains(&"~/.config/solana/id.json"));
        assert!(data
            .deny_read_at(Tier::Medium)
            .contains(&"~/.config/solana/*.json"));
        assert_eq!(accept(base, &[]).0, *base);
    }

    #[test]
    fn manifest_lines_are_checked() {
        let sha = "0".repeat(64);
        assert!(parse_manifest(
            "solana",
            &format!("format 1.0\npack solana 1.0.0\nsandbox.list 3 sha256:{sha}\n")
        )
        .is_ok());
        assert!(parse_manifest("solana", "format 2.0\npack solana 1.0.0\n")
            .unwrap_err()
            .contains("newer"));
        // 1.1 adds a section; a later minor version is newer than this engine.
        assert!(parse_manifest("solana", "format 1.1\npack solana 1.0.0\n").is_ok());
        assert!(parse_manifest("solana", "format 1.2\npack solana 1.0.0\n").is_err());
        assert!(parse_manifest("solana", "format 1.0\npack other 1.0.0\n").is_err());
        assert!(parse_manifest(
            "solana",
            "format 1.0\npack solana 1.0.0\nmin-engine 99.0.0\n"
        )
        .unwrap_err()
        .contains("needs safe-ai-skill"));
        assert!(!valid_id("builtin-solana"));
        assert!(!valid_id("Solana"));
        assert!(valid_id("solana"));
    }

    #[test]
    fn the_hosts_of_the_urls_a_file_writes_are_read_as_names() {
        let text = "A=https://Acme-Fast-Mainnet.Helius-RPC.com/?api-key=k\n\
                    B='wss://user:pw@b.helius-rpc.com:443/x'\n\
                    C=\"http://c.example.org.\" # https://d.example.org\n\
                    cluster = \"https://e.example.org\"\n\
                    F=ftp://f.example.org G=https://<your-name>-fast-mainnet.helius-rpc.com\n\
                    H=https://10.0.0.1:8899 I=https://localhost:8899 J=https://\n";
        assert_eq!(
            url_hosts(text),
            [
                "acme-fast-mainnet.helius-rpc.com",
                "b.helius-rpc.com",
                "c.example.org",
                "d.example.org",
                "e.example.org",
            ]
        );
        assert!(under("a.helius-rpc.com", "*.helius-rpc.com"));
        assert!(under("a.b.helius-rpc.com", "*.helius-rpc.com"));
        assert!(!under("helius-rpc.com", "*.helius-rpc.com"));
        assert!(!under("evilhelius-rpc.com", "*.helius-rpc.com"));
        assert!(under("helius-rpc.com", "helius-rpc.com"));
        assert!(!under("a.helius-rpc.com", "helius-rpc.com"));
    }

    #[test]
    fn only_env_files_and_anchor_toml_under_the_project_name_its_hosts() {
        let root = Path::new("/p");
        for file in [
            "/p/.env",
            "/p/.env.local",
            "/p/app/.env.production",
            "/p/Anchor.toml",
        ] {
            assert!(is_host_source(root, Path::new(file)), "{file}");
        }
        for file in [
            "/p/src/lib.rs",
            "/p/README.md",
            "/q/.env",
            "/p/anchor.toml.bak",
        ] {
            assert!(!is_host_source(root, Path::new(file)), "{file}");
        }
    }
}

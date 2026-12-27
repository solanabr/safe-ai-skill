//! Shared helpers for the `safe-ai-skill` integration test suites.
//!
//! Every helper here is std-only (no dev-deps). The built binary path is provided by Cargo
//! through `env!("CARGO_BIN_EXE_safe-ai-skill")`, so the suites drive the real binary end-to-end:
//! write a hook JSON to stdin, capture stdout, parse the emitted decision.
//!
//! Each integration test binary (`gates`, `bootstrap_sandbox`, `verify_drift`) includes this
//! module and uses a different subset of helpers, so unused-helper warnings are expected and
//! suppressed crate-wide here.
#![allow(dead_code)]

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub use safe_ai_skill::policy::tier::{EnvRead, Tier};

/// The env var that turns the Solana rules on ([`Invocation::solana`]).
pub const SOLANA_ENV: &str = safe_ai_skill::policy::solana::ENV;

/// Only the selected product-default CI tests omit the historical opt-in.
/// This marker belongs to the test process and is never passed to the engine.
pub fn product_default() -> bool {
    std::env::var("SAFE_AI_SKILL_TEST_PRODUCT_DEFAULT").as_deref() == Ok("1")
}

/// The label a `solana transfer` on mainnet or an unidentified cluster gets at `tier` where it
/// would otherwise ask: `deny` at the tiers that refuse it
/// (`gates::bash::MAINNET_SOL_TRANSFER_REFUSED_AT`), else `ask`.
pub fn mainnet_sol(tier: Tier) -> &'static str {
    match safe_ai_skill::gates::bash::MAINNET_SOL_TRANSFER_REFUSED_AT.contains(&tier) {
        true => "deny",
        false => "ask",
    }
}

/// Whether `d` is the deny of a SOL transfer on mainnet or an unidentified cluster at a tier that
/// refuses one ([`mainnet_sol`]).
pub fn refused_sol(d: &safe_ai_skill::io::Decision) -> bool {
    matches!(d, safe_ai_skill::io::Decision::Deny { reason } if reason.starts_with("SOL transfer on "))
}

/// The Solana exceptions of the sandbox block at `tier`, as `(list, entry)`: what the embedded
/// `sandbox.list` runs outside the sandbox or opens there. The block holds them only while the Solana
/// switch is on.
pub fn solana_exceptions(tier: Tier) -> Vec<(&'static str, String)> {
    let list = safe_ai_skill::firewall::domain::builtin();
    let mut commands = list.exclude_commands_at(tier);
    match tier {
        Tier::Relaxed => commands.extend(list.exclude_at_relaxed.iter().map(String::as_str)),
        Tier::Medium => commands.extend(list.exclude_at_medium.iter().map(String::as_str)),
        _ => {}
    }
    let mut out: Vec<(&str, String)> = commands
        .into_iter()
        .map(|c| ("sandbox.excludedCommands", c.to_string()))
        .collect();
    let writes = list.allow_write_at(tier).into_iter();
    out.extend(writes.map(|p| ("sandbox.filesystem.allowWrite", p.to_string())));
    if tier == Tier::High {
        let reads = list.allow_read_entries().into_iter();
        out.extend(reads.map(|p| ("sandbox.filesystem.allowRead", p)));
    }
    out
}

/// What the embedded `sandbox.list` closes in the block at `tier` with the Solana switch on or off, as
/// `(list, entry)`: the default wallet (to reads at every tier while the switch is off), the keypairs
/// beside it, where programs on the `PATH` come from, and Solana's RPC hosts. A host closed only while
/// the switch is off is in [`hosts_closed_while_off`].
pub fn solana_protections(tier: Tier) -> Vec<(&'static str, String)> {
    let list = safe_ai_skill::firewall::domain::protections();
    let reads = list.deny_read_at(tier).into_iter();
    let writes = list.deny_write_at(tier).into_iter();
    let on = safe_ai_skill::firewall::domain::builtin().deny_domains_at(tier);
    let hosts = list
        .deny_domains_at(tier)
        .into_iter()
        .filter(move |h| on.contains(h));
    reads
        .map(|p| ("sandbox.filesystem.denyRead", p.to_string()))
        .chain(writes.map(|p| ("sandbox.filesystem.denyWrite", p.to_string())))
        .chain(hosts.map(|h| ("sandbox.network.deniedDomains", h.to_string())))
        .collect()
}

/// The hosts the block closes at `tier` only while the Solana switch is off: the domains a provider shares
/// between mainnet and the test clusters, open at Relaxed for Solana work.
pub fn hosts_closed_while_off(tier: Tier) -> Vec<String> {
    let on = safe_ai_skill::firewall::domain::builtin().deny_domains_at(tier);
    let off = safe_ai_skill::firewall::domain::protections().deny_domains_at(tier);
    off.into_iter()
        .filter(|h| !on.contains(h))
        .map(str::to_string)
        .collect()
}

/// Assert the Solana part of a sandbox block at `tier`, whose lists `has(list, entry)` reads: the
/// exceptions only while the switch is `on`, and what the embedded list closes either way. Some by
/// name, as docs/tiers.md gives them: with the switch off nothing runs outside for Solana, and the
/// default wallet and the folders on the `PATH` stay closed.
pub fn assert_solana_part(has: &dyn Fn(&str, &str) -> bool, tier: Tier, on: bool, case: &str) {
    let case = format!("{case}: {tier:?}, switch on: {on}");
    for (list, entry) in solana_exceptions(tier) {
        assert_eq!(has(list, &entry), on, "{case}: {list} {entry}");
    }
    for (list, entry) in solana_protections(tier) {
        assert!(has(list, &entry), "{case}: {list} {entry}");
    }
    for host in hosts_closed_while_off(tier) {
        let closed = has("sandbox.network.deniedDomains", &host);
        assert_eq!(closed, !on, "{case}: {host}");
    }
    let excluded = "sandbox.excludedCommands";
    for command in ["anchor test*", "surfpool start*"] {
        assert_eq!(has(excluded, command), on, "{case}: {command}");
    }
    let signs_outside = on && tier != Tier::High;
    assert_eq!(has(excluded, "solana *"), signs_outside, "{case}");
    assert_eq!(has(excluded, "anchor deploy*"), signs_outside, "{case}");
    let writes = "sandbox.filesystem.allowWrite";
    assert_eq!(has(writes, "~/.config/solana"), on, "{case}");
    let reads = "sandbox.filesystem.allowRead";
    assert_eq!(
        has(reads, "~/.config/solana/cli/**"),
        on && tier == Tier::High,
        "{case}"
    );
    let wallet = "~/.config/solana/id.json";
    assert!(has("sandbox.filesystem.denyRead", wallet), "{case}");
    for closed in [
        wallet,
        "~/.avm/bin",
        "~/.local/share/solana/install",
        "~/.config/solana/install/config.yml",
    ] {
        assert!(
            has("sandbox.filesystem.denyWrite", closed),
            "{case}: {closed}"
        );
    }
    let hosts = "sandbox.network.deniedDomains";
    assert!(has(hosts, "api.mainnet-beta.solana.com"), "{case}");
    assert!(has(hosts, "api.mainnet.solana.com"), "{case}");
    assert_eq!(
        has(hosts, "api.devnet.solana.com"),
        tier >= Tier::Medium,
        "{case}"
    );
}

/// Whether these tests (and the binary under test) were built with `--features test-hooks`,
/// which honours the trusted-data-dir and sandbox overrides [`Invocation`] sets.
pub const TEST_HOOKS: bool = cfg!(feature = "test-hooks");

/// Env vars that decide headlessness, and its escapes: cleared from every run unless
/// [`Invocation::headless`] or the test sets one.
const HEADLESS_VARS: [&str; 16] = [
    "SAFE_AI_SKILL_HEADLESS",
    "KIT_FIREWALL_HEADLESS",
    "CI",
    "GITHUB_ACTIONS",
    "GITLAB_CI",
    "BUILDKITE",
    "JENKINS_URL",
    "TEAMCITY_VERSION",
    "CIRCLECI",
    "BITBUCKET_BUILD_NUMBER",
    "DRONE",
    "CODEBUILD_BUILD_ID",
    "CLAUDE_CODE_SESSION_ATTENDED",
    "CLAUDE_CODE_ENTRYPOINT",
    "CONFIRM_MAINNET",
    "CONFIRM_PUBLISH",
];

/// The declared Claude Code sandbox for [`Invocation::sandbox`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxMode {
    /// `sandbox.enabled: true` (on a supported platform).
    On,
    /// `sandbox.enabled: false`.
    Off,
    /// Not declared anywhere.
    Unset,
}

/// Whether wall-clock (timing) assertions should run. Off by default so the normal `cargo test`
/// run is deterministic on any hardware; on when `SAFE_AI_SKILL_PERF` is set (any value), as the
/// `latency` CI job does in a release build to hold the real budgets. Tests keep every
/// correctness assertion always-on and wrap only the `assert!(took < budget)` in this.
pub fn perf_assertions_enabled() -> bool {
    std::env::var_os("SAFE_AI_SKILL_PERF").is_some()
}

/// Absolute path to the built `safe-ai-skill` binary (Cargo-provided).
/// The standalone data dir an [`Invocation`] pins inside its `home` (`SAFE_AI_SKILL_DATA`).
pub fn standalone_data(home: &Path) -> PathBuf {
    home.join(".local").join("share").join("safe-ai-skill-data")
}

pub fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_safe-ai-skill")
}

/// Monotonic-ish unique suffix for sandbox dir names (pid + counter + time).
fn unique() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let t = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{}-{}-{}", std::process::id(), t, n)
}

/// An empty folder the hooks take as Claude Code's temporary folder (`CLAUDE_CODE_TMPDIR`) unless a
/// test gives one. It is the same for every hook run, as Claude Code's is through a session: the
/// sandbox block names it, so one that changed would read as a changed block. Nothing writes there.
fn claude_temp() -> PathBuf {
    let dir = temp_base().join("safe-ai-skill-it-claude-temp");
    std::fs::create_dir_all(&dir).expect("create Claude Code's temp folder");
    dir
}

/// The temp folder, on Windows by its long name: `%TEMP%` can hold a short one
/// (`C:\Users\RUNNER~1\AppData\Local\Temp`), as Claude Code gives none.
fn temp_base() -> PathBuf {
    let base = std::env::temp_dir();
    let long = match cfg!(windows) {
        true => std::fs::canonicalize(&base).ok(),
        false => None,
    };
    let long = long.and_then(|p| Some(PathBuf::from(p.to_str()?.strip_prefix(r"\\?\")?)));
    long.unwrap_or(base)
}

/// A self-cleaning temporary directory under `$TMPDIR`.
pub struct TempDir {
    path: PathBuf,
    /// Left in place at the end ([`kept`]).
    kept: bool,
}

/// A folder of `count` files, `file(n)` giving the n-th one's path in it and its text, too big to be
/// made and deleted by each test: the first test that wants it makes it, and it stays in the
/// temporary folder for every later test and run. Nothing may change it. `name` stands for what is in
/// it, so another content needs another name; one the system cleaned up in part is made again.
pub fn kept(name: &str, count: usize, file: impl Fn(usize) -> (String, String) + Sync) -> TempDir {
    let path = temp_base().join(format!("safe-ai-skill-it-kept-{name}"));
    let lock = std::fs::File::create(path.with_extension("lock")).expect("create a lock");
    lock.lock().expect("lock a kept folder");
    if files_in(&path) != count {
        let _ = std::fs::remove_dir_all(&path);
        let next = AtomicU64::new(0);
        let make = || loop {
            let n = next.fetch_add(1, Ordering::Relaxed) as usize;
            if n >= count {
                return;
            }
            let (at, text) = file(n);
            let at = path.join(at);
            std::fs::create_dir_all(at.parent().expect("a parent")).expect("create a folder");
            std::fs::write(at, text).expect("write a kept file");
        };
        std::thread::scope(|s| (0..16).for_each(|_| drop(s.spawn(make))));
        assert_eq!(files_in(&path), count, "{name}: paths that repeat");
    }
    TempDir { path, kept: true }
}

/// The files in `dir` and the folders below it.
fn files_in(dir: &Path) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    entries
        .flatten()
        .map(|e| match e.file_type() {
            Ok(kind) if kind.is_dir() => files_in(&e.path()),
            _ => 1,
        })
        .sum()
}

impl TempDir {
    /// Create a fresh, empty temp dir tagged with `tag`.
    pub fn new(tag: &str) -> Self {
        let path = temp_base().join(format!("safe-ai-skill-it-{tag}-{}", unique()));
        std::fs::create_dir_all(&path).expect("create temp dir");
        TempDir { path, kept: false }
    }

    /// [`TempDir::new`], but outside every home directory: on Windows the temp dir lies in the
    /// user's profile (`C:\Users\<u>\AppData\Local\Temp`), where the credential gates
    /// rightly treat a directory as part of a home, so this one is under Cargo's
    /// `CARGO_TARGET_TMPDIR` instead.
    pub fn outside_home(tag: &str) -> Self {
        let base = if cfg!(windows) {
            PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        } else {
            std::env::temp_dir()
        };
        let path = base.join(format!("safe-ai-skill-it-{tag}-{}", unique()));
        std::fs::create_dir_all(&path).expect("create temp dir");
        TempDir { path, kept: false }
    }

    /// The directory path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Join a child path.
    pub fn join(&self, rel: impl AsRef<Path>) -> PathBuf {
        self.path.join(rel)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        if !self.kept {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}

/// `check` for each of `these` at the same time: the tiers of a test that makes a world for each one,
/// where a run waits for the disk far longer than it works. The first that fails fails the test.
pub fn at_once<T: Copy + Send + Sync>(these: &[T], check: impl Fn(T) + Sync) {
    let check = &check;
    std::thread::scope(|s| {
        let running: Vec<_> = these
            .iter()
            .map(|&one| s.spawn(move || check(one)))
            .collect();
        for one in running {
            if let Err(failed) = one.join() {
                std::panic::resume_unwind(failed);
            }
        }
    });
}

/// The data folder for `tier` in `data`, for a test that goes through the tiers: a change of the tier
/// of one folder is stored on the disk. Named as Claude Code names the plugin's, since the engine
/// keeps files by the folder's name too.
pub fn data_at(data: &TempDir, tier: Tier) -> PathBuf {
    data.join(format!("safe-ai-skill-it-{}", tier.label()))
}

/// What `judge` says of each of `rows`, some at a time, in their order.
pub fn pooled<T: Sync, R: Send>(rows: &[T], judge: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let next = AtomicU64::new(0);
    let worker = || {
        let mut said = Vec::new();
        loop {
            let n = next.fetch_add(1, Ordering::Relaxed) as usize;
            let Some(row) = rows.get(n) else {
                return said;
            };
            said.push((n, judge(row)));
        }
    };
    let mut said: Vec<(usize, R)> = Vec::new();
    std::thread::scope(|s| {
        let workers: Vec<_> = (0..rows.len().min(8)).map(|_| s.spawn(worker)).collect();
        for worker in workers {
            match worker.join() {
                Ok(found) => said.extend(found),
                Err(failed) => std::panic::resume_unwind(failed),
            }
        }
    });
    said.sort_by_key(|(n, _)| *n);
    assert_eq!(said.len(), rows.len());
    said.into_iter().map(|(_, said)| said).collect()
}

/// Whether the global entry of `dir`'s tier.json already says what `change` would store.
fn stands(
    dir: &safe_ai_skill::datadir::DataDir,
    change: &safe_ai_skill::tierstate::Change,
) -> bool {
    use safe_ai_skill::statefile::Loaded;
    let Loaded::Valid(file) = safe_ai_skill::tierstate::load(dir) else {
        return false;
    };
    file.global.is_some_and(|entry| {
        Some(entry.tier) == change.tier
            && (change.env_read.is_none() || entry.env_read == change.env_read)
            && entry.set_at == 0
    })
}

/// Makes `change` the user's choice in `dir`, as `tierstate::apply` does. The engine flushes the disk
/// nine times for the first choice of a folder and four times for another, and a suite asks for
/// thousands: a choice that stands is left, and a folder that holds nothing but such a choice gets the
/// files of one made before ([`prepared`]).
fn choose(dir: &safe_ai_skill::datadir::DataDir, change: &safe_ai_skill::tierstate::Change) {
    // The hooks of a command run at the same time.
    static ONE: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    if stands(dir, change) {
        return;
    }
    if let Some(made) = prepared(dir, change) {
        std::fs::create_dir_all(&dir.path).expect("create a data folder");
        copy_state(&made, &dir.path);
        if stands(dir, change) {
            return;
        }
        // Made by a build that stored it otherwise.
        let _ = std::fs::remove_dir_all(made);
    }
    safe_ai_skill::tierstate::apply(dir, change, 0).expect("write tier.json");
}

/// The state files' index, where a store of anything shows.
const STATE_INDEX: &str = safe_ai_skill::statefile::GEN_INDEX;

/// A folder with the state that `change` gives `dir`, made once for this build folder; `None` where
/// `dir` holds anything else than a choice made so.
fn prepared(
    dir: &safe_ai_skill::datadir::DataDir,
    change: &safe_ai_skill::tierstate::Change,
) -> Option<PathBuf> {
    use safe_ai_skill::statefile::Loaded;
    use safe_ai_skill::tierstate::{apply, load, Change};
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join("prepared-states");
    std::fs::create_dir_all(&root).expect("create a folder");
    let lock = std::fs::File::create(root.join("lock")).expect("create a lock");
    lock.lock().expect("lock the prepared states");
    let mut kept = None;
    match std::fs::read(dir.path.join(STATE_INDEX)) {
        Err(_) => {
            if std::fs::read_dir(&dir.path).is_ok_and(|mut entries| entries.next().is_some()) {
                return None;
            }
        }
        Ok(index) => {
            let ours = std::fs::read_dir(&root).ok()?.flatten().any(|made| {
                std::fs::read(made.path().join(STATE_INDEX)).is_ok_and(|other| other == index)
            });
            if !ours {
                return None;
            }
            // A choice that names no `env_read` keeps the one there is.
            if let Loaded::Valid(file) = load(dir) {
                kept = file.global.and_then(|entry| entry.env_read);
            }
        }
    }
    let change = Change {
        env_read: change.env_read.or(kept),
        ..change.clone()
    };
    let named = |c: &Change| root.join(format!("{:?}-{:?}", c.tier, c.env_read));
    let made = named(&change);
    if !made.join(STATE_INDEX).exists() {
        let first = Change {
            project: None,
            tier: Some(Tier::Relaxed),
            env_read: None,
            clear: false,
        };
        // All from the first one, so that they have its key.
        let base = named(&first);
        for (folder, change) in [(&base, &first), (&made, &change)] {
            if folder.join(STATE_INDEX).exists() {
                continue;
            }
            let _ = std::fs::remove_dir_all(folder);
            let making = root.join("making");
            let _ = std::fs::remove_dir_all(&making);
            std::fs::create_dir_all(&making).expect("create a folder");
            if *folder != base {
                copy_state(&base, &making);
            }
            let dir = safe_ai_skill::datadir::DataDir {
                path: making.clone(),
                trusted: true,
            };
            apply(&dir, change, 0).expect("write tier.json");
            std::fs::rename(&making, folder).expect("place a prepared state");
        }
    }
    Some(made)
}

/// Copies the state files in `from`, not its locks, each put in place at once.
fn copy_state(from: &Path, to: &Path) {
    for entry in std::fs::read_dir(from).expect("list a state").flatten() {
        let name = entry.file_name();
        let shown = name.to_string_lossy();
        if shown.ends_with(".lock") || !entry.path().is_file() {
            continue;
        }
        let next = to.join(format!(".{shown}.{}.next", std::process::id()));
        std::fs::copy(entry.path(), &next).expect("copy a state file");
        std::fs::rename(&next, to.join(&name)).expect("place a state file");
    }
}

/// Output of a binary invocation.
pub struct Run {
    pub stdout: String,
    pub stderr: String,
    pub code: Option<i32>,
}

impl Run {
    /// Parse stdout as JSON (panics with context on failure — a test bug).
    pub fn json(&self) -> serde_json::Value {
        serde_json::from_str(self.stdout.trim()).unwrap_or_else(|e| {
            panic!(
                "stdout was not valid JSON: {e}\n--- stdout ---\n{}\n--- stderr ---\n{}",
                self.stdout, self.stderr
            )
        })
    }
}

/// Builder for a sandboxed `safe-ai-skill` invocation.
///
/// Always sets `CLAUDE_PLUGIN_DATA` to an isolated dir so audit/spend/grants/lockfile writes
/// never touch the real plugin-data dir. Optionally overrides `HOME` and `SAFE_AI_SKILL_HOME`
/// and clears the tier, profile, headless and CI variables, `ANCHOR_PROVIDER_URL` and
/// `CLAUDE_PLUGIN_DATA` inheritance to keep the run hermetic (not headless by default).
///
/// Tier setup:
///
/// - [`Invocation::tier`] / [`Invocation::env_read`] write an authenticated `tier.json` `global`
///   entry in the plugin data dir (requires [`Invocation::plugin_data`]). With `test-hooks`
///   the binary trusts that dir, so any tier and `env_read` apply as the user's choice.
///   Without it the dir is untrusted: a tier at or above Relaxed is set through the raise-only
///   `SAFE_AI_SKILL_TIER` instead, and `Tier::Off` or `env_read: deny` panic (they need
///   `--features test-hooks`).
/// - [`Invocation::sandbox`] sets, with `test-hooks`, the engine's sandbox override; without it a
///   `<cwd>/.claude/settings.local.json` (requires [`Invocation::cwd`] = the payload cwd; on
///   Linux without a system `bwrap`, `On` reads as unknown).
/// - [`Invocation::project_policy`] writes `<cwd>/.safe-ai-skill/policy.yaml` (requires `cwd`).
/// - [`Invocation::headless`] sets `SAFE_AI_SKILL_HEADLESS=1`.
/// - The Solana rules are on unless [`product_default`] selects the unconfigured product.
///   [`Invocation::solana`] explicitly selects either setting in both runs.
pub struct Invocation<'a> {
    program: Option<&'a Path>,
    args: Vec<String>,
    stdin: Option<String>,
    plugin_data: Option<&'a Path>,
    home: Option<&'a Path>,
    cwd: Option<&'a Path>,
    extra_env: Vec<(String, String)>,
    tier: Option<Tier>,
    env_read: Option<EnvRead>,
    sandbox: Option<SandboxMode>,
    project_policy: Option<String>,
    headless: bool,
    solana: bool,
}

impl<'a> Invocation<'a> {
    /// Start an invocation for subcommand `args` (e.g. `["gate-bash"]`).
    pub fn new(args: &[&str]) -> Self {
        Invocation {
            program: None,
            args: args.iter().map(|s| s.to_string()).collect(),
            stdin: None,
            plugin_data: None,
            home: None,
            cwd: None,
            extra_env: Vec::new(),
            tier: None,
            env_read: None,
            sandbox: None,
            project_policy: None,
            headless: false,
            solana: !product_default(),
        }
    }

    /// Set or clear `SAFE_AI_SKILL_SOLANA`, overriding the suite default.
    pub fn solana(mut self, on: bool) -> Self {
        self.solana = on;
        self
    }

    /// Select `tier` as the user's choice (see the type docs).
    pub fn tier(mut self, tier: Tier) -> Self {
        self.tier = Some(tier);
        self
    }

    /// Select `env_read` as the user's choice (see the type docs).
    pub fn env_read(mut self, env_read: EnvRead) -> Self {
        self.env_read = Some(env_read);
        self
    }

    /// Declare the Claude Code sandbox (see the type docs).
    pub fn sandbox(mut self, mode: SandboxMode) -> Self {
        self.sandbox = Some(mode);
        self
    }

    /// Write `yaml` as the project's `<cwd>/.safe-ai-skill/policy.yaml`.
    pub fn project_policy(mut self, yaml: impl Into<String>) -> Self {
        self.project_policy = Some(yaml.into());
        self
    }

    /// Run headless (`SAFE_AI_SKILL_HEADLESS=1`) or not (the default).
    pub fn headless(mut self, on: bool) -> Self {
        self.headless = on;
        self
    }

    /// Materialise the tier setup: files written, env pairs to set.
    fn tier_setup(&self) -> Vec<(String, String)> {
        let mut env = Vec::new();
        let user_choice = self.env_read.is_some() || self.tier.is_some();
        if user_choice && TEST_HOOKS {
            let data = self
                .plugin_data
                .expect(".tier/.env_read need .plugin_data(dir)");
            let dir = safe_ai_skill::datadir::DataDir {
                path: data.to_path_buf(),
                trusted: true,
            };
            let change = safe_ai_skill::tierstate::Change {
                project: None,
                tier: Some(self.tier.unwrap_or(Tier::Relaxed)),
                env_read: self.env_read,
                clear: false,
            };
            choose(&dir, &change);
            env.push((
                safe_ai_skill::datadir::TEST_TRUST_ENV.to_string(),
                "1".to_string(),
            ));
        } else if user_choice {
            match self.tier {
                Some(Tier::Off) => {
                    panic!("Tier::Off through the binary needs --features test-hooks")
                }
                Some(t) if t > Tier::Relaxed => {
                    env.push(("SAFE_AI_SKILL_TIER".into(), t.label().into()))
                }
                _ => {}
            }
            if self.env_read == Some(EnvRead::Deny) {
                panic!("env_read: deny through the binary needs --features test-hooks");
            }
        }
        if let Some(mode) = self.sandbox {
            if TEST_HOOKS {
                let word = match mode {
                    SandboxMode::On => "on",
                    SandboxMode::Off | SandboxMode::Unset => "off",
                };
                env.push((
                    safe_ai_skill::sandbox::TEST_OVERRIDE_ENV.to_string(),
                    word.to_string(),
                ));
            } else if mode != SandboxMode::Unset {
                let cwd = self.cwd.expect(".sandbox needs .cwd(project)");
                std::fs::create_dir_all(cwd.join(".claude")).expect("create .claude");
                let body = format!(r#"{{"sandbox":{{"enabled":{}}}}}"#, mode == SandboxMode::On);
                std::fs::write(cwd.join(".claude/settings.local.json"), body)
                    .expect("write settings.local.json");
            }
        }
        if let Some(yaml) = &self.project_policy {
            let cwd = self.cwd.expect(".project_policy needs .cwd(project)");
            std::fs::create_dir_all(cwd.join(".safe-ai-skill")).expect("create .safe-ai-skill");
            std::fs::write(cwd.join(".safe-ai-skill/policy.yaml"), yaml)
                .expect("write policy.yaml");
        }
        if self.headless {
            env.push(("SAFE_AI_SKILL_HEADLESS".into(), "1".into()));
        }
        if self.solana {
            env.push((SOLANA_ENV.into(), "on".into()));
        }
        env
    }

    /// Feed `body` to the process stdin.
    pub fn stdin(mut self, body: impl Into<String>) -> Self {
        self.stdin = Some(body.into());
        self
    }

    /// Sandbox the plugin-data dir (audit/spend/grants/lockfile live here).
    pub fn plugin_data(mut self, dir: &'a Path) -> Self {
        self.plugin_data = Some(dir);
        self
    }

    /// Override `HOME` (so `~/...` expansions stay inside the sandbox).
    pub fn home(mut self, dir: &'a Path) -> Self {
        self.home = Some(dir);
        self
    }

    /// Set the process working directory (so `current_dir()`-relative resolution — the
    /// catalog `registry_path` and the `add` registry lookup — points at a fixture project).
    pub fn cwd(mut self, dir: &'a Path) -> Self {
        self.cwd = Some(dir);
        self
    }

    /// Set an extra env var.
    pub fn env(mut self, key: &str, val: &str) -> Self {
        self.extra_env.push((key.to_string(), val.to_string()));
        self
    }

    /// Run `path`, a copy of the built binary placed elsewhere, instead of [`bin`].
    pub fn program(mut self, path: &'a Path) -> Self {
        self.program = Some(path);
        self
    }

    /// Run the binary and capture its output.
    pub fn run(self) -> Run {
        let mut cmd = Command::new(self.program.unwrap_or(Path::new(bin())));
        cmd.args(&self.args);
        if let Some(dir) = self.cwd {
            cmd.current_dir(dir);
        }
        cmd.stdin(Stdio::piped());
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::piped());

        // Hermetic env: clear inherited knobs that could perturb a decision.
        cmd.env_remove("SAFE_AI_SKILL_PROFILE");
        cmd.env_remove("SAFE_AI_SKILL_TIER");
        cmd.env_remove(safe_ai_skill::datadir::TEST_TRUST_ENV);
        cmd.env_remove(safe_ai_skill::sandbox::TEST_OVERRIDE_ENV);
        for var in HEADLESS_VARS {
            cmd.env_remove(var);
        }
        cmd.env_remove("ANCHOR_PROVIDER_URL");
        cmd.env_remove("SAFE_AI_SKILL_HOME");
        // They move a tool's folder out of the fake home, where a session start makes it (CI sets some).
        for var in [
            "CARGO_HOME",
            "RUSTUP_HOME",
            "GOPATH",
            "BUN_INSTALL",
            "PNPM_HOME",
            "YARN_GLOBAL_FOLDER",
            "npm_config_cache",
            "XDG_CACHE_HOME",
            "XDG_CONFIG_HOME",
            "XDG_DATA_HOME",
        ] {
            cmd.env_remove(var);
        }
        cmd.env_remove(SOLANA_ENV);
        cmd.env_remove("SAFE_AI_SKILL_TEST_PRODUCT_DEFAULT");
        // The CLI resolves the hooks' data dir from these and HOME: never the real one.
        cmd.env_remove("CLAUDE_PLUGIN_DATA");
        cmd.env_remove("CLAUDE_PROJECT_DIR");
        cmd.env_remove("CLAUDE_CONFIG_DIR");
        cmd.env_remove("CLAUDE_CODE_VERSION");
        cmd.env_remove("CLAUDE_CODE_EXECPATH");
        // The developer's own Claude Code session must not bind or see test requests.
        cmd.env_remove("CLAUDE_CODE_SESSION_ID");

        if let Some(pd) = self.plugin_data {
            cmd.env("CLAUDE_PLUGIN_DATA", pd);
        }
        let home = match self.home {
            Some(home) => home.to_path_buf(),
            None => std::env::temp_dir().join("safe-ai-skill-it-no-home"),
        };
        cmd.env("HOME", &home);
        // Data-dir discovery uses the OS user-database home, not HOME; `CLAUDE_CONFIG_DIR`
        // replaces it, so point that at the fake home too (an explicit `.env` overrides).
        cmd.env("CLAUDE_CONFIG_DIR", home.join(".claude"));
        // The standalone data dir (no plugin dir found) would prefer an existing one under the
        // real passwd home: pin it inside the fake home.
        if product_default() {
            cmd.env("XDG_DATA_HOME", home.join(".local/share"));
        }
        cmd.env_remove("LOCALAPPDATA");
        cmd.env("SAFE_AI_SKILL_DATA", standalone_data(&home));
        // Claude Code's temporary folder: the tests' own, so the engine never looks in the
        // machine's (`/tmp/claude-<uid>`). A test that wants another gives it (`.env`).
        cmd.env("CLAUDE_CODE_TMPDIR", claude_temp());
        for (k, v) in self.tier_setup().iter().chain(&self.extra_env) {
            cmd.env(k, v);
        }

        let mut child = cmd.spawn().expect("spawn safe-ai-skill");
        if let Some(body) = &self.stdin {
            // The child may finish and close stdin before we drain the whole body;
            // a resulting BrokenPipe is benign (it already read what it needed).
            match child
                .stdin
                .take()
                .expect("stdin pipe")
                .write_all(body.as_bytes())
            {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {}
                Err(e) => panic!("write stdin: {e}"),
            }
        }
        let out = child.wait_with_output().expect("wait safe-ai-skill");
        let mut stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        if cfg!(windows) && self.args.len() >= 2 && self.args[..2] == ["verify", "session"] {
            stdout = without_windows_notice(&stdout);
        }
        Run {
            stdout,
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            code: out.status.code(),
        }
    }
}

/// The Windows scope notice every SessionStart carries on Windows (`platform.rs`).
const WINDOWS_NOTICE: &str = "safe-ai-skill on Windows: the shell gates cover the Bash tool \
                              (Git Bash) only; PowerShell tool calls are not gated.";

/// A `verify session` emit as it would read on unix: the Windows notice removed and, when it
/// was the only thing said to the model, the plain-default tier line it brought along too
/// (a clean default session is silent). Tests about the notice itself are unit tests.
pub fn without_windows_notice(stdout: &str) -> String {
    let Ok(mut v) = serde_json::from_str::<serde_json::Value>(stdout.trim()) else {
        return stdout.to_string();
    };
    let strip = |text: &str| -> String {
        text.lines()
            .filter(|l| *l != WINDOWS_NOTICE)
            .collect::<Vec<_>>()
            .join("\n")
    };
    let plain_default = |text: &str| {
        text.starts_with("safe-ai-skill tier: relaxed")
            && text.contains(" (default); sandbox: ")
            && !text.contains('\n')
    };
    // On unix the tier line leads what the sweep reports to the user or the model, which is before the notice;
    // a tip comes after it, and alone.
    let reported = |text: &serde_json::Value| {
        let text = text.as_str().unwrap_or_default();
        let report = text.split(WINDOWS_NOTICE).next().unwrap_or_default();
        !plain_default(report.trim_end())
    };
    let drop_tier =
        !reported(&v["hookSpecificOutput"]["additionalContext"]) && !reported(&v["systemMessage"]);
    let fields: [&[&str]; 2] = [
        &["hookSpecificOutput", "additionalContext"],
        &["systemMessage"],
    ];
    for path in fields {
        let (parent, key) = match path {
            [k] => (&mut v, *k),
            [p, k] => (&mut v[*p], *k),
            _ => unreachable!(),
        };
        let Some(text) = parent.get(key).and_then(|t| t.as_str()).map(strip) else {
            continue;
        };
        let mut lines: Vec<&str> = text.lines().collect();
        if drop_tier && lines.first().is_some_and(|l| plain_default(l)) {
            lines.remove(0);
        }
        let text = lines.join("\n");
        let Some(map) = parent.as_object_mut() else {
            continue;
        };
        if text.is_empty() {
            map.remove(key);
        } else {
            map.insert(key.to_string(), serde_json::Value::String(text));
        }
    }
    let hso_left = v["hookSpecificOutput"]
        .as_object()
        .is_some_and(|m| m.keys().any(|k| k != "hookEventName"));
    if !hso_left {
        if let Some(map) = v.as_object_mut() {
            map.remove("hookSpecificOutput");
        }
    }
    if v.as_object().is_some_and(|m| m.is_empty()) {
        return String::new();
    }
    format!("{v}\n")
}

/// `p` as a Bash command spells it: `/`-separated (`C:/…` under Git Bash, where a backslash
/// is a shell escape). Unchanged on unix.
pub fn sh_path(p: &Path) -> String {
    p.to_str().expect("UTF-8 temp path").replace('\\', "/")
}

/// Extract `hookSpecificOutput.permissionDecision` from a PreToolUse emit.
pub fn permission_decision(v: &serde_json::Value) -> Option<String> {
    v.get("hookSpecificOutput")?
        .get("permissionDecision")?
        .as_str()
        .map(str::to_string)
}

/// The `permissionDecision` a PreToolUse gate run emitted, or `""` when it printed nothing
/// (no opinion: empty stdout, exit 0). Panics on a non-zero exit or on any other output.
pub fn decision_label(run: &Run) -> String {
    assert_eq!(
        run.code,
        Some(0),
        "gate exited {:?}\n--- stderr ---\n{}",
        run.code,
        run.stderr
    );
    if run.stdout.is_empty() {
        return String::new();
    }
    permission_decision(&run.json())
        .unwrap_or_else(|| panic!("no permissionDecision in {}", run.stdout))
}

/// A home, a project (a git repository) and a data folder to judge Bash commands in.
pub struct BashWorld {
    pub home: TempDir,
    pub proj: TempDir,
    /// One data folder for each tier, since the engine flushes the disk at every change of one.
    data: TempDir,
}

impl BashWorld {
    pub fn new(tag: &str) -> Self {
        let world = Self::in_project(tag, TempDir::new(&format!("{tag}-proj")));
        std::fs::create_dir_all(world.proj.join(".git")).expect("create the repository");
        world
    }

    /// A new home and data folder, and `proj` as it is: a folder that is [`kept`], say.
    pub fn in_project(tag: &str, proj: TempDir) -> Self {
        BashWorld {
            home: TempDir::new(&format!("{tag}-home")),
            proj,
            data: TempDir::new(&format!("{tag}-data")),
        }
    }

    fn data(&self, tier: Tier) -> PathBuf {
        let dir = data_at(&self.data, tier);
        std::fs::create_dir_all(&dir).expect("create a data folder");
        dir
    }

    /// The stricter decision of the two Bash hooks on `command`: `deny`, `ask`, `allow` or empty.
    pub fn verdict(&self, tier: Tier, command: &str) -> String {
        self.verdict_with(tier, command, &[])
    }

    /// [`BashWorld::verdict`] with `env` set for both hooks.
    pub fn verdict_with(&self, tier: Tier, command: &str, env: &[(&str, &str)]) -> String {
        self.said_with(tier, command, env).0
    }

    /// The decision of [`BashWorld::verdict_with`], and what the hook that made it printed.
    fn said_with(&self, tier: Tier, command: &str, env: &[(&str, &str)]) -> (String, String) {
        let input = serde_json::json!({
            "hook_event_name": "PreToolUse",
            "cwd": self.proj.path(),
            "tool_name": "Bash",
            "tool_input": { "command": command },
        });
        let data = self.data(tier);
        let hook = |sub: &str| {
            let mut inv = Invocation::new(&[sub])
                .plugin_data(&data)
                .home(self.home.path())
                .tier(tier);
            for (key, value) in env {
                inv = inv.env(key, value);
            }
            let run = inv.stdin(input.to_string()).run();
            (decision_label(&run), run.stdout)
        };
        // Both at once, as Claude Code runs them.
        let decisions = std::thread::scope(|s| {
            let secrets = s.spawn(|| hook("gate-bash-secrets"));
            [
                hook("gate-bash"),
                secrets.join().expect("gate-bash-secrets"),
            ]
        });
        ["deny", "ask", "allow"]
            .into_iter()
            .find_map(|d| decisions.iter().find(|(got, _)| got == d))
            .cloned()
            .unwrap_or_default()
    }

    /// Whether a Bash hook denies `command` at `tier` as a SOL transfer on mainnet or an
    /// unidentified cluster ([`mainnet_sol`]).
    pub fn refuses_sol(&self, tier: Tier, command: &str) -> bool {
        let input = serde_json::json!({
            "hook_event_name": "PreToolUse",
            "cwd": self.proj.path(),
            "tool_name": "Bash",
            "tool_input": { "command": command },
        });
        let data = self.data(tier);
        ["gate-bash", "gate-bash-secrets"].iter().any(|sub| {
            let run = Invocation::new(&[sub])
                .plugin_data(&data)
                .home(self.home.path())
                .tier(tier)
                .stdin(input.to_string())
                .run();
            decision_label(&run) == "deny" && run.stdout.contains("SOL transfer on ")
        })
    }

    /// [`BashWorld::expect`], where a wanted `ask` may be the deny of a SOL transfer on mainnet or an
    /// unidentified cluster ([`BashWorld::refuses_sol`]): the line runs one the gate can read.
    pub fn expect_or_sol<S: AsRef<str>>(&self, tier: Tier, want: &str, commands: &[S]) {
        let wrong: Vec<String> = commands
            .iter()
            .map(AsRef::as_ref)
            .filter_map(|command| {
                let got = self.verdict(tier, command);
                let refused = want == "ask" && got == "deny" && self.refuses_sol(tier, command);
                (got != want && !refused).then(|| format!("want {want:?}, got {got:?}: {command}"))
            })
            .collect();
        assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
    }

    /// Fails with every command whose decision at `tier` is not `want`, and what the hook said of it.
    pub fn expect<S: AsRef<str>>(&self, tier: Tier, want: &str, commands: &[S]) {
        let wrong: Vec<String> = commands
            .iter()
            .map(AsRef::as_ref)
            .filter_map(|command| {
                let (got, said) = self.said_with(tier, command, &[]);
                (got != want).then(|| format!("want {want:?}, got {got:?}: {command}\n    {said}"))
            })
            .collect();
        assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
    }
}

/// Write the Solana CLI config in `home`, naming the RPC URL `url`, as `solana config set` writes it: the file the
/// gates read for the cluster of a command that names none.
pub fn write_cli_config(home: &Path, url: &str) {
    let dir = home.join(".config/solana/cli");
    std::fs::create_dir_all(&dir).expect("create the CLI config folder");
    let keypair = home.join(".config/solana/id.json");
    let text = format!(
        "---\njson_rpc_url: \"{url}\"\nwebsocket_url: \"\"\nkeypair_path: {}\ncommitment: confirmed\n",
        keypair.display()
    );
    std::fs::write(dir.join("config.yml"), text).expect("write the CLI config");
}

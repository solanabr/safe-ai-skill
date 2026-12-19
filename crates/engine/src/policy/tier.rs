//! Tiers: the strictness the user picked, as an input.
//!
//! `off < relaxed < medium < high`; `relaxed` is the default. **Off is `SAFE_AI_SKILL_DISABLE=1`
//! for the hooks**, in the projects where it applies, but for one thing: the dispatcher answers
//! every hook before any gate runs (`hook` in `main.rs`), so no gate has an opinion and nothing
//! is redacted, scanned or written into the settings, except that safe-ai-skill still guards its
//! own files ([`crate::gates::ownfiles`]). Only the user's own confirmed choice selects it; every
//! other source only raises. The old profile names are input aliases (`strict`/`autopilot` →
//! relaxed, `paranoid` → high).
//!
//! ## Resolution ([`resolve`]), per hook, for the session's project root ([`session_root`])
//!
//! 1. `base`: the plugin default policy's `tier` (`relaxed`).
//! 2. `user`: the authenticated `tier.json` in a trusted data dir ([`crate::tierstate`]):
//!    `projects[root]`, else `global`, else `base`. The only channel that can select a tier
//!    below the floors or below `base`, and only through a whole-prompt nonce confirmation.
//! 3. Raise-only hints: the repo `.safe-ai-skill/policy.yaml` `tier` (or legacy
//!    `active_profile`), which a tool that sets safe-ai-skill up for a project (solana-ai-kit,
//!    say) writes, and the env `SAFE_AI_SKILL_TIER` / `SAFE_AI_SKILL_PROFILE`.
//!    `effective = max(user, hints…)`; a hint below the user value is ignored with a note.
//! 4. Where the call stands may only raise the result ([`OtherProject`]): when its cwd is in
//!    another project (a nested repository, say), that project's own resolution (its `projects`
//!    entry, else `global`, else `base`), and the hints of another overlay the cwd
//!    would use. A call never gets less than its own directory would give it.
//! 5. A linked worktree takes its main checkout's as a floor ([`main_checkout`]): the main
//!    checkout's `projects` entry and its overlay's hints raise the result, named as the main
//!    checkout's. The worktree may lack the overlay, which projects often leave out of git.
//!
//! `env_read` resolves the same way: the user value from `tier.json` (loosened back to `tier`
//! only through a confirmation), else the base policy's; a repo value, the other project's own
//! value, or the main checkout's, may only tighten it.
//!
//! Notes reach the model at SessionStart, so they echo only known words, never file text.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::datadir::DataDir;
use crate::gates::keyfiles;
use crate::sandbox::SandboxState;
use crate::tierstate::{self, UserStatus};

/// Env var naming a tier; it may only raise the effective tier.
pub const TIER_ENV: &str = "SAFE_AI_SKILL_TIER";

/// Legacy env var naming a profile; read as a tier alias, raise-only like [`TIER_ENV`].
pub const PROFILE_ENV: &str = "SAFE_AI_SKILL_PROFILE";

/// Firewall strictness, ordered `Off < Relaxed < Medium < High`.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum Tier {
    /// The hooks are off: none has an opinion or changes anything, but safe-ai-skill still guards
    /// its own files ([`crate::gates::ownfiles`]). Gates called at Off directly (the CLI's checks)
    /// judge as before.
    Off,
    /// The default.
    #[default]
    Relaxed,
    /// Relaxed plus project env write denies.
    Medium,
    /// A repo you distrust: never `allow`, Class C denied, HIGH packs denied until trusted,
    /// project env reads denied.
    High,
}

impl Tier {
    /// Every tier, loosest first.
    pub const ALL: [Tier; 4] = [Tier::Off, Tier::Relaxed, Tier::Medium, Tier::High];

    /// The canonical lowercase name.
    pub fn label(self) -> &'static str {
        match self {
            Tier::Off => "off",
            Tier::Relaxed => "relaxed",
            Tier::Medium => "medium",
            Tier::High => "high",
        }
    }

    /// Parse a tier name or a legacy profile alias (`strict`/`autopilot` → relaxed,
    /// `paranoid` → high). Surrounding whitespace and ASCII case are ignored; anything else is
    /// `None`.
    pub fn parse(word: &str) -> Option<Tier> {
        match word.trim().to_ascii_lowercase().as_str() {
            "off" => Some(Tier::Off),
            "relaxed" | "strict" | "autopilot" => Some(Tier::Relaxed),
            "medium" => Some(Tier::Medium),
            "high" | "paranoid" => Some(Tier::High),
            _ => None,
        }
    }

    /// Whether `word` is a legacy profile name rather than a tier name.
    pub fn is_alias(word: &str) -> bool {
        matches!(
            word.trim().to_ascii_lowercase().as_str(),
            "strict" | "autopilot" | "paranoid"
        )
    }

    /// The label shown at SessionStart and in `status`: `relaxed (hooks only)` when the Claude
    /// Code sandbox is not on.
    pub fn display(self, sandbox: SandboxState) -> String {
        if sandbox == SandboxState::On {
            self.label().to_string()
        } else {
            format!("{} (hooks only)", self.label())
        }
    }
}

/// Where the effective tier came from.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TierSource {
    /// The plugin default policy.
    #[default]
    Base,
    /// `tier.json` `global`.
    UserGlobal,
    /// `tier.json` `projects[root]`.
    UserProject,
    /// The repo's `.safe-ai-skill/policy.yaml` (raise-only).
    RepoPolicy,
    /// `SAFE_AI_SKILL_TIER` / `SAFE_AI_SKILL_PROFILE` (raise-only).
    Env,
    /// The main checkout's `tier.json` `projects[root]`, a floor for a linked worktree of it.
    MainProject,
    /// The main checkout's `.safe-ai-skill/policy.yaml`, a floor for a linked worktree of it.
    MainPolicy,
    /// `tier.json` was deleted after a tier was set: High until the user sets one again.
    StateDeleted,
    /// `tier.json` failed authentication: High until the user sets a tier again.
    StateTampered,
}

impl TierSource {
    /// A short human label.
    pub fn label(self) -> &'static str {
        match self {
            TierSource::Base => "default",
            TierSource::UserGlobal => "your setting",
            TierSource::UserProject => "your project setting",
            TierSource::RepoPolicy => "repo .safe-ai-skill/policy.yaml",
            TierSource::Env => "env",
            TierSource::MainProject => "your project setting for the main checkout",
            TierSource::MainPolicy => "main checkout .safe-ai-skill/policy.yaml",
            TierSource::StateDeleted => "tier.json deleted",
            TierSource::StateTampered => "tier.json failed authentication",
        }
    }
}

/// Raw reads of project env files (`secrets.env_read`), ordered by looseness: `Deny < Tier`.
///
/// `tier` (the default) lets the tier decide: open at Relaxed, denied from Medium (at Off the
/// hooks are off).
/// `deny` is a tightening the user (or a repo) may choose: denied at every tier. The 1.1.0
/// loosening values `ask` and the sandbox-conditioned `tier` were retired in 1.2.0; a stored
/// `ask` reads as `tier` and is removed at the next SessionStart ([`crate::migrate`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum EnvRead {
    /// Raw reads denied at every tier; served by `safe-ai-skill env`.
    Deny,
    /// Raw reads follow the tier (the default).
    #[default]
    Tier,
}

impl<'de> Deserialize<'de> for EnvRead {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let word = String::deserialize(d)?;
        EnvRead::parse(&word)
            .or_else(|| EnvRead::is_retired(&word).then_some(EnvRead::Tier))
            .ok_or_else(|| serde::de::Error::custom("expected deny|tier"))
    }
}

impl EnvRead {
    /// The policy word.
    pub fn label(self) -> &'static str {
        match self {
            EnvRead::Deny => "deny",
            EnvRead::Tier => "tier",
        }
    }

    /// Parse a policy word (`deny|tier`, ASCII case and whitespace ignored).
    pub fn parse(word: &str) -> Option<EnvRead> {
        match word.trim().to_ascii_lowercase().as_str() {
            "deny" => Some(EnvRead::Deny),
            "tier" => Some(EnvRead::Tier),
            _ => None,
        }
    }

    /// Whether `word` is the retired 1.1.0 value `ask` (stored values still load, as `tier`).
    pub fn is_retired(word: &str) -> bool {
        word.trim().eq_ignore_ascii_case("ask")
    }
}

/// A raise-only tier hint as read from a file field: `tier` is `None` when the value is not a
/// tier name (the note then says so without echoing it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawHint {
    /// The field that held it (`tier`, `active_profile`, …).
    pub field: &'static str,
    /// The parsed tier.
    pub tier: Option<Tier>,
}

/// What gates see of the tier: carried by the effective [`crate::policy::Policy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TierContext {
    /// The effective tier.
    pub tier: Tier,
    /// Where it came from.
    pub source: TierSource,
    /// The effective `env_read`.
    pub env_read: EnvRead,
    /// Declared Claude Code sandbox state for the project.
    pub sandbox: SandboxState,
    /// Whether the session is headless.
    pub headless: bool,
    /// Whether a CI marker says that this runs in CI ([`crate::headless::in_ci`]).
    pub ci: bool,
    /// The env escapes the hook's own environment sets ([`crate::headless::Escapes`]).
    pub escapes: crate::headless::Escapes,
    /// Let no ask through when headless: the run is headless only by markers the project may
    /// have set ([`crate::headless::unproven`]), or the text is not a command of its own.
    pub strict: bool,
    /// Whether the Solana rules run ([`crate::policy::solana`]). On until
    /// [`crate::policy::load_runtime`] resolves it (off unless a source turns it on), so a policy
    /// built without that judges as 1.3.5 did.
    pub solana: bool,
    /// The Bash call being judged asks to run outside Claude Code's sandbox
    /// (`dangerouslyDisableSandbox`), where what it runs may write files the sandbox would close.
    pub outside: bool,
}

impl Default for TierContext {
    fn default() -> Self {
        TierContext {
            tier: Tier::default(),
            source: TierSource::default(),
            env_read: EnvRead::default(),
            sandbox: SandboxState::default(),
            headless: false,
            ci: false,
            escapes: crate::headless::Escapes::default(),
            strict: false,
            solana: true,
            outside: false,
        }
    }
}

/// The outcome of [`resolve`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolution {
    /// The effective tier.
    pub tier: Tier,
    /// Where it came from.
    pub source: TierSource,
    /// The user-scope value (or the base when there is none).
    pub user: Tier,
    /// Where the user-scope value came from (`Base` when there is none).
    pub user_source: TierSource,
    /// The effective `env_read`.
    pub env_read: EnvRead,
    /// Ignored hints and state warnings, one line each.
    pub notes: Vec<String>,
    /// Where the Solana switch is turned on, `None` when it is off
    /// ([`crate::policy::solana::resolve`], set by [`crate::policy::load_runtime`]).
    pub solana: Option<crate::policy::solana::Source>,
}

/// The project root for a payload `cwd`: the nearest ancestor of its canonical path holding a
/// `.git` entry (the git toplevel), else the canonical `cwd`. No git is run.
pub fn project_root(cwd: &Path) -> PathBuf {
    let base = std::fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());
    base.ancestors()
        .find(|dir| std::fs::symlink_metadata(dir.join(".git")).is_ok())
        .map(Path::to_path_buf)
        .unwrap_or(base)
}

static SESSION_DIR: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// Fix the session's project dir for a client whose hook `cwd` is a command's working dir
/// (opencode's `workdir`, [`crate::adapt_opencode`]): it stands in for `CLAUDE_PROJECT_DIR` in
/// [`session_root`]. The first call wins.
pub fn set_session_dir(dir: &Path) {
    let _ = SESSION_DIR.set(dir.to_path_buf());
}

/// The session's project dir: the one [`set_session_dir`] fixed, else `CLAUDE_PROJECT_DIR` (the
/// directory a Claude Code session started in) when it names a directory, else the hook `cwd`.
pub fn session_dir(cwd: &Path) -> PathBuf {
    let fixed = SESSION_DIR
        .get()
        .cloned()
        .or_else(|| std::env::var_os("CLAUDE_PROJECT_DIR").map(PathBuf::from));
    session_dir_in(cwd, fixed)
}

/// [`session_dir`] with the fixed dir given (`None` when there is none).
pub fn session_dir_in(cwd: &Path, fixed: Option<PathBuf>) -> PathBuf {
    fixed
        .filter(|p| p.is_absolute() && p.is_dir())
        .unwrap_or_else(|| cwd.to_path_buf())
}

/// The session's project root: the [`project_root`] of its [`session_dir`]. Fixed for the
/// session: a `cd` never makes another project.
pub fn session_root(cwd: &Path) -> PathBuf {
    project_root(&session_dir(cwd))
}

/// Whether the checkout at `dir` is a linked worktree (`git worktree add`) of the repository
/// `root` is a checkout of: its `.git` is a file naming a git directory right under
/// `<common dir>/worktrees/`, with `root`'s common dir (`git rev-parse --git-common-dir`). Read
/// from the files; no git is run. A nested repository, a submodule and a worktree of another
/// repository are not.
pub fn is_worktree_of(dir: &Path, root: &Path) -> bool {
    let real = |path: PathBuf| crate::localfs::canonicalize(path).ok();
    std::fs::symlink_metadata(dir.join(".git")).is_ok_and(|m| m.is_file())
        && keyfiles::git_dir(dir).and_then(real).is_some_and(|git| {
            keyfiles::common_dir(root)
                .and_then(real)
                .is_some_and(|common| git.parent() == Some(common.join("worktrees").as_path()))
        })
}

/// The main checkout of the linked worktree at `root` (`git worktree add`, `claude --worktree`):
/// the `gitdir:` its `.git` file names, that directory's `commondir`, and the checkout holding
/// that `.git`, as far as the git directory confirms it ([`crate::firewall::gitlink`]). Read from
/// the files; no git is run. `None` for any other checkout, and for a worktree of a bare
/// repository, whose main checkout has no files, or of one that is gone.
pub fn main_checkout(root: &Path) -> Option<PathBuf> {
    use crate::firewall::gitlink::{self, Link};
    let top = crate::firewall::target::simplified(crate::localfs::canonicalize(root).ok()?);
    let Link::Worktree(common) = gitlink::of(&top) else {
        return None;
    };
    // A repository with files of its own has an index.
    let checkout = common.file_name() == Some(".git".as_ref())
        && std::fs::symlink_metadata(common.join("index")).is_ok_and(|m| m.is_file());
    common.parent().filter(|_| checkout).map(Path::to_path_buf)
}

/// The inputs of [`resolve_from`], gathered from files and the environment by [`resolve`].
#[derive(Debug, Clone)]
pub struct Inputs {
    /// The plugin default policy's tier.
    pub base: Tier,
    /// The plugin default policy's `env_read` (after the repo ratchet).
    pub base_env_read: EnvRead,
    /// The user-scope choice from `tier.json`.
    pub user: tierstate::UserChoice,
    /// The repo `policy.yaml` hints.
    pub repo: Vec<RawHint>,
    /// The repo's own `secrets.env_read`, when it sets a known word (raise-only).
    pub repo_env_read: Option<EnvRead>,
    /// The env hints.
    pub env: Vec<RawHint>,
    /// What applies where the call stands, when that differs from the session.
    pub other: OtherProject,
    /// What applies to the main checkout, when the session's project is a linked worktree of it
    /// ([`main_checkout`]): a floor, named as the main checkout's.
    pub main: OtherProject,
}

/// What applies where a call stands when that differs from the session: the project of its
/// cwd, when it is another one (a nested repository, say), and the overlay it would use, when
/// that is another file. It may only raise the tier and tighten `env_read`: it never lowers the
/// session's.
#[derive(Debug, Clone, Default)]
pub struct OtherProject {
    /// The user-scope choice for the other project (`projects[root]`, else `global`); `None`
    /// when the call is in the session's project.
    pub user: Option<tierstate::UserChoice>,
    /// The other overlay's hints.
    pub repo: Vec<RawHint>,
    /// The other overlay's `secrets.env_read`, when it sets a known word.
    pub repo_env_read: Option<EnvRead>,
}

impl OtherProject {
    /// Read what applies to the project at `root` (`None`: the session's own) and the tier
    /// inputs of the overlay in `overlay` (`None`: the session's own). A checkout of the
    /// `session`'s repository is the same project: only a choice made for that checkout counts,
    /// not the user's global one.
    pub fn read(
        dir: &DataDir,
        session: &Path,
        root: Option<&Path>,
        overlay: Option<&Path>,
    ) -> OtherProject {
        let (repo, repo_env_read) = overlay
            .map(super::project_overlay_tier_inputs)
            .unwrap_or_default();
        let user = |root: &Path| {
            let choice = tierstate::user_choice(dir, root);
            let same = is_worktree_of(root, session) || is_worktree_of(session, root);
            let own = !matches!(choice.tier, None | Some((_, TierSource::UserGlobal)));
            (!same || own).then_some(choice)
        };
        OtherProject {
            user: root.and_then(user),
            repo,
            repo_env_read,
        }
    }
}

/// Resolve the effective tier and `env_read` for the session's project at `root`
/// ([`session_root`]); what applies where the call stands (`other`) and, for a linked worktree,
/// what applies to its main checkout (`main`) may only raise the result ([`OtherProject`]).
///
/// `base`, `base_env_read`, the repo hints and the repo `env_read` come from the loaded
/// policy (`policy`, the session's); `env` looks up an environment variable.
pub fn resolve(
    root: &Path,
    dir: &DataDir,
    policy: &crate::policy::Policy,
    env: &dyn Fn(&str) -> Option<String>,
    other: OtherProject,
    main: OtherProject,
) -> Resolution {
    resolve_from(Inputs {
        base: policy.base_tier,
        base_env_read: EnvRead::parse(&policy.secrets.env_read).unwrap_or_default(),
        user: tierstate::user_choice(dir, root),
        repo: policy.repo_tier_hints.clone(),
        repo_env_read: policy.repo_env_read,
        env: env_hints(env),
        other,
        main,
    })
}

impl Default for Inputs {
    fn default() -> Self {
        Inputs {
            base: Tier::Relaxed,
            base_env_read: EnvRead::Tier,
            user: tierstate::UserChoice::default(),
            repo: Vec::new(),
            repo_env_read: None,
            env: Vec::new(),
            other: OtherProject::default(),
            main: OtherProject::default(),
        }
    }
}

/// [`resolve`] over gathered inputs (pure).
pub fn resolve_from(inputs: Inputs) -> Resolution {
    let mut notes = Vec::new();
    match inputs.user.status {
        UserStatus::Tampered => notes.push(
            "tier.json failed authentication (MAC mismatch, rolled back, or the state key is \
             missing); tier high applies until you choose a tier again with \
             `safe-ai-skill tier <off|relaxed|medium|high>`"
                .to_string(),
        ),
        UserStatus::Untrusted => notes.push(
            "user tier ignored: data dir untrusted (tier.json is not under \
             ~/.claude/plugins/data, or that dir is inside the project)"
                .to_string(),
        ),
        UserStatus::Deleted => notes.push(
            "tier.json was deleted after a tier was set; tier high applies until you choose a \
             tier again with `safe-ai-skill tier <off|relaxed|medium|high>`"
                .to_string(),
        ),
        UserStatus::Valid | UserStatus::Missing => {}
    }
    let (user, user_source) = inputs.user.tier.unwrap_or((inputs.base, TierSource::Base));

    let mut hints: Vec<(TierSource, &'static str, Tier)> = Vec::new();
    let mut collect = |source: TierSource, list: &[RawHint], notes: &mut Vec<String>| {
        for h in list {
            match h.tier {
                Some(t) => hints.push((source, h.field, t)),
                None => notes.push(format!(
                    "{} `{}` is not a tier name; ignored",
                    source.label(),
                    h.field
                )),
            }
        }
    };
    collect(TierSource::RepoPolicy, &inputs.repo, &mut notes);
    collect(TierSource::Env, &inputs.env, &mut notes);

    // What applies to the other project raises like a hint, without notes: it is not the
    // session's. Without a choice of its own, its tier is the base.
    let other = &inputs.other;
    let other_user =
        (other.user.as_ref()).map(|c| c.tier.unwrap_or((inputs.base, TierSource::Base)));
    let other_hints = other_user
        .map(|(t, source)| (source, Some(t)))
        .into_iter()
        .chain(other.repo.iter().map(|h| (TierSource::RepoPolicy, h.tier)))
        .filter_map(|(source, t)| Some((source, t?)));
    // The main checkout's raises the same way, named as the main checkout's. Only a choice made
    // for it is read ([`OtherProject::read`]): the user's global one is the session's already.
    let main = &inputs.main;
    let main_user = (main.user.as_ref())
        .and_then(|c| c.tier)
        .map(|(t, source)| {
            let source = match source {
                TierSource::UserProject => TierSource::MainProject,
                other => other,
            };
            (source, Some(t))
        });
    let main_hints = main_user
        .into_iter()
        .chain(main.repo.iter().map(|h| (TierSource::MainPolicy, h.tier)))
        .filter_map(|(source, t)| Some((source, t?)));
    let (mut tier, mut source) = (user, user_source);
    let raises = hints.iter().map(|&(s, _, t)| (s, t));
    let raises = raises.chain(other_hints).chain(main_hints);
    for (hint_source, t) in raises {
        if t > tier {
            tier = t;
            source = hint_source;
        }
    }
    for &(hint_source, field, t) in &hints {
        if t < user {
            notes.push(format!(
                "{} `{field}: {}` ignored: it is below {} ({}); repo and env settings may only \
                 raise the tier",
                hint_source.label(),
                t.label(),
                user.label(),
                user_source.label()
            ));
        }
    }
    if tier > user && user_source != TierSource::Base {
        notes.push(format!(
            "tier {} applies: {} sets a floor above {} ({}); change the floor to go lower",
            tier.label(),
            source.label(),
            user.label(),
            user_source.label()
        ));
    }

    let mut env_read = inputs.user.env_read.unwrap_or(inputs.base_env_read);
    let tighter = [
        inputs.repo_env_read,
        (other.user.as_ref()).map(|c| c.env_read.unwrap_or(inputs.base_env_read)),
        other.repo_env_read,
        (main.user.as_ref()).and_then(|c| c.env_read),
        main.repo_env_read,
    ];
    for value in tighter.into_iter().flatten() {
        env_read = env_read.min(value);
    }

    Resolution {
        tier,
        source,
        user,
        user_source,
        env_read,
        notes,
        solana: None,
    }
}

/// The env hints: [`TIER_ENV`] and [`PROFILE_ENV`], when set and non-blank.
pub fn env_hints(env: &dyn Fn(&str) -> Option<String>) -> Vec<RawHint> {
    [(TIER_ENV, TIER_ENV), (PROFILE_ENV, PROFILE_ENV)]
        .into_iter()
        .filter_map(|(var, field)| {
            let value = env(var)?;
            let value = value.trim();
            (!value.is_empty()).then(|| RawHint {
                field,
                tier: Tier::parse(value),
            })
        })
        .collect()
}

/// The UTF-8 text of `path` when it is at most `max` bytes, read with a bound (the file may
/// grow after a size check); `None` otherwise.
pub(crate) fn read_bounded(path: &Path, max: u64) -> Option<String> {
    use std::io::Read;
    let file = open_regular(path).ok()?;
    let mut text = String::new();
    file.take(max.saturating_add(1))
        .read_to_string(&mut text)
        .ok()?;
    (u64::try_from(text.len()).ok()? <= max).then_some(text)
}

/// Set once a file [`open_regular`] was asked for could not be opened for want of a file
/// descriptor: what it holds (a tier it raises, say) was not read ([`wanted_a_descriptor`]).
static WANTED_A_DESCRIPTOR: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Whether a file [`open_regular`] was asked for could not be opened for want of a file descriptor
/// (EMFILE, ENFILE), so far in this process.
pub fn wanted_a_descriptor() -> bool {
    WANTED_A_DESCRIPTOR.load(std::sync::atomic::Ordering::Relaxed)
}

/// `opts.open(path)`, noting a failure for want of a descriptor ([`wanted_a_descriptor`]). A
/// `test-hooks` build fails a path ending in `SAFE_AI_SKILL_TEST_EMFILE` that way.
fn open_noting_want(opts: &std::fs::OpenOptions, path: &Path) -> std::io::Result<std::fs::File> {
    #[cfg(all(unix, feature = "test-hooks"))]
    let opened = match std::env::var_os("SAFE_AI_SKILL_TEST_EMFILE") {
        Some(end) if path.ends_with(&end) => Err(std::io::Error::from_raw_os_error(libc::EMFILE)),
        _ => opts.open(path),
    };
    #[cfg(not(all(unix, feature = "test-hooks")))]
    let opened = opts.open(path);
    #[cfg(unix)]
    if let Err(e) = &opened {
        if matches!(e.raw_os_error(), Some(libc::EMFILE | libc::ENFILE)) {
            WANTED_A_DESCRIPTOR.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }
    opened
}

/// Open the regular file `path`, links followed, for reading. Anything else there is an error, a
/// named pipe included: a plain open would wait for a writer, and the hook with it.
pub(crate) fn open_regular(path: &Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NONBLOCK);
    }
    let file = open_noting_want(&opts, path)?;
    if file.metadata()?.is_file() {
        Ok(file)
    } else {
        Err(std::io::ErrorKind::InvalidInput.into())
    }
}

/// The shipped per-gate table (Off / Relaxed / Medium / High), the single source the table under
/// `## Behaviour per gate` in `docs/tiers.md` is checked against (`tests/readme_tier_table.rs`).
/// The exfil tripwire and the other tripwire gates have no row: their verdicts per tier are in that
/// page's "Tripwire gates by tier". Off is the hooks turned off ([`Tier::Off`]): no gate has an
/// opinion and nothing is redacted or scanned; safe-ai-skill guards only its own files, and the
/// state stays authenticated.
pub const GATE_TABLE: &[(&str, [&str; 4])] = &[
    (
        "Key material + home credential stores, path or command-form read",
        ["n/o", "deny", "deny", "deny"],
    ),
    (
        "Shell and REPL history files, path or command read",
        ["n/o", "deny", "deny", "deny"],
    ),
    (
        "Key material to a network-capable command",
        ["n/o", "deny", "deny", "deny"],
    ),
    (
        "Project .env / .env.* raw read (Read, Grep, Bash readers, MCP code), default env_read: tier",
        ["n/o", "n/o", "deny", "deny"],
    ),
    (
        "Project .env / .env.* raw read, user-scope env_read: deny",
        ["n/o", "deny", "deny", "deny"],
    ),
    (
        "Other env files raw read (.envrc, *.env, .dev.vars, env files outside the project)",
        ["n/o", "deny", "deny", "deny"],
    ),
    (
        "The Solana CLI's config read by a Bash command, a Read or a Grep",
        ["n/o", "n/o", "n/o", "n/o"],
    ),
    (
        "varlock value printers",
        ["n/o", "= raw read", "= raw read", "= raw read"],
    ),
    (
        ".env.schema, templates (content guard applies)",
        ["n/o", "n/o", "n/o", "n/o"],
    ),
    (
        "Write/Edit/MultiEdit, Bash write or agent env set|unset to project .env / .env.*",
        ["n/o", "n/o", "deny", "n/o"],
    ),
    (
        "Write/Edit/MultiEdit or Bash write to other env files",
        ["n/o", "n/o", "deny", "deny"],
    ),
    (
        "Write/Edit/MultiEdit that replaces a value in an existing file with a redaction marker",
        ["n/o", "deny", "deny", "deny"],
    ),
    (
        "env keys",
        ["n/o", "n/o", "n/o", "n/o"],
    ),
    (
        "Pattern redaction",
        ["off", "on", "on", "on"],
    ),
    (
        "Value scrub, except the Read response of a raw env read the tier permits",
        ["off", "on", "on", "on"],
    ),
    (
        "Class U, mainnet, Unknown, or any cluster not positively identified as localnet/devnet/testnet",
        ["n/o", "deny", "deny", "deny"],
    ),
    (
        "Class U, positively identified localnet/devnet/testnet: spl-token rows; localnet: also --final, finalize",
        ["n/o", "n/o", "ask", "deny"],
    ),
    (
        "Class U, positively identified localnet/devnet/testnet: any other row",
        ["n/o", "ask", "ask", "deny"],
    ),
    (
        "Default-wallet destruction",
        ["n/o", "deny", "deny", "deny"],
    ),
    (
        "Class C on mainnet or Unknown",
        ["n/o", "ask", "ask", "deny"],
    ),
    (
        "Class C on mainnet or Unknown with a live confirmed grant covering it",
        ["n/o", "allow", "allow", "deny"],
    ),
    (
        "SOL transfer (solana transfer, pay) on mainnet or Unknown, grant or not",
        ["n/o", "deny", "deny", "deny"],
    ),
    (
        "Class C on identified test cluster: deploy/upgrade/buffer write, spl-token transfer",
        ["n/o", "n/o", "n/o", "ask"],
    ),
    (
        "Class C on identified test cluster: transfer within spend caps",
        ["n/o", "allow", "allow", "ask"],
    ),
    (
        "Class C on identified test cluster: authority change, spl-token gc, program close --buffers",
        ["n/o", "n/o", "ask", "ask"],
    ),
    (
        "Unparseable/opaque/dynamic Solana-family command",
        ["n/o", "ask", "ask", "deny"],
    ),
    (
        "Shell code a command substitution prints, run through a pipe, here-string or process substitution",
        ["n/o", "ask", "ask", "deny"],
    ),
    (
        "MCP value-moving or signing tool",
        ["n/o", "ask", "ask", "deny"],
    ),
    (
        "The text of an env file flowing into a network sink (pipe, redirect, substitution, loader, code)",
        ["n/o", "deny", "deny", "deny"],
    ),
    (
        "... a loader running only curl/wget requests that send nothing but their own words",
        ["n/o", "ask", "deny", "deny"],
    ),
    (
        "... interpreter code picking single keys out of it by name for a service call",
        ["n/o", "ask", "deny", "deny"],
    ),
    (
        "A curl/wget request with loaded env variables or one picked key, host off the exfil list",
        ["n/o", "as without the file", "deny (loading or picking is a raw read)", "deny"],
    ),
    (
        "A curl/wget request with a variable that holds a wallet's key or a seed phrase, unless to this machine",
        ["n/o", "deny", "deny", "deny"],
    ),
    (
        "Inline curl/wget POST body to a known Solana RPC host",
        ["n/o", "n/o", "n/o", "ask"],
    ),
    (
        "curl/wget POST or upload to any other non-localhost host, carrying no secret material",
        ["n/o", "n/o", "ask", "ask"],
    ),
    (
        "... carrying secret material (body variable, key path, env dump, env value, ...)",
        ["n/o", "ask", "ask", "ask"],
    ),
    (
        "Supply chain: combo, drift, lock_mismatch, unscanned",
        ["off", "deny in place", "deny in place", "deny in place"],
    ),
    (
        "Supply chain: HIGH heuristic (unreviewed)",
        ["off", "report", "report", "deny in place"],
    ),
    (
        "safe-ai-skill's own files: its state key read, or its data dir or installed plugin written, deleted, moved or locked (Bash and MCP: any use of them)",
        ["deny", "deny", "deny", "deny"],
    ),
    (
        "Tamper tripwire on other files (settings, hooks, config content), prompt guard",
        ["off", "on", "on", "on"],
    ),
    (
        "Authenticated state (tier.json, grants, spend ledger)",
        ["on", "on", "on", "on"],
    ),
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tierstate::UserChoice;

    fn hint(field: &'static str, tier: Option<Tier>) -> RawHint {
        RawHint { field, tier }
    }

    fn inputs() -> Inputs {
        Inputs::default()
    }

    #[test]
    fn order_names_and_aliases() {
        assert!(Tier::Off < Tier::Relaxed && Tier::Relaxed < Tier::Medium);
        assert!(Tier::Medium < Tier::High);
        assert_eq!(Tier::default(), Tier::Relaxed);
        for (word, tier) in [
            ("off", Tier::Off),
            ("relaxed", Tier::Relaxed),
            ("medium", Tier::Medium),
            ("high", Tier::High),
            ("strict", Tier::Relaxed),
            ("autopilot", Tier::Relaxed),
            ("paranoid", Tier::High),
            (" HIGH ", Tier::High),
        ] {
            assert_eq!(Tier::parse(word), Some(tier), "{word}");
        }
        for bad in ["", "disable", "low", "max", "of f"] {
            assert_eq!(Tier::parse(bad), None, "{bad:?}");
        }
        assert!(Tier::is_alias("paranoid") && !Tier::is_alias("high"));
        assert_eq!(serde_json::to_string(&Tier::Medium).unwrap(), "\"medium\"");
        assert!(serde_json::from_str::<Tier>("\"paranoid\"").is_err());
    }

    #[test]
    fn env_read_is_ordered_by_looseness() {
        assert!(EnvRead::Deny < EnvRead::Tier);
        assert_eq!(EnvRead::default(), EnvRead::Tier);
        assert_eq!(EnvRead::parse("TIER"), Some(EnvRead::Tier));
        assert_eq!(EnvRead::parse("allow"), None);
        assert_eq!(EnvRead::parse("ask"), None);
    }

    #[test]
    fn a_stored_retired_ask_loads_as_tier() {
        let e: EnvRead = serde_json::from_str("\"ask\"").unwrap();
        assert_eq!(e, EnvRead::Tier);
        assert_eq!(serde_json::to_string(&e).unwrap(), "\"tier\"");
        assert!(serde_json::from_str::<EnvRead>("\"allow\"").is_err());
    }

    #[test]
    fn hooks_only_label_when_the_sandbox_is_not_on() {
        assert_eq!(Tier::Relaxed.display(SandboxState::On), "relaxed");
        assert_eq!(
            Tier::Relaxed.display(SandboxState::Off),
            "relaxed (hooks only)"
        );
        assert_eq!(
            Tier::High.display(SandboxState::Unknown),
            "high (hooks only)"
        );
    }

    #[test]
    fn hints_only_raise_and_lowerings_are_noted() {
        let mut i = inputs();
        i.repo = vec![hint("tier", Some(Tier::Off))];
        i.env = vec![hint(TIER_ENV, Some(Tier::Medium))];
        let r = resolve_from(i);
        assert_eq!((r.tier, r.source), (Tier::Medium, TierSource::Env));
        assert!(
            r.notes
                .iter()
                .any(|n| n.contains("repo .safe-ai-skill/policy.yaml") && n.contains("off")),
            "{:?}",
            r.notes
        );
        assert!(
            !r.notes.iter().any(|n| n.contains("env `")),
            "{:?}",
            r.notes
        );
    }

    #[test]
    fn a_floor_above_the_users_choice_wins_and_is_named() {
        let mut i = inputs();
        i.user = UserChoice {
            tier: Some((Tier::Off, TierSource::UserProject)),
            env_read: None,
            status: UserStatus::Valid,
        };
        i.repo = vec![hint("tier", Some(Tier::High))];
        let r = resolve_from(i);
        assert_eq!((r.tier, r.source), (Tier::High, TierSource::RepoPolicy));
        assert_eq!(r.user, Tier::Off);
        assert!(
            r.notes
                .iter()
                .any(|n| n.contains("floor") && n.contains("policy.yaml")),
            "{:?}",
            r.notes
        );
    }

    #[test]
    fn unknown_hint_words_are_noted_without_echo() {
        let mut i = inputs();
        i.repo = vec![hint("tier", None)];
        let r = resolve_from(i);
        assert_eq!(r.tier, Tier::Relaxed);
        assert_eq!(r.notes.len(), 1);
        assert!(r.notes[0].contains("not a tier name"));
    }

    #[test]
    fn env_read_user_value_then_repo_may_only_tighten() {
        let mut i = inputs();
        assert_eq!(resolve_from(i.clone()).env_read, EnvRead::Tier);
        i.user.env_read = Some(EnvRead::Deny);
        assert_eq!(resolve_from(i.clone()).env_read, EnvRead::Deny);
        i.user.env_read = Some(EnvRead::Tier);
        i.repo_env_read = Some(EnvRead::Deny);
        assert_eq!(resolve_from(i.clone()).env_read, EnvRead::Deny);
        i.repo_env_read = Some(EnvRead::Tier);
        i.user.env_read = Some(EnvRead::Deny);
        assert_eq!(resolve_from(i).env_read, EnvRead::Deny);
    }

    #[test]
    fn project_root_is_the_git_toplevel() {
        let base = std::env::temp_dir().join(format!("tier_root_{}", std::process::id()));
        let sub = base.join("a").join("b");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::create_dir_all(base.join(".git")).unwrap();
        assert_eq!(project_root(&sub), std::fs::canonicalize(&base).unwrap());
        let _ = std::fs::remove_dir_all(&base);
    }

    fn chosen(tier: Tier, source: TierSource, env_read: Option<EnvRead>) -> UserChoice {
        UserChoice {
            tier: Some((tier, source)),
            env_read,
            status: UserStatus::Valid,
        }
    }

    #[test]
    fn another_projects_settings_only_raise() {
        let mut i = inputs();
        i.user = chosen(Tier::High, TierSource::UserProject, None);
        i.other = OtherProject {
            user: Some(chosen(Tier::Off, TierSource::UserProject, None)),
            repo: vec![hint("tier", Some(Tier::Medium))],
            repo_env_read: None,
        };
        let r = resolve_from(i);
        assert_eq!((r.tier, r.source), (Tier::High, TierSource::UserProject));
        assert!(r.notes.is_empty(), "{:?}", r.notes);

        let mut i = inputs();
        i.other.repo = vec![hint("tier", Some(Tier::High))];
        i.other.user = Some(chosen(Tier::Medium, TierSource::UserProject, None));
        let r = resolve_from(i);
        assert_eq!((r.tier, r.source), (Tier::High, TierSource::RepoPolicy));

        let mut i = inputs();
        i.repo = vec![hint("tier", Some(Tier::Medium))];
        i.other.user = Some(chosen(Tier::Medium, TierSource::UserProject, None));
        let r = resolve_from(i);
        assert_eq!(
            (r.tier, r.source),
            (Tier::Medium, TierSource::RepoPolicy),
            "a tie keeps the session's source"
        );

        let mut i = inputs();
        i.user = chosen(Tier::Relaxed, TierSource::UserProject, None);
        i.other.user = Some(chosen(Tier::High, TierSource::UserGlobal, None));
        let r = resolve_from(i);
        assert_eq!(
            (r.tier, r.source, r.user),
            (Tier::High, TierSource::UserGlobal, Tier::Relaxed),
            "a call never gets less than its own project would give it"
        );

        let mut i = inputs();
        i.user = chosen(Tier::Off, TierSource::UserProject, None);
        i.other.user = Some(UserChoice::default());
        let r = resolve_from(i);
        assert_eq!(
            (r.tier, r.source),
            (Tier::Relaxed, TierSource::Base),
            "another project without a choice of its own is at the base"
        );
        let mut i = inputs();
        i.user = chosen(Tier::Off, TierSource::UserProject, None);
        i.other.repo = vec![hint("tier", Some(Tier::Medium))];
        assert_eq!(
            resolve_from(i).tier,
            Tier::Medium,
            "another overlay in the session's project raises, adding no base"
        );
        let mut i = inputs();
        i.user = chosen(Tier::Off, TierSource::UserProject, None);
        i.other.repo = vec![hint("tier", Some(Tier::Off))];
        assert_eq!(resolve_from(i).tier, Tier::Off);
    }

    #[test]
    fn another_projects_env_read_only_tightens() {
        let mut i = inputs();
        i.user.env_read = Some(EnvRead::Deny);
        let project = TierSource::UserProject;
        i.other.user = Some(chosen(Tier::Relaxed, project, Some(EnvRead::Tier)));
        assert_eq!(resolve_from(i).env_read, EnvRead::Deny);
        let mut i = inputs();
        i.other.user = Some(chosen(Tier::Relaxed, project, Some(EnvRead::Deny)));
        assert_eq!(resolve_from(i).env_read, EnvRead::Deny);
        let mut i = inputs();
        i.other.repo_env_read = Some(EnvRead::Deny);
        assert_eq!(resolve_from(i).env_read, EnvRead::Deny);
        assert_eq!(resolve_from(inputs()).env_read, EnvRead::Tier);
        let mut i = inputs();
        i.user.env_read = Some(EnvRead::Tier);
        i.base_env_read = EnvRead::Deny;
        i.other.user = Some(UserChoice::default());
        assert_eq!(
            resolve_from(i).env_read,
            EnvRead::Deny,
            "another project without a choice of its own has the base value"
        );
    }

    #[test]
    fn the_main_checkouts_settings_are_a_named_floor() {
        let mut i = inputs();
        i.main.repo = vec![hint("tier", Some(Tier::Medium))];
        let r = resolve_from(i);
        assert_eq!((r.tier, r.source), (Tier::Medium, TierSource::MainPolicy));
        let mut i = inputs();
        i.main.user = Some(chosen(Tier::High, TierSource::UserProject, None));
        let r = resolve_from(i);
        assert_eq!((r.tier, r.source), (Tier::High, TierSource::MainProject));

        // It never lowers the worktree's own.
        let mut i = inputs();
        i.user = chosen(Tier::High, TierSource::UserProject, None);
        i.main.repo = vec![hint("tier", Some(Tier::Relaxed))];
        i.main.user = Some(chosen(Tier::Off, TierSource::UserProject, None));
        let r = resolve_from(i);
        assert_eq!((r.tier, r.source), (Tier::High, TierSource::UserProject));
        assert!(r.notes.is_empty(), "{:?}", r.notes);

        // A policy's tier is a floor over the user's own Off; nothing else is.
        let mut i = inputs();
        i.user = chosen(Tier::Off, TierSource::UserGlobal, None);
        i.main.repo = vec![hint("tier", Some(Tier::Medium))];
        let r = resolve_from(i);
        assert_eq!(r.tier, Tier::Medium);
        assert!(
            r.notes.iter().any(|n| n.contains("main checkout")),
            "{:?}",
            r.notes
        );
        let mut i = inputs();
        i.user = chosen(Tier::Off, TierSource::UserGlobal, None);
        i.main.repo = vec![hint("tier", Some(Tier::Off)), hint("tier", None)];
        let r = resolve_from(i);
        assert_eq!((r.tier, r.source), (Tier::Off, TierSource::UserGlobal));
        assert!(r.notes.is_empty(), "{:?}", r.notes);
    }

    #[test]
    fn the_main_checkouts_env_read_only_tightens() {
        let project = TierSource::UserProject;
        let mut i = inputs();
        i.main.repo_env_read = Some(EnvRead::Deny);
        assert_eq!(resolve_from(i).env_read, EnvRead::Deny);
        let mut i = inputs();
        i.main.user = Some(chosen(Tier::Relaxed, project, Some(EnvRead::Deny)));
        assert_eq!(resolve_from(i).env_read, EnvRead::Deny);
        let mut i = inputs();
        i.user.env_read = Some(EnvRead::Deny);
        i.main.user = Some(chosen(Tier::Relaxed, project, Some(EnvRead::Tier)));
        i.main.repo_env_read = Some(EnvRead::Tier);
        assert_eq!(resolve_from(i).env_read, EnvRead::Deny);
        let mut i = inputs();
        i.base_env_read = EnvRead::Deny;
        i.user.env_read = Some(EnvRead::Tier);
        i.main.user = Some(chosen(Tier::Relaxed, project, None));
        assert_eq!(
            resolve_from(i).env_read,
            EnvRead::Tier,
            "a main checkout without a choice of its own adds no base value"
        );
    }

    /// A checkout laid out as `git worktree add` leaves it, in `base`: the main checkout `main`,
    /// with `index` when it has files, and its linked worktree `wt`.
    fn linked(base: &Path, index: bool) -> (PathBuf, PathBuf) {
        let (main, wt) = (base.join("main"), base.join("wt"));
        let admin = main.join(".git/worktrees/wt");
        std::fs::create_dir_all(&admin).unwrap();
        std::fs::create_dir_all(&wt).unwrap();
        if index {
            std::fs::write(main.join(".git/index"), "").unwrap();
        }
        std::fs::write(admin.join("commondir"), "../..\n").unwrap();
        std::fs::write(
            admin.join("gitdir"),
            format!("{}\n", wt.join(".git").display()),
        )
        .unwrap();
        std::fs::write(wt.join(".git"), format!("gitdir: {}\n", admin.display())).unwrap();
        // The path form `main_checkout` answers in: without Windows' `\\?\` prefix.
        let canon = |p: &Path| {
            crate::firewall::target::simplified(crate::localfs::canonicalize(p).unwrap())
        };
        (canon(&main), canon(&wt))
    }

    #[test]
    fn a_linked_worktree_finds_its_main_checkout() {
        let base = std::env::temp_dir().join(format!("tier_main_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (main, wt) = linked(&base.join("plain"), true);
        assert_eq!(main_checkout(&wt), Some(main.clone()));
        assert_eq!(main_checkout(&main), None, "the main checkout itself");
        let (_, wt) = linked(&base.join("bare"), false);
        assert_eq!(main_checkout(&wt), None, "a main repository without files");
        // A `.git` file that names a git dir which does not name it back.
        let stray = base.join("stray");
        std::fs::create_dir_all(&stray).unwrap();
        let admin = main.join(".git/worktrees/wt");
        std::fs::write(stray.join(".git"), format!("gitdir: {}\n", admin.display())).unwrap();
        assert_eq!(main_checkout(&stray), None);
        // A submodule.
        let sub = main.join("sub");
        std::fs::create_dir_all(main.join(".git/modules/sub")).unwrap();
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(
            main.join(".git/modules/sub/config"),
            "[core]\n\tworktree = ../../../sub\n",
        )
        .unwrap();
        std::fs::write(sub.join(".git"), "gitdir: ../.git/modules/sub\n").unwrap();
        assert_eq!(main_checkout(&sub), None);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn the_session_dir_fixes_the_root() {
        let base = std::env::temp_dir().join(format!("tier_session_{}", std::process::id()));
        let (a, sub, plain) = (base.join("a"), base.join("a/sub"), base.join("a/plain"));
        for dir in [a.join(".git"), sub.join(".git"), plain.clone()] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let canon = |p: &Path| std::fs::canonicalize(p).unwrap();
        let root = |cwd: &Path, fixed: Option<PathBuf>| project_root(&session_dir_in(cwd, fixed));
        assert_eq!(root(&sub, Some(a.clone())), canon(&a));
        assert_eq!(root(&plain, Some(a.join("plain"))), canon(&a));
        assert_eq!(root(&sub, None), canon(&sub));
        assert_eq!(root(&plain, None), canon(&a));
        for unusable in [PathBuf::from("a"), base.join("missing")] {
            assert_eq!(session_dir_in(&sub, Some(unusable)), sub);
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_call_in_another_project_reads_its_own_settings() {
        let base = std::env::temp_dir().join(format!("tier_other_{}", std::process::id()));
        let (a, sub) = (base.join("a"), base.join("a/sub"));
        for dir in [a.join(".git"), sub.join(".git"), sub.join(".safe-ai-skill")] {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::fs::write(sub.join(".safe-ai-skill/policy.yaml"), "tier: high\n").unwrap();
        // A tier file of the kit's own is not read.
        std::fs::create_dir_all(a.join(".claude")).unwrap();
        std::fs::write(a.join(".claude/security.json"), r#"{"tier":"high"}"#).unwrap();
        let dir = DataDir {
            path: base.join("data"),
            trusted: false,
        };
        let policy = crate::policy::Policy::from_sources(crate::policy::DEFAULT_POLICY_YAML, None);
        let (root, sub_root) = (project_root(&a), project_root(&sub));
        let none = |_: &str| None;
        let other = |p: &Path| OtherProject::read(&dir, &root, Some(p), Some(p));
        let no = OtherProject::default;
        let r = resolve(&root, &dir, &policy, &none, other(&sub_root), no());
        assert_eq!((r.tier, r.source), (Tier::High, TierSource::RepoPolicy));
        let r = resolve(&root, &dir, &policy, &none, no(), no());
        assert_eq!(r.tier, Tier::Relaxed);
        let sub_policy = crate::policy::Policy::load(&sub_root);
        let r = resolve(&sub_root, &dir, &sub_policy, &none, other(&root), no());
        assert_eq!(r.tier, Tier::High);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn the_gate_table_has_four_tiers_per_row() {
        assert!(GATE_TABLE.len() >= 20);
        assert!(GATE_TABLE
            .iter()
            .all(|(row, cells)| !row.is_empty() && cells.len() == 4));
    }
}

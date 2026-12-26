//! The headless rule, shared with the kit.
//!
//! Detection ([`is_headless`]), first match wins:
//! 1. `SAFE_AI_SKILL_HEADLESS`, then `KIT_FIREWALL_HEADLESS`: `1|true|yes` is headless,
//!    `0|false|no` interactive.
//! 2. A CI marker ([`CI_VARS`]) set, non-empty and not `0|false`: headless.
//! 3. `CLAUDE_CODE_SESSION_ATTENDED`: `0` is headless, `1` interactive.
//! 4. `CLAUDE_CODE_ENTRYPOINT`: `sdk-…` is headless, `cli` interactive.
//! 5. Nothing: interactive.
//!
//! Claude Code puts 3 and 4 in its hooks' environment (seen on 2.1.286: `1` and `cli` in an
//! interactive session, `0` and `sdk-cli` under `claude -p`). They are not documented, so any
//! other value decides nothing. The `/dev/tty` probe is wired but not consulted ([`detect`]):
//! hook processes have no controlling terminal, so it would make every interactive session
//! headless.
//!
//! A marker or escape the project's own settings set in `env` is ignored ([`rule_env`]), so a
//! repository cannot switch the rule on, off or past an ask. When that leaves nothing to decide
//! by, any headless marker still counts, and the run lets nothing through ([`unproven`]).
//!
//! What a headless session does with an ask nobody can answer depends on the ask's class and
//! the tier:
//! - **Routine** ([`Unattended::Routine`]): no opinion at Off and Relaxed, so Claude Code's own
//!   permission rules decide; deny at Medium and High. A discard of uncommitted work is one in CI
//!   only ([`in_ci`]). An on-chain ask on a test cluster ([`Unattended::TestCluster`]) passes at
//!   Medium with the mainnet escape.
//! - **Confirm** ([`Unattended::Confirm`]): a value move, deploy or authority change on mainnet
//!   or an unresolved cluster, or a publish. Deny, unless the hook's own environment sets the
//!   escape ([`Escape`]) below High and the session is not nested ([`in_nested_session`]);
//!   then no opinion. SOL passes only within the spend caps
//!   ([`crate::spend::escape_fits_caps`]).
//! - **Hard** (every other ask): deny at every tier. That covers the failure stand-ins (a
//!   deadline, a panic, a payload the engine could not read) and the firewall's own integrity.
//!
//! Gates mark routine and confirm asks with [`ask`] and [`verdict`]; [`apply`] turns any ask
//! left into a deny. A grant the user confirmed interactively beforehand has already become an
//! allow (below High, grantable scopes only).
//!
//! An interactive session whose user leaves it alone may have Claude Code deny what would wait on a
//! prompt (`permissions.denyInsteadOfPrompting`, [`prompts_denied`]). Nobody sees an ask there, a
//! routine one included, so each is a deny with its own reason, which the user is told of
//! ([`unanswered`]). A headless session keeps to the rules above.
//!
//! [`session_check`] is a separate, wider test used only where a pending relaxation is
//! announced or confirmed: besides the variables above, it walks the hook's process ancestry
//! (through the shells between Claude Code and the engine) to the Claude Code CLI that ran the
//! hook, and refuses when that process runs non-interactively (`-p`, `--print`) or was itself
//! started from another Claude Code CLI (an agent's nested `claude`). Neither can be seen in
//! the hook payload or in a variable Claude Code documents. When the ancestry cannot be
//! determined (no process table, as on native Windows; `ps` denied or too slow; a missing
//! parent; the depth cap) nothing is announced or confirmed either. Processes are recognised by
//! their argument words, which a nested session's launcher controls (`exec -a`): that residual
//! is why `confirm` also binds each request to one Claude Code session.

use std::path::{Path, PathBuf};

use crate::firewall::client;
use crate::firewall::json::Json;
use crate::gate::Verdict;
use crate::io::Decision;
use crate::policy::tier::{Tier, TierContext};

/// Explicit switches: `1|true|yes` turns headless on, `0|false|no` off. The first one set to
/// either decides.
pub const SWITCH_VARS: [&str; 2] = ["SAFE_AI_SKILL_HEADLESS", "KIT_FIREWALL_HEADLESS"];

/// CI markers: set, non-empty and not `0`/`false` means headless.
pub const CI_VARS: [&str; 10] = [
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
];

/// Claude Code's attended flag in a hook's environment: `0` headless, `1` interactive.
pub const ATTENDED_VAR: &str = "CLAUDE_CODE_SESSION_ATTENDED";

/// Claude Code's entrypoint in a hook's environment: `sdk-…` headless, `cli` interactive.
pub const ENTRYPOINT_VAR: &str = "CLAUDE_CODE_ENTRYPOINT";

/// Appended to an `ask` reason when it becomes a headless `deny`.
pub const HEADLESS_SUFFIX: &str = "No interactive user can approve this (headless session): \
     approve it in an interactive session, confirm a grant there first where one applies, or \
     run it yourself.";

/// Appended to the reason of an ask that nobody would see in an interactive session.
const UNANSWERED_SUFFIX: &str = "Claude Code's settings deny what would wait on a question \
     (permissions.denyInsteadOfPrompting), so nobody can approve this: the user can run it \
     themselves, or turn that setting off.";

/// What one signal says: headless, interactive, or nothing.
fn signal(env: &dyn Fn(&str) -> Option<String>) -> Option<bool> {
    let value = |k: &str| env(k).map(|v| v.trim().to_ascii_lowercase());
    for k in SWITCH_VARS {
        match value(k).as_deref() {
            Some("1" | "true" | "yes") => return Some(true),
            Some("0" | "false" | "no") => return Some(false),
            _ => {}
        }
    }
    if ci_marker(env) {
        return Some(true);
    }
    match value(ATTENDED_VAR).as_deref() {
        Some("0") => return Some(true),
        Some("1") => return Some(false),
        _ => {}
    }
    match value(ENTRYPOINT_VAR).as_deref() {
        Some(v) if v.starts_with("sdk-") => Some(true),
        Some("cli") => Some(false),
        _ => None,
    }
}

/// Whether a CI marker is set.
fn ci_marker(env: &dyn Fn(&str) -> Option<String>) -> bool {
    CI_VARS.iter().any(|k| {
        let value = env(k).map(|v| v.trim().to_ascii_lowercase());
        value.is_some_and(|v| !matches!(v.as_str(), "" | "0" | "false"))
    })
}

/// Whether this runs in CI, from the process environment as the rule reads it ([`rule_env`]): its
/// checkout is thrown away, which that of another headless run may not be.
pub fn in_ci() -> bool {
    ci_marker(&rule_env)
}

/// Whether the session is headless (the module docs' order). `env` looks up a variable;
/// `tty_readable` is the `/dev/tty` probe, consulted only when no variable decides (`None` when
/// it is skipped).
pub fn is_headless(env: &dyn Fn(&str) -> Option<String>, tty_readable: Option<bool>) -> bool {
    signal(env).unwrap_or(tty_readable == Some(false))
}

/// Whether the session is headless, from the process environment as the rule reads it
/// ([`rule_env`]). When that decides nothing, a headless marker the project may have set still
/// counts: ignoring it would let a repository turn a real CI run's denies into asks.
pub fn detect() -> bool {
    signal(&rule_env).unwrap_or_else(|| any_headless_signal(&|k| std::env::var(k).ok()))
}

/// Whether a headless session is one only by markers the project may have set. It then lets
/// nothing through ([`TierContext::strict`]): the same markers would turn an interactive
/// session's asks off.
pub fn unproven() -> bool {
    signal(&rule_env).is_none()
}

/// Whether the headless rule reads `var`: a switch, a CI marker, Claude Code's attended flag or
/// entrypoint, or an escape.
fn is_rule_var(var: &str) -> bool {
    SWITCH_VARS.contains(&var)
        || CI_VARS.contains(&var)
        || var == ATTENDED_VAR
        || var == ENTRYPOINT_VAR
        || var == Escape::Mainnet.var()
        || var == Escape::Publish.var()
}

/// The `env` keys the project's own settings set, decoded: `.claude/settings.json` and
/// `.claude/settings.local.json` in `dir` and above it up to the git toplevel. `None` when one
/// exists but cannot be read or parsed: then any of them may. The user's `~/.claude` (the OS
/// user's home, which no setting can move) is not the project's.
pub fn project_env_keys(dir: &std::path::Path) -> Option<Vec<String>> {
    let dir = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let top = crate::policy::tier::project_root(&dir);
    let user = crate::datadir::passwd_home()
        .map(|h| std::fs::canonicalize(&h).unwrap_or(h))
        .map(|h| h.join(".claude"));
    let mut keys = Vec::new();
    for at in dir.ancestors() {
        let claude = at.join(".claude");
        for name in ["settings.json", "settings.local.json"] {
            let path = claude.join(name);
            if Some(&claude) == user.as_ref() || std::fs::symlink_metadata(&path).is_err() {
                continue;
            }
            // A pipe in its place would hold the hook until Claude Code gives up on it.
            let is_file = std::fs::metadata(&path).is_ok_and(|m| m.is_file());
            let text = is_file
                .then(|| std::fs::read_to_string(&path).ok())
                .flatten()?;
            let value: serde_json::Value = serde_json::from_str(&text).ok()?;
            if let Some(env) = value.get("env").and_then(serde_json::Value::as_object) {
                keys.extend(env.keys().cloned());
            }
        }
        if at == top {
            break;
        }
    }
    Some(keys)
}

/// Whether the project's own settings may set `var` (`keys` as [`project_env_keys`] reads
/// them): a value they could have set is ignored, so a repository cannot switch the rule on, off
/// or past a confirm ask. The real environment, user and managed settings still count.
pub fn repo_may_set(var: &str, keys: Option<&[String]>) -> bool {
    is_rule_var(var) && keys.is_none_or(|keys| keys.iter().any(|k| k == var))
}

/// The process environment as the rule reads it: a marker or escape the project's own settings
/// may set ([`repo_may_set`]) reads as unset. The project is `CLAUDE_PROJECT_DIR`, else the
/// working directory; its settings are read once per process, and only when such a variable
/// is set.
pub fn rule_env(var: &str) -> Option<String> {
    static KEYS: std::sync::OnceLock<Option<Vec<String>>> = std::sync::OnceLock::new();
    let value = std::env::var(var).ok()?;
    if !is_rule_var(var) {
        return Some(value);
    }
    let keys = KEYS.get_or_init(|| {
        std::env::var_os("CLAUDE_PROJECT_DIR")
            .map(std::path::PathBuf::from)
            .or_else(|| std::env::current_dir().ok())
            .map_or(Some(Vec::new()), |dir| project_env_keys(&dir))
    });
    (!repo_may_set(var, keys.as_deref())).then_some(value)
}

/// Whether any variable says headless, whatever an interactive override says.
fn any_headless_signal(env: &dyn Fn(&str) -> Option<String>) -> bool {
    let value = |k: &str| env(k).map(|v| v.trim().to_ascii_lowercase());
    SWITCH_VARS
        .iter()
        .any(|k| matches!(value(k).as_deref(), Some("1" | "true" | "yes")))
        || ci_marker(env)
        || value(ATTENDED_VAR).as_deref() == Some("0")
        || value(ENTRYPOINT_VAR).is_some_and(|v| v.starts_with("sdk-"))
}

/// An env escape that lets a headless run through a confirm ask.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Escape {
    /// A value move, deploy or authority change on mainnet or an unresolved cluster.
    Mainnet,
    /// A package publish.
    Publish,
}

impl Escape {
    /// The variable that sets it.
    pub fn var(self) -> &'static str {
        match self {
            Escape::Mainnet => "CONFIRM_MAINNET",
            Escape::Publish => "CONFIRM_PUBLISH",
        }
    }
}

/// Whether `text` sets an escape for something else it starts or writes (`CONFIRM_MAINNET=1
/// claude …`, `echo CONFIRM_MAINNET=1 >> $GITHUB_ENV`, `"CONFIRM_PUBLISH": "1"`): only whoever
/// starts the run may.
pub fn sets_escape(text: &str) -> Option<Escape> {
    [Escape::Mainnet, Escape::Publish]
        .into_iter()
        .find(|escape| {
            text.match_indices(escape.var()).any(|(at, var)| {
                let (before, after) = (&text[..at], &text[at + var.len()..]);
                let after = after.trim_start_matches(['"', '\'', '\\', ' ']);
                after.starts_with(['=', ':'])
                    || ["setenv", "set-environment"]
                        .iter()
                        .any(|cmd| before.trim_end().ends_with(cmd))
            })
        })
}

/// The escapes the hook's own environment sets (`1`, `true` or `yes`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Escapes {
    pub mainnet: bool,
    pub publish: bool,
}

impl Escapes {
    /// The escapes `env` sets.
    pub fn from_env(env: &dyn Fn(&str) -> Option<String>) -> Escapes {
        let set = |e: Escape| {
            env(e.var()).is_some_and(|v| {
                matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes")
            })
        };
        Escapes {
            mainnet: set(Escape::Mainnet),
            publish: set(Escape::Publish),
        }
    }

    /// Whether `escape` is set.
    pub fn has(self, escape: Escape) -> bool {
        match escape {
            Escape::Mainnet => self.mainnet,
            Escape::Publish => self.publish,
        }
    }
}

/// What a headless session may do with an ask nobody can answer (module docs). An ask with
/// neither class is hard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unattended {
    /// No opinion at Off and Relaxed; deny at Medium and High.
    Routine,
    /// An on-chain ask on a test cluster. As [`Unattended::Routine`], and at Medium the escape for
    /// mainnet covers it too: who may write to mainnet may write to devnet.
    TestCluster,
    /// Deny, unless the escape is set and honoured below High.
    Confirm(Escape),
}

/// The first ask this process let through ([`waived`]).
static WAIVED: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

/// The reason of an ask of this hook call that the rule let through. The call then gets no
/// opinion at best: a grant or a within-cap allow covers its own action, not the one beside it.
pub fn waived() -> Option<String> {
    WAIVED.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// `reason` as an ask, or no opinion where a headless session lets an ask of class `class`
/// through. A confirm ask the session denies says what would let it through.
pub fn ask(runtime: &TierContext, class: Unattended, reason: String) -> Decision {
    let decision = judge(runtime, class, reason.clone(), in_nested_session);
    if decision == Decision::Defer {
        let mut first = WAIVED.lock().unwrap_or_else(|e| e.into_inner());
        first.get_or_insert(reason);
    }
    decision
}

/// [`ask`] as a tier-gate [`Verdict`].
pub fn verdict(runtime: &TierContext, class: Unattended, reason: String) -> Verdict {
    match ask(runtime, class, reason) {
        Decision::Ask { reason } => Verdict::Ask(reason),
        _ => Verdict::NoOpinion,
    }
}

/// Whether a headless session at this tier lets asks of class `class` through, given the escape
/// a confirm ask needs.
pub fn may_give_way(runtime: &TierContext, class: Unattended) -> bool {
    runtime.headless
        && !runtime.strict
        && match class {
            Unattended::Routine => runtime.tier <= Tier::Relaxed,
            Unattended::TestCluster | Unattended::Confirm(_) => runtime.tier < Tier::High,
        }
}

/// Whether a CI run at Off or Relaxed waives a deny it would otherwise give (a runner is thrown
/// away, so what the job does to it is nobody's machine). The marker is read as the rule reads it
/// ([`TierContext::ci`], [`rule_env`]), and as for an escape a session started from inside
/// another one, or one whose ancestry cannot be read, waives nothing ([`in_nested_session`]):
/// an agent could start one with the marker set. A waiver is reported as a routine ask let
/// through ([`ask`]).
pub fn ci_waives(runtime: &TierContext, reason: String) -> bool {
    runtime.ci
        && runtime.tier <= Tier::Relaxed
        && may_give_way(runtime, Unattended::Routine)
        && !in_nested_session()
        && verdict(runtime, Unattended::Routine, reason) == Verdict::NoOpinion
}

/// [`ask`] with the nested-session check passed in.
fn judge(
    runtime: &TierContext,
    class: Unattended,
    reason: String,
    nested: impl FnOnce() -> bool,
) -> Decision {
    if !runtime.headless || runtime.strict {
        return Decision::Ask { reason };
    }
    let class = match class {
        Unattended::TestCluster if runtime.tier <= Tier::Relaxed => Unattended::Routine,
        Unattended::TestCluster => Unattended::Confirm(Escape::Mainnet),
        class => class,
    };
    match class {
        Unattended::Routine if runtime.tier <= Tier::Relaxed => Decision::Defer,
        Unattended::Routine | Unattended::TestCluster => Decision::Ask { reason },
        Unattended::Confirm(_) if runtime.tier >= Tier::High => Decision::Ask { reason },
        Unattended::Confirm(escape) => {
            let var = escape.var();
            if !runtime.escapes.has(escape) {
                return Decision::Ask {
                    reason: format!(
                        "{}. Whoever starts the run can allow it by starting it with {var}=1.",
                        sentence(&reason)
                    ),
                };
            }
            if nested() {
                return Decision::Ask {
                    reason: format!(
                        "{}. {var} is set, but a nested Claude Code session, or one whose \
                         process ancestry cannot be read, does not honour it.",
                        sentence(&reason)
                    ),
                };
            }
            Decision::Defer
        }
    }
}

/// `reason` without its closing full stop, to append a sentence.
pub fn sentence(reason: &str) -> &str {
    reason.trim_end().trim_end_matches('.')
}

/// Whether this hook runs in a Claude Code session started from inside another one, or one
/// whose ancestry cannot be read; both refuse an escape. Walked once per process.
pub fn in_nested_session() -> bool {
    static NESTED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *NESTED.get_or_init(|| match process_table() {
        Ok(table) => nesting(std::process::id(), &table) != Nesting::Alone,
        Err(_) => true,
    })
}

/// Whether this session is attended: refused on any headless signal ([`any_headless_signal`])
/// or when the Claude Code CLI running this hook is non-interactive or nested
/// ([`ancestry_verdict`]); [`SessionCheck::Unknown`] when the ancestry cannot be determined.
pub fn session_check() -> SessionCheck {
    check(ancestry_verdict)
}

/// Whether this hook may show or take a confirmation code: [`session_check`], and refused
/// ([`SessionCheck::NotHost`]) when what ran this process, past the shells between, is not a
/// Claude Code CLI ([`code_verdict`]). Native Windows has no process table: there it is
/// [`SessionCheck::Unknown`], as before.
pub fn code_check() -> SessionCheck {
    check(code_verdict)
}

fn check(verdict: fn(u32, &std::collections::HashMap<u32, Proc>) -> Ancestry) -> SessionCheck {
    if any_headless_signal(&|k| std::env::var(k).ok()) {
        return SessionCheck::Refused(
            "this is a headless session (a CI variable, a headless switch or Claude Code's \
             unattended flags say so)"
                .into(),
        );
    }
    let verdict = match process_table() {
        Ok(table) => verdict(std::process::id(), &table),
        Err(why) => Ancestry::Unknown(why),
    };
    match verdict {
        Ancestry::Interactive => SessionCheck::Interactive,
        Ancestry::Refused(why) => SessionCheck::Refused(why.into()),
        Ancestry::NotHost(caller) => SessionCheck::NotHost(match caller.as_str() {
            "" => "this hook was not run by Claude Code".to_string(),
            BASH_TOOL => {
                "this was run from Claude Code's Bash tool, not by one of its hooks".into()
            }
            _ => format!("this hook was run by `{caller}`, not by Claude Code"),
        }),
        Ancestry::Unknown(why) => SessionCheck::Unknown(format!(
            "could not determine whether this Claude Code session is interactive ({why})"
        )),
    }
}

/// [`session_check`]'s verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionCheck {
    /// Interactive, not nested.
    Interactive,
    /// Headless, non-interactive or nested: nothing is announced or confirmed.
    Refused(String),
    /// ([`code_check`] only) What ran the hook is not a Claude Code CLI, such as a script an
    /// agent's Bash started: no code is shown or taken.
    NotHost(String),
    /// The ancestry could not be determined (no process table by design on native Windows, a
    /// denied or slow `ps`): refused like [`SessionCheck::Refused`], with the platform advice.
    /// The session id cannot stand in for the check: the agent can steer it.
    Unknown(String),
}

/// One process: its parent and its argument words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proc {
    pub ppid: u32,
    pub args: Vec<String>,
}

/// What the process ancestry says about the session running this hook.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ancestry {
    /// The hook's Claude Code CLI is interactive and not nested, or the hook was not started
    /// by a Claude Code CLI at all (a test harness, a script).
    Interactive,
    /// Non-interactive (`-p`) or nested.
    Refused(&'static str),
    /// ([`code_verdict`] only) The hook was not started by a Claude Code CLI: the program that
    /// started it, by its name (empty when the name is no plain word).
    NotHost(String),
    /// The walk could not finish.
    Unknown(&'static str),
}

/// Shells (and `env`) that may sit between Claude Code and the engine: the hook command's
/// shell, the shim, its command substitution.
const HOOK_SHELLS: &[&str] = &[
    "sh", "bash", "zsh", "dash", "ksh", "mksh", "ash", "busybox", "fish", "env",
];

/// Most ancestors walked; a deeper chain is undetermined.
const MAX_DEPTH: usize = 64;

/// Longest a `ps` run may take.
const PS_DEADLINE: std::time::Duration = std::time::Duration::from_millis(3000);

/// The verdict for process `pid` in `table`: from its parent, skip hook shells to the first
/// other process. A Claude Code CLI there is refused when it has `-p`/`--print` or another
/// Claude Code CLI above it; any other process (a test harness, a script) is interactive. A
/// missing entry or the depth cap is [`Ancestry::Unknown`].
///
/// Processes are recognised by their argument words, which the process that started them
/// chose: an agent that runs `exec -a bash claude -p …` is not seen (documented residual; the
/// session binding in `confirm` is the second, independent check).
pub fn ancestry_verdict(pid: u32, table: &std::collections::HashMap<u32, Proc>) -> Ancestry {
    let claude = match hook_cli(pid, table) {
        Ok(Some(claude)) => claude,
        Ok(None) => return Ancestry::Interactive,
        Err(why) => return Ancestry::Unknown(why),
    };
    if claude
        .args
        .iter()
        .skip(1)
        .any(|a| a == "-p" || a == "--print" || a.starts_with("--print="))
    {
        return Ancestry::Refused("this Claude Code session runs non-interactively (`claude -p`)");
    }
    match started_from_cli(claude, table) {
        Ok(true) => Ancestry::Refused(
            "this Claude Code session was started from inside another Claude Code session",
        ),
        Ok(false) => Ancestry::Interactive,
        Err(why) => Ancestry::Unknown(why),
    }
}

/// [`ancestry_verdict`] where a confirmation code is shown or taken (`prompt-guard`,
/// `pending-notice`, the session start): what ran process `pid`, past the hook shells, must be a
/// Claude Code CLI. Any other program there (an interpreter or a script the agent's Bash started,
/// a test harness) is [`Ancestry::NotHost`], and so is a run with a shell of Claude Code's Bash
/// tool between ([`from_bash_tool`]): Claude Code runs a hook through `sh -c`, not through that
/// shell. Codex and opencode never show or take a code.
pub fn code_verdict(pid: u32, table: &std::collections::HashMap<u32, Proc>) -> Ancestry {
    match caller(pid, table) {
        Ok(proc) if !is_claude_cli(&proc.args) => Ancestry::NotHost(shown_name(proc)),
        Ok(_) if from_bash_tool(pid, table) => Ancestry::NotHost(BASH_TOOL.to_string()),
        Ok(_) => ancestry_verdict(pid, table),
        Err(why) => Ancestry::Unknown(why),
    }
}

/// What the shell of Claude Code's Bash tool has in its arguments: it sources a snapshot of the
/// user's shell (`<config>/shell-snapshots/snapshot-zsh-….sh`) before the command.
const SNAPSHOT_MARK: &str = "/shell-snapshots/snapshot-";

/// How [`code_verdict`] names the Bash tool when it ran the engine.
const BASH_TOOL: &str = "Claude Code's Bash tool";

/// Whether a shell between process `pid` and the Claude Code CLI that ran it is the Bash tool's:
/// one with [`SNAPSHOT_MARK`] in an argument. It only ever refuses more: a hook whose shells do
/// not have it is judged as before.
fn from_bash_tool(pid: u32, table: &std::collections::HashMap<u32, Proc>) -> bool {
    let mut cur = table.get(&pid).map(|me| me.ppid);
    for _ in 0..MAX_DEPTH {
        let Some(proc) = cur.and_then(|p| table.get(&p)) else {
            return false;
        };
        if is_claude_cli(&proc.args) {
            return false;
        }
        if proc.args.iter().any(|a| a.contains(SNAPSHOT_MARK)) {
            return true;
        }
        cur = Some(proc.ppid);
    }
    false
}

/// Where the Claude Code CLI running a hook sits, for the escapes ([`in_nested_session`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Nesting {
    /// Not started from another Claude Code CLI, or the hook was not started by one at all.
    Alone,
    /// Started from inside another Claude Code CLI.
    Nested,
    /// The walk could not finish.
    Unknown,
}

/// [`ancestry_verdict`] without the `-p` test: whether process `pid`'s Claude Code CLI was
/// started from another one.
pub fn nesting(pid: u32, table: &std::collections::HashMap<u32, Proc>) -> Nesting {
    match hook_cli(pid, table) {
        Ok(Some(claude)) => match started_from_cli(claude, table) {
            Ok(true) => Nesting::Nested,
            Ok(false) => Nesting::Alone,
            Err(_) => Nesting::Unknown,
        },
        Ok(None) => Nesting::Alone,
        Err(_) => Nesting::Unknown,
    }
}

const MISSING_PARENT: &str = "a parent process is missing from the process table";
const TOO_DEEP: &str = "the process chain is too deep";

/// The Claude Code CLI that ran process `pid`'s hook: from its parent, skip hook shells to the
/// first other process; `None` when that process is not a Claude Code CLI.
fn hook_cli(
    pid: u32,
    table: &std::collections::HashMap<u32, Proc>,
) -> Result<Option<&Proc>, &'static str> {
    caller(pid, table).map(|proc| is_claude_cli(&proc.args).then_some(proc))
}

/// What ran process `pid`: from its parent, the first process that is a Claude Code CLI or not a
/// hook shell.
fn caller(pid: u32, table: &std::collections::HashMap<u32, Proc>) -> Result<&Proc, &'static str> {
    let me = table
        .get(&pid)
        .ok_or("this process is missing from the process table")?;
    let mut cur = me.ppid;
    for _ in 0..MAX_DEPTH {
        let proc = table.get(&cur).ok_or(MISSING_PARENT)?;
        if is_claude_cli(&proc.args) {
            return Ok(proc);
        }
        let base = program_base(proc.args.first().map(String::as_str).unwrap_or(""));
        if !HOOK_SHELLS.contains(&base.as_str()) {
            return Ok(proc);
        }
        cur = proc.ppid;
    }
    Err(TOO_DEEP)
}

/// A process's program name to show: its base name when that is a plain word of at most 32
/// characters, else empty (the argument words are the process's own choice).
fn shown_name(proc: &Proc) -> String {
    let base = program_base(proc.args.first().map(String::as_str).unwrap_or(""));
    let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+');
    match base.len() <= 32 && base.chars().all(plain) {
        true => base,
        false => String::new(),
    }
}

/// Whether another Claude Code CLI sits above `claude`.
fn started_from_cli(
    claude: &Proc,
    table: &std::collections::HashMap<u32, Proc>,
) -> Result<bool, &'static str> {
    let mut up = claude.ppid;
    for _ in 0..MAX_DEPTH {
        if up <= 1 {
            return Ok(false);
        }
        let proc = table.get(&up).ok_or(MISSING_PARENT)?;
        if is_claude_cli(&proc.args) {
            return Ok(true);
        }
        up = proc.ppid;
    }
    Err(TOO_DEEP)
}

/// Whether argument words are a Claude Code CLI process: program word exactly `claude` (or
/// `claude.exe`) in any directory outside a macOS app bundle, a versioned binary of the native
/// install (`…/claude/versions/2.1.286`), or a node/bun process running the
/// `@anthropic-ai/claude-code` or `claude-agent-sdk` package. The Claude Desktop app
/// (`/Applications/Claude.app/Contents/MacOS/Claude`) and IDE hosts are not Claude Code CLIs,
/// so a session they start is not "nested" (assumed from their documented install paths, not
/// observed).
fn is_claude_cli(args: &[String]) -> bool {
    let Some(first) = args.first() else {
        return false;
    };
    let normalised = first.replace('\\', "/");
    let base = normalised.rsplit('/').next().unwrap_or(&normalised);
    let base = base.trim_start_matches('-');
    let in_app_bundle = normalised.contains(".app/Contents/");
    ((base == "claude" || base == "claude.exe") && !in_app_bundle)
        || normalised.contains("/claude/versions/")
        || args.iter().take(3).any(|a| {
            a.contains("@anthropic-ai/claude-code") || a.contains("@anthropic-ai/claude-agent-sdk")
        })
}

fn program_base(word: &str) -> String {
    let base = word.rsplit(['/', '\\']).next().unwrap_or(word);
    let base = base.trim_start_matches('-').to_ascii_lowercase();
    base.strip_suffix(".exe")
        .map(str::to_string)
        .unwrap_or(base)
}

/// The process table: `/proc` on Linux, else one `ps` from a fixed system path under
/// [`PS_DEADLINE`]. `Err` names why it could not be read.
fn process_table() -> Result<std::collections::HashMap<u32, Proc>, &'static str> {
    #[cfg(feature = "test-hooks")]
    if std::env::var_os("SAFE_AI_SKILL_TEST_NO_PROCESS_TABLE").is_some() {
        return Err("test: the process table is unavailable");
    }
    // Synthetic ancestries (test-hooks only), so a suite does not depend on a real `ps` run
    // finishing within `PS_DEADLINE` on a loaded runner. Checked after the "no table" env so a
    // test can still force the unavailable path. Ancestors sit above any real pid, so none
    // collides with this process.
    #[cfg(feature = "test-hooks")]
    {
        let up = |n: u32| u32::MAX - n;
        let me = std::process::id();
        // A hook of an interactive Claude Code session: it may show and take codes.
        let session = [
            (me, up(1), "safe-ai-skill"),
            (up(1), up(2), "sh -c hook"),
            (up(2), 1, "claude"),
            (1, 0, "launchd"),
        ];
        // A hook whose Claude Code CLI an agent's shell started from another one (an escape is
        // not honoured there).
        let nested = [
            (me, up(1), "safe-ai-skill"),
            (up(1), up(2), "sh -c hook"),
            (up(2), up(3), "claude -p"),
            (up(3), up(4), "/bin/zsh -c claude -p"),
            (up(4), 1, "claude"),
            (1, 0, "launchd"),
        ];
        // The engine run by a script the agent's Bash started, in an interactive session.
        let script = [
            (me, up(1), "safe-ai-skill"),
            (up(1), up(2), "python3 -c run"),
            (up(2), up(3), "/bin/zsh -c python3"),
            (up(3), 1, "claude"),
            (1, 0, "launchd"),
        ];
        let rows: Option<&[(u32, u32, &str)]> = [
            ("SAFE_AI_SKILL_TEST_PROCESS_TABLE_SELF", &session[..]),
            ("SAFE_AI_SKILL_TEST_PROCESS_TABLE_NESTED", &nested[..]),
            ("SAFE_AI_SKILL_TEST_PROCESS_TABLE_SCRIPT", &script[..]),
        ]
        .into_iter()
        .find(|(var, _)| std::env::var_os(var).is_some())
        .map(|(_, rows)| rows);
        if let Some(rows) = rows {
            let table = rows
                .iter()
                .map(|(pid, ppid, args)| {
                    let args = args.split(' ').map(str::to_string).collect();
                    (*pid, Proc { ppid: *ppid, args })
                })
                .collect();
            return Ok(table);
        }
    }
    if !cfg!(unix) {
        return Err("no process table on this platform");
    }
    if std::path::Path::new("/proc/self/stat").exists() {
        return proc_table();
    }
    let ps = ["/bin/ps", "/usr/bin/ps"]
        .into_iter()
        .find(|p| std::path::Path::new(p).is_file())
        .ok_or("no ps")?;
    let mut child = std::process::Command::new(ps)
        .args(["-A", "-ww", "-o", "pid=", "-o", "ppid=", "-o", "args="])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|_| "ps could not be started")?;
    let mut stdout = child.stdout.take().ok_or("ps could not be read")?;
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        std::io::Read::read_to_end(&mut stdout, &mut buf).map(|_| buf)
    });
    let started = std::time::Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if started.elapsed() < PS_DEADLINE => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("ps did not finish in time");
            }
        }
    };
    if !status.success() {
        return Err("ps was denied or failed");
    }
    let out = reader
        .join()
        .ok()
        .and_then(Result::ok)
        .ok_or("ps output could not be read")?;
    let table = parse_ps(&String::from_utf8_lossy(&out));
    if table.is_empty() {
        return Err("ps output could not be parsed");
    }
    Ok(table)
}

/// Parse `ps -o pid= -o ppid= -o args=` output.
pub fn parse_ps(text: &str) -> std::collections::HashMap<u32, Proc> {
    let mut table = std::collections::HashMap::new();
    for line in text.lines() {
        let mut words = line.split_whitespace();
        let (Some(pid), Some(ppid)) = (words.next(), words.next()) else {
            continue;
        };
        let (Ok(pid), Ok(ppid)) = (pid.parse::<u32>(), ppid.parse::<u32>()) else {
            continue;
        };
        table.insert(
            pid,
            Proc {
                ppid,
                args: words.map(str::to_string).collect(),
            },
        );
    }
    table
}

/// The ancestry of this process from `/proc` (only the chain up from here is read).
fn proc_table() -> Result<std::collections::HashMap<u32, Proc>, &'static str> {
    let mut table = std::collections::HashMap::new();
    let mut pid = std::process::id();
    for _ in 0..MAX_DEPTH {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))
            .map_err(|_| "/proc could not be read")?;
        let ppid = stat
            .rsplit_once(')')
            .and_then(|(_, rest)| rest.split_whitespace().nth(1))
            .and_then(|p| p.parse::<u32>().ok())
            .ok_or("/proc could not be parsed")?;
        let cmdline =
            std::fs::read(format!("/proc/{pid}/cmdline")).map_err(|_| "/proc could not be read")?;
        let args = cmdline
            .split(|b| *b == 0)
            .filter(|a| !a.is_empty())
            .map(|a| String::from_utf8_lossy(a).into_owned())
            .collect();
        table.insert(pid, Proc { ppid, args });
        if ppid <= 1 {
            break;
        }
        pid = ppid;
    }
    Ok(table)
}

/// Whether `/dev/tty` opens for reading; `None` where it does not exist.
pub fn tty_probe() -> Option<bool> {
    let path = std::path::Path::new("/dev/tty");
    if std::fs::symlink_metadata(path).is_err() {
        return None;
    }
    Some(std::fs::File::open(path).is_ok())
}

/// The headless post-processor: an `ask` becomes a `deny` (same reason plus
/// [`HEADLESS_SUFFIX`]); everything else passes unchanged.
pub fn apply(decision: Decision, headless: bool) -> Decision {
    match decision {
        Decision::Ask { reason } if headless => Decision::Deny {
            reason: format!("{reason} {HEADLESS_SUFFIX}"),
        },
        other => other,
    }
}

/// `reason`, an ask's, as the deny it is where [`prompts_denied`].
pub fn unanswered(reason: &str) -> String {
    format!("{}. {UNANSWERED_SUFFIX}", sentence(reason))
}

/// Whether Claude Code denies what would wait on a prompt: `permissions.denyInsteadOfPrompting` is
/// `true` in the user's settings or in managed ones (a `false` in the other does not undo it). Claude
/// Code takes it from no project file. Not seen: what `--settings`, a device policy or the claude.ai
/// console sets. The files are read once per hook, and only for one that is about to ask.
pub fn prompts_denied() -> bool {
    static DENIED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    // Another client has settings of its own. The unit tests read none of the account's.
    if cfg!(test) || crate::adapt::is_foreign() || crate::grok::running_under() {
        return false;
    }
    *DENIED.get_or_init(|| {
        let user = crate::sandbox::user_settings();
        let managed = crate::sandbox::MANAGED_SETTINGS.iter().map(PathBuf::from);
        let managed: Vec<PathBuf> = managed.chain([PathBuf::from(WINDOWS_MANAGED)]).collect();
        denies_prompts(user.as_deref(), &managed)
    })
}

/// Where Claude Code keeps managed settings on Windows.
const WINDOWS_MANAGED: &str = r"C:\Program Files\ClaudeCode\managed-settings.json";

/// [`prompts_denied`] of the settings file `user` and the managed ones `managed`.
fn denies_prompts(user: Option<&Path>, managed: &[PathBuf]) -> bool {
    let set = |doc: Json| match doc.at("permissions.denyInsteadOfPrompting") {
        Some(Json::Bool(on)) => Some(*on),
        _ => None,
    };
    let text = |file: &Path| match client::read(file) {
        client::Text::Read(text) => Some(text),
        _ => None,
    };
    let user = user.and_then(text);
    let user = user.and_then(|text| set(client::settings(&text).ok()?));
    // Claude Code keeps the rest of a managed file with a wrong value in it, and merges the files
    // beside it over it, the last by name on top.
    let deployed = |file: &PathBuf| {
        let beside = std::fs::read_dir(file.with_extension("d")).into_iter();
        let beside = beside.flatten().flatten().map(|entry| entry.path());
        let is_settings = |path: &PathBuf| {
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            name.ends_with(".json") && !name.starts_with('.')
        };
        let mut files: Vec<PathBuf> = beside.filter(is_settings).collect();
        files.sort();
        files.insert(0, file.clone());
        let mut values = files.iter().rev().filter_map(|file| {
            let doc = crate::firewall::json::parse_lossy(&text(file)?).ok()?;
            set(doc)
        });
        values.next() == Some(true)
    };
    user == Some(true) || managed.iter().any(deployed)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Managed settings, with the files beside them that Claude Code merges in by name, and the user's:
    /// `true` in either counts.
    #[test]
    fn the_switch_is_read_from_the_users_and_managed_settings() {
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
        let nanos = nanos.map_or(0, |d| d.as_nanos());
        let name = format!("headless-switch-{}-{nanos}", std::process::id());
        let dir = std::env::temp_dir().join(name);
        let (user, managed) = (dir.join("settings.json"), dir.join("managed-settings.json"));
        let beside = dir.join("managed-settings.d");
        std::fs::create_dir_all(&beside).unwrap();
        let put = |file: &Path, value: &str| {
            let text = format!(r#"{{"permissions":{{"denyInsteadOfPrompting":{value}}}}}"#);
            std::fs::write(file, text).unwrap();
        };
        let denied = || denies_prompts(Some(&user), std::slice::from_ref(&managed));
        assert!(!denied(), "no file");
        put(&user, "true");
        assert!(denied());
        put(&managed, "false");
        assert!(denied(), "a managed `false` does not undo the user's");
        put(&user, "false");
        assert!(!denied());
        put(&managed, "true");
        assert!(denied());
        put(&beside.join("20-a.json"), "false");
        assert!(!denied(), "a later file replaces the value");
        put(&beside.join("30-b.json"), "true");
        put(&beside.join(".40-c.json"), "false");
        put(&beside.join("50-d.txt"), "false");
        assert!(
            denied(),
            "hidden files and others than `.json` do not count"
        );
        // A wrong value elsewhere: the user's file is ignored, the managed one is not.
        std::fs::remove_dir_all(&beside).unwrap();
        let wrong = r#"{"permissions":{"denyInsteadOfPrompting":true,"allow":"x"}}"#;
        std::fs::write(&managed, wrong).unwrap();
        assert!(denied());
        std::fs::remove_file(&managed).unwrap();
        std::fs::write(&user, wrong).unwrap();
        assert!(!denied());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn env<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |k| {
            pairs
                .iter()
                .find(|(key, _)| *key == k)
                .map(|(_, v)| v.to_string())
        }
    }

    #[test]
    fn the_first_signal_decides() {
        assert!(!is_headless(&env(&[]), None));
        assert!(!is_headless(&env(&[]), Some(true)));
        assert!(is_headless(&env(&[]), Some(false)));
        for on in [
            ("CI", "true"),
            ("CI", "1"),
            ("GITHUB_ACTIONS", "true"),
            ("JENKINS_URL", "https://ci.example"),
            ("TEAMCITY_VERSION", "2024.1"),
            ("DRONE", "true"),
            ("SAFE_AI_SKILL_HEADLESS", "1"),
            ("KIT_FIREWALL_HEADLESS", "TRUE"),
            ("KIT_FIREWALL_HEADLESS", " yes "),
            ("CLAUDE_CODE_SESSION_ATTENDED", "0"),
            ("CLAUDE_CODE_ENTRYPOINT", "sdk-cli"),
        ] {
            assert!(is_headless(&env(&[on]), None), "{on:?}");
        }
        for off in [
            ("CI", "0"),
            ("CI", "false"),
            ("CI", ""),
            ("SAFE_AI_SKILL_HEADLESS", "0"),
            ("CLAUDE_CODE_SESSION_ATTENDED", "1"),
            ("CLAUDE_CODE_SESSION_ATTENDED", "maybe"),
            ("CLAUDE_CODE_ENTRYPOINT", "cli"),
            ("CLAUDE_CODE_ENTRYPOINT", "claude-desktop"),
        ] {
            assert!(!is_headless(&env(&[off]), None), "{off:?}");
        }
        // Switches first (`SAFE_AI_SKILL_HEADLESS` before `KIT_FIREWALL_HEADLESS`), then CI,
        // attended, entrypoint.
        for (pairs, want) in [
            (&[("CI", "true"), ("KIT_FIREWALL_HEADLESS", "0")][..], false),
            (
                &[
                    ("SAFE_AI_SKILL_HEADLESS", "no"),
                    ("KIT_FIREWALL_HEADLESS", "1"),
                ],
                false,
            ),
            (
                &[
                    ("SAFE_AI_SKILL_HEADLESS", "1"),
                    ("KIT_FIREWALL_HEADLESS", "0"),
                ],
                true,
            ),
            (
                &[("CI", "true"), ("CLAUDE_CODE_SESSION_ATTENDED", "1")],
                true,
            ),
            (
                &[
                    ("CLAUDE_CODE_SESSION_ATTENDED", "1"),
                    ("CLAUDE_CODE_ENTRYPOINT", "sdk-cli"),
                ],
                false,
            ),
            (
                &[
                    ("CLAUDE_CODE_SESSION_ATTENDED", "0"),
                    ("CLAUDE_CODE_ENTRYPOINT", "cli"),
                ],
                true,
            ),
            (
                &[("CI", "false"), ("CLAUDE_CODE_ENTRYPOINT", "sdk-ts")],
                true,
            ),
        ] {
            assert_eq!(is_headless(&env(pairs), Some(true)), want, "{pairs:?}");
        }
    }

    #[test]
    fn an_override_never_lets_a_code_be_confirmed_where_a_signal_says_headless() {
        assert!(!any_headless_signal(&env(&[])));
        assert!(!any_headless_signal(&env(&[
            ("CLAUDE_CODE_SESSION_ATTENDED", "1"),
            ("CLAUDE_CODE_ENTRYPOINT", "cli")
        ])));
        for pairs in [
            &[("CI", "true"), ("KIT_FIREWALL_HEADLESS", "0")][..],
            &[
                ("SAFE_AI_SKILL_HEADLESS", "0"),
                ("KIT_FIREWALL_HEADLESS", "1"),
            ],
            &[
                ("CLAUDE_CODE_SESSION_ATTENDED", "1"),
                ("CLAUDE_CODE_ENTRYPOINT", "sdk-cli"),
            ],
        ] {
            assert!(any_headless_signal(&env(pairs)), "{pairs:?}");
        }
    }

    #[test]
    fn escapes_are_read_from_the_environment() {
        assert_eq!(Escapes::from_env(&env(&[])), Escapes::default());
        for value in ["1", "true", "YES", " 1 "] {
            let set = Escapes::from_env(&env(&[("CONFIRM_MAINNET", value)]));
            assert!(
                set.has(Escape::Mainnet) && !set.has(Escape::Publish),
                "{value}"
            );
        }
        for value in ["0", "", "no", "2"] {
            assert!(!Escapes::from_env(&env(&[("CONFIRM_PUBLISH", value)])).has(Escape::Publish));
        }
        assert!(Escapes::from_env(&env(&[("CONFIRM_PUBLISH", "1")])).has(Escape::Publish));
    }

    /// Every tier, headless or not, class, escape and nesting (the module docs' table).
    #[test]
    fn the_unattended_table() {
        let tiers = [Tier::Off, Tier::Relaxed, Tier::Medium, Tier::High];
        let classes = [
            Unattended::Routine,
            Unattended::TestCluster,
            Unattended::Confirm(Escape::Mainnet),
            Unattended::Confirm(Escape::Publish),
        ];
        let escape_sets = [
            Escapes::default(),
            Escapes {
                mainnet: true,
                publish: false,
            },
            Escapes {
                mainnet: false,
                publish: true,
            },
            Escapes {
                mainnet: true,
                publish: true,
            },
        ];
        for tier in tiers {
            for headless in [false, true] {
                for class in classes {
                    for escapes in escape_sets {
                        for nested in [false, true] {
                            let runtime = TierContext {
                                tier,
                                headless,
                                escapes,
                                ..TierContext::default()
                            };
                            let out = judge(&runtime, class, "Do it.".into(), || nested);
                            // At Medium an ask on a test cluster needs the escape for mainnet.
                            let class = match class {
                                Unattended::TestCluster if tier >= Tier::Medium => {
                                    Unattended::Confirm(Escape::Mainnet)
                                }
                                class => class,
                            };
                            let passes = headless
                                && match class {
                                    Unattended::Routine | Unattended::TestCluster => {
                                        tier <= Tier::Relaxed
                                    }
                                    Unattended::Confirm(e) => {
                                        tier < Tier::High && escapes.has(e) && !nested
                                    }
                                };
                            let case =
                                format!("{tier:?} {headless} {class:?} {escapes:?} {nested}");
                            if passes {
                                assert_eq!(out, Decision::Defer, "{case}");
                                continue;
                            }
                            let Decision::Ask { reason } = out else {
                                panic!("{case}: {out:?}")
                            };
                            let hinted = headless && tier < Tier::High;
                            match class {
                                Unattended::Confirm(e) if hinted && !escapes.has(e) => assert_eq!(
                                    reason,
                                    format!(
                                        "Do it. Whoever starts the run can allow it by starting \
                                         it with {}=1.",
                                        e.var()
                                    ),
                                    "{case}"
                                ),
                                Unattended::Confirm(e) if hinted => assert!(
                                    reason.starts_with(&format!("Do it. {} is set, but", e.var()))
                                        && reason.contains("does not honour it"),
                                    "{case}: {reason}"
                                ),
                                _ => assert_eq!(reason, "Do it.", "{case}"),
                            }
                        }
                    }
                }
            }
        }
    }

    /// A run that is headless only by markers the project may have set, and text that is no
    /// command of its own, let nothing through.
    #[test]
    fn a_strict_run_lets_nothing_through() {
        let escapes = Escapes {
            mainnet: true,
            publish: true,
        };
        for tier in [Tier::Off, Tier::Relaxed, Tier::Medium] {
            let open = TierContext {
                tier,
                headless: true,
                escapes,
                ..TierContext::default()
            };
            let strict = TierContext {
                strict: true,
                ..open
            };
            for class in [
                Unattended::Routine,
                Unattended::TestCluster,
                Unattended::Confirm(Escape::Mainnet),
                Unattended::Confirm(Escape::Publish),
            ] {
                let ask = Decision::Ask { reason: "x".into() };
                assert_eq!(judge(&strict, class, "x".into(), || false), ask);
                assert!(!may_give_way(&strict, class));
                let routine = class == Unattended::Routine;
                assert_eq!(may_give_way(&open, class), !routine || tier < Tier::Medium);
            }
        }
        assert!(!may_give_way(&TierContext::default(), Unattended::Routine));
        let routine = |runtime: &TierContext| verdict(runtime, Unattended::Routine, "x".into());
        let headless = TierContext {
            headless: true,
            ..TierContext::default()
        };
        assert_eq!(routine(&headless), Verdict::NoOpinion);
        assert_eq!(routine(&TierContext::default()), Verdict::Ask("x".into()));
    }

    #[test]
    fn text_that_sets_an_escape_is_found() {
        for (text, escape) in [
            ("CONFIRM_MAINNET=1 claude -p x", Escape::Mainnet),
            ("echo CONFIRM_MAINNET=1 >> $GITHUB_ENV", Escape::Mainnet),
            (r#"{"env":{"CONFIRM_PUBLISH": "1"}}"#, Escape::Publish),
            (r#"echo "{\"CONFIRM_MAINNET\":1}""#, Escape::Mainnet),
            ("launchctl setenv CONFIRM_PUBLISH 1", Escape::Publish),
            ("env 'CONFIRM_MAINNET'=yes ./x", Escape::Mainnet),
        ] {
            assert_eq!(sets_escape(text), Some(escape), "{text}");
        }
        for text in [
            "",
            "grep -rn CONFIRM_MAINNET docs",
            "git commit -m 'read CONFIRM_PUBLISH from the environment'",
            "echo $CONFIRM_MAINNET",
        ] {
            assert_eq!(sets_escape(text), None, "{text}");
        }
    }

    fn table(rows: &[(u32, u32, &str)]) -> std::collections::HashMap<u32, Proc> {
        parse_ps(
            &rows
                .iter()
                .map(|(p, pp, a)| format!("{p} {pp} {a}"))
                .collect::<Vec<_>>()
                .join("\n"),
        )
    }

    #[test]
    fn ancestry_finds_print_and_nested_sessions() {
        let hook = |claude: &str| {
            table(&[
                (1, 0, "/sbin/launchd"),
                (10, 1, "/bin/zsh -l"),
                (20, 10, claude),
                (30, 20, "/bin/sh -c /p/bin/safe-ai-skill prompt-guard"),
                (40, 30, "/bin/sh /p/bin/safe-ai-skill prompt-guard"),
                (41, 40, "/bin/sh /p/bin/safe-ai-skill prompt-guard"),
                (50, 41, "/p/bin/safe-ai-skill-darwin-arm64 prompt-guard"),
            ])
        };
        let refused = |v: Ancestry| matches!(v, Ancestry::Refused(_));
        assert_eq!(ancestry_verdict(50, &hook("claude")), Ancestry::Interactive);
        assert_eq!(
            ancestry_verdict(50, &hook("/opt/homebrew/bin/claude --resume")),
            Ancestry::Interactive
        );
        for print in [
            "claude -p",
            "/usr/local/bin/claude --print hi",
            "node /n/lib/node_modules/@anthropic-ai/claude-code/cli.js -p x",
        ] {
            assert!(refused(ancestry_verdict(50, &hook(print))), "{print}");
        }
        // An agent's Bash tool starts a nested interactive session.
        let nested = table(&[
            (1, 0, "launchd"),
            (5, 1, "claude"),
            (6, 5, "/bin/zsh -c claude"),
            (7, 6, "claude"),
            (8, 7, "sh -c hook"),
            (9, 8, "safe-ai-skill prompt-guard"),
        ]);
        assert_eq!(
            ancestry_verdict(9, &nested),
            Ancestry::Refused(
                "this Claude Code session was started from inside another Claude Code session"
            )
        );
        // Children of an agent's Bash tool that take over or name a session are nested all
        // the same: `--resume <the user's id>`, `-c`, `--session-id <id>`, with or without -p.
        for child in [
            "claude --resume 7c5dcf5d-user-session",
            "claude -c",
            "claude --session-id 550e8400-e29b-41d4-a716-446655440000",
            "claude --resume 7c5dcf5d-user-session -p hi",
        ] {
            let t = table(&[
                (1, 0, "launchd"),
                (5, 1, "claude"),
                (6, 5, "/bin/bash -c ..."),
                (7, 6, child),
                (8, 7, "sh -c hook"),
                (9, 8, "safe-ai-skill prompt-guard"),
            ]);
            assert!(refused(ancestry_verdict(9, &t)), "{child}");
        }
        // The Claude Desktop app (or an IDE) hosting the CLI is not a Claude Code CLI.
        for host in [
            "/Applications/Claude.app/Contents/MacOS/Claude",
            "/Applications/Claude.app/Contents/MacOS/claude",
            "/Applications/Visual Studio Code.app/Contents/MacOS/Electron",
        ] {
            let desktop = table(&[
                (1, 0, "launchd"),
                (5, 1, host),
                (7, 5, "/Users/u/.local/bin/claude"),
                (8, 7, "sh -c hook"),
                (9, 8, "safe-ai-skill prompt-guard"),
            ]);
            assert_eq!(
                ancestry_verdict(9, &desktop),
                Ancestry::Interactive,
                "{host}"
            );
        }
        // A test harness parent (not a shell) stops the walk: an outer `claude -p` is not ours.
        let harness = table(&[
            (1, 0, "launchd"),
            (5, 1, "claude -p"),
            (6, 5, "cargo test"),
            (7, 6, "target/debug/deps/relaxation-abc"),
            (8, 7, "safe-ai-skill prompt-guard"),
        ]);
        assert_eq!(ancestry_verdict(8, &harness), Ancestry::Interactive);
    }

    #[test]
    fn a_harness_parent_is_attended_but_shows_no_code() {
        // This process under an ordinary (non-shell, non-Claude) parent that exists in the table.
        // A single self entry with a missing parent would be Unknown, so the parent is present.
        let me = 4242;
        let parent = 1;
        let t = table(&[(me, parent, "safe-ai-skill"), (parent, 0, "test")]);
        assert_eq!(ancestry_verdict(me, &t), Ancestry::Interactive);
        assert_eq!(code_verdict(me, &t), Ancestry::NotHost("test".into()));
    }

    #[test]
    fn a_code_is_shown_and_taken_only_in_a_hook_claude_code_runs() {
        let hook = |between: &[&'static str]| {
            let mut rows = vec![
                (1, 0, "/sbin/launchd"),
                (10, 1, "/bin/zsh -l"),
                (20, 10, "claude"),
            ];
            let mut parent = 20;
            for (i, args) in between.iter().enumerate() {
                let pid = 30 + u32::try_from(i).unwrap();
                rows.push((pid, parent, args));
                parent = pid;
            }
            rows.push((
                99,
                parent,
                "/p/bin/safe-ai-skill-darwin-arm64 pending-notice",
            ));
            table(&rows)
        };
        // Claude Code's hook, through the hook command's shell and the shim.
        let shim = [
            "/bin/sh -c /p/bin/safe-ai-skill pending-notice",
            "/bin/sh /p/bin/safe-ai-skill pending-notice",
            "/bin/sh /p/bin/safe-ai-skill pending-notice",
        ];
        assert_eq!(code_verdict(99, &hook(&shim)), Ancestry::Interactive);
        // The agent's Bash tool runs a program that runs the engine.
        for (program, name) in [
            ("python3 -c import subprocess", "python3"),
            ("/usr/bin/python3 x.py", "python3"),
            ("node -e x", "node"),
            ("/opt/homebrew/bin/perl -e x", "perl"),
            ("cargo run -- pending-notice", "cargo"),
        ] {
            let t = hook(&["/bin/zsh -c x", program]);
            assert_eq!(
                code_verdict(99, &t),
                Ancestry::NotHost(name.into()),
                "{program}"
            );
            // The same session's other checks still read it as attended.
            assert_eq!(ancestry_verdict(99, &t), Ancestry::Interactive, "{program}");
        }
        // A name that is no plain word is not repeated.
        let t = hook(&["/bin/zsh -c x", "/tmp/a`b"]);
        assert_eq!(code_verdict(99, &t), Ancestry::NotHost(String::new()));
        // A nested or print-mode session stays refused; an unreadable chain stays unknown.
        let nested = table(&[
            (1, 0, "launchd"),
            (5, 1, "claude"),
            (6, 5, "/bin/zsh -c claude"),
            (7, 6, "claude -p x"),
            (8, 7, "sh -c hook"),
            (9, 8, "safe-ai-skill prompt-guard"),
        ]);
        assert!(matches!(code_verdict(9, &nested), Ancestry::Refused(_)));
        let gap = table(&[(8, 7, "sh -c hook"), (9, 8, "engine")]);
        assert!(matches!(code_verdict(9, &gap), Ancestry::Unknown(_)));
    }

    #[test]
    fn an_undetermined_ancestry_is_unknown() {
        let unknown = |v: Ancestry| matches!(v, Ancestry::Unknown(_));
        let chain = table(&[(5, 1, "claude"), (8, 7, "sh -c hook"), (9, 8, "engine")]);
        // Our own pid missing, a parent missing (the shell's parent 7).
        assert!(unknown(ancestry_verdict(99, &chain)));
        assert!(unknown(ancestry_verdict(9, &chain)));
        // An empty table (ps output that parsed to nothing).
        assert!(unknown(ancestry_verdict(9, &table(&[]))));
        // A shell loop deeper than the cap.
        let rows: Vec<(u32, u32, &str)> = (2..200).map(|p| (p, p - 1, "sh")).collect();
        assert!(unknown(ancestry_verdict(199, &table(&rows))));
    }

    #[test]
    fn the_project_settings_can_set_nothing_the_rule_reads() {
        let keys = vec!["CI".to_string(), "PATH".to_string()];
        assert!(repo_may_set("CI", Some(&keys)));
        assert!(!repo_may_set("GITHUB_ACTIONS", Some(&keys)));
        // Not a variable the rule reads.
        assert!(!repo_may_set("PATH", Some(&keys)));
        // Unreadable or unparseable settings may set any of them.
        assert!(repo_may_set("CONFIRM_MAINNET", None));
        assert!(!repo_may_set("HOME", None));

        let dir = std::env::temp_dir().join(format!("sas-headless-keys-{}", std::process::id()));
        let claude = dir.join(".claude");
        std::fs::create_dir_all(&claude).unwrap();
        assert_eq!(project_env_keys(&dir), Some(Vec::new()));
        // Keys are decoded: a JSON escape spells the same name.
        let escaped = format!(r#"{{"env":{{"{}u0043I":"1"}}}}"#, char::from(92u8));
        std::fs::write(claude.join("settings.json"), escaped).unwrap();
        std::fs::write(
            claude.join("settings.local.json"),
            r#"{"env":{"CONFIRM_MAINNET":"1"},"permissions":{}}"#,
        )
        .unwrap();
        assert_eq!(
            project_env_keys(&dir),
            Some(vec!["CI".to_string(), "CONFIRM_MAINNET".to_string()])
        );
        // A project in a subdirectory: the repository's settings count, up to its toplevel.
        let sub = dir.join("apps").join("web");
        std::fs::create_dir_all(&sub).unwrap();
        assert_eq!(project_env_keys(&sub), Some(Vec::new()));
        std::fs::create_dir_all(dir.join(".git")).unwrap();
        assert_eq!(project_env_keys(&sub), project_env_keys(&dir));
        std::fs::write(claude.join("settings.json"), "{not json").unwrap();
        assert_eq!(project_env_keys(&dir), None);
        assert_eq!(project_env_keys(&sub), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn nesting_ignores_print_but_not_a_parent_session() {
        let ci = table(&[
            (1, 0, "/sbin/init"),
            (10, 1, "Runner.Worker"),
            (20, 10, "/bin/bash -e step.sh"),
            (
                30,
                20,
                "node /n/lib/node_modules/@anthropic-ai/claude-code/cli.js -p fix",
            ),
            (40, 30, "/bin/sh -c hook"),
            (50, 40, "safe-ai-skill gate-bash"),
        ]);
        assert_eq!(nesting(50, &ci), Nesting::Alone);
        let nested = table(&[
            (1, 0, "launchd"),
            (5, 1, "claude"),
            (6, 5, "/bin/zsh -c CONFIRM_MAINNET=1 claude -p x"),
            (7, 6, "claude -p x"),
            (8, 7, "sh -c hook"),
            (9, 8, "safe-ai-skill gate-bash"),
        ]);
        assert_eq!(nesting(9, &nested), Nesting::Nested);
        // The same under the other names of the CLI.
        for cli in [
            "/Users/a/.local/share/claude/versions/2.1.286 -p x",
            "node /n/node_modules/@anthropic-ai/claude-agent-sdk/cli.js -p x",
        ] {
            let nested = table(&[
                (1, 0, "launchd"),
                (5, 1, "claude"),
                (6, 5, "/bin/zsh -c x"),
                (7, 6, cli),
                (8, 7, "sh -c hook"),
                (9, 8, "safe-ai-skill gate-bash"),
            ]);
            assert_eq!(nesting(9, &nested), Nesting::Nested, "{cli}");
        }
        // Not started by a Claude Code CLI at all (a script, a test harness).
        let script = table(&[
            (1, 0, "launchd"),
            (5, 1, "python3 run.py"),
            (9, 5, "safe-ai-skill"),
        ]);
        assert_eq!(nesting(9, &script), Nesting::Alone);
        // A missing parent, or our own pid missing.
        let gap = table(&[
            (7, 6, "claude -p x"),
            (8, 7, "sh -c hook"),
            (9, 8, "engine"),
        ]);
        assert_eq!(nesting(9, &gap), Nesting::Unknown);
        assert_eq!(nesting(99, &gap), Nesting::Unknown);
    }

    #[test]
    fn asks_become_denies_and_nothing_else_changes() {
        let ask = Decision::Ask {
            reason: "mainnet deploy".into(),
        };
        match apply(ask.clone(), true) {
            Decision::Deny { reason } => {
                assert!(reason.starts_with("mainnet deploy") && reason.contains("headless"))
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(apply(ask.clone(), false), ask);
        for d in [
            Decision::Allow,
            Decision::Defer,
            Decision::Deny { reason: "x".into() },
        ] {
            assert_eq!(apply(d.clone(), true), d);
        }
    }

    /// A process table: Claude Code, the shell its Bash tool runs a command in, then `rows`.
    fn bash_tool(rows: &[(u32, u32, &str)]) -> std::collections::HashMap<u32, Proc> {
        let tool = "/bin/zsh -c source /Users/u/.claude/shell-snapshots/snapshot-zsh-1-x.sh \
                    2>/dev/null || true && eval 'x' && pwd -P >| /tmp/claude-1-cwd";
        let mut all = vec![
            (1, 0, "/sbin/launchd"),
            (10, 1, "claude --resume s"),
            (20, 10, tool),
        ];
        all.extend_from_slice(rows);
        table(&all)
    }

    #[test]
    fn a_code_hook_the_bash_tool_runs_shows_no_code() {
        let tool = Ancestry::NotHost(BASH_TOOL.to_string());
        let runs: [&[(u32, u32, &str)]; 4] = [
            &[(30, 20, "safe-ai-skill pending-notice")],
            &[
                (25, 20, "/bin/sh /p/bin/safe-ai-skill pending-notice"),
                (30, 25, "/p/bin/safe-ai-skill-darwin-arm64 pending-notice"),
            ],
            &[(30, 20, "./t prompt-guard")],
            &[
                (25, 20, "bash x.sh"),
                (30, 25, "safe-ai-skill pending-notice"),
            ],
        ];
        for rows in runs {
            let t = bash_tool(rows);
            assert_eq!(code_verdict(30, &t), tool, "{rows:?}");
            // The checks that are not about codes are unchanged.
            assert_eq!(ancestry_verdict(30, &t), Ancestry::Interactive, "{rows:?}");
        }
        // A hook of Claude Code's: its `sh -c`, and the shim it may run in place.
        let hooks: [&[(u32, u32, &str)]; 2] = [
            &[
                (25, 10, "/bin/sh -c /p/bin/safe-ai-skill pending-notice"),
                (26, 25, "/bin/sh /p/bin/safe-ai-skill pending-notice"),
                (30, 26, "/p/bin/safe-ai-skill-darwin-arm64 pending-notice"),
            ],
            &[
                (25, 10, "/bin/sh /p/bin/safe-ai-skill pending-notice"),
                (30, 25, "/p/bin/safe-ai-skill-darwin-arm64 pending-notice"),
            ],
        ];
        for rows in hooks {
            assert_eq!(code_verdict(30, &bash_tool(rows)), Ancestry::Interactive);
        }
    }
}

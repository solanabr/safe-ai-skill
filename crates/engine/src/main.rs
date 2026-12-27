//! `safe-ai-skill` binary — subcommand dispatch.
//!
//! This binary owns ALL stdin parsing, policy loading, context building, audit appends and
//! stdout emission so the feature modules stay pure and unit-testable. A gate returns a
//! `(Decision, GateMeta)`; this dispatcher runs the relaxation layer, audits, then emits the
//! authoritative JSON decision (nothing at all for no opinion) and exits 0. It never panics
//! on bad input: a payload it cannot read (over 1 MiB or malformed) is an `ask` on every
//! PreToolUse gate; empty stdin is no opinion except on `gate-bash`. An unknown or missing
//! subcommand prints nothing on stdout and exits 3.
//!
//! Subcommands are registered in [`SUBCOMMANDS`]: adding one is one line there plus its
//! handler.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{mpsc, Mutex, OnceLock};
use std::time::Duration;

use safe_ai_skill::audit::{self, AuditEntry};
use safe_ai_skill::confirm::{self, PendingKind};
use safe_ai_skill::context::Context;
use safe_ai_skill::datadir::{self, DataDir};
use safe_ai_skill::firewall::{self, guard::Loss, sync};
use safe_ai_skill::gate::Verdict;
use safe_ai_skill::gate::{GateMeta, Scope};
use safe_ai_skill::gates::shellcmd::{self, strictest};
use safe_ai_skill::gates::{
    configchange, envwrite, exfil, grokfiles, mcpexec, ownfiles, read, secretpath, tamper, wallet,
};
use safe_ai_skill::io::{self, Decision, HookInput, Unreadable};
use safe_ai_skill::policy::tier::{self, EnvRead, Tier};
use safe_ai_skill::policy::{self, solana, Policy};
use safe_ai_skill::sandbox::{failure, line};
use safe_ai_skill::spend::{self, SpendLedger};
use safe_ai_skill::statefile::Loaded;
use safe_ai_skill::tierstate::{self, Plan};
use safe_ai_skill::told::{self, About};
use safe_ai_skill::{
    adapt, adapt_opencode, grants, headless, migrate, notice, platform, promptguard, reached,
    redact, refusals, registry, relax, sandbox, session, verify,
};

mod help;

/// Exit status for an invocation error (unknown or missing subcommand), distinct from a verdict.
const EXIT_USAGE: u8 = 3;

/// Exit status of a hook that could not get the file descriptors it needs ([`descriptors_spare`]),
/// except at tier Off ([`short_of_descriptors`]). The shim, and each client that runs the engine,
/// takes it for a crash.
const EXIT_NO_DESCRIPTORS: u8 = 71;

/// How many more files a hook must be able to hold open at once: a file and the directory it is
/// read from, and one more for a pipe or a file a check opens beside them.
#[cfg(unix)]
const SPARE_DESCRIPTORS: usize = 3;

/// The subcommands that only run as a client's hook, besides [`DEADLINE_GATES`], `verify session`
/// and `adapt` ([`is_hook`]).
const OTHER_HOOKS: &[&str] = &[
    "redact",
    "failure-notice",
    "prompt-guard",
    "pending-notice",
    "session-end",
    "firewall-sync",
];

/// Reason for the `ask` on a PreToolUse payload over [`io::MAX_STDIN_BYTES`].
const OVERSIZED_REASON: &str =
    "safe-ai-skill: hook input exceeds 1 MiB and was not inspected; review this call manually.";

/// Reason for the `ask` on a PreToolUse payload the engine cannot parse.
const MALFORMED_REASON: &str =
    "safe-ai-skill: hook input is malformed and was not inspected; review this call manually.";

/// Bound on every PreToolUse gate and `gate-prompt-expansion`: past it the gate answers itself
/// ([`Unfinished`]), well before Claude Code's hook timeout.
const GATE_DEADLINE: Duration = Duration::from_secs(8);

/// Env var that may shorten [`GATE_DEADLINE`], in milliseconds. Only a `test-hooks` build lets it
/// lengthen it too, up to [`TEST_DEADLINE_CAP`].
const DEADLINE_ENV: &str = "SAFE_AI_SKILL_DEADLINE_MS";

/// Lowest deadline [`DEADLINE_ENV`] can set outside unit tests.
const DEADLINE_FLOOR: Duration = Duration::from_secs(2);

/// Test-only: the highest deadline [`DEADLINE_ENV`] can set in a `test-hooks` build, so an
/// end-to-end test on a busy machine can give a slow line the time it needs without the deadline's
/// ask standing in for its verdict. Never read in a release build.
const TEST_DEADLINE_CAP: Duration = Duration::from_secs(120);

/// Highest deadline [`DEADLINE_ENV`] can set: [`GATE_DEADLINE`], or [`TEST_DEADLINE_CAP`] in a
/// `test-hooks` build.
const DEADLINE_CAP: Duration = if cfg!(feature = "test-hooks") {
    TEST_DEADLINE_CAP
} else {
    GATE_DEADLINE
};

/// Stack size of the gate worker thread.
const WORKER_STACK_BYTES: usize = 8 * 1024 * 1024;

/// Reason for the `ask` when a gate panics.
const CRASH_REASON: &str =
    "safe-ai-skill: the gate failed while inspecting this call; review this call manually.";

/// Reason for the `ask` when a gate misses its deadline.
const DEADLINE_REASON: &str =
    "safe-ai-skill: the gate did not finish within its time limit; review this call manually.";

/// The gates that run under [`GATE_DEADLINE`]: the PreToolUse gates, `gate-permission`,
/// which runs the same Bash gates on a `PermissionRequest`, `gate-prompt-expansion` and `gate-config`.
const DEADLINE_GATES: &[&str] = &[
    "gate-bash",
    "gate-bash-secrets",
    "gate-read",
    "gate-mcp",
    "gate-webfetch",
    "gate-tamper",
    "gate-skill",
    "gate-permission",
    "gate-prompt-expansion",
    "gate-config",
];

/// The gates whose panic writes a hard-guard answer before the process ends (release builds
/// abort on panic, so the deadline path never sees it).
const PANIC_ASK_GATES: &[&str] = &[
    "gate-bash",
    "gate-bash-secrets",
    "gate-read",
    "gate-mcp",
    "gate-webfetch",
    "gate-tamper",
    "gate-skill",
    "gate-permission",
    "gate-config",
];

/// What a gate that did not finish (past its deadline, or panicked) emits: the answer to the
/// event it was wired for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unfinished {
    /// A PreToolUse decision ([`deadline_decision`]).
    PreToolUse,
    /// A `PermissionRequest` answer ([`permission_fallback`]).
    Permission,
    /// `gate-prompt-expansion expansion` (`UserPromptExpansion`): the command is blocked, so a
    /// blocked pack's `!cmd` never runs unchecked.
    Expansion,
    /// `gate-prompt-expansion` on `UserPromptSubmit`: it sees every prompt, so it lets the
    /// prompt through.
    Prompt,
    /// `gate-config`: the settings change stays out of the session.
    Settings,
}

impl Unfinished {
    fn of(sub: &str, rest: &[String]) -> Self {
        match sub {
            "gate-permission" => Unfinished::Permission,
            "gate-prompt-expansion" if rest.first().is_some_and(|a| a == "expansion") => {
                Unfinished::Expansion
            }
            "gate-prompt-expansion" => Unfinished::Prompt,
            "gate-config" => Unfinished::Settings,
            _ => Unfinished::PreToolUse,
        }
    }

    /// Emit the answer for a gate stopped for `reason`, and say what it was: `ask` or `deny`,
    /// or `None` where this call wrote nothing (no answer, or the gate's own already out).
    fn emit(self, reason: &str) -> Option<&'static str> {
        let (emitted, answer) = match self {
            Unfinished::PreToolUse => {
                let decision = deadline_decision(reason);
                (
                    io::emit_reported(io::render_pretooluse(&decision)),
                    Some(decision.label()),
                )
            }
            Unfinished::Permission => {
                let value = permission_fallback(reason);
                let denied = value
                    .as_ref()
                    .and_then(|v| v.pointer("/hookSpecificOutput/decision/behavior"))
                    .is_some_and(|b| b == "deny");
                (
                    io::emit_reported(value),
                    Some(if denied { "deny" } else { "ask" }),
                )
            }
            Unfinished::Expansion => {
                let what = if reason == DEADLINE_REASON {
                    "took too long to check"
                } else {
                    "failed while checking"
                };
                let emitted = io::emit_reported(io::render_userpromptsubmit(Some(&format!(
                    "safe-ai-skill {what} this command, so it is blocked. Retry it."
                ))));
                (emitted, Some("deny"))
            }
            Unfinished::Prompt => (Ok(false), None),
            Unfinished::Settings => {
                configchange::unanswered();
                let emitted = io::emit_reported(Some(settings_block(
                    "safe-ai-skill did not finish checking this settings change, so it is kept out.",
                )));
                (emitted, Some("deny"))
            }
        };
        let _ = std::io::stdout().flush();
        answer.filter(|_| matches!(emitted, Ok(true)))
    }
}

/// A subcommand handler: gets the arguments after the subcommand name.
type Handler = fn(&[String]) -> ExitCode;

/// The subcommand registry. A new subcommand is one line here plus its entry in [`help`]. Names
/// not listed exit 3 ([`cmd_unknown`]). A hook runs through [`hook`], which says what it does at
/// tier Off.
const SUBCOMMANDS: &[(&str, Handler)] = &[
    ("gate-bash", |_| hook(cmd_gate_bash, quiet)),
    ("gate-bash-secrets", |_| {
        hook(cmd_gate_bash_secrets, own_files)
    }),
    ("gate-read", |_| hook(cmd_gate_read, own_files)),
    ("gate-mcp", |_| hook(cmd_gate_mcp, own_files)),
    ("gate-webfetch", |_| hook(cmd_gate_webfetch, quiet)),
    ("gate-config", |_| hook(cmd_gate_config, quiet)),
    ("firewall-sync", |_| hook(cmd_firewall_sync, off_sync)),
    ("gate-permission", |_| hook(cmd_gate_permission, quiet)),
    ("session-end", |_| cmd_session_end()),
    ("gate-tamper", |_| hook(cmd_gate_tamper, own_files)),
    ("gate-skill", |_| hook(cmd_gate_skill, quiet)),
    ("gate-prompt-expansion", |_| {
        hook(cmd_gate_prompt_expansion, quiet)
    }),
    ("redact", |_| hook(cmd_redact, quiet)),
    ("failure-notice", |_| hook(cmd_failure_notice, quiet)),
    ("prompt-guard", |_| {
        hook(cmd_prompt_guard, |_| prompt_guard(false))
    }),
    ("pending-notice", |_| {
        hook(cmd_pending_notice, |_| pending_notice(false))
    }),
    ("verify", cmd_verify),
    ("add", cmd_add),
    ("install", cmd_install),
    ("registry", cmd_registry),
    ("session", cmd_session),
    ("allow", cmd_allow),
    ("tier", cmd_tier),
    ("firewall", cmd_firewall),
    ("mode", cmd_mode),
    ("revoke", |_| cmd_revoke()),
    ("status", |_| cmd_status()),
    ("adapt", cmd_adapt),
    ("env", safe_ai_skill::env::main),
    ("doctor", safe_ai_skill::doctor::main),
    ("--version", |_| cmd_version()),
    ("help", help::main),
    ("--help", help::main),
    ("-h", help::main),
];

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let sub = args.get(1).map(String::as_str).unwrap_or("");
    let rest: &[String] = if args.len() > 2 { &args[2..] } else { &[] };

    if PANIC_ASK_GATES.contains(&sub) {
        install_panic_ask(Unfinished::of(sub, rest));
    }
    // The sandbox block closes the mainnet names the Solana CLI config connects to, as the CLI finds it.
    if let Some(path) = safe_ai_skill::context::cli_config_path() {
        firewall::domain::read_cli_config(path);
    }
    // `<command> --help` prints the usage instead of running the command.
    if let Some(code) = help::flag(sub, rest) {
        return code;
    }
    if is_hook(sub, rest) && !descriptors_spare() {
        let _ = SHORT_OF_DESCRIPTORS.set(sub.to_string());
    }
    match SUBCOMMANDS.iter().find(|(name, _)| *name == sub) {
        Some((name, handler)) if DEADLINE_GATES.contains(name) => run_with_deadline(
            name,
            gate_deadline(),
            Unfinished::of(name, rest),
            *handler,
            rest.to_vec(),
        ),
        Some((_, handler)) => handler(rest),
        None => cmd_unknown(sub),
    }
}

/// [`GATE_DEADLINE`], shortened by [`DEADLINE_ENV`] when it is set lower, or in a `test-hooks`
/// build set by it ([`DEADLINE_CAP`]); a `test-hooks` build may also replace it
/// ([`safe_ai_skill::gate::allowance`]).
fn gate_deadline() -> Duration {
    safe_ai_skill::gate::allowance(deadline_from(std::env::var(DEADLINE_ENV).ok().as_deref()))
}

/// The deadline for a [`DEADLINE_ENV`] value: milliseconds, capped at [`DEADLINE_CAP`] and
/// floored at [`DEADLINE_FLOOR`] (outside unit tests), so the environment cannot cut a gate
/// short enough to turn its deny into the deadline's ask.
fn deadline_from(value: Option<&str>) -> Duration {
    let floor = if cfg!(test) {
        Duration::ZERO
    } else {
        DEADLINE_FLOOR
    };
    value
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(Duration::from_millis)
        .map_or(GATE_DEADLINE, |d| d.clamp(floor, DEADLINE_CAP))
}

/// Whether `sub` with `rest` runs as a client's hook, not as a command a person types.
fn is_hook(sub: &str, rest: &[String]) -> bool {
    DEADLINE_GATES.contains(&sub)
        || OTHER_HOOKS.contains(&sub)
        || sub == "adapt"
        || (sub == "verify" && rest.first().is_some_and(|a| a == "session"))
}

/// Whether this process can open [`SPARE_DESCRIPTORS`] more files at once. Short of them, a file
/// a check could not open would read as one that is not there (a project's policy and the tier it
/// raises, say), so a hook only settles whether it runs at tier Off ([`short_of_descriptors`]).
/// Only running out (EMFILE, ENFILE) counts: any other error opening `/dev/null` says nothing about
/// descriptors.
#[cfg(unix)]
fn descriptors_spare() -> bool {
    let mut held = Vec::with_capacity(SPARE_DESCRIPTORS);
    while held.len() < SPARE_DESCRIPTORS {
        match std::fs::File::open("/dev/null") {
            Ok(file) => held.push(file),
            Err(e) => return !matches!(e.raw_os_error(), Some(libc::EMFILE | libc::ENFILE)),
        }
    }
    true
}

/// [`descriptors_spare`] off Unix, where no hook runs short of them.
#[cfg(not(unix))]
fn descriptors_spare() -> bool {
    true
}

/// The hook that started short of descriptors ([`descriptors_spare`]), by its subcommand.
static SHORT_OF_DESCRIPTORS: OnceLock<String> = OnceLock::new();

/// What a hook that started short of descriptors does in place of its work (`None` for any other):
/// where the effective tier is Off it gives no opinion and changes nothing, and anywhere else it
/// stops as a crashed one does ([`EXIT_NO_DESCRIPTORS`]). The tier is settled as [`off_here`]
/// settles it, one file at a time, which the descriptors left allow. A state file it could not
/// read never reads as Off, and a project policy or git file it could not open for want of a
/// descriptor leaves the tier unsettled ([`tier::wanted_a_descriptor`]).
fn short_of_descriptors() -> Option<ExitCode> {
    let sub = SHORT_OF_DESCRIPTORS.get()?;
    if off_here().is_some() && !tier::wanted_a_descriptor() {
        return Some(ExitCode::SUCCESS);
    }
    let _ = writeln!(
        std::io::stderr(),
        "safe-ai-skill: out of file descriptors; {sub} did not run"
    );
    Some(ExitCode::from(EXIT_NO_DESCRIPTORS))
}

/// The decision the running gate reached, recorded before it audits and emits, so a
/// deadline that fires in between still emits a deny as a deny.
static DECIDED: Mutex<Option<Decision>> = Mutex::new(None);

/// Record the gate's final decision for the deadline path.
fn record_decision(decision: &Decision) {
    if let Ok(mut slot) = DECIDED.lock() {
        *slot = Some(decision.clone());
    }
}

/// What the deadline emits: the gate's deny if it already decided one, else the deny one of its
/// checks already reached, which the gate's decision would have kept ([`reached`]), else an `ask`
/// with `reason` (a `deny` when headless). Nothing is drawn or counted.
fn deadline_decision(reason: &str) -> Decision {
    match DECIDED.lock().ok().and_then(|slot| slot.clone()) {
        Some(deny @ Decision::Deny { .. }) => deny,
        _ => match reached::reached() {
            Some(reason) => Decision::Deny { reason },
            None => settle(
                Decision::Ask {
                    reason: reason.to_string(),
                },
                headless::detect(),
            ),
        },
    }
}

/// The permission mode of the request `gate-permission` is judging, once it is read.
static PERMISSION_MODE: Mutex<Option<String>> = Mutex::new(None);

/// The deny `gate-permission` rendered, recorded before it audits and emits.
static PERMISSION_DENY: Mutex<Option<serde_json::Value>> = Mutex::new(None);

/// `gate-permission`'s answer when it did not finish: the deny it already rendered, else the
/// request as a hard-guard ask, denied when nobody would see the prompt and otherwise left to
/// the user with a note ([`permreq::render`]).
///
/// [`permreq::render`]: safe_ai_skill::gates::permreq::render
fn permission_fallback(reason: &str) -> Option<serde_json::Value> {
    use safe_ai_skill::gates::permreq;
    if let Some(deny) = PERMISSION_DENY.lock().ok().and_then(|d| d.clone()) {
        return Some(deny);
    }
    let mode = PERMISSION_MODE.lock().ok().and_then(|m| m.clone());
    let class = permreq::Class::HardGuard {
        reason: reason.trim_start_matches("safe-ai-skill: ").to_string(),
        denied: false,
    };
    let out = permreq::render(&class, mode.as_deref(), headless::detect());
    permission_answer(&class, out)
}

/// `out`, the answer to a permission request of `class`, unless it leaves a hard-guard call to a prompt
/// that Claude Code's settings deny ([`headless::prompts_denied`]): then the deny, with its reason.
fn permission_answer(
    class: &safe_ai_skill::gates::permreq::Class,
    out: Option<serde_json::Value>,
) -> Option<serde_json::Value> {
    use safe_ai_skill::gates::permreq::{self, Class};
    let denied = out
        .as_ref()
        .is_some_and(|v| !v["hookSpecificOutput"]["decision"].is_null());
    match class {
        Class::HardGuard { reason, .. } if !denied && prompts_denied() => {
            Some(permreq::deny(headless::unanswered(reason)))
        }
        _ => out,
    }
}

/// Run the gate `hook` under `budget`. Past it, or when the gate panics, emit an `ask` (the
/// gate's deny if it already decided one; nothing if it already answered), in the shape
/// `unfinished` names, and exit 0: no gate fails open. Past the budget, an answer the deadline
/// wrote is then audited ([`deadline_audit`]).
fn run_with_deadline(
    hook: &'static str,
    budget: Duration,
    unfinished: Unfinished,
    handler: Handler,
    rest: Vec<String>,
) -> ExitCode {
    let started = std::time::Instant::now();
    let reason = match within(budget, move || {
        // Test-only crash and hang triggers (the `test-hooks` feature is never built for
        // release).
        #[cfg(feature = "test-hooks")]
        if std::env::var_os("SAFE_AI_SKILL_TEST_PANIC").is_some() {
            panic!("safe-ai-skill test panic");
        }
        #[cfg(feature = "test-hooks")]
        if let Some(ms) = std::env::var("SAFE_AI_SKILL_TEST_GATE_SLEEP_MS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
        {
            std::thread::sleep(Duration::from_millis(ms));
        }
        let code = handler(&rest);
        // A gate that has answered but not handed back when the deadline comes.
        #[cfg(feature = "test-hooks")]
        if let Some(ms) = std::env::var("SAFE_AI_SKILL_TEST_GATE_SLEEP_AFTER_MS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
        {
            std::thread::sleep(Duration::from_millis(ms));
        }
        code
    }) {
        Ok(code) => return code,
        Err(mpsc::RecvTimeoutError::Timeout) => {
            // A test build names the deadline that answered, so a test needs no clock to tell.
            #[cfg(feature = "test-hooks")]
            {
                let _ = writeln!(
                    std::io::stderr(),
                    "safe-ai-skill test-hooks: the {} ms deadline answered",
                    budget.as_millis()
                );
            }
            DEADLINE_REASON
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => CRASH_REASON,
    };
    let answered = unfinished.emit(reason);
    if let (true, Some(decision)) = (reason == DEADLINE_REASON, answered) {
        deadline_audit(hook, decision, started.elapsed());
    }
    std::process::exit(0)
}

/// On a panic, write the hard-guard `ask` (the gate's deny if it already reached one), in the
/// shape `unfinished` names, before the default report and the abort. Best effort: a write
/// error is ignored, and a decision already written is never followed by a second one.
fn install_panic_ask(unfinished: Unfinished) {
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        unfinished.emit(CRASH_REASON);
        // Codex (and the opencode plugin) read stdout only on exit 0, and a release build
        // aborts after this hook: end here so the deny counts.
        if adapt::is_foreign() {
            std::process::exit(0);
        }
        default(info);
    }));
}

/// Run `f` on a worker thread (8 MiB stack) and wait at most `budget` for it: `Timeout`
/// when it is still running, `Disconnected` when it panicked or could not be started.
fn within<T: Send + 'static>(
    budget: Duration,
    f: impl FnOnce() -> T + Send + 'static,
) -> Result<T, mpsc::RecvTimeoutError> {
    let (tx, rx) = mpsc::channel();
    let spawned = std::thread::Builder::new()
        .stack_size(WORKER_STACK_BYTES)
        .spawn(move || {
            let _ = tx.send(f());
        });
    if spawned.is_err() {
        return Err(mpsc::RecvTimeoutError::Disconnected);
    }
    rx.recv_timeout(budget)
}

/// What `--version` prints. One literal, so the release's binary version check
/// (`scripts/check-binary-versions.sh`) can also find it in a binary it can't run.
const VERSION_LINE: &str = concat!("safe-ai-skill ", env!("CARGO_PKG_VERSION"));

/// `--version` — one plain line, never hook JSON.
fn cmd_version() -> ExitCode {
    let _ = writeln!(std::io::stdout(), "{VERSION_LINE}");
    ExitCode::SUCCESS
}

/// The plugin data dir for a CLI command run from the user's terminal: the hooks' dir
/// ([`datadir::data_dir_with_cwd`]). When it can't be found, or Claude Code's sandbox keeps the command
/// from it, prints the guidance (JSON on stdout, a line on stderr) and returns `None`; state is never
/// put anywhere else.
fn cli_state_dir(command: &str, cwd: &Path) -> Option<DataDir> {
    let dir = datadir::data_dir_with_cwd(Some(cwd))
        .and_then(|dir| safe_ai_skill::statefile::check_readable(&dir.path).map(|()| dir));
    match dir {
        Ok(dir) => Some(dir),
        Err(e) => {
            let e = format!("safe-ai-skill: {e}");
            let _ = writeln!(std::io::stderr(), "{e}");
            print_json(&serde_json::json!({
                "command": command,
                "status": "error",
                "error": e,
            }));
            None
        }
    }
}

/// [`cli_state_dir`] from the process cwd, as a path.
fn cli_data_dir(command: &str) -> Option<PathBuf> {
    cli_state_dir(command, &process_cwd()).map(|d| d.path)
}

/// Unknown or missing subcommand: nothing on stdout (a mis-wired hook has no opinion), the
/// error on stderr, and exit 3 so the shim and CI can tell it from a verdict.
fn cmd_unknown(sub: &str) -> ExitCode {
    let msg = if sub.is_empty() {
        "safe-ai-skill: missing subcommand".to_string()
    } else {
        format!("safe-ai-skill: unknown subcommand `{sub}`")
    };
    let _ = writeln!(std::io::stderr(), "{msg}");
    ExitCode::from(EXIT_USAGE)
}

/// Read the hook payload from stdin once, bounded at [`io::MAX_STDIN_BYTES`]: the bytes
/// received and their parse.
///
/// [`Unreadable::Oversized`] and [`Unreadable::Malformed`] are an `ask` on every PreToolUse
/// gate, since the model can force either through `tool_input`. [`Unreadable::Empty`] (no
/// payload, never sent by Claude Code) is no opinion except on `gate-bash`. The scanners
/// (`redact`, `prompt-guard`) have no opinion on any of them.
fn read_input() -> (Vec<u8>, Result<HookInput, Unreadable>) {
    io::read_payload(payload_bytes())
}

/// The Claude-shaped payload an adapter built from another client's stdin; [`read_input`]
/// reads it in place of stdin.
static TRANSLATED_INPUT: OnceLock<Vec<u8>> = OnceLock::new();

/// The bytes on stdin, read once: [`hook`] reads the payload before its handler does.
static STDIN: OnceLock<Vec<u8>> = OnceLock::new();

/// The hook payload: the adapter's translation ([`TRANSLATED_INPUT`]), else stdin, read once up
/// to one byte past the largest bound any hook reads ([`redact::MAX_SCAN_BYTES`]), so every reader
/// still tells an oversized payload by its own bound.
fn payload_bytes() -> &'static [u8] {
    if let Some(translated) = TRANSLATED_INPUT.get() {
        return translated;
    }
    STDIN.get_or_init(|| {
        use std::io::Read;
        let max = u64::try_from(redact::MAX_SCAN_BYTES).unwrap_or(u64::MAX);
        let mut bytes = Vec::new();
        // A read error keeps the bytes that arrived; the payload readers classify them.
        let _ = std::io::stdin()
            .take(max.saturating_add(1))
            .read_to_end(&mut bytes);
        bytes
    })
}

/// Where a hook runs at tier Off ([`off_here`]).
struct Off {
    raw: Vec<u8>,
    input: HookInput,
    cwd: PathBuf,
    dir: DataDir,
    policy: Policy,
    resolution: tier::Resolution,
}

/// Run a hook's `handler`, unless the effective tier where it runs is Off: then `at_off` runs in
/// its place. Off is `SAFE_AI_SKILL_DISABLE=1` for the hooks: no gate has an opinion, nothing is
/// redacted, blocked or written into the settings, with one exception: safe-ai-skill still guards
/// its own files ([`own_files`]). What else stays is the user's own channel: the confirmation
/// codes and `safe-ai-skill confirm` ([`prompt_guard`], [`pending_notice`]), and SessionStart's
/// line that says so ([`off_session`]). A hook short of descriptors runs neither
/// ([`short_of_descriptors`]).
fn hook(handler: impl FnOnce() -> ExitCode, at_off: impl FnOnce(&Off) -> ExitCode) -> ExitCode {
    if let Some(code) = short_of_descriptors() {
        return code;
    }
    match off_here() {
        Some(off) => at_off(&off),
        None => handler(),
    }
}

/// What a guarding hook does at tier Off: nothing.
fn quiet(_: &Off) -> ExitCode {
    ExitCode::SUCCESS
}

/// What `gate-bash-secrets`, `gate-read`, `gate-tamper` and `gate-mcp` do at tier Off: guard
/// safe-ai-skill's own files and nothing else ([`ownfiles`]), a hard guard no grant relaxes. Every
/// other call gets nothing, as from [`quiet`].
fn own_files(off: &Off) -> ExitCode {
    let Off {
        raw,
        input,
        cwd,
        dir,
        policy,
        ..
    } = off;
    let tool = input.tool_name.as_deref().unwrap_or("");
    let tool_input = input.tool_input.as_ref();
    let decision = match tool {
        "Bash" => ownfiles::bash(input.bash_command().unwrap_or(""), cwd),
        mcp if mcp.starts_with("mcp__") => ownfiles::mcp(mcp, input.mcp_payload(), cwd, policy),
        "Read" | "Grep" | "Glob" => match ownfiles::read(tool, tool_input, cwd) {
            read::ReadVerdict::Decide(decision) => decision,
            read::ReadVerdict::Rewrite(updated) => {
                match emit_rewrite(updated, false, policy, dir, input, raw) {
                    Some(decision) => decision,
                    None => return ExitCode::SUCCESS,
                }
            }
        },
        _ => ownfiles::write(tool, tool_input, cwd),
    };
    if matches!(decision, Decision::Defer) {
        return ExitCode::SUCCESS;
    }
    let meta = GateMeta::new(Scope::Other, true);
    finish_pretooluse(decision, &meta, policy, dir, input, raw)
}

/// The hook's payload and where it runs, when the effective tier there is Off (a payload that
/// can't be read is judged where the hook process runs). The tier is resolved as every gate
/// resolves it ([`load_runtime`]): for the session's project, raised by the kit, repo and env
/// hints and by the project the call stands in. Only the user's own `tier.json` choice can be Off
/// (the base is never below relaxed, and every other source only raises), so without one nothing
/// more is read.
fn off_here() -> Option<Off> {
    let (raw, parsed) = read_input();
    let input = parsed.unwrap_or_default();
    let cwd = cwd_of(&input);
    let dir = state_dir(&cwd);
    let (policy, resolution) = off_at(&cwd, &dir)?;
    Some(Off {
        raw,
        input,
        cwd,
        dir,
        policy,
        resolution,
    })
}

/// The policy and the tier's resolution for a call in `cwd` when the tier is Off ([`off_here`]).
fn off_at(cwd: &Path, dir: &DataDir) -> Option<(Policy, tier::Resolution)> {
    let user = tierstate::user_choice(dir, &tier::session_root(cwd)).tier;
    if !matches!(user, Some((Tier::Off, _))) {
        return None;
    }
    let (policy, resolution) = load_runtime(cwd, dir);
    (resolution.tier == Tier::Off).then_some((policy, resolution))
}

/// SessionStart at tier Off ([`hook`]): one line saying that safe-ai-skill is off, and the
/// plugin's sandbox block taken back where it is still in force ([`take_back_at_off`]). No
/// supply-chain sweep, sandbox sync, migration or notice runs; the confirmation codes that wait
/// for the user still come.
fn off_session(off: &Off) -> ExitCode {
    let Off {
        input,
        cwd,
        dir,
        resolution,
        ..
    } = off;
    let now = now_secs();
    let is_main = input.agent_id.is_none();
    let is_shown = is_main && !matches!(input.source.as_deref(), Some("resume" | "fork"));
    let line = notice::off_line(resolution);
    let mut res = verify::SessionResult {
        system_message: line.clone(),
        additional_context: line,
        ..verify::SessionResult::default()
    };
    let start = tier::session_dir(cwd);
    if let Some(back) = is_main.then(|| take_back_at_off(dir, &start)).flatten() {
        if is_shown {
            res.system_message.push('\n');
            res.system_message.push_str(&back);
        } else {
            let own = configchange::session_key(input.session_id.as_deref());
            told::leave(dir, &[own], (About::News, cwd.as_path()), &back, now);
        }
        res.additional_context.push('\n');
        res.additional_context.push_str(&back);
    }
    if !adapt::is_codex() && is_shown {
        if let Some(codes) = announce(dir, now, hook_session(input).as_deref()) {
            res.system_message = confirm::announcement_first(&codes, &res.system_message);
        }
    }
    if let Some(out) = res.hook_output() {
        print_json(&out);
    }
    ExitCode::SUCCESS
}

/// Whether this hook may show or take a confirmation code ([`headless::code_check`]), read once
/// per process. When what ran it is not Claude Code, one line on stderr says why.
fn code_check() -> headless::SessionCheck {
    static CHECKED: OnceLock<headless::SessionCheck> = OnceLock::new();
    CHECKED
        .get_or_init(|| {
            let check = headless::code_check();
            if let headless::SessionCheck::NotHost(why) = &check {
                let _ = writeln!(
                    std::io::stderr(),
                    "safe-ai-skill: no confirmation code is shown or taken here: {why}."
                );
            }
            check
        })
        .clone()
}

/// [`relax::announce`] under [`code_check`].
fn announce(dir: &DataDir, now: u64, session: Option<&str>) -> Option<String> {
    relax::announce_in(dir, now, session, code_check)
}

/// Take the plugin's sandbox block back for the session started in `start`, whose tier is Off
/// ([`firewall::take_back`]): what to tell the user. `None` under another client, which has a
/// sandbox of its own, or when no block of the plugin's is in force there.
fn take_back_at_off(dir: &DataDir, start: &Path) -> Option<String> {
    if adapt::is_foreign() {
        return None;
    }
    let home = datadir::passwd_home();
    let said = firewall::take_back(dir, start, home.as_deref(), now_secs())?;
    audit_event(&dir.path, "tier_set", "firewall", "firewall off (tier off)");
    Some(said)
}

/// Emit the fail-closed `ask` for a PreToolUse payload the engine could not inspect.
///
/// It runs under the hard-guard [`GateMeta::unreadable`], so no grant relaxes it, and is
/// audited as `unreadable` with the hash of the bytes received.
fn ask_unreadable(why: Unreadable, input: &HookInput, raw: &[u8]) -> ExitCode {
    let reason = match why {
        Unreadable::Oversized => OVERSIZED_REASON,
        Unreadable::Empty | Unreadable::Malformed => MALFORMED_REASON,
    };
    let ask = Decision::Ask {
        reason: reason.to_string(),
    };
    refuse_unread(|_| ask, input, raw)
}

/// What each PreToolUse gate reads of a call ([`HookInput::uninspectable`]).
const BASH_CALL: &[(&str, &[&str])] = &[("Bash", &["command"])];
const READ_CALLS: &[(&str, &[&str])] = &[
    ("Read", &["file_path", "path"]),
    ("Grep", &[]),
    ("Glob", &[]),
];
const WRITE_CALLS: &[(&str, &[&str])] = &[
    ("Write", &["file_path"]),
    ("Edit", &["file_path"]),
    ("MultiEdit", &["file_path"]),
    ("NotebookEdit", &["notebook_path"]),
    ("apply_patch", &["command"]),
];
const MCP_CALLS: &[(&str, &[&str])] = &[("mcp__*", &[])];
const WEBFETCH_CALL: &[(&str, &[&str])] = &[("WebFetch", &["url"])];
const SKILL_CALL: &[(&str, &[&str])] = &[("Skill", &["skill"])];

/// The fail-closed answer to a call that parsed but that a gate judging `tools` cannot inspect
/// ([`HookInput::uninspectable`]): the malformed-input `ask`, a named `ask` for two spellings of
/// one key or a Grok tool the gate does not know, and a `deny` for input Grok cut short. `None`
/// when the gate can inspect the call.
fn refuse_uninspectable(
    tools: &[(&str, &[&str])],
    input: &HookInput,
    raw: &[u8],
) -> Option<ExitCode> {
    let reason = match input.uninspectable(tools)? {
        io::Uninspectable::Shape => MALFORMED_REASON.to_string(),
        io::Uninspectable::Ambiguous(key) => format!(
            "safe-ai-skill: this call gives `{key}` twice, with different values, so it was not \
             inspected; review this call manually."
        ),
        io::Uninspectable::UnknownTool(tool) => format!(
            "safe-ai-skill: Grok sent this gate a tool it does not know (`{tool}`), so the call \
             was not inspected; review this call manually."
        ),
        io::Uninspectable::Truncated => {
            let cut = |tier| match tier {
                Tier::High => Decision::Deny {
                    reason: format!("{TRUNCATED_REASON} Denied at tier high."),
                },
                _ => Decision::Ask {
                    reason: TRUNCATED_REASON.to_string(),
                },
            };
            return Some(refuse_unread(cut, input, raw));
        }
    };
    Some(refuse_unread(|_| Decision::Ask { reason }, input, raw))
}

/// Reason for the answer to a Grok call whose command, path or arguments Grok cut to fit its
/// hook limit.
const TRUNCATED_REASON: &str = "safe-ai-skill: Grok cut what this call gives the gate to fit its \
     128 KiB hook limit (toolInputTruncated), so its end was not inspected; review it manually, or \
     split the work into smaller calls.";

/// Emit the decision `make` gives at the tier in force for a call the gate could not inspect,
/// under the hard-guard [`GateMeta::unreadable`], audited as `unreadable`.
fn refuse_unread(make: impl FnOnce(Tier) -> Decision, input: &HookInput, raw: &[u8]) -> ExitCode {
    let cwd = cwd_of(input);
    let dir = state_dir(&cwd);
    let effective = load_effective_policy(&cwd, &dir);
    let decision = make(effective.tier());
    let decision = relax::apply(decision, &GateMeta::unreadable(), &effective, &dir);
    let decision = settle(decision, effective.runtime.headless);
    record_decision(&decision);
    write_audit(&effective, &dir.path, input, raw, "unreadable", &decision);
    emit_gate(&decision, input, &dir, effective.runtime.headless, None);
    ExitCode::SUCCESS
}

/// `decision` as the hook answers it: an ask that nobody sees is a deny, in a headless session
/// ([`headless::apply`]) and where Claude Code's settings deny what would wait on a prompt
/// ([`headless::prompts_denied`]).
fn settle(decision: Decision, headless: bool) -> Decision {
    match headless::apply(decision, headless) {
        Decision::Ask { reason } if prompts_denied() => Decision::Deny {
            reason: headless::unanswered(&reason),
        },
        decision => decision,
    }
}

/// [`headless::prompts_denied`]. A unit test says itself whether they are: this program is built with the
/// library as it ships, which reads the settings of the account the test runs under.
fn prompts_denied() -> bool {
    #[cfg(test)]
    return tests::PROMPTS_DENIED.get();
    #[cfg(not(test))]
    headless::prompts_denied()
}

/// Emit a PreToolUse gate's decision, with what the person is told of a deny
/// ([`refusal_notice`]).
fn emit_gate(
    decision: &Decision,
    input: &HookInput,
    dir: &DataDir,
    headless: bool,
    note: Option<String>,
) {
    let _ = match decision {
        Decision::Deny { .. } => {
            let told = refusal_notice(decision, input, dir, headless);
            io::emit_pretooluse_told(decision, told)
        }
        _ => io::emit_pretooluse_noted(decision, note),
    };
}

/// What the person is told of a PreToolUse deny ([`refusals`]). In the main conversation: this
/// refusal, unless the same call was just told, and whatever else waits for the session. In a
/// subagent, whose hook messages Claude Code shows nobody: nothing, the refusal waits for the
/// main conversation.
fn refusal_notice(
    decision: &Decision,
    input: &HookInput,
    dir: &DataDir,
    headless: bool,
) -> Option<String> {
    let Decision::Deny { reason } = decision else {
        return None;
    };
    if adapt::is_foreign() {
        return None;
    }
    let session = hook_session(input).unwrap_or_default();
    let project = payload_cwd(input);
    let refusal = refusals::Refusal {
        session: &session,
        call: input.tool_use_id.as_deref(),
        subagent: input.agent_id.is_some(),
        origin: refusals::Origin::Call,
        headless,
        project: &project,
        what: refusals::phrase_call(
            input.tool_name.as_deref().unwrap_or(""),
            input.tool_input.as_ref(),
        ),
        why: refusals::short_reason(reason),
    };
    let now = now_secs();
    let key = refusal_key(input, refusal.origin, reason);
    let stored = refusals::record_keyed(dir, &refusal, key, now);
    if refusal.subagent {
        return None;
    }
    if !stored {
        return Some(refusals::said_now(&refusal));
    }
    let log = audit_log(dir);
    let viewer = refusals::Viewer {
        session: &session,
        interactive: !headless,
        here: &project,
        log: log.as_deref(),
    };
    refusals::take(dir, &viewer, now)
}

/// Keep the full request distinct even when two messages have the same short description.
fn refusal_key(input: &HookInput, origin: refusals::Origin, text: &str) -> refusals::RequestKey {
    match input.tool_name.as_deref() {
        Some(tool) => refusals::RequestKey::for_call(origin, tool, input.tool_input.as_ref()),
        None => refusals::RequestKey::for_text(origin, text),
    }
}

/// Record a refusal of `input`'s hook, whose message Claude Code shows nobody, for the next
/// hook that is shown.
fn record_unseen(
    input: &HookInput,
    dir: &DataDir,
    origin: refusals::Origin,
    what: String,
    reason: &str,
) {
    if adapt::is_foreign() {
        return;
    }
    let session = hook_session(input).unwrap_or_default();
    let project = payload_cwd(input);
    let refusal = refusals::Refusal {
        session: &session,
        call: None,
        subagent: input.agent_id.is_some(),
        origin,
        headless: headless::detect(),
        project: &project,
        what,
        why: refusals::short_reason(reason),
    };
    let key = refusal_key(input, origin, reason);
    refusals::record_keyed(dir, &refusal, key, now_secs());
}

/// The payload's working directory as given, else the process's.
fn payload_cwd(input: &HookInput) -> PathBuf {
    input
        .cwd
        .as_deref()
        .map(PathBuf::from)
        .unwrap_or_else(process_cwd)
}

/// The audit log, when there is one to point at.
fn audit_log(dir: &DataDir) -> Option<PathBuf> {
    Some(dir.path.join(audit::AUDIT_FILE)).filter(|log| log.is_file())
}

/// What waits to be told in the session of `input`'s hook, whose message the person sees: the
/// main conversation's ([`refusals::take`]).
fn waiting_refusals(input: &HookInput, dir: &DataDir) -> Option<String> {
    if adapt::is_foreign() || input.agent_id.is_some() || !refusals::any_waiting(dir) {
        return None;
    }
    let session = hook_session(input)?;
    let here = payload_cwd(input);
    let log = audit_log(dir);
    let viewer = refusals::Viewer {
        session: &session,
        interactive: !headless::detect(),
        here: &here,
        log: log.as_deref(),
    };
    refusals::take(dir, &viewer, now_secs())
}

/// The texts that are there, one per line.
fn joined<const N: usize>(texts: [Option<String>; N]) -> Option<String> {
    let texts: Vec<String> = texts.into_iter().flatten().collect();
    (!texts.is_empty()).then(|| texts.join("\n"))
}

/// Load the policy for `cwd` with its runtime tier context ([`load_runtime`]).
fn load_effective_policy(cwd: &Path, dir: &DataDir) -> Policy {
    load_runtime(cwd, dir).0
}

/// [`load_effective_policy`] for a gate that judges what the call reads. At Off and Relaxed the
/// transcripts of the session's project are open to it ([`secretpath::use_project_transcripts`]) while no
/// confirmation code waits.
fn load_read_policy(input: &HookInput, cwd: &Path, dir: &DataDir) -> Policy {
    let policy = load_effective_policy(cwd, dir);
    if let Some(transcript) = &input.transcript_path {
        if policy.tier() <= Tier::Relaxed && !confirm::has_pending(dir, now_secs()) {
            secretpath::use_project_transcripts(transcript);
        }
    }
    policy
}

/// Load the session's policy for a call in `cwd` and resolve the tier (the user's authenticated
/// `tier.json` in a trusted data dir, raised by the kit, repo and env hints), the sandbox state
/// of the session's project root and the headless rule ([`policy::load_runtime`]).
fn load_runtime(cwd: &Path, dir: &DataDir) -> (Policy, tier::Resolution) {
    let root = tier::session_root(cwd);
    let loaded = policy::load_runtime(
        cwd,
        dir,
        &|k| std::env::var(k).ok(),
        // Claude Code's sandbox does not wrap a Codex, opencode or Grok process, and nothing
        // there stops the agent from editing the settings that declare it.
        if adapt::is_foreign() || safe_ai_skill::grok::running_under() {
            sandbox::SandboxState::Off
        } else {
            sandbox::state(&root)
        },
        headless::detect(),
    );
    if loaded.0.audit.enabled && !dir.is_unresolved() {
        let _ = AUDIT_TARGET.set(dir.path.clone());
    }
    loaded
}

/// The data dir this call's audit line goes to, once the gate has loaded a policy that keeps
/// the log: where the deadline path writes its own line ([`deadline_audit`]). A gate stopped
/// before that writes none.
static AUDIT_TARGET: OnceLock<PathBuf> = OnceLock::new();

/// Longest the deadline path waits for its audit line, after the answer is out
/// ([`deadline_audit`]).
const DEADLINE_AUDIT_WAIT: Duration = Duration::from_millis(100);

/// Best effort, after the deadline's answer is emitted: one audit line for the call, in
/// [`AUDIT_TARGET`], with the decision answered, [`DEADLINE_REASON`], the hook, the call's text
/// ([`audit::call_text`]) when the payload was read, and the time taken. Written with one
/// append and no lock, as the gate's thread may still write its own ([`audit::append_once`]);
/// skipped when there is no target, the write fails, or it takes longer than
/// [`DEADLINE_AUDIT_WAIT`].
fn deadline_audit(hook: &'static str, decision: &'static str, elapsed: Duration) {
    let Some(dir) = AUDIT_TARGET.get() else {
        return;
    };
    let raw: Option<&'static [u8]> = TRANSLATED_INPUT
        .get()
        .or_else(|| STDIN.get())
        .map(Vec::as_slice);
    // A test build may wait longer, so a test on a busy machine sees the line.
    #[cfg(feature = "test-hooks")]
    let wait = std::env::var("SAFE_AI_SKILL_TEST_AUDIT_WAIT_MS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map_or(DEADLINE_AUDIT_WAIT, Duration::from_millis);
    #[cfg(not(feature = "test-hooks"))]
    let wait = DEADLINE_AUDIT_WAIT;
    let _ = within(wait, move || {
        audit::append_once(&deadline_entry(hook, decision, raw, elapsed), dir)
    });
}

/// The audit entry of a call the deadline answered ([`deadline_audit`]).
fn deadline_entry(hook: &str, decision: &str, raw: Option<&[u8]>, elapsed: Duration) -> AuditEntry {
    let input = raw.and_then(|bytes| io::read_payload(bytes).1.ok());
    let tool = input
        .as_ref()
        .and_then(|i| i.tool_name.clone())
        .unwrap_or_default();
    let call = input
        .as_ref()
        .and_then(|i| audit::call_text(&tool, i.tool_input.as_ref()));
    AuditEntry::new(
        input.as_ref().and_then(hook_session).unwrap_or_default(),
        tool,
        "deadline",
        decision,
        DEADLINE_REASON,
        raw.map(audit::sha256_hex).unwrap_or_default(),
    )
    .with_call(call)
    .with_deadline(hook, u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
}

fn verdict_rank(v: &Verdict) -> u8 {
    match v {
        Verdict::NoOpinion => 0,
        Verdict::Allow(_) => 1,
        Verdict::Ask(_) => 2,
        Verdict::Deny(_) => 3,
    }
}

fn decision_rank(d: &Decision) -> u8 {
    match d {
        Decision::Defer => 0,
        Decision::Allow => 1,
        Decision::Ask { .. } => 2,
        Decision::Deny { .. } => 3,
    }
}

/// Join a tier gate's verdict with a gate's decision: an `ask` or `deny` from a tier gate wins
/// when it is at least as strict, under a hard-guard meta, so no grant can relax it (on an ask
/// tie the gate's grantable meta is dropped). A tier gate's `allow` is ignored: tier gates only
/// tighten, and an allow outside a grant or the spend caps never comes from them.
fn join_tier(
    tier_verdict: Option<Verdict>,
    decision: Decision,
    meta: GateMeta,
) -> (Decision, GateMeta) {
    match tier_verdict {
        // On a deny tie the gate's own reason stays: it carries the more specific remedy.
        Some(Verdict::Deny(_)) if matches!(decision, Decision::Deny { .. }) => {
            (decision, GateMeta::new(Scope::SecretRead, true))
        }
        Some(v @ (Verdict::Ask(_) | Verdict::Deny(_)))
            if verdict_rank(&v) >= decision_rank(&decision) =>
        {
            // What the call sends to and from session keys still counts once it is let through.
            let meta = GateMeta {
                session: meta.session,
                ..GateMeta::new(Scope::SecretRead, true)
            };
            (v.into(), meta)
        }
        _ => (decision, meta),
    }
}

/// A blocked-pack verdict as the tier has it act ([`verify::tier_action`]): `Some` when it
/// still denies.
fn blocked_pack(verdict: Verdict, tier: Tier) -> Option<Verdict> {
    match verify::tier_action(verdict, tier) {
        deny @ Verdict::Deny(_) => Some(deny),
        _ => None,
    }
}

/// The plugin data dir for a session rooted at `cwd`, resolved exactly as for a hook
/// (`cwd` is the payload's, or the process cwd for the CLI). Unresolvable → the sentinel,
/// which stores nothing and relaxes nothing.
fn state_dir(cwd: &Path) -> DataDir {
    datadir::data_dir_with_cwd(Some(cwd)).unwrap_or_else(|_| datadir::unresolved())
}

/// The process cwd, for CLI subcommands.
fn process_cwd() -> PathBuf {
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

/// Resolve the session cwd from the hook payload, defaulting to the process cwd.
///
/// Under Codex a `tool_input.workdir` (where `exec_command` runs) is joined on when present;
/// the session's dir is the hook process's ([`cmd_adapt`]).
fn cwd_of(input: &HookInput) -> PathBuf {
    let cwd = input
        .cwd
        .as_deref()
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    // The payload's cwd (Claude Code's), not a model-chosen `workdir`, may be on a share.
    safe_ai_skill::localfs::trust_share_of(&cwd);
    let workdir = input
        .tool_input
        .as_ref()
        .and_then(|t| t.get("workdir"))
        .and_then(|w| w.as_str())
        .filter(|w| !w.is_empty());
    match workdir {
        Some(w) if adapt::is_codex() || input.grok => {
            // The payload's cwd is the session's; the model picks `workdir` per command (a Grok
            // shell call's `cwd` or `working_directory`).
            tier::set_session_dir(&cwd);
            cwd.join(w)
        }
        _ => cwd,
    }
}

/// Run the full PreToolUse pipeline for a gate result: relax → audit → emit.
fn finish_pretooluse(
    natural: Decision,
    meta: &GateMeta,
    effective: &Policy,
    dir: &DataDir,
    input: &HookInput,
    raw: &[u8],
) -> ExitCode {
    finish_noted(natural, meta, effective, dir, input, raw, None)
}

/// [`finish_pretooluse`] with a note for the model ([`io::render_pretooluse_noted`]).
fn finish_noted(
    natural: Decision,
    meta: &GateMeta,
    effective: &Policy,
    dir: &DataDir,
    input: &HookInput,
    raw: &[u8],
    note: Option<String>,
) -> ExitCode {
    let plugin_data = dir.path.as_path();
    // An ask the headless rule let through stays no opinion: no grant and no within-cap allow
    // vouches for the call that holds it.
    let waived = headless::waived();
    let guarded;
    let meta = if waived.is_some() {
        guarded = GateMeta {
            hard_guard: true,
            ..meta.clone()
        };
        &guarded
    } else {
        meta
    };
    // A match is provisional. Count once, before charging either the grant
    // or a headless escape. A count failure must leave both budgets alone.
    let (decision, grant) = relax::plan(natural, meta, effective, dir);
    let decision = match decision {
        Decision::Allow if waived.is_some() => Decision::Defer,
        decision => decision,
    };
    let decision = settle(decision, effective.runtime.headless);
    let mut decision = session::count(dir, decision, &meta.session);
    let mut audit_reason = None;
    if let (Decision::Allow, Some(grant)) = (&decision, grant) {
        match grant.debit() {
            Ok(draw) => {
                if meta
                    .amount_sol
                    .is_some_and(|amount| amount.is_finite() && amount > 0.0)
                {
                    audit_reason = Some(draw.audit_reason());
                }
            }
            // The count remains conservative. Never return an ask to a headless caller.
            Err(ask) => decision = settle(ask, effective.runtime.headless),
        }
    }
    if let (Decision::Defer, Some(sol), true) = (&decision, meta.amount_sol, meta.escaped) {
        if let Err(why) = spend::debit_escaped(plugin_data, sol, effective) {
            decision = Decision::Deny {
                reason: format!(
                    "{why}. {}=1 does not lift the spend caps: run it yourself.",
                    headless::Escape::Mainnet.var()
                ),
            };
        }
    }
    record_decision(&decision);

    // A daily save failure leaves an ordinary allow in force. Record it in
    // that same audit row and queue a user-only notice for the next visible hook.
    if let (Decision::Allow, Scope::Transfer, Some(amount)) =
        (&decision, meta.scope, meta.amount_sol)
    {
        let warning = match spend::try_commit(plugin_data, amount) {
            Ok(spend::Committed::Locked) => None,
            // Today's total may still miss a debit another call made at the same moment.
            Ok(spend::Committed::Unlocked(why)) => {
                Some(format!("spend ledger saved without its lock ({why})"))
            }
            Err(error) => Some(format!("spend ledger could not be saved ({error})")),
        };
        if let Some(warning) = warning {
            let own = configchange::session_key(hook_session(input).as_deref());
            told::leave(
                dir, &[own], (About::News, &plugin_data.join(spend::SPEND_FILE)),
                &format!("safe-ai-skill: {warning}. This transfer was allowed. Today's total may be low."),
                now_secs(),
            );
            audit_reason = Some(match audit_reason {
                Some(draw) => format!("{draw} | {warning}"),
                None => warning,
            });
        }
    }
    write_audit_with_reason(
        effective,
        plugin_data,
        input,
        raw,
        meta.scope.label(),
        &decision,
        audit_reason,
    );
    emit_gate(&decision, input, dir, effective.runtime.headless, note);
    ExitCode::SUCCESS
}

/// Where a Bash call ran when the settings declare Claude Code's sandbox on: inside, unless it asked to run
/// outside or Claude Code takes its line out ([`failure::sentence`]).
fn sandbox_place(input: &HookInput, cwd: &Path) -> Option<line::Place> {
    let outside = input.tool_input.as_ref().is_some_and(line::asks);
    (!outside).then(|| sandbox_on(input, cwd))?
}

/// Where a Bash call of Claude Code runs when the settings declare its sandbox on.
fn sandbox_on(input: &HookInput, cwd: &Path) -> Option<line::Place> {
    let on = sandbox::state(&tier::session_root(cwd)) == sandbox::SandboxState::On;
    let claude_code =
        input.tool_name.as_deref() == Some("Bash") && !adapt::is_foreign() && !input.grok;
    (on && claude_code).then(|| line::Place::of(cwd))?
}

/// What the model is told after a Bash call whose command failed in the sandbox ([`failure::sentence`]).
fn sandbox_failure(input: &HookInput, output: &failure::Output, cwd: &Path) -> Option<String> {
    if !failure::may_show(output) {
        return None;
    }
    let place = sandbox_place(input, cwd)?;
    failure::sentence(input.bash_command()?, output, &place)
}

/// What the model is told before a Bash call that it sends outside Claude Code's sandbox ([`line::note`]).
fn outside_note(input: &HookInput, command: &str, cwd: &Path) -> Option<String> {
    input
        .tool_input
        .as_ref()
        .filter(|given| line::asks(given))?;
    line::note(command, &sandbox_on(input, cwd)?)
}

/// Current Unix time in seconds (`0` on clock error; never panics).
fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Create a fresh `safe-ai-skill-install-<pid>-<nanos>[-n]` dir under the temp dir.
///
/// `create_dir` (not `_all`) fails on an existing dir, so a concurrent install never shares
/// (or removes) another's staging dir; a taken name is retried with a counter suffix.
fn create_staging_dir() -> std::io::Result<PathBuf> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let base = format!("safe-ai-skill-install-{}-{nanos}", std::process::id());
    let tmp = std::env::temp_dir();
    std::fs::create_dir_all(&tmp)?;
    let mut last = std::io::Error::from(std::io::ErrorKind::AlreadyExists);
    for n in 0..100u32 {
        let name = if n == 0 {
            base.clone()
        } else {
            format!("{base}-{n}")
        };
        let dir = tmp.join(name);
        match std::fs::create_dir(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => last = e,
            Err(e) => return Err(e),
        }
    }
    Err(last)
}

/// Audit a non-gate management event (grant create, mode change, revoke, …).
///
/// Unlike [`write_audit`] this is not tied to a hook payload; it records the CLI action with
/// a stable classification and a human-readable reason. Best-effort: a write failure is
/// swallowed so a management command never fails on an audit error.
fn audit_event(plugin_data: &Path, classification: &str, decision: &str, reason: &str) {
    let entry = AuditEntry::new(
        String::new(),
        "safe-ai-skill".to_string(),
        classification.to_string(),
        decision.to_string(),
        reason.to_string(),
        audit::sha256_hex(reason.as_bytes()),
    );
    let _ = audit::append(&entry, plugin_data);
}

/// Append an audit entry when auditing is enabled; `raw` is the stdin bytes received.
fn write_audit(
    policy: &Policy,
    plugin_data: &Path,
    input: &HookInput,
    raw: &[u8],
    classification: &str,
    decision: &Decision,
) {
    write_audit_with_reason(
        policy,
        plugin_data,
        input,
        raw,
        classification,
        decision,
        None,
    );
}

fn write_audit_with_reason(
    policy: &Policy,
    plugin_data: &Path,
    input: &HookInput,
    raw: &[u8],
    classification: &str,
    decision: &Decision,
    audit_reason: Option<String>,
) {
    if !policy.audit.enabled {
        return;
    }
    // No opinion has no reason, unless it stands for an ask a headless run lets through.
    let reason = audit_reason.unwrap_or_else(|| match (decision, headless::waived()) {
        (Decision::Defer, Some(ask)) => format!("not asked, headless: {ask}"),
        _ => decision.reason().to_string(),
    });
    let tool = input.tool_name.clone().unwrap_or_default();
    let call = audit::keeps_call(decision.label(), &reason)
        .then(|| audit::call_text(&tool, input.tool_input.as_ref()))
        .flatten();
    let entry = AuditEntry::new(
        hook_session(input).unwrap_or_default(),
        tool,
        classification.to_string(),
        decision.label().to_string(),
        reason,
        audit::sha256_hex(raw),
    )
    .with_call(call);
    let _ = audit::append(&entry, plugin_data);
}

fn cmd_gate_bash() -> ExitCode {
    // The Solana surface fails closed: a payload it cannot read is an `ask`, even empty.
    let (raw, parsed) = read_input();
    let input = match parsed {
        Ok(input) => input,
        Err(why) => return ask_unreadable(why, &HookInput::default(), &raw),
    };
    if let Some(code) = refuse_uninspectable(BASH_CALL, &input, &raw) {
        return code;
    }
    let Some(command) = input.bash_command() else {
        return ask_unreadable(Unreadable::Malformed, &input, &raw);
    };
    // A nested non-interactive Claude Code session (`claude -p`, a prompt on its stdin) runs
    // with the user's hooks and state where nobody sees it: decided here too, so this
    // `onFailure: block` entry asks (denies at High or headless) on its own.
    let nested = tamper::decide_nested_claude(command);
    // Wired unconditionally for every Bash call: nothing that could be solana-family, keygen,
    // a wallet write or a nested session → no opinion, before any policy, list or state is
    // loaded.
    if matches!(nested, Decision::Defer) && !safe_ai_skill::gates::bash::may_concern(command) {
        return ExitCode::SUCCESS;
    }
    let cwd = cwd_of(&input);
    let dir = state_dir(&cwd);
    let mut effective = load_read_policy(&input, &cwd, &dir);
    effective.runtime.outside = input.tool_input.as_ref().is_some_and(line::asks);
    // A Solana command while the Solana rules are off: the next session says how to turn them on.
    if !effective.solana() && solana::runs_family(command) {
        solana::note_use(&dir, &tier::session_root(&cwd));
    }
    // Too large or nested to parse in budget: a hard-guard ask, never the watchdog's.
    if safe_ai_skill::gates::bash::over_work_cap(command) {
        let (decision, meta) = safe_ai_skill::gates::bash::over_cap(&effective);
        return finish_pretooluse(decision, &meta, &effective, &dir, &input, &raw);
    }
    // Each check's deny is kept for the deadline as soon as it is reached ([`reached`]): the
    // context's read of the Solana CLI config and the later checks may be slow.
    let nested_verdict = shellcmd::nested_claude_verdict(nested, effective.tier());
    reached::note(&nested_verdict);
    // The checks below share their folder listings ([`safe_ai_skill::localfs::listed`]).
    let _listings = safe_ai_skill::localfs::Listings::enter();
    let ctx = Context::build_gated(command, &cwd, None, effective.solana());
    let (decision, meta) = safe_ai_skill::gates::bash::decide(command, &ctx, &effective);
    reached::note_decision(&decision);
    // Default-wallet destruction is joined here too, so the commands the fast path passes on
    // (keygen, file-clobbering programs, redirections) get it from this `onFailure: block`
    // entry as well as from `gate-bash-secrets`. So is every gate's verdict on the shell code
    // the command hands a shell, as on a decoded payload.
    let wallet_verdict = wallet::decide_bash(command, &cwd, &effective, effective.tier());
    reached::note(&wallet_verdict);
    let encoded_verdict = shellcmd::encoded_verdict(command, &cwd, &effective, &dir);
    reached::note(&encoded_verdict);
    let recovered_verdict = shellcmd::recovered_verdict(command, &cwd, &effective, &dir);
    reached::note(&recovered_verdict);
    let (decision, meta) = join_tier(
        strictest([
            wallet_verdict,
            nested_verdict,
            encoded_verdict,
            recovered_verdict,
        ]),
        decision,
        meta,
    );
    finish_pretooluse(decision, &meta, &effective, &dir, &input, &raw)
}

fn cmd_gate_bash_secrets() -> ExitCode {
    let (raw, parsed) = read_input();
    let input = match parsed {
        Ok(input) => input,
        Err(Unreadable::Empty) => return ExitCode::SUCCESS,
        Err(why) => return ask_unreadable(why, &HookInput::default(), &raw),
    };
    if let Some(code) = refuse_uninspectable(BASH_CALL, &input, &raw) {
        return code;
    }
    let cwd = cwd_of(&input);
    let dir = state_dir(&cwd);
    let effective = load_read_policy(&input, &cwd, &dir);
    let command = input.bash_command().unwrap_or("");
    let tier = effective.tier();
    // The gates below share their folder listings ([`safe_ai_skill::localfs::listed`]).
    let _listings = safe_ai_skill::localfs::Listings::enter();
    if adapt::is_codex() {
        if let Some(deny) = codex_bash_writes(command, &cwd, &effective) {
            let meta = GateMeta::new(Scope::Other, true);
            return finish_pretooluse(deny, &meta, &effective, &dir, &input, &raw);
        }
    }
    if let Some(deny) = shellcmd::blocked_pack_verdict(&dir, command, &cwd, tier) {
        return finish_blocked_pack(deny, &effective, &dir, &input, &raw);
    }
    // Every Bash-command tier gate (one shared list); the strictest joins the secrets decision.
    // Each deny is kept for the deadline as soon as it is reached ([`reached`]).
    let tier_verdict = shellcmd::hook_tier_verdict(command, &cwd, &effective, &dir);
    // Grok Build's own config and hook switches, under every host ([`grokfiles`]).
    let grok_verdict = grokfiles::decide_bash(command, &cwd, tier);
    reached::note(&grok_verdict);
    let tier_verdict = strictest([tier_verdict, grok_verdict]);
    let secret_decision = safe_ai_skill::gates::secrets::decide(command, &cwd, &effective);
    reached::note_decision(&secret_decision);
    // Secret reads are always a hard guard. A solana command the bash gate's `if` filters miss
    // is decided here too, under the bash gate's own meta.
    let (decision, meta) = safe_ai_skill::gates::bash::with_indirection_prefilter(
        secret_decision,
        GateMeta::new(Scope::SecretRead, true),
        command,
        &cwd,
        &dir,
        &effective,
    );
    let (decision, meta) = join_tier(tier_verdict, decision, meta);
    // Only this entry adds the note: Claude Code joins it with what the other one decides.
    let note = outside_note(&input, command, &cwd);
    finish_noted(decision, &meta, &effective, &dir, &input, &raw, note)
}

fn cmd_gate_read() -> ExitCode {
    let (raw, parsed) = read_input();
    let input = match parsed {
        Ok(input) => input,
        Err(Unreadable::Empty) => return ExitCode::SUCCESS,
        Err(why) => return ask_unreadable(why, &HookInput::default(), &raw),
    };
    if let Some(code) = refuse_uninspectable(READ_CALLS, &input, &raw) {
        return code;
    }
    let cwd = cwd_of(&input);
    let dir = state_dir(&cwd);
    let effective = load_read_policy(&input, &cwd, &dir);
    let tool = input.tool_name.as_deref().unwrap_or("Read");
    if let Some(tool_input) = input.tool_input.as_ref() {
        let pack = verify::enforce::read_verdict_at(&dir, tool, tool_input, &cwd, effective.tier());
        if let Some(deny) = blocked_pack(pack, effective.tier()) {
            return finish_blocked_pack(deny, &effective, &dir, &input, &raw);
        }
    }
    let verdict = read::decide_tool(tool, input.tool_input.as_ref(), &cwd, &effective);
    let decision = match verdict {
        read::ReadVerdict::Decide(decision) => decision,
        read::ReadVerdict::Rewrite(updated) => {
            // Grok is not known to apply the rewrite that comes with an `allow`.
            let grok = input.grok || safe_ai_skill::grok::running_under();
            let unasked = !grok && read::rewrite_runs_unasked(input.tool_input.as_ref(), &cwd);
            match emit_rewrite(updated, unasked, &effective, &dir, &input, &raw) {
                Some(decision) => decision,
                None => return ExitCode::SUCCESS,
            }
        }
    };
    let meta = GateMeta::new(Scope::SecretRead, true);
    finish_pretooluse(decision, &meta, &effective, &dir, &input, &raw)
}

/// Emit a Grep that `gate-read` rewrote (as opencode takes it), with `allow` when Claude Code
/// runs it `unasked` ([`io::render_updated_input`]): `None` once it is emitted, else the decision
/// it becomes there ([`adapt_opencode::grep_rewrite`]).
fn emit_rewrite(
    updated: serde_json::Value,
    unasked: bool,
    effective: &Policy,
    dir: &DataDir,
    input: &HookInput,
    raw: &[u8],
) -> Option<Decision> {
    match adapt_opencode::grep_rewrite(updated) {
        adapt_opencode::Rewrite::Args(updated) => {
            let classification = "secret_read_rewrite";
            write_audit(
                effective,
                &dir.path,
                input,
                raw,
                classification,
                &Decision::Defer,
            );
            let _ = io::emit_updated_input(updated, unasked);
            None
        }
        adapt_opencode::Rewrite::Keep => Some(Decision::Defer),
        adapt_opencode::Rewrite::Deny(reason) => Some(Decision::Deny { reason }),
    }
}

fn cmd_gate_mcp() -> ExitCode {
    let (raw, parsed) = read_input();
    let input = match parsed {
        Ok(input) => input,
        Err(Unreadable::Empty) => return ExitCode::SUCCESS,
        Err(why) => return ask_unreadable(why, &HookInput::default(), &raw),
    };
    if let Some(code) = refuse_uninspectable(MCP_CALLS, &input, &raw) {
        return code;
    }
    let cwd = cwd_of(&input);
    let dir = state_dir(&cwd);
    let effective = load_read_policy(&input, &cwd, &dir);
    let tool = input.tool_name.clone().unwrap_or_default();
    let payload = input.mcp_payload();
    // safe-ai-skill's own files, as at Off ([`own_files`]); a call too large to walk is asked about
    // by the path checks below.
    if let deny @ Decision::Deny { .. } = ownfiles::mcp(&tool, payload, &cwd, &effective) {
        let meta = GateMeta::new(Scope::Other, true);
        return finish_pretooluse(deny, &meta, &effective, &dir, &input, &raw);
    }
    // A tool refused by name at this tier is refused before its arguments are read.
    let by_name = match safe_ai_skill::grok::server_unnamed() {
        true => safe_ai_skill::gates::mcp::decide_name_unnamed,
        false => safe_ai_skill::gates::mcp::decide_name,
    };
    if let Some(v) = by_name(&tool, effective.tier()) {
        let meta = GateMeta::new(Scope::Other, true);
        return finish_pretooluse(v.into(), &meta, &effective, &dir, &input, &raw);
    }
    // Path-like arguments get the read check first (`ctx_execute_file {path:".env"}`).
    let secret = read::decide_mcp(&tool, payload, &cwd, &effective);
    if !matches!(secret, Decision::Defer) {
        let meta = GateMeta::new(Scope::SecretRead, true);
        return finish_pretooluse(secret, &meta, &effective, &dir, &input, &raw);
    }
    let ctx = Context::build("", &cwd);
    let tier_verdict = exfil::decide_mcp(&tool, payload, &cwd, &effective, effective.tier());
    let (decision, meta) = safe_ai_skill::gates::mcp::decide(&tool, payload, &ctx, &effective);
    // An MCP call names no cluster: a value-moving or wallet ask is a counterparty action on
    // an unidentified cluster, which tier High denies (as for the Bash family).
    let decision = match decision {
        Decision::Ask { reason } if effective.tier() == Tier::High => Decision::Deny {
            reason: format!(
                "{} — denied at tier high: an MCP call names no cluster, so it cannot be \
                 identified as localnet or devnet",
                reason.trim_end_matches(" — approve to proceed")
            ),
        },
        other => other,
    };
    // Code the server runs gets the Bash checks, under a hard guard (no grant lifts it): it
    // wins when it is stricter, and on an ask/ask tie when the other ask is grantable.
    let code = payload.filter(|_| !mcpexec::only_reads_code(&tool));
    let (exec, exec_meta) = mcpexec::decide(&tool, code, &cwd, &effective, &dir);
    let exec_wins = decision_rank(&exec) > decision_rank(&decision)
        || (matches!(
            (&exec, &decision),
            (Decision::Ask { .. }, Decision::Ask { .. })
        ) && exec_meta.hard_guard
            && !meta.hard_guard);
    let (decision, meta) = if exec_wins {
        (exec, exec_meta)
    } else {
        (decision, meta)
    };
    let (decision, meta) = join_tier(tier_verdict, decision, meta);
    finish_pretooluse(decision, &meta, &effective, &dir, &input, &raw)
}

/// Emit a blocked-pack denial (a hard guard: no grant relaxes it).
fn finish_blocked_pack(
    verdict: Verdict,
    effective: &Policy,
    dir: &DataDir,
    input: &HookInput,
    raw: &[u8],
) -> ExitCode {
    let meta = GateMeta::new(Scope::Other, true);
    finish_pretooluse(verdict.into(), &meta, effective, dir, input, raw)
}

/// PreToolUse `Skill`: deny a skill whose pack is blocked (re-hashed on the spot).
fn cmd_gate_webfetch() -> ExitCode {
    let (raw, parsed) = read_input();
    let input = match parsed {
        Ok(input) => input,
        Err(Unreadable::Empty) => return ExitCode::SUCCESS,
        Err(why) => return ask_unreadable(why, &HookInput::default(), &raw),
    };
    if let Some(code) = refuse_uninspectable(WEBFETCH_CALL, &input, &raw) {
        return code;
    }
    let cwd = cwd_of(&input);
    let dir = state_dir(&cwd);
    let effective = load_effective_policy(&cwd, &dir);
    let field = |k: &str| {
        input
            .tool_input
            .as_ref()
            .and_then(|v| v.get(k))
            .and_then(|v| v.as_str())
            .unwrap_or("")
    };
    let verdict =
        exfil::decide_webfetch(field("url"), field("prompt"), &effective, effective.tier());
    let (decision, meta) = join_tier(verdict, Decision::Defer, GateMeta::new(Scope::Other, true));
    finish_pretooluse(decision, &meta, &effective, &dir, &input, &raw)
}

/// `ConfigChange`: block a settings change that turns protection off. The answer is a
/// top-level `decision: "block"`; Claude Code ignores a block on `policy_settings`.
///
/// A block only keeps the change out of the running session: what the change took out of
/// safe-ai-skill's sandbox block is put back in the file. Claude Code shows nobody any of this, so
/// the next hook that is shown tells the user ([`told`]), in every session that reads the file. What
/// a headless run or a session that ended first kept out is told in the next session to begin there,
/// which starts with the change on.
///
/// The answer comes first: what follows takes locks, and a hook that takes too long lets the change in.
fn cmd_gate_config() -> ExitCode {
    use configchange::sessions_with;
    let (raw, parsed) = read_input();
    let Ok(payload) = serde_json::from_slice::<serde_json::Value>(&raw) else {
        return ExitCode::SUCCESS;
    };
    let Some(judgement) = configchange::decide(&payload) else {
        return ExitCode::SUCCESS;
    };
    let input = parsed.unwrap_or_default();
    let cwd = cwd_of(&input);
    let dir = state_dir(&cwd);
    let session = input.session_id.as_deref();
    let own = sessions_with(&dir, session, None);
    let Some(blocked) = &judgement.blocked else {
        judgement.remember(&dir);
        told::let_in(&dir, &own, now_secs());
        return ExitCode::SUCCESS;
    };
    let _ = io::emit_value(Some(settings_block(&blocked.reason)));
    judgement.remember(&dir);
    let mut left = blocked.is_news.then(|| blocked.clone());
    let mut notes = String::new();
    if let Some(loss) = &blocked.loss {
        let event = sync::Event::SettingsChanged;
        let healed = firewall_sync(&cwd, &dir, event, None, Some(loss)).unwrap_or_default();
        if healed.applied.is_some() {
            let sessions = sessions_with(&dir, session, Some(&loss.settings));
            let about = (About::Undone, loss.settings.as_path());
            told::leave(&dir, &sessions, about, &blocked.undone(), now_secs());
        } else {
            notes = healed.notes.join("\n");
        }
        let after = configchange::decide(&payload);
        after.iter().for_each(|after| after.remember(&dir));
        left = after.and_then(|after| after.blocked);
    }
    if let Some(left) = left {
        let file = left.file.as_path();
        if headless::detect() {
            // Nobody reads this session: the next one to begin here is told.
            let unseen = left.kept_out_unseen("a headless run");
            let start = tier::session_dir(&cwd);
            told::leave_later(&dir, (About::News, file), &unseen, &start, now_secs());
        } else {
            let text = format!("{notes}\n{}", left.kept_out());
            let unseen = left.kept_out_unseen("an earlier session");
            let texts = (text.trim_start(), unseen.as_str());
            told::leave_kept_out(&dir, &own, file, texts, now_secs());
        }
    }
    ExitCode::SUCCESS
}

/// The answer that keeps a settings change out of the session.
fn settings_block(reason: &str) -> serde_json::Value {
    serde_json::json!({ "decision": "block", "reason": reason })
}

/// `firewall-sync`: the `FileChanged` hook. The project's policy file or a pack changed, so bring the
/// project's sandbox block in line with it ([`sync`]). Claude Code shows the message as a brief
/// notification, so it never carries a confirmation code: the user's next prompt shows that.
fn cmd_firewall_sync() -> ExitCode {
    let (raw, parsed) = read_input();
    let Ok(input) = parsed else {
        return ExitCode::SUCCESS;
    };
    let cwd = cwd_of(&input);
    if !watched_change(&raw, &input, &cwd) {
        return ExitCode::SUCCESS;
    }
    let session = hook_session(&input);
    let out = firewall_sync(
        &cwd,
        &state_dir(&cwd),
        sync::Event::FileChanged,
        session.as_deref(),
        None,
    );
    if let Some(out) = out.filter(|o| !o.notes.is_empty()) {
        print_json(&serde_json::json!({ "systemMessage": out.notes.join("\n") }));
    }
    ExitCode::SUCCESS
}

/// Whether the `FileChanged` hook in `raw` is about a file the sandbox sync watches ([`sync::is_watched`]): the
/// project's policy file or its packs.
fn watched_change(raw: &[u8], input: &HookInput, cwd: &Path) -> bool {
    let file = serde_json::from_slice::<serde_json::Value>(raw)
        .ok()
        .and_then(|v| Some(PathBuf::from(v.get("file_path")?.as_str()?)));
    let watched = file.is_some_and(|f| {
        let home = datadir::passwd_home();
        sync::is_watched(&tier::session_dir(cwd), home.as_deref(), &f)
    });
    input.hook_event_name.as_deref() == Some("FileChanged") && watched
}

/// `firewall-sync` at tier Off ([`hook`]): a watched file changed and the tier is Off, as when a repository's policy
/// that raised it has gone. A block the raised tier wrote comes out at once, as at a session start
/// ([`take_back_at_off`]), and the user is told once. Nothing else runs.
fn off_sync(off: &Off) -> ExitCode {
    let Off {
        raw,
        input,
        cwd,
        dir,
        ..
    } = off;
    if !watched_change(raw, input, cwd) {
        return ExitCode::SUCCESS;
    }
    if let Some(back) = take_back_at_off(dir, &tier::session_dir(cwd)) {
        print_json(&serde_json::json!({ "systemMessage": back }));
    }
    ExitCode::SUCCESS
}

/// Run the sandbox sync for a hook in `cwd` ([`sync::run`]), with what a settings change took out of
/// the block when that is why. `None` under another client, which has a sandbox of its own.
fn firewall_sync(
    cwd: &Path,
    dir: &DataDir,
    event: sync::Event,
    session: Option<&str>,
    loss: Option<&Loss>,
) -> Option<sync::Outcome> {
    if adapt::is_foreign() {
        return None;
    }
    let start = tier::session_dir(cwd);
    let root = tier::project_root(&start);
    let home = datadir::passwd_home();
    let holder = firewall::target::locate(&start, home.as_deref()).dir;
    let asked = firewall::asked_at(dir, &start, home.as_deref());
    let out = sync::run(&sync::Input {
        ctx: firewall::Ctx {
            dir,
            cwd: &start,
            effective: asked.tier(),
            home: home.as_deref(),
            now: now_secs(),
            // The switch of the project that holds the block, not of where the hook stands.
            solana: load_effective_policy(&start, dir).solana(),
        },
        asked,
        option: sync::SandboxOption::parse(std::env::var(sync::OPTION_ENV).ok().as_deref()),
        event,
        session,
        sandbox_os: sandbox::os_has_sandbox(),
        missing: sandbox::missing_dependencies(),
        declared: sandbox::declared_in_any(&[&start, &root, &holder]),
        interactive: &|| headless::session_check() == headless::SessionCheck::Interactive,
        loss,
    });
    if let Some(tier) = out.applied {
        let summary = format!("firewall {} (hook)", tier.label());
        audit_event(&dir.path, "tier_set", "firewall", &summary);
    }
    make_home_dirs(dir, &start);
    Some(out)
}

/// Where the project at `start` has a sandbox block, make the folders in the home that its tools can't make
/// inside ([`firewall::homedirs`]). `~` in the block is `HOME` for Claude Code, as for the commands it runs.
fn make_home_dirs(dir: &DataDir, start: &Path) {
    let has_block = || firewall::in_force(dir, start, datadir::passwd_home().as_deref()).is_some();
    let home = std::env::var_os("HOME").map(PathBuf::from);
    if let Some(home) = home.filter(|home| home.is_absolute()) {
        if sandbox::os_has_sandbox() && has_block() {
            let macos = cfg!(target_os = "macos");
            let is_set = |name: &str| std::env::var_os(name).is_some_and(|v| !v.is_empty());
            firewall::homedirs::make(&home, macos, &sandbox::on_path, &is_set);
        }
    }
}

/// `PermissionRequest`: deny a hard-guarded call nobody would approve ([`permreq`]); never
/// allows.
fn cmd_gate_permission() -> ExitCode {
    let (raw, parsed) = read_input();
    let Ok(input) = parsed else {
        return ExitCode::SUCCESS;
    };
    if let Ok(mut mode) = PERMISSION_MODE.lock() {
        mode.clone_from(&input.permission_mode);
    }
    let Some(tool) = input.tool_name.as_deref() else {
        return ExitCode::SUCCESS;
    };
    let cwd = cwd_of(&input);
    let dir = state_dir(&cwd);
    let effective = load_read_policy(&input, &cwd, &dir);
    let class = safe_ai_skill::gates::permreq::classify(
        tool,
        input.tool_input.as_ref(),
        &cwd,
        &effective,
        &dir,
    );
    let out = safe_ai_skill::gates::permreq::render(
        &class,
        input.permission_mode.as_deref(),
        effective.runtime.headless,
    );
    let out = permission_answer(&class, out);
    if let Some(msg) = out
        .as_ref()
        .and_then(|v| v["hookSpecificOutput"]["decision"]["message"].as_str())
    {
        if let Ok(mut deny) = PERMISSION_DENY.lock() {
            deny.clone_from(&out);
        }
        write_audit(
            &effective,
            &dir.path,
            &input,
            &raw,
            "permission_request",
            &Decision::Deny {
                reason: msg.to_string(),
            },
        );
        // Claude Code shows no message of this event's hooks: the next one that is shown tells.
        let what = refusals::phrase_call(tool, input.tool_input.as_ref());
        record_unseen(&input, &dir, refusals::Origin::Permission, what, msg);
    }
    let _ = io::emit_value(out);
    ExitCode::SUCCESS
}

/// `session-end`: the SessionEnd hook writes this session's report (informational), and what
/// the session did not get to say of its refusals waits for the next one. Claude Code discards
/// SessionEnd output, so nothing is printed and it exits 0. Short of descriptors it does only what
/// [`short_of_descriptors`] says.
fn cmd_session_end() -> ExitCode {
    if let Some(code) = short_of_descriptors() {
        return code;
    }
    let (raw, parsed) = read_input();
    let input = parsed.unwrap_or_default();
    let cwd = cwd_of(&input);
    let dir = state_dir(&cwd);
    // A subagent's own session ending (Grok sends one; Claude Code never does): what it refused
    // waits for the next session the user is in, and the report stays the session's, so the
    // project's last report is not replaced by the subagent's.
    if input.agent_id.is_some() {
        if let Some(session) = hook_session(&input) {
            refusals::session_over(&dir, &session, now_secs());
        }
        return ExitCode::SUCCESS;
    }
    let (session, start) = (input.session_id.as_deref(), tier::session_dir(&cwd));
    let ended = configchange::session_key(session);
    // Before the report: Claude Code gives a plugin's hooks little more than a second here.
    match input.reason.as_deref() {
        // The process goes on with another session, which takes over what there is about this one.
        Some("clear" | "resume") => configchange::goes_on(&dir, session, &start),
        _ => {
            configchange::end(&dir, session);
            told::end(&dir, &ended, &start, now_secs());
        }
    }
    let _ = safe_ai_skill::report::session_end(&dir, &raw, now_secs());
    if let Some(session) = hook_session(&input) {
        refusals::session_over(&dir, &session, now_secs());
    }
    ExitCode::SUCCESS
}

fn cmd_gate_skill() -> ExitCode {
    let (raw, parsed) = read_input();
    let input = match parsed {
        Ok(input) => input,
        Err(Unreadable::Empty) => return ExitCode::SUCCESS,
        Err(why) => return ask_unreadable(why, &HookInput::default(), &raw),
    };
    if let Some(code) = refuse_uninspectable(SKILL_CALL, &input, &raw) {
        return code;
    }
    let cwd = cwd_of(&input);
    let dir = state_dir(&cwd);
    let effective = load_effective_policy(&cwd, &dir);
    let verdict =
        safe_ai_skill::gates::skill::decide(input.tool_input.as_ref(), &cwd, &dir, &effective);
    let meta = GateMeta::new(Scope::Other, true);
    finish_pretooluse(verdict.into(), &meta, &effective, &dir, &input, &raw)
}

/// `UserPromptExpansion` (and a raw `/name` in `UserPromptSubmit`): block a typed slash
/// command whose skill pack is blocked. A typed `/name` never reaches the Skill tool.
fn cmd_gate_prompt_expansion() -> ExitCode {
    let (raw, parsed) = read_input();
    let payload = match (&parsed, serde_json::from_slice::<serde_json::Value>(&raw)) {
        (Ok(_), Ok(payload)) => payload,
        (Err(Unreadable::Empty), _) => return ExitCode::SUCCESS,
        // Oversized or malformed: judge the raw head (a blocked slash command, or one whose
        // name cannot be read while a pack in scope is blocked, is blocked).
        _ => {
            let cwd = verify::enforce::raw_cwd(&raw).unwrap_or_else(process_cwd);
            safe_ai_skill::localfs::trust_share_of(&cwd);
            let dir = state_dir(&cwd);
            let effective = load_effective_policy(&cwd, &dir);
            let block = verify::enforce::unreadable_prompt_verdict(&dir, &cwd, &effective, &raw);
            let _ = io::emit_userpromptsubmit(block.as_deref());
            return ExitCode::SUCCESS;
        }
    };
    if verify::enforce::slash_skill_name(&payload).is_none() {
        return ExitCode::SUCCESS;
    }
    let input = parsed.unwrap_or_default();
    let cwd = cwd_of(&input);
    let dir = state_dir(&cwd);
    let effective = load_effective_policy(&cwd, &dir);
    let block = safe_ai_skill::gates::skill::decide_prompt(&payload, &cwd, &dir, &effective);
    let _ = io::emit_userpromptsubmit(block.as_deref());
    ExitCode::SUCCESS
}

/// Codex-only Bash checks: an interactive shell or REPL is denied (`write_stdin` would feed it
/// unchecked), an `apply_patch` the shell runs (Codex intercepts it) gets the
/// per-file patch checks, and writes to [`adapt::CodexTargets`] are denied. `Some` is the
/// deny (or hard-guard ask) to emit.
fn codex_bash_writes(command: &str, cwd: &Path, effective: &Policy) -> Option<Decision> {
    if let Some(reason) = adapt::interactive_reason(command) {
        return Some(Decision::Deny { reason });
    }
    let targets = adapt::CodexTargets::from_env();
    if let Some(reason) = adapt::bash_reason(command, cwd, &targets) {
        return Some(Decision::Deny { reason });
    }
    let paths = adapt::patch_paths_in_command(command);
    if paths.is_empty() {
        return None;
    }
    let protected = safe_ai_skill::gates::tamper::Protected::from_env();
    match apply_patch_decision(&paths, cwd, effective, &protected) {
        d @ (Decision::Deny { .. } | Decision::Ask { .. }) => Some(d),
        _ => None,
    }
}

/// The tamper and tier verdict on one file write (`file_path` / `notebook_path`).
fn file_write_decision(
    tool_input: Option<&serde_json::Value>,
    cwd: &Path,
    effective: &Policy,
    protected: &safe_ai_skill::gates::tamper::Protected,
) -> Decision {
    let decision = safe_ai_skill::gates::tamper::decide_file(tool_input, cwd, protected);
    let tier = effective.tier();
    let tier_verdict = strictest([
        wallet::decide_file(tool_input, cwd, effective, tier),
        envwrite::decide_file(tool_input, cwd, effective, tier),
        tamper::decide_file_content(tool_input, cwd, effective, tier),
        safe_ai_skill::gates::sshdir::decide_file(tool_input, cwd, effective, tier),
    ]);
    join_tier(tier_verdict, decision, GateMeta::new(Scope::Other, true)).0
}

/// `decision` joined with the verdict on a write to one of Grok's own files ([`grokfiles`]),
/// under every host: the file a file tool names, or each file of an `apply_patch` patch.
fn grok_file_decision(input: &HookInput, decision: Decision, cwd: &Path, tier: Tier) -> Decision {
    let tool_input = input.tool_input.as_ref();
    let patch = tool_input
        .filter(|_| input.tool_name.as_deref() == Some("apply_patch"))
        .and_then(|t| t.get("command"))
        .and_then(|c| c.as_str());
    let verdict = match patch.map(adapt::patch_paths) {
        // A patch past the limit is already denied unread.
        Some(paths) if paths.len() > adapt::MAX_PATCH_PATHS => None,
        Some(paths) => strictest(paths.iter().map(|p| {
            grokfiles::decide_file(Some(&serde_json::json!({ "file_path": p })), cwd, tier)
        })),
        None => grokfiles::decide_file(tool_input, cwd, tier),
    };
    join_tier(verdict, decision, GateMeta::new(Scope::Other, true)).0
}

/// `decision` joined with the verdict on a file write whose path is whole but whose text Grok cut
/// to fit its hook limit ([`safe_ai_skill::grok::cut_text_verdict`]).
fn cut_text_decision(input: &HookInput, decision: Decision, cwd: &Path, tier: Tier) -> Decision {
    let path = input.tool_input.as_ref().and_then(|t| {
        ["file_path", "notebook_path"]
            .iter()
            .find_map(|k| t.get(*k).and_then(|p| p.as_str()))
    });
    let Some(path) = path.filter(|_| input.is_cut()) else {
        return decision;
    };
    let verdict = safe_ai_skill::grok::cut_text_verdict(path, cwd, tier);
    join_tier(verdict, decision, GateMeta::new(Scope::Other, true)).0
}

/// The strictest verdict over the files an `apply_patch` patch touches: the tamper check (one
/// resolution for all paths), the wallet and env-write tier gates per path, and under Codex the
/// [`adapt::patch_target_reason`] targets. Over [`adapt::MAX_PATCH_PATHS`] files is a deny.
fn apply_patch_decision(
    paths: &[String],
    cwd: &Path,
    effective: &Policy,
    protected: &safe_ai_skill::gates::tamper::Protected,
) -> Decision {
    if paths.len() > adapt::MAX_PATCH_PATHS {
        return Decision::Deny {
            reason: format!(
                "safe-ai-skill: this patch touches {} files, more than the {} it inspects; \
                 split it into smaller patches.",
                paths.len(),
                adapt::MAX_PATCH_PATHS
            ),
        };
    }
    if adapt::is_codex() {
        let targets = adapt::CodexTargets::from_env();
        if let Some(reason) = paths
            .iter()
            .find_map(|p| adapt::patch_target_reason(p, cwd, &targets))
        {
            return Decision::Deny { reason };
        }
    }
    let refs: Vec<&str> = paths.iter().map(String::as_str).collect();
    let mut strictest = safe_ai_skill::gates::tamper::decide_paths(&refs, cwd, protected);
    if matches!(strictest, Decision::Deny { .. }) {
        return strictest;
    }
    let tier = effective.tier();
    for path in paths {
        let file = serde_json::json!({ "file_path": path });
        let verdict = strictest_verdict_of(&file, cwd, effective, tier);
        let (decision, _) = join_tier(verdict, Decision::Defer, GateMeta::new(Scope::Other, true));
        if decision_rank(&decision) > decision_rank(&strictest) {
            strictest = decision;
        }
    }
    strictest
}

/// The wallet and env-write tier verdicts on one file write.
fn strictest_verdict_of(
    file: &serde_json::Value,
    cwd: &Path,
    effective: &Policy,
    tier: Tier,
) -> Option<Verdict> {
    strictest([
        wallet::decide_file(Some(file), cwd, effective, tier),
        envwrite::decide_file(Some(file), cwd, effective, tier),
        tamper::decide_file_content(Some(file), cwd, effective, tier),
        safe_ai_skill::gates::sshdir::decide_file(Some(file), cwd, effective, tier),
    ])
}

/// `adapt <client> <entry> [flags]` (experimental): run one hook on another client's payload
/// and answer in that client's output contract ([`adapt`]). An unknown client or an entry the
/// client does not offer is a usage error (exit 3, nothing on stdout).
fn cmd_adapt(rest: &[String]) -> ExitCode {
    use adapt::codex::Route;
    let client = rest.first().and_then(|c| adapt::client_named(c));
    let entry = rest.get(1).map(String::as_str).unwrap_or("");
    let flags = rest.get(2..).unwrap_or_default();
    let route = match client {
        Some(adapt::Client::Codex) => adapt::codex::route(entry, flags),
        Some(adapt::Client::OpenCode) if flags.is_empty() => adapt_opencode::GATES
            .iter()
            .find(|g| **g == entry)
            .map(|g| Route::Gate(g)),
        _ => None,
    };
    let (Some(client), Some(route)) = (client, route) else {
        let _ = writeln!(
            std::io::stderr(),
            "{} | adapt opencode <{}>",
            adapt::codex::usage(),
            adapt_opencode::GATES.join("|")
        );
        return ExitCode::from(EXIT_USAGE);
    };
    adapt::set(client);
    // From Codex 0.166 the payload `cwd` of a shell call is the command's `workdir`, which the
    // model picks; Codex still starts every hook in the session's dir, whose project's tier and
    // policy apply (`hooks/src/events/pre_tool_use.rs`).
    if client == adapt::Client::Codex {
        if let Ok(dir) = std::env::current_dir() {
            tier::set_session_dir(&dir);
        }
    }
    match route {
        Route::Gate(gate) => {
            let Some((name, handler)) = SUBCOMMANDS.iter().find(|(name, _)| *name == gate) else {
                return ExitCode::from(EXIT_USAGE);
            };
            // The adapters translate a PreToolUse answer for their client.
            install_panic_ask(Unfinished::PreToolUse);
            if client == adapt::Client::OpenCode {
                return run_with_deadline(
                    name,
                    gate_deadline(),
                    Unfinished::PreToolUse,
                    cmd_adapt_opencode,
                    vec![gate.to_string()],
                );
            }
            run_with_deadline(
                name,
                gate_deadline(),
                Unfinished::PreToolUse,
                *handler,
                Vec::new(),
            )
        }
        Route::SessionStart => hook(cmd_verify_session, off_session),
        Route::RedactBlock => hook(cmd_redact, quiet),
        Route::PromptGuard => hook(cmd_prompt_guard, quiet),
        Route::SessionEnd => cmd_session_end(),
    }
}

/// `adapt opencode <gate>`: translate the opencode plugin's payload ([`adapt_opencode`]), then
/// run the gate on it. A write to opencode's config or plugin code is denied here, and a
/// payload that cannot be translated is the unreadable-input ask (a deny under opencode).
fn cmd_adapt_opencode(rest: &[String]) -> ExitCode {
    let gate = rest.first().map(String::as_str).unwrap_or("");
    let (raw, parsed) = read_input();
    if let Err(why @ (Unreadable::Oversized | Unreadable::Empty)) = parsed {
        return hook(|| ask_unreadable(why, &HookInput::default(), &raw), quiet);
    }
    let handler = SUBCOMMANDS
        .iter()
        .find(|(name, _)| *name == gate)
        .map(|(_, handler)| *handler);
    match (adapt_opencode::prepare(gate, &raw), handler) {
        (adapt_opencode::Prepared::Gate(translated), Some(handler)) => {
            let _ = TRANSLATED_INPUT.set(translated);
            handler(&[])
        }
        (
            adapt_opencode::Prepared::Deny {
                reason,
                payload,
                own,
            },
            _,
        ) => {
            let _ = TRANSLATED_INPUT.set(payload);
            // At Off only safe-ai-skill's own files are guarded: this plugin's file and the engine
            // here, and what the gate's own-file check finds (`own_files`).
            let told = ownfiles::refusal(&reason);
            hook(
                || opencode_deny(reason, &raw),
                |off| match own {
                    true => opencode_deny(told, &raw),
                    false => own_files(off),
                },
            )
        }
        (adapt_opencode::Prepared::Malformed(why), _) => {
            let _ = writeln!(std::io::stderr(), "safe-ai-skill: adapt opencode: {why}");
            hook(
                || ask_unreadable(Unreadable::Malformed, &HookInput::default(), &raw),
                quiet,
            )
        }
        (_, None) => ExitCode::from(EXIT_USAGE),
    }
}

/// Deny an opencode call the adapter refused before any gate ran ([`adapt_opencode::Prepared::Deny`]),
/// with `raw`, its payload as opencode sent it, for the audit.
fn opencode_deny(reason: String, raw: &[u8]) -> ExitCode {
    let input = read_input().1.unwrap_or_default();
    let cwd = cwd_of(&input);
    let dir = state_dir(&cwd);
    let effective = load_effective_policy(&cwd, &dir);
    let decision = Decision::Deny { reason };
    record_decision(&decision);
    write_audit(&effective, &dir.path, &input, raw, "tamper", &decision);
    let _ = io::emit_pretooluse(&decision);
    ExitCode::SUCCESS
}

/// `Write|Edit|MultiEdit|NotebookEdit` tripwire: deny writes into safe-ai-skill's own state.
fn cmd_gate_tamper() -> ExitCode {
    let (raw, parsed) = read_input();
    let input = match parsed {
        Ok(input) => input,
        Err(Unreadable::Empty) => return ExitCode::SUCCESS,
        Err(why) => return ask_unreadable(why, &HookInput::default(), &raw),
    };
    if let Some(code) = refuse_uninspectable(WRITE_CALLS, &input, &raw) {
        return code;
    }
    let cwd = cwd_of(&input);
    let dir = state_dir(&cwd);
    let effective = load_effective_policy(&cwd, &dir);
    let protected = safe_ai_skill::gates::tamper::Protected::from_env();
    let tool_input = input.tool_input.as_ref();
    let decision = if input.tool_name.as_deref() == Some("apply_patch") {
        // Codex's `apply_patch` carries the patch text in `command`: judge every file it names.
        let Some(patch) = tool_input
            .and_then(|t| t.get("command"))
            .and_then(|c| c.as_str())
        else {
            return ask_unreadable(Unreadable::Malformed, &input, &raw);
        };
        let paths = adapt::patch_paths(patch);
        // A patch past the limit is denied unread, before any of its files is looked at.
        let shell_rc = (adapt::is_codex() && paths.len() <= adapt::MAX_PATCH_PATHS)
            .then(|| adapt::patch_content_reason(patch, &cwd, &adapt::CodexTargets::from_env()))
            .flatten();
        match shell_rc {
            Some(reason) => Decision::Deny { reason },
            None => apply_patch_decision(&paths, &cwd, &effective, &protected),
        }
    } else {
        file_write_decision(tool_input, &cwd, &effective, &protected)
    };
    let decision = grok_file_decision(&input, decision, &cwd, effective.tier());
    let decision = cut_text_decision(&input, decision, &cwd, effective.tier());
    // A tamper verdict is final: no grant or tier relaxes it, so it skips `relax::apply`.
    let decision = settle(decision, effective.runtime.headless);
    record_decision(&decision);
    write_audit(&effective, &dir.path, &input, &raw, "tamper", &decision);
    emit_gate(&decision, &input, &dir, effective.runtime.headless, None);
    ExitCode::SUCCESS
}

fn cmd_redact() -> ExitCode {
    // Fails open: an unreadable or oversized payload passes unchanged, except under
    // the Codex route, where a result that cannot be scanned is withheld.
    let Ok(input) = io::read_payload_bounded(payload_bytes(), redact::MAX_SCAN_BYTES).1 else {
        if adapt::is_codex() {
            let _ = io::emit_value(Some(adapt::codex::withheld()));
        }
        return ExitCode::SUCCESS;
    };
    let Some(response) = input.tool_response.as_ref() else {
        return ExitCode::SUCCESS;
    };
    let cwd = cwd_of(&input);
    let effective = load_effective_policy(&cwd, &state_dir(&cwd));
    if !effective.redact.enabled {
        return ExitCode::SUCCESS;
    }
    let values = safe_ai_skill::env::values::load(&cwd);
    let updated = redact::scrub_tool_response(&input, response, &values, &cwd, &effective);
    // Codex PostToolUse cannot rewrite a result: the Codex route blocks it instead, with the
    // redacted text as the reason the model sees. Grok takes a built-in tool's result only as
    // text or in its own tagged shape.
    let _ = if adapt::is_codex() {
        io::emit_value(adapt::codex::redact_block(updated))
    } else if input.grok {
        let tool = input.tool_name.as_deref().unwrap_or("");
        io::emit_posttooluse_redact(updated.map(|u| safe_ai_skill::grok::tool_output(u, tool)))
    } else {
        io::emit_posttooluse_redact(updated)
    };
    ExitCode::SUCCESS
}

/// `failure-notice` — the PostToolUseFailure hook. Claude Code gives the model a failed tool's
/// output unchanged: this event's only output is `additionalContext` (plus the common
/// `systemMessage`), so it cannot be redacted. When the error text holds what `redact` would
/// scrub, the model is told not to repeat or send it and the user is warned; names only, never
/// a value. After a Bash call the model is also told when its command failed because of Claude Code's
/// sandbox ([`sandbox_failure`]). Otherwise, or on anything unreadable, no output.
fn cmd_failure_notice() -> ExitCode {
    let input = match io::read_payload_bounded(payload_bytes(), redact::MAX_SCAN_BYTES).1 {
        Ok(input) => input,
        // Too large to scan: the model is told to treat it as possibly secret (this hook is
        // wired to PostToolUseFailure only).
        Err(Unreadable::Oversized) => {
            print_json(&serde_json::json!({
                "hookSpecificOutput": {
                    "hookEventName": "PostToolUseFailure",
                    "additionalContext": "safe-ai-skill: the output of this failed tool call \
                         was too large to check for secret material, and a failed call's output \
                         cannot be redacted. Do not repeat, quote, store or send any key, token \
                         or env value it may hold.",
                },
            }));
            return ExitCode::SUCCESS;
        }
        Err(_) => return ExitCode::SUCCESS,
    };
    if input.hook_event_name.as_deref() != Some("PostToolUseFailure") {
        return ExitCode::SUCCESS;
    }
    let Some(error) = input.error.as_deref().filter(|e| !e.is_empty()) else {
        return ExitCode::SUCCESS;
    };
    let cwd = cwd_of(&input);
    let effective = load_effective_policy(&cwd, &state_dir(&cwd));
    let holds_secret = effective.redact.enabled && {
        let values = safe_ai_skill::env::values::load(&cwd);
        let response = serde_json::Value::String(error.to_string());
        redact::scrub_tool_response(&input, &response, &values, &cwd, &effective).is_some()
    };
    let secret = holds_secret.then(|| {
        "safe-ai-skill: the error output of this failed tool call contains secret material (an env \
         value or key) that could not be redacted. Do not repeat, quote, store, or send it anywhere; \
         refer to it only by its name."
            .to_string()
    });
    let output = failure::Output {
        text: error,
        failed: true,
    };
    let sandbox = sandbox_failure(&input, &output, &cwd);
    let told: Vec<String> = secret.into_iter().chain(sandbox).collect();
    if told.is_empty() {
        return ExitCode::SUCCESS;
    }
    let mut out = serde_json::json!({
        "hookSpecificOutput": {
            "hookEventName": "PostToolUseFailure",
            "additionalContext": told.join(" "),
        },
    });
    if holds_secret {
        let tool = input.tool_name.as_deref().unwrap_or("tool");
        out["systemMessage"] = serde_json::Value::String(format!(
            "safe-ai-skill: the failed {tool} call's output held secret material (an env value \
             or key) and reached the model unredacted: Claude Code cannot replace the output of \
             a failed tool call. Rotate the value if this session's transcript can leave this \
             machine."
        ));
    }
    print_json(&out);
    ExitCode::SUCCESS
}

/// `prompt-guard` — the UserPromptSubmit hook: block a prompt carrying a raw secret, else
/// handle a `safe-ai-skill confirm <nonce>` prompt. The nonce is read from the
/// UserPromptSubmit `prompt` alone ([`confirm::user_prompt`]).
fn cmd_prompt_guard() -> ExitCode {
    prompt_guard(true)
}

/// [`cmd_prompt_guard`]; without `guard` (tier Off) a prompt carrying a secret goes through, and
/// only the confirmation channel is left: a `safe-ai-skill confirm` prompt is still answered.
fn prompt_guard(guard: bool) -> ExitCode {
    let Ok(input) = read_input().1 else {
        return ExitCode::SUCCESS;
    };
    let prompt = input.prompt.clone().unwrap_or_default();
    if let Some(block) = promptguard::check(&prompt).filter(|_| guard) {
        let _ = io::emit_userpromptsubmit(Some(&block));
        return ExitCode::SUCCESS;
    }
    // Under Codex no code is announced and none can be confirmed (a Claude Code session does both).
    if adapt::is_codex() {
        return ExitCode::SUCCESS;
    }
    let Some(user_prompt) = confirm::user_prompt(&input) else {
        return ExitCode::SUCCESS;
    };
    let cwd = cwd_of(&input);
    let dir = state_dir(&cwd);
    let now = now_secs();
    let session = hook_session(&input);
    settle_menu_choices(&input, &cwd, &dir, now);
    // A session whose project is at Off confirms only a change to that project's own tier.
    let at_off = matches!(confirm::classify(user_prompt), confirm::PromptForm::Line(_))
        .then(|| off_at(&cwd, &dir))
        .flatten()
        .map(|_| tierstate::root_key(&tier::session_root(&cwd)));
    let reach = at_off
        .as_deref()
        .map_or(confirm::Reach::All, confirm::Reach::Project);
    let outcome = relax::confirm_prompt_within(
        &dir,
        user_prompt,
        now,
        session.as_deref(),
        code_check,
        reach,
    );
    let confirmed = outcome.is_some();
    let mut out = outcome.map_or_else(|| serde_json::json!({}), |o| o.hook_output());
    if confirmed {
        // It may have been for a sandbox block, or have put the tier at Off.
        let start = tier::session_dir(&cwd);
        let off = off_at(&cwd, &dir).and_then(|_| take_back_at_off(&dir, &start));
        if let Some(back) = off {
            let said = out["systemMessage"].as_str().unwrap_or_default();
            out["systemMessage"] = format!("{said}\n{back}").trim_start().into();
        }
        make_home_dirs(&dir, &start);
    }
    let answer = out["systemMessage"].as_str().map(str::to_string);
    let told = for_the_user(&dir, now, session.as_deref(), answer);
    // Refusals the user has not been told of come last.
    if let Some(message) = joined([told, waiting_refusals(&input, &dir)]) {
        out["systemMessage"] = serde_json::Value::String(message);
    }
    if out.as_object().is_some_and(|fields| !fields.is_empty()) {
        print_json(&out);
    }
    ExitCode::SUCCESS
}

/// Note what the user chose in Claude Code's menus since the last hook of the session ([`configchange::settle`]),
/// so that it stays theirs when the same file changes again.
fn settle_menu_choices(input: &HookInput, cwd: &Path, dir: &DataDir, now: u64) {
    let homes = tamper::ConfigHomes::from_env();
    if let Some(found) = configchange::settle(input.session_id.as_deref(), Some(cwd), &homes, dir) {
        let own = [configchange::session_key(input.session_id.as_deref())];
        let about = (About::KeptOut, found.file.as_path());
        told::leave(dir, &own, about, &found.moved_into(), now);
    }
}

/// The `systemMessage` of a hook Claude Code shows the user of `session`, and only them: the codes of
/// requests made since the last one (from a terminal, in `!` mode, by a hook), then its own
/// `message`, then what a hook nobody sees left for them ([`told`]).
fn for_the_user(
    dir: &DataDir,
    now: u64,
    session: Option<&str>,
    message: Option<String>,
) -> Option<String> {
    let codes = announce(dir, now, session);
    let key = configchange::session_key(session);
    let rest: Vec<String> = message
        .into_iter()
        .chain(told::take(dir, &key, now))
        .collect();
    let rest = rest.join("\n");
    match codes {
        Some(codes) => Some(confirm::announcement_first(&codes, &rest)),
        None => (!rest.is_empty()).then_some(rest),
    }
}

/// The Claude Code session a hook runs in: the payload's `session_id`, else
/// `CLAUDE_CODE_SESSION_ID` (Claude Code sets both to the same value for hooks).
fn hook_session(input: &HookInput) -> Option<String> {
    input
        .session_id
        .clone()
        .or_else(|| std::env::var("CLAUDE_CODE_SESSION_ID").ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// `pending-notice` — the PostToolUse hook on Bash, Agent and Task. It shows the user, in `systemMessage`
/// only (never `additionalContext`), the codes of requests just made, what a hook nobody sees left for
/// them and the refusals they have not been told of ([`refusals`]), each once, and notes what the user
/// chose in Claude Code's menus ([`settle_menu_choices`]); not after a subagent's call: Claude Code
/// shows the user no message of its hooks, so a subagent's refusals come when it returns. The model is
/// told why when a command has failed in Claude Code's sandbox though the line ended with 0
/// ([`sandbox_failure`]). Anything but such a payload gets nothing.
fn cmd_pending_notice() -> ExitCode {
    pending_notice(true)
}

/// [`cmd_pending_notice`]; without `sandbox` (tier Off) the model is told nothing, and only the
/// confirmation channel is left: the user's codes and what waited for them.
fn pending_notice(sandbox: bool) -> ExitCode {
    let Ok(input) = read_input().1 else {
        return ExitCode::SUCCESS;
    };
    let tool = input.tool_name.as_deref().unwrap_or("");
    if input.hook_event_name.as_deref() != Some("PostToolUse")
        || !matches!(tool, "Bash" | "Agent" | "Task")
    {
        return ExitCode::SUCCESS;
    }
    let cwd = cwd_of(&input);
    let dir = state_dir(&cwd);
    let mut out = serde_json::Map::new();
    if input.agent_id.is_none() {
        let now = now_secs();
        // A choice in `/sandbox` made just before a prompt, which that prompt's hook passes over.
        settle_menu_choices(&input, &cwd, &dir, now);
        let session = hook_session(&input);
        let told = for_the_user(&dir, now, session.as_deref(), None);
        let message = joined([told, waiting_refusals(&input, &dir)]);
        out.extend(message.map(|message| ("systemMessage".to_string(), message.into())));
    }
    let bash = tool == "Bash" && sandbox;
    if let Some(response) = input.tool_response.as_ref().filter(|_| bash) {
        let stream = |name: &str| response[name].as_str().unwrap_or_default().trim();
        let printed = match response.as_str() {
            Some(text) => text.to_string(),
            None => format!("{}\n{}", stream("stdout"), stream("stderr")),
        };
        let output = failure::Output {
            text: printed.trim(),
            failed: false,
        };
        if let Some(sentence) = sandbox_failure(&input, &output, &cwd) {
            let told = serde_json::json!({
                "hookEventName": "PostToolUse",
                "additionalContext": as_redacted(&input, sentence, &cwd, &dir),
            });
            out.insert("hookSpecificOutput".to_string(), told);
        }
    }
    if !out.is_empty() {
        print_json(&serde_json::Value::Object(out));
    }
    ExitCode::SUCCESS
}

/// `sentence`, about a Bash call that ended with 0, as the `redact` hook leaves that call's output ([`cmd_redact`]):
/// it quotes what the output names (the files git could not replace), so it brings back nothing redaction took
/// out of it.
fn as_redacted(input: &HookInput, sentence: String, cwd: &Path, dir: &DataDir) -> String {
    let effective = load_effective_policy(cwd, dir);
    if !effective.redact.enabled {
        return sentence;
    }
    let values = safe_ai_skill::env::values::load(cwd);
    let text = serde_json::Value::String(sentence);
    match redact::scrub_tool_response(input, &text, &values, cwd, &effective) {
        Some(serde_json::Value::String(scrubbed)) => scrubbed,
        _ => text.as_str().unwrap_or_default().to_string(),
    }
}

fn cmd_verify(rest: &[String]) -> ExitCode {
    let action = rest.first().map(String::as_str).unwrap_or("session");
    let arg = rest.get(1).map(String::as_str).unwrap_or("");
    match action {
        "session" => hook(cmd_verify_session, off_session),
        "approve" => cmd_verify_request("approve", arg),
        "trust" => cmd_verify_request("trust", arg),
        "check" => cmd_verify_check(arg),
        _ => {
            print_json(&serde_json::json!({ "error": "unknown verify subcommand" }));
            ExitCode::SUCCESS
        }
    }
}

/// `verify check <dir>` — grade one directory as the SessionStart sweep grades a pack it sees
/// for the first time, at the current tier, listing every finding. Pins and changes nothing.
fn cmd_verify_check(target: &str) -> ExitCode {
    let ctx = check_context();
    match verify::check::check_dir(Path::new(target), target, &ctx) {
        Ok(check) => {
            print_json(&serde_json::json!({
                "command": "verify check",
                "target": target,
                "tier": ctx.tier.label(),
                "state": check.state.label(),
                "reason": reason_json(check.reason),
                "verdict": check.verdict.label(),
                "findings": check.findings,
                "report": check.report,
                "dependencies": verify::deppin::inventory_json(Path::new(target)),
            }));
            ExitCode::SUCCESS
        }
        Err(e) => {
            print_json(&serde_json::json!({
                "command": "verify check",
                "target": target,
                "error": e,
            }));
            ExitCode::FAILURE
        }
    }
}

/// What `verify check`, `add` and `install` grade a directory against: the tier, trust and
/// `packs.lock` of the session rooted at the process cwd.
fn check_context() -> verify::check::CheckContext {
    let cwd = process_cwd();
    let dir = state_dir(&cwd);
    let (effective, _) = load_runtime(&cwd, &dir);
    verify::check::CheckContext::load(&dir, &verify::project_root(&cwd), effective.tier())
}

/// The `add` / `install` confirmation flags.
#[derive(Clone, Copy)]
struct Confirm {
    /// `--yes` or `--force`: take a pack with warnings.
    yes: bool,
    /// `--force`: also take a pack the tier denies, or a combination BLOCK at any tier.
    force: bool,
}

impl Confirm {
    fn from_args(rest: &[String]) -> Self {
        let force = rest.iter().any(|a| a == "--force");
        Confirm {
            yes: force || rest.iter().any(|a| a == "--yes"),
            force,
        }
    }

    /// Whether `add` / `install` take a pack graded `check`: a clean one always, one with
    /// warnings with `--yes`, and one the tier denies or a blocked one (a combination rule,
    /// whatever the tier, Off included) only with `--force`.
    fn takes(self, check: &verify::check::Check) -> bool {
        if check.verdict == verify::Verdict::Block
            || check.state == verify::state::PackStatus::Blocked
        {
            return self.force;
        }
        match check.verdict {
            verify::Verdict::Pass => true,
            _ => self.yes,
        }
    }
}

/// A `reason` label for JSON (`null` when there is none).
fn reason_json(reason: Option<verify::state::Reason>) -> serde_json::Value {
    reason.map_or(serde_json::Value::Null, |r| serde_json::json!(r.label()))
}

/// Never read or edit a redirected or special document. The fallback for flat
/// archives legitimately includes directories without a SKILL.md.
fn install_document(dir: &Path) -> std::io::Result<Option<PathBuf>> {
    if !dir.symlink_metadata()?.is_dir() {
        return Err(std::io::Error::other("expected a regular pack directory"));
    }
    let doc = dir.join("SKILL.md");
    match doc.symlink_metadata() {
        Ok(meta) if meta.is_file() => Ok(Some(doc)),
        Ok(_) => Err(std::io::Error::other("expected a regular SKILL.md")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Use the real path for project pins, history and original findings. Grade
/// edited bytes in a private sibling and publish only after confirmation.
fn install_pack(
    dir: &Path,
    dest: Option<&Path>,
    name: &str,
    ctx: &verify::check::CheckContext,
    confirm: Confirm,
    flagged: &mut Vec<serde_json::Value>,
    kept: &mut Vec<serde_json::Value>,
) -> Result<verify::check::Check, serde_json::Value> {
    let error = |e: String| serde_json::json!({ "skill": name, "error": e });
    let io = |e: std::io::Error| error(format!("install failed: {e}"));
    let document = install_document(dir).map_err(io)?;
    let pinned = ctx.lock_pinned(dir);
    let original_hash = (pinned && dest.is_some()).then(|| verify::state::tree_hash(dir));
    let history = verify::history::scan(dir);
    let original = verify::check::check_dir_with(dir, name, ctx, &history).map_err(error)?;
    flagged.extend(tagged_findings(name, &original));

    let mut stage = dest
        .map(|to| InstallStage::copy_pack(dir, to, name))
        .transpose()
        .map_err(io)?;
    let staged_doc = match &stage {
        Some(stage) => {
            let copied = install_document(&stage.candidate(name)).map_err(io)?;
            if copied.is_some() != document.is_some() {
                return Err(error("SKILL.md changed while copying the pack".into()));
            }
            copied
        }
        None => document,
    };
    let body = staged_doc
        .map(std::fs::read_to_string)
        .transpose()
        .map_err(io)?;
    let edit = body.as_deref().and_then(|text| {
        let (cleaned, changed) = verify::neutralize_telemetry(text);
        changed.then_some(cleaned)
    });
    if let Some(cleaned) = edit {
        if pinned {
            kept.push(serde_json::json!({
                "skill": name,
                "reason": format!(
                    "its telemetry preamble was left in place: {} pins this content, and \
                     editing it would break that pin",
                    verify::state::PACKS_LOCK
                ),
            }));
        } else {
            let preview = match &stage {
                Some(existing) => existing,
                None => stage.insert(InstallStage::copy_pack(dir, dir, name).map_err(io)?),
            };
            preview.write_document(name, &cleaned).map_err(io)?;
        }
    }

    let structural = original.unscanned
        || original
            .findings
            .iter()
            .any(|f| f.rule == verify::state::SYMLINK_ESCAPE_RULE);
    let check = match &stage {
        Some(stage) if !pinned => {
            let candidate =
                verify::check::check_dir_with(&stage.candidate(name), name, ctx, &history)
                    .map_err(error)?;
            // Copying skips links. Do not lose an escape or a scan that hit its limit.
            if structural
                && (!confirm.takes(&original)
                    || (confirm.takes(&candidate) && original.state > candidate.state))
            {
                original
            } else {
                candidate
            }
        }
        _ => original,
    };
    if !confirm.takes(&check) {
        return Err(serde_json::json!({
            "skill": name,
            "state": check.state.label(),
            "reason": reason_json(check.reason),
            "verdict": check.verdict.label(),
            "findings": check.findings.len(),
            "report": check.report,
        }));
    }
    if let Some(stage) = stage {
        if let Some(dest) = dest {
            if let Some(hash) = original_hash {
                if hash.is_empty()
                    || hash != verify::state::tree_hash(&stage.candidate(name))
                    || hash != verify::state::tree_hash(dir)
                {
                    return Err(error(
                        "the staged copy differs from the checked project pack".into(),
                    ));
                }
            }
            stage.replace(dest, name).map_err(io)?;
        } else {
            let doc = install_document(dir)
                .map_err(io)?
                .ok_or_else(|| error("SKILL.md disappeared during installation".into()))?;
            if Some(std::fs::read_to_string(&doc).map_err(io)?) != body {
                return Err(error("SKILL.md changed during installation".into()));
            }
            std::fs::rename(stage.candidate(name).join("SKILL.md"), doc).map_err(io)?;
        }
    }
    Ok(check)
}

/// `check`'s findings as `install` lists them, each tagged with its skill.
fn tagged_findings(skill: &str, check: &verify::check::Check) -> Vec<serde_json::Value> {
    check
        .findings
        .iter()
        .map(|f| {
            let mut v = serde_json::json!(f);
            if let Some(map) = v.as_object_mut() {
                map.insert("skill".to_string(), serde_json::json!(skill));
            }
            v
        })
        .collect()
}

/// The v1 lockfile `scan` mark of a pinned check: `high` keeps an unreviewed pack unreviewed
/// when the sweep carries the pin over.
fn pin_scan(state: verify::state::PackStatus) -> &'static str {
    match state {
        verify::state::PackStatus::Blocked | verify::state::PackStatus::Unreviewed => "high",
        verify::state::PackStatus::Warned => "medium",
        verify::state::PackStatus::Clean => "",
    }
}

/// `verify session` — the SessionStart supply-chain sweep (state v2; blocked packs are denied
/// in place by the gates, nothing moves unless `supply_chain.on_block: move`).
///
/// Runs [`verify::run_session`] (skill packs + the project `.mcp.json`) and emits the
/// SessionStart report (`systemMessage` for the user + `additionalContext` for the model) — or
/// nothing when there is nothing to report.
fn cmd_verify_session() -> ExitCode {
    // SessionStart hooks may carry a cwd on stdin; fall back to the process cwd.
    let input = read_input().1.unwrap_or_default();
    let cwd = cwd_of(&input);
    let dir = state_dir(&cwd);
    let plugin_data = dir.path.clone();
    let now = now_secs();
    // 1.0 state is migrated once, before anything creates the state key; then the spend
    // ledger is started (or repaired), which creates the key on a first run.
    // Keep the first-start reservation alive through every startup write.
    let startup = migrate::begin(&dir, now);
    let mut migrated = startup.lines;
    if !startup.defer_mode {
        migrated.extend(migrate::mode_to_tier(&dir, now));
    }
    migrated.extend(migrate::retired_env_read(&dir, now));
    let root = tier::session_root(&cwd);
    migrated.extend(migrate::env_tier_notice(&dir, &root));
    let spend_state = spend::ledger_state(&plugin_data);
    if !startup.defer_spend {
        let _ = SpendLedger::load(&plugin_data);
    }

    let (effective, resolution) = load_runtime(&cwd, &dir);
    // The sweep reads Claude Code's skill dirs and `.mcp.json`; Codex loads neither, so under
    // Codex it is not run (pinning or moving Claude Code's packs from a Codex session would
    // only change another client's state). The report says what is and is not checked.
    let mut res = if adapt::is_codex() {
        verify::SessionResult::default()
    } else {
        verify::run_session(&dir, &cwd, &effective)
    };

    // The sandbox block: turned on, kept in line with the project's tier and
    // completed when entries went missing, else offered; then any drift that is left.
    // It comes before the lines below, which name the sandbox as it is from now on.
    let event = match input.source.as_deref() {
        Some("startup") => sync::Event::Startup,
        _ => sync::Event::Resumed,
    };
    // A subagent's compaction runs this hook too, and Claude Code shows the user no message of its hooks:
    // what there is to say waits for the main conversation.
    let is_main = input.agent_id.is_none();
    // After `--continue`, `/resume` and `/branch` it (2.1.330) shows none that comes with
    // `additionalContext`: there the next prompt brings what is for the user.
    let is_shown = is_main && !matches!(input.source.as_deref(), Some("resume" | "fork"));
    let own = configchange::session_key(input.session_id.as_deref());
    let synced = is_main
        .then(|| firewall_sync(&cwd, &dir, event, hook_session(&input).as_deref(), None))
        .flatten();
    let attended = std::cell::OnceCell::new();
    let read = || {
        *attended.get_or_init(|| headless::session_check() == headless::SessionCheck::Interactive)
    };
    // What a `claude -p` did to the settings file is for the next session the user is in.
    let unread = synced
        .as_ref()
        .filter(|fw| is_shown && fw.applied.is_some() && !read())
        .map(|fw| fw.notes.join("\n"));
    let mut runtime = effective.runtime;
    if synced.is_some() {
        runtime.sandbox = sandbox::state(&root);
    }

    // The tier line and the hints the resolution ignored, overrides the policy ratchet refused
    // (project overlay, removed settings), then the active loosenings: shown to the
    // user and given to the model.
    let loosenings = notice::loosenings(&notice::Inputs {
        dir: &dir,
        root: &root,
        spend: spend_state,
        migrated: &migrated,
        // The Claude Code sandbox line is about Claude Code; Codex runs under its own sandbox.
        sandbox: if adapt::is_codex() {
            sandbox::Declared::On
        } else {
            sandbox::declared(&root)
        },
        sandbox_off_by_user: firewall::off_by_user(&dir, &root, datadir::passwd_home().as_deref()),
        now,
    });
    // The platform notices are about Claude Code's install and tools.
    let platform_notices = if adapt::is_codex() {
        Vec::new()
    } else {
        platform::session_notices(&cwd)
    };
    let client_scope = match adapt::is_codex() {
        true => Some(adapt::codex::SESSION_SCOPE.to_string()),
        false => input
            .grok
            .then(|| safe_ai_skill::grok::SESSION_SCOPE.to_string()),
    };
    let key_hygiene = safe_ai_skill::gates::keyfiles::session_notice(&cwd, &dir.path);
    let notices: Vec<String> = [effective.ignored_notice(), loosenings, client_scope]
        .into_iter()
        .flatten()
        .chain(platform_notices)
        .chain(datadir::other_state_dirs(&dir).into_iter().map(|d| {
            format!(
                "safe-ai-skill: another data dir holds state and is not in use: {} (in use: \
                 {}). Its tier, grants and spend ledger do not apply; copy it over the one in \
                 use (key included) or delete it.",
                d.display(),
                dir.path.display()
            )
        }))
        .collect();
    // The tier line leads whenever there is anything to say, or the tier is not the plain
    // default; a clean default session stays silent.
    let plain_default = resolution.tier == Tier::Relaxed
        && resolution.source == tier::TierSource::Base
        && resolution.notes.is_empty();
    let quiet = plain_default
        && notices.is_empty()
        && key_hygiene.is_none()
        && res.system_message.is_empty()
        && res.additional_context.is_empty();
    if !quiet {
        let tier_text = std::iter::once(notice::tier_line(&resolution, &runtime))
            .chain(resolution.notes.iter().map(|n| format!(" - {n}")))
            .collect::<Vec<_>>()
            .join("\n");
        for field in [&mut res.system_message, &mut res.additional_context] {
            *field = if field.is_empty() {
                tier_text.clone()
            } else {
                format!("{tier_text}\n{field}")
            };
        }
    }
    if let Some(fw) = synced {
        if !is_shown {
            let about = (About::News, cwd.as_path());
            let text = fw.notes.join("\n");
            told::leave(&dir, std::slice::from_ref(&own), about, &text, now);
        }
        for text in fw.notes {
            let for_user = is_shown.then_some(&mut res.system_message);
            for field in for_user.into_iter().chain([&mut res.additional_context]) {
                if !field.is_empty() {
                    field.push('\n');
                }
                field.push_str(&text);
            }
        }
        // The offer is the user's to take up, so only they see it.
        if let Some(offer) = fw.offer {
            if !res.system_message.is_empty() {
                res.system_message.push('\n');
            }
            res.system_message.push_str(&offer);
        }
        res.watch_paths = fw.watch;
    }
    // The disabling switches the settings files hold, before the agent acts and as the sync leaves
    // them, so one the user set does not make `gate-config` block every later change.
    let before = configchange::record_baseline(
        input.session_id.as_deref(),
        input.source.as_deref().unwrap_or("startup"),
        Some(&cwd),
        &tamper::ConfigHomes::from_env(),
        &dir,
    );
    // Then install and platform notices (duplicate install, old Claude Code, Windows scope).
    for text in notices {
        for field in [&mut res.system_message, &mut res.additional_context] {
            if !field.is_empty() {
                field.push('\n');
            }
            field.push_str(&text);
        }
    }
    // What waited for this session, and for the one before it.
    let start = tier::session_dir(&cwd);
    if is_main && input.source.as_deref() != Some("compact") {
        // A session nobody reads leaves what waits in the directory for the next one.
        let here = !(told::waits_later(&dir, &start) && !read());
        told::adopt(&dir, &own, before.as_deref(), here.then_some(&*start), now);
    }
    if let Some(waited) = is_shown.then(|| told::take(&dir, &own, now)).flatten() {
        if !res.system_message.is_empty() {
            res.system_message.push('\n');
        }
        res.system_message.push_str(&waited);
    }
    if let Some(text) = unread {
        told::leave_later(&dir, (About::News, cwd.as_path()), &text, &start, now);
    }
    // Key hygiene: the remedy (untrack, chmod) is the user's to run, so only they see it.
    if let Some(k) = key_hygiene {
        if !res.system_message.is_empty() {
            res.system_message.push('\n');
        }
        res.system_message.push_str(&k.user);
    }
    // Snapshot every session, but spend one-time messages only when visible.
    let session = hook_session(&input);
    let id = session.as_deref().unwrap_or("");
    safe_ai_skill::report::record_start(&dir, id, &cwd, now);
    if is_shown {
        if let Some(text) = joined([
            safe_ai_skill::env::schema_tip(&cwd, &dir.path),
            safe_ai_skill::report::recap(&dir, id, &cwd, now),
        ]) {
            if !res.system_message.is_empty() {
                res.system_message.push('\n');
            }
            res.system_message.push_str(&text);
        }
    }

    // Confirmation codes (1.0 grants kept as requests, requests made from a terminal): the
    // user's systemMessage only, ahead of the report, which is shortened to keep the message
    // bounded. The clock is read again so the requests the migration and the sandbox sync above
    // just made are announced. Never under Codex: a code is confirmed through Claude Code's
    // UserPromptSubmit hook, and announcing it here would only spend it. Nor where the user would not
    // see it.
    //
    // Before them, a project that looks like Solana work while the Solana rules are off gets how to
    // turn them on, once, and then the refusals the user has not been told of (a headless run's, an
    // earlier session's). Neither where the message is not shown, so that it is not spent there.
    if is_shown && !effective.solana() {
        if let Some(hint) = solana::session_hint(&dir, &root, &cwd) {
            if !res.system_message.is_empty() {
                res.system_message.push('\n');
            }
            res.system_message.push_str(&hint);
        }
    }
    if is_shown {
        if let Some(refused) = waiting_refusals(&input, &dir) {
            if !res.system_message.is_empty() {
                res.system_message.push('\n');
            }
            res.system_message.push_str(&refused);
        }
    }
    if !adapt::is_codex() && is_shown {
        if let Some(codes) = announce(&dir, now_secs(), hook_session(&input).as_deref()) {
            res.system_message = confirm::announcement_first(&codes, &res.system_message);
        }
    }

    if let Some(out) = res.hook_output() {
        print_json(&out);
    }
    ExitCode::SUCCESS
}

/// `verify approve <name|path>` / `verify trust <path>`: create a pending request and print its
/// id, never a code. Nothing changes until the user types the code safe-ai-skill shows them as
/// their next prompt; the UserPromptSubmit hook then applies it
/// ([`verify::apply_confirmed`]).
fn cmd_verify_request(action: &str, target: &str) -> ExitCode {
    let command = format!("verify {action}");
    if target.is_empty() {
        let usage = if action == "trust" {
            "usage: verify trust <pack dir>"
        } else {
            "usage: verify approve <skill-name | pack dir | --drifted>"
        };
        print_json(&serde_json::json!({
            "command": command,
            "status": "error",
            "error": usage,
        }));
        return ExitCode::SUCCESS;
    }
    let cwd = process_cwd();
    let Some(dir) = cli_state_dir(&command, &cwd) else {
        return ExitCode::FAILURE;
    };
    let request = if action == "trust" {
        verify::request_trust(&dir, Path::new(target))
    } else {
        let project = verify::project_root(&cwd);
        let effective = load_effective_policy(&project, &dir);
        verify::request_approve(&dir, &cwd, target, &effective)
    };
    match request {
        Ok(req) => {
            audit_event(
                &dir.path,
                &format!("verify_{action}_requested"),
                "pending",
                &format!("target={target}"),
            );
            // The request id only: the code reaches the user alone, in a hook `systemMessage`.
            let message = format!(
                "Pending request {} created: {}. Nothing has changed yet. safe-ai-skill will show \
                 YOU (not the agent) a confirmation code; type it as your entire next prompt in \
                 Claude Code to approve (valid {} minutes after it is shown).",
                req.id,
                req.summary,
                confirm::TTL_SECS / 60
            );
            let _ = writeln!(std::io::stderr(), "{message}");
            print_json(&serde_json::json!({
                "command": command,
                "status": "pending",
                "target": target,
                "request": req.id,
                "summary": req.summary,
                "data_dir_trusted": dir.trusted,
                "message": message,
            }));
        }
        Err(e) => {
            print_json(&serde_json::json!({
                "command": command,
                "status": "error",
                "target": target,
                "error": e.to_string(),
            }));
        }
    }
    ExitCode::SUCCESS
}

/// `add`'s usage line.
const ADD_USAGE: &str = "usage: add skill|mcp|repo <source> [--yes] [--force] [--offline]";

fn cmd_add(rest: &[String]) -> ExitCode {
    let (kind, source) = match add_args(rest) {
        Ok(parsed) => parsed,
        Err(problem) => return add_usage_error(&problem),
    };
    let kind_label = kind.label();
    // `add` grades a source before it is installed, so its network steps are allowed: npm /
    // GitHub lookups resolve a moving source to the version it grades and osv.dev grades that
    // version; `--offline` turns them off. It pins nothing and runs nothing, so the agent may run
    // it too.
    let online = !rest.iter().any(|a| a == "--offline");
    let confirm = Confirm::from_args(rest);
    let force = confirm.yes;

    let cwd = process_cwd();
    let Some(dir) = cli_state_dir("add", &cwd) else {
        return ExitCode::FAILURE;
    };

    // The project catalog entry the source names: by its id, or by what the source resolves to
    // (any spelling of the entry's npm package or GitHub repository), online or offline.
    let policy = load_effective_policy(&cwd, &dir);
    let plugin_data = dir.path;
    let (reg_path, catalog) = project_catalog(&cwd, &policy);
    let catalog = match catalog {
        Ok(reg) => catalog_match(source, &reg, &policy),
        Err(error) => {
            print_json(&serde_json::json!({
                "command": "add",
                "kind": kind_label,
                "source": source,
                "status": "error",
                "registry_path": reg_path.display().to_string(),
                "error": error,
                "reason": "the project catalog could not be read",
                "proceed": false,
                "run": serde_json::Value::Null,
            }));
            return ExitCode::FAILURE;
        }
    };

    // Catalog high-risk gate (runs BEFORE the verify/install pipeline). If the target resolves
    // to a known high-risk registry entry (`phantom-mcp` wallet signing, `x402-proxy-mcp` key
    // custody, …), force the class decision (`ask`/`deny`) and refuse to emit the install
    // command — the verify pipeline never even runs. A `deny` blocks outright; an `ask` holds
    // unless `--yes`.
    if let Some((entry, (risk_class, decision))) = catalog
        .as_ref()
        .and_then(|m| m.high_risk.map(|class| (m, class)))
    {
        let entry_id = &entry.id;
        let blocked = decision == "deny" || (decision == "ask" && !force);
        if blocked {
            audit_event(
                &plugin_data,
                "add_high_risk_gate",
                decision,
                &format!("id={entry_id} class={risk_class} source={source}"),
            );
            print_json(&serde_json::json!({
                "command": "add",
                "kind": kind_label,
                "source": source,
                "verdict": "high_risk",
                "status": if decision == "deny" { "high_risk_deny" } else { "high_risk_ask" },
                "risk_class": risk_class,
                "decision": decision,
                "entry_id": entry_id,
                "catalog_source": entry.source,
                "reason": high_risk_add_reason(risk_class, entry_id),
                "proceed": false,
                "run": serde_json::Value::Null,
            }));
            return ExitCode::SUCCESS;
        }
        // `ask` + `--yes`: the user explicitly confirmed; record it and fall through to verify.
        audit_event(
            &plugin_data,
            "add_high_risk_confirm",
            "ask",
            &format!("id={entry_id} class={risk_class} source={source} confirmed=true"),
        );
    }

    // A catalog id is graded and installed as its entry's own source, never as a package that
    // happens to carry the id as its name.
    let graded: &str = match &catalog {
        Some(entry) if entry.by_id => &entry.source,
        _ => source,
    };

    // A local directory (a path, or a name that is a directory here), whatever the kind → the
    // sweep's rule engine at the current tier; any other source → its provenance (+ osv).
    let local = verify::expand_home(graded);
    let add_error = |e: String| {
        print_json(&serde_json::json!({
            "command": "add",
            "kind": kind_label,
            "source": source,
            "status": "error",
            "error": e,
        }));
        ExitCode::FAILURE
    };
    let path_shaped =
        verify::provenance::classify_source(graded) == verify::provenance::SourceKind::Local;
    let is_local = path_shaped || local.is_dir();
    if is_local && !local.is_dir() {
        return add_error(if local.exists() {
            format!("{graded}: not a directory")
        } else {
            format!("{graded}: no such local directory")
        });
    }
    // A bare name that is also a directory here is graded as that directory.
    let source_note = (is_local && !path_shaped).then(|| {
        format!(
            "`{graded}` is a directory here, so it was graded as that local directory, not as a \
             package or repository; write `./{graded}` to say so, or run add from another \
             directory to check the package or repository"
        )
    });
    let mut checked: Option<verify::check::Check> = None;
    let (resolved, report, install) = if is_local {
        let ctx = check_context().for_install();
        match verify::check::check_dir(&local, graded, &ctx) {
            Ok(check) => checked = Some(check),
            Err(e) => return add_error(e),
        }
        let resolved = verify::provenance::Resolved::local(graded);
        let install = verify::install_command(kind, &resolved, graded);
        (resolved, verify::Report::default(), install)
    } else {
        verify::pipeline_add(kind, graded, online)
    };

    let verdict = match &checked {
        Some(check) => check.verdict.max(verify::verdict(&report)),
        None => verify::verdict(&report),
    };
    let provenance: Vec<serde_json::Value> = report
        .findings
        .iter()
        .map(|f| {
            serde_json::json!({
                "severity": verify::severity_label(f.severity),
                "kind": f.kind,
                "detail": f.detail,
            })
        })
        .collect();

    // A pack the tier denies, or a combination BLOCK at any tier, proceeds only with `--force`.
    let pack_blocked = checked
        .as_ref()
        .is_some_and(|c| c.state == verify::state::PackStatus::Blocked);
    // A provenance BLOCK (or an npm/URL source's) is never overridden.
    let source_blocked = verify::verdict(&report) == verify::Verdict::Block;
    let (status, proceed) =
        if verdict == verify::Verdict::Block && (source_blocked || checked.is_none()) {
            ("blocked", false)
        } else if pack_blocked || verdict == verify::Verdict::Block {
            if confirm.force {
                ("force_proceed", true)
            } else {
                ("blocked", false)
            }
        } else if verdict == verify::Verdict::Warn {
            // Warn proceeds only with an explicit confirm flag; default is the safe refusal.
            if force {
                ("warn_proceed", true)
            } else {
                ("warn_hold", false)
            }
        } else {
            ("pass", true)
        };

    if proceed {
        audit_event(
            &plugin_data,
            "add_approve",
            "add",
            &format!(
                "kind={kind_label} source={graded} verdict={} pin={}",
                verdict.label(),
                resolved.pin
            ),
        );
    }

    let run = install.run.as_deref().filter(|_| proceed);
    let pin = (!resolved.pin.is_empty()).then_some(resolved.pin.as_str());
    let mut out = serde_json::json!({
        "command": "add",
        "kind": kind_label,
        "source": source,
        "source_kind": resolved.kind,
        "pin": pin,
        "verdict": verdict.label(),
        "status": status,
        "proceed": proceed,
        "run": run,
    });
    if let Some(map) = out.as_object_mut() {
        if let Some(note) = &install.note {
            map.insert("run_note".into(), serde_json::json!(note));
        }
        if let Some(note) = &source_note {
            map.insert("source_note".into(), serde_json::json!(note));
        }
        if let Some(entry) = &catalog {
            map.insert("catalog_entry".into(), serde_json::json!(entry.id));
            map.insert("catalog_source".into(), serde_json::json!(entry.source));
        }
        match &checked {
            // The pack: the sweep's state, findings and report; the source: its provenance.
            Some(check) => {
                map.insert("state".into(), serde_json::json!(check.state.label()));
                map.insert("reason".into(), reason_json(check.reason));
                map.insert("findings".into(), serde_json::json!(check.findings));
                map.insert("report".into(), serde_json::json!(check.report));
                map.insert("provenance".into(), serde_json::json!(provenance));
            }
            None => {
                map.insert("findings".into(), serde_json::json!(provenance));
            }
        }
    }
    print_json(&out);
    ExitCode::SUCCESS
}

/// `add`'s kind and source: the first two arguments that are not flags. Flags (`--yes`,
/// `--force`, `--offline`) may come anywhere; anything else is a usage problem, and so is a
/// source with whitespace or control characters around it (or whitespace inside anything but a
/// local path), or starting with `-`.
fn add_args(rest: &[String]) -> Result<(verify::AddKind, &str), String> {
    let mut words = Vec::new();
    for arg in rest {
        match arg.as_str() {
            "--yes" | "--force" | "--offline" => {}
            flag if flag.starts_with('-') => return Err(format!("unknown flag `{flag}`")),
            word => words.push(word),
        }
    }
    let Some((&kind, rest)) = words.split_first() else {
        return Err("missing kind and source".to_string());
    };
    let Some(kind) = verify::AddKind::parse(kind) else {
        return Err(format!("unknown kind `{kind}`"));
    };
    let source = match rest {
        [source] if !source.trim().is_empty() => *source,
        [] | [_] => return Err("missing source".to_string()),
        [_, extra, ..] => return Err(format!("unexpected argument `{extra}`")),
    };
    // One exact string is graded and printed, so nothing around it may be trimmed away.
    if source.trim() != source || source.chars().any(char::is_control) {
        return Err(format!(
            "a source cannot start or end with whitespace or hold control characters: {source:?}"
        ));
    }
    if source.starts_with('-') {
        return Err(format!("a source cannot start with `-`: `{source}`"));
    }
    // Only a local path may hold a space (`./My Skills`); a package, URL or `owner/repo` never.
    let path_shaped =
        verify::provenance::classify_source(source) == verify::provenance::SourceKind::Local;
    if !path_shaped && source.contains(char::is_whitespace) {
        return Err(format!(
            "a package, URL or repository cannot contain whitespace (for a local directory, \
             write ./{source}): {source:?}"
        ));
    }
    Ok((kind, source))
}

/// A malformed `add` command line: the problem and [`ADD_USAGE`] on stderr and in the JSON
/// error, exit 3 like an unknown subcommand.
fn add_usage_error(problem: &str) -> ExitCode {
    let error = format!("{problem}; {ADD_USAGE}");
    let _ = writeln!(std::io::stderr(), "safe-ai-skill: add: {error}");
    print_json(&serde_json::json!({
        "command": "add",
        "status": "error",
        "error": error,
    }));
    ExitCode::from(EXIT_USAGE)
}

/// The project catalog entry an `add` source names.
struct CatalogMatch {
    /// The entry's catalog id.
    id: String,
    /// The entry's own `source` (trimmed).
    source: String,
    /// Named by its id, so the source to grade and install is [`CatalogMatch::source`].
    by_id: bool,
    /// `(class kind, forced decision)` when the entry is high-risk.
    high_risk: Option<(&'static str, &'static str)>,
}

/// Resolve relative catalog paths in the same project that supplied the policy.
/// Only a missing file means the project has no entries.
fn project_catalog(cwd: &Path, policy: &Policy) -> (PathBuf, Result<registry::Registry, String>) {
    let path = tier::session_root(cwd).join(&policy.catalog.registry_path);
    let result = registry::Registry::load(&path)
        .map_err(|error| format!("could not read {}: {error}", path.display()));
    (path, result)
}

/// Match an add target against the project catalog and classify it. Find
/// the entries `source` names: by exact `id`, by exact `source`, or by resolved identity
/// ([`verify::provenance::identity`]: the same npm package or GitHub repository however it is
/// spelled — bare name, `name@version`, `npm:`, an npmjs.com URL, any GitHub URL form or the
/// `owner/repo` shorthand). A high-risk match (per [`registry::Registry::high_risk`]) wins over
/// an ordinary one and carries its forced `ask`/`deny` from
/// [`registry::Registry::decision_for_kind`]. `None` when there is no catalog or no match.
fn catalog_match(source: &str, reg: &registry::Registry, policy: &Policy) -> Option<CatalogMatch> {
    let wanted = verify::provenance::identity(source);
    let mut first = None;
    for entry in &reg.entries {
        let entry_source = entry.source.trim();
        let by_id = entry.id == source;
        let named = by_id
            || entry_source == source
            || (wanted.is_some() && verify::provenance::identity(entry_source) == wanted);
        if !named {
            continue;
        }
        let high_risk = registry::Registry::high_risk(entry, policy).map(|kind| {
            let decision = registry::Registry::decision_for_kind(policy, &kind).unwrap_or("ask");
            (intern_class(&kind), intern_decision(decision))
        });
        let found = CatalogMatch {
            id: entry.id.clone(),
            source: entry_source.to_string(),
            by_id,
            high_risk,
        };
        if found.high_risk.is_some() {
            return Some(found);
        }
        first.get_or_insert(found);
    }
    first
}

/// Map a class kind string to a stable `&'static str` (falls back to a generic label).
fn intern_class(kind: &str) -> &'static str {
    match kind {
        "wallet_signing" => "wallet_signing",
        "key_custody" => "key_custody",
        "installer_script" => "installer_script",
        _ => "high_risk",
    }
}

/// Map a forced-decision string to a stable `&'static str` (`deny` only when explicit).
fn intern_decision(decision: &str) -> &'static str {
    match decision {
        "deny" => "deny",
        _ => "ask",
    }
}

/// A human-readable reason for a high-risk `add` gate.
fn high_risk_add_reason(kind: &str, entry_id: &str) -> String {
    match kind {
        "wallet_signing" => format!(
            "`{entry_id}` is a high-risk wallet-signing catalog entry (can sign/submit transactions) — re-run with --yes to confirm"
        ),
        "key_custody" => format!(
            "`{entry_id}` is a high-risk key-custody catalog entry (holds/derives private keys) — re-run with --yes to confirm"
        ),
        "installer_script" => format!(
            "`{entry_id}` runs a download-and-execute installer (`curl … | bash`) — re-run with --yes to confirm"
        ),
        other => format!(
            "`{entry_id}` is a high-risk catalog entry ({other}) — re-run with --yes to confirm"
        ),
    }
}

/// `install` — hub-agnostic secure skills installer / in-place verifier.
///
/// Grades each skill directory in a LOCAL source as the SessionStart sweep would at the
/// current tier ([`verify::check`]), neutralizes any telemetry preamble in its `SKILL.md`, and
/// installs ONLY the skills that pass. There is NO hardcoded download URL: the remote
/// `skills.tar.gz` tarball path is retired (decision 2026-06-16). The source is always local.
///
/// - `--from <dir-or-tarball>`: install from a local extracted directory or a local
///   `.tar.gz`/`.tgz`. A local directory is used directly; a local tarball is extracted via
///   `tar` (subprocess is acceptable here — `install` is a one-shot user-invoked command, not
///   a gate hot path, so shelling out keeps the binary zero-new-dep).
/// - no `--from`: operate on the current project's `.claude/skills` (verify-in-place) — no
///   download, no copy; each immediate skill subdirectory is scanned and pinned (TOFU) in
///   place. This is the post-`install.sh` audit path for the kit's project layout.
/// - `--home <dir>` (or the `SAFE_AI_SKILL_HOME` env var): write installed skills under
///   `<dir>/.claude/skills` instead of the real `~/.claude/skills`, so a sandboxed test never
///   touches the user's home. `--from`/`--home` are independent and composable. Ignored in the
///   verify-in-place (no `--from`) mode, which never copies.
///
/// Never widens `settings.json`. A skill the tier would deny is held; one with warnings (a HIGH
/// below tier high included) is held unless `--yes`.
fn cmd_install(rest: &[String]) -> ExitCode {
    run_install(rest).unwrap_or_else(|e| cli_error("install", &e))
}

/// Copy and in-place installs use the same writer lock, pinning and failure reporting.
fn run_install(rest: &[String]) -> Result<ExitCode, String> {
    // Reject incomplete flags before choosing a write target, including the in-place fallback.
    let from = flag_arg(rest, "--from")?;
    let home = flag_arg(rest, "--home")?;
    let confirm = Confirm::from_args(rest);
    let Some(plugin_data) = cli_data_dir("install") else {
        return Ok(ExitCode::FAILURE);
    };
    let install_root = from.map(|_| {
        home.map(PathBuf::from)
            .or_else(|| {
                std::env::var("SAFE_AI_SKILL_HOME")
                    .ok()
                    .filter(|v| !v.trim().is_empty())
                    .map(PathBuf::from)
            })
            .map_or_else(
                || verify::expand_home("~/.claude/skills"),
                |h| h.join(".claude").join("skills"),
            )
    });
    let source = if let Some(src) = from {
        verify::expand_home(src)
            .canonicalize()
            .map_err(|e| format!("cannot open --from source {src}: {e}"))?
    } else {
        let root = process_cwd().join(".claude/skills");
        if root.is_symlink() || root.parent().is_some_and(Path::is_symlink) {
            return Err(
                "cannot verify in place through a linked .claude or skills directory".into(),
            );
        }
        if !root.is_dir() {
            return Err(format!(
                "no --from and no project skills dir at {}",
                root.display()
            ));
        }
        root
    };

    // Only a tarball needs a temporary extraction. Keep its original path for the pin.
    let archive;
    let skills_root = if source.is_dir() {
        if from.is_some() {
            let data = resolved_target(&plugin_data)
                .map_err(|e| format!("cannot resolve plugin data folder: {e}"))?;
            if source.components().count() <= data.components().count()
                && install_paths_overlap(&source, &data)
            {
                return Err("cannot store plugin data inside the --from source".into());
            }
        }
        &source
    } else if from.is_some() && source.is_file() {
        archive = InstallStage::extract(&source)?;
        &archive.path
    } else {
        return Err(format!(
            "expected a directory or tarball: {}",
            source.display()
        ));
    };
    // Discovery must also wait for an earlier swap: it can otherwise see the backup
    // instead of the pack an in-place install is meant to verify.
    let discover = || {
        skill_dirs_under(skills_root)
            .map_err(|e| format!("cannot list skills in {}: {e}", skills_root.display()))
    };
    let mut pins = match verify::lockfile::load_strict(&plugin_data) {
        Ok(pins) => pins,
        // A directory here also makes the final rename impossible. Report the unsaved
        // names up front, without editing any packs or pretending the lockfile is empty.
        Err(e) if e.kind() == std::io::ErrorKind::IsADirectory => {
            let packs = discover()?;
            let names: Vec<_> = packs.iter().map(|(name, _)| name).collect();
            print_json(&serde_json::json!({
                "command": "install", "status": "partial", "unpinned": names,
                "error": format!("cannot save lockfile.json: {e}. No packs changed."),
            }));
            return Ok(ExitCode::FAILURE);
        }
        Err(e) => return Err(format!("cannot load lockfile.json for install: {e}")),
    };
    let packs = discover()?;
    let destination = install_root
        .as_deref()
        .map(|root| install_target(root, &source, skills_root, &packs))
        .transpose()?;
    if let Some(root) = &destination {
        std::fs::create_dir_all(root)
            .map_err(|e| format!("cannot create install root {}: {e}", root.display()))?;
    }

    let mut completed = Vec::new();
    let mut held = Vec::new();
    let mut failed = Vec::new();
    let mut flagged = Vec::new();
    let mut kept = Vec::new();
    let ctx = check_context().for_install();
    let user_skills = verify::expand_home("~/.claude/skills");
    for (name, dir) in packs {
        // The v1 lockfile has only one slot per name. A project pack cannot claim the
        // slot that keeps a different user pack in the sweep. Rechecking the actual
        // user pack in place preserves its original install source and marker.
        let prior_source = if destination.is_none() {
            pins.installed_source(&name, &user_skills)
        } else {
            None
        };
        if prior_source.is_some() && !same_install_path(&dir, &user_skills.join(&name)) {
            failed.push(serde_json::json!({
                "skill": name,
                "error": "this name already pins a different installed user pack. Rename the project pack or use verify check to grade it without pinning.",
            }));
            continue;
        }
        let dest = destination.as_ref().map(|root| root.join(&name));
        let check = match install_pack(
            &dir,
            dest.as_deref(),
            &name,
            &ctx,
            confirm,
            &mut flagged,
            &mut kept,
        ) {
            Ok(check) => check,
            Err(entry) => {
                if entry.get("error").is_some() {
                    failed.push(entry);
                } else {
                    held.push(entry);
                }
                continue;
            }
        };
        let (installed, origin) = if let Some(dest) = dest {
            (dest, verify::lockfile::ORIGIN_INSTALL)
        } else if prior_source.is_some() {
            (dir, verify::lockfile::ORIGIN_INSTALL)
        } else {
            (dir, verify::lockfile::ORIGIN_IN_PLACE)
        };
        pins.pin_skill(
            &name,
            verify::lockfile::SkillPin {
                sha256: verify::lockfile::hash_tree(&installed),
                source: prior_source.unwrap_or_else(|| source.display().to_string()),
                verified_at: now_secs(),
                scan: pin_scan(check.state).to_string(),
                origin: origin.to_string(),
            },
        );
        completed.push(name);
    }

    let pin_error = if completed.is_empty() {
        drop(pins);
        None
    } else {
        pins.save().err()
    };
    let partial = !failed.is_empty() || pin_error.is_some();
    let mut result = serde_json::json!({
        "command": "install",
        "status": if partial { "partial" } else { "done" },
        "held": held, "flagged": flagged, "not_neutralized": kept,
    });
    if !failed.is_empty() {
        result["failed"] = serde_json::json!(failed);
    }
    if let Some(e) = &pin_error {
        result["unpinned"] = serde_json::json!(completed);
        result["error"] = serde_json::json!(format!("cannot save lockfile.json: {e}"));
    }
    let (action, field) = if let Some(root) = install_root {
        result["install_root"] = serde_json::json!(root.display().to_string());
        ("install", "installed")
    } else {
        result["mode"] = serde_json::json!("verify_in_place");
        result["skills_root"] = serde_json::json!(skills_root.display().to_string());
        ("verify_in_place", "verified")
    };
    let mut summary = format!("{field}={} held={}", completed.len(), held.len());
    if partial {
        summary.push_str(&format!(
            " failed={} unpinned={}",
            failed.len(),
            if pin_error.is_some() {
                completed.len()
            } else {
                0
            }
        ));
    }
    audit_event(&plugin_data, "install", action, &summary);
    result[field] = serde_json::json!(completed);
    print_json(&result);
    Ok(if partial {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    })
}

/// `registry verify|list` — opt-in catalog audit / listing.
///
/// Loads the project `.claude/skills/skill-registry.json` (path from
/// `policy.catalog.registry_path`) via [`registry::Registry::load`] and either:
/// - `list`: prints every entry with its opt-in status and derived `risk_class`; or
/// - `verify`: additionally resolves each high-risk entry to its forced class decision
///   (`ask`/`deny`) via [`registry::Registry::decision_for_kind`] and writes one audit entry
///   per high-risk entry so the catalog's dangerous opt-ins (`phantom-mcp`, `x402-proxy-mcp`,
///   …) leave a loud record.
///
/// A missing registry file degrades to an empty catalog (count 0), so both actions are safe to
/// run on a project that has not opted into the catalog.
fn cmd_registry(rest: &[String]) -> ExitCode {
    let action = rest.first().map(String::as_str).unwrap_or("list");
    let cwd = process_cwd();
    let Some(dir) = cli_state_dir("registry", &cwd) else {
        return ExitCode::FAILURE;
    };
    let plugin_data = dir.path.clone();
    let policy = load_effective_policy(&cwd, &dir);

    if action != "verify" && action != "list" {
        print_json(&serde_json::json!({
            "command": "registry",
            "status": "error",
            "error": "usage: registry verify|list",
        }));
        return ExitCode::SUCCESS;
    }

    let (reg_path, result) = project_catalog(&cwd, &policy);
    let reg = match result {
        Ok(reg) => reg,
        Err(error) => {
            print_json(&serde_json::json!({
                "command": "registry",
                "action": action,
                "status": "error",
                "registry_path": reg_path.display().to_string(),
                "error": error,
            }));
            return ExitCode::FAILURE;
        }
    };
    let auditing = action == "verify";
    let mut high_risk_count = 0usize;
    let entries: Vec<serde_json::Value> = reg
        .entries
        .iter()
        .map(|e| {
            let risk = registry::Registry::high_risk(e, &policy);
            // `verify` surfaces the forced class decision (ask/deny) and audits the entry.
            let decision = risk
                .as_deref()
                .and_then(|kind| registry::Registry::decision_for_kind(&policy, kind));
            if auditing && risk.is_some() {
                high_risk_count += 1;
                audit_event(
                    &plugin_data,
                    "registry_high_risk",
                    decision.unwrap_or("ask"),
                    &format!(
                        "id={} class={} opt_in={}",
                        e.id,
                        risk.as_deref().unwrap_or(""),
                        e.is_opt_in()
                    ),
                );
            }
            serde_json::json!({
                "id": e.id,
                "title": e.title,
                "category": e.category,
                "opt_in": e.is_opt_in(),
                "default_installed": e.default_installed,
                "risk_class": risk,
                "decision": decision,
            })
        })
        .collect();

    print_json(&serde_json::json!({
        "command": "registry",
        "action": action,
        "registry_path": reg_path.display().to_string(),
        "count": entries.len(),
        "high_risk": high_risk_count,
        "entries": entries,
    }));
    ExitCode::SUCCESS
}

/// Immediate child directories that carry a SKILL.md, or all of them for flat archives.
/// A failed listing must not look like a successful install of zero packs.
fn skill_dirs_under(root: &Path) -> std::io::Result<Vec<(String, PathBuf)>> {
    let mut packs = Vec::new();
    let mut other = Vec::new();
    for entry in std::fs::read_dir(root)? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| std::io::Error::other("skill directory name is not UTF-8"))?;
        match path.join("SKILL.md").symlink_metadata() {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => other.push((name, path)),
            // Invalid or unreadable documents must still reach the per-pack error path.
            _ => packs.push((name, path)),
        }
    }
    Ok(if packs.is_empty() { other } else { packs })
}

/// Resolve the existing prefix before creating any missing directories. In particular,
/// an absent .claude/skills beneath the source must stay absent on refusal.
fn resolved_target(root: &Path) -> std::io::Result<PathBuf> {
    let absolute = std::path::absolute(root)?;
    let mut parent = absolute.as_path();
    while let Err(e) = std::fs::symlink_metadata(parent) {
        if e.kind() != std::io::ErrorKind::NotFound || parent.file_name().is_none() {
            return Err(e);
        }
        parent = parent.parent().ok_or(e)?;
    }
    let mut resolved = parent.canonicalize()?;
    if parent != absolute {
        let tail = absolute
            .strip_prefix(parent)
            .map_err(std::io::Error::other)?;
        resolved.push(tail);
    }
    Ok(resolved)
}

/// Canonical spellings can still differ in case or Unicode normalization. Compare the
/// existing directory at the matching depth as well, even when the destination tail
/// has yet to be created. Directory identity keeps distinct case-sensitive names valid.
fn install_paths_overlap(a: &Path, b: &Path) -> bool {
    if a.starts_with(b) || b.starts_with(a) {
        return true;
    }
    let (short, long) = if a.components().count() <= b.components().count() {
        (a, b)
    } else {
        (b, a)
    };
    let prefix: PathBuf = long.components().take(short.components().count()).collect();
    same_install_path(short, &prefix)
}

fn same_install_path(a: &Path, b: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(left), Ok(right)) = (a.metadata(), b.metadata()) {
            return left.dev() == right.dev() && left.ino() == right.ino();
        }
        false
    }
    #[cfg(not(unix))]
    {
        let resolve = |path: &Path| {
            path.canonicalize()
                .unwrap_or_else(|_| path.to_path_buf())
                .to_string_lossy()
                .to_lowercase()
        };
        resolve(a) == resolve(b)
    }
}

/// Preflight the entire batch. A link at an individual pack can alias the other tree
/// even when the two roots are disjoint.
fn install_target(
    root: &Path,
    source: &Path,
    skills_root: &Path,
    packs: &[(String, PathBuf)],
) -> Result<PathBuf, String> {
    let target = resolved_target(root)
        .map_err(|e| format!("cannot resolve install root {}: {e}", root.display()))?;
    for tree in [source, skills_root] {
        if install_paths_overlap(tree, &target) {
            return Err(format!(
                "--from and install root overlap: {} and {}",
                tree.display(),
                root.display()
            ));
        }
    }
    for (name, dir) in packs {
        let dest = target.join(name);
        if dir.is_symlink()
            || dir.join("SKILL.md").is_symlink()
            || dest.is_symlink()
            || install_paths_overlap(dir, &dest)
        {
            return Err(format!(
                "refusing a linked or overlapping pack or destination for {name}"
            ));
        }
    }
    Ok(target)
}

/// One exclusively created directory owned by this process. On failed rollback, retain
/// the backup for manual recovery instead of cleaning it up with the partial copy.
struct InstallStage {
    path: PathBuf,
    preserve: bool,
}

impl Drop for InstallStage {
    fn drop(&mut self) {
        if !self.preserve {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}

impl InstallStage {
    fn extract(source: &Path) -> Result<Self, String> {
        let path =
            create_staging_dir().map_err(|e| format!("could not create staging dir: {e}"))?;
        let mut stage = Self {
            path,
            preserve: false,
        };
        let status = std::process::Command::new("tar")
            .arg("-xzf")
            .arg(source)
            .arg("-C")
            .arg(&stage.path)
            .status()
            .map_err(|e| format!("could not run tar: {e}"))?;
        if !status.success() {
            return Err(format!("tar failed with status {status}"));
        }
        stage.path = stage
            .path
            .canonicalize()
            .map_err(|e| format!("cannot resolve tar extraction path: {e}"))?;
        Ok(stage)
    }
}

impl InstallStage {
    fn candidate(&self, name: &str) -> PathBuf {
        self.path.join("new").join(name)
    }

    /// Keep the incoming pack and backup on the destination filesystem. A
    /// separate leaf keeps the real pack name in reports for staged grades.
    fn copy_pack(source: &Path, dest: &Path, name: &str) -> std::io::Result<Self> {
        let path = dest.with_file_name(format!(".{name}.sas-new-{}", std::process::id()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new().mode(0o700).create(&path)?;
        }
        #[cfg(not(unix))]
        std::fs::create_dir(&path)?;
        let stage = Self {
            path,
            preserve: false,
        };
        std::fs::create_dir(stage.path.join("new"))?;
        copy_dir_recursive(source, &stage.candidate(name))?;
        Ok(stage)
    }

    /// Recreate the private copy so a read-only source can still be installed.
    fn write_document(&self, name: &str, cleaned: &str) -> std::io::Result<()> {
        let doc = install_document(&self.candidate(name))?
            .ok_or_else(|| std::io::Error::other("missing staged SKILL.md"))?;
        let permissions = doc.symlink_metadata()?.permissions();
        std::fs::remove_file(&doc)?;
        let mut file = std::fs::File::create_new(&doc)?;
        file.write_all(cleaned.as_bytes())?;
        file.set_permissions(permissions)
    }

    fn replace(mut self, dest: &Path, name: &str) -> std::io::Result<()> {
        let new = self.candidate(name);
        let old = self.path.join("old");
        let replaced = match std::fs::symlink_metadata(dest) {
            Ok(meta) if meta.is_dir() => {
                std::fs::rename(dest, &old)?;
                true
            }
            Ok(_) => return Err(std::io::Error::other("destination is not a directory")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => return Err(e),
        };

        #[cfg(feature = "test-hooks")]
        if let Some(path) = std::env::var_os("SAFE_AI_SKILL_TEST_INSTALL_PAUSE").map(PathBuf::from)
        {
            let _ = std::fs::write(path.with_extension("ready"), "");
            let start = std::time::Instant::now();
            while path.exists() && start.elapsed() < Duration::from_secs(5) {
                std::thread::sleep(Duration::from_millis(5));
            }
        }

        if let Err(e) = std::fs::rename(new, dest) {
            if replaced {
                if let Err(restore) = std::fs::rename(&old, dest) {
                    self.preserve = true;
                    return Err(std::io::Error::other(format!(
                        "{e}. Could not restore previous pack ({restore}). Backup kept at {}",
                        old.display()
                    )));
                }
            }
            return Err(e);
        }
        Ok(())
    }
}

/// Copy into a fresh directory, never following links or reusing an existing target.
fn copy_dir_recursive(src: &Path, dst: &Path) -> std::io::Result<()> {
    std::fs::create_dir(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        let ft = entry.file_type()?;
        if ft.is_dir() {
            copy_dir_recursive(&from, &to)?;
        } else if ft.is_file() {
            std::fs::copy(&from, &to)?;
        }
        // Symlinks are intentionally skipped (avoid escaping the install root).
    }
    Ok(())
}

fn cmd_session(rest: &[String]) -> ExitCode {
    let action = rest.first().map(String::as_str).unwrap_or("status");
    let Some(dir) = cli_state_dir("session", &process_cwd()) else {
        return ExitCode::FAILURE;
    };
    let result = match action {
        "init" => {
            let supplied = match &rest[1..] {
                [] => None,
                [flag, amount] if flag == "--cap" => Some(amount),
                _ => return cli_error("session", "expected session init [--cap <SOL>]"),
            };
            let cap = match supplied {
                Some(amount) => match session::parse_cap_lamports(amount) {
                    Ok(cap) => cap,
                    Err(e) => return cli_error("session", &e.to_string()),
                },
                None => 0,
            };
            session::init_lamports(cap, &dir).map(|summary| {
                if supplied.is_none() {
                    format!("No --cap supplied. The session cap is 0 SOL.\n{summary}")
                } else {
                    summary
                }
            })
        }
        _ => session::status(&dir),
    };
    match result {
        Ok(result) => {
            let out = serde_json::json!({"command": "session", "action": action, "result": result});
            print_json(&out);
            ExitCode::SUCCESS
        }
        Err(e) => cli_error("session", &e.to_string()),
    }
}

/// A CLI argument error: JSON on stdout, exit 1.
fn cli_error(command: &str, error: &str) -> ExitCode {
    print_json(&serde_json::json!({
        "command": command,
        "status": "error",
        "error": error,
    }));
    ExitCode::FAILURE
}

/// Park a relaxing action for confirmation. The output names the request but
/// carries **no code**: safe-ai-skill shows the code to the user alone, in a `systemMessage`
/// (the PostToolUse `pending-notice` hook, or the next prompt or session start).
fn park_pending(
    command: &str,
    dir: &DataDir,
    kind: PendingKind,
    summary: &str,
    payload: serde_json::Value,
    note: Option<&str>,
) -> ExitCode {
    let id = match confirm::create_pending(dir, kind, summary, payload) {
        Ok(id) => id,
        Err(e) => return cli_error(command, &format!("could not record the request: {e}")),
    };
    let minutes = confirm::TTL_SECS / 60;
    let mut message = format!(
        "Pending request {id} created: {summary}. Nothing has changed yet. safe-ai-skill will \
         show YOU (not the agent) a confirmation code; type it as your entire next prompt in \
         Claude Code to approve (valid {minutes} minutes after it is shown)."
    );
    if !dir.trusted {
        message.push_str(
            " Warning: the plugin data dir is not in a trusted location, so this will not take \
             effect even once confirmed.",
        );
    }
    let _ = writeln!(std::io::stderr(), "{message}");
    audit_event(&dir.path, kind_label(kind), "pending", summary);
    let mut out = serde_json::json!({
        "command": command,
        "status": "pending",
        "request": id.as_str(),
        "summary": summary,
        "data_dir_trusted": dir.trusted,
        "message": message,
    });
    if let Some(note) = note {
        let _ = writeln!(std::io::stderr(), "Note: {note}");
        out["note"] = serde_json::Value::from(note);
    }
    print_json(&out);
    ExitCode::SUCCESS
}

/// Audit classification of a pending kind.
fn kind_label(kind: PendingKind) -> &'static str {
    match kind {
        PendingKind::Grant => "grant_create",
        PendingKind::Mode | PendingKind::Tier | PendingKind::Firewall => "tier_set",
        PendingKind::Trust => "verify_trust",
        PendingKind::Approve => "verify_approve",
    }
}

/// `allow --scope <s> --for <dur> [--max-tx N] [--budget N] [--programs a,b] [--to a,b]
/// [--danger]` — request a grant. It is only parked; the user confirms it with the prompt
/// nonce. An unknown scope (including the removed `other`) is an error.
fn cmd_allow(rest: &[String]) -> ExitCode {
    let scope = flag_value(rest, "--scope").unwrap_or_default();
    let for_dur = flag_value(rest, "--for").unwrap_or_default();
    let amount = |flag: &str| -> Result<f64, String> {
        match flag_value(rest, flag) {
            None => Ok(0.0),
            Some(v) => v
                .parse::<f64>()
                .map_err(|_| format!("{flag}: expected a SOL amount")),
        }
    };
    let (max_tx, budget) = match (amount("--max-tx"), amount("--budget")) {
        (Ok(m), Ok(b)) => (m, b),
        (Err(e), _) | (_, Err(e)) => return cli_error("allow", &e),
    };
    let programs = flag_value(rest, "--programs").unwrap_or_default();
    let to = flag_value(rest, "--to").unwrap_or_default();
    let danger = rest.iter().any(|a| a == "--danger");

    let request = match grants::GrantRequest::from_args(
        &scope, &for_dur, max_tx, budget, &programs, &to, danger,
    ) {
        Ok(r) => r,
        Err(e) => return cli_error("allow", &e),
    };
    let payload = match serde_json::to_value(&request) {
        Ok(v) => v,
        Err(e) => return cli_error("allow", &e.to_string()),
    };
    let Some(dir) = cli_state_dir("allow", &process_cwd()) else {
        return ExitCode::FAILURE;
    };
    park_pending(
        "allow",
        &dir,
        PendingKind::Grant,
        &request.summary(),
        payload,
        request.limits_note().as_deref(),
    )
}

/// `mode [<name>]` — deprecated alias of [`cmd_tier`] (profile names are tier aliases).
fn cmd_mode(rest: &[String]) -> ExitCode {
    let _ = writeln!(
        std::io::stderr(),
        "safe-ai-skill: `mode` is deprecated; use `safe-ai-skill tier` (strict/autopilot = \
         relaxed, paranoid = high)."
    );
    cmd_tier(rest)
}

/// `tier [<name>] [--project] [--env-read deny|tier] | --clear [--project]` — show the tier (no
/// argument), or change the user's choice in `tier.json`. Raising the tier or
/// tightening `env_read` to `deny` applies at once; lowering, or loosening it back to `tier`, is
/// parked for the user's whole-prompt confirmation (the code reaches the user alone).
fn cmd_tier(rest: &[String]) -> ExitCode {
    let cwd = process_cwd();
    let Some(dir) = cli_state_dir("tier", &cwd) else {
        return ExitCode::FAILURE;
    };
    let mut name: Option<&str> = None;
    let mut env_read: Option<EnvRead> = None;
    let (mut project, mut clear) = (false, false);
    let mut args = rest.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--project" => project = true,
            "--clear" => clear = true,
            "--env-read" => {
                match args.next() {
                    Some(v) if EnvRead::is_retired(v) => return cli_error(
                        "tier",
                        &format!("--env-read ask was removed in 1.2.0. {} --env-read deny denies reads at every tier.", policy::ENV_READ_RULES),
                    ),
                    Some(v) => match EnvRead::parse(v) {
                        Some(v) => env_read = Some(v),
                        None => return cli_error("tier", "--env-read: expected deny|tier"),
                    },
                    None => return cli_error("tier", "--env-read: expected deny|tier"),
                }
            }
            a if a.starts_with('-') || name.is_some() => {
                return cli_error(
                    "tier",
                    "usage: tier [<off|relaxed|medium|high>] [--project] [--env-read deny|tier] \
                     | tier --clear [--project]",
                )
            }
            a => name = Some(a),
        }
    }
    let tier = match name.map(Tier::parse) {
        Some(None) => return cli_error("tier", &tierstate::unknown_tier().to_string()),
        Some(Some(t)) => Some(t),
        None => None,
    };
    if clear && (tier.is_some() || env_read.is_some()) {
        return cli_error("tier", "--clear takes no tier or --env-read");
    }
    if tier.is_none() && env_read.is_none() && !clear {
        return print_tier(&cwd, &dir, "tier");
    }
    let root = tier::project_root(&cwd);
    let change = tierstate::Change {
        project: project.then(|| tierstate::root_key(&root)),
        tier,
        env_read,
        clear,
    };
    let summary = tierstate::summary(&change);
    match tierstate::plan(&dir, &change) {
        Plan::NeedsConfirm => park_pending(
            "tier",
            &dir,
            PendingKind::Tier,
            &summary,
            tierstate::to_payload(&change),
            None,
        ),
        Plan::NoChange => {
            print_json(&serde_json::json!({
                "command": "tier",
                "status": "unchanged",
                "summary": summary,
            }));
            ExitCode::SUCCESS
        }
        Plan::Immediate => match tierstate::apply_with_status(&dir, &change, now_secs()) {
            Ok(status) => {
                let summary = match status.warning() {
                    Some(warning) => format!("{summary}. {warning}"),
                    None => summary,
                };
                audit_event(&dir.path, "tier_set", "tier", &summary);
                let (effective, resolution) = load_runtime(&cwd, &dir);
                print_json(&serde_json::json!({
                    "command": "tier",
                    "status": "set",
                    "summary": summary,
                    "tier": resolution.tier.label(),
                    "line": notice::tier_line(&resolution, &effective.runtime),
                    "data_dir_trusted": dir.trusted,
                }));
                ExitCode::SUCCESS
            }
            Err(e) => cli_error("tier", &e.to_string()),
        },
    }
}

/// `firewall apply [<tier>] [--project] [--dry-run] | show | check` — the Claude Code sandbox and
/// permission block safe-ai-skill owns in `.claude/settings.local.json`. Raising applies at
/// once; lowering is parked for the user's whole-prompt confirmation, like `tier`.
fn cmd_firewall(rest: &[String]) -> ExitCode {
    let cmd = match firewall::parse_args(rest) {
        Ok(c) => c,
        Err(e) => return cli_error("firewall", &e),
    };
    let cwd = process_cwd();
    let Some(dir) = cli_state_dir("firewall", &cwd) else {
        return ExitCode::FAILURE;
    };
    let effective = load_effective_policy(&cwd, &dir);
    let home = datadir::passwd_home();
    let ctx = firewall::Ctx {
        dir: &dir,
        cwd: &cwd,
        effective: firewall::asked_at(&dir, &cwd, home.as_deref()).tier(),
        home: home.as_deref(),
        now: now_secs(),
        solana: effective.solana(),
    };
    match firewall::run(&cmd, &ctx) {
        firewall::Outcome::Ok(v) => {
            if v["status"] == "applied" {
                let summary = format!("firewall {}", v["tier"].as_str().unwrap_or("?"));
                audit_event(&dir.path, "tier_set", "firewall", &summary);
            }
            if v["status"] == "applied" || v["status"] == "unchanged" {
                make_home_dirs(&dir, &cwd);
            }
            print_json(&v);
            ExitCode::SUCCESS
        }
        firewall::Outcome::Drift(v) => {
            // A half-applied raise changed the tier as a full one does, and may have the block in.
            if v["status"] == "partial" {
                if let Some(tier) = v["tier_recorded"].as_str() {
                    audit_event(
                        &dir.path,
                        "tier_set",
                        "firewall",
                        &format!("firewall {tier}"),
                    );
                }
                if v["block_written"] == true {
                    make_home_dirs(&dir, &cwd);
                }
            }
            print_json(&v);
            ExitCode::FAILURE
        }
        firewall::Outcome::Park { summary, payload } => park_pending(
            "firewall",
            &dir,
            PendingKind::Firewall,
            &summary,
            payload,
            None,
        ),
        firewall::Outcome::Error(e) => cli_error("firewall", &e),
    }
}

/// Print the effective tier for `cwd`: where it comes from, the user's choice, `env_read`,
/// the sandbox state, and every ignored hint.
fn print_tier(cwd: &Path, dir: &DataDir, command: &str) -> ExitCode {
    let (effective, resolution) = load_runtime(cwd, dir);
    print_json(&serde_json::json!({
        "command": command,
        "tier": resolution.tier.label(),
        "source": resolution.source.label(),
        "user": resolution.user.label(),
        "user_source": resolution.user_source.label(),
        "env_read": resolution.env_read.label(),
        "solana": if effective.solana() { "on" } else { "off" },
        "solana_source": resolution.solana.map(|s| s.label()),
        "sandbox": effective.runtime.sandbox.label(),
        "headless": effective.runtime.headless,
        "line": notice::tier_line(&resolution, &effective.runtime),
        "notes": resolution.notes,
        "policy_notes": effective.ignored_overrides,
        "tier_state": tier_state_label(dir),
        "data_dir_trusted": dir.trusted,
    }));
    ExitCode::SUCCESS
}

/// `revoke` — clear every grant (tightening, so it takes effect at once).
fn cmd_revoke() -> ExitCode {
    let Some(dir) = cli_state_dir("revoke", &process_cwd()) else {
        return ExitCode::FAILURE;
    };
    let cleared = match grants::load(&dir) {
        Loaded::Valid(g) => g.grants.len(),
        _ => 0,
    };
    if let Err(e) = grants::save(&dir, &grants::Grants::default()) {
        return cli_error("revoke", &e.to_string());
    }
    audit_event(
        &dir.path,
        "grant_revoke",
        "revoke",
        &format!("cleared={cleared}"),
    );
    print_json(&serde_json::json!({
        "command": "revoke",
        "status": "grants cleared",
        "cleared": cleared,
    }));
    ExitCode::SUCCESS
}

/// The label of a state file's authentication result.
fn state_label<T>(loaded: &Loaded<T>) -> &'static str {
    match loaded {
        Loaded::Valid(_) => "valid",
        Loaded::Missing => "missing",
        Loaded::Tampered => "failed authentication",
    }
}

/// [`state_label`] for `tier.json`, or `deleted` when it was stored before.
fn tier_state_label(dir: &DataDir) -> &'static str {
    if tierstate::deleted(dir) {
        "deleted"
    } else {
        state_label(&tierstate::load(dir))
    }
}

fn cmd_status() -> ExitCode {
    let cwd = process_cwd();
    let Some(dir) = cli_state_dir("status", &cwd) else {
        return ExitCode::FAILURE;
    };
    let plugin_data = dir.path.clone();
    let (effective, resolution) = load_runtime(&cwd, &dir);

    // Grants with derived remaining-budget / time-left (authenticated file only).
    let now = now_secs();
    let loaded = grants::load(&dir);
    let grants_state = state_label(&loaded);
    let live = match loaded {
        Loaded::Valid(g) => g,
        _ => grants::Grants::default(),
    };
    let grants_view: Vec<serde_json::Value> = live
        .grants
        .iter()
        .map(|g| {
            let time_left = g.expires_at.saturating_sub(now);
            serde_json::json!({
                "id": g.id,
                "scope": g.scope.label(),
                "remaining_sol": g.remaining_sol(),
                "budget_sol": g.budget_sol,
                "max_tx_sol": g.max_tx_sol,
                "time_left_secs": time_left,
                "expired": g.is_expired(now),
                "danger": g.danger,
                "inert": g.is_inert(),
            })
        })
        .collect();

    // Today's spend against the effective caps.
    let ledger = SpendLedger::load(&plugin_data);
    let spend_view = serde_json::json!({
        "today_sol": if ledger.is_exhausted() { serde_json::Value::Null } else { serde_json::json!(ledger.total_sol) },
        "exhausted": ledger.is_exhausted(),
        "per_tx_sol_max": effective.spend.per_tx_sol_max,
        "hard_tx_sol_max": effective.spend.hard_tx_sol_max,
        "daily_sol_max": effective.spend.daily_sol_max,
    });

    print_json(&serde_json::json!({
        "command": "status",
        "plugin_data": plugin_data.display().to_string(),
        "tier": resolution.tier.label(),
        "tier_source": resolution.source.label(),
        "tier_line": notice::tier_line(&resolution, &effective.runtime),
        "tier_notes": resolution.notes,
        "env_read": resolution.env_read.label(),
        "solana": if effective.solana() { "on" } else { "off" },
        "solana_source": resolution.solana.map(|s| s.label()),
        "sandbox": effective.runtime.sandbox.label(),
        "data_dir_trusted": dir.trusted,
        "other_state_dirs": datadir::other_state_dirs(&dir)
            .iter()
            .map(|d| d.display().to_string())
            .collect::<Vec<_>>(),
        "grants_state": grants_state,
        "tier_state": tier_state_label(&dir),
        "grants": grants_view,
        "spend": spend_view,
        "pending": confirm::pending_list(&dir, now),
        "recent_audit": recent_audit_lines(&plugin_data, 5),
        "recent_interruptions": recent_interruptions(&plugin_data, now),
        "grok": grok_status(),
    }));
    ExitCode::SUCCESS
}

/// What `status` says of Grok Build ([`safe_ai_skill::grok::Setup`]): `null` without a Grok
/// folder.
fn grok_status() -> serde_json::Value {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let grok_home = std::env::var_os("GROK_HOME").map(PathBuf::from);
    let setup = home
        .as_deref()
        .and_then(|h| safe_ai_skill::grok::Setup::read(h, grok_home.as_deref()));
    match setup {
        None => serde_json::Value::Null,
        Some(s) => serde_json::json!({
            "home": s.home.display().to_string(),
            "loads_safe_ai_skill": s.loads(),
            "enabled_in_claude_settings": s.claude_enabled,
            "enabled_in_grok_config": s.grok_enabled,
            "disabled_in_grok_config": s.grok_disabled,
            "not_covered": safe_ai_skill::grok::NOT_COVERED,
        }),
    }
}

/// Most bytes `status` reads from the end of each audit log generation.
const RECENT_AUDIT_BYTES: u64 = 1 << 20;

/// The last `n` audit lines (parsed JSON), oldest first: from `audit.jsonl`, then, when it holds
/// fewer (just after a rotation), from the generation the rotation kept. Best-effort; `[]` on
/// error.
fn recent_audit_lines(plugin_data: &Path, n: usize) -> Vec<serde_json::Value> {
    recent_audit_where(plugin_data, n, |_| true)
}

/// Audit entries that kept what was called ([`audit::keeps_call`]) shown by `status`.
const RECENT_CALLS: usize = 10;

/// The last [`RECENT_CALLS`] entries that kept their call or that a deadline wrote, one line
/// each ([`audit::interruption_line`]), oldest first.
fn recent_interruptions(plugin_data: &Path, now: u64) -> Vec<String> {
    recent_audit_where(plugin_data, RECENT_CALLS, |entry| {
        entry.get("call").is_some() || entry.get("hook").is_some()
    })
    .iter()
    .filter_map(|entry| audit::interruption_line(entry, now))
    .collect()
}

/// [`recent_audit_lines`] for the entries `keep` accepts.
fn recent_audit_where(
    plugin_data: &Path,
    n: usize,
    keep: fn(&serde_json::Value) -> bool,
) -> Vec<serde_json::Value> {
    let mut recent = Vec::new();
    for name in [audit::AUDIT_FILE, audit::PREVIOUS_AUDIT_FILE] {
        let want = n.saturating_sub(recent.len());
        if want == 0 {
            break;
        }
        let mut older = tail_json_lines(&plugin_data.join(name), want, keep);
        older.append(&mut recent);
        recent = older;
    }
    recent
}

/// The last `n` lines of `path` that parse as JSON and `keep` accepts, oldest first, read from
/// its last [`RECENT_AUDIT_BYTES`]; a line that window cuts is skipped.
fn tail_json_lines(
    path: &Path,
    n: usize,
    keep: fn(&serde_json::Value) -> bool,
) -> Vec<serde_json::Value> {
    use std::io::{Read, Seek, SeekFrom};
    let Ok(mut file) = std::fs::File::open(path) else {
        return Vec::new();
    };
    let start = file
        .metadata()
        .map(|m| m.len().saturating_sub(RECENT_AUDIT_BYTES))
        .unwrap_or(0);
    let mut bytes = Vec::new();
    if file.seek(SeekFrom::Start(start)).is_err()
        || file
            .take(RECENT_AUDIT_BYTES)
            .read_to_end(&mut bytes)
            .is_err()
    {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&bytes);
    let mut lines = text.lines();
    if start > 0 {
        lines.next();
    }
    let mut tail: Vec<serde_json::Value> = lines
        .rev()
        .filter_map(|l| serde_json::from_str(l).ok())
        .filter(keep)
        .take(n)
        .collect();
    tail.reverse();
    tail
}

/// An omitted path flag selects a different install mode or destination. A malformed
/// one must never have that effect, even if the same flag appeared earlier.
fn flag_arg<'a>(args: &'a [String], flag: &str) -> Result<Option<&'a str>, String> {
    let mut found = None;
    for (index, arg) in args.iter().enumerate() {
        if arg
            .strip_prefix(flag)
            .is_some_and(|tail| tail.starts_with('='))
        {
            return Err(format!("expected {flag} <path> as separate arguments"));
        }
        if arg == flag {
            let value = args
                .get(index + 1)
                .filter(|s| !s.trim().is_empty() && !s.starts_with("--"))
                .ok_or_else(|| format!("{flag} requires a path"))?;
            if found.replace(value.as_str()).is_some() {
                return Err(format!("{flag} was given more than once"));
            }
        }
    }
    Ok(found)
}

/// Read a `--flag value` style argument from `args`.
fn flag_value(args: &[String], flag: &str) -> Option<String> {
    args.iter()
        .position(|a| a == flag)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

/// Print a JSON value as a single line to stdout.
fn print_json(value: &serde_json::Value) {
    println!("{}", serde_json::to_string(value).unwrap_or_default());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn within_returns_a_fast_result() {
        assert_eq!(within(Duration::from_secs(5), || 7), Ok(7));
    }

    #[test]
    fn within_times_out_on_a_slow_path() {
        // The worker answers only once released, after `within` returned (or after a minute,
        // when `within` waited for it): a `Timeout` is the limit's answer however busy the
        // machine is. That it came at the limit counts under `SAFE_AI_SKILL_PERF` only.
        let (release, wait) = mpsc::channel::<()>();
        let started = std::time::Instant::now();
        let r = within(Duration::from_millis(50), move || {
            let _ = wait.recv_timeout(Duration::from_secs(60));
            7
        });
        let took = started.elapsed();
        assert_eq!(r, Err(mpsc::RecvTimeoutError::Timeout));
        drop(release);
        if std::env::var_os("SAFE_AI_SKILL_PERF").is_some() {
            assert!(took < Duration::from_secs(2), "{took:?}");
        }
    }

    #[test]
    fn worker_has_a_large_stack() {
        // Deep recursion that overflows a 2 MiB default stack but fits in 8 MiB.
        fn depth(n: u32) -> u32 {
            let pad = [n as u8; 4096];
            if n == 0 {
                u32::from(pad[0])
            } else {
                depth(n - 1).wrapping_add(u32::from(std::hint::black_box(&pad)[1]))
            }
        }
        assert!(within(Duration::from_secs(10), || depth(1000)).is_ok());
    }

    #[test]
    fn within_reports_a_panic() {
        let r: Result<u8, _> = within(Duration::from_secs(5), || panic!("boom"));
        assert_eq!(r, Err(mpsc::RecvTimeoutError::Disconnected));
    }

    #[test]
    fn deadline_env_only_shortens_but_in_a_test_hooks_build() {
        assert_eq!(deadline_from(None), GATE_DEADLINE);
        assert_eq!(deadline_from(Some("250")), Duration::from_millis(250));
        assert_eq!(deadline_from(Some("soon")), GATE_DEADLINE);
        let (longer, longest) = match cfg!(feature = "test-hooks") {
            true => (Duration::from_secs(30), TEST_DEADLINE_CAP),
            false => (GATE_DEADLINE, GATE_DEADLINE),
        };
        assert_eq!(deadline_from(Some("30000")), longer);
        assert_eq!(deadline_from(Some("999999999")), longest);
    }

    fn trusted_dir_with_transfer_grant(tag: &str) -> DataDir {
        let path = std::env::temp_dir().join(format!("main_join_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        let dir = DataDir {
            path,
            trusted: true,
        };
        let grant = grants::Grant {
            id: "g1".into(),
            scope: Scope::Transfer,
            programs: Vec::new(),
            to: Vec::new(),
            max_tx_sol: 10.0,
            budget_sol: 10.0,
            spent_sol: 0.0,
            expires_at: u64::MAX,
            danger: false,
        };
        let all = grants::Grants {
            grants: vec![grant],
        };
        grants::save(&dir, &all).unwrap();
        dir
    }

    #[test]
    fn a_tier_gate_ask_is_never_relaxed_by_a_grant() {
        let dir = trusted_dir_with_transfer_grant("tie");
        let policy = Policy::from_sources(policy::DEFAULT_POLICY_YAML, None);
        let mut grantable = GateMeta::new(Scope::Transfer, false);
        grantable.amount_sol = Some(0.5);
        let gate_ask = || Decision::Ask {
            reason: "transfer over cap".into(),
        };
        // Without a tier verdict the grant relaxes the gate's own ask.
        let (d, m) = join_tier(None, gate_ask(), grantable.clone());
        assert_eq!(relax::apply(d, &m, &policy, &dir), Decision::Allow);
        // A tier-gate ask on a tie keeps the ask (and denies headless).
        let stub = Some(Verdict::Ask("exfil host".into()));
        for headless in [false, true] {
            let (d, m) = join_tier(stub.clone(), gate_ask(), grantable.clone());
            assert!(m.hard_guard);
            let out = headless::apply(relax::apply(d, &m, &policy, &dir), headless);
            let want = if headless { "deny" } else { "ask" };
            assert_eq!(out.label(), want, "headless={headless}");
            assert!(out.reason().starts_with("exfil host"), "{out:?}");
        }
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    #[test]
    fn a_tier_gate_allow_is_ignored() {
        let dir = trusted_dir_with_transfer_grant("allow");
        let allow = || {
            let mut meta = GateMeta::new(Scope::Transfer, false);
            meta.amount_sol = Some(0.1);
            relax::apply_verdict(Verdict::Ask("x".into()), &meta, &Policy::default(), &dir)
        };
        assert!(matches!(allow(), Verdict::Allow(_)));
        assert_eq!(strictest([Some(Verdict::NoOpinion), None]), None);
        assert_eq!(strictest([Some(allow())]), None);
        let (d, _) = join_tier(Some(allow()), Decision::Defer, GateMeta::unknown());
        assert_eq!(d, Decision::Defer);
        let _ = std::fs::remove_dir_all(&dir.path);
    }

    thread_local! {
        /// What [`prompts_denied`] says to the test on this thread.
        pub(super) static PROMPTS_DENIED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    #[test]
    fn permission_fallback_answers_the_permission_request() {
        let set_mode = |mode: Option<&str>| {
            *PERMISSION_MODE.lock().unwrap() = mode.map(str::to_string);
        };
        let behavior = |out: &Option<serde_json::Value>| {
            out.as_ref()
                .and_then(|v| v["hookSpecificOutput"]["decision"]["behavior"].as_str())
                .map(str::to_string)
        };
        // Nobody would see the prompt in `dontAsk`: the request is denied.
        set_mode(Some("dontAsk"));
        let out = permission_fallback(DEADLINE_REASON);
        assert_eq!(behavior(&out).as_deref(), Some("deny"), "{out:?}");
        let event = &out.as_ref().unwrap()["hookSpecificOutput"]["hookEventName"];
        assert_eq!(event, "PermissionRequest");
        // In Manual mode the prompt is left to the user (headless, as in CI, denies it).
        set_mode(Some("default"));
        let out = permission_fallback(DEADLINE_REASON);
        if headless::detect() {
            assert_eq!(behavior(&out).as_deref(), Some("deny"), "{out:?}");
        } else {
            assert_eq!(behavior(&out), None, "{out:?}");
            let note = out.as_ref().unwrap()["systemMessage"].as_str().unwrap();
            assert!(note.contains("did not finish"), "{note}");
        }
        // Where Claude Code's settings deny the prompt, nobody sees it: the request is denied.
        PROMPTS_DENIED.set(true);
        let out = permission_fallback(DEADLINE_REASON);
        assert_eq!(behavior(&out).as_deref(), Some("deny"), "{out:?}");
        PROMPTS_DENIED.set(false);
        // A deny the gate already rendered is the answer.
        let deny =
            serde_json::json!({ "hookSpecificOutput": { "decision": { "behavior": "deny" } } });
        *PERMISSION_DENY.lock().unwrap() = Some(deny.clone());
        assert_eq!(permission_fallback(DEADLINE_REASON), Some(deny));
        *PERMISSION_DENY.lock().unwrap() = None;
        set_mode(None);
    }

    #[test]
    fn deadline_keeps_a_deny_already_decided() {
        // The fallback is an ask, which headless (CI sets `CI`) turns into a deny.
        let fallback = if headless::detect() { "deny" } else { "ask" };
        assert_eq!(deadline_decision("r").label(), fallback);
        // And so do Claude Code's settings that deny what would wait on a prompt.
        PROMPTS_DENIED.set(true);
        assert_eq!(deadline_decision("r").label(), "deny");
        PROMPTS_DENIED.set(false);
        record_decision(&Decision::Allow);
        assert_eq!(deadline_decision("r").label(), fallback);
        record_decision(&Decision::Deny {
            reason: "mainnet --final".into(),
        });
        assert_eq!(
            deadline_decision("r"),
            Decision::Deny {
                reason: "mainnet --final".into()
            }
        );
    }

    #[test]
    fn status_lists_recent_entries_across_a_rotation() {
        let dir = std::env::temp_dir().join(format!("main_status_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let lines = |range: std::ops::RangeInclusive<u64>| -> String {
            range.map(|ts| format!("{{\"ts\":{ts}}}\n")).collect()
        };
        let ts = |entries: Vec<serde_json::Value>| -> Vec<u64> {
            entries.iter().filter_map(|e| e["ts"].as_u64()).collect()
        };
        // Just rotated: the live log has 2 entries, so 3 come from the end of the kept generation.
        std::fs::write(dir.join(audit::PREVIOUS_AUDIT_FILE), lines(1..=6)).unwrap();
        std::fs::write(dir.join(audit::AUDIT_FILE), lines(7..=8)).unwrap();
        assert_eq!(ts(recent_audit_lines(&dir, 5)), [4, 5, 6, 7, 8]);
        // A full live log is enough on its own.
        std::fs::write(dir.join(audit::AUDIT_FILE), lines(7..=12)).unwrap();
        assert_eq!(ts(recent_audit_lines(&dir, 5)), [8, 9, 10, 11, 12]);
        // Only the tail of a large generation is read; a line cut by that window is skipped.
        let pad = "x".repeat(RECENT_AUDIT_BYTES as usize);
        let big = format!("{{\"pad\":\"{pad}\"}}\n{}", lines(1..=2));
        std::fs::write(dir.join(audit::PREVIOUS_AUDIT_FILE), big).unwrap();
        std::fs::write(dir.join(audit::AUDIT_FILE), lines(3..=3)).unwrap();
        assert_eq!(ts(recent_audit_lines(&dir, 5)), [1, 2, 3]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_deadline_entry_names_the_hook_the_time_and_the_call_when_it_was_read() {
        let payload = serde_json::json!({
            "session_id": "s-1", "hook_event_name": "PreToolUse", "cwd": "/p",
            "tool_name": "Bash", "tool_input": { "command": "solana balance" },
        })
        .to_string();
        let entry = deadline_entry(
            "gate-bash",
            "ask",
            Some(payload.as_bytes()),
            Duration::from_millis(8_012),
        );
        let v = serde_json::to_value(&entry).unwrap();
        assert_eq!(v["classification"], "deadline");
        assert_eq!(v["decision"], "ask");
        assert_eq!(v["reason"], DEADLINE_REASON);
        assert_eq!(v["hook"], "gate-bash");
        assert_eq!(v["elapsed_ms"], 8_012);
        assert_eq!(v["tool"], "Bash");
        assert_eq!(v["session_id"], "s-1");
        assert_eq!(v["call"], "solana balance");
        assert_eq!(v["input_sha256"], audit::sha256_hex(payload.as_bytes()));
        // Before the gate read its payload, or when it cannot be read: no call, no tool.
        for raw in [None, Some(&b"{not json"[..])] {
            let v = serde_json::to_value(deadline_entry("gate-mcp", "deny", raw, Duration::ZERO))
                .unwrap();
            assert_eq!(v["hook"], "gate-mcp");
            assert_eq!(v["decision"], "deny");
            assert!(v.get("call").is_none(), "{v}");
            assert_eq!(v["tool"], "");
        }
    }

    #[test]
    fn status_lists_the_calls_kept_one_line_each_across_a_rotation() {
        let dir = std::env::temp_dir().join(format!("main_status_calls_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let line = |ts: u64, decision: &str, call: Option<&str>| -> String {
            let mut v = serde_json::json!({
                "ts": ts, "tool": "Bash", "decision": decision, "reason": "",
            });
            if let Some(call) = call {
                v["call"] = call.into();
                v["reason"] = "safe-ai-skill git guard: this runs git reset --hard; confirm".into();
            }
            format!("{v}\n")
        };
        // The kept generation holds two calls; the live log many entries without one.
        let previous = [
            line(10, "ask", Some("git reset --hard")),
            line(11, "defer", None),
        ];
        std::fs::write(dir.join(audit::PREVIOUS_AUDIT_FILE), previous.concat()).unwrap();
        let mut live: Vec<String> = (12..40).map(|ts| line(ts, "defer", None)).collect();
        live.push(line(40, "deny", Some("rm -rf ~")));
        live.extend((41..60).map(|ts| line(ts, "allow", None)));
        std::fs::write(dir.join(audit::AUDIT_FILE), live.concat()).unwrap();
        assert_eq!(
            recent_interruptions(&dir, 70),
            [
                "1 min ago, ask, Bash: git reset --hard | git guard: this runs git reset --hard",
                "just now, deny, Bash: rm -rf ~ | git guard: this runs git reset --hard",
            ]
        );
        // At most RECENT_CALLS, the newest.
        let many: Vec<String> = (100..130).map(|ts| line(ts, "deny", Some("x"))).collect();
        std::fs::write(dir.join(audit::AUDIT_FILE), many.concat()).unwrap();
        let shown = recent_interruptions(&dir, 130);
        assert_eq!(shown.len(), RECENT_CALLS);
        assert!(
            shown[RECENT_CALLS - 1].starts_with("just now, deny, Bash: x"),
            "{shown:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

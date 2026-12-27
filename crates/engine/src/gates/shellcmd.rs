//! The one list of gates a shell command text goes through, shared by every entry that judges
//! one: `gate-bash-secrets` (and `gate-bash` for decoded payloads), code an MCP server runs
//! ([`crate::gates::mcpexec`]) and `PermissionRequest` ([`crate::gates::permreq`]). A gate
//! added here reaches all of them, so they cannot drift apart.
//!
//! Every function returns a tier verdict: an `ask` or `deny` no grant may relax, `None` for no
//! opinion. Tier gates only tighten, so an `allow` from one is dropped.
//! Gate state (the CLI cluster cache, pack state) is in the data dir the caller resolved.

use std::collections::HashSet;
use std::path::Path;

use crate::context::shell::{self, base_name, calls, Word};
use crate::context::Context;
use crate::datadir::DataDir;
use crate::gate::Verdict;
use crate::gates::{
    bash, codeuse, containers, creddump, encoded, envread, envwrite, exfil, fetchexec, gitguard,
    history, keyfiles, kill, linevalues, listed, locks, pathplant, publish, secrets, sshdir,
    system, tamper, volumes, wallet, wipe,
};
use crate::headless;
use crate::io::Decision;
use crate::policy::tier::Tier;
use crate::policy::Policy;
use crate::verify;

/// How a command text is reached, which decides the parts of [`verdicts`] that differ.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Level {
    /// Typed by the agent: decoded payloads and git-nested commands are judged as [`Inner`].
    ///
    /// [`Inner`]: Level::Inner
    Top,
    /// Typed by the agent, the caller judging nested commands itself: the encoded-payload
    /// check, no expansion.
    Flat,
    /// Found inside another command: the bash and secrets gates join, nothing is expanded.
    Inner,
}

/// Where a command text stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// Typed by the agent.
    Line,
    /// Found in another command, whose directory and variables are not known: a decoded payload, a
    /// git-nested command.
    Part,
    /// A command typed code runs ([`launched_commands`]): a [`Origin::Part`] whose Solana-family
    /// programs the Bash gate judges where it reads the code, with the code's own values
    /// (`bash::ran_files_verdict`), not again here.
    Launched,
    /// A script of the line ([`recovered_scripts`]): the gates that follow the line in the order it
    /// runs ([`crate::gates::targets::walk`]) read it there, with what it sees.
    Script,
}

/// In a headless run, a command that sets an escape for something it starts or writes is a hard
/// ask: a later or detached session would honour it.
fn escape_verdict(command: &str, policy: &Policy) -> Option<Verdict> {
    if !policy.runtime.headless {
        return None;
    }
    let var = headless::sets_escape(command)?.var();
    Some(Verdict::Ask(format!(
        "This command sets `{var}`, which lets a headless run past an ask; only whoever starts a \
         run may set it."
    )))
}

/// Every Bash-command tier gate on `command` (the set `gate-bash-secrets` joins with its
/// secret-read decision), decoded payloads, the shell code it hands a shell
/// ([`recovered_verdict`]) and `git submodule foreach` / `rebase --exec` strings judged by
/// [`inner_verdict`]. The strictest wins; on a tie the later one.
pub fn tier_verdict(command: &str, cwd: &Path, policy: &Policy, dir: &DataDir) -> Option<Verdict> {
    verdicts(command, cwd, policy, dir, Level::Top, Origin::Line, false)
}

/// [`tier_verdict`] for the hook that decides `command`: a gate's deny is kept for the hook's
/// deadline as soon as the gate reaches it, not once the list ends ([`crate::reached`]).
pub fn hook_tier_verdict(
    command: &str,
    cwd: &Path,
    policy: &Policy,
    dir: &DataDir,
) -> Option<Verdict> {
    verdicts(command, cwd, policy, dir, Level::Top, Origin::Line, true)
}

/// [`tier_verdict`] without the nested commands, for a caller that walks them itself and says where
/// `command` stands.
pub fn flat_verdict(
    command: &str,
    cwd: &Path,
    policy: &Policy,
    dir: &DataDir,
    origin: Origin,
) -> Option<Verdict> {
    verdicts(command, cwd, policy, dir, Level::Flat, origin, false)
}

/// A command text found inside another one (a decoded payload, a `git submodule foreach` or
/// `rebase --exec` string), judged by every Bash gate as if it had been typed.
pub fn inner_verdict(text: &str, cwd: &Path, policy: &Policy, dir: &DataDir) -> Option<Verdict> {
    verdicts(text, cwd, policy, dir, Level::Inner, Origin::Part, false)
}

/// An encoded payload piped or eval'd into a shell, decoded and judged by [`inner_verdict`];
/// an undecodable payload asks, a deny at High.
pub fn encoded_verdict(
    command: &str,
    cwd: &Path,
    policy: &Policy,
    dir: &DataDir,
) -> Option<Verdict> {
    let mut all = vec![encoded_at_tier(command, policy.tier())];
    for decoded in encoded::expand(command) {
        all.push(inner_verdict(&decoded, cwd, policy, dir));
    }
    strictest(all)
}

/// Deepest nesting of recovered scripts followed, the secrets gate's own re-parse depth (it
/// asks past it).
const MAX_RECOVERED_DEPTH: usize = 4;

/// Most recovered scripts judged for one command; more asks like a command too large to check.
const MAX_RECOVERED: usize = 64;

/// The shell code `command` hands a shell without the parse listing it as commands, then the
/// same inside each, [`MAX_RECOVERED_DEPTH`] levels down: a producer's output a shell or
/// `source` runs, a dynamic here-string, launcher or `su -c` script
/// ([`shell::Parsed::opaque_shell_scripts`]), and a dynamic `-c` or `eval` script
/// ([`bash::dynamic_script`]). `None` past [`MAX_RECOVERED`] scripts or
/// [`bash::MAX_PARSE_BYTES`] of their text.
pub fn recovered_scripts(command: &str) -> Option<Vec<String>> {
    let mut found = Vec::new();
    let mut seen = HashSet::new();
    let mut bytes = 0usize;
    let mut level = vec![command.to_string()];
    for _ in 0..MAX_RECOVERED_DEPTH {
        let mut next = Vec::new();
        for text in &level {
            let parsed = shell::parse(text);
            let scripts = parsed
                .commands
                .iter()
                .filter_map(bash::dynamic_script)
                .chain(parsed.opaque_shell_scripts);
            for script in scripts {
                if !seen.insert(script.clone()) {
                    continue;
                }
                bytes = bytes.saturating_add(script.len());
                if found.len() >= MAX_RECOVERED || bytes > bash::MAX_PARSE_BYTES {
                    return None;
                }
                found.push(script.clone());
                next.push(script);
            }
        }
        if next.is_empty() {
            break;
        }
        level = next;
    }
    Some(found)
}

/// The commands that typed code in `command`, and in the `scripts` it hands a shell, starts
/// ([`bash::launched_lines`]): commands found in another one, whose folder and variables the hook
/// does not know ([`Origin::Launched`]), at most [`MAX_RECOVERED`] of them.
pub fn launched_commands(command: &str, scripts: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for text in std::iter::once(command).chain(scripts.iter().map(String::as_str)) {
        for line in bash::launched_lines(&shell::parse(text)) {
            if !out.contains(&line) {
                out.push(line);
            }
        }
    }
    out.truncate(MAX_RECOVERED);
    out
}

/// Every script [`recovered_scripts`] finds in `command`, judged by [`inner_verdict`] and, for
/// an encoded payload it runs, [`encoded_verdict`]: the verdict the code earns run directly.
/// More scripts or text than that asks like a command too large to check ([`bash::over_cap`]).
/// With the Solana rules on, so is each command `Anchor.toml` has the line's `anchor` commands
/// run ([`bash::anchor_commands`]), in the folder of that file. The script files the line, its
/// scripts and those commands have an interpreter run are read, and the test files of their test
/// runners ([`bash::ran_files_verdict`]); a new or changed shell script among them is judged here as its
/// commands would be typed, in the folder it runs in.
pub fn recovered_verdict(
    command: &str,
    cwd: &Path,
    policy: &Policy,
    dir: &DataDir,
) -> Option<Verdict> {
    let Some(scripts) = recovered_scripts(command) else {
        return decision_verdict(bash::over_cap(policy).0);
    };
    let mut anchor: Vec<bash::AnchorCommand> = Vec::new();
    if policy.solana() {
        for text in std::iter::once(command).chain(scripts.iter().map(String::as_str)) {
            let Some(found) = bash::anchor_commands(text, cwd) else {
                return decision_verdict(bash::over_cap(policy).0);
            };
            anchor.extend(found);
        }
    }
    let run_by_anchor = anchor.iter().flat_map(|run| {
        let at = run.dir.as_path();
        [
            verdicts(
                &run.text,
                at,
                policy,
                dir,
                Level::Inner,
                Origin::Part,
                false,
            ),
            encoded_verdict(&run.text, at, policy, dir),
        ]
        .map(|v| v.map(|v| run_by(v, &run.source)))
    });
    let (files, shells) = bash::ran_files_verdict(command, &scripts, &anchor, cwd, policy);
    // A new or changed shell script the line runs: its commands as typed, where it runs.
    let run_by_file = shells.iter().flat_map(|run| {
        let at = run.dir.as_path();
        [
            verdicts(
                &run.text,
                at,
                policy,
                dir,
                Level::Inner,
                Origin::Part,
                false,
            ),
            encoded_verdict(&run.text, at, policy, dir),
        ]
        .map(|v| v.map(|v| run_by(v, &run.source)))
    });
    // What typed code launches: every gate's verdict, as on a decoded payload.
    let launched = launched_commands(command, &scripts);
    let run_by_code = launched.iter().flat_map(|line| {
        [
            verdicts(
                line,
                cwd,
                policy,
                dir,
                Level::Inner,
                Origin::Launched,
                false,
            ),
            encoded_verdict(line, cwd, policy, dir),
        ]
        .map(|v| v.map(with_parts_shown))
    });
    strictest(
        scripts
            .iter()
            .flat_map(|script| {
                [
                    verdicts(
                        script,
                        cwd,
                        policy,
                        dir,
                        Level::Inner,
                        Origin::Script,
                        false,
                    ),
                    encoded_verdict(script, cwd, policy, dir),
                ]
            })
            .chain(run_by_code)
            .chain(run_by_anchor)
            .chain(run_by_file)
            .chain([files]),
    )
}

/// `verdict` on a command `source` runs, saying so.
fn run_by(verdict: Verdict, source: &str) -> Verdict {
    match verdict {
        Verdict::Ask(reason) => Verdict::Ask(format!("{source}. {reason}")),
        Verdict::Deny(reason) => Verdict::Deny(format!("{source}. {reason}")),
        other => other,
    }
}

/// `verdict` on a command that typed code starts, its reason with the parts the code computes as `…`.
fn with_parts_shown(verdict: Verdict) -> Verdict {
    match verdict {
        Verdict::Ask(reason) => Verdict::Ask(codeuse::shown_parts(&reason)),
        Verdict::Deny(reason) => Verdict::Deny(codeuse::shown_parts(&reason)),
        other => other,
    }
}

/// A [`tamper::decide_nested_claude`] decision as a tier verdict: its `ask` is a deny at High.
pub fn nested_claude_verdict(decision: Decision, tier: Tier) -> Option<Verdict> {
    match decision {
        Decision::Deny { reason } => Some(Verdict::Deny(reason)),
        Decision::Ask { reason } if tier == Tier::High => {
            Some(Verdict::Deny(format!("{reason} Denied at tier high.")))
        }
        Decision::Ask { reason } => Some(Verdict::Ask(reason)),
        _ => None,
    }
}

/// A word of `command` inside a blocked pack, as the tier has it act: `Some` when it denies.
pub fn blocked_pack_verdict(
    dir: &DataDir,
    command: &str,
    cwd: &Path,
    tier: Tier,
) -> Option<Verdict> {
    match verify::tier_action(
        verify::enforce::bash_verdict_at(dir, command, cwd, tier),
        tier,
    ) {
        deny @ Verdict::Deny(_) => Some(deny),
        _ => None,
    }
}

/// The strictest of `verdicts` (`deny` > `ask`, the later one on a tie); `None` when none asks
/// or denies.
pub fn strictest(verdicts: impl IntoIterator<Item = Option<Verdict>>) -> Option<Verdict> {
    verdicts
        .into_iter()
        .flatten()
        .filter(|v| matches!(v, Verdict::Ask(_) | Verdict::Deny(_)))
        .max_by_key(rank)
}

fn rank(v: &Verdict) -> u8 {
    match v {
        Verdict::NoOpinion => 0,
        Verdict::Allow(_) => 1,
        Verdict::Ask(_) => 2,
        Verdict::Deny(_) => 3,
    }
}

/// The list. Its order is the tie order of [`strictest`], kept as the entries had it. With `keep`,
/// each gate's deny is kept for the hook's deadline as the gate reaches it ([`crate::reached`]):
/// the list's verdict, the strictest, is then a deny too.
fn verdicts(
    command: &str,
    cwd: &Path,
    policy: &Policy,
    dir: &DataDir,
    level: Level,
    origin: Origin,
    keep: bool,
) -> Option<Verdict> {
    let tier = policy.tier();
    // Values of variables are read from the project's env files ([`envread::is_secret_variable`]).
    let _project = envread::Project::enter(cwd);
    // Each folder the gates look into is listed once ([`crate::localfs::listed`]).
    let _listings = crate::localfs::Listings::enter();
    let _judging = crate::localfs::Judging::enter();
    let mut all = Vec::with_capacity(16);
    let mut add = |verdict: Option<Verdict>| {
        if keep {
            crate::reached::note(&verdict);
        }
        all.push(verdict);
    };
    if level == Level::Inner {
        let solana = policy.solana() && origin != Origin::Launched;
        let ctx = Context::build_gated(command, cwd, Some(dir), solana);
        add(decision_verdict(
            bash::decide_inner(command, &ctx, &solana_at(policy, solana)).0,
        ));
        add(decision_verdict(secrets::decide(command, cwd, policy)));
    }
    add(escape_verdict(command, policy));
    add(wallet::decide_bash(command, cwd, policy, tier));
    add(match level {
        Level::Inner => creddump::decide(command, cwd, policy, tier),
        Level::Top | Level::Flat => creddump::decide_typed(command, cwd, policy, tier),
    });
    add(envwrite::decide_cli(command, cwd, policy, tier));
    add(exfil::decide_bash(command, cwd, policy, tier));
    add(bash::memo_verdict(command));
    add(fetchexec::decide(command, cwd, policy, tier));
    add(publish::decide(command, cwd, policy, tier));
    add(tamper::decide_bash_writes(command, cwd, policy, tier));
    add(locks::decide_bash(command, cwd, tier));
    add(envread::decide_bash(command, cwd));
    match level {
        Level::Top => {
            add(encoded_verdict(command, cwd, policy, dir));
            add(recovered_verdict(command, cwd, policy, dir));
            add(line_values_verdict(command, cwd, policy, dir));
            add(called_verdict(command, cwd, policy));
            add(opened_verdict(command, cwd, policy));
            add(listed_verdict(command, cwd, policy));
        }
        Level::Flat => add(encoded_at_tier(command, tier)),
        Level::Inner => {}
    }
    // Only a line the agent typed runs in `cwd` for sure.
    add(match origin {
        Origin::Line => gitguard::decide_line(command, cwd, policy, tier),
        Origin::Part | Origin::Launched | Origin::Script => {
            gitguard::decide(command, cwd, policy, tier)
        }
    });
    if level == Level::Top {
        // What git runs as shell code, and what an ssh config file named with `-F` runs.
        let inners = gitguard::inner_commands(command);
        let inners = inners
            .into_iter()
            .chain(sshdir::config_commands(command, cwd));
        for inner in inners {
            add(inner_verdict(&inner, cwd, policy, dir));
        }
    }
    add(containers::decide(command, cwd, policy, tier));
    add(keyfiles::decide_bash(command, cwd, tier));
    add(volumes::decide(command, cwd, policy, tier));
    // Before the kill guard: on a tie the later, more specific reason is the one shown.
    add(system::decide(command, cwd, policy, tier));
    add(kill::decide(command, cwd, policy, tier));
    add(pathplant::decide(command, cwd, policy, tier));
    if origin != Origin::Script {
        add(sshdir::decide_bash(command, cwd, policy, tier));
        add(history::decide_bash(command, cwd, policy, tier));
        add(wipe::decide(
            command,
            cwd,
            policy,
            tier,
            matches!(origin, Origin::Part | Origin::Launched),
        ));
    }
    strictest(all)
}

/// `policy` with the Solana rules as `solana` has them.
pub fn solana_at(policy: &Policy, solana: bool) -> std::borrow::Cow<'_, Policy> {
    match policy.solana() == solana {
        true => std::borrow::Cow::Borrowed(policy),
        false => {
            let mut changed = policy.clone();
            changed.runtime.solana = solana;
            std::borrow::Cow::Owned(changed)
        }
    }
}

/// [`encoded::decide`] with its ask denied at High.
fn encoded_at_tier(command: &str, tier: Tier) -> Option<Verdict> {
    encoded::decide(command).map(|v| match v {
        Verdict::Ask(reason) if tier == Tier::High => {
            Verdict::Deny(format!("{reason} Denied at tier high."))
        }
        v => v,
    })
}

/// The secret-read decision and [`flat_verdict`] on each reading of `command` with the values the
/// line gives its own variables in place ([`linevalues::readings`]): `D=$HOME/.ssh; cat
/// "$D"/id_ed25519` is judged as the same line spelled out. A line whose variables take more values
/// than are read asks, above tier Off.
fn line_values_verdict(
    command: &str,
    cwd: &Path,
    policy: &Policy,
    dir: &DataDir,
) -> Option<Verdict> {
    let readings = match linevalues::readings(command, cwd) {
        Ok(readings) => readings,
        Err(linevalues::TooMany) => {
            return (policy.tier() != Tier::Off).then(|| {
                Verdict::Ask(
                    "Command too complex to inspect for the paths its variables hold (more \
                     values than can be read); review it manually."
                        .to_string(),
                )
            })
        }
    };
    let verdict = strictest(readings.iter().flat_map(|reading| {
        [
            decision_verdict(secrets::decide(reading, cwd, policy)),
            flat_verdict(reading, cwd, policy, dir, Origin::Line),
        ]
    }));
    match verdict? {
        Verdict::Ask(reason) => Some(Verdict::Ask(shell::as_typed(&reason))),
        Verdict::Deny(reason) => Some(Verdict::Deny(shell::as_typed(&reason))),
        other => Some(other),
    }
}

thread_local! {
    /// The line being judged is one that [`called_verdict`] made.
    static CALLS_READ: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// What both Bash hooks give `command` with the body of each function it defines in place of the calls
/// ([`calls::read`]): `del() { rm -rf "$1"; }; del ~/Documents` as `rm -rf ~/Documents`. Beside the
/// verdict on the line itself. The reason names the line as it is typed.
fn called_verdict(command: &str, cwd: &Path, policy: &Policy) -> Option<Verdict> {
    if CALLS_READ.get() {
        return None;
    }
    let read = calls::read(command)?;
    CALLS_READ.set(true);
    let verdict = bash::ranfiles::both_hooks(&read.text, cwd, policy);
    CALLS_READ.set(false);
    match verdict? {
        Verdict::Ask(reason) => Some(Verdict::Ask(read.as_written(&reason, command))),
        Verdict::Deny(reason) => Some(Verdict::Deny(read.as_written(&reason, command))),
        other => Some(other),
    }
}

/// What both Bash hooks give `command` with the calls in the scripts it hands a shell read
/// ([`calls::scripts::opened`]): `export -f del; find ~ -exec bash -c 'del "$1"' _ {} \;`. Beside the verdict on the
/// line itself.
fn opened_verdict(command: &str, cwd: &Path, policy: &Policy) -> Option<Verdict> {
    if CALLS_READ.get() {
        return None;
    }
    let opened = calls::scripts::opened(command)?;
    CALLS_READ.set(true);
    let verdict = bash::ranfiles::both_hooks(&opened.text, cwd, policy);
    CALLS_READ.set(false);
    match verdict? {
        Verdict::Ask(reason) => Some(Verdict::Ask(opened.as_written(&reason, command))),
        Verdict::Deny(reason) => Some(Verdict::Deny(opened.as_written(&reason, command))),
        other => Some(other),
    }
}

thread_local! {
    /// The line being judged is one that [`listed_verdict`] made.
    static LISTS_READ: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// What both Bash hooks give `command` with each guarded place that a finder on it could list in that finder's
/// place ([`listed::readings`]): `for d in $(find ~ -name solana); do cp -r "$d" x; done` as `for d in
/// ~/.config/solana; do …`. Beside the verdict on the line itself.
fn listed_verdict(command: &str, cwd: &Path, policy: &Policy) -> Option<Verdict> {
    if LISTS_READ.get() {
        return None;
    }
    let readings = listed::readings(command, cwd, false);
    LISTS_READ.set(true);
    let mut all = Vec::new();
    for reading in &readings {
        let verdict = bash::ranfiles::both_hooks(reading, cwd, policy);
        let refused = matches!(verdict, Some(Verdict::Deny(_)));
        all.push(verdict);
        if refused {
            break;
        }
    }
    LISTS_READ.set(false);
    let told = |reason: String| format!("{reason} (A finder on this line could list that path.)");
    match strictest(all)? {
        Verdict::Ask(reason) => Some(Verdict::Ask(told(reason))),
        Verdict::Deny(reason) => Some(Verdict::Deny(told(reason))),
        other => Some(other),
    }
}

fn decision_verdict(d: Decision) -> Option<Verdict> {
    match d {
        Decision::Deny { reason } => Some(Verdict::Deny(reason)),
        Decision::Ask { reason } => Some(Verdict::Ask(reason)),
        _ => None,
    }
}

/// Prefix programs that run the rest of their argv as a command. The parser strips the common
/// ones (`env`, `sudo`, `nice`, `timeout`, `xargs`, …); a gate looks behind the rest with [`peel`].
const RUNNERS: &[&str] = &[
    "env",
    "sudo",
    "doas",
    "nice",
    "nohup",
    "time",
    "timeout",
    "stdbuf",
    "ionice",
    "chrt",
    "taskset",
    "numactl",
    "arch",
    "xargs",
    "setsid",
    "unbuffer",
    "chronic",
    "caffeinate",
    "command",
    "builtin",
    "exec",
    "noglob",
    "nocorrect",
    "watch",
    "parallel",
    "flock",
    "chroot",
    "prlimit",
    "cpulimit",
    "trickle",
    "nsenter",
    "unshare",
    "runuser",
    "pkexec",
    "sg",
    "faketime",
    "firejail",
    "systemd-run",
    "proxychains",
    "proxychains4",
    "torsocks",
    "tsocks",
    "strace",
    "ltrace",
    "valgrind",
    "catchsegv",
    "rlwrap",
    "xvfb-run",
    "dbus-run-session",
    "ssh-agent",
];

/// Prefix programs whose first positional is not the command (`chroot DIR cmd`, `flock FILE cmd`).
const POSITIONAL_RUNNERS: &[&str] = &["chroot", "flock", "sg", "runuser", "timeout", "taskset"];

/// Whether `program` (a base name) is one of [`RUNNERS`].
pub(crate) fn is_runner(program: &str) -> bool {
    RUNNERS.contains(&program)
}

/// Where the command a chain of [`RUNNERS`] in `words` runs starts: at the first word whose base
/// name `is_target` takes. Every word before it is a runner, an option, an option's value, a number
/// or mask (`5`, `0x1`), an assignment or a runner's positional operand, which may come after its
/// options and their values (`flock -w 5 FILE cmd`); `None` when a word in between is another
/// program.
pub(crate) fn peel(words: &[Word], is_target: impl Fn(&str) -> bool) -> Option<usize> {
    let first = base_name(&words.first()?.text);
    let leftover = |t: &str| t.starts_with('-') || is_number(t);
    if !RUNNERS.contains(&first.as_str()) && !leftover(&words[0].text) {
        return None;
    }
    // The last runner still takes its operand.
    let mut operand = POSITIONAL_RUNNERS.contains(&first.as_str());
    let mut prev_option = false;
    for (i, w) in words.iter().enumerate().skip(1) {
        let t = w.text.as_str();
        let base = base_name(t);
        if is_target(&base) {
            return Some(i);
        }
        let assignment = t.split_once('=').is_some_and(|(n, _)| {
            !n.is_empty() && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        });
        if RUNNERS.contains(&base.as_str()) {
            operand = POSITIONAL_RUNNERS.contains(&base.as_str());
            prev_option = false;
        } else if t.starts_with('-') {
            prev_option = !t.contains('=');
        } else if is_number(t) || assignment || prev_option {
            prev_option = false;
        } else if operand {
            operand = false;
        } else {
            return None;
        }
    }
    None
}

/// A count, priority, duration or CPU mask: `5`, `0x1`, `1.5s`, `0-3,7`.
fn is_number(t: &str) -> bool {
    t.starts_with(|c: char| c.is_ascii_digit())
        && t.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ',' | '-' | ':'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scripts(command: &str) -> Vec<String> {
        recovered_scripts(command).expect("under the caps")
    }

    #[test]
    fn every_kind_of_handed_script_is_recovered() {
        for (command, script) in [
            ("echo 'ls -la' | sh", "ls -la"),
            ("bash <(echo 'ls -la')", "ls -la"),
            ("source <(printf 'ls -la')", "ls -la"),
            ("sh -c \"ls $DIR\"", "ls $DIR"),
            ("eval \"ls $DIR\"", "ls $DIR"),
            ("sh <<< \"ls $DIR\"", "ls $DIR"),
            ("watch \"ls $DIR\"", "ls $DIR"),
            ("su -c \"ls $DIR\" root", "ls $DIR"),
        ] {
            assert_eq!(scripts(command), [script], "{command}");
        }
        // Code the parse lists as commands is not recovered: the gates already read it.
        for command in ["ls -la", "sh -c 'ls -la'", "sh <<< 'ls -la'", "bash ./x.sh"] {
            assert!(scripts(command).is_empty(), "{command}");
        }
    }

    #[test]
    fn scripts_inside_scripts_are_followed_to_the_depth_cap() {
        assert_eq!(
            scripts("echo \"echo 'ls -la' | sh\" | sh"),
            ["echo 'ls -la' | sh", "ls -la"]
        );
        // Each level wraps the one below in a dynamic `-c` script.
        let mut command = "ls $DIR".to_string();
        for _ in 0..MAX_RECOVERED_DEPTH + 2 {
            command = format!("sh -c {}", shell_quote(&command));
        }
        assert_eq!(scripts(&command).len(), MAX_RECOVERED_DEPTH);
    }

    #[test]
    fn repeated_scripts_count_once_and_too_many_are_none() {
        let same = "echo 'ls' | sh; ".repeat(MAX_RECOVERED * 2);
        assert_eq!(scripts(&same), ["ls"]);
        let distinct =
            |n: usize| -> String { (0..n).map(|i| format!("echo 'ls {i}' | sh; ")).collect() };
        assert_eq!(scripts(&distinct(MAX_RECOVERED)).len(), MAX_RECOVERED);
        assert_eq!(recovered_scripts(&distinct(MAX_RECOVERED + 1)), None);
        let long = format!("echo '{}' | sh", "x ".repeat(bash::MAX_PARSE_BYTES / 2 + 1));
        assert_eq!(recovered_scripts(&long), None);
    }

    /// Double quotes around `text`, escaping what a double-quoted string expands.
    fn shell_quote(text: &str) -> String {
        let mut out = String::from("\"");
        for c in text.chars() {
            if matches!(c, '"' | '\\' | '`') {
                out.push('\\');
            }
            out.push(c);
        }
        out.push('"');
        out
    }
}

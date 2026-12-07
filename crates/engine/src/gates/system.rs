//! System guard: commands that act on the machine rather than the project.
//!
//! | What | Off | Relaxed | Medium | High |
//! |---|---|---|---|---|
//! | `sudo`, `doas`, `pkexec`, `run0`, `su`, wherever a command starts (behind wrappers, in `sh -c` strings) | deny | deny | deny | deny |
//! | … `sudo` in a CI run ([`headless::ci_waives`]: the hook's own CI marker, a session no other one started) | n/o | n/o | deny | deny |
//! | A crontab installed, edited or removed: `crontab FILE`, `crontab -`, `-e`, `-r` (`crontab -l` lists it and passes) | deny | deny | deny | deny |
//! | A launchd job started: `launchctl load`, `bootstrap`, `submit` | deny | deny | deny | deny |
//! | `dd` (or `gdd`) onto a device: `of=/dev/…`, other than `/dev/null`, `/dev/zero`, `/dev/stdout`, `/dev/stderr`, `/dev/tty` and `/dev/fd/N` | deny | deny | deny | deny |
//! | A file system made or a disk erased: `mkfs`, `mkfs.*`, `newfs`, `newfs_*`, `diskutil eraseDisk\|eraseVolume\|zeroDisk\|randomDisk\|secureErase\|partitionDisk` | deny | deny | deny | deny |
//! | The machine turned off or restarted: `shutdown`, `reboot`, `halt`, `poweroff`, `systemctl poweroff\|reboot\|halt\|kexec\|soft-reboot`, `init 0`, `init 6` | deny | deny | deny | deny |
//! | SIGKILL from `kill` (`-9`, `-KILL`, `-SIGKILL`, `-s KILL`, `-n 9`, `--signal=KILL`), and `killall` or `pkill` with any signal but 0 | n/o | n/o | deny | deny |
//!
//! A program named by a relative path (`./scripts/reboot`) is the project's own and is left alone.
//! `kill <pid>` sends SIGTERM and passes at every tier; the kills that are refused at every tier
//! (PID -1, a coding agent, every process) are the kill guard's ([`crate::gates::kill`]).
//! Positions come from the shell parser, so a commit message naming `sudo` is data.
//!
//! Not seen: a program held in a variable (`$SUDO`), a script file, and the same action through
//! another tool (`telinit 0`, `diskutil apfs eraseVolume`).

use std::path::Path;

use crate::context::shell::{self, base_name, SimpleCommand, Word};
use crate::gate::Verdict;
use crate::gates::bash::MAX_PARSE_BYTES;
use crate::gates::shellcmd;
use crate::headless;
use crate::policy::tier::{Tier, TierContext};
use crate::policy::Policy;

/// Words whose presence sends a command to the full check (lowercase).
const NEEDLES: &[&str] = &[
    "sudo",
    "doas",
    "pkexec",
    "run0",
    "su",
    "diskutil",
    "init",
    "crontab",
    "launchctl",
    "dd",
    "mkfs",
    "newfs",
    "shutdown",
    "reboot",
    "halt",
    "poweroff",
    "systemctl",
    "kill",
];

/// The programs this guard judges, other than `mkfs.*` and `newfs_*`.
const PROGRAMS: &[&str] = &[
    "sudo",
    "doas",
    "pkexec",
    "run0",
    "su",
    "diskutil",
    "init",
    "crontab",
    "launchctl",
    "dd",
    "gdd",
    "shutdown",
    "reboot",
    "halt",
    "poweroff",
    "systemctl",
    "kill",
    "killall",
    "pkill",
];

/// Devices `dd` may write to: they hold no data.
const HARMLESS_DEVICES: &[&str] = &[
    "/dev/null",
    "/dev/zero",
    "/dev/stdout",
    "/dev/stderr",
    "/dev/tty",
];

/// `systemctl` verbs that turn the machine off or restart it.
const POWER_VERBS: &[&str] = &["poweroff", "reboot", "halt", "kexec", "soft-reboot"];

/// Programs that run a command as another user, root above all.
const PRIVILEGE: &[&str] = &["sudo", "doas", "pkexec", "run0", "su"];

/// `diskutil` verbs that erase a disk or a volume (lowercase: diskutil takes them in any case).
const ERASE_VERBS: &[&str] = &[
    "erasedisk",
    "erasevolume",
    "zerodisk",
    "randomdisk",
    "secureerase",
    "partitiondisk",
];

/// `init` runlevels that turn the machine off (0) or restart it (6).
const POWER_RUNLEVELS: &[&str] = &["0", "6"];

/// `launchctl` subcommands that start a job.
const LAUNCH_VERBS: &[&str] = &["load", "bootstrap", "submit"];

fn is_judged(program: &str) -> bool {
    PROGRAMS.contains(&program) || program.starts_with("mkfs") || program.starts_with("newfs")
}

/// What one command does that this guard refuses, and from which tier.
struct Finding {
    from: Tier,
    reason: String,
    /// Whether it is `sudo` itself, which a CI run waives below Medium.
    sudo: bool,
}

/// Decide a Bash `command` against the system guard (see the module docs). `None` when it does
/// none of these at `tier`.
pub fn decide(command: &str, _cwd: &Path, policy: &Policy, tier: Tier) -> Option<Verdict> {
    if command.len() > MAX_PARSE_BYTES || !may_concern(command) {
        return None;
    }
    let parsed = shell::parse(command);
    let runtime = TierContext {
        tier,
        ..policy.runtime
    };
    // A CI job may run `sudo` on its runner below Medium; what it runs keeps its own verdicts.
    let ci = std::cell::OnceCell::new();
    let waived = |tool: &str| {
        tool == "sudo" && *ci.get_or_init(|| headless::ci_waives(&runtime, privilege(tool)))
    };
    // The parser strips `sudo` and `doas` off the command they run.
    if let Some(tool) = parsed
        .wrappers
        .iter()
        .find(|w| PRIVILEGE.contains(&w.as_str()) && !waived(w))
    {
        return Some(Verdict::Deny(privilege(tool)));
    }
    parsed
        .commands
        .iter()
        .filter_map(judge)
        .find(|f| tier >= f.from && !(f.sudo && waived("sudo")))
        .map(|f| Verdict::Deny(f.reason))
}

/// Whether `command` may name one of the programs at all: a needle in it, with quotes and
/// backslashes between its letters skipped, or an ANSI-C quoted word, which can spell any.
fn may_concern(command: &str) -> bool {
    if command.contains("$'") {
        return true;
    }
    let letters: String = command
        .chars()
        .filter(|c| !matches!(c, '\\' | '\'' | '"'))
        .flat_map(char::to_lowercase)
        .collect();
    NEEDLES.iter().any(|n| letters.contains(n))
}

/// The finding of one command, behind runners the parser leaves in place (`taskset`, `flock`).
fn judge(cmd: &SimpleCommand) -> Option<Finding> {
    let words = &cmd.words;
    let first = words.first()?;
    let at = match is_judged(&cmd.program()) {
        true => 0,
        false => shellcmd::peel(words, is_judged)?,
    };
    let word = if at == 0 { first } else { &words[at] };
    // A program named by a relative path is a file of the project.
    if word.text.contains('/') && !word.text.starts_with('/') {
        return None;
    }
    let program = base_name(&word.text);
    let args = &words[at + 1..];
    let always = |reason: String| Finding {
        from: Tier::Off,
        reason,
        sudo: false,
    };
    match program.as_str() {
        p if PRIVILEGE.contains(&p) => Some(Finding {
            sudo: p == "sudo",
            ..always(privilege(p))
        }),
        "diskutil" => args
            .iter()
            .find(|w| !w.text.starts_with('-'))
            .filter(|verb| ERASE_VERBS.contains(&verb.text.to_ascii_lowercase().as_str()))
            .map(|verb| {
                always(format!(
                    "safe-ai-skill system guard: `diskutil {}` erases the disk or volume it is \
                     given, and that is refused at every tier. If you want it, run it yourself.",
                    verb.text
                ))
            }),
        "init" => first_positional(args)
            .filter(|level| POWER_RUNLEVELS.contains(&level.as_str()))
            .map(|level| always(power(&format!("init {level}")))),
        "crontab" if installs_crontab(args) => Some(always(format!(
            "safe-ai-skill system guard: `crontab {}` changes the user's crontab, whose jobs run \
             later outside this session, and that is refused at every tier. If you want it, run it \
             yourself (`crontab -l` lists it).",
            shown(args)
        ))),
        "launchctl" => launch(args).map(|verb| {
            always(format!(
                "safe-ai-skill system guard: `launchctl {verb}` starts a launchd job, which runs \
                 outside this session and again at the next login, and that is refused at every \
                 tier. If you want it, run it yourself."
            ))
        }),
        "dd" | "gdd" => onto_device(args).map(|device| {
            always(format!(
                "safe-ai-skill system guard: `{program}` writes onto the device {device}, which \
                 erases what is on it, and that is refused at every tier. If you want it, run it \
                 yourself."
            ))
        }),
        p if p.starts_with("mkfs") || p.starts_with("newfs") => Some(always(format!(
            "safe-ai-skill system guard: `{p}` makes a new file system, which erases the device it \
             is given, and that is refused at every tier. If you want it, run it yourself."
        ))),
        "shutdown" | "reboot" | "halt" | "poweroff" => Some(always(power(&program))),
        "systemctl" => first_positional(args)
            .filter(|verb| POWER_VERBS.contains(&verb.as_str()))
            .map(|verb| always(power(&format!("systemctl {verb}")))),
        "kill" if sigkill(args) => Some(kill_finding("kill -9")),
        "killall" | "pkill" if signals(args) => Some(kill_finding(&program)),
        _ => None,
    }
}

/// A command's arguments for a reason, at most 60 characters.
fn shown(args: &[Word]) -> String {
    let text: Vec<&str> = args.iter().map(|w| w.text.as_str()).collect();
    let text = text.join(" ");
    match text.char_indices().nth(60) {
        Some((cut, _)) => format!("{}…", &text[..cut]),
        None => text,
    }
}

fn privilege(tool: &str) -> String {
    format!(
        "safe-ai-skill system guard: `{tool}` is refused at every tier. If it is needed, run it \
         yourself."
    )
}

fn power(what: &str) -> String {
    format!(
        "safe-ai-skill system guard: `{what}` turns this machine off or restarts it, and that is \
         refused at every tier. If you want it, run it yourself."
    )
}

fn kill_finding(what: &str) -> Finding {
    Finding {
        sudo: false,
        from: Tier::Medium,
        reason: format!(
            "safe-ai-skill system guard: `{what}` kills processes with no chance to clean up or \
             by name, which tier medium and high refuse. Stop one process with `kill <pid>`, or ask \
             the user to run it."
        ),
    }
}

/// The first word that is no option.
fn first_positional(args: &[Word]) -> Option<String> {
    args.iter()
        .map(|w| w.text.to_ascii_lowercase())
        .find(|t| !t.starts_with('-'))
}

/// Whether `crontab` with `args` writes the crontab: anything but a listing (`-l`, with `-u USER`)
/// or a help or version flag.
fn installs_crontab(args: &[Word]) -> bool {
    let mut i = 0;
    let mut lists = false;
    while let Some(w) = args.get(i) {
        match w.text.as_str() {
            "-u" => i += 1,
            "-l" => lists = true,
            "-h" | "--help" | "-V" | "--version" => return false,
            _ => return true,
        }
        i += 1;
    }
    !lists
}

/// The subcommand that starts a job, if `launchctl` with `args` runs one; `asuser UID` is looked
/// through.
fn launch(args: &[Word]) -> Option<String> {
    let verb = first_positional(args)?;
    if verb == "asuser" {
        let at = args.iter().position(|w| w.text == "asuser")?;
        let rest = args.get(at + 2..)?;
        let (inner, more) = rest.split_first()?;
        return match base_name(&inner.text).as_str() {
            "launchctl" => launch(more),
            _ => None,
        };
    }
    LAUNCH_VERBS.contains(&verb.as_str()).then_some(verb)
}

/// The device `dd` with `args` writes onto, if it writes onto one.
fn onto_device(args: &[Word]) -> Option<String> {
    let target = args.iter().rev().find_map(|w| w.text.strip_prefix("of="))?;
    let device = target.strip_prefix("/dev/")?;
    let harmless = HARMLESS_DEVICES.contains(&target)
        || device
            .strip_prefix("fd/")
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
    (!harmless).then(|| target.to_string())
}

/// Whether `kill` with `args` sends SIGKILL.
fn sigkill(args: &[Word]) -> bool {
    let is_kill = |s: &str| {
        let s = s.to_ascii_uppercase();
        matches!(s.as_str(), "9" | "KILL" | "SIGKILL")
    };
    let mut i = 0;
    while let Some(w) = args.get(i) {
        let t = w.text.as_str();
        if t == "--" || !t.starts_with('-') {
            return false;
        }
        let takes_value = matches!(t, "-s" | "-n" | "--signal");
        // `-SIGNAL`, and `-sSIGNAL` as procps reads it (bash reads `-sigkill` as the first).
        let candidates = match takes_value {
            true => vec![args.get(i + 1).map_or("", |v| v.text.as_str())],
            false => [
                t.strip_prefix("--signal="),
                t.strip_prefix("-s"),
                t.get(1..),
            ]
            .into_iter()
            .flatten()
            .collect(),
        };
        if candidates.into_iter().any(is_kill) {
            return true;
        }
        i += if takes_value { 2 } else { 1 };
    }
    false
}

/// Whether `killall` or `pkill` with `args` sends a signal: anything but signal 0, a listing, or
/// a help or version flag.
fn signals(args: &[Word]) -> bool {
    let quiet = |t: &str| {
        matches!(
            t,
            "-0" | "-l" | "--list" | "-L" | "--table" | "-h" | "--help" | "-V" | "--version"
        )
    };
    let zero = args
        .windows(2)
        .any(|pair| matches!(pair[0].text.as_str(), "-s" | "--signal") && pair[1].text == "0")
        || args.iter().any(|w| w.text == "--signal=0");
    !(zero || args.iter().any(|w| quiet(&w.text)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(args: &str) -> Vec<Word> {
        args.split_whitespace().map(Word::spelled).collect()
    }

    #[test]
    fn sigkill_spellings() {
        for yes in [
            "-9 1",
            "-KILL 1",
            "-kill 1",
            "-SIGKILL 1",
            "-s KILL 1",
            "-s 9 1",
            "-sKILL 1",
            "-n 9 1",
            "--signal=KILL 1",
            "--signal 9 1",
        ] {
            assert!(sigkill(&words(yes)), "{yes}");
        }
        for no in [
            "1",
            "-15 1",
            "-TERM 1",
            "-s TERM 1",
            "-0 1",
            "-l",
            "-- -9",
            "1 -9",
        ] {
            assert!(!sigkill(&words(no)), "{no}");
        }
    }

    #[test]
    fn crontab_listings_pass() {
        for no in ["-l", "-u me -l", "--help"] {
            assert!(!installs_crontab(&words(no)), "{no}");
        }
        for yes in ["", "jobs.txt", "-", "-e", "-r", "-u root jobs.txt", "-u me"] {
            assert!(installs_crontab(&words(yes)), "{yes:?}");
        }
    }

    #[test]
    fn devices_dd_may_write() {
        assert_eq!(
            onto_device(&words("if=x of=/dev/disk2")).as_deref(),
            Some("/dev/disk2")
        );
        for no in [
            "of=/dev/null",
            "of=/dev/fd/1",
            "of=out.img",
            "if=/dev/sda of=b.img",
            "if=x",
        ] {
            assert_eq!(onto_device(&words(no)), None, "{no}");
        }
    }

    #[test]
    fn the_prefilter_sees_through_quotes() {
        assert!(may_concern("s'u'do ls"));
        assert!(may_concern("$'\\x73udo' ls"));
        assert!(!may_concern("npm test"));
    }
}

//! System guard: commands that act on the machine rather than the project.
//!
//! | What | Off | Relaxed | Medium | High |
//! |---|---|---|---|---|
//! | `sudo`, `sudoedit`, `doas`, `pkexec`, `run0`, `su`, wherever a command starts (behind wrappers, in `sh -c` strings, as the command of `launchctl asuser`) | n/o | deny | deny | deny |
//! | … `sudo` in a CI run ([`headless::ci_waives`]: the hook's own CI marker, a session no other one started) | n/o | n/o | deny | deny |
//! | A crontab installed, edited or removed: `crontab FILE`, `crontab -`, `-e`, `-r` (`crontab -l` lists it and passes) | n/o | deny | deny | deny |
//! | A launchd job started: `launchctl load`, `bootstrap`, `submit` | n/o | deny | deny | deny |
//! | `dd` (or `gdd`) onto a device: `of=/dev/…`, or its output redirected there, other than `/dev/null`, `/dev/zero`, `/dev/stdout`, `/dev/stderr`, `/dev/tty` and `/dev/fd/N`; the path as the line gives it ([`Line`]) | n/o | deny | deny | deny |
//! | A file system made or a disk erased: `mkfs`, `mkfs.*`, `newfs`, `newfs_*`, `diskutil eraseDisk\|eraseVolume\|zeroDisk\|randomDisk\|secureErase\|partitionDisk\|reformat\|eraseOptical\|splitPartition\|mergePartitions`, `diskutil apfs\|ap eraseVolume\|deleteVolume\|deleteContainer\|deleteVolumeGroup\|deleteSnapshot\|deleteVolumeSnapshot\|create\|createContainer`, `diskutil appleRAID\|ar delete\|create\|add\|repairMirror` (and `destroyRAID`, `createRAID`, `addToRAID`, `repairMirror`), `diskutil coreStorage\|cs delete\|deleteLVG`, also after `diskutil quiet` | n/o | deny | deny | deny |
//! | The machine turned off or restarted: `shutdown`, `reboot`, `halt`, `poweroff`, `systemctl poweroff\|reboot\|halt\|kexec\|soft-reboot` (after options and their values), `init 0`, `init 6`, `telinit 0`, `telinit 6` | n/o | deny | deny | deny |
//! | SIGKILL from `kill` (`-9`, `-09`, `-+9`, `-KILL`, `-SIGKILL`, `-s KILL`, `-n 9`, `--signal=KILL`), and `killall` or `pkill` with any signal but 0 | n/o | n/o | deny | deny |
//!
//! At Off safe-ai-skill is quiet, so the guard has no say there; from Relaxed up it refuses these.
//! A program named by a relative path (`./scripts/reboot`) is the project's own and is left alone.
//! In a virtual machine that shares this machine's home (`orb sudo reboot`, `colima ssh -- sudo
//! mkfs.ext4 /dev/vdb`), turning the machine off, writing onto its devices, making a file system and
//! the signals act on that machine and are left to it ([`shell::Parsed::runs_in_machine`]); a
//! privilege tool the parser keeps and a crontab keep their rows, since a crontab's jobs run later
//! and see the shared home.
//! `kill <pid>` sends SIGTERM and passes at every tier; the kills that are refused at every tier
//! (PID -1, a coding agent, every process) are the kill guard's ([`crate::gates::kill`]).
//! Positions come from the shell parser, so a commit message naming `sudo` is data, and every line
//! is parsed: a spelling the parser resolves (`x=s; ${x}udo`, `r$()eboot`) is judged as what it makes.
//!
//! Not seen: a program held in a variable (`$SUDO`), a script file, and the same action through
//! another tool this guard does not name.

use std::path::Path;

use crate::context::shell::{self, base_name, Word};
use crate::gate::Verdict;
use crate::gates::bash::MAX_PARSE_BYTES;
use crate::gates::shellcmd;
use crate::headless;
use crate::policy::tier::{Tier, TierContext};
use crate::policy::Policy;

/// The programs this guard judges, other than `mkfs.*` and `newfs_*`.
const PROGRAMS: &[&str] = &[
    "sudo",
    "sudoedit",
    "doas",
    "pkexec",
    "run0",
    "su",
    "diskutil",
    "init",
    "telinit",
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
const PRIVILEGE: &[&str] = &["sudo", "sudoedit", "doas", "pkexec", "run0", "su"];

/// `systemctl` options that take the next word as their value.
const SYSTEMCTL_VALUES: &[&str] = &[
    "-H",
    "--host",
    "-M",
    "--machine",
    "-t",
    "--type",
    "-p",
    "--property",
    "-P",
    "-s",
    "--signal",
    "-n",
    "--lines",
    "-o",
    "--output",
    "--message",
    "--state",
    "--job-mode",
    "--kill-whom",
    "--kill-value",
    "--what",
    "--when",
    "--root",
    "--image",
    "--image-policy",
    "--preset-mode",
    "--timestamp",
    "--reboot-argument",
    "--boot-loader-menu",
    "--boot-loader-entry",
    "--check-inhibitors",
    "--drop-in",
];

/// `diskutil` verbs that erase a disk or a volume, split or merge partitions, or make a RAID set
/// on disks or change its disks (lowercase: diskutil takes them in any case). The RAID ones are
/// the deprecated names of the `appleRAID` verbs in [`GROUP_ERASE_VERBS`].
const ERASE_VERBS: &[&str] = &[
    "erasedisk",
    "erasevolume",
    "zerodisk",
    "randomdisk",
    "secureerase",
    "partitiondisk",
    "reformat",
    "eraseoptical",
    "splitpartition",
    "mergepartitions",
    "createraid",
    "destroyraid",
    "addtoraid",
    "repairmirror",
];

/// `diskutil`'s verb groups, by each of their names, with their verbs that erase or delete a
/// volume, a container, a volume group, a snapshot, a RAID set or a logical volume group, or
/// make a new container or RAID set on a disk (lowercase).
const GROUP_ERASE_VERBS: &[(&[&str], &[&str])] = &[
    (
        &["apfs", "ap"],
        &[
            "erasevolume",
            "deletevolume",
            "deletecontainer",
            "deletevolumegroup",
            "deletesnapshot",
            "deletevolumesnapshot",
            "create",
            "createcontainer",
        ],
    ),
    (
        &["appleraid", "ar"],
        &["delete", "create", "add", "repairmirror"],
    ),
    (&["corestorage", "cs"], &["delete", "deletelvg"]),
];

/// `telinit` options that take the next word as their value (`-t SECONDS`, `-e VAR=VALUE`).
const TELINIT_VALUES: &[&str] = &["-t", "-e"];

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
    /// Whether it acts on the machine the command runs on (turns it off, writes onto its devices,
    /// signals its processes): in a virtual machine of this one, that machine's own
    /// ([`shell::Parsed::runs_in_machine`]). A privilege tool and a crontab are not: the first is
    /// the parser's to judge there, and the jobs of the second run later and see the shared home.
    own: bool,
}

/// Decide a Bash `command` against the system guard (see the module docs). `None` when it does
/// none of these at `tier`.
pub fn decide(command: &str, _cwd: &Path, policy: &Policy, tier: Tier) -> Option<Verdict> {
    if command.len() > MAX_PARSE_BYTES {
        return None;
    }
    // Every line is parsed: a text prefilter would drop spellings the parser resolves
    // (`x=s; ${x}udo`, `r$()eboot`).
    let parsed = shell::parse(command);
    let line = Line {
        parsed: &parsed,
        paths: shell::LinePaths::new(command, &parsed, &[]),
    };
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
    (0..parsed.commands.len())
        .filter_map(|at| judge(at, &line).filter(|f| !(f.own && parsed.runs_in_machine(at))))
        .find(|f| tier >= f.from && !(f.sudo && waived("sudo")))
        .map(|f| Verdict::Deny(f.reason))
}

/// The line a command is judged in: its redirections, its `cd`s and its variables.
struct Line<'a> {
    parsed: &'a shell::Parsed,
    paths: shell::LinePaths,
}

impl Line<'_> {
    /// The folder the last `cd` or `pushd` before the command at `at` moves into, when the line
    /// spells it out as an absolute path.
    fn cwd_at(&self, at: usize) -> Option<String> {
        let cd = self.parsed.commands[..at]
            .iter()
            .rev()
            .find(|cmd| matches!(cmd.program().as_str(), "cd" | "pushd"))?;
        let target = cd.words.iter().skip(1).find(|w| !w.text.starts_with('-'))?;
        self.paths
            .expand(&target.text)
            .into_iter()
            .find(|dir| dir.starts_with('/'))
    }

    /// Every path the word `text` of the command at `at` may name, absolute where the line
    /// says where it is; the word as written when the line does not spell out its variables
    /// (`/dev/$DISK` is still under `/dev/`).
    fn paths_of(&self, text: &str, at: usize) -> Vec<String> {
        let cwd = self.cwd_at(at);
        let mut paths = self.paths.expand(text);
        if paths.is_empty() {
            paths.push(text.to_string());
        }
        paths
            .into_iter()
            .map(|path| match (&cwd, path.starts_with('/')) {
                (Some(cwd), false) => format!("{cwd}/{path}"),
                _ => path,
            })
            .collect()
    }
}

/// The finding of the command at `at`, behind runners the parser leaves in place (`taskset`,
/// `flock`).
fn judge(at_command: usize, line: &Line<'_>) -> Option<Finding> {
    let cmd = &line.parsed.commands[at_command];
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
        own: true,
    };
    match program.as_str() {
        p if PRIVILEGE.contains(&p) => Some(Finding {
            sudo: p == "sudo",
            own: false,
            ..always(privilege(p))
        }),
        "diskutil" => diskutil_erase(args).map(|verb| {
            always(format!(
                "safe-ai-skill system guard: `diskutil {verb}` erases or deletes what it is \
                 given on a disk, and that is refused from tier relaxed up. If you want it, run \
                 it yourself."
            ))
        }),
        "init" => first_positional(args)
            .filter(|level| POWER_RUNLEVELS.contains(&level.as_str()))
            .map(|level| always(power(&format!("init {level}")))),
        "telinit" => telinit_level(args)
            .filter(|level| POWER_RUNLEVELS.contains(&level.as_str()))
            .map(|level| always(power(&format!("telinit {level}")))),
        "crontab" if installs_crontab(args) => Some(Finding {
            own: false,
            ..always(format!(
                "safe-ai-skill system guard: `crontab {}` changes the user's crontab, whose jobs \
                 run later outside this session, and that is refused from tier relaxed up. If you \
                 want it, run it yourself (`crontab -l` lists it).",
                shown(args)
            ))
        }),
        "launchctl" if as_another_user(args).is_some_and(|p| PRIVILEGE.contains(&p.as_str())) => {
            let tool = as_another_user(args).unwrap_or_default();
            Some(Finding {
                own: false,
                ..always(privilege(&tool))
            })
        }
        "launchctl" => launch(args).map(|verb| {
            always(format!(
                "safe-ai-skill system guard: `launchctl {verb}` starts a launchd job, which runs \
                 outside this session and again at the next login, and that is refused from tier \
                 relaxed up. If you want it, run it yourself."
            ))
        }),
        "dd" | "gdd" => onto_device(args, at_command, line).map(|device| {
            always(format!(
                "safe-ai-skill system guard: `{program}` writes onto the device {device}, which \
                 erases what is on it, and that is refused from tier relaxed up. If you want it, run \
                 it yourself."
            ))
        }),
        p if p.starts_with("mkfs") || p.starts_with("newfs") => Some(always(format!(
            "safe-ai-skill system guard: `{p}` makes a new file system, which erases the device it \
             is given, and that is refused from tier relaxed up. If you want it, run it \
             yourself."
        ))),
        "shutdown" | "reboot" | "halt" | "poweroff" => Some(always(power(&program))),
        "systemctl" => systemctl_verb(args)
            .filter(|verb| POWER_VERBS.contains(&verb.as_str()))
            .map(|verb| always(power(&format!("systemctl {verb}")))),
        "kill" if sigkill(args) => Some(kill_finding("kill -9")),
        "killall" | "pkill" if signals(&program, args) => Some(kill_finding(&program)),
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
        "safe-ai-skill system guard: `{tool}` is refused from tier relaxed up. If it is needed, run it \
         yourself."
    )
}

fn power(what: &str) -> String {
    format!(
        "safe-ai-skill system guard: `{what}` turns this machine off or restarts it, and that is \
         refused from tier relaxed up. If you want it, run it yourself."
    )
}

fn kill_finding(what: &str) -> Finding {
    Finding {
        sudo: false,
        own: true,
        from: Tier::Medium,
        reason: format!(
            "safe-ai-skill system guard: `{what}` kills processes with no chance to clean up or \
             by name, which tier medium and high refuse. Stop one process with `kill <pid>`, or ask \
             the user to run it."
        ),
    }
}

/// The verb of `systemctl` with `args`: the first word that is neither an option nor the value of
/// one (`--message x reboot`, `-H host reboot`).
fn systemctl_verb(args: &[Word]) -> Option<String> {
    let mut words = args.iter().map(|w| w.text.to_ascii_lowercase());
    while let Some(word) = words.next() {
        if !word.starts_with('-') {
            return Some(word);
        }
        if SYSTEMCTL_VALUES
            .iter()
            .any(|o| o.eq_ignore_ascii_case(&word))
        {
            words.next();
        }
    }
    None
}

/// The erase verb `diskutil` with `args` runs, as written: one of [`ERASE_VERBS`], or a group's
/// name followed by one of its [`GROUP_ERASE_VERBS`], after diskutil's leading `quiet`.
fn diskutil_erase(args: &[Word]) -> Option<String> {
    let mut verbs = args.iter().filter(|w| !w.text.starts_with('-'));
    let mut verb = verbs.next()?;
    if verb.text.eq_ignore_ascii_case("quiet") {
        verb = verbs.next()?;
    }
    let lower = verb.text.to_ascii_lowercase();
    if ERASE_VERBS.contains(&lower.as_str()) {
        return Some(verb.text.clone());
    }
    let (_, erase) = GROUP_ERASE_VERBS
        .iter()
        .find(|(names, _)| names.contains(&lower.as_str()))?;
    let inner = verbs.next()?;
    erase
        .contains(&inner.text.to_ascii_lowercase().as_str())
        .then(|| format!("{} {}", verb.text, inner.text))
}

/// The runlevel `telinit` with `args` switches to: the first word that is neither an option nor
/// the value of one.
fn telinit_level(args: &[Word]) -> Option<String> {
    let mut words = args.iter().map(|w| w.text.to_ascii_lowercase());
    while let Some(word) = words.next() {
        if !word.starts_with('-') {
            return Some(word);
        }
        if TELINIT_VALUES.contains(&word.as_str()) {
            words.next();
        }
    }
    None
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

/// The program `launchctl asuser UID` runs, by its base name.
fn as_another_user(args: &[Word]) -> Option<String> {
    let at = args.iter().position(|w| w.text == "asuser")?;
    args.get(at + 2).map(|inner| base_name(&inner.text))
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

/// The device `dd` with `args`, the command at `at` of `line`, writes onto, if it writes onto one:
/// through `of=` (the last one counts) or, without one, through a redirect of its output. The path
/// is read as the line gives it: its variables, the folder a `cd` before it moves into, and doubled
/// slashes or `.` parts.
fn onto_device(args: &[Word], at: usize, line: &Line<'_>) -> Option<String> {
    let target = match args.iter().rev().find_map(|w| w.text.strip_prefix("of=")) {
        Some(target) => target.to_string(),
        None => {
            let streams = line.parsed.streams_of(at)?;
            let out = streams.redirections.iter().rev().find(|r| {
                matches!(r.op.as_str(), ">" | ">>" | ">|" | "&>" | "&>>" | "<>")
                    && r.fd.as_deref().is_none_or(|fd| fd == "1")
            })?;
            out.target.as_ref()?.text.clone()
        }
    };
    line.paths_of(&target, at)
        .into_iter()
        .map(|path| normal_path(&path))
        .find(|path| is_device(path))
}

/// `path` with doubled slashes, `.` parts and `..` after a folder taken out.
fn normal_path(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    match path.starts_with('/') {
        true => format!("/{}", parts.join("/")),
        false => parts.join("/"),
    }
}

/// Whether `path`, normalised, is a device that holds data: under `/dev/`, other than the
/// [`HARMLESS_DEVICES`] and `/dev/fd/N`.
fn is_device(path: &str) -> bool {
    let Some(device) = path.strip_prefix("/dev/") else {
        return false;
    };
    let descriptor = device
        .strip_prefix("fd/")
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
    !HARMLESS_DEVICES.contains(&path) && !descriptor
}

/// Whether `kill` with `args` sends SIGKILL.
fn sigkill(args: &[Word]) -> bool {
    // The shell reads a number with leading zeros or a plus sign (`-09`, `-+9`) as 9.
    let is_kill = |s: &str| {
        let s = s.to_ascii_uppercase();
        let number = s.strip_prefix('+').unwrap_or(&s);
        matches!(s.as_str(), "KILL" | "SIGKILL")
            || (!number.is_empty()
                && number.bytes().all(|b| b.is_ascii_digit())
                && number.trim_start_matches('0') == "9")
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

/// Whether `killall` or `pkill` (`program`) with `args` sends a signal: anything but signal 0, a
/// listing of `killall`, or a help or version flag. For `pkill`, `-l` prints each kill as it sends
/// it and `-s` names a session, so neither keeps it from killing.
fn signals(program: &str, args: &[Word]) -> bool {
    let pkill = program == "pkill";
    let quiet = |t: &str| {
        matches!(t, "-0" | "-h" | "--help" | "-V" | "--version")
            || (!pkill && matches!(t, "-l" | "--list" | "-L" | "--table"))
    };
    let signal_options: &[&str] = match pkill {
        true => &["--signal"],
        false => &["-s", "--signal"],
    };
    let zero = args
        .windows(2)
        .any(|pair| signal_options.contains(&pair[0].text.as_str()) && pair[1].text == "0")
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
            "-09 1",
            "-+9 1",
            "-s 09 1",
            "-n 009 1",
        ] {
            assert!(sigkill(&words(yes)), "{yes}");
        }
        for no in [
            "1",
            "-15 1",
            "-TERM 1",
            "-s TERM 1",
            "-0 1",
            "-019 1",
            "-90 1",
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
        let onto = |command: &str| {
            let parsed = shell::parse(command);
            let line = Line {
                parsed: &parsed,
                paths: shell::LinePaths::new(command, &parsed, &[]),
            };
            let at = parsed.commands.iter().rposition(|c| c.program() == "dd")?;
            onto_device(&parsed.commands[at].words[1..], at, &line)
        };
        assert_eq!(onto("dd if=x of=/dev/disk2").as_deref(), Some("/dev/disk2"));
        assert_eq!(
            onto("dd if=x of=//dev//disk2").as_deref(),
            Some("/dev/disk2")
        );
        for no in [
            "dd of=/dev/null",
            "dd of=/dev/fd/1",
            "dd of=out.img",
            "dd if=/dev/sda of=b.img",
            "dd if=x",
            "dd if=x 2> /dev/disk2",
        ] {
            assert_eq!(onto(no), None, "{no}");
        }
    }

    #[test]
    fn paths_are_normalised() {
        for (path, want) in [
            ("//dev/disk2", "/dev/disk2"),
            ("/dev/./disk2", "/dev/disk2"),
            ("/tmp/../dev/disk2", "/dev/disk2"),
            ("a//b/./c", "a/b/c"),
        ] {
            assert_eq!(normal_path(path), want, "{path}");
        }
    }
}

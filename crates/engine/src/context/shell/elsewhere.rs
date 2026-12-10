//! Shell code a command line gives a container, another machine or a virtual machine of this one
//! (`docker exec c bash -c '…'`, `ssh host '…'`, `multipass exec vm -- …`). The files, secrets and
//! programs there are not this machine's, so only a Solana CLI command that moves value there counts.
//! A virtual machine that shares this machine's home folder (OrbStack's `orb`, `colima ssh`) can change
//! its files, so what it runs also counts as run here.

use super::carriers::container_shell_at;
use super::{
    base_name, dynamic_family_program, mentions_family, moves_value, parse_into, shell_args,
    shell_script, Output, Parsed, Reads, ShellInput, Word,
};
use crate::context::{Argv, Network};

/// Where the code runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Place {
    /// In a container, whose CLI config is often a local validator's: a command counts when it names
    /// mainnet itself.
    Container,
    /// On a machine whose CLI config may name any cluster: one that names none counts too.
    Host,
    /// In a virtual machine that sees this machine's home folder at the same path and may write to
    /// it: as on another host, and also as run here.
    Shared,
}

/// Read `code`, which runs at `place`. Returns whether it starts with a shell that reads its script
/// from standard input.
pub(super) fn runs(out: &mut Parsed, place: Place, code: &str, depth: usize) -> bool {
    let mut there = Parsed::default();
    let script = parse_into(code, depth.saturating_add(1), true, &mut there);
    let mut hidden = there.opaque_mention
        || (there.unparseable && mentions_family(code))
        || there
            .commands
            .iter()
            .any(|c| dynamic_family_program(c, &there));
    for command in there.commands.iter().filter(|c| moves_value(&c.words)) {
        match Argv::from_shell(&command.words).network() {
            // Read below with the rest of the code.
            Some(Network::Mainnet) if place == Place::Shared => {}
            Some(Network::Mainnet) => {
                out.commands.push(command.clone());
                out.order.recorded(out.commands.len());
            }
            _ => hidden = true,
        }
    }
    if hidden && place != Place::Container {
        out.opaque = true;
        out.opaque_mention = true;
    }
    match place {
        Place::Shared => here(out, code, depth),
        _ => script.reads >= Reads::Shell,
    }
}

/// Read `code`, which a virtual machine that shares this machine's home runs, as run here: what it
/// does to the home's files it does to this machine's. A `sudo` or `doas` there gives the machine's
/// privileges, not this machine's ([`Parsed::machine`]).
fn here(out: &mut Parsed, code: &str, depth: usize) -> bool {
    let machine = std::mem::replace(&mut out.machine, true);
    let script = parse_into(code, depth.saturating_add(1), true, out);
    out.machine = machine;
    script.reads >= Reads::Shell
}

/// The script that `words` give a shell in a container, and whether that shell reads its standard
/// input instead.
pub(super) fn script_of(words: &[Word]) -> Option<(Option<&Word>, bool)> {
    let (shell, args) = words.get(container_shell_at(words)?..)?.split_first()?;
    match shell_script(shell_args(&base_name(&shell.text), args)) {
        ShellInput::Script(script) => Some((Some(script), false)),
        ShellInput::Stdin => Some((None, true)),
        ShellInput::File(_) => None,
    }
}

/// Programs that run a command in a virtual machine of this one: `multipass exec`, `limactl shell`
/// and its wrapper `lima`, OrbStack's `orb` and `orbctl run`, and `colima ssh`. The machine has its own
/// Solana CLI config, so the command runs as on another host ([`place_of`]).
pub(super) const MACHINES: &[&str] = &["multipass", "limactl", "lima", "orb", "orbctl", "colima"];

/// Of [`MACHINES`], those whose machines see this machine's home folder at the same path and may write
/// to it by default: OrbStack ("use the same paths you would on Mac, such as `/Users/foo`",
/// <https://docs.orbstack.dev/machines/file-sharing>) and Colima (its default `colima.yaml`: "$HOME is
/// mounted as writable"). Lima mounts the home read-only by default.
const SHARED_HOME: &[&str] = &["orb", "orbctl", "colima"];

/// Where a command that `program`, one of [`MACHINES`], runs in its machine counts.
pub(super) fn place_of(program: &str) -> Place {
    match SHARED_HOME.contains(&program) {
        true => Place::Shared,
        false => Place::Host,
    }
}

/// The options of `orb` and `orbctl run` that take a value: the machine and the user
/// (<https://docs.orbstack.dev/machines/commands>).
const ORB_VALUES: &[&str] = &["-m", "--machine", "-u", "--user"];

/// The subcommands of `orb` that manage machines rather than run a command in one
/// (<https://docs.orbstack.dev/machines/commands>).
const ORB_SUBCOMMANDS: &[&str] = &[
    "completion",
    "config",
    "create",
    "debug",
    "default",
    "delete",
    "docker",
    "help",
    "info",
    "k8s",
    "list",
    "login",
    "logout",
    "logs",
    "migrate",
    "pull",
    "push",
    "rename",
    "report",
    "reset",
    "restart",
    "ssh",
    "start",
    "status",
    "stop",
    "update",
    "version",
];

/// The option of `colima` that takes a value: the profile, a flag of every subcommand
/// (<https://github.com/abiosoft/colima/blob/main/cmd/root/root.go>).
const COLIMA_VALUES: &[&str] = &["-p", "--profile"];

/// The index of the first word of `words` from `at` on that is no option, or of the one after `--`;
/// `values` take the next word.
fn after_options(words: &[Word], mut at: usize, values: &[&str]) -> usize {
    while let Some(text) = words.get(at).map(|w| w.text.as_str()) {
        if text == "--" {
            return at + 1;
        }
        if !text.starts_with('-') || text == "-" {
            break;
        }
        at += 1 + usize::from(values.contains(&text));
    }
    at
}

/// Where the command that `words` run in a virtual machine ([`MACHINES`]) starts, and whether there
/// is one: `limactl shell vm` and `lima` alone start a login shell, which reads its standard input.
/// `None` for another of their subcommands.
pub(super) fn machine_command(words: &[Word]) -> Option<(usize, bool)> {
    let program = base_name(&words.first()?.text);
    // The subcommand, and the options that take the next word as their value.
    let (subcommand, values): (&str, &[&str]) = match program.as_str() {
        "multipass" => ("exec", &["-d", "--working-directory"]),
        "limactl" => (
            "shell",
            &[
                "--workdir",
                "--shell",
                "--log-level",
                "--log-format",
                "--sync",
            ],
        ),
        "lima" => return Some((1, words.len() > 1)),
        // `orb [-m M] [-u U] [run] CMD…` and `orbctl run [-m M] [-u U] CMD…`; `orb` alone and
        // `orbctl shell` start a login shell. `orb`'s other subcommands manage machines.
        "orb" | "orbctl" => {
            let at = after_options(words, 1, ORB_VALUES);
            let at = match words.get(at).map(|w| w.text.as_str()) {
                Some("run") => after_options(words, at + 1, ORB_VALUES),
                Some("shell") if program == "orbctl" => return Some((words.len(), false)),
                _ if program == "orbctl" => return None,
                Some(subcommand) if ORB_SUBCOMMANDS.contains(&subcommand) => return None,
                _ => at,
            };
            return Some((at, at < words.len()));
        }
        // `colima [-p P] ssh [-p P] [--] CMD…`, with `exec` and `x` for `ssh`
        // (<https://github.com/abiosoft/colima/blob/main/cmd/ssh.go>); `colima ssh` alone starts a
        // login shell.
        "colima" => {
            let at = after_options(words, 1, COLIMA_VALUES);
            if !matches!(words.get(at)?.text.as_str(), "ssh" | "exec" | "x") {
                return None;
            }
            let at = after_options(words, at + 1, COLIMA_VALUES);
            return Some((at, at < words.len()));
        }
        _ => return None,
    };
    let mut at = 1;
    let mut found = false;
    while let Some(word) = words.get(at) {
        let text = word.text.as_str();
        at += 1;
        if text.starts_with('-') {
            if values.contains(&text) {
                at += 1;
            }
            continue;
        }
        if !found {
            if text != subcommand {
                return None;
            }
            found = true;
            continue;
        }
        // The machine's name; the command follows, after `--` when there is one.
        if words.get(at).is_some_and(|w| w.text == "--") {
            at += 1;
        }
        return Some((at, at < words.len()));
    }
    None
}

/// `words` as a line that a shell reads back into the same words: a word that had quotes quoted where
/// it needs it, one that had none and an expansion as written (a `~` that began it is the home again).
pub(super) fn requoted(words: &[Word]) -> Word {
    let plain = |c: char| c.is_ascii_alphanumeric() || "-_./:=@%+,".contains(c);
    let quoted = |word: &Word| match word.dynamic
        || !word.quoted
        || (!word.text.is_empty() && word.text.chars().all(plain))
    {
        true => word.text.clone(),
        false => format!("'{}'", word.text.replace('\'', "'\\''")),
    };
    let texts: Vec<String> = words.iter().map(quoted).collect();
    Word {
        text: texts.join(" "),
        dynamic: words.iter().any(|w| w.dynamic),
        splits: false,
        quoted: true,
    }
}

/// Read what `output` hands a shell at `place`.
pub(super) fn runs_output(out: &mut Parsed, place: Place, output: &Output, depth: usize) {
    if let Some(code) = output.text() {
        runs(out, place, code, depth);
    }
}

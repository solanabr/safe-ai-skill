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

/// The options of `limactl` and of its `shell` that take a value
/// (<https://lima-vm.io/docs/reference/limactl_shell/>), with the hidden `--instance` the `lima`
/// wrapper gives (<https://github.com/lima-vm/lima/blob/master/cmd/lima>).
const LIMACTL_VALUES: &[&str] = &[
    "--log-level",
    "--log-format",
    "--workdir",
    "--shell",
    "--sync",
    "--sync-exclude",
    "--allow-env",
    "--block-env",
    "--instance",
];

/// The options of `multipass exec` and `multipass shell` that take a value
/// (<https://documentation.ubuntu.com/multipass/en/latest/reference/command-line-interface/exec/>,
/// `…/shell/`).
const MULTIPASS_VALUES: &[&str] = &["-d", "--working-directory", "--timeout"];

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
/// is one: `lima`, `limactl shell vm`, `orb`, `orbctl shell`, `colima ssh` and `multipass shell`
/// alone start a login shell, which reads its standard input. `None` for another of their
/// subcommands.
pub(super) fn machine_command(words: &[Word]) -> Option<(usize, bool)> {
    let program = base_name(&words.first()?.text);
    let at = match program.as_str() {
        // `multipass exec [OPTIONS] NAME [--] CMD…`, whose options may also stand after the name, up
        // to the `--`; `multipass shell [--timeout T] [NAME]` starts a login shell.
        "multipass" => {
            let at = after_options(words, 1, MULTIPASS_VALUES);
            match words.get(at)?.text.as_str() {
                "exec" => {}
                "shell" => return Some((words.len(), false)),
                _ => return None,
            }
            let name = after_options(words, at + 1, MULTIPASS_VALUES);
            words.get(name)?;
            after_options(words, name + 1, MULTIPASS_VALUES)
        }
        // `limactl [GLOBAL…] shell [FLAGS…] INSTANCE [--] [CMD…]`: its flags end at the instance. The
        // `lima` wrapper runs `limactl shell --instance "${LIMA_INSTANCE:-default}" "$@"`, after
        // which the words that are no flag are the command.
        "limactl" => {
            let at = after_options(words, 1, LIMACTL_VALUES);
            if words.get(at)?.text != "shell" {
                return None;
            }
            let at = after_options(words, at + 1, LIMACTL_VALUES);
            let instance = words
                .get(..at)
                .unwrap_or_default()
                .iter()
                .any(|w| w.text == "--instance" || w.text.starts_with("--instance="));
            match instance {
                true => at,
                false => {
                    words.get(at)?;
                    match words.get(at + 1).is_some_and(|w| w.text == "--") {
                        true => at + 2,
                        false => at + 1,
                    }
                }
            }
        }
        "lima" => after_options(words, 1, LIMACTL_VALUES),
        // `orb [-m M] [-u U] [run] CMD…` and `orbctl run [-m M] [-u U] CMD…`; `orb` alone and
        // `orbctl shell` start a login shell. `orb`'s other subcommands manage machines.
        "orb" | "orbctl" => {
            let at = after_options(words, 1, ORB_VALUES);
            match words.get(at).map(|w| w.text.as_str()) {
                Some("run") => after_options(words, at + 1, ORB_VALUES),
                Some("shell") if program == "orbctl" => words.len(),
                _ if program == "orbctl" => return None,
                Some(subcommand) if ORB_SUBCOMMANDS.contains(&subcommand) => return None,
                _ => at,
            }
        }
        // `colima [-p P] ssh [-p P] [--] CMD…`, with `exec` and `x` for `ssh`
        // (<https://github.com/abiosoft/colima/blob/main/cmd/ssh.go>); `colima ssh` alone starts a
        // login shell.
        "colima" => {
            let at = after_options(words, 1, COLIMA_VALUES);
            if !matches!(words.get(at)?.text.as_str(), "ssh" | "exec" | "x") {
                return None;
            }
            after_options(words, at + 1, COLIMA_VALUES)
        }
        _ => return None,
    };
    Some((at, at < words.len()))
}

/// The command that `words`, one of [`MACHINES`], run in their machine (`bash -c S` of `orb bash -c
/// S`, `sh -c S` of `multipass exec vm -- sh -c S`); `None` for one that runs none.
pub(crate) fn machine_words(words: &[Word]) -> Option<&[Word]> {
    match machine_command(words)? {
        (at, true) => words.get(at..),
        _ => None,
    }
}

/// The program of `words`, one of [`MACHINES`], when what it reads from its standard input runs as
/// code in its machine: in the login shell it starts when given no command (`orb`, `lima`, `colima
/// ssh`, `multipass shell vm`), or in a command that reads its script there (`orb bash`, `multipass
/// exec vm -- sh -s`, `limactl shell default python3 -`). A command given a script file reads it
/// as data (`lima bash parse.sh`).
pub(crate) fn machine_runs_input(words: &[Word]) -> Option<String> {
    let reads = machine_reads(words)?;
    let program = base_name(&words.first()?.text);
    (reads > Reads::Data).then_some(program)
}

/// Whether `words`, one of [`MACHINES`], run what they read from standard input as a shell's script
/// in their machine ([`machine_runs_input`], an interpreter's code left out).
pub(crate) fn machine_runs_shell(words: &[Word]) -> bool {
    matches!(
        machine_reads(words),
        Some(Reads::Elsewhere(_) | Reads::Shell | Reads::Lines)
    )
}

/// What the machine of `words`, one of [`MACHINES`], reads from their standard input: a login
/// shell's script when they give it no command, else what the command reads.
fn machine_reads(words: &[Word]) -> Option<Reads> {
    let (at, given) = machine_command(words)?;
    if !given {
        return Some(Reads::Shell);
    }
    let code = requoted(words.get(at..).unwrap_or_default());
    let mut there = Parsed::default();
    Some(parse_into(&code.text, 1, true, &mut there).reads)
}

/// `words` as a line that a shell reads back into the same words: a word that had quotes quoted where
/// it needs it, one that had none and an expansion as written (a `~` that began it is the home again).
pub(crate) fn requoted(words: &[Word]) -> Word {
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
        plain_parens: true,
    }
}

/// Read what `output` hands a shell at `place`.
pub(super) fn runs_output(out: &mut Parsed, place: Place, output: &Output, depth: usize) {
    if let Some(code) = output.text() {
        runs(out, place, code, depth);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The words of the command for a virtual machine on `line`.
    fn words_of(line: &str) -> Vec<Word> {
        let parsed = super::super::parse(line);
        let machine = parsed.commands.into_iter().find(|cmd| {
            let program = cmd.program();
            MACHINES.contains(&program.as_str())
        });
        machine.map(|cmd| cmd.words).unwrap_or_default()
    }

    #[test]
    fn where_the_command_for_a_machine_starts() {
        for (line, want) in [
            ("orb", Some("")),
            ("orb -m dev -u root uname -a", Some("uname -a")),
            ("orb run -m dev ls", Some("ls")),
            ("orb list", None),
            ("orbctl run uname -a", Some("uname -a")),
            ("orbctl shell", Some("")),
            ("orbctl list", None),
            ("lima", Some("")),
            ("lima uname -a", Some("uname -a")),
            ("lima --workdir /tmp ls", Some("ls")),
            ("limactl shell default", Some("")),
            ("limactl shell default uname -a", Some("uname -a")),
            ("limactl shell default -- ls -la", Some("ls -la")),
            (
                "limactl --log-level warn shell --shell /bin/zsh default ls",
                Some("ls"),
            ),
            ("limactl shell --instance default", Some("")),
            (
                "limactl shell --instance=default uname -a",
                Some("uname -a"),
            ),
            (
                "limactl shell --instance default uname -a",
                Some("uname -a"),
            ),
            ("limactl shell", None),
            ("limactl list", None),
            ("colima ssh", Some("")),
            ("colima -p dev ssh -- uname -a", Some("uname -a")),
            ("colima x -- ls", Some("ls")),
            ("colima start", None),
            ("multipass exec vm -- ls -la", Some("ls -la")),
            ("multipass exec -d /tmp vm ls", Some("ls")),
            ("multipass exec vm -n -- ls", Some("ls")),
            ("multipass shell", Some("")),
            ("multipass shell --timeout 30 vm", Some("")),
            ("multipass list", None),
        ] {
            let words = words_of(line);
            let got = machine_command(&words).map(|(at, given)| match given {
                true => requoted(words.get(at..).unwrap_or_default()).text,
                false => String::new(),
            });
            assert_eq!(got.as_deref(), want, "{line}");
        }
    }

    #[test]
    fn what_a_machine_runs_of_its_standard_input() {
        for line in [
            "orb",
            "orb bash",
            "orb sudo bash -s",
            "lima python3 -",
            "limactl shell default ssh host",
            "colima ssh -- bash -",
            "multipass exec vm -- sh",
            "multipass shell vm",
        ] {
            let words = words_of(line);
            assert!(machine_runs_input(&words).is_some(), "{line}");
        }
        for line in [
            "orb uname -a",
            "orb bash -c 'ls'",
            "orb python3 parse.py",
            "lima bash parse.sh",
            "multipass exec vm -- tee /tmp/x",
            "orb list",
            "colima start",
        ] {
            let words = words_of(line);
            assert!(machine_runs_input(&words).is_none(), "{line}");
        }
    }

    #[test]
    fn what_a_machine_runs_as_a_shells_script_and_the_command_it_is_given() {
        for line in [
            "orb",
            "lima bash",
            "multipass exec vm -- sh -s",
            "colima ssh",
        ] {
            assert!(machine_runs_shell(&words_of(line)), "{line}");
        }
        for line in [
            "lima python3 -",
            "orb uname -a",
            "orb list",
            "lima bash x.sh",
        ] {
            assert!(!machine_runs_shell(&words_of(line)), "{line}");
        }
        for (line, want) in [
            ("orb bash -c x", Some("bash -c x")),
            ("multipass exec vm -- sh -c x", Some("sh -c x")),
            ("lima", None),
            ("orb list", None),
        ] {
            let words = words_of(line);
            let got = machine_words(&words).map(|words| requoted(words).text);
            assert_eq!(got.as_deref(), want, "{line}");
        }
    }
}

//! Shell code a command line gives a container, another machine or a virtual machine of this one
//! (`docker exec c bash -c '…'`, `ssh host '…'`, `multipass exec vm -- …`). The files, secrets and
//! programs there are not this machine's, so only a Solana CLI command that moves value there counts.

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
            Some(Network::Mainnet) => {
                out.commands.push(command.clone());
                out.order.recorded(out.commands.len());
            }
            _ => hidden = true,
        }
    }
    if hidden && place == Place::Host {
        out.opaque = true;
        out.opaque_mention = true;
    }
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
/// and its wrapper `lima`. The machine has its own files and its own Solana CLI config, so the command
/// runs as on another host ([`Place::Host`]).
pub(super) const MACHINES: &[&str] = &["multipass", "limactl", "lima"];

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

/// `words` as a line that a shell reads back into the same words: each literal word quoted where it
/// needs it, an expansion as written.
pub(super) fn requoted(words: &[Word]) -> Word {
    let plain = |c: char| c.is_ascii_alphanumeric() || "-_./:=@%+,".contains(c);
    let quoted = |word: &Word| match word.dynamic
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

//! Shell code a command line gives a container or another machine (`docker exec c bash -c '…'`, `ssh
//! host '…'`). The files, secrets and programs there are not this machine's, so only a Solana CLI
//! command that moves value there counts.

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

/// Read what `output` hands a shell at `place`.
pub(super) fn runs_output(out: &mut Parsed, place: Place, output: &Output, depth: usize) {
    if let Some(code) = output.text() {
        runs(out, place, code, depth);
    }
}

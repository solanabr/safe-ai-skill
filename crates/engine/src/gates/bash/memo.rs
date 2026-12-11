//! The memo of a `solana` or `spl-token` transaction (`--with-memo <text>`) goes on chain, where
//! anyone can read it for good: it is judged as a request body. A secret-named variable in it asks
//! at every tier, as in a `curl` body ([`memo_verdict`]); env data flowing into it is the env-flow
//! check's ([`crate::gates::envread::is_network_sink`]).

use crate::context::shell::{self, SimpleCommand, Word};
use crate::gate::Verdict;

/// The words of `cmd` that give a memo, as words of their own (`--with-memo=<text>` too).
pub(crate) fn memos(cmd: &SimpleCommand) -> Vec<Word> {
    if !matches!(cmd.program().as_str(), "solana" | "spl-token") {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut words = cmd.words.iter().skip(1);
    while let Some(word) = words.next() {
        if word.text == "--with-memo" {
            out.extend(words.next().cloned());
        } else if let Some(text) = word.text.strip_prefix("--with-memo=") {
            out.push(Word {
                text: text.to_string(),
                ..word.clone()
            });
        }
    }
    out
}

/// Whether a memo of `cmd` holds an expansion: what it puts on chain is not spelled out.
pub(crate) fn memo_expands(cmd: &SimpleCommand) -> bool {
    memos(cmd).iter().any(|memo| memo.dynamic)
}

/// The names of the variables `text` expands (`$NAME`, `${NAME…}`).
fn expanded_names(text: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut rest = text;
    while let Some(at) = rest.find('$') {
        let after = &rest[at + 1..];
        let after = after.strip_prefix('{').unwrap_or(after);
        let end = after
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(after.len());
        let name = &after[..end];
        if !name.is_empty() && !name.starts_with(|c: char| c.is_ascii_digit()) {
            names.push(name.to_string());
        }
        rest = &after[end..];
    }
    names
}

/// An ask when a memo of a command of `command` expands a variable named for a secret, or one
/// that holds a credential: it would be published on chain.
pub(crate) fn memo_verdict(command: &str) -> Option<Verdict> {
    if !command.contains("--with-memo") {
        return None;
    }
    let parsed = shell::parse(command);
    let secret = |name: &String| {
        crate::redact::is_secret_env_name(name) || crate::gates::envread::holds_keyed_value(name)
    };
    parsed.commands.iter().find_map(|cmd| {
        let memos = memos(cmd);
        let name = memos
            .iter()
            .filter(|memo| memo.dynamic)
            .flat_map(|memo| expanded_names(&memo.text))
            .find(secret)?;
        Some(Verdict::Ask(format!(
            "`{}` puts `${name}` in a memo, on chain, where anyone can read it for good — \
             approve only if that should be published",
            cmd.program()
        )))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn first(line: &str) -> SimpleCommand {
        shell::parse(line).commands.remove(0)
    }

    #[test]
    fn the_memos_of_a_command() {
        let texts = |line: &str| -> Vec<String> {
            memos(&first(line)).into_iter().map(|w| w.text).collect()
        };
        assert_eq!(texts("solana transfer x 1 --with-memo hi"), ["hi"]);
        assert_eq!(texts("spl-token transfer m 1 x --with-memo='a b'"), ["a b"]);
        assert!(texts("solana transfer x 1").is_empty());
        assert!(texts("curl --with-memo x").is_empty());
        assert!(memo_expands(&first(
            "solana transfer x 1 --with-memo \"$X\""
        )));
        assert!(!memo_expands(&first(
            "solana transfer x 1 --with-memo '$X'"
        )));
    }

    #[test]
    fn the_variables_a_memo_expands() {
        assert_eq!(expanded_names("a $A ${B:-x} $1 $"), ["A", "B"]);
        assert!(memo_verdict("solana transfer x 1 --with-memo \"$OPENAI_API_KEY\"").is_some());
        assert!(memo_verdict("solana transfer x 1 --with-memo \"$ORDER_ID\"").is_none());
        assert!(memo_verdict("solana transfer x 1 --with-memo '$OPENAI_API_KEY'").is_none());
        assert!(memo_verdict("echo \"$OPENAI_API_KEY\" --with-memo").is_none());
    }
}

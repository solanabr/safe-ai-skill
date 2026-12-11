//! The files a `solana` command writes, for the gates that judge where a command writes as they do
//! `cp`'s destination: the default wallet's guard, the tamper tripwire and the credential stores.
//!
//! - `solana program dump <address> <file>`
//! - `solana program-v4 download <address> <file>` (`dump` too)
//! - `solana account <address> --output-file <file>` (`-o`)
//!
//! What they write is the data of an account, which anyone can set on a test cluster.

use crate::context::shell::{SimpleCommand, Word};
use crate::context::Argv;

/// The words of `cmd` that name a file it writes, each with its index in `cmd.words` (the flag's own
/// word for `--output-file=<file>`) and the path as a word of its own. Empty for any other command.
pub(crate) fn solana_written(cmd: &SimpleCommand) -> Vec<(usize, Word)> {
    if cmd.program() != "solana" {
        return Vec::new();
    }
    let argv = Argv::from_shell(&cmd.words);
    let at = |text: &str| {
        cmd.words
            .iter()
            .position(|w| std::ptr::eq(w.text.as_str(), text))
    };
    let verb = |i: usize| argv.positionals.get(i).copied().unwrap_or_default();
    match (verb(0), verb(1)) {
        ("program", "dump") | ("program-v4", "download" | "dump") => {
            // The address, then the file; where the positions are in doubt, every word after the verb.
            let from = match argv.uncertain_from {
                Some(at) if at <= 3 => 2,
                _ => 3,
            };
            let operands = argv.positionals.get(from..).unwrap_or_default();
            operands
                .iter()
                .filter_map(|text| at(text))
                .map(|i| (i, cmd.words[i].clone()))
                .collect()
        }
        ("account", _) => {
            let Some(start) = argv.positionals.first().and_then(|text| at(text)) else {
                return Vec::new();
            };
            output_files(&cmd.words, start + 1)
        }
        _ => Vec::new(),
    }
}

/// The values of `--output-file` and `-o` among `words` from `start`.
fn output_files(words: &[Word], start: usize) -> Vec<(usize, Word)> {
    let mut out = Vec::new();
    let mut i = start;
    while let Some(word) = words.get(i) {
        let text = word.text.as_str();
        let attached = text
            .strip_prefix("--output-file=")
            .or_else(|| {
                text.strip_prefix("-o")
                    .filter(|rest| !rest.is_empty() && !text.starts_with("--"))
                    .map(|rest| rest.trim_start_matches('='))
            })
            .map(str::to_string);
        if let Some(value) = attached {
            out.push((
                i,
                Word {
                    text: value,
                    ..word.clone()
                },
            ));
        } else if matches!(text, "--output-file" | "-o") {
            if let Some(value) = words.get(i + 1) {
                out.push((i + 1, value.clone()));
                i += 1;
            }
        }
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::shell;

    fn written(line: &str) -> Vec<String> {
        let parsed = shell::parse(line);
        solana_written(&parsed.commands[0])
            .into_iter()
            .map(|(i, w)| format!("{i}:{}", w.text))
            .collect()
    }

    #[test]
    fn the_files_a_solana_command_writes() {
        let a = "Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS";
        assert_eq!(
            written(&format!("solana program dump {a} out.so")),
            ["4:out.so"]
        );
        assert_eq!(
            written(&format!("solana -ud program dump {a} ~/.zshrc")),
            ["5:~/.zshrc"]
        );
        assert_eq!(
            written(&format!("solana program dump -k id.json {a} x.so")),
            ["6:x.so"]
        );
        assert_eq!(
            written(&format!("solana program-v4 download {a} f")),
            ["4:f"]
        );
        assert_eq!(
            written(&format!(
                "solana account {a} --output-file ~/.zshrc --output json"
            )),
            ["4:~/.zshrc"]
        );
        assert_eq!(
            written(&format!("solana account {a} --output-file=~/.zshrc")),
            ["3:~/.zshrc"]
        );
        assert_eq!(written(&format!("solana account {a} -o f")), ["4:f"]);
        assert_eq!(written(&format!("solana account {a} -of")), ["3:f"]);
        // In doubt, the address counts too.
        assert_eq!(
            written(&format!("solana program dump $A {a} f")),
            ["3:$A".to_string(), format!("4:{a}"), "5:f".to_string()]
        );
        for none in [
            format!("solana account {a}"),
            format!("solana program show {a}"),
            format!("solana transfer {a} 1 -ud"),
            format!("spl-token account-info {a} -o f"),
        ] {
            assert!(written(&none).is_empty(), "{none}");
        }
    }
}

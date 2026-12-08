//! What safe-ai-skill guards of its own files, the one protection tier Off keeps.
//!
//! At Off every hook is quiet (`hook` in `main.rs`) but this: the agent may not read or write
//! safe-ai-skill's data dir (its state key, grants, pins, `tier.json`, the spend ledger) or the
//! installed plugin's files (its folder under `~/.claude/plugins`, its cache and marketplace
//! copies, `installed_plugins.json` while it names safe-ai-skill, the shim, binary, `hooks.json`
//! and policy in them), through the file tools and Bash: reads, writes, deletes, moves and
//! `chmod`. Without it an agent at Off could read the state key and sign grants, pins or a tier
//! that outlast Off, or that apply at once in another project at a higher tier.
//!
//! The surfaces are the ones every tier uses, nothing copied: the tamper tripwire's protected state
//! and its plugin folders ([`tamper::own_files_bash`], [`tamper::own_files_write`]) and the read
//! gate's state key ([`read::decide_own`]). Above Off their verdicts are part of those gates.

use std::path::Path;

use serde_json::Value;

use crate::gates::read::{self, ReadVerdict};
use crate::gates::tamper;
use crate::io::Decision;

/// How every refusal of this module starts.
pub const PREFIX: &str = "safe-ai-skill protects its own files, at tier off too:";

/// The verdict on a Bash `command` run in `cwd`.
pub fn bash(command: &str, cwd: &Path) -> Decision {
    told(tamper::own_files_bash(command, cwd))
}

/// The verdict on a `Write|Edit|MultiEdit|NotebookEdit` call, or (`tool` `apply_patch`, Codex) on
/// every file of its patch.
pub fn write(tool: &str, input: Option<&Value>, cwd: &Path) -> Decision {
    let field = |k: &str| input.and_then(|i| i.get(k)).and_then(Value::as_str);
    let targets: Vec<String> = match tool {
        "apply_patch" => field("command").map(crate::adapt::patch_paths),
        _ => Some(
            ["file_path", "notebook_path"]
                .iter()
                .filter_map(|k| field(k))
                .map(str::to_string)
                .collect(),
        ),
    }
    .unwrap_or_default();
    let targets: Vec<&str> = targets.iter().map(String::as_str).collect();
    told(tamper::own_files_write(&targets, cwd))
}

/// The verdict on a `Read|Grep|Glob` call: a deny, or a Grep rewritten to leave the state key out.
pub fn read(tool: &str, input: Option<&Value>, cwd: &Path) -> ReadVerdict {
    match read::decide_own(tool, input, cwd) {
        ReadVerdict::Decide(decision) => ReadVerdict::Decide(told(decision)),
        rewrite => rewrite,
    }
}

/// `decision` with its reason saying plainly that this is safe-ai-skill guarding its own files.
fn told(decision: Decision) -> Decision {
    let say = |reason: String| {
        let what = reason
            .strip_prefix("safe-ai-skill tamper tripwire: ")
            .unwrap_or(&reason);
        format!("{PREFIX} {what}")
    };
    match decision {
        Decision::Deny { reason } => Decision::Deny {
            reason: say(reason),
        },
        Decision::Ask { reason } => Decision::Ask {
            reason: say(reason),
        },
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refusal_says_whose_files_these_are() {
        let tripwire = Decision::Deny {
            reason: "safe-ai-skill tamper tripwire: `x` is the installed safe-ai-skill plugin."
                .into(),
        };
        let Decision::Deny { reason } = told(tripwire) else {
            panic!("a deny stays a deny");
        };
        assert_eq!(
            reason,
            format!("{PREFIX} `x` is the installed safe-ai-skill plugin.")
        );
        assert_eq!(told(Decision::Defer), Decision::Defer);
    }
}

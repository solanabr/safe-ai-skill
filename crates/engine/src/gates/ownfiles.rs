//! What safe-ai-skill guards of its own files, the one protection tier Off keeps.
//!
//! At Off every hook is quiet (`hook` in `main.rs`) but this: the agent may not read or write
//! safe-ai-skill's data dir (its state key, grants, pins, `tier.json`, the spend ledger) or the
//! installed plugin's files (its folder under `~/.claude/plugins`, its cache and marketplace
//! copies, `installed_plugins.json` while it names safe-ai-skill, the shim, binary, `hooks.json`
//! and policy in them), through the file tools and Bash: reads, writes, deletes, moves and
//! `chmod`, also through an MCP tool's path arguments or the code it runs, and under Codex and
//! opencode their own hook config, plugin file and engine. Without it an agent at Off could read
//! the state key and sign grants, pins or a tier that outlast Off, or that apply at once in
//! another project at a higher tier.
//!
//! The surfaces are the ones every tier uses, nothing copied: the tamper tripwire's protected state
//! and its plugin folders ([`tamper::own_files_bash`], [`tamper::own_files_write`]), a lock or an
//! opening of the folders and files that hold the plugin ([`locks::decide_own`]), the read gate's
//! state key ([`read::decide_own`], [`read::own_path`]), `gate-mcp`'s path arguments and executor
//! code ([`read::mcp_paths`], [`mcpexec::code_parts`]: Python and Node code as the same code
//! typed), and the adapters' targets narrowed to safe-ai-skill's own ([`CodexTargets::own`],
//! `adapt_opencode::Targets::own`). Above Off their verdicts are part of those gates, and [`mcp`]
//! runs in `gate-mcp` at every tier.

use std::borrow::Cow;
use std::path::Path;

use serde_json::Value;

use crate::adapt::{self, CodexTargets};
use crate::gate::Verdict;
use crate::gates::read::{self, ReadVerdict};
use crate::gates::{linevalues, listed, locks, mcpexec, tamper};
use crate::io::Decision;
use crate::policy::Policy;

/// How every refusal of this module starts.
pub const PREFIX: &str = "safe-ai-skill protects its own files, at tier off too:";

/// The name of safe-ai-skill's binary.
const BINARY: &str = "safe-ai-skill";

/// The verdict on a Bash `command` run in `cwd`; under Codex also its hook config and engines
/// ([`CodexTargets::own`]).
pub fn bash(command: &str, cwd: &Path) -> Decision {
    let mut decision = own_line(command, cwd);
    if matches!(decision, Decision::Defer) {
        decision = with_lists(command, cwd);
    }
    // What typed code hands a process launcher, as the line it runs.
    if matches!(decision, Decision::Defer) && runs_interpreter(command) {
        let parsed = crate::context::shell::parse(command);
        for line in crate::gates::bash::launched_lines(&parsed) {
            decision = own_line(&built_name_aside(&line, command), cwd);
            if !matches!(decision, Decision::Defer) {
                break;
            }
        }
    }
    if !matches!(decision, Decision::Defer) || !adapt::is_codex() {
        return told(decision);
    }
    let targets = CodexTargets::from_env().own();
    match adapt::bash_reason(command, cwd, &targets) {
        Some(reason) => told(Decision::Deny { reason }),
        None => Decision::Defer,
    }
}

/// The verdict on each reading of `command` with the words of the lists it gives where it reads them
/// ([`linevalues::readings`]), which every tier above Off judges:
/// `A=(~/.claude/plugins/*); rm -rf "${A[@]}"`. Not one that only then names safe-ai-skill's binary.
fn with_lists(command: &str, cwd: &Path) -> Decision {
    if linevalues::line_lists(command).is_empty() {
        return Decision::Defer;
    }
    let readings = linevalues::readings(command, cwd).unwrap_or_default();
    readings
        .iter()
        .filter(|line| !line.contains(BINARY) || command.contains(BINARY))
        .map(|line| own_line(line, cwd))
        .find(|decision| !matches!(decision, Decision::Defer))
        .unwrap_or(Decision::Defer)
}

/// The verdict on one Bash line run in `cwd`: the tamper tripwire's own files, then a lock or an
/// opening of the folders and files that hold the plugin ([`locks`]).
fn own_line(line: &str, cwd: &Path) -> Decision {
    // A list the line reads is read from there ([`crate::gates::readfrom`]).
    let _project = crate::gates::envread::Project::enter(cwd);
    let decision = own_line_as_typed(line, cwd);
    if !matches!(decision, Decision::Defer) {
        return decision;
    }
    // With each place of ours that a finder on it could list ([`listed::readings`]).
    let mut readings = listed::readings(line, cwd, true).into_iter();
    let judged = readings.find_map(|reading| match own_line_as_typed(&reading, cwd) {
        Decision::Defer => None,
        decision => Some(decision),
    });
    judged.unwrap_or(Decision::Defer)
}

/// [`own_line`] for what the line spells.
fn own_line_as_typed(line: &str, cwd: &Path) -> Decision {
    let decision = tamper::own_files_bash(line, cwd);
    if let (Decision::Defer, Some(Verdict::Deny(reason))) =
        (&decision, locks::decide_own(line, cwd))
    {
        return Decision::Deny { reason };
    }
    decision
}

/// `line`, which typed code in `command` launches, without the name of safe-ai-skill's binary it starts
/// with where the code builds that name (`"safe-ai-" + "skill"`): Off keeps the runs of the binary by
/// its name and the uses of its files, and what the line does to those still counts.
fn built_name_aside<'a>(line: &'a str, command: &str) -> Cow<'a, str> {
    let Some(rest) = line
        .strip_prefix(BINARY)
        .filter(|rest| rest.starts_with(' '))
    else {
        return Cow::Borrowed(line);
    };
    let verb = rest.split_whitespace().next().unwrap_or_default();
    let spelled = [
        format!("\"{BINARY}\""),
        format!("'{BINARY}'"),
        format!("{BINARY} {verb}"),
    ];
    match spelled.iter().any(|name| command.contains(name)) {
        true => Cow::Borrowed(line),
        false => Cow::Owned(format!("true{rest}")),
    }
}

/// Whether `command` may run an interpreter whose code could launch a command.
fn runs_interpreter(command: &str) -> bool {
    [
        "python", "pypy", "node", "bun", "deno", "tsx", "perl", "ruby", "awk",
    ]
    .iter()
    .any(|name| command.contains(name))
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
    let decision = tamper::own_files_write(&targets, cwd);
    if !matches!(decision, Decision::Defer) || !adapt::is_codex() {
        return told(decision);
    }
    let codex = CodexTargets::from_env().own();
    match (targets.iter()).find_map(|t| adapt::patch_target_reason(t, cwd, &codex)) {
        Some(reason) => told(Decision::Deny { reason }),
        None => Decision::Defer,
    }
}

/// The verdict on an MCP call of `tool`: a path argument as `gate-mcp` reads it that names the
/// state key or a directory holding a data dir ([`read::own_path`]), or protected state or the
/// plugin's folders, for any use ([`tamper::own_files_write`]), as in Bash; and the code an
/// executor runs: shell code as [`bash`], the string literals of other code as paths.
pub fn mcp(tool: &str, input: Option<&Value>, cwd: &Path, policy: &Policy) -> Decision {
    let (paths, complete) = read::mcp_paths(tool, input, cwd, policy);
    let code = input.filter(|_| !mcpexec::only_reads_code(tool));
    let (shell, literals, code_complete) =
        code.map_or((Vec::new(), Vec::new(), true), |v| mcpexec::code_parts(v));
    for path in paths.iter().map(String::as_str).chain(literals) {
        let read = read::own_path(path, cwd, true);
        let decision = match read {
            Decision::Defer => tamper::own_files_write(&[path], cwd),
            read => read,
        };
        if !matches!(decision, Decision::Defer) {
            return told(decision);
        }
    }
    for command in shell {
        let decision = bash(&command, cwd);
        if !matches!(decision, Decision::Defer) {
            return decision;
        }
    }
    match complete && code_complete {
        true => Decision::Defer,
        false => Decision::Ask {
            reason: refusal(
                "this MCP call has too many or too deeply nested arguments to check for \
                 safe-ai-skill's own files; review it yourself",
            ),
        },
    }
}

/// The verdict on a `Read|Grep|Glob` call: a deny, or a Grep rewritten to leave the state key out.
pub fn read(tool: &str, input: Option<&Value>, cwd: &Path) -> ReadVerdict {
    match read::decide_own(tool, input, cwd) {
        ReadVerdict::Decide(decision) => ReadVerdict::Decide(told(decision)),
        rewrite => rewrite,
    }
}

/// `reason` said plainly as safe-ai-skill guarding its own files ([`PREFIX`]).
pub fn refusal(reason: &str) -> String {
    let what = ["safe-ai-skill tamper tripwire: ", "safe-ai-skill: "]
        .iter()
        .find_map(|lead| reason.strip_prefix(lead))
        .unwrap_or(reason);
    format!("{PREFIX} {what}")
}

/// `decision` with its reason said as [`refusal`].
fn told(decision: Decision) -> Decision {
    match decision {
        Decision::Deny { reason } => Decision::Deny {
            reason: refusal(&reason),
        },
        Decision::Ask { reason } => Decision::Ask {
            reason: refusal(&reason),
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

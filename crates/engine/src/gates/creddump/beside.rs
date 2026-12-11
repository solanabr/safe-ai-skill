//! What may stand on a line beside an exported wallet (`export ANCHOR_WALLET=… && npm test | tail -60`), which
//! every command after it inherits: one that shows neither the environment nor a file that the line does not
//! spell out, and runs nothing the line spells out. That is a filter behind the tests or a plain command
//! (`sleep 5`, `set -e`, `git status`, `npm ci`).

use super::{dump_in, loads_code, opens_in_place, shows_no_content};
use crate::context::shell::{self, LinePaths, Parsed, Word};
use crate::gates::bash::xargs_placeholders;
use crate::gates::envread;
use crate::gates::tamper::{filter_acts, sed_opens};

/// Programs that print no file and nothing of the environment, whatever they are given.
const PRINT_NOTHING: &[&str] = &[
    ":", "break", "continue", "exit", "for", "kill", "killall", "lsof", "pgrep", "pkill", "return",
    "rm", "sleep", "wait",
];

/// Programs that print what a pipe or a file gives them, and nothing of the environment.
const FILTERS: &[&str] = &[
    "cat", "cmp", "column", "comm", "cut", "diff", "egrep", "fgrep", "fold", "grep", "head", "nl",
    "tail", "tee", "tr", "uniq", "wc",
];

/// Subcommands of git that run no code the line spells out.
const PLAIN_GIT: &[&str] = &[
    "add",
    "branch",
    "checkout",
    "commit",
    "diff",
    "fetch",
    "log",
    "merge",
    "pull",
    "rev-parse",
    "show",
    "stash",
    "status",
    "switch",
    "tag",
];

/// Parts of the names of variables that give git a program to run.
const GIT_RUNS: &[&str] = &[
    "ASKPASS", "CONFIG", "DIFF", "EDITOR", "EXEC", "PAGER", "PROXY", "SSH", "VISUAL",
];

/// Subcommands of `docker compose` that run only the services its file names, and show no file.
const COMPOSE_PLAIN: &[&str] = &[
    "down", "logs", "ps", "pull", "restart", "start", "stop", "up",
];

/// Options of `docker compose` before its subcommand that take the next word.
const COMPOSE_VALUES: &[&str] = &[
    "-f",
    "--file",
    "-p",
    "--project-name",
    "--profile",
    "--env-file",
    "--project-directory",
    "--ansi",
    "--progress",
];

/// Whether `docker compose` with `args` (after `compose`) runs a [`COMPOSE_PLAIN`] subcommand.
fn compose_plain(args: &[&str]) -> bool {
    let mut i = 0;
    while let Some(word) = args.get(i) {
        match *word {
            w if COMPOSE_VALUES.contains(&w) => i += 2,
            w if w.starts_with('-') => i += 1,
            _ => break,
        }
    }
    args.get(i).is_some_and(|sub| COMPOSE_PLAIN.contains(sub))
}

/// A line that exports a wallet.
pub(super) struct Beside<'a> {
    parsed: &'a Parsed,
    paths: LinePaths,
    /// What `xargs` replaces with a line of its pipe.
    placeholders: Vec<String>,
}

impl Beside<'_> {
    /// `None` for a line that shows the environment, or opens a file by the name of another variable or by one
    /// it does not spell out.
    pub(super) fn of<'a>(command: &str, parsed: &'a Parsed) -> Option<Beside<'a>> {
        let known = [("HOME", "~".to_string()), ("PWD", ".".to_string())];
        let beside = Beside {
            parsed,
            paths: LinePaths::new(command, parsed, &known),
            placeholders: xargs_placeholders(command),
        };
        let spelled = |file: &String| !file.contains("/proc/") && beside.spells(file);
        let open = ["${!", "${("].iter().any(|o| command.contains(o))
            || opens_in_place(command)
            || !parsed.input_files.iter().all(spelled)
            || dump_in(command).is_some();
        (!open).then_some(beside)
    }

    /// Whether the line spells out what `text` stands for.
    fn spells(&self, text: &str) -> bool {
        !self.placeholders.iter().any(|p| text.contains(p.as_str()))
            && (!text.contains(['$', '`']) || !self.paths.expand(text).is_empty())
    }

    /// Whether the line's command `d` may stand there.
    pub(super) fn allows(&self, d: usize) -> bool {
        let Some(cmd) = self.parsed.commands.get(d) else {
            return false;
        };
        let words: Vec<&str> = cmd.words.iter().map(|w| w.text.as_str()).collect();
        let Some((&program, args)) = words.split_first() else {
            return false;
        };
        let first = args.first().copied().unwrap_or_default();
        let version = match args {
            ["--version"] => !program.contains('/'),
            ["-v"] => matches!(program, "bun" | "node" | "npm" | "pnpm" | "yarn"),
            _ => false,
        };
        // Alone, or with an option, `export` lists the variables.
        let sets = matches!(program, "export" | "unset")
            && !matches!(first.chars().next(), None | Some('-'));
        if version || sets || PRINT_NOTHING.contains(&program) || shows_no_content(cmd) {
            return true;
        }
        let given = |options: &[&str]| {
            args.iter()
                .any(|w| options.iter().any(|o| w.starts_with(o)))
        };
        let letter = |letter: char| {
            let mut short = args
                .iter()
                .filter(|w| w.starts_with('-') && !w.starts_with("--"));
            short.any(|w| w.contains(letter))
        };
        // The others may open what they are given, except the message of a commit.
        let opens = || letter('F') || letter('t') || given(&["--fi", "--te", "--pathspec"]);
        let message = program == "git" && first == "commit" && !opens();
        let spelled =
            |w: &Word| (!w.dynamic && self.placeholders.is_empty()) || self.spells(&w.text);
        if !(message || cmd.words.iter().all(spelled)) || args.iter().any(|w| w.contains("/proc/"))
        {
            return false;
        }
        match program {
            "." | "source" => !loads_code(cmd) && !self.writes(first),
            "awk" => {
                // It may add files to its own list.
                let acts =
                    |w: &&str| filter_acts("awk", w) || w.contains("ENVIRON") || w.contains("ARGV");
                !given(&["-f", "-i", "-l", "-E", "--"]) && !args.iter().any(acts)
            }
            "bun" | "npm" | "npx" | "pnpm" | "yarn" => {
                let alone = program == "yarn" && args.iter().all(|w| w.starts_with('-'));
                alone || matches!(first, "ci" | "i" | "install" | "tsc")
            }
            "agave-install" | "avm" | "fnm" | "nvm" | "rustup" => {
                matches!(first, "default" | "init" | "install" | "use")
            }
            "cargo" => {
                let builds = ["build", "build-sbf", "check", "clean", "clippy", "fmt"];
                builds.contains(&first) && !given(&["--config"])
            }
            "cp" | "date" | "mv" | "tsc" => true,
            "docker" => args.first() == Some(&"compose") && compose_plain(&args[1..]),
            "docker-compose" => compose_plain(args),
            // A port check: no data, no program.
            "nc" | "ncat" | "netcat" => {
                letter('z')
                    && !letter('e')
                    && !letter('c')
                    && !given(&["--exec", "--sh-exec", "--lua-exec"])
            }
            "ps" => !envread::ps_prints_env(cmd),
            "curl" => envread::all_local(args),
            "git" => self.is_plain_git(d, args),
            "jq" => !letter('f') && !args.iter().any(|w| w.to_ascii_lowercase().contains("env")),
            "rg" => !given(&["--pre", "--hostname-bin"]),
            "sed" => !letter('f') && !given(&["--f", "--e"]) && !sed_acts(args),
            // Alone it lists the variables, and a trace shows them.
            "set" => {
                let quiet = |w: &&str| match w.strip_prefix(['-', '+']) {
                    Some(letters) => !letters.contains(['x', 'v']),
                    None => !matches!(*w, "xtrace" | "verbose"),
                };
                !args.is_empty() && args.iter().all(quiet)
            }
            "sort" => !given(&["--fil", "--com"]),
            program => FILTERS.contains(&program),
        }
    }

    /// Whether the line may write the file `name`, by a redirect or `tee`.
    fn writes(&self, name: &str) -> bool {
        let tees = self.parsed.commands.iter().filter(|c| c.program() == "tee");
        let given = tees.flat_map(|c| &c.words).map(|w| &w.text);
        self.parsed.output_files.iter().chain(given).any(|file| {
            let files = self.paths.expand(file);
            let same = |file: &String| shell::base_name(file) == shell::base_name(name);
            files.is_empty() || files.iter().any(same)
        })
    }

    /// Whether `git` with `args` runs no code the line spells out, in an option or a variable.
    fn is_plain_git(&self, d: usize, mut args: &[&str]) -> bool {
        while let ["--no-pager", rest @ ..] | ["-C", _, rest @ ..] = args {
            args = rest;
        }
        let runs = |w: &Word| {
            w.text.split_once('=').is_some_and(|(name, value)| {
                GIT_RUNS.iter().any(|part| name.contains(part))
                    && !matches!(value, "" | "0" | "1" | "cat" | "true")
            })
        };
        let exports = self
            .parsed
            .commands
            .iter()
            .filter(|c| c.program() == "export");
        let prefixed = self
            .parsed
            .streams_of(d)
            .into_iter()
            .flat_map(|s| &s.assignments);
        args.first().is_some_and(|first| PLAIN_GIT.contains(first))
            && !args
                .iter()
                .any(|w| w.starts_with("--upl") || w.starts_with("--ext"))
            && !exports.flat_map(|c| &c.words).chain(prefixed).any(runs)
    }
}

/// Whether a script among the `args` of `sed` runs a program or opens a file: the first word that is no option,
/// and each after an `-e`.
fn sed_acts(args: &[&str]) -> bool {
    let first = args
        .iter()
        .position(|w| !w.is_empty() && !w.starts_with('-'));
    let given = args
        .windows(2)
        .filter(|pair| pair[0].starts_with("-e"))
        .map(|pair| pair[1]);
    let mut scripts = first
        .and_then(|i| args.get(i).copied())
        .into_iter()
        .chain(given);
    scripts.any(sed_opens)
}

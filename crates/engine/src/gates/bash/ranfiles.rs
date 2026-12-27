//! Code files a line runs without spelling out their text, read and judged as the code they hold
//! ([`verdict`]):
//!
//! - **Scripts.** The file an interpreter runs ([`fetchexec::script_file`]: `python3 x.py`,
//!   `node x.js`, `npx tsx x.ts`, `ts-node`, `bun x.ts`, `deno run x.ts`, `uv run x.py`), or one run
//!   as a program whose `#!` line or extension says Python or Node ([`ran_script`]), on the line,
//!   in shell code it hands a shell, or in a command `Anchor.toml` has an `anchor` command run. Its
//!   text gets the rules of the same code given inline ([`inline_rules`]: `python3 -c`, `node -e`):
//!   those of [`exfil::decide_bash`] (what it sends of the environment, the folders it uploads,
//!   wallet keys sent to a service) and the key files it names and can send ([`keys_sent`]), and
//!   the mainnet rule below.
//! - **Shell scripts.** One a shell runs (`bash x.sh`, `sh -e x.sh`) or reads (`source x.sh`,
//!   `. x.sh`), run as a program (`./x.sh`, a `#!` shell file), or run by another one, is read for
//!   findings only ([`shell_finding`]): from Medium, headless or not ([`reads_in_full`]), a send of a
//!   key file or secret and a mainnet on-chain action; at every tier a line that would be refused
//!   typed for what cannot be had back (below). A finding asks at Relaxed and Medium and is denied
//!   at High and in a headless run; nothing else in the script has an opinion (#94). The scripts it
//!   runs in its turn ([`nested`]), and what it runs by a name ([`recipes`]), are read too, below
//!   Medium for what cannot be had back alone, and from Medium its `Anchor.toml` commands.
//! - **Perl and Ruby scripts.** The file `perl` or `ruby` runs (`perl -w x.pl`, `ruby x.rb`), or
//!   one run as a program whose `#!` line or extension says so ([`tongue_script`],
//!   [`tongue_of`]), is read for the same findings, judged on the lines it starts that are known
//!   ([`tongue_verdict`]).
//! - **Tests.** The files a test runner in an `Anchor.toml` command runs (`scripts.test` for
//!   `anchor test`, the entry `anchor run <name>` names, the hooks): the files and folders its
//!   arguments name, or, given none, the code files under the folder's `tests/` and `test/` (and
//!   `programs/*/tests/` for `cargo test`). `anchor test` runs them outside the sandbox at every
//!   tier. Their text gets the mainnet rule, and Python and Node ones the inline rules.
//!
//! The mainnet rule ([`mainnet_signer`]): code that names a mainnet endpoint (a URL the cluster
//! reader takes for mainnet, or the cluster's name in quotes) and signs, sends or loads a keypair
//! gets the verdict of a script run against mainnet ([`fetchexec::mainnet_verdict`]), with the
//! Solana rules on.
//!
//! What cannot be had back ([`SCRIPT_FINDINGS`]): each line a script or a module of its own starts,
//! and each file call it makes, whose every part the code spells out (its constants and the home
//! folder count; a part it makes at run time leaves the line out), is judged as typed in Bash at
//! Relaxed in the folder it runs in ([`ruinous`]). Refused there by the delete guard for the home
//! folder, a folder of it or a Solana keypair, by safe-ai-skill's guard of its own files or the
//! lock check for its folders, for Claude Code's transcripts, the state key or a keypair by the
//! secrets gate or the credential-path rule, or by the default wallet's guard, it is a finding
//! named by the file and its line; an ask typed is none. At most [`MOST_LINES_JUDGED`] lines are
//! judged for one call.
//!
//! Only a file that may be new work is read: inside the session's project or a temporary folder,
//! not under `node_modules`, a regular UTF-8 file of at most [`MAX_FILE_BYTES`] whose content is not
//! the one `HEAD` holds at its path ([`Heads`]). A committed file is the user's own and keeps the
//! verdict it had. Reading is bounded in files, bytes and time; past a bound the files left are not
//! judged, so an ordinary test run is never stopped for its size. Git is never run: `HEAD`'s tree
//! is read from the object store ([`gitobj`]).

mod awk;
mod checks;
mod cuts;
mod discovery;
mod functions;
mod globs;
mod key_use;
mod lists;
mod made_homes;
mod modules;
mod nested;
mod overwrites;
mod perl_ruby;
mod program_imports;
mod programs;
mod prose;
mod reader;
mod recipes;
mod signers;
mod source;
mod typescript;
mod wallet;
mod wrappers;

use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet, VecDeque};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use super::AnchorCommand;
use crate::context;
use crate::context::shell::{base_name, SimpleCommand, Word};
use crate::context::{shell, Network};
use crate::gate::{Scope, Verdict};
use crate::gates::codeuse::CODE_PART;
use crate::gates::envread::calls;
use crate::gates::{creddump, envread, exfil, fetchexec, secrets, targets};
use crate::io::Decision;
use crate::policy::tier::Tier;
use crate::policy::Policy;
#[cfg(doc)]
use crate::verify::gitobj;
use checks::only_checked;
use discovery::{
    kind_of, language_of, may_run_a_script, named, quoted, ran_script, reads_script_on_input,
    test_targets, tongue_of, tongue_script, zx_script, Kind, Language, STARTERS,
};
use functions::{own_functions, with_functions};
#[cfg(doc)]
use key_use::held_keypair;
use modules::{local_modules, module_calls, Module};
use program_imports::{imports, statements, zx_shebang};
pub(crate) use programs::Tongue;
#[cfg(doc)]
use programs::SCRIPT;
use programs::{
    changes_files, may_send, placed_in, started, starts_elsewhere, typed_file, Rebuilt, Started,
};
pub(crate) use prose::without_prose;
use reader::{File, Reader};
#[cfg(doc)]
use reader::{Heads, MAX_FILE_BYTES};
use signers::{names_made_at_run_time, Signers};
use source::{has_word, is_name, read_code, text_spans};
#[cfg(doc)]
use wallet::key_sent;
use wallet::{
    default_loader, default_wallet_reason, follows_key, keypair_sent, sent_directly, Key,
};

/// Most shell scripts in a row whose own scripts are read (`bash a.sh` runs `bash b.sh` …).
const MAX_NESTED: usize = 8;
/// Whether a shell script's commands are judged by every Bash gate as typed, at every tier (handed
/// back as [`ShellRun`]s). Not in 1.3.11 (#94): a script holds every branch it may take, and judging
/// all of its text as one typed line gives ordinary tool scripts the verdicts of branches they do
/// not run. Shell scripts are read for findings instead ([`shell_finding`]).
const FULL_SHELL_PARITY: bool = false;

/// Whether the scripts a line runs are read for the lines of theirs that would be refused typed for
/// what cannot be had back ([`code_findings`], [`shell_ruinous`]): Python's and Node's, shell
/// scripts at every tier, Perl's and Ruby's ([`tongue_verdict`]). Off, the files read and their
/// verdicts are those of 1.3.12.
const SCRIPT_FINDINGS: bool = true;

/// Whether a script of `kind` is read under `policy`: Python and Node ones always; shell scripts
/// from Medium, headless or not ([`reads_in_full`]), and at every tier for their findings
/// ([`SCRIPT_FINDINGS`]).
fn reads(kind: Kind, policy: &Policy) -> bool {
    kind != Kind::Shell || SCRIPT_FINDINGS || reads_in_full(policy)
}

/// Whether a shell script is read in full under `policy`: for both findings of 1.3.11
/// ([`older_findings`]), and for the `Anchor.toml` commands it runs. From Medium
/// ([`FULL_SHELL_PARITY`]: at every tier).
fn reads_in_full(policy: &Policy) -> bool {
    FULL_SHELL_PARITY || policy.tier() >= Tier::Medium
}

/// What leads to a text that is read ([`verdict`]).
#[derive(Clone, Copy, Default)]
struct Led {
    /// How many scripts read before it do.
    after: usize,
    /// Whether one of them is run by its name: a package script or a target ([`recipes`]).
    by_name: bool,
}

impl Led {
    /// What leads to a text of a script that this one runs.
    fn next(self) -> Led {
        Led {
            after: self.after + 1,
            ..self
        }
    }
}

/// Most lines of scripts and targets run by their name ([`recipes`]) that are read for one call.
const MOST_NAMED_LINES: usize = 512;
/// Most shell scripts whose text the Bash gates judge for one call; past it the rest are not judged.
const MAX_SHELL_RUNS: usize = 64;
/// What the files of a line say, the strictest verdict: `line`, run in `cwd`, and the shell code it
/// hands a shell (`scripts`), for the scripts their interpreters run; the commands `Anchor.toml` has
/// its `anchor` commands run (`anchor`), for those and for the test files of their test runners.
pub(crate) fn verdict(
    line: &str,
    scripts: &[String],
    anchor: &[AnchorCommand],
    cwd: &Path,
    policy: &Policy,
) -> (Option<Verdict>, Vec<ShellRun>) {
    let typed = std::iter::once(line)
        .chain(scripts.iter().map(String::as_str))
        .filter(|text| may_run_a_script(text))
        .map(|text| (text.to_string(), cwd.to_path_buf(), None, Led::default()));
    let anchored = anchor.iter().map(|run| {
        (
            run.text.clone(),
            run.dir.clone(),
            Some(Rc::new(run.clone())),
            Led::default(),
        )
    });
    // Each text, the folder it runs in, the `Anchor.toml` command it is part of, and what leads to it.
    let mut texts: Vec<(String, PathBuf, Option<Rc<AnchorCommand>>, Led)> =
        typed.chain(anchored).collect();
    // The code typed on the line, or in shell code it hands a shell, in its language: Python, Node,
    // Perl and Ruby alike, where a word may name an interpreter.
    let parsed: Vec<shell::Parsed> = std::iter::once(line)
        .chain(scripts.iter().map(String::as_str))
        .filter(|text| may_hold_code(text))
        .map(shell::parse)
        .collect();
    let pieces: Vec<TypedCode> = parsed.iter().flat_map(typed_code_pieces).collect();
    if texts.is_empty() && pieces.is_empty() {
        return (None, Vec::new());
    }
    // Values of variables are read from the project's env files, as for a line.
    let _project = crate::gates::envread::Project::enter(cwd);
    // The programs that code starts: each that runs a Solana-family program or a script file, by
    // its line typed.
    let mut found: Vec<Option<Verdict>> = pieces
        .iter()
        .map(|piece| typed_starts_judged(&piece.read, piece.tongue, cwd, policy))
        .collect();
    if texts.is_empty() {
        return (crate::gates::shellcmd::strictest(found), Vec::new());
    }
    let mut reader = Reader::new(cwd);
    for (text, dir, ..) in &texts {
        reader.wrote(text, dir);
    }
    if JUDGING_DEPTH.get() == 0 {
        RUINOUS_JUDGED.set(0);
    }
    let mut shells = Vec::new();
    // A file is judged once for each way it runs, and once more where it is read for its findings alone,
    // whatever line runs it first.
    let mut judged: HashSet<(PathBuf, Option<Kind>, bool)> = HashSet::new();
    // A line of a script or a target run by its name is judged once in a folder ([`recipes`]).
    let mut named: HashSet<(PathBuf, String)> = HashSet::new();
    // A Perl or Ruby file is judged once ([`tongue_verdict`]).
    let mut tongues: HashSet<PathBuf> = HashSet::new();
    while let Some((text, dir, held, led)) = texts.pop() {
        let dir = dir.as_path();
        let depth = led.after;
        // The code that a script runs in its turn is read below Medium for its findings alone, and that of
        // a package script or a target at every tier, as they are ([`SCRIPT_FINDINGS`]).
        let findings_alone = led.by_name || (depth > 0 && !reads_in_full(policy));
        let run = held.as_deref();
        let parsed = shell::parse(&text);
        // The files the line feeds a shell that reads its script on its input.
        let fed = match parsed.commands.iter().any(reads_script_on_input) {
            true => fed_files(&parsed),
            false => Vec::new(),
        };
        // The scripts only the line names, by a loop's variable.
        let looped = named_by_line(&parsed, dir);
        for (at, cmd) in parsed.commands.iter().enumerate() {
            // The input given as the script is read as what feeds it.
            let script =
                ran_script(cmd).filter(|(_, word, _)| !fetchexec::is_stdin_path(&word.text));
            // A Perl or Ruby script, for its findings.
            let tongued = match script {
                None if SCRIPT_FINDINGS => tongue_script(cmd),
                _ => None,
            };
            let given = run.and(test_targets(cmd));
            let fed = match script.is_none() && reads_script_on_input(cmd) {
                true => fed.as_slice(),
                false => &[],
            };
            let recipe = match script {
                None if SCRIPT_FINDINGS => recipes::runner(&cmd.words),
                _ => None,
            };
            let nothing = script.is_none() && tongued.is_none() && recipe.is_none();
            if nothing && given.is_none() && fed.is_empty() {
                continue;
            }
            // One the text writes from a here-document before it runs it, beside the one that is there.
            let written = script_word(cmd).and_then(|word| reader.written_as(word));
            let current = match super::directories(cmd, &parsed, dir) {
                Some(dirs) => dirs.current,
                // In a folder that is not there yet: `mkdir x && cd x && cat > a.py <<E`.
                None if written.is_some() => vec![dir.to_path_buf()],
                None => continue,
            };
            if let Some((what, runner)) = &recipe {
                for dir in &current {
                    let Some((file, dir, lines)) = recipes::lines(runner, dir, &mut reader) else {
                        continue;
                    };
                    for line in lines {
                        let new = named.len() < MOST_NAMED_LINES
                            && named.insert((dir.clone(), line.text.clone()));
                        if !new {
                            continue;
                        }
                        found.push(recipe_verdict(&file, &dir, &line, what, policy));
                        if depth < MAX_NESTED && may_run_a_script(&line.text) {
                            let by_name = true;
                            let after = depth + 1;
                            let led = Led { after, by_name };
                            texts.push((line.text, dir.clone(), held.clone(), led));
                        }
                    }
                }
            }
            // Each file fed to it is read as `sh <file>` would be, in each folder it runs in.
            for dir in &current {
                for file in fed {
                    let line = format!("sh {}", quoted(file));
                    texts.push((line, dir.to_path_buf(), held.clone(), led));
                }
            }
            let looped = looped.get(&at).map_or(&[][..], Vec::as_slice);
            let written = current.first().zip(written);
            let written = written.map(|(dir, path)| (dir, Some(path)));
            let there = places(script_word(cmd), &current, looped);
            for (dir, path) in written.into_iter().chain(there) {
                if let Some((what, _, tongue)) = &tongued {
                    let file = path.as_ref().and_then(|path| reader.read(path));
                    if let Some(file) = file.filter(|f| tongues.insert(f.real.clone())) {
                        found.push(tongue_verdict(&file, what, *tongue, run, dir, policy));
                    }
                }
                if let Some((what, word, kind)) = &script {
                    if kind.is_some_and(|kind| !reads(kind, policy)) {
                        continue;
                    }
                    let file = path.as_ref().and_then(|path| reader.read(path));
                    // A loop's variable says nothing of the file's language: its path does.
                    let spelled = path.as_ref().filter(|_| word.dynamic);
                    let spelled = spelled.map(|path| path.to_string_lossy().into_owned());
                    let spelled = spelled.unwrap_or_else(|| word.text.clone());
                    let kind = file
                        .as_ref()
                        .and_then(|f| kind.or_else(|| kind_of(&spelled, f)));
                    // A Perl or Ruby file run as a program ([`tongue_of`]), for its findings.
                    let tongue = match (&file, kind) {
                        (Some(f), None) if SCRIPT_FINDINGS => tongue_of(&spelled, f),
                        _ => None,
                    };
                    if let (Some(file), Some(tongue)) = (&file, tongue) {
                        if tongues.insert(file.real.clone()) {
                            found.push(tongue_verdict(file, what, tongue, run, dir, policy));
                        }
                        continue;
                    }
                    let kind = kind.filter(|kind| reads(*kind, policy));
                    let file = file
                        .zip(kind)
                        .filter(|(f, k)| judged.insert((f.real.clone(), Some(*k), findings_alone)));
                    let Some((file, kind)) = file else {
                        continue;
                    };
                    if kind != Kind::Shell {
                        let modules = local_modules(&file, kind, &mut reader);
                        // What the line does with what the script writes is known where the line
                        // itself runs it.
                        let ran = Ran {
                            what,
                            lines: match depth == 0 && run.is_none() {
                                true if text == line => vec![line],
                                true => vec![line, &text],
                                false => Vec::new(),
                            },
                            script: &word.text,
                            findings_alone,
                        };
                        found.push(judge_script(&file, &modules, &ran, kind, run, dir, policy));
                        continue;
                    }
                    // A shell script is judged for findings ([`shell_verdict`]), or with full
                    // parity as typed; the scripts it runs are read as those of `bash -c` are, and
                    // so are the commands `Anchor.toml` has its `anchor` commands run.
                    let by = run.map_or(String::new(), |run| format!("{}. ", run.source));
                    let source = format!(
                        "{by}`{}` (new or changed since the last commit), which `{what}` runs",
                        file.shown
                    );
                    if !FULL_SHELL_PARITY {
                        found.push(shell_verdict(&file.text, dir, &source, policy));
                    } else if shells.len() < MAX_SHELL_RUNS {
                        shells.push(ShellRun {
                            text: file.text.clone(),
                            dir: dir.to_path_buf(),
                            source: source.clone(),
                        });
                    }
                    if depth >= MAX_NESTED {
                        continue;
                    }
                    // Line by line: the parser is not given a whole script, which can hold more
                    // than it reads within the hook's time.
                    reader.wrote(&file.text, dir);
                    for (line, dir) in nested::lines(&file.text, &file.real, dir) {
                        texts.push((line, dir, held.clone(), led.next()));
                    }
                    // The `Anchor.toml` commands it runs are read from Medium.
                    if !reads_in_full(policy) {
                        continue;
                    }
                    let lines = logical_lines(&file.text);
                    let anchor_lines = lines.iter().filter(|line| has_word(line, &["anchor"]));
                    let anchored = anchor_lines
                        .filter(|_| policy.solana())
                        .filter_map(|line| super::anchor_commands(line, dir))
                        .flatten();
                    for cmd in anchored {
                        let by_anchor = format!("{source}. {}", cmd.source);
                        if !FULL_SHELL_PARITY {
                            found.push(shell_verdict(&cmd.text, &cmd.dir, &by_anchor, policy));
                        } else if shells.len() < MAX_SHELL_RUNS {
                            shells.push(ShellRun {
                                text: cmd.text.clone(),
                                dir: cmd.dir.clone(),
                                source: format!("{source}. {}", cmd.source),
                            });
                        }
                        let cmd = AnchorCommand {
                            source: format!("{source}. {}", cmd.source),
                            ..cmd
                        };
                        texts.push((
                            cmd.text.clone(),
                            cmd.dir.clone(),
                            Some(Rc::new(cmd)),
                            led.next(),
                        ));
                    }
                }
                let (Some(run), Some(given)) = (run, &given) else {
                    continue;
                };
                for path in reader.tests(given, dir) {
                    let file = reader.read(&path);
                    let Some(file) = file.filter(|f| judged.insert((f.real.clone(), None, false)))
                    else {
                        continue;
                    };
                    let modules = match language_of(&path) {
                        Some(Language::Python) => local_modules(&file, Kind::Python, &mut reader),
                        Some(Language::Node) => local_modules(&file, Kind::Node, &mut reader),
                        _ => Vec::new(),
                    };
                    found.push(judge_test(&file, &modules, &path, run, dir, policy));
                }
            }
        }
    }
    (crate::gates::shellcmd::strictest(found), shells)
}

/// The word that names the script file `cmd` runs ([`ran_script`], [`tongue_script`]).
fn script_word(cmd: &SimpleCommand) -> Option<&Word> {
    let perl_or_ruby = || tongue_script(cmd).map(|(_, word, _)| word);
    ran_script(cmd)
        .map(|(_, word, _)| word)
        .or_else(perl_or_ruby)
}

/// The files that the script words of the line `parsed`, run in `dir`, stand for where the parser
/// leaves a variable in them, by the place of their command: each value of a loop's
/// (`for f in a.py b.py; do python3 $f; done`), a pattern's files (`for f in *.py`)
/// ([`targets::Scope::paths`]). Past the reader's bounds ([`Reader`]) the rest are not read.
fn named_by_line(parsed: &shell::Parsed, dir: &Path) -> HashMap<usize, Vec<PathBuf>> {
    let mut found: HashMap<usize, Vec<PathBuf>> = HashMap::new();
    let left = |cmd: &SimpleCommand| script_word(cmd).is_some_and(|word| word.dynamic);
    if !parsed.commands.iter().any(left) {
        return found;
    }
    let homes = targets::session_homes();
    let env = |name: &str| std::env::var(name).ok();
    let start = targets::Scope::new(&env, homes.first().map(PathBuf::as_path), None, dir, false);
    targets::walk(parsed, start, &mut |cmd, _, scope| {
        let at = parsed.commands.iter().position(|c| std::ptr::eq(c, cmd));
        let Some((at, word)) = at.zip(script_word(cmd).filter(|word| word.dynamic)) else {
            return;
        };
        let files = found.entry(at).or_default();
        for path in scope.paths(word) {
            if !files.contains(&path) {
                files.push(path);
            }
        }
    });
    found
}

/// Where a command runs with the script file it runs there, if any: in each folder of `dirs` the
/// file its `word` names, or each of `looped` ([`named_by_line`]), the same from all of them.
fn places<'d>(
    word: Option<&Word>,
    dirs: &'d [PathBuf],
    looped: &[PathBuf],
) -> Vec<(&'d PathBuf, Option<PathBuf>)> {
    if let ([first, ..], false) = (dirs, looped.is_empty()) {
        return looped
            .iter()
            .map(|path| (first, Some(path.clone())))
            .collect();
    }
    dirs.iter()
        .map(|dir| (dir, word.and_then(|word| named(word, dir))))
        .collect()
}

/// The files a shell on `parsed`'s line reads its script from on its standard input, as the parser
/// records what each shell runs ([`shell::Parsed::shell_runs`]): one a redirect gives it
/// (`bash < p.sh`, `< p.sh bash`: one of the line's input files), and the line's input files for a
/// pipe that only a redirect writes (`<p.sh | sh`, which zsh runs) or where a bare `exec` gives the
/// shell its input (`exec <p.sh; sh`). Then, for each shell that reads its input, the files its own
/// redirects give it (`sh /dev/stdin < p.sh`) and those the stage that writes its pipe prints
/// ([`piped_files`]: `cat p.sh | sh`). What another command writes into the pipe is not known.
fn fed_files(parsed: &shell::Parsed) -> Vec<String> {
    let mut files: Vec<String> = Vec::new();
    let mut from_redirects = false;
    let mut runs = 0;
    for what in parsed.shell_runs() {
        runs += 1;
        let what = what.trim();
        if what.is_empty() {
            from_redirects = true;
        } else if parsed.input_files.iter().any(|file| file == what) {
            files.push(what.to_string());
        }
    }
    let exec = runs == 0
        && parsed
            .source
            .split(|c: char| c.is_whitespace() || matches!(c, ';' | '&' | '|' | '(' | ')'))
            .any(|word| word == "exec");
    if from_redirects || exec {
        files.extend(parsed.input_files.iter().cloned());
    }
    let braced = parsed.shell_runs().any(|what| what.trim() == "}");
    for (at, cmd) in parsed.commands.iter().enumerate() {
        let streams = parsed.streams_of(at);
        let Some(streams) = streams.filter(|_| reads_script_on_input(cmd)) else {
            continue;
        };
        files.extend(streams.read().map(|word| word.text.clone()));
        if streams.pipes_in {
            files.extend(piped_files(parsed, at, braced));
        } else if streams.read().next().is_none() {
            files.extend(piped_into_subshell(parsed, at, braced));
        }
    }
    let mut seen = HashSet::new();
    files.retain(|file| seen.insert(file.clone()));
    files
}

/// The files a pipe gives the command at `at` of `parsed` as the first of a subshell that reads it
/// (`cat p.sh | (sh)`): what the command just before the subshell prints into the pipe.
fn piped_into_subshell(parsed: &shell::Parsed, at: usize, braced: bool) -> Vec<String> {
    use shell::Step;
    let own = parsed.steps.iter().position(|step| *step == Step::Run(at));
    let before = parsed.steps[..own.unwrap_or_default()].iter().rev();
    let mut outside = before.skip_while(|step| matches!(step, Step::Prefix(_)));
    if !matches!(outside.next(), Some(Step::Enter { .. })) {
        return Vec::new();
    }
    let writer = outside.find(|step| !matches!(step, Step::Enter { .. }));
    let Some(Step::Run(writer)) = writer else {
        return Vec::new();
    };
    match parsed.streams_of(*writer).is_some_and(|s| s.pipes_out) {
        true => printed_files(parsed, *writer, braced).unwrap_or_default(),
        false => Vec::new(),
    }
}

/// Where the steps of what writes the pipe the command at `at` reads end in [`shell::Parsed::steps`]:
/// before the command, its prefix assignments (`env A=1 sh`), the substitutions of its own words
/// (`sh -c "$(cat)"`) and the text the parser hands its shell.
fn writer_ends(parsed: &shell::Parsed, at: usize) -> Option<usize> {
    use shell::Step;
    let mut end = parsed.steps.iter().position(|s| *s == Step::Run(at))?;
    let given = parsed.streams_of(at).map_or(&[][..], |s| &s.assignments);
    let words = parsed.commands.get(at)?.words.iter().chain(given);
    let count = |word: &Word| {
        let opens = ["$(", "<(", ">("]
            .iter()
            .map(|o| word.text.matches(o).count());
        opens.sum::<usize>() + word.text.matches('`').count() / 2
    };
    let mut substitutions: usize = words.map(count).sum();
    while let Some(last) = end.checked_sub(1) {
        match &parsed.steps[last] {
            Step::Prefix(_) | Step::Script(_) => end = last,
            Step::Leave if substitutions > 0 => {
                substitutions -= 1;
                let mut depth = 0usize;
                end = parsed.steps[..=last].iter().rposition(|step| {
                    match step {
                        Step::Leave => depth += 1,
                        Step::Enter { .. } => depth -= 1,
                        _ => {}
                    }
                    depth == 0
                })?;
            }
            _ => break,
        }
    }
    Some(end)
}

/// The files that the stage writing the pipe the command at `at` of `parsed` reads prints
/// ([`printed_files`]): the command that feeds that pipe, past the commands of the reader's own
/// substitutions (`cat p.sh | sh`, `cat < p.sh | sh`, `head -n 50 p.sh | sh`,
/// `cat p.sh | tee log | sh`, `cat p.sh | sh -c "$(cat)"`); else those of a subshell just before it
/// (`(cat p.sh) | sh`), or, where the line pipes a brace group (`braced`), those just before it
/// (`{ cat p.sh; } | sh`). What another program writes is not known (`sed … p.sh | sh`).
fn piped_files(parsed: &shell::Parsed, at: usize, braced: bool) -> Vec<String> {
    use shell::Step;
    let piping = |index: usize| {
        parsed
            .streams_of(index)
            .map_or((false, false), |s| (s.pipes_out, s.pipes_in))
    };
    let own = writer_ends(parsed, at);
    // The command that feeds the pipe, with none between that reads one; not past a subshell just
    // before it, which feeds it whatever that one reads (`echo x | (cat p.sh) | sh`).
    let subshell = own.is_some_and(|own| parsed.steps[..own].last() == Some(&Step::Leave));
    for index in (0..at).rev().take_while(|_| !subshell) {
        match piping(index) {
            (true, _) => return printed_files(parsed, index, braced).unwrap_or_default(),
            (_, true) => break,
            _ => {}
        }
    }
    // A subshell or a brace group: the commands of the steps just before its own.
    let Some(own) = own else {
        return Vec::new();
    };
    let before = parsed.steps[..own].iter().rev();
    let mut ran: Vec<usize> = Vec::new();
    match parsed.steps[..own].last() {
        Some(Step::Leave) => {
            let mut depth = 0usize;
            for step in before {
                match step {
                    Step::Leave => depth += 1,
                    Step::Enter { .. } if depth <= 1 => break,
                    Step::Enter { .. } => depth -= 1,
                    Step::Run(index) => ran.push(*index),
                    _ => {}
                }
            }
        }
        Some(Step::Run(_)) if braced => {
            for step in before {
                match step {
                    Step::Run(index) if piping(*index) == (false, false) => {
                        match printed_files(parsed, *index, braced) {
                            Some(_) => ran.push(*index),
                            None => break,
                        }
                    }
                    _ => break,
                }
            }
        }
        _ => {}
    }
    ran.into_iter()
        .rev()
        .filter_map(|index| printed_files(parsed, index, braced))
        .flatten()
        .collect()
}

/// The files the command at `index` of `parsed` prints, all of each at worst: a `cat` its files,
/// `head` and `tail` part of theirs; with none of them, or `-`, what it reads on its input, which
/// `tee` passes on too: the files its own redirects give it and, from a pipe, what the stage
/// writing that pipe prints ([`piped_files`]). None for another program, whose output is not known.
fn printed_files(parsed: &shell::Parsed, index: usize, braced: bool) -> Option<Vec<String>> {
    let cmd = parsed.commands.get(index)?;
    let program = cmd.program();
    // A function of the line prints what the commands of its body do (`f() { cat p.sh; }; f | sh`),
    // but for another function it calls.
    let function = |name: &str| parsed.functions.iter().find(|f| f.name() == name);
    if let Some(of) = function(&program) {
        let body = (0..parsed.commands.len()).filter(|at| of.shifted_before(*at).is_some());
        let prints = body.filter(|at| {
            let piped = parsed.streams_of(*at).is_some_and(|s| s.pipes_out);
            !piped && function(&parsed.commands[*at].program()).is_none()
        });
        let files = prints.filter_map(|at| printed_files(parsed, at, braced));
        return Some(files.flatten().collect());
    }
    let mut words = cmd.words.iter().skip(1).map(|word| word.text.as_str());
    let mut operands: Vec<&str> = Vec::new();
    match program.as_str() {
        "cat" => operands.extend(words.filter(|word| *word == "-" || !word.starts_with('-'))),
        "head" | "tail" => {
            while let Some(word) = words.next() {
                match word {
                    // Options whose value is the next word.
                    "-n" | "-c" | "-b" | "-s" | "--lines" | "--bytes" | "--pid"
                    | "--sleep-interval" => {
                        words.next();
                    }
                    "--" => {
                        operands.extend(words.by_ref());
                    }
                    "-" => operands.push(word),
                    _ if word.starts_with('-') => {}
                    _ if program == "tail" && word.starts_with('+') => {}
                    _ => operands.push(word),
                }
            }
        }
        // Its words are the files it writes.
        "tee" => {}
        _ => return None,
    }
    let mut files: Vec<String> = operands
        .iter()
        .filter(|word| **word != "-")
        .map(|word| word.to_string())
        .collect();
    if files.is_empty() || operands.contains(&"-") {
        let streams = parsed.streams_of(index)?;
        files.extend(streams.read().map(|word| word.text.clone()));
        if streams.pipes_in {
            files.extend(piped_files(parsed, index, braced));
        }
    }
    Some(files)
}

/// A new or changed shell script a line runs ([`verdict`]), for the Bash gates to judge its text as
/// typed in the folder it runs in (`shellcmd::recovered_verdict`).
pub(crate) struct ShellRun {
    /// The script's text.
    pub(crate) text: String,
    /// The folder it runs in.
    pub(crate) dir: PathBuf,
    /// What runs it, for the reason.
    pub(crate) source: String,
}

/// What runs a script file ([`judge_script`]).
struct Ran<'a> {
    /// What to call the run (`python3 x.py`), for the reason.
    what: &'a str,
    /// The line that runs it, and the shell code of it that does; none where another script or an
    /// `Anchor.toml` command runs it.
    lines: Vec<&'a str>,
    /// The word that names it there.
    script: &'a str,
    /// Whether another script runs it that is read for its findings alone.
    findings_alone: bool,
}

/// The verdict on a script `what` runs: the rules of its code given inline ([`inline_rules`]), the
/// wallet judged across the `modules` of its own it imports, and for Python and Node the mainnet
/// rule.
fn judge_script(
    file: &File,
    modules: &[Module],
    ran: &Ran<'_>,
    kind: Kind,
    run: Option<&AnchorCommand>,
    dir: &Path,
    policy: &Policy,
) -> Option<Verdict> {
    let what = ran.what;
    let said = |reason: String| {
        let by = run.map_or(String::new(), |run| format!("{}. ", run.source));
        format!(
            "{by}`{}` (new or changed since the last commit), which `{what}` runs: {reason}",
            file.shown
        )
    };
    // zx runs it: its `$` is zx's, as a zx shebang says ([`zx_shebang`]).
    let zx = File {
        real: file.real.clone(),
        shown: file.shown.clone(),
        text: format!("#!/usr/bin/env zx\n{}", file.text),
    };
    let prepended = what.starts_with("zx ") && !zx_shebang(&file.text);
    let file = match prepended {
        true => &zx,
        false => file,
    };
    let code = match ran.findings_alone {
        true => None,
        false => inline_rules(file, modules, Some(ran), kind, dir, policy),
    };
    let code = code.map(|v| reworded(v, said));
    // A line it or a module of its own starts that would be refused typed; the zx line put first is
    // not one of its lines.
    let tongue = Tongue::of_kind(kind);
    let found = code_findings(file, modules, tongue, usize::from(prepended), dir, policy)
        .map(|finding| finding_verdict(said(finding), policy));
    if ran.findings_alone {
        // A keypair it sends is a finding of the script that runs it, as one that script sends is.
        let (inline, typed) = (kind.inline(&file.text), typed_at_relaxed(policy));
        let sent = match keys_sent(file, modules, &inline, Some(ran), dir, kind, &typed) {
            Some(Verdict::Deny(reason)) => Some(finding_verdict(said(reason), policy)),
            _ => None,
        };
        return crate::gates::shellcmd::strictest([sent, found]);
    }
    let mainnet = mainnet_signer(&file.text).and_then(|(endpoint, call)| {
        let reason = said(format!(
            "it signs or sends (`{call}`) on mainnet (`{endpoint}`) and can send real \
                 transactions the firewall cannot inspect — point it at devnet, or approve to \
                 proceed."
        ));
        fetchexec::mainnet_verdict(reason, policy, policy.tier())
    });
    crate::gates::shellcmd::strictest([code, mainnet, found])
}

/// `verdict`, an ask or a deny, with its reason put in `say`'s words.
fn reworded(verdict: Verdict, say: impl Fn(String) -> String) -> Verdict {
    match verdict {
        Verdict::Ask(reason) => Verdict::Ask(say(reason)),
        Verdict::Deny(reason) => Verdict::Deny(say(reason)),
        other => other,
    }
}

/// The rules the code of `file` gets given inline ([`Kind::inline`]), asks and denies only: those of
/// [`exfil::decide_bash`] (what it sends of the environment, the folders it uploads, wallet keys
/// sent to a service), the key-path rule on a key file it names and can send ([`keys_sent`]),
/// with the Solana wallet judged across the `modules` of its own it imports, and the default
/// wallet's guard on every program it or a module starts ([`starts_guarded`]). `ran` is what runs
/// it, where that is known.
fn inline_rules(
    file: &File,
    modules: &[Module],
    ran: Option<&Ran<'_>>,
    kind: Kind,
    dir: &Path,
    policy: &Policy,
) -> Option<Verdict> {
    let tier = policy.tier();
    let text = file.text.as_str();
    let inline = kind.inline(text);
    let exfil = exfil::decide_bash(&inline, dir, policy, tier);
    let parts = || modules.iter().map(|m| m.file.as_ref()).chain([file]);
    let cli =
        |part: &File| CliLines::new(dir, policy).reading(vec![(0..usize::MAX, part.real.clone())]);
    let tongue = Tongue::of_kind(kind);
    let guarded = parts().find_map(|part| starts_guarded(&started(&part.text, tongue), &cli(part)));
    let judged = crate::gates::shellcmd::strictest(
        parts()
            .map(|part| starts_judged(&started(&part.text, tongue), &cli(part)))
            .collect::<Vec<_>>(),
    );
    let keys =
        keys_sent(file, modules, &inline, ran, dir, kind, policy).map(|verdict| match modules {
            [] => verdict,
            _ => {
                let shown: Vec<String> = modules
                    .iter()
                    .map(|m| format!("`{}`", m.file.shown))
                    .collect();
                let with = shown.join(", ");
                reworded(verdict, |reason| {
                    format!("{reason} (Read with the modules of its own it imports: {with}.)")
                })
            }
        });
    crate::gates::shellcmd::strictest([exfil, keys, guarded, judged])
        .filter(|v| matches!(v, Verdict::Ask(_) | Verdict::Deny(_)))
}

/// What the Python or Node code of `file`, given `inline`, gets for the key files it names and can
/// send: the deny for naming a credential path ([`creddump::code_path_deny`]), as the same code
/// given inline gets it, a path in a text it only writes or shows counting as text where the line
/// that runs it is known (`ran`, [`creddump::script_paths`]). A Solana keypair ([`is_keypair`])
/// counts only when the code may send ([`may_send`]), and a line that names it sends
/// ([`sent_directly`]) or its key can reach a request or a program use by use ([`key_sent`]): code
/// that loads the wallet to sign and calls a service is ordinary work. Nor does one the code only
/// asks whether it is there ([`only_checked`]). Past the bound of the paths code is searched for,
/// code that names a key file asks, as inline. The keypairs are judged across the `modules` of its
/// own the code imports, read as code before it ([`module_calls`]): the paths they name too, and a
/// path or a keypair handed to a function of theirs. Keypairs alone where `ran` is read for its
/// findings.
fn keys_sent(
    file: &File,
    modules: &[Module],
    inline: &str,
    ran: Option<&Ran<'_>>,
    dir: &Path,
    kind: Kind,
    policy: &Policy,
) -> Option<Verdict> {
    let (text, script) = (file.text.as_str(), file.real.as_path());
    let python = kind == Kind::Python;
    let (lines, word) = ran.map_or((&[][..], ""), |ran| (ran.lines.as_slice(), ran.script));
    let parsed = shell::parse(inline);
    // A keypair by its name or by what the file holds, whose use decides; any other path is guarded as it is.
    let key = |path: &str| is_keypair(path) || holds_a_key(path, dir);
    // Which of its paths are only text is read where one of them all is guarded.
    let guarded = |path: &String| key(path) || creddump::code_path_deny(path, dir).is_some();
    let named = match creddump::all_code_paths(&parsed, dir) {
        Ok(paths) if !paths.iter().any(guarded) => Ok(paths),
        _ => creddump::script_paths(text, python, &parsed, lines, word, dir),
    };
    let mut paths = match named {
        Ok(paths) => paths,
        // More paths than are searched: the line asks, as the same code given inline does, when
        // the text names a key file; past this bound other code is not judged.
        Err(_) => return names_a_key(text).map(too_many_paths),
    };
    // A module's keypairs, and nothing past the bound of the paths searched.
    for module in modules {
        let named = creddump::code_paths(&shell::parse(&kind.inline(&module.file.text)), dir);
        for path in named.unwrap_or_default() {
            if key(&path) && !paths.contains(&path) {
                paths.push(path);
            }
        }
    }
    // The modules' code before the script's, each read where it is ([`calls::Modules::files`]),
    // and the paths as the scan reads them: `os.homedir() + "/x"` is `"~/x"` there, and a keypair's path
    // that the code makes of parts is spelled out ([`programs::paths_spelled`]).
    let made = RefCell::new(Vec::new());
    let (mut all, mut read, mut files) = (String::new(), String::new(), Vec::new());
    let parts = modules
        .iter()
        .map(|m| (m.file.text.as_str(), m.file.real.as_path()));
    let mut placed = Vec::new();
    for (part, path) in parts.chain([(text, script)]) {
        let start = read.len();
        all.push_str(part);
        all.push('\n');
        read.push_str(&programs::paths_spelled(
            &read_code(part),
            kind,
            |spelled| {
                let spelled =
                    programs::with_script(spelled, Some(path)).filter(|path| key(path))?;
                made.borrow_mut().push(spelled.clone());
                Some(spelled)
            },
        ));
        read.push('\n');
        files.push(start..read.len());
        placed.push((start..read.len(), path.to_path_buf()));
    }
    for path in made.into_inner() {
        if !paths.contains(&path) {
            paths.push(path);
        }
    }
    let sends = may_send(&all);
    let named: Vec<&str> = modules.iter().map(|m| m.named.as_str()).collect();
    let mut calls = module_calls(&read, &named);
    if !modules.is_empty() {
        calls.files = files;
    }
    // The Solana CLIs the code starts with a key, each judged by the line it runs, typed.
    let cli = CliLines::new(dir, policy).reading(placed);
    // What a file holds is read only while this lives.
    let _keypairs = crate::gates::wipe::NamedKeypairs::enter(None);
    let keypairs_alone = ran.is_some_and(|ran| ran.findings_alone);
    let named = paths
        .iter()
        .filter(|path| match key(path) {
            true => keypair_sent(&all, &read, path, kind, &calls, &cli),
            false => !keypairs_alone,
        })
        .filter(|path| !made_homes::only_in_a_made_home(&read, path, kind))
        .find_map(|path| creddump::code_path_deny(path, dir))
        .map(Verdict::Deny);
    let sent = named.or_else(|| match sends {
        true => default_wallet_verdict(
            follows_key(&all, &read, kind, Key::Default, &calls, false, &cli),
            &read,
        ),
        false => None,
    });
    // The line's own reason where it is as strict (the last of the strictest wins): it says what
    // the CLI does (`solana-keygen new --force`).
    crate::gates::shellcmd::strictest([sent, cli.verdict()])
}

/// The deny reason for Python (`python`) or Node code `code` typed on a line that sends the key of a
/// keypair a library loads from the default wallet without the code naming its path
/// ([`Key::Default`]), as a script file a line runs gets it ([`keys_sent`]), or shows it: the
/// session reads typed code's output (`print(Provider.local().wallet.payer)`).
pub(crate) fn typed_default_sent(
    code: &str,
    python: bool,
    dir: &Path,
    policy: &Policy,
) -> Option<Verdict> {
    let kind = if python { Kind::Python } else { Kind::Node };
    let read = read_code(code);
    let modules = calls::Modules::default();
    let cli = CliLines::new(dir, policy).reading(typed_file(python, dir));
    // The session reads what typed code shows: shown, the key is sent too ([`held_keypair`]).
    let followed = follows_key(code, &read, kind, Key::Default, &modules, true, &cli);
    default_wallet_verdict(followed, &read)
}

/// The verdict on code whose keypair loaded from the default wallet was `followed`: denied where
/// its key is sent ([`default_wallet_reason`]), asked where the code holds more uses of it than are
/// followed, which no claim is made of.
fn default_wallet_verdict(followed: calls::Followed, code: &str) -> Option<Verdict> {
    match followed {
        calls::Followed::Found => Some(Verdict::Deny(default_wallet_reason(code))),
        calls::Followed::Unfinished => Some(Verdict::Ask(format!(
            "`{}()` loads the default Solana wallet, and the code uses it in more places than are \
             followed: whether it sends the wallet's secret key was not checked. Read the code \
             before you approve it.",
            default_loader(code)
        ))),
        calls::Followed::Nowhere => None,
    }
}

/// Whether Python (`python`) or Node code `code` typed on a line names the Solana keypair `path`
/// only in uses that keep its key: to ask whether it is there or what its metadata is
/// ([`only_checked`]), to sign with it, to give it to a Solana CLI, to take its public key. It is
/// judged use by use as a script file a line runs is ([`key_sent`]), and more: the session reads
/// what typed code shows, so the key's text, its secret or the keypair shown, written or put where
/// its use is not known sends it, in code that reaches no network too ([`held_keypair`]). The
/// line's path check ([`creddump`]) then gives up its deny for it; code that may send or show the
/// key keeps it.
pub(crate) fn typed_keypair_kept(
    code: &str,
    path: &str,
    python: bool,
    dir: &Path,
    policy: &Policy,
) -> bool {
    let file = typed_file(python, dir).pop().map(|(_, file)| file);
    (is_keypair(path) || holds_a_key(path, dir))
        && keeps_the_key(code, path, python, dir, file.as_deref(), policy)
}

/// Code `read` for its paths, with each keypair's path that it makes of parts spelled out, by its name or by
/// what the file there holds ([`programs::paths_spelled`]): from the folder `dir` it runs in, its own file
/// `file`.
fn key_paths_spelled(read: &str, kind: Kind, dir: &Path, file: Option<&Path>) -> String {
    programs::paths_spelled(read, kind, |path| {
        let path = programs::with_script(path, file)?;
        (is_keypair(&path) || holds_a_key(&path, dir)).then_some(path)
    })
}

/// [`typed_keypair_kept`] for a keypair `path` whatever it is called, in code of the file `file`.
fn keeps_the_key(
    code: &str,
    path: &str,
    python: bool,
    dir: &Path,
    file: Option<&Path>,
    policy: &Policy,
) -> bool {
    let kind = if python { Kind::Python } else { Kind::Node };
    let read = key_paths_spelled(&read_code(code), kind, dir, file);
    let modules = calls::Modules::default();
    let cli = CliLines::new(dir, policy).reading(typed_file(python, dir));
    let sent = || {
        sent_directly(&read, path, kind, &cli)
            || follows_key(code, &read, kind, Key::File(path), &modules, true, &cli)
                != calls::Followed::Nowhere
    };
    let tongue = Tongue::of_python(python);
    written_over(&started(code, tongue), &cli, true).is_none()
        && (only_checked(&read, path, kind) || !sent())
}

thread_local! {
    /// How many rebuilt command lines are being judged inside one another ([`typed_line_verdict`]):
    /// a script the line runs starts a program, whose script starts another, and so on.
    static JUDGING_DEPTH: Cell<usize> = const { Cell::new(0) };
    /// How many rebuilt command lines have been judged since the outermost one began
    /// ([`typed_line_verdict`]).
    static LINES_JUDGED: Cell<usize> = const { Cell::new(0) };
    /// The bound a line to be judged was past, since it was last cleared ([`line_verdict`]).
    static PAST_BOUND: Cell<Option<Bound>> = const { Cell::new(None) };
}

/// A bound on the rebuilt lines judged ([`line_verdict`]).
#[derive(Clone, Copy)]
enum Bound {
    /// [`MOST_NESTED_LINES`].
    Nested,
    /// [`MOST_LINES_JUDGED`].
    Many,
}

impl Bound {
    /// What is not read past it.
    fn not_read(self) -> String {
        match self {
            Bound::Nested => {
                format!("starts nested more than {MOST_NESTED_LINES} deep are not read")
            }
            Bound::Many => format!("more than {MOST_LINES_JUDGED} starts below one are not read"),
        }
    }
}

/// Most rebuilt command lines judged inside one another ([`JUDGING_DEPTH`]).
const MOST_NESTED_LINES: usize = 3;

/// Most rebuilt command lines judged for one line and the lines judged inside it ([`LINES_JUDGED`]).
const MOST_LINES_JUDGED: usize = 128;

/// The verdict a command `line` gets typed in Bash in the folder `dir`, at the tier of `policy`
/// ([`both_hooks`]), None for no opinion; the bound it is past, unjudged, when it is rebuilt deeper
/// than [`MOST_NESTED_LINES`] lines judged inside one another or past [`MOST_LINES_JUDGED`] (kept
/// in [`PAST_BOUND`] for the outermost judgment too).
fn line_verdict(line: &str, dir: &Path, policy: &Policy) -> Result<Option<Verdict>, Bound> {
    let depth = JUDGING_DEPTH.get();
    // The bound holds for each line judged first and the lines judged inside it.
    if depth == 0 {
        LINES_JUDGED.set(0);
    }
    let judged = LINES_JUDGED.get();
    let past = match (depth >= MOST_NESTED_LINES, judged >= MOST_LINES_JUDGED) {
        (true, _) => Some(Bound::Nested),
        (_, true) => Some(Bound::Many),
        _ => None,
    };
    if let Some(bound) = past {
        PAST_BOUND.set(Some(bound));
        return Err(bound);
    }
    JUDGING_DEPTH.set(depth + 1);
    LINES_JUDGED.set(judged + 1);
    let verdict = both_hooks(line, dir, policy);
    JUDGING_DEPTH.set(depth);
    Ok(verdict)
}

/// [`line_verdict`], where a line past a bound asks.
fn typed_line_verdict(line: &str, dir: &Path, policy: &Policy) -> Option<Verdict> {
    line_verdict(line, dir, policy).unwrap_or_else(|bound| {
        Some(Verdict::Ask(format!(
            "`{line}` is started by code that code starts, and {}",
            bound.not_read()
        )))
    })
}

/// The words of a Solana-family command, also past a starter (`npx anchor deploy`).
fn family_words(cmd: &SimpleCommand) -> Option<&[Word]> {
    let starter = |word: &Word| STARTERS.contains(&base_name(&word.text).as_str());
    let at = if starter(cmd.words.first()?) {
        cmd.words
            .iter()
            .position(|word| !word.text.starts_with('-') && !starter(word))?
    } else {
        0
    };
    let words = &cmd.words[at..];
    let name = base_name(&words[0].text);
    (ON_CHAIN.contains(&name.as_str()) || creddump::solana_tool(&name)).then_some(words)
}

/// This applies only when the line acts on a known test cluster in every possible folder. Use the
/// Bash gate's cluster resolution, including its checks on flags, config files and local ports. A
/// signer switch changes local settings even when the CLI defaults to devnet.
fn on_test_cluster(line: &str, folders: &[PathBuf], policy: &Policy) -> bool {
    if !policy.solana() || super::over_work_cap(line) {
        return false;
    }
    let parsed = context::parse_line(line, line);
    if parsed.unparseable || parsed.opaque || parsed.sets_unseen {
        return false;
    }
    folders.iter().all(|folder| {
        let ctx = context::Context::build(line, folder);
        let mut acting = false;
        for cmd in &parsed.commands {
            let Some(words) = family_words(cmd) else {
                // A second program's ask cannot be attributed to the test cluster.
                if super::is_companion(cmd) && !cmd.writes_file {
                    continue;
                }
                return false;
            };
            let program = base_name(&words[0].text);
            let argv = context::Argv::from_shell(words);
            let sub = super::verb(&argv, 0);
            if !shell::FAMILY.contains(&program.as_str())
                || super::signs_for_any_cluster(&program, &argv)
                || (program == "solana" && super::is_solana_config(&sub))
            {
                return false;
            }
            let cluster = super::command_cluster(cmd, &argv, &program, &ctx, &parsed, None);
            let network = super::settled_network(cmd, &argv, &cluster, &ctx, &parsed);
            if !super::is_test_cluster(network) {
                return false;
            }
            acting |= match program.as_str() {
                "solana" => !super::is_solana_readonly(&sub),
                "spl-token" => !super::is_spl_readonly(&sub),
                _ => !super::is_anchor_readonly(&sub),
            };
        }
        acting
    })
}

/// Judge the known lines of the Solana commands and script files the code starts, with or
/// without a wallet. On a test cluster keep the typed verdict, elsewhere refuse a typed ask.
/// Past a bound the outermost start asks unless what was read is refused.
fn starts_judged(started: &Started, cli: &CliLines) -> Option<Verdict> {
    let outermost = JUDGING_DEPTH.get() == 0;
    let verdicts: Vec<Option<Verdict>> = started
        .lines
        .iter()
        .filter_map(|rebuilt| {
            let (line, folders) = cli.placed(rebuilt)?;
            let judge = shell::parse(&line).commands.iter().any(|cmd| {
                family_words(cmd).is_some()
                    || fetchexec::script_file(cmd).is_some()
                    || zx_script(cmd).is_some()
            });
            if !judge {
                return None;
            }
            if outermost {
                PAST_BOUND.set(None);
            }
            let verdicts = folders
                .iter()
                .filter_map(|folder| line_verdict(&line, folder, cli.policy).ok());
            let verdict =
                crate::gates::shellcmd::strictest(verdicts).map(|verdict| match verdict {
                    Verdict::Ask(reason) if !on_test_cluster(&line, &folders, cli.policy) => {
                        Verdict::Deny(format!(
                            "it starts `{line}`, which is asked about typed in Bash ({reason}). \
                             Run that command on its own line to be asked."
                        ))
                    }
                    other => reworded(other, |reason| format!("it starts `{line}`: {reason}")),
                });
            let past = PAST_BOUND.get().filter(|_| outermost);
            Some(match (verdict, past) {
                (Some(Verdict::Deny(reason)), _) => Some(Verdict::Deny(reason)),
                (_, Some(bound)) => Some(Verdict::Ask(format!(
                    "it starts `{line}`, and {}",
                    bound.not_read()
                ))),
                (verdict, None) => verdict,
            })
        })
        .collect();
    crate::gates::shellcmd::strictest(verdicts)
}

/// The keypair that is there which what code `started` writes over in its own process, by a call that
/// is known to write or, with `loosely`, whose name says so ([`overwrites`]), and the line it stands on.
fn written_over(started: &Started, cli: &CliLines, loosely: bool) -> Option<(usize, String)> {
    let writes = started.numbered.iter().filter(|(_, rebuilt)| {
        let wrote = rebuilt.wrote.as_ref();
        wrote.is_some_and(|wrote| loosely || !wrote.loosely)
    });
    writes.into_iter().find_map(|(at, rebuilt)| {
        let (line, folders) = cli.placed(rebuilt)?;
        let path = key_written(&line, &folders)?;
        // Its `catch` does not run where the code loads the key that is there.
        let unread = rebuilt.wrote.as_ref().is_some_and(|wrote| wrote.unread);
        let loaded = unread && overwrites::reads_as_a_list(&path, &folders);
        (!loaded).then_some((*at, path))
    })
}

/// The keypair that is there which the write `line` stands for, run in each of `folders`, writes to.
fn key_written(line: &str, folders: &[PathBuf]) -> Option<String> {
    let parsed = shell::parse(line);
    let path = &parsed.commands.first()?.words.last()?.text;
    overwrites::is_a_key_there(path, folders).then(|| path.clone())
}

/// The keypair that the code a shell `line` types for an interpreter writes over ([`written_over`]):
/// `node -e "fs.writeFileSync(…)"`.
fn code_over_a_key(line: &str, dir: &Path, typed: &Policy) -> Option<String> {
    if !may_hold_code(line) {
        return None;
    }
    let parsed = shell::parse(line);
    typed_code_pieces(&parsed).into_iter().find_map(|piece| {
        let cli = CliLines::new(dir, typed).reading(typed_file(piece.tongue != Tongue::Node, dir));
        let (_, key) = written_over(&started(&piece.read, piece.tongue), &cli, false)?;
        Some(key)
    })
}

/// What a write over `key` does, for a reason: a keypair, or the Solana installer's config, which lies below
/// the wallet's folder.
fn writes_over(key: &str) -> String {
    if crate::gates::secretpath::is_release_config(key) {
        return format!(
            "writes over `{key}`, the Solana installer's config, which decides which Solana CLI runs"
        );
    }
    format!("writes over `{key}`, a Solana keypair, and the key it holds cannot be had back")
}

/// [`starts_judged`] for code `code` in `tongue` typed on a line in the folder `dir`.
fn typed_starts_judged(code: &str, tongue: Tongue, dir: &Path, policy: &Policy) -> Option<Verdict> {
    let cli = CliLines::new(dir, policy).reading(typed_file(tongue != Tongue::Node, dir));
    if let Some((_, key)) = written_over(&started(code, tongue), &cli, true) {
        if policy.tier() > Tier::Off {
            return Some(Verdict::Deny(format!(
                "The code typed on the line {}. Write to another file, or run it yourself in a terminal.",
                writes_over(&key)
            )));
        }
    }
    if policy.tier() > Tier::Off {
        if let Some(key) = made_key_let_out(code, tongue, &cli) {
            return Some(Verdict::Deny(format!(
                "The code typed on the line reads `{key}`, a Solana keypair, and may show or send the key it \
                 holds. Sign with it there, or run it yourself in a terminal."
            )));
        }
    }
    starts_judged(&started(code, tongue), &cli).map(|verdict| {
        reworded(verdict, |reason| {
            format!("The code typed on the line: {reason}")
        })
    })
}

/// The keypair that typed `code` reads by a path it makes of parts, and does not keep ([`keeps_the_key`]):
/// `print(open(os.path.join('keys', 'deployer.json')).read())`. One it spells out is the path scan's
/// ([`creddump`]).
fn made_key_let_out(code: &str, tongue: Tongue, cli: &CliLines) -> Option<String> {
    let python = tongue == Tongue::of_python(true);
    if tongue.kind().is_none_or(|kind| kind == Kind::Shell) {
        return None;
    }
    let started = started(code, tongue);
    let reads = started.numbered.iter().filter(|(_, rebuilt)| rebuilt.read);
    let mut spelled = None;
    reads.into_iter().find_map(|(_, rebuilt)| {
        let (line, folders) = cli.placed(rebuilt)?;
        let dir = folders.last()?;
        let path = shell::parse(&line)
            .commands
            .first()?
            .words
            .last()?
            .text
            .clone();
        let read = spelled.get_or_insert_with(|| read_code(code));
        if read.contains(&path) || !(is_keypair(&path) || holds_a_key(&path, dir)) {
            return None;
        }
        let file = cli.files.first().map(|(_, file)| file.as_path());
        let kept = keeps_the_key(code, &path, python, dir, file, cli.policy);
        (!kept).then_some(path)
    })
}

/// What `gate-bash` and `gate-bash-secrets` give `line` typed in the folder `dir`, the stricter:
/// the Bash gate with the default wallet's guard, a nested session, decoded payloads and the shell
/// code the line hands a shell; every tier gate, Grok's files, a blocked pack and the secret
/// reads. The default wallet's own reason comes first among equals.
pub(crate) fn both_hooks(line: &str, dir: &Path, policy: &Policy) -> Option<Verdict> {
    use crate::gates::{bash, grokfiles, shellcmd, tamper, wallet};
    let decided = |decision: Decision| match decision {
        Decision::Deny { reason } => Some(Verdict::Deny(reason)),
        Decision::Ask { reason } => Some(Verdict::Ask(reason)),
        _ => None,
    };
    if bash::over_work_cap(line) {
        return decided(bash::over_cap(policy).0);
    }
    let data = policy.data_dir();
    let tier = policy.tier();
    let ctx = crate::context::Context::build_gated(line, dir, Some(&data), policy.solana());
    let read = crate::gate::GateMeta::new(Scope::SecretRead, true);
    let secret = secrets::decide(line, dir, policy);
    let (secret, _) = bash::with_indirection_prefilter(secret, read, line, dir, &data, policy);
    // The tier gates' verdict holds gate-bash's on decoded payloads and on the shell code and the
    // files the line runs ([`shellcmd::encoded_verdict`], [`shellcmd::recovered_verdict`]).
    shellcmd::strictest([
        decided(bash::decide(line, &ctx, policy).0),
        shellcmd::nested_claude_verdict(tamper::decide_nested_claude(line), tier),
        shellcmd::blocked_pack_verdict(&data, line, dir, tier),
        shellcmd::tier_verdict(line, dir, policy, &data),
        grokfiles::decide_bash(line, dir, tier),
        decided(secret),
        wallet::decide_bash(line, dir, policy, tier),
    ])
}

/// Commands started with a key path. Their typed verdicts join the code's verdict (`keys_sent`).
/// A fully known Solana CLI can keep the key when its line is silent or acts on a test cluster.
pub(crate) struct CliLines<'p> {
    dir: &'p Path,
    policy: &'p Policy,
    found: RefCell<Option<Verdict>>,
    /// The files the code is read from, each with its part of the code: where `__dirname` and
    /// `__file__` point ([`SCRIPT`]).
    files: Vec<(Range<usize>, PathBuf)>,
}

impl<'p> CliLines<'p> {
    pub(crate) fn new(dir: &'p Path, policy: &'p Policy) -> CliLines<'p> {
        CliLines {
            dir,
            policy,
            found: RefCell::new(None),
            files: Vec::new(),
        }
    }

    /// The same, for code read from `files` ([`CliLines::files`]).
    fn reading(mut self, files: Vec<(Range<usize>, PathBuf)>) -> CliLines<'p> {
        self.files = files;
        self
    }

    /// The `rebuilt` line and the folders it runs in (the session's and the one the code names),
    /// with the path of the file it is in for [`SCRIPT`]; None when that is not known.
    fn placed(&self, rebuilt: &Rebuilt) -> Option<(String, Vec<PathBuf>)> {
        placed_in(rebuilt, self.dir, &self.files)
    }

    /// Record the strictest typed verdict across possible working folders. An ask on a test
    /// cluster stays an ask when this is a known Solana signer. The caller still checks other
    /// uses of the key independently.
    fn refuses(&self, rebuilt: &Rebuilt, solana: bool) -> bool {
        let Some((line, folders)) = self.placed(rebuilt) else {
            return true;
        };
        let verdicts = folders
            .iter()
            .map(|folder| typed_line_verdict(&line, folder, self.policy));
        let Some(verdict) = crate::gates::shellcmd::strictest(verdicts) else {
            return false;
        };
        let ask = solana
            && rebuilt.known_env
            && matches!(verdict, Verdict::Ask(_))
            && on_test_cluster(&line, &folders, self.policy);
        let mut found = self.found.borrow_mut();
        *found = crate::gates::shellcmd::strictest([found.take(), Some(verdict)]);
        !ask
    }

    /// The strictest verdict the known lines got typed.
    fn verdict(&self) -> Option<Verdict> {
        self.found.borrow().clone()
    }
}

/// The verdict of the programs that code in `tongue` typed on a line starts, when every one is
/// known: each line rebuilt whatever it is given ([`started`]) and judged by both Bash hooks typed
/// in the folders it runs in ([`typed_line_verdict`]), the strictest; None inside for no opinion.
/// None when a start's line is not known, when the code may make names or run code at run time
/// ([`names_made_at_run_time`], and Perl's or Ruby's code that may start or run more), or when the
/// rest of it runs a solana-family program the parser can tell of (typed without its starts, it is
/// still such code).
pub(crate) fn typed_starts_verdict(
    code: &str,
    tongue: Tongue,
    dir: &Path,
    policy: &Policy,
) -> Option<Option<Verdict>> {
    let started = started(code, tongue);
    let read = started.read.as_str();
    if let Some(kind) = tongue.kind() {
        let (_, texts) = text_spans(read, kind);
        let statements = statements(read);
        let imported = imports(read, &statements);
        let signers = Signers::of(read, &texts, kind, &imported, &statements);
        // The start finder resolves these imports itself. Unknown imports still prevent
        // replacing the parser's ask, and signer checks keep their own stricter rule.
        if names_made_at_run_time(read, &texts, kind, &signers, &["os", "subprocess"]) {
            return None;
        }
    }
    // A file call the code makes in its own process is no program it starts: it stays in the
    // rest, where it may change a file a start reads ([`changes_files`]).
    let mut starts: Vec<_> = started.starts.iter().filter(|s| !s.file).cloned().collect();
    starts.sort_by_key(|start| start.span.start);
    let mut rest = read.to_string();
    for start in &starts {
        let span = start.span.start..start.span.end.min(rest.len());
        rest.replace_range(span.clone(), &" ".repeat(span.len()));
    }
    let elsewhere = match tongue.kind() {
        Some(_) => starts_elsewhere(&rest),
        None => perl_ruby::starts_elsewhere(&rest, tongue),
    };
    if shell::parse(&tongue.inline(&rest)).opaque_mention || changes_files(&rest) || elsewhere {
        return None;
    }
    let files = typed_file(tongue != Tongue::Node, dir);
    let mut verdicts = Vec::new();
    let (mut lines, mut all_folders): (Vec<String>, Vec<PathBuf>) = (Vec::new(), Vec::new());
    // A start below which a line was past a bound is not known all the way.
    PAST_BOUND.set(None);
    for start in &starts {
        let rebuilt = start.known.as_ref().filter(|rebuilt| rebuilt.known_env)?;
        let (line, folders) = placed_in(rebuilt, dir, &files)?;
        for folder in &folders {
            verdicts.push(typed_line_verdict(&line, folder, policy));
        }
        lines.push(line);
        for folder in folders {
            if !all_folders.contains(&folder) {
                all_folders.push(folder);
            }
        }
    }
    // One start may change what a later one does (`cp mainnet.toml Anchor.toml`, then
    // `anchor deploy`): all of them, in the order the code has them, as one line too.
    if lines.len() > 1 {
        let joined = lines.join("; ");
        for folder in &all_folders {
            verdicts.push(typed_line_verdict(&joined, folder, policy));
        }
    }
    if PAST_BOUND.get().is_some() {
        return None;
    }
    Some(crate::gates::shellcmd::strictest(verdicts))
}

/// The default wallet's guard ([`crate::gates::wallet::decide_bash`]) on every program the code
/// starts ([`Started`]), whatever it is given (`execSync('solana-keygen new --force')` writes over
/// the default wallet): that guard alone, on each line known, in the folders it runs in
/// ([`CliLines::placed`]).
fn starts_guarded(started: &Started, cli: &CliLines) -> Option<Verdict> {
    started.lines.iter().find_map(|rebuilt| {
        let (line, folders) = cli.placed(rebuilt)?;
        let guarded = folders.iter().find_map(|folder| {
            crate::gates::wallet::decide_bash(&line, folder, cli.policy, cli.policy.tier())
        });
        guarded.filter(|verdict| matches!(verdict, Verdict::Deny(_)))
    })
}

/// The lines that the programs Python (`python`) or Node code typed on a line starts run, as far as
/// they are known, with the folders each runs in ([`placed_in`]): `dir`, the
/// line's, is `__dirname` there.
pub(crate) fn typed_started_lines(
    code: &str,
    python: bool,
    dir: &Path,
) -> Vec<(String, Vec<PathBuf>)> {
    let files = typed_file(python, dir);
    started(code, Tongue::of_python(python))
        .lines
        .iter()
        .filter_map(|rebuilt| placed_in(rebuilt, dir, &files))
        .collect()
}

/// Most lines [`launched_lines`] reads from one line's code; the rest are left to the guards'
/// caps.
const MAX_LAUNCHED: usize = 64;

/// The lines a shell would be given to run each program that the typed code of the line `parsed`
/// starts, known or not: the code after an interpreter's `-c`, `-e` or `-p`, and the code it reads
/// on standard input, read once for every gate of the call ([`started`]). Code whose language the
/// line does not say is read in each one. A line with nothing in it the code spells is the code's
/// own and is not read.
pub(crate) fn launched_lines(parsed: &shell::Parsed) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for (program, code, given) in typed_code(parsed) {
        let tongues = match program_tongue(&program) {
            Some(tongue) => vec![tongue],
            None => vec![Tongue::Python, Tongue::Node, Tongue::Perl, Tongue::Ruby],
        };
        let read = read_as(&program, code, &given);
        let spelled = |line: &&String| line.split_whitespace().any(|word| word != CODE_PART);
        for tongue in tongues {
            for line in started(&read, tongue).launched.iter().filter(spelled) {
                if !out.contains(line) {
                    out.push(line.clone());
                }
            }
        }
    }
    out.truncate(MAX_LAUNCHED);
    out
}

/// The files from the root or the home that Python or Node `code` of `program` reads itself, where it makes
/// their paths: of parts, or of a part of a text (`open(DOC[13:31])`). Those it spells are in its text.
pub(crate) fn opened_paths(program: &str, code: &str) -> Vec<String> {
    let tongue = program_tongue(program).filter(|tongue| tongue.kind().is_some());
    let reads = [
        "open(",
        "open (",
        "read_text",
        "read_bytes",
        "readFile",
        "createReadStream",
    ];
    let Some(tongue) = tongue.filter(|_| reads.iter().any(|read| code.contains(read))) else {
        return Vec::new();
    };
    let started = started(code, tongue);
    let read = started.numbered.iter().filter(|(_, line)| line.read);
    let files = read.filter_map(|(_, line)| {
        let parsed = shell::parse(&line.line);
        let file = parsed.commands.first()?.words.get(1)?.text.clone();
        // A pattern is judged where it is spelled.
        let placed = file.starts_with(['/', '~']) && !file.contains(['*', '?']);
        let placed = placed && !file.contains(programs::SCRIPT);
        placed.then_some(file)
    });
    files.collect()
}

/// A piece of code a line types, in its language: as the line spells it, and as the reader of
/// what code starts reads it ([`read_as`]).
pub(crate) struct TypedCode<'a> {
    pub(crate) tongue: Tongue,
    pub(crate) text: &'a str,
    pub(crate) read: Cow<'a, str>,
}

/// The pieces of code the line `parsed` types whose starts the Solana rules judge, each with its
/// language: Python's and Node's as [`creddump::typed_pieces`] has them, else Perl's and Ruby's,
/// and Node's that `anchor shell` and zx read ([`typed_code`]).
pub(crate) fn typed_code_pieces(parsed: &shell::Parsed) -> Vec<TypedCode<'_>> {
    let pieces = creddump::typed_pieces(parsed);
    if !pieces.is_empty() {
        return pieces
            .into_iter()
            .map(|(python, code)| TypedCode {
                tongue: Tongue::of_python(python),
                text: code,
                read: Cow::Borrowed(code),
            })
            .collect();
    }
    typed_code(parsed)
        .into_iter()
        .filter_map(|(program, code, given)| {
            let tongue = match program_tongue(&program)? {
                Tongue::Python | Tongue::Node if !matches!(program.as_str(), "anchor" | "zx") => {
                    return None
                }
                tongue => tongue,
            };
            Some(TypedCode {
                tongue,
                text: code,
                read: read_as(&program, code, &given),
            })
        })
        .collect()
}

/// `code` that `program` runs as the reader of what code starts reads it: zx's with zx's shebang,
/// so that its `$` runs a command ([`zx_shebang`]), as zx's globals have it; and after the code that says what
/// the line has `given` its variables (awk's `-v`).
fn read_as<'a>(program: &str, code: &'a str, given: &str) -> Cow<'a, str> {
    if !given.is_empty() {
        return Cow::Owned(format!("{given}{code}"));
    }
    match program == "zx" && !zx_shebang(code) {
        true => Cow::Owned(format!("#!/usr/bin/env zx\n{code}")),
        false => Cow::Borrowed(code),
    }
}

/// Whether `text` may hand an interpreter the code it types (`python3 -c`, `node -e`, `perl -e`,
/// `ruby -e`, code on the input of one, of `uv run -`, zx or `anchor shell`): a cheap check before the
/// parse.
fn may_hold_code(text: &str) -> bool {
    const NAMES: &[&str] = &[
        "python", "pypy", "node", "bun", "deno", "tsx", "perl", "ruby", "zx", "anchor", "uv", "awk",
    ];
    let lower = text.to_ascii_lowercase();
    NAMES.iter().any(|name| lower.contains(name))
}

/// Whether `words` run `anchor shell`, Node's REPL for the workspace.
fn anchor_shell(words: &[Word]) -> bool {
    words
        .first()
        .is_some_and(|word| base_name(&word.text) == "anchor")
        && words.get(1).is_some_and(|word| word.text == "shell")
}

/// The code the line `parsed` types for interpreters, each with the interpreter's name: the words
/// after an interpreter's `-c`, `-e`, `-E`, `-p`, `--eval` or `--print`, and the code standard
/// input feeds one, with the name of the line's only interpreter (else none); and an awk's program, with what
/// the line gives its variables ([`awk::program_of`]).
fn typed_code(parsed: &shell::Parsed) -> Vec<(String, &str, String)> {
    let mut out = Vec::new();
    let mut programs = Vec::new();
    for cmd in &parsed.commands {
        // `anchor shell` is Node's REPL: the code on its input is Node's.
        if anchor_shell(&cmd.words) {
            programs.push("anchor".to_string());
            continue;
        }
        match awk::program_of(cmd) {
            Some(awk::Program::Word(at, given)) => {
                out.push((cmd.program(), cmd.words[at].text.as_str(), given));
                continue;
            }
            Some(awk::Program::File(at)) => {
                let on_input = |word: &Word| fetchexec::is_stdin_path(&word.text);
                if cmd.words.get(at).is_some_and(on_input) {
                    programs.push(cmd.program());
                }
                continue;
            }
            None => {}
        }
        let Some(at) = shell::interpreter_at(&cmd.words) else {
            if shell::uv_reads_code(&cmd.words) {
                programs.push("python3".to_string());
            }
            continue;
        };
        let words = &cmd.words[at..];
        let program = base_name(&words[0].text);
        programs.push(program.clone());
        let mut code_next = false;
        for word in words.iter().skip(1) {
            if code_next {
                out.push((program.clone(), word.text.as_str(), String::new()));
            }
            code_next = matches!(
                word.text.as_str(),
                "-c" | "-e" | "-E" | "-p" | "--eval" | "--print"
            );
        }
    }
    programs.dedup();
    let program = match programs.as_slice() {
        [one] => one.clone(),
        _ => String::new(),
    };
    for code in &parsed.stdin_code {
        out.push((program.clone(), code.as_str(), String::new()));
    }
    out
}

/// The language of the code an interpreter named `program` reads: `anchor shell` and zx read Node's.
fn program_tongue(program: &str) -> Option<Tongue> {
    if program.starts_with("python") || program.starts_with("pypy") {
        Some(Tongue::Python)
    } else if matches!(
        program,
        "node" | "nodejs" | "bun" | "deno" | "tsx" | "ts-node" | "anchor" | "zx"
    ) {
        Some(Tongue::Node)
    } else if program.starts_with("perl") {
        Some(Tongue::Perl)
    } else if program.starts_with("ruby") {
        Some(Tongue::Ruby)
    } else if awk::AWKS.contains(&program) {
        Some(Tongue::Awk)
    } else {
        None
    }
}

/// The key file code names, lowercase as it is spelled, when it names one ([`is_keypair`] or an
/// SSH key's folder or a cloud credential's).
fn names_a_key(text: &str) -> Option<&'static str> {
    const KEYS: &[&str] = &[
        ".ssh/",
        ".config/solana",
        "keypair.json",
        "id.json",
        ".aws/credentials",
        ".config/gcloud",
        ".azure/",
        ".kube/config",
        ".docker/config.json",
        ".npmrc",
        ".netrc",
    ];
    let lower = text.to_ascii_lowercase();
    KEYS.iter().copied().find(|key| lower.contains(key))
}

/// The ask for code with more paths than are searched that names the key file `key`.
fn too_many_paths(key: &str) -> Verdict {
    Verdict::Ask(format!(
        "the code names more paths than the firewall checks, among them a key file (`{key}`); \
         review it before it runs."
    ))
}

/// Whether a path names a Solana keypair: under `.config/solana`, or `id.json` or `*keypair.json`.
fn is_keypair(path: &str) -> bool {
    let path = path.replace('\\', "/").to_ascii_lowercase();
    let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
    let name = parts.last().copied().unwrap_or_default();
    parts.windows(2).any(|pair| pair == [".config", "solana"])
        || name == "id.json"
        || name.ends_with("keypair.json")
}

/// The verdict on the `line` of `file` that `what` runs in `dir` by a name, judged as a line of a shell script
/// is ([`shell_verdict`]).
fn recipe_verdict(
    file: &File,
    dir: &Path,
    line: &recipes::Line,
    what: &str,
    policy: &Policy,
) -> Option<Verdict> {
    let source = format!(
        "`{}` (new or changed since the last commit), whose {} `{what}` runs",
        file.shown, line.of
    );
    shell_verdict(&line.placed(), dir, &source, policy)
}

/// The verdict on shell code `text`, run in `dir` by what `source` says, when it holds a finding
/// ([`shell_finding`], [`finding_verdict`]).
fn shell_verdict(text: &str, dir: &Path, source: &str, policy: &Policy) -> Option<Verdict> {
    let finding = shell_finding(text, dir, policy)?;
    Some(finding_verdict(format!("{source}: {finding}"), policy))
}

/// The verdict of a finding in a script: an ask at Relaxed and Medium, a deny at High and in a
/// headless run.
fn finding_verdict(reason: String, policy: &Policy) -> Verdict {
    match policy.tier() >= Tier::High || policy.runtime.headless {
        true => Verdict::Deny(reason),
        false => Verdict::Ask(reason),
    }
}

/// What shell code `text` is found to do, judged as a line typed at Relaxed would be: from Medium
/// one of the two things of 1.3.11 ([`older_findings`]), and a line that would be refused for what
/// cannot be had back ([`shell_ruinous`], [`SCRIPT_FINDINGS`]). Every other rule of the Bash gates
/// is no finding here.
fn shell_finding(text: &str, dir: &Path, policy: &Policy) -> Option<String> {
    let older = (policy.tier() >= Tier::Medium).then(|| older_findings(text, dir, policy));
    let ruinous = || SCRIPT_FINDINGS.then(|| shell_ruinous(text, dir, &typed_at_relaxed(policy)));
    older.flatten().or_else(|| ruinous().flatten())
}

/// What shell code `text` is found to do, judged as a line typed at Relaxed would be, when it is
/// one of two things ([`mainnet_action`], [`sent_secret`]): a mainnet on-chain action, or a send of a
/// key file, its contents or another secret.
fn older_findings(text: &str, dir: &Path, policy: &Policy) -> Option<String> {
    let typed = typed_at_relaxed(policy);
    let found =
        |text: &str| mainnet_action(text, dir, &typed).or_else(|| sent_secret(text, dir, &typed));
    found(text).or_else(|| {
        // With what the calls of its own functions run: `send() { curl -d @"$1" …; }`, `send .env`.
        let lines = numbered_lines(text);
        let (functions, others) = own_functions(&lines);
        if functions.is_empty() {
            return None;
        }
        let lines = others
            .iter()
            .flat_map(|(_, line)| with_functions(line, &functions));
        found(&lines.collect::<Vec<_>>().join("\n"))
    })
}

/// `policy` as a line typed at Relaxed is judged under: by a person, not headless or strict.
fn typed_at_relaxed(policy: &Policy) -> Policy {
    let mut typed = policy.clone();
    typed.runtime.tier = Tier::Relaxed;
    typed.runtime.headless = false;
    typed.runtime.strict = false;
    typed
}

/// The on-chain gate's reason when it asks about or refuses a transfer, a swap, a deploy or
/// upgrade, an authority change or an irreversible action in `text`, as typed at Relaxed: on
/// mainnet or a cluster that cannot be told; a test cluster's has no opinion there. With the
/// Solana rules on.
fn mainnet_action(text: &str, dir: &Path, typed: &Policy) -> Option<String> {
    if !typed.solana() {
        return None;
    }
    // The lines with a Solana command, and those that set what they run with (a folder, a
    // variable): the parser is not given a whole script.
    let lines = logical_lines(text);
    if !lines.iter().any(|line| has_word(line, ON_CHAIN)) {
        return None;
    }
    let setting = |line: &String| {
        let first = line.split_whitespace().next().unwrap_or_default();
        matches!(first, "cd" | "pushd" | "popd" | "export")
            || first.split_once('=').is_some_and(|(name, _)| is_name(name))
    };
    let kept: Vec<&str> = lines
        .iter()
        .filter(|line| has_word(line, ON_CHAIN) || setting(line))
        .map(String::as_str)
        .collect();
    let text = kept.join("\n");
    if text.len() > MAX_JUDGED_BYTES {
        return None;
    }
    let data = typed.data_dir();
    let ctx = crate::context::Context::build_gated(&text, dir, Some(&data), true);
    let (decision, meta) = super::decide(&text, &ctx, typed);
    let on_chain = matches!(
        meta.scope,
        Scope::Transfer | Scope::Swap | Scope::Deploy | Scope::Authority | Scope::Destructive
    );
    match decision {
        Decision::Ask { reason } | Decision::Deny { reason } if on_chain => Some(reason),
        _ => None,
    }
}

/// The reason the send rules of typed commands, at Relaxed, give for shell code `text` that sends a
/// key file, its contents or a secret. The statements with a network program in them (a pipeline
/// and what it is given) are judged together, by the key-path check ([`creddump::decide`]: its
/// denies, for a key file a request names, piped or uploaded, and env values sent away) and the
/// exfil tripwire ([`exfil::decide_bash`]: secrets in a request, the environment, folders). The
/// statements whose interpreter code may send: the exfil tripwire, and a key file the code names
/// whose text it can send ([`sent_directly`], [`calls::sends_text_of`]); naming one is no finding.
fn sent_secret(text: &str, dir: &Path, typed: &Policy) -> Option<String> {
    let reason = |verdict: Option<Verdict>| match verdict {
        Some(Verdict::Ask(reason) | Verdict::Deny(reason)) => Some(reason),
        _ => None,
    };
    let mut sending = Vec::new();
    let mut coded = Vec::new();
    for stages in creddump::split_statements(text) {
        let statement = stages.join(" | ");
        if statement.len() > MAX_JUDGED_BYTES {
            continue;
        }
        let parsed = shell::parse(&statement);
        let sinks = parsed.commands.iter().any(|cmd| {
            let words: Vec<&str> = cmd.words.iter().map(|w| w.text.as_str()).collect();
            let dynamic = cmd.words.iter().skip(1).any(|w| w.dynamic);
            envread::is_network_sink(&words, dynamic)
        }) || parsed
            .output_files
            .iter()
            .any(|f| envread::is_socket_path(f))
            || names_a_network_program(&statement);
        let code = parsed
            .commands
            .iter()
            .any(|cmd| shell::interpreter_at(&cmd.words).is_some())
            || !parsed.stdin_code.is_empty();
        if sinks {
            sending.push(statement);
        } else if code && may_send(&statement) {
            coded.push((statement, parsed));
        }
    }
    // The upload and POST checks, one statement at a time: a state-file check of the same gate on
    // another statement must not hide them.
    for statement in &sending {
        if let Some(found) = secrets_send(statement, dir, typed) {
            return Some(found);
        }
    }
    if !sending.is_empty() {
        let sending = sending.join("\n");
        if sending.len() > MAX_JUDGED_BYTES {
            return None;
        }
        let named = creddump::decide(&sending, dir, typed, Tier::Relaxed)
            .filter(|v| matches!(v, Verdict::Deny(_)));
        let found = reason(named)
            .or_else(|| reason(exfil::decide_bash(&sending, dir, typed, Tier::Relaxed)));
        if found.is_some() {
            return found;
        }
    }
    for (statement, parsed) in &coded {
        if let Some(found) = reason(exfil::decide_bash(statement, dir, typed, Tier::Relaxed)) {
            return Some(found);
        }
        let read = read_code(statement);
        let paths = creddump::code_paths(parsed, dir).unwrap_or_default();
        let sent = paths.iter().find(|path| {
            creddump::code_path_deny(path, dir).is_some()
                && (sent_directly(&read, path, Kind::Shell, &CliLines::new(dir, typed))
                    || calls::sends_text_of(&read, path))
        });
        if let Some(path) = sent {
            return Some(format!("its code sends the key file `{path}` it reads."));
        }
    }
    None
}

/// The secrets gate's decision on `statement` when it is one of its send rules: a secret file
/// uploaded, a POST that sends a secret or what the commands before it print, a secret file `scp`,
/// `sftp` or `rsync` copies away. Its other rules (state files, reads) are no finding.
fn secrets_send(statement: &str, dir: &Path, typed: &Policy) -> Option<String> {
    let reason = match secrets::decide(statement, dir, typed) {
        Decision::Deny { reason } | Decision::Ask { reason } => reason,
        _ => return None,
    };
    let copied = reason
        .strip_prefix("Reading secret file `")
        .and_then(|rest| {
            let (file, rest) = rest.split_once('`')?;
            let away = ["`scp`", "`sftp`", "`rsync`"]
                .iter()
                .any(|p| rest.contains(p));
            (away && !file.contains(' ')).then_some(())
        });
    let sends =
        reason.starts_with("Uploading secret file") || reason.starts_with("Outbound POST to");
    (sends || copied.is_some()).then_some(reason)
}

/// Programs whose commands the on-chain gate judges.
const ON_CHAIN: &[&str] = &[
    "solana",
    "spl-token",
    "anchor",
    "solana-keygen",
    "metaboss",
    "sugar",
];

/// Most bytes of shell code one gate is given for a shell script's findings; past it, not judged.
const MAX_JUDGED_BYTES: usize = 32 * 1024;

/// The logical lines of shell code ([`numbered_lines`]).
fn logical_lines(text: &str) -> Vec<String> {
    numbered_lines(text)
        .into_iter()
        .map(|(_, line)| line)
        .collect()
}

/// The logical lines of shell code, each with the line it begins on from 1: a line ending in `\\`
/// goes on in the next, blank lines, comments and the bodies of here-documents (text, not
/// commands) left out, each at most [`MAX_JUDGED_BYTES`].
fn numbered_lines(text: &str) -> Vec<(usize, String)> {
    let mut lines = Vec::new();
    let mut line = String::new();
    let mut first = 1;
    // The ends of the here-documents still open, and whether each may be indented with tabs.
    let mut bodies: Vec<(String, bool)> = Vec::new();
    for (at, raw) in text.lines().enumerate() {
        if let Some((end, tabs)) = bodies.first() {
            let body = if *tabs {
                raw.trim_start_matches('\t')
            } else {
                raw
            };
            if body == end {
                bodies.remove(0);
            }
            continue;
        }
        if line.is_empty() {
            first = at + 1;
        }
        match raw.strip_suffix('\\') {
            Some(start) => line.push_str(start),
            None => {
                line.push_str(raw);
                let done = std::mem::take(&mut line);
                bodies.extend(heredoc_ends(&done));
                let trimmed = done.trim();
                let kept = !trimmed.is_empty() && !trimmed.starts_with('#');
                if kept && done.len() <= MAX_JUDGED_BYTES {
                    lines.push((first, trimmed.to_string()));
                }
            }
        }
    }
    lines
}

/// The words that end the here-documents a line opens (`<<EOF`, `<<-'EOF'`, `<< "END"`), each with
/// whether its lines may start with tabs (`<<-`). A here-string (`<<<`) opens none.
fn heredoc_ends(line: &str) -> Vec<(String, bool)> {
    let mut ends = Vec::new();
    let mut rest = line;
    while let Some(at) = rest.find("<<") {
        let after = &rest[at + 2..];
        if after.starts_with('<') {
            rest = after.trim_start_matches('<');
            continue;
        }
        let tabs = after.starts_with('-');
        let word = after.trim_start_matches('-').trim_start();
        let quote = word.chars().next().filter(|c| matches!(c, '\'' | '"'));
        let word = word.trim_start_matches(['\'', '"']);
        let end: String = word
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
            .collect();
        let used = end.len() + usize::from(quote.is_some()) * 2;
        if !end.is_empty() {
            ends.push((end, tabs));
        }
        rest = word.get(used.min(word.len())..).unwrap_or_default();
    }
    ends
}

/// Whether `text` has the name of a network program as a word: one in shell code the parser keeps
/// whole (`bash -c "curl … $X"`) still sends.
fn names_a_network_program(text: &str) -> bool {
    const PROGRAMS: &[&str] = &[
        "curl", "wget", "nc", "ncat", "netcat", "socat", "telnet", "scp", "sftp", "rsync", "ftp",
        "lftp", "aria2c",
    ];
    let part = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.');
    text.split(|c: char| !part(c))
        .any(|word| PROGRAMS.contains(&word))
}

/// The verdict on a test file at `path` that an `Anchor.toml` command runs in `dir`: for Python
/// and Node the rules of its code given inline ([`inline_rules`]), the wallet judged across the
/// `modules` of its own it imports, and the mainnet rule.
fn judge_test(
    file: &File,
    modules: &[Module],
    path: &Path,
    run: &AnchorCommand,
    dir: &Path,
    policy: &Policy,
) -> Option<Verdict> {
    let source = format!(
        "{}. The test file `{}` (new or changed since the last commit)",
        run.source, file.shown
    );
    let kind = match language_of(path) {
        Some(Language::Python) => Some(Kind::Python),
        Some(Language::Node) => Some(Kind::Node),
        _ => None,
    };
    let code = kind
        .and_then(|kind| inline_rules(file, modules, None, kind, dir, policy))
        .map(|v| reworded(v, |reason| format!("{source}, which it runs: {reason}")));
    let found = kind
        .and_then(|kind| code_findings(file, modules, Tongue::of_kind(kind), 0, dir, policy))
        .map(|finding| finding_verdict(format!("{source}, which it runs: {finding}"), policy));
    let mainnet = mainnet_signer(&file.text).and_then(|(endpoint, call)| {
        let reason = format!(
            "{source} signs or sends (`{call}`) on mainnet (`{endpoint}`) and can send real \
             transactions the firewall cannot inspect — point it at devnet, or approve to proceed."
        );
        fetchexec::mainnet_verdict(reason, policy, policy.tier())
    });
    crate::gates::shellcmd::strictest([code, mainnet, found])
}

// ---- the mainnet rule -------------------------------------------------------------------------

/// Calls that sign, send or load a keypair, lowercased, with how they are shown. One that starts
/// with a letter needs no letter, digit or `_` right before it.
const SIGNING: &[(&str, &str)] = &[
    ("sendandconfirmtransaction", "sendAndConfirmTransaction"),
    (
        "sendandconfirmrawtransaction",
        "sendAndConfirmRawTransaction",
    ),
    ("sendtransaction", "sendTransaction"),
    ("sendrawtransaction", "sendRawTransaction"),
    ("signtransaction", "signTransaction"),
    ("signalltransactions", "signAllTransactions"),
    (".rpc(", ".rpc()"),
    ("fromsecretkey", "Keypair.fromSecretKey"),
    ("keypair.fromseed", "Keypair.fromSeed"),
    ("createkeypairsignerfrom", "createKeyPairSignerFrom…"),
    ("createkeypairfrom", "createKeyPairFrom…"),
    ("getkeypairfromfile", "getKeypairFromFile"),
    ("loadkeypairsignerfromfile", "loadKeypairSignerFromFile"),
    ("send_transaction", "send_transaction"),
    ("send_raw_transaction", "send_raw_transaction"),
    ("send_legacy_transaction", "send_legacy_transaction"),
    ("send_and_confirm", "send_and_confirm…"),
    ("keypair.from_bytes", "Keypair.from_bytes"),
    ("keypair.from_base58_string", "Keypair.from_base58_string"),
    ("keypair.from_seed", "Keypair.from_seed"),
    ("keypair.from_json", "Keypair.from_json"),
    ("keypair.from_secret_key", "Keypair.from_secret_key"),
    ("keypair::from_bytes", "Keypair::from_bytes"),
    ("keypair::from_base58_string", "Keypair::from_base58_string"),
    ("read_keypair_file", "read_keypair_file"),
    ("id.json", "id.json"),
    ("-keypair.json", "-keypair.json"),
    (".config/solana/", "~/.config/solana"),
    ("anchor_wallet", "ANCHOR_WALLET"),
];

/// Cluster names the cluster reader takes for mainnet, as code spells them in quotes, and the Rust
/// client's.
const MAINNET_NAMES: &[&str] = &[
    "\"mainnet-beta\"",
    "'mainnet-beta'",
    "`mainnet-beta`",
    "\"mainnet\"",
    "'mainnet'",
    "`mainnet`",
    "Cluster::Mainnet",
];

/// The mainnet endpoint `text` names and the first call in it that signs, sends or loads a keypair
/// ([`SIGNING`]), when it has both. The endpoint is a URL's host (no path or query, which may hold
/// a key) or a cluster's name.
fn mainnet_signer(text: &str) -> Option<(String, &'static str)> {
    let lower = text.to_ascii_lowercase();
    let call = SIGNING
        .iter()
        .find(|(needle, _)| has_call(&lower, needle))
        .map(|(_, shown)| *shown)?;
    let endpoint = mainnet_url(text).or_else(|| {
        MAINNET_NAMES
            .iter()
            .find(|name| text.contains(*name))
            .map(|name| name.trim_matches(['"', '\'', '`']).to_string())
    })?;
    Some((endpoint, call))
}

/// Whether `needle` stands in `lower`, with no letter, digit or `_` right before it when it starts
/// with a letter.
fn has_call(lower: &str, needle: &str) -> bool {
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    if !needle.starts_with(|c: char| c.is_ascii_alphabetic()) {
        return lower.contains(needle);
    }
    lower
        .match_indices(needle)
        .any(|(at, _)| !lower[..at].chars().next_back().is_some_and(word))
}

/// The host of the first URL in `text` that the cluster reader takes for mainnet.
fn mainnet_url(text: &str) -> Option<String> {
    let ends =
        |c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '`' | ')' | ',' | ';' | '<' | '>');
    let scheme = |c: char| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-');
    text.match_indices("://").find_map(|(at, _)| {
        let start = text[..at]
            .char_indices()
            .rev()
            .find(|(_, c)| !scheme(*c))
            .map_or(0, |(i, c)| i + c.len_utf8());
        let end = text[at..].find(ends).map_or(text.len(), |i| at + i);
        let url = &text[start..end];
        if context::classify_url(url) != Network::Mainnet {
            return None;
        }
        let rest = &url[at - start + 3..];
        let authority = rest.split(['/', '?', '#', '\\']).next().unwrap_or(rest);
        let host = authority.rsplit('@').next().unwrap_or(authority);
        let host = host.split(':').next().unwrap_or(host);
        Some(match host.contains(['$', '{', '}']) || host.is_empty() {
            true => "a mainnet URL".to_string(),
            false => host.to_string(),
        })
    })
}

#[cfg(test)]
mod tests;

// ---- what cannot be had back -------------------------------------------------------

thread_local! {
    /// The lines [`ruinous`] has judged in this hook call, at most [`MOST_LINES_JUDGED`].
    static RUINOUS_JUDGED: Cell<usize> = const { Cell::new(0) };
}

/// Programs that delete, move, lock or overwrite files, or run safe-ai-skill: a line with one may be
/// refused by [`ruinous`]'s guards ([`may_ruin`]).
const RUINERS: &[&str] = &[
    "chattr",
    "chflags",
    "chgrp",
    "chmod",
    "chown",
    "cp",
    "dd",
    "ditto",
    "find",
    "install",
    "ln",
    "mv",
    "perl",
    "rm",
    "rmdir",
    "rsync",
    "safe-ai-skill",
    "sed",
    "shred",
    "solana-keygen",
    "srm",
    "tar",
    "tee",
    "trash",
    "truncate",
    "unlink",
    "unzip",
];

/// The refusals of the credential-path rule that keep what [`ruinous`] guards: Claude Code's
/// transcripts, safe-ai-skill's state key and a file that holds a Solana keypair
/// ([`creddump::decide`]); a credential store's too where the line names a keypair
/// ([`is_keypair`]).
const GUARDED_PATHS: &[&str] = &[
    "Claude Code transcripts blocked",
    "safe-ai-skill state key blocked",
    "Solana keypair blocked",
];

/// Whether a refusal of the secrets gate ([`secrets::decide`]), which decides a path a line names
/// before the credential-path rule does and is then left to it, keeps what [`ruinous`] guards: the
/// class it names at its end is Claude Code's transcripts, safe-ai-skill's state key or a Solana
/// keypair (by its name, a name one may have, or its content), or a credential store or the Solana
/// config folder where the line names a keypair file (`keypair`, [`names_keypair_file`]; the
/// secrets gate calls the default keypair's path a credential store).
fn guarded_secret(reason: &str, keypair: impl Fn() -> bool) -> bool {
    let class = reason
        .strip_suffix(')')
        .and_then(|rest| rest.rsplit_once('('))
        .map_or("", |(_, class)| class);
    class == "Claude Code transcripts"
        || class == crate::gates::secretpath::STATE_KEY
        || class.starts_with("Solana keypair")
        || class.starts_with("possible Solana keypair")
        || (matches!(class, "credential store" | "Solana config directory") && keypair())
}

/// Whether a word of a line names a Solana keypair file: `id.json` or `*keypair.json`, wherever it
/// is, or a pattern that may match one (`*.json`). The Solana CLI's `config.yml` holds no key.
fn names_keypair_file(word: &str) -> bool {
    let word = word
        .trim_matches(['"', '\'', ')', ';', '`'])
        .replace('\\', "/")
        .to_ascii_lowercase();
    let name = word.rsplit('/').next().unwrap_or_default();
    ["id.json", "keypair.json", "deploy-keypair.json"]
        .iter()
        .any(|file| wildcard_matches(name, file))
        || name.ends_with("keypair.json")
}

thread_local! {
    /// What [`holds_a_key`] found in the files that the words of scripts name, by the folder they run in.
    static KEY_WORDS: RefCell<HashMap<(PathBuf, String), bool>> = RefCell::new(HashMap::new());
}

/// Most words that [`KEY_WORDS`] holds.
const MOST_KEY_WORDS: usize = 4096;

/// Whether a word of a line that runs in `dir` names a Solana keypair file, by its name
/// ([`names_keypair_file`]) or by what the file there holds (`keys/deployer.json`).
fn is_key_file(word: &str, dir: &Path) -> bool {
    names_keypair_file(word) || holds_a_key(word, dir)
}

/// Whether `path` may name a file: a cheap check before one is looked for. The folders above it may have any
/// name (`C:/Users/RUNNER~1/app`, `~/My App (v2)`); a pattern, a variable or a URL is none.
fn may_name_a_file(path: &str) -> bool {
    let below = ["$HOME/", "${HOME}/", "~/"]
        .iter()
        .find_map(|home| path.strip_prefix(home))
        .unwrap_or(path);
    let other = |c: char| c.is_control() || "$*?{}<>|\"".contains(c);
    below.contains(['/', '\\', '.'])
        && !below.starts_with('-')
        && !below.ends_with(['/', '\\'])
        && below.len() < 1024
        && !below.contains("://")
        && !below.contains(other)
}

/// Whether the file that `word` names from the folder `dir` holds a Solana keypair.
fn holds_a_key(word: &str, dir: &Path) -> bool {
    let path = word.trim_matches(['"', '\'', ')', ';', '`']);
    if !may_name_a_file(path) {
        return false;
    }
    let key = (dir.to_path_buf(), path.to_string());
    if let Some(known) = KEY_WORDS.with(|words| words.borrow().get(&key).copied()) {
        return known;
    }
    let holds = overwrites::holds_a_key(path, dir);
    KEY_WORDS.with(|words| {
        let mut words = words.borrow_mut();
        if words.len() >= MOST_KEY_WORDS {
            words.clear();
        }
        words.insert(key, holds);
    });
    holds
}

/// Whether the file name `pattern`, its `*` any run of characters and its `?` any one, matches
/// `name`.
fn wildcard_matches(pattern: &str, name: &str) -> bool {
    let (pattern, name): (Vec<char>, Vec<char>) =
        (pattern.chars().collect(), name.chars().collect());
    let (mut p, mut n, mut star, mut mark) = (0, 0, None, 0);
    while n < name.len() {
        if p < pattern.len() && (pattern[p] == '?' || pattern[p] == name[n]) {
            p += 1;
            n += 1;
        } else if p < pattern.len() && pattern[p] == '*' {
            star = Some(p);
            mark = n;
            p += 1;
        } else if let Some(at) = star {
            p = at + 1;
            mark += 1;
            n = mark;
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|c| *c == '*')
}

/// Whether `line` may be refused by [`ruinous`]'s guards, a cheap check before them: a word of it is
/// one of [`RUINERS`], it writes to a file that is no device, it names a Claude Code folder, or it
/// names Solana or a keypair file (a read or a copy of a keypair).
fn may_ruin(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    let part = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/');
    let names = lower
        .split(|c: char| !part(c))
        .any(|word| RUINERS.contains(&base_name(word).as_str()));
    let writes = line.match_indices('>').any(|(at, _)| {
        let target = line[at + 1..].trim_start_matches(['>', '|']).trim_start();
        !(target.is_empty() || target.starts_with(['&', '(']) || target.starts_with("/dev/"))
    });
    let keypairs = lower.contains("solana") || lower.split_whitespace().any(names_keypair_file);
    names || writes || keypairs || lower.contains(".claude") || lower.contains("claude_config")
}

/// Why `line`, typed in Bash in `dir` at Relaxed (`typed`), is refused for what cannot be had back:
/// by the delete guard for the home folder, a folder of it or a Solana keypair
/// ([`crate::gates::wipe::home_refusal`]), by safe-ai-skill's guard of its own files
/// ([`crate::gates::tamper::own_files_bash`]), by the lock check for the folders that hold the
/// plugin ([`crate::gates::locks::decide_bash`]), by the secrets gate or the credential-path rule
/// for Claude Code's transcripts, safe-ai-skill's state key and keypairs ([`guarded_secret`],
/// [`GUARDED_PATHS`]), or by the default wallet's guard ([`crate::gates::wallet::decide_bash`]).
/// None for no such refusal, for a line none of them can refuse ([`may_ruin`]), and past
/// [`MOST_LINES_JUDGED`] lines in one call.
fn ruinous(line: &str, dir: &Path, typed: &Policy) -> Option<String> {
    use crate::gates::{locks, tamper, wallet, wipe};
    if !may_ruin(line) && !holds_a_key_on(line, dir) {
        return None;
    }
    let judged = RUINOUS_JUDGED.get();
    if judged >= MOST_LINES_JUDGED {
        return None;
    }
    RUINOUS_JUDGED.set(judged + 1);
    let refused = |verdict: Option<Verdict>| match verdict {
        Some(Verdict::Deny(reason)) => Some(reason),
        _ => None,
    };
    wipe::home_refusal(line, dir)
        .or_else(|| match tamper::own_files_bash(line, dir) {
            Decision::Deny { reason } => Some(reason),
            _ => None,
        })
        .or_else(|| refused(locks::decide_bash(line, dir, Tier::Relaxed)))
        .or_else(|| secret_refusal(line, dir, typed))
        .or_else(|| refused(wallet::decide_bash(line, dir, typed, Tier::Relaxed)))
}

/// What a path may stand between on a shell line, beside blanks: `@k.json`, `f=@k.json`, `$(<k.json)`.
const KEY_ENDS: &str = "()<>`\"'=@;|&,";

/// Whether shell `line` names a file that holds a Solana keypair ([`holds_a_key`]), also in quotes with blanks
/// in its path (`cat '/x/My App/k.json'`, `-F "f=@/x/My App/k.json"`).
fn holds_a_key_on(line: &str, dir: &Path) -> bool {
    let ends = |c: char| c.is_whitespace() || KEY_ENDS.contains(c);
    if line.split(ends).any(|word| holds_a_key(word, dir)) {
        return true;
    }
    let mut quoted = line.split(['"', '\'']).skip(1);
    quoted.any(|text| {
        let given = [
            Some(text),
            text.strip_prefix('@'),
            text.split_once("=@").map(|(_, path)| path),
            text.split_once('=').map(|(_, path)| path),
        ];
        let mut given = given.into_iter().flatten();
        text.contains(' ') && given.any(|path| holds_a_key(path, dir))
    })
}

/// The part of [`ruinous`] that the secrets gate and the credential-path rule have.
fn secret_refusal(line: &str, dir: &Path, typed: &Policy) -> Option<String> {
    let lower = line.to_ascii_lowercase();
    let held = holds_a_key_on(line, dir);
    let names = [
        ".claude",
        "claude_config",
        "safe-ai-skill",
        "keypair",
        "id.json",
        "solana",
    ];
    if !held && !names.iter().any(|name| lower.contains(name)) {
        return None;
    }
    // Also in code: `python3 -c "print(open('~/x/id.json').read())"`.
    let ends = |c: char| c.is_whitespace() || "()'\"`".contains(c);
    let keypair = || {
        held || line.split_whitespace().any(names_keypair_file)
            || line.split(ends).any(names_keypair_file)
    };
    if let Decision::Deny { reason } = secrets::decide(line, dir, typed) {
        let sent = reason.starts_with("Uploading secret file") && keypair();
        return (sent || guarded_secret(&reason, keypair)).then_some(reason);
    }
    let reason = match creddump::decide(line, dir, typed, Tier::Relaxed) {
        Some(Verdict::Deny(reason)) => reason,
        _ => return None,
    };
    let guarded = GUARDED_PATHS.iter().any(|label| reason.starts_with(label))
        || (reason.starts_with("Credential store blocked") && keypair());
    guarded.then_some(reason)
}

/// [`ruinous`] for `line` and, where it gives an interpreter code, for each line that code starts
/// that is known ([`launched_lines`]): the line refused, and why.
fn refused_typed(line: &str, dir: &Path, typed: &Policy) -> Option<(String, String)> {
    if let Some(reason) = ruinous(line, dir, typed) {
        return Some((line.to_string(), reason));
    }
    const INTERPRETERS: &[&str] = &[
        "python", "node", "perl", "ruby", "bun", "deno", "tsx", "zx", "awk",
    ];
    let lower = line.to_ascii_lowercase();
    if !INTERPRETERS.iter().any(|name| lower.contains(name)) {
        return None;
    }
    if let Some(key) = code_over_a_key(line, dir, typed) {
        return Some((line.to_string(), format!("it {}", writes_over(&key))));
    }
    launched_lines(&shell::parse(line))
        .into_iter()
        .filter(|launched| !launched.contains(CODE_PART))
        .find_map(|launched| {
            let reason = ruinous(&launched, dir, typed)?;
            Some((launched, reason))
        })
}

/// The finding of the code of a script file in `tongue`, the `modules` of its own it imports read
/// too ([`SCRIPT_FINDINGS`]): the first line it starts or file call it makes whose line is known
/// ([`Started::numbered`]) and that typed in Bash at Relaxed, in every folder it may run in, is
/// refused for what cannot be had back ([`refused_typed`]), named by its line (the first `before`
/// lines of the file's text are not its own). In Perl or Ruby code that changes folder, a line with
/// a relative path is not judged.
fn code_findings(
    file: &File,
    modules: &[Module],
    tongue: Tongue,
    before: usize,
    dir: &Path,
    policy: &Policy,
) -> Option<String> {
    if !SCRIPT_FINDINGS {
        return None;
    }
    let typed = typed_at_relaxed(policy);
    let left = Cell::new(MOST_KNOWN_PARTS);
    let parts = std::iter::once((file, before)).chain(modules.iter().map(|m| (m.file.as_ref(), 0)));
    for (index, (part, before)) in parts.enumerate() {
        let started = started(&part.text, tongue);
        let cli = CliLines::new(dir, policy).reading(vec![(0..usize::MAX, part.real.clone())]);
        let whose = match index {
            0 => String::new(),
            _ => format!(" of `{}`, which it imports,", part.shown),
        };
        if let Some((at, key)) = written_over(&started, &cli, false) {
            let at = at.saturating_sub(before);
            return Some(format!("line {at}{whose} {}", writes_over(&key)));
        }
        let moves = tongue.kind().is_none() && part.text.contains("chdir");
        for (at, rebuilt) in &started.numbered {
            // A write over a keypair is found above; over anything else, one that is known to write.
            let wrote = rebuilt.wrote.as_ref();
            if wrote.is_some_and(|wrote| wrote.loosely || is_keypair(&wrote.path)) {
                continue;
            }
            let Some((line, folders)) = cli.placed(rebuilt) else {
                continue;
            };
            if folders.is_empty() || (moves && has_relative(&line)) {
                continue;
            }
            let unread = wrote.is_some_and(|wrote| wrote.unread);
            if unread && key_written(&line, &folders).is_some() {
                continue;
            }
            let mut found = folders
                .iter()
                .map(|folder| refused_typed(&line, folder, &typed));
            let Some(Some((refused, reason))) = found.next() else {
                continue;
            };
            if !found.all(|other| other.is_some()) {
                continue;
            }
            if rebuilt.read
                && reads_a_kept_keypair(&line, &part.text, tongue, dir, &part.real, policy)
            {
                continue;
            }
            return Some(format!(
                "line {}{whose} runs `{}`, which is refused typed in Bash ({reason})",
                at.saturating_sub(before),
                shown(&refused)
            ));
        }
        // `subprocess.run(["rm", "-rf", home + "/Documents", sys.argv[1]])`: the part that is known, with no
        // relative path, as the folder it runs in may be given too.
        for (at, line) in &started.partly {
            let Some(reason) = known_refusal(line, dir, true, &left) else {
                continue;
            };
            return Some(format!(
                "line {}{whose} runs `{}`, which is refused typed in Bash ({reason})",
                at.saturating_sub(before),
                shown(&crate::gates::codeuse::shown_parts(line))
            ));
        }
    }
    None
}

/// Whether the read `line` ([`Started::numbered`]) of Python or Node code `text` names a Solana keypair ([`is_keypair`], or by
/// what it holds, [`holds_a_key`]) that the code keeps, as the same code typed on a line is judged ([`typed_keypair_kept`]): each
/// keypair the code names is only loaded to sign with, given to a Solana CLI or checked for. Code that names more paths than are
/// searched, or none the search takes for a keypair, keeps none. `file` is the code's own. One that only what it holds tells is
/// kept too where the code makes its path in a way that is not followed.
fn reads_a_kept_keypair(
    line: &str,
    text: &str,
    tongue: Tongue,
    dir: &Path,
    file: &Path,
    policy: &Policy,
) -> bool {
    let Some(kind) = tongue.kind().filter(|kind| *kind != Kind::Shell) else {
        return false;
    };
    let parsed = shell::parse(line);
    let read = key_paths_spelled(&read_code(text), kind, dir, Some(file));
    let mut words = parsed
        .commands
        .iter()
        .flat_map(|cmd| cmd.words.iter().skip(1));
    let python = kind == Kind::Python;
    let mut plain = words.clone().filter(|word| !is_keypair(&word.text));
    if plain.any(|word| holds_a_key(&word.text, dir)) {
        // `require('./keys/deployer.json')` is spelled from the folder of the file.
        let folder = file.parent().map(targets::spelled).unwrap_or_default();
        let mut plain = words.filter(|word| holds_a_key(&word.text, dir));
        return plain.all(|word| {
            let path = word.text.as_str();
            let beside = path.strip_prefix(&folder);
            let beside = beside.and_then(|rest| rest.strip_prefix('/'));
            let mut spelled = [Some(path), beside].into_iter().flatten();
            let spelled = spelled.find(|path| !path.is_empty() && read.contains(*path));
            spelled.is_none_or(|path| keeps_the_key(text, path, python, dir, Some(file), policy))
        });
    }
    if !words.any(|word| is_keypair(&word.text)) {
        return false;
    }
    let Ok(paths) = creddump::code_paths(&shell::parse(&kind.inline(text)), dir) else {
        return false;
    };
    // The path that the line reads, too, where the code makes it of parts ([`key_paths_spelled`]).
    let line_reads = parsed
        .commands
        .iter()
        .flat_map(|cmd| cmd.words.iter().skip(1));
    let line_reads = line_reads
        .map(|word| word.text.clone())
        .filter(|path| read.contains(path));
    let keypairs: Vec<String> = paths
        .into_iter()
        .chain(line_reads)
        .filter(|path| is_keypair(path))
        .collect();
    !keypairs.is_empty()
        && keypairs
            .iter()
            .all(|path| keeps_the_key(text, path, python, dir, Some(file), policy))
}

/// The verdict on a Perl or Ruby script `what` runs: a line it starts that would be refused typed
/// for what cannot be had back ([`code_findings`]), and from Medium a mainnet action or a secret
/// sent by the known lines it starts ([`older_findings`]) ([`finding_verdict`]).
fn tongue_verdict(
    file: &File,
    what: &str,
    tongue: Tongue,
    run: Option<&AnchorCommand>,
    dir: &Path,
    policy: &Policy,
) -> Option<Verdict> {
    let finding = code_findings(file, &[], tongue, 0, dir, policy).or_else(|| {
        if policy.tier() < Tier::Medium {
            return None;
        }
        let started = started(&file.text, tongue);
        let lines: Vec<&str> = started
            .lines
            .iter()
            .map(|known| known.line.as_str())
            .collect();
        older_findings(&lines.join("\n"), dir, policy)
    })?;
    let by = run.map_or(String::new(), |run| format!("{}. ", run.source));
    Some(finding_verdict(
        format!(
            "{by}`{}` (new or changed since the last commit), which `{what}` runs: {finding}",
            file.shown
        ),
        policy,
    ))
}

/// The first logical line of shell code `text` ([`numbered_lines`]) that is spelled out
/// ([`spelled_out`]) and would be refused typed for what cannot be had back ([`refused_typed`]),
/// named by its line. After a line that changes folder, one with a relative path is not judged.
///
/// A variable set to a keypair's path is filled in where a later line uses it, and setting it alone reads
/// nothing (`WALLET=~/.config/solana/id.json`, then `solana balance --keypair "$WALLET"`). One that is
/// given what a keypair file holds is a finding where a later line shows, writes or sends it
/// ([`KeyText`]). A folder in a variable is filled in where that makes a keypair's path of a word
/// (`cat "$D/id.json"`), and so is the default of one (`${W:-$HOME/.config/solana/id.json}`). A line that
/// reads a keypair spelled out counts whatever else on it the script makes at run time
/// ([`reads_a_keypair`]). A call of a function of the script's own is judged as the lines of the function
/// with the call's words in place ([`with_functions`]): `run solana address -k "$W"`.
fn shell_ruinous(text: &str, dir: &Path, typed: &Policy) -> Option<String> {
    let lines = numbered_lines(text);
    let (functions, others) = own_functions(&lines);
    let read = Cell::new(0usize);
    let run = |lines: &[(usize, String)]| -> VecDeque<(usize, String)> {
        let lines = lines.iter().flat_map(|(at, line)| {
            if read.get() >= MOST_CALLED_LINES {
                return vec![(*at, line.clone())];
            }
            // What the line sets, in the calls on it: `D=~/x; del "$D"`.
            let line = match functions.is_empty() {
                true => line.clone(),
                false => with_paths(line, &[]),
            };
            let lines = with_functions(&line, &functions).map(|line| (*at, line));
            let lines: Vec<(usize, String)> = lines.collect();
            read.set(read.get() + lines.len());
            lines
        });
        lines.collect()
    };
    let mut script = Script {
        dir,
        typed,
        moved: false,
        here: None,
        paths: Vec::new(),
        folders: Vec::new(),
        texts: Vec::new(),
        values: Vec::new(),
        rights: Vec::new(),
        more: MOST_KNOWN_PARTS,
        keys: Vec::new(),
        seen: Vec::new(),
        left: Cell::new(MOST_KNOWN_PARTS),
    };
    // A function that nothing in sight calls (`trap clean EXIT`), or with other words, runs as it stands,
    // with what the script gives its variables.
    script.judge(run(&others)).or_else(|| {
        let mut bodies = functions.iter().map(|function| run(&function.body));
        bodies.find_map(|body| script.clone().judge(body))
    })
}

/// Most lines that a script's lines are read as, with what the calls of its own functions run; the calls
/// after them are read as they stand.
const MOST_CALLED_LINES: usize = 8 * 1024;

/// What is known of a shell script up to a line of it ([`shell_ruinous`]).
#[derive(Clone)]
struct Script<'s> {
    dir: &'s Path,
    typed: &'s Policy,
    /// Whether it may run in another folder than it began in, and that folder, where it is spelled out from
    /// the root or the home.
    moved: bool,
    here: Option<String>,
    /// The variables that name a keypair file, and those that name a folder or a file.
    paths: Vec<(String, String)>,
    folders: Vec<(String, String)>,
    /// The variables that hold a text of several words that is spelled out.
    texts: Vec<(String, String)>,
    /// The last word it gives each variable that is spelled out.
    values: Vec<(String, String)>,
    /// What it gives each variable that may be a mode or an owner, None where that is not known, and how many
    /// more lines are read for them.
    rights: Vec<(String, Option<Vec<String>>)>,
    more: usize,
    keys: Vec<KeyText>,
    /// The lines read so far, for the checks around one.
    seen: Vec<String>,
    /// How many more lines with a part made at run time are judged ([`known_refusal`]).
    left: Cell<usize>,
}

impl Script<'_> {
    /// The finding in `lines`, the next ones of the script.
    fn judge(&mut self, mut lines: VecDeque<(usize, String)>) -> Option<String> {
        let (dir, typed) = (self.dir, self.typed);
        while let Some((at, line)) = lines.pop_front() {
            let line = self
                .paths
                .iter()
                .fold(line, |line, (name, path)| with_value(&line, name, path));
            // A loop is judged as typed, all of it.
            if let Some(all) = loop_text(&line, lines.iter().map(|(_, line)| line.as_str())) {
                if let Some(reason) = known_refusal(&all, dir, self.moved, &self.left) {
                    return Some(format!(
                        "line {at} runs `{}`, which is refused typed in Bash ({reason})",
                        shown(&on_one_line(&all))
                    ));
                }
            }
            // A loop over keypair files gives its variable each: what it runs is judged by the pattern.
            if let Some((set, rest)) = loop_over(&line) {
                if !rest.is_empty() {
                    lines.push_front((at, rest));
                }
                if let Some(set) = set {
                    lines.push_front((at, set));
                }
                continue;
            }
            let line = set_by_default(&line).unwrap_or_else(|| with_defaults(&line, dir));
            let line = match &self.here {
                Some(folder) => with_folder(&line, folder),
                None => line,
            };
            let line = told_aside(&line, dir);
            let line = self.folders.iter().fold(line, |line, (name, folder)| {
                let filled = with_value(&line, name, folder);
                let names =
                    filled != line && filled.split_whitespace().any(|word| is_key_file(word, dir));
                if names {
                    filled
                } else {
                    line
                }
            });
            // The line with each value that the script gives a mode or an owner in it, the others after it.
            let line = match has_word(&line, &["chmod", "chown"]) {
                true => self.rights.iter().fold(line, |line, (name, given)| {
                    let given = given.iter().flatten();
                    let mut given = given.map(|value| with_value(&line, name, value));
                    let Some(first) = given.next().filter(|filled| *filled != line) else {
                        return line;
                    };
                    for other in given.take(self.more) {
                        lines.push_front((at, other));
                        self.more -= 1;
                    }
                    first
                }),
                false => line,
            };
            for (name, value) in set_on(&line) {
                self.values.retain(|(known, _)| *known != name);
                let word = value.as_ref().filter(|value| {
                    !value.is_empty() && spelled_out(value) && !value.contains(char::is_whitespace)
                });
                self.values.extend(word.map(|word| {
                    let home = word.strip_prefix('~');
                    let home = home.filter(|rest| rest.is_empty() || rest.starts_with('/'));
                    (
                        name.clone(),
                        home.map_or(word.clone(), |rest| format!("$HOME{rest}")),
                    )
                }));
                let part = |c: char| c.is_ascii_alphanumeric() || "_-+=,:.".contains(c);
                let value = value.filter(|value| !value.is_empty() && value.chars().all(part));
                let index = self.rights.iter().position(|(known, _)| *known == name);
                let index = index.unwrap_or_else(|| {
                    self.rights.push((name, Some(Vec::new())));
                    self.rights.len() - 1
                });
                let given = &mut self.rights[index].1;
                *given = given.take().zip(value).and_then(|(mut given, value)| {
                    if !given.contains(&value) {
                        given.push(value);
                    }
                    (given.len() <= MOST_RIGHTS).then_some(given)
                });
            }
            // `T='see ~/x/id.json'; set -- $T`: each word of it is `$1`, `$2` and so on.
            if let Some(words) = line.trim().strip_prefix("set -- ") {
                let given = self
                    .texts
                    .iter()
                    .fold(words.to_string(), |words, (name, text)| {
                        with_value(&words, name, text)
                    });
                self.paths
                    .retain(|(name, _)| name.parse::<usize>().is_err());
                let words = given.split_whitespace().take(9).enumerate();
                let words = words.map(|(i, word)| (i + 1, word.trim_matches(['"', '\''])));
                let keys = words.filter(|(_, word)| spelled_out(word) && is_key_file(word, dir));
                self.paths
                    .extend(keys.map(|(i, word)| match word.strip_prefix("~/") {
                        Some(rest) => (i.to_string(), format!("$HOME/{rest}")),
                        None => (i.to_string(), word.to_string()),
                    }));
            }
            let set = assignment_alone(&line);
            if let Some((name, value)) = &set {
                self.texts.retain(|(known, _)| known != name);
                if value.contains(char::is_whitespace) && spelled_out(value) {
                    let text = value.trim_matches(['"', '\'']).to_string();
                    self.texts.push((name.clone(), text));
                }
                self.paths.retain(|(known, _)| known != name);
                self.folders.retain(|(known, _)| known != name);
                self.keys.retain(|key| key.name != *name);
                let spelled = spelled_out(value) && !value.contains(char::is_whitespace);
                let bare = value.trim_matches(['"', '\'']);
                if spelled && !bare.contains(['"', '\'']) {
                    // A `~` that starts the value is the home; in quotes, where it is used, it is not.
                    let path = match value.strip_prefix("~/") {
                        Some(rest) => format!("$HOME/{rest}"),
                        None => bare.to_string(),
                    };
                    if is_key_file(bare, dir) {
                        self.paths.push((name.clone(), path));
                        continue;
                    }
                    if path.starts_with(['/', '$']) {
                        self.folders.push((name.clone(), path));
                    }
                }
                // `DIR=$(dirname "$WALLET")`
                let printed = bare
                    .strip_prefix("$(dirname ")
                    .and_then(|v| v.strip_suffix(')'));
                let printed = printed.map(|path| path.trim().trim_matches(['"', '\'']));
                let folder = printed.filter(|path| spelled_out(path) && is_key_file(path, dir));
                if let Some((folder, _)) = folder.and_then(|path| path.rsplit_once('/')) {
                    self.folders.push((name.clone(), folder.to_string()));
                }
            }
            let key = self.keys.iter().find(|key| key.goes_out(&line));
            if let Some(key) = key {
                return Some(format!(
                    "line {at} runs `{}` with what line {} reads of a keypair file, `{}`, which is \
                     refused typed in Bash ({})",
                    shown(&line),
                    key.at,
                    shown(&key.line),
                    key.reason
                ));
            }
            if let Some(what) = overwrites::hands_on_the_folder(&line) {
                return Some(format!("line {at} runs `{}`: {what}", shown(&line)));
            }
            let over = overwrites::redirected_over(&line, dir).filter(|_| !self.moved);
            let over = over.filter(|key| {
                let before = self.seen.iter().map(String::as_str);
                !overwrites::shell_where_missing(&line, before, key)
            });
            // Also where the code has variables of its own (`perl -e 'open(my $f, …)'`).
            let over = over.or_else(|| match self.moved {
                true => None,
                false => code_over_a_key(&line, dir, typed),
            });
            if let Some(key) = over {
                return Some(format!("line {at} {}", writes_over(&key)));
            }
            self.seen.push(line.clone());
            let judged = spelled_out(&line) && !(self.moved && has_relative(&line));
            let held = |value: &String| {
                let inner = value.trim_matches('"');
                let inner = inner.strip_prefix("$(").and_then(|v| v.strip_suffix(')'))?;
                (spelled_out(inner) && !(self.moved && has_relative(inner)))
                    .then(|| inner.to_string())
            };
            if let Some((name, value)) = &set {
                let read =
                    held(value).and_then(|inner| refused_typed(&as_read(&inner), dir, typed));
                if let Some((_, reason)) = read {
                    self.keys.push(KeyText {
                        name: name.clone(),
                        at,
                        line: line.clone(),
                        reason,
                    });
                }
            }
            let read = match judged || set.is_some() {
                true => None,
                false => reads_a_keypair(&line, dir, typed),
            };
            if let Some(reason) = read {
                return Some(format!(
                    "line {at} runs `{}`, which is refused typed in Bash ({reason})",
                    shown(&line)
                ));
            }
            // The guards follow a `cd` of the line itself.
            let before = self.moved;
            if moves_on(&line) {
                self.moved = true;
                self.here = folder_entered(&line);
            }
            if !judged {
                let filled = with_paths(&line, &self.values);
                let spelled = spelled_out(&filled) && !(before && has_relative(&filled));
                let refused =
                    known_refusal(&line, dir, before, &self.left).or_else(|| match spelled {
                        _ if filled == line || !may_ruin(&filled) => None,
                        true => Some(refused_typed(&filled, dir, typed)?.1),
                        false => known_refusal(&filled, dir, before, &self.left),
                    });
                if let Some(reason) = refused {
                    return Some(format!(
                        "line {at} runs `{}`, which is refused typed in Bash ({reason})",
                        shown(&line)
                    ));
                }
                continue;
            }
            // Code typed in double quotes has the home put in by the shell.
            let code = line.contains("$HOME/") && (line.contains(" -c ") || line.contains(" -e "));
            let code = code.then(|| line.replace("$HOME/", "~/"));
            let refused = refused_typed(&line, dir, typed);
            let refused = refused.or_else(|| refused_typed(&code?, dir, typed));
            if let Some((refused, reason)) = refused {
                return Some(format!(
                    "line {at} runs `{}`, which is refused typed in Bash ({reason})",
                    shown(&refused)
                ));
            }
        }
        None
    }
}

/// Why a shell `line` the script makes a part of at run time is refused typed for a keypair it names
/// spelled out: one it reads in a command of its own whose output it shows, writes or sends (`echo
/// "KEY=$(cat ~/x/id.json)" >> f`, [`KeyText::goes_out`]), or in a command that has the part
/// (`cp ~/x/id.json "$OUT"`, `while read -r l; do echo "$l"; done < ~/x/id.json`). What a program gets of
/// it in its environment is not followed (`KEY=$(cat ~/x/id.json) node send.js`).
fn reads_a_keypair(line: &str, dir: &Path, typed: &Policy) -> Option<String> {
    // What stands for the text of the key, as a variable no script has.
    const KEY: &str = "SAS_KEY_TEXT";
    // A bare name may be one to leave out: `rsync --exclude id.json "$A" "$B"`, and a pattern from any
    // folder is a rule or a filter (`Read(**/*-keypair.json)`).
    let spelled = |word: &str| {
        spelled_out(word) && word.contains('/') && !word.starts_with('*') && is_key_file(word, dir)
    };
    let ends = |c: char| c.is_whitespace() || KEY_ENDS.contains(c);
    if !line.split(ends).any(spelled) {
        return None;
    }
    for inner in creddump::cut_substitutions(line, true).1 {
        let read = refused_typed(&as_read(&inner), dir, typed);
        let Some((_, reason)) = read.filter(|_| spelled_out(&inner)) else {
            continue;
        };
        let given = line.replace(&format!("$({inner})"), &format!("${KEY}"));
        let given = given.replace(&format!("`{inner}`"), &format!("${KEY}"));
        let key = KeyText {
            name: KEY.to_string(),
            at: 0,
            line: inner,
            reason,
        };
        if key.goes_out(&given) {
            return Some(key.reason);
        }
    }
    let plain = without_values(line, "x", &[]);
    let read = secret_refusal(&plain, dir, typed);
    // The end of a loop alone (`done < ~/x/id.json`) hands what it reads to the loop.
    read.or_else(|| {
        let end = plain.trim_start().strip_prefix("done")?;
        secret_refusal(&as_read(end), dir, typed)
    })
}

/// Shell `code` that is only an input (`< file`: `$(<file)`, or what follows the `done` of a loop) as the
/// `cat` that reads it.
fn as_read(code: &str) -> Cow<'_, str> {
    let file = code.trim_start().strip_prefix('<');
    match file.is_some_and(|file| !file.starts_with(['<', '('])) {
        true => Cow::Owned(format!("cat {}", code.trim_start())),
        false => Cow::Borrowed(code),
    }
}

/// Most lines with a part made at run time that are judged for one text of code ([`known_refusal`]).
const MOST_KNOWN_PARTS: usize = 128;

/// Why the part of a shell `line` that is spelled out is refused typed for a folder it deletes, moves away
/// or locks, or for safe-ai-skill's own files, where the script makes another part of the line at run time
/// (`rm -rf ~/Documents "$OUT"`, `[ -n "$1" ] && rm -rf ~/Documents`): each such part counts as a name of
/// its own, or as the options of an `rm` or `chmod` it stands right after. A mode or an owner made at run
/// time names no lock ([`with_rights`]). The variable of a loop in `line` is the loop's. Not one that enters
/// a folder made at run time or sets the home itself, nor one with a relative path in a script that has
/// `moved`. At most `left` more lines are judged.
fn known_refusal(line: &str, dir: &Path, moved: bool, left: &Cell<usize>) -> Option<String> {
    use crate::gates::{locks, tamper, wipe};
    if spelled_out(line) || line.contains("HOME=") || !may_ruin(line) || left.get() == 0 {
        return None;
    }
    let looped: Vec<&str> = line
        .match_indices("for ")
        .filter(|(at, _)| line[..*at].is_empty() || line[..*at].ends_with([' ', ';', '\n', '(']))
        .filter_map(|(at, word)| line[at + word.len()..].split_whitespace().next())
        .collect();
    // A list the line spells out: `a=(dist ~/x); rm -rf "${a[@]}"`.
    let lists = line.match_indices("=(").map(|(at, _)| {
        let part = |c: char| c.is_ascii_alphanumeric() || c == '_';
        &line[line[..at].trim_end_matches(part).len()..at]
    });
    let looped: Vec<&str> = looped.into_iter().chain(lists).collect();
    let with = |value: &str| {
        let mut line = line.to_string();
        for inner in creddump::cut_substitutions(&line, true).1 {
            line = line.replace(&format!("$({inner})"), value);
            line = line.replace(&format!("`{inner}`"), value);
        }
        let rest = creddump::cut_substitutions(&line, true).1;
        rest.is_empty()
            .then(|| without_values(&line, value, &looped))
    };
    if moved && has_relative(&with("/x")?) {
        return None;
    }
    // A folder it enters that is made at run time.
    const UNKNOWN: &str = "SAS_UNKNOWN";
    let entered = with(UNKNOWN)?;
    let enters = |word: &str| {
        entered.match_indices(word).any(|(at, _)| {
            let whole =
                !entered[..at].ends_with(|c: char| c.is_alphanumeric() || "_-./".contains(c));
            let end = entered[at..].find(['&', ';', '|', ')', '\n']);
            let target = &entered[at..end.map_or(entered.len(), |end| at + end)];
            whole && (target.contains(UNKNOWN) || target.contains('$') && !target.contains("$HOME"))
        })
    };
    if enters("cd ") || enters("pushd ") || has_word(line, &["popd"]) {
        return None;
    }
    let taken = |line: String| {
        left.set(left.get().saturating_sub(1));
        wipe::home_refusal(&line, dir).or_else(|| match tamper::own_files_bash(&line, dir) {
            Decision::Deny { reason } => Some(reason),
            _ => None,
        })
    };
    let locked = |line: String| match locks::decide_bash(&line, dir, Tier::Relaxed) {
        Some(Verdict::Deny(reason)) => Some(reason),
        _ => None,
    };
    let options = ["rm $", "rm \"$"].iter().any(|rm| line.contains(rm));
    // `chmod $FLAGS 000 ~/app`: with a mode after it, it is none.
    let flags = line.split("chmod $").skip(1).any(|given| {
        let mode = given.split_whitespace().nth(1);
        let part = |c: char| c.is_ascii_digit() || "ugoarwxXst+-=,".contains(c);
        mode.is_some_and(|mode| mode.chars().all(part))
    });
    taken(with("x")?)
        .or_else(|| locked(with_rights(&entered, UNKNOWN)))
        .or_else(|| locked(with("-R").filter(|_| flags)?))
        .or_else(|| taken(with("-rf").filter(|_| options)?))
}

/// Shell `line` with a word in place of each `part` that a script makes at run time, for the lock guard: a
/// mode that locks nothing after `chmod` or `install`, and no owner after `chown`, since a mode or an owner
/// nobody can know is no lock (rule 400), and mostly the user's own (`chown -R "$(whoami)" ~/app`,
/// `"$(id -u):$(id -g)"`); elsewhere a name.
fn with_rights(line: &str, part: &str) -> String {
    const STANDS: &[(&str, &str)] = &[("chmod", "755"), ("install", "755"), ("chown", ":x")];
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some((before, after)) = rest.split_once(part) {
        out.push_str(before);
        let last = STANDS
            .iter()
            .filter_map(|(program, stands)| Some((out.rfind(program)?, *stands)));
        let stands = last.max().map_or("x", |(_, stands)| stands);
        out.push_str(stands);
        rest = after;
    }
    out.push_str(rest);
    out
}

/// A loop's `text` over lines as one line, for a reason.
fn on_one_line(text: &str) -> String {
    let line = text.lines().map(str::trim).collect::<Vec<_>>().join("; ");
    ["do", "then", "else"].iter().fold(line, |line, word| {
        line.replace(&format!(" {word}; "), &format!(" {word} "))
    })
}

/// The text of the loop that shell `line` starts, with the lines `after` it up to its `done`; None for
/// another line, and for a loop past the bounds.
fn loop_text<'a>(line: &str, after: impl Iterator<Item = &'a str>) -> Option<String> {
    const MOST_BYTES: usize = 4096;
    if !line.trim_start().starts_with("for ") {
        return None;
    }
    let opened = |line: &str| {
        let words = || line.split(|c: char| c.is_whitespace() || matches!(c, ';' | '(' | ')'));
        let count = |word: &str| words().filter(|other| *other == word).count();
        (count("do"), count("done"))
    };
    let (mut depth, done) = opened(line);
    // `do` may stand on a line of its own.
    let mut waits = depth == 0;
    depth = depth.saturating_sub(done);
    let mut text = line.to_string();
    let mut after = after;
    while depth > 0 || waits {
        let line = after.next()?;
        let (begun, done) = opened(line);
        waits = waits && begun == 0;
        depth = (depth + begun).saturating_sub(done);
        text.push('\n');
        text.push_str(line);
        if text.len() > MOST_BYTES {
            return None;
        }
    }
    Some(text)
}

/// Shell `line` without its substitutions, and `value` for each variable but the home's and those `kept`:
/// what is left of it is spelled out ([`spelled_out`]).
fn without_values(line: &str, value: &str, kept: &[&str]) -> String {
    let line = creddump::cut_substitutions(line, true).0;
    let mut out = String::with_capacity(line.len());
    let mut rest = line.as_str();
    while let Some(at) = rest.find('$') {
        out.push_str(&rest[..at]);
        let after = &rest[at + 1..];
        let part = |c: char| c.is_ascii_alphanumeric() || c == '_';
        let len = match after.strip_prefix('{') {
            Some(inner) => inner.find('}').map_or(after.len(), |end| end + 2),
            None => after.find(|c| !part(c)).unwrap_or(after.len()).max(1),
        };
        let len = len.min(after.len());
        // `$@`, `$?`: one character; a `$` before anything else is text.
        let name = after.get(..len).unwrap_or_default();
        match name.trim_matches(['{', '}']) {
            name if name == "HOME" || kept.contains(&name.split('[').next().unwrap_or(name)) => {
                out.push_str(&rest[at..at + 1 + len]);
            }
            _ => out.push_str(value),
        }
        rest = after.get(len..).unwrap_or_default();
    }
    out.push_str(rest);
    out
}

/// Where the words of a command stand in shell `text`, as they are written, up to its end: a `;`, `&`, `|`,
/// `)`, `<` or `>` outside quotes and substitutions.
fn words_of(text: &str) -> Vec<Range<usize>> {
    let mut out: Vec<Range<usize>> = Vec::new();
    let (mut start, mut quote, mut depth) = (None::<usize>, None::<char>, 0usize);
    let mut chars = text.char_indices();
    let mut end = text.len();
    while let Some((at, c)) = chars.next() {
        if quote.is_none() && depth == 0 {
            let ends = matches!(c, ';' | '&' | '|' | ')' | '<' | '>');
            if ends || c.is_whitespace() {
                out.extend(start.take().map(|start| start..at));
            }
            if ends {
                end = at;
                break;
            }
            if c.is_whitespace() {
                continue;
            }
        }
        start.get_or_insert(at);
        match (quote, c) {
            (Some('\''), '\'') => quote = None,
            (Some('\''), _) => {}
            (_, '\\') => _ = chars.next(),
            (Some(q), c) if c == q && depth == 0 => quote = None,
            (None, '\'' | '"') if depth == 0 => quote = Some(c),
            (_, '(') => depth += usize::from(depth > 0 || text[..at].ends_with('$')),
            (_, ')') => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    out.extend(start.map(|start| start..end));
    out
}

/// Whether the lines after shell `line` may run in another folder: it has a `cd` that is not in a `$(…)` or a
/// subshell of its own (`D=$(cd "$(dirname "$0")" && pwd)`, `(cd web && npm ci)`).
fn moves_on(line: &str) -> bool {
    let plain = creddump::cut_substitutions(line, true).0;
    let plain = plain.trim();
    let alone = plain.starts_with('(') && functions::closing(plain) == Some(plain.len() - 1);
    !alone && has_word(plain, &["cd", "pushd", "popd"])
}

/// The folder a shell `line` goes to and stays in, where it is spelled out from the root or the home: `cd
/// ~/.config/solana`, `cd ~/x || exit 1`.
fn folder_entered(line: &str) -> Option<String> {
    let given = line.trim().strip_prefix("cd ")?;
    let words = words_of(given);
    let folder = given.get(words.first()?.clone())?.trim_matches(['"', '\'']);
    let after = given.get(words.last()?.end..)?.trim_start();
    let stays = words.len() == 1 && (after.is_empty() || after.starts_with([';', '|']));
    let folder = match folder.strip_prefix("~/") {
        Some(rest) => format!("$HOME/{rest}"),
        None => folder.to_string(),
    };
    let spelled = spelled_out(&folder) && folder.starts_with(['/', '$']);
    (stays && spelled).then(|| folder.trim_end_matches('/').to_string())
}

/// Shell `line` with each keypair file it names from the `folder` it runs in spelled from the root: `cat
/// id.json` in `$HOME/.config/solana`.
fn with_folder(line: &str, folder: &str) -> String {
    let mut out = String::with_capacity(line.len());
    for (i, word) in line.split(' ').enumerate() {
        if i > 0 {
            out.push(' ');
        }
        let bare = word.trim_matches(['"', '\'', ';', ')']);
        let relative = !bare.starts_with(['/', '~', '$', '-', '.', '`', '(']);
        match relative && spelled_out(bare) && names_keypair_file(bare) && !bare.contains('*') {
            true => out.push_str(&word.replacen(bare, &format!("{folder}/{bare}"), 1)),
            false => out.push_str(word),
        }
    }
    out
}

/// Commands that say what a file is and show none of its text.
const MEASURES: &[&str] = &[
    "b2sum",
    "cksum",
    "md5",
    "md5sum",
    "sha1sum",
    "sha256sum",
    "sha512sum",
    "shasum",
];
/// Commands of git that take a file out of what it keeps, or say what it knows of it.
const GIT_LEAVES: &[&str] = &["check-ignore", "ls-files", "reset", "restore", "status"];

/// Shell `line` without the keypairs' paths it gives a command only to tell them, or to say what the file
/// is: `jq --arg w "$WALLET" '.wallet = $w' c.json`, `shasum "$WALLET"`, `git reset -q x-keypair.json`.
fn told_aside(line: &str, dir: &Path) -> String {
    let mut out = line.to_string();
    let programs = ["jq", "git"].iter().chain(MEASURES);
    for program in programs {
        let mut from = 0;
        while let Some(found) = out[from..].find(program) {
            let at = from + found;
            from = at + program.len();
            if !starts_a_command(&out, at) || !out[from..].starts_with(char::is_whitespace) {
                continue;
            }
            let given = out[from..].to_string();
            let words = words_of(&given);
            let word = |i: usize| words.get(i).map(|range| &given[range.clone()]);
            let told: Vec<usize> = match *program {
                "jq" => (0..words.len())
                    .filter(|i| matches!(word(*i), Some("--arg" | "--argjson")))
                    .map(|i| i + 2)
                    .collect(),
                "git" if !word(0).is_some_and(|verb| GIT_LEAVES.contains(&verb)) => continue,
                _ => (0..words.len()).collect(),
            };
            for i in told.into_iter().rev() {
                let Some(range) = words
                    .get(i)
                    .filter(|_| word(i).is_some_and(|word| is_key_file(word, dir)))
                else {
                    continue;
                };
                out.replace_range(from + range.start..from + range.end, "x");
            }
        }
    }
    out
}

/// Whether a command may start at `at` of a shell `line`.
fn starts_a_command(line: &str, at: usize) -> bool {
    let before = line[..at].trim_end();
    let word = before
        .rsplit(char::is_whitespace)
        .next()
        .unwrap_or_default();
    let starts = before.is_empty()
        || before.ends_with([';', '&', '|', '(', '{', '!', '`'])
        || ["then", "do", "else", "if", "while", "until", "time"].contains(&word);
    starts && (before.len() < at || !before.ends_with('{'))
}

/// The variable that a shell `line` sets to its default and does nothing else, as setting it alone
/// ([`assignment_alone`]): `W=$HOME/x/id.json` of `: "${W:=$HOME/x/id.json}"`.
fn set_by_default(line: &str) -> Option<String> {
    let word = line.trim().strip_prefix(':')?;
    let word = word.trim().trim_end_matches(';').trim_matches('"');
    let (name, rest) = word
        .strip_prefix("${")?
        .strip_suffix('}')?
        .split_once('=')?;
    let name = name.strip_suffix(':').unwrap_or(name);
    is_name(name).then(|| format!("{name}={rest}"))
}

/// Shell `line` with the default of a variable in its place where that is a keypair's path spelled out:
/// `W="${W:-$HOME/.config/solana/id.json}"`, `cat "${1:-~/x/id.json}"`.
fn with_defaults(line: &str, dir: &Path) -> String {
    let mut out = line.to_string();
    for (at, _) in line.match_indices("${") {
        let inner = &line[at + 2..];
        let name = inner.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'));
        let Some(rest) = name.map(|len| &inner[len..]) else {
            continue;
        };
        let given = [":-", ":=", "-", "="]
            .iter()
            .find_map(|op| rest.strip_prefix(op));
        // `${HOME}` in it closes a brace of its own.
        let end = given.and_then(|given| {
            let mut depth = 1usize;
            let close = given.char_indices().find(|(_, c)| {
                match c {
                    '{' => depth += 1,
                    '}' => depth -= 1,
                    _ => {}
                }
                depth == 0
            });
            close.map(|(end, _)| &given[..end])
        });
        let Some(default) = end.filter(|d| is_key_file(d, dir) && spelled_out(d)) else {
            continue;
        };
        let used = &rest[..rest.len() - given.map_or(0, str::len) + default.len() + 1];
        let all = &line[at..at + 2 + (inner.len() - rest.len()) + used.len()];
        let path = match default.strip_prefix("~/") {
            Some(rest) => format!("$HOME/{rest}"),
            None => default.trim_matches(['"', '\'']).to_string(),
        };
        out = out.replace(all, &path);
    }
    out
}

/// What a shell script's variable was given of a keypair file: `K=$(cat ~/.config/solana/id.json)`.
#[derive(Clone)]
struct KeyText {
    name: String,
    /// The line that reads it, by its place from 1, and as it is written.
    at: usize,
    line: String,
    /// Why that read is refused typed.
    reason: String,
}

impl KeyText {
    /// Whether shell `line` shows, writes or sends what the variable holds: a command that prints
    /// what it is given (`echo "$K"`), one that reaches the network (`curl -d "$K" …`), or a
    /// here-string. Its length (`${#K}`) and a test of it (`[ -z "$K" ]`) show nothing.
    fn goes_out(&self, line: &str) -> bool {
        let braced = format!("${{{}", self.name);
        let holds = |text: &str| text.contains(&braced) || with_value(text, &self.name, "") != text;
        if !holds(line) {
            return false;
        }
        const PRINTS: &[&str] = &["echo", "logger", "print", "printf", "say", "tee", "wall"];
        let parsed = shell::parse(line);
        let given = |cmd: &SimpleCommand| {
            let words: Vec<&str> = cmd.words.iter().map(|word| word.text.as_str()).collect();
            let holds = words.iter().skip(1).any(|word| holds(word));
            let prints = PRINTS.contains(&cmd.program().as_str());
            holds && (prints || envread::is_network_sink(&words, true))
        };
        line.contains("<<<") || names_a_network_program(line) || parsed.commands.iter().any(given)
    }
}

/// A shell `line` that starts a loop over files, `for f in ~/.config/solana/*.json; do cat "$f";
/// done`, as the setting of its variable to the first word that may be a keypair file, if one may
/// be, and what the loop runs on the same line. None for another line.
fn loop_over(line: &str) -> Option<(Option<String>, String)> {
    let (name, rest) = line.trim().strip_prefix("for ")?.split_once(" in ")?;
    let name = name.trim();
    // `do` may stand on a line of its own.
    let (words, body) = rest.split_once(';').unwrap_or((rest, "do"));
    let body = body.trim_start().strip_prefix("do")?;
    let ends = body.is_empty() || body.starts_with(char::is_whitespace);
    if !is_name(name) || !ends {
        return None;
    }
    let body = body.trim();
    let body = body.strip_suffix("done").map_or(body, str::trim_end);
    let keypair = words
        .split_whitespace()
        .find(|word| names_keypair_file(word));
    let set = keypair.map(|word| format!("{name}={word}"));
    Some((set, body.trim_end_matches(';').trim_end().to_string()))
}

/// Most values of a variable that are each judged as a mode or an owner; with more it is not known.
const MOST_RIGHTS: usize = 4;

/// The variables a shell `line` sets for what comes after, wherever on it they stand (`[ "$X" ] &&
/// MODE=000`), each with its value as it is written, without its quotes. Not one that is set for a command
/// alone (`MODE=000 make`). What `read` gives one is not known.
fn set_on(line: &str) -> Vec<(String, Option<String>)> {
    const SETTERS: &[&str] = &["declare", "export", "local", "readonly", "typeset"];
    let mut found = Vec::new();
    let mut quote = None::<char>;
    // The words outside quotes, with where each starts.
    let mut starts = vec![0];
    for (at, c) in line.char_indices() {
        match quote {
            Some(q) => quote = (c != q).then_some(q),
            None if matches!(c, '"' | '\'') => quote = Some(c),
            None if c.is_whitespace() || ";&|(){}".contains(c) => starts.push(at + c.len_utf8()),
            None => {}
        }
    }
    let end = |start: usize| {
        starts
            .iter()
            .find(|next| **next > start)
            .map_or(line.len(), |next| next - 1)
    };
    let sets = |word: &str| word.split_once('=').is_some_and(|(name, _)| is_name(name));
    let (mut setter, mut reads) = (false, false);
    for (index, &start) in starts.iter().enumerate() {
        let word = &line[start..end(start).max(start)];
        let first = line[..start].trim_end();
        if first.is_empty() || first.ends_with([';', '&', '|', '(', '{']) {
            (setter, reads) = (SETTERS.contains(&word), word == "read");
        }
        let Some((name, value)) = word.split_once('=').filter(|_| sets(word)) else {
            if reads && is_name(word) {
                found.push((word.to_string(), None));
            }
            continue;
        };
        let after = starts[index + 1..].iter();
        let mut after = after.map(|next| (*next, &line[*next..end(*next).max(*next)]));
        let next = after.find(|(_, word)| !word.is_empty() && !sets(word));
        let between = &line[end(start)..next.map_or(line.len(), |(next, _)| next)];
        if !setter && next.is_some() && !between.contains([';', '&', '|', ')', '}']) {
            continue;
        }
        let value = value.trim_matches(['"', '\'']);
        found.push((name.to_string(), Some(value.to_string())));
    }
    found
}

/// Shell `line` with the value of each variable of `known`, and of each that the line itself sets once to a word
/// that is spelled out: `local d="$HOME/x"; rm -rf "$d"`.
fn with_paths(line: &str, known: &[(String, String)]) -> String {
    let set = set_on(line);
    let own = set.iter().filter_map(|(name, value)| {
        let once = set.iter().filter(|(other, _)| other == name).count() == 1;
        let value = value.as_ref().filter(|value| once && spelled_out(value))?;
        let path = match value.strip_prefix('~') {
            Some(rest) if rest.is_empty() || rest.starts_with('/') => format!("$HOME{rest}"),
            _ => value.clone(),
        };
        let word =
            !path.is_empty() && !path.contains(|c: char| c.is_whitespace() || "()".contains(c));
        word.then(|| (name.clone(), path))
    });
    let own: Vec<(String, String)> = own.collect();
    let before = known
        .iter()
        .filter(|(name, _)| !set.iter().any(|(own, _)| own == name));
    before
        .chain(&own)
        .fold(line.to_string(), |line, (name, path)| {
            with_value(&line, name, path)
        })
}

/// The variable a shell `line` sets and does nothing else (`WALLET=~/x`, `local wallet="$HOME/x"`,
/// `export K=$(cat x)`), with its value as it is written.
fn assignment_alone(line: &str) -> Option<(String, String)> {
    const SETTERS: &[&str] = &["declare", "export", "local", "readonly", "typeset"];
    let mut rest = line.trim().trim_end_matches(';').trim_end();
    while let Some((word, after)) = rest.split_once(char::is_whitespace) {
        if !(SETTERS.contains(&word) || (word.starts_with('-') && word.len() > 1)) {
            break;
        }
        rest = after.trim_start();
    }
    let (name, value) = rest.split_once('=')?;
    if !is_name(name) {
        return None;
    }
    // One word: nothing of the line but the value and what it runs.
    let parsed = shell::parse(&format!("x {value}"));
    let own = parsed.commands.iter().filter(|cmd| cmd.program() == "x");
    let words: Vec<usize> = own.map(|cmd| cmd.words.len()).collect();
    let inside = value.contains("$(") || value.contains('`');
    let alone = words == [2] && (inside || parsed.commands.len() == 1);
    let ends = !inside || value.trim_matches('"').ends_with(')');
    (alone && ends && parsed.output_files.is_empty()).then(|| (name.to_string(), value.to_string()))
}

/// Shell `line` with `$name` and `${name}` replaced by `value` outside single quotes, and `${name%/*}` by its
/// folder.
fn with_value(line: &str, name: &str, value: &str) -> String {
    let folder = value.rsplit_once('/').map(|(folder, _)| folder);
    let filled = folder.map(|folder| line.replace(&format!("${{{name}%/*}}"), folder));
    let line = filled.as_deref().unwrap_or(line);
    // `${name/#\~/$HOME}`: the `~` a text spells, as the home.
    let homes = ["/#\\~", "/#~", "/#\"~\"", "/#'~'", "/\\~"];
    let homes = homes.map(|old| format!("${{{name}{old}/$HOME}}"));
    let filled = homes.iter().find(|spelled| line.contains(spelled.as_str()));
    let filled = filled.map(|spelled| line.replace(spelled.as_str(), value));
    let line = filled.as_deref().unwrap_or(line);
    let braced = format!("${{{name}}}");
    let plain = format!("${name}");
    // A pattern stands for the files it matches, which quotes around it would keep it from.
    let unquoted = value.contains(['*', '?']).then(|| {
        [&braced, &plain]
            .into_iter()
            .fold(line.to_string(), |line, used| {
                line.replace(&format!("\"{used}\""), used)
            })
    });
    let line = unquoted.as_deref().unwrap_or(line);
    let part = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let (mut out, mut single, mut double) = (String::with_capacity(line.len()), false, false);
    let mut rest = line;
    while let Some(c) = rest.chars().next() {
        match c {
            '\'' if !double => single = !single,
            '"' if !single => double = !double,
            '\\' if !single => {
                let len = rest.chars().take(2).map(char::len_utf8).sum();
                out.push_str(&rest[..len]);
                rest = &rest[len..];
                continue;
            }
            '$' if !single => {
                let used = rest.strip_prefix(&braced).or_else(|| {
                    let after = rest.strip_prefix(&plain)?;
                    (!after.starts_with(part)).then_some(after)
                });
                if let Some(after) = used {
                    out.push_str(value);
                    rest = after;
                    continue;
                }
            }
            _ => {}
        }
        out.push(c);
        rest = &rest[c.len_utf8()..];
    }
    out
}

/// Whether shell `line` takes no value at run time but the home folder's: no variable but `HOME`,
/// no substitution and no backquote.
fn spelled_out(line: &str) -> bool {
    let home = |rest: &str| {
        rest.starts_with("{HOME}")
            || rest.strip_prefix("HOME").is_some_and(|after| {
                !after.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
            })
    };
    !line.contains('`') && line.match_indices('$').all(|(at, _)| home(&line[at + 1..]))
}

/// Whether shell `line` names a path relative to the folder it runs in: a word after a program that
/// is no option and does not start at the root or the home folder, or such a file it writes to.
fn has_relative(line: &str) -> bool {
    let placed = |text: &str| {
        let text = text.trim_start_matches(['"', '\'']);
        text.starts_with(['/', '~']) || text.starts_with("$HOME") || text.starts_with("${HOME}")
    };
    let parsed = shell::parse(line);
    let words = parsed.commands.iter().any(|cmd| {
        cmd.words
            .iter()
            .skip(1)
            .any(|word| !word.text.starts_with('-') && !placed(&word.text))
    });
    words || parsed.output_files.iter().any(|file| !placed(file))
}

/// `line` as a finding shows it: at most 200 characters.
fn shown(line: &str) -> String {
    match line.char_indices().nth(200) {
        Some((at, _)) => format!("{}…", &line[..at]),
        None => line.to_string(),
    }
}

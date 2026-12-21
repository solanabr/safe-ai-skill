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
//!   `. x.sh`), run as a program (`./x.sh`, a `#!` shell file), or run by another one, is read from
//!   Medium, headless or not ([`reads`]), for findings only ([`shell_finding`]): a send of a key
//!   file or secret, and a mainnet on-chain action. A finding asks at Medium and is denied at High
//!   and in a headless run; nothing else in the script has an opinion (#94). The scripts and
//!   `Anchor.toml` commands it runs are read too.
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
//! Only a file that may be new work is read: inside the session's project or a temporary folder,
//! not under `node_modules`, a regular UTF-8 file of at most [`MAX_FILE_BYTES`] whose content is not
//! the one `HEAD` holds at its path ([`Heads`]). A committed file is the user's own and keeps the
//! verdict it had. Reading is bounded in files, bytes and time; past a bound the files left are not
//! judged, so an ordinary test run is never stopped for its size. Git is never run: `HEAD`'s tree
//! is read from the object store ([`gitobj`]).

mod checks;
mod discovery;
mod key_use;
mod modules;
mod program_imports;
mod programs;
mod reader;
mod signers;
mod source;
mod wallet;

use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use super::AnchorCommand;
use crate::context;
use crate::context::shell::{base_name, SimpleCommand, Word};
use crate::context::{shell, Network};
use crate::gate::{Scope, Verdict};
use crate::gates::envread::calls;
use crate::gates::{creddump, envread, exfil, fetchexec, secrets};
use crate::io::Decision;
use crate::policy::tier::Tier;
use crate::policy::Policy;
#[cfg(doc)]
use crate::verify::gitobj;
use checks::only_checked;
use discovery::{
    kind_of, language_of, may_run_a_script, named, ran_script, test_targets, zx_script, Kind,
    Language, STARTERS,
};
#[cfg(doc)]
use key_use::held_keypair;
use modules::{local_modules, module_calls, Module};
use program_imports::{imports, statements, zx_shebang};
#[cfg(doc)]
use programs::SCRIPT;
use programs::{
    changes_files, may_send, placed_in, program_starts, started_lines, starts_elsewhere,
    typed_file, Rebuilt,
};
use reader::{File, Reader};
#[cfg(doc)]
use reader::{Heads, MAX_FILE_BYTES};
use signers::{names_made_at_run_time, Signers};
use source::{has_word, is_name, read_code, read_starts, text_spans};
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

/// Whether a script of `kind` is read under `policy`: Python and Node ones always; shell scripts
/// from Medium, headless or not ([`FULL_SHELL_PARITY`] reads them at every tier).
fn reads(kind: Kind, policy: &Policy) -> bool {
    kind != Kind::Shell || FULL_SHELL_PARITY || policy.tier() >= Tier::Medium
}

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
        .map(|text| (text.to_string(), cwd.to_path_buf(), None, 0));
    let anchored = anchor.iter().map(|run| {
        (
            run.text.clone(),
            run.dir.clone(),
            Some(Rc::new(run.clone())),
            0,
        )
    });
    // Each text, the folder it runs in, the `Anchor.toml` command it is part of, and how many
    // shell scripts read before lead to it.
    let mut texts: Vec<(String, PathBuf, Option<Rc<AnchorCommand>>, usize)> =
        typed.chain(anchored).collect();
    if texts.is_empty() {
        return (None, Vec::new());
    }
    // Values of variables are read from the project's env files, as for a line.
    let _project = crate::gates::envread::Project::enter(cwd);
    let mut reader = Reader::new(cwd);
    // The programs that Python or Node code typed on the line, or in shell code it hands a shell,
    // starts: each that runs a Solana-family program or a script file, by its line typed.
    let mut found: Vec<Option<Verdict>> = std::iter::once(line)
        .chain(scripts.iter().map(String::as_str))
        .flat_map(|text| {
            let parsed = shell::parse(text);
            creddump::typed_pieces(&parsed)
                .into_iter()
                .map(|(python, code)| typed_starts_judged(code, python, cwd, policy))
                .collect::<Vec<_>>()
        })
        .collect();
    let mut shells = Vec::new();
    // A file is judged once for each way it runs, whatever line runs it first.
    let mut judged: HashSet<(PathBuf, Option<Kind>)> = HashSet::new();
    while let Some((text, dir, held, depth)) = texts.pop() {
        let dir = dir.as_path();
        let run = held.as_deref();
        let parsed = shell::parse(&text);
        for cmd in &parsed.commands {
            let script = ran_script(cmd);
            let given = run.and(test_targets(cmd));
            if script.is_none() && given.is_none() {
                continue;
            }
            let Some(dirs) = super::directories(cmd, &parsed, dir) else {
                continue;
            };
            for dir in &dirs.current {
                if let Some((what, word, kind)) = &script {
                    if kind.is_some_and(|kind| !reads(kind, policy)) {
                        continue;
                    }
                    let file = named(word, dir).and_then(|path| reader.read(&path));
                    let kind = file
                        .as_ref()
                        .and_then(|f| kind.or_else(|| kind_of(&word.text, f)))
                        .filter(|kind| reads(*kind, policy));
                    let file = file
                        .zip(kind)
                        .filter(|(f, k)| judged.insert((f.real.clone(), Some(*k))));
                    let Some((file, kind)) = file else {
                        continue;
                    };
                    if kind != Kind::Shell {
                        let modules = local_modules(&file, kind, &mut reader);
                        found.push(judge_script(&file, &modules, what, kind, run, dir, policy));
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
                    let lines = logical_lines(&file.text);
                    for line in lines.iter().filter(|line| may_run_a_script(line)) {
                        texts.push((line.clone(), dir.to_path_buf(), held.clone(), depth + 1));
                    }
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
                            depth + 1,
                        ));
                    }
                }
                let (Some(run), Some(given)) = (run, &given) else {
                    continue;
                };
                for path in reader.tests(given, dir) {
                    let file = reader.read(&path);
                    let Some(file) = file.filter(|f| judged.insert((f.real.clone(), None))) else {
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

/// The verdict on a script `what` runs: the rules of its code given inline ([`inline_rules`]), the
/// wallet judged across the `modules` of its own it imports, and for Python and Node the mainnet
/// rule.
fn judge_script(
    file: &File,
    modules: &[Module],
    what: &str,
    kind: Kind,
    run: Option<&AnchorCommand>,
    dir: &Path,
    policy: &Policy,
) -> Option<Verdict> {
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
    let file = match what.starts_with("zx ") && !zx_shebang(&file.text) {
        true => &zx,
        false => file,
    };
    let code = inline_rules(file, modules, kind, dir, policy).map(|v| reworded(v, said));
    let mainnet = mainnet_signer(&file.text).and_then(|(endpoint, call)| {
        let reason = said(format!(
            "it signs or sends (`{call}`) on mainnet (`{endpoint}`) and can send real \
                 transactions the firewall cannot inspect — point it at devnet, or approve to \
                 proceed."
        ));
        fetchexec::mainnet_verdict(reason, policy, policy.tier())
    });
    crate::gates::shellcmd::strictest([code, mainnet])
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
/// wallet's guard on every program it or a module starts ([`starts_guarded`]).
fn inline_rules(
    file: &File,
    modules: &[Module],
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
    let guarded =
        parts().find_map(|part| starts_guarded(&read_starts(&part.text, kind), kind, &cli(part)));
    let judged = crate::gates::shellcmd::strictest(
        parts()
            .map(|part| starts_judged(&read_starts(&part.text, kind), kind, &cli(part)))
            .collect::<Vec<_>>(),
    );
    let keys =
        keys_sent(text, &file.real, modules, &inline, dir, kind, policy).map(
            |verdict| match modules {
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
            },
        );
    crate::gates::shellcmd::strictest([exfil, keys, guarded, judged])
        .filter(|v| matches!(v, Verdict::Ask(_) | Verdict::Deny(_)))
}

/// What Python or Node code `text`, given `inline`, gets for the key files it names and can send:
/// the deny for naming a credential path ([`creddump::code_path_deny`]), as the same code given
/// inline gets it. A Solana keypair ([`is_keypair`]) counts only when the code may send
/// ([`may_send`]), and a line that names it sends ([`sent_directly`]) or its key can reach a
/// request or a program use by use ([`key_sent`]): code that loads the wallet to sign and calls a
/// service is ordinary work. Nor does one the code only asks whether it is there
/// ([`only_checked`]). Past the bound of the paths code is searched for, code that names a key file
/// asks, as inline. The keypairs are judged across the `modules` of its own the code imports, read
/// as code before it ([`module_calls`]): the paths they name too, and a path or a keypair handed to
/// a function of theirs.
fn keys_sent(
    text: &str,
    script: &Path,
    modules: &[Module],
    inline: &str,
    dir: &Path,
    kind: Kind,
    policy: &Policy,
) -> Option<Verdict> {
    let mut paths = match creddump::code_paths(&shell::parse(inline), dir) {
        Ok(paths) => paths,
        // More paths than are searched: the line asks, as the same code given inline does, when
        // the text names a key file; past this bound other code is not judged.
        Err(_) => return names_a_key(text).map(too_many_paths),
    };
    // A module's keypairs, and nothing past the bound of the paths searched.
    for module in modules {
        let named = creddump::code_paths(&shell::parse(&kind.inline(&module.file.text)), dir);
        for path in named.unwrap_or_default() {
            if is_keypair(&path) && !paths.contains(&path) {
                paths.push(path);
            }
        }
    }
    // The modules' code before the script's, each read where it is ([`calls::Modules::files`]),
    // and the paths as the scan reads them: `os.homedir() + "/x"` is `"~/x"` there.
    let (mut all, mut read, mut files) = (String::new(), String::new(), Vec::new());
    let parts = modules
        .iter()
        .map(|m| (m.file.text.as_str(), m.file.real.as_path()));
    let mut placed = Vec::new();
    for (part, path) in parts.chain([(text, script)]) {
        let start = read.len();
        all.push_str(part);
        all.push('\n');
        read.push_str(&read_code(part));
        read.push('\n');
        files.push(start..read.len());
        placed.push((start..read.len(), path.to_path_buf()));
    }
    let sends = may_send(&all);
    let named: Vec<&str> = modules.iter().map(|m| m.named.as_str()).collect();
    let mut calls = module_calls(&read, &named);
    if !modules.is_empty() {
        calls.files = files;
    }
    // The Solana CLIs the code starts with a key, each judged by the line it runs, typed.
    let cli = CliLines::new(dir, policy).reading(placed);
    let named = paths
        .iter()
        .filter(|path| !is_keypair(path) || keypair_sent(&all, &read, path, kind, &calls, &cli))
        .find_map(|path| creddump::code_path_deny(path, dir))
        .map(Verdict::Deny);
    let sent = named.or_else(|| match sends {
        true => default_wallet_verdict(
            follows_key(&read, kind, Key::Default, &calls, false, &cli),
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
    let followed = follows_key(&read, kind, Key::Default, &modules, true, &cli);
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
    let kind = if python { Kind::Python } else { Kind::Node };
    let read = read_code(code);
    let modules = calls::Modules::default();
    let cli = CliLines::new(dir, policy).reading(typed_file(python, dir));
    let sent = || {
        sent_directly(&read, path, kind, &cli)
            || follows_key(&read, kind, Key::File(path), &modules, true, &cli)
                != calls::Followed::Nowhere
    };
    is_keypair(path) && (only_checked(&read, path, kind) || !sent())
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
fn starts_judged(code: &str, kind: Kind, cli: &CliLines) -> Option<Verdict> {
    let outermost = JUDGING_DEPTH.get() == 0;
    let verdicts: Vec<Option<Verdict>> = started_lines(code, kind)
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

/// [`starts_judged`] for Python (`python`) or Node code `code` typed on a line in the folder `dir`.
fn typed_starts_judged(code: &str, python: bool, dir: &Path, policy: &Policy) -> Option<Verdict> {
    let kind = if python { Kind::Python } else { Kind::Node };
    let read = read_starts(code, kind);
    let cli = CliLines::new(dir, policy).reading(typed_file(python, dir));
    starts_judged(&read, kind, &cli).map(|verdict| {
        reworded(verdict, |reason| {
            format!("The code typed on the line: {reason}")
        })
    })
}

/// What `gate-bash` and `gate-bash-secrets` give `line` typed in the folder `dir`, the stricter:
/// the Bash gate with the default wallet's guard, a nested session, decoded payloads and the shell
/// code the line hands a shell; every tier gate, Grok's files, a blocked pack and the secret
/// reads. The default wallet's own reason comes first among equals.
fn both_hooks(line: &str, dir: &Path, policy: &Policy) -> Option<Verdict> {
    use crate::gates::{bash, grokfiles, shellcmd, tamper, wallet};
    let decided = |decision: Decision| match decision {
        Decision::Deny { reason } => Some(Verdict::Deny(reason)),
        Decision::Ask { reason } => Some(Verdict::Ask(reason)),
        _ => None,
    };
    if bash::over_work_cap(line) {
        return decided(bash::over_cap(policy).0);
    }
    let data = crate::datadir::data_dir_with_cwd(Some(dir))
        .unwrap_or_else(|_| crate::datadir::unresolved());
    let tier = policy.tier();
    let ctx = crate::context::Context::build_gated(line, dir, None, policy.solana());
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

/// The verdict of the programs that Python (`python`) or Node code typed on a line starts, when
/// every one is known: each line rebuilt whatever it is given ([`program_starts`]) and judged by
/// both Bash hooks typed in the folders it runs in ([`typed_line_verdict`]), the strictest; None
/// inside for no opinion. None when a start's line is not known, when the code may make names or
/// run code at run time ([`names_made_at_run_time`]), or when the rest of it runs a solana-family
/// program the parser can tell of (typed without its starts, it is still such code).
pub(crate) fn typed_starts_verdict(
    code: &str,
    python: bool,
    dir: &Path,
    policy: &Policy,
) -> Option<Option<Verdict>> {
    let kind = if python { Kind::Python } else { Kind::Node };
    let read = read_starts(code, kind);
    let (_, texts) = text_spans(&read, kind);
    let statements = statements(&read);
    let imported = imports(&read, &statements);
    let signers = Signers::of(&read, &texts, kind, &imported, &statements);
    // The start finder resolves these imports itself. Unknown imports still prevent
    // replacing the parser's ask, and signer checks keep their own stricter rule.
    if names_made_at_run_time(&read, &texts, kind, &signers, &["os", "subprocess"]) {
        return None;
    }
    let mut starts = program_starts(&read, kind);
    starts.sort_by_key(|(span, _)| span.start);
    let mut rest = read.clone();
    for (span, _) in &starts {
        let span = span.start..span.end.min(rest.len());
        rest.replace_range(span.clone(), &" ".repeat(span.len()));
    }
    let interpreter = if python { "python3 -c" } else { "node -e" };
    let typed = format!("{interpreter} '{}'", rest.replace('\'', r"'\''"));
    if shell::parse(&typed).opaque_mention || changes_files(&rest) || starts_elsewhere(&rest) {
        return None;
    }
    let files = typed_file(python, dir);
    let mut verdicts = Vec::new();
    let (mut lines, mut all_folders): (Vec<String>, Vec<PathBuf>) = (Vec::new(), Vec::new());
    // A start below which a line was past a bound is not known all the way.
    PAST_BOUND.set(None);
    for (_, rebuilt) in &starts {
        let rebuilt = rebuilt.as_ref().filter(|rebuilt| rebuilt.known_env)?;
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

/// The default wallet's guard ([`crate::gates::wallet::decide_bash`]) on every program `code`
/// starts, whatever it is given (`execSync('solana-keygen new --force')` writes over the default
/// wallet): that guard alone, on each line known, in the folders it runs in ([`CliLines::placed`]).
fn starts_guarded(code: &str, kind: Kind, cli: &CliLines) -> Option<Verdict> {
    started_lines(code, kind).iter().find_map(|rebuilt| {
        let (line, folders) = cli.placed(rebuilt)?;
        let guarded = folders.iter().find_map(|folder| {
            crate::gates::wallet::decide_bash(&line, folder, cli.policy, cli.policy.tier())
        });
        guarded.filter(|verdict| matches!(verdict, Verdict::Deny(_)))
    })
}

/// The lines that the programs Python (`python`) or Node code typed on a line starts run, as far as
/// they are known, with the folders each runs in ([`started_lines`], [`placed_in`]): `dir`, the
/// line's, is `__dirname` there.
pub(crate) fn typed_started_lines(
    code: &str,
    python: bool,
    dir: &Path,
) -> Vec<(String, Vec<PathBuf>)> {
    let kind = if python { Kind::Python } else { Kind::Node };
    let read = read_starts(code, kind);
    let files = typed_file(python, dir);
    started_lines(&read, kind)
        .iter()
        .filter_map(|rebuilt| placed_in(rebuilt, dir, &files))
        .collect()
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

/// The verdict on shell code `text`, run in `dir` by what `source` says, when it holds a finding
/// ([`shell_finding`]): an ask at Medium, a deny at High and in a headless run.
fn shell_verdict(text: &str, dir: &Path, source: &str, policy: &Policy) -> Option<Verdict> {
    let finding = shell_finding(text, dir, policy)?;
    let reason = format!("{source}: {finding}");
    Some(
        match policy.tier() >= Tier::High || policy.runtime.headless {
            true => Verdict::Deny(reason),
            false => Verdict::Ask(reason),
        },
    )
}

/// What shell code `text` is found to do, judged as a line typed at Relaxed would be, when it is
/// one of two things ([`mainnet_action`], [`sent_secret`]): a mainnet on-chain action, or a send of a
/// key file, its contents or another secret. Every other rule of the Bash gates is no finding here.
fn shell_finding(text: &str, dir: &Path, policy: &Policy) -> Option<String> {
    let mut typed = policy.clone();
    typed.runtime.tier = Tier::Relaxed;
    typed.runtime.headless = false;
    typed.runtime.strict = false;
    mainnet_action(text, dir, &typed).or_else(|| sent_secret(text, dir, &typed))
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
    let ctx = crate::context::Context::build_gated(&text, dir, None, true);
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

/// The logical lines of shell code: a line ending in `\\` goes on in the next, blank lines,
/// comments and the bodies of here-documents (text, not commands) left out, each at most
/// [`MAX_JUDGED_BYTES`].
fn logical_lines(text: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut line = String::new();
    // The ends of the here-documents still open, and whether each may be indented with tabs.
    let mut bodies: Vec<(String, bool)> = Vec::new();
    for raw in text.lines() {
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
        match raw.strip_suffix('\\') {
            Some(start) => line.push_str(start),
            None => {
                line.push_str(raw);
                let done = std::mem::take(&mut line);
                bodies.extend(heredoc_ends(&done));
                let trimmed = done.trim();
                let kept = !trimmed.is_empty() && !trimmed.starts_with('#');
                if kept && done.len() <= MAX_JUDGED_BYTES {
                    lines.push(trimmed.to_string());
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
        .and_then(|kind| inline_rules(file, modules, kind, dir, policy))
        .map(|v| reworded(v, |reason| format!("{source}, which it runs: {reason}")));
    let mainnet = mainnet_signer(&file.text).and_then(|(endpoint, call)| {
        let reason = format!(
            "{source} signs or sends (`{call}`) on mainnet (`{endpoint}`) and can send real \
             transactions the firewall cannot inspect — point it at devnet, or approve to proceed."
        );
        fetchexec::mainnet_verdict(reason, policy, policy.tier())
    });
    crate::gates::shellcmd::strictest([code, mainnet])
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

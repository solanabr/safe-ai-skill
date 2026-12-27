//! Writes to `~/.ssh`, except to `known_hosts`.
//!
//! | What a write changes | Off, Relaxed | Medium, High |
//! |---|---|---|
//! | `authorized_keys`, `authorized_keys2`: one appended line grants whoever holds the key a login | deny | deny |
//! | `rc`, `environment`: run code, or set the environment, at every SSH login | deny | deny |
//! | An existing key, `*.pub` or other file, and `config` removed or moved away: an identity lost | deny | deny |
//! | The text of `config` and `config.d/*` that sets a program, text the command does not show, a rewrite that keeps none of its hosts ([`crate::gates::tamper`]) | deny | deny |
//! | Other text of `config` and `config.d/*` | no opinion | deny |
//! | A new file: a key made there, a copy | no opinion | deny |
//!
//! `known_hosts` and its copies stay open: `ssh-keyscan host >> ~/.ssh/known_hosts` is a routine
//! setup step. Reads are not this module's: `config`, `known_hosts` and `*.pub` stay readable.
//!
//! A path is in `~/.ssh` when it sits in the `.ssh` directory of a home: `$HOME` (as given and
//! resolved) or, by convention, `/home/<u>`, `/Users/<u>`, `/root` or `/var/root`; a `.ssh`
//! directory anywhere else (a project's deploy templates) is not. Names are compared without case.
//!
//! [`decide_file`] judges Write, Edit, MultiEdit and NotebookEdit (and so Codex `apply_patch` and
//! opencode's write tools), on the path as its text folds and as the system opens it, a `..` after a
//! link stepping back from where the link leads, each also symlink-resolved; a file tool makes no
//! link, so a `..` after a name that is not there yet folds as text. In a shell command such a `..`,
//! which a link the line makes could lead anywhere, is taken at its worst. Every written path is also
//! read through the links of its existing part. A part the hook cannot fill in, from a command
//! substitution or a variable nothing it knows sets, may be any name: last, it counts as
//! `authorized_keys`; before the rest, as `.ssh` or a home's own name; first, as any folder, so the
//! rest counts in each home, except `~` after the line put another home in place. The text beside
//! such a part still counts: `app-$V` is no `.ssh`. A part that names nothing by itself, a variable
//! that neither the line nor the hook's environment sets or a source that prints a known kind of
//! thing ([`LineNames`]), and those beside it reach `~/.ssh` only where the line spells some of
//! `.ssh` or of a key's name: `"$OUT/$NAME"/` and `~/"$NAME"/` do not, `"$A/$B"/authorized_keys`
//! does. A file a copy, a folder's contents or an archive writes into a folder without the line
//! showing its name counts as `authorized_keys` too. `ssh-keygen -f ~/.ssh/id_$NAME` makes a key of
//! that name: it asks before it replaces a file, unless the line answers it.
//!
//! [`decide_bash`] judges where a Bash command writes, by position from the shell parser: a
//! redirect or here-document onto the file, `tee`, the destination of `cp`, `mv`, `install`, `ln`,
//! `rsync`, `ditto` and `scp` (a directory destination takes the source's name), `mv`'s source,
//! `dd of=`, `truncate`, `rm`, `unlink`, `shred`, an in-place `sed -i`, `perl -i` or `ruby -i`, an
//! editor, `curl -o`, `wget -O`/`-P`, `aria2c -o`/`-d`, `ssh-keygen -f` (the key and its `.pub`),
//! and interpreter code that gives a file there to a call that writes. Variables the line assigns
//! and `cd` targets are followed. `rm`, `unlink` and what `mv` moves take a link itself, not the
//! file in `~/.ssh` it leads to.
//!
//! Call lines: `main::file_write_decision` and `main::strictest_verdict_of` (the file tools and
//! `apply_patch`), `permreq::classify` (the file tools), and the `shellcmd` list (Bash).
//!
//! Residuals: a write through a path the command builds at run time, a script file that writes
//! it, a program that edits it on its own (`ssh-copy-id` to this machine, an installer), and a
//! hard link made before the session.

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

use serde_json::Value;

use crate::context::shell::{self, SimpleCommand, Word};
use crate::gate::Verdict;
use crate::gates::bash::{glob_match, MAX_PARSE_BYTES};
use crate::gates::codeuse::{self, names_home, Call};
use crate::gates::copyargs::{self, Dest};
use crate::gates::creddump;
use crate::gates::fetchexec::{output_options, read_capped};
use crate::gates::secretpath;
use crate::gates::secrets;
use crate::gates::targets::{self, LineLinks, Scope};
use crate::gates::unknowns::LineNames;
use crate::policy::tier::Tier;
use crate::policy::Policy;

/// Files in `~/.ssh` that grant a login or run code at one (lowercase).
pub const LOGIN_FILES: &[&str] = &["authorized_keys", "authorized_keys2", "rc", "environment"];

/// The files in `~/.ssh` an agent may write: `known_hosts` and the copies `ssh-keygen` leaves.
pub const OPEN_FILE: &str = "known_hosts";

/// Where a file in `~/.ssh` sits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// A file in [`LOGIN_FILES`].
    Login,
    /// The client's `config`, or a file in a folder it commonly includes.
    Config,
    /// A key or any other file there.
    Other,
}

/// What a command does to a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Change {
    Write,
    /// Deleted, emptied or moved away.
    Remove,
}

/// Largest ssh config file read for the commands it runs.
const MAX_CONFIG_BYTES: u64 = 256 * 1024;

/// Most config files read for one `-F`, the files it includes with it: ssh's own depth limit.
const MAX_CONFIG_FILES: usize = 16;

/// The command lines a config file that `ssh`, `scp` or `sftp` is given with `-F` has this machine
/// run, for the Bash gates to judge as commands: its `ProxyCommand`, `LocalCommand` and
/// `KnownHostsCommand` lines and each `Match … exec` command, and those of the files it includes. The
/// file is read as it is when the hook runs (a regular file of at most 256 KiB, relative to `cwd`);
/// one the same line writes first is not seen.
pub(crate) fn config_commands(command: &str, cwd: &Path) -> Vec<String> {
    let lower = command.to_ascii_lowercase();
    if command.len() > MAX_PARSE_BYTES
        || !command.contains('F')
        || !["ssh", "scp", "sftp"].iter().any(|p| lower.contains(p))
    {
        return Vec::new();
    }
    let homes = targets::session_homes();
    let home = homes.first().map(PathBuf::as_path);
    let mut out = Vec::new();
    for cmd in &shell::parse(command).commands {
        let program = cmd.program();
        let args = cmd.words.get(1..).unwrap_or_default();
        for file in shell::ssh_config_files(&program, args) {
            let Some(path) = crate::context::named_file(&file, Some(cwd)) else {
                continue;
            };
            let mut left = MAX_CONFIG_FILES;
            config_file_commands(&path, home, &mut left, &mut out);
        }
    }
    out
}

/// The command lines of the config file at `path` and of those it includes, reading at most `left`
/// more files. An included path is in `~/.ssh` unless it starts with `/` or `~`, as ssh takes it in a
/// user's config; a pattern in it is expanded.
fn config_file_commands(path: &Path, home: Option<&Path>, left: &mut usize, out: &mut Vec<String>) {
    let Some(rest) = left.checked_sub(1) else {
        return;
    };
    *left = rest;
    let small =
        crate::localfs::metadata(path).is_ok_and(|m| m.is_file() && m.len() <= MAX_CONFIG_BYTES);
    let Some(text) = small.then(|| std::fs::read_to_string(path).ok()).flatten() else {
        return;
    };
    out.extend(config_text_commands(&text));
    for included in config_includes(&text) {
        let full = match included.strip_prefix("~/") {
            Some(rest) => home.map(|home| home.join(rest)),
            None if Path::new(&included).is_absolute() => Some(PathBuf::from(&included)),
            None => home.map(|home| home.join(".ssh").join(&included)),
        };
        let Some(full) = full else {
            continue;
        };
        let found = glob::glob(&full.to_string_lossy())
            .into_iter()
            .flatten()
            .flatten();
        for file in found.take(*left).collect::<Vec<_>>() {
            config_file_commands(&file, home, left, out);
        }
    }
}

/// The paths the `Include` lines of an ssh config text name, as written: several to a line,
/// each quoted or not.
fn config_includes(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines().map(str::trim) {
        let end = line.find(['=', ' ', '\t']).unwrap_or(line.len());
        let (key, rest) = line.split_at(end);
        if !key.eq_ignore_ascii_case("include") {
            continue;
        }
        let rest = rest.trim_start_matches([' ', '\t']);
        let mut rest = rest.strip_prefix('=').unwrap_or(rest).trim_start();
        while !rest.is_empty() {
            let (word, after) = match rest.strip_prefix('"') {
                Some(quoted) => quoted.split_once('"').unwrap_or((quoted, "")),
                None => rest.split_once([' ', '\t']).unwrap_or((rest, "")),
            };
            if !word.is_empty() {
                out.push(word.to_string());
            }
            rest = after.trim_start();
        }
    }
    out
}

/// The command lines of an ssh config text ([`config_commands`]).
fn config_text_commands(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.starts_with('#') {
            continue;
        }
        if let Some(command) = shell::ssh_setting_command(line) {
            out.push(command.to_string());
            continue;
        }
        // `Match host x exec "cmd"`: the criterion runs its command.
        let lower = line.to_ascii_lowercase();
        if !lower.starts_with("match") {
            continue;
        }
        let Some(at) = lower.find(" exec ").or_else(|| lower.find("\texec ")) else {
            continue;
        };
        let rest = line[at + " exec ".len()..].trim_start();
        let command = match rest.strip_prefix('"') {
            Some(quoted) => quoted.split('"').next().unwrap_or_default(),
            None => rest.split_whitespace().next().unwrap_or_default(),
        };
        if !command.is_empty() {
            out.push(command.to_string());
        }
    }
    out
}

/// The verdict on a file-tool write (`file_path`, or a notebook's `notebook_path`) that lands in
/// `~/.ssh` (see the module docs).
pub fn decide_file(
    tool_input: Option<&Value>,
    cwd: &Path,
    _policy: &Policy,
    tier: Tier,
) -> Option<Verdict> {
    let input = tool_input?;
    let path = input
        .get("file_path")
        .or_else(|| input.get("notebook_path"))
        .and_then(Value::as_str)?;
    if path.trim().is_empty() {
        return None;
    }
    let homes = targets::session_homes();
    let expanded = expanded(path, homes.first().map(PathBuf::as_path));
    let raw = targets::absolute(&expanded, Some(cwd))?;
    let mut places: Vec<PathBuf> = std::iter::once(raw.clone()).chain(resolved(&raw)).collect();
    // A file tool's path counts both ways: Claude Code folds `..` as text, while Codex's
    // `apply_patch` opens the path as it is, a `..` after a link stepping back from where the link
    // leads. A file tool makes no link, and `apply_patch` makes a folder that is not there yet as a
    // folder: a `..` after one folds as text.
    let rooted = match Path::new(&expanded).has_root() {
        true => PathBuf::from(&expanded),
        false => cwd.join(&expanded),
    };
    // Also from where a link to what is not there yet points.
    let landed = crate::localfs::landing_of(&rooted);
    if let Some(real) = landed.place().map(Path::to_path_buf) {
        places.extend(resolved(&real).into_iter().chain([real]));
    }
    // Past the walk's bounds, or the run's, where it lands is not known: the rest after its `..`
    // counts at its worst, never folded as text.
    if let (true, crate::localfs::Landing::Unknown { tail }) = (landed.over_cap, &landed.landing) {
        places.extend(worst(tail, &homes));
    }
    places
        .iter()
        .find_map(|file| judge(path, file, Change::Write, &homes, tier))
}

/// The verdict on where a Bash command writes in `~/.ssh` (see the module docs).
pub fn decide_bash(command: &str, cwd: &Path, _policy: &Policy, tier: Tier) -> Option<Verdict> {
    if command.len() > MAX_PARSE_BYTES || !shell::either_spelling(command, concerns) {
        return None;
    }
    let env = |k: &str| std::env::var(k).ok();
    let homes = targets::session_homes();
    let home = homes.first().map(PathBuf::as_path);
    // Where a relative path may be after a `cd` the hook cannot place.
    let worst: Vec<PathBuf> = homes
        .iter()
        .cloned()
        .chain([cwd.to_path_buf(), PathBuf::from("/")])
        .collect();
    let parsed = shell::parse(command);
    let judged = |shown: &str, files: Vec<PathBuf>, change: Change| {
        let mut files = files.iter();
        files.find_map(|file| judge(shown, file, change, &homes, tier))
    };
    let mut found: Option<Verdict> = None;
    let mut asked_again = 0;
    let root = crate::gates::envread::session_root(cwd);
    let start = Scope::new(&env, home, root.as_deref(), cwd, true);
    let parsed = with_sourced(command, parsed, &start, &|value| {
        spells_ssh(Path::new(value))
    });
    // A line none of whose commands can make a link makes none: no walk to look.
    let links = match targets::may_make_links(&parsed) {
        true => targets::line_links(&parsed, &start),
        false => LineLinks::default(),
    };
    let own = (links.makes && tier < Tier::Medium).then(|| own_links(&parsed, &start));
    let own = own.map(|own| (secretpath::Made::with_links(&parsed, own.clone()), own));
    let made = match links.makes {
        true => secretpath::Made::with_links(&parsed, links.clone()),
        false => secretpath::Made::default(),
    };
    let read = archive_links(&parsed, cwd);
    let line = Line {
        homes: &homes,
        worst: &worst,
        names: &LineNames::of(&parsed),
        links: &links,
        made: &made,
        own: own.as_ref(),
        read: &read,
    };
    let first = start.clone();
    let answering = answers(&parsed);
    let end = targets::walk(&parsed, start, &mut |cmd, streams, scope| {
        if found.is_some() {
            return;
        }
        let answered = answering || streams.is_some_and(is_answered);
        let mut written = written_in(cmd, scope).into_iter();
        let mut redirected = streams.iter().flat_map(|s| s.written());
        found = written
            .find_map(|(target, change)| {
                // A question the line answers itself stops nothing.
                let target = match target {
                    Target::Key(word) if answered => Target::Path(word),
                    target => target,
                };
                let verdict = judged(&target.shown(), target.all_files(scope, &line), change)?;
                let unpacks = matches!(target, Target::Contents(_))
                    && UNPACKERS.contains(&cmd.program().as_str())
                    && asked_again < MAX_ASKED_AGAIN;
                let Some(at) = streams.map(|s| s.command).filter(|_| unpacks) else {
                    return Some(verdict);
                };
                // The folder is there before the archive is unpacked into it: only what the others make can be a
                // link on the way to it (`mkdir -p a/b && tar -xzf x.tgz -C a/b`).
                asked_again += 1;
                let links = targets::line_links(&without_command(&parsed, at), &first);
                let made = secretpath::Made::with_links(&parsed, links.clone());
                let others = Line {
                    links: &links,
                    made: &made,
                    ..line
                };
                judged(&target.shown(), target.all_files(scope, &others), change)
            })
            .or_else(|| {
                redirected.find_map(|w| {
                    let files = Target::Path(w.clone()).all_files(scope, &line);
                    judged(&w.text, files, Change::Write)
                })
            });
    });
    // What a loop, a group or a redirect with no command writes.
    let mut others = parsed.output_files.iter().filter(|f| !parsed.is_claimed(f));
    found
        .or_else(|| {
            others.find_map(|f| {
                let files = Target::Path(Word::spelled(f)).all_files(&end, &line);
                judged(f, files, Change::Write)
            })
        })
        .or_else(|| {
            code(&parsed).iter().find_map(|code| {
                let written = code_written(code, &homes).into_iter();
                let mut written = written.map(|(shown, file)| (shown, vec![file]));
                written.find_map(|(shown, files)| judged(&shown, files, Change::Write))
            })
        })
}

/// Most unpackers of a line whose folder is asked about without the links they unpack themselves.
const MAX_ASKED_AGAIN: usize = 8;

/// The line `parsed` with command `at` doing nothing.
fn without_command(parsed: &shell::Parsed, at: usize) -> shell::Parsed {
    let mut others = parsed.clone();
    if let Some(cmd) = others.commands.get_mut(at) {
        cmd.words = vec![Word::spelled("true")];
    }
    others
}

/// What [`decide_bash`] knows of a line beside what each of its commands sees.
#[derive(Clone, Copy)]
struct Line<'l> {
    homes: &'l [PathBuf],
    /// Where a relative path may be after a `cd` the hook cannot place.
    worst: &'l [PathBuf],
    names: &'l LineNames,
    /// What the line does to links.
    links: &'l LineLinks,
    /// Where those of them lead that the line spells out.
    made: &'l secretpath::Made,
    /// Below Medium, the same of the links it makes itself ([`own_links`]); `None` where all count.
    own: Option<&'l (secretpath::Made, LineLinks)>,
    /// The links the archives it unpacks hold ([`archive_links`]).
    read: &'l LineLinks,
}

impl Line<'_> {
    /// Where `text`, for a command that runs in `dir`, is through the links the line makes: each place
    /// that the line spells out ([`secretpath::Made::led`]); and else what follows the link, or the
    /// `..` that steps back from it, which may be anywhere, with whether any name counts there. After
    /// what an archive, a clone or typed code may make, only a name spelled out does. `itself`: the
    /// command deletes or moves what `text` names, a link there and not what it leads to.
    fn behind(
        &self,
        text: &targets::Text,
        dir: Option<&Path>,
        itself: bool,
    ) -> (Vec<PathBuf>, Option<(PathBuf, bool)>) {
        let Some(made) = text.made_parts(dir, self.links).into_iter().next() else {
            return (Vec::new(), None);
        };
        if itself && made.rest.trim_matches('/').is_empty() {
            return (Vec::new(), None);
        }
        let led = |made: &secretpath::Made| {
            let led = made.led(text, dir).filter(|led| !led.is_empty())?;
            Some(led.iter().flat_map(|led| led.paths(None)).collect())
        };
        if let Some(places) = led(self.made) {
            return (places, None);
        }
        // None where a `..` steps back from the link: that is [`Scope::unplaced`]'s.
        let path = targets::absolute(&text.text, dir);
        let rest = path
            .as_deref()
            .and_then(|p| p.strip_prefix(&made.part).ok());
        let rest = rest.map(|rest| {
            let parts = rest.components();
            let rest = parts.skip_while(|c| matches!(c, Component::ParentDir | Component::CurDir));
            rest.collect()
        });
        match self.own {
            None => (Vec::new(), rest.map(|rest| (rest, true))),
            Some((made, own)) => match led(made) {
                Some(places) => (places, rest.map(|rest| (rest, false))),
                None => {
                    let any = text.made_part(dir, own).is_some();
                    (Vec::new(), rest.map(|rest| (rest, any)))
                }
            },
        }
    }
}

/// The most bytes read of a file a line sources (`nvm.sh` has 150 KB).
const MAX_SOURCED: u64 = 1 << 20;

/// The line `command`, read as `parsed`, for the guards of writes into the login folder and of mounts,
/// with what the files it sources set. Such a file (`. .venv/bin/activate`) may set any name, which
/// names nothing by itself all the same. A name that it sets to a value which `guarded` says is a
/// guarded place's counts as set there by the line: where the hook can read the file, and where the
/// line spells what it writes to it (`echo N=… > s.sh && . ./s.sh`).
pub(crate) fn with_sourced(
    command: &str,
    mut parsed: shell::Parsed,
    start: &Scope,
    guarded: &dyn Fn(&str) -> bool,
) -> shell::Parsed {
    let sources = |cmd: &SimpleCommand| matches!(cmd.program().as_str(), "." | "source");
    if !parsed.commands.iter().any(sources) {
        return parsed;
    }
    let guarded = |text: &str| -> Vec<shell::Step> {
        let set = assigned(text).into_iter().filter(|(_, v)| guarded(v));
        let word = |(name, value)| Word::spelled(&format!("{name}={value}"));
        set.map(|pair| shell::Step::Assign(word(pair))).collect()
    };
    let written = guarded(command);
    // What each command that sources a file sets, by its place among the line's.
    let mut sets: Vec<(usize, Vec<shell::Step>)> = Vec::new();
    targets::walk(&parsed, start.clone(), &mut |cmd, _, scope| {
        let Some(file) = cmd.words.get(1).filter(|_| sources(cmd)) else {
            return;
        };
        let at = parsed.commands.iter().position(|c| std::ptr::eq(c, cmd));
        let Some(at) = at.filter(|at| sets.iter().all(|(seen, _)| seen != at)) else {
            return;
        };
        let texts = scope.paths(file).into_iter();
        let texts = texts.filter_map(|path| read_capped(&path, MAX_SOURCED));
        let read = texts.flat_map(|text| guarded(&text));
        sets.push((at, written.iter().cloned().chain(read).collect()));
    });
    for (at, steps) in sets {
        let run = parsed.steps.iter();
        let run = run.clone().position(|s| *s == shell::Step::Run(at));
        if let Some(run) = run {
            parsed.steps.splice(run + 1..run + 1, steps);
        }
    }
    // `export $(cat f)` sets what a file's text says, which may be anything (rule 4).
    parsed.sets_unseen = parsed.commands.iter().any(|cmd| {
        let sets = matches!(cmd.program().as_str(), "export" | "declare" | "typeset");
        let values = cmd.words.iter().skip(1);
        sets && values.map(|w| &w.text).any(|w| w.starts_with(['$', '`']))
    });
    parsed
}

/// Each `NAME=value` in the shell text `text`, quotes left out: also one that a line prints into a file.
fn assigned(text: &str) -> Vec<(String, String)> {
    let plain = text.replace("\\n", "\n").replace(['"', '\''], "");
    let words = plain.split(|c: char| c.is_whitespace() || ";&|()".contains(c));
    let pairs = words.filter_map(|word| word.split_once('='));
    let pairs = pairs.map(|(name, value)| (name.trim_end_matches('+'), value));
    let is_name = |name: &str| {
        name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    };
    pairs
        .filter(|(name, _)| is_name(name))
        .map(|(name, value)| (name.to_string(), value.to_string()))
        .collect()
}

/// Programs whose links, where they make any, are in what they read or fetch: that is far more often
/// ordinary folders and files.
const UNPACKERS: &[&str] = &[
    "tar", "gtar", "bsdtar", "unzip", "7z", "7za", "7zz", "7zr", "cpio", "git",
];

/// The links the line `parsed` makes itself. An unpacker, git, and code typed on a line that names no
/// way to make one only may make some: they count for none here.
pub(crate) fn own_links(parsed: &shell::Parsed, start: &Scope) -> LineLinks {
    // Before any command is reached, `now` has all that the line does.
    targets::LinksByThen::new(parsed, start, false)
        .now()
        .clone()
}

/// The links that the archives on disk hold which the line `parsed`, run in `cwd`, unpacks: where each
/// lands and where it leads. None of one the hook cannot read, which is most often ordinary folders and
/// files.
pub(crate) fn archive_links(parsed: &shell::Parsed, cwd: &Path) -> LineLinks {
    let unpacks = |cmd: &SimpleCommand| UNPACKERS.contains(&cmd.program().as_str());
    match parsed.commands.iter().any(unpacks) {
        true => LineLinks::of_archives(secrets::copied_links(parsed, cwd).links),
        false => LineLinks::default(),
    }
}

/// Whether the line gives a command its standard input, and with it the answer to what it asks: a
/// pipe, a file, a here-document or a here-string. `/dev/null` answers nothing.
fn is_answered(streams: &shell::Streams) -> bool {
    let given = |r: &shell::Redirection| {
        let nothing = r.target.as_ref().is_some_and(|w| w.text == "/dev/null");
        r.op.starts_with('<') && !nothing
    };
    streams.pipes_in || streams.redirections.iter().any(given)
}

/// Whether a command of the line `parsed` is there to answer what others ask.
fn answers(parsed: &shell::Parsed) -> bool {
    let mut programs = parsed.commands.iter().map(SimpleCommand::program);
    programs.any(|program| matches!(program.as_str(), "yes" | "gyes" | "expect"))
}

/// Whether a command of the line that names `.ssh` sees the session's home. After `export
/// HOME=$(mktemp -d)`, `~/.ssh` is no folder of the user's.
pub(crate) fn sees_session_home(command: &str) -> bool {
    let env = |k: &str| std::env::var(k).ok();
    let homes = targets::session_homes();
    let Some(home) = homes.first() else {
        return true;
    };
    let is_home = |scope: &Scope| {
        let texts = scope.texts(&Word::spelled("~"));
        let mut paths = texts
            .iter()
            .filter_map(|t| targets::absolute(&t.text, None));
        paths.any(|path| targets::same(&path, home))
    };
    let mut seen = false;
    let parsed = shell::parse(command);
    let start = Scope::new(&env, Some(home), None, Path::new("/"), true);
    let end = targets::walk(&parsed, start, &mut |cmd, streams, scope| {
        let redirected = streams.iter().flat_map(|s| s.written());
        let mut words = cmd.words.iter().chain(redirected);
        seen |= words.any(|w| w.text.contains(".ssh")) && is_home(scope);
    });
    seen || is_home(&end)
}

/// The verdict on a `change` to `path` (absolute), shown as the command spells it.
fn judge(
    shown: &str,
    path: &Path,
    change: Change,
    homes: &[PathBuf],
    tier: Tier,
) -> Option<Verdict> {
    let exists = || crate::localfs::symlink_metadata(path).is_ok();
    let what = match classify(path, homes)? {
        Kind::Login => "grants a login or runs code at one",
        Kind::Config if change == Change::Remove && exists() => {
            "holds the hosts and keys the user connects with"
        }
        Kind::Other if exists() => "is a key or another file the user connects with",
        _ if tier >= Tier::Medium => "is in `~/.ssh`, where keys and login files live",
        _ => return None,
    };
    Some(Verdict::Deny(format!(
        "safe-ai-skill ssh guard: this changes `{shown}`, which {what}, so an agent may not \
         write it; ask the user to make the change."
    )))
}

/// Where `path` (absolute) sits in `~/.ssh`; `None` outside it and for `known_hosts`.
fn classify(path: &Path, homes: &[PathBuf]) -> Option<Kind> {
    let (_, rest) = targets::split_home(path, homes)?;
    let rest = targets::folded(&rest);
    let inner = rest.strip_prefix(".ssh/")?.trim_end_matches('/');
    if inner.is_empty() || inner.starts_with(OPEN_FILE) {
        return None;
    }
    Some(if LOGIN_FILES.contains(&inner) {
        Kind::Login
    } else if is_config(&rest) {
        Kind::Config
    } else {
        Kind::Other
    })
}

/// Whether the home-relative path `rel` (lowercase) is the ssh client's `config`, or a file in a
/// folder it commonly includes.
pub(crate) fn is_config(rel: &str) -> bool {
    rel == ".ssh/config" || rel.starts_with(".ssh/config.d/") || rel.starts_with(".ssh/conf.d/")
}

/// Settings of the ssh client that name a program, a library or the permission to run one
/// (lowercase).
const PROGRAM_SETTINGS: &[&str] = &[
    "proxycommand",
    "localcommand",
    "permitlocalcommand",
    "knownhostscommand",
    "pkcs11provider",
    "securitykeyprovider",
    "xauthlocation",
];

/// The lines of ssh client configuration `text` that make ssh run a program: a setting that names
/// one ([`PROGRAM_SETTINGS`], unless it is `none`, `no` or `internal`), a `Match … exec`, and an
/// `Include` from outside `~/.ssh`, which may hold any of them.
pub(crate) fn programs(text: &str) -> BTreeSet<String> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .filter(|line| {
            let lower = line.to_ascii_lowercase();
            let key_end = lower
                .find(|c: char| c.is_whitespace() || c == '=')
                .unwrap_or(lower.len());
            let (key, value) = lower.split_at(key_end);
            let key = key.trim_matches('"');
            let value = value.trim_start_matches(|c: char| c.is_whitespace() || c == '=');
            let first = value.trim().trim_matches('"');
            match key {
                "match" => value
                    .split(|c: char| c.is_whitespace() || c == '=')
                    .any(|w| w.trim_matches('"').trim_start_matches('!') == "exec"),
                "include" => value.split_whitespace().any(is_outside),
                _ => {
                    PROGRAM_SETTINGS.contains(&key)
                        && !matches!(first, "" | "none" | "no" | "internal")
                }
            }
        })
        .map(str::to_string)
        .collect()
}

/// Whether a path in an `Include` is outside `~/.ssh`, where a relative one starts.
fn is_outside(path: &str) -> bool {
    let path = path.trim_matches(['"', '\'']);
    let drive = path.as_bytes().get(1) == Some(&b':');
    let rooted = drive || path.starts_with(['/', '\\', '~', '$', '%']);
    path.contains("..") || (rooted && !path.starts_with("~/.ssh/"))
}

/// Whether a command's text names a setting [`programs`] looks for, for a rewrite of a
/// configuration it cannot read.
pub(crate) fn mentions_program(command: &str) -> bool {
    let lower = command.to_ascii_lowercase();
    let mut included = lower.split("include").skip(1).map(|rest| {
        let path = rest.trim_start_matches(|c: char| c.is_whitespace() || c == '=');
        path.split_whitespace().next().unwrap_or_default()
    });
    PROGRAM_SETTINGS.iter().any(|k| lower.contains(k))
        || included.any(is_outside)
        || (lower.contains("match") && lower.contains("exec"))
}

/// Whether ssh client configuration that says `before` keeps none of its hosts once it says `after`.
pub(crate) fn loses_hosts(before: &str, after: &str) -> bool {
    let hosts = |text: &str| -> BTreeSet<String> {
        let lines = text.lines().map(|l| l.trim().to_ascii_lowercase());
        let blocks = lines.filter(|l| l.starts_with("host ") || l.starts_with("match "));
        blocks.collect()
    };
    let before = hosts(before);
    !before.is_empty() && before.is_disjoint(&hosts(after))
}

/// A file tool's path with a leading `~` or `$HOME` expanded.
fn expanded(path: &str, home: Option<&Path>) -> String {
    match (path.strip_prefix('~'), home) {
        (Some(rest), Some(home)) if rest.is_empty() || rest.starts_with('/') => {
            format!("{}{rest}", home.to_string_lossy())
        }
        _ => match (
            ["$HOME", "${HOME}"]
                .iter()
                .find_map(|p| path.strip_prefix(p)),
            home,
        ) {
            (Some(rest), Some(home)) => format!("{}{rest}", home.to_string_lossy()),
            _ => path.to_string(),
        },
    }
}

/// Whether `text`, a command as written or as the parser resolves its words
/// ([`shell::either_spelling`]), may write into `~/.ssh`: it names `.ssh` or an [`ssh_name`], has
/// a pattern or a word the hook may not fill in, or writes a file at all (a redirect, one of
/// [`WRITING_PROGRAMS`]), which a link may lead there.
fn concerns(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let names = [
        ".ssh",
        "authorized_keys",
        "config",
        "id_",
        "environment",
        "/rc",
    ];
    names.iter().any(|needle| lower.contains(needle))
        || text.contains(['*', '?', '[', '$', '`', '>'])
        || lower
            .split(|c: char| c.is_whitespace() || matches!(c, ';' | '|' | '&' | '(' | ')' | '<'))
            .any(|word| WRITING_PROGRAMS.contains(&word.rsplit('/').next().unwrap_or(word)))
}

/// The programs [`written`] finds a written path in. Any path they write may lead into `~/.ssh`
/// through a link.
const WRITING_PROGRAMS: &[&str] = &[
    "truncate",
    "rm",
    "unlink",
    "shred",
    "srm",
    "tee",
    "sponge",
    "vi",
    "vim",
    "nvim",
    "nano",
    "pico",
    "emacs",
    "ed",
    "ex",
    "micro",
    "kak",
    "hx",
    "joe",
    "mcedit",
    "sed",
    "perl",
    "ruby",
    "dd",
    "cp",
    "mv",
    "install",
    "ln",
    "rsync",
    "ditto",
    "scp",
    "tar",
    "gtar",
    "bsdtar",
    "unzip",
    "curl",
    "wget",
    "aria2c",
    "solana",
    "ssh-keygen",
];

/// Whether `name`, a path's last part, can name a file in `~/.ssh` that matters: a login file, the
/// client's `config` or a key (`id_…`). A written word that ends in one is also read through the
/// links of its existing part.
fn ssh_name(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    LOGIN_FILES.contains(&name.as_str()) || name == "config" || name.starts_with("id_")
}

/// Where `rest`, what follows a part of a path that a link the line makes could lead anywhere, may
/// be at worst: in each home, and for an [`ssh_name`] in each home's `.ssh`. Any other name guessed
/// into `.ssh` would refuse ordinary lines whose `..` steps back from a folder they make
/// (`mkdir -p out && cp README.md out/../config.toml`); a link that is there is read where it
/// leads, whatever the name.
fn worst(rest: &Path, homes: &[PathBuf]) -> Vec<PathBuf> {
    let named = rest
        .file_name()
        .is_some_and(|name| ssh_name(&name.to_string_lossy()));
    let mut out = Vec::new();
    for home in homes {
        out.push(home.join(rest));
        if named {
            out.push(home.join(".ssh").join(rest));
        }
    }
    out
}

/// `path` with symlinks resolved: the file itself when it exists, else its nearest existing
/// directory with the rest joined.
pub(crate) fn resolved(path: &Path) -> Option<PathBuf> {
    if let Ok(real) = crate::localfs::canonicalize(path) {
        return (real != path).then_some(real);
    }
    resolved_folder(path)
}

/// `path` with the symlinks of the folder it is in resolved, and its last part as it is.
fn resolved_folder(path: &Path) -> Option<PathBuf> {
    let name = path.file_name()?;
    let parent = crate::localfs::canonicalize(path.parent()?).ok()?;
    let real = parent.join(name);
    (real != path).then_some(real)
}

/// The name a file the command does not name may have at worst: one that grants a login.
const WORST_NAME: &str = "authorized_keys";

/// A place a command writes.
pub(crate) enum Target {
    /// A file path.
    Path(Word),
    /// The path of a key `ssh-keygen` makes, which asks before it replaces a file.
    Key(Word),
    /// What `rm`, `unlink` and `srm` delete and `mv` moves: the path itself, a link there and not what
    /// it leads to.
    Itself(Word),
    /// Files written into the directory `word` names, named as `sources` are ([`names_of`]).
    Into(Word, Vec<Word>),
    /// Files the command does not name, written into the directory `word` names: an archive
    /// unpacked, a folder's contents copied or synced. At worst one is [`WORST_NAME`].
    Contents(Word),
    /// The folder `word` names where it is not there yet and the one source is a folder: `cp -R`,
    /// `mv` or `ln -s` makes the folder of it, and its files are then in it, named as `sources`
    /// are. The PATH guard's alone: the ssh guard judges the folder itself ([`Target::Path`]).
    Made(Word, Vec<Word>),
}

impl Target {
    /// The files it writes in a command that sees `scope`, and where else they may be: a part the
    /// hook cannot fill in at its worst ([`unknown_places`]), and each place also read through the
    /// links of its existing part. Where a `..` steps back from a name that is not there yet, which
    /// a link the line makes could lead anywhere, the rest after it counts at its worst
    /// ([`worst`]).
    fn all_files(&self, scope: &Scope, line: &Line) -> Vec<PathBuf> {
        let homes = line.homes;
        // The word, and for a folder the names of the files written into it.
        let (word, names): (&Word, Option<Vec<String>>) = match self {
            Target::Path(word) | Target::Key(word) | Target::Itself(word) => (word, None),
            Target::Into(word, sources) => (word, Some(names_of(sources, scope))),
            Target::Contents(word) => (word, Some(vec![WORST_NAME.to_string()])),
            Target::Made(..) => return Vec::new(),
        };
        let texts = scope.texts(word);
        // A link named with a slash after it (`l/`, `l/.`) is the folder it leads to.
        let entered = |t: &targets::Text| t.text.ends_with('/') || t.text.ends_with("/.");
        let itself = matches!(self, Target::Itself(_)) && !texts.iter().any(entered);
        let mut places = match itself {
            false => scope.paths(word),
            true => scope
                .dirs()
                .iter()
                .flat_map(|dir| texts.iter().map(move |t| (t, *dir)))
                .flat_map(|(t, dir)| match t.pattern {
                    true => targets::matched(&t.text, dir),
                    false => t.paths(dir),
                })
                .collect(),
        };
        // After a `cd` the hook cannot place, a relative path may be in any worst folder.
        if scope.dir.is_none() {
            let relative = texts.iter().filter(|t| !Path::new(&t.text).has_root());
            places.extend(relative.flat_map(|t| in_folders(&t.text, scope, line.worst)));
        }
        let named = matches!(self, Target::Into(_, sources) if name_a_key(sources, scope));
        let kind = match (self, &names) {
            (Target::Key(_), _) => WordFor::Key,
            (_, None) => WordFor::File,
            (_, Some(_)) => WordFor::Folder { named },
        };
        let unknown = unknown_places(word, kind, scope, homes, line.worst, line.names);
        places.extend(behind_an_unknown_link(word, scope));
        // Through a link the line makes: where it says that the link leads, else after the link the
        // rest may be anywhere ([`Line::behind`]).
        let mut tails: Vec<(PathBuf, bool)> = Vec::new();
        for text in &texts {
            let dir = scope.dir.as_deref();
            let (led, tail) = line.behind(text, dir, itself);
            // A `..` after a link that leads to a known place steps back from that place.
            let known = !led.is_empty() && tail.is_none();
            let own = line.own.is_none_or(|(_, own)| own.makes);
            let unplaced = scope.unplaced_of(text);
            let unplaced = unplaced.filter(|(_, over_cap)| !known || *over_cap);
            tails.extend(unplaced.map(|(tail, over_cap)| (tail, own || over_cap)));
            places.extend(led);
            tails.extend(tail);
        }
        let places = places.into_iter().chain(unknown);
        let mut out: Vec<PathBuf> = match &names {
            None => places.collect(),
            Some(names) => places
                .flat_map(|dir| names.iter().map(move |name| dir.join(name)))
                .collect(),
        };
        let through = |file: &PathBuf| match itself {
            true => resolved_folder(file),
            false => resolved(file),
        };
        let through: Vec<PathBuf> = out.iter().filter_map(through).collect();
        out.extend(through);
        // Through a link that an archive the line unpacks holds: where it leads.
        let read = |file: &PathBuf| match (itself, file.parent(), file.file_name()) {
            (true, Some(folder), Some(name)) => {
                let led = line.read.led(folder).unwrap_or_default();
                led.iter().map(|to| to.join(name)).collect()
            }
            _ => line.read.led(file).unwrap_or_default(),
        };
        let read: Vec<PathBuf> = out.iter().flat_map(read).collect();
        out.extend(read);
        for (tail, any) in tails {
            let rests: Vec<PathBuf> = match &names {
                None => vec![tail],
                // [`WORST_NAME`] is a guess unless a source has a key's name.
                Some(names) => names
                    .iter()
                    .filter(|name| any || named || *name != WORST_NAME)
                    .map(|name| tail.join(name))
                    .collect(),
            };
            let counted = rests.iter().filter(|rest| any || spells_ssh(rest));
            out.extend(counted.flat_map(|rest| worst(rest, homes)));
        }
        out
    }

    fn shown(&self) -> String {
        match self {
            Target::Path(word)
            | Target::Key(word)
            | Target::Itself(word)
            | Target::Contents(word)
            | Target::Made(word, _) => word.text.clone(),
            Target::Into(word, sources) => {
                // A folder's contents (`dist/.`, `rsync dist/`) are not under its name there.
                let contents = |s: &&Word| s.text.ends_with('/') || s.text.ends_with("/.");
                let first = sources.first().filter(|s| !contents(s));
                match first.and_then(|s| Path::new(&s.text).file_name()) {
                    Some(n) => format!(
                        "{}/{}",
                        word.text.trim_end_matches('/'),
                        n.to_string_lossy()
                    ),
                    None => word.text.clone(),
                }
            }
        }
    }
}

/// A name the line does not give: what `find -exec` or `xargs -I{}` fills in, or what a server
/// names a download (`curl -OJ`).
pub(crate) const ANY_NAME: &str = "{}";

/// What a source copied, moved, linked or downloaded into a folder is named there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Named {
    /// This name.
    Name(String),
    /// What this pattern matches.
    Matches(String),
    /// The files of this folder, which the copy takes in its place: `a/` to `rsync`, `ditto` and
    /// BSD `cp`, `a/.`, `.`.
    Files(String),
    /// Any name: a part the hook cannot fill in, [`ANY_NAME`].
    Any,
}

/// What each of `sources` is named in the folder it goes into ([`Named`]), filled in as a command
/// that sees `scope` has them.
pub(crate) fn source_names(sources: &[Word], scope: &Scope) -> Vec<Named> {
    let mut out: Vec<Named> = Vec::new();
    let mut add = |named: Named| {
        if !out.contains(&named) {
            out.push(named);
        }
    };
    for source in sources {
        let texts = scope.texts(source);
        // One the hook cannot fill in, or with a variable nothing it knows sets.
        if texts.is_empty() || texts.iter().any(|t| !t.empty.is_empty()) {
            add(Named::Any);
        }
        for text in &texts {
            let spelled = text.text.as_str();
            if spelled.contains(ANY_NAME) {
                add(Named::Any);
            }
            if spelled == "." || spelled.ends_with("/.") || spelled.ends_with('/') {
                add(Named::Files(spelled.to_string()));
            }
            if text.pattern {
                add(Named::Matches(spelled.to_string()));
            }
            if let Some(name) = Path::new(spelled.trim_end_matches('/')).file_name() {
                add(Named::Name(name.to_string_lossy().into_owned()));
            }
        }
    }
    out
}

/// The names `sources` take in the folder they are copied, moved or linked into ([`source_names`]):
/// a source the hook cannot fill in, a pattern, and a folder whose files are copied give
/// [`WORST_NAME`], the names of files the line does not show.
fn names_of(sources: &[Word], scope: &Scope) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for named in source_names(sources, scope) {
        let name = match named {
            Named::Name(name) => name,
            Named::Matches(_) | Named::Files(_) | Named::Any => WORST_NAME.to_string(),
        };
        if !out.contains(&name) {
            out.push(name);
        }
    }
    out
}

/// Most spellings [`unknown_places`] tries for one word.
const MAX_SPELLINGS: usize = 16;

/// The keys `ssh-keygen` makes, for a name the line spells only some of.
const KEY_NAMES: &[&str] = &[
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ecdsa_sk",
    "id_ed25519",
    "id_ed25519_sk",
];

/// The names `part`, a part of a path, may have: `*` for each expansion the hook cannot fill in
/// ([`secretpath::any_name`]), so `build-$B` is `build-*`; as spelled when it knows them all.
fn part_names(part: &str, scope: &Scope) -> Vec<String> {
    let known = |spelled: &str| secretpath::known_in(scope, spelled);
    match secretpath::any_name(part, &known) {
        Some(any) => any.spellings,
        None => vec![part.to_string()],
    }
}

/// Whether `name` ([`part_names`]) may be `wanted`, compared without case.
fn may_be(name: &str, wanted: &str) -> bool {
    glob_match(&name.to_ascii_lowercase(), &wanted.to_ascii_lowercase())
}

/// Whether `name` ([`part_names`]) holds text of its own beside what the hook cannot fill in. A lone
/// dot (`.$A`) says nothing.
fn has_text(name: &str) -> bool {
    name.contains(|c: char| c.is_alphanumeric())
}

/// Whether `name` ([`part_names`]) spells all or some of a name that is a key's or a login file's
/// wherever it stands: `authorized_keys` or `id_…`. `config`, `rc` and `environment` name many other
/// files too.
fn spells_key(name: &str) -> bool {
    let logins = LOGIN_FILES.iter().filter(|n| n.contains('_'));
    let mut keys = logins.chain(KEY_NAMES);
    name.to_ascii_lowercase().starts_with("id_")
        || (has_text(name) && keys.any(|key| may_be(name, key)))
}

/// Whether `path` spells `.ssh`, or in its last part a name that [`spells_key`].
pub(crate) fn spells_ssh(path: &Path) -> bool {
    let mut parts = path.components();
    parts.any(|c| c.as_os_str().eq_ignore_ascii_case(".ssh"))
        || path
            .file_name()
            .is_some_and(|name| spells_key(&name.to_string_lossy()))
}

/// Whether one of the files `sources` name has a name that [`spells_key`], as the line spells it
/// or as its known parts fill in.
fn name_a_key(sources: &[Word], scope: &Scope) -> bool {
    sources.iter().any(|source| {
        let last = |text: &str| parts(text.trim_end_matches('/')).pop().map(str::to_string);
        let spelled = last(&source.text).map(|name| part_names(&name, scope));
        let texts = scope.texts(source);
        let filled = texts.iter().filter_map(|t| last(&t.text));
        let mut names = spelled.into_iter().flatten().chain(filled);
        names.any(|name| spells_key(&name))
    })
}

/// A written word with parts the hook cannot fill in: from a command substitution, or from a
/// variable that nothing the hook knows sets.
struct UnknownParts<'w> {
    parts: Vec<&'w str>,
    /// Which of them the hook cannot fill in.
    unknown: Vec<bool>,
    /// The names each may have ([`part_names`]).
    names: Vec<Vec<String>>,
    /// The word starts with one, which may be any folder. One that starts with text (`app-$V/x`) is
    /// in the folder the command runs in.
    leading: bool,
    /// A part spells all or some of `.ssh`.
    ssh: bool,
    /// The word spells nothing of `~/.ssh`, and of its parts with no text of their own one names
    /// nothing by itself: then they name nothing there.
    bare: bool,
    /// Every part the hook cannot fill in names nothing by itself.
    quiet: bool,
}

impl UnknownParts<'_> {
    /// The parts of `word` for a command that sees `scope`, `named` when a file written into the
    /// folder it names has a key's name; `None` when the hook can fill in every one.
    fn of<'w>(
        word: &'w Word,
        named: bool,
        scope: &Scope,
        line: &LineNames,
    ) -> Option<UnknownParts<'w>> {
        let parts = parts(&word.text);
        let is_unknown = |part: &str| {
            (part.contains(['$', '`']) || part.starts_with('~')) && {
                let texts = scope.texts_of(word, part);
                texts.is_empty() || texts.iter().any(|t| !t.empty.is_empty())
            }
        };
        let unknown: Vec<bool> = parts.iter().map(|part| is_unknown(part)).collect();
        if !unknown.contains(&true) {
            return None;
        }
        let names: Vec<Vec<String>> = parts.iter().map(|part| part_names(part, scope)).collect();
        let last = parts.iter().rposition(|part| !part.is_empty());
        let (mut ssh, mut key) = (false, named);
        for (i, part) in parts.iter().enumerate() {
            // What a substitution prints may be the name it spells (`$(echo .ssh)`).
            ssh |= unknown[i] && part.to_ascii_lowercase().contains(".ssh");
            let texts = scope.texts_of(word, part);
            let filled = texts.iter().flat_map(|t| t.text.split('/'));
            for name in filled.chain(names[i].iter().map(String::as_str)) {
                ssh |= has_text(name) && may_be(name, ".ssh");
                key |= Some(i) == last && spells_key(name);
            }
        }
        let leading = unknown[0] && parts[0].starts_with(['$', '`', '~']);
        let mut found = UnknownParts {
            parts,
            unknown,
            names,
            leading,
            ssh,
            bare: false,
            quiet: false,
        };
        let known = |spelled: &str| secretpath::known_in(scope, spelled);
        let quiet = |i: usize| line.unset_parts(found.parts[i], &known).is_some();
        let mut unknown = (0..found.parts.len()).filter(|i| found.unknown[*i]);
        let all_quiet = unknown.clone().all(quiet);
        let one_quiet = unknown.any(|i| found.is_any(i) && quiet(i));
        found.quiet = all_quiet;
        found.bare = one_quiet && !ssh && !key;
        Some(found)
    }

    /// Whether part `i` may be any name: the hook cannot fill it in and it has no text of its own.
    fn is_any(&self, i: usize) -> bool {
        self.unknown[i] && !self.names[i].iter().any(|name| has_text(name))
    }
}

/// Whether the unset variables in `word` leave nothing to read it by: it starts with one, which may
/// be any folder, and spells no `.ssh`, or its unknown parts name nothing ([`UnknownParts::bare`]).
/// Read as empty, `"$ROOT/$DIR"` would be `/`, and `~/$DIR` the home.
pub(crate) fn says_nothing(word: &Word, scope: &Scope, line: &LineNames) -> bool {
    UnknownParts::of(word, false, scope, line)
        .is_some_and(|w| w.bare || (w.leading && !w.ssh && !w.parts[0].starts_with('~')))
}

/// What a written word names, for [`unknown_places`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WordFor {
    File,
    /// A key `ssh-keygen` makes ([`Target::Key`]).
    Key,
    /// A folder; `named` when a file written into it has a key's name.
    Folder {
        named: bool,
    },
}

/// Where a written word with parts the hook cannot fill in may land, at worst. A part from a command
/// substitution, or from a variable that nothing the hook knows sets, may be any name its own text
/// allows (`app-$V` is no `.ssh`): as the last part of a file's word it counts as [`WORST_NAME`]
/// (`~/.ssh/$a`, `"$TMPDIR"/sshl/$f`), unless its text is no key's and the word spells no `.ssh`;
/// before the rest, or last in a folder's word, as `.ssh` or as a home's own name
/// (`~/$d/authorized_keys`). A word that starts with one may be any folder its text allows, so its
/// rest counts in each such home (`"$UNSET"/.ssh/authorized_keys`), except `~` or `$HOME` after the
/// line put another home in place (`export HOME=$(mktemp -d)`), which is no folder of the user's;
/// with no rest it says nothing. Known variables and substitutions (`$(pwd)`) stay as they are.
///
/// Where a part with no text of its own names nothing by itself for `line` (`~/"$NAME"`), it and those beside it
/// (`"$OUT/$NAME"`, `"$OUT/$(cat VERSION)"`) are taken for a name of `~/.ssh` only where the word spells some of `.ssh`, or its
/// last part some of a key's name ([`spells_key`]), or where a file written into the folder has such a name
/// ([`WordFor::Folder`]); and a last one, where a link leads the folder it is in there (`"$TMPDIR"/sshl/$f`). A key
/// `ssh-keygen` makes under a name that says nothing is a file of its own ([`WordFor::Key`]). Nothing when every part is known.
pub(crate) fn unknown_places(
    word: &Word,
    kind: WordFor,
    scope: &Scope,
    homes: &[PathBuf],
    worst: &[PathBuf],
    line: &LineNames,
) -> Vec<PathBuf> {
    let named = kind == WordFor::Folder { named: true };
    let folder = matches!(kind, WordFor::Folder { .. });
    let Some(found) = UnknownParts::of(word, named, scope, line) else {
        return Vec::new();
    };
    let new_key = kind == WordFor::Key && found.quiet;
    let (parts, leading) = (&found.parts, found.leading);
    let rest_empty = parts[1..].iter().all(|part| part.is_empty());
    if leading && (rest_empty || matches!(parts[0], "~" | "$HOME" | "${HOME}")) {
        return Vec::new();
    }
    let last = parts.len() - 1;
    let folders: Vec<String> = std::iter::once(".ssh".to_string())
        .chain(
            homes
                .iter()
                .filter_map(|h| Some(h.file_name()?.to_string_lossy().into_owned())),
        )
        .collect();
    let mut spellings: Vec<Vec<String>> = vec![Vec::new()];
    for (i, part) in parts.iter().enumerate() {
        if leading && i == 0 {
            continue;
        }
        let names = &found.names[i];
        let mut options: Vec<String> = match found.unknown[i] {
            false => vec![part.to_string()],
            true if found.bare || (new_key && i == last) => Vec::new(),
            true if i == last && !folder => {
                let worst = found.ssh || found.is_any(i) || names.iter().any(|n| spells_key(n));
                worst.then(|| WORST_NAME.to_string()).into_iter().collect()
            }
            true => {
                let fits = |folder: &&String| names.iter().any(|n| may_be(n, folder));
                let mut fit: Vec<String> = folders.iter().filter(fits).cloned().collect();
                // It may also be empty, or go on with the folder the part before it names:
                // `"$A/$B"/.ssh/authorized_keys`.
                if found.is_any(i) {
                    fit.push(String::new());
                }
                fit
            }
        };
        // Neither: a name of its own.
        if options.is_empty() {
            options.extend(names.first().cloned());
        }
        spellings = spellings
            .iter()
            .flat_map(|spelling| {
                options.iter().map(move |option| {
                    let mut spelling = spelling.clone();
                    spelling.push(option.clone());
                    spelling
                })
            })
            .take(MAX_SPELLINGS)
            .collect();
    }
    // The homes a first part with text of its own may be: `"$ROOT-build"` is none.
    let first = &found.names[0];
    let may_be_home = |home: &&PathBuf| {
        let home = home.to_string_lossy();
        parts[0].starts_with('~') || first.iter().any(|n| may_be(n, &home))
    };
    let homes_there: Vec<&PathBuf> = homes.iter().filter(may_be_home).collect();
    let mut out = Vec::new();
    for spelling in spellings {
        let spelled = Word {
            text: spelling.join("/"),
            ..word.clone()
        };
        for text in scope.texts(&spelled) {
            match (leading, Path::new(&text.text).has_root()) {
                (true, _) => {
                    let rest = text.text.trim_start_matches('/');
                    out.extend(homes_there.iter().map(|home| home.join(rest)));
                }
                (false, true) => out.push(PathBuf::from(&text.text)),
                (false, false) => out.extend(in_folders(&text.text, scope, worst)),
            }
        }
    }
    // A name that says nothing, in a folder that is or leads into `~/.ssh`.
    if found.bare && kind == WordFor::File && found.is_any(last) {
        let in_ssh = |place: &&PathBuf| {
            let real = resolved(place);
            let mut both = std::iter::once(*place).chain(real.as_ref());
            both.any(|p| classify(p, homes).is_some())
        };
        let there: Vec<PathBuf> = out.iter().filter(in_ssh).cloned().collect();
        out.extend(there.iter().map(|p| p.with_file_name(WORST_NAME)));
    }
    out
}

/// Where `word` leads when a `..` follows a part the hook cannot fill in, which may be the name of a link
/// that is there: `~/x$(cat k.txt)/../authorized_keys` with `~/xk` a link into `~/.ssh`. The part is any
/// name its own text allows ([`secretpath::any_name`]).
fn behind_an_unknown_link(word: &Word, scope: &Scope) -> Vec<PathBuf> {
    let parts = parts(&word.text);
    let Some(back) = parts.iter().position(|part| *part == "..") else {
        return Vec::new();
    };
    let (head, rest) = parts.split_at(back);
    let known = |spelled: &str| secretpath::known_in(scope, spelled);
    let Some(any) = secretpath::any_name(&head.join("/"), &known) else {
        return Vec::new();
    };
    let rest = rest.join("/");
    let pattern = |text: &String| Word {
        text: text.clone(),
        splits: true,
        ..Word::default()
    };
    let texts = any.spellings.iter().map(pattern);
    let texts = texts.flat_map(|word| scope.texts(&word));
    let found = texts.flat_map(|text| targets::matched(&text.text, scope.dir.as_deref()));
    let links = found.filter(|path| crate::localfs::is_dir(path));
    links
        .filter_map(|path| crate::localfs::landing_of(&path.join(&rest)).into_place())
        .collect()
}

/// Where the text `text` is for a command that sees `scope`: itself when it is absolute, else in the
/// folder the command runs in, or in each of `worst` when a `cd` left that unknown.
fn in_folders(text: &str, scope: &Scope, worst: &[PathBuf]) -> Vec<PathBuf> {
    match (Path::new(text).has_root(), scope.dir.as_ref()) {
        (true, _) => vec![PathBuf::from(text)],
        (false, Some(dir)) => vec![dir.join(text)],
        (false, None) => worst.iter().map(|w| w.join(text)).collect(),
    }
}

/// The `/`-separated parts of a word's text, a `/` inside `$(…)`, `${…}` or backquotes not
/// separating.
fn parts(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let (mut depth, mut tick, mut start) = (0usize, false, 0usize);
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'`' => tick = !tick,
            b'$' if matches!(bytes.get(i + 1), Some(b'(' | b'{')) => {
                depth += 1;
                i += 1;
            }
            b'(' | b'{' if depth > 0 => depth += 1,
            b')' | b'}' if depth > 0 => depth -= 1,
            b'/' if depth == 0 && !tick => {
                out.push(&text[start..i]);
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    out.push(&text[start..]);
    out
}

/// Whether the `tar` command `cmd` unpacks an archive: `-x`, `--extract`, `--get`, or an `x` among
/// the letters of its first word (`xzf`) or of a short option (`-xf`).
fn tar_extracts(cmd: &SimpleCommand) -> bool {
    cmd.words.iter().skip(1).enumerate().any(|(i, w)| {
        let text = w.text.as_str();
        match text.strip_prefix("--") {
            Some(long) => matches!(long, "extract" | "get"),
            None => match text.strip_prefix('-') {
                Some(short) => short.contains('x'),
                None => i == 0 && text.contains('x'),
            },
        }
    })
}

/// Whether the `unzip` command `cmd` unpacks: not when it only lists, tests or shows (`-l`, `-t`,
/// `-v`, `-z`, `-Z`).
fn unzip_extracts(cmd: &SimpleCommand) -> bool {
    !cmd.words
        .iter()
        .skip(1)
        .any(|w| matches!(w.text.as_str(), "-l" | "-t" | "-v" | "-z" | "-Z"))
}

/// The folder the unpacking command `cmd` writes into when `unpacks`: the value of one of `flags`
/// (`-C dir`, `--directory=dir`, `-Cdir`), else the folder it runs in.
fn unpacked_into(cmd: &SimpleCommand, flags: &[&str], unpacks: bool) -> Option<Word> {
    if !unpacks {
        return None;
    }
    for (i, w) in cmd.words.iter().enumerate() {
        for flag in flags {
            if w.text == *flag {
                return cmd.words.get(i + 1).cloned();
            }
            if let Some(value) = w.text.strip_prefix(&format!("{flag}=")) {
                return Some(Word::spelled(value));
            }
            let short = flag.len() == 2 && !w.text.starts_with("--");
            if short && w.text.len() > 2 && w.text.starts_with(flag) {
                return Some(Word::spelled(&w.text[2..]));
            }
        }
    }
    Some(Word::spelled("."))
}

/// Flags that take the next word as their value, by program.
fn value_flags(program: &str) -> &'static [&'static str] {
    match program {
        "cp" | "mv" | "ln" | "install" => &[
            "-t",
            "--target-directory",
            "-S",
            "--suffix",
            "-m",
            "--mode",
            "-o",
            "--owner",
            "-g",
            "--group",
        ],
        "rsync" => &[
            "-e",
            "--rsh",
            "-f",
            "--filter",
            "--exclude",
            "--include",
            "--exclude-from",
            "--include-from",
            "--files-from",
            "-T",
            "--temp-dir",
            "--partial-dir",
            "--backup-dir",
            "--suffix",
            "--log-file",
            "--port",
            "--chmod",
            "--chown",
            "--rsync-path",
            "-B",
            "--block-size",
            "--timeout",
            "--bwlimit",
            "--compare-dest",
            "--copy-dest",
            "--link-dest",
            "--password-file",
        ],
        "scp" => &["-i", "-F", "-o", "-P", "-c", "-l", "-S", "-J"],
        "truncate" => &["-s", "--size", "-r", "--reference"],
        "shred" => &["-n", "--iterations", "-s", "--size", "--random-source"],
        "sed" => &["-e", "--expression", "-f", "--file", "-l", "--line-length"],
        "perl" | "ruby" => &["-e", "-E", "-I", "-M", "-m", "-r"],
        "curl" => &[
            "-o",
            "--output",
            "--output-dir",
            "-d",
            "--data",
            "-H",
            "--header",
            "-u",
            "-X",
        ],
        "wget" => &[
            "-O",
            "--output-document",
            "-P",
            "--directory-prefix",
            "-o",
            "-a",
        ],
        "aria2c" => &["-o", "--out", "-d", "--dir"],
        "tee" => &["--output-error"],
        "ssh-keygen" => &[
            "-f", "-t", "-b", "-C", "-N", "-P", "-a", "-Z", "-O", "-n", "-I", "-V", "-z", "-s",
            "-m",
        ],
        _ => &[],
    }
}

/// The program `cmd` runs, with a GNU `g` prefix (`gsed`, `gcp`) dropped for the programs here.
fn program_of(cmd: &SimpleCommand) -> String {
    let program = cmd.program();
    match program.strip_prefix('g') {
        Some(rest)
            if matches!(
                rest,
                "cp" | "mv"
                    | "ln"
                    | "install"
                    | "rm"
                    | "dd"
                    | "tee"
                    | "truncate"
                    | "shred"
                    | "sed"
                    | "unlink"
            ) =>
        {
            rest.to_string()
        }
        _ => program,
    }
}

/// The non-flag words of `cmd` after the program, skipping the values of `program`'s value
/// flags; and the flag words.
fn operands<'a>(cmd: &'a SimpleCommand, program: &str) -> (Vec<&'a Word>, Vec<&'a Word>) {
    let takes_value = value_flags(program);
    let mut ops = Vec::new();
    let mut flags = Vec::new();
    let mut words = cmd.words.iter().skip(1);
    let mut after_dd = false;
    while let Some(word) = words.next() {
        let text = word.text.as_str();
        if word.dynamic && text == "$XARGS" {
            continue;
        }
        if after_dd || !text.starts_with('-') || text == "-" {
            ops.push(word);
            continue;
        }
        if text == "--" {
            after_dd = true;
            continue;
        }
        flags.push(word);
        if takes_value.contains(&text) {
            if let Some(value) = words.next() {
                flags.push(value);
            }
        }
    }
    (ops, flags)
}

/// The value of flag `name` (`-o X`, `--output X`, `--output=X`, `-oX`) in `cmd`.
fn flag_value(cmd: &SimpleCommand, names: &[&str]) -> Option<String> {
    let words: Vec<&Word> = cmd.words.iter().collect();
    for (i, word) in words.iter().enumerate() {
        let text = word.text.as_str();
        for name in names {
            if text == *name {
                return words.get(i + 1).map(|w| w.text.clone());
            }
            if let Some(v) = text.strip_prefix(&format!("{name}=")) {
                return Some(v.to_string());
            }
            if name.len() == 2 && !name.starts_with("--") {
                if let Some(v) = text.strip_prefix(name).filter(|v| !v.is_empty()) {
                    return Some(v.to_string());
                }
            }
        }
    }
    None
}

/// [`written`] by a command that sees `scope`: where `ln -sfn`, `ln -T` or `mv` puts something in place of
/// a link that is there, that link alone changes, not what it leads to.
fn written_in(cmd: &SimpleCommand, scope: &Scope) -> Vec<(Target, Change)> {
    let mut written = written(cmd);
    let Some(copy) = copyargs::copy_args(cmd) else {
        return written;
    };
    let words: Vec<&str> = cmd.words.iter().map(|w| w.text.as_str()).collect();
    let (Some((_, itself)), Some(Dest::File(dest) | Dest::Last(dest))) =
        (creddump::replaces(&copy, &words), &copy.dest)
    else {
        return written;
    };
    let places = scope.paths(dest);
    let link = |place: &PathBuf| {
        let there = crate::localfs::symlink_metadata(place);
        there.is_ok_and(|m| m.file_type().is_symlink())
            && (itself || !crate::localfs::is_dir(place))
    };
    if places.is_empty() || dest.text.ends_with('/') || !places.iter().all(link) {
        return written;
    }
    for (target, _) in &mut written {
        let at_dest = match target {
            Target::Path(word) | Target::Into(word, _) | Target::Made(word, _) => word == dest,
            _ => false,
        };
        if at_dest {
            *target = Target::Itself(dest.clone());
        }
    }
    written
}

/// The value `cmd` gives its short option `letter` in a cluster (`wget -qP DIR`), where the letters in
/// `valued` take one: the rest of the word, or the next one.
fn cluster_value(cmd: &SimpleCommand, letter: char, valued: &str) -> Option<String> {
    for (i, word) in cmd.words.iter().enumerate().skip(1) {
        let cluster = word.text.strip_prefix('-').filter(|c| !c.starts_with('-'));
        let cluster = cluster.unwrap_or_default();
        let Some(at) = cluster.find(|c| valued.contains(c)) else {
            continue;
        };
        let rest = &cluster[at..];
        if let Some(value) = rest.strip_prefix(letter) {
            return match value.is_empty() {
                true => cmd.words.get(i + 1).map(|w| w.text.clone()),
                false => Some(value.to_string()),
            };
        }
    }
    None
}

/// wget's short options that take a value.
const WGET_VALUES: &str = "aABDeiIloOPQRtTUwX";

/// Where `cmd` writes (see the module docs), and what it does there.
pub(crate) fn written(cmd: &SimpleCommand) -> Vec<(Target, Change)> {
    let program = program_of(cmd);
    let (ops, flags) = operands(cmd, &program);
    let has_flag = |pred: &dyn Fn(&str) -> bool| flags.iter().any(|w| pred(&w.text));
    let path = |w: &Word| Target::Path(w.clone());
    let itself = |w: &Word| Target::Itself(w.clone());
    match program.as_str() {
        // They change what a link leads to.
        "truncate" | "shred" => return ops.iter().map(|w| (path(w), Change::Remove)).collect(),
        "rm" | "unlink" | "srm" => {
            return ops.iter().map(|w| (itself(w), Change::Remove)).collect()
        }
        _ => {}
    }
    let mut out: Vec<Target> = Vec::new();
    let mut moved: Vec<Target> = Vec::new();
    match program.as_str() {
        "tee" | "sponge" => {
            out.extend(ops.iter().map(|w| path(w)));
        }
        "vi" | "vim" | "nvim" | "nano" | "pico" | "emacs" | "ed" | "ex" | "micro" | "kak"
        | "hx" | "joe" | "mcedit" => {
            out.extend(ops.iter().map(|w| path(w)));
        }
        "sed" => {
            if has_flag(&|t| {
                t.starts_with("--in-place")
                    || (t.starts_with('-') && !t.starts_with("--") && t[1..].contains('i'))
            }) {
                out.extend(ops.iter().map(|w| path(w)));
            }
        }
        "perl" | "ruby" => {
            if has_flag(&|t| t.starts_with('-') && !t.starts_with("--") && t[1..].contains('i')) {
                out.extend(ops.iter().map(|w| path(w)));
            }
        }
        "dd" => {
            for w in &ops {
                if let Some(v) = w.text.strip_prefix("of=") {
                    out.push(Target::Path(Word::spelled(v)));
                }
            }
        }
        // Their operands however GNU gives a target folder (`-tDIR`, `-vtDIR`, `--target=DIR`,
        // `-T`), as [`copyargs`] reads them.
        "cp" | "mv" | "install" | "ln" => {
            let Some(args) = copyargs::copy_args(cmd) else {
                return Vec::new();
            };
            if args.folders {
                return Vec::new();
            }
            match args.dest {
                Some(Dest::Into(dir)) => out.push(Target::Into(dir, args.sources.clone())),
                Some(Dest::Last(last)) => {
                    out.push(Target::Path(last.clone()));
                    // `cp -R tools ~/bin`, `mv tools ~/bin`: where `~/bin` is not there yet, the
                    // folder becomes it.
                    if let [_] = args.sources.as_slice() {
                        out.push(Target::Made(last.clone(), folders_of(&args.sources)));
                    }
                    out.push(Target::Into(last, args.sources.clone()));
                }
                // `cp -rT b ~/.ssh`: the folder becomes the source, whose files it then holds.
                Some(Dest::File(file)) => {
                    out.push(Target::Path(file.clone()));
                    out.push(Target::Into(file, folders_of(&args.sources)));
                }
                None => {}
            }
            if args.program == "mv" {
                moved.extend(args.sources.iter().map(itself));
            }
        }
        "rsync" | "ditto" | "scp" => {
            // What a copy from another machine is named here: the last part of its path there.
            let from = |w: &Word| match copyargs::remote_path(&w.text) {
                Some(path) if program != "ditto" => Word {
                    text: path.to_string(),
                    ..w.clone()
                },
                _ => w.clone(),
            };
            if let Some((dest, sources)) = ops.split_last() {
                let away = || copyargs::remote_path(&dest.text).is_some();
                if !sources.is_empty() && (program == "ditto" || !away()) {
                    let mut sources: Vec<Word> = sources.iter().map(|w| from(w)).collect();
                    // What `ditto` copies is a folder's files.
                    if program == "ditto" {
                        sources = folders_of(&sources);
                    }
                    out.push(path(dest));
                    out.push(Target::Into((*dest).clone(), sources));
                }
            }
        }
        "tar" | "gtar" | "bsdtar" => {
            if let Some(dir) = unpacked_into(cmd, &["-C", "--directory"], tar_extracts(cmd)) {
                out.push(Target::Contents(dir));
            }
        }
        "unzip" => {
            if let Some(dir) = unpacked_into(cmd, &["-d"], unzip_extracts(cmd)) {
                out.push(Target::Contents(dir));
            }
        }
        "curl" => {
            let given = output_options(cmd).into_iter().next();
            let dir = flag_value(cmd, &["--output-dir"]).map(|d| Word::spelled(&d));
            let (remote, served) = curl_names(cmd);
            // `{a,b}` and `[1-9]` in a URL stand for many unless `-g`: `-O` names each download
            // from its own, and `-o` from the parts `#1` and on say.
            let globs =
                !curl_globoff(cmd) && fetched(cmd).iter().any(|u| u.text.contains(['{', '[']));
            let numbered = |v: &String| {
                let bytes = v.as_bytes();
                bytes
                    .windows(2)
                    .any(|w| w[0] == b'#' && w[1].is_ascii_digit())
            };
            let mut names: Vec<Word> = Vec::new();
            match given.as_ref() {
                Some(value) if globs && numbered(value) => {
                    let parent = Path::new(value).parent();
                    let parent = parent.map(|f| f.to_string_lossy().into_owned());
                    let parent = parent.filter(|f| !f.is_empty());
                    let folder = match (&dir, parent) {
                        (Some(d), Some(p)) if !p.starts_with('/') => {
                            format!("{}/{p}", d.text.trim_end_matches('/'))
                        }
                        (Some(d), None) => d.text.clone(),
                        (_, Some(p)) => p,
                        (None, None) => ".".to_string(),
                    };
                    let any = vec![Word::spelled(ANY_NAME)];
                    out.push(Target::Into(Word::spelled(&folder), any));
                }
                Some(value) => names.push(Word::spelled(value)),
                None => {}
            }
            // `-O`: each URL's last part, or with `-J` the name the server gives.
            if remote {
                names.extend(download_names(cmd, served, globs, None));
            }
            match dir {
                Some(dir) if names.is_empty() => {
                    out.push(Target::Into(dir, vec![Word::spelled("download")]));
                }
                Some(dir) => out.push(Target::Into(dir, names)),
                None => out.extend(downloaded(names)),
            }
            if let Some(v) = given {
                out.push(Target::Path(Word::spelled(&v)));
            }
        }
        "wget" => {
            let dir = flag_value(cmd, &["-P", "--directory-prefix"]);
            let dir = dir.or_else(|| cluster_value(cmd, 'P', WGET_VALUES));
            let dir = dir.map(|d| Word::spelled(&d));
            if let Some(v) = output_options(cmd).into_iter().next() {
                out.push(Target::Path(Word::spelled(&v)));
            } else {
                // Each URL's last part, `index.html` for a folder's; the name the server gives with
                // `--content-disposition`; any with a list of URLs or a recursive fetch.
                let any = has_flag(&|t| {
                    matches!(t, "-r" | "-m" | "-i" | "--recursive" | "--mirror")
                        || t.starts_with("--content-disposition")
                        || t.starts_with("--input-file")
                });
                let names = download_names(cmd, any, false, Some("index.html"));
                match dir {
                    Some(dir) => out.push(Target::Into(dir, names)),
                    None => out.extend(downloaded(names)),
                }
            }
        }
        "aria2c" => {
            let name = flag_value(cmd, &["-o", "--out"]).map(|v| Word::spelled(&v));
            match dir_flag(cmd, &["-d", "--dir"]) {
                Some(dir) => {
                    let name = name.unwrap_or_else(|| Word::spelled("download"));
                    out.push(Target::Into(dir.clone(), vec![name]));
                }
                None => out.extend(name.map(Target::Path)),
            }
        }
        // An account's data, which `solana` dumps into a file it names.
        "solana" => {
            let files = crate::gates::bash::solana_written(cmd);
            out.extend(files.into_iter().map(|(_, w)| Target::Path(w)));
        }
        "ssh-keygen" => {
            let reads = ["-y", "-l", "-F", "-R", "-H", "-r", "-e", "-i", "-B", "-Q"];
            if !has_flag(&|t| reads.contains(&t)) {
                // `-p` and `-c` change the key that is there, without a question.
                let changes = has_flag(&|t| {
                    let letters = t.strip_prefix('-').unwrap_or_default();
                    letters.len() < 4 && letters.contains(['p', 'c'])
                });
                let key = |text: &str| match changes {
                    true => Target::Path(Word::spelled(text)),
                    false => Target::Key(Word::spelled(text)),
                };
                if let Some(v) = flag_value(cmd, &["-f"]) {
                    out.push(key(&format!("{v}.pub")));
                    out.push(key(&v));
                }
            }
        }
        _ => {}
    }
    let written = out.into_iter().map(|t| (t, Change::Write));
    written
        .chain(moved.into_iter().map(|t| (t, Change::Remove)))
        .collect()
}

/// `folders`, each as the folder whose files a copy takes (`a/`).
fn folders_of(folders: &[Word]) -> Vec<Word> {
    let slashed = |w: &Word| Word {
        text: format!("{}/", w.text.trim_end_matches('/')),
        ..w.clone()
    };
    folders.iter().map(slashed).collect()
}

/// curl's short options that take a value.
const CURL_VALUES: &str = "AbcCdDeEFHKmoPQrtTuUwxXyYz";

/// curl's long options that take the next word as their value, where it may hold a URL or a path.
const CURL_LONG_VALUES: &[&str] = &[
    "--output",
    "--output-dir",
    "--proxy",
    "--referer",
    "--header",
    "--data",
    "--data-raw",
    "--data-binary",
    "--data-urlencode",
    "--form",
    "--user",
    "--user-agent",
    "--cookie",
    "--cookie-jar",
    "--config",
    "--cert",
    "--key",
    "--cacert",
    "--upload-file",
    "--write-out",
    "--resolve",
    "--connect-to",
    "--request",
    "--range",
    "--max-time",
    "--retry",
];

/// Whether curl's `cmd` names its downloads from their URLs (`-O`, `--remote-name`,
/// `--remote-name-all`, `-fsSLO`), and whether from what the server says (`-J`,
/// `--remote-header-name`).
fn curl_names(cmd: &SimpleCommand) -> (bool, bool) {
    let (mut remote, mut served) = (false, false);
    for word in cmd.words.iter().skip(1) {
        let text = word.text.as_str();
        match text {
            "--" => break,
            "--remote-name" | "--remote-name-all" => remote = true,
            "--remote-header-name" => served = true,
            _ if text.starts_with('-') && !text.starts_with("--") => {
                for letter in text.chars().skip(1) {
                    match letter {
                        'O' => remote = true,
                        'J' => served = true,
                        _ if CURL_VALUES.contains(letter) => break,
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    (remote, served)
}

/// Whether curl's `cmd` reads `{}` and `[]` in its URLs as they are: `-g`, `--globoff`.
fn curl_globoff(cmd: &SimpleCommand) -> bool {
    for word in cmd.words.iter().skip(1) {
        let text = word.text.as_str();
        match text {
            "--" => break,
            "--globoff" => return true,
            _ if text.starts_with('-') && !text.starts_with("--") => {
                for letter in text.chars().skip(1) {
                    match letter {
                        'g' => return true,
                        _ if CURL_VALUES.contains(letter) => break,
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    false
}

/// The URLs among the words of curl's or wget's `cmd`: the words that hold `://`, or an
/// expansion, other than an option's value.
fn fetched(cmd: &SimpleCommand) -> Vec<&Word> {
    let mut out = Vec::new();
    let mut value_next = false;
    for word in cmd.words.iter().skip(1) {
        let text = word.text.as_str();
        if std::mem::take(&mut value_next) {
            continue;
        }
        if text.starts_with("--") {
            value_next = !text.contains('=') && CURL_LONG_VALUES.contains(&text);
            continue;
        }
        if text.starts_with('-') && text.len() > 1 {
            let letters: Vec<char> = text.chars().skip(1).collect();
            let at = letters.iter().position(|c| CURL_VALUES.contains(*c));
            value_next = at.is_some_and(|at| at + 1 == letters.len());
            continue;
        }
        if word.dynamic || text.contains("://") {
            out.push(word);
        }
    }
    out
}

/// The names a download of each URL `cmd` fetches takes ([`url_name`]): any where `any`, or where
/// the URL is one the hook cannot read or, where `globs`, a pattern that stands for many; `folder`
/// for a URL that ends with `/`, else none.
fn download_names(cmd: &SimpleCommand, any: bool, globs: bool, folder: Option<&str>) -> Vec<Word> {
    let many = |url: &Word| globs && url.text.contains(['{', '[']);
    let name = |url: &Word| match any || url.dynamic || many(url) {
        true => Some(ANY_NAME.to_string()),
        false => url_name(&url.text).or_else(|| folder.map(str::to_string)),
    };
    let names = fetched(cmd).into_iter().filter_map(name);
    names.map(|n| Word::spelled(&n)).collect()
}

/// The name curl's `-O` and wget give a download of `url`: the last part of its path, without
/// its query or fragment. `None` where it ends with `/` or has no path.
fn url_name(url: &str) -> Option<String> {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let rest = rest.split(['?', '#']).next().unwrap_or_default();
    let (_, path) = rest.split_once('/')?;
    let name = path.rsplit('/').next().unwrap_or_default();
    (!name.is_empty()).then(|| name.to_string())
}

/// Where downloads named `names` land with no folder given: in the folder the command runs in,
/// a name the line does not give among them.
fn downloaded(names: Vec<Word>) -> Vec<Target> {
    let (any, named): (Vec<Word>, Vec<Word>) = names.into_iter().partition(|w| w.text == ANY_NAME);
    let mut out: Vec<Target> = named.into_iter().map(Target::Path).collect();
    if !any.is_empty() {
        out.push(Target::Into(Word::spelled("."), any));
    }
    out
}

/// The word after a directory flag (`-P DIR`).
fn dir_flag<'a>(cmd: &'a SimpleCommand, names: &[&str]) -> Option<&'a Word> {
    cmd.words
        .iter()
        .enumerate()
        .find_map(|(i, w)| {
            names
                .contains(&w.text.as_str())
                .then(|| cmd.words.get(i + 1))
        })
        .flatten()
}

/// The interpreter code of a command line: what `-c` and `-e` carry, and what standard input
/// feeds.
fn code(parsed: &shell::Parsed) -> Vec<&str> {
    let mut out: Vec<&str> = parsed.stdin_code.iter().map(String::as_str).collect();
    for cmd in &parsed.commands {
        let Some(at) = shell::interpreter_at(&cmd.words) else {
            continue;
        };
        out.extend(
            cmd.words
                .iter()
                .skip(at + 1)
                .map(|w| w.text.as_str())
                .filter(|t| names_ssh(t)),
        );
    }
    out
}

/// Whether `code` names `.ssh` or an [`ssh_name`] a link may lead into it.
fn names_ssh(code: &str) -> bool {
    let lower = code.to_ascii_lowercase();
    let names = [
        ".ssh",
        "authorized_keys",
        "id_",
        "environment",
        "config",
        "/rc",
    ];
    names.iter().any(|name| lower.contains(name))
}

/// `quoted`, a path in code, with a leading `~/`, `$HOME` or temporary-folder variable filled in.
fn filled(quoted: &str, home: &Path) -> PathBuf {
    let temp = std::env::var("TMPDIR").ok();
    let vars = [
        ("~/", Some(home.to_string_lossy().into_owned() + "/")),
        ("${HOME}", Some(home.to_string_lossy().into_owned())),
        ("$HOME", Some(home.to_string_lossy().into_owned())),
        ("${TMPDIR}", temp.clone()),
        ("$TMPDIR", temp),
    ];
    for (var, value) in vars {
        if let (Some(rest), Some(value)) = (quoted.strip_prefix(var), value) {
            return PathBuf::from(format!("{value}{rest}"));
        }
    }
    PathBuf::from(quoted)
}

/// The files in `~/.ssh` that `code` gives a call that writes, as it spells them.
fn code_written(code: &str, homes: &[PathBuf]) -> Vec<(String, PathBuf)> {
    if !names_ssh(code) {
        return Vec::new();
    }
    let home = homes
        .first()
        .cloned()
        .unwrap_or_else(|| PathBuf::from("/home/user"));
    let joined = names_home(code);
    let file = |quoted: &str| -> Option<PathBuf> {
        let Some(at) = quoted.find(".ssh/") else {
            // A file with an ssh name through a link to `~/.ssh`, as the shell fills in its
            // variables before the code runs.
            let name = Path::new(quoted).file_name()?.to_string_lossy();
            if !ssh_name(&name) {
                return None;
            }
            let real = resolved(&filled(quoted, &home))?;
            return classify(&real, homes).map(|_| real);
        };
        let (before, rest) = quoted.split_at(at);
        // `'~/.ssh/x'`, and what the code puts behind the home: `homedir() + '/.ssh/x'`,
        // `f'{home}/.ssh/x'`.
        let path = match before {
            "~/" => home.join(rest),
            "" | "/" if joined => home.join(rest),
            _ if joined && before.ends_with("}/") => home.join(rest),
            _ => PathBuf::from(quoted),
        };
        classify(&path, homes).map(|_| path)
    };
    codeuse::taken(code, &|quoted| file(quoted).is_some())
        .into_iter()
        .filter(|(_, call)| writes(call))
        .filter_map(|(quoted, _)| file(&quoted).map(|path| (quoted, path)))
        .collect()
}

/// Calls that write, move or remove the file they are given, and what each is made on; none when that
/// does not matter (lowercase).
const WRITERS: &[(&str, &[&str])] = &[
    ("writefile", &[]),
    ("writefilesync", &[]),
    ("appendfile", &[]),
    ("appendfilesync", &[]),
    ("createwritestream", &[]),
    ("file_put_contents", &[]),
    ("unlink", &[]),
    ("unlinksync", &[]),
    ("rmsync", &[]),
    ("renamesync", &[]),
    ("truncatesync", &[]),
    ("truncate", &["os", "fs", "file"]),
    ("write_text", &["path"]),
    ("write_bytes", &["path"]),
    ("touch", &["path"]),
    ("replace", &["os", "path"]),
    (
        "rename",
        &["", "os", "fs", "fsp", "promises", "file", "path"],
    ),
    ("remove", &["", "os"]),
    ("rm", &["", "fs", "fsp", "promises", "fileutils"]),
    ("rm_f", &["fileutils"]),
    ("move", &["", "shutil"]),
    ("mv", &["", "fileutils"]),
    ("delete", &["file"]),
    ("write", &["file", "io"]),
    ("binwrite", &["file", "io"]),
];

/// Calls whose second argument is the file they write (lowercase).
const COPIERS: &[&str] = &[
    "copy",
    "copy2",
    "copyfile",
    "copyfilesync",
    "cp",
    "cpsync",
    "symlink",
    "symlinksync",
    "link",
    "linksync",
];

/// Whether `call` writes, moves or removes the file it takes.
fn writes(call: &Call) -> bool {
    if call.name.ends_with("open") {
        return opens_to_write(&call.arguments);
    }
    let named = WRITERS.iter().any(|(name, receivers)| {
        call.name == *name && (receivers.is_empty() || receivers.contains(&call.receiver.as_str()))
    });
    named || (call.argument > 0 && COPIERS.contains(&call.name.as_str()))
}

/// Whether the `arguments` of an `open` hold a mode that writes.
fn opens_to_write(arguments: &str) -> bool {
    let mut modes = arguments.split(['\'', '"', '`']).map(str::trim);
    modes.any(|mode| {
        mode.starts_with('>')
            || mode.starts_with("+<")
            || (mode.len() <= 4
                && mode.chars().all(|c| "rwaxbtu+".contains(c))
                && mode.chars().any(|c| "wax+".contains(c)))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn homes() -> Vec<PathBuf> {
        vec![PathBuf::from("/home/u")]
    }

    #[test]
    fn a_copy_takes_the_names_the_line_shows_else_the_worst() {
        let env = |k: &str| (k == "TMPDIR").then(|| "/tmp/t".to_string());
        let home = PathBuf::from("/home/u");
        let scope = Scope::new(&env, Some(&home), None, Path::new("/srv/p"), true);
        let names = |source: &str| {
            let parsed = shell::parse(&format!("cp {source} d/"));
            let cp = parsed
                .commands
                .iter()
                .find(|c| c.program() == "cp")
                .unwrap();
            names_of(&cp.words[1..2], &scope)
        };
        assert_eq!(names("a/known_hosts"), ["known_hosts"]);
        assert_eq!(names("\"$TMPDIR\"/a/k"), ["k"]);
        assert_eq!(names("'a/*'"), ["*"]);
        assert_eq!(names("a/"), [WORST_NAME, "a"]);
        assert_eq!(names("a/."), [WORST_NAME, "a"]);
        assert_eq!(names("."), [WORST_NAME]);
        assert_eq!(names("a/*"), [WORST_NAME, "*"]);
        assert_eq!(names("\"$(cat list)\""), [WORST_NAME]);
        assert_eq!(names("{}"), [WORST_NAME, "{}"]);
    }

    /// Which files of `~/.ssh` the last word of the `cp` or `rm` in `line`, a word of this `kind`
    /// with names the hook cannot know, may be.
    fn guessed(line: &str, kind: WordFor) -> Vec<String> {
        let home = PathBuf::from("/home/u");
        let env = |k: &str| (k == "HOME").then(|| "/home/u".to_string());
        let scope = Scope::new(&env, Some(&home), None, Path::new("/srv/p"), true);
        let parsed = shell::parse(line);
        let mut commands = parsed.commands.iter();
        let command = commands.find(|c| matches!(c.program().as_str(), "cp" | "rm"));
        let word = command.unwrap().words.last().unwrap();
        let worst = [home.clone(), PathBuf::from("/srv/p"), PathBuf::from("/")];
        let line = LineNames::of(&parsed);
        let places = unknown_places(word, kind, &scope, &homes(), &worst, &line);
        let mut there: Vec<String> = places
            .iter()
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .map(|p| p.trim_end_matches('/').to_string())
            .filter(|p| p.starts_with("/home/u/.ssh"))
            .collect();
        there.sort();
        there.dedup();
        there
    }

    /// Names the hook cannot know reach `~/.ssh` only where the line spells some of it, or where
    /// the one there is may be anything; a part's own text counts.
    #[test]
    fn names_no_one_knows_reach_ssh_only_through_a_part_spelled_out() {
        let none: [&str; 0] = [];
        let into = |named: bool| WordFor::Folder { named };
        for folder in [
            "\"$SAS_A/$SAS_B\"",
            "\"$SAS_A/$SAS_B\"/",
            "\"$SAS_A/$SAS_B/$SAS_C\"",
            "\"$SAS_A/$(date +%F)\"",
            "\"$SAS_A/$SAS_B/app\"",
            "\"$SAS_A/build-$SAS_B\"",
            "\"$SAS_A/$SAS_B-v2\"",
            "\"$SAS_A-build/$SAS_B\"",
            "\"app-$SAS_A/$SAS_B\"",
            "~/app-$SAS_B",
            "/home/$SAS_A/$SAS_B",
            "\"$SAS_A/$SAS_B/config\"",
            "~/$SAS_A/$SAS_B",
            "~/$SAS_B",
            "~/\"$(date +%F)\"",
            "\"$SAS_A/$(cat a.txt)\"",
        ] {
            let got = guessed(&format!("cp x {folder}"), into(false));
            assert_eq!(got, none, "{folder}");
        }
        for line in [
            "D=$(date +%F); cp x ~/$D",
            "D=$(basename \"$SAS_A\"); cp x ~/$D/",
            "for d in app site; do cp x ~/$d; done",
        ] {
            assert_eq!(guessed(line, into(false)), none, "{line}");
        }
        for line in ["D=$(cat d.txt); cp x ~/$D", "read -r D < d.txt; cp x ~/$D"] {
            assert_eq!(guessed(line, into(false)), ["/home/u/.ssh"], "{line}");
        }
        for file in [
            "\"$SAS_A/$SAS_B/$SAS_C\"",
            "\"$SAS_A/$SAS_B/notes.txt\"",
            "\"$SAS_A/$SAS_B/config\"",
            "~/$SAS_A/$SAS_B",
            "~/app-$SAS_A/$SAS_B",
            "~/$SAS_B/notes.txt",
            "~/$SAS_B/config",
        ] {
            assert_eq!(
                guessed(&format!("rm {file}"), WordFor::File),
                none,
                "{file}"
            );
        }
        for (folder, named) in [
            ("~/$(cat d.txt)", false),
            ("\"$(cat a.txt)/$(cat b.txt)\"", false),
            ("~/$SAS_B", true),
            ("~/.s$SAS_B", false),
            ("\"$SAS_A/.ssh\"", false),
            ("\"$SAS_A/.S$SAS_B\"", false),
            ("\"$SAS_A/$(echo .ssh)\"", false),
            ("\"$SAS_A/$SAS_B\"", true),
        ] {
            let got = guessed(&format!("cp x {folder}"), into(named));
            assert_eq!(got, ["/home/u/.ssh"], "{folder}");
        }
        for (file, name) in [
            ("~/.ssh/$SAS_C", "authorized_keys"),
            ("~/$SAS_B/authorized_keys", "authorized_keys"),
            ("\"$SAS_A/.ssh/$SAS_C\"", "authorized_keys"),
            ("\"$SAS_A/.s$SAS_B/$SAS_C\"", "authorized_keys"),
            ("\"$SAS_A/$SAS_B/authorized_keys\"", "authorized_keys"),
            ("\"$SAS_A/$SAS_B/auth$SAS_C\"", "authorized_keys"),
            ("\"$SAS_A/$SAS_B/id_ed25519\"", "id_ed25519"),
            ("\"$SAS_A/$SAS_B/id_$SAS_C\"", "authorized_keys"),
            ("~/.ssh/deploy-$SAS_C", "authorized_keys"),
            ("~/$(cat d.txt)/notes-$SAS_C", "notes-*"),
        ] {
            let got = guessed(&format!("rm {file}"), WordFor::File);
            assert_eq!(got, [format!("/home/u/.ssh/{name}")], "{file}");
        }
        // Below a spelled `~/.ssh` such names stay in it.
        assert!(!guessed("rm ~/.ssh/x/$SAS_A/$SAS_B", WordFor::File).is_empty());
        // A key `ssh-keygen` makes has its own name, unless that may be anything.
        for (key, name) in [
            ("~/.ssh/id_$SAS_C", "id_*"),
            ("~/.ssh/$SAS_C", "*"),
            ("~/.ssh/$(cat n.txt)", "authorized_keys"),
        ] {
            let got = guessed(&format!("rm {key}"), WordFor::Key);
            assert_eq!(got, [format!("/home/u/.ssh/{name}")], "{key}");
        }
        let env = |_: &str| None;
        let scope = Scope::new(&env, None, None, Path::new("/srv/p"), true);
        for (source, want) in [
            ("keys/authorized_keys", true),
            ("keys/id_*", true),
            ("\"keys/id_$SAS_A\"", true),
            ("\"keys/auth$SAS_A\"", true),
            ("dist/*", false),
            ("\"$SAS_A\"", false),
            ("src/config", false),
            ("a.json", false),
        ] {
            let parsed = shell::parse(&format!("cp {source} d/"));
            let sources = &parsed.commands[0].words[1..2];
            assert_eq!(name_a_key(sources, &scope), want, "{source}");
        }
    }

    #[test]
    fn files_by_kind() {
        let h = homes();
        let kind = |p: &str| classify(Path::new(p), &h);
        assert_eq!(kind("/home/u/.ssh/authorized_keys"), Some(Kind::Login));
        assert_eq!(kind("/home/u/.ssh/Config"), Some(Kind::Config));
        assert_eq!(kind("/home/u/.ssh/config.d/work"), Some(Kind::Config));
        assert_eq!(kind("/root/.ssh/rc"), Some(Kind::Login));
        assert_eq!(kind("/Users/v/.ssh/environment"), Some(Kind::Login));
        assert_eq!(kind("/home/u/.ssh/id_ed25519"), Some(Kind::Other));
        assert_eq!(kind("/home/u/.ssh/id_ed25519.pub"), Some(Kind::Other));
        for none in [
            "/home/u/.ssh/known_hosts",
            "/home/u/.ssh/known_hosts.old",
            "/home/u/.ssh",
            "/srv/proj/.ssh/config",
            "/home/u/proj/.ssh/config",
        ] {
            assert_eq!(kind(none), None, "{none}");
        }
    }

    #[test]
    fn a_login_file_is_denied_at_every_tier_and_a_new_file_from_medium() {
        let h = homes();
        let deny = |p: &str, change: Change, tier: Tier| {
            judge(p, Path::new(p), change, &h, tier).is_some()
        };
        for tier in [Tier::Off, Tier::Relaxed, Tier::Medium, Tier::High] {
            let strict = tier >= Tier::Medium;
            let auth = "/home/u/.ssh/authorized_keys";
            assert!(deny(auth, Change::Write, tier) && deny(auth, Change::Remove, tier));
            // `/home/u` does not exist: a key made there, a first `config`.
            for new in ["/home/u/.ssh/id_work", "/home/u/.ssh/config"] {
                assert_eq!(deny(new, Change::Write, tier), strict, "{new}");
            }
            assert!(!deny("/home/u/.ssh/known_hosts", Change::Write, tier));
        }
    }

    #[test]
    fn settings_that_run_a_program() {
        for text in [
            "Host x\n  ProxyCommand nc %h %p\n",
            "proxycommand=nc %h %p",
            "ProxyCommand = \"nc %h %p\"",
            "Host *\n\tLocalCommand /tmp/x\n",
            "PermitLocalCommand yes",
            "Match host a exec \"touch /tmp/x\"",
            "Match !exec \"x\" host a",
            "KnownHostsCommand /tmp/x",
            "PKCS11Provider /tmp/x.so",
            "Include /tmp/x",
            "Include ~/Developer/app/ssh_config",
            "Include ../../tmp/x",
            "Include C:/Users/me/ssh_config",
            r"Include \\host\share\ssh_config",
        ] {
            assert_eq!(programs(text).len(), 1, "{text}");
            assert!(mentions_program(text), "{text}");
        }
        for text in [
            "",
            "# ProxyCommand nc %h %p",
            "Host gh-work\n  HostName github.com\n  User git\n  IdentityFile ~/.ssh/id_work\n",
            "Host *\n  AddKeysToAgent yes\n  UseKeychain yes\n  ServerAliveInterval 60\n",
            "Host a\n  ProxyJump bastion\n  ProxyCommand none\n",
            "PermitLocalCommand no",
            "Match host a user b",
            "Include config.d/*",
            "Include ~/.ssh/config.d/*",
        ] {
            assert!(programs(text).is_empty(), "{text}");
        }
    }

    #[test]
    fn hosts_that_a_rewrite_drops() {
        let before = "Host a\n  User x\nHost b c\n";
        assert!(loses_hosts(before, ""));
        assert!(loses_hosts(before, "Host new\n"));
        assert!(!loses_hosts(before, "Host a\n"));
        assert!(!loses_hosts(before, "# x\nhost b c\n  User y\n"));
        assert!(!loses_hosts("# nothing\n", "Host new\n"));
        assert!(!mentions_program("sed -i '1i Include config.d/*' f"));
        assert!(mentions_program("sed -i '1i Include /tmp/x' f"));
    }

    /// A copy from another machine writes here, under the last part of its path there; one to another
    /// machine writes nothing here.
    #[test]
    fn a_copy_from_another_machine_is_a_write() {
        let writes = |line: &str| -> Vec<String> {
            let parsed = shell::parse(line);
            let written = written(&parsed.commands[0]).into_iter();
            written.map(|(target, _)| target.shown()).collect()
        };
        assert_eq!(writes("scp host:a/k l/x"), ["l/x", "l/x/k"]);
        assert_eq!(writes("rsync -a me@host:a/k l"), ["l", "l/k"]);
        assert_eq!(writes("scp a/k l"), ["l", "l/k"]);
        assert!(writes("scp a/k host:l").is_empty());
        assert!(writes("rsync -a a/ host:l/").is_empty());
    }

    /// A `..` that steps back from a folder that is not there, after typed code that names no way to make a
    /// link, is back in the folder the line runs in: code that hides one could make the copy itself.
    #[test]
    fn a_step_back_after_typed_code_is_to_the_folder_it_spells() {
        let proj = std::fs::canonicalize(std::env::temp_dir()).unwrap();
        let decided = |line: &str, tier: Tier| {
            let line = format!("python3 -c 'print(1)' && {line}");
            decide_bash(&line, &proj, &Policy::default(), tier).is_some()
        };
        let contents = "cp -r dist/. not-there-yet/..";
        assert!(!decided(contents, Tier::Relaxed));
        assert!(!decided(contents, Tier::Medium));
        // On Windows a `..` steps back by the text alone, so no link leads it anywhere.
        let spelled = "cp k.txt not-there-yet/../authorized_keys";
        assert!(!decided(spelled, Tier::Medium));
        let link =
            "ln -s \"$(cat t.txt)\" not-there-yet && cp k.txt not-there-yet/../authorized_keys";
        assert_eq!(decided(link, Tier::Relaxed), !cfg!(windows));
    }

    /// The folder an unpacker is given is there before it unpacks: no link of its archive is on the way to it. What
    /// another command of the line unpacks or links may be.
    #[test]
    fn an_unpackers_own_folder_is_no_link_it_unpacks() {
        let proj = std::fs::canonicalize(std::env::temp_dir()).unwrap();
        let decided =
            |line: &str| decide_bash(line, &proj, &Policy::default(), Tier::Medium).is_some();
        for line in [
            "mkdir -p not-there/a/b && tar -xzf x.tgz -C not-there/a/b",
            "tar -C /not-there/local -xzf go.tgz",
            "rm -rf /not-there/local/go && tar -C /not-there/local -xzf go.tgz",
            "mkdir -p not-there/a/b && unzip -q x.zip -d not-there/a/b",
            "for f in *.tgz; do tar -xzf $f -C not-there/a/b; done",
        ] {
            assert!(!decided(line), "{line}");
        }
        for line in [
            "tar -xzf x.tgz && tar -xzf y.tgz -C not-there/a/b",
            "ln -s ~/.ssh not-there && tar -xzf x.tgz -C not-there/a",
            "tar -xzf x.tgz -C ~/.ssh",
        ] {
            assert!(decided(line), "{line}");
        }
    }

    /// A delete or a move of a link takes the link, not the file in `~/.ssh` it leads to; through a
    /// linked folder, and with a slash after the link, it takes what is there.
    #[cfg(unix)]
    #[test]
    fn a_delete_or_a_move_of_a_link_takes_the_link_alone() {
        use std::os::unix::fs::symlink;
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let base =
            std::env::temp_dir().join(format!("sshdir-links-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&base).unwrap();
        let base = std::fs::canonicalize(&base).unwrap();
        let (home, proj, t) = (base.join("home"), base.join("proj"), base.join("t"));
        for dir in [&home.join(".ssh"), &proj.join("d"), &t] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let key = home.join(".ssh/id_ed25519");
        std::fs::write(&key, "x\n").unwrap();
        std::fs::write(home.join("dotconfig"), "Host x\n").unwrap();
        symlink(home.join("dotconfig"), home.join(".ssh/config")).unwrap();
        symlink(&key, t.join("keyl")).unwrap();
        symlink(home.join(".ssh"), t.join("sshl")).unwrap();
        let homes = [home.clone()];
        let refused = |line: &str| {
            let line = line.replace("T/", &format!("{}/", t.display()));
            let env = |_: &str| None;
            let parsed = shell::parse(&line);
            let start = Scope::new(&env, Some(&home), None, &proj, true);
            let links = targets::line_links(&parsed, &start);
            let known = Line {
                homes: &homes,
                worst: &homes,
                names: &LineNames::of(&parsed),
                links: &links,
                made: &secretpath::Made::with_links(&parsed, links.clone()),
                own: None,
                read: &LineLinks::default(),
            };
            let mut found = false;
            targets::walk(&parsed, start, &mut |cmd, _, scope| {
                for (target, change) in written(cmd) {
                    let files = target.all_files(scope, &known);
                    let mut files = files.iter();
                    found |= files.any(|f| judge("x", f, change, &homes, Tier::Relaxed).is_some());
                }
            });
            found
        };
        for line in [
            "rm T/keyl",
            "rm -f T/key*",
            "unlink T/keyl",
            "cd T/ && rm keyl",
            "mv T/keyl d/k",
            "mv T/keyl T/old",
            "rm -rf T/sshl",
        ] {
            assert!(!refused(line), "{line}");
        }
        for line in [
            "rm T/sshl/id_ed25519",
            "rm T/sshl/id_*",
            "mv T/sshl/id_ed25519 d/x",
            "rm ~/.ssh/id_ed25519",
            "rm ~/.ssh/config",
            "mv README.md T/keyl",
            "cp README.md T/keyl",
            "truncate -s 0 T/keyl",
            "shred T/keyl",
        ] {
            assert!(refused(line), "{line}");
        }
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn write_positions() {
        let parsed = shell::parse("cp -t ~/.ssh a b && mv x ~/.ssh/config && dd of=/y");
        let shown: Vec<(String, Change)> = parsed
            .commands
            .iter()
            .flat_map(written)
            .map(|(t, change)| (t.shown(), change))
            .collect();
        for (file, change) in [
            ("~/.ssh/a", Change::Write),
            ("~/.ssh/config", Change::Write),
            ("x", Change::Remove),
            ("/y", Change::Write),
        ] {
            assert!(shown.contains(&(file.to_string(), change)), "{shown:?}");
        }
        assert_eq!(parsed.commands[0].program(), "cp");
    }

    #[test]
    fn code_that_writes() {
        let h = homes();
        let files = |code: &str| code_written(code, &h).len();
        for code in [
            "open('/home/u/.ssh/config','a').write('x')",
            "open(os.path.expanduser('~/.ssh/authorized_keys'), 'a').write(k)",
            "fs.appendFileSync(os.homedir()+'/.ssh/authorized_keys','k')",
            "fs.appendFileSync(path.join(os.homedir(), '.ssh/authorized_keys'), 'k')",
            "fs.writeFileSync(`${os.homedir()}/.ssh/rc`, 'x')",
            "Path('~/.ssh/rc').expanduser().write_text('x')",
            "p = os.path.expanduser('~/.ssh/authorized_keys')\nwith open(p, 'a') as f:\n    f.write(k)",
            "shutil.copy('k.pub', '/home/u/.ssh/authorized_keys')",
            "os.remove('/home/u/.ssh/id_rsa')",
            "File.write(File.expand_path('~/.ssh/rc'), 'x')",
        ] {
            assert!(files(code) > 0, "{code}");
        }
        for code in [
            "print(open('/home/u/.ssh/config').read())",
            "open('/home/u/.ssh/known_hosts','a').write('x')",
            "open('out','w').write(open(os.path.expanduser('~/.ssh/id_rsa.pub')).read())",
            "shutil.copy('/home/u/.ssh/config', '/tmp/x')",
            "p = 'tests/a.rs'\ns = open(p).read() + \"cat '~/.ssh/authorized_keys'\"\nopen(p, 'w').write(s)",
            "rows.append('~/.ssh/authorized_keys')\nopen('f', 'w').write(str(rows))",
            "s = '''\nopen('/home/u/.ssh/rc', 'w')\n'''\nopen('f', 'w').write(s)",
        ] {
            assert_eq!(files(code), 0, "{code}");
        }
    }
}

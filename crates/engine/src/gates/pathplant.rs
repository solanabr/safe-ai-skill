//! The PATH guard: a file named like a system tool, put in a folder the user can change that comes
//! before the system's folders in PATH, runs in place of the system's tool wherever a shell looks
//! that name up. A Bash line that writes such a file, or gives one execute permission, is asked
//! about at Relaxed (refused headless) and refused at Medium and High; Off decides nothing.
//!
//! - **At Relaxed** only a file named like one of [`RUN_ALL_THE_TIME`], whose name the line spells
//!   out, and which is no program installed already ([`counts_at_relaxed`]):
//!   `cp evil.sh ~/.local/bin/git`, `curl … -o ~/.local/bin/ssh`. A name the hook cannot read, or
//!   reads only in a listing or a pattern, says nothing there; nor does a link to an installed program
//!   (`ln -sf /opt/homebrew/bin/gsed ~/.local/bin/sed`), or a project's own venv and
//!   `node_modules/.bin`.
//! - **The folders:** the entries of the PATH a command sees that come before the first system
//!   folder (`/bin`, `/usr/bin`, `/sbin`, `/usr/sbin`) and that the user can change, and for a
//!   relative or empty entry the folder the command runs in ([`trusted::user_folders_ahead`]). What
//!   the line itself puts in PATH counts, zsh's `path=(…)`, `path[1]=…` and `path[1,0]=(…)` too. A
//!   written file's folder counts as spelled and where its links lead.
//! - **The names:** every program in the system folders, listed once a run, and only when a line
//!   writes into such a folder; in other letters' case too where the folder's volume ignores case,
//!   as macOS's do.
//! - **The writes:** where the ssh guard's reader finds a command writes a file
//!   ([`sshdir::written`]): a copy, move, install or link (read by [`super::copyargs`]), `rsync`,
//!   `ditto`, `tee`, `dd of=`, `curl -o` and `-O`, `wget` and the like; a redirect; and `chmod`
//!   giving execute permission, with `-R` to the files of each folder ahead within what it is
//!   given, and with `--reference` as if it did. A folder whose files a copy takes is listed
//!   ([`MAX_LISTED`] names at most), and so is the one folder that `cp -R`, `mv` or `ln -s` makes
//!   into a PATH folder that is not there yet; a name the hook cannot read, a folder it cannot
//!   list, a download the server names and curl's URL patterns (`{a,b}`, `[1-9]`) count as any
//!   system tool's.
//!
//! What the hook does not see: a file that a program the line runs writes under a name the line
//! does not give (a package manager, a build tool, a script, an archive unpacked there) or gives
//! in an option this guard does not know ([`output_option`] has the few it does) or in typed code;
//! what `xargs`, `parallel` and a finder run on names the hook cannot read (`git ls-files | xargs
//! chmod +x`); and a PATH the shell's startup files set differently from the hook's or that it cannot
//! read (one a sourced file sets, `path[$i]=…`).

use std::cell::OnceCell;
use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use crate::context::shell::{self, SimpleCommand, Word};
use crate::gate::Verdict;
use crate::gates::bash::{glob_match, MAX_PARSE_BYTES};
use crate::gates::copyargs::{self, Dest};
use crate::gates::finddelete::{self, Finder, Pick};
use crate::gates::sshdir::{self, Change, Named, Target};
use crate::gates::unknowns::LineNames;
use crate::gates::{secretpath, targets, trusted};
use crate::headless::{self, Unattended};
use crate::policy::tier::{Tier, TierContext};
use crate::policy::Policy;

/// Most entries read from one system folder.
const MAX_TOOLS: usize = 8192;

/// Most names read from a folder whose files a command copies or makes runnable; past them, any.
const MAX_LISTED: usize = 4096;

/// Programs whose command line may write a file into a folder or make one runnable.
const WRITERS: &[&str] = &[
    "cp", "mv", "install", "ln", "rsync", "ditto", "scp", "tee", "sponge", "dd", "curl", "wget",
    "aria2c", "openssl", "go", "cc", "gcc", "g++", "c++", "clang", "clang++", "rustc", "chmod",
    "gcp", "gmv", "ginstall", "gln", "gtee", "gdd", "gchmod",
];

/// The tools whose name counts at Relaxed: the ones that shells, agents and hooks run all the time, or
/// that see secrets. Short on purpose: the system has a thousand names, and many are words people give
/// scripts of their own (`log`, `test`, `open`, `install`) or tools they replace with a newer one (`jq`,
/// `make`). From Medium up every one counts.
const RUN_ALL_THE_TIME: &[&str] = &[
    "awk",
    "basename",
    "bash",
    "cat",
    "chgrp",
    "chmod",
    "chown",
    "codesign",
    "cp",
    "crontab",
    "curl",
    "cut",
    "dash",
    "date",
    "dd",
    "df",
    "dirname",
    "doas",
    "du",
    "echo",
    "env",
    "find",
    "git",
    "gpg",
    "grep",
    "head",
    "id",
    "launchctl",
    "ln",
    "ls",
    "mkdir",
    "mktemp",
    "mv",
    "openssl",
    "perl",
    "printf",
    "pwd",
    "python",
    "python3",
    "readlink",
    "realpath",
    "rm",
    "rmdir",
    "rsync",
    "ruby",
    "scp",
    "security",
    "sed",
    "sftp",
    "sh",
    "sleep",
    "sort",
    "ssh",
    "ssh-add",
    "ssh-agent",
    "ssh-keygen",
    "stat",
    "su",
    "sudo",
    "tail",
    "tar",
    "tee",
    "touch",
    "tr",
    "uname",
    "uniq",
    "unzip",
    "wc",
    "wget",
    "whoami",
    "xargs",
    "zip",
    "zsh",
];

/// The folders an installed program is in, by name.
const PROGRAM_FOLDERS: &[&str] = &["bin", "sbin", "libexec", "shims", "gnubin"];

/// The folders in a home that tools install programs below, beside those whose name starts with a dot
/// (`~/.cargo`, `~/.pyenv`): Go's, macOS's and conda's.
const HOME_TOOL_FOLDERS: &[&str] = &["go", "Library", "miniconda3", "anaconda3", "miniforge3"];

/// A file named like a system tool that a command puts, or makes runnable, ahead of the system's
/// folders in PATH.
#[derive(Debug, Clone)]
struct Planted {
    /// The file as the command spells it.
    shown: String,
    /// What the command does to it.
    verb: &'static str,
    /// The system tool it is named like; `None` for files whose names the hook cannot read, any
    /// of which may be one.
    tool: Option<String>,
    /// The PATH folder it is in.
    folder: PathBuf,
}

/// A file a command writes or makes runnable, or a folder it does that in.
#[derive(Debug, Clone)]
struct Place {
    /// As the command spells it.
    shown: String,
    /// Where it lands.
    path: PathBuf,
    /// What the command does to it.
    verb: &'static str,
    /// The line gives its name, not a listing or a pattern.
    spelled: bool,
}

impl Place {
    fn new(shown: &str, path: PathBuf, verb: &'static str, spelled: bool) -> Place {
        Place {
            shown: shown.to_string(),
            path,
            verb,
            spelled,
        }
    }
}

/// The forms the command `cmd` of the line `parsed`, which sees `scope`, runs in: itself, and where a
/// launcher runs it or it is a finder, with what is known of the names it is handed.
///
/// What `xargs` and `find -exec` run ends in a marker for what they may add ([`MARKERS`]), which would
/// be the place a copy goes to: without it `cp x ~/bin/git` is what `echo git | xargs -I{} cp x ~/bin/{}`
/// runs. The `{}` of a finder is a file with a name its tests ask for ([`picked`]).
fn forms(
    parsed: &shell::Parsed,
    cmd: &SimpleCommand,
    scope: &targets::Scope,
    tier: Tier,
) -> Vec<SimpleCommand> {
    let mut out = vec![cmd.clone()];
    let marker = cmd.words.last().filter(|w| w.dynamic);
    let marker = marker.filter(|w| MARKERS.contains(&w.text.as_str()));
    let holds = |cmd: &SimpleCommand| cmd.words.iter().any(|w| w.text.contains("{}"));
    let mut bare = cmd.clone();
    if marker.is_some() {
        bare.words.pop();
        // A copy of `{}` into a folder is judged by its finder, which has the names.
        let into = copyargs::copy_args(&bare).and_then(|copy| copy.dest);
        let into = match into {
            Some(Dest::Into(_)) => true,
            Some(Dest::Last(word) | Dest::File(word)) => {
                let paths = scope.paths(&word);
                word.text.ends_with('/') || paths.iter().any(crate::localfs::is_dir)
            }
            None => false,
        };
        if !(into && holds(&bare)) {
            out.push(bare.clone());
        }
    }
    for handed in finddelete::handed(cmd, scope) {
        if let Some(run) = &handed.run {
            let files = picked(cmd, &handed.picks, scope, tier);
            out.extend(files.iter().filter_map(|file| filled(run, file)));
        }
    }
    let at = parsed.commands.iter().position(|c| std::ptr::eq(c, cmd));
    let before = at.and_then(|at| at.checked_sub(1));
    let feeds = before.filter(|at| parsed.streams_of(*at).is_some_and(|s| s.pipes_out));
    let feeds = feeds.and_then(|at| parsed.commands.get(at));
    if cmd.program() == "parallel" {
        out.extend(parallel_runs(cmd, feeds));
    }
    // `find … | xargs chmod +x`: what the finder before it prints.
    if let Some(finder) = marker.and(feeds) {
        let printed = finddelete::handed(finder, scope).into_iter();
        for handed in printed.filter(|handed| handed.run.is_none()) {
            let mut run = bare.words.clone();
            if !holds(&bare) {
                run.push(Word::spelled("{}"));
            }
            let files = picked(finder, &handed.picks, scope, tier);
            out.extend(files.iter().filter_map(|file| filled(&run, file)));
        }
    }
    out
}

/// The commands that the `parallel` `cmd` runs, each with one of the values the line gives it: after
/// `:::`, or as the lines that an `echo` or a `printf` before it (`fed`) prints. It hands a shell its
/// words joined, with a value for each `{}`, or at the end. Values out of a file (`::::`, `-a`) are not
/// read, and of several lists each value goes with every one of the others, up to [`MAX_RUNS`].
fn parallel_runs(cmd: &SimpleCommand, fed: Option<&SimpleCommand>) -> Vec<SimpleCommand> {
    let (command, fill) = targets::parallel_command(&cmd.words);
    let command: Vec<&str> = command.iter().map(|w| w.text.as_str()).collect();
    let mut lists: Vec<Vec<String>> = Vec::new();
    let mut read = false;
    for word in &cmd.words {
        match word.text.as_str() {
            ":::" | ":::+" => {
                lists.push(Vec::new());
                read = true;
            }
            "::::" | "::::+" => return Vec::new(),
            text if read => {
                if let Some(list) = lists.last_mut() {
                    list.push(text.to_string());
                }
            }
            _ => {}
        }
    }
    if lists.is_empty() {
        lists.extend(fed.and_then(printed_lines));
    }
    let mut runs: Vec<Vec<String>> = vec![Vec::new()];
    for list in &lists {
        let with = |run: &Vec<String>| {
            let run = run.clone();
            list.iter()
                .map(move |value| [run.clone(), vec![value.clone()]].concat())
        };
        runs = runs.iter().flat_map(with).take(MAX_RUNS).collect();
    }
    let line = |values: &Vec<String>| {
        let all = values.join(" ");
        let mut line = command.join(" ");
        let before = line.clone();
        for (at, value) in values.iter().enumerate() {
            line = line.replace(&format!("{{{}}}", at + 1), value);
        }
        line = line.replace(fill.as_deref().unwrap_or("{}"), &all);
        match line == before {
            true => format!("{line} {all}"),
            false => line,
        }
    };
    let runs = runs.iter().filter(|values| !values.is_empty());
    runs.flat_map(|values| shell::parse(&line(values)).commands)
        .collect()
}

/// Most commands of a `parallel` that are read.
const MAX_RUNS: usize = 64;

/// The lines that `cmd`, an `echo` or a `printf` of words the line spells out, prints.
fn printed_lines(cmd: &SimpleCommand) -> Option<Vec<String>> {
    let words: Vec<&str> = cmd.words.iter().skip(1).map(|w| w.text.as_str()).collect();
    if cmd.words.iter().any(|w| w.dynamic) {
        return None;
    }
    let text = match cmd.program().as_str() {
        "echo" => words.join(" "),
        "printf" => match words.as_slice() {
            // `printf '%s\n' git ssh`: the format once for each word.
            [format, values @ ..] if format.trim_end_matches("\\n") == "%s" => values.join("\n"),
            [text] => text.replace("\\n", "\n"),
            _ => return None,
        },
        _ => return None,
    };
    Some(text.lines().map(str::to_string).collect())
}

/// The file that `cmd` writes by an output option of its own, for programs most machines have: `openssl …
/// -out F`, `go build -o F`, a compiler's `-o F`.
fn output_option(cmd: &SimpleCommand) -> Option<Word> {
    let words = &cmd.words;
    let (name, attached) = match cmd.program().as_str() {
        "openssl" => ("-out", false),
        "go" if words.get(1).is_some_and(|w| w.text == "build") => ("-o", false),
        "cc" | "gcc" | "g++" | "c++" | "clang" | "clang++" | "rustc" => ("-o", true),
        _ => return None,
    };
    let at = words.iter().position(|w| match attached {
        true => w.text.starts_with(name),
        false => w.text == name || w.text.starts_with(&format!("{name}=")),
    })?;
    let rest = words[at].text.strip_prefix(name)?;
    match rest.is_empty() {
        true => words.get(at + 1).cloned(),
        false => Some(Word {
            text: rest.trim_start_matches('=').to_string(),
            ..words[at].clone()
        }),
    }
}

/// What a launcher may add to the command it runs, as the parse marks it.
const MARKERS: &[&str] = &["$XARGS", "$LAUNCHER"];

/// The files the finder `cmd` hands on by the names in `picks`, below its starts: right in one, and in
/// each folder ahead in PATH that is in one. A pattern stands for those of [`RUN_ALL_THE_TIME`] it
/// matches, from Medium up: of all the system's names `*.sh` matches one or two. With no name asked for,
/// `{}`: any.
fn picked(cmd: &SimpleCommand, picks: &[Pick], scope: &targets::Scope, tier: Tier) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for pick in picks {
        // Of a path, its last part.
        let (Pick::Name(asked) | Pick::Path(asked)) = pick;
        let name = asked.rsplit('/').next().unwrap_or_default();
        if !name.contains(['*', '?', '[', '\\']) {
            names.push(name.to_string());
        } else if tier >= Tier::Medium {
            let tools = RUN_ALL_THE_TIME
                .iter()
                .filter(|tool| glob_match(name, tool));
            names.extend(tools.map(|tool| tool.to_string()));
        }
    }
    if picks.is_empty() {
        return vec!["{}".to_string()];
    }
    if names.is_empty() {
        return Vec::new();
    }
    let starts = Finder::read(cmd).map(|finder| finder.start_words());
    let ahead = ahead(scope);
    let mut out: Vec<String> = Vec::new();
    for start in starts.iter().flatten().flat_map(|start| scope.paths(start)) {
        let inside = ahead.iter().filter(|folder| within(folder, &start));
        for folder in std::iter::once(&start).chain(inside) {
            out.extend(
                names
                    .iter()
                    .map(|name| folder.join(name).to_string_lossy().into_owned()),
            );
        }
    }
    out
}

/// The command a launcher runs with `words`, its `{}` the file `file`.
fn filled(words: &[Word], file: &str) -> Option<SimpleCommand> {
    let quoted = |w: &Word| match w.dynamic {
        true => w.text.clone(),
        false => {
            let text = w.text.replace("{}", file).replace('\'', "'\\''");
            match text.strip_prefix("~/") {
                Some(rest) => format!("~/'{rest}'"),
                None => format!("'{text}'"),
            }
        }
    };
    let line: Vec<String> = words.iter().map(quoted).collect();
    shell::parse(&line.join(" ")).commands.into_iter().next()
}

/// The verdict on a Bash `command` (see the module docs).
pub fn decide(command: &str, cwd: &Path, policy: &Policy, tier: Tier) -> Option<Verdict> {
    if tier == Tier::Off
        || command.len() > MAX_PARSE_BYTES
        || !shell::either_spelling(command, concerns)
    {
        return None;
    }
    let parsed = shell::parse(command);
    let env = |k: &str| std::env::var(k).ok();
    let homes = targets::session_homes();
    let home = homes.first().map(PathBuf::as_path);
    let root = crate::gates::envread::session_root(cwd);
    let start = targets::Scope::new(&env, home, root.as_deref(), cwd, true);
    let names = LineNames::of(&parsed);
    // What the line has put anywhere so far.
    let mut made: Vec<PathBuf> = Vec::new();
    let mut found: Option<Planted> = None;
    // The files named like a tool that it has put in folders that were not ahead in PATH then: the line
    // may put the folder there after (`cp x t/git && PATH="$PWD/t:$PATH" git push`).
    let mut waiting: Vec<Planted> = Vec::new();
    let end = targets::walk(&parsed, start, &mut |cmd, streams, scope| {
        if found.is_none() && !waiting.is_empty() {
            let mut folders = ahead(scope);
            folders.extend(folders_of(&scope.own_path(), scope));
            found = now_ahead(&waiting, &folders);
        }
        if found.is_some() {
            return;
        }
        for (form, cmd) in forms(&parsed, cmd, scope, tier).iter().enumerate() {
            // Files it names, and folders it puts or makes runnable files in whose names the hook
            // cannot read.
            let mut places: Vec<Place> = Vec::new();
            let mut unnamed: Vec<Place> = Vec::new();
            for (target, change) in sshdir::written(cmd) {
                if change == Change::Write {
                    let (named, any) = files(&target, scope);
                    places.extend(named);
                    unnamed.extend(any);
                }
            }
            let redirects = streams.iter().filter(|_| form == 0);
            for word in redirects.flat_map(|s| s.written()) {
                places.extend(at(word, scope, "puts"));
            }
            if let Some(word) = output_option(cmd) {
                places.extend(at(&word, scope, "puts"));
            }
            let (named, any) = made_runnable(cmd, scope);
            places.extend(named);
            unnamed.extend(any);
            // At Relaxed, what counts of them; looked at once a file lands on a tool's name.
            let relaxed = tier < Tier::Medium;
            let project = root.as_deref();
            let content = OnceCell::new();
            let ours = || counts_at_relaxed(cmd, scope, &names, project, &homes, &made);
            let counts = |place: &Place, hit: &Planted| {
                let often = |tool: &String| RUN_ALL_THE_TIME.contains(&tool.as_str());
                !relaxed
                    || (hit.tool.as_ref().is_some_and(often)
                        && !own_tools(&place.path, project)
                        && *content.get_or_init(ours))
            };
            // The name first: of the many files a pattern or a listing gives, few are named like a tool.
            let named = places.iter().filter(|place| place.spelled || !relaxed);
            let named = named.filter_map(|place| {
                let hit = tool_file(&place.shown, &place.path, place.verb)?;
                counts(place, &hit).then_some(hit)
            });
            let any = unnamed.iter().filter(|_| !relaxed).map(|place| Planted {
                shown: place.shown.clone(),
                verb: place.verb,
                tool: None,
                folder: place.path.clone(),
            });
            let put: Vec<Planted> = named.chain(any).collect();
            if !put.is_empty() {
                found = now_ahead(&put, &ahead(scope));
                waiting.extend(put);
            }
            if found.is_some() {
                return;
            }
            made.extend(places.into_iter().chain(unnamed).map(|place| place.path));
        }
    });
    // What a redirect with no command writes (`{ …; } > f`), and what the last command puts in PATH.
    if found.is_none() {
        let others = parsed.output_files.iter().filter(|f| !parsed.is_claimed(f));
        let project = root.as_deref();
        for f in others {
            let paths = end.paths(&Word::spelled(f)).into_iter();
            let paths = paths.filter(|path| tier >= Tier::Medium || !own_tools(path, project));
            let hits = paths.filter_map(|path| tool_file(f, &path, "puts"));
            waiting.extend(hits.filter(|hit| {
                let tool = hit.tool.as_deref().unwrap_or_default();
                tier >= Tier::Medium || RUN_ALL_THE_TIME.contains(&tool)
            }));
        }
        if !waiting.is_empty() {
            found = now_ahead(&waiting, &ahead(&end));
        }
    }
    let found = found?;
    let folder = shown_folder(&found.folder, &homes);
    let (verb, shown) = (found.verb, &found.shown);
    let (what, approve) = match &found.tool {
        Some(tool) => (
            format!(
                "safe-ai-skill PATH guard: this {verb} `{shown}`, named like the system's \
                 `{tool}`, in `{folder}`, a folder the user can change that comes before the \
                 system's folders in PATH: it would run in place of the system's `{tool}` \
                 wherever `{tool}` is run"
            ),
            format!("it is meant to replace the system's `{tool}`"),
        ),
        None => (
            format!(
                "safe-ai-skill PATH guard: this {verb} files whose names the hook cannot read \
                 (`{shown}`) in `{folder}`, a folder the user can change that comes before the \
                 system's folders in PATH: one named like a system tool would run in place of \
                 the system's tool wherever that name is run"
            ),
            "none of them is meant to stand in for a system tool".to_string(),
        ),
    };
    if tier >= Tier::Medium {
        return Some(Verdict::Deny(format!(
            "{what}. The {} tier denies it; ask the user to put it there themselves.",
            tier.label()
        )));
    }
    let reason = format!("{what}. Approve only if {approve}.");
    // Never given way headless: nobody would see what then runs as the system's tool.
    let runtime = TierContext {
        tier,
        strict: true,
        ..policy.runtime
    };
    match headless::verdict(&runtime, Unattended::Routine, reason) {
        Verdict::NoOpinion => None,
        v => Some(v),
    }
}

/// Whether `text`, a command as written or as the parser resolves its words, may write a file or
/// make one runnable: a redirect, or one of [`WRITERS`].
fn concerns(text: &str) -> bool {
    text.contains('>')
        || text
            .split(|c: char| c.is_whitespace() || ";|&()<'\"".contains(c))
            .any(|word| WRITERS.contains(&word.rsplit('/').next().unwrap_or(word)))
}

/// The files `target` names for a command that `scope` sees, and the folders it writes files into
/// whose names the hook cannot read: a path itself, or each source's name in a folder they go into
/// ([`sshdir::source_names`]), a pattern's by what it matches and a folder's files by its listing.
/// The names an archive holds are not read ([`Target::Contents`]).
fn files(target: &Target, scope: &targets::Scope) -> (Vec<Place>, Vec<Place>) {
    let (mut named, mut unnamed) = (Vec::new(), Vec::new());
    match target {
        Target::Path(word) | Target::Key(word) => {
            named.extend(at(word, scope, "puts"));
        }
        Target::Into(dir, sources) => {
            into(
                dir,
                sources,
                scope.paths(dir),
                scope,
                &mut named,
                &mut unnamed,
            );
        }
        // Only a folder that is not there yet becomes the source, and only a source that is a
        // folder, or one the hook cannot place, makes it one; a folder that is there takes the
        // source in under its own name ([`Target::Into`]), and a file is the file.
        Target::Made(dir, sources) => {
            let folder = |source: &Word| {
                let paths = scope.paths(source);
                let is_dir = |p: &PathBuf| crate::localfs::metadata(p).is_ok_and(|m| m.is_dir());
                paths.is_empty() || paths.iter().any(is_dir)
            };
            let sources: Vec<Word> = sources.iter().filter(|s| folder(s)).cloned().collect();
            let missing = scope.paths(dir).into_iter();
            let missing = missing.filter(|f| crate::localfs::symlink_metadata(f).is_err());
            if !sources.is_empty() {
                let missing = missing.collect();
                into(dir, &sources, missing, scope, &mut named, &mut unnamed);
            }
        }
        // A link removed or moved away puts nothing there.
        Target::Contents(_) | Target::Itself(_) => {}
    }
    (named, unnamed)
}

/// The files the word `word` names for a command that `scope` sees, each with what it does to it.
fn at(word: &Word, scope: &targets::Scope, verb: &'static str) -> Vec<Place> {
    let spelled = !scope.texts(word).iter().any(|text| text.pattern);
    let paths = scope.paths(word).into_iter();
    paths
        .map(|path| Place::new(&word.text, path, verb, spelled))
        .collect()
}

/// The files `sources` put into the folders `dir` names at `folders`, into `named`, and those
/// folders where a name cannot be read, into `unnamed` ([`files`]).
fn into(
    dir: &Word,
    sources: &[Word],
    folders: Vec<PathBuf>,
    scope: &targets::Scope,
    named: &mut Vec<Place>,
    unnamed: &mut Vec<Place>,
) {
    // Each name with whether the line spells it.
    let mut names: Vec<(String, bool)> = Vec::new();
    let mut any = false;
    for source in sshdir::source_names(sources, scope) {
        match source {
            Named::Name(name) => names.push((name, true)),
            Named::Matches(pattern) => {
                let found = targets::matched(&pattern, scope.dir.as_deref());
                let found = found.iter().filter_map(|p| p.file_name());
                names.extend(found.map(|n| (n.to_string_lossy().into_owned(), false)));
            }
            Named::Files(folder) => match listing(&folder, scope) {
                Some(found) => names.extend(found.into_iter().map(|name| (name, false))),
                None => any = true,
            },
            Named::Any => any = true,
        }
    }
    let shown = dir.text.trim_end_matches('/');
    for folder in folders {
        for (name, spelled) in &names {
            let shown = format!("{shown}/{name}");
            named.push(Place::new(&shown, folder.join(name), "puts", *spelled));
        }
        if any {
            unnamed.push(Place::new(shown, folder, "puts", false));
        }
    }
}

/// Whether what `cmd`, which sees `scope`, puts in a place counts at Relaxed: it is not a copy, a move
/// or a link of a program that is installed already. Such a one lies in a folder of programs
/// ([`PROGRAM_FOLDERS`]) or in an app, in a home only below a folder tools install into
/// ([`HOME_TOOL_FOLDERS`]), outside the project `project`, the temporary folders and the downloads, and
/// the line, which has put files at `made` so far, did not put it there; or `which` or `command -v`
/// finds it. A source that a variable nothing sets names, by the line's `names`, says nothing.
fn counts_at_relaxed(
    cmd: &SimpleCommand,
    scope: &targets::Scope,
    names: &LineNames,
    project: Option<&Path>,
    homes: &[PathBuf],
    made: &[PathBuf],
) -> bool {
    let program = cmd.program();
    let copy = copyargs::copy_args(cmd);
    let copies = matches!(program.as_str(), "rsync" | "ditto" | "scp");
    let sources: Vec<Word> = match &copy {
        Some(copy) => copy.sources.clone(),
        None if copies => {
            let operands = cmd.words.iter().skip(1);
            let operands: Vec<&Word> = operands.filter(|w| !w.text.starts_with('-')).collect();
            let sources = operands
                .split_last()
                .map_or(&[][..], |(_, sources)| sources);
            sources.iter().map(|w| (*w).clone()).collect()
        }
        // Text of the line's, a download, or a file that is there made runnable.
        None => return true,
    };
    // Where a symbolic link's relative target is taken from: the folder the link is in.
    let symbolic = copy.as_ref().filter(|copy| {
        let short = |t: &str| t.starts_with('-') && !t.starts_with("--") && t.contains('s');
        let mut options = cmd.words.iter().skip(1).map(|w| w.text.as_str());
        copy.program == "ln" && options.any(|t| t == "--symbolic" || short(t))
    });
    let link_folders: Vec<PathBuf> = match symbolic.and_then(|copy| copy.dest.as_ref()) {
        Some(Dest::Into(word) | Dest::Last(word) | Dest::File(word)) => {
            let paths = scope.paths(word).into_iter();
            let is_dir = |path: &Path| crate::localfs::is_dir(path);
            let folder = |path: PathBuf| match is_dir(&path) {
                true => Some(path),
                false => path.parent().map(Path::to_path_buf),
            };
            paths.filter_map(folder).collect()
        }
        None => Vec::new(),
    };
    let installed = |path: &Path| {
        let folder = path.parent().and_then(Path::file_name);
        let programs = folder.is_some_and(|f| PROGRAM_FOLDERS.iter().any(|p| f == OsStr::new(p)));
        let app = |part: std::path::Component| {
            let name = part.as_os_str().to_string_lossy().into_owned();
            name.len() > 4 && name.ends_with(".app")
        };
        // `~/projects/x/bin/git` is somebody's file, `~/.cargo/bin/git` a program's.
        let real = crate::localfs::canonicalize(path).ok();
        let below = homes.iter().find_map(|home| {
            let real_home = crate::localfs::canonicalize(home).ok();
            let real = real.as_deref().zip(real_home.as_deref());
            let spelled = path.strip_prefix(home).ok();
            spelled.or_else(|| real.and_then(|(path, home)| path.strip_prefix(home).ok()))
        });
        let tools = |below: &Path| {
            let first = below.components().next();
            let first = first.map(|c| c.as_os_str().to_string_lossy().into_owned());
            first.is_some_and(|f| f.starts_with('.') || HOME_TOOL_FOLDERS.contains(&f.as_str()))
        };
        (programs && below.is_none_or(tools)) || path.components().any(app)
    };
    let ours = |path: &Path| {
        let within = |folder: &Path| within(path, folder);
        let mut homes = homes.iter();
        !installed(path)
            || project.is_some_and(within)
            || made.iter().any(|put| within(put))
            || match homes.find(|home| within(home)) {
                Some(home) => within(&home.join("Downloads")),
                None => targets::temp_folders().iter().any(|temp| within(temp)),
            }
    };
    sources.iter().any(|source| {
        let texts = scope.texts(source);
        if texts.is_empty() || texts.iter().any(|t| !t.empty.is_empty()) {
            let known = |spelled: &str| secretpath::known_in(scope, spelled);
            let unset = names.unset_parts(&source.text, &known).is_some();
            // `"$(brew --prefix)/bin/gsed"`: a folder of programs, wherever it is.
            let below = source
                .text
                .rsplit([')', '`', '}'])
                .next()
                .unwrap_or_default();
            let programs = below.starts_with('/') && installed(Path::new(below));
            let found = shell::looked_up(&source.text).is_some();
            let runs = source.text.contains("$(") || source.text.contains('`');
            return !(found || programs || (unset && !runs));
        }
        texts.iter().any(|text| {
            let path = Path::new(&text.text);
            match (path.has_root(), symbolic.is_some()) {
                (true, _) => ours(path),
                // From where the line works, or from another machine.
                (false, false) => true,
                (false, true) => {
                    link_folders.is_empty() || link_folders.iter().any(|f| ours(&f.join(path)))
                }
            }
        })
    })
}

/// Whether the file `path` goes into the project's own tools: a venv of the project `project`, or its
/// `node_modules/.bin`.
fn own_tools(path: &Path, project: Option<&Path>) -> bool {
    let Some(folder) = path.parent() else {
        return false;
    };
    if !project.is_some_and(|project| within(folder, project)) {
        return false;
    }
    let named = |path: Option<&Path>, names: &[&str]| {
        let name = path.and_then(Path::file_name);
        name.is_some_and(|name| names.iter().any(|n| name == OsStr::new(n)))
    };
    let above = folder.parent();
    let venv = named(above, &[".venv", "venv", "env"])
        || above.is_some_and(|venv| crate::localfs::is_file(venv.join("pyvenv.cfg")));
    (named(Some(folder), &[".bin"]) && named(above, &["node_modules"]))
        || (named(Some(folder), &["bin", "Scripts"]) && venv)
}

/// The names of the files in the folder `text` names, as a command that `scope` sees has it, in
/// each place it may be; `None` where the hook cannot list one, or one holds more than
/// [`MAX_LISTED`].
fn listing(text: &str, scope: &targets::Scope) -> Option<Vec<String>> {
    let mut names = Vec::new();
    for dir in scope.dirs() {
        let folder = targets::absolute(text, dir)?;
        names.extend(listed(&folder)?);
    }
    Some(names)
}

/// The names of the files in `folder`; `None` where it cannot be listed, or holds more than
/// [`MAX_LISTED`].
fn listed(folder: &Path) -> Option<Vec<String>> {
    let entries = crate::localfs::read_dir(folder).ok()?;
    let mut names = Vec::new();
    for entry in entries {
        let entry = entry.ok()?;
        if names.len() == MAX_LISTED {
            return None;
        }
        names.push(entry.file_name().to_string_lossy().into_owned());
    }
    Some(names)
}

/// The files `chmod` in `cmd` gives execute permission, and the folders it makes files runnable in
/// whose names the hook cannot read: a symbolic mode that adds or sets `x` for anyone (`+x`, `u+x`,
/// `a=rx`), a numeric one with an execute bit (`755`), or the mode of another file (`--reference`),
/// which may have one. With `-R`, the files of each folder ahead in PATH within what it is given
/// count too, by their listing.
fn made_runnable(cmd: &SimpleCommand, scope: &targets::Scope) -> (Vec<Place>, Vec<Place>) {
    let (mut named, mut unnamed) = (Vec::new(), Vec::new());
    if !matches!(cmd.program().as_str(), "chmod" | "gchmod") {
        return (named, unnamed);
    }
    let words: Vec<&Word> = cmd.words.iter().skip(1).collect();
    let flags = words.iter().filter(|w| is_option(&w.text));
    let recursive = flags
        .clone()
        .any(|w| w.text == "--recursive" || (!w.text.starts_with("--") && w.text.contains('R')));
    let referenced = flags.clone().any(|w| w.text.starts_with("--reference"));
    let mut operands = Vec::new();
    let mut after_reference = false;
    for word in &words {
        if std::mem::take(&mut after_reference) {
            continue;
        }
        after_reference = word.text == "--reference";
        if !is_option(&word.text) {
            operands.push(*word);
        }
    }
    if !referenced {
        let Some((mode, files)) = operands.split_first() else {
            return (named, unnamed);
        };
        if !adds_execute(&mode.text) {
            return (named, unnamed);
        }
        operands = files.to_vec();
    }
    let verb = "makes runnable";
    for word in operands {
        for place in at(word, scope, verb) {
            let path = place.path.clone();
            named.push(place);
            if !recursive {
                continue;
            }
            for folder in ahead(scope).iter().filter(|f| within(f, &path)) {
                let shown = folder.display().to_string();
                match listed(folder) {
                    Some(names) => named.extend(names.into_iter().map(|name| {
                        let shown = format!("{shown}/{name}");
                        Place::new(&shown, folder.join(name), verb, false)
                    })),
                    None => unnamed.push(Place::new(&shown, folder.clone(), verb, false)),
                }
            }
        }
    }
    (named, unnamed)
}

/// Whether the folder `folder` is `top` or inside it: as spelled, or where their links lead.
fn within(folder: &Path, top: &Path) -> bool {
    if targets::lexical(folder).starts_with(targets::lexical(top)) {
        return true;
    }
    match (
        crate::localfs::canonicalize(folder),
        crate::localfs::canonicalize(top),
    ) {
        (Ok(folder), Ok(top)) => folder.starts_with(top),
        _ => false,
    }
}

/// A `chmod` option word: not a mode that takes permissions away (`-x`, `-rw`).
fn is_option(text: &str) -> bool {
    text.starts_with('-')
        && !text[1..].is_empty()
        && !text[1..].chars().all(|c| "rwxXst".contains(c))
}

/// Whether the `chmod` mode `mode` gives execute permission to anyone.
fn adds_execute(mode: &str) -> bool {
    if !mode.is_empty() && mode.chars().all(|c| c.is_ascii_digit()) {
        return u32::from_str_radix(mode, 8).is_ok_and(|bits| bits & 0o111 != 0);
    }
    mode.split(',').any(|clause| {
        let ops = clause.trim_start_matches(['u', 'g', 'o', 'a']);
        // `+x`, `=rx`, `u+x`; a `-` first takes away what follows.
        ops.split_inclusive(['+', '-', '='])
            .zip(ops.split(['+', '-', '=']).skip(1))
            .any(|(op, perms)| !op.ends_with('-') && perms.contains('x'))
    })
}

/// The file at `path`, when it is named like a system tool, in the folder it is in.
fn tool_file(shown: &str, path: &Path, verb: &'static str) -> Option<Planted> {
    let name = path.file_name()?.to_str()?;
    let folder = path.parent()?;
    let tool = tool_named(name, folder)?;
    Some(Planted {
        shown: shown.to_string(),
        verb,
        tool: Some(tool),
        folder: folder.to_path_buf(),
    })
}

/// The first of `files` whose folder is one of `folders`, those ahead of the system's in PATH.
fn now_ahead(files: &[Planted], folders: &[PathBuf]) -> Option<Planted> {
    files.iter().find_map(|file| {
        let entry = folders.iter().find(|f| same_folder(&file.folder, f))?;
        Some(Planted {
            folder: entry.clone(),
            ..file.clone()
        })
    })
}

/// The system tool a file named `name` in `folder` runs in place of: the one of that name, or where
/// the folder's volume ignores case, the one whose name differs only in case.
fn tool_named(name: &str, folder: &Path) -> Option<String> {
    if system_tools().contains(name) {
        return Some(name.to_string());
    }
    static FOLDED: OnceLock<HashMap<String, String>> = OnceLock::new();
    let folded = FOLDED.get_or_init(|| {
        let tools = system_tools().iter();
        tools.map(|t| (t.to_lowercase(), t.clone())).collect()
    });
    let tool = folded.get(&name.to_lowercase())?;
    ignores_case(folder).then(|| tool.clone())
}

/// Whether the volume `folder` is on ignores case in names, as `pathconf` says for it or the
/// nearest folder above it that is there; where that cannot be told, as macOS's own volumes do.
#[cfg(target_os = "macos")]
fn ignores_case(folder: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let mut at = Some(folder);
    while let Some(path) = at {
        if let Ok(name) = std::ffi::CString::new(path.as_os_str().as_bytes()) {
            // SAFETY: `name` is a NUL-terminated path that outlives the call, which only reads it.
            let sensitive = unsafe { libc::pathconf(name.as_ptr(), libc::_PC_CASE_SENSITIVE) };
            if sensitive >= 0 {
                return sensitive == 0;
            }
        }
        at = path.parent();
    }
    true
}

/// Elsewhere names are taken as they are.
#[cfg(not(target_os = "macos"))]
fn ignores_case(_folder: &Path) -> bool {
    false
}

/// The folders ahead of the system's in the PATH a command that `scope` sees looks programs up in,
/// in which the user may put a file ([`trusted::user_folders_ahead`]); a relative or empty entry
/// from the folder the command runs in.
fn ahead(scope: &targets::Scope) -> Vec<PathBuf> {
    folders_of(&scope.texts(&Word::spelled("$PATH")), scope)
}

/// [`ahead`] in each of the values `paths` of PATH.
fn folders_of(paths: &[targets::Text], scope: &targets::Scope) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    for text in paths {
        for entry in trusted::user_folders_ahead(OsStr::new(&text.text)) {
            let dirs: Vec<PathBuf> = match entry.is_absolute() {
                true => vec![entry],
                false => scope
                    .dirs()
                    .into_iter()
                    .flatten()
                    .map(|d| d.join(&entry))
                    .collect(),
            };
            for dir in dirs.iter().map(|d| targets::lexical(d)) {
                if !out.contains(&dir) {
                    out.push(dir);
                }
            }
        }
    }
    out
}

/// Whether the folders `a` and `b` are one: as spelled, or where their links lead.
fn same_folder(a: &Path, b: &Path) -> bool {
    if targets::lexical(a) == targets::lexical(b) {
        return true;
    }
    match (
        crate::localfs::canonicalize(a),
        crate::localfs::canonicalize(b),
    ) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// The names of the programs in the system's folders, listed once a run.
fn system_tools() -> &'static HashSet<String> {
    static TOOLS: OnceLock<HashSet<String>> = OnceLock::new();
    TOOLS.get_or_init(|| {
        let mut names = HashSet::new();
        for folder in trusted::SYSTEM_FOLDERS {
            let Ok(entries) = std::fs::read_dir(folder) else {
                continue;
            };
            for entry in entries.flatten().take(MAX_TOOLS) {
                if runs(&entry.path()) {
                    names.insert(entry.file_name().to_string_lossy().into_owned());
                }
            }
        }
        names
    })
}

/// Whether `path` is a file anyone may run.
#[cfg(unix)]
fn runs(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn runs(_path: &Path) -> bool {
    false
}

/// `folder` with a home it is in spelled `~`.
fn shown_folder(folder: &Path, homes: &[PathBuf]) -> String {
    let within = homes.iter().find_map(|home| folder.strip_prefix(home).ok());
    match within {
        Some(rest) if rest.as_os_str().is_empty() => "~".to_string(),
        Some(rest) => format!("~/{}", rest.display()),
        None => folder.display().to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mode_that_gives_execute_permission_is_told_from_one_that_does_not() {
        for mode in [
            "+x",
            "u+x",
            "a+rx",
            "ug+rwx",
            "a=rx",
            "755",
            "0755",
            "700",
            "u=rwx,go=r",
            "o-w,+x",
        ] {
            assert!(adds_execute(mode), "{mode}");
        }
        for mode in [
            "-x", "a-x", "644", "0644", "u+r", "go-rwx", "u=rw", "+X", "=r",
        ] {
            assert!(!adds_execute(mode), "{mode}");
        }
        assert!(is_option("-R") && is_option("--recursive") && is_option("-v"));
        assert!(!is_option("-x") && !is_option("-rwx") && !is_option("+x") && !is_option("755"));
    }
}

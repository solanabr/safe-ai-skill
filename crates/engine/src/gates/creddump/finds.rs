//! Finders whose files another program reads. Two questions decide one:
//!
//! 1. Could it hand on a file that is where a guard keeps one: the credential stores at fixed places,
//!    Claude Code's transcripts, and, for names it prints, safe-ai-skill's data dir? The find reader
//!    answers from what is on disk there ([`finddelete::line_could_read`], [`could_print`]).
//! 2. What would the program get from it by name? A guarded file may be anywhere, known by what it
//!    is called (`*.pem`, `.env`, `*-keypair.json`, a wallet extension's folder), so the program is
//!    judged on the start with each name or path test after it, as spelled out: `find ~ -name
//!    '*.pem' -exec cat {} +` as `cat ~/*.pem` ([`handed_lines`]). The names may reach the program
//!    through `-exec`, `xargs`, a `read` or `for` loop, a variable or a substitution.
//!
//! A test counts for the second question where it spells such a name, not wherever it could match
//! one: `find ~ -name '*.json' -exec grep -l x {} +` is silent.

use std::path::{Path, PathBuf};

use super::{resolve_all, Matched, METADATA};
use crate::context::shell::{self, SimpleCommand, Step, Word};
use crate::gates::cds::{folded, folder_after, ByCd, Folder};
use crate::gates::finddelete::{self, Finder, Handed, Pick, Reading, Target};
use crate::gates::unknowns::{self, LineNames};
use crate::gates::{credpaths, secretpath, targets};

/// Most entries looked at in one store or transcripts tree, those nearest its folder first; and in a
/// browser's profile, which holds its keys near its folder and a cache of many thousands below.
const MAX_LISTED: usize = 65_536;
const MAX_PROFILE: usize = 16_384;

/// Where browsers keep their profiles, wallet extensions' storage among them, below a home.
const PROFILES: &[&str] = &["Library/Application Support", ".config", "AppData/Local"];

/// Browsers that keep theirs in `.config` or a folder of their own, by a part of its name.
const BROWSERS: &[&str] = &[
    "chrom", "mozilla", "firefox", "edge", "brave", "opera", "vivaldi",
];

/// A folder that nothing in sight names, as a shell word.
const NOWHERE: &str = "\"$UNSET_FOLDER\"";

/// How an extension's storage (`**/Local Extension Settings/`) names its tables.
const TABLE: &str = "000003.ldb";

/// Where Claude Code keeps its transcripts (`~/.claude/projects`, `$CLAUDE_CONFIG_DIR/projects`),
/// each as a find reader's target, all of it: the folders from `HOME`, as the reader's own home is.
pub(super) fn transcript_targets(homes: &crate::gates::tamper::ConfigHomes) -> Vec<Target> {
    let trees = homes.home.iter().map(|home| home.join(".claude"));
    let trees = trees.chain(homes.config_dir.clone());
    let mut targets: Vec<Target> = Vec::new();
    for tree in trees {
        let Ok(root) = crate::localfs::canonicalize(tree.join("projects")) else {
            continue;
        };
        if targets.iter().all(|t| t.root != root) {
            targets.push(Target {
                root,
                whole: true,
                files: Vec::new(),
            });
        }
    }
    targets
}

/// The places guards keep, each with what is there: Claude Code's transcripts and the credential
/// stores at fixed places ([`credpaths::store_places`]); with `own`, safe-ai-skill's data dirs too.
struct Places {
    targets: Vec<Target>,
    holds: Vec<Matched>,
    home: Option<PathBuf>,
    /// Only what a delete loses counts ([`is_lost`]).
    lost: bool,
}

/// Whether a delete of the file at `path` in a store loses something: not of a folder, which goes only
/// once it is empty, nor of a log or a lock.
fn is_lost(path: &Path) -> bool {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let name = name.to_lowercase();
    let ends = [".log", ".tmp", ".lock", ".pyc", ".ds_store"];
    !ends.iter().any(|end| name.ends_with(end)) && !crate::localfs::is_dir(path)
}

impl Places {
    fn read(own: bool) -> Places {
        let homes = crate::gates::tamper::ConfigHomes::from_env();
        let mut all: Vec<(Target, Matched)> = transcript_targets(&homes)
            .into_iter()
            .map(|target| (target, Matched::Transcripts))
            .collect();
        let mut stores: Vec<Target> = Vec::new();
        for (folder, file) in credpaths::store_places() {
            // A store not there yet counts by its name, where it would be.
            let root = crate::localfs::resolved_prefix(&folder);
            let at = match stores.iter().position(|t| t.root == root) {
                Some(at) => at,
                None => {
                    stores.push(Target {
                        root,
                        whole: false,
                        files: Vec::new(),
                    });
                    stores.len() - 1
                }
            };
            match file {
                Some(file) => stores[at].files.push(file),
                None => stores[at].whole = true,
            }
        }
        all.extend(stores.into_iter().map(|t| (t, Matched::CredentialStore)));
        if own {
            all.extend(data_dirs().into_iter().map(|root| {
                let target = Target {
                    root,
                    whole: true,
                    files: vec!["key".to_string()],
                };
                (target, Matched::StateKey)
            }));
        }
        let (targets, holds) = all.into_iter().unzip();
        Places {
            targets,
            holds,
            home: homes.home,
            lost: false,
        }
    }

    /// Whether the entry `path` of the target `at` is one the guard keeps: not a store's public
    /// file, nor a part of a projects tree the agent may read (its memory, saved output).
    fn counts(&self, at: usize, path: &Path) -> bool {
        if self.lost && !is_lost(path) {
            return false;
        }
        match self.holds.get(at) {
            Some(Matched::CredentialStore) => credpaths::is_credential(path),
            Some(Matched::Transcripts) => {
                let homes = secretpath::homes_resolved();
                let place = secretpath::projects_place(&path.to_string_lossy(), &homes);
                let link = || crate::localfs::symlink_metadata(path).is_ok_and(|m| m.is_symlink());
                !place.is_readable_part() || link()
            }
            _ => true,
        }
    }

    /// `ask` with how these places are read: a program that shows only names and modes ([`only_shows`])
    /// reads nothing, and a start that a variable nothing in sight sets names is nowhere. A walk of the
    /// links a finder follows that runs out asks for the line, as an archive's does.
    fn ask(
        &self,
        ask: impl Fn(&[Target], &Reading) -> Option<finddelete::Reach>,
    ) -> Option<finddelete::Reach> {
        let unfinished = std::cell::Cell::new(false);
        let profile = |target: &Target| {
            let mut places = credpaths::home_dirs().into_iter().flat_map(|home| {
                let places = PROFILES.iter().filter(|place| **place != ".config");
                places
                    .map(move |place| home.join(place))
                    .collect::<Vec<_>>()
            });
            let browser = target.root.components().any(|part| {
                let part = part.as_os_str().to_string_lossy().to_lowercase();
                BROWSERS.iter().any(|name| part.contains(name))
            });
            browser || places.any(|place| target.root.starts_with(place))
        };
        let (profiles, stores): (Vec<usize>, Vec<usize>) =
            (0..self.targets.len()).partition(|at| profile(&self.targets[*at]));
        let asked = |among: &[usize], most: usize| {
            let targets: Vec<Target> = among.iter().map(|at| self.targets[*at].clone()).collect();
            let counts = |at: usize, path: &Path| self.counts(among[at], path);
            let reading = Reading {
                counts: &counts,
                most,
                shows: &only_shows,
                unset_anywhere: false,
                holds: &|_| false,
                spelled: &|tail| finddelete::names_home_folder(tail, false),
                twin: None,
                above: None,
                unfinished: Some(&unfinished),
            };
            let mut reach = ask(&targets, &reading)?;
            reach.target = *among.get(reach.target)?;
            Some(reach)
        };
        let answer = asked(&stores, MAX_LISTED).or_else(|| asked(&profiles, MAX_PROFILE));
        if unfinished.get() {
            super::follower_unfinished("find -L");
        }
        answer
    }

    fn what(&self, reach: &finddelete::Reach) -> Option<(String, Matched)> {
        let what = format!("find {}", reach.start);
        Some((what, *self.holds.get(reach.target)?))
    }
}

/// Whether the command `words` shows only a file's name or how it is ([`METADATA`]), or sets a mode
/// that leaves its owner able to read it: `chmod 600`, not `chmod 000` or `chown`.
pub(super) fn only_shows(words: &[Word]) -> bool {
    let Some((program, args)) = words.split_first() else {
        return false;
    };
    match shell::base_name(&program.text).as_str() {
        "chown" | "chgrp" => false,
        "chmod" => {
            let mode = args
                .iter()
                .find(|w| !w.text.starts_with("-R") && w.text != "-v");
            mode.is_some_and(|mode| !mode.dynamic && keeps_owner(&mode.text))
        }
        // `file -f LIST` reads the list.
        "file" => !args
            .iter()
            .any(|w| w.text.starts_with("-f") || w.text.starts_with("--files")),
        "du" => !args.iter().any(|w| w.text.starts_with("--files0-from")),
        "tree" => !args.iter().any(|w| w.text.starts_with("--from")),
        name => METADATA.contains(&name),
    }
}

/// Whether the mode `mode` (`600`, `u+rw,go-rwx`) leaves the owner's read as it is or gives it.
fn keeps_owner(mode: &str) -> bool {
    if let Ok(bits) = u32::from_str_radix(mode, 8) {
        return bits & 0o400 != 0;
    }
    mode.split(',').all(|part| {
        let at = part.find(['+', '-', '=']).unwrap_or(0);
        let (who, what) = part.split_at(at);
        let owner = who.is_empty() || who.contains(['u', 'a']);
        !owner || what.starts_with('+') || (what.starts_with('=') && what.contains('r'))
    })
}

/// safe-ai-skill's data dirs that are there: the hook's own, and each home's under Claude Code's
/// plugin data.
fn data_dirs() -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    dirs.extend(std::env::var_os("CLAUDE_PLUGIN_DATA").map(PathBuf::from));
    for home in credpaths::home_dirs() {
        let Ok(entries) = crate::localfs::read_dir(home.join(".claude/plugins/data")) else {
            continue;
        };
        let ours = |entry: &std::fs::DirEntry| {
            let name = entry.file_name();
            name.to_string_lossy().starts_with("safe-ai-skill-")
        };
        dirs.extend(entries.flatten().filter(ours).map(|entry| entry.path()));
    }
    let mut out: Vec<PathBuf> = Vec::new();
    for dir in dirs {
        if let Ok(real) = crate::localfs::canonicalize(&dir) {
            if !out.contains(&real) {
                out.push(real);
            }
        }
    }
    out
}

/// A finder of the line `command`, run in `cwd`, that runs a program on what it finds (`-exec`,
/// `-ok`, an `xargs` it pipes the names to) where a credential store at a fixed place or Claude
/// Code's transcripts are, with name and path tests that could match a file there: the find reader
/// decides, as for `cat` of that file. A test that matches none of them leaves the line to the
/// other checks, however high it starts. safe-ai-skill's data dir and its key are the tripwire's,
/// through the same reader.
pub(super) fn reads_stores(command: &str, cwd: &Path) -> Option<(String, Matched)> {
    if !finddelete::may_act(command) {
        return None;
    }
    let places = Places::read(false);
    let home = places.home.as_deref();
    let reach = places.ask(|targets, reading| {
        finddelete::line_could_read(command, Some(cwd), home, targets, reading)
    })?;
    places.what(&reach)
}

/// A finder of the line `command`, run in `cwd`, that deletes a file of such a place by its name
/// (`find -L . -name 'id_*' -delete`, with a link to an SSH folder below): what `rm` of that file is.
pub(super) fn deletes_stores(command: &str, cwd: &Path) -> Option<(String, Matched)> {
    if !finddelete::may_act(command) {
        return None;
    }
    // The stores' files that are there: one that is not is not lost. The transcripts have their own
    // question ([`super::find_deletes_transcripts`]).
    let all = Places::read(false);
    let stores = all.targets.into_iter().zip(all.holds);
    let stores = stores.filter(|(_, holds)| matches!(holds, Matched::CredentialStore));
    let there = stores.filter_map(|(mut target, holds)| {
        let root = &target.root;
        let there = |file: &String| crate::localfs::symlink_metadata(root.join(file)).is_ok();
        target.files.retain(there);
        (target.whole || !target.files.is_empty()).then_some((target, holds))
    });
    let (targets, holds) = there.unzip();
    let places = Places {
        targets,
        holds,
        home: all.home,
        lost: true,
    };
    let home = places.home.as_deref();
    let reach = places.ask(|targets, reading| {
        finddelete::line_could_delete(command, Some(cwd), home, targets, reading)
    })?;
    places.what(&reach)
}

/// What the finder `cmd` prints of a guarded place, for a reader of the names to open, run in each
/// of `cwds`. Only where it starts at or above one, or goes through the links inside its starts:
/// `None` says it prints none there, whatever its start.
pub(super) fn prints_stores(cmd: &SimpleCommand, cwds: &[PathBuf]) -> Option<(String, Matched)> {
    if let Some(hit) = through_placed(cmd, cwds, true) {
        return Some(hit);
    }
    let words: Vec<&str> = cmd.words.iter().skip(1).map(|w| w.text.as_str()).collect();
    if !starts_above(cmd, cwds) && !super::lister_follows(&cmd.program(), &words) {
        return None;
    }
    let places = Places::read(true);
    let home = places.home.as_deref();
    let reach = cwds.iter().find_map(|cwd| {
        places.ask(|targets, reading| finddelete::could_print(cmd, cwd, home, targets, reading))
    })?;
    places.what(&reach)
}

/// What the finder `cmd`, run in each of `cwds`, reaches through a link that the line places before it (`tar
/// -xf a.tar && find -L . -type f -exec cat {} +`): one inside its starts where it follows those, or a
/// start it goes into (`out/`). For what it runs, or with `prints` what it prints. The links on disk are
/// the find reader's ([`reads_stores`], [`prints_stores`]).
pub(super) fn through_placed(
    cmd: &SimpleCommand,
    cwds: &[PathBuf],
    prints: bool,
) -> Option<(String, Matched)> {
    if super::line_facts(|line| line.copied.is_empty()) {
        return None;
    }
    let finder = Finder::read(cmd)?;
    let env = |name: &str| std::env::var(name).ok();
    let scope = targets::Scope::new(&env, None, None, cwds.first()?, false);
    let handed: Vec<Handed> = finddelete::handed(cmd, &scope)
        .into_iter()
        .filter(|handed| match &handed.run {
            Some(run) => !prints && !only_shows(run),
            None => prints,
        })
        .collect();
    if handed.is_empty() {
        return None;
    }
    let words: Vec<&str> = cmd.words.iter().skip(1).map(|w| w.text.as_str()).collect();
    let follows = super::lister_follows(&cmd.program(), &words);
    for word in finder.start_words() {
        for text in super::expand_vars(&word.text) {
            let mut places = Vec::new();
            if finder.follows_starts() || text.ends_with('/') {
                places.extend(resolve_all(&text, cwds));
            }
            if follows {
                let dirs = resolve_all(&text, cwds).into_iter();
                places.extend(dirs.flat_map(|dir| {
                    super::line_facts(|line| line.copied.placed_below(&dir, line.at))
                }));
            }
            let reached = places.iter().filter(|place| picks_below(&handed, place));
            if let Some(matched) = reached.filter_map(|place| super::link_hit(place)).next() {
                return Some((format!("find {text}"), matched));
            }
        }
    }
    None
}

/// Most entries of a folder asked whether a finder's name tests pick one ([`picks_below`]).
const MAX_ASKED: usize = 256;

/// Whether what `handed` hands on may be a file at `place` or right in it, by its name tests; without one
/// it may be any.
fn picks_below(handed: &[Handed], place: &Path) -> bool {
    let picks = |name: &str| {
        handed.iter().any(|handed| {
            let mut names = handed.picks.iter().map(|pick| match pick {
                Pick::Name(name) => name.as_str(),
                Pick::Path(path) => path.rsplit('/').next().unwrap_or(path),
            });
            let matches = |test: &str| glob::Pattern::new(test).is_ok_and(|p| p.matches(name));
            handed.picks.is_empty() || names.any(matches)
        })
    };
    let own = place
        .file_name()
        .map(|name| name.to_string_lossy().into_owned());
    let Some(listed) = crate::localfs::listed_through(place, MAX_ASKED + 1) else {
        return own.is_none_or(|name| picks(&name));
    };
    listed.names.len() > MAX_ASKED || {
        let mut names = listed.names.iter();
        names.any(|name| picks(&name.to_string_lossy()))
    }
}

/// Whether the finder `cmd` starts at or above a guarded place, from one of `cwds`.
pub(super) fn starts_above(cmd: &SimpleCommand, cwds: &[PathBuf]) -> bool {
    let Some(finder) = Finder::read(cmd) else {
        return false;
    };
    let starts = finder.start_words().into_iter();
    let texts = starts.flat_map(|word| super::expand_vars(&word.text));
    let mut dirs = texts.flat_map(|text| resolve_all(&text, cwds));
    dirs.any(|dir| credpaths::reach(&dir).is_some())
}

/// The places among the words of `cmd` of a finder's starts, when all it does with what it finds is
/// run programs on it: the find reader and the program on each name ([`handed_lines`]) say what it
/// reads there, not the start itself.
pub(super) fn judged_starts(cmd: &SimpleCommand) -> Vec<usize> {
    let Some(finder) = Finder::read(cmd).filter(Finder::only_runs) else {
        return Vec::new();
    };
    let starts = finder.start_words();
    let expression = |w: &&Word| {
        w.text.starts_with('-') && w.text.len() > 2 || matches!(w.text.as_str(), "(" | "!" | "\\(")
    };
    let words = cmd.words.iter().enumerate().skip(1);
    words
        .take_while(|(_, w)| !expression(w))
        .filter(|(_, w)| starts.contains(w))
        .map(|(at, _)| at)
        .collect()
}

/// The words of `cmd` that are values of a finder's name and path tests which pick nothing it hands on
/// (`-name .env -prune -o …`), run in `cwd`.
pub(super) fn unpicked(cmd: &SimpleCommand, cwd: &Path) -> Vec<usize> {
    if Finder::read(cmd).is_none() {
        return Vec::new();
    }
    let env = |name: &str| std::env::var(name).ok();
    let scope = targets::Scope::new(&env, None, None, cwd, false);
    let handed = finddelete::handed(cmd, &scope);
    if handed.is_empty() {
        return Vec::new();
    }
    let picked = |text: &str| {
        let mut picks = handed.iter().flat_map(|handed| &handed.picks);
        picks.any(|pick| matches!(pick, Pick::Name(name) | Pick::Path(name) if name == text))
    };
    let tests = [
        "-name",
        "-iname",
        "-path",
        "-ipath",
        "-wholename",
        "-iwholename",
    ];
    let words = cmd.words.windows(2).enumerate();
    words
        .filter(|(_, pair)| tests.contains(&pair[0].text.as_str()) && !pair[1].dynamic)
        .filter(|(_, pair)| !picked(&pair[1].text))
        .map(|(at, _)| at + 1)
        .collect()
}

/// The commands that take what a finder of the line `parsed`, which starts in `cwd`, hands on, each
/// with the files its name and path tests pick in place of them, as if spelled out ([`files_of`]).
/// A command that takes names is known by `xargs`' `$XARGS`, a variable a `read`, a `for` over the
/// finder's output or an assignment of it sets, or a substitution of it.
pub(super) fn handed_lines(parsed: &shell::Parsed, cwd: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let printed = each_handed(parsed, cwd, &mut |run, files| {
        // What only shows a file, or leaves its owner's rights, is no read of it.
        if only_shows(run) {
            return;
        }
        let puts = ["{}", "{/}", "{//}", "{.}", "{/.}"];
        let takes = |word: &Word| -> Option<Vec<String>> {
            let put = puts.iter().find(|put| word.text.contains(**put))?;
            let (before, after) = word.text.split_once(put)?;
            let around = |text: &str| quoted(text, word.dynamic);
            Some(
                files
                    .iter()
                    .map(|file| format!("{}{file}{}", around(before), around(after)))
                    .collect(),
            )
        };
        out.extend(line_with(run, &takes));
    });
    if printed.is_empty() {
        return out;
    }
    let set = names_set(parsed);
    let takes = |word: &Word| -> Option<Vec<String>> {
        with_names(word, &|expansion| {
            let taken = expansion == "$XARGS"
                || set.iter().any(|name| expands(expansion, name))
                || holds_finder(expansion);
            match taken {
                true => printed.clone(),
                false => Vec::new(),
            }
        })
    };
    for (at, cmd) in parsed.commands.iter().enumerate() {
        let program = cmd.program();
        let sets = matches!(program.as_str(), "for" | "select" | "read");
        if Finder::read(cmd).is_some() || sets || only_shows(&cmd.words) {
            continue;
        }
        out.extend(line_with(&cmd.words, &takes));
        // `cat < "$f"`
        let read = parsed.streams_of(at).into_iter().flat_map(|s| s.read());
        if read.into_iter().any(|word| takes(word).is_some()) {
            out.push(format!("cat {}", printed.join(" ")));
        }
    }
    out.sort();
    out.dedup();
    out
}

/// `cat` of the files each finder of `parsed` prints, by name, for a reader the hook does not see
/// take them.
pub(super) fn printed_line(parsed: &shell::Parsed, cwd: &Path) -> Option<String> {
    let printed = each_handed(parsed, cwd, &mut |_, _| {});
    (!printed.is_empty()).then(|| format!("cat {}", printed.join(" ")))
}

/// Calls `runs` with each program a finder of `parsed` runs and the files it hands it, and gives the
/// files the finders print ([`files_of`]).
fn each_handed(
    parsed: &shell::Parsed,
    cwd: &Path,
    runs: &mut dyn FnMut(&[Word], &[String]),
) -> Vec<String> {
    let env = |name: &str| std::env::var(name).ok();
    let homes = targets::session_homes();
    let home = homes.first().map(PathBuf::as_path);
    let start = targets::Scope::new(&env, home, None, cwd, false);
    let mut printed: Vec<String> = Vec::new();
    let names = LineNames::of(parsed);
    let mut cds: ByCd<Folder> = ByCd::default();
    targets::walk(parsed, start, &mut |cmd, _, scope| {
        let folder = cds.at(scope);
        match cmd.program().as_str() {
            "cd" | "chdir" | "pushd" => {
                cds.then(folder_after(cmd, scope, &names, &folder, &|_| false));
            }
            "popd" => cds.then(Folder::default()),
            _ => {}
        }
        for handed in finddelete::handed(cmd, scope) {
            let files = files_of(cmd, scope, cwd, &folder, &handed);
            match &handed.run {
                Some(run) => runs(run, &files),
                None => printed.extend(files),
            }
        }
    });
    printed.sort();
    printed.dedup();
    printed
}

/// The files the finder `cmd` that sees `scope` picks by its name and path tests (`handed`), each as
/// a shell word: its start with the test's pattern after it, or with no such test any name in it. A
/// start the hook cannot place stays as written, and one in a `folder` that names nothing by itself is
/// below [`NOWHERE`]. A test that spells a name guarded wherever it is
/// ([`credpaths::spelled_anywhere`]) adds that one, with the folders it is known by.
fn files_of(
    cmd: &SimpleCommand,
    scope: &targets::Scope,
    cwd: &Path,
    folder: &Folder,
    handed: &Handed,
) -> Vec<String> {
    let Some(finder) = Finder::read(cmd) else {
        return Vec::new();
    };
    let below = if handed.below { "_/" } else { "" };
    let real = |path: &Path| crate::localfs::canonicalize(path).ok();
    let project = crate::gates::envread::session_root(cwd).and_then(|root| real(&root));
    let mut out = Vec::new();
    for word in finder.start_words() {
        let texts = scope.texts(&word);
        // Each as a shell word, as the finder prints it, and where it is.
        let mut starts: Vec<(String, String, Option<PathBuf>)> = Vec::new();
        let mut unseen = false;
        for text in texts.iter().filter(|text| text.empty.is_empty()) {
            let relative = !Path::new(&text.text).has_root();
            if let (Folder::Unset(tail), true) = (folder, relative) {
                let below = folded(&tail.join(&text.text));
                let shown = match below.as_os_str().is_empty() {
                    true => NOWHERE.to_string(),
                    false => format!("{NOWHERE}/{}", glob_word(&below.to_string_lossy())),
                };
                starts.push((shown, text.text.clone(), Some(cwd.to_path_buf())));
                unseen = true;
                continue;
            }
            let dirs: Vec<Option<&Path>> = match folder {
                Folder::Among(dirs) if relative => dirs.iter().map(|d| Some(d.as_path())).collect(),
                _ => vec![scope.dir.as_deref()],
            };
            for dir in dirs {
                let at = targets::absolute(&text.text, dir);
                let shown = match &at {
                    Some(at) if at == cwd => ".".to_string(),
                    Some(at) => glob_word(&at.to_string_lossy()),
                    None => glob_word(&text.text),
                };
                starts.push((shown, text.text.clone(), at));
            }
        }
        if starts.is_empty() {
            starts.push((quoted(&word.text, true), word.text.clone(), None));
            unseen = true;
        }
        for (start, printed, at) in &starts {
            let start = start.trim_end_matches('/');
            if handed.picks.is_empty() {
                out.push(format!("{start}/{below}_"));
            }
            // The project's own env files are the env checks', which read the test's word.
            let own = at.as_deref().and_then(real).zip(project.as_ref());
            let own = own.is_some_and(|(at, root)| at.starts_with(root));
            let env = |pick: &&Pick| matches!(pick, Pick::Name(name) if name.starts_with(".env"));
            for pick in handed.picks.iter().filter(|pick| !(own && env(pick))) {
                let (rest, parts): (String, Vec<&str>) = match pick {
                    Pick::Name(name) => (name.clone(), vec![name]),
                    Pick::Path(path) => {
                        let inside = path.strip_prefix(printed.as_str());
                        let inside = inside.and_then(|rest| rest.strip_prefix('/'));
                        let rest = inside.unwrap_or(path).trim_start_matches(['*', '/']);
                        (rest.to_string(), path.split('/').collect())
                    }
                };
                let rest = one_letter_sets(&rest);
                let rest = if rest.is_empty() { "_" } else { &rest };
                match rest.starts_with('/') || matches!(pick, Pick::Path(p) if p.starts_with('/')) {
                    true => {
                        if let Pick::Path(path) = pick {
                            out.push(glob_word(path));
                        }
                    }
                    false => out.push(format!("{start}/{below}{}", glob_word(rest))),
                }
                let last = parts.len().saturating_sub(1);
                for (i, part) in parts.iter().enumerate() {
                    // Below a start the hook cannot see, a key's name is one in a home's ssh folder.
                    if unseen && i == last && unknowns::spells_ssh_key(part) {
                        out.push(format!("{start}/.ssh/{}", glob_word(part)));
                    }
                    // Elsewhere, one that is there outside the project counts wherever it lies.
                    let key = at.as_deref().filter(|_| i == last && !own);
                    let key = key.and_then(|at| super::strays::below(at, part));
                    out.extend(key.map(|key| glob_word(&key.to_string_lossy())));
                    let named = credpaths::spelled_anywhere(part, i == last);
                    out.extend(named.iter().map(|n| format!("{start}/{}", glob_word(n))));
                    if i == last && picks_tables(part) && holds_profiles(at.as_deref()) {
                        let table = format!("Local Extension Settings/_/{TABLE}");
                        out.push(format!("{start}/{}", glob_word(&table)));
                    }
                }
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// `pattern` with each bracket of one letter as that letter: `*.p[e]m` is `*.pem`.
fn one_letter_sets(pattern: &str) -> String {
    let chars: Vec<char> = pattern.chars().collect();
    let mut out = String::new();
    let mut at = 0;
    while let Some(c) = chars.get(at) {
        match (c, chars.get(at + 1), chars.get(at + 2)) {
            ('[', Some(letter), Some(']')) if letter.is_alphanumeric() => {
                out.push(*letter);
                at += 3;
            }
            _ => {
                out.push(*c);
                at += 1;
            }
        }
    }
    out
}

/// Whether the name pattern `part` spells the tables an extension's storage is made of (`*.ldb`).
fn picks_tables(part: &str) -> bool {
    let part = part.to_lowercase();
    part.contains(".ldb") && glob::Pattern::new(&part).is_ok_and(|p| p.matches(TABLE))
}

/// Whether a finder that starts at `at` looks where browsers keep their profiles.
fn holds_profiles(at: Option<&Path>) -> bool {
    let Some(at) = at else {
        return false;
    };
    credpaths::home_dirs().iter().any(|home| {
        let mut places = PROFILES.iter().map(|place| home.join(place));
        places.any(|place| place.starts_with(at) || at.starts_with(&place))
    })
}

/// The variables a command of `parsed` sets to the names a finder prints: a `read`'s, a `mapfile`'s,
/// a `for`'s over a substitution of one, and those assigned one.
fn names_set(parsed: &shell::Parsed) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for cmd in &parsed.commands {
        let words = cmd.words.get(1..).unwrap_or_default();
        match cmd.program().as_str() {
            "read" | "mapfile" | "readarray" => {
                let names = words.iter().filter(|w| !w.dynamic && is_name(&w.text));
                out.extend(names.map(|w| w.text.clone()));
            }
            "for" | "select" if words.iter().skip(1).any(|w| holds_finder(&w.text)) => {
                out.extend(words.first().map(|w| w.text.clone()));
            }
            _ => {}
        }
    }
    let assigned = parsed.steps.iter().flat_map(|step| match step {
        Step::Assign(word) => std::slice::from_ref(word),
        Step::Prefix(words) => words.as_slice(),
        _ => &[],
    });
    for word in assigned {
        if let Some((name, value)) = word.text.split_once('=') {
            if holds_finder(value) {
                out.push(name.trim_end_matches('+').to_string());
            }
        }
    }
    out
}

pub(super) fn is_name(text: &str) -> bool {
    text.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && text.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Whether `text` expands the variable `name`.
pub(super) fn expands(text: &str, name: &str) -> bool {
    [format!("${name}"), format!("${{{name}")]
        .iter()
        .any(|use_of| {
            text.match_indices(use_of.as_str()).any(|(at, _)| {
                let after = text[at + use_of.len()..].chars().next();
                !after.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
            })
        })
}

/// Whether a substitution in `text` runs a finder.
fn holds_finder(text: &str) -> bool {
    (text.contains("$(") || text.contains(['`', '<']))
        && super::substitutions(text).iter().any(|script| {
            let commands = shell::parse(script).commands;
            commands.iter().any(|cmd| Finder::read(cmd).is_some())
        })
}

/// The command `words` as a line, each word `takes` gives files for as those; `None` when it gives
/// none for any.
pub(super) fn line_with(
    words: &[Word],
    takes: &dyn Fn(&Word) -> Option<Vec<String>>,
) -> Option<String> {
    let mut taken = false;
    let mut out = Vec::new();
    for word in words {
        match takes(word) {
            Some(files) => {
                taken = true;
                out.extend(files);
            }
            None => out.push(quoted(&word.text, word.dynamic)),
        }
    }
    taken.then(|| out.join(" "))
}

/// Most words one with names put in it stands for ([`with_names`]).
const MAX_NAMED: usize = 64;

/// The word `word` with what `names` gives for an expansion in its place, one for each name, and the text
/// around it kept: `f=@$f` as `f=@a.txt`. The names are shell words. `None` where it gives none for any.
pub(super) fn with_names(word: &Word, names: &dyn Fn(&str) -> Vec<String>) -> Option<Vec<String>> {
    if !word.dynamic {
        return None;
    }
    let mut out = vec![String::new()];
    let mut found = false;
    let mut rest = word.text.as_str();
    while let Some(at) = rest.find(['$', '`']) {
        let (before, from) = rest.split_at(at);
        let Some(expansion) = secretpath::expansion_at(from) else {
            break;
        };
        let given = match expansion {
            "$" => Vec::new(),
            _ => names(expansion),
        };
        found |= !given.is_empty();
        let given = match given.is_empty() {
            true => vec![quoted(expansion, true)],
            false => given,
        };
        let before = quoted(before, false);
        let mut next = Vec::new();
        for done in &out {
            next.extend(given.iter().map(|name| format!("{done}{before}{name}")));
        }
        next.truncate(MAX_NAMED);
        out = next;
        rest = &from[expansion.len()..];
    }
    out.iter_mut()
        .for_each(|done| done.push_str(&quoted(rest, false)));
    found.then_some(out)
}

/// `text` as a shell word that stands for itself, or with `dynamic` for what its expansions give.
pub(super) fn quoted(text: &str, dynamic: bool) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "_./:=@%+,-".contains(c);
    match () {
        _ if text.chars().all(plain) => text.to_string(),
        _ if dynamic => format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\"")),
        _ => format!("'{}'", text.replace('\'', r"'\''")),
    }
}

/// `text` as a shell word in which its wildcards stand and all else is itself.
fn glob_word(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars() {
        if !(c.is_alphanumeric() || "_./:=@%+,-*?[]".contains(c)) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

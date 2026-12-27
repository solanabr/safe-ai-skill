//! Copies and moves of a link that do not name it: `ln -s ~/.claude app/nl` and then `mv app/* b/`,
//! `find app -name nl -exec mv {} b/ \;`, `find app -name nl | xargs -I{} mv {} b/`, or a loop over any of
//! them, put the link at `b/nl` as `mv app/nl b/` does. Each such command is spelled out here with the links
//! it may take, for [`super::line_links`] to read as it reads one the line spells.
//!
//! What a finder takes, its own reader says ([`links::handings`]): `find . -name '*.log' -exec mv {} old/ \;`
//! takes no link called `nl`, nor does `-type f`. A list the line does not show (`ls app | xargs …`, `mv
//! $(cat list) b/`) may hold any link the line makes, below what the line spells before the name.

use std::cell::{OnceCell, RefCell};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use super::{absolute, copied, is_pattern, Scope, MAX_TEXTS};
use crate::context::shell::{self, Parsed, SimpleCommand, Word};
use crate::gates::copyargs::Dest;
use crate::gates::finddelete::links::{self, Handed};
use crate::gates::finddelete::{self, Finder};
use crate::gates::readfrom::loops::{self, Loop, Turn};
use crate::gates::tamper::{folders, found};

/// Most entries of the line's folder that are looked through for a link that an `xargs` with a list the
/// line does not show may take.
const FEW_ENTRIES: usize = 512;

/// Most links that a line puts somewhere without naming them. One with more may put a link anywhere.
const MAX_PUT: usize = 512;

/// What the parse has for the name an `xargs` or a finder hands a command.
const NAME: &str = "{}";
const XARGS: &str = "$XARGS";
const LAUNCHER: &str = "$LAUNCHER";

/// The copies and moves of the line `parsed` that do not name what they take.
pub(super) struct Moves<'p> {
    parsed: &'p Parsed,
    /// Whether it may run a finder, by its text.
    lists: OnceCell<bool>,
    looped: OnceCell<Vec<Loop>>,
    dots: OnceCell<bool>,
    /// Whether anything on it may make a folder.
    folders: OnceCell<bool>,
    /// Each link put somewhere so far, as where it is and where it leads, with the first command that does it.
    put: RefCell<HashMap<(PathBuf, Vec<PathBuf>), Place>>,
    /// The moves spelled out so far, each with the folder it runs in and how many links there were.
    done: RefCell<HashMap<(Spelled, usize), Place>>,
}

/// Where a command is in the line: whether at its own level, and its number.
pub(super) type Place = (bool, Option<usize>);

/// A copy or move spelled out, and the folder it runs in where that is not the line's (`-execdir`).
pub(super) type Spelled = (SimpleCommand, Option<PathBuf>);

impl<'p> Moves<'p> {
    pub(super) fn new(parsed: &'p Parsed) -> Moves<'p> {
        Moves {
            parsed,
            lists: OnceCell::new(),
            looped: OnceCell::new(),
            dots: OnceCell::new(),
            folders: OnceCell::new(),
            put: RefCell::default(),
            done: RefCell::default(),
        }
    }

    /// Whether anything on the line, beside its copies, moves, links and finders, may make a folder: then one
    /// that a copy or move goes to with a slash after it is taken to be there (`mkdir -p b && mv app/* b/`).
    pub(super) fn makes_folders(&self) -> bool {
        *self.folders.get_or_init(|| {
            let rebinds = OnceCell::new();
            let mut commands = self.parsed.commands.iter();
            !self.parsed.opaque_shell_scripts.is_empty()
                || commands.any(|cmd| match cmd.program().as_str() {
                    "mkdir" | "gmkdir" => true,
                    "ln" | "gln" | "xargs" | "for" | "foreach" | "select" | "read" => false,
                    _ if takes_links(cmd) || Finder::read(cmd).is_some() => false,
                    _ => super::may_make_link(self.parsed, cmd, &rebinds),
                })
        })
    }

    /// Whether the line puts more links somewhere than are looked at ([`MAX_PUT`]).
    pub(super) fn too_many(&self) -> bool {
        self.put.borrow().len() > MAX_PUT
    }

    /// Whether a command at `place` is the first to put a link at `path` that leads to `leads`: a later one
    /// that does the same puts it nowhere new.
    pub(super) fn first(&self, path: &Path, leads: &[PathBuf], place: Place) -> bool {
        first(&self.put, (path.to_path_buf(), leads.to_vec()), place)
    }

    /// Whether a command at `place` is the first to do `spelled` where the line has `made` links, `dir`
    /// being the line's folder.
    pub(super) fn is_new(
        &self,
        (cmd, folder): &Spelled,
        dir: Option<&Path>,
        made: usize,
        place: Place,
    ) -> bool {
        let folder = folder.as_deref().or(dir).map(Path::to_path_buf);
        first(&self.done, ((cmd.clone(), folder), made), place)
    }

    /// What `cmd`, the command `at` of the line where that is known, takes along with `scope`, each spelled
    /// with a link in the place of what the line does not name: one of those `made` before it, a folder above
    /// one, or a link on disk.
    pub(super) fn of(
        &self,
        cmd: &SimpleCommand,
        at: Option<usize>,
        scope: &Scope,
        made: &[PathBuf],
    ) -> Vec<Spelled> {
        if Finder::read(cmd).is_some() {
            return handed_on(cmd, scope, made);
        }
        if !takes_links(cmd) {
            return Vec::new();
        }
        let at = at.filter(|&at| {
            let own = self.parsed.commands.get(at);
            own.is_some_and(|own| std::ptr::eq(own, cmd))
        });
        match cmd.words.last() {
            // The finder that runs it says what it takes.
            Some(last) if last.text == LAUNCHER => Vec::new(),
            Some(last) if last.text == XARGS => self.of_xargs(cmd, at, scope, made),
            _ => self.of_words(cmd, at, scope, made),
        }
    }

    /// For a command that an `xargs` runs: the finder that fills the pipe, or a list that is not known.
    fn of_xargs(
        &self,
        cmd: &SimpleCommand,
        at: Option<usize>,
        scope: &Scope,
        made: &[PathBuf],
    ) -> Vec<Spelled> {
        let args = found::handed_in_place(cmd.words.get(1..).unwrap_or_default());
        let words = cmd.words.iter().take(1).cloned().chain(args).collect();
        let mut cmd = with_words(cmd, words);
        // What `-I` puts in place the parse may have as a substitution (`mv app/$(ls app) b/ $XARGS`).
        let last = cmd.words.last().is_some_and(|word| word.text == XARGS);
        let into = copied(&cmd)
            .is_some_and(|copy| matches!(copy.dest, Some(Dest::Into(_))) || copy.sources.len() < 2);
        if last && !into {
            cmd.words.pop();
        }
        let from = at.and_then(|at| self.parsed.piped_from(at));
        let first = from.and_then(|[first, _]| self.parsed.commands.get(first));
        if let Some(finder) = first.filter(|first| Finder::read(first).is_some()) {
            let named = |word: &Word| Word {
                text: word.text.replace(XARGS, NAME),
                dynamic: word.text != XARGS && word.dynamic,
                ..word.clone()
            };
            let run: Vec<Word> = cmd.words.iter().map(named).collect();
            return handed_on(&finddelete::acting(finder, &run), scope, made);
        }
        let mut links: Vec<PathBuf> = made.to_vec();
        if let Some(dir) = scope.dir.as_deref() {
            let entries = crate::localfs::below_once(dir, FEW_ENTRIES);
            let is_link = |e: &&crate::localfs::Below| {
                e.file_type.is_some_and(|file_type| file_type.is_symlink())
            };
            let found = entries.iter().take(FEW_ENTRIES).filter(is_link);
            links.extend(found.map(|e| dir.join(&e.rel)));
        }
        self.with_unnamed(&cmd, scope, &links)
    }

    /// For a command whose words are patterns, a loop's variable or a substitution.
    fn of_words(
        &self,
        cmd: &SimpleCommand,
        at: Option<usize>,
        scope: &Scope,
        made: &[PathBuf],
    ) -> Vec<Spelled> {
        let open = |word: &Word| word.dynamic || is_pattern(&word.text) || word.text.contains('{');
        let lists = || {
            let may_list = || found::may_list(&self.parsed.source);
            *self.lists.get_or_init(may_list)
        };
        if !cmd.words.iter().skip(1).any(open) || (made.is_empty() && !lists()) {
            return Vec::new();
        }
        let mut out = Vec::new();
        let listed = cmd.words.iter().any(|w| w.text.contains(['$', '`']));
        if let Some(at) = at.filter(|_| listed) {
            let looped = self.looped.get_or_init(|| loops::loops(self.parsed));
            if lists() {
                let finders = found::run_on_lists(self.parsed, at, cmd, looped);
                out.extend(finders.iter().flat_map(|(_, f)| handed_on(f, scope, made)));
            }
            for turn in loops::turns(looped, self.parsed, at, cmd) {
                if let Turn::Command(turn) = turn {
                    out.extend(self.with_unnamed(&turn, scope, made));
                    out.push((turn, None));
                }
            }
            if !out.is_empty() {
                return out;
            }
            // A finder that takes none of the links leaves nothing to ask.
            if lists() && !found::only_listed(self.parsed, at, cmd, looped).is_empty() {
                return out;
            }
        }
        out.extend(self.with_unnamed(cmd, scope, made));
        out
    }

    /// `cmd` with each of `links`, or a folder above one, that its sources may stand for: what a pattern
    /// matches, and for a source the line does not show any that fits what it spells around that.
    fn with_unnamed(&self, cmd: &SimpleCommand, scope: &Scope, links: &[PathBuf]) -> Vec<Spelled> {
        if links.is_empty() {
            return Vec::new();
        }
        let sources = sources(cmd);
        let mut seen = HashSet::new();
        let words = sources.iter().filter_map(|at| cmd.words.get(*at));
        let named = words.flat_map(|word| self.may_name(word, scope, links));
        let taken: Vec<PathBuf> = named.filter(|path| seen.insert(path.clone())).collect();
        let taken = moving(cmd, scope, taken);
        if taken.is_empty() {
            return Vec::new();
        }
        let mut words = Vec::new();
        for (at, word) in cmd.words.iter().enumerate() {
            if sources.first() == Some(&at) {
                words.extend(taken.iter().map(|path| plain(path)));
            }
            if !sources.contains(&at) {
                words.push(word.clone());
            }
        }
        vec![(with_words(cmd, words), None)]
    }

    /// Which of `links` and the folders above them the source `word` may name without spelling it out.
    fn may_name(&self, word: &Word, scope: &Scope, links: &[PathBuf]) -> Vec<PathBuf> {
        let dir = scope.dir.as_deref();
        let texts = match word.text.contains(NAME) || word.text.contains(XARGS) {
            true => Vec::new(),
            false => scope.texts(word),
        };
        let shown = |text: &super::Text| !text.text.is_empty() && !text.text.contains(['$', '`']);
        if texts.is_empty() || !texts.iter().all(shown) {
            let around = Around::of(word, scope);
            // A link itself, or a folder below the line's own.
            let below = |path: &Path| dir.is_some_and(|dir| path.starts_with(dir) && path != dir);
            let named = links
                .iter()
                .flat_map(|link| link.ancestors().enumerate())
                .filter(|(up, path)| (*up == 0 || below(path)) && around.fits(path));
            return named.map(|(_, path)| path.to_path_buf()).collect();
        }
        let dots = || folders::dotglob(&self.parsed.commands);
        let patterns = texts.iter().filter(|text| text.pattern);
        let patterns = patterns.filter_map(|text| absolute(&text.text, dir));
        let matched = |pattern: PathBuf| {
            let dots = *self.dots.get_or_init(dots);
            let named = links
                .iter()
                .filter_map(|link| named_by(&pattern, link, dots));
            named.map(Path::to_path_buf).collect::<Vec<_>>()
        };
        patterns.flat_map(matched).collect()
    }
}

/// Whether `key` is in `known` only from a command that runs after `place`, or not at all; it is then from
/// `place`.
fn first<K: std::hash::Hash + Eq>(
    known: &RefCell<HashMap<K, Place>>,
    key: K,
    place: Place,
) -> bool {
    let mut known = known.borrow_mut();
    let before = |of: &Place| of.0 == place.0 && of.1 <= place.1;
    let new = !known.get(&key).is_some_and(before);
    if new {
        known.insert(key, place);
    }
    new
}

/// What a word spells around a part that the line does not show: the folder before it, and the name after it
/// (`app/$f`, `"$SRC"/config.json`).
struct Around {
    folder: Option<PathBuf>,
    name: Option<String>,
}

/// What may stand in a part of a word that the line does not show.
const HIDDEN: &[char] = &['$', '`', '{', '}', '(', ')', '"', '\''];

/// The last name of `word` where the line spells it after a part that it does not show
/// (`"$(brew --prefix)"/include`).
pub(super) fn name_after(word: &Word) -> Option<&str> {
    let (_, name) = word.text.trim_end_matches('/').rsplit_once('/')?;
    let spelled = !name.is_empty() && !name.contains(HIDDEN) && !matches!(name, "." | "..");
    spelled.then_some(name)
}

impl Around {
    fn of(word: &Word, scope: &Scope) -> Around {
        let text = word.text.as_str();
        let before = text.find(HIDDEN).map_or(text, |at| &text[..at]);
        let folder = before.rfind('/').map(|at| &before[..=at]);
        let folder = folder.map(|folder| scope.texts(&Word::spelled(folder)));
        let folder = match folder.as_deref() {
            Some([folder]) if !folder.pattern => absolute(&folder.text, scope.dir.as_deref()),
            _ => None,
        };
        Around {
            folder,
            name: name_after(word).map(str::to_string),
        }
    }

    fn fits(&self, path: &Path) -> bool {
        let below = |folder: &PathBuf| path.starts_with(folder) && path != folder;
        let own = path.file_name().map(|name| name.to_string_lossy());
        let named = |name: &String| own.is_some_and(|own| name_matches(name, &own, true));
        self.folder.as_ref().is_none_or(below) && self.name.as_ref().is_none_or(named)
    }
}

/// What the finder `cmd` hands the copies and moves it runs, each spelled with the link.
fn handed_on(cmd: &SimpleCommand, scope: &Scope, made: &[PathBuf]) -> Vec<Spelled> {
    let runs = |run: &[Word]| !moves_in(cmd, run).is_empty();
    // Each from the folder the entry is in, under its own name (`-execdir`).
    let there = cmd
        .words
        .iter()
        .any(|w| matches!(w.text.as_str(), "-execdir" | "-okdir"));
    let only_names = !finddelete::only_lists(cmd) && cmd.words.iter().any(|w| w.text == "-printf");
    let mut out = Vec::new();
    for handing in links::handings(cmd, scope, made, &runs) {
        for run in moves_in(cmd, &handing.run) {
            let filled = |handed: &[Handed]| {
                let mut words = Vec::new();
                for word in &run.words {
                    match word.text == NAME {
                        true => words.extend(handed.iter().map(|one| plain(&one.path))),
                        false => {
                            words.extend(handed.first().map(|one| fill(word, one, only_names)));
                        }
                    }
                }
                with_words(&run, words)
            };
            let whole = |word: &Word| word.text == NAME || !word.text.contains('{');
            let apart = there || !run.words.iter().all(whole);
            if !apart {
                let paths = handing.paths.iter().map(|one| one.path.clone());
                let paths = moving(&run, scope, paths.collect());
                let mut paths: HashSet<PathBuf> = paths.into_iter().collect();
                let mut handed = handing.paths.clone();
                handed.retain(|one| paths.remove(&one.path));
                if !handed.is_empty() {
                    out.push((filled(&handed), None));
                }
                continue;
            }
            for one in handing.paths.chunks(1).take(MAX_TEXTS) {
                let folder = one.first().and_then(|one| one.path.parent());
                let folder = folder.filter(|_| there).map(Path::to_path_buf);
                out.push((filled(one), folder));
            }
        }
    }
    out
}

/// Those of `paths` that the copy or move `cmd` can take: not what is where they go already, and no folder
/// that this is in.
fn moving(cmd: &SimpleCommand, scope: &Scope, mut paths: Vec<PathBuf>) -> Vec<PathBuf> {
    let dest = copied(cmd).and_then(|copy| copy.dest);
    let dest = dest.map(|dest| match dest {
        Dest::Into(dest) | Dest::Last(dest) | Dest::File(dest) => scope.texts(&dest),
    });
    let dests = dest.iter().flatten();
    let dests = dests.filter_map(|dest| absolute(&dest.text, scope.dir.as_deref()));
    for dest in dests {
        paths.retain(|path| !dest.starts_with(path) && path.parent() != Some(&dest));
    }
    paths
}

/// The copies and moves that the program `run` of the finder `cmd` does with what it is handed: itself,
/// behind a wrapper, or in the script a shell is given.
fn moves_in(cmd: &SimpleCommand, run: &[Word]) -> Vec<SimpleCommand> {
    let itself = with_words(cmd, run.to_vec());
    let takes = |cmd: &SimpleCommand| {
        takes_links(cmd) && cmd.words.iter().skip(1).any(|w| w.text.contains('{'))
    };
    if takes(&itself) {
        return vec![itself];
    }
    let parsed = itself.spelled().map(|text| shell::parse(&text));
    let commands = parsed.map(|parsed| parsed.commands).unwrap_or_default();
    commands.into_iter().filter(takes).collect()
}

/// `word` with what a finder or fd puts in for `handed`: its path, and fd's name (`{/}`), folder (`{//}`) and
/// both without the extension (`{/.}`, `{.}`). With `only_names` the finder prints a name alone.
fn fill(word: &Word, handed: &Handed, only_names: bool) -> Word {
    if !word.text.contains('{') {
        return word.clone();
    }
    let path = &handed.path;
    let part = |part: Option<&std::ffi::OsStr>| {
        let part = part.map(|part| part.to_string_lossy().into_owned());
        part.unwrap_or_default()
    };
    let name = part(path.file_name());
    // One with something before it goes on from there as the finder prints it (`b/{}`).
    let shown = match &handed.shown {
        _ if only_names => name.clone(),
        Some(shown) if !word.text.starts_with('{') => shown.clone(),
        _ => path.to_string_lossy().into_owned(),
    };
    let fills = [
        ("{//}", part(path.parent().map(Path::as_os_str))),
        ("{/.}", part(path.file_stem())),
        ("{/}", name),
        (
            "{.}",
            path.with_extension("").to_string_lossy().into_owned(),
        ),
        (NAME, shown),
    ];
    let mut text = word.text.clone();
    for (fill, with) in fills {
        text = text.replace(fill, &with);
    }
    Word {
        text,
        ..word.clone()
    }
}

/// Whether `cmd` is a copy or a move that may take a link as itself.
fn takes_links(cmd: &SimpleCommand) -> bool {
    matches!(
        cmd.program().as_str(),
        "cp" | "gcp" | "mv" | "gmv" | "rsync" | "ditto"
    )
}

/// Which words of the copy or move `cmd` are what it takes.
fn sources(cmd: &SimpleCommand) -> Vec<usize> {
    let copy = copied(cmd);
    let mut out: Vec<usize> = Vec::new();
    for source in copy.iter().flat_map(|copy| &copy.sources) {
        let mut at = cmd.words.iter().enumerate().skip(1);
        let own = at.find(|(at, word)| *word == source && !out.contains(at));
        out.extend(own.map(|(at, _)| at));
    }
    out
}

/// The word that names `path` and nothing else.
fn plain(path: &Path) -> Word {
    Word {
        text: path.to_string_lossy().into_owned(),
        quoted: true,
        ..Word::default()
    }
}

fn with_words(cmd: &SimpleCommand, words: Vec<Word>) -> SimpleCommand {
    SimpleCommand {
        words,
        ..cmd.clone()
    }
}

/// `link` or the folder above it that the shell pattern `pattern`, a full path, may stand for: part by part,
/// `**` for any number of them. A leading `*` or `?` matches no dot name but where `dots` says so.
pub(crate) fn named_by<'a>(pattern: &Path, link: &'a Path, dots: bool) -> Option<&'a Path> {
    let deep = pattern.components().any(|part| part.as_os_str() == "**");
    let (parts, own) = (pattern.components().count(), link.components().count());
    let above = link.ancestors().enumerate();
    let mut above = above.filter(|(up, _)| deep || own - up == parts);
    above
        .find(|(_, path)| names(pattern, path, dots))
        .map(|(_, path)| path)
}

fn names(pattern: &Path, path: &Path, dots: bool) -> bool {
    let parts = |path: &Path| -> Vec<String> {
        let parts = path.components();
        parts
            .map(|part| part.as_os_str().to_string_lossy().into_owned())
            .collect()
    };
    parts_match(&parts(pattern), &parts(path), dots)
}

fn parts_match(pattern: &[String], path: &[String], dots: bool) -> bool {
    match (pattern.split_first(), path.split_first()) {
        (None, None) => true,
        (Some((any, rest)), _) if any == "**" => {
            let deeper = || {
                let (name, more) = path.split_first()?;
                (dots || !name.starts_with('.')).then(|| parts_match(pattern, more, dots))
            };
            parts_match(rest, path, dots) || deeper().unwrap_or(false)
        }
        (Some((part, rest)), Some((name, more))) => {
            name_matches(part, name, dots) && parts_match(rest, more, dots)
        }
        _ => false,
    }
}

/// Whether the part `pattern` of a shell pattern, or a name spelled out, is `name`. One the `glob` crate
/// cannot read may be.
fn name_matches(pattern: &str, name: &str, dots: bool) -> bool {
    if pattern == name {
        return true;
    }
    if !is_pattern(pattern) || (!dots && name.starts_with('.') && !pattern.starts_with('.')) {
        return false;
    }
    let pattern = pattern.replace("**", "*").replace("[^", "[!");
    glob::Pattern::new(&pattern).map_or(true, |pattern| pattern.matches(name))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gates::targets::{line_links, LineLinks};

    fn links(line: &str) -> LineLinks {
        let env = |_: &str| None;
        let (home, dir) = (Path::new("/nowhere/h"), Path::new("/nowhere/h/w"));
        let start = Scope::new(&env, Some(home), None, dir, false);
        line_links(&shell::parse(line), &start)
    }

    /// Where the line puts the link at `at`, below its folder, by its own word for where it leads.
    fn leads(line: &str, at: &str) -> Option<Vec<PathBuf>> {
        links(line).leads_of(&Path::new("/nowhere/h/w").join(at))
    }

    #[test]
    fn a_moved_link_leads_where_it_did_and_from_its_new_folder() {
        let home = |rest: &str| Path::new("/nowhere/h").join(rest);
        for moves in [
            "mv app/l b/",
            "mv app/* b/",
            "find app -type l -exec mv {} b/ \\;",
        ] {
            let to_ours = leads(&format!("ln -s ~/x app/l; {moves}"), "b/l");
            assert!(to_ours.is_some_and(|to| to.contains(&home("x"))), "{moves}");
            let beside = leads(&format!("ln -s ../x app/l; {moves}"), "b/l");
            let beside = beside.unwrap_or_default();
            let beside: Vec<PathBuf> = beside.iter().map(|to| super::super::lexical(to)).collect();
            assert!(beside.contains(&home("w/x")), "{moves}: {beside:?}");
            let own = leads(&format!("ln -s x app/l; {moves}"), "b/l");
            assert!(own.is_some_and(|to| to.contains(&home("w/b/x"))), "{moves}");
        }
    }

    #[test]
    fn a_move_takes_no_link_that_it_does_not_mean() {
        let taken = |moves: &str| {
            leads(
                &format!("ln -s ~/x app/.l; ln -s ~/x app/l.js; {moves}"),
                "b/.l",
            )
        };
        for moves in [
            "mv app/* b/",
            "mv app/l* b/",
            "find app -name '*.js' -exec mv {} b/ \\;",
            "find app -type f -exec mv {} b/ \\;",
            "fd . app -x mv {} b/",
            "mv \"app/$(cat n)/l.js\" b/",
        ] {
            assert_eq!(taken(moves), None, "{moves}");
        }
        for moves in [
            "mv app/.* b/",
            "shopt -s dotglob; mv app/* b/",
            "find app -name '.*' -exec mv {} b/ \\;",
            "fd -H . app -x mv {} b/",
        ] {
            assert!(taken(moves).is_some(), "{moves}");
        }
        // The folder that holds it becomes `b` where there is none, or goes into it.
        let above = "ln -s ~/x app/l; find app -maxdepth 0 -exec mv {} b/ \\;";
        assert!(leads(above, "b/l").is_some() && leads(above, "b/app/l").is_some());
    }

    /// A line that moves everything again and again names each link once, and past a bound any place may have
    /// one: what is looked at does not grow with each move.
    #[test]
    fn many_moves_put_each_link_once() {
        let times = |count: usize, moves: &str| {
            let made = (0..40).map(|n| format!("ln -s ~/x{n} app/l{n}; "));
            let moved = (0..count).map(|n| moves.replace('#', &n.to_string()));
            links(&made.chain(moved).collect::<String>())
        };
        for moves in ["mv app/* b/; ", "find app -type l -exec mv {} b/ \\; ; "] {
            let (twice, often) = (times(2, moves), times(40, moves));
            assert_eq!(twice.made.len(), often.made.len(), "{moves}");
            assert!(!often.anywhere, "{moves}");
        }
        for moves in [
            "mv app/* b#/; ",
            "mv \"$f\" b#/; ",
            "find . -exec mv {} b#/ \\; ; ",
        ] {
            let many = times(40, moves);
            assert!(
                many.made.len() < 4 * MAX_PUT && many.anywhere,
                "{moves}{}",
                many.made.len()
            );
        }
    }
}

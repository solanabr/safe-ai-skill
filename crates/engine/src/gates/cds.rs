//! What the `cd`s of a line say of the folder its commands run in where the hook cannot place it,
//! for the guards that judge a path there by its name.
//!
//! [`Scope`] follows the folder as far as the hook can. Past that, the words of the `cd` still say
//! something: a loop spells out each folder it goes into (`for d in app site; do cd "$d"`), and a
//! variable nothing sets, or a script's own folder, names none by itself ([`LineNames`]).

use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};

use crate::context::shell::{Parsed, SimpleCommand, Step, Word};
use crate::gates::fetchexec;
use crate::gates::secretpath;
use crate::gates::targets::{self, KnownSource, Scope};
use crate::gates::unknowns::{LineNames, UNSET};

/// Most folders a `cd` may go into, each judged by itself; past it the names in them are not read.
const MAX_FOLDERS: usize = 32;

/// Where a command runs, beside what its [`Scope`] says.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) enum Folder {
    /// Where its scope has it, or anywhere when that does not know.
    #[default]
    Placed,
    /// In one of these, which the line spells out or a pattern of it matches.
    Among(Vec<PathBuf>),
    /// Below a part that names nothing by itself: what the line spells after it, `src` for
    /// `cd "$PKG_DIR"/src`.
    Unset(PathBuf),
    /// Anywhere: a substitution may print any folder, and a `..` after a part that is not there
    /// may lead to one.
    Anywhere,
}

/// What a guard keeps for each folder of a line, as its `cd`s go: a subshell leaves the one the
/// line had before it (`(cd "$D" && make); cat x`).
#[derive(Debug, Default)]
pub(crate) struct ByCd<T> {
    after: HashMap<usize, T>,
    /// For the `cd` seen last, until its scope has taken it.
    next: T,
}

impl<T: Clone + Default> ByCd<T> {
    /// What holds for a command that sees `scope`: after a move the guard gave no state for
    /// ([`ByCd::then`]), what the scope says alone, the default.
    pub(crate) fn at(&mut self, scope: &Scope) -> T {
        let next = &mut self.next;
        let after = self.after.entry(scope.moved());
        after.or_insert_with(|| std::mem::take(next)).clone()
    }

    /// What holds after the `cd`, `pushd` or `popd` the guard is at.
    pub(crate) fn then(&mut self, state: T) {
        self.next = state;
    }
}

/// Where the `cd` or `pushd` `cmd`, which sees `scope` and runs in `from`, goes. `holds` says of a
/// folder the line spells whether a name in it the hook does not know may be a guarded one
/// (`~/.claude/plugins/data/"$D"`): there it is any.
pub(crate) fn folder_after(
    cmd: &SimpleCommand,
    scope: &Scope,
    names: &LineNames,
    from: &Folder,
    holds: &dyn Fn(&Path) -> bool,
) -> Folder {
    let args = cmd.words.get(1..).unwrap_or_default();
    let target = args
        .iter()
        .find(|w| !w.text.starts_with('-') || w.text == "-");
    let Some(target) = target.filter(|w| w.text != "-") else {
        return Folder::Placed;
    };
    let known = |spelled: &str| secretpath::known_in(scope, spelled);
    if let Some(read) = names.unset_parts(&target.text, &known) {
        let guarded = read.iter().any(|text| {
            let (spelled, _) = text.split_once(UNSET).unwrap_or((text, ""));
            let folder = spelled.rsplit_once('/').map_or("", |(folder, _)| folder);
            let folder = crate::context::shell::Word::spelled(folder);
            !folder.text.is_empty()
                && scope.texts(&folder).iter().any(|text| {
                    let path = targets::absolute(&text.text, scope.dir.as_deref());
                    path.is_some_and(|path| holds(&path))
                })
        });
        return match guarded {
            true => Folder::Anywhere,
            false => Folder::Unset(
                read.first()
                    .map_or_else(PathBuf::new, |text| after_unset(text)),
            ),
        };
    }
    let texts = scope.texts(target);
    let filled = |text: &targets::Text| text.empty.is_empty() && text.any.is_empty();
    if texts.is_empty() || !texts.iter().all(filled) {
        return Folder::Anywhere;
    }
    let rooted = |text: &targets::Text| Path::new(&text.text).has_root();
    let relative = !texts.iter().all(rooted);
    let steps_back = || scope.landings(target).iter().any(|l| l.is_unknown());
    let from: Vec<PathBuf> = match from {
        Folder::Unset(tail) if relative => {
            let tail = tail.join(&texts[0].text);
            let one = texts.len() == 1 && !texts[0].pattern;
            return Folder::Unset(match one {
                true => folded(&tail),
                false => PathBuf::new(),
            });
        }
        Folder::Anywhere if relative => return Folder::Anywhere,
        Folder::Among(folders) => folders.clone(),
        Folder::Placed if relative && scope.unplaced_dir() => return Folder::Anywhere,
        _ if steps_back() => return Folder::Anywhere,
        _ if texts.len() == 1 && !texts[0].pattern => return Folder::Placed,
        _ => scope.dir.iter().cloned().collect(),
    };
    let mut found: Vec<PathBuf> = Vec::new();
    for dir in &from {
        for text in &texts {
            let paths = match text.pattern {
                true => targets::matches(&text.text, Some(dir)),
                false => targets::absolute(&text.text, Some(dir))
                    .into_iter()
                    .collect(),
            };
            for path in paths {
                let folder = !text.pattern || crate::localfs::is_dir(&path);
                if folder && !found.contains(&path) {
                    found.push(path);
                }
            }
            if found.len() > MAX_FOLDERS {
                return Folder::Unset(PathBuf::new());
            }
        }
    }
    if !found.is_empty() {
        return Folder::Among(found);
    }
    // A pattern that matches nothing: in a folder that is there no folder of ours, in one the line
    // is yet to make (`ln -s ~/x m && for d in m/*`) any.
    let there = |text: &targets::Text| {
        let spelled = text.text.split(['*', '?', '[']).next().unwrap_or_default();
        let folder = spelled.rsplit_once('/').map_or("", |(folder, _)| folder);
        let mut paths = from.iter().map(|dir| match folder {
            "" if !Path::new(&text.text).has_root() => dir.clone(),
            folder => dir.join(folder),
        });
        paths.all(crate::localfs::is_dir)
    };
    match texts.iter().all(there) {
        true => Folder::Unset(PathBuf::new()),
        false => Folder::Anywhere,
    }
}

/// The most bytes read of a file whose lines a loop goes into.
const MAX_LIST: u64 = 64 << 10;

/// Commands that pass on lines of what they read as they are.
const PASS_LINES: &[&str] = &["cat", "head", "tail", "sort", "uniq", "grep"];

/// `scope` has its command in the folder the guard knows the line to be in ([`scope_in`]). Where that is
/// not known either no file is read, and what is below it is for the guard to say.
pub(crate) fn folder_read(
    parsed: &Parsed,
    at: usize,
    cmd: &SimpleCommand,
    scope: &Scope,
) -> Option<Folder> {
    let mut words = cmd.words.iter().skip(1);
    let target = words.find(|w| !w.text.starts_with('-'))?;
    let spelled = target.text.strip_prefix('$')?;
    let (name, rest) = match spelled.strip_prefix('{') {
        Some(inner) => inner.split_once('}')?,
        None => {
            let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
            spelled.split_at(spelled.find(|c| !word(c)).unwrap_or(spelled.len()))
        }
    };
    let plain = name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') && !name.is_empty();
    if !plain
        || rest.contains(['$', '`', '*', '?', '['])
        || !(rest.is_empty() || rest.starts_with('/'))
    {
        return None;
    }
    let reads = |cmd: &SimpleCommand| {
        cmd.program() == "read" && cmd.words.iter().skip(1).any(|w| w.text == name)
    };
    // The innermost loop around the `cd` whose `read` gives the name.
    let read_in = |&&[from, to]: &&[usize; 2]| {
        (from..to).contains(&at)
            && parsed
                .commands
                .get(from..at)
                .is_some_and(|before| before.iter().any(reads))
    };
    let &[from, _] = parsed.loops().iter().find(read_in)?;
    let gives = |step: &Step| match step {
        Step::Assign(word) => word.text.split_once('=').is_some_and(|(n, _)| n == name),
        _ => false,
    };
    if parsed.steps.iter().any(gives) {
        return None;
    }
    let tail = folded(Path::new(rest.trim_start_matches('/')));
    let files: Vec<Word> = match parsed.group_reads.iter().rfind(|(first, _)| *first == from) {
        Some((_, file)) => vec![file.clone()],
        None => match piped_into(parsed, from)? {
            Fed::Files(files) => files,
            Fed::Listed => return Some(Folder::Unset(tail)),
        },
    };
    let only = parsed
        .commands
        .get(from..at)?
        .iter()
        .find(|cmd| reads(cmd))?;
    let only = only
        .words
        .iter()
        .skip(1)
        .filter(|w| !w.text.starts_with('-'))
        .count()
        == 1;
    let Some(dir) = scope.dir.as_deref().filter(|_| !scope.unplaced_dir()) else {
        return Some(Folder::Unset(tail));
    };
    let mut lines: Vec<String> = Vec::new();
    for path in files.iter().flat_map(|file| scope.paths(file)) {
        if scope.wrote_text(&path) {
            return None;
        }
        let text = fetchexec::read_capped(&path, MAX_LIST).unwrap_or_default();
        lines.extend(text.lines().map(|line| line.trim().to_string()));
    }
    lines.retain(|line| !line.is_empty());
    lines.sort();
    lines.dedup();
    let elsewhere = |line: &str| line.starts_with(['/', '~']) || line.split('/').any(|p| p == "..");
    // More than one name for a line's words: which is this one is not read.
    if !only || lines.len() > MAX_FOLDERS {
        let mut words = lines
            .iter()
            .flat_map(|line| line.split([' ', '\t', ',', ':', ';']));
        return (!words.any(elsewhere)).then_some(Folder::Unset(tail));
    }
    if lines.is_empty() {
        return Some(Folder::Unset(tail));
    }
    let home = scope.texts(&Word::spelled("~"));
    let home = home.first().map(|t| t.text.clone()).unwrap_or_default();
    let folder = |line: &String| {
        // A shell does not expand a `~` it reads; a tool the line goes through may.
        let line = match line.strip_prefix('~') {
            Some(below) if below.is_empty() || below.starts_with('/') => format!("{home}{below}"),
            _ => line.clone(),
        };
        targets::lexical(&dir.join(line).join(&tail))
    };
    Some(Folder::Among(lines.iter().map(folder).collect()))
}

/// What a pipe hands a loop.
enum Fed {
    /// The lines of these files.
    Files(Vec<Word>),
    /// Names that `find`, `ls` or `git ls-files` lists from where the line spells out.
    Listed,
}

/// What the pipe before the line's command `first` hands it, where the hook can tell ([`PASS_LINES`]).
fn piped_into(parsed: &Parsed, first: usize) -> Option<Fed> {
    let piped = |at: usize| parsed.streams_of(at).is_some_and(|s| s.pipes_out);
    let from = (0..first).rev().take_while(|at| piped(*at)).last()?;
    let (source, filters) = parsed.commands.get(from..first)?.split_first()?;
    if !filters
        .iter()
        .all(|cmd| PASS_LINES.contains(&cmd.program().as_str()))
    {
        return None;
    }
    if source.program() == "cat" {
        let files = source
            .words
            .iter()
            .skip(1)
            .filter(|w| !w.text.starts_with('-'));
        let files: Vec<Word> = files.cloned().collect();
        return (!files.is_empty()).then_some(Fed::Files(files));
    }
    let code: Vec<&str> = source.words.iter().map(|w| w.text.as_str()).collect();
    match targets::known_source(&code.join(" "))? {
        KnownSource::Listed | KnownSource::Names => Some(Fed::Listed),
        KnownSource::Fresh | KnownSource::Own => None,
    }
}

/// What `text` spells after its last part that holds an [`UNSET`] one, `..` folded as text.
pub(crate) fn after_unset(text: &str) -> PathBuf {
    let after = match text.rfind(UNSET) {
        Some(at) => text[at..].split_once('/').map_or("", |(_, rest)| rest),
        None => text,
    };
    folded(Path::new(after))
}

/// `path` with its `..` folded as text; one above where it starts leads to a folder that is named by
/// nothing either.
pub(crate) fn folded(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for part in path.components() {
        match part {
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(name) => out.push(name),
            _ => {}
        }
    }
    out
}

/// `scope` with its command in `dir`, a folder [`Folder::Among`] names.
pub(crate) fn scope_in<'a>(scope: &Scope<'a>, dir: &Path) -> Scope<'a> {
    let mut placed = scope.clone();
    placed.place_in(dir);
    placed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::shell;

    /// Where the line's last command first runs, `{t}` its folder, `sub` and `lib` the ones in it, for a
    /// guard that gives a state for each of `moves`.
    fn last_with(t: &Path, line: &str, moves: &[&str]) -> Folder {
        let env = |_: &str| None;
        let parsed = shell::parse(line);
        let names = LineNames::of(&parsed);
        let start = Scope::new(&env, Some(Path::new("/home/u")), Some(t), t, false);
        let mut cds: ByCd<Folder> = ByCd::default();
        let mut found = Folder::default();
        let mut last = None;
        targets::walk(&parsed, start, &mut |cmd, streams, scope| {
            let here = cds.at(scope);
            match cmd.program().as_str() {
                program if !moves.contains(&program) => {}
                "cd" | "pushd" => {
                    let guarded = |path: &Path| path.ends_with("data");
                    cds.then(folder_after(cmd, scope, &names, &here, &guarded));
                }
                "popd" => cds.then(Folder::default()),
                _ => {}
            }
            // Not a loop's second round.
            let at = streams.map(|s| s.command);
            if at >= last {
                (last, found) = (at.map(|at| at + 1), here);
            }
        });
        found
    }

    fn last(t: &Path, line: &str) -> Folder {
        last_with(t, line, &["cd", "pushd", "popd"])
    }

    #[test]
    fn a_move_a_guard_gives_no_state_for_is_where_its_scope_says() {
        let t = std::env::temp_dir();
        // With nothing on the stack `popd` fails, and the line stays where the `cd` took it.
        for (line, want) in [
            ("pushd \"$SG_U\"; popd; x", Folder::Placed),
            ("cd \"$SG_U\"; popd; ls; x", Folder::Unset(PathBuf::new())),
            ("cd \"$SG_U\"; ls; popd; x", Folder::Unset(PathBuf::new())),
        ] {
            assert_eq!(last_with(&t, line, &["cd", "pushd"]), want, "{line}");
        }
        let after = last_with(&t, "popd; cd \"$SG_U\"; x", &["cd", "pushd"]);
        assert_eq!(after, Folder::Unset(PathBuf::new()));
    }

    #[test]
    fn a_cd_says_what_it_can_of_a_folder_the_hook_cannot_place() {
        let t = std::env::temp_dir().join(format!("sas-cds-{}", std::process::id()));
        for name in ["sub/x", "lib/x"] {
            std::fs::create_dir_all(t.join(name)).unwrap();
        }
        let t = std::fs::canonicalize(&t).unwrap();
        let unset = |tail: &str| Folder::Unset(PathBuf::from(tail));
        let among = |names: &[&str]| Folder::Among(names.iter().map(|n| t.join(n)).collect());
        let mut wrong = Vec::new();
        for (line, want) in [
            ("cd sub && x", Folder::Placed),
            ("cd \"$SG_U\" && x", unset("")),
            ("cd \"$SG_U/a/b\" && x", unset("a/b")),
            ("cd \"$SG_U/a\" && cd b && x", unset("a/b")),
            ("cd \"$SG_U/a\" && cd .. && x", unset("")),
            ("cd \"$SG_U\" && cd sub/../../c && x", unset("c")),
            ("cd \"$(dirname \"$0\")/..\" && x", unset("")),
            (
                "cd \"$(git rev-parse --show-toplevel)\" && x",
                Folder::Placed,
            ),
            ("cd /srv/data/\"$SG_U\" && x", Folder::Anywhere),
            ("cd \"$(cat d.txt)\" && x", Folder::Anywhere),
            ("cd \"$(cat d.txt)\" && cd sub && x", Folder::Anywhere),
            ("cd \"$(cat d.txt)\" && cd /srv && x", Folder::Placed),
            ("(cd \"$(cat d.txt)\" && ls); x", Folder::Placed),
            ("cd \"$(cat d.txt)\"; (cd \"$SG_U\"); x", Folder::Anywhere),
            ("pushd \"$SG_U\"; popd; x", Folder::Placed),
            (
                "for d in sub lib; do cd \"$d\" && x; done",
                among(&["sub", "lib"]),
            ),
            (
                "for d in */; do cd \"$d\" && x; done",
                among(&["lib", "sub"]),
            ),
            ("for d in no*/; do cd \"$d\" && x; done", unset("")),
            ("for d in new/*; do cd \"$d\" && x; done", Folder::Anywhere),
        ] {
            let got = last(&t, line);
            let sorted = |folder: &Folder| match folder {
                Folder::Among(dirs) => {
                    let mut dirs: Vec<PathBuf> = dirs.iter().map(|d| folded(d)).collect();
                    dirs.sort();
                    Folder::Among(dirs)
                }
                other => other.clone(),
            };
            if sorted(&got) != sorted(&want) {
                wrong.push(format!("{line}: {got:?}, not {want:?}"));
            }
        }
        std::fs::remove_dir_all(&t).unwrap();
        assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
    }
}

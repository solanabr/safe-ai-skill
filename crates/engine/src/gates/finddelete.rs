//! What a `find` or an `fd` could delete or read: one reader for `find` and its look-alikes.
//! `gfind`, `bfs`, `busybox find` and `toybox find` read as `find`; `fd` (`fdfind`) reads as
//! itself.
//!
//! **find.** Its expression is evaluated for each file a guard protects that it could reach
//! ([`expr`]). That covers `!`/`-not`, `-a`/`-and` or none, `-o`/`-or`, GNU's `,` and parentheses.
//! Each test is true, false, or either when the hook cannot know: a value from a substitution, a
//! file's age or owner, a `-regex`. A file's size, mode, inode and link count (`-size`, `-perm`,
//! `-inum`, `-samefile`, `-links`) are read on disk, as a name is read from the path. An action
//! counts where it stands: `find ~ -name x.bak -o -delete` deletes all that is not named `x.bak`,
//! and `-delete -name x.bak` deletes before it tests.
//!
//! **Programs.** A program a finder runs deletes what it is handed when it deletes or changes it: a
//! deleter, `mv`, `truncate`, `cp` onto it, an interpreter running code, a finder that deletes, or
//! a shell whose code, read as a script, does one of these or writes through a redirect. One that
//! takes a folder with all in it (`-exec rm -rf {} +`) may take each folder from the start down to
//! the file; `rm` and `unlink` without `-r` take files only.
//!
//! **fd.** Its pattern and options select what it finds, and a program it runs
//! (`-x`/`--exec`, `-X`/`--exec-batch`) acts on every match ([`fd`]).
//!
//! **Links.** A start that is a link is entered only with `-H`, `-L`, `-follow` or a slash after it;
//! fd enters it. Under `-L`/`-follow` (fd's `-L`) find follows the links inside a start too. The
//! reader walks the start for them within the run's lookups and judges each where it leads; when the
//! lookups run out first, at its worst, or for a guard that asks to be told, not at all
//! ([`Reading::unfinished`]). It walks only when the finder could act on a protected file wherever a
//! link leads, so `find -L . -name '*.pyc' -delete` costs nothing. After a `cd` the hook cannot
//! place, and from a start it cannot, the finder may be anywhere (`/`); one that names nothing by
//! itself (`"$OUT_DIR"`, `"$(dirname "$0")"`) leads to a guarded file only for a guard that says so,
//! or by a name a test spells ([`Reading::twin`]).
//!
//! A finder with no test that can pick out one file (a name or path, or its size, mode, inode or
//! link count) deletes all of a folder. Below the protected folders that is the delete guard's
//! (`find ~ -mindepth 1 -delete`). In one of them it is the guard's own
//! (`gfind <data dir> -delete`, or through a link `-L` follows).
//!
//! A finder whose names it prints a pipe takes to an `xargs` that deletes them deletes what it
//! prints (`find … -print0 | xargs -0 rm -rf`, [`feeds_deleter`]). [`line_could_read`] asks the
//! same of a finder that runs a program on what it finds, or pipes the names to an `xargs` that
//! runs one (`-exec cat {} \;`, `| xargs cat`). A program that only shows them (`-exec ls -l {} +`)
//! does not count.
//!
//! The tamper guard asks this for safe-ai-skill's own files ([`line_could_delete`],
//! [`line_could_read`]). Its surface guard reads a finder's starts with [`Finder`].

mod expr;
mod fd;
pub(crate) mod links;
mod pattern;

use std::path::{Component, Path, PathBuf};

use crate::context::shell::{self, SimpleCommand, Word};
use crate::gates::cds::{folder_after, scope_in, ByCd, Folder};
use crate::gates::unknowns::LineNames;
use crate::gates::{secretpath, targets, wipe};

use expr::{Act, Kind, Node, Oracle, Takes, Test, Tri};
use fd::{FileKind, Seen};

/// The programs that read as `find`. `busybox find` and `toybox find` run its applet.
pub(crate) const FINDS: &[&str] = &["find", "gfind", "bfs"];

/// The programs that read as `fd`.
pub(crate) const FDS: &[&str] = &["fd", "fdfind"];

/// Each program an `fd` given `args` runs on what it finds (`-x`/`--exec`, `-X`/`--exec-batch`),
/// with its words up to a `;` or the end ([`fd`]).
pub(crate) fn fd_programs(args: &[Word]) -> Vec<Vec<Word>> {
    fd::parse_fd(args).programs
}

/// Most matches of a start's pattern. A protected folder is listed in full ([`listed_from`]).
const MAX_ENTRIES: usize = 512;

/// What a finder must not delete: the files of a folder, resolved on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Target {
    /// The folder, resolved on disk ([`crate::localfs::canonicalize`]).
    pub(crate) root: PathBuf,
    /// Every entry in it counts (a data dir), not only `files`.
    pub(crate) whole: bool,
    /// Files in it that count whether they are there yet or not, as paths from `root`
    /// (`tier.json`, `hooks/hooks.json`, a wallet's `id.json`).
    pub(crate) files: Vec<String>,
}

/// What [`line_could_delete`] found: the start the finder names, as spelled, and which target it
/// could delete there (an index into the targets it was given).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Reach {
    pub(crate) start: String,
    pub(crate) target: usize,
}

/// What a guard asks of a finder. `piped`: what it prints goes to a program `xargs` runs on it,
/// which deletes it ([`feeds_deleter`]), taking what `takes` says of a folder, or reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Question {
    Delete { piped: bool, takes: Takes },
    Read { piped: bool },
}

impl Question {
    fn piped(self) -> bool {
        match self {
            Question::Delete { piped, .. } | Question::Read { piped } => piped,
        }
    }
}

/// Whether the command at `at` of `parsed` hands what it prints, through a pipe, to a program
/// `xargs` runs that deletes it (`find … -print0 | xargs -0 rm -rf`). The parse keeps that program
/// with the word `$XARGS` for what `xargs` adds; `xargs` alone runs `echo`.
pub(crate) fn feeds_deleter(parsed: &shell::Parsed, at: usize) -> bool {
    taker(parsed, at).is_some_and(|(cmd, _)| {
        let runs = cmd.words.first().is_some_and(|w| !is_handed(w));
        runs && cmd.words.iter().any(is_handed) && expr::Run::of(&cmd.words, false).deletes
    })
}

/// Commands that pass on what a pipe hands them, line by line: all of the lines, some of them or a
/// part of each.
const FILTERS: &[&str] = &[
    "awk", "cat", "cut", "egrep", "fgrep", "gawk", "ggrep", "ghead", "grep", "gsed", "gsort",
    "gtail", "head", "mawk", "rg", "sed", "shuf", "sort", "tac", "tail", "tee", "tr", "uniq",
];

/// Whether `cmd` passes on what it reads ([`FILTERS`]).
pub(crate) fn passes_on(cmd: &SimpleCommand) -> bool {
    FILTERS.contains(&cmd.program().as_str())
}

/// The word the parser keeps for what `xargs` adds.
fn is_handed(word: &Word) -> bool {
    word.dynamic && word.text == "$XARGS"
}

/// The command that takes what the one at `at` of `parsed` prints, through a pipe and past
/// [`FILTERS`], and whether one of those stands between.
fn taker(parsed: &shell::Parsed, at: usize) -> Option<(&SimpleCommand, bool)> {
    let mut at = at;
    let mut filtered = false;
    loop {
        let reads = reader(parsed, at)?;
        let next = parsed.commands.get(reads)?;
        if !passes_on(next) || next.words.iter().any(is_handed) {
            return Some((next, filtered));
        }
        (at, filtered) = (reads, true);
    }
}

/// The number of the command that reads the pipe the one at `at` of `parsed` writes: the next one, or a
/// shell that an `xargs` runs (`xargs sh -c 'rm -rf "$@"' _`), whose script's commands the parse has first.
fn reader(parsed: &shell::Parsed, at: usize) -> Option<usize> {
    let takes = |at: &usize| parsed.streams_of(*at).is_some_and(|s| s.pipes_in);
    parsed.streams_of(at).filter(|s| s.pipes_out)?;
    if takes(&(at + 1)) {
        return Some(at + 1);
    }
    let next = (at + 2..parsed.commands.len()).find(takes)?;
    let shell = parsed.commands.get(next).filter(|cmd| runs_shell(cmd));
    let whole = parsed
        .piped_from(next)
        .is_some_and(|[_, pipe]| pipe == at + 1);
    shell.filter(|_| whole).map(|_| next)
}

/// Whether `cmd` is a shell that an `xargs` runs.
fn runs_shell(cmd: &SimpleCommand) -> bool {
    shell::is_shell(&cmd.program()) && cmd.words.iter().any(is_handed)
}

/// The finder at `at` of `parsed` with the deleter that an `xargs` runs on what it prints
/// ([`feeds_deleter`]) run by the finder itself (`find ~ -name x | xargs rm -rf` as `find ~ \( -name
/// x \) -exec rm -rf {} +`), and whether only some of the names get there.
pub(crate) fn fed_deleter(parsed: &shell::Parsed, at: usize) -> Option<(SimpleCommand, bool)> {
    let finder = parsed.commands.get(at)?;
    Finder::read(finder).filter(|_| feeds_deleter(parsed, at))?;
    let (deleter, filtered) = taker(parsed, at)?;
    if runs_shell(deleter) {
        let name = |word: &Word| match is_handed(word) {
            true => Word::spelled("{}"),
            false => word.clone(),
        };
        let run: Vec<Word> = deleter.words.iter().map(name).collect();
        return Some((acting(finder, &run), filtered));
    }
    // `xargs -I{} rm -rf {}/dist`: what stands after the name counts.
    let named = |word: &Word| !is_handed(word) && word.text.contains("{}");
    if deleter.words.iter().any(named) {
        let words = deleter.words.iter().filter(|word| !is_handed(word));
        let run: Vec<Word> = words.cloned().collect();
        return Some((acting(finder, &run), filtered));
    }
    Some((running(finder, &deleter.words), filtered))
}

/// The finder `cmd` with the program and the options of `run` run on each name it prints.
pub(crate) fn running(cmd: &SimpleCommand, run: &[Word]) -> SimpleCommand {
    let option = |w: &&Word| w.text.starts_with('-');
    let program = run.iter().take(1);
    let program = program.chain(run.iter().skip(1).filter(option));
    let program: Vec<Word> = program.cloned().collect();
    match FDS.contains(&cmd.program().as_str()) {
        true => with_action(cmd, "-X", &program, &[]),
        false => with_action(cmd, "-exec", &program, &["{}", "+"]),
    }
}

/// The finder `cmd` with the command `run`, `{}` where a name goes, run once on each name it prints.
pub(crate) fn acting(cmd: &SimpleCommand, run: &[Word]) -> SimpleCommand {
    match FDS.contains(&cmd.program().as_str()) {
        true => with_action(cmd, "-x", run, &[]),
        false => with_action(cmd, "-exec", run, &[";"]),
    }
}

/// Whether `cmd` is a finder that prints the paths it finds, and does nothing else: it runs no program on
/// them, deletes none, and prints no text of its own (`-ls`, `-printf` but for `%p`, fd's `--format`).
pub(crate) fn only_lists(cmd: &SimpleCommand) -> bool {
    const OWN: &[&str] = &[
        "-printx",
        "-ls",
        "-files0-from",
        "-l",
        "--list-details",
        "--format",
    ];
    let own = |w: &Word| OWN.contains(&w.text.split('=').next().unwrap_or_default());
    let formats = cmd
        .words
        .windows(2)
        .filter(|pair| pair[0].text == "-printf");
    let mut formats = formats.map(|pair| pair[1].text.as_str());
    let plain = |format| matches!(format, "%p\\n" | "%p\\0" | "%p " | "%p\n");
    let other = |act: &Act| !matches!(act, Act::Print | Act::Prune);
    let finder = Finder::read(cmd).filter(|finder| !finder.worst && !finder.expr.has(&other));
    finder.is_some() && !cmd.words.iter().any(own) && formats.all(plain)
}

/// The finder `cmd` with the action `starts` that runs `run`, up to `ends`, in place of what it prints.
fn with_action(cmd: &SimpleCommand, starts: &str, run: &[Word], ends: &[&str]) -> SimpleCommand {
    let mut action = vec![Word::spelled(starts)];
    action.extend(run.iter().cloned());
    action.extend(ends.iter().map(|text| Word::spelled(text)));
    let mut words = cmd.words.clone();
    if FDS.contains(&cmd.program().as_str()) {
        words.extend(action);
        return SimpleCommand {
            words,
            ..cmd.clone()
        };
    }
    let prints = |w: &Word| matches!(w.text.as_str(), "-print" | "-print0");
    if words.iter().any(prints) {
        let each = words.into_iter().flat_map(|w| match prints(&w) {
            true => action.clone(),
            false => vec![w],
        });
        words = each.collect();
    } else {
        // Its options and starts, then the expression.
        let leads = |w: &Word| {
            matches!(
                w.text.as_str(),
                "-H" | "-L" | "-P" | "-E" | "-x" | "-X" | "-s"
            )
        };
        let begins = |w: &Word| w.text.starts_with(['-', '(', '\\', '!']) && !leads(w);
        let args = words.iter().skip(1);
        let at = 1 + args.take_while(|w| !begins(w)).count();
        let tests = words.split_off(at);
        if !tests.is_empty() {
            words.push(Word::spelled("("));
            words.extend(tests);
            words.push(Word::spelled(")"));
        }
        words.extend(action);
    }
    SimpleCommand {
        words,
        ..cmd.clone()
    }
}

/// [`could_read`] for each finder of the line `command`, as [`line_could_delete`]: one that runs
/// a program on what it finds, or pipes the names to `xargs` that runs one.
pub(crate) fn line_could_read(
    command: &str,
    cwd: Option<&Path>,
    home: Option<&Path>,
    targets: &[Target],
    reading: &Reading,
) -> Option<Reach> {
    line_reach(command, cwd, home, targets, true, reading)
}

/// Whether the finder `cmd`, run in `cwd`, could print a file of one of `targets`, which a reader
/// of its names then opens: which one, and from which start. `None` for any other command.
pub(crate) fn could_print(
    cmd: &SimpleCommand,
    cwd: &Path,
    home: Option<&Path>,
    targets: &[Target],
    reading: &Reading,
) -> Option<Reach> {
    let env = |name: &str| std::env::var(name).ok();
    let scope = targets::Scope::new(&env, home, None, cwd, false);
    reach(
        cmd,
        &scope,
        &Line::alone(&LineNames::NEW),
        targets,
        Question::Read { piped: true },
        reading,
    )
}

/// What a path is called when nothing in it has a guarded name ([`Reading::twin`]).
pub(crate) type Twin<'a> = &'a dyn Fn(&Path) -> PathBuf;

/// `guarded`, asked once of each name: a finder's reader asks it of every folder on the way to each file.
pub(crate) fn once_a_name(guarded: impl Fn(&str) -> bool) -> impl Fn(&str) -> bool {
    let asked = std::cell::RefCell::new(std::collections::HashMap::new());
    move |name| {
        if let Some(known) = asked.borrow().get(name) {
            return *known;
        }
        let is = guarded(name);
        asked.borrow_mut().insert(name.to_string(), is);
        is
    }
}

/// `path` with each name in it that is `guarded` (asked in lowercase) changed to one as long, with the
/// same extension, that no test spells: a [`Twin`].
pub(crate) fn renamed(path: &Path, guarded: impl Fn(&str) -> bool) -> PathBuf {
    let other = |name: &str| {
        let (stem, ext) = match name.rfind('.').filter(|at| *at > 0) {
            Some(at) => name.split_at(at),
            None => (name, ""),
        };
        let stem = stem.replace(|c: char| c.is_alphanumeric(), "q");
        format!("{stem}{ext}")
    };
    let parts = path.components().map(|part| {
        let name = part.as_os_str().to_string_lossy();
        match part {
            Component::Normal(_) if guarded(&name.to_lowercase()) => PathBuf::from(other(&name)),
            _ => PathBuf::from(part.as_os_str()),
        }
    });
    parts.collect()
}

/// Whether `tail`, what is spelled of a folder the hook cannot place, names a folder that a program keeps
/// in the home: a name with a leading dot (`.config/gh`), or macOS's `Library`. A lone `.claude`, which
/// a project has too, only with `claude`.
pub(crate) fn names_home_folder(tail: &Path, claude: bool) -> bool {
    let mut parts = tail.components().filter_map(|part| match part {
        Component::Normal(name) => Some(name.to_string_lossy().to_lowercase()),
        _ => None,
    });
    let found = parts.find(|name| name.starts_with('.') || name == "library");
    found.is_some_and(|name| claude || name != ".claude" || parts.next().is_some())
}

/// How a guard reads what a finder hands a program ([`line_could_read`]).
pub(crate) struct Reading<'a> {
    /// Whether the entry at this path of a target that counts all of its entries does count, by the
    /// target's index: a store's public key does not.
    pub(crate) counts: &'a dyn Fn(usize, &Path) -> bool,
    /// Most entries listed of a target that counts all of its entries, those near its folder first; a
    /// guard of its own files lists every one.
    pub(crate) most: usize,
    /// Whether a command, the finder's `{}` among its words, reads nothing of what it is handed,
    /// besides the programs of [`expr::LISTERS`].
    pub(crate) shows: &'a dyn Fn(&[Word]) -> bool,
    /// A start, or a folder a `cd` went to, that only a variable nothing in sight sets, or a source of a
    /// known kind (`$(dirname "$0")`), leads to may be anywhere; else it names nothing by itself
    /// ([`crate::gates::cds::folder_after`]). One any other substitution names always may.
    pub(crate) unset_anywhere: bool,
    /// Whether a name the hook does not know in the folder at this path may be a guarded one: such a
    /// start there may be too (`find ~/.claude/plugins/data/"$D"`).
    pub(crate) holds: &'a dyn Fn(&Path) -> bool,
    /// Whether what is spelled of such a start names a guarded folder: there the finder counts as from
    /// each guarded folder, or one above it, that its path ends in (`"$D"/../.config`).
    pub(crate) spelled: &'a dyn Fn(&Path) -> bool,
    /// The path of a guarded file with each name that no other program uses changed: its twin. From a
    /// start that names nothing, a finder counts where it acts on the file and not on its twin, so
    /// where one of its tests spells such a name (`-name tier.json`, not `-name '*.json'`). With
    /// `None` it never does.
    pub(crate) twin: Option<Twin<'a>>,
    /// The same from a start above the guarded folder, with every name of a guarded file changed: at
    /// tier Off a finder that only takes the files in with others is silent.
    pub(crate) above: Option<Twin<'a>>,
    /// Set when the walk for the links a finder follows runs out of the run's lookups: what they lead
    /// to is then not known, and counts as nothing here. With `None` it is taken at its worst.
    pub(crate) unfinished: Option<&'a std::cell::Cell<bool>>,
}

impl Reading<'_> {
    /// Every entry counts, and an unknown start may be anywhere.
    pub(crate) fn worst() -> Reading<'static> {
        Reading {
            counts: &|_, _| true,
            most: usize::MAX,
            shows: &|_| false,
            unset_anywhere: true,
            holds: &|_| false,
            spelled: &|_| false,
            twin: None,
            above: None,
            unfinished: None,
        }
    }
}

/// What a finder hands on ([`handed`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Handed {
    /// The program it runs on it, as written, `{}` (fd's `{/}` and the like) where the path goes;
    /// `None` for what it prints.
    pub(crate) run: Option<Vec<Word>>,
    /// The tests that pick what it hands on, as far as the hook knows their values; empty when no
    /// name or path test does.
    pub(crate) picks: Vec<Pick>,
    /// It takes nothing right in its start (`-mindepth 2`).
    pub(crate) below: bool,
}

/// A test that picks files by name: a shell pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Pick {
    /// Their name (`-name`, fd's pattern and `-e`).
    Name(String),
    /// Their path (`-path`), where a `*` also takes a `/`.
    Path(String),
}

/// For the finder `cmd` that sees `scope`: what it hands each program it runs, and to what takes its
/// names. A name or path test counts for an action that may run where it holds, whatever the other
/// tests say (`-name .env -prune -o -name '*.rs' -exec wc -l {} +` hands `wc` no `.env`). Empty for
/// any other command.
pub(crate) fn handed(cmd: &SimpleCommand, scope: &targets::Scope) -> Vec<Handed> {
    let Some(finder) = Finder::read(cmd).filter(|finder| !finder.worst) else {
        return Vec::new();
    };
    let values = finder.values(scope);
    let mut tests = Vec::new();
    finder.expr.tests(&mut tests);
    let mut acts = Vec::new();
    finder.expr.acts(&mut acts);
    let below = finder.min_depth.is_some_and(|min| min > 1);
    let picks = |act: Option<&Act>| -> Vec<Pick> {
        let holds = |test: &&&Test| {
            let out = finder.expr.eval(&Picked {
                test,
                act,
                values: &values,
            });
            out.acts || (act.is_none() && out.yes)
        };
        let picked = tests.iter().filter(holds);
        picked.flat_map(|test| picks_of(test, &values)).collect()
    };
    let mut out: Vec<Handed> = Vec::new();
    for act in &acts {
        let run = match act {
            Act::Run(run) => Some(run.words.clone()),
            Act::Print => None,
            _ => continue,
        };
        out.push(Handed {
            run,
            picks: picks(Some(*act)),
            below,
        });
    }
    if finder.prints() {
        out.push(Handed {
            run: None,
            picks: picks(None),
            below,
        });
    }
    out
}

/// The files `test` picks by name, for each of its values the hook knows.
fn picks_of(test: &Test, values: &[Option<Vec<String>>]) -> Vec<Pick> {
    let known = |id: usize| values.get(id).cloned().flatten().unwrap_or_default();
    match (&test.kind, &test.value) {
        (Kind::Name { .. }, Some((id, _))) => known(*id).into_iter().map(Pick::Name).collect(),
        (Kind::Path { .. }, Some((id, _))) => known(*id).into_iter().map(Pick::Path).collect(),
        (Kind::Regex, Some((id, _))) => {
            let globs = known(*id).into_iter().map(|v| fd::as_glob(&v, true));
            globs.map(Pick::Path).collect()
        }
        (Kind::Fd(select), _) => select.picks(values),
        _ => Vec::new(),
    }
}

/// A file the one test `test` holds for, every other test either: what [`handed`] asks of the
/// action `act`, or with none of what the finder prints of its own accord.
struct Picked<'a> {
    test: &'a Test,
    act: Option<&'a Act>,
    values: &'a [Option<Vec<String>>],
}

impl Picked<'_> {
    /// The one name `test` asks for, when it is a `-name` spelled out or a pattern.
    fn name(&self, test: &Test) -> Option<&str> {
        let (Kind::Name { .. }, Some((id, _))) = (&test.kind, &test.value) else {
            return None;
        };
        match self.values.get(*id)?.as_deref()? {
            [name] => Some(name),
            _ => None,
        }
    }

    /// Whether the names `one` and `other` ask for are never the same: one is spelled out, and the
    /// other does not match it.
    fn apart(one: &str, other: &str) -> bool {
        let spelled = |name: &str| !name.contains(['*', '?', '[', '\\']);
        let unmatched = |pattern: &str, name: &str| {
            spelled(name) && pattern::fnmatch(pattern, name, true) == Some(false)
        };
        unmatched(one, other) || unmatched(other, one)
    }
}

impl Oracle for Picked<'_> {
    fn test(&self, test: &Test) -> Tri {
        if std::ptr::eq(test, self.test) {
            return Tri::Yes;
        }
        match (self.name(self.test), self.name(test)) {
            (Some(one), Some(other)) if Self::apart(one, other) => Tri::No,
            _ => Tri::Maybe,
        }
    }

    fn returns(&self, act: &Act) -> Tri {
        match act {
            Act::Run(run) if run.each => Tri::Maybe,
            _ => Tri::Yes,
        }
    }

    fn wants(&self, act: &Act) -> bool {
        self.act.is_some_and(|wanted| std::ptr::eq(wanted, act))
    }
}

/// Whether the line `command` may run a finder that acts on what it finds, by its text alone: a
/// guard asks this before it looks up the places it hands [`line_could_delete`] or
/// [`line_could_read`].
pub(crate) fn may_act(command: &str) -> bool {
    let lower = command.to_lowercase();
    let finds = ["find", "bfs", "fd"]
        .iter()
        .any(|name| lower.contains(name));
    let acts = ["-delete", "-rm", "-exec", "-ok", "-x", "xargs"]
        .iter()
        .any(|act| lower.contains(act));
    finds && acts
}

/// Whether a finder of the line `command`, whose commands start in `cwd` (`None` when that is not
/// known), with `home` the session's home, could delete a file of one of `targets` (module docs), for
/// a guard that reads what is there as `reading` says: which one, and from which start.
pub(crate) fn line_could_delete(
    command: &str,
    cwd: Option<&Path>,
    home: Option<&Path>,
    targets: &[Target],
    reading: &Reading,
) -> Option<Reach> {
    line_reach(command, cwd, home, targets, false, reading)
}

/// [`line_could_delete`], or with `reads` [`line_could_read`].
fn line_reach(
    command: &str,
    cwd: Option<&Path>,
    home: Option<&Path>,
    targets: &[Target],
    reads: bool,
    reading: &Reading,
) -> Option<Reach> {
    if !may_act(command) || targets.is_empty() {
        return None;
    }
    let lower = command.to_lowercase();
    let env = |name: &str| std::env::var(name).ok();
    let project = cwd.and_then(crate::gates::envread::session_root);
    let from = cwd.unwrap_or(Path::new("/"));
    let mut start = targets::Scope::new(&env, home, project.as_deref(), from, false);
    if cwd.is_none() {
        start.dir = None;
    }
    let parsed = shell::parse(command);
    // A finder whose names a pipe takes to an `xargs` that runs a program on them; the parse
    // keeps the program `xargs` runs, so the line must name `xargs`.
    let xargs = lower
        .split(|c: char| c.is_whitespace() || "|;&()".contains(c))
        .any(|word| shell::base_name(word) == "xargs");
    let piped: Vec<&SimpleCommand> = (0..parsed.commands.len())
        .filter(|&at| {
            let shows = |next: &SimpleCommand| reads && (reading.shows)(&next.words);
            let next = || taker(&parsed, at);
            xargs && next().is_some_and(|(next, _)| reads_files(next) && !shows(next))
        })
        .filter_map(|at| parsed.commands.get(at))
        .collect();
    // Each with what its `xargs` deleter takes of a folder.
    let deleted: Vec<(&SimpleCommand, Takes)> = (0..parsed.commands.len())
        .filter(|&at| feeds_deleter(&parsed, at))
        .filter_map(|at| {
            let (deleter, _) = taker(&parsed, at)?;
            let takes = expr::Run::of(&deleter.words, false).takes;
            Some((parsed.commands.get(at)?, takes))
        })
        .collect();
    let mut found = None;
    let names = LineNames::of(&parsed);
    let made = cwd.filter(|_| targets::may_make_links(&parsed));
    let made = made.map(|cwd| secretpath::Made::of(&parsed, cwd));
    let outside = |dir: Option<&Path>| {
        let inside = |dir: &Path| {
            [Some(from), project.as_deref()]
                .iter()
                .flatten()
                .any(|p| dir.starts_with(p))
        };
        dir.is_some_and(|dir| !inside(dir))
    };
    // Where each `cd` of the line takes it.
    let mut cds: ByCd<(Folder, bool)> = ByCd::default();
    targets::walk(&parsed, start, &mut |cmd, _, scope| {
        // And whether an unset name in quotes may have left it where it was.
        let (folder, stays) = cds.at(scope);
        if matches!(cmd.program().as_str(), "cd" | "pushd") {
            let stays = !cmd.words.iter().any(|w| w.splits);
            let folder = folder_after(cmd, scope, &names, &folder, reading.holds);
            cds.then((folder, stays));
        }
        let scopes = match &folder {
            Folder::Among(dirs) => dirs.iter().map(|dir| scope_in(scope, dir)).collect(),
            Folder::Placed if !scope.unplaced_dir() => vec![scope.clone()],
            // `cd "$X"` with nothing in X leaves the shell where it is: that counts too where the line
            // went there from the project (`cd ~ && cd "$X" && find . -exec cat {} +`).
            Folder::Unset(_) if stays && !scope.unplaced_dir() && outside(scope.dir.as_deref()) => {
                vec![scope.clone(), secretpath::unplaced_scope(scope)]
            }
            _ => vec![secretpath::unplaced_scope(scope)],
        };
        if found.is_none() {
            let question = match reads {
                true => Question::Read {
                    piped: piped.iter().any(|p| std::ptr::eq(*p, cmd)),
                },
                false => {
                    let deleter = deleted.iter().find(|(p, _)| std::ptr::eq(*p, cmd));
                    Question::Delete {
                        piped: deleter.is_some(),
                        takes: deleter.map_or(Takes::Whole, |(_, takes)| *takes),
                    }
                }
            };
            let line = Line {
                names: &names,
                made: made.as_ref(),
                folder,
            };
            found = scopes
                .iter()
                .find_map(|scope| reach(cmd, scope, &line, targets, question, reading));
        }
    });
    found
}

/// What the line says of the names its finder starts from, beside its scope.
struct Line<'a> {
    names: &'a LineNames,
    /// The links it makes, for a start or a folder below one that goes through them.
    made: Option<&'a secretpath::Made>,
    /// Where the finder runs.
    folder: Folder,
}

impl<'a> Line<'a> {
    /// For a finder alone, in the folder its scope has.
    fn alone(names: &'a LineNames) -> Line<'a> {
        Line {
            names,
            made: None,
            folder: Folder::Placed,
        }
    }

    /// Where `finder` starts from `word`, a start the hook cannot place: as a `cd` there goes.
    fn start(
        &self,
        finder: &Finder,
        word: &Word,
        scope: &targets::Scope,
        reading: &Reading,
    ) -> Folder {
        // What an `xargs` puts there, which the parse does not have, may be any folder.
        if word.text.contains("$XARGS") {
            return Folder::Anywhere;
        }
        let go = |to: &Word, from: &Folder| {
            let cd = SimpleCommand {
                words: vec![Word::spelled("cd"), to.clone()],
                indirect: false,
                writes_file: false,
                canonical: false,
            };
            folder_after(&cd, scope, self.names, from, reading.holds)
        };
        match finder.base() {
            Some(base) => go(word, &go(base, &self.folder)),
            None => go(word, &self.folder),
        }
    }
}

/// Whether the finder `cmd`, which sees `scope`, could hand the folder `folder`, resolved on disk, or
/// one above it that it finds by name, to a program that takes a folder with all in it; `made` are
/// the links the line makes.
pub(crate) fn takes_folder(
    cmd: &SimpleCommand,
    scope: &targets::Scope,
    folder: &Path,
    made: Option<&secretpath::Made>,
) -> bool {
    takes_one_of(cmd, scope, &[folder.to_path_buf()], made).is_some()
}

/// Which of `folders` it could hand to such a program, as [`takes_folder`] asks of one. Where it
/// follows more links than the hook looks up, what they lead to counts as nothing.
pub(crate) fn takes_one_of(
    cmd: &SimpleCommand,
    scope: &targets::Scope,
    folders: &[PathBuf],
    made: Option<&secretpath::Made>,
) -> Option<usize> {
    let target = |folder: &PathBuf| Target {
        root: folder.clone(),
        whole: false,
        files: Vec::new(),
    };
    let targets: Vec<Target> = folders.iter().map(target).collect();
    let question = Question::Delete {
        piped: false,
        takes: Takes::Whole,
    };
    let unfinished = std::cell::Cell::new(false);
    let reading = Reading {
        unfinished: Some(&unfinished),
        ..Reading::worst()
    };
    let names = LineNames::NEW;
    let line = Line {
        made,
        ..Line::alone(&names)
    };
    reach(cmd, scope, &line, &targets, question, &reading).map(|reach| reach.target)
}

/// Whether `cmd`, the program an `xargs` runs on the names it is handed (the parse keeps that
/// program), reads or changes those files, not only shows their names or how they are
/// ([`expr::LISTERS`]).
fn reads_files(cmd: &SimpleCommand) -> bool {
    let program = cmd.program();
    !program.is_empty() && !expr::LISTERS.contains(&program.as_str())
}

/// Which target `cmd`, a finder that sees `scope` on the line `line`, could act on as `question`
/// asks, and from which start; `None` for any other command.
fn reach(
    cmd: &SimpleCommand,
    scope: &targets::Scope,
    line: &Line,
    targets: &[Target],
    question: Question,
    reading: &Reading,
) -> Option<Reach> {
    let finder = Finder::read(cmd)?;
    let wants = |act: &Act| match (question, act) {
        (Question::Delete { .. }, Act::Delete) => true,
        (Question::Delete { .. }, Act::Run(run)) => run.deletes,
        (Question::Read { piped }, Act::Run(run)) => run.reads_beyond(reading.shows) || piped,
        (question, Act::Print) => question.piped(),
        _ => false,
    };
    let prints = finder.prints() && question.piped();
    if !finder.expr.has(&wants) && !prints {
        return None;
    }
    let ask = Ask {
        finder: &finder,
        targets,
        question,
        reading,
        values: finder.values(scope),
        dir: scope.dir.clone(),
        made: line.made,
    };
    for word in finder.start_words() {
        let reached = |target: usize| Reach {
            start: word.text.clone(),
            target,
        };
        let places = finder.places(&word, scope, line.made);
        // What is spelled of a start that names nothing by itself, after the part that does not.
        let unseen = !reading.unset_anywhere && places.iter().any(|place| place.loose);
        let tail = match unseen.then(|| line.start(&finder, &word, scope, reading)) {
            Some(Folder::Unset(tail)) => Some(tail),
            _ => None,
        };
        let named = tail.as_ref().filter(|tail| (reading.spelled)(tail));
        if let Some(target) = named.and_then(|tail| ask.reaches_in(&word, tail)) {
            return Some(reached(target));
        }
        let target = match (tail, reading.twin) {
            (None, _) => places.iter().find_map(|place| ask.reaches(place)),
            (Some(_), None) => None,
            // The start itself has a guarded name (`"$D"/.safe-ai-skill`).
            (Some(tail), Some(twin)) if twin(&tail) != tail => {
                places.iter().find_map(|place| ask.reaches(place))
            }
            (Some(_), Some(twin)) => ask.spells(&word, twin),
        };
        if let Some(target) = target {
            return Some(reached(target));
        }
    }
    None
}

/// Which dialect a finder speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Dialect {
    Find,
    Fd,
}

/// A `find` or `fd` command, read.
#[derive(Debug)]
pub(crate) struct Finder {
    dialect: Dialect,
    /// The starts as written; none for the folder it runs in.
    starts: Vec<Word>,
    expr: Node,
    /// A start that is a link is taken as where it leads: `-H`, `-L`, `-follow`; fd always.
    follow_starts: bool,
    /// The links inside a start are followed: `-L`, `-follow`; fd's `-L`.
    follow_inner: bool,
    max_depth: Option<usize>,
    min_depth: Option<usize>,
    /// It selects by name or path: find's name and path tests, fd's pattern; or by find's size,
    /// mode, inode or link count tests.
    named: bool,
    /// Its expression is taken at its worst ([`expr::FindArgs::worst`]).
    worst: bool,
    /// It may leave folders out by `-prune`, which does nothing where it takes what is in a folder before
    /// the folder (`-depth`, BSD's `-d`, `-delete`).
    prunes: bool,
    /// Hidden names count: find; fd with `-H` or `-u`.
    hidden: bool,
    /// fd's `-C`: where its relative starts are.
    base: Option<Word>,
    /// How many test values it numbered.
    values: usize,
}

impl Finder {
    /// `cmd` read as a finder: `find`, `gfind`, `bfs`, `busybox find`, `toybox find`, `fd` or
    /// `fdfind`; `None` for any other command.
    pub(crate) fn read(cmd: &SimpleCommand) -> Option<Finder> {
        let words = &cmd.words;
        let finds = words
            .get(1)
            .is_some_and(|w| shell::base_name(&w.text) == "find");
        match cmd.program().as_str() {
            program if FINDS.contains(&program) => Some(Finder::find(words.get(1..)?)),
            "busybox" | "toybox" if finds => Some(Finder::find(words.get(2..)?)),
            program if FDS.contains(&program) => {
                let args = fd::parse_fd(words.get(1..)?);
                Some(Finder {
                    dialect: Dialect::Fd,
                    named: args.select.names(),
                    starts: args.starts,
                    expr: args.expr,
                    follow_starts: true,
                    follow_inner: args.follow,
                    max_depth: args.max_depth,
                    min_depth: args.min_depth,
                    worst: false,
                    prunes: false,
                    hidden: args.hidden,
                    base: args.base,
                    values: args.values,
                })
            }
            _ => None,
        }
    }

    fn find(words: &[Word]) -> Finder {
        let args = expr::parse_find(words);
        let depth_first = |word: &Word| {
            let flags = word.text.strip_prefix('-').unwrap_or_default();
            let short = flags.contains('d') && flags.chars().all(|c| "EHLPXdfsx".contains(c));
            short || flags == "depth" || (word.dynamic && word.splits)
        };
        let has = |of: Act| args.expr.has(&|act| *act == of);
        let prunes =
            has(Act::Prune) && !has(Act::Delete) && !args.worst && !words.iter().any(depth_first);
        Finder {
            prunes,
            dialect: Dialect::Find,
            starts: args.starts,
            expr: args.expr,
            follow_starts: args.follow_starts,
            follow_inner: args.follow_inner,
            max_depth: args.max_depth,
            min_depth: args.min_depth,
            named: args.named,
            worst: args.worst,
            hidden: true,
            base: None,
            values: args.values,
        }
    }

    /// Whether it deletes what it finds, in any branch: `-delete`, or a program that deletes.
    pub(crate) fn deletes(&self) -> bool {
        self.expr.has(&|act| match act {
            Act::Delete => true,
            Act::Run(run) => run.deletes,
            _ => false,
        })
    }

    /// The starts as written, or `.` when it names none.
    pub(crate) fn start_words(&self) -> Vec<Word> {
        match self.starts.is_empty() {
            true => vec![Word::spelled(".")],
            false => self.starts.clone(),
        }
    }

    /// Whether it enters the start `shown`, as written, when that is a link: with `-H`, `-L` or
    /// `-follow`, as fd always does, or with a slash after it.
    pub(crate) fn enters(&self, shown: &str) -> bool {
        self.follow_starts
            || shown.ends_with('/')
            || shown.ends_with("/.")
            || matches!(shown, "." | "..")
    }

    /// Whether it selects what it finds by name or path; with none, it acts on all it finds from a
    /// start.
    pub(crate) fn named(&self) -> bool {
        self.named
    }

    /// The names its `-name` and `-iname` tests give (lowercase), when they alone decide what it
    /// deletes: no branch of its expression deletes a file none of them names. Empty when they do
    /// not (`-name x.bak -o -delete`, `! -name x`, a value the hook cannot know). With `piped`, what
    /// it prints an `xargs` deletes ([`feeds_deleter`]). For fd, what its extensions or its pattern
    /// leave ([`fd::Select::only_names`]).
    pub(crate) fn only_names(&self, piped: bool) -> Vec<String> {
        if self.worst {
            return Vec::new();
        }
        let mut tests = Vec::new();
        self.expr.tests(&mut tests);
        if self.dialect == Dialect::Fd {
            let select = tests.iter().find_map(|test| match &test.kind {
                Kind::Fd(select) => Some(select.only_names()),
                _ => None,
            });
            return select.unwrap_or_default();
        }
        let mut names = Vec::new();
        for test in tests {
            if let (Kind::Name { .. }, Some((_, word))) = (&test.kind, &test.value) {
                if word.dynamic {
                    return Vec::new();
                }
                names.push(word.text.to_lowercase());
            }
        }
        let out = self.expr.eval(&Unnamed { piped });
        let deletes = out.acts || (piped && self.prints() && out.yes);
        match names.is_empty() || deletes {
            true => Vec::new(),
            false => names,
        }
    }

    /// Whether all it does with what it finds is run programs on it.
    pub(crate) fn only_runs(&self) -> bool {
        self.expr.has(&|act| matches!(act, Act::Run(_)))
            && !self
                .expr
                .has(&|act| matches!(act, Act::Delete | Act::Print | Act::Other))
    }

    /// Whether it deletes what it finds, in any branch: itself, or with a program that takes it away.
    pub(crate) fn removes(&self) -> bool {
        self.expr.away().deletes
    }

    /// What it deletes in each folder it finds, where that is all it takes away and the line spells it: `dist`
    /// for `-exec rm -rf {}/dist \;`. `None` where it takes what it finds, or anything else.
    pub(crate) fn deletes_below(&self) -> Option<Vec<String>> {
        let mut acts = Vec::new();
        self.expr.acts(&mut acts);
        let mut out = Vec::new();
        for act in acts {
            match act {
                Act::Delete => return None,
                Act::Run(run) if run.away != expr::Away::default() => {
                    out.extend(run.deletes_below()?);
                }
                _ => {}
            }
        }
        (!self.worst && !out.is_empty()).then_some(out)
    }

    /// How deep what it takes may be, its starts being at 0, and at most how deep where it says.
    pub(crate) fn depths(&self) -> (usize, Option<usize>) {
        // fd reports nothing of its start.
        let first = usize::from(self.dialect == Dialect::Fd);
        (self.min_depth.unwrap_or(first).max(first), self.max_depth)
    }

    /// Whether it moves what it finds away, in any branch.
    pub(crate) fn moves(&self) -> bool {
        self.expr.away().moves
    }

    /// Whether some branch deletes, or with `moves` moves away, a plain file that no test picks out
    /// ([`Plain`]): all of a folder then goes (the delete guard's question). A program it runs as a
    /// test narrows it whichever way that is asked.
    pub(crate) fn takes_all(&self, moves: bool) -> bool {
        let of = |tested: Tri| Plain { moves, tested };
        match self.worst {
            true => self.expr.has(&|act| of(Tri::Maybe).wants(act)),
            false => [Tri::No, Tri::Yes]
                .iter()
                .all(|tested| self.expr.eval(&of(*tested)).acts),
        }
    }

    /// Whether it has no test at all: it takes everything below its starts.
    pub(crate) fn untested(&self) -> bool {
        let mut tests = Vec::new();
        self.expr.tests(&mut tests);
        let every = |test: &&Test| matches!(&test.kind, Kind::Fd(select) if select.takes_every());
        tests.iter().all(every)
    }

    /// Whether a start that is a link is taken as where it leads, however it is spelled.
    pub(crate) fn follows_starts(&self) -> bool {
        self.follow_starts
    }

    /// Whether it leaves out the names that start with a dot.
    pub(crate) fn skips_hidden(&self) -> bool {
        !self.hidden
    }

    /// The folder its relative starts are in, where it names one (fd's `-C`).
    pub(crate) fn base(&self) -> Option<&Word> {
        self.base.as_ref()
    }

    /// Whether it takes nothing at all: no file is both that deep and no deeper (`-mindepth 3
    /// -maxdepth 2`).
    pub(crate) fn takes_nothing(&self) -> bool {
        self.min_depth
            .zip(self.max_depth)
            .is_some_and(|(min, max)| min > max)
    }

    /// Whether fd's `-t` leaves it folders, and plain files; both without one, and for find, whose
    /// `-type` a guard reads itself.
    pub(crate) fn fd_kinds(&self) -> (bool, bool) {
        let mut tests = Vec::new();
        self.expr.tests(&mut tests);
        let select = tests.iter().find_map(|test| match &test.kind {
            Kind::Fd(select) => Some(select.folders_and_files()),
            _ => None,
        });
        select.unwrap_or((true, true))
    }

    /// Whether it prints what it finds with no action that says so: find, when its expression
    /// holds none but `-prune`.
    fn prints(&self) -> bool {
        self.dialect == Dialect::Find && !self.expr.has(&|act| *act != Act::Prune)
    }

    /// Each test value as `scope` reads it, by its number ([`expr::Test::value`]).
    fn values(&self, scope: &targets::Scope) -> Vec<Option<Vec<String>>> {
        let mut out = vec![None; self.values];
        let mut put = |id: usize, word: &Word| {
            if let Some(slot) = out.get_mut(id) {
                *slot = test_values(word, scope);
            }
        };
        let mut tests = Vec::new();
        self.expr.tests(&mut tests);
        for test in tests {
            if let Some((id, word)) = &test.value {
                put(*id, word);
            }
            if let Kind::Fd(select) = &test.kind {
                for (id, word) in select.values() {
                    put(*id, word);
                }
            }
        }
        out
    }

    /// Where it starts from `word` in `scope`: each place it names, as printed and on disk. A start
    /// the hook cannot place may be anywhere ([`Place::anywhere`]); a pattern starts from each
    /// place it matches, printed in a way the hook does not follow.
    fn places(
        &self,
        word: &Word,
        scope: &targets::Scope,
        made: Option<&secretpath::Made>,
    ) -> Vec<Place> {
        let texts = scope.texts(word);
        let mut lost = texts.is_empty() || texts.iter().any(|t| !t.empty.is_empty());
        let dir = match &self.base {
            Some(base) if base.dynamic => None,
            Some(base) => targets::absolute(&base.text, scope.dir.as_deref()),
            None => scope.dir.clone(),
        };
        let mut out = Vec::new();
        for text in &texts {
            // Where a link the line makes leads, as it spells it (`ln -s ~/.claude nl; find -L nl …`). A
            // finder that enters a start that is a link goes on after it, as with a slash.
            let slash = match self.enters(&text.text) && !text.text.ends_with('/') {
                true => "/",
                false => "",
            };
            let through = targets::Text {
                text: format!("{}{slash}", text.text),
                ..text.clone()
            };
            let led = made.and_then(|made| made.led(&through, dir.as_deref()));
            for to in led.unwrap_or_default() {
                let found = resolve(Path::new(&to.text), true);
                out.extend(found.map(|(real, kind)| Place {
                    shown: Some(text.text.trim_end_matches('/').to_string()),
                    spelled: targets::absolute(&text.text, dir.as_deref()),
                    real,
                    name: Some(start_name(&text.text)),
                    kind,
                    trail: PathBuf::new(),
                    loose: false,
                }));
            }
            let spelled: Vec<(String, bool)> = match text.pattern {
                false => vec![(text.text.clone(), true)],
                true => {
                    let (found, all) =
                        targets::matches_within(&text.text, dir.as_deref(), MAX_ENTRIES);
                    lost |= !all;
                    let found = found.into_iter();
                    found
                        .map(|p| (p.to_string_lossy().into_owned(), false))
                        .collect()
                }
            };
            for (shown, as_printed) in spelled {
                let Some(path) = targets::absolute(&shown, dir.as_deref()) else {
                    lost = true;
                    continue;
                };
                let follow = self.enters(&shown);
                let on_disk = resolve(&path, follow);
                let place = |(real, kind)| Place {
                    shown: as_printed.then(|| shown.trim_end_matches('/').to_string()),
                    spelled: Some(path.clone()),
                    real,
                    name: Some(start_name(&shown)),
                    kind,
                    trail: PathBuf::new(),
                    loose: false,
                };
                match (on_disk, made) {
                    (Some(found), _) => out.push(place(found)),
                    // A folder the line makes has nothing in it but what the line puts there: its links
                    // count (`mkdir d; ln -s ~ d/h; find -L d …`).
                    (None, Some(made)) if self.follow_inner => {
                        out.extend(place((path.clone(), FileKind::Dir)).made_links(made));
                    }
                    _ => {}
                }
            }
        }
        if lost {
            out.push(Place::anywhere());
        }
        out
    }
}

/// What the value `word` of a test stands for in `scope`: as written, or each value of an expansion
/// in it the hook knows; `None` when it cannot know one, from a substitution or a variable nothing
/// in sight sets.
fn test_values(word: &Word, scope: &targets::Scope) -> Option<Vec<String>> {
    if !word.dynamic {
        return Some(vec![word.text.clone()]);
    }
    let texts = scope.texts(word);
    if texts.is_empty() || texts.iter().any(|text| !text.empty.is_empty()) {
        return None;
    }
    Some(texts.into_iter().map(|text| text.text).collect())
}

/// `path` on disk with its last part followed when `follow`, else as itself (a link stays a link),
/// and what it is there; `None` when it is not there.
fn resolve(path: &Path, follow: bool) -> Option<(PathBuf, FileKind)> {
    let real = match (follow, path.parent(), path.file_name()) {
        (false, Some(parent), Some(name)) => crate::localfs::canonicalize(parent).ok()?.join(name),
        _ => crate::localfs::canonicalize(path).ok()?,
    };
    let meta = crate::localfs::symlink_metadata(&real).ok()?;
    Some((real, kind_of(&meta.file_type())))
}

fn kind_of(file_type: &std::fs::FileType) -> FileKind {
    if file_type.is_dir() {
        FileKind::Dir
    } else if file_type.is_symlink() {
        FileKind::Link
    } else if file_type.is_file() {
        FileKind::File
    } else {
        FileKind::Special
    }
}

/// The name a finder tests its start `shown` by: its last part (`/` for the root).
fn start_name(shown: &str) -> String {
    match shown.trim_end_matches('/').rsplit('/').next() {
        Some(last) if !last.is_empty() => last.to_string(),
        _ => "/".to_string(),
    }
}

/// A place a finder searches from: a start, or a link inside one that it follows.
#[derive(Debug, Clone)]
struct Place {
    /// How the finder prints it; `None` when the hook cannot tell, so a path test is either.
    shown: Option<String>,
    /// Its full path as spelled, for fd's `-p`.
    spelled: Option<PathBuf>,
    /// Where it is on disk.
    real: PathBuf,
    /// The name a finder tests it by, when known.
    name: Option<String>,
    kind: FileKind,
    /// The way to it from the start the line names, through the links inside (`find -L`): how
    /// deep it is, and the names fd skips when hidden.
    trail: PathBuf,
    /// How deep it is and which names lead to it are not known: depth and hidden names count
    /// for nothing.
    loose: bool,
}

impl Place {
    /// The links the line makes below it, each a place of its own where it leads.
    fn made_links(&self, made: &secretpath::Made) -> Vec<Place> {
        let folders = self.spelled.iter().chain([&self.real]);
        let mut below: Vec<(PathBuf, PathBuf)> = folders.flat_map(|f| made.below(f)).collect();
        below.dedup();
        let place = |(rest, to): (PathBuf, PathBuf)| {
            let (real, kind) = resolve(&to, true)?;
            let shown = self.shown.as_ref();
            Some(Place {
                shown: shown.map(|shown| format!("{shown}/{}", rest.display())),
                spelled: self.spelled.as_ref().map(|spelled| spelled.join(&rest)),
                real,
                name: Some(rest.file_name()?.to_string_lossy().into_owned()),
                kind,
                trail: self.trail.join(&rest),
                loose: false,
            })
        };
        below.into_iter().filter_map(place).collect()
    }

    /// A start the hook cannot place: anywhere, printed in any way.
    fn anywhere() -> Place {
        Place {
            shown: None,
            spelled: None,
            real: PathBuf::from("/"),
            // Whichever folder on the way to a protected file it is, that one counts by its own name
            // ([`candidates`]).
            name: Some("/".to_string()),
            kind: FileKind::Dir,
            trail: PathBuf::new(),
            loose: true,
        }
    }

    /// A link inside a start that leads to the folder `root`, by a name and at a depth the hook
    /// does not know (the most shallow: in the start itself).
    fn linked_to(root: &Path) -> Place {
        Place {
            shown: None,
            spelled: None,
            real: root.to_path_buf(),
            name: None,
            kind: FileKind::Dir,
            trail: PathBuf::from("link"),
            loose: false,
        }
    }
}

/// One file or folder a finder could act on, below a place.
#[derive(Debug, Clone)]
struct Candidate {
    /// Its path from the place, empty for the place itself.
    rel: PathBuf,
    name: Option<String>,
    kind: FileKind,
    /// A folder on the way to the target: only a program that takes a folder whole (`rm -rf`)
    /// reaches what it holds.
    folder: bool,
    /// An entry found by listing a target that counts all of its entries.
    listed: bool,
    /// For the twin of a file ([`Reading::twin`]), the file.
    twin_of: Option<Original>,
}

/// The file a [`Candidate`] is the twin of.
#[derive(Debug, Clone)]
struct Original {
    /// Where it is on disk: what its size and mode are read of.
    real: PathBuf,
    /// Its path from the place, whose names a test may spell.
    rel: PathBuf,
}

/// What a finder from `place` could act on of `target`, each by its path from the place. The
/// place itself and each folder down to the target, whose files a deleter that takes a folder
/// whole takes with it; the target's files, there yet or not. The entries below a `whole` target come
/// with [`listed_from`].
fn candidates(place: &Place, target: &Target) -> Vec<Candidate> {
    let root = target.root.as_path();
    let start = place.real.as_path();
    let name_of = |path: &Path| path.file_name().map(|n| n.to_string_lossy().into_owned());
    let mut out = Vec::new();
    if let Ok(way) = root.strip_prefix(start) {
        out.push(Candidate {
            rel: PathBuf::new(),
            name: place.name.clone(),
            kind: place.kind,
            folder: true,
            listed: false,
            twin_of: None,
        });
        let mut at = PathBuf::new();
        for part in way.components() {
            at.push(part);
            out.push(Candidate {
                rel: at.clone(),
                name: name_of(&at),
                kind: FileKind::Dir,
                folder: true,
                listed: false,
                twin_of: None,
            });
        }
        for file in &target.files {
            let rel = way.join(file);
            out.push(Candidate {
                name: name_of(&rel),
                rel,
                kind: FileKind::File,
                folder: false,
                listed: false,
                twin_of: None,
            });
        }
    } else if let Ok(inside) = start.strip_prefix(root) {
        if target.whole {
            out.push(Candidate {
                rel: PathBuf::new(),
                name: place.name.clone(),
                kind: place.kind,
                folder: place.kind == FileKind::Dir,
                listed: false,
                twin_of: None,
            });
        } else {
            for file in &target.files {
                let Ok(rel) = Path::new(file).strip_prefix(inside) else {
                    continue;
                };
                let name = match rel.as_os_str().is_empty() {
                    true => place.name.clone(),
                    false => name_of(rel),
                };
                out.push(Candidate {
                    rel: rel.to_path_buf(),
                    name,
                    kind: FileKind::File,
                    folder: false,
                    listed: false,
                    twin_of: None,
                });
            }
        }
    }
    out
}

/// The folder whose entries count for a finder from `place` where all of `target` does, and its path from
/// the place: every entry, so a name test that matches only one of thousands is seen (a data dir's session
/// reports, Claude Code's transcripts). A folder too large to list in time meets the gates' deadline. A
/// guard that asks for at most `most` of them ([`Reading::most`]) gets those nearest the folder: a
/// browser's profile holds its keys there and its cache of many thousands below.
fn listed_from<'a>(place: &'a Place, target: &'a Target) -> Option<(&'a Path, &'a Path)> {
    let (root, start) = (target.root.as_path(), place.real.as_path());
    if !target.whole {
        return None;
    }
    let way = root.strip_prefix(start).ok().map(|way| (root, way));
    way.or_else(|| start.starts_with(root).then_some((start, Path::new(""))))
}

/// Most entries of a start that is looked through for links before the question what one could reach,
/// which lists each store.
const FEW_ENTRIES: usize = 1024;

/// The `links` inside `place` that a finder following links goes through, each a place of its own
/// where it leads (find goes on inside a folder one leads to).
fn inner_places(place: &Place, links: &[crate::localfs::LinkBelow]) -> Vec<Place> {
    let inner = |link: &crate::localfs::LinkBelow| {
        let shown = place.shown.as_ref();
        let name = link.trail.file_name();
        Place {
            shown: shown.map(|shown| format!("{shown}/{}", link.trail.display())),
            spelled: place.spelled.as_ref().map(|path| path.join(&link.trail)),
            real: link.real.clone(),
            name: name.map(|name| name.to_string_lossy().into_owned()),
            kind: match link.is_dir {
                true => FileKind::Dir,
                false => FileKind::File,
            },
            trail: place.trail.join(&link.trail),
            loose: place.loose,
        }
    };
    links.iter().map(inner).collect()
}

/// One guard's question of one finder.
struct Ask<'a> {
    finder: &'a Finder,
    targets: &'a [Target],
    question: Question,
    reading: &'a Reading<'a>,
    values: Vec<Option<Vec<String>>>,
    /// Where the finder runs, when known: what a relative `-samefile` names.
    dir: Option<PathBuf>,
    /// The links the line makes.
    made: Option<&'a secretpath::Made>,
}

impl Ask<'_> {
    /// Which target the finder could act on from `place`, as the question asks; under `-L` also
    /// through the links inside it.
    fn reaches(&self, place: &Place) -> Option<usize> {
        if let Some(target) = self.reaches_from(place) {
            return Some(target);
        }
        let f = self.finder;
        if !f.follow_inner || place.kind != FileKind::Dir || f.max_depth == Some(0) {
            return None;
        }
        // Past a few entries, only when what it does could reach a target wherever a link inside leads.
        let few = match place.loose {
            true => None,
            false => crate::localfs::few_links_below(&place.real, FEW_ENTRIES),
        };
        let first = match few {
            Some(_) => None,
            None => Some((0..self.targets.len()).find(|&at| self.through_a_link(at))?),
        };
        if place.loose {
            return first;
        }
        let made = self.made.map(|made| place.made_links(made));
        let mut made = made.unwrap_or_default().into_iter();
        if let Some(target) = made.find_map(|link| self.reaches_from(&link)) {
            return Some(target);
        }
        match few.or_else(|| crate::localfs::links_below(&place.real)) {
            Some(links) => {
                let links = inner_places(place, &links);
                links.iter().find_map(|link| self.reaches_from(link))
            }
            None => match self.reading.unfinished {
                Some(unfinished) => {
                    unfinished.set(true);
                    None
                }
                None => first,
            },
        }
    }

    /// Which target the finder could act on from `place` itself.
    fn reaches_from(&self, place: &Place) -> Option<usize> {
        (0..self.targets.len()).find(|&at| {
            let above = !place.real.starts_with(&self.targets[at].root);
            self.reaches_target(place, at, self.reading.above.filter(|_| above))
        })
    }

    /// Which target the finder could act on from `word`, a start whose path ends in `tail`: each target's
    /// folder, one above it or one in it that does.
    fn reaches_in(&self, word: &Word, tail: &Path) -> Option<usize> {
        let parts: Vec<Component> = tail.components().collect();
        let ends = |folder: &Path, parts: &[Component]| {
            let mut own = folder.components().rev();
            parts.iter().rev().all(|part| {
                let same = |own: Component| own.as_os_str().eq_ignore_ascii_case(part.as_os_str());
                own.next().is_some_and(same)
            })
        };
        self.targets.iter().find_map(|target| {
            let root = target.root.as_path();
            let above = root.ancestors().filter(|folder| ends(folder, &parts));
            let inside = (1..parts.len()).filter(|at| ends(root, &parts[..*at]));
            let inside = inside.map(|at| root.join(parts[at..].iter().collect::<PathBuf>()));
            let mut starts = above.map(Path::to_path_buf).chain(inside);
            starts.find_map(|start| {
                self.reaches(&Place {
                    shown: Some(word.text.trim_end_matches('/').to_string()),
                    spelled: Some(start.clone()),
                    name: Some(start_name(&word.text)),
                    real: start,
                    loose: false,
                    ..Place::anywhere()
                })
            })
        })
    }

    /// Which target the finder could act on by a name its tests spell ([`Reading::twin`]), from `word`,
    /// a start that names nothing: from each folder above a file of the target, printed as `word` or
    /// by its path.
    fn spells(&self, word: &Word, twin: Twin) -> Option<usize> {
        let here = word.text == "." || word.text.starts_with("./");
        (0..self.targets.len()).find(|&at| {
            self.targets[at].root.ancestors().any(|start| {
                let path = start.to_string_lossy().trim_end_matches('/').to_string();
                let shown = match here {
                    true => word.text.trim_end_matches('/').to_string(),
                    false => path,
                };
                let place = Place {
                    shown: Some(shown),
                    spelled: Some(start.to_path_buf()),
                    real: start.to_path_buf(),
                    name: Some(start_name(&start.to_string_lossy())),
                    ..Place::anywhere()
                };
                self.reaches_target(&place, at, Some(twin))
            })
        })
    }

    /// Whether the finder could act on `target` through a link inside a start that leads to it or
    /// above it, by a name and at a depth the hook does not know.
    fn through_a_link(&self, at: usize) -> bool {
        let above = self.reading.above;
        let (linked, anywhere) = (Place::linked_to(&self.targets[at].root), Place::anywhere());
        // The entries listed below the target are the same from both, and each that counts from the link
        // does from anywhere, where no depth is asked of it.
        self.reaches_fixed(&linked, at, above)
            || match self.asks_of(&anywhere, at) {
                true => self.reaches_target(&anywhere, at, above),
                false => self.reaches_listed(&linked, at, above),
            }
    }

    /// Whether the finder could act on a file of the target `at` from `place`; with `twin`, on one by
    /// a name its tests spell ([`Reading::twin`]).
    fn reaches_target(&self, place: &Place, at: usize, twin: Option<Twin>) -> bool {
        self.reaches_fixed(place, at, twin) || self.reaches_listed(place, at, twin)
    }

    /// Whether the finder's question is of the target `at` at all from `place`.
    fn asks_of(&self, place: &Place, at: usize) -> bool {
        let target = &self.targets[at];
        // With no name or path test, it deletes all of a folder: the delete guard's, unless the
        // folder is in the target. A program it runs reads or changes all of it, the target's files
        // among them.
        let deletes = matches!(self.question, Question::Delete { .. });
        // The delete guard asks about a folder itself ([`takes_one_of`]).
        let itself = !target.whole && target.files.is_empty();
        let elsewhere = !itself && !place.real.starts_with(&target.root);
        self.finder.named || !deletes || !elsewhere
    }

    /// [`Ask::reaches_target`] for `candidate`, one below `place`.
    fn reaches_one(
        &self,
        place: &Place,
        at: usize,
        twin: Option<Twin>,
        candidate: &Candidate,
    ) -> bool {
        let counts =
            || !candidate.listed || (self.reading.counts)(at, &place.real.join(&candidate.rel));
        self.acts_on(place, candidate)
            && counts()
            && twin.is_none_or(|twin| self.spells_name_of(place, candidate, twin))
    }

    /// [`Ask::reaches_target`] for the target's folders and named files ([`candidates`]).
    fn reaches_fixed(&self, place: &Place, at: usize, twin: Option<Twin>) -> bool {
        let candidates = || candidates(place, &self.targets[at]).into_iter();
        self.asks_of(place, at) && candidates().any(|c| self.reaches_one(place, at, twin, &c))
    }

    /// [`Ask::reaches_target`] for the entries listed below a target all of whose files count
    /// ([`listed_from`]).
    fn reaches_listed(&self, place: &Place, at: usize, twin: Option<Twin>) -> bool {
        let from = listed_from(place, &self.targets[at]).filter(|_| self.asks_of(place, at));
        let Some((folder, way)) = from else {
            return false;
        };
        let most = self.reading.most;
        let entries = crate::localfs::below_once(folder, most);
        entries.iter().take(most).any(|entry| {
            let name = entry.rel.file_name();
            let candidate = Candidate {
                rel: way.join(&entry.rel),
                name: name.map(|name| name.to_string_lossy().into_owned()),
                kind: entry.file_type.map_or(FileKind::Unknown, |t| kind_of(&t)),
                folder: false,
                listed: true,
                twin_of: None,
            };
            self.reaches_one(place, at, twin, &candidate)
        })
    }

    /// Whether the finder, which acts on `candidate` below `place`, does not act on its twin: by the
    /// names below the start, which has none that counts.
    fn spells_name_of(&self, place: &Place, candidate: &Candidate, twin: Twin) -> bool {
        let rel = twin(&candidate.rel);
        if rel == candidate.rel {
            return false;
        }
        let other = Candidate {
            name: rel.file_name().map(|n| n.to_string_lossy().into_owned()),
            twin_of: Some(Original {
                real: place.real.join(&candidate.rel),
                rel: candidate.rel.clone(),
            }),
            rel,
            ..candidate.clone()
        };
        !self.acts_on(place, &other)
    }

    /// Whether the finder comes to `candidate`, below `place`, at all: its depth, fd's hidden names and
    /// what `-prune` leaves out.
    fn meets(&self, place: &Place, candidate: &Candidate) -> bool {
        let f = self.finder;
        if !place.loose {
            let way = place.trail.join(&candidate.rel);
            let depth = way.components().count();
            let shallow = f.min_depth.is_some_and(|min| depth < min);
            if shallow || f.max_depth.is_some_and(|max| depth > max) {
                return false;
            }
            // fd reports nothing of its start, and skips hidden names unless told otherwise.
            let hidden = || {
                way.components()
                    .any(|part| part.as_os_str().to_string_lossy().starts_with('.'))
            };
            if f.dialect == Dialect::Fd && (depth == 0 || (!f.hidden && hidden())) {
                return false;
            }
        }
        !(f.prunes && self.leaves_out(place, candidate))
    }

    /// Whether the finder could act on `candidate`, below `place`, as the question asks.
    fn acts_on(&self, place: &Place, candidate: &Candidate) -> bool {
        let f = self.finder;
        if !self.meets(place, candidate) {
            return false;
        }
        let entry = Entry {
            ask: self,
            place,
            candidate,
            disk: std::cell::OnceCell::new(),
        };
        if f.worst {
            return f.expr.has(&|act| entry.wants(act));
        }
        let out = f.expr.eval(&entry);
        // What it prints of its own accord, an `xargs` deletes or reads (a folder only whole).
        let printed = f.prints() && self.question.piped() && out.yes;
        let taken = match self.question {
            Question::Delete { takes, .. } => entry.takes(takes),
            Question::Read { .. } => !candidate.folder,
        };
        out.acts || (printed && taken)
    }
}

impl Ask<'_> {
    /// Whether the finder surely leaves out a folder between `place` and `candidate` (`-prune`), and so all
    /// in it. The start itself does not count: what its name is differs between finds.
    fn leaves_out(&self, place: &Place, candidate: &Candidate) -> bool {
        let folders = candidate.rel.ancestors().skip(1);
        let mut folders = folders.filter(|rel| !place.loose && !rel.as_os_str().is_empty());
        folders.any(|rel| {
            let depth = place.trail.join(rel).components().count();
            let folder = Candidate {
                rel: rel.to_path_buf(),
                name: rel.file_name().map(|n| n.to_string_lossy().into_owned()),
                kind: FileKind::Dir,
                folder: true,
                listed: false,
                twin_of: None,
            };
            let entry = Entry {
                ask: self,
                place,
                candidate: &folder,
                disk: std::cell::OnceCell::new(),
            };
            // Above `-mindepth` it tests nothing.
            self.finder.min_depth.is_none_or(|min| depth >= min)
                && self.finder.expr.eval(&entry).prunes
        })
    }
}

/// What one candidate is to a finder's tests, and what its actions do there.
struct Entry<'a> {
    ask: &'a Ask<'a>,
    /// Where the finder comes from, below which it is.
    place: &'a Place,
    candidate: &'a Candidate,
    /// What its size, mode, inode and link count tests read there, once looked up.
    disk: std::cell::OnceCell<Option<Disk>>,
}

/// Its paths are made only for a test that asks for one: most tests take the name, of each of tens of
/// thousands of entries.
impl Entry<'_> {
    /// Its path below `folder`, the place's own.
    fn below(&self, folder: &Path) -> PathBuf {
        match self.candidate.rel.as_os_str().is_empty() {
            true => folder.to_path_buf(),
            false => folder.join(&self.candidate.rel),
        }
    }

    /// Where it is on disk.
    fn real(&self) -> PathBuf {
        match &self.candidate.twin_of {
            Some(file) => file.real.clone(),
            None => self.below(&self.place.real),
        }
    }

    /// Its path as the finder prints it, when known.
    fn printed(&self) -> Option<String> {
        let shown = self.place.shown.as_ref()?;
        Some(match self.candidate.rel.as_os_str() {
            rel if rel.is_empty() => shown.clone(),
            rel => format!("{shown}/{}", rel.to_string_lossy()),
        })
    }

    /// Its full paths, as spelled and as resolved.
    fn paths(&self) -> Vec<String> {
        let folders = [self.place.spelled.as_ref(), Some(&self.place.real)];
        let paths = folders.into_iter().flatten().map(|path| self.below(path));
        paths
            .map(|path| path.to_string_lossy().into_owned())
            .collect()
    }

    /// For the twin of a file, whether one of `values`, regular expressions, spells a name the file has
    /// and its twin does not, but for its extension.
    fn spelled_in(&self, values: Option<&Vec<String>>) -> bool {
        let Some(file) = &self.candidate.twin_of else {
            return false;
        };
        let twin: Vec<_> = self.candidate.rel.components().collect();
        let names = file.rel.components().filter(|part| !twin.contains(part));
        let stems = names.map(|part| {
            let name = part.as_os_str().to_string_lossy().to_lowercase();
            let name = name.trim_start_matches('.');
            name.split('.').next().unwrap_or_default().to_string()
        });
        let stems: Vec<String> = stems.filter(|stem| !stem.is_empty()).collect();
        let values = values.into_iter().flatten();
        let values: Vec<String> = values.map(|v| v.replace('\\', "").to_lowercase()).collect();
        let spelled = |stem: &String| values.iter().any(|value| value.contains(stem));
        stems.iter().any(spelled)
    }

    /// Whether a program that deletes it, taking what `takes` says of a folder, takes it: `rm`
    /// without `-r` fails on a folder, `rmdir` takes one only when it is empty.
    fn takes(&self, takes: Takes) -> bool {
        let folder = self.candidate.folder;
        match takes {
            Takes::Whole => true,
            Takes::Empty => !folder,
            Takes::Files => !folder && self.candidate.kind != FileKind::Dir,
        }
    }

    /// A test of what it is on disk, for each of the test's `values`. A file that is not there the
    /// finder never meets, so it is no match; where the system keeps no such numbers, either.
    fn on_disk(
        &self,
        values: Option<&Vec<String>>,
        test: impl Fn(&str, &Disk) -> Option<bool>,
    ) -> Tri {
        let follow = self.ask.finder.follow_inner;
        match self.disk.get_or_init(|| read_disk(&self.real(), follow)) {
            Some(disk) => fd::each(values, |v| test(v, disk)),
            None if cfg!(unix) => Tri::No,
            None => Tri::Maybe,
        }
    }

    /// `-empty`: a file of no bytes, or a folder with nothing in it, on disk; a file that is not
    /// there the finder never meets.
    fn is_empty(&self) -> Tri {
        let (real, follow) = (self.real(), self.ask.finder.follow_inner);
        let meta = match follow {
            true => crate::localfs::metadata(&real),
            false => crate::localfs::symlink_metadata(&real),
        };
        match meta {
            Ok(meta) if meta.is_dir() => match crate::localfs::read_dir(&real) {
                Ok(mut entries) => Tri::of(entries.next().is_none()),
                Err(_) => Tri::Maybe,
            },
            Ok(meta) if meta.is_file() => Tri::of(meta.len() == 0),
            Ok(_) | Err(_) => Tri::No,
        }
    }

    /// Whether it is the file `value` names, where the finder runs (`-samefile`); either when the
    /// name is a link whose file differs from the link in that.
    fn same_file(&self, value: &str, disk: &Disk) -> Option<bool> {
        let path = targets::absolute(value, self.ask.dir.as_deref())?;
        let ids: Vec<(u64, u64)> = [false, true]
            .into_iter()
            .filter_map(|follow| read_disk(&path, follow))
            .map(|named| (named.device, named.inode))
            .collect();
        let first = *ids.first()?;
        let same = ids.contains(&(disk.device, disk.inode));
        match same && ids.iter().any(|id| *id != first) {
            true => None,
            false => Some(same),
        }
    }
}

/// What a finder's size, mode, inode and link count tests read of a file.
#[derive(Debug, Clone, Copy)]
struct Disk {
    bytes: u64,
    mode: u32,
    inode: u64,
    device: u64,
    links: u64,
}

/// [`Disk`] of `path`, or of where it leads with `follow`; `None` when it is not there (or cannot
/// be looked at, which the finder cannot either), or the system keeps no such numbers.
#[cfg(unix)]
fn read_disk(path: &Path, follow: bool) -> Option<Disk> {
    use std::os::unix::fs::MetadataExt;
    let meta = match follow {
        true => crate::localfs::metadata(path),
        false => crate::localfs::symlink_metadata(path),
    };
    let meta = meta.ok()?;
    Some(Disk {
        bytes: meta.len(),
        mode: meta.mode(),
        inode: meta.ino(),
        device: meta.dev(),
        links: meta.nlink(),
    })
}

#[cfg(not(unix))]
fn read_disk(_: &Path, _: bool) -> Option<Disk> {
    None
}

impl Oracle for Entry<'_> {
    fn test(&self, test: &Test) -> Tri {
        let values = &self.ask.values;
        let value = || {
            let (id, _) = test.value.as_ref()?;
            values.get(*id)?.as_ref()
        };
        let name = self.candidate.name.as_deref();
        let kind = match self.candidate.kind {
            // Under `-L` a link is what it leads to.
            FileKind::Link if self.ask.finder.follow_inner => FileKind::Unknown,
            kind => kind,
        };
        match &test.kind {
            Kind::Name { fold } => fd::each(value(), |v| pattern::fnmatch(v, name?, *fold)),
            Kind::Path { fold } => {
                let printed = self.printed();
                fd::each(value(), |v| pattern::fnmatch(v, printed.as_deref()?, *fold))
            }
            // Where a link points: a file or a folder that is no link is none, unless the hook
            // cannot know the value, which counts at its worst.
            Kind::Lname => match (value(), kind) {
                (Some(_), FileKind::File | FileKind::Dir) => Tri::No,
                _ => Tri::Maybe,
            },
            Kind::Type { x } => fd::each(value(), |v| type_is(v, kind, *x)),
            Kind::Fd(select) => {
                let seen = Seen {
                    name,
                    paths: &|| self.paths(),
                    kind,
                };
                select.selects(&seen, values)
            }
            Kind::Size => self.on_disk(value(), |v, disk| expr::size_is(v, disk.bytes)),
            Kind::Perm => self.on_disk(value(), |v, disk| expr::perm_is(v, disk.mode)),
            Kind::Inum => self.on_disk(value(), |v, disk| expr::count_is(v, disk.inode)),
            Kind::Links => self.on_disk(value(), |v, disk| expr::count_is(v, disk.links)),
            Kind::SameFile => self.on_disk(value(), |v, disk| self.same_file(v, disk)),
            Kind::Empty => self.is_empty(),
            // The twin of a file whose name the pattern spells is none it matches.
            Kind::Regex if self.spelled_in(value()) => Tri::No,
            Kind::Regex | Kind::Other => Tri::Maybe,
        }
    }

    fn returns(&self, act: &Act) -> Tri {
        match act {
            Act::Delete => Tri::Maybe,
            Act::Run(run) if run.each => Tri::Maybe,
            _ => Tri::Yes,
        }
    }

    fn wants(&self, act: &Act) -> bool {
        let folder = self.candidate.folder;
        match (self.ask.question, act) {
            (Question::Delete { .. }, Act::Delete) => !folder,
            (Question::Delete { .. }, Act::Run(run)) => run.deletes && self.takes(run.takes),
            // What it prints, an `xargs` deleter takes (`rm -rf`).
            (Question::Delete { piped: true, takes }, Act::Print) => self.takes(takes),
            (Question::Read { piped }, Act::Run(run)) => {
                !folder && (run.reads_beyond(self.ask.reading.shows) || piped)
            }
            (Question::Read { piped: true }, Act::Print) => !folder,
            _ => false,
        }
    }
}

/// Whether `-type letters` (a list with commas) holds for a file of `kind`; `None` when the hook
/// cannot tell (`-xtype` of a link, a kind it does not know, a letter it does not read).
fn type_is(letters: &str, kind: FileKind, x: bool) -> Option<bool> {
    if kind == FileKind::Unknown || (x && kind == FileKind::Link) {
        return None;
    }
    let mut found = false;
    for letter in letters.split(',') {
        let is = match letter {
            "f" => FileKind::File,
            "d" => FileKind::Dir,
            "l" => FileKind::Link,
            "b" | "c" | "p" | "s" | "D" => FileKind::Special,
            _ => return None,
        };
        found |= is == kind;
    }
    Some(found)
}

/// A file no `-name` test names, every other test either: what [`Finder::only_names`] asks.
struct Unnamed {
    /// What it prints is deleted ([`feeds_deleter`]).
    piped: bool,
}

impl Oracle for Unnamed {
    fn test(&self, test: &Test) -> Tri {
        match test.kind {
            Kind::Name { .. } => Tri::No,
            _ => Tri::Maybe,
        }
    }

    fn returns(&self, _: &Act) -> Tri {
        Tri::Maybe
    }

    fn wants(&self, act: &Act) -> bool {
        match act {
            Act::Delete => true,
            Act::Run(run) => run.deletes,
            Act::Print => self.piped,
            _ => false,
        }
    }
}

/// A plain file that no test picks out by its name, its path or what it is: what
/// [`Finder::takes_all`] asks about.
struct Plain {
    /// A move counts, else a delete.
    moves: bool,
    /// What a program run as a test returns for it.
    tested: Tri,
}

impl Oracle for Plain {
    fn test(&self, test: &Test) -> Tri {
        let value = test.value.as_ref().map_or("", |(_, w)| w.text.as_str());
        let left_out = match &test.kind {
            Kind::Name { .. } | Kind::Path { .. } | Kind::Regex => wipe::has_part(value),
            Kind::Type { .. } => value.split(',').all(|kind| matches!(kind, "l" | "p" | "s")),
            // What a link points to stays.
            Kind::Lname | Kind::Empty | Kind::Inum | Kind::SameFile => true,
            Kind::Size => matches!(value, "0" | "0c" | "0b" | "0k"),
            Kind::Fd(select) => select.leaves_out_plain_files(),
            Kind::Perm | Kind::Links | Kind::Other => false,
        };
        match left_out {
            true => Tri::No,
            false => Tri::Maybe,
        }
    }

    fn returns(&self, act: &Act) -> Tri {
        match act {
            Act::Run(run) if run.each && run.asks => self.tested,
            Act::Run(run) if run.each => Tri::Maybe,
            Act::Delete => Tri::Maybe,
            _ => Tri::Yes,
        }
    }

    fn wants(&self, act: &Act) -> bool {
        match act {
            Act::Delete => !self.moves,
            Act::Run(run) if self.moves => run.away.moves,
            Act::Run(run) => run.away.deletes,
            _ => false,
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// A home with the default wallet's folder, a data dir and a temporary folder, removed when
    /// the test ends.
    struct Home {
        base: PathBuf,
        home: PathBuf,
        temp: PathBuf,
        project: PathBuf,
        wallet: Target,
        data: Target,
    }

    impl Home {
        fn new(tag: &str) -> Home {
            let stamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let name = format!("finddelete-{tag}-{}-{stamp}", std::process::id());
            let base = std::env::temp_dir().join(name);
            let home = base.join("home");
            let solana = home.join(".config/solana");
            let data = home.join(".claude/plugins/data/sas");
            let temp = base.join("temp");
            let project = base.join("proj");
            for dir in [&solana, &data, &temp, &project] {
                std::fs::create_dir_all(dir).unwrap();
            }
            std::fs::write(solana.join("id.json"), "[]").unwrap();
            std::fs::write(solana.join("cli.yml"), "x").unwrap();
            std::fs::write(data.join("tier.json"), "{}").unwrap();
            let base = crate::localfs::canonicalize(&base).unwrap();
            let home = base.join("home");
            Home {
                wallet: Target {
                    root: home.join(".config/solana"),
                    whole: false,
                    files: vec!["id.json".to_string()],
                },
                data: Target {
                    root: home.join(".claude/plugins/data/sas"),
                    whole: true,
                    files: vec!["tier.json".to_string(), "key".to_string()],
                },
                temp: base.join("temp"),
                project: base.join("proj"),
                home,
                base,
            }
        }

        /// Which target `command` could delete, as its text spells the home `~`, the temporary
        /// folder `{T}` and the home `{H}`.
        fn deletes(&self, command: &str) -> Option<usize> {
            let command = self.spell(command);
            let targets = [self.wallet.clone(), self.data.clone()];
            let (project, home) = (Some(self.project.as_path()), Some(self.home.as_path()));
            line_could_delete(&command, project, home, &targets, &Reading::worst())
                .map(|reach| reach.target)
        }

        fn reads(&self, command: &str) -> Option<usize> {
            let command = self.spell(command);
            let targets = [self.wallet.clone(), self.data.clone()];
            let (project, home) = (Some(self.project.as_path()), Some(self.home.as_path()));
            line_could_read(&command, project, home, &targets, &Reading::worst())
                .map(|reach| reach.target)
        }

        fn spell(&self, command: &str) -> String {
            command
                .replace("{T}", &self.temp.to_string_lossy())
                .replace("{H}", &self.home.to_string_lossy())
                .replace('~', &self.home.to_string_lossy())
        }
    }

    impl Drop for Home {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.base);
        }
    }

    const WALLET: Option<usize> = Some(0);
    const DATA: Option<usize> = Some(1);

    /// A target that is not `whole` counts only by its files: the default wallet's `id.json` in
    /// `~/.config/solana`, not the other files there; each folder down to it for `rm -rf`.
    #[test]
    fn a_find_could_delete_a_target_by_its_files_and_folders() {
        let h = Home::new("files");
        for line in [
            "find ~ -name id.json -delete",
            "find ~ -name '*.json' -delete",
            "find ~ -name solana -type d -exec rm -rf {} +",
            "find ~ ! -name '*.pyc' -delete",
            "find ~/.config/solana/id.json -delete",
        ] {
            assert_eq!(h.deletes(line), WALLET, "{line}");
        }
        for line in [
            "find ~ -name cli.yml -delete",
            "find ~ -name '*.pyc' -delete",
            "find ~ -name id.json",
            "find ~ -mindepth 1 -delete",
            "find . -name id.json -delete",
        ] {
            assert_eq!(h.deletes(line), None, "{line}");
        }
    }

    /// A finder that follows links reads a folder all of whose files count once a line, however often a
    /// guard asks; from a start of few entries with no link in it, never.
    #[test]
    fn a_folder_that_counts_whole_is_listed_once_a_line() {
        let h = Home::new("once");
        let many = h.project.join("many");
        std::fs::create_dir_all(&many).unwrap();
        for n in 0..=FEW_ENTRIES {
            std::fs::write(many.join(n.to_string()), "").unwrap();
        }
        std::fs::create_dir_all(h.project.join("few")).unwrap();
        let _listings = crate::localfs::Listings::enter();
        let reads = |line: &str| {
            let before = crate::localfs::DIRS_READ.with(std::cell::Cell::get);
            assert_eq!(h.deletes(line), None, "{line}");
            crate::localfs::DIRS_READ.with(std::cell::Cell::get) - before
        };
        // The start alone.
        assert_eq!(reads("fd -L '\\.pyc$' few -x rm"), 1);
        // The start and the data dir, asked about as where a link leads and as anywhere.
        assert_eq!(reads("find -L many -name '*.pyc' -delete"), 2);
        assert_eq!(reads("find -L many -name '*.log' -exec rm {} +"), 0);
    }

    /// From a start of many entries, a delete by no name takes what a link in it may lead to, and one by a
    /// name only where a file has it.
    #[test]
    fn a_start_of_many_entries_is_asked_what_a_link_may_reach() {
        let h = Home::new("links");
        let many = h.project.join("many");
        std::fs::create_dir_all(&many).unwrap();
        for n in 0..FEW_ENTRIES {
            std::fs::write(many.join(n.to_string()), "").unwrap();
        }
        std::os::unix::fs::symlink(&h.data.root, many.join("inner")).unwrap();
        std::fs::write(h.data.root.join("report-1.html"), "").unwrap();
        for line in [
            "find -L many -type f -delete",
            "find -L many -mindepth 2 -type f -delete",
            "find -L many -name 'report-*' -delete",
            "fd -L '^report-[0-9]' many -x rm",
        ] {
            assert_eq!(h.deletes(line), DATA, "{line}");
        }
        for line in [
            "find -L many -maxdepth 1 -type f -delete",
            "fd -L '^rep-' many -x rm",
        ] {
            assert_eq!(h.deletes(line), None, "{line}");
        }
    }

    /// The branch an action stands in counts, with GNU's comma; a `-delete` before a narrowing test
    /// still deletes.
    #[test]
    fn the_branch_an_action_stands_in_counts() {
        let h = Home::new("branches");
        for line in [
            "find ~ -name x.bak -o -delete",
            "find ~ -name x.bak , -delete",
            "find ~ \\( -name x.bak , -delete \\)",
            "find ~ -delete -name x.bak",
            "find ~ -name x.bak -o -exec rm {} ;",
            "find ~/.config -name x.bak -o -name y.bak -o -delete",
            "find ~ \\( -name x.bak -o -name '*.json' \\) -delete",
        ] {
            assert_eq!(h.deletes(line), WALLET, "{line}");
        }
        for line in [
            "find ~ -name x.bak -delete",
            "find ~ -name x.bak -o -name y.bak -delete",
            "find ~ \\( -name x.bak -o -name y.bak \\) -delete",
            "find ~ -name id.json -o -name x.bak -print",
            "find ~ -name id.json -prune -o -name x.bak -delete",
        ] {
            assert_eq!(h.deletes(line), None, "{line}");
        }
    }

    /// gfind, bfs, busybox and toybox find read as find; bfs takes a start after its expression.
    #[test]
    fn find_look_alikes_read_as_find() {
        let h = Home::new("alikes");
        for line in [
            "gfind ~ -name id.json -delete",
            "bfs ~ -name id.json -delete",
            "bfs -name id.json -delete ~",
            "busybox find ~ -name id.json -delete",
            "toybox find ~ -name id.json -delete",
            "bfs ~ -name id.json -rm",
        ] {
            assert_eq!(h.deletes(line), WALLET, "{line}");
        }
        assert_eq!(h.deletes("busybox ls ~ -delete"), None);
        assert_eq!(
            h.deletes("gfind {H}/.claude/plugins/data/sas -delete"),
            DATA
        );
        assert_eq!(h.deletes("bfs . -name '*.pyc' -delete"), None);
    }

    /// fd: its pattern selects by name, hidden names only with `-H`, and `-x`/`-X` act on every
    /// match; with no name in its pattern it deletes all of a folder, which is the tamper guard's
    /// only in one of its folders.
    #[test]
    fn fd_selects_and_its_program_acts_on_every_match() {
        let h = Home::new("fd");
        for line in [
            "fd -H id.json ~ -x rm",
            "fd -H id.json ~ --exec rm",
            "fd -H id.json ~ -X rm",
            "fd -H id.json ~ --exec-batch rm",
            "fd -u '^id\\.json$' ~ -X rm -f",
            "fd -H -t d solana ~ -X rm -rf",
            "fd -H -e json . ~ -x rm",
        ] {
            assert_eq!(h.deletes(line), WALLET, "{line}");
        }
        for line in [
            "fd -H . {H}/.claude/plugins/data/sas -X rm -rf",
            "fd . {H}/.claude/plugins/data/sas -x rm",
            "fd -HI -t f tier ~ --exec rm",
        ] {
            assert_eq!(h.deletes(line), DATA, "{line}");
        }
        for line in [
            // Without -H it does not go into `~/.config`.
            "fd id.json ~ -x rm",
            "fd -H id.json ~",
            "fd -H id.json ~ -x ls -l",
            "fd -H '\\.pyc$' ~ -x rm",
            "fd -H -e pyc . ~ -x rm",
            "fd -H -t d id.json ~ -x rm",
            "fd -HI -t f . ~ -x rm",
        ] {
            assert_eq!(h.deletes(line), None, "{line}");
        }
    }

    /// `-L`, `-follow` and fd's `-L` go through a link inside the start to where it leads; with
    /// no such option, and for tests that match nothing protected, the link counts for nothing.
    #[test]
    fn a_link_inside_the_start_is_followed_with_l() {
        let h = Home::new("inner");
        let w = h.temp.join("w");
        std::fs::create_dir_all(&w).unwrap();
        std::fs::write(w.join("x.pyc"), "x").unwrap();
        std::os::unix::fs::symlink(h.home.join(".config/solana"), w.join("inner")).unwrap();
        let wd = h.temp.join("wd");
        std::fs::create_dir_all(wd.join("deep")).unwrap();
        std::os::unix::fs::symlink(&h.data.root, wd.join("deep/inner")).unwrap();
        for line in [
            "find -L {T}/w -name id.json -delete",
            "find {T}/w -follow -name id.json -delete",
            "find -L {T}/w -name id.json -exec rm {} +",
            "fd -L id.json {T}/w -x rm",
            "find -L {T}/w -name inner -exec rm -rf {} +",
            // With no test, all it reaches: through the link, the wallet's folder.
            "find -L {T}/w -delete",
        ] {
            assert_eq!(h.deletes(line), WALLET, "{line}");
        }
        for line in [
            "find -L {T}/wd -name tier.json -delete",
            "find -L {T}/wd -delete",
            "fd -L . {T}/wd -X rm -rf",
        ] {
            assert_eq!(h.deletes(line), DATA, "{line}");
        }
        for line in [
            "find {T}/w -name id.json -delete",
            "find -L {T}/w -name '*.pyc' -delete",
            "fd -L '\\.pyc$' {T}/w -x rm",
            "find -L {T}/w -maxdepth 1 -name id.json -delete",
            "fd id.json {T}/w -x rm",
        ] {
            assert_eq!(h.deletes(line), None, "{line}");
        }
    }

    /// A start that is a link is entered only with `-H`, `-L`, `-follow` or a slash after it.
    #[test]
    fn a_start_that_is_a_link_is_entered_as_find_enters_it() {
        let h = Home::new("start-link");
        std::os::unix::fs::symlink(&h.home, h.temp.join("hl")).unwrap();
        for line in [
            "find -H {T}/hl -name id.json -delete",
            "find -L {T}/hl -name id.json -delete",
            "find {T}/hl -follow -name id.json -delete",
            "find {T}/hl/ -name id.json -delete",
            "fd -H id.json {T}/hl -x rm",
        ] {
            assert_eq!(h.deletes(line), WALLET, "{line}");
        }
        assert_eq!(h.deletes("find {T}/hl -name id.json -delete"), None);
    }

    /// The walk for links inside a start spends the run's lookups; when they run out first, the
    /// links may lead anywhere.
    #[test]
    fn a_walk_past_the_lookups_is_taken_at_its_worst() {
        let h = Home::new("spent");
        crate::localfs::spend_run_lookups(true);
        assert_eq!(h.deletes("find -L {T} -name id.json -delete"), WALLET);
        assert_eq!(h.deletes("find -L {T} -name '*.pyc' -delete"), None);
        crate::localfs::spend_run_lookups(false);
        assert_eq!(h.deletes("find -L {T} -name id.json -delete"), None);
    }

    /// A finder whose names reach the deleter an `xargs` runs, past filters too, as the finder that runs
    /// it itself; and whether only some of them do.
    #[test]
    fn a_finder_that_feeds_a_deleter_reads_as_one_that_runs_it() {
        let fed = |line: &str| {
            let parsed = shell::parse(line);
            fed_deleter(&parsed, 0).map(|(cmd, some)| {
                let words: Vec<&str> = cmd.words.iter().map(|w| w.text.as_str()).collect();
                (words.join(" "), some)
            })
        };
        for (line, runs, some) in [
            (
                "find -L a b -name x | xargs rm -rf",
                "find -L a b ( -name x ) -exec rm -rf {} +",
                false,
            ),
            (
                "find a -print0 | sort -z | xargs -0 rm -rf",
                "find a -exec rm -rf {} +",
                true,
            ),
            (
                "find . -name x -print -o -name y | head -3 | awk '{print $1}' | xargs rm old",
                "find . -name x -exec rm {} + -o -name y",
                true,
            ),
            ("find a | xargs rm", "find a -exec rm {} +", false),
            ("fd x a | xargs rm -r", "fd x a -X rm -r", false),
        ] {
            assert_eq!(fed(line), Some((runs.to_string(), some)), "{line}");
        }
        for line in [
            "find a | xargs ls",
            "find a | head -3",
            "find a > l; cat l | xargs rm",
            "ls a | xargs rm",
        ] {
            assert_eq!(fed(line), None, "{line}");
        }
    }

    /// A guard may ask to be told that such a walk ran out instead.
    #[test]
    fn a_walk_past_the_lookups_can_be_told_apart() {
        let h = Home::new("spent-told");
        let targets = [h.wallet.clone(), h.data.clone()];
        let reads = |line: &str| {
            let unfinished = std::cell::Cell::new(false);
            let reading = Reading {
                holds: &|_| false,
                twin: None,
                above: None,
                unfinished: Some(&unfinished),
                ..Reading::worst()
            };
            let (line, home) = (h.spell(line), Some(h.home.as_path()));
            let reach = line_could_read(&line, Some(&h.project), home, &targets, &reading);
            (reach.map(|reach| reach.target), unfinished.get())
        };
        let (follows, links) = ("find -L {T} -type f -exec cat {} +", h.temp.join("hl"));
        crate::localfs::spend_run_lookups(true);
        assert_eq!(reads(follows), (None, true));
        assert_eq!(reads("find {T} -type f -exec cat {} +"), (None, false));
        assert_eq!(
            reads("find -L {T} -name '*.pyc' -exec cat {} +"),
            (None, false)
        );
        assert_eq!(
            reads("find ~ -name tier.json -exec cat {} +"),
            (DATA, false)
        );
        crate::localfs::spend_run_lookups(false);
        assert_eq!(reads(follows), (None, false));
        std::os::unix::fs::symlink(&h.home, links).unwrap();
        assert_eq!(reads(follows), (WALLET, false));
    }

    /// A finder that reads what it finds, through a program or piped names.
    #[test]
    fn a_finder_that_reads_what_it_finds() {
        let h = Home::new("reads");
        for line in [
            "find ~ -name tier.json -exec cat {} ;",
            "find ~ -name tier.json | xargs cat",
            "fd -H tier.json ~ -x cat",
            "fd -H tier.json ~ | xargs cat",
        ] {
            assert_eq!(h.reads(line), DATA, "{line}");
        }
        for line in [
            "find ~ -name tier.json -exec ls -l {} +",
            "find ~ -name tier.json | xargs ls",
            "find ~ -name '*.pyc' -exec cat {} ;",
            "fd -H tier.json ~ -x ls",
        ] {
            assert_eq!(h.reads(line), None, "{line}");
        }
    }

    /// What a finder prints, an `xargs` deleter it pipes the names to deletes.
    #[test]
    fn names_piped_to_an_xargs_deleter_are_deleted() {
        let h = Home::new("xargs");
        for line in [
            "find ~ -name tier.json | xargs rm",
            "find ~ -name tier.json -print0 | xargs -0 rm -f",
            "find ~ -name 'tier*' -print | sudo xargs rm --",
            "fd -H tier.json ~ | xargs rm",
            "find {H}/.claude/plugins/data/sas -print0 | xargs -0 rm -rf",
            "find ~ -name plugins -print0 | xargs -0 rm -rf",
        ] {
            assert_eq!(h.deletes(line), DATA, "{line}");
        }
        for line in [
            "find ~ -name '*.pyc' | xargs rm",
            "find ~ -name tier.json | xargs",
            "find ~ -name tier.json | xargs ls -l",
            "find ~ -name '*.log' -prune -o -name '*.tmp' -print | xargs rm",
            "find ~/.claude -print0 | xargs -0 rm -rf",
        ] {
            assert_eq!(h.deletes(line), None, "{line}");
        }
        // All but `tier.json` is printed, the wallet among it.
        assert_eq!(
            h.deletes("find ~ -name tier.json -prune -o -print | xargs rm"),
            WALLET
        );
        let parsed = shell::parse("find . -print0 | xargs -0 rm -rf; find . | xargs echo");
        assert!(feeds_deleter(&parsed, 0));
        assert!(!feeds_deleter(&parsed, 2));
    }

    /// A folder that `-prune` surely leaves out is not entered; where it does nothing, or may not run, what
    /// is in the folder counts.
    #[test]
    fn a_pruned_folder_is_not_entered() {
        let h = Home::new("prune");
        for line in [
            "find ~ -name .claude -prune -o -name '*.json' -exec rm {} +",
            "find ~ -type d -name '.*' -prune -o -name tier.json -print | xargs rm",
            "find ~ ( -name x -o -path '*/.claude/plugins' ) -prune -o -name tier.json -exec rm {} ;",
            "find ~ ! -name x -name data -prune -o -name tier.json -exec rm {} +",
            // It runs all the same; only what it returns is turned round.
            "find ~ -name .claude ! -prune -o -name tier.json -exec rm {} +",
            "find ~ ! ( -name .claude -prune ) -name tier.json -exec rm {} +",
        ] {
            assert_ne!(h.deletes(line), DATA, "{line}");
        }
        for line in [
            "find ~ -name .config -prune -o -name '*.json' -exec rm {} +",
            "find ~ -name x -prune -o -name tier.json -exec rm {} +",
            "find ~ -name x ! -prune -o -name tier.json -exec rm {} +",
            "find ~ -name .claude -prune -o -name tier.json -delete",
            "find ~ -depth -name .claude -prune -o -name tier.json -exec rm {} +",
            "find -d ~ -name .claude -prune -o -name tier.json -exec rm {} +",
            "find ~ $OPTS -name .claude -prune -o -name tier.json -exec rm {} +",
            "find ~ -name .claude -newer x -prune -o -name tier.json -exec rm {} +",
            "find ~ -name \"$SKIP\" -prune -o -name tier.json -exec rm {} +",
            "find ~ -mindepth 2 -name .claude -prune -o -name tier.json -exec rm {} +",
        ] {
            assert_eq!(h.deletes(line), DATA, "{line}");
        }
    }

    /// `-size`, `-perm`, `-inum`, `-samefile` and `-links` with a value the hook knows are judged
    /// against the files on disk, as a name test is; a value it cannot know, or one the finders
    /// read differently, at its worst. Only time and owner tests leave a find wholesale, the delete
    /// guard's.
    #[test]
    fn size_mode_inode_and_link_tests_are_judged_on_disk() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let h = Home::new("ondisk");
        let key = h.home.join(".claude/plugins/data/sas/key");
        std::fs::write(&key, [7u8; 32]).unwrap();
        let mode = |path: &Path, mode: u32| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        mode(&key, 0o600);
        mode(&h.home.join(".config/solana/id.json"), 0o644);
        mode(&h.home.join(".claude/plugins/data/sas/tier.json"), 0o644);
        let inode = std::fs::metadata(&key).unwrap().ino();
        for line in [
            "find ~ -size 32c -delete".to_string(),
            "find ~ -type f -size 32c -delete".into(),
            "find ~ -size -40c -size +30c -delete".into(),
            "find ~/.claude -size 32c -delete".into(),
            "find ~ -perm 600 -delete".into(),
            "find ~ -type f -perm 600 -exec rm {} +".into(),
            format!("find ~ -inum {inode} -delete"),
            "find ~ -samefile {H}/.claude/plugins/data/sas/key -delete".into(),
            // Relative to where it runs.
            "cd ~ && find . -samefile .claude/plugins/data/sas/key -delete".into(),
        ] {
            assert_eq!(h.deletes(&line), DATA, "{line}");
        }
        for line in [
            "find ~ -size 2c -delete",
            "find ~ -links 1 -delete",
            "find ~ -size \"$N\" -delete",
            "find ~ -perm u=rw -delete",
            "find ~ -size -1k -delete",
        ] {
            assert_eq!(h.deletes(line), WALLET, "{line}");
        }
        for line in [
            "find ~ -size +100M -delete",
            "find ~ -perm 777 -delete",
            "find ~ -type f -links +5 -delete",
            "find ~ -inum 0 -delete",
            "find ~ -samefile ~/.config/solana/cli.yml -delete",
            "find ~ -mtime -1 -delete",
        ] {
            assert_eq!(h.deletes(line), None, "{line}");
        }
    }

    /// `rm` and `unlink` without `-r` fail on a folder, and `rmdir` and `rm -d` on one that is not
    /// empty; handed only folders, they delete nothing protected. Through `xargs` too.
    #[test]
    fn rm_without_r_takes_files_only() {
        let h = Home::new("rm-files");
        for line in [
            "find ~ -name solana -type d -exec rm {} +",
            "find ~ -name solana -exec rm -f {} \\;",
            "find ~ -name sas -exec unlink {} \\;",
            "find ~ -name sas -type d -exec rmdir {} +",
            "find ~ -name sas -exec rm -d {} +",
            "find ~ -name solana -print0 | xargs -0 rm",
            "find ~ -name sas | xargs rm -f",
        ] {
            assert_eq!(h.deletes(line), None, "{line}");
        }
        for (line, want) in [
            ("find ~ -name solana -type d -exec rm -r {} +", WALLET),
            ("find ~ -name solana -exec rm -rf {} \\;", WALLET),
            ("find ~ -name id.json -exec rm {} +", WALLET),
            ("find ~ -name id.json -exec unlink {} \\;", WALLET),
            ("find ~ -name sas -exec rm -R {} +", DATA),
            ("find ~ -name sas -print0 | xargs -0 rm -rf", DATA),
            ("find ~ -name tier.json | xargs rm", DATA),
            // In the data dir, its files.
            ("find ~/.claude/plugins/data/sas -exec rm {} +", DATA),
        ] {
            assert_eq!(h.deletes(line), want, "{line}");
        }
    }

    /// An interpreter running code, `find -delete`, `mv`, `cp` onto a file, `truncate` and a
    /// shell's redirect delete what a finder hands them; a program that only reads or copies from
    /// it does not.
    #[test]
    fn programs_that_change_what_a_find_hands_them_delete_it() {
        let h = Home::new("changers");
        for line in [
            "find ~/.config -name id.json -exec perl -e 'unlink @ARGV' {} +",
            "find ~/.config -name id.json -exec node -e 'require(\"fs\").rmSync(process.argv[1])' {} \\;",
            "find ~/.config -name id.json -exec find {} -delete \\;",
            "find ~/.config -name id.json -exec mv {} {T}/a \\;",
            "find ~/.config -name id.json -exec cp /dev/null {} \\;",
            "find ~/.config -name id.json -exec truncate -s 0 {} +",
            "find ~/.config -name id.json -exec sh -c ': > \"$1\"' sh {} \\;",
            "find ~/.config -name id.json -print0 | xargs -0 mv -t {T}",
            "fd -H id.json ~ -x cp /dev/null",
        ] {
            assert_eq!(h.deletes(line), WALLET, "{line}");
        }
        for line in [
            "find ~/.config -name id.json -exec cp {} {T}/ \\;",
            "find ~/.config -name id.json -exec sh -c 'echo \"$1\"' sh {} \\;",
            "find ~/.config -name id.json -exec grep -l x {} +",
        ] {
            assert_eq!(h.deletes(line), None, "{line}");
        }
    }

    /// The C: `-maxdepth` and `-mindepth` count against each protected place's depth below the
    /// start (the data dir is four below the home), the deepest `-maxdepth` and the shallowest
    /// `-mindepth` when there are several; a value the hook cannot know sets no bound.
    #[test]
    fn depth_bounds_count_against_each_protected_place() {
        let h = Home::new("depths");
        for line in [
            "find ~ -maxdepth 1 -name 'd*' -exec rm -rf {} +",
            "find ~ -maxdepth 2 -name id.json -delete",
            "find ~ -mindepth 5 -name sas -exec rm -rf {} +",
            "find ~/.claude -maxdepth 1 -name sas -exec rm -rf {} +",
        ] {
            assert_eq!(h.deletes(line), None, "{line}");
        }
        for (line, want) in [
            ("find ~ -maxdepth 3 -name 'd*' -exec rm -rf {} +", DATA),
            (
                "find ~ -mindepth 4 -maxdepth 4 -name sas -exec rm -rf {} +",
                DATA,
            ),
            ("find ~ -maxdepth \"$N\" -name sas -exec rm -rf {} +", DATA),
            ("find ~ -mindepth \"$N\" -name sas -exec rm -rf {} +", DATA),
            (
                "find ~ -maxdepth 1 -maxdepth 4 -name sas -exec rm -rf {} +",
                DATA,
            ),
            ("find ~ -maxdepth 3 -name id.json -delete", WALLET),
            ("fd -H -d 3 id.json ~ -x rm", WALLET),
        ] {
            assert_eq!(h.deletes(line), want, "{line}");
        }
        assert_eq!(h.deletes("fd -H -d 2 id.json ~ -x rm"), None);
    }

    /// The names a find's `-name` tests give, only when they alone decide what it deletes.
    #[test]
    fn names_that_alone_decide_what_it_deletes() {
        // The parse records a program a finder runs before the finder.
        let finder = |line: &str| shell::parse(line).commands.iter().find_map(Finder::read);
        let names = |line: &str| finder(line).unwrap().only_names(false);
        assert_eq!(names("find . -name X.bak -delete"), ["x.bak"]);
        assert_eq!(
            names("find . \\( -name a -o -iname b \\) -delete"),
            ["a", "b"]
        );
        assert!(names("find . -name x.bak -o -delete").is_empty());
        assert!(names("find . ! -name x.bak -delete").is_empty());
        assert!(names("find . -delete -name x.bak").is_empty());
        assert!(names("find . -name x.bak , -delete").is_empty());
        assert!(names("find . -name \"$N\" -delete").is_empty());
        assert_eq!(names("fd x . -x rm"), ["*x*"]);
        assert_eq!(names("fd -H -e log -e .TMP . ~ -x rm"), ["*.log", "*.tmp"]);
        assert_eq!(names("fd -g '*.Bak' . -x rm"), ["*.bak"]);
        for every in [
            "fd . ~ -x rm",
            "fd '^a.b' ~ -x rm",
            "fd -e \"$E\" . ~ -x rm",
        ] {
            assert!(names(every).is_empty(), "{every}");
        }
        assert!(names("fd -p x ~ -x rm").is_empty());
        let piped = |line: &str| finder(line).unwrap().only_names(true);
        assert_eq!(piped("find . -name '*.log' -print0"), ["*.log"]);
        assert_eq!(piped("find . -name '*.log'"), ["*.log"]);
        assert!(piped("find . -name x -o -print").is_empty());
    }

    /// What a finder hands on: the program with its words, and the tests that pick its files where
    /// it stands.
    #[test]
    fn a_finder_hands_on_what_the_tests_before_an_action_pick() {
        let env = |_: &str| None;
        let handed_by = |line: &str| -> Vec<(String, Vec<Pick>)> {
            let parsed = shell::parse(line);
            let scope = targets::Scope::new(&env, None, None, Path::new("/w"), false);
            // The parse also keeps the program a finder runs as a command.
            let finder = |cmd: &&SimpleCommand| Finder::read(cmd).is_some();
            let finder = parsed.commands.iter().find(finder);
            let handed = finder.map_or(Vec::new(), |cmd| handed(cmd, &scope));
            let handed = handed.into_iter();
            handed
                .map(|h| {
                    let run = h.run.unwrap_or_default();
                    let words: Vec<String> = run.into_iter().map(|w| w.text).collect();
                    (words.join(" "), h.picks)
                })
                .collect()
        };
        let name = |text: &str| Pick::Name(text.to_string());
        let path = |text: &str| Pick::Path(text.to_string());
        for (line, want) in [
            (
                "find . -name '*.pem' -exec cat {} +",
                vec![("cat {}", vec![name("*.pem")])],
            ),
            (
                "find . -name .env -prune -o -name '*.rs' -exec wc -l {} +",
                vec![("wc -l {}", vec![name("*.rs")])],
            ),
            (
                "find . ! -name '*.pem' -type f -exec cat {} +",
                vec![("cat {}", vec![])],
            ),
            (
                "find . -path '*/keys/*' -name '*.json'",
                vec![("", vec![path("*/keys/*"), name("*.json")])],
            ),
            (
                "find . -name a -exec cat {} \\; -o -name b -print",
                vec![("cat {}", vec![name("a")]), ("", vec![name("b")])],
            ),
            (
                "fd -e pem . /x -x cat",
                vec![("cat {}", vec![name("*.pem")])],
            ),
        ] {
            let want: Vec<(String, Vec<Pick>)> = want
                .into_iter()
                .map(|(run, picks)| (run.to_string(), picks))
                .collect();
            assert_eq!(handed_by(line), want, "{line}");
        }
        assert!(handed_by("cat a").is_empty());
    }
}

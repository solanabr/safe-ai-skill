//! Which links a finder hands to a program it runs: those the line makes before it, which are not on disk
//! yet, and those that are there. `ln -s ~/.claude app/nl && find app -name nl -exec mv {} b/ \;` puts the
//! link at `b/nl`. A folder that holds a link of the line is handed on too, with the link in it.

use std::path::{Path, PathBuf};

use super::expr::{Act, Kind, Oracle, Run, Test, Tri};
use super::fd::FileKind;
use super::{Ask, Candidate, Entry, Finder, Place, Question, Reading};
use crate::context::shell::{SimpleCommand, Word};
use crate::gates::targets;

/// Most entries below a start that are looked through for links, those nearest it first. What is in a
/// larger one counts as nothing, as for a finder that follows links.
const MAX_ENTRIES: usize = 4096;

/// A program a finder runs on what it finds, with the paths asked about that it may be handed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Handing {
    /// The program and its words, `{}` where the path goes.
    pub(crate) run: Vec<Word>,
    pub(crate) paths: Vec<Handed>,
}

/// A path a finder hands on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Handed {
    pub(crate) path: PathBuf,
    /// How the finder prints it, when known.
    pub(crate) shown: Option<String>,
}

/// What the finder `cmd`, run with `scope`, hands each program for which `takes` is true: the links `made`,
/// each itself or with a folder above it, and the links on disk below its starts. Nothing for any other
/// command.
pub(crate) fn handings(
    cmd: &SimpleCommand,
    scope: &targets::Scope,
    made: &[PathBuf],
    takes: &dyn Fn(&[Word]) -> bool,
) -> Vec<Handing> {
    let Some(finder) = Finder::read(cmd) else {
        return Vec::new();
    };
    let mut acts = Vec::new();
    finder.expr.acts(&mut acts);
    let runs = acts.into_iter().filter_map(|act| match act {
        Act::Run(run) if takes(&run.words) => Some(run),
        _ => None,
    });
    let runs: Vec<&Run> = runs.collect();
    if runs.is_empty() || finder.takes_nothing() {
        return Vec::new();
    }
    let reading = Reading::worst();
    let ask = Ask {
        finder: &finder,
        targets: &[],
        question: Question::Read { piped: false },
        reading: &reading,
        values: finder.values(scope),
        dir: scope.dir.clone(),
        made: None,
    };
    let mut found = of_the_line(&finder, scope, made);
    found.extend(on_disk(&finder, scope));
    let handing = |run: &Run| {
        let gets = |entry: &&Found| ask.hands(entry, run);
        let handed = |entry: &Found| Handed {
            path: entry.path(),
            shown: entry.shown(),
        };
        Handing {
            run: run.words.clone(),
            paths: found.iter().filter(gets).map(handed).collect(),
        }
    };
    let handings = runs.into_iter().map(handing);
    handings
        .filter(|handing| !handing.paths.is_empty())
        .collect()
}

/// An entry below a start of the finder that is a link, or a folder with one of the line's in it.
struct Found {
    place: Place,
    entry: Candidate,
    /// The line makes the link: nothing on disk says what it is.
    made: bool,
}

impl Found {
    fn new(place: Place, rel: &Path, kind: FileKind, made: bool) -> Found {
        let name = match rel.file_name() {
            Some(name) => Some(name.to_string_lossy().into_owned()),
            None => place.name.clone(),
        };
        let entry = Candidate {
            rel: rel.to_path_buf(),
            name,
            kind,
            folder: false,
            listed: false,
            twin_of: None,
        };
        Found { place, entry, made }
    }

    fn path(&self) -> PathBuf {
        let folder = self.place.spelled.as_ref().unwrap_or(&self.place.real);
        match self.entry.rel.as_os_str().is_empty() {
            true => folder.clone(),
            false => folder.join(&self.entry.rel),
        }
    }

    fn shown(&self) -> Option<String> {
        let shown = self.place.shown.as_ref()?;
        Some(match self.entry.rel.as_os_str().is_empty() {
            true => shown.clone(),
            false => format!("{shown}/{}", self.entry.rel.to_string_lossy()),
        })
    }
}

/// The links `made` below the starts of `finder`, and each folder from a start down to one. A start the hook
/// cannot place may be any folder above them.
fn of_the_line(finder: &Finder, scope: &targets::Scope, made: &[PathBuf]) -> Vec<Found> {
    let dir = match finder.base() {
        Some(base) if base.dynamic => None,
        Some(base) => targets::absolute(&base.text, scope.dir.as_deref()),
        None => scope.dir.clone(),
    };
    let mut out = Vec::new();
    let mut put = |link: &Path, start: Option<(&Path, Option<String>)>| {
        let spot = start.as_ref().map_or(Path::new("/"), |(path, _)| path);
        let Ok(rest) = link.strip_prefix(spot) else {
            return;
        };
        let place = Place {
            shown: start.as_ref().and_then(|(_, shown)| shown.clone()),
            spelled: Some(spot.to_path_buf()),
            real: spot.to_path_buf(),
            name: spot
                .file_name()
                .map(|name| name.to_string_lossy().into_owned()),
            kind: FileKind::Dir,
            trail: PathBuf::new(),
            loose: start.is_none(),
        };
        for rel in rest.ancestors() {
            // From anywhere, the root itself is none.
            if start.is_none() && rel.as_os_str().is_empty() {
                continue;
            }
            let kind = match rel == rest {
                true => FileKind::Link,
                false => FileKind::Dir,
            };
            out.push(Found::new(place.clone(), rel, kind, true));
        }
    };
    for word in finder.start_words() {
        let texts = scope.texts(&word);
        let lost = texts.is_empty() || texts.iter().any(|text| !text.empty.is_empty());
        for link in made {
            if lost {
                put(link, None);
            }
            for text in &texts {
                let Some(start) = targets::absolute(&text.text, dir.as_deref()) else {
                    put(link, None);
                    continue;
                };
                if !text.pattern {
                    let shown = || text.text.trim_end_matches('/').to_string();
                    let shown = finder.base().is_none().then(shown);
                    put(link, Some((&start, shown)));
                    continue;
                }
                let start = targets::moved::named_by(&start, link, false);
                start
                    .into_iter()
                    .for_each(|path| put(link, Some((path, None))));
            }
        }
    }
    out
}

/// The links on disk that are a start of `finder` or below one.
fn on_disk(finder: &Finder, scope: &targets::Scope) -> Vec<Found> {
    let mut out = Vec::new();
    for word in finder.start_words() {
        for place in finder.places(&word, scope, None) {
            match place.kind {
                _ if place.loose => {}
                FileKind::Link => {
                    out.push(Found::new(place, Path::new(""), FileKind::Link, false));
                }
                FileKind::Dir => {
                    let entries = crate::localfs::below_once(&place.real, MAX_ENTRIES);
                    let is_link = |e: &&crate::localfs::Below| {
                        e.file_type.is_some_and(|file_type| file_type.is_symlink())
                    };
                    let links = entries.iter().take(MAX_ENTRIES).filter(is_link);
                    out.extend(
                        links.map(|e| Found::new(place.clone(), &e.rel, FileKind::Link, false)),
                    );
                }
                _ => {}
            }
        }
    }
    out
}

impl Ask<'_> {
    /// Whether the finder could hand `found` to the program `run`.
    fn hands(&self, found: &Found, run: &Run) -> bool {
        let Found { place, entry, made } = found;
        if !self.meets(place, entry) {
            return false;
        }
        let handed = To {
            entry: Entry {
                ask: self,
                place,
                candidate: entry,
                disk: std::cell::OnceCell::new(),
            },
            run,
            made: *made,
        };
        match self.finder.worst {
            true => true,
            false => self.finder.expr.eval(&handed).acts,
        }
    }
}

/// An entry on its way to one program the finder runs.
struct To<'a> {
    entry: Entry<'a>,
    run: &'a Run,
    made: bool,
}

impl Oracle for To<'_> {
    fn test(&self, test: &Test) -> Tri {
        // A link the line makes has a size, a mode and an inode only then.
        let on_disk = matches!(
            test.kind,
            Kind::Size | Kind::Perm | Kind::Inum | Kind::Links | Kind::SameFile
        );
        match self.made && on_disk {
            true => Tri::Maybe,
            false => self.entry.test(test),
        }
    }

    fn returns(&self, act: &Act) -> Tri {
        self.entry.returns(act)
    }

    fn wants(&self, act: &Act) -> bool {
        matches!(act, Act::Run(run) if std::ptr::eq(run, self.run))
    }
}

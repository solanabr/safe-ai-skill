//! Functions a command line defines: what they print, and the arguments they run (`run() { "$@"; }`,
//! `run() { eval "$1"; }`).

use super::carriers::{self, joined, Carried, Runs};
use super::{c_script, Output, Parsed, Reads, Script, SimpleCommand, Word, SILENT};

/// A function whose body has been read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Function {
    name: String,
    /// What it writes to its standard output.
    pub(super) output: Output,
    /// What its commands read from its standard input.
    reads: Reads,
    runs: Option<Arguments>,
    /// It does more than print (`log() { echo "[$(date)] $*" | tee -a log; }`).
    acts: bool,
    /// The line's commands in its body, each with the arguments taken off before it (`shift`):
    /// `None` after a `shift` by a count the line does not spell out.
    shifts: Vec<(usize, Option<usize>)>,
    /// The line's steps its body takes ([`Parsed::steps`]).
    steps: std::ops::Range<usize>,
}

impl Function {
    /// Its name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The arguments its body has taken off (`shift`, perhaps not every one run) by the line's
    /// command `at`, when that command is in its body: `Some(None)` after a `shift` by a count the
    /// line does not spell out.
    pub fn shifted_before(&self, at: usize) -> Option<Option<usize>> {
        self.shifts.iter().find(|(c, _)| *c == at).map(|(_, n)| *n)
    }

    /// The line's steps its body takes ([`Parsed::steps`]): from the one after its head to its
    /// last. A call runs them.
    pub fn steps(&self) -> std::ops::Range<usize> {
        self.steps.clone()
    }

    /// A step was put in at `at`, before the ones after it.
    pub(super) fn moved_on(&mut self, at: usize) {
        if self.steps.start >= at {
            self.steps = self.steps.start + 1..self.steps.end + 1;
        }
    }
}

/// The arguments a function runs, by the index of the first one: those before it are taken off
/// (`shift`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Arguments {
    /// All from there on, as a command.
    Command(usize),
    /// As a command that an expansion before them runs (`run() { $SUDO "$@"; }`), where they are one that
    /// deletes, moves or locks.
    Behind(usize),
    /// Them as a line.
    Line(usize),
    /// That one as a line.
    One(usize),
}

/// A function whose body is being read.
pub(super) struct Body {
    function: Function,
    /// How many of the line's commands were read before the next one to note.
    noted: usize,
    /// How many arguments it has taken off so far.
    shifted: usize,
    /// A `shift` by a count the line does not spell out came before.
    shifted_unknown: bool,
    /// The positional parameters of the commands around it, which its own are not: set aside while
    /// it is read.
    outer: Option<Vec<Word>>,
}

impl Body {
    /// The body that follows `head` (`f()`, `f ()`, `function f`) and what `out` holds so far.
    pub(super) fn after(head: &[Word], out: &Parsed) -> Body {
        let mut names = head.iter().rev().map(|w| w.text.trim_end_matches("()"));
        let name = names.find(|name| !name.is_empty()).unwrap_or_default();
        let from = out.steps.len();
        Body {
            function: Function {
                name: name.to_string(),
                steps: from..from,
                ..Function::default()
            },
            noted: out.commands.len(),
            shifted: 0,
            shifted_unknown: false,
            outer: None,
        }
    }

    /// Keep the positional parameters of the commands around it until it ends.
    pub(super) fn set_aside(&mut self, outer: Option<Vec<Word>>) {
        self.outer = outer;
    }

    /// Note the line's `commands` read in it since the last time.
    pub(super) fn reads(&mut self, commands: &[SimpleCommand]) {
        let noted = std::mem::replace(&mut self.noted, commands.len());
        for (at, command) in commands.iter().enumerate().skip(noted) {
            let shifted = (!self.shifted_unknown).then_some(self.shifted);
            self.function.shifts.push((at, shifted));
            let Some((first, args)) = command.words.split_first() else {
                continue;
            };
            let program = command.program();
            self.function.acts |= !carriers::is_data(&program)
                && !SILENT.contains(&program.as_str())
                && !matches!(program.as_str(), "date" | "tee" | "tput" | "exit");
            if program == "shift" {
                let by = args.first().and_then(|w| w.text.parse().ok());
                self.shifted_unknown |= !args.is_empty() && by.is_none();
                self.shifted = self.shifted.saturating_add(by.unwrap_or(1));
            }
            let line = match program.as_str() {
                "eval" => args.first(),
                _ => c_script(&program, args),
            };
            let runs = match (argument(&first.text), line.and_then(|w| argument(&w.text))) {
                (Some(None), _) => Arguments::Command(self.shifted),
                _ if carriers::hands_on_all(&command.words) => Arguments::Behind(self.shifted),
                (_, Some(None)) => Arguments::Line(self.shifted),
                (_, Some(Some(at))) => Arguments::One(at.saturating_add(self.shifted)),
                _ => continue,
            };
            self.function.runs.get_or_insert(runs);
        }
    }

    /// Record the function, whose body is `script`.
    pub(super) fn ends(mut self, script: Script, out: &mut Parsed) {
        self.reads(&out.commands);
        out.positional = self.outer.take();
        self.function.output = script.output;
        self.function.reads = script.reads;
        self.function.steps.end = out.steps.len();
        out.functions.push(self.function);
    }
}

impl Function {
    /// What its commands read from the standard input it is called with.
    pub(super) fn reads(&self) -> Reads {
        self.reads
    }
}

/// The index of the argument that `text` alone stands for: `Some(None)` for all of them (`$@`, `$*`).
fn argument(text: &str) -> Option<Option<usize>> {
    let name = text.strip_prefix('$')?;
    let name = name
        .strip_prefix('{')
        .and_then(|n| n.strip_suffix('}'))
        .unwrap_or(name);
    match name {
        "@" | "*" => Some(None),
        _ => name
            .parse()
            .ok()
            .and_then(|n: usize| n.checked_sub(1))
            .map(Some),
    }
}

/// The last function of the line that `name` calls.
pub(super) fn called<'p>(out: &'p Parsed, name: &str) -> Option<&'p Function> {
    out.functions.iter().rev().find(|f| f.name == name)
}

/// What `words` run besides themselves: a function of the line runs the arguments its body says, and
/// nothing when it only prints.
pub(super) fn carried(out: &Parsed, words: &[Word]) -> Option<Carried> {
    let (first, args) = words.split_first()?;
    let Some(function) = called(out, &first.text) else {
        return carriers::carried(words, out.prose);
    };
    let (at, runs) = match function.runs {
        Some(Arguments::Command(at)) => (at, Runs::Command(args.get(at..)?.to_vec())),
        Some(Arguments::Behind(at)) if args.get(at..).is_some_and(carriers::starts_changer) => {
            (at, Runs::Command(args[at..].to_vec()))
        }
        Some(Arguments::Line(at)) => (at, Runs::Line(joined(args.get(at..)?))),
        Some(Arguments::One(at)) => (at, Runs::Line(args.get(at)?.clone())),
        _ if function.acts => return carriers::carried(words, out.prose),
        _ => return None,
    };
    Some(Carried {
        at: at.saturating_add(1),
        runs,
        moved: false,
    })
}

//! Which commands of a line have surely run by the time a later one does.

use super::{assignment_name, Parsed, Word};

/// What the commands of a line stand under. A condition is what has to hold for a part of the line to
/// run: a branch is taken, a loop's or a function's body runs, the command before `&&` succeeds. They
/// nest, and 0 is none.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Order {
    /// The condition around each one, from 1 on. It has the smaller number.
    around: Vec<usize>,
    /// The one that each of the line's commands stands under.
    commands: Vec<usize>,
    /// The pipes, as numbers of commands: where the pipeline begins, the pipe, where the pipeline ends.
    /// What stands before a pipe runs at the same time as what stands after it.
    pipes: Vec<[usize; 3]>,
    /// The one that what is read now stands under.
    here: usize,
    /// The conditions taken to hold: `&&` after a command that surely succeeds ([`succeeds`]).
    assumed: Vec<usize>,
    /// The branches of each `if` that has an `else`, as the conditions they stand under: one of them runs
    /// whenever the `if` does.
    branches: Vec<Vec<usize>>,
}

impl Parsed {
    /// Whether `commands[earlier]` has surely run when `commands[later]` does. What a subshell or a
    /// pipeline runs has run too, though a `cd` or a variable ends with it.
    pub fn ran_before(&self, earlier: usize, later: usize) -> bool {
        self.ran_before_if(earlier, later, true)
    }

    /// [`Parsed::ran_before`] without taking a command before `&&` to succeed: in
    /// `printf '%d' y && cd b; c` the `cd` may not have run when `c` does.
    pub fn ran_before_strictly(&self, earlier: usize, later: usize) -> bool {
        self.ran_before_if(earlier, later, false)
    }

    fn ran_before_if(&self, earlier: usize, later: usize, assuming: bool) -> bool {
        let under = |index: usize| self.order.commands.get(index).copied();
        let (Some(needed), Some(at)) = (under(earlier), under(later)) else {
            return false;
        };
        let around = |&at: &usize| self.order.around.get(at.checked_sub(1)?).copied();
        let assumed = |c: &usize| assuming && self.order.assumed.contains(c);
        let needed = std::iter::successors(Some(needed), around)
            .find(|c| !assumed(c))
            .unwrap_or(0);
        let mut conditions = std::iter::successors(Some(at), around);
        let alongside = |&[from, pipe, to]: &[usize; 3]| {
            (from..pipe).contains(&earlier) && (pipe..to).contains(&later)
        };
        earlier < later
            && conditions.any(|condition| condition == needed)
            && !self.order.pipes.iter().any(alongside)
    }

    /// Whether one of the commands `earlier` has surely run when `commands[later]` does: one of them has
    /// ([`Parsed::ran_before`]), or they stand in every branch of an `if` with an `else` that has, each
    /// running whenever its branch does (`if x; then a; else b; fi; c`).
    pub fn one_ran_before(&self, earlier: &[usize], later: usize) -> bool {
        if earlier.iter().any(|&e| self.ran_before(e, later)) {
            return true;
        }
        let Some(at) = self.order.commands.get(later).copied() else {
            return false;
        };
        let around = |c: &usize| self.order.around.get(c.checked_sub(1)?).copied();
        let assumed = |c: &usize| self.order.assumed.contains(c);
        // The condition that has to hold for `c` to run, past those taken to hold.
        let needed = |c: usize| std::iter::successors(Some(c), around).find(|c| !assumed(c));
        let alongside = |e: usize| {
            let between = |&[from, pipe, to]: &[usize; 3]| {
                (from..pipe).contains(&e) && (pipe..to).contains(&later)
            };
            self.order.pipes.iter().any(between)
        };
        let runs_with = |e: usize, branch: usize| {
            let condition = self.order.commands.get(e).copied();
            e < later && !alongside(e) && condition.and_then(needed) == Some(branch)
        };
        self.order.branches.iter().any(|branches| {
            let covered = branches
                .iter()
                .all(|&branch| earlier.iter().any(|&e| runs_with(e, branch)));
            let reached = branches.first().and_then(around).and_then(needed);
            covered
                && reached.is_some_and(|reached| {
                    std::iter::successors(Some(at), around).any(|c| c == reached)
                })
        })
    }
}

impl Order {
    /// What is read from here on stands under a new condition within `outer`.
    fn under(&mut self, outer: usize) {
        self.around.push(outer);
        self.here = self.around.len();
    }

    /// The line has `count` commands, the new ones read here.
    pub(super) fn recorded(&mut self, count: usize) {
        self.commands.resize(count, self.here);
    }

    /// Read code that may not run. Returns where to go [`Order::back`] to after it.
    pub(super) fn perhaps(&mut self) -> usize {
        let here = self.here;
        self.under(here);
        here
    }

    pub(super) fn here(&self) -> usize {
        self.here
    }

    pub(super) fn back(&mut self, here: usize) {
        self.here = here;
    }
}

/// Where the reading is in one block: a script, or a part of a compound command.
#[derive(Debug, Clone, Copy)]
struct Block {
    /// The condition it stands under.
    condition: usize,
    /// The last command of the list follows `||`.
    otherwise: bool,
    /// How many commands were read before the list.
    list: usize,
    /// How many commands and pipes were read before the pipeline.
    pipeline: (usize, usize),
}

impl Block {
    /// One that begins here.
    fn new(order: &Order) -> Block {
        Block {
            condition: order.here,
            otherwise: false,
            list: order.commands.len(),
            pipeline: (order.commands.len(), order.pipes.len()),
        }
    }

    /// A pipeline ends, and another may begin.
    fn pipeline_ends(&mut self, order: &mut Order) {
        let here = order.commands.len();
        for [_, _, to] in order.pipes.iter_mut().skip(self.pipeline.1) {
            *to = here.min(*to);
        }
        self.pipeline = (here, order.pipes.len());
    }
}

/// Where the reading of one script is.
#[derive(Debug)]
pub(super) struct Place {
    block: Block,
    /// The blocks around it, each with the condition that the compound command in it stands under.
    open: Vec<(Block, usize)>,
    /// What comes next is the body of a function or of a loop.
    body: bool,
    /// For each compound command in [`Place::open`], when it is an `if`: the conditions of its branches so far,
    /// and whether one is an `else`.
    ifs: Vec<Option<(Vec<usize>, bool)>>,
}

impl Place {
    pub(super) fn new(order: &Order) -> Place {
        Place {
            block: Block::new(order),
            open: Vec::new(),
            body: false,
            ifs: Vec::new(),
        }
    }

    /// `|`
    pub(super) fn pipe(&mut self, order: &mut Order) {
        let here = order.commands.len();
        order.pipes.push([self.block.pipeline.0, here, usize::MAX]);
    }

    /// `&&`: what follows runs when the command before it succeeds, which it does if `sure`.
    pub(super) fn and(&mut self, order: &mut Order, sure: bool) {
        self.block.pipeline_ends(order);
        if std::mem::take(&mut self.block.otherwise) {
            order.here = self.block.condition;
        }
        order.under(order.here);
        if sure {
            order.assumed.push(order.here);
        }
    }

    /// `||`
    pub(super) fn or(&mut self, order: &mut Order) {
        self.block.pipeline_ends(order);
        self.block.otherwise = true;
        order.under(self.block.condition);
    }

    /// A list ends. One that ends in `&` may still run when the next one does.
    pub(super) fn next(&mut self, order: &mut Order, background: bool) {
        self.block.pipeline_ends(order);
        if background {
            for command in order.commands.iter_mut().skip(self.block.list) {
                order.around.push(*command);
                *command = order.around.len();
            }
        }
        order.here = self.block.condition;
        self.block = Block::new(order);
    }

    /// A reserved word begins a command, or `for`.
    pub(super) fn word(&mut self, order: &mut Order, word: &str) {
        match word {
            "{" | "if" | "while" | "until" | "for" | "foreach" | "select" => {
                self.open(order);
                if let (Some(top), "if") = (self.ifs.last_mut(), word) {
                    *top = Some((Vec::new(), false));
                }
            }
            "then" | "else" | "elif" | "do" => {
                self.part(order);
                if let Some(Some((branches, otherwise))) = self.ifs.last_mut() {
                    if matches!(word, "then" | "else") {
                        branches.push(order.here);
                    }
                    *otherwise |= word == "else";
                }
            }
            "}" | "fi" | "done" | "esac" => {
                if let Some((block, here)) = self.open.pop() {
                    self.block.pipeline_ends(order);
                    self.block = block;
                    order.here = here;
                }
                if let Some(Some((branches, true))) = self.ifs.pop() {
                    order.branches.push(branches);
                }
            }
            _ => {}
        }
    }

    /// A compound command begins.
    pub(super) fn open(&mut self, order: &mut Order) {
        self.open.push((self.block, order.here));
        self.ifs.push(None);
        self.command(order);
        self.block = Block::new(order);
    }

    /// A part of it begins that may be left out: a branch, a loop's body.
    pub(super) fn part(&mut self, order: &mut Order) {
        if let Some(&(_, here)) = self.open.last() {
            order.under(here);
            self.block = Block::new(order);
        }
    }

    /// The words of a function definition, or of a loop without `do` (`for i (1 2)`), end: a body
    /// follows.
    pub(super) fn head(&mut self, order: &mut Order, function: bool) {
        if !function {
            self.word(order, "done");
        }
        self.body = true;
    }

    /// A command begins, or a subshell. The body of a function or a loop may not run.
    pub(super) fn command(&mut self, order: &mut Order) {
        if std::mem::take(&mut self.body) {
            order.under(order.here);
        }
    }
}

/// Commands that print, set the shell up or go to a directory: the one after `&&` follows them.
const SUCCEED: &[&str] = &[
    "cd", "pushd", "popd", "echo", "printf", "export", "set", "true", ":",
];

/// Whether the command of `words` surely succeeds.
pub(super) fn succeeds(words: &[Word]) -> bool {
    let before = |w: &&Word| {
        let begins = !w.quoted && matches!(w.text.as_str(), "{" | "then" | "else" | "do");
        begins || assignment_name(w).is_some()
    };
    match words.iter().find(|w| !before(w)) {
        Some(word) => SUCCEED.contains(&word.text.as_str()),
        None => words.last().is_some_and(|w| assignment_name(w).is_some()),
    }
}

#[cfg(test)]
mod tests {
    use super::super::parse;

    /// Whether `a` has surely run when `b` does.
    fn ran(line: &str) -> bool {
        let parsed = parse(line);
        let at = |name: &str| {
            let mut commands = parsed.commands.iter();
            let found = commands.position(|c| c.words.first().is_some_and(|w| w.text == name));
            found.unwrap_or_else(|| panic!("no `{name}` in {line}"))
        };
        parsed.ran_before(at("a"), at("b"))
    }

    #[test]
    fn a_command_that_surely_ran() {
        for line in [
            "a; b",
            "a\nb",
            "a && b",
            "a && x && b",
            "x && a && b",
            "a || x; b",
            "a; x && b",
            "a; x || b",
            "x; a && y; b; a && z",
            // What cannot keep it from running.
            "cd app && a && b",
            "cd app && a; b",
            "set -e\ncd app && a\nb",
            "echo x && a\nb",
            "V=1 && a; b",
            "x || true && a; b",
            // Subshells, groups and pipelines run.
            "(a); b",
            "(x; a); b",
            "{ a; }; b",
            "a | x; b",
            "x | a; b",
            "a |& x && b",
            "{ a | x; } && b",
            "a; x | b",
            "a; x | while y; do b; done",
            "x | { a; b; }",
            "(a | x); y | b",
            "bash -c 'a | x'; b",
            "bash -c 'a'; b",
            "bash -c 'a; b'",
            "x && { a; b; }",
            "x && (a; b)",
            // In the same part of a compound command, or around the later one.
            "if a; then b; fi",
            "if x; then a; b; fi",
            "if x; then y; else a; b; fi",
            "if x\nthen\n  a\n  b\nfi",
            "a; if x; then b; fi",
            "a; if x; then y; else b; fi",
            "while a; do b; done",
            "for i in 1 2; do a; b; done",
            "a; while x; do b; done",
            "case $x in y) a; b;; esac",
            "a; case $x in y) z;; *) b;; esac",
            "f() { a; b; }; f",
            "a; f() { b; }; f",
            "x() { y; }; a; b",
            "if x; then y; fi; a; b",
            "if x; then y; fi && a && b",
            "for i in 1 2; do x; done; a; b",
            "case $x in y) z;; esac; a; b",
            "bash <<'E'\na\nb\nE",
        ] {
            assert!(ran(line), "{line}");
        }
    }

    #[test]
    fn a_command_that_may_not_have_run() {
        for line in [
            "b; a",
            "x && a; b",
            "x && a\nb",
            "set -e\nx && a\nb",
            "cd app && x && a; b",
            "x || a; b",
            "x || a && b",
            "x && a || b",
            "x || true && y && a; b",
            "x || { a; } && b",
            "x || if a; then y; fi && b",
            "x && { a; y; } & b",
            "x && (a); b",
            "x && { a; }; b",
            "x && { y; a; }; b",
            "{ x && a; }; b",
            "(x && a); b",
            "x && bash -c 'a'; b",
            "a & b",
            "x && a & b",
            // At the same time.
            "a | b",
            "a | x | b",
            "x; a | b",
            "{ a; x; } | b",
            "(x; a) | while y; do b; done",
            "a | { x; b; }",
            // Branches.
            "if x; then a; fi; b",
            "if x; then y; a; fi; b",
            "if x\nthen\n  a\nfi\nb",
            "if x; then a; else b; fi",
            "if x; then y; else a; fi; b",
            "if x; then y; elif a; then z; fi; b",
            "if x; then (y); a; fi; b",
            "if x; then case $y in z) w;; esac; a; fi; b",
            "if x; then if y; then z; fi; a; fi; b",
            "if x; then { y; }; a; fi; b",
            "if x && a; then y; fi; b",
            "case $x in y) a;; esac; b",
            "case $x in y) a;; z) b;; esac",
            "case $x in y) z;; *) a;; esac\nb",
            // Loops that may not run once.
            "while x; do a; done; b",
            "until x; do a; done; b",
            "for i in $L; do a; done; b",
            "for i in $L\ndo\n  a\ndone\nb",
            "x | while read -r l; do a; done; b",
            "for i (1 2) a; b",
            "for i (1 2) { a; }; b",
            // Functions that nothing calls.
            "f() { a; }; b",
            "f()\n{\n  a\n}\nb",
            "function f { a; }; b",
            "function f() { x; a; }\nb",
            "f() ( a ); b",
            "f() { x; }; y && a; b",
            // Read as possible only.
            "echo $(a); b",
            "x <(a); b",
            "bash <<'E'\na\nE\nb",
        ] {
            assert!(!ran(line), "{line}");
        }
    }

    #[test]
    fn a_command_that_is_not_there_ran_before_none() {
        let parsed = parse("a; b");
        assert!(!parsed.ran_before(0, 2));
        assert!(!parsed.ran_before(2, 3));
        assert!(!parsed.ran_before(0, 0));
    }

    /// A long list is read in time, and asked about in time.
    #[test]
    fn a_long_list_is_no_problem() {
        let line = vec!["x"; 4000].join(" && ");
        let parsed = parse(&line);
        assert!(parsed.ran_before(0, 3999));
        assert!((1..3999).step_by(97).all(|i| parsed.ran_before(i, 3999)));
    }

    /// [`ran`], taking no command before `&&` to succeed.
    fn ran_strictly(line: &str) -> bool {
        let parsed = parse(line);
        let at = |name: &str| {
            let mut commands = parsed.commands.iter();
            let found = commands.position(|c| c.words.first().is_some_and(|w| w.text == name));
            found.unwrap_or_else(|| panic!("no `{name}` in {line}"))
        };
        parsed.ran_before_strictly(at("a"), at("b"))
    }

    #[test]
    fn a_command_that_ran_whatever_succeeded() {
        for line in [
            "a; b",
            "a && b",
            "cd x && a && b",
            "a && cd x && b",
            "echo x; a; b",
        ] {
            assert!(ran_strictly(line), "{line}");
        }
        for line in [
            "echo x && a; b",
            "printf '%d' y && a; b",
            "cd x && a; b",
            "cd x && cd y && a; b",
            "x || true && a; b",
        ] {
            assert!(ran(line) && !ran_strictly(line), "{line}");
        }
    }
}

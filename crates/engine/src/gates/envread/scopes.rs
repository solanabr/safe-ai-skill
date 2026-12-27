//! Which variable a name in Python or Node code is, for a follow of a value by the names that get it
//! ([`super::calls`]). A function or a block that makes a `kp` of its own has another one than the code
//! around it, and one that is given a new value no longer holds the old one after it.
//!
//! Only what is sure is told: where code does not read cleanly, or gives a name in a way that is not read
//! here, the name is one variable all over the code, as if nothing were known.

use std::cell::OnceCell;
use std::ops::Range;

use super::calls;

/// The code outside all blocks.
const FILE: usize = usize::MAX;

/// The most uses of a name that are placed; past them it is one variable.
const MOST_PLACES: usize = 4096;

/// The most statements that give a name a value whose uses are told apart.
const MOST_GIVEN: usize = 64;

/// The variables of code as it is written.
pub(crate) struct Scopes<'r> {
    raw: &'r str,
    python: bool,
    layout: OnceCell<Option<Layout>>,
}

impl<'r> Scopes<'r> {
    /// Those of Python (`python`) or Node code `raw`, as it is written: with its escapes and its quotes.
    pub(crate) fn of(raw: &'r str, python: bool) -> Scopes<'r> {
        Scopes {
            raw,
            python,
            layout: OnceCell::new(),
        }
    }

    /// The variables called `name` in `code`, the same code as a reader has it. None where they are not told
    /// apart.
    pub(super) fn variables(&self, code: &str, name: &str) -> Option<Variables> {
        let layout = self
            .layout
            .get_or_init(|| Layout::of(self.raw, self.python));
        let written: Vec<usize> = words(self.raw, name).take(MOST_PLACES + 1).collect();
        let read: Vec<usize> = words(code, name).take(MOST_PLACES + 1).collect();
        // A reader changes strings and paths, no names of variables; where it did, nothing is known.
        let next = |text: &str, at: &usize| text[at + name.len()..].chars().next();
        let same = written.len() == read.len()
            && written.len() <= MOST_PLACES
            && (written.iter().zip(&read)).all(|(w, r)| next(self.raw, w) == next(code, r));
        match same {
            true => Some(layout.as_ref()?.variables(self.raw, name, &written, &read)),
            false => None,
        }
    }
}

/// Where `name` stands in `code` as a word.
fn words<'a>(code: &'a str, name: &'a str) -> impl Iterator<Item = usize> + 'a {
    code.match_indices(name).filter_map(move |(at, _)| {
        let inside = code[..at].ends_with(part) || code[at + name.len()..].starts_with(part);
        (!inside && !name.is_empty()).then_some(at)
    })
}

fn part(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '_' | '$')
}

/// The variables of one name ([`Scopes::variables`]).
pub(super) struct Variables {
    /// Where the name stands, in order.
    places: Vec<Place>,
    /// Those of them that give it a value.
    given: Vec<usize>,
}

struct Place {
    /// In the code as the reader has it, and as it is written.
    read: usize,
    written: usize,
    /// The block whose variable it is, and the function that block is of.
    scope: usize,
    scope_function: usize,
    /// The function it stands in.
    function: usize,
    /// For a statement that gives it a value: where the block it stands in is.
    given_in: Option<Range<usize>>,
}

impl Variables {
    fn index(&self, read: usize) -> Option<usize> {
        self.places
            .binary_search_by_key(&read, |place| place.read)
            .ok()
    }

    /// Whether the use at `used` may be of the value that the variable got at `set`: it is the same
    /// variable, and no statement surely gave it another value in between.
    pub(super) fn may_hold(&self, set: usize, used: usize) -> bool {
        let (Some(set), Some(used)) = (self.index(set), self.index(used)) else {
            return true;
        };
        let (from, at) = (&self.places[set], &self.places[used]);
        if from.scope != at.scope {
            return false;
        }
        // Another function may run at any time.
        let inside = from.function == at.function && at.scope_function == at.function;
        let replaced = inside
            && self.given.iter().any(|&given| {
                let place = &self.places[given];
                let block = place.given_in.as_ref();
                given < used
                    && !(given..used).contains(&set)
                    && place.scope == at.scope
                    && place.function == at.function
                    && block.is_some_and(|block| block.contains(&at.written))
            });
        !replaced
    }

    /// What tells the variable that gets a value at `set` from the others of its name, and its values from
    /// one another where the uses of each may differ.
    pub(super) fn key(&self, set: usize) -> (usize, usize) {
        let Some(set) = self.index(set) else {
            return (FILE, 0);
        };
        let value = if self.given.is_empty() { 0 } else { set };
        (self.places[set].scope, value)
    }
}

/// A bracket, the end of a statement or of a line, a comma or the `>` of `=>` in code, outside its strings
/// and comments.
struct Mark {
    at: usize,
    c: char,
    /// The last character of code before it.
    last: char,
    /// For a bracket, the mark of the other one.
    other: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// Brackets that hold no statements: arguments, a list, an object, the body of a class.
    Group,
    /// Statements that run one after another.
    Statements,
    /// The cases of a `switch`: one may run without those before it.
    Cases,
    /// A function. One that is an expression holds no statements.
    Function,
}

struct Block {
    /// From where it starts, with its parameters or what a `for` declares, and from where its own code does.
    start: usize,
    open: usize,
    end: usize,
    kind: Kind,
    parent: usize,
}

struct Layout {
    python: bool,
    marks: Vec<Mark>,
    comments: Vec<Range<usize>>,
    /// In order of their start, an outer one first.
    blocks: Vec<Block>,
    /// Python's lines, past brackets and strings that go on over more than one.
    lines: Vec<Range<usize>>,
}

/// What a place of a name does there.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Used,
    /// It makes a variable of this block.
    Makes(usize),
    /// It gives the variable a value, as a statement of its own.
    Gives,
}

impl Layout {
    /// None where the code does not read cleanly.
    fn of(raw: &str, python: bool) -> Option<Layout> {
        let (marks, comments, last) = marks(raw, python)?;
        let mut layout = Layout {
            python,
            marks,
            comments,
            blocks: Vec::new(),
            lines: Vec::new(),
        };
        let mut blocks = Vec::new();
        for (index, mark) in layout.marks.iter().enumerate() {
            let end = match mark.other {
                other if other > index => layout.marks.get(other).map(|mark| mark.at + 1),
                _ => None,
            };
            match (mark.c, end) {
                ('{', Some(end)) if !python => blocks.push(layout.braces(raw, mark.at, end)),
                ('(' | '[' | '{', Some(end)) => {
                    blocks.push(block(mark.at, mark.at, end, Kind::Group))
                }
                ('>', _) => blocks.extend(layout.arrow(raw, mark.at)),
                _ => {}
            }
        }
        if python {
            layout.suites(raw, last, &mut blocks);
        }
        blocks.retain(|block| block.start < block.end);
        blocks.sort_by_key(|block| (block.start, std::cmp::Reverse(block.end)));
        let mut open: Vec<usize> = Vec::new();
        for index in 0..blocks.len() {
            while open
                .last()
                .is_some_and(|&top| blocks[top].end <= blocks[index].start)
            {
                open.pop();
            }
            let parent = open.last().copied().unwrap_or(FILE);
            if parent != FILE && blocks[parent].end < blocks[index].end {
                return None;
            }
            blocks[index].parent = parent;
            open.push(index);
        }
        layout.blocks = blocks;
        Some(layout)
    }

    /// Where the code before `at` ends, past blanks and comments.
    fn before(&self, raw: &str, at: usize) -> usize {
        let mut end = raw[..at].trim_end().len();
        loop {
            let index = self.comments.partition_point(|comment| comment.start < end);
            match index.checked_sub(1).map(|index| &self.comments[index]) {
                Some(comment) if comment.end >= end => {
                    end = raw[..comment.start].trim_end().len();
                }
                _ => return end,
            }
        }
    }

    /// Where the code from `at` on starts, past blanks and comments.
    fn after(&self, raw: &str, at: usize) -> usize {
        let start = |at: usize| raw.len() - raw[at..].trim_start().len();
        let mut from = start(at);
        while let Ok(index) = self
            .comments
            .binary_search_by_key(&from, |comment| comment.start)
        {
            from = start(self.comments[index].end);
        }
        from
    }

    /// Where the bracket that closes at `close` opens.
    fn opened(&self, close: usize) -> Option<usize> {
        let index = self
            .marks
            .binary_search_by_key(&close, |mark| mark.at)
            .ok()?;
        self.marks.get(self.marks[index].other).map(|mark| mark.at)
    }

    /// Where the parameters that end the code before `end` open: `(p)`, `(p: string): Promise<Keypair>`;
    /// and whether a type stands after them.
    fn parameters(&self, raw: &str, end: usize) -> Option<(usize, bool)> {
        let text = &raw[..end];
        let close = text.rfind(')')?;
        let kind = text[close + 1..].trim();
        let typed = kind.strip_prefix(':').is_some_and(|kind| {
            !kind.trim().is_empty()
                && !kind.ends_with(['<', '|', '&', ',', ':'])
                && kind.chars().all(|c| part(c) || " <>[]|&,.?".contains(c))
        });
        (kind.is_empty() || typed)
            .then(|| self.opened(close))
            .flatten()
            .map(|open| (open, typed))
    }

    /// The Node block whose braces are at `open..end`.
    fn braces(&self, raw: &str, open: usize, end: usize) -> Block {
        let before = self.before(raw, open);
        let text = &raw[..before];
        if let Some(arrow) = text.strip_suffix("=>") {
            let head = self.arrow_head(raw, arrow.len());
            return block(head.unwrap_or(open), open, end, Kind::Function);
        }
        let word = &text[text.trim_end_matches(part).len()..];
        if let Some((head, typed)) = self.parameters(raw, before) {
            let called = &raw[..self.before(raw, head)];
            let word = &called[called.trim_end_matches(part).len()..];
            return match word {
                "if" | "while" | "with" if !typed => block(open, open, end, Kind::Statements),
                "for" | "await" | "catch" if !typed => block(head, open, end, Kind::Statements),
                "switch" if !typed => block(open, open, end, Kind::Cases),
                _ => block(head, open, end, Kind::Function),
            };
        }
        let alone = text.is_empty()
            || text.ends_with([';', '{', '}'])
            || matches!(word, "catch" | "else" | "try" | "do" | "finally");
        let kind = if alone { Kind::Statements } else { Kind::Group };
        block(open, open, end, kind)
    }

    /// Where the parameters of an arrow function start, whose `=>` is at `arrow`.
    fn arrow_head(&self, raw: &str, arrow: usize) -> Option<usize> {
        let end = self.before(raw, arrow);
        if let Some((head, _)) = self.parameters(raw, end) {
            return Some(head);
        }
        let start = raw[..end].trim_end_matches(part).len();
        (start < end).then_some(start)
    }

    /// The arrow function that is an expression (`(p) => f(p)`) whose `>` is at `at`.
    fn arrow(&self, raw: &str, at: usize) -> Option<Block> {
        let from = self.after(raw, at + 1);
        if raw[from..].starts_with('{') {
            return None;
        }
        let head = self.arrow_head(raw, at - 1)?;
        let end = self.expression_end(raw, from);
        Some(block(head, from, end, Kind::Function))
    }

    /// Where the Node expression from `from` on ends: at a comma, a `;`, the bracket around it, or the end of
    /// a line that does not go on.
    fn expression_end(&self, raw: &str, from: usize) -> usize {
        let mut index = self.marks.partition_point(|mark| mark.at < from);
        while let Some(mark) = self.marks.get(index) {
            match mark.c {
                '(' | '[' | '{' => index = mark.other,
                ')' | ']' | '}' | ',' | ';' => return mark.at,
                '\n' => {
                    let next = &raw[self.after(raw, mark.at)..];
                    let on = "=+-*/%&|^<>?:,.([!~".contains(mark.last)
                        || next.starts_with(|c| "=+-*/%&|^<>?:,.([`".contains(c))
                        || ["in ", "instanceof "]
                            .iter()
                            .any(|word| next.starts_with(word));
                    if !on {
                        return mark.at;
                    }
                }
                _ => {}
            }
            index += 1;
        }
        raw.len()
    }

    /// Python's lines, and the blocks that are indented below them, whose code ends in `last`.
    fn suites(&mut self, raw: &str, last: char, blocks: &mut Vec<Block>) {
        let mut below: Vec<(usize, Block)> = Vec::new();
        let (mut start, mut ended) = (self.after(raw, 0), 0);
        while start < raw.len() {
            let mut index = self.marks.partition_point(|mark| mark.at < start);
            let (end, last) = loop {
                match self.marks.get(index) {
                    Some(mark) if mark.c == '\n' => break (mark.at, mark.last),
                    Some(mark) if matches!(mark.c, '(' | '[' | '{') => index = mark.other + 1,
                    Some(_) => index += 1,
                    None => break (raw.len(), last),
                }
            };
            let margin = raw[..start].rfind('\n').map_or(0, |at| at + 1);
            let indent = raw[margin..start].chars().fold(0, |column, c| match c {
                '\t' => (column / 8 + 1) * 8,
                _ => column + 1,
            });
            while below.last().is_some_and(|(above, _)| indent <= *above) {
                blocks.extend(below.pop().map(|(_, block)| Block {
                    end: ended,
                    ..block
                }));
            }
            let line = &raw[start..end];
            let named = line.strip_prefix("async").map_or(line, str::trim_start);
            let opens = last == ':';
            if named.starts_with("def ") {
                let open = self.marks[self.marks.partition_point(|mark| mark.at < start)..]
                    .iter()
                    .find(|mark| mark.c == '(');
                let close = open.and_then(|open| self.marks.get(open.other));
                if let (Some(open), Some(close)) = (open, close) {
                    let colon = raw[close.at..end].find(':').map_or(end, |at| close.at + at);
                    let body = block(open.at, colon, end, Kind::Function);
                    match opens {
                        true => below.push((indent, body)),
                        false => blocks.push(body),
                    }
                }
            } else if opens {
                below.push((indent, block(end, end, end, Kind::Statements)));
            }
            self.lines.push(start..end);
            ended = end;
            start = self.after(raw, end);
        }
        blocks.extend(below.into_iter().map(|(_, block)| Block {
            end: ended,
            ..block
        }));
    }

    /// The innermost block at `at`.
    fn block_at(&self, at: usize) -> usize {
        let mut index = match self.blocks.partition_point(|block| block.start <= at) {
            0 => return FILE,
            after => after - 1,
        };
        while index != FILE && self.blocks[index].end <= at {
            index = self.blocks[index].parent;
        }
        index
    }

    /// The function that the block `index` is, or is in.
    fn function_of(&self, index: usize) -> usize {
        let mut index = index;
        while index != FILE && self.blocks[index].kind != Kind::Function {
            index = self.blocks[index].parent;
        }
        index
    }

    /// Whether the code at `at` is a statement of the block `index`, whose innermost block it is.
    fn is_statement_of(&self, at: usize, index: usize) -> bool {
        index == FILE || {
            let block = &self.blocks[index];
            block.kind != Kind::Group && at >= block.open
        }
    }

    /// What the name at `at..end` does there.
    fn role(&self, raw: &str, at: usize, end: usize) -> Role {
        let index = self.block_at(at);
        let before = &raw[..self.before(raw, at)];
        let word = &before[before.trim_end_matches(part).len()..];
        let next = &raw[self.after(raw, end)..];
        let given = |next: &str| {
            next.starts_with('=') && !next.starts_with("==") && !next.starts_with("=>")
        };
        // `(kp: Keypair)`, `(p, kp = load())`, `kp => …`
        let head = match index {
            FILE => FILE,
            index if at < self.blocks[index].open => index,
            index => self.blocks[index].parent,
        };
        if head != FILE && at < self.blocks[head].open {
            let block = &self.blocks[head];
            let own = index == head || self.blocks[index].start == block.start;
            let first = index == head
                || before.ends_with(['(', ',', '*'])
                || before.ends_with("...")
                || matches!(word, "private" | "public" | "protected" | "readonly");
            let last = next.starts_with([',', ')', ':', '=', '?']);
            let makes = match block.kind {
                Kind::Function => first && last,
                _ => matches!(word, "const" | "let"),
            };
            return match own && makes {
                true => Role::Makes(head),
                false => Role::Used,
            };
        }
        if self.python {
            let starts = self.line_of(at).is_some_and(|line| line.start == at);
            // `kp = load(p)`, `kp: Keypair = load(p)`
            let typed = next.strip_prefix(':').and_then(|kind| {
                let kind = kind.split('\n').next().unwrap_or_default();
                kind.find('=').map(|at| &kind[at..])
            });
            // `with open(p) as f:`, `for kp in kps:`
            let line = self.line_of(at).map_or("", |line| &raw[line]);
            let line = line.strip_prefix("async").map_or(line, str::trim_start);
            let opened = word == "as" && line.starts_with("with ") && next.starts_with([':', ',']);
            let each = word == "for" && line.starts_with("for ") && next.starts_with("in ");
            let gives = starts && (given(next) || typed.is_some_and(given));
            return match gives || ((opened || each) && self.is_statement_of(at, index)) {
                true => Role::Gives,
                false => Role::Used,
            };
        }
        match word {
            "var" => return Role::Makes(self.function_of(index)),
            "const" | "let" => {
                return match self.is_statement_of(at, index) {
                    true => Role::Makes(index),
                    false => Role::Used,
                }
            }
            _ => {}
        }
        let own = before.is_empty() || before.ends_with([';', '{', '}']);
        match own && given(next) && self.is_statement_of(at, index) {
            true => Role::Gives,
            false => Role::Used,
        }
    }

    /// The block in which a statement at the place `index` of `written` gives a name its value, where that
    /// surely runs before what comes after it there, and its value is not made of the old one.
    fn given_in(
        &self,
        raw: &str,
        written: &[usize],
        index: usize,
        name: &str,
    ) -> Option<Range<usize>> {
        let at = *written.get(index)?;
        let block = self.block_at(at);
        let runs = block == FILE || {
            let kind = self.blocks[block].kind;
            matches!(kind, Kind::Statements | Kind::Function) && at >= self.blocks[block].open
        };
        let next = |end: usize| written.get(index + 1).is_none_or(|next| *next >= end);
        let (block, anew) = match self.python {
            true => {
                let line = self.line_of(at)?;
                match &raw[line.clone()] {
                    text if text.starts_with("for ") || text.starts_with("async for ") => {
                        let below = self.block_at(line.end);
                        let suite = below != FILE && self.blocks[below].start == line.end;
                        (below, suite && next(line.end))
                    }
                    _ if at == line.start => (block, next(line.end)),
                    // `with open(p) as f:`
                    _ => {
                        let last = index.checked_sub(1).and_then(|index| written.get(index));
                        (block, last.is_none_or(|last| *last < line.start))
                    }
                }
            }
            false => {
                // Past its type: `let kp: Keypair = make()`.
                let from = self.after(raw, at + name.len());
                let sign = from + raw[from..].find('=')?;
                let kind = &raw[from..sign];
                let plain = kind.chars().all(|c| part(c) || " :<>[]|.".contains(c));
                let typed = kind.is_empty() || kind.starts_with(':');
                if !(plain && typed) || raw[sign + 1..].starts_with(['=', '>']) {
                    return None;
                }
                (
                    block,
                    next(self.expression_end(raw, self.after(raw, sign + 1))),
                )
            }
        };
        (runs && anew).then(|| match block {
            FILE => 0..raw.len(),
            block => self.blocks[block].open..self.blocks[block].end,
        })
    }

    /// Python's line that holds `at`.
    fn line_of(&self, at: usize) -> Option<Range<usize>> {
        let index = self.lines.partition_point(|line| line.start <= at);
        let line = self.lines.get(index.checked_sub(1)?)?;
        (at < line.end).then(|| line.clone())
    }

    /// The variables called `name`, which stands at `written` in `raw` and at `read` for the reader.
    fn variables(&self, raw: &str, name: &str, written: &[usize], read: &[usize]) -> Variables {
        let roles: Vec<Role> = written
            .iter()
            .map(|&at| self.role(raw, at, at + name.len()))
            .collect();
        let mut makers: Vec<usize> = Vec::new();
        // Python's functions that say the name is not theirs.
        let mut others: Vec<usize> = Vec::new();
        for (&at, role) in written.iter().zip(&roles) {
            match role {
                Role::Makes(index) => makers.push(*index),
                Role::Gives if self.python => makers.push(self.function_of(self.block_at(at))),
                _ => {}
            }
            if self.python {
                let line = self.line_of(at).map_or("", |line| &raw[line]);
                if line.starts_with("global ") || line.starts_with("nonlocal ") {
                    others.push(self.function_of(self.block_at(at)));
                }
            }
        }
        makers.retain(|index| !others.contains(index));
        makers.sort_unstable();
        makers.dedup();
        let scope_of = |at: usize, role: Role| {
            if let Role::Makes(index) = role {
                return index;
            }
            let mut index = self.block_at(at);
            // What a parameter is given by default is made outside.
            while index != FILE
                && (makers.binary_search(&index).is_err() || at < self.blocks[index].open)
            {
                index = self.blocks[index].parent;
            }
            index
        };
        let mut places = Vec::with_capacity(written.len());
        let mut given = Vec::new();
        for (index, (&at, &role)) in written.iter().zip(&roles).enumerate() {
            let scope = scope_of(at, role);
            let given_in = match role {
                Role::Used => None,
                _ => self.given_in(raw, written, index, name),
            };
            if given_in.is_some() {
                given.push(index);
            }
            places.push(Place {
                read: read[index],
                written: at,
                scope,
                scope_function: self.function_of(scope),
                function: self.function_of(self.block_at(at)),
                given_in,
            });
        }
        if given.len() > MOST_GIVEN {
            given.clear();
        }
        Variables { places, given }
    }
}

fn block(start: usize, open: usize, end: usize, kind: Kind) -> Block {
    Block {
        start,
        open,
        end,
        kind,
        parent: FILE,
    }
}

/// The [`Mark`]s of code, its comments, and the last character of its code. None where a string, a comment
/// or a bracket does not end, or one closes that did not open.
fn marks(raw: &str, python: bool) -> Option<(Vec<Mark>, Vec<Range<usize>>, char)> {
    let regexes = match python {
        true => Vec::new(),
        false => calls::regexes(raw),
    };
    let (mut marks, mut comments) = (Vec::<Mark>::new(), Vec::new());
    let mut open: Vec<usize> = Vec::new();
    // The braces that are open in the `${…}` of each template literal; none in its text.
    let mut templates: Vec<usize> = Vec::new();
    let (mut at, mut last) = (0, '\n');
    while let Some(c) = raw[at..].chars().next() {
        let rest = &raw[at..];
        let mut next = at + c.len_utf8();
        if templates.last() == Some(&0) {
            match c {
                '\\' => next += raw[next..].chars().next().map_or(0, char::len_utf8),
                '`' => {
                    templates.pop();
                    last = c;
                }
                '$' if rest.starts_with("${") => {
                    *templates.last_mut()? = 1;
                    open.push(marks.len());
                    marks.push(Mark {
                        at: next,
                        c: '{',
                        last: '$',
                        other: 0,
                    });
                    (next, last) = (next + 1, '{');
                }
                _ => {}
            }
            at = next;
            continue;
        }
        let line = at == 0 || raw[..at].ends_with('\n');
        let comment = match python {
            true => c == '#',
            false => rest.starts_with("//") || (line && rest.starts_with("#!")),
        };
        if comment || (!python && rest.starts_with("/*")) {
            let end = match comment {
                true => at + rest.find('\n').unwrap_or(rest.len()),
                false => at + 2 + rest[2..].find("*/")? + 2,
            };
            comments.push(at..end);
            at = end;
            continue;
        }
        if let Ok(index) = regexes.binary_search_by_key(&at, |regex| regex.start) {
            (at, last) = (regexes[index].end.max(next), '/');
            continue;
        }
        if matches!(c, '"' | '\'') {
            (at, last) = (at + string_end(rest, c, python)?, c);
            continue;
        }
        // A line of Python that goes on.
        if python && c == '\\' {
            let end = raw[next..].trim_start_matches('\r');
            at = raw.len() - end.strip_prefix('\n').unwrap_or(end).len();
            continue;
        }
        match c {
            '`' if !python => templates.push(0),
            '{' => _ = templates.last_mut().map(|depth| *depth += 1),
            '}' => _ = templates.last_mut().map(|depth| *depth -= 1),
            _ => {}
        }
        let arrow = c == '>' && !python && raw[..at].ends_with('=');
        if arrow || matches!(c, '(' | ')' | '[' | ']' | '{' | '}' | ';' | ',' | '\n') {
            let mut other = 0;
            match c {
                '(' | '[' | '{' => open.push(marks.len()),
                ')' | ']' | '}' => {
                    other = open.pop()?;
                    let index = marks.len();
                    let opener = &mut marks[other];
                    if !matches!((opener.c, c), ('(', ')') | ('[', ']') | ('{', '}')) {
                        return None;
                    }
                    opener.other = index;
                }
                _ => {}
            }
            let other = if matches!(c, '(' | ')' | '[' | ']' | '{' | '}') {
                other
            } else {
                FILE
            };
            marks.push(Mark { at, c, last, other });
        }
        if !c.is_whitespace() {
            last = c;
        }
        at = next;
    }
    (open.is_empty() && templates.is_empty()).then_some((marks, comments, last))
}

/// Where the string that starts `text` with `quote` ends. None for one that its line ends.
fn string_end(text: &str, quote: char, python: bool) -> Option<usize> {
    let long: String = [quote; 3].iter().collect();
    let long = (python && text.starts_with(&long)).then_some(long);
    let from = long.as_ref().map_or(1, String::len);
    let mut chars = text[from..].char_indices();
    while let Some((at, c)) = chars.next() {
        match (&long, c) {
            (_, '\\') => _ = chars.next(),
            (Some(long), _) if text[from + at..].starts_with(long) => return Some(from + at + 3),
            (Some(_), _) => {}
            (None, '\n') => return None,
            (None, c) if c == quote => return Some(from + at + 1),
            (None, _) => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::Scopes;

    /// The places of `kp` in `code` that are told to hold the value it gets at the one after `§` are those
    /// after an `@`, and no others. One that gives it a value is no use of it either way.
    fn check(code: &str, python: bool) {
        let mut plain = String::new();
        let (mut set, mut held) = (None, Vec::new());
        for c in code.chars() {
            match c {
                '§' => set = Some(plain.len()),
                '@' => held.push(plain.len()),
                c => plain.push(c),
            }
        }
        let set = set.expect("a place that sets it");
        let scopes = Scopes::of(&plain, python);
        let found = scopes.variables(&plain, "kp").expect("told apart");
        let places = super::words(&plain, "kp").filter(|at| *at != set);
        let may: Vec<usize> = places.filter(|at| found.may_hold(set, *at)).collect();
        assert_eq!(may, held, "{plain}");
    }

    #[test]
    fn a_function_or_a_block_with_a_variable_of_its_own() {
        for code in [
            "function make(p) {\n  const kp = f();\n  save(kp.k);\n  return kp;\n}\nconst §kp = make('x');\nuse(@kp);\n",
            "function make(p) {\n  const §kp = f();\n  save(@kp.k);\n  return @kp;\n}\nconst kp = make('x');\nuse(kp);\n",
            "const make = (p) => {\n  const kp = f();\n  return kp;\n};\nconst §kp = make('x'); use(@kp);\n",
            "const save = (p, kp) => fs.write(p, list(kp.k));\nconst §kp = f();\nuse(@kp);\n",
            "const save = (p, §kp) =>\n  fs.write(p,\n    list(@kp.k))\n    .then(() => @kp);\nconst kp = f();\nuse(kp);\n",
            "const §kp = f();\nks.map(kp => kp.k).forEach((kp) => { use(kp); });\nuse(@kp);\n",
            "async function save(kp: Keypair, p: string): Promise<void> {\n  use(kp);\n}\nconst §kp: Keypair = f();\nsave(@kp, 'x');\n",
            "class A {\n  constructor(private readonly kp: Keypair) { use(kp); }\n  static load(kp) { use(kp); }\n}\nconst §kp = f(); new A(@kp);\n",
            "const §kp = f();\nif (a) { let kp = g(); use(kp); }\nuse(@kp);\n",
            "const §kp = f();\nfor (const kp of kps) { use(kp); }\nuse(@kp);\n",
            // The one around a function is the function's too, and so is one it only gives a value.
            "let @kp;\nfunction a() { §kp = f(); }\nfunction b() { use(@kp); }\nuse(@kp);\n",
            "function a() {\n  if (x) { var §kp = f(); }\n  use(@kp);\n}\nconst kp = g();\n",
            "const §kp = f();\nfunction show(p = @kp) { use(@kp, `${@kp} it's ${{ a: @kp }.a}`); } // don't { \n",
            // No braces, or a pattern: not told apart.
            "const §kp = f();\nfor (const @kp of kps) use(@kp);\nfunction g({ @kp }) { use(@kp); }\nuse(@kp);\n",
        ] {
            check(code, false);
        }
        for code in [
            "def make(p):\n    kp = f()\n    save(kp)\n    return kp\n\n§kp = make('x')\nuse(@kp)\n",
            "def make(p):\n    §kp = f()\n    if p:\n        save(@kp)\n\n    # done\n    return @kp\nkp = make('x')\nuse(kp)\n",
            "def save(p, kp: Keypair) -> None: write(p, kp)\n§kp = f()\nuse(@kp)\n",
            "async def save(p, kp=None):\n    \"\"\"Writes\nit's here (\n\"\"\"\n    write(p, kp)\n\n§kp = f()\nuse(@kp)\n",
            "§kp = f()\ndef show():\n    use(@kp)\ndef put():\n    global @kp\n    @kp = g()\nuse(@kp)\n",
            "§kp = f()\ndef each():\n    for kp in kps:\n        use(kp)\nuse(@kp)\n",
            // Not told apart: more than one name in a loop.
            "§kp = f()\ndef each():\n    for @kp, n in kps:\n        use(@kp)\nuse(@kp)\n",
        ] {
            check(code, true);
        }
    }

    #[test]
    fn a_new_value_takes_the_place_of_the_old() {
        for code in [
            "let @kp;\nif (a) {\n  §kp = f();\n} else {\n  // none yet\n  @kp = g();\n  save(kp.k);\n}\nuse(@kp);\n",
            "let §kp = f();\nuse(@kp);\n@kp = g();\nif (a) use(kp);\nlater(() => use(@kp));\n",
            // It may not run, or is made of the old one.
            "let §kp = f();\nif (a)\n  @kp = g();\nuse(@kp);\n",
            "let §kp = f();\n@kp = wrap(@kp);\nuse(@kp);\n",
            "let §kp = f();\nswitch (a) {\n  case 1:\n    b();\n    @kp = g();\n    break;\n  default:\n    use(@kp);\n}\n",
            "let @kp;\nfunction a() { §kp = f(); }\n@kp = g();\na();\nuse(@kp);\n",
        ] {
            check(code, false);
        }
        for code in [
            "if a:\n    §kp = f()\nelse:\n    @kp = g()\n    with open(p) as o:\n        save(kp)\nuse(@kp)\n",
            "with open(p) as §kp:\n    use(@kp)\nwith open(q, 'w') as @kp:\n    put(kp)\nput(kp)\n",
            "§kp = f()\nfor @kp in kps:\n    put(kp)\nuse(@kp)\n",
            "§kp = f()\nwith g(@kp) as @kp: use(@kp)\n",
        ] {
            check(code, true);
        }
    }

    #[test]
    fn code_that_does_not_read_cleanly_tells_nothing() {
        for (raw, code, python) in [
            ("const kp = f(;\n", "const kp = f(;\n", false),
            ("const kp = 'a\n';\n", "const kp = 'a\n';\n", false),
            ("kp = \"\"\"a\n", "kp = \"\"\"a\n", true),
            // The reader has it another way.
            ("const kp = f(k\\x70);\n", "const kp = f(kp);\n", false),
        ] {
            assert!(
                Scopes::of(raw, python).variables(code, "kp").is_none(),
                "{raw}"
            );
        }
    }
}

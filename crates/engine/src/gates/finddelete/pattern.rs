//! The patterns a finder matches names with: a shell pattern as `fnmatch(3)` reads it with no
//! flags (find's `-name` and `-path`, fd's `-g`), and a regular expression as fd reads it (Rust's
//! `regex` syntax). Each says whether a pattern matches a name; `None` where the reader cannot
//! read the pattern, which a caller takes at its worst.

use std::cell::RefCell;
use std::rc::Rc;

/// Most instructions a regular expression compiles to; past them it is not read.
const MAX_STATES: usize = 4096;

/// Most a repetition counts to (`a{1000}`); past it the expression is not read.
const MAX_REPEAT: u32 = 1000;

/// Most patterns a glob's braces stand for; past them it is not read.
const MAX_BRACES: usize = 64;

/// Most patterns [`read_once`] keeps.
const MAX_KEPT: usize = 16;

/// Patterns as they were read, each with whether case aside; `None` for one the reader does not know.
type Kept<V> = RefCell<Vec<(String, bool, Option<Rc<V>>)>>;

thread_local! {
    static SHELL: Kept<Vec<Piece>> = const { RefCell::new(Vec::new()) };
    static BRACES: Kept<Vec<String>> = const { RefCell::new(Vec::new()) };
    static REGEX: Kept<Regex> = const { RefCell::new(Vec::new()) };
}

/// `pattern` as `read` reads it, kept for the next name: a finder's tests ask a few patterns of each of
/// tens of thousands of names.
fn read_once<V>(
    kept: &'static std::thread::LocalKey<Kept<V>>,
    (pattern, fold): (&str, bool),
    read: impl FnOnce() -> Option<V>,
) -> Option<Rc<V>> {
    kept.with_borrow_mut(|kept| {
        if let Some((_, _, known)) = kept.iter().find(|(p, f, _)| p == pattern && *f == fold) {
            return known.clone();
        }
        let read = read().map(Rc::new);
        if kept.len() == MAX_KEPT {
            kept.clear();
        }
        kept.push((pattern.to_string(), fold, read.clone()));
        read
    })
}

/// Whether the shell pattern `pattern` matches all of `text`, as `fnmatch(3)` with no flags: `*`
/// and `?` match any character, `/` and a leading `.` included; `[…]` one of a set (`!` or `^`
/// first negates it; ranges; `[:class:]`); `\` takes the next character as itself; a `[` that no
/// `]` closes is itself. With `fold`, case aside. `None` for a set the reader does not know
/// (`[=a=]`, `[.a.]`, an unknown class).
pub(super) fn fnmatch(pattern: &str, text: &str, fold: bool) -> Option<bool> {
    let pieces = read_once(&SHELL, (pattern, fold), || pieces(pattern))?;
    // Most names end in something else, and are told by that.
    let tail = pieces.iter().rev().map_while(|piece| match piece {
        Piece::Char(c) => Some(*c),
        _ => None,
    });
    if !begins(text.chars().rev(), tail, fold) {
        return Some(false);
    }
    let text: Vec<char> = text.chars().collect();
    Some(glob_matches(&pieces, &text, fold))
}

/// Whether `text` begins with the characters `with`, case aside with `fold`.
fn begins(
    mut text: impl Iterator<Item = char>,
    mut with: impl Iterator<Item = char>,
    fold: bool,
) -> bool {
    with.all(|x| text.next().is_some_and(|c| same(x, c, fold)))
}

/// Whether fd's glob `pattern` (`-g`) could match all of `text`: braces stand for each of their
/// patterns (`*.{json,yml}`), and `*` and `**` match any characters, `/` included, which is all
/// they could match.
pub(super) fn glob_finds(pattern: &str, text: &str, fold: bool) -> Option<bool> {
    let mut found = false;
    for each in read_once(&BRACES, (pattern, fold), || braces(pattern))?.iter() {
        found |= fnmatch(each, text, fold)?;
    }
    Some(found)
}

/// One piece of a shell pattern.
#[derive(Debug, Clone)]
enum Piece {
    /// `*`.
    Star,
    /// `?`.
    One,
    Char(char),
    Set(Set),
}

/// A set of characters, `[…]` in a pattern.
#[derive(Debug, Clone, Default)]
struct Set {
    negated: bool,
    items: Vec<Item>,
}

#[derive(Debug, Clone)]
enum Item {
    Char(char),
    Range(char, char),
    Class(Class),
}

/// A named class of characters (`[:alpha:]`, regex's `\d`, `\w`, `\s`).
#[derive(Debug, Clone, Copy)]
enum Class {
    Alpha,
    Digit,
    Alnum,
    Upper,
    Lower,
    Space,
    Punct,
    Xdigit,
    Print,
    Graph,
    Cntrl,
    Blank,
    Word,
}

impl Class {
    fn named(name: &str) -> Option<Class> {
        Some(match name {
            "alpha" => Class::Alpha,
            "digit" => Class::Digit,
            "alnum" => Class::Alnum,
            "upper" => Class::Upper,
            "lower" => Class::Lower,
            "space" => Class::Space,
            "punct" => Class::Punct,
            "xdigit" => Class::Xdigit,
            "print" => Class::Print,
            "graph" => Class::Graph,
            "cntrl" => Class::Cntrl,
            "blank" => Class::Blank,
            "word" => Class::Word,
            _ => return None,
        })
    }

    fn has(self, c: char) -> bool {
        match self {
            Class::Alpha => c.is_alphabetic(),
            Class::Digit => c.is_ascii_digit(),
            Class::Alnum => c.is_alphanumeric(),
            Class::Upper => c.is_uppercase(),
            Class::Lower => c.is_lowercase(),
            Class::Space => c.is_whitespace(),
            Class::Punct => c.is_ascii_punctuation(),
            Class::Xdigit => c.is_ascii_hexdigit(),
            Class::Print => !c.is_control(),
            Class::Graph => !c.is_control() && !c.is_whitespace(),
            Class::Cntrl => c.is_control(),
            Class::Blank => c == ' ' || c == '\t',
            Class::Word => c.is_alphanumeric() || c == '_',
        }
    }
}

impl Item {
    fn has(&self, c: char) -> bool {
        match *self {
            Item::Char(one) => c == one,
            Item::Range(low, high) => low <= c && c <= high,
            Item::Class(class) => class.has(c),
        }
    }
}

impl Set {
    fn of(class: Class, negated: bool) -> Set {
        Set {
            negated,
            items: vec![Item::Class(class)],
        }
    }

    fn has(&self, c: char, fold: bool) -> bool {
        let hit = |c: char| self.items.iter().any(|item| item.has(c));
        let found = hit(c) || (fold && (hit(lower(c)) || hit(upper(c))));
        found != self.negated
    }
}

fn lower(c: char) -> char {
    c.to_lowercase().next().unwrap_or(c)
}

fn upper(c: char) -> char {
    c.to_uppercase().next().unwrap_or(c)
}

/// Whether `a` and `b` are the same character, case aside with `fold`.
fn same(a: char, b: char, fold: bool) -> bool {
    let folded = || match a.is_ascii() && b.is_ascii() {
        true => a.eq_ignore_ascii_case(&b),
        false => lower(a) == lower(b),
    };
    a == b || (fold && folded())
}

/// The pieces of the shell pattern `pattern`; `None` for a set the reader does not know.
fn pieces(pattern: &str) -> Option<Vec<Piece>> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(&c) = chars.get(at) {
        at += 1;
        match c {
            '*' => {
                if !matches!(out.last(), Some(Piece::Star)) {
                    out.push(Piece::Star);
                }
            }
            '?' => out.push(Piece::One),
            '\\' => match chars.get(at) {
                Some(&next) => {
                    out.push(Piece::Char(next));
                    at += 1;
                }
                None => out.push(Piece::Char('\\')),
            },
            '[' => match glob_set(&chars, at)? {
                Some((set, next)) => {
                    out.push(Piece::Set(set));
                    at = next;
                }
                None => out.push(Piece::Char('[')),
            },
            c => out.push(Piece::Char(c)),
        }
    }
    Some(out)
}

/// The set whose `[` is just before `chars[at]`, and where the pattern goes on after its `]`;
/// `Some(None)` when no `]` closes it, so the `[` is itself; `None` for one the reader does not
/// know.
fn glob_set(chars: &[char], mut at: usize) -> Option<Option<(Set, usize)>> {
    let mut set = Set::default();
    if matches!(chars.get(at), Some('!' | '^')) {
        set.negated = true;
        at += 1;
    }
    let first = at;
    loop {
        let Some(&c) = chars.get(at) else {
            return Some(None);
        };
        if c == ']' && at > first {
            return Some(Some((set, at + 1)));
        }
        let (low, next) = match c {
            '[' if matches!(chars.get(at + 1), Some(':' | '=' | '.')) => {
                let kind = chars[at + 1];
                let close = (at + 2..chars.len().saturating_sub(1))
                    .find(|&i| chars[i] == kind && chars[i + 1] == ']');
                match close {
                    Some(end) if kind == ':' => {
                        let name: String = chars[at + 2..end].iter().collect();
                        set.items.push(Item::Class(Class::named(&name)?));
                        at = end + 2;
                        continue;
                    }
                    Some(_) => return None,
                    None => ('[', at + 1),
                }
            }
            '\\' => match chars.get(at + 1) {
                Some(&escaped) => (escaped, at + 2),
                None => return Some(None),
            },
            c => (c, at + 1),
        };
        // A range, unless the `-` is the set's last character.
        if chars.get(next) == Some(&'-') && chars.get(next + 1).is_some_and(|&c| c != ']') {
            let (high, after) = match chars[next + 1] {
                '\\' => match chars.get(next + 2) {
                    Some(&escaped) => (escaped, next + 3),
                    None => return Some(None),
                },
                '[' if matches!(chars.get(next + 2), Some(':' | '=' | '.')) => return None,
                high => (high, next + 2),
            };
            set.items.push(Item::Range(low, high));
            at = after;
        } else {
            set.items.push(Item::Char(low));
            at = next;
        }
    }
}

/// Whether `pieces` match all of `text`: each `*` takes as few characters as it can, and one more
/// each time what follows it fails.
fn glob_matches(pieces: &[Piece], text: &[char], fold: bool) -> bool {
    let (mut p, mut t) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while t < text.len() {
        if let Some(piece) = pieces.get(p) {
            let one = match piece {
                Piece::Star => {
                    star = Some((p, t));
                    p += 1;
                    continue;
                }
                Piece::One => true,
                Piece::Char(c) => same(*c, text[t], fold),
                Piece::Set(set) => set.has(text[t], fold),
            };
            if one {
                p += 1;
                t += 1;
                continue;
            }
        }
        match star {
            Some((at, from)) => {
                p = at + 1;
                t = from + 1;
                star = Some((at, from + 1));
            }
            None => return false,
        }
    }
    pieces[p.min(pieces.len())..]
        .iter()
        .all(|piece| matches!(piece, Piece::Star))
}

/// The patterns `pattern`'s braces stand for, each in turn (`a{b,c{d,e}}` is `ab`, `acd` and
/// `ace`); `None` past [`MAX_BRACES`].
fn braces(pattern: &str) -> Option<Vec<String>> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut depth = 0usize;
    let mut open = None;
    let mut commas = Vec::new();
    let mut at = 0;
    while let Some(&c) = chars.get(at) {
        match c {
            '\\' => at += 1,
            '{' => {
                if depth == 0 {
                    open = Some(at);
                    commas.clear();
                }
                depth += 1;
            }
            ',' if depth == 1 => commas.push(at),
            '}' if depth > 0 => {
                depth -= 1;
                if depth == 0 {
                    let Some(open) = open else {
                        break;
                    };
                    let head: String = chars[..open].iter().collect();
                    let tail: String = chars[at + 1..].iter().collect();
                    let mut bounds = vec![open];
                    bounds.extend(&commas);
                    bounds.push(at);
                    let mut out = Vec::new();
                    for pair in bounds.windows(2) {
                        let middle: String = chars[pair[0] + 1..pair[1]].iter().collect();
                        for each in braces(&format!("{middle}{tail}"))? {
                            out.push(format!("{head}{each}"));
                            if out.len() > MAX_BRACES {
                                return None;
                            }
                        }
                    }
                    return Some(out);
                }
            }
            _ => {}
        }
        at += 1;
    }
    Some(vec![pattern.to_string()])
}

/// Whether fd's regular expression `pattern` matches somewhere in `text`, as fd searches (it does
/// not anchor a pattern): literals, `.`, classes (`[…]`, `\d`, `\w`, `\s` and their negations,
/// `[:alpha:]`), groups (`(…)`, `(?:…)`, named ones), `|`, repetition (`*`, `+`, `?`, `{n}`,
/// `{n,}`, `{n,m}`, lazy or not), `^`, `$` and the `i` flag; with `fold`, case aside. `None` for
/// anything else (a word boundary, a Unicode class, verbose mode, a pattern too big), which a
/// caller takes at its worst.
pub(super) fn regex_finds(pattern: &str, text: &str, fold: bool) -> Option<bool> {
    let regex = read_once(&REGEX, (pattern, fold), || compiled(pattern, fold))?;
    let Regex { prog, fold, lead } = &*regex;
    // Most names do not have what every match begins with.
    let from = |(at, _)| begins(text[at..].chars(), lead.iter().copied(), *fold);
    if !lead.is_empty() && !text.char_indices().any(from) {
        return Some(false);
    }
    let text: Vec<char> = text.chars().collect();
    Some(run(prog, &text, *fold))
}

/// A regular expression, compiled.
struct Regex {
    prog: Vec<Inst>,
    /// It matches with case aside.
    fold: bool,
    /// The characters every match begins with.
    lead: Vec<char>,
}

fn compiled(pattern: &str, fold: bool) -> Option<Regex> {
    let mut parser = Parser {
        chars: pattern.chars().collect(),
        at: 0,
        fold,
    };
    let node = parser.alternation()?;
    if parser.at != parser.chars.len() {
        return None;
    }
    let mut compiler = Compiler::default();
    compiler.emit(&node)?;
    compiler.prog.push(Inst::Match);
    let prog = compiler.prog;
    let lead = prog.iter().skip_while(|inst| matches!(inst, Inst::Start));
    let lead = lead.map_while(|inst| match inst {
        Inst::Char(c) => Some(*c),
        _ => None,
    });
    Some(Regex {
        lead: lead.collect(),
        fold: parser.fold,
        prog,
    })
}

/// A regular expression, parsed.
#[derive(Debug, Clone)]
enum Re {
    Empty,
    Char(char),
    /// `.`: any character but a newline.
    Any,
    Set(Set),
    Start,
    End,
    Concat(Vec<Re>),
    Alt(Vec<Re>),
    Repeat {
        node: Box<Re>,
        min: u32,
        max: Option<u32>,
    },
}

struct Parser {
    chars: Vec<char>,
    at: usize,
    /// The `i` flag, which the reader takes for all of the expression once it is set anywhere.
    fold: bool,
}

impl Parser {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.at).copied()
    }

    fn next(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.at += 1;
        Some(c)
    }

    fn alternation(&mut self) -> Option<Re> {
        let mut alts = vec![self.concat()?];
        while self.peek() == Some('|') {
            self.at += 1;
            alts.push(self.concat()?);
        }
        Some(match alts.len() {
            1 => alts.pop()?,
            _ => Re::Alt(alts),
        })
    }

    fn concat(&mut self) -> Option<Re> {
        let mut items = Vec::new();
        while let Some(c) = self.peek() {
            if c == '|' || c == ')' {
                break;
            }
            let atom = self.atom()?;
            items.push(self.repeat(atom)?);
        }
        Some(Re::Concat(items))
    }

    fn atom(&mut self) -> Option<Re> {
        Some(match self.next()? {
            '.' => Re::Any,
            '^' => Re::Start,
            '$' => Re::End,
            '(' => {
                if self.peek() == Some('?') {
                    self.at += 1;
                    if !self.group_head()? {
                        return Some(Re::Empty);
                    }
                }
                let inner = self.alternation()?;
                if self.next()? != ')' {
                    return None;
                }
                inner
            }
            '[' => Re::Set(self.class()?),
            '\\' => self.escape()?,
            '*' | '+' | '?' | '{' | ')' => return None,
            c => Re::Char(c),
        })
    }

    /// After `(?`: a name (`P<name>`, `<name>`) or flags (`i`; `m`, `s`, `U` and `u`, which a name
    /// is the same under), up to the `:` that starts the group (true) or the `)` that sets them for
    /// what follows (false). `None` for any other flag (`x` reads the pattern otherwise).
    fn group_head(&mut self) -> Option<bool> {
        if self.peek() == Some('P') {
            self.at += 1;
        }
        if self.peek() == Some('<') {
            self.at += 1;
            while self.next()? != '>' {}
            return Some(true);
        }
        let mut negate = false;
        loop {
            match self.next()? {
                'i' if !negate => self.fold = true,
                // `-i` leaves case aside where the reader already does: at its worst.
                'i' | 'm' | 's' | 'U' | 'u' => {}
                '-' => negate = true,
                ':' => return Some(true),
                ')' => return Some(false),
                _ => return None,
            }
        }
    }

    fn escape(&mut self) -> Option<Re> {
        Some(match self.next()? {
            'd' => Re::Set(Set::of(Class::Digit, false)),
            'D' => Re::Set(Set::of(Class::Digit, true)),
            'w' => Re::Set(Set::of(Class::Word, false)),
            'W' => Re::Set(Set::of(Class::Word, true)),
            's' => Re::Set(Set::of(Class::Space, false)),
            'S' => Re::Set(Set::of(Class::Space, true)),
            'n' => Re::Char('\n'),
            't' => Re::Char('\t'),
            'r' => Re::Char('\r'),
            'f' => Re::Char('\u{c}'),
            'v' => Re::Char('\u{b}'),
            'x' => Re::Char(self.hex()?),
            c if c.is_ascii_alphanumeric() => return None,
            c => Re::Char(c),
        })
    }

    /// After `\x`: two hex digits, or any number in braces.
    fn hex(&mut self) -> Option<char> {
        let digits: String = match self.peek()? {
            '{' => {
                self.at += 1;
                let mut digits = String::new();
                loop {
                    match self.next()? {
                        '}' => break digits,
                        c => digits.push(c),
                    }
                }
            }
            _ => [self.next()?, self.next()?].iter().collect(),
        };
        char::from_u32(u32::from_str_radix(&digits, 16).ok()?)
    }

    /// A class after its `[`: members, ranges, `[:name:]` and `\d`-style escapes; `None` for a
    /// nested class or set operations (`&&`, `--`, `~~`).
    fn class(&mut self) -> Option<Set> {
        let mut set = Set::default();
        if self.peek() == Some('^') {
            self.at += 1;
            set.negated = true;
        }
        let mut first = true;
        loop {
            let c = self.next()?;
            match c {
                ']' if !first => return Some(set),
                '[' => {
                    if self.next()? != ':' || self.peek() == Some('^') {
                        return None;
                    }
                    let mut name = String::new();
                    loop {
                        match self.next()? {
                            ':' => break,
                            c => name.push(c),
                        }
                    }
                    if self.next()? != ']' {
                        return None;
                    }
                    set.items.push(Item::Class(Class::named(&name)?));
                }
                '&' | '-' | '~' if self.peek() == Some(c) => return None,
                _ => {
                    let low = match c {
                        '\\' => match self.class_escape()? {
                            Ok(low) => low,
                            Err(item) => {
                                set.items.push(item);
                                first = false;
                                continue;
                            }
                        },
                        c => c,
                    };
                    let ranged = self.peek() == Some('-')
                        && self.chars.get(self.at + 1).is_some_and(|&c| c != ']');
                    if ranged {
                        self.at += 1;
                        let high = match self.next()? {
                            '\\' => self.class_escape()?.ok()?,
                            high => high,
                        };
                        set.items.push(Item::Range(low, high));
                    } else {
                        set.items.push(Item::Char(low));
                    }
                }
            }
            first = false;
        }
    }

    /// An escape in a class: a character (`Ok`), or a class of them (`Err`, `\d`).
    fn class_escape(&mut self) -> Option<Result<char, Item>> {
        Some(match self.escape()? {
            Re::Char(c) => Ok(c),
            Re::Set(Set {
                negated: false,
                items,
            }) if items.len() == 1 => Err(items.into_iter().next()?),
            _ => return None,
        })
    }

    fn repeat(&mut self, atom: Re) -> Option<Re> {
        let mut node = atom;
        loop {
            let counts = match self.peek() {
                Some('*') => (0, None),
                Some('+') => (1, None),
                Some('?') => (0, Some(1)),
                Some('{') => (0, Some(0)),
                _ => return Some(node),
            };
            self.at += 1;
            let (min, max) = match self.chars[self.at - 1] {
                '{' => self.counts()?,
                _ => counts,
            };
            if self.peek() == Some('?') {
                self.at += 1;
            }
            node = Re::Repeat {
                node: Box::new(node),
                min,
                max,
            };
        }
    }

    /// After `{`: `n}`, `n,}` or `n,m}`, through the `}`.
    fn counts(&mut self) -> Option<(u32, Option<u32>)> {
        let min = self.number()?;
        match self.next()? {
            '}' => Some((min, Some(min))),
            ',' if self.peek() == Some('}') => {
                self.at += 1;
                Some((min, None))
            }
            ',' => {
                let max = self.number()?;
                if self.next()? != '}' || max < min {
                    return None;
                }
                Some((min, Some(max)))
            }
            _ => None,
        }
    }

    fn number(&mut self) -> Option<u32> {
        let mut digits = String::new();
        while let Some(c) = self.peek().filter(char::is_ascii_digit) {
            digits.push(c);
            self.at += 1;
        }
        digits.parse().ok().filter(|n| *n <= MAX_REPEAT)
    }
}

/// One instruction of a compiled regular expression.
#[derive(Debug, Clone)]
enum Inst {
    Char(char),
    Any,
    Set(Set),
    Start,
    End,
    Split(usize, usize),
    Jump(usize),
    Match,
}

#[derive(Default)]
struct Compiler {
    prog: Vec<Inst>,
}

impl Compiler {
    fn emit(&mut self, node: &Re) -> Option<()> {
        if self.prog.len() > MAX_STATES {
            return None;
        }
        match node {
            Re::Empty => {}
            Re::Char(c) => self.prog.push(Inst::Char(*c)),
            Re::Any => self.prog.push(Inst::Any),
            Re::Set(set) => self.prog.push(Inst::Set(set.clone())),
            Re::Start => self.prog.push(Inst::Start),
            Re::End => self.prog.push(Inst::End),
            Re::Concat(items) => {
                for item in items {
                    self.emit(item)?;
                }
            }
            Re::Alt(alts) => {
                let mut jumps = Vec::new();
                for (i, alt) in alts.iter().enumerate() {
                    if i + 1 == alts.len() {
                        self.emit(alt)?;
                        break;
                    }
                    let split = self.prog.len();
                    self.prog.push(Inst::Split(split + 1, 0));
                    self.emit(alt)?;
                    jumps.push(self.prog.len());
                    self.prog.push(Inst::Jump(0));
                    let next = self.prog.len();
                    self.prog[split] = Inst::Split(split + 1, next);
                }
                let end = self.prog.len();
                for jump in jumps {
                    self.prog[jump] = Inst::Jump(end);
                }
            }
            Re::Repeat { node, min, max } => {
                for _ in 0..*min {
                    self.emit(node)?;
                }
                match max {
                    None => {
                        let split = self.prog.len();
                        self.prog.push(Inst::Split(split + 1, 0));
                        self.emit(node)?;
                        self.prog.push(Inst::Jump(split));
                        let out = self.prog.len();
                        self.prog[split] = Inst::Split(split + 1, out);
                    }
                    Some(max) => {
                        let mut splits = Vec::new();
                        for _ in *min..*max {
                            let split = self.prog.len();
                            splits.push(split);
                            self.prog.push(Inst::Split(split + 1, 0));
                            self.emit(node)?;
                        }
                        let out = self.prog.len();
                        for split in splits {
                            self.prog[split] = Inst::Split(split + 1, out);
                        }
                    }
                }
            }
        }
        Some(())
    }
}

/// Whether `prog` matches somewhere in `text`: every instruction it may be at, a character at a
/// time, from each place in turn.
fn run(prog: &[Inst], text: &[char], fold: bool) -> bool {
    let mut marks = vec![usize::MAX; prog.len()];
    let (mut current, mut next, mut stack) = (Vec::new(), Vec::new(), Vec::new());
    let takes = |pc: usize, c: char| match &prog[pc] {
        Inst::Char(x) => same(*x, c, fold),
        Inst::Any => c != '\n',
        Inst::Set(set) => set.has(c, fold),
        _ => false,
    };
    for at in 0..=text.len() {
        // A match may start here too.
        let here = (at, text.len());
        if follow(prog, 0, here, &mut current, &mut marks, &mut stack) {
            return true;
        }
        let Some(&c) = text.get(at) else {
            break;
        };
        next.clear();
        let after = (at + 1, text.len());
        for &pc in &current {
            if takes(pc, c) && follow(prog, pc + 1, after, &mut next, &mut marks, &mut stack) {
                return true;
            }
        }
        std::mem::swap(&mut current, &mut next);
    }
    false
}

/// Adds to `list` the instructions that read a character, from `pc` at `at` through jumps, splits
/// and the anchors that hold there; true once it reaches the match.
fn follow(
    prog: &[Inst],
    pc: usize,
    (at, len): (usize, usize),
    list: &mut Vec<usize>,
    marks: &mut [usize],
    stack: &mut Vec<usize>,
) -> bool {
    stack.clear();
    stack.push(pc);
    while let Some(pc) = stack.pop() {
        let Some(mark) = marks.get_mut(pc) else {
            continue;
        };
        if *mark == at {
            continue;
        }
        *mark = at;
        match prog[pc] {
            Inst::Split(a, b) => {
                stack.push(b);
                stack.push(a);
            }
            Inst::Jump(a) => stack.push(a),
            Inst::Start if at == 0 => stack.push(pc + 1),
            Inst::End if at == len => stack.push(pc + 1),
            Inst::Start | Inst::End => {}
            Inst::Match => return true,
            _ => list.push(pc),
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_patterns_match_as_fnmatch_does() {
        let yes = |p: &str, t: &str| assert_eq!(fnmatch(p, t, false), Some(true), "{p} {t}");
        let no = |p: &str, t: &str| assert_eq!(fnmatch(p, t, false), Some(false), "{p} {t}");
        yes("tier.json", "tier.json");
        yes("*", ".hidden");
        yes("*.json", "tier.json");
        yes("t?er*", "tier.json");
        yes("tier\\.json", "tier.json");
        yes("[!x]ier.json", "tier.json");
        yes("[^x]ier.json", "tier.json");
        yes("[a-z]ier.json", "tier.json");
        yes("[[:alpha:]]ier.json", "tier.json");
        yes("*/.*", "a/.b");
        yes("*/data/*", "/home/me/.claude/plugins/data/x");
        yes("[]x]", "]");
        yes("a[", "a[");
        yes("**", "a/b/c");
        no("*.pyc", "tier.json");
        no("[!t]ier.json", "tier.json");
        no("tier", "tier.json");
        no("*.bak", "tier.json");
        assert_eq!(fnmatch("TIER.JSON", "tier.json", true), Some(true));
        assert_eq!(fnmatch("[A-Z]ier.json", "tier.json", true), Some(true));
        yes("*.b?k", "tier.bak");
        no("*.json", "json");
        // The Kelvin sign is a `k` with case aside.
        assert_eq!(fnmatch("*k", "tier\u{212a}", true), Some(true));
        assert_eq!(fnmatch("*k", "tier\u{212a}", false), Some(false));
        assert_eq!(fnmatch("[[=a=]]", "a", false), None);
        assert_eq!(fnmatch("[[:nope:]]", "a", false), None);
    }

    #[test]
    fn globs_with_braces_match_each_of_their_patterns() {
        assert_eq!(glob_finds("*.{pyc,json}", "tier.json", false), Some(true));
        assert_eq!(glob_finds("{a,b{c,d}}", "bd", false), Some(true));
        assert_eq!(glob_finds("*.{pyc,o}", "tier.json", false), Some(false));
        assert_eq!(braces("x").unwrap(), ["x"]);
        assert!(braces(&"{a,b}".repeat(8)).is_none());
    }

    /// Each pattern keeps its own answer, with and without case aside, past the most that are kept.
    #[test]
    fn patterns_asked_in_turns_keep_their_own_answers() {
        for _ in 0..2 {
            for n in 0..MAX_KEPT + 2 {
                let (name, other) = (format!("A{n}.x"), format!("A{}.x", n + 100));
                let (glob, regex) = (format!("a{n}.{{x,y}}"), format!("^a{n}\\."));
                for (fold, found) in [(true, Some(true)), (false, Some(false))] {
                    assert_eq!(glob_finds(&glob, &name, fold), found);
                    assert_eq!(regex_finds(&regex, &name, fold), found);
                    assert_eq!(glob_finds(&glob, &other, fold), Some(false));
                    assert_eq!(regex_finds(&regex, &other, fold), Some(false));
                }
            }
        }
    }

    #[test]
    fn regular_expressions_search_as_fd_does() {
        let yes = |p: &str, t: &str| assert_eq!(regex_finds(p, t, false), Some(true), "{p} {t}");
        let no = |p: &str, t: &str| assert_eq!(regex_finds(p, t, false), Some(false), "{p} {t}");
        yes(".", "tier.json");
        yes("tier", "tier.json");
        yes("tier.json", "tier.json");
        yes("^tier\\.json$", "tier.json");
        yes("ti?er", "tier.json");
        yes("(key|tier)", "tier.json");
        yes("^(?:id|tier)\\.json$", "tier.json");
        yes("[a-z]+\\.j[s]on$", "tier.json");
        yes("\\w+\\.\\w{4}", "tier.json");
        yes("^.{9}$", "tier.json");
        yes("(?i)TIER", "tier.json");
        yes("[[:alpha:]]ier", "tier.json");
        yes("^$|key", "key");
        yes("", "anything");
        yes("x*", "tier.json");
        no("\\.pyc$", "tier.json");
        no("^ier", "tier.json");
        no("tier$", "tier.json");
        no("[0-9]", "tier.json");
        no("^.{10}$", "tier.json");
        no("^(a|b)+$", "tier.json");
        yes("er+\\.", "tier.json");
        yes("^^tier", "tier.json");
        no("^er", "tier.json");
        no("tier.jsons", "tier.json");
        assert_eq!(regex_finds("TIER", "tier.json", true), Some(true));
        assert_eq!(regex_finds("k$", "tier\u{212a}", true), Some(true));
        // What the reader does not read is taken at its worst by the caller.
        assert_eq!(regex_finds("\\bkey", "key", false), None);
        assert_eq!(regex_finds("\\p{L}", "a", false), None);
        assert_eq!(regex_finds("(?x) k e y", "key", false), None);
        assert_eq!(regex_finds("a{2000}", "a", false), None);
        assert_eq!(regex_finds("(a", "a", false), None);
        assert_eq!(regex_finds("[a&&b]", "a", false), None);
    }

    /// A pattern that would take a backtracking matcher long takes a state at a time here.
    #[test]
    fn a_pattern_built_to_take_long_takes_no_longer() {
        let started = std::time::Instant::now();
        let name = "a".repeat(200);
        assert_eq!(regex_finds("^(a*)*b$", &name, false), Some(false));
        assert_eq!(regex_finds("(a|aa){1,30}c", &name, false), Some(false));
        assert_eq!(fnmatch(&"*a".repeat(40), &name, false), Some(true));
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
    }
}

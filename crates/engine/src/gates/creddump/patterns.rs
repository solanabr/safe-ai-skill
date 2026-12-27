//! The match patterns of awk, Perl, Ruby, Node and Python code ([`blank_patterns`]). A pattern is text the code looks
//! for and names no file (`$x =~ /\.ssh\/id_rsa/`), while a string may (`glob("~/.ssh/id_rsa")`,
//! `system("cat ~/.netrc")`), so the code is read once from its start, with its strings, quote operators,
//! comments and here-documents told apart from its patterns. What the reader cannot tell stays in the text, to
//! be judged as a path.

use std::ops::Range;

use super::AWKS;

/// Words after which a `/` opens a pattern, not a division.
const PATTERN_KEYWORDS: &[&str] = &[
    "if", "unless", "and", "or", "not", "split", "grep", "return", "while", "until", "when", "case",
];

/// Searches for the end of a string or an operator that may fail before no more are made: what is left is read
/// as it stands.
const MAX_MISSES: usize = 64;

/// How far back an awk string is followed to the call it is an argument of.
const MAX_CALL: usize = 256;

/// A language with match patterns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tongue {
    Awk,
    Perl,
    Ruby,
    Node,
    Python,
}

impl Tongue {
    fn of(program: &str) -> Option<Tongue> {
        match program {
            "perl" => Some(Tongue::Perl),
            "ruby" => Some(Tongue::Ruby),
            _ if ["python", "python2", "python3", "pypy", "pypy3"].contains(&program) => {
                Some(Tongue::Python)
            }
            "node" | "nodejs" | "bun" | "deno" | "tsx" | "ts-node" | "zx" => Some(Tongue::Node),
            _ if AWKS.contains(&program) => Some(Tongue::Awk),
            _ => None,
        }
    }
}

/// Whether the code of `program` has match patterns.
pub(super) fn has_patterns(program: &str) -> bool {
    Tongue::of(program).is_some()
}

/// Whether `program` runs JavaScript, and takes the word after `-p` for code to print.
pub(super) fn is_node(program: &str) -> bool {
    Tongue::of(program) == Some(Tongue::Node)
}

/// `code` of `program` with its match patterns blanked: the operand of a match (`~`, `=~`, `!~`), a `/…/`,
/// Perl's `m{…}`, `qr{…}` and the first part of its `s{…}{…}`, Ruby's `%r{…}`, and the string awk's `match`,
/// `split` or `sub`, Python's `re.search(…)` and the like, `RegExp(…)` and `Regexp.new(…)` take for one. With `shown`, where nothing takes what the code prints for a name or a
/// command, also the text a `s{…}{…}` puts in. A pattern that runs code (``/@{[`cat f`]}/``) stays. A line that
/// is all comment is blanked too.
pub(crate) fn blank_patterns(code: &str, program: &str, shown: bool) -> String {
    let Some(tongue) = Tongue::of(program) else {
        return code.to_string();
    };
    let mut reader = Reader {
        chars: code.chars().collect(),
        tongue,
        shown,
        misses: 0,
    };
    let mut out = reader.chars.clone();
    let mut documents: Vec<String> = Vec::new();
    // Where the comment that `at` is in ends: a quote in one opens no string.
    let mut comment = 0;
    let mut at = 0;
    while let Some(&c) = reader.chars.get(at) {
        let in_code = at >= comment;
        if in_code && c == '\n' && !documents.is_empty() {
            at = reader.past_documents(at + 1, &mut documents);
            continue;
        }
        if let Some(end) = reader.comment_end(at).filter(|_| in_code) {
            comment = end;
            if reader.starts_line(at) {
                out[at..end].fill(' ');
                at = end;
                continue;
            }
            // Past Node's `//`, which is no pattern.
            at += if tongue == Tongue::Node { 2 } else { 1 };
            continue;
        }
        if let Some(found) = reader.pattern_at(at) {
            for range in found.blank {
                out[range].fill(' ');
            }
            at = found.end;
            continue;
        }
        if let Some((name, end)) = reader.document_at(at).filter(|_| in_code) {
            documents.push(name);
            at = end;
            continue;
        }
        let literal = in_code.then(|| reader.literal_end(at)).flatten();
        at = literal.unwrap_or(at + 1);
    }
    out.into_iter().collect()
}

/// A pattern: what of it is blanked, and where the code goes on.
struct Pattern {
    blank: Vec<Range<usize>>,
    end: usize,
}

struct Reader {
    chars: Vec<char>,
    tongue: Tongue,
    shown: bool,
    misses: usize,
}

impl Reader {
    fn before(&self, at: usize) -> Option<char> {
        self.chars.get(at.checked_sub(1)?).copied()
    }

    fn is(&self, at: usize, c: char) -> bool {
        self.chars.get(at) == Some(&c)
    }

    fn past_blanks(&self, at: usize) -> usize {
        let rest = self.chars.iter().skip(at);
        at + rest.take_while(|c| matches!(c, ' ' | '\t')).count()
    }

    /// Whether only blanks stand before `at` on its line.
    fn starts_line(&self, at: usize) -> bool {
        let mut line = self.chars[..at].iter().rev().take_while(|c| **c != '\n');
        line.all(|c| c.is_whitespace())
    }

    /// Past the end of the line `at` is in, its line end left.
    fn line_end(&self, at: usize) -> usize {
        let rest = self.chars.iter().skip(at);
        at + rest.take_while(|c| **c != '\n').count()
    }

    /// Past the delimiter that closes the one at `open`: its bracket, those inside it paired, or the same
    /// character, one a backslash escapes passed over. None past the end of the `line`, where it must be on it.
    fn closed(&mut self, open: usize, line: bool) -> Option<usize> {
        if self.misses >= MAX_MISSES {
            return None;
        }
        let first = *self.chars.get(open)?;
        let last = match first {
            '(' => ')',
            '[' => ']',
            '{' => '}',
            '<' => '>',
            other => other,
        };
        let mut depth = 0usize;
        let mut at = open + 1;
        while let Some(&c) = self.chars.get(at) {
            match c {
                '\\' => at += 1,
                '\n' if line => break,
                c if c == last && depth == 0 => return Some(at + 1),
                c if c == last => depth -= 1,
                c if c == first => depth += 1,
                _ => {}
            }
            at += 1;
        }
        self.misses += 1;
        None
    }

    /// Where the comment that starts at `at` ends.
    fn comment_end(&self, at: usize) -> Option<usize> {
        let edge = || match self.before(at) {
            // Not Perl's `$#list`, nor the delimiter of its `s#…#…#`.
            Some(c) => c.is_whitespace() || matches!(c, ';' | '{' | '}' | ')' | ','),
            None => true,
        };
        match self.tongue {
            Tongue::Node if self.is(at, '/') && self.is(at + 1, '/') => Some(self.line_end(at)),
            Tongue::Node if self.is(at, '/') && self.is(at + 1, '*') => {
                let rest = self.chars.get(at + 2..)?;
                let len = rest.windows(2).position(|pair| pair == ['*', '/'])?;
                Some(at + len + 4)
            }
            Tongue::Node => None,
            Tongue::Awk => self.is(at, '#').then(|| self.line_end(at)),
            _ => (self.is(at, '#') && edge()).then(|| self.line_end(at)),
        }
    }

    /// The name of the here-document of Perl or Ruby that `<<` at `at` starts, and where the code goes on.
    fn document_at(&mut self, at: usize) -> Option<(String, usize)> {
        let perl_or_ruby = matches!(self.tongue, Tongue::Perl | Tongue::Ruby);
        if !perl_or_ruby || !(self.is(at, '<') && self.is(at + 1, '<')) {
            return None;
        }
        let marked = self.is(at + 2, '~') || self.is(at + 2, '-');
        let start = at + 2 + usize::from(marked);
        let (range, end) = match self.chars.get(start)? {
            '"' | '\'' | '`' => {
                let end = self.closed(start, true)?;
                (start + 1..end - 1, end)
            }
            c if c.is_ascii_alphabetic() || *c == '_' => {
                let rest = self.chars.iter().skip(start);
                let end = start + rest.take_while(|c| is_name(**c)).count();
                (start..end, end)
            }
            _ => return None,
        };
        Some((self.chars[range].iter().collect(), end))
    }

    /// Past the here-documents named `names` whose text starts at `at`; one that does not end is none.
    fn past_documents(&mut self, at: usize, names: &mut Vec<String>) -> usize {
        let mut from = at;
        for name in names.drain(..) {
            if self.misses >= MAX_MISSES {
                break;
            }
            let mut line = from;
            loop {
                let end = self.line_end(line);
                let text: String = self.chars[line..end].iter().collect();
                if text.trim() == name {
                    from = end;
                    break;
                }
                if end >= self.chars.len() {
                    self.misses += 1;
                    break;
                }
                line = end + 1;
            }
        }
        from
    }

    /// Past the string or the word list at `at`: a quoted one, Perl's `q(…)`, `qq(…)`, `qw(…)`, `qx(…)`, Ruby's
    /// `%(…)`, `%q(…)`, `%w(…)`, `%x(…)`.
    fn literal_end(&mut self, at: usize) -> Option<usize> {
        let c = *self.chars.get(at)?;
        match (self.tongue, c) {
            // Python's `"""…"""`.
            (Tongue::Python, '"' | '\'') if self.is(at + 1, c) && self.is(at + 2, c) => {
                let rest = self.chars.get(at + 3..)?;
                let len = rest.windows(3).position(|three| three == [c, c, c])?;
                Some(at + len + 6)
            }
            (Tongue::Awk, '"') | (Tongue::Node | Tongue::Python, '"' | '\'') => {
                self.closed(at, true)
            }
            (Tongue::Node, '`') => self.closed(at, false),
            // `$"`, `` $` `` and `$'` are variables.
            (_, '"' | '\'' | '`') if self.before(at) == Some('$') => None,
            (Tongue::Perl | Tongue::Ruby, '"' | '\'' | '`') => self.closed(at, false),
            (Tongue::Perl, 'q') if self.at_operator(at) => {
                let letters =
                    1 + usize::from(matches!(self.chars.get(at + 1), Some('q' | 'w' | 'x')));
                let open = self.past_blanks(at + letters);
                let next = *self.chars.get(open)?;
                let starts = brackets(next) || (open == at + letters && delimits(next));
                starts.then(|| self.closed(open, false)).flatten()
            }
            (Tongue::Ruby, '%') => {
                let kind = matches!(
                    self.chars.get(at + 1),
                    Some('q' | 'Q' | 'w' | 'W' | 'i' | 'I' | 'x')
                );
                let open = at + 1 + usize::from(kind);
                let next = *self.chars.get(open)?;
                let starts = brackets(next) || (kind && delimits(next));
                starts.then(|| self.closed(open, false)).flatten()
            }
            _ => None,
        }
    }

    /// Whether the letter at `at` can start a quote or match operator of Perl: no name or path goes on in it, and
    /// it is no variable (`$s`), method (`->s`), file test (`-s`) or call (`&s(…)`, `main::s(…)`).
    fn at_operator(&self, at: usize) -> bool {
        self.before(at).is_none_or(|c| match c {
            '&' => self.before(at - 1) == Some('&'),
            ':' => self.before(at - 1) != Some(':'),
            '(' | '{' | '[' | '}' | ';' | ',' | '=' | '~' | '!' | '|' | '?' | '.' | '<' => true,
            c => c.is_whitespace(),
        })
    }

    /// The pattern at `at`.
    fn pattern_at(&mut self, at: usize) -> Option<Pattern> {
        let c = *self.chars.get(at)?;
        let perl = self.tongue == Tongue::Perl;
        let end = match c {
            '~' if self.matches_at(at) => {
                let open = self.past_blanks(at + 1);
                let operand = matches!(self.chars.get(open)?, '"' | '\'' | '/');
                let end = operand.then(|| self.closed(open, true)).flatten()?;
                return Some(self.pattern(open..end));
            }
            '/' if self.opens(at) => self.closed(at, true)?,
            '"' if self.tongue == Tongue::Awk && self.taken_for_pattern(at) => {
                self.closed(at, true)?
            }
            '"' | '\'' if self.given_to_match(at) => self.closed(at, true)?,
            '%' if self.tongue == Tongue::Ruby && self.is(at + 1, 'r') => {
                let open = delimits(*self.chars.get(at + 2)?);
                open.then(|| self.closed(at + 2, false)).flatten()?
            }
            'q' if perl && self.is(at + 1, 'r') && self.at_operator(at) => {
                let open = delimits(*self.chars.get(at + 2)?);
                open.then(|| self.closed(at + 2, false)).flatten()?
            }
            'm' if perl && self.at_operator(at) => {
                let open = delimits(*self.chars.get(at + 1)?);
                open.then(|| self.closed(at + 1, false)).flatten()?
            }
            's' if perl && self.at_operator(at) => return self.substitution(at),
            _ => return None,
        };
        Some(self.pattern(at..end))
    }

    /// The pattern `range`, blanked where it runs no code.
    fn pattern(&self, range: Range<usize>) -> Pattern {
        let end = range.end;
        let blank = match self.runs_code(range.clone()) {
            true => Vec::new(),
            false => vec![range],
        };
        Pattern { blank, end }
    }

    /// Perl's `s/…/…/` at `at`: its pattern, and the text it puts in where that is only shown, calls nothing and
    /// is no code (`s/…/…/e`).
    fn substitution(&mut self, at: usize) -> Option<Pattern> {
        let open = at + 1;
        let first = *self.chars.get(open)?;
        if !delimits(first) {
            return None;
        }
        let middle = self.closed(open, false)?;
        let second = match brackets(first) {
            true => {
                let rest = self.chars.iter().skip(middle);
                let second = middle + rest.take_while(|c| c.is_whitespace()).count();
                delimits(*self.chars.get(second)?).then_some(second)?
            }
            false => middle - 1,
        };
        let end = self.closed(second, false)?;
        let flags = self.chars.iter().skip(end);
        let mut flags = flags.take_while(|c| c.is_ascii_alphabetic());
        let mut found = self.pattern(at..middle);
        found.end = end;
        let put_in = second + 1..end - 1;
        let calls = self.chars[put_in.clone()].contains(&'(') || self.runs_code(put_in.clone());
        if self.shown && !calls && !flags.any(|c| *c == 'e') {
            found.blank.push(put_in);
        }
        Some(found)
    }

    /// Whether the pattern `range` runs code when it is made: Perl's `@{[…]}`, `${\…}` and `(?{…})`, Ruby's
    /// `#{…}` with more in it than a name, and a command between backticks.
    fn runs_code(&self, range: Range<usize>) -> bool {
        let text: String = self.chars[range].iter().collect();
        match self.tongue {
            Tongue::Awk | Tongue::Node | Tongue::Python => false,
            Tongue::Perl => ["`", "@{", "${\\", "?{"]
                .iter()
                .any(|mark| text.contains(mark)),
            Tongue::Ruby => {
                let named = |rest: &str| {
                    let inside = rest.split('}').next().unwrap_or_default();
                    inside.chars().all(|c| is_name(c) || matches!(c, '.' | '@'))
                };
                text.contains('`') || !text.split("#{").skip(1).all(named)
            }
        }
    }

    /// Whether the `~` at `at` is a match: awk's `~` and `!~`, Perl's and Ruby's `=~` and `!~`, Perl's `~~`. Any
    /// other is a home (`<~/.netrc>`).
    fn matches_at(&self, at: usize) -> bool {
        match self.tongue {
            Tongue::Awk => true,
            Tongue::Perl | Tongue::Ruby => matches!(self.before(at), Some('=' | '!' | '~')),
            Tongue::Node | Tongue::Python => false,
        }
    }

    /// Whether the string at `at` is the first argument of a call that matches with it: Python's `re.search(…)`,
    /// `re.compile(…)` and the like, with an `r` before the string and no `f`, which fills it with code;
    /// `RegExp(…)` in Node, `Regexp.new(…)` in Ruby.
    fn given_to_match(&self, at: usize) -> bool {
        let raw = self.tongue == Tongue::Python && matches!(self.before(at), Some('r' | 'R'));
        let blanks = self.chars[..at - usize::from(raw)].iter().rev();
        let end = at - usize::from(raw) - blanks.take_while(|c| c.is_whitespace()).count();
        if self.before(end) != Some('(') {
            return false;
        }
        let letters = self.chars[..end - 1].iter().rev();
        let len = letters.take_while(|c| is_name(**c) || **c == '.').count();
        let call: String = self.chars[end - 1 - len..end - 1].iter().collect();
        match self.tongue {
            Tongue::Python => call.strip_prefix("re.").is_some_and(|name| {
                matches!(
                    name,
                    "compile"
                        | "findall"
                        | "finditer"
                        | "fullmatch"
                        | "match"
                        | "search"
                        | "split"
                        | "sub"
                        | "subn"
                )
            }),
            Tongue::Node => call == "RegExp",
            Tongue::Ruby => call == "Regexp.new",
            Tongue::Awk | Tongue::Perl => false,
        }
    }

    /// Whether the `/` at `at` opens a pattern: it starts the code or follows, past blanks, an operator that takes
    /// an operand or a [`PATTERN_KEYWORDS`] word. After a value (`1/2`, `$x /`, `"a" /`) it divides.
    fn opens(&self, at: usize) -> bool {
        if self.tongue == Tongue::Python {
            return false;
        }
        let blanks = self.chars[..at].iter().rev();
        let end = at - blanks.take_while(|c| matches!(c, ' ' | '\t')).count();
        let Some(before) = self.before(end) else {
            return true;
        };
        let operator = match before {
            '(' | ',' | '!' | '&' | '|' | '{' | ';' | '=' | '\n' => true,
            '[' => self.tongue != Tongue::Awk,
            // In awk a `}` ends a block.
            '}' => self.tongue == Tongue::Awk,
            ':' | '?' | '>' => self.tongue == Tongue::Node,
            _ => false,
        };
        operator || {
            let letters = self.chars[..end].iter().rev();
            let len = letters.take_while(|c| c.is_ascii_alphabetic()).count();
            let word: String = self.chars[end - len..end].iter().collect();
            PATTERN_KEYWORDS.contains(&word.as_str())
        }
    }

    /// Whether the awk string at `at` is an argument that is a pattern: the first of `sub`, `gsub` and `gensub`,
    /// the second of `match`, the third of `split` and `patsplit`.
    fn taken_for_pattern(&self, at: usize) -> bool {
        let (mut depth, mut commas, mut quoted) = (0usize, 0usize, false);
        for k in (at.saturating_sub(MAX_CALL)..at).rev() {
            match self.chars[k] {
                '"' if self.before(k) != Some('\\') => quoted = !quoted,
                _ if quoted => {}
                ')' | ']' => depth += 1,
                '(' if depth == 0 => {
                    let letters = self.chars[..k].iter().rev();
                    let len = letters.take_while(|c| is_name(**c)).count();
                    let name: String = self.chars[k - len..k].iter().collect();
                    return matches!(
                        (name.as_str(), commas),
                        ("sub" | "gsub" | "gensub", 0) | ("match", 1) | ("split" | "patsplit", 2)
                    );
                }
                '(' | '[' if depth > 0 => depth -= 1,
                ',' if depth == 0 => commas += 1,
                '[' | '{' | '}' | ';' | '\n' => return false,
                _ => {}
            }
        }
        false
    }
}

fn is_name(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

fn brackets(c: char) -> bool {
    matches!(c, '(' | '[' | '{' | '<')
}

/// Whether a quote or match operator's text can stand between `c` and its pair.
fn delimits(c: char) -> bool {
    brackets(c) || matches!(c, '/' | '|' | '!' | '#' | '@' | '%')
}

#[cfg(test)]
mod tests {
    use super::blank_patterns;

    /// `code` of `program` keeps `path`.
    fn keeps(program: &str, code: &str, path: &str) {
        let got = blank_patterns(code, program, true);
        assert!(got.contains(path), "{program}: {code}\n -> {got}");
    }

    /// Nothing of `path` is left in `code` of `program`.
    fn blanks(program: &str, code: &str, path: &str) {
        let got = blank_patterns(code, program, true);
        assert!(!got.contains(path), "{program}: {code}\n -> {got}");
        assert_eq!(got.chars().count(), code.chars().count());
    }

    #[test]
    fn a_string_is_no_pattern() {
        for (program, code) in [
            ("perl", r#"open(F, glob("~/a/key"))"#),
            ("perl", "open(F, <~/a/key>)"),
            ("perl", "open(F, glob(q(~/a/key)))"),
            ("perl", r#"$_ =~ /x/; open(F, glob("~/a/key"))"#),
            ("perl", "# don't sort\nopen(F, glob('~/a/key'))"),
            ("perl", r#"s/"//g; open(F, glob("~/a/key"))"#),
            ("perl", r#"local $" = ","; open(F, glob("~/a/key"))"#),
            ("perl", "system(<<X);\nF=~/a/key; cat $F\nX\n"),
            ("perl", "s{K}{`cat ~/a/key`}e"),
            ("perl", "&m('~/a/key'); main::m('~/a/key')"),
            ("awk", r#"BEGIN{system("cat ~/a/key")}"#),
            ("awk", r#"/"/{system("cat ~/a/key")}"#),
            ("awk", "# 5\" more\nBEGIN{system(\"cat ~/a/key\")}"),
            ("awk", r#"match("cat ~/a/key", /x/)"#),
            ("ruby", r#"system("F=~/a/key; cat $F") if x =~ /y/"#),
            ("ruby", "%w(~/a/key).each { |f| puts f }"),
            ("node", "// it's\nrun('F=~/a/key; cat $F')"),
            ("node", "x\n/* open\nf('~/a/key')"),
        ] {
            keeps(program, code, "~/a/key");
        }
        for (program, code) in [
            ("perl", "open(F, q(/h/a/key))"),
            ("perl", "@ARGV = qw(/h/a/key /h/b)"),
            ("perl", "open(F, q|/h/a/key|)"),
            ("perl", r#"system("F=/h/a/key; cat $F")"#),
            ("awk", r#"BEGIN{system("F=/h/a/key; cat $F")}"#),
            ("ruby", "File.read(%q(/h/a/key))"),
            ("ruby", r#"x =~ /#{File.read("/h/a/key")}/"#),
            ("node", "f(`(/h/a/key)`)"),
            ("python3", r#"re.sub("x", "y", open("/h/a/key").read())"#),
            ("python3", r#"re.search(f"{open('/h/a/key').read()}", x)"#),
            ("python3", "s = \"\"\"it's\"\"\"; open('/h/a/key')"),
            ("python3", "store.search('/h/a/key')"),
        ] {
            keeps(program, code, "/h/a/key");
        }
    }

    #[test]
    fn a_pattern_is_blanked() {
        for (program, code) in [
            ("perl", r"print if $x =~ /a\/key/"),
            ("perl", r"print if $x=~/a\/key/"),
            ("perl", r"print if $x !~/a\/key/"),
            ("perl", r#"print if $x =~ "a\/key""#),
            ("perl", r"print if m{a\/key}"),
            ("perl", r"print if m#a\/key#"),
            ("perl", r"$re = qr{a\/key}"),
            ("perl", r"s/a\/key/x/"),
            ("perl", r"s{x}{a\/key}g"),
            ("awk", r"$1 ~ /a\/key/"),
            ("awk", r"$1 ~/a\/key/"),
            ("awk", r"{n++} /a\/key/{print n}"),
            ("awk", r#"match($0, "a\/key")"#),
            ("awk", r#"{gsub("a\/key", "x"); print}"#),
            ("awk", r#"{split($0, a, "a\/key")}"#),
            ("ruby", r"print if $_ =~ /a\/key/"),
            ("ruby", r"puts $_[/a\/key/]"),
            ("ruby", r"print if $_ =~ %r{a\/key}"),
            ("ruby", r"print if $_ =~ /#{name}a\/key/"),
            ("node", r"f(/a\/key/.test(x))"),
            ("node", r"const re = x ? /a\/key/ : null"),
            ("node", r#"new RegExp("a\/key").test(x)"#),
            ("ruby", r#"Regexp.new("a\/key").match(x)"#),
            ("python3", r#"re.search("a\/key", x)"#),
            ("python3", r"re.compile(r'a\/key')"),
        ] {
            blanks(program, code, r"a\/key");
        }
    }

    #[test]
    fn a_line_that_is_all_comment_is_blanked() {
        for (program, code) in [
            ("perl", "# reads ~/a/key\nprint 1"),
            ("ruby", "x = 1\n  # ~/a/key\nputs x"),
            ("awk", "# ~/a/key\n{print $1}"),
            ("node", "// ~/a/key\nf()"),
            ("node", "/* it's\n ~/a/key */\nf()"),
        ] {
            blanks(program, code, "a/key");
        }
        keeps("perl", "s/ #//; open(F, glob('~/a/key'))", "~/a/key");
        keeps(
            "node",
            "const u = 'https://h/x'; read('/h/a/key')",
            "/h/a/key",
        );
    }

    /// The text a substitution puts in is a name for what takes the code's output.
    #[test]
    fn what_a_substitution_puts_in_counts_where_it_is_used() {
        let code = "s#X#/h/a/key#";
        assert!(blank_patterns(code, "perl", false).contains("/h/a/key"));
        assert!(!blank_patterns(code, "perl", true).contains("key"));
    }

    #[test]
    fn a_division_and_other_code_stay() {
        for (program, code) in [
            ("awk", r#"{print $1/2 "/" $2/3}"#),
            ("perl", "print 10/2, \"\\n\"; print 6/3"),
            (
                "perl",
                "print -s $f, $h{s}, $h{m}; my %o = (s => 1, q => 2)",
            ),
            ("ruby", "puts 10 / 2; puts 6/3/1"),
            ("node", "a = b / c / d; // x / y"),
            ("python3", "x = '=~ /a/'"),
        ] {
            assert_eq!(blank_patterns(code, program, true), code, "{program}");
        }
    }

    /// Code with thousands of openers that never close is read in one go.
    #[test]
    fn unclosed_openers_are_cheap() {
        for part in ["s{", "q(", "\\'", "<<X\n", "(/"] {
            let code = part.repeat(50_000);
            let started = std::time::Instant::now();
            blank_patterns(&code, "perl", true);
            assert!(started.elapsed().as_secs() < 5, "{part}");
        }
    }
}

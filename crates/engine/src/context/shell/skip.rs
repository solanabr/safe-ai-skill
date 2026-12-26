//! Finds where a parenthesised, braced or quoted construct ends, without reading what it holds.
//!
//! The lexer reads nested code from its own text, so it needs the closing character first. A
//! shell finds it by parsing. This walks the text as the shells do: comments, here-document
//! bodies, quotes, expansions, arithmetic and `case` patterns may all hold parentheses and
//! quotes that do not balance.

use super::{cmd_word_boundary, is_metachar};

/// Deepest nesting of quotes and expansions followed. Deeper text counts as unbalanced.
const MAX_NESTING: usize = 64;

/// Walks `chars`. Each method takes an index and returns another one, or `None` when the text
/// ends before the construct does, nests deeper than [`MAX_NESTING`] or runs out of `fuel`.
pub(super) struct Skip<'c> {
    pub(super) chars: &'c [char],
    /// How many more characters it may look at. Text that is not arithmetic after all is walked
    /// twice, and unbalanced text to its end, so nested ones would take quadratic time.
    pub(super) fuel: usize,
}

/// What the shell expands of the words of a command as they are written ([`expanded`]).
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Expanded {
    /// The text that variables are filled into, without the substitutions.
    pub(crate) text: String,
    /// The scripts of the substitutions, each with what is nested in it.
    pub(crate) scripts: Vec<String>,
}

/// Where the shell code ends that starts at `start`, after a `(`: its `)`. `None` when it does not balance.
pub(crate) fn code_end(chars: &[char], start: usize) -> Option<usize> {
    let length = chars.len().saturating_sub(start);
    let mut skip = Skip {
        chars,
        fuel: length.saturating_mul(8).saturating_add(64),
    };
    skip.code(start, 0)
}

/// What the shell expands of `text`, the words of commands as they are written, with their
/// here-documents: nothing in single quotes, after a backslash, or in a here-document whose delimiter is
/// quoted. A substitution that does not balance counts to the end of the text.
pub(crate) fn expanded(text: &str) -> Expanded {
    let chars: Vec<char> = text.chars().collect();
    let mut skip = Skip {
        chars: &chars,
        fuel: chars.len().saturating_mul(8).saturating_add(64),
    };
    let mut found = Expanded::default();
    skip.expand(0, chars.len(), false, &mut found);
    found
}

/// What [`Skip::code`] is inside of.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Open {
    /// `(`, closed by `)`.
    Paren,
    /// `case`, before its subject.
    Subject,
    /// `case WORD`, before `in`.
    In,
    /// Before a `case` pattern or `esac`. A `)` ends the pattern.
    Pattern,
    /// In the commands of a `case` arm.
    Arm,
}

/// A here-document whose body starts at the next line.
struct Body {
    delimiter: Vec<char>,
    strip_tabs: bool,
}

impl Skip<'_> {
    /// [`expanded`] from `i` to `end`. In the `body` of a here-document quotes are text.
    fn expand(&mut self, mut i: usize, end: usize, body: bool, found: &mut Expanded) {
        let mut quote: Option<char> = None;
        // The here-documents that start at the next line, and whether they are filled in.
        let mut documents: Vec<(Body, bool)> = Vec::new();
        while let Some(c) = self.peek(i).filter(|_| i < end) {
            let next = self.peek(i + 1);
            let shell = quote.is_none() && !body;
            let mut inner = None;
            match c {
                '\'' if quote == Some('\'') => quote = None,
                _ if quote == Some('\'') => {}
                // `$'…'` (marked `$`): a backslash escapes, and nothing in it expands.
                '\'' if quote == Some('$') => quote = None,
                '\\' if quote == Some('$') => i += 1,
                _ if quote == Some('$') => {}
                '\'' if shell
                    && i.checked_sub(1).and_then(|b| self.peek(b)) == Some('$')
                    && i.checked_sub(2).and_then(|b| self.peek(b)) != Some('\\') =>
                {
                    quote = Some('$');
                }
                '\\' => i += 1,
                '`' => inner = Some((i + 1, self.until('`', true, i + 1))),
                '$' if next == Some('(') => inner = Some((i + 2, self.code(i + 2, 0))),
                '<' | '>' if shell && next == Some('(') => {
                    inner = Some((i + 2, self.code(i + 2, 0)));
                }
                '"' if quote == Some('"') => quote = None,
                '\'' | '"' if shell => quote = Some(c),
                '<' if shell && next == Some('<') => {
                    let mut word = self.chars.iter().skip(i + 2);
                    let first = word.find(|c| !matches!(c, '-' | ' ' | '\t'));
                    let filled = !matches!(first, Some('\'' | '"' | '\\'));
                    let mut bodies = Vec::new();
                    let after = self.redirection(i, &mut bodies, 0);
                    if !bodies.is_empty() {
                        documents.extend(bodies.into_iter().map(|body| (body, filled)));
                        i = after.unwrap_or(end);
                        continue;
                    }
                    // `<<< "$X"`
                    i += 2;
                }
                '\n' if shell && !documents.is_empty() => {
                    found.text.push(c);
                    i += 1;
                    for (document, filled) in documents.drain(..) {
                        let after = self.body_end(i, &document).min(end);
                        if filled {
                            self.expand(i, after, true, found);
                        }
                        i = after;
                    }
                    continue;
                }
                _ => found.text.push(c),
            }
            if let Some((start, close)) = inner {
                let close = close.unwrap_or(end).min(end);
                let script = self.chars.get(start..close).unwrap_or_default();
                found.scripts.push(script.iter().collect());
                i = close;
            }
            i += 1;
        }
    }

    /// The character at `i`, paid for.
    fn at(&mut self, i: usize) -> Option<char> {
        self.fuel = self.fuel.checked_sub(1)?;
        self.peek(i)
    }

    fn peek(&self, i: usize) -> Option<char> {
        self.chars.get(i).copied()
    }

    /// The start of the line after the one `i` is on, as the shell reads lines: a newline in quotes
    /// or in a substitution goes on with this one. `None` when there is none.
    pub(super) fn next_line(&mut self, mut i: usize) -> Option<usize> {
        loop {
            match self.at(i)? {
                '\n' => return Some(i + 1),
                '\\' => i += 2,
                '#' if cmd_word_boundary(self.chars, i) => i = self.line_end(i),
                '(' => i = self.code(i + 1, 0)? + 1,
                c if is_metachar(c) => i += 1,
                _ => i = self.word(i, 0)?.max(i + 1),
            }
        }
    }

    /// After the `(` of shell code (a subshell or a substitution): its `)`.
    pub(super) fn code(&mut self, start: usize, nesting: usize) -> Option<usize> {
        if nesting > MAX_NESTING {
            return None;
        }
        let mut open = vec![Open::Paren];
        let mut bodies: Vec<Body> = Vec::new();
        // A command may start here: the only place `case` and `esac` are reserved words.
        let mut command = true;
        // The word before was `function`: its body follows the next one.
        let mut names_function = false;
        let mut i = start;
        loop {
            let c = self.at(i)?;
            match c {
                ' ' | '\t' | '\r' => i += 1,
                '\\' if self.peek(i + 1) == Some('\n') => i += 2,
                '#' if cmd_word_boundary(self.chars, i) => i = self.line_end(i),
                '\n' => {
                    i += 1;
                    for body in bodies.drain(..) {
                        i = self.body_end(i, &body);
                    }
                    command = true;
                }
                ';' | '&' | '|' => {
                    // `;;`, `;&`, `;|` and `;;&` end a `case` arm.
                    if c == ';' && matches!(self.peek(i + 1), Some(';' | '&' | '|')) {
                        i += 1;
                        if let Some(arm @ Open::Arm) = open.last_mut() {
                            *arm = Open::Pattern;
                        }
                    }
                    i += 1;
                    command = true;
                }
                '<' | '>' => {
                    i = self.redirection(i, &mut bodies, nesting)?;
                    command = false;
                }
                '(' => {
                    if let Some(end) = self.arithmetic(i, nesting) {
                        i = end;
                        command = true;
                    } else if open.last() == Some(&Open::Pattern) {
                        // `(a|b)` is a whole pattern, or part of one: `(a|b)*)`.
                        i = self.glob(i + 1, nesting)? + 1;
                        let mut next = i;
                        while matches!(self.peek(next), Some(' ' | '\t')) {
                            next += 1;
                        }
                        let goes_on = match self.peek(next) {
                            Some('|' | ')') => true,
                            Some(c) => next == i && !is_metachar(c),
                            None => false,
                        };
                        if let (false, Some(pattern)) = (goes_on, open.last_mut()) {
                            *pattern = Open::Arm;
                            command = true;
                        }
                    } else if command {
                        open.push(Open::Paren);
                        i += 1;
                    } else {
                        // `name ()`, whose body is a command, or a zsh glob (`ls (a|b)*`).
                        let end = self.glob(i + 1, nesting)?;
                        command = end == i + 1;
                        i = end + 1;
                    }
                }
                ')' => {
                    if let Some(pattern @ Open::Pattern) = open.last_mut() {
                        *pattern = Open::Arm;
                    } else {
                        // A `case` still open here was not one.
                        while open.pop().is_some_and(|inside| inside != Open::Paren) {}
                        if open.is_empty() {
                            return Some(i);
                        }
                    }
                    i += 1;
                    command = true;
                }
                _ => {
                    let end = self.word(i, nesting)?;
                    let word: String = self.chars.get(i..end)?.iter().take(16).collect();
                    match (open.last_mut(), word.as_str()) {
                        (Some(inside @ Open::Subject), _) => *inside = Open::In,
                        (Some(inside @ Open::In), "in") => *inside = Open::Pattern,
                        (Some(Open::In), _) | (Some(Open::Pattern), "esac") => {
                            open.pop();
                        }
                        (Some(Open::Arm), "esac") if command => {
                            open.pop();
                        }
                        (_, "case") if command => open.push(Open::Subject),
                        _ => {}
                    }
                    let leads = matches!(
                        word.as_str(),
                        "if" | "then"
                            | "elif"
                            | "else"
                            | "while"
                            | "until"
                            | "do"
                            | "!"
                            | "time"
                            | "function"
                    );
                    command = names_function
                        || word == "{"
                        || (command && leads)
                        || self.chars.get(i..end)?.ends_with(&['(', ')']);
                    names_function = word == "function";
                    i = end;
                }
            }
        }
    }

    /// At `((`: past the `))` of arithmetic. `None` for nested subshells (`((a); b)`), for text
    /// that is no expression (`echo a`, a comment), and when quotes or brackets could make bash
    /// and zsh disagree on where the inner `)` is.
    pub(super) fn arithmetic(&mut self, i: usize, nesting: usize) -> Option<usize> {
        let opens = self.peek(i) == Some('(') && self.peek(i + 1) == Some('(');
        if !opens || nesting > MAX_NESTING {
            return None;
        }
        let (mut parens, mut brackets) = (0usize, 0usize);
        // The last token is a name, a number or a closed group, and a blank follows it: another
        // operand there makes the text a command. An expansion may hold an operator.
        let (mut operand, mut spaced) = (false, false);
        let mut i = i + 2;
        loop {
            match self.at(i)? {
                ')' if parens == 0 => {
                    let closes = brackets == 0 && self.peek(i + 1) == Some(')');
                    return closes.then_some(i + 2);
                }
                '\'' => return None,
                '"' => {
                    let end = self.double(i + 1, nesting + 1)?;
                    let text = self.chars.get(i + 1..end)?;
                    if text.iter().any(|c| "()[]\\'`".contains(*c)) {
                        return None;
                    }
                    operand = false;
                    i = end + 1;
                }
                '\\' if self.peek(i + 1) != Some('\n') => return None,
                '\\' | '`' | '$' => {
                    operand = false;
                    i = self.piece(i, false, nesting)?;
                }
                c if c.is_whitespace() => {
                    spaced = true;
                    i += 1;
                }
                // A comment; `16#ff` is a number.
                '#' if !operand || spaced => return None,
                c => {
                    let word = c.is_alphanumeric() || "_.#@".contains(c);
                    if word && operand && spaced {
                        return None;
                    }
                    match c {
                        '(' => parens += 1,
                        ')' => parens -= 1,
                        '[' => brackets += 1,
                        ']' => brackets = brackets.checked_sub(1)?,
                        _ => {}
                    }
                    (operand, spaced) = (word || matches!(c, ')' | ']'), false);
                    i += 1;
                }
            }
        }
    }

    /// After `${`: its `}`. `quoted` inside double quotes, where `'` is a character, but for `'"'`.
    pub(super) fn brace(&mut self, mut i: usize, quoted: bool, nesting: usize) -> Option<usize> {
        if nesting > MAX_NESTING {
            return None;
        }
        loop {
            i = match self.at(i)? {
                '}' => return Some(i),
                '\'' if quoted && self.chars.get(i + 1..i + 3) == Some(&['"', '\'']) => i + 3,
                '"' => self.double(i + 1, nesting + 1)? + 1,
                _ => self.piece(i, quoted, nesting)?,
            };
        }
    }

    /// After the `(` of an array literal, which holds words and comments: its `)`.
    pub(super) fn array(&mut self, mut i: usize, nesting: usize) -> Option<usize> {
        if nesting > MAX_NESTING {
            return None;
        }
        loop {
            i = match self.at(i)? {
                ')' => return Some(i),
                '#' if cmd_word_boundary(self.chars, i) => self.line_end(i),
                '<' | '>' if self.peek(i + 1) == Some('(') => self.code(i + 2, nesting + 1)? + 1,
                '(' => self.glob(i + 1, nesting + 1)? + 1,
                c if is_metachar(c) => i + 1,
                _ => self.word(i, nesting)?,
            };
        }
    }

    /// After another `(` inside a word (`@(a|b)`, `*(.)`, `f()`): its `)`.
    pub(super) fn glob(&mut self, mut i: usize, nesting: usize) -> Option<usize> {
        if nesting > MAX_NESTING {
            return None;
        }
        let mut depth = 0usize;
        loop {
            i = match self.at(i)? {
                ')' if depth == 0 => return Some(i),
                ')' => {
                    depth -= 1;
                    i + 1
                }
                '(' => {
                    depth += 1;
                    i + 1
                }
                _ => self.piece(i, false, nesting)?,
            };
        }
    }

    /// After the `[` of `$[…]` or of a subscript: its `]`.
    pub(super) fn bracket(&mut self, mut i: usize, nesting: usize) -> Option<usize> {
        if nesting > MAX_NESTING {
            return None;
        }
        let mut depth = 0usize;
        loop {
            i = match self.at(i)? {
                ']' if depth == 0 => return Some(i),
                ']' => {
                    depth -= 1;
                    i + 1
                }
                '[' => {
                    depth += 1;
                    i + 1
                }
                _ => self.piece(i, false, nesting)?,
            };
        }
    }

    /// At the `[` of a word begun at `start`: its `]` when the word is an assignment
    /// `name[…]=`, whose subscript may hold spaces and `<<`.
    pub(super) fn subscript(&mut self, start: usize, i: usize, nesting: usize) -> Option<usize> {
        let name = self.chars.get(start..i)?;
        let named = name.first().is_some_and(|c| !c.is_ascii_digit())
            && name.iter().all(|c| c.is_ascii_alphanumeric() || *c == '_');
        if !named {
            return None;
        }
        let end = self.bracket(i + 1, nesting + 1)?;
        let assigns = match self.peek(end + 1) {
            Some('+') => self.peek(end + 2) == Some('='),
            next => next == Some('='),
        };
        assigns.then_some(end)
    }

    /// The end of the word at `i`.
    fn word(&mut self, start: usize, nesting: usize) -> Option<usize> {
        let mut i = start;
        while let Some(c) = self.at(i) {
            i = match c {
                '(' if i > start && self.peek(i - 1) == Some('=') => {
                    let end = self.array(i + 1, nesting + 1)? + 1;
                    if self.peek(end) != Some('#') {
                        return Some(end);
                    }
                    end
                }
                '(' if i > start => {
                    let end = self.glob(i + 1, nesting + 1)?;
                    if end == i + 1 {
                        // `f()`: the name ends here, whatever follows (`f(){`, `f()(`).
                        return Some(end + 1);
                    }
                    end + 1
                }
                c if is_metachar(c) => break,
                '[' => self.subscript(start, i, nesting).unwrap_or(i) + 1,
                _ => self.piece(i, false, nesting)?,
            };
        }
        Some(i)
    }

    /// Past one unit of a word: an escape, a quoted string, an expansion or a character.
    /// `quoted` inside double quotes, where quotes are characters.
    fn piece(&mut self, i: usize, quoted: bool, nesting: usize) -> Option<usize> {
        match self.at(i)? {
            '\\' => Some(i + 2),
            '\'' if !quoted => Some(self.until('\'', false, i + 1)? + 1),
            '"' if !quoted => Some(self.double(i + 1, nesting + 1)? + 1),
            '`' => Some(self.until('`', true, i + 1)? + 1),
            '$' => self.expansion(i, quoted, nesting + 1),
            _ => Some(i + 1),
        }
    }

    /// At `$`: past the expansion it starts, or past the `$` when it starts none.
    fn expansion(&mut self, i: usize, quoted: bool, nesting: usize) -> Option<usize> {
        match self.peek(i + 1) {
            Some('(') => match self.arithmetic(i + 1, nesting) {
                Some(end) => Some(end),
                None => Some(self.code(i + 2, nesting)? + 1),
            },
            Some('{') => Some(self.brace(i + 2, quoted, nesting)? + 1),
            Some('[') => Some(self.bracket(i + 2, nesting).unwrap_or(i) + 1),
            Some('\'') if !quoted => Some(self.until('\'', true, i + 2)? + 1),
            Some('$' | '#') => Some(i + 2),
            _ => Some(i + 1),
        }
    }

    /// After a `"`: the closing one.
    fn double(&mut self, mut i: usize, nesting: usize) -> Option<usize> {
        if nesting > MAX_NESTING {
            return None;
        }
        while self.at(i)? != '"' {
            i = self.piece(i, true, nesting)?;
        }
        Some(i)
    }

    /// The next `close` from `i` on, past escaped ones when a backslash `escapes`.
    fn until(&mut self, close: char, escapes: bool, mut i: usize) -> Option<usize> {
        loop {
            match self.at(i)? {
                c if c == close => return Some(i),
                '\\' if escapes => i += 2,
                _ => i += 1,
            }
        }
    }

    /// At `<` or `>`: past the operator, and past a here-document's delimiter (which is added to
    /// `bodies`) or a process substitution. Another target is a word like any other.
    fn redirection(&mut self, i: usize, bodies: &mut Vec<Body>, nesting: usize) -> Option<usize> {
        let next = self.peek(i + 1);
        if next == Some('(') {
            return Some(self.code(i + 2, nesting + 1)? + 1);
        }
        if self.peek(i) != Some('<') || next != Some('<') {
            return Some(i + 1 + usize::from(matches!(next, Some('>' | '&' | '|'))));
        }
        if self.peek(i + 2) == Some('<') {
            return Some(i + 3);
        }
        let strip_tabs = self.peek(i + 2) == Some('-');
        let mut start = i + 2 + usize::from(strip_tabs);
        loop {
            start += match (self.at(start), self.peek(start + 1)) {
                (Some(' ' | '\t'), _) => 1,
                (Some('\\'), Some('\n')) => 2,
                _ => break,
            };
        }
        let end = self.word(start, nesting)?;
        if end > start {
            bodies.push(Body {
                delimiter: unquoted(self.chars.get(start..end)?),
                strip_tabs,
            });
        }
        Some(end)
    }

    /// From the start of a line: past the line that ends the here-document, or at the `)` that
    /// follows its delimiter (bash takes `EOF)`). The end of the text when there is none.
    fn body_end(&mut self, mut i: usize, body: &Body) -> usize {
        while i < self.chars.len() && self.fuel > 0 {
            let end = self.line_end(i);
            if body.strip_tabs {
                while self.peek(i) == Some('\t') {
                    i += 1;
                }
            }
            let line = self.chars.get(i..end).unwrap_or_default();
            match line.strip_prefix(&body.delimiter[..]) {
                Some([] | ['\r']) => return end + 1,
                Some([')', ..]) => return i + body.delimiter.len(),
                _ => i = end + 1,
            }
        }
        self.chars.len()
    }

    /// The end of the line `i` is on: its newline, or the end of the text.
    fn line_end(&mut self, i: usize) -> usize {
        let rest = self.chars.get(i..).unwrap_or_default();
        let length = rest.iter().position(|&c| c == '\n').unwrap_or(rest.len());
        self.fuel = self.fuel.saturating_sub(length);
        i + length
    }
}

/// A here-document's delimiter word without its quotes.
fn unquoted(word: &[char]) -> Vec<char> {
    let mut text = Vec::new();
    let mut quote = None;
    let mut chars = word.iter().copied().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' if quote != Some('\'') => text.extend(chars.next()),
            '\'' | '"' if quote == Some(c) => quote = None,
            '\'' | '"' if quote.is_none() => quote = Some(c),
            '$' if quote.is_none() && matches!(chars.peek(), Some('\'' | '"')) => {}
            _ => text.push(c),
        }
    }
    text
}

#[cfg(test)]
mod tests {
    use super::expanded;

    #[test]
    fn what_the_shell_expands() {
        for (written, text, scripts) in [
            ("gh x --body 'the `env` of $A'", "gh x --body ", &[][..]),
            (
                "gh x --body \"the `env` of $A\"",
                "gh x --body the  of $A",
                &["env"],
            ),
            (
                "gh x --body \"the \\`env\\` of \\$A\"",
                "gh x --body the env of A",
                &[],
            ),
            ("a \"it's $A\" 'b'\"$(c 'd)')\"", "a it's $A ", &["c 'd)'"]),
            (
                "a \"$(cat <<'EOF'\n1) it's `env`\nEOF\n)\" $B",
                "a  $B",
                &["cat <<'EOF'\n1) it's `env`\nEOF\n"],
            ),
            ("cat <<'EOF'\n`env` $A\nEOF\necho $B", "cat \necho $B", &[]),
            (
                "cat <<EOF\nit's '$(env)' $A \\$B\nEOF\necho '$C'",
                "cat \nit's '' $A B\nEOF\necho ",
                &["env"],
            ),
            ("cat <<< '$A' <(b \"$C\") > d", "cat    > d", &["b \"$C\""]),
            ("a $((1 + 2)) ${B:-`c`}", "a  ${B:-}", &["(1 + 2)", "c"]),
            ("a $(b", "a ", &["b"]),
        ] {
            let got = expanded(written);
            assert_eq!(got.text, text, "{written}");
            assert_eq!(got.scripts, scripts, "{written}");
        }
    }
}

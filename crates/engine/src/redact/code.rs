//! Source code in the output of a command: what is a value and what only names one.

use super::literal::{is_identifier, looks_like_secret};
use super::names::Words;
use super::pairs::{escaped_string, string_at};

/// The strings of the expression at `from`, up to the `,`, `;`, comment or bracket that ends it or `end`,
/// and where it ends.
pub(super) fn strings(text: &str, from: usize, end: usize) -> (Vec<(usize, usize)>, usize) {
    let bytes = text.as_bytes();
    let (mut found, mut depth, mut at) = (Vec::new(), 0usize, from);
    while at < end {
        let blank = at == from || bytes[at - 1].is_ascii_whitespace();
        match bytes[at] {
            quote @ (b'\'' | b'"' | b'`') if opens_string(&text[from..at]) => {
                // `";"` is a string too.
                let signs = sign_string(&bytes[at + 1..], quote);
                if signs > 0 {
                    at += signs;
                } else if let Some((start, stop)) = string_at(text, at) {
                    found.push((start, stop));
                    at = stop;
                }
            }
            b'\\' => match escaped_string(text, at) {
                Some((start, stop)) => {
                    found.push((start, stop));
                    at = stop + (start - at) - 1;
                }
                None => at += 1,
            },
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' if depth == 0 => break,
            b')' | b']' | b'}' => depth -= 1,
            b',' | b';' if depth == 0 => break,
            b'#' if blank => break,
            b'/' if blank && bytes.get(at + 1) == Some(&b'/') => break,
            _ => {}
        }
        at += 1;
    }
    (found, at.min(end))
}

/// The length, with the closing `quote`, of a string of up to three signs, or 0.
fn sign_string(text: &[u8], quote: u8) -> usize {
    let signs = text
        .iter()
        .take(3)
        .take_while(|b| **b != quote && b.is_ascii_punctuation());
    let len = signs.count();
    match len > 0 && text.get(len) == Some(&quote) {
        true => len + 1,
        false => 0,
    }
}

/// Whether a quote after `before` opens a string: not inside a word, but for the prefix of one (`b"…"`).
fn opens_string(before: &str) -> bool {
    let letters = before
        .bytes()
        .rev()
        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_');
    let word = &before[before.len() - letters.count()..];
    word.is_empty() || Words("b br c f fr r rb rf u x").has(&word.to_ascii_lowercase())
}

/// Words and signs between the operands of an expression, and words that open one.
const OPERATORS: Words = Words(
    "+ - * / % = == === != !== < > <= >= && || ?? ? : | & ^ << >> => -> and or not if else in is await new \
     return lambda as typeof instanceof async function func fn class struct impl dyn yield throw",
);

/// Whether `value`, the value of `name` that holds no string, is an expression: code
/// ([`is_code_value`]), a member ([`is_member`]), a pointer (`*mut c_char`), operands with a sign
/// between them, or a call that goes on below (`PBKDF2(passphrase,`).
pub(super) fn is_expression(name: &str, value: &str, assignment: bool) -> bool {
    let value = value.trim();
    let first = value.split_whitespace().next().unwrap_or_default();
    let member = first.trim_end_matches([',', ';', ')', '!', '?', '}', ']']);
    let called = value.split_once('(').is_some_and(|(name, _)| {
        !name.is_empty() && (leading_identifier(name) == name || is_spec_name(name))
    });
    let pointer = value.strip_prefix('*').is_some_and(|to| {
        let name = to.bytes().all(|b| b.is_ascii_alphabetic() || b == b'_');
        to.starts_with("mut ") || to.starts_with("const ") || name
    });
    // `return"x"`
    let word = leading_identifier(value);
    let opened = OPERATORS.has(word)
        && value[word.len()..]
            .starts_with(|c: char| !c.is_alphanumeric() && !"-.!@#$%^&*".contains(c));
    is_code_value(value, assignment)
        || is_member(name, member)
        || opened
        || pointer
        || value
            .split_whitespace()
            .take(8)
            .any(|word| OPERATORS.has(word))
        || (called && value.ends_with([',', '(', '[', '{']))
}

/// [`is_expression`] for a value that can be a password as it stands (`(Xk2#p9!`): a bracket at its start
/// closes or ends the line, and after another sign a type follows.
pub(super) fn is_code_for_sure(name: &str, value: &str, assignment: bool) -> bool {
    let v = value.trim();
    let typed = || is_typed_declaration(v) || is_type_annotation(v);
    match v.chars().next() {
        Some('&' | '*') => typed(),
        Some('(' | '<' | '[' | '{') => v.len() == 1 || close_of(v).is_some() || typed(),
        _ => is_expression(name, value, assignment),
    }
}

/// Whether `value`, inside a line, is minified code: `s&&f(s)?s:void`, `t),!this.email)throw`.
pub(super) fn is_minified(value: &str) -> bool {
    const SIGNS: &[&str] = &[
        "!0", "!1", "!==", "&&", "())", "(){", ")&", "),", ");", ")?", ")}", "))", ",!", "==",
        "=>", ">>", "||", "}}", ".length", "null", "return", "this.", "void",
    ];
    let choice = value.find('?').is_some_and(|at| value[at..].contains(':'));
    let signs = SIGNS.iter().filter(|sign| value.contains(**sign)).take(2);
    signs.count() + usize::from(choice) >= 2
}

/// What code keeps its settings in.
const OWNERS: Words = Words(
    "args cfg config conf crate ctx data env module opts options os params process props req request self \
     settings state std super this var",
);

/// Whether `word`, the value of `name`, is a member of something: `process.env.KEY`,
/// `var.db_password`, `user->pass`, `Field::Password`. With a digit in it, which a password has too
/// (`Blue.Moon42`), it must be one of [`OWNERS`], end like `name` or be a path (`a::b2`,
/// `messages_1.Messages.MissingClause`).
pub(super) fn is_member(name: &str, word: &str) -> bool {
    let joined = word
        .replace("->", "::")
        .replace("?.", ".")
        .replace("::", ".");
    let parts: Vec<&str> = joined.split('.').collect();
    let identifier = |part: &str| {
        part.starts_with(|c: char| c.is_ascii_alphabetic() || matches!(c, '_' | '$'))
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$'))
    };
    if parts.len() < 2 || !parts.iter().all(|part| identifier(part)) {
        return false;
    }
    let plain = |text: &str| text.replace(['_', '-'], "").to_ascii_lowercase();
    let last = plain(parts[parts.len() - 1]);
    let same = last == plain(name);
    let alike = || last.contains(&plain(name)) || plain(name).contains(&last);
    let digit = word.bytes().any(|b| b.is_ascii_digit());
    same || (!parts.iter().any(|part| looks_like_secret(part))
        && ((!digit && !looks_like_secret(word))
            || word.contains("::")
            || (parts.len() >= 3 && parts.iter().all(|part| is_identifier(part)))
            || OWNERS.has(&parts[0].to_ascii_lowercase())
            || alike()))
}

/// A substitution or reference that code fills in, holding no literal value: `$(…)`,
/// `${{ … }}`, `${NAME}`, `${NAME:-}` and other expansions, but not `${NAME:-default}` or
/// `${NAME=default}`, whose default is a literal.
fn is_template(v: &str) -> bool {
    if v.starts_with("$(") || v.starts_with("${{") {
        return true;
    }
    let Some(inner) = v.strip_prefix("${") else {
        return false;
    };
    let inner = inner.trim_start_matches(['!', '#']);
    let rest = &inner[leading_identifier(inner).len()..];
    let rest = rest.strip_prefix(':').unwrap_or(rest);
    match rest.strip_prefix(['-', '=']) {
        Some(default) => default.starts_with('}'),
        None => true,
    }
}

/// `$NAME` or `$(…)`: a shell parameter expansion or substitution.
fn starts_shell_variable(v: &str) -> bool {
    v.strip_prefix('$')
        .is_some_and(|r| r.starts_with(|c: char| c == '(' || c == '_' || c.is_ascii_alphabetic()))
}

/// Type names a bare annotation may hold (`API_KEY: string;`, `HELIUS_API_KEY: str`,
/// `ADMIN: Pubkey,`): TypeScript, Python and Rust primitives and common Solana types.
const TYPE_NAMES: &[&str] = &[
    "string",
    "number",
    "boolean",
    "bigint",
    "symbol",
    "any",
    "unknown",
    "never",
    "object",
    "undefined",
    "null",
    "void",
    "str",
    "int",
    "float",
    "bool",
    "bytes",
    "dict",
    "list",
    "tuple",
    "None",
    "Any",
    "Optional",
    "SecretStr",
    "SecretBytes",
    "u8",
    "u16",
    "u32",
    "u64",
    "u128",
    "usize",
    "i8",
    "i16",
    "i32",
    "i64",
    "i128",
    "isize",
    "f32",
    "f64",
    "char",
    "String",
    "Option",
    "Vec",
    "Box",
    "Pubkey",
    "PublicKey",
    "Keypair",
    "Uint8Array",
    "Buffer",
    "Boolean",
    "Int",
    "Integer",
    "Long",
    "Float",
    "Double",
    "ID",
];

/// A type with its size: `bytes32`, `uint256`, `Int64`, `H256`.
fn is_sized_type(word: &str) -> bool {
    let letters = word.trim_end_matches(|c: char| c.is_ascii_digit());
    matches!(
        &word[letters.len()..],
        "8" | "16" | "32" | "64" | "128" | "160" | "256" | "512"
    ) && Words("b bytes f float h hash i int s string u uint").has(&letters.to_ascii_lowercase())
}

/// Null and boolean literals.
const NULL_OR_BOOL: &[&str] = &[
    "None",
    "null",
    "nil",
    "NULL",
    "undefined",
    "true",
    "false",
    "True",
    "False",
];

/// Whether the unquoted value `rest` (to the end of its line) is source code. It starts with
/// `&`, `[`, `{`, `(` or `<` (a reference, collection, tuple or generic), a string-literal
/// prefix (`b"vault"`, `r#"…"#`, `f"…"`), a template ([`is_template`]; in an `assignment` also
/// `$NAME` and the `>` of `NAME => …`) or a null or boolean literal ending there; or it is a
/// typed declaration (`&[u8] = b"vault";`, `u64 = 100`, `string = process.env.KEY`), a bare
/// type annotation (`string;`, `string | undefined;`, `str`) or a call, macro or index
/// (`substr(arg, 1)`, `os.environ["KEY"]`, `include_str!("x")`), also with a `!` before it, or a closure
/// ([`is_closure`]).
pub(super) fn is_code_value(rest: &str, assignment: bool) -> bool {
    let v = rest.trim_start();
    v.starts_with(['&', '[', '{', '(', '<'])
        || is_template(v)
        || (assignment && (v.starts_with('>') || starts_shell_variable(v)))
        || has_string_prefix(v)
        || is_null_or_bool(v)
        || is_typed_declaration(v)
        || is_type_annotation(v)
        || is_call_or_index(v.strip_prefix('!').unwrap_or(v))
        || is_closure(v)
}

/// `|p: &Path| p.exists()`, `move |x| x + 1`
pub(super) fn is_closure(v: &str) -> bool {
    let v = v.strip_prefix("move ").unwrap_or(v);
    let parameters = v.strip_prefix('|').and_then(|v| v.split_once('|'));
    let word = |p: &str| p.starts_with(|c: char| c.is_ascii_alphabetic() || "_&(".contains(c));
    parameters.is_some_and(|(list, body)| {
        let plain = |c: char| c.is_ascii_alphanumeric() || "_:&<>'()[], *".contains(c);
        body.starts_with([' ', '{', '('])
            && list.split(',').all(|p| word(p.trim()))
            && list.chars().all(plain)
    })
}

/// A null or boolean literal ([`NULL_OR_BOOL`]) that ends the value or is followed by a blank,
/// `;`, `,`, a closing bracket or a comment: `True`, `None,`, `false;`, but not
/// `True.North-2024!`.
fn is_null_or_bool(v: &str) -> bool {
    let word = leading_identifier(v);
    NULL_OR_BOOL.contains(&word)
        && v[word.len()..]
            .chars()
            .next()
            .is_none_or(|c| c.is_whitespace() || ";,)]}#".contains(c))
}

/// The identifier (`[A-Za-z_][A-Za-z0-9_]*`) `v` starts with, or `""`.
fn leading_identifier(v: &str) -> &str {
    if !v.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') {
        return "";
    }
    let len = v
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
        .count();
    &v[..len]
}

/// A Rust or Python string-literal prefix right before its quote: `b"`, `r"`, `r#"`, `br"`,
/// `f"`, `u'`, ….
fn has_string_prefix(v: &str) -> bool {
    let len = v.bytes().take_while(u8::is_ascii_alphabetic).count();
    let prefix = v[..len].to_ascii_lowercase();
    let next = v.as_bytes().get(len);
    matches!(
        prefix.as_str(),
        "b" | "r" | "br" | "rb" | "f" | "rf" | "fr" | "u"
    ) && (matches!(next, Some(b'"' | b'\'')) || (prefix.contains('r') && next == Some(&b'#')))
}

/// `<type> = …`: a type (letters, digits, blanks and `_:<>&'[];,()*|?.`) and then `=` with a
/// blank before it, not `==` or `=>`, and no other blank-led `=` after it: a connection string
/// such as `Host = db; Password = x` is a value.
fn is_typed_declaration(v: &str) -> bool {
    let Some(eq) = v.find('=') else {
        return false;
    };
    let (ty, after) = (&v[..eq], &v[eq + 1..]);
    let assigns_again = after
        .match_indices('=')
        .any(|(i, _)| after[..i].ends_with([' ', '\t']) && !after[i + 1..].starts_with(['=', '>']));
    !assigns_again
        && ty.ends_with([' ', '\t'])
        && !after.starts_with(['=', '>', '~'])
        && ty.trim().starts_with(|c: char| {
            c.is_ascii_alphabetic() || matches!(c, '_' | '&' | '[' | '(' | '*')
        })
        && ty
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || " \t_:<>&'[];,()*|?.".contains(c))
}

/// A bare type annotation: [`TYPE_NAMES`] and [`is_sized_type`] (optionally with `<…>`, `[…]`, `[]`,
/// `!` or `?` after), joined by `|`, up to an optional trailing `;`, `,`, `)` or `}`; or a type with
/// arguments ([`is_generic`]).
fn is_type_annotation(v: &str) -> bool {
    let v = v
        .trim_end()
        .trim_end_matches([';', ',', ')', '}'])
        .trim_end();
    if is_generic(v) {
        return true;
    }
    !v.is_empty()
        && v.split('|').all(|part| {
            let part = part.trim();
            let name = leading_identifier(part);
            let tail = part[name.len()..].trim_end_matches(['!', '?']);
            (TYPE_NAMES.contains(&name) || is_sized_type(name))
                && (tail.is_empty()
                    || (tail.starts_with('<') && tail.ends_with('>'))
                    || (tail.starts_with('[') && tail.ends_with(']')))
        })
}

/// A type with arguments, whole or cut at the comma between them: `Zeroizing<PayloadU8>`,
/// `HashMap<String`, `Promise<{ id: string }>`.
fn is_generic(v: &str) -> bool {
    let (path, _) = path(v);
    let Some(arguments) = v[path..].strip_prefix('<') else {
        return false;
    };
    path >= 3
        && !v[..path].bytes().any(|b| b.is_ascii_digit())
        && arguments.starts_with(|c: char| c.is_ascii_alphabetic() || "&'*([{_".contains(c))
        && arguments
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || " _:<>&'[](){};,*|?.=-".contains(c))
}

/// The length of the identifier path (`f`, `a.b`, `a::b`) that `v` starts with, and of what comes after
/// it up to the arguments of a type (`parse::` in `parse::<u8>()`).
fn path(v: &str) -> (usize, usize) {
    let mut end = 0;
    let mut next = 0;
    loop {
        let name = leading_identifier(&v[next..]);
        if name.is_empty() {
            return (end, next);
        }
        end = next + name.len();
        next = match &v[end..] {
            rest if rest.starts_with("::") => end + 2,
            rest if rest.starts_with('.') => end + 1,
            _ => return (end, end),
        };
    }
}

/// The name of a function as a specification writes it: `HKDF-Expand`, `ML-KEM-768.Decaps`, `SHA-512/256`.
fn is_spec_name(name: &str) -> bool {
    let word = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric());
    name.starts_with(|c: char| c.is_ascii_alphabetic()) && name.split(['-', '.', '/']).all(word)
}

/// An identifier path ([`path`]) right before a call `(`, a macro `!(`, `![` or `!{`, an index `[` or
/// the arguments of a type `::<`, whose brackets close and are followed by more of them, the end, a
/// blank, a quote, `;`, `,`, `.`, `:`, `?` or a closing bracket, or open at the end of the line (a call
/// continued below): `substr(arg, 1)`, `os.environ["KEY"]`, `include_str!("x");`, `Token![<](span)`,
/// `format!(`. The same for the call of a function in a specification ([`is_spec_name`]). A value such as
/// `Summer2024(prod)!` is not code.
fn is_call_or_index(v: &str) -> bool {
    let (end, next) = match v.find('(').filter(|at| is_spec_name(&v[..*at])) {
        Some(at) => (at, at),
        None => path(v),
    };
    let arguments = v[next..].starts_with('<') && next > end;
    let mut rest = match arguments {
        true => &v[next..],
        false => v[end..].strip_prefix('!').unwrap_or(&v[end..]),
    };
    if end == 0 || !(arguments || rest.starts_with(['(', '[', '{'])) {
        return false;
    }
    let mut groups = 0;
    while rest.starts_with(['(', '[', '{']) || (arguments && groups == 0) {
        rest = match close_of(rest) {
            Some(close) => &rest[close..],
            // A call that goes on below: `format!(`, `b58((0..64)`.
            None => {
                let open = rest[1..].trim_end();
                return groups == 0 && (open.is_empty() || open.starts_with(['(', '[', '&', '|']));
            }
        };
        groups += 1;
    }
    rest.chars()
        .next()
        .is_none_or(|c| c.is_whitespace() || ";,.:?)]}`'\"".contains(c))
}

/// The index just past the bracket that closes the one `text` starts with, skipping quoted
/// strings; `None` when it does not close. `<` counts when `text` starts with one.
fn close_of(text: &str) -> Option<usize> {
    let angles = text.starts_with('<');
    let mut depth = 0usize;
    let mut quote: Option<char> = None;
    let mut chars = text.char_indices();
    while let Some((i, c)) = chars.next() {
        match quote {
            Some(_) if c == '\\' => {
                chars.next();
            }
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None => match c {
                '"' | '\'' => quote = Some(c),
                '<' if angles => depth = depth.saturating_add(1),
                '(' | '[' | '{' => depth = depth.saturating_add(1),
                ')' | ']' | '}' | '>' if c != '>' || angles => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return Some(i + 1);
                    }
                }
                _ => {}
            },
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_values_are_told_from_secret_values() {
        for v in [
            "&[u8] = b\"vault\";",
            "&[&str] = &[",
            "format!(",
            "getSecret(),",
            "os.environ.get(\"K)\", \"x\")",
            "${HELIUS_API_KEY}",
            "${HELIUS_API_KEY:-}",
            "${HELIUS_API_KEY:?missing}",
            "u64 = 100;",
            "Pubkey = pubkey!(\"9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin\");",
            "OnceLock<Option<PathBuf>> = OnceLock::new();",
            "string = process.env.API_KEY!;",
            "string;",
            "string | undefined;",
            "str",
            "Option<Pubkey>,",
            "substr(arg, 1, eq - 1)",
            "os.environ[\"API_KEY\"]",
            "os.environ.get(\"API_KEY\", \"\")",
            "include_str!(\"../policy/shared/credentials.list\");",
            "b\"vault\"",
            "r#\"raw\"#",
            "f\"{a}-{b}\"",
            "${{ secrets.ANTHROPIC_API_KEY }}",
            "$(cat key.txt)",
            "[PREFIX, user.key().as_ref()],",
            "{",
            "(a, b)",
            "ML-KEM-768.Decaps(dk, c)",
            "SHA-512/256(seed)",
            "HKDF-Expand(PRK, info, 32),",
            "SLH-DSA-SHA2-128s.KeyGen()",
            "<your-key>",
            "True",
            "None,",
            "false;",
        ] {
            assert!(is_code_value(v, false), "{v}");
        }
        // Shell forms only on a `NAME=value` line.
        for v in ["$HOME/k", "> Ok(Self::Key),"] {
            assert!(is_code_value(v, true) && !is_code_value(v, false), "{v}");
        }
        for v in [
            "sk-abcdefghijklmnopqrstuvwxyz012345",
            "q8Zr4XyT2pLmN7vB3cKd9WfHs6JgA1Ee",
            "hunter2",
            "YWJjZGVmZ2hpams=",
            "dGhpcyBpcyBhIHNlY3JldA==",
            "correct horse battery staple",
            "$2b$12$abcdefghijklmnopqrstuv",
            "Truex",
            "string-ish",
            "p@ss(word",
            "Pass(word",
            "Summer2024(prod)!",
            "Summer-2024(prod)!",
            "my-pass(word",
            "-pass(word)",
            "my--pass(word)",
            "True.North-2024!",
            "Host = db; Password = hunter2XyzQ9",
            "${POSTGRES_PASSWORD:-Pr0dDbPass2024x}",
            "${DB_PASSWORD=Pr0dDbPass2024x}",
            "3f2a9c1e-7b4d-4e8a-9c2f-1a2b3c4d5e6f",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc",
        ] {
            assert!(!is_code_value(v, true), "{v}");
        }
    }

    #[test]
    fn expressions_are_told_from_text() {
        for value in [
            "process.env.JWT_SECRET,",
            "process.env.DB_PASSWORD!,",
            "var.db_password",
            "data.aws_secret.x.secret_string",
            "Field::Password,",
            "self.password)",
            "user->pass",
            "config.key1",
            "settings.SECRET_V2",
            "super::Cryptography::CRYPT_INTEGER_BLOB,",
            "1 << 13",
            "a + b",
            "not x and y in z",
            "input or default",
            "PBKDF2(passphrase,",
            "HKDF-Expand(PRK,",
            "ML-KEM-768.Encaps(",
            "derive(",
            "Token![<](span),",
            "Token![...](sp)` is a token",
            "input.parse::<Token![;]>()?",
            "self.cache.load(self._NETRC_MACHINE, cache_key):",
            "StashKey[dict[str, bool]]()",
            "Zeroizing<PayloadU8>,",
            "OnceLock<Vec<u8>>,",
            "HashMap<String",
            "Promise<{ id: string }>;",
            "*mut c_char,",
            "*const u8",
            "*token",
            "bytes32",
            "String!",
            "String? = null",
            "function () {",
            "async () => {",
        ] {
            assert!(is_expression("app_secret", value, true), "{value}");
        }
        for value in [
            "hunter2-Blue!",
            "abcd efgh ijkl mnop",
            "S3cure!Pwd77",
            "Bearer q8Zr4XyT2pLmN7vB3cKd9WfHs6JgA1Ee",
            "Example.Prod-77!",
            "Blue.Moon42",
            "SG.q8Zr4XyT2pLmN7vB3cKd9W.fHs6JgA1Eeq8Zr4XyT2pLmN7vB3cKd9WfHs6JgA1Ee",
            "Xk(9vLq2w",
            "Xk-9v(Lq2w",
            "Xk<9vLq2w",
            "a[0]b!9Kq",
            "*Xk2#p9!",
            "*Xk29vLq2w",
        ] {
            assert!(!is_expression("app_secret", value, true), "{value}");
        }
        // An alias is a member whatever its last part looks like.
        let alias = "rust_openssl.hpke.MLKEM768X25519PrivateKey";
        assert!(is_expression("MLKEM768X25519PrivateKey", alias, true));
        assert!(!is_expression("app_secret", alias, true));
    }

    #[test]
    fn the_strings_of_an_expression_end_with_it() {
        let found = |text: &str| -> Vec<String> {
            let (strings, _) = strings(text, 0, text.len());
            strings
                .into_iter()
                .map(|(a, b)| text[a..b].to_string())
                .collect()
        };
        for (text, want) in [
            ("&str = \"a\"; let b = \"c\";", vec!["a"]),
            ("f(\"a\", 'b'), other=\"c\"", vec!["a", "b"]),
            ("[\"a\", \"b\"], \"c\"", vec!["a", "b"]),
            ("{\"k\": \"v\"}, x", vec!["k", "v"]),
            ("x || \"a\" // \"b\"", vec!["a"]),
            ("x # \"b\"", vec![]),
            ("self.x, y=\"b\"", vec![]),
            ("x) + \"b\"", vec![]),
        ] {
            assert_eq!(found(text), want, "{text}");
        }
    }
}

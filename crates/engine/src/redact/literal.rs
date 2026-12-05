//! What a value says about itself, and with its name: whether it is a secret.
//!
//! A name says that a value may be secret ([`super::names`]); the value decides. Numbers, booleans,
//! plain words, identifiers, placeholders and file paths are none. How sure a secret must look depends
//! on the name and on where the value stands ([`Source`]).

use std::borrow::Cow;

use super::names::{naming, Naming, Words};
use super::{is_base58_pubkey, tokens};

/// Where a value stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Source {
    /// A printed environment or an env file: the name of a secret is enough.
    Environment,
    /// A value of the project's env files, which is replaced wherever it is printed.
    EnvFile,
    /// Any other output, where such names also stand in code, API answers and logs.
    Output,
}

/// Whether `value`, the value of a variable or field called `name`, is a secret.
///
/// | Name | Environment | Env file | Other output |
/// |---|---|---|---|
/// | password | all but a default (`postgres`) | the same | all but words about it, test values and short numbers |
/// | secret | any | all but test words | letters with digits or symbols |
/// | maybe | letters with digits or symbols | the same, no identifier | a token |
/// | weak | a long token | the same | the same |
///
/// In no case a placeholder, a constant, a plain path or, but for the name of a key or a seed, a
/// public key.
pub(crate) fn is_secret_value(name: &str, value: &str, source: Source) -> bool {
    let named = naming(name);
    let value = value.trim();
    if named == Naming::Public
        || says_nothing(value)
        || is_plain_path(value)
        || is_path_in_variable(value)
        || is_public_material(value)
    {
        return false;
    }
    if repeats_name(name, value) {
        return false;
    }
    // `$name` can be a password in an environment, which holds no reference; `${name}` cannot.
    let reference = value.starts_with("${{") || (value.starts_with("${") && value.ends_with('}'));
    let literal = source != Source::Output && value.starts_with('$') && !reference;
    if !literal && is_placeholder_value(value) {
        return false;
    }
    let alone = |word: &str| name.trim().eq_ignore_ascii_case(word);
    if alone("SESSION") && is_uuid(value) {
        return false;
    }
    if is_base58_pubkey(value) {
        return named >= Naming::Secret || name.to_ascii_uppercase().contains("SEED");
    }
    // 64 bytes of base58 that are no keypair are a signature, but under the name of a key.
    if let Some(bytes) = super::decode_base58_64(value).filter(|_| named < Naming::Secret) {
        return super::is_keypair_bytes(&bytes);
    }
    let literal = match source {
        Source::Output => without_fields(value),
        _ => value.into(),
    };
    let value = literal.as_ref();
    if source == Source::Output && (is_pattern(value) || is_sequence(value)) {
        return false;
    }
    // The count of passed tests: `PASS=12 FAIL=0`
    let first = value.split_whitespace().next().unwrap_or_default();
    if alone("PASS") && first.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let mut words = value.split_whitespace().take(4);
    match (named, source) {
        (Naming::Public, _) => false,
        (Naming::Weak, _) => looks_like_secret(value),
        (Naming::Maybe, Source::Output) => looks_like_secret(value) || words.any(is_short_token),
        // In an environment, `TOKEN` is no mint and no word of a text.
        (Naming::Maybe, _) if alone("TOKEN") => true,
        (Naming::Maybe, Source::Environment) | (Naming::Secret, Source::Output) => {
            looks_like_secret(value) || words.any(is_credential)
        }
        (Naming::Maybe, Source::EnvFile) => {
            looks_like_secret(value) || words.any(|w| is_credential(w) && !is_identifier(w))
        }
        (Naming::Secret, Source::Environment) => true,
        (Naming::Password, Source::Output) => is_password(value),
        (Naming::Secret | Naming::Password, _) => has_digit(value) || !is_dummy(value),
    }
}

/// Whether one word of a text without quotes, in the value of `name`, is the secret. A plain word is none,
/// under the name of a password too.
pub(super) fn is_secret_word(name: &str, word: &str) -> bool {
    match naming(name) {
        Naming::Password => has_mark(word) && is_secret_value(name, word, Source::Output),
        _ => is_secret_value(name, word, Source::Output),
    }
}

/// Whether a string in an expression, the value of `name`, is the secret (`getenv("KEY", "…")`,
/// `["…", "…"]`), not the name of a column, an encoding or a variable.
pub(super) fn is_secret_string(name: &str, text: &str) -> bool {
    let literal = without_fields(text);
    let long = literal.len() >= 8 || naming(name) == Naming::Password;
    is_secret_word(name, &literal)
        && (looks_like_secret(&literal)
            || (long && literal.split_whitespace().any(|w| !is_identifier(w))))
}

/// Whether `word`, in the text after a name, is a token by its looks: what a sentence says about a secret is
/// none (`invalid private key: expected ui8a of size 32`).
pub(super) fn is_token(word: &str) -> bool {
    looks_like_secret(word) || is_short_token(word)
}

/// Whether an unquoted phrase is a password: four groups of four letters, as Google writes the password of
/// an app.
pub(super) fn is_app_password(text: &str) -> bool {
    let group = |word: &str| word.len() == 4 && word.bytes().all(|b| b.is_ascii_lowercase());
    text.len() == 19 && text.split(' ').all(group) && is_password(text)
}

/// `text` without the fields that code fills in (`{user_id}`, `${key}`, `{}`, `%s`, `%(name)s`, `%0.f`).
fn without_fields(text: &str) -> Cow<'_, str> {
    let mut out = Cow::from(text);
    if out.contains('%') {
        out = without_formats(&out).into();
    }
    if out.contains('{') {
        out = without_braces(&out).into();
    }
    out
}

fn without_formats(text: &str) -> String {
    let mut parts = text.split('%');
    let mut out = parts.next().unwrap_or_default().to_string();
    for part in parts {
        let spec = match part.strip_prefix('(').and_then(|name| name.split_once(')')) {
            Some((_, spec)) => spec,
            None => part.trim_start_matches(|c: char| c.is_ascii_digit() || ".-+".contains(c)),
        };
        match spec.strip_prefix(['s', 'd', 'r', 'f', 'i', 'u', 'x']) {
            Some(rest) => out.push_str(rest),
            None => out.extend(["%", part]),
        }
    }
    out
}

fn without_braces(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some((before, after)) = rest.split_once('{') {
        let Some((field, after)) = after.split_once('}') else {
            break;
        };
        let inside = |c: char| c.is_ascii_alphanumeric() || "_.:?!()[]' \"".contains(c);
        match !field.starts_with(['"', '\'']) && field.chars().all(inside) {
            true => out.push_str(before.trim_end_matches(['$', '#'])),
            false => out.push_str(&rest[..before.len() + field.len() + 2]),
        }
        rest = after;
    }
    out.push_str(rest);
    out
}

/// Whether `value` is a regular expression or an alphabet: a class of characters (`[0-9a-f]`), a group
/// (`(?:…)`), a repeated escape (`\d+`), `^…$`, `\u` escapes, or all letters in their order.
fn is_pattern(value: &str) -> bool {
    let bytes = value.as_bytes();
    let range = |w: &[u8]| {
        w[1] == b'-'
            && w[0] < w[2]
            && (w.iter().step_by(2).all(u8::is_ascii_digit)
                || w.iter().step_by(2).all(u8::is_ascii_lowercase)
                || w.iter().step_by(2).all(u8::is_ascii_uppercase))
    };
    let class = || {
        value.match_indices('[').take(8).any(|(open, _)| {
            let inside = bytes[open + 1..]
                .split(|b| *b == b']')
                .next()
                .unwrap_or_default();
            open + 1 + inside.len() < bytes.len()
                && (inside.starts_with(b"^")
                    || inside.windows(3).any(range)
                    || inside
                        .windows(2)
                        .any(|w| w[0] == b'\\' && b"wWsSdDpP".contains(&w[1])))
        })
    };
    let escapes = |kinds: &[u8]| {
        let escape = |w: &&[u8]| w[0] == b'\\' && kinds.contains(&w[1]);
        bytes.windows(2).filter(escape).count()
    };
    let repeated = || {
        bytes
            .windows(3)
            .any(|w| w[0] == b'\\' && b"wWsSdDbB".contains(&w[1]) && b"+*{?([".contains(&w[2]))
    };
    // Text in another language, but not the bytes of a key.
    let characters = || {
        let escaped = escapes(b"u") * 6 + escapes(b"x") * 4;
        escaped >= 12 && escaped < value.len()
    };
    class()
        || ["(?:", "(?=", "(?!", "(?<", "(?P<", "(?i)"]
            .iter()
            .any(|group| value.contains(group))
        || repeated()
        || (value.starts_with('^') && value.ends_with('$'))
        || characters()
        || escapes(b"wWsSdDbB") >= 2
        || (value.contains("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
            && value.contains("abcdefghijklmnopqrstuvwxyz"))
}

/// Whether `value` is the hexadecimal of bytes that only count or repeat, as in a test vector:
/// `000102030405…`.
fn is_sequence(value: &str) -> bool {
    let hex = value.strip_prefix("0x").unwrap_or(value);
    let bytes = (hex.len() >= 16 && hex.len().is_multiple_of(2))
        .then(|| {
            (0..hex.len())
                .step_by(2)
                .map(|at| u8::from_str_radix(hex.get(at..at + 2)?, 16).ok())
                .collect::<Option<Vec<u8>>>()
        })
        .flatten();
    bytes.is_some_and(|bytes| counts_or_repeats(&bytes))
}

/// Whether most of `bytes` count up or down by one, or they hold few values: random ones do neither.
pub(super) fn counts_or_repeats(bytes: &[u8]) -> bool {
    let step = |by: u8| {
        let steps = bytes.windows(2).filter(|w| w[0].wrapping_add(by) == w[1]);
        steps.count() * 4 >= bytes.len() * 3
    };
    let mut seen = [false; 256];
    for b in bytes {
        seen[usize::from(*b)] = true;
    }
    let distinct = seen.iter().filter(|seen| **seen).count();
    step(1) || step(255) || distinct * 2 <= bytes.len().min(64)
}

/// Whether `value` holds a digit or a symbol, as most passwords do and words don't.
fn has_mark(value: &str) -> bool {
    // `P@ssword`, not an address.
    let at = value.split_once('@');
    has_digit(value)
        || value.contains(|c| SYMBOLS.contains(c))
        || at.is_some_and(|(before, after)| !before.is_empty() && !after.contains('.'))
}

/// Ways to hash, sign, encrypt, encode and log in, which have digits as tokens do.
const ALGORITHMS: Words = Words(
    "aes128 aes128gcm aes256 aes256gcm argon2 argon2d argon2i argon2id base58 base64 blake2b blake3 bcrypt \
     chacha20 chacha20poly1305 ed25519 es256 es384 hmacsha256 hs256 hs384 hs512 keccak256 md5 oauth2 p256 \
     p384 pbkdf2 ps256 rs256 rs384 rs512 rsa2048 rsa4096 saml2 scrypt secp256k1 secp256r1 sha1 sha256 sha384 \
     sha512 utf8 x25519",
);

/// Whether `value` is its name again: `api_key=api_key`, `RESET_PASSWORD = "reset_password_v2"`.
fn repeats_name(name: &str, value: &str) -> bool {
    let plain = |text: &str| -> String {
        let letters = text.chars().filter(char::is_ascii_alphanumeric);
        letters.map(|c| c.to_ascii_lowercase()).collect()
    };
    let version = |rest: &str| {
        let digits = rest.strip_prefix('v').unwrap_or("x");
        digits.len() <= 2 && digits.bytes().all(|b| b.is_ascii_digit())
    };
    value.len() <= name.len() + 8
        && plain(value)
            .strip_prefix(&plain(name))
            .is_some_and(|rest| rest.is_empty() || version(rest))
}

/// Whether `value` is an SSH public key (`ssh-ed25519 AAAA…`), a certificate or a PEM public key.
pub(super) fn is_public_material(value: &str) -> bool {
    let (kind, rest) = value.split_once(' ').unwrap_or((value, ""));
    let ssh = ["ssh-", "ecdsa-sha2-", "sk-ssh-", "sk-ecdsa-"]
        .iter()
        .any(|prefix| kind.starts_with(prefix));
    (ssh && rest.starts_with("AAAA"))
        || (value.starts_with("-----BEGIN ") && !value.contains("PRIVATE"))
}

/// A constant (`true`, `none`), an algorithm (`argon2id`), a number of up to three digits, one character
/// or nothing but punctuation.
fn says_nothing(value: &str) -> bool {
    const CONSTANTS: &[&str] = &[
        "!0",
        "!1",
        "true",
        "false",
        "yes",
        "no",
        "on",
        "off",
        "ok",
        "none",
        "null",
        "nil",
        "undefined",
        "enabled",
        "disabled",
    ];
    let algorithm = value.to_ascii_lowercase().replace(['-', '_'], "");
    // One escaped character: `\x00`.
    let escape = value.starts_with('\\') && value.len() <= 4;
    !value.chars().any(char::is_alphanumeric)
        || value.chars().nth(1).is_none()
        || (value.len() <= 3 && value.bytes().all(|b| b.is_ascii_digit()))
        || ALGORITHMS.has(&algorithm)
        || escape
        || CONSTANTS
            .iter()
            .any(|word| value.eq_ignore_ascii_case(word))
}

fn has_digit(value: &str) -> bool {
    value.bytes().any(|b| b.is_ascii_digit())
}

/// Symbols that passwords have and names, numbers, paths and text do not.
const SYMBOLS: &str = "!#$%^&*~?";

/// Whether one word of the value of a secret is the secret itself: letters with digits (`hunter2`) or
/// with a symbol (`Blue!Moon`), or many letters that spell nothing, unless it is a test value or a
/// measure.
fn is_credential(word: &str) -> bool {
    let word = word.trim_matches([',', ';', '"', '\'']);
    let letters = word.bytes().filter(u8::is_ascii_alphabetic).count();
    let symbol = word.contains(|c| SYMBOLS.contains(c));
    let short = || {
        word_parts(word)
            .iter()
            .filter(|part| part.len() <= 2)
            .count()
    };
    let scrambled = || {
        letters == word.len()
            && ((letters >= TOKEN_MIN_LEN && !is_word_like(word)) || (letters >= 8 && short() >= 4))
    };
    word.len() >= 4
        && letters > 0
        && (has_digit(word) || (symbol && letters >= 4) || scrambled())
        && !is_dummy(word)
        && !is_measure(word)
        && !is_constant_name(word)
}

/// `DB_PASSWORD2`, `AES_256_GCM`, `RTPPLAY_MOBILE_IOS`.
fn is_constant_name(word: &str) -> bool {
    word.contains('_')
        && word
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        && (!has_digit(word) || is_identifier(word))
}

/// Whether a word of 8 to 15 characters is a token and no name: letters and digits that alternate, or
/// with a symbol between them.
fn is_short_token(word: &str) -> bool {
    let alternations = word
        .as_bytes()
        .windows(2)
        .filter(|w| w.iter().all(u8::is_ascii_alphanumeric))
        .filter(|w| w[0].is_ascii_alphabetic() != w[1].is_ascii_alphabetic())
        .count();
    let symbol = word.contains(|c| SYMBOLS.contains(c) || c == '@');
    (8..TOKEN_MIN_LEN).contains(&word.len())
        && (alternations >= 3 || (symbol && has_digit(word)))
        && is_credential(word)
        && !is_identifier(word)
}

/// Whether a password in ordinary output is one: not a short number, a test value, a label or a
/// sentence (`"password": "Password"`, `"Forgot your password?"`).
fn is_password(value: &str) -> bool {
    if value.bytes().all(|b| b.is_ascii_digit()) {
        return value.len() >= 6;
    }
    let short = value.len() < 4 && !has_digit(value);
    !short && !is_dummy(value) && !is_label(value) && !is_measure(value) && !is_constant_name(value)
}

/// Words about a password, a secret or a login, and the words of a sentence.
const LABEL_WORDS: Words = Words("auth code key keys login pass pin private token tokens");
const LABEL_PARTS: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "passcode",
    "passwort",
    "secret",
    "credential",
    "senha",
    "contrase",
    "passe",
    "kennwort",
    "wachtwoord",
    "parola",
    "clave",
];
const SENTENCE_WORDS: Words = Words(
    "a an and are as at be by can cannot else enter for from has if in is it must no not of on or \
     please should that the then this to use was will with you your",
);

/// Whether a value is text about its field, not the field's value: it holds a word such as `password`,
/// starts like a title or a sentence, or has the small words of one. With a digit in it, it is a sentence
/// (`at least 8 characters`).
fn is_label(value: &str) -> bool {
    let lower = value.to_lowercase();
    let mut words = lower.split(|c: char| !c.is_alphanumeric());
    let several = value.split_whitespace().count() >= 3;
    if has_digit(value) {
        let word = |word: &str| {
            let word = word.trim_matches(|c: char| ".,;:!?()&".contains(c));
            let number = word.len() <= 4 && word.bytes().all(|b| b.is_ascii_digit());
            number || word.chars().all(|c| c.is_alphabetic() || "'’-".contains(c))
        };
        return several
            && value.split_whitespace().all(word)
            && words.any(|w| SENTENCE_WORDS.has(w));
    }
    let mut chars = value.chars();
    let titled = chars.next().is_some_and(char::is_uppercase)
        && chars.all(|c| {
            c.is_lowercase()
                || c.is_whitespace()
                || ",.?!'’…:()".contains(c)
                || (several && (c.is_uppercase() || c == '-'))
        });
    titled
        || !value.is_ascii()
        || LABEL_PARTS.iter().any(|part| lower.contains(part))
        || words.any(|w| LABEL_WORDS.has(w) || (several && SENTENCE_WORDS.has(w)))
}

/// Words that documents, tests and examples write for a credential.
const DUMMIES: Words = Words(
    "a abc abcd absent accepted access admin an api apikey app asdf asdfgh auth bad bar baz \
     bearer build change changed changeit changeme ci client configured cookie correct \
     credential credentials data default defined demo denied dev development docker dummy empty \
     enter example exists expired failed fake fixme foo foobar found good guest here hidden id \
     insecure insert invalid is it jwt key keys letmein loaded local localhost login long \
     mariadb masked matched me minioadmin missing mock mongo mongodb my mypassword mysecret \
     mysql name new no not of old omitted optional owner pass passphrase passwd password \
     passwort paste placeholder postgres postgresql present private prod production provided \
     public pw pwd qux qwer qwerty rabbitmq random real redacted redis refresh rejected replace \
     replaceme required revoked root rotated sample secret secretkey secrets secure server \
     service session set shh skipped some sqlite staging string strong stub super supersecret \
     tbd test tester testing testkey testpassword tests text the this todo token tokens unsafe \
     unset unused updated user username val valid value very wrong xyz your",
);

/// Whether every word of `value` is one that stands for a credential ([`DUMMIES`]), with at most a
/// small or a counting number after it: `test-key`, `password123`, `my_secret_key`.
pub(super) fn is_dummy(value: &str) -> bool {
    let simple = |digits: &str| {
        "01234567890".contains(digits)
            || digits.parse::<u8>().is_ok_and(|number| number <= 20)
            || (digits.len() > 2 && digits.bytes().all(|b| Some(b) == digits.bytes().next()))
    };
    let mut named = false;
    let dummy = value.len() <= PLACEHOLDER_MAX
        && !value.contains(|c| SYMBOLS.contains(c))
        && value
            .split(|c: char| !c.is_ascii_alphanumeric())
            .all(|part| {
                let letters = part.trim_end_matches(|c: char| c.is_ascii_digit());
                let known = |word: &str| DUMMIES.has(&word.to_ascii_lowercase());
                let digits = letters.bytes().any(|b| b.is_ascii_digit());
                let word = letters.is_empty()
                    || known(letters)
                    || word_parts(letters).into_iter().all(known);
                named |= !letters.is_empty();
                word && !digits && simple(&part[letters.len()..])
            });
    dummy && named
}

/// A number with a unit, a version, a date, a time, a colour or a hexadecimal number: `15m`, `1.2.3-rc1`,
/// `2026-12-03T10:00:00Z`, `#3a7bd5`, `0x1F`.
fn is_measure(word: &str) -> bool {
    let hex = word.strip_prefix("0x").or_else(|| word.strip_prefix('#'));
    if let Some(hex) = hex {
        return hex.len() <= 8 && hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    let word = word.trim_start_matches(['v', 'V', '^', '~', '>', '<', '=', '+', '-']);
    let digits = word.bytes().take_while(u8::is_ascii_digit).count();
    let parts = || word.split(['.', '-', ':', 'T', '+', '_', ',', '/', '%']);
    digits > 0
        && word.len() <= 40
        && parts().all(|part| {
            let unit = part.trim_start_matches(|c: char| c.is_ascii_digit());
            let number = part.len() - unit.len();
            let named = matches!(
                unit.trim_end_matches(|c: char| c.is_ascii_digit()),
                "alpha" | "beta" | "canary" | "dev" | "next" | "pre" | "preview" | "rc"
            );
            (number > 0
                && number <= 12
                && unit.len() <= 3
                && unit.bytes().all(|b| b.is_ascii_alphabetic()))
                || (number == 0 && (named || part.is_empty()))
        })
}

/// Whether `word` is put together from words, numbers and versions, as the names of images, hosts,
/// files and settings are: `app_session_v2`, `ghcr.io/acme/api:1.4.2`, `us-east-1a`.
pub(super) fn is_identifier(word: &str) -> bool {
    let named = |letters: &str| {
        let in_words: usize = word_parts(letters)
            .into_iter()
            .filter(|part| is_word_part(part, letters.bytes().all(|b| b.is_ascii_uppercase())))
            .map(str::len)
            .sum();
        letters.len() <= 4
            || in_words * 10 >= letters.len() * 6
            || DUMMIES.has(&letters.to_ascii_lowercase())
    };
    word.split(|c: char| "-_./:@+=,".contains(c)).all(|part| {
        let letters = part.bytes().take_while(u8::is_ascii_alphabetic).count();
        let digits = part
            .bytes()
            .skip(letters)
            .take_while(u8::is_ascii_digit)
            .count();
        let tail = &part[letters + digits..];
        let long = if letters == 0 && tail.is_empty() {
            12
        } else {
            4
        };
        digits <= long
            && tail.len() <= 2
            && tail.bytes().all(|b| b.is_ascii_alphabetic())
            && named(&part[..letters])
    })
}

/// Whether `value` looks like secret material rather than a word, number, identifier, path or
/// public key: one of its first four words (`Bearer <token>`, `<token> # prod`) is a known
/// credential format ([`has_secret_format`]) or a long random token ([`is_random_token`]).
/// Only the first [`SECRET_WINDOW`] bytes are read.
pub(crate) fn looks_like_secret(value: &str) -> bool {
    let end = value.len().min(SECRET_WINDOW);
    let end = (end..=value.len())
        .find(|&e| value.is_char_boundary(e))
        .unwrap_or(value.len());
    value[..end]
        .split_whitespace()
        .take(4)
        .any(|w| has_secret_format(w) || (!is_base58_pubkey(w) && is_random_token(w)))
}

/// What opens the name of a resource or a checksum, which can hold random characters.
const PUBLIC_PREFIXES: &[&str] = &["arn:", "md5:", "sha1:", "sha256", "sha384", "sha512"];

/// How much of a value [`looks_like_secret`] reads: tokens and their scheme words fit, and
/// the bound keeps a line of many pairs linear.
const SECRET_WINDOW: usize = 512;

/// Credential formats recognised by their shape alone: a token ([`tokens`]), a JWT, a PEM private-key
/// header.
fn has_secret_format(word: &str) -> bool {
    let jwt = word.starts_with("eyJ") && word.matches('.').count() >= 2 && word.len() >= 20;
    tokens::starts(word) || jwt || (word.starts_with("-----BEGIN") && word.contains("PRIVATE"))
}

/// Whether `word` is a long random token: at least [`TOKEN_MIN_LEN`] characters of two or more
/// classes (lower, upper, digit, other), Shannon entropy of 3.0 bits per character or more, and
/// neither word-like ([`is_word_like`]), a name ([`is_identifier`]) nor a checksum. Of 20,000 random
/// tokens each in base64, base62, base36 and hexadecimal, it misses 2 to 4% at 16 characters, 1% at 20
/// and 0.1% at 32.
fn is_random_token(word: &str) -> bool {
    word.chars().count() >= TOKEN_MIN_LEN
        && char_classes(word) >= 2
        && shannon_entropy(word) >= 3.0
        && !is_word_like(word)
        && !is_identifier(word)
        && !is_constant_name(word)
        && !PUBLIC_PREFIXES
            .iter()
            .any(|prefix| word.starts_with(prefix))
}

/// Shortest random token [`is_random_token`] takes: shorter values are passwords or ids too
/// often confused with names.
const TOKEN_MIN_LEN: usize = 16;

/// How many of lower case, upper case, digits and other characters `word` holds.
fn char_classes(word: &str) -> usize {
    let has = |f: fn(&char) -> bool| usize::from(word.chars().any(|c| f(&c)));
    has(char::is_ascii_lowercase)
        + has(char::is_ascii_uppercase)
        + has(char::is_ascii_digit)
        + has(|c| !c.is_ascii_alphanumeric())
}

/// Shannon entropy of `text` in bits per byte (per character for the ASCII tokens it judges).
fn shannon_entropy(text: &str) -> f64 {
    let mut counts = [0usize; 256];
    for b in text.bytes() {
        counts[usize::from(b)] += 1;
    }
    if text.is_empty() {
        return 0.0;
    }
    let n = text.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / n;
            -p * p.log2()
        })
        .sum()
}

/// Whether `word` reads as words rather than random characters: at least 60% of its letters
/// sit in word-like parts ([`is_word_part`]) and letters and digits alternate at most three
/// times (`MySolanaApp2024`, `vault-assets-2024`, `nft_marketplace_v2_mainnet`).
pub(super) fn is_word_like(word: &str) -> bool {
    let letters = word.chars().filter(char::is_ascii_alphabetic).count();
    if letters == 0 {
        return false;
    }
    let screaming = !word.chars().any(|c| c.is_ascii_lowercase());
    let in_words: usize = word_parts(word)
        .into_iter()
        .filter(|p| is_word_part(p, screaming))
        .map(str::len)
        .sum();
    let alternations = word
        .as_bytes()
        .windows(2)
        .filter(|w| w[0].is_ascii_alphabetic() != w[1].is_ascii_alphabetic())
        .filter(|w| w.iter().all(u8::is_ascii_alphanumeric))
        .count();
    in_words * 10 >= letters * 6 && alternations <= 3
}

/// The letter parts of `word`: runs of ASCII letters split before an upper-case letter that
/// follows a lower-case one, and before the last capital of an upper-case run that starts a
/// capitalised word (`HTTPServer` → `HTTP`, `Server`).
fn word_parts(word: &str) -> Vec<&str> {
    let bytes = word.as_bytes();
    let mut parts = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if !bytes[i].is_ascii_alphabetic() {
            i += 1;
            continue;
        }
        let start = i;
        if bytes[i].is_ascii_uppercase() {
            let mut j = i;
            while j < bytes.len() && bytes[j].is_ascii_uppercase() {
                j += 1;
            }
            let lower_next = bytes.get(j).is_some_and(u8::is_ascii_lowercase);
            if lower_next && j - i > 1 {
                parts.push(&word[start..j - 1]);
                i = j - 1;
                continue;
            }
            if !lower_next {
                parts.push(&word[start..j]);
                i = j;
                continue;
            }
            i = j;
        }
        while i < bytes.len() && bytes[i].is_ascii_lowercase() {
            i += 1;
        }
        parts.push(&word[start..i]);
    }
    parts
}

/// Whether a letter part reads as a word: three or more letters, lower case, capitalised, or
/// upper case in an all-caps value (`screaming`), with a vowel (`y` included), in a long one in at least
/// a fifth of its letters, and no run of more than three consonants (four in a long one: `anthropic`).
fn is_word_part(part: &str, screaming: bool) -> bool {
    let upper = part.bytes().all(|b| b.is_ascii_uppercase());
    let lower_tail = part.bytes().skip(1).all(|b| b.is_ascii_lowercase());
    if part.len() < 3 || (upper && !screaming) || !(upper || lower_tail) {
        return false;
    }
    let vowel = |b: u8| b"aeiouy".contains(&b.to_ascii_lowercase());
    let vowels = part.bytes().filter(|&b| vowel(b)).count();
    let mut run = 0usize;
    let mut longest = 0usize;
    for b in part.bytes() {
        run = if vowel(b) { 0 } else { run + 1 };
        longest = longest.max(run);
    }
    let clusters = if part.len() >= 7 { 4 } else { 3 };
    // `scripts` has one vowel.
    (vowels * 5 >= part.len() || part.len() <= 7) && vowels > 0 && longest <= clusters
}

/// Longest value [`is_placeholder_value`] reads as a placeholder; it also bounds the work on a
/// line of many pairs.
const PLACEHOLDER_MAX: usize = 256;

/// Whether an assignment value is a placeholder or a reference rather than a key: a reference
/// ([`is_reference`]), or a value that spells a placeholder ([`spells_placeholder`]) and does not
/// look like secret material, so `your-<token>` is still a value.
pub(super) fn is_placeholder_value(value: &str) -> bool {
    value.len() <= PLACEHOLDER_MAX
        && (is_reference(value) || (spells_placeholder(value) && !looks_like_secret(value)))
}

/// What opens the address of a package, a file or a value that is kept elsewhere.
const REFERENCES: &[&str] = &[
    "arn:",
    "catalog:",
    "file:",
    "git+",
    "github:",
    "link:",
    "npm:",
    "ref+",
    "vault:",
    "workspace:",
];

/// Whether a value names a value it does not hold: `${…}`, `${{ secrets.X }}`, `$(…)`, `$NAME`
/// unless the name is a random token (`$k9Qw…`, a password that starts with `$`), `<…>`, an address
/// ([`REFERENCES`]), or a resolver call with a lower-case name (`exec(…)`, `varlock(…)`; `Pa55w0rd(1)`
/// is a value).
fn is_reference(value: &str) -> bool {
    if REFERENCES.iter().any(|scheme| value.starts_with(scheme)) {
        return true;
    }
    if let Some(rest) = value.strip_prefix('$') {
        return rest.starts_with(['{', '('])
            || (!rest.is_empty()
                && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                && !looks_like_secret(rest));
    }
    value.starts_with('<')
        || (value.ends_with(')')
            && value.split_once('(').is_some_and(|(name, _)| {
                !name.is_empty()
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || matches!(b, b'_' | b'.'))
            }))
}

/// Words that open a placeholder (`example`, `changeme`, `REPLACE_ME`, `TODO`,
/// `paste-your-key`), each whole or followed by a separator: `Pasteur` is not one.
const PLACEHOLDER_WORDS: &[&str] = &[
    "example",
    "changeme",
    "change-me",
    "change_me",
    "replace",
    "replaceme",
    "todo",
    "placeholder",
    "paste",
    "put-your",
    "put_your",
    "insert-your",
    "insert_your",
    "enter-your",
    "enter_your",
];

/// Whether a value spells a placeholder: empty, `your-…`, a mask (`xxx…`, `***`, `xxxx-xxxx`,
/// `sk-xxxx`), an all-zero key or id, a prefix with an ellipsis (`sk-...`), a name in brackets
/// (`[your-key]`, `{{API_KEY}}`, `%TOKEN%`), one that holds the word `your` or ends in `-here`, or one
/// that opens with a [`PLACEHOLDER_WORDS`] word. Past `your-…`, the masks and the zeros, a digit marks a
/// real value (`ChangeMe2024!`, `Pasteur1885`).
pub(super) fn spells_placeholder(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    let joined: String = lower.split(['-', '_', '.', ' ']).collect();
    let mask = |text: &str| text.bytes().all(|b| matches!(b, b'x' | b'*' | b'#'));
    // `xxx…`: a lone `x` or `**` reads as a value.
    let masked = joined.len() >= 3 && mask(&joined);
    let digits = joined.strip_prefix("0x").unwrap_or(&joined);
    let zeros = digits.len() >= 8 && digits.bytes().all(|b| b == b'0');
    if lower.is_empty()
        || masked
        || zeros
        || lower.starts_with("your-")
        || lower.starts_with("your_")
    {
        return true;
    }
    if lower.bytes().any(|b| b.is_ascii_digit()) {
        return false;
    }
    let last = lower.rsplit(['-', '_']).next().unwrap_or_default();
    let tail_masked = last.len() >= 4 && last.len() < lower.len() && mask(last);
    let name = |text: &str| {
        !text.is_empty()
            && text
                .bytes()
                .all(|b| b.is_ascii_alphabetic() || b"-_. ".contains(&b))
    };
    let bracketed = [("[", "]"), ("{{", "}}"), ("{", "}"), ("%", "%"), ("<", ">")]
        .iter()
        .filter_map(|(open, close)| lower.strip_prefix(open)?.strip_suffix(close))
        .any(name);
    let your = lower
        .split(|c: char| !c.is_ascii_alphabetic())
        .any(|word| word == "your");
    let here = lower.len() > 5 && (lower.ends_with("-here") || lower.ends_with("_here"));
    let elided = ["...", "…"]
        .iter()
        .filter_map(|dots| lower.strip_suffix(dots))
        .any(|prefix| prefix.ends_with(['-', '_']));
    tail_masked
        || bracketed
        || your
        || here
        || elided
        || PLACEHOLDER_WORDS.iter().any(|w| {
            lower
                .strip_prefix(w)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with(['-', '_', '.']))
        })
}

/// The directories at the filesystem root that an absolute path starts with: Linux, macOS, and the
/// mount points containers and CI use.
const ROOT_DIRS: &[&str] = &[
    "Applications",
    "Library",
    "System",
    "Users",
    "Volumes",
    "app",
    "apps",
    "bin",
    "boot",
    "builds",
    "certs",
    "code",
    "config",
    "data",
    "dev",
    "etc",
    "github",
    "home",
    "keys",
    "keystore",
    "ledger",
    "lib",
    "lib64",
    "media",
    "mnt",
    "nix",
    "opt",
    "private",
    "proc",
    "project",
    "repo",
    "root",
    "run",
    "sbin",
    "secrets",
    "solana",
    "src",
    "srv",
    "ssl",
    "sys",
    "tls",
    "tmp",
    "usr",
    "var",
    "vault",
    "wallets",
    "work",
    "workdir",
    "workspace",
    "workspaces",
];

/// The extensions of key, certificate and config files: base64 holds no dot, so an absolute path
/// that ends in one is a path under any top-level directory (`/private_keys/AuthKey_X.p8`).
const FILE_EXTENSIONS: &[&str] = &[
    "asc", "cer", "cfg", "conf", "crt", "der", "env", "gpg", "ini", "jks", "json", "key", "p12",
    "p8", "pem", "pfx", "pub", "sock", "toml", "txt", "yaml", "yml",
];

/// A UUID, which numbers things. It is also what some services give as an API key.
fn is_uuid(value: &str) -> bool {
    let groups: Vec<&str> = value.split('-').collect();
    let hex = |group: &&str| group.bytes().all(|b| b.is_ascii_hexdigit());
    groups.iter().map(|group| group.len()).eq([8, 4, 4, 4, 12]) && groups.iter().all(hex)
}

/// A file below the folder in a variable: `$ROOT/keys/dev.json`, `${DIR}/id.json`.
fn is_path_in_variable(value: &str) -> bool {
    let v = value.trim_matches(['"', '\'']);
    let Some((variable, path)) = v.strip_prefix('$').and_then(|v| v.split_once('/')) else {
        return false;
    };
    let name = match variable.strip_prefix('{') {
        Some(name) => name.strip_suffix('}').unwrap_or_default(),
        None => variable,
    };
    let word = |c: char| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_';
    let extension = path.rsplit_once('.').map(|(_, ext)| ext);
    !name.is_empty()
        && name.chars().all(word)
        && extension.is_some_and(|e| {
            (1..=8).contains(&e.len()) && e.bytes().all(|b| b.is_ascii_lowercase())
        })
        && !path.contains(char::is_whitespace)
        && !path.split('/').any(has_secret_format)
}

/// Whether a value is a plain filesystem path, public whatever its name: a keypair *file*
/// location, not the key. It starts with `./`, `../`, `~/` or `$HOME/`, which base64 never does.
/// Base64 can start with `/` (`/X1PSRU5/IPiAX…`), so an absolute path starts with a [`ROOT_DIRS`]
/// name or ends in a [`FILE_EXTENSIONS`] one. It holds no blank and no known credential format, and
/// its last name does not look like secret material (`/app/<token>`, [`looks_like_secret`]) unless it
/// has a short extension: a keypair file may be named after its public key or a hash. Base58 values
/// are not exempt: an API key can look like an address.
pub(crate) fn is_plain_path(value: &str) -> bool {
    let v = value.trim().trim_matches(|c| c == '"' || c == '\'');
    let extension = v.rsplit_once('.').map(|(_, ext)| ext).filter(|ext| {
        (1..=5).contains(&ext.len()) && ext.bytes().all(|b| b.is_ascii_alphanumeric())
    });
    let relative = ["./", "../", "~/", "$HOME/", "${HOME}/"]
        .iter()
        .find_map(|p| v.strip_prefix(p));
    let absolute = v.strip_prefix('/').filter(|rest| {
        extension.is_some_and(|ext| FILE_EXTENSIONS.contains(&ext))
            || rest
                .split('/')
                .next()
                .is_some_and(|dir| ROOT_DIRS.contains(&dir))
    });
    relative.or(absolute).is_some_and(|rest| {
        let mut names = rest.trim_end_matches('/').split('/');
        !v.contains(char::is_whitespace)
            && !names.clone().any(has_secret_format)
            && (extension.is_some() || !names.next_back().is_some_and(looks_like_secret))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `NAME value` rows that are a secret, and rows that are none, in `source`.
    fn check(source: Source, secret: &[(&str, &str)], ordinary: &[(&str, &str)]) {
        for (name, value) in secret {
            assert!(
                is_secret_value(name, value, source),
                "{source:?} {name}={value}"
            );
        }
        for (name, value) in ordinary {
            assert!(
                !is_secret_value(name, value, source),
                "{source:?} {name}={value}"
            );
        }
    }

    const TOKEN: &str = "q8Zr4XyT2pLmN7vB3cKd9WfHs6JgA1Ee";
    const UUID: &str = "3f2a9c1e-7b4d-4e8a-9c2f-1a2b3c4d5e6f";
    const MINT: &str = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
    const SIGNATURE: &str =
        "3peLULUmqrsRvGaqktr45AcXtftjUgXAap2iZQ1ESHw9zk7MwcNVtc8JmNnpFKYi9xy5YVPnRU9tMWtpAZUR4had";

    #[test]
    fn values_in_an_environment() {
        check(
            Source::Environment,
            &[
                ("HELIUS_API_KEY", UUID),
                ("HELIUS_API_KEY", "abc"),
                ("GITHUB_TOKEN", "x1"),
                ("API_TOKEN", "98765432"),
                ("JWT_SECRET", "dev-signing-secret"),
                ("DB_PASSWORD", "hunter2"),
                ("DB_PASSWORD", "correcthorse"),
                ("DB_PASSWORD", "(Xk2#p9!"),
                ("DB_PASSWORD", "$uperSecret9"),
                ("DB_PASSWORD", "password123"),
                ("GPG_PASSPHRASE", "correct horse battery staple"),
                ("SMTP_PASS", "Tr0ub4dor&3"),
                ("MYSQL_ROOT_PW", "Tr0ub4dor&5"),
                ("ADMIN_KEY", "ops2024"),
                ("REDIS_AUTH", "pass1234x"),
                ("TOKEN", "tok_abcdefghij"),
                ("SIGNER_SEED", MINT),
                ("PRIVATE_KEY", MINT),
                ("SEED", TOKEN),
                ("SESSION", TOKEN),
                ("AUTH_HEADERS", "Bearer q8Zr4XyT2pLmN7vB3cKd9WfHs6JgA1Ee"),
            ],
            &[
                ("MAX_TOKENS", "4096"),
                ("TOKEN_SYMBOL", "USDC"),
                ("TOKEN_DECIMALS", "6"),
                ("TOKEN_IN", "SOL"),
                ("KEYWORD", "solana"),
                ("KEY_PREFIX", "orders"),
                ("KEY", "orders"),
                ("SSH_KEY_NAME", "deployer"),
                ("AUTH_ENABLED", "true"),
                ("AUTH_MODE", "oauth2-proxy"),
                ("SESSION_TIMEOUT", "3600"),
                ("SESSION", "dev"),
                ("PASS_RATE", "0.9"),
                ("PASS", "12"),
                ("SEED", "1234567"),
                ("PUBLIC_KEY", MINT),
                ("ADMIN_KEY", MINT),
                ("TOKEN", MINT),
                ("TOKEN_MINT", MINT),
                ("DB_PASSWORD", "postgres"),
                ("DB_PASSWORD", "<your password>"),
                ("DB_PASSWORD", "none"),
                ("accesskey", "I"),
                ("HELIUS_API_KEY", "36"),
                ("API_TOKEN", ""),
                ("PRIVATE_KEY", "/home/u/key.json"),
                ("WALLET_KEY", "~/.config/solana/id.json"),
                ("NEXT_PAGE_TOKEN", TOKEN),
            ],
        );
    }

    #[test]
    fn values_of_the_projects_env_files() {
        check(
            Source::EnvFile,
            &[
                ("API_KEY", "supersecretvalue"),
                ("ROOT_TOKEN", "root_value_1234"),
                ("DB_PASSWORD", "correcthorse"),
                ("SESSION_COOKIE", TOKEN),
                ("COOKIE_KEY", "/X1PSRU5/IPiAXsvHhrT9A=="),
                ("REDIS_AUTH", "r3d1sAuth!9"),
            ],
            &[
                ("API_KEY", "test-key"),
                ("DB_PASSWORD", "postgres"),
                ("DB_PASSWORD", "changeme"),
                ("KEY_PREFIX", "orders-prod"),
                ("SESSION_COOKIE", "app_session_v2"),
                ("AUTH_MODE", "oauth2-proxy"),
                ("TOKEN_NAME", "Wrapped Solana"),
                ("NEXT_PUBLIC_FIREBASE_AUTH_DOMAIN", "acme.firebaseapp.com"),
                ("ADMIN_KEY", MINT),
            ],
        );
    }

    #[test]
    fn values_in_other_output() {
        check(
            Source::Output,
            &[
                ("api_key", UUID),
                ("apiKey", "hunter2"),
                ("AUTH_TOKEN", TOKEN),
                ("auth_token", "Bearer q8Zr4XyT2pLmN7vB3cKd9WfHs6JgA1Ee"),
                ("API_TOKEN", "a1b2c3d4e5f6"),
                ("SECRET", "hunter2hunter"),
                ("API_SECRET", "Todo2024x"),
                ("AUTH_SECRET", "Example.Prod-77"),
                ("password", "hunter2"),
                ("password", "hunter-Blue!"),
                ("password", "12345678"),
                ("SMTP_PASSWORD", "Pasteur1885"),
                ("SMTP_PASS", "Tr0ub4dor&3"),
                ("DB_PASS", "kX9#vL2q"),
                ("DB_PWD", "S3cure!Pwd77"),
                ("EMAIL_PASS", "abcd efgh ijkl mnop"),
                ("passphrase", "correct horse 7 battery"),
                ("password", "password2024"),
                ("password", "passwordv2024"),
                ("videopassword", "holygrail"),
                ("ADMIN_KEY", "9f8e7d6c5b4a"),
                ("REDIS_AUTH", "r3d1sAuth!9"),
                ("JWT_SEED", "q7w8e9r0t1"),
                ("token", TOKEN),
                ("key", TOKEN),
                ("SIGNER_SEED", MINT),
            ],
            &[
                ("max_tokens", "1024"),
                ("token_standard", "Fungible"),
                ("key", "orders"),
                ("key", "a/b/c.json"),
                ("key", "user:123:profile"),
                ("seed", "42"),
                ("auth_type", "bearer"),
                ("token", "USDC"),
                ("token", MINT),
                ("wallet_key", SIGNATURE),
                ("token", "abc123"),
                ("KEY", "ghcr.io/acme/api:1.4.2"),
                (
                    "kms_key",
                    "arn:aws:kms:eu-west-1:123456789012:key/3f2a9c1e-7b4d-4e8a-9c2f-1a2b3c4d5e6f",
                ),
                ("api_key", "test-key"),
                ("api_key", "key1"),
                ("anthropic_api_key", "anthropic_api_key"),
                ("api_key", "anthropic_api_key"),
                ("API_KEY", "abc123"),
                ("client_secret", "the-client-secret"),
                ("SECRET_KEY", "django-insecure-change-me"),
                ("JWT_SECRET", "15m"),
                ("password", "Password"),
                ("password", "Senha"),
                ("password", "Contraseña"),
                ("password", "Mot de passe oublié ?"),
                ("forgot_password", "Forgot your password?"),
                ("password", "must be at least twelve characters long"),
                ("password", "Password must be at least 8 characters"),
                (
                    "password",
                    "Use 12 or more characters, with numbers & symbols",
                ),
                ("password", "argon2id"),
                ("RESET_PASSWORD", "reset_password_v2"),
                ("refreshToken", "refresh-token"),
                ("jwt", "HS256"),
                ("AUTH", "oauth2"),
                ("signing_key", "ed25519"),
                ("password", "Room is currently in a private show"),
                ("PASSWORD", "InvalidPassword"),
                ("password", "postgres"),
                ("password", "vault:secret/data/app#password"),
                ("password", "1234"),
                ("PASS", "0"),
                ("password", "my-password"),
                ("secret", "false"),
                ("nextPageToken", TOKEN),
                ("private_key", "/etc/ssl/private/server.key"),
            ],
        );
    }

    #[test]
    fn fields_of_a_template_are_code() {
        for text in [
            "{KEY_PREFIX}:{user_id}",
            "${prefix}-${id}",
            "user:{}:profile",
            "Bearer {token}",
        ] {
            assert!(!is_secret_string("API_KEY", text), "{text}");
        }
        assert!(is_secret_string("API_KEY", &format!("{{prefix}}-{TOKEN}")));
        assert_eq!(without_fields("a{b}c${d.e}f{\"x\": 1}"), "acf{\"x\": 1}");
        assert_eq!(
            without_fields("VS%0.f0-%s-%(key)s-100%-%7E{id}"),
            "VS0---100%-%7E"
        );
    }

    #[test]
    fn patterns_alphabets_and_sequences_are_told_from_secrets() {
        for value in [
            "(?:[0-9]{1,3}\\.){3}[0-9]{1,3}",
            "[0-9A-Fa-f]{1,4}",
            "ec_token\\s*:\\s*([^&]+)",
            "/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/",
            "/[-\\w\\P{ASCII}*]/u",
            "a[!0-9]b",
            "^sk-.{20,}$",
            "\\u02c2-\\u02c5\\u02d2",
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
        ] {
            assert!(is_pattern(value), "{value}");
        }
        for value in [
            TOKEN,
            UUID,
            "3f2a9c1e-7b40-9c2f-8e2a-1a2b3c4d5e6f",
            "Xk[2#p9!]a-Z",
            "p@ss(word)+9",
            "\\windows9",
            "sk-proj-abcdefghijklmnopqrstuvwxyz0123",
        ] {
            assert!(!is_pattern(value), "{value}");
        }
        for value in [
            "000102030405060708090a0b0c0d0e0f",
            "0102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F20",
            "0x0000000000000000000000000000000000000000000000000000000000000001",
            "deadbeefdeadbeefdeadbeefdeadbeef",
        ] {
            assert!(is_sequence(value), "{value}");
        }
        for value in [
            "2b7e151628aed2a6abf7158809cf4f3c",
            "9f86d081884c7d659a2feaa0c55ad015",
            "0102",
        ] {
            assert!(!is_sequence(value), "{value}");
        }
        assert!(is_app_password("abcd efgh ijkl mnop"));
        for text in [
            "byte string",
            "this must have text",
            "abcd efgh ijkl",
            "a1cd efgh ijkl mnop",
        ] {
            assert!(!is_app_password(text), "{text}");
        }
    }

    #[test]
    fn names_and_measures_are_no_tokens() {
        for word in [
            "app_session_v2",
            "orders-v2",
            "oauth2-proxy",
            "us-east-1a",
            "vault-assets-2024x",
            "MySolanaApp2024",
            "ghcr.io/acme/api:1.4.2",
            "acme.firebaseapp.com",
            "10.0.0.5:5432",
            "builds/app-1.2.3.tgz",
        ] {
            assert!(is_identifier(word), "{word}");
        }
        for word in [
            TOKEN,
            UUID,
            "a1b2c3d4e5f6",
            "9f8e7d6c5b4a",
            "r3d1sAuth!9",
            "Tr0ub4dor&3",
            "AbCdEfGhIjKlMnOpQrSt",
            "dGhpcyBpcyBhIHNlY3JldCBrZXkgdmFsdWUhIQ==",
        ] {
            assert!(!is_identifier(word), "{word}");
        }
        for word in [
            "FFmpegSplitChapters",
            "default_charstring.private",
            "StackClashProtection",
        ] {
            assert!(is_word_like(word), "{word}");
        }
        for word in ["RTPPLAY_MOBILE_IOS", "DB_PASSWORD2", "AES_256_GCM"] {
            assert!(is_constant_name(word), "{word}");
        }
        for word in [
            "fkeimglrrmdwdojh",
            "ydrxawktnludatnj",
            "uGsISjUEDewJ",
            "hunter2",
            "Blue!Moon",
        ] {
            assert!(is_credential(word), "{word}");
        }
        for word in [
            "kubernetesclustername",
            "supercalifragilistic",
            "correcthorse",
        ] {
            assert!(!is_credential(word), "{word}");
        }
        for word in [
            "4096",
            "15m",
            "100MB",
            "1.2.3",
            "v1.2.3-rc1",
            "^4.0.0",
            "2026-12-03T10:00:00Z",
            "#3a7bd5",
            "0x1F",
            "0.9",
            "10:30",
        ] {
            assert!(is_measure(word), "{word}");
        }
        for word in [
            UUID,
            "hunter2",
            "9f8e7d6c5b4a",
            "5tr0ngpass",
            "0x9f86d081884c7d659a2f",
        ] {
            assert!(!is_measure(word), "{word}");
        }
    }

    #[test]
    fn placeholders_spell_words_not_tokens() {
        for value in [
            "example",
            "example-secret",
            "REPLACE_ME",
            "TODO",
            "change-me",
            "paste-your-key",
            "exec(op read op://vault/app/key)",
            "sk-...",
            "sk-ant-…",
            "0x0000000000000000000000000000000000000000000000000000000000000000",
            "change-this-secret-here",
            "your_token_here",
            "your-helius-api-key",
            "xxxxxxxxxxxxxxxx",
            "${{ secrets.HELIUS_API_KEY }}",
            "<your-key>",
            "$HELIUS_API_KEY",
            "sk-your-key",
            "sk-ant-your-key",
            "paste your key",
            "sk-xxxxxxxx",
            "sk-ant-xxxxx",
            "xxx-xxx",
            "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx",
            "00000000-0000-0000-0000-000000000000",
            "[your-key]",
            "{your_key}",
            "{{API_KEY}}",
            "{{ .Values.db.password }}",
            "%API_KEY%",
        ] {
            assert!(is_placeholder_value(value), "{value}");
        }
        for value in [
            "your-q8Zr4XyT2pLmN7vB3cKd9WfHs6JgA1Ee",
            "example-q8Zr4XyT2pLmN7vB3cKd9WfHs6JgA1Ee",
            "q8Zr4XyT2pLmN7vB3cKd9WfHs6JgA1Ee_here",
            "AKIAIOSFODNN7EXAMPLE",
            "ChangeMe2024!",
            "Pasteur",
            "Pasteur1885",
            "Example.Prod-77",
            "Todo2024x",
            "Replace9me",
            "Pa55w0rd(1)",
            "$k9Qw2Lr8Zp4Xv7Nm3Tb6Yh1Jf5Gd0Sa",
            "wait...",
            "abc123...",
            "0x0000000000000000000000000000000000000000000000000000000000000001",
            "0000",
            "here",
            "x",
            "hunter2",
        ] {
            assert!(!is_placeholder_value(value), "{value}");
        }
        assert!(!looks_like_secret("sk_test_your_key_here"));
        assert!(!looks_like_secret(
            "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
        ));
        assert!(looks_like_secret(
            "sk_test_q8Zr4XyT2pLmN7vB3cKd9WfHs6JgA1Ee"
        ));
    }

    #[test]
    fn secret_material_is_told_from_ordinary_values() {
        let pubkey = bs58::encode([7u8; 32]).into_string();
        let keypair = bs58::encode((0..64u8).collect::<Vec<u8>>()).into_string();
        for value in [
            "3f2a9c1e-7b4d-4e8a-9c2f-1a2b3c4d5e6f",
            "9f86d081884c7d659a2feaa0c55ad015",
            "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
            "q8Zr4XyT2pLmN7vB3cKd9WfHs6JgA1Ee",
            "dGhpcyBpcyBhIHNlY3JldCBrZXkgdmFsdWUhIQ==",
            keypair.as_str(),
            concat!("sk_", "live_51HxYzAbCdEfGhIjKlMnOpQr"),
            "ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789",
            "AKIAIOSFODNN7EXAMPLE",
            "ASIAIOSFODNN7EXAMPLE",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghij",
            "Bearer q8Zr4XyT2pLmN7vB3cKd9WfHs6JgA1Ee",
            "q8Zr4XyT2pLmN7vB3cKd9WfHs6JgA1Ee to host x",
            "Xq7#pL2vR9mK4wZ1",
        ] {
            assert!(looks_like_secret(value), "{value}");
        }
        for value in [
            "MySolanaApp2024",
            "vault-assets-2024x",
            "my-solana-app-production-bucket-2024",
            "nft_marketplace_v2_mainnet",
            "ghcr.io/acme/vault-api:1.4.2",
            "https://api.devnet.solana.com",
            "~/.config/solana/id.json",
            "Fungible",
            "orders",
            "bearer",
            "1024",
            "USDC",
            "hunter2",
            pubkey.as_str(),
            "correct horse battery staple",
            "",
        ] {
            assert!(!looks_like_secret(value), "{value}");
        }
    }

    #[test]
    fn plain_paths_are_told_from_secrets_that_start_with_a_slash() {
        let pubkey = bs58::encode([7u8; 32]).into_string();
        let named = format!("/Users/dev/keys/{pubkey}.json");
        for value in [
            "~/.config/solana/id.json",
            "/Users/dev/.config/solana/deployer.json",
            "/Users/dev/.config/solana/9f86d081884c7d659a2feaa0c55ad015.json",
            "./keys/deployer-devnet.json",
            "../keys/upgrade-authority.json",
            "$HOME/.config/solana/id.json",
            "${HOME}/.ssh/id_ed25519",
            "\"/home/ci/.ssh/id_ed25519\"",
            "/etc/ssl/private/server.key",
            "/Users/dev/keys",
            "/home/runner/work/MySolanaApp/keys/deployer.json",
            "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
            "/app/keys/deployer.json",
            "/certs/jwt.pem",
            "/private_keys/AuthKey_2X9R4HXF34.p8",
            "/keystore/deployer",
            "/var/folders/yn/slyqvpld2y9_9l97wxbbgyb40000gn/T/token-cache",
            "/nix/store/3n58xw4373jp0ljirf06d8077j15pc4j-keys/share",
            "./node_modules/@solana/web3.js/lib/index.js",
            named.as_str(),
        ] {
            assert!(is_plain_path(value), "{value}");
        }
        for value in [
            "/Ab3+xY9/kLm2Pq8/Rt5Vw7+Zc1/De4Fg6Hj8Kl0Mn2=",
            "/Ab3+xY9/kLm2Pq8/Rt5Vw7+",
            "/X1PSRU5/IPiAXsvHhrT9A==",
            "/X1PSRU5/IPiAXsvHhrT9A",
            "/Xq7#pL2vR9mK4",
            "/kLm2Pq8Rt5Vw7Zc1",
            "/k9QwErTyUiOpAsDfGhJkLzXcVbNm1234567890abcdEF==",
            "/v1/q8Zr4XyT2pLmN7vB3cKd9WfHs6JgA1Ee",
            "/app/q8Zr4XyT2pLmN7vB3cKd9WfHs6JgA1Ee",
            "/app/q8Zr4XyT2pLmN7vB3cKd9WfHs6JgA1Ee/",
            concat!("/app/sk_", "live_51HxYzAbCdEfGhIjKlMnOpQr.json"),
            "~/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcd",
            "/Users/dev/my keys/id.json",
            "keys/id.json",
            "",
        ] {
            assert!(!is_plain_path(value), "{value}");
        }
    }

    /// 20,000 random tokens that start with `/`, in the base64 alphabet and with symbols: none
    /// reads as a path.
    #[test]
    fn random_tokens_that_start_with_a_slash_are_not_paths() {
        const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        const SYMBOLS: &[u8] =
            b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!#%&*-_.@";
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = |n: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state % n as u64) as usize
        };
        for len in [12usize, 16, 22, 32, 43] {
            for alphabet in [B64, SYMBOLS] {
                for _ in 0..2_000 {
                    let token: String = std::iter::once('/')
                        .chain((1..len).map(|_| alphabet[next(alphabet.len())] as char))
                        .collect();
                    assert!(!is_plain_path(&token), "{token}");
                }
            }
        }
    }
}

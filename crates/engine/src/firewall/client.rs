//! How Claude Code reads a settings file, as far as the guard of the sandbox block must agree.
//!
//! Checked on Claude Code 2.1.330, with `claude doctor` and in running sessions:
//! - **The text.** At most 2 MiB, UTF-8 (a byte order mark is skipped, an invalid byte replaced) or
//!   UTF-16LE with its byte order mark. An empty file sets nothing; anything else must be strict
//!   JSON, in which the last of a repeated key counts and an unpaired surrogate is no error.
//! - **The values.** One known setting with a value of the wrong type, or a `PreToolUse` or
//!   `PermissionRequest` hook it cannot load ([`hooks`]), makes it ignore the whole file. Settings it
//!   does not know are skipped on their own.
//!
//! The types are a list ([`TYPES`]), read off that version. A later one that takes more only makes
//! the guard refuse a value it need not, in the one file that holds a block. Not every rule is in the
//! list (how the fields of a masked credential go together, say): what an agent may set there is in
//! [`unclear`].

use std::io::Read;
use std::path::Path;

use super::json::{self, Json};

mod hooks;

/// Setting names by the type Claude Code takes for them.
const TYPES: &str = include_str!("../../policy/settings-types.list");

/// The largest settings file Claude Code reads.
pub const MAX_BYTES: u64 = 2 * 1024 * 1024;

/// The largest integer JavaScript has exactly, and its safe ones end with.
const MAX_INTEGER: f64 = 9_007_199_254_740_991.0;

/// Fields with their types, as [`fits`] spells them.
type Fields = &'static [(&'static str, &'static str)];

/// A value that says in one field what it is: the words for that, each with the fields it must have and
/// those it may have.
type Variants = &'static [(&'static str, Fields, Fields)];

const CHECKOUT: Fields = &[
    ("ref", "string"),
    ("path", "string"),
    ("sparsePaths", "strings"),
    ("skipLfs", "boolean"),
];

/// Where a plugin marketplace comes from.
const SOURCES: Variants = &[
    ("url", &[("url", "url")], &[("headers", "{string}")]),
    ("github", &[("repo", "string")], CHECKOUT),
    ("git", &[("url", "string")], CHECKOUT),
    (
        "npm",
        &[("package", "string")],
        &[("version", "string"), ("registry", "url")],
    ),
    ("file", &[("path", "string")], &[]),
    ("directory", &[("path", "string")], &[]),
    ("skills-dir", &[], &[]),
    ("hostPattern", &[("hostPattern", "string")], &[]),
    ("pathPattern", &[("pathPattern", "string")], &[]),
    ("settings", &[("name", "string"), ("plugins", "list")], &[]),
];

/// Second names of settings, which are skipped beside the first.
const ALIASES: &[(&str, &str)] = &[
    ("allowedMarketplaces", "strictKnownMarketplaces"),
    ("additionalMarketplaces", "extraKnownMarketplaces"),
];

/// The settings [`TYPES`] has no more of than their shape, or not every rule for.
const DEEP: &[&str] = &[
    "additionalMarketplaces",
    "allowedMarketplaces",
    "blockedMarketplaces",
    "extraKnownMarketplaces",
    "hooks",
    "pluginConfigs",
    "sandbox.credentials",
    "strictKnownMarketplaces",
];

/// A settings file as Claude Code finds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Text {
    /// No such file.
    Missing,
    /// A file it cannot read, or will not for its size: as good as none.
    Unreadable,
    /// Its text ([`decode`]).
    Read(String),
}

/// Read the settings file `path`.
pub fn read(path: &Path) -> Text {
    let file = match crate::policy::tier::open_regular(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Text::Missing,
        Err(_) => return Text::Unreadable,
    };
    let mut bytes = Vec::new();
    match file.take(MAX_BYTES + 1).read_to_end(&mut bytes) {
        Ok(n) if n as u64 <= MAX_BYTES => Text::Read(decode(&bytes)),
        _ => Text::Unreadable,
    }
}

/// The text in `bytes`, without its byte order mark.
pub fn decode(bytes: &[u8]) -> String {
    if let Some(rest) = bytes.strip_prefix(&[0xff, 0xfe]) {
        let units: Vec<u16> = (0..rest.len() / 2)
            .map(|i| u16::from_le_bytes([rest[2 * i], rest[2 * i + 1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    let rest = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    String::from_utf8_lossy(rest).into_owned()
}

/// The settings in `text`, or why Claude Code ignores the file, as what the file does.
pub fn settings(text: &str) -> Result<Json, String> {
    if text.len() as u64 > MAX_BYTES {
        return Err("is larger than 2 MiB".to_string());
    }
    if text.trim_start_matches('\u{feff}').trim().is_empty() {
        return Ok(Json::Obj(Vec::new()));
    }
    match json::parse_lossy(text) {
        Err(_) => Err("is not valid JSON".to_string()),
        Ok(doc) => match rejected(&doc) {
            Some(what) => Err(what),
            None => Ok(doc),
        },
    }
}

/// What in `doc` makes Claude Code ignore the whole file, as what the file does.
pub fn rejected(doc: &Json) -> Option<String> {
    if !matches!(doc, Json::Obj(_)) {
        return Some("does not hold a JSON object".to_string());
    }
    let is_skipped = |name: &str| {
        let alias = ALIASES.iter().find(|(alias, _)| name.starts_with(alias));
        alias.is_some_and(|(_, first)| doc.get(first).is_some_and(|v| *v != Json::Null))
    };
    let wrong = types()
        .find(|(kind, name)| values(doc, name).iter().any(|v| !fits(kind, v)) && !is_skipped(name));
    let name = wrong
        .map(|(_, name)| name)
        .or_else(|| hooks::unloadable(doc).then_some("hooks"))?;
    Some(format!("gives `{name}` a value Claude Code rejects"))
}

/// The settings in [`TYPES`], each with its type before it.
fn types() -> impl Iterator<Item = (&'static str, &'static str)> {
    let mut kind = "";
    TYPES
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .flat_map(move |line| {
            let section = line.strip_prefix('[').and_then(|l| l.strip_suffix(']'));
            kind = section.unwrap_or(kind);
            let names = if section.is_some() { "" } else { line };
            names.split_whitespace().map(move |name| (kind, name))
        })
}

/// The values at `path` in `doc`: `a.b` is a setting in an object, `a[]` each entry of a list, `a.*`
/// each value of an object.
fn values<'a>(doc: &'a Json, path: &str) -> Vec<&'a Json> {
    let mut found = vec![doc];
    for part in path.split('.') {
        let (name, each) = match part.strip_suffix("[]") {
            Some(name) => (name, true),
            None => (part, false),
        };
        found = match name {
            "*" => found
                .into_iter()
                .flat_map(entries)
                .map(|(_, v)| v)
                .collect(),
            _ => found.into_iter().filter_map(|v| v.get(name)).collect(),
        };
        if each {
            let items = |v: &'a Json| match v {
                Json::Arr(items) => items.iter().collect(),
                _ => Vec::new(),
            };
            found = found.into_iter().flat_map(items).collect();
        }
    }
    found
}

/// The entries of an object as Claude Code has them: the last of a repeated key.
fn entries(v: &Json) -> Vec<(&str, &Json)> {
    let Json::Obj(all) = v else {
        return Vec::new();
    };
    let mut seen = std::collections::HashSet::new();
    let last = all
        .iter()
        .rev()
        .filter(|(key, _)| seen.insert(key.as_str()));
    last.map(|(key, v)| (key.as_str(), v)).collect()
}

/// Whether `v` is of the type `kind`, as [`TYPES`] spells it.
fn fits(kind: &str, v: &Json) -> bool {
    if let Some(kind) = kind.strip_suffix('?') {
        return *v == Json::Null || fits(kind, v);
    }
    let word = |words: &str| matches!(v, Json::Str(s) if words.split('|').any(|w| w == s));
    if let Some(words) = kind.strip_prefix('=') {
        return word(words);
    }
    if let Some(words) = kind.strip_prefix('~') {
        return !matches!(v, Json::Str(_)) || word(words);
    }
    if let Some(kind) = kind.strip_prefix('{').and_then(|k| k.strip_suffix('}')) {
        return matches!(v, Json::Obj(_)) && entries(v).iter().all(|(_, v)| fits(kind, v));
    }
    if let Some((kind, needs)) = kind.split_once('+') {
        let has_them = |v: &Json| needs.split('+').all(|name| v.get(name).is_some());
        let complete = match v {
            Json::Arr(items) => items.iter().all(has_them),
            _ => has_them(v),
        };
        return complete && fits(kind, v);
    }
    let all = |kind: &str| matches!(v, Json::Arr(items) if items.iter().all(|i| fits(kind, i)));
    // As JavaScript has it: one that is too large is no number, and one past its exact ones no integer.
    let number = match v {
        Json::Num(n) => n.parse().ok().filter(|n: &f64| n.is_finite()),
        _ => None,
    };
    let within = |low: f64, high: f64| number.is_some_and(|n| low <= n && n <= high);
    let integer = |low: f64| within(low, MAX_INTEGER) && number.is_some_and(|n| n.fract() == 0.0);
    kind.split('|').any(|kind| match kind {
        "boolean" => matches!(v, Json::Bool(_)),
        "string" => matches!(v, Json::Str(_)),
        "text" => matches!(v, Json::Str(s) if !s.is_empty()),
        "word" => matches!(v, Json::Str(s) if is_word(s)),
        "service" => matches!(v, Json::Str(s) if !s.strip_suffix('*').unwrap_or(s).contains('*')),
        "variable" => matches!(v, Json::Str(s) if is_variable(s)),
        "time" => matches!(v, Json::Str(s) if is_time(s)),
        "url" => matches!(v, Json::Str(s) if s.contains(':') && !s.starts_with(':')),
        "source" => is_one_of(SOURCES, "source", v),
        "pluginDirectory" => v.get("source") == Some(&Json::Str(kind.to_string())),
        "number" => number.is_some(),
        "integer" => integer(-MAX_INTEGER),
        "whole" => integer(0.0),
        "positive" => integer(1.0),
        "rate" => within(0.0, 1.0),
        "fraction" => within(0.0, 1.0) && number != Some(0.0),
        "above0" => number.is_some_and(|n| n > 0.0),
        "object" => matches!(v, Json::Obj(_)),
        "list" => matches!(v, Json::Arr(_)),
        "strings" => all("string"),
        "services" => all("service"),
        "objects" => all("object"),
        _ => true,
    })
}

/// `H:MM` or `HH:MM`, of 24 hours.
fn is_time(s: &str) -> bool {
    let below = |part: &str, digits: std::ops::RangeInclusive<usize>, end: u8| {
        digits.contains(&part.len())
            && part.bytes().all(|b| b.is_ascii_digit())
            && part.parse().is_ok_and(|n: u8| n < end)
    };
    s.split_once(':')
        .is_some_and(|(hour, minute)| below(hour, 1..=2, 24) && below(minute, 2..=2, 60))
}

/// Letters, digits, `-` and `_`.
fn is_word(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// The name of an environment variable.
fn is_variable(s: &str) -> bool {
    s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && s.bytes().next().is_some_and(|b| !b.is_ascii_digit())
}

/// Whether `v` is one of `variants`, by the word in its field `tag`.
fn is_one_of(variants: Variants, tag: &str, v: &Json) -> bool {
    let Some(Json::Str(word)) = v.get(tag) else {
        return false;
    };
    let has = |(field, kind): &(&str, &str)| v.get(field).is_some_and(|v| fits(kind, v));
    let may = |(field, kind): &(&str, &str)| v.get(field).is_none_or(|v| fits(kind, v));
    variants
        .iter()
        .find(|(name, _, _)| name == word)
        .is_some_and(|(_, needs, allows)| needs.iter().all(has) && allows.iter().all(may))
}

/// The setting that going from `before` to `after` sets to something [`rejected`] cannot vouch for: one
/// it doesn't know, or not every rule of. Something that is only taken out is none.
pub fn unclear(before: &Json, after: &Json) -> Option<String> {
    unclear_at("", Some(before), after)
}

fn unclear_at(path: &str, before: Option<&Json>, after: &Json) -> Option<String> {
    if before == Some(after) {
        return None;
    }
    let kind = types()
        .find(|(_, name)| *name == path)
        .map(|(kind, _)| kind);
    let is_parent =
        path.is_empty() || kind.is_some_and(|k| k.contains("object") && !k.contains("objects"));
    if is_parent && path != "env" && !DEEP.contains(&path) {
        return entries(after).into_iter().find_map(|(name, v)| {
            let path = match path {
                "" => name.to_string(),
                _ => format!("{path}.{name}"),
            };
            unclear_at(&path, before.and_then(|b| b.get(name)), v)
        });
    }
    let nested = matches!(after, Json::Obj(_) | Json::Arr(_));
    let unknown = DEEP.contains(&path) || kind.is_none_or(|kind| kind == "any" && nested);
    (unknown && !before.is_some_and(|b| is_within(after, b))).then(|| path.to_string())
}

/// Whether `v` is `whole`, or `whole` with something taken out.
fn is_within(v: &Json, whole: &Json) -> bool {
    match (v, whole) {
        (Json::Obj(_), Json::Obj(_)) => entries(v)
            .into_iter()
            .all(|(key, v)| whole.get(key).is_some_and(|w| is_within(v, w))),
        (Json::Arr(v), Json::Arr(whole)) => {
            // Long ones are not worth the comparison.
            v.len() * whole.len() <= 1 << 16 && v.iter().all(|item| whole.contains(item))
        }
        _ => v == whole,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_listed_type_is_known_and_every_setting_listed_once() {
        let known = [
            "boolean",
            "string",
            "text",
            "variable",
            "time",
            "strings",
            "number",
            "integer",
            "whole",
            "positive",
            "rate",
            "fraction",
            "list",
            "objects",
            "object",
            "source",
            "pluginDirectory",
            "word",
            "services",
            "any",
        ];
        let mut seen = std::collections::BTreeSet::new();
        for (kind, name) in types() {
            let inner = kind.trim_start_matches('{').trim_end_matches(['}', '?']);
            let base = inner.split('+').next().unwrap_or_default();
            let words = inner.starts_with(['=', '~']);
            assert!(
                words || base.split('|').all(|k| known.contains(&k)),
                "{kind}"
            );
            assert!(seen.insert(name), "{name} is listed twice");
        }
        assert!(seen.len() > 150);
        // Every setting the block writes is among them.
        for path in super::super::rules::LISTS
            .iter()
            .chain(super::super::rules::SCALARS)
        {
            // `env` takes any name.
            assert!(seen.contains(path) || path.starts_with("env."), "{path}");
        }
    }

    #[test]
    fn what_makes_it_ignore_the_file_is_named() {
        let why = |text: &str| settings(text).err();
        for (text, what) in [
            ("{", "is not valid JSON"),
            ("{\"a\":1,}", "is not valid JSON"),
            ("// x\n{}", "is not valid JSON"),
            ("[]", "does not hold a JSON object"),
            ("null", "does not hold a JSON object"),
        ] {
            assert_eq!(why(text).as_deref(), Some(what), "{text}");
        }
        let sized = |n: u64| format!("{{\"x\":\"{}\"}}", "y".repeat(n as usize - 8));
        assert_eq!(why(&sized(MAX_BYTES)), None);
        let too_large = why(&sized(MAX_BYTES + 1)).unwrap();
        assert!(too_large.contains("larger"), "{too_large}");
        for (text, name) in [
            (r#"{"verbose":"yes"}"#, "verbose"),
            (r#"{"verbose":null}"#, "verbose"),
            (r#"{"sandbox":{"filesystem":[]}}"#, "sandbox.filesystem"),
            (
                r#"{"permissions":{"defaultMode":"banana"}}"#,
                "permissions.defaultMode",
            ),
            (r#"{"enabledPlugins":{"x@y":5}}"#, "enabledPlugins"),
            (r#"{"hooks":{"PreToolUse":{}}}"#, "hooks"),
            (
                r#"{"hooks":{"PreToolUse":[{"hooks":[{"type":"zz"}]}]}}"#,
                "hooks",
            ),
        ] {
            let got = why(text).unwrap_or_default();
            assert!(got.contains(&format!("`{name}`")), "{text}: {got}");
        }
        // Numbers, times and objects that have the type and still are no such value.
        for (name, takes, not) in [
            (
                "cleanupPeriodDays",
                &["1", "1.0", "1e3", "9007199254740991"][..],
                &[
                    "0",
                    "-1",
                    "1.5",
                    "1e300",
                    "9007199254740993",
                    "1e999",
                    "null",
                ][..],
            ),
            (
                "desktopSessionCleanupPeriodDays",
                &["0", "-0.0", "7"],
                &["-1", "0.5", "\"7\""],
            ),
            (
                "feedbackSurveyRate",
                &["0", "0.05", "1"],
                &["-0.1", "1.01", "1e999"],
            ),
            (
                "skillListingBudgetFraction",
                &["0.5", "1"],
                &["0", "1.5", "true"],
            ),
            (
                "quietHours",
                &[r#"{"start":"22:00","end":"7:05"}"#, "{}"],
                &[
                    r#"{"start":"x"}"#,
                    r#"{"end":"24:00"}"#,
                    r#"{"end":"9:60"}"#,
                    r#"{"end":"9:5"}"#,
                ],
            ),
            (
                "statusLine",
                &[
                    r#"{"type":"command","command":"x","padding":-1.5}"#,
                    r#"{"type":"command","command":"x","other":{}}"#,
                ],
                &[
                    "{}",
                    r#"{"type":"command"}"#,
                    r#"{"command":"x"}"#,
                    r#"{"type":"command","command":"x","padding":1e999}"#,
                ],
            ),
            (
                "spinnerVerbs",
                &[r#"{"mode":"append","verbs":[]}"#],
                &["{}", r#"{"verbs":["x"]}"#, r#"{"mode":"append"}"#],
            ),
            (
                "sandbox",
                &[
                    r#"{"credentials":{"files":[{"path":"~/.x","mode":"deny"}]}}"#,
                    r#"{"ripgrep":{"command":"rg"}}"#,
                    r#"{"network":{"httpProxyPort":1.5}}"#,
                    r#"{"network":{"allowMachLookup":["*","com.x.*","com.x"]}}"#,
                ],
                &[
                    r#"{"credentials":{"files":[{"path":"~/.x"}]}}"#,
                    r#"{"ripgrep":{}}"#,
                    r#"{"network":{"httpProxyPort":1e999}}"#,
                    r#"{"network":{"allowMachLookup":["com.*.x"]}}"#,
                    r#"{"network":{"allowMachLookup":["com.x.**"]}}"#,
                    r#"{"allowNestedUserNamespaces":"x"}"#,
                ],
            ),
            (
                "feedbackDrafts",
                &["null", "\"quiet\""],
                &["\"loud\"", "true"],
            ),
            (
                "permissions",
                &[
                    r#"{"defaultMode":"manual"}"#,
                    r#"{"denyInsteadOfPrompting":true}"#,
                ],
                &[
                    r#"{"defaultMode":"Manual"}"#,
                    r#"{"denyInsteadOfPrompting":"yes"}"#,
                    r#"{"denyInsteadOfPrompting":null}"#,
                ],
            ),
            (
                "defaultView",
                &["\"chat\"", "\"transcript\""],
                &["\"verbose\"", "null", "5"],
            ),
            (
                "skipAutoPermissionPrompt",
                &["null", "true"],
                &["\"yes\"", "1"],
            ),
            (
                "disableDirectMcpSkills",
                &["null", "false"],
                &["\"no\"", "0"],
            ),
            (
                "enabledMcpjsonServers",
                &["\"my-server_1\"", r#"["my server","a.b",""]"#, "[]"],
                &["\"my server\"", "\"a.b\"", "\"\"", "[5]"],
            ),
            (
                "sshConfigs",
                &[
                    "[]",
                    r#"[{"id":"a","name":"b","sshHost":"c","sshPort":-1}]"#,
                ],
                &[
                    "[5]",
                    r#"[{"id":"a","name":"b"}]"#,
                    r#"[{"id":"a","name":"b","sshHost":"c","sshPort":"22"}]"#,
                ],
            ),
            (
                "strictKnownMarketplaces",
                &["null", r#"[{"source":"github","repo":"a/b","ref":"v1"}]"#],
                &[
                    "[{}]",
                    r#"[{"source":"zz"}]"#,
                    r#"[{"source":"github"}]"#,
                    r#"[{"source":"github","repo":"a/b","ref":5}]"#,
                    r#"[{"source":"pluginDirectory"}]"#,
                ],
            ),
            (
                "blockedMarketplaces",
                &[r#"[{"source":"pluginDirectory"}]"#],
                &[r#"[{"source":"archive"}]"#],
            ),
            (
                "extraKnownMarketplaces",
                &["5", r#"{"m":{"source":{"source":"github"}}}"#],
                &[r#"{"m":{"source":{"source":"zz"}}}"#],
            ),
            (
                "allowedMarketplaces",
                &["null", r#"{},"strictKnownMarketplaces":[]"#],
                &["{}", r#"[{}],"strictKnownMarketplaces":null"#],
            ),
        ] {
            for value in takes {
                assert_eq!(
                    why(&format!("{{\"{name}\":{value}}}")),
                    None,
                    "{name}: {value}"
                );
            }
            for value in not {
                let got = why(&format!("{{\"{name}\":{value}}}")).unwrap_or_default();
                assert!(got.contains(&format!("`{name}")), "{name}: {value}: {got}");
            }
        }
        for text in [
            "",
            " \n",
            "\u{feff}{}",
            r#"{"x":1e999,"y":"\ud800","zz":5}"#,
            r#"{"enabledMcpjsonServers":"x","disableArtifact":null}"#,
            r#"{"enabledPlugins":{"x@y":true,"z@y":["1.0"]}}"#,
            r#"{"hooks":{"Stop":[{"hooks":[{"command":"x"}]}],"PreToolUse":[{"hooks":[]}]}}"#,
            r#"{"hooks":{"PreToolUse":[{"matcher":"B","hooks":[{"type":"prompt","prompt":"p"}]}]}}"#,
        ] {
            assert_eq!(why(text), None, "{text}");
        }
    }

    #[test]
    fn what_this_reader_cannot_vouch_for_is_named() {
        let set = |before: &str, after: &str| {
            let doc = |text| json::parse(text).unwrap();
            unclear(&doc(before), &doc(after))
        };
        let files = r#"{"sandbox":{"credentials":{"files":[{"path":"a","mode":"mask"},{"path":"b","mode":"deny"}]}}}"#;
        let one = r#"{"sandbox":{"credentials":{"files":[{"path":"b","mode":"deny"}]}}}"#;
        for (before, after, what) in [
            ("{}", files, Some("sandbox.credentials")),
            (one, files, Some("sandbox.credentials")),
            ("{}", r#"{"hooks":{"Stop":[]}}"#, Some("hooks")),
            ("{}", r#"{"new":{"a":1}}"#, Some("new")),
            ("{}", r#"{"new":"x"}"#, Some("new")),
            (r#"{"new":1}"#, r#"{"new":2}"#, Some("new")),
            ("{}", r#"{"sandbox":{"new":[1]}}"#, Some("sandbox.new")),
            ("{}", r#"{"sandbox":{"new":true}}"#, Some("sandbox.new")),
            ("{}", r#"{"modelPicker":{"a":1}}"#, Some("modelPicker")),
            // What was there, or less of it.
            (files, files, None),
            (files, one, None),
            (files, "{}", None),
            // Known settings, with words and numbers where a wrong one is skipped.
            ("{}", r#"{"model":"x","env":{"A":{"b":[]}}}"#, None),
            ("{}", r#"{"theme":"dark","effortLevel":5}"#, None),
            ("{}", r#"{"worktree":{"location":"../wt"}}"#, None),
            (r#"{"new":1}"#, r#"{"new":1,"theme":"dark"}"#, None),
            (
                "{}",
                r#"{"permissions":{"allow":["Bash(x)"]},"sandbox":{"excludedCommands":["x"]}}"#,
                None,
            ),
            (
                "{}",
                r#"{"statusLine":{"type":"command","command":"x"}}"#,
                None,
            ),
        ] {
            assert_eq!(set(before, after).as_deref(), what, "{before} to {after}");
        }
    }

    #[test]
    fn a_text_is_decoded_as_claude_code_does() {
        let utf16: Vec<u8> = [0xff, 0xfe]
            .into_iter()
            .chain("{\"é\":1}".encode_utf16().flat_map(u16::to_le_bytes))
            .collect();
        assert_eq!(decode(&utf16), "{\"é\":1}");
        assert_eq!(decode(b"\xef\xbb\xbf{}"), "{}");
        assert_eq!(decode(b"{\"\xff\":1}"), "{\"\u{fffd}\":1}");
    }
}

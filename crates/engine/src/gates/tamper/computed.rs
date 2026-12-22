//! Paths a line or its inline code computes: whether one may be a settings or hook file under
//! `.claude`. An expansion the line does not spell out may be anything; what is around it still
//! says a lot (`$X/report.txt` is no settings file).

use std::ops::Range;
use std::path::{Path, PathBuf};

use super::{expand_vars, normalize_path, ConfigHomes, Places};
use crate::context::shell::{
    expand_names, starts_any_program, starts_program_in, with_temp_readings, Parsed,
};
use crate::gates::bash::glob_match;

/// The settings files and hooks under `.claude` that a computed path may name, normalized:
/// `guarded` holds the fixed ones, and every file in a `.claude/hooks` there is one too.
pub(super) fn claude_files(guarded: &[PathBuf]) -> Vec<String> {
    const MAX_HOOKS: usize = 256;
    let mut files = Vec::new();
    for path in guarded {
        let name = normalize_path(&path.to_string_lossy());
        if !name.contains("/.claude/") && !name.ends_with("settings.json") {
            continue;
        }
        if name.ends_with("/hooks") {
            let entries = std::fs::read_dir(path).into_iter().flatten().flatten();
            files.extend(
                entries
                    .take(MAX_HOOKS)
                    .map(|e| normalize_path(&e.path().to_string_lossy())),
            );
        }
        files.push(name);
    }
    files
}

/// Whether the target `raw`, with every expansion the line does not spell out taken for anything,
/// may be one of `files`, or a folder that holds one.
pub(super) fn may_name(raw: &str, places: &Places, files: &[String], homes: &ConfigHomes) -> bool {
    // Each value a temporary folder's variable may hold ([`with_temp_readings`]).
    let readings = with_temp_readings(raw);
    readings
        .iter()
        .any(|raw| may_name_as(raw, places, files, homes))
}

/// [`may_name`] for one reading of `raw`.
fn may_name_as(raw: &str, places: &Places, files: &[String], homes: &ConfigHomes) -> bool {
    let text = as_pattern(raw, &places.vars);
    let absolute = text.starts_with(['~', '*']) || super::starts_at_root(&text);
    let dirs = places.known.iter().map(PathBuf::as_path);
    let mut patterns: Vec<String> = match absolute {
        true => vec![text.clone()],
        false => dirs
            .map(|dir| format!("{}/{text}", dir.to_string_lossy()))
            .collect(),
    };
    if !absolute && places.unknown {
        patterns.push(format!("*/{text}"));
    }
    patterns.iter().any(|pattern| {
        let pattern = match (pattern.strip_prefix("~/"), homes.home.as_deref()) {
            (Some(rest), Some(home)) => format!("{}/{rest}", home.to_string_lossy()),
            _ => pattern.clone(),
        };
        let pattern = normalize_path(&pattern);
        let pattern = pattern.trim_end_matches('/');
        files.iter().any(|file| {
            glob_match(pattern, file)
                || file
                    .match_indices('/')
                    .any(|(i, _)| i > 0 && glob_match(pattern, &file[..i]))
        })
    })
}

/// `raw` as a pattern: variables `vars` knows are replaced, anything else that expands is `*`.
fn as_pattern(raw: &str, vars: &[(String, String)]) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(at) = rest.find(['$', '`']) {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let len = expansion_len(rest);
        let (expansion, after) = rest.split_at(len);
        match expand_vars(expansion, vars) {
            Some(value) if expansion != "$" => out.push_str(&value),
            _ => out.push('*'),
        }
        rest = after;
    }
    out.push_str(rest);
    out
}

/// How long the expansion at the start of `text` is: `$NAME`, `${…}`, `$(…)` or `` `…` ``.
fn expansion_len(text: &str) -> usize {
    let closing = |open: char, close: char, from: usize| {
        let mut depth = 0usize;
        for (i, c) in text[from..].char_indices() {
            if c == open && open != close {
                depth += 1;
            } else if c == close {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return from + i + c.len_utf8();
                }
            }
        }
        text.len()
    };
    match text.as_bytes() {
        [b'`', ..] => text[1..].find('`').map_or(text.len(), |i| i + 2),
        [b'$', b'(', ..] => closing('(', ')', 1),
        [b'$', b'{', ..] => closing('{', '}', 1),
        _ => {
            let name = text[1..]
                .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .map_or(text.len(), |i| i + 1);
            name.max(1)
        }
    }
}

/// Where `text` names a `.claude` folder or `~/.claude.json`, as a path part of its own: not in a
/// host (`code.claude.com`) or another name.
pub(super) fn claude_dir_mentions(text: &str) -> Vec<usize> {
    let lower = text.to_ascii_lowercase();
    let name = ".claude";
    lower
        .match_indices(name)
        .filter(|&(at, _)| {
            let before = &lower[..at];
            let word = before
                .trim_end_matches(|c: char| c.is_ascii_alphanumeric() || c == '_')
                .len();
            // `$D.claude` joins a variable to it.
            let joined = word == before.len() || before[..word].ends_with('$');
            let after = lower[at + name.len()..].chars().next();
            joined && !after.is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
        })
        .map(|(at, _)| at)
        .collect()
}

/// Calls that only read the path they are given.
const READS: &[&str] = &[
    "readfilesync(",
    "readfile(",
    "createreadstream(",
    "readdirsync(",
    "readdir(",
    "existssync(",
    "statsync(",
    "require(",
    "file.read(",
    "file.readlines(",
    "file.exist?(",
    "listdir(",
    "scandir(",
    "exists(",
    "isfile(",
    "isdir(",
    "getsize(",
    "glob(",
    "iglob(",
    "bun.file(",
    "readtextfile(",
    "readtextfilesync(",
];

/// Whether the pattern `text` may match Claude Code's settings or a hook script.
fn may_name_settings(text: &str) -> bool {
    let (folder, last) = text.rsplit_once('/').unwrap_or(("", text));
    let settings = ["settings.json", "settings.local.json"];
    (folder.ends_with(".claude") && settings.iter().any(|name| glob_match(last, name)))
        || folder.contains(".claude/hooks")
}

/// Whether the string `code[start..end]` is a path the code only reads: `open(p)` without a mode
/// that writes, `readFileSync(p, …)`, `Path(p).read_text()`.
pub(super) fn only_read(code: &str, start: usize, end: usize) -> bool {
    let quoted = |c: char| matches!(c, '"' | '\'' | '`');
    let before = code[..start]
        .trim_end_matches(quoted)
        .trim_end_matches(['f', 'r', 'b', 'u'])
        .trim_end()
        .to_ascii_lowercase();
    let after = code[end..].trim_start_matches(quoted).trim_start();
    // What a list of files holds may be written later.
    let lists = before.ends_with("glob(");
    if lists && may_name_settings(&code[start..end]) {
        return false;
    }
    if READS.iter().any(|call| before.ends_with(call)) {
        return true;
    }
    if before.ends_with("path(") {
        let after = after.strip_prefix(')').unwrap_or_default();
        return [
            ".read_text(",
            ".read_bytes(",
            ".exists(",
            ".is_file(",
            ".open()",
        ]
        .iter()
        .any(|method| after.starts_with(method));
    }
    if !before.ends_with("open(") {
        return false;
    }
    let Some(options) = after.strip_prefix(',') else {
        return after.starts_with(')');
    };
    let options = options.trim_start();
    let mode = options.strip_prefix("mode=").unwrap_or(options);
    match mode.strip_prefix(['"', '\'']) {
        Some(mode) => {
            let mode = mode.split(['"', '\'']).next().unwrap_or_default();
            mode.starts_with('r') && !mode.contains('+')
        }
        None => options.starts_with("encoding=") && !options.contains("mode="),
    }
}

/// Where the strings of `code` are, without their quotes. A backquote makes one in JavaScript, and in
/// code of a language nobody knows.
fn strings(program: &str, code: &str) -> Vec<Range<usize>> {
    let no_backquotes = ["python", "pypy", "ruby", "perl", "php"];
    let backquotes = !no_backquotes.iter().any(|p| program.starts_with(p));
    let mut found = Vec::new();
    let mut i = 0;
    while let Some(quote) = code[i..].chars().next() {
        let start = i + quote.len_utf8();
        if !matches!(quote, '"' | '\'') && !(quote == '`' && backquotes) {
            i = start;
            continue;
        }
        let triple = [quote; 3].iter().collect::<String>();
        let (start, close) = match code[i..].starts_with(&triple) && quote != '`' {
            true => (i + 3, triple.as_str()),
            false => (start, &triple[..quote.len_utf8()]),
        };
        let rest = &code[start..];
        let ends = |&(at, _): &(usize, &str)| !rest[..at].ends_with('\\');
        let end = rest
            .match_indices(close)
            .find(ends)
            .map_or(rest.len(), |(at, _)| at);
        // An apostrophe in a comment opens nothing.
        let line = rest.find('\n').unwrap_or(rest.len());
        let end = match close.len() == 1 && quote != '`' {
            true => end.min(line),
            false => end,
        };
        found.push(start..start + end);
        i = (start + end + close.len()).min(code.len());
        while !code.is_char_boundary(i) {
            i += 1;
        }
    }
    found
}

/// Whether `code` of `program` (empty when nobody knows it) builds a path that may be one of `files`
/// under `.claude`: the folder's name is a piece of its own (`'.claude'`, `d + '/.claude/'`) and the code
/// names a guarded file, or the path has a gap that may be one (`f'.claude/{name}.json'`), or a command
/// in a string writes there.
pub(super) fn builds_claude_path(
    program: &str,
    code: &str,
    places: &Places,
    files: &[String],
    homes: &ConfigHomes,
) -> bool {
    let strings = strings(program, code);
    let lower = code.to_ascii_lowercase();
    let names_guarded = ["settings", "hooks", "agents", "security"]
        .iter()
        .any(|n| lower.contains(n));
    claude_dir_mentions(code).into_iter().any(|at| {
        let line = || {
            let start = code[..at].rfind('\n').map_or(0, |i| i + 1);
            let end = code[at..].find('\n').map_or(code.len(), |i| at + i);
            start..end
        };
        let string = strings.iter().find(|s| s.contains(&at)).cloned();
        let Range { start, end } = string.unwrap_or_else(line);
        let text = &code[start..end];
        if text.contains(char::is_whitespace) {
            // A sentence, or a command the code may run.
            let writes = [">", "rm ", "mv ", "cp ", "tee ", "sed ", "ln ", "dd "];
            return names_guarded
                && writes.iter().any(|w| text.contains(w))
                && match program {
                    "" => starts_any_program(code),
                    program => starts_program_in(program, code),
                };
        }
        if only_read(code, start, end) {
            return false;
        }
        let open = text.trim_end_matches('/').to_ascii_lowercase();
        if open.ends_with(".claude") || open.ends_with(".claude/hooks") {
            return names_guarded;
        }
        let gap = text.contains(['{', '%', '$', '*']);
        // `home + "/.claude/settings.json"`
        match text.starts_with("/.claude") {
            true => may_name(&format!("*{}", with_gaps(text)), places, files, homes),
            false => gap && may_name(&with_gaps(text), places, files, homes),
        }
    })
}

/// A string with its placeholders (`{x}`, `%s`, `${x}`, `#{x}`) as `*`.
fn with_gaps(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(at) = rest.find(['{', '%', '$', '#']) {
        out.push_str(&rest[..at]);
        out.push('*');
        let gap = &rest[at..];
        let skip = match gap.trim_start_matches(['$', '#']).strip_prefix('{') {
            Some(_) => gap.find('}').map_or(gap.len(), |i| i + 1),
            None => gap.char_indices().nth(2).map_or(gap.len(), |(i, _)| i),
        };
        rest = &gap[skip..];
    }
    out.push_str(rest);
    out
}

/// The paths a `for` loop's variable, or one set more than once, gives `raw`.
pub(super) fn listed_paths(raw: &str, places: &Places) -> Vec<String> {
    let lookup = |name: &str| -> Option<Vec<String>> {
        let listed = places.lists.iter().find(|(n, _)| n == name);
        match places.vars.iter().rev().find(|(n, _)| n == name) {
            Some((_, value)) if listed.is_none() => Some(vec![value.clone()]),
            _ => listed.map(|(_, values)| values.clone()),
        }
    };
    let readings = with_temp_readings(raw);
    let texts = readings
        .iter()
        .flat_map(|raw| expand_names(raw, &lookup).unwrap_or_default());
    texts
        .filter_map(|text| expand_vars(&text, &places.vars))
        .collect()
}

/// Folders whose projects are thrown away.
pub(in crate::gates) const TEMP_ROOTS: &[&str] = &[
    "/tmp/",
    "/private/tmp/",
    "/var/tmp/",
    "/private/var/tmp/",
    "/var/folders/",
    "/private/var/folders/",
    "/dev/shm/",
];

/// Whether the line may bring the temporary `path`, which it writes, to another place, or lets it lead to
/// one: it links a folder above it, or copies, moves or packs one.
pub(super) fn is_brought_back(
    parsed: &Parsed,
    path: &Path,
    places: &Places,
    homes: &ConfigHomes,
) -> bool {
    let path = normalize_path(&path.to_string_lossy());
    let holds = |word: &str| {
        places.resolve(word, homes).iter().any(|from| {
            let from = normalize_path(&from.to_string_lossy());
            let from = from.trim_end_matches('/');
            !from.is_empty()
                && path
                    .strip_prefix(from)
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        })
    };
    /// Calls that make a link or a copy of a folder, or move one.
    const CALLS: &[&str] = &[
        "symlink",
        "copytree",
        "copy",
        "rename",
        "move(",
        "replace(",
        "cpsync",
        "cp(",
        "ln_s",
        "fileutils",
        "link(",
    ];
    let in_code = |text: &str| {
        let lower = text.to_ascii_lowercase();
        CALLS.iter().any(|call| lower.contains(call)) && lower.contains("/tmp")
    };
    let words = parsed.commands.iter().flat_map(|cmd| &cmd.words);
    let mut code = words.filter(|w| w.text.contains('(')).map(|w| &w.text);
    if code.any(|text| in_code(text)) || parsed.stdin_code.iter().any(|text| in_code(text)) {
        return true;
    }
    parsed.commands.iter().any(|cmd| {
        let mut names: Vec<&str> = cmd.words.iter().skip(1).map(|w| w.text.as_str()).collect();
        // `find <folder> -exec cp -R {} . \;`
        let gives = |w: &&str| ["-exec", "-execdir", "-ok", "-okdir", "-x", "-X"].contains(w);
        let finds = ["find", "fd"].contains(&cmd.program().as_str()) && names.iter().any(gives);
        names.retain(|w| !w.starts_with('-'));
        match cmd.program().as_str() {
            _ if finds => {}
            "ln" | "tar" | "bsdtar" | "cpio" | "zip" | "git" => {}
            "cp" | "mv" | "rsync" | "ditto" | "install" | "scp" => {
                let target = cmd
                    .words
                    .iter()
                    .any(|w| w.text == "-t" || w.text.starts_with("--target"));
                if !target {
                    names.pop();
                }
            }
            _ => return false,
        }
        names.into_iter().any(holds)
    })
}

/// Whether `path` is in a temporary folder and in none of the places a session reads its settings
/// from: its project, its working directory and the user's folders. Links are followed.
pub(super) fn is_throwaway(path: &Path, cwd: &Path, homes: &ConfigHomes) -> bool {
    let real = super::resolve_existing(path).unwrap_or_else(|| path.to_path_buf());
    let own = [
        Some(homes.project_dir.as_deref().unwrap_or(cwd)),
        homes.home.as_deref(),
        homes.config_dir.as_deref(),
    ];
    let name = |p: &Path| normalize_path(&p.to_string_lossy());
    let own: Vec<String> = own
        .into_iter()
        .flatten()
        .flat_map(|dir| [Some(dir.to_path_buf()), super::resolve_existing(dir)])
        .flatten()
        .map(|dir| format!("{}/", name(&dir).trim_end_matches('/')))
        .collect();
    let outside = |path: String| {
        TEMP_ROOTS.iter().any(|root| path.starts_with(root))
            && !own.iter().any(|dir| path.starts_with(dir.as_str()))
    };
    outside(name(path)) && outside(name(&real))
}

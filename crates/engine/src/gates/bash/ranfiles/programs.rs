use std::collections::HashSet;
use std::ops::Range;
use std::path::{Path, PathBuf};

use super::discovery::Kind;
use super::key_use::{last_name, MAKES_A_PATH};
use super::program_imports::{imported_system, imports, statements, Starts, STARTS};
#[cfg(doc)]
use super::source::read_code;
use super::source::{
    changed_after, inside, is_name, offset_of, reassigned, restored, runs_strings, split_top,
    statement_of, text_spans, value_of,
};
#[cfg(doc)]
use super::CliLines;
use crate::gates::envread::calls;
use crate::gates::{envread, secrets};

/// The text the expression `expr`, at `from` in `code`, makes, as far as it is known: a string
/// literal, the key's `path` where the value followed (at `value`) stands, a template or an
/// f-string of known parts, a sum of them, a path made of one ([`MAKES_A_PATH`], `path.join`,
/// `os.homedir()`), or a variable the code gave one. None for anything else.
fn rebuilt_text(
    code: &str,
    from: usize,
    expr: &str,
    value: (usize, usize),
    path: &str,
    depth: u8,
) -> Option<String> {
    let from = from + (expr.len() - expr.trim_start().len());
    let expr = expr.trim();
    if expr.is_empty() || depth > 6 {
        return None;
    }
    if from == value.0 && from + expr.len() == value.1 {
        return Some(path.to_string());
    }
    let sum = split_top(expr, '+');
    if sum.len() > 1 {
        let parts = sum
            .iter()
            .map(|(at, part)| rebuilt_text(code, from + at, part, value, path, depth + 1));
        return parts.collect();
    }
    // The script's own path and folder, for [`CliLines`] to put in place.
    match expr {
        "__filename" | "__file__" | "import.meta.url" | "import.meta.filename" => {
            return Some(SCRIPT.to_string())
        }
        "__dirname" | "import.meta.dirname" => return Some(format!("{SCRIPT}/..")),
        _ => {}
    }
    // pathlib's `Path(__file__).parent / 'app'`, `.resolve()`, `.absolute()`.
    let parts = split_top(expr, '/');
    if parts.len() > 1 {
        let parts = parts
            .iter()
            .map(|(at, part)| rebuilt_text(code, from + at, part, value, path, depth + 1));
        return Some(parts.collect::<Option<Vec<_>>>()?.join("/"));
    }
    for (suffix, up) in [(".parent", "/.."), (".resolve()", ""), (".absolute()", "")] {
        if let Some(of) = expr.strip_suffix(suffix) {
            let made = rebuilt_text(code, from, of, value, path, depth + 1)?;
            return Some(format!("{made}{up}"));
        }
    }
    let quoted = expr.find(['\'', '"', '`']);
    let prefix = quoted.map_or(expr, |at| &expr[..at]);
    if let Some(at) = quoted.filter(|_| prefix.chars().all(|c| "fFrRuUbB".contains(c))) {
        let body = &expr[at..];
        let quote = body.chars().next()?;
        if body.len() < 2 || !body.ends_with(quote) {
            return None;
        }
        let inner = &body[1..body.len() - 1];
        let filled = quote == '`' || prefix.contains(['f', 'F']);
        let start = from + at + 1;
        return filled_text(code, start, inner, quote == '`', filled, value, path, depth);
    }
    if is_name(expr) {
        let given = value_of(code, expr, from)?;
        if reassigned(code, expr, from) || changed_after(code, expr, offset_of(code, given)?, from)
        {
            return None;
        }
        let given = statement_of(given.trim_start());
        return rebuilt_text(code, offset_of(code, given)?, given, value, path, depth + 1);
    }
    let open = expr.find('(')?;
    let inner = expr.strip_suffix(')')?.get(open + 1..)?;
    let at = from + open + 1;
    let args = split_top(inner, ',');
    let arg = |(start, part): &(usize, &str)| {
        rebuilt_text(code, at + start, part, value, path, depth + 1)
    };
    match last_name(expr[..open].trim()) {
        "homedir" | "home" if inner.trim().is_empty() => Some("~".to_string()),
        "join" => {
            let parts: Vec<String> = args.iter().map(arg).collect::<Option<_>>()?;
            Some(parts.join("/").replace("//", "/"))
        }
        // Node's `path.resolve(__dirname, '..')`: a part from the root starts over.
        "resolve" if args.len() > 1 => {
            let parts: Vec<String> = args.iter().map(arg).collect::<Option<_>>()?;
            let rooted = |part: &String| part.starts_with(['/', '~']) || part.contains(SCRIPT);
            let from_root = parts.iter().rposition(rooted).unwrap_or(0);
            Some(parts[from_root..].join("/").replace("//", "/"))
        }
        "dirname" => Some(format!("{}/..", arg(args.first()?)?)),
        "fileURLToPath" => arg(args.first()?),
        name if MAKES_A_PATH.contains(&name) => arg(args.first()?),
        _ => None,
    }
}

/// The file code typed on a line counts as read from: Node's `[eval]` in the folder the line runs
/// in, whose `__dirname` is that folder. Python's `-c` code has no `__file__`.
pub(super) fn typed_file(python: bool, dir: &Path) -> Vec<(Range<usize>, PathBuf)> {
    match python {
        true => Vec::new(),
        false => vec![(0..usize::MAX, dir.join("[eval]"))],
    }
}

/// What stands for the path of the file the code is read from, in a rebuilt line or folder
/// ([`rebuilt_text`]): `__filename`, `__file__`, `import.meta.url`; its folder is that path's
/// parent (`__dirname`, `os.path.dirname(__file__)`). [`CliLines`] puts the file's path in place.
pub(super) const SCRIPT: &str = "\u{0}script\u{0}";

/// The `rebuilt` line and the folders it runs in, the session's `dir` and the one the code names,
/// with the path of the file of `files` the start is in for [`SCRIPT`]; None when that is not known.
pub(super) fn placed_in(
    rebuilt: &Rebuilt,
    dir: &Path,
    files: &[(Range<usize>, PathBuf)],
) -> Option<(String, Vec<PathBuf>)> {
    let file = files
        .iter()
        .find(|(range, _)| range.contains(&rebuilt.at))
        .map(|(_, file)| file.as_path());
    let line = with_script(&rebuilt.line, file)?;
    let mut folders = vec![dir.to_path_buf()];
    if let Some(folder) = &rebuilt.folder {
        let folder = script_folder(folder, file)?;
        folders.push(crate::adapt::lexical(&dir.join(folder)));
    }
    Some((line, folders))
}

/// The lines that the programs `code` starts run, as far as they are known, whatever they are
/// given ([`program_starts`]).
pub(super) fn started_lines(code: &str, kind: Kind) -> Vec<Rebuilt> {
    let mut lines: Vec<Rebuilt> = program_starts(code, kind)
        .into_iter()
        .filter_map(|(_, rebuilt)| rebuilt)
        .collect();
    // Code that runs strings as code ([`runs_strings`]): the programs its strings start, read
    // after it, with its imports.
    if runs_strings(code, kind) {
        let (comments, texts) = text_spans(code, kind);
        let strings = texts.iter().filter(|span| !comments.contains(span));
        let strings: Vec<String> = strings.map(|span| restored(&code[span.clone()])).collect();
        let all = format!("{code}\n{}", strings.join("\n"));
        let found = program_starts(&all, kind).into_iter();
        let found = found.filter(|(span, _)| span.start > code.len());
        lines.extend(found.filter_map(|(_, rebuilt)| rebuilt));
    }
    lines
}

/// Every program start of `code`, where it stands and the line it runs rebuilt whatever it is given
/// ([`rebuilt_line`], [`rebuilt_template`]), None where that line is not known: every call that
/// starts one ([`Starts`]) and every command of zx's or Bun's `$`.
pub(super) fn program_starts(code: &str, kind: Kind) -> Vec<(Range<usize>, Option<Rebuilt>)> {
    let (comments, texts) = text_spans(code, kind);
    let statements = statements(code);
    let imported = imports(code, &statements);
    let starts = Starts::of(&imported).with_templates(code, &texts, kind, &imported, &statements);
    let none = usize::MAX;
    let mut found: Vec<(Range<usize>, Option<Rebuilt>)> = starts
        .templates
        .iter()
        .map(|(range, command)| {
            let rebuilt = rebuilt_template(code, command, none, none, "");
            (range.start.saturating_sub(1)..range.end + 1, rebuilt)
        })
        .collect();
    let named: HashSet<&str> = STARTS
        .iter()
        .flat_map(|(_, functions)| functions.iter().copied())
        .chain(starts.functions.iter().map(|(local, ..)| *local))
        .collect();
    let part = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$');
    for (open, _) in code.match_indices('(') {
        let before = &code[..open];
        let name = &before[before.trim_end_matches(part).len()..];
        if !named.contains(name)
            || secrets::in_spans(&texts, open)
            || secrets::in_spans(&comments, open)
        {
            continue;
        }
        let brackets = calls::around(code, open + 1);
        let Some(call) = brackets
            .first()
            .filter(|call| call.start + call.function.len() == open)
        else {
            continue;
        };
        if starts.runs(code, call, kind) {
            let span = call.start..call.start + call.text.len();
            found.push((span, rebuilt_line(code, call, none, none, "")));
        }
    }
    found
}

/// Whether code other than its known program starts calls something that may start one: a name
/// of [`STARTS`] on something else, or another library's (`shell.exec(…)`, `fork(…)`, `sh(…)`).
pub(super) fn starts_elsewhere(code: &str) -> bool {
    const OTHERS: &[&str] = &[
        "fork",
        "exec",
        "execSync",
        "spawn",
        "spawnSync",
        "system",
        "popen",
        "Popen",
        "run",
        "call",
        "sh",
        "shell",
        "command",
        "Command",
        "execCommand",
        "runCommand",
        "Worker",
        "startfile",
    ];
    let part = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$');
    code.match_indices('(').any(|(open, _)| {
        let before = code[..open].trim_end_matches([' ', '\t']);
        let name = &before[before.trim_end_matches(part).len()..];
        OTHERS.contains(&name)
            || STARTS
                .iter()
                .any(|(_, functions)| functions.contains(&name))
    })
}

/// Whether code other than its program starts may change a file one reads (`Anchor.toml`, the
/// CLI's config): a write ([`crate::gates::envwrite::code_writes`]), a copy, a move, a link or a
/// removal.
pub(super) fn changes_files(code: &str) -> bool {
    const CHANGES: &[&str] = &[
        "copyfile",
        "copy2",
        "copytree",
        "cpsync",
        "fs.cp(",
        "symlink",
        "hardlink",
        "link(",
        "linksync",
        "rename",
        "unlink",
        "rmsync",
        "rmdir",
        "touch(",
        "truncate",
        ".replace(",
        "move(",
        "chmod",
    ];
    let lower = code.to_ascii_lowercase();
    crate::gates::envwrite::code_writes(code) || CHANGES.iter().any(|change| lower.contains(change))
}

/// `text` with the path `file` of the code's file in place of [`SCRIPT`]; None when it holds
/// [`SCRIPT`] and no file is known (`python3 -c`, which has no `__file__`).
fn with_script(text: &str, file: Option<&Path>) -> Option<String> {
    if !text.contains(SCRIPT) {
        return Some(text.to_string());
    }
    Some(text.replace(SCRIPT, &file?.to_string_lossy()))
}

/// The folder `folder` names with the code's file `file` in place of [`SCRIPT`] ([`with_script`]),
/// what stands before it dropped: that path starts at the root.
fn script_folder(folder: &Path, file: Option<&Path>) -> Option<PathBuf> {
    let text = folder.to_string_lossy();
    match text.find(SCRIPT) {
        None => Some(folder.to_path_buf()),
        Some(at) => with_script(&text[at..], file).map(PathBuf::from),
    }
}

/// [`rebuilt_text`] of a string's `inner` text, which starts at `start` of `code`: as it is, or
/// with each value put into it (`filled`: `${…}` of a template, `js`, or `{…}` of an f-string)
/// known.
#[allow(clippy::too_many_arguments)]
fn filled_text(
    code: &str,
    start: usize,
    inner: &str,
    js: bool,
    filled: bool,
    value: (usize, usize),
    path: &str,
    depth: u8,
) -> Option<String> {
    if inner.contains(['\\', '\u{E000}']) {
        return None;
    }
    if !filled {
        return Some(restored(inner));
    }
    let open = if js { "${" } else { "{" };
    let (mut text, mut rest, mut at) = (String::new(), inner, start);
    while let Some(i) = rest.find(open) {
        if !js && rest[i..].starts_with("{{") {
            return None;
        }
        text.push_str(&restored(&rest[..i]));
        let from = i + open.len();
        let close = from + rest[from..].find('}')?;
        let made = rebuilt_text(code, at + from, &rest[from..close], value, path, depth + 1)?;
        text.push_str(&made);
        at += close + 1;
        rest = &rest[close + 1..];
    }
    if !js && rest.contains('}') {
        return None;
    }
    text.push_str(&restored(rest));
    Some(text)
}

/// The value of the member `key` of the object literal `object` (`{ key: [...] }`, or `{ key }`,
/// which a variable of that name gives), with where it starts in `object`.
fn member_of<'t>(object: &'t str, key: &str) -> Option<(usize, &'t str)> {
    let lead = object.len() - object.trim_start().len();
    let inner = object.trim().strip_prefix('{')?.strip_suffix('}')?;
    split_top(inner, ',').into_iter().find_map(|(at, member)| {
        let start = lead + 1 + at + (member.len() - member.trim_start().len());
        let member = member.trim();
        if member == key {
            return Some((start, member));
        }
        let given = member.strip_prefix(key)?.trim_start().strip_prefix(':')?;
        Some((start + member.len() - given.len(), given))
    })
}

/// The words of the list literal `list` at `from` of `code` (`['solana', 'balance', p]`), or of
/// the one a variable of that name was given, each known ([`rebuilt_text`]).
fn list_words(
    code: &str,
    from: usize,
    list: &str,
    value: (usize, usize),
    path: &str,
) -> Option<Vec<String>> {
    let from = from + (list.len() - list.trim_start().len());
    let list = list.trim();
    if let Some(words) = split_words(code, from, list, value, path) {
        return Some(words);
    }
    if is_name(list) {
        let given = value_of(code, list, from)?;
        if reassigned(code, list, from) || changed_after(code, list, offset_of(code, given)?, from)
        {
            return None;
        }
        let given = statement_of(given.trim_start());
        return list_words(code, offset_of(code, given)?, given, value, path);
    }
    let inner = list.strip_prefix('[')?.strip_suffix(']')?;
    let items = split_top(inner, ',');
    let items = items.iter().filter(|(_, item)| !item.trim().is_empty());
    items
        .map(|(at, item)| rebuilt_text(code, from + 1 + at, item, value, path, 0))
        .collect()
}

/// Whether `text` makes a list of the words of a literal ([`split_words`]).
fn is_split(text: &str) -> bool {
    let text = text.trim();
    text.starts_with("shlex.split(") || SPLITS.iter().any(|split| text.ends_with(split))
}

/// The calls on a string that make a list of its words: on whitespace, on a space, and on runs of
/// either (`.split(/ +/)`, `.split(/\s+/)`, which [`read_code`] keeps as a split on spaces).
const SPLITS: &[&str] = &[
    ".split()",
    ".split(' ')",
    ".split(\" \")",
    ".split(/ +/)",
    ".split(/\\s+/)",
];

/// The words of a list that a literal makes, as far as it is known ([`rebuilt_text`]):
/// `'a b'.split()`, `'a b'.split(' ')` and `shlex.split('a b')`, at `from` of `code`. None for any
/// other list.
fn split_words(
    code: &str,
    from: usize,
    expr: &str,
    value: (usize, usize),
    path: &str,
) -> Option<Vec<String>> {
    let lead = expr.len() - expr.trim_start().len();
    let text = expr.trim();
    if let Some(inner) = text
        .strip_prefix("shlex.split(")
        .and_then(|inner| inner.strip_suffix(')'))
    {
        let line = rebuilt_text(
            code,
            from + lead + "shlex.split(".len(),
            inner,
            value,
            path,
            0,
        )?;
        return shlex_words(&line);
    }
    let literal = SPLITS.iter().find_map(|split| text.strip_suffix(split))?;
    let line = rebuilt_text(code, from + lead, literal, value, path, 0)?;
    Some(line.split_whitespace().map(str::to_string).collect())
}

/// The words of `line` as Python's `shlex.split` makes them: quotes kept together and removed, a
/// backslash taking the next character. None for a quote left open.
fn shlex_words(line: &str) -> Option<Vec<String>> {
    let (mut words, mut word, mut quote, mut any) = (Vec::new(), String::new(), None, false);
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match quote {
            Some(q) if c == q => quote = None,
            Some('"') if c == '\\' => word.extend(chars.next()),
            Some(_) => word.push(c),
            None => match c {
                '\'' | '"' => {
                    quote = Some(c);
                    any = true;
                }
                '\\' => {
                    word.extend(chars.next());
                    any = true;
                }
                c if c.is_whitespace() => {
                    if any || !word.is_empty() {
                        words.push(std::mem::take(&mut word));
                    }
                    any = false;
                }
                c => word.push(c),
            },
        }
    }
    if quote.is_some() {
        return None;
    }
    if any || !word.is_empty() {
        words.push(word);
    }
    Some(words)
}

/// Words of a command line, quoted where they hold more than plain characters.
fn shell_words(words: &[String]) -> String {
    let plain = |word: &str| {
        !word.is_empty()
            && word
                .chars()
                .all(|c| c.is_alphanumeric() || "-_./~=:@%+,".contains(c))
    };
    let quoted = words.iter().map(|word| match plain(word) {
        true => word.clone(),
        false => format!("'{}'", word.replace('\'', r"'\''")),
    });
    quoted.collect::<Vec<_>>().join(" ")
}

/// A program's command line rebuilt as typed ([`rebuilt_line`], [`rebuilt_template`]), and the
/// folder it runs in where the code names one (`cwd='../app'`, `os.chdir('../app')`).
pub(super) struct Rebuilt {
    pub(super) line: String,
    folder: Option<PathBuf>,
    /// Where the start is in the code, for the file it is in ([`CliLines`]).
    at: usize,
    /// The environment the program gets is known: the code changes none ([`env_changed`]), and what
    /// the start gives it is known ([`environment_of`]), on the line as its assignments.
    pub(super) known_env: bool,
}

/// How the arguments of a program start give the line it runs, by the function it calls.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Form {
    /// The line, or a list of its words, first (`execSync(line)`, `subprocess.run([...])`).
    First,
    /// The program, then a list of its arguments or options that hold one
    /// (`spawn('solana', [...])`, `new Deno.Command('solana', { args })`).
    ProgramThenList,
    /// The program, then each argument (`asyncio.create_subprocess_exec('solana', 'balance')`).
    ProgramThenEach,
    /// A module Node runs, then a list of its arguments (`fork('up.js', [...])`): `node up.js …`.
    NodeModule,
    /// Not rebuilt: `os.execv`, `os.spawnl` and the like, whose words start with the program's
    /// own name or a mode.
    Other,
}

/// The [`Form`] of a program start that calls `function`.
fn form_of(function: &str) -> Form {
    let name = function.rsplit('.').next().unwrap_or(function);
    match name {
        "spawn" | "spawnSync" | "execFile" | "execFileSync" | "execa" | "execaSync" | "Command" => {
            Form::ProgramThenList
        }
        "create_subprocess_exec" => Form::ProgramThenEach,
        "fork" => Form::NodeModule,
        "exec" | "execSync" | "execaCommand" | "execaCommandSync" => Form::First,
        _ if ["exec", "spawn", "posix_spawn"]
            .iter()
            .any(|start| name.starts_with(start)) =>
        {
            Form::Other
        }
        _ => Form::First,
    }
}

/// The command line that the program start `call` of `code` runs, rebuilt as it would be typed,
/// with the key's `path` where the value followed (at `at..end`) stands: a list of words
/// (`subprocess.run(['solana', 'balance', '--keypair', p])`, `spawn('npx', ['solana', …])`,
/// `new Deno.Command('solana', { args: [...] })`, `Deno.run({ cmd: [...] })`) or all of a line
/// given at once (`execSync('solana balance --keypair ' + p)`, `shell=True`), in the folder its
/// options or a change of folder before it name ([`folder_of`]). None when a part of it is not
/// known, a list the code changes before the start included ([`changed_after`]).
pub(super) fn rebuilt_line(
    code: &str,
    call: &calls::Bracket,
    at: usize,
    end: usize,
    path: &str,
) -> Option<Rebuilt> {
    let value = (at, end);
    let form = form_of(call.function);
    if form == Form::Other {
        return None;
    }
    let open = call.start + call.function.len();
    let close = call.start + call.text.len();
    let inner = code
        .get(open..close)?
        .strip_prefix('(')?
        .strip_suffix(')')?;
    let from = open + 1;
    let args = split_top(inner, ',');
    let (first_at, first) = *args.first()?;
    let rest = &args[1..];
    // A list, also through a variable given one (`cmd = ['solana', …]; run(cmd)`).
    let named_list = is_name(first.trim())
        && value_of(code, first.trim(), from + first_at).is_some_and(|given| {
            let given = statement_of(given.trim_start());
            given.starts_with('[') || is_split(given)
        });
    let listed = first.trim_start().starts_with('[') || named_list || is_split(first);
    let (mut words, options) = if listed {
        (list_words(code, from + first_at, first, value, path)?, rest)
    } else if first.trim_start().starts_with('{') {
        let (at, cmd) = member_of(first, "cmd")?;
        let words = list_words(code, from + first_at + at, cmd, value, path)?;
        (words, &args[..])
    } else {
        let mut words = vec![rebuilt_text(code, from + first_at, first, value, path, 0)?];
        match (form, rest.first()) {
            (Form::ProgramThenEach, _) => {
                for &(at, arg) in rest {
                    let arg_text = arg.trim();
                    if arg_text.starts_with("**") || keyword_value(arg, "").is_some() {
                        break;
                    }
                    words.push(rebuilt_text(code, from + at, arg, value, path, 0)?);
                }
            }
            (Form::ProgramThenList | Form::NodeModule, Some(&(at, second))) => {
                words.extend(arguments_of(code, from + at, second, value, path)?);
            }
            _ => {}
        }
        if form == Form::NodeModule {
            words.insert(0, "node".to_string());
        }
        (words, rest)
    };
    let line = match words.len() {
        // The line given at once, or the program alone.
        1 => words.remove(0),
        _ if says_shell(code, from, options) => words.join(" "),
        _ => shell_words(&words),
    };
    let folder = folder_of(code, call.start, from, options, value, path)?;
    // The variables the start gives it, as the line's assignments (`HOME=/x solana …`).
    let set = environment_of(code, from, options, value, path);
    let known_env = set.is_some() && !env_changed(code);
    let line = match set.unwrap_or_default() {
        set if set.is_empty() => line,
        set => format!("{} {line}", set.join(" ")),
    };
    Some(Rebuilt {
        line,
        folder,
        at: call.start,
        known_env,
    })
}

/// The variables a program start's `options` give it (`env={**os.environ, 'HOME': h}`,
/// `{ env: { ...process.env, RUST_LOG: 'info' } }`), as assignments before its line
/// (`HOME=/x`). Empty for none or the code's own environment; None when one is not known.
fn environment_of(
    code: &str,
    from: usize,
    options: &[(usize, &str)],
    value: (usize, usize),
    path: &str,
) -> Option<Vec<String>> {
    for &(at, option) in options {
        let given = match keyword_value(option, "env") {
            Some((offset, env)) => Some((from + at + offset, env)),
            None => match given_as(code, from + at, option)? {
                Given::Object(object_at, object) => match member_of(object, "env") {
                    Some((member, env)) => Some((object_at + member, env)),
                    None if spreads(object) => return None,
                    None => None,
                },
                _ => None,
            },
        };
        let Some((at, env)) = given else {
            continue;
        };
        let lead = env.len() - env.trim_start().len();
        let env = env.trim();
        if OWN_ENVIRONMENT.contains(&env) {
            return Some(Vec::new());
        }
        let object = match given_as(code, at + lead, env)? {
            Given::Object(_, object) => object,
            _ => return None,
        };
        let start = offset_of(code, object)? + 1;
        let inner = object.strip_prefix('{')?.strip_suffix('}')?;
        let mut set = Vec::new();
        for (member_at, member) in split_top(inner, ',') {
            let text = member.trim();
            if text.is_empty() {
                continue;
            }
            let spread = text.strip_prefix("...").or_else(|| text.strip_prefix("**"));
            if let Some(spread) = spread {
                if !OWN_ENVIRONMENT.contains(&spread.trim()) {
                    return None;
                }
                continue;
            }
            let (key, given) =
                split_top(text, ':')
                    .into_iter()
                    .fold((None, None), |found, part| match found {
                        (None, _) => (Some(part), None),
                        (key, None) => (key, Some(part)),
                        found => found,
                    });
            let (_, key) = key?;
            let (given_at, given) = given?;
            let key = key.trim().trim_matches(['\'', '"', '`']);
            if !is_name(key) {
                return None;
            }
            let lead = member.len() - member.trim_start().len();
            let made = rebuilt_text(
                code,
                start + member_at + lead + given_at,
                given,
                value,
                path,
                0,
            )?;
            set.push(format!("{key}={}", shell_words(&[made])));
        }
        return Some(set);
    }
    Some(Vec::new())
}

/// The code's own environment, which a program it starts gets anyway.
const OWN_ENVIRONMENT: &[&str] = &["process.env", "os.environ", "Deno.env.toObject()"];

/// Whether the code may change its own environment, which the programs it starts get: it loads an
/// env file (`dotenv`, `process.loadEnvFile(…)`) or calls `putenv`, or it does more with an
/// environment (`process.env`, `os.environ`, `Deno.env`, or a name `env` or `environ`) than read
/// its members or give all of it to a program: a value given to it or to a member of it
/// (`process.env.URL ??= …`, `environ['URL'] = …`), a method that changes it (`.update(…)`,
/// `.set(…)`), a call of it (`` $`…`.env(…) ``), `delete` or `del`, or all of it given to a name or
/// a function (`e = process.env`, `Object.assign(process.env, …)`).
fn env_changed(code: &str) -> bool {
    const LOADS: &[&str] = &["dotenv", "loadEnvFile", "putenv", "unsetenv", "setenv"];
    const CHANGES: &[&str] = &[
        "update",
        "setdefault",
        "pop",
        "popitem",
        "clear",
        "set",
        "delete",
        "__setitem__",
        "__delitem__",
    ];
    const ASSIGNS: &[&str] = &[
        "=", "+=", "-=", "*=", "/=", "%=", "|=", "&=", "^=", "||=", "&&=", "??=", "<<=", ">>=",
        "**=", "//=",
    ];
    if LOADS.iter().any(|load| code.contains(load)) {
        return true;
    }
    let part = |c: char| c.is_alphanumeric() || c == '_' || c == '$';
    ["env", "environ", "environb"].iter().any(|name| {
        code.match_indices(name).any(|(found, _)| {
            let (before, after) = (&code[..found], &code[found + name.len()..]);
            if before.ends_with(part) || after.starts_with(part) {
                return false;
            }
            // The members it reads (`.URL`, `['URL']`, `?.URL`), the last one's name.
            let (mut rest, mut members, mut last) = (after, 0, "");
            loop {
                if let Some(next) = rest.strip_prefix("?.").or_else(|| rest.strip_prefix('.')) {
                    let end = next.find(|c: char| !part(c)).unwrap_or(next.len());
                    if end == 0 {
                        break;
                    }
                    (last, rest, members) = (&next[..end], &next[end..], members + 1);
                } else if rest.starts_with('[') {
                    let Some(close) = rest.find(']') else {
                        return true;
                    };
                    (last, rest, members) = ("", &rest[close + 1..], members + 1);
                } else {
                    break;
                }
            }
            let rest = rest.trim_start_matches([' ', '\t']);
            let assigned = ASSIGNS.iter().any(|op| rest.starts_with(op))
                && !rest.starts_with("==")
                && !rest.starts_with("=>");
            // What it is a member of (`process.`, `os.`), and what stands before all of it.
            let member = before.ends_with('.');
            let head = before
                .trim_end_matches(|c: char| part(c) || c == '.')
                .trim_end();
            if head.ends_with("delete") || head.ends_with("del") {
                return true;
            }
            if members > 0 {
                return assigned || (CHANGES.contains(&last) && rest.starts_with('('));
            }
            if assigned || rest.starts_with('(') {
                return member;
            }
            // All of it: spread, or given to a program (`env=os.environ`, `env: process.env`), it
            // is read; given to a name or a function it may change there.
            let all_of = member || *name != "env";
            let given =
                head.ends_with(['(', ',']) || (head.ends_with('=') && !head.ends_with("=="));
            let option = head
                .strip_suffix('=')
                .map(str::trim_end)
                .is_some_and(|key| {
                    key.strip_suffix("env")
                        .is_some_and(|before| before.trim_end().ends_with(['(', ',']))
                });
            all_of && given && !option
        })
    })
}

/// The arguments the second argument of a program start that takes the program first gives
/// (`spawn('solana', args)`): a list, also through a variable given one, or options holding one
/// (`{ args: [...] }`); none for options without one or a callback. None when it is not known.
fn arguments_of(
    code: &str,
    at: usize,
    second: &str,
    value: (usize, usize),
    path: &str,
) -> Option<Vec<String>> {
    if is_split(second) {
        return list_words(code, at, second, value, path);
    }
    match given_as(code, at, second)? {
        Given::List => list_words(code, at, second, value, path),
        Given::Object(object_at, object) => match member_of(object, "args") {
            Some((member, list)) => list_words(code, object_at + member, list, value, path),
            None if spreads(object) => None,
            None => Some(Vec::new()),
        },
        Given::Function => Some(Vec::new()),
        Given::Plain => None,
    }
}

/// What an argument of a program start after its first is, as far as the code tells
/// ([`given_as`]).
enum Given<'c> {
    /// An object literal, written there or given to a variable of that name, and where it starts.
    Object(usize, &'c str),
    /// A list, written there or given to a variable of that name.
    List,
    /// A function: a callback.
    Function,
    /// A keyword argument, or a literal string, number or boolean.
    Plain,
}

/// What the argument `option` at `at` of `code` is ([`Given`]). None when it is not known: a call,
/// a member of something, a spread (`...opts`, `**kwargs`), or a variable whose value the code does
/// not show or changes before the start ([`changed_after`]).
fn given_as<'c>(code: &'c str, at: usize, option: &'c str) -> Option<Given<'c>> {
    const PLAIN: &[&str] = &[
        "True",
        "False",
        "None",
        "true",
        "false",
        "null",
        "undefined",
    ];
    let lead = option.len() - option.trim_start().len();
    let text = option.trim();
    if text.starts_with('{') {
        return Some(Given::Object(at + lead, text));
    }
    if text.starts_with('[') {
        return Some(Given::List);
    }
    if is_function(text) {
        return Some(Given::Function);
    }
    if text.starts_with("**") || text.starts_with("...") {
        return None;
    }
    let literal =
        text.starts_with(['\'', '"', '`']) || text.parse::<f64>().is_ok() || PLAIN.contains(&text);
    if literal || keyword_value(option, "").is_some() {
        return Some(Given::Plain);
    }
    if !is_name(text) {
        return None;
    }
    let Some(given) = value_of(code, text, at + lead) else {
        // A function of the code's own (`exec(line, done)`) is a callback.
        let declared = [format!("function {text}("), format!("def {text}(")];
        return declared
            .iter()
            .any(|declared| code.contains(declared.as_str()))
            .then_some(Given::Function);
    };
    let given = statement_of(given.trim_start()).trim_end();
    let start = offset_of(code, given)?;
    if reassigned(code, text, at + lead) || changed_after(code, text, start, at + lead) {
        return None;
    }
    if given.starts_with('{') {
        Some(Given::Object(start, given))
    } else if given.starts_with('[') || is_split(given) {
        Some(Given::List)
    } else {
        is_function(given).then_some(Given::Function)
    }
}

/// Whether the expression `text` is a function: `function …`, `async …`, `lambda …`, an arrow.
fn is_function(text: &str) -> bool {
    let arrow = text.find("=>").is_some_and(|at| {
        let head = text[..at].trim();
        is_name(head) || (head.starts_with('(') && head.ends_with(')'))
    });
    arrow
        || ["function", "async", "lambda"]
            .iter()
            .any(|word| text.starts_with(word))
}

/// Whether the object literal `object` spreads another into itself (`{ ...opts }`).
fn spreads(object: &str) -> bool {
    let inner = object.trim().trim_start_matches('{').trim_end_matches('}');
    split_top(inner, ',')
        .iter()
        .any(|(_, member)| member.trim_start().starts_with("..."))
}

/// The value of the keyword argument `key` (`cwd='../app'`; any keyword for an empty `key`) that
/// `option` is, with where the value starts in it.
fn keyword_value<'o>(option: &'o str, key: &str) -> Option<(usize, &'o str)> {
    let text = option.trim_start();
    let name_end = text
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(text.len());
    let name = &text[..name_end];
    if name.is_empty() || !(key.is_empty() || name == key) {
        return None;
    }
    let after = text[name_end..].trim_start();
    let given = after
        .strip_prefix('=')
        .filter(|given| !given.starts_with('='))?;
    Some((option.len() - given.len(), given))
}

/// Whether a program start's `options` run its words through a shell (`shell=True`,
/// `{ shell: true }`); options not known count.
fn says_shell(code: &str, from: usize, options: &[(usize, &str)]) -> bool {
    let truthy = |value: &str| {
        !matches!(
            value.trim(),
            "False" | "false" | "None" | "null" | "undefined" | "0" | "''" | "\"\""
        )
    };
    options.iter().any(|&(at, option)| {
        if let Some((_, given)) = keyword_value(option, "shell") {
            return truthy(given);
        }
        match given_as(code, from + at, option) {
            Some(Given::Object(_, object)) => {
                member_of(object, "shell").is_some_and(|(_, given)| truthy(given))
            }
            Some(_) => false,
            None => true,
        }
    })
}

/// The folder a program the code starts at `start` runs in, where the code names one: the last
/// changes of folder before it ([`changed_folder`]), and a `cwd` among its `options` (`cwd='../app'`,
/// `{ cwd: '../app' }`, at `from` in `code`) from there. `Some(None)` for the session's own; None
/// when it is not known (a `cwd` not known, options not known or spreading others).
fn folder_of(
    code: &str,
    start: usize,
    from: usize,
    options: &[(usize, &str)],
    value: (usize, usize),
    path: &str,
) -> Option<Option<PathBuf>> {
    let base = changed_folder(code, start, value, path)?;
    for &(at, option) in options {
        let named = match keyword_value(option, "cwd") {
            Some((given, folder)) => Some((from + at + given, folder)),
            None => match given_as(code, from + at, option)? {
                Given::Object(object_at, object) => match member_of(object, "cwd") {
                    Some((member, folder)) => Some((object_at + member, folder)),
                    None if spreads(object) => return None,
                    None => None,
                },
                _ => None,
            },
        };
        if let Some((at, folder)) = named {
            let folder = folder_text(code, at, folder, value, path)?;
            return Some(match (base, folder) {
                (Some(base), Some(folder)) => Some(base.join(folder)),
                (base, folder) => folder.or(base),
            });
        }
    }
    Some(base)
}

/// The folder that the changes of folder before `start` in `code` leave (`os.chdir('../app')`,
/// `process.chdir(…)`, `Deno.chdir(…)`, zx's `cd(…)` and `$.cwd = …`), each from the one
/// before, wherever they stand (in a branch, or a comment, too: the session's folder is judged
/// beside it). `Some(None)` for none; None when one is not known.
fn changed_folder(
    code: &str,
    start: usize,
    value: (usize, usize),
    path: &str,
) -> Option<Option<PathBuf>> {
    let before = code.get(..start)?;
    let mut changes: Vec<(usize, &str)> = Vec::new();
    for (found, _) in before
        .match_indices("chdir(")
        .chain(before.match_indices("cd("))
    {
        let open = found + before[found..].find('(')? + 1;
        // `os.chdir(`, `process.chdir(`, `chdir(` imported by name, zx's `cd(`; not `abcd(`.
        let named = before[..found]
            .chars()
            .next_back()
            .is_none_or(|c| !(c.is_alphanumeric() || c == '_'));
        if named {
            changes.push((open, inside(code, open)?));
        }
    }
    for (found, _) in before.match_indices("$.cwd") {
        let after = &before[found + "$.cwd".len()..];
        let given = after.trim_start().strip_prefix('=');
        if let Some(given) = given.filter(|given| !given.starts_with('=')) {
            let given = statement_of(given);
            changes.push((offset_of(code, given)?, given));
        }
    }
    changes.sort_by_key(|(at, _)| *at);
    let mut folder: Option<PathBuf> = None;
    for (at, given) in changes {
        if let Some(named) = folder_text(code, at, given, value, path)? {
            folder = Some(match folder {
                Some(folder) => folder.join(named),
                None => named,
            });
        }
    }
    Some(folder)
}

/// The folder the expression `folder` at `at` of `code` names ([`rebuilt_text`]), `~` for the home
/// folder. `Some(None)` for the current one (`None`, `process.cwd()`); None when it is not known.
fn folder_text(
    code: &str,
    at: usize,
    folder: &str,
    value: (usize, usize),
    path: &str,
) -> Option<Option<PathBuf>> {
    const CURRENT: &[&str] = &[
        "None",
        "null",
        "undefined",
        "process.cwd()",
        "os.getcwd()",
        "Deno.cwd()",
        "os.curdir",
    ];
    if CURRENT.contains(&folder.trim()) {
        return Some(None);
    }
    let text = rebuilt_text(code, at, folder, value, path, 0)?;
    let home = || std::env::var_os("HOME").map(PathBuf::from);
    let named = match text.strip_prefix('~') {
        Some("") => home()?,
        Some(rest) if rest.starts_with('/') => home()?.join(rest.trim_start_matches('/')),
        _ => PathBuf::from(text),
    };
    Some(Some(named))
}

/// The command line a template of zx's or Bun's `$` runs (`command`, a part of `code`), rebuilt
/// with the key's `path` where the value followed (at `at..end`) stands, each value put into it
/// known. None otherwise.
pub(super) fn rebuilt_template(
    code: &str,
    command: &str,
    at: usize,
    end: usize,
    path: &str,
) -> Option<Rebuilt> {
    let start = offset_of(code, command)?;
    let line = filled_text(code, start, command, true, true, (at, end), path, 0)?;
    let mut folder = changed_folder(code, start, (at, end), path)?;
    // Bun's `` $`…`.cwd('../app') ``.
    let after = code.get(start + command.len() + 1..).unwrap_or_default();
    if let Some(rest) = after.strip_prefix(".cwd(") {
        let open = offset_of(code, rest)?;
        let named = folder_text(code, open, inside(code, open)?, (at, end), path)?;
        folder = match (folder, named) {
            (Some(base), Some(named)) => Some(base.join(named)),
            (base, named) => named.or(base),
        };
    }
    Some(Rebuilt {
        line,
        folder,
        at: start,
        known_env: !env_changed(code),
    })
}

/// Whether code may send something away: a network client ([`envread::code_reaches_network`]),
/// one imported by name, or a program it runs (zx's or Bun's `$`, Deno's `Deno.Command` and
/// `Deno.run` too).
pub(super) fn may_send(text: &str) -> bool {
    const MORE: &[&str] = &[
        "requests",
        "subprocess",
        "os.system",
        "popen",
        "child_process",
        "execsync",
        "spawn",
        "undici",
        "$`",
        "'zx",
        "\"zx",
        "'bun'",
        "\"bun\"",
        "bun.$",
        "deno.command",
        "deno.run",
    ];
    let lower = text.to_ascii_lowercase();
    envread::code_reaches_network(text)
        || MORE.iter().any(|m| lower.contains(m))
        || imported_system(text)
}

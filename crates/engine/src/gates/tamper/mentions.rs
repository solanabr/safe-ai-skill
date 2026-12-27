//! Arguments that are text to the program that gets them: a search pattern, a commit message, a
//! filter, code that starts no program. A `|` or a blank in one starts no command, so the checks
//! that read a line as text get it as one word. A file a program opens is no text, nor is a filter or
//! code that writes a file or runs a program.

use std::borrow::Cow;
use std::ops::Range;

use super::{inert_command, Heredoc, LineTexts, Stdin};
use crate::context::shell::{self, Parsed, SimpleCommand, Word};

/// Where a program takes text.
struct Texts {
    programs: &'static [&'static str],
    /// Options with text for a value (`grep -e x`, `--grep=x`, `-Gx`).
    text: &'static [&'static str],
    /// Options with another value, which is no operand.
    other: &'static [&'static str],
    /// Options with a name and a text (`jq --arg n x`).
    pairs: &'static [&'static str],
    /// Its first operand is text, unless one of these is given.
    first: Option<&'static [&'static str]>,
}

const TEXTS: &[Texts] = &[
    Texts {
        programs: &["grep", "egrep", "fgrep", "zgrep"],
        text: &["-e", "--regexp"],
        other: &[
            "-A",
            "-B",
            "-C",
            "-D",
            "-d",
            "-f",
            "-m",
            "--after-context",
            "--before-context",
            "--binary-files",
            "--context",
            "--devices",
            "--directories",
            "--exclude",
            "--exclude-dir",
            "--exclude-from",
            "--file",
            "--include",
            "--label",
            "--max-count",
        ],
        pairs: &[],
        first: Some(&["-e", "--regexp", "-f", "--file"]),
    },
    Texts {
        programs: &["rg", "ag", "ack"],
        text: &["-e", "--regexp"],
        other: &[
            "-A",
            "-B",
            "-C",
            "-E",
            "-M",
            "-T",
            "-d",
            "-f",
            "-g",
            "-j",
            "-m",
            "-r",
            "-t",
            "--after-context",
            "--before-context",
            "--color",
            "--colors",
            "--context",
            "--encoding",
            "--file",
            "--glob",
            "--iglob",
            "--ignore-file",
            "--max-columns",
            "--max-count",
            "--max-depth",
            "--max-filesize",
            "--replace",
            "--sort",
            "--sortr",
            "--threads",
            "--type",
            "--type-add",
            "--type-not",
        ],
        pairs: &[],
        first: Some(&["-e", "--regexp", "-f", "--file", "--files", "--type-list"]),
    },
    Texts {
        programs: &["sed", "gsed"],
        text: &["-e", "--expression"],
        other: &["-f", "-l", "--file", "--line-length"],
        pairs: &[],
        first: Some(&["-e", "--expression", "-f", "--file"]),
    },
    Texts {
        programs: &["awk", "gawk", "mawk", "nawk"],
        text: &[],
        other: &["-F", "-f", "-v", "--field-separator", "--file", "--assign"],
        pairs: &[],
        first: Some(&["-f", "--file"]),
    },
    Texts {
        programs: &["jq"],
        text: &[],
        other: &["-L", "-f", "--from-file", "--indent"],
        pairs: &["--arg", "--argjson"],
        first: Some(&["-f", "--from-file", "--slurpfile", "--rawfile"]),
    },
    Texts {
        programs: &["yq"],
        text: &[],
        other: &[
            "-I",
            "-o",
            "-p",
            "--indent",
            "--input-format",
            "--output-format",
        ],
        pairs: &[],
        first: Some(&["--from-file"]),
    },
    Texts {
        programs: &["git"],
        text: &[
            "-G",
            "-S",
            "-m",
            "--after",
            "--author",
            "--before",
            "--committer",
            "--date",
            "--format",
            "--grep",
            "--message",
            "--pretty",
            "--since",
            "--trailer",
            "--until",
        ],
        other: &[],
        pairs: &[],
        first: None,
    },
    Texts {
        programs: &["git grep"],
        text: &["-e"],
        other: &[
            "-A",
            "-B",
            "-C",
            "-f",
            "-m",
            "--max-count",
            "--max-depth",
            "--threads",
        ],
        pairs: &[],
        first: Some(&["-e", "-f"]),
    },
    Texts {
        programs: &["gh"],
        // `-R owner/name` is a repository, whatever its name.
        text: &[
            "-R",
            "-S",
            "-T",
            "-b",
            "-c",
            "-d",
            "-l",
            "-n",
            "-q",
            "-s",
            "-t",
            "--body",
            "--comment",
            "--description",
            "--jq",
            "--label",
            "--notes",
            "--repo",
            "--search",
            "--subject",
            "--template",
            "--title",
        ],
        other: &["-F", "-f", "-D"],
        pairs: &[],
        first: None,
    },
    Texts {
        programs: &["gh search"],
        text: &["-q", "--jq", "--template"],
        other: &["--json", "--limit", "--repo", "--owner", "-L"],
        pairs: &[],
        first: Some(&[]),
    },
];

impl Texts {
    /// The words of `cmd` that are text, by index, each with the part that is. Not one with a substitution in
    /// it, which runs.
    fn of(cmd: &SimpleCommand) -> Vec<(usize, &str)> {
        let mut found = Texts::with_substitutions(cmd);
        found.retain(|(i, _)| !substitutes(&cmd.words[*i]));
        found
    }

    /// [`Texts::of`], with those that hold a substitution.
    fn with_substitutions(cmd: &SimpleCommand) -> Vec<(usize, &str)> {
        // `./grep` is another program, `/usr/bin/grep` is not.
        const BIN: &[&str] = &[
            "/bin/",
            "/usr/bin/",
            "/usr/local/bin/",
            "/opt/homebrew/bin/",
        ];
        let plain = |w: &Word| {
            let name = BIN
                .iter()
                .find_map(|d| w.text.strip_prefix(d))
                .unwrap_or(&w.text);
            !w.dynamic && !name.contains(['/', '\\'])
        };
        if !cmd.words.first().is_some_and(plain) {
            return Vec::new();
        }
        let program = cmd.program();
        let mut from = 1;
        let name = match program.as_str() {
            "git" | "gh" if !inert_command(cmd) => return Vec::new(),
            "git" | "gh" => {
                let sub = ["grep", "search"];
                let at = cmd
                    .words
                    .iter()
                    .position(|w| sub.contains(&w.text.as_str()));
                // `git -C app grep x`, `gh search issues x`
                from = at.map_or(1, |at| at + 1 + usize::from(program == "gh"));
                match at {
                    Some(at) if at < 4 => format!("{program} {}", cmd.words[at].text),
                    _ => program,
                }
            }
            _ => program,
        };
        let Some(row) = TEXTS.iter().find(|t| t.programs.contains(&name.as_str())) else {
            return Vec::new();
        };
        let mut found = row.walk(&cmd.words, from);
        found.retain(|(_, text)| !acts(&name, text));
        found
    }

    fn walk<'w>(&self, words: &'w [Word], from: usize) -> Vec<(usize, &'w str)> {
        let mut found = Vec::new();
        let is = |options: &[&str], name: &str| options.contains(&name);
        let given = |w: &Word| {
            self.first
                .is_none_or(|f| is(f, w.text.split('=').next().unwrap_or("")))
        };
        let mut first = self.first.is_some() && !words.iter().any(given);
        let mut i = from;
        while let Some(word) = words.get(i).map(|w| w.text.as_str()) {
            i += 1;
            let Some(option) = word.strip_prefix('-').filter(|o| !o.is_empty()) else {
                // `sed -i '' …`, `yq eval …`
                let skipped = word.is_empty() || matches!(word, "e" | "eval" | "ea" | "eval-all");
                if first && !skipped {
                    found.push((i - 1, word));
                    first = false;
                }
                continue;
            };
            if word == "--" {
                if first {
                    found.extend(words.get(i).map(|w| (i, w.text.as_str())));
                }
                break;
            }
            if option.starts_with('-') {
                let (name, value) = word
                    .split_once('=')
                    .map_or((word, None), |(n, v)| (n, Some(v)));
                let (text, other) = (is(self.text, name), is(self.other, name));
                match value {
                    Some(value) if text => found.push((i - 1, value)),
                    Some(_) => {}
                    None if text => {
                        found.extend(words.get(i).map(|w| (i, w.text.as_str())));
                        i += 1;
                    }
                    None if is(self.pairs, name) => {
                        found.extend(words.get(i + 1).map(|w| (i + 1, w.text.as_str())));
                        i += 2;
                    }
                    None => i += usize::from(other),
                }
                continue;
            }
            // `-rnB3`, `-am "x"`, `-Gx`
            for (at, letter) in option.char_indices() {
                let name = format!("-{letter}");
                let (text, other) = (is(self.text, &name), is(self.other, &name));
                if !text && !other {
                    continue;
                }
                let rest = &option[at + letter.len_utf8()..];
                let value = match rest.is_empty() {
                    true => words.get(i).map(|w| (i, w.text.as_str())),
                    false => Some((i - 1, rest)),
                };
                i += usize::from(rest.is_empty());
                found.extend(value.filter(|_| text));
                break;
            }
        }
        found
    }
}

/// Whether the filter `text` of `program` writes or opens a file or runs a program.
pub(super) fn acts(program: &str, text: &str) -> bool {
    match program {
        "sed" | "gsed" => sed_acts(text),
        // `print > "file"`, `print | "cmd"`, `"cmd" | getline`
        "awk" | "gawk" | "mawk" | "nawk" => {
            let prints = text.split_once("print");
            shell::starts_program_in("awk", text)
                || text.contains("getline")
                || prints.is_some_and(|(_, rest)| rest.contains(['>', '|']))
        }
        "yq" => text.contains("load"),
        _ => false,
    }
}

/// Whether a sed script writes a file or runs a program. One that can't be read does.
fn sed_acts(script: &str) -> bool {
    let script: Vec<char> = script.chars().collect();
    sed_command(&script, false).unwrap_or(true)
}

/// Whether a sed script can print or write a file that it names, or run a program.
pub(super) fn sed_opens(script: &str) -> bool {
    let script: Vec<char> = script.chars().collect();
    sed_command(&with_numbers(&script), true).unwrap_or(true)
}

/// A sed script with a number for each `$(…)` and `${X}` in it: what the shell puts there is a line or a word,
/// and what prints it is judged by itself. `\$` is the `$` of a script in double quotes.
fn with_numbers(script: &[char]) -> Vec<char> {
    let mut text = Vec::with_capacity(script.len());
    let mut balanced = true;
    let mut at = 0;
    while let Some(&c) = script.get(at) {
        let name = |c: &char| c.is_ascii_alphanumeric() || *c == '_';
        let end = match (c, script.get(at + 1)) {
            ('\\', Some(&next)) => {
                text.extend((next != '$').then_some(c));
                text.push(next);
                at += 2;
                continue;
            }
            ('$', Some('(')) if balanced => {
                let end = shell::code_end(script, at + 2);
                balanced = end.is_some();
                end
            }
            ('$', Some('{')) => {
                let length = script[at + 2..].iter().take_while(|c| name(c)).count();
                Some(at + 2 + length).filter(|end| script.get(*end) == Some(&'}'))
            }
            _ => None,
        };
        text.push(if end.is_some() { '1' } else { c });
        at = end.unwrap_or(at) + 1;
    }
    text
}

/// Whether `script` has one of `w f`, `s/a/b/w f`, `s/a/b/e` and `e`, or with `reads` of `r f` and `R f`.
/// `None` when it can't be read.
fn sed_command(script: &[char], reads: bool) -> Option<bool> {
    let at = |i: usize| script.get(i).copied();
    let line_end = |i: usize| {
        (i..script.len())
            .find(|&i| script[i] == '\n')
            .unwrap_or(script.len())
    };
    // The index after the next `end` that is not escaped.
    let past = |mut i: usize, end: char| loop {
        match at(i)? {
            '\\' => i += 2,
            c if c == end => return Some(i + 1),
            _ => i += 1,
        }
    };
    let mut i = 0;
    while let Some(c) = at(i) {
        i = match c {
            c if c.is_whitespace() || c.is_ascii_digit() || ";{}!,$~+IM".contains(c) => i + 1,
            '/' => past(i + 1, '/')?,
            '\\' => past(i + 2, at(i + 1)?)?,
            's' | 'y' => {
                let end = at(i + 1)?;
                let mut i = past(past(i + 2, end)?, end)?;
                while let Some(flag) = at(i).filter(|f| !matches!(f, ';' | '}' | '\n')) {
                    if c == 's' && matches!(flag, 'w' | 'e') {
                        return Some(true);
                    }
                    i += 1;
                }
                i
            }
            'w' | 'W' | 'e' => return Some(true),
            'r' | 'R' if reads => return Some(true),
            '#' | 'r' | 'R' | 'a' | 'i' | 'c' => line_end(i),
            ':' | 'b' | 't' | 'T' => (i..script.len())
                .find(|&i| matches!(script[i], ';' | '\n' | '}'))
                .unwrap_or(script.len()),
            'd' | 'D' | 'g' | 'G' | 'h' | 'H' | 'x' | 'n' | 'N' | 'p' | 'P' | 'z' | '=' | 'F'
            | 'l' | 'q' | 'Q' => i + 1,
            _ => return None,
        };
    }
    Some(false)
}

/// `command` with the text arguments of its searches, `git` and `gh` as single words.
pub(super) fn without_patterns(command: &str) -> Cow<'_, str> {
    let parsed = shell::parse(command);
    if !readable(&parsed) {
        return Cow::Borrowed(command);
    }
    let printed = prints_what_may_run(&parsed);
    let texts = parsed.commands.iter().filter(|cmd| !starts_filter(cmd));
    let texts = texts.filter(|cmd| !printed || !prints_its_text(cmd));
    let texts = texts.flat_map(Texts::of).map(|(_, text)| text.to_string());
    let left_out = parsed.commands.iter().flat_map(left_out);
    replace(command, texts.chain(left_out).collect())
}

/// The words of `cmd` that are text to its program and open no file: a pattern, a filter, a `sed` script with
/// no `r`, `w` or `e` in it. What a substitution in one runs is a command of its own. Not one that `cmd` has
/// twice, which may be a file too (`grep key key`).
pub(super) fn only_text(cmd: &SimpleCommand) -> Vec<&str> {
    let sed = matches!(cmd.program().as_str(), "sed" | "gsed");
    let once = |text: &str| cmd.words.iter().filter(|w| w.text == text).count() == 1;
    let texts = Texts::with_substitutions(cmd).into_iter();
    let texts = texts.map(|(_, text)| text);
    texts
        .filter(|text| once(text) && !(sed && sed_opens(text)))
        .collect()
}

/// Whether `cmd` may print the text it is given, not only look for it: `sed 's/x/y/'`, `git log --format=x`.
fn prints_its_text(cmd: &SimpleCommand) -> bool {
    const PRINTS: &[&str] = &["--format", "--jq", "--pretty", "--template", "-q", "-t"];
    match cmd.program().as_str() {
        "grep" | "egrep" | "fgrep" | "zgrep" | "rg" | "ag" | "ack" => false,
        "git" | "gh" => {
            let mut options = cmd.words.iter().map(|w| w.text.split('=').next());
            options.any(|name| name.is_some_and(|name| PRINTS.contains(&name)))
        }
        _ => true,
    }
}

/// Whether the line may run what it prints into a file: one it runs, or any that a script it runs may read.
fn prints_what_may_run(parsed: &Parsed) -> bool {
    let into = |cmd: &SimpleCommand| {
        let words = || cmd.words.iter().skip(1).map(|w| w.text.as_str());
        let in_place = |word: &str| word.starts_with("-i") || word.starts_with("--in-place");
        match cmd.program().as_str() {
            "tee" | "sponge" | "dd" => true,
            "sed" | "gsed" | "yq" => words().any(in_place),
            _ => false,
        }
    };
    let writers = || parsed.commands.iter().filter(|cmd| into(cmd));
    // The files among a writer's words.
    let files = |cmd: &'_ SimpleCommand| -> Vec<String> {
        let texts: Vec<usize> = Texts::of(cmd).into_iter().map(|(at, _)| at).collect();
        let words = cmd.words.iter().enumerate().skip(1);
        let words = words.filter(|(at, word)| !texts.contains(at) && !word.text.is_empty());
        let words = words.map(|(_, word)| word.text.clone());
        words.filter(|word| !word.starts_with('-')).collect()
    };
    let edited = || writers().flat_map(files).any(|file| may_run(parsed, &file));
    let scripted = parsed.commands.iter().any(|cmd| given_file(cmd).is_some());
    let written = || parsed.output_files.iter().any(|file| may_run(parsed, file));
    let kept = |file: &String| !NO_FILE.contains(&file.as_str());
    match scripted {
        true => writers().next().is_some() || parsed.output_files.iter().any(kept),
        false => written() || edited(),
    }
}

/// What a finder leaves out by a name or a path (`find . -not -path './x/*'`): it hands none of that
/// on. What it does hand on is the find reader's ([`crate::gates::finddelete`]).
fn left_out(cmd: &SimpleCommand) -> Vec<String> {
    const TESTS: &[&str] = &[
        "-path",
        "-ipath",
        "-wholename",
        "-iwholename",
        "-name",
        "-iname",
    ];
    if crate::gates::finddelete::Finder::read(cmd).is_none() {
        return Vec::new();
    }
    let not = |w: &Word| matches!(w.text.as_str(), "-not" | "!" | "\\!");
    let tests = cmd.words.windows(3).filter(|w| {
        not(&w[0]) && TESTS.contains(&w[1].text.as_str()) && w[2].quoted && !w[2].dynamic
    });
    tests.map(|w| w[2].text.clone()).collect()
}

/// `rg --pre x`
fn starts_filter(cmd: &SimpleCommand) -> bool {
    cmd.program() == "rg" && cmd.words.iter().any(|w| w.text.starts_with("--pre"))
}

/// [`without_patterns`], the messages of `git` and `gh`, and the code of interpreters when it starts no
/// program.
pub(super) fn without_text(command: &str) -> String {
    let command = without_patterns(command);
    let parsed = shell::parse(&command);
    if !readable(&parsed) {
        return command.into_owned();
    }
    let quiet = quiet_texts(&command, &parsed, true);
    let command = without_bodies(&command, &quiet);
    let mut texts: Vec<String> = quiet;
    for cmd in &shell::parse(&command).commands {
        if let Some(at) = shell::interpreter_at(&cmd.words) {
            let program = shell::base_name(&cmd.words[at].text);
            let code = cmd
                .words
                .iter()
                .skip(at + 1)
                .filter(|w| w.quoted && !w.dynamic);
            let code = code.filter(|w| !shell::starts_program_in(&program, &w.text));
            texts.extend(code.map(|w| w.text.clone()));
        }
    }
    replace(&command, texts).into_owned()
}

/// Programs that pass on what they read, or take it for text.
const PASSES_ON: &[&str] = &[
    "cat",
    "tee",
    "grep",
    "egrep",
    "fgrep",
    "rg",
    "sed",
    "awk",
    "jq",
    "yq",
    "wc",
    "head",
    "tail",
    "sort",
    "uniq",
    "tr",
    "cut",
    "nl",
    "column",
    "fold",
    "less",
    "more",
    "pbcopy",
    "xclip",
    "wl-copy",
    "shasum",
    "sha256sum",
    "md5",
    "md5sum",
];

/// Whether `cmd` only passes on what it reads, or takes it for text ([`PASSES_ON`]).
pub(super) fn passes_on(cmd: &SimpleCommand) -> bool {
    let program = cmd.program();
    let acts = |w: &Word| acts(&program, &w.text);
    PASSES_ON.contains(&program.as_str()) && !cmd.words.iter().skip(1).any(acts)
}

/// Programs that run what is in files of these names, or of any name.
const RUNS_FILES: &[(&[&str], &[&str])] = &[
    (&["make", "gmake"], &["makefile", "gnumakefile"]),
    (&["just"], &["justfile", ".justfile"]),
    (&["task"], &["taskfile.yml", "taskfile.yaml"]),
    (&["npm", "npx", "pnpm", "yarn", "bun"], &["package.json"]),
    (&["cargo"], &["build.rs"]),
    (&["crontab", "at", "batch", "launchctl", "systemctl"], &[]),
];

/// What the line `command` only writes, prints or passes on as text ([`quiet_texts`]), but for code: that may
/// open or delete a file.
pub(super) fn only_written(command: &str, parsed: &Parsed) -> Vec<String> {
    match readable(parsed) {
        true => quiet_texts(command, parsed, false),
        false => Vec::new(),
    }
}

/// What a line only writes, prints or passes on as text: a message for `git` or `gh`, with `code` that of an
/// interpreter that starts no program, what `echo`, `printf` or a here-document puts into a file that
/// the line does not run.
fn quiet_texts(command: &str, parsed: &Parsed, code: bool) -> Vec<String> {
    let line = LineTexts::read(command, parsed, &[]);
    let interpreter = |cmd: &SimpleCommand| {
        let at = shell::interpreter_at(&cmd.words)?;
        Some(shell::base_name(&cmd.words[at].text))
    };
    let message =
        |cmd: &SimpleCommand| matches!(cmd.program().as_str(), "git" | "gh") && inert_command(cmd);
    let mut texts: Vec<String> = Vec::new();
    // What is only passed on or written, when nothing on the line may run it.
    let mut passed: Vec<String> = Vec::new();
    let mut run: Vec<String> = Vec::new();
    let mut runs_printed = line.stdin.is_empty();
    let mut files: Vec<&str> = line.redirects.iter().map(|(f, _)| f.as_str()).collect();
    for (cmd, stdin) in parsed.commands.iter().zip(&line.stdin) {
        let Some(text) = stdin.text() else {
            runs_printed |= matches!(stdin, Stdin::Unread) && !message(cmd) && !passes_on(cmd);
            continue;
        };
        let quiet = code && interpreter(cmd).is_some_and(|p| !shell::starts_program_in(&p, text));
        if cmd.program() == "tee" {
            files.extend(cmd.words.iter().skip(1).map(|w| w.text.as_str()));
        }
        match (message(cmd) || quiet, passes_on(cmd)) {
            (true, _) => texts.push(text.to_string()),
            (_, true) => passed.push(text.to_string()),
            _ => {
                runs_printed = true;
                run.push(text.to_string());
            }
        }
    }
    for cmd in &parsed.commands {
        let words = cmd.words.iter().skip(1);
        if message(cmd) {
            texts.extend(words.filter_map(|w| written_in(&w.text)));
        } else if matches!(cmd.program().as_str(), "echo" | "printf") {
            passed.extend(
                words
                    .filter(|w| w.quoted && !substitutes(w))
                    .map(|w| w.text.clone()),
            );
        } else if cmd.program() == "for" {
            passed.extend(printed_values(command, parsed, cmd));
        }
    }
    files.retain(|file| may_run(parsed, file));
    runs_printed |= !files.is_empty() && !(code && is_quiet_code(parsed, &files, &passed));
    if !runs_printed {
        texts.extend(passed);
    }
    texts.retain(|text| !run.iter().any(|r| r.contains(text.trim_end())));
    texts
}

/// Whether the `files` a line writes and may run are code in other languages that starts no program: an
/// edit script and the interpreter that runs it. The line writes `texts`.
fn is_quiet_code(parsed: &Parsed, files: &[&str], texts: &[String]) -> bool {
    let for_shell = |text: &String| {
        let first = text.lines().next().unwrap_or_default();
        let mut words = first
            .strip_prefix("#!")
            .unwrap_or_default()
            .split_whitespace();
        words.any(|word| word.ends_with("sh"))
    };
    let quiet = |file: &&str| {
        let name = shell::base_name(file);
        let starts = |text| shell::starts_program_in_file(&name, text);
        texts.iter().all(|text| starts(text) == Some(false))
    };
    parsed.runs_only_code(files) && !texts.iter().any(for_shell) && files.iter().all(quiet)
}

/// What keeps nothing that is written to it.
const NO_FILE: &[&str] = &["/dev/null", "/dev/stdout", "/dev/stderr"];

/// Whether something may run what a line writes to `file`: the line itself ([`Parsed::may_run`]), or the
/// system later, by itself. A document is no program, whatever else names it.
pub(super) fn may_run(parsed: &Parsed, file: &str) -> bool {
    /// What documents and data end in.
    const DOCUMENTS: &[&str] = &[
        "adoc", "csv", "html", "json", "jsonl", "log", "markdown", "md", "mdx", "rst", "svg",
        "toml", "tsv", "txt", "xml", "yaml", "yml",
    ];
    /// Where a file runs by itself.
    const RUN_BY_THEMSELVES: &[&str] = &[
        "/cron",
        "/systemd/",
        "/launchagents/",
        "/launchdaemons/",
        "/profile.d/",
        "/init.d/",
        "/rc.d/",
        ".git/hooks",
        ".husky/",
        "/autostart/",
        ".zshrc",
        ".zshenv",
        ".zprofile",
        ".bashrc",
        ".bash_profile",
        ".profile",
        ".envrc",
    ];
    if NO_FILE.contains(&file) {
        return false;
    }
    let name = shell::base_name(file);
    let builds = RUNS_FILES.iter().any(|(by, files)| {
        (files.is_empty() || files.contains(&name.as_str()))
            && parsed
                .commands
                .iter()
                .any(|cmd| by.contains(&cmd.program().as_str()))
    });
    let container = name.starts_with("dockerfile") || name.starts_with("containerfile");
    let document = container
        || name.ends_with(".dockerfile")
        || name
            .rsplit_once('.')
            .is_some_and(|(_, ext)| DOCUMENTS.contains(&ext));
    let lower = file.to_ascii_lowercase();
    builds
        || RUN_BY_THEMSELVES.iter().any(|place| lower.contains(place))
        || (!document && parsed.may_run(file))
}

/// Whether the shell runs a command to make the word.
fn substitutes(w: &Word) -> bool {
    w.dynamic && (w.text.contains('`') || w.text.contains("$("))
}

/// The values of the loop `cmd` (`for NAME in …`) that the line only prints, as [`quiet_texts`]
/// takes what `echo` and `printf` print: its quoted words that substitute nothing, when the line
/// expands `$NAME` only in the arguments of an `echo`, or of a `printf` that sets no variable, and
/// has no substitution that could keep what they print, nor a zsh expansion flag.
fn printed_values(command: &str, parsed: &Parsed, cmd: &SimpleCommand) -> Vec<String> {
    let [_, name, list, values @ ..] = cmd.words.as_slice() else {
        return Vec::new();
    };
    let plain = |c: char| c.is_ascii_alphanumeric() || c == '_';
    if list.text != "in" || list.quoted || name.quoted || !name.text.chars().all(plain) {
        return Vec::new();
    }
    // A substitution, or a zsh expansion flag the count below does not read (`${=L}`, `${(e)L}`).
    let open = ["$(", "`", "<(", ">(", "${(", "${=", "${~", "${^"];
    if open.iter().any(|s| command.contains(s)) {
        return Vec::new();
    }
    let expansions = |text: &str| {
        let after = text.match_indices('$').map(|(at, _)| &text[at + 1..]);
        let after = after.map(|rest| match rest.strip_prefix('{') {
            Some(inner) => inner.trim_start_matches(['!', '#']),
            None => rest,
        });
        after
            .filter_map(|rest| rest.strip_prefix(name.text.as_str()))
            .filter(|rest| !rest.starts_with(plain))
            .count()
    };
    let printer = |c: &SimpleCommand| match c.program().as_str() {
        "echo" => true,
        "printf" => !c.words.iter().skip(1).any(|w| w.text == "-v"),
        _ => false,
    };
    let printed: usize = parsed
        .commands
        .iter()
        .filter(|c| printer(c))
        .flat_map(|c| c.words.iter().skip(1))
        .map(|w| expansions(&w.text))
        .sum();
    if expansions(command) != printed {
        return Vec::new();
    }
    values
        .iter()
        .filter(|w| w.quoted && !substitutes(w))
        .map(|w| w.text.clone())
        .collect()
}

/// The text of `$(cat <<'EOF' …)`.
fn written_in(word: &str) -> Option<String> {
    let inner = word.strip_prefix("$(")?.trim_start().strip_prefix("cat")?;
    let at = inner.len() - inner.trim_start().len();
    let opens = inner[at..].starts_with("<<") && !inner[at..].starts_with("<<<");
    let (mut heredoc, _) = opens.then(|| Heredoc::open(inner, at))?;
    let end = heredoc.read(inner, inner.find('\n')? + 1);
    (heredoc.literal && inner[end..].trim() == ")").then_some(heredoc.body)
}

/// `command` with the bodies of its here-documents that are one of the texts `quiet` as single words:
/// when each here-document with that text is one.
fn without_bodies(command: &str, quiet: &[String]) -> String {
    let bodies = bodies(command);
    let mut out = command.to_string();
    for (at, body) in bodies.iter().rev() {
        let same = |text: &String| text.trim_end() == body.trim_end();
        let as_text = quiet.iter().filter(|t| same(t)).count();
        if as_text > 0 && as_text >= bodies.iter().filter(|(_, b)| same(b)).count() {
            out.replace_range(at.clone(), &format!("{}\n", joined(body.trim_end())));
        }
    }
    out
}

/// Where the bodies of the here-documents in `command` are, also inside `$( … )`. Quotes are not read: a
/// `<<` in a string opens one too, whose delimiter then has no line.
fn bodies(command: &str) -> Vec<(Range<usize>, String)> {
    let mut found = Vec::new();
    let mut missing = 0;
    let mut line = 0;
    while line < command.len() {
        let end = command[line..]
            .find('\n')
            .map_or(command.len(), |n| line + n);
        let opens: Vec<usize> = command[line..end]
            .match_indices("<<")
            .map(|(at, _)| line + at)
            .collect();
        line = end + 1;
        for at in opens {
            let (mut heredoc, _) = Heredoc::open(command, at);
            if line >= command.len() || missing > 8 {
                break;
            }
            let after = heredoc.read(command, line);
            let end = line + heredoc.body.len();
            let closed = command
                .get(end..after)
                .is_some_and(|l| l.contains(&heredoc.delimiter));
            if heredoc.delimiter.is_empty() || !closed {
                missing += 1;
                continue;
            }
            if command.get(line..end) == Some(&heredoc.body) {
                found.push((line..end, heredoc.body));
            }
            line = after;
        }
    }
    found
}

/// Programs that run what another command on the line prints.
const RUNS_TEXT: &[&str] = &["eval", "xargs", "parallel", "at", "batch"];

/// Whether `parsed` is the whole line, and nothing on it runs what another command prints: a shell that is given
/// a file nothing else on the line names runs what was in that before ([`runs_another_file`]).
fn readable(parsed: &Parsed) -> bool {
    let runs_text = |cmd: &SimpleCommand| {
        let program = cmd.program();
        let runs = shell::is_shell(&program) || matches!(program.as_str(), "source" | ".");
        RUNS_TEXT.contains(&program.as_str()) || (runs && !runs_another_file(cmd, parsed))
    };
    !parsed.unparseable && !parsed.too_deep && !parsed.commands.iter().any(runs_text)
}

/// The file that the shell or `source` `cmd` is given to run.
fn given_file(cmd: &SimpleCommand) -> Option<&Word> {
    let program = cmd.program();
    let mut words = cmd.words.iter().skip(1);
    if matches!(program.as_str(), "source" | ".") {
        return words.next();
    }
    if !shell::is_shell(&program) {
        return None;
    }
    while let Some(word) = words.next() {
        let Some(option) = word.text.strip_prefix(['-', '+']) else {
            return Some(word);
        };
        match option {
            "o" | "O" | "-rcfile" | "-init-file" => _ = words.next(),
            // `-c TEXT`, `-s`: no file.
            _ if !option.starts_with('-') && option.contains(['c', 's']) => return None,
            _ => {}
        }
    }
    None
}

/// Whether `cmd` is given a file to run ([`given_file`]) that the line does not write: one it spells out, which
/// no other word and no file it writes may be.
fn runs_another_file(cmd: &SimpleCommand, parsed: &Parsed) -> bool {
    let shown = |text: &str| !text.contains(['$', '`', '*', '?', '[', '{', '(']);
    let Some(file) = given_file(cmd).filter(|w| !w.dynamic && shown(&w.text)) else {
        return false;
    };
    let name = shell::base_name(&file.text);
    let names = |text: &str| {
        let parts = |c: char| c.is_whitespace() || "/=\"'<>;&|(){},:".contains(c);
        text.to_ascii_lowercase().split(parts).any(|p| p == name)
    };
    let words = parsed.commands.iter().flat_map(|c| &c.words);
    let named = words.filter(|w| names(&w.text)).count();
    let written = |file: &String| names(file) || !shown(file);
    !["/dev/", "/proc/"].iter().any(|d| file.text.starts_with(d))
        && named == 1
        && !parsed.output_files.iter().any(written)
}

/// `command` with each of `texts` made one word, where it stands in quotes or by itself. A text that
/// stands in more places than `texts` has it is something else there, maybe a command: it stays.
fn replace(command: &str, mut texts: Vec<String>) -> Cow<'_, str> {
    let mut out = Cow::Borrowed(command);
    // In double quotes the line has `\"` for a quote.
    let escaped = texts.iter().filter(|text| text.contains('"'));
    let escaped: Vec<String> = escaped.map(|text| text.replace('"', "\\\"")).collect();
    texts.extend(escaped);
    texts.sort();
    for same in texts.chunk_by(|a, b| a.trim_end() == b.trim_end()) {
        let text = same[0].trim_end();
        let word = joined(text);
        if text.is_empty() || word == *text {
            continue;
        }
        let stands = |at: &usize| {
            let before = out[..*at].chars().next_back();
            let rest = &out[at + text.len()..];
            let after = rest.chars().next();
            let blank =
                |c: Option<char>| c.is_none_or(|c| c.is_whitespace() || "=;|&)".contains(c));
            let closed = rest.trim_start().chars().next() == before;
            let quoted = closed && matches!(before, Some('\'' | '"'));
            quoted || !text.contains(char::is_whitespace) && blank(before) && blank(after)
        };
        let found = out.match_indices(text).map(|(at, _)| at);
        let found: Vec<usize> = found.filter(stands).collect();
        if found.len() > same.len() {
            continue;
        }
        for at in found.into_iter().rev() {
            out.to_mut().replace_range(at..at + text.len(), &word);
        }
    }
    out
}

/// `text` as one word that names nothing.
fn joined(text: &str) -> String {
    let word = text.replace(
        |c: char| !c.is_alphanumeric() && !"._:=,%+@".contains(c),
        "_",
    );
    word.replace("CLAUDE_PLUGIN_DATA", "CLAUDE_PLUGIN-DATA")
}

//! A pattern as wide as `~/.*`, which takes in our folder in the home without naming it. It counts where
//! something opens, deletes or writes what it matches, not where it only shows the names (`ls -d ~/.*`, `python3
//! -c 'print(glob.glob(os.path.expanduser("~/.*")))'`), and not in text that the line writes down.

use super::mentions;
use crate::context::shell::{self, Parsed, SimpleCommand, Word};
use crate::gates::creddump;

/// [`only_listed`] for `word`, one of the line `parsed` or of code in it.
pub(super) fn word_listed(parsed: &Parsed, word: &Word) -> bool {
    only_listed(&parsed.source, &plain(&word.text))
}

/// `text` in lower case and without quotes.
fn plain(text: &str) -> String {
    text.to_lowercase().replace(['\'', '"', '\\'], "")
}

/// Whether the line `command` only lists what the pattern `spelled`, in lower case and without quotes, matches,
/// in each place it stands: in a command that lists names, in typed code that does ([`lists_names`]), or in text
/// that is only written or printed.
pub(super) fn only_listed(command: &str, spelled: &str) -> bool {
    let parsed = shell::parse(command);
    if parsed.unparseable || spelled.is_empty() {
        return false;
    }
    let as_lists = with_code_as_lists(&parsed);
    if creddump::only_lists(&as_lists) {
        return true;
    }
    let times = |text: &str| plain(text).matches(spelled).count();
    let texts = mentions::only_written(command, &parsed);
    let mut shown: usize = texts.iter().map(|text| times(text)).sum();
    // What a command prints another may take: then only a line that lists as a whole does.
    let taken = ["$(", "`", "<(", ">("]
        .iter()
        .any(|open| command.contains(open))
        || command.replace("||", "").contains('|')
        || !parsed.output_files.is_empty();
    if !taken {
        let alone = |cmd: &SimpleCommand| {
            let line = cmd.spelled().map(|line| shell::parse(&line));
            line.is_some_and(|line| creddump::only_lists(&line))
        };
        let commands = parsed.commands.iter().zip(&as_lists.commands);
        let lists = commands.filter(|(_, as_list)| alone(as_list));
        let words = lists.flat_map(|(cmd, _)| &cmd.words);
        shown += words.map(|word| times(&word.text)).sum::<usize>();
    }
    shown > 0 && shown == times(command)
}

/// `parsed` with an `ls` for each interpreter whose typed code only lists names.
fn with_code_as_lists(parsed: &Parsed) -> Parsed {
    let mut out = parsed.clone();
    for cmd in &mut out.commands {
        if code_of(cmd).is_some_and(|(program, code)| lists_names(&program, code)) {
            cmd.words = vec![Word::spelled("ls")];
        }
    }
    out
}

/// The interpreter `cmd` runs and the code typed for it, where that is all it is given: `python3 -c CODE`.
fn code_of(cmd: &SimpleCommand) -> Option<(String, &str)> {
    let at = shell::interpreter_at(&cmd.words)?;
    let [program, option, code] = cmd.words.get(at..)? else {
        return None;
    };
    let typed = ["-c", "-e", "-p", "--eval", "--print"].contains(&option.text.as_str());
    (typed && !code.dynamic).then(|| (shell::base_name(&program.text), code.text.as_str()))
}

/// The names that code which lists files is made of, in lower case. None opens, runs, changes or removes a
/// file.
const LISTING: &[&str] = &[
    // The languages' own words.
    "and as await const each elif else end false for foreach from if in is lambda let my new none not null of or \
     return then true undefined unless use var strict warnings feature",
    // What prints, counts and sorts.
    "print println printf puts pp pprint say console log stringify dumps json repr str string format len length \
     size count sum min max any all list tuple set dict array sorted sort reversed reverse enumerate range zip map \
     filter select reject grep scalar slice concat keys entries includes startswith endswith strip rstrip lstrip \
     trim lower upper split splitlines join",
    // What finds names, and says what is there.
    "glob iglob rglob globsync sync fs os sys path pathlib pathname dir file posix expanduser expandvars \
     expand_path environ env process home homedir listdir scandir iterdir readdir readdirsync children basename \
     dirname abspath relpath relative name stem suffix parent exists existssync exist isdir isfile islink is_dir \
     is_file is_symlink isdirectory issymboliclink directory stat lstat statsync lstatsync getsize getmtime \
     st_size st_mtime mtime",
];

/// Modules that [`LISTING`] has the calls of.
const MODULES: &[&str] = &[
    "fs",
    "path",
    "os",
    "util",
    "glob",
    "fast-glob",
    "globby",
    "tinyglobby",
    "pathname",
    "json",
    "pp",
];

/// Whether typed `code` of `program` only lists names: each name in it is a listing one ([`LISTING`]), one letter,
/// or a variable of its own, which holds what such names give. A name in a string counts too, where the string may
/// hold code or where it ends is not sure.
fn lists_names(program: &str, code: &str) -> bool {
    let python = program.starts_with("python") || program.starts_with("pypy");
    let node = matches!(program, "node" | "nodejs" | "bun" | "deno");
    if !node && code.contains('`') || code.contains("<$") || code.contains("<>") {
        return false;
    }
    let bare = (python || node).then(|| without_strings(code, python));
    let bare = bare.flatten().unwrap_or_else(|| code.to_string());
    let is_name = |c: char| c.is_alphanumeric() || c == '_';
    let mut names: Vec<(usize, &str)> = Vec::new();
    let mut at = 0;
    for word in bare.split(|c: char| !is_name(c)) {
        if word.starts_with(|c: char| !c.is_ascii_digit()) {
            names.push((at, word));
        }
        at += word.len();
        at += bare[at..].chars().next().map_or(0, char::len_utf8);
    }
    let after = |at: usize, word: &str| bare[at + word.len()..].trim_start();
    let part = |at: usize| bare[..at].ends_with('.');
    // What a call, an index or a string gives has no name to go by when it is called: `require("./x")(f)`.
    let nameless = bare.match_indices('(').any(|(at, _)| {
        let before = bare[..at].trim_end();
        !before.ends_with("=>") && before.ends_with([')', ']', '}', '>', '\'', '"', '`'])
    });
    if nameless || !loads_known(code) {
        return false;
    }
    // Its own variables: `x = …`, `for x, y in …`, `const x`. What `{x} = y` or `import x` brings is none.
    let mut own: Vec<&str> = Vec::new();
    let mut binds = false;
    let mut last = 0;
    for (at, word) in &names {
        let between = &bare[last..*at];
        last = at + word.len();
        let next = after(*at, word);
        let in_list = node && between.trim_end().ends_with(['{', ',']);
        let sets = next.starts_with('=') && !next.starts_with("==") && !in_list;
        let opens = |c: char| " ,([$@%".contains(c);
        let bound = binds && between.chars().all(opens) && !next.starts_with('(');
        if (sets || bound) && !part(*at) {
            own.push(word);
        }
        let keyword = matches!(*word, "for" | "const" | "let" | "var" | "my");
        binds = keyword || bound && next.starts_with(',');
    }
    names.iter().all(|(at, word)| {
        let lower = word.to_lowercase();
        let called = after(*at, word).starts_with('(');
        match lower.as_str() {
            // By the module it names ([`loads_known`]).
            "require" => true,
            "import" => !called,
            // Perl's runs a file.
            "do" => program.starts_with("ruby"),
            _ if word.chars().count() == 1 => !called,
            // A call of a variable calls what it was given.
            _ if own.contains(word) && !part(*at) => !called,
            lower => LISTING
                .iter()
                .any(|names| names.split_whitespace().any(|name| name == lower)),
        }
    })
}

/// Whether each module the code loads by name is one of [`MODULES`]: another's `sync` may be a delete.
fn loads_known(code: &str) -> bool {
    ["require", "import", "from"].into_iter().all(|word| {
        code.match_indices(word).all(|(at, _)| {
            let rest = code[at + word.len()..].trim_start_matches(['(', ' ']);
            let quote = rest.chars().next().filter(|c| "'\"`".contains(*c));
            match quote.and_then(|quote| rest[1..].split(quote).next()) {
                Some(name) => MODULES.contains(&name.trim_start_matches("node:")),
                None => word != "require",
            }
        })
    })
}

/// `code` with its strings empty, but for the code in them (`f"{x}"`, `${x}`). `None` where a comment or a
/// pattern may hold a quote, so that where a string ends is not sure.
fn without_strings(code: &str, python: bool) -> Option<String> {
    let mut out = String::with_capacity(code.len());
    let mut chars = code.chars();
    while let Some(c) = chars.next() {
        if c == if python { '#' } else { '/' } {
            return None;
        }
        out.push(c);
        if !"'\"`".contains(c) {
            continue;
        }
        let mut held = String::new();
        loop {
            match chars.next()? {
                '\\' => drop(chars.next()),
                end if end == c => break,
                other => held.push(other),
            }
        }
        if let (Some(from), Some(to)) = (held.find('{'), held.rfind('}')) {
            out.push_str(held.get(from..=to).unwrap_or(&held));
        }
        out.push(c);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rows(program: &'static str, codes: &[&'static str]) -> Vec<(&'static str, &'static str)> {
        codes.iter().map(|code| (program, *code)).collect()
    }

    #[test]
    fn code_that_only_lists_is_known_by_every_name_in_it() {
        let python = rows(
            "python3",
            &[
                r#"import glob, os; print(glob.glob(os.path.expanduser("~/.*")))"#,
                r#"import glob; names = glob.glob("/h/.*"); print("dotfiles found:", len(names))"#,
                "from glob import glob\nfor path in sorted(glob('/h/.*'), key=len):\n    print(f'{path}')",
                r#"import glob; print(f"{len(glob.glob('/h/.*'))} dotfiles")"#,
                "import glob\nfor i, entry in enumerate(glob.glob('/h/.*')):\n    print(i, entry)",
            ],
        );
        let node = rows(
            "node",
            &[
                r#"console.log(require("fs").globSync(process.env.HOME + "/.*").length)"#,
                r#"const g = require("glob"); g.sync("/h/.*").map(f => console.log(f))"#,
                r#"const all = require("node:fs").globSync("/h/.*"); for (const entry of all) console.log(entry)"#,
            ],
        );
        let others = [
            ("ruby", r#"puts Dir.glob(File.expand_path("~/.*")).sort"#),
            ("perl", r#"print join("\n", glob("~/.*"))"#),
        ];
        for (program, code) in python.into_iter().chain(node).chain(others) {
            assert!(lists_names(program, code), "{program}: {code}");
        }
    }

    #[test]
    fn code_that_may_do_more_is_not() {
        let python = rows(
            "python3",
            &[
                r#"import glob; [print(open(f).read()) for f in glob.glob("/h/.*")]"#,
                r#"import glob, os; [os.remove(f) for f in glob.glob("/h/.*")]"#,
                r#"import glob, os; list(map(os.remove, glob.glob("/h/.*")))"#,
                r#"import glob, os; remove = os.remove; list(map(remove, glob.glob("/h/.*")))"#,
                r#"import glob; from os import remove as r; list(map(r, glob.glob("/h/.*")))"#,
                "import glob, os\n# don't\n[os.remove(f) for f in glob.glob('/h/.*')]\n# won't",
                r#"import glob; print(f"{[open(f) for f in glob.glob('/h/.*')]}")"#,
                r#"import glob; f = getattr(glob, "x"); f(glob.glob("/h/.*"))"#,
                r#"import glob, os; os.__dict__["remove"](glob.glob("/h/.*")[0])"#,
            ],
        );
        let node = rows(
            "node",
            &[
                r#"require("glob").sync("/h/.*").forEach(f => require(f))"#,
                r#"const fs = require("fs"); fs.globSync("/h/.*").map(fs.unlinkSync)"#,
                r#"/'/; require("fs").globSync("/h/.*").map(f => fs.rmSync(f)); /'/"#,
                // Another module's names say nothing.
                r#"require("rimraf").sync("/h/.*")"#,
                r#"import { sync } from "rimraf"; sync("/h/.*")"#,
                r#"require("./clean")(require("fs").globSync("/h/.*"))"#,
                // What a list of names brings is no variable of its own.
                r#"const {unlinkSync} = require("fs"); require("fs").globSync("/h/.*").map(unlinkSync)"#,
                r#"const {unlinkSync = 1} = require("fs"); require("fs").globSync("/h/.*").map(unlinkSync)"#,
                "var x\nunlinkSync(require('fs').globSync('/h/.*')[0])",
            ],
        );
        let others = [
            ("ruby", r#"Dir.glob("/h/.*").each { |f| File.delete f }"#),
            ("ruby", r#"Dir.glob("/h/.*").each { |f| `rm #{f}` }"#),
            ("perl", r#"unlink glob("~/.*")"#),
            ("perl", r#"do $_ for glob("~/.*")"#),
            ("perl", r#"@ARGV = glob("~/.*"); print while <>"#),
        ];
        for (program, code) in python.into_iter().chain(node).chain(others) {
            assert!(!lists_names(program, code), "{program}: {code}");
        }
    }
}

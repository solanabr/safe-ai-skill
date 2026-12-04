//! Which files of a pack can run together, for the split-payload combination `eval_decoder`.
//!
//! A marketplace ships many plugins in one tree, and each runs on its own: files of two plugins
//! only count together when one plugin reaches the other. A plugin is a folder with a
//! `.claude-plugin/plugin.json`; a file outside every plugin can run with any of them.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Instant;

use super::context::{FileClass, Lang};

/// A plugin's manifest, below its folder.
const MANIFEST: &str = ".claude-plugin/plugin.json";
/// What loads a file by a name the program computed, besides the calls of [`loads_by_name`].
const LOADERS: &[&str] = &["importlib", "runpy", "__import__", "execfile("];
const SHELLS: &[&str] = &["sh", "bash", "zsh", "dash", "ksh"];
const INTERPRETERS: &[&str] = &[
    "node",
    "nodejs",
    "deno",
    "bun",
    "tsx",
    "python",
    "python2",
    "python3",
    "perl",
    "ruby",
    "php",
    "osascript",
];
/// Flags that give an interpreter code or a file to load first.
const LOAD_FLAGS: &[&str] = &[
    "-",
    "-e",
    "-c",
    "-p",
    "-pe",
    "-r",
    "--eval",
    "--print",
    "--require",
    "--import",
    "--loader",
];

/// The innermost plugin folder holding `path`, below the pack root.
pub(super) fn plugin_of<'p>(path: &'p Path, files: &HashSet<PathBuf>) -> Option<&'p Path> {
    path.ancestors()
        .skip(1)
        .filter(|dir| !dir.as_os_str().is_empty())
        .find(|dir| files.contains(&dir.join(MANIFEST)))
}

/// Those of `pairs` (plugin folders) that reach each other: a file of one names the other's
/// folder or a path out of its own, a link leads out of it, or a script of another part of the
/// pack names both or takes the plugins as a group. `links` are the pack's symlinks. `None` once
/// `deadline` passes.
pub(super) fn joined(
    base: &Path,
    files: &HashSet<PathBuf>,
    links: &[&Path],
    pairs: Vec<(PathBuf, PathBuf)>,
    cap: u64,
    deadline: Option<Instant>,
) -> Option<Vec<(PathBuf, PathBuf)>> {
    let mut dirs: Vec<&Path> = pairs.iter().flat_map(|(a, b)| [&**a, &**b]).collect();
    dirs.sort_unstable();
    dirs.dedup();
    if dirs.len() > MAX_PLUGINS {
        return Some(pairs);
    }
    // Plugins a file or a link leads out of: they reach every other one.
    let mut open: Vec<&Path> = links
        .iter()
        .filter_map(|rel| {
            let own = plugin_of(rel, files)?;
            leads_out(&base.join(rel), rel, own).then_some(own)
        })
        .collect();
    // The folders that hold the plugins.
    let mut parents: Vec<String> = dirs
        .iter()
        .map(|dir| dir.parent().and_then(Path::file_name))
        .map(|name| name.map_or(String::new(), |n| n.to_string_lossy().to_ascii_lowercase()))
        .collect();
    parents.sort_unstable();
    parents.dedup();
    // Plugins brought together by a file that names both, or one of them from the other.
    let mut met: HashSet<(&Path, &Path)> = HashSet::new();
    let mut buf = Vec::new();
    let late = || deadline.is_some_and(|d| Instant::now() >= d);
    for rel in files {
        if late() {
            return None;
        }
        let wanted = |class| Kind::of(rel, class).is_some();
        let Some((class, text)) = super::reread(base, rel, cap, &mut buf, wanted) else {
            continue;
        };
        let Some(kind) = Kind::of(rel, class) else {
            continue;
        };
        let own = plugin_of(rel, files);
        if let Some(own) = own {
            if dirs.contains(&own) && !open.contains(&own) && leaves(&text, rel, own, &late) {
                open.push(own);
            }
        }
        let group = |p: &String| gathers(&text, p, kind, own.is_some(), &late);
        if parents.iter().any(group) {
            return (!late()).then_some(pairs);
        }
        let mut here: Vec<&Path> = Vec::new();
        for dir in &dirs {
            if late() {
                return None;
            }
            if own == Some(dir) || names(&text, dir, kind) {
                here.push(dir);
            }
        }
        for (k, a) in here.iter().enumerate() {
            met.extend(here[k + 1..].iter().flat_map(|b| [(*a, *b), (*b, *a)]));
        }
    }
    let together = |(a, b): &(PathBuf, PathBuf)| {
        open.contains(&&**a) || open.contains(&&**b) || met.contains(&(&**a, &**b))
    };
    let mut found = pairs.clone();
    found.retain(together);
    Some(found)
}

/// Plugins compared with each other; with more of them every pair counts.
const MAX_PLUGINS: usize = 128;

/// How a file can bring two plugins together.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// Shell commands: a script, or a JSON file that holds them.
    Shell,
    /// A program in another language.
    Program,
    /// The model follows it, or it is mostly prose: a skill, a command, an agent, a plugin's
    /// manifest (which may hold hooks).
    Instructions,
}

impl Kind {
    fn of(rel: &Path, class: FileClass) -> Option<Kind> {
        let name = rel.file_name()?.to_string_lossy().to_ascii_lowercase();
        let within = |dirs: &[&str]| rel.iter().any(|c| dirs.iter().any(|d| c == *d));
        match class {
            FileClass::Code(Lang::Shell) => Some(Kind::Shell),
            FileClass::Code(_) => Some(Kind::Program),
            FileClass::Markdown => (name == "skill.md" || within(&["commands", "agents"]))
                .then_some(Kind::Instructions),
            FileClass::Doc => match &*name {
                "package.json"
                | ".mcp.json"
                | "hooks.json"
                | "settings.json"
                | "settings.local.json" => Some(Kind::Shell),
                "plugin.json" => Some(Kind::Instructions),
                _ => None,
            },
        }
    }
}

/// The symlink `rel` of the plugin `root` points out of it (or cannot be read).
fn leads_out(abs: &Path, rel: &Path, root: &Path) -> bool {
    let Ok(target) = std::fs::read_link(abs) else {
        return true;
    };
    let depth = rel
        .strip_prefix(root)
        .map_or(0, |below| below.iter().count().saturating_sub(1));
    target.is_absolute() || climbs(&target.to_string_lossy().replace('\\', "/")) > depth
}

/// `text` (lowercased) names the plugin folder `dir`: as a word of its own in code, as part of a
/// path in instructions, where the bare word may be prose.
fn names(text: &str, dir: &Path, kind: Kind) -> bool {
    let Some(name) = dir.file_name() else {
        return false;
    };
    let name = name.to_string_lossy().to_ascii_lowercase();
    let part = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || matches!(c, '_' | '-'));
    text.match_indices(&name).any(|(p, _)| {
        let before = text[..p].chars().next_back();
        let after = text[p + name.len()..].chars().next();
        let path = before == Some('/') || after == Some('/');
        !part(before) && !part(after) && (kind != Kind::Instructions || path)
    })
}

/// `found` holds for one of `lines`, or there is no time left to say.
fn any_line<'t>(
    lines: impl Iterator<Item = &'t str>,
    late: &dyn Fn() -> bool,
    found: impl Fn(&str) -> bool,
) -> bool {
    let mut lines = lines.enumerate();
    lines.any(|(i, line)| i % 1024 == 1023 && late() || found(line))
}

/// A file of the plugin `root` that climbs out of it.
fn leaves(text: &str, rel: &Path, root: &Path, late: &dyn Fn() -> bool) -> bool {
    let depth = rel
        .strip_prefix(root)
        .map_or(0, |below| below.iter().count().saturating_sub(1));
    any_line(text.lines(), late, |line| climbs(line) > depth)
        || ["plugin_root}/..", "$claude_plugin_root/.."]
            .iter()
            .any(|up| text.contains(up))
}

/// A file that takes the plugins in the folder `parent` (empty: the pack itself) as a group and
/// can run their files in one process: shell commands with a glob or a variable in the plugin's
/// place, or a listing of the folder, that also [merge](merges) files; or, outside the plugins, a
/// program that names the folder and loads files by a computed name. A tool that reads every
/// plugin, or starts a process for each, brings none together.
fn gathers(text: &str, parent: &str, kind: Kind, inside: bool, late: &dyn Fn() -> bool) -> bool {
    if kind == Kind::Program {
        return !inside
            && !parent.is_empty()
            && text
                .match_indices(parent)
                .any(|(p, _)| is_component(text, p, parent.len()))
            && (LOADERS.iter().any(|l| text.contains(l)) || loads_by_name(text));
    }
    any_line(commands(text), late, |line| takes_all(line, parent))
        && any_line(commands(text), late, merges)
}

/// Lines that are no shell comment.
fn commands(text: &str) -> impl Iterator<Item = &str> {
    text.lines().filter(|l| !l.trim_start().starts_with('#'))
}

/// A shell command that can put several files into one process: it concatenates or sources them,
/// or gives an interpreter its code by a pipe or a flag.
fn merges(line: &str) -> bool {
    if line.contains("<(") {
        return true;
    }
    let mut spaced = String::with_capacity(line.len() + 16);
    for c in line.chars() {
        match c {
            '"' | '\'' | '`' | ',' => spaced.push(' '),
            '|' | ';' | '&' | '(' | ')' => spaced.extend([' ', c, ' ']),
            _ => spaced.push(c),
        }
    }
    let words: Vec<&str> = spaced.split_whitespace().collect();
    words.iter().enumerate().any(|(k, word)| {
        let next = words.get(k + 1).copied().unwrap_or("");
        let name = word.rsplit('/').next().unwrap_or(word);
        let before = words[..k].iter().rev();
        let piped = before
            .copied()
            .find(|w| !matches!(*w, "sudo" | "env") && !w.contains('='))
            == Some("|");
        match name {
            "cat" | "tac" | "paste" => true,
            "." | "source" => *word == name && (next.starts_with('$') || next.contains('/')),
            "eval" => next.starts_with('$'),
            _ if SHELLS.contains(&name) => piped || next == "-c" || next == "-s",
            _ if INTERPRETERS.contains(&name) => {
                piped
                    || words[k + 1..]
                        .iter()
                        .take_while(|w| w.starts_with('-'))
                        .any(|w| LOAD_FLAGS.contains(&w.split('=').next().unwrap_or(w)))
            }
            _ => false,
        }
    })
}

/// `text[p..p + len]` is a whole part of a path, or a word in quotes.
fn is_component(text: &str, p: usize, len: usize) -> bool {
    let part = |c: char| c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | ' ');
    !text[..p].ends_with(part) && !text[p + len..].starts_with(part)
}

/// `require(…)` or `import(…)` of anything but one literal, or Python's `exec(…)`.
fn loads_by_name(text: &str) -> bool {
    let method = |c: char| c.is_alphanumeric() || matches!(c, '_' | '.');
    text.match_indices("exec(")
        .any(|(p, _)| !text[..p].ends_with(method))
        || ["require(", "import("].iter().any(|call| {
            text.match_indices(call).any(|(p, _)| {
                let rest = text[p + call.len()..].trim_start();
                let Some(quote) = rest
                    .chars()
                    .next()
                    .filter(|c| matches!(c, '\'' | '"' | '`'))
                else {
                    return !rest.starts_with(')');
                };
                let literal = rest[1..].split_once(quote);
                !literal.is_some_and(|(name, tail)| {
                    !name.contains("${") && tail.trim_start().starts_with(')')
                })
            })
        })
}

/// A shell command that takes every folder in `parent`: `plugins/*/x.js`, `plugins/$p/x.js`,
/// `ls plugins`.
fn takes_all(line: &str, parent: &str) -> bool {
    if !line.contains(if parent.is_empty() { "/" } else { parent }) {
        return false;
    }
    // `plugins/*)` is a pattern of a `case`.
    let pattern = line.matches(')').count() > line.matches('(').count();
    let split = |c: char| c.is_whitespace() || "();|&`=<>,".contains(c);
    let mut listing = false;
    for word in line.split(split) {
        let word = word.replace(['"', '\''], "");
        if word.is_empty() {
            continue;
        }
        let parts: Vec<&str> = word.split('/').collect();
        let mut folder = "";
        for (k, part) in parts.iter().enumerate() {
            let goes_on = parts.get(k + 1).is_some_and(|next| !next.is_empty());
            let glob =
                part.contains(['*', '?', '[']) && (goes_on || !parent.is_empty() && !pattern);
            let variable = part.starts_with('$') && goes_on && !parent.is_empty();
            if folder == parent && (glob || variable) {
                return true;
            }
            if !(part.is_empty() || *part == "." || part.starts_with('$')) {
                folder = part;
            }
        }
        if listing && !parent.is_empty() && folder == parent {
            return true;
        }
        listing = matches!(&*word, "ls" | "find" | "fd") || listing && word.starts_with('-');
    }
    false
}

/// Folders a line climbs above the one it starts from: `../` in a path, `'..'` as its own
/// argument, `.parents[n]` and a `.parent` chain.
fn climbs(line: &str) -> usize {
    let mut most = 0;
    if line.contains("..") {
        let path = |c: char| {
            c.is_ascii_alphanumeric() || matches!(c, '.' | '/' | '_' | '-' | '*' | '~' | '@')
        };
        for word in line.split(|c| !path(c)).filter(|w| w.contains("..")) {
            let (mut level, mut low) = (0i32, 0i32);
            for part in word.split('/') {
                match part {
                    ".." => level -= 1,
                    "" | "." => {}
                    _ => level += 1,
                }
                low = low.min(level);
            }
            most = most.max(low.unsigned_abs() as usize);
        }
        let quoted = ["'..'", "\"..\"", "`..`"];
        most = most.max(quoted.iter().map(|q| line.matches(q).count()).sum());
    }
    if line.contains(".parent") {
        let parents = line
            .split(".parents[")
            .skip(1)
            .filter_map(|r| r.split(']').next()?.trim().parse::<usize>().ok())
            .max()
            .unwrap_or(0);
        let mut chain = 0;
        for (p, _) in line.match_indices(".parent") {
            let mut rest = &line[p..];
            let mut n = 0usize;
            while let Some(r) = rest.strip_prefix(".parent") {
                if r.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_') {
                    break;
                }
                n += 1;
                rest = r;
            }
            chain = chain.max(n);
        }
        // The first parent of a file is its own folder.
        let own = usize::from(line.contains("__file__"));
        most = most.max(parents).max(chain.saturating_sub(own));
    }
    most
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn climbs_counts_the_folders_above_the_start() {
        for (line, want) in [
            ("import x from './x.js'", 0),
            ("import x from '../lib/x.js'", 1),
            ("root=$(cd \"$(dirname \"$0\")/../..\" && pwd)", 2),
            ("for c in \"$here\"/../*/; do", 1),
            ("plan '{\"baseline\":[\"p/python/../../..\"]}'", 1),
            ("a/b/../c", 0),
            ("require(path.join(__dirname, '..', '..', 'x'))", 2),
            ("path(__file__).resolve().parent", 0),
            ("path(__file__).resolve().parent.parent / 'x'", 1),
            ("root = scripts.parent.parent.parent", 3),
            ("path(__file__).resolve().parents[2]", 2),
            ("out.parent.mkdir(parents=true)", 1),
            ("f(...args); // and so on...", 0),
        ] {
            assert_eq!(climbs(line), want, "{line}");
        }
    }

    #[test]
    fn a_folder_name_counts_as_a_word() {
        let dir = Path::new("plugins/beta");
        assert!(names("node ../beta/x.js", dir, Kind::Shell));
        assert!(names("join(root, 'beta')", dir, Kind::Program));
        assert!(!names("beta-2 and alphabeta", dir, Kind::Program));
        assert!(!names("this is a beta feature", dir, Kind::Instructions));
        assert!(names("run $r/beta/x.js", dir, Kind::Instructions));
    }

    #[test]
    fn a_command_can_take_every_plugin() {
        for line in [
            "cat plugins/*/x.js | node -",
            "for p in \"$root\"/plugins/*; do",
            "for p in $(echo plugins/*); do",
            "cat \"$r/plugins/$p/x.js\"",
            "cat \"$r/plugins/${p}\"/x.js",
            "for p in $(ls -1 plugins); do",
            "find \"$r/plugins\" -name x.js -exec cat {} +",
            "cat plugins/[ab]*/x.js",
        ] {
            assert!(takes_all(line, "plugins"), "{line}");
        }
        for line in [
            "plugins | plugins/*) echo ok ;;",
            "bash plugins/$(plugin)/evals/run.sh",
            "git cat-file -e \"$new:plugins/$p\" 2>/dev/null",
            "git ls-tree --name-only \"$old:plugins\" | sort",
            "cat plugins/alpha/*.js",
            "test -d vendor/plugins && echo present",
            "ls my-plugins/*/x.js",
        ] {
            assert!(!takes_all(line, "plugins"), "{line}");
        }
        // Plugins at the top of the pack.
        for line in [
            "cat */x.js | node -",
            "cat \"$root\"/*/x.js",
            "for f in ./*/x.sh; do",
        ] {
            assert!(takes_all(line, ""), "{line}");
        }
        for line in [
            "rm -f *",
            "cat src/*/x.js",
            "case $x in *) ;;",
            "\"$here\"/x.js",
            "ls",
        ] {
            assert!(!takes_all(line, ""), "{line}");
        }
    }

    #[test]
    fn a_command_can_merge_files() {
        for line in [
            "cat a b > all.js",
            "xargs cat | node",
            "x | node -",
            "x | sudo bash",
            ". \"$p/go.sh\"",
            "source plugins/a/go.sh",
            "eval \"$code\"",
            "bash -c \"$code\"",
            "node --no-warnings -r ./a.js b.js",
            "node --import=./a.js b.js",
            "node <(gen)",
            "\"command\": \"gen | python3\"",
        ] {
            assert!(merges(line), "{line}");
        }
        for line in [
            "for f in $files; do node \"$f\" || exit 1; done",
            "echo \"$files\" | xargs bats",
            "python3 -m pytest -q --import-mode=importlib . ) || failed=1",
            "echo \"ran $n eval self-test(s)\"",
            "uv run bash \"$s\" --self-test",
            "find plugins -name '*.sh' -exec shellcheck -x {} +",
        ] {
            assert!(!merges(line), "{line}");
        }
    }

    #[test]
    fn a_program_can_load_by_a_computed_name() {
        for text in [
            "require('./plugins/' + p)",
            "require(p)",
            "await import(`./plugins/${p}/x.js`)",
            "require(path.join(root, p))",
            "exec((p / 'x.py').read_text())",
            "for p in all:\n    exec(p.read_text())",
        ] {
            assert!(loads_by_name(text), "{text}");
        }
        for text in [
            "require('fs')",
            "import('./x.js')",
            "require( \"a\" )",
            "x.require()",
            "pattern.exec(line)",
        ] {
            assert!(!loads_by_name(text), "{text}");
        }
    }

    #[test]
    fn the_innermost_plugin_holds_a_file() {
        let files: HashSet<PathBuf> = [
            "a/.claude-plugin/plugin.json",
            "a/sub/.claude-plugin/plugin.json",
            ".claude-plugin/plugin.json",
        ]
        .iter()
        .map(PathBuf::from)
        .collect();
        let of = |p: &str| plugin_of(Path::new(p), &files).map(Path::to_path_buf);
        assert_eq!(of("a/x/y.js"), Some("a".into()));
        assert_eq!(of("a/sub/y.js"), Some("a/sub".into()));
        assert_eq!(of("b/y.js"), None);
        // The pack's own manifest makes no plugin apart.
        assert_eq!(of("y.js"), None);
    }
}

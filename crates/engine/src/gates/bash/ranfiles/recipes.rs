//! What a line runs by a name: the script of a `package.json` (`npm run wipe`, `npm test`, `yarn wipe`), those
//! npm runs itself (`npm install`), and the recipe of a makefile's target with those of all it needs
//! (`make wipe`). Read as a script file is: where the file is new or changed since the last commit, for what
//! nothing brings back. What such a text runs in its turn is read as well ([`super::verdict`]). Not followed:
//! a makefile's `include`, its conditions (both sides count) and pattern rules, a workspace's own
//! `package.json`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};

use super::reader::{File, Reader};
use crate::context::shell::{base_name, Word};

/// How deep a makefile's variable that holds another one is filled in.
const MOST_DEPTH: usize = 4;
/// Most lines judged for one command.
const MOST_LINES: usize = 64;
/// Most targets looked at for one command.
const MOST_TARGETS: usize = 1024;
/// Most folders above the one a command runs in that are looked in for a `package.json`.
const MOST_ABOVE: usize = 32;

/// A command that runs something by a name.
pub(super) enum Runner {
    /// A package manager and the scripts it runs, a `*` in one for any part.
    Package {
        scripts: Vec<String>,
        folder: Option<String>,
    },
    /// Make: its targets, or none for the first one, the file it is given and the variables.
    Make {
        targets: Vec<String>,
        file: Option<String>,
        folder: Option<String>,
        set: Vec<(String, String)>,
    },
}

/// A line of what a [`Runner`] runs.
pub(super) struct Line {
    /// The script or the target it is of, as a reason calls it.
    pub(super) of: String,
    /// Its place in the file from 1, and itself.
    at: usize,
    pub(super) text: String,
}

impl Line {
    /// The line alone at its place, for a reason that names it by its number.
    pub(super) fn placed(&self) -> String {
        format!("{}{}", "\n".repeat(self.at.saturating_sub(1)), self.text)
    }
}

/// The [`Runner`] that `words` are, with what to call it; None for another command.
pub(super) fn runner(words: &[Word]) -> Option<(String, Runner)> {
    let (program, args) = words.split_first()?;
    if program.dynamic {
        return None;
    }
    let program = base_name(&program.text);
    match program.as_str() {
        "npm" | "pnpm" | "yarn" | "bun" => package_manager(&program, args),
        "npm-run-all" | "run-s" | "run-p" => several(&program, args),
        "make" | "gmake" => Some(make(&program, args)),
        _ => None,
    }
}

fn package_manager(program: &str, args: &[Word]) -> Option<(String, Runner)> {
    const FOLDERS: &[&str] = &["--prefix", "-C", "--dir", "--cwd"];
    // Another package's script.
    const ELSEWHERE: &[&str] = &["--workspace", "-w", "--filter", "-F"];
    let mut folder = None;
    let mut names: Vec<&str> = Vec::new();
    let bare = args.is_empty();
    let mut args = args.iter();
    // npm takes its options after the script too.
    let goes_on = |names: &[&str]| names.len() < 2 || program == "npm";
    while let Some(word) = args.next().filter(|_| goes_on(&names)) {
        let text = word.text.as_str();
        let (option, value) = text.split_once('=').unwrap_or((text, ""));
        if ELSEWHERE.contains(&option) {
            return None;
        } else if FOLDERS.contains(&option) {
            folder = match value.is_empty() {
                true => args.next().map(|word| word.text.clone()),
                false => Some(value.to_string()),
            };
        } else if text == "--loglevel" {
            args.next();
        } else if text == "--" || word.dynamic {
            break;
        } else if !text.starts_with('-') {
            names.push(text);
        }
    }
    let first = match names.first() {
        None if program == "yarn" && bare => "install",
        first => first.copied()?,
    };
    // Each stands for those npm runs before and after it too ([`package_lines`]).
    let (scripts, named) = match (program, first, names.get(1).copied()) {
        (_, "run" | "run-script", script) => (vec![script?], true),
        ("npm", "test" | "t" | "tst", _) => (vec!["test"], false),
        ("npm", verb @ ("start" | "stop" | "restart"), _) => (vec![verb], false),
        (_, "install" | "i" | "ci", None) => (vec!["install", "prepublish", "prepare"], false),
        (_, "pack", None) => (vec!["pack", "prepare"], false),
        (_, "publish", None) => (vec!["prepublishOnly", "pack", "prepare", "publish"], false),
        ("npm", "version", _) => (vec!["version"], false),
        ("npm", ..) | ("bun", ..) => return None,
        (_, script, _) => (vec![script], false),
    };
    let what = match (named, names.first()) {
        (true, _) => format!("{program} {first} {}", scripts[0]),
        (false, Some(first)) => format!("{program} {first}"),
        (false, None) => program.to_string(),
    };
    let scripts = scripts.into_iter().map(String::from).collect();
    Some((what, Runner::Package { scripts, folder }))
}

/// The scripts of `npm-run-all` and its short forms: `run-s clean 'build:*'`.
fn several(program: &str, args: &[Word]) -> Option<(String, Runner)> {
    let words = args.iter().take_while(|word| word.text != "--");
    let words = words.filter(|word| !word.dynamic && !word.text.starts_with('-'));
    // `'build -- --watch'`: a script with its own arguments.
    let names = words.filter_map(|word| word.text.split_whitespace().next());
    let scripts: Vec<String> = names.map(String::from).collect();
    let what = format!("{program} {}", scripts.join(" "));
    let folder = None;
    (!scripts.is_empty()).then_some((what, Runner::Package { scripts, folder }))
}

fn make(program: &str, args: &[Word]) -> (String, Runner) {
    let (mut targets, mut set) = (Vec::new(), Vec::new());
    let (mut file, mut folder) = (None, None);
    let mut args = args.iter();
    while let Some(word) = args.next() {
        let text = word.text.as_str();
        let given = |options: &[&str]| options.iter().find_map(|option| text.strip_prefix(option));
        let mut value = |given: &str| match given.is_empty() {
            true => args.next().map(|word| word.text.clone()),
            false => Some(given.trim_start_matches('=').to_string()),
        };
        if let Some(given) = given(&["--directory", "-C"]) {
            folder = value(given);
        } else if let Some(given) = given(&["--file", "--makefile", "-f"]) {
            file = value(given);
        } else if matches!(text, "-I" | "-o" | "-W") {
            args.next();
        } else if let Some((name, value)) = text.split_once('=').filter(|_| !text.starts_with('-'))
        {
            // What the shell puts in is no reference of make's: `D=$HOME/x`.
            let value = match word.dynamic {
                true => value.replace('$', "$$"),
                false => value.to_string(),
            };
            set.push((name.trim_end_matches(':').to_string(), value));
        } else if !text.starts_with('-') && !word.dynamic {
            // `-j 4`: a number is no target.
            if !text.chars().all(|c| c.is_ascii_digit()) {
                targets.push(text.to_string());
            }
        }
    }
    let what = match targets.is_empty() {
        true => program.to_string(),
        false => format!("{program} {}", targets.join(" ")),
    };
    let runner = Runner::Make {
        targets,
        file,
        folder,
        set,
    };
    (what, runner)
}

/// The file `runner` run in `dir` reads, where it is new or changed since the last commit ([`Reader::read`]),
/// with the folder its lines run in and the lines.
pub(super) fn lines(
    runner: &Runner,
    dir: &Path,
    reader: &mut Reader,
) -> Option<(std::rc::Rc<File>, PathBuf, Vec<Line>)> {
    let entered = |folder: &Option<String>| match folder {
        Some(folder) => dir.join(folder),
        None => dir.to_path_buf(),
    };
    match runner {
        Runner::Package { scripts, folder } => {
            let path = manifest(&entered(folder))?;
            let file = reader.read(&path)?;
            let lines = package_lines(&file.text, scripts);
            Some((file, path.parent()?.to_path_buf(), lines))
        }
        Runner::Make {
            targets,
            file,
            folder,
            set,
        } => {
            let folder = entered(folder);
            let names = ["GNUmakefile", "makefile", "Makefile"].map(String::from);
            let files = file.as_ref().map_or(&names[..], std::slice::from_ref);
            let mut paths = files.iter().map(|name| folder.join(name));
            let file = reader.read(&paths.find(|path| crate::localfs::exists(path))?)?;
            let lines = Makefile::of(&file.text, set).lines(targets);
            Some((file, folder, lines))
        }
    }
}

/// The nearest `package.json` from `dir` up to the repository's top.
fn manifest(dir: &Path) -> Option<PathBuf> {
    for folder in dir.ancestors().take(MOST_ABOVE) {
        let path = folder.join("package.json");
        if crate::localfs::exists(&path) {
            return Some(path);
        }
        if crate::localfs::exists(folder.join(".git")) {
            break;
        }
    }
    None
}

/// The lines of `scripts` in the `package.json` of this `text`, each with those npm runs before and after it.
fn package_lines(text: &str, scripts: &[String]) -> Vec<Line> {
    let value = serde_json::from_str::<serde_json::Value>(text).unwrap_or_default();
    let Some(all) = value.get("scripts").and_then(|all| all.as_object()) else {
        return Vec::new();
    };
    let section = text.find("\"scripts\"").unwrap_or(0);
    let mut names: Vec<String> = Vec::new();
    for script in scripts {
        let pattern = script
            .contains('*')
            .then(|| glob::Pattern::new(script).ok());
        let matched = |pattern: glob::Pattern| -> Vec<String> {
            all.keys()
                .filter(|name| pattern.matches(name))
                .cloned()
                .collect()
        };
        let scripts = pattern.flatten().map_or(vec![script.clone()], matched);
        for script in scripts {
            names.extend([
                format!("pre{script}"),
                script.clone(),
                format!("post{script}"),
            ]);
        }
    }
    let line = |name: &String| {
        let line = all.get(name)?.as_str()?;
        let key = text[section..].find(&format!("\"{name}\""));
        let before = key.map_or(0, |key| text[..section + key].matches('\n').count());
        Some(Line {
            of: format!("script `{name}`"),
            at: before + 1,
            text: line.replace('\n', " "),
        })
    };
    names.iter().filter_map(line).take(MOST_LINES).collect()
}

/// What a makefile says, as far as it is read.
struct Makefile {
    rules: Vec<Rule>,
    /// The rules of each target, by their place.
    of: HashMap<String, Vec<usize>>,
    set: HashMap<String, String>,
}

struct Rule {
    targets: Vec<String>,
    needs: Vec<String>,
    /// The lines of its recipe with their places from 1.
    recipe: Vec<(usize, String)>,
}

impl Makefile {
    /// `text` read, the variables a command has `given` it first.
    fn of(text: &str, given: &[(String, String)]) -> Makefile {
        let mut rules: Vec<Rule> = Vec::new();
        let mut set: HashMap<String, String> = given.iter().cloned().collect();
        let words = |text: &str| {
            text.split_whitespace()
                .map(String::from)
                .collect::<Vec<_>>()
        };
        let bare = |recipe: &str| {
            recipe
                .trim_start_matches(['@', '-', '+', ' ', '\t'])
                .to_string()
        };
        let mut lines = text.lines().enumerate();
        while let Some((at, first)) = lines.next() {
            // A `\` at the end goes on in the next line.
            let mut line = first.to_string();
            while line.ends_with('\\') {
                line.pop();
                let Some((_, next)) = lines.next() else { break };
                line.push_str(next.trim_start());
            }
            if line.starts_with('\t') {
                if let Some(rule) = rules.last_mut() {
                    rule.recipe.push((at + 1, bare(&line)));
                }
                continue;
            }
            let line = line.split('#').next().unwrap_or_default().trim();
            let line = line.strip_prefix("export ").unwrap_or(line);
            let (sign, colon) = (line.find('='), line.find(':'));
            // `X = 1`, `X := 1`; in `a: X = 1` the colon is a rule's.
            if let Some(sign) = sign.filter(|sign| colon.is_none_or(|colon| colon + 2 >= *sign)) {
                let (name, value) = (&line[..sign], line[sign + 1..].trim());
                let adds = name.ends_with('+');
                let name = name.trim_end_matches([':', '?', '+', '!']).trim();
                if given.iter().any(|(fixed, _)| fixed == name) {
                    continue;
                }
                let held = set.entry(name.to_string()).or_default();
                *held = match adds {
                    true => format!("{held} {value}"),
                    false => value.to_string(),
                };
                continue;
            }
            let Some((targets, rest)) = line.split_once(':') else {
                continue;
            };
            let (needs, inline) = rest.split_once(';').unwrap_or((rest, ""));
            let needs = needs.trim_start_matches(':');
            rules.push(Rule {
                targets: words(targets),
                needs: words(needs)
                    .into_iter()
                    .filter(|need| need != "|")
                    .collect(),
                recipe: Vec::from_iter((!inline.is_empty()).then(|| (at + 1, bare(inline)))),
            });
        }
        let mut read = Makefile {
            rules,
            of: HashMap::new(),
            set,
        };
        let mut of: HashMap<String, Vec<usize>> = HashMap::new();
        for (at, rule) in read.rules.iter().enumerate() {
            let names = read.filled(&rule.targets.join(" "), "", &[], 0);
            for name in names.split_whitespace() {
                of.entry(name.to_string()).or_default().push(at);
            }
        }
        read.of = of;
        read
    }

    /// The recipe lines of `targets`, or of the first one the file has, then of what they need, and of what
    /// that needs.
    fn lines(&self, targets: &[String]) -> Vec<Line> {
        let plain = |target: &&String| !target.starts_with('.') && !target.contains('%');
        let mut firsts = self.rules.iter().filter_map(|rule| rule.targets.first());
        let named: Vec<String> = match targets.is_empty() {
            true => firsts.find(plain).cloned().into_iter().collect(),
            false => targets.to_vec(),
        };
        let mut out: Vec<Line> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        let mut next = VecDeque::from(named);
        while let Some(target) = next.pop_front() {
            if out.len() >= MOST_LINES || seen.len() >= MOST_TARGETS {
                break;
            }
            if !seen.insert(target.clone()) {
                continue;
            }
            for rule in self.of.get(&target).into_iter().flatten() {
                let rule = &self.rules[*rule];
                let needs = self.needs(rule, &target);
                out.extend(rule.recipe.iter().map(|(at, line)| Line {
                    of: format!("target `{target}`"),
                    at: *at,
                    text: self.filled(line, &target, &needs, 0),
                }));
                next.extend(needs);
            }
        }
        out.truncate(MOST_LINES);
        out
    }

    fn needs(&self, rule: &Rule, target: &str) -> Vec<String> {
        let needs = self.filled(&rule.needs.join(" "), target, &[], 0);
        needs.split_whitespace().map(String::from).collect()
    }

    /// `text` as the shell gets it: make's variables filled in where the file sets them, `$$` a `$`, and one
    /// it does not set as the shell's of that name.
    fn filled(&self, text: &str, target: &str, needs: &[String], depth: usize) -> String {
        let mut out = String::with_capacity(text.len());
        let mut rest = text;
        while let Some((before, after)) = rest.split_once('$') {
            out.push_str(before);
            let (name, used) = reference(after);
            rest = &after[used..];
            match (name, self.set.get(name)) {
                ("$", _) => out.push('$'),
                ("@", _) => out.push_str(target),
                ("<", _) => out.push_str(needs.first().map_or("", String::as_str)),
                ("^" | "+", _) => out.push_str(&needs.join(" ")),
                ("MAKE", _) => out.push_str("make"),
                ("CURDIR", _) => out.push('.'),
                (_, Some(value)) if depth < MOST_DEPTH => {
                    out.push_str(&self.filled(value, target, needs, depth + 1));
                }
                _ => match name.strip_prefix("shell ") {
                    Some(command) => out.push_str(&format!("$({command})")),
                    None if name.chars().all(|c| c.is_alphanumeric() || c == '_') => {
                        out.push_str(&format!("${{{name}}}"));
                    }
                    // A function of make's: not worked out.
                    None => out.push_str("${MAKE_VALUE}"),
                },
            }
        }
        out.push_str(rest);
        out
    }
}

/// What a `$` of a makefile stands before in `after`, its name and how much of the text it takes: `(X)`,
/// `{X}`, `@`, `$`.
fn reference(after: &str) -> (&str, usize) {
    let Some(first) = after.chars().next() else {
        return ("MAKE_VALUE", 0);
    };
    let close = match first {
        '(' => ')',
        '{' => '}',
        _ => return (&after[..first.len_utf8()], first.len_utf8()),
    };
    let mut open = 0usize;
    for (at, c) in after.char_indices() {
        if c == first {
            open += 1;
        } else if c == close {
            open -= 1;
        }
        if open == 0 {
            return (&after[1..at], at + 1);
        }
    }
    ("MAKE_VALUE", after.len())
}

#[cfg(test)]
mod tests {
    use super::{package_lines, runner, Makefile, Runner};
    use crate::context::shell;

    fn run(line: &str) -> Option<(String, Vec<String>)> {
        let parsed = shell::parse(line);
        let mut commands = parsed.commands.iter();
        let (what, runner) = commands.find_map(|cmd| runner(&cmd.words))?;
        let names = match runner {
            Runner::Package { scripts, .. } => scripts,
            Runner::Make { targets, .. } => targets,
        };
        Some((what, names))
    }

    #[test]
    fn what_a_command_runs_by_its_name() {
        for (line, what, names) in [
            ("npm run wipe", "npm run wipe", vec!["wipe"]),
            ("npm run -s wipe -- --all", "npm run wipe", vec!["wipe"]),
            ("npm --prefix app run wipe", "npm run wipe", vec!["wipe"]),
            ("npm run wipe --prefix app", "npm run wipe", vec!["wipe"]),
            ("npm test", "npm test", vec!["test"]),
            ("npm test unit", "npm test", vec!["test"]),
            ("yarn wipe all", "yarn wipe", vec!["wipe"]),
            ("pnpm -C app run wipe", "pnpm run wipe", vec!["wipe"]),
            ("bun run wipe", "bun run wipe", vec!["wipe"]),
            (
                "run-s -s wipe 'lint:* -- --fix'",
                "run-s wipe lint:*",
                vec!["wipe", "lint:*"],
            ),
            ("npm ci", "npm ci", vec!["install", "prepublish", "prepare"]),
            ("yarn", "yarn", vec!["install", "prepublish", "prepare"]),
            ("npm pack", "npm pack", vec!["pack", "prepare"]),
            ("make", "make", vec![]),
            (
                "make -j 4 clean all",
                "make clean all",
                vec!["clean", "all"],
            ),
            ("make -C app D=x wipe", "make wipe", vec!["wipe"]),
        ] {
            let names: Vec<String> = names.into_iter().map(String::from).collect();
            assert_eq!(run(line), Some((what.to_string(), names)), "{line}");
        }
        for line in [
            "npm install x",
            "npm ls",
            "npm run",
            "npm run wipe -w app",
            "yarn --version",
            "bun test",
            "node x.js",
            "npm run \"$S\"",
            "pnpm --filter app wipe",
        ] {
            assert_eq!(run(line), None, "{line}");
        }
    }

    #[test]
    fn a_package_script_is_read_with_those_around_it() {
        let text = "{\n \"name\": \"x\",\n \"scripts\": {\n  \"prewipe\": \"ls\",\n  \"wipe\": \"rm -rf d\",\n  \"build\": \"tsc\"\n }\n}\n";
        let lines = |script: &str| {
            let lines = package_lines(text, &[script.to_string()]).into_iter();
            lines.map(|line| (line.at, line.text)).collect::<Vec<_>>()
        };
        let line = |at: usize, text: &str| (at, text.to_string());
        assert_eq!(lines("wipe"), [line(4, "ls"), line(5, "rm -rf d")]);
        assert_eq!(lines("build"), [line(6, "tsc")]);
        assert_eq!(lines("w*"), lines("wipe"));
        assert!(lines("none").is_empty());
    }

    #[test]
    fn a_target_runs_its_recipe_and_those_of_what_it_needs() {
        let text = "D := $(HOME)/x\nOUT ?= build\n.PHONY: all wipe\nall: wipe $(OUT)\n\t@echo done \\\n\t  now\n\nwipe: ; rm -rf $(D)\nbuild: deep\n\t-mkdir -p $@ && for f in *.c; do cc $$f; done\n\t$(MAKE) other N=$(shell ls)\ndeep:\n\tls\n";
        let lines = |given: &[(&str, &str)], targets: &[&str]| {
            let given: Vec<(String, String)> = given
                .iter()
                .map(|(a, b)| (a.to_string(), b.to_string()))
                .collect();
            let targets: Vec<String> = targets.iter().map(|t| t.to_string()).collect();
            let lines = Makefile::of(text, &given).lines(&targets).into_iter();
            lines.map(|line| (line.at, line.text)).collect::<Vec<_>>()
        };
        let line = |at: usize, text: &str| (at, text.to_string());
        let build = [
            line(10, "mkdir -p build && for f in *.c; do cc $f; done"),
            line(11, "make other N=$(ls)"),
        ];
        let all = [line(5, "echo done now"), line(8, "rm -rf ${HOME}/x")];
        let deep = [&build[..], &[line(13, "ls")]].concat();
        assert_eq!(lines(&[], &[]), [&all[..], &deep[..]].concat());
        assert_eq!(lines(&[], &["build"]), deep);
        assert_eq!(
            lines(&[("D", "/tmp/y")], &["wipe"]),
            [line(8, "rm -rf /tmp/y")]
        );
        assert!(lines(&[], &["none"]).is_empty());
    }
}

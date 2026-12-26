//! The folders a script makes for itself in the system's temporary folder, a home for its tests above all:
//! `with tempfile.TemporaryDirectory() as home:`, then `home + "/.ssh"`. A path after a name the reader
//! cannot know counts in the user's home; one after such a folder is not there.

use std::collections::BTreeSet;
use std::ops::Range;

use super::discovery::Kind;
use super::programs::reads_home;
use super::source::{assigned_at, code_words, is_name, statement_of, text_spans};
use crate::gates::envread::calls;

/// What makes a folder in the system's temporary folder, or names that one.
const MAKERS: &[&str] = &[
    "TemporaryDirectory(",
    "mkdtemp(",
    "mkdtempSync(",
    "gettempdir(",
    "tmpdir()",
    "NamedTemporaryFile(",
];
/// The folders pytest gives a test, by the names of its fixtures.
const FIXTURES: &[&str] = &["tmp_path", "tmpdir"];

/// Most names of a script that are followed.
const MOST_NAMES: usize = 64;

fn part(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '_' | '$')
}

/// Whether every mention of `path` in `code`, as the reader has it, stands after a folder the script made
/// for itself: `home + "/.ssh/id_rsa"`, `f"{home}/.ssh"`, `` `${home}/.ssh` ``.
pub(super) fn only_in_a_made_home(code: &str, path: &str, kind: Kind) -> bool {
    if !path.starts_with('/') || !(MAKERS.iter().chain(FIXTURES)).any(|made| code.contains(made)) {
        return false;
    }
    let (comments, texts) = text_spans(code, kind);
    let made = made_names(code, &texts);
    let outside = |at: &usize| !crate::gates::secrets::in_spans(&comments, *at);
    let mut mentions = code.match_indices(path).map(|(at, _)| at).filter(outside);
    let after_one = |at: usize| {
        let before = &code[..at];
        // The value put into a text: `{home}/.ssh`, `${home}/.ssh`.
        let filled = before.strip_suffix('}').and_then(|inner| {
            let name = &inner[inner.rfind('{')? + 1..];
            Some(name.trim())
        });
        let joined = || {
            let quote = |c: char| matches!(c, '"' | '\'' | '`');
            let before = before.strip_suffix(quote)?.trim_end().strip_suffix('+')?;
            let before = before.trim_end();
            Some(&before[before.trim_end_matches(part).len()..])
        };
        let name = filled.or_else(joined);
        name.is_some_and(|name| made.contains(name))
    };
    let first = mentions.next();
    first.is_some_and(after_one) && mentions.all(after_one)
}

/// The names of `code` that only ever hold a folder of the system's temporary folder, or a path in one.
fn made_names<'a>(code: &'a str, texts: &'a [Range<usize>]) -> BTreeSet<&'a str> {
    // Each name with what the code gives it, and where the names it gives something stand.
    let mut given: Vec<(&str, &str)> = Vec::new();
    let mut places: BTreeSet<usize> = BTreeSet::new();
    for (at, _) in code.match_indices('=') {
        let after = &code[at + 1..];
        let before = code[..at].trim_end_matches([' ', '\t']);
        let sets = !after.starts_with(['=', '>', '~'])
            && !before.ends_with(['=', '!', '<', '>', '+', '-', '*', '/', '|', '&'])
            && !crate::gates::secrets::in_spans(texts, at);
        let name = &before[before.trim_end_matches(part).len()..];
        let lead = before[..before.len() - name.len()].trim_end_matches([' ', '\t']);
        let words = ["const", "let", "var"];
        let statement = lead.is_empty()
            || lead.ends_with(['\n', ';', ':', '{'])
            || words.iter().any(|word| lead.ends_with(word));
        if sets && statement && is_name(name) && given.len() < MOST_NAMES {
            given.push((name, statement_of(after.trim_start())));
            places.insert(before.len() - name.len());
        }
    }
    // `with tempfile.TemporaryDirectory() as home:`
    for (at, _) in code.match_indices(" as ") {
        let line = &code[code[..at].rfind('\n').map_or(0, |i| i + 1)..at];
        let rest = &code[at + 4..];
        let name = &rest[..rest.find(|c| !part(c)).unwrap_or(rest.len())];
        let opened = line.trim_start().strip_prefix("with ");
        if let Some(opened) = opened.filter(|_| is_name(name) && given.len() < MOST_NAMES) {
            given.push((name, opened));
        }
    }
    // A name that gets a value elsewhere too, one not worked out here: a parameter, a loop's
    // variable, `home, rest = …`.
    let elsewhere = |name: &str, fixture: bool| {
        code_words(code, name, texts).any(|(at, end)| {
            let (before, after) = (&code[..at], &code[end..]);
            let function = before.rfind("def ").map(|def| &before[def + 4..]);
            let test = fixture && function.is_some_and(|function| function.starts_with("test"));
            let line = &before[before.rfind(['\n', ';']).map_or(0, |i| i + 1)..];
            let turn = |text: &str| text.contains(" in ") || text.contains(" of ");
            let looped = line.rfind("for ").is_some_and(|at| !turn(&line[at..]))
                && turn(after.lines().next().unwrap_or_default());
            (calls::is_parameter(before, after) && !test)
                || looped
                || after.trim_start_matches(' ').starts_with(":=")
                || (assigned_at(code, at) && !places.contains(&at))
        })
    };
    let mut made: BTreeSet<&str> = BTreeSet::new();
    let unset = |name: &&&str| !given.iter().any(|(given, _)| given == *name);
    let fixtures = FIXTURES.iter().filter(unset);
    made.extend(fixtures.filter(|name| !elsewhere(name, true)));
    let other: BTreeSet<&str> = given.iter().map(|(name, _)| *name).collect();
    let other: BTreeSet<&str> = other
        .into_iter()
        .filter(|name| elsewhere(name, false))
        .collect();
    let home = |value: &str| {
        let homes = ["expanduser", "HOME", "homedir", "Path.home", "\"~", "'~"];
        reads_home(value) || homes.iter().any(|home| value.contains(home))
    };
    // A name made of another one that holds one: a few steps are enough.
    for _ in 0..4 {
        let mentions = |value: &str, name: &str| code_words(value, name, &[]).next().is_some();
        let from_one = |name: &str, value: &str| {
            MAKERS.iter().any(|maker| value.contains(maker))
                || made.iter().any(|of| *of != name && mentions(value, of))
        };
        let more: Vec<&str> = given
            .iter()
            .map(|(name, _)| *name)
            .filter(|name| {
                let mut values = given.iter().filter(|(other, _)| other == name);
                let one = values.clone().any(|(_, value)| from_one(name, value));
                // `home = os.path.realpath(home)` keeps what the name held.
                let kept = |value: &str| from_one(name, value) || mentions(value, name);
                one && !other.contains(name) && values.all(|(_, value)| kept(value) && !home(value))
            })
            .collect();
        let before = made.len();
        made.extend(more);
        if made.len() == before {
            break;
        }
    }
    made
}

#[cfg(test)]
mod tests {
    use super::{only_in_a_made_home, Kind};

    #[test]
    fn a_folder_the_script_makes_for_itself_is_not_the_home() {
        let store = "/.netrc";
        let py = |code: &str| only_in_a_made_home(code, store, Kind::Python);
        let js = |code: &str| only_in_a_made_home(code, store, Kind::Node);
        for code in [
            "with tempfile.TemporaryDirectory() as home:\n    open(home + \"/.netrc\", \"w\")\n",
            "with tempfile.TemporaryDirectory() as home:\n    home = os.path.realpath(home)\n    open(home + \"/.netrc\")\n",
            "base = tempfile.mkdtemp()\nhome = base + \"/home\"\nopen(f\"{home}/.netrc\", \"w\")\n",
            "def test_a(tmp_path):\n    open(f\"{tmp_path}/.netrc\", \"w\")\n",
        ] {
            assert!(py(code), "{code}");
        }
        assert!(js("const home = fs.mkdtempSync(path.join(os.tmpdir(), 'x'));\nfs.writeFileSync(home + '/.netrc', 'x');\n"));
        assert!(js(
            "const home = fs.mkdtempSync('/tmp/x');\nfs.writeFileSync(`${home}/.netrc`, 'x');\n"
        ));
        for code in [
            "const home = fs.mkdtempSync('/tmp/x');\nfor (const home of homes) console.log(fs.readFileSync(home + '/.netrc'));\n",
            "const home = fs.mkdtempSync('/tmp/x');\nconst show = (home) => console.log(fs.readFileSync(`${home}/.netrc`));\n",
            "let home = fs.mkdtempSync('/tmp/x');\n[home] = places();\nconsole.log(fs.readFileSync(`${home}/.netrc`));\n",
        ] {
            assert!(!js(code), "{code}");
        }
        for code in [
            "print(open(home + \"/.netrc\").read())\n",
            "tmp = tempfile.mkdtemp()\nhome = sys.argv[1]\nprint(open(home + \"/.netrc\").read())\n",
            // A name that may hold the home, too.
            "home = tempfile.mkdtemp()\nhome = os.environ[\"HOME\"]\nprint(open(home + \"/.netrc\").read())\n",
            "home = os.environ.get(\"HOME\") or tempfile.mkdtemp()\nprint(open(home + \"/.netrc\").read())\n",
            // One mention after another name.
            "home = tempfile.mkdtemp()\nopen(home + \"/.netrc\", \"w\")\nprint(open(real + \"/.netrc\").read())\n",
            "tmp = tempfile.mkdtemp()\nprint(open(\"/.netrc\").read())\n",
            // The same name for something else: a loop's, a function's, one of two, a text's.
            "home = tempfile.mkdtemp()\nfor home in homes:\n    print(open(home + \"/.netrc\").read())\n",
            "home = tempfile.mkdtemp()\ndef show(home):\n    print(open(home + \"/.netrc\").read())\nshow(real)\n",
            "home = tempfile.mkdtemp()\nhome, rest = places()\nprint(open(home + \"/.netrc\").read())\n",
            "home = tempfile.mkdtemp()\nrest, home = places()\nprint(open(home + \"/.netrc\").read())\n",
            "home = tempfile.mkdtemp()\nhome: str = places()\nprint(open(home + \"/.netrc\").read())\n",
            "home = tempfile.mkdtemp()\nif (home := places()):\n    print(open(home + \"/.netrc\").read())\n",
            "def show(tmp_path):\n    print(open(f\"{tmp_path}/.netrc\").read())\nshow(real)\n",
        ] {
            assert!(!py(code), "{code}");
        }
    }
}

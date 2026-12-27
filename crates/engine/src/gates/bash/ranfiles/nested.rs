//! The lines of a shell script that may run another script, each as it can be read alone: with what the script
//! names in the lines before it (its own folder, a path in a variable) and in the folders it may have gone to.

use std::path::{Path, PathBuf};

use super::discovery::may_run_a_script;
use super::functions::closing;
use super::{
    assignment_alone, heredoc_ends, logical_lines, loop_text, moves_on, numbered_lines,
    spelled_out, with_value,
};
use crate::context::shell;
use crate::gates::{bash, targets};

/// Most variables kept for the lines after them.
const MOST_KEPT: usize = 32;

/// Most folders that a line is read in.
const MOST_FOLDERS: usize = 8;

/// How the text of a script spells its own path.
const ITSELF: &[&str] = &[
    "${BASH_SOURCE[0]:-$0}",
    "${BASH_SOURCE[0]}",
    "${BASH_SOURCE:-$0}",
    "${BASH_SOURCE}",
    "$BASH_SOURCE",
    "${0}",
    "$0",
];

/// The lines of the script `text` at `script`, run in `dir`, that may run a script, its loops as one, each with
/// a folder it may run in: `dir`, and those that the lines before it go to.
pub(super) fn lines(text: &str, script: &Path, dir: &Path) -> Vec<(String, PathBuf)> {
    let own = targets::spelled(script);
    let top = script
        .ancestors()
        .find(|dir| crate::localfs::exists(dir.join(".git")));
    let top = top.map(targets::spelled);
    let all = logical_lines(text);
    let (mut out, mut folders) = (Vec::new(), vec![dir.to_path_buf()]);
    let mut values: Vec<(String, String)> = Vec::new();
    for (at, line) in all.iter().enumerate() {
        let after = all[at + 1..].iter().map(String::as_str);
        let line = loop_text(line, after).unwrap_or_else(|| line.clone());
        let line = match line.contains('$') {
            true => {
                let line = with_places(&line, &own, top.as_deref());
                let line = values.iter().fold(line, |line, (name, value)| {
                    if line.contains(name.as_str()) {
                        with_value(&line, name, value)
                    } else {
                        line
                    }
                });
                // `$(dirname "$DIR")`, with what is known of it.
                with_places(&line, &own, top.as_deref())
            }
            false => line,
        };
        if let Some((name, value)) = assignment_alone(&line) {
            values.retain(|(known, _)| *known != name);
            let bare = value.trim_matches(['"', '\'']);
            if spelled_out(bare) && !bare.contains(['"', '\'']) && values.len() < MOST_KEPT {
                values.push((name, bare.to_string()));
            }
        }
        if may_run_a_script(&line) {
            let elsewhere = folders.iter().filter(|folder| *folder != dir);
            let folders = std::iter::once(dir).chain(elsewhere.map(PathBuf::as_path));
            out.extend(folders.map(|folder| (line.clone(), folder.to_path_buf())));
        }
        if moves_on(&line) {
            folders = entered(&line, &folders);
        }
    }
    out
}

/// The files that the shell `text` writes from here-documents, by the words that name them, each with what goes
/// into it: `cat > x.py <<'E'`, `tee x.sh <<E`.
pub(super) fn here_documents(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if !text.contains("<<") {
        return out;
    }
    let all: Vec<&str> = text.lines().collect();
    for (at, line) in numbered_lines(text) {
        let Some((end, tabs)) = heredoc_ends(&line).into_iter().next() else {
            continue;
        };
        let bare = |raw: &&str| match tabs {
            true => raw.trim_start_matches('\t').to_string(),
            false => raw.to_string(),
        };
        let body = all.iter().skip(at).map(bare);
        let body: Vec<String> = body.take_while(|raw| *raw != end).collect();
        let body = format!("{}\n", body.join("\n"));
        // The line alone: what it is given goes to its last command.
        let parsed = shell::parse(&format!("{line}\n{end}"));
        let teed = parsed.commands.iter().filter(|cmd| cmd.program() == "tee");
        let teed = teed.flat_map(|cmd| cmd.words.iter().skip(1).map(|word| &word.text));
        let files = teed.chain(&parsed.output_files);
        let files = files.filter(|file| !file.starts_with('-') && !file.starts_with("/dev/"));
        out.extend(files.map(|file| (file.clone(), body.clone())));
    }
    out
}

/// The folders the shell `line` leaves a script in that runs it in one of `from`.
fn entered(line: &str, from: &[PathBuf]) -> Vec<PathBuf> {
    let parsed = shell::parse(&format!("{line}\ntrue"));
    let mut out: Vec<PathBuf> = Vec::new();
    for dir in from {
        let last = parsed.commands.last();
        let dirs = last.and_then(|last| bash::directories(last, &parsed, dir));
        for folder in dirs.into_iter().flat_map(|dirs| dirs.current) {
            if out.len() < MOST_FOLDERS && !out.contains(&folder) {
                out.push(folder);
            }
        }
    }
    out
}

/// Shell `line` of the script at `own`, in a repository at `top`, with each place it works out put in: `$0`,
/// `${0%/*}`, `$(dirname "$0")`, `$(cd "$(dirname "$0")" && pwd)`, `$(git rev-parse --show-toplevel)`.
fn with_places(line: &str, own: &str, top: Option<&str>) -> String {
    let folder = own.rsplit_once('/').map_or(".", |(folder, _)| folder);
    let mut line = line.to_string();
    for cut in ["${BASH_SOURCE[0]%/*}", "${BASH_SOURCE%/*}", "${0%/*}"] {
        line = line.replace(cut, folder);
    }
    for name in ITSELF {
        line = line.replace(name, own);
    }
    let mut out = String::with_capacity(line.len());
    let mut rest = line.as_str();
    while let Some((before, after)) = rest.split_once("$(") {
        out.push_str(before);
        let open = &rest[before.len() + 1..];
        let Some(end) = closing(open) else {
            out.push_str("$(");
            rest = after;
            continue;
        };
        let inner = with_places(&open[1..end], own, top);
        match printed(&inner, top) {
            Some(place) => out.push_str(&place),
            None => out.push_str(&format!("$({inner})")),
        }
        rest = &open[end + 1..];
    }
    out.push_str(rest);
    out
}

/// The path that the shell command `inner` prints, where it is one that says where something is.
fn printed(inner: &str, top: Option<&str>) -> Option<String> {
    let mut words = inner.split_whitespace();
    let program = words.next()?;
    let mut given = words
        .filter(|word| !word.starts_with('-') && !word.contains('>'))
        .map(|word| word.trim_matches(['"', '\'', ';']));
    let place = match program {
        "dirname" => {
            let path = given.next()?;
            path.rsplit_once('/').map_or(".", |(folder, _)| folder)
        }
        "realpath" | "readlink" => given.next()?,
        "cd" => {
            let folder = given.next()?;
            given.any(|word| word == "pwd").then_some(folder)?
        }
        "git" if inner.contains("--show-toplevel") => top?,
        _ => return None,
    };
    let known = spelled_out(place) && !place.contains(['"', '\'']);
    (known && !place.is_empty()).then(|| place.to_string())
}

#[cfg(test)]
mod tests {
    use super::with_places;

    #[test]
    fn the_files_of_here_documents_are_read() {
        let text = "cd x\ncat <<'E' > \"$T/a.py\"\nprint(1)\nE\ntee b.sh <<-X\n\tls\n\tX\ncat <<E\nno\nE\n";
        let file = |name: &str, text: &str| (name.to_string(), text.to_string());
        let want = [file("$T/a.py", "print(1)\n"), file("b.sh", "ls\n")];
        assert_eq!(super::here_documents(text), want);
    }

    #[test]
    fn the_places_a_script_works_out_are_put_in() {
        for (line, want) in [
            ("bash \"$(dirname \"$0\")/b.sh\"", "bash \"/r/t/b.sh\""),
            (
                "D=\"$(cd \"$(dirname \"${BASH_SOURCE[0]}\")\" >/dev/null 2>&1 && pwd -P)\"",
                "D=\"/r/t\"",
            ),
            ("D=$(cd -- \"$(dirname -- \"$0\")/..\"; pwd)", "D=/r/t/.."),
            ("\"${BASH_SOURCE%/*}/b.sh\" x", "\"/r/t/b.sh\" x"),
            ("D=$(dirname \"$(realpath \"$0\")\")", "D=/r/t"),
            ("cd \"$(git rev-parse --show-toplevel)\"", "cd \"/r\""),
            (
                "cd $(git rev-parse --git-dir)",
                "cd $(git rev-parse --git-dir)",
            ),
            ("D=$(cd \"$X\" && pwd)", "D=$(cd \"$X\" && pwd)"),
            ("echo $(date) $(", "echo $(date) $("),
        ] {
            assert_eq!(with_places(line, "/r/t/a.sh", Some("/r")), want, "{line}");
        }
    }
}

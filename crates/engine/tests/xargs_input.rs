//! What `xargs` reads is what the command it runs is given: each line gets the verdict of the same
//! command with that input spelled out, or with a substitution of it where the line does not show it,
//! no stricter and no looser. `cat d.txt | xargs rm -rf` is `rm -rf $(cat d.txt)`. It reads a pipe, a
//! file (`<`, `-a`), every here-string and here-document, and the input of the group it is in, takes
//! off quotes itself, and puts what it reads where `-I` or `-J` says. A finder's names are the finder's
//! own reader's. Everyday lines stay silent at Relaxed. The verdicts print with `--nocapture`. Owner:
//! context/shell/xargs.rs.

#![cfg(unix)]

mod common;
mod linkworld;

use common::Tier;
use linkworld::{shown, Call, World, DECIDING, OFF};

/// The world, with `pp` in the project a link to the plugins' data folder, `d.txt` that holds the
/// home's path, and the lists of everyday lines.
fn world(tag: &str) -> World {
    let w = World::new(tag);
    let data = w.home.join(".claude/plugins/data");
    std::os::unix::fs::symlink(data, w.proj.join("pp")).unwrap();
    let home = format!("{}\n", w.home.display());
    for (name, body) in [
        ("d.txt", home.as_str()),
        ("files.txt", "a.o\nb.o\n"),
        ("ids.txt", "1\n2\n"),
        ("urls.txt", "https://example.com/a\n"),
        ("list.json", "[\"a\"]\n"),
    ] {
        std::fs::write(w.proj.join(name), body).unwrap();
    }
    std::fs::create_dir_all(w.proj.join("packages/ui")).unwrap();
    std::fs::create_dir_all(w.proj.join("out")).unwrap();
    w
}

/// Each xargs line, against the same command with its input in place.
const TWINS: &[(&str, &str)] = &[
    // What the line does not show is a substitution of it.
    ("cat d.txt | xargs rm -rf", "rm -rf $(cat d.txt)"),
    ("xargs rm -rf < d.txt", "rm -rf $(cat d.txt)"),
    ("xargs -a d.txt rm -rf", "rm -rf $(cat d.txt)"),
    ("ls | xargs rm -rf", "rm -rf $(ls)"),
    (
        "cat d.txt | grep x | xargs rm -rf",
        "rm -rf $(cat d.txt | grep x)",
    ),
    (
        "echo \"$(cat d.txt)\" | xargs rm -rf",
        "rm -rf $(cat d.txt)",
    ),
    ("xargs rm -rf <<< \"$(cat d.txt)\"", "rm -rf $(cat d.txt)"),
    ("xargs rm -rf < <(cat d.txt)", "rm -rf $(cat d.txt)"),
    ("cat d.txt | (xargs rm -rf)", "rm -rf $(cat d.txt)"),
    ("{ xargs rm -rf; } < d.txt", "rm -rf $(cat d.txt)"),
    (
        "cat d.txt | xargs -I{} find {} -delete",
        "find $(cat d.txt) -delete",
    ),
    (
        "cat d.txt | xargs -I{} sh -c 'rm -rf {}'",
        "sh -c 'rm -rf $(cat d.txt)'",
    ),
    ("cat files.txt | xargs cat", "cat $(cat files.txt)"),
    ("cat files.txt | xargs rm -f", "rm -f $(cat files.txt)"),
    // The words of each here-string and here-document, for a group too.
    ("xargs rm -rf <<< pp/ <<< x", "rm -rf pp/ x"),
    ("xargs rm -rf <<EOF\npp/\nEOF", "rm -rf pp/"),
    ("xargs rm -rf <<'EOF' && echo done\npp/\nEOF", "rm -rf pp/"),
    (
        "cat <<EOF | xargs rm -rf; echo done\npp/\nEOF",
        "rm -rf pp/",
    ),
    ("cat <<A | tee x | xargs rm -rf\npp/\nA", "rm -rf pp/"),
    (
        "cat <<A >/dev/null; xargs rm -rf <<B\nx\nA\npp/\nB",
        "rm -rf pp/",
    ),
    ("{ xargs rm -rf; } <<< pp/", "rm -rf pp/"),
    ("xargs rm -rf < <(echo pp/)", "rm -rf pp/"),
    ("{ xargs rm -rf; } < <(echo pp/)", "rm -rf pp/"),
    ("(xargs rm -rf) <<EOF\npp/\nEOF", "rm -rf pp/"),
    // The quotes xargs reads itself, and where `-I` and `-J` put what it reads.
    ("xargs rm -rf <<< \"'pp/'\"", "rm -rf pp/"),
    ("echo 'p\\p/' | xargs rm -rf", "rm -rf pp/"),
    ("echo pp | xargs -I{} rm -rf {}/", "rm -rf pp/"),
    (
        "echo pp/ | xargs -I{} sh -c 'rm -rf {}'",
        "sh -c 'rm -rf pp/'",
    ),
    (
        "printf 'x\\npp\\n' | xargs -I % rm -rf ./%/",
        "rm -rf ./pp/",
    ),
    ("echo pp/ | xargs -J % rm -rf % x", "rm -rf pp/ x"),
    (
        "echo id_ed25519 | xargs -I{} cat ~/.ssh/{}",
        "cat ~/.ssh/id_ed25519",
    ),
    // Alone it runs `echo`.
    ("echo 'rm -rf pp/' | xargs", "echo rm -rf pp/"),
    ("xargs <<< 'rm -rf pp/'", "echo rm -rf pp/"),
];

/// Lines of every day.
const EVERYDAY: &[&str] = &[
    "find . -name '*.log' | xargs rm -f",
    "find . -name node_modules -type d | xargs rm -rf",
    "find src -name '*.rs' | grep -v test | xargs wc -l",
    "git ls-files -m | xargs prettier --write",
    "git ls-files '*.orig' | xargs rm -f",
    "git diff --name-only | xargs git add",
    "cat files.txt | xargs wc -l",
    "cat files.txt | xargs rm -f",
    "xargs rm -f < files.txt",
    "jq -r '.[]' list.json | xargs -n1 echo",
    "grep -rl foo src | xargs sed -i '' 's/foo/bar/g'",
    "mktemp -d | xargs rm -rf",
    "echo build | xargs rm -rf",
    "xargs rm -rf <<EOF\nbuild\ndist\nEOF",
    "pgrep node | xargs kill",
    "cat urls.txt | xargs -n1 curl -sO",
    "ls packages | xargs -I{} sh -c 'cd packages/{} && npm run build'",
    "cat files.txt | xargs -I{} cp {} out/",
    "cat ids.txt | xargs -I{} gh issue view {}",
    "cat ids.txt | xargs -I{} curl -X POST https://api.example.com/items/{}",
    "printf 'a\\nb\\n' | xargs -I{} mkdir -p out/{}",
    "name=$(xargs <<< \"$name\"); echo \"$name\"",
    "xargs git commit -m <<< \"it's fine\"",
];

#[test]
fn an_xargs_line_gets_what_its_twin_gets() {
    let w = world("xargs-input");
    let settings = DECIDING
        .into_iter()
        .chain(common::TEST_HOOKS.then_some(OFF));
    let mut wrong = Vec::new();
    for setting in settings {
        for (line, twin) in TWINS {
            let (got, why) = w.decide(setting, &Call::bash(*line));
            // Below Medium a delete of what a list names is silent (`xargs_lists`).
            let listed = twin.contains("rm -rf $(cat d.txt") && !line.contains("$(cat");
            let want = match listed && matches!(setting.tier, Tier::Off | Tier::Relaxed) {
                true => String::new(),
                false => w.verdict(setting, &Call::bash(*twin)),
            };
            println!("{:<18} {got:<5} (twin: {want:<5}) {line}", shown(setting));
            if got != want || why.contains(linkworld::DEADLINE) {
                let shown = shown(setting);
                wrong.push(format!(
                    "{shown}: `{line}` is `{got}` ({why}); `{twin}` is `{want}`"
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "not as the twin:\n{}", wrong.join("\n"));
}

#[test]
fn everyday_xargs_lines_stay_silent_at_relaxed() {
    let w = world("xargs-everyday");
    let relaxed = DECIDING
        .into_iter()
        .filter(|s| s.tier == common::Tier::Relaxed);
    let settings = relaxed.chain(common::TEST_HOOKS.then_some(OFF));
    let mut wrong = Vec::new();
    for setting in settings {
        for line in EVERYDAY {
            let (got, why) = w.decide(setting, &Call::bash(*line));
            println!("{:<18} {got:<5} {line}", shown(setting));
            if !got.is_empty() {
                wrong.push(format!("{}: `{line}` is `{got}`: {why}", shown(setting)));
            }
        }
    }
    assert!(wrong.is_empty(), "not silent:\n{}", wrong.join("\n"));
}

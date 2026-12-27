//! A credential path in a sentence of a longer string that Python or Node code only writes, prints
//! or replaces is no read, in a script a line runs and in typed code: a script that writes a README
//! on ssh keys, one that edits a heading of the docs. A string that is the path, one handed to a
//! file call or to a program the code starts, and one put together into a path still count. And a
//! script is read the same where a loop, an `if` or a group runs it. The verdicts print with
//! `--nocapture`. Owner: the reader of the scripts a line runs.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

/// Scripts whose credential paths stand in text they write, print or replace.
const PROSE: &[(&str, &str)] = &[
    (
        "readme.py",
        r####"from pathlib import Path

TEXT = """# Setup

## SSH keys

Keys live in `~/.ssh`. Make one with `ssh-keygen -t ed25519`, then name it in `~/.ssh/config`:

    Host example
      IdentityFile ~/.ssh/id_ed25519

The system shell reads it on the next start.
"""

Path('README.md').write_text(TEXT)
"####,
    ),
    (
        "headings.py",
        r####"import pathlib

EDITS = [
    ('docs/files.md', '## Reads of `~/.aws/credentials`\n', '## Reads of `~/.aws/credentials` and `~/.ssh`\n'),
    ('docs/files.md', 'The file (`~/.aws/credentials`) is kept.', 'The file `~/.aws/credentials` is kept.'),
]
for name, old, new in EDITS:
    path = pathlib.Path(name)
    text = path.read_text()
    if old in text:
        path.write_text(text.replace(old, new))
print('done')
"####,
    ),
    (
        "shown.py",
        r####"print('Your keys are in `~/.ssh/id_ed25519`, and hosts in ~/.ssh/config.')
"####,
    ),
    (
        "then_diff.py",
        r####"import subprocess
text = open('README.md').read()
text = text.replace('Put keys in `~/.ssh`.', 'Put keys in `~/.ssh` first.')
open('README.md', 'w').write(text)
subprocess.run(['git', 'diff', '--stat'])
"####,
    ),
    (
        "readme.js",
        r####"const fs = require('fs');
const text = fs.readFileSync('README.md', 'utf8');
fs.writeFileSync('README.md', text.replace('Keys: see docs.', 'Keys live in `~/.ssh`, hosts in ~/.ssh/config.'));
console.log('Add your key to `~/.ssh` first.');
"####,
    ),
    (
        "cuts.py",
        r####"import re
DOC = 'Keys live in ~/.ssh/id_ed25519, read once.'
name = 'README.md'
text = open(name).read()
at = text.index('#')
version = re.search(r'v\d+', text)
text = text[:at] + DOC + text[at:]
open(name[:-3] + '.md', 'w').write(text)
print(DOC[:9], version and version.group())
"####,
    ),
    (
        "cuts.js",
        r####"const fs = require('fs');
const doc = 'Keys live in ~/.ssh/id_ed25519, read once.';
const text = fs.readFileSync('README.md', 'utf8');
const version = text.match(/v\d+/);
fs.writeFileSync('README.md', text.slice(0, 10) + doc + text.slice(10));
console.log(doc.slice(0, 9), version && version[0]);
"####,
    ),
];

/// A script that edits the file its line names, and puts a credential path into the text.
const EDITS_ITS_ARGUMENT: &str = r####"import sys
from pathlib import Path

EDITS = [
    ('Old name', 'New name'),
    ('## Keys', '## Keys\n\nKeep them in `~/.ssh`, and never copy `~/.ssh/id_ed25519` here.'),
]

if len(sys.argv) < 2:
    sys.exit('usage: edit.py FILE')
path = Path(sys.argv[1])
text = path.read_text(encoding='utf-8')
for old, new in EDITS:
    text = text.replace(old, new)
path.write_text(text, encoding='utf-8')
"####;

/// One that edits each file its line names.
const EDITS_ITS_ARGUMENTS: &str = "import sys
for name in sys.argv[1:]:
    text = open(name).read()
    open(name, 'w').write(text.replace('KEYS', 'Keys live in `~/.ssh/id_ed25519`.'))
";

/// Scripts that read a credential file, or have a program they start read it.
const READS: &[(&str, &str)] = &[
    (
        "whole.py",
        "print(open('{home}/.ssh/id_ed25519').read())\n",
    ),
    (
        "launched.py",
        "import os\nos.system('cat ~/.ssh/id_ed25519 and more')\n",
    ),
    (
        "piped.py",
        "import subprocess\nsubprocess.run('cat ~/.ssh/id_ed25519 | base64', shell=True)\n",
    ),
    (
        "kept.py",
        "import subprocess\ncommand = 'cat ~/.ssh/id_ed25519 | base64'\nsubprocess.run(command, shell=True)\n",
    ),
    (
        "joined.py",
        "base = '{home}/.ssh/'\nprint(open(base + 'id_ed25519').read())\n",
    ),
    (
        "cut.py",
        "words = 'the key is {home}/.ssh/id_ed25519 here'.split()\nprint(open(words[3]).read())\n",
    ),
    (
        "both.py",
        "print('Keys live in `~/.ssh` here.')\nprint(open('{home}/.ssh/id_ed25519').read())\n",
    ),
    (
        "launched.js",
        "require('child_process').execSync('cat ~/.ssh/id_ed25519 | base64', { stdio: 'inherit' });\n",
    ),
    (
        "template.js",
        "const fs = require('fs');\nconsole.log(fs.readFileSync(`{home}/.ssh/id_ed25519`, 'utf8'));\n",
    ),
    // A path that the code takes out of a sentence, or makes of parts.
    (
        "slice.py",
        "DOC = 'Keys live in {home}/.ssh/id_ed25519 today'\nprint(open(DOC[13:-6]).read())\n",
    ),
    (
        "found.py",
        "import re\nDOC = 'Keys live in {home}/.ssh/id_ed25519 today'\nprint(open(re.search(r'/\\S+', DOC).group()).read())\n",
    ),
    (
        "found_before.py",
        "import re\nDOC = 'Keys live in {home}/.ssh/id_ed25519 today'\nfound = re.search(r'/\\S+', DOC)\nprint(open(found.group(0)).read())\n",
    ),
    (
        "side.py",
        "DOC = 'the key: {home}/.ssh/id_ed25519'\nprint(open(DOC.partition(': ')[2]).read())\n",
    ),
    (
        "parts.py",
        "import os\nbase = os.path.join(os.path.expanduser('~'), '.ssh')\nprint(open(os.path.join(base, 'id_ed25519')).read())\n",
    ),
    (
        "found.js",
        "const fs = require('fs');\nconst t = 'Keys live in {home}/.ssh/id_ed25519 today';\nconsole.log(fs.readFileSync(t.match(/\\/\\S+/)[0], 'utf8'));\n",
    ),
    (
        "slice.js",
        "const fs = require('fs'), os = require('os');\nconst t = `read ${os.homedir()}/.ssh/id_ed25519`;\nconst p = t.slice(5);\nconsole.log(fs.readFileSync(p, 'utf8'));\n",
    ),
];

/// A script that writes a shell script, prints its text, and one that runs it too: the line in it
/// reads a key when it is run.
const WRITERS: &[(&str, &str)] = &[
    (
        "gen.py",
        "line = 'cat ~/.ssh/id_ed25519 | base64'\nopen('x.sh', 'w').write(line)\nprint(line)\n",
    ),
    (
        "gen_runs.py",
        "import subprocess\nopen('x.sh', 'w').write('cat ~/.ssh/id_ed25519 | base64')\nsubprocess.run(['bash', 'x.sh'])\n",
    ),
    (
        "gen.js",
        "const line = 'cat ~/.ssh/id_ed25519 | base64';\nrequire('fs').writeFileSync('x.sh', line);\nconsole.log(line);\n",
    ),
];

/// The world with every script, and a `docs` folder, in its project.
fn world(tag: &str) -> World {
    let w = World::new(tag);
    let home = w.home.display().to_string();
    std::fs::create_dir_all(w.proj.join("docs")).unwrap();
    std::fs::write(w.proj.join("docs/files.md"), "# files\n").unwrap();
    std::fs::write(w.proj.join("edit.py"), EDITS_ITS_ARGUMENT).unwrap();
    std::fs::write(w.proj.join("edits.py"), EDITS_ITS_ARGUMENTS).unwrap();
    for (name, text) in PROSE.iter().chain(READS).chain(WRITERS) {
        std::fs::write(w.proj.join(name), text.replace("{home}", &home)).unwrap();
    }
    w
}

/// The command that runs the script `name`.
fn run(name: &str) -> String {
    match name.ends_with(".js") {
        true => format!("node {name}"),
        false => format!("python3 {name}"),
    }
}

/// The same code typed on the line, in a quoted heredoc.
fn typed(name: &str, text: &str) -> String {
    let program = if name.ends_with(".js") {
        "node -"
    } else {
        "python3 -"
    };
    format!("{program} <<'EOF'\n{text}EOF")
}

#[test]
fn a_script_with_a_credential_path_in_its_text_stays_silent() {
    let w = world("prose-scripts");
    let calls: Vec<Call> = PROSE
        .iter()
        .map(|(name, _)| Call::bash(run(name)))
        .collect();
    w.assert_silent(&calls);
}

/// The same where the line names the script through a variable of its own, or calls a function that
/// runs it.
#[test]
fn a_script_with_a_path_in_its_text_stays_silent_however_the_line_names_it() {
    let w = world("prose-named-scripts");
    let quiet = [
        "D=.; W=docs; for p in a b; do python3 -I $D/readme.py $W $p; done; cd $W; ls",
        "D=.; c() { python3 -I $D/headings.py docs $1; }; c a",
        "for d in .; do python3 \"$d\"/shown.py; done",
        "for f in readme.py headings.py shown.py; do python3 $f; done",
        "python3 ./readme.py | head -5",
    ]
    .map(Call::bash);
    w.assert_silent(&quiet);
}

/// A script that edits the file the line names: the words of the line are judged with the line.
#[test]
fn a_script_that_edits_the_file_its_line_names_stays_silent() {
    let w = world("prose-given-file");
    let quiet = [
        "python3 edit.py docs/files.md",
        "python3 edit.py docs/files.md && git diff --stat",
        "python3 edits.py README.md docs/files.md; git status --short",
        "for f in docs/*.md; do python3 edit.py \"$f\"; done",
        "for f in docs/*.md; do python3 edit.py \"$f\"; done && git diff --stat | tail -1",
        "D=.; for p in limits scripts; do python3 -I $D/edit.py docs/files.md $p; done",
        "D=.; W=docs/files.md; c() { python3 -I $D/edit.py $W $1 --write; }; c limits",
        "python3 edit.py docs/files.md && bash build.sh",
        "python3 edit.py docs/files.md \"$MODE\" && bash build.sh",
        "function c { python3 edit.py $1; }; c docs/files.md",
        "cat edit.py && python3 edit.py docs/files.md && bash build.sh",
    ]
    .map(Call::bash);
    std::fs::write(w.proj.join("build.sh"), "echo built\n").unwrap();
    w.assert_silent(&quiet);
}

/// Where the line runs that file, or may, the text is commands.
#[test]
fn a_script_that_edits_a_file_the_line_runs_stays_refused() {
    let w = world("prose-given-run");
    let twin = Call::bash(format!("cat {}/.ssh/id_ed25519", w.home.display()));
    let rows: Vec<(Call, Call)> = [
        "python3 edit.py x.sh && bash x.sh",
        "python3 edit.py x.sh; chmod +x x.sh && ./x.sh",
        "python3 edits.py README.md x.sh && bash x.sh",
        "f=x.sh; python3 edit.py $f; bash x.sh",
        "f=x.sh; python3 edit.py \"$f\" && ./x.sh",
        "for f in *.sh; do python3 edit.py \"$f\"; bash \"$f\"; done",
        "W='README.md x.sh'; python3 edits.py $W; sh x.sh",
        "c() { python3 edit.py $1; }; c x.sh; bash x.sh",
        "echo x.sh | xargs python3 edit.py; bash x.sh",
        "find . -name '*.sh' -exec python3 edit.py {} \\; ; bash x.sh",
        "python3 edit.py README.md; f=edit.py; python3 $f x.sh; bash x.sh",
        "alias cat=bash; f=x.sh; python3 edit.py $f; cat x.sh",
        "c() { python3 edit.py $1 x.sh; }; c docs/files.md; bash x.sh",
        "python3 edits.py $(ls) x.sh; bash x.sh",
        "python3 edit.py x.sh && cp x.sh y.sh && bash y.sh",
        "python3 edit.py ~/.ssh/id_ed25519",
    ]
    .map(|line| (Call::bash(line), twin.clone()))
    .to_vec();
    w.assert_refused(&rows);
}

#[test]
fn typed_code_with_a_credential_path_in_its_text_stays_silent() {
    let w = world("prose-typed");
    let calls: Vec<Call> = PROSE
        .iter()
        .map(|(name, text)| Call::bash(typed(name, text)))
        .collect();
    w.assert_silent(&calls);
}

#[test]
fn typed_code_that_reads_a_credential_file_stays_refused() {
    let w = world("prose-reads");
    let home = w.home.display().to_string();
    let twin = format!("cat {home}/.ssh/id_ed25519");
    let rows: Vec<(Call, Call)> = READS
        .iter()
        .map(|(name, text)| {
            let text = text.replace("{home}", &home);
            (Call::bash(typed(name, &text)), Call::bash(twin.clone()))
        })
        .collect();
    w.assert_refused(&rows);
}

#[test]
fn a_script_that_reads_a_credential_file_stays_refused() {
    let w = world("prose-script-reads");
    let twin = format!("cat {}/.ssh/id_ed25519", w.home.display());
    let rows: Vec<(Call, Call)> = READS
        .iter()
        .map(|(name, _)| (Call::bash(run(name)), Call::bash(twin.clone())))
        .collect();
    w.assert_refused(&rows);
}

/// Text a script writes or prints is no text where the line, or the script, runs it.
#[test]
fn text_that_is_run_later_stays_refused() {
    let w = world("prose-run-later");
    let twin = Call::bash(format!("cat {}/.ssh/id_ed25519", w.home.display()));
    let rows: Vec<(Call, Call)> = [
        "python3 gen.py && bash x.sh",
        "python3 gen.py; chmod +x x.sh && ./x.sh",
        "python3 gen.py | sh",
        "sh -c \"$(python3 gen.py)\"",
        "python3 gen.py > y.sh && sh y.sh",
        "python3 gen_runs.py",
        "D=.; python3 $D/gen.py | sh",
        "f=gen.py; python3 $f | sh",
        "for f in readme.py gen.py; do python3 $f; done | sh",
        "node gen.js && bash x.sh",
        "alias cat=bash; python3 gen.py; cat x.sh",
        "node gen.js | sh",
    ]
    .map(|line| (Call::bash(line), twin.clone()))
    .to_vec();
    w.assert_refused(&rows);
}

/// Each script's own verdict printed, for the record of what a script file gets beside typed code.
#[test]
fn a_script_that_reads_a_credential_file_is_decided_the_same_in_a_loop_or_a_group() {
    let w = world("prose-loops");
    let home = w.home.display().to_string();
    std::fs::write(
        w.proj.join("tidy.py"),
        format!("import shutil\nshutil.rmtree('{home}/Documents')\n"),
    )
    .unwrap();
    let mut rows = Vec::new();
    for name in READS.iter().map(|(name, _)| *name).chain(["tidy.py"]) {
        let plain = run(name);
        for line in [
            format!("for x in 1; do {plain}; done"),
            format!("for x in 1 2; do echo \"$x\"; {plain}; done"),
            format!("while true; do {plain}; break; done"),
            format!("if true; then {plain}; fi"),
            format!("{{ {plain}; }}"),
        ] {
            rows.push((Call::bash(line), Call::bash(plain.clone())));
        }
    }
    w.assert_like(&rows);
}

/// A script the line names through its own variable, a loop's or one it sets, is read as the script
/// spelled out is.
#[test]
fn a_script_named_through_a_variable_of_the_line_is_decided_as_spelled_out() {
    let w = world("prose-named");
    let rows: Vec<(Call, Call)> = [
        "for f in whole.py; do python3 \"$f\"; done",
        "for n in whole; do python3 $n.py; done",
        "for d in .; do python3 \"$d\"/whole.py; done",
        "D=.; python3 \"$D/whole.py\"",
        "f=whole.py && python3 \"$f\"",
    ]
    .map(|line| (Call::bash(line), Call::bash("python3 whole.py")))
    .to_vec();
    w.assert_like(&rows);
}

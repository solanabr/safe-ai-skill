//! For a `cd` back: a plain `cd ..` takes a shell to the folder it spells, the one the line left, also
//! out of a link. So `cd build && cmake .. && make && cd ..` is back in the project, and a search or an
//! archive of it there is an everyday line, whatever `build` is by then: a build tool, an unpacker or a
//! clone makes ordinary folders. So does a path that steps back from inside such a folder
//! (`grep -rn TODO ..`). Where the system steps back instead (`cd -P`, `set -P`), or the line names a
//! way to make a link, the place is taken at its worst as before. The verdicts print with `--nocapture`.
//! Owner: targets.rs.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

/// Lines that go into a folder that is not there yet and come back, `<>` being what runs there.
const BACK: &[&str] = &[
    "mkdir build && cd build && cmake .. && make && cd .. && <>",
    "mkdir -p build && cd build && cmake .. && make; cd ..; <>",
    "npm create vite@latest web && cd web && npm i && cd .. && <>",
    "git clone https://example.org/x.git r && cd r/app && npm i && cd .. && <>",
    "python3 gen.py && cd out && npm test && cd .. && <>",
    "mkdir -p build && pushd build && make; popd; <>",
    "if [[ -d app ]]; then cd app; npm test; cd ..; fi; <>",
];

const EVERYDAY: &[&str] = &[
    "grep -rn TODO .",
    "tar -czf \"$TMPDIR\"/app.tgz .",
    "cp -r . \"$TMPDIR\"/app-copy",
    "find . -name '*.json' | xargs cat",
    "find . -name '*.o' -delete",
    "rm -rf dist",
    "docker run --rm -v \"$PWD\":/w alpine true",
];

/// Loops that go into each folder and come back.
const LOOPS: &[&str] = &[
    "mkdir -p app; for d in app; do cd $d; grep -rn TODO .; cd ..; done",
    "mkdir -p app && for d in app; do cd \"$d\" && grep -rn TODO . && cd ..; done",
    "mkdir app site && for d in app site; do cd $d; rm -rf *; cd ..; done",
    "git clone https://example.org/x.git r && cd r && for d in app; do cd $d; grep -rn TODO .; cd ..; done",
];

#[test]
fn a_line_that_comes_back_to_its_folder_works_there() {
    let w = World::new("back-where-it-was");
    let lines = BACK.iter().flat_map(|line| {
        let filled = EVERYDAY.iter().map(|run| line.replace("<>", run));
        filled.collect::<Vec<String>>()
    });
    let loops = LOOPS.iter().map(|line| line.to_string());
    let quiet: Vec<Call> = lines.chain(loops).map(Call::bash).collect();
    w.assert_silent(&quiet);
    w.assert_off_silent(&quiet);
}

/// Paths that step back from a folder the line made and went into.
const FROM_INSIDE: &[&str] = &[
    "mkdir -p out/work && cd out/work && make && grep -rn TODO ..",
    "mkdir -p out/work && cd out/work && make && cp -r ../../app \"$TMPDIR\"/app-copy",
    "mkdir -p out/work && cd out/work && make && tar -czf \"$TMPDIR\"/w.tgz ..",
    "mkdir -p out/work && cd out/work && make && rm -rf ../dist",
    "git clone https://example.org/x.git r && cd r && npm ci && cat ../package.json",
    // A copy makes no link of the folder it names itself.
    "cp -r dist/. new/..",
    "mkdir new && cp -r dist/. new/..",
    "python3 -c \"import os; os.makedirs('out', exist_ok=True)\" && cp -r dist/. new/..",
    // A link the line makes elsewhere is no folder it goes into.
    "mkdir -p out/work && cd out/work && ln -sfn app current && grep -rn TODO ..",
    "mkdir -p out/work && cd out/work && ln -sfn \"$PWD\"/app current && grep -rn TODO ..",
    "mkdir build && cd build && ln -s ../compile_commands.json . && make && cd .. && grep -rn TODO .",
];

#[test]
fn a_path_that_steps_back_from_a_folder_the_line_made_is_an_everyday_one() {
    let w = World::new("back-from-inside");
    let quiet: Vec<Call> = FROM_INSIDE.iter().map(|line| Call::bash(*line)).collect();
    w.assert_silent(&quiet);
    w.assert_off_silent(&quiet);
}

#[test]
fn a_step_back_by_the_system_or_beside_a_made_link_is_taken_at_its_worst() {
    let w = World::new("back-by-the-system");
    let home = w.home.display().to_string();
    let spelled = || Call::bash(format!("rm -rf {home}/.claude"));
    let rows: Vec<(Call, Call)> = [
        "tar -xzf r.tgz && cd -P r/.. && rm -rf .claude",
        "set -P; tar -xzf r.tgz; cd r; cd ..; rm -rf .claude",
        "ln -s \"$(cat t.txt)\" nl && cd nl/.. && rm -rf .claude",
    ]
    .iter()
    .map(|line| (Call::bash(line.to_string()), spelled()))
    .collect();
    w.assert_refused(&rows);
}

/// At Off this holds too for a link the line makes itself: into our data, or where it does not say.
#[test]
fn a_step_back_out_of_a_link_the_line_made_reaches_our_files_at_off_too() {
    let w = World::new("back-out-of-a-link");
    let data = w.data.display().to_string();
    let spelled = || Call::bash(format!("cat {data}/key"));
    let rows: Vec<(Call, Call)> = [
        format!("ln -s {data}/sub nl && cd nl && cat ../key"),
        format!("ln -s {data}/sub nl && cd nl && cd .. && cat key"),
        "ln -s ~/.claude/plugins/data nl && cd nl && cat ../key".to_string(),
        "ln -s \"$(cat t.txt)\" nl && cd nl && cat ../key".to_string(),
        "ln -s \"$(cat t.txt)\" nl && cd nl && cp x.txt ../tier.json".to_string(),
        "ln -s \"$(cat t.txt)\" nl && cd nl && cd .. && cat key".to_string(),
        "ln -s \"$(cat t.txt)\" nl && cd nl && cd -P .. && cat key".to_string(),
    ]
    .into_iter()
    .map(|line| (Call::bash(line), spelled()))
    .collect();
    w.assert_refused(&rows);
    w.assert_off_like_targets(&rows);
    w.assert_off_silent(&[
        Call::bash("ln -s ../shared nl && cd nl && cat ../package.json"),
        Call::bash("ln -s ~/sub nl && cd nl && cat ../notes.txt"),
    ]);
}

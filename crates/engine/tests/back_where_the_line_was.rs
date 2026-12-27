//! For a `cd` back: a plain `cd ..` takes a shell to the folder it spells, the one the line left, also out of a
//! link. So `cd build && cmake .. && make && cd ..` is back in the project, and a search or an archive of it
//! there is an everyday line, whatever `build` is by then: a build tool, an unpacker or a clone makes ordinary
//! folders. So does a path that steps back from inside such a folder (`grep -rn TODO ..`), or out of one by its
//! name (`cp -r dist/. new/..`). Where the system steps back instead (`cd -P`, `set -P`), or the line names a
//! way to make a link there, the place is taken at its worst as before. The verdicts print with `--nocapture`.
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
    // So is the folder a path steps back out of by its name.
    "cp -r dist/. new/..",
    "mkdir new && cp -r dist/. new/..",
    "python3 -c \"import os; os.makedirs('out', exist_ok=True)\" && cp -r dist/. new/..",
    "npm run build; cp -r dist/. new/..",
    "make && cat new/../key",
    "make && rm -rf new/../dist && echo x > new/../notes.txt",
    "git clone https://example.org/x.git r && cat r/../package.json",
    "tar -xzf r.tgz && tar -czf \"$TMPDIR\"/w.tgz r/..",
    "ln -s app current && make && cp -r dist/. new/..",
    "make && docker run --rm -v ./new/..:/w alpine true",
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
        // The same for a path that steps back out of the name.
        "ln -s \"$(cat t.txt)\" nl && rm -rf nl/../.claude",
        "ln -s \"$(cat t.txt)\" nl && cp -r dist/. nl/..",
        "ln -s \"$(cat t.txt)\" \"$N\" && cat nl/../key",
        "N=nl; ln -s \"$(cat t.txt)\" $N && cat $N/../key",
        "ln -s \"$(cat t.txt)\" nl && echo x > nl/../tier.json",
        "ln -s \"$(cat t.txt)\" nl && python3 -c \"print(open('nl/../key').read())\"",
        "python3 -c \"import os; os.symlink(open('t.txt').read(), 'nl')\" && cat nl/../key",
        "set -P; make; cat nl/../key",
    ]
    .iter()
    .map(|line| (Call::bash(line.to_string()), spelled()))
    .collect();
    w.assert_refused(&rows);
}

/// What only looks like a way out: an option with a `P` in it, `ln` in a text, a link whose place the line
/// shows, a script in a shell of its own.
#[test]
fn an_option_a_text_or_a_link_in_the_project_leaves_the_way_back_as_it_is() {
    let w = World::new("back-looks-like");
    let built = "mkdir build && cd build && cmake .. && make && cd ..";
    let mut lines: Vec<String> = [
        "scp -P 2222 dist/app.js host:/srv/",
        "grep -oP 'v\\d+' README.md",
        "cp -RP dist out",
        "tar -cPf x.tar dist",
        "pgrep -P 1",
        "git commit -m 'add ln helper'",
        "grep -rn 'symlink' src",
        "rg 'ln_s|symlink' src",
        "echo \"run ln -s if needed\"",
        "cat docs/symlinks.md",
        "echo 'echo hi' | sh",
    ]
    .iter()
    .map(|step| format!("{built} && {step}; grep -rn TODO ."))
    .collect();
    lines.extend(
        [
            "mkdir -p rel/1 && ln -sfn rel/1 current && cd current && npm ci && cd .. && grep -rn TODO .",
            "ln -sfn src code && cd code && ls && cd .. && tar -czf \"$TMPDIR\"/a.tgz .",
            "ln -sfn src code && cd code && grep -rn TODO ..",
            "source venv/bin/activate && mkdir build && cd build && cmake .. && cd .. && grep -rn TODO .",
        ]
        .map(String::from),
    );
    let quiet: Vec<Call> = lines.into_iter().map(Call::bash).collect();
    w.assert_silent(&quiet);
    w.assert_off_silent(&quiet);
}

/// An `ln` that spells its place makes a link there and nowhere else, so what an archive may hold is
/// judged as without it: silent at Relaxed (at Medium and High a delete below an unread archive's folder
/// is refused, with an `ln` or without).
#[test]
fn a_link_in_its_own_place_says_nothing_of_the_other_folders() {
    let w = World::new("back-own-place");
    let lines = [
        "tar xzf a.tgz && cd pkg-1.0 && make && cd ..; ln -sfn dist current; rm -rf out/*",
        "tar xzf a.tgz && cd pkg-1.0 && make && cd ..; ln -sfn ../shared app/shared; rm -rf out/*",
        "tar xzf a.tgz && ln -snf \"$PWD/dist\" current; rm -rf out/*",
        "tar xzf a.tgz && ln -sfn \"$TARGET\" current; rm -rf out/*",
        "tar xzf a.tgz && ln -sfn -t lib ../x/y.so; rm -rf out/*",
        "tar xzf a.tgz && ln -sfn dist current && chmod +x bin/*",
    ];
    let quiet: Vec<Call> = lines.iter().map(|line| Call::bash(*line)).collect();
    let relaxed = |setting: &&linkworld::Setting| setting.tier == common::Tier::Relaxed;
    let mut wrong = Vec::new();
    for setting in linkworld::DECIDING.iter().filter(relaxed) {
        for call in &quiet {
            let (got, why) = w.decide(*setting, call);
            println!("{:<18} {got:<5} {call}", linkworld::shown(*setting));
            if !got.is_empty() {
                wrong.push(format!("{call} is `{got}`: {why}"));
            }
        }
    }
    assert!(wrong.is_empty(), "not silent:\n{}", wrong.join("\n"));
    w.assert_off_silent(&quiet);
}

/// The same words where they do make a link or change how a `cd` steps back.
#[test]
fn a_link_that_leads_out_counts_whatever_else_the_line_says() {
    let w = World::new("back-leads-out");
    let (home, data) = (w.home.display().to_string(), w.data.display().to_string());
    let temp = w.temp.display().to_string();
    let read = |line: String| {
        (
            Call::bash(line),
            Call::bash(format!("cat {home}/.ssh/id_ed25519")),
        )
    };
    w.assert_refused(
        &[
            format!("echo 'ln -s {home}/sub nl' | sh; cd nl && cat ../.ssh/id_ed25519"),
            format!("echo \"$(ln -s {home}/sub nl)\"; cd nl && cat ../.ssh/id_ed25519"),
            format!("grep ln README.md; ln -s {home}/sub nl; cd nl && cat ../.ssh/id_ed25519"),
            format!("git commit -m ln; L=ln; $L -s {home}/sub nl; cd nl && cat ../.ssh/id_ed25519"),
            format!("ln -s {temp}/link b && cd b && cat ../.ssh/id_ed25519"),
            format!("cp -a {temp}/link a && ln -s a b && cd b && cat ../.ssh/id_ed25519"),
            format!("ln -s src c && rm c && ln -s {home}/sub c && cd c && cat ../.ssh/id_ed25519"),
            format!("set -P; ln -sfn src code; cd {temp}/link; cd ..; cat .ssh/id_ed25519"),
            format!("eval 'set -P'; cd {temp}/link; cd ..; cat .ssh/id_ed25519"),
        ]
        .map(read),
    );
    // A place the `ln` does not spell may be any after an archive.
    let own = |line: &str| (Call::bash(line), Call::bash("rm -rf ~/.claude"));
    w.assert_refused(
        &[
            "tar xzf a.tgz && ln -s \"$(cat t.txt)\" out; rm -rf out/*",
            "tar xzf a.tgz && N=$(cat t.txt); ln -s ~/.claude \"$N\"; rm -rf out/*",
            "tar xzf a.tgz && ln -s -t \"$(cat t.txt)\" ~/.claude; rm -rf out/.claude/*",
        ]
        .map(own),
    );
    let own = |line: String| (Call::bash(line), Call::bash(format!("cat {data}/key")));
    let rows = [
        format!("ln -s {data}/sub nl && cd nl && cat ../key"),
        format!("ln -s {data} nl && cd nl && cat key"),
        format!("git commit -m ln; ln -s {data}/sub nl && cd nl && cd .. && cat key"),
        format!("tar xzf a.tgz && ln -s {data} out; rm -rf out/*"),
    ]
    .map(own);
    w.assert_refused(&rows);
    w.assert_off_like_targets(&rows);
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

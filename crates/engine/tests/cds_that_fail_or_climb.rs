//! Where a line runs after a `cd` that fails, and after a loop of them. A `cd` to a folder that is not
//! there, and that nothing before it on the line makes, leaves the shell where it was, so what follows a
//! `;` runs there: `cd app; rm -rf *` empties the project, and
//! `for d in app site; do cd $d; rm -rf *; cd ..; done` the folder above it too. That counts for deletes,
//! moves and locks alone; a search or an archive after such a `cd` stays an everyday line, and so does all
//! that a failed `cd` stops (`&&`, `|| exit`, `set -e`). A loop whose rounds can be counted runs that
//! many: `for i in 1 2 3; do cd ..; done` is `cd ../../..`, for every guard. The project is two folders
//! below the home. The verdicts print with `--nocapture`. Owner: targets.rs.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

/// The world, its project with two folders of its own.
fn world(tag: &str) -> World {
    let w = World::new(tag);
    for folder in ["src2", "d", "src2/in"] {
        std::fs::create_dir_all(w.proj.join(folder)).unwrap();
        std::fs::write(w.proj.join(folder).join("a.txt"), "x\n").unwrap();
    }
    w
}

fn calls(lines: &[&str]) -> Vec<Call> {
    lines.iter().map(|line| Call::bash(*line)).collect()
}

/// Each line, against `target`.
fn against(target: &str, lines: &[&str]) -> Vec<(Call, Call)> {
    let row = |line: &&str| (Call::bash(*line), Call::bash(target));
    lines.iter().map(row).collect()
}

#[test]
fn a_delete_after_a_cd_that_fails_is_one_where_the_line_stays() {
    let w = world("cd-fails");
    w.assert_refused(&against(
        "rm -rf *",
        &[
            "cd app; rm -rf *",
            "cd app\nrm -rf *",
            "cd \"app\"; rm -rf *; cd ..",
            "cd app; find . -delete",
            "cd app && npm i; rm -rf *",
            "bash -c 'cd app; rm -rf *'",
            "(cd app; rm -rf *)",
            "pushd app; rm -rf *; popd",
            "cd app || true; rm -rf *",
            "cd app 2>/dev/null || echo none; rm -rf *",
            "cd app 2>/dev/null; rm -rf *",
            "[ -d app ] && cd app; rm -rf *",
            "[ -d app ] || echo none; cd app; rm -rf *",
            "if [ -d app ]; then cd app; fi; rm -rf *",
            "if cd app; then npm i; fi; rm -rf *",
            "if cd app; then npm i; else rm -rf *; fi",
            "set -e; cd app && npm i; rm -rf *",
            "for d in app site; do cd $d; rm -rf *; cd ..; done",
            "for d in app site; do cd \"$d\"; rm -rf *; cd ..; done",
        ],
    ));
}

#[test]
fn a_loop_of_cds_that_fail_climbs_by_a_folder_a_round() {
    let w = world("cd-climbs");
    w.assert_refused(&against(
        "cd ../..; rm -rf *",
        &["for d in app site lib; do cd $d; rm -rf *; cd ..; done"],
    ));
    w.assert_refused(&against(
        "cd ../..; mv * \"$TMPDIR\"/old/",
        &["for d in app site lib; do cd $d; mv * \"$TMPDIR\"/old/; cd ..; done"],
    ));
    w.assert_refused(&against(
        "cd ../..; chmod -R 000 *",
        &["for d in app site lib; do cd $d; chmod -R 000 *; cd ..; done"],
    ));
}

#[test]
fn what_a_failed_cd_stops_or_only_reads_is_silent() {
    let w = world("cd-stops");
    let quiet = calls(&[
        // Nothing runs after it.
        "for d in app site; do cd \"$d\" && rm -rf *; cd ..; done",
        "for d in app site; do cd $d && rm -rf * && cd ..; done",
        "for d in app site; do cd $d || exit 1; rm -rf *; cd ..; done",
        "for d in app site; do cd $d || continue; rm -rf *; cd ..; done",
        "cd app || { echo no; exit 1; }; rm -rf *",
        "cd app && npm i || exit 1; rm -rf *",
        "bail() { echo no; exit 1; }; cd app || bail; rm -rf *",
        "if ! cd app; then exit 1; fi; rm -rf *",
        "if cd app; then rm -rf *; cd ..; fi",
        "set -e; cd app; rm -rf *",
        "bash -ec 'cd app; rm -rf *'",
        // A test of the folder keeps all of it from running.
        "if [ -d app ]; then cd app; rm -rf *; cd ..; fi",
        "if [ -d app ] && [ -w src2 ]; then cd app; rm -rf *; fi; cmake -B app",
        "[ -d app ] && { cd app; rm -rf *; }",
        "test -f app/package.json && (cd app; rm -rf *)",
        "[ -d app ] || exit 0; cd app; rm -rf *",
        "if [ ! -d app ]; then echo none; exit 1; fi; cd app; rm -rf *",
        "for d in app site; do if [ -d \"$d\" ]; then cd \"$d\"; rm -rf *; cd ..; fi; done",
        "for d in app site; do [ -d $d ] || continue; cd $d; rm -rf *; cd ..; done",
        // What failed before a loop has failed in each of its rounds.
        "cd app && for i in 1 2; do cd ../site; rm -rf *; cd ..; done",
        "set -euo pipefail; for d in app site; do cd $d; rm -rf *; cd ..; done",
        "(cd app && rm -rf *); ls",
        // The folder is there, or the line may make it.
        "cd src2; rm -rf *",
        "for d in src2 d; do cd $d; rm -rf *; cd ..; done",
        "mkdir -p app; cd app; rm -rf *",
        "npm run build; cd dist; rm -rf *",
        "cp -r src2 app; cd app; rm -rf *",
        // Everyday lines in the project, wherever the `cd` leaves them.
        "cd app; rm -rf node_modules dist",
        "cd app; rm -rf dist; npm run build; cd ..",
        "cd app; grep -rn TODO .",
        "cd app; tar -czf \"$TMPDIR\"/a.tgz .",
        "for d in app site; do cd $d; grep -rn TODO .; cd ..; done",
    ]);
    w.assert_silent(&quiet);
    w.assert_off_silent(&quiet);
}

#[test]
fn a_loop_that_climbs_is_the_steps_it_takes() {
    let w = world("loop-climbs");
    w.assert_refused(&against(
        "cd ../..; grep -rn TODO .",
        &[
            "cd src2 && for i in 1 2 3; do cd ..; done && grep -rn TODO .",
            "cd src2 && for i in {1..3}; do cd ..; done && grep -rn TODO .",
            "cd src2 && for i in $(seq 3); do cd ..; done && grep -rn TODO .",
            "cd src2 && for i in $(seq 1 3); do cd ..; done; tar -czf \"$TMPDIR\"/a.tgz .",
            "for ((i=0; i<2; i++)); do cd ..; done; grep -rn TODO .",
            "for ((i=1; i<=2; i++)); do cd ..; done; grep -rn TODO .",
            "N=\"1 2\"; for i in $N; do cd ..; done; grep -rn TODO .",
            // Each round of a loop runs the loop inside it.
            "cd src2/in && for a in 1 2; do for b in 1 2; do cd ..; done; done; grep -rn TODO .",
        ],
    ));
    w.assert_refused(&against(
        "cd ../..; rm -rf *",
        &["for i in 1 2; do cd ..; done; rm -rf *"],
    ));
    let quiet = calls(&[
        "cd src2 && for i in 1; do cd ..; done && grep -rn TODO .",
        "for i in 1 2 3; do cd src2; make; cd ..; done; grep -rn TODO .",
        "until [ -d .git ]; do cd ..; done; grep -rn TODO .",
        "while [ ! -f package.json ]; do cd ..; done; npm test",
        "for i in 1 2 3; do echo $i; done; grep -rn TODO .",
        "mkdir -p a/b/c && cd a/b/c && for i in 1 2 3; do cd ..; done && grep -rn TODO .",
    ]);
    w.assert_silent(&quiet);
    w.assert_off_silent(&quiet);
}

/// The line is read once more as it runs where a `cd` fails: that stays within the time of a hook on a
/// line of a hundred of them, of loops in loops, and of folders the line makes. The times print with
/// `--nocapture`, and count under `SAFE_AI_SKILL_PERF` only: they grow with the load of the machine.
#[test]
fn a_long_line_of_cds_is_read_in_time() {
    let w = world("cd-long");
    let each = |count: usize, line: &dyn Fn(usize) -> String| -> String {
        (0..count).map(line).collect::<Vec<_>>().join("; ")
    };
    let rounds =
        "for a in 1 2 3 4 5 6 7 8; do for b in 1 2 3 4 5 6 7 8; do for c in 1 2 3 4 5 6 7 8; do";
    let lines = [
        each(100, &|_| "cd app; rm -rf dist".into()),
        each(100, &|i| format!("mkdir a{i}; cd b{i}; rm -rf dist; cd ..")),
        each(100, &|_| {
            "if [ -d app ]; then cd app; rm -rf dist; cd ..; fi".into()
        }),
        each(40, &|_| {
            "for d in app site lib; do cd $d; rm -rf dist; cd ..; done".into()
        }),
        format!("{rounds} cd app; rm -rf dist; cd ..; done; done; done"),
        format!("if {}; then ls; fi", vec!["true"; 400].join(" && ")),
        vec!["cd src2 && ls && cd .."; 150].join(" && "),
    ];
    let mut slow = Vec::new();
    for line in lines {
        let shown: String = line.chars().take(70).collect();
        let start = std::time::Instant::now();
        let (got, why) = w.decide(linkworld::DECIDING[0], &Call::bash(line));
        let took = start.elapsed();
        println!("{took:>12.1?} {got:<5} {shown} {why:.80}");
        if why.contains(linkworld::DEADLINE)
            || (common::perf_assertions_enabled() && took.as_secs() >= 4)
        {
            slow.push(format!("{took:.1?}: {shown}"));
        }
    }
    assert!(slow.is_empty(), "too slow:\n{}", slow.join("\n"));
}

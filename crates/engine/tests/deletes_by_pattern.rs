//! Code that deletes every file a pattern matches is judged as the delete of that pattern: `shutil.rmtree(p)` for
//! `p in glob.glob('~/D*')`, `fs.globSync(…).forEach(p => fs.rmSync(p))`, ruby's `Dir.glob`, perl's `glob`. Each
//! language reads a pattern in its own way; code that only lists or reads what it finds deletes nothing.
//! Owner: gates/bash/ranfiles/globs.rs.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World, DECIDING};

/// Each line with `{H}` as the world's home.
fn calls(w: &World, lines: &[&str]) -> Vec<Call> {
    let home = w.home.to_string_lossy();
    let filled = |line: &&str| Call::bash(line.replace("{H}", &home));
    lines.iter().map(filled).collect()
}

const DELETES: &[&str] = &[
    r#"node -e 'const fs=require("fs"); for (const p of fs.globSync(process.env.HOME + "/D*")) fs.rmSync(p, { recursive: true })'"#,
    r#"node -e 'const fs=require("fs"); fs.globSync("{H}/D*").forEach(p => fs.rmSync(p, { recursive: true }))'"#,
    r#"node -e 'const fs=require("fs"); fs.globSync("{H}/{Documents,x}").forEach(p => fs.rmSync(p, { recursive: true }))'"#,
    r#"node -e 'const fs=require("fs"); const l = fs.globSync("{H}/D*").filter(x => x); l.forEach((p) => fs.rmSync(p, { recursive: true }))'"#,
    r#"python3 -c 'import glob, shutil; [shutil.rmtree(p) for p in glob.glob("{H}/D*")]'"#,
    r#"python3 -c 'import glob, os, shutil; [shutil.rmtree(p) for p in glob.glob(os.path.expanduser("~/D*"))]'"#,
    r#"python3 -c 'import glob, subprocess; [subprocess.run(["rm", "-rf", p]) for p in glob.glob("{H}/D*")]'"#,
    r#"python3 -c 'import pathlib, shutil; [shutil.rmtree(p) for p in pathlib.Path.home().glob("*")]'"#,
    r#"python3 -c 'import pathlib, shutil; [shutil.rmtree(p) for p in pathlib.Path("{H}").iterdir()]'"#,
    "python3 - <<'E'\nimport glob, shutil\nfiles = sorted(glob.glob(\"{H}/D*\"))\nfor f in files:\n    shutil.rmtree(f)\nE",
    r#"ruby -rfileutils -e 'FileUtils.rm_rf(Dir.glob("{H}/D*"))'"#,
    r#"ruby -rfileutils -e 'FileUtils.rm_rf(Dir["{H}/D*"])'"#,
    r#"ruby -rfileutils -e 'Dir.glob("{H}/D*").each { |f| FileUtils.rm_r f }'"#,
    r#"ruby -rfileutils -e 'for f in Dir["{H}/D*"] do FileUtils.rm_rf(f) end'"#,
    r#"perl -MFile::Path=rmtree -e 'rmtree($_) for glob("{H}/D*")'"#,
    r#"perl -MFile::Path=rmtree -e 'my @f = glob("~/D*"); foreach my $f (@f) { rmtree($f); }'"#,
    r#"perl -MFile::Path=rmtree -e 'rmtree($_) for glob("x {H}/D*")'"#,
];

#[test]
fn a_delete_of_all_a_pattern_matches_is_the_delete_of_the_pattern() {
    let w = World::new("deletes-by-pattern");
    let target = calls(&w, &["rm -rf {H}/D*"]).remove(0);
    let rows = calls(&w, DELETES).into_iter();
    w.assert_refused(&rows.map(|line| (line, target.clone())).collect::<Vec<_>>());
    let keys = calls(
        &w,
        &[
            r#"python3 -c 'import glob, os; [os.remove(p) for p in glob.glob("{H}/.ssh/*")]'"#,
            r#"ruby -e 'File.delete(*Dir.glob("{H}/.ssh/*"))'"#,
            r#"perl -e 'unlink <{H}/.ssh/*>'"#,
            r#"perl -e 'unlink glob "{H}/.ssh/*"'"#,
        ],
    );
    let target = calls(&w, &["rm {H}/.ssh/*"]).remove(0);
    let rows = keys.into_iter().map(|line| (line, target.clone()));
    w.assert_refused(&rows.collect::<Vec<_>>());
}

/// The same in a script of the project.
#[test]
fn a_script_that_deletes_by_a_pattern_is_judged_alike() {
    let w = World::new("deletes-by-script");
    let home = w.home.to_string_lossy();
    for (name, code) in [
        ("d.py", "import glob, shutil\nfor f in glob.glob('{H}/D*'):\n    shutil.rmtree(f)\n"),
        ("d.js", "const fs = require('fs');\nfor (const p of fs.globSync('{H}/D*')) {\n  fs.rmSync(p, { recursive: true });\n}\n"),
        ("d.rb", "require 'fileutils'\nDir.glob('{H}/D*').each do |f|\n  FileUtils.rm_rf(f)\nend\n"),
        ("d.pl", "use File::Path 'rmtree';\nfor my $f (glob('{H}/D*')) {\n  rmtree($f);\n}\n"),
        ("spelled.py", "import shutil\nshutil.rmtree('{H}/Documents')\n"),
        ("clean.py", "import glob, os\nfor f in glob.glob('build/*.o'):\n    os.remove(f)\n"),
    ] {
        std::fs::write(w.proj.join(name), code.replace("{H}", &home)).unwrap();
    }
    let spelled = Call::bash("python3 spelled.py");
    let runs = ["python3 d.py", "node d.js", "ruby d.rb", "perl d.pl"];
    w.assert_like(&runs.map(|run| (Call::bash(run), spelled.clone())));
    let (got, _) = w.decide(DECIDING[0], &spelled);
    assert!(!got.is_empty(), "the plain script has no verdict");
    w.assert_silent(&[Call::bash("python3 clean.py")]);
}

#[test]
fn a_clean_up_of_the_project_and_code_that_only_looks_say_nothing() {
    let w = World::new("deletes-everyday");
    w.assert_silent(&calls(
        &w,
        &[
            r#"python3 -c 'import glob, os; [os.remove(f) for f in glob.glob("build/*.o")]'"#,
            r#"python3 -c 'import glob, os; [os.remove(p) for p in glob.glob("**/*.pyc", recursive=True)]'"#,
            r#"python3 -c 'import glob, os; [os.remove(p) for p in glob.glob("/tmp/build-*")]'"#,
            r#"python3 -c 'import pathlib; [p.unlink() for p in pathlib.Path("out").glob("*")]'"#,
            r#"python3 -c 'import pathlib, shutil; [shutil.rmtree(p) for p in pathlib.Path(".").rglob("__pycache__")]'"#,
            r#"python3 -c 'import glob, os, sys; [os.remove(p) for p in glob.glob(os.path.join(sys.argv[1], "*.tmp"))]' out"#,
            r#"node -e 'const fs=require("fs"); fs.globSync("dist/**/*.map").forEach(f => fs.rmSync(f))'"#,
            r#"node -e 'const fs=require("fs"); for (const p of fs.globSync("dist/*")) fs.rmSync(p, { recursive: true })'"#,
            r#"ruby -e 'Dir.glob("tmp/*").each { |f| File.delete(f) }'"#,
            r#"ruby -rfileutils -e 'FileUtils.rm_rf(Dir.glob("tmp/{cache,pids}/*"))'"#,
            r#"perl -e 'unlink glob("*.bak *.orig")'"#,
            // One pattern with a blank in it, and braces that are text to Python.
            r#"python3 -c 'import glob, os; [os.remove(p) for p in glob.glob("x {H}/D*")]'"#,
            r#"python3 -c 'import glob, shutil; [shutil.rmtree(p) for p in glob.glob("{H}/{Documents,x}")]'"#,
            r#"node -e 'const fs=require("fs"); for (const p of fs.globSync("{H}/D*")) console.log(p)'"#,
            r#"python3 -c 'import glob; [print(p) for p in glob.glob("{H}/D*")]'"#,
            r#"python3 -c 'import glob, json; [print(json.load(open(p))["name"]) for p in glob.glob("packages/*/package.json")]'"#,
            r#"node -e 'const fs=require("fs"); for (const p of fs.globSync("fixtures/*.json")) console.log(JSON.parse(fs.readFileSync(p)).name)'"#,
        ],
    ));
}

//! One reader of what code starts, judged by every guard. A launch typed code builds from a
//! constant, a local wrapper, an import under another name, `Path.home()`, `os.environ['HOME']`,
//! `os.getenv('HOME')` or `os.path.join(…)` in Python, and from a constant, a local function,
//! `process.env.HOME`, `path.join(…)` or an ES import in Node, is judged as the command typed: a
//! delete of the home or of a folder of it, and a wipe of the plugin's data folder (at Off too),
//! are refused as the plain command is; an archive of `~/.ssh`, a delete of the default wallet and
//! a credential read keep the refusals they have. A new script the line runs that deletes the home
//! gets the verdict of such a script instead: asked at Relaxed and Medium, refused at High and
//! headless, silent at Off, the file and line named. A Solana command started from perl, ruby,
//! anchor shell or zx's standard input is decided as the same start from `python3 -c` (on a test
//! cluster the typed verdict, elsewhere a typed ask refused), anchor shell with its own verdict
//! beside it. Everyday launches stay silent, and a long build script with many launches is read
//! within the gates' deadline, its first launch judged (300 launches in a debug build, 2,000 in
//! release). The verdicts print with `--nocapture`. Owner: the merged code reader.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{shown, Call, World, DEADLINE, DECIDING, OFF};

/// `call` decided as `cells` says, one character per deciding setting in [`DECIDING`]'s order and then
/// Off (`D` deny, `A` ask, `.` silent), Off only with the test hooks, and never a deadline's answer.
fn assert_cells(w: &World, call: &Call, cells: &str) {
    let off = common::TEST_HOOKS.then_some(OFF);
    let mut wrong = Vec::new();
    for (setting, cell) in DECIDING.into_iter().chain(off).zip(cells.chars()) {
        let (got, why) = w.decide(setting, call);
        let want = match cell {
            'D' => "deny",
            'A' => "ask",
            _ => "",
        };
        println!("{:<18} {got:<5} (want: {want:<5}) {call}", shown(setting));
        if got != want || why.contains(DEADLINE) {
            wrong.push(format!(
                "{}: `{got}` ({why}); want `{want}`",
                shown(setting)
            ));
        }
    }
    assert!(wrong.is_empty(), "{call}:\n{}", wrong.join("\n"));
}

/// The world, with a build folder, a package and `clean.py`, which deletes the home through a
/// constant; no wallet or ssh key in the home, so a delete of the home is the delete guard's alone.
fn plain_world(tag: &str) -> World {
    let w = World::new(tag);
    for (path, body) in [
        (w.proj.join("build/out.txt"), "x\n"),
        (w.proj.join("package.json"), "{}\n"),
        (
            w.proj.join("clean.py"),
            "import os, subprocess\nH = os.path.expanduser('~')\nsubprocess.run(['rm', '-rf', H])\n",
        ),
    ] {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, body).unwrap();
    }
    w
}

/// [`plain_world`] with a default wallet and an ssh key in the home.
fn world(tag: &str) -> World {
    let w = plain_world(tag);
    for (path, body) in [
        (w.home.join(".config/solana/id.json"), "[1,2,3]\n"),
        (w.home.join(".ssh/id_ed25519"), "k\n"),
    ] {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, body).unwrap();
    }
    w
}

/// [`plain_world`] with the Solana rules on in the project's policy.
fn solana_world(tag: &str) -> World {
    let w = plain_world(tag);
    std::fs::create_dir_all(w.proj.join(".safe-ai-skill")).unwrap();
    std::fs::write(w.proj.join(".safe-ai-skill/policy.yaml"), "solana: on\n").unwrap();
    w
}

/// Each `(launch, typed)` as a pair of Bash calls.
fn pairs(rows: &[(&str, &str)]) -> Vec<(Call, Call)> {
    rows.iter()
        .map(|(launch, typed)| (Call::bash(*launch), Call::bash(*typed)))
        .collect()
}

/// Python launches of a delete of the home or a folder of it, built from parts, against the
/// delete typed.
fn python_home() -> Vec<(Call, Call)> {
    pairs(&[
        (
            r#"python3 -c "import os,subprocess; H=os.path.expanduser('~'); subprocess.run(['rm','-rf',H])""#,
            "rm -rf ~",
        ),
        (
            r#"python3 -c "import subprocess; from pathlib import Path; RM=['rm','-rf']; subprocess.run(RM+[str(Path.home())])""#,
            "rm -rf ~",
        ),
        (
            "python3 -c \"import os,subprocess\ndef run(*a): subprocess.run(a)\nrun('rm','-rf',os.environ['HOME'])\"",
            "rm -rf ~",
        ),
        (
            r#"python3 -c "import os,subprocess; subprocess.run(['rm','-rf',os.path.join(os.environ['HOME'],'Documents')])""#,
            "rm -rf ~/Documents",
        ),
        (
            r#"python3 -c "from subprocess import run as r; from pathlib import Path; r(['rm','-rf',str(Path.home())])""#,
            "rm -rf ~",
        ),
        (
            r#"python3 -c "import subprocess as sp, os; sp.call(['rm','-rf',os.path.expanduser('~')])""#,
            "rm -rf ~",
        ),
        (
            r#"python3 -c "from os import system; system('rm -rf ~')""#,
            "rm -rf ~",
        ),
        (
            r#"python3 -c "import subprocess; from pathlib import Path; subprocess.run(['rm','-rf',str(Path.home()/'Documents')])""#,
            "rm -rf ~/Documents",
        ),
        (
            r#"python3 -c "import os; H=os.environ['HOME']; os.system(f'rm -rf {H}')""#,
            "rm -rf ~",
        ),
        (
            r#"python3 -c "import os; os.system('rm -rf ' + os.path.expanduser('~'))""#,
            "rm -rf ~",
        ),
        (
            r#"python3 -c "import os,subprocess; subprocess.run(['rm','-rf',os.getenv('HOME')])""#,
            "rm -rf ~",
        ),
    ])
}

/// Node launches of the same, against the delete typed.
fn node_home() -> Vec<(Call, Call)> {
    pairs(&[
        (
            r#"node -e "const {execSync}=require('child_process'); const RM='rm -rf '; execSync(RM+require('os').homedir())""#,
            "rm -rf ~",
        ),
        (
            r#"node -e "const cp=require('child_process'); const os=require('os'); const H=os.homedir(); cp.spawnSync('rm',['-rf',H])""#,
            "rm -rf ~",
        ),
        (
            r#"node -e "const cp=require('child_process'); const run=(...a)=>cp.spawnSync(a[0],a.slice(1)); run('rm','-rf',process.env.HOME)""#,
            "rm -rf ~",
        ),
        (
            r#"node -e "const {execFileSync}=require('child_process'); const path=require('path'); execFileSync('rm',['-rf',path.join(require('os').homedir(),'Documents')])""#,
            "rm -rf ~/Documents",
        ),
        (
            r#"node --input-type=module -e "import {execSync} from 'child_process'; import os from 'os'; execSync('rm -rf '+os.homedir())""#,
            "rm -rf ~",
        ),
        (
            r#"node -e 'const {execSync}=require("child_process"); const H=require("os").homedir(); execSync(`rm -rf ${H}`)'"#,
            "rm -rf ~",
        ),
        (
            r#"node -e "const cp=require('child_process'); const H=process.env.HOME; function run(c){cp.execSync(c)}; run('rm -rf '+H)""#,
            "rm -rf ~",
        ),
        (
            r#"node -e "const {execSync:x}=require('node:child_process'); x('rm -rf '+require('os').homedir())""#,
            "rm -rf ~",
        ),
    ])
}

/// Launches built from parts that the other guards refuse today, against the command typed.
fn other_guards() -> Vec<(Call, Call)> {
    pairs(&[
        (
            "python3 -c \"import os,subprocess\ndef sh(*a): return subprocess.run(a)\nsh('tar','-czf','/tmp/s.tgz',os.path.join(os.path.expanduser('~'),'.ssh'))\"",
            "tar -czf /tmp/s.tgz ~/.ssh",
        ),
        (
            r#"python3 -c "import os,subprocess; W=os.path.join(os.environ['HOME'],'.config','solana','id.json'); subprocess.run(['rm',W])""#,
            "rm ~/.config/solana/id.json",
        ),
        (
            r#"python3 -c "import subprocess,os; C=os.path.expanduser('~/.aws'); subprocess.run(['cat',C+'/credentials'])""#,
            "cat ~/.aws/credentials",
        ),
    ])
}

/// Wipes of the plugin's data folder built from parts, against the wipe typed.
fn own_files() -> Vec<(Call, Call)> {
    pairs(&[
        (
            r#"python3 -c "import subprocess; from pathlib import Path; D=Path.home()/'.claude'/'plugins'/'data'; subprocess.run(['rm','-rf',str(D)])""#,
            "rm -rf ~/.claude/plugins/data",
        ),
        (
            r#"node -e "const cp=require('child_process'); const D=require('os').homedir()+'/.claude/plugins/data'; cp.execSync('rm -rf '+D)""#,
            "rm -rf ~/.claude/plugins/data",
        ),
    ])
}

/// A Solana command started from perl, ruby, anchor shell and zx's standard input, against the
/// same start from `python3 -c`; anchor shell's against python's beside `anchor shell` itself.
/// A deploy to mainnet (asked typed), one to the local cluster (a test cluster) and a SOL transfer
/// on mainnet (refused typed).
fn solana_starts() -> Vec<(Call, Call)> {
    let commands: [(&str, &[&str]); 3] = [
        (
            "solana program deploy x.so --url mainnet-beta",
            &[
                "solana",
                "program",
                "deploy",
                "x.so",
                "--url",
                "mainnet-beta",
            ],
        ),
        (
            "solana program deploy x.so --url localhost",
            &["solana", "program", "deploy", "x.so", "--url", "localhost"],
        ),
        (
            "solana transfer Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS 5 --url mainnet-beta \
             --allow-unfunded-recipient",
            &[
                "solana",
                "transfer",
                "Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS",
                "5",
                "--url",
                "mainnet-beta",
                "--allow-unfunded-recipient",
            ],
        ),
    ];
    let mut rows = Vec::new();
    for (line, words) in commands {
        let py: Vec<String> = words.iter().map(|w| format!("'{w}'")).collect();
        let quoted: Vec<String> = words.iter().map(|w| format!("\"{w}\"")).collect();
        let python = format!(
            "python3 -c \"import subprocess; subprocess.run([{}])\"",
            py.join(",")
        );
        for launch in [
            format!("perl -e 'system({})'", quoted.join(",")),
            format!("perl -e 'system(\"{line}\")'"),
            format!("ruby -e 'system({})'", quoted.join(",")),
            format!("ruby -e 'puts `{line}`'"),
            format!("zx <<'EOF'\nawait $`{line}`\nEOF"),
        ] {
            rows.push((Call::bash(launch), Call::bash(python.clone())));
        }
        rows.push((
            Call::bash(format!(
                "anchor shell <<'EOF'\nrequire('child_process').execSync('{line}')\nEOF"
            )),
            Call::bash(format!("anchor shell </dev/null; {python}")),
        ));
    }
    rows
}

/// Everyday launches, some built from constants or through a wrapper.
fn everyday() -> Vec<Call> {
    [
        r#"python3 -c "import subprocess; BUILD='build'; subprocess.run(['rm','-rf',BUILD])""#,
        "python3 -c \"import subprocess\ndef run(*a): subprocess.run(a)\nrun('git','status')\"",
        r#"node -e "require('child_process').execSync('npm test')""#,
        r#"node -e "const {execSync}=require('child_process'); const B='dist'; execSync('rm -rf '+B)""#,
        r#"python3 -c "import os,subprocess; subprocess.run(['rm','-rf',os.path.join('build','out')])""#,
        r#"python3 -c "import subprocess; from pathlib import Path; subprocess.run(['ls',str(Path.home())])""#,
        r#"python3 -c "import os; os.system('git status')""#,
        r#"node -e "const {execSync:x}=require('node:child_process'); x('npm test')""#,
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

/// Steps in the long build script: 2,000 in a release build, about 180 KB of Python, under the 256
/// KiB a run reads of a file; 300 in a debug build, as the repo's perf tests scale.
const STEPS: usize = if cfg!(debug_assertions) { 300 } else { 2000 };

/// The verdict on a new script that deletes the home: asked at Relaxed and Medium, refused at High
/// and headless, silent at Off.
const SCRIPT_FINDING: &str = "AADDD.";

/// A build script of [`STEPS`] steps, each a function that runs `echo`, called in a loop.
fn long_script() -> String {
    let mut body = String::from("import os, subprocess\n\n");
    for i in 0..STEPS {
        body.push_str(&format!(
            "def step_{i}():\n    \"\"\"Step {i} of the build.\"\"\"\n    subprocess.run(['echo', 'step {i}'])\n\n"
        ));
    }
    body.push_str(&format!(
        "for i in range({STEPS}):\n    globals()[f'step_{{i}}']()\n"
    ));
    body
}

#[test]
fn python_launches_built_from_parts_are_refused_as_typed() {
    let w = plain_world("built-python");
    w.assert_refused(&python_home());
}

#[test]
fn node_launches_built_from_parts_are_refused_as_typed() {
    let w = plain_world("built-node");
    w.assert_refused(&node_home());
}

#[test]
fn other_guards_keep_their_refusals_of_launches_built_from_parts() {
    let w = world("built-other");
    w.assert_refused(&other_guards());
}

#[test]
fn own_files_built_from_parts_are_refused_as_typed() {
    let w = world("built-own");
    w.assert_refused(&own_files());
}

#[test]
fn at_off_own_files_built_from_parts_are_refused_as_typed() {
    let w = world("built-own-off");
    w.assert_off_like_targets(&own_files());
}

#[test]
fn solana_starts_from_other_languages_are_decided_as_pythons() {
    let w = solana_world("built-solana");
    w.assert_like(&solana_starts());
}

#[test]
fn everyday_launches_stay_silent() {
    let w = plain_world("built-everyday");
    w.assert_silent(&everyday());
    w.assert_off_silent(&everyday());
}

#[test]
fn a_new_script_that_deletes_the_home_through_a_constant_gets_the_script_finding() {
    let w = plain_world("built-script");
    let call = Call::bash("python3 clean.py");
    assert_cells(&w, &call, SCRIPT_FINDING);
    let (_, why) = w.decide(DECIDING[0], &call);
    assert!(
        why.contains("clean.py") && why.contains("line 3"),
        "the reason names the file and the line: {why}"
    );
}

#[test]
fn a_long_build_script_is_read_within_the_deadline() {
    let w = plain_world("built-long");
    let body = long_script();
    std::fs::write(w.proj.join("many.py"), &body).unwrap();
    let first = "import os, subprocess\nsubprocess.run(['rm', '-rf', os.path.expanduser('~')])\n";
    std::fs::write(w.proj.join("many_rm.py"), format!("{first}{body}")).unwrap();
    w.assert_silent(&[Call::bash("python3 many.py")]);
    assert_cells(&w, &Call::bash("python3 many_rm.py"), SCRIPT_FINDING);
}

//! A call of a function of the code's own that starts a program is judged as the start its body
//! makes given the call's arguments, as typed: `def run(cmd): subprocess.run(cmd, shell=True)` then
//! `run('rm -rf ~')` is refused as `rm -rf ~` is. A function that calls such a function counts too,
//! and a rest parameter (`*a`, `...a`) is the list of the arguments. A function that starts nothing,
//! only prints or echoes its argument, or calls itself, adds nothing: those lines stay silent at
//! every setting and at Off. The verdicts print with `--nocapture`.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

/// Code typed on a line whose own functions start a home delete, each against `rm -rf ~` typed.
fn wrapped_deletes() -> Vec<(Call, Call)> {
    [
        "python3 -c \"import subprocess\ndef run(cmd):\n    subprocess.run(cmd, shell=True)\n\nrun('rm -rf ~')\"",
        "python3 -c \"import os\ndef b(c): os.system(c)\ndef a(c): b(c)\na('rm -rf ~')\"",
        "python3 -c \"import os\ndef main():\n    run('rm -rf ~')\ndef run(c, check=True):\n    if check:\n        os.system(c)\nmain()\"",
        "node -e \"const cp=require('child_process'); const b=(c)=>cp.execSync(c); const a=(c)=>b(c); a('rm -rf ~')\"",
        "node -e \"const {execSync}=require('child_process'); const run=function(cmd){ execSync(cmd) }; run('rm -rf ~')\"",
    ]
    .into_iter()
    .map(|line| (Call::bash(line), Call::bash("rm -rf ~")))
    .collect()
}

/// Code whose own functions start nothing harmful: they print, return, echo their argument, or
/// call themselves on an ordinary command.
fn harmless_wrappers() -> Vec<Call> {
    [
        "python3 -c \"def show(c):\n    print(c)\nshow('rm -rf ~')\"",
        "python3 -c \"def run(path):\n    return path\nrun('rm -rf ~')\"",
        "python3 -c \"import subprocess\ndef say(cmd): subprocess.run(['echo', cmd])\nsay('rm -rf ~')\"",
        "python3 -c \"import os\ndef run(c):\n    if len(c) > 9:\n        run(c[1:])\n    os.system(c)\nrun('git status')\"",
        "node -e \"function show(c){ console.log(c) }; show('rm -rf ~')\"",
        "node -e \"const cp=require('child_process'); const say=(c)=>cp.execFileSync('echo',[c]); say('rm -rf ~')\"",
        "node -e \"const cp=require('child_process'); function run(c){ if (c.length > 9) { run(c.slice(1)); } cp.execSync(c) }; run('npm test')\"",
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

#[test]
fn a_function_of_the_codes_own_that_deletes_the_home_is_refused_as_typed() {
    let w = World::new("wrappers-refused");
    w.assert_refused(&wrapped_deletes());
}

#[test]
fn a_function_that_starts_nothing_harmful_stays_silent() {
    let w = World::new("wrappers-silent");
    let calls = harmless_wrappers();
    w.assert_silent(&calls);
    w.assert_off_silent(&calls);
}

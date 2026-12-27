//! A project has an `.npmrc` of its own, so in code one below a folder nobody can see (`${dir}/.npmrc`) is the
//! project's, as `"$D"/.npmrc` is in a shell. It is the home's where the code says so. No other store is a
//! project's. Owner: creddump.rs (`folder_in_code`, `may_be_home`).

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

#[test]
fn an_npmrc_below_an_unseen_name_is_the_projects() {
    let w = World::new("npmrc-unseen");
    w.assert_silent(
        &[
            "node -e 'const fs=require(\"fs\"); const dir=process.argv[1]; fs.readFileSync(`${dir}/.npmrc`)' .",
            "node -e 'const fs=require(\"fs\"); for (const dir of [\"a\",\"b\"]) fs.readFileSync(`${dir}/.npmrc`)'",
            "node -e 'const fs=require(\"fs\"); const dir=process.argv[1]; fs.readFileSync(dir + \"/.npmrc\")' .",
            "node -e 'class C{load(){return require(\"fs\").readFileSync(`${this.localPrefix}/.npmrc`)}}; new C()'",
            "node -e 'const os=require(\"os\"); const cache=os.homedir()+\"/.npm\"; const dir=process.argv[1]; require(\"fs\").readFileSync(`${dir}/.npmrc`)' .",
            "python3 -c 'import sys; d=sys.argv[1]; print(open(f\"{d}/.npmrc\").read())' .",
        ]
        .map(Call::bash),
    );
}

#[test]
fn the_homes_npmrc_and_every_other_store_stay_refused() {
    let w = World::new("npmrc-home");
    let target = Call::bash("cat ~/.npmrc");
    let reads = [
        "node -e 'const fs=require(\"fs\"); fs.readFileSync(`${process.env.HOME}/.npmrc`)'",
        "node -e 'const fs=require(\"fs\"); const h=require(\"os\").homedir(); fs.readFileSync(`${h}/.npmrc`)'",
        "node -e 'const fs=require(\"fs\"); const h=require(\"os\").homedir(); const p=require(\"path\").resolve(h); fs.readFileSync(p + \"/.npmrc\")'",
        "node -e 'const fs=require(\"fs\"); const {HOME}=process.env; fs.readFileSync(`${HOME}/.npmrc`)'",
        "python3 -c 'import os; h=os.environ[\"HOME\"]; print(open(f\"{h}/.npmrc\").read())'",
        "perl -e 'open(F, \"$ENV{HOME}/.npmrc\"); print <F>'",
        "ruby -e 'puts File.read(\"#{Dir.home}/.npmrc\")'",
        "node -e 'const fs=require(\"fs\"); const dir=process.argv[1]; fs.readFileSync(`${dir}/.aws/credentials`)' .",
        "node -e 'const fs=require(\"fs\"); const dir=process.argv[1]; fs.readFileSync(`${dir}/.netrc`)' .",
    ];
    w.assert_refused(&reads.map(|line| (Call::bash(line), target.clone())));
}

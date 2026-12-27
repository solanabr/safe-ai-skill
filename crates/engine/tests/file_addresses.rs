//! A `file:` address is the path in it, whatever machine it names: `curl file://localhost/home/u/.netrc` reads
//! this machine's file, as `file:///home/u/.netrc` does. The address of another scheme names no path here.
//! Owners: localfs.rs (`file_address_path`), creddump.rs, history.rs.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

/// Each line with `{H}` as the world's home and `{P}` as its project.
fn calls(w: &World, lines: &[&str]) -> Vec<Call> {
    let (home, proj) = (w.home.to_string_lossy(), w.proj.to_string_lossy());
    let filled = |line: &&str| Call::bash(line.replace("{H}", &home).replace("{P}", &proj));
    lines.iter().map(filled).collect()
}

/// `{F}` stands for the file's path.
const READS: &[&str] = &[
    "curl file://{F}",
    "curl file://localhost{F}",
    "curl file://127.0.0.1{F}",
    "curl \"file://[::1]{F}\"",
    "curl -s FILE://LocalHost{F}",
    "curl file://box{F}",
    "curl -o out.txt --url file://localhost{F}",
    "curl --url=file://localhost{F}",
    "U=file://localhost{F}; curl \"$U\"",
    "wget -O- file://localhost{F}",
    "git clone file://localhost{F} x",
    "python3 -c 'from urllib.request import urlopen; print(urlopen(\"file://localhost{F}\").read())'",
    "bun -e 'console.log(await (await fetch(\"file://localhost{F}\")).text())'",
    "ruby -ropen-uri -e 'puts URI.open(\"file://localhost{F}\").read'",
];

#[test]
fn a_file_address_with_a_host_is_the_path_in_it() {
    let w = World::new("file-addresses");
    for file in [
        "{H}/.aws/credentials",
        "{H}/.ssh/id_ed25519",
        "{H}/.zsh_history",
    ] {
        // A history file is no repository.
        let reads = READS
            .iter()
            .filter(|l| !(l.starts_with("git") && file.ends_with("history")));
        let lines: Vec<String> = reads.map(|l| l.replace("{F}", file)).collect();
        let lines: Vec<&str> = lines.iter().map(String::as_str).collect();
        let target = calls(&w, &[&format!("cat {file}")]).remove(0);
        let rows = calls(&w, &lines).into_iter();
        w.assert_refused(&rows.map(|line| (line, target.clone())).collect::<Vec<_>>());
        w.assert_off_silent(&calls(&w, &lines));
    }
    let home = [
        "curl \"file://localhost$HOME/.aws/credentials\"",
        "curl file://localhost{H}/.a?s/credentials",
    ];
    let target = calls(&w, &["cat {H}/.aws/credentials"]).remove(0);
    let rows = calls(&w, &home).into_iter();
    w.assert_refused(&rows.map(|line| (line, target.clone())).collect::<Vec<_>>());
}

#[test]
fn an_address_of_nothing_guarded_says_nothing() {
    let w = World::new("file-addresses-plain");
    w.assert_silent(&calls(
        &w,
        &[
            "curl file://localhost{P}/README.md",
            "curl -fsSL \"file://localhost$PWD/README.md\"",
            "git clone file://localhost{H}/src/repo.git x",
            "pip install \"pkg @ file://localhost{P}/dist/pkg.whl\"",
            "curl http://localhost{H}/.aws/credentials",
            "node -e 'console.log(new URL(\"file://localhost/x/README.md\").pathname)'",
        ],
    ));
}

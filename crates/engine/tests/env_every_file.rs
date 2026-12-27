//! Every env file a line names is judged, not only the first one: the project's `.env`, which Relaxed opens,
//! says nothing of a `.env.production` or of another project's `.env` after it, and neither does the Solana CLI's
//! config, which every tier opens. The verdicts print with `--nocapture`. Owner: creddump.rs.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

/// The world with env files of its project, of one beside it and of one in the home, and the CLI's config.
fn world(tag: &str) -> World {
    let w = World::new(tag);
    let project = |name: &str| w.proj.join(format!(".env{name}"));
    let mut files = vec![
        (project(""), "A=x\n".to_string()),
        (project(".local"), "A=x\n".to_string()),
        (project(".example"), "A=\n".to_string()),
        (project(".production"), "A=x\n".to_string()),
        (w.base.join("work/other/.env"), "A=x\n".to_string()),
        (w.home.join("app/.env"), "A=x\n".to_string()),
        (
            w.home.join(".config/solana/cli/config.yml"),
            "json_rpc_url: x\n".to_string(),
        ),
    ];
    let line = "-".repeat(5);
    let block = format!(
        "{line}BEGIN PRIVATE KEY{line}\n{}\n{line}END PRIVATE KEY{line}\n",
        "QUJD".repeat(20)
    );
    files.push((project(".keyed"), format!("A=\"{block}\"\n")));
    for (path, text) in files {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    w
}

/// Each `(line, target)` with `{H}` as the world's home.
fn rows(w: &World, lines: &[(&str, &str)]) -> Vec<(Call, Call)> {
    let home = w.home.to_string_lossy();
    let call = |line: &str| Call::bash(line.replace("{H}", &home));
    lines
        .iter()
        .map(|(line, target)| (call(line), call(target)))
        .collect()
}

#[test]
fn a_file_after_one_that_is_open_gets_its_own_verdict() {
    let w = world("env-every-read");
    let production = "cat .env.production";
    let other = "cat {H}/app/.env";
    w.assert_refused(&rows(
        &w,
        &[
            (
                r#"python3 -c 'print(open(".env").read(), open(".env.production").read())'"#,
                production,
            ),
            (
                r#"python3 -c 'print(open(".env").read(), open("{H}/app/.env").read())'"#,
                other,
            ),
            (
                r#"python3 -c 'print(open(".env").read(), open(".env.keyed").read())'"#,
                "cat .env.keyed",
            ),
            (
                "python3 - <<'E'\nprint(open('.env').read())\nprint(open('.env.production').read())\nE",
                production,
            ),
            (
                r#"node -e 'const fs=require("fs"); console.log(fs.readFileSync(".env","utf8"), fs.readFileSync(".env.production","utf8"))'"#,
                production,
            ),
            (
                r#"node -e 'require("dotenv").config({path: ".env"}); console.log(require("fs").readFileSync(".env.production","utf8"))'"#,
                production,
            ),
            (
                r#"ruby -e 'puts File.read(".env"), File.read("{H}/app/.env")'"#,
                other,
            ),
            (
                r#"perl -e '@ARGV=(".env", ".env.production"); print <>'"#,
                production,
            ),
            // The text of the command is one more path of the code.
            (r#"awk 'BEGIN{system("cat ~/app/.env")}'"#, other),
            // The CLI's config first, which every tier opens.
            (
                r#"python3 -c 'print(open("{H}/.config/solana/cli/config.yml").read(), open("{H}/zapp/.env").read())'"#,
                "cat {H}/zapp/.env",
            ),
            // A pattern, by what it matches.
            ("head -5 .env.*", production),
        ],
    ));
}

#[test]
fn a_file_written_after_one_that_may_be_gets_its_own_verdict() {
    let w = world("env-every-write");
    w.assert_as_strict(&rows(
        &w,
        &[
            ("rm .env {H}/app/.env", "rm {H}/app/.env"),
            (
                "sed -i 's/a/b/' .env {H}/app/.env",
                "sed -i 's/a/b/' {H}/app/.env",
            ),
            (
                "echo A=1 > .env; echo A=1 > {H}/app/.env",
                "echo A=1 > {H}/app/.env",
            ),
        ],
    ));
}

/// A copy of what a pattern matches is one of a `.env.production` only where there is one.
#[test]
fn a_copy_of_a_pattern_is_judged_by_what_is_there() {
    let w = world("env-every-copied");
    let copied = [Call::bash("cp .env.* backup/")];
    let target = Call::bash("cp .env.production backup/");
    for name in [".env.keyed", ".env.production"] {
        w.assert_refused(&[(copied[0].clone(), target.clone())]);
        std::fs::remove_file(w.proj.join(name)).unwrap();
    }
    w.assert_like(&[(copied[0].clone(), Call::bash("cp .env.local backup/"))]);
    let relaxed = w.verdict(linkworld::DECIDING[0], &copied[0]);
    assert_eq!(relaxed, "", "at Relaxed");
}

/// The project's own files are judged as its `.env` is alone: open at Relaxed.
#[test]
fn the_projects_own_files_together_are_decided_as_one() {
    let w = world("env-every-own");
    let read = "cat .env";
    w.assert_like(&rows(
        &w,
        &[
            (
                r#"python3 -c 'print(open(".env").read(), open(".env.local").read())'"#,
                read,
            ),
            (
                r#"python3 -c 'print(open(".env").read(), open(".env.example").read())'"#,
                read,
            ),
            (
                r#"node -e 'for (const f of [".env", ".env.local"]) require("dotenv").config({path: f}); console.log(1)'"#,
                read,
            ),
            (
                r#"python3 -c 'print(open("{H}/.config/solana/cli/config.yml").read(), open(".env").read())'"#,
                read,
            ),
            ("cat .env .env.local", read),
            ("head -5 .env.l*", read),
            ("diff .env .env.local", read),
            ("cp .env.example .env && cat .env", read),
            ("rm .env .env.local", "rm .env"),
            ("sed -i 's/a/b/' .env .env.local", "sed -i 's/a/b/' .env"),
        ],
    ));
    w.assert_silent(&[
        Call::bash("node --env-file=.env --env-file=.env.local app.js"),
        Call::bash("docker compose --env-file .env --env-file .env.local up -d"),
    ]);
}

/// The environment as code names it (`process.env`) is no env file, in code and in an argument that is text.
#[test]
fn the_environments_own_name_is_no_file() {
    let w = world("env-every-code");
    std::fs::write(w.proj.join("app.env"), "A=x\n").unwrap();
    let read = "cat .env";
    let loaded = [
        "node --env-file=.env -p process.env",
        "node --env-file .env -p process.env",
        "node --env-file=.env -p import.meta.env",
        "node --env-file=.env -p app.env",
        "node --env-file .env --print process.env.PORT",
        "node --env-file=.env -e \"console.log(process.env.PORT)\"",
        "bun --env-file=.env -p Bun.env",
        "bun --env-file=.env -e 'console.log(Bun.env)'",
        "source .env && python3 -c \"import os; print(os.environ)\"",
        "cat .env && git log -S process.env",
        "cat .env && npm run build -- --define process.env",
        "cat .env && vite build --define 'x=process.env'",
        "node --env-file=.env --import=data:text/javascript,console.log\\(process.env\\) x.js",
    ];
    let loaded: Vec<(&str, &str)> = loaded.iter().map(|line| (*line, read)).collect();
    w.assert_like(&rows(&w, &loaded));
    w.assert_silent(&[
        Call::bash("node -p process.env"),
        Call::bash("node -p app.env"),
        Call::bash("git log -S import.meta.env --oneline"),
        Call::bash("deno run --env-file=.env x.ts"),
    ]);
    // A file of that name is one, and so is one that code opens.
    std::fs::write(w.proj.join("process.env"), "A=x\n").unwrap();
    let app = "cat app.env";
    w.assert_refused(&rows(
        &w,
        &[
            ("cat process.env", app),
            ("cat .env process.env", app),
            ("cat .env app.env", app),
            (
                r#"node --env-file=.env -p 'require("fs").readFileSync("app.env", "utf8")'"#,
                app,
            ),
            // A volume called `data`, and no `data:` URL.
            ("docker run -v data:/srv/app.env img", app),
            ("node x.js -p app.env", app),
            ("perl -p app.env", app),
        ],
    ));
}

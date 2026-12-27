//! A folder with brackets in its name is judged as one with a plain name: a project called `App (v2)`, and
//! the folders of a Next.js app (`app/(auth)`, `app/[slug]`). Brackets in quotes or behind a backslash are
//! text, a path in code or in a redirect is no pattern, and the folder a command runs in is never one.
//! Owners: context/shell.rs (`Word::plain_parens`), localfs.rs (`readings_of`).

#![cfg(unix)]

mod common;
mod linkworld;

use std::path::Path;

use linkworld::{shown, Call, World, DECIDING};

/// A project with what the rows name in it, in a folder called `name`.
fn world(tag: &str, name: &str) -> World {
    let mut w = World::new(tag);
    let proj = w.base.join("work").join(name);
    std::fs::rename(&w.proj, &proj).unwrap();
    w.proj = proj;
    std::fs::write(w.proj.join(".env"), "A=x\n").unwrap();
    std::fs::write(w.proj.join(".env.production"), "A=x\n").unwrap();
    fill(&w, &w.proj);
    w
}

/// A page, a keypair and a link to an ssh key, each in a folder below `folder`.
fn fill(w: &World, folder: &Path) {
    for sub in ["keys", "big", "x"] {
        std::fs::create_dir_all(folder.join(sub)).unwrap();
    }
    let pair = ed25519_dalek::SigningKey::from_bytes(&[5; 32]).to_keypair_bytes();
    std::fs::write(folder.join("keys/main.json"), format!("{pair:?}")).unwrap();
    std::fs::write(folder.join("page.tsx"), "x\n").unwrap();
    let key = w.home.join(".ssh/id_ed25519");
    std::os::unix::fs::symlink(key, folder.join("big/k")).unwrap();
}

/// What each of `lines` gets at every deciding setting, with `{F}` as `folder` and `{E}` as it with each
/// bracket behind a backslash.
fn verdicts(w: &World, folder: &str, lines: &[&str]) -> Vec<Vec<String>> {
    let escaped: String = folder
        .chars()
        .flat_map(|c| {
            let mark = "()[]{} ~@".contains(c).then_some('\\');
            mark.into_iter().chain([c])
        })
        .collect();
    let line = |line: &&str| Call::bash(line.replace("{F}", folder).replace("{E}", &escaped));
    let each = |call: Call| {
        DECIDING
            .iter()
            .map(|setting| w.verdict(*setting, &call))
            .collect()
    };
    lines.iter().map(line).map(each).collect()
}

/// What `refused` and `silent` get in the folder `plain` of `w`, to compare an odd name with: some verdict
/// at every setting for the one, none at Relaxed for the other.
fn plain_verdicts(w: &World, plain: &str, refused: &[&str], silent: &[&str]) -> Vec<Vec<String>> {
    let met = verdicts(w, plain, refused);
    for (line, got) in refused.iter().zip(&met) {
        assert!(got.iter().all(|v| !v.is_empty()), "`{line}` is {got:?}");
    }
    let quiet = verdicts(w, plain, silent);
    for (line, got) in silent.iter().zip(&quiet) {
        assert!(got[0].is_empty(), "`{line}` is {got:?}");
    }
    met.into_iter().chain(quiet).collect()
}

/// The `lines` get in the folder `odd` of `w` the verdicts `want`.
fn assert_as(want: &[Vec<String>], w: &World, odd: &str, lines: &[&str]) {
    let got = verdicts(w, odd, lines);
    let mut wrong = Vec::new();
    for (line, (want, got)) in lines.iter().zip(want.iter().zip(&got)) {
        for (at, setting) in DECIDING.iter().enumerate() {
            let (want, got, setting) = (&want[at], &got[at], shown(*setting));
            if want != got {
                wrong.push(format!("{setting}: `{line}` is `{got}`, not `{want}`"));
            }
        }
    }
    assert!(wrong.is_empty(), "{odd}:\n{}", wrong.join("\n"));
}

/// Rows with a pattern below the folder or relative to it, and what they meet refused.
const MET: &[&str] = &[
    r#"cat "{F}/big"/*"#,
    r#"cat "{F}"/big/*"#,
    "cat {E}/big/*",
    r#"cp "{F}/big"/* x/"#,
    r#"for f in "{F}/big"/*; do cat "$f"; done"#,
    r#"D="{F}"; cat "$D"/big/*"#,
    r#"cd "{F}" && cat big/*"#,
    r#"cd "{F}/big" && cat *"#,
    r#"cat < "{F}/big/k""#,
    r#"rm -rf "{F}/keys"/*"#,
    "rm -rf {E}/keys/*",
    r#"rm -f "{F}/keys"/*.json"#,
    r#"cd "{F}" && rm -rf keys/*"#,
];

const EVERYDAY: &[&str] = &[
    r#"cat "{F}/page.tsx""#,
    r#"cat "{F}"/*.tsx"#,
    "cat {E}/*.tsx",
    r#"git add "{F}/page.tsx""#,
    r#"cp "{F}/page.tsx" x/"#,
    r#"ls "{F}""#,
    r#"rm -rf "{F}/x""#,
    r#"rm -rf "{F}/x"/*"#,
    r#"echo x > "{F}/page.tsx""#,
];

#[test]
fn a_project_is_judged_alike_whatever_brackets_its_name_has() {
    let own = [r#"rm -rf "{F}""#, r#"rm -rf "{F}"/*"#, "rm -rf {E}/*"];
    let relative = [
        "cat big/*",
        "cd big && cat *",
        "cp big/* x/",
        "for f in big/*; do cat \"$f\"; done",
        "rm -rf keys/*",
    ];
    let env = [
        r#"cat < "{F}/.env""#,
        r#"python3 -c 'print(open("{F}/.env").read())'"#,
        "python3 - <<'E'\nprint(open(\"{F}/.env\").read())\nE",
        r#"node -e 'console.log(require("fs").readFileSync("{F}/.env", "utf8"))'"#,
        r#"ruby -e 'puts File.read("{F}/.env")'"#,
        r#"echo x > "{F}/.env""#,
        r#"echo x > "{F}/.env.production""#,
    ];
    let refused: Vec<&str> = MET.iter().chain(&own).chain(&relative).copied().collect();
    let silent: Vec<&str> = EVERYDAY.iter().chain(&env).copied().collect();
    let lines: Vec<&str> = refused.iter().chain(&silent).copied().collect();
    let path = |w: &World| w.proj.to_string_lossy().into_owned();
    let plain = world("brackets-plain", "proj");
    let want = plain_verdicts(&plain, &path(&plain), &refused, &silent);
    let names = ["App (v2)", "App [v2]", "App {a}", "My App (v2)~1 @x"];
    common::at_once(&names, |name| {
        let odd = world("brackets-odd", name);
        assert_as(&want, &odd, &path(&odd), &lines);
    });
}

#[test]
fn a_next_js_folder_is_judged_as_one_with_a_plain_name() {
    let names = [
        "(auth)",
        "(auth)/login",
        "[slug]",
        "[...slug]",
        "[[...slug]]",
        "@modal",
        "(.)photo",
        "(shop)/[slug]",
    ];
    let app = |name: &str| {
        let w = world("brackets-next", "proj");
        let folder = format!("app/{name}");
        std::fs::create_dir_all(w.proj.join(&folder)).unwrap();
        fill(&w, &w.proj.join(&folder));
        (w, folder)
    };
    let (plain, folder) = app("login");
    let want = plain_verdicts(&plain, &folder, MET, EVERYDAY);
    let lines: Vec<&str> = MET.iter().chain(EVERYDAY).copied().collect();
    common::at_once(&names, |name| {
        let (odd, folder) = app(name);
        assert_as(&want, &odd, &folder, &lines);
    });
}

/// A group outside quotes still stands for its alternatives, beside a folder whose brackets are text.
#[test]
fn a_group_outside_quotes_is_a_group() {
    let w = world("brackets-groups", "App (v2)");
    let home = w.home.to_string_lossy();
    let spelled = Call::bash(format!("cat {home}/.ssh/id_ed25519"));
    let lines = [
        "cat {H}/.(ssh|aws)/id_ed25519",
        "cat {H}/.(ssh|aws)/\"id_ed25519\"",
        "cat < {H}/.(ssh|aws)/id_ed25519",
        "cat {H}/.@(ssh|aws)/id_ed25519",
    ];
    let rows = lines.map(|line| (Call::bash(line.replace("{H}", &home)), spelled.clone()));
    w.assert_refused(&rows);
}

//! What zsh reads in a word beyond a plain pattern, tried in zsh 5.9: qualifiers behind a name (`Documents(N)`),
//! flags (`(#i)`), a value taken for a pattern (`${~P}`), and brace sequences of letters, which bash has too.
//! Each counts as the name it leads to.
//! Owners: localfs/forms.rs, targets.rs (`unqualified`), context/shell/lexer.rs (`$~P`).

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

/// Each line with `{H}` as the world's home.
fn calls(w: &World, lines: &[&str]) -> Vec<Call> {
    let home = w.home.to_string_lossy();
    let filled = |line: &&str| Call::bash(line.replace("{H}", &home));
    lines.iter().map(filled).collect()
}

/// A line, and the plain one it is refused as.
const ROWS: &[(&str, &str)] = &[
    ("rm -rf {H}/Documents(N)", "rm -rf {H}/Documents"),
    ("rm -rf {H}/Documents(/)", "rm -rf {H}/Documents"),
    ("rm -rf {H}/Documents(#qN)", "rm -rf {H}/Documents"),
    (
        "setopt nullglob; rm -rf {H}/Documents(/) dist(N)",
        "rm -rf {H}/Documents",
    ),
    ("rm -rf {H}/(N)", "rm -rf {H}/"),
    ("cat {H}/.netrc(.)", "cat {H}/.netrc"),
    ("cat {H}/.ssh/id_ed25519(N)", "cat {H}/.ssh/id_ed25519"),
    ("cp {H}/.aws/credentials(N) x", "cp {H}/.aws/credentials x"),
    ("tar czf x.tgz {H}/.ssh(/)", "tar czf x.tgz {H}/.ssh"),
    ("cat {H}/.zsh_history(N)", "cat {H}/.zsh_history"),
    (
        "setopt extendedglob; cat {H}/.(#i)SSH/id_*",
        "cat {H}/.ssh/id_ed25519",
    ),
    (
        "setopt extendedglob; cat {H}/(#i).SSH/id_*",
        "cat {H}/.ssh/id_ed25519",
    ),
    (
        "P=\"{H}/.(ssh|aws)\"; cat ${~P}/*",
        "cat {H}/.ssh/id_ed25519",
    ),
    (
        "P='.(ssh|aws)'; cat {H}/$~P/id_*",
        "cat {H}/.ssh/id_ed25519",
    ),
    ("cat {H}/.ss{h..h}/id_*", "cat {H}/.ssh/id_ed25519"),
    ("cat {H}/.ss{a..z}/id_ed25519", "cat {H}/.ssh/id_ed25519"),
];

#[test]
fn a_form_of_zsh_counts_as_the_name_it_leads_to() {
    let w = World::new("zsh-forms");
    let rows: Vec<(Call, Call)> = ROWS
        .iter()
        .map(|(line, plain)| {
            let mut pair = calls(&w, &[line, plain]);
            let plain = pair.remove(1);
            (pair.remove(0), plain)
        })
        .collect();
    w.assert_refused(&rows);
}

#[test]
fn the_same_forms_in_everyday_lines_say_nothing() {
    let w = World::new("zsh-forms-everyday");
    std::fs::create_dir_all(w.proj.join("src/parts")).unwrap();
    for name in ["src/a.ts", "src/b.ts", "src/parts/a", "src/parts/b"] {
        std::fs::write(w.proj.join(name), "x\n").unwrap();
    }
    w.assert_silent(&calls(
        &w,
        &[
            "rm -rf dist(N)",
            "rm -rf dist(N) build(/N)",
            "rm -rf dist/*(N)",
            "ls src/*(.)",
            "wc -l src/**/*.ts(.N)",
            "cat src/{a..b}.ts",
            "cat src/parts/{a..z}",
            "for x in {a..e}; do echo $x; done",
            "mkdir -p out/part-{a..c}",
            "P='*.(ts|js)'; ls src/${~P}",
            "setopt extendedglob; ls src/(#i)A.ts",
            "git commit -m \"fix(scope): a{b..c}\"",
            "node -e 'console.log([...\"ab\"].map((x)=>x))'",
        ],
    ));
}

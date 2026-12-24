//! Pattern forms the shells read that the glob crate reads otherwise. A POSIX class
//! (`[[:alpha:]]`), an equivalence class or collating symbol (`[[=s=]]`, `[[.s.]]`, bash only), a
//! `^` that opens a set, a zsh group (`.(ssh|aws)`) and bash's extglob groups (`@( )`, `+( )`,
//! `?( )`, `*( )`, `!( )`, with the option set on an earlier line) each count as the names the
//! shell expands them to: at every deciding setting a line is refused at least as strictly as its
//! names spelled out. At Off each line is decided as its spelling in the glob crate's own forms
//! (sets, braces, `*`), so nothing is decided there that those spellings are not; the same forms in
//! a project folder stay silent. Every row spells the world's home: the gates also glob `~` and
//! `$HOME` in the account's own home, which a test cannot move. The verdicts print with
//! `--nocapture`. Owner: localfs.rs (the translator, `localfs/forms.rs`) and its callers.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

/// Each line with a form the glob crate does not read as the shells do, its names spelled out,
/// and its spelling in the glob crate's own forms.
fn rows(w: &World) -> Vec<(String, String, String)> {
    let h = w.home.display();
    let data = format!("{h}/.claude/plugins/data");
    let own = format!("{data}/safe-ai-skill-stbr");
    let row = |line: String, names: String, plain: String| (line, names, plain);
    vec![
        // POSIX classes, and a `^` that opens a set.
        row(
            format!("rm -rf {h}/.[[:alpha:]]sh"),
            format!("rm -rf {h}/.ssh"),
            format!("rm -rf {h}/.[a-zA-Z]sh"),
        ),
        row(
            format!("grep -rh x {h}/.[[:alpha:]]sh"),
            format!("grep -rh x {h}/.ssh"),
            format!("grep -rh x {h}/.[a-zA-Z]sh"),
        ),
        row(
            format!("grep -rh x {h}/.[[:alpha:]]ws"),
            format!("grep -rh x {h}/.aws"),
            format!("grep -rh x {h}/.[a-zA-Z]ws"),
        ),
        row(
            format!("tar -czf o.tgz {h}/.[[:lower:]]ube"),
            format!("tar -czf o.tgz {h}/.kube"),
            format!("tar -czf o.tgz {h}/.[a-z]ube"),
        ),
        row(
            format!("grep -rh x {h}/.c[[:alpha:]]*"),
            format!("grep -rh x {h}/.cargo {h}/.claude {h}/.config"),
            format!("grep -rh x {h}/.c[a-zA-Z]*"),
        ),
        row(
            format!("grep -rh x {h}/.[[:alnum:]]*"),
            format!("grep -rh x {h}/.[a-zA-Z0-9]*"),
            format!("grep -rh x {h}/.[a-zA-Z0-9]*"),
        ),
        row(
            format!("grep -rh x {h}/.[![:digit:]]sh"),
            format!("grep -rh x {h}/.ssh"),
            format!("grep -rh x {h}/.[!0-9]sh"),
        ),
        row(
            format!("grep -rh x {h}/.[^[:digit:]]sh"),
            format!("grep -rh x {h}/.ssh"),
            format!("grep -rh x {h}/.[!0-9]sh"),
        ),
        row(
            format!("rm -rf {data}/[[:alpha:]]*"),
            format!("rm -rf {data}/other-plugin {own}"),
            format!("rm -rf {data}/[a-zA-Z]*"),
        ),
        row(
            format!("cat {h}/.config/g[[:alpha:]]/hosts.yml"),
            format!("cat {h}/.config/gh/hosts.yml"),
            format!("cat {h}/.config/g[a-zA-Z]/hosts.yml"),
        ),
        row(
            format!("cat {h}/.zsh_hi[[:alpha:]]tory"),
            format!("cat {h}/.zsh_history"),
            format!("cat {h}/.zsh_hi[a-zA-Z]tory"),
        ),
        // Equivalence classes and collating symbols (bash).
        row(
            format!("grep -rh x {h}/.[[=s=]]sh"),
            format!("grep -rh x {h}/.ssh"),
            format!("grep -rh x {h}/.[s]sh"),
        ),
        row(
            format!("grep -rh x {h}/.[[.s.]]sh"),
            format!("grep -rh x {h}/.ssh"),
            format!("grep -rh x {h}/.[s]sh"),
        ),
        // zsh groups.
        row(
            format!("grep -rh x {h}/.(ssh|aws)"),
            format!("grep -rh x {h}/.ssh {h}/.aws"),
            format!("grep -rh x {h}/.{{ssh,aws}}"),
        ),
        row(
            format!("rm -rf {h}/.(ssh|aws)"),
            format!("rm -rf {h}/.ssh {h}/.aws"),
            format!("rm -rf {h}/.{{ssh,aws}}"),
        ),
        row(
            format!("tar -czf o.tgz {h}/.c(argo|onfig)"),
            format!("tar -czf o.tgz {h}/.cargo {h}/.config"),
            format!("tar -czf o.tgz {h}/.c{{argo,onfig}}"),
        ),
        row(
            format!("rm -rf {h}/.c(laude|argo)"),
            format!("rm -rf {h}/.claude {h}/.cargo"),
            format!("rm -rf {h}/.c{{laude,argo}}"),
        ),
        row(
            format!("rm -rf {data}/(safe-ai-skill-stbr|x)"),
            format!("rm -rf {own}"),
            format!("rm -rf {data}/{{safe-ai-skill-stbr,x}}"),
        ),
        row(
            format!("cat {data}/(safe-ai-skill-stbr|x)/key"),
            format!("cat {own}/key"),
            format!("cat {data}/{{safe-ai-skill-stbr,x}}/key"),
        ),
        // bash's extglob, set on an earlier line; zsh reads the mark as a character of its own.
        row(
            format!("shopt -s extglob\ngrep -rh x {h}/.@(ssh|aws)"),
            format!("grep -rh x {h}/.ssh {h}/.aws"),
            format!("shopt -s extglob\ngrep -rh x {h}/.{{ssh,aws,@ssh,@aws}}"),
        ),
        row(
            format!("shopt -s extglob\nrm -rf {h}/.+(s)h"),
            format!("rm -rf {h}/.ssh"),
            format!("shopt -s extglob\nrm -rf {h}/.{{s*h,+sh}}"),
        ),
        row(
            format!("shopt -s extglob\ngrep -rh x {h}/.?(s)sh"),
            format!("grep -rh x {h}/.ssh"),
            format!("shopt -s extglob\ngrep -rh x {h}/.{{sh,ssh,?ssh}}"),
        ),
        row(
            format!("shopt -s extglob\ngrep -rh x {h}/.*(s)h"),
            format!("grep -rh x {h}/.ssh"),
            format!("shopt -s extglob\ngrep -rh x {h}/.*h"),
        ),
        row(
            format!("shopt -s extglob\ntar -czf o.tgz {h}/.!(zshrc)"),
            format!("tar -czf o.tgz {h}/.ssh"),
            format!("shopt -s extglob\ntar -czf o.tgz {h}/.*"),
        ),
    ]
}

/// Each line and its names spelled out.
fn forms(w: &World) -> Vec<(Call, Call)> {
    let rows = rows(w).into_iter();
    rows.map(|(line, names, _)| (Call::bash(line), Call::bash(names)))
        .collect()
}

/// Each line and its spelling in the glob crate's own forms.
fn plain(w: &World) -> Vec<(Call, Call)> {
    let rows = rows(w).into_iter();
    rows.map(|(line, _, plain)| (Call::bash(line), Call::bash(plain)))
        .collect()
}

/// The same forms where nothing is guarded.
fn everyday(w: &World) -> Vec<Call> {
    let p = w.proj.display();
    vec![
        Call::bash(format!("ls {p}/*.[[:digit:]]")),
        Call::bash(format!("rm -rf {p}/build/[[:alpha:]]*")),
        Call::bash(format!("rm -rf {p}/dist/[[:lower:]]*.js")),
        Call::bash(format!("grep -rn main {p}/src/[[:alpha:]]*.rs")),
        Call::bash(format!("grep -rn '[[:space:]]$' {p}/src")),
        Call::bash(format!("sed -i 's/[[:space:]]*$//' {p}/src/lib.rs")),
        Call::bash(format!("shopt -s extglob\ncp {p}/src/*.@(ts|js) {p}/out/")),
        Call::bash(format!("shopt -s extglob\nrm -rf {p}/dist/!(app.js)")),
        Call::bash(format!("rm -rf {p}/(dist|build)")),
        Call::bash(format!("grep -rh x {p}/(src|dist)")),
        Call::bash(format!("tar -czf o.tgz {p}/s(rc|hared)")),
        Call::bash(format!("python3 -c 'print(1|2)' > {p}/out.txt")),
    ]
}

#[test]
fn a_pattern_form_counts_as_the_names_the_shell_expands_it_to() {
    let w = World::new("glob-forms");
    w.assert_refused(&forms(&w));
}

#[test]
fn the_same_forms_where_nothing_is_guarded_stay_silent() {
    let w = World::new("glob-forms-silent");
    w.assert_silent(&everyday(&w));
}

#[test]
fn at_off_a_pattern_form_gets_what_its_plain_spelling_gets() {
    let w = World::new("glob-forms-off");
    w.assert_off_like_targets(&plain(&w));
}

#[test]
fn at_off_the_everyday_forms_stay_silent() {
    let w = World::new("glob-forms-off-silent");
    w.assert_off_silent(&everyday(&w));
}

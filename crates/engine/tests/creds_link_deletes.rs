//! A delete or a move of a link takes the link and nothing it leads to. `rm`, `rm -rf`, `unlink` and
//! `mv` of `sshl`, a link to the home's `.ssh`, and a find that deletes it, are silent; `sshl/`,
//! `sshl/.`, a file through it, a find told to follow it, a move into it, and the folder itself stay
//! refused, as the same of `.ssh` spelled out is. The verdicts print with `--nocapture`. Owner:
//! creddump.rs.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

/// The world, with a folder `d` in the project, and in the temporary folder `keyl`, a link to the
/// home's ssh key, and `awsl`, one to its AWS credentials.
fn world(tag: &str) -> World {
    let w = World::new(tag);
    std::fs::create_dir_all(w.proj.join("d")).unwrap();
    for (link, to) in [("keyl", ".ssh/id_ed25519"), ("awsl", ".aws/credentials")] {
        std::os::unix::fs::symlink(w.home.join(to), w.temp.join(link)).unwrap();
    }
    std::os::unix::fs::symlink(w.home.join(".ssh"), w.proj.join("keys")).unwrap();
    w
}

/// Deletes and moves of the link alone.
fn link_alone(w: &World) -> Vec<Call> {
    let t = w.temp.display();
    [
        format!("rm {t}/sshl"),
        format!("rm -f {t}/sshl"),
        format!("rm -rf {t}/sshl"),
        format!("unlink {t}/sshl"),
        r#"rm "$TMPDIR"/sshl"#.to_string(),
        format!("cd {t} && rm sshl"),
        format!("rm -f {t}/ssh?"),
        format!("rm {t}/awsl"),
        "rm keys".to_string(),
        format!("find {t}/sshl -delete"),
        "find \"$TMPDIR\"/sshl -delete".to_string(),
        format!("find {t} -name sshl -delete"),
        format!("find {t} -maxdepth 1 -type l -name 'ssh*' -exec rm {{}} +"),
        format!("mv {t}/sshl {t}/old"),
        "mv keys d/".to_string(),
        "mv keys old-keys".to_string(),
        format!("mv {t}/awsl d/k"),
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

/// Deletes and moves that go through the link, each against the same of what it leads to.
fn through_the_link(w: &World) -> Vec<(Call, Call)> {
    let t = w.temp.display();
    let h = w.home.display();
    [
        (
            format!("rm {t}/sshl/id_ed25519"),
            format!("rm {h}/.ssh/id_ed25519"),
        ),
        (format!("rm -rf {t}/sshl/"), format!("rm -rf {h}/.ssh/")),
        (format!("rm -rf {t}/sshl/."), format!("rm -rf {h}/.ssh/.")),
        (format!("rm -rf {t}/sshl/*"), format!("rm -rf {h}/.ssh/*")),
        (
            format!("find {t}/sshl/ -delete"),
            format!("find {h}/.ssh/ -delete"),
        ),
        (
            format!("find -L {t}/sshl -delete"),
            format!("find {h}/.ssh -delete"),
        ),
        (
            format!("find -H {t}/sshl -delete"),
            format!("find {h}/.ssh -delete"),
        ),
        (
            format!("find {t}/keyl -exec cat {{}} +"),
            format!("cat {h}/.ssh/id_ed25519"),
        ),
        (
            format!("mv {t}/sshl/id_ed25519 d/x"),
            format!("mv {h}/.ssh/id_ed25519 d/x"),
        ),
        (
            format!("mv README.md {t}/sshl/id_ed25519"),
            format!("mv README.md {h}/.ssh/id_ed25519"),
        ),
        (
            format!("mv README.md {t}/awsl/"),
            format!("mv README.md {h}/.aws/credentials"),
        ),
        (
            format!("cp {t}/keyl d/x"),
            format!("cp {h}/.ssh/id_ed25519 d/x"),
        ),
        (format!("cat {t}/keyl"), format!("cat {h}/.ssh/id_ed25519")),
    ]
    .into_iter()
    .map(|(line, twin)| (Call::bash(line), Call::bash(twin)))
    .collect()
}

#[test]
fn a_delete_or_a_move_of_a_link_alone_stays_silent() {
    let w = world("link-deletes");
    w.assert_silent(&link_alone(&w));
}

#[test]
fn a_delete_or_a_move_through_a_link_is_refused() {
    let w = world("link-deletes-through");
    w.assert_refused(&through_the_link(&w));
}

#[test]
fn at_off_a_delete_or_a_move_of_a_link_is_decided_as_before() {
    let w = world("link-deletes-off");
    w.assert_off_silent(&link_alone(&w));
    w.assert_off_like_targets(&through_the_link(&w));
}

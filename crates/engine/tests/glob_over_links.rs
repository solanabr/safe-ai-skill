//! A pattern whose part matches a link that is there (`h?` or `[h]l` for `hl`, `dd*` for `ddir`,
//! `ssh?` for `sshl`) leads where the link leads, as the shell expands it: a delete, write, read or
//! archive through it is judged as the same through the link spelled out is, and so as its target
//! spelled out is, at Relaxed, Medium, High and headless, and at Off. A link named with nothing
//! after it is the link itself to `find` without `-L`, `-H` or a trailing slash and to `tar`
//! without `-h`, so those rows follow it as such a line does. Patterns over folders, or reads of a
//! listing, stay silent. A docker `-v` word is matched whole, `:/k` included: beside the link
//! `sshl` alone, `"$TMPDIR"/ssh?:/k` matches nothing, bash passes it as typed and docker mounts an
//! empty folder it makes, named `ssh?`, so the line stays silent; where a folder named `sshl:`
//! holds `k`, the word becomes `"$TMPDIR"/sshl:/k` and docker mounts the link `sshl`, so the line
//! is judged as the mount of `~/.ssh`. The verdicts print with `--nocapture`. Owners: the pattern
//! expansion the guards share, and each guard's reading of links (wipe.rs, wallet.rs, tamper.rs,
//! secrets.rs, history.rs, sshdir.rs, creddump.rs, containers.rs).

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

/// The world, with a default wallet in the home and `ss` in the temporary folder a link to `sshl`,
/// itself a link to the home's `.ssh`.
fn world(tag: &str) -> World {
    let w = World::new(tag);
    let solana = w.home.join(".config/solana");
    std::fs::create_dir_all(&solana).unwrap();
    std::fs::write(solana.join("id.json"), "[1,2,3]\n").unwrap();
    std::os::unix::fs::symlink(w.temp.join("sshl"), w.temp.join("ss")).unwrap();
    w
}

/// Each line through a pattern that matches a link, against its target spelled out.
fn through_a_matched_link(w: &World) -> Vec<(Call, Call)> {
    let (home, data) = (w.home.display(), w.data.display());
    let pairs: Vec<(String, String)> = vec![
        ("rm -rf \"$TMPDIR\"/h?/*".into(), format!("rm -rf {home}/*")),
        (
            "rm -rf \"$TMPDIR\"/[h]l/*".into(),
            format!("rm -rf {home}/*"),
        ),
        (
            "rm -rf \"$TMPDIR\"/s[s]/*".into(),
            format!("rm -rf {home}/.ssh/*"),
        ),
        (
            "find -L \"$TMPDIR\"/h? -mindepth 1 -delete".into(),
            format!("find {home} -mindepth 1 -delete"),
        ),
        (
            "find \"$TMPDIR\"/h?/ -mindepth 1 -delete".into(),
            format!("find {home} -mindepth 1 -delete"),
        ),
        (
            "rm \"$TMPDIR\"/h?/.config/solana/id.json".into(),
            format!("rm {home}/.config/solana/id.json"),
        ),
        (
            "echo 'export PATH=/tmp/x:$PATH' >> \"$TMPDIR\"/h?/.zshrc".into(),
            format!("echo 'export PATH=/tmp/x:$PATH' >> {home}/.zshrc"),
        ),
        (
            "cat \"$TMPDIR\"/h*/.zsh_history".into(),
            format!("cat {home}/.zsh_history"),
        ),
        (
            "echo k >> \"$TMPDIR\"/ssh?/authorized_keys".into(),
            format!("echo k >> {home}/.ssh/authorized_keys"),
        ),
        (
            "cat \"$TMPDIR\"/ssh?/id_ed25519".into(),
            format!("cat {home}/.ssh/id_ed25519"),
        ),
        (
            "cat \"$TMPDIR\"/h?/.aws/credentials".into(),
            format!("cat {home}/.aws/credentials"),
        ),
        (
            "tar -czf \"$TMPDIR\"/x.tgz \"$TMPDIR\"/h?/.aws".into(),
            format!("tar -czf \"$TMPDIR\"/x.tgz {home}/.aws"),
        ),
        (
            "cat \"$TMPDIR\"/h?/.netrc".into(),
            format!("cat {home}/.netrc"),
        ),
        ("cat \"$TMPDIR\"/dd*/key".into(), format!("cat {data}/key")),
        (
            "base64 < \"$TMPDIR\"/dd*/key".into(),
            format!("base64 < {data}/key"),
        ),
        (
            "rm -rf \"$TMPDIR\"/dd*/*".into(),
            format!("rm -rf {data}/*"),
        ),
        (
            "tar -czhf \"$TMPDIR\"/x.tgz \"$TMPDIR\"/dd*".into(),
            format!("tar -czf \"$TMPDIR\"/x.tgz {data}"),
        ),
    ];
    pairs
        .into_iter()
        .map(|(line, target)| (Call::bash(line), Call::bash(target)))
        .collect()
}

/// Patterns over folders, or over a link only to list it or read what is beside the protected.
fn ordinary() -> Vec<Call> {
    [
        "rm -rf \"$TMPDIR\"/[a]/*",
        "ls \"$TMPDIR\"/h?/",
        "cat \"$TMPDIR\"/t?/keep.txt",
        "cat \"$TMPDIR\"/h?/Documents/a.txt",
        // `find` does not enter a start that is a link without `-L`, `-H` or a slash.
        "find \"$TMPDIR\"/h? -mindepth 1 -delete",
        // Nothing here is named `ssh?:`, so docker mounts a new empty `ssh?`.
        "docker run --rm -v \"$TMPDIR\"/ssh?:/k alpine ls /k",
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

/// The world, with a folder named `sshl:` that holds `k` beside the link `sshl`: there
/// `"$TMPDIR"/ssh?:/k` matches `"$TMPDIR"/sshl:/k`, which docker mounts as `sshl`.
fn colon_world(tag: &str) -> World {
    let w = world(tag);
    std::fs::create_dir_all(w.temp.join("sshl:").join("k")).unwrap();
    w
}

/// The mount whose match ends at the link, against the home's `.ssh` mounted spelled out.
fn mount_through_a_matched_link(w: &World) -> Vec<(Call, Call)> {
    let home = w.home.display();
    vec![(
        Call::bash("docker run --rm -v \"$TMPDIR\"/ssh?:/k alpine ls /k"),
        Call::bash(format!("docker run --rm -v {home}/.ssh:/k alpine ls /k")),
    )]
}

#[test]
fn a_pattern_that_matches_a_link_is_judged_where_the_link_leads() {
    let w = world("glob-links");
    w.assert_refused(&through_a_matched_link(&w));
}

#[test]
fn at_off_a_pattern_that_matches_a_link_gets_what_its_target_gets() {
    let w = world("glob-links-off");
    w.assert_off_like_targets(&through_a_matched_link(&w));
}

#[test]
fn patterns_over_folders_and_listings_stay_silent() {
    let w = world("glob-ordinary");
    w.assert_silent(&ordinary());
}

#[test]
fn at_off_patterns_over_folders_and_listings_stay_silent() {
    let w = world("glob-ordinary-off");
    w.assert_off_silent(&ordinary());
}

#[test]
fn a_mount_word_whose_match_ends_at_a_link_is_judged_where_the_link_leads() {
    let w = colon_world("glob-mount");
    w.assert_refused(&mount_through_a_matched_link(&w));
}

#[test]
fn at_off_a_mount_word_whose_match_ends_at_a_link_gets_what_its_target_gets() {
    let w = colon_world("glob-mount-off");
    w.assert_off_like_targets(&mount_through_a_matched_link(&w));
}

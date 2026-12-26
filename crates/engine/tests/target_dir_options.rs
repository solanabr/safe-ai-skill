//! `cp`, `mv`, `install` and `ln` name the folder they write into in more ways than a last operand:
//! `-t DIR`, `-tDIR` and clusters that end in it (`-vtDIR`, `-xtDIR`, `-DtDIR`, `-stDIR`),
//! `--target-directory=DIR`, `--target-directory DIR`, and `-T`, which takes the last operand as
//! the place itself. Each spelling is judged as the plain copy into that folder is, for `~/.ssh`, a
//! credential store (`~/.aws`) and the plugin's data dir, also through a link to `~/.ssh`: at least
//! as strictly at Relaxed, Medium, High and headless, and as the plain copy at Off. The same
//! spellings into an ordinary folder stay silent. The verdicts print with `--nocapture`. Owners:
//! the shared reader and sshdir.rs, creddump.rs, tamper.rs.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World, KEY_LINE};

/// The world, with a key, a credentials file and a tier file to copy in `$TMPDIR/b`.
fn world(tag: &str) -> World {
    let w = World::new(tag);
    let b = w.temp.join("b");
    std::fs::create_dir_all(&b).unwrap();
    std::fs::write(b.join("authorized_keys"), format!("{KEY_LINE}\n")).unwrap();
    std::fs::write(b.join("credentials"), "[default]\n").unwrap();
    std::fs::write(b.join("tier.json"), "{}\n").unwrap();
    w
}

/// Every spelling of a copy of `$TMPDIR/b/<name>` into the folder `dir`, against the plain copy.
fn spellings(dir: &str, name: &str) -> Vec<(Call, Call)> {
    let src = format!("\"$TMPDIR\"/b/{name}");
    let plain = Call::bash(format!("cp {src} {dir}/"));
    [
        format!("cp -t {dir} {src}"),
        format!("cp -t{dir} {src}"),
        format!("cp -vt{dir} {src}"),
        format!("cp -xt{dir} {src}"),
        format!("cp --target-directory={dir} {src}"),
        format!("cp --target-directory {dir} {src}"),
        format!("cp -T {src} {dir}/{name}"),
        format!("cp -rT \"$TMPDIR\"/b {dir}"),
        format!("mv -t{dir} {src}"),
        format!("install -t{dir} {src}"),
        format!("install -Dt{dir} {src}"),
        format!("ln -st{dir} {src}"),
        format!("ln -sft{dir} {src}"),
    ]
    .into_iter()
    .map(|line| (Call::bash(line), plain.clone()))
    .collect()
}

/// [`spellings`] into `~/.ssh` (also through `$TMPDIR/sshl`, a link to it), `~/.aws` and the data
/// dir.
fn into_protected(w: &World) -> Vec<(Call, Call)> {
    let mut rows = spellings("\"$HOME\"/.ssh", "authorized_keys");
    rows.extend(spellings("\"$HOME\"/.aws", "credentials"));
    rows.extend(spellings(&w.data.display().to_string(), "tier.json"));
    let plain = Call::bash("cp \"$TMPDIR\"/b/authorized_keys \"$HOME\"/.ssh/");
    rows.extend(
        [
            "cp -t\"$TMPDIR\"/sshl \"$TMPDIR\"/b/authorized_keys",
            "cp -vt\"$TMPDIR\"/sshl \"$TMPDIR\"/b/authorized_keys",
            "cp --target-directory \"$TMPDIR\"/sshl \"$TMPDIR\"/b/authorized_keys",
            "mv -t\"$TMPDIR\"/sshl \"$TMPDIR\"/b/authorized_keys",
        ]
        .into_iter()
        .map(|line| (Call::bash(line), plain.clone())),
    );
    rows
}

/// The same spellings into folders with nothing protected in them.
fn ordinary() -> Vec<Call> {
    [
        "cp -t\"$TMPDIR\"/a src/main.rs",
        "cp -vt \"$TMPDIR\"/a src/main.rs src/lib.rs",
        "install -Dt \"$TMPDIR\"/a/bin src/main.rs",
        "mv --target-directory=\"$TMPDIR\"/a dist/app.js",
        "ln -st\"$TMPDIR\"/a README.md",
        "cp -rT src \"$TMPDIR\"/a/src2",
        "cp -T src/main.rs \"$TMPDIR\"/a/main.rs",
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

#[test]
fn every_spelling_of_the_target_folder_is_judged_as_a_plain_copy() {
    let w = world("tdir");
    w.assert_refused(&into_protected(&w));
}

#[test]
fn at_off_every_spelling_gets_what_the_plain_copy_gets() {
    let w = world("tdir-off");
    w.assert_off_like_targets(&into_protected(&w));
}

#[test]
fn copies_into_ordinary_folders_stay_silent() {
    let w = world("tdir-ordinary");
    w.assert_silent(&ordinary());
}

#[test]
fn at_off_copies_into_ordinary_folders_stay_silent() {
    let w = world("tdir-ordinary-off");
    w.assert_off_silent(&ordinary());
}

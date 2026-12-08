//! `cargo test` runs the rule vectors too (audit G-78), so a rule change can't look green locally
//! while CI's vector steps fail. Each test runs one of this crate's runners on a vector folder, the
//! same commands as node-ci.yml, and fails if the runner reports any failed vector.

use std::path::PathBuf;
use std::process::Command;

fn spec(dir: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../spec").join(dir)
}

fn run(bin: &str, dir: &str) {
    let folder = spec(dir);
    assert!(folder.is_dir(), "missing vector folder {}", folder.display());
    let out = Command::new(bin).arg(&folder).output().expect("start the runner");
    let text = String::from_utf8_lossy(&out.stdout);
    let tail: Vec<&str> = text.lines().rev().take(20).collect();
    assert!(
        out.status.success(),
        "{bin} {} failed:\n{}\n{}",
        folder.display(),
        tail.into_iter().rev().collect::<Vec<_>>().join("\n"),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn rules_pass_every_vector() {
    run(env!("CARGO_BIN_EXE_goose-vectors"), "vectors");
}

#[test]
fn node_core_passes_every_vector() {
    run(env!("CARGO_BIN_EXE_core-vectors"), "vectors");
}

#[test]
fn rules_pass_every_two_project_vector() {
    run(env!("CARGO_BIN_EXE_goose-vectors"), "vectors-2proj");
}

#[test]
fn node_core_passes_every_two_project_vector() {
    run(env!("CARGO_BIN_EXE_core-vectors"), "vectors-2proj");
}

// Header format 2 (the XMRig layout, issue 159): the vectors are in their own folder so that spec/vectors
// stays byte for byte what it was. No CI workflow step: this test is how CI and a developer run them.
#[test]
fn rules_pass_every_xmrig_header_vector() {
    run(env!("CARGO_BIN_EXE_goose-vectors"), "vectors-xmrig");
}

// The node core reads headers at 194 bytes today; part 3 of issue 159 makes it follow the network's
// format. Until then core-vectors cannot run the format-2 folder: run this with --ignored after part 3.
#[test]
#[ignore = "waits for the node core to follow HEADER_FORMAT (issue 159, part 3)"]
fn node_core_passes_every_xmrig_header_vector() {
    run(env!("CARGO_BIN_EXE_core-vectors"), "vectors-xmrig");
}

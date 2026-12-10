//! End-to-end contracts for bounded agent-facing `read` output and CLI limits.

use std::fs;
use std::process::{Command, Output};

fn engram_lens() -> Command {
    Command::new(env!("CARGO_BIN_EXE_engram-lens"))
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

#[test]
fn read_uses_inclusive_numbered_ranges_and_preserves_a_missing_final_newline() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("range.txt");
    fs::write(&path, "zero\r\none\r\ntwo").unwrap();
    let output = engram_lens()
        .args(["read", "--from", "2", "--to", "3"])
        .arg(path)
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output.stderr);
    assert_eq!(stdout(&output), "2: one\r\n3: two");
    assert!(output.stderr.is_empty());
}

#[test]
fn read_caps_huge_lines_without_reading_to_a_newline() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("long.txt");
    fs::write(&path, vec![b'x'; 2_000_000]).unwrap();
    let output = engram_lens()
        .args(["--max-bytes", "20", "read"])
        .arg(path)
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout.len(), 20);
    assert!(String::from_utf8_lossy(&output.stderr).contains("stdout truncated"));
}

#[test]
fn read_marks_only_output_above_the_line_limit() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("two.txt");
    fs::write(&path, "alpha\nbeta\n").unwrap();
    for limit in [1, 2, 3] {
        let output = engram_lens()
            .args(["--max-lines", &limit.to_string(), "read"])
            .arg(&path)
            .output()
            .unwrap();
        assert!(output.status.success());
        assert_eq!(stdout(&output).lines().count(), limit.min(2));
        assert_eq!(
            String::from_utf8_lossy(&output.stderr).contains("stdout truncated"),
            limit < 2
        );
    }
}

#![allow(clippy::expect_used, clippy::unwrap_used, reason = "integration tests")]

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::process::{Command, Output, Stdio};

use myelum_core::bpe_loader::load_external_mbt;
use serde_json::{Map, Value, json};
use tempfile::TempDir;

fn run_cli(cwd: &Path, envs: &[(&str, &str)], args: &[&str]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_myelum"));
    cmd.current_dir(cwd)
        .env("ENGRAM_DATA_DIR", cwd.join("data"))
        .env("HOME", cwd)
        .env_remove("XDG_DATA_HOME")
        .env_remove("MYELUM_TOKENIZER_DIR")
        .env_remove("MYELUM_GEMMA4_SHA256")
        .arg("--offline")
        .args(args)
        .stdin(Stdio::null());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.output().expect("run myelum")
}

fn write_minimal_hf_tokenizer(path: &Path) {
    let mut vocab = Map::new();
    for b in 0..256u32 {
        vocab.insert(format!("<0x{b:02X}>"), json!(b));
    }
    vocab.insert("\u{2581}".into(), json!(256));
    vocab.insert("h".into(), json!(257));
    vocab.insert("i".into(), json!(258));
    vocab.insert("hi".into(), json!(259));
    vocab.insert("\u{2581}hi".into(), json!(260));
    vocab.insert("<bos>".into(), json!(261));
    let doc = json!({
        "normalizer": { "type": "Replace", "pattern": { "String": " " }, "content": "\u{2581}" },
        "pre_tokenizer": { "type": "Split", "pattern": { "String": " " }, "behavior": "MergedWithPrevious", "invert": false },
        "added_tokens": [{
            "id": 261,
            "content": "<bos>",
            "single_word": false,
            "lstrip": false,
            "rstrip": false,
            "normalized": false,
            "special": true
        }],
        "model": {
            "type": "BPE",
            "dropout": null,
            "continuing_subword_prefix": null,
            "end_of_word_suffix": null,
            "byte_fallback": true,
            "ignore_merges": false,
            "vocab": vocab,
            "merges": [["h", "i"], ["\u{2581}", "hi"]]
        }
    });
    fs::write(path, serde_json::to_vec(&doc).expect("json")).expect("write tokenizer.json");
}

#[test]
fn compile_vocab_and_cli_gemma4_end_to_end_and_fail_closed() {
    let dir = TempDir::new().expect("tempdir");
    let root = dir.path();
    fs::set_permissions(root, fs::Permissions::from_mode(0o700)).expect("chmod root");
    let tok_dir = root.join("toks");
    fs::create_dir(&tok_dir).expect("mkdir");
    fs::set_permissions(&tok_dir, fs::Permissions::from_mode(0o700)).expect("chmod tok_dir");
    fs::write(root.join("msg.txt"), "hi hi").expect("write msg");

    let tok_dir_str = tok_dir.to_str().unwrap();
    for args in [
        &["tokens", "msg.txt", "--tokenizer", "gemma4"][..],
        &["--tokenizer", "gemma4", "tokens", "msg.txt"][..],
        &["tokens", "--worker", "--tokenizer", "gemma4"][..],
        &[
            "--tokenizer",
            "gemma4",
            "focus",
            "msg.txt",
            "--lines",
            "1:1",
        ][..],
    ] {
        let out = run_cli(root, &[("MYELUM_TOKENIZER_DIR", tok_dir_str)], args);
        assert!(!out.status.success(), "expected fail-closed on {args:?}");
        assert!(out.stdout.is_empty());
    }

    let hf_json = root.join("tokenizer.json");
    write_minimal_hf_tokenizer(&hf_json);
    let mbt_path = tok_dir.join("gemma4.mbt");
    let comp = run_cli(
        root,
        &[],
        &[
            "tokens",
            "--compile-vocab",
            hf_json.to_str().unwrap(),
            "--out",
            mbt_path.to_str().unwrap(),
        ],
    );
    assert!(
        comp.status.success(),
        "{}",
        String::from_utf8_lossy(&comp.stderr)
    );
    let digest = String::from_utf8(comp.stdout).unwrap().trim().to_owned();
    assert_eq!(digest.len(), 64);
    assert_eq!(
        fs::metadata(&mbt_path).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let out = run_cli(
        root,
        &[
            ("MYELUM_TOKENIZER_DIR", tok_dir_str),
            ("MYELUM_GEMMA4_SHA256", &digest),
        ],
        &["tokens", "msg.txt", "--tokenizer", "gemini4", "--json"],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(parsed["tokenizer"], "gemma4");
    assert_eq!(parsed["tokens"], 2);

    let wrong_pin = "0".repeat(64);
    let bad_pin = run_cli(
        root,
        &[
            ("MYELUM_TOKENIZER_DIR", tok_dir_str),
            ("MYELUM_GEMMA4_SHA256", &wrong_pin),
        ],
        &["tokens", "msg.txt", "--tokenizer", "gemma4"],
    );
    assert!(!bad_pin.status.success());

    assert_worker_gemma4_roundtrip(root, tok_dir_str, &digest);
    assert_insecure_gemma4_rejected(root, tok_dir_str, &mbt_path);
}

fn assert_worker_gemma4_roundtrip(root: &Path, tok_dir_str: &str, digest: &str) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_myelum"))
        .current_dir(root)
        .env("HOME", root)
        .env("MYELUM_TOKENIZER_DIR", tok_dir_str)
        .env("MYELUM_GEMMA4_SHA256", digest)
        .args(["--offline", "tokens", "--worker", "--tokenizer", "gemma4"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn worker");
    {
        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        let mut greeting = String::new();
        stdout.read_line(&mut greeting).expect("greeting");
        assert_eq!(greeting, "gemma4/1\n");

        let payload = b"hi hi";
        stdin
            .write_all(&(payload.len() as u32).to_le_bytes())
            .expect("len");
        stdin.write_all(payload).expect("body");
        stdin.flush().expect("flush");
        let mut reply = [0u8; 4];
        stdout.read_exact(&mut reply).expect("reply");
        assert_eq!(u32::from_le_bytes(reply), 2);
    }
    assert!(child.wait().expect("wait").success());
}

fn assert_insecure_gemma4_rejected(root: &Path, tok_dir_str: &str, mbt_path: &Path) {
    fs::set_permissions(mbt_path, fs::Permissions::from_mode(0o666)).expect("chmod 666");
    let ww = run_cli(
        root,
        &[("MYELUM_TOKENIZER_DIR", tok_dir_str)],
        &["tokens", "msg.txt", "--tokenizer", "gemma4"],
    );
    assert!(!ww.status.success());
    fs::set_permissions(mbt_path, fs::Permissions::from_mode(0o600)).expect("restore 600");

    let sym_dir = root.join("symtoks");
    fs::create_dir(&sym_dir).expect("mkdir");
    fs::set_permissions(&sym_dir, fs::Permissions::from_mode(0o700)).expect("chmod");
    symlink(mbt_path, sym_dir.join("gemma4.mbt")).expect("symlink");
    let sym = run_cli(
        root,
        &[("MYELUM_TOKENIZER_DIR", sym_dir.to_str().unwrap())],
        &["tokens", "msg.txt", "--tokenizer", "gemma4"],
    );
    assert!(!sym.status.success());
}

#[test]
fn gemma4_differential_fixture_parity_when_configured() {
    let (Ok(mbt_path), Ok(fixture_path)) = (
        std::env::var("MYELUM_GEMMA4_DIFF_MBT"),
        std::env::var("MYELUM_GEMMA4_DIFF_FIXTURE"),
    ) else {
        return;
    };
    let loaded = load_external_mbt(Path::new(&mbt_path), None).expect("load compiled gemma4.mbt");
    assert_eq!(loaded.table.max_piece_len(), 93);

    let file = fs::File::open(&fixture_path).expect("open fixture");
    let reader = BufReader::new(file);
    let mut checked = 0usize;
    let mut ordinary_checked = 0usize;
    for (idx, line) in reader.lines().enumerate() {
        let line = line.expect("read line");
        if line.trim().is_empty() {
            continue;
        }
        let rec: Value = serde_json::from_str(&line).expect("parse case JSON");
        let text = rec["text"].as_str().expect("text");
        let expected_ids: Vec<u32> = rec["ids"]
            .as_array()
            .expect("ids")
            .iter()
            .map(|v| v.as_u64().expect("u64") as u32)
            .collect();
        let has_special = rec["has_special"].as_bool().unwrap_or(false);

        let got_special = loaded.table.encode_with_special(text);
        assert_eq!(
            got_special,
            expected_ids,
            "case #{idx}: encode_with_special mismatch on {:?}",
            &text[..text.len().min(120)]
        );
        assert_eq!(
            loaded.table.count_with_special(text),
            expected_ids.len(),
            "case #{idx}: count_with_special mismatch"
        );
        if !has_special {
            let got_ord = loaded.table.encode_ordinary(text);
            assert_eq!(
                got_ord,
                expected_ids,
                "case #{idx}: encode_ordinary mismatch on {:?}",
                &text[..text.len().min(120)]
            );
            assert_eq!(loaded.table.count_ordinary(text), expected_ids.len());
            ordinary_checked += 1;
        }
        checked += 1;
    }
    assert!(
        checked >= 1000,
        "expected >= 1000 differential cases, got {checked}"
    );

    // Also verify 500,000 spaces + 'x' exactness & speed on real Gemma 4!
    let mut big = " ".repeat(500_000);
    big.push('x');
    let t0 = std::time::Instant::now();
    let big_ids = loaded.table.encode_ordinary(&big);
    let dt = t0.elapsed();
    let expected_blocks = 500_000 / 31; // 16129 blocks of 31 spaces (id 167), remainder 1 space + 'x' -> ▁x (id 1123)
    assert_eq!(big_ids.len(), expected_blocks + 1);
    assert!(big_ids[..expected_blocks].iter().all(|&id| id == 167));
    assert_eq!(big_ids[expected_blocks], 1123);
    assert_eq!(loaded.table.count_ordinary(&big), big_ids.len());
    eprintln!(
        "gemma4 diff PASS: checked={checked} (ordinary={ordinary_checked}), 500k_spaces={dt:?}"
    );
}

#[test]
fn gemma4_brief_pack_enforces_exact_codec_ceiling() {
    let dir = TempDir::new().expect("tempdir");
    let root = dir.path();
    fs::set_permissions(root, fs::Permissions::from_mode(0o700)).expect("chmod root");
    let tok_dir = root.join("toks");
    fs::create_dir(&tok_dir).expect("mkdir");
    fs::set_permissions(&tok_dir, fs::Permissions::from_mode(0o700)).expect("chmod tok_dir");

    let hf_json = root.join("tokenizer.json");
    write_minimal_hf_tokenizer(&hf_json);
    let mbt_path = tok_dir.join("gemma4.mbt");
    let comp = run_cli(
        root,
        &[],
        &[
            "tokens",
            "--compile-vocab",
            hf_json.to_str().unwrap(),
            "--out",
            mbt_path.to_str().unwrap(),
        ],
    );
    assert!(comp.status.success());

    fs::write(
        root.join("hi.py"),
        "def hi_target():\n    return 'hi hi hi hi'\n",
    )
    .expect("write");
    let env = [("MYELUM_TOKENIZER_DIR", tok_dir.to_str().unwrap())];
    let full = run_cli(
        root,
        &env,
        &[
            "--tokenizer",
            "gemma4",
            "brief",
            "--stats",
            "--budget",
            "400",
            "hi_target",
        ],
    );
    assert!(
        full.status.success(),
        "{}",
        String::from_utf8_lossy(&full.stderr)
    );
    let stats: Value = serde_json::from_slice(&full.stderr).expect("stats json");
    assert_eq!(stats["tokenizer"], "gemma4");
    let exact = stats["emitted_tokens"].as_u64().expect("emitted_tokens") as usize;
    assert!(exact >= 32, "expected >= 32 gemma4 tokens, got {exact}");

    let at_exact = run_cli(
        root,
        &env,
        &[
            "--tokenizer",
            "gemma4",
            "brief",
            "--stats",
            "--budget",
            &exact.to_string(),
            "hi_target",
        ],
    );
    assert!(at_exact.status.success());
    assert_eq!(at_exact.stdout, full.stdout);

    let below = run_cli(
        root,
        &env,
        &[
            "--tokenizer",
            "gemma4",
            "brief",
            "--budget",
            &(exact - 1).to_string(),
            "hi_target",
        ],
    );
    assert!(!below.status.success() && below.stdout.is_empty());
}

#[cfg(target_os = "linux")]
fn run_unshare_gemma4(root: &Path, tok_dir: &str, args: &[&str]) -> Output {
    Command::new("unshare")
        .args([
            "-U",
            "--map-current-user",
            env!("CARGO_BIN_EXE_myelum"),
            "--offline",
            "--tokenizer",
            "gemma4",
        ])
        .args(args)
        .current_dir(root)
        .env("HOME", root)
        .env("ENGRAM_DATA_DIR", root.join("data"))
        .env_remove("XDG_DATA_HOME")
        .env_remove("MYELUM_GEMMA4_SHA256")
        .env("MYELUM_TOKENIZER_DIR", tok_dir)
        .stdin(Stdio::null())
        .output()
        .expect("run myelum inside unshare")
}

#[cfg(target_os = "linux")]
#[test]
fn gemma4_loads_inside_unmapped_root_user_namespace() {
    let Ok(status) = Command::new("unshare")
        .args(["-U", "--map-current-user", "true"])
        .status()
    else {
        return;
    };
    if !status.success() {
        return;
    }

    // 1. Fixture under /tmp (TempDir::new()) has attested `/` + exact sticky `/tmp` -> MUST SUCCEED.
    let dir = TempDir::new().expect("tempdir in /tmp");
    let root = dir.path();
    fs::set_permissions(root, fs::Permissions::from_mode(0o700)).expect("chmod root");
    let tok_dir = root.join("toks");
    fs::create_dir(&tok_dir).expect("mkdir toks");
    fs::set_permissions(&tok_dir, fs::Permissions::from_mode(0o700)).expect("chmod toks");
    fs::write(root.join("msg.txt"), "hi hi").expect("write msg");

    let hf_json = root.join("tokenizer.json");
    write_minimal_hf_tokenizer(&hf_json);
    let mbt_path = tok_dir.join("gemma4.mbt");
    let comp = run_cli(
        root,
        &[],
        &[
            "tokens",
            "--compile-vocab",
            hf_json.to_str().unwrap(),
            "--out",
            mbt_path.to_str().unwrap(),
        ],
    );
    assert!(
        comp.status.success(),
        "compile failed: {}",
        String::from_utf8_lossy(&comp.stderr)
    );

    let out = run_unshare_gemma4(
        root,
        tok_dir.to_str().unwrap(),
        &["tokens", "msg.txt", "--json"],
    );
    assert!(
        out.status.success(),
        "gemma4 failed under /tmp in unmapped-root userns: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&out.stdout).expect("tokens json");
    assert_eq!(parsed["tokenizer"], "gemma4");
    assert_eq!(parsed["tokens"], 2);

    // 2. Direct /tmp/gemma4.mbt (sticky /tmp as immediate parent) MUST FAIL CLOSED.
    let direct_tmp_fail = run_unshare_gemma4(root, "/tmp", &["tokens", "msg.txt"]);
    assert!(
        !direct_tmp_fail.status.success(),
        "direct /tmp immediate parent must fail closed under unmapped-root userns"
    );

    // 3. If workspace target/ sits under an unattested overflowuid ancestor (e.g. /mnt),
    //    unmapped-root userns MUST reject it fail-closed.
    assert_unattested_ancestor_rejected(root, &mbt_path);
}

#[cfg(target_os = "linux")]
fn assert_unattested_ancestor_rejected(root: &Path, mbt_path: &Path) {
    let target_base = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates")
        .parent()
        .expect("workspace")
        .join("target/test-tmp-unattested");
    let under_home = std::env::var_os("HOME")
        .map(std::path::PathBuf::from)
        .is_some_and(|h| target_base.starts_with(&h));
    if under_home || target_base.starts_with("/tmp") {
        return;
    }
    fs::create_dir_all(&target_base).expect("mkdir unattested base");
    let unatt = tempfile::tempdir_in(&target_base).expect("tempdir unattested");
    let u_toks = unatt.path().join("toks");
    fs::create_dir(&u_toks).expect("mkdir u_toks");
    fs::set_permissions(unatt.path(), fs::Permissions::from_mode(0o700)).expect("chmod");
    fs::set_permissions(&u_toks, fs::Permissions::from_mode(0o700)).expect("chmod");
    fs::copy(mbt_path, u_toks.join("gemma4.mbt")).expect("copy mbt");
    fs::set_permissions(u_toks.join("gemma4.mbt"), fs::Permissions::from_mode(0o600))
        .expect("chmod 600");

    let unatt_out = run_unshare_gemma4(root, u_toks.to_str().unwrap(), &["tokens", "msg.txt"]);
    assert!(
        !unatt_out.status.success(),
        "unattested overflowuid ancestor ({}) must fail closed under unmapped-root userns",
        u_toks.display()
    );
}

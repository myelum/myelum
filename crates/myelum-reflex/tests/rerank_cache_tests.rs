#![forbid(unsafe_code)]
//! Integration tests for persistent snapshot-keyed rerank caching, permissions, secret-free storage,
//! exact invalidation, read-only graceful degradation, and bounded eviction.

use std::fs;
use std::path::PathBuf;
use std::process::Command;
#[cfg(unix)]
use {
    engram_reflex::{
        DecisionTransport, ENGRAM_RERANK_OFFLINE_ENV, EgressPermit, MAX_CACHE_ENTRIES,
        OFFLINE_RANKER_MODEL, Provider, SecretString,
    },
    std::sync::Arc,
    std::sync::atomic::{AtomicUsize, Ordering},
    std::time::Duration,
};

use engram_reflex::{
    Client, Config, DECIDE_OFFLINE_ENV, MYELUM_RERANK_NO_CACHE_ENV, RerankResult, WorkflowOptions,
    rerank_engram,
};
use serde_json::{Value, json};
use tempfile::TempDir;

fn sample_packet(snapshot: &str, text_a: &str, heat_b: i64) -> Value {
    json!({
        "v": 1,
        "ok": true,
        "data": {
            "snapshot": snapshot,
            "hot": [
                {
                    "id": "INV-1",
                    "kind": "invariant",
                    "pinned": true,
                    "heat": 1000,
                    "text": "Protected invariant canary-secret-pinned-prose."
                },
                {
                    "id": "DEC-target",
                    "kind": "decision",
                    "heat": 500,
                    "path": "crates/myelum-reflex/src/rerank.rs",
                    "text": text_a
                },
                {
                    "id": "DEC-noise",
                    "kind": "decision",
                    "heat": heat_b,
                    "text": "Unrelated marketing footer prose canary-noise-prose."
                },
                {
                    "id": "DEC-extra",
                    "kind": "finding",
                    "heat": 300,
                    "text": "Another unrelated note canary-extra-prose."
                }
            ]
        },
        "truncated": false
    })
}

#[cfg(unix)]
fn assert_cache_dir_has_private_secret_free_entry(cache_dir: &std::path::Path) -> PathBuf {
    let mut json_files: Vec<PathBuf> = Vec::new();
    for entry in fs::read_dir(cache_dir).expect("read cache dir").flatten() {
        let path = entry.path();
        let name = entry.file_name();
        if name == ".cache.lock" {
            assert_eq!(fs::metadata(&path).expect("lock meta").len(), 0);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                let lock_mode = fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
                assert_eq!(lock_mode, 0o600, "lock file must be 0600");
            }
            continue;
        }
        json_files.push(path);
    }
    assert_eq!(json_files.len(), 1);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let dir_mode = fs::metadata(cache_dir)
            .expect("dir meta")
            .permissions()
            .mode()
            & 0o777;
        let file_mode = fs::metadata(&json_files[0])
            .expect("file meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700, "cache dir must be 0700");
        assert_eq!(file_mode, 0o600, "cache file must be 0600");
    }
    let disk_raw = fs::read_to_string(&json_files[0]).expect("read cache file");
    for forbidden in [
        "sk-secret-task-canary-999",
        "secret-memory-canary-888",
        "canary-secret-pinned-prose",
        "canary-noise-prose",
        "DEC-target",
        "rerank.rs",
    ] {
        assert!(
            !disk_raw.contains(forbidden),
            "cache file must never persist prose/task/ids ({forbidden}): {disk_raw}"
        );
    }
    json_files[0].clone()
}

#[cfg(unix)]
#[test]
fn local_cache_hits_on_repeat_invalidates_exactly_and_stores_zero_prose_or_secrets() {
    let tmp = TempDir::new().expect("tempdir");
    let cache_dir = tmp.path().join("rerank-cache");
    let client = Client::new(Config::default())
        .expect("client")
        .with_offline(true);
    let secret_task = "Audit crates/myelum-reflex/src/rerank.rs sk-secret-task-canary-999";
    let boot = sample_packet(
        "snap-cache-1",
        "Wire rerank_engram cache safely secret-memory-canary-888",
        900,
    );
    let opts = WorkflowOptions {
        local_only: true,
        cache_dir: Some(cache_dir.clone()),
        ..WorkflowOptions::default()
    };

    let RerankResult::Filtered {
        ok,
        packet: cold_pkt,
        stats: cold_stats,
    } = rerank_engram(&client, &boot, secret_task, 1, 1.0, &opts).expect("cold local")
    else {
        panic!("expected filtered");
    };
    assert!(ok && !cold_stats.cache_hit && !cold_stats.fallback_used && cold_stats.offline);
    assert!(cold_stats.error.is_none());
    assert_eq!(cold_stats.model.as_deref(), Some(OFFLINE_RANKER_MODEL));
    assert_eq!(cold_stats.dropped, 2);
    let cache_file = assert_cache_dir_has_private_secret_free_entry(&cache_dir);

    let RerankResult::Filtered {
        packet: warm_pkt,
        stats: warm_stats,
        ..
    } = rerank_engram(&client, &boot, secret_task, 1, 1.0, &opts).expect("warm local")
    else {
        panic!("expected filtered");
    };
    assert!(warm_stats.cache_hit && !warm_stats.fallback_used && warm_stats.error.is_none());
    assert_eq!(warm_pkt, cold_pkt);
    assert_eq!(warm_stats.kept_scores, cold_stats.kept_scores);
    assert_eq!(warm_stats.dropped_scores, cold_stats.dropped_scores);

    for other_min_score in [0.0, 2.5, 3.0] {
        let RerankResult::Filtered {
            packet: min_score_pkt,
            stats: min_score_stats,
            ..
        } = rerank_engram(&client, &boot, secret_task, 1, other_min_score, &opts)
            .expect("local min_score invariant")
        else {
            panic!("expected filtered");
        };
        assert!(
            min_score_stats.cache_hit,
            "local cache must hit regardless of min_score={other_min_score}"
        );
        assert_eq!(min_score_pkt, cold_pkt);
    }

    assert_variants_and_corrupt_recovery(
        &client,
        &boot,
        secret_task,
        &opts,
        &cache_file,
        &cold_pkt,
    );
}

#[cfg(unix)]
fn assert_variants_and_corrupt_recovery(
    client: &Client,
    boot: &Value,
    secret_task: &str,
    opts: &WorkflowOptions,
    cache_file: &std::path::Path,
    cold_pkt: &Value,
) {
    let variants = [
        (
            sample_packet(
                "snap-cache-2",
                "Wire rerank_engram cache safely secret-memory-canary-888",
                900,
            ),
            secret_task,
            1usize,
        ),
        (
            sample_packet("snap-cache-1", "Changed candidate text rerank_engram", 900),
            secret_task,
            1usize,
        ),
        (
            sample_packet(
                "snap-cache-1",
                "Wire rerank_engram cache safely secret-memory-canary-888",
                901,
            ),
            secret_task,
            1usize,
        ),
        (boot.clone(), "Different task completely", 1usize),
        (boot.clone(), secret_task, 2usize),
    ];
    for (v_boot, v_task, v_k) in variants {
        let RerankResult::Filtered { stats, .. } =
            rerank_engram(client, &v_boot, v_task, v_k, 1.0, opts).expect("variant")
        else {
            panic!("expected filtered");
        };
        assert!(!stats.cache_hit, "variant must miss cache");
    }

    let no_cache_opts = WorkflowOptions {
        no_cache: true,
        ..opts.clone()
    };
    let RerankResult::Filtered { stats: nc, .. } =
        rerank_engram(client, boot, secret_task, 1, 1.0, &no_cache_opts).expect("no cache")
    else {
        panic!("expected filtered");
    };
    assert!(!nc.cache_hit);

    fs::write(cache_file, "{corrupted-json").expect("corrupt cache");
    let RerankResult::Filtered {
        packet: repaired,
        stats,
        ..
    } = rerank_engram(client, boot, secret_task, 1, 1.0, opts).expect("corrupt recovery")
    else {
        panic!("expected filtered");
    };
    assert!(!stats.cache_hit);
    assert_eq!(&repaired, cold_pkt);
}

#[test]
fn env_var_myelum_rerank_no_cache_disables_disk_caching() {
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_decide"));
    let tmp = TempDir::new().expect("tempdir");
    let state_dir = tmp.path().join("state");
    let boot_path = tmp.path().join("boot.json");
    let boot = sample_packet("snap-env-1", "Wire rerank_engram in rerank.rs", 800);
    fs::write(&boot_path, boot.to_string()).expect("write boot");
    let empty_cfg = tmp.path().join("cfg.json");
    fs::write(&empty_cfg, "{}").expect("write cfg");

    for _ in 0..2 {
        let out = Command::new(&bin)
            .env(DECIDE_OFFLINE_ENV, "1")
            .env(MYELUM_RERANK_NO_CACHE_ENV, "1")
            .env("XDG_STATE_HOME", &state_dir)
            .current_dir(tmp.path())
            .args([
                "--compact",
                "--config",
                empty_cfg.to_str().expect("utf8"),
                "--offline",
                "rerank-engram",
                "--local",
                "--boot-json",
                boot_path.to_str().expect("utf8"),
                "--task",
                "Fix rerank_engram",
                "--top-k",
                "1",
            ])
            .output()
            .expect("run decide");
        assert!(out.status.success());
        let parsed: Value = serde_json::from_slice(&out.stdout).expect("parse");
        assert!(parsed["stats"].get("cache_hit").is_none());
    }
    assert!(!state_dir.join("myelum/rerank-cache").exists());
}

#[cfg(unix)]
#[test]
fn readonly_cache_dir_degrades_gracefully_without_failing_rerank() {
    use std::os::unix::fs::PermissionsExt as _;

    let tmp = TempDir::new().expect("tempdir");
    let ro_dir = tmp.path().join("ro-cache");
    fs::create_dir_all(&ro_dir).expect("mkdir");
    fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o500)).expect("chmod 500");

    let client = Client::new(Config::default())
        .expect("client")
        .with_offline(true);
    let boot = sample_packet("snap-ro", "Wire rerank_engram safely", 700);
    let opts = WorkflowOptions {
        local_only: true,
        cache_dir: Some(ro_dir.clone()),
        ..WorkflowOptions::default()
    };
    let res = rerank_engram(&client, &boot, "Fix rerank_engram", 1, 1.0, &opts).expect("ro ok");
    let RerankResult::Filtered { ok, stats, .. } = res else {
        panic!("expected filtered");
    };
    assert!(ok);
    assert!(!stats.fallback_used);
    assert!(!stats.cache_hit);

    let _ = fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o700));
}

#[cfg(unix)]
#[test]
fn cache_evicts_oldest_entries_beyond_max_cache_entries() {
    let tmp = TempDir::new().expect("tempdir");
    let cache_dir = tmp.path().join("bounded-cache");
    let client = Client::new(Config::default())
        .expect("client")
        .with_offline(true);
    let opts = WorkflowOptions {
        local_only: true,
        cache_dir: Some(cache_dir.clone()),
        ..WorkflowOptions::default()
    };

    for idx in 0..(MAX_CACHE_ENTRIES + 8) {
        let boot = sample_packet(&format!("snap-bound-{idx}"), "rerank_engram entry", 500);
        let _ = rerank_engram(&client, &boot, "rerank_engram", 1, 1.0, &opts).expect("rerank");
    }
    let count = fs::read_dir(&cache_dir)
        .expect("read_dir")
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().ends_with(".json"))
        .count();
    assert!(
        count <= MAX_CACHE_ENTRIES,
        "cache must stay bounded <= {MAX_CACHE_ENTRIES}, found {count}"
    );
}

#[cfg(unix)]
#[derive(Debug)]
struct CountingScoreTransport {
    calls: Arc<AtomicUsize>,
}

#[cfg(unix)]
impl DecisionTransport for CountingScoreTransport {
    fn post_json(
        &self,
        _url: &str,
        _auth: Option<(&'static str, &str)>,
        _body: &[u8],
        _timeout: Duration,
    ) -> Result<(u16, Vec<u8>), (bool, String)> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let body = json!({
            "model": "perplexity/pplx-decider-v1.3:free",
            "answers": {
                "m_0": { "type": "score", "score": 2.8, "confidence": 0.9 },
                "m_1": { "type": "score", "score": 0.1, "confidence": 0.9 },
                "m_2": { "type": "score", "score": 0.2, "confidence": 0.9 }
            },
            "usage": { "input_tokens": 120, "cost": 0.0 }
        });
        Ok((200, body.to_string().into_bytes()))
    }
}

#[cfg(unix)]
#[test]
fn remote_rerank_cache_hit_avoids_second_transport_call() {
    const CHILD_FLAG: &str = "MYELUM_TEST_REMOTE_CACHE_CHILD";
    if std::env::var_os(CHILD_FLAG).is_none() {
        let exe = std::env::current_exe().expect("current exe");
        let tmp = TempDir::new().expect("tempdir");
        fs::create_dir_all(tmp.path().join(".git")).expect("mkdir .git");
        let out = Command::new(&exe)
            .current_dir(tmp.path())
            .env(CHILD_FLAG, "1")
            .env_remove(DECIDE_OFFLINE_ENV)
            .env_remove(ENGRAM_RERANK_OFFLINE_ENV)
            .env_remove(myelum_core::MYELUM_OFFLINE_ENV)
            .env_remove(MYELUM_RERANK_NO_CACHE_ENV)
            .args([
                "--exact",
                "remote_rerank_cache_hit_avoids_second_transport_call",
                "--nocapture",
            ])
            .output()
            .expect("spawn child");
        assert!(
            out.status.success(),
            "remote cache child failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        return;
    }

    let tmp = TempDir::new().expect("tempdir");
    let cache_dir = tmp.path().join("remote-cache");
    let calls = Arc::new(AtomicUsize::new(0));
    let client = Client::new(Config::default())
        .expect("client")
        .with_egress_permit(EgressPermit::Remote)
        .with_api_key(Provider::OpenRouter, SecretString::new("or-test-key-123"))
        .with_transport(Arc::new(CountingScoreTransport {
            calls: Arc::clone(&calls),
        }));
    let boot = sample_packet("snap-remote-1", "Wire rerank_engram safely", 700);
    let opts = WorkflowOptions {
        cache_dir: Some(cache_dir),
        ..WorkflowOptions::default()
    };

    let RerankResult::Filtered {
        packet: pkt1,
        stats: stats1,
        ..
    } = rerank_engram(&client, &boot, "Fix rerank", 2, 1.0, &opts).expect("cold remote")
    else {
        panic!("expected filtered");
    };
    assert!(!stats1.cache_hit);
    assert_eq!(stats1.dropped, 2);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let RerankResult::Filtered {
        packet: pkt2,
        stats: stats2,
        ..
    } = rerank_engram(&client, &boot, "Fix rerank", 2, 1.0, &opts).expect("warm remote")
    else {
        panic!("expected filtered");
    };
    assert!(stats2.cache_hit);
    assert_eq!(pkt2, pkt1);
    assert_eq!(stats2.cost_usd, Some(0.0));
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "warm remote cache hit must not dial transport a second time"
    );
}

#[cfg(unix)]
#[derive(Debug)]
struct SecretModelAndFineScoreTransport {
    calls: Arc<AtomicUsize>,
}

#[cfg(unix)]
impl DecisionTransport for SecretModelAndFineScoreTransport {
    fn post_json(
        &self,
        _url: &str,
        _auth: Option<(&'static str, &str)>,
        _body: &[u8],
        _timeout: Duration,
    ) -> Result<(u16, Vec<u8>), (bool, String)> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let body = json!({
            "model": "sk-secret-provider-model-canary-777",
            "answers": {
                "m_0": { "type": "score", "score": 1.0002, "confidence": 0.9 },
                "m_1": { "type": "score", "score": 0.0, "confidence": 0.9 },
                "m_2": { "type": "score", "score": 0.0, "confidence": 0.9 }
            },
            "usage": { "input_tokens": 50, "cost": 0.0 }
        });
        Ok((200, body.to_string().into_bytes()))
    }
}

#[cfg(unix)]
#[test]
fn remote_cache_omits_provider_model_and_distinguishes_exact_min_score_and_task_whitespace() {
    const CHILD_FLAG: &str = "MYELUM_TEST_TERRA_P1_1_2_CHILD";
    if std::env::var_os(CHILD_FLAG).is_none() {
        let exe = std::env::current_exe().expect("current exe");
        let tmp = TempDir::new().expect("tempdir");
        fs::create_dir_all(tmp.path().join(".git")).expect("mkdir .git");
        let out = Command::new(&exe)
            .current_dir(tmp.path())
            .env(CHILD_FLAG, "1")
            .env_remove(DECIDE_OFFLINE_ENV)
            .env_remove(ENGRAM_RERANK_OFFLINE_ENV)
            .env_remove(myelum_core::MYELUM_OFFLINE_ENV)
            .env_remove(MYELUM_RERANK_NO_CACHE_ENV)
            .args([
                "--exact",
                "remote_cache_omits_provider_model_and_distinguishes_exact_min_score_and_task_whitespace",
                "--nocapture",
            ])
            .output()
            .expect("spawn child");
        assert!(
            out.status.success(),
            "child failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        return;
    }

    let tmp = TempDir::new().expect("tempdir");
    let cache_dir = tmp.path().join("remote-p1-cache");
    let calls = Arc::new(AtomicUsize::new(0));
    let client = Client::new(Config::default())
        .expect("client")
        .with_egress_permit(EgressPermit::Remote)
        .with_api_key(Provider::OpenRouter, SecretString::new("or-test-key-123"))
        .with_transport(Arc::new(SecretModelAndFineScoreTransport {
            calls: Arc::clone(&calls),
        }));
    let boot = sample_packet("snap-fine-1", "Wire rerank_engram safely", 700);
    let opts = WorkflowOptions {
        cache_dir: Some(cache_dir.clone()),
        ..WorkflowOptions::default()
    };

    // Finding 1 + 2a: score 1.0002 kept at min_score=1.0001, dropped at min_score=1.0004.
    let RerankResult::Filtered { stats: s_keep, .. } =
        rerank_engram(&client, &boot, "a b", 2, 1.0001, &opts).expect("keep")
    else {
        panic!("expected filtered");
    };
    assert_eq!(s_keep.kept_candidates, 1);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    for entry in fs::read_dir(&cache_dir).expect("read_dir").flatten() {
        let raw = fs::read_to_string(entry.path()).expect("read cache");
        assert!(
            !raw.contains("sk-secret-provider-model-canary-777"),
            "untrusted provider response.model leaked to disk: {raw}"
        );
    }
    let RerankResult::Filtered { stats: s_warm, .. } =
        rerank_engram(&client, &boot, "a b", 2, 1.0001, &opts).expect("warm")
    else {
        panic!("expected filtered");
    };
    assert!(s_warm.cache_hit);
    assert_ne!(
        s_warm.model.as_deref(),
        Some("sk-secret-provider-model-canary-777")
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let RerankResult::Filtered { stats: s_drop, .. } =
        rerank_engram(&client, &boot, "a b", 2, 1.0004, &opts).expect("drop")
    else {
        panic!("expected filtered");
    };
    assert!(!s_drop.cache_hit, "1.0004 must NOT hit 1.0001 cache entry");
    assert_eq!(s_drop.kept_candidates, 0);
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    // Finding 2b: internal whitespace differences in remote task must miss cache.
    for task in ["a  b", "a\nb"] {
        let RerankResult::Filtered { stats, .. } =
            rerank_engram(&client, &boot, task, 2, 1.0001, &opts).expect("ws task")
        else {
            panic!("expected filtered");
        };
        assert!(
            !stats.cache_hit,
            "task {task:?} must not collide with 'a b'"
        );
    }
    assert_eq!(calls.load(Ordering::SeqCst), 4);
}

#[cfg(unix)]
#[test]
fn cache_security_refuses_permissive_or_symlink_dir_and_preserves_unrelated_json() {
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    let tmp = TempDir::new().expect("tempdir");
    let client = Client::new(Config::default())
        .expect("client")
        .with_offline(true);
    let boot = sample_packet("snap-sec-1", "Wire rerank_engram security", 700);

    // 1. Permissive 0755 cache dir MUST fail closed (zero files written).
    let perm_dir = tmp.path().join("perm-755-cache");
    fs::create_dir_all(&perm_dir).expect("mkdir");
    fs::set_permissions(&perm_dir, fs::Permissions::from_mode(0o755)).expect("chmod 755");
    let opts_perm = WorkflowOptions {
        local_only: true,
        cache_dir: Some(perm_dir.clone()),
        ..WorkflowOptions::default()
    };
    let _ = rerank_engram(&client, &boot, "Fix rerank", 1, 1.0, &opts_perm).expect("rerank");
    let perm_count = fs::read_dir(&perm_dir).expect("read_dir").count();
    assert_eq!(
        perm_count, 0,
        "0755 cache dir must fail closed with 0 writes"
    );

    // 2. Symlinked cache dir MUST fail closed (zero files written to target).
    let real_target = tmp.path().join("real-target");
    fs::create_dir_all(&real_target).expect("mkdir");
    fs::set_permissions(&real_target, fs::Permissions::from_mode(0o700)).expect("chmod 700");
    let link_dir = tmp.path().join("link-cache");
    symlink(&real_target, &link_dir).expect("symlink dir");
    let opts_link = WorkflowOptions {
        local_only: true,
        cache_dir: Some(link_dir),
        ..WorkflowOptions::default()
    };
    let _ = rerank_engram(&client, &boot, "Fix rerank", 1, 1.0, &opts_link).expect("rerank");
    assert_eq!(
        fs::read_dir(&real_target).expect("read_dir").count(),
        0,
        "symlinked cache dir must fail closed with 0 writes"
    );

    // 3. Unrelated `other.json` MUST never be deleted during bounded eviction.
    let evict_dir = tmp.path().join("evict-cache");
    fs::create_dir_all(&evict_dir).expect("mkdir");
    fs::set_permissions(&evict_dir, fs::Permissions::from_mode(0o700)).expect("chmod 700");
    let unrelated = evict_dir.join("other.json");
    fs::write(&unrelated, "{\"keep\":true}").expect("write unrelated");
    let opts_evict = WorkflowOptions {
        local_only: true,
        cache_dir: Some(evict_dir.clone()),
        ..WorkflowOptions::default()
    };
    for i in 0..(MAX_CACHE_ENTRIES + 4) {
        let pkt = sample_packet(&format!("snap-ev-{i}"), "rerank_engram", 500);
        let _ = rerank_engram(&client, &pkt, "rerank_engram", 1, 1.0, &opts_evict).expect("ok");
    }
    assert!(
        unrelated.is_file(),
        "unrelated other.json must NEVER be deleted by cache eviction"
    );

    // 4. Symlinked `<64-hex>.json` entry MUST fail closed on read AND write.
    let sym_dir = tmp.path().join("sym-entry-cache");
    let opts_sym = WorkflowOptions {
        local_only: true,
        cache_dir: Some(sym_dir.clone()),
        ..WorkflowOptions::default()
    };
    let _ = rerank_engram(&client, &boot, "Fix sym", 1, 1.0, &opts_sym).expect("seed");
    let entry_path = fs::read_dir(&sym_dir)
        .expect("read_dir")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
        .expect("entry file");
    let decoy = tmp.path().join("decoy.json");
    fs::write(&decoy, fs::read(&entry_path).expect("copy")).expect("write decoy");
    fs::remove_file(&entry_path).expect("remove real entry");
    symlink(&decoy, &entry_path).expect("symlink entry");
    let RerankResult::Filtered { stats, .. } =
        rerank_engram(&client, &boot, "Fix sym", 1, 1.0, &opts_sym).expect("symlink entry")
    else {
        panic!("expected filtered");
    };
    assert!(!stats.cache_hit, "symlinked entry must fail closed on read");
    assert!(
        fs::symlink_metadata(&entry_path)
            .expect("meta")
            .file_type()
            .is_symlink(),
        "symlinked entry must fail closed on write without replacing symlink"
    );
}

#[cfg(unix)]
#[test]
fn symlinked_ancestor_dir_fails_closed_on_read_and_write() {
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    let tmp = TempDir::new().expect("tempdir");
    let real_parent = tmp.path().join("real-parent");
    fs::create_dir_all(&real_parent).expect("mkdir real-parent");
    fs::set_permissions(&real_parent, fs::Permissions::from_mode(0o700)).expect("chmod 700");

    let link_parent = tmp.path().join("link-parent");
    symlink(&real_parent, &link_parent).expect("symlink parent");
    let link_cache = link_parent.join("rerank-cache");

    let client = Client::new(Config::default())
        .expect("client")
        .with_offline(true);
    let boot = sample_packet("snap-anc-1", "Wire rerank_engram ancestor guard", 700);

    // 1. Write via symlinked ancestor must fail closed with zero writes to real target.
    let opts_link = WorkflowOptions {
        local_only: true,
        cache_dir: Some(link_cache.clone()),
        ..WorkflowOptions::default()
    };
    let RerankResult::Filtered { ok, stats, .. } =
        rerank_engram(&client, &boot, "Fix ancestor", 1, 1.0, &opts_link).expect("write via link")
    else {
        panic!("expected filtered");
    };
    assert!(ok && !stats.cache_hit);
    assert_eq!(
        fs::read_dir(&real_parent).expect("read_dir").count(),
        0,
        "symlinked ancestor dir must fail closed on write with 0 writes to target"
    );

    // 2. Seed valid private cache directly in real_parent/rerank-cache, then verify
    //    both read and write through link_parent/rerank-cache fail closed.
    let real_cache = real_parent.join("rerank-cache");
    let opts_real = WorkflowOptions {
        local_only: true,
        cache_dir: Some(real_cache.clone()),
        ..WorkflowOptions::default()
    };
    let _ = rerank_engram(&client, &boot, "Fix ancestor", 1, 1.0, &opts_real).expect("seed real");
    let RerankResult::Filtered {
        stats: real_warm, ..
    } = rerank_engram(&client, &boot, "Fix ancestor", 1, 1.0, &opts_real).expect("warm real")
    else {
        panic!("expected filtered");
    };
    assert!(real_warm.cache_hit, "direct real path must hit cache");

    let RerankResult::Filtered {
        stats: link_read, ..
    } = rerank_engram(&client, &boot, "Fix ancestor", 1, 1.0, &opts_link).expect("read via link")
    else {
        panic!("expected filtered");
    };
    assert!(
        !link_read.cache_hit,
        "symlinked ancestor dir must fail closed on read"
    );

    let boot2 = sample_packet("snap-anc-2", "Second ancestor guard packet", 700);
    let _ = rerank_engram(&client, &boot2, "Fix ancestor", 1, 1.0, &opts_link)
        .expect("second write via link");
    let json_count = fs::read_dir(&real_cache)
        .expect("read_dir")
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().ends_with(".json"))
        .count();
    assert_eq!(
        json_count, 1,
        "symlinked ancestor dir must not write new entries into real target"
    );

    // 3. Parent traversal (`..`) in cache_dir path must also fail closed on read and write.
    let traversal_cache = real_parent
        .join("..")
        .join("real-parent")
        .join("rerank-cache");
    let opts_trav = WorkflowOptions {
        local_only: true,
        cache_dir: Some(traversal_cache),
        ..WorkflowOptions::default()
    };
    let RerankResult::Filtered {
        stats: trav_read, ..
    } = rerank_engram(&client, &boot, "Fix ancestor", 1, 1.0, &opts_trav).expect("read traversal")
    else {
        panic!("expected filtered");
    };
    assert!(
        !trav_read.cache_hit,
        "parent-dir traversal must fail closed on read"
    );
    let _ = rerank_engram(&client, &boot2, "Fix ancestor", 1, 1.0, &opts_trav)
        .expect("write traversal");
    let json_count_after = fs::read_dir(&real_cache)
        .expect("read_dir")
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().ends_with(".json"))
        .count();
    assert_eq!(
        json_count_after, 1,
        "parent-dir traversal must not write new entries"
    );
}

#[cfg(unix)]
#[test]
fn concurrent_writers_respect_cap_and_leak_zero_temp_files() {
    let tmp = TempDir::new().expect("tempdir");
    let cache_dir = tmp.path().join("concurrent-cache");
    let client = Arc::new(
        Client::new(Config::default())
            .expect("client")
            .with_offline(true),
    );
    let threads = 8usize;
    let per_thread = (MAX_CACHE_ENTRIES / threads) + 8;

    let mut handles = Vec::with_capacity(threads);
    for tid in 0..threads {
        let client = Arc::clone(&client);
        let dir = cache_dir.clone();
        handles.push(std::thread::spawn(move || {
            let opts = WorkflowOptions {
                local_only: true,
                cache_dir: Some(dir),
                ..WorkflowOptions::default()
            };
            for seq in 0..per_thread {
                let boot = sample_packet(
                    &format!("snap-conc-{tid}-{seq}"),
                    "Wire concurrent rerank_engram safely",
                    500,
                );
                let RerankResult::Filtered { ok, .. } =
                    rerank_engram(&client, &boot, "Fix concurrent rerank", 1, 1.0, &opts)
                        .expect("concurrent rerank")
                else {
                    panic!("expected filtered");
                };
                assert!(ok);
            }
        }));
    }
    for h in handles {
        h.join().expect("thread join");
    }

    let mut valid_json = 0usize;
    let mut temp_files = 0usize;
    for entry in fs::read_dir(&cache_dir).expect("read_dir").flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with(".tmp.") {
            temp_files += 1;
        } else if name.ends_with(".json") {
            valid_json += 1;
        }
    }
    assert!(valid_json > 0, "concurrent writers must persist entries");
    assert!(
        valid_json <= MAX_CACHE_ENTRIES,
        "concurrent writers must never exceed cap {MAX_CACHE_ENTRIES}, found {valid_json}"
    );
    assert_eq!(
        temp_files, 0,
        "concurrent writers must leak zero .tmp.* files"
    );
}

#[cfg(not(unix))]
#[test]
fn non_unix_rerank_fails_closed_without_creating_disk_cache() {
    let tmp = TempDir::new().expect("tempdir");
    let cache_dir = tmp.path().join("unsupported-rerank-cache");
    let client = Client::new(Config::default())
        .expect("client")
        .with_offline(true);
    let boot = sample_packet("snap-non-unix", "Wire rerank_engram safely", 700);
    let opts = WorkflowOptions {
        local_only: true,
        cache_dir: Some(cache_dir.clone()),
        ..WorkflowOptions::default()
    };

    for _ in 0..2 {
        let RerankResult::Filtered { ok, stats, .. } =
            rerank_engram(&client, &boot, "Fix rerank_engram", 1, 1.0, &opts).expect("ok")
        else {
            panic!("expected filtered");
        };
        assert!(ok && !stats.cache_hit && !stats.fallback_used);
    }
    assert!(!cache_dir.exists());
}

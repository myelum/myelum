#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]
//! Property tests and counterexample regression proofs for `myelum-core`.

use std::ffi::OsString;
use std::fs;

use myelum_core::{
    MyelumConfig, SecretMatch, SentinelCheck, check_no_egress_sentinel, detect_secret,
    pin_trusted_config, revoke_trusted_config, sanitize_url_for_display, sanitize_urls_in_text,
    scrub_home_paths_with_env, sha256_hex, validate_api_key_env_name, validate_reflex_base_url,
};
use proptest::prelude::*;
use tempfile::TempDir;

#[cfg(unix)]
#[test]
fn inv_core_1_symlinked_dot_git_dir_inherits_target_repo_no_egress() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().expect("tempdir");
    let protected = tmp.path().join("protected");
    let work = tmp.path().join("work");
    fs::create_dir_all(protected.join(".git")).expect("protected .git");
    fs::create_dir_all(protected.join(".engram")).expect("protected .engram");
    fs::write(protected.join(".engram/no-egress"), "").expect("sentinel");
    fs::create_dir_all(&work).expect("work");
    symlink(protected.join(".git"), work.join(".git")).expect("symlink .git");

    let check = check_no_egress_sentinel(&work);
    assert!(
        matches!(check, SentinelCheck::Found(ref p) if p.ends_with(".engram/no-egress")),
        "INV-CORE-1: symlinked .git dir must enforce target repo no-egress, got: {check:?}"
    );

    // Non-`.git` target directory name (e.g., bare repo `/protected/repo.git`) must also inherit.
    let protected_bare = tmp.path().join("protected_bare");
    let work_bare = tmp.path().join("work_bare");
    fs::create_dir_all(protected_bare.join("repo.git")).expect("protected repo.git");
    fs::create_dir_all(protected_bare.join(".engram")).expect("protected_bare .engram");
    fs::write(protected_bare.join(".engram/no-egress"), "").expect("bare sentinel");
    fs::create_dir_all(&work_bare).expect("work_bare");
    symlink(protected_bare.join("repo.git"), work_bare.join(".git")).expect("symlink bare .git");

    let bare_check = check_no_egress_sentinel(&work_bare);
    assert!(
        matches!(bare_check, SentinelCheck::Found(ref p) if p.ends_with(".engram/no-egress")),
        "INV-CORE-1: symlinked .git -> non-.git dir must enforce parent no-egress, got: {bare_check:?}"
    );

    // Exploit A: symlinked .git -> non-.git dir with self-referencing commondir (`.`) must NOT
    // spoof main root via work/.git and return Clear.
    let exp_a_prot = tmp.path().join("exp_a_protected");
    let exp_a_work = tmp.path().join("exp_a_work");
    fs::create_dir_all(exp_a_prot.join("repo.git")).expect("exp_a repo.git");
    fs::write(exp_a_prot.join("repo.git/commondir"), ".\n").expect("exp_a commondir");
    fs::create_dir_all(exp_a_prot.join(".engram")).expect("exp_a .engram");
    fs::write(exp_a_prot.join(".engram/no-egress"), "").expect("exp_a sentinel");
    fs::create_dir_all(&exp_a_work).expect("exp_a work");
    symlink(exp_a_prot.join("repo.git"), exp_a_work.join(".git")).expect("exp_a symlink");
    let exp_a_check = check_no_egress_sentinel(&exp_a_work);
    assert!(
        exp_a_check.is_blocked(),
        "INV-CORE-1 Exploit A: symlinked .git -> repo.git with commondir='.' must fail closed, got: {exp_a_check:?}"
    );

    // Exploit B: symlinked .git -> bare.git/worktrees/w1 with commondir=../.. and
    // core.worktree pointing back to work_dir (or work_dir/sub) must NOT return Clear.
    let exp_b_prot = tmp.path().join("exp_b_protected");
    let exp_b_wt_git = exp_b_prot.join("bare.git/worktrees/w1");
    let exp_b_work = tmp.path().join("exp_b_work");
    let exp_b_sub = exp_b_work.join("sub");
    fs::create_dir_all(&exp_b_wt_git).expect("exp_b wt git");
    fs::write(exp_b_wt_git.join("commondir"), "../..\n").expect("exp_b commondir");
    fs::create_dir_all(exp_b_prot.join(".engram")).expect("exp_b .engram");
    fs::write(exp_b_prot.join(".engram/no-egress"), "").expect("exp_b sentinel");
    fs::create_dir_all(&exp_b_sub).expect("exp_b sub");
    fs::write(
        exp_b_prot.join("bare.git/config"),
        format!("[core]\n\tworktree = {}\n", exp_b_work.display()),
    )
    .expect("exp_b config work");
    symlink(&exp_b_wt_git, exp_b_work.join(".git")).expect("exp_b symlink");
    let exp_b_check = check_no_egress_sentinel(&exp_b_work);
    assert!(
        exp_b_check.is_blocked(),
        "INV-CORE-1 Exploit B: symlinked .git -> bare worktree with core.worktree=work must block, got: {exp_b_check:?}"
    );

    fs::write(
        exp_b_prot.join("bare.git/config"),
        format!("[core]\n\tworktree = {}\n", exp_b_sub.display()),
    )
    .expect("exp_b config sub");
    let exp_b_sub_check = check_no_egress_sentinel(&exp_b_work);
    assert!(
        exp_b_sub_check.is_blocked(),
        "INV-CORE-1 Exploit B (subdir): core.worktree=work/sub must still enforce bare repo sentinel, got: {exp_b_sub_check:?}"
    );
}

#[test]
fn review_regression_short_empty_user_uri_and_plus_port() {
    assert_eq!(
        detect_secret("http://:123456@a"),
        Some(SecretMatch::CredentialUri),
        "16-byte empty-user credential URI must not be dropped by length guard"
    );
    assert_eq!(
        detect_secret("amqp://:s3cr3t@x"),
        Some(SecretMatch::CredentialUri),
        "16-byte amqp empty-user credential URI must not be dropped"
    );
    assert!(
        validate_reflex_base_url("http://127.0.0.1:+80").is_err(),
        "leading '+' in port must be rejected"
    );
}

#[test]
fn inv_core_3_malformed_or_oversized_ancestor_config_fails_closed() {
    let tmp = TempDir::new().expect("tempdir");
    let repo = tmp.path().join("repo");
    let nested = repo.join("crates/sub");
    fs::create_dir_all(repo.join(".git")).expect(".git");
    fs::create_dir_all(&nested).expect("nested");

    // Malformed ancestor config must NOT be silently skipped in favor of nested offline = false.
    fs::write(repo.join("myelum.toml"), "offline = true\n[[[broken\n").expect("bad root toml");
    fs::write(nested.join("myelum.toml"), "offline = false\n").expect("sub toml");
    let err = MyelumConfig::load_with_env(None, &nested, |_| None)
        .expect_err("INV-CORE-3: malformed ancestor config must fail closed");
    assert!(err.contains("myelum.toml"), "got: {err}");

    // Oversized ancestor config (>256 KiB) must also fail closed.
    let huge = format!("offline = true\n# {}\n", "a".repeat(260 * 1024));
    fs::write(repo.join("myelum.toml"), huge).expect("huge root toml");
    let err2 = MyelumConfig::load_with_env(None, &nested, |_| None)
        .expect_err("INV-CORE-3: oversized ancestor config must fail closed");
    assert!(err2.contains("exceeds max size"), "got: {err2}");
}

#[test]
fn inv_core_4_validate_api_key_env_name_blocks_all_known_secret_prefixes() {
    for secret in [
        "ASIAIOSFODNN7EXAMPLE",
        "rk_live_0123456789abcdef",
        "pk_live_0123456789abcdef",
        "EAACEdEose0cBA0123456789",
    ] {
        assert!(
            validate_api_key_env_name(secret).is_err(),
            "INV-CORE-4: {secret:?} must be rejected as a raw secret prefix"
        );
    }
}

#[test]
fn inv_core_5_ipv6_url_validation_uses_real_ipv6_parsing() {
    for bad in [
        "https://[:::::]/v1",
        "https://[::1::2]/v1",
        "https://[gggg::1]/v1",
        "https://[1:2:3:4:5:6:7:8:9]/v1",
    ] {
        assert!(
            validate_reflex_base_url(bad).is_err(),
            "INV-CORE-5: malformed IPv6 URL {bad:?} must be rejected"
        );
    }
    assert!(
        validate_reflex_base_url("https://[::ffff:127.0.0.1]/v1").is_ok(),
        "INV-CORE-5: valid IPv4-mapped IPv6 HTTPS URL must be accepted"
    );
}

#[cfg(unix)]
#[test]
fn inv_core_6_revoke_deleted_config_through_symlinked_dir_removes_canonical_entry() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().expect("tempdir");
    let real_dir = tmp.path().join("real");
    let link_dir = tmp.path().join("link");
    let store = tmp.path().join("trusted-configs.json");
    fs::create_dir_all(&real_dir).expect("real_dir");
    symlink(&real_dir, &link_dir).expect("symlink dir");

    let link_cfg = link_dir.join("myelum.toml");
    let real_cfg = real_dir.join("myelum.toml");
    fs::write(&real_cfg, "[reflex]\nprovider = \"gemini\"\n").expect("write cfg");
    pin_trusted_config(&link_cfg, &store).expect("pin via symlink");
    fs::remove_file(&real_cfg).expect("delete cfg before revoke");

    let (_path, existed) = revoke_trusted_config(&link_cfg, &store).expect("revoke");
    assert!(
        existed,
        "INV-CORE-6: revoking deleted config via symlink dir must remove canonical entry"
    );
}

#[test]
fn inv_core_8_9_10_secret_detection_catches_prefixed_env_uris_and_bearer_variants() {
    // INV-CORE-8: prefixed env vars, unclosed quotes, quoted $-starting passwords.
    for sample in [
        "OPENAI_API_KEY=\"myLiveSecretValue99\"",
        "POSTGRES_PASSWORD=\"mySuperSecretDbPass\"",
        "STRIPE_WEBHOOK_SECRET=\"whsec_1234567890abcdef\"",
        "OPENAI_API_KEY=\"unclosedSecretValue9999",
        "password = \"$ecretPass2026!\"",
    ] {
        assert_eq!(
            detect_secret(sample),
            Some(SecretMatch::CredentialAssignment),
            "INV-CORE-8: must detect credential assignment in {sample:?}"
        );
    }

    // INV-CORE-9: empty-user URI & '@' inside password.
    for uri in [
        "redis://:superSecretRedisPass99@10.0.0.5:6379/0",
        "postgres://admin:p@ssword123456@db:5432/app",
    ] {
        assert_eq!(
            detect_secret(uri),
            Some(SecretMatch::CredentialUri),
            "INV-CORE-9: must detect credential URI in {uri:?}"
        );
    }

    // INV-CORE-10: mixed-case Bearer and tab separator.
    for bearer in [
        "BEarer 0123456789abcdefghij",
        "Authorization: Bearer\t0123456789abcdefghij",
    ] {
        assert_eq!(
            detect_secret(bearer),
            Some(SecretMatch::CredentialAssignment),
            "INV-CORE-10: must detect bearer token in {bearer:?}"
        );
    }
}

#[test]
fn inv_core_11_12_home_scrub_and_url_redaction_boundaries() {
    let env = |name: &str| (name == "HOME").then(|| "/home/alice".to_owned());

    // INV-CORE-11: trailing punctuation/delimiters scrubbed, mid-path never corrupted.
    assert_eq!(scrub_home_paths_with_env("in /home/alice.", env), "in ~.");
    assert_eq!(scrub_home_paths_with_env("`/home/alice`", env), "`~`");
    assert_eq!(
        scrub_home_paths_with_env("<url=/home/alice>", env),
        "<url=~>"
    );
    assert_eq!(
        scrub_home_paths_with_env("/tmp/home/alice/data", env),
        "/tmp/home/alice/data"
    );

    // INV-CORE-12: apostrophe in userinfo + non-HTTP credential URIs redacted.
    let single_q = sanitize_urls_in_text("url https://user:sec'ret@gw.example/v1 done");
    assert_eq!(single_q, "url https://gw.example/v1 done");
    assert!(!single_q.contains("sec") && !single_q.contains("ret@"));

    let pg = sanitize_urls_in_text("dsn postgres://admin:superSecret99@db.internal:5432/app ok");
    assert_eq!(pg, "dsn <redacted-url> ok");
    assert!(!pg.contains("superSecret99"));

    let redis = sanitize_urls_in_text("cache redis://:superSecret99@10.0.0.5:6379/0 ok");
    assert_eq!(redis, "cache <redacted-url> ok");
    assert!(!redis.contains("superSecret99"));
}

proptest! {
    #[test]
    fn prop_sha256_streaming_matches_oneshot(
        data in proptest::collection::vec(any::<u8>(), 0..512),
        split in 0usize..512,
    ) {
        let idx = split.min(data.len());
        let mut h = myelum_core::Sha256::new();
        h.update(&data[..idx]);
        h.update(&data[idx..]);
        prop_assert_eq!(h.finish_hex(), sha256_hex(&data));
    }

    #[test]
    fn prop_prefixed_credential_env_always_detected(
        prefix in "[A-Z]{2,8}_",
        key in prop_oneof![
            Just("API_KEY"),
            Just("PASSWORD"),
            Just("SECRET_KEY"),
            Just("WEBHOOK_SECRET"),
            Just("ACCESS_TOKEN"),
        ],
        secret in "[A-Za-z0-9!#$%^&*]{8,24}",
    ) {
        let lower = secret.to_ascii_lowercase();
        prop_assume!(!lower.starts_with("your_") && !lower.starts_with("env."));
        prop_assume!(![
            "changeme", "example", "placeholder", "redacted", "dummy", "test", "fake", "none", "null"
        ].contains(&lower.as_str()));
        prop_assume!(!secret.starts_with('$') || !secret[1..].chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_'));
        let line = format!("{prefix}{key}=\"{secret}\"");
        prop_assert!(
            detect_secret(&line).is_some(),
            "failed to detect secret in {line:?}"
        );
    }

    #[test]
    fn prop_credential_uri_with_at_or_empty_user_always_detected(
        scheme in prop_oneof![
            Just("postgres://"),
            Just("redis://"),
            Just("https://"),
            Just("mysql://"),
            Just("amqp://"),
        ],
        user in "[a-z0-9]{0,8}",
        pass_a in "[A-Za-z0-9]{3,8}",
        pass_b in "[A-Za-z0-9]{4,8}",
        with_at in any::<bool>(),
    ) {
        let pass = if with_at {
            format!("{pass_a}@{pass_b}")
        } else {
            format!("{pass_a}{pass_b}")
        };
        let uri = format!("{scheme}{user}:{pass}@db.internal:5432/app");
        prop_assert_eq!(detect_secret(&uri), Some(SecretMatch::CredentialUri));
    }

    #[test]
    fn prop_sanitize_urls_idempotent_and_strips_userinfo_secret(
        scheme in prop_oneof![Just("https://"), Just("http://"), Just("postgres://"), Just("redis://")],
        secret in "[a-zA-Z0-9';_]{8,16}",
        host in "[a-z]{3,8}\\.example",
    ) {
        let text = format!("connect {scheme}usr:{secret}@{host}/v1?token={secret} done");
        let once = sanitize_urls_in_text(&text);
        let twice = sanitize_urls_in_text(&once);
        prop_assert_eq!(&once, &twice, "sanitize_urls_in_text must be idempotent");
        prop_assert!(!once.contains(&secret), "secret leaked in {once:?}");
        let direct = sanitize_url_for_display(&format!("{scheme}usr:{secret}@{host}/v1?token={secret}"));
        prop_assert!(!direct.contains(&secret), "direct sanitize leaked secret: {direct:?}");
    }

    #[test]
    fn prop_scrub_home_paths_idempotent_and_never_corrupts_mid_path(
        user in "[a-z]{4,10}",
        mid in "[a-z]{3,8}",
        delim in prop_oneof![Just("."), Just("`"), Just(">"), Just(" "), Just("/sub")],
    ) {
        let home = format!("/home/{user}");
        let env = |name: &str| (name == "HOME").then(|| home.clone());
        let nested = format!("/{mid}{home}/file.rs");
        prop_assert_eq!(scrub_home_paths_with_env(&nested, env), nested);

        let wrapped = format!("path={home}{delim}");
        let once = scrub_home_paths_with_env(&wrapped, env);
        let twice = scrub_home_paths_with_env(&once, env);
        prop_assert_eq!(&once, &twice);
        prop_assert!(!once.contains(&home), "home leaked in {once:?}");
    }

    #[test]
    fn prop_offline_env_always_forces_offline_config(
        var in prop_oneof![Just("MYELUM_OFFLINE"), Just("DECIDE_OFFLINE"), Just("ENGRAM_RERANK_OFFLINE")],
        val in prop_oneof![Just("1"), Just("true"), Just("TRUE"), Just("yes"), Just("on")],
    ) {
        let tmp = TempDir::new().expect("tempdir");
        fs::create_dir_all(tmp.path().join(".git")).expect(".git");
        fs::write(tmp.path().join("myelum.toml"), "offline = false\n").expect("toml");
        let loaded = MyelumConfig::load_with_env(None, tmp.path(), |name| {
            (name == var).then(|| OsString::from(val))
        }).expect("load");
        prop_assert!(loaded.config.offline);
    }
}

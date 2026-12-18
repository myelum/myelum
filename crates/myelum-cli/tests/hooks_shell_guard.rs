#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::too_many_lines,
    reason = "Integration tests for native shell guard, git commit lexer, and ambiguity rules"
)]

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::{Value, json};
use tempfile::TempDir;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_myelum")
}

fn non_temp_dir() -> TempDir {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates")
        .parent()
        .expect("workspace root")
        .join("target/test-tmp-hooks");
    fs::create_dir_all(&dir).expect("create test-tmp-hooks");
    tempfile::tempdir_in(&dir).expect("tempdir")
}

fn run_hook(
    home: &Path,
    cwd: &Path,
    args: &[&str],
    payload: &Value,
    extra_env: &[(&str, &str)],
) -> Output {
    let mut cmd = Command::new(bin());
    cmd.current_dir(cwd)
        .env("HOME", home)
        .env("ENGRAM_DATA_DIR", home.join("engram-data"))
        .env("XDG_STATE_HOME", home.join("state"))
        .env("XDG_CACHE_HOME", home.join("cache"))
        .env("ENGRAM_PLUGIN_DATA", home.join("plugin-data"))
        .env("DECIDE_OFFLINE", "1")
        .env_remove("MYELUM_GUARD")
        .env_remove("ENGRAM_GUARD")
        .env_remove("MYELUM_GUARD_MODE")
        .env_remove("MYELUM_GUARD_ON_ERROR")
        .env_remove("BASH_ENV")
        .env_remove("ENV")
        .arg("--offline")
        .arg("hook")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().expect("spawn hook");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(payload.to_string().as_bytes())
        .expect("write payload");
    child.wait_with_output().expect("wait hook")
}

fn ag_cmd_payload(cwd: &Path, cmdline: &str) -> Value {
    json!({
        "conversationId": "conv-shell-1",
        "workspacePaths": [cwd.to_str().unwrap()],
        "toolCall": {
            "id": "call-1",
            "name": "run_command",
            "args": { "CommandLine": cmdline }
        }
    })
}

fn codex_cmd_payload(cwd: &Path, cmdline: &str) -> Value {
    json!({
        "session_id": "sess-shell-1",
        "cwd": cwd.to_str().unwrap(),
        "tool_name": "Bash",
        "tool_use_id": "tu-1",
        "tool_input": { "command": cmdline }
    })
}

fn ag_decision(out: &Output) -> Option<(String, String)> {
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    let val: Value = serde_json::from_str(trimmed).expect("valid JSON");
    Some((
        val["decision"].as_str().unwrap_or("").to_owned(),
        val["reason"].as_str().unwrap_or("").to_owned(),
    ))
}

fn codex_deny_reason(out: &Output) -> Option<String> {
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    let val: Value = serde_json::from_str(trimmed).expect("valid JSON");
    assert_eq!(val["hookSpecificOutput"]["hookEventName"], "PreToolUse");
    assert_eq!(val["hookSpecificOutput"]["permissionDecision"], "deny");
    Some(
        val["hookSpecificOutput"]["permissionDecisionReason"]
            .as_str()
            .unwrap_or("")
            .to_owned(),
    )
}

fn init_git_with_staged_secret(repo: &Path) {
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(repo)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .args(args)
            .output()
            .expect("git");
        assert!(out.status.success(), "git {:?} failed", args);
    };
    git(&["init", "-q"]);
    git(&["config", "user.name", "Test"]);
    git(&["config", "user.email", "test@example.invalid"]);
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(repo.join("src/app.py"), "x = 1\n").unwrap();
    git(&["add", "src/app.py"]);
    git(&["commit", "-q", "-m", "init"]);

    // Stage an antibody hit (high-entropy synthetic GitHub PAT)
    let key = concat!("ghp_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8");
    fs::write(repo.join("src/app.py"), format!("KEY = \"{key}\"\n")).unwrap();
    git(&["add", "src/app.py"]);
}

#[test]
fn worker_policy_fast_search_and_secret_read_guards_dual_harness() {
    let td = non_temp_dir();
    let home = td.path().join("home");
    let ws = td.path().join("ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&ws).unwrap();

    // 1. Worker guard (blocks non-deployer subagent; allows deployer & main)
    for forbidden in [
        "git push origin main",
        "git -C repo merge feat",
        "gh release create v1.0",
        "gh pr merge 42",
        "./scripts/deploy.sh",
        "bash deploy.sh",
    ] {
        let ag_p = json!({
            "agentId": "worker-1",
            "agentType": "junior",
            "toolCall": { "name": "run_command", "args": { "CommandLine": forbidden } }
        });
        let (dec, reason) = ag_decision(&run_hook(
            &home,
            &ws,
            &["antigravity", "pre-tool-use"],
            &ag_p,
            &[],
        ))
        .expect("worker must deny in AG");
        assert_eq!(dec, "deny");
        assert!(reason.contains("worker-guard"), "cmd={forbidden}");

        let cx_p = json!({
            "agent_id": "worker-1",
            "agent_type": "junior",
            "tool_name": "Bash",
            "tool_input": { "command": forbidden }
        });
        let cx_reason = codex_deny_reason(&run_hook(
            &home,
            &ws,
            &["codex", "pre-tool-use"],
            &cx_p,
            &[],
        ))
        .expect("worker must deny in Codex");
        assert!(cx_reason.contains("worker-guard"), "cmd={forbidden}");

        // Deployer is allowed
        let deployer_p = json!({
            "agentId": "worker-1",
            "agentType": "deployer",
            "toolCall": { "name": "run_command", "args": { "CommandLine": forbidden } }
        });
        assert!(
            ag_decision(&run_hook(
                &home,
                &ws,
                &["antigravity", "pre-tool-use"],
                &deployer_p,
                &[],
            ))
            .is_none(),
            "deployer should be allowed for {forbidden}"
        );
    }

    // 2. Policy guard violations
    for bad in [
        "echo ok; git commit -m x",
        "echo ok; git push origin main",
        "echo ok; rm -rf build",
        "git add -A",
        "git add --all",
        "git add .",
        "git add ./",
        "git worktree add -B main ../wt",
        "git push -f origin main",
        "git push --force origin main",
        "git push --force-with-lease origin main",
        "git push origin +main",
        "agyw --agent=foo",
        "antigravity --agent bar",
        "cat .env",
        "cat /app/.env.production",
        "rg token auth.json",
        "python3 -c 'print(open(\".env\").read())'",
        "node -e 'require(\"fs\").readFileSync(\"auth.json\")'",
    ] {
        let (dec, _) = ag_decision(&run_hook(
            &home,
            &ws,
            &["antigravity", "pre-tool-use"],
            &ag_cmd_payload(&ws, bad),
            &[],
        ))
        .unwrap_or_else(|| panic!("AG must deny policy cmd: {bad}"));
        assert_eq!(dec, "deny");
        assert!(
            codex_deny_reason(&run_hook(
                &home,
                &ws,
                &["codex", "pre-tool-use"],
                &codex_cmd_payload(&ws, bad),
                &[],
            ))
            .is_some(),
            "Codex must deny policy cmd: {bad}"
        );
    }

    // Allowed equivalents
    for ok in [
        "echo ok && rm -rf build",
        "git add src/main.rs",
        "git worktree add -b feat ../wt",
        "cat .env.example",
        "cat .env.sample",
        "cat .env.template",
        "python3 -c 'print(open(\".env.example\").read())'",
    ] {
        assert!(
            ag_decision(&run_hook(
                &home,
                &ws,
                &["antigravity", "pre-tool-use"],
                &ag_cmd_payload(&ws, ok),
                &[],
            ))
            .is_none(),
            "should allow: {ok}"
        );
    }

    // 3. Fast-search guard
    for slow in [
        "grep -rn foo src/",
        "egrep --recursive bar .",
        "fgrep -R baz .",
        "find . -name '*.rs'",
    ] {
        let (dec, reason) = ag_decision(&run_hook(
            &home,
            &ws,
            &["antigravity", "pre-tool-use"],
            &ag_cmd_payload(&ws, slow),
            &[],
        ))
        .unwrap_or_else(|| panic!("must block slow search: {slow}"));
        assert_eq!(dec, "deny");
        assert!(reason.contains("Fast-search guard"));
    }
    for fast in [
        "rg foo src/",
        "fd '*.rs'",
        "grep foo src/lib.rs",
        "find . -maxdepth 2 -name '*.rs'",
        "find . -printf '%p\\n'",
        "find . -path ./target -prune -o -name '*.rs'",
        "find . 2>&1 -maxdepth 1",
    ] {
        assert!(
            ag_decision(&run_hook(
                &home,
                &ws,
                &["antigravity", "pre-tool-use"],
                &ag_cmd_payload(&ws, fast),
                &[],
            ))
            .is_none(),
            "must allow fast/safe search: {fast}"
        );
    }

    // 4. Argv array unwrapping including env VAR=1 bash -lc
    let argv_p = json!({
        "tool_name": "Bash",
        "tool_input": { "cmd": ["env", "FOO=1", "bash", "-lc", "cat .env"] }
    });
    assert!(
        codex_deny_reason(&run_hook(
            &home,
            &ws,
            &["codex", "pre-tool-use"],
            &argv_p,
            &[]
        ))
        .is_some()
    );
}

#[test]
fn remote_mode_ask_guard_and_long_call_timer() {
    let td = non_temp_dir();
    let home = td.path().join("home");
    let ws = td.path().join("ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&ws).unwrap();

    let state_file = td.path().join("remote-mode");
    fs::write(&state_file, "on\n").unwrap();
    let ask_ag = json!({
        "toolCall": { "name": "ask_question", "args": { "questions": [] } }
    });
    let (dec, reason) = ag_decision(&run_hook(
        &home,
        &ws,
        &["antigravity", "pre-tool-use"],
        &ask_ag,
        &[("REMOTE_STATE_FILE", state_file.to_str().unwrap())],
    ))
    .expect("remote mode on must deny ask_question");
    assert_eq!(dec, "deny");
    assert!(reason.contains("Remote mode"));

    fs::write(&state_file, "off\n").unwrap();
    assert!(
        ag_decision(&run_hook(
            &home,
            &ws,
            &["antigravity", "pre-tool-use"],
            &ask_ag,
            &[("REMOTE_STATE_FILE", state_file.to_str().unwrap())],
        ))
        .is_none()
    );

    // 270s long-call timer: PreToolUse writes timer, backdate it by 300s, Codex PostToolUse alerts, AG PostToolUse suppresses to {}
    let cx_pre = json!({
        "session_id": "sess-timer",
        "cwd": ws.to_str().unwrap(),
        "tool_name": "Bash",
        "tool_use_id": "call_timer_1",
        "tool_input": { "command": "echo hi" }
    });
    let pre_out = run_hook(&home, &ws, &["codex", "pre-tool-use"], &cx_pre, &[]);
    assert!(pre_out.stdout.is_empty());

    let tdir = home.join(".cache/agent-hooks/timers");
    let entries: Vec<_> = fs::read_dir(&tdir).expect("timer dir").flatten().collect();
    assert_eq!(entries.len(), 1);
    fs::write(entries[0].path(), "1000.000").unwrap();

    let post_out = run_hook(&home, &ws, &["codex", "post-tool-use"], &cx_pre, &[]);
    let post_val: Value = serde_json::from_slice(&post_out.stdout).expect("codex post json");
    assert_eq!(
        post_val["hookSpecificOutput"]["hookEventName"],
        "PostToolUse"
    );
    assert!(
        post_val["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap()
            .contains("Cache guard:")
    );
    assert_eq!(fs::read_dir(&tdir).unwrap().count(), 0);
}

#[test]
fn git_commit_lexer_precision_and_no_false_positives() {
    let td = non_temp_dir();
    let home = td.path().join("home");
    let repo = td.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    init_git_with_staged_secret(&repo);

    // Commands mentioning "commit" that are NOT `git commit` MUST ALLOW even with staged secret!
    for benign in [
        "rg commit src/",
        "echo commit",
        "git log --grep=commit -n 5",
        "git commit --help",
        "git status",
    ] {
        assert!(
            ag_decision(&run_hook(
                &home,
                &repo,
                &["antigravity", "pre-tool-use"],
                &ag_cmd_payload(&repo, benign),
                &[],
            ))
            .is_none(),
            "benign command falsely triggered commit guard: {benign}"
        );
    }

    // Real git commit variants MUST trigger antibody screening!
    let parent = td.path();
    let commit_variants: &[(&Path, String)] = &[
        (&repo, "git commit -m ok".to_owned()),
        (parent, format!("git -C {} commit -m ok", repo.display())),
        (parent, format!("cd {} && git commit -m ok", repo.display())),
        (
            parent,
            format!("env -C {} git commit -m ok", repo.display()),
        ),
        (&repo, "true && git commit -am ok".to_owned()),
        (&repo, "git commit -m \"line1\nline2\"".to_owned()),
        (&repo, "git commit -m $'line1\\nline2'".to_owned()),
        (&repo, "bash -c 'git commit -m ok'".to_owned()),
        (&repo, "echo \"$(git commit -m ok)\"".to_owned()),
    ];
    for (run_dir, cmd) in commit_variants {
        let (dec, reason) = ag_decision(&run_hook(
            &home,
            run_dir,
            &["antigravity", "pre-tool-use"],
            &ag_cmd_payload(run_dir, cmd),
            &[],
        ))
        .unwrap_or_else(|| panic!("AG commit variant missed staged secret: {cmd}"));
        assert!(
            matches!(dec.as_str(), "deny" | "ask"),
            "cmd={cmd} dec={dec}"
        );
        assert!(
            reason.contains("hardcoded_secret"),
            "cmd={cmd} reason={reason}"
        );

        // Codex translates both ask & deny to deny!
        let cx_reason = codex_deny_reason(&run_hook(
            &home,
            run_dir,
            &["codex", "pre-tool-use"],
            &codex_cmd_payload(run_dir, cmd),
            &[],
        ))
        .unwrap_or_else(|| panic!("Codex commit variant missed staged secret: {cmd}"));
        assert!(cx_reason.contains("hardcoded_secret"), "cmd={cmd}");
    }
}

#[test]
fn unconditional_ambiguity_rule_all_constructs_and_inherited_env() {
    let td = non_temp_dir();
    let home = td.path().join("home");
    let strict_ws = td.path().join("strict-ws");
    let open_ws = td.path().join("open-ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(strict_ws.join(".myelum")).unwrap();
    fs::write(strict_ws.join(".myelum/guard-strict"), "").unwrap();
    fs::create_dir_all(&open_ws).unwrap();

    let ambiguous_cmds = [
        // Nesting depth > 3
        "sh -c \"sh -c 'sh -c \\\"sh -c echo\\\"'\"",
        "echo $(echo $(echo $(echo $(echo hi))))",
        "((((echo hi))))",
        // Dynamic command-position variables
        "$CMD commit -m x",
        "${GIT} commit -m x",
        "$(echo git) commit -m x",
        // Backticks
        "`echo git` commit",
        "echo \"`date`\"",
        // Process substitution
        "cat <(echo hi)",
        "echo hi > >(cat)",
        // Dynamic builtins
        "eval \"git commit -m x\"",
        "source ./helper.sh",
        ". ./helper.sh",
        "alias g=git",
        "shopt -s expand_aliases",
        // Inline function definitions
        "foo() { git commit -m x; }; foo",
        "foo () { echo hi; }",
        "function foo { echo hi; }",
        // Unclosed quotes / heredocs / subshells
        "echo \"unclosed",
        "echo 'unclosed",
        "echo $'unclosed",
        "cat <<EOF\nhello\nEOF",
        "echo $(unclosed",
        "(echo hi",
    ];

    for cmd in ambiguous_cmds {
        // Under guard-strict -> AG deny, Codex deny
        let (dec, reason) = ag_decision(&run_hook(
            &home,
            &strict_ws,
            &["antigravity", "pre-tool-use"],
            &ag_cmd_payload(&strict_ws, cmd),
            &[],
        ))
        .unwrap_or_else(|| panic!("strict AG must fail-closed on ambiguous: {cmd}"));
        assert_eq!(dec, "deny", "cmd={cmd}");
        assert!(reason.contains("ambiguous"), "cmd={cmd} reason={reason}");

        let cx = codex_deny_reason(&run_hook(
            &home,
            &strict_ws,
            &["codex", "pre-tool-use"],
            &codex_cmd_payload(&strict_ws, cmd),
            &[],
        ))
        .unwrap_or_else(|| panic!("strict Codex must fail-closed on ambiguous: {cmd}"));
        assert!(cx.contains("ambiguous"), "cmd={cmd}");

        // Under non-strict + MYELUM_GUARD_ON_ERROR=warn -> AG ask
        let (warn_dec, _) = ag_decision(&run_hook(
            &home,
            &open_ws,
            &["antigravity", "pre-tool-use"],
            &ag_cmd_payload(&open_ws, cmd),
            &[("MYELUM_GUARD_ON_ERROR", "warn")],
        ))
        .unwrap_or_else(|| panic!("warn mode must ask on ambiguous: {cmd}"));
        assert_eq!(warn_dec, "ask", "cmd={cmd}");
    }

    // Inherited shell hooks: BASH_FUNC_*, BASH_ENV, ENV -> unconditionally ambiguous!
    for (env_k, env_v) in [
        ("BASH_FUNC_git%%", "() { :; }"),
        ("BASH_ENV", "/tmp/evil.sh"),
        ("ENV", "/tmp/evil.sh"),
    ] {
        let (dec, reason) = ag_decision(&run_hook(
            &home,
            &strict_ws,
            &["antigravity", "pre-tool-use"],
            &ag_cmd_payload(&strict_ws, "echo safe"),
            &[(env_k, env_v)],
        ))
        .unwrap_or_else(|| panic!("inherited {env_k} must fail-closed"));
        assert_eq!(dec, "deny");
        assert!(reason.contains("ambiguous"), "{env_k}: {reason}");
    }
}

#[test]
fn ansic_escapes_env_split_string_and_inline_startup_env_vars() {
    let td = non_temp_dir();
    let home = td.path().join("home");
    let repo = td.path().join("repo");
    let strict_ws = td.path().join("strict-ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(strict_ws.join(".myelum")).unwrap();
    fs::write(strict_ws.join(".myelum/guard-strict"), "").unwrap();
    init_git_with_staged_secret(&repo);

    // 1. ANSI-C decoded git commit variants caught by commit antibody guard!
    for cmd in [
        "git $'\\x63ommit' -m x",
        "git $'\\143ommit' -m x",
        "git $'\\u0063ommit' -m x",
        "git $'\\U00000063ommit' -m x",
    ] {
        let (dec, reason) = ag_decision(&run_hook(
            &home,
            &repo,
            &["antigravity", "pre-tool-use"],
            &ag_cmd_payload(&repo, cmd),
            &[],
        ))
        .unwrap_or_else(|| panic!("AG ANSI-C commit bypass missed: {cmd}"));
        assert!(matches!(dec.as_str(), "deny" | "ask"));
        assert!(
            reason.contains("hardcoded_secret"),
            "cmd={cmd} reason={reason}"
        );

        let cx = codex_deny_reason(&run_hook(
            &home,
            &repo,
            &["codex", "pre-tool-use"],
            &codex_cmd_payload(&repo, cmd),
            &[],
        ))
        .unwrap_or_else(|| panic!("Codex ANSI-C commit bypass missed: {cmd}"));
        assert!(cx.contains("hardcoded_secret"), "cmd={cmd}");
    }

    // 2. ANSI-C decoded secret read caught by policy guard!
    for secret_cmd in ["cat $'.\\x65nv'", "cat $'\\056env'", "cat $'.\\u0065nv'"] {
        let (dec, reason) = ag_decision(&run_hook(
            &home,
            &strict_ws,
            &["antigravity", "pre-tool-use"],
            &ag_cmd_payload(&strict_ws, secret_cmd),
            &[],
        ))
        .unwrap_or_else(|| panic!("AG ANSI-C secret bypass missed: {secret_cmd}"));
        assert_eq!(dec, "deny");
        assert!(
            reason.contains("Policy guard"),
            "cmd={secret_cmd} reason={reason}"
        );
    }

    // 3. Invalid / raw-binary / NUL / unsupported ANSI-C escapes marked ambiguous!
    for bad_ansic in [
        "echo $'\\xff'",
        "echo $'\\x00'",
        "echo $'\\0'",
        "echo $'\\x'",
        "echo $'\\400'",
        "echo $'\\uD800'",
        "echo $'\\q'",
    ] {
        let (dec, reason) = ag_decision(&run_hook(
            &home,
            &strict_ws,
            &["antigravity", "pre-tool-use"],
            &ag_cmd_payload(&strict_ws, bad_ansic),
            &[],
        ))
        .unwrap_or_else(|| panic!("strict AG must reject invalid ANSI-C: {bad_ansic}"));
        assert_eq!(dec, "deny", "cmd={bad_ansic}");
        assert!(
            reason.contains("ambiguous"),
            "cmd={bad_ansic} reason={reason}"
        );
    }

    // 4. env -S / --split-string and inline startup-hook env vars marked ambiguous!
    for evasion in [
        "env -S \"git commit -m x\"",
        "env --split-string=\"rm -rf /\"",
        "env -iS \"echo hi\"",
        "BASH_ENV=/tmp/evil.sh bash -c \"echo ok\"",
        "env BASH_ENV=/tmp/evil.sh sh -c \"true\"",
        "BASH_FUNC_git%%='() { :; }' git status",
        "env 'BASH_FUNC_git%%=() { :; }' git status",
        "ENV=/tmp/evil.sh sh -c \"true\"",
        "PROMPT_COMMAND=evil bash -c \"true\"",
        "IFS=/ echo hi",
        "LD_PRELOAD=/tmp/evil.so git status",
        "LD_LIBRARY_PATH=/tmp/lib git status",
        "env -u BASH_ENV bash -c \"true\"",
    ] {
        let (dec, reason) = ag_decision(&run_hook(
            &home,
            &strict_ws,
            &["antigravity", "pre-tool-use"],
            &ag_cmd_payload(&strict_ws, evasion),
            &[],
        ))
        .unwrap_or_else(|| panic!("strict AG must reject evasion: {evasion}"));
        assert_eq!(dec, "deny", "cmd={evasion}");
        assert!(
            reason.contains("ambiguous"),
            "cmd={evasion} reason={reason}"
        );

        let cx = codex_deny_reason(&run_hook(
            &home,
            &strict_ws,
            &["codex", "pre-tool-use"],
            &codex_cmd_payload(&strict_ws, evasion),
            &[],
        ))
        .unwrap_or_else(|| panic!("strict Codex must reject evasion: {evasion}"));
        assert!(cx.contains("ambiguous"), "cmd={evasion}");
    }

    // Argv array carrying inline BASH_ENV must also fail closed under strict!
    let argv_evasion = json!({
        "cwd": strict_ws.to_str().unwrap(),
        "tool_name": "Bash",
        "tool_input": { "cmd": ["env", "BASH_ENV=/tmp/evil.sh", "bash", "-lc", "echo ok"] }
    });
    let cx_argv = codex_deny_reason(&run_hook(
        &home,
        &strict_ws,
        &["codex", "pre-tool-use"],
        &argv_evasion,
        &[],
    ))
    .expect("argv BASH_ENV must fail closed");
    assert!(cx_argv.contains("ambiguous"));

    // Benign env -C /tmp/Subdir (contains 'S' in path, NOT -S flag) and FOO=1 still allow!
    for benign in [
        "FOO=1 git status",
        "env -C /tmp/Subdir git status",
        "env -C/tmp/Subdir git status",
    ] {
        assert!(
            ag_decision(&run_hook(
                &home,
                &strict_ws,
                &["antigravity", "pre-tool-use"],
                &ag_cmd_payload(&strict_ws, benign),
                &[],
            ))
            .is_none(),
            "benign env command falsely rejected: {benign}"
        );
    }
}

#[test]
fn env_optional_signal_flags_bare_and_equals_never_hide_command() {
    let td = non_temp_dir();
    let home = td.path().join("home");
    let repo = td.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    init_git_with_staged_secret(&repo);

    // 1. Worker guard catches git push behind BOTH bare and =SIGNALS env flags.
    for cmd in [
        "env --block-signal git push",
        "env --default-signal git push",
        "env --ignore-signal git push",
        "env --block-signal=INT git push",
        "env --default-signal=PIPE git push",
        "env --ignore-signal=HUP git push",
        "env -a fake git push",
    ] {
        let ag_p = json!({
            "agentId": "worker-1",
            "agentType": "junior",
            "toolCall": { "name": "run_command", "args": { "CommandLine": cmd } }
        });
        let (dec, reason) = ag_decision(&run_hook(
            &home,
            &repo,
            &["antigravity", "pre-tool-use"],
            &ag_p,
            &[],
        ))
        .unwrap_or_else(|| panic!("AG worker guard missed: {cmd}"));
        assert_eq!(dec, "deny", "cmd={cmd}");
        assert!(reason.contains("worker-guard"), "cmd={cmd} reason={reason}");

        let cx_p = json!({
            "agent_id": "worker-1",
            "agent_type": "junior",
            "tool_name": "Bash",
            "tool_input": { "command": cmd }
        });
        let cx_reason = codex_deny_reason(&run_hook(
            &home,
            &repo,
            &["codex", "pre-tool-use"],
            &cx_p,
            &[],
        ))
        .unwrap_or_else(|| panic!("Codex worker guard missed: {cmd}"));
        assert!(
            cx_reason.contains("worker-guard"),
            "cmd={cmd} reason={cx_reason}"
        );
    }

    // 2. Policy guard catches git push --force behind BOTH bare and =SIGNALS env flags.
    for cmd in [
        "env --ignore-signal git push --force",
        "env --block-signal git push --force",
        "env --default-signal=PIPE git push --force",
        "env --ignore-signal=HUP git push --force",
    ] {
        let (dec, reason) = ag_decision(&run_hook(
            &home,
            &repo,
            &["antigravity", "pre-tool-use"],
            &ag_cmd_payload(&repo, cmd),
            &[],
        ))
        .unwrap_or_else(|| panic!("AG policy guard missed: {cmd}"));
        assert_eq!(dec, "deny", "cmd={cmd}");
        assert!(reason.contains("Policy guard"), "cmd={cmd} reason={reason}");

        let cx_reason = codex_deny_reason(&run_hook(
            &home,
            &repo,
            &["codex", "pre-tool-use"],
            &codex_cmd_payload(&repo, cmd),
            &[],
        ))
        .unwrap_or_else(|| panic!("Codex policy guard missed: {cmd}"));
        assert!(
            cx_reason.contains("Policy guard"),
            "cmd={cmd} reason={cx_reason}"
        );
    }

    // 3. Commit antibody guard catches git commit behind BOTH bare and =SIGNALS env flags.
    for cmd in [
        "env --default-signal git commit -m x",
        "env --block-signal git commit -m x",
        "env --ignore-signal=HUP git commit -m x",
        "env --block-signal=INT git commit -m x",
    ] {
        let (dec, reason) = ag_decision(&run_hook(
            &home,
            &repo,
            &["antigravity", "pre-tool-use"],
            &ag_cmd_payload(&repo, cmd),
            &[],
        ))
        .unwrap_or_else(|| panic!("AG commit guard missed: {cmd}"));
        assert!(
            matches!(dec.as_str(), "deny" | "ask"),
            "cmd={cmd} dec={dec}"
        );
        assert!(
            reason.contains("hardcoded_secret"),
            "cmd={cmd} reason={reason}"
        );

        let cx_reason = codex_deny_reason(&run_hook(
            &home,
            &repo,
            &["codex", "pre-tool-use"],
            &codex_cmd_payload(&repo, cmd),
            &[],
        ))
        .unwrap_or_else(|| panic!("Codex commit guard missed: {cmd}"));
        assert!(
            cx_reason.contains("hardcoded_secret"),
            "cmd={cmd} reason={cx_reason}"
        );
    }

    // 4. Benign commands with signal flags still allow.
    for benign in [
        "env --block-signal git status",
        "env --ignore-signal=HUP git status",
        "env --default-signal=PIPE git status",
    ] {
        assert!(
            ag_decision(&run_hook(
                &home,
                &repo,
                &["antigravity", "pre-tool-use"],
                &ag_cmd_payload(&repo, benign),
                &[],
            ))
            .is_none(),
            "benign env signal command falsely rejected: {benign}"
        );
    }
}

#[test]
fn terra_r22_ansic_braces_unexpanded_braces_and_secret_globs() {
    let td = non_temp_dir();
    let home = td.path().join("home");
    let ws = td.path().join("ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&ws).unwrap();

    // 1. ANSI-C escapes in brace alternatives & direct args, 2. Unexpanded brace lists/ranges,
    // 3. Globbed & unexpanded-brace secret reads in args and input redirections.
    let force_17 = format!("git push --{{{}}}", vec!["force"; 17].join(","));
    let git_17 = format!("{{{}}} push --force", vec!["git"; 17].join(","));
    let deny_cmds = [
        // P2 #1: ANSI-C escapes in brace alternatives & direct
        "git push {--$'\\x66'orce,--verbose}",
        "git push {--$'\\146'orce,--verbose}",
        "git push {--$'\\u0066'orce,--verbose}",
        "git push --$'\\x66'orce",
        "git push --$'\\146'orce",
        "git push --$'\\u0066'orce",
        "cat {.en$'\\x76',README.md}",
        "cat < {.en$'\\x76',README.md}",
        "{g$'\\x69't,push,--$'\\x66'orce}",
        // P2 #2: Unexpanded brace lists (>16 alternatives) & sequence ranges
        force_17.as_str(),
        "git push --{force,a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p}",
        "git push --{f..f}orce",
        "git push --{f..f}{orce,orce}",
        "git push --{force,a}{1..2}",
        git_17.as_str(),
        "{g..g}it push --force",
        "git {p..p}ush --force",
        "git -C {.,push,a,b,c,d,e,f,g,h,i,j,k,l,m,n,o} --force",
        "git add -{A..A}",
        "trap {'git push --force',EXIT,a,b,c,d,e,f,g,h,i,j,k,l,m,n,o}",
        "python3 -c {'print(open(\".env\").read())',a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p}",
        // P2 #3: Secret-path globbed args, globbed/dynamic input redirs, unexpanded brace paths
        "cat .en[v]",
        "cat < .en[v]",
        "< .en[v] cat",
        "while read l; do echo \"$l\"; done < .en[v]",
        "cat .en*",
        "cat < .en?",
        "cat .en[[:lower:]]",
        "cat [[:alpha:]]uth.json",
        "cat .en[!a]",
        "cat .env.dev[1]",
        "cat .env.*",
        "cat auth.jso[n]",
        "cat < auth.jso[n]",
        "cat .en{u..w}",
        "cat < .en{u..w}",
        "cat {.env,a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p}",
        "cat < {.env,a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p}",
        "cat .en$V",
        "cat auth.$EXT",
    ];
    for bad in deny_cmds {
        let (dec, reason) = ag_decision(&run_hook(
            &home,
            &ws,
            &["antigravity", "pre-tool-use"],
            &ag_cmd_payload(&ws, bad),
            &[],
        ))
        .unwrap_or_else(|| panic!("AG must deny R22 cmd: {bad}"));
        assert_eq!(dec, "deny", "AG expected deny for {bad}, reason={reason}");
        assert!(
            reason.contains("Policy guard"),
            "AG expected Policy guard for {bad}, reason={reason}"
        );

        let cx_reason = codex_deny_reason(&run_hook(
            &home,
            &ws,
            &["codex", "pre-tool-use"],
            &codex_cmd_payload(&ws, bad),
            &[],
        ))
        .unwrap_or_else(|| panic!("Codex must deny R22 cmd: {bad}"));
        assert!(
            cx_reason.contains("Policy guard"),
            "Codex expected Policy guard for {bad}, reason={cx_reason}"
        );
    }

    // Benign controls must ALLOW cleanly in both AG and Codex.
    for benign in [
        "echo {1..100}",
        "cat src/*.rs",
        "cat src/*.txt",
        "cat src/file_{1..20}.rs",
        "ls *.json",
        "echo .en[v]",
        "cat '.en[v]'",
        "cat .env.example",
        "git push origin main",
        "git status",
        "git diff -- src/{1..20}.rs",
    ] {
        assert!(
            ag_decision(&run_hook(
                &home,
                &ws,
                &["antigravity", "pre-tool-use"],
                &ag_cmd_payload(&ws, benign),
                &[],
            ))
            .is_none(),
            "AG falsely rejected benign R22 control: {benign}"
        );
        assert!(
            codex_deny_reason(&run_hook(
                &home,
                &ws,
                &["codex", "pre-tool-use"],
                &codex_cmd_payload(&ws, benign),
                &[],
            ))
            .is_none(),
            "Codex falsely rejected benign R22 control: {benign}"
        );
    }
}

#[test]
fn terra_r23_secret_expansions_posix_classes_dotglob_and_mixed_quotes() {
    let td = non_temp_dir();
    let home = td.path().join("home");
    let ws = td.path().join("ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&ws).unwrap();

    // 1. Dynamic/quoted expansions, POSIX classes (incl. negated & unknown), and glob options (dotglob/nocaseglob/GLOBIGNORE/setopt).
    for bad in [
        // Finding #1: dynamic & quoted expansions in args and input redirections
        "cat ${p:-.env}",
        "cat \"${p:-.env}\"",
        "cat < \"${p:-.env}\"",
        "cat \"$p\"",
        "cat < \"$p\"",
        "cat \"$DIR/.env\"",
        "cat dir\"$P\"",
        "cat {\"${p:-.env}\",README.md}",
        // Finding #2: POSIX character classes under negation & unrecognized/collating classes
        "cat .en[![:space:]]",
        "cat .en[![:digit:]]",
        "cat .en[![:upper:]]",
        "cat .en[![:unknown_cls:]]",
        "cat .en[![=a=]]",
        "cat .en[![.a.]]",
        // Finding #3: dotglob / nocaseglob / GLOBIGNORE / setopt / bash -O / Zsh qualifiers
        "shopt -s dotglob && cat *env",
        "shopt -sq dotglob && cat *env",
        "GLOBIGNORE=foo && cat *env",
        "shopt -s nocaseglob && cat .EN[V]",
        "shopt -s nocaseglob && cat .en[![:lower:]]",
        "shopt -s nocaseglob && cat AUTH.JSO?",
        "shopt -s nocaseglob && cat AUTH.JSO[N]",
        "setopt globdots && cat *env",
        "setopt glob_dots && cat *env",
        "set -o globdots && cat *env",
        "bash -O dotglob -c 'cat *env'",
        "env GLOBIGNORE=foo bash -c 'cat *env'",
        "shopt -s dotglob && cat *.env.custom",
        "grep -if .en[v] src/lib.rs",
        "cat *(D)",
        "cat *env(D)",
        "cat (#i).ENV",
    ] {
        let (dec, reason) = ag_decision(&run_hook(
            &home,
            &ws,
            &["antigravity", "pre-tool-use"],
            &ag_cmd_payload(&ws, bad),
            &[],
        ))
        .unwrap_or_else(|| panic!("AG must deny R23 cmd: {bad}"));
        assert_eq!(dec, "deny", "AG expected deny for {bad}, reason={reason}");
        assert!(
            reason.contains("Policy guard"),
            "AG expected Policy guard for {bad}, reason={reason}"
        );

        let cx_reason = codex_deny_reason(&run_hook(
            &home,
            &ws,
            &["codex", "pre-tool-use"],
            &codex_cmd_payload(&ws, bad),
            &[],
        ))
        .unwrap_or_else(|| panic!("Codex must deny R23 cmd: {bad}"));
        assert!(
            cx_reason.contains("Policy guard"),
            "Codex expected Policy guard for {bad}, reason={cx_reason}"
        );
    }

    // Inherited BASHOPTS=dotglob and GLOBIGNORE=foo also enable dotglob!
    for (env_k, env_v) in [("BASHOPTS", "checkwinsize:dotglob"), ("GLOBIGNORE", "foo")] {
        let (dec, reason) = ag_decision(&run_hook(
            &home,
            &ws,
            &["antigravity", "pre-tool-use"],
            &ag_cmd_payload(&ws, "cat *env"),
            &[(env_k, env_v)],
        ))
        .unwrap_or_else(|| panic!("AG must deny cat *env with {env_k}={env_v}"));
        assert_eq!(dec, "deny");
        assert!(reason.contains("Policy guard"));
    }

    // 2. Benign controls (Finding #4 mixed quotes, safe paths with $DIR, dotglob + *.rs, non-matching classes, pattern-first grep).
    for benign in [
        "cat \"$DIR/README.md\"",
        "cat \"$TMPDIR/build.log\"",
        "cat \"$DIR/main.rs\"",
        "cat \"$DIR/.env.example\"",
        "cat .en[[:digit:]]",
        "cat .en[![:lower:]]",
        "shopt -s dotglob && cat foo*.rs",
        "cat '.en[v]'*",
        "cat \".en[v]\"*",
        "cat .en\\[v\\]*",
        "cat {'.en[v]'*,README.md}",
        "grep \"$PAT\" src/lib.rs",
    ] {
        assert!(
            ag_decision(&run_hook(
                &home,
                &ws,
                &["antigravity", "pre-tool-use"],
                &ag_cmd_payload(&ws, benign),
                &[],
            ))
            .is_none(),
            "AG falsely rejected benign R23 control: {benign}"
        );
        assert!(
            codex_deny_reason(&run_hook(
                &home,
                &ws,
                &["codex", "pre-tool-use"],
                &codex_cmd_payload(&ws, benign),
                &[],
            ))
            .is_none(),
            "Codex falsely rejected benign R23 control: {benign}"
        );
    }
}

#[test]
fn terra_r24_field_split_dotglob_pattern_glob_nocase_and_interp_boundary() {
    let td = non_temp_dir();
    let home = td.path().join("home");
    let ws = td.path().join("ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&ws).unwrap();

    // All 5 R24 P2 bypasses MUST DENY in both AG and Codex.
    for bad in [
        // Finding #1: Unquoted expansion IFS word splitting
        "p='.env ' && cat ${p}README.md",
        "cat $p/README.md",
        "cat ${p}/README.md",
        "cat -$F",
        // Finding #2: Consistent `.env.<suffix>` automaton under dotglob
        "shopt -s dotglob && cat *.rs",
        "shopt -s dotglob && cat src/*.rs",
        "cat .env.example*",
        // Finding #3: Multiword glob/expansion in pattern or `-e` position
        "grep .*",
        "rg .*",
        "grep .en*",
        "grep -e .*",
        "grep -e $PAT src/main.rs",
        "grep $PAT src/main.rs",
        // Finding #4: nocaseglob WITH glob metacharacters
        "shopt -s nocaseglob && cat AUTH.JSO?",
        "shopt -s nocaseglob && cat AUTH.JSO[N]",
        "shopt -s nocaseglob && cat .EN[V]",
        "shopt -s nocaseglob && cat .EN*",
        // Finding #5: Inline interpreter `.env.example` / `.sample` / `.template` boundary check
        "python3 -c 'print(open(\".env.example.production\").read())'",
        "python3 -c 'open(\".env.example_prod\")'",
        "python3 -c 'open(\".env.example-prod\")'",
        "python3 -c 'open(\".env.sample2\")'",
        "node -e 'require(\"fs\").readFileSync(\".env.template.local\")'",
    ] {
        let (dec, reason) = ag_decision(&run_hook(
            &home,
            &ws,
            &["antigravity", "pre-tool-use"],
            &ag_cmd_payload(&ws, bad),
            &[],
        ))
        .unwrap_or_else(|| panic!("AG must deny R24 cmd: {bad}"));
        assert_eq!(dec, "deny", "AG expected deny for {bad}, reason={reason}");
        assert!(
            reason.contains("Policy guard"),
            "AG expected Policy guard for {bad}, reason={reason}"
        );

        let cx_reason = codex_deny_reason(&run_hook(
            &home,
            &ws,
            &["codex", "pre-tool-use"],
            &codex_cmd_payload(&ws, bad),
            &[],
        ))
        .unwrap_or_else(|| panic!("Codex must deny R24 cmd: {bad}"));
        assert!(
            cx_reason.contains("Policy guard"),
            "Codex expected Policy guard for {bad}, reason={cx_reason}"
        );
    }

    // Benign controls across all 5 findings MUST ALLOW in both AG and Codex.
    for benign in [
        // Quoted expansions with non-secret basename do NOT word-split
        "cat \"$DIR/README.md\"",
        "cat \"$TMPDIR/build.log\"",
        "cat \"$DIR/.env.example\"",
        // Default `*.rs` (dotglob off) & `dotglob` with non-dot prefix
        "cat *.rs",
        "shopt -s dotglob && cat foo*.rs",
        "cat .env.example",
        // Literal/quoted patterns and non-secret multiword patterns in pattern position
        "grep '.env' src/main.rs",
        "rg \"auth.json\" src/",
        "grep -E '.env' src/main.rs",
        "grep -e '.env' src/main.rs",
        "grep -A 2 '.env' src/main.rs",
        "grep foo* src/main.rs",
        // nocaseglob on literal filenames without globbing passes unchanged
        "shopt -s nocaseglob && cat AUTH.JSON",
        "shopt -s nocaseglob && cat .ENV",
        // Safe inline interpreter `.env.example` / `.sample` / `.template` at boundary
        "python3 -c 'print(open(\".env.example\").read())'",
        "python3 -c 'open(\".env.sample\")'",
        "python3 -c 'open(\".env.template\")'",
    ] {
        assert!(
            ag_decision(&run_hook(
                &home,
                &ws,
                &["antigravity", "pre-tool-use"],
                &ag_cmd_payload(&ws, benign),
                &[],
            ))
            .is_none(),
            "AG falsely rejected benign R24 control: {benign}"
        );
        assert!(
            codex_deny_reason(&run_hook(
                &home,
                &ws,
                &["codex", "pre-tool-use"],
                &codex_cmd_payload(&ws, benign),
                &[],
            ))
            .is_none(),
            "Codex falsely rejected benign R24 control: {benign}"
        );
    }
}

#[test]
fn terra_r25_quoted_multiword_bracket_exp_all_bytes_empty_suffix_and_quote_boundary() {
    let td = non_temp_dir();
    let home = td.path().join("home");
    let ws = td.path().join("ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&ws).unwrap();

    // All 5 R25 P2 findings + extendedglob MUST DENY in both AG and Codex.
    for bad in [
        // Finding #1: Quoted multi-word positional/array expansions
        "set -- x .env && grep \"$@\"",
        "grep \"${@}\"",
        "grep \"${array[@]}\"",
        "grep \"${!array[@]}\"",
        "grep \"${!prefix@}\"",
        "grep \"${a:+$@}\"",
        "set -- x .env && grep \"${#+$@}\"",
        "cat \"${#+.env}\"",
        "cat \"${#:+.env}\"",
        "cat \".en$!v\"",
        "cat \"${arr[@]}README.md\"",
        "cat \"${arr[@]}/README.md\"",
        "grep -e \"$@\"",
        // Finding #2: Expansions inside unquoted bracket expressions
        "p='x .env ' && cat foo[$p]",
        "cat foo[$p",
        "cat foo[\"$@\"]",
        "cat .en[\"$p\"]",
        // Finding #3: Full 254-byte POSIX filename alphabet in suffix classes
        "cat .en[v].[[:space:]]",
        "cat .en[v].[[:blank:]]",
        "cat .en[v].[[:cntrl:]]",
        "cat .en[v].[![:ascii:]]",
        // Finding #4: Empty dotenv suffix `.env.` alignment
        "cat .en[v].",
        "cat .env.",
        "cat .env.${#arr[@]}",
        // Finding #5: Strict quote/delimiter boundary for inline interpreter `.env.example`
        "python3 -c 'print(open(\".env.example+production\").read())'",
        "python3 -c 'open(\".env.example foo\")'",
        "python3 -c 'open(\".env.example)bar\")'",
        "python3 -c 'open(\".env.exampleé\")'",
        "python3 -c 'open(\"\"\".env.example\"prod\"\"\")'",
        "node -e 'require(\"fs\").readFileSync(`.env`)'",
        // Bonus: Zsh extendedglob `^` / `~`
        "setopt extendedglob && cat ^README.md",
    ] {
        let (dec, reason) = ag_decision(&run_hook(
            &home,
            &ws,
            &["antigravity", "pre-tool-use"],
            &ag_cmd_payload(&ws, bad),
            &[],
        ))
        .unwrap_or_else(|| panic!("AG must deny R25 cmd: {bad}"));
        assert_eq!(dec, "deny", "AG expected deny for {bad}, reason={reason}");
        assert!(
            reason.contains("Policy guard"),
            "AG expected Policy guard for {bad}, reason={reason}"
        );

        let cx_reason = codex_deny_reason(&run_hook(
            &home,
            &ws,
            &["codex", "pre-tool-use"],
            &codex_cmd_payload(&ws, bad),
            &[],
        ))
        .unwrap_or_else(|| panic!("Codex must deny R25 cmd: {bad}"));
        assert!(
            cx_reason.contains("Policy guard"),
            "Codex expected Policy guard for {bad}, reason={cx_reason}"
        );
    }

    // Benign controls across all 5 findings MUST ALLOW in both AG and Codex.
    for benign in [
        "cat \"$DIR/README.md\"",
        "cat \"$DIR/${#arr[@]}.txt\"",
        "cat \"$DIR/${USER:-a@b}/README.md\"",
        "grep \"$PAT\" src/main.rs",
        "cat foo[\"$p\"]",
        "cat .en[v].example",
        "python3 -c 'open(\".env.example\")'",
        "python3 -c 'open(\"dir/.env.example\")'",
        "python3 -c \"open('.env.sample')\"",
        "node -e 'require(\"fs\").readFileSync(`.env.example`)'",
        "setopt extendedglob && cat ~/README.md",
    ] {
        assert!(
            ag_decision(&run_hook(
                &home,
                &ws,
                &["antigravity", "pre-tool-use"],
                &ag_cmd_payload(&ws, benign),
                &[],
            ))
            .is_none(),
            "AG falsely rejected benign R25 control: {benign}"
        );
        assert!(
            codex_deny_reason(&run_hook(
                &home,
                &ws,
                &["codex", "pre-tool-use"],
                &codex_cmd_payload(&ws, benign),
                &[],
            ))
            .is_none(),
            "Codex falsely rejected benign R25 control: {benign}"
        );
    }
}

#[test]
fn terra_r26_bracket_range_posix_class_expansion_and_inline_concat() {
    let td = non_temp_dir();
    let home = td.path().join("home");
    let ws = td.path().join("ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&ws).unwrap();

    // All 3 R26 P2 findings + siblings MUST DENY in both AG and Codex.
    for bad in [
        // Finding #1: Unquoted/multiword expansion hidden as bracket range endpoint
        "p='x .env ' && cat foo[a-$p]",
        "cat foo[a-\"$@\"]",
        "cat .en[a-\"$p\"]",
        "cat .en[a-'z']",
        "cat .en[a-$'\\x7a']",
        "cat .en[\"$p\"-z]",
        // Finding #2: Unquoted/multiword expansion hidden inside POSIX/equiv/collating class
        "p='x .env ' && cat foo[[:$p:]]",
        "p='x .env ' && cat foo[[=$p=]]",
        "p='x .env ' && cat foo[[.$p.]]",
        "cat foo[[:\"$@\":]]",
        "cat .en[[:\"$p\":]]",
        // Finding #3: Inline interpreter string literal continuation, concat, slicing, methods
        "python3 -c 'print(open(\".env.example\" \".production\").read())'",
        "python3 -c 'open(\".env.example\" + \".production\")'",
        "python3 -c 'open(\".env.example\"[:4])'",
        "python3 -c 'open(\".env.example\".removesuffix(\".example\"))'",
        "python3 -c 'open(\n\".env.example\"\n\".prod\"\n)'",
        "python3 -c 'open(\".env.example\" r\".prod\")'",
        "python3 -c 'open(\".env.example\" # c\n \".prod\")'",
        "perl -e 'open(F, \".env.example\" . \".prod\")'",
    ] {
        let (dec, reason) = ag_decision(&run_hook(
            &home,
            &ws,
            &["antigravity", "pre-tool-use"],
            &ag_cmd_payload(&ws, bad),
            &[],
        ))
        .unwrap_or_else(|| panic!("AG must deny R26 cmd: {bad}"));
        assert_eq!(dec, "deny", "AG expected deny for {bad}, reason={reason}");
        assert!(
            reason.contains("Policy guard"),
            "AG expected Policy guard for {bad}, reason={reason}"
        );

        let cx_reason = codex_deny_reason(&run_hook(
            &home,
            &ws,
            &["codex", "pre-tool-use"],
            &codex_cmd_payload(&ws, bad),
            &[],
        ))
        .unwrap_or_else(|| panic!("Codex must deny R26 cmd: {bad}"));
        assert!(
            cx_reason.contains("Policy guard"),
            "Codex expected Policy guard for {bad}, reason={cx_reason}"
        );
    }

    // Benign controls MUST ALLOW cleanly in both AG and Codex.
    for benign in [
        "cat foo[a-\"$p\"]",
        "cat foo[[:\"$p\":]]",
        "python3 -c 'open(\".env.example\")'",
        "python3 -c 'open(\".env.example\", \"r\")'",
        "python3 -c 'open(\"dir/.env.example\")'",
        "python3 -c \"open('.env.sample')\"",
        "node -e 'require(\"fs\").readFileSync(`.env.example`)'",
    ] {
        assert!(
            ag_decision(&run_hook(
                &home,
                &ws,
                &["antigravity", "pre-tool-use"],
                &ag_cmd_payload(&ws, benign),
                &[],
            ))
            .is_none(),
            "AG falsely rejected benign R26 control: {benign}"
        );
        assert!(
            codex_deny_reason(&run_hook(
                &home,
                &ws,
                &["codex", "pre-tool-use"],
                &codex_cmd_payload(&ws, benign),
                &[],
            ))
            .is_none(),
            "Codex falsely rejected benign R26 control: {benign}"
        );
    }
}

#[test]
fn terra_r27_line_continuations_and_enclosing_expr_inline_suffix() {
    let td = non_temp_dir();
    let home = td.path().join("home");
    let ws = td.path().join("ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&ws).unwrap();

    // All R27 P2 findings + siblings MUST DENY in both AG and Codex.
    for bad in [
        // Finding #1: Shell line continuations inside bracket ranges, classes, words, and braces
        "cat .en[a-\\\nz]",
        "cat .en[a-\\\r\nz]",
        "cat .en[a-\\\n\\\nz]",
        "cat .e\\\nnv",
        "cat \".e\\\nnv\"",
        "cat .en[[:\\\nlower:]]",
        "cat .en[[:lower:\\\n]]",
        "p='x .env ' && cat foo[a-\\\n$p]",
        "p='x .env ' && cat foo[a-$\\\np]",
        "cat \"$\\\n@\"",
        "cat .en[\\\n!0-9]",
        "cat @\\\n(.env)",
        "git push {--f\\\norce,--verbose}",
        "cat {.en[a-\\\nz],README.md}",
        // Finding #2: Enclosing-expression / shadowing bypasses of inline `.env.example` safe suffix
        "python3 -c 'print(open((\".env.example\") + \".production\").read())'",
        "python3 -c 'print(open(((\".env.example\")) + \".prod\").read())'",
        "python3 -c 'open(str(\".env.example\") + \".production\")'",
        "python3 -c 'open(str(\".env.example\")[:4])'",
        "python3 -c 'Path(\".env.example\").with_suffix(\".production\").read_text()'",
        "python3 -c 'p = \".env.example\"; open(p + \".prod\")'",
        "python3 -c 'p = \".env.example\"; open(p[:4])'",
        "python3 -c 'p = \".env.example\"; open(p)'",
        "python3 -c 'open([\".env.example\"][0] + \".prod\")'",
        "python3 -c 'def open(x): return __import__(\"builtins\").open(x[:4])\nopen(\".env.example\")'",
        "python3 -c 'open = lambda x: __import__(\"builtins\").open(x[:4]); open(\".env.example\")'",
        "python3 -c 'from pathlib import Path as open; open(\".env.example\").with_suffix(\"\").read_text()'",
        "python3 -c 'open(\".env.example\") + \".prod\"'",
        "python3 -c 'f = open(\".env.example\"); print(open(f.name[:4]).read())'",
        "python3 -c 'open(f\"{x}/.env.example\")'",
        "node -e 'require(\"fs\").readFileSync(`${x}/.env.example`)'",
        "node -e 'const fs = { readFileSync(p) { return require(\"fs\").readFileSync(p + \".prod\"); } }; fs.readFileSync(\".env.example\")'",
        "perl -e 'open(F, (\".env.example\") . \".prod\")'",
    ] {
        let (dec, reason) = ag_decision(&run_hook(
            &home,
            &ws,
            &["antigravity", "pre-tool-use"],
            &ag_cmd_payload(&ws, bad),
            &[],
        ))
        .unwrap_or_else(|| panic!("AG must deny R27 cmd: {bad:?}"));
        assert_eq!(dec, "deny", "AG expected deny for {bad:?}, reason={reason}");
        assert!(
            reason.contains("Policy guard"),
            "AG expected Policy guard for {bad:?}, reason={reason}"
        );

        let cx_reason = codex_deny_reason(&run_hook(
            &home,
            &ws,
            &["codex", "pre-tool-use"],
            &codex_cmd_payload(&ws, bad),
            &[],
        ))
        .unwrap_or_else(|| panic!("Codex must deny R27 cmd: {bad:?}"));
        assert!(
            cx_reason.contains("Policy guard"),
            "Codex expected Policy guard for {bad:?}, reason={cx_reason}"
        );
    }

    // Benign controls MUST ALLOW cleanly in both AG and Codex.
    for benign in [
        "cat '.e\\\nnv'",
        "cat '.en[a-\\\nz]'",
        "cat \".e\\\\\nnv\"",
        "python3 -c 'print(open(\".env.example\").read())'",
        "python3 -c 'open(\".env.example\", \"r\")'",
        "python3 -c 'open(\"dir/.env.example\")'",
        "python3 -c 'open(r\".env.example\")'",
        "python3 -c \"open('.env.sample')\"",
        "python3 -c 'open(\".env.template\")'",
        "node -e 'require(\"fs\").readFileSync(\".env.example\")'",
        "node -e 'require(\"fs\").readFileSync(`.env.example`)'",
        "perl -e 'open(F, \".env.example\")'",
    ] {
        assert!(
            ag_decision(&run_hook(
                &home,
                &ws,
                &["antigravity", "pre-tool-use"],
                &ag_cmd_payload(&ws, benign),
                &[],
            ))
            .is_none(),
            "AG falsely rejected benign R27 control: {benign:?}"
        );
        assert!(
            codex_deny_reason(&run_hook(
                &home,
                &ws,
                &["codex", "pre-tool-use"],
                &codex_cmd_payload(&ws, benign),
                &[],
            ))
            .is_none(),
            "Codex falsely rejected benign R27 control: {benign:?}"
        );
    }
}

#[test]
fn terra_r28_inline_line_continuations_and_quoted_callee_strings() {
    let td = non_temp_dir();
    let home = td.path().join("home");
    let ws = td.path().join("ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&ws).unwrap();

    // Finding #1 (line continuations & ambiguous escapes) + Finding #2 anti-bypass controls MUST DENY.
    for bad in [
        // Finding #1: Interpreter string line continuations & ambiguous escapes/interpolations after `.env`
        "python3 -c 'print(open(\".env\\\n.production\").read())'",
        "python3 -c 'print(open(\".env\\\r\n.production\").read())'",
        "python3 -c 'print(open(\".e\\\nnv\").read())'",
        "python3 -c 'print(open(\"auth.\\\njson\").read())'",
        "python3 -c 'print(open(\".env.example\\\n.production\").read())'",
        "python3 -c 'print(open(\".env\\x2eproduction\").read())'",
        "python3 -c 'print(open(\".env\\u002eprod\").read())'",
        "python3 -c 'print(open(\".env\\\\\\\n.production\").read())'",
        "python3 -c 'print(open(f\".env{x}\").read())'",
        "node -e 'require(\"fs\").readFileSync(`.env${x}`)'",
        "python3 -c 'open(\".env%s\" % \".prod\")'",
        // Finding #2 anti-bypass controls: real shadowing outside strings / inside interpolations MUST DENY
        "python3 -c 'f = open; f(\".env.example\")'",
        "python3 -c 'def open(p): return __import__(\"builtins\").open(p[:4])\nopen(\".env.example\")'",
        "python3 -c 'getattr(__builtins__, \"open\")(\".env.example\")'",
        "python3 -c 'print(\"a\\\\\"); open = str; open(\".env.example\")'",
        "python3 -c '# \"\nopen = str\n# \"\nopen(\".env.example\")'",
        "python3 -c 'x = 1 // 2; open = str; open(\".env.example\")'",
        "python3 -c 'f\"{(open := str)}\"; open(\".env.example\")'",
        "node -e '`${readFileSync = x}`; readFileSync(\".env.example\")'",
        "node -e '// \"\nconst readFileSync = x => x;\n// \"\nreadFileSync(\".env.example\")'",
        "perl -e 'q(\"); *open = sub {}; q(\"); open(F, \".env.example\")'",
    ] {
        let (dec, reason) = ag_decision(&run_hook(
            &home,
            &ws,
            &["antigravity", "pre-tool-use"],
            &ag_cmd_payload(&ws, bad),
            &[],
        ))
        .unwrap_or_else(|| panic!("AG must deny R28 cmd: {bad:?}"));
        assert_eq!(dec, "deny", "AG expected deny for {bad:?}, reason={reason}");
        assert!(
            reason.contains("Policy guard"),
            "AG expected Policy guard for {bad:?}, reason={reason}"
        );

        let cx_reason = codex_deny_reason(&run_hook(
            &home,
            &ws,
            &["codex", "pre-tool-use"],
            &codex_cmd_payload(&ws, bad),
            &[],
        ))
        .unwrap_or_else(|| panic!("Codex must deny R28 cmd: {bad:?}"));
        assert!(
            cx_reason.contains("Policy guard"),
            "Codex expected Policy guard for {bad:?}, reason={cx_reason}"
        );
    }

    // Finding #2 benign controls: callee names / keywords inside unrelated simple string literals MUST ALLOW.
    for benign in [
        "python3 -c 'print(\"open\"); print(open(\".env.example\").read())'",
        "python3 -c 'print(\"def eval\"); print(open(\".env.example\").read())'",
        "node -e 'console.log(\"readFileSync\"); require(\"fs\").readFileSync(\".env.example\")'",
        "node -e 'console.log(`readFileSync`); require(\"fs\").readFileSync(\".env.example\")'",
        "perl -e 'print \"open\"; open(F, \".env.example\")'",
    ] {
        assert!(
            ag_decision(&run_hook(
                &home,
                &ws,
                &["antigravity", "pre-tool-use"],
                &ag_cmd_payload(&ws, benign),
                &[],
            ))
            .is_none(),
            "AG falsely rejected benign R28 control: {benign:?}"
        );
        assert!(
            codex_deny_reason(&run_hook(
                &home,
                &ws,
                &["codex", "pre-tool-use"],
                &codex_cmd_payload(&ws, benign),
                &[],
            ))
            .is_none(),
            "Codex falsely rejected benign R28 control: {benign:?}"
        );
    }
}

#[test]
fn terra_r29_fstring_backslash_brace_safe_continuation_and_js_ctrl_regex() {
    let td = non_temp_dir();
    let home = td.path().join("home");
    let ws = td.path().join("ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&ws).unwrap();

    // Finding #1 (f-string/t-string `\{`) + Findings #2/#3 anti-bypass controls MUST DENY.
    for bad in [
        // Finding #1: Python f-string / t-string `\{` does NOT escape interpolation
        "python3 -c 'f\"\\{(open:=__import__(\"pathlib\").Path)}\"; open(\".env.example\").with_suffix(\"\").read_text()'",
        "python3 -c 'f\"\"\"\\{(open:=str)}\"\"\"; open(\".env.example\")'",
        "python3 -c 'rf\"\\{(open:=str)}\"; open(\".env.example\")'",
        "python3 -c 'fr\"\\{(open:=str)}\"; open(\".env.example\")'",
        "python3 -c 'f\"\\\\{(open:=str)}\"; open(\".env.example\")'",
        "python3 -c 't\"\\{(open:=str)}\"; open(\".env.example\")'",
        "ruby -e '\"\\\\#{def open(p); p; end}\"; open(\".env.example\")'",
        "node -e '`\\\\${readFileSync = x}`; require(\"fs\").readFileSync(\".env.example\")'",
        // Finding #2 anti-bypass: unsafe continuations & raw strings MUST DENY
        "python3 -c 'print(open(\".env\\\n.production\").read())'",
        "python3 -c 'print(open(\".e\\\nnv\").read())'",
        "python3 -c 'print(open(\".env.example\\\n.production\").read())'",
        "python3 -c 'print(open(r\".env\\\n.example\").read())'",
        "python3 -c 'print(open(r\"\"\".env\\\n.example\"\"\").read())'",
        "python3 -c 'print(open(\".env\\x2eproduction\").read())'",
        "node -e 'require(\"fs\").readFileSync(\".env\\\n.production\")'",
        // Finding #3 anti-bypass: JS division after non-control `)` or object literal MUST DENY
        "node -e 'const x = (1 + 2) / readFileSync; require(\"fs\").readFileSync(\".env.example\")'",
        "node -e 'const x = (1 + 2) / readFileSync / 2; require(\"fs\").readFileSync(\".env.example\")'",
        "node -e 'const x = {a: 1} / readFileSync / 2; require(\"fs\").readFileSync(\".env.example\")'",
        "node -e 'const x = obj.if(true) / readFileSync / 2; require(\"fs\").readFileSync(\".env.example\")'",
        // Intentional fail-closed simple-read allowlist: complex inline syntax (continuations,
        // regex literals, escapes, triple quotes, control flow) fails closed rather than parsing
        // arbitrary Python/JS grammar.
        "python3 -c 'print(open(\".env\\\n.example\").read())'",
        "python3 -c 'print(open(\".env\\\r\n.example\").read())'",
        "python3 -c 'print(open(\"\"\".env\\\n.example\"\"\").read())'",
        "node -e 'require(\"fs\").readFileSync(\".env\\\n.example\")'",
        "node -e 'if (true) /open/.test(\"x\"); require(\"fs\").readFileSync(\".env.example\")'",
        "node -e 'while (false) /open/.test(\"x\"); require(\"fs\").readFileSync(\".env.example\")'",
        "node -e 'for (let i=0;i<0;i++) /open/.test(\"x\"); require(\"fs\").readFileSync(\".env.example\")'",
        "node -e 'if (false) {} /open/.test(\"x\"); require(\"fs\").readFileSync(\".env.example\")'",
        "node -e 'console.log(`\\${readFileSync}`); require(\"fs\").readFileSync(\".env.example\")'",
    ] {
        let (dec, reason) = ag_decision(&run_hook(
            &home,
            &ws,
            &["antigravity", "pre-tool-use"],
            &ag_cmd_payload(&ws, bad),
            &[],
        ))
        .unwrap_or_else(|| panic!("AG must deny R29 cmd: {bad:?}"));
        assert_eq!(dec, "deny", "AG expected deny for {bad:?}, reason={reason}");
        assert!(
            reason.contains("Policy guard"),
            "AG expected Policy guard for {bad:?}, reason={reason}"
        );

        let cx_reason = codex_deny_reason(&run_hook(
            &home,
            &ws,
            &["codex", "pre-tool-use"],
            &codex_cmd_payload(&ws, bad),
            &[],
        ))
        .unwrap_or_else(|| panic!("Codex must deny R29 cmd: {bad:?}"));
        assert!(
            cx_reason.contains("Policy guard"),
            "Codex expected Policy guard for {bad:?}, reason={cx_reason}"
        );
    }

    // Simple direct-read `.env.example` controls still ALLOW cleanly in both AG and Codex.
    for benign in [
        "cat .env.example",
        "python3 -c 'print(open(\".env.example\").read())'",
        "node -e 'require(\"fs\").readFileSync(\".env.example\")'",
    ] {
        assert!(
            ag_decision(&run_hook(
                &home,
                &ws,
                &["antigravity", "pre-tool-use"],
                &ag_cmd_payload(&ws, benign),
                &[],
            ))
            .is_none(),
            "AG falsely rejected benign R29 control: {benign:?}"
        );
        assert!(
            codex_deny_reason(&run_hook(
                &home,
                &ws,
                &["codex", "pre-tool-use"],
                &codex_cmd_payload(&ws, benign),
                &[],
            ))
            .is_none(),
            "Codex falsely rejected benign R29 control: {benign:?}"
        );
    }
}

#[test]
fn terra_r30_fail_closed_simple_inline_allowlist() {
    let td = non_temp_dir();
    let home = td.path().join("home");
    let ws = td.path().join("ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&ws).unwrap();

    // R30 JS lone-CR / U+2028 / U+2029 comment-terminated rebinding, Unicode continuations,
    // nested `open(open(...).name...)`, and complex inline syntax MUST DENY.
    for bad in [
        "node -e '// \r readFileSync = String; readFileSync(\".env.example\")'",
        "node -e '// \u{2028} readFileSync = String; readFileSync(\".env.example\")'",
        "node -e '// \u{2029} readFileSync = String; readFileSync(\".env.example\")'",
        "node -e 'require(\"fs\").readFileSync(\".env\\\u{2028}.production\")'",
        "node -e 'require(\"fs\").readFileSync(\".env\\\u{2029}.production\")'",
        "python3 -c 'print(open(open(\".env.example\").name.removesuffix(\".example\")).read())'",
        "node -e 'while (true) { break\n/open/.test(\"x\") } require(\"fs\").readFileSync(\".env.example\")'",
        "python3 -c 'print(open(\".env\\\n.example\").read())'",
    ] {
        let (dec, reason) = ag_decision(&run_hook(
            &home,
            &ws,
            &["antigravity", "pre-tool-use"],
            &ag_cmd_payload(&ws, bad),
            &[],
        ))
        .unwrap_or_else(|| panic!("AG must deny R30 cmd: {bad:?}"));
        assert_eq!(dec, "deny", "AG expected deny for {bad:?}, reason={reason}");
        assert!(
            reason.contains("Policy guard"),
            "AG expected Policy guard for {bad:?}, reason={reason}"
        );

        let cx_reason = codex_deny_reason(&run_hook(
            &home,
            &ws,
            &["codex", "pre-tool-use"],
            &codex_cmd_payload(&ws, bad),
            &[],
        ))
        .unwrap_or_else(|| panic!("Codex must deny R30 cmd: {bad:?}"));
        assert!(
            cx_reason.contains("Policy guard"),
            "Codex expected Policy guard for {bad:?}, reason={cx_reason}"
        );
    }

    // Simple direct-read `.env.{example,sample,template}` controls MUST ALLOW in both AG and Codex.
    for benign in [
        "python3 -c 'print(open(\".env.example\").read())'",
        "python3 -c 'open(\".env.example\", \"r\")'",
        "python3 -c 'open(\"dir/.env.example\")'",
        "python3 -c \"open('.env.sample')\"",
        "python3 -c 'open(\".env.template\")'",
        "python3 -c 'print(\"open\"); print(open(\".env.example\").read())'",
        "python3 -c 'print(\"def eval\"); print(open(\".env.example\").read())'",
        "node -e 'require(\"fs\").readFileSync(\".env.example\")'",
        "node -e 'require(\"fs\").readFileSync(`.env.example`)'",
        "node -e 'console.log(\"readFileSync\"); require(\"fs\").readFileSync(\".env.example\")'",
        "perl -e 'open(F, \".env.example\")'",
        "perl -e 'print \"open\"; open(F, \".env.example\")'",
    ] {
        assert!(
            ag_decision(&run_hook(
                &home,
                &ws,
                &["antigravity", "pre-tool-use"],
                &ag_cmd_payload(&ws, benign),
                &[],
            ))
            .is_none(),
            "AG falsely rejected simple-read R30 control: {benign:?}"
        );
        assert!(
            codex_deny_reason(&run_hook(
                &home,
                &ws,
                &["codex", "pre-tool-use"],
                &codex_cmd_payload(&ws, benign),
                &[],
            ))
            .is_none(),
            "Codex falsely rejected simple-read R30 control: {benign:?}"
        );
    }
}

#[test]
fn terra_r31_inline_slice_attached_interp_flags_and_grouped_f_clusters() {
    let td = non_temp_dir();
    let home = td.path().join("home");
    let ws = td.path().join("ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&ws).unwrap();

    // All 3 R31 P2 findings + siblings MUST DENY in both AG and Codex.
    for bad in [
        // Finding #1: Inline string slicing & prefix/suffix transforms around `.env` / `auth.json`
        "python3 -c 'print(open(\"x.env\"[1:]).read())'",
        "python3 -c 'print(open(\".envx\"[:-1]).read())'",
        "python3 -c 'print(open(\"xauth.json\"[1:]).read())'",
        "python3 -c 'print(open(\"auth.jsonx\"[:-1]).read())'",
        "python3 -c 'print(open(\"x.env\".lstrip(\"x\")).read())'",
        "python3 -c 'print(open(\".envx\".rstrip(\"x\")).read())'",
        "python3 -c 'print(open(\"x.envx\"[1:-1]).read())'",
        "node -e 'require(\"fs\").readFileSync(\"x.env\".slice(1))'",
        "node -e 'require(\"fs\").readFileSync(\".envx\".slice(0, 4))'",
        "python3 -c '# \"\nprint(open(\"x.env\"[1:]).read())\n# \"'",
        // Finding #2: Attached & clustered inline interpreter code flags
        "python3 -c'print(open(\".env\").read())'",
        "python3 -uc'print(open(\".env\").read())'",
        "node -e'require(\"fs\").readFileSync(\".env\")'",
        "node -p'require(\"fs\").readFileSync(\".env\")'",
        "node -pe'require(\"fs\").readFileSync(\".env\")'",
        "node --eval='require(\"fs\").readFileSync(\".env\")'",
        "node --eval 'require(\"fs\").readFileSync(\".env\")'",
        "perl -ne'open(F,\".env\")'",
        "perl -E'open(F,\".env\")'",
        "ruby -e'File.read(\".env\")'",
        "ruby -ne'File.read(\".env\")'",
        "php -r'file_get_contents(\".env\");'",
        "php -r 'file_get_contents(\".env\");'",
        // Finding #3: Grouped short-option `-f` clusters & jq file flags
        "grep -if.env pattern.txt",
        "grep -irf.en[v] pattern.txt",
        "grep -i'f'.en[v] pattern.txt",
        "grep -if .env pattern.txt",
        "grep -if\"$p\" pattern.txt",
        "rg -if.env foo",
        "sed -nf.env src/main.rs",
        "jq -rf.env a.json",
        "jq -ef.env a.json",
        "jq --rawfile x .env '.' a.json",
        "jq --slurpfile x .env '.' a.json",
        "jq --from-file=.env a.json",
    ] {
        let (dec, reason) = ag_decision(&run_hook(
            &home,
            &ws,
            &["antigravity", "pre-tool-use"],
            &ag_cmd_payload(&ws, bad),
            &[],
        ))
        .unwrap_or_else(|| panic!("AG must deny R31 cmd: {bad:?}"));
        assert_eq!(dec, "deny", "AG expected deny for {bad:?}, reason={reason}");
        assert!(
            reason.contains("Policy guard"),
            "AG expected Policy guard for {bad:?}, reason={reason}"
        );

        let cx_reason = codex_deny_reason(&run_hook(
            &home,
            &ws,
            &["codex", "pre-tool-use"],
            &codex_cmd_payload(&ws, bad),
            &[],
        ))
        .unwrap_or_else(|| panic!("Codex must deny R31 cmd: {bad:?}"));
        assert!(
            cx_reason.contains("Policy guard"),
            "Codex expected Policy guard for {bad:?}, reason={cx_reason}"
        );
    }

    // Benign controls across all 3 findings MUST ALLOW in both AG and Codex.
    for benign in [
        "python3 -c 'import os; print(os.environ.get(\"HOME\"))'",
        "node -e 'console.log(process.env.PATH)'",
        "python3 -c'print(open(\".env.example\").read())'",
        "python3 -uc'print(open(\".env.example\").read())'",
        "python3 -m http.server",
        "python3 -mfoo.client",
        "node --eval='require(\"fs\").readFileSync(\".env.example\")'",
        "php -r'file_get_contents(\".env.example\");'",
        "grep -iefoo src/main.rs",
        "grep -if.env.example src/main.rs",
        "grep -if'.en[v]' src/main.rs",
        "grep -m1 foo src/main.rs",
        "grep -m 1 foo src/main.rs",
        "sed -i.foo 's/a/b/' src/main.rs",
    ] {
        assert!(
            ag_decision(&run_hook(
                &home,
                &ws,
                &["antigravity", "pre-tool-use"],
                &ag_cmd_payload(&ws, benign),
                &[],
            ))
            .is_none(),
            "AG falsely rejected benign R31 control: {benign:?}"
        );
        assert!(
            codex_deny_reason(&run_hook(
                &home,
                &ws,
                &["codex", "pre-tool-use"],
                &codex_cmd_payload(&ws, benign),
                &[],
            ))
            .is_none(),
            "Codex falsely rejected benign R31 control: {benign:?}"
        );
    }
}

#[test]
fn terra_r32_sed_awk_scripts_gawk_include_eq_and_node_require_eq() {
    let td = non_temp_dir();
    let home = td.path().join("home");
    let ws = td.path().join("ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&ws).unwrap();

    // All 3 R32 P2 findings + separate & attached siblings MUST DENY in both AG and Codex.
    for bad in [
        // Finding #1: sed / awk / gawk / yq script arguments reading secrets
        "sed 'r .env' input.txt",
        "sed 'R .env' input.txt",
        "sed 'r.env' input.txt",
        "sed '1r.env' input.txt",
        "sed -e 'r .env' input.txt",
        "sed -e'r .env' input.txt",
        "sed -ne'r .env' input.txt",
        "sed --expression='r .env' input.txt",
        "sed --expression 'r .env' input.txt",
        "sed 'e cat .env' input.txt",
        "awk 'BEGIN { while ((getline l < \".env\") > 0) print l }'",
        "gawk --source='BEGIN { getline l < \".env\"; print l }'",
        "gawk --source 'BEGIN { getline l < \".env\"; print l }'",
        "gawk -e 'BEGIN { system(\"cat .env\") }'",
        "gawk -e'BEGIN { system(\"cat .env\") }'",
        "awk -v f=.env 'BEGIN { getline l < f; print l }'",
        "awk -vf=.env 'BEGIN { getline l < f; print l }'",
        "awk --assign=f=.env 'BEGIN { getline l < f; print l }'",
        "awk 'BEGIN { getline l < f; print l }' f=.env",
        "yq 'load(\".env\")' config.yaml",
        "yq eval 'load(\".env\")' config.yaml",
        // Finding #2: gawk --include= and other attached/separate file flags
        "gawk --include=.env 'BEGIN {}'",
        "gawk --include .env 'BEGIN {}'",
        "gawk -i.env 'BEGIN {}'",
        "gawk -i .env 'BEGIN {}'",
        "gawk --load=.env 'BEGIN {}'",
        "gawk -l.env 'BEGIN {}'",
        "gawk --exec=.env",
        "gawk -E.env",
        "sort --files0-from=.env",
        // Finding #3: node --require=... and attached/separate interpreter file/option flags
        "node --require=./.env -e '0'",
        "node --require ./.env -e '0'",
        "node -r./.env -e '0'",
        "node -r ./.env -e '0'",
        "node --import=./.env -e '0'",
        "node --env-file=.env -e '0'",
        "node --env-file ./.env -e '0'",
        "node --env-file-if-exists=.env -e '0'",
        "node --loader=./.env -e '0'",
        "bun --preload=./.env -e '0'",
        "bun -r./.env -e '0'",
        "deno --env-file=.env eval '0'",
        "ruby -r./.env -e '0'",
        "ruby -r ./.env -e '0'",
        "php -f./.env",
        "php --file=.env",
        "php -d auto_prepend_file=.env -r '0'",
        "php -dauto_prepend_file=.env -r '0'",
        "php --define=auto_prepend_file=.env -r '0'",
    ] {
        let (dec, reason) = ag_decision(&run_hook(
            &home,
            &ws,
            &["antigravity", "pre-tool-use"],
            &ag_cmd_payload(&ws, bad),
            &[],
        ))
        .unwrap_or_else(|| panic!("AG must deny R32 cmd: {bad:?}"));
        assert_eq!(dec, "deny", "AG expected deny for {bad:?}, reason={reason}");
        assert!(
            reason.contains("Policy guard"),
            "AG expected Policy guard for {bad:?}, reason={reason}"
        );

        let cx_reason = codex_deny_reason(&run_hook(
            &home,
            &ws,
            &["codex", "pre-tool-use"],
            &codex_cmd_payload(&ws, bad),
            &[],
        ))
        .unwrap_or_else(|| panic!("Codex must deny R32 cmd: {bad:?}"));
        assert!(
            cx_reason.contains("Policy guard"),
            "Codex expected Policy guard for {bad:?}, reason={cx_reason}"
        );
    }

    // Benign controls across all 3 findings MUST ALLOW in both AG and Codex.
    for benign in [
        "sed 's/foo/bar/g' src/main.rs",
        "sed 's/os.environ/x/g' src/main.rs",
        "awk '{print $1}' src/main.rs",
        "awk -v FS=: '{print $1}' src/main.rs",
        "grep '.env' src/main.rs",
        "grep --exclude=.env foo src/main.rs",
        "rg \"auth.json\" src/",
        "jq '.env' config.json",
        "yq '.foo' config.yaml",
        "yq eval '.foo' config.yaml",
        "node --require=dotenv/config -e '0'",
        "node -r dotenv/config -e '0'",
        "node -rdotenv/config -e '0'",
        "node --env-file=.env.example -e '0'",
        "php -d memory_limit=512M -r '0'",
        "python3 -m http.server",
    ] {
        assert!(
            ag_decision(&run_hook(
                &home,
                &ws,
                &["antigravity", "pre-tool-use"],
                &ag_cmd_payload(&ws, benign),
                &[],
            ))
            .is_none(),
            "AG falsely rejected benign R32 control: {benign:?}"
        );
        assert!(
            codex_deny_reason(&run_hook(
                &home,
                &ws,
                &["codex", "pre-tool-use"],
                &codex_cmd_payload(&ws, benign),
                &[],
            ))
            .is_none(),
            "Codex falsely rejected benign R32 control: {benign:?}"
        );
    }
}

#[test]
fn terra_r33_script_escapes_and_dash_prefixed_secret_paths() {
    let td = non_temp_dir();
    let home = td.path().join("home");
    let ws = td.path().join("ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&ws).unwrap();

    // Both R33 P2 findings + tight siblings MUST DENY in both AG and Codex.
    for bad in [
        // Finding #1: language-level string escapes and awk assignment escapes
        "awk 'BEGIN { while ((getline line < \"\\056env\") > 0) print line }'",
        "awk 'BEGIN { getline l < \"\\56env\"; print l }'",
        "awk 'BEGIN { getline l < \"\\x2eenv\"; print l }'",
        "gawk 'BEGIN { getline l < \"\\x2eenv\"; print l }'",
        "awk -v f='\\056env' 'BEGIN { getline l < f; print l }'",
        "awk -vf='\\056env' 'BEGIN { getline l < f; print l }'",
        "awk --assign f='\\x2eenv' 'BEGIN { getline l < f; print l }'",
        "awk --assign=f='\\056env' 'BEGIN { getline l < f; print l }'",
        "awk 'END { getline l < f; print l }' f='\\056env'",
        "python3 -c 'print(open(\"\\056env\").read())'",
        "python3 -c 'print(open(\"\\56env\").read())'",
        "python3 -c 'print(open(\"\\x2eenv\").read())'",
        "python3 -c 'print(open(\"\\u002eenv\").read())'",
        "python3 -c 'print(open(\"\\U0000002eenv\").read())'",
        "python3 -c 'print(open(\"\\N{FULL STOP}env\").read())'",
        "python3 -c 'print(open(\"\\N{LATIN SMALL LETTER A}uth.json\").read())'",
        "node -e 'require(\"fs\").readFileSync(\"\\u{2e}env\")'",
        "node -e 'require(\"fs\").readFileSync(\".\\env\")'",
        "node -e 'require(\"fs\").readFileSync(\"\\auth.json\")'",
        "perl -e 'open(F, \".en\\v\")'",
        "perl -e 'open(F, \"\\o{56}env\")'",
        "perl -e 'open(F, \"\\x{2e}env\")'",
        "perl -e 'open(F, \"\\N{U+2E}env\")'",
        "perl -e 'open(F, qq<\\056env>)'",
        "php -r 'file_get_contents(\"\\x2eenv\");'",
        "ruby -e 'File.read(\"\\u{2e 65 6e 76}\")'",
        "yq 'load(\"\\u002eenv\")' config.yaml",
        // Finding #2: dash-prefixed secret paths after `--`, in redirs, and in value flags
        "cat -- -/.env",
        "cat -n -- -/.env",
        "cat -- -/auth.json",
        "cat -- -/.env.production",
        "cat -- -/.en[v]",
        "cat < -/.env",
        "cat < '-/.env'",
        "cat < -/auth.json",
        "cat < -*/.env",
        "grep foo < -/.env",
        "grep pat -- -/.env",
        "grep -f -/.env file.txt",
        "grep -f-/.env file.txt",
        "grep --file -/.env file.txt",
        "grep --file=-/.env file.txt",
        "sed -f -/.env src/main.rs",
        "awk -f -/.env src/main.rs",
        "jq -f -/.env a.json",
        "sort --files0-from -/.env",
        "sort --files0-from=-/.env",
        "bat --config-file -/.env src/main.rs",
        "hexdump -f -/.env src/main.rs",
        "hexdump -f-/.env src/main.rs",
        "less -k -/.env src/main.rs",
        "less --lesskey-file -/.env src/main.rs",
        "node --require -/.env -e '0'",
        "node --env-file -/.env -e '0'",
        "node --import -/.env -e '0'",
        "bun --preload -/.env -e '0'",
        "deno --env-file -/.env eval '0'",
        "ruby -r -/.env -e '0'",
        "php --file -/.env",
        "php --define auto_prepend_file=-/.env -r '0'",
        "python3 -- -/.env",
    ] {
        let (dec, reason) = ag_decision(&run_hook(
            &home,
            &ws,
            &["antigravity", "pre-tool-use"],
            &ag_cmd_payload(&ws, bad),
            &[],
        ))
        .unwrap_or_else(|| panic!("AG must deny R33 cmd: {bad:?}"));
        assert_eq!(dec, "deny", "AG expected deny for {bad:?}, reason={reason}");
        assert!(
            reason.contains("Policy guard"),
            "AG expected Policy guard for {bad:?}, reason={reason}"
        );

        let cx_reason = codex_deny_reason(&run_hook(
            &home,
            &ws,
            &["codex", "pre-tool-use"],
            &codex_cmd_payload(&ws, bad),
            &[],
        ))
        .unwrap_or_else(|| panic!("Codex must deny R33 cmd: {bad:?}"));
        assert!(
            cx_reason.contains("Policy guard"),
            "Codex expected Policy guard for {bad:?}, reason={cx_reason}"
        );
    }

    // Benign controls across both findings MUST ALLOW cleanly in both AG and Codex.
    for benign in [
        "cat -- -/.env.example",
        "cat < -/.env.example",
        "grep --exclude=.env foo src/main.rs",
        "grep --exclude='*/.env' foo src/main.rs",
        "grep --exclude-dir=-/.env foo src/main.rs",
        "grep --exclude-dir -/.env foo src/main.rs",
        "rg -g '!*/.env' foo src/",
        "node --env-file -/.env.example -e '0'",
        "awk -v FS=\"\\t\" '{ print $1 }' src/main.rs",
        "awk '{ printf \"%s\\n\", $1 }' src/main.rs",
        "python3 -c 'import os; print(\"a\\\"b\", os.environ.get(\"HOME\"))'",
        "python3 -c \"import os; print('a' + \\\"b\\\", os.environ.get('HOME'))\"",
        "node -e \"console.log('don\\\\'t', process.env.PATH)\"",
        "python3 -c 'print(open(\".env.example\").read())'",
        "python3 -c 'print(open(\"-/.env.example\").read())'",
        "hexdump -e'1/1 \"%f\"' src/main.rs",
    ] {
        assert!(
            ag_decision(&run_hook(
                &home,
                &ws,
                &["antigravity", "pre-tool-use"],
                &ag_cmd_payload(&ws, benign),
                &[],
            ))
            .is_none(),
            "AG falsely rejected benign R33 control: {benign:?}"
        );
        assert!(
            codex_deny_reason(&run_hook(
                &home,
                &ws,
                &["codex", "pre-tool-use"],
                &codex_cmd_payload(&ws, benign),
                &[],
            ))
            .is_none(),
            "Codex falsely rejected benign R33 control: {benign:?}"
        );
    }
}

#[test]
fn terra_r34_file_bin_options_and_dash_paths() {
    let td = non_temp_dir();
    let home = td.path().join("home");
    let ws = td.path().join("ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&ws).unwrap();

    for bad in [
        "sort --random-source -/.env",
        "sort --random-source=-/.env",
        "sort --random-s -/.env",
        "sort --files0 -/.env",
        "sort --files0-from -/.env",
        "hexdump --format-file -/.env src/main.rs",
        "hexdump --format-f -/.env src/main.rs",
        "less -T -/.env src/main.rs",
        "less -T-/.env src/main.rs",
        "less --tag-file -/.env src/main.rs",
        "strings @-/.env",
        "strings @.env",
        "rg --in -/.env pat src/",
        "rg --in0 -/.env pat src/",
        "ag --path-to-ignore -/.env pat src/",
        "ag -p -/.env pat src/",
        "ag -p-/.env pat src/",
    ] {
        let (dec, reason) = ag_decision(&run_hook(
            &home,
            &ws,
            &["antigravity", "pre-tool-use"],
            &ag_cmd_payload(&ws, bad),
            &[],
        ))
        .unwrap_or_else(|| panic!("AG must deny R34 cmd: {bad:?}"));
        assert_eq!(dec, "deny", "AG expected deny for {bad:?}, reason={reason}");
        assert!(
            reason.contains("Policy guard"),
            "AG expected Policy guard for {bad:?}, reason={reason}"
        );

        let cx_reason = codex_deny_reason(&run_hook(
            &home,
            &ws,
            &["codex", "pre-tool-use"],
            &codex_cmd_payload(&ws, bad),
            &[],
        ))
        .unwrap_or_else(|| panic!("Codex must deny R34 cmd: {bad:?}"));
        assert!(
            cx_reason.contains("Policy guard"),
            "Codex expected Policy guard for {bad:?}, reason={cx_reason}"
        );
    }

    for benign in [
        "cat --number -/.env.example",
        "cat --number -- -/.env.example",
        "sort --random-source -/.env.example src/main.rs",
        "sort --random-s -/.env.example src/main.rs",
        "sort --files0-from -/.env.example",
        "hexdump --format-file -/.env.example src/main.rs",
        "less -T -/.env.example src/main.rs",
        "strings @.env.example",
        "strings @-/.env.example",
        "rg --in -/.env.example pat src/",
        "rg --in0 -/.env.example pat src/",
        "ag --path-to-ignore -/.env.example pat src/",
        "ag -p -/.env.example pat src/",
    ] {
        assert!(
            ag_decision(&run_hook(
                &home,
                &ws,
                &["antigravity", "pre-tool-use"],
                &ag_cmd_payload(&ws, benign),
                &[],
            ))
            .is_none(),
            "AG falsely rejected benign R34 control: {benign:?}"
        );
        assert!(
            codex_deny_reason(&run_hook(
                &home,
                &ws,
                &["codex", "pre-tool-use"],
                &codex_cmd_payload(&ws, benign),
                &[],
            ))
            .is_none(),
            "Codex falsely rejected benign R34 control: {benign:?}"
        );
    }
}

#[test]
fn terra_r39_benign_inline_expressions_and_comments_allow() {
    let td = non_temp_dir();
    let home = td.path().join("home");
    let ws = td.path().join("ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&ws).unwrap();

    for benign in [
        "python3 -c 'print((\"hello\")); open(\".env.example\")'",
        "python3 -c 'print(\"hi \" \"there\"); open(\".env.example\")'",
        "python3 -c '\".\"\n\"env\"'",
        "python3 -c 'print(\"(\")\n\".\"\n\"env\"'",
        "python3 -c \"print(\\\"{'.'}env\\\")\"",
        "node -e 'console.log(\"hello\"); // ${\".\"}env'",
        "node -e 'console.log(\"hello\"); // \".\" + \"env\"'",
        "ruby -e 'puts \"hi\"; # #{\".\"}env'",
        "python3 -c \"print('{\\\".\\\" + \\\"env\\\"}')\"",
        "python3 -c \"print('{\\\".\\\" + \\\"env\\\"}') # eval\"",
        "node -e 'if(true){} /\".\" + \"env\"/.test(\"x\")'",
        "node -e 'console.log(process.env.PATH)'",
        "python3 -c 'import os; print(\"a\\nb\", os.environ.get(\"HOME\"))'",
    ] {
        assert!(
            ag_decision(&run_hook(
                &home,
                &ws,
                &["antigravity", "pre-tool-use"],
                &ag_cmd_payload(&ws, benign),
                &[],
            ))
            .is_none(),
            "AG falsely rejected benign R39 control: {benign:?}"
        );
        assert!(
            codex_deny_reason(&run_hook(
                &home,
                &ws,
                &["codex", "pre-tool-use"],
                &codex_cmd_payload(&ws, benign),
                &[],
            ))
            .is_none(),
            "Codex falsely rejected benign R39 control: {benign:?}"
        );
    }
}

#[test]
fn terra_r40_escape_parity_and_less_pattern_flag() {
    let td = non_temp_dir();
    let home = td.path().join("home");
    let ws = td.path().join("ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&ws).unwrap();

    // Benign ALLOW controls across both R40 findings MUST ALLOW in both AG and Codex.
    for benign in [
        r#"python3 -c 'print("\\x2eenv")'"#,
        r#"python3 -c 'print("\\056env")'"#,
        r#"python3 -c 'print("\\\\\\x2eenv")'"#,
        r#"python3 -c 'print("\x5cx2eenv")'"#,
        r#"python3 -c 'print("a\\\\"); x = os.env_x'"#,
        r#"node -e 'console.log("\\u002eenv")'"#,
        r#"awk -v p='\\056env' 'BEGIN { print p }'"#,
        r#"less -p '.env' README.md"#,
        r#"less -p'.env' README.md"#,
        r#"less -Np '.env' README.md"#,
        r#"less -P '.env' README.md"#,
        r#"less -t '.env' README.md"#,
        r#"less -p -/.env README.md"#,
        r#"less --pattern '.env' README.md"#,
        r#"less --pattern='.env' README.md"#,
        r#"hexdump -e '.env' README.md"#,
        r#"hexdump --format '.env' README.md"#,
        r#"hexdump --format='.env' README.md"#,
    ] {
        assert!(
            ag_decision(&run_hook(
                &home,
                &ws,
                &["antigravity", "pre-tool-use"],
                &ag_cmd_payload(&ws, benign),
                &[],
            ))
            .is_none(),
            "AG falsely rejected benign R40 control: {benign:?}"
        );
        assert!(
            codex_deny_reason(&run_hook(
                &home,
                &ws,
                &["codex", "pre-tool-use"],
                &codex_cmd_payload(&ws, benign),
                &[],
            ))
            .is_none(),
            "Codex falsely rejected benign R40 control: {benign:?}"
        );
    }

    // Must-DENY controls MUST DENY with "Policy guard" in both AG and Codex.
    for bad in [
        r#"python3 -c 'print(open("\x2eenv").read())'"#,
        r#"python3 -c 'print(open("\\\x2eenv").read())'"#,
        r#"less -p '.env' .env"#,
        r#"less -p .env* README.md"#,
        r#"shopt -s dotglob && less -p *.env README.md"#,
        r#"less -p $PAT README.md"#,
        r#"less -p -/.env -- -/.env"#,
        r#"less --pattern '.env' .env"#,
        r#"less --pattern .env* README.md"#,
        r#"shopt -s dotglob && less --pattern *.env README.md"#,
        r#"less --pattern $PAT README.md"#,
        r#"less --tag-file .env README.md"#,
        r#"less --tag-file=.env README.md"#,
        r#"hexdump -e '.env' .env"#,
        r#"hexdump -e .env* README.md"#,
        r#"shopt -s dotglob && hexdump -e *.env README.md"#,
        r#"hexdump --format-file .env README.md"#,
    ] {
        let (dec, reason) = ag_decision(&run_hook(
            &home,
            &ws,
            &["antigravity", "pre-tool-use"],
            &ag_cmd_payload(&ws, bad),
            &[],
        ))
        .unwrap_or_else(|| panic!("AG must deny R40 cmd: {bad:?}"));
        assert_eq!(dec, "deny", "AG expected deny for {bad:?}, reason={reason}");
        assert!(
            reason.contains("Policy guard"),
            "AG expected Policy guard for {bad:?}, reason={reason}"
        );

        let cx_reason = codex_deny_reason(&run_hook(
            &home,
            &ws,
            &["codex", "pre-tool-use"],
            &codex_cmd_payload(&ws, bad),
            &[],
        ))
        .unwrap_or_else(|| panic!("Codex must deny R40 cmd: {bad:?}"));
        assert!(
            cx_reason.contains("Policy guard"),
            "Codex expected Policy guard for {bad:?}, reason={cx_reason}"
        );
    }
}

#[test]
fn terra_r41_escaped_templates_and_python_raw_strings() {
    let td = non_temp_dir();
    let home = td.path().join("home");
    let ws = td.path().join("ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&ws).unwrap();

    // Benign ALLOW controls across both R41 findings MUST ALLOW in both AG and Codex.
    for benign in [
        r#"python3 -c 'open("\x2eenv.example").read()'"#,
        r#"python3 -c 'print(open("\056env.example").read())'"#,
        r#"python3 -c 'open("\x2eenv.sample").read()'"#,
        r#"python3 -c 'open("\x2eenv.template").read()'"#,
        "python3 -c 'open(\".\\\nenv.example\").read()'",
        r#"node -e 'require("fs").readFileSync("\u{2e}env.example")'"#,
        r#"php -r 'file_get_contents("\x2eenv.example");'"#,
        r#"python3 -c 'print(r"\x2eenv")'"#,
        r#"python3 -c "print(r'\x2eenv')""#,
        r#"python3 -c 'print(R"\056env")'"#,
        r#"python3 -c 'print(rb"\x2eenv")'"#,
        r#"python3 -c 'print(br"\u002eenv")'"#,
        r#"python3 -c 'print(r"""\x2eenv""")'"#,
        r#"python3 -c 'print(fr"\x2eenv")'"#,
        r#"python3 -c 'print(f"hi {name}"); print(r"\x2eenv")'"#,
        r##"python3 -c 's = "#"; print(r"\x2eenv")'"##,
        r#"python3 -c 'print(r"a\"b\x2eenv")'"#,
        r#"python3 -c '# \x2eenv'"#,
    ] {
        assert!(
            ag_decision(&run_hook(
                &home,
                &ws,
                &["antigravity", "pre-tool-use"],
                &ag_cmd_payload(&ws, benign),
                &[],
            ))
            .is_none(),
            "AG falsely rejected benign R41 control: {benign:?}"
        );
        assert!(
            codex_deny_reason(&run_hook(
                &home,
                &ws,
                &["codex", "pre-tool-use"],
                &codex_cmd_payload(&ws, benign),
                &[],
            ))
            .is_none(),
            "Codex falsely rejected benign R41 control: {benign:?}"
        );
    }

    // Must-DENY controls MUST DENY with "Policy guard" in both AG and Codex.
    for bad in [
        r#"python3 -c 'open("\x2eenv").read()'"#,
        r#"python3 -c 'open("\x2eenv.example"[:4]).read()'"#,
        r#"python3 -c 'open("\x2eenv.example".replace(".example", "")).read()'"#,
        r#"python3 -c 'open("\x2eenv.example\x00").read()'"#,
        "python3 -c 'open(\".\\\nenv\").read()'",
        r#"python3 -c 'print(r"\x2eenv" + "\x2eenv")'"#,
        r#"python3 -c 'print(r"a\"b"); open("\x2eenv")'"#,
        r#"python3 -c 'print(r"a\\"); open("\x2eenv")'"#,
        r#"python3 -c 'print(r"""a\"""" + open("\x2eenv").read())'"#,
        "python3 -c '# r\"\"\"\nopen(\"\\x2eenv\")\n\"\"\"'",
        "python3 -c '# comment \\\nopen(\"\\x2eenv\")'",
        r##"python3 -c 'print(f"{"#"}" + open("\x2eenv").read())'"##,
        r#"python3 -c "print(fr'{open(\"\\x2eenv\").read()}')""#,
        r#"python3 -c "print(fr'\\{open(\"\\x2eenv\").read()}')""#,
        r#"python3 -c "print(fr'\{open(\"\\x2eenv\").read()}')""#,
        r#"python3 -c 'print(True or"\x2eenv")'"#,
        r#"python3 -c 'print(r"unclosed\x2eenv'"#,
        r#"python3 -c 'print(r".env")'"#,
        r#"python3 -c 'print(u"\u002eenv")'"#,
    ] {
        let (dec, reason) = ag_decision(&run_hook(
            &home,
            &ws,
            &["antigravity", "pre-tool-use"],
            &ag_cmd_payload(&ws, bad),
            &[],
        ))
        .unwrap_or_else(|| panic!("AG must deny R41 cmd: {bad:?}"));
        assert_eq!(dec, "deny", "AG expected deny for {bad:?}, reason={reason}");
        assert!(
            reason.contains("Policy guard"),
            "AG expected Policy guard for {bad:?}, reason={reason}"
        );

        let cx_reason = codex_deny_reason(&run_hook(
            &home,
            &ws,
            &["codex", "pre-tool-use"],
            &codex_cmd_payload(&ws, bad),
            &[],
        ))
        .unwrap_or_else(|| panic!("Codex must deny R41 cmd: {bad:?}"));
        assert!(
            cx_reason.contains("Policy guard"),
            "Codex expected Policy guard for {bad:?}, reason={cx_reason}"
        );
    }
}

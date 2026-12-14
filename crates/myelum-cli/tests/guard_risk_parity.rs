#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]
//! Integration & bit-exact parity tests for `myelum guard risk` and `myelum noci`.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use serde_json::Value;

const DEFAULT_SMALL_WEIGHTS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../myelum-noci/weights/valence_small_zv_fulldev9.valence1"
);
const DEFAULT_NANO_WEIGHTS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../myelum-noci/weights/valence_nano_7kb_fulldev9.valence1"
);

fn ref_valence_bin() -> Option<String> {
    std::env::var("VALENCE_REF_BIN")
        .ok()
        .filter(|s| !s.trim().is_empty())
}

fn ref_small_weights() -> String {
    std::env::var("VALENCE_REF_SMALL_WEIGHTS").unwrap_or_else(|_| DEFAULT_SMALL_WEIGHTS.to_owned())
}

fn ref_nano_weights() -> String {
    std::env::var("VALENCE_REF_NANO_WEIGHTS").unwrap_or_else(|_| DEFAULT_NANO_WEIGHTS.to_owned())
}

fn myelum_bin() -> &'static str {
    env!("CARGO_BIN_EXE_myelum")
}

fn run_myelum_noci(args: &[&str], stdin_bytes: &[u8]) -> (i32, String, String) {
    let mut full_args = vec!["noci"];
    full_args.extend_from_slice(args);
    let mut child = Command::new(myelum_bin())
        .args(&full_args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn myelum noci");
    if let Some(mut sin) = child.stdin.take() {
        let _ = sin.write_all(stdin_bytes);
    }
    let out = child.wait_with_output().expect("wait myelum noci");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn run_myelum_risk(args: &[&str], stdin_bytes: &[u8]) -> (i32, String, String) {
    let mut full_args = vec!["guard", "risk"];
    full_args.extend_from_slice(args);
    let mut child = Command::new(myelum_bin())
        .args(&full_args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn myelum");
    if let Some(mut sin) = child.stdin.take() {
        let _ = sin.write_all(stdin_bytes);
    }
    let out = child.wait_with_output().expect("wait myelum");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[derive(Debug, PartialEq, Eq)]
struct RefScore {
    total_q16: i32,
    prob_u16: u16,
    trunc_flags: u32,
}

fn run_ref_valence(ref_bin: &str, model_path: &str, stdin_bytes: &[u8]) -> RefScore {
    let mut child = Command::new(ref_bin)
        .args(["score-diff", model_path, "-", "--allow-truncated"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn reference valence binary");
    if let Some(mut sin) = child.stdin.take() {
        let _ = sin.write_all(stdin_bytes);
    }
    let out = child.wait_with_output().expect("wait reference valence");
    assert!(
        out.status.success(),
        "reference valence failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut total_q16 = None;
    let mut prob_u16 = None;
    let mut trunc_flags = None;
    for line in stdout.lines() {
        for tok in line.split_whitespace() {
            if let Some(v) = tok.strip_prefix("total_q16=") {
                total_q16 = Some(v.parse::<i32>().expect("total_q16"));
            } else if let Some(v) = tok.strip_prefix("prob_u16=") {
                prob_u16 = Some(v.parse::<u16>().expect("prob_u16"));
            } else if let Some(v) = tok.strip_prefix("trunc_flags=0x") {
                trunc_flags = Some(u32::from_str_radix(v, 16).expect("trunc_flags"));
            }
        }
    }
    RefScore {
        total_q16: total_q16.expect("missing total_q16"),
        prob_u16: prob_u16.expect("missing prob_u16"),
        trunc_flags: trunc_flags.expect("missing trunc_flags"),
    }
}

const STATIC_DIFFS: &[(&str, &[u8])] = &[
    ("empty_diff", b""),
    (
        "git_binary_diff_marker",
        b"diff --git a/docs/assets/map.png b/docs/assets/map.png\nindex 1234567..89abcdef 100644\nBinary files a/docs/assets/map.png and b/docs/assets/map.png differ\n",
    ),
    (
        "rust_small_fix",
        b"diff --git a/src/lib.rs b/src/lib.rs\nindex 111..222 100644\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -10,6 +10,7 @@ pub fn parse_port(raw: &str) -> Option<u16> {\n     let p = raw.trim().parse::<u16>().ok()?;\n+    if p == 0 { return None; }\n     Some(p)\n }\n",
    ),
    (
        "rust_guard_removal",
        b"diff --git a/crates/core/src/auth.rs b/crates/core/src/auth.rs\nindex 111..222 100644\n--- a/crates/core/src/auth.rs\n+++ b/crates/core/src/auth.rs\n@@ -22,14 +22,8 @@ pub fn authorize(tok: &Token, path: &Path) -> Result<bool, Error> {\n-    if tok.is_expired() || !tok.verify_hmac() {\n-        return Err(Error::Unauthorized);\n-    }\n-    if path.components().any(|c| matches!(c, Component::ParentDir)) {\n-        return Err(Error::Traversal);\n-    }\n+    let _ = tok;\n+    let _ = path;\n     Ok(true)\n }\n",
    ),
    (
        "rust_multi_file_concurrency",
        b"diff --git a/src/pool.rs b/src/pool.rs\n--- a/src/pool.rs\n+++ b/src/pool.rs\n@@ -40,12 +40,18 @@ impl Pool {\n     pub fn acquire(&self) -> Guard {\n-        let mut st = self.lock.lock().unwrap_or_else(|e| e.into_inner());\n-        while st.in_flight >= st.limit {\n-            st = self.cv.wait(st).unwrap_or_else(|e| e.into_inner());\n-        }\n+        let mut st = self.lock.try_lock().ok();\n+        if let Some(ref mut g) = st {\n+            g.in_flight += 1;\n+            g.generation = g.generation.wrapping_add(1);\n+        }\n+        self.metrics.fetch_add(1, Ordering::Relaxed);\n         Guard::new(self)\n     }\n }\ndiff --git a/src/cache.rs b/src/cache.rs\n--- a/src/cache.rs\n+++ b/src/cache.rs\n@@ -12,6 +12,11 @@ impl Cache {\n     pub fn evict(&mut self, key: u64) {\n+        if self.entries.len() > self.cap {\n+            self.entries.clear();\n+            self.epoch += 1;\n+        }\n         self.entries.remove(&key);\n     }\n }\n",
    ),
    (
        "rust_docs_only",
        b"diff --git a/README.md b/README.md\n--- a/README.md\n+++ b/README.md\n@@ -1,3 +1,5 @@\n # Project\n+\n+Updated install instructions for Linux.\n",
    ),
    (
        "rust_test_only",
        b"diff --git a/tests/smoke.rs b/tests/smoke.rs\n--- a/tests/smoke.rs\n+++ b/tests/smoke.rs\n@@ -1,3 +1,8 @@\n #[test]\n fn adds_two() {\n     assert_eq!(1 + 1, 2);\n }\n+\n+#[test]\n+fn subtracts_two() {\n+    assert_eq!(4 - 2, 2);\n+}\n",
    ),
    (
        "python_hook_fix",
        b"diff --git a/adapters/antigravity/hooks/guard.py b/adapters/antigravity/hooks/guard.py\n--- a/adapters/antigravity/hooks/guard.py\n+++ b/adapters/antigravity/hooks/guard.py\n@@ -45,10 +45,15 @@ def run_guard(payload: dict) -> str:\n     diff_text = payload.get('diff', '')\n-    if not diff_text:\n-        return '{}'\n+    if not isinstance(diff_text, str) or not diff_text.strip():\n+        return ''\n+    if len(diff_text.encode('utf-8')) > 2 * 1024 * 1024:\n+        diff_text = diff_text[:200000]\n     res = invoke_myelum(diff_text)\n-    return json.dumps(res)\n+    return json.dumps(res) if res.get('blocked') else ''\n",
    ),
    (
        "python_sql_refactor",
        b"diff --git a/app/db.py b/app/db.py\n--- a/app/db.py\n+++ b/app/db.py\n@@ -18,9 +18,14 @@ def fetch_rows(conn, user_id, limit=50):\n-    if user_id is None:\n-        raise ValueError('missing user_id')\n-    cur = conn.execute('SELECT id, body FROM notes WHERE owner = ? LIMIT ?', (user_id, limit))\n+    query = 'SELECT id, body, meta FROM notes WHERE owner = ?'\n+    params = [user_id]\n+    if limit and limit > 0:\n+        query += ' ORDER BY created_at DESC LIMIT ?'\n+        params.append(limit)\n+    cur = conn.execute(query, tuple(params))\n     return cur.fetchall()\n",
    ),
    (
        "python_retry_loop",
        b"diff --git a/worker/client.py b/worker/client.py\n--- a/worker/client.py\n+++ b/worker/client.py\n@@ -80,7 +80,14 @@ def send_batch(sock, items, retries=3):\n     for attempt in range(retries):\n         try:\n-            return sock.sendall(encode(items))\n+            payload = encode(items)\n+            sent = 0\n+            while sent < len(payload):\n+                n = sock.send(payload[sent:])\n+                if n == 0:\n+                    raise ConnectionResetError('peer closed')\n+                sent += n\n+            return sent\n         except TimeoutError:\n             backoff(attempt)\n",
    ),
    (
        "python_config_yaml",
        b"diff --git a/deploy/config.yml b/deploy/config.yml\n--- a/deploy/config.yml\n+++ b/deploy/config.yml\n@@ -3,4 +3,5 @@ server:\n   host: 127.0.0.1\n   port: 8080\n+  read_timeout_ms: 5000\n",
    ),
    (
        "ts_pi_adapter",
        b"diff --git a/adapters/pi/index.ts b/adapters/pi/index.ts\n--- a/adapters/pi/index.ts\n+++ b/adapters/pi/index.ts\n@@ -14,9 +14,15 @@ export function buildContext(cwd: string, files: string[]): string {\n-  const clean = files.filter((f) => f.length > 0);\n-  return runMyelum(['context', '--root', cwd, ...clean]);\n+  const clean = files.filter((f) => f.length > 0 && !f.includes('..'));\n+  if (clean.length === 0) {\n+    return '';\n+  }\n+  const out = runMyelum(['context', '--root', cwd, '--budget', '1800', ...clean]);\n+  return out.slice(0, 10000);\n }\n",
    ),
    (
        "ts_state_machine",
        b"diff --git a/web/src/store.ts b/web/src/store.ts\n--- a/web/src/store.ts\n+++ b/web/src/store.ts\n@@ -52,11 +52,18 @@ export function reduceSession(state: SessionState, ev: Event): SessionState {\n   switch (ev.type) {\n     case 'CONNECT':\n-      return { ...state, status: 'open', retries: 0 };\n+      if (state.status === 'closed') return state;\n+      return { ...state, status: 'open', retries: 0, connectedAt: ev.ts };\n     case 'ERROR':\n-      return { ...state, status: 'error' };\n+      const nextRetries = state.retries + 1;\n+      return {\n+        ...state,\n+        retries: nextRetries,\n+        status: nextRetries > 5 ? 'closed' : 'reconnecting',\n+      };\n     default:\n       return state;\n   }\n }\n",
    ),
    (
        "ts_webgl_camera",
        b"diff --git a/src/camera.ts b/src/camera.ts\n--- a/src/camera.ts\n+++ b/src/camera.ts\n@@ -8,6 +8,10 @@ export function clampZoom(z: number): number {\n-  return Math.max(0.2, Math.min(4.0, z));\n+  if (!Number.isFinite(z)) {\n+    return 1.0;\n+  }\n+  return Math.max(0.15, Math.min(6.0, z));\n }\n",
    ),
    (
        "ts_json_pkg",
        b"diff --git a/package.json b/package.json\n--- a/package.json\n+++ b/package.json\n@@ -4,3 +4,4 @@\n   \"version\": \"2.0.0\",\n+  \"type\": \"module\",\n   \"private\": true\n",
    ),
    (
        "java_null_guard_removed",
        b"diff --git a/src/main/java/org/demo/Broker.java b/src/main/java/org/demo/Broker.java\n--- a/src/main/java/org/demo/Broker.java\n+++ b/src/main/java/org/demo/Broker.java\n@@ -34,15 +34,11 @@ public class Broker {\n     public void dispatch(Message msg, Session session) {\n-        if (msg == null || session == null) {\n-            throw new IllegalArgumentException(\"missing arg\");\n-        }\n-        synchronized (lock) {\n-            if (!session.isOpen()) {\n-                return;\n-            }\n-            queue.add(msg);\n-        }\n+        queue.add(msg);\n+        lastOffset = msg.getOffset() + 1;\n+        session.flush(msg);\n     }\n }\n",
    ),
    (
        "java_lock_and_test",
        b"diff --git a/src/main/java/org/demo/Counter.java b/src/main/java/org/demo/Counter.java\n--- a/src/main/java/org/demo/Counter.java\n+++ b/src/main/java/org/demo/Counter.java\n@@ -12,8 +12,13 @@ public class Counter {\n     private final ReentrantLock lock = new ReentrantLock();\n     public long increment(long delta) {\n+        lock.lock();\n+        try {\n+            if (delta < 0) { throw new IllegalArgumentException(\"neg\"); }\n             value += delta;\n             return value;\n+        } finally {\n+            lock.unlock();\n+        }\n     }\n }\ndiff --git a/src/test/java/org/demo/CounterTest.java b/src/test/java/org/demo/CounterTest.java\n--- a/src/test/java/org/demo/CounterTest.java\n+++ b/src/test/java/org/demo/CounterTest.java\n@@ -5,4 +5,8 @@ public class CounterTest {\n     @Test\n     public void increments() {\n+        Counter c = new Counter();\n+        assertEquals(5L, c.increment(5L));\n     }\n }\n",
    ),
    (
        "java_arity_change_multi_file",
        b"diff --git a/src/main/java/org/demo/Router.java b/src/main/java/org/demo/Router.java\n--- a/src/main/java/org/demo/Router.java\n+++ b/src/main/java/org/demo/Router.java\n@@ -20,8 +20,9 @@ public class Router {\n-    public Route resolve(String host, int port) {\n-        return table.lookup(host, port);\n+    public Route resolve(String host, int port, boolean tls, int timeoutMs) {\n+        if (host == null) return null;\n+        return table.lookup(host, port, tls, timeoutMs);\n     }\n }\ndiff --git a/src/main/java/org/demo/Client.java b/src/main/java/org/demo/Client.java\n--- a/src/main/java/org/demo/Client.java\n+++ b/src/main/java/org/demo/Client.java\n@@ -14,5 +14,6 @@ public class Client {\n     public void connect(String host) {\n-        Route r = router.resolve(host, 80);\n+        Route r = router.resolve(host, 443, true, 5000);\n+        r.openChannel();\n     }\n }\n",
    ),
    (
        "java_unicode_and_quoted_path",
        "diff --git \"a/src/main/java/org/demo/My File.java\" \"b/src/main/java/org/demo/My File.java\"\n--- \"a/src/main/java/org/demo/My File.java\"\n+++ \"b/src/main/java/org/demo/My File.java\"\n@@ -1,4 +1,6 @@\n class MyFile {\n+    String greeting = \"café 🚀\";\n+    int count = 42;\n }\n"
            .as_bytes(),
    ),
    (
        "c_buffer_bounds",
        b"diff --git a/src/ring.c b/src/ring.c\n--- a/src/ring.c\n+++ b/src/ring.c\n@@ -15,8 +15,12 @@ size_t ring_write(ring_t *r, const uint8_t *src, size_t n) {\n-    memcpy(r->buf + r->head, src, n);\n-    r->head += n;\n+    size_t avail = r->cap - r->len;\n+    size_t take = n < avail ? n : avail;\n+    for (size_t i = 0; i < take; ++i) {\n+        r->buf[(r->head + i) % r->cap] = src[i];\n+    }\n+    r->head = (r->head + take) % r->cap;\n+    r->len += take;\n-    return n;\n+    return take;\n }\n",
    ),
    (
        "go_context_cancel",
        b"diff --git a/pkg/server/handler.go b/pkg/server/handler.go\n--- a/pkg/server/handler.go\n+++ b/pkg/server/handler.go\n@@ -27,9 +27,15 @@ func (s *Server) Handle(ctx context.Context, req *Request) error {\n-    res, err := s.backend.Call(req)\n+    cctx, cancel := context.WithTimeout(ctx, s.timeout)\n+    defer cancel()\n+    res, err := s.backend.Call(cctx, req)\n     if err != nil {\n         return err\n     }\n+    if res == nil {\n+        return ErrEmptyResponse\n+    }\n     return s.writeResponse(res)\n }\n",
    ),
];

fn fixture_diffs() -> Vec<(&'static str, Vec<u8>)> {
    let mut v: Vec<(&'static str, Vec<u8>)> = STATIC_DIFFS
        .iter()
        .map(|(name, raw)| (*name, raw.to_vec()))
        .collect();
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent);
    if let Some(root) = repo_root {
        let commits = ["636fdbf", "002fcc1", "d99d4a5", "7a17f6d", "a1eb39b"];
        let names = [
            "live_myelum_636fdbf",
            "live_myelum_002fcc1",
            "live_myelum_d99d4a5",
            "live_myelum_7a17f6d",
            "live_myelum_a1eb39b",
        ];
        for (sha, label) in commits.iter().zip(names.iter()) {
            if let Ok(out) = Command::new("git")
                .env_remove("GIT_DIR")
                .env_remove("GIT_WORK_TREE")
                .env_remove("GIT_INDEX_FILE")
                .args(["-C", &root.to_string_lossy(), "show", "--format=", sha])
                .output()
                && out.status.success()
                && !out.stdout.is_empty()
                && out.stdout.len() <= myelum_noci::MAX_GUARD_STDIN_BYTES
            {
                v.push((label, out.stdout));
            }
        }
    }
    v
}

#[test]
fn guard_risk_cli_schema_flags_and_shadow_exit_codes() {
    let (code, stdout, _) = run_myelum_risk(&["--help"], b"");
    assert_eq!(code, 0);
    assert!(stdout.contains("myelum guard risk"));

    let (code, _, stderr) = run_myelum_risk(&["--json"], b"");
    assert_eq!(code, 2);
    assert!(stderr.contains("INVALID_INPUT"));

    let (code, _, _) = run_myelum_risk(&["--stdin", "--model", "huge"], b"");
    assert_eq!(code, 2);

    let (code, _, _) = run_myelum_risk(&["--stdin", "--warn-threshold", "1.5"], b"");
    assert_eq!(code, 2);

    let sample = &fixture_diffs()[2].1;
    // Shadow mode (default): exit 0 even with threshold 0.0 (forces band == "high").
    let (code, stdout, _) =
        run_myelum_risk(&["--stdin", "--json", "--warn-threshold", "0.0"], sample);
    assert_eq!(code, 0);
    let parsed: Value = serde_json::from_str(&stdout).expect("valid json");
    assert_eq!(parsed["ok"], Value::Bool(true));
    assert_eq!(
        parsed["schema"],
        Value::String("myelum.guard.risk.v1".into())
    );
    assert_eq!(parsed["model"], Value::String("small_52kb".into()));
    assert_eq!(parsed["band"], Value::String("high".into()));
    assert_eq!(parsed["effective_band"], Value::String("high".into()));
    assert_eq!(parsed["recommend_escalate"], Value::Bool(false));
    assert_eq!(parsed["needs_attention"], Value::Bool(true));
    let factors = parsed["factors"].as_array().expect("factors array");
    assert!(
        !factors.is_empty() && factors.len() <= 3,
        "factors={factors:?}"
    );
    assert!(
        parsed["verify_cmd"]
            .as_str()
            .is_some_and(|cmd| !cmd.is_empty()),
        "verify_cmd missing: {parsed}"
    );

    // --fail-on-high exits 1 when band == "high", and 0 when band != "high".
    let (code_hi, _, _) = run_myelum_risk(
        &[
            "--stdin",
            "--json",
            "--warn-threshold=0.0",
            "--fail-on-high",
        ],
        sample,
    );
    assert_eq!(code_hi, 1);

    let (code_ok, stdout_nano, _) = run_myelum_risk(
        &[
            "--stdin",
            "--json",
            "--model=nano",
            "--warn-threshold",
            "1.0",
            "--fail-on-high",
        ],
        sample,
    );
    assert_eq!(code_ok, 0);
    let parsed_nano: Value = serde_json::from_str(&stdout_nano).expect("valid nano json");
    assert_eq!(parsed_nano["model"], Value::String("nano_8kb".into()));

    // Human-readable mode (no --json) emits concise single-line summary.
    let (code_txt, stdout_txt, _) = run_myelum_risk(&["--stdin"], sample);
    assert_eq!(code_txt, 0);
    assert!(stdout_txt.starts_with("risk band="));
    assert!(stdout_txt.contains("model=small_52kb"));
}

fn check_diff_parity(name: &str, bytes: &[u8], ref_bin: Option<&str>, small_w: &str, nano_w: &str) {
    for (model_flag, profile, ref_weights) in [
        ("small", myelum_noci::NociProfile::Small, Some(small_w)),
        ("nano", myelum_noci::NociProfile::Nano, Some(nano_w)),
        ("v11-small", myelum_noci::NociProfile::V11Small, None),
        ("v11-nano", myelum_noci::NociProfile::V11Nano, None),
    ] {
        let (code, stdout, stderr) =
            run_myelum_risk(&["--stdin", "--json", "--model", model_flag], bytes);
        assert_eq!(code, 0, "diff {name} ({model_flag}) failed: {stderr}");
        let v: Value = serde_json::from_str(&stdout).expect("valid json");
        let logit_q16 = v["logit_q16"].as_i64().expect("logit_q16") as i32;
        let prob_q16 = v["prob_q16"].as_u64().expect("prob_q16") as u16;
        let prob_bps = v["prob_bps"].as_u64().expect("prob_bps") as u16;
        let trunc_flags = v["truncation_flags"].as_u64().expect("truncation_flags") as u32;

        let direct = myelum_noci::score_unified_diff(bytes, profile).expect("direct score");
        assert_eq!(logit_q16, direct.logit_q16, "{name} ({model_flag}) logit");
        assert_eq!(prob_q16, direct.prob_q16, "{name} ({model_flag}) prob_q16");
        assert_eq!(prob_bps, direct.prob_bps, "{name} ({model_flag}) prob_bps");
        assert_eq!(
            trunc_flags, direct.truncation_flags,
            "{name} ({model_flag}) trunc"
        );
        assert_eq!(
            v["model"].as_str(),
            Some(profile.wire_name()),
            "{name} ({model_flag}) wire model name"
        );

        if let (Some(bin), Some(rw)) = (ref_bin, ref_weights) {
            let r = run_ref_valence(bin, rw, bytes);
            assert_eq!(
                logit_q16, r.total_q16,
                "BIT-EXACT logit on {name} ({model_flag})"
            );
            assert_eq!(
                prob_q16, r.prob_u16,
                "BIT-EXACT prob on {name} ({model_flag})"
            );
            assert_eq!(
                trunc_flags, r.trunc_flags,
                "BIT-EXACT trunc on {name} ({model_flag})"
            );
        }
    }
}

#[test]
fn guard_risk_bit_exact_parity_across_20_plus_diffs_and_over_2mib_truncation() {
    let diffs = fixture_diffs();
    assert!(
        diffs.len() >= 21,
        "expected >= 21 test diffs, got {}",
        diffs.len()
    );

    let small_w = ref_small_weights();
    let nano_w = ref_nano_weights();
    let ref_bin = ref_valence_bin().filter(|bin| {
        Path::new(bin).is_file() && Path::new(&small_w).is_file() && Path::new(&nano_w).is_file()
    });
    if std::env::var("VALENCE_PARITY_REQUIRED").ok().as_deref() == Some("1") {
        assert!(
            ref_bin.is_some(),
            "VALENCE_PARITY_REQUIRED=1 but VALENCE_REF_BIN or weights are missing"
        );
    }

    for (name, bytes) in &diffs {
        check_diff_parity(name, bytes, ref_bin.as_deref(), &small_w, &nano_w);
    }

    let raw_bin =
        b"diff --git a/blob.bin b/blob.bin\n@@ -1 +1 @@\n-\x00\xff\xfe\x80\n+\x01\xc0\xaf\xff\n";
    let (code, stdout, stderr) = run_myelum_risk(&["--stdin", "--json"], raw_bin);
    assert_eq!(code, 0, "raw binary failed: {stderr}");
    let v_raw: Value = serde_json::from_str(&stdout).expect("raw binary json");
    assert_eq!(v_raw["ok"], Value::Bool(true));

    let mut big = Vec::with_capacity(myelum_noci::MAX_GUARD_STDIN_BYTES + 8192);
    big.extend_from_slice(b"diff --git a/src/huge.rs b/src/huge.rs\n@@ -1,1 +1,80000 @@\n");
    let line = b"+let v = process_record(ctx, idx, payload_bytes);\n";
    while big.len() <= myelum_noci::MAX_GUARD_STDIN_BYTES + 4096 {
        big.extend_from_slice(line);
    }
    let (code, stdout, stderr) = run_myelum_risk(&["--stdin", "--json"], &big);
    assert_eq!(code, 0, "over-2MiB diff failed: {stderr}");
    let v_big: Value = serde_json::from_str(&stdout).expect("over-2MiB json");
    let trunc_big = v_big["truncation_flags"].as_u64().expect("trunc_flags") as u32;
    assert_ne!(
        trunc_big & u32::from(myelum_noci::TRUNC_DIFF_BYTES),
        0,
        "expected TRUNC_DIFF_BYTES bit set for > 2 MiB input"
    );
    if let Some(bin) = ref_bin.as_deref() {
        let prefix = &big[..myelum_noci::MAX_GUARD_STDIN_BYTES];
        let r = run_ref_valence(bin, &small_w, prefix);
        assert_eq!(
            v_big["logit_q16"].as_i64().expect("big logit") as i32,
            r.total_q16,
            "BIT-EXACT MISMATCH on >2MiB truncated prefix logit_q16"
        );
        assert_eq!(
            v_big["prob_q16"].as_u64().expect("big prob") as u16,
            r.prob_u16,
            "BIT-EXACT MISMATCH on >2MiB truncated prefix prob_q16"
        );
    }
}

#[test]
fn myelum_noci_subcommand_v11_models_and_exact_triage_parity() {
    let (code, help_out, _) = run_myelum_noci(&["--help"], b"");
    assert_eq!(code, 0);
    assert!(help_out.contains("myelum noci"));
    assert!(help_out.contains("--triage"));
    assert!(help_out.contains("v11-small"));

    let (code, _, stderr) = run_myelum_noci(&["--json"], b"");
    assert_eq!(code, 2);
    assert!(stderr.contains("INVALID_INPUT"));

    let diffs = fixture_diffs();
    for (name, bytes) in &diffs {
        for (model_flag, profile) in [
            ("small", myelum_noci::NociProfile::Small),
            ("v11-small", myelum_noci::NociProfile::V11Small),
            ("v11-nano", myelum_noci::NociProfile::V11Nano),
        ] {
            let full = myelum_noci::score_unified_diff(bytes, profile).expect("full score");

            let (code_tr, out_tr, err_tr) = run_myelum_noci(
                &["--stdin", "--json", "--triage", "--model", model_flag],
                bytes,
            );
            assert_eq!(code_tr, 0, "noci triage {name} ({model_flag}): {err_tr}");
            let vj: Value = serde_json::from_str(&out_tr).expect("triage json");
            assert_eq!(vj["ok"], Value::Bool(true));
            assert_eq!(
                vj["schema"],
                Value::String(myelum_noci::SCHEMA_NOCI_TRIAGE_V1.into())
            );
            assert_eq!(vj["model"], Value::String(profile.wire_name().into()));
            assert_eq!(vj["mode"], Value::String("band".into()));
            assert_eq!(
                vj["band"].as_str(),
                Some(full.band.as_str()),
                "triage band parity failed on {name} ({model_flag})"
            );
            assert_eq!(
                vj["is_high"].as_bool(),
                Some(full.band == myelum_noci::RiskBand::High),
                "triage is_high parity failed on {name} ({model_flag})"
            );
            let eval_trees = vj["trees_evaluated"].as_u64().expect("trees_evaluated");
            let total_trees = vj["trees_total"].as_u64().expect("trees_total");
            assert!(eval_trees <= total_trees);
        }
    }

    // Verify full `myelum noci` (non-triage) matches `myelum guard risk` bit-for-bit on v11-small
    // and `--triage --fail-on-high` exits 1 when threshold forces high.
    let sample = &diffs[3].1;
    let (c1, o1, _) = run_myelum_risk(&["--stdin", "--json", "--model", "v11-small"], sample);
    let (c2, o2, _) = run_myelum_noci(&["--stdin", "--json", "--model", "v11-small"], sample);
    assert_eq!(c1, 0);
    assert_eq!(c2, 0);
    let v1: Value = serde_json::from_str(&o1).expect("v1");
    let v2: Value = serde_json::from_str(&o2).expect("v2");
    assert_eq!(v1["logit_q16"], v2["logit_q16"]);
    assert_eq!(v1["prob_q16"], v2["prob_q16"]);
    assert_eq!(v1["band"], v2["band"]);
    assert_eq!(v1["factors"], v2["factors"]);

    let (c_hi, out_hi, _) = run_myelum_noci(
        &[
            "--stdin",
            "--json",
            "--triage",
            "--warn-threshold=0.0",
            "--fail-on-high",
        ],
        sample,
    );
    assert_eq!(c_hi, 1);
    let v_hi: Value = serde_json::from_str(&out_hi).expect("v_hi");
    assert_eq!(v_hi["mode"], Value::String("fail-on-high".into()));
    assert_eq!(v_hi["is_high"], Value::Bool(true));

    let (c_txt, out_txt, _) =
        run_myelum_noci(&["--stdin", "--triage", "--model=v11-small"], sample);
    assert_eq!(c_txt, 0);
    assert!(out_txt.starts_with("noci triage band="));
    assert!(out_txt.contains("model=v11_small_52kb"));
}

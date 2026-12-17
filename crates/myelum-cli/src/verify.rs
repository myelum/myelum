//! Aggregate NOCI risk and a previewable local test plan. Execution is explicit.
use crate::verify_plan::{self, Plan};
use clap::Parser;
use myelum_noci::{
    DEFAULT_WARN_THRESHOLD_BPS, MAX_GUARD_STDIN_BYTES, NociProfile, RiskBand, TriageBand,
    TriageMode, triage_unified_diff,
};
use serde_json::json;
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::process::{Command, ExitCode, Stdio};

#[derive(Parser)]
#[command(
    name = "myelum verify",
    about = "Offline NOCI assessment and impacted test shortlist. Run from a local Git root."
)]
struct Args {
    /// Narrow test discovery to this changed path (repeatable). NOCI still covers the tracked diff.
    #[arg(long = "file")]
    files: Vec<String>,
    /// Run the suggested tests in this trusted project, in a network-isolated Linux namespace.
    #[arg(long)]
    run: bool,
    /// Machine-readable result, with no diff, source, test logs or project identifiers.
    #[arg(long)]
    json: bool,
}

type Result<T> = std::result::Result<T, &'static str>;

fn git(args: &[&str], limit: usize) -> Result<Vec<u8>> {
    let mut proc = Command::new("git")
        .args(["-c", "core.fsmonitor=false"])
        .args(args)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "cannot start git")?;
    let mut data = Vec::new();
    let result = proc
        .stdout
        .take()
        .ok_or("missing git output")?
        .take(limit as u64 + 1)
        .read_to_end(&mut data);
    if data.len() > limit || result.is_err() {
        let _ = proc.kill();
        let _ = proc.wait();
        return Err("git data unavailable or over limit");
    }
    if !proc.wait().is_ok_and(|s| s.success()) {
        return Err("git query failed");
    }
    Ok(data)
}
fn paths(args: &[&str]) -> Result<BTreeSet<String>> {
    let bytes = git(args, 4 * 1024 * 1024)?;
    let names = std::str::from_utf8(&bytes).map_err(|_| "non-UTF8 paths")?;
    let files: BTreeSet<_> = names.split_terminator('\0').map(str::to_owned).collect();
    if files.len() > 50_000 {
        return Err("too many files");
    }
    Ok(files)
}

fn risk(diff: &[u8]) -> Result<&'static str> {
    if diff.is_empty() {
        return Ok("no_tracked_diff");
    }
    let report = triage_unified_diff(
        diff,
        NociProfile::Small,
        TriageMode::Band(DEFAULT_WARN_THRESHOLD_BPS),
    )
    .map_err(|_| "NOCI unavailable")?;
    let band = match report.score.band {
        TriageBand::Low => RiskBand::Low,
        TriageBand::Uncertain => RiskBand::Uncertain,
        TriageBand::High => RiskBand::High,
        TriageBand::NotHigh => return Err("NOCI unavailable"),
    };
    Ok(crate::guard_risk_explain::advisory_band(
        diff,
        band,
        myelum_core::HostTarget::current(),
    ))
}

// Fail closed if a runner exits successfully without confirming any tests.
// Retain at most one small line. Never copy logs to the command output.
fn positive(line: &str, runner: &str) -> bool {
    let count = |s: &str| s.parse::<usize>().is_ok_and(|n| n > 0);
    let mut parts = line.split_whitespace();
    match (runner, parts.next(), parts.next(), parts.next()) {
        ("python3", Some("Ran"), Some(n), Some("test" | "tests")) => count(n),
        ("python3", Some(n), Some("passed"), _) => count(n),
        ("cargo", Some("test"), Some("result:"), Some("ok.")) => {
            parts.next().is_some_and(count) && parts.next() == Some("passed;")
        }
        ("node", Some("#" | "ℹ"), Some("pass"), Some(n)) => count(n),
        ("go", Some("ok"), Some(_), _) => !line.contains("[no tests to run]"),
        (name, Some(">"), Some("Task"), Some(task)) if verify_plan::is_gradlew(name) => {
            (task.ends_with(":test") || task.ends_with(":testDebugUnitTest"))
                && parts.next().is_none()
        }
        _ => false,
    }
}
fn evidence(stream: impl Read, runner: &str) -> bool {
    let mut found = false;
    let mut r = BufReader::new(stream);
    let mut line = Vec::new();
    let mut skipped = false;
    loop {
        line.clear();
        let Ok(n) = r.by_ref().take(4096).read_until(b'\n', &mut line) else {
            return false;
        };
        if n == 0 {
            return found;
        }
        if !skipped && let Ok(msg) = std::str::from_utf8(&line) {
            found |= positive(msg, runner);
        }
        skipped = n == 4096 && !line.ends_with(b"\n");
    }
}
// Keep the virtualenv path out of serialized plans and logs. Activation by
// VIRTUAL_ENV alone is enough even if this process inherited a different PATH.
fn python_in_venv(dir: &std::path::Path) -> Result<std::path::PathBuf> {
    if !dir.is_absolute() {
        return Err("VIRTUAL_ENV must be absolute");
    }
    ["bin/python3", "bin/python"]
        .iter()
        .map(|name| dir.join(name))
        .find(|path| path.is_file())
        .ok_or("VIRTUAL_ENV has no Python interpreter")
}

fn execute(plan: &Plan) -> Result<Vec<Option<bool>>> {
    if !cfg!(target_os = "linux") {
        return Err("automatic execution requires Linux and bwrap");
    }
    let mut passed = Vec::new();
    for cmd in &plan.commands {
        let mut job = Command::new("timeout");
        job.args([
            "--kill-after=5",
            "180",
            "bwrap",
            "--die-with-parent",
            "--unshare-net",
            "--bind",
            "/",
            "/",
            "--dev-bind",
            "/dev",
            "/dev",
            "--proc",
            "/proc",
            "--",
        ])
        .env("DECIDE_OFFLINE", "1")
        .env("DECIDE_NO_PAID_FALLBACK", "1")
        .env("MYELUM_ACCELERATE", "0")
        .env("CARGO_NET_OFFLINE", "true")
        .env("GOPROXY", "off")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
        let (runner, args) = cmd.split_first().ok_or("missing test runner")?;
        if runner == "python3" {
            job.env("PYTHONPATH", "src");
            if let Some(dir) = std::env::var_os("VIRTUAL_ENV").filter(|d| !d.is_empty()) {
                job.arg(python_in_venv(std::path::Path::new(&dir))?);
            } else {
                job.arg(runner);
            }
        } else {
            job.arg(runner);
        }
        job.args(args);
        let mut child = job.spawn().map_err(|_| "offline launcher unavailable")?;
        let out = child.stdout.take().ok_or("no test output")?;
        let err = child.stderr.take().ok_or("no test output")?;
        let ran = std::thread::scope(|scope| {
            let t = scope.spawn(|| evidence(err, runner));
            evidence(out, runner) | t.join().unwrap_or(false)
        });
        let status = child.wait().map_err(|_| "test interrupted")?;
        let empty = runner == "python3" && status.code() == Some(5) && !ran;
        passed.push(if status.success() || empty {
            ran.then_some(true)
        } else {
            Some(false)
        });
        if !status.success() && !empty {
            break;
        }
    }
    Ok(passed)
}

pub(crate) fn resume_risk() -> &'static str {
    if !git(&["rev-parse", "--show-prefix"], 4096).is_ok_and(|s| s == b"\n") {
        return "unavailable";
    }
    let has_head = git(&["rev-parse", "--verify", "HEAD"], 160).is_ok();
    tracked_risk(has_head).unwrap_or("unavailable")
}

pub(super) fn tracked_risk(has_head: bool) -> Result<&'static str> {
    if !has_head {
        return Ok("no_head");
    }
    match git(
        &["diff", "--no-ext-diff", "--no-textconv", "HEAD", "--"],
        MAX_GUARD_STDIN_BYTES,
    ) {
        Ok(raw) => risk(&raw),
        Err(_) => Ok("unavailable"),
    }
}

pub(super) struct Changes {
    pub files: BTreeSet<String>,
    pub changed: BTreeSet<String>,
    pub new: BTreeSet<String>,
    pub has_head: bool,
}
pub(super) fn changes() -> Result<Changes> {
    if git(&["rev-parse", "--show-prefix"], 4096)? != b"\n" {
        return Err("run at Git root");
    }
    let files = paths(&[
        "ls-files",
        "-z",
        "--cached",
        "--others",
        "--exclude-standard",
    ])?;
    let new = paths(&["ls-files", "-z", "--others", "--exclude-standard"])?;
    let has_head = git(&["rev-parse", "--verify", "HEAD"], 160).is_ok();
    let mut changed = if has_head {
        paths(&["diff", "--name-only", "--no-renames", "-z", "HEAD", "--"])?
    } else {
        files.clone()
    };
    changed.extend(new.iter().cloned());
    Ok(Changes {
        files,
        changed,
        new,
        has_head,
    })
}
pub(super) const CLEAN_RUST_NOTE: &str =
    "Clean tree: last commit and dependent crates not traced. Use full suite";

fn selected_paths(
    requested: Vec<String>,
    changed: &BTreeSet<String>,
    files: &BTreeSet<String>,
) -> Result<BTreeSet<String>> {
    if requested.is_empty() {
        return Ok(changed.clone());
    }
    if requested
        .iter()
        .any(|p| !verify_plan::safe(p) || !files.contains(p))
    {
        return Err("unavailable --file");
    }
    Ok(requested.into_iter().collect())
}

fn inspect(opts: Args) -> Result<ExitCode> {
    let Changes {
        files,
        changed,
        new,
        has_head,
    } = changes()?;
    let scope = selected_paths(opts.files, &changed, &files)?;
    let band = tracked_risk(has_head)?;
    let plan = verify_plan::plan(&scope, &files);
    let status = if opts.run {
        execute(&plan)?
    } else {
        Vec::new()
    };
    let clean_rust = has_head
        && changed.is_empty()
        && (scope.iter().any(|p| p.ends_with(".rs"))
            || scope.is_empty() && files.iter().any(|p| p.ends_with("Cargo.toml")));
    let failed = status.contains(&Some(false));
    let incomplete = status.contains(&None)
        || plan.uncovered > 0
        || plan.limited
        || plan.skipped > 0
        || plan.commands.is_empty()
        || band == "unavailable";
    let outcome = if !opts.run {
        "plan"
    } else if failed {
        "failed"
    } else if incomplete {
        "partial"
    } else {
        "targeted_pass"
    };
    if opts.json {
        let mut data = json!({"schema":"myelum.verify.v1","noci":band,"tracked_only":true,"changed":changed.len(),"untracked":new.len(),"targets":scope.len(),"plan":plan,"outcome":outcome,"results":status,"advisory":true});
        if clean_rust {
            data["scope_note"] = json!(CLEAN_RUST_NOTE);
        }
        writeln!(io::stdout(), "{data}").map_err(|_| "cannot write result")?;
    } else {
        println!(
            "NOCI {band} (tracked only) | {} paths, {} untracked | {} test commands | {outcome}",
            changed.len(),
            new.len(),
            plan.commands.len()
        );
        for (i, c) in plan.commands.iter().enumerate() {
            let mark = match status.get(i) {
                Some(Some(true)) => "ok",
                Some(Some(false)) => "failed",
                Some(None) => "no test evidence",
                None => "pending",
            };
            println!("  [{mark}] {}", c.join(" "));
        }
        if clean_rust {
            println!("{CLEAN_RUST_NOTE}");
        }
        if incomplete {
            println!(
                "Partial selection. Unmatched {}, skipped {}, limited {}. Use the full project suite.",
                plan.uncovered, plan.skipped, plan.limited
            );
        }
    }
    Ok(if failed {
        ExitCode::FAILURE
    } else if opts.run && incomplete {
        ExitCode::from(3)
    } else {
        ExitCode::SUCCESS
    })
}

pub(crate) fn run(args: &[OsString]) -> ExitCode {
    match Args::try_parse_from(
        std::iter::once(OsString::from("verify")).chain(args.iter().cloned()),
    ) {
        Err(e) if !e.use_stderr() => {
            let _ = e.print();
            ExitCode::SUCCESS
        }
        Err(_) => crate::dispatch::emit_cli_error("invalid options, see myelum verify --help"),
        Ok(opts) => inspect(opts).unwrap_or_else(crate::dispatch::emit_cli_error),
    }
}

#[cfg(test)]
mod tests {
    use super::evidence;

    #[test]
    fn advisory_projection_matches_full_explanation_across_platforms() {
        assert_eq!(super::risk(b""), Ok("no_tracked_diff"));
        for gate in ["", "#[cfg(windows)]", "#[cfg(unix)]"] {
            for body in [
                "pub fn f() {}",
                "pub unsafe fn f() {}",
                "pub fn f() { /* λ */ }",
            ] {
                check_projection(gate, body);
            }
        }
    }

    #[allow(clippy::expect_used)]
    fn check_projection(gate: &str, body: &str) {
        use super::{DEFAULT_WARN_THRESHOLD_BPS, NociProfile, RiskBand, risk};
        use crate::guard_risk_explain::{advisory_band, explain_risk};
        use myelum_core::HostTarget;
        use myelum_noci::score_and_explain_diff;

        let diff = format!(
            "diff --git a/lib.rs b/lib.rs\n--- a/lib.rs\n+++ b/lib.rs\n@@ -0,0 +1,2 @@\n+{gate}\n+{body}\n"
        );
        let bytes = diff.as_bytes();
        let (mut full, attr) =
            score_and_explain_diff(bytes, NociProfile::Small, DEFAULT_WARN_THRESHOLD_BPS)
                .expect("full report");
        let expected = explain_risk(bytes, &full, &attr, None, HostTarget::current());
        assert_eq!(risk(bytes), Ok(expected.effective_band));
        for host in [HostTarget::linux(), HostTarget::windows()] {
            for band in [RiskBand::Low, RiskBand::Uncertain, RiskBand::High] {
                full.band = band;
                let expected = explain_risk(bytes, &full, &attr, None, host);
                assert_eq!(advisory_band(bytes, band, host), expected.effective_band);
            }
        }
    }

    #[test]
    fn zero_or_unrecognized_results_are_not_proof() {
        for (runner, good, bad) in [
            ("python3", "Ran 1 test in 0s", "Ran 0 tests in 0s"),
            ("python3", "2 passed in 1.0s", "2 skipped"),
            (
                "cargo",
                "test result: ok. 8 passed; 0 failed",
                "test result: ok. 0 passed; 0 failed",
            ),
            ("node", "# pass 1", "# pass 0"),
            ("go", "ok  pkg (cached)", "ok pkg [no tests to run]"),
            (
                "./gradlew",
                "> Task :app:testDebugUnitTest",
                "> Task :app:testDebugUnitTest NO-SOURCE",
            ),
        ] {
            assert!(evidence(good.as_bytes(), runner));
            assert!(!evidence(bad.as_bytes(), runner));
            assert!(!evidence("".as_bytes(), runner));
        }
        let huge = "x".repeat(8192) + "Ran 1 test in 0s\n";
        assert!(!evidence(huge.as_bytes(), "python3"));
        assert!(evidence(
            (huge + "Ran 1 test in 0s\n").as_bytes(),
            "python3"
        ));
    }
}

//! Thread-local root scoping and zero-subprocess in-process `brief` execution for hooks.

use std::cell::RefCell;
use std::io;
use std::path::{Path, PathBuf};

use myelum_core::detect_secret;
use myelum_core::tokens::Tokenizer;
use serde_json::json;

use super::adaptive::CacheWindow;
use super::{Args, Scan, Windows, discover, remember, select};
use crate::brief_policy::{self, Policy};
use crate::brief_rank::Query;
use crate::engine::Engine;

thread_local! {
    static SCOPED_ROOT: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
}

/// Temporarily scope `active_cwd()` on the current thread to `root` without mutating process CWD.
pub(crate) fn scope_root<T>(root: &Path, f: impl FnOnce() -> T) -> T {
    struct Reset(Option<PathBuf>);
    impl Drop for Reset {
        fn drop(&mut self) {
            SCOPED_ROOT.with(|cell| {
                *cell.borrow_mut() = self.0.take();
            });
        }
    }
    let prev = SCOPED_ROOT.with(|cell| cell.borrow_mut().replace(root.to_path_buf()));
    let _guard = Reset(prev);
    f()
}

/// Returns the thread-scoped project root if active, otherwise `std::env::current_dir()`.
pub(crate) fn active_cwd() -> io::Result<PathBuf> {
    if let Some(dir) = SCOPED_ROOT.with(|cell| cell.borrow().clone()) {
        return Ok(dir);
    }
    std::env::current_dir()
}

/// Parameters for an in-process `brief` invocation from a native hook.
pub(crate) struct BriefRequest<'a> {
    pub root: &'a Path,
    pub task: &'a str,
    pub session: Option<&'a str>,
    pub budget: usize,
    pub codec: Tokenizer,
    pub engine: bool,
    pub boot_supplied: bool,
    pub bundle: bool,
    pub cache_window: Option<&'a str>,
}

/// Captured output and adaptive guidance from an in-process `brief` run.
#[derive(Debug, Default)]
pub(crate) struct BriefResponse {
    pub text: String,
    pub reason: String,
    pub guidance: String,
}

/// Run `myelum brief` completely in-process with zero stdin/stdout/stderr side effects.
pub(crate) fn run_in_process(req: BriefRequest<'_>) -> Result<BriefResponse, String> {
    if req.task.len() > 16_384 || req.task.contains('\0') || !brief_policy::eligible(req.task) {
        return Err("task input not eligible".into());
    }
    if !(32..=8192).contains(&req.budget) {
        return Err("budget must be 32..8192".into());
    }
    req.codec.ensure_available().map_err(|e| e.to_string())?;
    let cache_window = req
        .cache_window
        .filter(|_| req.bundle)
        .and_then(|raw| raw.parse::<CacheWindow>().ok());
    let mut args = Args {
        terms: Vec::new(),
        task_stdin: true,
        files: Vec::new(),
        budget: req.budget,
        session: req.session.map(str::to_owned),
        session_env: false,
        policy: Some(Policy::Auto),
        follow_up: false,
        predict: false,
        bundle: req.bundle,
        cache_window,
        engine: req.engine,
        boot_supplied: req.boot_supplied,
        stats: cache_window.is_some(),
    };
    scope_root(req.root, || {
        req.codec.scope(|| {
            crate::compute::enable(true);
            run_brief_body(req.task, &mut args, req.codec)
        })
    })
}

fn run_brief_body(task: &str, args: &mut Args, codec: Tokenizer) -> Result<BriefResponse, String> {
    let q = Query::parse(task, true);
    let policy = Policy::Auto;
    let skipped = policy.preflight(&q, task, &args.files);
    let limit = args.budget;
    let mut engine = if args.engine {
        Engine::prepare(
            policy,
            task,
            args.session.as_deref(),
            codec,
            &mut args.budget,
            args.boot_supplied,
        )?
    } else {
        None
    };
    let scan = if skipped.is_some() {
        Scan::default()
    } else {
        discover(&q, &args.files, engine.as_ref())?
    };
    let (mut text, windows, reason) = if let Some(reason) = skipped {
        (String::new(), Windows::new(), reason)
    } else {
        select(&scan.sources, &q, codec, args, true, engine.as_mut())
    };
    if let Some(e) = &mut engine {
        e.finish(
            windows.keys().map(|i| scan.sources[*i].path.clone()),
            &mut text,
            codec,
            limit,
        )?;
    }
    if detect_secret(&text).is_some() || text.contains("</source>") {
        return Err("selection blocked by secret screening".into());
    }
    let _ = remember(
        args.session.as_deref(),
        &scan.sources,
        &windows,
        engine.and_then(Engine::receipts),
    );
    let mut guidance = String::new();
    if let Some(window) = args.cache_window {
        let mut stats = json!({});
        window.annotate(&mut stats, reason, policy);
        if let Some(g) = stats.get("guidance").and_then(serde_json::Value::as_str)
            && g.len() <= 256
        {
            guidance = g.to_owned();
        }
    }
    Ok(BriefResponse {
        text,
        reason: reason.to_owned(),
        guidance,
    })
}

/// Boot-supplied no-prompt drift check: returns `Some(packet)` ONLY when typed `ResumeState`
/// proves real drift/handoff/unborn-HEAD changes (never passes a fake `"resume"` prompt!).
pub(crate) fn run_boot_supplied_drift_only(
    root: &Path,
    session: Option<&str>,
    codec: Tokenizer,
    budget: usize,
) -> Option<String> {
    scope_root(root, || {
        codec.scope(|| {
            crate::compute::enable(true);
            let mut engine = Engine::start_boot_supplied(session, codec, budget).ok()?;
            let mut text = String::new();
            engine
                .finish(std::iter::empty(), &mut text, codec, budget)
                .ok()?;
            if text.is_empty() || detect_secret(&text).is_some() || text.contains("</source>") {
                return None;
            }
            if let Some(ledger) = engine.receipts() {
                let _ = ledger.save();
            }
            Some(text)
        })
    })
}

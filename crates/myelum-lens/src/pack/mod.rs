//! Deterministic AST-folded context packer (`engram-lens pack`).
//!
//! 100% offline, zero-ML, zero-network: emits full target symbols while folding sibling items
//! and caller files to exact 1-line tree-sitter signatures under a strict token budget.

mod args;
mod block;
mod budget;
mod clip;
mod elide;
mod fold;
mod fold_extended;
mod fold_js;
mod fold_py;
mod fold_rust;
mod hint;
mod js_items;
mod ladder;
mod lexical;
mod lexical_ts;
mod omit;
mod refs;
mod report;
mod rust_items;
mod sig;
mod since;
mod submodular;
mod survey;
mod tokens;
mod trivia;
mod window;

pub use args::{CallSiteLines, DEFAULT_BUDGET_TOKENS, PackArgs, PackFormat, TargetSpec};
pub use hint::ReadPage;
pub use report::{PackReport, SectionCompleteness, SectionReport};
pub use survey::declaration_names;
pub use tokens::estimate_tokens;

use crate::read::open_regular;
use budget::{assemble_within_budget, footer_reserve};
use fold::check_deadline;
use hint::{Expand, pack_hint_upper_len};
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    io::{self, Read},
    path::{Path, PathBuf},
    sync::atomic::{AtomicUsize, Ordering},
    time::Instant,
};

const MAX_SOURCE_BYTES: usize = 16 * 1024 * 1024;
const MAX_PACK_WORKERS: usize = 16;

struct TargetPlan {
    canon: PathBuf,
    display: String,
    whole_file: bool,
    symbols: BTreeSet<String>,
}

struct CallerPlan {
    canon: PathBuf,
    display: String,
}

/// Run `engram-lens pack` in-process and render the output in `args.format`.
pub(crate) fn run(args: &PackArgs, deadline: Instant) -> io::Result<String> {
    let report = run_report(args, deadline)?;
    Ok(match args.format {
        PackFormat::Text => report.text,
        PackFormat::Json => report::render_json(&report),
    })
}

/// Run `engram-lens pack` in-process with root confinement, AST folding, and strict token budget,
/// returning the structured completeness report (its `text` is the `--format text` output).
pub(crate) fn run_report(args: &PackArgs, deadline: Instant) -> io::Result<PackReport> {
    check_deadline(deadline)?;
    if args.targets.is_empty() && args.callers.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "at least one --target or --caller path is required",
        ));
    }

    let explicit_root = match &args.root {
        Some(dir) => {
            let canon = dir.canonicalize().map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("{}: {e}", myelum_core::safe_path_label(dir)),
                )
            })?;
            if !canon.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::NotADirectory,
                    format!(
                        "{}: --root must be a directory",
                        myelum_core::safe_path_label(dir)
                    ),
                ));
            }
            Some(canon)
        }
        None => None,
    };
    let cwd = env::current_dir()?.canonicalize()?;
    let root = explicit_root.as_deref();
    let hint_root = match root {
        Some(canon) => myelum_core::resolve_hint_root(args.root.as_deref(), canon, Some(&cwd)),
        None => myelum_core::HintRoot::Local,
    };
    let (targets, callers) = build_plans(args, root, &cwd, deadline)?;
    let revision = args
        .since
        .as_deref()
        .map(|rev| since::Revision::resolve(root.unwrap_or(&cwd), rev, deadline))
        .transpose()?;
    let mut sites = BTreeMap::<PathBuf, BTreeSet<usize>>::new();
    for spec in &args.call_sites {
        let (canon, _) = resolve_path(&spec.path, root, &cwd)?;
        sites.entry(canon).or_default().extend(&spec.lines);
    }
    let mut names: BTreeSet<String> = args
        .symbols
        .iter()
        .chain(targets.iter().flat_map(|target| &target.symbols))
        .filter_map(|name| name.rsplit("::").next().map(str::to_owned))
        .collect();
    let infer_names = names.is_empty() && !callers.is_empty();
    // A skeleton is signatures only, so there is nothing to number.
    let numbered = args.line_numbers && !args.skeleton;
    let loaded_targets = load_targets(
        targets,
        &hint_root,
        numbered,
        infer_names,
        &mut names,
        deadline,
    )?;
    if infer_names {
        names = submodular::filter_inferred_names(&names);
    }
    let target_displays: Vec<String> = loaded_targets
        .iter()
        .map(|(plan, _)| plan.display.clone())
        .collect();
    let target_ctx = submodular::TargetContext::from_displays(&target_displays);
    let batch_changes: Option<Vec<BTreeSet<usize>>> = revision
        .as_ref()
        .map(|rev| {
            let items: Vec<(&Path, &str)> = loaded_targets
                .iter()
                .map(|(plan, file)| (plan.canon.as_path(), file.source.as_str()))
                .collect();
            rev.lines_batch(&items, deadline)
        })
        .transpose()?;
    let target_files: Vec<_> = match batch_changes {
        Some(changes_vec) => loaded_targets
            .into_iter()
            .zip(changes_vec)
            .map(|((plan, file), ch)| (plan, file, Some(ch)))
            .collect(),
        None => loaded_targets
            .into_iter()
            .map(|(plan, file)| (plan, file, None))
            .collect(),
    };
    let caller_sections = load_caller_sections(
        &callers,
        &sites,
        &names,
        &target_ctx,
        &hint_root,
        numbered,
        deadline,
    )?;

    let budget = args.budget_tokens as usize;
    let codec = myelum_core::tokens::Tokenizer::current();
    if codec != myelum_core::tokens::Tokenizer::Reference
        && budget < codec.count("// [truncated]\n")
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "budget cannot fit the truncation marker",
        ));
    }
    let cap = budget.saturating_mul(tokens::UNITS_PER_TOKEN);
    let caller_units = budget::section_units(&caller_sections);
    let non_empty_callers = caller_sections
        .iter()
        .filter(|s| !s.blocks.is_empty())
        .count();
    let total_sections = target_files.len().saturating_add(non_empty_callers);
    let sep_overhead = total_sections
        .saturating_sub(1)
        .saturating_mul(2)
        .saturating_add(1);
    let reserved_callers = submodular::caller_budget_reserve(cap, caller_units, non_empty_callers);
    let footer_reserve = if caller_units > reserved_callers {
        let max_hint = target_files
            .iter()
            .map(|(plan, _, changes)| {
                let symbol_only = !plan.whole_file && !args.skeleton && changes.is_none();
                let syms: Vec<String> = plan.symbols.iter().cloned().collect();
                let expand = if symbol_only && !syms.is_empty() {
                    Expand::Symbols(&syms, &[])
                } else {
                    Expand::WholeFile
                };
                pack_hint_upper_len(&plan.display, expand, &hint_root, numbered)
            })
            .chain(
                caller_sections
                    .iter()
                    .map(|s| s.degraded_hint(true).map_or(0, |h| h.len())),
            )
            .max()
            .unwrap_or(0);
        footer_reserve(budget, target_files.len(), caller_sections.len(), max_hint)
    } else {
        0
    };
    let mut target_units = cap
        .saturating_sub(reserved_callers)
        .saturating_sub(sep_overhead)
        .saturating_sub(footer_reserve);
    let mut target_sections = Vec::new();
    let count = target_files.len();
    let raw_estimates: Vec<usize> = target_files
        .iter()
        .map(|(_, file, _)| file.emitted_units().saturating_add(64))
        .collect();
    let mut remaining_raw: usize = raw_estimates.iter().copied().sum();
    for (index, ((plan, file, changes), raw_est)) in
        target_files.into_iter().zip(raw_estimates).enumerate()
    {
        let equal = target_units / (count - index);
        let allocated = if remaining_raw <= target_units {
            target_units
        } else {
            let others_raw = remaining_raw.saturating_sub(raw_est);
            target_units.saturating_sub(others_raw).max(equal)
        };
        remaining_raw = remaining_raw.saturating_sub(raw_est);
        let section = file.target(&plan, changes.as_ref(), args.skeleton, allocated)?;
        target_units =
            target_units.saturating_sub(budget::section_units(std::slice::from_ref(&section)));
        target_sections.push(section);
    }
    check_deadline(deadline)?;
    Ok(assemble_within_budget(
        target_sections,
        caller_sections,
        budget,
    ))
}

fn pack_worker_count(items: usize) -> usize {
    std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
        .min(MAX_PACK_WORKERS)
        .min(items)
        .max(1)
}

fn par_map_indexed<T: Sync, R: Send>(
    items: &[T],
    min_parallel: usize,
    f: impl Fn(&T) -> io::Result<R> + Sync,
) -> io::Result<Vec<R>> {
    let workers = if items.len() >= min_parallel {
        pack_worker_count(items.len())
    } else {
        1
    };
    if workers <= 1 {
        return items.iter().map(f).collect();
    }
    let next_idx = AtomicUsize::new(0);
    let mut results: Vec<(usize, io::Result<R>)> = Vec::with_capacity(items.len());
    std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            let next_ref = &next_idx;
            let f_ref = &f;
            let encoder = myelum_core::tokens::Tokenizer::current();
            handles.push(s.spawn(move || {
                encoder.scope(|| {
                    let mut local = Vec::new();
                    loop {
                        let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                        if idx >= items.len() {
                            break;
                        }
                        local.push((idx, f_ref(&items[idx])));
                    }
                    local
                })
            }));
        }
        for h in handles {
            match h.join() {
                Ok(part) => results.extend(part),
                Err(payload) => std::panic::resume_unwind(payload),
            }
        }
    });
    results.sort_unstable_by_key(|(idx, _)| *idx);
    results.into_iter().map(|(_, res)| res).collect()
}

fn load_targets(
    targets: Vec<TargetPlan>,
    hint_root: &myelum_core::HintRoot,
    numbered: bool,
    infer_names: bool,
    names: &mut BTreeSet<String>,
    deadline: Instant,
) -> io::Result<Vec<(TargetPlan, ladder::SourceFile)>> {
    let loaded = par_map_indexed(&targets, 4, |plan| {
        let file = ladder::SourceFile::load(
            &plan.display,
            &plan.canon,
            hint_root.clone(),
            numbered,
            deadline,
        )?;
        let inferred = if infer_names {
            file.names()
        } else {
            BTreeSet::new()
        };
        Ok((file, inferred))
    })?;
    let mut out = Vec::with_capacity(targets.len());
    for (plan, (file, inferred)) in targets.into_iter().zip(loaded) {
        if infer_names {
            names.extend(inferred);
        }
        out.push((plan, file));
    }
    Ok(out)
}

fn load_caller_sections(
    callers: &[CallerPlan],
    sites: &BTreeMap<PathBuf, BTreeSet<usize>>,
    names: &BTreeSet<String>,
    target_ctx: &submodular::TargetContext,
    hint_root: &myelum_core::HintRoot,
    numbered: bool,
    deadline: Instant,
) -> io::Result<Vec<budget::PackedSection>> {
    par_map_indexed(callers, 2, |plan| {
        let file = ladder::SourceFile::load(
            &plan.display,
            &plan.canon,
            hint_root.clone(),
            numbered,
            deadline,
        )?;
        let mut lines = sites.get(&plan.canon).cloned().unwrap_or_default();
        file.add_reference_lines(names, &mut lines)?;
        let mut section = file.caller(&lines)?;
        section.caller_score = submodular::score_caller_relevance(
            &plan.display,
            &file.source,
            &lines,
            target_ctx,
            names,
        );
        Ok(section)
    })
}

fn build_plans(
    args: &PackArgs,
    explicit_root: Option<&Path>,
    cwd: &Path,
    deadline: Instant,
) -> io::Result<(Vec<TargetPlan>, Vec<CallerPlan>)> {
    let mut targets: Vec<TargetPlan> = Vec::new();
    for spec in &args.targets {
        check_deadline(deadline)?;
        let spec = spec.with_literal_precedence(explicit_root.unwrap_or(cwd));
        let (canon, display) = resolve_path(&spec.path, explicit_root, cwd)?;
        let symbol = spec.symbol.as_deref();
        if let Some(existing) = targets.iter_mut().find(|t| t.canon == canon) {
            match symbol {
                Some(sym) => {
                    existing.symbols.insert(sym.to_owned());
                }
                None => {
                    existing.whole_file = true;
                }
            }
        } else {
            let mut symbols = BTreeSet::new();
            let whole_file = match symbol {
                Some(sym) => {
                    symbols.insert(sym.to_owned());
                    false
                }
                None => true,
            };
            targets.push(TargetPlan {
                canon,
                display,
                whole_file,
                symbols,
            });
        }
    }

    let mut callers: Vec<CallerPlan> = Vec::new();
    for path in args
        .callers
        .iter()
        .chain(args.call_sites.iter().map(|site| &site.path))
    {
        check_deadline(deadline)?;
        let (canon, display) = resolve_path(path, explicit_root, cwd)?;
        if targets.iter().any(|t| t.canon == canon) || callers.iter().any(|c| c.canon == canon) {
            continue;
        }
        callers.push(CallerPlan { canon, display });
    }
    Ok((targets, callers))
}

fn resolve_path(
    raw: &Path,
    explicit_root: Option<&Path>,
    cwd: &Path,
) -> io::Result<(PathBuf, String)> {
    let root = explicit_root.unwrap_or(cwd);
    let candidate = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        root.join(raw)
    };
    let canon = candidate.canonicalize().map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("{}: {e}", myelum_core::safe_path_label(raw)),
        )
    })?;
    if !canon.starts_with(root) {
        let scope = if explicit_root.is_some() {
            "--root"
        } else {
            "working directory"
        };
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{}: path resolves outside {scope}",
                myelum_core::safe_path_label(raw)
            ),
        ));
    }
    let display = canon.strip_prefix(root).map_or_else(
        |_| canon.to_string_lossy().replace('\\', "/"),
        |rel| rel.to_string_lossy().replace('\\', "/"),
    );
    Ok((canon, display))
}

fn read_source(canon: &Path, deadline: Instant) -> io::Result<String> {
    check_deadline(deadline)?;
    let file = open_regular(canon)?;
    let mut buf = Vec::new();
    file.take(MAX_SOURCE_BYTES as u64 + 1)
        .read_to_end(&mut buf)?;
    if buf.len() > MAX_SOURCE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "{}: file exceeds {} MiB pack limit",
                myelum_core::safe_path_label(canon),
                MAX_SOURCE_BYTES / (1024 * 1024)
            ),
        ));
    }
    String::from_utf8(buf).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "{}: input must be valid UTF-8",
                myelum_core::safe_path_label(canon)
            ),
        )
    })
}

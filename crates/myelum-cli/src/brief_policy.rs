//! Local intervention policy. No model identity, client protocol or project vocabulary.
use crate::brief_rank::{Hit, Query};
use clap::ValueEnum;
use myelum_core::detect_secret;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read, Write};

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(super) enum Policy {
    Auto,
    Always,
    Never,
}

impl Policy {
    pub fn preflight(self, query: &Query, task: &str, files: &[String]) -> Option<&'static str> {
        if self == Self::Never {
            return Some("disabled");
        }
        if query.empty() {
            return Some("no_identifiers");
        }
        if self == Self::Auto {
            if has_context(task) {
                return Some("context_supplied");
            }
            if files.len() == 1 || query.specific() < 2 {
                return Some("narrow_request");
            }
        }
        None
    }
}

// A reference, a repeated spelling or a second window of the same symbol is
// not an independent reason to read another source file.
pub(super) fn unique(evidence: Vec<(String, Hit)>) -> Vec<Hit> {
    let mut by_symbol = BTreeMap::new();
    for (key, h) in evidence {
        by_symbol
            .entry(key)
            .and_modify(|previous| {
                if *previous != Some(h) {
                    *previous = None;
                }
            })
            .or_insert(Some(h));
    }
    by_symbol.into_values().flatten().collect()
}

pub(super) fn distinct(hits: &[Hit]) -> usize {
    hits.iter().map(|h| h.file).collect::<BTreeSet<_>>().len()
}

pub(super) fn has_context(task: &str) -> bool {
    task.contains("<source>") || task.contains("```") || task.contains("~~~")
}

pub(crate) fn safe(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 512
        && !path.contains(char::is_control)
        && !path.contains(['@', ':', '\\'])
        && !std::path::Path::new(path).is_absolute()
        && !engram::source::policy::is_excluded_relative_path(path)
        && detect_secret(path).is_none()
        && !path.split('/').any(|p| {
            p.starts_with('.')
                || matches!(
                    p.to_ascii_lowercase().as_str(),
                    "private"
                        | "secret"
                        | "secrets"
                        | "credentials"
                        | "build"
                        | "target"
                        | "node_modules"
                        | "vendor"
                )
        })
}

pub(super) fn eligible(text: &str) -> bool {
    detect_secret(text).is_none()
        && !text.split_whitespace().any(|word| {
            word.split_once('@')
                .is_some_and(|(local, domain)| !local.is_empty() && domain.contains('.'))
        })
}

pub(super) fn task(stdin: bool, terms: &[String]) -> Result<String, String> {
    let task = if stdin {
        let mut input = String::new();
        io::stdin()
            .lock()
            .take(16385)
            .read_to_string(&mut input)
            .map_err(|_| "invalid task input")?;
        input
    } else {
        terms.join(" ")
    };
    if task.len() > 16384 || task.contains('\0') || !eligible(&task) {
        return Err("task input not eligible".into());
    }
    Ok(task)
}

pub(super) fn reason(empty: bool, expanded: bool, auto: bool) -> &'static str {
    if empty {
        "empty"
    } else if expanded {
        "predicted_helper"
    } else if auto {
        "cross_file"
    } else {
        "explicit"
    }
}

pub(super) fn emit(stdin: bool, policy: Policy, text: &str) -> Result<(), String> {
    if detect_secret(text).is_some() || (stdin && text.contains("</source>")) {
        return Err("selection blocked by secret screening".into());
    }
    if text.is_empty() && !stdin && policy == Policy::Always {
        return Err("no match fits the requested scope and budget".into());
    }
    let mut output = io::stdout().lock();
    output
        .write_all(text.as_bytes())
        .and_then(|_| output.flush())
        .map_err(|_| "cannot write response")?;
    Ok(())
}

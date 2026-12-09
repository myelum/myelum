//! Intra-repository import graph extraction for Rust, TypeScript/JS, and Python (`myelum map`).

use std::collections::{BTreeMap, BTreeSet};

use crate::map_scan::{RawEdge, ScannedFile, parent_dir};

struct LookupIndex {
    by_rel: BTreeMap<String, u32>,
    by_dir_stem: BTreeMap<(String, String), u32>,
    by_crate_stem: BTreeMap<(String, String), Vec<u32>>,
    crate_entry: BTreeMap<String, u32>,
}

impl LookupIndex {
    fn build(files: &[ScannedFile]) -> Self {
        let mut by_rel = BTreeMap::new();
        let mut by_dir_stem = BTreeMap::new();
        let mut by_crate_stem: BTreeMap<(String, String), Vec<u32>> = BTreeMap::new();
        let mut crate_entry = BTreeMap::new();

        for (i, f) in files.iter().enumerate() {
            let Ok(idx) = u32::try_from(i) else {
                break;
            };
            by_rel.insert(f.rel_path.clone(), idx);
            by_dir_stem.insert((f.dir_path.clone(), f.stem.clone()), idx);
            by_crate_stem
                .entry((f.crate_name.clone(), f.stem.clone()))
                .or_default()
                .push(idx);
            if f.rel_path.ends_with("/src/lib.rs") || f.rel_path == "src/lib.rs" {
                crate_entry.insert(f.crate_name.replace('-', "_"), idx);
                register_crate_alias(&f.crate_name, idx, &mut crate_entry);
            }
        }
        Self {
            by_rel,
            by_dir_stem,
            by_crate_stem,
            crate_entry,
        }
    }
}

fn register_crate_alias(crate_name: &str, idx: u32, map: &mut BTreeMap<String, u32>) {
    match crate_name {
        "myelum-memory" => {
            map.insert("engram".to_owned(), idx);
        }
        "myelum-lens" => {
            map.insert("engram_lens".to_owned(), idx);
        }
        "myelum-reflex" => {
            map.insert("engram_reflex".to_owned(), idx);
        }
        _ => {}
    }
}

/// Extract deterministic sorted deduplicated intra-repository import edges.
pub(crate) fn resolve_import_edges(files: &[ScannedFile], texts: &[String]) -> Vec<RawEdge> {
    let index = LookupIndex::build(files);
    let mut edge_set = BTreeSet::new();

    for (i, (file, text)) in files.iter().zip(texts).enumerate() {
        let Ok(src) = u32::try_from(i) else {
            break;
        };
        let targets = match file.lang {
            "rs" => extract_rust_targets(file, text, &index),
            "ts" => extract_ts_targets(file, text, &index),
            "py" => extract_py_targets(file, text, &index),
            _ => Vec::new(),
        };
        for dst in targets {
            if dst != src {
                edge_set.insert(RawEdge { src, dst });
            }
        }
    }
    edge_set.into_iter().collect()
}

fn extract_rust_targets(file: &ScannedFile, text: &str, idx: &LookupIndex) -> Vec<u32> {
    let mut out = Vec::new();
    let mut pending_use = String::new();
    for raw in text.lines() {
        let t = raw.trim();
        if t == "#[cfg(test)]" {
            break;
        }
        if t.starts_with("//") || t.is_empty() {
            continue;
        }
        if !pending_use.is_empty() {
            pending_use.push(' ');
            pending_use.push_str(t);
            if t.contains(';') {
                resolve_rust_use_stmt(file, &pending_use, idx, &mut out);
                pending_use.clear();
            }
            continue;
        }
        handle_rust_line(file, strip_rust_vis(t), idx, &mut pending_use, &mut out);
    }
    out
}

fn handle_rust_line(
    file: &ScannedFile,
    line: &str,
    idx: &LookupIndex,
    pending_use: &mut String,
    out: &mut Vec<u32>,
) {
    if let Some(rest) = line.strip_prefix("mod ") {
        if let Some(name) = leading_ident(rest)
            && rest.contains(';')
        {
            resolve_rust_mod_decl(file, name, idx, out);
        }
        return;
    }
    if let Some(rest) = line.strip_prefix("use ") {
        if rest.contains(';') {
            resolve_rust_use_stmt(file, rest, idx, out);
        } else {
            pending_use.push_str(rest);
        }
    }
}

fn resolve_rust_mod_decl(file: &ScannedFile, name: &str, idx: &LookupIndex, out: &mut Vec<u32>) {
    if !matches!(file.stem.as_str(), "mod" | "lib" | "main") {
        let sub_dir = if file.dir_path.is_empty() {
            file.stem.clone()
        } else {
            format!("{}/{}", file.dir_path, file.stem)
        };
        if let Some(&dst) = idx.by_dir_stem.get(&(sub_dir.clone(), name.to_owned())) {
            out.push(dst);
            return;
        }
        let sub_mod = format!("{sub_dir}/{name}/mod.rs");
        if let Some(&dst) = idx.by_rel.get(&sub_mod) {
            out.push(dst);
            return;
        }
    }
    if let Some(&dst) = idx
        .by_dir_stem
        .get(&(file.dir_path.clone(), name.to_owned()))
    {
        out.push(dst);
        return;
    }
    let nested = if file.dir_path.is_empty() {
        format!("{name}/mod.rs")
    } else {
        format!("{}/{name}/mod.rs", file.dir_path)
    };
    if let Some(&dst) = idx.by_rel.get(&nested) {
        out.push(dst);
    }
}

fn resolve_rust_use_stmt(file: &ScannedFile, stmt: &str, idx: &LookupIndex, out: &mut Vec<u32>) {
    let body = stmt.split(';').next().unwrap_or(stmt).trim();
    if let Some(rest) = body.strip_prefix("crate::") {
        if resolve_exact_crate_path(file, rest, idx, out) {
            return;
        }
        for seg in expand_use_segments(rest) {
            resolve_crate_segment(file, &seg, idx, out);
        }
    } else if let Some(rest) = body.strip_prefix("super::") {
        let up = parent_dir(&file.dir_path);
        for seg in expand_use_segments(rest) {
            resolve_super_segment(file, up, &seg, idx, out);
        }
    } else if let Some(rest) = body.strip_prefix("self::") {
        for seg in expand_use_segments(rest) {
            if let Some(&dst) = idx.by_dir_stem.get(&(file.dir_path.clone(), seg)) {
                out.push(dst);
            }
        }
    } else if let Some(root_ident) = leading_ident(body)
        && let Some(&dst) = idx.crate_entry.get(root_ident)
    {
        out.push(dst);
    }
}

fn resolve_exact_crate_path(
    file: &ScannedFile,
    rest: &str,
    idx: &LookupIndex,
    out: &mut Vec<u32>,
) -> bool {
    let parts: Vec<&str> = rest
        .split("::")
        .take_while(|p| !p.trim_start().starts_with('{'))
        .filter_map(leading_ident)
        .collect();
    if parts.len() < 2 {
        return false;
    }
    let src_root = file
        .rel_path
        .find("/src/")
        .map_or("src", |pos| &file.rel_path[..pos + 4]);
    let rel_mod = parts[..2].join("/");
    for cand in [
        format!("{src_root}/{rel_mod}.rs"),
        format!("{src_root}/{rel_mod}/mod.rs"),
    ] {
        if let Some(&dst) = idx.by_rel.get(&cand) {
            out.push(dst);
            return true;
        }
    }
    false
}

fn resolve_super_segment(
    file: &ScannedFile,
    up_dir: &str,
    seg: &str,
    idx: &LookupIndex,
    out: &mut Vec<u32>,
) {
    let (primary, secondary) = if matches!(file.stem.as_str(), "mod" | "lib" | "main") {
        (up_dir, file.dir_path.as_str())
    } else {
        (file.dir_path.as_str(), up_dir)
    };
    if let Some(&dst) = idx.by_dir_stem.get(&(primary.to_owned(), seg.to_owned())) {
        out.push(dst);
    } else if let Some(&dst) = idx.by_dir_stem.get(&(secondary.to_owned(), seg.to_owned())) {
        out.push(dst);
    }
}

fn resolve_crate_segment(file: &ScannedFile, seg: &str, idx: &LookupIndex, out: &mut Vec<u32>) {
    if let Some(cands) = idx
        .by_crate_stem
        .get(&(file.crate_name.clone(), seg.to_owned()))
    {
        out.extend(cands.iter().copied());
        return;
    }
    let mod_path = format!("crates/{}/src/{seg}/mod.rs", file.crate_name);
    if let Some(&dst) = idx.by_rel.get(&mod_path) {
        out.push(dst);
    }
}

fn expand_use_segments(rest: &str) -> Vec<String> {
    let mut segs = Vec::new();
    let trimmed = rest.trim();
    if let Some(inner) = trimmed.strip_prefix('{') {
        push_brace_idents(inner, &mut segs);
        return segs;
    }
    let mut parts = trimmed.split("::");
    if let Some(first) = parts.next().and_then(leading_ident) {
        segs.push(first.to_owned());
    }
    if let Some(second) = parts.next() {
        if let Some(inner) = second.trim().strip_prefix('{') {
            push_brace_idents(inner, &mut segs);
        } else if let Some(id) = leading_ident(second) {
            segs.push(id.to_owned());
        }
    }
    segs
}

fn push_brace_idents(inner: &str, out: &mut Vec<String>) {
    let inside = inner.split('}').next().unwrap_or(inner);
    for part in inside.split(',') {
        if let Some(id) = leading_ident(part.trim()) {
            out.push(id.to_owned());
        }
    }
}

fn extract_ts_targets(file: &ScannedFile, text: &str, idx: &LookupIndex) -> Vec<u32> {
    let mut out = Vec::new();
    for raw in text.lines() {
        let t = raw.trim();
        if !(t.starts_with("import ") || t.starts_with("export ")) {
            continue;
        }
        let Some(from_idx) = t.find(" from ") else {
            continue;
        };
        let spec = t[from_idx + 6..]
            .trim()
            .trim_end_matches(';')
            .trim_matches(&['\'', '"'][..]);
        if !spec.starts_with('.') {
            continue;
        }
        let norm = join_rel_path(&file.dir_path, spec);
        for ext in ["", ".ts", ".tsx", ".js", "/index.ts", "/index.js"] {
            let cand = format!("{norm}{ext}");
            if let Some(&dst) = idx.by_rel.get(&cand) {
                out.push(dst);
                break;
            }
        }
    }
    out
}

fn extract_py_targets(file: &ScannedFile, text: &str, idx: &LookupIndex) -> Vec<u32> {
    let mut out = Vec::new();
    for raw in text.lines() {
        let t = raw.trim();
        let target = if let Some(rest) = t.strip_prefix("from ") {
            rest.split_whitespace().next()
        } else if let Some(rest) = t.strip_prefix("import ") {
            rest.split(&[' ', ','][..]).next()
        } else {
            None
        };
        let Some(mod_spec) = target else {
            continue;
        };
        let clean = mod_spec.trim_start_matches('.');
        if let Some(stem) = clean.rsplit('.').next()
            && !stem.is_empty()
            && let Some(&dst) = idx
                .by_dir_stem
                .get(&(file.dir_path.clone(), stem.to_owned()))
        {
            out.push(dst);
        }
    }
    out
}

fn strip_rust_vis(s: &str) -> &str {
    if let Some(r) = s.strip_prefix("pub(")
        && let Some(end) = r.find(')')
    {
        return r[end + 1..].trim_start();
    }
    s.strip_prefix("pub ").map_or(s, str::trim_start)
}

fn leading_ident(s: &str) -> Option<&str> {
    let s = s.trim_start();
    let len = s
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
        .count();
    (len > 0).then_some(&s[..len])
}

fn join_rel_path(base_dir: &str, rel_spec: &str) -> String {
    let mut parts: Vec<&str> = if base_dir.is_empty() {
        Vec::new()
    } else {
        base_dir.split('/').collect()
    };
    for seg in rel_spec.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    parts.join("/")
}

//! Pure computation for the local accelerator. Only declaration metadata is cached.
//! The caller owns discovery, file reads, receipt validation and delivery.
use engram::source::parser::extract_symbols;
#[cfg(unix)]
use myelum_core::sha256_bytes;
use myelum_core::{SourceLanguage, detect_secret, supported_language_for_path, tokens::Tokenizer};
use serde::{Deserialize, Serialize};
use std::cell::Cell;
use std::collections::BTreeSet;
#[cfg(unix)]
use std::collections::VecDeque;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Decl {
    pub kind: String,
    pub is_call: bool,
    pub name: String,
    pub enclosing_symbol: Option<String>,
    pub first_line: u32,
    pub last_line: u32,
}

fn parse(path: &str, text: &str) -> Result<Vec<Decl>, &'static str> {
    let lang = supported_language_for_path(path).ok_or("no parser, use lines or ?literal")?;
    parse_lang(lang, text)
}

pub(crate) fn parse_lang(lang: SourceLanguage, text: &str) -> Result<Vec<Decl>, &'static str> {
    let symbols =
        extract_symbols(lang, text).map_err(|_| "parser unavailable, use lines or ?literal")?;
    Ok(symbols
        .into_iter()
        .map(|s| Decl {
            kind: s.kind,
            is_call: s.is_call,
            name: s.name,
            enclosing_symbol: s.enclosing_symbol,
            first_line: s.first_line,
            last_line: s.last_line,
        })
        .collect())
}

#[derive(Default, Clone, Copy)]
struct Stats {
    warm: bool,
    hits: usize,
    parses: usize,
}
thread_local! {
    static STATS:Cell<Stats>=Cell::default();
    static ENABLED:Cell<bool>=const { Cell::new(false) };
}

pub(crate) fn enable(offline: bool) {
    ENABLED.set(offline && crate::accelerator::requested());
}

pub(crate) fn stats() -> serde_json::Value {
    let s = STATS.get();
    serde_json::json!({"worker":s.warm,"index_hits":s.hits,"parses":s.parses})
}

pub(crate) fn count(codec: Tokenizer, text: &str) -> usize {
    if codec != Tokenizer::Reference
        && let Some(Reply::Count(n)) = worker_request(Request::Count {
            codec: codec.name(),
            text,
        })
    {
        STATS.set(Stats {
            warm: true,
            ..STATS.get()
        });
        return n;
    }
    codec.count(text)
}

// Each ordinary BPE token consumes at least one UTF-8 byte. If the bytes
// already fit, admission is exact without starting the tokenizer or worker.
// Statistics and tight budgets always get a real count.
pub(crate) fn check_budget(
    codec: Tokenizer,
    text: &str,
    limit: usize,
    stats: bool,
) -> Result<Option<usize>, String> {
    if !stats && text.len() <= limit {
        return Ok(None);
    }
    let used = count(codec, text);
    if used > limit {
        return Err(format!(
            "need {used} tokens, narrow selection or raise --budget"
        ));
    }
    Ok(stats.then_some(used))
}

fn record_index(hit: Option<bool>) {
    let s = STATS.get();
    STATS.set(Stats {
        warm: s.warm || hit.is_some(),
        hits: s.hits + usize::from(hit == Some(true)),
        parses: s.parses + usize::from(hit != Some(true)),
    });
}

fn worker_request(req: Request<'_>) -> Option<Reply> {
    let text = match req {
        Request::Count { text, .. }
        | Request::Index { text, .. }
        | Request::TestNames { text, .. } => text,
    };
    if !ENABLED.get() || detect_secret(text).is_some() {
        return None;
    }
    crate::accelerator::request(&req)
}

pub(crate) fn declarations(path: &str, text: &str, cache: bool) -> Result<Vec<Decl>, &'static str> {
    if cache
        && let Some(Reply::Index { decls, hit }) = worker_request(Request::Index { path, text })
    {
        record_index(Some(hit));
        return Ok(decls);
    }
    record_index(None);
    parse(path, text)
}

pub(crate) fn test_names(path: &str, text: &str) -> BTreeSet<String> {
    if let Some(Reply::TestNames { names, hit }) = worker_request(Request::TestNames { path, text })
    {
        record_index(Some(hit));
        return names;
    }
    record_index(None);
    parse(path, text)
        .map(|index| crate::verify_plan::declaration_keys(path, &index))
        .unwrap_or_default()
}

pub(crate) enum Request<'a> {
    Count { codec: &'a str, text: &'a str },
    Index { path: &'a str, text: &'a str },
    TestNames { path: &'a str, text: &'a str },
}

#[derive(Serialize, Deserialize)]
// The worker serializes borrowed metadata. Only the receiving process needs
// owned declarations. Both representations use the same JSON array on the wire.
pub(crate) enum Reply<T = Vec<Decl>> {
    Count(usize),
    Index { decls: T, hit: bool },
    TestNames { names: BTreeSet<String>, hit: bool },
    Local,
}

#[cfg(unix)]
#[derive(Default)]
pub(crate) struct Index {
    entries: VecDeque<Entry>,
    bytes: usize,
}

#[cfg(unix)]
struct Entry {
    path: [u8; 32],
    digest: [u8; 32],
    decls: Box<[Decl]>,
    size: usize,
}

#[cfg(unix)]
impl Index {
    fn latest(&self, hit: bool) -> Reply<&[Decl]> {
        self.entries
            .back()
            .map_or(Reply::Local, |entry| Reply::Index {
                decls: &entry.decls,
                hit,
            })
    }

    fn lookup(&mut self, path: &str, text: &str) -> Reply<&[Decl]> {
        let id = sha256_bytes(path.as_bytes());
        let hash = sha256_bytes(text.as_bytes());
        if let Some(i) = self.entries.iter().position(|v| v.path == id)
            && let Some(old) = self.entries.remove(i)
        {
            if old.digest == hash {
                self.entries.push_back(old);
                return self.latest(true);
            }
            self.bytes -= old.size;
        }
        let Ok(decls) = parse(path, text) else {
            return Reply::Local;
        };
        let size = decls
            .iter()
            .map(|d| {
                std::mem::size_of::<Decl>()
                    + d.name.len()
                    + d.kind.len()
                    + d.enclosing_symbol.as_ref().map_or(0, String::len)
            })
            .sum::<usize>()
            + 256;
        if size > 1024 * 1024 {
            return Reply::Local;
        }
        while self.entries.len() >= 64 || self.bytes + size > 8 * 1024 * 1024 {
            let Some(old) = self.entries.pop_front() else {
                break;
            };
            self.bytes -= old.size;
        }
        self.bytes += size;
        self.entries.push_back(Entry {
            path: id,
            digest: hash,
            decls: decls.into_boxed_slice(),
            size,
        });
        self.latest(false)
    }
    pub fn compute(&mut self, req: Request<'_>) -> Reply<&[Decl]> {
        match req {
            Request::Count { codec, text } => codec
                .parse::<Tokenizer>()
                .map_or(Reply::Local, |c| Reply::Count(c.count(text))),
            Request::Index { path, text } => self.lookup(path, text),
            Request::TestNames { path, text } => match self.lookup(path, text) {
                Reply::Index { decls, hit } => Reply::TestNames {
                    names: crate::verify_plan::declaration_keys(path, decls),
                    hit,
                },
                _ => Reply::Local,
            },
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    #[allow(clippy::expect_used)]
    fn planner_projection_shares_the_full_index_and_invalidates_on_edits() {
        let path = "lib.rs";
        let text = (0..4096)
            .map(|i| format!("pub fn function_{i}() {{}}\n"))
            .collect::<String>();
        let mut index = Index::default();
        let reply = index.compute(Request::TestNames { path, text: &text });
        let wire = serde_json::to_vec(&reply).expect("projection");
        let decoded: Reply = serde_json::from_slice(&wire).expect("client");
        let expected = (0..128)
            .map(|i| format!("function_{i}"))
            .collect::<BTreeSet<_>>();
        assert!(matches!(decoded, Reply::TestNames { names, hit: false } if names == expected));
        let full = index.compute(Request::Index { path, text: &text });
        assert!(matches!(full, Reply::Index { decls, hit: true } if decls.len() == 4096));
        let bytes = serde_json::to_vec(&full).expect("full index").len();
        assert!(wire.len() < bytes);
        eprintln!("projection bytes {} of {bytes}", wire.len());
        let edited = text.replacen("function_0", "function_z", 1);
        for hit in [false, true] {
            let projected = index.compute(Request::TestNames {
                path,
                text: &edited,
            });
            assert!(matches!(projected, Reply::TestNames { names, hit: h }
                if h == hit && names.contains("function_z") && !names.contains("function_0")));
        }
    }

    #[test]
    #[allow(clippy::expect_used)]
    fn borrowed_index_survives_wire_roundtrip_mutation_and_lru_eviction() {
        let mut index = Index::default();
        let mut query = |path: usize, name: &str, expected_hit: bool| {
            let path = format!("file{path}.rs");
            let text = format!("pub fn {name}() {{}}");
            let expected = parse(&path, &text).expect("parse");
            let reply = index.compute(Request::Index {
                path: &path,
                text: &text,
            });
            let encoded = serde_json::to_vec(&reply).expect("wire");
            let owned: Reply = serde_json::from_slice(&encoded).expect("decode");
            assert!(matches!(owned, Reply::Index { hit, .. } if hit == expected_hit));
            assert_eq!(
                encoded,
                serde_json::to_vec(&Reply::Index {
                    decls: expected,
                    hit: expected_hit,
                })
                .expect("oracle")
            );
            assert!(index.entries.len() <= 64 && index.bytes <= 8 * 1024 * 1024);
            assert_eq!(
                index.bytes,
                index.entries.iter().map(|e| e.size).sum::<usize>()
            );
        };
        for i in 0..64 {
            query(i, "alpha", false);
        }
        query(0, "alpha", true);
        query(64, "alpha", false);
        query(0, "alpha", true);
        query(1, "alpha", false);
        query(0, "bravo", false);
        query(0, "bravo", true);
        query(0, "alpha", false);
    }
}

//! Offline fail-closed HuggingFace `tokenizer.json` -> `.mbt` v1 Mode 1 (`PairMerge`) compiler.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::Read as _;
use std::path::Path;

use myelum_core::bpe_build::{Mode1Spec, build_mode1_mbt};
use myelum_core::bpe_loader::write_atomic_private_mbt;
use myelum_core::bpe_table::{MAX_MODE1_VOCAB, MbtTable};
use serde_json::{Map, Value, json};

const MAX_TOKENIZER_JSON_BYTES: u64 = 128 * 1024 * 1024;

struct CompiledSummary {
    sha256: String,
    vocab_count: u32,
    merges: usize,
    added_tokens: usize,
    max_piece_len: u16,
    bytes: usize,
}

/// Compile a supported HuggingFace `tokenizer.json` into a validated atomic `0600` `.mbt` v1 file.
pub(crate) fn compile_hf_vocab(
    input_path: &Path,
    out_path: &Path,
    as_json: bool,
) -> Result<String, String> {
    let raw = read_bounded_json(input_path)?;
    let root: Value =
        serde_json::from_slice(&raw).map_err(|e| format!("invalid tokenizer.json: {e}"))?;
    let mbt_bytes = compile_hf_value(&root)?;
    let header = MbtTable::validate_bytes(&mbt_bytes)
        .map_err(|e| format!("compiled .mbt failed self-validation: {e}"))?;
    let sha256 = write_atomic_private_mbt(out_path, &mbt_bytes)
        .map_err(|e| format!("failed to write .mbt atomically: {e}"))?;

    let summary = CompiledSummary {
        sha256,
        vocab_count: header.vocab_count,
        merges: root["model"]["merges"].as_array().map_or(0, Vec::len),
        added_tokens: root["added_tokens"].as_array().map_or(0, Vec::len),
        max_piece_len: header.max_piece_len,
        bytes: mbt_bytes.len(),
    };
    if as_json {
        Ok(format!(
            "{}\n",
            json!({
                "ok": true,
                "sha256": summary.sha256,
                "vocab_count": summary.vocab_count,
                "merges": summary.merges,
                "added_tokens": summary.added_tokens,
                "max_piece_len": summary.max_piece_len,
                "bytes": summary.bytes,
            })
        ))
    } else {
        Ok(format!("{}\n", summary.sha256))
    }
}

fn read_bounded_json(path: &Path) -> Result<Vec<u8>, String> {
    let file = File::open(path).map_err(|e| format!("cannot open tokenizer.json: {e}"))?;
    let mut data = Vec::new();
    file.take(MAX_TOKENIZER_JSON_BYTES + 1)
        .read_to_end(&mut data)
        .map_err(|e| format!("cannot read tokenizer.json: {e}"))?;
    if data.len() as u64 > MAX_TOKENIZER_JSON_BYTES {
        return Err("tokenizer.json exceeds 128 MiB limit".to_owned());
    }
    Ok(data)
}

pub(crate) fn compile_hf_value(root: &Value) -> Result<Vec<u8>, String> {
    let obj = root
        .as_object()
        .ok_or_else(|| "tokenizer.json root must be a JSON object".to_owned())?;
    validate_normalizer(obj.get("normalizer"))?;
    validate_pre_tokenizer(obj.get("pre_tokenizer"))?;

    let model = obj
        .get("model")
        .and_then(Value::as_object)
        .ok_or_else(|| "tokenizer.json missing object 'model'".to_owned())?;
    validate_model_config(model)?;

    let (vocab, vocab_count, mut max_piece_len) = parse_vocab(model.get("vocab"))?;
    let byte_fallback = extract_byte_fallback(&vocab, vocab_count)?;
    let added = parse_added_tokens(
        obj.get("added_tokens"),
        &vocab,
        vocab_count,
        &mut max_piece_len,
    )?;
    let merges = parse_merges(model.get("merges"), &vocab)?;

    let mut chars: Vec<(char, u32)> = Vec::new();
    for (&piece, &id) in &vocab {
        let mut iter = piece.chars();
        if let Some(ch) = iter.next()
            && iter.next().is_none()
        {
            chars.push((ch, id));
        }
    }
    let max_piece_len_u16 = u16::try_from(max_piece_len)
        .map_err(|_| format!("max_piece_len {max_piece_len} exceeds u16::MAX"))?;
    if max_piece_len_u16 == 0 {
        return Err("vocab must contain at least one non-empty piece".to_owned());
    }

    let mbt = build_mode1_mbt(&Mode1Spec {
        vocab_count,
        max_piece_len: max_piece_len_u16,
        byte_fallback: &byte_fallback,
        byte_fallback_sp: true,
        chars: &chars,
        merges: &merges,
        added_tokens: &added,
    })
    .map_err(|e| format!("failed to build .mbt v1: {e}"))?;
    MbtTable::validate_bytes(&mbt).map_err(|e| format!("compiled .mbt failed validation: {e}"))?;
    Ok(mbt)
}

fn validate_normalizer(value: Option<&Value>) -> Result<(), String> {
    let expected = json!({
        "type": "Replace",
        "pattern": { "String": " " },
        "content": "\u{2581}"
    });
    if value != Some(&expected) {
        return Err(
            "unsupported normalizer: expected exact Replace(' ' -> '\\u{2581}')".to_owned(),
        );
    }
    Ok(())
}

fn validate_pre_tokenizer(value: Option<&Value>) -> Result<(), String> {
    if matches!(value, None | Some(Value::Null)) {
        return Ok(());
    }
    let expected = json!({
        "type": "Split",
        "pattern": { "String": " " },
        "behavior": "MergedWithPrevious",
        "invert": false
    });
    if value != Some(&expected) {
        return Err(
            "unsupported pre_tokenizer: expected null or Split(' ', MergedWithPrevious, false)"
                .to_owned(),
        );
    }
    Ok(())
}

fn validate_model_config(model: &Map<String, Value>) -> Result<(), String> {
    if model.get("type").and_then(Value::as_str) != Some("BPE") {
        return Err("unsupported model.type: expected \"BPE\"".to_owned());
    }
    if !matches!(model.get("dropout"), None | Some(Value::Null)) {
        return Err("unsupported model.dropout: must be null".to_owned());
    }
    for key in ["continuing_subword_prefix", "end_of_word_suffix"] {
        match model.get(key) {
            None | Some(Value::Null) => {}
            Some(Value::String(s)) if s.is_empty() => {}
            _ => return Err(format!("unsupported model.{key}: must be null or \"\"")),
        }
    }
    match model.get("ignore_merges") {
        None | Some(Value::Null) | Some(Value::Bool(false)) => {}
        _ => return Err("unsupported model.ignore_merges: must be false".to_owned()),
    }
    if model.get("byte_fallback") != Some(&Value::Bool(true)) {
        return Err("unsupported model.byte_fallback: must be true".to_owned());
    }
    Ok(())
}

fn parse_vocab(val: Option<&Value>) -> Result<(HashMap<&str, u32>, u32, usize), String> {
    let map = val
        .and_then(Value::as_object)
        .ok_or_else(|| "model.vocab must be a JSON object".to_owned())?;
    if map.is_empty() || map.len() > MAX_MODE1_VOCAB as usize {
        return Err(format!(
            "model.vocab size {} out of supported 1..={MAX_MODE1_VOCAB} range",
            map.len()
        ));
    }
    let vocab_count =
        u32::try_from(map.len()).map_err(|_| "vocab count u32 overflow".to_owned())?;
    let mut vocab: HashMap<&str, u32> = HashMap::with_capacity(map.len());
    let mut seen_ids = vec![false; map.len()];
    let mut max_len = 0usize;

    for (piece, id_val) in map {
        let Some(id_u64) = id_val.as_u64() else {
            return Err("model.vocab contains non-integer token ID".to_owned());
        };
        let id = u32::try_from(id_u64).map_err(|_| "vocab token ID overflow".to_owned())?;
        if id >= vocab_count {
            return Err(format!("vocab token ID {id} >= vocab_count {vocab_count}"));
        }
        if seen_ids[id as usize] {
            return Err(format!("duplicate token ID {id} in model.vocab"));
        }
        seen_ids[id as usize] = true;
        max_len = max_len.max(piece.len());
        vocab.insert(piece.as_str(), id);
    }
    Ok((vocab, vocab_count, max_len))
}

fn extract_byte_fallback(
    vocab: &HashMap<&str, u32>,
    vocab_count: u32,
) -> Result<[u32; 256], String> {
    let mut table = [u32::MAX; 256];
    for (byte, slot) in table.iter_mut().enumerate() {
        let key = format!("<0x{byte:02X}>");
        let Some(&id) = vocab.get(key.as_str()) else {
            return Err(format!("missing required byte_fallback token {key}"));
        };
        if id >= vocab_count {
            return Err(format!("byte_fallback token {key} ID out of range"));
        }
        *slot = id;
    }
    Ok(table)
}

fn parse_added_tokens<'a>(
    val: Option<&'a Value>,
    vocab: &HashMap<&str, u32>,
    vocab_count: u32,
    max_piece_len: &mut usize,
) -> Result<Vec<(u32, &'a str)>, String> {
    let Some(raw) = val else {
        return Ok(Vec::new());
    };
    if raw.is_null() {
        return Ok(Vec::new());
    }
    let arr = raw
        .as_array()
        .ok_or_else(|| "added_tokens must be a JSON array".to_owned())?;
    let mut out = Vec::with_capacity(arr.len());
    let mut seen: HashSet<&str> = HashSet::with_capacity(arr.len());

    for entry in arr {
        let obj = entry
            .as_object()
            .ok_or_else(|| "added_tokens entry must be a JSON object".to_owned())?;
        for flag in ["normalized", "single_word", "lstrip", "rstrip"] {
            if obj.get(flag) != Some(&Value::Bool(false)) {
                return Err(format!(
                    "unsupported added_token flag {flag}: must be false"
                ));
            }
        }
        let content = obj
            .get("content")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "added_token content must be a non-empty string".to_owned())?;
        let id_u64 = obj
            .get("id")
            .and_then(Value::as_u64)
            .ok_or_else(|| "added_token id must be an unsigned integer".to_owned())?;
        let id = u32::try_from(id_u64).map_err(|_| "added_token id overflow".to_owned())?;
        if id >= vocab_count {
            return Err(format!("added_token id {id} >= vocab_count {vocab_count}"));
        }
        if let Some(&vocab_id) = vocab.get(content)
            && vocab_id != id
        {
            return Err(format!(
                "added_token id {id} disagrees with model.vocab id {vocab_id}"
            ));
        }
        if !seen.insert(content) {
            return Err("duplicate content in added_tokens".to_owned());
        }
        *max_piece_len = (*max_piece_len).max(content.len());
        out.push((id, content));
    }
    Ok(out)
}

fn parse_merges(
    val: Option<&Value>,
    vocab: &HashMap<&str, u32>,
) -> Result<Vec<(u32, u32, u32, u32)>, String> {
    let arr = val
        .and_then(Value::as_array)
        .ok_or_else(|| "model.merges must be a JSON array".to_owned())?;
    let mut merges = Vec::with_capacity(arr.len());
    let mut seen_pairs: HashSet<(u32, u32)> = HashSet::with_capacity(arr.len());
    let mut combined = String::new();

    for (idx, item) in arr.iter().enumerate() {
        let (a, b) = decode_merge_pair(item)?;
        if a.is_empty() || b.is_empty() {
            return Err(format!("merge #{idx} has empty operand"));
        }
        let &left = vocab
            .get(a)
            .ok_or_else(|| format!("merge #{idx} left operand absent from vocab"))?;
        let &right = vocab
            .get(b)
            .ok_or_else(|| format!("merge #{idx} right operand absent from vocab"))?;
        combined.clear();
        combined.push_str(a);
        combined.push_str(b);
        let &merged = vocab
            .get(combined.as_str())
            .ok_or_else(|| format!("merge #{idx} concatenated result absent from vocab"))?;
        if !seen_pairs.insert((left, right)) {
            return Err(format!("duplicate merge pair at rank {idx}"));
        }
        let rank = u32::try_from(idx).map_err(|_| "merge rank u32 overflow".to_owned())?;
        merges.push((left, right, merged, rank));
    }
    Ok(merges)
}

fn decode_merge_pair(item: &Value) -> Result<(&str, &str), String> {
    if let Some(pair) = item.as_array() {
        if pair.len() != 2 {
            return Err("array merge entry must have exactly 2 elements".to_owned());
        }
        let a = pair[0]
            .as_str()
            .ok_or_else(|| "merge left must be string".to_owned())?;
        let b = pair[1]
            .as_str()
            .ok_or_else(|| "merge right must be string".to_owned())?;
        return Ok((a, b));
    }
    if let Some(s) = item.as_str() {
        let mut parts = s.split(' ');
        if let (Some(a), Some(b), None) = (parts.next(), parts.next(), parts.next()) {
            return Ok((a, b));
        }
    }
    Err("merge entry must be [a, b] or 'a b'".to_owned())
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    fn minimal_valid_hf() -> Value {
        let mut vocab = Map::new();
        for b in 0..256u32 {
            vocab.insert(format!("<0x{b:02X}>"), json!(b));
        }
        vocab.insert("\u{2581}".into(), json!(256));
        vocab.insert("a".into(), json!(257));
        vocab.insert("b".into(), json!(258));
        vocab.insert("ab".into(), json!(259));
        vocab.insert("<bos>".into(), json!(260));
        json!({
            "normalizer": { "type": "Replace", "pattern": { "String": " " }, "content": "\u{2581}" },
            "pre_tokenizer": { "type": "Split", "pattern": { "String": " " }, "behavior": "MergedWithPrevious", "invert": false },
            "added_tokens": [{
                "id": 260,
                "content": "<bos>",
                "single_word": false,
                "lstrip": false,
                "rstrip": false,
                "normalized": false,
                "special": true
            }],
            "model": {
                "type": "BPE",
                "dropout": null,
                "continuing_subword_prefix": null,
                "end_of_word_suffix": null,
                "byte_fallback": true,
                "ignore_merges": false,
                "vocab": vocab,
                "merges": [["a", "b"]]
            }
        })
    }

    #[test]
    fn accepts_minimal_valid_hf_and_null_pre_tokenizer() {
        let mut doc = minimal_valid_hf();
        let bytes = compile_hf_value(&doc).expect("compile valid");
        let table = MbtTable::from_owned(bytes).expect("validate");
        assert_eq!(table.encode_with_special("<bos>ab"), vec![260, 259]);
        assert_eq!(table.encode_ordinary(" ab"), vec![256, 259]);

        doc["pre_tokenizer"] = Value::Null;
        assert!(compile_hf_value(&doc).is_ok());
    }

    #[test]
    fn rejects_every_unsupported_hf_configuration_fail_closed() {
        type Mutator = fn(&mut Value);
        let cases: [(&str, Mutator); 16] = [
            ("non-BPE model", |d| d["model"]["type"] = json!("Unigram")),
            ("non-null dropout", |d| d["model"]["dropout"] = json!(0.1)),
            ("continuing_subword_prefix", |d| {
                d["model"]["continuing_subword_prefix"] = json!("##");
            }),
            ("end_of_word_suffix", |d| {
                d["model"]["end_of_word_suffix"] = json!("</w>");
            }),
            ("ignore_merges true", |d| {
                d["model"]["ignore_merges"] = json!(true);
            }),
            ("byte_fallback false", |d| {
                d["model"]["byte_fallback"] = json!(false);
            }),
            ("missing <0xFF>", |d| {
                d["model"]["vocab"]
                    .as_object_mut()
                    .unwrap()
                    .remove("<0xFF>");
            }),
            ("bad normalizer", |d| {
                d["normalizer"] = json!({"type": "NFKC"})
            }),
            ("bad pre_tokenizer", |d| {
                d["pre_tokenizer"] = json!({"type": "ByteLevel"});
            }),
            ("added normalized=true", |d| {
                d["added_tokens"][0]["normalized"] = json!(true);
            }),
            ("added single_word=true", |d| {
                d["added_tokens"][0]["single_word"] = json!(true);
            }),
            ("added lstrip=true", |d| {
                d["added_tokens"][0]["lstrip"] = json!(true);
            }),
            ("added rstrip=true", |d| {
                d["added_tokens"][0]["rstrip"] = json!(true);
            }),
            ("added vocab id mismatch", |d| {
                d["added_tokens"][0]["id"] = json!(259);
            }),
            ("merge missing target", |d| {
                d["model"]["merges"] = json!([["b", "a"]]);
            }),
            ("duplicate merge", |d| {
                d["model"]["merges"] = json!([["a", "b"], ["a", "b"]]);
            }),
        ];
        for (label, mutate) in cases {
            let mut doc = minimal_valid_hf();
            mutate(&mut doc);
            assert!(
                compile_hf_value(&doc).is_err(),
                "expected rejection for malformed case: {label}"
            );
        }
    }
}

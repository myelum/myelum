//! Pure-Rust SQLite `unicode61` tokenizer helpers: NFD combining-mark absorption, Latin
//! diacritic folding, and hybrid camelCase/PascalCase query extraction (`#![forbid(unsafe_code)]`).

use std::collections::BTreeSet;

use crate::core::ident::split_identifier;

/// Parsed literal tokens, compound camelCase/PascalCase FTS5 groups, and raw terms for a query.
pub(crate) struct HybridQueryTerms {
    pub(crate) literal_tokens: Vec<String>,
    pub(crate) raw_lower_tokens: Vec<String>,
    pub(crate) groups: Vec<(String, Vec<String>)>,
    pub(crate) subwords: Vec<String>,
    pub(crate) raw_terms: Vec<String>,
}

/// Builds folded literal tokens, compound camelCase/PascalCase FTS5 OR-groups, and raw query
/// terms for hybrid page-1 `memory_search` matching and snapshot-pure BM25 scoring.
#[must_use]
pub(crate) fn build_hybrid_query_terms(query: &str) -> HybridQueryTerms {
    let mut literal_tokens = Vec::new();
    let mut raw_lower_tokens = Vec::new();
    let mut groups: Vec<(String, Vec<String>)> = Vec::new();
    let mut subwords = Vec::new();
    let mut seen_subwords = BTreeSet::new();
    let mut raw_terms = Vec::new();
    for part in query.split_whitespace() {
        let lower = part.to_lowercase();
        if !lower.is_empty() && !raw_terms.contains(&lower) {
            raw_terms.push(lower);
        }
    }
    stream_unicode61_raw_tokens(query, |raw| {
        let folded = fold_fragment(raw);
        if folded.is_empty() {
            return;
        }
        let parts: Vec<String> = split_identifier(raw)
            .into_iter()
            .map(|p| fold_fragment(&p))
            .filter(|p| !p.is_empty())
            .collect();
        if parts.len() > 1 {
            record_compound_group(
                &folded,
                parts,
                &mut seen_subwords,
                &mut subwords,
                &mut groups,
            );
        }
        literal_tokens.push(folded);
        raw_lower_tokens.push(raw.to_lowercase());
    });
    HybridQueryTerms {
        literal_tokens,
        raw_lower_tokens,
        groups,
        subwords,
        raw_terms,
    }
}

fn record_compound_group(
    folded: &str,
    parts: Vec<String>,
    seen_subwords: &mut BTreeSet<String>,
    subwords: &mut Vec<String>,
    groups: &mut Vec<(String, Vec<String>)>,
) {
    for p in &parts {
        if seen_subwords.insert(p.clone()) {
            subwords.push(p.clone());
        }
    }
    if !groups.iter().any(|(j, _)| j == folded) {
        groups.push((folded.to_owned(), parts));
    }
}

/// Returns `true` for Unicode combining marks (`Mn`/`Mc`/`Me`) that attach to a preceding
/// alphanumeric character instead of splitting a token under `unicode61`.
#[inline]
#[must_use]
pub(super) fn is_combining_mark(ch: char) -> bool {
    matches!(
        ch,
        '\u{0300}'..='\u{036F}'
            | '\u{1AB0}'..='\u{1AFF}'
            | '\u{1DC0}'..='\u{1DFF}'
            | '\u{20D0}'..='\u{20FF}'
            | '\u{FE20}'..='\u{FE2F}'
    )
}

/// Folds Latin-1, Latin Extended-A/B (including Romanian `Ș/ș`/`Ț/ț`), and Latin Extended
/// Additional accented characters to lowercase ASCII equivalents matching SQLite
/// `fts5UnicodeFold` / `remove_diacritics`.
#[must_use]
pub(super) fn fold_latin_char(ch: char) -> Option<&'static str> {
    let code = ch as u32;
    if !(0x00C0..=0x024F).contains(&code) && !(0x1E00..=0x1EFF).contains(&code) && code != 0x1E9E {
        return None;
    }
    let folded = match ch {
        'À' | 'Á' | 'Â' | 'Ã' | 'Ä' | 'Å' | 'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' | 'Ā' | 'ā' | 'Ă'
        | 'ă' | 'Ą' | 'ą' | 'Ǎ' | 'ǎ' | 'Ǟ' | 'ǟ' | 'Ǻ' | 'ǻ' | 'Ȁ' | 'ȁ' | 'Ȃ' | 'ȃ' | 'Ȧ'
        | 'ȧ' | 'Ạ' | 'ạ' | 'Ả' | 'ả' | 'Ấ' | 'ấ' | 'Ầ' | 'ầ' | 'Ẩ' | 'ẩ' | 'Ẫ' | 'ẫ' | 'Ậ'
        | 'ậ' | 'Ắ' | 'ắ' | 'Ằ' | 'ằ' | 'Ẳ' | 'ẳ' | 'Ẵ' | 'ẵ' | 'Ặ' | 'ặ' | 'Ḁ' | 'ḁ' => {
            "a"
        }
        'Ḃ' | 'ḃ' | 'Ḅ' | 'ḅ' | 'Ḇ' | 'ḇ' => "b",
        'Ç' | 'ç' | 'Ć' | 'ć' | 'Ĉ' | 'ĉ' | 'Ċ' | 'ċ' | 'Č' | 'č' | 'Ḉ' | 'ḉ' => "c",
        'Ď' | 'ď' | 'Ḋ' | 'ḋ' | 'Ḍ' | 'ḍ' | 'Ḏ' | 'ḏ' | 'Ḑ' | 'ḑ' | 'Ḓ' | 'ḓ' => {
            "d"
        }
        'È' | 'É' | 'Ê' | 'Ë' | 'è' | 'é' | 'ê' | 'ë' | 'Ē' | 'ē' | 'Ĕ' | 'ĕ' | 'Ė' | 'ė' | 'Ę'
        | 'ę' | 'Ě' | 'ě' | 'Ȅ' | 'ȅ' | 'Ȇ' | 'ȇ' | 'Ȩ' | 'ȩ' | 'Ḕ' | 'ḕ' | 'Ḗ' | 'ḗ' | 'Ḙ'
        | 'ḙ' | 'Ḛ' | 'ḛ' | 'Ḝ' | 'ḝ' | 'Ẹ' | 'ẹ' | 'Ẻ' | 'ẻ' | 'Ẽ' | 'ẽ' | 'Ế' | 'ế' | 'Ề'
        | 'ề' | 'Ể' | 'ể' | 'Ễ' | 'ễ' | 'Ệ' | 'ệ' => "e",
        'Ḟ' | 'ḟ' => "f",
        'Ĝ' | 'ĝ' | 'Ğ' | 'ğ' | 'Ġ' | 'ġ' | 'Ģ' | 'ģ' | 'Ǧ' | 'ǧ' | 'Ǵ' | 'ǵ' | 'Ḡ' | 'ḡ' => {
            "g"
        }
        'Ĥ' | 'ĥ' | 'Ȟ' | 'ȟ' | 'Ḣ' | 'ḣ' | 'Ḥ' | 'ḥ' | 'Ḧ' | 'ḧ' | 'Ḩ' | 'ḩ' | 'Ḫ' | 'ḫ' | 'ẖ' => {
            "h"
        }
        'Ì' | 'Í' | 'Î' | 'Ï' | 'ì' | 'í' | 'î' | 'ï' | 'Ĩ' | 'ĩ' | 'Ī' | 'ī' | 'Ĭ' | 'ĭ' | 'Į'
        | 'į' | 'İ' | 'Ǐ' | 'ǐ' | 'Ȉ' | 'ȉ' | 'Ȋ' | 'ȋ' | 'Ḭ' | 'ḭ' | 'Ḯ' | 'ḯ' | 'Ỉ' | 'ỉ'
        | 'Ị' | 'ị' => "i",
        'Ĵ' | 'ĵ' | 'ǰ' => "j",
        'Ķ' | 'ķ' | 'Ǩ' | 'ǩ' | 'Ḱ' | 'ḱ' | 'Ḳ' | 'ḳ' | 'Ḵ' | 'ḵ' => "k",
        'Ĺ' | 'ĺ' | 'Ļ' | 'ļ' | 'Ľ' | 'ľ' | 'Ḷ' | 'ḷ' | 'Ḹ' | 'ḹ' | 'Ḻ' | 'ḻ' | 'Ḽ' | 'ḽ' => {
            "l"
        }
        'Ḿ' | 'ḿ' | 'Ṁ' | 'ṁ' | 'Ṃ' | 'ṃ' => "m",
        'Ñ' | 'ñ' | 'Ń' | 'ń' | 'Ņ' | 'ņ' | 'Ň' | 'ň' | 'Ǹ' | 'ǹ' | 'Ṅ' | 'ṅ' | 'Ṇ' | 'ṇ' | 'Ṉ'
        | 'ṉ' | 'Ṋ' | 'ṋ' => "n",
        'Ò' | 'Ó' | 'Ô' | 'Õ' | 'Ö' | 'ò' | 'ó' | 'ô' | 'õ' | 'ö' | 'Ō' | 'ō' | 'Ŏ' | 'ŏ' | 'Ő'
        | 'ő' | 'Ơ' | 'ơ' | 'Ǒ' | 'ǒ' | 'Ǫ' | 'ǫ' | 'Ǭ' | 'ǭ' | 'Ȍ' | 'ȍ' | 'Ȏ' | 'ȏ' | 'Ȫ'
        | 'ȫ' | 'Ȭ' | 'ȭ' | 'Ȯ' | 'ȯ' | 'Ȱ' | 'ȱ' | 'Ṍ' | 'ṍ' | 'Ṏ' | 'ṏ' | 'Ṑ' | 'ṑ' | 'Ṓ'
        | 'ṓ' | 'Ọ' | 'ọ' | 'Ỏ' | 'ỏ' | 'Ố' | 'ố' | 'Ồ' | 'ồ' | 'Ổ' | 'ổ' | 'Ỗ' | 'ỗ' | 'Ộ'
        | 'ộ' | 'Ớ' | 'ớ' | 'Ờ' | 'ờ' | 'Ở' | 'ở' | 'Ỡ' | 'ỡ' | 'Ợ' | 'ợ' => {
            "o"
        }
        'Ṕ' | 'ṕ' | 'Ṗ' | 'ṗ' => "p",
        'Ŕ' | 'ŕ' | 'Ŗ' | 'ŗ' | 'Ř' | 'ř' | 'Ȑ' | 'ȑ' | 'Ȓ' | 'ȓ' | 'Ṙ' | 'ṙ' | 'Ṛ' | 'ṛ' | 'Ṝ'
        | 'ṝ' | 'Ṟ' | 'ṟ' => "r",
        'Ś' | 'ś' | 'Ŝ' | 'ŝ' | 'Ş' | 'ş' | 'Š' | 'š' | 'Ș' | 'ș' | 'Ṡ' | 'ṡ' | 'Ṣ' | 'ṣ' | 'Ṥ'
        | 'ṥ' | 'Ṧ' | 'ṧ' | 'Ṩ' | 'ṩ' | 'ſ' | 'ẛ' => "s",
        'Ţ' | 'ţ' | 'Ť' | 'ť' | 'Ț' | 'ț' | 'Ṫ' | 'ṫ' | 'Ṭ' | 'ṭ' | 'Ṯ' | 'ṯ' | 'Ṱ' | 'ṱ' | 'ẗ' => {
            "t"
        }
        'Ù' | 'Ú' | 'Û' | 'Ü' | 'ù' | 'ú' | 'û' | 'ü' | 'Ũ' | 'ũ' | 'Ū' | 'ū' | 'Ŭ' | 'ŭ' | 'Ů'
        | 'ů' | 'Ű' | 'ű' | 'Ų' | 'ų' | 'Ư' | 'ư' | 'Ǔ' | 'ǔ' | 'Ǖ' | 'ǖ' | 'Ǘ' | 'ǘ' | 'Ǚ'
        | 'ǚ' | 'Ǜ' | 'ǜ' | 'Ȕ' | 'ȕ' | 'Ȗ' | 'ȗ' | 'Ṳ' | 'ṳ' | 'Ṵ' | 'ṵ' | 'Ṷ' | 'ṷ' | 'Ṹ'
        | 'ṹ' | 'Ṻ' | 'ṻ' | 'Ụ' | 'ụ' | 'Ủ' | 'ủ' | 'Ứ' | 'ứ' | 'Ừ' | 'ừ' | 'Ử' | 'ử' | 'Ữ'
        | 'ữ' | 'Ự' | 'ự' => "u",
        'Ṽ' | 'ṽ' | 'Ṿ' | 'ṿ' => "v",
        'Ŵ' | 'ŵ' | 'Ẁ' | 'ẁ' | 'Ẃ' | 'ẃ' | 'Ẅ' | 'ẅ' | 'Ẇ' | 'ẇ' | 'Ẉ' | 'ẉ' | 'ẘ' => {
            "w"
        }
        'Ẋ' | 'ẋ' | 'Ẍ' | 'ẍ' => "x",
        'Ý' | 'ý' | 'ÿ' | 'Ŷ' | 'ŷ' | 'Ÿ' | 'Ȳ' | 'ȳ' | 'Ẏ' | 'ẏ' | 'ẙ' | 'Ỳ' | 'ỳ' | 'Ỵ' | 'ỵ'
        | 'Ỷ' | 'ỷ' | 'Ỹ' | 'ỹ' => "y",
        'Ź' | 'ź' | 'Ż' | 'ż' | 'Ž' | 'ž' | 'Ẑ' | 'ẑ' | 'Ẓ' | 'ẓ' | 'Ẕ' | 'ẕ' => {
            "z"
        }
        // Characters SQLite `unicode61` keeps distinct (`ß`, `æ`, `œ`, `ø`, `ł`, `đ`, `ð`, `þ`, `ı`)
        // fall through to `ch.to_lowercase()` so `memory_fts MATCH` retains exact recall.
        _ => return None,
    };
    Some(folded)
}

/// Streams lowercased, diacritic-folded `unicode61` tokens from `text`, absorbing NFD combining
/// marks attached to active alphanumeric tokens instead of splitting them.
pub(super) fn stream_unicode61_folded_tokens(text: &str, mut on_token: impl FnMut(&str)) {
    let mut cur = String::new();
    stream_unicode61_folded_tokens_with_buf(text, &mut cur, &mut on_token);
}

/// Reusable-buffer variant of [`stream_unicode61_folded_tokens`].
pub(super) fn stream_unicode61_folded_tokens_with_buf(
    text: &str,
    buf: &mut String,
    mut on_token: impl FnMut(&str),
) {
    buf.clear();
    for ch in text.chars() {
        if is_combining_mark(ch) {
            continue;
        }
        if ch.is_alphanumeric() {
            if let Some(folded) = fold_latin_char(ch) {
                buf.push_str(folded);
            } else {
                buf.extend(ch.to_lowercase());
            }
        } else if !buf.is_empty() {
            on_token(buf.as_str());
            buf.clear();
        }
    }
    if !buf.is_empty() {
        on_token(buf.as_str());
        buf.clear();
    }
}

/// Streams raw-casing alphanumeric tokens from `text`, absorbing NFD combining marks so
/// camelCase/PascalCase boundaries remain intact for `split_identifier`.
pub(super) fn stream_unicode61_raw_tokens(text: &str, mut on_token: impl FnMut(&str)) {
    let mut cur = String::new();
    for ch in text.chars() {
        if is_combining_mark(ch) {
            continue;
        }
        if ch.is_alphanumeric() {
            cur.push(ch);
        } else if !cur.is_empty() {
            on_token(cur.as_str());
            cur.clear();
        }
    }
    if !cur.is_empty() {
        on_token(cur.as_str());
    }
}

/// Folds a single token or subword fragment into lowercase diacritic-stripped form.
#[must_use]
pub(super) fn fold_fragment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if is_combining_mark(ch) {
            continue;
        }
        if ch.is_alphanumeric() {
            if let Some(folded) = fold_latin_char(ch) {
                out.push_str(folded);
            } else {
                out.extend(ch.to_lowercase());
            }
        }
    }
    out
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "unit tests verify 100% parity with bundled SQLite unicode61 remove_diacritics 2"
)]
mod tests {
    use super::*;
    use rusqlite::{Connection, params};

    #[test]
    fn fold_latin_matches_bundled_sqlite_unicode61_remove_diacritics_2_exhaustively() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE VIRTUAL TABLE t USING fts5(x, tokenize='unicode61 remove_diacritics 2');",
        )
        .unwrap();

        for cp in (0x00C0u32..=0x024Fu32).chain(0x1E00u32..=0x1EFFu32) {
            let Some(ch) = char::from_u32(cp) else {
                continue;
            };
            if !ch.is_alphanumeric() {
                continue;
            }
            let doc = format!("z{ch}z");
            let query = fold_fragment(&doc);
            conn.execute("DELETE FROM t", []).unwrap();
            conn.execute("INSERT INTO t(x) VALUES (?1)", params![doc])
                .unwrap();
            let hits: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM t WHERE t MATCH ?1",
                    params![format!("\"{query}\"")],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(
                hits, 1,
                "fold_fragment mismatch vs bundled SQLite remove_diacritics 2 for U+{cp:04X} ({ch}): query={query:?}"
            );
        }
    }
}

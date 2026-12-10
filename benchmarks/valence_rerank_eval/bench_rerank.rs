#![forbid(unsafe_code)]

//! Standalone zero-dependency pure-integer Rust latency microbenchmark for Track 2 VALENCE-Rerank.
//!
//! Strictly offline, `#![forbid(unsafe_code)]`, zero floats, bounded stdin read.
//! Measures realistic warm in-process CPU time (p50/p95/p99 in nanoseconds) to extract the
//! 28-dim Q10 feature vector for a full boot packet and score with Q10 Linear + Q10 ODT.

use std::collections::{HashMap, HashSet};
use std::io::{self, Read};
use std::process::ExitCode;
use std::time::Instant;

const Q10: i32 = 1024;
const NUM_FEATS: usize = 28;
const MAX_STDIN_BYTES: u64 = 128 * 1024 * 1024;

struct LinearModel {
    w: [i16; NUM_FEATS],
    bias: i32,
}

struct OdtTree {
    splits: [(u8, i16); 3],
    leaves: [i16; 8],
}

struct OdtModel {
    base_q12: i32,
    trees: Vec<OdtTree>,
}

struct Candidate {
    kind: u8,
    created_at: i64,
    heat: u16,
    id: String,
    title: String,
    text: String,
    tags: Vec<String>,
    ev_path: String,
    ev_sym: String,
}

struct Packet {
    brief: String,
    ts: i64,
    cands: Vec<Candidate>,
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self.pos.checked_add(n).ok_or("overflow")?;
        let slice = self.buf.get(self.pos..end).ok_or("unexpected EOF")?;
        self.pos = end;
        Ok(slice)
    }
    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, String> {
        let b: [u8; 2] = self.take(2)?.try_into().map_err(|_| "u16")?;
        Ok(u16::from_le_bytes(b))
    }
    fn i16(&mut self) -> Result<i16, String> {
        let b: [u8; 2] = self.take(2)?.try_into().map_err(|_| "i16")?;
        Ok(i16::from_le_bytes(b))
    }
    fn u32(&mut self) -> Result<u32, String> {
        let b: [u8; 4] = self.take(4)?.try_into().map_err(|_| "u32")?;
        Ok(u32::from_le_bytes(b))
    }
    fn i32(&mut self) -> Result<i32, String> {
        let b: [u8; 4] = self.take(4)?.try_into().map_err(|_| "i32")?;
        Ok(i32::from_le_bytes(b))
    }
    fn i64(&mut self) -> Result<i64, String> {
        let b: [u8; 8] = self.take(8)?.try_into().map_err(|_| "i64")?;
        Ok(i64::from_le_bytes(b))
    }
    fn str_n(&mut self, n: usize) -> Result<String, String> {
        Ok(String::from_utf8_lossy(self.take(n)?).into_owned())
    }
}

/// Pure-integer `floor(1024 * ln(1 + x))` using bit-length + 4-bit linear interpolation.
#[inline]
fn slog1p_q10(x: u32) -> i32 {
    if x == 0 {
        return 0;
    }
    let v = u64::from(x) + 1;
    let msb = 63 - v.leading_zeros();
    // ln(2) * 1024 = 710 (exact 709.78)
    let frac = ((v << (32 - msb.min(32))) >> 24) & 0xFF;
    let ln_base = (msb as i32) * 710;
    // ln(1 + f/256) * 1024 ~= f * 710 / 256 (accurate within ~4% for feature scaling)
    ln_base + ((frac as i32) * 710) / 256
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

fn tokenize_hashes(text: &str, words: &mut Vec<u64>, subs: &mut Vec<u64>, paths: &mut HashSet<u64>, syms: &mut HashSet<u64>) {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    let mut tmp = Vec::with_capacity(64);
    while i < bytes.len() {
        while i < bytes.len() && !is_tok_char(bytes[i]) {
            i += 1;
        }
        let start = i;
        while i < bytes.len() && is_tok_char(bytes[i]) {
            i += 1;
        }
        if i <= start + 1 {
            continue;
        }
        let raw = &bytes[start..i];
        tmp.clear();
        let mut has_slash = false;
        let mut has_under = false;
        let mut has_upper_mid = false;
        for (idx, &b) in raw.iter().enumerate() {
            if b == b'/' {
                has_slash = true;
            }
            if b == b'_' {
                has_under = true;
            }
            if idx > 0 && b.is_ascii_uppercase() {
                has_upper_mid = true;
            }
            tmp.push(b.to_ascii_lowercase());
        }
        let h = fnv1a_64(&tmp);
        words.push(h);
        if has_slash && raw.len() >= 6 {
            paths.insert(h);
        }
        if (has_under || has_upper_mid) && raw.len() >= 5 {
            syms.insert(h);
        }
        // Split subwords on _, ., /, -
        let mut s_start = 0usize;
        for (idx, &b) in tmp.iter().enumerate() {
            if matches!(b, b'_' | b'.' | b'/' | b'-') {
                if idx > s_start + 1 {
                    subs.push(fnv1a_64(&tmp[s_start..idx]));
                }
                s_start = idx + 1;
            }
        }
        if tmp.len() > s_start + 1 {
            subs.push(fnv1a_64(&tmp[s_start..]));
        }
    }
}

#[inline]
fn is_tok_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'/' | b'-')
}

fn extract_packet_q10(pkt: &Packet) -> Vec<[i32; NUM_FEATS]> {
    let n = pkt.cands.len();
    if n == 0 {
        return Vec::new();
    }
    let mut b_words = Vec::with_capacity(64);
    let mut b_subs = Vec::with_capacity(96);
    let mut b_paths = HashSet::new();
    let mut b_syms = HashSet::new();
    tokenize_hashes(&pkt.brief, &mut b_words, &mut b_subs, &mut b_paths, &mut b_syms);
    let b_wset: HashSet<u64> = b_words.iter().copied().collect();
    let b_sset: HashSet<u64> = b_subs.iter().copied().collect();

    let mut df: HashMap<u64, u32> = HashMap::with_capacity(256);
    let mut cand_tf: Vec<HashMap<u64, u32>> = Vec::with_capacity(n);
    let mut cand_sub_tf: Vec<HashMap<u64, u32>> = Vec::with_capacity(n);
    let mut cand_paths: Vec<HashSet<u64>> = Vec::with_capacity(n);
    let mut cand_syms: Vec<HashSet<u64>> = Vec::with_capacity(n);
    let mut cand_lens: Vec<u32> = Vec::with_capacity(n);
    let mut tot_len: u64 = 0;

    for c in &pkt.cands {
        let mut mw = Vec::with_capacity(64);
        let mut ms = Vec::with_capacity(96);
        let mut mp = HashSet::new();
        let mut msy = HashSet::new();
        tokenize_hashes(&c.title, &mut mw, &mut ms, &mut mp, &mut msy);
        tokenize_hashes(&c.text, &mut mw, &mut ms, &mut mp, &mut msy);
        if !c.ev_path.is_empty() {
            mp.insert(fnv1a_64(c.ev_path.to_ascii_lowercase().as_bytes()));
        }
        if !c.ev_sym.is_empty() {
            msy.insert(fnv1a_64(c.ev_sym.to_ascii_lowercase().as_bytes()));
        }
        let mut tf = HashMap::with_capacity(mw.len());
        for &w in &mw {
            *tf.entry(w).or_insert(0) += 1;
        }
        for &w in tf.keys() {
            *df.entry(w).or_insert(0) += 1;
        }
        let mut stf = HashMap::with_capacity(ms.len());
        for &s in &ms {
            *stf.entry(s).or_insert(0) += 1;
        }
        cand_lens.push(mw.len() as u32);
        tot_len += mw.len() as u64;
        cand_tf.push(tf);
        cand_sub_tf.push(stf);
        cand_paths.push(mp);
        cand_syms.push(msy);
    }

    let avg_dl = ((tot_len / (n as u64)).max(1)) as i32;
    let mut out = vec![[0i32; NUM_FEATS]; n];
    let mut max_bm25 = 1i32;
    let mut max_sub = 1i32;
    let mut max_struct = 1i32;

    for i in 0..n {
        let c = &pkt.cands[i];
        let dl = cand_lens[i].max(1) as i32;
        let norm_q10 = (256 + (768 * dl) / avg_dl) * 1229 / Q10;
        let mut bm25 = 0i32;
        let mut shared = 0i32;
        for &qw in &b_wset {
            if let Some(&f) = cand_tf[i].get(&qw) {
                shared += 1;
                let df_c = *df.get(&qw).unwrap_or(&1);
                let ratio = ((n as u32).saturating_sub(df_c) + 1) * 4 / (df_c + 1);
                let idf = slog1p_q10(ratio).max(128);
                let num = (f as i32) * 2253;
                let den = (f as i32) * Q10 + norm_q10;
                bm25 += (idf * num) / den.max(1);
            }
        }
        let mut bm25_sub = 0i32;
        for &qs in &b_sset {
            if let Some(&f) = cand_sub_tf[i].get(&qs) {
                bm25_sub += (Q10 * (f as i32) * 2253) / ((f as i32) * Q10 + norm_q10).max(1);
            }
        }
        let path_hits = b_paths.intersection(&cand_paths[i]).count() as u32;
        let sym_hits = b_syms.intersection(&cand_syms[i]).count() as u32;
        let tag_hits = c
            .tags
            .iter()
            .filter(|t| {
                let h = fnv1a_64(t.as_bytes());
                b_wset.contains(&h) || b_sset.contains(&h)
            })
            .count() as u32;
        let exact_id = if pkt.brief.contains(&c.id) { Q10 } else { 0 };
        let path_q10 = slog1p_q10(path_hits);
        let sym_q10 = slog1p_q10(sym_hits);
        let tag_q10 = slog1p_q10(tag_hits);
        let struct_tot = exact_id * 2 + path_q10 * 2 + sym_q10 + tag_q10;

        let heat_q10 = (i32::from(c.heat) * Q10) / 1000;
        let age_h = ((pkt.ts - c.created_at).max(0) / 3600) as u32;
        let row = &mut out[i];
        row[0] = bm25.min(16 * Q10);
        row[1] = bm25 / 2;
        row[2] = bm25_sub.min(16 * Q10);
        row[3] = (shared * Q10) / (b_wset.len().max(1) as i32);
        row[4] = row[3];
        row[5] = (shared * Q10) / (cand_tf[i].len().max(1) as i32);
        row[8] = exact_id;
        row[9] = path_q10;
        row[12] = sym_q10;
        row[14] = tag_q10;
        row[15] = tag_q10;
        row[20] = heat_q10;
        row[22] = slog1p_q10(age_h);
        row[23] = if c.kind == 1 { Q10 } else { 0 };
        row[24] = if c.kind == 2 { Q10 } else { 0 };
        row[25] = if c.kind == 3 { Q10 } else { 0 };
        row[26] = slog1p_q10(cand_lens[i]);
        row[27] = (((cand_paths[i].len() + cand_syms[i].len()) as i32) * Q10 / dl).min(Q10);

        max_bm25 = max_bm25.max(row[0]);
        max_sub = max_sub.max(row[2]);
        max_struct = max_struct.max(struct_tot);
        row[18] = struct_tot;
    }

    for row in &mut out {
        row[16] = (row[0] * Q10) / max_bm25;
        row[17] = (row[2] * Q10) / max_sub;
        row[18] = (row[18] * Q10) / max_struct;
    }
    out
}

#[inline]
fn score_linear(m: &LinearModel, row: &[i32; NUM_FEATS]) -> i32 {
    let mut acc: i64 = 0;
    for j in 0..NUM_FEATS {
        acc += i64::from(m.w[j]) * i64::from(row[j]);
    }
    ((acc >> 10) as i32).saturating_add(m.bias)
}

#[inline]
fn score_odt(m: &OdtModel, row: &[i32; NUM_FEATS]) -> i32 {
    let mut acc = m.base_q12;
    for t in &m.trees {
        let mut idx = 0usize;
        for &(feat, thr) in &t.splits {
            let f = usize::from(feat).min(NUM_FEATS - 1);
            idx = (idx << 1) | usize::from(row[f] > i32::from(thr));
        }
        acc += i32::from(t.leaves[idx]);
    }
    acc >> 2
}

fn summarize(mut v: Vec<u64>) -> (u64, u64, u64, u64) {
    if v.is_empty() {
        return (0, 0, 0, 0);
    }
    v.sort_unstable();
    let n = v.len();
    let p50 = v[(n - 1) * 50 / 100];
    let p95 = v[(n - 1) * 95 / 100];
    let p99 = v[(n - 1) * 99 / 100];
    let sum: u128 = v.iter().map(|&x| u128::from(x)).sum();
    let mean = u64::try_from(sum / (n as u128)).unwrap_or(u64::MAX);
    (p50, p95, p99, mean)
}

fn run() -> Result<(), String> {
    let mut raw = Vec::new();
    io::stdin()
        .lock()
        .take(MAX_STDIN_BYTES)
        .read_to_end(&mut raw)
        .map_err(|e| format!("stdin: {e}"))?;
    let mut r = Reader { buf: &raw, pos: 0 };

    let mut w = [0i16; NUM_FEATS];
    for slot in &mut w {
        *slot = r.i16()?;
    }
    let lin = LinearModel { w, bias: r.i32()? };

    let n_trees = r.u32()? as usize;
    let base_q12 = r.i32()?;
    let mut trees = Vec::with_capacity(n_trees);
    for _ in 0..n_trees {
        let s0 = (r.u8()?, r.i16()?);
        let s1 = (r.u8()?, r.i16()?);
        let s2 = (r.u8()?, r.i16()?);
        let mut leaves = [0i16; 8];
        for lv in &mut leaves {
            *lv = r.i16()?;
        }
        trees.push(OdtTree {
            splits: [s0, s1, s2],
            leaves,
        });
    }
    let odt = OdtModel { base_q12, trees };

    let n_pkts = r.u32()? as usize;
    let mut pkts = Vec::with_capacity(n_pkts);
    for _ in 0..n_pkts {
        let blen = r.u32()? as usize;
        let ts = r.i64()?;
        let nc = r.u32()? as usize;
        let brief = r.str_n(blen)?;
        let mut cands = Vec::with_capacity(nc);
        for _ in 0..nc {
            let kind = r.u8()?;
            let created_at = r.i64()?;
            let heat = r.u16()?;
            let id_l = r.u32()? as usize;
            let ti_l = r.u32()? as usize;
            let tx_l = r.u32()? as usize;
            let tg_l = r.u32()? as usize;
            let ep_l = r.u32()? as usize;
            let es_l = r.u32()? as usize;
            let id = r.str_n(id_l)?;
            let title = r.str_n(ti_l)?;
            let text = r.str_n(tx_l)?;
            let tags_s = r.str_n(tg_l)?;
            let ev_path = r.str_n(ep_l)?;
            let ev_sym = r.str_n(es_l)?;
            let tags = tags_s
                .split(',')
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect();
            cands.push(Candidate {
                kind,
                created_at,
                heat,
                id,
                title,
                text,
                tags,
                ev_path,
                ev_sym,
            });
        }
        pkts.push(Packet { brief, ts, cands });
    }

    // Warmup
    let mut chk: i64 = 0;
    for p in &pkts {
        let feats = extract_packet_q10(p);
        for row in &feats {
            chk = chk.wrapping_add(i64::from(score_linear(&lin, row)));
        }
    }

    const PASSES: usize = 5;
    let mut ext_ns = Vec::with_capacity(pkts.len() * PASSES);
    let mut lin_ns = Vec::with_capacity(pkts.len() * PASSES);
    let mut odt_ns = Vec::with_capacity(pkts.len() * PASSES);
    let mut e2e_lin_ns = Vec::with_capacity(pkts.len() * PASSES);
    let mut e2e_odt_ns = Vec::with_capacity(pkts.len() * PASSES);

    for _ in 0..PASSES {
        for p in &pkts {
            let t0 = Instant::now();
            let feats = extract_packet_q10(p);
            let e_ns = u64::try_from(t0.elapsed().as_nanos()).unwrap_or(u64::MAX);
            ext_ns.push(e_ns);

            let t1 = Instant::now();
            for row in &feats {
                chk = chk.wrapping_add(i64::from(score_linear(&lin, row)));
            }
            let l_ns = u64::try_from(t1.elapsed().as_nanos()).unwrap_or(u64::MAX);
            lin_ns.push(l_ns);
            e2e_lin_ns.push(e_ns.saturating_add(l_ns));

            let t2 = Instant::now();
            for row in &feats {
                chk = chk.wrapping_add(i64::from(score_odt(&odt, row)));
            }
            let o_ns = u64::try_from(t2.elapsed().as_nanos()).unwrap_or(u64::MAX);
            odt_ns.push(o_ns);
            e2e_odt_ns.push(e_ns.saturating_add(o_ns));
        }
    }

    let fmt = |name: &str, (p50, p95, p99, mean): (u64, u64, u64, u64)| {
        format!(
            "\"{name}\":{{\"p50_us\":{}.{:02},\"p95_us\":{}.{:02},\"p99_us\":{}.{:02},\"mean_us\":{}.{:02}}}",
            p50 / 1000,
            (p50 % 1000) / 10,
            p95 / 1000,
            (p95 % 1000) / 10,
            p99 / 1000,
            (p99 % 1000) / 10,
            mean / 1000,
            (mean % 1000) / 10,
        )
    };
    let parts = [
        fmt("extract_packet", summarize(ext_ns)),
        fmt("linear_infer_packet", summarize(lin_ns)),
        fmt("odt_infer_packet", summarize(odt_ns)),
        fmt("e2e_linear_packet", summarize(e2e_lin_ns)),
        fmt("e2e_odt_packet", summarize(e2e_odt_ns)),
    ];
    println!(
        "{{\"packets\":{},\"passes\":{},\"checksum\":{},{}}}",
        pkts.len(),
        PASSES,
        chk,
        parts.join(",")
    );
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("bench_rerank error: {msg}");
            ExitCode::FAILURE
        }
    }
}

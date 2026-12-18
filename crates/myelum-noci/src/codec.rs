//! Shared safe VALENCE1 binary codec and zero-dependency SHA-256.
//!
//! Compiled by BOTH `crates/myelum-noci/build.rs` and `crates/myelum-noci/src/lib.rs` so
//! compile-time pre-baked static models and runtime dynamic decoding share one exact source of truth.

use crate::mlp::{MlpI8, MlpLayerI8};
use crate::model::{
    ActMode, CalibLut256, FLAG_FEATSET_V11, FLAG_HAS_MLP, FLAG_HAS_ODT, FLAG_HAS_VOCAB, FusionQ16,
    KNOWN_FLAGS_MASK, MAX_FEATURES, MAX_MLP_HIDDEN, MAX_MLP_LAYERS, MAX_ODT_DEPTH, MAX_ODT_TREES,
    MAX_VOCAB_SLOTS, VALENCE1_MAGIC, VALENCE1_VERSION, ValenceError, ValenceModel, VocabI8,
};
use crate::odt::{OdtForestI8, OdtTreeI8};
use crate::tables::FeatureSet;

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn rem(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], ValenceError> {
        if self.rem() < n {
            return Err(ValenceError::Truncated {
                need: n,
                remaining: self.rem(),
            });
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    fn u8(&mut self) -> Result<u8, ValenceError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, ValenceError> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Result<u32, ValenceError> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn i32(&mut self) -> Result<i32, ValenceError> {
        let b = self.take(4)?;
        Ok(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn vi8(&mut self, n: usize) -> Result<Vec<i8>, ValenceError> {
        Ok(self.take(n)?.iter().map(|&b| b as i8).collect())
    }

    fn vi16(&mut self, n: usize) -> Result<Vec<i16>, ValenceError> {
        Ok(self
            .take(n * 2)?
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| i16::from_le_bytes(c))
            .collect())
    }

    fn vu16(&mut self, n: usize) -> Result<Vec<u16>, ValenceError> {
        Ok(self
            .take(n * 2)?
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_le_bytes(c))
            .collect())
    }

    fn vi32(&mut self, n: usize) -> Result<Vec<i32>, ValenceError> {
        Ok(self
            .take(n * 4)?
            .as_chunks::<4>()
            .0
            .iter()
            .map(|&c| i32::from_le_bytes(c))
            .collect())
    }
}

fn decode_mlp(r: &mut Reader<'_>, n_features: u16) -> Result<MlpI8, ValenceError> {
    let (in_dim, nl, out_shift) = (r.u16()?, usize::from(r.u8()?), r.u8()?);
    if in_dim != n_features || nl == 0 || nl > MAX_MLP_LAYERS {
        return Err(ValenceError::InvalidDimension("mlp"));
    }
    if out_shift > 31 {
        return Err(ValenceError::InvalidShift(out_shift));
    }
    let (out_mul, out_b) = (r.i32()?, r.i32()?);
    let (mu, inv) = (r.vi16(usize::from(in_dim))?, r.vi32(usize::from(in_dim))?);
    let (mut layers, mut prev) = (Vec::with_capacity(nl), in_dim);
    for _ in 0..nl {
        let (li, lo) = (r.u16()?, r.u16()?);
        if li != prev || lo == 0 || usize::from(lo) > MAX_MLP_HIDDEN {
            return Err(ValenceError::InvalidDimension("mlp layer"));
        }
        let raw_act = r.u8()?;
        let act = ActMode::from_u8(raw_act).ok_or(ValenceError::InvalidActMode(raw_act))?;
        let sh = r.u8()?;
        if sh > 31 {
            return Err(ValenceError::InvalidShift(sh));
        }
        let mul = r.i32()?;
        let (w, b) = (
            r.vi8(usize::from(li) * usize::from(lo))?,
            r.vi32(usize::from(lo))?,
        );
        layers.push(MlpLayerI8::try_new(li, lo, act, sh, mul, w, b)?);
        prev = lo;
    }
    let ow = r.vi8(usize::from(prev))?;
    MlpI8::try_new(in_dim, mu, inv, layers, ow, out_b, out_mul, out_shift)
}

fn decode_odt(r: &mut Reader<'_>, n_features: u16) -> Result<OdtForestI8, ValenceError> {
    let (nt, depth, sh) = (usize::from(r.u16()?), r.u8()?, r.u8()?);
    if nt == 0 || nt > MAX_ODT_TREES || depth == 0 || usize::from(depth) > MAX_ODT_DEPTH {
        return Err(ValenceError::InvalidDimension("odt"));
    }
    if sh > 31 {
        return Err(ValenceError::InvalidShift(sh));
    }
    let (base, mul) = (r.i32()?, r.i32()?);
    let (d, nl) = (usize::from(depth), 1usize << depth);
    let mut trees = Vec::with_capacity(nt);
    for _ in 0..nt {
        let fc = r.vu16(d)?;
        for &c in &fc {
            if c >= n_features {
                return Err(ValenceError::InvalidFeatureIndex {
                    fcol: c,
                    n_features,
                });
            }
        }
        let (th, lv) = (r.vi16(d)?, r.vi8(nl)?);
        trees.push(OdtTreeI8::try_new(fc, th, lv)?);
    }
    OdtForestI8::try_new(depth, base, mul, sh, trees)
}

fn decode_vocab(r: &mut Reader<'_>) -> Result<VocabI8, ValenceError> {
    let len = r.u32()? as usize;
    let sc = r.i32()?;
    if len == 0 || len > MAX_VOCAB_SLOTS || !len.is_power_of_two() {
        return Err(ValenceError::InvalidDimension("vocab"));
    }
    VocabI8::try_new(sc, r.vi8(len)?)
}

#[cold]
pub fn decode_model(bytes: &[u8]) -> Result<ValenceModel, ValenceError> {
    let mut r = Reader { buf: bytes, pos: 0 };
    if r.take(8).map_err(|_| ValenceError::InvalidMagic)? != VALENCE1_MAGIC {
        return Err(ValenceError::InvalidMagic);
    }
    let ver = r.u32()?;
    if ver != VALENCE1_VERSION {
        return Err(ValenceError::UnsupportedVersion(ver));
    }
    let flags = r.u32()?;
    if (flags & !KNOWN_FLAGS_MASK) != 0 {
        return Err(ValenceError::UnknownFlags(flags));
    }
    let n_features = r.u16()?;
    if n_features == 0 || usize::from(n_features) > MAX_FEATURES {
        return Err(ValenceError::InvalidDimension("n_features"));
    }
    if r.u16()? != 0 {
        return Err(ValenceError::InvalidDimension("non-zero reserved"));
    }
    let fusion = FusionQ16 {
        bias_q16: r.i32()?,
        mlp_mu_q16: r.i32()?,
        mlp_w_q16: r.i32()?,
        odt_mu_q16: r.i32()?,
        odt_w_q16: r.i32()?,
        voc_mu_q16: r.i32()?,
        voc_w_q16: r.i32()?,
    };
    let (lo_q16, span_q16) = (r.i32()?, r.i32()?);
    let mut lut = [0u16; 256];
    for (slot, &c) in lut.iter_mut().zip(r.take(512)?.as_chunks::<2>().0) {
        *slot = u16::from_le_bytes(c);
    }
    let calib = CalibLut256::try_new(lo_q16, span_q16, lut)?;

    let mlp = if (flags & FLAG_HAS_MLP) != 0 {
        Some(decode_mlp(&mut r, n_features)?)
    } else {
        None
    };
    let odt = if (flags & FLAG_HAS_ODT) != 0 {
        Some(decode_odt(&mut r, n_features)?)
    } else {
        None
    };
    let vocab = if (flags & FLAG_HAS_VOCAB) != 0 {
        Some(decode_vocab(&mut r)?)
    } else {
        None
    };

    if r.rem() != 0 {
        return Err(ValenceError::TrailingBytes(r.rem()));
    }
    let fs = if (flags & FLAG_FEATSET_V11) != 0 {
        FeatureSet::V11
    } else {
        FeatureSet::V10
    };
    ValenceModel::try_new_with_featureset(fs, n_features, fusion, mlp, odt, vocab, calib)
}

#[cold]
pub fn encode_model(m: &ValenceModel) -> Vec<u8> {
    let mut b = Vec::with_capacity(1024);
    b.extend_from_slice(&VALENCE1_MAGIC);
    b.extend_from_slice(&VALENCE1_VERSION.to_le_bytes());
    b.extend_from_slice(&m.flags().to_le_bytes());
    b.extend_from_slice(&m.n_features.to_le_bytes());
    b.extend_from_slice(&0u16.to_le_bytes());
    let f = m.fusion;
    for v in [
        f.bias_q16,
        f.mlp_mu_q16,
        f.mlp_w_q16,
        f.odt_mu_q16,
        f.odt_w_q16,
        f.voc_mu_q16,
        f.voc_w_q16,
        m.calib.lo_q16,
        m.calib.span_q16,
    ] {
        b.extend_from_slice(&v.to_le_bytes());
    }
    for u in m.calib.lut_u16 {
        b.extend_from_slice(&u.to_le_bytes());
    }
    if let Some(mlp) = &m.mlp {
        encode_mlp(&mut b, mlp);
    }
    if let Some(odt) = &m.odt {
        encode_odt(&mut b, odt);
    }
    if let Some(v) = &m.vocab {
        b.extend_from_slice(&(v.weights_i8.len() as u32).to_le_bytes());
        b.extend_from_slice(&v.scale_q16.to_le_bytes());
        b.extend(v.weights_i8.iter().map(|&x| x as u8));
    }
    b
}

fn encode_mlp(b: &mut Vec<u8>, mlp: &MlpI8) {
    b.extend_from_slice(&mlp.in_dim.to_le_bytes());
    b.extend_from_slice(&[mlp.layers.len() as u8, mlp.out_shift]);
    b.extend_from_slice(&mlp.out_mul.to_le_bytes());
    b.extend_from_slice(&mlp.out_b_i32.to_le_bytes());
    for &v in mlp.mu_q10.iter() {
        b.extend_from_slice(&v.to_le_bytes());
    }
    for &v in mlp.inv_sd_q16.iter() {
        b.extend_from_slice(&v.to_le_bytes());
    }
    for l in mlp.layers.iter() {
        b.extend_from_slice(&l.in_dim.to_le_bytes());
        b.extend_from_slice(&l.out_dim.to_le_bytes());
        b.extend_from_slice(&[l.act_mode as u8, l.req_shift]);
        b.extend_from_slice(&l.req_mul.to_le_bytes());
        b.extend(l.w_i8.iter().map(|&x| x as u8));
        for &x in l.b_i32.iter() {
            b.extend_from_slice(&x.to_le_bytes());
        }
    }
    b.extend(mlp.out_w_i8.iter().map(|&x| x as u8));
}

fn encode_odt(b: &mut Vec<u8>, odt: &OdtForestI8) {
    b.extend_from_slice(&(odt.trees.len() as u16).to_le_bytes());
    b.extend_from_slice(&[odt.depth, odt.scale_shift]);
    b.extend_from_slice(&odt.base_q16.to_le_bytes());
    b.extend_from_slice(&odt.scale_mul.to_le_bytes());
    for tr in odt.trees.iter() {
        for &c in tr.fcols.iter() {
            b.extend_from_slice(&c.to_le_bytes());
        }
        for &t in tr.thr_q10.iter() {
            b.extend_from_slice(&t.to_le_bytes());
        }
        b.extend(tr.leaves_i8.iter().map(|&x| x as u8));
    }
}

#[rustfmt::skip]
const SHA256_K: [u32; 64] = [
    0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1, 0x923f_82a4, 0xab1c_5ed5,
    0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3, 0x72be_5d74, 0x80de_b1fe, 0x9bdc_06a7, 0xc19b_f174,
    0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f, 0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da,
    0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7, 0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967,
    0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc, 0x5338_0d13, 0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85,
    0xa2bf_e8a1, 0xa81a_664b, 0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070,
    0x19a4_c116, 0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
    0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208, 0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7, 0xc671_78f2,
];

#[cold]
fn sha256_compress(st: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (i, &c) in block.as_chunks::<4>().0.iter().enumerate() {
        w[i] = u32::from_be_bytes(c);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *st;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let t1 = h
            .wrapping_add(s1)
            .wrapping_add((e & f) ^ ((!e) & g))
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let t2 = s0.wrapping_add((a & b) ^ (a & c) ^ (b & c));
        (h, g, f, e, d, c, b, a) = (g, f, e, d.wrapping_add(t1), c, b, a, t1.wrapping_add(t2));
    }
    for (slot, delta) in st.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *slot = slot.wrapping_add(delta);
    }
}

#[cold]
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    let mut st: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];
    let (blocks, rem) = data.as_chunks::<64>();
    for block in blocks {
        sha256_compress(&mut st, block);
    }
    let mut tail = [0u8; 64];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;
    if rem.len() >= 56 {
        sha256_compress(&mut st, &tail);
        tail = [0u8; 64];
    }
    tail[56..64].copy_from_slice(&(data.len() as u64).wrapping_mul(8).to_be_bytes());
    sha256_compress(&mut st, &tail);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for word in st {
        for byte in word.to_be_bytes() {
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
    }
    out
}

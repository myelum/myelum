//! Hardware-accelerated FIPS 180-4 SHA-256 wrapper over the `sha2` crate (`#![forbid(unsafe_code)]`).
//!
//! Shared across all `myelum` crates for config trust pinning, `ci-slice` input hashing,
//! and catalog provenance verification.

use std::fmt::Write as _;

use sha2::Digest as _;

/// Streaming FIPS 180-4 SHA-256 hasher (O(1) memory).
#[derive(Debug, Clone)]
pub struct Sha256 {
    inner: sha2::Sha256,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    /// Create a fresh SHA-256 hasher with standard initial vector.
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: sha2::Sha256::new(),
        }
    }

    /// Feed a single byte into the hasher.
    pub fn update_u8(&mut self, byte: u8) {
        self.inner.update([byte]);
    }

    /// Feed a little-endian `u64` into the hasher.
    pub fn update_u64(&mut self, val: u64) {
        self.inner.update(val.to_le_bytes());
    }

    /// Feed a length-prefixed byte slice (little-endian `u64` length + bytes).
    pub fn update_len_prefixed(&mut self, bytes: &[u8]) {
        self.update_u64(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        self.inner.update(bytes);
    }

    /// Stream an arbitrary byte slice into the hasher.
    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    /// Finalize the digest and return the 32-byte raw hash.
    #[must_use]
    pub fn finalize(self) -> [u8; 32] {
        self.inner.finalize().into()
    }

    /// Finalize the digest and return a 64-character lowercase hexadecimal string.
    #[must_use]
    pub fn finish_hex(self) -> String {
        encode_hex(&self.finalize())
    }
}

/// Compute the 32-byte SHA-256 digest of `data`.
#[must_use]
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    sha2::Sha256::digest(data).into()
}

/// Compute the 64-character lowercase hexadecimal SHA-256 digest of `data`.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    encode_hex(&sha256_bytes(data))
}

fn encode_hex(bytes: &[u8; 32]) -> String {
    let mut hex = String::with_capacity(64);
    for byte in bytes {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_fips_180_4_vectors_across_chunk_sizes() {
        let vectors: [(&[u8], &str); 4] = [
            (
                b"",
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (
                b"abc",
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            ),
            (
                b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
                "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1",
            ),
        ];
        for (input, expected) in vectors {
            assert_eq!(sha256_hex(input), expected);
            for chunk_size in [1, 7, 55, 56, 64, 128] {
                let mut h = Sha256::new();
                input.chunks(chunk_size).for_each(|c| h.update(c));
                assert_eq!(h.finish_hex(), expected);
            }
        }
    }
}

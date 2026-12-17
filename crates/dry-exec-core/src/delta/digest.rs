//! Streaming SHA-256 digest backed by `ring::digest::SHA256`.

use ring::digest::{Context, SHA256};
use std::io::Read;
use std::path::Path;

/// Streaming SHA-256 hasher.
#[derive(Clone)]
pub struct Sha256(Context);

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    pub fn new() -> Self {
        Self(Context::new(&SHA256))
    }

    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    pub fn finalize(self) -> [u8; 32] {
        let digest = self.0.finish();
        let mut out = [0u8; 32];
        out.copy_from_slice(digest.as_ref());
        out
    }
}

/// Compute SHA-256 digest of a regular file via bounded 64 KiB streaming reads.
pub fn sha256_file(path: &Path) -> std::io::Result<[u8; 32]> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(hasher.finalize())
}

/// Format bytes as lowercase hex.
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decode an even-length hex string into raw bytes.
pub fn hex_decode(hex: &str) -> Result<Vec<u8>, String> {
    let trimmed = hex.trim();
    if !trimmed.is_ascii() || !trimmed.len().is_multiple_of(2) {
        return Err("Invalid hex string length or non-ASCII characters".to_string());
    }
    let mut out = Vec::with_capacity(trimmed.len() / 2);
    for pair in trimmed.as_bytes().as_chunks::<2>().0 {
        let pair_str = std::str::from_utf8(pair).map_err(|e| format!("Invalid hex UTF-8: {e}"))?;
        let byte = u8::from_str_radix(pair_str, 16)
            .map_err(|e| format!("Invalid hex byte {pair_str:?}: {e}"))?;
        out.push(byte);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn sha256_streaming_matches_single_shot_and_hex_format(
            chunks in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..256), 0..16)
        ) {
            let mut joined = Vec::new();
            let mut hasher = Sha256::new();
            for chunk in &chunks {
                joined.extend_from_slice(chunk);
                hasher.update(chunk);
            }
            let streamed = hex_encode(&hasher.finalize());
            let mut one_shot = Sha256::new();
            one_shot.update(&joined);
            let single = hex_encode(&one_shot.finalize());
            prop_assert_eq!(&streamed, &single);
            prop_assert_eq!(streamed.len(), 64);
            prop_assert!(streamed.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
        }
    }

    #[test]
    fn matches_nist_sha256_vectors() {
        let empty = Sha256::new().finalize();
        assert_eq!(
            hex_encode(&empty),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );

        let mut abc = Sha256::new();
        abc.update(b"abc");
        assert_eq!(
            hex_encode(&abc.finalize()),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}

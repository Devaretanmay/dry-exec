//! Append-only, SHA-256 hash-chained receipt ledger (JSONL).
//!
//! Each line has the format:
//!   `{"seq":0,"prev_hash":"000...","receipt_sha256":"...","entry_hash":"...","summary":"..."}`
//! Modifying, deleting, or reordering any line breaks [`verify_ledger`].

use crate::delta::digest::{Sha256, hex_encode};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Seek, SeekFrom, Write};
use std::os::unix::io::AsRawFd;
use std::path::Path;

const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Length-prefixed SHA-256 digest returned as lowercase hex.
pub fn hex_sha256(parts: &[&[u8]]) -> String {
    let mut hasher = Sha256::new();
    for p in parts {
        hasher.update(&(p.len() as u64).to_le_bytes());
        hasher.update(p);
    }
    hex_encode(&hasher.finalize())
}

pub fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

pub fn json_unescape(input: &str) -> Result<String, String> {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some('"') => out.push('"'),
            Some('\\') => out.push('\\'),
            Some('/') => out.push('/'),
            Some('b') => out.push('\u{0008}'),
            Some('f') => out.push('\u{000c}'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('u') => {
                let hex: String = chars.by_ref().take(4).collect();
                if hex.len() != 4 {
                    return Err("truncated \\u escape".to_string());
                }
                let code = u32::from_str_radix(&hex, 16)
                    .map_err(|_| format!("invalid unicode escape \\u{hex}"))?;
                out.push(char::from_u32(code).ok_or_else(|| "invalid unicode scalar".to_string())?);
            }
            Some(other) => return Err(format!("invalid escape \\{other}")),
            None => return Err("trailing backslash".to_string()),
        }
    }
    Ok(out)
}

fn find_key_value<'a>(line: &'a str, key: &str) -> Result<&'a str, String> {
    let trimmed = line.trim();
    if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
        return Err("ledger line is not a JSON object".to_string());
    }
    let needle = format!("\"{key}\"");
    let mut pos = trimmed
        .find(&needle)
        .ok_or_else(|| format!("missing field '{key}'"))?
        + needle.len();
    let bytes = trimmed.as_bytes();
    while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
        pos += 1;
    }
    if bytes.get(pos) != Some(&b':') {
        return Err(format!("missing colon after '{key}'"));
    }
    pos += 1;
    while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
        pos += 1;
    }
    Ok(&trimmed[pos..])
}

fn extract_u64(line: &str, key: &str) -> Result<u64, String> {
    let rest = find_key_value(line, key)?;
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    if end == 0 {
        return Err(format!("invalid integer for '{key}'"));
    }
    let trailing = rest[end..].trim_start();
    if !(trailing.starts_with(',') || trailing.starts_with('}')) {
        return Err(format!("trailing characters after integer '{key}'"));
    }
    rest[..end]
        .parse()
        .map_err(|_| format!("invalid integer for '{key}'"))
}

fn extract_str(line: &str, key: &str) -> Result<String, String> {
    let rest = find_key_value(line, key)?;
    let content = rest
        .strip_prefix('"')
        .ok_or_else(|| format!("expected string value for '{key}'"))?;
    let bytes = content.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == b'"' {
            return json_unescape(&content[..i]);
        }
        i += 1;
    }
    Err(format!("unterminated string field '{key}'"))
}

fn entry_hash(seq: u64, prev_hash: &str, receipt_sha256: &str, summary: &str) -> String {
    let seq_str = seq.to_string();
    hex_sha256(&[
        b"dry-exec-ledger-v1",
        seq_str.as_bytes(),
        prev_hash.as_bytes(),
        receipt_sha256.as_bytes(),
        summary.as_bytes(),
    ])
}

struct FileLock(std::os::unix::io::RawFd);

impl FileLock {
    fn exclusive(file: &File) -> Result<Self, String> {
        let fd = file.as_raw_fd();
        // SAFETY: `file` stays open for the lifetime of `FileLock`.
        if unsafe { libc::flock(fd, libc::LOCK_EX) } != 0 {
            return Err(format!("flock failed: {}", std::io::Error::last_os_error()));
        }
        Ok(Self(fd))
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        // SAFETY: releases the exclusive advisory lock acquired in `exclusive`.
        unsafe { libc::flock(self.0, libc::LOCK_UN) };
    }
}

fn read_tail(file: &mut File) -> Result<(u64, String), String> {
    file.seek(SeekFrom::Start(0))
        .map_err(|e| format!("seek ledger: {e}"))?;
    let mut last_line = None;
    for line in BufReader::new(file).lines() {
        let line = line.map_err(|e| format!("read ledger: {e}"))?;
        if !line.trim().is_empty() {
            last_line = Some(line);
        }
    }
    match last_line {
        None => Ok((0, GENESIS_HASH.to_string())),
        Some(line) => {
            let seq = extract_u64(&line, "seq")?;
            let hash = extract_str(&line, "entry_hash")?;
            Ok((seq + 1, hash))
        }
    }
}

/// Append a hash-chained receipt entry to `path` under an exclusive `flock`.
pub fn append_ledger(path: &Path, receipt_sha256: &str, summary: &str) -> Result<String, String> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).map_err(|e| format!("create ledger dir: {e}"))?;
    }
    let mut file = OpenOptions::new()
        .create(true)
        .read(true)
        .append(true)
        .open(path)
        .map_err(|e| format!("open ledger for append: {e}"))?;
    let _lock = FileLock::exclusive(&file)?;
    let (seq, prev_hash) = read_tail(&mut file)?;
    let hash = entry_hash(seq, &prev_hash, receipt_sha256, summary);
    writeln!(
        file,
        r#"{{"seq":{seq},"prev_hash":"{prev_hash}","receipt_sha256":"{}","entry_hash":"{hash}","summary":"{}"}}"#,
        json_escape(receipt_sha256),
        json_escape(summary)
    )
    .map_err(|e| format!("write ledger: {e}"))?;
    file.sync_data().map_err(|e| format!("sync ledger: {e}"))?;
    Ok(hash)
}

/// Verify the integrity of every entry in a hash-chained receipt ledger.
/// Returns the number of verified entries on success.
pub fn verify_ledger(path: &Path) -> Result<usize, String> {
    let file = File::open(path).map_err(|e| format!("open ledger: {e}"))?;
    let mut expected_seq = 0u64;
    let mut expected_prev = GENESIS_HASH.to_string();

    for (idx, line) in BufReader::new(file).lines().enumerate() {
        let line = line.map_err(|e| format!("read ledger line {}: {e}", idx + 1))?;
        if line.trim().is_empty() {
            continue;
        }
        let seq = extract_u64(&line, "seq").map_err(|e| format!("line {}: {e}", idx + 1))?;
        let prev = extract_str(&line, "prev_hash").map_err(|e| format!("line {}: {e}", idx + 1))?;
        let receipt =
            extract_str(&line, "receipt_sha256").map_err(|e| format!("line {}: {e}", idx + 1))?;
        let stored_hash =
            extract_str(&line, "entry_hash").map_err(|e| format!("line {}: {e}", idx + 1))?;
        let summary =
            extract_str(&line, "summary").map_err(|e| format!("line {}: {e}", idx + 1))?;

        if seq != expected_seq {
            return Err(format!(
                "line {}: sequence mismatch (expected {expected_seq}, got {seq})",
                idx + 1
            ));
        }
        if prev != expected_prev {
            return Err(format!("line {}: prev_hash chain broken", idx + 1));
        }
        let computed = entry_hash(seq, &prev, &receipt, &summary);
        if stored_hash != computed {
            return Err(format!("line {}: entry_hash tampered", idx + 1));
        }
        expected_seq += 1;
        expected_prev = stored_hash;
    }

    Ok(expected_seq as usize)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn append_verify_and_detect_tampering() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("receipts.jsonl");

        append_ledger(&path, "abc123", "run \"echo\" ok").unwrap();
        append_ledger(&path, "def456", "second run").unwrap();
        assert_eq!(verify_ledger(&path).unwrap(), 2);

        let original = std::fs::read_to_string(&path).unwrap();
        let tampered = original.replace("second run", "altered run");
        std::fs::write(&path, tampered).unwrap();
        assert!(verify_ledger(&path).is_err());

        assert!(extract_u64(r#"{"seq":0abc,"x":1}"#, "seq").is_err());
        assert!(extract_u64("not json", "seq").is_err());
        assert_eq!(extract_u64(r#"{"seq" : 7 }"#, "seq").unwrap(), 7);
        assert_eq!(
            json_unescape(r"a\/b\bc\fd").unwrap(),
            "a/b\u{0008}c\u{000c}d"
        );
        assert!(json_unescape(r"\u12").is_err());
    }
}

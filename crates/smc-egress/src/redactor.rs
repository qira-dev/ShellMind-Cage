use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use base64::Engine;
use zeroize::Zeroize;

pub const REDACTED_MARKER: &str = "[REDACTED:SMC_SECRET]";

#[derive(Debug, Default, Clone)]
pub struct LeakRedactor {
    needles: Vec<String>,
}

impl Drop for LeakRedactor {
    fn drop(&mut self) {
        for n in &mut self.needles {
            n.zeroize();
        }
    }
}

/// Expand a secret or canary token into raw, 3-offset-aligned Base64 (std & URL-safe),
/// hex, and uppercase/lowercase percent-encoded variants so 1- or 2-byte Base64 prefix shifts
/// cannot bypass detection or redaction.
#[must_use]
pub fn expand_secret_variants(raw: &str) -> Vec<String> {
    if raw.len() < 6 {
        return Vec::new();
    }
    let mut out = Vec::new();
    out.push(raw.to_string());
    out.push(B64_STD.encode(raw.as_bytes()));
    out.push(B64_URL.encode(raw.as_bytes()));

    // Add 3-offset Base64 inner substrings (offset 0, 1, 2) trimming boundary chars that depend on neighbor bytes
    for offset in 0..=2usize {
        let mut padded = vec![0u8; offset];
        padded.extend_from_slice(raw.as_bytes());
        let std_enc = B64_STD.encode(&padded);
        let url_enc = B64_URL.encode(&padded);
        let start = if offset == 0 { 0 } else { 4 };
        let end_trim = 2;
        if std_enc.len() > start + end_trim + 8 {
            out.push(std_enc[start..std_enc.len() - end_trim].to_string());
        }
        if url_enc.len() > start + end_trim + 8 {
            out.push(url_enc[start..url_enc.len() - end_trim].to_string());
        }
    }

    // Hex encoding (lowercase & uppercase)
    let mut hex_lower = String::with_capacity(raw.len() * 2);
    for b in raw.bytes() {
        use std::fmt::Write;
        let _ = write!(&mut hex_lower, "{b:02x}");
    }
    out.push(hex_lower.to_ascii_uppercase());
    out.push(hex_lower);

    let pct_upper = percent_encode_minimal(raw, true);
    if pct_upper != raw {
        out.push(pct_upper);
    }
    let pct_lower = percent_encode_minimal(raw, false);
    if pct_lower != raw {
        out.push(pct_lower);
    }

    out.sort_by_key(|b| std::cmp::Reverse(b.len()));
    out.dedup();
    out
}

impl LeakRedactor {
    #[must_use]
    pub fn from_secrets<I, S>(secrets: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut needles = Vec::new();
        for s in secrets {
            needles.extend(expand_secret_variants(s.as_ref()));
        }
        needles.sort_by_key(|b| std::cmp::Reverse(b.len()));
        needles.dedup();
        Self { needles }
    }

    #[must_use]
    pub fn contains_secret(&self, text: &str) -> bool {
        self.needles.iter().any(|n| text.contains(n.as_str()))
    }

    #[must_use]
    pub fn redact_str(&self, input: &str) -> (String, usize) {
        let mut out = input.to_string();
        let mut count = 0usize;
        for needle in &self.needles {
            if out.contains(needle.as_str()) {
                let hits = out.matches(needle.as_str()).count();
                out = out.replace(needle.as_str(), REDACTED_MARKER);
                count += hits;
            }
        }
        (out, count)
    }

    #[must_use]
    pub fn redact_bytes(&self, input: &[u8]) -> (Vec<u8>, usize) {
        let lossy = String::from_utf8_lossy(input);
        let (redacted, count) = self.redact_str(&lossy);
        if count == 0 {
            (input.to_vec(), 0)
        } else {
            (redacted.into_bytes(), count)
        }
    }
}

fn percent_encode_minimal(input: &str, uppercase: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write;
            if uppercase {
                let _ = write!(&mut out, "%{b:02X}");
            } else {
                let _ = write!(&mut out, "%{b:02x}");
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_raw_base64_shifted_base64_and_url_encoded_secrets() {
        let secret = "sk-live/super+secret=42";
        let redactor = LeakRedactor::from_secrets([secret]);
        let b64 = B64_STD.encode(secret.as_bytes());
        // 1-byte shifted Base64 (e.g. "PROD_API_KEY=" prefix)
        let shifted = B64_STD.encode(format!("PROD_API_KEY={secret}").as_bytes());
        let sample = format!("raw={secret} b64={b64} shifted={shifted}");

        assert!(redactor.contains_secret(&sample));
        let (cleaned, hits) = redactor.redact_str(&sample);
        assert!(hits >= 3);
        assert!(!cleaned.contains(secret));
        assert!(!cleaned.contains(&b64));
        assert!(cleaned.contains(REDACTED_MARKER));
    }
}

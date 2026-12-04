use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use base64::Engine;

pub const REDACTED_MARKER: &str = "[REDACTED:SMC_SECRET]";

#[derive(Debug, Default, Clone)]
pub struct LeakRedactor {
    needles: Vec<String>,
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
            let raw = s.as_ref();
            if raw.len() < 6 {
                continue;
            }
            needles.push(raw.to_string());
            needles.push(B64_STD.encode(raw.as_bytes()));
            needles.push(B64_URL.encode(raw.as_bytes()));
            let pct = percent_encode_minimal(raw);
            if pct != raw {
                needles.push(pct);
            }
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

fn percent_encode_minimal(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write;
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_raw_base64_and_url_encoded_secrets() {
        let secret = "sk-live/super+secret=42";
        let redactor = LeakRedactor::from_secrets([secret]);
        let b64 = B64_STD.encode(secret.as_bytes());
        let sample = format!("raw={secret} b64={b64}");

        assert!(redactor.contains_secret(&sample));
        let (cleaned, hits) = redactor.redact_str(&sample);
        assert_eq!(hits, 2);
        assert!(!cleaned.contains(secret));
        assert!(!cleaned.contains(&b64));
        assert!(cleaned.contains(REDACTED_MARKER));
    }
}

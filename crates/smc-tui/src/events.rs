use serde::{Deserialize, Serialize};
use smc_core::{Result, SmcPaths};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_FEED_LINES: usize = 200;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SentinelEvent {
    pub timestamp_ms: u128,
    pub session_id: String,
    pub kind: String,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct SentinelEventFeed {
    path: PathBuf,
}

impl SentinelEventFeed {
    pub fn default_feed() -> Result<Self> {
        let paths = SmcPaths::discover()?;
        Ok(Self::at_path(paths.data_dir.join("sentinel_events.jsonl")))
    }

    #[must_use]
    pub fn at_path(path: PathBuf) -> Self {
        Self { path }
    }

    pub fn append(&self, session_id: &str, kind: &str, detail: impl Into<String>) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let ev = SentinelEvent {
            timestamp_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis())
                .unwrap_or(0),
            session_id: session_id.to_string(),
            kind: kind.to_string(),
            detail: detail.into(),
        };
        let line = serde_json::to_string(&ev).unwrap_or_default();
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        writeln!(f, "{line}")?;
        drop(f);
        let _ = self.trim_if_needed();
        Ok(())
    }

    #[must_use]
    pub fn tail(&self, limit: usize) -> Vec<SentinelEvent> {
        let Ok(raw) = fs::read_to_string(&self.path) else {
            return Vec::new();
        };
        let mut items: Vec<SentinelEvent> = raw
            .lines()
            .filter_map(|l| serde_json::from_str::<SentinelEvent>(l).ok())
            .collect();
        if items.len() > limit {
            items = items.split_off(items.len() - limit);
        }
        items
    }

    fn trim_if_needed(&self) -> Result<()> {
        let lock_path = self.path.with_extension("jsonl.lock");
        let Ok(_lock) = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)
        else {
            // Another writer is currently trimming; skip cleanly without losing events.
            return Ok(());
        };
        let res = (|| -> Result<()> {
            let raw = fs::read_to_string(&self.path)?;
            let lines: Vec<&str> = raw.lines().collect();
            if lines.len() > MAX_FEED_LINES + 50 {
                let kept = &lines[lines.len() - MAX_FEED_LINES..];
                let tmp = self
                    .path
                    .with_extension(format!("jsonl.tmp.{}", std::process::id()));
                fs::write(&tmp, format!("{}\n", kept.join("\n")))?;
                fs::rename(&tmp, &self.path)?;
            }
            Ok(())
        })();
        let _ = fs::remove_file(&lock_path);
        res
    }
}

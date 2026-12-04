use serde::{Deserialize, Serialize};
use smc_core::{Result, SmcError, SmcPaths};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    CommandStart,
    CommandExit,
    McpRequest,
    McpResponse,
    HttpRequest,
    HttpResponse,
    SnapshotTaken,
    PolicyDecision,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionEvent {
    pub step: u64,
    pub timestamp_ms: u128,
    pub kind: EventKind,
    pub payload: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplaySummary {
    pub session_id: String,
    pub total_events: usize,
    pub replayed_events: usize,
    pub events: Vec<SessionEvent>,
}

pub struct SessionRecorder {
    path: PathBuf,
    next_step: u64,
}

impl SessionRecorder {
    pub fn open(workspace: &Path, session_id: &str) -> Result<Self> {
        let dir = SmcPaths::workspace_smc_dir(workspace).join("sessions");
        fs::create_dir_all(&dir)?;
        let path = dir.join(format!("{session_id}.jsonl"));
        let next_step = if path.exists() {
            let raw = fs::read_to_string(&path)?;
            raw.lines().filter(|l| !l.trim().is_empty()).count() as u64 + 1
        } else {
            1
        };
        Ok(Self { path, next_step })
    }

    pub fn record(&mut self, kind: EventKind, payload: serde_json::Value) -> Result<u64> {
        let step = self.next_step;
        self.next_step += 1;
        let timestamp_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let ev = SessionEvent {
            step,
            timestamp_ms,
            kind,
            payload,
        };
        let line = serde_json::to_string(&ev)
            .map_err(|e| SmcError::Runtime(format!("event serialize failed: {e}")))?;
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        writeln!(f, "{line}")?;
        Ok(step)
    }
}

pub struct SessionPlayer {
    session_id: String,
    events: Vec<SessionEvent>,
}

impl SessionPlayer {
    pub fn load(workspace: &Path, session_id: &str) -> Result<Self> {
        let path = SmcPaths::workspace_smc_dir(workspace)
            .join("sessions")
            .join(format!("{session_id}.jsonl"));
        let raw = fs::read_to_string(&path)
            .map_err(|e| SmcError::Runtime(format!("session '{session_id}' not found: {e}")))?;
        let mut events = Vec::new();
        for line in raw.lines().filter(|l| !l.trim().is_empty()) {
            let ev: SessionEvent = serde_json::from_str(line)
                .map_err(|e| SmcError::Runtime(format!("corrupt session event: {e}")))?;
            events.push(ev);
        }
        Ok(Self {
            session_id: session_id.to_string(),
            events,
        })
    }

    #[must_use]
    pub fn replay(&self, until_step: Option<u64>) -> ReplaySummary {
        let filtered: Vec<SessionEvent> = match until_step {
            Some(max_s) => self
                .events
                .iter()
                .filter(|e| e.step <= max_s)
                .cloned()
                .collect(),
            None => self.events.clone(),
        };
        ReplaySummary {
            session_id: self.session_id.clone(),
            total_events: self.events.len(),
            replayed_events: filtered.len(),
            events: filtered,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn recorder_and_player_replay_deterministically_until_step() {
        let ws = std::env::temp_dir().join(format!("smc_replay_unit_{}", std::process::id()));
        let _ = fs::remove_dir_all(&ws);
        fs::create_dir_all(&ws).unwrap();

        let mut rec = SessionRecorder::open(&ws, "sess-demo").unwrap();
        assert_eq!(
            rec.record(EventKind::CommandStart, json!({"cmd": "ls"}))
                .unwrap(),
            1
        );
        assert_eq!(
            rec.record(EventKind::McpRequest, json!({"tool": "read_file"}))
                .unwrap(),
            2
        );
        assert_eq!(
            rec.record(EventKind::CommandExit, json!({"code": 0}))
                .unwrap(),
            3
        );

        let player = SessionPlayer::load(&ws, "sess-demo").unwrap();
        let partial = player.replay(Some(2));
        assert_eq!(partial.total_events, 3);
        assert_eq!(partial.replayed_events, 2);
        assert_eq!(partial.events[1].kind, EventKind::McpRequest);

        let _ = fs::remove_dir_all(&ws);
    }
}

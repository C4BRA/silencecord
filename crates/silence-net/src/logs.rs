use std::collections::VecDeque;
use std::sync::{Arc, Mutex, RwLock};

use chrono::DateTime;
use silence_protocol::current_timestamp_ms;

const MAX_LOG_ENTRIES: usize = 500;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogLevel {
    Info,
    Success,
    Warn,
    Error,
}

impl LogLevel {
    pub fn tag(&self) -> &'static str {
        match self {
            LogLevel::Info => "INFO",
            LogLevel::Success => "OK",
            LogLevel::Warn => "WARN",
            LogLevel::Error => "ERR",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogEntry {
    pub timestamp_ms: u64,
    pub level: LogLevel,
    pub component: String,
    pub message: String,
}

impl LogEntry {
    pub fn format_time(&self) -> String {
        let secs = (self.timestamp_ms / 1000) as i64;
        DateTime::from_timestamp(secs, 0)
            .map(|dt| dt.format("%H:%M:%S").to_string())
            .unwrap_or_else(|| "--:--:--".into())
    }

    pub fn format_line(&self) -> String {
        format!(
            "{} [{}] [{}] {}",
            self.format_time(),
            self.level.tag(),
            self.component,
            self.message
        )
    }
}

/// Thread-safe bounded ring buffer capturing live Tor bootstrap, onion service,
/// OAuth2, and blind relay diagnostics for the Connection Logs UI panel.
#[derive(Clone, Default)]
pub struct ConnectionLog {
    entries: Arc<Mutex<VecDeque<LogEntry>>>,
    progress: Arc<RwLock<Option<u8>>>,
}

impl ConnectionLog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&self, level: LogLevel, component: impl Into<String>, message: impl Into<String>) {
        let entry = LogEntry {
            timestamp_ms: current_timestamp_ms(),
            level,
            component: component.into(),
            message: message.into(),
        };
        if let Ok(mut guard) = self.entries.lock() {
            if guard.len() >= MAX_LOG_ENTRIES {
                guard.pop_front();
            }
            guard.push_back(entry);
        }
    }

    pub fn info(&self, component: impl Into<String>, message: impl Into<String>) {
        self.push(LogLevel::Info, component, message);
    }

    pub fn success(&self, component: impl Into<String>, message: impl Into<String>) {
        self.push(LogLevel::Success, component, message);
    }

    pub fn warn(&self, component: impl Into<String>, message: impl Into<String>) {
        self.push(LogLevel::Warn, component, message);
    }

    pub fn error(&self, component: impl Into<String>, message: impl Into<String>) {
        self.push(LogLevel::Error, component, message);
    }

    pub fn set_progress(&self, pct: Option<u8>) {
        if let Ok(mut guard) = self.progress.write() {
            *guard = pct.map(|p| p.min(100));
        }
    }

    pub fn progress(&self) -> Option<u8> {
        self.progress.read().ok().and_then(|g| *g)
    }

    pub fn snapshot(&self) -> Vec<LogEntry> {
        self.entries
            .lock()
            .map(|g| g.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub fn len(&self) -> usize {
        self.entries.lock().map(|g| g.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn clear(&self) {
        if let Ok(mut guard) = self.entries.lock() {
            guard.clear();
        }
    }

    pub fn export_text(&self) -> String {
        self.snapshot()
            .into_iter()
            .map(|e| e.format_line())
            .collect::<Vec<_>>()
            .join("\n")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connection_log_caps_buffer_tracks_progress_and_exports() {
        let log = ConnectionLog::new();
        assert!(log.is_empty());
        assert_eq!(log.progress(), None);

        log.set_progress(Some(142));
        assert_eq!(log.progress(), Some(100));
        log.set_progress(Some(42));
        assert_eq!(log.progress(), Some(42));

        for i in 0..(MAX_LOG_ENTRIES + 10) {
            log.info("Tor", format!("event {i}"));
        }
        assert_eq!(log.len(), MAX_LOG_ENTRIES);
        let snap = log.snapshot();
        assert_eq!(snap.first().unwrap().message, "event 10");
        assert_eq!(snap.last().unwrap().message, format!("event {}", MAX_LOG_ENTRIES + 9));

        log.error("Relay", "timeout");
        let exported = log.export_text();
        assert!(exported.contains("[ERR] [Relay] timeout"));
        assert!(exported.contains("[INFO] [Tor] event 10"));

        log.clear();
        assert!(log.is_empty());
    }
}

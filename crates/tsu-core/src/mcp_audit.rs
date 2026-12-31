use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::TsuResult;

pub const MCP_AUDIT_FILENAME: &str = ".tsu_mcp_audit.jsonl";
pub const DEFAULT_AUDIT_LIMIT: usize = 200;
const MAX_AUDIT_LIMIT: usize = 1000;
/// Bounded tail byte window per read to keep UI polling O(1) memory even on large logs.
const MIN_TAIL_READ_BYTES: u64 = 256 * 1024;
const BYTES_PER_ENTRY_BUDGET: u64 = 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpAuditEntry {
    pub tool_name: String,
    pub action: String,
    pub target_path: String,
    pub status: String,
    pub timestamp: String,
    pub read_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl McpAuditEntry {
    pub fn now(
        tool_name: impl Into<String>,
        action: impl Into<String>,
        target_path: impl Into<String>,
        status: impl Into<String>,
        read_only: bool,
        detail: Option<String>,
    ) -> Self {
        Self {
            tool_name: tool_name.into(),
            action: action.into(),
            target_path: target_path.into(),
            status: status.into(),
            timestamp: chrono::Utc::now().to_rfc3339(),
            read_only,
            detail,
        }
    }
}

pub fn audit_log_path(projects_root: &Path) -> PathBuf {
    projects_root.join(MCP_AUDIT_FILENAME)
}

/// Appends one complete JSONL record in a single OS-level `O_APPEND` write so concurrent
/// `tsu-mcp.exe` tool calls and Tauri UI tail reads never interleave or corrupt lines.
pub fn append_audit_entry(projects_root: &Path, entry: &McpAuditEntry) -> TsuResult<()> {
    fs::create_dir_all(projects_root)?;
    let mut line = serde_json::to_string(entry)?;
    line.push('\n');

    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(audit_log_path(projects_root))?;
    file.write_all(line.as_bytes())?;
    file.flush()?;
    Ok(())
}

/// Tail-reads at most `limit` (clamped to `1..=1000`) recent valid audit entries from the end
/// of `.tsu_mcp_audit.jsonl` using a bounded byte window, skipping any partial/malformed lines.
pub fn read_recent_audit_entries(
    projects_root: &Path,
    limit: usize,
) -> TsuResult<Vec<McpAuditEntry>> {
    let clamped = limit.clamp(1, MAX_AUDIT_LIMIT);
    let path = audit_log_path(projects_root);
    if !path.is_file() {
        return Ok(Vec::new());
    }

    let mut file = File::open(&path)?;
    let file_len = file.metadata()?.len();
    if file_len == 0 {
        return Ok(Vec::new());
    }

    let window_bytes = ((clamped as u64).saturating_mul(BYTES_PER_ENTRY_BUDGET))
        .max(MIN_TAIL_READ_BYTES);
    let start_offset = file_len.saturating_sub(window_bytes);
    file.seek(SeekFrom::Start(start_offset))?;

    let mut raw = Vec::with_capacity((file_len - start_offset) as usize);
    file.read_to_end(&mut raw)?;
    let text = String::from_utf8_lossy(&raw);

    let mut lines = text.lines();
    // If we started mid-file, discard the potentially truncated leading line
    if start_offset > 0 {
        let _ = lines.next();
    }

    let mut parsed: Vec<McpAuditEntry> = lines
        .filter_map(|line| {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                return None;
            }
            serde_json::from_str::<McpAuditEntry>(trimmed).ok()
        })
        .collect();

    if parsed.len() > clamped {
        let drain_count = parsed.len() - clamped;
        parsed.drain(0..drain_count);
    }
    Ok(parsed)
}

pub fn clear_audit_log(projects_root: &Path) -> TsuResult<()> {
    let path = audit_log_path(projects_root);
    if path.is_file() {
        fs::write(&path, b"")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn appends_and_tail_reads_bounded_window_skipping_corrupt_lines() {
        let tmp = tempdir().unwrap();
        let root = tmp.path();

        for i in 0..25 {
            let entry = McpAuditEntry {
                tool_name: format!("tsu_tool_{i}"),
                action: if i % 2 == 0 { "read" } else { "patched" }.to_string(),
                target_path: format!("projects/demo/file_{i}"),
                status: "ok".to_string(),
                timestamp: format!("2026-12-31T00:00:{i:02}Z"),
                read_only: i % 2 == 0,
                detail: None,
            };
            append_audit_entry(root, &entry).unwrap();
        }

        // Simulate a partial/corrupt line written concurrently
        let mut f = OpenOptions::new()
            .append(true)
            .open(root.join(MCP_AUDIT_FILENAME))
            .unwrap();
        writeln!(f, "{{partial_json_line").unwrap();

        let recent = read_recent_audit_entries(root, 10).unwrap();
        assert_eq!(recent.len(), 10);
        assert_eq!(recent.first().unwrap().tool_name, "tsu_tool_15");
        assert_eq!(recent.last().unwrap().tool_name, "tsu_tool_24");

        clear_audit_log(root).unwrap();
        assert!(read_recent_audit_entries(root, 10).unwrap().is_empty());
    }
}

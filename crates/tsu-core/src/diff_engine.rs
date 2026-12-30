use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use regex::Regex;
use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

use crate::error::TsuResult;
use crate::metadata::{match_context, FileContextEntry, FsConfigEntry};
use crate::project_manager::sha256_file;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffEntry {
    pub path: String,
    pub kind: String,
    pub stock_sha256: Option<String>,
    pub work_sha256: Option<String>,
    pub stock_size: Option<u64>,
    pub work_size: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetadataDiffEntry {
    pub path: String,
    pub stock_meta: Option<String>,
    pub work_meta: Option<String>,
    pub stock_context: Option<String>,
    pub work_context: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PartitionDiff {
    pub added: Vec<DiffEntry>,
    pub removed: Vec<DiffEntry>,
    pub content_changed: Vec<DiffEntry>,
    pub metadata_changed: Vec<MetadataDiffEntry>,
    pub unchanged_count: usize,
}

#[derive(Debug, Clone)]
struct FileSnapshot {
    sha256: String,
    size_bytes: u64,
}

fn scan_tree(root: &Path) -> TsuResult<BTreeMap<String, FileSnapshot>> {
    let mut map = BTreeMap::new();
    if !root.is_dir() {
        return Ok(map);
    }
    for entry in WalkDir::new(root).into_iter().filter_map(|e| e.ok()) {
        if !entry.file_type().is_file() {
            continue;
        }
        let Ok(rel) = entry.path().strip_prefix(root) else {
            continue;
        };
        let key = rel.to_string_lossy().replace('\\', "/");
        let size_bytes = entry.metadata().map(|m| m.len()).unwrap_or(0);
        let sha256 = sha256_file(entry.path())?;
        map.insert(key, FileSnapshot { sha256, size_bytes });
    }
    Ok(map)
}

fn fmt_fs_meta(entry: &FsConfigEntry) -> String {
    match &entry.capabilities {
        Some(cap) if !cap.is_empty() => format!("{}:{}:{} {}", entry.uid, entry.gid, entry.mode, cap),
        _ => format!("{}:{}:{}", entry.uid, entry.gid, entry.mode),
    }
}

pub fn diff_trees(
    partition_name: &str,
    stock_root: &Path,
    work_root: &Path,
    stock_fs_config: Option<&[FsConfigEntry]>,
    work_fs_config: Option<&[FsConfigEntry]>,
    stock_file_contexts: Option<&[FileContextEntry]>,
    work_file_contexts: Option<&[FileContextEntry]>,
) -> TsuResult<PartitionDiff> {
    let stock_files = scan_tree(stock_root)?;
    let work_files = scan_tree(work_root)?;

    let mut all_paths: BTreeSet<String> = BTreeSet::new();
    all_paths.extend(stock_files.keys().cloned());
    all_paths.extend(work_files.keys().cloned());

    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut content_changed = Vec::new();
    let mut unchanged_count = 0usize;

    for rel in &all_paths {
        match (stock_files.get(rel), work_files.get(rel)) {
            (None, Some(w)) => added.push(DiffEntry {
                path: rel.clone(),
                kind: "added".to_string(),
                stock_sha256: None,
                work_sha256: Some(w.sha256.clone()),
                stock_size: None,
                work_size: Some(w.size_bytes),
            }),
            (Some(s), None) => removed.push(DiffEntry {
                path: rel.clone(),
                kind: "removed".to_string(),
                stock_sha256: Some(s.sha256.clone()),
                work_sha256: None,
                stock_size: Some(s.size_bytes),
                work_size: None,
            }),
            (Some(s), Some(w)) => {
                if s.sha256 != w.sha256 || s.size_bytes != w.size_bytes {
                    content_changed.push(DiffEntry {
                        path: rel.clone(),
                        kind: "content_changed".to_string(),
                        stock_sha256: Some(s.sha256.clone()),
                        work_sha256: Some(w.sha256.clone()),
                        stock_size: Some(s.size_bytes),
                        work_size: Some(w.size_bytes),
                    });
                } else {
                    unchanged_count += 1;
                }
            }
            (None, None) => {}
        }
    }

    let mut metadata_changed = Vec::new();
    let stock_fs_map: BTreeMap<String, String> = stock_fs_config
        .unwrap_or(&[])
        .iter()
        .map(|e| (e.path.trim_start_matches('/').to_string(), fmt_fs_meta(e)))
        .collect();
    let work_fs_map: BTreeMap<String, String> = work_fs_config
        .unwrap_or(&[])
        .iter()
        .map(|e| (e.path.trim_start_matches('/').to_string(), fmt_fs_meta(e)))
        .collect();

    let stock_re: Vec<(Regex, String)> = stock_file_contexts
        .unwrap_or(&[])
        .iter()
        .filter_map(|e| Regex::new(&format!("^(?:{})$", e.pattern)).ok().map(|r| (r, e.context.clone())))
        .collect();
    let work_re: Vec<(Regex, String)> = work_file_contexts
        .unwrap_or(&[])
        .iter()
        .filter_map(|e| Regex::new(&format!("^(?:{})$", e.pattern)).ok().map(|r| (r, e.context.clone())))
        .collect();

    let mut meta_keys: BTreeSet<String> = BTreeSet::new();
    meta_keys.extend(stock_fs_map.keys().cloned());
    meta_keys.extend(work_fs_map.keys().cloned());
    for rel in &all_paths {
        meta_keys.insert(format!("{partition_name}/{rel}"));
    }

    for key in meta_keys {
        let s_meta = stock_fs_map.get(&key).cloned();
        let w_meta = work_fs_map.get(&key).cloned();
        let fc_path = format!("/{key}");
        let s_ctx = match_context(&stock_re, &fc_path).map(|s| s.to_string());
        let w_ctx = match_context(&work_re, &fc_path).map(|s| s.to_string());
        let meta_differs = s_meta != w_meta && (stock_fs_config.is_some() || work_fs_config.is_some());
        let ctx_differs = s_ctx != w_ctx && (stock_file_contexts.is_some() || work_file_contexts.is_some());
        if meta_differs || ctx_differs {
            metadata_changed.push(MetadataDiffEntry {
                path: key,
                stock_meta: s_meta,
                work_meta: w_meta,
                stock_context: s_ctx,
                work_context: w_ctx,
            });
        }
    }

    Ok(PartitionDiff {
        added,
        removed,
        content_changed,
        metadata_changed,
        unchanged_count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metadata::{parse_file_contexts, parse_fs_config};
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn diff_detects_all_categories() {
        let tmp = tempdir().unwrap();
        let stock = tmp.path().join("stock");
        let work = tmp.path().join("work");
        fs::create_dir_all(stock.join("app")).unwrap();
        fs::create_dir_all(work.join("app")).unwrap();

        fs::write(stock.join("app/same.txt"), b"same").unwrap();
        fs::write(work.join("app/same.txt"), b"same").unwrap();
        fs::write(stock.join("app/removed.txt"), b"old").unwrap();
        fs::write(work.join("app/added.txt"), b"new").unwrap();
        fs::write(stock.join("app/changed.txt"), b"v1").unwrap();
        fs::write(work.join("app/changed.txt"), b"v2").unwrap();

        let s_fs = parse_fs_config("system/app/same.txt 0 0 0644\n").unwrap();
        let w_fs = parse_fs_config("system/app/same.txt 0 2000 0755\n").unwrap();
        let s_fc = parse_file_contexts("/system/app/same\\.txt u:object_r:system_file:s0\n").unwrap();
        let w_fc = parse_file_contexts("/system/app/same\\.txt u:object_r:vendor_file:s0\n").unwrap();

        let diff = diff_trees("system", &stock, &work, Some(&s_fs), Some(&w_fs), Some(&s_fc), Some(&w_fc)).unwrap();
        assert_eq!(diff.unchanged_count, 1);
        assert_eq!(diff.added.len(), 1);
        assert_eq!(diff.added[0].path, "app/added.txt");
        assert_eq!(diff.removed.len(), 1);
        assert_eq!(diff.removed[0].path, "app/removed.txt");
        assert_eq!(diff.content_changed.len(), 1);
        assert_eq!(diff.content_changed[0].path, "app/changed.txt");
        assert_eq!(diff.metadata_changed.len(), 1);
        assert_eq!(diff.metadata_changed[0].path, "system/app/same.txt");
    }
}

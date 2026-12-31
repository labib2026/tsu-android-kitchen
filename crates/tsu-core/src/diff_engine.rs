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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SideBySideLine {
    pub left_line_no: Option<usize>,
    pub right_line_no: Option<usize>,
    pub left_text: Option<String>,
    pub right_text: Option<String>,
    pub status: String, // "unchanged" | "added" | "removed" | "modified"
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SideBySideDiffResult {
    pub left_label: String,
    pub right_label: String,
    pub added_lines: usize,
    pub removed_lines: usize,
    pub modified_lines: usize,
    pub unchanged_lines: usize,
    pub truncated: bool,
    pub rows: Vec<SideBySideLine>,
}

pub fn diff_text_side_by_side(
    left_label: &str,
    right_label: &str,
    left_text: &str,
    right_text: &str,
    max_rows: usize,
) -> SideBySideDiffResult {
    let left_lines: Vec<&str> = left_text.lines().collect();
    let right_lines: Vec<&str> = right_text.lines().collect();
    let cap = max_rows.max(1);

    enum Op {
        Equal(usize, usize),
        Remove(usize),
        Add(usize),
    }

    // 1. Trim identical leading/trailing lines in O(N)
    let mut prefix = 0usize;
    while prefix < left_lines.len()
        && prefix < right_lines.len()
        && left_lines[prefix] == right_lines[prefix]
    {
        prefix += 1;
    }
    let mut suffix = 0usize;
    while prefix + suffix < left_lines.len()
        && prefix + suffix < right_lines.len()
        && left_lines[left_lines.len() - 1 - suffix]
            == right_lines[right_lines.len() - 1 - suffix]
    {
        suffix += 1;
    }

    let a = &left_lines[prefix..left_lines.len() - suffix];
    let b = &right_lines[prefix..right_lines.len() - suffix];

    let mut ops = Vec::with_capacity(left_lines.len().max(right_lines.len()) + 16);
    for i in 0..prefix {
        ops.push(Op::Equal(i, i));
    }

    if !a.is_empty() || !b.is_empty() {
        let n = a.len();
        let m = b.len();
        // Pure-Rust Myers O((N+M)D) shortest-edit-script diff (bounded to 4096 edit distance
        // so large 10k+ line .cil files align accurately in milliseconds with bounded RAM).
        const MAX_MYERS_D: usize = 4096;
        let max_d = (n + m).min(MAX_MYERS_D);
        let mut v = vec![0isize; 2 * max_d + 1];
        let mut trace: Vec<Vec<isize>> = Vec::new();
        let mut found_d: Option<usize> = None;

        'myers: for d in 0..=max_d {
            // Snapshot only the active [-d..=d] window before mutating at step d
            trace.push(v[max_d - d..=max_d + d].to_vec());
            let d_isize = d as isize;
            let mut k = -d_isize;
            while k <= d_isize {
                let idx = (k + max_d as isize) as usize;
                let mut x = if k == -d_isize
                    || (k != d_isize && v[idx - 1] < v[idx + 1])
                {
                    v[idx + 1]
                } else {
                    v[idx - 1] + 1
                };
                let mut y = x - k;
                while (x as usize) < n && (y as usize) < m && a[x as usize] == b[y as usize] {
                    x += 1;
                    y += 1;
                }
                v[idx] = x;
                if x as usize >= n && y as usize >= m {
                    found_d = Some(d);
                    break 'myers;
                }
                k += 2;
            }
        }

        if let Some(final_d) = found_d {
            let mut mid_ops = Vec::new();
            let mut x = n as isize;
            let mut y = m as isize;

            for d in (1..=final_d).rev() {
                let prev = &trace[d];
                let d_isize = d as isize;
                let get_prev = |diag: isize| -> isize { prev[(diag + d_isize) as usize] };
                let k = x - y;
                let prev_k = if k == -d_isize
                    || (k != d_isize && get_prev(k - 1) < get_prev(k + 1))
                {
                    k + 1
                } else {
                    k - 1
                };
                let prev_x = get_prev(prev_k);
                let prev_y = prev_x - prev_k;

                while x > prev_x && y > prev_y {
                    x -= 1;
                    y -= 1;
                    mid_ops.push(Op::Equal(prefix + x as usize, prefix + y as usize));
                }
                if x == prev_x {
                    y -= 1;
                    mid_ops.push(Op::Add(prefix + y as usize));
                } else {
                    x -= 1;
                    mid_ops.push(Op::Remove(prefix + x as usize));
                }
            }
            while x > 0 && y > 0 {
                x -= 1;
                y -= 1;
                mid_ops.push(Op::Equal(prefix + x as usize, prefix + y as usize));
            }
            mid_ops.reverse();
            ops.extend(mid_ops);
        } else {
            // Unrelated huge file (>4096 edit distance): patience-style unique-line anchor split
            let mut b_counts: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
            for (j, line) in b.iter().enumerate() {
                let e = b_counts.entry(*line).or_insert((0, j));
                e.0 += 1;
            }
            let mut a_pos = 0usize;
            let mut b_pos = 0usize;
            for (i, line) in a.iter().enumerate() {
                if let Some(&(cnt, j)) = b_counts.get(*line) {
                    if cnt == 1 && j >= b_pos {
                        for ri in a_pos..i {
                            ops.push(Op::Remove(prefix + ri));
                        }
                        for rj in b_pos..j {
                            ops.push(Op::Add(prefix + rj));
                        }
                        ops.push(Op::Equal(prefix + i, prefix + j));
                        a_pos = i + 1;
                        b_pos = j + 1;
                    }
                }
            }
            for ri in a_pos..n {
                ops.push(Op::Remove(prefix + ri));
            }
            for rj in b_pos..m {
                ops.push(Op::Add(prefix + rj));
            }
        }
    }

    for s in 0..suffix {
        let li = left_lines.len() - suffix + s;
        let ri = right_lines.len() - suffix + s;
        ops.push(Op::Equal(li, ri));
    }

    let mut rows = Vec::new();
    let mut added_lines = 0usize;
    let mut removed_lines = 0usize;
    let mut modified_lines = 0usize;
    let mut unchanged_lines = 0usize;
    let mut truncated = false;

    let mut idx = 0usize;
    while idx < ops.len() {
        match ops[idx] {
            Op::Equal(li, ri) => {
                unchanged_lines += 1;
                if rows.len() < cap {
                    rows.push(SideBySideLine {
                        left_line_no: Some(li + 1),
                        right_line_no: Some(ri + 1),
                        left_text: Some(left_lines[li].to_string()),
                        right_text: Some(right_lines[ri].to_string()),
                        status: "unchanged".to_string(),
                    });
                } else {
                    truncated = true;
                }
                idx += 1;
            }
            Op::Remove(_) | Op::Add(_) => {
                let mut rem_run = Vec::new();
                let mut add_run = Vec::new();
                while idx < ops.len() {
                    match ops[idx] {
                        Op::Remove(li) => {
                            rem_run.push(li);
                            idx += 1;
                        }
                        Op::Add(ri) => {
                            add_run.push(ri);
                            idx += 1;
                        }
                        Op::Equal(_, _) => break,
                    }
                }
                let pair_len = rem_run.len().max(add_run.len());
                for p in 0..pair_len {
                    match (rem_run.get(p).copied(), add_run.get(p).copied()) {
                        (Some(li), Some(ri)) => {
                            modified_lines += 1;
                            if rows.len() < cap {
                                rows.push(SideBySideLine {
                                    left_line_no: Some(li + 1),
                                    right_line_no: Some(ri + 1),
                                    left_text: Some(left_lines[li].to_string()),
                                    right_text: Some(right_lines[ri].to_string()),
                                    status: "modified".to_string(),
                                });
                            } else {
                                truncated = true;
                            }
                        }
                        (Some(li), None) => {
                            removed_lines += 1;
                            if rows.len() < cap {
                                rows.push(SideBySideLine {
                                    left_line_no: Some(li + 1),
                                    right_line_no: None,
                                    left_text: Some(left_lines[li].to_string()),
                                    right_text: None,
                                    status: "removed".to_string(),
                                });
                            } else {
                                truncated = true;
                            }
                        }
                        (None, Some(ri)) => {
                            added_lines += 1;
                            if rows.len() < cap {
                                rows.push(SideBySideLine {
                                    left_line_no: None,
                                    right_line_no: Some(ri + 1),
                                    left_text: None,
                                    right_text: Some(right_lines[ri].to_string()),
                                    status: "added".to_string(),
                                });
                            } else {
                                truncated = true;
                            }
                        }
                        (None, None) => {}
                    }
                }
            }
        }
    }

    SideBySideDiffResult {
        left_label: left_label.to_string(),
        right_label: right_label.to_string(),
        added_lines,
        removed_lines,
        modified_lines,
        unchanged_lines,
        truncated,
        rows,
    }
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

    #[test]
    fn side_by_side_diff_pairs_unchanged_modified_added_and_removed() {
        let left = "ro.a=1\nro.b=old\nro.c=gone\n";
        let right = "ro.a=1\nro.b=new\nro.d=added\n";
        let res = diff_text_side_by_side("stock", "work", left, right, 200);
        assert_eq!(res.unchanged_lines, 1);
        assert!(res.modified_lines >= 1 || (res.added_lines >= 1 && res.removed_lines >= 1));
        assert!(res.rows.iter().any(|r| r.left_text.as_deref() == Some("ro.a=1") && r.status == "unchanged"));
        assert!(res.rows.iter().any(|r| r.right_text.as_deref() == Some("ro.d=added")));
    }

    #[test]
    fn large_cil_diff_over_1000_lines_stays_aligned_after_early_insertion() {
        let mut left = String::new();
        let mut right = String::new();
        for i in 0..1050 {
            if i == 10 {
                right.push_str("(allow custom_vendor_t custom_file_t (file (read open getattr)))\n");
                right.push_str("(type custom_file_t)\n");
            }
            let line = format!("(allow domain_{i} type_{i} (file (read getattr)))\n");
            left.push_str(&line);
            right.push_str(&line);
        }
        let res = diff_text_side_by_side("stock.cil", "port.cil", &left, &right, 2000);
        // Must detect exact 2 added lines and 1050 unchanged lines (NOT 1040 modified lines!)
        assert_eq!(res.added_lines, 2, "expected 2 added lines, got: added={} modified={} removed={} unchanged={}", res.added_lines, res.modified_lines, res.removed_lines, res.unchanged_lines);
        assert_eq!(res.modified_lines, 0);
        assert_eq!(res.removed_lines, 0);
        assert_eq!(res.unchanged_lines, 1050);
    }
}

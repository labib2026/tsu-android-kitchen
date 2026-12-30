use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use regex::Regex;
use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

use crate::error::TsuResult;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FsConfigEntry {
    pub path: String,
    pub uid: u32,
    pub gid: u32,
    pub mode: String,
    pub capabilities: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileContextEntry {
    pub pattern: String,
    pub file_type: Option<String>,
    pub context: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetadataValidationReport {
    pub partition: String,
    pub total_paths: usize,
    pub missing_fs_config: Vec<String>,
    pub missing_file_contexts: Vec<String>,
    pub is_complete: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutoLabelPlan {
    pub partition: String,
    pub dry_run: bool,
    pub added_fs_config: Vec<FsConfigEntry>,
    pub added_file_contexts: Vec<FileContextEntry>,
}

pub fn parse_fs_config(text: &str) -> TsuResult<Vec<FsConfigEntry>> {
    let mut entries = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.len() < 4 {
            continue;
        }
        let path = parts[0].replace('\\', "/").trim_end_matches('/').to_string();
        let path = if path.is_empty() { "/".to_string() } else { path };
        let uid = parts[1].parse::<u32>().unwrap_or(0);
        let gid = parts[2].parse::<u32>().unwrap_or(0);
        let mode = parts[3].to_string();
        let capabilities = if parts.len() >= 5 {
            Some(parts[4..].join(" "))
        } else {
            None
        };
        entries.push(FsConfigEntry {
            path,
            uid,
            gid,
            mode,
            capabilities,
        });
    }
    Ok(entries)
}

pub fn serialize_fs_config(entries: &[FsConfigEntry]) -> String {
    let mut out = String::new();
    for e in entries {
        match &e.capabilities {
            Some(cap) if !cap.is_empty() => {
                out.push_str(&format!("{} {} {} {} {}\n", e.path, e.uid, e.gid, e.mode, cap));
            }
            _ => {
                out.push_str(&format!("{} {} {} {}\n", e.path, e.uid, e.gid, e.mode));
            }
        }
    }
    out
}

pub fn parse_file_contexts(text: &str) -> TsuResult<Vec<FileContextEntry>> {
    let mut entries = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.len() == 2 {
            entries.push(FileContextEntry {
                pattern: parts[0].to_string(),
                file_type: None,
                context: parts[1].to_string(),
            });
        } else if parts.len() >= 3 {
            entries.push(FileContextEntry {
                pattern: parts[0].to_string(),
                file_type: Some(parts[1].to_string()),
                context: parts[2].to_string(),
            });
        }
    }
    Ok(entries)
}

pub fn serialize_file_contexts(entries: &[FileContextEntry]) -> String {
    let mut out = String::new();
    for e in entries {
        match &e.file_type {
            Some(ft) => out.push_str(&format!("{} {} {}\n", e.pattern, ft, e.context)),
            None => out.push_str(&format!("{} {}\n", e.pattern, e.context)),
        }
    }
    out
}

fn collect_partition_paths(partition_name: &str, partition_root: &Path) -> Vec<(String, bool)> {
    let mut items = Vec::new();
    for entry in WalkDir::new(partition_root).into_iter().filter_map(|e| e.ok()) {
        let Ok(rel) = entry.path().strip_prefix(partition_root) else {
            continue;
        };
        let is_dir = entry.file_type().is_dir();
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        let full = if rel_str.is_empty() {
            partition_name.to_string()
        } else {
            format!("{partition_name}/{rel_str}")
        };
        items.push((full, is_dir));
    }
    items.sort_by(|a, b| a.0.cmp(&b.0));
    items
}

fn compile_context_regexes(file_contexts: &[FileContextEntry]) -> Vec<(Regex, String)> {
    file_contexts
        .iter()
        .filter_map(|e| {
            let pat = format!("^(?:{})$", e.pattern);
            Regex::new(&pat).ok().map(|r| (r, e.context.clone()))
        })
        .collect()
}

pub fn match_context<'a>(regexes: &'a [(Regex, String)], fc_path: &str) -> Option<&'a str> {
    let mut matched = None;
    for (re, ctx) in regexes {
        if re.is_match(fc_path) {
            matched = Some(ctx.as_str());
        }
    }
    matched
}

fn fs_config_lookup_keys(path: &str) -> [String; 2] {
    let trimmed = path.trim_start_matches('/').to_string();
    let with_slash = format!("/{trimmed}");
    [trimmed, with_slash]
}

pub fn validate_partition_metadata(
    partition_name: &str,
    partition_root: &Path,
    fs_config: &[FsConfigEntry],
    file_contexts: &[FileContextEntry],
) -> TsuResult<MetadataValidationReport> {
    let paths = collect_partition_paths(partition_name, partition_root);
    let fs_set: BTreeSet<String> = fs_config
        .iter()
        .map(|e| e.path.trim_start_matches('/').to_string())
        .collect();
    let regexes = compile_context_regexes(file_contexts);

    let mut missing_fs_config = Vec::new();
    let mut missing_file_contexts = Vec::new();

    for (rel_path, _is_dir) in &paths {
        let keys = fs_config_lookup_keys(rel_path);
        let root_ok = rel_path == partition_name && fs_set.contains("/");
        if !root_ok && !fs_set.contains(&keys[0]) && !fs_set.contains(&keys[1]) {
            missing_fs_config.push(rel_path.clone());
        }

        let fc_path = format!("/{}", keys[0]);
        if match_context(&regexes, &fc_path).is_none() {
            missing_file_contexts.push(fc_path);
        }
    }

    let is_complete = missing_fs_config.is_empty() && missing_file_contexts.is_empty();
    Ok(MetadataValidationReport {
        partition: partition_name.to_string(),
        total_paths: paths.len(),
        missing_fs_config,
        missing_file_contexts,
        is_complete,
    })
}

fn parent_path(p: &str) -> Option<&str> {
    let trimmed = p.trim_end_matches('/');
    trimmed.rsplit_once('/').map(|(parent, _)| parent)
}

fn escape_regex_literal(path: &str) -> String {
    let mut out = String::with_capacity(path.len() + 8);
    for ch in path.chars() {
        match ch {
            '.' | '+' | '*' | '?' | '^' | '$' | '(' | ')' | '[' | ']' | '{' | '}' | '|' | '\\' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

pub fn auto_label_metadata(
    partition_name: &str,
    partition_root: &Path,
    fs_config: &mut Vec<FsConfigEntry>,
    file_contexts: &mut Vec<FileContextEntry>,
    dry_run: bool,
) -> TsuResult<AutoLabelPlan> {
    let paths = collect_partition_paths(partition_name, partition_root);
    let mut fs_map: BTreeMap<String, FsConfigEntry> = fs_config
        .iter()
        .map(|e| (e.path.trim_start_matches('/').to_string(), e.clone()))
        .collect();
    let regexes = compile_context_regexes(file_contexts);
    let mut added_fc_map: BTreeMap<String, String> = BTreeMap::new();

    let mut added_fs_config = Vec::new();
    let mut added_file_contexts = Vec::new();

    for (rel_path, is_dir) in &paths {
        let key = rel_path.trim_start_matches('/').to_string();
        if !fs_map.contains_key(&key) {
            let (uid, gid) = inherit_uid_gid(&key, &fs_map);
            let mode = if *is_dir || key.contains("/bin/") || key.contains("/xbin/") {
                "0755".to_string()
            } else {
                "0644".to_string()
            };
            let entry = FsConfigEntry {
                path: key.clone(),
                uid,
                gid,
                mode,
                capabilities: None,
            };
            fs_map.insert(key.clone(), entry.clone());
            added_fs_config.push(entry);
        }

        let fc_path = format!("/{key}");
        if match_context(&regexes, &fc_path).is_none() && !added_fc_map.contains_key(&fc_path) {
            let ctx = inherit_context(&fc_path, &regexes, &added_fc_map)
                .unwrap_or_else(|| "u:object_r:system_file:s0".to_string());
            let entry = FileContextEntry {
                pattern: escape_regex_literal(&fc_path),
                file_type: None,
                context: ctx.clone(),
            };
            added_fc_map.insert(fc_path, ctx);
            added_file_contexts.push(entry);
        }
    }

    if !dry_run {
        fs_config.extend(added_fs_config.clone());
        file_contexts.extend(added_file_contexts.clone());
    }

    Ok(AutoLabelPlan {
        partition: partition_name.to_string(),
        dry_run,
        added_fs_config,
        added_file_contexts,
    })
}

fn inherit_uid_gid(path: &str, fs_map: &BTreeMap<String, FsConfigEntry>) -> (u32, u32) {
    let mut cur = path;
    while let Some(parent) = parent_path(cur) {
        if let Some(entry) = fs_map.get(parent) {
            return (entry.uid, entry.gid);
        }
        cur = parent;
    }
    (0, 0)
}

fn inherit_context(
    fc_path: &str,
    regexes: &[(Regex, String)],
    added: &BTreeMap<String, String>,
) -> Option<String> {
    let mut cur = fc_path;
    while let Some(parent) = parent_path(cur) {
        let p = if parent.is_empty() { "/" } else { parent };
        if let Some(ctx) = added.get(p) {
            return Some(ctx.clone());
        }
        if let Some(ctx) = match_context(regexes, p) {
            return Some(ctx.to_string());
        }
        if parent.is_empty() {
            break;
        }
        cur = parent;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn parse_validate_and_autolabel() {
        let tmp = tempdir().unwrap();
        let part_dir = tmp.path().join("system");
        fs::create_dir_all(part_dir.join("app/NewApp")).unwrap();
        fs::write(part_dir.join("app/NewApp/NewApp.apk"), b"apk").unwrap();

        let mut fs_cfg = parse_fs_config(
            "system 0 0 0755\nsystem/app 0 2000 0755\n",
        )
        .unwrap();
        let mut fc = parse_file_contexts(
            "/system u:object_r:system_file:s0\n/system/app u:object_r:vendor_app_file:s0\n",
        )
        .unwrap();

        let before = validate_partition_metadata("system", &part_dir, &fs_cfg, &fc).unwrap();
        assert!(!before.is_complete);
        assert!(before.missing_fs_config.contains(&"system/app/NewApp/NewApp.apk".to_string()));
        assert!(before.missing_file_contexts.contains(&"/system/app/NewApp/NewApp.apk".to_string()));

        // Dry run must not mutate
        let dry = auto_label_metadata("system", &part_dir, &mut fs_cfg, &mut fc, true).unwrap();
        assert_eq!(dry.added_fs_config.len(), 2);
        assert_eq!(fs_cfg.len(), 2);

        // Apply mutates and inherits parent UID/GID & SELinux label
        let applied = auto_label_metadata("system", &part_dir, &mut fs_cfg, &mut fc, false).unwrap();
        let apk_fs = applied
            .added_fs_config
            .iter()
            .find(|e| e.path == "system/app/NewApp/NewApp.apk")
            .unwrap();
        assert_eq!((apk_fs.uid, apk_fs.gid, apk_fs.mode.as_str()), (0, 2000, "0644"));
        let apk_fc = applied
            .added_file_contexts
            .iter()
            .find(|e| e.pattern.contains("NewApp\\.apk"))
            .unwrap();
        assert_eq!(apk_fc.context, "u:object_r:vendor_app_file:s0");

        let after = validate_partition_metadata("system", &part_dir, &fs_cfg, &fc).unwrap();
        assert!(after.is_complete);
    }

    #[test]
    fn metadata_lookup_is_strictly_case_sensitive() {
        let tmp = tempdir().unwrap();
        let part_dir = tmp.path().join("system");
        fs::create_dir_all(part_dir.join("lib64")).unwrap();
        fs::write(part_dir.join("lib64/libpsi.so"), b"lower").unwrap();

        // fs_config and file_contexts only declare uppercase libPSI.so — must NOT match libpsi.so
        let fs_cfg = parse_fs_config(
            "system 0 0 0755\nsystem/lib64 0 0 0755\nsystem/lib64/libPSI.so 0 0 0644\n",
        )
        .unwrap();
        let fc = parse_file_contexts(
            "/system u:object_r:system_file:s0\n/system/lib64 u:object_r:system_lib_file:s0\n/system/lib64/libPSI\\.so u:object_r:system_lib_file:s0\n",
        )
        .unwrap();

        let rep = validate_partition_metadata("system", &part_dir, &fs_cfg, &fc).unwrap();
        assert!(!rep.is_complete);
        assert!(rep.missing_fs_config.contains(&"system/lib64/libpsi.so".to_string()));
        assert!(rep
            .missing_file_contexts
            .contains(&"/system/lib64/libpsi.so".to_string()));
    }
}

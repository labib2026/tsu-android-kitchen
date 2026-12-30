use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

use crate::error::{TsuError, TsuResult};
use crate::project_manager::{sha256_file, validate_filename, validate_slug, ProjectManager};
use crate::prop_editor::parse_prop_file;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortDiffScope {
    All,
    Permissions,
    HardwareBlobs,
    Props,
}

impl PortDiffScope {
    pub fn from_str_loose(s: Option<&str>) -> Self {
        match s.unwrap_or("props").trim().to_ascii_lowercase().as_str() {
            "all" => Self::All,
            "permissions" | "perms" => Self::Permissions,
            "hardware_blobs" | "hardware" | "blobs" | "hw" => Self::HardwareBlobs,
            _ => Self::Props,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortDiffFileEntry {
    pub normalized_path: String,
    pub base_rel_path: Option<String>,
    pub donor_rel_path: Option<String>,
    pub status: String, // "only_in_base" | "only_in_donor" | "content_changed"
    pub base_size: Option<u64>,
    pub donor_size: Option<u64>,
    pub base_sha256: Option<String>,
    pub donor_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortDiffPropEntry {
    pub normalized_file: String,
    pub key: String,
    pub status: String, // "only_in_base" | "only_in_donor" | "value_changed"
    pub base_value: Option<String>,
    pub donor_value: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortDiffSummary {
    pub only_in_base: usize,
    pub only_in_donor: usize,
    pub content_changed: usize,
    pub unchanged: usize,
    pub prop_diffs: usize,
    pub prop_only_in_base: usize,
    pub prop_only_in_donor: usize,
    pub prop_value_changed: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortDiffReport {
    pub base_project: String,
    pub donor_project: String,
    pub partition: String,
    pub scope: PortDiffScope,
    pub normalize_sar: bool,
    pub base_sar_detected: bool,
    pub donor_sar_detected: bool,
    pub summary: PortDiffSummary,
    pub limit: usize,
    pub truncated: bool,
    pub files: Vec<PortDiffFileEntry>,
    pub props: Vec<PortDiffPropEntry>,
}

/// Detects whether a partition tree uses System-as-Root layout (`<part>/system/build.prop` exists).
pub fn is_sar_tree(partition_name: &str, partition_root: &Path) -> bool {
    if !partition_name.eq_ignore_ascii_case("system") {
        return false;
    }
    if partition_root.join("build.prop").is_file() {
        return false;
    }
    partition_root.join("system/build.prop").is_file()
}

/// Normalizes a relative path inside a partition tree by stripping the extra leading `system/`
/// prefix when comparing a SAR `system` tree against a classic non-SAR `system` tree.
pub fn normalize_partition_path(rel_path: &str, strip_sar_prefix: bool) -> String {
    let clean = rel_path.replace('\\', "/").trim_start_matches('/').to_string();
    if strip_sar_prefix {
        if let Some(rest) = clean.strip_prefix("system/") {
            return rest.to_string();
        }
    }
    clean
}

fn matches_scope(normalized_path: &str, scope: PortDiffScope) -> bool {
    let p = normalized_path.to_ascii_lowercase();
    match scope {
        PortDiffScope::All => true,
        PortDiffScope::Permissions => {
            p.starts_with("etc/permissions/") || p.starts_with("etc/sysconfig/")
        }
        PortDiffScope::HardwareBlobs => {
            p.starts_with("lib/")
                || p.starts_with("lib64/")
                || p.starts_with("bin/")
                || p.starts_with("etc/firmware/")
                || p.starts_with("firmware/")
        }
        PortDiffScope::Props => p.ends_with(".prop") || p.ends_with("/prop.default") || p == "prop.default",
    }
}

#[derive(Debug, Clone)]
struct TreeFileInfo {
    original_rel: String,
    full_path: PathBuf,
    size_bytes: u64,
}

fn scan_partition_tree(
    partition_root: &Path,
    strip_sar_prefix: bool,
    scope: PortDiffScope,
) -> BTreeMap<String, TreeFileInfo> {
    let mut out = BTreeMap::new();
    if !partition_root.is_dir() {
        return out;
    }
    for entry in WalkDir::new(partition_root).into_iter().filter_map(|e| e.ok()) {
        if !entry.file_type().is_file() {
            continue;
        }
        let Ok(rel) = entry.path().strip_prefix(partition_root) else {
            continue;
        };
        let original_rel = rel.to_string_lossy().replace('\\', "/");
        let norm = normalize_partition_path(&original_rel, strip_sar_prefix);
        if !matches_scope(&norm, scope) {
            continue;
        }
        let size_bytes = entry.metadata().map(|m| m.len()).unwrap_or(0);
        out.insert(
            norm,
            TreeFileInfo {
                original_rel,
                full_path: entry.path().to_path_buf(),
                size_bytes,
            },
        );
    }
    out
}

/// Lists all unpacked partition names present in either `base_project` or `donor_project`.
pub fn list_common_partitions(
    pm: &ProjectManager,
    base_project: &str,
    donor_project: &str,
) -> TsuResult<Vec<String>> {
    let mut set = BTreeSet::new();
    for slug in [base_project, donor_project] {
        validate_slug(slug)?;
        if let Ok(dir) = pm.project_dir(slug) {
            let parts = dir.join("work/partitions");
            if let Ok(rd) = fs::read_dir(&parts) {
                for entry in rd.filter_map(|e| e.ok()) {
                    if entry.path().is_dir() {
                        set.insert(entry.file_name().to_string_lossy().to_string());
                    }
                }
            }
        }
    }
    Ok(set.into_iter().collect())
}

/// Strictly read-only cross-project porting diff (SAR-aware).
pub fn diff_projects(
    workspace_root: &Path,
    base_project: &str,
    donor_project: &str,
    partition: &str,
    scope: PortDiffScope,
    normalize_sar: bool,
    include_sha256: bool,
    limit: usize,
) -> TsuResult<PortDiffReport> {
    validate_slug(base_project)?;
    validate_slug(donor_project)?;
    validate_filename(partition)?;

    let clean_part = partition.strip_suffix(".img").unwrap_or(partition);
    let projects_root = if workspace_root.join("projects").is_dir() {
        workspace_root.join("projects")
    } else {
        workspace_root.to_path_buf()
    };

    let base_root = projects_root.join(base_project).join("work/partitions").join(clean_part);
    let donor_root = projects_root.join(donor_project).join("work/partitions").join(clean_part);

    if !base_root.is_dir() && !donor_root.is_dir() {
        return Err(TsuError::InvalidArgument(format!(
            "Partition '{clean_part}' is not unpacked in either '{base_project}' or '{donor_project}'"
        )));
    }

    let base_sar_detected = is_sar_tree(clean_part, &base_root);
    let donor_sar_detected = is_sar_tree(clean_part, &donor_root);
    let strip_base = normalize_sar && base_sar_detected;
    let strip_donor = normalize_sar && donor_sar_detected;

    let base_files = scan_partition_tree(&base_root, strip_base, scope);
    let donor_files = scan_partition_tree(&donor_root, strip_donor, scope);

    let mut all_keys: BTreeSet<String> = BTreeSet::new();
    all_keys.extend(base_files.keys().cloned());
    all_keys.extend(donor_files.keys().cloned());

    let mut only_in_base = 0usize;
    let mut only_in_donor = 0usize;
    let mut content_changed = 0usize;
    let mut unchanged = 0usize;
    let mut files = Vec::new();
    let mut truncated = false;

    for norm_path in &all_keys {
        match (base_files.get(norm_path), donor_files.get(norm_path)) {
            (Some(b), None) => {
                only_in_base += 1;
                if scope != PortDiffScope::Props {
                    if files.len() < limit {
                        files.push(PortDiffFileEntry {
                            normalized_path: norm_path.clone(),
                            base_rel_path: Some(b.original_rel.clone()),
                            donor_rel_path: None,
                            status: "only_in_base".to_string(),
                            base_size: Some(b.size_bytes),
                            donor_size: None,
                            base_sha256: if include_sha256 { sha256_file(&b.full_path).ok() } else { None },
                            donor_sha256: None,
                        });
                    } else {
                        truncated = true;
                    }
                }
            }
            (None, Some(d)) => {
                only_in_donor += 1;
                if scope != PortDiffScope::Props {
                    if files.len() < limit {
                        files.push(PortDiffFileEntry {
                            normalized_path: norm_path.clone(),
                            base_rel_path: None,
                            donor_rel_path: Some(d.original_rel.clone()),
                            status: "only_in_donor".to_string(),
                            base_size: None,
                            donor_size: Some(d.size_bytes),
                            base_sha256: None,
                            donor_sha256: if include_sha256 { sha256_file(&d.full_path).ok() } else { None },
                        });
                    } else {
                        truncated = true;
                    }
                }
            }
            (Some(b), Some(d)) => {
                let mut changed = b.size_bytes != d.size_bytes;
                let mut b_sha = None;
                let mut d_sha = None;
                if include_sha256 || !changed {
                    let s1 = sha256_file(&b.full_path).ok();
                    let s2 = sha256_file(&d.full_path).ok();
                    if s1 != s2 {
                        changed = true;
                    }
                    if include_sha256 {
                        b_sha = s1;
                        d_sha = s2;
                    }
                }
                if changed {
                    content_changed += 1;
                    if scope != PortDiffScope::Props {
                        if files.len() < limit {
                            files.push(PortDiffFileEntry {
                                normalized_path: norm_path.clone(),
                                base_rel_path: Some(b.original_rel.clone()),
                                donor_rel_path: Some(d.original_rel.clone()),
                                status: "content_changed".to_string(),
                                base_size: Some(b.size_bytes),
                                donor_size: Some(d.size_bytes),
                                base_sha256: b_sha,
                                donor_sha256: d_sha,
                            });
                        } else {
                            truncated = true;
                        }
                    }
                } else {
                    unchanged += 1;
                }
            }
            (None, None) => {}
        }
    }

    // Structured side-by-side prop diffs when scope is Props
    let mut props = Vec::new();
    let mut prop_only_in_base = 0usize;
    let mut prop_only_in_donor = 0usize;
    let mut prop_value_changed = 0usize;

    if scope == PortDiffScope::Props {
        for norm_path in &all_keys {
            let b_map: BTreeMap<String, String> = base_files
                .get(norm_path)
                .and_then(|f| fs::read_to_string(&f.full_path).ok())
                .map(|raw| {
                    parse_prop_file(&raw)
                        .effective_entries()
                        .0
                        .into_iter()
                        .map(|(k, e)| (k, e.value))
                        .collect()
                })
                .unwrap_or_default();

            let d_map: BTreeMap<String, String> = donor_files
                .get(norm_path)
                .and_then(|f| fs::read_to_string(&f.full_path).ok())
                .map(|raw| {
                    parse_prop_file(&raw)
                        .effective_entries()
                        .0
                        .into_iter()
                        .map(|(k, e)| (k, e.value))
                        .collect()
                })
                .unwrap_or_default();

            let mut pkeys: BTreeSet<String> = BTreeSet::new();
            pkeys.extend(b_map.keys().cloned());
            pkeys.extend(d_map.keys().cloned());

            for k in pkeys {
                match (b_map.get(&k), d_map.get(&k)) {
                    (Some(bv), None) => {
                        prop_only_in_base += 1;
                        if props.len() < limit {
                            props.push(PortDiffPropEntry {
                                normalized_file: norm_path.clone(),
                                key: k,
                                status: "only_in_base".to_string(),
                                base_value: Some(bv.clone()),
                                donor_value: None,
                            });
                        } else {
                            truncated = true;
                        }
                    }
                    (None, Some(dv)) => {
                        prop_only_in_donor += 1;
                        if props.len() < limit {
                            props.push(PortDiffPropEntry {
                                normalized_file: norm_path.clone(),
                                key: k,
                                status: "only_in_donor".to_string(),
                                base_value: None,
                                donor_value: Some(dv.clone()),
                            });
                        } else {
                            truncated = true;
                        }
                    }
                    (Some(bv), Some(dv)) if bv != dv => {
                        prop_value_changed += 1;
                        if props.len() < limit {
                            props.push(PortDiffPropEntry {
                                normalized_file: norm_path.clone(),
                                key: k,
                                status: "value_changed".to_string(),
                                base_value: Some(bv.clone()),
                                donor_value: Some(dv.clone()),
                            });
                        } else {
                            truncated = true;
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    let prop_diffs = prop_only_in_base + prop_only_in_donor + prop_value_changed;

    Ok(PortDiffReport {
        base_project: base_project.to_string(),
        donor_project: donor_project.to_string(),
        partition: clean_part.to_string(),
        scope,
        normalize_sar,
        base_sar_detected,
        donor_sar_detected,
        summary: PortDiffSummary {
            only_in_base,
            only_in_donor,
            content_changed,
            unchanged,
            prop_diffs,
            prop_only_in_base,
            prop_only_in_donor,
            prop_value_changed,
        },
        limit,
        truncated,
        files,
        props,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn sar_normalization_and_scopes() {
        let tmp = tempdir().unwrap();
        let ws = tmp.path();
        let base = ws.join("projects/base_rom/work/partitions/system");
        let donor = ws.join("projects/donor_rom/work/partitions/system/system");

        fs::create_dir_all(base.join("etc/permissions")).unwrap();
        fs::create_dir_all(base.join("lib64")).unwrap();
        fs::create_dir_all(donor.join("etc/permissions")).unwrap();
        fs::create_dir_all(donor.join("lib64")).unwrap();

        // Props: classic vs SAR
        fs::write(
            base.join("build.prop"),
            "ro.build.version.release=9\nro.base.only=1\nro.same=ok\n",
        )
        .unwrap();
        fs::write(
            donor.join("build.prop"),
            "ro.build.version.release=10\nro.donor.only=2\nro.same=ok\n",
        )
        .unwrap();

        // Permissions
        fs::write(base.join("etc/permissions/common.xml"), b"<perm/>").unwrap();
        fs::write(donor.join("etc/permissions/common.xml"), b"<perm/>").unwrap();
        fs::write(donor.join("etc/permissions/oneui2.xml"), b"<perm2/>").unwrap();

        // Hardware blobs
        fs::write(base.join("lib64/libcam.so"), b"OLD").unwrap();
        fs::write(donor.join("lib64/libcam.so"), b"NEW_LIB").unwrap();

        // Props scope with SAR auto-normalization
        let prop_rep = diff_projects(
            ws,
            "base_rom",
            "donor_rom",
            "system",
            PortDiffScope::Props,
            true,
            false,
            100,
        )
        .unwrap();
        assert!(!prop_rep.base_sar_detected);
        assert!(prop_rep.donor_sar_detected);
        assert_eq!(prop_rep.summary.prop_only_in_base, 1);
        assert_eq!(prop_rep.summary.prop_only_in_donor, 1);
        assert_eq!(prop_rep.summary.prop_value_changed, 1);
        assert_eq!(prop_rep.summary.prop_diffs, 3);
        assert!(prop_rep.props.iter().all(|p| p.normalized_file == "build.prop"));

        // Permissions scope
        let perm_rep = diff_projects(
            ws,
            "base_rom",
            "donor_rom",
            "system",
            PortDiffScope::Permissions,
            true,
            true,
            100,
        )
        .unwrap();
        assert_eq!(perm_rep.summary.unchanged, 1);
        assert_eq!(perm_rep.summary.only_in_donor, 1);
        assert_eq!(
            perm_rep.files[0].donor_rel_path.as_deref(),
            Some("system/etc/permissions/oneui2.xml")
        );

        // Hardware blobs scope
        let hw_rep = diff_projects(
            ws,
            "base_rom",
            "donor_rom",
            "system",
            PortDiffScope::HardwareBlobs,
            true,
            true,
            100,
        )
        .unwrap();
        assert_eq!(hw_rep.summary.content_changed, 1);
        assert_eq!(hw_rep.files[0].normalized_path, "lib64/libcam.so");
    }
}

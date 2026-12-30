use std::fs;
use std::path::{Component, Path, PathBuf};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

use crate::error::{TsuError, TsuResult};
use crate::project_manager::{ensure_inside_root, validate_filename, ProjectManager};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DebloatPreviewItem {
    pub target: String,
    pub resolved_rel_path: String,
    pub exists: bool,
    pub is_dir: bool,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollbackEntry {
    pub relative_path: String,
    pub backup_relative_path: String,
    pub is_dir: bool,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollbackManifest {
    pub created_at: String,
    pub project: String,
    pub partition: String,
    pub backup_dir: PathBuf,
    pub entries: Vec<RollbackEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DebloatResult {
    pub project: String,
    pub partition: String,
    pub dry_run: bool,
    pub matched: Vec<DebloatPreviewItem>,
    pub unmatched: Vec<String>,
    pub total_bytes: u64,
    pub rollback_manifest_path: Option<PathBuf>,
}

const PROTECTED_TOP_DIRS: &[&str] = &[
    "", ".", "/", "bin", "lib", "lib64", "etc", "framework", "xbin", "init",
];

fn normalize_debloat_target(raw: &str) -> TsuResult<String> {
    let trimmed = raw.trim().replace('\\', "/");
    let cleaned = trimmed.trim_start_matches('/').trim_end_matches('/');
    if cleaned.is_empty() || cleaned.contains('\0') {
        return Err(TsuError::PathSandboxViolation(format!(
            "Invalid debloat target: '{raw}'"
        )));
    }
    let p = Path::new(cleaned);
    if p.is_absolute()
        || p.components()
            .any(|c| matches!(c, Component::ParentDir | Component::Prefix(_)))
    {
        return Err(TsuError::PathSandboxViolation(format!(
            "Traversal or absolute target forbidden: '{raw}'"
        )));
    }
    let lower = cleaned.to_ascii_lowercase();
    if PROTECTED_TOP_DIRS.contains(&lower.as_str()) {
        return Err(TsuError::PathSandboxViolation(format!(
            "Refusing to remove protected partition directory '{cleaned}'"
        )));
    }
    Ok(cleaned.to_string())
}

fn entry_size(path: &Path) -> u64 {
    if path.is_file() {
        return fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    }
    WalkDir::new(path)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
        .map(|e| e.metadata().map(|m| m.len()).unwrap_or(0))
        .sum()
}

pub fn run_debloat(
    pm: &ProjectManager,
    slug: &str,
    partition_name: &str,
    targets: &[String],
    dry_run: bool,
) -> TsuResult<DebloatResult> {
    validate_filename(partition_name)?;
    let dir = pm.project_dir(slug)?;
    let part_root = dir.join("work/partitions").join(partition_name);
    if !part_root.is_dir() {
        return Err(TsuError::InvalidArgument(format!(
            "Unpacked partition not found: {}",
            part_root.display()
        )));
    }

    let mut matched = Vec::new();
    let mut unmatched = Vec::new();
    let mut total_bytes = 0u64;

    for raw in targets {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let rel = normalize_debloat_target(trimmed)?;
        let candidate = ensure_inside_root(&part_root, &part_root.join(&rel))?;
        if candidate.exists() {
            let is_dir = candidate.is_dir();
            let size_bytes = entry_size(&candidate);
            total_bytes += size_bytes;
            matched.push(DebloatPreviewItem {
                target: trimmed.to_string(),
                resolved_rel_path: rel,
                exists: true,
                is_dir,
                size_bytes,
            });
        } else {
            unmatched.push(trimmed.to_string());
        }
    }

    let mut rollback_manifest_path = None;
    if !dry_run && !matched.is_empty() {
        let ts = Utc::now().format("%Y%m%d_%H%M%S_%3f").to_string();
        let rollback_root = dir.join("work/rollback");
        fs::create_dir_all(&rollback_root)?;
        let backup_dir = rollback_root.join(format!("{partition_name}_{ts}"));
        fs::create_dir_all(&backup_dir)?;

        let mut entries = Vec::new();
        for item in &matched {
            let src = ensure_inside_root(&part_root, &part_root.join(&item.resolved_rel_path))?;
            let backup_rel = item.resolved_rel_path.clone();
            let dst = backup_dir.join(&backup_rel);
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent)?;
            }
            if src.exists() {
                move_path(&src, &dst)?;
                entries.push(RollbackEntry {
                    relative_path: item.resolved_rel_path.clone(),
                    backup_relative_path: backup_rel,
                    is_dir: item.is_dir,
                    size_bytes: item.size_bytes,
                });
            }
        }

        let manifest = RollbackManifest {
            created_at: Utc::now().to_rfc3339(),
            project: slug.to_string(),
            partition: partition_name.to_string(),
            backup_dir: backup_dir.clone(),
            entries,
        };
        let manifest_path = rollback_root.join(format!("{partition_name}_{ts}_rollback.json"));
        fs::write(&manifest_path, serde_json::to_string_pretty(&manifest)?)?;
        rollback_manifest_path = Some(manifest_path);
    }

    Ok(DebloatResult {
        project: slug.to_string(),
        partition: partition_name.to_string(),
        dry_run,
        matched,
        unmatched,
        total_bytes,
        rollback_manifest_path,
    })
}

pub fn list_rollback_manifests(pm: &ProjectManager, slug: &str) -> TsuResult<Vec<PathBuf>> {
    let dir = pm.project_dir(slug)?;
    let rollback_root = dir.join("work/rollback");
    if !rollback_root.is_dir() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for entry in fs::read_dir(&rollback_root)? {
        let entry = entry?;
        let p = entry.path();
        if p.is_file() && p.to_string_lossy().ends_with("_rollback.json") {
            out.push(p);
        }
    }
    out.sort();
    out.reverse();
    Ok(out)
}

pub fn rollback_debloat(
    pm: &ProjectManager,
    slug: &str,
    manifest_path: &Path,
) -> TsuResult<usize> {
    let dir = pm.project_dir(slug)?;
    let rollback_root = dir.join("work/rollback");
    let safe_manifest = ensure_inside_root(&rollback_root, manifest_path)?;
    let raw = fs::read_to_string(&safe_manifest)?;
    let manifest: RollbackManifest = serde_json::from_str(&raw)?;
    if manifest.project != slug {
        return Err(TsuError::PathSandboxViolation(
            "Rollback manifest belongs to a different project".to_string(),
        ));
    }
    let part_root = dir.join("work/partitions").join(&manifest.partition);
    let mut restored = 0usize;
    for entry in &manifest.entries {
        let src = ensure_inside_root(&manifest.backup_dir, &manifest.backup_dir.join(&entry.backup_relative_path))?;
        let dst = ensure_inside_root(&part_root, &part_root.join(&entry.relative_path))?;
        if src.exists() {
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent)?;
            }
            move_path(&src, &dst)?;
            restored += 1;
        }
    }
    Ok(restored)
}

fn move_path(src: &Path, dst: &Path) -> TsuResult<()> {
    if fs::rename(src, dst).is_ok() {
        return Ok(());
    }
    if src.is_dir() {
        copy_dir_recursive(src, dst)?;
        fs::remove_dir_all(src)?;
    } else {
        fs::copy(src, dst)?;
        fs::remove_file(src)?;
    }
    Ok(())
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> TsuResult<()> {
    fs::create_dir_all(dst)?;
    for entry in WalkDir::new(src).into_iter().filter_map(|e| e.ok()) {
        let rel = entry
            .path()
            .strip_prefix(src)
            .map_err(|e| TsuError::InvalidArgument(e.to_string()))?;
        let target = dst.join(rel);
        if entry.file_type().is_dir() {
            fs::create_dir_all(&target)?;
        } else if entry.file_type().is_file() {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::copy(entry.path(), &target)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn debloat_dry_run_execute_and_rollback() {
        let tmp = tempdir().unwrap();
        let pm = ProjectManager::new(tmp.path().join("projects"));
        pm.create_project("p1", "Test").unwrap();
        let part = pm.project_dir("p1").unwrap().join("work/partitions/product");
        fs::create_dir_all(part.join("app/BloatApp")).unwrap();
        fs::write(part.join("app/BloatApp/BloatApp.apk"), b"12345").unwrap();

        let targets = vec!["app/BloatApp".to_string(), "app/Missing".to_string()];
        let preview = run_debloat(&pm, "p1", "product", &targets, true).unwrap();
        assert_eq!(preview.matched.len(), 1);
        assert_eq!(preview.unmatched.len(), 1);
        assert_eq!(preview.total_bytes, 5);
        assert!(part.join("app/BloatApp").exists());

        // Traversal rejected
        assert!(run_debloat(&pm, "p1", "product", &["../../stock".to_string()], true).is_err());

        let applied = run_debloat(&pm, "p1", "product", &targets, false).unwrap();
        assert!(!part.join("app/BloatApp").exists());
        let manifest_path = applied.rollback_manifest_path.unwrap();
        assert!(manifest_path.is_file());

        let restored_count = rollback_debloat(&pm, "p1", &manifest_path).unwrap();
        assert_eq!(restored_count, 1);
        assert!(part.join("app/BloatApp/BloatApp.apk").exists());
    }
}

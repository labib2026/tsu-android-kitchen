use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{TsuError, TsuResult};

const LEGACY_OPTIONAL_BACKUP_ROOT: &str = r"E:\ROM-Backups";

/// Resolves the projects workspace root portably without hardcoded drive letters:
/// 1. `TSU_PROJECTS_DIR` environment variable (when non-empty)
/// 2. If running from a dev/dist_bin directory inside a kitchen repo (`Cargo.toml` + `bin/` in an ancestor),
///    uses `<repo_root>\projects`
/// 3. Portable release default: `<exe_dir>\projects` (never created automatically until `create_project`)
/// 4. Fallback: `./projects`
pub fn resolve_projects_root_from(exe_dir: Option<&Path>, env_override: Option<&str>) -> PathBuf {
    if let Some(raw) = env_override.map(str::trim).filter(|s| !s.is_empty()) {
        return PathBuf::from(raw);
    }

    if let Some(dir) = exe_dir {
        // Standalone portable folder (exe sits directly next to bin/ without being inside target/ or dist_bin/)
        if dir.join("bin").is_dir() {
            return dir.join("projects");
        }
        // Dev or dist_bin layout: walk up ancestors looking for workspace root (Cargo.toml + bin/)
        let mut cur = dir.parent();
        for _ in 0..5 {
            let Some(anc) = cur else { break };
            if anc.join("Cargo.toml").is_file() && anc.join("bin").is_dir() {
                return anc.join("projects");
            }
            cur = anc.parent();
        }
        return dir.join("projects");
    }

    PathBuf::from("projects")
}

pub fn resolve_projects_root() -> PathBuf {
    let env_dir = std::env::var("TSU_PROJECTS_DIR").ok();
    let exe_path = std::env::current_exe().ok();
    let exe_dir = exe_path.as_deref().and_then(|p| p.parent());
    resolve_projects_root_from(exe_dir, env_dir.as_deref())
}

/// Resolves the optional read-only external backup root:
/// 1. `TSU_BACKUP_ROOT` environment variable (when non-empty)
/// 2. Optional legacy fallback (`E:\ROM-Backups`) ONLY if that directory actually exists on this machine
/// 3. `None` on machines without an external backup drive (never fails startup).
pub fn resolve_backup_root_from(
    env_override: Option<&str>,
    legacy_fallback: Option<&Path>,
) -> Option<PathBuf> {
    if let Some(raw) = env_override.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(raw));
    }
    if let Some(fallback) = legacy_fallback {
        if fallback.is_dir() {
            return Some(fallback.to_path_buf());
        }
    }
    None
}

pub fn resolve_backup_root() -> Option<PathBuf> {
    let env_dir = std::env::var("TSU_BACKUP_ROOT").ok();
    resolve_backup_root_from(env_dir.as_deref(), Some(Path::new(LEGACY_OPTIONAL_BACKUP_ROOT)))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StockFileRecord {
    pub filename: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub imported_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectMeta {
    pub slug: String,
    pub name: String,
    pub created_at: String,
    pub stock_files: Vec<StockFileRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StockFileStatus {
    pub filename: String,
    pub expected_sha256: String,
    pub actual_sha256: Option<String>,
    pub size_bytes: u64,
    pub ok: bool,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StockVerificationReport {
    pub slug: String,
    pub verified: bool,
    pub files: Vec<StockFileStatus>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectSummary {
    pub slug: String,
    pub name: String,
    pub path: PathBuf,
    pub created_at: String,
    pub stock_file_count: usize,
    pub work_image_count: usize,
    pub unpacked_partition_count: usize,
    pub stock_verified: bool,
}

pub fn validate_slug(slug: &str) -> TsuResult<()> {
    if slug.is_empty() || slug.len() > 80 {
        return Err(TsuError::InvalidArgument(
            "Project slug must be 1..=80 characters".to_string(),
        ));
    }
    if !slug
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(TsuError::InvalidArgument(format!(
            "Invalid slug '{slug}': only ASCII letters, digits, '-' and '_' allowed"
        )));
    }
    Ok(())
}

pub fn validate_filename(name: &str) -> TsuResult<()> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains(':')
        || name.contains('\0')
    {
        return Err(TsuError::PathSandboxViolation(format!(
            "Invalid single file/partition name: '{name}'"
        )));
    }
    Ok(())
}

pub fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(comp.as_os_str());
                }
            }
            Component::Normal(c) => out.push(c),
        }
    }
    out
}

pub fn ensure_inside_root(root: &Path, candidate: &Path) -> TsuResult<PathBuf> {
    if candidate
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(TsuError::PathSandboxViolation(format!(
            "Parent traversal '..' forbidden in '{}'",
            candidate.display()
        )));
    }

    let root_norm = fs::canonicalize(root).unwrap_or_else(|_| normalize_lexical(root));
    let resolved = if candidate.exists() {
        fs::canonicalize(candidate)?
    } else if candidate.is_absolute() {
        normalize_lexical(candidate)
    } else {
        normalize_lexical(&root_norm.join(candidate))
    };

    let root_cmp = strip_verbatim(&root_norm.to_string_lossy()).to_ascii_lowercase();
    let res_cmp = strip_verbatim(&resolved.to_string_lossy()).to_ascii_lowercase();
    if res_cmp == root_cmp || res_cmp.starts_with(&format!("{}\\", root_cmp.trim_end_matches('\\')))
        || res_cmp.starts_with(&format!("{}/", root_cmp.trim_end_matches('/')))
    {
        Ok(resolved)
    } else {
        Err(TsuError::PathSandboxViolation(format!(
            "'{}' escapes sandbox root '{}'",
            candidate.display(),
            root.display()
        )))
    }
}

fn strip_verbatim(s: &str) -> &str {
    s.strip_prefix(r"\\?\").unwrap_or(s)
}

/// Strips Windows extended-length prefixes (`\\?\` / `\\?\UNC\`) for clean JSON/UI display paths
/// without mutating internal filesystem I/O paths.
pub fn clean_display_path(path: &Path) -> String {
    let raw = path.display().to_string();
    if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        raw
    }
}

pub fn is_protected_backup_path(path: &Path) -> bool {
    let norm = strip_verbatim(&normalize_lexical(path).to_string_lossy()).to_ascii_lowercase();
    if let Some(backup_root) = resolve_backup_root() {
        let backup = strip_verbatim(&normalize_lexical(&backup_root).to_string_lossy())
            .to_ascii_lowercase();
        if norm == backup
            || norm.starts_with(&format!("{backup}\\"))
            || norm.starts_with(&format!("{backup}/"))
        {
            return true;
        }
    }
    norm.contains(r"\stock\")
        || norm.ends_with(r"\stock")
        || norm.contains("/stock/")
        || norm.ends_with("/stock")
}

pub fn sha256_file(path: &Path) -> TsuResult<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

#[derive(Debug, Clone)]
pub struct ProjectManager {
    projects_root: PathBuf,
}

impl ProjectManager {
    pub fn new(projects_root: PathBuf) -> Self {
        Self { projects_root }
    }

    pub fn default_root() -> Self {
        Self {
            projects_root: resolve_projects_root(),
        }
    }

    pub fn projects_root(&self) -> &Path {
        &self.projects_root
    }

    pub fn project_dir(&self, slug: &str) -> TsuResult<PathBuf> {
        validate_slug(slug)?;
        let dir = self.projects_root.join(slug);
        if !dir.is_dir() {
            return Err(TsuError::ProjectNotFound(slug.to_string()));
        }
        Ok(dir)
    }

    pub fn create_project(&self, slug: &str, name: &str) -> TsuResult<ProjectMeta> {
        validate_slug(slug)?;
        fs::create_dir_all(&self.projects_root)?;
        let dir = self.projects_root.join(slug);
        if dir.exists() {
            return Err(TsuError::ProjectAlreadyExists(slug.to_string()));
        }

        let subdirs = [
            "stock",
            "work/images",
            "work/partitions",
            "work/config",
            "work/boot",
            "work/rollback",
            "out",
            "logs",
        ];
        for s in subdirs {
            fs::create_dir_all(dir.join(s))?;
        }

        let meta = ProjectMeta {
            slug: slug.to_string(),
            name: if name.trim().is_empty() {
                slug.to_string()
            } else {
                name.trim().to_string()
            },
            created_at: Utc::now().to_rfc3339(),
            stock_files: Vec::new(),
        };
        self.save_meta(&meta)?;
        Ok(meta)
    }

    pub fn load_meta(&self, slug: &str) -> TsuResult<ProjectMeta> {
        let dir = self.project_dir(slug)?;
        let raw = fs::read_to_string(dir.join("project.json"))?;
        Ok(serde_json::from_str(&raw)?)
    }

    pub fn save_meta(&self, meta: &ProjectMeta) -> TsuResult<()> {
        validate_slug(&meta.slug)?;
        let dir = self.projects_root.join(&meta.slug);
        let json = serde_json::to_string_pretty(meta)?;
        fs::write(dir.join("project.json"), json)?;
        Ok(())
    }

    pub fn import_stock_file(&self, slug: &str, source_path: &Path) -> TsuResult<StockFileRecord> {
        if !source_path.is_file() {
            return Err(TsuError::InvalidArgument(format!(
                "Source file does not exist: {}",
                source_path.display()
            )));
        }
        let dir = self.project_dir(slug)?;
        let filename = source_path
            .file_name()
            .ok_or_else(|| TsuError::InvalidArgument("Missing source filename".to_string()))?
            .to_string_lossy()
            .to_string();
        validate_filename(&filename)?;

        let dest = dir.join("stock").join(&filename);
        if dest.exists() {
            return Err(TsuError::InvalidArgument(format!(
                "stock/{filename} already exists and is immutable"
            )));
        }

        fs::copy(source_path, &dest)?;
        let size_bytes = fs::metadata(&dest)?.len();
        let sha256 = sha256_file(&dest)?;

        let mut perms = fs::metadata(&dest)?.permissions();
        perms.set_readonly(true);
        let _ = fs::set_permissions(&dest, perms);

        let record = StockFileRecord {
            filename,
            sha256,
            size_bytes,
            imported_at: Utc::now().to_rfc3339(),
        };

        let mut meta = self.load_meta(slug)?;
        meta.stock_files.retain(|r| r.filename != record.filename);
        meta.stock_files.push(record.clone());
        self.save_meta(&meta)?;
        Ok(record)
    }

    pub fn verify_stock(&self, slug: &str) -> TsuResult<StockVerificationReport> {
        let dir = self.project_dir(slug)?;
        let meta = self.load_meta(slug)?;
        let mut files = Vec::new();
        let mut all_ok = true;

        for rec in &meta.stock_files {
            let p = dir.join("stock").join(&rec.filename);
            if !p.is_file() {
                all_ok = false;
                files.push(StockFileStatus {
                    filename: rec.filename.clone(),
                    expected_sha256: rec.sha256.clone(),
                    actual_sha256: None,
                    size_bytes: rec.size_bytes,
                    ok: false,
                    reason: Some("Missing file in stock/".to_string()),
                });
                continue;
            }
            let actual = sha256_file(&p)?;
            let ok = actual.eq_ignore_ascii_case(&rec.sha256);
            if !ok {
                all_ok = false;
            }
            files.push(StockFileStatus {
                filename: rec.filename.clone(),
                expected_sha256: rec.sha256.clone(),
                actual_sha256: Some(actual),
                size_bytes: rec.size_bytes,
                ok,
                reason: if ok {
                    None
                } else {
                    Some("SHA-256 mismatch".to_string())
                },
            });
        }

        Ok(StockVerificationReport {
            slug: slug.to_string(),
            verified: all_ok,
            files,
        })
    }

    pub fn restore_partition(&self, slug: &str, filename: &str) -> TsuResult<PathBuf> {
        validate_filename(filename)?;
        let dir = self.project_dir(slug)?;
        let meta = self.load_meta(slug)?;
        let rec = meta
            .stock_files
            .iter()
            .find(|r| r.filename == filename)
            .ok_or_else(|| {
                TsuError::InvalidArgument(format!(
                    "'{filename}' is not recorded in project.json stock_files"
                ))
            })?;

        let stock_path = dir.join("stock").join(filename);
        if !stock_path.is_file() {
            return Err(TsuError::InvalidArgument(format!(
                "stock/{filename} is missing"
            )));
        }

        let actual = sha256_file(&stock_path)?;
        if !actual.eq_ignore_ascii_case(&rec.sha256) {
            return Err(TsuError::IntegrityMismatch {
                file: format!("stock/{filename}"),
                expected: rec.sha256.clone(),
                actual,
            });
        }

        let work_dest = dir.join("work/images").join(filename);
        if work_dest.exists() {
            let mut perms = fs::metadata(&work_dest)?.permissions();
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            let _ = fs::set_permissions(&work_dest, perms);
        }
        fs::copy(&stock_path, &work_dest)?;
        let mut dest_perms = fs::metadata(&work_dest)?.permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        dest_perms.set_readonly(false);
        let _ = fs::set_permissions(&work_dest, dest_perms);

        Ok(work_dest)
    }

    pub fn list_projects(&self) -> TsuResult<Vec<ProjectSummary>> {
        if !self.projects_root.is_dir() {
            return Ok(Vec::new());
        }
        let mut summaries = Vec::new();
        for entry in fs::read_dir(&self.projects_root)? {
            let entry = entry?;
            let path = entry.path();
            if !path.is_dir() || !path.join("project.json").is_file() {
                continue;
            }
            let slug = entry.file_name().to_string_lossy().to_string();
            if let Ok(meta) = self.load_meta(&slug) {
                let verify = self.verify_stock(&slug).ok();
                let work_image_count = count_entries(&path.join("work/images"), false);
                let unpacked_partition_count = count_entries(&path.join("work/partitions"), true);
                summaries.push(ProjectSummary {
                    slug: meta.slug,
                    name: meta.name,
                    path,
                    created_at: meta.created_at,
                    stock_file_count: meta.stock_files.len(),
                    work_image_count,
                    unpacked_partition_count,
                    stock_verified: verify.map(|v| v.verified).unwrap_or(false),
                });
            }
        }
        summaries.sort_by(|a, b| a.slug.cmp(&b.slug));
        Ok(summaries)
    }

    pub fn append_log(&self, slug: &str, operation: &str, body: &str) -> TsuResult<PathBuf> {
        let dir = self.project_dir(slug)?;
        let logs_dir = dir.join("logs");
        fs::create_dir_all(&logs_dir)?;
        let ts = Utc::now().format("%Y%m%d_%H%M%S");
        let safe_op: String = operation
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '_' })
            .collect();
        let path = logs_dir.join(format!("{ts}_{safe_op}.log"));
        let mut file = File::create(&path)?;
        file.write_all(body.as_bytes())?;
        Ok(path)
    }
}

fn count_entries(dir: &Path, dirs_only: bool) -> usize {
    let Ok(rd) = fs::read_dir(dir) else {
        return 0;
    };
    rd.filter_map(|e| e.ok())
        .filter(|e| {
            if dirs_only {
                e.path().is_dir()
            } else {
                e.path().is_file()
            }
        })
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn stock_integrity_and_restore() {
        let tmp = tempdir().unwrap();
        let projects_root = tmp.path().join("projects");
        let src_dir = tmp.path().join("src");
        fs::create_dir_all(&src_dir).unwrap();
        let src_img = src_dir.join("vendor.img");
        fs::write(&src_img, b"ORIGINAL_VENDOR_BYTES").unwrap();

        let pm = ProjectManager::new(projects_root);
        pm.create_project("demo_rom", "Demo ROM").unwrap();
        let rec = pm.import_stock_file("demo_rom", &src_img).unwrap();
        assert_eq!(rec.size_bytes, 21);

        let report = pm.verify_stock("demo_rom").unwrap();
        assert!(report.verified);

        let restored = pm.restore_partition("demo_rom", "vendor.img").unwrap();
        assert_eq!(fs::read(&restored).unwrap(), b"ORIGINAL_VENDOR_BYTES");

        // Mutate work copy; stock stays verified and restores byte-for-byte
        fs::write(&restored, b"MODIFIED").unwrap();
        let restored2 = pm.restore_partition("demo_rom", "vendor.img").unwrap();
        assert_eq!(fs::read(&restored2).unwrap(), b"ORIGINAL_VENDOR_BYTES");
    }

    #[test]
    fn sandbox_rejects_traversal() {
        let tmp = tempdir().unwrap();
        let root = tmp.path().join("projects");
        fs::create_dir_all(&root).unwrap();
        assert!(ensure_inside_root(&root, Path::new("../escape")).is_err());
        assert!(validate_slug("../bad").is_err());
        assert!(validate_filename("a/b").is_err());
    }

    #[test]
    fn portable_roots_resolve_exe_relative_and_handle_missing_backup_drive_gracefully() {
        let tmp = tempdir().unwrap();
        let portable_dir = tmp.path().join("TSU-Kitchen");
        fs::create_dir_all(portable_dir.join("bin")).unwrap();

        // Exe-relative projects dir without creating it on disk
        let proj_root = resolve_projects_root_from(Some(&portable_dir), None);
        assert_eq!(proj_root, portable_dir.join("projects"));
        assert!(!proj_root.exists());

        // TSU_PROJECTS_DIR env override wins
        let custom_proj = tmp.path().join("my_projects");
        assert_eq!(
            resolve_projects_root_from(Some(&portable_dir), custom_proj.to_str()),
            custom_proj
        );

        // Missing legacy backup root returns None cleanly (no panic/crash on PCs without E:\)
        let missing = tmp.path().join("does_not_exist_drive");
        assert_eq!(resolve_backup_root_from(None, Some(&missing)), None);

        // Explicit TSU_BACKUP_ROOT env var returns Some(...)
        let custom_bk = tmp.path().join("my_backups");
        assert_eq!(
            resolve_backup_root_from(custom_bk.to_str(), Some(&missing)),
            Some(custom_bk)
        );
    }

    #[test]
    fn clean_display_path_strips_windows_extended_prefix() {
        assert_eq!(
            clean_display_path(Path::new(r"\\?\E:\ROM-Backups\boot.img")),
            r"E:\ROM-Backups\boot.img"
        );
        assert_eq!(
            clean_display_path(Path::new(r"\\?\UNC\server\share\boot.img")),
            r"\\server\share\boot.img"
        );
        assert_eq!(
            clean_display_path(Path::new(r"D:\my-own-android_kitchen\out\boot.img")),
            r"D:\my-own-android_kitchen\out\boot.img"
        );
    }
}

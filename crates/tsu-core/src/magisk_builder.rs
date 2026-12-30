use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use crate::error::{TsuError, TsuResult};
use crate::project_manager::{validate_filename, ProjectManager};
use crate::zip_builder::MAX_ZIP32_BYTES;

const STREAM_BUF_SIZE: usize = 256 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MagiskOverlayFile {
    /// Archive path under `system/` (e.g. `system/etc/foo.conf` or `etc/foo.conf`).
    pub archive_path: String,
    /// Inline UTF-8 text content (normalized to LF). Mutually optional with `source_path`.
    #[serde(default)]
    pub content: Option<String>,
    /// Optional host file path to copy into the overlay.
    #[serde(default)]
    pub source_path: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MagiskModuleConfig {
    pub id: String,
    pub name: String,
    pub version: String,
    pub version_code: u32,
    pub author: String,
    pub description: String,
    #[serde(default)]
    pub customize_sh: Option<String>,
    #[serde(default)]
    pub service_sh: Option<String>,
    #[serde(default)]
    pub post_fs_data_sh: Option<String>,
    #[serde(default)]
    pub system_prop: Option<String>,
    /// Directories to systemlessly replace/debloat via empty `.replace` marker files.
    #[serde(default)]
    pub replace_dirs: Vec<String>,
    #[serde(default)]
    pub overlay_files: Vec<MagiskOverlayFile>,
    #[serde(default)]
    pub output_zip_name: Option<String>,
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MagiskBundledFile {
    pub archive_path: String,
    pub size_bytes: u64,
    pub permissions: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MagiskBuildResult {
    pub project: String,
    pub module_id: String,
    pub zip_name: String,
    pub dry_run: bool,
    pub output_zip: Option<PathBuf>,
    pub sha256_path: Option<PathBuf>,
    pub sha256: Option<String>,
    pub size_bytes: u64,
    pub files: Vec<MagiskBundledFile>,
    pub module_prop: String,
}

/// Strict Magisk module ID validation: lowercase ASCII alphanumeric + underscores only (`^[a-z0-9_]+$`).
pub fn validate_module_id(raw: &str) -> TsuResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(TsuError::InvalidArgument(
            "Magisk module id cannot be empty".to_string(),
        ));
    }
    if trimmed.len() > 64 {
        return Err(TsuError::InvalidArgument(
            "Magisk module id must be 64 characters or fewer".to_string(),
        ));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
    {
        return Err(TsuError::InvalidArgument(format!(
            "Invalid Magisk module id '{trimmed}': use lowercase alphanumeric characters and underscores only ([a-z0-9_])"
        )));
    }
    Ok(trimmed.to_string())
}

/// Converts any CRLF / CR line endings to strict Unix LF (`\n`).
pub fn normalize_lf(input: &str) -> String {
    input.replace("\r\n", "\n").replace('\r', "\n")
}

fn ensure_trailing_lf(input: &str) -> String {
    let lf = normalize_lf(input);
    if lf.is_empty() || lf.ends_with('\n') {
        lf
    } else {
        format!("{lf}\n")
    }
}

/// Normalizes a Magisk overlay path to forward slashes under `system/` and blocks traversal.
pub fn normalize_overlay_path(raw: &str) -> TsuResult<String> {
    let unified = raw.trim().replace('\\', "/");
    let trimmed = unified.trim_start_matches('/').trim_end_matches('/');
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(TsuError::PathSandboxViolation(format!(
            "Invalid Magisk overlay path: '{raw}'"
        )));
    }
    let p = Path::new(trimmed);
    if p.is_absolute()
        || p.components()
            .any(|c| matches!(c, Component::ParentDir | Component::Prefix(_) | Component::RootDir))
    {
        return Err(TsuError::PathSandboxViolation(format!(
            "Traversal or absolute overlay path forbidden: '{raw}'"
        )));
    }
    if trimmed.len() >= 2 && trimmed.as_bytes()[1] == b':' {
        return Err(TsuError::PathSandboxViolation(format!(
            "Drive prefix forbidden in overlay path: '{raw}'"
        )));
    }
    let normalized = if trimmed == "system" || trimmed.starts_with("system/") {
        trimmed.to_string()
    } else {
        format!("system/{trimmed}")
    };
    if normalized == "system" {
        return Err(TsuError::InvalidArgument(
            "Overlay path must reference a file or subdirectory inside system/".to_string(),
        ));
    }
    Ok(normalized)
}

pub fn render_module_prop(cfg: &MagiskModuleConfig) -> TsuResult<String> {
    let id = validate_module_id(&cfg.id)?;
    let clean = |s: &str| s.replace(['\r', '\n'], " ").trim().to_string();
    let name = clean(&cfg.name);
    if name.is_empty() {
        return Err(TsuError::InvalidArgument(
            "Magisk module name cannot be empty".to_string(),
        ));
    }
    let version = {
        let v = clean(&cfg.version);
        if v.is_empty() { "1.0".to_string() } else { v }
    };
    let author = clean(&cfg.author);
    let description = clean(&cfg.description);
    Ok(format!(
        "id={id}\nname={name}\nversion={version}\nversionCode={}\nauthor={author}\ndescription={description}\n",
        cfg.version_code.max(1)
    ))
}

fn resolve_zip_name(module_id: &str, version: &str, custom: Option<&str>) -> TsuResult<String> {
    let raw = match custom.map(str::trim).filter(|s| !s.is_empty()) {
        Some(c) => {
            if c.to_ascii_lowercase().ends_with(".zip") {
                c.to_string()
            } else {
                format!("{c}.zip")
            }
        }
        None => {
            let safe_ver: String = version
                .trim()
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-' {
                        c
                    } else {
                        '_'
                    }
                })
                .collect();
            let ver = if safe_ver.is_empty() { "1.0" } else { &safe_ver };
            format!("{module_id}_v{ver}.zip")
        }
    };
    validate_filename(&raw)?;
    Ok(raw)
}

fn write_zip_entry(
    writer: &mut ZipWriter<File>,
    archive_path: &str,
    data: &[u8],
    unix_mode: u32,
) -> TsuResult<()> {
    let opts = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Deflated)
        .unix_permissions(unix_mode)
        .large_file(false);
    writer
        .start_file(archive_path, opts)
        .map_err(|e| TsuError::InvalidImage(format!("magisk zip write error: {e}")))?;
    writer.write_all(data)?;
    Ok(())
}

/// Scaffolds and packages a pure-ZIP32 systemless Magisk module into `projects/<slug>/out/`
/// with forward-slash archive paths, strict Unix LF line endings, and a `.sha256` sidecar.
pub fn build_magisk_module(
    pm: &ProjectManager,
    slug: &str,
    config: &MagiskModuleConfig,
) -> TsuResult<MagiskBuildResult> {
    let project_dir = pm.project_dir(slug)?;
    let module_id = validate_module_id(&config.id)?;
    let module_prop = render_module_prop(config)?;
    let zip_name = resolve_zip_name(&module_id, &config.version, config.output_zip_name.as_deref())?;

    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut mem_entries: Vec<(String, Vec<u8>, u32)> = Vec::new();
    let mut file_entries: Vec<(String, PathBuf, u64, u32)> = Vec::new();
    let mut files: Vec<MagiskBundledFile> = Vec::new();
    let mut estimated_bytes: u64 = 0;

    fn push_mem(
        seen: &mut BTreeSet<String>,
        mem_entries: &mut Vec<(String, Vec<u8>, u32)>,
        files: &mut Vec<MagiskBundledFile>,
        estimated_bytes: &mut u64,
        path: String,
        bytes: Vec<u8>,
        mode: u32,
    ) -> TsuResult<()> {
        if !seen.insert(path.clone()) {
            return Err(TsuError::InvalidArgument(format!(
                "Duplicate archive path in Magisk module: '{path}'"
            )));
        }
        let len = bytes.len() as u64;
        *estimated_bytes += len;
        files.push(MagiskBundledFile {
            archive_path: path.clone(),
            size_bytes: len,
            permissions: format!("{mode:04o}"),
        });
        mem_entries.push((path, bytes, mode));
        Ok(())
    }

    push_mem(
        &mut seen,
        &mut mem_entries,
        &mut files,
        &mut estimated_bytes,
        "module.prop".to_string(),
        module_prop.as_bytes().to_vec(),
        0o644,
    )?;

    for (fname, opt, mode) in [
        ("customize.sh", &config.customize_sh, 0o755u32),
        ("service.sh", &config.service_sh, 0o755u32),
        ("post-fs-data.sh", &config.post_fs_data_sh, 0o755u32),
        ("system.prop", &config.system_prop, 0o644u32),
    ] {
        if let Some(body) = opt {
            let trimmed = body.trim();
            if !trimmed.is_empty() {
                let lf = ensure_trailing_lf(body);
                push_mem(
                    &mut seen,
                    &mut mem_entries,
                    &mut files,
                    &mut estimated_bytes,
                    fname.to_string(),
                    lf.into_bytes(),
                    mode,
                )?;
            }
        }
    }

    for dir in &config.replace_dirs {
        let t = dir.trim();
        if t.is_empty() {
            continue;
        }
        let norm = normalize_overlay_path(t)?;
        let marker = if norm.ends_with("/.replace") {
            norm
        } else {
            format!("{norm}/.replace")
        };
        if !seen.contains(&marker) {
            push_mem(
                &mut seen,
                &mut mem_entries,
                &mut files,
                &mut estimated_bytes,
                marker,
                Vec::new(),
                0o644,
            )?;
        }
    }

    for ov in &config.overlay_files {
        let norm = normalize_overlay_path(&ov.archive_path)?;
        if let Some(src) = &ov.source_path {
            if !src.is_file() {
                return Err(TsuError::InvalidImage(format!(
                    "Overlay source file not found: {}",
                    src.display()
                )));
            }
            if !seen.insert(norm.clone()) {
                return Err(TsuError::InvalidArgument(format!(
                    "Duplicate archive path in Magisk module: '{norm}'"
                )));
            }
            let sz = fs::metadata(src)?.len();
            estimated_bytes += sz;
            files.push(MagiskBundledFile {
                archive_path: norm.clone(),
                size_bytes: sz,
                permissions: "0644".to_string(),
            });
            file_entries.push((norm, src.clone(), sz, 0o644));
        } else {
            let text = ov.content.as_deref().unwrap_or("");
            let bytes = normalize_lf(text).into_bytes();
            push_mem(
                &mut seen,
                &mut mem_entries,
                &mut files,
                &mut estimated_bytes,
                norm,
                bytes,
                0o644,
            )?;
        }
    }

    if estimated_bytes > MAX_ZIP32_BYTES {
        return Err(TsuError::InvalidImage(format!(
            "Magisk module size ({estimated_bytes} B) exceeds pure ZIP32 cap ({MAX_ZIP32_BYTES} B)"
        )));
    }

    if config.dry_run {
        return Ok(MagiskBuildResult {
            project: slug.to_string(),
            module_id,
            zip_name,
            dry_run: true,
            output_zip: None,
            sha256_path: None,
            sha256: None,
            size_bytes: estimated_bytes,
            files,
            module_prop,
        });
    }

    let out_dir = project_dir.join("out");
    fs::create_dir_all(&out_dir)?;
    let out_zip = out_dir.join(&zip_name);
    let sha_sidecar = out_dir.join(format!("{zip_name}.sha256"));

    let zip_file = File::create(&out_zip)?;
    let mut writer = ZipWriter::new(zip_file);

    for (path, bytes, mode) in mem_entries {
        write_zip_entry(&mut writer, &path, &bytes, mode)?;
    }
    let mut buf = vec![0u8; STREAM_BUF_SIZE];
    for (path, src, _sz, mode) in file_entries {
        let opts = SimpleFileOptions::default()
            .compression_method(CompressionMethod::Deflated)
            .unix_permissions(mode)
            .large_file(false);
        writer
            .start_file(&path, opts)
            .map_err(|e| TsuError::InvalidImage(format!("magisk zip write error: {e}")))?;
        let mut f = File::open(&src)?;
        loop {
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            writer.write_all(&buf[..n])?;
        }
    }

    let finished = writer
        .finish()
        .map_err(|e| TsuError::InvalidImage(format!("magisk zip finish error: {e}")))?;
    drop(finished);

    let mut hasher = Sha256::new();
    let mut zf = File::open(&out_zip)?;
    loop {
        let n = zf.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let sha256_hex = hex::encode(hasher.finalize());
    let final_size = fs::metadata(&out_zip)?.len();
    fs::write(&sha_sidecar, format!("{sha256_hex}  {zip_name}\n"))?;

    Ok(MagiskBuildResult {
        project: slug.to_string(),
        module_id,
        zip_name,
        dry_run: false,
        output_zip: Some(out_zip),
        sha256_path: Some(sha_sidecar),
        sha256: Some(sha256_hex),
        size_bytes: final_size,
        files,
        module_prop,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::project_manager::sha256_file;
    use tempfile::tempdir;
    use zip::ZipArchive;

    #[test]
    fn validates_module_id_strictly() {
        assert_eq!(validate_module_id("tsu_debloat_v1").unwrap(), "tsu_debloat_v1");
        assert_eq!(validate_module_id("  beryl_tweaks_01 ").unwrap(), "beryl_tweaks_01");
        for bad in ["", "Upper_Case", "has-dash", "has space", "../evil", "a/b", "a.b"] {
            assert!(validate_module_id(bad).is_err(), "Expected error for '{bad}'");
        }
    }

    #[test]
    fn normalizes_lf_and_renders_module_prop() {
        let cfg = MagiskModuleConfig {
            id: "tsu_tweaks".to_string(),
            name: "TSU Tweaks\r\nPack".to_string(),
            version: "0.7.0".to_string(),
            version_code: 7,
            author: "Labib".to_string(),
            description: "Line1\r\nLine2".to_string(),
            customize_sh: None,
            service_sh: None,
            post_fs_data_sh: None,
            system_prop: None,
            replace_dirs: vec![],
            overlay_files: vec![],
            output_zip_name: None,
            dry_run: true,
        };
        let prop = render_module_prop(&cfg).unwrap();
        assert!(!prop.contains('\r'));
        assert!(prop.contains("id=tsu_tweaks\n"));
        assert!(prop.contains("versionCode=7\n"));
        assert!(prop.ends_with('\n'));
        assert!(normalize_lf("a\r\nb\rc\n") == "a\nb\nc\n");
    }

    #[test]
    fn builds_pure_zip32_magisk_module_with_replace_and_sidecar() {
        let tmp = tempdir().unwrap();
        let pm = ProjectManager::new(tmp.path().join("projects"));
        pm.create_project("mtest", "Magisk Test").unwrap();

        let cfg = MagiskModuleConfig {
            id: "tsu_beryl_minimal".to_string(),
            name: "TSU Beryl Minimal".to_string(),
            version: "1.0.0".to_string(),
            version_code: 100,
            author: "TSU".to_string(),
            description: "Systemless debloat & tweaks".to_string(),
            customize_sh: Some("#!/system/bin/sh\r\nui_print \"Installing...\"\r\n".to_string()),
            service_sh: Some("#!/system/bin/sh\r\nsleep 20\r\necho 100 > /proc/sys/vm/swappiness".to_string()),
            post_fs_data_sh: None,
            system_prop: Some("ro.config.media_vol_steps=30\r\n".to_string()),
            replace_dirs: vec![
                "system/app/BloatApp".to_string(),
                "priv-app\\BloatPriv".to_string(),
            ],
            overlay_files: vec![MagiskOverlayFile {
                archive_path: "etc\\tsu_note.conf".to_string(),
                content: Some("enabled=1\r\n".to_string()),
                source_path: None,
            }],
            output_zip_name: None,
            dry_run: false,
        };

        let res = build_magisk_module(&pm, "mtest", &cfg).unwrap();
        let out_zip = res.output_zip.unwrap();
        let sidecar = res.sha256_path.unwrap();
        assert!(out_zip.is_file());
        assert!(sidecar.is_file());
        assert_eq!(res.sha256.as_deref(), Some(sha256_file(&out_zip).unwrap().as_str()));

        // Verify pure ZIP32: no ZIP64 EOCD/locator signatures or 0x0001 extra fields
        let raw_bytes = fs::read(&out_zip).unwrap();
        assert!(!raw_bytes.windows(4).any(|w| w == b"PK\x06\x06" || w == b"PK\x06\x07"));

        let mut archive = ZipArchive::new(File::open(&out_zip).unwrap()).unwrap();
        let mut names = Vec::new();
        for i in 0..archive.len() {
            let entry = archive.by_index(i).unwrap();
            assert!(!entry.name().contains('\\'), "Backslash found in {}", entry.name());
            let extra = entry.extra_data().unwrap_or(&[]);
            let mut pos = 0usize;
            while pos + 4 <= extra.len() {
                let tag = u16::from_le_bytes([extra[pos], extra[pos + 1]]);
                let sz = u16::from_le_bytes([extra[pos + 2], extra[pos + 3]]) as usize;
                assert_ne!(tag, 0x0001, "ZIP64 extra header in {}", entry.name());
                pos += 4 + sz;
            }
            names.push(entry.name().to_string());
        }

        for expected in [
            "module.prop",
            "customize.sh",
            "service.sh",
            "system.prop",
            "system/app/BloatApp/.replace",
            "system/priv-app/BloatPriv/.replace",
            "system/etc/tsu_note.conf",
        ] {
            assert!(names.contains(&expected.to_string()), "Missing {expected}");
        }

        let mut svc = String::new();
        archive.by_name("service.sh").unwrap().read_to_string(&mut svc).unwrap();
        assert!(!svc.contains('\r'));
        assert!(svc.ends_with('\n'));
        assert_eq!(archive.by_name("service.sh").unwrap().unix_mode().unwrap() & 0o777, 0o755);
        assert_eq!(archive.by_name("module.prop").unwrap().unix_mode().unwrap() & 0o777, 0o644);
    }
}

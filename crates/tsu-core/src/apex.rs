use std::fs::{self, File};
use std::io::{self, Cursor, Read, Write};
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use walkdir::WalkDir;
use zip::ZipArchive;

use crate::error::{TsuError, TsuResult};
use crate::f2fs::F2FS_SUPER_MAGIC;
use crate::project_manager::{clean_display_path, ensure_inside_root, validate_slug, ProjectManager};
use crate::unpack_repack::SPARSE_HEADER_MAGIC;

pub const MAX_APEX_ENTRY_BYTES: u64 = 512 * 1024 * 1024;
pub const MAX_APEX_TOTAL_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_MANIFEST_BYTES: u64 = 2 * 1024 * 1024;
const MAX_CAPEX_INNER_INSPECT_BYTES: u64 = 256 * 1024 * 1024;
const MAX_APEX_SCAN_COUNT: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApexFormat {
    Apex,
    Capex,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApexManifestMeta {
    pub name: String,
    pub version: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApexModuleInfo {
    pub path: String,
    pub partition: Option<String>,
    pub filename: String,
    pub name: String,
    pub version: u64,
    pub format: ApexFormat,
    pub compressed: bool,
    pub payload_fs: String,
    pub has_manifest_pb: bool,
    pub has_manifest_json: bool,
    pub has_pubkey: bool,
    pub has_android_manifest: bool,
    pub container_size_bytes: u64,
    pub payload_size_bytes: u64,
    pub entries_count: usize,
    pub parse_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApexScanReport {
    pub target_path: String,
    pub total_modules: usize,
    pub apex_count: usize,
    pub capex_count: usize,
    pub error_count: usize,
    pub modules: Vec<ApexModuleInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApexExtractResult {
    pub source_path: String,
    pub module_name: String,
    pub version: u64,
    pub format: ApexFormat,
    pub output_dir: String,
    pub index_json_path: String,
    pub payload_img_path: Option<String>,
    pub payload_fs: String,
    pub extracted_files: Vec<String>,
    pub total_extracted_bytes: u64,
    pub payload_unpack_note: String,
}

fn read_varint(data: &[u8], pos: &mut usize) -> Option<u64> {
    let mut val: u64 = 0;
    let mut shift = 0u32;
    while *pos < data.len() && shift < 64 {
        let b = data[*pos];
        *pos += 1;
        val |= ((b & 0x7F) as u64) << shift;
        if (b & 0x80) == 0 {
            return Some(val);
        }
        shift += 7;
    }
    None
}

/// Minimal pure-Rust protobuf wire-format decoder for Android `ApexManifest` (`apex_manifest.pb`):
/// - Field 1 (wire type 2): `string name`
/// - Field 2 (wire type 0): `int64 version`
pub fn decode_apex_manifest_pb(data: &[u8]) -> Option<ApexManifestMeta> {
    let mut pos = 0usize;
    let mut name: Option<String> = None;
    let mut version: u64 = 0;

    while pos < data.len() {
        let tag = read_varint(data, &mut pos)?;
        let field_num = tag >> 3;
        let wire_type = tag & 0x07;
        match wire_type {
            0 => {
                let v = read_varint(data, &mut pos)?;
                if field_num == 2 {
                    version = v;
                }
            }
            1 => {
                if pos + 8 > data.len() {
                    return None;
                }
                pos += 8;
            }
            2 => {
                let len = read_varint(data, &mut pos)? as usize;
                if pos.checked_add(len)? > data.len() {
                    return None;
                }
                let slice = &data[pos..pos + len];
                pos += len;
                if field_num == 1 {
                    if let Ok(s) = std::str::from_utf8(slice) {
                        if !s.trim().is_empty() {
                            name = Some(s.trim().to_string());
                        }
                    }
                }
            }
            5 => {
                if pos + 4 > data.len() {
                    return None;
                }
                pos += 4;
            }
            _ => return None,
        }
    }

    name.map(|n| ApexManifestMeta { name: n, version })
}

fn decode_apex_manifest_json(data: &[u8]) -> Option<ApexManifestMeta> {
    let v: serde_json::Value = serde_json::from_slice(data).ok()?;
    let name = v.get("name")?.as_str()?.trim().to_string();
    if name.is_empty() {
        return None;
    }
    let version = v
        .get("version")
        .and_then(|x| x.as_u64().or_else(|| x.as_str().and_then(|s| s.parse::<u64>().ok())))
        .unwrap_or(0);
    Some(ApexManifestMeta { name, version })
}

/// Pure-Rust filesystem magic detector matching TSU's EXT4 / EROFS / F2FS / Android Sparse rules.
pub fn detect_payload_fs(head: &[u8]) -> String {
    if head.len() >= 4 {
        let m0 = u32::from_le_bytes([head[0], head[1], head[2], head[3]]);
        if m0 == SPARSE_HEADER_MAGIC {
            return "sparse".to_string();
        }
    }
    if head.len() >= 1028 {
        let m1024 = u32::from_le_bytes([head[1024], head[1025], head[1026], head[1027]]);
        if m1024 == 0xE0F5_E1E2 {
            return "erofs".to_string();
        }
        if m1024 == F2FS_SUPER_MAGIC {
            return "f2fs".to_string();
        }
    }
    if head.len() >= 1024 + 0x3A {
        let ext_magic = u16::from_le_bytes([head[1024 + 0x38], head[1024 + 0x39]]);
        if ext_magic == 0xEF53 {
            return "ext4".to_string();
        }
    }
    if head.is_empty() {
        "none".to_string()
    } else {
        "raw".to_string()
    }
}

fn read_bounded<R: Read>(reader: R, max_bytes: u64, label: &str) -> TsuResult<Vec<u8>> {
    let mut out = Vec::new();
    let mut limited = reader.take(max_bytes.saturating_add(1));
    limited.read_to_end(&mut out)?;
    if (out.len() as u64) > max_bytes {
        return Err(TsuError::InvalidImage(format!(
            "APEX entry '{label}' exceeds bounded safety limit ({max_bytes} bytes)"
        )));
    }
    Ok(out)
}

fn read_head_bytes<R: Read>(mut reader: R, max_bytes: usize) -> Vec<u8> {
    let mut buf = vec![0u8; max_bytes];
    let mut total = 0usize;
    while total < max_bytes {
        match reader.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(_) => break,
        }
    }
    buf.truncate(total);
    buf
}

fn sanitize_module_dirname(name: &str) -> String {
    let clean: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = clean.trim_matches('.');
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        "apex_module".to_string()
    } else {
        trimmed.chars().take(120).collect()
    }
}

fn validate_zip_entry_rel_path(raw_name: &str, unix_mode: Option<u32>) -> TsuResult<PathBuf> {
    if let Some(mode) = unix_mode {
        if (mode & 0o170000) == 0o120000 {
            return Err(TsuError::PathSandboxViolation(format!(
                "Symlink entry '{raw_name}' is forbidden during APEX extraction"
            )));
        }
    }
    if raw_name.is_empty()
        || raw_name.contains('\0')
        || raw_name.starts_with('/')
        || raw_name.starts_with('\\')
        || raw_name.contains(':')
    {
        return Err(TsuError::PathSandboxViolation(format!(
            "Unsafe ZIP entry path '{raw_name}'"
        )));
    }
    let norm = raw_name.replace('\\', "/");
    let rel = Path::new(&norm);
    for comp in rel.components() {
        match comp {
            Component::Normal(_) | Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(TsuError::PathSandboxViolation(format!(
                    "Path traversal forbidden in APEX ZIP entry '{raw_name}'"
                )));
            }
        }
    }
    Ok(rel.to_path_buf())
}

fn infer_partition_from_path(path: &Path) -> Option<String> {
    let s = clean_display_path(path).replace('\\', "/").to_ascii_lowercase();
    for part in ["system_ext", "system", "product", "vendor", "odm"] {
        if s.contains(&format!("/{part}/apex/")) || s.contains(&format!("/{part}/{part}/apex/")) {
            return Some(part.to_string());
        }
    }
    None
}

fn inspect_archive_reader<R: Read + io::Seek>(
    archive: &mut ZipArchive<R>,
    path: &Path,
    container_size_bytes: u64,
) -> TsuResult<ApexModuleInfo> {
    let filename = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("unknown.apex")
        .to_string();
    let lower_name = filename.to_ascii_lowercase();

    let mut has_original_apex = false;
    let mut has_manifest_pb = false;
    let mut has_manifest_json = false;
    let mut has_pubkey = false;
    let mut has_android_manifest = false;
    let mut payload_size_bytes = 0u64;
    let mut payload_fs = "none".to_string();
    let mut manifest_meta: Option<ApexManifestMeta> = None;

    let entries_count = archive.len();
    for i in 0..entries_count {
        let entry = archive
            .by_index(i)
            .map_err(|e| TsuError::InvalidImage(format!("ZIP entry error: {e}")))?;
        let name = entry.name().to_string();
        match name.as_str() {
            "original_apex" => {
                has_original_apex = true;
            }
            "apex_manifest.pb" => {
                has_manifest_pb = true;
                if let Ok(bytes) = read_bounded(entry, MAX_MANIFEST_BYTES, "apex_manifest.pb") {
                    if let Some(m) = decode_apex_manifest_pb(&bytes) {
                        manifest_meta = Some(m);
                    }
                }
            }
            "apex_manifest.json" => {
                has_manifest_json = true;
                if manifest_meta.is_none() {
                    if let Ok(bytes) = read_bounded(entry, MAX_MANIFEST_BYTES, "apex_manifest.json") {
                        if let Some(m) = decode_apex_manifest_json(&bytes) {
                            manifest_meta = Some(m);
                        }
                    }
                }
            }
            "apex_pubkey" => has_pubkey = true,
            "AndroidManifest.xml" => has_android_manifest = true,
            "apex_payload.img" => {
                payload_size_bytes = entry.size();
                let head = read_head_bytes(entry, 4096);
                payload_fs = detect_payload_fs(&head);
            }
            _ => {}
        }
    }

    let is_capex = has_original_apex || lower_name.ends_with(".capex");
    let format = if is_capex {
        ApexFormat::Capex
    } else {
        ApexFormat::Apex
    };

    // For .capex, peek inside original_apex to inspect payload_fs & fallback manifest metadata
    if has_original_apex {
        if let Ok(orig_entry) = archive.by_name("original_apex") {
            if let Ok(inner_bytes) = read_bounded(
                orig_entry,
                MAX_CAPEX_INNER_INSPECT_BYTES,
                "original_apex",
            ) {
                if let Ok(mut inner_zip) = ZipArchive::new(Cursor::new(inner_bytes)) {
                    for j in 0..inner_zip.len() {
                        let Ok(ie) = inner_zip.by_index(j) else { continue };
                        match ie.name() {
                            "apex_payload.img" => {
                                payload_size_bytes = ie.size();
                                let head = read_head_bytes(ie, 4096);
                                payload_fs = detect_payload_fs(&head);
                            }
                            "apex_manifest.pb" => {
                                has_manifest_pb = true;
                                if manifest_meta.is_none() {
                                    if let Ok(b) = read_bounded(ie, MAX_MANIFEST_BYTES, "inner apex_manifest.pb") {
                                        manifest_meta = decode_apex_manifest_pb(&b);
                                    }
                                }
                            }
                            "apex_manifest.json" => {
                                has_manifest_json = true;
                                if manifest_meta.is_none() {
                                    if let Ok(b) = read_bounded(ie, MAX_MANIFEST_BYTES, "inner apex_manifest.json") {
                                        manifest_meta = decode_apex_manifest_json(&b);
                                    }
                                }
                            }
                            "apex_pubkey" => has_pubkey = true,
                            "AndroidManifest.xml" => has_android_manifest = true,
                            _ => {}
                        }
                    }
                }
            }
        }
    }

    let fallback_name = Path::new(&filename)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(&filename)
        .to_string();
    let (name, version) = match manifest_meta {
        Some(m) => (m.name, m.version),
        None => (fallback_name, 0),
    };

    Ok(ApexModuleInfo {
        path: clean_display_path(path),
        partition: infer_partition_from_path(path),
        filename,
        name,
        version,
        format,
        compressed: is_capex,
        payload_fs,
        has_manifest_pb,
        has_manifest_json,
        has_pubkey,
        has_android_manifest,
        container_size_bytes,
        payload_size_bytes,
        entries_count,
        parse_error: None,
    })
}

/// Inspects a single `.apex` or `.capex` file in pure Rust without mutating source files.
pub fn inspect_apex_file(path: &Path) -> TsuResult<ApexModuleInfo> {
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(TsuError::PathSandboxViolation(format!(
            "Parent traversal '..' forbidden in APEX path '{}'",
            path.display()
        )));
    }
    if !path.is_file() {
        return Err(TsuError::InvalidImage(format!(
            "APEX file not found: {}",
            clean_display_path(path)
        )));
    }
    let meta = fs::metadata(path)?;
    let file = File::open(path)?;
    let mut archive = ZipArchive::new(file)
        .map_err(|e| TsuError::InvalidImage(format!("Invalid APEX/CAPEX ZIP container: {e}")))?;
    inspect_archive_reader(&mut archive, path, meta.len())
}

/// Scans a single `.apex`/`.capex` file, an `apex/` folder, or a project/partition root
/// (`system/apex/`, `system_ext/apex/`, `product/apex/`, `vendor/apex/`, `system/system/apex/`).
pub fn scan_apex_modules(target: &Path) -> TsuResult<ApexScanReport> {
    if target.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(TsuError::PathSandboxViolation(format!(
            "Parent traversal '..' forbidden in APEX scan path '{}'",
            target.display()
        )));
    }
    if !target.exists() {
        return Err(TsuError::InvalidImage(format!(
            "APEX scan target does not exist: {}",
            clean_display_path(target)
        )));
    }

    let mut candidate_files: Vec<PathBuf> = Vec::new();
    if target.is_file() {
        candidate_files.push(target.to_path_buf());
    } else {
        let mut search_dirs: Vec<PathBuf> = Vec::new();
        for rel in [
            "work/partitions/system/apex",
            "work/partitions/system/system/apex",
            "work/partitions/system_ext/apex",
            "work/partitions/product/apex",
            "work/partitions/vendor/apex",
            "system/apex",
            "system/system/apex",
            "system_ext/apex",
            "product/apex",
            "vendor/apex",
        ] {
            let p = target.join(rel);
            if p.is_dir() {
                search_dirs.push(p);
            }
        }
        if search_dirs.is_empty() {
            search_dirs.push(target.to_path_buf());
        }

        for dir in search_dirs {
            for entry in WalkDir::new(&dir)
                .max_depth(3)
                .into_iter()
                .filter_map(|e| e.ok())
            {
                if candidate_files.len() >= MAX_APEX_SCAN_COUNT {
                    break;
                }
                let p = entry.path();
                if !p.is_file() {
                    continue;
                }
                let lower = entry.file_name().to_string_lossy().to_ascii_lowercase();
                if lower.ends_with(".apex") || lower.ends_with(".capex") {
                    candidate_files.push(p.to_path_buf());
                }
            }
        }
    }

    candidate_files.sort();
    candidate_files.dedup();

    let mut modules = Vec::with_capacity(candidate_files.len());
    let mut apex_count = 0usize;
    let mut capex_count = 0usize;
    let mut error_count = 0usize;

    for fp in candidate_files {
        match inspect_apex_file(&fp) {
            Ok(info) => {
                match info.format {
                    ApexFormat::Apex => apex_count += 1,
                    ApexFormat::Capex => capex_count += 1,
                }
                modules.push(info);
            }
            Err(e) => {
                error_count += 1;
                let fname = fp
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("unknown")
                    .to_string();
                let is_capex = fname.to_ascii_lowercase().ends_with(".capex");
                modules.push(ApexModuleInfo {
                    path: clean_display_path(&fp),
                    partition: infer_partition_from_path(&fp),
                    filename: fname.clone(),
                    name: fname,
                    version: 0,
                    format: if is_capex {
                        ApexFormat::Capex
                    } else {
                        ApexFormat::Apex
                    },
                    compressed: is_capex,
                    payload_fs: "error".to_string(),
                    has_manifest_pb: false,
                    has_manifest_json: false,
                    has_pubkey: false,
                    has_android_manifest: false,
                    container_size_bytes: fs::metadata(&fp).map(|m| m.len()).unwrap_or(0),
                    payload_size_bytes: 0,
                    entries_count: 0,
                    parse_error: Some(e.to_string()),
                });
            }
        }
    }

    modules.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.filename.cmp(&b.filename)));

    Ok(ApexScanReport {
        target_path: clean_display_path(target),
        total_modules: modules.len(),
        apex_count,
        capex_count,
        error_count,
        modules,
    })
}

fn stream_zip_to_dir<R: Read + io::Seek>(
    archive: &mut ZipArchive<R>,
    out_dir: &Path,
    total_written: &mut u64,
    extracted_files: &mut Vec<String>,
) -> TsuResult<()> {
    // Pass 1: validate EVERY entry path & symlink bit before writing a single byte
    for i in 0..archive.len() {
        let entry = archive
            .by_index(i)
            .map_err(|e| TsuError::InvalidImage(format!("ZIP read error: {e}")))?;
        let rel = validate_zip_entry_rel_path(entry.name(), entry.unix_mode())?;
        let _ = ensure_inside_root(out_dir, &out_dir.join(&rel))?;
    }

    // Pass 2: bounded streaming extraction with per-entry & total byte caps
    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .map_err(|e| TsuError::InvalidImage(format!("ZIP read error: {e}")))?;
        let rel = validate_zip_entry_rel_path(entry.name(), entry.unix_mode())?;
        let dest = ensure_inside_root(out_dir, &out_dir.join(&rel))?;

        if entry.is_dir() {
            fs::create_dir_all(&dest)?;
            continue;
        }
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }

        let remaining_total = MAX_APEX_TOTAL_BYTES.saturating_sub(*total_written);
        let entry_cap = MAX_APEX_ENTRY_BYTES.min(remaining_total);

        let mut out_file = File::create(&dest)?;
        let mut limited = (&mut entry).take(entry_cap.saturating_add(1));
        let copied = io::copy(&mut limited, &mut out_file)?;
        out_file.flush()?;
        drop(out_file);

        if copied > entry_cap {
            let _ = fs::remove_file(&dest);
            return Err(TsuError::InvalidImage(format!(
                "APEX extraction aborted: entry '{}' exceeded bounded cap ({entry_cap} bytes)",
                rel.display()
            )));
        }
        *total_written = total_written.saturating_add(copied);
        extracted_files.push(rel.to_string_lossy().replace('\\', "/"));
    }
    Ok(())
}

/// Safely extracts and flattens an `.apex` or `.capex` module into
/// `projects/<slug>/work/apex_extracted/<module_name>/`, unwrapping `.capex` `original_apex`
/// and emitting `apex_index.json` with strict Zip-Slip and bounded-size enforcement.
pub fn extract_apex_to_workspace(
    pm: &ProjectManager,
    slug: &str,
    apex_path: &Path,
) -> TsuResult<ApexExtractResult> {
    validate_slug(slug)?;
    let info = inspect_apex_file(apex_path)?;
    let project_dir = pm.project_dir(slug)?;
    if !project_dir.is_dir() {
        return Err(TsuError::ProjectNotFound(slug.to_string()));
    }

    let safe_mod_dir = sanitize_module_dirname(&info.name);
    let apex_root = project_dir.join("work/apex_extracted");
    fs::create_dir_all(&apex_root)?;
    let out_dir = ensure_inside_root(&apex_root, &apex_root.join(&safe_mod_dir))?;
    fs::create_dir_all(&out_dir)?;

    let mut total_written = 0u64;
    let mut extracted_files: Vec<String> = Vec::new();

    let file = File::open(apex_path)?;
    let mut outer_zip = ZipArchive::new(file)
        .map_err(|e| TsuError::InvalidImage(format!("Invalid APEX/CAPEX archive: {e}")))?;

    stream_zip_to_dir(
        &mut outer_zip,
        &out_dir,
        &mut total_written,
        &mut extracted_files,
    )?;

    // If .capex unwrapped `original_apex`, flatten its contents into out_dir as well
    let orig_apex_path = out_dir.join("original_apex");
    if orig_apex_path.is_file() {
        let inner_file = File::open(&orig_apex_path)?;
        let mut inner_zip = ZipArchive::new(inner_file).map_err(|e| {
            TsuError::InvalidImage(format!("Failed to open inner original_apex ZIP: {e}"))
        })?;
        stream_zip_to_dir(
            &mut inner_zip,
            &out_dir,
            &mut total_written,
            &mut extracted_files,
        )?;
    }

    extracted_files.sort();
    extracted_files.dedup();

    let payload_path = out_dir.join("apex_payload.img");
    let (payload_img_path, payload_fs) = if payload_path.is_file() {
        let head = File::open(&payload_path)
            .map(|f| read_head_bytes(f, 4096))
            .unwrap_or_default();
        (Some(clean_display_path(&payload_path)), detect_payload_fs(&head))
    } else {
        (None, info.payload_fs.clone())
    };

    let payload_unpack_note = match payload_fs.as_str() {
        "ext4" | "erofs" | "f2fs" => format!(
            "Inner apex_payload.img ({payload_fs}) extracted. Unpack it using TSU's existing {payload_fs} partition adapter to inspect internal APEX libraries."
        ),
        "none" => "No apex_payload.img found inside container.".to_string(),
        other => format!(
            "Inner apex_payload.img detected as '{other}'. Inspect with TSU partition tools if applicable."
        ),
    };

    let index_path = out_dir.join("apex_index.json");
    let result = ApexExtractResult {
        source_path: clean_display_path(apex_path),
        module_name: info.name,
        version: info.version,
        format: info.format,
        output_dir: clean_display_path(&out_dir),
        index_json_path: clean_display_path(&index_path),
        payload_img_path,
        payload_fs,
        extracted_files,
        total_extracted_bytes: total_written,
        payload_unpack_note,
    };

    fs::write(&index_path, serde_json::to_string_pretty(&result)?)?;
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::TsuError;
    use std::io::Write;
    use tempfile::tempdir;
    use zip::write::SimpleFileOptions;
    use zip::CompressionMethod;

    fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
        loop {
            let mut b = (v & 0x7F) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                break;
            }
        }
    }

    fn build_manifest_pb(name: &str, version: u64) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(0x0A);
        encode_varint(name.len() as u64, &mut out);
        out.extend_from_slice(name.as_bytes());
        out.push(0x10);
        encode_varint(version, &mut out);
        out
    }

    fn make_ext4_stub() -> Vec<u8> {
        let mut buf = vec![0u8; 4096];
        buf[1024 + 0x38..1024 + 0x3A].copy_from_slice(&0xEF53u16.to_le_bytes());
        buf
    }

    fn make_erofs_stub() -> Vec<u8> {
        let mut buf = vec![0u8; 4096];
        buf[1024..1028].copy_from_slice(&0xE0F5_E1E2u32.to_le_bytes());
        buf
    }

    fn write_synthetic_apex(path: &Path, pb: Option<(&str, u64)>, json: Option<&str>, payload: &[u8]) {
        let file = std::fs::File::create(path).unwrap();
        let mut zw = zip::ZipWriter::new(file);
        let stored = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        if let Some((name, ver)) = pb {
            zw.start_file("apex_manifest.pb", stored).unwrap();
            zw.write_all(&build_manifest_pb(name, ver)).unwrap();
        }
        if let Some(j) = json {
            zw.start_file("apex_manifest.json", stored).unwrap();
            zw.write_all(j.as_bytes()).unwrap();
        }
        zw.start_file("apex_payload.img", stored).unwrap();
        zw.write_all(payload).unwrap();
        zw.start_file("apex_pubkey", stored).unwrap();
        zw.write_all(b"PUBKEY").unwrap();
        zw.start_file("AndroidManifest.xml", stored).unwrap();
        zw.write_all(b"<manifest/>").unwrap();
        zw.finish().unwrap();
    }

    fn write_synthetic_capex(path: &Path, inner_apex_bytes: &[u8], json: &str) {
        let file = std::fs::File::create(path).unwrap();
        let mut zw = zip::ZipWriter::new(file);
        let deflated = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        zw.start_file("apex_manifest.json", deflated).unwrap();
        zw.write_all(json.as_bytes()).unwrap();
        zw.start_file("original_apex", deflated).unwrap();
        zw.write_all(inner_apex_bytes).unwrap();
        zw.finish().unwrap();
    }

    #[test]
    fn tdd_v140_apex_and_capex_inspection_pb_and_json_fallback() {
        let dir = tempdir().unwrap();
        let apex_dir = dir.path().join("system/apex");
        std::fs::create_dir_all(&apex_dir).unwrap();

        let tz_path = apex_dir.join("com.android.tzdata.apex");
        write_synthetic_apex(
            &tz_path,
            Some(("com.android.tzdata", 350000000)),
            None,
            &make_ext4_stub(),
        );

        let inner_art = dir.path().join("inner_art.apex");
        write_synthetic_apex(
            &inner_art,
            Some(("com.android.art", 351000000)),
            None,
            &make_erofs_stub(),
        );
        let capex_path = apex_dir.join("com.android.art.capex");
        write_synthetic_capex(
            &capex_path,
            &std::fs::read(&inner_art).unwrap(),
            r#"{"name":"com.android.art","version":351000000}"#,
        );

        let tz_info = inspect_apex_file(&tz_path).unwrap();
        assert_eq!(tz_info.name, "com.android.tzdata");
        assert_eq!(tz_info.version, 350000000);
        assert_eq!(tz_info.format, ApexFormat::Apex);
        assert!(!tz_info.compressed);
        assert_eq!(tz_info.payload_fs, "ext4");
        assert!(tz_info.has_manifest_pb);

        let art_info = inspect_apex_file(&capex_path).unwrap();
        assert_eq!(art_info.name, "com.android.art");
        assert_eq!(art_info.version, 351000000);
        assert_eq!(art_info.format, ApexFormat::Capex);
        assert!(art_info.compressed);
        assert_eq!(art_info.payload_fs, "erofs");
        assert!(art_info.has_manifest_json);

        let scan = scan_apex_modules(dir.path()).unwrap();
        assert_eq!(scan.total_modules, 2);
        assert_eq!(scan.apex_count, 1);
        assert_eq!(scan.capex_count, 1);
    }

    #[test]
    fn tdd_v140_apex_extract_flattens_capex_and_rejects_zip_slip() {
        let dir = tempdir().unwrap();
        let pm = ProjectManager::new(dir.path().join("projects"));
        pm.create_project("apex_test", "Apex Test").unwrap();

        let inner_art = dir.path().join("inner_art.apex");
        write_synthetic_apex(
            &inner_art,
            Some(("com.android.art", 351000000)),
            None,
            &make_erofs_stub(),
        );
        let capex_path = dir.path().join("com.android.art.capex");
        write_synthetic_capex(
            &capex_path,
            &std::fs::read(&inner_art).unwrap(),
            r#"{"name":"com.android.art","version":351000000}"#,
        );

        let res = extract_apex_to_workspace(&pm, "apex_test", &capex_path).unwrap();
        assert_eq!(res.module_name, "com.android.art");
        assert_eq!(res.format, ApexFormat::Capex);
        assert_eq!(res.payload_fs, "erofs");
        assert!(Path::new(&res.index_json_path).is_file());
        assert!(res
            .payload_img_path
            .as_deref()
            .map(Path::new)
            .is_some_and(|p| p.is_file()));

        let bad_zip = dir.path().join("evil.apex");
        {
            let file = std::fs::File::create(&bad_zip).unwrap();
            let mut zw = zip::ZipWriter::new(file);
            let stored = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
            zw.start_file("apex_manifest.json", stored).unwrap();
            zw.write_all(br#"{"name":"com.evil.mod","version":1}"#).unwrap();
            zw.start_file("../escaped.txt", stored).unwrap();
            zw.write_all(b"pwned").unwrap();
            zw.finish().unwrap();
        }
        let err = extract_apex_to_workspace(&pm, "apex_test", &bad_zip).unwrap_err();
        assert!(
            matches!(err, TsuError::PathSandboxViolation(_)),
            "Expected PathSandboxViolation, got {err:?}"
        );
    }
}

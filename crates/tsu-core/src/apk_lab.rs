use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;

use chrono::Utc;
use flate2::read::DeflateDecoder;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::sync::{mpsc, watch};
use walkdir::WalkDir;

use crate::bin_manager::{BinManager, CommandOutput, LogLine};
use crate::error::{TsuError, TsuResult};
use crate::project_manager::{ensure_inside_root, validate_filename, validate_slug, ProjectManager};

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ApkCategory {
    Framework,
    PrivApp,
    App,
    Jar,
}

impl ApkCategory {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Framework => "framework",
            Self::PrivApp => "priv-app",
            Self::App => "app",
            Self::Jar => "jar",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApkFileInfo {
    pub rel_path: String,
    pub filename: String,
    pub size_bytes: u64,
    pub category: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApkToolStatus {
    pub java_available: bool,
    pub java_version: Option<String>,
    pub apktool_available: bool,
    pub signer_available: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DexAlignmentEntry {
    pub name: String,
    pub compression_method: u16,
    pub data_offset: u64,
    pub uncompressed_size: u64,
    pub aligned_4: bool,
    pub dex_magic_valid: Option<bool>,
    pub dex_version: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JarDexAlignmentReport {
    pub jar_path: PathBuf,
    pub entries: Vec<DexAlignmentEntry>,
    pub all_stored_dex_aligned: bool,
    pub all_dex_magic_valid: bool,
    pub issues: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FrameworkPruneReport {
    pub jar_rel_path: String,
    pub backed_up_files: Vec<String>,
    pub removed_files: Vec<String>,
    pub pruned_fs_config_entries: usize,
    pub pruned_file_contexts_entries: usize,
}

fn is_classes_dex_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "classes.dex"
        || (lower.starts_with("classes") && lower.ends_with(".dex") && !lower.contains('/'))
}

fn validate_dex_magic(header8: &[u8]) -> (bool, Option<String>) {
    if header8.len() < 8 {
        return (false, None);
    }
    if &header8[0..4] != b"dex\n" || header8[7] != 0 {
        return (false, None);
    }
    let ver_str = match std::str::from_utf8(&header8[4..7]) {
        Ok(s) => s,
        Err(_) => return (false, None),
    };
    let ok = matches!(ver_str.parse::<u32>(), Ok(v) if (35..=41).contains(&v));
    (ok, Some(ver_str.to_string()))
}

struct ParsedZipEntry {
    name: String,
    name_bytes: Vec<u8>,
    version_made_by: u16,
    version_needed: u16,
    flags: u16,
    compression_method: u16,
    mod_time: u16,
    mod_date: u16,
    crc32: u32,
    compressed_size: u32,
    uncompressed_size: u32,
    local_data_offset: u64,
    local_extra: Vec<u8>,
    cd_extra: Vec<u8>,
    comment: Vec<u8>,
    disk_start: u16,
    internal_attrs: u16,
    external_attrs: u32,
}

fn read_u16_le(buf: &[u8], off: usize) -> TsuResult<u16> {
    let s = buf
        .get(off..off + 2)
        .ok_or_else(|| TsuError::InvalidImage("Truncated ZIP u16 field".to_string()))?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(buf: &[u8], off: usize) -> TsuResult<u32> {
    let s = buf
        .get(off..off + 4)
        .ok_or_else(|| TsuError::InvalidImage("Truncated ZIP u32 field".to_string()))?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

    /// Native Rust ZIP EOCD + Central Directory parser: reads authoritative entry sizes,
    /// CRCs, and local header offsets from the Central Directory so JARs using streaming
    /// data descriptors (general purpose bit 3 = 0x0008, with zeroed local header sizes,
    /// such as Android 16 `framework.jar`) are inspected accurately without choking.
    fn parse_zip_entries(raw: &[u8]) -> TsuResult<Vec<ParsedZipEntry>> {
    if raw.len() < 22 {
        return Err(TsuError::InvalidImage("ZIP/JAR too small (< 22 bytes)".to_string()));
    }
    let min_eocd = raw.len().saturating_sub(65_557);
    let mut eocd_pos = None;
    for pos in (min_eocd..=raw.len() - 22).rev() {
        if &raw[pos..pos + 4] == b"PK\x05\x06" {
            let comment_len = read_u16_le(raw, pos + 20)? as usize;
            if pos + 22 + comment_len == raw.len() {
                eocd_pos = Some(pos);
                break;
            }
        }
    }
    let eocd = eocd_pos.ok_or_else(|| {
        TsuError::InvalidImage("ZIP/JAR missing End of Central Directory (PK\\x05\\x06)".to_string())
    })?;

    let total_entries = read_u16_le(raw, eocd + 10)? as usize;
    let cd_size = read_u32_le(raw, eocd + 12)? as usize;
    let cd_offset = read_u32_le(raw, eocd + 16)? as usize;
    if cd_offset.saturating_add(cd_size) > raw.len() {
        return Err(TsuError::InvalidImage(
            "ZIP/JAR central directory overflows file bounds".to_string(),
        ));
    }

    let mut entries = Vec::with_capacity(total_entries);
    let mut pos = cd_offset;
    for _ in 0..total_entries {
        if pos + 46 > raw.len() || &raw[pos..pos + 4] != b"PK\x01\x02" {
            return Err(TsuError::InvalidImage(format!(
                "Invalid ZIP central directory header at offset {pos}"
            )));
        }
        let version_made_by = read_u16_le(raw, pos + 4)?;
        let version_needed = read_u16_le(raw, pos + 6)?;
        let flags = read_u16_le(raw, pos + 8)?;
        let compression_method = read_u16_le(raw, pos + 10)?;
        let mod_time = read_u16_le(raw, pos + 12)?;
        let mod_date = read_u16_le(raw, pos + 14)?;
        let crc32 = read_u32_le(raw, pos + 16)?;
        let compressed_size = read_u32_le(raw, pos + 20)?;
        let uncompressed_size = read_u32_le(raw, pos + 24)?;
        let name_len = read_u16_le(raw, pos + 28)? as usize;
        let cd_extra_len = read_u16_le(raw, pos + 30)? as usize;
        let comment_len = read_u16_le(raw, pos + 32)? as usize;
        let disk_start = read_u16_le(raw, pos + 34)?;
        let internal_attrs = read_u16_le(raw, pos + 36)?;
        let external_attrs = read_u32_le(raw, pos + 38)?;
        let local_header_offset = read_u32_le(raw, pos + 42)?;

        let name_start = pos + 46;
        let cd_extra_start = name_start + name_len;
        let comment_start = cd_extra_start + cd_extra_len;
        let next_pos = comment_start + comment_len;
        if next_pos > raw.len() {
            return Err(TsuError::InvalidImage(
                "Truncated ZIP central directory entry".to_string(),
            ));
        }

        let name_bytes = raw[name_start..cd_extra_start].to_vec();
        let name = String::from_utf8_lossy(&name_bytes).to_string();
        let cd_extra = raw[cd_extra_start..comment_start].to_vec();
        let comment = raw[comment_start..next_pos].to_vec();

        let lfh = local_header_offset as usize;
        if lfh + 30 > raw.len() || &raw[lfh..lfh + 4] != b"PK\x03\x04" {
            return Err(TsuError::InvalidImage(format!(
                "Invalid ZIP local file header for '{name}' at offset {lfh}"
            )));
        }
        let lfh_name_len = read_u16_le(raw, lfh + 26)? as usize;
        let lfh_extra_len = read_u16_le(raw, lfh + 28)? as usize;
        let lfh_extra_start = lfh + 30 + lfh_name_len;
        let local_data_offset = (lfh_extra_start + lfh_extra_len) as u64;
        if (local_data_offset as usize).saturating_add(compressed_size as usize) > raw.len() {
            return Err(TsuError::InvalidImage(format!(
                "ZIP payload for '{name}' overflows file bounds"
            )));
        }
        let local_extra = raw[lfh_extra_start..lfh_extra_start + lfh_extra_len].to_vec();

        entries.push(ParsedZipEntry {
            name,
            name_bytes,
            version_made_by,
            version_needed,
            flags,
            compression_method,
            mod_time,
            mod_date,
            crc32,
            compressed_size,
            uncompressed_size,
            local_data_offset,
            local_extra,
            cd_extra,
            comment,
            disk_start,
            internal_attrs,
            external_attrs,
        });
        pos = next_pos;
    }

    Ok(entries)
}

/// Native Rust validator for Android framework JARs: checks every `ZIP_STORED` (`compression = 0`)
/// `classes*.dex` entry for 4-byte payload offset alignment (`offset % 4 == 0`) and validates
/// DEX magic `dex\n035\0`–`dex\n041\0`.
pub fn inspect_jar_dex_alignment(jar_path: &Path) -> TsuResult<JarDexAlignmentReport> {
    let raw = fs::read(jar_path)?;
    let parsed = parse_zip_entries(&raw)?;

    let mut entries = Vec::new();
    let mut issues = Vec::new();
    let mut all_stored_dex_aligned = true;
    let mut all_dex_magic_valid = true;

    for e in &parsed {
        let is_dex = is_classes_dex_name(&e.name);
        if !is_dex && e.compression_method != 0 {
            continue;
        }
        let aligned_4 = e.local_data_offset % 4 == 0;
        let (dex_magic_valid, dex_version) = if is_dex {
            let start = e.local_data_offset as usize;
            let payload = &raw[start..start + e.compressed_size as usize];
            let mut magic_buf = [0u8; 8];
            let got = if e.compression_method == 0 {
                let n = payload.len().min(8);
                magic_buf[..n].copy_from_slice(&payload[..n]);
                n
            } else if e.compression_method == 8 {
                let mut dec = DeflateDecoder::new(payload);
                dec.read(&mut magic_buf).unwrap_or(0)
            } else {
                0
            };
            let (ok, ver) = validate_dex_magic(&magic_buf[..got]);
            if !ok {
                all_dex_magic_valid = false;
                issues.push(format!(
                    "Invalid DEX magic in '{}' (version={:?}; expected dex\\n035\\0..dex\\n041\\0)",
                    e.name, ver
                ));
            }
            (Some(ok), ver)
        } else {
            (None, None)
        };

        if is_dex && e.compression_method == 0 && !aligned_4 {
            all_stored_dex_aligned = false;
            issues.push(format!(
                "Unaligned ZIP_STORED '{}' at offset {} (offset % 4 = {})",
                e.name,
                e.local_data_offset,
                e.local_data_offset % 4
            ));
        }

        if is_dex {
            entries.push(DexAlignmentEntry {
                name: e.name.clone(),
                compression_method: e.compression_method,
                data_offset: e.local_data_offset,
                uncompressed_size: e.uncompressed_size as u64,
                aligned_4,
                dex_magic_valid,
                dex_version,
            });
        }
    }

    Ok(JarDexAlignmentReport {
        jar_path: jar_path.to_path_buf(),
        entries,
        all_stored_dex_aligned,
        all_dex_magic_valid,
        issues,
    })
}

/// Rewrites `src_jar` to `dst_jar` adding `0..3` zero padding bytes in local header `extra`
/// fields so every `ZIP_STORED` (`compression = 0`) entry satisfies `data_offset % 4 == 0`,
/// while preserving CRC32, compression methods, and validating DEX `035..=041` magic.
pub fn align_jar_stored_dex_4byte(src_jar: &Path, dst_jar: &Path) -> TsuResult<JarDexAlignmentReport> {
    let pre = inspect_jar_dex_alignment(src_jar)?;
    if !pre.all_dex_magic_valid {
        return Err(TsuError::InvalidImage(format!(
            "Refusing to align JAR with invalid DEX magic: {}",
            pre.issues.join("; ")
        )));
    }

    let raw = fs::read(src_jar)?;
    let parsed = parse_zip_entries(&raw)?;

    let mut out = File::create(dst_jar)?;
    let mut out_offset: u64 = 0;
    let mut new_offsets: Vec<(u32, u16)> = Vec::with_capacity(parsed.len());

    for e in &parsed {
        // Clear data-descriptor flag (bit 3) since we write exact CRC & sizes in the local header
        let clean_flags = e.flags & !0x0008;
        let mut local_extra = e.local_extra.clone();
        if e.compression_method == 0 {
            let unaligned_data =
                out_offset + 30 + e.name_bytes.len() as u64 + local_extra.len() as u64;
            let pad = ((4 - (unaligned_data % 4)) % 4) as usize;
            if pad > 0 {
                local_extra.resize(local_extra.len() + pad, 0u8);
            }
        }
        let local_offset_u32 = u32::try_from(out_offset).map_err(|_| {
            TsuError::InvalidImage("JAR exceeds 4 GiB standard ZIP32 offset limit".to_string())
        })?;
        new_offsets.push((local_offset_u32, clean_flags));

        let mut lfh = Vec::with_capacity(30 + e.name_bytes.len() + local_extra.len());
        lfh.extend_from_slice(b"PK\x03\x04");
        lfh.extend_from_slice(&e.version_needed.to_le_bytes());
        lfh.extend_from_slice(&clean_flags.to_le_bytes());
        lfh.extend_from_slice(&e.compression_method.to_le_bytes());
        lfh.extend_from_slice(&e.mod_time.to_le_bytes());
        lfh.extend_from_slice(&e.mod_date.to_le_bytes());
        lfh.extend_from_slice(&e.crc32.to_le_bytes());
        lfh.extend_from_slice(&e.compressed_size.to_le_bytes());
        lfh.extend_from_slice(&e.uncompressed_size.to_le_bytes());
        lfh.extend_from_slice(&(e.name_bytes.len() as u16).to_le_bytes());
        lfh.extend_from_slice(&(local_extra.len() as u16).to_le_bytes());
        lfh.extend_from_slice(&e.name_bytes);
        lfh.extend_from_slice(&local_extra);

        let payload_start = e.local_data_offset as usize;
        let payload = &raw[payload_start..payload_start + e.compressed_size as usize];
        out.write_all(&lfh)?;
        out.write_all(payload)?;
        out_offset += lfh.len() as u64 + payload.len() as u64;
    }

    let cd_start = u32::try_from(out_offset).map_err(|_| {
        TsuError::InvalidImage("JAR central directory offset exceeds ZIP32 limit".to_string())
    })?;
    let mut cd_bytes: u32 = 0;

    for (e, (new_off, clean_flags)) in parsed.iter().zip(new_offsets.iter()) {
        let mut cdh = Vec::with_capacity(46 + e.name_bytes.len() + e.cd_extra.len() + e.comment.len());
        cdh.extend_from_slice(b"PK\x01\x02");
        cdh.extend_from_slice(&e.version_made_by.to_le_bytes());
        cdh.extend_from_slice(&e.version_needed.to_le_bytes());
        cdh.extend_from_slice(&clean_flags.to_le_bytes());
        cdh.extend_from_slice(&e.compression_method.to_le_bytes());
        cdh.extend_from_slice(&e.mod_time.to_le_bytes());
        cdh.extend_from_slice(&e.mod_date.to_le_bytes());
        cdh.extend_from_slice(&e.crc32.to_le_bytes());
        cdh.extend_from_slice(&e.compressed_size.to_le_bytes());
        cdh.extend_from_slice(&e.uncompressed_size.to_le_bytes());
        cdh.extend_from_slice(&(e.name_bytes.len() as u16).to_le_bytes());
        cdh.extend_from_slice(&(e.cd_extra.len() as u16).to_le_bytes());
        cdh.extend_from_slice(&(e.comment.len() as u16).to_le_bytes());
        cdh.extend_from_slice(&e.disk_start.to_le_bytes());
        cdh.extend_from_slice(&e.internal_attrs.to_le_bytes());
        cdh.extend_from_slice(&e.external_attrs.to_le_bytes());
        cdh.extend_from_slice(&new_off.to_le_bytes());
        cdh.extend_from_slice(&e.name_bytes);
        cdh.extend_from_slice(&e.cd_extra);
        cdh.extend_from_slice(&e.comment);
        out.write_all(&cdh)?;
        cd_bytes += cdh.len() as u32;
    }

    let mut eocd = Vec::with_capacity(22);
    eocd.extend_from_slice(b"PK\x05\x06");
    eocd.extend_from_slice(&0u16.to_le_bytes()); // disk num
    eocd.extend_from_slice(&0u16.to_le_bytes()); // cd disk
    eocd.extend_from_slice(&(parsed.len() as u16).to_le_bytes());
    eocd.extend_from_slice(&(parsed.len() as u16).to_le_bytes());
    eocd.extend_from_slice(&cd_bytes.to_le_bytes());
    eocd.extend_from_slice(&cd_start.to_le_bytes());
    eocd.extend_from_slice(&0u16.to_le_bytes()); // comment len
    out.write_all(&eocd)?;
    out.flush()?;
    drop(out);

    let post = inspect_jar_dex_alignment(dst_jar)?;
    if !post.all_stored_dex_aligned || !post.all_dex_magic_valid {
        return Err(TsuError::InvalidImage(format!(
            "Aligned JAR failed post-check: {}",
            post.issues.join("; ")
        )));
    }
    Ok(post)
}

fn escape_fc_exact_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len() + 8);
    for ch in path.chars() {
        match ch {
            '.' | '+' | '*' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '^' | '$' | '|' | '\\' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

/// Backs up and removes stale pre-compiled ART artifacts (`oat/arm64/<stem>.{art,odex,vdex}`,
/// `oat/arm/<stem>.{art,odex,vdex}`) and framework profile companions (`<jar>.prof`, `<jar>.bprof`,
/// `<jar>.fsv_meta`), and prunes their exact case-sensitive entries from `<partition>_fs_config`
/// and `<partition>_file_contexts`.
pub fn prune_stale_framework_companions(
    project_dir: &Path,
    partition_name: &str,
    jar_rel_path: &str,
    backup_dir: &Path,
) -> TsuResult<FrameworkPruneReport> {
    let norm = jar_rel_path.replace('\\', "/");
    let trimmed = norm.trim_start_matches('/');
    let prefix = format!("{partition_name}/");
    let rel_in_part = trimmed.strip_prefix(&prefix).unwrap_or(trimmed);

    let part_root = project_dir.join("work/partitions").join(partition_name);
    let jar_path_in_part = Path::new(rel_in_part);
    let jar_filename = jar_path_in_part
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| TsuError::InvalidArgument(format!("Invalid JAR path: {jar_rel_path}")))?;
    let stem = jar_filename.strip_suffix(".jar").unwrap_or(jar_filename);
    let parent_rel = jar_path_in_part
        .parent()
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_default();

    let join_rel = |suffix: &str| -> String {
        if parent_rel.is_empty() {
            suffix.to_string()
        } else {
            format!("{parent_rel}/{suffix}")
        }
    };

    let mut candidate_rels: Vec<String> = vec![
        join_rel(&format!("{jar_filename}.prof")),
        join_rel(&format!("{jar_filename}.bprof")),
        join_rel(&format!("{jar_filename}.fsv_meta")),
    ];
    for arch in ["arm64", "arm"] {
        for ext in ["art", "odex", "vdex"] {
            candidate_rels.push(join_rel(&format!("oat/{arch}/{stem}.{ext}")));
        }
    }

    let mut backed_up_files = Vec::new();
    let mut removed_files = Vec::new();
    let mut fs_config_keys: BTreeSet<String> = BTreeSet::new();
    let mut fc_exact_keys: BTreeSet<String> = BTreeSet::new();

    for rel in candidate_rels {
        let abs = part_root.join(&rel);
        if abs.is_file() {
            let bdst = backup_dir.join(partition_name).join(&rel);
            if let Some(bp) = bdst.parent() {
                fs::create_dir_all(bp)?;
            }
            fs::copy(&abs, &bdst)?;
            fs::remove_file(&abs)?;

            let part_rel = format!("{partition_name}/{rel}");
            backed_up_files.push(part_rel.clone());
            removed_files.push(part_rel.clone());

            // Exact case-sensitive fs_config path forms (both `system/...` and `/...`)
            fs_config_keys.insert(part_rel.clone());
            fs_config_keys.insert(format!("/{part_rel}"));
            fs_config_keys.insert(rel.clone());
            fs_config_keys.insert(format!("/{rel}"));

            // Exact case-sensitive file_contexts regex forms (raw & escaped)
            for fc_raw in [format!("/{part_rel}"), format!("/{rel}")] {
                fc_exact_keys.insert(escape_fc_exact_path(&fc_raw));
                fc_exact_keys.insert(fc_raw);
            }
        }
    }

    let mut pruned_fs_config_entries = 0usize;
    let mut pruned_file_contexts_entries = 0usize;

    if !removed_files.is_empty() {
        let cfg_dirs = [
            project_dir.join("work/config"),
            project_dir.join("work/partitions/config"),
        ];
        for cfg_dir in cfg_dirs {
            let fs_cfg = cfg_dir.join(format!("{partition_name}_fs_config"));
            if fs_cfg.is_file() {
                let raw = fs::read_to_string(&fs_cfg)?;
                let mut kept = Vec::new();
                let mut removed_here = 0usize;
                for line in raw.lines() {
                    let first = line.split_whitespace().next().unwrap_or("");
                    if fs_config_keys.contains(first) {
                        removed_here += 1;
                    } else {
                        kept.push(line);
                    }
                }
                if removed_here > 0 {
                    pruned_fs_config_entries += removed_here;
                    let mut out = kept.join("\n");
                    if raw.ends_with('\n') && !out.is_empty() {
                        out.push('\n');
                    }
                    fs::write(&fs_cfg, out)?;
                }
            }

            let fc_cfg = cfg_dir.join(format!("{partition_name}_file_contexts"));
            if fc_cfg.is_file() {
                let raw = fs::read_to_string(&fc_cfg)?;
                let mut kept = Vec::new();
                let mut removed_here = 0usize;
                for line in raw.lines() {
                    let first = line.split_whitespace().next().unwrap_or("");
                    if fc_exact_keys.contains(first) {
                        removed_here += 1;
                    } else {
                        kept.push(line);
                    }
                }
                if removed_here > 0 {
                    pruned_file_contexts_entries += removed_here;
                    let mut out = kept.join("\n");
                    if raw.ends_with('\n') && !out.is_empty() {
                        out.push('\n');
                    }
                    fs::write(&fc_cfg, out)?;
                }
            }
        }
    }

    Ok(FrameworkPruneReport {
        jar_rel_path: format!("{partition_name}/{rel_in_part}"),
        backed_up_files,
        removed_files,
        pruned_fs_config_entries,
        pruned_file_contexts_entries,
    })
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApkLabWorkspace {
    pub decoded_dirs: Vec<String>,
    pub out_files: Vec<String>,
    pub signed_files: Vec<String>,
    pub frameworks: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApkActionResult {
    pub project: String,
    pub action: String,
    pub target: String,
    pub output_path: Option<PathBuf>,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

pub fn categorize_apk(rel_path: &str) -> ApkCategory {
    let norm = rel_path.replace('\\', "/").to_ascii_lowercase();
    let fname = norm.rsplit('/').next().unwrap_or(&norm);
    if fname.ends_with(".jar") {
        ApkCategory::Jar
    } else if fname.contains("framework-res")
        || fname.contains("twframework")
        || fname.contains("miui") && norm.contains("/framework/")
        || norm.contains("/framework/")
    {
        ApkCategory::Framework
    } else if norm.contains("/priv-app/") || norm.starts_with("priv-app/") {
        ApkCategory::PrivApp
    } else {
        ApkCategory::App
    }
}

fn normalize_rel_apk_path(rel_path: &str) -> TsuResult<String> {
    let clean = rel_path
        .trim()
        .replace('\\', "/")
        .trim_start_matches('/')
        .to_string();
    if clean.is_empty() || clean.contains('\0') {
        return Err(TsuError::PathSandboxViolation(
            "Empty or invalid APK/JAR relative path".to_string(),
        ));
    }
    let p = Path::new(&clean);
    if p.is_absolute()
        || p.components()
            .any(|c| matches!(c, Component::ParentDir | Component::Prefix(_) | Component::RootDir))
    {
        return Err(TsuError::PathSandboxViolation(format!(
            "Path traversal forbidden: '{rel_path}'"
        )));
    }
    Ok(clean)
}

pub fn build_install_framework_args(
    apktool_jar: &Path,
    framework_apk: &Path,
    frameworks_dir: &Path,
) -> Vec<OsString> {
    vec![
        OsString::from("-jar"),
        apktool_jar.as_os_str().to_os_string(),
        OsString::from("if"),
        framework_apk.as_os_str().to_os_string(),
        OsString::from("-p"),
        frameworks_dir.as_os_str().to_os_string(),
    ]
}

/// Builds Apktool v3.x decompile arguments (no legacy `-api` / `--api-level` flag).
pub fn build_decompile_args(
    apktool_jar: &Path,
    input_path: &Path,
    output_dir: &Path,
    frameworks_dir: &Path,
    no_src: bool,
) -> Vec<OsString> {
    let mut args = vec![
        OsString::from("-jar"),
        apktool_jar.as_os_str().to_os_string(),
        OsString::from("d"),
        input_path.as_os_str().to_os_string(),
        OsString::from("-o"),
        output_dir.as_os_str().to_os_string(),
        OsString::from("-p"),
        frameworks_dir.as_os_str().to_os_string(),
        OsString::from("-f"),
    ];
    if no_src {
        args.push(OsString::from("--no-src"));
    }
    args
}

/// Builds Apktool v3.x rebuild arguments.
pub fn build_rebuild_args(
    apktool_jar: &Path,
    decoded_dir: &Path,
    output_file: &Path,
    frameworks_dir: &Path,
) -> Vec<OsString> {
    vec![
        OsString::from("-jar"),
        apktool_jar.as_os_str().to_os_string(),
        OsString::from("b"),
        decoded_dir.as_os_str().to_os_string(),
        OsString::from("-o"),
        output_file.as_os_str().to_os_string(),
        OsString::from("-p"),
        frameworks_dir.as_os_str().to_os_string(),
    ]
}

pub fn build_signer_args(
    signer_jar: &Path,
    apk_path: &Path,
    out_dir: Option<&Path>,
    only_verify: bool,
) -> Vec<OsString> {
    let mut args = vec![
        OsString::from("-jar"),
        signer_jar.as_os_str().to_os_string(),
        OsString::from("--apks"),
        apk_path.as_os_str().to_os_string(),
    ];
    if only_verify {
        args.push(OsString::from("--onlyVerify"));
    } else if let Some(dir) = out_dir {
        args.push(OsString::from("--out"));
        args.push(dir.as_os_str().to_os_string());
    }
    args
}

pub async fn run_java(
    args: &[OsString],
    cwd: Option<&Path>,
    log_tx: Option<mpsc::UnboundedSender<LogLine>>,
    mut cancel: Option<watch::Receiver<bool>>,
) -> TsuResult<CommandOutput> {
    let mut cmd = Command::new("java");
    cmd.args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(Stdio::null());
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    #[cfg(windows)]
    {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    if let Some(tx) = &log_tx {
        let joined = args
            .iter()
            .map(|a| a.to_string_lossy().to_string())
            .collect::<Vec<_>>()
            .join(" ");
        let _ = tx.send(LogLine {
            stream: "cmd".to_string(),
            line: format!("$ java {joined}"),
            timestamp: Utc::now().to_rfc3339(),
        });
    }

    let mut child = cmd.spawn().map_err(|e| {
        TsuError::ExternalBinaryRequired(format!("Java runtime ('java') not available: {e}"))
    })?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let tx_out = log_tx.clone();
    let out_h = tokio::spawn(async move {
        let mut buf = String::new();
        if let Some(pipe) = stdout_pipe {
            let mut lines = BufReader::new(pipe).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if let Some(tx) = &tx_out {
                    let _ = tx.send(LogLine {
                        stream: "stdout".to_string(),
                        line: line.clone(),
                        timestamp: Utc::now().to_rfc3339(),
                    });
                }
                buf.push_str(&line);
                buf.push('\n');
            }
        }
        buf
    });
    let tx_err = log_tx.clone();
    let err_h = tokio::spawn(async move {
        let mut buf = String::new();
        if let Some(pipe) = stderr_pipe {
            let mut lines = BufReader::new(pipe).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if let Some(tx) = &tx_err {
                    let _ = tx.send(LogLine {
                        stream: "stderr".to_string(),
                        line: line.clone(),
                        timestamp: Utc::now().to_rfc3339(),
                    });
                }
                buf.push_str(&line);
                buf.push('\n');
            }
        }
        buf
    });

    let status = match cancel.as_mut() {
        Some(rx) => {
            tokio::select! {
                res = child.wait() => res?,
                _ = async {
                    loop {
                        if *rx.borrow() { break; }
                        if rx.changed().await.is_err() {
                            std::future::pending::<()>().await;
                        }
                    }
                } => {
                    let _ = child.kill().await;
                    let _ = out_h.await;
                    let _ = err_h.await;
                    return Err(TsuError::Cancelled);
                }
            }
        }
        None => child.wait().await?,
    };

    Ok(CommandOutput {
        exit_code: status.code().unwrap_or(-1),
        stdout: out_h.await.unwrap_or_default(),
        stderr: err_h.await.unwrap_or_default(),
    })
}

pub async fn check_apk_tools(bin_mgr: &BinManager) -> ApkToolStatus {
    let java_out = run_java(&[OsString::from("-version")], None, None, None).await;
    let (java_available, java_version) = match java_out {
        Ok(out) if out.exit_code == 0 => {
            let combined = format!("{}\n{}", out.stdout, out.stderr);
            let line = combined
                .lines()
                .map(str::trim)
                .find(|l| !l.is_empty())
                .map(|s| s.to_string());
            (true, line)
        }
        _ => (false, None),
    };
    ApkToolStatus {
        java_available,
        java_version,
        apktool_available: bin_mgr.bin_dir().join("apktool.jar").is_file(),
        signer_available: bin_mgr.bin_dir().join("uber-apk-signer.jar").is_file(),
    }
}

/// Auto-discovers `.apk` and `.jar` files across all unpacked partitions (OEM-agnostic).
pub fn scan_apks(
    pm: &ProjectManager,
    slug: &str,
    category_filter: Option<&str>,
    query_filter: Option<&str>,
) -> TsuResult<Vec<ApkFileInfo>> {
    validate_slug(slug)?;
    let dir = pm.project_dir(slug)?;
    let parts_root = dir.join("work/partitions");
    if !parts_root.is_dir() {
        return Ok(Vec::new());
    }

    let cat_low = category_filter
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s != "all");
    let q_low = query_filter
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    let mut out = Vec::new();
    for entry in WalkDir::new(&parts_root).into_iter().filter_map(|e| e.ok()) {
        if !entry.file_type().is_file() {
            continue;
        }
        let fname = entry.file_name().to_string_lossy().to_string();
        let low = fname.to_ascii_lowercase();
        if !low.ends_with(".apk") && !low.ends_with(".jar") {
            continue;
        }
        let Ok(rel) = entry.path().strip_prefix(&parts_root) else {
            continue;
        };
        let rel_path = rel.to_string_lossy().replace('\\', "/");
        let cat = categorize_apk(&rel_path).as_str().to_string();
        if let Some(ref cf) = cat_low {
            if &cat != cf {
                continue;
            }
        }
        if let Some(ref q) = q_low {
            if !rel_path.to_ascii_lowercase().contains(q) && !low.contains(q) {
                continue;
            }
        }
        let size_bytes = entry.metadata().map(|m| m.len()).unwrap_or(0);
        out.push(ApkFileInfo {
            rel_path,
            filename: fname,
            size_bytes,
            category: cat,
        });
    }

    out.sort_by(|a, b| a.category.cmp(&b.category).then(a.rel_path.cmp(&b.rel_path)));
    Ok(out)
}

pub fn list_apk_lab_workspace(pm: &ProjectManager, slug: &str) -> TsuResult<ApkLabWorkspace> {
    validate_slug(slug)?;
    let lab = pm.project_dir(slug)?.join("work/apk_lab");
    let list_names = |sub: &str, dirs_only: bool| -> Vec<String> {
        let p = lab.join(sub);
        let Ok(rd) = fs::read_dir(&p) else {
            return Vec::new();
        };
        let mut names: Vec<String> = rd
            .filter_map(|e| e.ok())
            .filter(|e| if dirs_only { e.path().is_dir() } else { e.path().is_file() })
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        names.sort();
        names
    };
    Ok(ApkLabWorkspace {
        decoded_dirs: list_names("decoded", true),
        out_files: list_names("out", false),
        signed_files: list_names("out/signed", false),
        frameworks: list_names("frameworks", false),
    })
}

fn strip_win_verbatim(p: &Path) -> PathBuf {
    let s = p.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        p.to_path_buf()
    }
}

fn require_jar(bin_mgr: &BinManager, jar_name: &str) -> TsuResult<PathBuf> {
    let p = bin_mgr.bin_dir().join(jar_name);
    if !p.is_file() {
        return Err(TsuError::BinaryNotFound(format!(
            "{jar_name} not found in {}",
            bin_mgr.bin_dir().display()
        )));
    }
    Ok(p)
}

pub async fn install_framework(
    bin_mgr: &BinManager,
    pm: &ProjectManager,
    slug: &str,
    rel_path: &str,
    log_tx: Option<mpsc::UnboundedSender<LogLine>>,
    cancel: Option<watch::Receiver<bool>>,
) -> TsuResult<ApkActionResult> {
    validate_slug(slug)?;
    let clean_rel = normalize_rel_apk_path(rel_path)?;
    let dir = pm.project_dir(slug)?;
    let fw_apk = strip_win_verbatim(&ensure_inside_root(&dir.join("work/partitions"), &dir.join("work/partitions").join(&clean_rel))?);
    if !fw_apk.is_file() {
        return Err(TsuError::InvalidArgument(format!("Framework APK not found: {clean_rel}")));
    }
    let fw_dir = dir.join("work/apk_lab/frameworks");
    fs::create_dir_all(&fw_dir)?;
    let apktool_jar = require_jar(bin_mgr, "apktool.jar")?;
    let args = build_install_framework_args(&apktool_jar, &fw_apk, &fw_dir);
    let out = run_java(&args, None, log_tx, cancel).await?;
    Ok(ApkActionResult {
        project: slug.to_string(),
        action: "install_framework".to_string(),
        target: clean_rel,
        output_path: Some(fw_dir),
        exit_code: out.exit_code,
        stdout: out.stdout,
        stderr: out.stderr,
    })
}

pub async fn decompile_apk(
    bin_mgr: &BinManager,
    pm: &ProjectManager,
    slug: &str,
    rel_path: &str,
    no_src: bool,
    log_tx: Option<mpsc::UnboundedSender<LogLine>>,
    cancel: Option<watch::Receiver<bool>>,
) -> TsuResult<ApkActionResult> {
    validate_slug(slug)?;
    let clean_rel = normalize_rel_apk_path(rel_path)?;
    let dir = pm.project_dir(slug)?;
    let input_path = strip_win_verbatim(&ensure_inside_root(&dir.join("work/partitions"), &dir.join("work/partitions").join(&clean_rel))?);
    if !input_path.is_file() {
        return Err(TsuError::InvalidArgument(format!("APK/JAR not found: {clean_rel}")));
    }
    let name = input_path
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "app".to_string());
    let decoded_dir = dir.join("work/apk_lab/decoded").join(&name);
    let fw_dir = dir.join("work/apk_lab/frameworks");
    fs::create_dir_all(dir.join("work/apk_lab/decoded"))?;
    fs::create_dir_all(&fw_dir)?;
    let apktool_jar = require_jar(bin_mgr, "apktool.jar")?;
    let args = build_decompile_args(&apktool_jar, &input_path, &decoded_dir, &fw_dir, no_src);
    let out = run_java(&args, None, log_tx, cancel).await?;
    Ok(ApkActionResult {
        project: slug.to_string(),
        action: "decompile".to_string(),
        target: clean_rel,
        output_path: Some(decoded_dir),
        exit_code: out.exit_code,
        stdout: out.stdout,
        stderr: out.stderr,
    })
}

pub async fn rebuild_apk(
    bin_mgr: &BinManager,
    pm: &ProjectManager,
    slug: &str,
    decoded_name: &str,
    log_tx: Option<mpsc::UnboundedSender<LogLine>>,
    cancel: Option<watch::Receiver<bool>>,
) -> TsuResult<ApkActionResult> {
    validate_slug(slug)?;
    validate_filename(decoded_name)?;
    let dir = pm.project_dir(slug)?;
    let decoded_dir = strip_win_verbatim(&ensure_inside_root(
        &dir.join("work/apk_lab/decoded"),
        &dir.join("work/apk_lab/decoded").join(decoded_name),
    )?);
    if !decoded_dir.is_dir() {
        return Err(TsuError::InvalidArgument(format!(
            "Decoded directory not found: work/apk_lab/decoded/{decoded_name}"
        )));
    }
    let out_dir = dir.join("work/apk_lab/out");
    let fw_dir = dir.join("work/apk_lab/frameworks");
    fs::create_dir_all(&out_dir)?;
    fs::create_dir_all(&fw_dir)?;
    let ext = if decoded_name.to_ascii_lowercase().ends_with("jar") { "jar" } else { "apk" };
    let out_file = out_dir.join(format!("{decoded_name}_unsigned.{ext}"));
    let apktool_jar = require_jar(bin_mgr, "apktool.jar")?;
    let args = build_rebuild_args(&apktool_jar, &decoded_dir, &out_file, &fw_dir);
    let out = run_java(&args, None, log_tx.clone(), cancel).await?;
    if ext == "jar" && out.exit_code == 0 && out_file.is_file() {
        let rep = inspect_jar_dex_alignment(&out_file)?;
        if !rep.all_dex_magic_valid {
            return Err(TsuError::InvalidImage(format!(
                "Rebuilt framework JAR failed DEX magic validation: {}",
                rep.issues.join("; ")
            )));
        }
        if !rep.all_stored_dex_aligned {
            let aligned_tmp = out_dir.join(format!("{decoded_name}_aligned_tmp.jar"));
            let post = align_jar_stored_dex_4byte(&out_file, &aligned_tmp)?;
            fs::rename(&aligned_tmp, &out_file)?;
            if let Some(tx) = &log_tx {
                let _ = tx.send(LogLine {
                    stream: "sys".to_string(),
                    line: format!(
                        "Auto-aligned {} ZIP_STORED classes*.dex entry/entries to 4-byte offsets in {}",
                        post.entries.len(),
                        out_file.display()
                    ),
                    timestamp: Utc::now().to_rfc3339(),
                });
            }
        }
    }
    Ok(ApkActionResult {
        project: slug.to_string(),
        action: "rebuild".to_string(),
        target: decoded_name.to_string(),
        output_path: Some(out_file),
        exit_code: out.exit_code,
        stdout: out.stdout,
        stderr: out.stderr,
    })
}

pub async fn sign_and_align_apk(
    bin_mgr: &BinManager,
    pm: &ProjectManager,
    slug: &str,
    apk_path_str: &str,
    only_verify: bool,
    log_tx: Option<mpsc::UnboundedSender<LogLine>>,
    cancel: Option<watch::Receiver<bool>>,
) -> TsuResult<ApkActionResult> {
    validate_slug(slug)?;
    let dir = pm.project_dir(slug)?;
    let raw_p = Path::new(apk_path_str);
    let resolved = strip_win_verbatim(&if raw_p.is_absolute() {
        ensure_inside_root(&dir.join("work"), raw_p)?
    } else {
        let clean = normalize_rel_apk_path(apk_path_str)?;
        let out_c = dir.join("work/apk_lab/out").join(&clean);
        let part_c = dir.join("work/partitions").join(&clean);
        if out_c.is_file() {
            ensure_inside_root(&dir.join("work/apk_lab"), &out_c)?
        } else {
            ensure_inside_root(&dir.join("work/partitions"), &part_c)?
        }
    });
    if !resolved.is_file() {
        return Err(TsuError::InvalidArgument(format!("APK not found: {apk_path_str}")));
    }

    let signed_dir = dir.join("work/apk_lab/out/signed");
    if !only_verify {
        fs::create_dir_all(&signed_dir)?;
    }
    let signer_jar = require_jar(bin_mgr, "uber-apk-signer.jar")?;
    let args = build_signer_args(
        &signer_jar,
        &resolved,
        if only_verify { None } else { Some(&signed_dir) },
        only_verify,
    );
    let out = run_java(&args, None, log_tx, cancel).await?;
    Ok(ApkActionResult {
        project: slug.to_string(),
        action: if only_verify { "verify" } else { "sign" }.to_string(),
        target: apk_path_str.to_string(),
        output_path: if only_verify { None } else { Some(signed_dir) },
        exit_code: out.exit_code,
        stdout: out.stdout,
        stderr: out.stderr,
    })
}

/// Explicitly copies a rebuilt/signed APK or JAR back into `work/partitions/<original_rel_path>`,
/// backing up the original into `work/apk_lab/backups/` first.
pub fn copy_back_to_partition(
    pm: &ProjectManager,
    slug: &str,
    source_apk_in_lab: &Path,
    original_rel_path: &str,
) -> TsuResult<PathBuf> {
    validate_slug(slug)?;
    let clean_rel = normalize_rel_apk_path(original_rel_path)?;
    let dir = pm.project_dir(slug)?;
    let safe_src = ensure_inside_root(&dir.join("work/apk_lab"), source_apk_in_lab)?;
    let dst = ensure_inside_root(
        &dir.join("work/partitions"),
        &dir.join("work/partitions").join(&clean_rel),
    )?;
    if !safe_src.is_file() {
        return Err(TsuError::InvalidArgument("Rebuilt/signed APK does not exist".to_string()));
    }
    if dst.is_file() {
        let backup_dir = dir.join("work/apk_lab/backups");
        fs::create_dir_all(&backup_dir)?;
        let ts = Utc::now().format("%Y%m%d_%H%M%S");
        let bname = format!(
            "{}_{}.orig",
            clean_rel.replace('/', "_"),
            ts
        );
        fs::copy(&dst, backup_dir.join(bname))?;
    }
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    if clean_rel.to_ascii_lowercase().ends_with(".jar") {
        let rep = inspect_jar_dex_alignment(&safe_src)?;
        if !rep.all_dex_magic_valid {
            return Err(TsuError::InvalidImage(format!(
                "Refusing to copy framework JAR with invalid DEX magic: {}",
                rep.issues.join("; ")
            )));
        }
        if !rep.all_stored_dex_aligned {
            align_jar_stored_dex_4byte(&safe_src, &dst)?;
        } else {
            fs::copy(&safe_src, &dst)?;
        }
        if clean_rel.to_ascii_lowercase().contains("/framework/") {
            if let Some(part_name) = clean_rel.split('/').next() {
                let backup_dir = dir.join("work/apk_lab/backups");
                let _ = prune_stale_framework_companions(&dir, part_name, &clean_rel, &backup_dir)?;
            }
        }
    } else {
        fs::copy(&safe_src, &dst)?;
    }
    Ok(dst)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn apktool_v3_args_have_no_legacy_api_flag() {
        let args = build_decompile_args(
            Path::new(r"D:\my-own-android_kitchen\bin\apktool.jar"),
            Path::new(r"D:\my-own-android_kitchen\projects\donor_rom\work\partitions\system\system\priv-app\SystemUI\SystemUI.apk"),
            Path::new(r"D:\my-own-android_kitchen\projects\donor_rom\work\apk_lab\decoded\SystemUI"),
            Path::new(r"D:\my-own-android_kitchen\projects\donor_rom\work\apk_lab\frameworks"),
            true,
        );
        let strs: Vec<String> = args.iter().map(|a| a.to_string_lossy().to_string()).collect();
        assert!(!strs.iter().any(|s| s == "-api" || s == "--api-level"));
        assert!(strs.contains(&"--no-src".to_string()));
        assert!(strs.contains(&"-p".to_string()));
        assert!(strs.contains(&"d".to_string()));

        let sign_args = build_signer_args(
            Path::new("uber-apk-signer.jar"),
            Path::new("framework-res.apk"),
            None,
            true,
        );
        let s_strs: Vec<String> = sign_args.iter().map(|a| a.to_string_lossy().to_string()).collect();
        assert!(s_strs.contains(&"--onlyVerify".to_string()));
    }

    #[test]
    fn scan_apks_categorizes_and_rejects_traversal() {
        let tmp = tempdir().unwrap();
        let pm = ProjectManager::new(tmp.path().join("projects"));
        pm.create_project("apk_test", "APK Test").unwrap();
        let parts = pm.project_dir("apk_test").unwrap().join("work/partitions");

        fs::create_dir_all(parts.join("system/framework")).unwrap();
        fs::create_dir_all(parts.join("system/priv-app/SystemUI")).unwrap();
        fs::create_dir_all(parts.join("vendor/app/TestApp")).unwrap();
        fs::write(parts.join("system/framework/framework-res.apk"), b"fw").unwrap();
        fs::write(parts.join("system/framework/services.jar"), b"jar").unwrap();
        fs::write(parts.join("system/priv-app/SystemUI/SystemUI.apk"), b"ui").unwrap();
        fs::write(parts.join("vendor/app/TestApp/TestApp.apk"), b"app").unwrap();

        let list = scan_apks(&pm, "apk_test", None, None).unwrap();
        assert_eq!(list.len(), 4);
        assert_eq!(categorize_apk("system/framework/framework-res.apk"), ApkCategory::Framework);
        assert_eq!(categorize_apk("system/priv-app/SystemUI/SystemUI.apk"), ApkCategory::PrivApp);
        assert_eq!(categorize_apk("system/framework/services.jar"), ApkCategory::Jar);
        assert_eq!(categorize_apk("vendor/app/TestApp/TestApp.apk"), ApkCategory::App);

        // Traversal rejected
        assert!(normalize_rel_apk_path("../../stock/framework-res.apk").is_err());
        assert!(normalize_rel_apk_path(r"C:\Windows\System32\cmd.exe").is_err());
    }

    fn write_stored_zip(path: &Path, entries: &[(&str, &[u8])]) {
        let mut f = File::create(path).unwrap();
        let mut offset = 0u32;
        let mut cd: Vec<(Vec<u8>, u32, u32, u32)> = Vec::new();
        for (name, data) in entries {
            let nb = name.as_bytes();
            let crc = 0u32; // synthetic test CRC
            let sz = data.len() as u32;
            let mut lfh = Vec::new();
            lfh.extend_from_slice(b"PK\x03\x04");
            lfh.extend_from_slice(&20u16.to_le_bytes());
            lfh.extend_from_slice(&0u16.to_le_bytes());
            lfh.extend_from_slice(&0u16.to_le_bytes()); // ZIP_STORED
            lfh.extend_from_slice(&0u16.to_le_bytes());
            lfh.extend_from_slice(&0u16.to_le_bytes());
            lfh.extend_from_slice(&crc.to_le_bytes());
            lfh.extend_from_slice(&sz.to_le_bytes());
            lfh.extend_from_slice(&sz.to_le_bytes());
            lfh.extend_from_slice(&(nb.len() as u16).to_le_bytes());
            lfh.extend_from_slice(&0u16.to_le_bytes());
            lfh.extend_from_slice(nb);
            f.write_all(&lfh).unwrap();
            f.write_all(data).unwrap();
            cd.push((nb.to_vec(), crc, sz, offset));
            offset += lfh.len() as u32 + sz;
        }
        let cd_start = offset;
        let mut cd_len = 0u32;
        for (nb, crc, sz, off) in &cd {
            let mut h = Vec::new();
            h.extend_from_slice(b"PK\x01\x02");
            h.extend_from_slice(&20u16.to_le_bytes());
            h.extend_from_slice(&20u16.to_le_bytes());
            h.extend_from_slice(&0u16.to_le_bytes());
            h.extend_from_slice(&0u16.to_le_bytes());
            h.extend_from_slice(&0u16.to_le_bytes());
            h.extend_from_slice(&0u16.to_le_bytes());
            h.extend_from_slice(&crc.to_le_bytes());
            h.extend_from_slice(&sz.to_le_bytes());
            h.extend_from_slice(&sz.to_le_bytes());
            h.extend_from_slice(&(nb.len() as u16).to_le_bytes());
            h.extend_from_slice(&0u16.to_le_bytes());
            h.extend_from_slice(&0u16.to_le_bytes());
            h.extend_from_slice(&0u16.to_le_bytes());
            h.extend_from_slice(&0u16.to_le_bytes());
            h.extend_from_slice(&0u32.to_le_bytes());
            h.extend_from_slice(&off.to_le_bytes());
            h.extend_from_slice(nb);
            f.write_all(&h).unwrap();
            cd_len += h.len() as u32;
        }
        let mut eocd = Vec::new();
        eocd.extend_from_slice(b"PK\x05\x06");
        eocd.extend_from_slice(&0u16.to_le_bytes());
        eocd.extend_from_slice(&0u16.to_le_bytes());
        eocd.extend_from_slice(&(cd.len() as u16).to_le_bytes());
        eocd.extend_from_slice(&(cd.len() as u16).to_le_bytes());
        eocd.extend_from_slice(&cd_len.to_le_bytes());
        eocd.extend_from_slice(&cd_start.to_le_bytes());
        eocd.extend_from_slice(&0u16.to_le_bytes());
        f.write_all(&eocd).unwrap();
    }

    #[test]
    fn jar_4byte_dex_alignment_detects_repairs_and_rejects_bad_magic() {
        let tmp = tempdir().unwrap();
        // "classes.dex" is 11 bytes -> 30 + 11 = 41 -> 41 % 4 == 1 (unaligned!)
        // "classes2.dex" is 12 bytes -> also unaligned when preceded by odd-length payload
        let mut dex1 = b"dex\n041\0".to_vec();
        dex1.extend_from_slice(&[1, 2, 3]); // 11 bytes total
        let mut dex2 = b"dex\n039\0".to_vec();
        dex2.extend_from_slice(&[4, 5, 6, 7]);

        let unaligned = tmp.path().join("services_unaligned.jar");
        write_stored_zip(&unaligned, &[("classes.dex", &dex1), ("classes2.dex", &dex2)]);

        let pre = inspect_jar_dex_alignment(&unaligned).unwrap();
        assert!(pre.all_dex_magic_valid);
        assert!(!pre.all_stored_dex_aligned);
        assert_eq!(pre.entries[0].data_offset, 41);
        assert!(!pre.entries[0].aligned_4);

        let aligned = tmp.path().join("services_aligned.jar");
        let post = align_jar_stored_dex_4byte(&unaligned, &aligned).unwrap();
        assert!(post.all_dex_magic_valid);
        assert!(post.all_stored_dex_aligned);
        for e in &post.entries {
            assert_eq!(e.data_offset % 4, 0, "Entry {} still unaligned: {}", e.name, e.data_offset);
            assert_eq!(e.dex_magic_valid, Some(true));
        }

        // Bad DEX magic must fail loudly
        let bad_jar = tmp.path().join("bad_magic.jar");
        write_stored_zip(&bad_jar, &[("classes.dex", b"NOTADEX!")]);
        let bad_rep = inspect_jar_dex_alignment(&bad_jar).unwrap();
        assert!(!bad_rep.all_dex_magic_valid);
        assert!(align_jar_stored_dex_4byte(&bad_jar, &tmp.path().join("out.jar")).is_err());
    }

    #[test]
    fn prunes_stale_framework_oat_and_prof_companions_and_updates_metadata() {
        let tmp = tempdir().unwrap();
        let proj = tmp.path().join("port");
        let fw = proj.join("work/partitions/system/system/framework");
        let oat64 = fw.join("oat/arm64");
        fs::create_dir_all(&oat64).unwrap();
        fs::create_dir_all(proj.join("work/config")).unwrap();

        fs::write(fw.join("services.jar"), b"jar").unwrap();
        fs::write(fw.join("services.jar.prof"), b"prof").unwrap();
        fs::write(fw.join("services.jar.bprof"), b"bprof").unwrap();
        fs::write(fw.join("services.jar.fsv_meta"), b"fsv").unwrap();
        fs::write(oat64.join("services.art"), b"art").unwrap();
        fs::write(oat64.join("services.odex"), b"odex").unwrap();
        fs::write(oat64.join("services.vdex"), b"vdex").unwrap();
        // Unrelated sibling must stay untouched
        fs::write(oat64.join("framework.odex"), b"keep").unwrap();

        fs::write(
            proj.join("work/config/system_fs_config"),
            "system/system/framework/services.jar 0 0 0644\n\
             system/system/framework/services.jar.prof 0 0 0644\n\
             system/system/framework/services.jar.bprof 0 0 0644\n\
             system/system/framework/services.jar.fsv_meta 0 0 0644\n\
             system/system/framework/oat/arm64/services.art 0 0 0644\n\
             system/system/framework/oat/arm64/services.odex 0 0 0644\n\
             system/system/framework/oat/arm64/services.vdex 0 0 0644\n\
             system/system/framework/oat/arm64/framework.odex 0 0 0644\n",
        )
        .unwrap();
        fs::write(
            proj.join("work/config/system_file_contexts"),
            "/system/system/framework/services\\.jar u:object_r:system_file:s0\n\
             /system/system/framework/services\\.jar\\.prof u:object_r:system_file:s0\n\
             /system/system/framework/oat/arm64/services\\.odex u:object_r:system_file:s0\n\
             /system/system/framework/oat/arm64/framework\\.odex u:object_r:system_file:s0\n",
        )
        .unwrap();

        let backup = proj.join("_backups/fw");
        let rep = prune_stale_framework_companions(
            &proj,
            "system",
            "system/system/framework/services.jar",
            &backup,
        )
        .unwrap();

        assert_eq!(rep.removed_files.len(), 6);
        assert_eq!(rep.backed_up_files.len(), 6);
        assert_eq!(rep.pruned_fs_config_entries, 6);
        assert_eq!(rep.pruned_file_contexts_entries, 2);
        assert!(!fw.join("services.jar.prof").exists());
        assert!(!fw.join("services.jar.bprof").exists());
        assert!(!fw.join("services.jar.fsv_meta").exists());
        assert!(!oat64.join("services.odex").exists());
        assert!(oat64.join("framework.odex").is_file());
        assert!(backup.join("system/system/framework/services.jar.prof").is_file());
        assert!(backup.join("system/system/framework/oat/arm64/services.odex").is_file());

        let new_fs = fs::read_to_string(proj.join("work/config/system_fs_config")).unwrap();
        assert!(new_fs.contains("services.jar 0 0 0644"));
        assert!(new_fs.contains("framework.odex 0 0 0644"));
        assert!(!new_fs.contains("services.jar.prof"));
        assert!(!new_fs.contains("services.odex"));

        let new_fc = fs::read_to_string(proj.join("work/config/system_file_contexts")).unwrap();
        assert!(new_fc.contains("services\\.jar "));
        assert!(new_fc.contains("framework\\.odex"));
        assert!(!new_fc.contains("services\\.jar\\.prof"));
        assert!(!new_fc.contains("services\\.odex"));
    }

    #[test]
    fn inspects_and_aligns_jar_with_bit3_data_descriptor_zeroed_local_sizes() {
        let tmp = tempdir().unwrap();
        let dd_jar = tmp.path().join("framework_dd.jar");

        // Build a synthetic JAR mimicking Android 16 framework.jar:
        // Entry 1: META-INF/MANIFEST.MF (bit 3 data descriptor set, local header sizes = 0)
        // Entry 2: classes.dex (ZIP_STORED, bit 3 set, local header sizes = 0, unaligned offset, valid dex\n041\0 magic)
        let manifest_data = b"Manifest-Version: 1.0\r\n";
        let mut dex_data = b"dex\n041\0".to_vec();
        dex_data.extend_from_slice(&[0x11u8; 64]);

        let mut buf: Vec<u8> = Vec::new();
        let entries_spec: &[(&[u8], &[u8])] = &[
            (b"META-INF/MANIFEST.MF", manifest_data),
            (b"classes.dex", &dex_data),
        ];
        let mut cd_meta: Vec<(&[u8], u32, u32)> = Vec::new(); // (name, lfh_off, size)

        for (name, data) in entries_spec {
            let lfh_off = buf.len() as u32;
            buf.extend_from_slice(b"PK\x03\x04");
            buf.extend_from_slice(&20u16.to_le_bytes()); // version needed
            buf.extend_from_slice(&0x0008u16.to_le_bytes()); // bit 3: data descriptor!
            buf.extend_from_slice(&0u16.to_le_bytes()); // STORED
            buf.extend_from_slice(&0u16.to_le_bytes()); // mod time
            buf.extend_from_slice(&0u16.to_le_bytes()); // mod date
            buf.extend_from_slice(&0u32.to_le_bytes()); // crc32 = 0 in LFH
            buf.extend_from_slice(&0u32.to_le_bytes()); // comp_size = 0 in LFH
            buf.extend_from_slice(&0u32.to_le_bytes()); // uncomp_size = 0 in LFH
            buf.extend_from_slice(&(name.len() as u16).to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes()); // extra len
            buf.extend_from_slice(name);
            buf.extend_from_slice(data);
            // Trailing 16-byte Data Descriptor (PK\x07\x08 + crc + comp + uncomp)
            buf.extend_from_slice(b"PK\x07\x08");
            buf.extend_from_slice(&0u32.to_le_bytes());
            buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
            buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
            cd_meta.push((name, lfh_off, data.len() as u32));
        }

        let cd_offset = buf.len() as u32;
        for (name, lfh_off, sz) in &cd_meta {
            buf.extend_from_slice(b"PK\x01\x02");
            buf.extend_from_slice(&20u16.to_le_bytes());
            buf.extend_from_slice(&20u16.to_le_bytes());
            buf.extend_from_slice(&0x0008u16.to_le_bytes()); // bit 3 set
            buf.extend_from_slice(&0u16.to_le_bytes()); // STORED
            buf.extend_from_slice(&0u16.to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes()); // crc
            buf.extend_from_slice(&sz.to_le_bytes()); // true size in Central Directory!
            buf.extend_from_slice(&sz.to_le_bytes());
            buf.extend_from_slice(&(name.len() as u16).to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes());
            buf.extend_from_slice(&lfh_off.to_le_bytes());
            buf.extend_from_slice(name);
        }
        let cd_size = (buf.len() as u32) - cd_offset;

        buf.extend_from_slice(b"PK\x05\x06");
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&(cd_meta.len() as u16).to_le_bytes());
        buf.extend_from_slice(&(cd_meta.len() as u16).to_le_bytes());
        buf.extend_from_slice(&cd_size.to_le_bytes());
        buf.extend_from_slice(&cd_offset.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        fs::write(&dd_jar, &buf).unwrap();

        let pre = inspect_jar_dex_alignment(&dd_jar).unwrap();
        assert_eq!(pre.entries.len(), 1);
        assert_eq!(pre.entries[0].name, "classes.dex");
        assert_eq!(pre.entries[0].uncompressed_size, dex_data.len() as u64);
        assert_eq!(pre.entries[0].dex_magic_valid, Some(true));
        assert_eq!(pre.entries[0].dex_version.as_deref(), Some("041"));

        let aligned_jar = tmp.path().join("framework_dd_aligned.jar");
        let post = align_jar_stored_dex_4byte(&dd_jar, &aligned_jar).unwrap();
        assert!(post.all_stored_dex_aligned);
        assert!(post.all_dex_magic_valid);
        assert_eq!(post.entries[0].data_offset % 4, 0);
    }
}

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, watch};

use crate::bin_manager::{BinManager, LogLine};
use crate::error::{TsuError, TsuResult};
use crate::project_manager::{is_protected_backup_path, validate_filename, ProjectManager};

pub const VBMETA_FLAGS_OFFSET: usize = 0x7B;
pub const VBMETA_FLAGS_U32_OFFSET: usize = 0x78;
pub const AVB_FLAG_HASHTREE_DISABLED: u8 = 0x01;
pub const AVB_FLAG_VERIFICATION_DISABLED: u8 = 0x02;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootUnpackResult {
    pub boot_image: String,
    pub work_dir: PathBuf,
    pub components: Vec<String>,
    pub header_text: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FstabRow {
    pub line_index: usize,
    pub raw_line: String,
    pub is_entry: bool,
    pub src: String,
    pub mount_point: String,
    pub fs_type: String,
    pub mount_flags: String,
    pub fs_mgr_flags: String,
    pub has_avb: bool,
    pub avb_flags: Vec<String>,
    pub encryption_flag: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FstabToggleEdit {
    pub line_index: usize,
    pub disable_avb: Option<bool>,
    pub disable_encryption: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VbmetaInfo {
    pub path: PathBuf,
    pub magic: String,
    pub avb_major: u32,
    pub avb_minor: u32,
    pub flags_raw: u32,
    pub flags_byte_0x7b: u8,
    pub hashtree_disabled: bool,
    pub verification_disabled: bool,
    pub release_string: String,
}

pub async fn unpack_boot(
    bin_mgr: &BinManager,
    pm: &ProjectManager,
    slug: &str,
    boot_image_name: &str,
    log_tx: Option<mpsc::UnboundedSender<LogLine>>,
    cancel: Option<watch::Receiver<bool>>,
) -> TsuResult<BootUnpackResult> {
    validate_filename(boot_image_name)?;
    let dir = pm.project_dir(slug)?;
    let img_path = locate_boot_image(&dir, boot_image_name)?;
    let stem = Path::new(boot_image_name)
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| boot_image_name.to_string());
    let work_dir = dir.join("work/boot").join(&stem);
    if work_dir.exists() {
        fs::remove_dir_all(&work_dir)?;
    }
    fs::create_dir_all(&work_dir)?;

    let args = vec![
        OsString::from("unpack"),
        OsString::from("-h"),
        img_path.into_os_string(),
    ];
    let out = bin_mgr
        .run_command("magiskboot.exe", &args, Some(&work_dir), log_tx, cancel)
        .await?;
    if out.exit_code != 0 && out.exit_code != 2 {
        return Err(TsuError::ProcessFailed {
            binary: "magiskboot.exe".to_string(),
            exit_code: out.exit_code,
            stderr: out.stderr,
        });
    }

    let mut components = Vec::new();
    for entry in fs::read_dir(&work_dir)? {
        let entry = entry?;
        if entry.path().is_file() {
            components.push(entry.file_name().to_string_lossy().to_string());
        }
    }
    components.sort();
    let header_text = fs::read_to_string(work_dir.join("header")).ok();

    Ok(BootUnpackResult {
        boot_image: boot_image_name.to_string(),
        work_dir,
        components,
        header_text,
    })
}

pub async fn repack_boot(
    bin_mgr: &BinManager,
    pm: &ProjectManager,
    slug: &str,
    boot_image_name: &str,
    log_tx: Option<mpsc::UnboundedSender<LogLine>>,
    cancel: Option<watch::Receiver<bool>>,
) -> TsuResult<PathBuf> {
    validate_filename(boot_image_name)?;
    let dir = pm.project_dir(slug)?;
    let orig_img = locate_boot_image(&dir, boot_image_name)?;
    let stem = Path::new(boot_image_name)
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| boot_image_name.to_string());
    let work_dir = dir.join("work/boot").join(&stem);
    if !work_dir.is_dir() {
        return Err(TsuError::InvalidArgument(format!(
            "Boot image '{boot_image_name}' has not been unpacked into work/boot/{stem}"
        )));
    }
    let ts = Utc::now().format("%Y%m%d_%H%M%S");
    let out_img = dir.join("out").join(format!("{stem}_repacked_{ts}.img"));
    let args = vec![
        OsString::from("repack"),
        orig_img.into_os_string(),
        out_img.clone().into_os_string(),
    ];
    let out = bin_mgr
        .run_command("magiskboot.exe", &args, Some(&work_dir), log_tx, cancel)
        .await?;
    if out.exit_code != 0 {
        return Err(TsuError::ProcessFailed {
            binary: "magiskboot.exe".to_string(),
            exit_code: out.exit_code,
            stderr: out.stderr,
        });
    }
    Ok(out_img)
}

fn locate_boot_image(project_dir: &Path, name: &str) -> TsuResult<PathBuf> {
    let work_candidate = project_dir.join("work/images").join(name);
    if work_candidate.is_file() {
        return Ok(work_candidate);
    }
    let stock_candidate = project_dir.join("stock").join(name);
    if stock_candidate.is_file() {
        return Ok(stock_candidate);
    }
    Err(TsuError::InvalidArgument(format!(
        "Image '{name}' not found in work/images/ or stock/"
    )))
}

pub fn parse_fstab(content: &str) -> Vec<FstabRow> {
    content
        .lines()
        .enumerate()
        .map(|(line_index, raw)| {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                return FstabRow {
                    line_index,
                    raw_line: raw.to_string(),
                    is_entry: false,
                    src: String::new(),
                    mount_point: String::new(),
                    fs_type: String::new(),
                    mount_flags: String::new(),
                    fs_mgr_flags: String::new(),
                    has_avb: false,
                    avb_flags: Vec::new(),
                    encryption_flag: None,
                };
            }
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if parts.len() < 5 {
                return FstabRow {
                    line_index,
                    raw_line: raw.to_string(),
                    is_entry: false,
                    src: String::new(),
                    mount_point: String::new(),
                    fs_type: String::new(),
                    mount_flags: String::new(),
                    fs_mgr_flags: String::new(),
                    has_avb: false,
                    avb_flags: Vec::new(),
                    encryption_flag: None,
                };
            }
            let fs_mgr_flags = parts[4].to_string();
            let mut avb_flags = Vec::new();
            let mut encryption_flag = None;
            for tok in fs_mgr_flags.split(',') {
                let t = tok.trim();
                if t == "avb" || t.starts_with("avb=") || t.starts_with("avb_keys=") {
                    avb_flags.push(t.to_string());
                } else if t.starts_with("fileencryption") || t.starts_with("forceencrypt") {
                    encryption_flag = Some(t.to_string());
                }
            }
            FstabRow {
                line_index,
                raw_line: raw.to_string(),
                is_entry: true,
                src: parts[0].to_string(),
                mount_point: parts[1].to_string(),
                fs_type: parts[2].to_string(),
                mount_flags: parts[3].to_string(),
                fs_mgr_flags,
                has_avb: !avb_flags.is_empty(),
                avb_flags,
                encryption_flag,
            }
        })
        .collect()
}

pub fn apply_fstab_edits(content: &str, edits: &[FstabToggleEdit]) -> String {
    let trailing_newline = content.ends_with('\n');
    let mut lines: Vec<String> = content.lines().map(|l| l.to_string()).collect();

    for edit in edits {
        let Some(line) = lines.get(edit.line_index) else {
            continue;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.len() < 5 {
            continue;
        }
        let mut flags: Vec<String> = parts[4].split(',').map(|s| s.to_string()).collect();
        let mut changed = false;

        if let Some(true) = edit.disable_avb {
            let before_len = flags.len();
            flags.retain(|f| f != "avb" && !f.starts_with("avb=") && !f.starts_with("avb_keys="));
            if flags.len() != before_len {
                changed = true;
            }
        }
        if let Some(true) = edit.disable_encryption {
            let before_len = flags.len();
            flags.retain(|f| !f.starts_with("fileencryption") && !f.starts_with("forceencrypt"));
            if flags.len() != before_len {
                changed = true;
            }
        }

        if changed {
            let new_mgr = if flags.is_empty() {
                "defaults".to_string()
            } else {
                flags.join(",")
            };
            lines[edit.line_index] = format!(
                "{}\t{}\t{}\t{}\t{}",
                parts[0], parts[1], parts[2], parts[3], new_mgr
            );
        }
    }

    let mut out = lines.join("\n");
    if trailing_newline {
        out.push('\n');
    }
    out
}

pub fn inspect_vbmeta(path: &Path) -> TsuResult<VbmetaInfo> {
    let mut file = File::open(path)?;
    let mut header = [0u8; 256];
    let n = file.read(&mut header)?;
    if n < 0x80 {
        return Err(TsuError::InvalidImage(format!(
            "vbmeta image too small ({n} bytes): {}",
            path.display()
        )));
    }
    if &header[0..4] != b"AVB0" {
        return Err(TsuError::InvalidImage(format!(
            "Missing AVB0 magic in {}",
            path.display()
        )));
    }

    let avb_major = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
    let avb_minor = u32::from_be_bytes([header[8], header[9], header[10], header[11]]);
    let flags_raw = u32::from_be_bytes([
        header[VBMETA_FLAGS_U32_OFFSET],
        header[VBMETA_FLAGS_U32_OFFSET + 1],
        header[VBMETA_FLAGS_U32_OFFSET + 2],
        header[VBMETA_FLAGS_U32_OFFSET + 3],
    ]);
    let flags_byte_0x7b = header[VBMETA_FLAGS_OFFSET];
    let release_raw = &header[0x80..n.min(0xB0)];
    let release_string = release_raw
        .split(|b| *b == 0)
        .next()
        .map(|s| String::from_utf8_lossy(s).to_string())
        .unwrap_or_default();

    // Ensure seek position unaffected by inspection
    let _ = file.seek(SeekFrom::Start(0));

    Ok(VbmetaInfo {
        path: path.to_path_buf(),
        magic: "AVB0".to_string(),
        avb_major,
        avb_minor,
        flags_raw,
        flags_byte_0x7b,
        hashtree_disabled: (flags_byte_0x7b & AVB_FLAG_HASHTREE_DISABLED) != 0,
        verification_disabled: (flags_byte_0x7b & AVB_FLAG_VERIFICATION_DISABLED) != 0,
        release_string,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VbmetaBundleEntry {
    pub source_path: PathBuf,
    pub output_path: PathBuf,
    pub flags_byte_0x7b: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VbmetaBundlePatchResult {
    pub vendor_modified_detected: bool,
    pub patched: Vec<VbmetaBundleEntry>,
    pub skipped: Vec<String>,
}

pub fn patch_vbmeta_named_copy(
    src_path: &Path,
    out_dir: &Path,
    out_filename: &str,
    disable_hashtree: bool,
    disable_verification: bool,
) -> TsuResult<PathBuf> {
    validate_filename(out_filename)?;
    if is_protected_backup_path(out_dir) {
        return Err(TsuError::PathSandboxViolation(format!(
            "Refusing to write {out_filename} into stock/ or read-only backup root"
        )));
    }
    let _info = inspect_vbmeta(src_path)?;
    fs::create_dir_all(out_dir)?;
    let out_path = out_dir.join(out_filename);
    let mut data = fs::read(src_path)?;
    if data.len() <= VBMETA_FLAGS_OFFSET {
        return Err(TsuError::InvalidImage("vbmeta data too short".to_string()));
    }
    let mut flags = data[VBMETA_FLAGS_OFFSET];
    if disable_hashtree {
        flags |= AVB_FLAG_HASHTREE_DISABLED;
    } else {
        flags &= !AVB_FLAG_HASHTREE_DISABLED;
    }
    if disable_verification {
        flags |= AVB_FLAG_VERIFICATION_DISABLED;
    } else {
        flags &= !AVB_FLAG_VERIFICATION_DISABLED;
    }
    data[VBMETA_FLAGS_OFFSET] = flags;
    fs::write(&out_path, data)?;
    Ok(out_path)
}

pub fn patch_vbmeta_copy(
    src_path: &Path,
    out_dir: &Path,
    disable_hashtree: bool,
    disable_verification: bool,
) -> TsuResult<PathBuf> {
    patch_vbmeta_named_copy(
        src_path,
        out_dir,
        "vbmeta_patched.img",
        disable_hashtree,
        disable_verification,
    )
}

/// Detects whether a project has a modified/unpacked `vendor` partition (in `out/` or `work/partitions/`).
pub fn detect_vendor_partition_modified(project_dir: &Path) -> bool {
    let out_dir = project_dir.join("out");
    if let Ok(rd) = fs::read_dir(&out_dir) {
        for entry in rd.filter_map(|e| e.ok()) {
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if name.starts_with("vendor") && name.ends_with(".img") && entry.path().is_file() {
                return true;
            }
        }
    }
    for sub in ["work/partitions/vendor", "work/partitions/vendor_a"] {
        if project_dir.join(sub).is_dir() {
            return true;
        }
    }
    false
}

/// Copy-only AVB patch bundle: patches `stock/vbmeta.img` -> `out/vbmeta_patched.img`,
/// `stock/vbmeta_system.img` -> `out/vbmeta_system_patched.img`, and whenever `vendor_modified`
/// is true (or auto-detected from `out/vendor*.img` / `work/partitions/vendor*`) and
/// `stock/vbmeta_vendor.img` exists, generates `out/vbmeta_vendor_patched.img`.
/// Stock originals are never modified.
pub fn patch_project_vbmeta_bundle(
    project_dir: &Path,
    vendor_modified: bool,
    disable_hashtree: bool,
    disable_verification: bool,
) -> TsuResult<VbmetaBundlePatchResult> {
    let out_dir = project_dir.join("out");
    let effective_vendor_mod = vendor_modified || detect_vendor_partition_modified(project_dir);
    let mut patched = Vec::new();
    let mut skipped = Vec::new();

    let mut targets: Vec<(&str, &str)> = vec![
        ("vbmeta.img", "vbmeta_patched.img"),
        ("vbmeta_system.img", "vbmeta_system_patched.img"),
    ];
    if effective_vendor_mod {
        targets.push(("vbmeta_vendor.img", "vbmeta_vendor_patched.img"));
    } else {
        skipped.push("vbmeta_vendor.img (vendor partition not modified)".to_string());
    }

    for (src_name, dst_name) in targets {
        let stock_src = project_dir.join("stock").join(src_name);
        let work_src = project_dir.join("work/images").join(src_name);
        let src = if stock_src.is_file() {
            stock_src
        } else if work_src.is_file() {
            work_src
        } else {
            skipped.push(format!("{src_name} (not present in stock/ or work/images/)"));
            continue;
        };

        let out_path = patch_vbmeta_named_copy(
            &src,
            &out_dir,
            dst_name,
            disable_hashtree,
            disable_verification,
        )?;
        let info = inspect_vbmeta(&out_path)?;
        patched.push(VbmetaBundleEntry {
            source_path: src,
            output_path: out_path,
            flags_byte_0x7b: info.flags_byte_0x7b,
        });
    }

    Ok(VbmetaBundlePatchResult {
        vendor_modified_detected: effective_vendor_mod,
        patched,
        skipped,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn fstab_parse_and_selective_edit() {
        let sample = "# comment\n\
system /system erofs ro wait,avb=vbmeta_system,logical,first_stage_mount\n\
/dev/block/by-name/userdata /data f2fs noatime wait,fileencryption=aes-256-xts:aes-256-cts,check\n\
/dev/block/by-name/misc /misc emmc defaults defaults\n";

        let rows = parse_fstab(sample);
        assert_eq!(rows.len(), 4);
        assert!(!rows[0].is_entry);
        assert!(rows[1].has_avb);
        assert_eq!(rows[1].avb_flags, vec!["avb=vbmeta_system"]);
        assert_eq!(
            rows[2].encryption_flag.as_deref(),
            Some("fileencryption=aes-256-xts:aes-256-cts")
        );

        let edited = apply_fstab_edits(
            sample,
            &[FstabToggleEdit {
                line_index: 2,
                disable_avb: None,
                disable_encryption: Some(true),
            }],
        );
        let edited_lines: Vec<&str> = edited.lines().collect();
        // Untouched rows preserved verbatim
        assert_eq!(edited_lines[0], "# comment");
        assert!(edited_lines[1].contains("avb=vbmeta_system"));
        assert!(!edited_lines[2].contains("fileencryption"));
        assert!(edited_lines[2].contains("wait,check"));
        assert_eq!(edited_lines[3], "/dev/block/by-name/misc /misc emmc defaults defaults");
    }

    #[test]
    fn vbmeta_inspect_and_copy_only_patch() {
        let tmp = tempdir().unwrap();
        let stock_dir = tmp.path().join("stock");
        let out_dir = tmp.path().join("out");
        fs::create_dir_all(&stock_dir).unwrap();
        let src = stock_dir.join("vbmeta.img");
        let mut buf = vec![0u8; 256];
        buf[0..4].copy_from_slice(b"AVB0");
        buf[7] = 1; // major 1
        buf[VBMETA_FLAGS_OFFSET] = 0x00;
        buf[0x80..0x89].copy_from_slice(b"avbtool 1");
        fs::write(&src, &buf).unwrap();

        let info = inspect_vbmeta(&src).unwrap();
        assert_eq!(info.magic, "AVB0");
        assert_eq!(info.flags_byte_0x7b, 0x00);
        assert!(!info.verification_disabled);

        // Must refuse writing into stock/
        assert!(patch_vbmeta_copy(&src, &stock_dir, true, true).is_err());

        // Copy-only patch into out/
        let patched = patch_vbmeta_copy(&src, &out_dir, true, true).unwrap();
        assert_eq!(patched.file_name().unwrap(), "vbmeta_patched.img");
        let patched_info = inspect_vbmeta(&patched).unwrap();
        assert!(patched_info.hashtree_disabled);
        assert!(patched_info.verification_disabled);
        assert_eq!(patched_info.flags_byte_0x7b, 0x03);
        // Original stock untouched
        assert_eq!(inspect_vbmeta(&src).unwrap().flags_byte_0x7b, 0x00);
    }

    #[test]
    fn vbmeta_bundle_auto_patches_vbmeta_vendor_when_vendor_modified() {
        let tmp = tempdir().unwrap();
        let proj = tmp.path().join("port_proj");
        let stock = proj.join("stock");
        fs::create_dir_all(&stock).unwrap();

        let make_avb = || {
            let mut buf = vec![0u8; 256];
            buf[0..4].copy_from_slice(b"AVB0");
            buf[7] = 1;
            buf[VBMETA_FLAGS_OFFSET] = 0x00;
            buf
        };
        fs::write(stock.join("vbmeta.img"), make_avb()).unwrap();
        fs::write(stock.join("vbmeta_system.img"), make_avb()).unwrap();
        fs::write(stock.join("vbmeta_vendor.img"), make_avb()).unwrap();

        // Without vendor modification, vbmeta_vendor.img is skipped
        let before = patch_project_vbmeta_bundle(&proj, false, true, true).unwrap();
        assert!(!before.vendor_modified_detected);
        assert_eq!(before.patched.len(), 2);
        assert!(!proj.join("out/vbmeta_vendor_patched.img").exists());

        // Once vendor_a is unpacked/modified, vbmeta_vendor_patched.img is auto-generated copy-only
        fs::create_dir_all(proj.join("work/partitions/vendor_a")).unwrap();
        let after = patch_project_vbmeta_bundle(&proj, false, true, true).unwrap();
        assert!(after.vendor_modified_detected);
        assert_eq!(after.patched.len(), 3);
        let vendor_out = proj.join("out/vbmeta_vendor_patched.img");
        assert!(vendor_out.is_file());
        assert_eq!(inspect_vbmeta(&vendor_out).unwrap().flags_byte_0x7b, 0x03);
        // Stock vbmeta_vendor.img remains strictly untouched
        assert_eq!(
            inspect_vbmeta(&stock.join("vbmeta_vendor.img"))
                .unwrap()
                .flags_byte_0x7b,
            0x00
        );
    }
}

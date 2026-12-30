use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::{mpsc, watch};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use crate::bin_manager::LogLine;
use crate::error::{TsuError, TsuResult};
use crate::metadata::{parse_file_contexts, parse_fs_config, validate_partition_metadata};
use crate::project_manager::{validate_filename, ProjectManager};
use crate::unpack_repack::{inspect_image, ImageKind};

pub const DEFAULT_BLOCK_BASE: &str = "/dev/block/bootdevice/by-name";
/// Legacy TWRP `fuse_sideload` signed 32-bit archive cap (`2 GiB - 1`).
pub const MAX_ZIP32_BYTES: u64 = 0x7FFF_FFFF;
/// Safe backup directory outside `/system/etc/init/` and `/vendor/etc/init/`
/// so Android `init` never parses `.orig` backups as active `.rc` scripts.
pub const INIT_ORIG_BACKUP_DIR: &str = "/data/backup_apks/init_orig";
const STREAM_BUF_SIZE: usize = 256 * 1024;
const PROGRESS_LOG_INTERVAL: u64 = 64 * 1024 * 1024;

/// Returns a safe shell snippet that moves an `.rc` backup strictly outside
/// `/system/etc/init/` and `/vendor/etc/init/` before disabling or editing it.
pub fn backup_init_rc_snippet(rc_path: &str) -> String {
    let base = rc_path.rsplit('/').next().unwrap_or(rc_path);
    format!(
        "mkdir -p \"{INIT_ORIG_BACKUP_DIR}\"\n[ -f \"{rc_path}\" ] && cp -a \"{rc_path}\" \"{INIT_ORIG_BACKUP_DIR}/{base}.orig\"\n"
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlashableZipConfig {
    /// Output zip filename (e.g. `tsu_j4_port.zip`). Extension `.zip` appended if omitted.
    pub zip_name: String,
    /// Partition/image names to include (e.g. `["boot.img", "vendor.img", "system.img"]`).
    pub partitions: Vec<String>,
    /// Display banner/title printed in TWRP/OrangeFox.
    pub rom_name: Option<String>,
    /// Author / version string displayed in recovery UI.
    pub version_str: Option<String>,
    /// Optional `ro.product.device` assert codename (blank/None omits assert).
    pub device_assert: Option<String>,
    /// Block device base path (defaults to `/dev/block/bootdevice/by-name`).
    pub block_base: Option<String>,
    /// Include cache/dalvik wipe reminder note in `updater-script`.
    #[serde(default = "default_true")]
    pub wipe_note: bool,
    /// When true, validates and previews without writing the `.zip` archive.
    #[serde(default = "default_true")]
    pub dry_run: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZipCandidateImage {
    pub filename: String,
    pub partition_name: String,
    pub source_folder: String,
    pub path: PathBuf,
    pub size_bytes: u64,
    pub kind: String,
    pub valid: bool,
    pub warning: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZipPlannedEntry {
    pub archive_path: String,
    pub source_path: Option<PathBuf>,
    pub source_folder: String,
    pub size_bytes: u64,
    pub compression: String,
    pub permissions: String,
    pub kind: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZipValidationReport {
    pub valid: bool,
    pub images: Vec<ZipCandidateImage>,
    pub warnings: Vec<String>,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlashableZipResult {
    pub project: String,
    pub dry_run: bool,
    pub output_zip: Option<PathBuf>,
    pub sha256_path: Option<PathBuf>,
    pub sha256: Option<String>,
    pub estimated_size_bytes: u64,
    pub planned_entries: Vec<ZipPlannedEntry>,
    pub updater_script: String,
    pub warnings: Vec<String>,
}

fn normalize_zip_name(raw: &str) -> TsuResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(TsuError::InvalidArgument("Output zip filename cannot be empty".to_string()));
    }
    let with_ext = if trimmed.to_ascii_lowercase().ends_with(".zip") {
        trimmed.to_string()
    } else {
        format!("{trimmed}.zip")
    };
    validate_filename(&with_ext)?;
    Ok(with_ext)
}

fn normalize_block_base(raw: Option<&str>) -> TsuResult<String> {
    let base = raw.unwrap_or(DEFAULT_BLOCK_BASE).trim().trim_end_matches('/');
    if base.is_empty() || !base.starts_with('/') || base.contains("..") || base.contains('\n') || base.contains('\r') || base.contains('"') || base.contains(';') {
        return Err(TsuError::InvalidArgument(format!(
            "Invalid block device base path: '{base}'"
        )));
    }
    Ok(base.to_string())
}

fn normalize_slashes(path: &Path) -> PathBuf {
    PathBuf::from(path.to_string_lossy().replace('\\', "/"))
}

fn sanitize_edify_text(raw: &str) -> String {
    raw.replace(['\r', '\n', '"', '\\'], " ").trim().to_string()
}

fn partition_name_from_img(filename: &str) -> String {
    let lower = filename.to_ascii_lowercase();
    if let Some(stem) = lower.strip_suffix(".raw.img") {
        stem.to_string()
    } else if let Some(stem) = lower.strip_suffix(".img") {
        stem.to_string()
    } else if let Some(stem) = lower.strip_suffix(".bin") {
        stem.to_string()
    } else {
        lower
    }
}

/// Discovers candidate flashable images in `out/` (preferred) and `work/images/`.
pub fn list_zip_candidate_images(pm: &ProjectManager, slug: &str) -> TsuResult<Vec<ZipCandidateImage>> {
    let dir = pm.project_dir(slug)?;
    let mut by_part = std::collections::BTreeMap::<String, ZipCandidateImage>::new();

    // Scan work/images first, then out/ so repacked out/ images override work/images/.
    for (label, sub) in [("work/images", "work/images"), ("out", "out")] {
        let folder = dir.join(sub);
        let Ok(rd) = fs::read_dir(&folder) else {
            continue;
        };
        for entry in rd.filter_map(|e| e.ok()) {
            let p = entry.path();
            if !p.is_file() {
                continue;
            }
            let filename = entry.file_name().to_string_lossy().to_string();
            let low = filename.to_ascii_lowercase();
            if !low.ends_with(".img") && !low.ends_with(".bin") {
                continue;
            }
            if low.ends_with(".raw.img") {
                continue;
            }
            let size_bytes = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
            let info = inspect_image(&p).ok();
            let kind_enum = info.as_ref().map(|i| i.kind).unwrap_or(ImageKind::RawUnknown);
            let kind = format!("{kind_enum:?}");
            let (valid, warning) = if size_bytes == 0 {
                (false, Some("File is 0 bytes".to_string()))
            } else if kind_enum == ImageKind::Lz4Image || low.ends_with(".lz4") {
                (false, Some("Still LZ4 compressed (04 22 4D 18); decompress first".to_string()))
            } else {
                (true, None)
            };

            let partition_name = partition_name_from_img(&filename);
            by_part.insert(
                partition_name.clone(),
                ZipCandidateImage {
                    filename,
                    partition_name,
                    source_folder: label.to_string(),
                    path: normalize_slashes(&p),
                    size_bytes,
                    kind,
                    valid,
                    warning,
                },
            );
        }
    }

    Ok(by_part.into_values().collect())
}

fn resolve_selected_image(project_dir: &Path, name: &str) -> TsuResult<(String, PathBuf, String)> {
    validate_filename(name)?;
    let filename = if name.contains('.') {
        name.to_string()
    } else {
        format!("{name}.img")
    };
    let out_candidate = project_dir.join("out").join(&filename);
    if out_candidate.is_file() {
        return Ok((filename, normalize_slashes(&out_candidate), "out".to_string()));
    }
    let work_candidate = project_dir.join("work").join("images").join(&filename);
    if work_candidate.is_file() {
        return Ok((
            filename,
            normalize_slashes(&work_candidate),
            "work/images".to_string(),
        ));
    }
    Err(TsuError::InvalidArgument(format!(
        "Image '{filename}' not found in out/ or work/images/"
    )))
}

/// Validates every requested image input before packaging into a flashable `.zip`.
pub fn validate_zip_inputs(
    project_dir: &Path,
    partitions: &[String],
) -> TsuResult<ZipValidationReport> {
    if partitions.is_empty() {
        return Err(TsuError::InvalidArgument(
            "Select at least one partition image to build a flashable zip".to_string(),
        ));
    }

    let mut images = Vec::new();
    let mut warnings = Vec::new();
    let mut errors = Vec::new();

    for req in partitions {
        let trimmed = req.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (filename, path, source_folder) = match resolve_selected_image(project_dir, trimmed) {
            Ok(v) => v,
            Err(e) => {
                errors.push(e.to_string());
                continue;
            }
        };

        let size_bytes = fs::metadata(&path)?.len();
        let info = inspect_image(&path)?;
        let part_name = partition_name_from_img(&filename);
        let mut valid = true;
        let mut warning = None;

        if size_bytes == 0 {
            valid = false;
            let msg = format!("{filename}: file is 0 bytes");
            errors.push(msg.clone());
            warning = Some(msg);
        } else if info.kind == ImageKind::Lz4Image || filename.to_ascii_lowercase().ends_with(".lz4") {
            valid = false;
            let msg = format!(
                "{filename}: still LZ4 compressed (magic 04 22 4D 18); decompress before packaging"
            );
            errors.push(msg.clone());
            warning = Some(msg);
        }

        // Check metadata completeness if partition is unpacked in work/partitions/<part>
        let part_dir = project_dir.join("work/partitions").join(&part_name);
        if valid && part_dir.is_dir() {
            let fs_cfg_path = project_dir.join("work/config").join(format!("{part_name}_fs_config"));
            let fc_path = project_dir.join("work/config").join(format!("{part_name}_file_contexts"));
            let fs_entries = fs_cfg_path
                .is_file()
                .then(|| fs::read_to_string(&fs_cfg_path).ok().and_then(|t| parse_fs_config(&t).ok()))
                .flatten()
                .unwrap_or_default();
            let fc_entries = fc_path
                .is_file()
                .then(|| fs::read_to_string(&fc_path).ok().and_then(|t| parse_file_contexts(&t).ok()))
                .flatten()
                .unwrap_or_default();

            if let Ok(rep) = validate_partition_metadata(&part_name, &part_dir, &fs_entries, &fc_entries) {
                if !rep.is_complete {
                    warnings.push(format!(
                        "{part_name}: unpacked metadata incomplete ({} missing fs_config, {} missing file_contexts) — ensure you repacked after edits",
                        rep.missing_fs_config.len(),
                        rep.missing_file_contexts.len()
                    ));
                }
            }
            if source_folder == "work/images" {
                warnings.push(format!(
                    "{part_name}: using work/images/{filename} while work/partitions/{part_name}/ exists — repack to out/ first if you made edits"
                ));
            }
        }

        images.push(ZipCandidateImage {
            filename,
            partition_name: part_name,
            source_folder,
            path,
            size_bytes,
            kind: format!("{:?}", info.kind),
            valid,
            warning,
        });
    }

    if images.is_empty() && errors.is_empty() {
        errors.push("No valid partition images selected".to_string());
    }

    Ok(ZipValidationReport {
        valid: errors.is_empty(),
        images,
        warnings,
        errors,
    })
}

/// Generates a clean Edify `META-INF/com/google/android/updater-script` with strict Unix `\n` (LF) endings.
pub fn generate_updater_script(
    config: &FlashableZipConfig,
    images: &[ZipCandidateImage],
) -> TsuResult<String> {
    let block_base = normalize_block_base(config.block_base.as_deref())?;
    let rom_name = sanitize_edify_text(
        config
            .rom_name
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("TSU Custom ROM"),
    );
    let version_str = sanitize_edify_text(
        config
            .version_str
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(env!("CARGO_PKG_VERSION")),
    );

    let mut lines: Vec<String> = Vec::new();
    lines.push(format!(
        "# Generated by TSU Android Kitchen v{} (LF line endings)",
        env!("CARGO_PKG_VERSION")
    ));
    lines.push(format!("# Target block base: {block_base}"));
    lines.push(String::new());

    if let Some(codename) = config.device_assert.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let safe_code = sanitize_edify_text(codename);
        lines.push(format!(
            "assert(getprop(\"ro.product.device\") == \"{safe_code}\" || getprop(\"ro.build.product\") == \"{safe_code}\" || abort(\"E3004: This package is for '{safe_code}'; incompatible device.\"));"
        ));
        lines.push(String::new());
    }

    lines.push("ui_print(\"========================================\");".to_string());
    lines.push(format!("ui_print(\"  {rom_name}\");"));
    lines.push(format!("ui_print(\"  Version: {version_str}\");"));
    lines.push("ui_print(\"  Built with TSU Android Kitchen\");".to_string());
    lines.push("ui_print(\"========================================\");".to_string());
    lines.push("set_progress(0.05);".to_string());
    lines.push(String::new());

    let count = images.len().max(1) as f32;
    for (idx, img) in images.iter().enumerate() {
        let target = format!("{block_base}/{}", img.partition_name);
        lines.push(format!("ui_print(\"Flashing {} -> {}...\");", img.filename, target));
        lines.push(format!(
            "package_extract_file(\"{}\", \"{target}\");",
            img.filename
        ));
        let prog = (0.1 + 0.8 * ((idx + 1) as f32 / count)).min(0.95);
        lines.push(format!("set_progress({prog:.2});"));
        lines.push(String::new());
    }

    if config.wipe_note {
        lines.push("ui_print(\"Note: Wipe Cache / Dalvik before rebooting if upgrading.\");".to_string());
    }
    lines.push("set_progress(1.00);".to_string());
    lines.push("ui_print(\"Done. Reboot system when ready.\");".to_string());

    Ok(lines.join("\n") + "\n")
}

/// Self-contained POSIX `sh` `META-INF/com/google/android/update-binary` runner compatible with TWRP / OrangeFox.
/// Strictly Unix LF line endings.
pub fn generate_update_binary(block_base: &str, images: &[ZipCandidateImage]) -> String {
    let mut out = String::new();
    out.push_str("#!/sbin/sh\n");
    out.push_str(&format!(
        "# TSU Android Kitchen v{} — Universal TWRP / OrangeFox update-binary runner\n",
        env!("CARGO_PKG_VERSION")
    ));
    out.push_str("# DEVICE SAFETY NOTICE: Verify every /dev/block/... partition path matches your\n");
    out.push_str("# exact device PIT/fstab before flashing. Never flash across mismatched chipsets.\n");
    out.push_str("\n");
    out.push_str("API=\"$1\"\n");
    out.push_str("OUTFD=\"$2\"\n");
    out.push_str("ZIPFILE=\"$3\"\n");
    out.push_str("\n");
    out.push_str("ui_print() {\n");
    out.push_str("  if [ -n \"$OUTFD\" ]; then\n");
    out.push_str("    echo \"ui_print $1\" > \"/proc/self/fd/$OUTFD\"\n");
    out.push_str("    echo \"ui_print\" > \"/proc/self/fd/$OUTFD\"\n");
    out.push_str("  else\n");
    out.push_str("    echo \"$1\"\n");
    out.push_str("  fi\n");
    out.push_str("}\n");
    out.push_str("\n");
    out.push_str("set_progress() {\n");
    out.push_str("  [ -n \"$OUTFD\" ] && echo \"set_progress $1\" > \"/proc/self/fd/$OUTFD\"\n");
    out.push_str("}\n");
    out.push_str("\n");
    out.push_str("abort() {\n");
    out.push_str("  ui_print \"ERROR: $1\"\n");
    out.push_str("  exit 1\n");
    out.push_str("}\n");
    out.push_str("\n");
    out.push_str("# Move .rc backups outside /system/etc/init/ and /vendor/etc/init/\n");
    out.push_str("# because Android init parses every file inside those directories.\n");
    out.push_str(&format!("INIT_ORIG_BACKUP_DIR=\"{INIT_ORIG_BACKUP_DIR}\"\n"));
    out.push_str("backup_rc_outside_init() {\n");
    out.push_str("  RC_FILE=\"$1\"\n");
    out.push_str("  [ -f \"$RC_FILE\" ] || return 0\n");
    out.push_str("  mkdir -p \"$INIT_ORIG_BACKUP_DIR\"\n");
    out.push_str("  BASE=$(basename \"$RC_FILE\")\n");
    out.push_str("  [ -f \"$INIT_ORIG_BACKUP_DIR/${BASE}.orig\" ] || cp -a \"$RC_FILE\" \"$INIT_ORIG_BACKUP_DIR/${BASE}.orig\"\n");
    out.push_str("  rm -f \"${RC_FILE}.orig\"\n");
    out.push_str("}\n");
    out.push_str("\n");
    out.push_str("flash_img() {\n");
    out.push_str("  IMG=\"$1\"\n");
    out.push_str("  DEST=\"$2\"\n");
    out.push_str("  [ -e \"$DEST\" ] || abort \"Target block device missing: $DEST\"\n");
    out.push_str("  ui_print \"Extracting $IMG -> $DEST\"\n");
    out.push_str("  unzip -p \"$ZIPFILE\" \"$IMG\" > \"$DEST\" || abort \"Failed flashing $IMG\"\n");
    out.push_str("}\n");
    out.push_str("\n");
    out.push_str("ui_print \"Starting TSU Android Kitchen installer...\"\n");
    out.push_str("set_progress 0.05\n");
    let count = images.len().max(1) as f32;
    for (idx, img) in images.iter().enumerate() {
        let target = format!("{block_base}/{}", img.partition_name);
        out.push_str(&format!("flash_img \"{}\" \"{}\"\n", img.filename, target));
        let prog = (0.1 + 0.8 * ((idx + 1) as f32 / count)).min(0.95);
        out.push_str(&format!("set_progress {prog:.2}\n"));
    }
    out.push_str("set_progress 1.00\n");
    out.push_str("ui_print \"Flashing completed cleanly.\"\n");
    out.push_str("exit 0\n");
    out
}

fn generate_android_metadata(config: &FlashableZipConfig) -> String {
    let device = config
        .device_assert
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("universal");
    format!(
        "ota-type=BLOCK\npre-device={device}\npost-timestamp={}\n",
        Utc::now().timestamp()
    )
}

fn send_zip_log(tx: &Option<mpsc::UnboundedSender<LogLine>>, stream: &str, line: impl Into<String>) {
    if let Some(sender) = tx {
        let _ = sender.send(LogLine {
            stream: stream.to_string(),
            line: line.into(),
            timestamp: Utc::now().to_rfc3339(),
        });
    }
}

/// Validates, previews (`dry_run: true`), or streams a TWRP/OrangeFox flashable `.zip` into `out/<zip_name>.zip`.
pub async fn build_flashable_zip(
    pm: &ProjectManager,
    slug: &str,
    config: FlashableZipConfig,
    log_tx: Option<mpsc::UnboundedSender<LogLine>>,
    cancel: Option<watch::Receiver<bool>>,
) -> TsuResult<FlashableZipResult> {
    let pm_clone = pm.clone();
    let slug_str = slug.to_string();

    tokio::task::spawn_blocking(move || {
        build_flashable_zip_sync(&pm_clone, &slug_str, &config, log_tx, cancel)
    })
    .await
    .map_err(|e| TsuError::InvalidArgument(format!("Join error: {e}")))?
}

pub fn build_flashable_zip_sync(
    pm: &ProjectManager,
    slug: &str,
    config: &FlashableZipConfig,
    log_tx: Option<mpsc::UnboundedSender<LogLine>>,
    cancel: Option<watch::Receiver<bool>>,
) -> TsuResult<FlashableZipResult> {
    let project_dir = pm.project_dir(slug)?;
    let zip_name = normalize_zip_name(&config.zip_name)?;
    let block_base = normalize_block_base(config.block_base.as_deref())?;

    let validation = validate_zip_inputs(&project_dir, &config.partitions)?;
    if !validation.valid {
        return Err(TsuError::InvalidImage(validation.errors.join("; ")));
    }

    let updater_script = generate_updater_script(config, &validation.images)?;
    let update_binary = generate_update_binary(&block_base, &validation.images);
    let metadata_txt = generate_android_metadata(config);

    let mut planned_entries = vec![
        ZipPlannedEntry {
            archive_path: "META-INF/com/google/android/update-binary".to_string(),
            source_path: None,
            source_folder: "generated".to_string(),
            size_bytes: update_binary.len() as u64,
            compression: "deflate".to_string(),
            permissions: "0755".to_string(),
            kind: Some("ShellRunner".to_string()),
        },
        ZipPlannedEntry {
            archive_path: "META-INF/com/google/android/updater-script".to_string(),
            source_path: None,
            source_folder: "generated".to_string(),
            size_bytes: updater_script.len() as u64,
            compression: "deflate".to_string(),
            permissions: "0644".to_string(),
            kind: Some("EdifyScript".to_string()),
        },
        ZipPlannedEntry {
            archive_path: "META-INF/com/android/metadata".to_string(),
            source_path: None,
            source_folder: "generated".to_string(),
            size_bytes: metadata_txt.len() as u64,
            compression: "deflate".to_string(),
            permissions: "0644".to_string(),
            kind: Some("Metadata".to_string()),
        },
    ];

    let mut estimated_size_bytes = update_binary.len() as u64
        + updater_script.len() as u64
        + metadata_txt.len() as u64;

    for img in &validation.images {
        estimated_size_bytes += img.size_bytes;
        planned_entries.push(ZipPlannedEntry {
            archive_path: img.filename.clone(),
            source_path: Some(normalize_slashes(&img.path)),
            source_folder: img.source_folder.clone(),
            size_bytes: img.size_bytes,
            compression: "stored".to_string(),
            permissions: "0644".to_string(),
            kind: Some(img.kind.clone()),
        });
    }

    let mut warnings = validation.warnings;
    if estimated_size_bytes > MAX_ZIP32_BYTES {
        let msg = format!(
            "Estimated archive size ({} B) exceeds pure ZIP32 / TWRP 2 GiB cap ({MAX_ZIP32_BYTES} B); compress large .img files (e.g. gzip) first",
            estimated_size_bytes
        );
        if config.dry_run {
            warnings.push(msg);
        } else {
            return Err(TsuError::InvalidImage(msg));
        }
    }

    if config.dry_run {
        return Ok(FlashableZipResult {
            project: slug.to_string(),
            dry_run: true,
            output_zip: None,
            sha256_path: None,
            sha256: None,
            estimated_size_bytes,
            planned_entries,
            updater_script,
            warnings,
        });
    }

    let out_dir = project_dir.join("out");
    fs::create_dir_all(&out_dir)?;
    let out_zip = out_dir.join(&zip_name);
    let sha_sidecar = out_dir.join(format!("{zip_name}.sha256"));

    send_zip_log(
        &log_tx,
        "sys",
        format!("Building pure ZIP32 flashable zip -> {}", out_zip.display()),
    );

    let zip_file = File::create(&out_zip)?;
    let mut writer = ZipWriter::new(zip_file);

    // 1. Write META-INF scripts (LF enforced, pure ZIP32 — large_file(false) emits zero ZIP64 headers)
    let bin_opts = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Deflated)
        .unix_permissions(0o755)
        .large_file(false);
    writer
        .start_file("META-INF/com/google/android/update-binary", bin_opts)
        .map_err(|e| TsuError::InvalidImage(format!("zip write error: {e}")))?;
    writer.write_all(update_binary.as_bytes())?;

    let script_opts = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Deflated)
        .unix_permissions(0o644)
        .large_file(false);
    writer
        .start_file("META-INF/com/google/android/updater-script", script_opts)
        .map_err(|e| TsuError::InvalidImage(format!("zip write error: {e}")))?;
    writer.write_all(updater_script.as_bytes())?;

    writer
        .start_file("META-INF/com/android/metadata", script_opts)
        .map_err(|e| TsuError::InvalidImage(format!("zip write error: {e}")))?;
    writer.write_all(metadata_txt.as_bytes())?;

    // 2. Stream partition images using Stored + pure ZIP32 (zero ZIP64 headers for TWRP compatibility)
    let img_opts = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Stored)
        .unix_permissions(0o644)
        .large_file(false);
    let mut buf = vec![0u8; STREAM_BUF_SIZE];

    for img in &validation.images {
        send_zip_log(
            &log_tx,
            "stdout",
            format!("  Adding {} ({:.1} MB, stored)...", img.filename, img.size_bytes as f64 / (1024.0 * 1024.0)),
        );
        writer
            .start_file(&img.filename, img_opts)
            .map_err(|e| TsuError::InvalidImage(format!("zip write error: {e}")))?;

        let mut src = File::open(&img.path)?;
        let mut copied: u64 = 0;
        let mut next_log = PROGRESS_LOG_INTERVAL;
        loop {
            if cancel.as_ref().map(|rx| *rx.borrow()).unwrap_or(false) {
                drop(writer);
                let _ = fs::remove_file(&out_zip);
                return Err(TsuError::Cancelled);
            }
            let n = src.read(&mut buf)?;
            if n == 0 {
                break;
            }
            writer.write_all(&buf[..n])?;
            copied += n as u64;
            if copied >= next_log {
                send_zip_log(
                    &log_tx,
                    "stdout",
                    format!("    {}: {:.1} MB streamed...", img.filename, copied as f64 / (1024.0 * 1024.0)),
                );
                next_log += PROGRESS_LOG_INTERVAL;
            }
        }
    }

    let finished = writer
        .finish()
        .map_err(|e| TsuError::InvalidImage(format!("zip finish error: {e}")))?;
    drop(finished);

    // 3. Compute SHA-256 and write sidecar file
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
    fs::write(&sha_sidecar, format!("{sha256_hex}  {zip_name}\n"))?;

    send_zip_log(
        &log_tx,
        "sys",
        format!("Built {zip_name} (SHA-256: {}...)", &sha256_hex[..12]),
    );

    Ok(FlashableZipResult {
        project: slug.to_string(),
        dry_run: false,
        output_zip: Some(out_zip),
        sha256_path: Some(sha_sidecar),
        sha256: Some(sha256_hex),
        estimated_size_bytes,
        planned_entries,
        updater_script,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::project_manager::sha256_file;
    use tempfile::tempdir;
    use zip::ZipArchive;

    #[test]
    fn updater_script_lf_assert_and_custom_block_base() {
        let cfg = FlashableZipConfig {
            zip_name: "test_rom.zip".to_string(),
            partitions: vec!["boot.img".to_string(), "vendor.img".to_string()],
            rom_name: Some("OneUI Port".to_string()),
            version_str: Some(env!("CARGO_PKG_VERSION").to_string()),
            device_assert: Some("j4primelte".to_string()),
            block_base: Some("/dev/block/platform/soc/7824900.sdhci/by-name".to_string()),
            wipe_note: true,
            dry_run: true,
        };
        let imgs = vec![
            ZipCandidateImage {
                filename: "boot.img".to_string(),
                partition_name: "boot".to_string(),
                source_folder: "work/images".to_string(),
                path: PathBuf::from("boot.img"),
                size_bytes: 1024,
                kind: "AndroidBoot".to_string(),
                valid: true,
                warning: None,
            },
        ];
        let script = generate_updater_script(&cfg, &imgs).unwrap();
        assert!(!script.contains('\r'));
        assert!(
            script.contains(&format!(
                "# Generated by TSU Android Kitchen v{}",
                env!("CARGO_PKG_VERSION")
            )),
            "Expected dynamic CARGO_PKG_VERSION header, got: {script}"
        );
        assert!(script.contains("assert(getprop(\"ro.product.device\") == \"j4primelte\""));
        assert!(script.contains("package_extract_file(\"boot.img\", \"/dev/block/platform/soc/7824900.sdhci/by-name/boot\");"));

        let bin = generate_update_binary("/dev/block/bootdevice/by-name", &imgs);
        assert!(!bin.contains('\r'));
        assert!(bin.starts_with("#!/sbin/sh\n"));
        assert!(bin.contains(&format!("TSU Android Kitchen v{}", env!("CARGO_PKG_VERSION"))));
        assert!(bin.contains("DEVICE SAFETY NOTICE"));
    }

    #[test]
    fn rejects_zero_byte_and_lz4_inputs() {
        let tmp = tempdir().unwrap();
        let pm = ProjectManager::new(tmp.path().join("projects"));
        pm.create_project("ztest", "Zip Test").unwrap();
        let work_imgs = pm.project_dir("ztest").unwrap().join("work/images");

        fs::write(work_imgs.join("empty.img"), b"").unwrap();
        let mut lz4_bytes = vec![0x04, 0x22, 0x4D, 0x18];
        lz4_bytes.extend_from_slice(&[0u8; 32]);
        fs::write(work_imgs.join("boot.img"), lz4_bytes).unwrap();

        let rep = validate_zip_inputs(
            &pm.project_dir("ztest").unwrap(),
            &["empty.img".to_string(), "boot.img".to_string()],
        )
        .unwrap();
        assert!(!rep.valid);
        assert_eq!(rep.errors.len(), 2);
        assert!(rep.errors.iter().any(|e| e.contains("0 bytes")));
        assert!(rep.errors.iter().any(|e| e.contains("LZ4 compressed")));
    }

    #[test]
    fn builds_valid_zip_with_sidecar_sha256() {
        let tmp = tempdir().unwrap();
        let pm = ProjectManager::new(tmp.path().join("projects"));
        pm.create_project("zbuild", "Zip Build").unwrap();
        let work_imgs = pm.project_dir("zbuild").unwrap().join("work/images");
        let mut boot_payload = b"ANDROID!".to_vec();
        boot_payload.extend_from_slice(&[0x42u8; 4096]);
        fs::write(work_imgs.join("boot.img"), &boot_payload).unwrap();

        let cfg = FlashableZipConfig {
            zip_name: "tsu_dummy_rom.zip".to_string(),
            partitions: vec!["boot.img".to_string()],
            rom_name: Some("TSU Dummy".to_string()),
            version_str: None,
            device_assert: None,
            block_base: None,
            wipe_note: true,
            dry_run: false,
        };

        let res = build_flashable_zip_sync(&pm, "zbuild", &cfg, None, None).unwrap();
        let boot_entry = res
            .planned_entries
            .iter()
            .find(|e| e.archive_path == "boot.img")
            .unwrap();
        let src_str = boot_entry
            .source_path
            .as_ref()
            .unwrap()
            .to_string_lossy();
        assert!(
            !src_str.contains('\\'),
            "Expected forward-slash normalized source_path, got: {src_str}"
        );
        assert!(src_str.ends_with("/work/images/boot.img"));
        assert!(res
            .updater_script
            .contains(&format!("v{}", env!("CARGO_PKG_VERSION"))));
        let out_zip = res.output_zip.unwrap();
        let sidecar = res.sha256_path.unwrap();
        assert!(out_zip.is_file());
        assert!(sidecar.is_file());

        let actual_sha = sha256_file(&out_zip).unwrap();
        assert_eq!(res.sha256.as_deref(), Some(actual_sha.as_str()));
        assert!(fs::read_to_string(&sidecar).unwrap().starts_with(&actual_sha));

        let mut archive = ZipArchive::new(File::open(&out_zip).unwrap()).unwrap();
        let mut names = Vec::new();
        for i in 0..archive.len() {
            let entry = archive.by_index(i).unwrap();
            // Pure ZIP32 check: no ZIP64 extra field (header ID 0x0001)
            let extra = entry.extra_data().unwrap_or(&[]);
            let mut pos = 0usize;
            while pos + 4 <= extra.len() {
                let tag = u16::from_le_bytes([extra[pos], extra[pos + 1]]);
                let sz = u16::from_le_bytes([extra[pos + 2], extra[pos + 3]]) as usize;
                assert_ne!(tag, 0x0001, "Unexpected ZIP64 extra header in {}", entry.name());
                pos += 4 + sz;
            }
            names.push(entry.name().to_string());
        }
        // Pure ZIP32 check: no ZIP64 EOCD / locator signatures in archive
        let raw_bytes = fs::read(&out_zip).unwrap();
        assert!(!raw_bytes.windows(4).any(|w| w == b"PK\x06\x06" || w == b"PK\x06\x07"));
        assert!(names.contains(&"META-INF/com/google/android/update-binary".to_string()));
        assert!(names.contains(&"META-INF/com/google/android/updater-script".to_string()));
        assert!(names.contains(&"boot.img".to_string()));

        let mut extracted_boot = Vec::new();
        archive.by_name("boot.img").unwrap().read_to_end(&mut extracted_boot).unwrap();
        assert_eq!(extracted_boot, boot_payload);
    }

    #[test]
    fn rc_backup_helper_stays_outside_init_dirs() {
        let snippet = backup_init_rc_snippet("/vendor/etc/init/cnd.rc");
        assert!(snippet.contains(INIT_ORIG_BACKUP_DIR));
        assert!(snippet.contains("/data/backup_apks/init_orig/cnd.rc.orig"));
        assert!(!snippet.contains("/vendor/etc/init/cnd.rc.orig"));
        assert!(!snippet.contains("/system/etc/init/cnd.rc.orig"));

        let bin = generate_update_binary("/dev/block/bootdevice/by-name", &[]);
        assert!(bin.contains("backup_rc_outside_init()"));
        assert!(bin.contains(INIT_ORIG_BACKUP_DIR));
    }
}

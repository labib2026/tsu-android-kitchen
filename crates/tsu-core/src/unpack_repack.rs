use std::ffi::OsString;
use std::fs::{self, File};
use std::future::Future;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::pin::Pin;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, watch};

use crate::bin_manager::{BinManager, LogLine};
use crate::error::{TsuError, TsuResult};
use crate::metadata::{
    parse_file_contexts, parse_fs_config, validate_partition_metadata, MetadataValidationReport,
};
use crate::project_manager::{validate_filename, ProjectManager};

pub const SPARSE_HEADER_MAGIC: u32 = 0xED26_FF3A;
pub const LZ4_FRAME_MAGIC: u32 = 0x184D_2204;
pub const EROFS_SUPER_MAGIC_V1: u32 = 0xE0F5_E1E2;
pub const EXT4_SUPER_MAGIC: u16 = 0xEF53;
pub const F2FS_SUPER_MAGIC: u32 = 0xF2F5_2010;
pub const LP_METADATA_GEOMETRY_MAGIC: u32 = 0x616C_4467;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImageKind {
    AndroidSparse,
    OtaPayload,
    OtaZip,
    AvbVbmeta,
    AndroidBoot,
    AndroidDtbo,
    Erofs,
    Ext4,
    F2fs,
    DynamicSuper,
    SamsungTar,
    Lz4Image,
    RawUnknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SparseHeaderInfo {
    pub major_version: u16,
    pub minor_version: u16,
    pub block_size: u32,
    pub total_blocks: u32,
    pub total_chunks: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImageInspection {
    pub path: PathBuf,
    pub size_bytes: u64,
    pub kind: ImageKind,
    pub magic_hex: String,
    pub sparse_info: Option<SparseHeaderInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inner_kind: Option<ImageKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub f2fs_info: Option<crate::f2fs::F2fsSuperblockInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_info: Option<crate::boot_repack::BootInspectSummary>,
    pub details: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PayloadPartitionInfo {
    pub name: String,
    pub size_bytes: Option<u64>,
    pub raw_line: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuperGroupMeta {
    pub name: String,
    pub maximum_size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuperPartitionMeta {
    pub name: String,
    pub group_name: String,
    pub attributes: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuperMetadata {
    pub source_image: String,
    pub block_device_size: u64,
    pub metadata_size: u64,
    pub metadata_slots: u32,
    pub alignment: u64,
    pub groups: Vec<SuperGroupMeta>,
    pub partitions: Vec<SuperPartitionMeta>,
    pub raw_lpdumps_json: Option<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaseCollision {
    pub parent_dir: String,
    pub paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PartitionUnpackResult {
    pub partition: String,
    pub fs_type: String,
    pub output_dir: PathBuf,
    pub fs_config_path: Option<PathBuf>,
    pub file_contexts_path: Option<PathBuf>,
    #[serde(default)]
    pub case_collisions: Vec<CaseCollision>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PartitionRepackResult {
    pub partition: String,
    pub fs_type: String,
    pub dry_run: bool,
    pub output_image: Option<PathBuf>,
    pub validation: MetadataValidationReport,
}

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub trait FilesystemAdapter: Send + Sync {
    fn fs_name(&self) -> &'static str;

    fn is_available(&self, bin_mgr: &BinManager) -> bool;

    fn unpack<'a>(
        &'a self,
        bin_mgr: &'a BinManager,
        image_path: &'a Path,
        partition_name: &'a str,
        work_partitions_dir: &'a Path,
        work_config_dir: &'a Path,
        log_tx: Option<mpsc::UnboundedSender<LogLine>>,
        cancel: Option<watch::Receiver<bool>>,
    ) -> BoxFuture<'a, TsuResult<PartitionUnpackResult>>;

    fn repack<'a>(
        &'a self,
        bin_mgr: &'a BinManager,
        partition_name: &'a str,
        partition_root: &'a Path,
        work_config_dir: &'a Path,
        out_dir: &'a Path,
        dry_run: bool,
        log_tx: Option<mpsc::UnboundedSender<LogLine>>,
        cancel: Option<watch::Receiver<bool>>,
    ) -> BoxFuture<'a, TsuResult<PartitionRepackResult>>;
}

pub fn inspect_image(path: &Path) -> TsuResult<ImageInspection> {
    if !path.is_file() {
        return Err(TsuError::InvalidImage(format!(
            "File does not exist: {}",
            path.display()
        )));
    }
    let mut file = File::open(path)?;
    let size_bytes = file.metadata()?.len();
    let display_path = PathBuf::from(crate::project_manager::clean_display_path(path));

    let mut head = [0u8; 32];
    let n_head = file.read(&mut head)?;
    let magic_hex = hex::encode_upper(&head[..n_head.min(8)]);

    if n_head >= 4 {
        let m32 = u32::from_le_bytes([head[0], head[1], head[2], head[3]]);
        if m32 == SPARSE_HEADER_MAGIC {
            let sparse_info = if n_head >= 28 {
                Some(SparseHeaderInfo {
                    major_version: u16::from_le_bytes([head[4], head[5]]),
                    minor_version: u16::from_le_bytes([head[6], head[7]]),
                    block_size: u32::from_le_bytes([head[12], head[13], head[14], head[15]]),
                    total_blocks: u32::from_le_bytes([head[16], head[17], head[18], head[19]]),
                    total_chunks: u32::from_le_bytes([head[20], head[21], head[22], head[23]]),
                })
            } else {
                None
            };
            let (inner_kind, f2fs_info, inner_note) =
                match crate::f2fs::peek_sparse_leading_bytes(path, 4096) {
                    Ok(leading) if !leading.is_empty() => {
                        if let Some(sb) = crate::f2fs::parse_f2fs_superblock(&leading) {
                            let note = format!(
                                " wrapping F2FS (vol='{}', block={}B, features=[{}])",
                                sb.volume_name,
                                sb.block_size,
                                sb.features.names.join(",")
                            );
                            (Some(ImageKind::F2fs), Some(sb), note)
                        } else if leading.len() >= 1028
                            && u32::from_le_bytes([
                                leading[1024],
                                leading[1025],
                                leading[1026],
                                leading[1027],
                            ]) == EROFS_SUPER_MAGIC_V1
                        {
                            (Some(ImageKind::Erofs), None, " wrapping EROFS".to_string())
                        } else if leading.len() >= 1082
                            && u16::from_le_bytes([leading[1080], leading[1081]]) == EXT4_SUPER_MAGIC
                        {
                            (Some(ImageKind::Ext4), None, " wrapping EXT4".to_string())
                        } else {
                            (None, None, String::new())
                        }
                    }
                    _ => (None, None, String::new()),
                };
            return Ok(ImageInspection {
                path: display_path,
                size_bytes,
                kind: ImageKind::AndroidSparse,
                magic_hex: "3AFF26ED".to_string(),
                sparse_info,
                inner_kind,
                f2fs_info,
                boot_info: None,
                details: format!("Android sparse image (magic 0xED26FF3A){inner_note}"),
            });
        }
        if m32 == LZ4_FRAME_MAGIC {
            return Ok(ImageInspection {
                path: display_path,
                size_bytes,
                kind: ImageKind::Lz4Image,
                magic_hex: "04224D18".to_string(),
                sparse_info: None,
                inner_kind: None,
                f2fs_info: None,
                boot_info: None,
                details: "LZ4 frame compressed image (magic 04 22 4D 18)".to_string(),
            });
        }
        if &head[0..4] == b"CrAU" {
            return Ok(ImageInspection {
                path: display_path,
                size_bytes,
                kind: ImageKind::OtaPayload,
                magic_hex,
                sparse_info: None,
                inner_kind: None,
                f2fs_info: None,
                boot_info: None,
                details: "Android OTA payload.bin (magic CrAU)".to_string(),
            });
        }
        if &head[0..4] == b"PK\x03\x04" {
            return Ok(ImageInspection {
                path: display_path,
                size_bytes,
                kind: ImageKind::OtaZip,
                magic_hex,
                sparse_info: None,
                inner_kind: None,
                f2fs_info: None,
                boot_info: None,
                details: "ZIP archive / OTA package (magic PK..)".to_string(),
            });
        }
        if &head[0..4] == b"AVB0" {
            return Ok(ImageInspection {
                path: display_path,
                size_bytes,
                kind: ImageKind::AvbVbmeta,
                magic_hex,
                sparse_info: None,
                inner_kind: None,
                f2fs_info: None,
                boot_info: None,
                details: "Android Verified Boot vbmeta image (magic AVB0)".to_string(),
            });
        }
        if u32::from_be_bytes([head[0], head[1], head[2], head[3]])
            == crate::boot_repack::DTBO_TABLE_MAGIC_BE
        {
            let boot_info = crate::boot_repack::inspect_boot_summary(path).ok().flatten();
            return Ok(ImageInspection {
                path: display_path,
                size_bytes,
                kind: ImageKind::AndroidDtbo,
                magic_hex,
                sparse_info: None,
                inner_kind: None,
                f2fs_info: None,
                boot_info,
                details: "Android DTBO table image (magic 0xD7B7AB1E)".to_string(),
            });
        }
    }
    if n_head >= 8 && &head[0..8] == b"ANDROID!" {
        let boot_info = crate::boot_repack::inspect_boot_summary(path).ok().flatten();
        return Ok(ImageInspection {
            path: display_path,
            size_bytes,
            kind: ImageKind::AndroidBoot,
            magic_hex,
            sparse_info: None,
            inner_kind: None,
            f2fs_info: None,
            boot_info,
            details: "Android boot/init_boot image (magic ANDROID!)".to_string(),
        });
    }
    if n_head >= 8 && &head[0..8] == b"VNDRBOOT" {
        let boot_info = crate::boot_repack::inspect_boot_summary(path).ok().flatten();
        return Ok(ImageInspection {
            path: display_path,
            size_bytes,
            kind: ImageKind::AndroidBoot,
            magic_hex,
            sparse_info: None,
            inner_kind: None,
            f2fs_info: None,
            boot_info,
            details: "Android vendor_boot image (magic VNDRBOOT)".to_string(),
        });
    }

    // Offset 0..512 check: POSIX ustar / GNU / v7 tar header (Samsung Odin .tar / .tar.md5)
    if size_bytes >= 512 {
        let mut tar_hdr = [0u8; 512];
        file.seek(SeekFrom::Start(0))?;
        if file.read(&mut tar_hdr)? == 512 && crate::samsung_tar::is_valid_tar_header(&tar_hdr) {
            let fname_lower = path
                .file_name()
                .map(|s| s.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default();
            let details = if fname_lower.ends_with(".tar.md5") {
                "Samsung Odin .tar.md5 firmware archive"
            } else {
                "TAR / Samsung Odin firmware archive"
            };
            return Ok(ImageInspection {
                path: display_path,
                size_bytes,
                kind: ImageKind::SamsungTar,
                magic_hex: hex::encode_upper(&tar_hdr[257..262]),
                sparse_info: None,
                inner_kind: None,
                f2fs_info: None,
                boot_info: None,
                details: details.to_string(),
            });
        }
    }

    // Offset 1024 checks: EROFS, F2FS, EXT4 (1080)
    if size_bytes >= 1082 {
        let mut sb = [0u8; 64];
        file.seek(SeekFrom::Start(1024))?;
        let n_sb = file.read(&mut sb)?;
        if n_sb >= 4 {
            let m = u32::from_le_bytes([sb[0], sb[1], sb[2], sb[3]]);
            if m == EROFS_SUPER_MAGIC_V1 {
                return Ok(ImageInspection {
                    path: display_path,
                    size_bytes,
                    kind: ImageKind::Erofs,
                    magic_hex: "E2E1F5E0".to_string(),
                    sparse_info: None,
                    inner_kind: None,
                    f2fs_info: None,
                    boot_info: None,
                    details: "EROFS filesystem image (offset 0x400 magic 0xE0F5E1E2)".to_string(),
                });
            }
            if m == F2FS_SUPER_MAGIC {
                let mut full_sb = vec![0u8; 4096];
                file.seek(SeekFrom::Start(0))?;
                let n_full = file.read(&mut full_sb)?;
                full_sb.truncate(n_full);
                let f2fs_info = crate::f2fs::parse_f2fs_superblock(&full_sb);
                let details = if let Some(ref info) = f2fs_info {
                    format!(
                        "F2FS filesystem image (vol='{}', block={}B, blocks={}, features=[{}])",
                        info.volume_name,
                        info.block_size,
                        info.block_count,
                        info.features.names.join(",")
                    )
                } else {
                    "F2FS filesystem image (offset 0x400 magic 0xF2F52010)".to_string()
                };
                return Ok(ImageInspection {
                    path: display_path,
                    size_bytes,
                    kind: ImageKind::F2fs,
                    magic_hex: "1020F5F2".to_string(),
                    sparse_info: None,
                    inner_kind: None,
                    f2fs_info,
                    boot_info: None,
                    details,
                });
            }
        }
        if n_sb >= 58 {
            let ext_magic = u16::from_le_bytes([sb[56], sb[57]]);
            if ext_magic == EXT4_SUPER_MAGIC {
                return Ok(ImageInspection {
                    path: display_path,
                    size_bytes,
                    kind: ImageKind::Ext4,
                    magic_hex: "53EF".to_string(),
                    sparse_info: None,
                    inner_kind: None,
                    f2fs_info: None,
                    boot_info: None,
                    details: "EXT4 filesystem image (offset 0x438 magic 0xEF53)".to_string(),
                });
            }
        }
    }

    // Offset 4096 check: LP metadata geometry (raw super.img)
    if size_bytes >= 4100 {
        let mut lp = [0u8; 4];
        file.seek(SeekFrom::Start(4096))?;
        if file.read(&mut lp)? == 4 {
            let m = u32::from_le_bytes(lp);
            if m == LP_METADATA_GEOMETRY_MAGIC {
                return Ok(ImageInspection {
                    path: display_path,
                    size_bytes,
                    kind: ImageKind::DynamicSuper,
                    magic_hex: "67446C61".to_string(),
                    sparse_info: None,
                    inner_kind: None,
                    f2fs_info: None,
                    boot_info: None,
                    details: "Android dynamic super.img (LP geometry magic at 0x1000)".to_string(),
                });
            }
        }
    }

    Ok(ImageInspection {
        path: display_path,
        size_bytes,
        kind: ImageKind::RawUnknown,
        magic_hex,
        sparse_info: None,
        inner_kind: None,
        f2fs_info: None,
        boot_info: None,
        details: "Raw or unrecognized binary image".to_string(),
    })
}

pub async fn list_payload_partitions(
    bin_mgr: &BinManager,
    payload_path: &Path,
) -> TsuResult<Vec<PayloadPartitionInfo>> {
    let args = vec![
        OsString::from("-l"),
        OsString::from("-m"),
        payload_path.as_os_str().to_os_string(),
    ];
    let out = bin_mgr
        .run_command("payload-dumper-go.exe", &args, None, None, None)
        .await?;
    if out.exit_code != 0 {
        return Err(TsuError::ProcessFailed {
            binary: "payload-dumper-go.exe".to_string(),
            exit_code: out.exit_code,
            stderr: out.stderr,
        });
    }

    let mut list = Vec::new();
    let combined = format!("{}\n{}", out.stdout, out.stderr);
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(out.stdout.trim()) {
        if let Some(arr) = val.as_array() {
            for item in arr {
                if let Some(name) = item.get("name").and_then(|v| v.as_str()) {
                    list.push(PayloadPartitionInfo {
                        name: name.to_string(),
                        size_bytes: item.get("size").and_then(|v| v.as_u64()),
                        raw_line: item.to_string(),
                    });
                }
            }
            if !list.is_empty() {
                return Ok(list);
            }
        }
    }

    for line in combined.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("Found partitions") || trimmed.starts_with("payload") {
            continue;
        }
        if let Some((name, _rest)) = trimmed.split_once(' ') {
            if !name.is_empty() {
                list.push(PayloadPartitionInfo {
                    name: name.trim_end_matches(',').to_string(),
                    size_bytes: None,
                    raw_line: trimmed.to_string(),
                });
            }
        }
    }
    Ok(list)
}

pub async fn unpack_payload(
    bin_mgr: &BinManager,
    pm: &ProjectManager,
    slug: &str,
    payload_path: &Path,
    partitions: Option<&[String]>,
    log_tx: Option<mpsc::UnboundedSender<LogLine>>,
    cancel: Option<watch::Receiver<bool>>,
) -> TsuResult<PathBuf> {
    let dir = pm.project_dir(slug)?;
    let out_dir = dir.join("work/images");
    fs::create_dir_all(&out_dir)?;

    let mut args = vec![
        OsString::from("-o"),
        out_dir.clone().into_os_string(),
    ];
    if let Some(parts) = partitions {
        let clean: Vec<String> = parts
            .iter()
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty())
            .collect();
        if !clean.is_empty() {
            args.push(OsString::from("-p"));
            args.push(OsString::from(clean.join(",")));
        }
    }
    args.push(payload_path.as_os_str().to_os_string());

    let out = bin_mgr
        .run_command("payload-dumper-go.exe", &args, None, log_tx, cancel)
        .await?;
    if out.exit_code != 0 {
        return Err(TsuError::ProcessFailed {
            binary: "payload-dumper-go.exe".to_string(),
            exit_code: out.exit_code,
            stderr: out.stderr,
        });
    }
    let _ = pm.append_log(slug, "unpack_payload", &format!("{}\n{}", out.stdout, out.stderr));
    Ok(out_dir)
}

pub async fn sparse_to_raw(
    bin_mgr: &BinManager,
    input: &Path,
    output: &Path,
    log_tx: Option<mpsc::UnboundedSender<LogLine>>,
    cancel: Option<watch::Receiver<bool>>,
) -> TsuResult<PathBuf> {
    let info = inspect_image(input)?;
    if info.kind != ImageKind::AndroidSparse {
        if input != output {
            fs::copy(input, output)?;
        }
        return Ok(output.to_path_buf());
    }
    let args = vec![
        input.as_os_str().to_os_string(),
        output.as_os_str().to_os_string(),
    ];
    let out = bin_mgr
        .run_command("simg2img.exe", &args, None, log_tx, cancel)
        .await?;
    if out.exit_code != 0 {
        return Err(TsuError::ProcessFailed {
            binary: "simg2img.exe".to_string(),
            exit_code: out.exit_code,
            stderr: out.stderr,
        });
    }
    Ok(output.to_path_buf())
}

pub async fn raw_to_sparse(
    bin_mgr: &BinManager,
    input: &Path,
    output: &Path,
    log_tx: Option<mpsc::UnboundedSender<LogLine>>,
    cancel: Option<watch::Receiver<bool>>,
) -> TsuResult<PathBuf> {
    let raw_size = fs::metadata(input)?.len();
    let tool = if bin_mgr.has_binary("img2simg.exe") {
        "img2simg.exe"
    } else {
        "ext2simg.exe"
    };
    let args = vec![
        input.as_os_str().to_os_string(),
        output.as_os_str().to_os_string(),
    ];
    let out = bin_mgr
        .run_command(tool, &args, None, log_tx.clone(), cancel.clone())
        .await?;
    if out.exit_code != 0 {
        return Err(TsuError::ProcessFailed {
            binary: tool.to_string(),
            exit_code: out.exit_code,
            stderr: out.stderr,
        });
    }
    if tool == "img2simg.exe" {
        let rep = crate::super_img::verify_sparse_with_roundtrip(
            bin_mgr, output, raw_size, log_tx, cancel,
        )
        .await?;
        if !rep.passed {
            return Err(TsuError::InvalidImage(format!(
                "Sparse verification failed for '{}' (raw {} B): {}",
                output.display(),
                raw_size,
                rep.errors.join("; ")
            )));
        }
    }
    Ok(output.to_path_buf())
}

pub async fn unpack_super(
    bin_mgr: &BinManager,
    pm: &ProjectManager,
    slug: &str,
    super_img_path: &Path,
    log_tx: Option<mpsc::UnboundedSender<LogLine>>,
    cancel: Option<watch::Receiver<bool>>,
) -> TsuResult<SuperMetadata> {
    let dir = pm.project_dir(slug)?;
    let work_images = dir.join("work/images");
    let work_config = dir.join("work/config");
    fs::create_dir_all(&work_images)?;
    fs::create_dir_all(&work_config)?;

    let raw_super = match inspect_image(super_img_path)?.kind {
        ImageKind::AndroidSparse => {
            let dest = work_images.join("super.raw.img");
            sparse_to_raw(bin_mgr, super_img_path, &dest, log_tx.clone(), cancel.clone()).await?
        }
        _ => super_img_path.to_path_buf(),
    };

    // Capture super metadata via lpdumps -j if present
    let mut meta = SuperMetadata {
        source_image: raw_super.display().to_string(),
        block_device_size: fs::metadata(&raw_super)?.len(),
        metadata_size: 65536,
        metadata_slots: 2,
        alignment: 1048576,
        groups: Vec::new(),
        partitions: Vec::new(),
        raw_lpdumps_json: None,
    };

    if bin_mgr.has_binary("lpdumps.exe") {
        let dump_args = vec![OsString::from("-j"), raw_super.clone().into_os_string()];
        if let Ok(dump_out) = bin_mgr
            .run_command("lpdumps.exe", &dump_args, None, log_tx.clone(), cancel.clone())
            .await
        {
            if dump_out.exit_code == 0 {
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(dump_out.stdout.trim()) {
                    populate_super_meta_from_json(&mut meta, &val);
                    meta.raw_lpdumps_json = Some(val);
                }
            }
        }
    }

    let meta_path = work_config.join("super_meta.json");
    fs::write(&meta_path, serde_json::to_string_pretty(&meta)?)?;

    let unpack_args = vec![
        raw_super.into_os_string(),
        work_images.into_os_string(),
    ];
    let out = bin_mgr
        .run_command("lpunpack.exe", &unpack_args, None, log_tx, cancel)
        .await?;
    if out.exit_code != 0 {
        return Err(TsuError::ProcessFailed {
            binary: "lpunpack.exe".to_string(),
            exit_code: out.exit_code,
            stderr: out.stderr,
        });
    }
    Ok(meta)
}

fn populate_super_meta_from_json(meta: &mut SuperMetadata, val: &serde_json::Value) {
    if let Some(slots) = val
        .get("metadata_slots")
        .or_else(|| val.get("block_devices").and_then(|b| b.get(0)).and_then(|d| d.get("alignment")))
        .and_then(|v| v.as_u64())
    {
        if val.get("metadata_slots").is_some() {
            meta.metadata_slots = slots as u32;
        }
    }
    if let Some(bds) = val
        .get("block_devices")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
    {
        if let Some(sz) = bds.get("size").and_then(|v| v.as_u64()) {
            meta.block_device_size = sz;
        }
        if let Some(align) = bds.get("alignment").and_then(|v| v.as_u64()) {
            meta.alignment = align;
        }
    }
    if let Some(groups) = val.get("groups").and_then(|v| v.as_array()) {
        meta.groups = groups
            .iter()
            .filter_map(|g| {
                Some(SuperGroupMeta {
                    name: g.get("name")?.as_str()?.to_string(),
                    maximum_size: g.get("maximum_size").and_then(|v| v.as_u64()).unwrap_or(0),
                })
            })
            .collect();
    }
    if let Some(parts) = val.get("partitions").and_then(|v| v.as_array()) {
        meta.partitions = parts
            .iter()
            .filter_map(|p| {
                let name = p.get("name")?.as_str()?.to_string();
                let group_name = p
                    .get("group_name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("default")
                    .to_string();
                let attributes = p
                    .get("attributes")
                    .and_then(|v| v.as_str())
                    .unwrap_or("readonly")
                    .to_string();
                let size_bytes = p
                    .get("size")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                Some(SuperPartitionMeta {
                    name,
                    group_name,
                    attributes,
                    size_bytes,
                })
            })
            .collect();
    }
}

pub async fn repack_super(
    bin_mgr: &BinManager,
    pm: &ProjectManager,
    slug: &str,
    sparse_output: bool,
    log_tx: Option<mpsc::UnboundedSender<LogLine>>,
    cancel: Option<watch::Receiver<bool>>,
) -> TsuResult<PathBuf> {
    let dir = pm.project_dir(slug)?;
    let meta_path = dir.join("work/config/super_meta.json");
    if !meta_path.is_file() {
        return Err(TsuError::InvalidArgument(
            "super_meta.json not found; unpack super.img first".to_string(),
        ));
    }
    let meta: SuperMetadata = serde_json::from_str(&fs::read_to_string(&meta_path)?)?;
    let ts = Utc::now().format("%Y%m%d_%H%M%S");
    let out_img = dir.join("out").join(format!("super_{ts}.img"));

    let mut args = vec![
        OsString::from(format!("--metadata-size={}", meta.metadata_size)),
        OsString::from(format!("--metadata-slots={}", meta.metadata_slots)),
        OsString::from(format!("--device=super:{}", meta.block_device_size)),
    ];
    for g in &meta.groups {
        args.push(OsString::from(format!("--group={}:{}", g.name, g.maximum_size)));
    }
    for p in &meta.partitions {
        let img = dir.join("work/images").join(format!("{}.img", p.name));
        let sz = if img.is_file() {
            fs::metadata(&img)?.len()
        } else {
            p.size_bytes
        };
        args.push(OsString::from(format!(
            "--partition={}:{}:{}:{}",
            p.name, p.attributes, sz, p.group_name
        )));
        if img.is_file() {
            args.push(OsString::from(format!("--image={}={}", p.name, img.display())));
        }
    }
    if sparse_output {
        args.push(OsString::from("--sparse"));
    }
    args.push(OsString::from(format!("--output={}", out_img.display())));

    let out = bin_mgr
        .run_command("lpmake.exe", &args, None, log_tx, cancel)
        .await?;
    if out.exit_code != 0 {
        return Err(TsuError::ProcessFailed {
            binary: "lpmake.exe".to_string(),
            exit_code: out.exit_code,
            stderr: out.stderr,
        });
    }
    Ok(out_img)
}

pub struct ErofsAdapter;

impl FilesystemAdapter for ErofsAdapter {
    fn fs_name(&self) -> &'static str {
        "erofs"
    }

    fn is_available(&self, bin_mgr: &BinManager) -> bool {
        bin_mgr.has_binary("extract.erofs.exe") && bin_mgr.has_binary("mkfs.erofs.exe")
    }

    fn unpack<'a>(
        &'a self,
        bin_mgr: &'a BinManager,
        image_path: &'a Path,
        partition_name: &'a str,
        work_partitions_dir: &'a Path,
        work_config_dir: &'a Path,
        log_tx: Option<mpsc::UnboundedSender<LogLine>>,
        cancel: Option<watch::Receiver<bool>>,
    ) -> BoxFuture<'a, TsuResult<PartitionUnpackResult>> {
        Box::pin(async move {
            fs::create_dir_all(work_partitions_dir)?;
            fs::create_dir_all(work_config_dir)?;

            let stem = image_path
                .file_stem()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| partition_name.to_string());

            let fwd_img = to_forward_slash_path(image_path);
            let fwd_parts = to_forward_slash_path(work_partitions_dir);

            // Step 1: Metadata-only preflight (`-x --only-cfg`) to detect NTFS case collisions
            // and discover every subdirectory before creating files on disk.
            let preflight_args = vec![
                OsString::from("-i"),
                OsString::from(&fwd_img),
                OsString::from("-x"),
                OsString::from("--only-cfg"),
                OsString::from("-f"),
                OsString::from("-o"),
                OsString::from(&fwd_parts),
            ];
            let preflight_out = bin_mgr
                .run_command(
                    "extract.erofs.exe",
                    &preflight_args,
                    None,
                    log_tx.clone(),
                    cancel.clone(),
                )
                .await?;
            if preflight_out.exit_code != 0 {
                return Err(TsuError::ProcessFailed {
                    binary: "extract.erofs.exe".to_string(),
                    exit_code: preflight_out.exit_code,
                    stderr: preflight_out.stderr,
                });
            }

            let cfg_src = work_partitions_dir.join("config");
            let mut preflight_paths: Vec<String> = Vec::new();
            let mut preflight_dirs: Vec<String> = Vec::new();
            for name_try in [partition_name, stem.as_str()] {
                let candidate = cfg_src.join(format!("{name_try}_fs_config"));
                if candidate.is_file() {
                    if let Ok(raw_cfg) = fs::read_to_string(&candidate) {
                        let (paths, dirs) = extract_paths_and_dirs_from_fs_config(&raw_cfg, name_try);
                        preflight_paths = paths;
                        preflight_dirs = dirs;
                    }
                    break;
                }
            }

            let case_collisions = detect_case_collisions(&preflight_paths);
            if !case_collisions.is_empty() {
                let report_path =
                    work_config_dir.join(format!("{partition_name}_case_collisions.json"));
                let _ = fs::write(
                    &report_path,
                    serde_json::to_string_pretty(&case_collisions).unwrap_or_default(),
                );
            }

            // Step 2: Prepare destination root & every empty subdirectory with Win32
            // FILE_CS_FLAG_CASE_SENSITIVE_DIR before extracting files; fail fast if
            // case-sensitivity cannot be enabled and collisions are present.
            let extract_dir = work_partitions_dir.join(&stem);
            if extract_dir.exists() {
                fs::remove_dir_all(&extract_dir)?;
            }
            let cs_enabled = prepare_case_sensitive_extract_tree(
                partition_name,
                &extract_dir,
                &preflight_dirs,
                &case_collisions,
            )?;
            if !cs_enabled && !case_collisions.is_empty() {
                return Err(TsuError::CaseCollisionBlocked {
                    partition: partition_name.to_string(),
                    collision_count: case_collisions.len(),
                    collisions: case_collisions
                        .iter()
                        .map(|c| c.paths.join(" vs "))
                        .collect(),
                    reason: "Case-sensitive directory flag could not be enabled".to_string(),
                });
            }

            let args = vec![
                OsString::from("-i"),
                OsString::from(&fwd_img),
                OsString::from("-x"),
                OsString::from("-f"),
                OsString::from("-T4"),
                OsString::from("-o"),
                OsString::from(&fwd_parts),
            ];
            let out = bin_mgr
                .run_command("extract.erofs.exe", &args, None, log_tx, cancel)
                .await?;
            if out.exit_code != 0 {
                return Err(TsuError::ProcessFailed {
                    binary: "extract.erofs.exe".to_string(),
                    exit_code: out.exit_code,
                    stderr: out.stderr,
                });
            }

            // Normalize generated config files into work/config/<name>_{fs_config,file_contexts}
            let fs_cfg_dst = work_config_dir.join(format!("{partition_name}_fs_config"));
            let fc_dst = work_config_dir.join(format!("{partition_name}_file_contexts"));

            let mut fs_config_path = None;
            let mut file_contexts_path = None;

            for name_try in [partition_name, stem.as_str()] {
                let candidate = cfg_src.join(format!("{name_try}_fs_config"));
                if candidate.is_file() {
                    fs::copy(&candidate, &fs_cfg_dst)?;
                    fs_config_path = Some(fs_cfg_dst.clone());
                    break;
                }
            }
            for name_try in [partition_name, stem.as_str()] {
                let candidate = cfg_src.join(format!("{name_try}_file_contexts"));
                if candidate.is_file() {
                    fs::copy(&candidate, &fc_dst)?;
                    file_contexts_path = Some(fc_dst.clone());
                    break;
                }
            }

            Ok(PartitionUnpackResult {
                partition: partition_name.to_string(),
                fs_type: "erofs".to_string(),
                output_dir: work_partitions_dir.join(partition_name),
                fs_config_path,
                file_contexts_path,
                case_collisions,
            })
        })
    }

    fn repack<'a>(
        &'a self,
        bin_mgr: &'a BinManager,
        partition_name: &'a str,
        partition_root: &'a Path,
        work_config_dir: &'a Path,
        out_dir: &'a Path,
        dry_run: bool,
        log_tx: Option<mpsc::UnboundedSender<LogLine>>,
        cancel: Option<watch::Receiver<bool>>,
    ) -> BoxFuture<'a, TsuResult<PartitionRepackResult>> {
        Box::pin(async move {
            let fs_cfg_path = work_config_dir.join(format!("{partition_name}_fs_config"));
            let fc_path = work_config_dir.join(format!("{partition_name}_file_contexts"));

            let fs_entries = if fs_cfg_path.is_file() {
                parse_fs_config(&fs::read_to_string(&fs_cfg_path)?)?
            } else {
                Vec::new()
            };
            let fc_entries = if fc_path.is_file() {
                parse_file_contexts(&fs::read_to_string(&fc_path)?)?
            } else {
                Vec::new()
            };

            let validation = validate_partition_metadata(
                partition_name,
                partition_root,
                &fs_entries,
                &fc_entries,
            )?;
            if !validation.is_complete {
                return Err(TsuError::MetadataCoverageIncomplete {
                    missing_fs_config: validation.missing_fs_config,
                    missing_file_contexts: validation.missing_file_contexts,
                });
            }

            if dry_run {
                return Ok(PartitionRepackResult {
                    partition: partition_name.to_string(),
                    fs_type: "erofs".to_string(),
                    dry_run: true,
                    output_image: None,
                    validation,
                });
            }

            fs::create_dir_all(out_dir)?;
            let codec_flag = "-zlz4hc,9";
            if let Some(project_dir) = work_config_dir.parent().and_then(|w| w.parent()) {
                if let Some(compat) =
                    crate::boot_inspector::check_project_erofs_codec(project_dir, codec_flag)
                {
                    if compat.ikconfig_found && !compat.compatible {
                        return Err(TsuError::UnsupportedErofsCodec {
                            codec: compat.requested_codec,
                            reason: compat.warning.unwrap_or_else(|| {
                                "Kernel IKCONFIG does not support requested EROFS codec".to_string()
                            }),
                        });
                    }
                }
            }
            let ts_str = Utc::now().format("%Y%m%d_%H%M%S").to_string();
            let unix_ts = Utc::now().timestamp();
            let out_img = out_dir.join(format!("{partition_name}_{ts_str}.img"));

            let args = vec![
                OsString::from(codec_flag),
                OsString::from(format!("-T{unix_ts}")),
                OsString::from(format!("--mount-point={partition_name}")),
                OsString::from(format!(
                    "--fs-config-file={}",
                    to_forward_slash_path(&fs_cfg_path)
                )),
                OsString::from(format!(
                    "--file-contexts={}",
                    to_forward_slash_path(&fc_path)
                )),
                OsString::from(to_forward_slash_path(&out_img)),
                OsString::from(to_forward_slash_path(partition_root)),
            ];

            let out = bin_mgr
                .run_command("mkfs.erofs.exe", &args, None, log_tx, cancel)
                .await?;
            if out.exit_code != 0 {
                return Err(TsuError::ProcessFailed {
                    binary: "mkfs.erofs.exe".to_string(),
                    exit_code: out.exit_code,
                    stderr: out.stderr,
                });
            }

            Ok(PartitionRepackResult {
                partition: partition_name.to_string(),
                fs_type: "erofs".to_string(),
                dry_run: false,
                output_image: Some(out_img),
                validation,
            })
        })
    }
}

pub struct Ext4Adapter;

/// Converts a Windows path (e.g. `D:\foo\bar`) into a forward-slash Windows path (`D:/foo/bar`),
/// stripping any `\\?\` verbatim prefix so Cygwin-linked tools such as `extract.erofs.exe` split
/// basenames correctly.
pub fn to_forward_slash_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    stripped.replace('\\', "/")
}

/// Converts a Windows path (e.g. `D:\foo\bar`) into a Cygwin path (`/cygdrive/d/foo/bar`).
pub fn to_cygwin_path(path: &Path) -> String {
    let forward = to_forward_slash_path(path);
    let bytes = forward.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
        let drive = (bytes[0] as char).to_ascii_lowercase();
        let rest = &forward[2..];
        format!("/cygdrive/{drive}{rest}")
    } else {
        forward
    }
}

#[cfg(windows)]
mod win_case_sensitive {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;

    const FILE_READ_ATTRIBUTES: u32 = 0x0000_0080;
    const FILE_WRITE_ATTRIBUTES: u32 = 0x0000_0100;
    const DELETE: u32 = 0x0001_0000;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const FILE_SHARE_WRITE: u32 = 0x0000_0002;
    const FILE_SHARE_DELETE: u32 = 0x0000_0004;
    const OPEN_EXISTING: u32 = 3;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_INFO_CASE_SENSITIVE: i32 = 23; // FileCaseSensitiveInfo
    const FILE_CS_FLAG_CASE_SENSITIVE_DIR: u32 = 0x0000_0001;
    const INVALID_HANDLE_VALUE: *mut c_void = -1isize as *mut c_void;

    const SDDL_REVISION_1: u32 = 1;

    #[repr(C)]
    struct SecurityAttributes {
        n_length: u32,
        lp_security_descriptor: *mut c_void,
        b_inherit_handle: i32,
    }

    #[repr(C)]
    struct FileCaseSensitiveInfo {
        flags: u32,
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_security_descriptor: *const u16,
            string_sd_revision: u32,
            security_descriptor: *mut *mut c_void,
            security_descriptor_size: *mut u32,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateDirectoryW(
            lp_path_name: *const u16,
            lp_security_attributes: *const SecurityAttributes,
        ) -> i32;
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
        fn CreateFileW(
            lp_file_name: *const u16,
            dw_desired_access: u32,
            dw_share_mode: u32,
            lp_security_attributes: *mut c_void,
            dw_creation_disposition: u32,
            dw_flags_and_attributes: u32,
            h_template_file: *mut c_void,
        ) -> *mut c_void;
        fn SetFileInformationByHandle(
            h_file: *mut c_void,
            file_information_class: i32,
            lp_file_information: *const c_void,
            dw_buffer_size: u32,
        ) -> i32;
        fn GetFileInformationByHandleEx(
            h_file: *mut c_void,
            file_information_class: i32,
            lp_file_information: *mut c_void,
            dw_buffer_size: u32,
        ) -> i32;
        fn CloseHandle(h_object: *mut c_void) -> i32;
        fn GetLastError() -> u32;
    }

    fn open_dir_handle(dir: &Path, write: bool) -> Result<*mut c_void, String> {
        let mut wide: Vec<u16> = dir.as_os_str().encode_wide().collect();
        wide.push(0);
        let access = if write {
            FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | DELETE
        } else {
            FILE_READ_ATTRIBUTES
        };
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                access,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null_mut(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            let err = unsafe { GetLastError() };
            return Err(format!(
                "CreateFileW failed on '{}' (Win32 error {err})",
                dir.display()
            ));
        }
        Ok(handle)
    }

    pub fn is_case_sensitive(dir: &Path) -> Result<bool, String> {
        let handle = open_dir_handle(dir, false)?;
        let mut info = FileCaseSensitiveInfo { flags: 0 };
        let ok = unsafe {
            GetFileInformationByHandleEx(
                handle,
                FILE_INFO_CASE_SENSITIVE,
                (&mut info as *mut FileCaseSensitiveInfo).cast::<c_void>(),
                std::mem::size_of::<FileCaseSensitiveInfo>() as u32,
            )
        };
        let err = unsafe { GetLastError() };
        unsafe { CloseHandle(handle) };
        if ok == 0 {
            return Err(format!(
                "GetFileInformationByHandleEx(FileCaseSensitiveInfo) failed on '{}' (Win32 error {err})",
                dir.display()
            ));
        }
        Ok((info.flags & FILE_CS_FLAG_CASE_SENSITIVE_DIR) != 0)
    }

    /// Creates a new directory with `OWNER RIGHTS:(OI)(CI)(F)` (plus SYSTEM & Administrators)
    /// so `SetFileInformationByHandle(FileCaseSensitiveInfo)` succeeds on standard NTFS data drives
    /// (whose default inherited ACL only grants Authenticated Users `(M)` Modify) without elevation.
    pub fn create_dir_with_owner_full_access(dir: &Path) -> std::io::Result<()> {
        if dir.is_dir() {
            return Ok(());
        }
        if let Some(parent) = dir.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let sddl: Vec<u16> = "D:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)\0"
            .encode_utf16()
            .collect();
        let mut sd: *mut c_void = std::ptr::null_mut();
        let sd_ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            )
        };
        if sd_ok == 0 || sd.is_null() {
            return std::fs::create_dir(dir);
        }
        let sa = SecurityAttributes {
            n_length: std::mem::size_of::<SecurityAttributes>() as u32,
            lp_security_descriptor: sd,
            b_inherit_handle: 0,
        };
        let mut wide: Vec<u16> = dir.as_os_str().encode_wide().collect();
        wide.push(0);
        let ok = unsafe { CreateDirectoryW(wide.as_ptr(), &sa) };
        let err = unsafe { GetLastError() };
        unsafe { LocalFree(sd) };
        if ok == 0 {
            if err == 183 {
                // ERROR_ALREADY_EXISTS
                return Ok(());
            }
            return Err(std::io::Error::from_raw_os_error(err as i32));
        }
        Ok(())
    }

    pub fn enable_case_sensitive(dir: &Path) -> Result<(), String> {
        if let Ok(true) = is_case_sensitive(dir) {
            return Ok(());
        }
        let handle = open_dir_handle(dir, true)?;
        let info = FileCaseSensitiveInfo {
            flags: FILE_CS_FLAG_CASE_SENSITIVE_DIR,
        };
        let ok = unsafe {
            SetFileInformationByHandle(
                handle,
                FILE_INFO_CASE_SENSITIVE,
                (&info as *const FileCaseSensitiveInfo).cast::<c_void>(),
                std::mem::size_of::<FileCaseSensitiveInfo>() as u32,
            )
        };
        let err = unsafe { GetLastError() };
        unsafe { CloseHandle(handle) };
        if ok == 0 {
            return Err(format!(
                "SetFileInformationByHandle(FileCaseSensitiveInfo) failed on '{}' (Win32 error {err}; ensure NTFS volume and Windows per-directory case sensitivity support)",
                dir.display()
            ));
        }
        Ok(())
    }
}

/// Enables per-directory NTFS case sensitivity (`FILE_CS_FLAG_CASE_SENSITIVE_DIR = 1`)
/// via native Win32 `SetFileInformationByHandle(FileCaseSensitiveInfo)` on Windows.
/// No-op on POSIX platforms (already case-sensitive).
pub fn enable_dir_case_sensitivity(dir: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        win_case_sensitive::enable_case_sensitive(dir)
    }
    #[cfg(not(windows))]
    {
        let _ = dir;
        Ok(())
    }
}

/// Queries whether `dir` has per-directory case sensitivity enabled.
pub fn is_dir_case_sensitive(dir: &Path) -> Result<bool, String> {
    #[cfg(windows)]
    {
        win_case_sensitive::is_case_sensitive(dir)
    }
    #[cfg(not(windows))]
    {
        let _ = dir;
        Ok(true)
    }
}

/// Extracts all normalized paths and unique parent/directory paths from an EROFS/AOSP `fs_config`
/// text block so case collisions and subdirectories can be pre-created before unpacking.
pub fn extract_paths_and_dirs_from_fs_config(
    raw_fs_config: &str,
    partition_prefix: &str,
) -> (Vec<String>, Vec<String>) {
    let mut paths = Vec::new();
    let mut dir_set = std::collections::BTreeSet::new();
    let prefix_slash = format!("{partition_prefix}/");

    for line in raw_fs_config.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.is_empty() {
            continue;
        }
        let raw_path = parts[0].replace('\\', "/");
        let norm_abs = if raw_path.starts_with('/') {
            raw_path.clone()
        } else {
            format!("/{raw_path}")
        };
        paths.push(norm_abs);

        let rel = if raw_path.starts_with('/') {
            // extract.erofs.exe emits partition-root-relative paths starting with '/'
            // (e.g. '/system/lib64/libPSI.so' for SAR system.img -> '<dest>/system/lib64/libPSI.so').
            raw_path.trim_start_matches('/')
        } else if raw_path == partition_prefix || raw_path.is_empty() {
            ""
        } else if let Some(rest) = raw_path.strip_prefix(&prefix_slash) {
            rest
        } else {
            raw_path.as_str()
        };
        if rel.is_empty() {
            continue;
        }
        // Every parent segment is a directory
        let segs: Vec<&str> = rel.split('/').filter(|s| !s.is_empty()).collect();
        for i in 1..segs.len() {
            dir_set.insert(segs[..i].join("/"));
        }
        // Mode 0755 / 0750 / 0751 / 0771 / 0777 / 0555 directories without children:
        // fs_config lacks file-type bits, so we pre-create all parent directories above
        // (and any path referenced as a parent of another entry).
    }

    let mut dirs: Vec<String> = dir_set.into_iter().collect();
    dirs.sort_by_key(|d| (d.matches('/').count(), d.clone()));
    (paths, dirs)
}

/// Prepares `dest_root` and every empty subdirectory in `relative_dirs` (parent-before-child)
/// with Win32 NTFS per-directory case sensitivity enabled immediately after creation.
///
/// Preflight / fail-fast gate: if enabling case sensitivity fails on any directory AND
/// `case_collisions` is non-empty, returns `Err(TsuError::CaseCollisionBlocked)` so extraction
/// never silently overwrites colliding files (e.g. `libPSI.so` vs `libpsi.so`).
pub fn prepare_case_sensitive_extract_tree(
    partition_name: &str,
    dest_root: &Path,
    relative_dirs: &[String],
    case_collisions: &[CaseCollision],
) -> TsuResult<bool> {
    prepare_case_sensitive_extract_tree_with(
        partition_name,
        dest_root,
        relative_dirs,
        case_collisions,
        enable_dir_case_sensitivity,
    )
}

pub fn create_case_sensitive_ready_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        win_case_sensitive::create_dir_with_owner_full_access(dir)
    }
    #[cfg(not(windows))]
    {
        fs::create_dir_all(dir)
    }
}

pub fn prepare_case_sensitive_extract_tree_with<F>(
    partition_name: &str,
    dest_root: &Path,
    relative_dirs: &[String],
    case_collisions: &[CaseCollision],
    mut enable_fn: F,
) -> TsuResult<bool>
where
    F: FnMut(&Path) -> Result<(), String>,
{
    create_case_sensitive_ready_dir(dest_root)?;
    let mut first_error: Option<String> = None;

    if let Err(err) = enable_fn(dest_root) {
        first_error = Some(err);
    }

    // Sort parent-before-child and create every empty subdirectory, immediately setting the
    // case-sensitive flag on each empty directory (Win32 does not inherit the flag).
    let mut sorted_dirs: Vec<String> = relative_dirs
        .iter()
        .map(|d| d.replace('\\', "/").trim_matches('/').to_string())
        .filter(|d| !d.is_empty())
        .collect();
    sorted_dirs.sort_by_key(|d| (d.matches('/').count(), d.clone()));
    sorted_dirs.dedup();

    // Ensure every intermediate ancestor is created and flagged before children
    let mut expanded_dirs = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for d in &sorted_dirs {
        let mut accum = String::new();
        for seg in d.split('/').filter(|s| !s.is_empty()) {
            if !accum.is_empty() {
                accum.push('/');
            }
            accum.push_str(seg);
            if seen.insert(accum.clone()) {
                expanded_dirs.push(accum.clone());
            }
        }
    }

    if let Some(reason) = first_error {
        if !case_collisions.is_empty() {
            return Err(TsuError::CaseCollisionBlocked {
                partition: partition_name.to_string(),
                collision_count: case_collisions.len(),
                collisions: case_collisions
                    .iter()
                    .map(|c| c.paths.join(" vs "))
                    .collect(),
                reason,
            });
        }
        return Ok(false);
    }

    for rel in &expanded_dirs {
        let sub = dest_root.join(rel);
        if !sub.exists() {
            create_case_sensitive_ready_dir(&sub)?;
        }
        if let Err(err) = enable_fn(&sub) {
            if !case_collisions.is_empty() {
                return Err(TsuError::CaseCollisionBlocked {
                    partition: partition_name.to_string(),
                    collision_count: case_collisions.len(),
                    collisions: case_collisions
                        .iter()
                        .map(|c| c.paths.join(" vs "))
                        .collect(),
                    reason: err,
                });
            }
            return Ok(false);
        }
    }

    Ok(true)
}

fn escape_fc_regex(path: &str) -> String {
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

/// Detects case-insensitive filename collisions within the same directory
/// (e.g. `/system/lib/libPSI.so` vs `/system/lib/libpsi.so`), which overwrite
/// each other silently on Windows NTFS during extraction.
pub fn detect_case_collisions(ext4_paths: &[String]) -> Vec<CaseCollision> {
    let mut groups: std::collections::BTreeMap<(String, String), (String, Vec<String>)> =
        std::collections::BTreeMap::new();

    for path in ext4_paths {
        let trimmed = path.trim_end_matches('/');
        if trimmed.is_empty() || trimmed == "/" {
            continue;
        }
        let (parent, leaf) = match trimmed.rsplit_once('/') {
            Some(("", name)) => ("/", name),
            Some((dir, name)) => (dir, name),
            None => ("/", trimmed),
        };
        if leaf.is_empty() {
            continue;
        }
        let key = (parent.to_ascii_lowercase(), leaf.to_ascii_lowercase());
        let entry = groups
            .entry(key)
            .or_insert_with(|| (parent.to_string(), Vec::new()));
        if !entry.1.iter().any(|existing| existing == trimmed) {
            entry.1.push(trimmed.to_string());
        }
    }

    groups
        .into_values()
        .filter(|(_, paths)| paths.len() > 1)
        .map(|(parent_dir, mut paths)| {
            paths.sort();
            CaseCollision { parent_dir, paths }
        })
        .collect()
}

fn is_windows_reserved_name(name: &str) -> bool {
    let upper = name
        .split('.')
        .next()
        .unwrap_or(name)
        .to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON" | "PRN" | "AUX" | "NUL"
            | "COM1" | "COM2" | "COM3" | "COM4" | "COM5" | "COM6" | "COM7" | "COM8" | "COM9"
            | "LPT1" | "LPT2" | "LPT3" | "LPT4" | "LPT5" | "LPT6" | "LPT7" | "LPT8" | "LPT9"
    )
}

#[derive(Debug, Clone)]
struct DebugfsEntry {
    inode: u64,
    mode_octal: String,
    uid: u32,
    gid: u32,
    ext4_path: String,
    is_dir: bool,
}

fn parse_debugfs_ls_p_line(parent_ext4: &str, line: &str) -> Option<DebugfsEntry> {
    let trimmed = line.trim();
    if !trimmed.starts_with('/') {
        return None;
    }
    // Format: /<inode>/<octal_mode>/<uid>/<gid>/<name>/<size_or_empty>/
    let parts: Vec<&str> = trimmed.split('/').collect();
    if parts.len() < 6 {
        return None;
    }
    let inode = parts[1].parse::<u64>().ok()?;
    let full_mode = u32::from_str_radix(parts[2], 8).ok()?;
    let uid = parts[3].parse::<u32>().ok()?;
    let gid = parts[4].parse::<u32>().ok()?;
    let name = parts[5];
    if name.is_empty() || name == "." || name == ".." {
        return None;
    }
    let file_type = full_mode & 0o170000;
    let is_dir = file_type == 0o040000;
    let mode_octal = format!("{:04o}", full_mode & 0o7777);
    let ext4_path = if parent_ext4 == "/" {
        format!("/{name}")
    } else {
        format!("{parent_ext4}/{name}")
    };
    Some(DebugfsEntry {
        inode,
        mode_octal,
        uid,
        gid,
        ext4_path,
        is_dir,
    })
}

fn parse_debugfs_ea_batch(output: &str) -> std::collections::BTreeMap<u64, String> {
    let mut map = std::collections::BTreeMap::new();
    let mut current_inode: Option<u64> = None;

    for line in output.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("debugfs: ea_get <") {
            if let Some((ino_str, _)) = rest.split_once('>') {
                current_inode = ino_str.parse::<u64>().ok();
            }
            continue;
        }
        if let Some(ino) = current_inode {
            if t.starts_with("security.selinux") {
                if let Some(start) = t.find('"') {
                    let after = &t[start + 1..];
                    if let Some(end) = after.rfind('"') {
                        let raw_val = &after[..end];
                        let clean = raw_val
                            .replace("\\000", "")
                            .trim_matches('\0')
                            .trim()
                            .to_string();
                        if !clean.is_empty() {
                            map.insert(ino, clean);
                        }
                    }
                }
                current_inode = None;
            }
        }
    }
    map
}

fn send_ext4_log(tx: &Option<mpsc::UnboundedSender<LogLine>>, stream: &str, line: impl Into<String>) {
    if let Some(sender) = tx {
        let _ = sender.send(LogLine {
            stream: stream.to_string(),
            line: line.into(),
            timestamp: Utc::now().to_rfc3339(),
        });
    }
}

fn dir_total_bytes(root: &Path) -> u64 {
    walkdir::WalkDir::new(root)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
        .map(|e| e.metadata().map(|m| m.len()).unwrap_or(0))
        .sum()
}

fn write_temp_debugfs_cmd(name: &str, content: &str) -> TsuResult<PathBuf> {
    let ts = Utc::now().timestamp_nanos_opt().unwrap_or(0);
    let path = std::env::temp_dir().join(format!("tsu_{name}_{ts}.cmd"));
    fs::write(&path, content)?;
    Ok(path)
}

impl FilesystemAdapter for Ext4Adapter {
    fn fs_name(&self) -> &'static str {
        "ext4"
    }

    fn is_available(&self, bin_mgr: &BinManager) -> bool {
        bin_mgr.has_binary("debugfs.exe")
            && (bin_mgr.has_binary("mke2fs.exe") || bin_mgr.has_binary("mkfs.ext4.exe"))
    }

    fn unpack<'a>(
        &'a self,
        bin_mgr: &'a BinManager,
        image_path: &'a Path,
        partition_name: &'a str,
        work_partitions_dir: &'a Path,
        work_config_dir: &'a Path,
        log_tx: Option<mpsc::UnboundedSender<LogLine>>,
        cancel: Option<watch::Receiver<bool>>,
    ) -> BoxFuture<'a, TsuResult<PartitionUnpackResult>> {
        Box::pin(async move {
            if !bin_mgr.has_binary("debugfs.exe") {
                return Err(TsuError::ExternalBinaryRequired(
                    "ext4 unpack requires debugfs.exe in bin/".to_string(),
                ));
            }
            fs::create_dir_all(work_partitions_dir)?;
            fs::create_dir_all(work_config_dir)?;

            // Auto-convert sparse input if someone calls Ext4Adapter::unpack directly
            let owned_raw;
            let raw_path = if inspect_image(image_path)?.kind == ImageKind::AndroidSparse {
                let tmp_raw = work_partitions_dir.join(format!("{partition_name}.tmp_raw.img"));
                owned_raw = sparse_to_raw(bin_mgr, image_path, &tmp_raw, log_tx.clone(), cancel.clone()).await?;
                owned_raw.as_path()
            } else {
                image_path
            };
            let cyg_img = to_cygwin_path(raw_path);

            // Optional read-only sanity check via e2fsck -n (warn only, never abort on harmless flags)
            if bin_mgr.has_binary("e2fsck.exe") {
                let fsck_args = vec![OsString::from("-n"), OsString::from(&cyg_img)];
                if let Ok(fsck_out) = bin_mgr
                    .run_command("e2fsck.exe", &fsck_args, None, log_tx.clone(), cancel.clone())
                    .await
                {
                    if fsck_out.exit_code != 0 {
                        send_ext4_log(
                            &log_tx,
                            "stderr",
                            format!(
                                "Warning: e2fsck -n returned exit {} on {} (continuing read-only extract)",
                                fsck_out.exit_code, partition_name
                            ),
                        );
                    }
                }
            }

            // BFS traversal via batched `debugfs -f` `ls -p` calls BEFORE extracting,
            // so Windows NTFS case collisions (e.g. libPSI.so vs libpsi.so) are flagged first.
            let mut entries: Vec<DebugfsEntry> = vec![DebugfsEntry {
                inode: 2,
                mode_octal: "0755".to_string(),
                uid: 0,
                gid: 0,
                ext4_path: "/".to_string(),
                is_dir: true,
            }];
            let mut dir_queue: Vec<String> = vec!["/".to_string()];
            let mut skipped_names: Vec<String> = Vec::new();
            let mut seen_inodes = std::collections::BTreeSet::new();
            seen_inodes.insert(2u64);

            while !dir_queue.is_empty() {
                let batch = std::mem::take(&mut dir_queue);
                let mut cmd_buf = String::new();
                for d in &batch {
                    let escaped = d.replace('"', "\\\"");
                    cmd_buf.push_str(&format!("ls -p \"{escaped}\"\n"));
                }
                let cmd_file = write_temp_debugfs_cmd("ls", &cmd_buf)?;
                let cyg_cmd = to_cygwin_path(&cmd_file);
                let ls_args = vec![
                    OsString::from("-f"),
                    OsString::from(&cyg_cmd),
                    OsString::from(&cyg_img),
                ];
                let ls_out = bin_mgr
                    .run_command("debugfs.exe", &ls_args, None, None, cancel.clone())
                    .await;
                let _ = fs::remove_file(&cmd_file);
                let ls_out = ls_out?;

                let mut current_dir = String::from("/");
                for line in ls_out.stdout.lines() {
                    let t = line.trim();
                    if let Some(rest) = t.strip_prefix("debugfs: ls -p ") {
                        current_dir = rest.trim_matches('"').replace("\\\"", "\"");
                        continue;
                    }
                    if let Some(entry) = parse_debugfs_ls_p_line(&current_dir, t) {
                        if entry.ext4_path == "/lost+found" {
                            continue;
                        }
                        let leaf = entry.ext4_path.rsplit('/').next().unwrap_or("");
                        if is_windows_reserved_name(leaf) {
                            skipped_names.push(entry.ext4_path.clone());
                            continue;
                        }
                        if entry.is_dir && seen_inodes.insert(entry.inode) {
                            dir_queue.push(entry.ext4_path.clone());
                        }
                        entries.push(entry);
                    }
                }
            }

            let all_paths: Vec<String> = entries.iter().map(|e| e.ext4_path.clone()).collect();
            let case_collisions = detect_case_collisions(&all_paths);
            if !case_collisions.is_empty() {
                let report_path =
                    work_config_dir.join(format!("{partition_name}_case_collisions.json"));
                let _ = fs::write(
                    &report_path,
                    serde_json::to_string_pretty(&case_collisions).unwrap_or_default(),
                );
                send_ext4_log(
                    &log_tx,
                    "stderr",
                    format!(
                        "WARNING: Detected {} Windows NTFS case-collision group(s) in '{}' before extraction! Report saved to {}",
                        case_collisions.len(),
                        partition_name,
                        report_path.display()
                    ),
                );
                for cc in &case_collisions {
                    send_ext4_log(
                        &log_tx,
                        "stderr",
                        format!("  NTFS collision in {}: {}", cc.parent_dir, cc.paths.join(" <-> ")),
                    );
                }
            }

            if !skipped_names.is_empty() {
                send_ext4_log(
                    &log_tx,
                    "stderr",
                    format!(
                        "Skipped {} Windows-reserved entry name(s): {}",
                        skipped_names.len(),
                        skipped_names.join(", ")
                    ),
                );
            }

            let dest_dir = work_partitions_dir.join(partition_name);
            if dest_dir.exists() {
                fs::remove_dir_all(&dest_dir)?;
            }
            let rel_dirs: Vec<String> = entries
                .iter()
                .filter(|e| e.is_dir && e.ext4_path != "/")
                .map(|e| e.ext4_path.trim_start_matches('/').to_string())
                .collect();
            let cs_enabled = prepare_case_sensitive_extract_tree(
                partition_name,
                &dest_dir,
                &rel_dirs,
                &case_collisions,
            )?;
            if !cs_enabled {
                send_ext4_log(
                    &log_tx,
                    "stderr",
                    "Note: NTFS per-directory case sensitivity was not enabled (no collisions detected, proceeding safely)",
                );
            }
            let cyg_dest = to_cygwin_path(&dest_dir);

            // Extract tree via debugfs rdump
            send_ext4_log(
                &log_tx,
                "sys",
                format!("Extracting ext4 tree via debugfs rdump -> {}", dest_dir.display()),
            );
            let rdump_cmd = format!("rdump / \"{cyg_dest}\"");
            let rdump_args = vec![
                OsString::from("-R"),
                OsString::from(rdump_cmd),
                OsString::from(&cyg_img),
            ];
            let rdump_out = bin_mgr
                .run_command("debugfs.exe", &rdump_args, None, log_tx.clone(), cancel.clone())
                .await?;
            if rdump_out.exit_code != 0 {
                return Err(TsuError::ProcessFailed {
                    binary: "debugfs.exe".to_string(),
                    exit_code: rdump_out.exit_code,
                    stderr: rdump_out.stderr,
                });
            }
            if !rdump_out.stderr.trim().is_empty() {
                let warn_count = rdump_out
                    .stderr
                    .lines()
                    .filter(|l| !l.trim().is_empty() && !l.starts_with("debugfs "))
                    .count();
                if warn_count > 0 {
                    send_ext4_log(
                        &log_tx,
                        "stderr",
                        format!("debugfs rdump reported {warn_count} warning/skip line(s)"),
                    );
                }
            }

            // Collect SELinux xattrs in batched `debugfs -f` `ea_get <inode> security.selinux` calls
            let mut ea_map: std::collections::BTreeMap<u64, String> =
                std::collections::BTreeMap::new();
            let unique_inodes: Vec<u64> = entries
                .iter()
                .map(|e| e.inode)
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect();

            for chunk in unique_inodes.chunks(400) {
                let mut cmd_buf = String::new();
                for ino in chunk {
                    cmd_buf.push_str(&format!("ea_get <{ino}> security.selinux\n"));
                }
                let cmd_file = write_temp_debugfs_cmd("ea", &cmd_buf)?;
                let cyg_cmd = to_cygwin_path(&cmd_file);
                let ea_args = vec![
                    OsString::from("-f"),
                    OsString::from(&cyg_cmd),
                    OsString::from(&cyg_img),
                ];
                let ea_out = bin_mgr
                    .run_command("debugfs.exe", &ea_args, None, None, cancel.clone())
                    .await;
                let _ = fs::remove_file(&cmd_file);
                if let Ok(out) = ea_out {
                    ea_map.extend(parse_debugfs_ea_batch(&out.stdout));
                }
            }

            // Serialize fs_config and file_contexts
            let mut fs_cfg_lines = Vec::with_capacity(entries.len());
            let mut fc_lines = Vec::with_capacity(entries.len());
            let default_ctx = ea_map
                .get(&2)
                .cloned()
                .unwrap_or_else(|| format!("u:object_r:{partition_name}_file:s0"));

            for e in &entries {
                let rel_trimmed = e.ext4_path.trim_start_matches('/');
                let fs_path = if rel_trimmed.is_empty() {
                    partition_name.to_string()
                } else {
                    format!("{partition_name}/{rel_trimmed}")
                };
                fs_cfg_lines.push(format!("{} {} {} {}", fs_path, e.uid, e.gid, e.mode_octal));

                let fc_path = format!("/{fs_path}");
                let ctx = ea_map.get(&e.inode).cloned().unwrap_or_else(|| default_ctx.clone());
                fc_lines.push(format!("{} {}", escape_fc_regex(&fc_path), ctx));
            }

            let fs_cfg_path = work_config_dir.join(format!("{partition_name}_fs_config"));
            let fc_path = work_config_dir.join(format!("{partition_name}_file_contexts"));
            fs::write(&fs_cfg_path, fs_cfg_lines.join("\n") + "\n")?;
            fs::write(&fc_path, fc_lines.join("\n") + "\n")?;

            // Remove empty extracted lost+found if debugfs rdump wrote it
            let lost_found = dest_dir.join("lost+found");
            if lost_found.is_dir() {
                if let Ok(mut rd) = fs::read_dir(&lost_found) {
                    if rd.next().is_none() {
                        let _ = fs::remove_dir(&lost_found);
                    }
                }
            }

            send_ext4_log(
                &log_tx,
                "sys",
                format!(
                    "Unpacked ext4 '{}': {} metadata entries, {} SELinux labels extracted",
                    partition_name,
                    entries.len(),
                    ea_map.len()
                ),
            );

            Ok(PartitionUnpackResult {
                partition: partition_name.to_string(),
                fs_type: "ext4".to_string(),
                output_dir: dest_dir,
                fs_config_path: Some(fs_cfg_path),
                file_contexts_path: Some(fc_path),
                case_collisions,
            })
        })
    }

    fn repack<'a>(
        &'a self,
        bin_mgr: &'a BinManager,
        partition_name: &'a str,
        partition_root: &'a Path,
        work_config_dir: &'a Path,
        out_dir: &'a Path,
        dry_run: bool,
        log_tx: Option<mpsc::UnboundedSender<LogLine>>,
        cancel: Option<watch::Receiver<bool>>,
    ) -> BoxFuture<'a, TsuResult<PartitionRepackResult>> {
        Box::pin(async move {
            let fs_cfg_path = work_config_dir.join(format!("{partition_name}_fs_config"));
            let fc_path = work_config_dir.join(format!("{partition_name}_file_contexts"));

            let fs_entries = if fs_cfg_path.is_file() {
                parse_fs_config(&fs::read_to_string(&fs_cfg_path)?)?
            } else {
                Vec::new()
            };
            let fc_entries = if fc_path.is_file() {
                parse_file_contexts(&fs::read_to_string(&fc_path)?)?
            } else {
                Vec::new()
            };

            let validation = validate_partition_metadata(
                partition_name,
                partition_root,
                &fs_entries,
                &fc_entries,
            )?;
            if !validation.is_complete {
                return Err(TsuError::MetadataCoverageIncomplete {
                    missing_fs_config: validation.missing_fs_config,
                    missing_file_contexts: validation.missing_file_contexts,
                });
            }

            if dry_run {
                return Ok(PartitionRepackResult {
                    partition: partition_name.to_string(),
                    fs_type: "ext4".to_string(),
                    dry_run: true,
                    output_image: None,
                    validation,
                });
            }

            let mkfs_bin = if bin_mgr.has_binary("mke2fs.exe") {
                "mke2fs.exe"
            } else if bin_mgr.has_binary("mkfs.ext4.exe") {
                "mkfs.ext4.exe"
            } else {
                return Err(TsuError::ExternalBinaryRequired(
                    "mke2fs.exe / mkfs.ext4.exe required for ext4 repack".to_string(),
                ));
            };

            fs::create_dir_all(out_dir)?;
            let ts_str = Utc::now().format("%Y%m%d_%H%M%S").to_string();
            let out_img = out_dir.join(format!("{partition_name}_{ts_str}.img"));

            // Preserve original raw partition size when present & sufficient; otherwise add 25% + 16 MB headroom
            let data_bytes = dir_total_bytes(partition_root);
            let min_bytes = 32u64 * 1024 * 1024;
            let block_size = 4096u64;
            let ref_raw = work_config_dir
                .parent()
                .map(|w| w.join("images").join(format!("{partition_name}.raw.img")));
            let ref_size = ref_raw
                .as_deref()
                .and_then(|p| fs::metadata(p).ok())
                .map(|m| m.len())
                .filter(|&sz| sz >= min_bytes && sz > data_bytes + 32 * 1024 * 1024);
            let raw_target = match ref_size {
                Some(sz) => sz,
                None => ((data_bytes as f64 * 1.25) as u64 + 16 * 1024 * 1024).max(min_bytes),
            };
            let aligned_bytes = (raw_target / block_size) * block_size;
            let block_count = aligned_bytes / block_size;

            let f = File::create(&out_img)?;
            f.set_len(aligned_bytes)?;
            drop(f);

            let mkfs_args = vec![
                OsString::from("-t"),
                OsString::from("ext4"),
                OsString::from("-b"),
                OsString::from("4096"),
                OsString::from("-L"),
                OsString::from(partition_name),
                OsString::from("-O"),
                OsString::from("ext_attr,dir_index,filetype,extent,sparse_super,large_file"),
                OsString::from("-F"),
                out_img.clone().into_os_string(),
                OsString::from(block_count.to_string()),
            ];
            let mkfs_out = bin_mgr
                .run_command(mkfs_bin, &mkfs_args, None, log_tx.clone(), cancel.clone())
                .await?;
            if mkfs_out.exit_code != 0 {
                return Err(TsuError::ProcessFailed {
                    binary: mkfs_bin.to_string(),
                    exit_code: mkfs_out.exit_code,
                    stderr: mkfs_out.stderr,
                });
            }

            if bin_mgr.has_binary("e2fsdroid.exe") {
                // svoboda18 e2fsdroid.exe expects relative forward-slash paths under cwd
                // (it prepends cwd when an arg does not start with '/').
                let project_root = work_config_dir
                    .parent()
                    .and_then(|w| w.parent())
                    .unwrap_or(out_dir);
                let rel_fwd = |p: &Path| -> String {
                    p.strip_prefix(project_root)
                        .unwrap_or(p)
                        .to_string_lossy()
                        .replace('\\', "/")
                };
                let droid_args = vec![
                    OsString::from("-e"),
                    OsString::from("-f"),
                    OsString::from(rel_fwd(partition_root)),
                    OsString::from("-C"),
                    OsString::from(rel_fwd(&fs_cfg_path)),
                    OsString::from("-S"),
                    OsString::from(rel_fwd(&fc_path)),
                    OsString::from("-a"),
                    OsString::from(format!("/{partition_name}")),
                    OsString::from(rel_fwd(&out_img)),
                ];
                let droid_out = bin_mgr
                    .run_command(
                        "e2fsdroid.exe",
                        &droid_args,
                        Some(project_root),
                        log_tx.clone(),
                        cancel,
                    )
                    .await?;
                if droid_out.exit_code != 0 {
                    return Err(TsuError::ProcessFailed {
                        binary: "e2fsdroid.exe".to_string(),
                        exit_code: droid_out.exit_code,
                        stderr: droid_out.stderr,
                    });
                }
            } else {
                send_ext4_log(
                    &log_tx,
                    "stderr",
                    "e2fsdroid.exe not found; created empty formatted ext4 image only",
                );
            }

            Ok(PartitionRepackResult {
                partition: partition_name.to_string(),
                fs_type: "ext4".to_string(),
                dry_run: false,
                output_image: Some(out_img),
                validation,
            })
        })
    }
}

pub struct F2fsAdapter;

impl FilesystemAdapter for F2fsAdapter {
    fn fs_name(&self) -> &'static str {
        "f2fs"
    }

    fn is_available(&self, bin_mgr: &BinManager) -> bool {
        let st = crate::f2fs::check_f2fs_tools(bin_mgr);
        st.unpack_ready && st.repack_ready
    }

    fn unpack<'a>(
        &'a self,
        bin_mgr: &'a BinManager,
        image_path: &'a Path,
        partition_name: &'a str,
        work_partitions_dir: &'a Path,
        work_config_dir: &'a Path,
        log_tx: Option<mpsc::UnboundedSender<LogLine>>,
        cancel: Option<watch::Receiver<bool>>,
    ) -> BoxFuture<'a, TsuResult<PartitionUnpackResult>> {
        Box::pin(async move {
            crate::f2fs::unpack_f2fs_partition(
                bin_mgr,
                image_path,
                partition_name,
                work_partitions_dir,
                work_config_dir,
                log_tx,
                cancel,
            )
            .await
        })
    }

    fn repack<'a>(
        &'a self,
        bin_mgr: &'a BinManager,
        partition_name: &'a str,
        partition_root: &'a Path,
        work_config_dir: &'a Path,
        out_dir: &'a Path,
        dry_run: bool,
        log_tx: Option<mpsc::UnboundedSender<LogLine>>,
        cancel: Option<watch::Receiver<bool>>,
    ) -> BoxFuture<'a, TsuResult<PartitionRepackResult>> {
        Box::pin(async move {
            crate::f2fs::repack_f2fs_partition(
                bin_mgr,
                partition_name,
                partition_root,
                work_config_dir,
                out_dir,
                dry_run,
                None,
                log_tx,
                cancel,
            )
            .await
        })
    }
}

pub fn adapter_for_kind(kind: ImageKind) -> Option<Box<dyn FilesystemAdapter>> {
    match kind {
        ImageKind::Erofs => Some(Box::new(ErofsAdapter)),
        ImageKind::Ext4 => Some(Box::new(Ext4Adapter)),
        ImageKind::F2fs => Some(Box::new(F2fsAdapter)),
        _ => None,
    }
}

pub async fn unpack_partition(
    bin_mgr: &BinManager,
    pm: &ProjectManager,
    slug: &str,
    partition_name: &str,
    log_tx: Option<mpsc::UnboundedSender<LogLine>>,
    cancel: Option<watch::Receiver<bool>>,
) -> TsuResult<PartitionUnpackResult> {
    validate_filename(partition_name)?;
    let dir = pm.project_dir(slug)?;
    let img_name = if partition_name.ends_with(".img") {
        partition_name.to_string()
    } else {
        format!("{partition_name}.img")
    };
    let clean_name = img_name.strip_suffix(".img").unwrap_or(partition_name);

    let img_path = {
        let w = dir.join("work/images").join(&img_name);
        if w.is_file() {
            w
        } else {
            dir.join("stock").join(&img_name)
        }
    };
    if !img_path.is_file() {
        return Err(TsuError::InvalidArgument(format!(
            "Partition image '{img_name}' not found in work/images/ or stock/"
        )));
    }

    let info = inspect_image(&img_path)?;
    let raw_img = if info.kind == ImageKind::AndroidSparse {
        let dst = dir.join("work/images").join(format!("{clean_name}.raw.img"));
        sparse_to_raw(bin_mgr, &img_path, &dst, log_tx.clone(), cancel.clone()).await?
    } else {
        img_path
    };

    let raw_info = inspect_image(&raw_img)?;
    let adapter = adapter_for_kind(raw_info.kind).ok_or_else(|| {
        TsuError::InvalidImage(format!(
            "Unsupported filesystem '{:?}' for partition '{clean_name}'",
            raw_info.kind
        ))
    })?;

    adapter
        .unpack(
            bin_mgr,
            &raw_img,
            clean_name,
            &dir.join("work/partitions"),
            &dir.join("work/config"),
            log_tx,
            cancel,
        )
        .await
}

pub async fn repack_partition(
    bin_mgr: &BinManager,
    pm: &ProjectManager,
    slug: &str,
    partition_name: &str,
    dry_run: bool,
    log_tx: Option<mpsc::UnboundedSender<LogLine>>,
    cancel: Option<watch::Receiver<bool>>,
) -> TsuResult<PartitionRepackResult> {
    validate_filename(partition_name)?;
    let dir = pm.project_dir(slug)?;
    let clean_name = partition_name.strip_suffix(".img").unwrap_or(partition_name);
    let part_root = dir.join("work/partitions").join(clean_name);
    if !part_root.is_dir() {
        return Err(TsuError::InvalidArgument(format!(
            "Unpacked partition directory not found: {}",
            part_root.display()
        )));
    }

    // Choose adapter from existing raw/work/stock image format (including sparse inner_kind
    // or saved F2FS superblock metadata), defaulting to EROFS.
    let detected_kind = {
        let f2fs_sb_marker = dir.join("work/config").join(format!("{clean_name}_f2fs_super.json"));
        let raw_c = dir.join("work/images").join(format!("{clean_name}.raw.img"));
        let img_c = dir.join("work/images").join(format!("{clean_name}.img"));
        let stock_c = dir.join("stock").join(format!("{clean_name}.img"));
        let effective = |p: &Path| {
            inspect_image(p).ok().map(|i| {
                if i.kind == ImageKind::AndroidSparse {
                    i.inner_kind.unwrap_or(i.kind)
                } else {
                    i.kind
                }
            })
        };
        if f2fs_sb_marker.is_file() {
            Some(ImageKind::F2fs)
        } else if raw_c.is_file() {
            effective(&raw_c)
        } else if img_c.is_file() {
            effective(&img_c)
        } else if stock_c.is_file() {
            effective(&stock_c)
        } else {
            None
        }
    };
    let adapter: Box<dyn FilesystemAdapter> = match detected_kind {
        Some(ImageKind::Ext4) => Box::new(Ext4Adapter),
        Some(ImageKind::F2fs) => Box::new(F2fsAdapter),
        _ => Box::new(ErofsAdapter),
    };
    adapter
        .repack(
            bin_mgr,
            clean_name,
            &part_root,
            &dir.join("work/config"),
            &dir.join("out"),
            dry_run,
            log_tx,
            cancel,
        )
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn detect_image_magics() {
        let tmp = tempdir().unwrap();

        // Android sparse magic 0xED26FF3A LE
        let sparse = tmp.path().join("sparse.img");
        let mut sbuf = vec![0u8; 64];
        sbuf[0..4].copy_from_slice(&SPARSE_HEADER_MAGIC.to_le_bytes());
        sbuf[4..6].copy_from_slice(&1u16.to_le_bytes());
        sbuf[12..16].copy_from_slice(&4096u32.to_le_bytes());
        sbuf[16..20].copy_from_slice(&10u32.to_le_bytes());
        fs::write(&sparse, &sbuf).unwrap();
        let si = inspect_image(&sparse).unwrap();
        assert_eq!(si.kind, ImageKind::AndroidSparse);
        assert_eq!(si.sparse_info.unwrap().block_size, 4096);

        // EROFS magic at 1024
        let erofs = tmp.path().join("system.img");
        let mut ebuf = vec![0u8; 2048];
        ebuf[1024..1028].copy_from_slice(&EROFS_SUPER_MAGIC_V1.to_le_bytes());
        fs::write(&erofs, &ebuf).unwrap();
        assert_eq!(inspect_image(&erofs).unwrap().kind, ImageKind::Erofs);

        // EXT4 magic at 1080
        let ext4 = tmp.path().join("ext4.img");
        let mut xbuf = vec![0u8; 2048];
        xbuf[1080..1082].copy_from_slice(&EXT4_SUPER_MAGIC.to_le_bytes());
        fs::write(&ext4, &xbuf).unwrap();
        assert_eq!(inspect_image(&ext4).unwrap().kind, ImageKind::Ext4);

        // F2FS magic at 1024 with superblock metadata
        let f2fs = tmp.path().join("f2fs.img");
        let mut fbuf = vec![0u8; 4096];
        fbuf[1024..1028].copy_from_slice(&F2FS_SUPER_MAGIC.to_le_bytes());
        fbuf[1024 + 16..1024 + 20].copy_from_slice(&12u32.to_le_bytes());
        fbuf[1024 + 36..1024 + 44].copy_from_slice(&8192u64.to_le_bytes());
        fbuf[1024 + 2180..1024 + 2184].copy_from_slice(
            &(crate::f2fs::F2FS_FEATURE_RO | crate::f2fs::F2FS_FEATURE_VERITY).to_le_bytes(),
        );
        fs::write(&f2fs, &fbuf).unwrap();
        let fi = inspect_image(&f2fs).unwrap();
        assert_eq!(fi.kind, ImageKind::F2fs);
        let finfo = fi.f2fs_info.expect("expected parsed f2fs_info");
        assert_eq!(finfo.block_size, 4096);
        assert_eq!(finfo.block_count, 8192);
        assert!(finfo.features.ro);
        assert!(finfo.features.verity);

        // AVB0 vbmeta
        let vb = tmp.path().join("vbmeta.img");
        let mut vbuf = vec![0u8; 256];
        vbuf[0..4].copy_from_slice(b"AVB0");
        fs::write(&vb, &vbuf).unwrap();
        assert_eq!(inspect_image(&vb).unwrap().kind, ImageKind::AvbVbmeta);

        // ANDROID! boot
        let boot = tmp.path().join("boot.img");
        let mut bbuf = vec![0u8; 64];
        bbuf[0..8].copy_from_slice(b"ANDROID!");
        fs::write(&boot, &bbuf).unwrap();
        assert_eq!(inspect_image(&boot).unwrap().kind, ImageKind::AndroidBoot);

        // VNDRBOOT vendor_boot
        let vboot = tmp.path().join("vendor_boot.img");
        let mut vbbuf = vec![0u8; 64];
        vbbuf[0..8].copy_from_slice(b"VNDRBOOT");
        fs::write(&vboot, &vbbuf).unwrap();
        assert_eq!(inspect_image(&vboot).unwrap().kind, ImageKind::AndroidBoot);

        // CrAU payload
        let payload = tmp.path().join("payload.bin");
        fs::write(&payload, b"CrAU000000000000").unwrap();
        assert_eq!(inspect_image(&payload).unwrap().kind, ImageKind::OtaPayload);

        // Raw unknown
        let raw = tmp.path().join("raw.bin");
        fs::write(&raw, vec![0xAAu8; 16]).unwrap();
        assert_eq!(inspect_image(&raw).unwrap().kind, ImageKind::RawUnknown);
    }

    #[test]
    fn debugfs_parsers_and_cygwin_path() {
        assert_eq!(
            to_cygwin_path(Path::new(r"\\?\D:\my-own-android_kitchen\bin\x.img")),
            "/cygdrive/d/my-own-android_kitchen/bin/x.img"
        );
        let dir_e = parse_debugfs_ls_p_line("/", "/12/040755/0/2000/app//").unwrap();
        assert!(dir_e.is_dir);
        assert_eq!(dir_e.inode, 12);
        assert_eq!(dir_e.mode_octal, "0755");
        assert_eq!((dir_e.uid, dir_e.gid), (0, 2000));
        assert_eq!(dir_e.ext4_path, "/app");

        let file_e = parse_debugfs_ls_p_line("/", "/305/100600/0/0/build.prop/4421/").unwrap();
        assert!(!file_e.is_dir);
        assert_eq!(file_e.mode_octal, "0600");
        assert_eq!(file_e.ext4_path, "/build.prop");
        assert!(parse_debugfs_ls_p_line("/", "/2/040755/0/0/.//").is_none());

        let ea_sample = "\
debugfs: ea_get <2> security.selinux
security.selinux (26) = \"u:object_r:vendor_file:s0\\000\"
debugfs: ea_get <305> security.selinux
security.selinux (26) = \"u:object_r:vendor_configs_file:s0\\000\"
";
        let ea = parse_debugfs_ea_batch(ea_sample);
        assert_eq!(ea.get(&2).map(String::as_str), Some("u:object_r:vendor_file:s0"));
        assert_eq!(ea.get(&305).map(String::as_str), Some("u:object_r:vendor_configs_file:s0"));
    }

    #[test]
    fn detects_ntfs_case_collisions() {
        let paths = vec![
            "/system/lib/libPSI.so".to_string(),
            "/system/lib/libpsi.so".to_string(),
            "/system/lib/liblog.so".to_string(),
            "/system/lib64/liblog.so".to_string(),
        ];
        let cols = detect_case_collisions(&paths);
        assert_eq!(cols.len(), 1);
        assert_eq!(cols[0].parent_dir, "/system/lib");
        assert_eq!(
            cols[0].paths,
            vec!["/system/lib/libPSI.so", "/system/lib/libpsi.so"]
        );
    }

    #[test]
    fn case_sensitive_extract_tree_marks_every_dir_and_fails_fast_on_collision() {
        let cfg = "\
system 0 0 0755
system/etc 0 0 0755
system/etc/Permissions 0 0 0755
system/etc/permissions 0 0 0755
system/lib64 0 0 0755
system/lib64/libPSI.so 0 0 0644
system/lib64/libpsi.so 0 0 0644
";
        let (paths, dirs) = extract_paths_and_dirs_from_fs_config(cfg, "system");
        let cols = detect_case_collisions(&paths);
        assert_eq!(cols.len(), 2);
        assert!(dirs.contains(&"lib64".to_string()));
        assert!(dirs.contains(&"etc".to_string()));

        // 1. Success path: every dir marked in parent-before-child order
        let tmp_ok = tempdir().unwrap();
        let root_ok = tmp_ok.path().join("system");
        let mut marked: Vec<PathBuf> = Vec::new();
        let enabled = prepare_case_sensitive_extract_tree_with(
            "system",
            &root_ok,
            &["system/lib64".to_string(), "system/etc".to_string()],
            &cols,
            |p| {
                // Directory must exist and be empty at the moment flag is applied
                assert!(p.is_dir());
                marked.push(p.to_path_buf());
                Ok(())
            },
        )
        .unwrap();
        assert!(enabled);
        assert_eq!(marked[0], root_ok);
        assert!(marked.contains(&root_ok.join("system")));
        assert!(marked.contains(&root_ok.join("system/lib64")));
        // Parent 'system' must be flagged BEFORE child 'system/lib64'
        let pos_parent = marked.iter().position(|p| p == &root_ok.join("system")).unwrap();
        let pos_child = marked
            .iter()
            .position(|p| p == &root_ok.join("system/lib64"))
            .unwrap();
        assert!(pos_parent < pos_child);

        // 2. Fail-fast path: when OS cannot set flag AND collisions exist -> CaseCollisionBlocked
        let tmp_fail = tempdir().unwrap();
        let root_fail = tmp_fail.path().join("system");
        let err = prepare_case_sensitive_extract_tree_with(
            "system",
            &root_fail,
            &["lib64".to_string()],
            &cols,
            |_| Err("Win32 error 50: ERROR_NOT_SUPPORTED".to_string()),
        )
        .unwrap_err();
        match err {
            TsuError::CaseCollisionBlocked {
                partition,
                collision_count,
                collisions,
                ..
            } => {
                assert_eq!(partition, "system");
                assert_eq!(collision_count, 2);
                assert!(collisions.iter().any(|c| c.contains("libPSI.so")));
            }
            other => panic!("expected CaseCollisionBlocked, got {other:?}"),
        }

        // 3. No collisions + OS error -> non-blocking Ok(false)
        let tmp_warn = tempdir().unwrap();
        let root_warn = tmp_warn.path().join("vendor");
        let res = prepare_case_sensitive_extract_tree_with(
            "vendor",
            &root_warn,
            &["lib64".to_string()],
            &[],
            |_| Err("simulated unsupported".to_string()),
        )
        .unwrap();
        assert!(!res);

        // 4. Live OS probe on a real empty temp directory
        let tmp_live = tempdir().unwrap();
        let live_dir = tmp_live.path().join("cs_live_test");
        fs::create_dir(&live_dir).unwrap();
        if enable_dir_case_sensitivity(&live_dir).is_ok() {
            assert!(is_dir_case_sensitive(&live_dir).unwrap_or(false));
            fs::write(live_dir.join("libPSI.so"), b"UPPER").unwrap();
            fs::write(live_dir.join("libpsi.so"), b"lower").unwrap();
            assert_eq!(fs::read(live_dir.join("libPSI.so")).unwrap(), b"UPPER");
            assert_eq!(fs::read(live_dir.join("libpsi.so")).unwrap(), b"lower");
        }
    }
}

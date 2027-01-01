use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, watch};

use crate::bin_manager::{BinManager, LogLine};
use crate::error::{TsuError, TsuResult};
use crate::metadata::{
    parse_file_contexts, parse_fs_config, validate_partition_metadata,
};
use crate::project_manager::{clean_display_path, ensure_inside_root, validate_filename};
use crate::unpack_repack::{
    inspect_image, raw_to_sparse, sparse_to_raw, to_forward_slash_path, ImageKind,
    PartitionRepackResult, PartitionUnpackResult, SPARSE_HEADER_MAGIC,
};

pub const F2FS_SUPER_OFFSET: usize = 1024;
pub const F2FS_SUPER_MAGIC: u32 = 0xF2F5_2010;
pub const F2FS_MIN_SB_LEN: usize = 2184;

pub const F2FS_FEATURE_ENCRYPT: u32 = 0x0001;
pub const F2FS_FEATURE_BLKZONED: u32 = 0x0002;
pub const F2FS_FEATURE_ATOMIC_WRITE: u32 = 0x0004;
pub const F2FS_FEATURE_EXTRA_ATTR: u32 = 0x0008;
pub const F2FS_FEATURE_PRJQUOTA: u32 = 0x0010;
pub const F2FS_FEATURE_INODE_CHKSUM: u32 = 0x0020;
pub const F2FS_FEATURE_FLEXIBLE_INLINE_XATTR: u32 = 0x0040;
pub const F2FS_FEATURE_QUOTA_INO: u32 = 0x0080;
pub const F2FS_FEATURE_INODE_CRTIME: u32 = 0x0100;
pub const F2FS_FEATURE_LOST_FOUND: u32 = 0x0200;
pub const F2FS_FEATURE_VERITY: u32 = 0x0400;
pub const F2FS_FEATURE_SB_CHKSUM: u32 = 0x0800;
pub const F2FS_FEATURE_CASEFOLD: u32 = 0x1000;
pub const F2FS_FEATURE_COMPRESSION: u32 = 0x2000;
pub const F2FS_FEATURE_RO: u32 = 0x4000;

/// Windows NTSTATUS `STATUS_DLL_NOT_FOUND` (0xC0000135 as signed i32).
pub const WIN_STATUS_DLL_NOT_FOUND: i32 = -1073741515;
/// Windows NTSTATUS `STATUS_INVALID_IMAGE_FORMAT` (0xC000007B as signed i32).
pub const WIN_STATUS_INVALID_IMAGE_FORMAT: i32 = -1073741701;

const SPARSE_CHUNK_RAW: u16 = 0xCAC1;
const SPARSE_CHUNK_FILL: u16 = 0xCAC2;
const SPARSE_CHUNK_DONT_CARE: u16 = 0xCAC3;
const SPARSE_CHUNK_CRC32: u16 = 0xCAC4;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct F2fsFeatureFlags {
    pub raw: u32,
    pub ro: bool,
    pub encrypt: bool,
    pub verity: bool,
    pub compression: bool,
    pub casefold: bool,
    pub extra_attr: bool,
    pub project_quota: bool,
    pub quota_ino: bool,
    pub sb_chksum: bool,
    pub names: Vec<String>,
}

impl F2fsFeatureFlags {
    pub fn from_raw(raw: u32) -> Self {
        let ro = (raw & F2FS_FEATURE_RO) != 0;
        let encrypt = (raw & F2FS_FEATURE_ENCRYPT) != 0;
        let verity = (raw & F2FS_FEATURE_VERITY) != 0;
        let compression = (raw & F2FS_FEATURE_COMPRESSION) != 0;
        let casefold = (raw & F2FS_FEATURE_CASEFOLD) != 0;
        let extra_attr = (raw & F2FS_FEATURE_EXTRA_ATTR) != 0;
        let project_quota = (raw & F2FS_FEATURE_PRJQUOTA) != 0;
        let quota_ino = (raw & F2FS_FEATURE_QUOTA_INO) != 0;
        let sb_chksum = (raw & F2FS_FEATURE_SB_CHKSUM) != 0;

        let mut names = Vec::new();
        for (bit, name) in [
            (F2FS_FEATURE_RO, "ro"),
            (F2FS_FEATURE_COMPRESSION, "compression"),
            (F2FS_FEATURE_VERITY, "verity"),
            (F2FS_FEATURE_ENCRYPT, "encrypt"),
            (F2FS_FEATURE_CASEFOLD, "casefold"),
            (F2FS_FEATURE_EXTRA_ATTR, "extra_attr"),
            (F2FS_FEATURE_PRJQUOTA, "project_quota"),
            (F2FS_FEATURE_INODE_CHKSUM, "inode_checksum"),
            (F2FS_FEATURE_FLEXIBLE_INLINE_XATTR, "flexible_inline_xattr"),
            (F2FS_FEATURE_QUOTA_INO, "quota"),
            (F2FS_FEATURE_INODE_CRTIME, "inode_crtime"),
            (F2FS_FEATURE_LOST_FOUND, "lost_found"),
            (F2FS_FEATURE_SB_CHKSUM, "sb_checksum"),
            (F2FS_FEATURE_BLKZONED, "blkzoned"),
            (F2FS_FEATURE_ATOMIC_WRITE, "atomic_write"),
        ] {
            if (raw & bit) != 0 {
                names.push(name.to_string());
            }
        }

        Self {
            raw,
            ro,
            encrypt,
            verity,
            compression,
            casefold,
            extra_attr,
            project_quota,
            quota_ino,
            sb_chksum,
            names,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct F2fsSuperblockInfo {
    pub major_ver: u16,
    pub minor_ver: u16,
    pub log_blocksize: u32,
    pub block_size: u64,
    pub block_count: u64,
    pub total_bytes: u64,
    pub volume_name: String,
    pub uuid: String,
    pub cp_payload: u32,
    pub features: F2fsFeatureFlags,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct F2fsToolStatus {
    pub bin_dir: String,
    pub mkfs_f2fs: bool,
    pub mkfs_f2fs_binary: Option<String>,
    pub sload_f2fs: bool,
    pub fsck_f2fs: bool,
    pub dump_f2fs: bool,
    pub missing: Vec<String>,
    pub expected_paths: Vec<String>,
    pub unpack_ready: bool,
    pub repack_ready: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct F2fsRepackOptions {
    pub target_size_bytes: Option<u64>,
    pub label: Option<String>,
    pub sparse: bool,
    pub readonly: bool,
    pub compression: bool,
    pub casefold: bool,
}

impl Default for F2fsRepackOptions {
    fn default() -> Self {
        Self {
            target_size_bytes: None,
            label: None,
            sparse: false,
            readonly: false,
            compression: false,
            casefold: false,
        }
    }
}

fn format_uuid(bytes: &[u8]) -> String {
    if bytes.len() < 16 {
        return String::new();
    }
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3],
        bytes[4], bytes[5],
        bytes[6], bytes[7],
        bytes[8], bytes[9],
        bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    )
}

fn decode_utf16le_label(raw: &[u8]) -> String {
    let mut units = Vec::with_capacity(64);
    for chunk in raw.chunks_exact(2) {
        let u = u16::from_le_bytes([chunk[0], chunk[1]]);
        if u == 0 {
            break;
        }
        units.push(u);
    }
    String::from_utf16_lossy(&units).trim().to_string()
}

/// Pure-Rust parser for Linux F2FS `f2fs_super_block` located at offset 1024 (`F2FS_SUPER_OFFSET`).
pub fn parse_f2fs_superblock(buf: &[u8]) -> Option<F2fsSuperblockInfo> {
    if buf.len() < F2FS_SUPER_OFFSET + F2FS_MIN_SB_LEN {
        return None;
    }
    let sb = &buf[F2FS_SUPER_OFFSET..];
    let magic = u32::from_le_bytes([sb[0], sb[1], sb[2], sb[3]]);
    if magic != F2FS_SUPER_MAGIC {
        return None;
    }
    let major_ver = u16::from_le_bytes([sb[4], sb[5]]);
    let minor_ver = u16::from_le_bytes([sb[6], sb[7]]);
    let log_blocksize = u32::from_le_bytes([sb[16], sb[17], sb[18], sb[19]]);
    let block_size = if log_blocksize <= 20 {
        1u64 << log_blocksize
    } else {
        4096
    };
    let block_count = u64::from_le_bytes([
        sb[36], sb[37], sb[38], sb[39], sb[40], sb[41], sb[42], sb[43],
    ]);
    let total_bytes = block_count.saturating_mul(block_size);
    let uuid = format_uuid(&sb[108..124]);
    let volume_name = decode_utf16le_label(&sb[124..1148]);
    let cp_payload = u32::from_le_bytes([sb[1664], sb[1665], sb[1666], sb[1667]]);
    let feature_raw = u32::from_le_bytes([sb[2180], sb[2181], sb[2182], sb[2183]]);

    Some(F2fsSuperblockInfo {
        major_ver,
        minor_ver,
        log_blocksize,
        block_size,
        block_count,
        total_bytes,
        volume_name,
        uuid,
        cp_payload,
        features: F2fsFeatureFlags::from_raw(feature_raw),
    })
}

/// Decodes up to `max_bytes` from the start of an Android sparse image (`0xED26FF3A`) directly
/// into memory without creating temporary files or spawning external tools.
pub fn peek_sparse_leading_bytes(path: &Path, max_bytes: usize) -> TsuResult<Vec<u8>> {
    let mut file = File::open(path)?;
    let file_len = file.metadata()?.len();
    if file_len < 28 {
        return Ok(Vec::new());
    }
    let mut hdr = [0u8; 28];
    file.read_exact(&mut hdr)?;
    let magic = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    let major = u16::from_le_bytes([hdr[4], hdr[5]]);
    let file_hdr_sz = u16::from_le_bytes([hdr[8], hdr[9]]) as u64;
    let chunk_hdr_sz = u16::from_le_bytes([hdr[10], hdr[11]]) as u64;
    let block_size = u32::from_le_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]) as u64;
    let total_chunks = u32::from_le_bytes([hdr[20], hdr[21], hdr[22], hdr[23]]);

    if magic != SPARSE_HEADER_MAGIC || major != 1 || file_hdr_sz < 28 || chunk_hdr_sz < 12 || block_size == 0 {
        return Ok(Vec::new());
    }

    let mut out = Vec::with_capacity(max_bytes);
    let mut cursor = file_hdr_sz;
    if cursor > file_len {
        return Ok(out);
    }
    file.seek(SeekFrom::Start(cursor))?;

    for _ in 0..total_chunks {
        if out.len() >= max_bytes || cursor + chunk_hdr_sz > file_len {
            break;
        }
        let mut ch = [0u8; 12];
        file.read_exact(&mut ch)?;
        let chunk_type = u16::from_le_bytes([ch[0], ch[1]]);
        let chunk_sz = u32::from_le_bytes([ch[4], ch[5], ch[6], ch[7]]) as u64;
        let total_sz = u32::from_le_bytes([ch[8], ch[9], ch[10], ch[11]]) as u64;
        if total_sz < chunk_hdr_sz || cursor + total_sz > file_len {
            break;
        }
        let payload_start = cursor + chunk_hdr_sz;
        let next_cursor = cursor + total_sz;
        let remaining = max_bytes - out.len();
        let take = (chunk_sz.saturating_mul(block_size) as usize).min(remaining);

        match chunk_type {
            SPARSE_CHUNK_RAW => {
                file.seek(SeekFrom::Start(payload_start))?;
                let start_len = out.len();
                out.resize(start_len + take, 0);
                file.read_exact(&mut out[start_len..])?;
            }
            SPARSE_CHUNK_FILL => {
                file.seek(SeekFrom::Start(payload_start))?;
                let mut pat = [0u8; 4];
                file.read_exact(&mut pat)?;
                let mut written = 0;
                while written < take {
                    let b = pat[written % 4];
                    out.push(b);
                    written += 1;
                }
            }
            SPARSE_CHUNK_DONT_CARE => {
                out.resize(out.len() + take, 0);
            }
            SPARSE_CHUNK_CRC32 => {}
            _ => break,
        }

        cursor = next_cursor;
        if out.len() < max_bytes {
            file.seek(SeekFrom::Start(cursor))?;
        }
    }

    Ok(out)
}

/// Inspects a raw or Android sparse-wrapped image file for an F2FS superblock in pure Rust.
pub fn inspect_f2fs_file(path: &Path) -> TsuResult<Option<F2fsSuperblockInfo>> {
    if !path.is_file() {
        return Err(TsuError::InvalidImage(format!(
            "File does not exist: {}",
            path.display()
        )));
    }
    let mut file = File::open(path)?;
    let mut head = vec![0u8; 4096];
    let n = file.read(&mut head)?;
    head.truncate(n);

    if head.len() >= 4 {
        let m32 = u32::from_le_bytes([head[0], head[1], head[2], head[3]]);
        if m32 == SPARSE_HEADER_MAGIC {
            let leading = peek_sparse_leading_bytes(path, 4096)?;
            return Ok(parse_f2fs_superblock(&leading));
        }
    }
    Ok(parse_f2fs_superblock(&head))
}

/// Resolves the F2FS formatter binary in `bin/`, accepting either `mkfs.f2fs.exe`
/// or Google Platform-Tools' `make_f2fs.exe` alias (preferring `mkfs.f2fs.exe` if both exist).
pub fn resolve_mkfs_f2fs_binary(bin_mgr: &BinManager) -> Option<&'static str> {
    if bin_mgr.has_binary("mkfs.f2fs.exe") {
        Some("mkfs.f2fs.exe")
    } else if bin_mgr.has_binary("make_f2fs.exe") {
        Some("make_f2fs.exe")
    } else {
        None
    }
}

/// Checks `bin/` for bundled F2FS Windows tools without mutating `bin/manifest.json`.
pub fn check_f2fs_tools(bin_mgr: &BinManager) -> F2fsToolStatus {
    let mkfs_resolved = resolve_mkfs_f2fs_binary(bin_mgr);
    let mkfs_f2fs = mkfs_resolved.is_some();
    let sload_f2fs = bin_mgr.has_binary("sload.f2fs.exe");
    let fsck_f2fs = bin_mgr.has_binary("fsck.f2fs.exe");
    let dump_f2fs = bin_mgr.has_binary("dump.f2fs.exe");

    let mut missing = Vec::new();
    let mut expected_paths = vec![
        clean_display_path(&bin_mgr.bin_dir().join("mkfs.f2fs.exe")),
        clean_display_path(&bin_mgr.bin_dir().join("make_f2fs.exe")),
    ];
    if !mkfs_f2fs {
        missing.push("mkfs.f2fs.exe".to_string());
    }
    for (present, name) in [
        (sload_f2fs, "sload.f2fs.exe"),
        (fsck_f2fs, "fsck.f2fs.exe"),
        (dump_f2fs, "dump.f2fs.exe"),
    ] {
        expected_paths.push(clean_display_path(&bin_mgr.bin_dir().join(name)));
        if !present {
            missing.push(name.to_string());
        }
    }

    F2fsToolStatus {
        bin_dir: clean_display_path(bin_mgr.bin_dir()),
        mkfs_f2fs,
        mkfs_f2fs_binary: mkfs_resolved.map(str::to_string),
        sload_f2fs,
        fsck_f2fs,
        dump_f2fs,
        missing,
        expected_paths,
        unpack_ready: dump_f2fs || sload_f2fs,
        repack_ready: mkfs_f2fs && sload_f2fs,
    }
}

/// Strictly validates that `candidate` stays inside `workspace_root`, contains no `..` traversal,
/// and does not traverse any symlink pointing outside the sandbox.
pub fn validate_f2fs_workspace_path(workspace_root: &Path, candidate: &Path) -> TsuResult<PathBuf> {
    if candidate
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(TsuError::PathSandboxViolation(format!(
            "Parent traversal '..' forbidden in F2FS path '{}'",
            candidate.display()
        )));
    }

    // Check symlink components on existing path hierarchy before canonicalizing
    let check_target = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        workspace_root.join(candidate)
    };
    let mut cur = check_target.as_path();
    while cur != workspace_root {
        if let Ok(meta) = fs::symlink_metadata(cur) {
            if meta.file_type().is_symlink() {
                return Err(TsuError::PathSandboxViolation(format!(
                    "Symlink '{}' is forbidden in F2FS workspace operations",
                    cur.display()
                )));
            }
        }
        match cur.parent() {
            Some(p) if p != cur => cur = p,
            _ => break,
        }
    }

    ensure_inside_root(workspace_root, candidate)
}

/// Surfaces process exit codes and stderr clearly, including actionable hints when Windows fails
/// to launch `mkfs.f2fs.exe` / `sload.f2fs.exe` due to missing MinGW/MSYS2/Cygwin runtime DLLs.
pub fn format_f2fs_process_error(
    binary: &str,
    exit_code: i32,
    stderr: &str,
    bin_dir: &Path,
) -> TsuError {
    let trimmed = stderr.trim();
    let detail = if exit_code == WIN_STATUS_DLL_NOT_FOUND {
        let base = if trimmed.is_empty() {
            String::new()
        } else {
            format!("{trimmed} | ")
        };
        format!(
            "{base}Windows failed to start {binary} (NTSTATUS 0xC0000135 STATUS_DLL_NOT_FOUND). Ensure required MinGW/MSYS2/Cygwin runtime DLLs (e.g. libgcc_s_seh-1.dll, libwinpthread-1.dll, liblz4.dll, cygwin1.dll) are placed alongside {binary} in '{}'",
            bin_dir.display()
        )
    } else if exit_code == WIN_STATUS_INVALID_IMAGE_FORMAT {
        let base = if trimmed.is_empty() {
            String::new()
        } else {
            format!("{trimmed} | ")
        };
        format!(
            "{base}Windows failed to start {binary} (NTSTATUS 0xC000007B STATUS_INVALID_IMAGE_FORMAT — 32/64-bit DLL architecture mismatch in '{}')",
            bin_dir.display()
        )
    } else if trimmed.is_empty() {
        format!(
            "{binary} exited with code {exit_code} (0x{:08X}); verify binary and runtime DLLs in '{}'",
            exit_code as u32,
            bin_dir.display()
        )
    } else {
        trimmed.to_string()
    };

    TsuError::ProcessFailed {
        binary: binary.to_string(),
        exit_code,
        stderr: detail,
    }
}

/// Builds an explicit `OsString` argument array for `mkfs.f2fs.exe` (no shell interpolation).
pub fn build_mkfs_f2fs_args(
    out_img: &Path,
    label: &str,
    sparse: bool,
    readonly: bool,
    extra_features: &[&str],
) -> Vec<OsString> {
    let mut args = vec![
        OsString::from("-f"),
        OsString::from("-l"),
        OsString::from(label),
    ];

    let mut features: Vec<&str> = vec!["extra_attr", "inode_checksum", "sb_checksum"];
    if readonly {
        features.push("readonly");
    }
    for feat in extra_features {
        if !feat.is_empty() && !features.contains(feat) {
            features.push(feat);
        }
    }
    args.push(OsString::from("-O"));
    args.push(OsString::from(features.join(",")));

    if sparse {
        args.push(OsString::from("-S"));
    }

    args.push(OsString::from(to_forward_slash_path(out_img)));
    args
}

/// Builds an explicit `OsString` argument array for `sload.f2fs.exe` (no shell interpolation).
pub fn build_sload_f2fs_args(
    source_dir: &Path,
    mount_point: &str,
    fs_config: &Path,
    file_contexts: &Path,
    target_img: &Path,
) -> Vec<OsString> {
    let mp = if mount_point.starts_with('/') {
        mount_point.to_string()
    } else {
        format!("/{mount_point}")
    };
    vec![
        OsString::from("-f"),
        OsString::from(to_forward_slash_path(source_dir)),
        OsString::from("-C"),
        OsString::from(to_forward_slash_path(fs_config)),
        OsString::from("-s"),
        OsString::from(to_forward_slash_path(file_contexts)),
        OsString::from("-t"),
        OsString::from(mp),
        OsString::from(to_forward_slash_path(target_img)),
    ]
}

fn send_f2fs_log(
    tx: &Option<mpsc::UnboundedSender<LogLine>>,
    stream: &str,
    line: impl Into<String>,
) {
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

/// Unpacks an F2FS partition image into `work_partitions_dir/<partition_name>` and emits
/// `work_config_dir/<partition_name>_{fs_config,file_contexts,f2fs_super.json}` matching
/// the EXT4/EROFS metadata schema.
pub async fn unpack_f2fs_partition(
    bin_mgr: &BinManager,
    image_path: &Path,
    partition_name: &str,
    work_partitions_dir: &Path,
    work_config_dir: &Path,
    log_tx: Option<mpsc::UnboundedSender<LogLine>>,
    cancel: Option<watch::Receiver<bool>>,
) -> TsuResult<PartitionUnpackResult> {
    validate_filename(partition_name)?;
    if let Some(workspace_root) = work_partitions_dir.parent().and_then(|w| w.parent()) {
        if image_path.starts_with(workspace_root) {
            validate_f2fs_workspace_path(workspace_root, image_path)?;
        }
        validate_f2fs_workspace_path(workspace_root, work_partitions_dir)?;
        validate_f2fs_workspace_path(workspace_root, work_config_dir)?;
    }

    let has_dump = bin_mgr.has_binary("dump.f2fs.exe");
    let has_sload = bin_mgr.has_binary("sload.f2fs.exe");
    if !has_dump && !has_sload {
        let expected_sload = bin_mgr.bin_dir().join("sload.f2fs.exe");
        let expected_dump = bin_mgr.bin_dir().join("dump.f2fs.exe");
        return Err(TsuError::ExternalBinaryRequired(format!(
            "F2FS unpack requires Windows f2fs-tools binaries in bin/. Expected '{}' or '{}'",
            expected_sload.display(),
            expected_dump.display()
        )));
    }

    fs::create_dir_all(work_partitions_dir)?;
    fs::create_dir_all(work_config_dir)?;

    let owned_raw;
    let raw_path = if inspect_image(image_path)?.kind == ImageKind::AndroidSparse {
        let tmp_raw = work_partitions_dir.join(format!("{partition_name}.tmp_raw.img"));
        owned_raw =
            sparse_to_raw(bin_mgr, image_path, &tmp_raw, log_tx.clone(), cancel.clone()).await?;
        owned_raw.as_path()
    } else {
        image_path
    };

    let sb = inspect_f2fs_file(raw_path)?.ok_or_else(|| {
        TsuError::InvalidImage(format!(
            "'{}' does not contain a valid F2FS superblock (magic 0xF2F52010 at offset 1024)",
            raw_path.display()
        ))
    })?;

    let super_meta_path = work_config_dir.join(format!("{partition_name}_f2fs_super.json"));
    fs::write(&super_meta_path, serde_json::to_string_pretty(&sb)?)?;

    // Optional read-only fsck pre-check
    if bin_mgr.has_binary("fsck.f2fs.exe") {
        let fsck_args = vec![
            OsString::from("--dry-run"),
            OsString::from(to_forward_slash_path(raw_path)),
        ];
        if let Ok(fsck_out) = bin_mgr
            .run_command("fsck.f2fs.exe", &fsck_args, None, log_tx.clone(), cancel.clone())
            .await
        {
            if fsck_out.exit_code != 0 {
                send_f2fs_log(
                    &log_tx,
                    "stderr",
                    format!(
                        "Warning: fsck.f2fs --dry-run exited {} on '{}' (continuing read-only extract)",
                        fsck_out.exit_code, partition_name
                    ),
                );
            }
        }
    }

    let dest_dir = work_partitions_dir.join(partition_name);
    if dest_dir.exists() {
        fs::remove_dir_all(&dest_dir)?;
    }
    fs::create_dir_all(&dest_dir)?;

    let extract_bin = if has_dump {
        "dump.f2fs.exe"
    } else {
        "sload.f2fs.exe"
    };
    let extract_args = if has_dump {
        vec![
            OsString::from("-r"),
            OsString::from("-i"),
            OsString::from("3"),
            OsString::from("-o"),
            OsString::from(to_forward_slash_path(&dest_dir)),
            OsString::from(to_forward_slash_path(raw_path)),
        ]
    } else {
        vec![
            OsString::from("-x"),
            OsString::from("-f"),
            OsString::from(to_forward_slash_path(&dest_dir)),
            OsString::from(to_forward_slash_path(raw_path)),
        ]
    };

    let out = bin_mgr
        .run_command(extract_bin, &extract_args, None, log_tx.clone(), cancel)
        .await?;
    if out.exit_code != 0 {
        return Err(format_f2fs_process_error(
            extract_bin,
            out.exit_code,
            &out.stderr,
            bin_mgr.bin_dir(),
        ));
    }

    // Generate/normalize fs_config and file_contexts matching EXT4/EROFS schema
    let mut fs_cfg_lines = vec![format!("{partition_name} 0 0 0755")];
    let default_ctx = format!("u:object_r:{partition_name}_file:s0");
    let mut fc_lines = vec![format!("/{partition_name} {default_ctx}")];

    for entry in walkdir::WalkDir::new(&dest_dir)
        .into_iter()
        .filter_map(|e| e.ok())
    {
        let Ok(rel) = entry.path().strip_prefix(&dest_dir) else {
            continue;
        };
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        if rel_str.is_empty() {
            continue;
        }
        let fs_path = format!("{partition_name}/{rel_str}");
        let mode = if entry.file_type().is_dir()
            || rel_str.starts_with("bin/")
            || rel_str.contains("/bin/")
        {
            "0755"
        } else {
            "0644"
        };
        fs_cfg_lines.push(format!("{fs_path} 0 0 {mode}"));
        fc_lines.push(format!("{} {default_ctx}", escape_fc_regex(&format!("/{fs_path}"))));
    }

    let fs_cfg_path = work_config_dir.join(format!("{partition_name}_fs_config"));
    let fc_path = work_config_dir.join(format!("{partition_name}_file_contexts"));
    fs::write(&fs_cfg_path, fs_cfg_lines.join("\n") + "\n")?;
    fs::write(&fc_path, fc_lines.join("\n") + "\n")?;

    send_f2fs_log(
        &log_tx,
        "sys",
        format!(
            "Unpacked F2FS '{}' (vol='{}', block_size={}, features=[{}])",
            partition_name,
            sb.volume_name,
            sb.block_size,
            sb.features.names.join(",")
        ),
    );

    Ok(PartitionUnpackResult {
        partition: partition_name.to_string(),
        fs_type: "f2fs".to_string(),
        output_dir: dest_dir,
        fs_config_path: Some(fs_cfg_path),
        file_contexts_path: Some(fc_path),
        case_collisions: Vec::new(),
    })
}

/// Repacks an unpacked partition directory into an F2FS image using `mkfs.f2fs.exe` + `sload.f2fs.exe`
/// (strict `OsString` argv arrays, no shell interpolation), preserving `F2FS_FEATURE_RO`, label,
/// `fs_config`, `file_contexts`, target size, and optional Android sparse output.
#[allow(clippy::too_many_arguments)]
pub async fn repack_f2fs_partition(
    bin_mgr: &BinManager,
    partition_name: &str,
    partition_root: &Path,
    work_config_dir: &Path,
    out_dir: &Path,
    dry_run: bool,
    options: Option<&F2fsRepackOptions>,
    log_tx: Option<mpsc::UnboundedSender<LogLine>>,
    cancel: Option<watch::Receiver<bool>>,
) -> TsuResult<PartitionRepackResult> {
    validate_filename(partition_name)?;
    if let Some(workspace_root) = work_config_dir.parent().and_then(|w| w.parent()) {
        validate_f2fs_workspace_path(workspace_root, partition_root)?;
        validate_f2fs_workspace_path(workspace_root, work_config_dir)?;
        validate_f2fs_workspace_path(workspace_root, out_dir)?;
    }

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
            fs_type: "f2fs".to_string(),
            dry_run: true,
            output_image: None,
            validation,
        });
    }

    let Some(mkfs_bin) = resolve_mkfs_f2fs_binary(bin_mgr) else {
        let expected = clean_display_path(&bin_mgr.bin_dir().join("mkfs.f2fs.exe"));
        let alias = clean_display_path(&bin_mgr.bin_dir().join("make_f2fs.exe"));
        return Err(TsuError::ExternalBinaryRequired(format!(
            "F2FS repack requires mkfs.f2fs.exe (or make_f2fs.exe) — place it at '{}' or '{}'",
            expected, alias
        )));
    };
    if !bin_mgr.has_binary("sload.f2fs.exe") {
        let expected = clean_display_path(&bin_mgr.bin_dir().join("sload.f2fs.exe"));
        return Err(TsuError::ExternalBinaryRequired(format!(
            "F2FS repack requires sload.f2fs.exe — place it at '{}'",
            expected
        )));
    }

    // Load saved F2FS superblock metadata when present to preserve RO/compression/casefold/label/size
    let saved_sb: Option<F2fsSuperblockInfo> = fs::read_to_string(
        work_config_dir.join(format!("{partition_name}_f2fs_super.json")),
    )
    .ok()
    .and_then(|s| serde_json::from_str(&s).ok());

    let opts = options.cloned().unwrap_or_else(|| {
        if let Some(ref sb) = saved_sb {
            F2fsRepackOptions {
                target_size_bytes: Some(sb.total_bytes).filter(|&b| b > 0),
                label: if sb.volume_name.is_empty() {
                    Some(partition_name.to_string())
                } else {
                    Some(sb.volume_name.clone())
                },
                sparse: false,
                readonly: sb.features.ro,
                compression: sb.features.compression,
                casefold: sb.features.casefold,
            }
        } else {
            F2fsRepackOptions::default()
        }
    });

    let label = opts
        .label
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(partition_name);

    // Minimum F2FS image size is 50 MiB for segment overhead; preserve target size if sufficient
    let data_bytes = dir_total_bytes(partition_root);
    let min_f2fs_bytes = 64u64 * 1024 * 1024;
    let block_size = 4096u64;
    let auto_size = ((data_bytes as f64 * 1.30) as u64 + 32 * 1024 * 1024).max(min_f2fs_bytes);
    let raw_target = opts
        .target_size_bytes
        .filter(|&sz| sz >= min_f2fs_bytes && sz > data_bytes + 16 * 1024 * 1024)
        .unwrap_or(auto_size);
    let aligned_bytes = (raw_target / block_size) * block_size;

    fs::create_dir_all(out_dir)?;
    let ts_str = Utc::now().format("%Y%m%d_%H%M%S").to_string();
    let raw_out_img = out_dir.join(format!("{partition_name}_{ts_str}.img"));

    let f = File::create(&raw_out_img)?;
    f.set_len(aligned_bytes)?;
    drop(f);

    let mut extra_features = Vec::new();
    if opts.compression {
        extra_features.push("compression");
    }
    if opts.casefold {
        extra_features.push("casefold");
    }

    // Format raw image first (sload.f2fs populates raw image; sparse conversion happens after if requested)
    let mkfs_args = build_mkfs_f2fs_args(&raw_out_img, label, false, opts.readonly, &extra_features);
    let mkfs_out = bin_mgr
        .run_command(mkfs_bin, &mkfs_args, None, log_tx.clone(), cancel.clone())
        .await?;
    if mkfs_out.exit_code != 0 {
        return Err(format_f2fs_process_error(
            mkfs_bin,
            mkfs_out.exit_code,
            &mkfs_out.stderr,
            bin_mgr.bin_dir(),
        ));
    }

    let sload_args = build_sload_f2fs_args(
        partition_root,
        partition_name,
        &fs_cfg_path,
        &fc_path,
        &raw_out_img,
    );
    let sload_out = bin_mgr
        .run_command("sload.f2fs.exe", &sload_args, None, log_tx.clone(), cancel.clone())
        .await?;
    if sload_out.exit_code != 0 {
        return Err(format_f2fs_process_error(
            "sload.f2fs.exe",
            sload_out.exit_code,
            &sload_out.stderr,
            bin_mgr.bin_dir(),
        ));
    }

    let final_img = if opts.sparse {
        let sparse_out = out_dir.join(format!("{partition_name}_{ts_str}.sparse.img"));
        raw_to_sparse(bin_mgr, &raw_out_img, &sparse_out, log_tx, cancel).await?;
        let _ = fs::remove_file(&raw_out_img);
        sparse_out
    } else {
        raw_out_img
    };

    Ok(PartitionRepackResult {
        partition: partition_name.to_string(),
        fs_type: "f2fs".to_string(),
        dry_run: false,
        output_image: Some(final_img),
        validation,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::TsuError;
    use tempfile::tempdir;

    fn make_synthetic_f2fs_image(
        volume_name: &str,
        block_count: u64,
        feature_bits: u32,
        cp_payload: u32,
    ) -> Vec<u8> {
        let mut buf = vec![0u8; 4096];
        let sb = &mut buf[F2FS_SUPER_OFFSET..];
        sb[0..4].copy_from_slice(&F2FS_SUPER_MAGIC.to_le_bytes());
        sb[4..6].copy_from_slice(&1u16.to_le_bytes()); // major_ver
        sb[6..8].copy_from_slice(&16u16.to_le_bytes()); // minor_ver
        sb[16..20].copy_from_slice(&12u32.to_le_bytes()); // log_blocksize -> 4096
        sb[36..44].copy_from_slice(&block_count.to_le_bytes());
        let uuid: [u8; 16] = [
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
            0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01,
        ];
        sb[108..124].copy_from_slice(&uuid);
        for (idx, code_unit) in volume_name.encode_utf16().enumerate() {
            let off = 124 + idx * 2;
            sb[off..off + 2].copy_from_slice(&code_unit.to_le_bytes());
        }
        sb[1664..1668].copy_from_slice(&cp_payload.to_le_bytes());
        sb[2180..2184].copy_from_slice(&feature_bits.to_le_bytes());
        buf
    }

    #[test]
    fn detects_f2fs_magic_at_offset_1024_and_rejects_non_f2fs() {
        let valid = make_synthetic_f2fs_image("vendor", 65536, F2FS_FEATURE_RO, 2);
        let parsed = parse_f2fs_superblock(&valid).expect("expected valid F2FS superblock");
        assert_eq!(parsed.log_blocksize, 12);
        assert_eq!(parsed.block_size, 4096);
        assert_eq!(parsed.block_count, 65536);
        assert_eq!(parsed.total_bytes, 65536 * 4096);
        assert_eq!(parsed.volume_name, "vendor");
        assert_eq!(parsed.uuid, "11223344-5566-7788-99aa-bbccddeeff01");
        assert_eq!(parsed.cp_payload, 2);

        // Non-F2FS buffer must return None
        let zeroed = vec![0u8; 4096];
        assert!(parse_f2fs_superblock(&zeroed).is_none());

        // Magic at wrong offset must return None
        let mut wrong_off = vec![0u8; 4096];
        wrong_off[0..4].copy_from_slice(&F2FS_SUPER_MAGIC.to_le_bytes());
        assert!(parse_f2fs_superblock(&wrong_off).is_none());
    }

    #[test]
    fn parses_f2fs_feature_flags_ro_compression_verity_encrypt_casefold() {
        let bits = F2FS_FEATURE_RO
            | F2FS_FEATURE_COMPRESSION
            | F2FS_FEATURE_VERITY
            | F2FS_FEATURE_ENCRYPT
            | F2FS_FEATURE_CASEFOLD;
        let buf = make_synthetic_f2fs_image("userdata", 1024, bits, 1);
        let sb = parse_f2fs_superblock(&buf).expect("expected parsed F2FS superblock");
        assert!(sb.features.ro);
        assert!(sb.features.compression);
        assert!(sb.features.verity);
        assert!(sb.features.encrypt);
        assert!(sb.features.casefold);
        assert!(sb.features.names.contains(&"ro".to_string()));
        assert!(sb.features.names.contains(&"compression".to_string()));
        assert!(sb.features.names.contains(&"verity".to_string()));
    }

    #[test]
    fn detects_sparse_wrapped_f2fs_image() {
        let tmp = tempdir().unwrap();
        let raw_f2fs = make_synthetic_f2fs_image(
            "system_ext",
            4096,
            F2FS_FEATURE_RO | F2FS_FEATURE_COMPRESSION,
            0,
        );
        let mut sparse = Vec::new();
        sparse.extend_from_slice(&SPARSE_HEADER_MAGIC.to_le_bytes());
        sparse.extend_from_slice(&1u16.to_le_bytes());
        sparse.extend_from_slice(&0u16.to_le_bytes());
        sparse.extend_from_slice(&28u16.to_le_bytes());
        sparse.extend_from_slice(&12u16.to_le_bytes());
        sparse.extend_from_slice(&4096u32.to_le_bytes());
        sparse.extend_from_slice(&1u32.to_le_bytes());
        sparse.extend_from_slice(&1u32.to_le_bytes());
        sparse.extend_from_slice(&0u32.to_le_bytes());
        sparse.extend_from_slice(&SPARSE_CHUNK_RAW.to_le_bytes());
        sparse.extend_from_slice(&0u16.to_le_bytes());
        sparse.extend_from_slice(&1u32.to_le_bytes());
        sparse.extend_from_slice(&(12u32 + 4096).to_le_bytes());
        sparse.extend_from_slice(&raw_f2fs);

        let img_path = tmp.path().join("system_ext.sparse.img");
        std::fs::write(&img_path, &sparse).unwrap();

        let sb = inspect_f2fs_file(&img_path)
            .unwrap()
            .expect("expected sparse-wrapped F2FS superblock");
        assert_eq!(sb.volume_name, "system_ext");
        assert!(sb.features.ro);
        assert!(sb.features.compression);
    }

    #[test]
    fn rejects_workspace_path_traversal_and_outside_paths() {
        let tmp = tempdir().unwrap();
        let workspace = tmp.path().join("ws");
        std::fs::create_dir_all(&workspace).unwrap();

        let err = validate_f2fs_workspace_path(&workspace, Path::new("../outside.img")).unwrap_err();
        assert!(matches!(err, TsuError::PathSandboxViolation(_)));

        let outside = tmp.path().join("escape.img");
        std::fs::write(&outside, b"x").unwrap();
        let err2 = validate_f2fs_workspace_path(&workspace, &outside).unwrap_err();
        assert!(matches!(err2, TsuError::PathSandboxViolation(_)));

        let inside = workspace.join("vendor.img");
        std::fs::write(&inside, b"ok").unwrap();
        let ok = validate_f2fs_workspace_path(&workspace, &inside).unwrap();
        assert!(ok.ends_with("vendor.img"));
    }

    #[tokio::test]
    async fn missing_f2fs_binaries_return_actionable_error_with_expected_bin_path() {
        let tmp = tempdir().unwrap();
        let empty_bin = tmp.path().join("empty_bin");
        std::fs::create_dir_all(&empty_bin).unwrap();
        let mgr = BinManager::new(empty_bin.clone());

        let status = check_f2fs_tools(&mgr);
        assert!(!status.unpack_ready);
        assert!(!status.repack_ready);
        assert!(status.missing.contains(&"mkfs.f2fs.exe".to_string()));
        assert!(status.missing.contains(&"sload.f2fs.exe".to_string()));

        let fake_img = tmp.path().join("vendor.img");
        std::fs::write(
            &fake_img,
            make_synthetic_f2fs_image("vendor", 2048, F2FS_FEATURE_RO, 0),
        )
        .unwrap();
        let parts_dir = tmp.path().join("work/partitions");
        let cfg_dir = tmp.path().join("work/config");
        std::fs::create_dir_all(&parts_dir).unwrap();
        std::fs::create_dir_all(&cfg_dir).unwrap();

        let unpack_err = unpack_f2fs_partition(
            &mgr,
            &fake_img,
            "vendor",
            &parts_dir,
            &cfg_dir,
            None,
            None,
        )
        .await
        .unwrap_err();
        let msg = unpack_err.to_string();
        assert!(
            matches!(unpack_err, TsuError::ExternalBinaryRequired(_)),
            "Expected ExternalBinaryRequired, got: {unpack_err:?}"
        );
        assert!(
            msg.contains("sload.f2fs.exe") || msg.contains("dump.f2fs.exe"),
            "Expected tool name in error: {msg}"
        );
        assert!(
            msg.contains(&empty_bin.display().to_string()),
            "Expected exact bin/ path in error: {msg}"
        );

        let part_root = parts_dir.join("vendor");
        std::fs::create_dir_all(&part_root).unwrap();
        std::fs::write(cfg_dir.join("vendor_fs_config"), "vendor 0 0 0755\n").unwrap();
        std::fs::write(
            cfg_dir.join("vendor_file_contexts"),
            "/vendor u:object_r:vendor_file:s0\n",
        )
        .unwrap();

        let repack_err = repack_f2fs_partition(
            &mgr,
            "vendor",
            &part_root,
            &cfg_dir,
            &tmp.path().join("out"),
            false,
            None,
            None,
            None,
        )
        .await
        .unwrap_err();
        let rmsg = repack_err.to_string();
        assert!(
            matches!(repack_err, TsuError::ExternalBinaryRequired(_)),
            "Expected ExternalBinaryRequired, got: {repack_err:?}"
        );
        assert!(rmsg.contains("mkfs.f2fs.exe"), "Expected mkfs.f2fs.exe: {rmsg}");
        assert!(
            rmsg.contains(&empty_bin.display().to_string()),
            "Expected exact bin/ path: {rmsg}"
        );
    }

    #[test]
    fn formats_windows_missing_dll_exit_code_clearly() {
        let err = format_f2fs_process_error(
            "mkfs.f2fs.exe",
            WIN_STATUS_DLL_NOT_FOUND,
            "",
            Path::new(r"D:\kitchen\bin"),
        );
        let msg = err.to_string();
        assert!(msg.contains("0xC0000135"));
        assert!(msg.contains("DLL"));
        assert!(msg.contains(r"D:\kitchen\bin"));
    }

    #[test]
    fn builds_safe_explicit_mkfs_and_sload_argv_arrays() {
        let mkfs_args = build_mkfs_f2fs_args(
            Path::new(r"D:\proj\out\vendor.img"),
            "vendor",
            true,
            true,
            &["compression"],
        );
        let mkfs_s: Vec<String> = mkfs_args
            .iter()
            .map(|a| a.to_string_lossy().to_string())
            .collect();
        assert!(mkfs_s.contains(&"-l".to_string()));
        assert!(mkfs_s.contains(&"vendor".to_string()));
        assert!(mkfs_s.contains(&"-S".to_string()));
        assert!(mkfs_s
            .iter()
            .any(|s| s.contains("readonly") && s.contains("compression")));

        let sload_args = build_sload_f2fs_args(
            Path::new(r"D:\proj\work\partitions\vendor"),
            "vendor",
            Path::new(r"D:\proj\work\config\vendor_fs_config"),
            Path::new(r"D:\proj\work\config\vendor_file_contexts"),
            Path::new(r"D:\proj\out\vendor.img"),
        );
        let sload_s: Vec<String> = sload_args
            .iter()
            .map(|a| a.to_string_lossy().to_string())
            .collect();
        assert_eq!(sload_s[0], "-f");
        assert_eq!(sload_s[2], "-C");
        assert_eq!(sload_s[4], "-s");
        assert_eq!(sload_s[6], "-t");
        assert_eq!(sload_s[7], "/vendor");
    }

    #[test]
    fn tdd_accepts_make_f2fs_alias_and_prefers_mkfs_f2fs_when_both_present() {
        let tmp = tempdir().unwrap();
        let bin_dir = tmp.path().join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        let mgr = BinManager::new(bin_dir.clone());

        // 1. Only make_f2fs.exe + sload.f2fs.exe present -> repack_ready = true
        std::fs::write(bin_dir.join("make_f2fs.exe"), b"MZ").unwrap();
        std::fs::write(bin_dir.join("sload.f2fs.exe"), b"MZ").unwrap();
        let st_alias = check_f2fs_tools(&mgr);
        assert!(st_alias.mkfs_f2fs, "make_f2fs.exe should satisfy mkfs_f2fs");
        assert_eq!(st_alias.mkfs_f2fs_binary.as_deref(), Some("make_f2fs.exe"));
        assert!(st_alias.repack_ready, "make_f2fs.exe + sload.f2fs.exe should be repack_ready");
        assert!(
            !st_alias.missing.iter().any(|m| m.contains("mkfs.f2fs.exe")),
            "mkfs.f2fs should not be listed missing when make_f2fs.exe is present: {:?}",
            st_alias.missing
        );

        // 2. Both mkfs.f2fs.exe and make_f2fs.exe present -> prefers mkfs.f2fs.exe
        std::fs::write(bin_dir.join("mkfs.f2fs.exe"), b"MZ").unwrap();
        let st_both = check_f2fs_tools(&mgr);
        assert!(st_both.mkfs_f2fs);
        assert_eq!(st_both.mkfs_f2fs_binary.as_deref(), Some("mkfs.f2fs.exe"));
    }
}

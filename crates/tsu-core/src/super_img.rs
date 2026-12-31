use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, watch};

use crate::bin_manager::{BinManager, LogLine};
use crate::boot_inspector::{check_project_erofs_codec, ErofsCodecCompatReport};
use crate::error::{TsuError, TsuResult};
use crate::project_manager::{validate_filename, ProjectManager};
use crate::unpack_repack::{inspect_image, sparse_to_raw, ImageKind};

const DEFAULT_BLOCK_SIZE: u64 = 4096;
const DEFAULT_ALIGNMENT: u64 = 1_048_576;
const DEFAULT_METADATA_SIZE: u64 = 65_536;
/// Leading raw byte budget decoded from a sparse `super.img` for `lpdumps.exe` metadata inspection.
/// LP geometry lives at byte 4096 and primary/backup metadata slots sit well inside the first 4 MiB.
pub const SPARSE_METADATA_SLICE_BYTES: u64 = 4 * 1024 * 1024;
pub const SPARSE_4GIB_THRESHOLD: u64 = 4_294_967_296;
const SPARSE_CHUNK_RAW: u16 = 0xCAC1;
const SPARSE_CHUNK_FILL: u16 = 0xCAC2;
const SPARSE_CHUNK_DONT_CARE: u16 = 0xCAC3;
const SPARSE_CHUNK_CRC32: u16 = 0xCAC4;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SparseVerificationReport {
    pub sparse_path: PathBuf,
    pub sparse_file_bytes: u64,
    pub expected_raw_bytes: Option<u64>,
    pub header_raw_bytes: u64,
    pub block_size: u32,
    pub total_blocks: u32,
    pub total_chunks: u32,
    pub parsed_chunks: u32,
    pub parsed_output_blocks: u64,
    pub exceeded_4gib: bool,
    pub roundtrip_checked: bool,
    pub roundtrip_bytes: Option<u64>,
    pub passed: bool,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuperToolStatus {
    pub lpunpack: bool,
    pub lpmake: bool,
    pub lpdumps: bool,
    pub simg2img: bool,
    pub img2simg: bool,
    pub missing: Vec<String>,
    pub all_ready: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuperGroupReport {
    pub name: String,
    pub maximum_size: u64,
    pub used_bytes: u64,
    pub free_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuperPartitionReport {
    pub name: String,
    pub group_name: String,
    pub attributes: String,
    pub size_bytes: u64,
    pub slot_suffix: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuperInspectionReport {
    pub source_path: String,
    pub file_size_bytes: u64,
    pub is_sparse: bool,
    pub image_kind: String,
    pub magic_hex: String,
    pub super_device_size: u64,
    pub metadata_size: u64,
    pub metadata_slots: u32,
    pub block_size: u64,
    pub alignment: u64,
    /// `"ab"` or `"non_ab"`.
    pub slot_layout: String,
    pub slot_index: u32,
    pub groups: Vec<SuperGroupReport>,
    pub partitions: Vec<SuperPartitionReport>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuperUnpackResult {
    pub project: String,
    pub output_dir: PathBuf,
    pub metadata_path: PathBuf,
    pub extracted_files: Vec<SuperExtractedFile>,
    pub used_sparse_conversion: bool,
    pub metadata: SuperInspectionReport,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuperExtractedFile {
    pub name: String,
    pub path: PathBuf,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuperRepackResult {
    pub project: String,
    pub dry_run: bool,
    pub sparse: bool,
    pub output_image: Option<PathBuf>,
    pub lpmake_command: String,
    pub args: Vec<String>,
    pub total_allocated_bytes: u64,
    pub device_size_bytes: u64,
    pub group_usage: Vec<SuperGroupReport>,
    #[serde(default)]
    pub sparse_verification: Option<SparseVerificationReport>,
}

/// Pure-Rust streaming structural verification of an Android sparse image (magic `0xED26FF3A`).
/// Uses 64-bit block arithmetic so >4 GiB images (`total_blocks * block_size > u32::MAX`)
/// are validated accurately without loading the image into memory.
pub fn verify_sparse_image_structure(
    sparse_path: &Path,
    expected_raw_bytes: Option<u64>,
) -> TsuResult<SparseVerificationReport> {
    let mut file = File::open(sparse_path)?;
    let sparse_file_bytes = file.metadata()?.len();
    let mut errors = Vec::new();

    if sparse_file_bytes < 28 {
        return Ok(SparseVerificationReport {
            sparse_path: sparse_path.to_path_buf(),
            sparse_file_bytes,
            expected_raw_bytes,
            header_raw_bytes: 0,
            block_size: 0,
            total_blocks: 0,
            total_chunks: 0,
            parsed_chunks: 0,
            parsed_output_blocks: 0,
            exceeded_4gib: expected_raw_bytes.unwrap_or(0) > SPARSE_4GIB_THRESHOLD,
            roundtrip_checked: false,
            roundtrip_bytes: None,
            passed: false,
            errors: vec![format!(
                "Sparse image too small ({sparse_file_bytes} bytes < 28-byte header)"
            )],
        });
    }

    let mut hdr = [0u8; 28];
    file.read_exact(&mut hdr)?;
    let magic = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    let major = u16::from_le_bytes([hdr[4], hdr[5]]);
    let file_hdr_sz = u16::from_le_bytes([hdr[8], hdr[9]]);
    let chunk_hdr_sz = u16::from_le_bytes([hdr[10], hdr[11]]);
    let block_size = u32::from_le_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]);
    let total_blocks = u32::from_le_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]);
    let total_chunks = u32::from_le_bytes([hdr[20], hdr[21], hdr[22], hdr[23]]);

    if magic != crate::unpack_repack::SPARSE_HEADER_MAGIC {
        errors.push(format!(
            "Invalid sparse header magic: 0x{magic:08X} (expected 0xED26FF3A)"
        ));
    }
    if major != 1 {
        errors.push(format!("Unsupported sparse major version: {major}"));
    }
    if file_hdr_sz < 28 {
        errors.push(format!("Invalid file_hdr_sz: {file_hdr_sz} (< 28)"));
    }
    if chunk_hdr_sz < 12 {
        errors.push(format!("Invalid chunk_hdr_sz: {chunk_hdr_sz} (< 12)"));
    }
    if block_size == 0 || block_size % 4 != 0 {
        errors.push(format!("Invalid sparse block_size: {block_size}"));
    }

    let header_raw_bytes = (total_blocks as u64).saturating_mul(block_size as u64);
    let exceeded_4gib =
        header_raw_bytes > SPARSE_4GIB_THRESHOLD || expected_raw_bytes.unwrap_or(0) > SPARSE_4GIB_THRESHOLD;

    if let Some(exp) = expected_raw_bytes {
        if header_raw_bytes != exp {
            errors.push(format!(
                "Sparse header raw size mismatch: total_blocks({total_blocks}) * block_size({block_size}) = {header_raw_bytes} B != expected {exp} B"
            ));
        }
    }

    let mut parsed_chunks: u32 = 0;
    let mut parsed_output_blocks: u64 = 0;

    if errors.is_empty() {
        let mut cursor: u64 = file_hdr_sz as u64;
        if cursor > sparse_file_bytes {
            errors.push(format!(
                "file_hdr_sz ({file_hdr_sz}) exceeds file length ({sparse_file_bytes})"
            ));
        } else {
            file.seek(SeekFrom::Start(cursor))?;
            for idx in 0..total_chunks {
                if cursor + (chunk_hdr_sz as u64) > sparse_file_bytes {
                    errors.push(format!(
                        "Truncated sparse image at chunk {idx}/{total_chunks} (offset {cursor})"
                    ));
                    break;
                }
                let mut ch = [0u8; 12];
                file.read_exact(&mut ch)?;
                let chunk_type = u16::from_le_bytes([ch[0], ch[1]]);
                let chunk_sz = u32::from_le_bytes([ch[4], ch[5], ch[6], ch[7]]) as u64;
                let total_sz = u32::from_le_bytes([ch[8], ch[9], ch[10], ch[11]]) as u64;

                if total_sz < chunk_hdr_sz as u64 {
                    errors.push(format!(
                        "Chunk {idx} total_sz ({total_sz}) < chunk_hdr_sz ({chunk_hdr_sz})"
                    ));
                    break;
                }
                let data_sz = total_sz - chunk_hdr_sz as u64;
                let next_cursor = cursor.saturating_add(total_sz);
                if next_cursor > sparse_file_bytes {
                    errors.push(format!(
                        "Chunk {idx} payload overflows EOF ({next_cursor} > {sparse_file_bytes})"
                    ));
                    break;
                }

                match chunk_type {
                    SPARSE_CHUNK_RAW => {
                        let expected_data = chunk_sz.saturating_mul(block_size as u64);
                        if data_sz != expected_data {
                            errors.push(format!(
                                "RAW chunk {idx} data_sz ({data_sz}) != chunk_sz*block_size ({expected_data})"
                            ));
                            break;
                        }
                        parsed_output_blocks = parsed_output_blocks.saturating_add(chunk_sz);
                    }
                    SPARSE_CHUNK_FILL => {
                        if data_sz != 4 {
                            errors.push(format!("FILL chunk {idx} data_sz ({data_sz}) != 4"));
                            break;
                        }
                        parsed_output_blocks = parsed_output_blocks.saturating_add(chunk_sz);
                    }
                    SPARSE_CHUNK_DONT_CARE => {
                        if data_sz != 0 {
                            errors.push(format!("DONT_CARE chunk {idx} data_sz ({data_sz}) != 0"));
                            break;
                        }
                        parsed_output_blocks = parsed_output_blocks.saturating_add(chunk_sz);
                    }
                    SPARSE_CHUNK_CRC32 => {
                        if data_sz != 4 || chunk_sz != 0 {
                            errors.push(format!(
                                "CRC32 chunk {idx} invalid (data_sz={data_sz}, chunk_sz={chunk_sz})"
                            ));
                            break;
                        }
                    }
                    other => {
                        errors.push(format!("Unknown sparse chunk type 0x{other:04X} at chunk {idx}"));
                        break;
                    }
                }

                parsed_chunks += 1;
                cursor = next_cursor;
                file.seek(SeekFrom::Start(cursor))?;
            }

            if errors.is_empty() {
                if parsed_chunks != total_chunks {
                    errors.push(format!(
                        "Chunk count mismatch: parsed {parsed_chunks} != header {total_chunks}"
                    ));
                }
                if parsed_output_blocks != total_blocks as u64 {
                    errors.push(format!(
                        "Output block sum mismatch: chunks yield {parsed_output_blocks} blocks != header {total_blocks}"
                    ));
                }
            }
        }
    }

    Ok(SparseVerificationReport {
        sparse_path: sparse_path.to_path_buf(),
        sparse_file_bytes,
        expected_raw_bytes,
        header_raw_bytes,
        block_size,
        total_blocks,
        total_chunks,
        parsed_chunks,
        parsed_output_blocks,
        exceeded_4gib,
        roundtrip_checked: false,
        roundtrip_bytes: None,
        passed: errors.is_empty(),
        errors,
    })
}

/// Verifies a sparse image's header + chunk table, and whenever `expected_raw_bytes > 4 GiB`
/// (and `simg2img.exe` is available), runs an automated `simg2img.exe` round-trip reconstruction
/// check confirming exact byte count before immediately cleaning up the temporary raw file.
pub async fn verify_sparse_with_roundtrip(
    bin_mgr: &BinManager,
    sparse_path: &Path,
    expected_raw_bytes: u64,
    log_tx: Option<mpsc::UnboundedSender<LogLine>>,
    cancel: Option<watch::Receiver<bool>>,
) -> TsuResult<SparseVerificationReport> {
    let mut rep = verify_sparse_image_structure(sparse_path, Some(expected_raw_bytes))?;
    if !rep.passed {
        return Ok(rep);
    }

    if rep.exceeded_4gib && bin_mgr.has_binary("simg2img.exe") {
        let tmp_raw = sparse_path.with_extension(format!(
            "roundtrip_{}.tmp.img",
            Utc::now().timestamp_millis()
        ));
        let rt_res = sparse_to_raw(bin_mgr, sparse_path, &tmp_raw, log_tx, cancel).await;
        match rt_res {
            Ok(reconstructed) => {
                let actual_len = fs::metadata(&reconstructed).map(|m| m.len()).unwrap_or(0);
                let _ = fs::remove_file(&reconstructed);
                rep.roundtrip_checked = true;
                rep.roundtrip_bytes = Some(actual_len);
                if actual_len != expected_raw_bytes {
                    rep.passed = false;
                    rep.errors.push(format!(
                        "simg2img round-trip byte count mismatch: reconstructed {actual_len} B != expected {expected_raw_bytes} B"
                    ));
                }
            }
            Err(e) => {
                let _ = fs::remove_file(&tmp_raw);
                rep.roundtrip_checked = true;
                rep.passed = false;
                rep.errors
                    .push(format!("simg2img >4 GiB round-trip verification failed: {e}"));
            }
        }
    }

    Ok(rep)
}

/// Converts a raw partition/super image to Android sparse format via `img2simg.exe` and
/// automatically verifies the sparse header/chunks plus >4 GiB `simg2img.exe` round-trip
/// integrity instead of trusting `img2simg.exe` exit code alone.
pub async fn convert_raw_to_sparse_verified(
    bin_mgr: &BinManager,
    raw_path: &Path,
    sparse_out: &Path,
    log_tx: Option<mpsc::UnboundedSender<LogLine>>,
    cancel: Option<watch::Receiver<bool>>,
) -> TsuResult<SparseVerificationReport> {
    if !raw_path.is_file() {
        return Err(TsuError::InvalidImage(format!(
            "Raw image does not exist: {}",
            raw_path.display()
        )));
    }
    let raw_size = fs::metadata(raw_path)?.len();
    let args = vec![
        raw_path.as_os_str().to_os_string(),
        sparse_out.as_os_str().to_os_string(),
    ];
    let out = bin_mgr
        .run_command("img2simg.exe", &args, None, log_tx.clone(), cancel.clone())
        .await?;
    if out.exit_code != 0 {
        return Err(TsuError::ProcessFailed {
            binary: "img2simg.exe".to_string(),
            exit_code: out.exit_code,
            stderr: out.stderr,
        });
    }

    let rep =
        verify_sparse_with_roundtrip(bin_mgr, sparse_out, raw_size, log_tx, cancel).await?;
    if !rep.passed {
        return Err(TsuError::InvalidImage(format!(
            "Sparse verification failed for {}: {}",
            sparse_out.display(),
            rep.errors.join("; ")
        )));
    }
    Ok(rep)
}

/// Checks whether a requested EROFS codec (e.g. `lz4hc`, `zstd`, `lzma`) is supported by the
/// project's extracted `boot.img` kernel IKCONFIG (`CONFIG_EROFS_FS_ZIP_*`).
pub fn check_super_erofs_codec_compat(
    pm: &ProjectManager,
    slug: &str,
    requested_codec: &str,
) -> TsuResult<Option<ErofsCodecCompatReport>> {
    let dir = pm.project_dir(slug)?;
    Ok(check_project_erofs_codec(&dir, requested_codec))
}

pub fn check_super_tools(bin_mgr: &BinManager) -> SuperToolStatus {
    let lpunpack = bin_mgr.has_binary("lpunpack.exe");
    let lpmake = bin_mgr.has_binary("lpmake.exe");
    let lpdumps = bin_mgr.has_binary("lpdumps.exe");
    let simg2img = bin_mgr.has_binary("simg2img.exe");
    let img2simg = bin_mgr.has_binary("img2simg.exe");

    let mut missing = Vec::new();
    for (ok, name) in [
        (lpunpack, "lpunpack.exe"),
        (lpmake, "lpmake.exe"),
        (lpdumps, "lpdumps.exe"),
        (simg2img, "simg2img.exe"),
        (img2simg, "img2simg.exe"),
    ] {
        if !ok {
            missing.push(name.to_string());
        }
    }
    SuperToolStatus {
        lpunpack,
        lpmake,
        lpdumps,
        simg2img,
        img2simg,
        all_ready: lpunpack && lpmake && lpdumps && simg2img,
        missing,
    }
}

fn send_super_log(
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

fn extract_slot_suffix(name: &str) -> Option<String> {
    if name.ends_with("_a") {
        Some("_a".to_string())
    } else if name.ends_with("_b") {
        Some("_b".to_string())
    } else {
        None
    }
}

/// Pure-Rust streaming decoder that extracts ONLY the leading `max_raw_bytes` (e.g. 4 MiB)
/// of an Android sparse image (`0xED26FF3A`) into `out_slice` so `lpdumps.exe --json` can
/// inspect LP geometry & metadata tables in milliseconds without unsparsing a 10 GiB `super.img`.
pub fn extract_sparse_leading_raw_slice(
    sparse_path: &Path,
    out_slice: &Path,
    max_raw_bytes: u64,
) -> TsuResult<u64> {
    let mut src = File::open(sparse_path)?;
    let file_len = src.metadata()?.len();
    if file_len < 28 {
        return Err(TsuError::InvalidImage(format!(
            "Sparse image too small ({file_len} bytes < 28-byte header)"
        )));
    }

    let mut hdr = [0u8; 28];
    src.read_exact(&mut hdr)?;
    let magic = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    let major = u16::from_le_bytes([hdr[4], hdr[5]]);
    let file_hdr_sz = u16::from_le_bytes([hdr[8], hdr[9]]) as u64;
    let chunk_hdr_sz = u16::from_le_bytes([hdr[10], hdr[11]]) as u64;
    let block_size = u32::from_le_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]) as u64;
    let total_chunks = u32::from_le_bytes([hdr[20], hdr[21], hdr[22], hdr[23]]);

    if magic != crate::unpack_repack::SPARSE_HEADER_MAGIC || major != 1 {
        return Err(TsuError::InvalidImage(format!(
            "Invalid Android sparse header (magic=0x{magic:08X}, major={major})"
        )));
    }
    if file_hdr_sz < 28 || chunk_hdr_sz < 12 || block_size == 0 || block_size % 4 != 0 {
        return Err(TsuError::InvalidImage(
            "Corrupt Android sparse header dimensions".to_string(),
        ));
    }

    let mut dst = File::create(out_slice)?;
    let mut written: u64 = 0;
    let mut cursor: u64 = file_hdr_sz;
    let mut copy_buf = vec![0u8; 64 * 1024];
    let zero_buf = vec![0u8; 64 * 1024];

    src.seek(SeekFrom::Start(cursor))?;
    for idx in 0..total_chunks {
        if written >= max_raw_bytes {
            break;
        }
        if cursor + chunk_hdr_sz > file_len {
            return Err(TsuError::InvalidImage(format!(
                "Truncated sparse chunk header at chunk {idx}/{total_chunks}"
            )));
        }
        let mut ch = [0u8; 12];
        src.read_exact(&mut ch)?;
        let chunk_type = u16::from_le_bytes([ch[0], ch[1]]);
        let chunk_sz = u32::from_le_bytes([ch[4], ch[5], ch[6], ch[7]]) as u64;
        let total_sz = u32::from_le_bytes([ch[8], ch[9], ch[10], ch[11]]) as u64;
        if total_sz < chunk_hdr_sz || cursor + total_sz > file_len {
            return Err(TsuError::InvalidImage(format!(
                "Invalid sparse chunk size at chunk {idx}/{total_chunks}"
            )));
        }

        let payload_start = cursor + chunk_hdr_sz;
        let next_cursor = cursor + total_sz;
        let chunk_raw_bytes = chunk_sz.saturating_mul(block_size);
        let to_write = chunk_raw_bytes.min(max_raw_bytes.saturating_sub(written));

        match chunk_type {
            SPARSE_CHUNK_RAW => {
                src.seek(SeekFrom::Start(payload_start))?;
                let mut rem = to_write;
                while rem > 0 {
                    let take = (rem as usize).min(copy_buf.len());
                    src.read_exact(&mut copy_buf[..take])?;
                    dst.write_all(&copy_buf[..take])?;
                    rem -= take as u64;
                    written += take as u64;
                }
            }
            SPARSE_CHUNK_FILL => {
                src.seek(SeekFrom::Start(payload_start))?;
                let mut pat = [0u8; 4];
                src.read_exact(&mut pat)?;
                for chunk in copy_buf.chunks_exact_mut(4) {
                    chunk.copy_from_slice(&pat);
                }
                let mut rem = to_write;
                while rem > 0 {
                    let take = (rem as usize).min(copy_buf.len());
                    dst.write_all(&copy_buf[..take])?;
                    rem -= take as u64;
                    written += take as u64;
                }
            }
            SPARSE_CHUNK_DONT_CARE => {
                let mut rem = to_write;
                while rem > 0 {
                    let take = (rem as usize).min(zero_buf.len());
                    dst.write_all(&zero_buf[..take])?;
                    rem -= take as u64;
                    written += take as u64;
                }
            }
            SPARSE_CHUNK_CRC32 => {}
            other => {
                return Err(TsuError::InvalidImage(format!(
                    "Unknown sparse chunk type 0x{other:04X} at chunk {idx}"
                )));
            }
        }

        cursor = next_cursor;
        if written < max_raw_bytes {
            src.seek(SeekFrom::Start(cursor))?;
        }
    }

    dst.flush()?;
    Ok(written)
}

/// Builds the exact argv vector passed to `bin\lpunpack.exe` using `--slot=<N>`
/// (Rprop's `lpunpack.exe` rejects short `-S` with exit 64 despite advertising it in help text).
pub fn build_lpunpack_args(
    slot_index: u32,
    partitions: Option<&[String]>,
    raw_path: &Path,
    out_dir: &Path,
) -> TsuResult<Vec<OsString>> {
    let mut args = vec![OsString::from(format!("--slot={slot_index}"))];
    if let Some(selected) = partitions {
        for raw in selected {
            let name = raw.trim();
            if name.is_empty() {
                continue;
            }
            validate_filename(name)?;
            args.push(OsString::from("-p"));
            args.push(OsString::from(name));
        }
    }
    args.push(raw_path.as_os_str().to_os_string());
    args.push(out_dir.as_os_str().to_os_string());
    Ok(args)
}

fn json_u64(v: Option<&serde_json::Value>) -> Option<u64> {
    let val = v?;
    val.as_u64()
        .or_else(|| val.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
}

fn lpdumps_json_has_metadata(val: &serde_json::Value) -> bool {
    let has_parts = val
        .get("partitions")
        .and_then(|v| v.as_array())
        .map(|a| !a.is_empty())
        .unwrap_or(false);
    let has_groups = val
        .get("groups")
        .and_then(|v| v.as_array())
        .map(|a| !a.is_empty())
        .unwrap_or(false);
    let has_bdev = val
        .get("block_devices")
        .and_then(|v| v.as_array())
        .map(|a| !a.is_empty())
        .unwrap_or(false);
    has_parts || has_groups || has_bdev
}

/// Parses `lpdumps.exe -j` JSON output into a structured `SuperInspectionReport`.
pub fn parse_lpdumps_json(
    source_path: &Path,
    file_size_bytes: u64,
    is_sparse: bool,
    image_kind: &str,
    magic_hex: &str,
    slot_index: u32,
    val: &serde_json::Value,
) -> TsuResult<SuperInspectionReport> {
    if !lpdumps_json_has_metadata(val) {
        return Err(TsuError::InvalidImage(
            "lpdumps.exe returned empty logical partition metadata (no block_devices, groups, or partitions)".to_string(),
        ));
    }
    let mut warnings = Vec::new();
    let mut super_device_size = file_size_bytes;
    let mut alignment = DEFAULT_ALIGNMENT;
    let mut block_size = DEFAULT_BLOCK_SIZE;

    if let Some(bd) = val
        .get("block_devices")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
    {
        if let Some(sz) = json_u64(bd.get("size")) {
            super_device_size = sz;
        }
        if let Some(al) = json_u64(bd.get("alignment")) {
            alignment = al;
        }
        if let Some(bs) = json_u64(bd.get("block_size")) {
            block_size = bs;
        }
    }
    if let Some(bs) = json_u64(val.get("block_size")) {
        block_size = bs;
    }

    let metadata_size = json_u64(val.get("metadata_size")).unwrap_or(DEFAULT_METADATA_SIZE);
    let metadata_slots = json_u64(val.get("metadata_slots"))
        .map(|n| n as u32)
        .unwrap_or(2);

    let mut group_max: BTreeMap<String, u64> = BTreeMap::new();
    if let Some(groups) = val.get("groups").and_then(|v| v.as_array()) {
        for g in groups {
            if let Some(name) = g.get("name").and_then(|v| v.as_str()) {
                let max = json_u64(g.get("maximum_size")).unwrap_or(0);
                group_max.insert(name.to_string(), max);
            }
        }
    }

    let mut partitions = Vec::new();
    let mut group_used: BTreeMap<String, u64> = BTreeMap::new();
    let mut saw_ab_suffix = false;

    if let Some(parts) = val.get("partitions").and_then(|v| v.as_array()) {
        for p in parts {
            let Some(name) = p.get("name").and_then(|v| v.as_str()) else {
                continue;
            };
            let group_name = p
                .get("group_name")
                .and_then(|v| v.as_str())
                .unwrap_or("default")
                .to_string();
            let attributes = p
                .get("attributes")
                .and_then(|v| {
                    v.as_str().map(|s| s.to_string()).or_else(|| {
                        v.as_array().map(|arr| {
                            arr.iter()
                                .filter_map(|x| x.as_str())
                                .collect::<Vec<_>>()
                                .join(",")
                        })
                    })
                })
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "readonly".to_string());
            let size_bytes = json_u64(p.get("size")).unwrap_or_else(|| {
                p.get("extents")
                    .and_then(|v| v.as_array())
                    .map(|exts| {
                        exts.iter()
                            .filter_map(|e| json_u64(e.get("num_sectors")))
                            .sum::<u64>()
                            .saturating_mul(512)
                    })
                    .unwrap_or(0)
            });

            let slot_suffix = extract_slot_suffix(name);
            if slot_suffix.is_some() {
                saw_ab_suffix = true;
            }
            *group_used.entry(group_name.clone()).or_insert(0) += size_bytes;
            group_max.entry(group_name.clone()).or_insert(0);

            partitions.push(SuperPartitionReport {
                name: name.to_string(),
                group_name,
                attributes,
                size_bytes,
                slot_suffix,
            });
        }
    }

    let slot_layout = if saw_ab_suffix {
        "ab".to_string()
    } else {
        "non_ab".to_string()
    };

    let mut groups = Vec::new();
    for (name, max_sz) in group_max {
        let used = *group_used.get(&name).unwrap_or(&0);
        let free = if max_sz > 0 {
            max_sz.saturating_sub(used)
        } else {
            super_device_size.saturating_sub(used)
        };
        if max_sz > 0 && used > max_sz {
            warnings.push(format!(
                "Group '{name}' allocated bytes ({used}) exceed maximum_size ({max_sz})"
            ));
        }
        groups.push(SuperGroupReport {
            name,
            maximum_size: max_sz,
            used_bytes: used,
            free_bytes: free,
        });
    }

    Ok(SuperInspectionReport {
        source_path: crate::project_manager::clean_display_path(source_path),
        file_size_bytes,
        is_sparse,
        image_kind: image_kind.to_string(),
        magic_hex: magic_hex.to_string(),
        super_device_size,
        metadata_size,
        metadata_slots,
        block_size,
        alignment,
        slot_layout,
        slot_index,
        groups,
        partitions,
        warnings,
    })
}

/// Inspects a raw or Android sparse `super.img` read-only using `lpdumps.exe -j`.
/// For Android sparse images, decodes only the leading 4 MiB LP metadata slice in pure Rust
/// (never unsparsing a 10 GiB file) because `lpdumps.exe --json` silently returns `{}` on sparse inputs.
pub async fn inspect_super_image(
    bin_mgr: &BinManager,
    super_img_path: &Path,
    slot_index: u32,
    log_tx: Option<mpsc::UnboundedSender<LogLine>>,
    cancel: Option<watch::Receiver<bool>>,
) -> TsuResult<SuperInspectionReport> {
    if !super_img_path.is_file() {
        return Err(TsuError::InvalidImage(format!(
            "super image not found: {}",
            super_img_path.display()
        )));
    }
    if !bin_mgr.has_binary("lpdumps.exe") {
        return Err(TsuError::ExternalBinaryRequired(
            "lpdumps.exe is required in bin/ to inspect dynamic super.img".to_string(),
        ));
    }

    let info = inspect_image(super_img_path)?;
    let is_sparse = info.kind == ImageKind::AndroidSparse;
    let kind_str = format!("{:?}", info.kind);

    let run_dump = |target: &Path| {
        let args = vec![
            OsString::from("-s"),
            OsString::from(slot_index.to_string()),
            OsString::from("-j"),
            target.as_os_str().to_os_string(),
        ];
        let cancel_rx = cancel.clone();
        async move {
            bin_mgr
                .run_command("lpdumps.exe", &args, None, None, cancel_rx)
                .await
        }
    };

    let json_text = if is_sparse {
        let tmp_slice = std::env::temp_dir().join(format!(
            "tsu_super_slice_{}.raw.img",
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        send_super_log(
            &log_tx,
            "sys",
            "Sparse super.img detected; decoding leading 4 MiB LP metadata slice for lpdumps...",
        );
        let slice_res = extract_sparse_leading_raw_slice(
            super_img_path,
            &tmp_slice,
            SPARSE_METADATA_SLICE_BYTES,
        );
        let dump_out = match slice_res {
            Ok(_) => {
                let res = run_dump(&tmp_slice).await;
                let _ = fs::remove_file(&tmp_slice);
                res?
            }
            Err(e) => {
                let _ = fs::remove_file(&tmp_slice);
                return Err(e);
            }
        };
        if dump_out.exit_code != 0 || dump_out.stdout.trim().is_empty() {
            return Err(TsuError::ProcessFailed {
                binary: "lpdumps.exe".to_string(),
                exit_code: dump_out.exit_code,
                stderr: dump_out.stderr,
            });
        }
        dump_out.stdout
    } else {
        let first = run_dump(super_img_path).await?;
        if first.exit_code != 0 || first.stdout.trim().is_empty() {
            return Err(TsuError::ProcessFailed {
                binary: "lpdumps.exe".to_string(),
                exit_code: first.exit_code,
                stderr: first.stderr,
            });
        }
        first.stdout
    };

    let val: serde_json::Value = serde_json::from_str(json_text.trim()).map_err(|e| {
        TsuError::InvalidImage(format!("Failed parsing lpdumps JSON output: {e}"))
    })?;

    parse_lpdumps_json(
        super_img_path,
        info.size_bytes,
        is_sparse,
        &kind_str,
        &info.magic_hex,
        slot_index,
        &val,
    )
}

/// Unpacks all or selected logical partitions from a raw/sparse `super.img`
/// into `projects/<slug>/work/super_unpacked/` and saves `work/config/super_meta.json`.
pub async fn unpack_super_selected(
    bin_mgr: &BinManager,
    pm: &ProjectManager,
    slug: &str,
    super_img_path: &Path,
    partitions: Option<&[String]>,
    slot_index: u32,
    log_tx: Option<mpsc::UnboundedSender<LogLine>>,
    cancel: Option<watch::Receiver<bool>>,
) -> TsuResult<SuperUnpackResult> {
    if !bin_mgr.has_binary("lpunpack.exe") {
        return Err(TsuError::ExternalBinaryRequired(
            "lpunpack.exe is required in bin/ to unpack super.img".to_string(),
        ));
    }

    let dir = pm.project_dir(slug)?;
    let out_dir = dir.join("work/super_unpacked");
    let config_dir = dir.join("work/config");
    fs::create_dir_all(&out_dir)?;
    fs::create_dir_all(&config_dir)?;

    let report = inspect_super_image(
        bin_mgr,
        super_img_path,
        slot_index,
        log_tx.clone(),
        cancel.clone(),
    )
    .await?;

    let meta_path = config_dir.join("super_meta.json");
    fs::write(&meta_path, serde_json::to_string_pretty(&report)?)?;

    // Sparse -> raw conversion only when needed
    let (raw_path, used_sparse_conversion, cleanup_raw) = if report.is_sparse {
        let dest = out_dir.join("_super.raw.img");
        send_super_log(
            &log_tx,
            "sys",
            format!(
                "Converting sparse super.img (0xED26FF3A) -> {}",
                dest.display()
            ),
        );
        sparse_to_raw(bin_mgr, super_img_path, &dest, log_tx.clone(), cancel.clone()).await?;
        (dest, true, true)
    } else {
        (super_img_path.to_path_buf(), false, false)
    };

    if let Some(selected) = partitions {
        let clean: Vec<&str> = selected
            .iter()
            .map(|p| p.trim())
            .filter(|p| !p.is_empty())
            .collect();
        if !clean.is_empty() {
            send_super_log(
                &log_tx,
                "sys",
                format!("Selective lpunpack: {}", clean.join(", ")),
            );
        }
    }
    let args = build_lpunpack_args(slot_index, partitions, &raw_path, &out_dir)?;

    let res = bin_mgr
        .run_command("lpunpack.exe", &args, None, log_tx.clone(), cancel)
        .await;
    if cleanup_raw {
        let _ = fs::remove_file(&raw_path);
    }
    let out = res?;
    if out.exit_code != 0 {
        return Err(TsuError::ProcessFailed {
            binary: "lpunpack.exe".to_string(),
            exit_code: out.exit_code,
            stderr: out.stderr,
        });
    }

    let mut extracted_files = Vec::new();
    if let Ok(rd) = fs::read_dir(&out_dir) {
        for entry in rd.filter_map(|e| e.ok()) {
            let p = entry.path();
            if p.is_file() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.ends_with(".img") && name != "_super.raw.img" {
                    let size_bytes = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                    extracted_files.push(SuperExtractedFile {
                        name,
                        path: p,
                        size_bytes,
                    });
                }
            }
        }
    }
    extracted_files.sort_by(|a, b| a.name.cmp(&b.name));

    Ok(SuperUnpackResult {
        project: slug.to_string(),
        output_dir: out_dir,
        metadata_path: meta_path,
        extracted_files,
        used_sparse_conversion,
        metadata: report,
    })
}

/// Builds and validates safe `lpmake.exe` arguments (offline only).
/// Enforces BOTH per-group `maximum_size` caps and total `super_device_size` bounds.
pub fn build_lpmake_args(
    meta: &SuperInspectionReport,
    image_sizes: &BTreeMap<String, (u64, Option<PathBuf>)>,
    out_image: &Path,
    sparse: bool,
) -> TsuResult<(Vec<String>, Vec<SuperGroupReport>, u64)> {
    if meta.super_device_size == 0 {
        return Err(TsuError::InvalidArgument(
            "super_device_size must be > 0".to_string(),
        ));
    }

    let mut group_used: BTreeMap<String, u64> = BTreeMap::new();
    let mut total_allocated: u64 = 0;

    let mut args = vec![
        format!("--device-size={}", meta.super_device_size),
        format!("--metadata-size={}", meta.metadata_size),
        format!("--metadata-slots={}", meta.metadata_slots),
        format!("--block-size={}", meta.block_size.max(DEFAULT_BLOCK_SIZE)),
        format!("--alignment={}", meta.alignment.max(DEFAULT_ALIGNMENT)),
    ];

    for g in &meta.groups {
        args.push(format!("--group={}:{}", g.name, g.maximum_size));
    }

    for p in &meta.partitions {
        let (sz, img_path) = match image_sizes.get(&p.name) {
            Some((override_sz, path)) => (*override_sz, path.clone()),
            None => (p.size_bytes, None),
        };
        *group_used.entry(p.group_name.clone()).or_insert(0) += sz;
        total_allocated += sz;
        args.push(format!(
            "--partition={}:{}:{}:{}",
            p.name, p.attributes, sz, p.group_name
        ));
        if let Some(fp) = img_path {
            args.push(format!("--image={}={}", p.name, fp.display()));
        }
    }

    // Strict per-group size enforcement
    let mut usage = Vec::new();
    for g in &meta.groups {
        let used = *group_used.get(&g.name).unwrap_or(&0);
        if g.maximum_size > 0 && used > g.maximum_size {
            return Err(TsuError::InvalidArgument(format!(
                "Group '{}' overflow: {} bytes exceeds maximum_size {} bytes (+{} bytes over)",
                g.name,
                used,
                g.maximum_size,
                used - g.maximum_size
            )));
        }
        let free = if g.maximum_size > 0 {
            g.maximum_size.saturating_sub(used)
        } else {
            meta.super_device_size.saturating_sub(used)
        };
        usage.push(SuperGroupReport {
            name: g.name.clone(),
            maximum_size: g.maximum_size,
            used_bytes: used,
            free_bytes: free,
        });
    }

    // Strict total physical super partition enforcement (including metadata reserve)
    let metadata_reserve = meta.metadata_size * meta.metadata_slots.max(1) as u64;
    if total_allocated + metadata_reserve > meta.super_device_size {
        return Err(TsuError::InvalidArgument(format!(
            "Total super overflow: {} bytes (incl. {} metadata reserve) exceeds super_device_size {} bytes",
            total_allocated + metadata_reserve,
            metadata_reserve,
            meta.super_device_size
        )));
    }

    if sparse {
        args.push("--sparse".to_string());
    }
    args.push(format!("--output={}", out_image.display()));

    Ok((args, usage, total_allocated))
}

fn format_command_preview(args: &[String]) -> String {
    let quoted: Vec<String> = args
        .iter()
        .map(|a| {
            if a.contains(' ') {
                format!("\"{a}\"")
            } else {
                a.clone()
            }
        })
        .collect();
    format!("lpmake.exe {}", quoted.join(" "))
}

/// Generates (and optionally executes offline) a safe `lpmake.exe` repack using recorded `super_meta.json`.
pub async fn repack_super_offline(
    bin_mgr: &BinManager,
    pm: &ProjectManager,
    slug: &str,
    sparse: bool,
    dry_run: bool,
    log_tx: Option<mpsc::UnboundedSender<LogLine>>,
    cancel: Option<watch::Receiver<bool>>,
) -> TsuResult<SuperRepackResult> {
    let dir = pm.project_dir(slug)?;
    let meta_path = dir.join("work/config/super_meta.json");
    if !meta_path.is_file() {
        return Err(TsuError::InvalidArgument(
            "super_meta.json not found; inspect or unpack super.img first".to_string(),
        ));
    }
    let meta: SuperInspectionReport = serde_json::from_str(&fs::read_to_string(&meta_path)?)?;

    let mut image_sizes: BTreeMap<String, (u64, Option<PathBuf>)> = BTreeMap::new();
    for p in &meta.partitions {
        let filename = format!("{}.img", p.name);
        let found = [
            dir.join("out").join(&filename),
            dir.join("work/super_unpacked").join(&filename),
            dir.join("work/images").join(&filename),
        ]
        .into_iter()
        .find(|c| c.is_file());

        if let Some(fp) = found {
            let sz = fs::metadata(&fp)?.len();
            image_sizes.insert(p.name.clone(), (sz, Some(fp)));
        }
    }

    let ts = Utc::now().format("%Y%m%d_%H%M%S");
    let out_image = dir.join("out").join(format!("super_{ts}.img"));
    let (args, group_usage, total_allocated_bytes) =
        build_lpmake_args(&meta, &image_sizes, &out_image, sparse)?;
    let lpmake_command = format_command_preview(&args);

    if dry_run {
        return Ok(SuperRepackResult {
            project: slug.to_string(),
            dry_run: true,
            sparse,
            output_image: None,
            lpmake_command,
            args,
            total_allocated_bytes,
            device_size_bytes: meta.super_device_size,
            group_usage,
            sparse_verification: None,
        });
    }

    if !bin_mgr.has_binary("lpmake.exe") {
        return Err(TsuError::ExternalBinaryRequired(
            "lpmake.exe is required in bin/ to repack super.img".to_string(),
        ));
    }

    fs::create_dir_all(dir.join("out"))?;
    let os_args: Vec<OsString> = args.iter().map(OsString::from).collect();
    let out = bin_mgr
        .run_command("lpmake.exe", &os_args, None, log_tx.clone(), cancel.clone())
        .await?;
    if out.exit_code != 0 {
        return Err(TsuError::ProcessFailed {
            binary: "lpmake.exe".to_string(),
            exit_code: out.exit_code,
            stderr: out.stderr,
        });
    }

    let sparse_verification = if sparse {
        let rep = verify_sparse_with_roundtrip(
            bin_mgr,
            &out_image,
            meta.super_device_size,
            log_tx,
            cancel,
        )
        .await?;
        if !rep.passed {
            return Err(TsuError::InvalidImage(format!(
                "Repacked sparse super image failed verification: {}",
                rep.errors.join("; ")
            )));
        }
        Some(rep)
    } else {
        None
    };

    Ok(SuperRepackResult {
        project: slug.to_string(),
        dry_run: false,
        sparse,
        output_image: Some(out_image),
        lpmake_command,
        args,
        total_allocated_bytes,
        device_size_bytes: meta.super_device_size,
        group_usage,
        sparse_verification,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::unpack_repack::{LP_METADATA_GEOMETRY_MAGIC, SPARSE_HEADER_MAGIC};
    use tempfile::tempdir;

    fn sample_beryl_json() -> serde_json::Value {
        serde_json::json!({
            "metadata_size": 65536,
            "metadata_slots": 3,
            "block_devices": [{ "size": 9_126_805_504u64, "alignment": 1_048_576u64 }],
            "groups": [
                { "name": "default", "maximum_size": 0 },
                { "name": "mtk_dynamic_partitions_a", "maximum_size": 8_589_934_592u64 }
            ],
            "partitions": [
                { "name": "system_a", "group_name": "mtk_dynamic_partitions_a", "attributes": "readonly", "size": 1_073_741_824u64 },
                { "name": "product_a", "group_name": "mtk_dynamic_partitions_a", "attributes": "readonly", "size": 2_147_483_648u64 },
                { "name": "mi_ext_a", "group_name": "mtk_dynamic_partitions_a", "attributes": "readonly", "size": 536_870_912u64 },
                { "name": "vendor_a", "group_name": "mtk_dynamic_partitions_a", "attributes": "readonly", "size": 805_306_368u64 }
            ]
        })
    }

    #[test]
    fn detects_sparse_vs_raw_super_magic() {
        let tmp = tempdir().unwrap();

        let sparse = tmp.path().join("super_sparse.img");
        let mut sbuf = vec![0u8; 64];
        sbuf[0..4].copy_from_slice(&SPARSE_HEADER_MAGIC.to_le_bytes());
        sbuf[4..6].copy_from_slice(&1u16.to_le_bytes());
        sbuf[12..16].copy_from_slice(&4096u32.to_le_bytes());
        fs::write(&sparse, &sbuf).unwrap();
        let si = inspect_image(&sparse).unwrap();
        assert_eq!(si.kind, ImageKind::AndroidSparse);
        assert_eq!(si.magic_hex, "3AFF26ED");

        let raw = tmp.path().join("super_raw.img");
        let mut rbuf = vec![0u8; 4200];
        rbuf[4096..4100].copy_from_slice(&LP_METADATA_GEOMETRY_MAGIC.to_le_bytes());
        fs::write(&raw, &rbuf).unwrap();
        let ri = inspect_image(&raw).unwrap();
        assert_eq!(ri.kind, ImageKind::DynamicSuper);
    }

    #[test]
    fn parses_beryl_ab_lpdumps_json_and_free_space() {
        let val = sample_beryl_json();
        let rep = parse_lpdumps_json(
            Path::new("super.img"),
            5_000_000_000,
            true,
            "AndroidSparse",
            "3AFF26ED",
            0,
            &val,
        )
        .unwrap();

        assert_eq!(rep.slot_layout, "ab");
        assert_eq!(rep.metadata_slots, 3);
        assert_eq!(rep.partitions.len(), 4);
        assert_eq!(rep.partitions[2].name, "mi_ext_a");
        assert_eq!(rep.partitions[2].slot_suffix.as_deref(), Some("_a"));

        let g = rep
            .groups
            .iter()
            .find(|g| g.name == "mtk_dynamic_partitions_a")
            .unwrap();
        let expected_used = 1_073_741_824u64 + 2_147_483_648 + 536_870_912 + 805_306_368;
        assert_eq!(g.used_bytes, expected_used);
        assert_eq!(g.free_bytes, 8_589_934_592u64 - expected_used);
    }

    #[test]
    fn lpmake_args_enforce_group_and_device_bounds() {
        let val = sample_beryl_json();
        let rep = parse_lpdumps_json(
            Path::new("super.img"),
            5_000_000_000,
            false,
            "DynamicSuper",
            "67446C61",
            0,
            &val,
        )
        .unwrap();

        // Happy path
        let mut imgs = BTreeMap::new();
        imgs.insert(
            "product_a".to_string(),
            (2_147_483_648u64, Some(PathBuf::from("work/super_unpacked/product_a.img"))),
        );
        let (args, usage, total) =
            build_lpmake_args(&rep, &imgs, Path::new("out/super_test.img"), true).unwrap();
        assert!(args.contains(&"--device-size=9126805504".to_string()));
        assert!(args.contains(&"--metadata-slots=3".to_string()));
        assert!(args.contains(&"--group=mtk_dynamic_partitions_a:8589934592".to_string()));
        assert!(args.contains(&"--sparse".to_string()));
        assert!(args.contains(&"--image=product_a=work/super_unpacked/product_a.img".to_string()));
        assert!(total < rep.super_device_size);
        assert_eq!(usage.len(), 2);

        // Group overflow must fail loudly
        let mut bad_imgs = BTreeMap::new();
        bad_imgs.insert("product_a".to_string(), (9_000_000_000u64, None));
        let err = build_lpmake_args(&rep, &bad_imgs, Path::new("out/super_bad.img"), true)
            .unwrap_err()
            .to_string();
        assert!(err.contains("overflow"), "Expected overflow error, got: {err}");
    }

    fn build_synthetic_sparse(
        block_size: u32,
        chunks: &[(u16, u32, &[u8])],
    ) -> Vec<u8> {
        let total_blocks: u32 = chunks
            .iter()
            .map(|(ty, cnt, _)| if *ty == SPARSE_CHUNK_CRC32 { 0 } else { *cnt })
            .sum();
        let total_chunks = chunks.len() as u32;
        let mut buf = Vec::new();
        buf.extend_from_slice(&SPARSE_HEADER_MAGIC.to_le_bytes());
        buf.extend_from_slice(&1u16.to_le_bytes()); // major
        buf.extend_from_slice(&0u16.to_le_bytes()); // minor
        buf.extend_from_slice(&28u16.to_le_bytes()); // file_hdr_sz
        buf.extend_from_slice(&12u16.to_le_bytes()); // chunk_hdr_sz
        buf.extend_from_slice(&block_size.to_le_bytes());
        buf.extend_from_slice(&total_blocks.to_le_bytes());
        buf.extend_from_slice(&total_chunks.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes()); // checksum
        for (ty, cnt, payload) in chunks {
            buf.extend_from_slice(&ty.to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes());
            buf.extend_from_slice(&cnt.to_le_bytes());
            let total_sz = 12u32 + payload.len() as u32;
            buf.extend_from_slice(&total_sz.to_le_bytes());
            buf.extend_from_slice(payload);
        }
        buf
    }

    #[test]
    fn sparse_verifier_handles_over_4gib_and_detects_truncation() {
        let tmp = tempdir().unwrap();

        // 8.5 GiB virtual sparse image (2,228,224 blocks * 4096 B = 9,126,805,504 B > 4 GiB)
        // represented compactly as 1 RAW block + 2,228,223 DONT_CARE blocks!
        let expected_raw: u64 = 9_126_805_504;
        let raw_blk = vec![0xABu8; 4096];
        let valid_bytes = build_synthetic_sparse(
            4096,
            &[
                (SPARSE_CHUNK_RAW, 1, &raw_blk),
                (SPARSE_CHUNK_DONT_CARE, 2_228_223, &[]),
            ],
        );
        let valid_path = tmp.path().join("super_9g_sparse.img");
        fs::write(&valid_path, &valid_bytes).unwrap();

        let rep = verify_sparse_image_structure(&valid_path, Some(expected_raw)).unwrap();
        assert!(rep.passed, "Expected pass, got errors: {:?}", rep.errors);
        assert!(rep.exceeded_4gib);
        assert_eq!(rep.header_raw_bytes, expected_raw);
        assert_eq!(rep.parsed_chunks, 2);
        assert_eq!(rep.parsed_output_blocks, 2_228_224);

        // Mismatched expected size (e.g. 32-bit wraparound bug in img2simg) must FAIL
        let mismatch = verify_sparse_image_structure(&valid_path, Some(expected_raw + 4096)).unwrap();
        assert!(!mismatch.passed);
        assert!(mismatch
            .errors
            .iter()
            .any(|e| e.contains("Sparse header raw size mismatch")));

        // Truncated sparse file must FAIL
        let trunc_path = tmp.path().join("super_trunc.img");
        fs::write(&trunc_path, &valid_bytes[..valid_bytes.len() - 10]).unwrap();
        let trunc_rep = verify_sparse_image_structure(&trunc_path, Some(expected_raw)).unwrap();
        assert!(!trunc_rep.passed);
        assert!(trunc_rep
            .errors
            .iter()
            .any(|e| e.contains("Truncated") || e.contains("overflows EOF")));
    }

    #[test]
    fn lpunpack_args_use_long_slot_flag_and_sparse_slice_decodes_lp_header() {
        let args = build_lpunpack_args(
            1,
            Some(&["system_a".to_string(), "vendor_a".to_string()]),
            Path::new("work/_super.raw.img"),
            Path::new("work/super_unpacked"),
        )
        .unwrap();
        let strs: Vec<String> = args
            .iter()
            .map(|s| s.to_string_lossy().to_string())
            .collect();
        assert_eq!(strs[0], "--slot=1");
        assert!(!strs.iter().any(|s| s == "-S"));
        assert_eq!(
            strs,
            vec![
                "--slot=1",
                "-p",
                "system_a",
                "-p",
                "vendor_a",
                "work/_super.raw.img",
                "work/super_unpacked"
            ]
        );

        // Synthetic sparse super image: block 0 = zeros (DONT_CARE), block 1 = LP geometry magic at 4096,
        // followed by a giant 2,000,000-block DONT_CARE (>8 GiB virtual). Slice decode must stop at 16 KiB!
        let tmp = tempdir().unwrap();
        let mut blk1 = vec![0u8; 4096];
        blk1[0..4].copy_from_slice(&LP_METADATA_GEOMETRY_MAGIC.to_le_bytes());
        let sparse_bytes = build_synthetic_sparse(
            4096,
            &[
                (SPARSE_CHUNK_DONT_CARE, 1, &[]),
                (SPARSE_CHUNK_RAW, 1, &blk1),
                (SPARSE_CHUNK_DONT_CARE, 2_000_000, &[]),
            ],
        );
        let sparse_path = tmp.path().join("sparse_super.img");
        let slice_path = tmp.path().join("slice.raw.img");
        fs::write(&sparse_path, &sparse_bytes).unwrap();

        let written = extract_sparse_leading_raw_slice(&sparse_path, &slice_path, 16 * 1024).unwrap();
        assert_eq!(written, 16 * 1024);
        let decoded = fs::read(&slice_path).unwrap();
        assert_eq!(decoded.len(), 16 * 1024);
        assert_eq!(
            &decoded[4096..4100],
            &LP_METADATA_GEOMETRY_MAGIC.to_le_bytes()
        );

        // Empty JSON `{}` from lpdumps must fail loudly instead of returning silent empty groups/partitions
        let empty_err = parse_lpdumps_json(
            Path::new("super.img"),
            8_709_675_700,
            true,
            "AndroidSparse",
            "3AFF26ED",
            0,
            &serde_json::json!({}),
        )
        .unwrap_err()
        .to_string();
        assert!(empty_err.contains("empty logical partition metadata"));

        // String-encoded numeric fields & extents (Rprop lpdumps --json format) parse cleanly
        let rprop_json = serde_json::json!({
            "block_devices": [{ "name": "super", "size": "9126805504", "block_size": "4096", "alignment": "1048576" }],
            "groups": [{ "name": "main_a", "maximum_size": "9116319744" }],
            "partitions": [{ "name": "system_a", "group_name": "main_a", "extents": [{ "num_sectors": "2048" }] }]
        });
        let rprop_rep = parse_lpdumps_json(
            Path::new("super.img"),
            8_709_675_700,
            true,
            "AndroidSparse",
            "3AFF26ED",
            0,
            &rprop_json,
        )
        .unwrap();
        assert_eq!(rprop_rep.super_device_size, 9_126_805_504);
        assert_eq!(rprop_rep.slot_layout, "ab");
        assert_eq!(rprop_rep.partitions[0].size_bytes, 2048 * 512);
    }
}

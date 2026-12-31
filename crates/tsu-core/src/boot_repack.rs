use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::path::{Component, Path};
use std::process::{Command, Stdio};

use chrono::Utc;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::bin_manager::BinManager;
use crate::diff_engine::{diff_text_side_by_side, SideBySideDiffResult};
use crate::error::{TsuError, TsuResult};
use crate::project_manager::{
    clean_display_path, ensure_inside_root, is_protected_backup_path, validate_filename,
    validate_slug, ProjectManager,
};

pub const BOOT_MAGIC: &[u8; 8] = b"ANDROID!";
pub const VENDOR_BOOT_MAGIC: &[u8; 8] = b"VNDRBOOT";
pub const AVB_FOOTER_MAGIC: &[u8; 4] = b"AVBf";
pub const AVB_FOOTER_SIZE: usize = 64;
pub const FDT_MAGIC_BE: u32 = 0xD00D_FEED;
pub const DTBO_TABLE_MAGIC_BE: u32 = 0xD7B7_AB1E;
pub const VENDOR_RAMDISK_TABLE_ENTRY_SIZE: u32 = 108;
pub const VENDOR_BOOT_V3_HEADER_SIZE: u32 = 2112;
pub const VENDOR_BOOT_V4_HEADER_SIZE: u32 = 2128;

const LZ4_LEGACY_MAGIC: [u8; 4] = [0x02, 0x21, 0x4C, 0x18];
const LZ4_FRAME_MAGIC: [u8; 4] = [0x04, 0x22, 0x4D, 0x18];
const LZ4_LEGACY_BLOCK_SIZE: usize = 8 * 1024 * 1024;
const MAX_DECOMPRESS_BYTES: u64 = 256 * 1024 * 1024;
const MAX_FDT_SIZE: usize = 16 * 1024 * 1024;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BootImageType {
    Boot,
    InitBoot,
    VendorBoot,
    Dtbo,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RamdiskCodec {
    Gzip,
    Lz4Legacy,
    Lz4Frame,
    Xz,
    Zstd,
    Bzip2,
    RawCpio,
    None,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AvbRepackMode {
    Strip,
    Preserve,
}

impl Default for AvbRepackMode {
    fn default() -> Self {
        Self::Strip
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvbFooterInfo {
    pub present: bool,
    pub version_major: u32,
    pub version_minor: u32,
    pub original_image_size: u64,
    pub vbmeta_offset: u64,
    pub vbmeta_size: u64,
    pub image_total_size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VendorRamdiskFragmentMeta {
    pub index: usize,
    pub ramdisk_size: u32,
    pub ramdisk_offset: u32,
    pub ramdisk_type: u32,
    pub ramdisk_type_name: String,
    pub ramdisk_name: String,
    pub board_id: [u32; 16],
    pub codec: RamdiskCodec,
    pub folder_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootHeaderMetadata {
    pub image_type: BootImageType,
    pub magic: String,
    pub header_version: u32,
    pub page_size: u32,
    pub kernel_size: u32,
    pub kernel_addr: u32,
    pub ramdisk_size: u32,
    pub ramdisk_addr: u32,
    pub second_size: u32,
    pub second_addr: u32,
    pub tags_addr: u32,
    pub os_version_raw: u32,
    pub os_version: Option<String>,
    pub os_patch_level: Option<String>,
    pub name: String,
    pub cmdline: String,
    pub extra_cmdline: String,
    pub recovery_dtbo_size: u32,
    pub recovery_dtbo_offset: u64,
    pub header_size: u32,
    pub dtb_size: u32,
    pub dtb_addr: u64,
    pub signature_size: u32,
    pub bootconfig_size: u32,
    pub vendor_ramdisk_table_size: u32,
    pub vendor_ramdisk_table_entry_num: u32,
    pub vendor_ramdisk_table_entry_size: u32,
    pub ramdisk_codec: RamdiskCodec,
    pub avb_footer: Option<AvbFooterInfo>,
    pub fragments: Vec<VendorRamdiskFragmentMeta>,
    pub original_file_size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootInspectSummary {
    pub image_type: BootImageType,
    pub header_version: u32,
    pub page_size: u32,
    pub kernel_size: u32,
    pub ramdisk_size: u32,
    pub dtb_size: u32,
    pub bootconfig_size: u32,
    pub signature_size: u32,
    pub ramdisk_codec: RamdiskCodec,
    pub avb_footer_present: bool,
    pub fragment_count: usize,
    pub dtb_count: usize,
    pub os_version: Option<String>,
    pub os_patch_level: Option<String>,
    pub cmdline: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CpioManifestEntry {
    pub path: String,
    pub ino: u32,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u32,
    pub mtime: u32,
    pub filesize: u32,
    pub devmajor: u32,
    pub devminor: u32,
    pub rmajor: u32,
    pub rminor: u32,
    pub kind: String, // "file" | "dir" | "symlink" | "char" | "block" | "fifo" | "sock"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symlink_target: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RamdiskManifest {
    pub format: String, // "070701" | "070702"
    pub codec: RamdiskCodec,
    pub entries: Vec<CpioManifestEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DtbBlobInfo {
    pub index: usize,
    pub filename: String,
    pub offset: u64,
    pub totalsize: u32,
    pub fdt_version: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DtboEntryInfo {
    pub index: usize,
    pub filename: String,
    pub dt_size: u32,
    pub dt_offset: u32,
    pub id: u32,
    pub rev: u32,
    pub custom: [u32; 4],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DtbExtractResult {
    pub source_image: String,
    pub output_dir: String,
    pub manifest_path: String,
    pub dtbs: Vec<DtbBlobInfo>,
    pub dtbo_entries: Vec<DtboEntryInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootUnpackV2Result {
    pub source_image: String,
    pub work_dir: String,
    pub header_json_path: String,
    pub header: BootHeaderMetadata,
    pub extracted_files: Vec<String>,
    pub ramdisk_entry_count: usize,
    pub discovered_fstabs: Vec<String>,
    pub dtb_count: usize,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootRepackOptions {
    pub output_filename: Option<String>,
    pub cmdline_override: Option<String>,
    pub codec_override: Option<RamdiskCodec>,
    pub avb_mode: AvbRepackMode,
}

impl Default for BootRepackOptions {
    fn default() -> Self {
        Self {
            output_filename: None,
            cmdline_override: None,
            codec_override: None,
            avb_mode: AvbRepackMode::Strip,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootRepackV2Result {
    pub output_image: String,
    pub output_size_bytes: u64,
    pub image_type: BootImageType,
    pub header_version: u32,
    pub ramdisk_codec: RamdiskCodec,
    pub avb_mode_applied: AvbRepackMode,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FstabPatchOptions {
    pub strip_fileencryption: bool,
    pub strip_metadata_encryption: bool,
    pub strip_avb: bool,
    pub strip_dm_verity: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FstabPatchResult {
    pub rel_path: String,
    pub dry_run: bool,
    pub changed: bool,
    pub stripped_flags: Vec<String>,
    pub diff: SideBySideDiffResult,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RcInjectResult {
    pub rel_path: String,
    pub full_path: String,
    pub mode_octal: String,
    pub uid: u32,
    pub gid: u32,
    pub bytes_written: usize,
    pub manifest_updated: bool,
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    buf.get(off..off + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
        .unwrap_or(0)
}

fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    buf.get(off..off + 8)
        .map(|s| u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
        .unwrap_or(0)
}

fn read_u32_be(buf: &[u8], off: usize) -> u32 {
    buf.get(off..off + 4)
        .map(|s| u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
        .unwrap_or(0)
}

fn read_u64_be(buf: &[u8], off: usize) -> u64 {
    buf.get(off..off + 8)
        .map(|s| u64::from_be_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
        .unwrap_or(0)
}

fn read_cstr(buf: &[u8], off: usize, len: usize) -> String {
    let end = (off + len).min(buf.len());
    if off >= end {
        return String::new();
    }
    let slice = &buf[off..end];
    let nul = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..nul]).to_string()
}

fn write_cstr(dst: &mut [u8], off: usize, max_len: usize, text: &str) {
    let end = (off + max_len).min(dst.len());
    if off >= end {
        return;
    }
    let avail = end - off;
    let bytes = text.as_bytes();
    let copy_len = bytes.len().min(avail.saturating_sub(1));
    dst[off..off + copy_len].copy_from_slice(&bytes[..copy_len]);
    for b in &mut dst[off + copy_len..end] {
        *b = 0;
    }
}

fn align_up(value: usize, align: usize) -> usize {
    if align <= 1 {
        return value;
    }
    let rem = value % align;
    if rem == 0 {
        value
    } else {
        value + (align - rem)
    }
}

fn push_page_aligned(dst: &mut Vec<u8>, src: &[u8], page_size: usize) {
    if src.is_empty() {
        return;
    }
    dst.extend_from_slice(src);
    let rem = src.len() % page_size;
    if rem != 0 {
        dst.resize(dst.len() + (page_size - rem), 0);
    }
}

fn decode_os_version(raw: u32) -> (Option<String>, Option<String>) {
    if raw == 0 {
        return (None, None);
    }
    let ver_bits = raw >> 11;
    let major = (ver_bits >> 14) & 0x7F;
    let minor = (ver_bits >> 7) & 0x7F;
    let patch = ver_bits & 0x7F;
    let os_ver = if ver_bits == 0 {
        None
    } else if patch > 0 {
        Some(format!("{major}.{minor}.{patch}"))
    } else {
        Some(format!("{major}.{minor}"))
    };

    let patch_bits = raw & 0x7FF;
    let year = 2000 + ((patch_bits >> 4) & 0x7F);
    let month = patch_bits & 0x0F;
    let patch_lvl = if (1..=12).contains(&month) {
        Some(format!("{year:04}-{month:02}"))
    } else {
        None
    };
    (os_ver, patch_lvl)
}

fn vendor_ramdisk_type_name(t: u32) -> &'static str {
    match t {
        0 => "NONE",
        1 => "PLATFORM",
        2 => "RECOVERY",
        3 => "DLKM",
        _ => "UNKNOWN",
    }
}

/// Detects ramdisk / archive compression codec purely from magic bytes.
pub fn detect_ramdisk_codec(data: &[u8]) -> RamdiskCodec {
    if data.is_empty() {
        return RamdiskCodec::None;
    }
    if data.len() >= 2 && data[0] == 0x1F && data[1] == 0x8B {
        return RamdiskCodec::Gzip;
    }
    if data.len() >= 4 && data[0..4] == LZ4_LEGACY_MAGIC {
        return RamdiskCodec::Lz4Legacy;
    }
    if data.len() >= 4 && data[0..4] == LZ4_FRAME_MAGIC {
        return RamdiskCodec::Lz4Frame;
    }
    if data.len() >= 6 && data[0..6] == [0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00] {
        return RamdiskCodec::Xz;
    }
    if data.len() >= 4 && data[0..4] == [0x28, 0xB5, 0x2F, 0xFD] {
        return RamdiskCodec::Zstd;
    }
    if data.len() >= 3 && data[0..3] == [0x42, 0x5A, 0x68] {
        return RamdiskCodec::Bzip2;
    }
    if data.len() >= 6 && (&data[0..6] == b"070701" || &data[0..6] == b"070702") {
        return RamdiskCodec::RawCpio;
    }
    RamdiskCodec::Unknown
}

/// Detects the 64-byte Android Verified Boot footer (`AVBf`) at the end of a boot image.
pub fn detect_avb_footer(data: &[u8]) -> Option<AvbFooterInfo> {
    if data.len() < AVB_FOOTER_SIZE {
        return None;
    }
    let f = &data[data.len() - AVB_FOOTER_SIZE..];
    if &f[0..4] != AVB_FOOTER_MAGIC {
        return None;
    }
    Some(AvbFooterInfo {
        present: true,
        version_major: read_u32_be(f, 4),
        version_minor: read_u32_be(f, 8),
        original_image_size: read_u64_be(f, 12),
        vbmeta_offset: read_u64_be(f, 20),
        vbmeta_size: read_u64_be(f, 28),
        image_total_size: data.len() as u64,
    })
}

fn run_sync_codec_tool(
    bin_mgr: Option<&BinManager>,
    exe_name: &str,
    args: &[&str],
    input: &[u8],
) -> TsuResult<Vec<u8>> {
    let exe_path = match bin_mgr {
        Some(mgr) => match mgr.resolve_binary(exe_name) {
            Ok(p) => p,
            Err(_) => {
                return Err(TsuError::ExternalBinaryRequired(format!(
                    "Ramdisk codec requires '{exe_name}' in '{}'",
                    mgr.bin_dir().display()
                )));
            }
        },
        None => {
            return Err(TsuError::ExternalBinaryRequired(format!(
                "Ramdisk codec requires '{exe_name}' in bin/"
            )));
        }
    };

    let mut cmd = Command::new(&exe_path);
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = cmd.spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(input)?;
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        return Err(TsuError::ProcessFailed {
            binary: exe_name.to_string(),
            exit_code: output.status.code().unwrap_or(-1),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        });
    }
    Ok(output.stdout)
}

/// Decompresses a ramdisk stream using auto-detected codec.
/// Strictly uses `lz4_flex::block::decompress(chunk, 8 MiB)` for `lz4_legacy` (`02 21 4C 18`)
/// and handles both `0x00000000` EOF terminators and EOF-without-terminator cleanly.
pub fn decompress_ramdisk_sync(
    bin_mgr: Option<&BinManager>,
    data: &[u8],
) -> TsuResult<(RamdiskCodec, Vec<u8>)> {
    let codec = detect_ramdisk_codec(data);
    match codec {
        RamdiskCodec::None => Ok((RamdiskCodec::None, Vec::new())),
        RamdiskCodec::RawCpio => Ok((RamdiskCodec::RawCpio, data.to_vec())),
        RamdiskCodec::Gzip => {
            let dec = GzDecoder::new(data);
            let mut out = Vec::new();
            dec.take(MAX_DECOMPRESS_BYTES).read_to_end(&mut out)?;
            Ok((RamdiskCodec::Gzip, out))
        }
        RamdiskCodec::Lz4Frame => {
            let dec = lz4_flex::frame::FrameDecoder::new(data);
            let mut out = Vec::new();
            dec.take(MAX_DECOMPRESS_BYTES).read_to_end(&mut out)?;
            Ok((RamdiskCodec::Lz4Frame, out))
        }
        RamdiskCodec::Lz4Legacy => {
            if data.len() < 8 {
                return Err(TsuError::InvalidImage("Truncated lz4_legacy stream".to_string()));
            }
            let mut pos = 4usize;
            let mut out = Vec::new();
            while pos + 4 <= data.len() {
                // Support concatenated legacy LZ4 streams (repeated magic)
                if data[pos..pos + 4] == LZ4_LEGACY_MAGIC {
                    pos += 4;
                    continue;
                }
                let chunk_sz = read_u32_le(data, pos) as usize;
                pos += 4;
                if chunk_sz == 0 {
                    // Explicit 0x00000000 EOF terminator
                    break;
                }
                if pos + chunk_sz > data.len() {
                    return Err(TsuError::InvalidImage(format!(
                        "Truncated lz4_legacy chunk at offset {pos} (need {chunk_sz} B, have {} B)",
                        data.len() - pos
                    )));
                }
                let chunk = &data[pos..pos + chunk_sz];
                pos += chunk_sz;
                let dec = lz4_flex::block::decompress(chunk, LZ4_LEGACY_BLOCK_SIZE).map_err(|e| {
                    TsuError::InvalidImage(format!("lz4_legacy block decompress failed: {e}"))
                })?;
                out.extend_from_slice(&dec);
                if out.len() as u64 >= MAX_DECOMPRESS_BYTES {
                    break;
                }
                if data.get(pos..pos + 4) == Some(&FDT_MAGIC_BE.to_be_bytes()) {
                    break;
                }
            }
            Ok((RamdiskCodec::Lz4Legacy, out))
        }
        RamdiskCodec::Xz => {
            let out = run_sync_codec_tool(bin_mgr, "xz.exe", &["-dc"], data)?;
            Ok((RamdiskCodec::Xz, out))
        }
        RamdiskCodec::Zstd => {
            let out = run_sync_codec_tool(bin_mgr, "zstd.exe", &["-dc"], data)?;
            Ok((RamdiskCodec::Zstd, out))
        }
        RamdiskCodec::Bzip2 => {
            let out = run_sync_codec_tool(bin_mgr, "bzip2.exe", &["-dc"], data)?;
            Ok((RamdiskCodec::Bzip2, out))
        }
        RamdiskCodec::Unknown => Err(TsuError::InvalidImage(
            "Unrecognized ramdisk compression format".to_string(),
        )),
    }
}

/// Compresses raw CPIO bytes into the requested Android ramdisk codec.
pub fn compress_ramdisk_sync(
    bin_mgr: Option<&BinManager>,
    raw_cpio: &[u8],
    codec: RamdiskCodec,
) -> TsuResult<Vec<u8>> {
    match codec {
        RamdiskCodec::None => Ok(Vec::new()),
        RamdiskCodec::RawCpio => Ok(raw_cpio.to_vec()),
        RamdiskCodec::Gzip => {
            let mut enc = GzEncoder::new(Vec::new(), Compression::default());
            enc.write_all(raw_cpio)?;
            Ok(enc.finish()?)
        }
        RamdiskCodec::Lz4Frame => {
            let mut enc = lz4_flex::frame::FrameEncoder::new(Vec::new());
            enc.write_all(raw_cpio)?;
            enc.finish()
                .map_err(|e| TsuError::InvalidImage(format!("lz4_frame compress failed: {e}")))
        }
        RamdiskCodec::Lz4Legacy => {
            let mut out = Vec::with_capacity(raw_cpio.len() / 2 + 16);
            out.extend_from_slice(&LZ4_LEGACY_MAGIC);
            for block in raw_cpio.chunks(LZ4_LEGACY_BLOCK_SIZE) {
                let comp = lz4_flex::block::compress(block);
                out.extend_from_slice(&(comp.len() as u32).to_le_bytes());
                out.extend_from_slice(&comp);
            }
            Ok(out)
        }
        RamdiskCodec::Xz => run_sync_codec_tool(bin_mgr, "xz.exe", &["-C", "crc32", "-z", "-c"], raw_cpio),
        RamdiskCodec::Zstd => run_sync_codec_tool(bin_mgr, "zstd.exe", &["-z", "-c"], raw_cpio),
        RamdiskCodec::Bzip2 => run_sync_codec_tool(bin_mgr, "bzip2.exe", &["-z", "-c"], raw_cpio),
        RamdiskCodec::Unknown => Err(TsuError::InvalidArgument(
            "Cannot compress ramdisk using 'unknown' codec".to_string(),
        )),
    }
}

#[derive(Debug)]
struct ParsedSections {
    header: BootHeaderMetadata,
    kernel: Vec<u8>,
    ramdisk: Vec<u8>,
    second: Vec<u8>,
    recovery_dtbo: Vec<u8>,
    dtb: Vec<u8>,
    boot_signature: Vec<u8>,
    bootconfig: Vec<u8>,
    fragment_blobs: Vec<Vec<u8>>,
    avb_tail: Option<Vec<u8>>,
}

fn slice_checked(data: &[u8], off: usize, len: usize) -> Vec<u8> {
    if len == 0 || off >= data.len() {
        return Vec::new();
    }
    let end = off.saturating_add(len).min(data.len());
    data[off..end].to_vec()
}

fn parse_boot_sections(data: &[u8]) -> TsuResult<ParsedSections> {
    if data.len() < 48 {
        return Err(TsuError::InvalidImage(
            "File too small to be an Android boot/vendor_boot/dtbo image".to_string(),
        ));
    }

    let avb_footer = detect_avb_footer(data);
    let avb_tail = avb_footer.as_ref().and_then(|f| {
        let off = f.vbmeta_offset as usize;
        if off < data.len() {
            Some(data[off..].to_vec())
        } else {
            None
        }
    });

    if read_u32_be(data, 0) == DTBO_TABLE_MAGIC_BE {
        let hdr_sz = read_u32_be(data, 8);
        let page_size = read_u32_be(data, 24).max(2048);
        let ver = read_u32_be(data, 28);
        let header = BootHeaderMetadata {
            image_type: BootImageType::Dtbo,
            magic: "DTBO".to_string(),
            header_version: ver,
            page_size,
            kernel_size: 0,
            kernel_addr: 0,
            ramdisk_size: 0,
            ramdisk_addr: 0,
            second_size: 0,
            second_addr: 0,
            tags_addr: 0,
            os_version_raw: 0,
            os_version: None,
            os_patch_level: None,
            name: String::new(),
            cmdline: String::new(),
            extra_cmdline: String::new(),
            recovery_dtbo_size: data.len() as u32,
            recovery_dtbo_offset: 0,
            header_size: hdr_sz,
            dtb_size: 0,
            dtb_addr: 0,
            signature_size: 0,
            bootconfig_size: 0,
            vendor_ramdisk_table_size: 0,
            vendor_ramdisk_table_entry_num: 0,
            vendor_ramdisk_table_entry_size: 0,
            ramdisk_codec: RamdiskCodec::None,
            avb_footer,
            fragments: Vec::new(),
            original_file_size: data.len() as u64,
        };
        return Ok(ParsedSections {
            header,
            kernel: Vec::new(),
            ramdisk: Vec::new(),
            second: Vec::new(),
            recovery_dtbo: data.to_vec(),
            dtb: Vec::new(),
            boot_signature: Vec::new(),
            bootconfig: Vec::new(),
            fragment_blobs: Vec::new(),
            avb_tail,
        });
    }

    if &data[0..8] == VENDOR_BOOT_MAGIC {
        if data.len() < VENDOR_BOOT_V3_HEADER_SIZE as usize {
            return Err(TsuError::InvalidImage("Truncated VNDRBOOT header".to_string()));
        }
        let ver = read_u32_le(data, 8);
        let page_size = read_u32_le(data, 12).max(2048);
        let kernel_addr = read_u32_le(data, 16);
        let ramdisk_addr = read_u32_le(data, 20);
        let vendor_ramdisk_size = read_u32_le(data, 24);
        let cmdline = read_cstr(data, 28, 2048);
        let tags_addr = read_u32_le(data, 2076);
        let name = read_cstr(data, 2080, 16);
        let header_size = read_u32_le(data, 2096);
        let dtb_size = read_u32_le(data, 2100);
        let dtb_addr = read_u64_le(data, 2104);

        let (vrt_size, vrt_num, vrt_entry_sz, bootconfig_size) = if ver >= 4 && data.len() >= VENDOR_BOOT_V4_HEADER_SIZE as usize {
            (
                read_u32_le(data, 2112),
                read_u32_le(data, 2116),
                read_u32_le(data, 2120),
                read_u32_le(data, 2124),
            )
        } else {
            (0, 0, 0, 0)
        };

        let ps = page_size as usize;
        let hdr_aligned = align_up(header_size.max(if ver >= 4 { VENDOR_BOOT_V4_HEADER_SIZE } else { VENDOR_BOOT_V3_HEADER_SIZE }) as usize, ps);
        let ramdisk_off = hdr_aligned;
        let ramdisk = slice_checked(data, ramdisk_off, vendor_ramdisk_size as usize);
        let dtb_off = ramdisk_off + align_up(vendor_ramdisk_size as usize, ps);
        let dtb = slice_checked(data, dtb_off, dtb_size as usize);

        let vrt_off = dtb_off + align_up(dtb_size as usize, ps);
        let vrt_bytes = if ver >= 4 {
            slice_checked(data, vrt_off, vrt_size as usize)
        } else {
            Vec::new()
        };
        let bc_off = vrt_off + align_up(vrt_size as usize, ps);
        let bootconfig = if ver >= 4 {
            slice_checked(data, bc_off, bootconfig_size as usize)
        } else {
            Vec::new()
        };

        let mut fragments = Vec::new();
        let mut fragment_blobs = Vec::new();
        if ver >= 4 && vrt_num > 0 {
            let entry_sz = vrt_entry_sz.max(VENDOR_RAMDISK_TABLE_ENTRY_SIZE) as usize;
            for i in 0..vrt_num as usize {
                let off = i * entry_sz;
                if off + VENDOR_RAMDISK_TABLE_ENTRY_SIZE as usize > vrt_bytes.len() {
                    break;
                }
                let e = &vrt_bytes[off..off + entry_sz];
                let f_size = read_u32_le(e, 0);
                let f_off = read_u32_le(e, 4);
                let f_type = read_u32_le(e, 8);
                let f_name = read_cstr(e, 12, 32);
                let mut board_id = [0u32; 16];
                for (bi, slot) in board_id.iter_mut().enumerate() {
                    *slot = read_u32_le(e, 44 + bi * 4);
                }
                let blob = slice_checked(&ramdisk, f_off as usize, f_size as usize);
                let codec = detect_ramdisk_codec(&blob);
                let safe_label: String = if f_name.is_empty() {
                    vendor_ramdisk_type_name(f_type).to_ascii_lowercase()
                } else {
                    f_name
                        .chars()
                        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
                        .collect()
                };
                let folder_name = format!("ramdisk_frag_{i:02}_{safe_label}");
                fragments.push(VendorRamdiskFragmentMeta {
                    index: i,
                    ramdisk_size: f_size,
                    ramdisk_offset: f_off,
                    ramdisk_type: f_type,
                    ramdisk_type_name: vendor_ramdisk_type_name(f_type).to_string(),
                    ramdisk_name: f_name,
                    board_id,
                    codec,
                    folder_name,
                });
                fragment_blobs.push(blob);
            }
        }

        let ramdisk_codec = fragments
            .first()
            .map(|f| f.codec)
            .unwrap_or_else(|| detect_ramdisk_codec(&ramdisk));

        let header = BootHeaderMetadata {
            image_type: BootImageType::VendorBoot,
            magic: "VNDRBOOT".to_string(),
            header_version: ver,
            page_size,
            kernel_size: 0,
            kernel_addr,
            ramdisk_size: vendor_ramdisk_size,
            ramdisk_addr,
            second_size: 0,
            second_addr: 0,
            tags_addr,
            os_version_raw: 0,
            os_version: None,
            os_patch_level: None,
            name,
            cmdline,
            extra_cmdline: String::new(),
            recovery_dtbo_size: 0,
            recovery_dtbo_offset: 0,
            header_size: if header_size > 0 {
                header_size
            } else if ver >= 4 {
                VENDOR_BOOT_V4_HEADER_SIZE
            } else {
                VENDOR_BOOT_V3_HEADER_SIZE
            },
            dtb_size,
            dtb_addr,
            signature_size: 0,
            bootconfig_size,
            vendor_ramdisk_table_size: vrt_size,
            vendor_ramdisk_table_entry_num: vrt_num,
            vendor_ramdisk_table_entry_size: if ver >= 4 {
                vrt_entry_sz.max(VENDOR_RAMDISK_TABLE_ENTRY_SIZE)
            } else {
                0
            },
            ramdisk_codec,
            avb_footer,
            fragments,
            original_file_size: data.len() as u64,
        };

        return Ok(ParsedSections {
            header,
            kernel: Vec::new(),
            ramdisk,
            second: Vec::new(),
            recovery_dtbo: Vec::new(),
            dtb,
            boot_signature: Vec::new(),
            bootconfig,
            fragment_blobs,
            avb_tail,
        });
    }

    if &data[0..8] != BOOT_MAGIC {
        return Err(TsuError::InvalidImage(
            "Unrecognized Android boot magic (expected ANDROID!, VNDRBOOT, or DTBO)".to_string(),
        ));
    }

    let header_ver = read_u32_le(data, 40);

    // ANDROID! v3 / v4
    if header_ver == 3 || header_ver == 4 {
        let kernel_size = read_u32_le(data, 8);
        let ramdisk_size = read_u32_le(data, 12);
        let os_version_raw = read_u32_le(data, 16);
        let header_size = read_u32_le(data, 20);
        let cmdline = read_cstr(data, 44, 1536);
        let signature_size = if header_ver >= 4 && data.len() >= 1584 {
            read_u32_le(data, 1580)
        } else {
            0
        };
        let (os_version, os_patch_level) = decode_os_version(os_version_raw);

        let page_size = 4096usize;
        let kernel_off = page_size;
        let kernel = slice_checked(data, kernel_off, kernel_size as usize);
        let ramdisk_off = kernel_off + align_up(kernel_size as usize, page_size);
        let ramdisk = slice_checked(data, ramdisk_off, ramdisk_size as usize);
        let sig_off = ramdisk_off + align_up(ramdisk_size as usize, page_size);
        let boot_signature = if header_ver >= 4 {
            slice_checked(data, sig_off, signature_size as usize)
        } else {
            Vec::new()
        };

        let image_type = if kernel_size == 0 {
            BootImageType::InitBoot
        } else {
            BootImageType::Boot
        };
        let ramdisk_codec = detect_ramdisk_codec(&ramdisk);

        let header = BootHeaderMetadata {
            image_type,
            magic: "ANDROID!".to_string(),
            header_version: header_ver,
            page_size: page_size as u32,
            kernel_size,
            kernel_addr: 0,
            ramdisk_size,
            ramdisk_addr: 0,
            second_size: 0,
            second_addr: 0,
            tags_addr: 0,
            os_version_raw,
            os_version,
            os_patch_level,
            name: String::new(),
            cmdline,
            extra_cmdline: String::new(),
            recovery_dtbo_size: 0,
            recovery_dtbo_offset: 0,
            header_size: if header_size > 0 {
                header_size
            } else if header_ver >= 4 {
                1584
            } else {
                1580
            },
            dtb_size: 0,
            dtb_addr: 0,
            signature_size,
            bootconfig_size: 0,
            vendor_ramdisk_table_size: 0,
            vendor_ramdisk_table_entry_num: 0,
            vendor_ramdisk_table_entry_size: 0,
            ramdisk_codec,
            avb_footer,
            fragments: Vec::new(),
            original_file_size: data.len() as u64,
        };

        return Ok(ParsedSections {
            header,
            kernel,
            ramdisk,
            second: Vec::new(),
            recovery_dtbo: Vec::new(),
            dtb: Vec::new(),
            boot_signature,
            bootconfig: Vec::new(),
            fragment_blobs: Vec::new(),
            avb_tail,
        });
    }

    // ANDROID! v0 / v1 / v2
    let kernel_size = read_u32_le(data, 8);
    let kernel_addr = read_u32_le(data, 12);
    let ramdisk_size = read_u32_le(data, 16);
    let ramdisk_addr = read_u32_le(data, 20);
    let second_size = read_u32_le(data, 24);
    let second_addr = read_u32_le(data, 28);
    let tags_addr = read_u32_le(data, 32);
    let page_size = read_u32_le(data, 36).max(2048);
    let os_version_raw = read_u32_le(data, 44);
    let (os_version, os_patch_level) = decode_os_version(os_version_raw);
    let name = read_cstr(data, 48, 16);
    let cmdline = read_cstr(data, 64, 512);
    let extra_cmdline = read_cstr(data, 608, 1024);

    let (recovery_dtbo_size, recovery_dtbo_offset, header_size) = if header_ver >= 1 && data.len() >= 1648 {
        (
            read_u32_le(data, 1632),
            read_u64_le(data, 1636),
            read_u32_le(data, 1644),
        )
    } else {
        (0, 0, 1632)
    };
    let (dtb_size, dtb_addr) = if header_ver >= 2 && data.len() >= 1660 {
        (read_u32_le(data, 1648), read_u64_le(data, 1652))
    } else {
        (0, 0)
    };

    let ps = page_size as usize;
    let kernel_off = ps;
    let kernel = slice_checked(data, kernel_off, kernel_size as usize);
    let ramdisk_off = kernel_off + align_up(kernel_size as usize, ps);
    let ramdisk = slice_checked(data, ramdisk_off, ramdisk_size as usize);
    let second_off = ramdisk_off + align_up(ramdisk_size as usize, ps);
    let second = slice_checked(data, second_off, second_size as usize);
    let rec_off = second_off + align_up(second_size as usize, ps);
    let recovery_dtbo = slice_checked(data, rec_off, recovery_dtbo_size as usize);
    let dtb_off = rec_off + align_up(recovery_dtbo_size as usize, ps);
    let dtb = slice_checked(data, dtb_off, dtb_size as usize);

    let ramdisk_codec = detect_ramdisk_codec(&ramdisk);

    let header = BootHeaderMetadata {
        image_type: BootImageType::Boot,
        magic: "ANDROID!".to_string(),
        header_version: header_ver,
        page_size,
        kernel_size,
        kernel_addr,
        ramdisk_size,
        ramdisk_addr,
        second_size,
        second_addr,
        tags_addr,
        os_version_raw,
        os_version,
        os_patch_level,
        name,
        cmdline,
        extra_cmdline,
        recovery_dtbo_size,
        recovery_dtbo_offset,
        header_size,
        dtb_size,
        dtb_addr,
        signature_size: 0,
        bootconfig_size: 0,
        vendor_ramdisk_table_size: 0,
        vendor_ramdisk_table_entry_num: 0,
        vendor_ramdisk_table_entry_size: 0,
        ramdisk_codec,
        avb_footer,
        fragments: Vec::new(),
        original_file_size: data.len() as u64,
    };

    Ok(ParsedSections {
        header,
        kernel,
        ramdisk,
        second,
        recovery_dtbo,
        dtb,
        boot_signature: Vec::new(),
        bootconfig: Vec::new(),
        fragment_blobs: Vec::new(),
        avb_tail,
    })
}

pub fn parse_boot_image_bytes(data: &[u8]) -> TsuResult<BootHeaderMetadata> {
    Ok(parse_boot_sections(data)?.header)
}

fn count_fdts_in_slice(data: &[u8]) -> usize {
    let mut count = 0usize;
    let mut pos = 0usize;
    let magic = FDT_MAGIC_BE.to_be_bytes();
    while pos + 40 <= data.len() {
        let Some(rel) = data[pos..].windows(4).position(|w| w == magic) else {
            break;
        };
        let off = pos + rel;
        if off + 40 > data.len() {
            break;
        }
        let totalsize = read_u32_be(data, off + 4) as usize;
        let version = read_u32_be(data, off + 20);
        if totalsize >= 40 && totalsize <= MAX_FDT_SIZE && off + totalsize <= data.len() && (1..=20).contains(&version) {
            count += 1;
            pos = off + align_up(totalsize, 4);
        } else {
            pos = off + 4;
        }
    }
    count
}

pub fn inspect_boot_summary(path: &Path) -> TsuResult<Option<BootInspectSummary>> {
    if !path.is_file() {
        return Ok(None);
    }
    let data = fs::read(path)?;
    let Ok(parsed) = parse_boot_sections(&data) else {
        return Ok(None);
    };
    let h = parsed.header;
    let dtb_count = if h.image_type == BootImageType::Dtbo {
        if data.len() >= 20 {
            read_u32_be(&data, 16) as usize
        } else {
            0
        }
    } else if !parsed.dtb.is_empty() {
        count_fdts_in_slice(&parsed.dtb)
    } else {
        0
    };

    let full_cmd = if h.extra_cmdline.is_empty() {
        h.cmdline.clone()
    } else if h.cmdline.is_empty() {
        h.extra_cmdline.clone()
    } else {
        format!("{} {}", h.cmdline, h.extra_cmdline)
    };

    Ok(Some(BootInspectSummary {
        image_type: h.image_type,
        header_version: h.header_version,
        page_size: h.page_size,
        kernel_size: h.kernel_size,
        ramdisk_size: h.ramdisk_size,
        dtb_size: h.dtb_size,
        bootconfig_size: h.bootconfig_size,
        signature_size: h.signature_size,
        ramdisk_codec: h.ramdisk_codec,
        avb_footer_present: h.avb_footer.is_some(),
        fragment_count: h.fragments.len(),
        dtb_count,
        os_version: h.os_version,
        os_patch_level: h.os_patch_level,
        cmdline: full_cmd,
    }))
}

fn sanitize_cpio_path(raw: &str) -> TsuResult<String> {
    let normalized = raw.replace('\\', "/");
    if normalized.contains('\0') {
        return Err(TsuError::PathSandboxViolation(
            "NUL byte forbidden in CPIO entry path".to_string(),
        ));
    }
    if normalized.starts_with('/') {
        return Err(TsuError::PathSandboxViolation(format!(
            "Absolute path '{raw}' forbidden in CPIO archive"
        )));
    }
    let trimmed = normalized.trim_start_matches("./");
    if trimmed.is_empty() || trimmed == "." {
        return Ok(String::new());
    }
    if trimmed.len() >= 2 && trimmed.as_bytes()[1] == b':' {
        return Err(TsuError::PathSandboxViolation(format!(
            "Windows drive prefix forbidden in CPIO path '{raw}'"
        )));
    }
    for comp in Path::new(trimmed).components() {
        match comp {
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(TsuError::PathSandboxViolation(format!(
                    "Path traversal forbidden in CPIO path '{raw}'"
                )));
            }
            _ => {}
        }
    }
    Ok(trimmed.trim_end_matches('/').to_string())
}

fn cpio_kind_from_mode(mode: u32) -> &'static str {
    match mode & 0o170000 {
        0o100000 => "file",
        0o040000 => "dir",
        0o120000 => "symlink",
        0o020000 => "char",
        0o060000 => "block",
        0o010000 => "fifo",
        0o140000 => "sock",
        _ => "file",
    }
}

fn parse_hex_u32(slice: &[u8]) -> TsuResult<u32> {
    let s = std::str::from_utf8(slice)
        .map_err(|_| TsuError::InvalidImage("Non-UTF8 CPIO header hex field".to_string()))?;
    u32::from_str_radix(s, 16)
        .map_err(|_| TsuError::InvalidImage(format!("Invalid CPIO hex field '{s}'")))
}

/// Unpacks an SVR4 `newc` (`070701`) / `crc` (`070702`) CPIO archive into `dest_dir` with a
/// deterministic `ramdisk_manifest.json` sidecar. Symlinks & device nodes are virtualized purely
/// in the manifest (never written as fake regular files on Windows disk).
pub fn unpack_cpio_to_dir(
    cpio_bytes: &[u8],
    dest_dir: &Path,
    codec: RamdiskCodec,
) -> TsuResult<RamdiskManifest> {
    if cpio_bytes.len() < 110 || (&cpio_bytes[0..6] != b"070701" && &cpio_bytes[0..6] != b"070702") {
        return Err(TsuError::InvalidImage(
            "Not a valid SVR4 newc/crc CPIO archive (expected 070701 or 070702)".to_string(),
        ));
    }
    let format = String::from_utf8_lossy(&cpio_bytes[0..6]).to_string();
    if dest_dir.exists() {
        fs::remove_dir_all(dest_dir)?;
    }
    fs::create_dir_all(dest_dir)?;

    let mut pos = 0usize;
    let mut entries = Vec::new();

    while pos + 110 <= cpio_bytes.len() {
        let magic = &cpio_bytes[pos..pos + 6];
        if magic != b"070701" && magic != b"070702" {
            break;
        }
        let ino = parse_hex_u32(&cpio_bytes[pos + 6..pos + 14])?;
        let mode = parse_hex_u32(&cpio_bytes[pos + 14..pos + 22])?;
        let uid = parse_hex_u32(&cpio_bytes[pos + 22..pos + 30])?;
        let gid = parse_hex_u32(&cpio_bytes[pos + 30..pos + 38])?;
        let nlink = parse_hex_u32(&cpio_bytes[pos + 38..pos + 46])?;
        let mtime = parse_hex_u32(&cpio_bytes[pos + 46..pos + 54])?;
        let filesize = parse_hex_u32(&cpio_bytes[pos + 54..pos + 62])?;
        let devmajor = parse_hex_u32(&cpio_bytes[pos + 62..pos + 70])?;
        let devminor = parse_hex_u32(&cpio_bytes[pos + 70..pos + 78])?;
        let rmajor = parse_hex_u32(&cpio_bytes[pos + 78..pos + 86])?;
        let rminor = parse_hex_u32(&cpio_bytes[pos + 86..pos + 94])?;
        let namesize = parse_hex_u32(&cpio_bytes[pos + 94..pos + 102])? as usize;

        let name_start = pos + 110;
        if name_start + namesize > cpio_bytes.len() {
            return Err(TsuError::InvalidImage("Truncated CPIO entry name".to_string()));
        }
        let name_slice = &cpio_bytes[name_start..name_start + namesize];
        let nul = name_slice.iter().position(|&b| b == 0).unwrap_or(name_slice.len());
        let raw_name = String::from_utf8_lossy(&name_slice[..nul]).to_string();

        let data_start = pos + align_up(110 + namesize, 4);
        let data_end = data_start + filesize as usize;
        if data_end > cpio_bytes.len() {
            return Err(TsuError::InvalidImage(format!(
                "Truncated CPIO payload for '{raw_name}'"
            )));
        }
        let payload = &cpio_bytes[data_start..data_end];
        let next_pos = data_start + align_up(filesize as usize, 4);

        if raw_name == "TRAILER!!!" {
            break;
        }

        let clean_path = sanitize_cpio_path(&raw_name)?;
        if !clean_path.is_empty() {
            let kind = cpio_kind_from_mode(mode);
            let mut symlink_target = None;

            match kind {
                "dir" => {
                    let target = ensure_inside_root(dest_dir, &dest_dir.join(&clean_path))?;
                    fs::create_dir_all(target)?;
                }
                "file" => {
                    let target = ensure_inside_root(dest_dir, &dest_dir.join(&clean_path))?;
                    if let Some(parent) = target.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    fs::write(target, payload)?;
                }
                "symlink" => {
                    // Virtualized purely in ramdisk_manifest.json (never written as a regular file on Windows)
                    symlink_target = Some(String::from_utf8_lossy(payload).to_string());
                }
                _ => {
                    // char/block/fifo/sock virtualized purely in ramdisk_manifest.json
                }
            }

            entries.push(CpioManifestEntry {
                path: clean_path,
                ino,
                mode,
                uid,
                gid,
                nlink,
                mtime,
                filesize,
                devmajor,
                devminor,
                rmajor,
                rminor,
                kind: kind.to_string(),
                symlink_target,
            });
        }

        if next_pos <= pos {
            break;
        }
        pos = next_pos;
    }

    entries.sort_by(|a, b| a.path.cmp(&b.path));
    let manifest = RamdiskManifest {
        format,
        codec,
        entries,
    };
    fs::write(
        dest_dir.join("ramdisk_manifest.json"),
        serde_json::to_string_pretty(&manifest)?,
    )?;
    Ok(manifest)
}

fn write_cpio_record(out: &mut Vec<u8>, format: &str, entry: &CpioManifestEntry, data: &[u8]) {
    let namesize = entry.path.len() + 1;
    let check: u32 = if format == "070702" {
        data.iter().fold(0u32, |acc, &b| acc.wrapping_add(b as u32))
    } else {
        0
    };
    let hdr = format!(
        "{}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}",
        format,
        entry.ino,
        entry.mode,
        entry.uid,
        entry.gid,
        entry.nlink,
        entry.mtime,
        data.len() as u32,
        entry.devmajor,
        entry.devminor,
        entry.rmajor,
        entry.rminor,
        namesize as u32,
        check
    );
    out.extend_from_slice(hdr.as_bytes());
    out.extend_from_slice(entry.path.as_bytes());
    out.push(0);
    while out.len() % 4 != 0 {
        out.push(0);
    }
    out.extend_from_slice(data);
    while out.len() % 4 != 0 {
        out.push(0);
    }
}

/// Repacks a ramdisk directory + `ramdisk_manifest.json` deterministically into an SVR4 `newc`/`crc`
/// CPIO archive, preserving POSIX metadata, virtualized symlinks, and device nodes.
pub fn repack_cpio_from_dir(src_dir: &Path) -> TsuResult<(RamdiskManifest, Vec<u8>)> {
    if !src_dir.is_dir() {
        return Err(TsuError::InvalidArgument(format!(
            "Ramdisk directory does not exist: {}",
            src_dir.display()
        )));
    }
    let manifest_path = src_dir.join("ramdisk_manifest.json");
    let mut manifest: RamdiskManifest = if manifest_path.is_file() {
        serde_json::from_str(&fs::read_to_string(&manifest_path)?)?
    } else {
        RamdiskManifest {
            format: "070701".to_string(),
            codec: RamdiskCodec::Gzip,
            entries: Vec::new(),
        }
    };

    let format = if manifest.format == "070702" {
        "070702".to_string()
    } else {
        "070701".to_string()
    };

    let mut entry_map: BTreeMap<String, CpioManifestEntry> = BTreeMap::new();
    let mut max_ino = 1u32;
    for e in &manifest.entries {
        max_ino = max_ino.max(e.ino);
        // Keep virtualized symlinks/device nodes verbatim; keep files/dirs only if still present on disk
        match e.kind.as_str() {
            "file" => {
                if src_dir.join(&e.path).is_file() {
                    entry_map.insert(e.path.clone(), e.clone());
                }
            }
            "dir" => {
                if src_dir.join(&e.path).is_dir() {
                    entry_map.insert(e.path.clone(), e.clone());
                }
            }
            _ => {
                entry_map.insert(e.path.clone(), e.clone());
            }
        }
    }

    // Discover any newly added files/dirs on disk not yet in ramdisk_manifest.json
    for walk in walkdir::WalkDir::new(src_dir).into_iter().filter_map(|e| e.ok()) {
        let Ok(rel) = walk.path().strip_prefix(src_dir) else {
            continue;
        };
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        if rel_str.is_empty() || rel_str == "ramdisk_manifest.json" {
            continue;
        }
        if !entry_map.contains_key(&rel_str) {
            max_ino = max_ino.saturating_add(1);
            let is_dir = walk.file_type().is_dir();
            let mode = if is_dir { 0o040755 } else { 0o100644 };
            let fsize = if is_dir {
                0
            } else {
                walk.metadata().map(|m| m.len() as u32).unwrap_or(0)
            };
            entry_map.insert(
                rel_str.clone(),
                CpioManifestEntry {
                    path: rel_str,
                    ino: max_ino,
                    mode,
                    uid: 0,
                    gid: 0,
                    nlink: if is_dir { 2 } else { 1 },
                    mtime: 0,
                    filesize: fsize,
                    devmajor: 0,
                    devminor: 0,
                    rmajor: 0,
                    rminor: 0,
                    kind: if is_dir { "dir".to_string() } else { "file".to_string() },
                    symlink_target: None,
                },
            );
        }
    }

    let mut final_entries = Vec::with_capacity(entry_map.len());
    let mut out = Vec::new();

    for (_, mut entry) in entry_map {
        let data: Vec<u8> = match entry.kind.as_str() {
            "file" => {
                let p = ensure_inside_root(src_dir, &src_dir.join(&entry.path))?;
                let bytes = fs::read(p)?;
                entry.filesize = bytes.len() as u32;
                bytes
            }
            "symlink" => {
                let target = entry.symlink_target.clone().unwrap_or_default();
                let bytes = target.into_bytes();
                entry.filesize = bytes.len() as u32;
                // Ensure S_IFLNK mode bit is strictly preserved
                entry.mode = (entry.mode & 0o7777) | 0o120000;
                bytes
            }
            _ => {
                entry.filesize = 0;
                Vec::new()
            }
        };
        write_cpio_record(&mut out, &format, &entry, &data);
        final_entries.push(entry);
    }

    let trailer = CpioManifestEntry {
        path: "TRAILER!!!".to_string(),
        ino: 0,
        mode: 0,
        uid: 0,
        gid: 0,
        nlink: 1,
        mtime: 0,
        filesize: 0,
        devmajor: 0,
        devminor: 0,
        rmajor: 0,
        rminor: 0,
        kind: "file".to_string(),
        symlink_target: None,
    };
    write_cpio_record(&mut out, &format, &trailer, &[]);

    manifest.format = format;
    manifest.entries = final_entries;
    Ok((manifest, out))
}

/// Splits concatenated FDT blobs (big-endian `0xD00DFEED`) into `dtb_00.dtb`, `dtb_01.dtb`, ...
pub fn split_dtb_blobs(data: &[u8], out_dir: &Path) -> TsuResult<Vec<DtbBlobInfo>> {
    fs::create_dir_all(out_dir)?;
    let magic = FDT_MAGIC_BE.to_be_bytes();
    let mut out = Vec::new();
    let mut pos = 0usize;

    while pos + 40 <= data.len() {
        let Some(rel) = data[pos..].windows(4).position(|w| w == magic) else {
            break;
        };
        let off = pos + rel;
        if off + 40 > data.len() {
            break;
        }
        let totalsize = read_u32_be(data, off + 4) as usize;
        let version = read_u32_be(data, off + 20);
        if totalsize >= 40
            && totalsize <= MAX_FDT_SIZE
            && off + totalsize <= data.len()
            && (1..=20).contains(&version)
        {
            let idx = out.len();
            let filename = format!("dtb_{idx:02}.dtb");
            fs::write(out_dir.join(&filename), &data[off..off + totalsize])?;
            out.push(DtbBlobInfo {
                index: idx,
                filename,
                offset: off as u64,
                totalsize: totalsize as u32,
                fdt_version: version,
            });
            pos = off + align_up(totalsize, 4);
        } else {
            pos = off + 4;
        }
    }
    Ok(out)
}

/// Extracts Android DTBO table entries (big-endian `0xD7B7AB1E` `dt_table_header`) into `.dtbo` files.
pub fn split_dtbo_table(data: &[u8], out_dir: &Path) -> TsuResult<Vec<DtboEntryInfo>> {
    if data.len() < 32 || read_u32_be(data, 0) != DTBO_TABLE_MAGIC_BE {
        return Err(TsuError::InvalidImage(
            "Not a valid Android DTBO table (expected magic 0xD7B7AB1E)".to_string(),
        ));
    }
    let dt_entry_size = read_u32_be(data, 12) as usize;
    let dt_entry_count = read_u32_be(data, 16) as usize;
    let dt_entries_offset = read_u32_be(data, 20) as usize;
    if dt_entry_size < 32 {
        return Err(TsuError::InvalidImage(format!(
            "Invalid DTBO dt_entry_size: {dt_entry_size}"
        )));
    }

    fs::create_dir_all(out_dir)?;
    let mut entries = Vec::with_capacity(dt_entry_count);
    for idx in 0..dt_entry_count {
        let off = dt_entries_offset + idx * dt_entry_size;
        if off + 32 > data.len() {
            break;
        }
        let dt_size = read_u32_be(data, off);
        let dt_offset = read_u32_be(data, off + 4);
        let id = read_u32_be(data, off + 8);
        let rev = read_u32_be(data, off + 12);
        let custom = [
            read_u32_be(data, off + 16),
            read_u32_be(data, off + 20),
            read_u32_be(data, off + 24),
            read_u32_be(data, off + 28),
        ];
        let start = dt_offset as usize;
        let end = start.saturating_add(dt_size as usize);
        if end > data.len() {
            return Err(TsuError::InvalidImage(format!(
                "DTBO entry {idx} overflows image bounds ({end} > {})",
                data.len()
            )));
        }
        let filename = format!("dtbo_{idx:02}_id{id}_rev{rev}.dtb");
        fs::write(out_dir.join(&filename), &data[start..end])?;
        entries.push(DtboEntryInfo {
            index: idx,
            filename,
            dt_size,
            dt_offset,
            id,
            rev,
            custom,
        });
    }
    Ok(entries)
}

pub fn extract_dtb_from_image(image_path: &Path, out_dir: &Path) -> TsuResult<DtbExtractResult> {
    if !image_path.is_file() {
        return Err(TsuError::InvalidImage(format!(
            "Image does not exist: {}",
            image_path.display()
        )));
    }
    if is_protected_backup_path(out_dir) {
        return Err(TsuError::PathSandboxViolation(
            "Refusing to extract DTB/DTBO into read-only stock/ or backup root".to_string(),
        ));
    }
    let data = fs::read(image_path)?;
    let parsed = parse_boot_sections(&data)?;
    fs::create_dir_all(out_dir)?;

    let mut dtbs = Vec::new();
    let mut dtbo_entries = Vec::new();

    if !parsed.dtb.is_empty() {
        dtbs = split_dtb_blobs(&parsed.dtb, out_dir)?;
    }
    if !parsed.recovery_dtbo.is_empty()
        && parsed.recovery_dtbo.len() >= 4
        && read_u32_be(&parsed.recovery_dtbo, 0) == DTBO_TABLE_MAGIC_BE
    {
        dtbo_entries = split_dtbo_table(&parsed.recovery_dtbo, out_dir)?;
    }

    let manifest_path = out_dir.join("dtb_manifest.json");
    let manifest_json = serde_json::json!({
        "source_image": clean_display_path(image_path),
        "image_type": parsed.header.image_type,
        "dtbs": dtbs,
        "dtbo_entries": dtbo_entries,
    });
    fs::write(&manifest_path, serde_json::to_string_pretty(&manifest_json)?)?;

    Ok(DtbExtractResult {
        source_image: clean_display_path(image_path),
        output_dir: clean_display_path(out_dir),
        manifest_path: clean_display_path(&manifest_path),
        dtbs,
        dtbo_entries,
    })
}

fn discover_fstabs_in_work_dir(work_dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    for entry in walkdir::WalkDir::new(work_dir).into_iter().filter_map(|e| e.ok()) {
        if !entry.file_type().is_file() {
            continue;
        }
        let fname = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if fname == "fstab" || fname.starts_with("fstab.") {
            if let Ok(rel) = entry.path().strip_prefix(work_dir) {
                let norm = rel.to_string_lossy().replace('\\', "/");
                if norm.starts_with("ramdisk") {
                    out.push(norm);
                }
            }
        }
    }
    out.sort();
    out
}

/// Full pure-Rust unpacker for `boot.img`, `init_boot.img`, `vendor_boot.img`, and `dtbo.img`.
/// Writes `header.json`, `kernel`, `dtb.img` + split `dtbs/`, `bootconfig.txt`, `boot_signature.bin`,
/// `avb_tail.bin`, and Windows-safe unpacked `ramdisk/` (or v4 fragment folders) + `ramdisk_manifest.json`.
pub fn unpack_boot_image_v2(
    bin_mgr: &BinManager,
    pm: &ProjectManager,
    slug: &str,
    image_path: &Path,
    work_name: Option<&str>,
) -> TsuResult<BootUnpackV2Result> {
    validate_slug(slug)?;
    if !image_path.is_file() {
        return Err(TsuError::InvalidImage(format!(
            "Boot image not found: {}",
            image_path.display()
        )));
    }
    let dir = pm.project_dir(slug)?;
    let default_stem = image_path
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "boot".to_string());
    let clean_work = work_name.unwrap_or(&default_stem);
    validate_filename(clean_work)?;

    let work_dir = ensure_inside_root(&dir.join("work/boot"), &dir.join("work/boot").join(clean_work))?;
    if work_dir.exists() {
        fs::remove_dir_all(&work_dir)?;
    }
    fs::create_dir_all(&work_dir)?;

    let data = fs::read(image_path)?;
    let parsed = parse_boot_sections(&data)?;
    let mut extracted_files = Vec::new();
    let mut warnings = Vec::new();
    let mut ramdisk_entry_count = 0usize;
    let mut dtb_count = 0usize;

    let header_json_path = work_dir.join("header.json");
    fs::write(&header_json_path, serde_json::to_string_pretty(&parsed.header)?)?;
    extracted_files.push("header.json".to_string());

    if !parsed.kernel.is_empty() {
        fs::write(work_dir.join("kernel"), &parsed.kernel)?;
        extracted_files.push("kernel".to_string());
    }
    if !parsed.second.is_empty() {
        fs::write(work_dir.join("second"), &parsed.second)?;
        extracted_files.push("second".to_string());
    }
    if !parsed.boot_signature.is_empty() {
        fs::write(work_dir.join("boot_signature.bin"), &parsed.boot_signature)?;
        extracted_files.push("boot_signature.bin".to_string());
    }
    if !parsed.bootconfig.is_empty() {
        fs::write(work_dir.join("bootconfig.txt"), &parsed.bootconfig)?;
        extracted_files.push("bootconfig.txt".to_string());
    }
    if let Some(ref tail) = parsed.avb_tail {
        fs::write(work_dir.join("avb_tail.bin"), tail)?;
        extracted_files.push("avb_tail.bin".to_string());
    }
    if !parsed.dtb.is_empty() {
        fs::write(work_dir.join("dtb.img"), &parsed.dtb)?;
        extracted_files.push("dtb.img".to_string());
        let dtbs = split_dtb_blobs(&parsed.dtb, &work_dir.join("dtbs"))?;
        dtb_count += dtbs.len();
        fs::write(
            work_dir.join("dtbs/dtb_manifest.json"),
            serde_json::to_string_pretty(&dtbs)?,
        )?;
        extracted_files.push(format!("dtbs/ ({} blobs)", dtbs.len()));
    }
    if !parsed.recovery_dtbo.is_empty() {
        fs::write(work_dir.join("recovery_dtbo.img"), &parsed.recovery_dtbo)?;
        extracted_files.push("recovery_dtbo.img".to_string());
        if parsed.recovery_dtbo.len() >= 4
            && read_u32_be(&parsed.recovery_dtbo, 0) == DTBO_TABLE_MAGIC_BE
        {
            let entries = split_dtbo_table(&parsed.recovery_dtbo, &work_dir.join("dtbo"))?;
            dtb_count += entries.len();
            fs::write(
                work_dir.join("dtbo/dtbo_manifest.json"),
                serde_json::to_string_pretty(&entries)?,
            )?;
            extracted_files.push(format!("dtbo/ ({} entries)", entries.len()));
        }
    }

    // Unpack ramdisk(s)
    if !parsed.header.fragments.is_empty() {
        for (frag, blob) in parsed.header.fragments.iter().zip(parsed.fragment_blobs.iter()) {
            let raw_name = format!("{}.bin", frag.folder_name);
            fs::write(work_dir.join(&raw_name), blob)?;
            extracted_files.push(raw_name);

            if !blob.is_empty() {
                match decompress_ramdisk_sync(Some(bin_mgr), blob) {
                    Ok((codec, cpio_bytes)) => {
                        match unpack_cpio_to_dir(&cpio_bytes, &work_dir.join(&frag.folder_name), codec) {
                            Ok(m) => {
                                ramdisk_entry_count += m.entries.len();
                                extracted_files.push(format!("{}/ ({} entries)", frag.folder_name, m.entries.len()));
                            }
                            Err(e) => warnings.push(format!(
                                "Fragment '{}' kept as raw blob (CPIO unpack skipped: {e})",
                                frag.folder_name
                            )),
                        }
                    }
                    Err(e) => warnings.push(format!(
                        "Fragment '{}' kept as raw blob ({e})",
                        frag.folder_name
                    )),
                }
            }
        }
    } else if !parsed.ramdisk.is_empty() {
        fs::write(work_dir.join("ramdisk.bin"), &parsed.ramdisk)?;
        extracted_files.push("ramdisk.bin".to_string());
        match decompress_ramdisk_sync(Some(bin_mgr), &parsed.ramdisk) {
            Ok((codec, cpio_bytes)) => {
                match unpack_cpio_to_dir(&cpio_bytes, &work_dir.join("ramdisk"), codec) {
                    Ok(m) => {
                        ramdisk_entry_count += m.entries.len();
                        extracted_files.push(format!("ramdisk/ ({} entries)", m.entries.len()));
                    }
                    Err(e) => warnings.push(format!(
                        "Ramdisk kept as raw blob (CPIO unpack skipped: {e})"
                    )),
                }
            }
            Err(e) => warnings.push(format!("Ramdisk kept as raw blob ({e})")),
        }
    }

    let discovered_fstabs = discover_fstabs_in_work_dir(&work_dir);

    Ok(BootUnpackV2Result {
        source_image: clean_display_path(image_path),
        work_dir: clean_display_path(&work_dir),
        header_json_path: clean_display_path(&header_json_path),
        header: parsed.header,
        extracted_files,
        ramdisk_entry_count,
        discovered_fstabs,
        dtb_count,
        warnings,
    })
}

fn build_v0_to_v2_id(
    kernel: &[u8],
    ramdisk: &[u8],
    second: &[u8],
    recovery_dtbo: &[u8],
    dtb: &[u8],
    header_ver: u32,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(kernel);
    hasher.update((kernel.len() as u32).to_le_bytes());
    hasher.update(ramdisk);
    hasher.update((ramdisk.len() as u32).to_le_bytes());
    hasher.update(second);
    hasher.update((second.len() as u32).to_le_bytes());
    if header_ver >= 1 {
        hasher.update(recovery_dtbo);
        hasher.update((recovery_dtbo.len() as u32).to_le_bytes());
    }
    if header_ver >= 2 {
        hasher.update(dtb);
        hasher.update((dtb.len() as u32).to_le_bytes());
    }
    let digest = hasher.finalize();
    let mut id = [0u8; 32];
    id.copy_from_slice(&digest[..32]);
    id
}

/// Repacks an unpacked boot/init_boot/vendor_boot workspace directory into a **new** image file
/// strictly under `projects/<slug>/out/` (never overwrites `stock/` or `E:\ROM-Backups`).
pub fn repack_boot_image_v2(
    bin_mgr: &BinManager,
    pm: &ProjectManager,
    slug: &str,
    work_name: &str,
    options: &BootRepackOptions,
) -> TsuResult<BootRepackV2Result> {
    validate_slug(slug)?;
    validate_filename(work_name)?;
    let dir = pm.project_dir(slug)?;
    let work_dir = ensure_inside_root(&dir.join("work/boot"), &dir.join("work/boot").join(work_name))?;
    let header_path = work_dir.join("header.json");
    if !header_path.is_file() {
        return Err(TsuError::InvalidArgument(format!(
            "Unpacked boot metadata not found at '{}'; unpack the image first",
            clean_display_path(&header_path)
        )));
    }

    let header: BootHeaderMetadata = serde_json::from_str(&fs::read_to_string(&header_path)?)?;
    if header.image_type == BootImageType::Dtbo {
        return Err(TsuError::InvalidArgument(
            "DTBO table images are extract-only; repack applies to boot/init_boot/vendor_boot".to_string(),
        ));
    }

    let out_dir = dir.join("out");
    if is_protected_backup_path(&out_dir) {
        return Err(TsuError::PathSandboxViolation(
            "Output directory points to a protected backup path".to_string(),
        ));
    }
    fs::create_dir_all(&out_dir)?;

    let ts = Utc::now().format("%Y%m%d_%H%M%S");
    let out_fname = match options.output_filename.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(custom) => {
            validate_filename(custom)?;
            if custom.ends_with(".img") {
                custom.to_string()
            } else {
                format!("{custom}.img")
            }
        }
        None => format!("{work_name}_repacked_{ts}.img"),
    };
    let out_path = ensure_inside_root(&out_dir, &out_dir.join(&out_fname))?;

    let mut warnings = Vec::new();
    let effective_cmdline = options
        .cmdline_override
        .as_deref()
        .unwrap_or(&header.cmdline)
        .to_string();

    let mut image_bytes = Vec::new();
    let mut final_codec = options.codec_override.unwrap_or(header.ramdisk_codec);

    match header.image_type {
        BootImageType::VendorBoot => {
            let ps = header.page_size.max(2048) as usize;
            let dtb = fs::read(work_dir.join("dtb.img")).unwrap_or_default();
            let bootconfig = fs::read(work_dir.join("bootconfig.txt")).unwrap_or_default();

            let mut vendor_ramdisk = Vec::new();
            let mut table_bytes = Vec::new();

            if header.header_version >= 4 && !header.fragments.is_empty() {
                for frag in &header.fragments {
                    let frag_dir = work_dir.join(&frag.folder_name);
                    let target_codec = options.codec_override.unwrap_or(frag.codec);
                    final_codec = target_codec;

                    let frag_blob = if frag_dir.join("ramdisk_manifest.json").is_file() {
                        let (_m, cpio) = repack_cpio_from_dir(&frag_dir)?;
                        compress_ramdisk_sync(Some(bin_mgr), &cpio, target_codec)?
                    } else {
                        fs::read(work_dir.join(format!("{}.bin", frag.folder_name))).unwrap_or_default()
                    };

                    let frag_offset = vendor_ramdisk.len() as u32;
                    let frag_size = frag_blob.len() as u32;
                    vendor_ramdisk.extend_from_slice(&frag_blob);

                    // Build 108-byte vendor_ramdisk_table_entry_v4 preserving board_id[16] verbatim
                    let mut entry = vec![0u8; VENDOR_RAMDISK_TABLE_ENTRY_SIZE as usize];
                    entry[0..4].copy_from_slice(&frag_size.to_le_bytes());
                    entry[4..8].copy_from_slice(&frag_offset.to_le_bytes());
                    entry[8..12].copy_from_slice(&frag.ramdisk_type.to_le_bytes());
                    write_cstr(&mut entry, 12, 32, &frag.ramdisk_name);
                    for (bi, &val) in frag.board_id.iter().enumerate() {
                        entry[44 + bi * 4..44 + (bi + 1) * 4].copy_from_slice(&val.to_le_bytes());
                    }
                    table_bytes.extend_from_slice(&entry);
                }
            } else {
                let ramdisk_dir = work_dir.join("ramdisk");
                if ramdisk_dir.join("ramdisk_manifest.json").is_file() {
                    let (_m, cpio) = repack_cpio_from_dir(&ramdisk_dir)?;
                    vendor_ramdisk = compress_ramdisk_sync(Some(bin_mgr), &cpio, final_codec)?;
                } else {
                    vendor_ramdisk = fs::read(work_dir.join("ramdisk.bin")).unwrap_or_default();
                }
            }

            let hdr_size = if header.header_version >= 4 {
                VENDOR_BOOT_V4_HEADER_SIZE
            } else {
                VENDOR_BOOT_V3_HEADER_SIZE
            };
            let hdr_buf_len = align_up(hdr_size as usize, ps);
            let mut hdr = vec![0u8; hdr_buf_len];
            hdr[0..8].copy_from_slice(VENDOR_BOOT_MAGIC);
            hdr[8..12].copy_from_slice(&header.header_version.to_le_bytes());
            hdr[12..16].copy_from_slice(&(ps as u32).to_le_bytes());
            hdr[16..20].copy_from_slice(&header.kernel_addr.to_le_bytes());
            hdr[20..24].copy_from_slice(&header.ramdisk_addr.to_le_bytes());
            hdr[24..28].copy_from_slice(&(vendor_ramdisk.len() as u32).to_le_bytes());
            write_cstr(&mut hdr, 28, 2048, &effective_cmdline);
            hdr[2076..2080].copy_from_slice(&header.tags_addr.to_le_bytes());
            write_cstr(&mut hdr, 2080, 16, &header.name);
            hdr[2096..2100].copy_from_slice(&hdr_size.to_le_bytes());
            hdr[2100..2104].copy_from_slice(&(dtb.len() as u32).to_le_bytes());
            hdr[2104..2112].copy_from_slice(&header.dtb_addr.to_le_bytes());
            if header.header_version >= 4 {
                hdr[2112..2116].copy_from_slice(&(table_bytes.len() as u32).to_le_bytes());
                hdr[2116..2120].copy_from_slice(&(header.fragments.len() as u32).to_le_bytes());
                hdr[2120..2124].copy_from_slice(&VENDOR_RAMDISK_TABLE_ENTRY_SIZE.to_le_bytes());
                hdr[2124..2128].copy_from_slice(&(bootconfig.len() as u32).to_le_bytes());
            }

            image_bytes.extend_from_slice(&hdr);
            push_page_aligned(&mut image_bytes, &vendor_ramdisk, ps);
            push_page_aligned(&mut image_bytes, &dtb, ps);
            if header.header_version >= 4 {
                push_page_aligned(&mut image_bytes, &table_bytes, ps);
                push_page_aligned(&mut image_bytes, &bootconfig, ps);
            }
        }
        BootImageType::Boot | BootImageType::InitBoot => {
            let kernel = fs::read(work_dir.join("kernel")).unwrap_or_default();
            let ramdisk_dir = work_dir.join("ramdisk");
            let ramdisk = if ramdisk_dir.join("ramdisk_manifest.json").is_file() {
                let (_m, cpio) = repack_cpio_from_dir(&ramdisk_dir)?;
                compress_ramdisk_sync(Some(bin_mgr), &cpio, final_codec)?
            } else {
                fs::read(work_dir.join("ramdisk.bin")).unwrap_or_default()
            };

            if header.header_version == 3 || header.header_version == 4 {
                let ps = 4096usize;
                // Keep GKI v4 boot_signature completely independent of AVBf EOF footer
                let boot_sig = if header.header_version >= 4 {
                    fs::read(work_dir.join("boot_signature.bin")).unwrap_or_default()
                } else {
                    Vec::new()
                };
                let hdr_size: u32 = if header.header_version >= 4 { 1584 } else { 1580 };
                let mut hdr = vec![0u8; ps];
                hdr[0..8].copy_from_slice(BOOT_MAGIC);
                hdr[8..12].copy_from_slice(&(kernel.len() as u32).to_le_bytes());
                hdr[12..16].copy_from_slice(&(ramdisk.len() as u32).to_le_bytes());
                hdr[16..20].copy_from_slice(&header.os_version_raw.to_le_bytes());
                hdr[20..24].copy_from_slice(&hdr_size.to_le_bytes());
                hdr[40..44].copy_from_slice(&header.header_version.to_le_bytes());
                write_cstr(&mut hdr, 44, 1536, &effective_cmdline);
                if header.header_version >= 4 {
                    hdr[1580..1584].copy_from_slice(&(boot_sig.len() as u32).to_le_bytes());
                }

                image_bytes.extend_from_slice(&hdr);
                push_page_aligned(&mut image_bytes, &kernel, ps);
                push_page_aligned(&mut image_bytes, &ramdisk, ps);
                if header.header_version >= 4 {
                    push_page_aligned(&mut image_bytes, &boot_sig, ps);
                }
            } else {
                // v0 / v1 / v2
                let ps = header.page_size.max(2048) as usize;
                let second = fs::read(work_dir.join("second")).unwrap_or_default();
                let recovery_dtbo = fs::read(work_dir.join("recovery_dtbo.img")).unwrap_or_default();
                let dtb = fs::read(work_dir.join("dtb.img")).unwrap_or_default();

                let mut hdr = vec![0u8; ps];
                hdr[0..8].copy_from_slice(BOOT_MAGIC);
                hdr[8..12].copy_from_slice(&(kernel.len() as u32).to_le_bytes());
                hdr[12..16].copy_from_slice(&header.kernel_addr.to_le_bytes());
                hdr[16..20].copy_from_slice(&(ramdisk.len() as u32).to_le_bytes());
                hdr[20..24].copy_from_slice(&header.ramdisk_addr.to_le_bytes());
                hdr[24..28].copy_from_slice(&(second.len() as u32).to_le_bytes());
                hdr[28..32].copy_from_slice(&header.second_addr.to_le_bytes());
                hdr[32..36].copy_from_slice(&header.tags_addr.to_le_bytes());
                hdr[36..40].copy_from_slice(&(ps as u32).to_le_bytes());
                hdr[40..44].copy_from_slice(&header.header_version.to_le_bytes());
                hdr[44..48].copy_from_slice(&header.os_version_raw.to_le_bytes());
                write_cstr(&mut hdr, 48, 16, &header.name);

                // Split cmdline into primary (512 B) + extra_cmdline (1024 B)
                let cmd_bytes = effective_cmdline.as_bytes();
                let split_at = cmd_bytes.len().min(511);
                let primary_cmd = String::from_utf8_lossy(&cmd_bytes[..split_at]);
                let extra_cmd = if cmd_bytes.len() > split_at {
                    String::from_utf8_lossy(&cmd_bytes[split_at..]).to_string()
                } else {
                    header.extra_cmdline.clone()
                };
                write_cstr(&mut hdr, 64, 512, &primary_cmd);
                let id = build_v0_to_v2_id(
                    &kernel,
                    &ramdisk,
                    &second,
                    &recovery_dtbo,
                    &dtb,
                    header.header_version,
                );
                hdr[576..608].copy_from_slice(&id);
                write_cstr(&mut hdr, 608, 1024, &extra_cmd);

                let rec_off = ps
                    + align_up(kernel.len(), ps)
                    + align_up(ramdisk.len(), ps)
                    + align_up(second.len(), ps);
                if header.header_version >= 1 {
                    let hdr_sz: u32 = if header.header_version >= 2 { 1660 } else { 1648 };
                    hdr[1632..1636].copy_from_slice(&(recovery_dtbo.len() as u32).to_le_bytes());
                    let off_val = if recovery_dtbo.is_empty() { 0u64 } else { rec_off as u64 };
                    hdr[1636..1644].copy_from_slice(&off_val.to_le_bytes());
                    hdr[1644..1648].copy_from_slice(&hdr_sz.to_le_bytes());
                }
                if header.header_version >= 2 {
                    hdr[1648..1652].copy_from_slice(&(dtb.len() as u32).to_le_bytes());
                    hdr[1652..1660].copy_from_slice(&header.dtb_addr.to_le_bytes());
                }

                image_bytes.extend_from_slice(&hdr);
                push_page_aligned(&mut image_bytes, &kernel, ps);
                push_page_aligned(&mut image_bytes, &ramdisk, ps);
                push_page_aligned(&mut image_bytes, &second, ps);
                push_page_aligned(&mut image_bytes, &recovery_dtbo, ps);
                push_page_aligned(&mut image_bytes, &dtb, ps);
            }
        }
        BootImageType::Dtbo => unreachable!(),
    }

    // Explicit AVBf footer handling — never silently fake cryptographic signatures
    match options.avb_mode {
        AvbRepackMode::Strip => {
            if header.avb_footer.is_some() {
                warnings.push(
                    "AVB footer (AVBf) stripped — suitable for unlocked bootloaders / disabled vbmeta; image is not AVB-signed."
                        .to_string(),
                );
            }
        }
        AvbRepackMode::Preserve => {
            if let (Some(ref avb), Ok(tail)) =
                (&header.avb_footer, fs::read(work_dir.join("avb_tail.bin")))
            {
                let vb_off = avb.vbmeta_offset as usize;
                if image_bytes.len() > vb_off {
                    return Err(TsuError::InvalidImage(format!(
                        "Cannot preserve AVB footer layout: repacked payload ({} B) exceeds original vbmeta_offset ({vb_off} B). Use AVB mode 'strip' instead.",
                        image_bytes.len()
                    )));
                }
                image_bytes.resize(vb_off, 0);
                image_bytes.extend_from_slice(&tail);
                warnings.push(
                    "Original AVB footer layout preserved verbatim — note that AVB digest is only valid if payload bytes are unmodified."
                        .to_string(),
                );
            } else {
                warnings.push("Original image had no AVB footer to preserve.".to_string());
            }
        }
    }

    fs::write(&out_path, &image_bytes)?;

    Ok(BootRepackV2Result {
        output_image: clean_display_path(&out_path),
        output_size_bytes: image_bytes.len() as u64,
        image_type: header.image_type,
        header_version: header.header_version,
        ramdisk_codec: final_codec,
        avb_mode_applied: options.avb_mode,
        warnings,
    })
}

/// Finds the byte span `(start, end)` of the 0-indexed `col_idx`-th whitespace-delimited column
/// inside `line` so patching preserves exact original tabs, spacing, and comments verbatim.
fn column_byte_span(line: &str, col_idx: usize) -> Option<(usize, usize)> {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut cur_col = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let start = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if cur_col == col_idx {
            return Some((start, i));
        }
        cur_col += 1;
    }
    None
}

fn should_strip_fstab_flag(flag: &str, opts: &FstabPatchOptions) -> bool {
    let low = flag.trim().to_ascii_lowercase();
    if opts.strip_fileencryption
        && (low == "fileencryption"
            || low.starts_with("fileencryption=")
            || low == "forceencrypt"
            || low.starts_with("forceencrypt=")
            || low == "forcefdeorfbe"
            || low.starts_with("forcefdeorfbe=")
            || low.starts_with("encryptable="))
    {
        return true;
    }
    if opts.strip_metadata_encryption
        && (low == "metadata_encryption"
            || low.starts_with("metadata_encryption=")
            || low.starts_with("keydirectory="))
    {
        return true;
    }
    if opts.strip_avb && (low == "avb" || low.starts_with("avb=") || low.starts_with("avb_keys=")) {
        return true;
    }
    if opts.strip_dm_verity
        && (low == "verify" || low.starts_with("verify=") || low == "verifyatboot")
    {
        return true;
    }
    false
}

/// Pure-Rust preview/patch helper for Android `fstab.*` text. Preserves comments, tabs, and
/// whitespace verbatim while cleanly updating comma-separated `fs_mgr_flags` (column 5).
pub fn preview_or_patch_fstab_text(
    rel_path: &str,
    content: &str,
    opts: &FstabPatchOptions,
    dry_run: bool,
) -> (String, FstabPatchResult) {
    let trailing_nl = content.ends_with('\n');
    let mut new_lines = Vec::new();
    let mut stripped_flags = Vec::new();
    let mut changed = false;

    for raw in content.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            new_lines.push(raw.to_string());
            continue;
        }
        let Some((col_start, col_end)) = column_byte_span(raw, 4) else {
            new_lines.push(raw.to_string());
            continue;
        };
        let mgr_col = &raw[col_start..col_end];
        let mut kept = Vec::new();
        let mut line_changed = false;
        for tok in mgr_col.split(',') {
            if should_strip_fstab_flag(tok, opts) {
                stripped_flags.push(tok.to_string());
                line_changed = true;
            } else if !tok.is_empty() {
                kept.push(tok);
            }
        }
        if line_changed {
            changed = true;
            let replacement = if kept.is_empty() {
                "defaults".to_string()
            } else {
                kept.join(",")
            };
            let mut updated = String::with_capacity(raw.len());
            updated.push_str(&raw[..col_start]);
            updated.push_str(&replacement);
            updated.push_str(&raw[col_end..]);
            new_lines.push(updated);
        } else {
            new_lines.push(raw.to_string());
        }
    }

    let mut out_text = new_lines.join("\n");
    if trailing_nl {
        out_text.push('\n');
    }

    let diff = diff_text_side_by_side("Original fstab", "Patched fstab", content, &out_text, 1500);
    let mut warnings = Vec::new();
    if changed && (opts.strip_fileencryption || opts.strip_metadata_encryption) {
        warnings.push(
            "Stripping encryption flags (fileencryption/forceencrypt/metadata_encryption) generally requires formatting /data on first boot."
                .to_string(),
        );
    }

    let res = FstabPatchResult {
        rel_path: rel_path.to_string(),
        dry_run,
        changed,
        stripped_flags,
        diff,
        warnings,
    };
    (out_text, res)
}

pub fn preview_or_patch_boot_fstab(
    pm: &ProjectManager,
    slug: &str,
    work_name: &str,
    fstab_rel_path: &str,
    opts: &FstabPatchOptions,
    dry_run: bool,
) -> TsuResult<FstabPatchResult> {
    validate_slug(slug)?;
    validate_filename(work_name)?;
    let dir = pm.project_dir(slug)?;
    let work_dir = ensure_inside_root(&dir.join("work/boot"), &dir.join("work/boot").join(work_name))?;
    let rel_norm = sanitize_cpio_path(fstab_rel_path)?;
    let fstab_path = ensure_inside_root(&work_dir, &work_dir.join(&rel_norm))?;
    if !fstab_path.is_file() {
        return Err(TsuError::InvalidArgument(format!(
            "fstab file not found inside unpacked boot workspace: '{rel_norm}'"
        )));
    }
    let orig = fs::read_to_string(&fstab_path)?;
    let (patched, res) = preview_or_patch_fstab_text(&rel_norm, &orig, opts, dry_run);
    if !dry_run && res.changed {
        fs::write(&fstab_path, patched.replace("\r\n", "\n"))?;
    }
    Ok(res)
}

/// Injects a custom `.rc` script into an unpacked ramdisk (or vendor_boot v4 fragment),
/// enforcing valid filenames, Unix LF endings, and updating `ramdisk_manifest.json` with
/// deterministic POSIX `mode` (`0644`/`0750`) and `uid:gid` (`0:0`).
#[allow(clippy::too_many_arguments)]
pub fn inject_boot_rc_script(
    pm: &ProjectManager,
    slug: &str,
    work_name: &str,
    target_subdir: &str,
    filename: &str,
    content: &str,
    mode_octal: &str,
    fragment_folder: Option<&str>,
) -> TsuResult<RcInjectResult> {
    validate_slug(slug)?;
    validate_filename(work_name)?;
    validate_filename(filename)?;
    if !filename.ends_with(".rc")
        || !filename
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(TsuError::InvalidArgument(format!(
            "Invalid .rc filename '{filename}': must end with '.rc' and contain only ASCII letters, digits, '.', '_', '-'"
        )));
    }
    let mode_bits = u32::from_str_radix(mode_octal.trim(), 8).map_err(|_| {
        TsuError::InvalidArgument(format!("Invalid octal POSIX mode '{mode_octal}'"))
    })?;
    if mode_bits > 0o7777 {
        return Err(TsuError::InvalidArgument(format!(
            "POSIX mode '{mode_octal}' out of range"
        )));
    }

    let dir = pm.project_dir(slug)?;
    let work_dir = ensure_inside_root(&dir.join("work/boot"), &dir.join("work/boot").join(work_name))?;
    let ramdisk_root = match fragment_folder.map(str::trim).filter(|s| !s.is_empty()) {
        Some(frag) => {
            validate_filename(frag)?;
            ensure_inside_root(&work_dir, &work_dir.join(frag))?
        }
        None => ensure_inside_root(&work_dir, &work_dir.join("ramdisk"))?,
    };
    if !ramdisk_root.is_dir() {
        return Err(TsuError::InvalidArgument(format!(
            "Unpacked ramdisk folder does not exist: '{}'",
            clean_display_path(&ramdisk_root)
        )));
    }

    let clean_sub = sanitize_cpio_path(target_subdir)?;
    let rel_in_ramdisk = if clean_sub.is_empty() {
        filename.to_string()
    } else {
        format!("{clean_sub}/{filename}")
    };
    let target_file = ensure_inside_root(&ramdisk_root, &ramdisk_root.join(&rel_in_ramdisk))?;
    if let Some(parent) = target_file.parent() {
        fs::create_dir_all(parent)?;
    }

    // Enforce Unix LF line endings
    let mut lf_content = content.replace("\r\n", "\n").replace('\r', "\n");
    if !lf_content.is_empty() && !lf_content.ends_with('\n') {
        lf_content.push('\n');
    }
    let bytes = lf_content.as_bytes();
    fs::write(&target_file, bytes)?;

    // Upsert parent directories and file entry in ramdisk_manifest.json
    let manifest_path = ramdisk_root.join("ramdisk_manifest.json");
    let mut manifest_updated = false;
    if manifest_path.is_file() {
        let mut manifest: RamdiskManifest = serde_json::from_str(&fs::read_to_string(&manifest_path)?)?;
        let mut max_ino = manifest.entries.iter().map(|e| e.ino).max().unwrap_or(1);

        // Ensure intermediate parent directories exist in manifest
        let mut accum = String::new();
        for seg in clean_sub.split('/').filter(|s| !s.is_empty()) {
            if !accum.is_empty() {
                accum.push('/');
            }
            accum.push_str(seg);
            if !manifest.entries.iter().any(|e| e.path == accum) {
                max_ino = max_ino.saturating_add(1);
                manifest.entries.push(CpioManifestEntry {
                    path: accum.clone(),
                    ino: max_ino,
                    mode: 0o040755,
                    uid: 0,
                    gid: 0,
                    nlink: 2,
                    mtime: 0,
                    filesize: 0,
                    devmajor: 0,
                    devminor: 0,
                    rmajor: 0,
                    rminor: 0,
                    kind: "dir".to_string(),
                    symlink_target: None,
                });
            }
        }

        manifest.entries.retain(|e| e.path != rel_in_ramdisk);
        max_ino = max_ino.saturating_add(1);
        manifest.entries.push(CpioManifestEntry {
            path: rel_in_ramdisk.clone(),
            ino: max_ino,
            mode: 0o100000 | mode_bits,
            uid: 0,
            gid: 0,
            nlink: 1,
            mtime: 0,
            filesize: bytes.len() as u32,
            devmajor: 0,
            devminor: 0,
            rmajor: 0,
            rminor: 0,
            kind: "file".to_string(),
            symlink_target: None,
        });
        manifest.entries.sort_by(|a, b| a.path.cmp(&b.path));
        fs::write(&manifest_path, serde_json::to_string_pretty(&manifest)?)?;
        manifest_updated = true;
    }

    Ok(RcInjectResult {
        rel_path: rel_in_ramdisk,
        full_path: clean_display_path(&target_file),
        mode_octal: format!("{:04o}", mode_bits),
        uid: 0,
        gid: 0,
        bytes_written: bytes.len(),
        manifest_updated,
    })
}

/// Lists all unpacked boot workspace folders under `projects/<slug>/work/boot/`.
pub fn list_unpacked_boot_workspaces(pm: &ProjectManager, slug: &str) -> TsuResult<Vec<BootUnpackV2Result>> {
    validate_slug(slug)?;
    let dir = pm.project_dir(slug)?;
    let boot_root = dir.join("work/boot");
    if !boot_root.is_dir() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for entry in fs::read_dir(&boot_root)? {
        let entry = entry?;
        let p = entry.path();
        let hdr_p = p.join("header.json");
        if p.is_dir() && hdr_p.is_file() {
            if let Ok(header) = serde_json::from_str::<BootHeaderMetadata>(&fs::read_to_string(&hdr_p)?) {
                let discovered_fstabs = discover_fstabs_in_work_dir(&p);
                let mut ramdisk_entry_count = 0usize;
                if let Ok(m) = fs::read_to_string(p.join("ramdisk/ramdisk_manifest.json"))
                    .and_then(|s| Ok(serde_json::from_str::<RamdiskManifest>(&s).ok()))
                {
                    if let Some(rm) = m {
                        ramdisk_entry_count += rm.entries.len();
                    }
                }
                for frag in &header.fragments {
                    if let Ok(s) = fs::read_to_string(p.join(&frag.folder_name).join("ramdisk_manifest.json")) {
                        if let Ok(rm) = serde_json::from_str::<RamdiskManifest>(&s) {
                            ramdisk_entry_count += rm.entries.len();
                        }
                    }
                }
                out.push(BootUnpackV2Result {
                    source_image: entry.file_name().to_string_lossy().to_string(),
                    work_dir: clean_display_path(&p),
                    header_json_path: clean_display_path(&hdr_p),
                    header,
                    extracted_files: Vec::new(),
                    ramdisk_entry_count,
                    discovered_fstabs,
                    dtb_count: 0,
                    warnings: Vec::new(),
                });
            }
        }
    }
    out.sort_by(|a, b| a.source_image.cmp(&b.source_image));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    fn pad4(v: &mut Vec<u8>) {
        while v.len() % 4 != 0 {
            v.push(0);
        }
    }

    fn append_cpio_entry(
        out: &mut Vec<u8>,
        name: &str,
        mode: u32,
        uid: u32,
        gid: u32,
        ino: u32,
        data: &[u8],
    ) {
        let namesize = name.len() + 1;
        let hdr = format!(
            "070701{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}",
            ino,
            mode,
            uid,
            gid,
            1u32,
            0u32,
            data.len() as u32,
            0u32,
            0u32,
            0u32,
            0u32,
            namesize as u32,
            0u32
        );
        out.extend_from_slice(hdr.as_bytes());
        out.extend_from_slice(name.as_bytes());
        out.push(0);
        pad4(out);
        out.extend_from_slice(data);
        pad4(out);
    }

    fn make_sample_cpio() -> Vec<u8> {
        let mut buf = Vec::new();
        append_cpio_entry(&mut buf, "system", 0o040755, 0, 0, 1, &[]);
        append_cpio_entry(&mut buf, "system/etc", 0o040755, 0, 0, 2, &[]);
        append_cpio_entry(
            &mut buf,
            "system/etc/fstab.qcom",
            0o100644,
            0,
            2000,
            3,
            b"/dev/block/userdata\t/data\tf2fs\tnoatime\twait,fileencryption=aes-256-xts,avb=vbmeta\n",
        );
        append_cpio_entry(&mut buf, "init", 0o120777, 0, 0, 4, b"/system/bin/init");
        append_cpio_entry(&mut buf, "TRAILER!!!", 0, 0, 0, 0, &[]);
        buf
    }

    fn make_synthetic_fdt(size: u32) -> Vec<u8> {
        let mut fdt = vec![0u8; size as usize];
        fdt[0..4].copy_from_slice(&FDT_MAGIC_BE.to_be_bytes());
        fdt[4..8].copy_from_slice(&size.to_be_bytes());
        fdt[20..24].copy_from_slice(&17u32.to_be_bytes());
        fdt
    }

    fn make_synthetic_boot_v4(
        kernel: &[u8],
        ramdisk: &[u8],
        sig: &[u8],
        with_avb_footer: bool,
    ) -> Vec<u8> {
        let page = 4096usize;
        let mut img = vec![0u8; page];
        img[0..8].copy_from_slice(BOOT_MAGIC);
        img[8..12].copy_from_slice(&(kernel.len() as u32).to_le_bytes());
        img[12..16].copy_from_slice(&(ramdisk.len() as u32).to_le_bytes());
        let os_raw: u32 = ((16u32 << 14) << 11) | ((26u32 << 4) | 12u32);
        img[16..20].copy_from_slice(&os_raw.to_le_bytes());
        img[20..24].copy_from_slice(&1584u32.to_le_bytes());
        img[40..44].copy_from_slice(&4u32.to_le_bytes());
        let cmd = b"androidboot.hardware=qcom";
        img[44..44 + cmd.len()].copy_from_slice(cmd);
        img[1580..1584].copy_from_slice(&(sig.len() as u32).to_le_bytes());

        push_page_aligned(&mut img, kernel, page);
        push_page_aligned(&mut img, ramdisk, page);
        push_page_aligned(&mut img, sig, page);

        if with_avb_footer {
            let orig_sz = img.len() as u64;
            let vbmeta_off = orig_sz;
            let mut vb = vec![0u8; 256];
            vb[0..4].copy_from_slice(b"AVB0");
            img.extend_from_slice(&vb);
            let mut footer = vec![0u8; 64];
            footer[0..4].copy_from_slice(AVB_FOOTER_MAGIC);
            footer[4..8].copy_from_slice(&1u32.to_be_bytes());
            footer[8..12].copy_from_slice(&0u32.to_be_bytes());
            footer[12..20].copy_from_slice(&orig_sz.to_be_bytes());
            footer[20..28].copy_from_slice(&vbmeta_off.to_be_bytes());
            footer[28..36].copy_from_slice(&256u64.to_be_bytes());
            img.extend_from_slice(&footer);
        }
        img
    }

    fn make_synthetic_vendor_boot_v4(
        frag0: &[u8],
        frag1: &[u8],
        dtb: &[u8],
        bootconfig: &[u8],
    ) -> Vec<u8> {
        let page = 4096usize;
        let mut ramdisk = Vec::new();
        ramdisk.extend_from_slice(frag0);
        let frag1_off = ramdisk.len() as u32;
        ramdisk.extend_from_slice(frag1);

        let table_size = 2 * VENDOR_RAMDISK_TABLE_ENTRY_SIZE;
        let mut hdr = vec![0u8; page];
        hdr[0..8].copy_from_slice(VENDOR_BOOT_MAGIC);
        hdr[8..12].copy_from_slice(&4u32.to_le_bytes());
        hdr[12..16].copy_from_slice(&(page as u32).to_le_bytes());
        hdr[24..28].copy_from_slice(&(ramdisk.len() as u32).to_le_bytes());
        let cmd = b"androidboot.selinux=permissive";
        hdr[28..28 + cmd.len()].copy_from_slice(cmd);
        let name = b"beryl";
        hdr[2080..2080 + name.len()].copy_from_slice(name);
        hdr[2096..2100].copy_from_slice(&VENDOR_BOOT_V4_HEADER_SIZE.to_le_bytes());
        hdr[2100..2104].copy_from_slice(&(dtb.len() as u32).to_le_bytes());
        hdr[2104..2112].copy_from_slice(&0x4800_0000u64.to_le_bytes());
        hdr[2112..2116].copy_from_slice(&table_size.to_le_bytes());
        hdr[2116..2120].copy_from_slice(&2u32.to_le_bytes());
        hdr[2120..2124].copy_from_slice(&VENDOR_RAMDISK_TABLE_ENTRY_SIZE.to_le_bytes());
        hdr[2124..2128].copy_from_slice(&(bootconfig.len() as u32).to_le_bytes());

        let mut table = Vec::new();
        let mut e0 = vec![0u8; 108];
        e0[0..4].copy_from_slice(&(frag0.len() as u32).to_le_bytes());
        e0[4..8].copy_from_slice(&0u32.to_le_bytes());
        e0[8..12].copy_from_slice(&1u32.to_le_bytes());
        e0[12..16].copy_from_slice(b"plat");
        e0[44..48].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
        table.extend_from_slice(&e0);

        let mut e1 = vec![0u8; 108];
        e1[0..4].copy_from_slice(&(frag1.len() as u32).to_le_bytes());
        e1[4..8].copy_from_slice(&frag1_off.to_le_bytes());
        e1[8..12].copy_from_slice(&3u32.to_le_bytes());
        e1[12..16].copy_from_slice(b"dlkm");
        e1[44..48].copy_from_slice(&0xCAFE_BABEu32.to_le_bytes());
        table.extend_from_slice(&e1);

        let mut out = hdr;
        push_page_aligned(&mut out, &ramdisk, page);
        push_page_aligned(&mut out, dtb, page);
        push_page_aligned(&mut out, &table, page);
        push_page_aligned(&mut out, bootconfig, page);
        out
    }

    #[test]
    fn detects_compression_codecs_and_roundtrips_lz4_legacy_lz4_frame_gzip() {
        assert_eq!(detect_ramdisk_codec(&[0x1F, 0x8B, 0x08, 0x00]), RamdiskCodec::Gzip);
        assert_eq!(detect_ramdisk_codec(&[0x02, 0x21, 0x4C, 0x18, 0, 0, 0, 0]), RamdiskCodec::Lz4Legacy);
        assert_eq!(detect_ramdisk_codec(&[0x04, 0x22, 0x4D, 0x18, 0, 0]), RamdiskCodec::Lz4Frame);
        assert_eq!(detect_ramdisk_codec(&[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00]), RamdiskCodec::Xz);
        assert_eq!(detect_ramdisk_codec(&[0x28, 0xB5, 0x2F, 0xFD]), RamdiskCodec::Zstd);
        assert_eq!(detect_ramdisk_codec(&[0x42, 0x5A, 0x68, 0x39]), RamdiskCodec::Bzip2);
        assert_eq!(detect_ramdisk_codec(b"07070100000000"), RamdiskCodec::RawCpio);

        let payload = make_sample_cpio();
        for codec in [RamdiskCodec::Gzip, RamdiskCodec::Lz4Legacy, RamdiskCodec::Lz4Frame, RamdiskCodec::RawCpio] {
            let enc = compress_ramdisk_sync(None, &payload, codec).unwrap();
            assert_eq!(detect_ramdisk_codec(&enc), codec);
            let (det, dec) = decompress_ramdisk_sync(None, &enc).unwrap();
            assert_eq!(det, codec);
            assert_eq!(dec, payload);
        }

        // Also test lz4_legacy with trailing 0x00000000 EOF terminator
        let mut legacy = compress_ramdisk_sync(None, &payload, RamdiskCodec::Lz4Legacy).unwrap();
        legacy.extend_from_slice(&0u32.to_le_bytes());
        let (det, dec) = decompress_ramdisk_sync(None, &legacy).unwrap();
        assert_eq!(det, RamdiskCodec::Lz4Legacy);
        assert_eq!(dec, payload);
    }

    #[test]
    fn parses_boot_v4_init_boot_avb_footer_and_vendor_boot_v4_fragments_and_bootconfig() {
        let cpio = make_sample_cpio();
        let boot_v4 = make_synthetic_boot_v4(b"KERNEL_DATA", &cpio, b"GKI_BOOT_SIG", true);
        let parsed = parse_boot_image_bytes(&boot_v4).unwrap();
        assert_eq!(parsed.image_type, BootImageType::Boot);
        assert_eq!(parsed.header_version, 4);
        assert_eq!(parsed.signature_size, 12);
        assert_eq!(parsed.os_version.as_deref(), Some("16.0"));
        assert_eq!(parsed.os_patch_level.as_deref(), Some("2026-12"));
        let avb = parsed.avb_footer.expect("expected AVBf footer");
        assert!(avb.present);
        assert_eq!(avb.vbmeta_size, 256);

        let init_boot = make_synthetic_boot_v4(&[], &cpio, &[], false);
        let parsed_init = parse_boot_image_bytes(&init_boot).unwrap();
        assert_eq!(parsed_init.image_type, BootImageType::InitBoot);
        assert_eq!(parsed_init.kernel_size, 0);

        let dtb = make_synthetic_fdt(128);
        let bc = b"androidboot.boot_devices=soc/1d84000.ufshc\n";
        let vboot = make_synthetic_vendor_boot_v4(&cpio, &cpio, &dtb, bc);
        let parsed_vb = parse_boot_image_bytes(&vboot).unwrap();
        assert_eq!(parsed_vb.image_type, BootImageType::VendorBoot);
        assert_eq!(parsed_vb.header_version, 4);
        assert_eq!(parsed_vb.header_size, VENDOR_BOOT_V4_HEADER_SIZE);
        assert_eq!(parsed_vb.vendor_ramdisk_table_entry_size, VENDOR_RAMDISK_TABLE_ENTRY_SIZE);
        assert_eq!(parsed_vb.bootconfig_size, bc.len() as u32);
        assert_eq!(parsed_vb.fragments.len(), 2);
        assert_eq!(parsed_vb.fragments[0].ramdisk_type_name, "PLATFORM");
        assert_eq!(parsed_vb.fragments[0].board_id[0], 0xDEAD_BEEF);
        assert_eq!(parsed_vb.fragments[1].ramdisk_type_name, "DLKM");
        assert_eq!(parsed_vb.fragments[1].board_id[0], 0xCAFE_BABE);

        // Full vendor_boot v4 unpack + repack roundtrip verifying board_id[16] & bootconfig preservation
        let tmp = tempdir().unwrap();
        let pm = ProjectManager::new(tmp.path().join("projects"));
        pm.create_project("vb_proj", "VB").unwrap();
        let vb_img = tmp.path().join("projects/vb_proj/stock/vendor_boot.img");
        fs::write(&vb_img, &vboot).unwrap();
        let bin_mgr = BinManager::new(tmp.path().join("empty_bin"));

        let unp = unpack_boot_image_v2(&bin_mgr, &pm, "vb_proj", &vb_img, None).unwrap();
        assert_eq!(unp.header.fragments.len(), 2);
        assert_eq!(unp.dtb_count, 1);

        let rep = repack_boot_image_v2(
            &bin_mgr,
            &pm,
            "vb_proj",
            "vendor_boot",
            &BootRepackOptions::default(),
        )
        .unwrap();
        let rep_parsed = parse_boot_image_bytes(&fs::read(&rep.output_image).unwrap()).unwrap();
        assert_eq!(rep_parsed.header_size, VENDOR_BOOT_V4_HEADER_SIZE);
        assert_eq!(rep_parsed.vendor_ramdisk_table_entry_size, VENDOR_RAMDISK_TABLE_ENTRY_SIZE);
        assert_eq!(rep_parsed.fragments[0].board_id[0], 0xDEAD_BEEF);
        assert_eq!(rep_parsed.fragments[1].board_id[0], 0xCAFE_BABE);
        assert_eq!(rep_parsed.bootconfig_size, bc.len() as u32);
    }

    #[test]
    fn splits_concatenated_fdt_blobs_and_dtbo_table() {
        let tmp = tempdir().unwrap();
        let mut concat = make_synthetic_fdt(128);
        concat.extend_from_slice(&make_synthetic_fdt(256));
        let dtbs = split_dtb_blobs(&concat, &tmp.path().join("dtbs")).unwrap();
        assert_eq!(dtbs.len(), 2);
        assert_eq!(dtbs[0].totalsize, 128);
        assert_eq!(dtbs[1].totalsize, 256);

        let fdt = make_synthetic_fdt(128);
        let mut dtbo = Vec::new();
        dtbo.extend_from_slice(&DTBO_TABLE_MAGIC_BE.to_be_bytes());
        dtbo.extend_from_slice(&((64 + fdt.len()) as u32).to_be_bytes());
        dtbo.extend_from_slice(&32u32.to_be_bytes());
        dtbo.extend_from_slice(&32u32.to_be_bytes());
        dtbo.extend_from_slice(&1u32.to_be_bytes());
        dtbo.extend_from_slice(&32u32.to_be_bytes());
        dtbo.extend_from_slice(&4096u32.to_be_bytes());
        dtbo.extend_from_slice(&0u32.to_be_bytes());
        dtbo.extend_from_slice(&(fdt.len() as u32).to_be_bytes());
        dtbo.extend_from_slice(&64u32.to_be_bytes());
        dtbo.extend_from_slice(&42u32.to_be_bytes());
        dtbo.extend_from_slice(&7u32.to_be_bytes());
        dtbo.extend_from_slice(&[0u8; 16]);
        dtbo.extend_from_slice(&fdt);

        let entries = split_dtbo_table(&dtbo, &tmp.path().join("dtbo")).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].id, 42);
        assert_eq!(entries[0].rev, 7);
        assert_eq!(entries[0].dt_size, 128);
    }

    #[test]
    fn cpio_unpack_repack_preserves_symlinks_metadata_and_rejects_traversal() {
        let tmp = tempdir().unwrap();
        let cpio = make_sample_cpio();
        let dir = tmp.path().join("ramdisk");
        let manifest = unpack_cpio_to_dir(&cpio, &dir, RamdiskCodec::RawCpio).unwrap();
        assert_eq!(manifest.entries.len(), 4);
        assert!(!dir.join("init").exists());
        let init_entry = manifest.entries.iter().find(|e| e.path == "init").unwrap();
        assert_eq!(init_entry.kind, "symlink");
        assert_eq!(init_entry.symlink_target.as_deref(), Some("/system/bin/init"));

        let (_m2, repacked) = repack_cpio_from_dir(&dir).unwrap();
        let dir2 = tmp.path().join("ramdisk2");
        let m3 = unpack_cpio_to_dir(&repacked, &dir2, RamdiskCodec::RawCpio).unwrap();
        let fstab = m3.entries.iter().find(|e| e.path == "system/etc/fstab.qcom").unwrap();
        assert_eq!((fstab.uid, fstab.gid, fstab.mode), (0, 2000, 0o100644));
        let sym = m3.entries.iter().find(|e| e.path == "init").unwrap();
        assert_eq!(sym.kind, "symlink");
        assert_eq!(sym.symlink_target.as_deref(), Some("/system/bin/init"));

        let mut evil = Vec::new();
        append_cpio_entry(&mut evil, "../escape.txt", 0o100644, 0, 0, 1, b"bad");
        append_cpio_entry(&mut evil, "TRAILER!!!", 0, 0, 0, 0, &[]);
        let err = unpack_cpio_to_dir(&evil, &tmp.path().join("evil"), RamdiskCodec::RawCpio).unwrap_err();
        assert!(matches!(err, TsuError::PathSandboxViolation(_)));

        let mut abs = Vec::new();
        append_cpio_entry(&mut abs, "/etc/passwd", 0o100644, 0, 0, 1, b"bad");
        append_cpio_entry(&mut abs, "TRAILER!!!", 0, 0, 0, 0, &[]);
        let err2 = unpack_cpio_to_dir(&abs, &tmp.path().join("abs"), RamdiskCodec::RawCpio).unwrap_err();
        assert!(matches!(err2, TsuError::PathSandboxViolation(_)));
    }

    #[test]
    fn fstab_patch_preserves_tabs_comments_and_rc_inject_normalizes_lf() {
        let sample = "# keep comment\n/dev/block/userdata\t/data\tf2fs\tnoatime\twait,fileencryption=aes-256-xts:aes-256-cts,metadata_encryption=aes-256-xts,avb=vbmeta,verify,check\n";
        let (patched, res) = preview_or_patch_fstab_text(
            "system/etc/fstab.qcom",
            sample,
            &FstabPatchOptions {
                strip_fileencryption: true,
                strip_metadata_encryption: true,
                strip_avb: true,
                strip_dm_verity: true,
            },
            true,
        );
        assert!(res.changed);
        assert!(patched.starts_with("# keep comment\n"));
        assert!(patched.contains("/dev/block/userdata\t/data\tf2fs\tnoatime\twait,check\n"));
        assert!(res.warnings.iter().any(|w| w.to_ascii_lowercase().contains("format")));

        let tmp = tempdir().unwrap();
        let pm = ProjectManager::new(tmp.path().join("projects"));
        pm.create_project("demo", "Demo").unwrap();
        let boot_bytes = make_synthetic_boot_v4(b"KRNL", &make_sample_cpio(), b"SIGDATA", true);
        let stock_boot = tmp.path().join("projects/demo/stock/boot.img");
        fs::write(&stock_boot, &boot_bytes).unwrap();
        let bin_mgr = BinManager::new(tmp.path().join("empty_bin"));

        let unpacked = unpack_boot_image_v2(&bin_mgr, &pm, "demo", &stock_boot, None).unwrap();
        assert_eq!(unpacked.header.header_version, 4);
        assert!(unpacked.discovered_fstabs.iter().any(|f| f.contains("fstab.qcom")));

        let inj = inject_boot_rc_script(
            &pm,
            "demo",
            "boot",
            "system/etc/init",
            "init.tsu_custom.rc",
            "on boot\r\n    chmod 0644 /dev/null\r\n",
            "0644",
            None,
        )
        .unwrap();
        assert!(inj.manifest_updated);
        let rc_raw = fs::read_to_string(&inj.full_path).unwrap();
        assert!(!rc_raw.contains('\r'));

        let repacked = repack_boot_image_v2(
            &bin_mgr,
            &pm,
            "demo",
            "boot",
            &BootRepackOptions::default(),
        )
        .unwrap();
        assert!(Path::new(&repacked.output_image).is_file());
        let repacked_bytes = fs::read(&repacked.output_image).unwrap();
        let repacked_hdr = parse_boot_image_bytes(&repacked_bytes).unwrap();
        assert_eq!(repacked_hdr.header_version, 4);
        assert_eq!(repacked_hdr.signature_size, 7);
        assert!(repacked_hdr.avb_footer.is_none());
    }
}

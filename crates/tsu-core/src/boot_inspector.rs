use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};

use crate::error::{TsuError, TsuResult};

const BOOT_MAGIC: &[u8; 8] = b"ANDROID!";
const VENDOR_BOOT_MAGIC: &[u8; 8] = b"VNDRBOOT";
const FDT_MAGIC: [u8; 4] = [0xD0, 0x0D, 0xFE, 0xED];
const IKCFG_START: &[u8] = b"IKCFG_ST";
const IKCFG_END: &[u8] = b"IKCFG_ED";
const MAX_IKCFG_RAW_LEN: usize = 2 * 1024 * 1024;
const MAX_DECOMPRESS_BYTES: u64 = 128 * 1024 * 1024;
const MAX_FDT_SIZE: usize = 16 * 1024 * 1024;

pub const SWAP_RAM_FLAGS: [&str; 5] = [
    "CONFIG_ZRAM",
    "CONFIG_VNSWAP",
    "CONFIG_ZSWAP",
    "CONFIG_ZSMALLOC",
    "CONFIG_CRYPTO_LZ4",
];

pub const MODERN_ANDROID_FLAGS: [&str; 6] = [
    "CONFIG_BPF",
    "CONFIG_BPF_SYSCALL",
    "CONFIG_CGROUP_BPF",
    "CONFIG_PSI",
    "CONFIG_OVERLAY_FS",
    "CONFIG_FUSE_FS",
];

pub const STORAGE_FLAGS: [&str; 7] = [
    "CONFIG_EXT4_FS",
    "CONFIG_F2FS_FS",
    "CONFIG_EROFS_FS",
    "CONFIG_EROFS_FS_ZIP",
    "CONFIG_EROFS_FS_ZIP_LZMA",
    "CONFIG_EROFS_FS_ZIP_DEFLATE",
    "CONFIG_EROFS_FS_ZIP_ZSTD",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErofsCodecCompatReport {
    pub boot_image_path: Option<String>,
    pub ikconfig_found: bool,
    pub requested_codec: String,
    pub erofs_enabled: bool,
    pub compatible: bool,
    pub supported_codecs: Vec<String>,
    pub kernel_flags: BTreeMap<String, String>,
    pub warning: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootHeaderInfo {
    pub magic: String,
    /// `"v0"`, `"v1"`, `"v2"`, `"v3"`, `"v4"`, or `"VNDRBOOT"` (with version in `header_version`).
    pub header_version: String,
    pub header_version_num: u32,
    pub page_size: u32,
    pub kernel_size: u32,
    pub ramdisk_size: u32,
    pub second_size: u32,
    pub recovery_dtbo_size: u32,
    pub dtb_size: u32,
    pub signature_size: u32,
    pub os_version: Option<String>,
    pub os_patch_level: Option<String>,
    pub board_name: Option<String>,
    pub cmdline: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KernelConfigGroups {
    pub swap_ram: BTreeMap<String, String>,
    pub modern_android: BTreeMap<String, String>,
    pub storage: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IkconfigReport {
    pub ikconfig_found: bool,
    pub kernel_compression: String,
    pub total_config_keys: usize,
    pub groups: Option<KernelConfigGroups>,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RamdiskSummary {
    pub present: bool,
    pub compression: String,
    pub total_entries: usize,
    pub has_init: bool,
    pub has_sepolicy: bool,
    pub has_sswap: bool,
    pub fstabs: Vec<String>,
    pub highlighted_entries: Vec<String>,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DtbEntry {
    pub source: String,
    pub offset: u64,
    pub size_bytes: u32,
    pub fdt_version: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DtbReport {
    pub dtb_count: usize,
    pub total_dtb_bytes: u64,
    pub dedicated_section_size: u32,
    pub embedded_in_kernel_count: usize,
    pub dtbs: Vec<DtbEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootKernelReport {
    pub image_path: String,
    pub image_size_bytes: u64,
    pub header: BootHeaderInfo,
    pub ikconfig: IkconfigReport,
    pub ramdisk: RamdiskSummary,
    pub dtb: DtbReport,
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    buf.get(off..off + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
        .unwrap_or(0)
}

fn read_u32_be(buf: &[u8], off: usize) -> u32 {
    buf.get(off..off + 4)
        .map(|s| u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
        .unwrap_or(0)
}

fn read_cstr(buf: &[u8], off: usize, len: usize) -> String {
    let end = (off + len).min(buf.len());
    if off >= end {
        return String::new();
    }
    let slice = &buf[off..end];
    let nul = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..nul]).trim().to_string()
}

fn align_up(value: u64, align: u64) -> u64 {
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
    let patch_lvl = if month >= 1 && month <= 12 {
        Some(format!("{year:04}-{month:02}"))
    } else {
        None
    };
    (os_ver, patch_lvl)
}

#[derive(Debug)]
struct SectionOffsets {
    kernel_off: u64,
    ramdisk_off: u64,
    dtb_off: Option<u64>,
}

fn parse_boot_header(buf: &[u8]) -> TsuResult<(BootHeaderInfo, SectionOffsets)> {
    if buf.len() < 48 {
        return Err(TsuError::InvalidImage(
            "File too small to be an Android boot image (< 48 bytes)".to_string(),
        ));
    }

    if &buf[0..8] == VENDOR_BOOT_MAGIC {
        let ver = read_u32_le(buf, 8);
        let page_size = read_u32_le(buf, 12).max(2048);
        let vendor_ramdisk_size = read_u32_le(buf, 24);
        let cmdline = read_cstr(buf, 28, 2048);
        let board_name = {
            let n = read_cstr(buf, 2080, 16);
            if n.is_empty() { None } else { Some(n) }
        };
        let header_size = read_u32_le(buf, 2096) as u64;
        let dtb_size = read_u32_le(buf, 2100);
        let hdr_aligned = align_up(header_size.max(page_size as u64), page_size as u64);
        let ramdisk_off = hdr_aligned;
        let dtb_off = if dtb_size > 0 {
            Some(ramdisk_off + align_up(vendor_ramdisk_size as u64, page_size as u64))
        } else {
            None
        };
        return Ok((
            BootHeaderInfo {
                magic: "VNDRBOOT".to_string(),
                header_version: "VNDRBOOT".to_string(),
                header_version_num: ver,
                page_size,
                kernel_size: 0,
                ramdisk_size: vendor_ramdisk_size,
                second_size: 0,
                recovery_dtbo_size: 0,
                dtb_size,
                signature_size: 0,
                os_version: None,
                os_patch_level: None,
                board_name,
                cmdline,
            },
            SectionOffsets {
                kernel_off: 0,
                ramdisk_off,
                dtb_off,
            },
        ));
    }

    if &buf[0..8] != BOOT_MAGIC {
        return Err(TsuError::InvalidImage(format!(
            "Unrecognized boot magic (expected ANDROID! or VNDRBOOT, got {:?})",
            &buf[0..8]
        )));
    }

    let header_ver = read_u32_le(buf, 40);

    // Boot image header v3 / v4
    if header_ver == 3 || header_ver == 4 {
        let kernel_size = read_u32_le(buf, 8);
        let ramdisk_size = read_u32_le(buf, 12);
        let os_raw = read_u32_le(buf, 16);
        let (os_version, os_patch_level) = decode_os_version(os_raw);
        let cmdline = read_cstr(buf, 44, 1536);
        let signature_size = if header_ver == 4 && buf.len() >= 1584 {
            read_u32_le(buf, 1580)
        } else {
            0
        };
        let page_size = 4096u32;
        let kernel_off = page_size as u64;
        let ramdisk_off = kernel_off + align_up(kernel_size as u64, page_size as u64);
        return Ok((
            BootHeaderInfo {
                magic: "ANDROID!".to_string(),
                header_version: format!("v{header_ver}"),
                header_version_num: header_ver,
                page_size,
                kernel_size,
                ramdisk_size,
                second_size: 0,
                recovery_dtbo_size: 0,
                dtb_size: 0,
                signature_size,
                os_version,
                os_patch_level,
                board_name: None,
                cmdline,
            },
            SectionOffsets {
                kernel_off,
                ramdisk_off,
                dtb_off: None,
            },
        ));
    }

    // Boot image header v0 / v1 / v2
    let kernel_size = read_u32_le(buf, 8);
    let ramdisk_size = read_u32_le(buf, 16);
    let second_size = read_u32_le(buf, 24);
    let page_size = read_u32_le(buf, 36).max(2048);
    let os_raw = read_u32_le(buf, 44);
    let (os_version, os_patch_level) = decode_os_version(os_raw);
    let board_name = {
        let n = read_cstr(buf, 48, 16);
        if n.is_empty() { None } else { Some(n) }
    };
    let mut cmdline = read_cstr(buf, 64, 512);
    let extra = read_cstr(buf, 608, 1024);
    if !extra.is_empty() {
        if !cmdline.is_empty() {
            cmdline.push(' ');
        }
        cmdline.push_str(&extra);
    }
    let recovery_dtbo_size = if header_ver >= 1 && buf.len() >= 1636 {
        read_u32_le(buf, 1632)
    } else {
        0
    };
    let dtb_size = if header_ver >= 2 && buf.len() >= 1652 {
        read_u32_le(buf, 1648)
    } else {
        0
    };

    let ps = page_size as u64;
    let kernel_off = ps;
    let ramdisk_off = kernel_off + align_up(kernel_size as u64, ps);
    let second_off = ramdisk_off + align_up(ramdisk_size as u64, ps);
    let rec_off = second_off + align_up(second_size as u64, ps);
    let dtb_off = if dtb_size > 0 {
        Some(rec_off + align_up(recovery_dtbo_size as u64, ps))
    } else {
        None
    };

    Ok((
        BootHeaderInfo {
            magic: "ANDROID!".to_string(),
            header_version: format!("v{header_ver}"),
            header_version_num: header_ver,
            page_size,
            kernel_size,
            ramdisk_size,
            second_size,
            recovery_dtbo_size,
            dtb_size,
            signature_size: 0,
            os_version,
            os_patch_level,
            board_name,
            cmdline,
        },
        SectionOffsets {
            kernel_off,
            ramdisk_off,
            dtb_off,
        },
    ))
}

fn read_range(file: &mut File, offset: u64, len: u64, file_len: u64) -> Vec<u8> {
    if len == 0 || offset >= file_len {
        return Vec::new();
    }
    let actual = len.min(file_len - offset) as usize;
    let mut buf = vec![0u8; actual];
    if file.seek(SeekFrom::Start(offset)).is_err() {
        return Vec::new();
    }
    if file.read_exact(&mut buf).is_err() {
        return Vec::new();
    }
    buf
}

fn decompress_gzip_capped(data: &[u8]) -> Option<Vec<u8>> {
    let dec = GzDecoder::new(data);
    let mut out = Vec::new();
    dec.take(MAX_DECOMPRESS_BYTES).read_to_end(&mut out).ok()?;
    if out.is_empty() { None } else { Some(out) }
}

fn decompress_lz4_frame_capped(data: &[u8]) -> Option<Vec<u8>> {
    let dec = lz4_flex::frame::FrameDecoder::new(data);
    let mut out = Vec::new();
    dec.take(MAX_DECOMPRESS_BYTES).read_to_end(&mut out).ok()?;
    if out.is_empty() { None } else { Some(out) }
}

fn decompress_lz4_legacy(data: &[u8]) -> Option<Vec<u8>> {
    // Legacy Linux LZ4 stream: magic 02 21 4C 18 followed by chunks of [u32 LE chunk_size][data]
    if data.len() < 8 || data[0..4] != [0x02, 0x21, 0x4C, 0x18] {
        return None;
    }
    let mut pos = 4usize;
    let mut out = Vec::new();
    while pos + 4 <= data.len() {
        let chunk_sz = read_u32_le(data, pos) as usize;
        pos += 4;
        if chunk_sz == 0 || pos + chunk_sz > data.len() {
            break;
        }
        // Standard Linux legacy LZ4 chunk uncompressed upper bound is 8 MiB
        let chunk = &data[pos..pos + chunk_sz];
        pos += chunk_sz;
        let dec = lz4_flex::block::decompress(chunk, 8 * 1024 * 1024).ok()?;
        out.extend_from_slice(&dec);
        if out.len() as u64 >= MAX_DECOMPRESS_BYTES {
            break;
        }
        // Trailing appended bytes (e.g. DTB) may follow immediately if next word isn't a valid chunk
        if data.get(pos..pos + 4) == Some(&FDT_MAGIC) {
            break;
        }
    }
    if out.is_empty() { None } else { Some(out) }
}

fn try_decompress_stream(data: &[u8]) -> (&'static str, Option<Vec<u8>>) {
    if data.len() >= 2 && data[0] == 0x1F && data[1] == 0x8B {
        return ("gzip", decompress_gzip_capped(data));
    }
    if data.len() >= 4 && data[0..4] == [0x04, 0x22, 0x4D, 0x18] {
        return ("lz4_frame", decompress_lz4_frame_capped(data));
    }
    if data.len() >= 4 && data[0..4] == [0x02, 0x21, 0x4C, 0x18] {
        return ("lz4_legacy", decompress_lz4_legacy(data));
    }
    if data.len() >= 6 && data[0..6] == [0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00] {
        return ("xz", None);
    }
    if data.len() >= 4 && data[0..4] == [0x28, 0xB5, 0x2F, 0xFD] {
        return ("zstd", None);
    }
    if data.len() >= 6 && (&data[0..6] == b"070701" || &data[0..6] == b"070702") {
        return ("raw_cpio", None);
    }
    ("raw", None)
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn extract_ikconfig_text(blob: &[u8]) -> Option<String> {
    let mut offset = 0usize;
    while offset < blob.len() {
        let rel = find_bytes(&blob[offset..], IKCFG_START)?;
        let gz_start = offset + rel + IKCFG_START.len();
        let search_end = (gz_start + MAX_IKCFG_RAW_LEN).min(blob.len());
        if let Some(end_rel) = find_bytes(&blob[gz_start..search_end], IKCFG_END) {
            let gz_slice = &blob[gz_start..gz_start + end_rel];
            if gz_slice.len() >= 2 && gz_slice[0] == 0x1F && gz_slice[1] == 0x8B {
                if let Some(dec) = decompress_gzip_capped(gz_slice) {
                    return Some(String::from_utf8_lossy(&dec).to_string());
                }
            }
        }
        offset = gz_start;
    }
    None
}

fn parse_kconfig_map(text: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("# CONFIG_") {
            if let Some(key) = rest.strip_suffix(" is not set") {
                map.insert(format!("CONFIG_{key}"), "n".to_string());
            }
            continue;
        }
        if line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            if k.starts_with("CONFIG_") {
                map.insert(k.to_string(), v.trim().to_string());
            }
        }
    }
    map
}

fn pick_flags(map: &BTreeMap<String, String>, keys: &[&str]) -> BTreeMap<String, String> {
    keys.iter()
        .map(|&k| {
            let val = map.get(k).cloned().unwrap_or_else(|| "unset".to_string());
            (k.to_string(), val)
        })
        .collect()
}

fn inspect_ikconfig(kernel_raw: &[u8]) -> (IkconfigReport, Option<Vec<u8>>) {
    if kernel_raw.is_empty() {
        return (
            IkconfigReport {
                ikconfig_found: false,
                kernel_compression: "none".to_string(),
                total_config_keys: 0,
                groups: None,
                note: Some("No kernel payload present in image".to_string()),
            },
            None,
        );
    }

    // 1. Direct IKCFG_ST scan in raw kernel bytes
    let (comp, decompressed) = try_decompress_stream(kernel_raw);
    let mut config_text = extract_ikconfig_text(kernel_raw);

    // 2. Scan decompressed kernel stream if compressed (gzip / lz4_frame / lz4_legacy)
    if config_text.is_none() {
        if let Some(ref dec) = decompressed {
            config_text = extract_ikconfig_text(dec);
        }
    }

    // 3. Fallback: scan for embedded gzip member inside zImage/EFI stub (bounded to first 8 hits)
    if config_text.is_none() && comp == "raw" {
        let mut pos = 0usize;
        let mut tries = 0usize;
        while pos + 10 < kernel_raw.len() && tries < 8 {
            let Some(rel) = find_bytes(&kernel_raw[pos..], &[0x1F, 0x8B, 0x08]) else {
                break;
            };
            let abs = pos + rel;
            pos = abs + 3;
            tries += 1;
            if let Some(dec) = decompress_gzip_capped(&kernel_raw[abs..]) {
                if let Some(found) = extract_ikconfig_text(&dec) {
                    config_text = Some(found);
                    return (build_ikconfig_report("embedded_gzip", &config_text), Some(dec));
                }
            }
        }
    }

    let report = build_ikconfig_report(comp, &config_text);
    (report, decompressed)
}

fn build_ikconfig_report(compression: &str, config_text: &Option<String>) -> IkconfigReport {
    match config_text {
        Some(text) => {
            let map = parse_kconfig_map(text);
            let groups = KernelConfigGroups {
                swap_ram: pick_flags(&map, &SWAP_RAM_FLAGS),
                modern_android: pick_flags(&map, &MODERN_ANDROID_FLAGS),
                storage: pick_flags(&map, &STORAGE_FLAGS),
            };
            IkconfigReport {
                ikconfig_found: true,
                kernel_compression: compression.to_string(),
                total_config_keys: map.len(),
                groups: Some(groups),
                note: None,
            }
        }
        None => IkconfigReport {
            ikconfig_found: false,
            kernel_compression: compression.to_string(),
            total_config_keys: 0,
            groups: None,
            note: Some(match compression {
                "xz" | "zstd" => {
                    format!("Kernel uses '{compression}' compression (not decoded by built-in pure-Rust inspector)")
                }
                _ => "Embedded IKCONFIG (IKCFG_ST) not found in kernel payload".to_string(),
            }),
        },
    }
}

fn parse_cpio_newc(cpio: &[u8]) -> Option<RamdiskSummary> {
    if cpio.len() < 110 || (&cpio[0..6] != b"070701" && &cpio[0..6] != b"070702") {
        return None;
    }

    let mut pos = 0usize;
    let mut total_entries = 0usize;
    let mut has_init = false;
    let mut has_sepolicy = false;
    let mut has_sswap = false;
    let mut fstabs = Vec::new();
    let mut highlighted = Vec::new();

    while pos + 110 <= cpio.len() {
        let magic = &cpio[pos..pos + 6];
        if magic != b"070701" && magic != b"070702" {
            break;
        }
        let filesize_hex = std::str::from_utf8(&cpio[pos + 54..pos + 62]).ok()?;
        let namesize_hex = std::str::from_utf8(&cpio[pos + 94..pos + 102]).ok()?;
        let filesize = usize::from_str_radix(filesize_hex, 16).ok()?;
        let namesize = usize::from_str_radix(namesize_hex, 16).ok()?;

        let name_start = pos + 110;
        if name_start + namesize > cpio.len() {
            break;
        }
        let name_bytes = &cpio[name_start..name_start + namesize];
        let nul = name_bytes.iter().position(|&b| b == 0).unwrap_or(name_bytes.len());
        let name = String::from_utf8_lossy(&name_bytes[..nul])
            .trim_start_matches("./")
            .to_string();

        if name == "TRAILER!!!" {
            break;
        }

        if !name.is_empty() && name != "." {
            total_entries += 1;
            let lower = name.to_ascii_lowercase();
            let leaf = lower.rsplit('/').next().unwrap_or(&lower);
            let mut highlight = false;

            if lower == "init" || lower == "system/bin/init" {
                has_init = true;
                highlight = true;
            }
            if lower == "sepolicy" || leaf == "sepolicy" || leaf.ends_with("sepolicy.cil") {
                has_sepolicy = true;
                highlight = true;
            }
            if lower == "sbin/sswap" || leaf == "sswap" {
                has_sswap = true;
                highlight = true;
            }
            if leaf.starts_with("fstab.") || leaf == "fstab" {
                fstabs.push(name.clone());
                highlight = true;
            }
            if matches!(leaf, "init.rc" | "default.prop" | "prop.default" | "ueventd.rc") {
                highlight = true;
            }
            if highlight && highlighted.len() < 40 {
                highlighted.push(name);
            }
        }

        let after_name = pos + align_up((110 + namesize) as u64, 4) as usize;
        let next = after_name.saturating_add(align_up(filesize as u64, 4) as usize);
        if next <= pos || next > cpio.len() {
            break;
        }
        pos = next;
    }

    fstabs.sort();
    fstabs.dedup();
    Some(RamdiskSummary {
        present: true,
        compression: String::new(),
        total_entries,
        has_init,
        has_sepolicy,
        has_sswap,
        fstabs,
        highlighted_entries: highlighted,
        note: None,
    })
}

fn inspect_ramdisk(ramdisk_raw: &[u8]) -> RamdiskSummary {
    if ramdisk_raw.is_empty() {
        return RamdiskSummary {
            present: false,
            compression: "none".to_string(),
            total_entries: 0,
            has_init: false,
            has_sepolicy: false,
            has_sswap: false,
            fstabs: Vec::new(),
            highlighted_entries: Vec::new(),
            note: Some("No ramdisk section in image".to_string()),
        };
    }

    let (comp, dec_opt) = try_decompress_stream(ramdisk_raw);
    let cpio_bytes = dec_opt.as_deref().unwrap_or(ramdisk_raw);
    if let Some(mut summary) = parse_cpio_newc(cpio_bytes) {
        summary.compression = comp.to_string();
        return summary;
    }

    RamdiskSummary {
        present: true,
        compression: comp.to_string(),
        total_entries: 0,
        has_init: false,
        has_sepolicy: false,
        has_sswap: false,
        fstabs: Vec::new(),
        highlighted_entries: Vec::new(),
        note: Some(match comp {
            "xz" | "zstd" => {
                format!("Ramdisk uses '{comp}' compression (not decoded by built-in pure-Rust inspector)")
            }
            _ => "Could not parse ramdisk as SVR4 newc/crc CPIO archive".to_string(),
        }),
    }
}

fn scan_fdts(data: &[u8], source: &str, base_offset: u64) -> Vec<DtbEntry> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 40 <= data.len() {
        let Some(rel) = find_bytes(&data[pos..], &FDT_MAGIC) else {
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
            out.push(DtbEntry {
                source: source.to_string(),
                offset: base_offset + off as u64,
                size_bytes: totalsize as u32,
                fdt_version: version,
            });
            // Advance past this validated FDT (4-byte aligned)
            pos = off + align_up(totalsize as u64, 4) as usize;
        } else {
            pos = off + 4;
        }
    }
    out
}

/// Normalizes an EROFS compression flag or codec name (e.g. `"-zlz4hc,9"`, `"zstd,6"`, `"lzma"`)
/// into its canonical lowercase codec identifier (`"lz4hc"`, `"lz4"`, `"lzma"`, `"deflate"`, `"zstd"`, `"none"`).
pub fn normalize_erofs_codec(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    let stripped = trimmed.strip_prefix("-z").unwrap_or(&trimmed);
    let base = stripped.split(',').next().unwrap_or("").trim();
    if base.is_empty() || base == "none" || base == "uncompressed" {
        "none".to_string()
    } else {
        base.to_string()
    }
}

fn flag_enabled(map: &BTreeMap<String, String>, key: &str) -> bool {
    matches!(map.get(key).map(String::as_str), Some("y" | "m"))
}

/// Evaluates whether `requested_codec` is supported by a kernel's `CONFIG_EROFS_*` flags.
pub fn check_erofs_codec_compat_from_flags(
    storage_flags: &BTreeMap<String, String>,
    requested_codec: &str,
) -> ErofsCodecCompatReport {
    let codec = normalize_erofs_codec(requested_codec);
    let erofs_enabled = flag_enabled(storage_flags, "CONFIG_EROFS_FS");
    let zip_enabled = flag_enabled(storage_flags, "CONFIG_EROFS_FS_ZIP");
    let lzma_enabled = flag_enabled(storage_flags, "CONFIG_EROFS_FS_ZIP_LZMA");
    let deflate_enabled = flag_enabled(storage_flags, "CONFIG_EROFS_FS_ZIP_DEFLATE");
    let zstd_enabled = flag_enabled(storage_flags, "CONFIG_EROFS_FS_ZIP_ZSTD");

    let mut supported_codecs = Vec::new();
    if erofs_enabled {
        supported_codecs.push("none".to_string());
        if zip_enabled {
            supported_codecs.push("lz4".to_string());
            supported_codecs.push("lz4hc".to_string());
            if lzma_enabled {
                supported_codecs.push("lzma".to_string());
            }
            if deflate_enabled {
                supported_codecs.push("deflate".to_string());
            }
            if zstd_enabled {
                supported_codecs.push("zstd".to_string());
            }
        }
    }

    let (compatible, warning) = if !erofs_enabled {
        (
            false,
            Some("Base kernel IKCONFIG does not enable CONFIG_EROFS_FS".to_string()),
        )
    } else {
        match codec.as_str() {
            "none" => (true, None),
            "lz4" | "lz4hc" => {
                if zip_enabled {
                    (true, None)
                } else {
                    (
                        false,
                        Some("Kernel has CONFIG_EROFS_FS_ZIP disabled; only uncompressed EROFS is supported".to_string()),
                    )
                }
            }
            "lzma" => {
                if zip_enabled && lzma_enabled {
                    (true, None)
                } else {
                    (
                        false,
                        Some(format!(
                            "Kernel does not enable CONFIG_EROFS_FS_ZIP_LZMA (supported codecs: [{}])",
                            supported_codecs.join(", ")
                        )),
                    )
                }
            }
            "deflate" => {
                if zip_enabled && deflate_enabled {
                    (true, None)
                } else {
                    (
                        false,
                        Some(format!(
                            "Kernel does not enable CONFIG_EROFS_FS_ZIP_DEFLATE (supported codecs: [{}])",
                            supported_codecs.join(", ")
                        )),
                    )
                }
            }
            "zstd" => {
                if zip_enabled && zstd_enabled {
                    (true, None)
                } else {
                    (
                        false,
                        Some(format!(
                            "Kernel does not enable CONFIG_EROFS_FS_ZIP_ZSTD (supported codecs: [{}])",
                            supported_codecs.join(", ")
                        )),
                    )
                }
            }
            other => (
                false,
                Some(format!(
                    "Unrecognized EROFS codec '{other}' (kernel supports: [{}])",
                    supported_codecs.join(", ")
                )),
            ),
        }
    };

    ErofsCodecCompatReport {
        boot_image_path: None,
        ikconfig_found: true,
        requested_codec: codec,
        erofs_enabled,
        compatible,
        supported_codecs,
        kernel_flags: storage_flags.clone(),
        warning,
    }
}

/// Inspects `boot_img_path` read-only and verifies whether its embedded kernel IKCONFIG
/// supports the requested EROFS compression codec (`lz4hc`, `zstd`, `lzma`, `deflate`, `none`).
pub fn check_erofs_codec_compat(
    boot_img_path: &Path,
    requested_codec: &str,
) -> TsuResult<ErofsCodecCompatReport> {
    let report = inspect_boot_kernel(boot_img_path)?;
    if let Some(groups) = report.ikconfig.groups {
        let mut compat = check_erofs_codec_compat_from_flags(&groups.storage, requested_codec);
        compat.boot_image_path = Some(boot_img_path.display().to_string());
        return Ok(compat);
    }
    Ok(ErofsCodecCompatReport {
        boot_image_path: Some(boot_img_path.display().to_string()),
        ikconfig_found: false,
        requested_codec: normalize_erofs_codec(requested_codec),
        erofs_enabled: false,
        compatible: true,
        supported_codecs: Vec::new(),
        kernel_flags: BTreeMap::new(),
        warning: Some(
            "IKCONFIG not found in boot.img; cannot verify kernel EROFS codec support".to_string(),
        ),
    })
}

/// Convenience helper for `Super (Dynamic)` and EROFS repack: looks up `work/images/boot.img`
/// or `stock/boot.img` inside `project_dir` and checks `CONFIG_EROFS_FS_ZIP_*` compatibility.
pub fn check_project_erofs_codec(
    project_dir: &Path,
    requested_codec: &str,
) -> Option<ErofsCodecCompatReport> {
    for rel in ["work/images/boot.img", "stock/boot.img"] {
        let p = project_dir.join(rel);
        if p.is_file() {
            if let Ok(rep) = check_erofs_codec_compat(&p, requested_codec) {
                return Some(rep);
            }
        }
    }
    None
}

/// Pure-Rust, strictly read-only inspector for Android `boot.img`, `init_boot.img`, and `vendor_boot.img`.
pub fn inspect_boot_kernel(path: &Path) -> TsuResult<BootKernelReport> {
    if !path.is_file() {
        return Err(TsuError::InvalidImage(format!(
            "Boot image does not exist: {}",
            path.display()
        )));
    }
    let mut file = File::open(path)?;
    let image_size_bytes = file.metadata()?.len();

    let hdr_len = image_size_bytes.min(4096) as usize;
    let mut hdr_buf = vec![0u8; hdr_len];
    file.read_exact(&mut hdr_buf)?;

    let (header, offsets) = parse_boot_header(&hdr_buf)?;

    let kernel_raw = if header.kernel_size > 0 {
        read_range(&mut file, offsets.kernel_off, header.kernel_size as u64, image_size_bytes)
    } else {
        Vec::new()
    };
    let ramdisk_raw = if header.ramdisk_size > 0 {
        read_range(&mut file, offsets.ramdisk_off, header.ramdisk_size as u64, image_size_bytes)
    } else {
        Vec::new()
    };
    let dtb_raw = match offsets.dtb_off {
        Some(off) if header.dtb_size > 0 => {
            read_range(&mut file, off, header.dtb_size as u64, image_size_bytes)
        }
        _ => Vec::new(),
    };

    let (ikconfig, _dec_kernel) = inspect_ikconfig(&kernel_raw);
    let ramdisk = inspect_ramdisk(&ramdisk_raw);

    let mut dtbs = Vec::new();
    let mut embedded_in_kernel_count = 0usize;

    if !dtb_raw.is_empty() {
        let off = offsets.dtb_off.unwrap_or(0);
        dtbs.extend(scan_fdts(&dtb_raw, "dtb_section", off));
    }
    if !kernel_raw.is_empty() {
        let k_dtbs = scan_fdts(&kernel_raw, "kernel_appended", offsets.kernel_off);
        embedded_in_kernel_count = k_dtbs.len();
        dtbs.extend(k_dtbs);
    }

    let total_dtb_bytes = dtbs.iter().map(|d| d.size_bytes as u64).sum();
    let dtb = DtbReport {
        dtb_count: dtbs.len(),
        total_dtb_bytes,
        dedicated_section_size: header.dtb_size,
        embedded_in_kernel_count,
        dtbs,
    };

    Ok(BootKernelReport {
        image_path: crate::project_manager::clean_display_path(path),
        image_size_bytes,
        header,
        ikconfig,
        ramdisk,
        dtb,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;
    use tempfile::tempdir;

    fn gzip_bytes(data: &[u8]) -> Vec<u8> {
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    fn make_fdt(total_size: u32, version: u32) -> Vec<u8> {
        let mut buf = vec![0u8; total_size as usize];
        buf[0..4].copy_from_slice(&FDT_MAGIC);
        buf[4..8].copy_from_slice(&total_size.to_be_bytes());
        buf[20..24].copy_from_slice(&version.to_be_bytes());
        buf
    }

    fn make_cpio_entry(name: &str, data: &[u8]) -> Vec<u8> {
        let mut name_nul = name.as_bytes().to_vec();
        name_nul.push(0);
        let hdr = format!(
            "070701{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
            1, 0o100755, 0, 0, 1, 0, data.len(), 0, 0, 0, 0, name_nul.len(), 0
        );
        let mut out = hdr.into_bytes();
        out.extend_from_slice(&name_nul);
        while out.len() % 4 != 0 {
            out.push(0);
        }
        out.extend_from_slice(data);
        while out.len() % 4 != 0 {
            out.push(0);
        }
        out
    }

    fn make_ramdisk_gz() -> Vec<u8> {
        let mut cpio = Vec::new();
        cpio.extend_from_slice(&make_cpio_entry("init", b"ELF"));
        cpio.extend_from_slice(&make_cpio_entry("fstab.qcom", b"/data ext4"));
        cpio.extend_from_slice(&make_cpio_entry("sbin/sswap", b"ELF"));
        cpio.extend_from_slice(&make_cpio_entry("sepolicy", b"POL"));
        cpio.extend_from_slice(&make_cpio_entry("TRAILER!!!", &[]));
        gzip_bytes(&cpio)
    }

    fn encode_os_version(major: u32, minor: u32, patch: u32, year: u32, month: u32) -> u32 {
        let ver = ((major & 0x7F) << 14) | ((minor & 0x7F) << 7) | (patch & 0x7F);
        let pl = (((year - 2000) & 0x7F) << 4) | (month & 0x0F);
        (ver << 11) | pl
    }

    #[test]
    fn parses_v0_boot_with_ikconfig_ramdisk_and_appended_dtb() {
        let cfg = "\
CONFIG_ZRAM=y
CONFIG_VNSWAP=y
# CONFIG_ZSWAP is not set
CONFIG_ZSMALLOC=y
CONFIG_CRYPTO_LZ4=y
CONFIG_BPF=y
CONFIG_BPF_SYSCALL=y
CONFIG_CGROUP_BPF=y
# CONFIG_PSI is not set
CONFIG_OVERLAY_FS=y
CONFIG_FUSE_FS=y
CONFIG_EXT4_FS=y
CONFIG_F2FS_FS=m
# CONFIG_EROFS_FS is not set
";
        let mut kernel_uncomp = b"FAKE_KERNEL_IMAGE".to_vec();
        kernel_uncomp.extend_from_slice(IKCFG_START);
        kernel_uncomp.extend_from_slice(&gzip_bytes(cfg.as_bytes()));
        kernel_uncomp.extend_from_slice(IKCFG_END);
        let mut kernel = gzip_bytes(&kernel_uncomp);
        kernel.extend_from_slice(&make_fdt(64, 17));
        kernel.extend_from_slice(&make_fdt(80, 17));

        let ramdisk = make_ramdisk_gz();
        let page_size = 2048usize;
        let mut img = vec![0u8; page_size];
        img[0..8].copy_from_slice(BOOT_MAGIC);
        img[8..12].copy_from_slice(&(kernel.len() as u32).to_le_bytes());
        img[16..20].copy_from_slice(&(ramdisk.len() as u32).to_le_bytes());
        img[36..40].copy_from_slice(&(page_size as u32).to_le_bytes());
        img[40..44].copy_from_slice(&0u32.to_le_bytes()); // v0
        let os_raw = encode_os_version(10, 0, 0, 2020, 11);
        img[44..48].copy_from_slice(&os_raw.to_le_bytes());
        img[64..77].copy_from_slice(b"console=null\0");

        img.extend_from_slice(&kernel);
        while img.len() % page_size != 0 {
            img.push(0);
        }
        img.extend_from_slice(&ramdisk);
        while img.len() % page_size != 0 {
            img.push(0);
        }

        let tmp = tempdir().unwrap();
        let path = tmp.path().join("boot_v0.img");
        std::fs::write(&path, &img).unwrap();

        let rep = inspect_boot_kernel(&path).unwrap();
        assert_eq!(rep.header.header_version, "v0");
        assert_eq!(rep.header.page_size, 2048);
        assert_eq!(rep.header.os_version.as_deref(), Some("10.0"));
        assert_eq!(rep.header.os_patch_level.as_deref(), Some("2020-11"));
        assert_eq!(rep.header.cmdline, "console=null");

        assert!(rep.ikconfig.ikconfig_found);
        assert_eq!(rep.ikconfig.kernel_compression, "gzip");
        let g = rep.ikconfig.groups.unwrap();
        assert_eq!(g.swap_ram.get("CONFIG_VNSWAP").map(String::as_str), Some("y"));
        assert_eq!(g.swap_ram.get("CONFIG_ZSWAP").map(String::as_str), Some("n"));
        assert_eq!(g.modern_android.get("CONFIG_PSI").map(String::as_str), Some("n"));
        assert_eq!(g.storage.get("CONFIG_F2FS_FS").map(String::as_str), Some("m"));
        assert_eq!(g.storage.get("CONFIG_EROFS_FS").map(String::as_str), Some("n"));

        assert!(rep.ramdisk.present);
        assert_eq!(rep.ramdisk.compression, "gzip");
        assert_eq!(rep.ramdisk.total_entries, 4);
        assert!(rep.ramdisk.has_init);
        assert!(rep.ramdisk.has_sepolicy);
        assert!(rep.ramdisk.has_sswap);
        assert_eq!(rep.ramdisk.fstabs, vec!["fstab.qcom"]);

        assert_eq!(rep.dtb.dtb_count, 2);
        assert_eq!(rep.dtb.embedded_in_kernel_count, 2);
        assert_eq!(rep.dtb.total_dtb_bytes, 144);
    }

    #[test]
    fn parses_v2_boot_with_dtb_section_and_missing_ikconfig() {
        let kernel = b"PLAIN_KERNEL_NO_CONFIG".to_vec();
        let ramdisk = make_ramdisk_gz();
        let dtb = make_fdt(128, 17);
        let page_size = 4096usize;
        let mut img = vec![0u8; page_size];
        img[0..8].copy_from_slice(BOOT_MAGIC);
        img[8..12].copy_from_slice(&(kernel.len() as u32).to_le_bytes());
        img[16..20].copy_from_slice(&(ramdisk.len() as u32).to_le_bytes());
        img[36..40].copy_from_slice(&(page_size as u32).to_le_bytes());
        img[40..44].copy_from_slice(&2u32.to_le_bytes()); // v2
        let os_raw = encode_os_version(11, 0, 0, 2021, 5);
        img[44..48].copy_from_slice(&os_raw.to_le_bytes());
        img[1648..1652].copy_from_slice(&(dtb.len() as u32).to_le_bytes());

        img.extend_from_slice(&kernel);
        while img.len() % page_size != 0 {
            img.push(0);
        }
        img.extend_from_slice(&ramdisk);
        while img.len() % page_size != 0 {
            img.push(0);
        }
        img.extend_from_slice(&dtb);

        let tmp = tempdir().unwrap();
        let path = tmp.path().join("boot_v2.img");
        std::fs::write(&path, &img).unwrap();

        let rep = inspect_boot_kernel(&path).unwrap();
        assert_eq!(rep.header.header_version, "v2");
        assert_eq!(rep.header.dtb_size, 128);
        assert_eq!(rep.header.os_version.as_deref(), Some("11.0"));
        assert_eq!(rep.header.os_patch_level.as_deref(), Some("2021-05"));
        assert!(!rep.ikconfig.ikconfig_found);
        assert!(rep.ikconfig.groups.is_none());
        assert_eq!(rep.dtb.dtb_count, 1);
        assert_eq!(rep.dtb.embedded_in_kernel_count, 0);
        assert_eq!(rep.dtb.dtbs[0].source, "dtb_section");
    }

    #[test]
    fn parses_v3_boot_header_and_cmdline() {
        let kernel = b"K_V3".to_vec();
        let ramdisk = b"".to_vec();
        let page_size = 4096usize;
        let mut img = vec![0u8; page_size];
        img[0..8].copy_from_slice(BOOT_MAGIC);
        img[8..12].copy_from_slice(&(kernel.len() as u32).to_le_bytes());
        img[12..16].copy_from_slice(&(ramdisk.len() as u32).to_le_bytes());
        let os_raw = encode_os_version(14, 0, 0, 2025, 1);
        img[16..20].copy_from_slice(&os_raw.to_le_bytes());
        img[40..44].copy_from_slice(&3u32.to_le_bytes()); // v3
        img[44..60].copy_from_slice(b"androidboot.a=1\0");
        img.extend_from_slice(&kernel);

        let tmp = tempdir().unwrap();
        let path = tmp.path().join("boot_v3.img");
        std::fs::write(&path, &img).unwrap();

        let rep = inspect_boot_kernel(&path).unwrap();
        assert_eq!(rep.header.header_version, "v3");
        assert_eq!(rep.header.page_size, 4096);
        assert_eq!(rep.header.os_version.as_deref(), Some("14.0"));
        assert_eq!(rep.header.os_patch_level.as_deref(), Some("2025-01"));
        assert_eq!(rep.header.cmdline, "androidboot.a=1");
        assert!(!rep.ramdisk.present);
        assert!(!rep.ikconfig.ikconfig_found);
    }

    #[test]
    fn erofs_codec_compat_allows_lz4hc_and_blocks_zstd_lzma_on_lz4_only_kernel() {
        let cfg = "\
CONFIG_EROFS_FS=y
CONFIG_EROFS_FS_ZIP=y
# CONFIG_EROFS_FS_ZIP_LZMA is not set
# CONFIG_EROFS_FS_ZIP_DEFLATE is not set
# CONFIG_EROFS_FS_ZIP_ZSTD is not set
";
        let map = parse_kconfig_map(cfg);
        let storage = pick_flags(&map, &STORAGE_FLAGS);

        let lz4hc = check_erofs_codec_compat_from_flags(&storage, "-zlz4hc,9");
        assert!(lz4hc.compatible);
        assert!(lz4hc.erofs_enabled);
        assert_eq!(lz4hc.requested_codec, "lz4hc");
        assert_eq!(lz4hc.supported_codecs, vec!["none", "lz4", "lz4hc"]);

        let zstd = check_erofs_codec_compat_from_flags(&storage, "-zzstd");
        assert!(!zstd.compatible);
        assert!(zstd.warning.as_deref().unwrap_or("").contains("CONFIG_EROFS_FS_ZIP_ZSTD"));

        let lzma = check_erofs_codec_compat_from_flags(&storage, "lzma,6");
        assert!(!lzma.compatible);
        assert!(lzma.warning.as_deref().unwrap_or("").contains("CONFIG_EROFS_FS_ZIP_LZMA"));
    }

    #[test]
    fn parses_vndrboot_v4_ramdisk_fstab_and_dtb_readonly() {
        let mut cpio = Vec::new();
        cpio.extend_from_slice(&make_cpio_entry(
            "first_stage_ramdisk/fstab.mt6855",
            b"system /system erofs ro wait,slotselect,avb,logical,first_stage_mount\n",
        ));
        cpio.extend_from_slice(&make_cpio_entry("init", b"ELF"));
        cpio.extend_from_slice(&make_cpio_entry("TRAILER!!!", &[]));
        let ramdisk = gzip_bytes(&cpio);
        let dtb = make_fdt(96, 17);

        let page_size = 4096usize;
        let mut img = vec![0u8; page_size];
        img[0..8].copy_from_slice(VENDOR_BOOT_MAGIC);
        img[8..12].copy_from_slice(&4u32.to_le_bytes()); // VNDRBOOT v4
        img[12..16].copy_from_slice(&(page_size as u32).to_le_bytes());
        img[24..28].copy_from_slice(&(ramdisk.len() as u32).to_le_bytes());
        img[28..56].copy_from_slice(b"bootopt=64S3,32N2 bootconfig");
        img[2080..2085].copy_from_slice(b"beryl");
        img[2096..2100].copy_from_slice(&2128u32.to_le_bytes()); // v4 header_size
        img[2100..2104].copy_from_slice(&(dtb.len() as u32).to_le_bytes());

        img.extend_from_slice(&ramdisk);
        while img.len() % page_size != 0 {
            img.push(0);
        }
        img.extend_from_slice(&dtb);

        let tmp = tempdir().unwrap();
        let path = tmp.path().join("vendor_boot.img");
        std::fs::write(&path, &img).unwrap();

        let rep = inspect_boot_kernel(&path).unwrap();
        assert_eq!(rep.header.magic, "VNDRBOOT");
        assert_eq!(rep.header.header_version_num, 4);
        assert_eq!(rep.header.board_name.as_deref(), Some("beryl"));
        assert!(rep.ramdisk.present);
        assert_eq!(
            rep.ramdisk.fstabs,
            vec!["first_stage_ramdisk/fstab.mt6855"]
        );
        assert_eq!(rep.dtb.dtb_count, 1);
        assert_eq!(rep.dtb.dtbs[0].source, "dtb_section");
        assert_eq!(rep.dtb.dtbs[0].fdt_version, 17);
    }
}

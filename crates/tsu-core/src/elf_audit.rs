use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

use crate::error::{TsuError, TsuResult};
use crate::project_manager::{clean_display_path, validate_slug, ProjectManager};

pub const MAX_ELF_SCAN_FILES: usize = 15_000;
pub const MAX_ELF_FILE_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_DYNSYM_SCAN: usize = 4_096;
const MAX_AUDIT_FINDINGS: usize = 500;

const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
const ELFCLASS32: u8 = 1;
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const ELFDATA2MSB: u8 = 2;

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const SHT_DYNAMIC: u32 = 6;
const SHT_DYNSYM: u32 = 11;

const DT_NULL: i64 = 0;
const DT_NEEDED: i64 = 1;
const DT_STRTAB: i64 = 5;
const DT_STRSZ: i64 = 10;
const DT_SONAME: i64 = 14;
const DT_RPATH: i64 = 15;
const DT_RUNPATH: i64 = 29;

/// Minimal baseline Bionic/C++ runtime fallback allowlist — parsed linker/LLNDK/public configs
/// are always preferred first so real missing `.so` dependencies are never masked.
const BASELINE_BIONIC_ALLOWLIST: [&str; 9] = [
    "libc.so",
    "libdl.so",
    "libm.so",
    "ld-android.so",
    "libdl_android.so",
    "liblog.so",
    "libz.so",
    "libstdc++.so",
    "libc++.so",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AuditSeverity {
    Critical = 0,
    Warning = 1,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ElfAbi {
    Elf32,
    Elf64,
}

impl ElfAbi {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Elf32 => "ELF32 (32-bit)",
            Self::Elf64 => "ELF64 (64-bit)",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ElfMetadata {
    pub abi: ElfAbi,
    pub little_endian: bool,
    pub machine: String,
    pub elf_type: String,
    pub soname: Option<String>,
    pub needed: Vec<String>,
    pub runpath: Vec<String>,
    pub undefined_symbol_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ElfAuditFinding {
    pub severity: AuditSeverity,
    pub kind: String, // "missing_so" | "abi_mismatch" | "vndk_boundary" | "unreadable_elf"
    pub binary_path: String,
    pub binary_partition: String,
    pub binary_abi: String,
    pub dependency: String,
    pub detail: String,
    pub remediation: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ElfAuditCounts {
    pub scanned_binaries: usize,
    pub indexed_libraries_32: usize,
    pub indexed_libraries_64: usize,
    pub critical_missing_so: usize,
    pub critical_abi_mismatch: usize,
    pub warning_vndk_boundary: usize,
    pub warning_other: usize,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ElfAuditReport {
    pub workspace_root: String,
    pub linker_config_files: Vec<String>,
    pub allowlisted_llndk_count: usize,
    pub counts: ElfAuditCounts,
    pub findings: Vec<ElfAuditFinding>,
}

#[derive(Debug, Clone, Copy)]
struct LoadSegment {
    vaddr: u64,
    filesz: u64,
    offset: u64,
}

fn r_u16(buf: &[u8], off: usize, le: bool) -> Option<u16> {
    let s = buf.get(off..off + 2)?;
    Some(if le {
        u16::from_le_bytes([s[0], s[1]])
    } else {
        u16::from_be_bytes([s[0], s[1]])
    })
}

fn r_u32(buf: &[u8], off: usize, le: bool) -> Option<u32> {
    let s = buf.get(off..off + 4)?;
    Some(if le {
        u32::from_le_bytes([s[0], s[1], s[2], s[3]])
    } else {
        u32::from_be_bytes([s[0], s[1], s[2], s[3]])
    })
}

fn r_i32(buf: &[u8], off: usize, le: bool) -> Option<i32> {
    r_u32(buf, off, le).map(|v| v as i32)
}

fn r_u64(buf: &[u8], off: usize, le: bool) -> Option<u64> {
    let s = buf.get(off..off + 8)?;
    Some(if le {
        u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
    } else {
        u64::from_be_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
    })
}

fn r_i64(buf: &[u8], off: usize, le: bool) -> Option<i64> {
    r_u64(buf, off, le).map(|v| v as i64)
}

fn machine_name(m: u16) -> String {
    match m {
        3 => "EM_386".to_string(),
        40 => "EM_ARM".to_string(),
        62 => "EM_X86_64".to_string(),
        183 => "EM_AARCH64".to_string(),
        other => format!("EM_{other}"),
    }
}

fn elf_type_name(t: u16) -> String {
    match t {
        1 => "ET_REL".to_string(),
        2 => "ET_EXEC".to_string(),
        3 => "ET_DYN".to_string(),
        4 => "ET_CORE".to_string(),
        other => format!("ET_{other}"),
    }
}

fn vaddr_to_offset(loads: &[LoadSegment], vaddr: u64) -> Option<usize> {
    for seg in loads {
        if vaddr >= seg.vaddr && vaddr < seg.vaddr.saturating_add(seg.filesz) {
            let delta = vaddr - seg.vaddr;
            return usize::try_from(seg.offset.saturating_add(delta)).ok();
        }
    }
    None
}

fn read_cstr(strtab: &[u8], off: usize) -> Option<String> {
    if off >= strtab.len() {
        return None;
    }
    let slice = &strtab[off..];
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    let s = String::from_utf8_lossy(&slice[..end]).trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

/// Pure-Rust ELF32/ELF64 header, `PT_DYNAMIC`/`SHT_DYNAMIC`, `PT_LOAD` vaddr-to-offset,
/// `DT_NEEDED`/`DT_SONAME`/`DT_RUNPATH`/`DT_RPATH`, and bounded `.dynsym` `UND` parser.
pub fn parse_elf_metadata(buf: &[u8]) -> Option<ElfMetadata> {
    if buf.len() < 52 || buf[0..4] != ELF_MAGIC {
        return None;
    }
    let abi = match buf[4] {
        ELFCLASS32 => ElfAbi::Elf32,
        ELFCLASS64 => ElfAbi::Elf64,
        _ => return None,
    };
    let le = match buf[5] {
        ELFDATA2LSB => true,
        ELFDATA2MSB => false,
        _ => return None,
    };

    let e_type = r_u16(buf, 16, le)?;
    let e_machine = r_u16(buf, 18, le)?;

    let (e_phoff, e_shoff, e_phentsize, e_phnum, e_shentsize, e_shnum) = match abi {
        ElfAbi::Elf64 => {
            if buf.len() < 64 {
                return None;
            }
            (
                r_u64(buf, 32, le)? as usize,
                r_u64(buf, 40, le)? as usize,
                r_u16(buf, 54, le)? as usize,
                r_u16(buf, 56, le)? as usize,
                r_u16(buf, 58, le)? as usize,
                r_u16(buf, 60, le)? as usize,
            )
        }
        ElfAbi::Elf32 => (
            r_u32(buf, 28, le)? as usize,
            r_u32(buf, 32, le)? as usize,
            r_u16(buf, 42, le)? as usize,
            r_u16(buf, 44, le)? as usize,
            r_u16(buf, 46, le)? as usize,
            r_u16(buf, 48, le)? as usize,
        ),
    };

    let mut loads: Vec<LoadSegment> = Vec::new();
    let mut dyn_range: Option<(usize, usize)> = None;

    if e_phoff > 0 && e_phentsize >= 32 && e_phnum > 0 && e_phnum <= 256 {
        for i in 0..e_phnum {
            let off = e_phoff.checked_add(i.checked_mul(e_phentsize)?)?;
            if off.checked_add(e_phentsize)? > buf.len() {
                break;
            }
            let p_type = r_u32(buf, off, le)?;
            let (p_offset, p_vaddr, p_filesz) = match abi {
                ElfAbi::Elf64 => (
                    r_u64(buf, off + 8, le)?,
                    r_u64(buf, off + 16, le)?,
                    r_u64(buf, off + 32, le)?,
                ),
                ElfAbi::Elf32 => (
                    r_u32(buf, off + 4, le)? as u64,
                    r_u32(buf, off + 8, le)? as u64,
                    r_u32(buf, off + 16, le)? as u64,
                ),
            };
            if p_type == PT_LOAD {
                loads.push(LoadSegment {
                    vaddr: p_vaddr,
                    filesz: p_filesz,
                    offset: p_offset,
                });
            } else if p_type == PT_DYNAMIC {
                if let (Ok(doff), Ok(dsz)) = (usize::try_from(p_offset), usize::try_from(p_filesz)) {
                    dyn_range = Some((doff, dsz));
                }
            }
        }
    }

    // Section headers (optional — stripped binaries have e_shnum == 0)
    let mut section_strtab: Option<(usize, usize)> = None;
    let mut undefined_symbol_count = 0usize;
    if e_shoff > 0 && e_shentsize >= 40 && e_shnum > 0 && e_shnum <= 4096 {
        let mut sh_list: Vec<(u32, usize, usize, u32)> = Vec::new();
        for i in 0..e_shnum {
            let off = e_shoff.checked_add(i.checked_mul(e_shentsize)?)?;
            if off.checked_add(e_shentsize)? > buf.len() {
                break;
            }
            let sh_type = r_u32(buf, off + 4, le)?;
            let (sh_offset, sh_size, sh_link) = match abi {
                ElfAbi::Elf64 => (
                    r_u64(buf, off + 24, le)? as usize,
                    r_u64(buf, off + 32, le)? as usize,
                    r_u32(buf, off + 40, le)?,
                ),
                ElfAbi::Elf32 => (
                    r_u32(buf, off + 16, le)? as usize,
                    r_u32(buf, off + 20, le)? as usize,
                    r_u32(buf, off + 24, le)?,
                ),
            };
            sh_list.push((sh_type, sh_offset, sh_size, sh_link));
        }

        for &(sh_type, sh_offset, sh_size, sh_link) in &sh_list {
            if sh_type == SHT_DYNAMIC && dyn_range.is_none() {
                dyn_range = Some((sh_offset, sh_size));
                if let Some(&(_, soff, ssz, _)) = sh_list.get(sh_link as usize) {
                    section_strtab = Some((soff, ssz));
                }
            } else if sh_type == SHT_DYNSYM {
                let entsize = match abi {
                    ElfAbi::Elf64 => 24usize,
                    ElfAbi::Elf32 => 16usize,
                };
                if sh_offset < buf.len() {
                    let avail = buf.len().saturating_sub(sh_offset).min(sh_size);
                    let count = (avail / entsize).min(MAX_DYNSYM_SCAN);
                    for idx in 1..count {
                        let eoff = sh_offset + idx * entsize;
                        let st_name = r_u32(buf, eoff, le).unwrap_or(0);
                        let st_shndx = match abi {
                            ElfAbi::Elf64 => r_u16(buf, eoff + 6, le).unwrap_or(1),
                            ElfAbi::Elf32 => r_u16(buf, eoff + 14, le).unwrap_or(1),
                        };
                        if st_name != 0 && st_shndx == 0 {
                            undefined_symbol_count += 1;
                        }
                    }
                }
            }
        }
    }

    let mut needed_offs: Vec<usize> = Vec::new();
    let mut soname_off: Option<usize> = None;
    let mut runpath_offs: Vec<usize> = Vec::new();
    let mut strtab_vaddr: Option<u64> = None;
    let mut strsz: Option<usize> = None;

    if let Some((doff, dsz)) = dyn_range {
        if doff < buf.len() {
            let end = doff.saturating_add(dsz).min(buf.len());
            let step = match abi {
                ElfAbi::Elf64 => 16usize,
                ElfAbi::Elf32 => 8usize,
            };
            let mut cur = doff;
            let mut steps = 0usize;
            while cur + step <= end && steps < 4096 {
                steps += 1;
                let (tag, val) = match abi {
                    ElfAbi::Elf64 => (r_i64(buf, cur, le)?, r_u64(buf, cur + 8, le)?),
                    ElfAbi::Elf32 => (r_i32(buf, cur, le)? as i64, r_u32(buf, cur + 4, le)? as u64),
                };
                cur += step;
                if tag == DT_NULL {
                    break;
                }
                match tag {
                    DT_NEEDED => {
                        if let Ok(o) = usize::try_from(val) {
                            needed_offs.push(o);
                        }
                    }
                    DT_SONAME => soname_off = usize::try_from(val).ok(),
                    DT_RUNPATH | DT_RPATH => {
                        if let Ok(o) = usize::try_from(val) {
                            runpath_offs.push(o);
                        }
                    }
                    DT_STRTAB => strtab_vaddr = Some(val),
                    DT_STRSZ => strsz = usize::try_from(val).ok(),
                    _ => {}
                }
            }
        }
    }

    // Resolve DT_STRTAB via PT_LOAD (essential for stripped binaries!), falling back to section header or direct offset
    let strtab_slice: Option<&[u8]> = strtab_vaddr
        .and_then(|va| {
            vaddr_to_offset(&loads, va)
                .or_else(|| usize::try_from(va).ok().filter(|&o| o < buf.len()))
        })
        .or_else(|| section_strtab.map(|(o, _)| o))
        .and_then(|off| {
            if off >= buf.len() {
                return None;
            }
            let max_len = strsz
                .or_else(|| section_strtab.map(|(_, s)| s))
                .unwrap_or_else(|| buf.len() - off)
                .min(buf.len() - off);
            Some(&buf[off..off + max_len])
        });

    let mut needed = Vec::new();
    let mut soname = None;
    let mut runpath = Vec::new();

    if let Some(st) = strtab_slice {
        for off in needed_offs {
            if let Some(s) = read_cstr(st, off) {
                if !needed.contains(&s) {
                    needed.push(s);
                }
            }
        }
        soname = soname_off.and_then(|o| read_cstr(st, o));
        for off in runpath_offs {
            if let Some(rp) = read_cstr(st, off) {
                for seg in rp.split(':').map(str::trim).filter(|s| !s.is_empty()) {
                    if !runpath.iter().any(|x| x == seg) {
                        runpath.push(seg.to_string());
                    }
                }
            }
        }
    }

    Some(ElfMetadata {
        abi,
        little_endian: le,
        machine: machine_name(e_machine),
        elf_type: elf_type_name(e_type),
        soname,
        needed,
        runpath,
        undefined_symbol_count,
    })
}

#[derive(Default)]
struct LinkerNamespaceRules {
    config_files: Vec<String>,
    /// Explicitly public / LLNDK / VNDK-core / VNDK-SP libs allowed across system<->vendor boundary
    cross_boundary_allowed: BTreeSet<String>,
    /// Libraries explicitly marked vndkprivate
    vndk_private: BTreeSet<String>,
}

fn parse_linker_library_lists(workspace_root: &Path) -> LinkerNamespaceRules {
    let mut rules = LinkerNamespaceRules::default();
    let parts_root = workspace_root.join("work/partitions");
    if !parts_root.is_dir() {
        return rules;
    }

    for entry in WalkDir::new(&parts_root)
        .max_depth(6)
        .into_iter()
        .filter_map(|e| e.ok())
    {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let fname = entry.file_name().to_string_lossy().to_ascii_lowercase();
        let is_llndk = fname.starts_with("llndk.libraries") && fname.ends_with(".txt");
        let is_public = fname.starts_with("public.libraries") && fname.ends_with(".txt");
        let is_vndk_core_sp = (fname.starts_with("vndkcore.libraries")
            || fname.starts_with("vndksp.libraries"))
            && fname.ends_with(".txt");
        let is_vndk_priv = fname.starts_with("vndkprivate.libraries") && fname.ends_with(".txt");
        let is_linker_cfg = (fname == "linker.config.txt" || fname.starts_with("ld.config."))
            && fname.ends_with(".txt");

        if !(is_llndk || is_public || is_vndk_core_sp || is_vndk_priv || is_linker_cfg) {
            continue;
        }
        let Ok(text) = fs::read_to_string(p) else { continue };
        rules.config_files.push(clean_display_path(p));

        if is_linker_cfg {
            for line in text.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                // Parse `namespace.<ns>.link.<target>.shared_libs = libA.so:libB.so` or `+=`
                if (trimmed.contains("shared_libs") || trimmed.contains("llndk")) && trimmed.contains('=') {
                    if let Some((_, rhs)) = trimmed.split_once('=') {
                        for tok in rhs.split(|c: char| c == ':' || c == ',' || c.is_whitespace()) {
                            let lib = tok.trim();
                            if lib.ends_with(".so") {
                                rules.cross_boundary_allowed.insert(lib.to_string());
                            }
                        }
                    }
                }
            }
        } else {
            for line in text.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                let lib = trimmed.split_whitespace().next().unwrap_or("");
                if lib.ends_with(".so") {
                    if is_vndk_priv {
                        rules.vndk_private.insert(lib.to_string());
                    } else {
                        rules.cross_boundary_allowed.insert(lib.to_string());
                    }
                }
            }
        }
    }

    rules.config_files.sort();
    rules.config_files.dedup();
    rules
}

#[derive(Clone)]
struct IndexedLib {
    partition: String,
    #[allow(dead_code)]
    path: String,
}

fn infer_partition_label(workspace_root: &Path, file_path: &Path) -> String {
    if let Ok(rel) = file_path.strip_prefix(workspace_root) {
        let s = rel.to_string_lossy().replace('\\', "/");
        if let Some(rest) = s.strip_prefix("work/partitions/") {
            if let Some(part) = rest.split('/').next() {
                return part.to_ascii_lowercase();
            }
        }
        if s.starts_with("work/apex_extracted/") {
            return "apex".to_string();
        }
    }
    "unknown".to_string()
}

fn is_vendor_side(partition: &str) -> bool {
    matches!(partition, "vendor" | "odm" | "vendor_dlkm" | "odm_dlkm")
}

fn is_system_side(partition: &str) -> bool {
    matches!(partition, "system" | "system_ext" | "product")
}

fn is_elf_candidate(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else { return false };
    if !meta.is_file() || meta.len() < 52 || meta.len() > MAX_ELF_FILE_BYTES {
        return false;
    }
    let Ok(mut f) = File::open(path) else { return false };
    let mut magic = [0u8; 4];
    f.read_exact(&mut magic).is_ok() && magic == ELF_MAGIC
}

/// Audits ELF `DT_NEEDED`, 32/64-bit ABI parity, and VNDK/linker namespace boundaries across
/// extracted partitions (`work/partitions/`) and flattened APEX dirs (`work/apex_extracted/`).
pub fn audit_workspace_elf_deps(workspace_root: &Path) -> TsuResult<ElfAuditReport> {
    let rules = parse_linker_library_lists(workspace_root);
    let baseline_set: BTreeSet<&'static str> = BASELINE_BIONIC_ALLOWLIST.iter().copied().collect();

    let mut scan_roots: Vec<PathBuf> = Vec::new();
    let parts_dir = workspace_root.join("work/partitions");
    if parts_dir.is_dir() {
        scan_roots.push(parts_dir);
    }
    let apex_dir = workspace_root.join("work/apex_extracted");
    if apex_dir.is_dir() {
        scan_roots.push(apex_dir);
    }

    let mut elf_files: Vec<(PathBuf, String, ElfMetadata)> = Vec::new();
    let mut libs_32: BTreeMap<String, Vec<IndexedLib>> = BTreeMap::new();
    let mut libs_64: BTreeMap<String, Vec<IndexedLib>> = BTreeMap::new();
    let mut counts = ElfAuditCounts::default();
    let mut findings: Vec<ElfAuditFinding> = Vec::new();

    for root in &scan_roots {
        for entry in WalkDir::new(root).into_iter().filter_map(|e| e.ok()) {
            let p = entry.path();
            if !p.is_file() {
                continue;
            }
            if !is_elf_candidate(p) {
                continue;
            }
            if counts.scanned_binaries >= MAX_ELF_SCAN_FILES {
                counts.truncated = true;
                break;
            }
            counts.scanned_binaries += 1;

            let part = infer_partition_label(workspace_root, p);
            let display_p = clean_display_path(p);
            let Ok(bytes) = fs::read(p) else {
                counts.warning_other += 1;
                if findings.len() < MAX_AUDIT_FINDINGS {
                    findings.push(ElfAuditFinding {
                        severity: AuditSeverity::Warning,
                        kind: "unreadable_elf".to_string(),
                        binary_path: display_p,
                        binary_partition: part,
                        binary_abi: "unknown".to_string(),
                        dependency: String::new(),
                        detail: "Unable to read ELF file bytes.".to_string(),
                        remediation: "Check file permissions or re-extract the partition.".to_string(),
                    });
                }
                continue;
            };

            let Some(meta) = parse_elf_metadata(&bytes) else {
                counts.warning_other += 1;
                if findings.len() < MAX_AUDIT_FINDINGS {
                    findings.push(ElfAuditFinding {
                        severity: AuditSeverity::Warning,
                        kind: "unreadable_elf".to_string(),
                        binary_path: display_p,
                        binary_partition: part,
                        binary_abi: "unknown".to_string(),
                        dependency: String::new(),
                        detail: "ELF magic detected, but ELF header/program headers could not be parsed.".to_string(),
                        remediation: "Verify binary is not truncated or corrupted.".to_string(),
                    });
                }
                continue;
            };

            // Index .so libraries by both filename and DT_SONAME, bucketed by ABI
            let fname = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if fname.ends_with(".so") || meta.soname.is_some() {
                let target_map = match meta.abi {
                    ElfAbi::Elf32 => &mut libs_32,
                    ElfAbi::Elf64 => &mut libs_64,
                };
                let rec = IndexedLib {
                    partition: part.clone(),
                    path: display_p.clone(),
                };
                if fname.ends_with(".so") {
                    target_map.entry(fname.to_string()).or_default().push(rec.clone());
                }
                if let Some(ref sn) = meta.soname {
                    if sn != fname {
                        target_map.entry(sn.clone()).or_default().push(rec);
                    }
                }
            }

            elf_files.push((p.to_path_buf(), part, meta));
        }
    }

    counts.indexed_libraries_32 = libs_32.len();
    counts.indexed_libraries_64 = libs_64.len();

    // Evaluate dependencies across every scanned ELF binary
    for (path, part, meta) in &elf_files {
        let display_p = clean_display_path(path);
        let (same_abi_map, opp_abi_map, opp_abi_label) = match meta.abi {
            ElfAbi::Elf64 => (&libs_64, &libs_32, ElfAbi::Elf32.label()),
            ElfAbi::Elf32 => (&libs_32, &libs_64, ElfAbi::Elf64.label()),
        };

        for dep in &meta.needed {
            // 1. Check same-ABI library index
            if let Some(providers) = same_abi_map.get(dep) {
                // Check cross-partition VNDK/namespace boundary for vendor -> private system libs
                if is_vendor_side(part) {
                    let has_vendor_or_apex = providers
                        .iter()
                        .any(|pr| is_vendor_side(&pr.partition) || pr.partition == "apex");
                    let only_system = !has_vendor_or_apex
                        && providers.iter().all(|pr| is_system_side(&pr.partition));
                    let explicitly_private = rules.vndk_private.contains(dep);
                    let explicitly_allowed = rules.cross_boundary_allowed.contains(dep)
                        || baseline_set.contains(dep.as_str());

                    if only_system && (explicitly_private || !explicitly_allowed) {
                        counts.warning_vndk_boundary += 1;
                        if findings.len() < MAX_AUDIT_FINDINGS {
                            findings.push(ElfAuditFinding {
                                severity: AuditSeverity::Warning,
                                kind: "vndk_boundary".to_string(),
                                binary_path: display_p.clone(),
                                binary_partition: part.clone(),
                                binary_abi: meta.abi.label().to_string(),
                                dependency: dep.clone(),
                                detail: format!(
                                    "Vendor-side binary references system-private library '{dep}' (not listed in LLNDK/public/VNDK-SP rules)."
                                ),
                                remediation: format!(
                                    "Copy '{dep}' into vendor/lib{} or verify linker.config.txt / llndk.libraries.txt exposes it across the Treble vendor namespace.",
                                    if meta.abi == ElfAbi::Elf64 { "64" } else { "" }
                                ),
                            });
                        }
                    }
                }
                continue;
            }

            // 2. Check parsed linker/LLNDK/public allowlist first, then minimal baseline Bionic fallback
            if rules.cross_boundary_allowed.contains(dep) || baseline_set.contains(dep.as_str()) {
                continue;
            }

            // 3. Check opposite ABI -> CRITICAL ABI mismatch
            if opp_abi_map.contains_key(dep) {
                counts.critical_abi_mismatch += 1;
                if findings.len() < MAX_AUDIT_FINDINGS {
                    findings.push(ElfAuditFinding {
                        severity: AuditSeverity::Critical,
                        kind: "abi_mismatch".to_string(),
                        binary_path: display_p.clone(),
                        binary_partition: part.clone(),
                        binary_abi: meta.abi.label().to_string(),
                        dependency: dep.clone(),
                        detail: format!(
                            "{} binary requires '{dep}', which was only found as {opp_abi_label}.",
                            meta.abi.label()
                        ),
                        remediation: format!(
                            "Provide the matching {} build of '{dep}' in the target ABI library directory.",
                            meta.abi.label()
                        ),
                    });
                }
                continue;
            }

            // 4. Missing required shared library -> CRITICAL
            counts.critical_missing_so += 1;
            if findings.len() < MAX_AUDIT_FINDINGS {
                findings.push(ElfAuditFinding {
                    severity: AuditSeverity::Critical,
                    kind: "missing_so".to_string(),
                    binary_path: display_p.clone(),
                    binary_partition: part.clone(),
                    binary_abi: meta.abi.label().to_string(),
                    dependency: dep.clone(),
                    detail: format!(
                        "Required DT_NEEDED library '{dep}' ({}) not found in unpacked partitions, apex_extracted/, or LLNDK/public allowlists.",
                        meta.abi.label()
                    ),
                    remediation: format!(
                        "Port '{dep}' ({}) from donor/stock ROM into {}/lib{} or unpack the APEX providing it.",
                        meta.abi.label(),
                        part,
                        if meta.abi == ElfAbi::Elf64 { "64" } else { "" }
                    ),
                });
            }
        }
    }

    findings.sort_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.binary_path.cmp(&b.binary_path))
            .then_with(|| a.dependency.cmp(&b.dependency))
    });

    Ok(ElfAuditReport {
        workspace_root: clean_display_path(workspace_root),
        linker_config_files: rules.config_files,
        allowlisted_llndk_count: rules.cross_boundary_allowed.len(),
        counts,
        findings,
    })
}

pub fn audit_project_elf_deps(pm: &ProjectManager, slug: &str) -> TsuResult<ElfAuditReport> {
    validate_slug(slug)?;
    let project_dir = pm.project_dir(slug)?;
    if !project_dir.is_dir() {
        return Err(TsuError::ProjectNotFound(slug.to_string()));
    }
    audit_workspace_elf_deps(&project_dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    fn build_synthetic_elf64_stripped(
        soname: Option<&str>,
        needed: &[&str],
        runpath: Option<&str>,
    ) -> Vec<u8> {
        let mut strtab = vec![0u8];
        let mut add_str = |s: &str| -> u64 {
            let off = strtab.len() as u64;
            strtab.extend_from_slice(s.as_bytes());
            strtab.push(0);
            off
        };

        let mut dyn_entries: Vec<(i64, u64)> = Vec::new();
        for n in needed {
            let off = add_str(n);
            dyn_entries.push((1, off));
        }
        if let Some(sn) = soname {
            let off = add_str(sn);
            dyn_entries.push((14, off));
        }
        if let Some(rp) = runpath {
            let off = add_str(rp);
            dyn_entries.push((29, off));
        }

        let vaddr_base: u64 = 0x0040_0000;
        let dyn_off: u64 = 0x100;
        let str_off: u64 = 0x300;
        dyn_entries.push((5, vaddr_base + str_off));
        dyn_entries.push((10, strtab.len() as u64));
        dyn_entries.push((0, 0));

        let total_len = (str_off as usize) + strtab.len() + 64;
        let mut buf = vec![0u8; total_len];

        buf[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
        buf[4] = 2;
        buf[5] = 1;
        buf[6] = 1;
        buf[16..18].copy_from_slice(&3u16.to_le_bytes());
        buf[18..20].copy_from_slice(&183u16.to_le_bytes());
        buf[20..24].copy_from_slice(&1u32.to_le_bytes());
        buf[32..40].copy_from_slice(&64u64.to_le_bytes());
        buf[40..48].copy_from_slice(&0u64.to_le_bytes());
        buf[52..54].copy_from_slice(&64u16.to_le_bytes());
        buf[54..56].copy_from_slice(&56u16.to_le_bytes());
        buf[56..58].copy_from_slice(&2u16.to_le_bytes());
        buf[60..62].copy_from_slice(&0u16.to_le_bytes());

        let ph0 = 64;
        buf[ph0..ph0 + 4].copy_from_slice(&1u32.to_le_bytes());
        buf[ph0 + 4..ph0 + 8].copy_from_slice(&5u32.to_le_bytes());
        buf[ph0 + 8..ph0 + 16].copy_from_slice(&0u64.to_le_bytes());
        buf[ph0 + 16..ph0 + 24].copy_from_slice(&vaddr_base.to_le_bytes());
        buf[ph0 + 24..ph0 + 32].copy_from_slice(&vaddr_base.to_le_bytes());
        buf[ph0 + 32..ph0 + 40].copy_from_slice(&(total_len as u64).to_le_bytes());
        buf[ph0 + 40..ph0 + 48].copy_from_slice(&(total_len as u64).to_le_bytes());

        let ph1 = 64 + 56;
        let dyn_bytes = (dyn_entries.len() * 16) as u64;
        buf[ph1..ph1 + 4].copy_from_slice(&2u32.to_le_bytes());
        buf[ph1 + 4..ph1 + 8].copy_from_slice(&6u32.to_le_bytes());
        buf[ph1 + 8..ph1 + 16].copy_from_slice(&dyn_off.to_le_bytes());
        buf[ph1 + 16..ph1 + 24].copy_from_slice(&(vaddr_base + dyn_off).to_le_bytes());
        buf[ph1 + 32..ph1 + 40].copy_from_slice(&dyn_bytes.to_le_bytes());
        buf[ph1 + 40..ph1 + 48].copy_from_slice(&dyn_bytes.to_le_bytes());

        let mut cur = dyn_off as usize;
        for (tag, val) in dyn_entries {
            buf[cur..cur + 8].copy_from_slice(&tag.to_le_bytes());
            buf[cur + 8..cur + 16].copy_from_slice(&val.to_le_bytes());
            cur += 16;
        }
        buf[str_off as usize..str_off as usize + strtab.len()].copy_from_slice(&strtab);
        buf
    }

    fn build_synthetic_elf32_stripped(soname: Option<&str>, needed: &[&str]) -> Vec<u8> {
        let mut strtab = vec![0u8];
        let mut add_str = |s: &str| -> u32 {
            let off = strtab.len() as u32;
            strtab.extend_from_slice(s.as_bytes());
            strtab.push(0);
            off
        };
        let mut dyn_entries: Vec<(i32, u32)> = Vec::new();
        for n in needed {
            let off = add_str(n);
            dyn_entries.push((1, off));
        }
        if let Some(sn) = soname {
            let off = add_str(sn);
            dyn_entries.push((14, off));
        }

        let vaddr_base: u32 = 0x0001_0000;
        let dyn_off: u32 = 0x100;
        let str_off: u32 = 0x240;
        dyn_entries.push((5, vaddr_base + str_off));
        dyn_entries.push((10, strtab.len() as u32));
        dyn_entries.push((0, 0));

        let total_len = (str_off as usize) + strtab.len() + 64;
        let mut buf = vec![0u8; total_len];
        buf[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
        buf[4] = 1;
        buf[5] = 1;
        buf[6] = 1;
        buf[16..18].copy_from_slice(&3u16.to_le_bytes());
        buf[18..20].copy_from_slice(&40u16.to_le_bytes());
        buf[20..24].copy_from_slice(&1u32.to_le_bytes());
        buf[28..32].copy_from_slice(&52u32.to_le_bytes());
        buf[40..42].copy_from_slice(&52u16.to_le_bytes());
        buf[42..44].copy_from_slice(&32u16.to_le_bytes());
        buf[44..46].copy_from_slice(&2u16.to_le_bytes());

        let ph0 = 52;
        buf[ph0..ph0 + 4].copy_from_slice(&1u32.to_le_bytes());
        buf[ph0 + 4..ph0 + 8].copy_from_slice(&0u32.to_le_bytes());
        buf[ph0 + 8..ph0 + 12].copy_from_slice(&vaddr_base.to_le_bytes());
        buf[ph0 + 16..ph0 + 20].copy_from_slice(&(total_len as u32).to_le_bytes());
        buf[ph0 + 20..ph0 + 24].copy_from_slice(&(total_len as u32).to_le_bytes());

        let ph1 = 52 + 32;
        let dyn_bytes = (dyn_entries.len() * 8) as u32;
        buf[ph1..ph1 + 4].copy_from_slice(&2u32.to_le_bytes());
        buf[ph1 + 4..ph1 + 8].copy_from_slice(&dyn_off.to_le_bytes());
        buf[ph1 + 8..ph1 + 12].copy_from_slice(&(vaddr_base + dyn_off).to_le_bytes());
        buf[ph1 + 16..ph1 + 20].copy_from_slice(&dyn_bytes.to_le_bytes());
        buf[ph1 + 20..ph1 + 24].copy_from_slice(&dyn_bytes.to_le_bytes());

        let mut cur = dyn_off as usize;
        for (tag, val) in dyn_entries {
            buf[cur..cur + 4].copy_from_slice(&tag.to_le_bytes());
            buf[cur + 4..cur + 8].copy_from_slice(&val.to_le_bytes());
            cur += 8;
        }
        buf[str_off as usize..str_off as usize + strtab.len()].copy_from_slice(&strtab);
        buf
    }

    #[test]
    fn tdd_v140_parse_elf64_and_elf32_stripped_via_pt_load() {
        let e64 = build_synthetic_elf64_stripped(
            Some("libcam_hal.so"),
            &["libc.so", "libvendor_sensor.so"],
            Some("/vendor/lib64:/vendor/lib64/hw"),
        );
        let m64 = parse_elf_metadata(&e64).expect("expected valid ELF64");
        assert_eq!(m64.abi, ElfAbi::Elf64);
        assert_eq!(m64.machine, "EM_AARCH64");
        assert_eq!(m64.soname.as_deref(), Some("libcam_hal.so"));
        assert_eq!(m64.needed, vec!["libc.so", "libvendor_sensor.so"]);
        assert_eq!(m64.runpath, vec!["/vendor/lib64", "/vendor/lib64/hw"]);

        let e32 = build_synthetic_elf32_stripped(Some("liblegacy32.so"), &["libm.so"]);
        let m32 = parse_elf_metadata(&e32).expect("expected valid ELF32");
        assert_eq!(m32.abi, ElfAbi::Elf32);
        assert_eq!(m32.machine, "EM_ARM");
        assert_eq!(m32.soname.as_deref(), Some("liblegacy32.so"));
        assert_eq!(m32.needed, vec!["libm.so"]);
    }

    #[test]
    fn tdd_v140_audit_detects_missing_so_abi_mismatch_and_respects_llndk() {
        let dir = tempdir().unwrap();
        let parts = dir.path().join("work/partitions");
        let ven_bin = parts.join("vendor/bin");
        let ven_lib32 = parts.join("vendor/lib");
        let sys_lib64 = parts.join("system/lib64");
        let sys_etc = parts.join("system/etc");
        fs::create_dir_all(&ven_bin).unwrap();
        fs::create_dir_all(&ven_lib32).unwrap();
        fs::create_dir_all(&sys_lib64).unwrap();
        fs::create_dir_all(&sys_etc).unwrap();

        fs::write(sys_etc.join("llndk.libraries.txt"), "libllndk_ok.so\n").unwrap();
        fs::write(
            ven_bin.join("cam_hal"),
            build_synthetic_elf64_stripped(
                None,
                &[
                    "libmissing_cam.so",
                    "libwrong_abi.so",
                    "libllndk_ok.so",
                    "libpriv_sys.so",
                ],
                None,
            ),
        )
        .unwrap();
        fs::write(
            ven_lib32.join("libwrong_abi.so"),
            build_synthetic_elf32_stripped(Some("libwrong_abi.so"), &[]),
        )
        .unwrap();
        fs::write(
            sys_lib64.join("libpriv_sys.so"),
            build_synthetic_elf64_stripped(Some("libpriv_sys.so"), &[], None),
        )
        .unwrap();

        let report = audit_workspace_elf_deps(dir.path()).unwrap();
        assert_eq!(report.counts.critical_missing_so, 1);
        assert_eq!(report.counts.critical_abi_mismatch, 1);
        assert_eq!(report.counts.warning_vndk_boundary, 1);
        assert!(report
            .findings
            .iter()
            .any(|f| f.kind == "missing_so" && f.dependency == "libmissing_cam.so"));
        assert!(report
            .findings
            .iter()
            .any(|f| f.kind == "abi_mismatch" && f.dependency == "libwrong_abi.so"));
        assert!(report
            .findings
            .iter()
            .any(|f| f.kind == "vndk_boundary" && f.dependency == "libpriv_sys.so"));
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.dependency == "libllndk_ok.so"),
            "LLNDK-listed lib should not be flagged"
        );
    }
}

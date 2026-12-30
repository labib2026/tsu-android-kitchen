use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

use crate::error::{TsuError, TsuResult};

const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
const ELFCLASS32: u8 = 1;
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;

const EM_386: u16 = 3;
const EM_ARM: u16 = 40;
const EM_X86_64: u16 = 62;
const EM_AARCH64: u16 = 183;

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;

const DT_NULL: i64 = 0;
const DT_NEEDED: i64 = 1;
const DT_STRTAB: i64 = 5;
const DT_STRSZ: i64 = 10;
const DT_SONAME: i64 = 14;

const MAX_ELF_FILE_BYTES: u64 = 128 * 1024 * 1024;
const MAX_SUMMARY_ENTRIES: usize = 50;

const ASSUMED_RUNTIME_LIBS: [&str; 5] = [
    "libc.so",
    "libdl.so",
    "libm.so",
    "ld-android.so",
    "libdl_android.so",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ElfClass {
    #[serde(rename = "ELFCLASS32")]
    Elf32,
    #[serde(rename = "ELFCLASS64")]
    Elf64,
}

impl ElfClass {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Elf32 => "ELFCLASS32",
            Self::Elf64 => "ELFCLASS64",
        }
    }

    pub fn bitness(&self) -> &'static str {
        match self {
            Self::Elf32 => "32-bit",
            Self::Elf64 => "64-bit",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParsedElf {
    pub elf_class: ElfClass,
    pub machine: String,
    pub soname: Option<String>,
    pub needed: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MissingDep {
    pub binary: String,
    pub needed: String,
    pub bitness: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BitnessMismatch {
    pub binary: String,
    pub needed: String,
    pub expected_class: String,
    pub found_class: String,
    pub found_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssumedRuntimeDep {
    pub binary: String,
    pub needed: String,
    pub bitness: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApexProvidedDep {
    pub binary: String,
    pub needed: String,
    pub bitness: String,
    pub apex_source: String,
    pub classification: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ElfFileSummary {
    pub binary: String,
    pub soname: Option<String>,
    pub elf_class: String,
    pub machine: String,
    pub needed: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ElfDepsReport {
    pub target_path: String,
    pub search_dirs: Vec<String>,
    pub scanned_count: usize,
    pub ok_count: usize,
    pub missing_count: usize,
    pub mismatch_count: usize,
    pub assumed_runtime_count: usize,
    #[serde(default)]
    pub apex_provided_count: usize,
    pub skipped_non_elf: usize,
    pub missing: Vec<MissingDep>,
    pub mismatches: Vec<BitnessMismatch>,
    pub assumed_runtime: Vec<AssumedRuntimeDep>,
    #[serde(default)]
    pub apex_provided: Vec<ApexProvidedDep>,
    pub sample_binaries: Vec<ElfFileSummary>,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Copy)]
struct LoadSeg {
    vaddr: u64,
    filesz: u64,
    offset: u64,
}

fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    let s = buf.get(off..off + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let s = buf.get(off..off + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_i32_le(buf: &[u8], off: usize) -> Option<i32> {
    let s = buf.get(off..off + 4)?;
    Some(i32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_le(buf: &[u8], off: usize) -> Option<u64> {
    let s = buf.get(off..off + 8)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn read_i64_le(buf: &[u8], off: usize) -> Option<i64> {
    let s = buf.get(off..off + 8)?;
    Some(i64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn machine_name(e_machine: u16) -> String {
    match e_machine {
        EM_ARM => "EM_ARM".to_string(),
        EM_AARCH64 => "EM_AARCH64".to_string(),
        EM_386 => "EM_386".to_string(),
        EM_X86_64 => "EM_X86_64".to_string(),
        other => format!("EM_{other}"),
    }
}

fn vaddr_to_offset(loads: &[LoadSeg], vaddr: u64, buf_len: usize) -> Option<usize> {
    for seg in loads {
        if vaddr >= seg.vaddr && vaddr < seg.vaddr.saturating_add(seg.filesz) {
            let off = seg.offset.saturating_add(vaddr - seg.vaddr) as usize;
            if off < buf_len {
                return Some(off);
            }
        }
    }
    if loads.is_empty() && (vaddr as usize) < buf_len {
        return Some(vaddr as usize);
    }
    None
}

fn read_strtab_entry(buf: &[u8], strtab_off: usize, strsz: usize, name_off: u64) -> Option<String> {
    let rel = name_off as usize;
    let limit = if strsz > 0 {
        strtab_off.saturating_add(strsz).min(buf.len())
    } else {
        buf.len()
    };
    let start = strtab_off.checked_add(rel)?;
    if start >= limit {
        return None;
    }
    let slice = &buf[start..limit];
    let nul = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    if nul == 0 {
        return None;
    }
    Some(String::from_utf8_lossy(&slice[..nul]).to_string())
}

/// Parses a little-endian ELF32 or ELF64 byte slice and extracts `DT_NEEDED` and `DT_SONAME`.
/// Returns `Ok(None)` if the buffer is not a little-endian ELF32/ELF64 file.
pub fn parse_elf_bytes(buf: &[u8]) -> Option<ParsedElf> {
    if buf.len() < 52 || buf[0..4] != ELF_MAGIC || buf[5] != ELFDATA2LSB {
        return None;
    }
    let elf_class = match buf[4] {
        ELFCLASS32 => ElfClass::Elf32,
        ELFCLASS64 => ElfClass::Elf64,
        _ => return None,
    };
    let e_machine = read_u16_le(buf, 18)?;

    let (phoff, phentsize, phnum) = match elf_class {
        ElfClass::Elf32 => (
            read_u32_le(buf, 28)? as u64,
            read_u16_le(buf, 42)? as usize,
            read_u16_le(buf, 44)? as usize,
        ),
        ElfClass::Elf64 => {
            if buf.len() < 64 {
                return None;
            }
            (
                read_u64_le(buf, 32)?,
                read_u16_le(buf, 54)? as usize,
                read_u16_le(buf, 56)? as usize,
            )
        }
    };

    let mut loads = Vec::new();
    let mut dynamic_range: Option<(usize, usize)> = None;

    for i in 0..phnum {
        let entry_off = (phoff as usize).checked_add(i.checked_mul(phentsize)?)?;
        let p_type = read_u32_le(buf, entry_off)?;
        match elf_class {
            ElfClass::Elf32 => {
                if phentsize < 32 || entry_off + 32 > buf.len() {
                    break;
                }
                let p_offset = read_u32_le(buf, entry_off + 4)? as u64;
                let p_vaddr = read_u32_le(buf, entry_off + 8)? as u64;
                let p_filesz = read_u32_le(buf, entry_off + 16)? as u64;
                if p_type == PT_LOAD {
                    loads.push(LoadSeg {
                        vaddr: p_vaddr,
                        filesz: p_filesz,
                        offset: p_offset,
                    });
                } else if p_type == PT_DYNAMIC {
                    let start = (p_offset as usize).min(buf.len());
                    let end = start.saturating_add(p_filesz as usize).min(buf.len());
                    dynamic_range = Some((start, end));
                }
            }
            ElfClass::Elf64 => {
                if phentsize < 56 || entry_off + 56 > buf.len() {
                    break;
                }
                let p_offset = read_u64_le(buf, entry_off + 8)?;
                let p_vaddr = read_u64_le(buf, entry_off + 16)?;
                let p_filesz = read_u64_le(buf, entry_off + 32)?;
                if p_type == PT_LOAD {
                    loads.push(LoadSeg {
                        vaddr: p_vaddr,
                        filesz: p_filesz,
                        offset: p_offset,
                    });
                } else if p_type == PT_DYNAMIC {
                    let start = (p_offset as usize).min(buf.len());
                    let end = start.saturating_add(p_filesz as usize).min(buf.len());
                    dynamic_range = Some((start, end));
                }
            }
        }
    }

    let mut needed_offsets = Vec::new();
    let mut soname_offset: Option<u64> = None;
    let mut strtab_addr: Option<u64> = None;
    let mut strsz: usize = 0;

    if let Some((dyn_start, dyn_end)) = dynamic_range {
        let step = if elf_class == ElfClass::Elf32 { 8 } else { 16 };
        let mut pos = dyn_start;
        while pos + step <= dyn_end {
            let (tag, val) = match elf_class {
                ElfClass::Elf32 => (
                    read_i32_le(buf, pos)? as i64,
                    read_u32_le(buf, pos + 4)? as u64,
                ),
                ElfClass::Elf64 => (read_i64_le(buf, pos)?, read_u64_le(buf, pos + 8)?),
            };
            pos += step;
            match tag {
                DT_NULL => break,
                DT_NEEDED => needed_offsets.push(val),
                DT_SONAME => soname_offset = Some(val),
                DT_STRTAB => strtab_addr = Some(val),
                DT_STRSZ => strsz = val as usize,
                _ => {}
            }
        }
    }

    let (soname, needed) = if let Some(addr) = strtab_addr {
        if let Some(strtab_off) = vaddr_to_offset(&loads, addr, buf.len()) {
            let sn = soname_offset.and_then(|o| read_strtab_entry(buf, strtab_off, strsz, o));
            let nd = needed_offsets
                .into_iter()
                .filter_map(|o| read_strtab_entry(buf, strtab_off, strsz, o))
                .collect();
            (sn, nd)
        } else {
            (None, Vec::new())
        }
    } else {
        (None, Vec::new())
    };

    Some(ParsedElf {
        elf_class,
        machine: machine_name(e_machine),
        soname,
        needed,
    })
}

fn read_elf_file(path: &Path) -> Option<ParsedElf> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() < 52 || meta.len() > MAX_ELF_FILE_BYTES {
        return None;
    }
    let mut file = File::open(path).ok()?;
    let mut magic = [0u8; 4];
    file.read_exact(&mut magic).ok()?;
    if magic != ELF_MAGIC {
        return None;
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    buf.extend_from_slice(&magic);
    file.read_to_end(&mut buf).ok()?;
    parse_elf_bytes(&buf)
}

fn read_elf_class_fast(path: &Path) -> Option<ElfClass> {
    let mut file = File::open(path).ok()?;
    let mut ident = [0u8; 6];
    file.read_exact(&mut ident).ok()?;
    if ident[0..4] != ELF_MAGIC || ident[5] != ELFDATA2LSB {
        return None;
    }
    match ident[4] {
        ELFCLASS32 => Some(ElfClass::Elf32),
        ELFCLASS64 => Some(ElfClass::Elf64),
        _ => None,
    }
}

fn collect_lib_subdirs(base: &Path, sub: &str, out: &mut BTreeSet<PathBuf>) {
    let root = base.join(sub);
    if !root.is_dir() {
        return;
    }
    out.insert(root.clone());
    if let Ok(rd) = fs::read_dir(&root) {
        for e in rd.filter_map(|e| e.ok()) {
            let p = e.path();
            if p.is_dir() {
                let name = e.file_name().to_string_lossy().to_ascii_lowercase();
                if name.starts_with("vndk") || name == "hw" || name == "egl" || name == "arm" || name == "arm64" {
                    out.insert(p);
                }
            }
        }
    }
}

fn auto_derive_search_dirs(target: &Path) -> Vec<PathBuf> {
    let mut dirs = BTreeSet::new();
    let start_dir = if target.is_dir() {
        target.to_path_buf()
    } else {
        target.parent().map(Path::to_path_buf).unwrap_or_default()
    };
    if start_dir.is_dir() {
        dirs.insert(start_dir.clone());
    }

    // Walk up to 5 ancestors to find ROM / partition roots containing lib/lib64 trees
    let mut cur = Some(start_dir.as_path());
    for _ in 0..5 {
        let Some(dir) = cur else { break };
        for prefix in ["", "system", "system/system", "vendor", "product", "system_ext"] {
            let base = if prefix.is_empty() {
                dir.to_path_buf()
            } else {
                dir.join(prefix)
            };
            collect_lib_subdirs(&base, "lib", &mut dirs);
            collect_lib_subdirs(&base, "lib64", &mut dirs);
        }
        cur = dir.parent();
    }

    dirs.into_iter().collect()
}

/// Known public/exported shared libraries provided by standard Android APEX modules.
/// Only activated when the corresponding `.apex` / `*_compressed.apex` / flattened APEX directory
/// is actually discovered in the scanned ROM tree.
const KNOWN_APEX_EXPORTS: &[(&[&str], &[&str])] = &[
    (
        &["com.android.art", "com.google.android.art"],
        &[
            "libnativeloader.so",
            "libsigchain.so",
            "libnativehelper.so",
            "libart.so",
            "libartbase.so",
            "libartpalette.so",
            "libdexfile.so",
            "libopenjdk.so",
            "libopenjdkjvm.so",
            "libopenjdkjvmti.so",
            "libnativebridge.so",
        ],
    ),
    (
        &["com.android.adbd", "com.google.android.adbd"],
        &[
            "libadb_pairing_server.so",
            "libadb_pairing_connection.so",
            "libadb_pairing_auth.so",
            "libadbconnection_client.so",
            "libadbconnection_server.so",
        ],
    ),
    (
        &["com.android.os.statsd", "com.google.android.os.statsd"],
        &["libstatspull.so", "libstatssocket.so"],
    ),
    (
        &["com.android.i18n", "com.google.android.i18n"],
        &["libandroidicu.so", "libicui18n.so", "libicuuc.so", "libicu.so"],
    ),
    (
        &["com.android.conscrypt", "com.google.android.conscrypt"],
        &["libcrypto.so", "libssl.so", "libjavacrypto.so"],
    ),
    (
        &["com.android.runtime"],
        &["libc.so", "libdl.so", "libm.so", "libdl_android.so", "ld-android.so"],
    ),
    (
        &["com.android.neuralnetworks", "com.google.android.neuralnetworks"],
        &["libneuralnetworks.so"],
    ),
    (
        &["com.android.resolv", "com.google.android.resolv"],
        &["libnetd_resolv.so"],
    ),
    (
        &["com.android.tethering", "com.google.android.tethering"],
        &["libframework-connectivity-jni.so", "libservice-connectivity.so"],
    ),
    (
        &["com.android.media", "com.google.android.media"],
        &["libmediandk.so", "libmedia_jni.so"],
    ),
];

fn collect_apex_dirs(target: &Path, search_dirs: &[PathBuf]) -> Vec<PathBuf> {
    let mut apex_dirs = BTreeSet::new();
    let mut roots: Vec<PathBuf> = search_dirs.to_vec();
    if target.is_dir() {
        roots.push(target.to_path_buf());
    } else if let Some(p) = target.parent() {
        roots.push(p.to_path_buf());
    }

    for root in roots {
        let mut cur = Some(root.as_path());
        for _ in 0..4 {
            let Some(dir) = cur else { break };
            for sub in [
                "apex",
                "system/apex",
                "system/system/apex",
                "system_ext/apex",
                "product/apex",
                "vendor/apex",
            ] {
                let candidate = dir.join(sub);
                if candidate.is_dir() {
                    apex_dirs.insert(candidate);
                }
            }
            cur = dir.parent();
        }
    }
    apex_dirs.into_iter().collect()
}

fn index_zip_so_entries(zip_path: &Path, apex_label: &str, out: &mut BTreeMap<String, String>) {
    let Ok(file) = File::open(zip_path) else {
        return;
    };
    let Ok(mut archive) = zip::ZipArchive::new(file) else {
        return;
    };
    for i in 0..archive.len() {
        let Ok(entry) = archive.by_index_raw(i) else {
            continue;
        };
        let name = entry.name();
        if let Some(leaf) = name.rsplit('/').next() {
            if leaf.ends_with(".so") && !leaf.is_empty() {
                out.entry(leaf.to_string())
                    .or_insert_with(|| apex_label.to_string());
            }
        }
    }
}

fn index_apex_libraries(target: &Path, search_dirs: &[PathBuf]) -> BTreeMap<String, String> {
    let mut apex_libs: BTreeMap<String, String> = BTreeMap::new();
    let apex_dirs = collect_apex_dirs(target, search_dirs);

    for adir in apex_dirs {
        let Ok(rd) = fs::read_dir(&adir) else {
            continue;
        };
        for entry in rd.filter_map(|e| e.ok()) {
            let p = entry.path();
            let fname = entry.file_name().to_string_lossy().to_string();
            let lower = fname.to_ascii_lowercase();
            let apex_label = p.display().to_string();

            if p.is_dir() {
                // Flattened APEX directory: index any lib/ or lib64/ .so files directly
                for sub in ["lib", "lib64"] {
                    let ldir = p.join(sub);
                    if !ldir.is_dir() {
                        continue;
                    }
                    for le in WalkDir::new(&ldir).max_depth(2).into_iter().filter_map(|e| e.ok()) {
                        if le.path().is_file() {
                            if let Some(n) = le.path().file_name().and_then(|s| s.to_str()) {
                                if n.ends_with(".so") {
                                    apex_libs
                                        .entry(n.to_string())
                                        .or_insert_with(|| apex_label.clone());
                                }
                            }
                        }
                    }
                }
            } else if lower.ends_with(".apex") || lower.ends_with(".capex") {
                // Index any direct .so entries in the .apex / _compressed.apex ZIP container
                index_zip_so_entries(&p, &apex_label, &mut apex_libs);
            } else {
                continue;
            }

            // Register canonical exported libraries for matched APEX modules actually present
            for (prefixes, exported_libs) in KNOWN_APEX_EXPORTS {
                if prefixes.iter().any(|pref| lower.starts_with(pref)) {
                    for lib in *exported_libs {
                        apex_libs
                            .entry((*lib).to_string())
                            .or_insert_with(|| apex_label.clone());
                    }
                }
            }
        }
    }

    apex_libs
}

/// Pure-Rust, read-only ELF `DT_NEEDED` dependency checker (APEX-aware).
pub fn check_elf_deps(
    target_path: &Path,
    search_dirs_override: Option<&[PathBuf]>,
) -> TsuResult<ElfDepsReport> {
    if !target_path.exists() {
        return Err(TsuError::InvalidArgument(format!(
            "Target path does not exist: {}",
            target_path.display()
        )));
    }

    let search_dirs: Vec<PathBuf> = match search_dirs_override {
        Some(list) if !list.is_empty() => {
            let mut seen = BTreeSet::new();
            list.iter()
                .filter(|d| d.is_dir() && seen.insert((*d).clone()))
                .cloned()
                .collect()
        }
        _ => auto_derive_search_dirs(target_path),
    };

    // Index available libraries by (filename -> Vec<(ElfClass, PathBuf)>)
    let mut lib_index: BTreeMap<String, Vec<(ElfClass, PathBuf)>> = BTreeMap::new();
    for dir in &search_dirs {
        for entry in WalkDir::new(dir).max_depth(2).into_iter().filter_map(|e| e.ok()) {
            let p = entry.path();
            if !p.is_file() {
                continue;
            }
            let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if let Some(cls) = read_elf_class_fast(p) {
                lib_index
                    .entry(fname.to_string())
                    .or_default()
                    .push((cls, p.to_path_buf()));
            }
        }
    }

    // Index APEX-provided libraries discovered under system/apex, system_ext/apex, etc.
    let apex_lib_index = index_apex_libraries(target_path, &search_dirs);

    // Collect target files to scan
    let targets: Vec<PathBuf> = if target_path.is_file() {
        vec![target_path.to_path_buf()]
    } else {
        WalkDir::new(target_path)
            .into_iter()
            .filter_map(|e| e.ok())
            .filter(|e| e.path().is_file())
            .map(|e| e.path().to_path_buf())
            .collect()
    };

    let mut scanned_count = 0usize;
    let mut ok_count = 0usize;
    let mut skipped_non_elf = 0usize;
    let mut missing = Vec::new();
    let mut mismatches = Vec::new();
    let mut assumed_runtime = Vec::new();
    let mut apex_provided = Vec::new();
    let mut sample_binaries = Vec::new();
    let mut has_libc_in_search = lib_index.contains_key("libc.so");

    for file in targets {
        let Some(parsed) = read_elf_file(&file) else {
            skipped_non_elf += 1;
            continue;
        };
        scanned_count += 1;
        let bin_str = file.display().to_string();

        // Also index by DT_SONAME if present
        if let Some(ref sn) = parsed.soname {
            let entry = lib_index.entry(sn.clone()).or_default();
            if !entry.iter().any(|(c, p)| *c == parsed.elf_class && p == &file) {
                entry.push((parsed.elf_class, file.clone()));
            }
            if sn == "libc.so" {
                has_libc_in_search = true;
            }
        }

        if sample_binaries.len() < MAX_SUMMARY_ENTRIES {
            sample_binaries.push(ElfFileSummary {
                binary: bin_str.clone(),
                soname: parsed.soname.clone(),
                elf_class: parsed.elf_class.as_str().to_string(),
                machine: parsed.machine.clone(),
                needed: parsed.needed.clone(),
            });
        }

        let mut binary_ok = true;
        for dep in &parsed.needed {
            if let Some(cands) = lib_index.get(dep) {
                if cands.iter().any(|(c, _)| *c == parsed.elf_class) {
                    continue;
                }
                if let Some((wrong_class, wrong_path)) = cands.first() {
                    binary_ok = false;
                    mismatches.push(BitnessMismatch {
                        binary: bin_str.clone(),
                        needed: dep.clone(),
                        expected_class: parsed.elf_class.as_str().to_string(),
                        found_class: wrong_class.as_str().to_string(),
                        found_path: wrong_path.display().to_string(),
                    });
                    continue;
                }
            }

            if let Some(apex_src) = apex_lib_index.get(dep) {
                apex_provided.push(ApexProvidedDep {
                    binary: bin_str.clone(),
                    needed: dep.clone(),
                    bitness: parsed.elf_class.bitness().to_string(),
                    apex_source: apex_src.clone(),
                    classification: "[APEX_PROVIDED]".to_string(),
                });
                continue;
            }

            if ASSUMED_RUNTIME_LIBS.contains(&dep.as_str()) {
                assumed_runtime.push(AssumedRuntimeDep {
                    binary: bin_str.clone(),
                    needed: dep.clone(),
                    bitness: parsed.elf_class.bitness().to_string(),
                });
                continue;
            }

            binary_ok = false;
            missing.push(MissingDep {
                binary: bin_str.clone(),
                needed: dep.clone(),
                bitness: parsed.elf_class.bitness().to_string(),
                reason: "Not found in search_dirs".to_string(),
            });
        }

        if binary_ok {
            ok_count += 1;
        }
    }

    let note = if !has_libc_in_search && (!missing.is_empty() || !assumed_runtime.is_empty()) {
        Some(
            "Partial library set detected (libc.so not found in search_dirs — e.g. Magisk overlay or standalone vendor dir). Pass full system/lib(64) and vendor/lib(64) in search_dirs to eliminate false missing hits."
                .to_string(),
        )
    } else {
        None
    };

    Ok(ElfDepsReport {
        target_path: target_path.display().to_string(),
        search_dirs: search_dirs.iter().map(|p| p.display().to_string()).collect(),
        scanned_count,
        ok_count,
        missing_count: missing.len(),
        mismatch_count: mismatches.len(),
        assumed_runtime_count: assumed_runtime.len(),
        apex_provided_count: apex_provided.len(),
        skipped_non_elf,
        missing,
        mismatches,
        assumed_runtime,
        apex_provided,
        sample_binaries,
        note,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn build_strtab(strings: &[&str]) -> (Vec<u8>, Vec<usize>) {
        let mut tab = vec![0u8]; // index 0 = empty string
        let mut offs = Vec::new();
        for s in strings {
            offs.push(tab.len());
            tab.extend_from_slice(s.as_bytes());
            tab.push(0);
        }
        (tab, offs)
    }

    fn make_elf32(e_machine: u16, soname: Option<&str>, needed: &[&str]) -> Vec<u8> {
        let mut strs = Vec::new();
        if let Some(sn) = soname {
            strs.push(sn);
        }
        strs.extend_from_slice(needed);
        let (strtab, offs) = build_strtab(&strs);

        let ehdr_size = 52usize;
        let phdr_size = 32usize;
        let phnum = 2usize; // PT_LOAD + PT_DYNAMIC
        let dyn_off = ehdr_size + phdr_size * phnum;
        let dyn_count = needed.len() + usize::from(soname.is_some()) + 3; // STRTAB, STRSZ, NULL
        let dyn_size = dyn_count * 8;
        let strtab_off = dyn_off + dyn_size;
        let total = strtab_off + strtab.len();
        let strtab_vaddr = 0x1000u32 + strtab_off as u32;

        let mut buf = vec![0u8; total];
        buf[0..4].copy_from_slice(&ELF_MAGIC);
        buf[4] = ELFCLASS32;
        buf[5] = ELFDATA2LSB;
        buf[6] = 1;
        buf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        buf[18..20].copy_from_slice(&e_machine.to_le_bytes());
        buf[20..24].copy_from_slice(&1u32.to_le_bytes());
        buf[28..32].copy_from_slice(&(ehdr_size as u32).to_le_bytes()); // e_phoff
        buf[40..42].copy_from_slice(&(ehdr_size as u16).to_le_bytes());
        buf[42..44].copy_from_slice(&(phdr_size as u16).to_le_bytes());
        buf[44..46].copy_from_slice(&(phnum as u16).to_le_bytes());

        // PT_LOAD covering full file mapped at 0x1000
        let p0 = ehdr_size;
        buf[p0..p0 + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        buf[p0 + 4..p0 + 8].copy_from_slice(&0u32.to_le_bytes());
        buf[p0 + 8..p0 + 12].copy_from_slice(&0x1000u32.to_le_bytes());
        buf[p0 + 16..p0 + 20].copy_from_slice(&(total as u32).to_le_bytes());
        buf[p0 + 20..p0 + 24].copy_from_slice(&(total as u32).to_le_bytes());

        // PT_DYNAMIC
        let p1 = ehdr_size + phdr_size;
        buf[p1..p1 + 4].copy_from_slice(&PT_DYNAMIC.to_le_bytes());
        buf[p1 + 4..p1 + 8].copy_from_slice(&(dyn_off as u32).to_le_bytes());
        buf[p1 + 8..p1 + 12].copy_from_slice(&(0x1000u32 + dyn_off as u32).to_le_bytes());
        buf[p1 + 16..p1 + 20].copy_from_slice(&(dyn_size as u32).to_le_bytes());
        buf[p1 + 20..p1 + 24].copy_from_slice(&(dyn_size as u32).to_le_bytes());

        let mut d = dyn_off;
        let mut push_dyn = |tag: i32, val: u32| {
            buf[d..d + 4].copy_from_slice(&tag.to_le_bytes());
            buf[d + 4..d + 8].copy_from_slice(&val.to_le_bytes());
            d += 8;
        };
        let mut oi = 0usize;
        if soname.is_some() {
            push_dyn(DT_SONAME as i32, offs[oi] as u32);
            oi += 1;
        }
        for _ in needed {
            push_dyn(DT_NEEDED as i32, offs[oi] as u32);
            oi += 1;
        }
        push_dyn(DT_STRTAB as i32, strtab_vaddr);
        push_dyn(DT_STRSZ as i32, strtab.len() as u32);
        push_dyn(DT_NULL as i32, 0);

        buf[strtab_off..].copy_from_slice(&strtab);
        buf
    }

    fn make_elf64(e_machine: u16, soname: Option<&str>, needed: &[&str]) -> Vec<u8> {
        let mut strs = Vec::new();
        if let Some(sn) = soname {
            strs.push(sn);
        }
        strs.extend_from_slice(needed);
        let (strtab, offs) = build_strtab(&strs);

        let ehdr_size = 64usize;
        let phdr_size = 56usize;
        let phnum = 2usize;
        let dyn_off = ehdr_size + phdr_size * phnum;
        let dyn_count = needed.len() + usize::from(soname.is_some()) + 3;
        let dyn_size = dyn_count * 16;
        let strtab_off = dyn_off + dyn_size;
        let total = strtab_off + strtab.len();
        let strtab_vaddr = 0x2000u64 + strtab_off as u64;

        let mut buf = vec![0u8; total];
        buf[0..4].copy_from_slice(&ELF_MAGIC);
        buf[4] = ELFCLASS64;
        buf[5] = ELFDATA2LSB;
        buf[6] = 1;
        buf[16..18].copy_from_slice(&3u16.to_le_bytes());
        buf[18..20].copy_from_slice(&e_machine.to_le_bytes());
        buf[20..24].copy_from_slice(&1u32.to_le_bytes());
        buf[32..40].copy_from_slice(&(ehdr_size as u64).to_le_bytes()); // e_phoff
        buf[52..54].copy_from_slice(&(ehdr_size as u16).to_le_bytes());
        buf[54..56].copy_from_slice(&(phdr_size as u16).to_le_bytes());
        buf[56..58].copy_from_slice(&(phnum as u16).to_le_bytes());

        // PT_LOAD
        let p0 = ehdr_size;
        buf[p0..p0 + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        buf[p0 + 8..p0 + 16].copy_from_slice(&0u64.to_le_bytes());
        buf[p0 + 16..p0 + 24].copy_from_slice(&0x2000u64.to_le_bytes());
        buf[p0 + 32..p0 + 40].copy_from_slice(&(total as u64).to_le_bytes());
        buf[p0 + 40..p0 + 48].copy_from_slice(&(total as u64).to_le_bytes());

        // PT_DYNAMIC
        let p1 = ehdr_size + phdr_size;
        buf[p1..p1 + 4].copy_from_slice(&PT_DYNAMIC.to_le_bytes());
        buf[p1 + 8..p1 + 16].copy_from_slice(&(dyn_off as u64).to_le_bytes());
        buf[p1 + 16..p1 + 24].copy_from_slice(&(0x2000u64 + dyn_off as u64).to_le_bytes());
        buf[p1 + 32..p1 + 40].copy_from_slice(&(dyn_size as u64).to_le_bytes());
        buf[p1 + 40..p1 + 48].copy_from_slice(&(dyn_size as u64).to_le_bytes());

        let mut d = dyn_off;
        let mut push_dyn = |tag: i64, val: u64| {
            buf[d..d + 8].copy_from_slice(&tag.to_le_bytes());
            buf[d + 8..d + 16].copy_from_slice(&val.to_le_bytes());
            d += 16;
        };
        let mut oi = 0usize;
        if soname.is_some() {
            push_dyn(DT_SONAME, offs[oi] as u64);
            oi += 1;
        }
        for _ in needed {
            push_dyn(DT_NEEDED, offs[oi] as u64);
            oi += 1;
        }
        push_dyn(DT_STRTAB, strtab_vaddr);
        push_dyn(DT_STRSZ, strtab.len() as u64);
        push_dyn(DT_NULL, 0);

        buf[strtab_off..].copy_from_slice(&strtab);
        buf
    }

    #[test]
    fn parses_elf32_and_elf64_dt_needed_and_soname() {
        let e32 = parse_elf_bytes(&make_elf32(
            EM_ARM,
            Some("libcam32.so"),
            &["libc.so", "libfoo.so"],
        ))
        .unwrap();
        assert_eq!(e32.elf_class, ElfClass::Elf32);
        assert_eq!(e32.machine, "EM_ARM");
        assert_eq!(e32.soname.as_deref(), Some("libcam32.so"));
        assert_eq!(e32.needed, vec!["libc.so", "libfoo.so"]);

        let e64 = parse_elf_bytes(&make_elf64(
            EM_AARCH64,
            Some("libcam64.so"),
            &["libdl.so", "libbar.so"],
        ))
        .unwrap();
        assert_eq!(e64.elf_class, ElfClass::Elf64);
        assert_eq!(e64.machine, "EM_AARCH64");
        assert_eq!(e64.soname.as_deref(), Some("libcam64.so"));
        assert_eq!(e64.needed, vec!["libdl.so", "libbar.so"]);
    }

    #[test]
    fn detects_missing_bitness_mismatch_and_assumed_runtime() {
        let tmp = tempdir().unwrap();
        let sys_lib = tmp.path().join("system/lib");
        let ven_lib = tmp.path().join("vendor/lib");
        fs::create_dir_all(&sys_lib).unwrap();
        fs::create_dir_all(&ven_lib).unwrap();

        // Target 32-bit lib depending on:
        // - libc.so (not in search_dirs -> assumed_runtime)
        // - libok.so (32-bit present -> OK)
        // - libmissing.so (absent -> missing)
        // - libwrong.so (only 64-bit present -> mismatch)
        fs::write(
            ven_lib.join("libhero.so"),
            make_elf32(
                EM_ARM,
                Some("libhero.so"),
                &["libc.so", "libok.so", "libmissing.so", "libwrong.so"],
            ),
        )
        .unwrap();
        fs::write(
            sys_lib.join("libok.so"),
            make_elf32(EM_ARM, Some("libok.so"), &[]),
        )
        .unwrap();
        fs::write(
            sys_lib.join("libwrong.so"),
            make_elf64(EM_AARCH64, Some("libwrong.so"), &[]),
        )
        .unwrap();

        let rep = check_elf_deps(
            &ven_lib.join("libhero.so"),
            Some(&[sys_lib.clone(), ven_lib.clone()]),
        )
        .unwrap();

        assert_eq!(rep.scanned_count, 1);
        assert_eq!(rep.ok_count, 0);
        assert_eq!(rep.missing_count, 1);
        assert_eq!(rep.missing[0].needed, "libmissing.so");
        assert_eq!(rep.missing[0].bitness, "32-bit");
        assert_eq!(rep.mismatch_count, 1);
        assert_eq!(rep.mismatches[0].needed, "libwrong.so");
        assert_eq!(rep.mismatches[0].expected_class, "ELFCLASS32");
        assert_eq!(rep.mismatches[0].found_class, "ELFCLASS64");
        assert_eq!(rep.assumed_runtime_count, 1);
        assert_eq!(rep.assumed_runtime[0].needed, "libc.so");
        assert!(rep.note.is_some());
    }

    #[test]
    fn classifies_apex_provided_libs_separately_from_real_missing_libs() {
        use std::io::Write;

        let tmp = tempdir().unwrap();
        let sys_lib64 = tmp.path().join("system/system/lib64");
        let sys_apex = tmp.path().join("system/system/apex");
        fs::create_dir_all(&sys_lib64).unwrap();
        fs::create_dir_all(&sys_apex).unwrap();

        fs::write(sys_apex.join("com.google.android.art_compressed.apex"), b"PK\x03\x04").unwrap();
        fs::write(sys_apex.join("com.google.android.adbd_compressed.apex"), b"PK\x03\x04").unwrap();
        fs::write(sys_apex.join("com.google.android.os.statsd_compressed.apex"), b"PK\x03\x04").unwrap();

        let custom_apex = File::create(sys_apex.join("com.example.custom.apex")).unwrap();
        let mut zw = zip::ZipWriter::new(custom_apex);
        zw.start_file("lib64/libcustom_apex.so", zip::write::SimpleFileOptions::default())
            .unwrap();
        zw.write_all(&make_elf64(EM_AARCH64, Some("libcustom_apex.so"), &[]))
            .unwrap();
        zw.finish().unwrap();

        let target = sys_lib64.join("libandroid_servers.so");
        fs::write(
            &target,
            make_elf64(
                EM_AARCH64,
                Some("libandroid_servers.so"),
                &[
                    "libnativeloader.so",
                    "libsigchain.so",
                    "libadb_pairing_server.so",
                    "libstatssocket.so",
                    "libcustom_apex.so",
                    "libpsi.so",
                ],
            ),
        )
        .unwrap();

        let rep = check_elf_deps(&target, Some(&[sys_lib64.clone()])).unwrap();
        assert_eq!(rep.apex_provided_count, 5);
        assert!(rep
            .apex_provided
            .iter()
            .all(|a| a.classification == "[APEX_PROVIDED]"));
        assert_eq!(rep.missing_count, 1);
        assert_eq!(rep.missing[0].needed, "libpsi.so");
    }
}

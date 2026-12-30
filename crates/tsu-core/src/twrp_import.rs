//! Native Rust TWRP `.ext4.win*` split-tar importer (zero WSL, zero Python, no Admin symlinks).
//!
//! Supports both single (`<part>.ext4.win`) and split (`<part>.ext4.win000`, `.win001`, ...)
//! TWRP tar backups — handling both TWRP's independent per-split tar archives and raw byte-split
//! tar streams (plus optional gzip compression) without creating a merged temporary tar on disk.
//!
//! Captures POSIX metadata (UID, GID, octal mode, symlinks, and PAX `SCHILY.xattr.security.selinux` /
//! `RHT.security.selinux`) into virtualized sidecar files (`<part>_fs_config`, `<part>_file_contexts`,
//! `<part>_symlinks.json`, and recovery-ready `<part>_fix_symlinks.sh`) under `<out_dir>/metadata/`.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, BufReader, Read};
use std::path::{Path, PathBuf};

use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tar::{Archive, EntryType};

use crate::error::{TsuError, TsuResult};
use crate::metadata::{
    serialize_file_contexts, serialize_fs_config, FileContextEntry, FsConfigEntry,
};

const IO_BUF_SIZE: usize = 256 * 1024;
const PAX_SELINUX_KEY: &str = "SCHILY.xattr.security.selinux";
const PAX_RHT_SELINUX_KEY: &str = "RHT.security.selinux";

fn is_pax_selinux_key(key: &str) -> bool {
    key == PAX_SELINUX_KEY
        || key == PAX_RHT_SELINUX_KEY
        || key == "LIBARCHIVE.xattr.security.selinux"
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TwrpImportOptions {
    /// Verify each archive part against its matching `<part>.sha2` sidecar if present (default `true`).
    pub verify_sha2: bool,
    /// When `true`, strips a redundant leading `<partition>/` component (e.g. `/system/bin/sh` -> `bin/sh`)
    /// so files extract directly under `<out_dir>/<partition>/bin/sh`.
    pub strip_partition_prefix: bool,
}

impl Default for TwrpImportOptions {
    fn default() -> Self {
        Self {
            verify_sha2: true,
            strip_partition_prefix: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TwrpSymlinkEntry {
    pub path: String,
    pub target: String,
    pub uid: u32,
    pub gid: u32,
    pub mode: String,
    pub selinux_context: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TwrpImportSummary {
    pub partition: String,
    pub parts_processed: Vec<String>,
    pub output_dir: PathBuf,
    pub metadata_dir: PathBuf,
    pub fs_config_path: PathBuf,
    pub file_contexts_path: PathBuf,
    pub symlinks_json_path: PathBuf,
    pub fix_symlinks_sh_path: PathBuf,
    pub files_extracted: usize,
    pub dirs_recorded: usize,
    pub symlinks_recorded: usize,
    pub xattrs_captured: usize,
    pub bytes_read: u64,
    pub sha2_verified: bool,
    pub sha2_files_checked: usize,
    pub case_collisions: Vec<String>,
}

/// Validates a partition stem and strictly refuses personal user data partitions (`data*`).
pub fn validate_twrp_partition_name(raw: &str) -> TsuResult<String> {
    let part = raw.trim().to_ascii_lowercase();
    if part.is_empty() {
        return Err(TsuError::InvalidArgument(
            "TWRP partition name cannot be empty".to_string(),
        ));
    }
    if part == "data" || part.starts_with("data") {
        return Err(TsuError::InvalidArgument(format!(
            "Refusing to import personal user data partition '{raw}' (data.ext4.win* is blocked by safety policy)"
        )));
    }
    if !part
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(TsuError::InvalidArgument(format!(
            "Invalid TWRP partition name '{raw}' (only ASCII alphanumeric, '_', and '-' allowed)"
        )));
    }
    Ok(part)
}

/// Discovers single (`<part>.ext4.win`) or numerically ordered split (`<part>.ext4.win000`, `.win001`, ...)
/// TWRP archive parts inside `backup_dir`.
pub fn discover_twrp_parts(backup_dir: &Path, partition: &str) -> TsuResult<Vec<PathBuf>> {
    let part = validate_twrp_partition_name(partition)?;
    if !backup_dir.is_dir() {
        return Err(TsuError::InvalidArgument(format!(
            "TWRP backup directory does not exist: {}",
            backup_dir.display()
        )));
    }

    let single_name = format!("{part}.ext4.win");
    let single_path = backup_dir.join(&single_name);
    if single_path.is_file() {
        return Ok(vec![single_path]);
    }

    let prefix = format!("{part}.ext4.win");
    let mut numbered: Vec<(u32, PathBuf)> = Vec::new();

    for entry in fs::read_dir(backup_dir)? {
        let entry = entry?;
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let Some(fname) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let lower = fname.to_ascii_lowercase();
        if let Some(suffix) = lower.strip_prefix(&prefix) {
            if !suffix.is_empty() && suffix.chars().all(|c| c.is_ascii_digit()) {
                if let Ok(idx) = suffix.parse::<u32>() {
                    numbered.push((idx, p));
                }
            }
        }
    }

    numbered.sort_by_key(|(idx, _)| *idx);
    let parts: Vec<PathBuf> = numbered.into_iter().map(|(_, p)| p).collect();
    if parts.is_empty() {
        return Err(TsuError::InvalidArgument(format!(
            "No '{part}.ext4.win' or '{part}.ext4.win000' archives found in '{}'",
            backup_dir.display()
        )));
    }
    Ok(parts)
}

/// Verifies `<archive_path>.sha2` if present. Returns `Ok(true)` if verified, `Ok(false)` if no sidecar exists,
/// or `Err` on digest mismatch / malformed sidecar.
pub fn verify_twrp_sha2_sidecar(archive_path: &Path) -> TsuResult<bool> {
    let mut sidecar_os = archive_path.as_os_str().to_os_string();
    sidecar_os.push(".sha2");
    let sidecar = PathBuf::from(sidecar_os);
    if !sidecar.is_file() {
        return Ok(false);
    }

    let raw = fs::read_to_string(&sidecar).map_err(|e| {
        TsuError::InvalidImage(format!(
            "Failed reading SHA-256 sidecar '{}': {e}",
            sidecar.display()
        ))
    })?;
    let expected = raw
        .split_whitespace()
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if expected.len() != 64 || !expected.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(TsuError::InvalidImage(format!(
            "Malformed SHA-256 digest in '{}'",
            sidecar.display()
        )));
    }

    let mut file = File::open(archive_path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; IO_BUF_SIZE];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let actual = hex::encode(hasher.finalize());
    if actual != expected {
        return Err(TsuError::InvalidImage(format!(
            "SHA-256 mismatch for '{}': expected {}, got {}",
            archive_path.display(),
            expected,
            actual
        )));
    }
    Ok(true)
}

fn is_gzip_file(path: &Path) -> io::Result<bool> {
    let mut f = File::open(path)?;
    let mut magic = [0u8; 2];
    let n = f.read(&mut magic)?;
    Ok(n >= 2 && magic == [0x1f, 0x8b])
}

fn is_ustar_header_file(path: &Path) -> io::Result<bool> {
    let mut f = File::open(path)?;
    let mut hdr = [0u8; 512];
    let n = f.read(&mut hdr)?;
    Ok(n >= 262 && &hdr[257..262] == b"ustar")
}

/// Zero-copy chained reader across split archive files (avoids writing a merged temp tar to disk).
struct MultiFileReader {
    paths: Vec<PathBuf>,
    idx: usize,
    current: Option<BufReader<File>>,
}

impl MultiFileReader {
    fn new(paths: Vec<PathBuf>) -> Self {
        Self {
            paths,
            idx: 0,
            current: None,
        }
    }
}

impl Read for MultiFileReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.current.is_none() {
                if self.idx >= self.paths.len() {
                    return Ok(0);
                }
                let f = File::open(&self.paths[self.idx])?;
                self.current = Some(BufReader::with_capacity(IO_BUF_SIZE, f));
                self.idx += 1;
            }
            let reader = self.current.as_mut().unwrap();
            let n = reader.read(buf)?;
            if n > 0 {
                return Ok(n);
            }
            self.current = None;
        }
    }
}

fn normalize_tar_rel_path(
    raw: &Path,
    partition: &str,
    strip_partition_prefix: bool,
) -> TsuResult<Option<String>> {
    let s = raw.to_string_lossy().replace('\\', "/");
    if s.contains('\0') {
        return Err(TsuError::PathSandboxViolation(format!(
            "NUL byte in tar entry path '{s}'"
        )));
    }
    let mut parts: Vec<&str> = Vec::new();
    for seg in s.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." || seg.contains(':') {
            return Err(TsuError::PathSandboxViolation(format!(
                "Unsafe path traversal component in tar entry '{s}'"
            )));
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return Ok(None);
    }
    if strip_partition_prefix && parts[0].eq_ignore_ascii_case(partition) {
        parts.remove(0);
        if parts.is_empty() {
            return Ok(None);
        }
    }
    Ok(Some(parts.join("/")))
}

fn escape_regex_literal(path: &str) -> String {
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

fn normalize_slashes(path: &Path) -> PathBuf {
    PathBuf::from(path.to_string_lossy().replace('\\', "/"))
}

fn shell_escape_double_quoted(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('$', "\\$")
        .replace('`', "\\`")
}

struct ExtractState {
    partition: String,
    part_out_dir: PathBuf,
    strip_partition_prefix: bool,
    files_extracted: usize,
    dirs_recorded: usize,
    symlinks_recorded: usize,
    xattrs_captured: usize,
    fs_entries: BTreeMap<String, FsConfigEntry>,
    fc_entries: BTreeMap<String, FileContextEntry>,
    symlinks: Vec<TwrpSymlinkEntry>,
    seen_lower: BTreeMap<String, String>,
    case_collisions: Vec<String>,
}

impl ExtractState {
    fn new(partition: &str, part_out_dir: PathBuf, strip_partition_prefix: bool) -> Self {
        Self {
            partition: partition.to_string(),
            part_out_dir,
            strip_partition_prefix,
            files_extracted: 0,
            dirs_recorded: 0,
            symlinks_recorded: 0,
            xattrs_captured: 0,
            fs_entries: BTreeMap::new(),
            fc_entries: BTreeMap::new(),
            symlinks: Vec::new(),
            seen_lower: BTreeMap::new(),
            case_collisions: Vec::new(),
        }
    }

    fn process_archive<R: Read>(&mut self, reader: R) -> TsuResult<()> {
        let mut archive = Archive::new(reader);
        let entries = archive.entries().map_err(|e| {
            TsuError::InvalidImage(format!("Failed reading TWRP tar entries: {e}"))
        })?;

        for entry_res in entries {
            let mut entry = entry_res.map_err(|e| {
                TsuError::InvalidImage(format!("Corrupt TWRP tar entry: {e}"))
            })?;

            let entry_type = entry.header().entry_type();
            let uid = entry.header().uid().unwrap_or(0) as u32;
            let gid = entry.header().gid().unwrap_or(0) as u32;
            let mode_raw = entry.header().mode().unwrap_or(0o644) & 0o7777;
            let mode_str = format!("{mode_raw:04o}");

            let raw_path = entry
                .path()
                .map_err(|e| TsuError::InvalidImage(format!("Invalid tar entry path: {e}")))?
                .into_owned();
            let link_target = entry
                .link_name()
                .ok()
                .flatten()
                .map(|p| p.to_string_lossy().replace('\\', "/"));

            // Capture SELinux label from PAX SCHILY.xattr.security.selinux or RHT.security.selinux (TWRP 3.7.0),
            // trimming any trailing NUL terminator cleanly.
            let mut selinux_ctx: Option<String> = None;
            if let Ok(Some(pax)) = entry.pax_extensions() {
                for ext_res in pax {
                    if let Ok(ext) = ext_res {
                        if let Ok(key) = ext.key() {
                            if is_pax_selinux_key(key) {
                                let raw_bytes = ext.value_bytes();
                                let trimmed = match raw_bytes.iter().position(|&b| b == 0) {
                                    Some(pos) => &raw_bytes[..pos],
                                    None => raw_bytes,
                                };
                                let val = String::from_utf8_lossy(trimmed).trim().to_string();
                                if !val.is_empty() && selinux_ctx.is_none() {
                                    selinux_ctx = Some(val);
                                    self.xattrs_captured += 1;
                                }
                            }
                        }
                    }
                }
            }

            let Some(rel_path) =
                normalize_tar_rel_path(&raw_path, &self.partition, self.strip_partition_prefix)?
            else {
                continue;
            };

            let android_rel = format!("{}/{}", self.partition, rel_path);
            let android_abs = format!("/{android_rel}");

            // Record fs_config entry
            self.fs_entries.insert(
                android_rel.clone(),
                FsConfigEntry {
                    path: android_rel.clone(),
                    uid,
                    gid,
                    mode: mode_str.clone(),
                    capabilities: None,
                },
            );

            // Record file_contexts entry when PAX SELinux xattr is present
            if let Some(ref ctx) = selinux_ctx {
                let ftype = match entry_type {
                    EntryType::Directory => Some("-d".to_string()),
                    EntryType::Symlink => Some("-l".to_string()),
                    EntryType::Regular | EntryType::Continuous => Some("--".to_string()),
                    _ => None,
                };
                self.fc_entries.insert(
                    android_abs.clone(),
                    FileContextEntry {
                        pattern: escape_regex_literal(&android_abs),
                        file_type: ftype,
                        context: ctx.clone(),
                    },
                );
            }

            match entry_type {
                EntryType::Directory => {
                    let target_dir = self.part_out_dir.join(&rel_path);
                    fs::create_dir_all(&target_dir)?;
                    self.dirs_recorded += 1;
                }
                EntryType::Regular | EntryType::Continuous => {
                    let lower = rel_path.to_ascii_lowercase();
                    if let Some(prev) = self.seen_lower.get(&lower) {
                        if prev != &rel_path {
                            self.case_collisions
                                .push(format!("{prev} <-> {rel_path}"));
                        }
                    } else {
                        self.seen_lower.insert(lower, rel_path.clone());
                    }

                    let dest = self.part_out_dir.join(&rel_path);
                    if let Some(parent) = dest.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    let mut out_file = File::create(&dest)?;
                    io::copy(&mut entry, &mut out_file)?;
                    self.files_extracted += 1;
                }
                EntryType::Symlink => {
                    let target = link_target.unwrap_or_default();
                    self.symlinks.push(TwrpSymlinkEntry {
                        path: android_abs,
                        target,
                        uid,
                        gid,
                        mode: mode_str,
                        selinux_context: selinux_ctx,
                    });
                    self.symlinks_recorded += 1;
                }
                _ => {
                    // Special nodes (FIFO/block/char/hardlink) are skipped on Windows host extraction.
                }
            }
        }
        Ok(())
    }
}

/// Imports a TWRP `.ext4.win` or split `.ext4.win000`/`.win001`... backup partition into `out_dir`:
/// - Extracted regular files -> `<out_dir>/<partition>/`
/// - Virtualized POSIX metadata -> `<out_dir>/metadata/` (`<part>_fs_config`, `<part>_file_contexts`,
///   `<part>_symlinks.json`, `<part>_fix_symlinks.sh`).
pub fn import_twrp_partition(
    backup_dir: &Path,
    partition: &str,
    out_dir: &Path,
    options: TwrpImportOptions,
) -> TsuResult<TwrpImportSummary> {
    let part = validate_twrp_partition_name(partition)?;
    let parts = discover_twrp_parts(backup_dir, &part)?;

    let mut sha2_files_checked = 0usize;
    let mut bytes_read = 0u64;
    let mut parts_processed = Vec::with_capacity(parts.len());

    for p in &parts {
        bytes_read += fs::metadata(p)?.len();
        parts_processed.push(
            p.file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| p.display().to_string()),
        );
        if options.verify_sha2 && verify_twrp_sha2_sidecar(p)? {
            sha2_files_checked += 1;
        }
    }

    let part_out_dir = out_dir.join(&part);
    let metadata_dir = out_dir.join("metadata");
    fs::create_dir_all(&part_out_dir)?;
    fs::create_dir_all(&metadata_dir)?;

    let mut state = ExtractState::new(&part, part_out_dir.clone(), options.strip_partition_prefix);

    // Detect whether split parts are independent TWRP tar archives (each starting with a `ustar`
    // or gzip header) vs. a single raw byte-split tar stream.
    let independent_parts = if parts.len() <= 1 {
        true
    } else {
        parts[1..].iter().all(|p| {
            is_ustar_header_file(p).unwrap_or(false) || is_gzip_file(p).unwrap_or(false)
        })
    };

    if independent_parts {
        for p in &parts {
            let gz = is_gzip_file(p)?;
            let f = File::open(p)?;
            let reader = BufReader::with_capacity(IO_BUF_SIZE, f);
            if gz {
                state.process_archive(GzDecoder::new(reader))?;
            } else {
                state.process_archive(reader)?;
            }
        }
    } else {
        let gz = is_gzip_file(&parts[0])?;
        let chained = MultiFileReader::new(parts.clone());
        if gz {
            state.process_archive(GzDecoder::new(chained))?;
        } else {
            state.process_archive(chained)?;
        }
    }

    // Write virtualized metadata files (strict Unix LF endings)
    let fs_config_path = metadata_dir.join(format!("{part}_fs_config"));
    let file_contexts_path = metadata_dir.join(format!("{part}_file_contexts"));
    let symlinks_json_path = metadata_dir.join(format!("{part}_symlinks.json"));
    let fix_symlinks_sh_path = metadata_dir.join(format!("{part}_fix_symlinks.sh"));

    let fs_vec: Vec<FsConfigEntry> = state.fs_entries.into_values().collect();
    let fc_vec: Vec<FileContextEntry> = state.fc_entries.into_values().collect();

    fs::write(&fs_config_path, serialize_fs_config(&fs_vec))?;
    fs::write(&file_contexts_path, serialize_file_contexts(&fc_vec))?;
    fs::write(
        &symlinks_json_path,
        serde_json::to_string_pretty(&state.symlinks)
            .map_err(|e| TsuError::InvalidArgument(format!("JSON serialize error: {e}")))?
            + "\n",
    )?;

    let mut sh = String::new();
    sh.push_str("#!/sbin/sh\n");
    sh.push_str(&format!(
        "# Generated by TSU Android Kitchen v{} — TWRP virtualized symlink restorer ({part})\n",
        env!("CARGO_PKG_VERSION")
    ));
    sh.push_str("set -e\n\n");
    for s in &state.symlinks {
        let tgt = shell_escape_double_quoted(&s.target);
        let dst = shell_escape_double_quoted(&s.path);
        sh.push_str(&format!("mkdir -p \"$(dirname \"{dst}\")\"\n"));
        sh.push_str(&format!("ln -sf \"{tgt}\" \"{dst}\"\n"));
        if let Some(ref ctx) = s.selinux_context {
            let safe_ctx = shell_escape_double_quoted(ctx);
            sh.push_str(&format!("chcon -h \"{safe_ctx}\" \"{dst}\" 2>/dev/null || true\n"));
        }
    }
    fs::write(&fix_symlinks_sh_path, sh)?;

    Ok(TwrpImportSummary {
        partition: part,
        parts_processed,
        output_dir: normalize_slashes(&part_out_dir),
        metadata_dir: normalize_slashes(&metadata_dir),
        fs_config_path: normalize_slashes(&fs_config_path),
        file_contexts_path: normalize_slashes(&file_contexts_path),
        symlinks_json_path: normalize_slashes(&symlinks_json_path),
        fix_symlinks_sh_path: normalize_slashes(&fix_symlinks_sh_path),
        files_extracted: state.files_extracted,
        dirs_recorded: state.dirs_recorded,
        symlinks_recorded: state.symlinks_recorded,
        xattrs_captured: state.xattrs_captured,
        bytes_read,
        sha2_verified: options.verify_sha2 && sha2_files_checked > 0,
        sha2_files_checked,
        case_collisions: state.case_collisions,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metadata::{parse_file_contexts, parse_fs_config};
    use tar::{Builder, Header};
    use tempfile::TempDir;

    fn write_sha2_sidecar(path: &Path) {
        let bytes = fs::read(path).unwrap();
        let digest = hex::encode(Sha256::digest(&bytes));
        let name = path.file_name().unwrap().to_string_lossy();
        let mut sidecar = path.as_os_str().to_os_string();
        sidecar.push(".sha2");
        fs::write(PathBuf::from(sidecar), format!("{digest}  {name}\n")).unwrap();
    }

    fn append_pax_xattr(builder: &mut Builder<Vec<u8>>, key: &str, value_bytes: &[u8]) {
        let mut body = Vec::with_capacity(key.len() + 2 + value_bytes.len());
        body.extend_from_slice(key.as_bytes());
        body.push(b'=');
        body.extend_from_slice(value_bytes);
        body.push(b'\n');

        let mut total_len = body.len() + 2;
        let pax_data = loop {
            let prefix = format!("{total_len} ");
            if prefix.len() + body.len() == total_len {
                let mut rec = Vec::with_capacity(total_len);
                rec.extend_from_slice(prefix.as_bytes());
                rec.extend_from_slice(&body);
                break rec;
            }
            total_len = prefix.len() + body.len();
        };

        let mut pax_hdr = Header::new_ustar();
        pax_hdr.set_entry_type(EntryType::XHeader);
        pax_hdr.set_size(pax_data.len() as u64);
        pax_hdr.set_mode(0o644);
        pax_hdr.set_cksum();
        builder
            .append_data(&mut pax_hdr, "PaxHeaders/entry", pax_data.as_slice())
            .unwrap();
    }

    fn append_pax_selinux(builder: &mut Builder<Vec<u8>>, label: &str) {
        append_pax_xattr(builder, PAX_SELINUX_KEY, label.as_bytes());
    }

    #[test]
    fn imports_split_twrp_tar_with_sha2_symlinks_and_pax_selinux() {
        let tmp = TempDir::new().unwrap();
        let backup = tmp.path().join("backup");
        let out = tmp.path().join("out");
        fs::create_dir_all(&backup).unwrap();

        // Part 0: system.ext4.win000 with PAX SELinux xattr + regular file + symlink
        let mut b0 = Builder::new(Vec::new());
        append_pax_selinux(&mut b0, "u:object_r:system_file:s0");
        let prop_bytes = b"ro.build.version.release=10\n";
        let mut h_prop = Header::new_ustar();
        h_prop.set_entry_type(EntryType::Regular);
        h_prop.set_uid(0);
        h_prop.set_gid(0);
        h_prop.set_mode(0o644);
        h_prop.set_size(prop_bytes.len() as u64);
        h_prop.set_cksum();
        b0.append_data(&mut h_prop, "system/build.prop", prop_bytes.as_slice())
            .unwrap();

        append_pax_selinux(&mut b0, "u:object_r:system_file:s0");
        let mut h_sym = Header::new_ustar();
        h_sym.set_entry_type(EntryType::Symlink);
        h_sym.set_uid(0);
        h_sym.set_gid(2000);
        h_sym.set_mode(0o777);
        h_sym.set_size(0);
        h_sym.set_cksum();
        b0.append_link(&mut h_sym, "system/bin/sh", "toybox")
            .unwrap();
        let bytes0 = b0.into_inner().unwrap();

        // Part 1: system.ext4.win001 with second regular file
        let mut b1 = Builder::new(Vec::new());
        append_pax_selinux(&mut b1, "u:object_r:system_lib_file:s0");
        let lib_bytes = b"\x7fELFdummy32";
        let mut h_lib = Header::new_ustar();
        h_lib.set_entry_type(EntryType::Regular);
        h_lib.set_uid(0);
        h_lib.set_gid(0);
        h_lib.set_mode(0o644);
        h_lib.set_size(lib_bytes.len() as u64);
        h_lib.set_cksum();
        b1.append_data(&mut h_lib, "system/lib/libdemo.so", lib_bytes.as_slice())
            .unwrap();
        let bytes1 = b1.into_inner().unwrap();

        let p0 = backup.join("system.ext4.win000");
        let p1 = backup.join("system.ext4.win001");
        fs::write(&p0, &bytes0).unwrap();
        fs::write(&p1, &bytes1).unwrap();
        write_sha2_sidecar(&p0);
        write_sha2_sidecar(&p1);

        let summary = import_twrp_partition(
            &backup,
            "system",
            &out,
            TwrpImportOptions {
                verify_sha2: true,
                strip_partition_prefix: true,
            },
        )
        .unwrap();

        assert_eq!(summary.files_extracted, 2);
        assert_eq!(summary.symlinks_recorded, 1);
        assert_eq!(summary.xattrs_captured, 3);
        assert!(summary.sha2_verified);
        assert_eq!(summary.sha2_files_checked, 2);
        assert_eq!(
            summary.parts_processed,
            vec!["system.ext4.win000", "system.ext4.win001"]
        );
        assert_eq!(
            fs::read(out.join("system/build.prop")).unwrap(),
            prop_bytes
        );
        assert_eq!(
            fs::read(out.join("system/lib/libdemo.so")).unwrap(),
            lib_bytes
        );

        // Verify virtualized metadata sidecars parse cleanly with metadata.rs
        let fs_cfg_txt = fs::read_to_string(&summary.fs_config_path).unwrap();
        let fc_txt = fs::read_to_string(&summary.file_contexts_path).unwrap();
        let sh_txt = fs::read_to_string(&summary.fix_symlinks_sh_path).unwrap();

        let parsed_fs = parse_fs_config(&fs_cfg_txt).unwrap();
        let parsed_fc = parse_file_contexts(&fc_txt).unwrap();
        assert_eq!(parsed_fs.len(), 3);
        assert!(parsed_fs
            .iter()
            .any(|e| e.path == "system/bin/sh" && e.uid == 0 && e.gid == 2000 && e.mode == "0777"));
        assert_eq!(parsed_fc.len(), 3);
        assert!(parsed_fc
            .iter()
            .any(|e| e.pattern == "/system/lib/libdemo\\.so" && e.context == "u:object_r:system_lib_file:s0"));
        assert!(!sh_txt.contains('\r'));
        assert!(sh_txt.contains("ln -sf \"toybox\" \"/system/bin/sh\""));
        assert!(sh_txt.contains("chcon -h \"u:object_r:system_file:s0\" \"/system/bin/sh\""));
    }

    #[test]
    fn imports_byte_split_tar_stream_without_temp_merge() {
        let tmp = TempDir::new().unwrap();
        let backup = tmp.path().join("backup");
        let out = tmp.path().join("out");
        fs::create_dir_all(&backup).unwrap();

        let mut b = Builder::new(Vec::new());
        let payload = vec![0x5Au8; 4096];
        let mut hdr = Header::new_ustar();
        hdr.set_entry_type(EntryType::Regular);
        hdr.set_size(payload.len() as u64);
        hdr.set_mode(0o644);
        hdr.set_cksum();
        b.append_data(&mut hdr, "etc/large.bin", payload.as_slice())
            .unwrap();
        let full = b.into_inner().unwrap();

        // Split right in the middle of the payload bytes (not a ustar header boundary)
        let split_at = 1500;
        let p0 = backup.join("vendor.ext4.win000");
        let p1 = backup.join("vendor.ext4.win001");
        fs::write(&p0, &full[..split_at]).unwrap();
        fs::write(&p1, &full[split_at..]).unwrap();

        let summary = import_twrp_partition(
            &backup,
            "vendor",
            &out,
            TwrpImportOptions {
                verify_sha2: false,
                strip_partition_prefix: false,
            },
        )
        .unwrap();
        assert_eq!(summary.files_extracted, 1);
        assert_eq!(fs::read(out.join("vendor/etc/large.bin")).unwrap(), payload);
    }

    #[test]
    fn rejects_sha2_mismatch_and_blocks_data_partition() {
        let tmp = TempDir::new().unwrap();
        let backup = tmp.path().join("backup");
        let out = tmp.path().join("out");
        fs::create_dir_all(&backup).unwrap();

        // 1. data.ext4.win must always be refused
        fs::write(backup.join("data.ext4.win"), b"dummy").unwrap();
        let data_err = import_twrp_partition(&backup, "data", &out, TwrpImportOptions::default())
            .unwrap_err();
        assert!(
            data_err.to_string().contains("personal user data"),
            "Unexpected error: {data_err}"
        );

        // 2. Corrupt .sha2 must abort before extraction
        let mut b = Builder::new(Vec::new());
        let data = b"hello";
        let mut h = Header::new_ustar();
        h.set_size(data.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        b.append_data(&mut h, "build.prop", data.as_slice())
            .unwrap();
        let vp = backup.join("vendor.ext4.win");
        fs::write(&vp, b.into_inner().unwrap()).unwrap();
        fs::write(
            backup.join("vendor.ext4.win.sha2"),
            "0000000000000000000000000000000000000000000000000000000000000000  vendor.ext4.win\n",
        )
        .unwrap();

        let err = import_twrp_partition(&backup, "vendor", &out, TwrpImportOptions::default())
            .unwrap_err();
        assert!(err.to_string().contains("SHA-256 mismatch"), "Got: {err}");
        assert!(!out.join("vendor/build.prop").exists());

        // 3. Path traversal component ('..') must be rejected
        let trav = normalize_tar_rel_path(Path::new("/system/../../etc/passwd"), "system", false);
        assert!(trav.is_err());
    }

    #[test]
    fn captures_rht_security_selinux_pax_with_trailing_nul() {
        let tmp = TempDir::new().unwrap();
        let backup = tmp.path().join("backup");
        let out = tmp.path().join("out");
        fs::create_dir_all(&backup).unwrap();

        let mut b = Builder::new(Vec::new());
        append_pax_xattr(&mut b, PAX_RHT_SELINUX_KEY, b"u:object_r:system_file:s0\0");
        let content = b"ro.product.device=j4primelte\n";
        let mut h = Header::new_ustar();
        h.set_entry_type(EntryType::Regular);
        h.set_uid(0);
        h.set_gid(0);
        h.set_mode(0o644);
        h.set_size(content.len() as u64);
        h.set_cksum();
        b.append_data(&mut h, "system/build.prop", content.as_slice())
            .unwrap();
        fs::write(backup.join("system.ext4.win"), b.into_inner().unwrap()).unwrap();

        let summary = import_twrp_partition(
            &backup,
            "system",
            &out,
            TwrpImportOptions {
                verify_sha2: false,
                strip_partition_prefix: true,
            },
        )
        .unwrap();

        assert_eq!(summary.xattrs_captured, 1);
        let fc_txt = fs::read_to_string(&summary.file_contexts_path).unwrap();
        assert!(!fc_txt.contains('\0'));
        let parsed_fc = parse_file_contexts(&fc_txt).unwrap();
        assert_eq!(parsed_fc.len(), 1);
        assert_eq!(parsed_fc[0].pattern, "/system/build\\.prop");
        assert_eq!(parsed_fc[0].context, "u:object_r:system_file:s0");
    }

    #[test]
    fn writes_per_partition_fix_symlinks_without_overwriting_prior_partition() {
        let tmp = TempDir::new().unwrap();
        let backup = tmp.path().join("backup");
        let out = tmp.path().join("out");
        fs::create_dir_all(&backup).unwrap();

        // vendor.ext4.win with an RHT.security.selinux labeled symlink
        let mut bv = Builder::new(Vec::new());
        append_pax_xattr(&mut bv, PAX_RHT_SELINUX_KEY, b"u:object_r:vendor_file:s0\0");
        let mut hv = Header::new_ustar();
        hv.set_entry_type(EntryType::Symlink);
        hv.set_mode(0o777);
        hv.set_size(0);
        hv.set_cksum();
        bv.append_link(&mut hv, "bin/cat", "toybox_vendor")
            .unwrap();
        fs::write(backup.join("vendor.ext4.win"), bv.into_inner().unwrap()).unwrap();

        // system.ext4.win with an RHT.security.selinux labeled symlink
        let mut bs = Builder::new(Vec::new());
        append_pax_xattr(&mut bs, PAX_RHT_SELINUX_KEY, b"u:object_r:system_file:s0\0");
        let mut hs = Header::new_ustar();
        hs.set_entry_type(EntryType::Symlink);
        hs.set_mode(0o777);
        hs.set_size(0);
        hs.set_cksum();
        bs.append_link(&mut hs, "system/bin/sh", "toybox")
            .unwrap();
        fs::write(backup.join("system.ext4.win"), bs.into_inner().unwrap()).unwrap();

        let v_sum = import_twrp_partition(
            &backup,
            "vendor",
            &out,
            TwrpImportOptions {
                verify_sha2: false,
                strip_partition_prefix: false,
            },
        )
        .unwrap();
        let s_sum = import_twrp_partition(
            &backup,
            "system",
            &out,
            TwrpImportOptions {
                verify_sha2: false,
                strip_partition_prefix: true,
            },
        )
        .unwrap();

        assert!(v_sum.fix_symlinks_sh_path.ends_with("metadata/vendor_fix_symlinks.sh"));
        assert!(s_sum.fix_symlinks_sh_path.ends_with("metadata/system_fix_symlinks.sh"));
        assert!(v_sum.fix_symlinks_sh_path.is_file());
        assert!(s_sum.fix_symlinks_sh_path.is_file());

        let v_sh = fs::read_to_string(&v_sum.fix_symlinks_sh_path).unwrap();
        let s_sh = fs::read_to_string(&s_sum.fix_symlinks_sh_path).unwrap();
        assert!(v_sh.contains("ln -sf \"toybox_vendor\" \"/vendor/bin/cat\""));
        assert!(v_sh.contains("chcon -h \"u:object_r:vendor_file:s0\" \"/vendor/bin/cat\""));
        assert!(s_sh.contains("ln -sf \"toybox\" \"/system/bin/sh\""));
        assert!(s_sh.contains("chcon -h \"u:object_r:system_file:s0\" \"/system/bin/sh\""));
    }
}

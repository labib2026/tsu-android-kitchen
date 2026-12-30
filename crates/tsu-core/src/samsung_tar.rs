use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};

use chrono::Utc;
use lz4_flex::frame::FrameDecoder;
use md5::{Digest as Md5Digest, Md5};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use tar::Archive;
use tokio::sync::{mpsc, watch};

use crate::bin_manager::LogLine;
use crate::error::{TsuError, TsuResult};
use crate::project_manager::{validate_filename, ProjectManager};
use crate::unpack_repack::LZ4_FRAME_MAGIC;

const STREAM_CHUNK_SIZE: usize = 256 * 1024;
const PROGRESS_LOG_INTERVAL_BYTES: u64 = 32 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TarMd5Verification {
    pub has_md5_trailer: bool,
    pub verified: Option<bool>,
    pub expected_md5: Option<String>,
    pub actual_md5: Option<String>,
    pub trailer_filename: Option<String>,
    pub tar_byte_len: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SamsungTarEntryInfo {
    pub entry_name: String,
    pub output_name: String,
    pub compressed_size: u64,
    pub is_lz4: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SamsungTarInspection {
    pub path: PathBuf,
    pub size_bytes: u64,
    pub md5: TarMd5Verification,
    pub entries: Vec<SamsungTarEntryInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtractedSamsungEntry {
    pub entry_name: String,
    pub output_filename: String,
    pub output_path: PathBuf,
    pub compressed_size: u64,
    pub decompressed_size: u64,
    pub sha256: String,
    pub was_lz4: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SamsungTarUnpackResult {
    pub project: String,
    pub archive_path: PathBuf,
    pub output_dir: PathBuf,
    pub md5: TarMd5Verification,
    pub extracted: Vec<ExtractedSamsungEntry>,
}

/// Checks whether a 512-byte block is a valid POSIX/GNU/v7 tar header.
pub fn is_valid_tar_header(hdr: &[u8; 512]) -> bool {
    if hdr[0] == 0 {
        return false;
    }
    if &hdr[257..262] == b"ustar" {
        return true;
    }
    // Verify classic octal header checksum at bytes 148..156
    let chk_field = &hdr[148..156];
    let chk_str = std::str::from_utf8(chk_field)
        .unwrap_or("")
        .trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace());
    if chk_str.is_empty() {
        return false;
    }
    let Ok(expected) = u32::from_str_radix(chk_str, 8) else {
        return false;
    };
    let mut unsigned_sum: u32 = 0;
    for (i, &b) in hdr.iter().enumerate() {
        if (148..156).contains(&i) {
            unsigned_sum += b' ' as u32;
        } else {
            unsigned_sum += b as u32;
        }
    }
    unsigned_sum == expected
}

/// Parses an optional Samsung `.tar.md5` trailer (`<32-hex-md5>  <filename>\n`) at the end of a file.
/// Returns `(tar_byte_len, Option<(expected_md5, trailer_filename)>)`.
pub fn detect_tar_md5_trailer(path: &Path) -> TsuResult<(u64, Option<(String, String)>)> {
    let mut file = File::open(path)?;
    let file_len = file.metadata()?.len();
    if file_len < 36 {
        return Ok((file_len, None));
    }

    let tail_len = file_len.min(512) as usize;
    let tail_start = file_len - tail_len as u64;
    file.seek(SeekFrom::Start(tail_start))?;
    let mut tail = vec![0u8; tail_len];
    file.read_exact(&mut tail)?;

    // Trim trailing CR/LF
    let mut end = tail.len();
    while end > 0 && (tail[end - 1] == b'\n' || tail[end - 1] == b'\r') {
        end -= 1;
    }
    if end < 34 {
        return Ok((file_len, None));
    }

    // Scan backwards to the start of the trailer line (preceded by \n or \0 tar end-of-archive padding)
    let mut start = end;
    while start > 0 && tail[start - 1] != b'\n' && tail[start - 1] != b'\r' && tail[start - 1] != 0 {
        start -= 1;
    }

    let line_bytes = &tail[start..end];
    let Ok(line_str) = std::str::from_utf8(line_bytes) else {
        return Ok((file_len, None));
    };

    if line_str.len() < 34 {
        return Ok((file_len, None));
    }
    let (hex_part, rest) = line_str.split_at(32);
    if !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok((file_len, None));
    }
    if !rest.starts_with(' ') && !rest.starts_with('\t') {
        return Ok((file_len, None));
    }
    let fname = rest.trim_start_matches([' ', '\t', '*']).trim();
    if fname.is_empty() || fname.len() > 255 {
        return Ok((file_len, None));
    }

    let tar_byte_len = tail_start + start as u64;
    Ok((
        tar_byte_len,
        Some((hex_part.to_ascii_lowercase(), fname.to_string())),
    ))
}

/// Verifies the MD5 trailer of a Samsung `.tar.md5` archive strictly over `0..tar_byte_len`.
/// Plain `.tar` files without a trailer return `verified: None` without error.
pub fn verify_tar_md5(path: &Path) -> TsuResult<TarMd5Verification> {
    if !path.is_file() {
        return Err(TsuError::InvalidImage(format!(
            "Archive does not exist: {}",
            path.display()
        )));
    }
    let (tar_byte_len, trailer) = detect_tar_md5_trailer(path)?;
    let Some((expected_md5, trailer_filename)) = trailer else {
        return Ok(TarMd5Verification {
            has_md5_trailer: false,
            verified: None,
            expected_md5: None,
            actual_md5: None,
            trailer_filename: None,
            tar_byte_len,
        });
    };

    let mut file = File::open(path)?;
    let mut hasher = Md5::new();
    let mut remaining = tar_byte_len;
    let mut buf = vec![0u8; STREAM_CHUNK_SIZE];

    while remaining > 0 {
        let to_read = (remaining as usize).min(buf.len());
        let n = file.read(&mut buf[..to_read])?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        remaining -= n as u64;
    }

    let actual_md5 = hex::encode(hasher.finalize());
    let ok = actual_md5.eq_ignore_ascii_case(&expected_md5);

    Ok(TarMd5Verification {
        has_md5_trailer: true,
        verified: Some(ok),
        expected_md5: Some(expected_md5),
        actual_md5: Some(actual_md5),
        trailer_filename: Some(trailer_filename),
        tar_byte_len,
    })
}

fn sanitize_tar_entry_path(raw_path: &Path) -> TsuResult<(String, String, bool)> {
    let mut normal_parts = Vec::new();
    for comp in raw_path.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(os) => {
                let s = os.to_string_lossy().to_string();
                validate_filename(&s)?;
                normal_parts.push(s);
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(TsuError::PathSandboxViolation(format!(
                    "Unsafe path inside tar archive: '{}'",
                    raw_path.display()
                )));
            }
        }
    }
    if normal_parts.is_empty() {
        return Err(TsuError::PathSandboxViolation(format!(
            "Empty tar entry path forbidden: '{}'",
            raw_path.display()
        )));
    }
    let is_nested = normal_parts.len() > 1;
    let basename = normal_parts.last().cloned().unwrap_or_default();
    let entry_name = normal_parts.join("/");
    Ok((entry_name, basename, is_nested))
}

fn strip_lz4_suffix(name: &str) -> (String, bool) {
    let (without_lz4, is_lz4) = if name.len() > 4 && name[name.len() - 4..].eq_ignore_ascii_case(".lz4") {
        (&name[..name.len() - 4], true)
    } else {
        (name, false)
    };
    // Samsung Odin archives often name ext4 images `system.img.ext4.lz4` / `vendor.img.ext4.lz4`.
    // Normalize `.img.ext4` -> `.img` so downstream kitchen tools find `system.img` / `vendor.img`.
    let normalized = if without_lz4.len() > 9
        && without_lz4[without_lz4.len() - 9..].eq_ignore_ascii_case(".img.ext4")
    {
        without_lz4[..without_lz4.len() - 5].to_string()
    } else {
        without_lz4.to_string()
    };
    (normalized, is_lz4)
}

fn entry_matches_filter(entry_name: &str, output_name: &str, filters: Option<&[String]>) -> bool {
    let Some(list) = filters else {
        return true;
    };
    if list.is_empty() {
        return true;
    }
    let e_low = entry_name.to_ascii_lowercase();
    let o_low = output_name.to_ascii_lowercase();
    let stem = Path::new(&o_low)
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();
    let base_stem = o_low.split('.').next().unwrap_or(&o_low);

    list.iter().any(|f| {
        let fl = f.trim().to_ascii_lowercase();
        !fl.is_empty() && (fl == e_low || fl == o_low || fl == stem || fl == base_stem)
    })
}

fn send_log(tx: &Option<mpsc::UnboundedSender<LogLine>>, stream: &str, line: impl Into<String>) {
    if let Some(sender) = tx {
        let _ = sender.send(LogLine {
            stream: stream.to_string(),
            line: line.into(),
            timestamp: Utc::now().to_rfc3339(),
        });
    }
}

fn is_cancelled(cancel: &Option<watch::Receiver<bool>>) -> bool {
    cancel.as_ref().map(|rx| *rx.borrow()).unwrap_or(false)
}

fn stream_copy_with_sha256<R: Read>(
    mut reader: R,
    dest_path: &Path,
    label: &str,
    log_tx: &Option<mpsc::UnboundedSender<LogLine>>,
    cancel: &Option<watch::Receiver<bool>>,
) -> TsuResult<(u64, String)> {
    let mut out_file = File::create(dest_path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; STREAM_CHUNK_SIZE];
    let mut written: u64 = 0;
    let mut next_log_mark = PROGRESS_LOG_INTERVAL_BYTES;

    loop {
        if is_cancelled(cancel) {
            drop(out_file);
            let _ = fs::remove_file(dest_path);
            return Err(TsuError::Cancelled);
        }
        let n = match reader.read(&mut buf) {
            Ok(n) => n,
            Err(e) => {
                drop(out_file);
                let _ = fs::remove_file(dest_path);
                return Err(TsuError::Io(e));
            }
        };
        if n == 0 {
            break;
        }
        if let Err(e) = out_file.write_all(&buf[..n]) {
            drop(out_file);
            let _ = fs::remove_file(dest_path);
            return Err(TsuError::Io(e));
        }
        hasher.update(&buf[..n]);
        written += n as u64;
        if written >= next_log_mark {
            send_log(
                log_tx,
                "stdout",
                format!(
                    "  {label}: {:.1} MB written...",
                    written as f64 / (1024.0 * 1024.0)
                ),
            );
            next_log_mark += PROGRESS_LOG_INTERVAL_BYTES;
        }
    }
    out_file.flush()?;
    Ok((written, hex::encode(hasher.finalize())))
}

/// Lists Samsung `.tar` / `.tar.md5` entries and verifies its MD5 trailer (if present) without extracting.
pub async fn inspect_samsung_tar(
    archive_path: &Path,
    verify_md5_flag: bool,
) -> TsuResult<SamsungTarInspection> {
    let path = archive_path.to_path_buf();
    tokio::task::spawn_blocking(move || inspect_samsung_tar_sync(&path, verify_md5_flag))
        .await
        .map_err(|e| TsuError::InvalidImage(format!("Join error: {e}")))?
}

pub fn inspect_samsung_tar_sync(
    archive_path: &Path,
    verify_md5_flag: bool,
) -> TsuResult<SamsungTarInspection> {
    if !archive_path.is_file() {
        return Err(TsuError::InvalidImage(format!(
            "Archive does not exist: {}",
            archive_path.display()
        )));
    }
    let size_bytes = fs::metadata(archive_path)?.len();
    let md5 = if verify_md5_flag {
        verify_tar_md5(archive_path)?
    } else {
        let (tar_byte_len, trailer) = detect_tar_md5_trailer(archive_path)?;
        match trailer {
            Some((expected, fname)) => TarMd5Verification {
                has_md5_trailer: true,
                verified: None,
                expected_md5: Some(expected),
                actual_md5: None,
                trailer_filename: Some(fname),
                tar_byte_len,
            },
            None => TarMd5Verification {
                has_md5_trailer: false,
                verified: None,
                expected_md5: None,
                actual_md5: None,
                trailer_filename: None,
                tar_byte_len,
            },
        }
    };

    let file = File::open(archive_path)?;
    let bounded = file.take(md5.tar_byte_len);
    let mut archive = Archive::new(bounded);
    let mut entries = Vec::new();

    for item in archive.entries()? {
        let entry = item?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let raw_path = entry.path()?;
        let (entry_name, basename, _is_nested) = sanitize_tar_entry_path(&raw_path)?;
        let (output_name, is_lz4) = strip_lz4_suffix(&basename);
        let compressed_size = entry.header().size()?;
        entries.push(SamsungTarEntryInfo {
            entry_name,
            output_name,
            compressed_size,
            is_lz4,
        });
    }

    Ok(SamsungTarInspection {
        path: archive_path.to_path_buf(),
        size_bytes,
        md5,
        entries,
    })
}

/// Selectively extracts a Samsung Odin `.tar` / `.tar.md5` archive into `projects/<slug>/work/images/`,
/// stream-decompressing `.lz4` frames on the fly without external binaries.
pub async fn unpack_samsung_tar(
    pm: &ProjectManager,
    slug: &str,
    archive_path: &Path,
    entries_filter: Option<Vec<String>>,
    verify_md5_flag: bool,
    log_tx: Option<mpsc::UnboundedSender<LogLine>>,
    cancel: Option<watch::Receiver<bool>>,
) -> TsuResult<SamsungTarUnpackResult> {
    let pm_clone = pm.clone();
    let slug_str = slug.to_string();
    let path = archive_path.to_path_buf();

    tokio::task::spawn_blocking(move || {
        unpack_samsung_tar_sync(
            &pm_clone,
            &slug_str,
            &path,
            entries_filter.as_deref(),
            verify_md5_flag,
            log_tx,
            cancel,
        )
    })
    .await
    .map_err(|e| TsuError::InvalidImage(format!("Join error: {e}")))?
}

pub fn unpack_samsung_tar_sync(
    pm: &ProjectManager,
    slug: &str,
    archive_path: &Path,
    entries_filter: Option<&[String]>,
    verify_md5_flag: bool,
    log_tx: Option<mpsc::UnboundedSender<LogLine>>,
    cancel: Option<watch::Receiver<bool>>,
) -> TsuResult<SamsungTarUnpackResult> {
    if !archive_path.is_file() {
        return Err(TsuError::InvalidImage(format!(
            "Archive does not exist: {}",
            archive_path.display()
        )));
    }
    let project_dir = pm.project_dir(slug)?;
    let out_dir = project_dir.join("work/images");
    fs::create_dir_all(&out_dir)?;

    let md5 = if verify_md5_flag {
        send_log(
            &log_tx,
            "sys",
            format!("Verifying MD5 trailer on {}...", archive_path.display()),
        );
        let res = verify_tar_md5(archive_path)?;
        if res.verified == Some(false) {
            return Err(TsuError::IntegrityMismatch {
                file: archive_path.display().to_string(),
                expected: res.expected_md5.unwrap_or_default(),
                actual: res.actual_md5.unwrap_or_default(),
            });
        }
        if res.verified == Some(true) {
            send_log(
                &log_tx,
                "sys",
                format!(
                    "MD5 verified OK ({})",
                    res.actual_md5.as_deref().unwrap_or("")
                ),
            );
        } else {
            send_log(&log_tx, "sys", "Plain .tar detected (no .md5 trailer).");
        }
        res
    } else {
        let (tar_byte_len, trailer) = detect_tar_md5_trailer(archive_path)?;
        TarMd5Verification {
            has_md5_trailer: trailer.is_some(),
            verified: None,
            expected_md5: trailer.as_ref().map(|t| t.0.clone()),
            actual_md5: None,
            trailer_filename: trailer.map(|t| t.1),
            tar_byte_len,
        }
    };

    let file = File::open(archive_path)?;
    let bounded = file.take(md5.tar_byte_len);
    let mut archive = Archive::new(bounded);
    let mut extracted = Vec::new();

    for item in archive.entries()? {
        if is_cancelled(&cancel) {
            return Err(TsuError::Cancelled);
        }
        let entry = item?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let raw_path = entry.path()?.into_owned();
        let (entry_name, basename, is_nested) = sanitize_tar_entry_path(&raw_path)?;
        let (output_filename, was_lz4) = strip_lz4_suffix(&basename);

        if !entry_matches_filter(&entry_name, &output_filename, entries_filter) {
            continue;
        }
        if is_nested && entries_filter.is_none() {
            // Skip nested Samsung metadata entries (e.g. meta-data/fota.zip) unless explicitly requested
            continue;
        }
        validate_filename(&output_filename)?;

        let compressed_size = entry.header().size()?;
        let output_path = out_dir.join(&output_filename);

        send_log(
            &log_tx,
            "stdout",
            format!(
                "Extracting {} -> work/images/{}{}",
                entry_name,
                output_filename,
                if was_lz4 { " (LZ4 frame decompress)" } else { "" }
            ),
        );

        let (decompressed_size, sha256) = if was_lz4 {
            let decoder = FrameDecoder::new(entry);
            stream_copy_with_sha256(decoder, &output_path, &output_filename, &log_tx, &cancel)?
        } else {
            stream_copy_with_sha256(entry, &output_path, &output_filename, &log_tx, &cancel)?
        };

        extracted.push(ExtractedSamsungEntry {
            entry_name,
            output_filename,
            output_path,
            compressed_size,
            decompressed_size,
            sha256,
            was_lz4,
        });
    }

    let result = SamsungTarUnpackResult {
        project: slug.to_string(),
        archive_path: archive_path.to_path_buf(),
        output_dir: out_dir,
        md5,
        extracted,
    };

    if let Ok(log_json) = serde_json::to_string_pretty(&result) {
        let _ = pm.append_log(slug, "unpack_samsung_tar", &log_json);
    }
    send_log(
        &log_tx,
        "sys",
        format!(
            "Extracted {} image(s) into projects/{}/work/images/",
            result.extracted.len(),
            slug
        ),
    );

    Ok(result)
}

/// Standalone helper: stream-decompresses a single `.lz4` (e.g. `boot.img.lz4`) file into `work/images/`.
pub async fn decompress_lz4(
    pm: &ProjectManager,
    slug: &str,
    lz4_path: &Path,
    log_tx: Option<mpsc::UnboundedSender<LogLine>>,
    cancel: Option<watch::Receiver<bool>>,
) -> TsuResult<ExtractedSamsungEntry> {
    let pm_clone = pm.clone();
    let slug_str = slug.to_string();
    let path = lz4_path.to_path_buf();

    tokio::task::spawn_blocking(move || {
        decompress_lz4_sync(&pm_clone, &slug_str, &path, log_tx, cancel)
    })
    .await
    .map_err(|e| TsuError::InvalidImage(format!("Join error: {e}")))?
}

pub fn decompress_lz4_sync(
    pm: &ProjectManager,
    slug: &str,
    lz4_path: &Path,
    log_tx: Option<mpsc::UnboundedSender<LogLine>>,
    cancel: Option<watch::Receiver<bool>>,
) -> TsuResult<ExtractedSamsungEntry> {
    if !lz4_path.is_file() {
        return Err(TsuError::InvalidImage(format!(
            "LZ4 file does not exist: {}",
            lz4_path.display()
        )));
    }
    let project_dir = pm.project_dir(slug)?;
    let out_dir = project_dir.join("work/images");
    fs::create_dir_all(&out_dir)?;

    let entry_name = lz4_path
        .file_name()
        .ok_or_else(|| TsuError::InvalidArgument("Missing LZ4 filename".to_string()))?
        .to_string_lossy()
        .to_string();
    validate_filename(&entry_name)?;

    let mut file = File::open(lz4_path)?;
    let compressed_size = file.metadata()?.len();
    let mut magic = [0u8; 4];
    if file.read(&mut magic)? < 4 || u32::from_le_bytes(magic) != LZ4_FRAME_MAGIC {
        return Err(TsuError::InvalidImage(format!(
            "Invalid LZ4 frame magic (expected 04 22 4D 18) in {}",
            lz4_path.display()
        )));
    }
    file.seek(SeekFrom::Start(0))?;

    let (mut output_filename, stripped) = strip_lz4_suffix(&entry_name);
    if !stripped {
        output_filename = format!("{entry_name}.raw");
    }
    validate_filename(&output_filename)?;
    let output_path = out_dir.join(&output_filename);

    send_log(
        &log_tx,
        "stdout",
        format!("Decompressing {entry_name} -> work/images/{output_filename}"),
    );

    let decoder = FrameDecoder::new(file);
    let (decompressed_size, sha256) =
        stream_copy_with_sha256(decoder, &output_path, &output_filename, &log_tx, &cancel)?;

    let record = ExtractedSamsungEntry {
        entry_name,
        output_filename,
        output_path,
        compressed_size,
        decompressed_size,
        sha256,
        was_lz4: true,
    };

    if let Ok(log_json) = serde_json::to_string_pretty(&record) {
        let _ = pm.append_log(slug, "decompress_lz4", &log_json);
    }
    Ok(record)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::unpack_repack::{inspect_image, ImageKind};
    use lz4_flex::frame::FrameEncoder;
    use tar::{Builder, Header};
    use tempfile::tempdir;

    fn make_lz4_frame(payload: &[u8]) -> Vec<u8> {
        let mut enc = FrameEncoder::new(Vec::new());
        enc.write_all(payload).unwrap();
        enc.finish().unwrap()
    }

    fn build_dummy_tar_md5(dir: &Path, filename: &str, entries: &[(&str, &[u8])], add_md5: bool) -> PathBuf {
        let mut tar_bytes = Vec::new();
        {
            let mut builder = Builder::new(&mut tar_bytes);
            for (name, data) in entries {
                let mut header = Header::new_gnu();
                header.set_size(data.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                builder.append_data(&mut header, *name, *data).unwrap();
            }
            builder.finish().unwrap();
        }

        let out_path = dir.join(filename);
        let mut final_bytes = tar_bytes.clone();
        if add_md5 {
            let mut md5_hasher = Md5::new();
            md5_hasher.update(&tar_bytes);
            let digest = hex::encode(md5_hasher.finalize());
            let trailer = format!("{digest}  {filename}\n");
            final_bytes.extend_from_slice(trailer.as_bytes());
        }
        fs::write(&out_path, final_bytes).unwrap();
        out_path
    }

    #[test]
    fn verify_tar_md5_valid_flipped_and_plain_tar() {
        let tmp = tempdir().unwrap();
        let boot_raw = b"ANDROID!DUMMY_BOOT_KERNEL_AND_RAMDISK_PAYLOAD_1234567890";
        let boot_lz4 = make_lz4_frame(boot_raw);

        let tar_md5_path = build_dummy_tar_md5(
            tmp.path(),
            "AP_J415FXXU6BTB1.tar.md5",
            &[("boot.img.lz4", &boot_lz4)],
            true,
        );

        // Format detection recognizes SamsungTar & Lz4Image
        assert_eq!(inspect_image(&tar_md5_path).unwrap().kind, ImageKind::SamsungTar);
        let lz4_only = tmp.path().join("boot.img.lz4");
        fs::write(&lz4_only, &boot_lz4).unwrap();
        assert_eq!(inspect_image(&lz4_only).unwrap().kind, ImageKind::Lz4Image);

        // Valid MD5 trailer passes
        let report = verify_tar_md5(&tar_md5_path).unwrap();
        assert!(report.has_md5_trailer);
        assert_eq!(report.verified, Some(true));
        assert_eq!(report.expected_md5, report.actual_md5);

        // Flip 1 byte inside tar payload -> verified must return Some(false)
        let mut corrupted = fs::read(&tar_md5_path).unwrap();
        corrupted[520] ^= 0x01;
        let bad_path = tmp.path().join("corrupted.tar.md5");
        fs::write(&bad_path, corrupted).unwrap();
        let bad_report = verify_tar_md5(&bad_path).unwrap();
        assert!(bad_report.has_md5_trailer);
        assert_eq!(bad_report.verified, Some(false));

        // Plain .tar without trailer returns verified: None without error
        let plain_tar = build_dummy_tar_md5(
            tmp.path(),
            "BL_PLAIN.tar",
            &[("boot.img.lz4", &boot_lz4)],
            false,
        );
        let plain_report = verify_tar_md5(&plain_tar).unwrap();
        assert!(!plain_report.has_md5_trailer);
        assert_eq!(plain_report.verified, None);
    }

    #[tokio::test]
    async fn unpack_samsung_tar_and_standalone_lz4() {
        let tmp = tempdir().unwrap();
        let pm = ProjectManager::new(tmp.path().join("projects"));
        pm.create_project("galaxy_j4_test", "Galaxy J4+ Test").unwrap();

        let boot_raw = b"ANDROID!J4_PRIME_BOOT_IMAGE_EXACT_BYTES_VERIFY";
        let recovery_raw = b"ANDROID!J4_PRIME_RECOVERY_IMAGE_BYTES";
        let boot_lz4 = make_lz4_frame(boot_raw);
        let recovery_lz4 = make_lz4_frame(recovery_raw);

        let archive = build_dummy_tar_md5(
            tmp.path(),
            "AP_J415F.tar.md5",
            &[
                ("boot.img.lz4", &boot_lz4),
                ("recovery.img.lz4", &recovery_lz4),
                ("meta-data/fota.zip", b"SAMSUNG_FOTA_META"),
                ("meta.bin", b"RAW_META_BIN"),
            ],
            true,
        );

        // Inspect without extracting
        let inspection = inspect_samsung_tar(&archive, true).await.unwrap();
        assert_eq!(inspection.md5.verified, Some(true));
        assert_eq!(inspection.entries.len(), 4);

        // Selective extraction: only "boot"
        let res = unpack_samsung_tar(
            &pm,
            "galaxy_j4_test",
            &archive,
            Some(vec!["boot".to_string()]),
            true,
            None,
            None,
        )
        .await
        .unwrap();

        assert_eq!(res.extracted.len(), 1);
        assert_eq!(res.extracted[0].output_filename, "boot.img");
        assert!(res.extracted[0].was_lz4);
        assert_eq!(res.extracted[0].decompressed_size, boot_raw.len() as u64);

        let extracted_bytes = fs::read(&res.extracted[0].output_path).unwrap();
        assert_eq!(extracted_bytes.as_slice(), boot_raw);
        assert!(!res.output_dir.join("recovery.img").exists());

        // Standalone decompress_lz4
        let single_lz4 = tmp.path().join("recovery.img.lz4");
        fs::write(&single_lz4, &recovery_lz4).unwrap();
        let single_res = decompress_lz4(&pm, "galaxy_j4_test", &single_lz4, None, None)
            .await
            .unwrap();
        assert_eq!(single_res.output_filename, "recovery.img");
        assert_eq!(fs::read(&single_res.output_path).unwrap().as_slice(), recovery_raw);
    }
}

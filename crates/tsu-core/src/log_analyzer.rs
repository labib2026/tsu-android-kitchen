use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{BufRead, BufReader, Cursor};
use std::path::{Component, Path, PathBuf};

use regex::Regex;
use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

use crate::error::{TsuError, TsuResult};
use crate::project_manager::{clean_display_path, validate_slug, ProjectManager};
use crate::selinux_verify::suggest_selinux_fixes;

pub const MAX_SCAN_LINES: usize = 200_000;
pub const MAX_LINE_BYTES: usize = 16 * 1024;
const MAX_PREVIEW_SAMPLE_CHARS: usize = 320;
const MAX_ISSUES_PER_CATEGORY: usize = 200;
const MAX_FC_MATCHES_PER_AVC: usize = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogKind {
    Logcat,
    Dmesg,
    LastKmsg,
    Pstore,
    Mixed,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AvcDenialSummary {
    pub scontext: String,
    pub tcontext: String,
    pub tclass: String,
    pub perms: Vec<String>,
    pub count: usize,
    pub first_line: usize,
    pub last_line: usize,
    pub comm: Option<String>,
    pub name: Option<String>,
    pub path: Option<String>,
    pub dev: Option<String>,
    pub permissive: Option<bool>,
    pub sample_line: String,
    pub candidate_cil_rule: String,
    pub matched_file_contexts: Vec<FileContextMatch>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileContextMatch {
    pub file: String,
    pub line: usize,
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinkerIssue {
    pub line: usize,
    pub kind: String,
    pub binary: Option<String>,
    pub missing_ref: Option<String>,
    pub detail: String,
    pub count: usize,
    pub first_line: usize,
    pub last_line: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeCrashIssue {
    pub line: usize,
    pub kind: String,
    pub process: Option<String>,
    pub signal_or_exception: String,
    pub detail: String,
    pub count: usize,
    pub first_line: usize,
    pub last_line: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootMountPanicIssue {
    pub line: usize,
    pub kind: String,
    pub detail: String,
    pub count: usize,
    pub first_line: usize,
    pub last_line: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CilPreviewCandidate {
    pub title: String,
    pub preview_only: bool,
    pub rule: String,
    pub explanation: String,
    pub hit_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogAnalysisCounts {
    pub avc_raw_hits: usize,
    pub avc_unique: usize,
    pub linker_raw_hits: usize,
    pub linker_unique: usize,
    pub runtime_raw_hits: usize,
    pub runtime_unique: usize,
    pub boot_panic_raw_hits: usize,
    pub boot_panic_unique: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootLogAnalysisReport {
    pub source: String,
    pub detected_kind: LogKind,
    pub total_lines_scanned: usize,
    pub truncated: bool,
    pub counts: LogAnalysisCounts,
    pub avc_denials: Vec<AvcDenialSummary>,
    pub linker_errors: Vec<LinkerIssue>,
    pub runtime_crashes: Vec<RuntimeCrashIssue>,
    pub boot_mount_panics: Vec<BootMountPanicIssue>,
    pub cil_preview_candidates: Vec<CilPreviewCandidate>,
    pub preview_notice: String,
}

fn truncate_str(s: &str, max_chars: usize) -> String {
    let trimmed = s.trim();
    if trimmed.chars().count() <= max_chars {
        trimmed.to_string()
    } else {
        let mut out: String = trimmed.chars().take(max_chars).collect();
        out.push_str("...");
        out
    }
}

fn extract_selinux_type(context: &str) -> String {
    let parts: Vec<&str> = context.split(':').collect();
    if parts.len() >= 3 && !parts[2].is_empty() {
        parts[2].to_string()
    } else {
        context.to_string()
    }
}

fn build_cil_allow_rule(scontext: &str, tcontext: &str, tclass: &str, perms: &[String]) -> String {
    let src_type = extract_selinux_type(scontext);
    let tgt_type = extract_selinux_type(tcontext);
    let perm_list = perms.join(" ");
    format!("(allow {src_type} {tgt_type} ({tclass} ({perm_list})))")
}

/// Auto-detects log format with strict priority:
/// `pstore` (`console-ramoops` / filename hint) -> `last_kmsg` -> `logcat` / `dmesg` / `mixed`.
pub fn detect_log_kind(lines: &[String], filename_hint: Option<&str>) -> LogKind {
    let hint = filename_hint
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    let re_logcat_ts = Regex::new(r"^\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d{3}\s+\d+\s+\d+\s+[VDIWEFA]\s+").unwrap();
    let re_kmsg_ts = Regex::new(r"^(?:<\d+>)?\[\s*\d+\.\d+\]").unwrap();

    let mut has_logcat = false;
    let mut has_kmsg = false;
    let mut has_pstore_marker = false;
    let mut has_last_kmsg_marker = false;

    for line in lines.iter().take(500) {
        let lower = line.to_ascii_lowercase();
        if lower.contains("console-ramoops") || lower.contains("pstore-ramoops") || lower.contains("ramoops:") {
            has_pstore_marker = true;
        }
        if lower.contains("last_kmsg") || lower.contains("bootloader log") {
            has_last_kmsg_marker = true;
        }
        if line.starts_with("--------- beginning of ") || re_logcat_ts.is_match(line) {
            has_logcat = true;
        }
        if re_kmsg_ts.is_match(line) {
            has_kmsg = true;
        }
    }

    // 1. Check pstore before generic dmesg timestamps so ramoops dumps aren't mislabeled.
    if hint.contains("ramoops") || hint.contains("pstore") || has_pstore_marker {
        return if has_logcat && !has_pstore_marker && !hint.contains("ramoops") {
            LogKind::Mixed
        } else {
            LogKind::Pstore
        };
    }

    // 2. Check last_kmsg before generic dmesg.
    if hint.contains("last_kmsg") || hint.contains("lastkmsg") || has_last_kmsg_marker {
        return LogKind::LastKmsg;
    }

    // 3. Logcat vs dmesg vs mixed.
    if has_logcat && has_kmsg {
        return LogKind::Mixed;
    }
    if has_logcat || hint.contains("logcat") {
        return LogKind::Logcat;
    }
    if has_kmsg || hint.contains("dmesg") || hint.contains("kmsg") {
        return LogKind::Dmesg;
    }

    LogKind::Unknown
}

fn collect_workspace_file_contexts(workspace_root: &Path) -> Vec<(String, Vec<(usize, String)>)> {
    let mut out = Vec::new();
    let search_roots = [
        workspace_root.join("work/config"),
        workspace_root.join("work/partitions"),
        workspace_root.join("work/boot"),
        workspace_root.join("out"),
    ];

    for root in search_roots {
        if !root.is_dir() {
            continue;
        }
        for entry in WalkDir::new(&root)
            .max_depth(8)
            .into_iter()
            .filter_map(|e| e.ok())
        {
            if out.len() >= 32 {
                break;
            }
            let p = entry.path();
            if !p.is_file() {
                continue;
            }
            let fname = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if !fname.contains("file_contexts") {
                continue;
            }
            let Ok(file) = File::open(p) else { continue };
            let mut reader = BufReader::new(file);
            let mut lines = Vec::new();
            let mut buf = Vec::new();
            let mut ln = 0usize;
            while ln < 50_000 {
                buf.clear();
                let Ok(n) = reader.read_until(b'\n', &mut buf) else {
                    break;
                };
                if n == 0 {
                    break;
                }
                ln += 1;
                let capped = &buf[..buf.len().min(MAX_LINE_BYTES)];
                let text = String::from_utf8_lossy(capped).trim().to_string();
                if !text.is_empty() && !text.starts_with('#') {
                    lines.push((ln, text));
                }
            }
            if !lines.is_empty() {
                out.push((clean_display_path(p), lines));
            }
        }
    }
    out
}

fn find_file_context_matches(
    fc_index: &[(String, Vec<(usize, String)>)],
    tcontext: &str,
    path_opt: Option<&str>,
    name_opt: Option<&str>,
) -> Vec<FileContextMatch> {
    let tgt_type = extract_selinux_type(tcontext);
    let type_needle = format!(":{tgt_type}:");
    let mut matches = Vec::new();
    let mut seen: BTreeSet<(String, usize)> = BTreeSet::new();

    for (file, lines) in fc_index {
        for (ln, content) in lines {
            if matches.len() >= MAX_FC_MATCHES_PER_AVC {
                return matches;
            }
            let path_hit = path_opt
                .filter(|p| p.starts_with('/'))
                .map(|p| {
                    let first_tok = content.split_whitespace().next().unwrap_or("");
                    first_tok == p
                        || (first_tok.len() > 3 && p.starts_with(first_tok.trim_end_matches("(/.*)?")))
                })
                .unwrap_or(false);
            let type_hit = !tgt_type.is_empty() && content.contains(&type_needle);
            let name_hit = name_opt
                .filter(|n| n.len() >= 4)
                .map(|n| content.contains(n))
                .unwrap_or(false);

            if (path_hit || type_hit || name_hit) && seen.insert((file.clone(), *ln)) {
                matches.push(FileContextMatch {
                    file: file.clone(),
                    line: *ln,
                    content: truncate_str(content, 200),
                });
            }
        }
    }

    matches
}

fn analyze_reader<R: BufRead>(
    mut reader: R,
    source_label: &str,
    filename_hint: Option<&str>,
    workspace_root: Option<&Path>,
) -> BootLogAnalysisReport {
    let re_avc = Regex::new(r"avc:\s*denied\s*\{\s*([^}]+)\s*\}").unwrap();
    let re_scontext = Regex::new(r"\bscontext=([^\s]+)").unwrap();
    let re_tcontext = Regex::new(r"\btcontext=([^\s]+)").unwrap();
    let re_tclass = Regex::new(r"\btclass=([^\s]+)").unwrap();
    let re_comm = Regex::new(r#"\bcomm=(?:"([^"]+)"|([^\s]+))"#).unwrap();
    let re_name = Regex::new(r#"\bname=(?:"([^"]+)"|([^\s]+))"#).unwrap();
    let re_path = Regex::new(r#"\bpath=(?:"([^"]+)"|([^\s]+))"#).unwrap();
    let re_dev = Regex::new(r#"\bdev=(?:"([^"]+)"|([^\s]+))"#).unwrap();
    let re_perm = Regex::new(r"\bpermissive=([01])").unwrap();

    let re_cannot_link = Regex::new(r#"CANNOT LINK EXECUTABLE\s+"([^"]+)""#).unwrap();
    let re_lib_not_found = Regex::new(r#"library\s+"([^"]+)"\s+not found"#).unwrap();
    let re_sym_not_found = Regex::new(r#"cannot locate symbol\s+"([^"]+)""#).unwrap();
    let re_referenced_by = Regex::new(r#"referenced by\s+"([^"]+)""#).unwrap();

    let re_fatal_exc = Regex::new(r"FATAL EXCEPTION:\s*(.+)").unwrap();
    let re_fatal_sig = Regex::new(r"Fatal signal\s+\d+\s*\(([^)]+)\).*?(?:in tid\s+\d+\s*\(([^)]+)\))?").unwrap();
    let re_anr = Regex::new(r"ANR in\s+([^\s:(]+)").unwrap();
    let re_init_cmd = Regex::new(r"init:\s*Command\s+'([^']+)'.*failed").unwrap();
    let re_crit_proc = Regex::new(r"critical process\s+'([^']+)'\s+exited").unwrap();

    let mut sample_header_lines: Vec<String> = Vec::with_capacity(500);
    let mut total_lines = 0usize;
    let mut truncated = false;

    let mut avc_raw_hits = 0usize;
    let mut avc_map: BTreeMap<(String, String, String, Vec<String>), AvcDenialSummary> = BTreeMap::new();

    let mut linker_raw_hits = 0usize;
    let mut linker_map: BTreeMap<(String, Option<String>, Option<String>), LinkerIssue> = BTreeMap::new();

    let mut runtime_raw_hits = 0usize;
    let mut runtime_map: BTreeMap<(String, Option<String>, String), RuntimeCrashIssue> = BTreeMap::new();

    let mut boot_panic_raw_hits = 0usize;
    let mut boot_panic_map: BTreeMap<(String, String), BootMountPanicIssue> = BTreeMap::new();

    let mut selinux_diag_lines: Vec<String> = Vec::new();

    let mut buf = Vec::with_capacity(1024);
    loop {
        buf.clear();
        let Ok(n) = reader.read_until(b'\n', &mut buf) else {
            break;
        };
        if n == 0 {
            break;
        }
        if total_lines >= MAX_SCAN_LINES {
            truncated = true;
            break;
        }
        total_lines += 1;

        let bounded = &buf[..buf.len().min(MAX_LINE_BYTES)];
        let line_cow = String::from_utf8_lossy(bounded);
        let line = line_cow.trim_end_matches(&['\r', '\n'][..]);

        if sample_header_lines.len() < 500 {
            sample_header_lines.push(line.to_string());
        }

        // 1. SELinux avc: denied
        if let Some(avc_cap) = re_avc.captures(line) {
            if let (Some(sc), Some(tc), Some(cl)) = (
                re_scontext.captures(line).and_then(|c| c.get(1)),
                re_tcontext.captures(line).and_then(|c| c.get(1)),
                re_tclass.captures(line).and_then(|c| c.get(1)),
            ) {
                avc_raw_hits += 1;
                let mut perms: Vec<String> = avc_cap[1]
                    .split_whitespace()
                    .map(|p| p.to_string())
                    .collect();
                perms.sort();
                perms.dedup();

                let scontext = sc.as_str().to_string();
                let tcontext = tc.as_str().to_string();
                let tclass = cl.as_str().to_string();
                let key = (scontext.clone(), tcontext.clone(), tclass.clone(), perms.clone());

                let entry = avc_map.entry(key).or_insert_with(|| {
                    let comm = re_comm
                        .captures(line)
                        .and_then(|c| c.get(1).or_else(|| c.get(2)))
                        .map(|m| m.as_str().to_string());
                    let name = re_name
                        .captures(line)
                        .and_then(|c| c.get(1).or_else(|| c.get(2)))
                        .map(|m| m.as_str().to_string());
                    let path = re_path
                        .captures(line)
                        .and_then(|c| c.get(1).or_else(|| c.get(2)))
                        .map(|m| m.as_str().to_string());
                    let dev = re_dev
                        .captures(line)
                        .and_then(|c| c.get(1).or_else(|| c.get(2)))
                        .map(|m| m.as_str().to_string());
                    let permissive = re_perm
                        .captures(line)
                        .and_then(|c| c.get(1))
                        .map(|m| m.as_str() == "1");
                    let candidate_cil_rule =
                        build_cil_allow_rule(&scontext, &tcontext, &tclass, &perms);
                    AvcDenialSummary {
                        scontext,
                        tcontext,
                        tclass,
                        perms,
                        count: 0,
                        first_line: total_lines,
                        last_line: total_lines,
                        comm,
                        name,
                        path,
                        dev,
                        permissive,
                        sample_line: truncate_str(line, MAX_PREVIEW_SAMPLE_CHARS),
                        candidate_cil_rule,
                        matched_file_contexts: Vec::new(),
                    }
                });
                entry.count += 1;
                entry.last_line = total_lines;
            }
        } else if line.contains("SELinux:") && (line.contains("not defined") || line.contains("neverallow")) {
            if selinux_diag_lines.len() < 40 {
                selinux_diag_lines.push(line.to_string());
            }
        }

        // 2. Linker / native library errors
        let is_cannot_link = line.contains("CANNOT LINK EXECUTABLE");
        let is_dlopen = line.contains("dlopen failed");
        let is_sym = line.contains("cannot locate symbol");
        let is_lib_missing = re_lib_not_found.is_match(line);
        if is_cannot_link || is_dlopen || is_sym || is_lib_missing {
            linker_raw_hits += 1;
            let binary = re_cannot_link
                .captures(line)
                .or_else(|| re_referenced_by.captures(line))
                .and_then(|c| c.get(1))
                .map(|m| m.as_str().to_string());
            let missing_ref = re_sym_not_found
                .captures(line)
                .or_else(|| re_lib_not_found.captures(line))
                .and_then(|c| c.get(1))
                .map(|m| m.as_str().to_string());
            let kind = if is_sym {
                "missing_symbol"
            } else if is_lib_missing {
                "missing_library"
            } else if is_cannot_link {
                "cannot_link_executable"
            } else {
                "dlopen_failed"
            }
            .to_string();

            let key = (kind.clone(), binary.clone(), missing_ref.clone());
            let entry = linker_map.entry(key).or_insert_with(|| LinkerIssue {
                line: total_lines,
                kind,
                binary,
                missing_ref,
                detail: truncate_str(line, MAX_PREVIEW_SAMPLE_CHARS),
                count: 0,
                first_line: total_lines,
                last_line: total_lines,
            });
            entry.count += 1;
            entry.last_line = total_lines;
        }

        // 3. Runtime / Fatal / Native / ANR / Watchdog
        if let Some(cap) = re_fatal_exc.captures(line) {
            runtime_raw_hits += 1;
            let sig = format!("FATAL EXCEPTION: {}", cap[1].trim());
            let key = ("fatal_exception".to_string(), None, sig.clone());
            let entry = runtime_map.entry(key).or_insert_with(|| RuntimeCrashIssue {
                line: total_lines,
                kind: "fatal_exception".to_string(),
                process: None,
                signal_or_exception: sig,
                detail: truncate_str(line, MAX_PREVIEW_SAMPLE_CHARS),
                count: 0,
                first_line: total_lines,
                last_line: total_lines,
            });
            entry.count += 1;
            entry.last_line = total_lines;
        } else if let Some(cap) = re_fatal_sig.captures(line) {
            runtime_raw_hits += 1;
            let sig = cap[1].trim().to_string();
            let proc_name = cap.get(2).map(|m| m.as_str().trim().to_string());
            let key = ("fatal_signal".to_string(), proc_name.clone(), sig.clone());
            let entry = runtime_map.entry(key).or_insert_with(|| RuntimeCrashIssue {
                line: total_lines,
                kind: "fatal_signal".to_string(),
                process: proc_name,
                signal_or_exception: sig,
                detail: truncate_str(line, MAX_PREVIEW_SAMPLE_CHARS),
                count: 0,
                first_line: total_lines,
                last_line: total_lines,
            });
            entry.count += 1;
            entry.last_line = total_lines;
        } else if let Some(cap) = re_anr.captures(line) {
            runtime_raw_hits += 1;
            let pkg = cap[1].trim().to_string();
            let key = ("anr".to_string(), Some(pkg.clone()), "ANR".to_string());
            let entry = runtime_map.entry(key).or_insert_with(|| RuntimeCrashIssue {
                line: total_lines,
                kind: "anr".to_string(),
                process: Some(pkg),
                signal_or_exception: "ANR".to_string(),
                detail: truncate_str(line, MAX_PREVIEW_SAMPLE_CHARS),
                count: 0,
                first_line: total_lines,
                last_line: total_lines,
            });
            entry.count += 1;
            entry.last_line = total_lines;
        } else if line.contains("WATCHDOG KILLING SYSTEM PROCESS")
            || (line.contains("Watchdog") && line.contains("Blocked in"))
        {
            runtime_raw_hits += 1;
            let sig = "Watchdog".to_string();
            let key = ("watchdog".to_string(), Some("system_server".to_string()), sig.clone());
            let entry = runtime_map.entry(key).or_insert_with(|| RuntimeCrashIssue {
                line: total_lines,
                kind: "watchdog".to_string(),
                process: Some("system_server".to_string()),
                signal_or_exception: sig,
                detail: truncate_str(line, MAX_PREVIEW_SAMPLE_CHARS),
                count: 0,
                first_line: total_lines,
                last_line: total_lines,
            });
            entry.count += 1;
            entry.last_line = total_lines;
        } else if line.contains("Tombstone written to:") || line.contains("*** *** *** *** *** ***") {
            runtime_raw_hits += 1;
            let sig = "Tombstone".to_string();
            let key = ("tombstone".to_string(), None, sig.clone());
            let entry = runtime_map.entry(key).or_insert_with(|| RuntimeCrashIssue {
                line: total_lines,
                kind: "tombstone".to_string(),
                process: None,
                signal_or_exception: sig,
                detail: truncate_str(line, MAX_PREVIEW_SAMPLE_CHARS),
                count: 0,
                first_line: total_lines,
                last_line: total_lines,
            });
            entry.count += 1;
            entry.last_line = total_lines;
        }

        // 4. Boot / Mount / Kernel Panics
        let lower = line.to_ascii_lowercase();
        let panic_kind: Option<&str> = if lower.contains("kernel panic") {
            Some("kernel_panic")
        } else if re_crit_proc.is_match(line) {
            Some("critical_process_exit")
        } else if lower.contains("failed to mount") || (lower.contains("mount_all") && lower.contains("failed")) {
            Some("failed_mount")
        } else if re_init_cmd.is_match(line) {
            Some("init_command_failed")
        } else if lower.contains("dm-verity") || (lower.contains("verity") && lower.contains("corrupt")) {
            Some("dm_verity")
        } else if (lower.contains("avb") || lower.contains("vbmeta"))
            && (lower.contains("fail") || lower.contains("error") || lower.contains("mismatch") || lower.contains("corrupt"))
        {
            Some("avb_error")
        } else if lower.contains("fstab") && (lower.contains("fail") || lower.contains("error") || lower.contains("invalid")) {
            Some("fstab_error")
        } else {
            None
        };

        if let Some(kind) = panic_kind {
            boot_panic_raw_hits += 1;
            let norm_detail = truncate_str(line, MAX_PREVIEW_SAMPLE_CHARS);
            let dedup_sig = truncate_str(
                line.split(']').next_back().unwrap_or(line).trim(),
                120,
            );
            let key = (kind.to_string(), dedup_sig);
            let entry = boot_panic_map.entry(key).or_insert_with(|| BootMountPanicIssue {
                line: total_lines,
                kind: kind.to_string(),
                detail: norm_detail,
                count: 0,
                first_line: total_lines,
                last_line: total_lines,
            });
            entry.count += 1;
            entry.last_line = total_lines;
        }
    }

    let detected_kind = detect_log_kind(&sample_header_lines, filename_hint);

    let fc_index = workspace_root
        .map(collect_workspace_file_contexts)
        .unwrap_or_default();

    let mut avc_denials: Vec<AvcDenialSummary> = avc_map.into_values().collect();
    avc_denials.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| a.first_line.cmp(&b.first_line))
    });
    if !fc_index.is_empty() {
        for avc in &mut avc_denials {
            avc.matched_file_contexts = find_file_context_matches(
                &fc_index,
                &avc.tcontext,
                avc.path.as_deref(),
                avc.name.as_deref(),
            );
        }
    }

    // Consolidate preview .cil candidates by (src_type, tgt_type, tclass)
    let mut cil_merged: BTreeMap<(String, String, String), (BTreeSet<String>, usize)> =
        BTreeMap::new();
    for avc in &avc_denials {
        let src_t = extract_selinux_type(&avc.scontext);
        let tgt_t = extract_selinux_type(&avc.tcontext);
        let entry = cil_merged
            .entry((src_t, tgt_t, avc.tclass.clone()))
            .or_insert_with(|| (BTreeSet::new(), 0));
        for p in &avc.perms {
            entry.0.insert(p.clone());
        }
        entry.1 += avc.count;
    }

    let mut cil_preview_candidates: Vec<CilPreviewCandidate> = cil_merged
        .into_iter()
        .map(|((src_t, tgt_t, tclass), (perms_set, hit_count))| {
            let perms: Vec<String> = perms_set.into_iter().collect();
            let rule = format!("(allow {src_t} {tgt_t} ({tclass} ({})))", perms.join(" "));
            CilPreviewCandidate {
                title: format!("Allow {src_t} -> {tgt_t}:{tclass} ({hit_count} hits)"),
                preview_only: true,
                rule,
                explanation: format!(
                    "Preview candidate derived from {hit_count} avc: denied log hit(s). Review against neverallow constraints before adding to a .cil file."
                ),
                hit_count,
            }
        })
        .collect();

    if !selinux_diag_lines.is_empty() {
        let raw_diag = selinux_diag_lines.join("\n");
        for fix in suggest_selinux_fixes(&[], &raw_diag) {
            cil_preview_candidates.push(CilPreviewCandidate {
                title: fix.title,
                preview_only: true,
                rule: fix.snippet,
                explanation: fix.explanation,
                hit_count: 1,
            });
        }
    }
    cil_preview_candidates.sort_by(|a, b| b.hit_count.cmp(&a.hit_count).then_with(|| a.title.cmp(&b.title)));
    cil_preview_candidates.truncate(MAX_ISSUES_PER_CATEGORY);

    let mut linker_errors: Vec<LinkerIssue> = linker_map.into_values().collect();
    linker_errors.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.first_line.cmp(&b.first_line)));

    let mut runtime_crashes: Vec<RuntimeCrashIssue> = runtime_map.into_values().collect();
    runtime_crashes.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.first_line.cmp(&b.first_line)));

    let mut boot_mount_panics: Vec<BootMountPanicIssue> = boot_panic_map.into_values().collect();
    boot_mount_panics.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.first_line.cmp(&b.first_line)));

    let counts = LogAnalysisCounts {
        avc_raw_hits,
        avc_unique: avc_denials.len(),
        linker_raw_hits,
        linker_unique: linker_errors.len(),
        runtime_raw_hits,
        runtime_unique: runtime_crashes.len(),
        boot_panic_raw_hits,
        boot_panic_unique: boot_mount_panics.len(),
    };

    avc_denials.truncate(MAX_ISSUES_PER_CATEGORY);
    linker_errors.truncate(MAX_ISSUES_PER_CATEGORY);
    runtime_crashes.truncate(MAX_ISSUES_PER_CATEGORY);
    boot_mount_panics.truncate(MAX_ISSUES_PER_CATEGORY);

    BootLogAnalysisReport {
        source: source_label.to_string(),
        detected_kind,
        total_lines_scanned: total_lines,
        truncated,
        counts,
        avc_denials,
        linker_errors,
        runtime_crashes,
        boot_mount_panics,
        cil_preview_candidates,
        preview_notice: "Generated .cil allow rules and file_contexts matches are read-only preview candidates. Review against Android neverallow rules before applying manually.".to_string(),
    }
}

pub fn analyze_log_bytes(
    bytes: &[u8],
    source_label: &str,
    filename_hint: Option<&str>,
    workspace_root: Option<&Path>,
) -> BootLogAnalysisReport {
    let cursor = Cursor::new(bytes);
    analyze_reader(BufReader::new(cursor), source_label, filename_hint, workspace_root)
}

pub fn analyze_log_text(
    text: &str,
    source_label: &str,
    filename_hint: Option<&str>,
    workspace_root: Option<&Path>,
) -> BootLogAnalysisReport {
    analyze_log_bytes(text.as_bytes(), source_label, filename_hint, workspace_root)
}

pub fn analyze_log_file(
    path: &Path,
    workspace_root: Option<&Path>,
) -> TsuResult<BootLogAnalysisReport> {
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(TsuError::PathSandboxViolation(format!(
            "Parent traversal '..' forbidden in log path '{}'",
            path.display()
        )));
    }
    if !path.is_file() {
        return Err(TsuError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("Log file not found: {}", clean_display_path(path)),
        )));
    }
    let file = File::open(path)?;
    let hint = path.file_name().and_then(|n| n.to_str());
    let label = clean_display_path(path);
    Ok(analyze_reader(BufReader::new(file), &label, hint, workspace_root))
}

pub fn analyze_log_for_project(
    pm: &ProjectManager,
    project_slug: Option<&str>,
    log_path: Option<&Path>,
    raw_text: Option<&str>,
) -> TsuResult<BootLogAnalysisReport> {
    let workspace_root: Option<PathBuf> = match project_slug.map(str::trim).filter(|s| !s.is_empty()) {
        Some(slug) => {
            validate_slug(slug)?;
            Some(pm.project_dir(slug)?)
        }
        None => None,
    };

    if let Some(p) = log_path {
        analyze_log_file(p, workspace_root.as_deref())
    } else if let Some(text) = raw_text {
        if text.trim().is_empty() {
            return Err(TsuError::InvalidArgument(
                "Provide either a log file path or non-empty log text".to_string(),
            ));
        }
        Ok(analyze_log_text(text, "pasted_log", None, workspace_root.as_deref()))
    } else {
        Err(TsuError::InvalidArgument(
            "Provide either log_path or raw_text".to_string(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn tdd_avc_parsing_dedup_and_cil_workspace_mapping() {
        let dir = tempdir().unwrap();
        let fc_dir = dir.path().join("work/partitions/vendor/etc/selinux");
        fs::create_dir_all(&fc_dir).unwrap();
        fs::write(
            fc_dir.join("vendor_file_contexts"),
            "/vendor/bin/hw/cam_hal u:object_r:vendor_cam_file:s0\n/data/vendor/cam(/.*)? u:object_r:vendor_cam_data_file:s0\n",
        )
        .unwrap();

        let sample = "\
--------- beginning of main
01-01 12:00:01.100  1000  1000 W cam_hal : type=1400 audit(0.0:10): avc: denied { read open } for pid=412 comm=\"cam_hal\" name=\"sensor.cfg\" path=\"/vendor/bin/hw/cam_hal\" dev=\"dm-2\" scontext=u:r:hal_camera_default:s0 tcontext=u:object_r:vendor_cam_file:s0 tclass=file permissive=0
01-01 12:00:01.200  1000  1000 W cam_hal : type=1400 audit(0.0:11): avc: denied { read open } for pid=412 comm=\"cam_hal\" name=\"sensor.cfg\" path=\"/vendor/bin/hw/cam_hal\" dev=\"dm-2\" scontext=u:r:hal_camera_default:s0 tcontext=u:object_r:vendor_cam_file:s0 tclass=file permissive=0
01-01 12:00:02.000  1000  1000 W init    : type=1400 audit(0.0:12): avc: denied { write } for comm=\"init\" name=\"ctl\" dev=\"tmpfs\" scontext=u:r:init:s0 tcontext=u:object_r:vendor_cam_data_file:s0 tclass=dir permissive=1
";
        let report = analyze_log_text(sample, "inline", None, Some(dir.path()));
        assert_eq!(report.detected_kind, LogKind::Logcat);
        assert_eq!(report.counts.avc_raw_hits, 3);
        assert_eq!(report.counts.avc_unique, 2);

        let top = &report.avc_denials[0];
        assert_eq!(top.count, 2);
        assert_eq!(top.first_line, 2);
        assert_eq!(top.last_line, 3);
        assert_eq!(top.scontext, "u:r:hal_camera_default:s0");
        assert_eq!(top.tcontext, "u:object_r:vendor_cam_file:s0");
        assert_eq!(top.tclass, "file");
        assert_eq!(top.perms, vec!["open", "read"]);
        assert_eq!(top.comm.as_deref(), Some("cam_hal"));
        assert_eq!(top.name.as_deref(), Some("sensor.cfg"));
        assert_eq!(top.path.as_deref(), Some("/vendor/bin/hw/cam_hal"));
        assert_eq!(top.dev.as_deref(), Some("dm-2"));
        assert_eq!(top.permissive, Some(false));
        assert_eq!(
            top.candidate_cil_rule,
            "(allow hal_camera_default vendor_cam_file (file (open read)))"
        );
        assert!(
            !top.matched_file_contexts.is_empty(),
            "expected workspace file_contexts match for vendor_cam_file"
        );
        assert!(report.cil_preview_candidates.iter().all(|c| c.preview_only));
    }

    #[test]
    fn tdd_linker_runtime_and_boot_mount_panic_with_lossy_utf8() {
        let mut raw = Vec::new();
        raw.extend_from_slice(b"[    4.120000] init: Command 'mount_all /vendor/etc/fstab.qcom' action=fs failed: -1\n");
        raw.extend_from_slice(b"[    4.250000] init: Failed to mount /vendor: Invalid argument\n");
        raw.extend_from_slice(b"[    5.010000] CANNOT LINK EXECUTABLE \"/vendor/bin/hw/android.hardware.audio\": library \"libvendor_audio.so\" not found\n");
        raw.extend_from_slice(b"[    5.050000] dlopen failed: cannot locate symbol \"_ZN7android4testEv\" referenced by \"/system/lib64/libfoo.so\"\n");
        raw.extend_from_slice(b"01-01 00:00:06.100  999  999 E AndroidRuntime: FATAL EXCEPTION: main\n");
        raw.extend_from_slice(b"01-01 00:00:06.200  999  999 F libc    : Fatal signal 11 (SIGSEGV), code 1, fault addr 0x0 in tid 999 (surfaceflinger)\n");
        raw.extend_from_slice(b"01-01 00:00:07.000  500  500 E ActivityManager: ANR in com.android.systemui\n");
        raw.extend_from_slice(b"[    8.900000] init: critical process 'servicemanager' exited 4 times in 4 minutes\n");
        raw.extend_from_slice(b"[    9.000000] dm-verity: device-mapper: verity: 253:0: data block 12 is corrupted\n");
        raw.extend_from_slice(b"[    9.500000] Kernel panic - not syncing: Attempted to kill init!\n");
        raw.extend_from_slice(&[0xff, 0xfe, b' ', b'b', b'a', b'd', b'\n']);

        let report = analyze_log_bytes(&raw, "corrupt_mix.log", Some("corrupt_mix.log"), None);
        assert!(report.counts.linker_unique >= 2);
        assert!(report.linker_errors.iter().any(|e| {
            e.missing_ref.as_deref() == Some("libvendor_audio.so")
        }));
        assert!(report.linker_errors.iter().any(|e| {
            e.missing_ref.as_deref() == Some("_ZN7android4testEv")
        }));
        assert!(report.counts.runtime_unique >= 3);
        assert!(report.counts.boot_panic_unique >= 5);
        assert!(report
            .boot_mount_panics
            .iter()
            .any(|p| p.kind == "kernel_panic"));
        assert!(report
            .boot_mount_panics
            .iter()
            .any(|p| p.kind == "failed_mount"));
        assert!(report
            .boot_mount_panics
            .iter()
            .any(|p| p.kind == "critical_process_exit"));
        assert!(report
            .boot_mount_panics
            .iter()
            .any(|p| p.kind == "dm_verity"));
    }

    #[test]
    fn tdd_detect_log_kind_pstore_before_dmesg() {
        let logcat_lines = vec![
            "--------- beginning of system".to_string(),
            "01-01 10:00:00.001  123  456 I ActivityManager: Start proc".to_string(),
        ];
        assert_eq!(detect_log_kind(&logcat_lines, Some("logcat.txt")), LogKind::Logcat);

        let dmesg_lines = vec![
            "[    0.000000] Booting Linux on physical CPU 0x0".to_string(),
            "[    1.234567] init: init first stage started!".to_string(),
        ];
        assert_eq!(detect_log_kind(&dmesg_lines, Some("dmesg.log")), LogKind::Dmesg);
        assert_eq!(detect_log_kind(&dmesg_lines, Some("last_kmsg.txt")), LogKind::LastKmsg);
        assert_eq!(
            detect_log_kind(&dmesg_lines, Some("console-ramoops-0")),
            LogKind::Pstore
        );

        let pstore_content = vec![
            "console-ramoops-0 header".to_string(),
            "[    2.345678] Kernel panic - not syncing".to_string(),
        ];
        assert_eq!(detect_log_kind(&pstore_content, Some("dump.log")), LogKind::Pstore);
    }

    #[test]
    fn tdd_log_file_rejects_parent_traversal() {
        let err = analyze_log_file(Path::new("../secret.log"), None).unwrap_err();
        assert!(matches!(err, TsuError::PathSandboxViolation(_)));
    }
}

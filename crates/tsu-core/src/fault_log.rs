use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::error::{TsuError, TsuResult};

const DEFAULT_MAX_ITEMS: usize = 25;
const MAX_SAMPLE_CHARS: usize = 300;
const MAX_FATAL_FRAMES: usize = 5;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CategoryCount {
    pub raw_hits: usize,
    pub unique_groups: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FaultSummaryCounts {
    pub avc_denials: CategoryCount,
    pub fatal_exceptions: CategoryCount,
    pub native_crashes: CategoryCount,
    pub linker_errors: CategoryCount,
    pub anrs: CategoryCount,
    pub kernel_panics: CategoryCount,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AvcDenialEntry {
    pub count: usize,
    pub scontext: String,
    pub tcontext: String,
    pub tclass: String,
    pub perms: String,
    pub permissive: Option<bool>,
    pub comm: Option<String>,
    pub path_or_name: Option<String>,
    pub sample: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FatalExceptionEntry {
    pub count: usize,
    pub process: String,
    pub pid: Option<u32>,
    pub thread: Option<String>,
    pub exception_type: String,
    pub message: Option<String>,
    pub top_frames: Vec<String>,
    pub sample: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NativeCrashEntry {
    pub count: usize,
    pub binary: String,
    pub signal: String,
    pub fault_addr: Option<String>,
    pub top_frame: Option<String>,
    pub sample: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinkerErrorEntry {
    pub count: usize,
    pub binary: String,
    pub missing_ref: Option<String>,
    pub reason: String,
    pub sample: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnrEntry {
    pub count: usize,
    pub package: String,
    pub reason: Option<String>,
    pub sample: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KernelPanicEntry {
    pub count: usize,
    pub kind: String,
    pub summary: String,
    pub sample: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FaultLogReport {
    pub log_path: String,
    pub file_size_bytes: u64,
    pub total_lines: usize,
    pub max_items: usize,
    pub include_samples: bool,
    pub summary_counts: FaultSummaryCounts,
    pub avc_denials: Vec<AvcDenialEntry>,
    pub fatal_exceptions: Vec<FatalExceptionEntry>,
    pub native_crashes: Vec<NativeCrashEntry>,
    pub linker_errors: Vec<LinkerErrorEntry>,
    pub anrs: Vec<AnrEntry>,
    pub kernel_panics: Vec<KernelPanicEntry>,
}

fn truncate_sample(line: &str, include: bool) -> Option<String> {
    if !include {
        return None;
    }
    let clean = line.trim();
    if clean.chars().count() <= MAX_SAMPLE_CHARS {
        Some(clean.to_string())
    } else {
        let mut s: String = clean.chars().take(MAX_SAMPLE_CHARS).collect();
        s.push_str("...");
        Some(s)
    }
}

fn strip_log_prefix<'a>(line: &'a str, prefix_re: &Regex) -> &'a str {
    prefix_re.find(line).map(|m| &line[m.end()..]).unwrap_or(line).trim()
}

fn strip_kmsg_ts<'a>(line: &'a str, kmsg_ts_re: &Regex) -> &'a str {
    kmsg_ts_re.find(line).map(|m| &line[m.end()..]).unwrap_or(line).trim()
}

#[derive(Default)]
struct PendingFatal {
    thread: Option<String>,
    process: String,
    pid: Option<u32>,
    exception_type: String,
    message: Option<String>,
    frames: Vec<String>,
    sample_line: String,
    lines_seen: usize,
}

#[derive(Default)]
struct PendingTombstone {
    binary: String,
    signal: String,
    fault_addr: Option<String>,
    top_frame: Option<String>,
    sample_line: String,
    lines_seen: usize,
}

fn flush_fatal(
    pending: &mut Option<PendingFatal>,
    map: &mut BTreeMap<(String, String, String), FatalExceptionEntry>,
    raw_hits: &mut usize,
    include_samples: bool,
) {
    let Some(p) = pending.take() else {
        return;
    };
    *raw_hits += 1;
    let process = if p.process.is_empty() {
        "unknown".to_string()
    } else {
        p.process
    };
    let exc = if p.exception_type.is_empty() {
        "UnknownException".to_string()
    } else {
        p.exception_type
    };
    let top_frame = p.frames.first().cloned().unwrap_or_default();
    let key = (process.clone(), exc.clone(), top_frame);
    let entry = map.entry(key).or_insert_with(|| FatalExceptionEntry {
        count: 0,
        process,
        pid: p.pid,
        thread: p.thread,
        exception_type: exc,
        message: p.message,
        top_frames: p.frames,
        sample: truncate_sample(&p.sample_line, include_samples),
    });
    entry.count += 1;
}

fn flush_tombstone(
    pending: &mut Option<PendingTombstone>,
    map: &mut BTreeMap<(String, String, String), NativeCrashEntry>,
    raw_hits: &mut usize,
    include_samples: bool,
) {
    let Some(p) = pending.take() else {
        return;
    };
    *raw_hits += 1;
    let binary = if p.binary.is_empty() {
        "unknown".to_string()
    } else {
        p.binary
    };
    let signal = if p.signal.is_empty() {
        "UNKNOWN".to_string()
    } else {
        p.signal
    };
    let top = p.top_frame.clone().unwrap_or_default();
    let key = (binary.clone(), signal.clone(), top);
    let entry = map.entry(key).or_insert_with(|| NativeCrashEntry {
        count: 0,
        binary,
        signal,
        fault_addr: p.fault_addr,
        top_frame: p.top_frame,
        sample: truncate_sample(&p.sample_line, include_samples),
    });
    entry.count += 1;
}

/// Pure-Rust, read-only streaming fault/SELinux log parser for `logcat`, `last_kmsg`, `pmsg`, or `dmesg`.
pub fn parse_fault_log(
    log_path: &Path,
    max_items: Option<usize>,
    include_samples: Option<bool>,
) -> TsuResult<FaultLogReport> {
    if !log_path.is_file() {
        return Err(TsuError::InvalidArgument(format!(
            "Log file does not exist: {}",
            log_path.display()
        )));
    }
    let max_items = max_items.unwrap_or(DEFAULT_MAX_ITEMS).max(1);
    let include_samples = include_samples.unwrap_or(true);

    let file = File::open(log_path)?;
    let file_size_bytes = file.metadata()?.len();
    let mut reader = BufReader::new(file);

    // Precompiled regexes
    let prefix_re = Regex::new(
        r"^(?:\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d+\s+)?(?:\d+\s+\d+\s+)?[VDIWEFSA][/ ]\s*[A-Za-z0-9_.\-$]+(?:\(\s*\d+\))?\s*:\s*",
    )
    .unwrap();
    let kmsg_ts_re = Regex::new(r"^(?:<\d+>)?\[\s*\d+\.\d+\]\s*").unwrap();

    let avc_re = Regex::new(
        r"avc:\s+denied\s+\{\s*([^}]+?)\s*\}.*?\bscontext=(\S+).*?\btcontext=(\S+).*?\btclass=(\S+)",
    )
    .unwrap();
    let perm_re = Regex::new(r"\bpermissive=([01])").unwrap();
    let comm_re = Regex::new(r#"\bcomm="([^"]+)""#).unwrap();
    let path_re = Regex::new(r#"\b(?:path|name)="([^"]+)""#).unwrap();

    let fatal_re = Regex::new(r"FATAL EXCEPTION:\s*(.*)$").unwrap();
    let proc_pid_re = Regex::new(r"Process:\s*([^,\s]+)(?:,\s*PID:\s*(\d+))?").unwrap();

    let tomb_proc_re = Regex::new(r">>>\s*(\S+)\s*<<<").unwrap();
    let tomb_sig_re = Regex::new(
        r"signal\s+\d+\s*\((SIG[A-Z0-9]+)\)(?:,\s*code\s+\d+\s*(?:\([^)]*\))?)?(?:,\s*fault addr\s+(\S+))?",
    )
    .unwrap();
    let fatal_sig_re = Regex::new(r"Fatal signal\s+\d+\s*\((SIG[A-Z0-9]+)\)").unwrap();
    let bt_re = Regex::new(r"#00\s+pc\s+(.+)$").unwrap();
    let inline_sig_re = Regex::new(r"\b(SIGSEGV|SIGABRT|SIGBUS)\b").unwrap();

    let linker_re = Regex::new(r#"CANNOT LINK EXECUTABLE\s+"?([^":]+)"?:\s*(.+)$"#).unwrap();
    let linker_lib_re = Regex::new(r#"library\s+"([^"]+)"\s+not found"#).unwrap();
    let linker_sym_re = Regex::new(r#"cannot locate symbol\s+"([^"]+)""#).unwrap();

    let anr_in_re = Regex::new(r"ANR in\s+([A-Za-z0-9_.:/\-]+)").unwrap();
    let am_anr_re = Regex::new(r"am_anr\s*:\s*\[[^,]*,[^,]*,([^,\]]+),[^,]*,([^\]]*)\]").unwrap();

    let init_fail_re = Regex::new(r"\binit:\s*(.*(?:failed|CRITICAL).*)$").unwrap();

    let mut avc_map: BTreeMap<(String, String, String, String), AvcDenialEntry> = BTreeMap::new();
    let mut fatal_map: BTreeMap<(String, String, String), FatalExceptionEntry> = BTreeMap::new();
    let mut native_map: BTreeMap<(String, String, String), NativeCrashEntry> = BTreeMap::new();
    let mut linker_map: BTreeMap<(String, String), LinkerErrorEntry> = BTreeMap::new();
    let mut anr_map: BTreeMap<(String, String), AnrEntry> = BTreeMap::new();
    let mut kernel_map: BTreeMap<(String, String), KernelPanicEntry> = BTreeMap::new();

    let mut counts = FaultSummaryCounts::default();
    let mut pending_fatal: Option<PendingFatal> = None;
    let mut pending_tomb: Option<PendingTombstone> = None;
    let mut pending_anr_key: Option<(String, String)> = None;
    let mut total_lines = 0usize;

    let mut raw_buf = Vec::with_capacity(1024);
    loop {
        raw_buf.clear();
        let n = reader.read_until(b'\n', &mut raw_buf)?;
        if n == 0 {
            break;
        }
        total_lines += 1;
        let lossy = String::from_utf8_lossy(&raw_buf);
        let line = lossy.trim_end_matches(&['\r', '\n'][..]);
        let body = strip_kmsg_ts(strip_log_prefix(line, &prefix_re), &kmsg_ts_re);

        // Pending ANR Reason line
        if let Some((pkg, ref old_reason)) = pending_anr_key.clone() {
            if let Some(rest) = body.strip_prefix("Reason:") {
                let reason = rest.trim().to_string();
                if let Some(mut existing) = anr_map.remove(&(pkg.clone(), old_reason.clone())) {
                    existing.reason = Some(reason.clone());
                    let merged = anr_map
                        .entry((pkg.clone(), reason))
                        .or_insert_with(|| AnrEntry {
                            count: 0,
                            package: existing.package.clone(),
                            reason: existing.reason.clone(),
                            sample: existing.sample.clone(),
                        });
                    merged.count += existing.count;
                }
                pending_anr_key = None;
            } else if !body.is_empty() && !body.starts_with("PID:") {
                pending_anr_key = None;
            }
        }

        // Pending FATAL EXCEPTION block
        if let Some(ref mut pf) = pending_fatal {
            pf.lines_seen += 1;
            if let Some(cap) = proc_pid_re.captures(body) {
                pf.process = cap[1].to_string();
                pf.pid = cap.get(2).and_then(|m| m.as_str().parse().ok());
                continue;
            }
            if body.starts_with("at ") && pf.frames.len() < MAX_FATAL_FRAMES {
                pf.frames.push(body.to_string());
                if pf.frames.len() == MAX_FATAL_FRAMES {
                    flush_fatal(
                        &mut pending_fatal,
                        &mut fatal_map,
                        &mut counts.fatal_exceptions.raw_hits,
                        include_samples,
                    );
                }
                continue;
            }
            if pf.exception_type.is_empty()
                && !body.is_empty()
                && !body.starts_with("FATAL EXCEPTION:")
                && !body.starts_with("Caused by:")
                && (body.contains("Exception") || body.contains("Error"))
            {
                let (cls, msg) = match body.split_once(':') {
                    Some((c, m)) => (c.trim().to_string(), Some(m.trim().to_string())),
                    None => (body.to_string(), None),
                };
                pf.exception_type = cls;
                pf.message = msg;
                continue;
            }
            if body.starts_with("Caused by:") || body.starts_with("...") {
                continue;
            }
            if pf.lines_seen > 12 || body.is_empty() || body.starts_with("FATAL EXCEPTION:") {
                flush_fatal(
                    &mut pending_fatal,
                    &mut fatal_map,
                    &mut counts.fatal_exceptions.raw_hits,
                    include_samples,
                );
            }
        }

        // Pending tombstone block
        if let Some(ref mut pt) = pending_tomb {
            pt.lines_seen += 1;
            if let Some(cap) = tomb_proc_re.captures(body) {
                pt.binary = cap[1].to_string();
                continue;
            }
            if let Some(cap) = tomb_sig_re.captures(body) {
                pt.signal = cap[1].to_string();
                pt.fault_addr = cap.get(2).map(|m| m.as_str().to_string());
                pt.sample_line = line.to_string();
                continue;
            }
            if pt.top_frame.is_none() {
                if let Some(cap) = bt_re.captures(body) {
                    pt.top_frame = Some(format!("#00 pc {}", cap[1].trim()));
                    flush_tombstone(
                        &mut pending_tomb,
                        &mut native_map,
                        &mut counts.native_crashes.raw_hits,
                        include_samples,
                    );
                    continue;
                }
            }
            if pt.lines_seen > 40 || body.contains("*** *** ***") {
                flush_tombstone(
                    &mut pending_tomb,
                    &mut native_map,
                    &mut counts.native_crashes.raw_hits,
                    include_samples,
                );
            }
        }

        // 1. AVC denials
        if body.contains("avc:") && body.contains("denied") {
            if let Some(cap) = avc_re.captures(body) {
                counts.avc_denials.raw_hits += 1;
                let perms = cap[1].split_whitespace().collect::<Vec<_>>().join(" ");
                let scontext = cap[2].to_string();
                let tcontext = cap[3].to_string();
                let tclass = cap[4].to_string();
                let permissive = perm_re
                    .captures(body)
                    .map(|c| &c[1] == "1");
                let comm = comm_re.captures(body).map(|c| c[1].to_string());
                let path_or_name = path_re.captures(body).map(|c| c[1].to_string());
                let key = (scontext.clone(), tcontext.clone(), tclass.clone(), perms.clone());
                let entry = avc_map.entry(key).or_insert_with(|| AvcDenialEntry {
                    count: 0,
                    scontext,
                    tcontext,
                    tclass,
                    perms,
                    permissive,
                    comm,
                    path_or_name,
                    sample: truncate_sample(line, include_samples),
                });
                entry.count += 1;
                continue;
            }
        }

        // 2. FATAL EXCEPTION start
        if let Some(cap) = fatal_re.captures(body) {
            flush_fatal(
                &mut pending_fatal,
                &mut fatal_map,
                &mut counts.fatal_exceptions.raw_hits,
                include_samples,
            );
            let thr = cap[1].trim();
            pending_fatal = Some(PendingFatal {
                thread: if thr.is_empty() { None } else { Some(thr.to_string()) },
                sample_line: line.to_string(),
                ..Default::default()
            });
            continue;
        }

        // 3. Native crashes / tombstones
        if body.contains("*** *** ***") {
            flush_tombstone(
                &mut pending_tomb,
                &mut native_map,
                &mut counts.native_crashes.raw_hits,
                include_samples,
            );
            pending_tomb = Some(PendingTombstone {
                sample_line: line.to_string(),
                ..Default::default()
            });
            continue;
        }
        if pending_tomb.is_none() {
            if let Some(cap) = fatal_sig_re.captures(body) {
                counts.native_crashes.raw_hits += 1;
                let sig = cap[1].to_string();
                let bin = body
                    .split_once('(')
                    .map(|_| {
                        body.split_whitespace()
                            .find(|t| t.starts_with('/'))
                            .unwrap_or("unknown")
                            .to_string()
                    })
                    .unwrap_or_else(|| "unknown".to_string());
                let entry = native_map
                    .entry((bin.clone(), sig.clone(), String::new()))
                    .or_insert_with(|| NativeCrashEntry {
                        count: 0,
                        binary: bin,
                        signal: sig,
                        fault_addr: None,
                        top_frame: None,
                        sample: truncate_sample(line, include_samples),
                    });
                entry.count += 1;
                continue;
            } else if let Some(cap) = inline_sig_re.captures(body) {
                if !body.contains("signal ") {
                    counts.native_crashes.raw_hits += 1;
                    let sig = cap[1].to_string();
                    let bin = body
                        .split_whitespace()
                        .find(|t| t.starts_with('/') || t.ends_with(".so"))
                        .unwrap_or("unknown")
                        .trim_end_matches(&[':', ',', ';'][..])
                        .to_string();
                    let entry = native_map
                        .entry((bin.clone(), sig.clone(), String::new()))
                        .or_insert_with(|| NativeCrashEntry {
                            count: 0,
                            binary: bin,
                            signal: sig,
                            fault_addr: None,
                            top_frame: None,
                            sample: truncate_sample(line, include_samples),
                        });
                    entry.count += 1;
                    continue;
                }
            }
        }

        // 4. Linker errors
        if body.contains("CANNOT LINK EXECUTABLE") {
            counts.linker_errors.raw_hits += 1;
            let (binary, reason) = match linker_re.captures(body) {
                Some(cap) => (cap[1].trim().to_string(), cap[2].trim().to_string()),
                None => ("unknown".to_string(), body.to_string()),
            };
            let missing_ref = linker_lib_re
                .captures(&reason)
                .or_else(|| linker_sym_re.captures(&reason))
                .map(|c| c[1].to_string());
            let entry = linker_map
                .entry((binary.clone(), reason.clone()))
                .or_insert_with(|| LinkerErrorEntry {
                    count: 0,
                    binary,
                    missing_ref,
                    reason,
                    sample: truncate_sample(line, include_samples),
                });
            entry.count += 1;
            continue;
        }

        // 5. ANRs
        if let Some(cap) = am_anr_re.captures(line) {
            counts.anrs.raw_hits += 1;
            let pkg = cap[1].trim().to_string();
            let reason = cap[2].trim().to_string();
            let key = (pkg.clone(), reason.clone());
            let entry = anr_map.entry(key).or_insert_with(|| AnrEntry {
                count: 0,
                package: pkg,
                reason: if reason.is_empty() { None } else { Some(reason) },
                sample: truncate_sample(line, include_samples),
            });
            entry.count += 1;
            continue;
        }
        if let Some(cap) = anr_in_re.captures(body) {
            counts.anrs.raw_hits += 1;
            let pkg = cap[1].trim().to_string();
            let key = (pkg.clone(), String::new());
            let entry = anr_map.entry(key.clone()).or_insert_with(|| AnrEntry {
                count: 0,
                package: pkg,
                reason: None,
                sample: truncate_sample(line, include_samples),
            });
            entry.count += 1;
            pending_anr_key = Some(key);
            continue;
        }

        // 6. Kernel panics / Oops / Call trace / init failures
        let kernel_hit = if body.contains("Kernel panic") {
            Some(("kernel_panic", body.to_string()))
        } else if body.contains("Oops:") {
            Some(("oops", body.to_string()))
        } else if body.to_ascii_lowercase().contains("call trace:") {
            Some(("call_trace", body.to_string()))
        } else {
            init_fail_re
                .captures(body)
                .map(|c| ("init_error", c[1].trim().to_string()))
        };
        if let Some((kind, summary)) = kernel_hit {
            counts.kernel_panics.raw_hits += 1;
            let k = (kind.to_string(), summary.clone());
            let entry = kernel_map.entry(k).or_insert_with(|| KernelPanicEntry {
                count: 0,
                kind: kind.to_string(),
                summary,
                sample: truncate_sample(line, include_samples),
            });
            entry.count += 1;
        }
    }

    flush_fatal(
        &mut pending_fatal,
        &mut fatal_map,
        &mut counts.fatal_exceptions.raw_hits,
        include_samples,
    );
    flush_tombstone(
        &mut pending_tomb,
        &mut native_map,
        &mut counts.native_crashes.raw_hits,
        include_samples,
    );

    fn finalize<T>(
        values: impl IntoIterator<Item = T>,
        count_fn: impl Fn(&T) -> usize,
        max_items: usize,
    ) -> (usize, Vec<T>) {
        let mut vec: Vec<T> = values.into_iter().collect();
        let unique = vec.len();
        vec.sort_by(|a, b| count_fn(b).cmp(&count_fn(a)));
        vec.truncate(max_items);
        (unique, vec)
    }

    let (u_avc, avc_denials) = finalize(avc_map.into_values(), |e| e.count, max_items);
    let (u_fat, fatal_exceptions) = finalize(fatal_map.into_values(), |e| e.count, max_items);
    let (u_nat, native_crashes) = finalize(native_map.into_values(), |e| e.count, max_items);
    let (u_lnk, linker_errors) = finalize(linker_map.into_values(), |e| e.count, max_items);
    let (u_anr, anrs) = finalize(anr_map.into_values(), |e| e.count, max_items);
    let (u_krn, kernel_panics) = finalize(kernel_map.into_values(), |e| e.count, max_items);

    counts.avc_denials.unique_groups = u_avc;
    counts.fatal_exceptions.unique_groups = u_fat;
    counts.native_crashes.unique_groups = u_nat;
    counts.linker_errors.unique_groups = u_lnk;
    counts.anrs.unique_groups = u_anr;
    counts.kernel_panics.unique_groups = u_krn;

    Ok(FaultLogReport {
        log_path: log_path.display().to_string(),
        file_size_bytes,
        total_lines,
        max_items,
        include_samples,
        summary_counts: counts,
        avc_denials,
        fatal_exceptions,
        native_crashes,
        linker_errors,
        anrs,
        kernel_panics,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn merges_duplicate_avc_denials_with_counts() {
        let tmp = tempdir().unwrap();
        let path = tmp.path().join("logcat.txt");
        let content = "\
12-28 10:00:01.000  100  100 W init    : type=1400 audit(0.0:1): avc: denied { read open } for comm=\"cameraserver\" path=\"/dev/video0\" scontext=u:r:cameraserver:s0 tcontext=u:object_r:video_device:s0 tclass=chr_file permissive=0
12-28 10:00:02.000  100  100 W init    : type=1400 audit(0.0:2): avc:  denied  { read   open } for comm=\"cameraserver\" path=\"/dev/video1\" scontext=u:r:cameraserver:s0 tcontext=u:object_r:video_device:s0 tclass=chr_file permissive=0
12-28 10:00:03.000  100  100 W init    : type=1400 audit(0.0:3): avc: denied { write } for comm=\"mediaserver\" name=\"sock\" scontext=u:r:mediaserver:s0 tcontext=u:object_r:socket_device:s0 tclass=sock_file permissive=1
";
        std::fs::write(&path, content).unwrap();

        let rep = parse_fault_log(&path, Some(25), Some(true)).unwrap();
        assert_eq!(rep.summary_counts.avc_denials.raw_hits, 3);
        assert_eq!(rep.summary_counts.avc_denials.unique_groups, 2);
        assert_eq!(rep.avc_denials[0].count, 2);
        assert_eq!(rep.avc_denials[0].perms, "read open");
        assert_eq!(rep.avc_denials[0].permissive, Some(false));
        assert_eq!(rep.avc_denials[0].comm.as_deref(), Some("cameraserver"));
        assert_eq!(rep.avc_denials[1].count, 1);
        assert_eq!(rep.avc_denials[1].permissive, Some(true));
    }

    #[test]
    fn extracts_fatal_exception_top_5_frames() {
        let tmp = tempdir().unwrap();
        let path = tmp.path().join("crash.txt");
        let content = "\
12-28 10:01:00.123  2000  2000 E AndroidRuntime: FATAL EXCEPTION: main
12-28 10:01:00.123  2000  2000 E AndroidRuntime: Process: com.sec.android.diagmonagent, PID: 2000
12-28 10:01:00.123  2000  2000 E AndroidRuntime: java.lang.NullPointerException: Attempt to invoke virtual method
12-28 10:01:00.123  2000  2000 E AndroidRuntime: \tat com.sec.a.f1(A.java:10)
12-28 10:01:00.123  2000  2000 E AndroidRuntime: \tat com.sec.a.f2(A.java:20)
12-28 10:01:00.123  2000  2000 E AndroidRuntime: \tat com.sec.a.f3(A.java:30)
12-28 10:01:00.123  2000  2000 E AndroidRuntime: \tat com.sec.a.f4(A.java:40)
12-28 10:01:00.123  2000  2000 E AndroidRuntime: \tat com.sec.a.f5(A.java:50)
12-28 10:01:00.123  2000  2000 E AndroidRuntime: \tat com.sec.a.f6(A.java:60)
";
        std::fs::write(&path, content).unwrap();

        let rep = parse_fault_log(&path, None, Some(false)).unwrap();
        assert_eq!(rep.summary_counts.fatal_exceptions.raw_hits, 1);
        let fe = &rep.fatal_exceptions[0];
        assert_eq!(fe.process, "com.sec.android.diagmonagent");
        assert_eq!(fe.pid, Some(2000));
        assert_eq!(fe.thread.as_deref(), Some("main"));
        assert_eq!(fe.exception_type, "java.lang.NullPointerException");
        assert_eq!(fe.top_frames.len(), 5);
        assert!(fe.sample.is_none());
    }

    #[test]
    fn extracts_native_crash_and_linker_errors_and_anr() {
        let tmp = tempdir().unwrap();
        let path = tmp.path().join("native.txt");
        let content = "\
12-28 10:02:00.000   500   500 F DEBUG   : *** *** *** *** *** *** *** *** *** *** *** ***
12-28 10:02:00.001   500   500 F DEBUG   : pid: 412, tid: 412, name: mediaswcodec  >>> /apex/com.android.media.swcodec/bin/mediaswcodec <<<
12-28 10:02:00.002   500   500 F DEBUG   : signal 11 (SIGSEGV), code 1 (SEGV_MAPERR), fault addr 0x00000010
12-28 10:02:00.003   500   500 F DEBUG   : backtrace:
12-28 10:02:00.004   500   500 F DEBUG   :       #00 pc 00012345  /system/lib/libfoo.so (bar+12)
12-28 10:02:05.000   600   600 F linker  : CANNOT LINK EXECUTABLE \"/vendor/bin/cnd\": library \"vendor.qti.data.factory@2.0.so\" not found
12-28 10:02:06.000   601   601 F linker  : CANNOT LINK EXECUTABLE \"/vendor/bin/cnd\": library \"vendor.qti.data.factory@2.0.so\" not found
12-28 10:02:07.000   700   700 I am_anr  : [0,999,com.android.systemui,818466885,Input dispatching timed out]
12-28 10:02:08.000   800   800 E ActivityManager: ANR in com.sec.android.app.SecSetupWizard
12-28 10:02:08.001   800   800 E ActivityManager: Reason: Waiting for binder
";
        std::fs::write(&path, content).unwrap();

        let rep = parse_fault_log(&path, Some(25), Some(true)).unwrap();
        assert_eq!(rep.summary_counts.native_crashes.unique_groups, 1);
        assert_eq!(
            rep.native_crashes[0].binary,
            "/apex/com.android.media.swcodec/bin/mediaswcodec"
        );
        assert_eq!(rep.native_crashes[0].signal, "SIGSEGV");
        assert_eq!(rep.native_crashes[0].fault_addr.as_deref(), Some("0x00000010"));
        assert!(rep.native_crashes[0]
            .top_frame
            .as_deref()
            .unwrap()
            .contains("libfoo.so"));

        assert_eq!(rep.summary_counts.linker_errors.raw_hits, 2);
        assert_eq!(rep.summary_counts.linker_errors.unique_groups, 1);
        assert_eq!(
            rep.linker_errors[0].missing_ref.as_deref(),
            Some("vendor.qti.data.factory@2.0.so")
        );

        assert_eq!(rep.summary_counts.anrs.raw_hits, 2);
        assert!(rep.anrs.iter().any(|a| a.package == "com.android.systemui"));
        assert!(rep
            .anrs
            .iter()
            .any(|a| a.package == "com.sec.android.app.SecSetupWizard"
                && a.reason.as_deref() == Some("Waiting for binder")));
    }

    #[test]
    fn handles_invalid_utf8_in_pmsg_and_kernel_panics() {
        let tmp = tempdir().unwrap();
        let path = tmp.path().join("pmsg_ramoops.bin");
        let mut bytes = vec![0xFF, 0xFE, 0x00, 0x80, b'\n'];
        bytes.extend_from_slice(
            b"[   12.345678] init: service 'zygote' failed to start\n",
        );
        bytes.extend_from_slice(&[0xC3, 0x28]);
        bytes.extend_from_slice(
            b" [   15.000000] Kernel panic - not syncing: Attempted to kill init!\n",
        );
        std::fs::write(&path, bytes).unwrap();

        let rep = parse_fault_log(&path, Some(10), Some(true)).unwrap();
        assert_eq!(rep.total_lines, 3);
        assert_eq!(rep.summary_counts.kernel_panics.raw_hits, 2);
        assert!(rep
            .kernel_panics
            .iter()
            .any(|k| k.kind == "kernel_panic"));
        assert!(rep
            .kernel_panics
            .iter()
            .any(|k| k.kind == "init_error"));
    }
}

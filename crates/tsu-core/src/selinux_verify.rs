use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, watch};

use crate::bin_manager::{BinManager, LogLine};
use crate::error::{TsuError, TsuResult};

/// SELinux binary policy magic (`0xf97cff8c` little-endian -> `8c ff 7c f9`).
pub const SELINUX_POLICY_MAGIC: u32 = 0xf97c_ff8c;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContextMode {
    FileContexts,
    ServiceContexts,
    PropertyContexts,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CilCompileResult {
    pub ok: bool,
    pub exit_code: i32,
    pub out_sepolicy: PathBuf,
    pub out_fc: PathBuf,
    pub sepolicy_bytes: u64,
    pub magic_valid: bool,
    pub stdout: String,
    pub stderr: String,
    pub command_args: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextDiagnostic {
    pub file: String,
    pub line: Option<usize>,
    pub severity: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContextValidationResult {
    pub ok: bool,
    pub exit_code: i32,
    pub mode: ContextMode,
    pub diagnostics: Vec<ContextDiagnostic>,
    pub stdout: String,
    pub stderr: String,
    pub command_args: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckpolicyResult {
    pub ok: bool,
    pub exit_code: i32,
    pub output_path: PathBuf,
    pub output_bytes: u64,
    pub magic_valid: bool,
    pub stdout: String,
    pub stderr: String,
    pub command_args: Vec<String>,
}

/// Builds the exact argv vector passed directly to `secilc.exe` (no shell interpolation).
pub fn build_secilc_args(
    cil_paths: &[PathBuf],
    out_sepolicy: &Path,
    out_fc: &Path,
    policy_ver: u32,
    disable_neverallow: bool,
) -> TsuResult<Vec<OsString>> {
    if cil_paths.is_empty() {
        return Err(TsuError::InvalidArgument(
            "compile_cil_policy requires at least one .cil file".to_string(),
        ));
    }
    if !(15..=35).contains(&policy_ver) {
        return Err(TsuError::InvalidArgument(format!(
            "Invalid SELinux policy version {policy_ver} (expected 15..=35)"
        )));
    }

    let mut args: Vec<OsString> = vec![
        OsString::from("-m"),
        OsString::from("-M"),
        OsString::from("true"),
        OsString::from("-G"),
    ];
    if disable_neverallow {
        args.push(OsString::from("-N"));
    }
    args.push(OsString::from("-c"));
    args.push(OsString::from(policy_ver.to_string()));
    args.push(OsString::from("-o"));
    args.push(out_sepolicy.as_os_str().to_os_string());
    args.push(OsString::from("-f"));
    args.push(out_fc.as_os_str().to_os_string());
    for p in cil_paths {
        args.push(p.as_os_str().to_os_string());
    }
    Ok(args)
}

/// Builds the exact argv vector passed directly to `checkfc.exe` (no shell interpolation).
pub fn build_checkfc_args(
    sepolicy_path: &Path,
    context_paths: &[PathBuf],
    mode: ContextMode,
    allow_empty: bool,
) -> TsuResult<Vec<OsString>> {
    if context_paths.is_empty() {
        return Err(TsuError::InvalidArgument(
            "validate_contexts requires at least one contexts file".to_string(),
        ));
    }

    let mut args: Vec<OsString> = Vec::new();
    match mode {
        ContextMode::FileContexts => {}
        ContextMode::ServiceContexts => args.push(OsString::from("-s")),
        ContextMode::PropertyContexts => args.push(OsString::from("-p")),
    }
    if allow_empty {
        args.push(OsString::from("-e"));
    }
    args.push(OsString::from("-l"));
    args.push(OsString::from("-v"));
    args.push(sepolicy_path.as_os_str().to_os_string());
    for p in context_paths {
        args.push(p.as_os_str().to_os_string());
    }
    Ok(args)
}

fn check_sepolicy_magic(path: &Path) -> (u64, bool) {
    let Ok(bytes) = fs::read(path) else {
        return (0, false);
    };
    let len = bytes.len() as u64;
    if bytes.len() < 4 {
        return (len, false);
    }
    let magic = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    (len, magic == SELINUX_POLICY_MAGIC)
}

/// Parses `checkfc.exe` stderr lines (`<file>:<line>: error|warning: <msg>` or `<file>: error: <msg>`).
pub fn parse_checkfc_diagnostics(stderr: &str) -> Vec<ContextDiagnostic> {
    let mut out = Vec::new();
    for raw_line in stderr.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some((prefix, msg)) = line.split_once(": error: ") {
            let (file, line_no) = split_file_and_line(prefix);
            out.push(ContextDiagnostic {
                file,
                line: line_no,
                severity: "error".to_string(),
                message: msg.to_string(),
            });
        } else if let Some((prefix, msg)) = line.split_once(": warning: ") {
            let (file, line_no) = split_file_and_line(prefix);
            out.push(ContextDiagnostic {
                file,
                line: line_no,
                severity: "warning".to_string(),
                message: msg.to_string(),
            });
        } else {
            out.push(ContextDiagnostic {
                file: String::new(),
                line: None,
                severity: "error".to_string(),
                message: line.to_string(),
            });
        }
    }
    out
}

fn split_file_and_line(prefix: &str) -> (String, Option<usize>) {
    if let Some((f, num)) = prefix.rsplit_once(':') {
        if let Ok(n) = num.parse::<usize>() {
            return (f.to_string(), Some(n));
        }
    }
    (prefix.to_string(), None)
}

/// Compiles Android `.cil` policy file(s) into binary `sepolicy` and `file_contexts` via `bin\secilc.exe`.
pub async fn compile_cil_policy(
    bin_mgr: &BinManager,
    cil_paths: &[PathBuf],
    out_sepolicy: &Path,
    out_fc: &Path,
    policy_ver: u32,
    disable_neverallow: bool,
) -> TsuResult<CilCompileResult> {
    compile_cil_policy_with_logs(
        bin_mgr,
        cil_paths,
        out_sepolicy,
        out_fc,
        policy_ver,
        disable_neverallow,
        None,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn compile_cil_policy_with_logs(
    bin_mgr: &BinManager,
    cil_paths: &[PathBuf],
    out_sepolicy: &Path,
    out_fc: &Path,
    policy_ver: u32,
    disable_neverallow: bool,
    log_tx: Option<mpsc::UnboundedSender<LogLine>>,
    cancel: Option<watch::Receiver<bool>>,
) -> TsuResult<CilCompileResult> {
    for p in cil_paths {
        if !p.is_file() {
            return Err(TsuError::InvalidArgument(format!(
                "CIL input file does not exist: {}",
                p.display()
            )));
        }
    }
    if let Some(parent) = out_sepolicy.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    if let Some(parent) = out_fc.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let args = build_secilc_args(cil_paths, out_sepolicy, out_fc, policy_ver, disable_neverallow)?;
    let command_args: Vec<String> = args
        .iter()
        .map(|a| a.to_string_lossy().to_string())
        .collect();

    let out = bin_mgr
        .run_command("secilc.exe", &args, None, log_tx, cancel)
        .await?;

    let (sepolicy_bytes, magic_valid) = if out.exit_code == 0 {
        check_sepolicy_magic(out_sepolicy)
    } else {
        (0, false)
    };

    Ok(CilCompileResult {
        ok: out.exit_code == 0 && magic_valid,
        exit_code: out.exit_code,
        out_sepolicy: out_sepolicy.to_path_buf(),
        out_fc: out_fc.to_path_buf(),
        sepolicy_bytes,
        magic_valid,
        stdout: out.stdout,
        stderr: out.stderr,
        command_args,
    })
}

/// Validates `file_contexts`, `service_contexts` (`-s`), or `property_contexts` (`-p`)
/// against a compiled binary `sepolicy` via `bin\checkfc.exe`.
pub async fn validate_contexts(
    bin_mgr: &BinManager,
    sepolicy_path: &Path,
    context_paths: &[PathBuf],
    mode: ContextMode,
    allow_empty: bool,
) -> TsuResult<ContextValidationResult> {
    validate_contexts_with_logs(
        bin_mgr,
        sepolicy_path,
        context_paths,
        mode,
        allow_empty,
        None,
        None,
    )
    .await
}

/// Groups service context files by Android binder daemon namespace so
/// `plat_service_contexts` (`servicemanager`), `vndservice_contexts` (`vndservicemanager`),
/// and `*hwservice_contexts` (`hwservicemanager`) are validated in separate `checkfc.exe -s`
/// invocations without false cross-namespace duplicate-key errors (e.g. `*`).
pub fn partition_service_context_namespaces(context_paths: &[PathBuf]) -> Vec<Vec<PathBuf>> {
    let mut svc_mgr = Vec::new();
    let mut vnd_mgr = Vec::new();
    let mut hw_mgr = Vec::new();

    for p in context_paths {
        let name = p
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if name.contains("vndservice") {
            vnd_mgr.push(p.clone());
        } else if name.contains("hwservice") {
            hw_mgr.push(p.clone());
        } else {
            svc_mgr.push(p.clone());
        }
    }

    let mut groups = Vec::new();
    if !svc_mgr.is_empty() {
        groups.push(svc_mgr);
    }
    if !vnd_mgr.is_empty() {
        groups.push(vnd_mgr);
    }
    if !hw_mgr.is_empty() {
        groups.push(hw_mgr);
    }
    groups
}

pub async fn validate_contexts_with_logs(
    bin_mgr: &BinManager,
    sepolicy_path: &Path,
    context_paths: &[PathBuf],
    mode: ContextMode,
    allow_empty: bool,
    log_tx: Option<mpsc::UnboundedSender<LogLine>>,
    cancel: Option<watch::Receiver<bool>>,
) -> TsuResult<ContextValidationResult> {
    if !sepolicy_path.is_file() {
        return Err(TsuError::InvalidArgument(format!(
            "sepolicy file does not exist: {}",
            sepolicy_path.display()
        )));
    }
    for p in context_paths {
        if !p.is_file() {
            return Err(TsuError::InvalidArgument(format!(
                "Contexts file does not exist: {}",
                p.display()
            )));
        }
    }

    let groups: Vec<Vec<PathBuf>> = if mode == ContextMode::ServiceContexts {
        partition_service_context_namespaces(context_paths)
    } else {
        vec![context_paths.to_vec()]
    };

    if groups.is_empty() {
        return Err(TsuError::InvalidArgument(
            "validate_contexts requires at least one contexts file".to_string(),
        ));
    }

    let mut all_ok = true;
    let mut final_exit = 0i32;
    let mut all_diags = Vec::new();
    let mut all_stdout = String::new();
    let mut all_stderr = String::new();
    let mut all_cmd_args = Vec::new();

    for (idx, group) in groups.iter().enumerate() {
        let args = build_checkfc_args(sepolicy_path, group, mode, allow_empty)?;
        if idx > 0 {
            all_cmd_args.push("&&".to_string());
            all_cmd_args.push("checkfc.exe".to_string());
        }
        all_cmd_args.extend(args.iter().map(|a| a.to_string_lossy().to_string()));

        let out = bin_mgr
            .run_command("checkfc.exe", &args, None, log_tx.clone(), cancel.clone())
            .await?;

        if out.exit_code != 0 {
            all_ok = false;
            if final_exit == 0 {
                final_exit = out.exit_code;
            }
        }
        if !out.stdout.is_empty() {
            if !all_stdout.is_empty() && !all_stdout.ends_with('\n') {
                all_stdout.push('\n');
            }
            all_stdout.push_str(&out.stdout);
        }
        if !out.stderr.is_empty() {
            if !all_stderr.is_empty() && !all_stderr.ends_with('\n') {
                all_stderr.push('\n');
            }
            all_stderr.push_str(&out.stderr);
        }
        all_diags.extend(parse_checkfc_diagnostics(&out.stderr));
    }

    Ok(ContextValidationResult {
        ok: all_ok,
        exit_code: final_exit,
        mode,
        diagnostics: all_diags,
        stdout: all_stdout,
        stderr: all_stderr,
        command_args: all_cmd_args,
    })
}

/// Builds argv for `checkpolicy.exe` compiling `.conf` -> binary (`-M -c <ver> -o <out> <conf>`)
/// or exporting `.conf` -> `.cil` (`-M -C -o <out> <conf>`).
pub fn build_checkpolicy_conf_args(
    conf_path: &Path,
    out_path: &Path,
    policy_ver: u32,
    export_cil: bool,
) -> TsuResult<Vec<OsString>> {
    if !export_cil && !(15..=33).contains(&policy_ver) {
        return Err(TsuError::InvalidArgument(format!(
            "Invalid checkpolicy version {policy_ver} (expected 15..=33)"
        )));
    }
    let mut args = vec![OsString::from("-M")];
    if export_cil {
        args.push(OsString::from("-C"));
    } else {
        args.push(OsString::from("-c"));
        args.push(OsString::from(policy_ver.to_string()));
    }
    args.push(OsString::from("-o"));
    args.push(out_path.as_os_str().to_os_string());
    args.push(conf_path.as_os_str().to_os_string());
    Ok(args)
}

/// Builds argv for `checkpolicy.exe` decompiling binary `sepolicy` -> `.cil` (`-M -b -C -o <out_cil> <sepolicy>`).
pub fn build_checkpolicy_decompile_args(sepolicy_path: &Path, out_cil: &Path) -> Vec<OsString> {
    vec![
        OsString::from("-M"),
        OsString::from("-b"),
        OsString::from("-C"),
        OsString::from("-o"),
        out_cil.as_os_str().to_os_string(),
        sepolicy_path.as_os_str().to_os_string(),
    ]
}

/// Compiles a SELinux `policy.conf` into binary `sepolicy` (or exports `.cil` when `export_cil == true`)
/// via `bin\checkpolicy.exe`.
pub async fn compile_conf_policy(
    bin_mgr: &BinManager,
    conf_path: &Path,
    out_path: &Path,
    policy_ver: u32,
    export_cil: bool,
) -> TsuResult<CheckpolicyResult> {
    if !conf_path.is_file() {
        return Err(TsuError::InvalidArgument(format!(
            "policy.conf input file does not exist: {}",
            conf_path.display()
        )));
    }
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let args = build_checkpolicy_conf_args(conf_path, out_path, policy_ver, export_cil)?;
    let command_args: Vec<String> = args
        .iter()
        .map(|a| a.to_string_lossy().to_string())
        .collect();

    let out = bin_mgr
        .run_command("checkpolicy.exe", &args, None, None, None)
        .await?;

    let (output_bytes, magic_valid) = if out.exit_code == 0 {
        if export_cil {
            let len = fs::metadata(out_path).map(|m| m.len()).unwrap_or(0);
            (len, false)
        } else {
            check_sepolicy_magic(out_path)
        }
    } else {
        (0, false)
    };

    let ok = out.exit_code == 0 && if export_cil { output_bytes > 0 } else { magic_valid };
    Ok(CheckpolicyResult {
        ok,
        exit_code: out.exit_code,
        output_path: out_path.to_path_buf(),
        output_bytes,
        magic_valid,
        stdout: out.stdout,
        stderr: out.stderr,
        command_args,
    })
}

/// Decompiles a compiled binary `sepolicy` into `.cil` text via `bin\checkpolicy.exe -M -b -C`.
pub async fn decompile_policy_to_cil(
    bin_mgr: &BinManager,
    sepolicy_path: &Path,
    out_cil: &Path,
) -> TsuResult<CheckpolicyResult> {
    if !sepolicy_path.is_file() {
        return Err(TsuError::InvalidArgument(format!(
            "sepolicy input file does not exist: {}",
            sepolicy_path.display()
        )));
    }
    if let Some(parent) = out_cil.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let args = build_checkpolicy_decompile_args(sepolicy_path, out_cil);
    let command_args: Vec<String> = args
        .iter()
        .map(|a| a.to_string_lossy().to_string())
        .collect();

    let out = bin_mgr
        .run_command("checkpolicy.exe", &args, None, None, None)
        .await?;

    let output_bytes = if out.exit_code == 0 {
        fs::metadata(out_cil).map(|m| m.len()).unwrap_or(0)
    } else {
        0
    };

    Ok(CheckpolicyResult {
        ok: out.exit_code == 0 && output_bytes > 0,
        exit_code: out.exit_code,
        output_path: out_cil.to_path_buf(),
        output_bytes,
        magic_valid: false,
        stdout: out.stdout,
        stderr: out.stderr,
        command_args,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelinuxFixSuggestion {
    pub title: String,
    pub target_kind: String, // "cil" | "file_contexts"
    pub target_file: Option<String>,
    pub line: Option<usize>,
    pub snippet: String,
    pub explanation: String,
}

/// Generates static, copyable `.cil` or `file_contexts` fix previews from `checkfc`/`checkpolicy`/`secilc` diagnostics.
pub fn suggest_selinux_fixes(
    diagnostics: &[ContextDiagnostic],
    raw_stderr: &str,
) -> Vec<SelinuxFixSuggestion> {
    use regex::Regex;
    use std::collections::BTreeSet;

    let mut out = Vec::new();
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();

    let re_undef_type =
        Regex::new(r"(?i)(?:type\s+([a-zA-Z0-9_]+)\s+is\s+not\s+defined|unknown\s+type\s+([a-zA-Z0-9_]+))")
            .unwrap();
    let re_ctx_parts =
        Regex::new(r"u:([a-zA-Z0-9_]+):([a-zA-Z0-9_]+):s0").unwrap();
    let re_dup_regex =
        Regex::new(r#"(?i)(?:Duplicate regular expression|multiple different specifications for)\s+["']?([^"'\s]+)["']?"#)
            .unwrap();
    let re_role_invalid =
        Regex::new(r"(?i)role\s+([a-zA-Z0-9_]+)\s+is\s+not\s+valid\s+for\s+type\s+([a-zA-Z0-9_]+)")
            .unwrap();
    let re_neverallow =
        Regex::new(r"(?i)neverallow").unwrap();

    let mut items: Vec<(Option<String>, Option<usize>, String)> = diagnostics
        .iter()
        .map(|d| {
            (
                (!d.file.is_empty()).then(|| d.file.clone()),
                d.line,
                d.message.clone(),
            )
        })
        .collect();

    if items.is_empty() && !raw_stderr.trim().is_empty() {
        for line in raw_stderr.lines().map(str::trim).filter(|l| !l.is_empty()) {
            items.push((None, None, line.to_string()));
        }
    }

    for (file, line, msg) in items {
        if let Some(cap) = re_undef_type.captures(&msg) {
            let tname = cap
                .get(1)
                .or_else(|| cap.get(2))
                .map(|m| m.as_str())
                .unwrap_or("custom_file");
            let role = re_ctx_parts
                .captures(&msg)
                .and_then(|c| c.get(1))
                .map(|m| m.as_str())
                .unwrap_or("object_r");
            let snippet = format!(
                "(type {tname})\n(roletype {role} {tname})\n(typeattributeset file_type ({tname}))"
            );
            if seen.insert(("cil".to_string(), snippet.clone())) {
                out.push(SelinuxFixSuggestion {
                    title: format!("Declare missing SELinux type '{tname}' in .cil"),
                    target_kind: "cil".to_string(),
                    target_file: file.clone(),
                    line,
                    snippet,
                    explanation: format!(
                        "Defines type '{tname}' and binds it to role '{role}' and file_type attribute before compiling with secilc."
                    ),
                });
            }
            let fc_fallback = format!("/<target_path> -- u:{role}:vendor_file:s0");
            if seen.insert(("file_contexts".to_string(), fc_fallback.clone())) {
                out.push(SelinuxFixSuggestion {
                    title: format!("Or relabel context using existing type instead of '{tname}'"),
                    target_kind: "file_contexts".to_string(),
                    target_file: file.clone(),
                    line,
                    snippet: fc_fallback,
                    explanation: format!(
                        "Alternative to adding a new type: update the offending file_contexts line to an existing stock type."
                    ),
                });
            }
        }

        if let Some(cap) = re_role_invalid.captures(&msg) {
            let role = &cap[1];
            let tname = &cap[2];
            let snippet = format!("(roletype {role} {tname})");
            if seen.insert(("cil".to_string(), snippet.clone())) {
                out.push(SelinuxFixSuggestion {
                    title: format!("Bind role '{role}' to type '{tname}'"),
                    target_kind: "cil".to_string(),
                    target_file: file.clone(),
                    line,
                    snippet,
                    explanation: "Allows the specified SELinux role to associate with this type in CIL policy.".to_string(),
                });
            }
        }

        if let Some(cap) = re_dup_regex.captures(&msg) {
            let pattern = &cap[1];
            let snippet = format!(
                "# Keep only ONE authoritative specification for {pattern}:\n{pattern} -- u:object_r:vendor_file:s0"
            );
            if seen.insert(("file_contexts".to_string(), snippet.clone())) {
                out.push(SelinuxFixSuggestion {
                    title: format!("Deduplicate conflicting file_contexts regex '{pattern}'"),
                    target_kind: "file_contexts".to_string(),
                    target_file: file.clone(),
                    line,
                    snippet,
                    explanation: format!(
                        "Remove duplicate regex entries for '{pattern}' across plat/vendor/product file_contexts so checkfc passes."
                    ),
                });
            }
        }

        if re_neverallow.is_match(&msg) {
            let snippet = "; Review conflicting allow rule — do NOT bypass CTS neverallow.\n; Scope the rule to a dedicated vendor domain or remove the offending permission:\n; (allow <source_domain> <target_type> (file (read getattr open)))".to_string();
            if seen.insert(("cil".to_string(), snippet.clone())) {
                out.push(SelinuxFixSuggestion {
                    title: "Resolve neverallow policy conflict".to_string(),
                    target_kind: "cil".to_string(),
                    target_file: file.clone(),
                    line,
                    snippet,
                    explanation: "Narrow the offending allow rule or isolate the domain to comply with AOSP neverallow assertions.".to_string(),
                });
            }
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    const VALID_MINIMAL_CIL: &str = "\
(class file (read write open getattr))
(classorder (file))
(sid kernel)
(sidorder (kernel))
(sensitivity s0)
(sensitivityorder (s0))
(category c0)
(categoryorder (c0))
(sensitivitycategory s0 (c0))
(type kernel_t)
(type file_t)
(role system_r)
(roletype system_r kernel_t)
(roletype system_r file_t)
(user u)
(userrole u system_r)
(userlevel u (s0))
(userrange u ((s0) (s0 (c0))))
(sidcontext kernel (u system_r kernel_t ((s0) (s0))))
(allow kernel_t file_t (file (read write)))
(filecon \"/system/bin/test\" file (u system_r file_t ((s0) (s0))))
";

    #[test]
    fn builds_secilc_and_checkfc_command_args_safely() {
        let cil = vec![PathBuf::from("a.cil"), PathBuf::from("b.cil")];
        let args = build_secilc_args(
            &cil,
            Path::new("out/sepolicy"),
            Path::new("out/fc"),
            30,
            true,
        )
        .unwrap();
        let strs: Vec<String> = args
            .iter()
            .map(|s| s.to_string_lossy().to_string())
            .collect();
        assert_eq!(
            strs,
            vec![
                "-m",
                "-M",
                "true",
                "-G",
                "-N",
                "-c",
                "30",
                "-o",
                "out/sepolicy",
                "-f",
                "out/fc",
                "a.cil",
                "b.cil"
            ]
        );

        let args_no_n = build_secilc_args(
            &cil,
            Path::new("out/sepolicy"),
            Path::new("out/fc"),
            33,
            false,
        )
        .unwrap();
        assert!(!args_no_n.iter().any(|s| s == "-N"));

        let fc_args = build_checkfc_args(
            Path::new("sepolicy"),
            &[PathBuf::from("svc_contexts")],
            ContextMode::ServiceContexts,
            true,
        )
        .unwrap();
        let fc_strs: Vec<String> = fc_args
            .iter()
            .map(|s| s.to_string_lossy().to_string())
            .collect();
        assert_eq!(
            fc_strs,
            vec!["-s", "-e", "-l", "-v", "sepolicy", "svc_contexts"]
        );
    }

    #[test]
    fn parses_checkfc_line_numbered_diagnostics() {
        let sample = "bad_fc:1: error: invalid context 'u:object_r:nope_t:s0': type nope_t is not defined\n\
                      bad_fc:4: warning: trailing whitespace\n";
        let diags = parse_checkfc_diagnostics(sample);
        assert_eq!(diags.len(), 2);
        assert_eq!(diags[0].file, "bad_fc");
        assert_eq!(diags[0].line, Some(1));
        assert_eq!(diags[0].severity, "error");
        assert!(diags[0].message.contains("nope_t"));
        assert_eq!(diags[1].line, Some(4));
        assert_eq!(diags[1].severity, "warning");
    }

    #[tokio::test]
    async fn live_smoke_test_secilc_and_checkfc_valid_and_invalid() {
        let mgr = BinManager::discover();
        if !mgr.has_binary("secilc.exe") || !mgr.has_binary("checkfc.exe") {
            return;
        }
        let tmp = TempDir::new().unwrap();

        // 1. Valid CIL -> secilc compiles with valid SELinux magic
        let valid_cil = tmp.path().join("valid.cil");
        fs::write(&valid_cil, VALID_MINIMAL_CIL).unwrap();
        let out_pol = tmp.path().join("sepolicy");
        let out_fc = tmp.path().join("file_contexts");

        let comp = compile_cil_policy(&mgr, &[valid_cil], &out_pol, &out_fc, 30, true)
            .await
            .unwrap();
        assert!(comp.ok, "secilc failed: {}", comp.stderr);
        assert_eq!(comp.exit_code, 0);
        assert!(comp.magic_valid);
        assert!(comp.sepolicy_bytes > 0);

        // 2. Valid file_contexts -> checkfc passes
        let fc_ok = validate_contexts(
            &mgr,
            &out_pol,
            &[out_fc],
            ContextMode::FileContexts,
            false,
        )
        .await
        .unwrap();
        assert!(fc_ok.ok, "checkfc failed on valid fc: {}", fc_ok.stderr);
        assert_eq!(fc_ok.exit_code, 0);

        // 3. Invalid CIL (undefined type) -> secilc fails cleanly
        let bad_cil = tmp.path().join("bad.cil");
        fs::write(
            &bad_cil,
            format!("{VALID_MINIMAL_CIL}\n(allow bad_src_t bad_dst_t (file (read)))\n"),
        )
        .unwrap();
        let bad_comp = compile_cil_policy(
            &mgr,
            &[bad_cil],
            &tmp.path().join("bad_pol"),
            &tmp.path().join("bad_fc"),
            30,
            true,
        )
        .await
        .unwrap();
        assert!(!bad_comp.ok);
        assert_ne!(bad_comp.exit_code, 0);

        // 4. Invalid context (undefined type) -> checkfc fails with line-numbered diagnostic
        let bad_ctx_file = tmp.path().join("bad_contexts");
        fs::write(
            &bad_ctx_file,
            "/system/bin/x -- u:system_r:nonexistent_t:s0\n",
        )
        .unwrap();
        let fc_bad = validate_contexts(
            &mgr,
            &out_pol,
            &[bad_ctx_file],
            ContextMode::FileContexts,
            false,
        )
        .await
        .unwrap();
        assert!(!fc_bad.ok);
        assert_ne!(fc_bad.exit_code, 0);
        assert!(
            fc_bad
                .diagnostics
                .iter()
                .any(|d| d.line == Some(1) && d.message.contains("nonexistent_t")),
            "Expected line 1 diagnostic for nonexistent_t, got: {:?}",
            fc_bad.diagnostics
        );
    }

    const VALID_MINIMAL_CONF: &str = "\
# handle_unknown deny
class file
sid kernel
class file { read write open getattr }
sensitivity s0;
dominance { s0 }
category c0;
level s0:c0;
mlsconstrain file { read write } l1 == l2;
type kernel_t;
type file_t;
allow kernel_t file_t:file { read write };
role system_r;
role system_r types { kernel_t file_t };
user u roles system_r level s0 range s0 - s0:c0;
sid kernel u:system_r:kernel_t:s0 - s0
";

    #[test]
    fn builds_checkpolicy_command_args_safely() {
        let bin_args = build_checkpolicy_conf_args(
            Path::new("policy.conf"),
            Path::new("out/sepolicy"),
            30,
            false,
        )
        .unwrap();
        let bin_strs: Vec<String> = bin_args
            .iter()
            .map(|s| s.to_string_lossy().to_string())
            .collect();
        assert_eq!(
            bin_strs,
            vec!["-M", "-c", "30", "-o", "out/sepolicy", "policy.conf"]
        );

        let cil_args = build_checkpolicy_conf_args(
            Path::new("policy.conf"),
            Path::new("out/policy.cil"),
            30,
            true,
        )
        .unwrap();
        let cil_strs: Vec<String> = cil_args
            .iter()
            .map(|s| s.to_string_lossy().to_string())
            .collect();
        assert_eq!(
            cil_strs,
            vec!["-M", "-C", "-o", "out/policy.cil", "policy.conf"]
        );

        let dec_args = build_checkpolicy_decompile_args(
            Path::new("in/sepolicy"),
            Path::new("out/decompiled.cil"),
        );
        let dec_strs: Vec<String> = dec_args
            .iter()
            .map(|s| s.to_string_lossy().to_string())
            .collect();
        assert_eq!(
            dec_strs,
            vec!["-M", "-b", "-C", "-o", "out/decompiled.cil", "in/sepolicy"]
        );
    }

    #[tokio::test]
    async fn live_smoke_test_checkpolicy_conf_cil_secilc_roundtrip_and_broken_conf() {
        let mgr = BinManager::discover();
        if !mgr.has_binary("checkpolicy.exe") || !mgr.has_binary("secilc.exe") {
            return;
        }
        let tmp = TempDir::new().unwrap();

        let conf = tmp.path().join("valid.conf");
        fs::write(&conf, VALID_MINIMAL_CONF).unwrap();

        // 1. .conf -> binary sepolicy
        let out_bin = tmp.path().join("from_conf.bin");
        let bin_res = compile_conf_policy(&mgr, &conf, &out_bin, 30, false)
            .await
            .unwrap();
        assert!(bin_res.ok, "checkpolicy bin failed: {}", bin_res.stderr);
        assert!(bin_res.magic_valid);

        // 2. .conf -> .cil -> secilc.exe round-trip
        let out_cil = tmp.path().join("from_conf.cil");
        let cil_res = compile_conf_policy(&mgr, &conf, &out_cil, 30, true)
            .await
            .unwrap();
        assert!(cil_res.ok, "checkpolicy -C failed: {}", cil_res.stderr);
        assert!(cil_res.output_bytes > 0);

        let rt = compile_cil_policy(
            &mgr,
            &[out_cil],
            &tmp.path().join("rt_sepolicy"),
            &tmp.path().join("rt_fc"),
            30,
            true,
        )
        .await
        .unwrap();
        assert!(rt.ok, "secilc roundtrip failed: {}", rt.stderr);
        assert!(rt.magic_valid);

        // 3. Binary -> .cil decompile (-M -b -C)
        let dec_cil = tmp.path().join("decompiled.cil");
        let dec = decompile_policy_to_cil(&mgr, &out_bin, &dec_cil)
            .await
            .unwrap();
        assert!(dec.ok, "checkpolicy -b -C failed: {}", dec.stderr);
        assert!(dec.output_bytes > 0);

        // 4. Broken .conf (undefined type) -> non-zero error
        let broken = tmp.path().join("broken.conf");
        fs::write(
            &broken,
            VALID_MINIMAL_CONF.replace(
                "allow kernel_t file_t:file { read write };",
                "allow bogus_src_t bogus_dst_t:file { read };",
            ),
        )
        .unwrap();
        let bad_res = compile_conf_policy(
            &mgr,
            &broken,
            &tmp.path().join("broken.bin"),
            30,
            false,
        )
        .await
        .unwrap();
        assert!(!bad_res.ok);
        assert_ne!(bad_res.exit_code, 0);
        assert!(
            bad_res.stderr.contains("bogus_src_t"),
            "Expected undefined type diagnostic, got: {}",
            bad_res.stderr
        );
    }

    #[tokio::test]
    async fn service_contexts_separates_plat_and_vnd_namespaces_with_shared_wildcard() {
        let groups = partition_service_context_namespaces(&[
            PathBuf::from("system/etc/selinux/plat_service_contexts"),
            PathBuf::from("vendor/etc/selinux/vndservice_contexts"),
            PathBuf::from("system/etc/selinux/plat_hwservice_contexts"),
            PathBuf::from("vendor/etc/selinux/vendor_hwservice_contexts"),
        ]);
        assert_eq!(groups.len(), 3);
        assert_eq!(groups[0].len(), 1);
        assert_eq!(groups[1].len(), 1);
        assert_eq!(groups[2].len(), 2);

        let mgr = BinManager::discover();
        if !mgr.has_binary("secilc.exe") || !mgr.has_binary("checkfc.exe") {
            return;
        }
        let tmp = TempDir::new().unwrap();

        let cil = tmp.path().join("svc.cil");
        fs::write(&cil, VALID_MINIMAL_CIL).unwrap();
        let out_pol = tmp.path().join("sepolicy");
        let out_fc = tmp.path().join("fc");
        let comp = compile_cil_policy(&mgr, &[cil], &out_pol, &out_fc, 30, true)
            .await
            .unwrap();
        assert!(comp.ok, "secilc failed: {}", comp.stderr);

        let plat_svc = tmp.path().join("plat_service_contexts");
        let vnd_svc = tmp.path().join("vndservice_contexts");
        fs::write(&plat_svc, "* u:system_r:file_t:s0\nWlanDutService u:system_r:file_t:s0\n")
            .unwrap();
        fs::write(&vnd_svc, "* u:system_r:file_t:s0\nWlanDutService u:system_r:file_t:s0\n")
            .unwrap();

        let res = validate_contexts(
            &mgr,
            &out_pol,
            &[plat_svc, vnd_svc],
            ContextMode::ServiceContexts,
            false,
        )
        .await
        .unwrap();
        assert!(
            res.ok,
            "Separate plat/vnd service namespaces with shared '*' must pass; stderr: {}",
            res.stderr
        );
        assert_eq!(res.exit_code, 0);
        assert!(res.diagnostics.is_empty());
    }

    #[test]
    fn generates_cil_and_file_contexts_fix_snippets_from_diagnostics() {
        let diags = parse_checkfc_diagnostics(
            "vendor_file_contexts:12: error: invalid context 'u:object_r:vendor_custom_t:s0': type vendor_custom_t is not defined\n\
             vendor_file_contexts:18: error: Duplicate regular expression \"/vendor/bin/foo\"\n",
        );
        let suggestions = suggest_selinux_fixes(&diags, "");
        assert!(suggestions.iter().any(|s| s.target_kind == "cil" && s.snippet.contains("(type vendor_custom_t)")));
        assert!(suggestions.iter().any(|s| s.target_kind == "file_contexts" && s.snippet.contains("/vendor/bin/foo")));
    }
}

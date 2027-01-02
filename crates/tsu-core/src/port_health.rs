use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

use crate::apex::scan_apex_modules;
use crate::bin_manager::BinManager;
use crate::boot_repack::{inspect_boot_summary, list_unpacked_boot_workspaces};
use crate::elf_audit::audit_workspace_elf_deps;
use crate::error::TsuResult;
use crate::f2fs::{check_f2fs_tools, inspect_f2fs_file};
use crate::project_manager::{clean_display_path, validate_slug, ProjectManager};
use crate::prop_editor::{parse_prop_file, scan_prop_files};
use crate::selinux_verify::{validate_contexts, ContextMode};
use crate::super_img::{check_super_tools, inspect_super_image};
use crate::vintf_check::{check_vintf_bidirectional, discover_vintf_xmls};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum HealthSeverity {
    Critical = 0,
    Warning = 1,
    Pass = 2,
    Skip = 3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PortHealthVerdict {
    CriticalBootloopRisk,
    Warning,
    Pass,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PortHealthCounts {
    pub critical: usize,
    pub warning: usize,
    pub pass: usize,
    pub skipped: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortHealthFinding {
    pub check_id: String,
    pub category: String,
    pub severity: HealthSeverity,
    pub summary: String,
    pub target_path: Option<String>,
    pub remediation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortHealthReport {
    pub project_slug: String,
    pub verdict: PortHealthVerdict,
    pub counts: PortHealthCounts,
    pub findings: Vec<PortHealthFinding>,
    pub generated_at: String,
}

pub fn build_port_health_report(
    project_slug: &str,
    mut findings: Vec<PortHealthFinding>,
) -> PortHealthReport {
    for f in &mut findings {
        if let Some(ref tp) = f.target_path {
            f.target_path = Some(clean_display_path(Path::new(tp)));
        }
    }

    findings.sort_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then_with(|| a.category.cmp(&b.category))
            .then_with(|| a.check_id.cmp(&b.check_id))
    });

    let mut counts = PortHealthCounts::default();
    for f in &findings {
        match f.severity {
            HealthSeverity::Critical => counts.critical += 1,
            HealthSeverity::Warning => counts.warning += 1,
            HealthSeverity::Pass => counts.pass += 1,
            HealthSeverity::Skip => counts.skipped += 1,
        }
    }

    let verdict = if counts.critical > 0 {
        PortHealthVerdict::CriticalBootloopRisk
    } else if counts.warning > 0 {
        PortHealthVerdict::Warning
    } else {
        PortHealthVerdict::Pass
    };

    PortHealthReport {
        project_slug: project_slug.to_string(),
        verdict,
        counts,
        findings,
        generated_at: Utc::now().to_rfc3339(),
    }
}

fn check_vintf_health(project_dir: &Path, findings: &mut Vec<PortHealthFinding>) {
    let part_root = project_dir.join("work/partitions");
    let mut fw_manifests = Vec::new();
    let mut fw_matrices = Vec::new();
    let mut vendor_manifests = Vec::new();
    let mut vendor_matrices = Vec::new();

    for rel in [
        "system/etc/vintf",
        "system/system/etc/vintf",
        "system_ext/etc/vintf",
        "product/etc/vintf",
    ] {
        let dir = part_root.join(rel);
        let (m, cm) = discover_vintf_xmls(&dir);
        fw_manifests.extend(m);
        fw_matrices.extend(cm);
    }

    for rel in ["vendor/etc/vintf", "odm/etc/vintf"] {
        let dir = part_root.join(rel);
        let (m, cm) = discover_vintf_xmls(&dir);
        vendor_manifests.extend(m);
        vendor_matrices.extend(cm);
    }

    let has_pair = (!vendor_manifests.is_empty() && !fw_matrices.is_empty())
        || (!fw_manifests.is_empty() && !vendor_matrices.is_empty());

    if !has_pair {
        findings.push(PortHealthFinding {
            check_id: "vintf.bidirectional".to_string(),
            category: "VINTF".to_string(),
            severity: HealthSeverity::Skip,
            summary: "Skipped VINTF check: unpacked framework/vendor etc/vintf manifest + compatibility_matrix pair not found.".to_string(),
            target_path: Some(clean_display_path(&part_root)),
            remediation: "Unpack system and vendor partitions so etc/vintf XMLs are available for VINTF verification.".to_string(),
        });
        return;
    }

    match check_vintf_bidirectional(&fw_manifests, &fw_matrices, &vendor_manifests, &vendor_matrices) {
        Ok(report) => {
            if !report.compatible {
                let sample_detail = report
                    .framework_matrix_vs_vendor_manifest
                    .as_ref()
                    .and_then(|r| r.findings.first())
                    .or_else(|| {
                        report
                            .vendor_matrix_vs_framework_manifest
                            .as_ref()
                            .and_then(|r| r.findings.first())
                    })
                    .map(|f| {
                        format!(
                            " Example: {} — {}",
                            f.hal.as_deref().unwrap_or("vintf"),
                            f.message
                        )
                    })
                    .unwrap_or_default();
                findings.push(PortHealthFinding {
                    check_id: "vintf.bidirectional".to_string(),
                    category: "VINTF".to_string(),
                    severity: HealthSeverity::Critical,
                    summary: format!(
                        "VINTF incompatible: {} error(s), {} warning(s).{}",
                        report.error_count, report.warn_count, sample_detail
                    ),
                    target_path: vendor_manifests
                        .first()
                        .or_else(|| fw_matrices.first())
                        .map(|p| clean_display_path(p)),
                    remediation: "Align vendor manifest HAL versions/instances or framework compatibility_matrix.xml before repacking.".to_string(),
                });
            } else if report.warn_count > 0 {
                findings.push(PortHealthFinding {
                    check_id: "vintf.bidirectional".to_string(),
                    category: "VINTF".to_string(),
                    severity: HealthSeverity::Warning,
                    summary: format!(
                        "VINTF compatible with {} warning(s).",
                        report.warn_count
                    ),
                    target_path: vendor_manifests.first().map(|p| clean_display_path(p)),
                    remediation: "Inspect VINTF warnings (deprecated/optional HAL versions) using the check_vintf MCP tool.".to_string(),
                });
            } else {
                findings.push(PortHealthFinding {
                    check_id: "vintf.bidirectional".to_string(),
                    category: "VINTF".to_string(),
                    severity: HealthSeverity::Pass,
                    summary: "Bidirectional VINTF compatibility passed with 0 errors and 0 warnings.".to_string(),
                    target_path: vendor_manifests.first().map(|p| clean_display_path(p)),
                    remediation: "No action needed.".to_string(),
                });
            }
        }
        Err(e) => {
            findings.push(PortHealthFinding {
                check_id: "vintf.bidirectional".to_string(),
                category: "VINTF".to_string(),
                severity: HealthSeverity::Warning,
                summary: format!("VINTF XML parsing failed: {e}"),
                target_path: Some(clean_display_path(&part_root)),
                remediation: "Verify etc/vintf XML files are well-formed UTF-8 XML.".to_string(),
            });
        }
    }
}

async fn check_selinux_health(
    project_dir: &Path,
    bin_mgr: &BinManager,
    findings: &mut Vec<PortHealthFinding>,
) {
    let mut sepolicy_files: Vec<PathBuf> = Vec::new();
    let mut file_contexts: Vec<PathBuf> = Vec::new();
    let mut cil_files: Vec<PathBuf> = Vec::new();

    for sub in ["work/config", "work/partitions", "out"] {
        let root = project_dir.join(sub);
        if !root.is_dir() {
            continue;
        }
        for entry in WalkDir::new(&root)
            .max_depth(8)
            .into_iter()
            .filter_map(|e| e.ok())
        {
            let p = entry.path();
            if !p.is_file() {
                continue;
            }
            let fname = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if fname == "sepolicy" || fname == "precompiled_sepolicy" || fname.ends_with(".sepolicy") {
                sepolicy_files.push(p.to_path_buf());
            } else if fname.contains("file_contexts") {
                file_contexts.push(p.to_path_buf());
            } else if fname.ends_with(".cil") {
                cil_files.push(p.to_path_buf());
            }
        }
    }

    if sepolicy_files.is_empty() && file_contexts.is_empty() && cil_files.is_empty() {
        findings.push(PortHealthFinding {
            check_id: "selinux.consistency".to_string(),
            category: "SELinux".to_string(),
            severity: HealthSeverity::Skip,
            summary: "Skipped SELinux check: no sepolicy, file_contexts, or .cil files found in workspace.".to_string(),
            target_path: Some(clean_display_path(&project_dir.join("work"))),
            remediation: "Unpack system/vendor partitions to audit SELinux contexts and CIL policies.".to_string(),
        });
        return;
    }

    if let (Some(sepolicy), false) = (sepolicy_files.first(), file_contexts.is_empty()) {
        if !bin_mgr.has_binary("checkfc.exe") {
            findings.push(PortHealthFinding {
                check_id: "selinux.checkfc".to_string(),
                category: "SELinux".to_string(),
                severity: HealthSeverity::Warning,
                summary: "SELinux policy + file_contexts detected, but checkfc.exe is missing from bin/.".to_string(),
                target_path: Some(clean_display_path(sepolicy)),
                remediation: "Restore checkfc.exe in bin/ to run static file_contexts validation.".to_string(),
            });
            return;
        }
        let fc_slice = &file_contexts[..file_contexts.len().min(6)];
        match validate_contexts(bin_mgr, sepolicy, fc_slice, ContextMode::FileContexts, false).await {
            Ok(res) if res.ok => {
                findings.push(PortHealthFinding {
                    check_id: "selinux.checkfc".to_string(),
                    category: "SELinux".to_string(),
                    severity: HealthSeverity::Pass,
                    summary: format!(
                        "Static checkfc validated {} file_contexts file(s) against compiled sepolicy.",
                        fc_slice.len()
                    ),
                    target_path: Some(clean_display_path(sepolicy)),
                    remediation: "No action needed.".to_string(),
                });
            }
            Ok(res) => {
                let first_diag = res
                    .diagnostics
                    .first()
                    .map(|d| d.message.clone())
                    .unwrap_or_else(|| res.stderr.lines().next().unwrap_or("context mismatch").to_string());
                findings.push(PortHealthFinding {
                    check_id: "selinux.checkfc".to_string(),
                    category: "SELinux".to_string(),
                    severity: HealthSeverity::Critical,
                    summary: format!(
                        "SELinux checkfc failed ({} diagnostic(s)): {}",
                        res.diagnostics.len().max(1),
                        first_diag
                    ),
                    target_path: Some(clean_display_path(sepolicy)),
                    remediation: "Open Compare/Diff -> SELinux Rule Builder to generate missing .cil type declarations or fix invalid file_contexts entries.".to_string(),
                });
            }
            Err(e) => {
                findings.push(PortHealthFinding {
                    check_id: "selinux.checkfc".to_string(),
                    category: "SELinux".to_string(),
                    severity: HealthSeverity::Warning,
                    summary: format!("checkfc execution error: {e}"),
                    target_path: Some(clean_display_path(sepolicy)),
                    remediation: "Inspect binary policy version and file_contexts syntax.".to_string(),
                });
            }
        }
    } else {
        findings.push(PortHealthFinding {
            check_id: "selinux.consistency".to_string(),
            category: "SELinux".to_string(),
            severity: HealthSeverity::Skip,
            summary: format!(
                "Partial SELinux files found ({} sepolicy, {} file_contexts, {} .cil); need both compiled sepolicy and file_contexts for checkfc.",
                sepolicy_files.len(),
                file_contexts.len(),
                cil_files.len()
            ),
            target_path: cil_files
                .first()
                .or_else(|| file_contexts.first())
                .map(|p| clean_display_path(p)),
            remediation: "Compile plat/vendor .cil files with secilc or unpack the partition containing precompiled_sepolicy.".to_string(),
        });
    }
}

fn check_build_props_health(
    pm: &ProjectManager,
    slug: &str,
    project_dir: &Path,
    findings: &mut Vec<PortHealthFinding>,
) {
    let Ok(prop_files) = scan_prop_files(pm, slug) else {
        findings.push(PortHealthFinding {
            check_id: "props.scan".to_string(),
            category: "build.prop".to_string(),
            severity: HealthSeverity::Skip,
            summary: "Skipped build.prop audit: unable to scan prop files.".to_string(),
            target_path: None,
            remediation: "Unpack system/vendor partitions first.".to_string(),
        });
        return;
    };

    if prop_files.is_empty() {
        findings.push(PortHealthFinding {
            check_id: "props.critical_keys".to_string(),
            category: "build.prop".to_string(),
            severity: HealthSeverity::Skip,
            summary: "Skipped build.prop audit: no build.prop / default.prop files unpacked yet.".to_string(),
            target_path: Some(clean_display_path(&project_dir.join("work/partitions"))),
            remediation: "Unpack system, product, or vendor partitions to audit critical Treble/VNDK properties.".to_string(),
        });
        return;
    }

    let critical_keys = [
        "ro.treble.enabled",
        "ro.vndk.version",
        "ro.product.first_api_level",
        "ro.crypto.state",
    ];
    let mut observed: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();

    let parts_root = project_dir.join("work/partitions");
    for pf in &prop_files {
        let abs = parts_root.join(&pf.rel_path);
        let Ok(raw) = fs::read_to_string(&abs) else { continue };
        let parsed = parse_prop_file(&raw);
        for entry in parsed.entries() {
            if critical_keys.contains(&entry.key.as_str()) {
                observed
                    .entry(entry.key)
                    .or_default()
                    .push((entry.value, clean_display_path(&abs)));
            }
        }
    }

    // 1. ro.treble.enabled
    match observed.get("ro.treble.enabled") {
        Some(vals) => {
            if vals.iter().any(|(v, _)| v.eq_ignore_ascii_case("false")) {
                findings.push(PortHealthFinding {
                    check_id: "props.ro_treble_enabled".to_string(),
                    category: "build.prop".to_string(),
                    severity: HealthSeverity::Critical,
                    summary: "ro.treble.enabled is set to false — Android 8+ Treble vendor/system split will bootloop.".to_string(),
                    target_path: vals.first().map(|(_, p)| p.clone()),
                    remediation: "Set ro.treble.enabled=true in system/build.prop.".to_string(),
                });
            } else {
                findings.push(PortHealthFinding {
                    check_id: "props.ro_treble_enabled".to_string(),
                    category: "build.prop".to_string(),
                    severity: HealthSeverity::Pass,
                    summary: format!("ro.treble.enabled={}", vals[0].0),
                    target_path: Some(vals[0].1.clone()),
                    remediation: "No action needed.".to_string(),
                });
            }
        }
        None => {
            findings.push(PortHealthFinding {
                check_id: "props.ro_treble_enabled".to_string(),
                category: "build.prop".to_string(),
                severity: HealthSeverity::Warning,
                summary: "ro.treble.enabled not found in unpacked build.prop files.".to_string(),
                target_path: Some(clean_display_path(&parts_root.join(&prop_files[0].rel_path))),
                remediation: "Ensure ro.treble.enabled=true is defined in system/build.prop or system/etc/prop.default.".to_string(),
            });
        }
    }

    // 2. ro.vndk.version
    match observed.get("ro.vndk.version") {
        Some(vals) => {
            let unique: Vec<&str> = {
                let mut v: Vec<&str> = vals.iter().map(|(x, _)| x.as_str()).collect();
                v.sort();
                v.dedup();
                v
            };
            if unique.len() > 1 {
                findings.push(PortHealthFinding {
                    check_id: "props.ro_vndk_version".to_string(),
                    category: "build.prop".to_string(),
                    severity: HealthSeverity::Critical,
                    summary: format!(
                        "Conflicting ro.vndk.version values detected across partitions: {}",
                        unique.join(" vs ")
                    ),
                    target_path: vals.first().map(|(_, p)| p.clone()),
                    remediation: "Align ro.vndk.version between vendor/build.prop and system_ext/product props to avoid linker namespace crashes.".to_string(),
                });
            } else {
                findings.push(PortHealthFinding {
                    check_id: "props.ro_vndk_version".to_string(),
                    category: "build.prop".to_string(),
                    severity: HealthSeverity::Pass,
                    summary: format!("ro.vndk.version={}", unique[0]),
                    target_path: Some(vals[0].1.clone()),
                    remediation: "No action needed.".to_string(),
                });
            }
        }
        None => {
            findings.push(PortHealthFinding {
                check_id: "props.ro_vndk_version".to_string(),
                category: "build.prop".to_string(),
                severity: HealthSeverity::Warning,
                summary: "ro.vndk.version is missing across scanned build.prop files.".to_string(),
                target_path: Some(clean_display_path(&parts_root.join(&prop_files[0].rel_path))),
                remediation: "Verify vendor/build.prop sets ro.vndk.version (Android 14+ VNDK deprecation may omit on pure API 35+ vendors).".to_string(),
            });
        }
    }

    // 3. ro.product.first_api_level
    match observed.get("ro.product.first_api_level") {
        Some(vals) => {
            let api_ok = vals[0].0.parse::<u32>().is_ok();
            findings.push(PortHealthFinding {
                check_id: "props.first_api_level".to_string(),
                category: "build.prop".to_string(),
                severity: if api_ok { HealthSeverity::Pass } else { HealthSeverity::Warning },
                summary: format!("ro.product.first_api_level={}", vals[0].0),
                target_path: Some(vals[0].1.clone()),
                remediation: if api_ok {
                    "No action needed.".to_string()
                } else {
                    "Set ro.product.first_api_level to a valid Android API integer (e.g. 33, 34, 35).".to_string()
                },
            });
        }
        None => {
            findings.push(PortHealthFinding {
                check_id: "props.first_api_level".to_string(),
                category: "build.prop".to_string(),
                severity: HealthSeverity::Warning,
                summary: "ro.product.first_api_level not found in unpacked build.prop files.".to_string(),
                target_path: Some(clean_display_path(&parts_root.join(&prop_files[0].rel_path))),
                remediation: "Preserve device stock ro.product.first_api_level in vendor/build.prop for Keymaster/Play Integrity/VINTF compatibility.".to_string(),
            });
        }
    }

    // 4. ro.crypto.state
    if let Some(vals) = observed.get("ro.crypto.state") {
        let val = &vals[0].0;
        let is_unencrypted = val.eq_ignore_ascii_case("unencrypted") || val.eq_ignore_ascii_case("unsupported");
        findings.push(PortHealthFinding {
            check_id: "props.ro_crypto_state".to_string(),
            category: "build.prop".to_string(),
            severity: if is_unencrypted { HealthSeverity::Warning } else { HealthSeverity::Pass },
            summary: format!("ro.crypto.state={val}"),
            target_path: Some(vals[0].1.clone()),
            remediation: if is_unencrypted {
                "Ensure fstab.* matches unencrypted userdata (strip fileencryption/metadata_encryption) and format data on first boot.".to_string()
            } else {
                "No action needed.".to_string()
            },
        });
    }
}

fn check_boot_and_fstab_health(
    pm: &ProjectManager,
    slug: &str,
    project_dir: &Path,
    findings: &mut Vec<PortHealthFinding>,
) {
    let mut found_any = false;

    // 1. Inspect boot / init_boot / vendor_boot images in stock/, work/, out/
    for sub in ["out", "work", "stock"] {
        let dir = project_dir.join(sub);
        if !dir.is_dir() {
            continue;
        }
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for entry in rd.filter_map(|e| e.ok()) {
            let p = entry.path();
            if !p.is_file() {
                continue;
            }
            let fname = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if !(fname.ends_with(".img") && (fname.contains("boot") || fname.contains("dtbo"))) {
                continue;
            }
            if let Ok(Some(summary)) = inspect_boot_summary(&p) {
                found_any = true;
                let has_avb = summary.avb_footer_present;
                let is_output = sub == "out";
                if has_avb && is_output {
                    findings.push(PortHealthFinding {
                        check_id: format!("boot.avb.{fname}"),
                        category: "Boot & fstab".to_string(),
                        severity: HealthSeverity::Warning,
                        summary: format!(
                            "Output image {fname} ({:?} v{}) still has an AVBf footer attached.",
                            summary.image_type, summary.header_version
                        ),
                        target_path: Some(clean_display_path(&p)),
                        remediation: "Repack with AVB mode 'strip' in Boot Lab or flash a disabled vbmeta image to prevent AVB verification bootloop.".to_string(),
                    });
                } else {
                    findings.push(PortHealthFinding {
                        check_id: format!("boot.header.{sub}.{fname}"),
                        category: "Boot & fstab".to_string(),
                        severity: HealthSeverity::Pass,
                        summary: format!(
                            "{sub}/{fname}: {:?} v{}, codec={:?}, avb_footer={}.",
                            summary.image_type, summary.header_version, summary.ramdisk_codec, has_avb
                        ),
                        target_path: Some(clean_display_path(&p)),
                        remediation: "No action needed.".to_string(),
                    });
                }
            }
        }
    }

    // 2. Scan fstab.* in unpacked boot workspaces and work/partitions/
    let mut fstab_paths: Vec<PathBuf> = Vec::new();
    if let Ok(workspaces) = list_unpacked_boot_workspaces(pm, slug) {
        for ws in workspaces {
            for rel in ws.discovered_fstabs {
                fstab_paths.push(Path::new(&ws.work_dir).join(rel));
            }
        }
    }
    let part_root = project_dir.join("work/partitions");
    if part_root.is_dir() {
        for entry in WalkDir::new(&part_root)
            .max_depth(6)
            .into_iter()
            .filter_map(|e| e.ok())
        {
            let p = entry.path();
            if p.is_file() {
                let fname = entry.file_name().to_string_lossy().to_ascii_lowercase();
                if fname.starts_with("fstab.") {
                    fstab_paths.push(p.to_path_buf());
                }
            }
        }
    }

    for fp in fstab_paths.iter().take(12) {
        let Ok(content) = fs::read_to_string(fp) else { continue };
        found_any = true;
        let mut has_enc = false;
        let mut has_avb = false;
        let mut has_verity = false;
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if trimmed.contains("fileencryption=")
                || trimmed.contains("forceencrypt=")
                || trimmed.contains("metadata_encryption=")
            {
                has_enc = true;
            }
            if trimmed.contains(",avb") || trimmed.contains("\tavb") || trimmed.contains("avb=") {
                has_avb = true;
            }
            if trimmed.contains(",verify") || trimmed.contains("dm-verity") {
                has_verity = true;
            }
        }
        let fname = fp.file_name().and_then(|n| n.to_str()).unwrap_or("fstab");
        if has_enc || has_avb || has_verity {
            let mut flags = Vec::new();
            if has_enc {
                flags.push("fileencryption/metadata_encryption");
            }
            if has_avb {
                flags.push("avb");
            }
            if has_verity {
                flags.push("dm-verity/verify");
            }
            findings.push(PortHealthFinding {
                check_id: format!("fstab.flags.{fname}"),
                category: "Boot & fstab".to_string(),
                severity: HealthSeverity::Warning,
                summary: format!("{fname} retains active security flags: {}.", flags.join(", ")),
                target_path: Some(clean_display_path(fp)),
                remediation: "If porting across OEMs or disabling dm-verity/FBE, use Boot Lab -> fstab.* Patcher (note: stripping encryption requires formatting /data on first boot).".to_string(),
            });
        } else {
            findings.push(PortHealthFinding {
                check_id: format!("fstab.flags.{fname}"),
                category: "Boot & fstab".to_string(),
                severity: HealthSeverity::Pass,
                summary: format!("{fname} has no blocking avb/dm-verity/fileencryption flags."),
                target_path: Some(clean_display_path(fp)),
                remediation: "No action needed.".to_string(),
            });
        }
    }

    if !found_any {
        findings.push(PortHealthFinding {
            check_id: "boot.fstab".to_string(),
            category: "Boot & fstab".to_string(),
            severity: HealthSeverity::Skip,
            summary: "Skipped Boot & fstab audit: no boot/vendor_boot images or fstab.* files found in project.".to_string(),
            target_path: Some(clean_display_path(project_dir)),
            remediation: "Import boot.img/vendor_boot.img or unpack partitions containing fstab.*.".to_string(),
        });
    }
}

async fn check_f2fs_and_super_health(
    project_dir: &Path,
    bin_mgr: &BinManager,
    findings: &mut Vec<PortHealthFinding>,
) {
    let mut found_super = false;
    let mut found_f2fs = false;
    let f2fs_tools = check_f2fs_tools(bin_mgr);
    let super_tools = check_super_tools(bin_mgr);

    for sub in ["out", "work", "stock"] {
        let dir = project_dir.join(sub);
        if !dir.is_dir() {
            continue;
        }
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for entry in rd.filter_map(|e| e.ok()) {
            let p = entry.path();
            if !p.is_file() {
                continue;
            }
            let fname = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if !fname.ends_with(".img") {
                continue;
            }

            if fname.starts_with("super") && !found_super {
                found_super = true;
                if !super_tools.lpdumps {
                    findings.push(PortHealthFinding {
                        check_id: "super.capacity".to_string(),
                        category: "super.img".to_string(),
                        severity: HealthSeverity::Warning,
                        summary: format!("{sub}/{fname} detected, but lpdumps.exe is missing from bin/."),
                        target_path: Some(clean_display_path(&p)),
                        remediation: "Restore lpdumps.exe in bin/ to inspect super.img Slot A/B group capacity.".to_string(),
                    });
                } else {
                    match inspect_super_image(bin_mgr, &p, 0, None, None).await {
                        Ok(report) => {
                            let mut any_issue = false;
                            for g in &report.groups {
                                if g.maximum_size == 0 || g.used_bytes == 0 {
                                    continue;
                                }
                                if g.used_bytes > g.maximum_size {
                                    any_issue = true;
                                    findings.push(PortHealthFinding {
                                        check_id: format!("super.group.{}", g.name),
                                        category: "super.img".to_string(),
                                        severity: HealthSeverity::Critical,
                                        summary: format!(
                                            "Group '{}' exceeds limit: {:.2} MiB used > {:.2} MiB max.",
                                            g.name,
                                            g.used_bytes as f64 / (1024.0 * 1024.0),
                                            g.maximum_size as f64 / (1024.0 * 1024.0)
                                        ),
                                        target_path: Some(clean_display_path(&p)),
                                        remediation: "Debloat oversized partitions or increase dynamic group limit in lpmake before flashing.".to_string(),
                                    });
                                } else {
                                    let free = g.maximum_size.saturating_sub(g.used_bytes);
                                    let pct_free = (free as f64 / g.maximum_size as f64) * 100.0;
                                    if pct_free < 5.0 {
                                        any_issue = true;
                                        findings.push(PortHealthFinding {
                                            check_id: format!("super.group.{}", g.name),
                                            category: "super.img".to_string(),
                                            severity: HealthSeverity::Warning,
                                            summary: format!(
                                                "Group '{}' is {:.1}% full ({:.2} MiB free of {:.2} MiB).",
                                                g.name,
                                                100.0 - pct_free,
                                                free as f64 / (1024.0 * 1024.0),
                                                g.maximum_size as f64 / (1024.0 * 1024.0)
                                            ),
                                            target_path: Some(clean_display_path(&p)),
                                            remediation: "Leave >=5% headroom when repacking dynamic partitions to avoid lpmake overflow.".to_string(),
                                        });
                                    }
                                }
                            }
                            if !any_issue {
                                findings.push(PortHealthFinding {
                                    check_id: "super.capacity".to_string(),
                                    category: "super.img".to_string(),
                                    severity: HealthSeverity::Pass,
                                    summary: format!(
                                        "{sub}/{fname}: {} logical partition(s), {:.2} MiB super device — all dynamic groups within limits.",
                                        report.partitions.len(),
                                        report.super_device_size as f64 / (1024.0 * 1024.0)
                                    ),
                                    target_path: Some(clean_display_path(&p)),
                                    remediation: "No action needed.".to_string(),
                                });
                            }
                        }
                        Err(e) => {
                            findings.push(PortHealthFinding {
                                check_id: "super.capacity".to_string(),
                                category: "super.img".to_string(),
                                severity: HealthSeverity::Warning,
                                summary: format!("Failed to inspect {sub}/{fname}: {e}"),
                                target_path: Some(clean_display_path(&p)),
                                remediation: "Verify super.img is a valid raw or Android sparse LP image.".to_string(),
                            });
                        }
                    }
                }
                continue;
            }

            if let Ok(Some(sb)) = inspect_f2fs_file(&p) {
                found_f2fs = true;
                let mut flags = Vec::new();
                if sb.features.ro {
                    flags.push("RO");
                }
                if sb.features.compression {
                    flags.push("Compress");
                }
                if sb.features.verity {
                    flags.push("Verity");
                }
                if sb.features.encrypt {
                    flags.push("Encrypt");
                }
                if sb.features.casefold {
                    flags.push("Casefold");
                }
                let flag_str = if flags.is_empty() {
                    "none".to_string()
                } else {
                    flags.join(", ")
                };

                if !f2fs_tools.repack_ready {
                    findings.push(PortHealthFinding {
                        check_id: format!("f2fs.tools.{fname}"),
                        category: "Filesystem".to_string(),
                        severity: HealthSeverity::Warning,
                        summary: format!(
                            "F2FS image {sub}/{fname} (features: {flag_str}) detected, but F2FS repack tools (mkfs.f2fs.exe / sload.f2fs.exe) are missing from bin/."
                        ),
                        target_path: Some(clean_display_path(&p)),
                        remediation: "Drop mkfs.f2fs.exe and sload.f2fs.exe into bin/ to enable F2FS repacking.".to_string(),
                    });
                } else {
                    findings.push(PortHealthFinding {
                        check_id: format!("f2fs.superblock.{fname}"),
                        category: "Filesystem".to_string(),
                        severity: if sb.features.verity {
                            HealthSeverity::Warning
                        } else {
                            HealthSeverity::Pass
                        },
                        summary: format!(
                            "F2FS {sub}/{fname}: {} blocks ({} B), features=[{flag_str}].",
                            sb.block_count, sb.block_size
                        ),
                        target_path: Some(clean_display_path(&p)),
                        remediation: if sb.features.verity {
                            "F2FS verity feature active; verify kernel CONFIG_FS_VERITY support before flashing.".to_string()
                        } else {
                            "No action needed.".to_string()
                        },
                    });
                }
            }
        }
    }

    if !found_super {
        findings.push(PortHealthFinding {
            check_id: "super.capacity".to_string(),
            category: "super.img".to_string(),
            severity: HealthSeverity::Skip,
            summary: "Skipped super.img capacity check: no super*.img found in project.".to_string(),
            target_path: Some(clean_display_path(project_dir)),
            remediation: "Import super.img into the project to verify Slot A/B group limits.".to_string(),
        });
    }
    if !found_f2fs {
        findings.push(PortHealthFinding {
            check_id: "f2fs.superblock".to_string(),
            category: "Filesystem".to_string(),
            severity: HealthSeverity::Skip,
            summary: "Skipped F2FS audit: no F2FS .img partition found in project.".to_string(),
            target_path: Some(clean_display_path(project_dir)),
            remediation: "Import an F2FS partition image to audit superblock features (RO/Compress/Verity).".to_string(),
        });
    }
}

fn check_apex_health(project_dir: &Path, findings: &mut Vec<PortHealthFinding>) {
    let parts_dir = project_dir.join("work/partitions");
    if !parts_dir.is_dir() {
        findings.push(PortHealthFinding {
            check_id: "apex_modules".to_string(),
            category: "APEX".to_string(),
            severity: HealthSeverity::Skip,
            summary: "Skipped APEX/.capex audit: no unpacked partitions directory found.".to_string(),
            target_path: Some(clean_display_path(&parts_dir)),
            remediation: "Unpack system, system_ext, product, or vendor partitions to audit APEX/.capex modules.".to_string(),
        });
        return;
    }

    match scan_apex_modules(project_dir) {
        Ok(report) if report.total_modules == 0 => {
            findings.push(PortHealthFinding {
                check_id: "apex_modules".to_string(),
                category: "APEX".to_string(),
                severity: HealthSeverity::Skip,
                summary: "Skipped APEX/.capex audit: no .apex or .capex modules discovered in unpacked partitions.".to_string(),
                target_path: Some(clean_display_path(&parts_dir)),
                remediation: "Unpack partitions containing apex/ modules (system/apex, vendor/apex, etc.).".to_string(),
            });
        }
        Ok(report) => {
            let mut fs_counts: BTreeMap<String, usize> = BTreeMap::new();
            for m in &report.modules {
                *fs_counts.entry(m.payload_fs.clone()).or_insert(0) += 1;
            }
            let fs_summary: String = fs_counts
                .into_iter()
                .map(|(k, v)| format!("{k}:{v}"))
                .collect::<Vec<_>>()
                .join(", ");

            if report.error_count > 0 {
                findings.push(PortHealthFinding {
                    check_id: "apex_modules".to_string(),
                    category: "APEX".to_string(),
                    severity: HealthSeverity::Critical,
                    summary: format!(
                        "{} corrupt/unparseable APEX container(s) out of {} discovered ({} .apex, {} .capex; payload FS: {}).",
                        report.error_count, report.total_modules, report.apex_count, report.capex_count, fs_summary
                    ),
                    target_path: report.modules.iter().find(|m| m.parse_error.is_some()).map(|m| m.path.clone()),
                    remediation: "Open Port Health & Logs -> APEX / .capex Inspector to identify and re-extract or replace corrupt APEX containers.".to_string(),
                });
            } else {
                findings.push(PortHealthFinding {
                    check_id: "apex_modules".to_string(),
                    category: "APEX".to_string(),
                    severity: HealthSeverity::Pass,
                    summary: format!(
                        "Audited {} APEX module(s) ({} .apex, {} .capex; payload FS: {}) with 0 container errors.",
                        report.total_modules, report.apex_count, report.capex_count, fs_summary
                    ),
                    target_path: report.modules.first().map(|m| m.path.clone()),
                    remediation: "No action needed. Extract .capex/.apex modules in APEX Inspector if ELF library inspection inside APEX payloads is required.".to_string(),
                });
            }
        }
        Err(e) => {
            findings.push(PortHealthFinding {
                check_id: "apex_modules".to_string(),
                category: "APEX".to_string(),
                severity: HealthSeverity::Warning,
                summary: format!("APEX scan error: {e}"),
                target_path: Some(clean_display_path(&parts_dir)),
                remediation: "Verify unpacked partition permissions and retry.".to_string(),
            });
        }
    }
}

fn check_elf_vndk_health(project_dir: &Path, findings: &mut Vec<PortHealthFinding>) {
    let parts_dir = project_dir.join("work/partitions");
    let apex_dir = project_dir.join("work/apex_extracted");
    if !parts_dir.is_dir() && !apex_dir.is_dir() {
        findings.push(PortHealthFinding {
            check_id: "elf_vndk_deps".to_string(),
            category: "ELF / VNDK".to_string(),
            severity: HealthSeverity::Skip,
            summary: "Skipped ELF/VNDK dependency audit: no unpacked partitions or apex_extracted/ tree found.".to_string(),
            target_path: Some(clean_display_path(&parts_dir)),
            remediation: "Unpack system and vendor partitions to audit shared library DT_NEEDED dependencies and ABI parity.".to_string(),
        });
        return;
    }

    match audit_workspace_elf_deps(project_dir) {
        Ok(report) if report.counts.scanned_binaries == 0 => {
            findings.push(PortHealthFinding {
                check_id: "elf_vndk_deps".to_string(),
                category: "ELF / VNDK".to_string(),
                severity: HealthSeverity::Skip,
                summary: "Skipped ELF/VNDK audit: 0 ELF binaries found in unpacked workspace.".to_string(),
                target_path: Some(clean_display_path(&parts_dir)),
                remediation: "Unpack partitions containing bin/ and lib/lib64/ ELF binaries.".to_string(),
            });
        }
        Ok(report) => {
            let crit = report.counts.critical_missing_so + report.counts.critical_abi_mismatch;
            let warn = report.counts.warning_vndk_boundary + report.counts.warning_other;
            let sample_target = report
                .findings
                .first()
                .map(|f| f.binary_path.clone())
                .or_else(|| Some(clean_display_path(&parts_dir)));

            if crit > 0 {
                findings.push(PortHealthFinding {
                    check_id: "elf_vndk_deps".to_string(),
                    category: "ELF / VNDK".to_string(),
                    severity: HealthSeverity::Critical,
                    summary: format!(
                        "ELF/VNDK audit ({} binaries): {} missing .so, {} ABI mismatch(es), {} VNDK warning(s).",
                        report.counts.scanned_binaries,
                        report.counts.critical_missing_so,
                        report.counts.critical_abi_mismatch,
                        report.counts.warning_vndk_boundary
                    ),
                    target_path: sample_target,
                    remediation: "Open Port Health & Logs -> ELF / VNDK Audit to resolve missing DT_NEEDED libraries and 32/64-bit ABI mismatches before flashing.".to_string(),
                });
            } else if warn > 0 {
                findings.push(PortHealthFinding {
                    check_id: "elf_vndk_deps".to_string(),
                    category: "ELF / VNDK".to_string(),
                    severity: HealthSeverity::Warning,
                    summary: format!(
                        "ELF/VNDK audit ({} binaries): 0 missing .so, {} VNDK namespace warning(s), {} other warning(s).",
                        report.counts.scanned_binaries,
                        report.counts.warning_vndk_boundary,
                        report.counts.warning_other
                    ),
                    target_path: sample_target,
                    remediation: "Review cross-partition VNDK boundary references in ELF / VNDK Audit and verify linker.config.txt / llndk.libraries.txt.".to_string(),
                });
            } else {
                findings.push(PortHealthFinding {
                    check_id: "elf_vndk_deps".to_string(),
                    category: "ELF / VNDK".to_string(),
                    severity: HealthSeverity::Pass,
                    summary: format!(
                        "ELF/VNDK audit passed: {} binaries scanned ({} 32-bit, {} 64-bit libs indexed), 0 missing .so, 0 ABI mismatches.",
                        report.counts.scanned_binaries,
                        report.counts.indexed_libraries_32,
                        report.counts.indexed_libraries_64
                    ),
                    target_path: sample_target,
                    remediation: "No action needed.".to_string(),
                });
            }
        }
        Err(e) => {
            findings.push(PortHealthFinding {
                check_id: "elf_vndk_deps".to_string(),
                category: "ELF / VNDK".to_string(),
                severity: HealthSeverity::Warning,
                summary: format!("ELF/VNDK audit error: {e}"),
                target_path: Some(clean_display_path(&parts_dir)),
                remediation: "Check workspace directory readability and retry.".to_string(),
            });
        }
    }
}

pub async fn run_port_health_audit(
    pm: &ProjectManager,
    bin_mgr: &BinManager,
    slug: &str,
) -> TsuResult<PortHealthReport> {
    validate_slug(slug)?;
    let project_dir = pm.project_dir(slug)?;
    if !project_dir.is_dir() {
        return Err(crate::error::TsuError::ProjectNotFound(slug.to_string()));
    }

    let mut findings = Vec::new();
    check_vintf_health(&project_dir, &mut findings);
    check_selinux_health(&project_dir, bin_mgr, &mut findings).await;
    check_build_props_health(pm, slug, &project_dir, &mut findings);
    check_boot_and_fstab_health(pm, slug, &project_dir, &mut findings);
    check_f2fs_and_super_health(&project_dir, bin_mgr, &mut findings).await;
    check_apex_health(&project_dir, &mut findings);
    check_elf_vndk_health(&project_dir, &mut findings);

    Ok(build_port_health_report(slug, findings))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    use tempfile::tempdir;

    #[test]
    fn tdd_port_health_severity_sorting_verdict_and_clean_paths() {
        let findings = vec![
            PortHealthFinding {
                check_id: "f2fs.check".to_string(),
                category: "Filesystem".to_string(),
                severity: HealthSeverity::Skip,
                summary: "No F2FS image present".to_string(),
                target_path: None,
                remediation: "Import or unpack F2FS image to inspect.".to_string(),
            },
            PortHealthFinding {
                check_id: "props.treble".to_string(),
                category: "build.prop".to_string(),
                severity: HealthSeverity::Pass,
                summary: "ro.treble.enabled=true".to_string(),
                target_path: Some(r"\\?\D:\projects\demo\work\partitions\system\build.prop".to_string()),
                remediation: "None".to_string(),
            },
            PortHealthFinding {
                check_id: "boot.avb".to_string(),
                category: "Boot & fstab".to_string(),
                severity: HealthSeverity::Warning,
                summary: "AVBf footer still attached".to_string(),
                target_path: Some(r"\\?\D:\projects\demo\stock\boot.img".to_string()),
                remediation: "Strip AVBf on repack or flash disabled vbmeta.".to_string(),
            },
            PortHealthFinding {
                check_id: "vintf.compat".to_string(),
                category: "VINTF".to_string(),
                severity: HealthSeverity::Critical,
                summary: "Missing required HAL android.hardware.audio@7.0".to_string(),
                target_path: Some(r"\\?\D:\projects\demo\work\partitions\vendor\etc\vintf\manifest.xml".to_string()),
                remediation: "Provide matching vendor HAL or compatibility matrix entry.".to_string(),
            },
        ];

        let report = build_port_health_report("demo", findings);
        assert_eq!(report.verdict, PortHealthVerdict::CriticalBootloopRisk);
        assert_eq!(report.counts.critical, 1);
        assert_eq!(report.counts.warning, 1);
        assert_eq!(report.counts.pass, 1);
        assert_eq!(report.counts.skipped, 1);
        assert_eq!(report.findings[0].severity, HealthSeverity::Critical);
        assert_eq!(report.findings[1].severity, HealthSeverity::Warning);
        assert_eq!(report.findings[2].severity, HealthSeverity::Pass);
        assert_eq!(report.findings[3].severity, HealthSeverity::Skip);
        for f in &report.findings {
            if let Some(ref tp) = f.target_path {
                assert!(!tp.starts_with(r"\\?\"), "verbatim prefix leaked: {tp}");
            }
        }
    }

    #[tokio::test]
    async fn tdd_port_health_empty_project_skips_cleanly() {
        let dir = tempdir().unwrap();
        let pm = ProjectManager::new(dir.path().to_path_buf());
        pm.create_project("empty_port", "Empty Port").unwrap();
        let bin_mgr = BinManager::new(Path::new(r"D:\my-own-android_kitchen\bin").to_path_buf());

        let report = run_port_health_audit(&pm, &bin_mgr, "empty_port")
            .await
            .unwrap();
        assert_eq!(report.project_slug, "empty_port");
        assert_eq!(report.verdict, PortHealthVerdict::Pass);
        assert_eq!(report.counts.critical, 0);
        assert!(report.counts.skipped >= 4, "expected absent checks to SKIP cleanly");
    }

    #[tokio::test]
    async fn tdd_port_health_flags_critical_treble_and_fstab_warnings() {
        let dir = tempdir().unwrap();
        let pm = ProjectManager::new(dir.path().to_path_buf());
        pm.create_project("bad_port", "Bad Port").unwrap();
        let pdir = pm.project_dir("bad_port").unwrap();
        let sys_dir = pdir.join("work/partitions/system");
        let ven_etc = pdir.join("work/partitions/vendor/etc");
        fs::create_dir_all(&sys_dir).unwrap();
        fs::create_dir_all(&ven_etc).unwrap();
        fs::write(
            sys_dir.join("build.prop"),
            "ro.treble.enabled=false\nro.vndk.version=34\nro.product.first_api_level=34\n",
        )
        .unwrap();
        fs::write(
            ven_etc.join("fstab.qcom"),
            "/dev/block/by-name/userdata /data f2fs noatime,nosuid fileencryption=aes-256-xts,avb=vbmeta\n",
        )
        .unwrap();

        let bin_mgr = BinManager::new(Path::new(r"D:\my-own-android_kitchen\bin").to_path_buf());
        let report = run_port_health_audit(&pm, &bin_mgr, "bad_port")
            .await
            .unwrap();
        assert_eq!(report.verdict, PortHealthVerdict::CriticalBootloopRisk);
        assert!(report.counts.critical >= 1);
        assert!(report.counts.warning >= 1);
        assert_eq!(report.findings[0].severity, HealthSeverity::Critical);
        assert!(report.findings[0].check_id == "props.ro_treble_enabled");
    }

    #[tokio::test]
    async fn tdd_v140_port_health_includes_apex_and_elf_vndk_ranked() {
        let dir = tempdir().unwrap();
        let pm = ProjectManager::new(dir.path().to_path_buf());
        pm.create_project("v140_port", "V140 Port").unwrap();
        let pdir = pm.project_dir("v140_port").unwrap();
        let apex_dir = pdir.join("work/partitions/system/apex");
        fs::create_dir_all(&apex_dir).unwrap();
        {
            use std::io::Write;
            let f = fs::File::create(apex_dir.join("com.test.mod.apex")).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored);
            zw.start_file("apex_manifest.json", opts).unwrap();
            zw.write_all(br#"{"name":"com.test.mod","version":34}"#).unwrap();
            let mut ext4 = vec![0u8; 4096];
            ext4[1024 + 0x38..1024 + 0x3A].copy_from_slice(&0xEF53u16.to_le_bytes());
            zw.start_file("apex_payload.img", opts).unwrap();
            zw.write_all(&ext4).unwrap();
            zw.finish().unwrap();
        }

        let bin_mgr = BinManager::new(Path::new(r"D:\my-own-android_kitchen\bin").to_path_buf());
        let report = run_port_health_audit(&pm, &bin_mgr, "v140_port")
            .await
            .unwrap();
        assert!(
            report.findings.iter().any(|f| f.check_id == "apex_modules"),
            "expected apex_modules check in PortHealthReport"
        );
        assert!(
            report.findings.iter().any(|f| f.check_id == "elf_vndk_deps"),
            "expected elf_vndk_deps check in PortHealthReport"
        );
        for pair in report.findings.windows(2) {
            assert!(pair[0].severity <= pair[1].severity, "findings must stay severity-sorted");
        }
        for f in &report.findings {
            if let Some(ref tp) = f.target_path {
                assert!(!tp.starts_with(r"\\?\"), "verbatim prefix leaked: {tp}");
            }
        }
    }
}

use std::fs;
use std::path::Path;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, State};
use tokio::sync::{mpsc, watch};

use tsu_core::apex::{
    extract_apex_to_workspace as core_extract_apex_to_workspace,
    scan_apex_modules as core_scan_apex_modules, ApexExtractResult, ApexScanReport,
};
use tsu_core::apk_lab::{
    check_apk_tools as core_check_apk_tools, decompile_apk as core_decompile_apk,
    install_framework as core_install_framework, list_apk_lab_workspace as core_list_apk_lab,
    rebuild_apk as core_rebuild_apk, scan_apks as core_scan_apks,
    sign_and_align_apk as core_sign_and_align_apk, ApkActionResult, ApkFileInfo, ApkLabWorkspace,
    ApkToolStatus,
};
use tsu_core::bin_manager::{BinManager, LogLine, ToolManifest};
use tsu_core::boot_inspector::{
    inspect_boot_kernel as core_inspect_boot_kernel, BootKernelReport,
};
use tsu_core::boot_lab::{
    apply_fstab_edits, detect_vendor_partition_modified, inspect_vbmeta, parse_fstab,
    patch_vbmeta_named_copy, repack_boot, unpack_boot, BootUnpackResult, FstabRow,
    FstabToggleEdit, VbmetaInfo,
};
use tsu_core::boot_repack::{
    extract_dtb_from_image as core_extract_dtb_from_image,
    inject_boot_rc_script as core_inject_boot_rc_script,
    inspect_boot_summary as core_inspect_boot_summary,
    list_unpacked_boot_workspaces as core_list_unpacked_boot_workspaces,
    preview_or_patch_boot_fstab as core_preview_or_patch_boot_fstab,
    repack_boot_image_v2 as core_repack_boot_image_v2,
    unpack_boot_image_v2 as core_unpack_boot_image_v2, BootInspectSummary, BootRepackOptions,
    BootRepackV2Result, BootUnpackV2Result, DtbExtractResult, FstabPatchOptions, FstabPatchResult,
    RamdiskManifest, RcInjectResult,
};
use tsu_core::diff_engine::{diff_text_side_by_side, diff_trees, PartitionDiff, SideBySideDiffResult};
use tsu_core::elf_audit::{audit_project_elf_deps as core_audit_project_elf_deps, ElfAuditReport};
use tsu_core::elf_deps::{check_elf_deps as core_check_elf_deps, ElfDepsReport};
use tsu_core::f2fs::{
    check_f2fs_tools as core_check_f2fs_tools, repack_f2fs_partition, F2fsRepackOptions,
    F2fsSuperblockInfo, F2fsToolStatus,
};
use tsu_core::fault_log::{parse_fault_log as core_parse_fault_log, FaultLogReport};
use tsu_core::log_analyzer::{
    analyze_log_for_project as core_analyze_log_for_project, BootLogAnalysisReport,
};
use tsu_core::magisk_builder::{
    build_magisk_module as core_build_magisk_module, MagiskBuildResult, MagiskModuleConfig,
};
use tsu_core::mcp_audit::{
    clear_audit_log as core_clear_audit_log, read_recent_audit_entries, McpAuditEntry,
    DEFAULT_AUDIT_LIMIT,
};
use tsu_core::selinux_verify::{
    compile_cil_policy as core_compile_cil_policy, compile_conf_policy as core_compile_conf_policy,
    decompile_policy_to_cil as core_decompile_policy_to_cil, suggest_selinux_fixes,
    validate_contexts as core_validate_contexts, CheckpolicyResult, CilCompileResult, ContextMode,
    ContextValidationResult, SelinuxFixSuggestion,
};
use tsu_core::metadata::{
    auto_label_metadata, parse_file_contexts, parse_fs_config, serialize_file_contexts,
    serialize_fs_config, validate_partition_metadata, AutoLabelPlan, MetadataValidationReport,
};
use tsu_core::port_diff::{
    diff_projects as core_diff_projects, list_common_partitions as core_list_common_partitions,
    PortDiffReport, PortDiffScope,
};
use tsu_core::port_health::{
    run_port_health_audit as core_run_port_health_audit, PortHealthReport,
};
use tsu_core::project_manager::{
    ensure_inside_root, resolve_backup_root, validate_filename, validate_slug, ProjectManager,
    ProjectMeta, ProjectSummary, StockFileRecord, StockVerificationReport,
};
use tsu_core::prop_editor::{
    apply_prop_edits as core_apply_prop_edits, diff_props as core_diff_props,
    read_prop_file as core_read_prop_file, revert_prop_file as core_revert_prop_file,
    scan_prop_files as core_scan_prop_files, PropDiff, PropEdit, PropEditResult, PropFileContent,
    PropFileInfo,
};
use tsu_core::rom_diff::{
    compare_donor_base as core_compare_donor_base, RomAuditReport,
};
use tsu_core::samsung_tar::{
    decompress_lz4 as core_decompress_lz4, inspect_samsung_tar as core_inspect_samsung_tar,
    unpack_samsung_tar as core_unpack_samsung_tar, ExtractedSamsungEntry, SamsungTarInspection,
    SamsungTarUnpackResult,
};
use tsu_core::script_runner::{
    list_rollback_manifests, rollback_debloat, run_debloat, DebloatResult,
};
use tsu_core::super_img::{
    check_super_tools as core_check_super_tools, inspect_super_image as core_inspect_super_image,
    repack_super_offline as core_repack_super_offline,
    unpack_super_selected as core_unpack_super_selected, SuperInspectionReport, SuperRepackResult,
    SuperToolStatus, SuperUnpackResult,
};
use tsu_core::unpack_repack::{
    inspect_image, list_payload_partitions, repack_partition, unpack_partition, unpack_payload,
    unpack_super, ImageInspection, PartitionRepackResult, PartitionUnpackResult,
    PayloadPartitionInfo, SuperMetadata,
};
use tsu_core::zip_builder::{
    build_flashable_zip as core_build_flashable_zip,
    list_zip_candidate_images as core_list_zip_candidates, FlashableZipConfig,
    FlashableZipResult, ZipCandidateImage,
};

struct AppState {
    bin_mgr: BinManager,
    pm: ProjectManager,
    cancel_tx: Mutex<Option<watch::Sender<bool>>>,
}

impl AppState {
    fn start_cancel_token(&self) -> watch::Receiver<bool> {
        let (tx, rx) = watch::channel(false);
        if let Ok(mut guard) = self.cancel_tx.lock() {
            if let Some(prev) = guard.take() {
                let _ = prev.send(true);
            }
            *guard = Some(tx);
        }
        rx
    }

    fn clear_cancel_token(&self) {
        if let Ok(mut guard) = self.cancel_tx.lock() {
            *guard = None;
        }
    }

    fn cancel_current(&self) -> bool {
        if let Ok(guard) = self.cancel_tx.lock() {
            if let Some(tx) = guard.as_ref() {
                return tx.send(true).is_ok();
            }
        }
        false
    }
}

fn spawn_log_forwarder(app: AppHandle) -> mpsc::UnboundedSender<LogLine> {
    let (tx, mut rx) = mpsc::unbounded_channel::<LogLine>();
    tokio::spawn(async move {
        while let Some(line) = rx.recv().await {
            let _ = app.emit("tsu-log", &line);
        }
    });
    tx
}

fn emit_sys(app: &AppHandle, msg: impl Into<String>) {
    let _ = app.emit(
        "tsu-log",
        LogLine {
            stream: "sys".to_string(),
            line: msg.into(),
            timestamp: chrono::Utc::now().to_rfc3339(),
        },
    );
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WorkspacePartitionRow {
    name: String,
    source: String,
    size_bytes: u64,
    kind: String,
    inner_kind: Option<String>,
    magic_hex: String,
    f2fs_info: Option<F2fsSuperblockInfo>,
    unpacked: bool,
    has_fs_config: bool,
    has_file_contexts: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SelinuxValidateWithFixes {
    validation: ContextValidationResult,
    fixes: Vec<SelinuxFixSuggestion>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CheckpolicyWithFixes {
    result: CheckpolicyResult,
    fixes: Vec<SelinuxFixSuggestion>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CilCompileWithFixes {
    result: CilCompileResult,
    fixes: Vec<SelinuxFixSuggestion>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SelinuxWorkspaceFiles {
    sepolicy_files: Vec<String>,
    context_files: Vec<String>,
    cil_files: Vec<String>,
    conf_files: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AuditableTextFile {
    rel_path: String,
    category: String,
    has_left: bool,
    has_right: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BootFileRow {
    name: String,
    location: String,
    size_bytes: u64,
    kind: String,
}

#[tauri::command]
fn get_tool_manifest(state: State<'_, AppState>) -> Result<ToolManifest, String> {
    state.bin_mgr.load_manifest().map_err(|e| e.to_string())
}

#[tauri::command]
fn cancel_active_job(app: AppHandle, state: State<'_, AppState>) -> bool {
    let ok = state.cancel_current();
    if ok {
        emit_sys(&app, "Cancellation signal sent to active job.");
    }
    ok
}

#[tauri::command]
fn list_projects(state: State<'_, AppState>) -> Result<Vec<ProjectSummary>, String> {
    state.pm.list_projects().map_err(|e| e.to_string())
}

#[tauri::command]
fn create_project(
    app: AppHandle,
    state: State<'_, AppState>,
    slug: String,
    name: String,
) -> Result<ProjectMeta, String> {
    let meta = state.pm.create_project(&slug, &name).map_err(|e| e.to_string())?;
    emit_sys(&app, format!("Created project '{}' at projects/{}", meta.name, meta.slug));
    Ok(meta)
}

#[tauri::command]
fn get_project_detail(state: State<'_, AppState>, slug: String) -> Result<ProjectMeta, String> {
    state.pm.load_meta(&slug).map_err(|e| e.to_string())
}

#[tauri::command]
fn verify_project_stock(
    state: State<'_, AppState>,
    slug: String,
) -> Result<StockVerificationReport, String> {
    state.pm.verify_stock(&slug).map_err(|e| e.to_string())
}

#[tauri::command]
fn import_stock_file(
    app: AppHandle,
    state: State<'_, AppState>,
    slug: String,
    source_path: String,
) -> Result<StockFileRecord, String> {
    let rec = state
        .pm
        .import_stock_file(&slug, Path::new(&source_path))
        .map_err(|e| e.to_string())?;
    emit_sys(
        &app,
        format!(
            "Imported read-only stock/{} (SHA-256: {}...)",
            rec.filename,
            &rec.sha256[..rec.sha256.len().min(12)]
        ),
    );
    Ok(rec)
}

#[tauri::command]
fn restore_partition_from_stock(
    app: AppHandle,
    state: State<'_, AppState>,
    slug: String,
    filename: String,
) -> Result<String, String> {
    let dst = state
        .pm
        .restore_partition(&slug, &filename)
        .map_err(|e| e.to_string())?;
    emit_sys(&app, format!("Restored {} from stock/ after SHA-256 check", filename));
    Ok(dst.display().to_string())
}

#[tauri::command]
fn list_workspace_partitions(
    state: State<'_, AppState>,
    slug: String,
) -> Result<Vec<WorkspacePartitionRow>, String> {
    let dir = state.pm.project_dir(&slug).map_err(|e| e.to_string())?;
    let mut rows = Vec::new();
    let mut seen = std::collections::BTreeSet::new();

    for (loc, subdir) in [("work/images", "work/images"), ("stock", "stock")] {
        let folder = dir.join(subdir);
        let Ok(rd) = fs::read_dir(&folder) else {
            continue;
        };
        for entry in rd.filter_map(|e| e.ok()) {
            let p = entry.path();
            if !p.is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            if seen.contains(&name) {
                continue;
            }
            seen.insert(name.clone());
            let clean = name.strip_suffix(".img").unwrap_or(&name);
            let info = inspect_image(&p).ok();
            rows.push(WorkspacePartitionRow {
                name: name.clone(),
                source: loc.to_string(),
                size_bytes: fs::metadata(&p).map(|m| m.len()).unwrap_or(0),
                kind: info
                    .as_ref()
                    .map(|i| format!("{:?}", i.kind))
                    .unwrap_or_else(|| "Unknown".to_string()),
                inner_kind: info
                    .as_ref()
                    .and_then(|i| i.inner_kind.map(|k| format!("{:?}", k))),
                magic_hex: info.as_ref().map(|i| i.magic_hex.clone()).unwrap_or_default(),
                f2fs_info: info.and_then(|i| i.f2fs_info),
                unpacked: dir.join("work/partitions").join(clean).is_dir(),
                has_fs_config: dir
                    .join("work/config")
                    .join(format!("{clean}_fs_config"))
                    .is_file(),
                has_file_contexts: dir
                    .join("work/config")
                    .join(format!("{clean}_file_contexts"))
                    .is_file(),
            });
        }
    }
    rows.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(rows)
}

#[tauri::command]
fn inspect_image_path(state: State<'_, AppState>, path: String) -> Result<ImageInspection, String> {
    let p = Path::new(&path);
    let safe = ensure_inside_root(state.pm.projects_root(), p)
        .or_else(|_| {
            resolve_backup_root()
                .ok_or_else(|| {
                    tsu_core::TsuError::PathSandboxViolation("No backup root configured".to_string())
                })
                .and_then(|root| ensure_inside_root(&root, p))
        })
        .unwrap_or_else(|_| p.to_path_buf());
    inspect_image(&safe).map_err(|e| e.to_string())
}

#[tauri::command]
async fn list_payload_cmd(
    state: State<'_, AppState>,
    payload_path: String,
) -> Result<Vec<PayloadPartitionInfo>, String> {
    list_payload_partitions(&state.bin_mgr, Path::new(&payload_path))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn unpack_payload_cmd(
    app: AppHandle,
    state: State<'_, AppState>,
    slug: String,
    payload_path: String,
    partitions: Option<Vec<String>>,
) -> Result<String, String> {
    let log_tx = spawn_log_forwarder(app.clone());
    let cancel = state.start_cancel_token();
    let res = unpack_payload(
        &state.bin_mgr,
        &state.pm,
        &slug,
        Path::new(&payload_path),
        partitions.as_deref(),
        Some(log_tx),
        Some(cancel),
    )
    .await;
    state.clear_cancel_token();
    res.map(|p| p.display().to_string())
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn unpack_super_cmd(
    app: AppHandle,
    state: State<'_, AppState>,
    slug: String,
    super_img_path: String,
) -> Result<SuperMetadata, String> {
    let log_tx = spawn_log_forwarder(app);
    let cancel = state.start_cancel_token();
    let res = unpack_super(
        &state.bin_mgr,
        &state.pm,
        &slug,
        Path::new(&super_img_path),
        Some(log_tx),
        Some(cancel),
    )
    .await;
    state.clear_cancel_token();
    res.map_err(|e| e.to_string())
}

#[tauri::command]
async fn unpack_partition_cmd(
    app: AppHandle,
    state: State<'_, AppState>,
    slug: String,
    partition_name: String,
) -> Result<PartitionUnpackResult, String> {
    let log_tx = spawn_log_forwarder(app);
    let cancel = state.start_cancel_token();
    let res = unpack_partition(
        &state.bin_mgr,
        &state.pm,
        &slug,
        &partition_name,
        Some(log_tx),
        Some(cancel),
    )
    .await;
    state.clear_cancel_token();
    res.map_err(|e| e.to_string())
}

#[tauri::command]
async fn repack_partition_cmd(
    app: AppHandle,
    state: State<'_, AppState>,
    slug: String,
    partition_name: String,
    dry_run: bool,
) -> Result<PartitionRepackResult, String> {
    let log_tx = spawn_log_forwarder(app);
    let cancel = state.start_cancel_token();
    let res = repack_partition(
        &state.bin_mgr,
        &state.pm,
        &slug,
        &partition_name,
        dry_run,
        Some(log_tx),
        Some(cancel),
    )
    .await;
    state.clear_cancel_token();
    res.map_err(|e| e.to_string())
}

#[tauri::command]
fn validate_metadata_cmd(
    state: State<'_, AppState>,
    slug: String,
    partition_name: String,
) -> Result<MetadataValidationReport, String> {
    validate_slug(&slug).map_err(|e| e.to_string())?;
    validate_filename(&partition_name).map_err(|e| e.to_string())?;
    let dir = state.pm.project_dir(&slug).map_err(|e| e.to_string())?;
    let clean = partition_name.strip_suffix(".img").unwrap_or(&partition_name);
    let part_root = dir.join("work/partitions").join(clean);
    let fs_cfg_path = dir.join("work/config").join(format!("{clean}_fs_config"));
    let fc_path = dir.join("work/config").join(format!("{clean}_file_contexts"));
    let fs_entries = if fs_cfg_path.is_file() {
        parse_fs_config(&fs::read_to_string(&fs_cfg_path).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?
    } else {
        Vec::new()
    };
    let fc_entries = if fc_path.is_file() {
        parse_file_contexts(&fs::read_to_string(&fc_path).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?
    } else {
        Vec::new()
    };
    validate_partition_metadata(clean, &part_root, &fs_entries, &fc_entries)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn auto_label_metadata_cmd(
    app: AppHandle,
    state: State<'_, AppState>,
    slug: String,
    partition_name: String,
    dry_run: bool,
) -> Result<AutoLabelPlan, String> {
    validate_slug(&slug).map_err(|e| e.to_string())?;
    validate_filename(&partition_name).map_err(|e| e.to_string())?;
    let dir = state.pm.project_dir(&slug).map_err(|e| e.to_string())?;
    let clean = partition_name.strip_suffix(".img").unwrap_or(&partition_name);
    let part_root = dir.join("work/partitions").join(clean);
    let fs_cfg_path = dir.join("work/config").join(format!("{clean}_fs_config"));
    let fc_path = dir.join("work/config").join(format!("{clean}_file_contexts"));
    let mut fs_entries = if fs_cfg_path.is_file() {
        parse_fs_config(&fs::read_to_string(&fs_cfg_path).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?
    } else {
        Vec::new()
    };
    let mut fc_entries = if fc_path.is_file() {
        parse_file_contexts(&fs::read_to_string(&fc_path).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?
    } else {
        Vec::new()
    };
    let plan = auto_label_metadata(clean, &part_root, &mut fs_entries, &mut fc_entries, dry_run)
        .map_err(|e| e.to_string())?;
    if !dry_run {
        fs::create_dir_all(dir.join("work/config")).map_err(|e| e.to_string())?;
        fs::write(&fs_cfg_path, serialize_fs_config(&fs_entries)).map_err(|e| e.to_string())?;
        fs::write(&fc_path, serialize_file_contexts(&fc_entries)).map_err(|e| e.to_string())?;
        emit_sys(
            &app,
            format!(
                "Auto-labeled {}: +{} fs_config, +{} file_contexts",
                clean,
                plan.added_fs_config.len(),
                plan.added_file_contexts.len()
            ),
        );
    }
    Ok(plan)
}

#[tauri::command]
fn list_boot_images(state: State<'_, AppState>, slug: String) -> Result<Vec<BootFileRow>, String> {
    let dir = state.pm.project_dir(&slug).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for loc in ["work/images", "stock"] {
        let folder = dir.join(loc);
        let Ok(rd) = fs::read_dir(&folder) else {
            continue;
        };
        for entry in rd.filter_map(|e| e.ok()) {
            let p = entry.path();
            if !p.is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            let lower = name.to_ascii_lowercase();
            if lower.contains("boot") || lower.contains("vbmeta") || lower.contains("dtbo") {
                let kind = inspect_image(&p)
                    .map(|i| format!("{:?}", i.kind))
                    .unwrap_or_else(|_| "Unknown".to_string());
                out.push(BootFileRow {
                    name,
                    location: loc.to_string(),
                    size_bytes: fs::metadata(&p).map(|m| m.len()).unwrap_or(0),
                    kind,
                });
            }
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

#[tauri::command]
async fn unpack_boot_cmd(
    app: AppHandle,
    state: State<'_, AppState>,
    slug: String,
    boot_image_name: String,
) -> Result<BootUnpackResult, String> {
    let log_tx = spawn_log_forwarder(app);
    let cancel = state.start_cancel_token();
    let res = unpack_boot(
        &state.bin_mgr,
        &state.pm,
        &slug,
        &boot_image_name,
        Some(log_tx),
        Some(cancel),
    )
    .await;
    state.clear_cancel_token();
    res.map_err(|e| e.to_string())
}

#[tauri::command]
async fn repack_boot_cmd(
    app: AppHandle,
    state: State<'_, AppState>,
    slug: String,
    boot_image_name: String,
) -> Result<String, String> {
    let log_tx = spawn_log_forwarder(app);
    let cancel = state.start_cancel_token();
    let res = repack_boot(
        &state.bin_mgr,
        &state.pm,
        &slug,
        &boot_image_name,
        Some(log_tx),
        Some(cancel),
    )
    .await;
    state.clear_cancel_token();
    res.map(|p| p.display().to_string())
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn inspect_vbmeta_cmd(
    state: State<'_, AppState>,
    slug: String,
    filename: String,
) -> Result<VbmetaInfo, String> {
    validate_filename(&filename).map_err(|e| e.to_string())?;
    let dir = state.pm.project_dir(&slug).map_err(|e| e.to_string())?;
    let p = {
        let w = dir.join("work/images").join(&filename);
        if w.is_file() {
            w
        } else {
            dir.join("stock").join(&filename)
        }
    };
    inspect_vbmeta(&p).map_err(|e| e.to_string())
}

#[tauri::command]
fn patch_vbmeta_cmd(
    app: AppHandle,
    state: State<'_, AppState>,
    slug: String,
    filename: String,
    disable_hashtree: bool,
    disable_verification: bool,
) -> Result<String, String> {
    validate_filename(&filename).map_err(|e| e.to_string())?;
    let dir = state.pm.project_dir(&slug).map_err(|e| e.to_string())?;
    let src = {
        let w = dir.join("work/images").join(&filename);
        if w.is_file() {
            w
        } else {
            dir.join("stock").join(&filename)
        }
    };
    let out_dir = dir.join("out");
    let stem = filename.strip_suffix(".img").unwrap_or(&filename);
    let out_name = format!("{stem}_patched.img");
    let patched = patch_vbmeta_named_copy(
        &src,
        &out_dir,
        &out_name,
        disable_hashtree,
        disable_verification,
    )
    .map_err(|e| e.to_string())?;
    emit_sys(
        &app,
        format!("Wrote copy-only patched vbmeta to {}", patched.display()),
    );
    // When patching primary vbmeta.img and vendor is modified, also copy-patch vbmeta_vendor.img
    if filename.eq_ignore_ascii_case("vbmeta.img") && detect_vendor_partition_modified(&dir) {
        let v_src = {
            let s = dir.join("stock/vbmeta_vendor.img");
            if s.is_file() {
                Some(s)
            } else {
                let w = dir.join("work/images/vbmeta_vendor.img");
                if w.is_file() { Some(w) } else { None }
            }
        };
        if let Some(vs) = v_src {
            if let Ok(vp) = patch_vbmeta_named_copy(
                &vs,
                &out_dir,
                "vbmeta_vendor_patched.img",
                disable_hashtree,
                disable_verification,
            ) {
                emit_sys(
                    &app,
                    format!(
                        "Vendor modification detected — also wrote copy-only {}",
                        vp.display()
                    ),
                );
            }
        }
    }
    Ok(patched.display().to_string())
}

#[tauri::command]
fn parse_fstab_cmd(content: String) -> Vec<FstabRow> {
    parse_fstab(&content)
}

#[tauri::command]
fn apply_fstab_edits_cmd(content: String, edits: Vec<FstabToggleEdit>) -> String {
    apply_fstab_edits(&content, &edits)
}

#[tauri::command]
fn diff_partition_cmd(
    state: State<'_, AppState>,
    slug: String,
    partition_name: String,
) -> Result<PartitionDiff, String> {
    validate_filename(&partition_name).map_err(|e| e.to_string())?;
    let dir = state.pm.project_dir(&slug).map_err(|e| e.to_string())?;
    let clean = partition_name.strip_suffix(".img").unwrap_or(&partition_name);
    let stock_tree = dir.join("stock/partitions").join(clean);
    let work_tree = dir.join("work/partitions").join(clean);
    let s_fs = fs::read_to_string(dir.join("stock/config").join(format!("{clean}_fs_config")))
        .ok()
        .and_then(|t| parse_fs_config(&t).ok());
    let w_fs = fs::read_to_string(dir.join("work/config").join(format!("{clean}_fs_config")))
        .ok()
        .and_then(|t| parse_fs_config(&t).ok());
    let s_fc = fs::read_to_string(dir.join("stock/config").join(format!("{clean}_file_contexts")))
        .ok()
        .and_then(|t| parse_file_contexts(&t).ok());
    let w_fc = fs::read_to_string(dir.join("work/config").join(format!("{clean}_file_contexts")))
        .ok()
        .and_then(|t| parse_file_contexts(&t).ok());

    diff_trees(
        clean,
        &stock_tree,
        &work_tree,
        s_fs.as_deref(),
        w_fs.as_deref(),
        s_fc.as_deref(),
        w_fc.as_deref(),
    )
    .map_err(|e| e.to_string())
}

#[tauri::command]
fn run_debloat_cmd(
    app: AppHandle,
    state: State<'_, AppState>,
    slug: String,
    partition_name: String,
    targets: Vec<String>,
    dry_run: bool,
) -> Result<DebloatResult, String> {
    let res = run_debloat(&state.pm, &slug, &partition_name, &targets, dry_run)
        .map_err(|e| e.to_string())?;
    emit_sys(
        &app,
        format!(
            "Debloat ({}) on {}: {} matched, {} unmatched",
            if dry_run { "dry-run" } else { "applied" },
            partition_name,
            res.matched.len(),
            res.unmatched.len()
        ),
    );
    Ok(res)
}

#[tauri::command]
fn list_rollback_cmd(state: State<'_, AppState>, slug: String) -> Result<Vec<String>, String> {
    list_rollback_manifests(&state.pm, &slug)
        .map(|v| v.into_iter().map(|p| p.display().to_string()).collect())
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn get_project_stock_path(
    state: State<'_, AppState>,
    slug: String,
    filename: String,
) -> Result<String, String> {
    validate_filename(&filename).map_err(|e| e.to_string())?;
    let dir = state.pm.project_dir(&slug).map_err(|e| e.to_string())?;
    let p = dir.join("stock").join(&filename);
    if !p.is_file() {
        return Err(format!("stock/{filename} not found"));
    }
    Ok(p.display().to_string())
}

#[tauri::command]
async fn inspect_samsung_tar(path: String) -> Result<SamsungTarInspection, String> {
    core_inspect_samsung_tar(Path::new(&path), true)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn unpack_samsung_tar(
    app: AppHandle,
    state: State<'_, AppState>,
    project: String,
    archive_path: String,
    entries: Option<Vec<String>>,
    verify_md5: Option<bool>,
) -> Result<SamsungTarUnpackResult, String> {
    validate_slug(&project).map_err(|e| e.to_string())?;
    let log_tx = spawn_log_forwarder(app);
    let cancel = state.start_cancel_token();
    let res = core_unpack_samsung_tar(
        &state.pm,
        &project,
        Path::new(&archive_path),
        entries,
        verify_md5.unwrap_or(true),
        Some(log_tx),
        Some(cancel),
    )
    .await;
    state.clear_cancel_token();
    res.map_err(|e| e.to_string())
}

#[tauri::command]
async fn decompress_lz4_cmd(
    app: AppHandle,
    state: State<'_, AppState>,
    project: String,
    lz4_path: String,
) -> Result<ExtractedSamsungEntry, String> {
    validate_slug(&project).map_err(|e| e.to_string())?;
    let log_tx = spawn_log_forwarder(app);
    let cancel = state.start_cancel_token();
    let res = core_decompress_lz4(
        &state.pm,
        &project,
        Path::new(&lz4_path),
        Some(log_tx),
        Some(cancel),
    )
    .await;
    state.clear_cancel_token();
    res.map_err(|e| e.to_string())
}

#[tauri::command]
fn scan_prop_files(
    state: State<'_, AppState>,
    project: String,
) -> Result<Vec<PropFileInfo>, String> {
    validate_slug(&project).map_err(|e| e.to_string())?;
    core_scan_prop_files(&state.pm, &project).map_err(|e| e.to_string())
}

#[tauri::command]
fn read_prop_file(
    state: State<'_, AppState>,
    project: String,
    rel_path: String,
) -> Result<PropFileContent, String> {
    validate_slug(&project).map_err(|e| e.to_string())?;
    core_read_prop_file(&state.pm, &project, &rel_path, None).map_err(|e| e.to_string())
}

#[tauri::command]
fn save_prop_edits(
    app: AppHandle,
    state: State<'_, AppState>,
    project: String,
    rel_path: String,
    edits: Vec<PropEdit>,
) -> Result<PropEditResult, String> {
    validate_slug(&project).map_err(|e| e.to_string())?;
    let res = core_apply_prop_edits(&state.pm, &project, &rel_path, &edits, false)
        .map_err(|e| e.to_string())?;
    emit_sys(
        &app,
        format!(
            "Saved work/partitions/{} (LF, +{} -{} ~{})",
            res.rel_path,
            res.diff.added.len(),
            res.diff.removed.len(),
            res.diff.changed.len()
        ),
    );
    Ok(res)
}

#[tauri::command]
fn diff_prop_file(
    state: State<'_, AppState>,
    project: String,
    rel_path: String,
) -> Result<PropDiff, String> {
    validate_slug(&project).map_err(|e| e.to_string())?;
    core_diff_props(&state.pm, &project, &rel_path).map_err(|e| e.to_string())
}

#[tauri::command]
fn revert_prop_file(
    app: AppHandle,
    state: State<'_, AppState>,
    project: String,
    rel_path: String,
) -> Result<PropFileContent, String> {
    validate_slug(&project).map_err(|e| e.to_string())?;
    let res = core_revert_prop_file(&state.pm, &project, &rel_path).map_err(|e| e.to_string())?;
    emit_sys(&app, format!("Reverted work/partitions/{}", res.rel_path));
    Ok(res)
}

#[tauri::command]
fn list_zip_candidates(
    state: State<'_, AppState>,
    project: String,
) -> Result<Vec<ZipCandidateImage>, String> {
    validate_slug(&project).map_err(|e| e.to_string())?;
    core_list_zip_candidates(&state.pm, &project).map_err(|e| e.to_string())
}

#[tauri::command]
async fn preview_flashable_zip(
    state: State<'_, AppState>,
    project: String,
    mut config: FlashableZipConfig,
) -> Result<FlashableZipResult, String> {
    validate_slug(&project).map_err(|e| e.to_string())?;
    config.dry_run = true;
    core_build_flashable_zip(&state.pm, &project, config, None, None)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn build_flashable_zip(
    app: AppHandle,
    state: State<'_, AppState>,
    project: String,
    mut config: FlashableZipConfig,
) -> Result<FlashableZipResult, String> {
    validate_slug(&project).map_err(|e| e.to_string())?;
    config.dry_run = false;
    let log_tx = spawn_log_forwarder(app);
    let cancel = state.start_cancel_token();
    let res = core_build_flashable_zip(&state.pm, &project, config, Some(log_tx), Some(cancel)).await;
    state.clear_cancel_token();
    res.map_err(|e| e.to_string())
}

#[tauri::command]
fn list_common_partitions(
    state: State<'_, AppState>,
    base_project: String,
    donor_project: String,
) -> Result<Vec<String>, String> {
    core_list_common_partitions(&state.pm, &base_project, &donor_project).map_err(|e| e.to_string())
}

#[tauri::command]
fn diff_projects(
    state: State<'_, AppState>,
    base_project: String,
    donor_project: String,
    partition: String,
    scope: String,
    normalize_sar: bool,
    limit: Option<usize>,
) -> Result<PortDiffReport, String> {
    let parsed_scope = PortDiffScope::from_str_loose(Some(&scope));
    let root = state.pm.projects_root();
    core_diff_projects(
        root,
        &base_project,
        &donor_project,
        &partition,
        parsed_scope,
        normalize_sar,
        true,
        limit.unwrap_or(150),
    )
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn get_apk_tool_status(state: State<'_, AppState>) -> Result<ApkToolStatus, String> {
    Ok(core_check_apk_tools(&state.bin_mgr).await)
}

#[tauri::command]
fn scan_project_apks(
    state: State<'_, AppState>,
    project: String,
) -> Result<Vec<ApkFileInfo>, String> {
    core_scan_apks(&state.pm, &project, None, None).map_err(|e| e.to_string())
}

#[tauri::command]
fn list_apk_lab_state(
    state: State<'_, AppState>,
    project: String,
) -> Result<ApkLabWorkspace, String> {
    core_list_apk_lab(&state.pm, &project).map_err(|e| e.to_string())
}

#[tauri::command]
async fn install_apk_framework(
    app: AppHandle,
    state: State<'_, AppState>,
    project: String,
    rel_path: String,
) -> Result<ApkActionResult, String> {
    let log_tx = spawn_log_forwarder(app);
    let cancel = state.start_cancel_token();
    let res = core_install_framework(
        &state.bin_mgr,
        &state.pm,
        &project,
        &rel_path,
        Some(log_tx),
        Some(cancel),
    )
    .await;
    state.clear_cancel_token();
    res.map_err(|e| e.to_string())
}

#[tauri::command]
async fn decompile_apk(
    app: AppHandle,
    state: State<'_, AppState>,
    project: String,
    rel_path: String,
    no_src: Option<bool>,
) -> Result<ApkActionResult, String> {
    let log_tx = spawn_log_forwarder(app);
    let cancel = state.start_cancel_token();
    let res = core_decompile_apk(
        &state.bin_mgr,
        &state.pm,
        &project,
        &rel_path,
        no_src.unwrap_or(false),
        Some(log_tx),
        Some(cancel),
    )
    .await;
    state.clear_cancel_token();
    res.map_err(|e| e.to_string())
}

#[tauri::command]
async fn rebuild_apk(
    app: AppHandle,
    state: State<'_, AppState>,
    project: String,
    decoded_name: String,
) -> Result<ApkActionResult, String> {
    let log_tx = spawn_log_forwarder(app);
    let cancel = state.start_cancel_token();
    let res = core_rebuild_apk(
        &state.bin_mgr,
        &state.pm,
        &project,
        &decoded_name,
        Some(log_tx),
        Some(cancel),
    )
    .await;
    state.clear_cancel_token();
    res.map_err(|e| e.to_string())
}

#[tauri::command]
async fn sign_verify_apk(
    app: AppHandle,
    state: State<'_, AppState>,
    project: String,
    apk_path: String,
    only_verify: bool,
) -> Result<ApkActionResult, String> {
    let log_tx = spawn_log_forwarder(app);
    let cancel = state.start_cancel_token();
    let res = core_sign_and_align_apk(
        &state.bin_mgr,
        &state.pm,
        &project,
        &apk_path,
        only_verify,
        Some(log_tx),
        Some(cancel),
    )
    .await;
    state.clear_cancel_token();
    res.map_err(|e| e.to_string())
}

#[tauri::command]
fn rollback_debloat_cmd(
    app: AppHandle,
    state: State<'_, AppState>,
    slug: String,
    manifest_path: String,
) -> Result<usize, String> {
    let count = rollback_debloat(&state.pm, &slug, Path::new(&manifest_path))
        .map_err(|e| e.to_string())?;
    emit_sys(&app, format!("Rolled back {count} debloat entries"));
    Ok(count)
}

#[tauri::command]
fn check_super_tools_cmd(state: State<'_, AppState>) -> Result<SuperToolStatus, String> {
    Ok(core_check_super_tools(&state.bin_mgr))
}

#[tauri::command]
async fn inspect_super_cmd(
    app: AppHandle,
    state: State<'_, AppState>,
    super_img_path: String,
    slot: Option<u32>,
) -> Result<SuperInspectionReport, String> {
    let log_tx = spawn_log_forwarder(app);
    let cancel = state.start_cancel_token();
    let res = core_inspect_super_image(
        &state.bin_mgr,
        Path::new(&super_img_path),
        slot.unwrap_or(0),
        Some(log_tx),
        Some(cancel),
    )
    .await;
    state.clear_cancel_token();
    res.map_err(|e| e.to_string())
}

#[tauri::command]
async fn unpack_super_selected_cmd(
    app: AppHandle,
    state: State<'_, AppState>,
    slug: String,
    super_img_path: String,
    partitions: Option<Vec<String>>,
    slot: Option<u32>,
) -> Result<SuperUnpackResult, String> {
    let log_tx = spawn_log_forwarder(app);
    let cancel = state.start_cancel_token();
    let res = core_unpack_super_selected(
        &state.bin_mgr,
        &state.pm,
        &slug,
        Path::new(&super_img_path),
        partitions.as_deref(),
        slot.unwrap_or(0),
        Some(log_tx),
        Some(cancel),
    )
    .await;
    state.clear_cancel_token();
    res.map_err(|e| e.to_string())
}

#[tauri::command]
async fn repack_super_cmd(
    app: AppHandle,
    state: State<'_, AppState>,
    slug: String,
    sparse: bool,
    dry_run: bool,
) -> Result<SuperRepackResult, String> {
    let log_tx = spawn_log_forwarder(app);
    let cancel = state.start_cancel_token();
    let res = core_repack_super_offline(
        &state.bin_mgr,
        &state.pm,
        &slug,
        sparse,
        dry_run,
        Some(log_tx),
        Some(cancel),
    )
    .await;
    state.clear_cancel_token();
    res.map_err(|e| e.to_string())
}


#[tauri::command]
fn inspect_boot_kernel_cmd(
    app: AppHandle,
    image_path: String,
) -> Result<BootKernelReport, String> {
    let report = core_inspect_boot_kernel(Path::new(&image_path)).map_err(|e| e.to_string())?;
    emit_sys(
        &app,
        format!(
            "Inspected boot image {} ({}, {} DTBs, IKCONFIG={})",
            Path::new(&image_path)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(&image_path),
            report.header.header_version,
            report.dtb.dtb_count,
            report.ikconfig.ikconfig_found
        ),
    );
    Ok(report)
}

#[tauri::command]
fn check_elf_deps_cmd(
    app: AppHandle,
    target_path: String,
    search_dirs: Option<Vec<String>>,
) -> Result<ElfDepsReport, String> {
    let dirs = search_dirs.map(|v| {
        v.into_iter()
            .filter(|s| !s.trim().is_empty())
            .map(std::path::PathBuf::from)
            .collect::<Vec<_>>()
    });
    let report = core_check_elf_deps(Path::new(&target_path), dirs.as_deref())
        .map_err(|e| e.to_string())?;
    emit_sys(
        &app,
        format!(
            "ELF deps: {} scanned, {} missing, {} mismatches",
            report.scanned_count, report.missing_count, report.mismatch_count
        ),
    );
    Ok(report)
}

#[tauri::command]
fn parse_fault_log_cmd(
    app: AppHandle,
    log_path: String,
    max_items: Option<usize>,
    include_samples: Option<bool>,
) -> Result<FaultLogReport, String> {
    let report = core_parse_fault_log(Path::new(&log_path), max_items, include_samples)
        .map_err(|e| e.to_string())?;
    emit_sys(
        &app,
        format!(
            "Parsed fault log ({} lines): {} AVC, {} fatal, {} native, {} linker, {} ANR, {} kernel",
            report.total_lines,
            report.summary_counts.avc_denials.unique_groups,
            report.summary_counts.fatal_exceptions.unique_groups,
            report.summary_counts.native_crashes.unique_groups,
            report.summary_counts.linker_errors.unique_groups,
            report.summary_counts.anrs.unique_groups,
            report.summary_counts.kernel_panics.unique_groups
        ),
    );
    Ok(report)
}

#[tauri::command]
fn compare_donor_base_cmd(
    app: AppHandle,
    state: State<'_, AppState>,
    base_project: String,
    donor_project: String,
) -> Result<RomAuditReport, String> {
    let report = core_compare_donor_base(&state.pm, &base_project, &donor_project)
        .map_err(|e| e.to_string())?;
    emit_sys(
        &app,
        format!(
            "Pre-Pack Gate ({} vs {}): {} error(s), {} warn(s), {} info",
            base_project,
            donor_project,
            report.summary.error_count,
            report.summary.warn_count,
            report.summary.info_count
        ),
    );
    Ok(report)
}

#[tauri::command]
fn check_f2fs_tools_cmd(state: State<'_, AppState>) -> Result<F2fsToolStatus, String> {
    Ok(core_check_f2fs_tools(&state.bin_mgr))
}

#[tauri::command]
async fn repack_f2fs_cmd(
    app: AppHandle,
    state: State<'_, AppState>,
    slug: String,
    partition_name: String,
    dry_run: bool,
    options: Option<F2fsRepackOptions>,
) -> Result<PartitionRepackResult, String> {
    validate_slug(&slug).map_err(|e| e.to_string())?;
    validate_filename(&partition_name).map_err(|e| e.to_string())?;
    let dir = state.pm.project_dir(&slug).map_err(|e| e.to_string())?;
    let clean = partition_name.strip_suffix(".img").unwrap_or(&partition_name);
    let log_tx = spawn_log_forwarder(app);
    let cancel = state.start_cancel_token();
    let res = repack_f2fs_partition(
        &state.bin_mgr,
        clean,
        &dir.join("work/partitions").join(clean),
        &dir.join("work/config"),
        &dir.join("out"),
        dry_run,
        options.as_ref(),
        Some(log_tx),
        Some(cancel),
    )
    .await;
    state.clear_cancel_token();
    res.map_err(|e| e.to_string())
}

#[tauri::command]
fn get_mcp_audit_log_cmd(
    state: State<'_, AppState>,
    limit: Option<usize>,
) -> Result<Vec<McpAuditEntry>, String> {
    read_recent_audit_entries(
        state.pm.projects_root(),
        limit.unwrap_or(DEFAULT_AUDIT_LIMIT),
    )
    .map_err(|e| e.to_string())
}

#[tauri::command]
fn clear_mcp_audit_log_cmd(state: State<'_, AppState>) -> Result<(), String> {
    core_clear_audit_log(state.pm.projects_root()).map_err(|e| e.to_string())
}

fn classify_auditable_file(rel: &str) -> Option<&'static str> {
    let lower = rel.to_ascii_lowercase();
    let fname = lower.rsplit('/').next().unwrap_or(&lower);
    if fname.ends_with(".prop") {
        Some("build.prop")
    } else if fname.contains("manifest") && fname.ends_with(".xml") {
        Some("vintf_manifest")
    } else if fname.contains("compatibility_matrix") && fname.ends_with(".xml") {
        Some("vintf_matrix")
    } else if fname.contains("file_contexts") || fname.ends_with("_file_contexts") {
        Some("file_contexts")
    } else if fname.ends_with(".cil") {
        Some("sepolicy_cil")
    } else {
        None
    }
}

fn collect_auditable_files(root: &Path) -> std::collections::BTreeMap<String, &'static str> {
    let mut map = std::collections::BTreeMap::new();
    if !root.is_dir() {
        return map;
    }
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for entry in rd.filter_map(|e| e.ok()) {
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.is_file() {
                if let Ok(rel) = p.strip_prefix(root) {
                    let key = rel.to_string_lossy().replace('\\', "/");
                    if let Some(cat) = classify_auditable_file(&key) {
                        map.insert(key, cat);
                    }
                }
            }
        }
    }
    map
}

#[tauri::command]
fn list_auditable_text_files_cmd(
    state: State<'_, AppState>,
    base_project: String,
    donor_project: Option<String>,
) -> Result<Vec<AuditableTextFile>, String> {
    validate_slug(&base_project).map_err(|e| e.to_string())?;
    let base_dir = state.pm.project_dir(&base_project).map_err(|e| e.to_string())?;

    let (left_map, right_map) = if let Some(donor) = donor_project.filter(|s| !s.trim().is_empty()) {
        validate_slug(&donor).map_err(|e| e.to_string())?;
        let donor_dir = state.pm.project_dir(&donor).map_err(|e| e.to_string())?;
        (
            collect_auditable_files(&base_dir.join("work/partitions")),
            collect_auditable_files(&donor_dir.join("work/partitions")),
        )
    } else {
        (
            collect_auditable_files(&base_dir.join("stock/partitions")),
            collect_auditable_files(&base_dir.join("work/partitions")),
        )
    };

    let mut all: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    all.extend(left_map.keys().cloned());
    all.extend(right_map.keys().cloned());

    let mut out = Vec::with_capacity(all.len());
    for rel in all {
        let cat = right_map
            .get(&rel)
            .or_else(|| left_map.get(&rel))
            .copied()
            .unwrap_or("text");
        out.push(AuditableTextFile {
            has_left: left_map.contains_key(&rel),
            has_right: right_map.contains_key(&rel),
            category: cat.to_string(),
            rel_path: rel,
        });
    }
    Ok(out)
}

#[tauri::command]
fn diff_text_files_cmd(
    state: State<'_, AppState>,
    base_project: String,
    donor_project: Option<String>,
    rel_path: String,
    max_rows: Option<usize>,
) -> Result<SideBySideDiffResult, String> {
    validate_slug(&base_project).map_err(|e| e.to_string())?;
    let rel_clean = rel_path.trim().trim_start_matches('/').replace('\\', "/");
    if rel_clean.is_empty() || rel_clean.contains("..") {
        return Err("Invalid relative path for side-by-side diff".to_string());
    }
    let base_dir = state.pm.project_dir(&base_project).map_err(|e| e.to_string())?;

    let (left_root, right_root, left_label, right_label) =
        if let Some(donor) = donor_project.filter(|s| !s.trim().is_empty()) {
            validate_slug(&donor).map_err(|e| e.to_string())?;
            let donor_dir = state.pm.project_dir(&donor).map_err(|e| e.to_string())?;
            (
                base_dir.join("work/partitions"),
                donor_dir.join("work/partitions"),
                format!("Base ({base_project})"),
                format!("Port / Donor ({donor})"),
            )
        } else {
            (
                base_dir.join("stock/partitions"),
                base_dir.join("work/partitions"),
                format!("Stock ({base_project})"),
                format!("Work ({base_project})"),
            )
        };

    let left_path = ensure_inside_root(&left_root, &left_root.join(&rel_clean))
        .map_err(|e| e.to_string())?;
    let right_path = ensure_inside_root(&right_root, &right_root.join(&rel_clean))
        .map_err(|e| e.to_string())?;

    let left_text = if left_path.is_file() {
        String::from_utf8_lossy(&fs::read(&left_path).map_err(|e| e.to_string())?).into_owned()
    } else {
        String::new()
    };
    let right_text = if right_path.is_file() {
        String::from_utf8_lossy(&fs::read(&right_path).map_err(|e| e.to_string())?).into_owned()
    } else {
        String::new()
    };

    Ok(diff_text_side_by_side(
        &left_label,
        &right_label,
        &left_text,
        &right_text,
        max_rows.unwrap_or(1500),
    ))
}

#[tauri::command]
fn discover_selinux_files_cmd(
    state: State<'_, AppState>,
    slug: String,
) -> Result<SelinuxWorkspaceFiles, String> {
    validate_slug(&slug).map_err(|e| e.to_string())?;
    let dir = state.pm.project_dir(&slug).map_err(|e| e.to_string())?;
    let mut sepolicy_files = Vec::new();
    let mut context_files = Vec::new();
    let mut cil_files = Vec::new();
    let mut conf_files = Vec::new();

    for sub in ["work/config", "work/partitions", "out"] {
        let root = dir.join(sub);
        if !root.is_dir() {
            continue;
        }
        let mut stack = vec![root];
        while let Some(cur) = stack.pop() {
            let Ok(rd) = fs::read_dir(&cur) else { continue };
            for entry in rd.filter_map(|e| e.ok()) {
                let p = entry.path();
                if p.is_dir() {
                    stack.push(p);
                } else if p.is_file() {
                    let fname = entry.file_name().to_string_lossy().to_ascii_lowercase();
                    let full = p.display().to_string();
                    if fname == "sepolicy" || fname == "precompiled_sepolicy" || fname.ends_with(".sepolicy") {
                        sepolicy_files.push(full);
                    } else if fname.contains("file_contexts")
                        || fname.contains("service_contexts")
                        || fname.contains("property_contexts")
                    {
                        context_files.push(full);
                    } else if fname.ends_with(".cil") {
                        cil_files.push(full);
                    } else if fname.ends_with("policy.conf") || fname.ends_with(".conf") && fname.contains("policy") {
                        conf_files.push(full);
                    }
                }
            }
        }
    }

    sepolicy_files.sort();
    context_files.sort();
    cil_files.sort();
    conf_files.sort();
    Ok(SelinuxWorkspaceFiles {
        sepolicy_files,
        context_files,
        cil_files,
        conf_files,
    })
}

#[tauri::command]
async fn validate_selinux_contexts_cmd(
    app: AppHandle,
    state: State<'_, AppState>,
    sepolicy_path: String,
    context_paths: Vec<String>,
    mode: Option<String>,
    allow_empty: Option<bool>,
) -> Result<SelinuxValidateWithFixes, String> {
    let safe_pol = ensure_inside_root(state.pm.projects_root(), Path::new(&sepolicy_path))
        .map_err(|e| e.to_string())?;
    let mut safe_ctxs = Vec::with_capacity(context_paths.len());
    for c in &context_paths {
        safe_ctxs.push(
            ensure_inside_root(state.pm.projects_root(), Path::new(c))
                .map_err(|e| e.to_string())?,
        );
    }
    let parsed_mode = match mode.as_deref().unwrap_or("file_contexts").to_ascii_lowercase().as_str() {
        "service_contexts" | "service" => ContextMode::ServiceContexts,
        "property_contexts" | "property" => ContextMode::PropertyContexts,
        _ => ContextMode::FileContexts,
    };
    let validation = core_validate_contexts(
        &state.bin_mgr,
        &safe_pol,
        &safe_ctxs,
        parsed_mode,
        allow_empty.unwrap_or(false),
    )
    .await
    .map_err(|e| e.to_string())?;
    let fixes = suggest_selinux_fixes(&validation.diagnostics, &validation.stderr);
    emit_sys(
        &app,
        format!(
            "checkfc ({:?}): {} ({} diagnostic(s), {} fix suggestion(s))",
            validation.mode,
            if validation.ok { "PASS" } else { "FAIL" },
            validation.diagnostics.len(),
            fixes.len()
        ),
    );
    Ok(SelinuxValidateWithFixes { validation, fixes })
}

#[tauri::command]
async fn run_checkpolicy_cmd(
    app: AppHandle,
    state: State<'_, AppState>,
    slug: String,
    action: String,
    input_path: String,
    output_name: String,
    policy_ver: Option<u32>,
) -> Result<CheckpolicyWithFixes, String> {
    validate_slug(&slug).map_err(|e| e.to_string())?;
    validate_filename(&output_name).map_err(|e| e.to_string())?;
    let safe_in = ensure_inside_root(state.pm.projects_root(), Path::new(&input_path))
        .map_err(|e| e.to_string())?;
    let out_path = state
        .pm
        .project_dir(&slug)
        .map_err(|e| e.to_string())?
        .join("out")
        .join(&output_name);
    let result = match action.to_ascii_lowercase().as_str() {
        "export_cil" => {
            core_compile_conf_policy(&state.bin_mgr, &safe_in, &out_path, policy_ver.unwrap_or(30), true)
                .await
        }
        "decompile_cil" => {
            core_decompile_policy_to_cil(&state.bin_mgr, &safe_in, &out_path).await
        }
        _ => {
            core_compile_conf_policy(&state.bin_mgr, &safe_in, &out_path, policy_ver.unwrap_or(30), false)
                .await
        }
    }
    .map_err(|e| e.to_string())?;
    let fixes = suggest_selinux_fixes(&[], &result.stderr);
    emit_sys(
        &app,
        format!(
            "checkpolicy ({action}): {} ({} fix suggestion(s))",
            if result.ok { "PASS" } else { "FAIL" },
            fixes.len()
        ),
    );
    Ok(CheckpolicyWithFixes { result, fixes })
}

#[tauri::command]
async fn compile_cil_policy_cmd(
    app: AppHandle,
    state: State<'_, AppState>,
    slug: String,
    cil_paths: Vec<String>,
    out_sepolicy_name: Option<String>,
    out_fc_name: Option<String>,
    policy_ver: Option<u32>,
    disable_neverallow: Option<bool>,
) -> Result<CilCompileWithFixes, String> {
    validate_slug(&slug).map_err(|e| e.to_string())?;
    let pol_name = out_sepolicy_name.unwrap_or_else(|| "sepolicy".to_string());
    let fc_name = out_fc_name.unwrap_or_else(|| "file_contexts.compiled".to_string());
    validate_filename(&pol_name).map_err(|e| e.to_string())?;
    validate_filename(&fc_name).map_err(|e| e.to_string())?;
    let mut safe_cils = Vec::with_capacity(cil_paths.len());
    for c in &cil_paths {
        safe_cils.push(
            ensure_inside_root(state.pm.projects_root(), Path::new(c))
                .map_err(|e| e.to_string())?,
        );
    }
    let out_dir = state
        .pm
        .project_dir(&slug)
        .map_err(|e| e.to_string())?
        .join("out");
    let result = core_compile_cil_policy(
        &state.bin_mgr,
        &safe_cils,
        &out_dir.join(pol_name),
        &out_dir.join(fc_name),
        policy_ver.unwrap_or(30),
        disable_neverallow.unwrap_or(false),
    )
    .await
    .map_err(|e| e.to_string())?;
    let fixes = suggest_selinux_fixes(&[], &result.stderr);
    emit_sys(
        &app,
        format!(
            "secilc: {} ({} fix suggestion(s))",
            if result.ok { "PASS" } else { "FAIL" },
            fixes.len()
        ),
    );
    Ok(CilCompileWithFixes { result, fixes })
}

#[tauri::command]
fn inspect_boot_summary_cmd(image_path: String) -> Result<Option<BootInspectSummary>, String> {
    core_inspect_boot_summary(Path::new(&image_path)).map_err(|e| e.to_string())
}

#[tauri::command]
fn list_unpacked_boot_workspaces_cmd(
    state: State<'_, AppState>,
    slug: String,
) -> Result<Vec<BootUnpackV2Result>, String> {
    core_list_unpacked_boot_workspaces(&state.pm, &slug).map_err(|e| e.to_string())
}

#[tauri::command]
fn unpack_boot_v2_cmd(
    app: AppHandle,
    state: State<'_, AppState>,
    slug: String,
    image_path: String,
    work_name: Option<String>,
) -> Result<BootUnpackV2Result, String> {
    validate_slug(&slug).map_err(|e| e.to_string())?;
    let p = if Path::new(&image_path).is_absolute() {
        Path::new(&image_path).to_path_buf()
    } else {
        validate_filename(&image_path).map_err(|e| e.to_string())?;
        let dir = state.pm.project_dir(&slug).map_err(|e| e.to_string())?;
        let w = dir.join("work/images").join(&image_path);
        if w.is_file() { w } else { dir.join("stock").join(&image_path) }
    };
    let res = core_unpack_boot_image_v2(
        &state.bin_mgr,
        &state.pm,
        &slug,
        &p,
        work_name.as_deref(),
    )
    .map_err(|e| e.to_string())?;
    emit_sys(
        &app,
        format!(
            "Unpacked {:?} v{} -> {} ({} ramdisk entries, {} DTBs)",
            res.header.image_type,
            res.header.header_version,
            res.work_dir,
            res.ramdisk_entry_count,
            res.dtb_count
        ),
    );
    Ok(res)
}

#[tauri::command]
fn repack_boot_v2_cmd(
    app: AppHandle,
    state: State<'_, AppState>,
    slug: String,
    work_name: String,
    options: BootRepackOptions,
) -> Result<BootRepackV2Result, String> {
    let res = core_repack_boot_image_v2(&state.bin_mgr, &state.pm, &slug, &work_name, &options)
        .map_err(|e| e.to_string())?;
    emit_sys(
        &app,
        format!(
            "Repacked {:?} v{} -> {} ({} B, AVB={:?})",
            res.image_type,
            res.header_version,
            res.output_image,
            res.output_size_bytes,
            res.avb_mode_applied
        ),
    );
    Ok(res)
}

#[tauri::command]
fn extract_dtb_cmd(
    app: AppHandle,
    state: State<'_, AppState>,
    slug: String,
    image_path: String,
    output_subdir: Option<String>,
) -> Result<DtbExtractResult, String> {
    validate_slug(&slug).map_err(|e| e.to_string())?;
    let sub = output_subdir.unwrap_or_else(|| "extracted_dtb".to_string());
    validate_filename(&sub).map_err(|e| e.to_string())?;
    let dir = state.pm.project_dir(&slug).map_err(|e| e.to_string())?;
    let p = if Path::new(&image_path).is_absolute() {
        Path::new(&image_path).to_path_buf()
    } else {
        validate_filename(&image_path).map_err(|e| e.to_string())?;
        let w = dir.join("work/images").join(&image_path);
        if w.is_file() { w } else { dir.join("stock").join(&image_path) }
    };
    let out_dir = dir.join("work/boot").join(&sub);
    let res = core_extract_dtb_from_image(&p, &out_dir).map_err(|e| e.to_string())?;
    emit_sys(
        &app,
        format!(
            "Extracted {} DTB(s), {} DTBO entry(s) -> {}",
            res.dtbs.len(),
            res.dtbo_entries.len(),
            res.output_dir
        ),
    );
    Ok(res)
}

#[tauri::command]
fn preview_boot_fstab_cmd(
    state: State<'_, AppState>,
    slug: String,
    work_name: String,
    fstab_rel_path: String,
    opts: FstabPatchOptions,
) -> Result<FstabPatchResult, String> {
    core_preview_or_patch_boot_fstab(&state.pm, &slug, &work_name, &fstab_rel_path, &opts, true)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn patch_boot_fstab_cmd(
    app: AppHandle,
    state: State<'_, AppState>,
    slug: String,
    work_name: String,
    fstab_rel_path: String,
    opts: FstabPatchOptions,
) -> Result<FstabPatchResult, String> {
    let res =
        core_preview_or_patch_boot_fstab(&state.pm, &slug, &work_name, &fstab_rel_path, &opts, false)
            .map_err(|e| e.to_string())?;
    emit_sys(
        &app,
        format!(
            "Patched {} ({} flag(s) stripped)",
            res.rel_path,
            res.stripped_flags.len()
        ),
    );
    Ok(res)
}

#[tauri::command]
fn inject_boot_rc_cmd(
    app: AppHandle,
    state: State<'_, AppState>,
    slug: String,
    work_name: String,
    target_subdir: String,
    filename: String,
    content: String,
    mode_octal: String,
    fragment_folder: Option<String>,
) -> Result<RcInjectResult, String> {
    let res = core_inject_boot_rc_script(
        &state.pm,
        &slug,
        &work_name,
        &target_subdir,
        &filename,
        &content,
        &mode_octal,
        fragment_folder.as_deref(),
    )
    .map_err(|e| e.to_string())?;
    emit_sys(
        &app,
        format!("Injected {} (mode {}, {} B LF)", res.rel_path, res.mode_octal, res.bytes_written),
    );
    Ok(res)
}

#[tauri::command]
fn read_ramdisk_manifest_cmd(
    state: State<'_, AppState>,
    slug: String,
    work_name: String,
    fragment_folder: Option<String>,
) -> Result<RamdiskManifest, String> {
    validate_slug(&slug).map_err(|e| e.to_string())?;
    validate_filename(&work_name).map_err(|e| e.to_string())?;
    let dir = state.pm.project_dir(&slug).map_err(|e| e.to_string())?;
    let work_dir = ensure_inside_root(&dir.join("work/boot"), &dir.join("work/boot").join(&work_name))
        .map_err(|e| e.to_string())?;
    let target_dir = match fragment_folder.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(f) => {
            validate_filename(f).map_err(|e| e.to_string())?;
            ensure_inside_root(&work_dir, &work_dir.join(f)).map_err(|e| e.to_string())?
        }
        None => ensure_inside_root(&work_dir, &work_dir.join("ramdisk")).map_err(|e| e.to_string())?,
    };
    let raw = fs::read_to_string(target_dir.join("ramdisk_manifest.json"))
        .map_err(|e| e.to_string())?;
    serde_json::from_str(&raw).map_err(|e| e.to_string())
}

#[tauri::command]
fn analyze_boot_log_cmd(
    app: AppHandle,
    state: State<'_, AppState>,
    log_path: Option<String>,
    raw_text: Option<String>,
    project_slug: Option<String>,
) -> Result<BootLogAnalysisReport, String> {
    let p_buf = log_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(std::path::PathBuf::from);
    let report = core_analyze_log_for_project(
        &state.pm,
        project_slug.as_deref(),
        p_buf.as_deref(),
        raw_text.as_deref(),
    )
    .map_err(|e| e.to_string())?;
    emit_sys(
        &app,
        format!(
            "Analyzed {:?} log ({} lines): {} AVC, {} linker, {} crash, {} mount/panic",
            report.detected_kind,
            report.total_lines_scanned,
            report.counts.avc_unique,
            report.counts.linker_unique,
            report.counts.runtime_unique,
            report.counts.boot_panic_unique
        ),
    );
    Ok(report)
}

#[tauri::command]
async fn run_port_health_audit_cmd(
    app: AppHandle,
    state: State<'_, AppState>,
    project_slug: String,
) -> Result<PortHealthReport, String> {
    let report = core_run_port_health_audit(&state.pm, &state.bin_mgr, &project_slug)
        .await
        .map_err(|e| e.to_string())?;
    emit_sys(
        &app,
        format!(
            "Port Health Audit ({}): {:?} ({} critical, {} warning, {} pass, {} skipped)",
            project_slug,
            report.verdict,
            report.counts.critical,
            report.counts.warning,
            report.counts.pass,
            report.counts.skipped
        ),
    );
    Ok(report)
}

#[tauri::command]
fn inspect_apex_cmd(
    app: AppHandle,
    state: State<'_, AppState>,
    path: Option<String>,
    project_slug: Option<String>,
) -> Result<ApexScanReport, String> {
    let target = match path.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(p) => std::path::PathBuf::from(p),
        None => {
            let slug = project_slug
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "Select a project or provide a .apex/.capex path".to_string())?;
            validate_slug(slug).map_err(|e| e.to_string())?;
            state.pm.project_dir(slug).map_err(|e| e.to_string())?
        }
    };
    let report = core_scan_apex_modules(&target).map_err(|e| e.to_string())?;
    emit_sys(
        &app,
        format!(
            "Scanned APEX modules: {} total ({} .apex, {} .capex, {} errors)",
            report.total_modules, report.apex_count, report.capex_count, report.error_count
        ),
    );
    Ok(report)
}

#[tauri::command]
fn extract_apex_cmd(
    app: AppHandle,
    state: State<'_, AppState>,
    project_slug: String,
    apex_path: String,
) -> Result<ApexExtractResult, String> {
    let res = core_extract_apex_to_workspace(&state.pm, &project_slug, Path::new(&apex_path))
        .map_err(|e| e.to_string())?;
    emit_sys(
        &app,
        format!(
            "Extracted {:?} '{}' v{} ({} files, payload_fs={}) -> {}",
            res.format,
            res.module_name,
            res.version,
            res.extracted_files.len(),
            res.payload_fs,
            res.output_dir
        ),
    );
    Ok(res)
}

#[tauri::command]
fn audit_elf_deps_cmd(
    app: AppHandle,
    state: State<'_, AppState>,
    project_slug: String,
) -> Result<ElfAuditReport, String> {
    let report = core_audit_project_elf_deps(&state.pm, &project_slug).map_err(|e| e.to_string())?;
    emit_sys(
        &app,
        format!(
            "ELF/VNDK Audit ({}): {} binaries, {} missing .so, {} ABI mismatch, {} VNDK warnings",
            project_slug,
            report.counts.scanned_binaries,
            report.counts.critical_missing_so,
            report.counts.critical_abi_mismatch,
            report.counts.warning_vndk_boundary
        ),
    );
    Ok(report)
}

#[tauri::command]
fn build_magisk_module_cmd(
    app: AppHandle,
    state: State<'_, AppState>,
    slug: String,
    config: MagiskModuleConfig,
) -> Result<MagiskBuildResult, String> {
    let res = core_build_magisk_module(&state.pm, &slug, &config).map_err(|e| e.to_string())?;
    if !res.dry_run {
        emit_sys(
            &app,
            format!(
                "Built Magisk module {} ({} files, SHA-256 {}...)",
                res.zip_name,
                res.files.len(),
                res.sha256.as_deref().unwrap_or("").chars().take(12).collect::<String>()
            ),
        );
    }
    Ok(res)
}

pub fn run() {
    let state = AppState {
        bin_mgr: BinManager::discover(),
        pm: ProjectManager::default_root(),
        cancel_tx: Mutex::new(None),
    };

    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(state)
        .invoke_handler(tauri::generate_handler![
            get_tool_manifest,
            cancel_active_job,
            list_projects,
            create_project,
            get_project_detail,
            verify_project_stock,
            import_stock_file,
            restore_partition_from_stock,
            list_workspace_partitions,
            inspect_image_path,
            list_payload_cmd,
            unpack_payload_cmd,
            unpack_super_cmd,
            unpack_partition_cmd,
            repack_partition_cmd,
            validate_metadata_cmd,
            auto_label_metadata_cmd,
            list_boot_images,
            unpack_boot_cmd,
            repack_boot_cmd,
            inspect_vbmeta_cmd,
            patch_vbmeta_cmd,
            parse_fstab_cmd,
            apply_fstab_edits_cmd,
            diff_partition_cmd,
            run_debloat_cmd,
            list_rollback_cmd,
            rollback_debloat_cmd,
            get_project_stock_path,
            inspect_samsung_tar,
            unpack_samsung_tar,
            decompress_lz4_cmd,
            scan_prop_files,
            read_prop_file,
            save_prop_edits,
            diff_prop_file,
            revert_prop_file,
            list_zip_candidates,
            preview_flashable_zip,
            build_flashable_zip,
            list_common_partitions,
            diff_projects,
            get_apk_tool_status,
            scan_project_apks,
            list_apk_lab_state,
            install_apk_framework,
            decompile_apk,
            rebuild_apk,
            sign_verify_apk,
            check_super_tools_cmd,
            inspect_super_cmd,
            unpack_super_selected_cmd,
            repack_super_cmd,
            build_magisk_module_cmd,
            compare_donor_base_cmd,
            inspect_boot_kernel_cmd,
            check_elf_deps_cmd,
            parse_fault_log_cmd,
            check_f2fs_tools_cmd,
            repack_f2fs_cmd,
            get_mcp_audit_log_cmd,
            clear_mcp_audit_log_cmd,
            list_auditable_text_files_cmd,
            diff_text_files_cmd,
            discover_selinux_files_cmd,
            validate_selinux_contexts_cmd,
            run_checkpolicy_cmd,
            compile_cil_policy_cmd,
            inspect_boot_summary_cmd,
            list_unpacked_boot_workspaces_cmd,
            unpack_boot_v2_cmd,
            repack_boot_v2_cmd,
            extract_dtb_cmd,
            preview_boot_fstab_cmd,
            patch_boot_fstab_cmd,
            inject_boot_rc_cmd,
            read_ramdisk_manifest_cmd,
            analyze_boot_log_cmd,
            run_port_health_audit_cmd,
            inspect_apex_cmd,
            extract_apex_cmd,
            audit_elf_deps_cmd,
        ])
        .run(tauri::generate_context!())
        .expect("error while running TSU Android Kitchen");
}

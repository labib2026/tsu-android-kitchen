use std::fs;
use std::path::Path;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, State};
use tokio::sync::{mpsc, watch};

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
use tsu_core::diff_engine::{diff_trees, PartitionDiff};
use tsu_core::elf_deps::{check_elf_deps as core_check_elf_deps, ElfDepsReport};
use tsu_core::fault_log::{parse_fault_log as core_parse_fault_log, FaultLogReport};
use tsu_core::magisk_builder::{
    build_magisk_module as core_build_magisk_module, MagiskBuildResult, MagiskModuleConfig,
};
use tsu_core::metadata::{
    auto_label_metadata, parse_file_contexts, parse_fs_config, serialize_file_contexts,
    serialize_fs_config, validate_partition_metadata, AutoLabelPlan, MetadataValidationReport,
};
use tsu_core::port_diff::{
    diff_projects as core_diff_projects, list_common_partitions as core_list_common_partitions,
    PortDiffReport, PortDiffScope,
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
    magic_hex: String,
    unpacked: bool,
    has_fs_config: bool,
    has_file_contexts: bool,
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
                magic_hex: info.map(|i| i.magic_hex).unwrap_or_default(),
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
            if lower.contains("boot") || lower.contains("vbmeta") {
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
        ])
        .run(tauri::generate_context!())
        .expect("error while running TSU Android Kitchen");
}

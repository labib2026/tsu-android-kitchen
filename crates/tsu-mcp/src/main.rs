use std::fs;
use std::path::{Path, PathBuf};

use rmcp::{
    handler::server::{router::tool::ToolRouter, wrapper::Parameters},
    model::{CallToolResult, ContentBlock, Implementation, ServerCapabilities, ServerConfig},
    schemars, tool, tool_handler, tool_router,
    transport::stdio,
    ErrorData as McpError, ServerHandler, ServiceExt,
};
use serde::Deserialize;
use tracing_subscriber::EnvFilter;

use tsu_core::apex::{extract_apex_to_workspace, scan_apex_modules};
use tsu_core::apk_lab::{
    decompile_apk, install_framework, rebuild_apk, scan_apks, sign_and_align_apk,
};
use tsu_core::bin_manager::BinManager;
use tsu_core::boot_inspector::inspect_boot_kernel;
use tsu_core::boot_lab::{inspect_vbmeta, unpack_boot};
use tsu_core::boot_repack::{
    extract_dtb_from_image, inject_boot_rc_script, preview_or_patch_boot_fstab,
    repack_boot_image_v2, unpack_boot_image_v2, AvbRepackMode, BootRepackOptions,
    FstabPatchOptions, RamdiskCodec,
};
use tsu_core::diff_engine::diff_trees;
use tsu_core::elf_audit::audit_project_elf_deps;
use tsu_core::elf_deps::check_elf_deps;
use tsu_core::f2fs::{repack_f2fs_partition, F2fsRepackOptions};
use tsu_core::fault_log::parse_fault_log;
use tsu_core::log_analyzer::analyze_log_for_project;
use tsu_core::magisk_builder::{build_magisk_module, MagiskModuleConfig, MagiskOverlayFile};
use tsu_core::mcp_audit::{append_audit_entry, McpAuditEntry};
use tsu_core::port_diff::{diff_projects, PortDiffScope};
use tsu_core::port_health::run_port_health_audit;
use tsu_core::metadata::{
    auto_label_metadata, parse_file_contexts, parse_fs_config, serialize_file_contexts,
    serialize_fs_config, validate_partition_metadata,
};
use tsu_core::project_manager::{
    ensure_inside_root, resolve_backup_root, validate_filename, validate_slug, ProjectManager,
};
use tsu_core::prop_editor::{apply_prop_edits, read_prop_file, scan_prop_files, PropEdit};
use tsu_core::rom_diff::compare_donor_base;
use tsu_core::samsung_tar::unpack_samsung_tar;
use tsu_core::script_runner::run_debloat;
use tsu_core::selinux_verify::{
    compile_cil_policy, compile_conf_policy, decompile_policy_to_cil, validate_contexts,
    ContextMode,
};
use tsu_core::super_img::{inspect_super_image, repack_super_offline, unpack_super_selected};
use tsu_core::twrp_import::{import_twrp_partition, TwrpImportOptions};
use tsu_core::unpack_repack::{
    inspect_image, repack_partition, unpack_partition, unpack_payload, unpack_super, ImageKind,
};
use tsu_core::vintf_check::check_vintf_bidirectional;
use tsu_core::zip_builder::{build_flashable_zip, FlashableZipConfig};

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct InspectImageParams {
    #[schemars(description = "Absolute path inside projects/ or configured read-only backup root (TSU_BACKUP_ROOT)")]
    path: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct UnpackPayloadParams {
    #[schemars(description = "Project slug under the configured projects directory (TSU_PROJECTS_DIR or <exe_dir>/projects)")]
    project: String,
    #[schemars(description = "Absolute path to payload.bin or OTA .zip inside projects/ or configured read-only backup root")]
    payload_path: String,
    #[schemars(description = "Optional list of partition names to extract (omit to extract all)")]
    partitions: Option<Vec<String>>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct UnpackSuperParams {
    #[schemars(description = "Project slug under the configured projects directory (TSU_PROJECTS_DIR or <exe_dir>/projects)")]
    project: String,
    #[schemars(description = "Absolute path to super.img inside projects/ or configured read-only backup root")]
    super_img_path: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct PartitionParams {
    #[schemars(description = "Project slug")]
    project: String,
    #[schemars(description = "Partition name (e.g. system, vendor, product)")]
    partition_name: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct AutoLabelParams {
    #[schemars(description = "Project slug")]
    project: String,
    #[schemars(description = "Partition name (e.g. system, vendor, product)")]
    partition_name: String,
    #[schemars(description = "When true, previews additions without modifying metadata files")]
    dry_run: bool,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct RepackPartitionParams {
    #[schemars(description = "Project slug")]
    project: String,
    #[schemars(description = "Partition name (e.g. system, vendor, product)")]
    partition_name: String,
    #[schemars(description = "When true, runs metadata coverage gate only without building image")]
    dry_run: bool,
    #[serde(default)]
    #[schemars(description = "Optional: emit Android sparse output image when repacking F2FS")]
    sparse: Option<bool>,
    #[serde(default)]
    #[schemars(description = "Optional: preserve or set F2FS_FEATURE_RO when repacking F2FS")]
    f2fs_readonly: Option<bool>,
    #[serde(default)]
    #[schemars(description = "Optional: target image size in bytes when repacking F2FS")]
    target_size_bytes: Option<u64>,
    #[serde(default)]
    #[schemars(description = "Optional: volume label override when repacking F2FS")]
    label: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct InspectBootParams {
    #[schemars(description = "Project slug")]
    project: String,
    #[schemars(description = "Image filename in work/images or stock/ (e.g. boot.img, init_boot.img, vbmeta.img)")]
    boot_image_name: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct DebloatPreviewParams {
    #[schemars(description = "Project slug")]
    project: String,
    #[schemars(description = "Partition name inside work/partitions/")]
    partition_name: String,
    #[schemars(description = "List of relative APK/folder paths to preview removing")]
    package_list: Vec<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct UnpackSamsungTarParams {
    #[schemars(description = "Project slug under the configured projects directory (TSU_PROJECTS_DIR or <exe_dir>/projects)")]
    project: String,
    #[schemars(description = "Absolute path to Samsung Odin .tar.md5 or .tar archive inside configured read-only backup root or projects/<project>/stock/")]
    archive_path: String,
    #[schemars(description = "Optional filter list of entries or partition stems to extract (e.g. [\"system\", \"vendor\", \"boot\"])")]
    entries: Option<Vec<String>>,
    #[schemars(description = "Verify MD5 trailer before extracting (defaults to true)")]
    verify_md5: Option<bool>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct ListPropsParams {
    #[schemars(description = "Project slug under the configured projects directory (TSU_PROJECTS_DIR or <exe_dir>/projects)")]
    project: String,
    #[schemars(description = "Optional relative path under work/partitions/ (e.g. vendor/build.prop). Omit to list all discovered .prop files.")]
    rel_path: Option<String>,
    #[schemars(description = "Optional case-insensitive substring filter applied to keys and values when rel_path is provided")]
    filter: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct PropEditInput {
    #[schemars(description = "Edit operation: 'set' or 'delete'")]
    op: String,
    #[schemars(description = "Android property key (e.g. ro.sf.lcd_density)")]
    key: String,
    #[schemars(description = "New value when op is 'set'")]
    value: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct EditPropParams {
    #[schemars(description = "Project slug under the configured projects directory (TSU_PROJECTS_DIR or <exe_dir>/projects)")]
    project: String,
    #[schemars(description = "Relative path inside work/partitions/ (e.g. vendor/build.prop)")]
    rel_path: String,
    #[schemars(description = "Ordered list of set/delete property edits")]
    edits: Vec<PropEditInput>,
    #[schemars(description = "When true (default), previews diff without writing to disk")]
    dry_run: Option<bool>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct BuildFlashableZipParams {
    #[schemars(description = "Project slug under the configured projects directory (TSU_PROJECTS_DIR or <exe_dir>/projects)")]
    project: String,
    #[schemars(description = "Output zip filename (written strictly into projects/<project>/out/)")]
    zip_name: String,
    #[schemars(description = "List of partition images to include (e.g. [\"boot.img\", \"vendor.img\"])")]
    partitions: Vec<String>,
    #[schemars(description = "Optional ROM banner name printed in recovery")]
    rom_name: Option<String>,
    #[schemars(description = "Optional ro.product.device codename assert (omit/blank for universal ports)")]
    device_assert: Option<String>,
    #[schemars(description = "Optional block device base path (defaults to /dev/block/bootdevice/by-name)")]
    block_base: Option<String>,
    #[schemars(description = "When true (default), validates and previews without writing the .zip archive")]
    dry_run: Option<bool>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct ParseFaultLogParams {
    #[schemars(description = "Absolute path to logcat.txt, last_kmsg, pmsg, or dmesg inside projects/ or configured read-only backup root")]
    log_path: String,
    #[schemars(description = "Maximum deduplicated items returned per category (default 25)")]
    max_items: Option<usize>,
    #[schemars(description = "Include one short raw sample line per deduplicated group (default true)")]
    include_samples: Option<bool>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct CheckElfDepsParams {
    #[schemars(description = "Absolute path to a single ELF binary/.so or directory inside projects/ or configured read-only backup root")]
    target_path: String,
    #[schemars(description = "Optional list of library search directories (auto-derived from ROM root if omitted)")]
    search_dirs: Option<Vec<String>>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct InspectBootKernelParams {
    #[schemars(description = "Absolute path to boot.img, init_boot.img, or vendor_boot.img inside projects/ or configured read-only backup root")]
    image_path: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct CompareDonorBaseParams {
    #[schemars(description = "Base / real project slug (e.g. real_rom)")]
    base_project: String,
    #[schemars(description = "Donor project slug (e.g. donor_rom)")]
    donor_project: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct DiffProjectsParams {
    #[schemars(description = "Base / real project slug (e.g. real_rom)")]
    base_project: String,
    #[schemars(description = "Donor project slug (e.g. donor_rom)")]
    donor_project: String,
    #[schemars(description = "Partition name (e.g. system, vendor, product)")]
    partition: String,
    #[schemars(description = "Porting diff scope: 'props' (default), 'permissions', 'hardware_blobs', or 'all'")]
    scope: Option<String>,
    #[schemars(description = "Auto-normalize SAR system/system/ vs classic system/ paths (default true)")]
    normalize_sar: Option<bool>,
    #[schemars(description = "Maximum number of entries returned (default 100)")]
    limit: Option<usize>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct ListApksParams {
    #[schemars(description = "Project slug under the configured projects directory (TSU_PROJECTS_DIR or <exe_dir>/projects)")]
    project: String,
    #[schemars(description = "Optional category filter: 'framework', 'priv-app', 'app', or 'jar'")]
    category: Option<String>,
    #[schemars(description = "Optional case-insensitive substring filter on filename or path")]
    filter: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct InspectSuperParams {
    #[schemars(description = "Absolute path to super.img inside projects/ or configured read-only backup root")]
    super_img_path: String,
    #[schemars(description = "Slot index to inspect (default 0)")]
    slot: Option<u32>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct UnpackSuperSelectiveParams {
    #[schemars(description = "Project slug under the configured projects directory (TSU_PROJECTS_DIR or <exe_dir>/projects)")]
    project: String,
    #[schemars(description = "Absolute path to super.img inside projects/ or configured read-only backup root")]
    super_img_path: String,
    #[schemars(description = "Optional logical partition names to extract (e.g. [\"product_a\", \"mi_ext_a\"]). Omit to extract all.")]
    partitions: Option<Vec<String>>,
    #[schemars(description = "Slot index (default 0)")]
    slot: Option<u32>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct RepackSuperParams {
    #[schemars(description = "Project slug under the configured projects directory (TSU_PROJECTS_DIR or <exe_dir>/projects)")]
    project: String,
    #[schemars(description = "Emit sparse fastboot-ready super.img (--sparse, default true)")]
    sparse: Option<bool>,
    #[schemars(description = "When true (default), previews exact lpmake command and validates group/device bounds without writing super.img")]
    dry_run: Option<bool>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct MagiskOverlayInput {
    #[schemars(description = "Path under system/ (e.g. system/etc/foo.conf)")]
    archive_path: String,
    #[schemars(description = "Inline text content (normalized to Unix LF)")]
    content: Option<String>,
    #[schemars(description = "Optional absolute host file path inside projects/ or configured read-only backup root")]
    source_path: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct BuildMagiskModuleParams {
    #[schemars(description = "Project slug under the configured projects directory (TSU_PROJECTS_DIR or <exe_dir>/projects)")]
    project: String,
    #[schemars(description = "Module id (lowercase alphanumeric + underscores only, e.g. tsu_debloat_v1)")]
    id: String,
    #[schemars(description = "Display name in Magisk Manager")]
    name: String,
    #[schemars(description = "Version string (e.g. 1.0.0)")]
    version: String,
    #[schemars(description = "Numeric versionCode (e.g. 100)")]
    version_code: u32,
    #[schemars(description = "Author name")]
    author: String,
    #[schemars(description = "Short description")]
    description: String,
    #[schemars(description = "Optional customize.sh content (normalized to LF, mode 0755)")]
    customize_sh: Option<String>,
    #[schemars(description = "Optional service.sh content (normalized to LF, mode 0755)")]
    service_sh: Option<String>,
    #[schemars(description = "Optional post-fs-data.sh content (normalized to LF, mode 0755)")]
    post_fs_data_sh: Option<String>,
    #[schemars(description = "Optional system.prop content (normalized to LF, mode 0644)")]
    system_prop: Option<String>,
    #[schemars(description = "Directories to replace/debloat systemlessly via empty .replace markers")]
    replace_dirs: Option<Vec<String>>,
    #[schemars(description = "Additional files placed under system/ overlay")]
    overlay_files: Option<Vec<MagiskOverlayInput>>,
    #[schemars(description = "Optional output zip filename (defaults to <id>_v<version>.zip)")]
    output_zip_name: Option<String>,
    #[schemars(description = "When true (default), previews module.prop and file list without writing zip")]
    dry_run: Option<bool>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct ApkActionParams {
    #[schemars(description = "Project slug under the configured projects directory (TSU_PROJECTS_DIR or <exe_dir>/projects)")]
    project: String,
    #[schemars(description = "Action: 'install_framework', 'decompile', 'rebuild', 'sign', or 'verify'")]
    action: String,
    #[schemars(description = "Relative path under work/partitions/ (or decoded dir name for rebuild, or lab APK path for sign/verify)")]
    target: String,
    #[schemars(description = "Skip smali disassembly during decompile (faster resource-only edits)")]
    no_src: Option<bool>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct CheckVintfParams {
    #[schemars(description = "Optional framework manifest XML paths (for Vendor matrix vs Framework manifest check)")]
    framework_manifests: Option<Vec<String>>,
    #[schemars(description = "Optional framework compatibility_matrix XML paths (for Framework matrix vs Vendor manifest check)")]
    framework_matrices: Option<Vec<String>>,
    #[schemars(description = "Optional vendor manifest XML paths (for Framework matrix vs Vendor manifest check)")]
    vendor_manifests: Option<Vec<String>>,
    #[schemars(description = "Optional vendor compatibility_matrix XML paths (for Vendor matrix vs Framework manifest check)")]
    vendor_matrices: Option<Vec<String>>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct CompileCilPolicyParams {
    #[schemars(description = "Project slug under the configured projects directory (outputs written under out/)")]
    project: String,
    #[schemars(description = "List of .cil policy input paths inside projects/ or configured read-only backup root")]
    cil_paths: Vec<String>,
    #[schemars(description = "Output binary sepolicy filename under projects/<project>/out/ (default: sepolicy)")]
    out_sepolicy_name: Option<String>,
    #[schemars(description = "Output file_contexts filename under projects/<project>/out/ (default: file_contexts.compiled)")]
    out_fc_name: Option<String>,
    #[schemars(description = "SELinux binary policy version (default: 30)")]
    policy_ver: Option<u32>,
    #[schemars(description = "Pass -N to skip neverallow checks (default: false)")]
    disable_neverallow: Option<bool>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct ValidateSelinuxContextsParams {
    #[schemars(description = "Path to compiled binary sepolicy inside projects/ or configured read-only backup root")]
    sepolicy_path: String,
    #[schemars(description = "Context file path(s) inside projects/ or configured read-only backup root")]
    context_paths: Vec<String>,
    #[schemars(description = "Validation mode: 'file_contexts' (default), 'service_contexts' (-s), or 'property_contexts' (-p)")]
    mode: Option<String>,
    #[schemars(description = "Allow empty context files (-e, default: false)")]
    allow_empty: Option<bool>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct RunCheckpolicyParams {
    #[schemars(description = "Project slug under the configured projects directory (output written under out/)")]
    project: String,
    #[schemars(description = "Action: 'compile_bin' (.conf -> binary), 'export_cil' (.conf -> .cil), or 'decompile_cil' (binary sepolicy -> .cil)")]
    action: String,
    #[schemars(description = "Input policy.conf or binary sepolicy path inside projects/ or configured read-only backup root")]
    input_path: String,
    #[schemars(description = "Output filename under projects/<project>/out/")]
    output_name: String,
    #[schemars(description = "SELinux binary policy version for compile_bin (15..=33, default: 30)")]
    policy_ver: Option<u32>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct ImportTwrpBackupParams {
    #[schemars(description = "Project slug under the configured projects directory (outputs written under work/twrp_import/)")]
    project: String,
    #[schemars(description = "Directory containing TWRP .ext4.win / .ext4.win000.. archives inside projects/ or configured read-only backup root")]
    backup_dir: String,
    #[schemars(description = "Partition stem to import (e.g. 'system', 'vendor'); 'data*' partitions are strictly refused")]
    partition: String,
    #[schemars(description = "Verify matching .sha2 sidecar digests before extracting (default: true)")]
    verify_sha2: Option<bool>,
    #[schemars(description = "Strip redundant leading '<partition>/' path prefix when extracting (default: false)")]
    strip_partition_prefix: Option<bool>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct UnpackBootV2Params {
    #[schemars(description = "Project slug under the configured projects directory")]
    project: String,
    #[schemars(description = "Absolute path inside projects/ or TSU_BACKUP_ROOT, or filename in project work/images/ or stock/")]
    image_path: String,
    #[schemars(description = "Optional workspace subfolder name under projects/<project>/work/boot/ (defaults to image stem)")]
    work_name: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct RepackBootV2Params {
    #[schemars(description = "Project slug under the configured projects directory")]
    project: String,
    #[schemars(description = "Unpacked boot workspace name under projects/<project>/work/boot/")]
    work_name: String,
    #[schemars(description = "Optional new output filename under projects/<project>/out/ (never overwrites stock/)")]
    output_filename: Option<String>,
    #[schemars(description = "Optional kernel cmdline override")]
    cmdline_override: Option<String>,
    #[schemars(description = "Optional ramdisk codec override: gzip, lz4_legacy, lz4_frame, xz, zstd, bzip2, or raw_cpio")]
    codec_override: Option<String>,
    #[schemars(description = "AVB footer handling: 'strip' (default, unlocked bootloader) or 'preserve' (only when size-compatible)")]
    avb_mode: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct BootFstabParams {
    #[schemars(description = "Project slug")]
    project: String,
    #[schemars(description = "Unpacked boot workspace name under projects/<project>/work/boot/")]
    work_name: String,
    #[schemars(description = "Relative path to fstab.* inside the unpacked boot workspace (e.g. ramdisk/system/etc/fstab.qcom)")]
    fstab_rel_path: String,
    #[schemars(description = "Strip fileencryption/forceencrypt/encryptable flags (default: false)")]
    strip_fileencryption: Option<bool>,
    #[schemars(description = "Strip metadata_encryption/keydirectory flags (default: false)")]
    strip_metadata_encryption: Option<bool>,
    #[schemars(description = "Strip avb/avb=/avb_keys= flags (default: false)")]
    strip_avb: Option<bool>,
    #[schemars(description = "Strip verify/dm-verity flags (default: false)")]
    strip_dm_verity: Option<bool>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct InjectBootRcParams {
    #[schemars(description = "Project slug")]
    project: String,
    #[schemars(description = "Unpacked boot workspace name under projects/<project>/work/boot/")]
    work_name: String,
    #[schemars(description = "Target init subdir inside ramdisk (e.g. 'system/etc/init', 'first_stage_ramdisk', or '' for root)")]
    target_subdir: String,
    #[schemars(description = "Filename ending in .rc (e.g. init.tsu_custom.rc)")]
    filename: String,
    #[schemars(description = "Script text content (automatically normalized to Unix LF)")]
    content: String,
    #[schemars(description = "Octal POSIX mode string (default: '0644'; e.g. '0644' or '0750')")]
    mode_octal: Option<String>,
    #[schemars(description = "Optional vendor_boot v4 fragment folder name (omit for standard ramdisk/)")]
    fragment_folder: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct ExtractDtbParams {
    #[schemars(description = "Project slug under the configured projects directory (extracts under work/boot/)")]
    project: String,
    #[schemars(description = "Absolute path to boot.img, vendor_boot.img, or dtbo.img inside projects/ or TSU_BACKUP_ROOT")]
    image_path: String,
    #[schemars(description = "Optional subfolder name under projects/<project>/work/boot/ (default: 'extracted_dtb')")]
    output_subdir: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct AnalyzeBootLogParams {
    #[schemars(description = "Optional absolute path to a local offline log file (.txt/.log/dmesg/last_kmsg/console-ramoops) inside projects/ or TSU_BACKUP_ROOT")]
    log_path: Option<String>,
    #[schemars(description = "Optional raw log text (logcat, dmesg, last_kmsg, or pstore) when analyzing inline text instead of a file path")]
    raw_text: Option<String>,
    #[schemars(description = "Optional active project slug used to match workspace file_contexts and generate preview .cil allow rules")]
    project_slug: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct PortHealthAuditParams {
    #[schemars(description = "Active project slug under the configured projects directory to audit across VINTF, SELinux, build.prop, boot/fstab, F2FS, super.img, APEX, and ELF/VNDK")]
    project_slug: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct InspectApexParams {
    #[schemars(description = "Optional absolute path to a .apex/.capex file or partition directory inside projects/ or TSU_BACKUP_ROOT")]
    path: Option<String>,
    #[schemars(description = "Optional project slug (scans projects/<slug>/work/partitions/*/apex when path is omitted)")]
    project_slug: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct ExtractApexParams {
    #[schemars(description = "Active project slug (extracts strictly into projects/<project_slug>/work/apex_extracted/<module_name>/)")]
    project_slug: String,
    #[schemars(description = "Absolute path to a .apex or .capex file inside projects/ or TSU_BACKUP_ROOT")]
    apex_path: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct AuditElfDepsParams {
    #[schemars(description = "Active project slug to audit across work/partitions/ and work/apex_extracted/ for DT_NEEDED, ABI parity, and VNDK/linker boundaries")]
    project_slug: String,
}

#[derive(Clone)]
struct TsuMcpServer {
    bin_mgr: BinManager,
    pm: ProjectManager,
    #[allow(dead_code)]
    tool_router: ToolRouter<Self>,
}

impl TsuMcpServer {
    fn new() -> Self {
        Self {
            bin_mgr: BinManager::discover(),
            pm: ProjectManager::default_root(),
            tool_router: Self::tool_router(),
        }
    }

    fn json_ok<T: serde::Serialize>(value: &T) -> Result<CallToolResult, McpError> {
        let text = serde_json::to_string_pretty(value)
            .map_err(|e| McpError::internal_error(e.to_string(), None))?;
        Ok(CallToolResult::success(vec![ContentBlock::text(text)]))
    }

    fn to_mcp_err(err: impl std::fmt::Display) -> McpError {
        McpError::invalid_params(err.to_string(), None)
    }

    fn record_audit(
        &self,
        tool_name: &str,
        action: &str,
        target_path: impl Into<String>,
        read_only: bool,
        res: &Result<CallToolResult, McpError>,
    ) {
        let target = target_path.into();
        let (status, detail) = match res {
            Ok(_) => ("pass".to_string(), None),
            Err(e) => ("fail".to_string(), Some(e.message.to_string())),
        };
        let entry = McpAuditEntry::now(tool_name, action, target, status, read_only, detail);
        if let Err(e) = append_audit_entry(self.pm.projects_root(), &entry) {
            tracing::warn!("Failed to write MCP audit entry: {e}");
        }
    }

    fn validate_read_path(&self, raw: &str) -> Result<PathBuf, McpError> {
        let p = Path::new(raw);
        if let Ok(ok) = ensure_inside_root(self.pm.projects_root(), p) {
            return Ok(ok);
        }
        if let Some(backup_root) = resolve_backup_root() {
            if let Ok(ok) = ensure_inside_root(&backup_root, p) {
                return Ok(ok);
            }
            return Err(McpError::invalid_params(
                format!(
                    "Path sandbox violation: '{raw}' must be inside '{}' or '{}'",
                    self.pm.projects_root().display(),
                    backup_root.display()
                ),
                None,
            ));
        }
        Err(McpError::invalid_params(
            format!(
                "Path sandbox violation: '{raw}' must be inside '{}' (or set TSU_BACKUP_ROOT for a read-only backup folder)",
                self.pm.projects_root().display()
            ),
            None,
        ))
    }

    fn validate_samsung_archive_path(&self, slug: &str, raw: &str) -> Result<PathBuf, McpError> {
        let p = Path::new(raw);
        let project_stock = self
            .pm
            .project_dir(slug)
            .map_err(Self::to_mcp_err)?
            .join("stock");
        if let Ok(ok) = ensure_inside_root(&project_stock, p) {
            return Ok(ok);
        }
        if let Some(backup_root) = resolve_backup_root() {
            if let Ok(ok) = ensure_inside_root(&backup_root, p) {
                return Ok(ok);
            }
            return Err(McpError::invalid_params(
                format!(
                    "Path sandbox violation: '{raw}' must be inside '{}' or '{}'",
                    project_stock.display(),
                    backup_root.display()
                ),
                None,
            ));
        }
        Err(McpError::invalid_params(
            format!(
                "Path sandbox violation: '{raw}' must be inside '{}' (or set TSU_BACKUP_ROOT for a read-only backup folder)",
                project_stock.display()
            ),
            None,
        ))
    }
}

#[tool_router]
impl TsuMcpServer {
    #[tool(description = "Returns bin/manifest.json binary health status, SHA-256 hashes, and detected versions.")]
    async fn tsu_tool_health(&self) -> Result<CallToolResult, McpError> {
        let res = self
            .bin_mgr
            .load_manifest()
            .map_err(Self::to_mcp_err)
            .and_then(|m| Self::json_ok(&m));
        self.record_audit("tsu_tool_health", "verified", self.bin_mgr.bin_dir().display().to_string(), true, &res);
        res
    }

    #[tool(description = "Lists all TSU Android Kitchen projects and their stock/ SHA-256 verification status.")]
    async fn tsu_list_projects(&self) -> Result<CallToolResult, McpError> {
        let res = self
            .pm
            .list_projects()
            .map_err(Self::to_mcp_err)
            .and_then(|p| Self::json_ok(&p));
        self.record_audit("tsu_list_projects", "read", self.pm.projects_root().display().to_string(), true, &res);
        res
    }

    #[tool(description = "Detects Android image magic (sparse/raw/AVB0/EROFS/EXT4/F2FS/payload/super/boot/SamsungTar/Lz4Image) and parses F2FS superblock metadata read-only.")]
    async fn tsu_inspect_image(
        &self,
        Parameters(params): Parameters<InspectImageParams>,
    ) -> Result<CallToolResult, McpError> {
        let target = params.path.clone();
        let res = (|| {
            let safe = self.validate_read_path(&params.path)?;
            let info = inspect_image(&safe).map_err(Self::to_mcp_err)?;
            Self::json_ok(&info)
        })();
        self.record_audit("tsu_inspect_image", "read", target, true, &res);
        res
    }

    #[tool(description = "Extracts all or selected partitions from payload.bin / OTA zip into project work/images/.")]
    async fn tsu_unpack_payload(
        &self,
        Parameters(params): Parameters<UnpackPayloadParams>,
    ) -> Result<CallToolResult, McpError> {
        let target = format!("{}:{}", params.project, params.payload_path);
        let res = async {
            validate_slug(&params.project).map_err(Self::to_mcp_err)?;
            let safe_payload = self.validate_read_path(&params.payload_path)?;
            let out_dir = unpack_payload(
                &self.bin_mgr,
                &self.pm,
                &params.project,
                &safe_payload,
                params.partitions.as_deref(),
                None,
                None,
            )
            .await
            .map_err(Self::to_mcp_err)?;
            Self::json_ok(&serde_json::json!({
                "project": params.project,
                "output_dir": out_dir,
                "status": "ok"
            }))
        }
        .await;
        self.record_audit("tsu_unpack_payload", "patched", target, false, &res);
        res
    }

    #[tool(description = "Unpacks dynamic super.img into work/images/ and saves parsed group/slot metadata to super_meta.json.")]
    async fn tsu_unpack_super(
        &self,
        Parameters(params): Parameters<UnpackSuperParams>,
    ) -> Result<CallToolResult, McpError> {
        let target = format!("{}:{}", params.project, params.super_img_path);
        let res = async {
            validate_slug(&params.project).map_err(Self::to_mcp_err)?;
            let safe_super = self.validate_read_path(&params.super_img_path)?;
            let meta = unpack_super(&self.bin_mgr, &self.pm, &params.project, &safe_super, None, None)
                .await
                .map_err(Self::to_mcp_err)?;
            Self::json_ok(&meta)
        }
        .await;
        self.record_audit("tsu_unpack_super", "patched", target, false, &res);
        res
    }

    #[tool(description = "Extracts a partition image (EROFS/EXT4/F2FS, auto sparse-to-raw) into work/partitions/ along with fs_config/file_contexts.")]
    async fn tsu_unpack_partition(
        &self,
        Parameters(params): Parameters<PartitionParams>,
    ) -> Result<CallToolResult, McpError> {
        let target = format!("{}/{}", params.project, params.partition_name);
        let res = async {
            validate_slug(&params.project).map_err(Self::to_mcp_err)?;
            validate_filename(&params.partition_name).map_err(Self::to_mcp_err)?;
            let out = unpack_partition(
                &self.bin_mgr,
                &self.pm,
                &params.project,
                &params.partition_name,
                None,
                None,
            )
            .await
            .map_err(Self::to_mcp_err)?;
            Self::json_ok(&out)
        }
        .await;
        self.record_audit("tsu_unpack_partition", "patched", target, false, &res);
        res
    }

    #[tool(description = "Validates fs_config and file_contexts coverage for an unpacked partition and reports missing paths.")]
    async fn tsu_validate_metadata(
        &self,
        Parameters(params): Parameters<PartitionParams>,
    ) -> Result<CallToolResult, McpError> {
        let target = format!("{}/{}", params.project, params.partition_name);
        let res = (|| {
            validate_slug(&params.project).map_err(Self::to_mcp_err)?;
            validate_filename(&params.partition_name).map_err(Self::to_mcp_err)?;
            let dir = self.pm.project_dir(&params.project).map_err(Self::to_mcp_err)?;
            let clean = params
                .partition_name
                .strip_suffix(".img")
                .unwrap_or(&params.partition_name);
            let part_root = dir.join("work/partitions").join(clean);
            let fs_cfg_path = dir.join("work/config").join(format!("{clean}_fs_config"));
            let fc_path = dir.join("work/config").join(format!("{clean}_file_contexts"));
            let fs_entries = if fs_cfg_path.is_file() {
                parse_fs_config(&fs::read_to_string(&fs_cfg_path).map_err(Self::to_mcp_err)?)
                    .map_err(Self::to_mcp_err)?
            } else {
                Vec::new()
            };
            let fc_entries = if fc_path.is_file() {
                parse_file_contexts(&fs::read_to_string(&fc_path).map_err(Self::to_mcp_err)?)
                    .map_err(Self::to_mcp_err)?
            } else {
                Vec::new()
            };
            let report = validate_partition_metadata(clean, &part_root, &fs_entries, &fc_entries)
                .map_err(Self::to_mcp_err)?;
            Self::json_ok(&report)
        })();
        self.record_audit("tsu_validate_metadata", "verified", target, true, &res);
        res
    }

    #[tool(description = "Inherits nearest parent directory UID/GID and SELinux context for uncovered files in a partition.")]
    async fn tsu_auto_label_metadata(
        &self,
        Parameters(params): Parameters<AutoLabelParams>,
    ) -> Result<CallToolResult, McpError> {
        let target = format!("{}/{}", params.project, params.partition_name);
        let dry = params.dry_run;
        let res = (|| {
            validate_slug(&params.project).map_err(Self::to_mcp_err)?;
            validate_filename(&params.partition_name).map_err(Self::to_mcp_err)?;
            let dir = self.pm.project_dir(&params.project).map_err(Self::to_mcp_err)?;
            let clean = params
                .partition_name
                .strip_suffix(".img")
                .unwrap_or(&params.partition_name);
            let part_root = dir.join("work/partitions").join(clean);
            let fs_cfg_path = dir.join("work/config").join(format!("{clean}_fs_config"));
            let fc_path = dir.join("work/config").join(format!("{clean}_file_contexts"));
            let mut fs_entries = if fs_cfg_path.is_file() {
                parse_fs_config(&fs::read_to_string(&fs_cfg_path).map_err(Self::to_mcp_err)?)
                    .map_err(Self::to_mcp_err)?
            } else {
                Vec::new()
            };
            let mut fc_entries = if fc_path.is_file() {
                parse_file_contexts(&fs::read_to_string(&fc_path).map_err(Self::to_mcp_err)?)
                    .map_err(Self::to_mcp_err)?
            } else {
                Vec::new()
            };
            let plan = auto_label_metadata(
                clean,
                &part_root,
                &mut fs_entries,
                &mut fc_entries,
                params.dry_run,
            )
            .map_err(Self::to_mcp_err)?;
            if !params.dry_run {
                fs::create_dir_all(dir.join("work/config")).map_err(Self::to_mcp_err)?;
                fs::write(&fs_cfg_path, serialize_fs_config(&fs_entries)).map_err(Self::to_mcp_err)?;
                fs::write(&fc_path, serialize_file_contexts(&fc_entries)).map_err(Self::to_mcp_err)?;
            }
            Self::json_ok(&plan)
        })();
        self.record_audit("tsu_auto_label_metadata", if dry { "verified" } else { "patched" }, target, dry, &res);
        res
    }

    #[tool(description = "Compares stock vs work partition trees (added, removed, content_changed, metadata_changed).")]
    async fn tsu_diff_partition(
        &self,
        Parameters(params): Parameters<PartitionParams>,
    ) -> Result<CallToolResult, McpError> {
        let target = format!("{}/{}", params.project, params.partition_name);
        let res = (|| {
            validate_slug(&params.project).map_err(Self::to_mcp_err)?;
            validate_filename(&params.partition_name).map_err(Self::to_mcp_err)?;
            let dir = self.pm.project_dir(&params.project).map_err(Self::to_mcp_err)?;
            let clean = params
                .partition_name
                .strip_suffix(".img")
                .unwrap_or(&params.partition_name);
            let stock_tree = dir.join("stock/partitions").join(clean);
            let work_tree = dir.join("work/partitions").join(clean);
            let stock_fs_p = dir.join("stock/config").join(format!("{clean}_fs_config"));
            let work_fs_p = dir.join("work/config").join(format!("{clean}_fs_config"));
            let stock_fc_p = dir.join("stock/config").join(format!("{clean}_file_contexts"));
            let work_fc_p = dir.join("work/config").join(format!("{clean}_file_contexts"));

            let s_fs = stock_fs_p
                .is_file()
                .then(|| fs::read_to_string(&stock_fs_p).ok().and_then(|t| parse_fs_config(&t).ok()))
                .flatten();
            let w_fs = work_fs_p
                .is_file()
                .then(|| fs::read_to_string(&work_fs_p).ok().and_then(|t| parse_fs_config(&t).ok()))
                .flatten();
            let s_fc = stock_fc_p
                .is_file()
                .then(|| fs::read_to_string(&stock_fc_p).ok().and_then(|t| parse_file_contexts(&t).ok()))
                .flatten();
            let w_fc = work_fc_p
                .is_file()
                .then(|| fs::read_to_string(&work_fc_p).ok().and_then(|t| parse_file_contexts(&t).ok()))
                .flatten();

            let diff = diff_trees(
                clean,
                &stock_tree,
                &work_tree,
                s_fs.as_deref(),
                w_fs.as_deref(),
                s_fc.as_deref(),
                w_fc.as_deref(),
            )
            .map_err(Self::to_mcp_err)?;
            Self::json_ok(&diff)
        })();
        self.record_audit("tsu_diff_partition", "read", target, true, &res);
        res
    }

    #[tool(description = "Runs the pre-build metadata coverage gate and repacks an EROFS, EXT4, or F2FS partition into out/.")]
    async fn tsu_repack_partition(
        &self,
        Parameters(params): Parameters<RepackPartitionParams>,
    ) -> Result<CallToolResult, McpError> {
        let target = format!("{}/{}", params.project, params.partition_name);
        let dry = params.dry_run;
        let res = async {
            validate_slug(&params.project).map_err(Self::to_mcp_err)?;
            validate_filename(&params.partition_name).map_err(Self::to_mcp_err)?;
            let has_f2fs_overrides = params.sparse.is_some()
                || params.f2fs_readonly.is_some()
                || params.target_size_bytes.is_some()
                || params.label.is_some();
            let out = if has_f2fs_overrides {
                let dir = self.pm.project_dir(&params.project).map_err(Self::to_mcp_err)?;
                let clean = params
                    .partition_name
                    .strip_suffix(".img")
                    .unwrap_or(&params.partition_name);
                let opts = F2fsRepackOptions {
                    target_size_bytes: params.target_size_bytes,
                    label: params.label.clone(),
                    sparse: params.sparse.unwrap_or(false),
                    readonly: params.f2fs_readonly.unwrap_or(false),
                    compression: false,
                    casefold: false,
                };
                repack_f2fs_partition(
                    &self.bin_mgr,
                    clean,
                    &dir.join("work/partitions").join(clean),
                    &dir.join("work/config"),
                    &dir.join("out"),
                    params.dry_run,
                    Some(&opts),
                    None,
                    None,
                )
                .await
                .map_err(Self::to_mcp_err)?
            } else {
                repack_partition(
                    &self.bin_mgr,
                    &self.pm,
                    &params.project,
                    &params.partition_name,
                    params.dry_run,
                    None,
                    None,
                )
                .await
                .map_err(Self::to_mcp_err)?
            };
            Self::json_ok(&out)
        }
        .await;
        self.record_audit("tsu_repack_partition", if dry { "verified" } else { "patched" }, target, dry, &res);
        res
    }

    #[tool(description = "Unpacks boot.img/init_boot.img with magiskboot or inspects vbmeta.img AVB0 header flags read-only.")]
    async fn tsu_inspect_boot(
        &self,
        Parameters(params): Parameters<InspectBootParams>,
    ) -> Result<CallToolResult, McpError> {
        let target = format!("{}/{}", params.project, params.boot_image_name);
        let res = async {
            validate_slug(&params.project).map_err(Self::to_mcp_err)?;
            validate_filename(&params.boot_image_name).map_err(Self::to_mcp_err)?;
            let dir = self.pm.project_dir(&params.project).map_err(Self::to_mcp_err)?;
            let path = {
                let w = dir.join("work/images").join(&params.boot_image_name);
                if w.is_file() {
                    w
                } else {
                    dir.join("stock").join(&params.boot_image_name)
                }
            };
            if !path.is_file() {
                return Err(McpError::invalid_params(
                    format!("Image '{}' not found in work/images/ or stock/", params.boot_image_name),
                    None,
                ));
            }
            let info = inspect_image(&path).map_err(Self::to_mcp_err)?;
            if info.kind == ImageKind::AvbVbmeta {
                let vb = inspect_vbmeta(&path).map_err(Self::to_mcp_err)?;
                return Self::json_ok(&serde_json::json!({
                    "kind": "vbmeta",
                    "vbmeta": vb
                }));
            }
            let unpacked = unpack_boot(
                &self.bin_mgr,
                &self.pm,
                &params.project,
                &params.boot_image_name,
                None,
                None,
            )
            .await
            .map_err(Self::to_mcp_err)?;
            Self::json_ok(&serde_json::json!({
                "kind": "boot",
                "unpacked": unpacked
            }))
        }
        .await;
        self.record_audit("tsu_inspect_boot", "read", target, true, &res);
        res
    }

    #[tool(description = "Dry-run preview only of debloat package list inside work/partitions/ (never deletes from stock/).")]
    async fn tsu_debloat_preview(
        &self,
        Parameters(params): Parameters<DebloatPreviewParams>,
    ) -> Result<CallToolResult, McpError> {
        let target = format!("{}/{}", params.project, params.partition_name);
        let res = (|| {
            validate_slug(&params.project).map_err(Self::to_mcp_err)?;
            validate_filename(&params.partition_name).map_err(Self::to_mcp_err)?;
            let out = run_debloat(
                &self.pm,
                &params.project,
                &params.partition_name,
                &params.package_list,
                true,
            )
            .map_err(Self::to_mcp_err)?;
            Self::json_ok(&out)
        })();
        self.record_audit("tsu_debloat_preview", "read", target, true, &res);
        res
    }

    #[tool(description = "Verifies optional .tar.md5 checksum trailer and selectively extracts Samsung Odin .tar/.tar.md5 (auto-decompressing .img.lz4 frames) into projects/<project>/work/images/.")]
    async fn tsu_unpack_samsung_tar(
        &self,
        Parameters(params): Parameters<UnpackSamsungTarParams>,
    ) -> Result<CallToolResult, McpError> {
        let target = format!("{}:{}", params.project, params.archive_path);
        let res = async {
            validate_slug(&params.project).map_err(Self::to_mcp_err)?;
            let safe_archive = self.validate_samsung_archive_path(&params.project, &params.archive_path)?;
            let out = unpack_samsung_tar(
                &self.pm,
                &params.project,
                &safe_archive,
                params.entries,
                params.verify_md5.unwrap_or(true),
                None,
                None,
            )
            .await
            .map_err(Self::to_mcp_err)?;
            Self::json_ok(&out)
        }
        .await;
        self.record_audit("tsu_unpack_samsung_tar", "patched", target, false, &res);
        res
    }

    #[tool(description = "Lists auto-discovered Android .prop files across unpacked partitions when rel_path is omitted, or returns parsed key-value entries (with optional filter) for a specific file.")]
    async fn tsu_list_props(
        &self,
        Parameters(params): Parameters<ListPropsParams>,
    ) -> Result<CallToolResult, McpError> {
        let target = format!("{}/{}", params.project, params.rel_path.as_deref().unwrap_or("*"));
        let res = (|| {
            validate_slug(&params.project).map_err(Self::to_mcp_err)?;
            match params.rel_path {
                None => {
                    let files = scan_prop_files(&self.pm, &params.project).map_err(Self::to_mcp_err)?;
                    Self::json_ok(&files)
                }
                Some(ref rel) => {
                    let content = read_prop_file(
                        &self.pm,
                        &params.project,
                        rel,
                        params.filter.as_deref(),
                    )
                    .map_err(Self::to_mcp_err)?;
                    Self::json_ok(&content)
                }
            }
        })();
        self.record_audit("tsu_list_props", "read", target, true, &res);
        res
    }

    #[tool(description = "Applies structured set/delete edits to an Android .prop file strictly inside work/partitions/, enforcing Unix LF endings and auto-backing up on first edit (defaults to dry_run=true).")]
    async fn tsu_edit_prop(
        &self,
        Parameters(params): Parameters<EditPropParams>,
    ) -> Result<CallToolResult, McpError> {
        let target = format!("{}/{}", params.project, params.rel_path);
        let dry = params.dry_run.unwrap_or(true);
        let res = (|| {
            validate_slug(&params.project).map_err(Self::to_mcp_err)?;
            let edits: Vec<PropEdit> = params
                .edits
                .into_iter()
                .map(|e| PropEdit {
                    op: e.op,
                    key: e.key,
                    value: e.value,
                })
                .collect();
            let out = apply_prop_edits(
                &self.pm,
                &params.project,
                &params.rel_path,
                &edits,
                dry,
            )
            .map_err(Self::to_mcp_err)?;
            Self::json_ok(&out)
        })();
        self.record_audit("tsu_edit_prop", if dry { "verified" } else { "patched" }, target, dry, &res);
        res
    }

    #[tool(description = "Validates inputs, generates LF Edify updater-script + POSIX update-binary, and builds (or previews when dry_run=true, the default) a TWRP/OrangeFox pure ZIP32 archive (zero ZIP64 headers) with SHA-256 sidecar in out/.")]
    async fn tsu_build_flashable_zip(
        &self,
        Parameters(params): Parameters<BuildFlashableZipParams>,
    ) -> Result<CallToolResult, McpError> {
        let target = format!("{}/out/{}", params.project, params.zip_name);
        let dry = params.dry_run.unwrap_or(true);
        let res = async {
            validate_slug(&params.project).map_err(Self::to_mcp_err)?;
            let cfg = FlashableZipConfig {
                zip_name: params.zip_name,
                partitions: params.partitions,
                rom_name: params.rom_name,
                version_str: Some(env!("CARGO_PKG_VERSION").to_string()),
                device_assert: params.device_assert,
                block_base: params.block_base,
                wipe_note: true,
                dry_run: dry,
            };
            let out = build_flashable_zip(&self.pm, &params.project, cfg, None, None)
                .await
                .map_err(Self::to_mcp_err)?;
            Self::json_ok(&out)
        }
        .await;
        self.record_audit("tsu_build_flashable_zip", if dry { "verified" } else { "patched" }, target, dry, &res);
        res
    }

    #[tool(description = "Read-only SAR-aware cross-project porting diff comparing base vs donor unpacked partitions (props, permissions, hardware_blobs, or all).")]
    async fn tsu_diff_projects(
        &self,
        Parameters(params): Parameters<DiffProjectsParams>,
    ) -> Result<CallToolResult, McpError> {
        let target = format!("{} vs {} ({})", params.base_project, params.donor_project, params.partition);
        let res = (|| {
            validate_slug(&params.base_project).map_err(Self::to_mcp_err)?;
            validate_slug(&params.donor_project).map_err(Self::to_mcp_err)?;
            validate_filename(&params.partition).map_err(Self::to_mcp_err)?;
            let scope = PortDiffScope::from_str_loose(params.scope.as_deref());
            let report = diff_projects(
                self.pm.projects_root(),
                &params.base_project,
                &params.donor_project,
                &params.partition,
                scope,
                params.normalize_sar.unwrap_or(true),
                true,
                params.limit.unwrap_or(100),
            )
            .map_err(Self::to_mcp_err)?;
            Self::json_ok(&report)
        })();
        self.record_audit("tsu_diff_projects", "read", target, true, &res);
        res
    }

    #[tool(description = "Read-only discovery of .apk and .jar files across unpacked partitions in work/partitions/.")]
    async fn tsu_list_apks(
        &self,
        Parameters(params): Parameters<ListApksParams>,
    ) -> Result<CallToolResult, McpError> {
        let target = params.project.clone();
        let res = (|| {
            validate_slug(&params.project).map_err(Self::to_mcp_err)?;
            let list = scan_apks(
                &self.pm,
                &params.project,
                params.category.as_deref(),
                params.filter.as_deref(),
            )
            .map_err(Self::to_mcp_err)?;
            Self::json_ok(&list)
        })();
        self.record_audit("tsu_list_apks", "read", target, true, &res);
        res
    }

    #[tool(description = "Runs sandboxed APK Lab actions (install_framework, decompile, rebuild, sign, verify) using apktool 3.x and uber-apk-signer inside work/apk_lab/.")]
    async fn tsu_apk_action(
        &self,
        Parameters(params): Parameters<ApkActionParams>,
    ) -> Result<CallToolResult, McpError> {
        let act_lower = params.action.trim().to_ascii_lowercase();
        let read_only = act_lower == "verify";
        let target = format!("{}/{} ({})", params.project, params.target, act_lower);
        let res = async {
            validate_slug(&params.project).map_err(Self::to_mcp_err)?;
            let out = match act_lower.as_str() {
                "install_framework" => {
                    install_framework(&self.bin_mgr, &self.pm, &params.project, &params.target, None, None)
                        .await
                }
                "decompile" => {
                    decompile_apk(
                        &self.bin_mgr,
                        &self.pm,
                        &params.project,
                        &params.target,
                        params.no_src.unwrap_or(false),
                        None,
                        None,
                    )
                    .await
                }
                "rebuild" => {
                    rebuild_apk(&self.bin_mgr, &self.pm, &params.project, &params.target, None, None)
                        .await
                }
                "sign" => {
                    sign_and_align_apk(
                        &self.bin_mgr,
                        &self.pm,
                        &params.project,
                        &params.target,
                        false,
                        None,
                        None,
                    )
                    .await
                }
                "verify" => {
                    sign_and_align_apk(
                        &self.bin_mgr,
                        &self.pm,
                        &params.project,
                        &params.target,
                        true,
                        None,
                        None,
                    )
                    .await
                }
                other => {
                    return Err(McpError::invalid_params(
                        format!("Unsupported action '{other}': expected install_framework, decompile, rebuild, sign, or verify"),
                        None,
                    ));
                }
            }
            .map_err(Self::to_mcp_err)?;
            Self::json_ok(&out)
        }
        .await;
        self.record_audit("tsu_apk_action", if read_only { "verified" } else { "patched" }, target, read_only, &res);
        res
    }

    #[tool(description = "Inspects raw or Android sparse super.img read-only via lpdumps.exe, returning device size, A/B vs non-A/B layout, group caps/free space, and logical partitions.")]
    async fn inspect_super(
        &self,
        Parameters(params): Parameters<InspectSuperParams>,
    ) -> Result<CallToolResult, McpError> {
        let target = params.super_img_path.clone();
        let res = async {
            let safe_super = self.validate_read_path(&params.super_img_path)?;
            let report = inspect_super_image(
                &self.bin_mgr,
                &safe_super,
                params.slot.unwrap_or(0),
                None,
                None,
            )
            .await
            .map_err(Self::to_mcp_err)?;
            Self::json_ok(&report)
        }
        .await;
        self.record_audit("inspect_super", "read", target, true, &res);
        res
    }

    #[tool(description = "Selectively extracts all or chosen logical partitions from raw/sparse super.img (auto simg2img) into projects/<project>/work/super_unpacked/ and saves super_meta.json.")]
    async fn unpack_super(
        &self,
        Parameters(params): Parameters<UnpackSuperSelectiveParams>,
    ) -> Result<CallToolResult, McpError> {
        let target = format!("{}:{}", params.project, params.super_img_path);
        let res = async {
            validate_slug(&params.project).map_err(Self::to_mcp_err)?;
            let safe_super = self.validate_read_path(&params.super_img_path)?;
            let out = unpack_super_selected(
                &self.bin_mgr,
                &self.pm,
                &params.project,
                &safe_super,
                params.partitions.as_deref(),
                params.slot.unwrap_or(0),
                None,
                None,
            )
            .await
            .map_err(Self::to_mcp_err)?;
            Self::json_ok(&out)
        }
        .await;
        self.record_audit("unpack_super", "patched", target, false, &res);
        res
    }

    #[tool(description = "Generates (or builds offline when dry_run=false) a safe lpmake super.img repack using recorded super_meta.json, enforcing strict group and device size bounds.")]
    async fn repack_super(
        &self,
        Parameters(params): Parameters<RepackSuperParams>,
    ) -> Result<CallToolResult, McpError> {
        let target = format!("{}/out/super.img", params.project);
        let dry = params.dry_run.unwrap_or(true);
        let res = async {
            validate_slug(&params.project).map_err(Self::to_mcp_err)?;
            let out = repack_super_offline(
                &self.bin_mgr,
                &self.pm,
                &params.project,
                params.sparse.unwrap_or(true),
                dry,
                None,
                None,
            )
            .await
            .map_err(Self::to_mcp_err)?;
            Self::json_ok(&out)
        }
        .await;
        self.record_audit("repack_super", if dry { "verified" } else { "patched" }, target, dry, &res);
        res
    }

    #[tool(description = "Scaffolds and packages a pure-ZIP32 systemless Magisk module (LF endings, forward-slash paths, .replace debloat markers, and .sha256 sidecar) into projects/<project>/out/.")]
    async fn build_magisk_module(
        &self,
        Parameters(params): Parameters<BuildMagiskModuleParams>,
    ) -> Result<CallToolResult, McpError> {
        let target = format!("{}/out/{}", params.project, params.id);
        let dry = params.dry_run.unwrap_or(true);
        let res = (|| {
            validate_slug(&params.project).map_err(Self::to_mcp_err)?;
            let mut overlay_files = Vec::new();
            for ov in params.overlay_files.unwrap_or_default() {
                let safe_src = match ov.source_path {
                    Some(ref raw) if !raw.trim().is_empty() => Some(self.validate_read_path(raw)?),
                    _ => None,
                };
                overlay_files.push(MagiskOverlayFile {
                    archive_path: ov.archive_path,
                    content: ov.content,
                    source_path: safe_src,
                });
            }
            let cfg = MagiskModuleConfig {
                id: params.id,
                name: params.name,
                version: params.version,
                version_code: params.version_code,
                author: params.author,
                description: params.description,
                customize_sh: params.customize_sh,
                service_sh: params.service_sh,
                post_fs_data_sh: params.post_fs_data_sh,
                system_prop: params.system_prop,
                replace_dirs: params.replace_dirs.unwrap_or_default(),
                overlay_files,
                output_zip_name: params.output_zip_name,
                dry_run: dry,
            };
            let out = build_magisk_module(&self.pm, &params.project, &cfg).map_err(Self::to_mcp_err)?;
            Self::json_ok(&out)
        })();
        self.record_audit("build_magisk_module", if dry { "verified" } else { "patched" }, target, dry, &res);
        res
    }

    #[tool(description = "Runs the 5-check Pre-Pack Donor vs. Base Compatibility Gate (SELinux property contexts, init .rc/APEX services, camera XML vs libmmcamera_*.so, swap/fstab, and size/NTFS case collisions).")]
    async fn compare_donor_base(
        &self,
        Parameters(params): Parameters<CompareDonorBaseParams>,
    ) -> Result<CallToolResult, McpError> {
        let target = format!("{} vs {}", params.base_project, params.donor_project);
        let res = (|| {
            validate_slug(&params.base_project).map_err(Self::to_mcp_err)?;
            validate_slug(&params.donor_project).map_err(Self::to_mcp_err)?;
            let report = compare_donor_base(&self.pm, &params.base_project, &params.donor_project)
                .map_err(Self::to_mcp_err)?;
            Self::json_ok(&report)
        })();
        self.record_audit("compare_donor_base", "verified", target, true, &res);
        res
    }

    #[tool(description = "Pure-Rust read-only inspector for boot.img, init_boot.img, and vendor_boot.img: header metadata (v0-v4/VNDRBOOT), embedded IKCONFIG flags, ramdisk CPIO summary, and DTB/FDT check.")]
    async fn inspect_boot_kernel(
        &self,
        Parameters(params): Parameters<InspectBootKernelParams>,
    ) -> Result<CallToolResult, McpError> {
        let target = params.image_path.clone();
        let res = (|| {
            let safe_path = self.validate_read_path(&params.image_path)?;
            let report = inspect_boot_kernel(&safe_path).map_err(Self::to_mcp_err)?;
            Self::json_ok(&report)
        })();
        self.record_audit("inspect_boot_kernel", "read", target, true, &res);
        res
    }

    #[tool(description = "Pure-Rust read-only ELF32/ELF64 DT_NEEDED shared-library dependency checker; flags missing libraries, bitness mismatches (ELFCLASS32 vs ELFCLASS64), and assumed runtime libs.")]
    async fn check_elf_deps(
        &self,
        Parameters(params): Parameters<CheckElfDepsParams>,
    ) -> Result<CallToolResult, McpError> {
        let target = params.target_path.clone();
        let res = (|| {
            let safe_target = self.validate_read_path(&params.target_path)?;
            let safe_dirs = match params.search_dirs {
                Some(list) => {
                    let mut out = Vec::with_capacity(list.len());
                    for d in list {
                        out.push(self.validate_read_path(&d)?);
                    }
                    Some(out)
                }
                None => None,
            };
            let report = check_elf_deps(&safe_target, safe_dirs.as_deref()).map_err(Self::to_mcp_err)?;
            Self::json_ok(&report)
        })();
        self.record_audit("check_elf_deps", "verified", target, true, &res);
        res
    }

    #[tool(description = "Streaming read-only parser for logcat, last_kmsg, pmsg, and dmesg files; deduplicates avc_denials, fatal_exceptions, native_crashes, linker_errors, anrs, and kernel_panics with lossy UTF-8 handling.")]
    async fn parse_fault_log(
        &self,
        Parameters(params): Parameters<ParseFaultLogParams>,
    ) -> Result<CallToolResult, McpError> {
        let target = params.log_path.clone();
        let res = (|| {
            let safe_log = self.validate_read_path(&params.log_path)?;
            let report = parse_fault_log(&safe_log, params.max_items, params.include_samples)
                .map_err(Self::to_mcp_err)?;
            Self::json_ok(&report)
        })();
        self.record_audit("parse_fault_log", "read", target, true, &res);
        res
    }

    #[tool(description = "Pure-Rust read-only Android VINTF (checkvintf) manifest vs. compatibility matrix verifier supporting AIDL/HIDL version matching, required/optional HALs, FCM target-level divergence, and bidirectional audits.")]
    async fn check_vintf(
        &self,
        Parameters(params): Parameters<CheckVintfParams>,
    ) -> Result<CallToolResult, McpError> {
        let target = params
            .vendor_manifests
            .as_ref()
            .and_then(|v| v.first())
            .or_else(|| params.framework_manifests.as_ref().and_then(|v| v.first()))
            .cloned()
            .unwrap_or_else(|| "vintf".to_string());
        let res = (|| {
            let mut fw_man = Vec::new();
            for p in params.framework_manifests.unwrap_or_default() {
                fw_man.push(self.validate_read_path(&p)?);
            }
            let mut fw_mat = Vec::new();
            for p in params.framework_matrices.unwrap_or_default() {
                fw_mat.push(self.validate_read_path(&p)?);
            }
            let mut v_man = Vec::new();
            for p in params.vendor_manifests.unwrap_or_default() {
                v_man.push(self.validate_read_path(&p)?);
            }
            let mut v_mat = Vec::new();
            for p in params.vendor_matrices.unwrap_or_default() {
                v_mat.push(self.validate_read_path(&p)?);
            }
            let report = check_vintf_bidirectional(&fw_man, &fw_mat, &v_man, &v_mat)
                .map_err(Self::to_mcp_err)?;
            Self::json_ok(&report)
        })();
        self.record_audit("check_vintf", "verified", target, true, &res);
        res
    }

    #[tool(description = "Compiles Android SELinux .cil policy files into binary sepolicy and file_contexts via native static bin\\secilc.exe, writing outputs strictly inside projects/<project>/out/.")]
    async fn compile_cil_policy(
        &self,
        Parameters(params): Parameters<CompileCilPolicyParams>,
    ) -> Result<CallToolResult, McpError> {
        let target = format!("{}/out/{}", params.project, params.out_sepolicy_name.as_deref().unwrap_or("sepolicy"));
        let res = async {
            validate_slug(&params.project).map_err(Self::to_mcp_err)?;
            let out_pol_name = params
                .out_sepolicy_name
                .unwrap_or_else(|| "sepolicy".to_string());
            let out_fc_name = params
                .out_fc_name
                .unwrap_or_else(|| "file_contexts.compiled".to_string());
            validate_filename(&out_pol_name).map_err(Self::to_mcp_err)?;
            validate_filename(&out_fc_name).map_err(Self::to_mcp_err)?;

            let mut safe_cils = Vec::with_capacity(params.cil_paths.len());
            for p in &params.cil_paths {
                safe_cils.push(self.validate_read_path(p)?);
            }
            let out_dir = self
                .pm
                .project_dir(&params.project)
                .map_err(Self::to_mcp_err)?
                .join("out");
            let out = compile_cil_policy(
                &self.bin_mgr,
                &safe_cils,
                &out_dir.join(out_pol_name),
                &out_dir.join(out_fc_name),
                params.policy_ver.unwrap_or(30),
                params.disable_neverallow.unwrap_or(false),
            )
            .await
            .map_err(Self::to_mcp_err)?;
            Self::json_ok(&out)
        }
        .await;
        self.record_audit("compile_cil_policy", "verified", target, false, &res);
        res
    }

    #[tool(description = "Read-only SELinux context validator invoking native static bin\\checkfc.exe (file_contexts, -s service_contexts, or -p property_contexts) against a compiled binary sepolicy.")]
    async fn validate_selinux_contexts(
        &self,
        Parameters(params): Parameters<ValidateSelinuxContextsParams>,
    ) -> Result<CallToolResult, McpError> {
        let target = params
            .context_paths
            .first()
            .cloned()
            .unwrap_or_else(|| params.sepolicy_path.clone());
        let res = async {
            let safe_pol = self.validate_read_path(&params.sepolicy_path)?;
            let mut safe_ctxs = Vec::with_capacity(params.context_paths.len());
            for p in &params.context_paths {
                safe_ctxs.push(self.validate_read_path(p)?);
            }
            let mode = match params
                .mode
                .as_deref()
                .unwrap_or("file_contexts")
                .to_ascii_lowercase()
                .as_str()
            {
                "file_contexts" | "file" => ContextMode::FileContexts,
                "service_contexts" | "service" => ContextMode::ServiceContexts,
                "property_contexts" | "property" => ContextMode::PropertyContexts,
                other => {
                    return Err(McpError::invalid_params(
                        format!("Unknown mode '{other}' (expected file_contexts, service_contexts, or property_contexts)"),
                        None,
                    ))
                }
            };
            let out = validate_contexts(
                &self.bin_mgr,
                &safe_pol,
                &safe_ctxs,
                mode,
                params.allow_empty.unwrap_or(false),
            )
            .await
            .map_err(Self::to_mcp_err)?;
            Self::json_ok(&out)
        }
        .await;
        self.record_audit("validate_selinux_contexts", "verified", target, true, &res);
        res
    }

    #[tool(description = "Runs native static bin\\checkpolicy.exe to compile policy.conf to binary sepolicy ('compile_bin'), export policy.conf to CIL ('export_cil'), or decompile binary sepolicy to CIL ('decompile_cil'), writing strictly inside projects/<project>/out/.")]
    async fn run_checkpolicy(
        &self,
        Parameters(params): Parameters<RunCheckpolicyParams>,
    ) -> Result<CallToolResult, McpError> {
        let target = format!("{}/out/{}", params.project, params.output_name);
        let res = async {
            validate_slug(&params.project).map_err(Self::to_mcp_err)?;
            validate_filename(&params.output_name).map_err(Self::to_mcp_err)?;
            let safe_input = self.validate_read_path(&params.input_path)?;
            let out_path = self
                .pm
                .project_dir(&params.project)
                .map_err(Self::to_mcp_err)?
                .join("out")
                .join(&params.output_name);

            let out = match params.action.to_ascii_lowercase().as_str() {
                "compile_bin" => {
                    compile_conf_policy(
                        &self.bin_mgr,
                        &safe_input,
                        &out_path,
                        params.policy_ver.unwrap_or(30),
                        false,
                    )
                    .await
                    .map_err(Self::to_mcp_err)?
                }
                "export_cil" => {
                    compile_conf_policy(
                        &self.bin_mgr,
                        &safe_input,
                        &out_path,
                        params.policy_ver.unwrap_or(30),
                        true,
                    )
                    .await
                    .map_err(Self::to_mcp_err)?
                }
                "decompile_cil" => decompile_policy_to_cil(&self.bin_mgr, &safe_input, &out_path)
                    .await
                    .map_err(Self::to_mcp_err)?,
                other => {
                    return Err(McpError::invalid_params(
                        format!("Unknown checkpolicy action '{other}' (expected compile_bin, export_cil, or decompile_cil)"),
                        None,
                    ))
                }
            };
            Self::json_ok(&out)
        }
        .await;
        self.record_audit("run_checkpolicy", "verified", target, false, &res);
        res
    }

    #[tool(description = "Native Rust TWRP .ext4.win / split .ext4.win000.. importer: verifies optional .sha2 digests, streams regular files into projects/<project>/work/twrp_import/<partition>/, and captures symlinks, UID/GID/mode, and PAX SELinux xattrs into virtualized metadata without Admin rights (refuses data* partitions).")]
    async fn import_twrp_backup(
        &self,
        Parameters(params): Parameters<ImportTwrpBackupParams>,
    ) -> Result<CallToolResult, McpError> {
        let target = format!("{}/{}", params.project, params.partition);
        let res = async {
            validate_slug(&params.project).map_err(Self::to_mcp_err)?;
            let safe_backup = self.validate_read_path(&params.backup_dir)?;
            let out_dir = self
                .pm
                .project_dir(&params.project)
                .map_err(Self::to_mcp_err)?
                .join("work/twrp_import");
            let opts = TwrpImportOptions {
                verify_sha2: params.verify_sha2.unwrap_or(true),
                strip_partition_prefix: params.strip_partition_prefix.unwrap_or(false),
            };
            let part = params.partition.clone();
            let summary = tokio::task::spawn_blocking(move || {
                import_twrp_partition(&safe_backup, &part, &out_dir, opts)
            })
            .await
            .map_err(|e| McpError::internal_error(format!("Join error: {e}"), None))?
            .map_err(Self::to_mcp_err)?;
            Self::json_ok(&summary)
        }
        .await;
        self.record_audit("import_twrp_backup", "patched", target, false, &res);
        res
    }

    #[tool(description = "Pure-Rust unpacker for boot.img (v0-v4), init_boot.img, vendor_boot.img (v3-v4 fragments + bootconfig), and dtbo.img into projects/<project>/work/boot/<work_name>/ with Windows-safe ramdisk_manifest.json.")]
    async fn tsu_unpack_boot(
        &self,
        Parameters(params): Parameters<UnpackBootV2Params>,
    ) -> Result<CallToolResult, McpError> {
        let target = format!("{}:{}", params.project, params.image_path);
        let res = (|| {
            validate_slug(&params.project).map_err(Self::to_mcp_err)?;
            let safe_img = if Path::new(&params.image_path).is_absolute() {
                self.validate_read_path(&params.image_path)?
            } else {
                validate_filename(&params.image_path).map_err(Self::to_mcp_err)?;
                let dir = self.pm.project_dir(&params.project).map_err(Self::to_mcp_err)?;
                let w = dir.join("work/images").join(&params.image_path);
                if w.is_file() {
                    w
                } else {
                    dir.join("stock").join(&params.image_path)
                }
            };
            let out = unpack_boot_image_v2(
                &self.bin_mgr,
                &self.pm,
                &params.project,
                &safe_img,
                params.work_name.as_deref(),
            )
            .map_err(Self::to_mcp_err)?;
            Self::json_ok(&out)
        })();
        self.record_audit("tsu_unpack_boot", "patched", target, false, &res);
        res
    }

    #[tool(description = "Repacks an unpacked boot/init_boot/vendor_boot workspace into a NEW image under projects/<project>/out/ (never overwrites stock/), preserving CPIO POSIX metadata, v4 fragments, GKI signature_size, and explicit AVBf handling.")]
    async fn tsu_repack_boot(
        &self,
        Parameters(params): Parameters<RepackBootV2Params>,
    ) -> Result<CallToolResult, McpError> {
        let target = format!("{}/out/{}", params.project, params.output_filename.as_deref().unwrap_or(&params.work_name));
        let res = (|| {
            validate_slug(&params.project).map_err(Self::to_mcp_err)?;
            validate_filename(&params.work_name).map_err(Self::to_mcp_err)?;
            let codec_override = match params.codec_override.as_deref().map(|s| s.trim().to_ascii_lowercase()) {
                None => None,
                Some(ref s) if s.is_empty() => None,
                Some(ref s) => Some(match s.as_str() {
                    "gzip" => RamdiskCodec::Gzip,
                    "lz4_legacy" => RamdiskCodec::Lz4Legacy,
                    "lz4_frame" => RamdiskCodec::Lz4Frame,
                    "xz" => RamdiskCodec::Xz,
                    "zstd" => RamdiskCodec::Zstd,
                    "bzip2" => RamdiskCodec::Bzip2,
                    "raw_cpio" | "raw" => RamdiskCodec::RawCpio,
                    other => {
                        return Err(McpError::invalid_params(
                            format!("Unknown codec_override '{other}'"),
                            None,
                        ));
                    }
                }),
            };
            let avb_mode = match params.avb_mode.as_deref().unwrap_or("strip").to_ascii_lowercase().as_str() {
                "strip" => AvbRepackMode::Strip,
                "preserve" => AvbRepackMode::Preserve,
                other => {
                    return Err(McpError::invalid_params(
                        format!("Unknown avb_mode '{other}' (expected 'strip' or 'preserve')"),
                        None,
                    ));
                }
            };
            let opts = BootRepackOptions {
                output_filename: params.output_filename,
                cmdline_override: params.cmdline_override,
                codec_override,
                avb_mode,
            };
            let out = repack_boot_image_v2(
                &self.bin_mgr,
                &self.pm,
                &params.project,
                &params.work_name,
                &opts,
            )
            .map_err(Self::to_mcp_err)?;
            Self::json_ok(&out)
        })();
        self.record_audit("tsu_repack_boot", "patched", target, false, &res);
        res
    }

    #[tool(description = "Read-only preview of fstab.* flag stripping (fileencryption, metadata_encryption, avb, dm-verity) inside an unpacked boot ramdisk, returning a side-by-side diff and warnings.")]
    async fn tsu_preview_boot_fstab(
        &self,
        Parameters(params): Parameters<BootFstabParams>,
    ) -> Result<CallToolResult, McpError> {
        let target = format!("{}/{}/{}", params.project, params.work_name, params.fstab_rel_path);
        let res = (|| {
            let opts = FstabPatchOptions {
                strip_fileencryption: params.strip_fileencryption.unwrap_or(false),
                strip_metadata_encryption: params.strip_metadata_encryption.unwrap_or(false),
                strip_avb: params.strip_avb.unwrap_or(false),
                strip_dm_verity: params.strip_dm_verity.unwrap_or(false),
            };
            let out = preview_or_patch_boot_fstab(
                &self.pm,
                &params.project,
                &params.work_name,
                &params.fstab_rel_path,
                &opts,
                true,
            )
            .map_err(Self::to_mcp_err)?;
            Self::json_ok(&out)
        })();
        self.record_audit("tsu_preview_boot_fstab", "read", target, true, &res);
        res
    }

    #[tool(description = "Applies fstab.* encryption/AVB/dm-verity flag stripping inside an unpacked boot ramdisk workspace, preserving tabs/comments and returning the applied side-by-side diff.")]
    async fn tsu_patch_boot_fstab(
        &self,
        Parameters(params): Parameters<BootFstabParams>,
    ) -> Result<CallToolResult, McpError> {
        let target = format!("{}/{}/{}", params.project, params.work_name, params.fstab_rel_path);
        let res = (|| {
            let opts = FstabPatchOptions {
                strip_fileencryption: params.strip_fileencryption.unwrap_or(false),
                strip_metadata_encryption: params.strip_metadata_encryption.unwrap_or(false),
                strip_avb: params.strip_avb.unwrap_or(false),
                strip_dm_verity: params.strip_dm_verity.unwrap_or(false),
            };
            let out = preview_or_patch_boot_fstab(
                &self.pm,
                &params.project,
                &params.work_name,
                &params.fstab_rel_path,
                &opts,
                false,
            )
            .map_err(Self::to_mcp_err)?;
            Self::json_ok(&out)
        })();
        self.record_audit("tsu_patch_boot_fstab", "patched", target, false, &res);
        res
    }

    #[tool(description = "Injects an LF-normalized custom .rc script into an unpacked boot/vendor_boot ramdisk and registers POSIX mode/uid/gid in ramdisk_manifest.json.")]
    async fn tsu_inject_boot_rc(
        &self,
        Parameters(params): Parameters<InjectBootRcParams>,
    ) -> Result<CallToolResult, McpError> {
        let target = format!("{}/{}/{}/{}", params.project, params.work_name, params.target_subdir, params.filename);
        let res = (|| {
            let out = inject_boot_rc_script(
                &self.pm,
                &params.project,
                &params.work_name,
                &params.target_subdir,
                &params.filename,
                &params.content,
                params.mode_octal.as_deref().unwrap_or("0644"),
                params.fragment_folder.as_deref(),
            )
            .map_err(Self::to_mcp_err)?;
            Self::json_ok(&out)
        })();
        self.record_audit("tsu_inject_boot_rc", "patched", target, false, &res);
        res
    }

    #[tool(description = "Splits concatenated FDT (0xD00DFEED) blobs and Android DTBO (0xD7B7AB1E) tables from boot.img, vendor_boot.img, or dtbo.img into projects/<project>/work/boot/<output_subdir>/ with dtb_manifest.json.")]
    async fn tsu_extract_dtb(
        &self,
        Parameters(params): Parameters<ExtractDtbParams>,
    ) -> Result<CallToolResult, McpError> {
        let target = format!("{}:{}", params.project, params.image_path);
        let res = (|| {
            validate_slug(&params.project).map_err(Self::to_mcp_err)?;
            let safe_img = self.validate_read_path(&params.image_path)?;
            let sub = params.output_subdir.unwrap_or_else(|| "extracted_dtb".to_string());
            validate_filename(&sub).map_err(Self::to_mcp_err)?;
            let out_dir = self
                .pm
                .project_dir(&params.project)
                .map_err(Self::to_mcp_err)?
                .join("work/boot")
                .join(sub);
            let out = extract_dtb_from_image(&safe_img, &out_dir).map_err(Self::to_mcp_err)?;
            Self::json_ok(&out)
        })();
        self.record_audit("tsu_extract_dtb", "patched", target, false, &res);
        res
    }

    #[tool(description = "Read-only offline crash/bootloop log analyzer for logcat, dmesg, last_kmsg, and pstore files or raw text. Deduplicates avc: denied, linker/.so errors, fatal/ANR crashes, and mount/kernel panics, and emits preview-only .cil allow candidates plus workspace file_contexts matches.")]
    async fn tsu_analyze_boot_log(
        &self,
        Parameters(params): Parameters<AnalyzeBootLogParams>,
    ) -> Result<CallToolResult, McpError> {
        let target = params
            .log_path
            .clone()
            .unwrap_or_else(|| {
                params
                    .project_slug
                    .as_deref()
                    .map(|s| format!("inline:{s}"))
                    .unwrap_or_else(|| "inline".to_string())
            });
        let res = (|| {
            let safe_path = match params.log_path.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(p) => Some(self.validate_read_path(p)?),
                None => None,
            };
            let report = analyze_log_for_project(
                &self.pm,
                params.project_slug.as_deref(),
                safe_path.as_deref(),
                params.raw_text.as_deref(),
            )
            .map_err(Self::to_mcp_err)?;
            Self::json_ok(&report)
        })();
        self.record_audit("tsu_analyze_boot_log", "read", target, true, &res);
        res
    }

    #[tool(description = "Read-only Pre-Flash Port Health Audit Pipeline chaining VINTF, SELinux (checkfc), build.prop critical keys, boot/fstab AVB/encryption checks, F2FS superblock features, and super.img group capacity into one severity-ranked report.")]
    async fn tsu_run_port_health_audit(
        &self,
        Parameters(params): Parameters<PortHealthAuditParams>,
    ) -> Result<CallToolResult, McpError> {
        let target = params.project_slug.clone();
        let res = async {
            let report = run_port_health_audit(&self.pm, &self.bin_mgr, &params.project_slug)
                .await
                .map_err(Self::to_mcp_err)?;
            Self::json_ok(&report)
        }
        .await;
        self.record_audit("tsu_run_port_health_audit", "verified", target, true, &res);
        res
    }

    #[tool(description = "Read-only pure-Rust APEX and .capex inspector. Scans a single .apex/.capex file, partition directory, or active project for module name, version (apex_manifest.pb/json), format (apex/capex), and payload filesystem magic (ext4/erofs/f2fs).")]
    async fn tsu_inspect_apex(
        &self,
        Parameters(params): Parameters<InspectApexParams>,
    ) -> Result<CallToolResult, McpError> {
        let target = params
            .path
            .clone()
            .or_else(|| params.project_slug.clone())
            .unwrap_or_else(|| "missing".to_string());
        let res = (|| {
            let scan_path = match params.path.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(p) => self.validate_read_path(p)?,
                None => {
                    let slug = params
                        .project_slug
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            McpError::invalid_params(
                                "Provide either 'path' or 'project_slug'".to_string(),
                                None,
                            )
                        })?;
                    validate_slug(slug).map_err(Self::to_mcp_err)?;
                    self.pm.project_dir(slug).map_err(Self::to_mcp_err)?
                }
            };
            let report = scan_apex_modules(&scan_path).map_err(Self::to_mcp_err)?;
            Self::json_ok(&report)
        })();
        self.record_audit("tsu_inspect_apex", "read", target, true, &res);
        res
    }

    #[tool(description = "Safely extracts and flattens a .apex or .capex container strictly into projects/<project_slug>/work/apex_extracted/<module_name>/, unwrapping .capex original_apex, enforcing Zip-Slip/size bounds, and emitting apex_index.json.")]
    async fn tsu_extract_apex(
        &self,
        Parameters(params): Parameters<ExtractApexParams>,
    ) -> Result<CallToolResult, McpError> {
        let target = format!("{}:{}", params.project_slug, params.apex_path);
        let res = (|| {
            let safe_apex = self.validate_read_path(&params.apex_path)?;
            let out = extract_apex_to_workspace(&self.pm, &params.project_slug, &safe_apex)
                .map_err(Self::to_mcp_err)?;
            Self::json_ok(&out)
        })();
        self.record_audit("tsu_extract_apex", "patched", target, false, &res);
        res
    }

    #[tool(description = "Read-only pure-Rust ELF32/ELF64 & VNDK dependency auditor for an active project. Parses PT_LOAD/PT_DYNAMIC (including stripped binaries), linker.config.txt / llndk.libraries.txt rules, and flags CRITICAL missing .so libs, CRITICAL 32/64-bit ABI mismatches, and WARNING VNDK namespace violations.")]
    async fn tsu_audit_elf_deps(
        &self,
        Parameters(params): Parameters<AuditElfDepsParams>,
    ) -> Result<CallToolResult, McpError> {
        let target = params.project_slug.clone();
        let res = (|| {
            let report = audit_project_elf_deps(&self.pm, &params.project_slug)
                .map_err(Self::to_mcp_err)?;
            Self::json_ok(&report)
        })();
        self.record_audit("tsu_audit_elf_deps", "verified", target, true, &res);
        res
    }
}

#[tool_handler]
impl ServerHandler for TsuMcpServer {
    fn get_info(&self) -> ServerConfig {
        let mut info = ServerConfig::default();
        let mut impl_info = Implementation::new("tsu-android-kitchen", env!("CARGO_PKG_VERSION"));
        impl_info.title = Some("TSU Android Kitchen MCP".to_string());
        impl_info.description = Some(
            "Safe native Rust MCP server for inspecting, validating, diffing, and repacking Android firmware images."
                .to_string(),
        );
        info.server_info = impl_info;
        let backup_note = resolve_backup_root()
            .map(|b| format!(" (read-only access to {})", b.display()))
            .unwrap_or_else(|| " (optional read-only backup root via TSU_BACKUP_ROOT)".to_string());
        info.instructions = Some(format!(
            "All operations are strictly sandboxed to {}{backup_note}. No fastboot, adb, or shell execution tools exist.",
            self.pm.projects_root().display()
        ));
        info.capabilities = ServerCapabilities::builder().enable_tools().build();
        info
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // STRICT STDIO RULE: all diagnostics strictly to stderr.
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .with_env_filter(EnvFilter::from_default_env().add_directive(tracing::Level::INFO.into()))
        .init();

    tracing::info!("Starting tsu-mcp stdio server");
    let server = TsuMcpServer::new();
    let service = server.serve(stdio()).await?;
    service.waiting().await?;
    Ok(())
}

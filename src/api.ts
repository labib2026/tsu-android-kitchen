import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { open } from "@tauri-apps/plugin-dialog";
import type {
  ApexExtractResult,
  ApexScanReport,
  ApkActionResult,
  ApkFileInfo,
  ApkLabWorkspace,
  ApkToolStatus,
  AuditableTextFile,
  AutoLabelPlan,
  BootFileRow,
  BootInspectSummary,
  BootKernelReport,
  BootLogAnalysisReport,
  BootRepackOptions,
  BootRepackV2Result,
  BootUnpackResult,
  BootUnpackV2Result,
  CheckpolicyWithFixes,
  CilCompileWithFixes,
  DebloatResult,
  DtbExtractResult,
  ElfAuditReport,
  ElfDepsReport,
  F2fsRepackOptions,
  F2fsToolStatus,
  FaultLogReport,
  FstabPatchOptions,
  FstabPatchResult,
  FstabRow,
  FstabToggleEdit,
  LogLine,
  MagiskBuildResult,
  MagiskModuleConfig,
  McpAuditEntry,
  MetadataValidationReport,
  PartitionDiff,
  PortDiffReport,
  PortDiffScope,
  PortHealthReport,
  ProjectMeta,
  ProjectSummary,
  PropDiff,
  PropEdit,
  PropEditResult,
  PropFileContent,
  PropFileInfo,
  RamdiskManifest,
  RcInjectResult,
  RomAuditReport,
  SamsungTarInspection,
  SamsungTarUnpackResult,
  SelinuxValidateWithFixes,
  SelinuxWorkspaceFiles,
  SideBySideDiffResult,
  ExtractedSamsungEntry,
  FlashableZipConfig,
  FlashableZipResult,
  StockFileRecord,
  StockVerificationReport,
  SuperInspectionReport,
  SuperRepackResult,
  SuperToolStatus,
  SuperUnpackResult,
  ToolManifest,
  VbmetaInfo,
  WorkspacePartitionRow,
  ZipCandidateImage,
} from "./types";

export const api = {
  getToolManifest: () => invoke<ToolManifest>("get_tool_manifest"),
  cancelActiveJob: () => invoke<boolean>("cancel_active_job"),
  listProjects: () => invoke<ProjectSummary[]>("list_projects"),
  createProject: (slug: string, name: string) =>
    invoke<ProjectMeta>("create_project", { slug, name }),
  getProjectDetail: (slug: string) =>
    invoke<ProjectMeta>("get_project_detail", { slug }),
  verifyProjectStock: (slug: string) =>
    invoke<StockVerificationReport>("verify_project_stock", { slug }),
  importStockFile: (slug: string, sourcePath: string) =>
    invoke<StockFileRecord>("import_stock_file", { slug, sourcePath }),
  restorePartitionFromStock: (slug: string, filename: string) =>
    invoke<string>("restore_partition_from_stock", { slug, filename }),
  listWorkspacePartitions: (slug: string) =>
    invoke<WorkspacePartitionRow[]>("list_workspace_partitions", { slug }),
  unpackPayload: (slug: string, payloadPath: string, partitions?: string[]) =>
    invoke<string>("unpack_payload_cmd", { slug, payloadPath, partitions: partitions ?? null }),
  unpackSuper: (slug: string, superImgPath: string) =>
    invoke<unknown>("unpack_super_cmd", { slug, superImgPath }),
  unpackPartition: (slug: string, partitionName: string) =>
    invoke<unknown>("unpack_partition_cmd", { slug, partitionName }),
  repackPartition: (slug: string, partitionName: string, dryRun: boolean) =>
    invoke<unknown>("repack_partition_cmd", { slug, partitionName, dryRun }),
  validateMetadata: (slug: string, partitionName: string) =>
    invoke<MetadataValidationReport>("validate_metadata_cmd", { slug, partitionName }),
  autoLabelMetadata: (slug: string, partitionName: string, dryRun: boolean) =>
    invoke<AutoLabelPlan>("auto_label_metadata_cmd", { slug, partitionName, dryRun }),
  listBootImages: (slug: string) =>
    invoke<BootFileRow[]>("list_boot_images", { slug }),
  unpackBoot: (slug: string, bootImageName: string) =>
    invoke<BootUnpackResult>("unpack_boot_cmd", { slug, bootImageName }),
  repackBoot: (slug: string, bootImageName: string) =>
    invoke<string>("repack_boot_cmd", { slug, bootImageName }),
  inspectVbmeta: (slug: string, filename: string) =>
    invoke<VbmetaInfo>("inspect_vbmeta_cmd", { slug, filename }),
  patchVbmeta: (slug: string, filename: string, disableHashtree: boolean, disableVerification: boolean) =>
    invoke<string>("patch_vbmeta_cmd", { slug, filename, disableHashtree, disableVerification }),
  parseFstab: (content: string) => invoke<FstabRow[]>("parse_fstab_cmd", { content }),
  applyFstabEdits: (content: string, edits: FstabToggleEdit[]) =>
    invoke<string>("apply_fstab_edits_cmd", { content, edits }),
  diffPartition: (slug: string, partitionName: string) =>
    invoke<PartitionDiff>("diff_partition_cmd", { slug, partitionName }),
  runDebloat: (slug: string, partitionName: string, targets: string[], dryRun: boolean) =>
    invoke<DebloatResult>("run_debloat_cmd", { slug, partitionName, targets, dryRun }),
  listRollbacks: (slug: string) => invoke<string[]>("list_rollback_cmd", { slug }),
  rollbackDebloat: (slug: string, manifestPath: string) =>
    invoke<number>("rollback_debloat_cmd", { slug, manifestPath }),
  getProjectStockPath: (slug: string, filename: string) =>
    invoke<string>("get_project_stock_path", { slug, filename }),
  inspectSamsungTar: (path: string) =>
    invoke<SamsungTarInspection>("inspect_samsung_tar", { path }),
  unpackSamsungTar: (
    project: string,
    archivePath: string,
    entries?: string[] | null,
    verifyMd5: boolean = true
  ) =>
    invoke<SamsungTarUnpackResult>("unpack_samsung_tar", {
      project,
      archivePath,
      entries: entries ?? null,
      verifyMd5,
    }),
  decompressLz4: (project: string, lz4Path: string) =>
    invoke<ExtractedSamsungEntry>("decompress_lz4_cmd", { project, lz4Path }),
  scanPropFiles: (project: string) =>
    invoke<PropFileInfo[]>("scan_prop_files", { project }),
  readPropFile: (project: string, relPath: string) =>
    invoke<PropFileContent>("read_prop_file", { project, relPath }),
  savePropEdits: (project: string, relPath: string, edits: PropEdit[]) =>
    invoke<PropEditResult>("save_prop_edits", { project, relPath, edits }),
  diffPropFile: (project: string, relPath: string) =>
    invoke<PropDiff>("diff_prop_file", { project, relPath }),
  revertPropFile: (project: string, relPath: string) =>
    invoke<PropFileContent>("revert_prop_file", { project, relPath }),
  listZipCandidates: (project: string) =>
    invoke<ZipCandidateImage[]>("list_zip_candidates", { project }),
  previewFlashableZip: (project: string, config: FlashableZipConfig) =>
    invoke<FlashableZipResult>("preview_flashable_zip", { project, config }),
  buildFlashableZip: (project: string, config: FlashableZipConfig) =>
    invoke<FlashableZipResult>("build_flashable_zip", { project, config }),
  listCommonPartitions: (baseProject: string, donorProject: string) =>
    invoke<string[]>("list_common_partitions", { baseProject, donorProject }),
  diffProjects: (
    baseProject: string,
    donorProject: string,
    partition: string,
    scope: PortDiffScope,
    normalizeSar: boolean,
    limit?: number
  ) =>
    invoke<PortDiffReport>("diff_projects", {
      baseProject,
      donorProject,
      partition,
      scope,
      normalizeSar,
      limit: limit ?? 150,
    }),
  getApkToolStatus: () => invoke<ApkToolStatus>("get_apk_tool_status"),
  scanProjectApks: (project: string) =>
    invoke<ApkFileInfo[]>("scan_project_apks", { project }),
  listApkLabState: (project: string) =>
    invoke<ApkLabWorkspace>("list_apk_lab_state", { project }),
  installApkFramework: (project: string, relPath: string) =>
    invoke<ApkActionResult>("install_apk_framework", { project, relPath }),
  decompileApk: (project: string, relPath: string, noSrc = false) =>
    invoke<ApkActionResult>("decompile_apk", { project, relPath, noSrc }),
  rebuildApk: (project: string, decodedName: string) =>
    invoke<ApkActionResult>("rebuild_apk", { project, decodedName }),
  signVerifyApk: (project: string, apkPath: string, onlyVerify: boolean) =>
    invoke<ApkActionResult>("sign_verify_apk", { project, apkPath, onlyVerify }),
  checkSuperTools: () => invoke<SuperToolStatus>("check_super_tools_cmd"),
  inspectSuper: (superImgPath: string, slot = 0) =>
    invoke<SuperInspectionReport>("inspect_super_cmd", { superImgPath, slot }),
  unpackSuperSelected: (
    slug: string,
    superImgPath: string,
    partitions?: string[] | null,
    slot = 0
  ) =>
    invoke<SuperUnpackResult>("unpack_super_selected_cmd", {
      slug,
      superImgPath,
      partitions: partitions ?? null,
      slot,
    }),
  repackSuper: (slug: string, sparse = true, dryRun = true) =>
    invoke<SuperRepackResult>("repack_super_cmd", { slug, sparse, dryRun }),
  buildMagiskModule: (slug: string, config: MagiskModuleConfig) =>
    invoke<MagiskBuildResult>("build_magisk_module_cmd", { slug, config }),
  compareDonorBase: (baseProject: string, donorProject: string) =>
    invoke<RomAuditReport>("compare_donor_base_cmd", { baseProject, donorProject }),
  inspectBootKernel: (imagePath: string) =>
    invoke<BootKernelReport>("inspect_boot_kernel_cmd", { imagePath }),
  checkElfDeps: (targetPath: string, searchDirs?: string[] | null) =>
    invoke<ElfDepsReport>("check_elf_deps_cmd", {
      targetPath,
      searchDirs: searchDirs && searchDirs.length > 0 ? searchDirs : null,
    }),
  parseFaultLog: (logPath: string, maxItems = 25, includeSamples = true) =>
    invoke<FaultLogReport>("parse_fault_log_cmd", { logPath, maxItems, includeSamples }),
  checkF2fsTools: () => invoke<F2fsToolStatus>("check_f2fs_tools_cmd"),
  repackF2fs: (
    slug: string,
    partitionName: string,
    dryRun: boolean,
    options?: F2fsRepackOptions | null
  ) =>
    invoke<unknown>("repack_f2fs_cmd", {
      slug,
      partitionName,
      dryRun,
      options: options ?? null,
    }),
  getMcpAuditLog: (limit = 200) =>
    invoke<McpAuditEntry[]>("get_mcp_audit_log_cmd", { limit }),
  clearMcpAuditLog: () => invoke<void>("clear_mcp_audit_log_cmd"),
  listAuditableTextFiles: (baseProject: string, donorProject?: string | null) =>
    invoke<AuditableTextFile[]>("list_auditable_text_files_cmd", {
      baseProject,
      donorProject: donorProject ?? null,
    }),
  diffTextFiles: (
    baseProject: string,
    donorProject: string | null,
    relPath: string,
    maxRows = 1500
  ) =>
    invoke<SideBySideDiffResult>("diff_text_files_cmd", {
      baseProject,
      donorProject,
      relPath,
      maxRows,
    }),
  discoverSelinuxFiles: (slug: string) =>
    invoke<SelinuxWorkspaceFiles>("discover_selinux_files_cmd", { slug }),
  validateSelinuxContexts: (
    sepolicyPath: string,
    contextPaths: string[],
    mode = "file_contexts",
    allowEmpty = false
  ) =>
    invoke<SelinuxValidateWithFixes>("validate_selinux_contexts_cmd", {
      sepolicyPath,
      contextPaths,
      mode,
      allowEmpty,
    }),
  runCheckpolicy: (
    slug: string,
    action: string,
    inputPath: string,
    outputName: string,
    policyVer = 30
  ) =>
    invoke<CheckpolicyWithFixes>("run_checkpolicy_cmd", {
      slug,
      action,
      inputPath,
      outputName,
      policyVer,
    }),
  compileCilPolicy: (
    slug: string,
    cilPaths: string[],
    outSepolicyName = "sepolicy",
    outFcName = "file_contexts.compiled",
    policyVer = 30,
    disableNeverallow = false
  ) =>
    invoke<CilCompileWithFixes>("compile_cil_policy_cmd", {
      slug,
      cilPaths,
      outSepolicyName,
      outFcName,
      policyVer,
      disableNeverallow,
    }),
  inspectBootSummary: (imagePath: string) =>
    invoke<BootInspectSummary | null>("inspect_boot_summary_cmd", { imagePath }),
  listUnpackedBootWorkspaces: (slug: string) =>
    invoke<BootUnpackV2Result[]>("list_unpacked_boot_workspaces_cmd", { slug }),
  unpackBootV2: (slug: string, imagePath: string, workName?: string | null) =>
    invoke<BootUnpackV2Result>("unpack_boot_v2_cmd", {
      slug,
      imagePath,
      workName: workName ?? null,
    }),
  repackBootV2: (slug: string, workName: string, options: BootRepackOptions) =>
    invoke<BootRepackV2Result>("repack_boot_v2_cmd", { slug, workName, options }),
  extractDtb: (slug: string, imagePath: string, outputSubdir?: string | null) =>
    invoke<DtbExtractResult>("extract_dtb_cmd", {
      slug,
      imagePath,
      outputSubdir: outputSubdir ?? null,
    }),
  previewBootFstab: (
    slug: string,
    workName: string,
    fstabRelPath: string,
    opts: FstabPatchOptions
  ) =>
    invoke<FstabPatchResult>("preview_boot_fstab_cmd", {
      slug,
      workName,
      fstabRelPath,
      opts,
    }),
  patchBootFstab: (
    slug: string,
    workName: string,
    fstabRelPath: string,
    opts: FstabPatchOptions
  ) =>
    invoke<FstabPatchResult>("patch_boot_fstab_cmd", {
      slug,
      workName,
      fstabRelPath,
      opts,
    }),
  injectBootRc: (
    slug: string,
    workName: string,
    targetSubdir: string,
    filename: string,
    content: string,
    modeOctal = "0644",
    fragmentFolder?: string | null
  ) =>
    invoke<RcInjectResult>("inject_boot_rc_cmd", {
      slug,
      workName,
      targetSubdir,
      filename,
      content,
      modeOctal,
      fragmentFolder: fragmentFolder ?? null,
    }),
  readRamdiskManifest: (slug: string, workName: string, fragmentFolder?: string | null) =>
    invoke<RamdiskManifest>("read_ramdisk_manifest_cmd", {
      slug,
      workName,
      fragmentFolder: fragmentFolder ?? null,
    }),
  analyzeBootLog: (
    logPath?: string | null,
    rawText?: string | null,
    projectSlug?: string | null
  ) =>
    invoke<BootLogAnalysisReport>("analyze_boot_log_cmd", {
      logPath: logPath ?? null,
      rawText: rawText ?? null,
      projectSlug: projectSlug ?? null,
    }),
  runPortHealthAudit: (projectSlug: string) =>
    invoke<PortHealthReport>("run_port_health_audit_cmd", { projectSlug }),
  inspectApex: (path?: string | null, projectSlug?: string | null) =>
    invoke<ApexScanReport>("inspect_apex_cmd", {
      path: path ?? null,
      projectSlug: projectSlug ?? null,
    }),
  extractApex: (projectSlug: string, apexPath: string) =>
    invoke<ApexExtractResult>("extract_apex_cmd", { projectSlug, apexPath }),
  auditElfDeps: (projectSlug: string) =>
    invoke<ElfAuditReport>("audit_elf_deps_cmd", { projectSlug }),
  pickFile: async (title: string, extensions?: string[]): Promise<string | null> => {
    const res = await open({
      multiple: false,
      title,
      filters: extensions ? [{ name: title, extensions }] : undefined,
    });
    return typeof res === "string" ? res : null;
  },
  onLog: (cb: (line: LogLine) => void): Promise<UnlistenFn> =>
    listen<LogLine>("tsu-log", (e) => cb(e.payload)),
};

export function fmtBytes(bytes: number): string {
  if (bytes === 0) return "0 B";
  const units = ["B", "KB", "MB", "GB"];
  let i = 0;
  let v = bytes;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
}

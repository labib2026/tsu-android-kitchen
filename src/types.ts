export interface LogLine {
  stream: string;
  line: string;
  timestamp: string;
}

export interface ManifestSummary {
  total_entries: number;
  ok_count: number;
  required_ok: number;
  required_total: number;
  required_failed: number;
}

export interface ManifestBinary {
  name: string;
  required: boolean;
  source_url: string | null;
  path: string | null;
  sha256: string | null;
  detected_version: string | null;
  exit_code: number | null;
  status: string;
  note: string | null;
}

export interface RuntimeDll {
  name: string;
  sha256: string;
  size: number;
}

export interface OptionalExternalVerifier {
  name: string;
  status: string;
  scope: string;
  note: string;
}

export interface ToolManifest {
  schema_version: number;
  generated_at: string;
  bin_dir: string;
  backup_dir: string;
  summary: ManifestSummary;
  prerequisites: Record<string, { ok: boolean; value: string | null }>;
  runtime_dlls: RuntimeDll[];
  binaries: ManifestBinary[];
  optional_external_verifiers?: OptionalExternalVerifier[];
}

export interface StockFileRecord {
  filename: string;
  sha256: string;
  size_bytes: number;
  imported_at: string;
}

export interface ProjectMeta {
  slug: string;
  name: string;
  created_at: string;
  stock_files: StockFileRecord[];
}

export interface ProjectSummary {
  slug: string;
  name: string;
  path: string;
  created_at: string;
  stock_file_count: number;
  work_image_count: number;
  unpacked_partition_count: number;
  stock_verified: boolean;
}

export interface StockFileStatus {
  filename: string;
  expected_sha256: string;
  actual_sha256: string | null;
  size_bytes: number;
  ok: boolean;
  reason: string | null;
}

export interface StockVerificationReport {
  slug: string;
  verified: boolean;
  files: StockFileStatus[];
}

export interface F2fsFeatureFlags {
  raw: number;
  ro: boolean;
  encrypt: boolean;
  verity: boolean;
  compression: boolean;
  casefold: boolean;
  extra_attr: boolean;
  project_quota: boolean;
  quota_ino: boolean;
  sb_chksum: boolean;
  names: string[];
}

export interface F2fsSuperblockInfo {
  major_ver: number;
  minor_ver: number;
  log_blocksize: number;
  block_size: number;
  block_count: number;
  total_bytes: number;
  volume_name: string;
  uuid: string;
  cp_payload: number;
  features: F2fsFeatureFlags;
}

export interface F2fsToolStatus {
  bin_dir: string;
  mkfs_f2fs: boolean;
  mkfs_f2fs_binary: string | null;
  sload_f2fs: boolean;
  fsck_f2fs: boolean;
  dump_f2fs: boolean;
  missing: string[];
  expected_paths: string[];
  unpack_ready: boolean;
  repack_ready: boolean;
}

export interface F2fsRepackOptions {
  target_size_bytes?: number | null;
  label?: string | null;
  sparse: boolean;
  readonly: boolean;
  compression: boolean;
  casefold: boolean;
}

export interface WorkspacePartitionRow {
  name: string;
  source: string;
  size_bytes: number;
  kind: string;
  inner_kind?: string | null;
  magic_hex: string;
  f2fs_info?: F2fsSuperblockInfo | null;
  unpacked: boolean;
  has_fs_config: boolean;
  has_file_contexts: boolean;
}

export interface McpAuditEntry {
  tool_name: string;
  action: string;
  target_path: string;
  status: string;
  timestamp: string;
  read_only: boolean;
  detail?: string | null;
}

export interface SideBySideLine {
  left_line_no: number | null;
  right_line_no: number | null;
  left_text: string | null;
  right_text: string | null;
  status: "unchanged" | "added" | "removed" | "modified" | string;
}

export interface SideBySideDiffResult {
  left_label: string;
  right_label: string;
  added_lines: number;
  removed_lines: number;
  modified_lines: number;
  unchanged_lines: number;
  truncated: boolean;
  rows: SideBySideLine[];
}

export interface AuditableTextFile {
  rel_path: string;
  category: string;
  has_left: boolean;
  has_right: boolean;
}

export interface ContextDiagnostic {
  file: string;
  line: number | null;
  severity: string;
  message: string;
}

export interface ContextValidationResult {
  ok: boolean;
  exit_code: number;
  mode: string;
  diagnostics: ContextDiagnostic[];
  stdout: string;
  stderr: string;
  command_args: string[];
}

export interface CheckpolicyResult {
  ok: boolean;
  exit_code: number;
  output_path: string;
  output_bytes: number;
  magic_valid: boolean;
  stdout: string;
  stderr: string;
  command_args: string[];
}

export interface CilCompileResult {
  ok: boolean;
  exit_code: number;
  out_sepolicy: string;
  out_fc: string;
  sepolicy_bytes: number;
  magic_valid: boolean;
  stdout: string;
  stderr: string;
  command_args: string[];
}

export interface SelinuxFixSuggestion {
  title: string;
  target_kind: "cil" | "file_contexts" | string;
  target_file: string | null;
  line: number | null;
  snippet: string;
  explanation: string;
}

export interface SelinuxValidateWithFixes {
  validation: ContextValidationResult;
  fixes: SelinuxFixSuggestion[];
}

export interface CheckpolicyWithFixes {
  result: CheckpolicyResult;
  fixes: SelinuxFixSuggestion[];
}

export interface CilCompileWithFixes {
  result: CilCompileResult;
  fixes: SelinuxFixSuggestion[];
}

export interface SelinuxWorkspaceFiles {
  sepolicy_files: string[];
  context_files: string[];
  cil_files: string[];
  conf_files: string[];
}

export interface MetadataValidationReport {
  partition: string;
  total_paths: number;
  missing_fs_config: string[];
  missing_file_contexts: string[];
  is_complete: boolean;
}

export interface AutoLabelPlan {
  partition: string;
  dry_run: boolean;
  added_fs_config: Array<{ path: string; uid: number; gid: number; mode: string; capabilities: string | null }>;
  added_file_contexts: Array<{ pattern: string; file_type: string | null; context: string }>;
}

export interface BootFileRow {
  name: string;
  location: string;
  size_bytes: number;
  kind: string;
}

export interface BootUnpackResult {
  boot_image: string;
  work_dir: string;
  components: string[];
  header_text: string | null;
}

export type BootImageType = "boot" | "init_boot" | "vendor_boot" | "dtbo";
export type RamdiskCodec =
  | "gzip"
  | "lz4_legacy"
  | "lz4_frame"
  | "xz"
  | "zstd"
  | "bzip2"
  | "raw_cpio"
  | "none"
  | "unknown";
export type AvbRepackMode = "strip" | "preserve";

export interface AvbFooterInfo {
  present: boolean;
  version_major: number;
  version_minor: number;
  original_image_size: number;
  vbmeta_offset: number;
  vbmeta_size: number;
  image_total_size: number;
}

export interface VendorRamdiskFragmentMeta {
  index: number;
  ramdisk_size: number;
  ramdisk_offset: number;
  ramdisk_type: number;
  ramdisk_type_name: string;
  ramdisk_name: string;
  board_id: number[];
  codec: RamdiskCodec;
  folder_name: string;
}

export interface BootHeaderMetadata {
  image_type: BootImageType;
  magic: string;
  header_version: number;
  page_size: number;
  kernel_size: number;
  kernel_addr: number;
  ramdisk_size: number;
  ramdisk_addr: number;
  second_size: number;
  second_addr: number;
  tags_addr: number;
  os_version_raw: number;
  os_version: string | null;
  os_patch_level: string | null;
  name: string;
  cmdline: string;
  extra_cmdline: string;
  recovery_dtbo_size: number;
  recovery_dtbo_offset: number;
  header_size: number;
  dtb_size: number;
  dtb_addr: number;
  signature_size: number;
  bootconfig_size: number;
  vendor_ramdisk_table_size: number;
  vendor_ramdisk_table_entry_num: number;
  vendor_ramdisk_table_entry_size: number;
  ramdisk_codec: RamdiskCodec;
  avb_footer: AvbFooterInfo | null;
  fragments: VendorRamdiskFragmentMeta[];
  original_file_size: number;
}

export interface BootInspectSummary {
  image_type: BootImageType;
  header_version: number;
  page_size: number;
  kernel_size: number;
  ramdisk_size: number;
  dtb_size: number;
  bootconfig_size: number;
  signature_size: number;
  ramdisk_codec: RamdiskCodec;
  avb_footer_present: boolean;
  fragment_count: number;
  dtb_count: number;
  os_version: string | null;
  os_patch_level: string | null;
  cmdline: string;
}

export interface CpioManifestEntry {
  path: string;
  ino: number;
  mode: number;
  uid: number;
  gid: number;
  nlink: number;
  mtime: number;
  filesize: number;
  devmajor: number;
  devminor: number;
  rmajor: number;
  rminor: number;
  kind: string;
  symlink_target?: string | null;
}

export interface RamdiskManifest {
  format: string;
  codec: RamdiskCodec;
  entries: CpioManifestEntry[];
}

export interface DtbBlobInfo {
  index: number;
  filename: string;
  offset: number;
  totalsize: number;
  fdt_version: number;
}

export interface DtboEntryInfo {
  index: number;
  filename: string;
  dt_size: number;
  dt_offset: number;
  id: number;
  rev: number;
  custom: number[];
}

export interface DtbExtractResult {
  source_image: string;
  output_dir: string;
  manifest_path: string;
  dtbs: DtbBlobInfo[];
  dtbo_entries: DtboEntryInfo[];
}

export interface BootUnpackV2Result {
  source_image: string;
  work_dir: string;
  header_json_path: string;
  header: BootHeaderMetadata;
  extracted_files: string[];
  ramdisk_entry_count: number;
  discovered_fstabs: string[];
  dtb_count: number;
  warnings: string[];
}

export interface BootRepackOptions {
  output_filename?: string | null;
  cmdline_override?: string | null;
  codec_override?: RamdiskCodec | null;
  avb_mode: AvbRepackMode;
}

export interface BootRepackV2Result {
  output_image: string;
  output_size_bytes: number;
  image_type: BootImageType;
  header_version: number;
  ramdisk_codec: RamdiskCodec;
  avb_mode_applied: AvbRepackMode;
  warnings: string[];
}

export interface FstabPatchOptions {
  strip_fileencryption: boolean;
  strip_metadata_encryption: boolean;
  strip_avb: boolean;
  strip_dm_verity: boolean;
}

export interface FstabPatchResult {
  rel_path: string;
  dry_run: boolean;
  changed: boolean;
  stripped_flags: string[];
  diff: SideBySideDiffResult;
  warnings: string[];
}

export interface RcInjectResult {
  rel_path: string;
  full_path: string;
  mode_octal: string;
  uid: number;
  gid: number;
  bytes_written: number;
  manifest_updated: boolean;
}

export interface VbmetaInfo {
  path: string;
  magic: string;
  avb_major: number;
  avb_minor: number;
  flags_raw: number;
  flags_byte_0x7b: number;
  hashtree_disabled: boolean;
  verification_disabled: boolean;
  release_string: string;
}

export interface FstabRow {
  line_index: number;
  raw_line: string;
  is_entry: boolean;
  src: string;
  mount_point: string;
  fs_type: string;
  mount_flags: string;
  fs_mgr_flags: string;
  has_avb: boolean;
  avb_flags: string[];
  encryption_flag: string | null;
}

export interface FstabToggleEdit {
  line_index: number;
  disable_avb: boolean | null;
  disable_encryption: boolean | null;
}

export interface DiffEntry {
  path: string;
  kind: string;
  stock_sha256: string | null;
  work_sha256: string | null;
  stock_size: number | null;
  work_size: number | null;
}

export interface MetadataDiffEntry {
  path: string;
  stock_meta: string | null;
  work_meta: string | null;
  stock_context: string | null;
  work_context: string | null;
}

export interface PartitionDiff {
  added: DiffEntry[];
  removed: DiffEntry[];
  content_changed: DiffEntry[];
  metadata_changed: MetadataDiffEntry[];
  unchanged_count: number;
}

export interface DebloatPreviewItem {
  target: string;
  resolved_rel_path: string;
  exists: boolean;
  is_dir: boolean;
  size_bytes: number;
}

export interface DebloatResult {
  project: string;
  partition: string;
  dry_run: boolean;
  matched: DebloatPreviewItem[];
  unmatched: string[];
  total_bytes: number;
  rollback_manifest_path: string | null;
}

export interface TarMd5Verification {
  has_md5_trailer: boolean;
  verified: boolean | null;
  expected_md5: string | null;
  actual_md5: string | null;
  trailer_filename: string | null;
  tar_byte_len: number;
}

export interface SamsungTarEntryInfo {
  entry_name: string;
  output_name: string;
  compressed_size: number;
  is_lz4: boolean;
}

export interface SamsungTarInspection {
  path: string;
  size_bytes: number;
  md5: TarMd5Verification;
  entries: SamsungTarEntryInfo[];
}

export interface ExtractedSamsungEntry {
  entry_name: string;
  output_filename: string;
  output_path: string;
  compressed_size: number;
  decompressed_size: number;
  sha256: string;
  was_lz4: boolean;
}

export interface SamsungTarUnpackResult {
  project: string;
  archive_path: string;
  output_dir: string;
  md5: TarMd5Verification;
  extracted: ExtractedSamsungEntry[];
}

export interface PropFileInfo {
  rel_path: string;
  partition: string;
  size_bytes: number;
  sha256: string;
  has_backup: boolean;
}

export interface PropEntry {
  line_number: number;
  key: string;
  value: string;
  shadowed?: boolean;
  shadowed_by_line?: number | null;
}

export interface ShadowedPropDuplicate {
  key: string;
  effective_line: number;
  effective_value: string;
  shadowed_line: number;
  shadowed_value: string;
  rule: string;
}

export interface PropPreset {
  key: string;
  suggested_value: string;
  description: string;
}

export interface PropFileContent {
  rel_path: string;
  partition: string;
  had_crlf: boolean;
  has_backup: boolean;
  total_lines: number;
  entries: PropEntry[];
  shadowed_duplicates?: ShadowedPropDuplicate[];
  presets: PropPreset[];
}

export interface PropEdit {
  op: "set" | "delete";
  key: string;
  value?: string | null;
}

export interface PropDiffChange {
  key: string;
  old_value: string;
  new_value: string;
}

export interface PropDiff {
  rel_path: string;
  baseline: string;
  added: PropEntry[];
  removed: PropEntry[];
  changed: PropDiffChange[];
  total_changes: number;
  shadowed_duplicates?: ShadowedPropDuplicate[];
}

export interface PropEditResult {
  rel_path: string;
  dry_run: boolean;
  backup_path: string | null;
  diff: PropDiff;
  total_entries: number;
}

export interface FlashableZipConfig {
  zip_name: string;
  partitions: string[];
  rom_name?: string | null;
  version_str?: string | null;
  device_assert?: string | null;
  block_base?: string | null;
  wipe_note: boolean;
  dry_run: boolean;
}

export interface ZipCandidateImage {
  filename: string;
  partition_name: string;
  source_folder: string;
  path: string;
  size_bytes: number;
  kind: string;
  valid: boolean;
  warning: string | null;
}

export interface ZipPlannedEntry {
  archive_path: string;
  source_path: string | null;
  source_folder: string;
  size_bytes: number;
  compression: string;
  permissions: string;
  kind: string | null;
}

export interface FlashableZipResult {
  project: string;
  dry_run: boolean;
  output_zip: string | null;
  sha256_path: string | null;
  sha256: string | null;
  estimated_size_bytes: number;
  planned_entries: ZipPlannedEntry[];
  updater_script: string;
  warnings: string[];
}

export type PortDiffScope = "props" | "permissions" | "hardware_blobs" | "all";

export interface PortDiffFileEntry {
  normalized_path: string;
  base_rel_path: string | null;
  donor_rel_path: string | null;
  status: string;
  base_size: number | null;
  donor_size: number | null;
  base_sha256: string | null;
  donor_sha256: string | null;
}

export interface PortDiffPropEntry {
  normalized_file: string;
  key: string;
  status: string;
  base_value: string | null;
  donor_value: string | null;
}

export interface PortDiffSummary {
  only_in_base: number;
  only_in_donor: number;
  content_changed: number;
  unchanged: number;
  prop_diffs: number;
  prop_only_in_base: number;
  prop_only_in_donor: number;
  prop_value_changed: number;
}

export interface PortDiffReport {
  base_project: string;
  donor_project: string;
  partition: string;
  scope: PortDiffScope;
  normalize_sar: boolean;
  base_sar_detected: boolean;
  donor_sar_detected: boolean;
  summary: PortDiffSummary;
  limit: number;
  truncated: boolean;
  files: PortDiffFileEntry[];
  props: PortDiffPropEntry[];
}

export interface ApkFileInfo {
  rel_path: string;
  filename: string;
  size_bytes: number;
  category: "framework" | "priv-app" | "app" | "jar" | string;
}

export interface ApkToolStatus {
  java_available: boolean;
  java_version: string | null;
  apktool_available: boolean;
  signer_available: boolean;
}

export interface ApkLabWorkspace {
  decoded_dirs: string[];
  out_files: string[];
  signed_files: string[];
  frameworks: string[];
}

export interface ApkActionResult {
  project: string;
  action: string;
  target: string;
  output_path: string | null;
  exit_code: number;
  stdout: string;
  stderr: string;
}

export interface SuperToolStatus {
  lpunpack: boolean;
  lpmake: boolean;
  lpdumps: boolean;
  simg2img: boolean;
  img2simg: boolean;
  missing: string[];
  all_ready: boolean;
}

export interface SuperGroupReport {
  name: string;
  maximum_size: number;
  used_bytes: number;
  free_bytes: number;
}

export interface SuperPartitionReport {
  name: string;
  group_name: string;
  attributes: string;
  size_bytes: number;
  slot_suffix: string | null;
}

export interface SuperInspectionReport {
  source_path: string;
  file_size_bytes: number;
  is_sparse: boolean;
  image_kind: string;
  magic_hex: string;
  super_device_size: number;
  metadata_size: number;
  metadata_slots: number;
  block_size: number;
  alignment: number;
  slot_layout: string;
  slot_index: number;
  groups: SuperGroupReport[];
  partitions: SuperPartitionReport[];
  warnings: string[];
}

export interface SuperUnpackResult {
  project: string;
  output_dir: string;
  metadata_path: string;
  extracted_files: Array<{ name: string; path: string; size_bytes: number }>;
  used_sparse_conversion: boolean;
  metadata: SuperInspectionReport;
}

export interface SparseVerificationReport {
  sparse_path: string;
  sparse_file_bytes: number;
  expected_raw_bytes: number | null;
  header_raw_bytes: number;
  block_size: number;
  total_blocks: number;
  total_chunks: number;
  parsed_chunks: number;
  parsed_output_blocks: number;
  exceeded_4gib: boolean;
  roundtrip_checked: boolean;
  roundtrip_bytes: number | null;
  passed: boolean;
  errors: string[];
}

export interface SuperRepackResult {
  project: string;
  dry_run: boolean;
  sparse: boolean;
  output_image: string | null;
  lpmake_command: string;
  args: string[];
  total_allocated_bytes: number;
  device_size_bytes: number;
  group_usage: SuperGroupReport[];
  sparse_verification?: SparseVerificationReport | null;
}

export interface MagiskOverlayFile {
  archive_path: string;
  content?: string | null;
  source_path?: string | null;
}

export interface MagiskModuleConfig {
  id: string;
  name: string;
  version: string;
  version_code: number;
  author: string;
  description: string;
  customize_sh?: string | null;
  service_sh?: string | null;
  post_fs_data_sh?: string | null;
  system_prop?: string | null;
  replace_dirs: string[];
  overlay_files: MagiskOverlayFile[];
  output_zip_name?: string | null;
  dry_run: boolean;
}

export interface MagiskBundledFile {
  archive_path: string;
  size_bytes: number;
  permissions: string;
}

export interface MagiskBuildResult {
  project: string;
  module_id: string;
  zip_name: string;
  dry_run: boolean;
  output_zip: string | null;
  sha256_path: string | null;
  sha256: string | null;
  size_bytes: number;
  files: MagiskBundledFile[];
  module_prop: string;
}

export type AuditSeverity = "error" | "warn" | "info";
export type AuditCategory =
  | "selinux_props"
  | "init_apex"
  | "camera_xml"
  | "swap_fstab"
  | "size_collision";

export interface AuditFinding {
  severity: AuditSeverity;
  category: AuditCategory;
  message: string;
  path: string | null;
  base_path: string | null;
  donor_path: string | null;
}

export interface RomAuditSummary {
  error_count: number;
  warn_count: number;
  info_count: number;
  boot_safe: boolean;
}

export interface RomAuditReport {
  base_project: string;
  donor_project: string;
  summary: RomAuditSummary;
  errors: AuditFinding[];
  warnings: AuditFinding[];
  info: AuditFinding[];
}

export interface BootHeaderInfo {
  magic: string;
  header_version: string;
  header_version_num: number;
  page_size: number;
  kernel_size: number;
  ramdisk_size: number;
  second_size: number;
  recovery_dtbo_size: number;
  dtb_size: number;
  signature_size: number;
  os_version: string | null;
  os_patch_level: string | null;
  board_name: string | null;
  cmdline: string;
}

export interface KernelConfigGroups {
  swap_ram: Record<string, string>;
  modern_android: Record<string, string>;
  storage: Record<string, string>;
}

export interface IkconfigReport {
  ikconfig_found: boolean;
  kernel_compression: string;
  total_config_keys: number;
  groups: KernelConfigGroups | null;
  note: string | null;
}

export interface RamdiskSummary {
  present: boolean;
  compression: string;
  total_entries: number;
  has_init: boolean;
  has_sepolicy: boolean;
  has_sswap: boolean;
  fstabs: string[];
  highlighted_entries: string[];
  note: string | null;
}

export interface DtbEntry {
  source: string;
  offset: number;
  size_bytes: number;
  fdt_version: number;
}

export interface DtbReport {
  dtb_count: number;
  total_dtb_bytes: number;
  dedicated_section_size: number;
  embedded_in_kernel_count: number;
  dtbs: DtbEntry[];
}

export interface BootKernelReport {
  image_path: string;
  image_size_bytes: number;
  header: BootHeaderInfo;
  ikconfig: IkconfigReport;
  ramdisk: RamdiskSummary;
  dtb: DtbReport;
}

export interface MissingDep {
  binary: string;
  needed: string;
  bitness: string;
  reason: string;
}

export interface BitnessMismatch {
  binary: string;
  needed: string;
  expected_class: string;
  found_class: string;
  found_path: string;
}

export interface AssumedRuntimeDep {
  binary: string;
  needed: string;
  bitness: string;
}

export interface ApexProvidedDep {
  binary: string;
  needed: string;
  bitness: string;
  apex_source: string;
  classification: string;
}

export interface ElfDepsReport {
  target_path: string;
  search_dirs: string[];
  scanned_count: number;
  ok_count: number;
  missing_count: number;
  mismatch_count: number;
  assumed_runtime_count: number;
  apex_provided_count?: number;
  skipped_non_elf: number;
  missing: MissingDep[];
  mismatches: BitnessMismatch[];
  assumed_runtime: AssumedRuntimeDep[];
  apex_provided?: ApexProvidedDep[];
  note: string | null;
}

export interface CategoryCount {
  raw_hits: number;
  unique_groups: number;
}

export interface FaultSummaryCounts {
  avc_denials: CategoryCount;
  fatal_exceptions: CategoryCount;
  native_crashes: CategoryCount;
  linker_errors: CategoryCount;
  anrs: CategoryCount;
  kernel_panics: CategoryCount;
}

export interface AvcDenialEntry {
  count: number;
  scontext: string;
  tcontext: string;
  tclass: string;
  perms: string;
  permissive: boolean | null;
  comm: string | null;
  path_or_name: string | null;
  sample: string | null;
}

export interface FatalExceptionEntry {
  count: number;
  process: string;
  pid: number | null;
  thread: string | null;
  exception_type: string;
  message: string | null;
  top_frames: string[];
  sample: string | null;
}

export interface NativeCrashEntry {
  count: number;
  binary: string;
  signal: string;
  fault_addr: string | null;
  top_frame: string | null;
  sample: string | null;
}

export interface LinkerErrorEntry {
  count: number;
  binary: string;
  missing_ref: string | null;
  reason: string;
  sample: string | null;
}

export interface AnrEntry {
  count: number;
  package: string;
  reason: string | null;
  sample: string | null;
}

export interface KernelPanicEntry {
  count: number;
  kind: string;
  summary: string;
  sample: string | null;
}

export interface FaultLogReport {
  log_path: string;
  file_size_bytes: number;
  total_lines: number;
  max_items: number;
  include_samples: boolean;
  summary_counts: FaultSummaryCounts;
  avc_denials: AvcDenialEntry[];
  fatal_exceptions: FatalExceptionEntry[];
  native_crashes: NativeCrashEntry[];
  linker_errors: LinkerErrorEntry[];
  anrs: AnrEntry[];
  kernel_panics: KernelPanicEntry[];
}

// =============================================================================
// v1.3.0: Offline Crash/Bootloop Log Analyzer & Pre-Flash Port Health Audit
// =============================================================================

export type LogKind = "logcat" | "dmesg" | "last_kmsg" | "pstore" | "mixed" | "unknown";

export interface FileContextMatch {
  file: string;
  line: number;
  content: string;
}

export interface AvcDenialSummary {
  scontext: string;
  tcontext: string;
  tclass: string;
  perms: string[];
  count: number;
  first_line: number;
  last_line: number;
  comm: string | null;
  name: string | null;
  path: string | null;
  dev: string | null;
  permissive: boolean | null;
  sample_line: string;
  candidate_cil_rule: string;
  matched_file_contexts: FileContextMatch[];
}

export interface LinkerIssue {
  line: number;
  kind: string;
  binary: string | null;
  missing_ref: string | null;
  detail: string;
  count: number;
  first_line: number;
  last_line: number;
}

export interface RuntimeCrashIssue {
  line: number;
  kind: string;
  process: string | null;
  signal_or_exception: string;
  detail: string;
  count: number;
  first_line: number;
  last_line: number;
}

export interface BootMountPanicIssue {
  line: number;
  kind: string;
  detail: string;
  count: number;
  first_line: number;
  last_line: number;
}

export interface CilPreviewCandidate {
  title: string;
  preview_only: boolean;
  rule: string;
  explanation: string;
  hit_count: number;
}

export interface LogAnalysisCounts {
  avc_raw_hits: number;
  avc_unique: number;
  linker_raw_hits: number;
  linker_unique: number;
  runtime_raw_hits: number;
  runtime_unique: number;
  boot_panic_raw_hits: number;
  boot_panic_unique: number;
}

export interface BootLogAnalysisReport {
  source: string;
  detected_kind: LogKind;
  total_lines_scanned: number;
  truncated: boolean;
  counts: LogAnalysisCounts;
  avc_denials: AvcDenialSummary[];
  linker_errors: LinkerIssue[];
  runtime_crashes: RuntimeCrashIssue[];
  boot_mount_panics: BootMountPanicIssue[];
  cil_preview_candidates: CilPreviewCandidate[];
  preview_notice: string;
}

export type HealthSeverity = "CRITICAL" | "WARNING" | "PASS" | "SKIP";
export type PortHealthVerdict = "CRITICAL_BOOTLOOP_RISK" | "WARNING" | "PASS";

export interface PortHealthCounts {
  critical: number;
  warning: number;
  pass: number;
  skipped: number;
}

export interface PortHealthFinding {
  check_id: string;
  category: string;
  severity: HealthSeverity;
  summary: string;
  target_path: string | null;
  remediation: string;
}

export interface PortHealthReport {
  project_slug: string;
  verdict: PortHealthVerdict;
  counts: PortHealthCounts;
  findings: PortHealthFinding[];
  generated_at: string;
}

// =============================================================================
// v1.4.0: APEX/.capex Inspector & Flattener + ELF/VNDK Dependency Auditor
// =============================================================================

export type ApexFormat = "apex" | "capex";

export interface ApexModuleInfo {
  path: string;
  partition: string | null;
  filename: string;
  name: string;
  version: number;
  format: ApexFormat;
  compressed: boolean;
  payload_fs: string;
  has_manifest_pb: boolean;
  has_manifest_json: boolean;
  has_pubkey: boolean;
  has_android_manifest: boolean;
  container_size_bytes: number;
  payload_size_bytes: number;
  entries_count: number;
  parse_error: string | null;
}

export interface ApexScanReport {
  target_path: string;
  total_modules: number;
  apex_count: number;
  capex_count: number;
  error_count: number;
  modules: ApexModuleInfo[];
}

export interface ApexExtractResult {
  source_path: string;
  module_name: string;
  version: number;
  format: ApexFormat;
  output_dir: string;
  index_json_path: string;
  payload_img_path: string | null;
  payload_fs: string;
  extracted_files: string[];
  total_extracted_bytes: number;
  payload_unpack_note: string;
}

export type ElfAuditSeverity = "CRITICAL" | "WARNING";

export interface ElfAuditFinding {
  severity: ElfAuditSeverity;
  kind: string;
  binary_path: string;
  binary_partition: string;
  binary_abi: string;
  dependency: string;
  detail: string;
  remediation: string;
}

export interface ElfAuditCounts {
  scanned_binaries: number;
  indexed_libraries_32: number;
  indexed_libraries_64: number;
  critical_missing_so: number;
  critical_abi_mismatch: number;
  warning_vndk_boundary: number;
  warning_other: number;
  truncated: boolean;
}

export interface ElfAuditReport {
  workspace_root: string;
  linker_config_files: string[];
  allowlisted_llndk_count: number;
  counts: ElfAuditCounts;
  findings: ElfAuditFinding[];
}

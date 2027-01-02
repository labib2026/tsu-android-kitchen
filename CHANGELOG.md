# Changelog

All notable changes to **TSU Android Kitchen** are documented in this file.

## [1.4.0] - 2027-01-02

### Added
- **Pure-Rust APEX & `.capex` Module Handling (`crates/tsu-core/src/apex.rs`):** Scans `apex/` across extracted partitions (`system`, `system_ext`, `product`, `vendor`), decodes `apex_manifest.pb` (`name` + `version`) via minimal protobuf wire decoding with `apex_manifest.json` fallback, detects payload FS magic (`ext4`/`erofs`/`f2fs`/`sparse`), and extracts/flattens `.capex` (`original_apex`) safely into `projects/<slug>/work/apex_extracted/<module_name>/` with `apex_index.json`, Zip-Slip/symlink blocking, and streaming byte caps (`512 MiB`/entry, `1 GiB`/total).
- **Pure-Rust ELF32/ELF64 & VNDK Dependency Auditor (`crates/tsu-core/src/elf_audit.rs`):** Parses LE/BE headers and `PT_DYNAMIC`/`SHT_DYNAMIC` (including stripped binaries resolved via `PT_LOAD` vaddr-to-offset), extracts `DT_NEEDED`/`DT_SONAME`/`DT_RUNPATH`/`DT_RPATH` and bounded `.dynsym` `UND` counts, indexes `.so` libs across partitions + `apex_extracted/` by ABI (`lib` vs `lib64`), parses `linker.config.txt` / `ld.config.*.txt` / `public.libraries*.txt` / `llndk.libraries*.txt` / `vndk*.libraries*.txt` + minimal 9-lib Bionic fallback, and flags `CRITICAL` missing `.so` & 32/64-bit ABI mismatches and `WARNING` VNDK boundary references.
- **Port Health & UI integration (`port_health.rs`, `PortHealthTab.tsx`):** Added `apex_modules` and `elf_vndk_deps` checks to Pre-Flash Port Health (`SKIP` fallback, clean display paths) plus **APEX / `.capex`** and **ELF / VNDK Audit** sub-views inside **Port Health & Logs**.
- **3 new audited MCP tools (43 total):** `tsu_inspect_apex` (`read_only: true`), `tsu_extract_apex` (`read_only: false`), and `tsu_audit_elf_deps` (`read_only: true`).
- **Version bumped to `1.4.0`** across `Cargo.toml`, `Cargo.lock`, `package.json`, `src-tauri/tauri.conf.json`, and PE `ProductVersion=1.4.0` on both `tsu-android-kitchen.exe` and `tsu-mcp.exe`.
- **Test coverage expanded to 112 unit/smoke tests** (`0` failures, `0` warnings).

## [1.3.1] - 2027-01-01

### Added
- **Google Platform-Tools `make_f2fs.exe` alias support (`f2fs.rs`):** `resolve_mkfs_f2fs_binary` accepts `make_f2fs.exe` alongside `mkfs.f2fs.exe` (preferring `mkfs.f2fs.exe` when both exist), surfaces the resolved binary in `F2fsToolStatus.mkfs_f2fs_binary`, and cleans Windows display paths.
- **Dismissible F2FS warning banner (`PartitionsTab.tsx`):** Added close/hide (`X`) toggle persisted in `localStorage` (`tsu.f2fsBannerDismissed`) until clicking **Re-scan bin/**.
- **Portable Windows F2FS bundle (Release ZIP):** Ships official Google Platform-Tools `37.0.3` `make_f2fs.exe` and MSYS2-compiled upstream `f2fs-tools v1.16.0` (`sload.f2fs.exe`, `fsck.f2fs.exe`, `dump.f2fs.exe` + `msys-2.0.dll`, `msys-lz4-1.dll`) with zero `adb.exe`/`fastboot.exe`.
- **Test coverage expanded to 107 unit/smoke tests** (`0` failures, `0` warnings).

## [1.3.0] - 2027-01-01

### Added
- **Offline Crash & Bootloop Log Analyzer (`crates/tsu-core/src/log_analyzer.rs`):** Bounded (`MAX_SCAN_LINES = 200_000`, `MAX_LINE_BYTES = 16 KiB`) UTF-8-lossy streaming parser detecting `pstore` (`console-ramoops*`), `last_kmsg`, `logcat`, `dmesg`, and `mixed` logs. Extracts and deduplicates `avc: denied`, linker/`.so` errors, `FATAL EXCEPTION`/SIGSEGV/Tombstone/ANR/Watchdog crashes, and mount/`init`/AVB/dm-verity/kernel panics, with preview-only `.cil` `allow` rules and workspace `file_contexts` matches.
- **Pre-Flash Port Health Audit Pipeline (`crates/tsu-core/src/port_health.rs`):** Chains VINTF, static SELinux (`checkfc`), critical `build.prop` keys (`ro.treble.enabled`, `ro.vndk.version`, `ro.product.first_api_level`, `ro.crypto.state`), boot/`fstab.*`, F2FS superblocks, and `super.img` group capacity into a severity-ranked `PortHealthReport` (`CRITICAL_BOOTLOOP_RISK` / `WARNING` / `PASS`) with `SKIP` transparency and clean display paths.
- **2 new read-only MCP tools (40 total):** `tsu_analyze_boot_log` and `tsu_run_port_health_audit` (both logged with `read_only: true` in `.tsu_mcp_audit.jsonl`).
- **Port Health & Logs tab (`PortHealthTab.tsx`):** One-click audit dashboard, severity filter cards, expandable remediation rows, drag-drop/browse/paste log analyzer, filter chips, and copyable `.cil` preview rules.

## [1.2.0] - 2026-12-31

### Added
- **Pure-Rust `boot` / `init_boot` / `vendor_boot` / `dtbo` engine (`crates/tsu-core/src/boot_repack.rs`):** Full offline `ANDROID!` v0–v4 (`boot`/`init_boot`) and `VNDRBOOT` v3–v4 (v4 `vendor_ramdisk_table` fragments + `bootconfig`) unpack/repack, separate v4 GKI `boot_signature` vs. 64-byte `AVBf` footer handling, FDT (`0xD00DFEED`) / DTBO (`0xD7B7AB1E`) splitting, `lz4_legacy`/`lz4_frame`/`gzip`/`xz`/raw CPIO codec support, Windows-safe `newc`/`crc` CPIO with `ramdisk_manifest.json`, preview-first `fstab.*` patcher, and LF-normalized `.rc` injector.
- **6 new audited MCP tools (38 total):** `tsu_unpack_boot`, `tsu_repack_boot`, `tsu_preview_boot_fstab`, `tsu_patch_boot_fstab`, `tsu_inject_boot_rc`, `tsu_extract_dtb`.
- **Upgraded Boot Lab UI (`BootLabTab.tsx`):** Header & Repack, v4 fragment selector, Ramdisk Tree, `fstab.*` Patcher with inline side-by-side diff, and `.rc` Injector.
- **Polish:** Myers/patience diff fallback for large `.cil` files (`diff_engine.rs`), `clean_display_path` stripping `\\?\` prefixes, and Windows-gated `crates/tsu-mcp/build.rs` embedding PE `ProductVersion` on `tsu-mcp.exe`.

## [1.1.0] - 2026-12-31

### Added
- **Pure-Rust F2FS detection & superblock parser (`crates/tsu-core/src/f2fs.rs`):** Detects raw and sparse-wrapped F2FS images (`0xF2F52010` at offset `1024`), parsing `log_blocksize`, `block_count`, UTF-16LE `volume_name`, `uuid`, `cp_payload`, and feature flags (`ro`, `compression`, `verity`, `encrypt`, `casefold`).
- **F2FS unpack/repack adapter & sandbox guards:** Explicit `OsString` argv wrappers for `mkfs.f2fs.exe`, `sload.f2fs.exe`, `dump.f2fs.exe`, and `fsck.f2fs.exe` (no shell interpolation), `F2FS_FEATURE_RO` & sparse output support, strict `..`/symlink workspace sandboxing, actionable missing-`bin/` errors, and NTSTATUS DLL-missing diagnostics (`0xC0000135` / `0xC000007B`).
- **MCP Activity & Audit Log (`crates/tsu-core/src/mcp_audit.rs` + `McpAuditDrawer.tsx`):** `O_APPEND` JSONL audit logging on every `tsu-mcp.exe` tool call with a bounded 200-entry tail reader and collapsible live GUI drawer.
- **v1.1.0 Desktop GUI Upgrade:**
  - `F2FS` / `SPARSE · F2FS` badges, feature-flag chips (`RO`, `Compress`, `Verity`, `Encrypt`, `Casefold`), superblock inspector, and non-blocking missing-`bin/` banner in **Partitions & Meta**.
  - Interactive horizontal **Super Partition & Slot Layout Map** bar chart with byte/MiB hover tooltips and click-to-select segments in **Super (Dynamic)**.
  - **Side-by-Side Diff Viewer** for `build.prop`, VINTF `manifest.xml`, `file_contexts`, and `plat_sepolicy.cil` in **Compare / Diff**.
  - **Interactive SELinux Rule Builder** running `checkfc.exe` / `checkpolicy.exe` with copyable `.cil` and `file_contexts` fix previews.
- **Version bumped to `1.1.0`** across `Cargo.toml`, `Cargo.lock`, `package.json`, `src-tauri/tauri.conf.json`, and the GUI header/footer.
- **Test coverage expanded to 92 unit/smoke tests** (`0` failures, `0` warnings).

## [1.0.0] - 2026-12-30

### Added
- **Portable path resolution:** Replaced hardcoded `D:\` / `E:\` runtime constants with `TSU_BIN_DIR`, `TSU_PROJECTS_DIR`, `TSU_BACKUP_ROOT`, and exe-relative fallbacks (`<exe_dir>\bin`, `<exe_dir>\projects`); clean startup on machines without an `E:\` drive.
- **Pure-Rust leading sparse slice decoder (`super_img.rs`):** Decodes the leading 4 MiB LP metadata slice from sparse `super.img` files in `< 0.5s` so `inspect_super` works on 8–11 GiB sparse Android 16 images without unsparsing the whole file.
- **Portable `README.md`, `CHANGELOG.md`, and MIT `LICENSE`:** Added universal `stdio` MCP configuration snippet and portable release packaging.
- **Test coverage expanded to 82 unit/smoke tests** (`0` failures, `0` compiler warnings).

### Fixed
- **`super_img.rs` (`unpack_super`):** Switched `lpunpack.exe` slot flag from `-S <slot>` (rejected with exit 64 by Rprop `lpunpack.exe`) to `--slot=<slot>`.
- **`super_img.rs` (`inspect_super`):** Added Rprop JSON string-number/extents parsing and explicit error handling when `lpdumps.exe --json` returns empty `{}`.
- **`vintf_check.rs` (Android 16):** Supported Stable-C native HAL `<fqname>@5.0/mediatek</fqname>` without `::`, and implemented Android 16 `compatibility-matrix version="9.0"` `optional=true` default for framework matrices while preserving strict requiredness on Android 10–14 (`version < 9.0`) and `type="device"` matrices.
- **`apk_lab.rs`:** Added ZIP data-descriptor (`bit 3` / zeroed local header sizes) Central Directory DEX 4-byte alignment verification test coverage.

## [0.9.2] - 2026-12-30

### Fixed
- **`twrp_import.rs`:** Added PAX `RHT.security.selinux` (TWRP 3.7.0) and `LIBARCHIVE.xattr.security.selinux` xattr parsing alongside `SCHILY.xattr.security.selinux`, trimming trailing NUL bytes cleanly into `<part>_file_contexts` and `chcon -h` commands.
- **`twrp_import.rs`:** Named generated recovery symlink scripts per partition (`<part>_fix_symlinks.sh`) so importing multiple partitions preserves every script.
- Completed read-only portability audit ahead of `v1.0.0`.

## [0.9.1] - 2026-12-30

### Added
- **Native Rust TWRP `.ext4.win*` importer (`twrp_import.rs` + `import_twrp_backup` MCP tool):** Zero-dep streaming reader supporting both independent TWRP split archives and byte-split tar streams, `.sha2` integrity checks, virtualized POSIX metadata capture (`fs_config`, `file_contexts`, `<part>_symlinks.json`, `fix_symlinks.sh` without Admin rights), NTFS case-collision tracking, and strict refusal of `data*` partitions.

### Fixed
- **`vintf_check.rs`:** Fixed `<hal override="true">` empty disable tags emitting false `provides [(none)]` errors, added AOSP `level >= target-level` multi-FCM upgrade merging, and deduplicated `<version>` + `<fqname>` version lists.
- **`selinux_verify.rs`:** Auto-split `checkfc.exe -s` calls across `servicemanager`, `vndservicemanager`, and `hwservicemanager` binder namespaces.
- **`zip_builder.rs` & `BuildZipTab.tsx`:** Replaced stale `v0.4.0` strings with `CARGO_PKG_VERSION` / `package.json` version and normalized `source_path` separators to `/`.

## [0.9.0] - 2026-12-30

### Added
- **Native static Windows SELinux toolchain (`bin\`):** Ported standalone static UCRT64 `secilc.exe`, `checkfc.exe`, `checkpolicy.exe`, and `xz.exe` (`23/23` manifest binaries OK).
- **MCP SELinux & VINTF tools:** Added `compile_cil_policy`, `validate_selinux_contexts`, `run_checkpolicy`, and native Rust bidirectional `check_vintf`.
- Verified end-to-end against real Samsung Android 10 One UI 2.0 split TWRP backup (`1,103,632` B `sepolicy` semantic identity with stock `precompiled_sepolicy`).

## [0.8.7] - 2026-12-29

### Added
- Pure-Rust `> 4 GiB` Android sparse structural & `simg2img` round-trip verifier, GKI v0–v4 `boot`/`init_boot`/`vendor_boot` IKCONFIG inspector, `compare_donor_base` 5-check pre-pack compatibility gate, `check_elf_deps` ELF32/ELF64 dependency checker, `parse_fault_log`, `apk_lab` DEX 4-byte alignment repair + companion pruning, `build_magisk_module`, and pure-ZIP32 `tsu_build_flashable_zip`.

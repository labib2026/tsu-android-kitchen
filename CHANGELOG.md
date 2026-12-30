# Changelog

All notable changes to **TSU Android Kitchen** are documented in this file.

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

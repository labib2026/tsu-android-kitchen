# TSU Android Kitchen `v1.2.0`

Clean-room, native Windows 11 Android ROM kitchen & MCP server built in **Rust + Tauri v2** — **zero WSL, zero Python runtime, zero MSYS2 runtime DLLs**. Offline-only, with strict read-only safety locks.

## Key Highlights

- **Static Windows SELinux Suite:** Bundled native static `secilc.exe` (Android `-m -M true -G -N -c 30` CIL compiler), `checkfc.exe` (with automatic `servicemanager` / `vndservicemanager` / `hwservicemanager` namespace splitting), and `checkpolicy.exe` (`-M -b -C` binary policy decompiler).
- **Native Rust VINTF Verifier (`check_vintf`):** Zero-dependency Android 10–16 VINTF checker supporting AIDL/HIDL/Stable-C native `<fqname>` (`@5.0/mediatek`), `<hal override="true">` disables, multi-level FCM `level >= target-level` upgrade merging, and Android 16 schema `version="9.0"` `optional` defaults.
- **>4 GiB Dynamic `super.img` & Sparse Support:** Pure-Rust leading 4 MiB sparse LP metadata slice decoder (inspects 10 GiB sparse `super.img` in `< 0.5s` without unsparsing), `> 4 GiB` sparse structural/round-trip verifier, selective `lpunpack --slot=<N>`, and group-bounded offline `lpmake`.
- **Multi-OEM Firmware & Legacy TWRP Support:** Streaming Samsung Odin `.tar.md5` (MD5 + LZ4 auto-decompress), OTA `payload.bin`, EROFS/EXT4 unpack/repack, `AVB0` `vbmeta` inspector & copy-only patcher, GKI v0–v4 `boot`/`init_boot`/`vendor_boot` IKCONFIG inspector, `classes*.dex` 4-byte ZIP Central Directory alignment checker/fixer, and native Rust TWRP split `.ext4.win000..` importer with virtualized POSIX metadata (`fs_config`, `file_contexts` from PAX `RHT.security.selinux`/`SCHILY.xattr.security.selinux`, `<part>_symlinks.json`, and `<part>_fix_symlinks.sh` — no Windows Admin symlinks required).
- **Pure-Rust F2FS Detection & Read/Write Adapter (`f2fs.rs`):** Zero-dependency magic detection (`0xF2F52010` at offset `1024`, including sparse-wrapped images) and superblock metadata parsing (`log_blocksize`, `block_count`, `volume_name`, `uuid`, `cp_payload`, and `RO`/`Compress`/`Verity`/`Encrypt`/`Casefold` flags), plus sandboxed `mkfs.f2fs.exe` / `sload.f2fs.exe` / `dump.f2fs.exe` / `fsck.f2fs.exe` wrappers with actionable missing-`bin/` and runtime DLL diagnostics.
- **Pure-Rust `boot` / `init_boot` / `vendor_boot` / `dtbo` Engine (`boot_repack.rs`):** Full offline `ANDROID!` v0–v4 (`boot` + `init_boot`) and `VNDRBOOT` v3–v4 (v4 `vendor_ramdisk_table` fragments + `bootconfig`) unpack/repack, separate v4 GKI `boot_signature` vs. 64-byte `AVBf` footer handling (`strip` / `preserve`), FDT (`0xD00DFEED`) / DTBO (`0xD7B7AB1E`) extraction, `lz4_legacy` / `lz4_frame` / `gzip` / `xz` / raw CPIO codec detection & round-trip, Windows-safe `newc`/`crc` CPIO with `ramdisk_manifest.json` (virtualized symlinks & device nodes), preview-first `fstab.*` encryption/AVB patcher, and LF-normalized `.rc` script injector.
- **v1.2.0 Desktop GUI & Polish:** Upgraded **Boot Lab** (`Header & Repack`, v4 fragment table selector, `Ramdisk Tree`, `fstab.*` Patcher with inline side-by-side diff, `Inject .rc`), Myers/patience diff alignment for large `.cil` files, clean Windows display paths (`\\?\` stripped), and PE `ProductVersion=1.2.0` on both `tsu-android-kitchen.exe` and `tsu-mcp.exe`.
- **v1.1.0 Desktop GUI Features:** Interactive horizontal **`super.img` Slot A/B & group layout bar chart** (byte/MiB hover tooltips, click-to-select), **Side-by-Side Diff Viewer** (`build.prop`, VINTF `manifest.xml`, `file_contexts`, `plat_sepolicy.cil`), **Interactive SELinux Rule Builder** (`checkfc` / `checkpolicy` with copyable `.cil` & `file_contexts` fix previews), and a collapsible live **MCP Activity & Audit Log Drawer** (bounded 200-entry `O_APPEND` JSONL feed).
- **38 Sandboxed MCP Tools (`tsu-mcp.exe`):** Official `rmcp` v3 stdio server for AI-assisted ROM auditing, diffing, SELinux/VINTF checks, F2FS & `boot`/`init_boot`/`vendor_boot` unpack/repack, `fstab.*` patching, `.rc` injection, and DTB/DTBO extraction — every call logged to the live audit drawer.

## Screenshots

| Projects & Source (`v1.1.0`) | Super (Dynamic) Layout Map |
| :---: | :---: |
| ![Projects & Source overview](docs/screenshots/projects-overview.png) | ![Interactive super.img Slot A/B and group layout map](docs/screenshots/super-layout-map.png) |

| Visual Tree — `super.img` Map | Visual Tree — Boot / Kernel `IKCONFIG` |
| :---: | :---: |
| ![Visual Tree super.img partition breakdown](docs/screenshots/visual-tree-super.png) | ![Visual Tree ANDROID! v4 header and IKCONFIG kernel flags](docs/screenshots/visual-tree-boot-ikconfig.png) |

## Quick Start (Portable Release ZIP)

1. Download and extract **`TSU-Android-Kitchen-v1.2.0-win64.zip`** anywhere on Windows 11 (no hardcoded drive letters required):
   ```text
   TSU-Android-Kitchen-v1.2.0-win64/
   ├── tsu-android-kitchen.exe   # Tauri v2 desktop UI
   ├── tsu-mcp.exe               # Native Rust stdio MCP server (38 tools)
   ├── bin/                      # Bundled native binaries (23/23 verified)
   ├── README.md
   ├── CHANGELOG.md
   └── LICENSE
   ```
2. Run **`tsu-android-kitchen.exe`** for the desktop UI, or wire **`tsu-mcp.exe`** into your MCP client below.

## Universal MCP Configuration (`stdio`)

Works with **Antigravity**, **Claude Desktop**, **Cursor**, and **VS Code**:

```json
{
  "mcpServers": {
    "tsu-android-kitchen": {
      "command": "C:\\Path\\To\\TSU-Android-Kitchen-v1.2.0-win64\\tsu-mcp.exe",
      "args": [],
      "env": {
        "TSU_PROJECTS_DIR": "C:\\Path\\To\\TSU-Android-Kitchen-v1.2.0-win64\\projects",
        "TSU_BACKUP_ROOT": "C:\\Path\\To\\Your\\ROM-Backups"
      }
    }
  }
}
```

### Optional Environment Variables

| Variable | Default Resolution | Purpose |
|---|---|---|
| `TSU_BIN_DIR` | `<exe_dir>\bin` -> `<exe_dir>\resources\bin` -> ancestor `bin\` -> `.\bin` | Bundled native binaries + `manifest.json` |
| `TSU_PROJECTS_DIR` | `<exe_dir>\projects` (created only when creating a project) | Sandboxed read/write project workspace |
| `TSU_BACKUP_ROOT` | Optional (`None` if unset) | Additional **strictly read-only** ROM backup directory |

## Safety Model

- **`stock/` immutable:** Imported stock images are SHA-256 recorded and marked read-only.
- **Backup root strictly read-only:** All write/patch/delete operations refuse `stock/` and `TSU_BACKUP_ROOT`.
- **Offline-only:** Zero `adb`, `fastboot`, or arbitrary shell execution tools exist.
- **Personal data blocked:** `import_twrp_backup` strictly refuses `data*` (`data.ext4.win*`) partitions.

## Building from Source

Prerequisites: Windows 11 x64, Rust (`stable-x86_64-pc-windows-msvc`), Node.js, and MSVC Build Tools.

```powershell
npm install
cargo test --workspace
cargo build --release -p tsu-mcp
npm run tauri build -- --no-bundle
```

Place the bundled native tools inside `bin/` next to the built executables (or download them from the GitHub Release ZIP).

## License

[MIT](LICENSE)

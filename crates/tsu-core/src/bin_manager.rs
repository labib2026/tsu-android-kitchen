use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::sync::{mpsc, watch};

use crate::error::{TsuError, TsuResult};

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Resolves the `bin/` directory portably without hardcoded drive letters:
/// 1. `TSU_BIN_DIR` environment variable (when set and existing)
/// 2. `<exe_dir>\bin` or `<exe_dir>\resources\bin` (portable / Tauri release layout)
/// 3. Ancestor `<ancestor>\bin` within 5 parent directories (covers `dist_bin\`, `target\release\`, `cargo test`)
/// 4. `./bin` relative to current working directory
/// 5. Final fallback: `<exe_dir>\bin` (or `./bin`)
pub fn resolve_bin_dir_from(exe_dir: Option<&Path>, env_override: Option<&str>) -> PathBuf {
    if let Some(raw) = env_override.map(str::trim).filter(|s| !s.is_empty()) {
        let p = PathBuf::from(raw);
        if p.is_dir() {
            return p;
        }
    }

    if let Some(dir) = exe_dir {
        let direct = [
            dir.join("bin"),
            dir.join("resources").join("bin"),
            dir.join("_up_").join("bin"),
        ];
        for c in &direct {
            if c.join("manifest.json").is_file() || c.is_dir() {
                return c.clone();
            }
        }
        if dir.join("manifest.json").is_file() {
            return dir.to_path_buf();
        }
        // Walk up ancestors (e.g., dist_bin/, target/release/, target/debug/build/.../out/)
        let mut cur = dir.parent();
        for _ in 0..5 {
            let Some(anc) = cur else { break };
            let candidate = anc.join("bin");
            if candidate.join("manifest.json").is_file() {
                return candidate;
            }
            cur = anc.parent();
        }
    }

    let cwd_bin = PathBuf::from("bin");
    if cwd_bin.is_dir() {
        return cwd_bin;
    }

    exe_dir
        .map(|d| d.join("bin"))
        .unwrap_or_else(|| PathBuf::from("bin"))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogLine {
    pub stream: String,
    pub line: String,
    pub timestamp: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestSummary {
    pub total_entries: usize,
    pub ok_count: usize,
    pub required_ok: usize,
    pub required_total: usize,
    pub required_failed: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestBinary {
    pub name: String,
    pub required: bool,
    pub source_url: Option<String>,
    pub path: Option<String>,
    pub sha256: Option<String>,
    pub detected_version: Option<String>,
    pub exit_code: Option<i32>,
    pub status: String,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeDll {
    pub name: String,
    pub sha256: String,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OptionalExternalVerifier {
    pub name: String,
    pub status: String,
    pub scope: String,
    pub note: String,
}

pub fn default_optional_external_verifiers() -> Vec<OptionalExternalVerifier> {
    vec![OptionalExternalVerifier {
        name: "avbtool".to_string(),
        status: "NOT_BUNDLED".to_string(),
        scope: "AOSP Python AVB hashtree/signing tool".to_string(),
        note: "not bundled — native Rust AVB0 vbmeta inspector & copy-only patcher active"
            .to_string(),
    }]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolManifest {
    pub schema_version: u32,
    pub generated_at: String,
    pub bin_dir: String,
    pub backup_dir: String,
    pub summary: ManifestSummary,
    #[serde(default)]
    pub prerequisites: serde_json::Value,
    #[serde(default)]
    pub runtime_dlls: Vec<RuntimeDll>,
    pub binaries: Vec<ManifestBinary>,
    #[serde(default = "default_optional_external_verifiers")]
    pub optional_external_verifiers: Vec<OptionalExternalVerifier>,
}

#[derive(Debug, Clone)]
pub struct BinManager {
    bin_dir: PathBuf,
}

impl BinManager {
    pub fn new(bin_dir: PathBuf) -> Self {
        Self { bin_dir }
    }

    pub fn bin_dir(&self) -> &Path {
        &self.bin_dir
    }

    pub fn discover() -> Self {
        let env_dir = std::env::var("TSU_BIN_DIR").ok();
        let exe_path = std::env::current_exe().ok();
        let exe_dir = exe_path.as_deref().and_then(|p| p.parent());
        Self {
            bin_dir: resolve_bin_dir_from(exe_dir, env_dir.as_deref()),
        }
    }

    pub fn resolve_binary(&self, name: &str) -> TsuResult<PathBuf> {
        let local = self.bin_dir.join(name);
        if local.is_file() {
            return Ok(local);
        }
        #[cfg(windows)]
        if !name.to_ascii_lowercase().ends_with(".exe") {
            let with_exe = self.bin_dir.join(format!("{name}.exe"));
            if with_exe.is_file() {
                return Ok(with_exe);
            }
        }
        Err(TsuError::BinaryNotFound(format!(
            "{name} (searched {})",
            self.bin_dir.display()
        )))
    }

    pub fn has_binary(&self, name: &str) -> bool {
        self.resolve_binary(name).is_ok()
    }

    pub fn load_manifest(&self) -> TsuResult<ToolManifest> {
        let manifest_path = self.bin_dir.join("manifest.json");
        if manifest_path.is_file() {
            let raw = std::fs::read_to_string(&manifest_path)?;
            let trimmed = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
            let manifest: ToolManifest = serde_json::from_str(trimmed)?;
            return Ok(manifest);
        }
        Ok(self.scan_live_manifest())
    }

    fn scan_live_manifest(&self) -> ToolManifest {
        let known: &[(&str, bool)] = &[
            ("payload-dumper-go.exe", true),
            ("extract.erofs.exe", true),
            ("mkfs.erofs.exe", true),
            ("lpunpack.exe", true),
            ("lpmake.exe", true),
            ("simg2img.exe", true),
            ("ext2simg.exe", true),
            ("magiskboot.exe", true),
            ("dump.erofs.exe", false),
            ("fsck.erofs.exe", false),
            ("img2simg.exe", false),
            ("lpdumps.exe", false),
            ("mkfs.ext4.exe", false),
            ("e2fsck.exe", false),
            ("xz.exe", false),
            ("secilc.exe", false),
            ("checkfc.exe", false),
            ("checkpolicy.exe", false),
        ];

        let mut binaries = Vec::new();
        let mut ok_count = 0;
        let mut required_ok = 0;
        let mut required_total = 0;
        let mut required_failed = 0;

        for (name, required) in known {
            if *required {
                required_total += 1;
            }
            let p = self.bin_dir.join(name);
            if p.is_file() {
                ok_count += 1;
                if *required {
                    required_ok += 1;
                }
                binaries.push(ManifestBinary {
                    name: (*name).to_string(),
                    required: *required,
                    source_url: None,
                    path: Some(p.display().to_string()),
                    sha256: None,
                    detected_version: None,
                    exit_code: None,
                    status: "OK".to_string(),
                    note: Some("Detected via live scan (manifest.json absent)".to_string()),
                });
            } else {
                if *required {
                    required_failed += 1;
                }
                binaries.push(ManifestBinary {
                    name: (*name).to_string(),
                    required: *required,
                    source_url: None,
                    path: None,
                    sha256: None,
                    detected_version: None,
                    exit_code: None,
                    status: if *required {
                        "MISSING_REQUIRED".to_string()
                    } else {
                        "MISSING_OPTIONAL".to_string()
                    },
                    note: if !*required {
                        Some("external binary required".to_string())
                    } else {
                        None
                    },
                });
            }
        }

        ToolManifest {
            schema_version: 1,
            generated_at: Utc::now().to_rfc3339(),
            bin_dir: self.bin_dir.display().to_string(),
            backup_dir: crate::project_manager::resolve_backup_root()
                .map(|p| p.display().to_string())
                .unwrap_or_default(),
            summary: ManifestSummary {
                total_entries: binaries.len(),
                ok_count,
                required_ok,
                required_total,
                required_failed,
            },
            prerequisites: serde_json::json!({}),
            runtime_dlls: Vec::new(),
            binaries,
            optional_external_verifiers: default_optional_external_verifiers(),
        }
    }

    pub async fn run_command(
        &self,
        binary: &str,
        args: &[OsString],
        cwd: Option<&Path>,
        log_tx: Option<mpsc::UnboundedSender<LogLine>>,
        mut cancel: Option<watch::Receiver<bool>>,
    ) -> TsuResult<CommandOutput> {
        let exe = self.resolve_binary(binary)?;
        if let Some(rx) = &cancel {
            if *rx.borrow() {
                return Err(TsuError::Cancelled);
            }
        }

        let mut cmd = Command::new(&exe);
        cmd.args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .stdin(Stdio::null());

        if let Some(dir) = cwd {
            cmd.current_dir(dir);
        }

        #[cfg(windows)]
        {
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        if let Some(tx) = &log_tx {
            let args_display = args
                .iter()
                .map(|a| a.to_string_lossy().to_string())
                .collect::<Vec<_>>()
                .join(" ");
            let _ = tx.send(LogLine {
                stream: "cmd".to_string(),
                line: format!("$ {} {}", exe.display(), args_display),
                timestamp: Utc::now().to_rfc3339(),
            });
        }

        let mut child = cmd.spawn()?;
        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();

        let tx_out = log_tx.clone();
        let out_handle = tokio::spawn(async move {
            let mut buf = String::new();
            if let Some(pipe) = stdout_pipe {
                let mut lines = BufReader::new(pipe).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    if let Some(tx) = &tx_out {
                        let _ = tx.send(LogLine {
                            stream: "stdout".to_string(),
                            line: line.clone(),
                            timestamp: Utc::now().to_rfc3339(),
                        });
                    }
                    buf.push_str(&line);
                    buf.push('\n');
                }
            }
            buf
        });

        let tx_err = log_tx.clone();
        let err_handle = tokio::spawn(async move {
            let mut buf = String::new();
            if let Some(pipe) = stderr_pipe {
                let mut lines = BufReader::new(pipe).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    if let Some(tx) = &tx_err {
                        let _ = tx.send(LogLine {
                            stream: "stderr".to_string(),
                            line: line.clone(),
                            timestamp: Utc::now().to_rfc3339(),
                        });
                    }
                    buf.push_str(&line);
                    buf.push('\n');
                }
            }
            buf
        });

        let status = match cancel.as_mut() {
            Some(rx) => {
                tokio::select! {
                    res = child.wait() => res?,
                    _ = async {
                        loop {
                            if *rx.borrow() {
                                break;
                            }
                            if rx.changed().await.is_err() {
                                std::future::pending::<()>().await;
                            }
                        }
                    } => {
                        let _ = child.kill().await;
                        let _ = out_handle.await;
                        let _ = err_handle.await;
                        return Err(TsuError::Cancelled);
                    }
                }
            }
            None => child.wait().await?,
        };

        let stdout = out_handle.await.unwrap_or_default();
        let stderr = err_handle.await.unwrap_or_default();
        let exit_code = status.code().unwrap_or(-1);

        Ok(CommandOutput {
            exit_code,
            stdout,
            stderr,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn discovers_exe_relative_and_env_bin_dir_without_hardcoded_drive() {
        let tmp = tempdir().unwrap();
        let portable_root = tmp.path().join("portable_kitchen");
        let portable_bin = portable_root.join("bin");
        std::fs::create_dir_all(&portable_bin).unwrap();
        std::fs::write(portable_bin.join("manifest.json"), "{}").unwrap();

        // Exe-relative bin/ wins when no env override is set
        let resolved = resolve_bin_dir_from(Some(&portable_root), None);
        assert_eq!(resolved, portable_bin);

        // Explicit TSU_BIN_DIR env override takes precedence over exe_dir
        let custom_bin = tmp.path().join("custom_bin");
        std::fs::create_dir_all(&custom_bin).unwrap();
        let resolved_env = resolve_bin_dir_from(Some(&portable_root), custom_bin.to_str());
        assert_eq!(resolved_env, custom_bin);
    }

    #[test]
    fn manifest_wires_selinux_suite_and_xz_and_keeps_avbtool_honest() {
        let mgr = BinManager::discover();
        if !mgr.bin_dir().join("manifest.json").is_file() {
            return;
        }
        let m = mgr.load_manifest().unwrap();
        assert_eq!(m.summary.total_entries, 23);
        assert_eq!(m.summary.ok_count, 23);

        for bundled in ["secilc.exe", "checkfc.exe", "checkpolicy.exe", "xz.exe"] {
            let entry = m
                .binaries
                .iter()
                .find(|b| b.name == bundled)
                .unwrap_or_else(|| panic!("Missing bundled '{bundled}' in manifest.json"));
            assert_eq!(entry.status, "OK");
            assert!(entry.sha256.is_some());
        }

        let opt_names: Vec<&str> = m
            .optional_external_verifiers
            .iter()
            .map(|v| v.name.as_str())
            .collect();
        assert!(
            opt_names.contains(&"avbtool"),
            "Missing honest optional external tool 'avbtool' in manifest"
        );
        assert!(m
            .optional_external_verifiers
            .iter()
            .all(|v| v.status != "OK" && v.note.contains("not bundled")));
    }

    #[tokio::test]
    async fn live_smoke_test_xz_version_exits_zero() {
        let mgr = BinManager::discover();
        if !mgr.bin_dir().join("xz.exe").is_file() {
            return;
        }
        let out = mgr
            .run_command("xz.exe", &[OsString::from("--version")], None, None, None)
            .await
            .unwrap();
        assert_eq!(out.exit_code, 0, "xz.exe --version stderr: {}", out.stderr);
        assert!(
            out.stdout.contains("5.8.5"),
            "Unexpected xz.exe --version output: {}",
            out.stdout
        );
    }
}

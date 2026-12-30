use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

use crate::error::{TsuError, TsuResult};
use crate::project_manager::{ensure_inside_root, sha256_file, ProjectManager};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PropFileInfo {
    pub rel_path: String,
    pub partition: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub has_backup: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PropEntry {
    pub line_number: usize,
    pub key: String,
    pub value: String,
    #[serde(default)]
    pub shadowed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shadowed_by_line: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShadowedPropDuplicate {
    pub key: String,
    pub effective_line: usize,
    pub effective_value: String,
    pub shadowed_line: usize,
    pub shadowed_value: String,
    /// `"ro_first_write_wins"` for `ro.*` properties or `"mutable_last_write_wins"` for others.
    pub rule: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PropPreset {
    pub key: String,
    pub suggested_value: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PropFileContent {
    pub rel_path: String,
    pub partition: String,
    pub had_crlf: bool,
    pub has_backup: bool,
    pub total_lines: usize,
    pub entries: Vec<PropEntry>,
    #[serde(default)]
    pub shadowed_duplicates: Vec<ShadowedPropDuplicate>,
    pub presets: Vec<PropPreset>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PropEdit {
    /// Operation: "set" or "delete"
    pub op: String,
    pub key: String,
    #[serde(default)]
    pub value: Option<String>,
}

impl PropEdit {
    pub fn set(key: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            op: "set".to_string(),
            key: key.into(),
            value: Some(value.into()),
        }
    }

    pub fn delete(key: impl Into<String>) -> Self {
        Self {
            op: "delete".to_string(),
            key: key.into(),
            value: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PropDiffChange {
    pub key: String,
    pub old_value: String,
    pub new_value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PropDiff {
    pub rel_path: String,
    pub baseline: String,
    pub added: Vec<PropEntry>,
    pub removed: Vec<PropEntry>,
    pub changed: Vec<PropDiffChange>,
    pub total_changes: usize,
    #[serde(default)]
    pub shadowed_duplicates: Vec<ShadowedPropDuplicate>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PropEditResult {
    pub rel_path: String,
    pub dry_run: bool,
    pub backup_path: Option<PathBuf>,
    pub diff: PropDiff,
    pub total_entries: usize,
}

#[derive(Debug, Clone)]
enum RawPropLine {
    Verbatim(String),
    KeyValue { key: String, value: String },
}

#[derive(Debug, Clone)]
pub struct ParsedPropFile {
    pub had_crlf: bool,
    lines: Vec<RawPropLine>,
}

impl ParsedPropFile {
    /// Resolves effective runtime values per Android `init` property semantics:
    /// - `ro.*` properties use **first-write-wins** (later duplicate lines are shadowed).
    /// - Mutable (non-`ro.*`) properties use **last-write-wins** (earlier duplicate lines are shadowed).
    pub fn effective_entries(&self) -> (BTreeMap<String, PropEntry>, Vec<ShadowedPropDuplicate>) {
        let mut occs: BTreeMap<String, Vec<(usize, String)>> = BTreeMap::new();
        for (idx, line) in self.lines.iter().enumerate() {
            if let RawPropLine::KeyValue { key, value } = line {
                occs.entry(key.clone())
                    .or_default()
                    .push((idx + 1, value.clone()));
            }
        }

        let mut effective = BTreeMap::new();
        let mut shadowed = Vec::new();

        for (key, list) in occs {
            let is_ro = key.starts_with("ro.");
            let (eff_idx, rule) = if is_ro {
                (0usize, "ro_first_write_wins")
            } else {
                (list.len() - 1, "mutable_last_write_wins")
            };
            let (eff_line, ref eff_val) = list[eff_idx];
            effective.insert(
                key.clone(),
                PropEntry {
                    line_number: eff_line,
                    key: key.clone(),
                    value: eff_val.clone(),
                    shadowed: false,
                    shadowed_by_line: None,
                },
            );
            for (i, (ln, val)) in list.iter().enumerate() {
                if i == eff_idx {
                    continue;
                }
                shadowed.push(ShadowedPropDuplicate {
                    key: key.clone(),
                    effective_line: eff_line,
                    effective_value: eff_val.clone(),
                    shadowed_line: *ln,
                    shadowed_value: val.clone(),
                    rule: rule.to_string(),
                });
            }
        }

        shadowed.sort_by_key(|s| (s.shadowed_line, s.key.clone()));
        (effective, shadowed)
    }

    pub fn shadowed_duplicates(&self) -> Vec<ShadowedPropDuplicate> {
        self.effective_entries().1
    }

    pub fn entries(&self) -> Vec<PropEntry> {
        let (effective, _) = self.effective_entries();
        self.lines
            .iter()
            .enumerate()
            .filter_map(|(idx, line)| match line {
                RawPropLine::KeyValue { key, value } => {
                    let line_number = idx + 1;
                    let (shadowed, shadowed_by_line) = match effective.get(key) {
                        Some(eff) if eff.line_number != line_number => {
                            (true, Some(eff.line_number))
                        }
                        _ => (false, None),
                    };
                    Some(PropEntry {
                        line_number,
                        key: key.clone(),
                        value: value.clone(),
                        shadowed,
                        shadowed_by_line,
                    })
                }
                RawPropLine::Verbatim(_) => None,
            })
            .collect()
    }

    pub fn total_lines(&self) -> usize {
        self.lines.len()
    }

    /// Serializes strictly with Unix LF (`\n`) line endings.
    pub fn serialize_lf(&self) -> String {
        let mut out = String::new();
        for line in &self.lines {
            match line {
                RawPropLine::Verbatim(s) => out.push_str(s),
                RawPropLine::KeyValue { key, value } => {
                    out.push_str(key);
                    out.push('=');
                    out.push_str(value);
                }
            }
            out.push('\n');
        }
        out
    }
}

pub fn common_presets() -> Vec<PropPreset> {
    vec![
        PropPreset {
            key: "ro.sf.lcd_density".to_string(),
            suggested_value: "420".to_string(),
            description: "Display DPI scaling density (e.g. 320, 420, 480)".to_string(),
        },
        PropPreset {
            key: "ro.product.model".to_string(),
            suggested_value: "Custom Device".to_string(),
            description: "Reported device model string".to_string(),
        },
        PropPreset {
            key: "persist.sys.timezone".to_string(),
            suggested_value: "UTC".to_string(),
            description: "Default system timezone (IANA name)".to_string(),
        },
        PropPreset {
            key: "ro.config.media_vol_steps".to_string(),
            suggested_value: "25".to_string(),
            description: "Number of media volume steps".to_string(),
        },
        PropPreset {
            key: "debug.sf.hw".to_string(),
            suggested_value: "1".to_string(),
            description: "Enable hardware SurfaceFlinger composition".to_string(),
        },
    ]
}

fn is_prop_filename(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    low.ends_with(".prop") || low == "prop.default"
}

fn normalize_rel_prop_path(rel_path: &str) -> TsuResult<String> {
    let cleaned = rel_path
        .trim()
        .replace('\\', "/")
        .trim_start_matches('/')
        .to_string();
    if cleaned.is_empty() || cleaned.contains('\0') {
        return Err(TsuError::PathSandboxViolation(
            "Empty or invalid prop relative path".to_string(),
        ));
    }
    let p = Path::new(&cleaned);
    if p.is_absolute()
        || p.components()
            .any(|c| matches!(c, Component::ParentDir | Component::Prefix(_) | Component::RootDir))
    {
        return Err(TsuError::PathSandboxViolation(format!(
            "Unsafe prop relative path: '{rel_path}'"
        )));
    }
    let fname = p
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();
    if !is_prop_filename(&fname) {
        return Err(TsuError::InvalidArgument(format!(
            "Target '{rel_path}' is not an Android .prop / prop.default file"
        )));
    }
    Ok(cleaned)
}

fn backup_prefix_for(rel_path: &str) -> String {
    let encoded: String = rel_path
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!("{encoded}__")
}

fn find_earliest_backup(project_dir: &Path, rel_path: &str) -> Option<PathBuf> {
    let backup_dir = project_dir.join("work/config/prop_backups");
    if !backup_dir.is_dir() {
        return None;
    }
    let prefix = backup_prefix_for(rel_path);
    let mut matches: Vec<PathBuf> = fs::read_dir(&backup_dir)
        .ok()?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| n.starts_with(&prefix) && n.ends_with(".orig.prop"))
                    .unwrap_or(false)
        })
        .collect();
    matches.sort();
    matches.into_iter().next()
}

fn ensure_first_edit_backup(project_dir: &Path, rel_path: &str, prop_path: &Path) -> TsuResult<PathBuf> {
    if let Some(existing) = find_earliest_backup(project_dir, rel_path) {
        return Ok(existing);
    }
    let backup_dir = project_dir.join("work/config/prop_backups");
    fs::create_dir_all(&backup_dir)?;
    let ts = Utc::now().format("%Y%m%d_%H%M%S_%3f");
    let fname = format!("{}{ts}.orig.prop", backup_prefix_for(rel_path));
    let dest = backup_dir.join(fname);
    fs::copy(prop_path, &dest)?;
    Ok(dest)
}

fn resolve_work_prop_path(project_dir: &Path, rel_path: &str) -> TsuResult<(String, PathBuf)> {
    let clean_rel = normalize_rel_prop_path(rel_path)?;
    let partitions_root = project_dir.join("work/partitions");
    let candidate = partitions_root.join(&clean_rel);
    let safe = ensure_inside_root(&partitions_root, &candidate)?;
    if !safe.is_file() {
        return Err(TsuError::InvalidArgument(format!(
            "Property file not found under work/partitions/: '{clean_rel}'"
        )));
    }
    Ok((clean_rel, safe))
}

/// Walks `projects/<slug>/work/partitions/` and auto-discovers all `*.prop` and `prop.default` files
/// across any OEM partition layout (Samsung, Xiaomi, AOSP).
pub fn scan_prop_files(pm: &ProjectManager, slug: &str) -> TsuResult<Vec<PropFileInfo>> {
    let project_dir = pm.project_dir(slug)?;
    let parts_root = project_dir.join("work/partitions");
    if !parts_root.is_dir() {
        return Ok(Vec::new());
    }

    let mut found = Vec::new();
    for entry in WalkDir::new(&parts_root).into_iter().filter_map(|e| e.ok()) {
        if !entry.file_type().is_file() {
            continue;
        }
        let fname = entry.file_name().to_string_lossy();
        if !is_prop_filename(&fname) {
            continue;
        }
        let Ok(rel) = entry.path().strip_prefix(&parts_root) else {
            continue;
        };
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        let partition = rel_str.split('/').next().unwrap_or("unknown").to_string();
        let size_bytes = entry.metadata().map(|m| m.len()).unwrap_or(0);
        let sha256 = sha256_file(entry.path())?;
        let has_backup = find_earliest_backup(&project_dir, &rel_str).is_some();

        found.push(PropFileInfo {
            rel_path: rel_str,
            partition,
            size_bytes,
            sha256,
            has_backup,
        });
    }

    found.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    Ok(found)
}

/// Comment- and order-preserving parser for Android `.prop` files.
/// Strips accidental `\r` (CRLF) and splits `key=value` on the first `=` only.
pub fn parse_prop_file(content: &str) -> ParsedPropFile {
    let had_crlf = content.contains("\r\n") || content.contains('\r');
    let mut lines = Vec::new();

    for raw in content.split('\n') {
        let line = raw.strip_suffix('\r').unwrap_or(raw).replace('\r', "");
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            lines.push(RawPropLine::Verbatim(line));
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            if !key.is_empty() && !key.contains(char::is_whitespace) {
                lines.push(RawPropLine::KeyValue {
                    key: key.to_string(),
                    value: v.to_string(),
                });
                continue;
            }
        }
        lines.push(RawPropLine::Verbatim(line));
    }

    // Avoid accumulating extra trailing empty line caused by final `\n`
    if matches!(lines.last(), Some(RawPropLine::Verbatim(s)) if s.is_empty()) && content.ends_with('\n') {
        lines.pop();
    }

    ParsedPropFile { had_crlf, lines }
}

/// Applies structured `set` and `delete` edits in-memory while preserving comments, blank lines,
/// line order, and forcing strict Unix `\n` (LF) output.
pub fn apply_prop_edits_in_memory(content: &str, edits: &[PropEdit]) -> TsuResult<String> {
    let mut parsed = parse_prop_file(content);

    for edit in edits {
        let key = edit.key.trim();
        if key.is_empty() || key.contains('=') || key.contains('\n') || key.contains('\r') || key.contains(char::is_whitespace) {
            return Err(TsuError::InvalidArgument(format!(
                "Invalid Android property key: '{}'",
                edit.key
            )));
        }
        match edit.op.to_ascii_lowercase().as_str() {
            "set" => {
                let raw_val = edit.value.clone().unwrap_or_default();
                if raw_val.contains('\n') || raw_val.contains('\r') {
                    return Err(TsuError::InvalidArgument(format!(
                        "Property value for '{key}' cannot contain newlines"
                    )));
                }
                let mut updated = false;
                let mut i = 0;
                while i < parsed.lines.len() {
                    let is_match = matches!(
                        &parsed.lines[i],
                        RawPropLine::KeyValue { key: k, .. } if k == key
                    );
                    if is_match {
                        if !updated {
                            parsed.lines[i] = RawPropLine::KeyValue {
                                key: key.to_string(),
                                value: raw_val.clone(),
                            };
                            updated = true;
                            i += 1;
                        } else {
                            parsed.lines.remove(i);
                        }
                    } else {
                        i += 1;
                    }
                }
                if !updated {
                    parsed.lines.push(RawPropLine::KeyValue {
                        key: key.to_string(),
                        value: raw_val,
                    });
                }
            }
            "delete" => {
                parsed.lines.retain(|l| {
                    !matches!(l, RawPropLine::KeyValue { key: k, .. } if k == key)
                });
            }
            other => {
                return Err(TsuError::InvalidArgument(format!(
                    "Unsupported prop edit op '{other}' (expected 'set' or 'delete')"
                )));
            }
        }
    }

    Ok(parsed.serialize_lf())
}

pub fn compute_prop_diff(
    rel_path: &str,
    baseline_label: &str,
    baseline_content: &str,
    current_content: &str,
) -> PropDiff {
    let base_parsed = parse_prop_file(baseline_content);
    let curr_parsed = parse_prop_file(current_content);

    let (base_map, _) = base_parsed.effective_entries();
    let (curr_map, shadowed_duplicates) = curr_parsed.effective_entries();

    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut changed = Vec::new();

    for (k, curr) in &curr_map {
        match base_map.get(k) {
            None => added.push(curr.clone()),
            Some(old) if old.value != curr.value => changed.push(PropDiffChange {
                key: k.clone(),
                old_value: old.value.clone(),
                new_value: curr.value.clone(),
            }),
            Some(_) => {}
        }
    }
    for (k, old) in &base_map {
        if !curr_map.contains_key(k) {
            removed.push(old.clone());
        }
    }

    let total_changes = added.len() + removed.len() + changed.len();
    PropDiff {
        rel_path: rel_path.to_string(),
        baseline: baseline_label.to_string(),
        added,
        removed,
        changed,
        total_changes,
        shadowed_duplicates,
    }
}

pub fn read_prop_file(
    pm: &ProjectManager,
    slug: &str,
    rel_path: &str,
    filter: Option<&str>,
) -> TsuResult<PropFileContent> {
    let project_dir = pm.project_dir(slug)?;
    let (clean_rel, full_path) = resolve_work_prop_path(&project_dir, rel_path)?;
    let raw = fs::read_to_string(&full_path)?;
    let parsed = parse_prop_file(&raw);
    let partition = clean_rel.split('/').next().unwrap_or("unknown").to_string();
    let has_backup = find_earliest_backup(&project_dir, &clean_rel).is_some();

    let mut entries = parsed.entries();
    if let Some(q) = filter {
        let q_low = q.trim().to_ascii_lowercase();
        if !q_low.is_empty() {
            entries.retain(|e| {
                e.key.to_ascii_lowercase().contains(&q_low)
                    || e.value.to_ascii_lowercase().contains(&q_low)
            });
        }
    }

    let shadowed_duplicates = parsed.shadowed_duplicates();
    Ok(PropFileContent {
        rel_path: clean_rel,
        partition,
        had_crlf: parsed.had_crlf,
        has_backup,
        total_lines: parsed.total_lines(),
        entries,
        shadowed_duplicates,
        presets: common_presets(),
    })
}

pub fn diff_props(pm: &ProjectManager, slug: &str, rel_path: &str) -> TsuResult<PropDiff> {
    let project_dir = pm.project_dir(slug)?;
    let (clean_rel, full_path) = resolve_work_prop_path(&project_dir, rel_path)?;
    let current = fs::read_to_string(&full_path)?;

    if let Some(backup_path) = find_earliest_backup(&project_dir, &clean_rel) {
        let base = fs::read_to_string(&backup_path)?;
        return Ok(compute_prop_diff(
            &clean_rel,
            &format!("backup:{}", backup_path.file_name().unwrap_or_default().to_string_lossy()),
            &base,
            &current,
        ));
    }

    let stock_candidate = project_dir.join("stock/partitions").join(&clean_rel);
    if stock_candidate.is_file() {
        let base = fs::read_to_string(&stock_candidate)?;
        return Ok(compute_prop_diff(&clean_rel, "stock", &base, &current));
    }

    Ok(compute_prop_diff(&clean_rel, "unmodified", &current, &current))
}

pub fn apply_prop_edits(
    pm: &ProjectManager,
    slug: &str,
    rel_path: &str,
    edits: &[PropEdit],
    dry_run: bool,
) -> TsuResult<PropEditResult> {
    let project_dir = pm.project_dir(slug)?;
    let (clean_rel, full_path) = resolve_work_prop_path(&project_dir, rel_path)?;
    let before = fs::read_to_string(&full_path)?;
    let after = apply_prop_edits_in_memory(&before, edits)?;

    let (baseline_label, baseline_text) =
        if let Some(backup_path) = find_earliest_backup(&project_dir, &clean_rel) {
            (
                format!(
                    "backup:{}",
                    backup_path.file_name().unwrap_or_default().to_string_lossy()
                ),
                fs::read_to_string(&backup_path)?,
            )
        } else {
            ("current".to_string(), before.clone())
        };

    let diff = compute_prop_diff(&clean_rel, &baseline_label, &baseline_text, &after);
    let total_entries = parse_prop_file(&after).entries().len();

    let backup_path = if dry_run {
        find_earliest_backup(&project_dir, &clean_rel)
    } else {
        let b = ensure_first_edit_backup(&project_dir, &clean_rel, &full_path)?;
        fs::write(&full_path, after.as_bytes())?;
        let _ = pm.append_log(
            slug,
            "edit_prop",
            &format!(
                "Edited work/partitions/{clean_rel} ({} edit(s), +{} -{} ~{})",
                edits.len(),
                diff.added.len(),
                diff.removed.len(),
                diff.changed.len()
            ),
        );
        Some(b)
    };

    Ok(PropEditResult {
        rel_path: clean_rel,
        dry_run,
        backup_path,
        diff,
        total_entries,
    })
}

pub fn revert_prop_file(pm: &ProjectManager, slug: &str, rel_path: &str) -> TsuResult<PropFileContent> {
    let project_dir = pm.project_dir(slug)?;
    let (clean_rel, full_path) = resolve_work_prop_path(&project_dir, rel_path)?;
    let backup = find_earliest_backup(&project_dir, &clean_rel).ok_or_else(|| {
        TsuError::InvalidArgument(format!("No backup found for '{clean_rel}'"))
    })?;

    fs::copy(&backup, &full_path)?;
    let _ = fs::remove_file(&backup);
    let _ = pm.append_log(slug, "revert_prop", &format!("Reverted work/partitions/{clean_rel}"));
    read_prop_file(pm, slug, &clean_rel, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn preserves_comments_order_equals_and_forces_lf() {
        let crlf_input = "# Samsung/Xiaomi/AOSP header\r\n\r\nro.product.model=SM-J415F\r\nro.boot.cmdline=androidboot.hardware=qcom foo=bar=baz\r\n# Keep this comment\r\nro.old.flag=1\r\n";
        let parsed = parse_prop_file(crlf_input);
        assert!(parsed.had_crlf);
        let entries = parsed.entries();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[1].key, "ro.boot.cmdline");
        assert_eq!(entries[1].value, "androidboot.hardware=qcom foo=bar=baz");

        let updated = apply_prop_edits_in_memory(
            crlf_input,
            &[
                PropEdit::set("ro.product.model", "Galaxy J4+ Custom"),
                PropEdit::delete("ro.old.flag"),
                PropEdit::set("ro.config.media_vol_steps", "25"),
            ],
        )
        .unwrap();

        // Strictly Unix LF — zero '\r' bytes
        assert!(!updated.contains('\r'));
        let expected = "# Samsung/Xiaomi/AOSP header\n\nro.product.model=Galaxy J4+ Custom\nro.boot.cmdline=androidboot.hardware=qcom foo=bar=baz\n# Keep this comment\nro.config.media_vol_steps=25\n";
        assert_eq!(updated, expected);
    }

    #[test]
    fn scan_backup_diff_and_revert_oem_agnostic() {
        let tmp = tempdir().unwrap();
        let pm = ProjectManager::new(tmp.path().join("projects"));
        pm.create_project("multi_oem", "Multi OEM").unwrap();
        let parts = pm.project_dir("multi_oem").unwrap().join("work/partitions");
        fs::create_dir_all(parts.join("vendor")).unwrap();
        fs::create_dir_all(parts.join("mi_ext/etc")).unwrap();
        fs::create_dir_all(parts.join("product/etc")).unwrap();

        fs::write(
            parts.join("vendor/build.prop"),
            "# vendor\r\nro.vendor.build.id=PPR1\r\nro.sf.lcd_density=320\r\n",
        )
        .unwrap();
        fs::write(parts.join("mi_ext/etc/build.prop"), "ro.miui.region=GLOBAL\n").unwrap();
        fs::write(parts.join("product/etc/prop.default"), "ro.product.brand=AOSP\n").unwrap();

        let files = scan_prop_files(&pm, "multi_oem").unwrap();
        let rels: Vec<&str> = files.iter().map(|f| f.rel_path.as_str()).collect();
        assert_eq!(
            rels,
            vec!["mi_ext/etc/build.prop", "product/etc/prop.default", "vendor/build.prop"]
        );

        // Traversal must be rejected
        assert!(read_prop_file(&pm, "multi_oem", "../../stock/build.prop", None).is_err());

        // Dry run does not mutate or create backup
        let dry = apply_prop_edits(
            &pm,
            "multi_oem",
            "vendor/build.prop",
            &[
                PropEdit::set("ro.sf.lcd_density", "420"),
                PropEdit::set("debug.sf.hw", "1"),
            ],
            true,
        )
        .unwrap();
        assert!(dry.dry_run);
        assert!(dry.backup_path.is_none());
        assert_eq!(dry.diff.changed.len(), 1);
        assert_eq!(dry.diff.added.len(), 1);

        // Apply creates backup in work/config/prop_backups/ and writes LF
        let applied = apply_prop_edits(
            &pm,
            "multi_oem",
            "vendor/build.prop",
            &[
                PropEdit::set("ro.sf.lcd_density", "420"),
                PropEdit::set("debug.sf.hw", "1"),
                PropEdit::delete("ro.vendor.build.id"),
            ],
            false,
        )
        .unwrap();
        assert!(applied.backup_path.as_ref().unwrap().is_file());
        let saved_raw = fs::read_to_string(parts.join("vendor/build.prop")).unwrap();
        assert!(!saved_raw.contains('\r'));

        let diff = diff_props(&pm, "multi_oem", "vendor/build.prop").unwrap();
        assert_eq!(diff.added.len(), 1);
        assert_eq!(diff.removed.len(), 1);
        assert_eq!(diff.changed.len(), 1);
        assert_eq!(diff.changed[0].old_value, "320");
        assert_eq!(diff.changed[0].new_value, "420");

        // Revert restores original and clears diff
        let reverted = revert_prop_file(&pm, "multi_oem", "vendor/build.prop").unwrap();
        assert!(!reverted.has_backup);
        let diff_after = diff_props(&pm, "multi_oem", "vendor/build.prop").unwrap();
        assert_eq!(diff_after.total_changes, 0);
    }

    #[test]
    fn ro_props_use_first_write_wins_and_flag_shadowed_duplicates() {
        let raw = "\
ro.board.api_level=202504
ro.sf.lcd_density=480
debug.sf.hw=0
ro.board.api_level=31
ro.sf.lcd_density=450
debug.sf.hw=1
";
        let parsed = parse_prop_file(raw);
        let (eff, shadowed) = parsed.effective_entries();

        // ro.* keys MUST use first occurrence (Android init first-write-wins)
        assert_eq!(eff["ro.board.api_level"].value, "202504");
        assert_eq!(eff["ro.board.api_level"].line_number, 1);
        assert_eq!(eff["ro.sf.lcd_density"].value, "480");
        assert_eq!(eff["ro.sf.lcd_density"].line_number, 2);

        // Non-ro.* keys use last-write-wins
        assert_eq!(eff["debug.sf.hw"].value, "1");
        assert_eq!(eff["debug.sf.hw"].line_number, 6);

        // Shadowed duplicates tracked with exact line numbers and rule
        assert_eq!(shadowed.len(), 3);
        let ro_dpi = shadowed.iter().find(|s| s.key == "ro.sf.lcd_density").unwrap();
        assert_eq!(ro_dpi.effective_line, 2);
        assert_eq!(ro_dpi.effective_value, "480");
        assert_eq!(ro_dpi.shadowed_line, 5);
        assert_eq!(ro_dpi.shadowed_value, "450");
        assert_eq!(ro_dpi.rule, "ro_first_write_wins");

        let entries = parsed.entries();
        assert!(!entries[1].shadowed);
        assert!(entries[4].shadowed);
        assert_eq!(entries[4].shadowed_by_line, Some(2));

        // compute_prop_diff must compare effective ro.* first-write-wins values
        let donor_raw = "ro.board.api_level=30\nro.sf.lcd_density=450\ndebug.sf.hw=1\n";
        let diff = compute_prop_diff("vendor/build.prop", "base", raw, donor_raw);
        let dpi_change = diff
            .changed
            .iter()
            .find(|c| c.key == "ro.sf.lcd_density")
            .expect("effective base 480 vs donor 450 must show as changed");
        assert_eq!(dpi_change.old_value, "480");
        assert_eq!(dpi_change.new_value, "450");
        let api_change = diff
            .changed
            .iter()
            .find(|c| c.key == "ro.board.api_level")
            .unwrap();
        assert_eq!(api_change.old_value, "202504");
        assert_eq!(api_change.new_value, "30");
    }
}

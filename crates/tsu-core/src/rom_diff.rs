use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use regex::Regex;
use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

use crate::error::TsuResult;
use crate::port_diff::is_sar_tree;
use crate::project_manager::{validate_slug, ProjectManager};
use crate::super_img::SuperInspectionReport;
use crate::unpack_repack::{
    detect_case_collisions, inspect_image, is_dir_case_sensitive, CaseCollision, ImageKind,
    SuperMetadata,
};

const MAX_DIFF_FINDINGS_PER_GROUP: usize = 25;
const SIZE_WARN_RATIO: f64 = 0.95;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Error,
    Warn,
    Info,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditCategory {
    SelinuxProps,
    InitApex,
    CameraXml,
    SwapFstab,
    SizeCollision,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditFinding {
    pub severity: Severity,
    pub category: AuditCategory,
    pub message: String,
    pub path: Option<String>,
    pub base_path: Option<String>,
    pub donor_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RomAuditSummary {
    pub error_count: usize,
    pub warn_count: usize,
    pub info_count: usize,
    pub boot_safe: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RomAuditReport {
    pub base_project: String,
    pub donor_project: String,
    pub summary: RomAuditSummary,
    pub errors: Vec<AuditFinding>,
    pub warnings: Vec<AuditFinding>,
    pub info: Vec<AuditFinding>,
}

#[derive(Default)]
struct ReportBuilder {
    errors: Vec<AuditFinding>,
    warnings: Vec<AuditFinding>,
    info: Vec<AuditFinding>,
}

impl ReportBuilder {
    fn push(
        &mut self,
        severity: Severity,
        category: AuditCategory,
        message: impl Into<String>,
        path: Option<String>,
        base_path: Option<String>,
        donor_path: Option<String>,
    ) {
        let finding = AuditFinding {
            severity,
            category,
            message: message.into(),
            path,
            base_path,
            donor_path,
        };
        match severity {
            Severity::Error => self.errors.push(finding),
            Severity::Warn => self.warnings.push(finding),
            Severity::Info => self.info.push(finding),
        }
    }

    fn err(&mut self, cat: AuditCategory, msg: impl Into<String>, path: Option<String>) {
        self.push(Severity::Error, cat, msg, path, None, None);
    }

    fn warn(&mut self, cat: AuditCategory, msg: impl Into<String>, path: Option<String>) {
        self.push(Severity::Warn, cat, msg, path, None, None);
    }

    fn info(&mut self, cat: AuditCategory, msg: impl Into<String>, path: Option<String>) {
        self.push(Severity::Info, cat, msg, path, None, None);
    }

    fn finish(self, base_project: String, donor_project: String) -> RomAuditReport {
        let error_count = self.errors.len();
        let warn_count = self.warnings.len();
        let info_count = self.info.len();
        RomAuditReport {
            base_project,
            donor_project,
            summary: RomAuditSummary {
                error_count,
                warn_count,
                info_count,
                boot_safe: error_count == 0,
            },
            errors: self.errors,
            warnings: self.warnings,
            info: self.info,
        }
    }
}

struct SideRoots {
    project_dir: PathBuf,
    system_part_dir: Option<PathBuf>,
    system_root: Option<PathBuf>,
    system_ext_root: Option<PathBuf>,
    product_root: Option<PathBuf>,
    vendor_root: Option<PathBuf>,
    system_part_name: Option<String>,
    vendor_part_name: Option<String>,
}

fn find_partition_dir(project_dir: &Path, candidates: &[&str]) -> Option<(String, PathBuf)> {
    for sub in ["work/partitions", "stock/partitions"] {
        for name in candidates {
            let p = project_dir.join(sub).join(name);
            if p.is_dir() {
                return Some(((*name).to_string(), p));
            }
        }
    }
    None
}

fn resolve_side(project_dir: &Path) -> SideRoots {
    let system_found = find_partition_dir(project_dir, &["system", "system_a", "system_b"]);
    let (system_part_name, system_part_dir, system_root) = match system_found {
        Some((name, part_dir)) => {
            let root = if is_sar_tree("system", &part_dir)
                || (!part_dir.join("etc").is_dir() && part_dir.join("system/etc").is_dir())
            {
                part_dir.join("system")
            } else {
                part_dir.clone()
            };
            (Some(name), Some(part_dir), Some(root))
        }
        None => (None, None, None),
    };
    let vendor_found = find_partition_dir(project_dir, &["vendor", "vendor_a", "vendor_b"]);
    let (vendor_part_name, vendor_root) = match vendor_found {
        Some((name, part_dir)) => (Some(name), Some(part_dir)),
        None => (None, None),
    };
    let system_ext_root =
        find_partition_dir(project_dir, &["system_ext", "system_ext_a", "system_ext_b"])
            .map(|(_, p)| p);
    let product_root =
        find_partition_dir(project_dir, &["product", "product_a", "product_b"]).map(|(_, p)| p);
    SideRoots {
        project_dir: project_dir.to_path_buf(),
        system_part_dir,
        system_root,
        system_ext_root,
        product_root,
        vendor_root,
        system_part_name,
        vendor_part_name,
    }
}

fn rel_display(root: &Path, full: &Path) -> String {
    full.strip_prefix(root)
        .unwrap_or(full)
        .to_string_lossy()
        .replace('\\', "/")
}

/// Runs all 5 pre-pack compatibility checks between a base and donor project inside `ProjectManager`.
pub fn compare_donor_base(
    pm: &ProjectManager,
    base_slug: &str,
    donor_slug: &str,
) -> TsuResult<RomAuditReport> {
    validate_slug(base_slug)?;
    validate_slug(donor_slug)?;
    let base_dir = pm.project_dir(base_slug)?;
    let donor_dir = pm.project_dir(donor_slug)?;
    audit_project_roots(base_slug, &base_dir, donor_slug, &donor_dir)
}

/// Pure directory-based entrypoint for comparing a base project root against a donor project root.
pub fn audit_project_roots(
    base_name: &str,
    base_dir: &Path,
    donor_name: &str,
    donor_dir: &Path,
) -> TsuResult<RomAuditReport> {
    let base = resolve_side(base_dir);
    let donor = resolve_side(donor_dir);
    let mut rep = ReportBuilder::default();

    audit_selinux_props(&base, &donor, &mut rep);
    audit_init_and_apex(&base, &donor, &mut rep);
    audit_camera_xml(&base, &donor, &mut rep);
    audit_swap_fstab(&base, &donor, &mut rep);
    audit_size_and_collisions(&base, &donor, &mut rep);

    Ok(rep.finish(base_name.to_string(), donor_name.to_string()))
}

// ---------------------------------------------------------------------------
// Check 1: SELinux / Property Contexts
// ---------------------------------------------------------------------------

struct ParsedPropCtx {
    keys: BTreeMap<String, Vec<(usize, String)>>,
    malformed: Vec<(usize, String)>,
}

fn parse_property_contexts(content: &str) -> ParsedPropCtx {
    let mut keys: BTreeMap<String, Vec<(usize, String)>> = BTreeMap::new();
    let mut malformed = Vec::new();
    for (idx, raw) in content.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(prefix) = parts.next() else {
            continue;
        };
        let Some(ctx) = parts.next() else {
            malformed.push((idx + 1, line.to_string()));
            continue;
        };
        keys.entry(prefix.to_string())
            .or_default()
            .push((idx + 1, ctx.to_string()));
    }
    ParsedPropCtx { keys, malformed }
}

fn locate_vendor_prop_ctx(vendor_root: &Path) -> Option<PathBuf> {
    for rel in [
        "etc/selinux/vendor_property_contexts",
        "etc/selinux/nonplat_property_contexts",
    ] {
        let p = vendor_root.join(rel);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn audit_single_prop_ctx(
    side_label: &str,
    project_dir: &Path,
    file_path: &Path,
    rep: &mut ReportBuilder,
) -> Option<ParsedPropCtx> {
    let rel = rel_display(project_dir, file_path);
    let text = fs::read_to_string(file_path).ok()?;
    let parsed = parse_property_contexts(&text);

    for (line_no, raw) in &parsed.malformed {
        rep.err(
            AuditCategory::SelinuxProps,
            format!("[{side_label}] Malformed property context line {line_no} (missing context): '{raw}'"),
            Some(format!("{rel}:{line_no}")),
        );
    }
    for (prefix, occs) in &parsed.keys {
        if occs.len() > 1 {
            let lines = occs
                .iter()
                .map(|(l, _)| l.to_string())
                .collect::<Vec<_>>()
                .join(", ");
            let unique_ctxs: BTreeSet<&str> = occs.iter().map(|(_, c)| c.as_str()).collect();
            let detail = if unique_ctxs.len() > 1 {
                "conflicting contexts"
            } else {
                "identical context"
            };
            rep.warn(
                AuditCategory::SelinuxProps,
                format!(
                    "[{side_label}] Intra-file duplicate property context key '{prefix}' on lines [{lines}] ({detail})"
                ),
                Some(rel.clone()),
            );
        }
    }
    Some(parsed)
}

fn diff_prop_ctx_pair(
    label: &str,
    base_path: &Path,
    base_parsed: &ParsedPropCtx,
    donor_path: &Path,
    donor_parsed: &ParsedPropCtx,
    base_dir: &Path,
    donor_dir: &Path,
    rep: &mut ReportBuilder,
) {
    let b_rel = rel_display(base_dir, base_path);
    let d_rel = rel_display(donor_dir, donor_path);
    let b_keys: BTreeSet<&String> = base_parsed.keys.keys().collect();
    let d_keys: BTreeSet<&String> = donor_parsed.keys.keys().collect();

    let only_donor: Vec<&String> = d_keys.difference(&b_keys).copied().collect();
    let only_base: Vec<&String> = b_keys.difference(&d_keys).copied().collect();

    for key in only_donor.iter().take(MAX_DIFF_FINDINGS_PER_GROUP) {
        rep.push(
            Severity::Warn,
            AuditCategory::SelinuxProps,
            format!("{label}: property key '{key}' present in donor but missing from base"),
            Some(d_rel.clone()),
            Some(b_rel.clone()),
            Some(d_rel.clone()),
        );
    }
    if only_donor.len() > MAX_DIFF_FINDINGS_PER_GROUP {
        rep.info(
            AuditCategory::SelinuxProps,
            format!(
                "{label}: {} additional donor-only property keys omitted (total {})",
                only_donor.len() - MAX_DIFF_FINDINGS_PER_GROUP,
                only_donor.len()
            ),
            Some(d_rel.clone()),
        );
    }

    for key in only_base.iter().take(MAX_DIFF_FINDINGS_PER_GROUP) {
        rep.push(
            Severity::Warn,
            AuditCategory::SelinuxProps,
            format!("{label}: property key '{key}' present in base but missing from donor"),
            Some(b_rel.clone()),
            Some(b_rel.clone()),
            Some(d_rel.clone()),
        );
    }
    if only_base.len() > MAX_DIFF_FINDINGS_PER_GROUP {
        rep.info(
            AuditCategory::SelinuxProps,
            format!(
                "{label}: {} additional base-only property keys omitted (total {})",
                only_base.len() - MAX_DIFF_FINDINGS_PER_GROUP,
                only_base.len()
            ),
            Some(b_rel.clone()),
        );
    }
}

fn check_cross_file_prop_dups(
    side_label: &str,
    plat_rel: &str,
    plat: &ParsedPropCtx,
    vendor_rel: &str,
    vendor: &ParsedPropCtx,
    rep: &mut ReportBuilder,
) {
    for key in plat.keys.keys() {
        if vendor.keys.contains_key(key) {
            rep.err(
                AuditCategory::SelinuxProps,
                format!("[{side_label}] Duplicate property context key '{key}' across plat and vendor contexts"),
                Some(format!("{plat_rel} <-> {vendor_rel}")),
            );
        }
    }
}

fn audit_selinux_props(base: &SideRoots, donor: &SideRoots, rep: &mut ReportBuilder) {
    let base_plat_path = base
        .system_root
        .as_ref()
        .map(|s| s.join("etc/selinux/plat_property_contexts"));
    let donor_plat_path = donor
        .system_root
        .as_ref()
        .map(|s| s.join("etc/selinux/plat_property_contexts"));

    let base_plat = match &base_plat_path {
        Some(p) if p.is_file() => audit_single_prop_ctx("base", &base.project_dir, p, rep),
        Some(p) => {
            rep.warn(
                AuditCategory::SelinuxProps,
                "[base] Missing plat_property_contexts".to_string(),
                Some(rel_display(&base.project_dir, p)),
            );
            None
        }
        None => None,
    };
    let donor_plat = match &donor_plat_path {
        Some(p) if p.is_file() => audit_single_prop_ctx("donor", &donor.project_dir, p, rep),
        Some(p) => {
            rep.warn(
                AuditCategory::SelinuxProps,
                "[donor] Missing plat_property_contexts".to_string(),
                Some(rel_display(&donor.project_dir, p)),
            );
            None
        }
        None => None,
    };

    let base_vendor_path = base.vendor_root.as_deref().and_then(locate_vendor_prop_ctx);
    let donor_vendor_path = donor.vendor_root.as_deref().and_then(locate_vendor_prop_ctx);

    let base_vendor = match (&base.vendor_root, &base_vendor_path) {
        (Some(_), Some(p)) => audit_single_prop_ctx("base", &base.project_dir, p, rep),
        (Some(v), None) => {
            rep.warn(
                AuditCategory::SelinuxProps,
                "[base] Missing vendor_property_contexts".to_string(),
                Some(rel_display(
                    &base.project_dir,
                    &v.join("etc/selinux/vendor_property_contexts"),
                )),
            );
            None
        }
        (None, _) => None,
    };
    let donor_vendor = match (&donor.vendor_root, &donor_vendor_path) {
        (Some(_), Some(p)) => audit_single_prop_ctx("donor", &donor.project_dir, p, rep),
        (Some(v), None) => {
            rep.warn(
                AuditCategory::SelinuxProps,
                "[donor] Missing vendor_property_contexts".to_string(),
                Some(rel_display(
                    &donor.project_dir,
                    &v.join("etc/selinux/vendor_property_contexts"),
                )),
            );
            None
        }
        (None, _) => None,
    };

    // Cross-file duplicates within each side
    if let (Some(bp_p), Some(bp), Some(bv_p), Some(bv)) =
        (&base_plat_path, &base_plat, &base_vendor_path, &base_vendor)
    {
        check_cross_file_prop_dups(
            "base",
            &rel_display(&base.project_dir, bp_p),
            bp,
            &rel_display(&base.project_dir, bv_p),
            bv,
            rep,
        );
    }
    if let (Some(dp_p), Some(dp), Some(dv_p), Some(dv)) =
        (&donor_plat_path, &donor_plat, &donor_vendor_path, &donor_vendor)
    {
        check_cross_file_prop_dups(
            "donor",
            &rel_display(&donor.project_dir, dp_p),
            dp,
            &rel_display(&donor.project_dir, dv_p),
            dv,
            rep,
        );
    }

    // Cross-project comparisons
    if let (Some(bp_p), Some(bp), Some(dp_p), Some(dp)) =
        (&base_plat_path, &base_plat, &donor_plat_path, &donor_plat)
    {
        diff_prop_ctx_pair(
            "plat_property_contexts",
            bp_p,
            bp,
            dp_p,
            dp,
            &base.project_dir,
            &donor.project_dir,
            rep,
        );
    }
    if let (Some(bv_p), Some(bv), Some(dv_p), Some(dv)) =
        (&base_vendor_path, &base_vendor, &donor_vendor_path, &donor_vendor)
    {
        diff_prop_ctx_pair(
            "vendor_property_contexts",
            bv_p,
            bv,
            dv_p,
            dv,
            &base.project_dir,
            &donor.project_dir,
            rep,
        );
    }

    // Cross-partition file_contexts & service_contexts collision audit
    // (Donor plat/system_ext/product vs Base vendor — reported cleanly without aborting)
    audit_cross_partition_selinux_contexts(base, donor, rep);
}

fn parse_selinux_context_table(content: &str) -> BTreeMap<String, Vec<(usize, String)>> {
    let mut map: BTreeMap<String, Vec<(usize, String)>> = BTreeMap::new();
    for (idx, raw) in content.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 2 {
            continue;
        }
        let key = parts[0].to_string();
        let ctx = parts[parts.len() - 1].to_string();
        map.entry(key).or_default().push((idx + 1, ctx));
    }
    map
}

fn locate_vendor_context_file(vendor_root: &Path, kind: &str) -> Option<PathBuf> {
    for rel in [
        format!("etc/selinux/vendor_{kind}"),
        format!("etc/selinux/nonplat_{kind}"),
    ] {
        let p = vendor_root.join(rel);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn collect_donor_framework_context_files(donor: &SideRoots, kind: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(sys) = &donor.system_root {
        let p = sys.join(format!("etc/selinux/plat_{kind}"));
        if p.is_file() {
            out.push(p);
        }
    }
    if let Some(se) = &donor.system_ext_root {
        let p = se.join(format!("etc/selinux/system_ext_{kind}"));
        if p.is_file() {
            out.push(p);
        }
    }
    if let Some(prod) = &donor.product_root {
        let p = prod.join(format!("etc/selinux/product_{kind}"));
        if p.is_file() {
            out.push(p);
        }
    }
    out
}

fn audit_cross_partition_selinux_contexts(
    base: &SideRoots,
    donor: &SideRoots,
    rep: &mut ReportBuilder,
) {
    let Some(base_vendor_root) = &base.vendor_root else {
        return;
    };

    for (kind, report_same_ctx) in [("file_contexts", false), ("service_contexts", true)] {
        let Some(bv_path) = locate_vendor_context_file(base_vendor_root, kind) else {
            continue;
        };
        let Ok(bv_text) = fs::read_to_string(&bv_path) else {
            continue;
        };
        let bv_map = parse_selinux_context_table(&bv_text);
        let bv_rel = rel_display(&base.project_dir, &bv_path);

        let donor_files = collect_donor_framework_context_files(donor, kind);
        let mut collisions: Vec<(String, String, usize, String, usize, String)> = Vec::new();

        for d_path in donor_files {
            let Ok(d_text) = fs::read_to_string(&d_path) else {
                continue;
            };
            let d_map = parse_selinux_context_table(&d_text);
            let d_rel = rel_display(&donor.project_dir, &d_path);

            for (key, d_occs) in &d_map {
                let Some(b_occs) = bv_map.get(key) else {
                    continue;
                };
                let (d_line, d_ctx) = &d_occs[0];
                let (b_line, b_ctx) = &b_occs[0];
                if report_same_ctx || d_ctx != b_ctx {
                    collisions.push((
                        key.clone(),
                        d_rel.clone(),
                        *d_line,
                        d_ctx.clone(),
                        *b_line,
                        b_ctx.clone(),
                    ));
                }
            }
        }

        for (key, d_rel, d_line, d_ctx, b_line, b_ctx) in
            collisions.iter().take(MAX_DIFF_FINDINGS_PER_GROUP)
        {
            let ctx_note = if d_ctx == b_ctx {
                format!("duplicate key with identical context '{d_ctx}'")
            } else {
                format!("conflicting contexts: donor '{d_ctx}' (L{d_line}) vs base vendor '{b_ctx}' (L{b_line})")
            };
            rep.push(
                Severity::Warn,
                AuditCategory::SelinuxProps,
                format!("Cross-partition {kind} collision on '{key}': {ctx_note}"),
                Some(format!("{d_rel}:{d_line} <-> {bv_rel}:{b_line}")),
                Some(format!("{bv_rel}:{b_line}")),
                Some(format!("{d_rel}:{d_line}")),
            );
        }
        if collisions.len() > MAX_DIFF_FINDINGS_PER_GROUP {
            rep.info(
                AuditCategory::SelinuxProps,
                format!(
                    "Cross-partition {kind}: {} additional collisions omitted (total {})",
                    collisions.len() - MAX_DIFF_FINDINGS_PER_GROUP,
                    collisions.len()
                ),
                Some(bv_rel),
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Check 2: Init .rc & APEX Audit
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct InitServiceDecl {
    name: String,
    rel_path: String,
    has_override: bool,
}

fn is_non_rc_backup_file(path: &Path) -> bool {
    let fname = path
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if fname.ends_with('~') {
        return true;
    }
    match path.extension().and_then(|e| e.to_str()).map(|s| s.to_ascii_lowercase()) {
        Some(ext) if ext == "rc" => false,
        Some(ext) if matches!(ext.as_str(), "orig" | "bak" | "old" | "tmp" | "swp" | "disabled") => {
            true
        }
        _ => fname.contains(".rc."),
    }
}

fn parse_rc_services(content: &str, rel_path: &str) -> Vec<InitServiceDecl> {
    let mut out = Vec::new();
    let mut current: Option<InitServiceDecl> = None;

    for raw in content.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut tokens = trimmed.split_whitespace();
        let Some(first) = tokens.next() else {
            continue;
        };
        if first == "service" {
            if let Some(prev) = current.take() {
                out.push(prev);
            }
            if let Some(svc_name) = tokens.next() {
                current = Some(InitServiceDecl {
                    name: svc_name.to_string(),
                    rel_path: rel_path.to_string(),
                    has_override: false,
                });
            }
        } else if matches!(first, "on" | "import") {
            if let Some(prev) = current.take() {
                out.push(prev);
            }
        } else if first == "override" {
            if let Some(cur) = current.as_mut() {
                cur.has_override = true;
            }
        }
    }
    if let Some(prev) = current {
        out.push(prev);
    }
    out
}

fn scan_init_side(
    side_label: &str,
    side: &SideRoots,
    rep: &mut ReportBuilder,
) -> (BTreeMap<String, InitServiceDecl>, Vec<InitServiceDecl>) {
    let mut services: BTreeMap<String, InitServiceDecl> = BTreeMap::new();
    let mut apex_services: Vec<InitServiceDecl> = Vec::new();

    // Standalone etc/init directories
    let mut init_dirs = Vec::new();
    if let Some(sys) = &side.system_root {
        init_dirs.push(sys.join("etc/init"));
    }
    if let Some(ven) = &side.vendor_root {
        init_dirs.push(ven.join("etc/init"));
    }

    for dir in init_dirs {
        if !dir.is_dir() {
            continue;
        }
        for entry in WalkDir::new(&dir).into_iter().filter_map(|e| e.ok()) {
            let p = entry.path();
            if !p.is_file() {
                continue;
            }
            let rel = rel_display(&side.project_dir, p);
            if is_non_rc_backup_file(p) {
                rep.err(
                    AuditCategory::InitApex,
                    format!(
                        "[{side_label}] Non-.rc backup file inside etc/init/ (Android init parses every file in etc/init/)"
                    ),
                    Some(rel),
                );
                continue;
            }
            if p.extension().and_then(|e| e.to_str()).map(|s| s.eq_ignore_ascii_case("rc")) != Some(true) {
                continue;
            }
            if let Ok(text) = fs::read_to_string(p) {
                for decl in parse_rc_services(&text, &rel) {
                    if decl.has_override {
                        rep.warn(
                            AuditCategory::InitApex,
                            format!(
                                "[{side_label}] Service '{}' uses 'override' keyword in standalone .rc; may fail if target is not loaded",
                                decl.name
                            ),
                            Some(decl.rel_path.clone()),
                        );
                    }
                    services.entry(decl.name.clone()).or_insert(decl);
                }
            }
        }
    }

    // APEX .rc declarations under <system_root>/apex/*/etc/
    if let Some(sys) = &side.system_root {
        let apex_dir = sys.join("apex");
        if apex_dir.is_dir() {
            for entry in WalkDir::new(&apex_dir).max_depth(4).into_iter().filter_map(|e| e.ok()) {
                let p = entry.path();
                if !p.is_file() {
                    continue;
                }
                if p.extension().and_then(|e| e.to_str()).map(|s| s.eq_ignore_ascii_case("rc")) != Some(true) {
                    continue;
                }
                let rel = rel_display(&side.project_dir, p);
                if let Ok(text) = fs::read_to_string(p) {
                    for decl in parse_rc_services(&text, &rel) {
                        apex_services.push(decl);
                    }
                }
            }
        }
    }

    // Flag APEX services not mirrored in standalone etc/init/
    for apex in &apex_services {
        if !services.contains_key(&apex.name) {
            rep.warn(
                AuditCategory::InitApex,
                format!(
                    "[{side_label}] APEX service '{}' is not declared in etc/init/ (will not start if /apex is bind-mounted without apexd)",
                    apex.name
                ),
                Some(apex.rel_path.clone()),
            );
        }
    }

    (services, apex_services)
}

fn audit_init_and_apex(base: &SideRoots, donor: &SideRoots, rep: &mut ReportBuilder) {
    let (base_svcs, base_apex) = scan_init_side("base", base, rep);
    let (donor_svcs, donor_apex) = scan_init_side("donor", donor, rep);

    if !base_apex.is_empty() || !donor_apex.is_empty() {
        rep.info(
            AuditCategory::InitApex,
            format!(
                "APEX .rc services detected: base={}, donor={}",
                base_apex.len(),
                donor_apex.len()
            ),
            None,
        );
    }

    let base_names: BTreeSet<&String> = base_svcs.keys().collect();
    let donor_names: BTreeSet<&String> = donor_svcs.keys().collect();

    if !base_names.is_empty() && !donor_names.is_empty() {
        let missing_in_donor: Vec<&String> = base_names.difference(&donor_names).copied().collect();
        let only_in_donor: Vec<&String> = donor_names.difference(&base_names).copied().collect();

        for name in missing_in_donor.iter().take(MAX_DIFF_FINDINGS_PER_GROUP) {
            let b_path = base_svcs.get(*name).map(|d| d.rel_path.clone());
            rep.warn(
                AuditCategory::InitApex,
                format!("Init service '{name}' declared in base is missing from donor"),
                b_path,
            );
        }
        if missing_in_donor.len() > MAX_DIFF_FINDINGS_PER_GROUP {
            rep.info(
                AuditCategory::InitApex,
                format!(
                    "{} additional base-only init services omitted (total {})",
                    missing_in_donor.len() - MAX_DIFF_FINDINGS_PER_GROUP,
                    missing_in_donor.len()
                ),
                None,
            );
        }

        if !only_in_donor.is_empty() {
            let sample = only_in_donor
                .iter()
                .take(10)
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            rep.info(
                AuditCategory::InitApex,
                format!(
                    "{} init service(s) only in donor (sample: {sample})",
                    only_in_donor.len()
                ),
                None,
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Check 3: Camera XML Cross-Check
// ---------------------------------------------------------------------------

fn collect_vendor_libs(vendor_root: &Path) -> BTreeSet<String> {
    let mut libs = BTreeSet::new();
    for sub in ["lib", "lib64"] {
        let dir = vendor_root.join(sub);
        if !dir.is_dir() {
            continue;
        }
        for entry in fs::read_dir(&dir).into_iter().flatten().filter_map(|e| e.ok()) {
            if let Some(name) = entry.file_name().to_str() {
                libs.insert(name.to_ascii_lowercase());
            }
        }
    }
    libs
}

fn check_camera_xml_side(
    side_label: &str,
    project_dir: &Path,
    vendor_root: &Path,
    rep: &mut ReportBuilder,
) {
    let cam_dir = vendor_root.join("etc/camera");
    if !cam_dir.is_dir() {
        return;
    }
    let libs = collect_vendor_libs(vendor_root);
    let sensor_re = Regex::new(r"<SensorName>\s*([^<]+?)\s*</SensorName>").unwrap();
    let chromatix_re = Regex::new(r"<ChromatixName>\s*([^<]+?)\s*</ChromatixName>").unwrap();

    let mut xml_count = 0usize;
    let mut sensor_checks = 0usize;
    let mut chromatix_checks = 0usize;

    for entry in WalkDir::new(&cam_dir).into_iter().filter_map(|e| e.ok()) {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        if p.extension().and_then(|e| e.to_str()).map(|s| s.eq_ignore_ascii_case("xml")) != Some(true) {
            continue;
        }
        let Ok(xml) = fs::read_to_string(p) else {
            continue;
        };
        xml_count += 1;
        let rel = rel_display(project_dir, p);

        let mut seen_sensors = BTreeSet::new();
        for cap in sensor_re.captures_iter(&xml) {
            let sensor = cap[1].trim().to_string();
            if sensor.is_empty() || !seen_sensors.insert(sensor.clone()) {
                continue;
            }
            sensor_checks += 1;
            let expected = format!("libmmcamera_{}.so", sensor.to_ascii_lowercase());
            if !libs.contains(&expected) {
                rep.err(
                    AuditCategory::CameraXml,
                    format!(
                        "[{side_label}] Camera XML references <SensorName>{sensor}</SensorName>, but missing vendor/lib/libmmcamera_{sensor}.so"
                    ),
                    Some(rel.clone()),
                );
            }
        }

        let mut seen_chrom = BTreeSet::new();
        for cap in chromatix_re.captures_iter(&xml) {
            let chrom = cap[1].trim().to_string();
            if chrom.is_empty() || !seen_chrom.insert(chrom.clone()) {
                continue;
            }
            chromatix_checks += 1;
            let prefix = format!("libchromatix_{}", chrom.to_ascii_lowercase());
            let found = libs.iter().any(|l| l.starts_with(&prefix) && l.ends_with(".so"));
            if !found {
                rep.warn(
                    AuditCategory::CameraXml,
                    format!(
                        "[{side_label}] Camera XML references <ChromatixName>{chrom}</ChromatixName>, but no matching libchromatix_{chrom}*.so found in vendor/lib/"
                    ),
                    Some(rel.clone()),
                );
            }
        }
    }

    if xml_count > 0 {
        rep.info(
            AuditCategory::CameraXml,
            format!(
                "[{side_label}] Scanned {xml_count} camera XML(s): {sensor_checks} sensor ref(s), {chromatix_checks} chromatix ref(s)"
            ),
            Some(rel_display(project_dir, &cam_dir)),
        );
    }
}

fn audit_camera_xml(base: &SideRoots, donor: &SideRoots, rep: &mut ReportBuilder) {
    if let Some(dv) = &donor.vendor_root {
        check_camera_xml_side("donor", &donor.project_dir, dv, rep);
    }
    if let Some(bv) = &base.vendor_root {
        check_camera_xml_side("base", &base.project_dir, bv, rep);
    }
}

// ---------------------------------------------------------------------------
// Check 4: Swap / fstab Audit
// ---------------------------------------------------------------------------

const SWAP_TOKENS: [&str; 3] = ["zram0", "vnswap0", "sswap"];

fn scan_swap_side(side: &SideRoots) -> BTreeMap<&'static str, Vec<(String, String)>> {
    let mut hits: BTreeMap<&'static str, Vec<(String, String)>> = BTreeMap::new();
    let mut scan_roots: Vec<PathBuf> = Vec::new();
    if let Some(sys) = &side.system_root {
        scan_roots.push(sys.join("etc/init"));
        if let Ok(rd) = fs::read_dir(sys.join("etc")) {
            for e in rd.filter_map(|e| e.ok()) {
                let name = e.file_name().to_string_lossy().to_ascii_lowercase();
                if name.starts_with("fstab") && e.path().is_file() {
                    scan_roots.push(e.path());
                }
            }
        }
    }
    if let Some(ven) = &side.vendor_root {
        scan_roots.push(ven.join("etc/init"));
        if let Ok(rd) = fs::read_dir(ven.join("etc")) {
            for e in rd.filter_map(|e| e.ok()) {
                let name = e.file_name().to_string_lossy().to_ascii_lowercase();
                if name.starts_with("fstab") && e.path().is_file() {
                    scan_roots.push(e.path());
                }
            }
        }
    }

    let mut files = Vec::new();
    for root in scan_roots {
        if root.is_file() {
            files.push(root);
        } else if root.is_dir() {
            for entry in WalkDir::new(&root).into_iter().filter_map(|e| e.ok()) {
                let p = entry.path();
                if p.is_file()
                    && p.extension().and_then(|e| e.to_str()).map(|s| s.eq_ignore_ascii_case("rc")) == Some(true)
                {
                    files.push(p.to_path_buf());
                }
            }
        }
    }

    for file in files {
        let Ok(text) = fs::read_to_string(&file) else {
            continue;
        };
        let rel = rel_display(&side.project_dir, &file);
        for raw in text.lines() {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let lower = trimmed.to_ascii_lowercase();
            for tok in SWAP_TOKENS {
                if lower.contains(tok) {
                    hits.entry(tok)
                        .or_default()
                        .push((rel.clone(), trimmed.to_string()));
                }
            }
        }
    }
    hits
}

fn audit_swap_fstab(base: &SideRoots, donor: &SideRoots, rep: &mut ReportBuilder) {
    let base_hits = scan_swap_side(base);
    let donor_hits = scan_swap_side(donor);

    let b_list = base_hits.keys().copied().collect::<Vec<_>>().join(", ");
    let d_list = donor_hits.keys().copied().collect::<Vec<_>>().join(", ");
    rep.info(
        AuditCategory::SwapFstab,
        format!(
            "Swap mechanisms detected — base: [{}], donor: [{}]",
            if b_list.is_empty() { "none" } else { &b_list },
            if d_list.is_empty() { "none" } else { &d_list }
        ),
        None,
    );

    for tok in SWAP_TOKENS {
        match (base_hits.get(tok), donor_hits.get(tok)) {
            (Some(bh), None) => {
                let b_path = bh.first().map(|(p, _)| p.clone());
                let sample = bh.first().map(|(_, l)| l.as_str()).unwrap_or("");
                rep.warn(
                    AuditCategory::SwapFstab,
                    format!(
                        "Swap mechanism '{tok}' configured in base ('{sample}') is missing in donor — swap may be dropped on merge"
                    ),
                    b_path,
                );
            }
            (Some(bh), Some(dh)) => {
                let b_line = bh.first().map(|(_, l)| l.as_str()).unwrap_or("");
                let d_line = dh.first().map(|(_, l)| l.as_str()).unwrap_or("");
                if b_line != d_line {
                    rep.push(
                        Severity::Info,
                        AuditCategory::SwapFstab,
                        format!("Swap mechanism '{tok}' differs between base ('{b_line}') and donor ('{d_line}')"),
                        dh.first().map(|(p, _)| p.clone()),
                        bh.first().map(|(p, _)| p.clone()),
                        dh.first().map(|(p, _)| p.clone()),
                    );
                }
            }
            _ => {}
        }
    }
}

// ---------------------------------------------------------------------------
// Check 5: Size & NTFS Case-Collision Gate
// ---------------------------------------------------------------------------

fn collect_tree_paths_and_size(root: &Path) -> (BTreeMap<String, u64>, Vec<String>, u64) {
    // Strictly case-sensitive map keys (exact path string, never lowercased) so Windows NTFS
    // case-sensitive siblings such as `/lib64/libPSI.so` and `/lib64/libpsi.so` stay distinct.
    let mut file_sizes: BTreeMap<String, u64> = BTreeMap::new();
    let mut paths = Vec::new();
    let mut total_bytes = 0u64;
    for entry in WalkDir::new(root).into_iter().filter_map(|e| e.ok()) {
        let p = entry.path();
        if p == root {
            continue;
        }
        let rel = p
            .strip_prefix(root)
            .unwrap_or(p)
            .to_string_lossy()
            .replace('\\', "/");
        let norm = format!("/{rel}");
        paths.push(norm.clone());
        if p.is_file() {
            let sz = entry.metadata().map(|m| m.len()).unwrap_or(0);
            file_sizes.insert(norm, sz);
            total_bytes += sz;
        }
    }
    (file_sizes, paths, total_bytes)
}

fn load_recorded_case_collisions(project_dir: &Path, part_name: &str) -> Vec<CaseCollision> {
    let path = project_dir
        .join("work/config")
        .join(format!("{part_name}_case_collisions.json"));
    let Ok(text) = fs::read_to_string(&path) else {
        return Vec::new();
    };
    serde_json::from_str::<Vec<CaseCollision>>(&text).unwrap_or_default()
}

#[derive(Debug, Clone)]
struct PartitionImageCap {
    bytes: u64,
    rel_path: String,
    is_compressed_fs: bool,
}

fn lookup_image_cap(project_dir: &Path, part_name: &str) -> Option<PartitionImageCap> {
    let stem = part_name.trim_end_matches("_a").trim_end_matches("_b");
    let candidates = [
        format!("out/{part_name}.img"),
        format!("work/images/{part_name}.raw.img"),
        format!("work/images/{part_name}.img"),
        format!("stock/{part_name}.img"),
        format!("out/{stem}.img"),
        format!("work/images/{stem}.raw.img"),
        format!("work/images/{stem}.img"),
        format!("stock/{stem}.img"),
    ];
    for rel in candidates {
        let p = project_dir.join(&rel);
        if let Ok(meta) = fs::metadata(&p) {
            if meta.is_file() && meta.len() > 0 {
                let is_compressed_fs = inspect_image(&p)
                    .map(|i| matches!(i.kind, ImageKind::Erofs | ImageKind::AndroidSparse))
                    .unwrap_or(false);
                return Some(PartitionImageCap {
                    bytes: meta.len(),
                    rel_path: rel,
                    is_compressed_fs,
                });
            }
        }
    }
    None
}

fn load_super_group_caps(project_dir: &Path) -> (Option<u64>, BTreeMap<String, u64>, BTreeMap<String, String>) {
    let meta_path = project_dir.join("work/config/super_meta.json");
    let Ok(text) = fs::read_to_string(&meta_path) else {
        return (None, BTreeMap::new(), BTreeMap::new());
    };
    if let Ok(rep) = serde_json::from_str::<SuperInspectionReport>(&text) {
        let groups = rep
            .groups
            .into_iter()
            .filter(|g| g.maximum_size > 0)
            .map(|g| (g.name, g.maximum_size))
            .collect();
        let part_to_group = rep
            .partitions
            .into_iter()
            .map(|p| (p.name, p.group_name))
            .collect();
        return (
            if rep.super_device_size > 0 {
                Some(rep.super_device_size)
            } else {
                None
            },
            groups,
            part_to_group,
        );
    }
    if let Ok(meta) = serde_json::from_str::<SuperMetadata>(&text) {
        let groups = meta
            .groups
            .into_iter()
            .filter(|g| g.maximum_size > 0)
            .map(|g| (g.name, g.maximum_size))
            .collect();
        let part_to_group = meta
            .partitions
            .into_iter()
            .map(|p| (p.name, p.group_name))
            .collect();
        return (
            if meta.block_device_size > 0 {
                Some(meta.block_device_size)
            } else {
                None
            },
            groups,
            part_to_group,
        );
    }
    (None, BTreeMap::new(), BTreeMap::new())
}

fn format_mb(bytes: u64) -> String {
    format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
}

fn check_collisions_for_part(
    side_label: &str,
    project_dir: &Path,
    part_name: &str,
    part_dir: &Path,
    rep: &mut ReportBuilder,
) -> u64 {
    let (_file_sizes, paths, total_bytes) = collect_tree_paths_and_size(part_dir);
    let live_exact: BTreeSet<String> = paths.iter().cloned().collect();
    let mut seen_keys = BTreeSet::new();

    for c in detect_case_collisions(&paths)
        .into_iter()
        .chain(load_recorded_case_collisions(project_dir, part_name))
    {
        let key = format!("{}:{}", c.parent_dir, c.paths.join("|"));
        if !seen_keys.insert(key) {
            continue;
        }
        let parent_rel = c.parent_dir.trim_start_matches('/');
        let parent_disk = if parent_rel.is_empty() {
            part_dir.to_path_buf()
        } else {
            part_dir.join(parent_rel)
        };
        let cs_enabled = is_dir_case_sensitive(&parent_disk)
            .or_else(|_| is_dir_case_sensitive(part_dir))
            .unwrap_or(false);
        let all_distinct_on_disk =
            !c.paths.is_empty() && c.paths.iter().all(|p| live_exact.contains(p));

        if cs_enabled && all_distinct_on_disk {
            rep.info(
                AuditCategory::SizeCollision,
                format!(
                    "[{side_label}] Case-distinct entries preserved on case-sensitive NTFS in '{part_name}': {}",
                    c.paths.join(" & ")
                ),
                Some(c.parent_dir),
            );
        } else {
            rep.err(
                AuditCategory::SizeCollision,
                format!(
                    "[{side_label}] NTFS case collision in '{part_name}': {}",
                    c.paths.join(" vs ")
                ),
                Some(c.parent_dir),
            );
        }
    }
    total_bytes
}

fn audit_size_and_collisions(base: &SideRoots, donor: &SideRoots, rep: &mut ReportBuilder) {
    let (super_dev_size, group_caps, part_to_group) = load_super_group_caps(&base.project_dir);
    let mut group_used: BTreeMap<String, u64> = BTreeMap::new();
    let mut total_donor_basis_bytes = 0u64;
    let mut donor_basis_all_images = true;

    let pairs: [(&str, Option<(&String, &PathBuf)>, Option<(&String, &PathBuf)>); 2] = [
        (
            "system",
            base.system_part_name
                .as_ref()
                .zip(base.system_part_dir.as_ref()),
            donor
                .system_part_name
                .as_ref()
                .zip(donor.system_part_dir.as_ref()),
        ),
        (
            "vendor",
            base.vendor_part_name
                .as_ref()
                .zip(base.vendor_root.as_ref()),
            donor
                .vendor_part_name
                .as_ref()
                .zip(donor.vendor_root.as_ref()),
        ),
    ];

    for (label, base_opt, donor_opt) in pairs {
        let base_unpacked_bytes = base_opt.map(|(b_name, b_dir)| {
            check_collisions_for_part("base", &base.project_dir, b_name, b_dir, rep)
        });
        let Some((d_name, d_dir)) = donor_opt else {
            continue;
        };
        let d_unpacked_bytes =
            check_collisions_for_part("donor", &donor.project_dir, d_name, d_dir, rep);
        let donor_img = lookup_image_cap(&donor.project_dir, d_name);
        let super_basis_bytes = match &donor_img {
            Some(img) => img.bytes,
            None => {
                donor_basis_all_images = false;
                d_unpacked_bytes
            }
        };
        total_donor_basis_bytes += super_basis_bytes;

        let cap_name = base_opt.map(|(n, _)| n.as_str()).unwrap_or(d_name.as_str());
        if let Some(group_name) = part_to_group
            .get(cap_name)
            .or_else(|| part_to_group.get(d_name))
        {
            *group_used.entry(group_name.clone()).or_default() += super_basis_bytes;
        }

        let base_img = lookup_image_cap(&base.project_dir, cap_name);

        // Like-for-like size comparisons:
        // 1) Compressed/packed image vs compressed/packed image when both sides have images.
        // 2) Unpacked payload vs unpacked payload when both sides have unpacked trees.
        // 3) Avoid false hard overflow when comparing donor unpacked payload against a compressed
        //    base EROFS/sparse image.
        if let (Some(d_img), Some(b_img)) = (&donor_img, &base_img) {
            let ratio = d_img.bytes as f64 / b_img.bytes as f64;
            if d_img.bytes > b_img.bytes {
                rep.err(
                    AuditCategory::SizeCollision,
                    format!(
                        "Donor '{d_name}' image size ({}) exceeds base target '{cap_name}' image ({}, {:.1}%, image vs image)",
                        format_mb(d_img.bytes),
                        format_mb(b_img.bytes),
                        ratio * 100.0
                    ),
                    Some(b_img.rel_path.clone()),
                );
            } else if ratio >= SIZE_WARN_RATIO {
                rep.warn(
                    AuditCategory::SizeCollision,
                    format!(
                        "Donor '{d_name}' image size ({}) is near base target '{cap_name}' image ({}, {:.1}%, image vs image)",
                        format_mb(d_img.bytes),
                        format_mb(b_img.bytes),
                        ratio * 100.0
                    ),
                    Some(b_img.rel_path.clone()),
                );
            } else {
                rep.info(
                    AuditCategory::SizeCollision,
                    format!(
                        "Size check OK for '{label}' (image vs image): donor {} / base {} ({:.1}%)",
                        format_mb(d_img.bytes),
                        format_mb(b_img.bytes),
                        ratio * 100.0
                    ),
                    Some(b_img.rel_path.clone()),
                );
            }
        } else if let Some(b_unpacked) = base_unpacked_bytes.filter(|&b| b > 0) {
            let ratio = d_unpacked_bytes as f64 / b_unpacked as f64;
            if ratio > 1.25 {
                rep.warn(
                    AuditCategory::SizeCollision,
                    format!(
                        "Donor '{d_name}' unpacked payload ({}) is larger than base '{cap_name}' unpacked payload ({}, {:.1}%, unpacked vs unpacked)",
                        format_mb(d_unpacked_bytes),
                        format_mb(b_unpacked),
                        ratio * 100.0
                    ),
                    None,
                );
            } else {
                rep.info(
                    AuditCategory::SizeCollision,
                    format!(
                        "Size check OK for '{label}' (unpacked vs unpacked): donor {} / base {} ({:.1}%)",
                        format_mb(d_unpacked_bytes),
                        format_mb(b_unpacked),
                        ratio * 100.0
                    ),
                    None,
                );
            }
            if let Some(b_img) = &base_img {
                if b_img.is_compressed_fs && d_unpacked_bytes > b_img.bytes {
                    rep.info(
                        AuditCategory::SizeCollision,
                        format!(
                            "Skipped raw-vs-compressed overflow error for '{label}': donor unpacked ({}) vs compressed base image ({}); repack donor for exact image-vs-image check",
                            format_mb(d_unpacked_bytes),
                            format_mb(b_img.bytes)
                        ),
                        Some(b_img.rel_path.clone()),
                    );
                }
            }
        } else if let Some(b_img) = &base_img {
            let ratio = d_unpacked_bytes as f64 / b_img.bytes as f64;
            if b_img.is_compressed_fs && d_unpacked_bytes > b_img.bytes {
                rep.warn(
                    AuditCategory::SizeCollision,
                    format!(
                        "Donor '{d_name}' unpacked size ({}) exceeds compressed base image '{cap_name}' ({}, {:.1}%) — repack donor to compare compressed image sizes like-for-like",
                        format_mb(d_unpacked_bytes),
                        format_mb(b_img.bytes),
                        ratio * 100.0
                    ),
                    Some(b_img.rel_path.clone()),
                );
            } else if d_unpacked_bytes > b_img.bytes {
                rep.err(
                    AuditCategory::SizeCollision,
                    format!(
                        "Donor '{d_name}' unpacked size ({}) exceeds base target '{cap_name}' capacity ({}, {:.1}%)",
                        format_mb(d_unpacked_bytes),
                        format_mb(b_img.bytes),
                        ratio * 100.0
                    ),
                    Some(b_img.rel_path.clone()),
                );
            } else if ratio >= SIZE_WARN_RATIO {
                rep.warn(
                    AuditCategory::SizeCollision,
                    format!(
                        "Donor '{d_name}' unpacked size ({}) is near base target '{cap_name}' capacity ({}, {:.1}%)",
                        format_mb(d_unpacked_bytes),
                        format_mb(b_img.bytes),
                        ratio * 100.0
                    ),
                    Some(b_img.rel_path.clone()),
                );
            } else {
                rep.info(
                    AuditCategory::SizeCollision,
                    format!(
                        "Size check OK for '{label}': donor {} / base cap {} ({:.1}%)",
                        format_mb(d_unpacked_bytes),
                        format_mb(b_img.bytes),
                        ratio * 100.0
                    ),
                    Some(b_img.rel_path.clone()),
                );
            }
        }
    }

    let basis_label = if donor_basis_all_images {
        "image"
    } else {
        "unpacked"
    };

    // Super dynamic partition group caps check
    for (group, used) in &group_used {
        if let Some(&max_sz) = group_caps.get(group) {
            let ratio = *used as f64 / max_sz as f64;
            if *used > max_sz {
                rep.err(
                    AuditCategory::SizeCollision,
                    format!(
                        "Merged donor partitions ({}, {basis_label}) exceed super group '{group}' cap ({}, {:.1}%)",
                        format_mb(*used),
                        format_mb(max_sz),
                        ratio * 100.0
                    ),
                    Some("work/config/super_meta.json".to_string()),
                );
            } else if ratio >= SIZE_WARN_RATIO {
                rep.warn(
                    AuditCategory::SizeCollision,
                    format!(
                        "Merged donor partitions ({}, {basis_label}) are near super group '{group}' cap ({}, {:.1}%)",
                        format_mb(*used),
                        format_mb(max_sz),
                        ratio * 100.0
                    ),
                    Some("work/config/super_meta.json".to_string()),
                );
            } else {
                rep.info(
                    AuditCategory::SizeCollision,
                    format!(
                        "Super group '{group}' OK ({basis_label}): {} / {} ({:.1}%)",
                        format_mb(*used),
                        format_mb(max_sz),
                        ratio * 100.0
                    ),
                    Some("work/config/super_meta.json".to_string()),
                );
            }
        }
    }

    if let Some(dev_sz) = super_dev_size {
        if total_donor_basis_bytes > dev_sz {
            rep.err(
                AuditCategory::SizeCollision,
                format!(
                    "Total donor {basis_label} size ({}) exceeds super device size ({})",
                    format_mb(total_donor_basis_bytes),
                    format_mb(dev_sz)
                ),
                Some("work/config/super_meta.json".to_string()),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn write_file(path: &Path, content: &str) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, content).unwrap();
    }

    fn write_bytes(path: &Path, bytes: &[u8]) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, bytes).unwrap();
    }

    #[test]
    fn detects_property_context_duplicates_and_diffs() {
        let tmp = tempdir().unwrap();
        let base = tmp.path().join("base");
        let donor = tmp.path().join("donor");

        write_file(
            &base.join("work/partitions/system/etc/selinux/plat_property_contexts"),
            "ro.base.only u:object_r:default_prop:s0\nro.shared u:object_r:system_prop:s0\n",
        );
        write_file(
            &base.join("work/partitions/vendor/etc/selinux/vendor_property_contexts"),
            "ro.vendor.a u:object_r:vendor_default_prop:s0\n",
        );
        write_file(
            &donor.join("work/partitions/system/etc/selinux/plat_property_contexts"),
            "ro.dup u:object_r:a_prop:s0\nro.dup u:object_r:b_prop:s0\nro.shared u:object_r:system_prop:s0\nmalformed_no_ctx\n",
        );
        write_file(
            &donor.join("work/partitions/vendor/etc/selinux/vendor_property_contexts"),
            "ro.shared u:object_r:vendor_default_prop:s0\nro.vendor.a u:object_r:vendor_default_prop:s0\n",
        );

        let report = audit_project_roots("base", &base, "donor", &donor).unwrap();
        assert!(!report.summary.boot_safe);
        // Intra-file duplicate is a structured warning (showing line numbers), NOT a hard error
        assert!(!report
            .errors
            .iter()
            .any(|e| e.message.contains("ro.dup")));
        assert!(report
            .warnings
            .iter()
            .any(|w| w.message.contains("Intra-file duplicate property context key 'ro.dup'")
                && w.message.contains("[1, 2]")));
        assert!(report
            .errors
            .iter()
            .any(|e| e.message.contains("Malformed property context")));
        assert!(report
            .errors
            .iter()
            .any(|e| e.message.contains("across plat and vendor contexts")));
        assert!(report
            .warnings
            .iter()
            .any(|w| w.message.contains("ro.base.only") && w.message.contains("missing from donor")));
    }

    #[test]
    fn intra_file_dup_warns_without_aborting_and_reports_file_and_service_collisions() {
        let tmp = tempdir().unwrap();
        let base = tmp.path().join("base");
        let donor = tmp.path().join("donor");

        // Stock intra-file duplicate like persist.sys.theme must warn only (boot_safe remains true)
        write_file(
            &base.join("work/partitions/system_a/system/etc/selinux/plat_property_contexts"),
            "persist.sys.theme u:object_r:theme_prop:s0\npersist.sys.theme u:object_r:theme_prop:s0\n",
        );
        write_file(
            &donor.join("work/partitions/system/system/etc/selinux/plat_property_contexts"),
            "persist.sys.theme u:object_r:theme_prop:s0\npersist.sys.theme u:object_r:theme_prop:s0\n",
        );
        write_file(
            &base.join("work/partitions/vendor_a/etc/selinux/vendor_file_contexts"),
            "/data/log(/.*)? u:object_r:mdlog_data_file:s0\n",
        );
        write_file(
            &donor.join("work/partitions/system_ext/etc/selinux/system_ext_file_contexts"),
            "/data/log(/.*)? u:object_r:dumplog_data_file:s0\n",
        );
        write_file(
            &base.join("work/partitions/vendor_a/etc/selinux/vendor_service_contexts"),
            "android.hardware.radio.modem.IRadioModem/imsSlot1 u:object_r:hal_radio_service:s0\n",
        );
        write_file(
            &donor.join("work/partitions/system_ext/etc/selinux/system_ext_service_contexts"),
            "android.hardware.radio.modem.IRadioModem/imsSlot1 u:object_r:hal_radio_service:s0\n",
        );

        let report = audit_project_roots("base", &base, "donor", &donor).unwrap();
        assert_eq!(report.summary.error_count, 0);
        assert!(report.summary.boot_safe);
        assert!(report
            .warnings
            .iter()
            .any(|w| w.message.contains("persist.sys.theme") && w.message.contains("[1, 2]")));
        assert!(report.warnings.iter().any(|w| {
            w.message.contains("Cross-partition file_contexts collision on '/data/log(/.*)?'")
                && w.message.contains("dumplog_data_file")
                && w.message.contains("mdlog_data_file")
        }));
        assert!(report.warnings.iter().any(|w| {
            w.message.contains(
                "Cross-partition service_contexts collision on 'android.hardware.radio.modem.IRadioModem/imsSlot1'",
            )
        }));
    }

    #[test]
    fn detects_rc_backup_files_and_unmirrored_apex_service() {
        let tmp = tempdir().unwrap();
        let base = tmp.path().join("base");
        let donor = tmp.path().join("donor");

        write_file(
            &base.join("work/partitions/vendor/etc/init/init.base.rc"),
            "service base_only /vendor/bin/base_only\n    class core\n",
        );
        write_file(
            &donor.join("work/partitions/vendor/etc/init/cnd.rc.orig"),
            "service cnd /vendor/bin/cnd\n",
        );
        write_file(
            &donor.join("work/partitions/system/etc/init/custom.rc"),
            "service my_svc /system/bin/my_svc\n    override\n",
        );
        write_file(
            &donor.join("work/partitions/system/apex/com.android.media.swcodec/etc/init.rc"),
            "service media.swcodec /apex/com.android.media.swcodec/bin/mediaswcodec\n    override\n",
        );

        let report = audit_project_roots("base", &base, "donor", &donor).unwrap();
        assert!(!report.summary.boot_safe);
        assert!(report
            .errors
            .iter()
            .any(|e| e.category == AuditCategory::InitApex && e.path.as_deref() == Some("work/partitions/vendor/etc/init/cnd.rc.orig")));
        assert!(report
            .warnings
            .iter()
            .any(|w| w.category == AuditCategory::InitApex && w.message.contains("media.swcodec")));
        assert!(report
            .warnings
            .iter()
            .any(|w| w.category == AuditCategory::InitApex && w.message.contains("override")));
        assert!(report
            .warnings
            .iter()
            .any(|w| w.category == AuditCategory::InitApex && w.message.contains("base_only")));
    }

    #[test]
    fn detects_missing_camera_sensor_and_chromatix_libs() {
        let tmp = tempdir().unwrap();
        let base = tmp.path().join("base");
        let donor = tmp.path().join("donor");

        write_file(
            &donor.join("work/partitions/vendor/etc/camera/sdm450_camera.xml"),
            r#"
            <CameraModuleConfig>
              <SensorName>s5k3l6xx</SensorName>
              <ChromatixName>s5k3l6xx_b13ql_chromatix</ChromatixName>
              <SensorName>s5k5e9yx_front</SensorName>
              <ChromatixName>s5k5e9yx_q05ql_chromatix</ChromatixName>
            </CameraModuleConfig>
            "#,
        );
        write_bytes(
            &donor.join("work/partitions/vendor/lib/libmmcamera_s5k3l6xx.so"),
            b"ELF",
        );
        write_bytes(
            &donor.join("work/partitions/vendor/lib/libchromatix_s5k3l6xx_b13ql_chromatix_preview.so"),
            b"ELF",
        );

        let report = audit_project_roots("base", &base, "donor", &donor).unwrap();
        assert!(!report.summary.boot_safe);
        assert!(report
            .errors
            .iter()
            .any(|e| e.category == AuditCategory::CameraXml && e.message.contains("s5k5e9yx_front")));
        assert!(!report
            .errors
            .iter()
            .any(|e| e.message.contains("s5k3l6xx")));
        assert!(report
            .warnings
            .iter()
            .any(|w| w.category == AuditCategory::CameraXml && w.message.contains("s5k5e9yx_q05ql_chromatix")));
    }

    #[test]
    fn detects_dropped_swap_configuration() {
        let tmp = tempdir().unwrap();
        let base = tmp.path().join("base");
        let donor = tmp.path().join("donor");

        write_file(
            &base.join("work/partitions/vendor/etc/init/init.carrier.rc"),
            "service swapon /sbin/sswap -s -f 1536\n",
        );
        write_file(
            &base.join("work/partitions/vendor/etc/fstab.qcom"),
            "/dev/block/zram0 none swap defaults zramsize=1073741824\n",
        );
        write_file(
            &donor.join("work/partitions/vendor/etc/fstab.qcom"),
            "/dev/block/bootdevice/by-name/userdata /data ext4 defaults 0 0\n",
        );

        let report = audit_project_roots("base", &base, "donor", &donor).unwrap();
        assert!(report
            .warnings
            .iter()
            .any(|w| w.category == AuditCategory::SwapFstab && w.message.contains("sswap")));
        assert!(report
            .warnings
            .iter()
            .any(|w| w.category == AuditCategory::SwapFstab && w.message.contains("zram0")));
    }

    #[test]
    fn detects_recorded_case_collision_and_size_overflow() {
        let tmp = tempdir().unwrap();
        let base = tmp.path().join("base");
        let donor = tmp.path().join("donor");

        write_bytes(&base.join("work/images/system.raw.img"), &vec![0u8; 100]);
        write_bytes(&donor.join("work/partitions/system/lib/big.so"), &vec![0u8; 200]);
        write_file(
            &donor.join("work/config/system_case_collisions.json"),
            r#"[{"parent_dir":"/lib","paths":["/lib/libPSI.so","/lib/libpsi.so"]}]"#,
        );
        write_file(
            &base.join("work/config/super_meta.json"),
            r#"{
              "source_path":"super.img",
              "file_size_bytes":1000,
              "is_sparse":false,
              "image_kind":"dynamic_super",
              "magic_hex":"616C4467",
              "super_device_size":150,
              "metadata_size":65536,
              "metadata_slots":2,
              "block_size":4096,
              "alignment":1048576,
              "slot_layout":"ab",
              "slot_index":0,
              "groups":[{"name":"main","maximum_size":120,"used_bytes":100,"free_bytes":20}],
              "partitions":[{"name":"system","group_name":"main","attributes":"readonly","size_bytes":100,"slot_suffix":null}],
              "warnings":[]
            }"#,
        );

        let report = audit_project_roots("base", &base, "donor", &donor).unwrap();
        assert!(!report.summary.boot_safe);
        assert!(report
            .errors
            .iter()
            .any(|e| e.category == AuditCategory::SizeCollision && e.message.contains("libPSI.so vs /lib/libpsi.so")));
        assert!(report
            .errors
            .iter()
            .any(|e| e.category == AuditCategory::SizeCollision && e.message.contains("exceeds base target 'system'")));
        assert!(report
            .errors
            .iter()
            .any(|e| e.category == AuditCategory::SizeCollision && e.message.contains("super group 'main'")));
        assert!(report
            .errors
            .iter()
            .any(|e| e.category == AuditCategory::SizeCollision && e.message.contains("super device size")));
    }

    #[test]
    fn sar_system_layout_is_normalized() {
        let tmp = tempdir().unwrap();
        let base = tmp.path().join("base");
        let donor = tmp.path().join("donor");

        // Base: classic system/
        write_file(&base.join("work/partitions/system/build.prop"), "ro.build.id=A\n");
        write_file(
            &base.join("work/partitions/system/etc/selinux/plat_property_contexts"),
            "ro.same u:object_r:default_prop:s0\n",
        );
        // Donor: SAR system/system/
        write_file(
            &donor.join("work/partitions/system/system/build.prop"),
            "ro.build.id=B\n",
        );
        write_file(
            &donor.join("work/partitions/system/system/etc/selinux/plat_property_contexts"),
            "ro.same u:object_r:default_prop:s0\n",
        );

        let report = audit_project_roots("base", &base, "donor", &donor).unwrap();
        assert!(report.summary.boot_safe);
        assert_eq!(report.summary.error_count, 0);
        assert_eq!(report.summary.warn_count, 0);
    }

    #[test]
    fn case_sensitive_ntfs_siblings_and_like_for_like_erofs_sizes_do_not_false_error() {
        use crate::unpack_repack::{
            create_case_sensitive_ready_dir, enable_dir_case_sensitivity, EROFS_SUPER_MAGIC_V1,
        };

        let tmp = tempdir().unwrap();
        let base = tmp.path().join("base");
        let donor = tmp.path().join("donor");

        // Build minimal valid EROFS-magic image for base (2048 B compressed) and donor (1800 B compressed)
        let mut base_erofs = vec![0u8; 2048];
        base_erofs[1024..1028].copy_from_slice(&EROFS_SUPER_MAGIC_V1.to_le_bytes());
        write_bytes(&base.join("stock/system.img"), &base_erofs);

        let mut donor_erofs = vec![0u8; 1800];
        donor_erofs[1024..1028].copy_from_slice(&EROFS_SUPER_MAGIC_V1.to_le_bytes());
        write_bytes(&donor.join("out/system.img"), &donor_erofs);

        // Unpacked donor payload (4000 B) > compressed base EROFS image (2048 B),
        // but donor image (1800 B) <= base image (2048 B): like-for-like image comparison must pass!
        let donor_sys = donor.join("work/partitions/system");
        let donor_lib64 = donor_sys.join("lib64");
        create_case_sensitive_ready_dir(&donor_sys).unwrap();
        let _ = enable_dir_case_sensitivity(&donor_sys);
        create_case_sensitive_ready_dir(&donor_lib64).unwrap();
        let cs_ok = enable_dir_case_sensitivity(&donor_lib64).is_ok();

        fs::write(donor_lib64.join("libPSI.so"), &vec![b'A'; 2000]).unwrap();
        if cs_ok {
            fs::write(donor_lib64.join("libpsi.so"), &vec![b'B'; 2000]).unwrap();
            write_file(
                &donor.join("work/config/system_case_collisions.json"),
                r#"[{"parent_dir":"/lib64","paths":["/lib64/libPSI.so","/lib64/libpsi.so"]}]"#,
            );
        }

        let report = audit_project_roots("base", &base, "donor", &donor).unwrap();
        assert!(
            report.summary.boot_safe,
            "Expected boot_safe=true, errors: {:?}",
            report.errors
        );
        assert_eq!(report.summary.error_count, 0);
        assert!(report
            .info
            .iter()
            .any(|i| i.category == AuditCategory::SizeCollision && i.message.contains("image vs image")));
        if cs_ok {
            assert!(report.info.iter().any(|i| {
                i.category == AuditCategory::SizeCollision
                    && i.message.contains("Case-distinct entries preserved")
                    && i.message.contains("libPSI.so")
                    && i.message.contains("libpsi.so")
            }));
        }
    }

    #[test]
    fn unpacked_vs_unpacked_skips_false_raw_vs_compressed_erofs_error() {
        use crate::unpack_repack::EROFS_SUPER_MAGIC_V1;

        let tmp = tempdir().unwrap();
        let base = tmp.path().join("base");
        let donor = tmp.path().join("donor");

        // Base has compressed EROFS image (2048 B) AND unpacked payload (4000 B)
        let mut base_erofs = vec![0u8; 2048];
        base_erofs[1024..1028].copy_from_slice(&EROFS_SUPER_MAGIC_V1.to_le_bytes());
        write_bytes(&base.join("stock/system.img"), &base_erofs);
        write_bytes(&base.join("work/partitions/system/bin/app"), &vec![0u8; 4000]);

        // Donor has ONLY unpacked payload (3800 B — > compressed 2048 B, but <= unpacked 4000 B)
        write_bytes(&donor.join("work/partitions/system/bin/app"), &vec![0u8; 3800]);

        let report = audit_project_roots("base", &base, "donor", &donor).unwrap();
        assert!(
            report.summary.boot_safe,
            "Unpacked-vs-unpacked must not falsely error against compressed EROFS image: {:?}",
            report.errors
        );
        assert!(report.info.iter().any(|i| {
            i.category == AuditCategory::SizeCollision && i.message.contains("unpacked vs unpacked")
        }));
    }
}

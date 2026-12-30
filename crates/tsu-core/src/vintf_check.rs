//! Native Rust Android VINTF (`checkvintf`-style) manifest vs. compatibility matrix verifier.
//!
//! Zero WSL, zero Python, zero external C++ `libvintf` or XML crate dependencies.
//! Supports strict XML well-formedness checking, fragment merging (`manifest*.xml` /
//! `compatibility_matrix*.xml`), required vs. optional HAL checks, AIDL & HIDL version
//! compatibility (including `X.Y-Z` ranges and `<fqname>` / `<interface>` / `<instance>`),
//! target-level / FCM level mismatch reporting, and bidirectional audits.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{TsuError, TsuResult};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VintfDirection {
    FrameworkMatrixVsVendorManifest,
    VendorMatrixVsFrameworkManifest,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VintfSeverity {
    Error,
    Warn,
    Info,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VintfFinding {
    pub severity: VintfSeverity,
    pub code: String,
    pub hal: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct VintfHalInstance {
    pub interface: String,
    pub instance: String,
    pub is_regex: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct HidlVersionRange {
    pub major: u32,
    pub min_minor: u32,
    pub max_minor: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AidlVersionRange {
    pub min_version: u32,
    pub max_version: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VintfHalEntry {
    pub name: String,
    pub format: String, // "hidl" | "aidl" | "native"
    pub optional: bool,
    #[serde(default)]
    pub is_override: bool,
    pub hidl_versions: Vec<HidlVersionRange>,
    pub aidl_versions: Vec<AidlVersionRange>,
    pub instances: Vec<VintfHalInstance>,
    pub source_file: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VintfDocument {
    pub root_tag: String,
    pub doc_type: Option<String>,
    pub target_level: Option<u32>,
    pub level: Option<u32>,
    #[serde(default)]
    pub is_legacy: bool,
    pub hals: Vec<VintfHalEntry>,
    pub source_files: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VintfCheckReport {
    pub direction: VintfDirection,
    pub compatible: bool,
    pub error_count: usize,
    pub warn_count: usize,
    pub info_count: usize,
    pub manifest_files: Vec<String>,
    pub matrix_files: Vec<String>,
    pub manifest_target_level: Option<u32>,
    pub matrix_level: Option<u32>,
    pub manifest_hal_count: usize,
    pub matrix_hal_count: usize,
    pub findings: Vec<VintfFinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VintfBidirectionalReport {
    pub compatible: bool,
    pub error_count: usize,
    pub warn_count: usize,
    pub framework_matrix_vs_vendor_manifest: Option<VintfCheckReport>,
    pub vendor_matrix_vs_framework_manifest: Option<VintfCheckReport>,
}

// =============================================================================
// Minimal Strict Zero-Dep XML DOM Parser
// =============================================================================

#[derive(Debug, Clone)]
struct XmlNode {
    tag: String,
    attrs: BTreeMap<String, String>,
    text: String,
    children: Vec<XmlNode>,
}

impl XmlNode {
    fn attr(&self, name: &str) -> Option<&str> {
        self.attrs.get(name).map(|s| s.as_str())
    }

    fn children_named<'a>(&'a self, tag: &'a str) -> impl Iterator<Item = &'a XmlNode> {
        self.children.iter().filter(move |c| c.tag == tag)
    }

    fn child_text(&self, tag: &str) -> Option<String> {
        self.children
            .iter()
            .find(|c| c.tag == tag)
            .map(|c| c.text.trim().to_string())
            .filter(|s| !s.is_empty())
    }
}

fn unescape_xml(raw: &str) -> String {
    raw.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

struct XmlParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> XmlParser<'a> {
    fn new(src: &'a str) -> Self {
        let trimmed = src.strip_prefix('\u{feff}').unwrap_or(src);
        Self {
            src: trimmed,
            bytes: trimmed.as_bytes(),
            pos: 0,
        }
    }

    fn eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn rest(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn skip_ws(&mut self) {
        while !self.eof() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn skip_misc(&mut self) -> Result<(), String> {
        loop {
            self.skip_ws();
            if self.rest().starts_with("<!--") {
                if let Some(idx) = self.rest().find("-->") {
                    self.pos += idx + 3;
                } else {
                    return Err("Unclosed XML comment".to_string());
                }
            } else if self.rest().starts_with("<?") {
                if let Some(idx) = self.rest().find("?>") {
                    self.pos += idx + 2;
                } else {
                    return Err("Unclosed XML processing instruction".to_string());
                }
            } else if self.rest().starts_with("<!DOCTYPE") {
                if let Some(idx) = self.rest().find('>') {
                    self.pos += idx + 1;
                } else {
                    return Err("Unclosed XML DOCTYPE".to_string());
                }
            } else {
                break;
            }
        }
        Ok(())
    }

    fn parse_name(&mut self) -> Result<String, String> {
        let start = self.pos;
        while !self.eof() {
            let b = self.bytes[self.pos];
            if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':') {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(format!("Expected XML identifier at byte offset {}", self.pos));
        }
        Ok(self.src[start..self.pos].to_string())
    }

    fn parse_attrs(&mut self) -> Result<(BTreeMap<String, String>, bool), String> {
        let mut attrs = BTreeMap::new();
        loop {
            self.skip_ws();
            if self.eof() {
                return Err("Unexpected EOF inside XML start tag".to_string());
            }
            if self.rest().starts_with("/>") {
                self.pos += 2;
                return Ok((attrs, true));
            }
            if self.bytes[self.pos] == b'>' {
                self.pos += 1;
                return Ok((attrs, false));
            }
            let key = self.parse_name()?;
            self.skip_ws();
            if self.eof() || self.bytes[self.pos] != b'=' {
                return Err(format!("Expected '=' after attribute '{key}'"));
            }
            self.pos += 1;
            self.skip_ws();
            if self.eof() || (self.bytes[self.pos] != b'"' && self.bytes[self.pos] != b'\'') {
                return Err(format!("Expected quoted value for attribute '{key}'"));
            }
            let quote = self.bytes[self.pos];
            self.pos += 1;
            let val_start = self.pos;
            while !self.eof() && self.bytes[self.pos] != quote {
                self.pos += 1;
            }
            if self.eof() {
                return Err(format!("Unclosed attribute value for '{key}'"));
            }
            let val = unescape_xml(&self.src[val_start..self.pos]);
            self.pos += 1;
            attrs.insert(key, val);
        }
    }

    fn parse_element(&mut self) -> Result<XmlNode, String> {
        if self.eof() || self.bytes[self.pos] != b'<' {
            return Err(format!("Expected '<' at byte offset {}", self.pos));
        }
        self.pos += 1;
        let tag = self.parse_name()?;
        let (attrs, self_closing) = self.parse_attrs()?;
        let mut node = XmlNode {
            tag: tag.clone(),
            attrs,
            text: String::new(),
            children: Vec::new(),
        };
        if self_closing {
            return Ok(node);
        }

        loop {
            if self.eof() {
                return Err(format!("Unclosed XML element <{tag}>"));
            }
            if self.rest().starts_with("</") {
                self.pos += 2;
                let close_tag = self.parse_name()?;
                self.skip_ws();
                if self.eof() || self.bytes[self.pos] != b'>' {
                    return Err(format!("Expected '>' closing </{close_tag}>"));
                }
                self.pos += 1;
                if close_tag != tag {
                    return Err(format!(
                        "Mismatched closing tag: expected </{tag}>, found </{close_tag}>"
                    ));
                }
                break;
            } else if self.rest().starts_with("<!--") {
                if let Some(idx) = self.rest().find("-->") {
                    self.pos += idx + 3;
                } else {
                    return Err("Unclosed XML comment".to_string());
                }
            } else if self.rest().starts_with("<![CDATA[") {
                self.pos += 9;
                if let Some(idx) = self.rest().find("]]>") {
                    node.text.push_str(&self.rest()[..idx]);
                    self.pos += idx + 3;
                } else {
                    return Err("Unclosed XML CDATA section".to_string());
                }
            } else if self.rest().starts_with("<?") {
                if let Some(idx) = self.rest().find("?>") {
                    self.pos += idx + 2;
                } else {
                    return Err("Unclosed XML processing instruction".to_string());
                }
            } else if self.bytes[self.pos] == b'<' {
                let child = self.parse_element()?;
                node.children.push(child);
            } else {
                let start = self.pos;
                while !self.eof() && self.bytes[self.pos] != b'<' {
                    self.pos += 1;
                }
                node.text.push_str(&unescape_xml(&self.src[start..self.pos]));
            }
        }
        Ok(node)
    }

    fn parse_document(mut self) -> Result<XmlNode, String> {
        self.skip_misc()?;
        if self.eof() {
            return Err("Empty XML document".to_string());
        }
        let root = self.parse_element()?;
        self.skip_misc()?;
        if !self.eof() {
            return Err(format!(
                "Unexpected trailing content after root <{}> at byte offset {}",
                root.tag, self.pos
            ));
        }
        Ok(root)
    }
}

// =============================================================================
// VINTF Version & FQName Parsing
// =============================================================================

/// Parses HIDL version strings like `"1.0"`, `"2.0-1"`, `"1.2-4"`.
pub fn parse_hidl_version_range(raw: &str) -> Result<HidlVersionRange, String> {
    let s = raw.trim();
    let (maj_str, min_part) = s
        .split_once('.')
        .ok_or_else(|| format!("Invalid HIDL version '{s}' (expected major.minor)"))?;
    let major: u32 = maj_str
        .parse()
        .map_err(|_| format!("Invalid HIDL major version in '{s}'"))?;

    if let Some((min_s, max_s)) = min_part.split_once('-') {
        let min_minor: u32 = min_s
            .parse()
            .map_err(|_| format!("Invalid HIDL min minor in '{s}'"))?;
        let max_minor: u32 = max_s
            .parse()
            .map_err(|_| format!("Invalid HIDL max minor in '{s}'"))?;
        if min_minor > max_minor {
            return Err(format!("Inverted HIDL minor range in '{s}'"));
        }
        Ok(HidlVersionRange {
            major,
            min_minor,
            max_minor,
        })
    } else {
        let minor: u32 = min_part
            .parse()
            .map_err(|_| format!("Invalid HIDL minor version in '{s}'"))?;
        Ok(HidlVersionRange {
            major,
            min_minor: minor,
            max_minor: minor,
        })
    }
}

/// Parses AIDL version strings like `"1"`, `"2"`, `"1-3"`.
pub fn parse_aidl_version_range(raw: &str) -> Result<AidlVersionRange, String> {
    let s = raw.trim();
    if let Some((min_s, max_s)) = s.split_once('-') {
        let min_version: u32 = min_s
            .parse()
            .map_err(|_| format!("Invalid AIDL min version in '{s}'"))?;
        let max_version: u32 = max_s
            .parse()
            .map_err(|_| format!("Invalid AIDL max version in '{s}'"))?;
        if min_version > max_version {
            return Err(format!("Inverted AIDL version range in '{s}'"));
        }
        Ok(AidlVersionRange {
            min_version,
            max_version,
        })
    } else {
        let v: u32 = s
            .parse()
            .map_err(|_| format!("Invalid AIDL version '{s}'"))?;
        Ok(AidlVersionRange {
            min_version: v,
            max_version: v,
        })
    }
}

/// Parses `<fqname>` like `@1.0::IFoo/default`, `@2.0-1::IBar/slot1`, AIDL `IPower/default`,
/// or Android 14–16 Stable-C native HAL `@5.0/mediatek` (no `::` interface separator).
fn parse_fqname(
    raw: &str,
    format: &str,
    hidl_versions: &mut Vec<HidlVersionRange>,
    instances: &mut Vec<VintfHalInstance>,
) -> Result<(), String> {
    let s = raw.trim();
    if s.is_empty() {
        return Ok(());
    }
    let iface_inst = if let Some(rest) = s.strip_prefix('@') {
        if let Some((ver_part, tail)) = rest.split_once("::") {
            if format == "hidl" {
                hidl_versions.push(parse_hidl_version_range(ver_part)?);
            }
            tail
        } else if let Some((ver_part, inst)) = rest.split_once('/') {
            // Android 14–16 Stable-C native HALs (e.g. `<hal format="native"><name>mapper</name><fqname>@5.0/mediatek</fqname></hal>`)
            // declare `@MAJOR.MINOR/instance` with no `::Interface` segment.
            let ver_ok = parse_hidl_version_range(ver_part).is_ok();
            if format == "native" || ver_ok {
                if format == "hidl" {
                    hidl_versions.push(parse_hidl_version_range(ver_part)?);
                }
                let inst_trimmed = inst.trim();
                if !inst_trimmed.is_empty() {
                    instances.push(VintfHalInstance {
                        interface: String::new(),
                        instance: inst_trimmed.to_string(),
                        is_regex: false,
                    });
                }
                return Ok(());
            }
            return Err(format!("Malformed fqname '{s}' (missing '::')"));
        } else {
            return Err(format!("Malformed fqname '{s}' (missing '::')"));
        }
    } else {
        s
    };

    if let Some((iface, inst)) = iface_inst.split_once('/') {
        instances.push(VintfHalInstance {
            interface: iface.trim().to_string(),
            instance: inst.trim().to_string(),
            is_regex: false,
        });
    } else if !iface_inst.is_empty() {
        instances.push(VintfHalInstance {
            interface: iface_inst.trim().to_string(),
            instance: "default".to_string(),
            is_regex: false,
        });
    }
    Ok(())
}

fn dedup_preserve_order<T: Eq + std::hash::Hash + Clone>(items: Vec<T>) -> Vec<T> {
    let mut seen = std::collections::HashSet::with_capacity(items.len());
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        if seen.insert(item.clone()) {
            out.push(item);
        }
    }
    out
}

fn parse_schema_major(raw: Option<&str>) -> u32 {
    raw.and_then(|s| s.trim().split('.').next())
        .and_then(|m| m.parse::<u32>().ok())
        .unwrap_or(1)
}

fn parse_hal_node(
    node: &XmlNode,
    source_file: &str,
    default_optional: bool,
) -> Result<VintfHalEntry, String> {
    let format = node
        .attr("format")
        .unwrap_or("hidl")
        .trim()
        .to_ascii_lowercase();
    let optional = node
        .attr("optional")
        .map(|v| v.eq_ignore_ascii_case("true"))
        .unwrap_or(default_optional);
    let is_override = node
        .attr("override")
        .map(|v| v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let name = node
        .child_text("name")
        .ok_or_else(|| format!("HAL element missing <name> in '{source_file}'"))?;

    let mut hidl_versions = Vec::new();
    let mut aidl_versions = Vec::new();
    let mut instances = Vec::new();

    for ver_node in node.children_named("version") {
        let vtxt = ver_node.text.trim();
        if vtxt.is_empty() {
            continue;
        }
        if format == "aidl" {
            aidl_versions.push(parse_aidl_version_range(vtxt)?);
        } else if format == "hidl" {
            hidl_versions.push(parse_hidl_version_range(vtxt)?);
        }
    }

    for iface_node in node.children_named("interface") {
        let Some(iface_name) = iface_node.child_text("name") else {
            continue;
        };
        for inst in iface_node.children_named("instance") {
            let t = inst.text.trim();
            if !t.is_empty() {
                instances.push(VintfHalInstance {
                    interface: iface_name.clone(),
                    instance: t.to_string(),
                    is_regex: false,
                });
            }
        }
        for rinst in iface_node.children_named("regex-instance") {
            let t = rinst.text.trim();
            if !t.is_empty() {
                instances.push(VintfHalInstance {
                    interface: iface_name.clone(),
                    instance: t.to_string(),
                    is_regex: true,
                });
            }
        }
    }

    for fq in node.children_named("fqname") {
        parse_fqname(&fq.text, &format, &mut hidl_versions, &mut instances)?;
    }

    // Per AOSP libvintf, AIDL HALs without an explicit <version> default to version 1,
    // except empty `override="true"` disable entries (no version, no fqname, no interface).
    if format == "aidl"
        && aidl_versions.is_empty()
        && !(is_override && instances.is_empty())
    {
        aidl_versions.push(AidlVersionRange {
            min_version: 1,
            max_version: 1,
        });
    }

    let hidl_versions = dedup_preserve_order(hidl_versions);
    let aidl_versions = dedup_preserve_order(aidl_versions);
    let instances = dedup_preserve_order(instances);

    Ok(VintfHalEntry {
        name,
        format,
        optional,
        is_override,
        hidl_versions,
        aidl_versions,
        instances,
        source_file: source_file.to_string(),
    })
}

fn parse_single_vintf_file(path: &Path, expected_root: &str) -> TsuResult<VintfDocument> {
    let raw = fs::read_to_string(path).map_err(|e| {
        TsuError::InvalidArgument(format!("Failed to read '{}': {e}", path.display()))
    })?;
    let display = path.display().to_string();
    let root = XmlParser::new(&raw).parse_document().map_err(|e| {
        TsuError::InvalidArgument(format!("Malformed VINTF XML in '{display}': {e}"))
    })?;

    if root.tag != expected_root {
        return Err(TsuError::InvalidArgument(format!(
            "Unexpected root element <{}> in '{}' (expected <{expected_root}>)",
            root.tag, display
        )));
    }

    let doc_type = root.attr("type").map(|s| s.to_string());
    let target_level = root.attr("target-level").and_then(|s| s.parse::<u32>().ok());
    let raw_level = root.attr("level").map(str::trim);
    let is_legacy = raw_level
        .map(|s| s.eq_ignore_ascii_case("legacy"))
        .unwrap_or(false);
    let level = raw_level.and_then(|s| s.parse::<u32>().ok());

    // Per AOSP Android 16 libvintf (`compatibility-matrix version="9.0"`), framework matrices
    // omit `optional="true"` on optional HALs because `optional` defaults to `true` in schema v9.0,
    // while explicitly required HALs set `optional="false"`. Older matrices (v1.0–v8.0) and
    // `type="device"` matrices keep omitted `optional` defaulting to `false` (required).
    let schema_major = parse_schema_major(root.attr("version"));
    let default_optional = expected_root == "compatibility-matrix"
        && schema_major >= 9
        && !doc_type
            .as_deref()
            .map(|t| t.eq_ignore_ascii_case("device"))
            .unwrap_or(false);

    let mut hals = Vec::new();
    for hal_node in root.children_named("hal") {
        let entry =
            parse_hal_node(hal_node, &display, default_optional).map_err(TsuError::InvalidArgument)?;
        hals.push(entry);
    }

    Ok(VintfDocument {
        root_tag: expected_root.to_string(),
        doc_type,
        target_level,
        level,
        is_legacy,
        hals,
        source_files: vec![display],
    })
}

/// Parses and merges one or more VINTF XML files (`expected_root` = `"manifest"` or `"compatibility-matrix"`).
pub fn parse_vintf_files(paths: &[PathBuf], expected_root: &str) -> TsuResult<VintfDocument> {
    if paths.is_empty() {
        return Err(TsuError::InvalidArgument(format!(
            "No VINTF {expected_root} XML files provided"
        )));
    }
    let mut doc = VintfDocument {
        root_tag: expected_root.to_string(),
        ..Default::default()
    };

    for path in paths {
        let single = parse_single_vintf_file(path, expected_root)?;
        if doc.doc_type.is_none() {
            doc.doc_type = single.doc_type;
        }
        if let Some(tl) = single.target_level {
            doc.target_level = Some(tl);
        }
        if let Some(lvl) = single.level {
            doc.level = Some(lvl);
        }
        if single.is_legacy {
            doc.is_legacy = true;
        }
        doc.hals.extend(single.hals);
        doc.source_files.extend(single.source_files);
    }

    Ok(doc)
}

/// Combines multiple Framework Compatibility Matrices (FCMs) per AOSP `libvintf` semantics
/// for a vendor manifest declaring `target-level="N"`:
/// - Filters out lower-level FCMs (`level < N`) and `level="legacy"` when numeric FCMs exist.
/// - Base FCM (`level == N`, or lowest `level >= N`) + unlevelled device FCMs (`level == None`)
///   determine requiredness (`optional="false"` vs `"true"`).
/// - Higher-level FCMs (`level > N`) merge their accepted HAL versions into matching `(format, name)`
///   entries so upgraded vendor HALs (e.g., `audio@5.0`, `health@2.0` on a `target-level="2"` vendor)
///   satisfy the combined matrix; HALs introduced only in `level > N` are kept as optional.
fn combine_framework_matrices(
    docs: Vec<VintfDocument>,
    target_level: Option<u32>,
) -> VintfDocument {
    let distinct_levels: BTreeSet<u32> = docs.iter().filter_map(|d| d.level).collect();
    let has_legacy = docs.iter().any(|d| d.is_legacy);

    // Preserve straightforward single-matrix merging when no target-level or only a single
    // numeric level (without legacy mix) is provided.
    let Some(tl) = target_level else {
        return merge_vintf_docs(docs, "compatibility-matrix");
    };
    if distinct_levels.len() <= 1 && !has_legacy {
        return merge_vintf_docs(docs, "compatibility-matrix");
    }

    let eligible: Vec<VintfDocument> = docs
        .into_iter()
        .filter(|d| match d.level {
            Some(lvl) => lvl >= tl,
            None => !d.is_legacy || distinct_levels.is_empty(),
        })
        .collect();

    if eligible.is_empty() {
        return VintfDocument {
            root_tag: "compatibility-matrix".to_string(),
            ..Default::default()
        };
    }

    let base_level = if eligible.iter().any(|d| d.level == Some(tl)) {
        Some(tl)
    } else {
        eligible.iter().filter_map(|d| d.level).min()
    };

    let mut out = VintfDocument {
        root_tag: "compatibility-matrix".to_string(),
        doc_type: eligible.iter().find_map(|d| d.doc_type.clone()),
        target_level: None,
        level: base_level,
        is_legacy: false,
        hals: Vec::new(),
        source_files: Vec::new(),
    };

    // Index upgrade HALs (from docs with level > base_level) by (format, name).
    let mut upgrade_hals: BTreeMap<(String, String), Vec<VintfHalEntry>> = BTreeMap::new();
    let mut base_docs = Vec::new();
    for d in eligible {
        out.source_files.extend(d.source_files.clone());
        let is_upgrade = match (d.level, base_level) {
            (Some(lvl), Some(bl)) => lvl > bl,
            _ => false,
        };
        if is_upgrade {
            for h in d.hals {
                upgrade_hals
                    .entry((h.format.clone(), h.name.clone()))
                    .or_default()
                    .push(h);
            }
        } else {
            base_docs.push(d);
        }
    }

    // Add base + device-matrix HALs, enriching each with accepted upgrade versions from level > base_level.
    let mut seen_base_keys: BTreeSet<(String, String)> = BTreeSet::new();
    for d in base_docs {
        for mut h in d.hals {
            let key = (h.format.clone(), h.name.clone());
            seen_base_keys.insert(key.clone());
            if let Some(ups) = upgrade_hals.get(&key) {
                for up in ups {
                    h.hidl_versions.extend(up.hidl_versions.iter().cloned());
                    h.aidl_versions.extend(up.aidl_versions.iter().cloned());
                }
                h.hidl_versions = dedup_preserve_order(h.hidl_versions);
                h.aidl_versions = dedup_preserve_order(h.aidl_versions);
            }
            out.hals.push(h);
        }
    }

    // HALs introduced strictly in higher FCM levels (> base_level) are optional for target-level N.
    for (key, ups) in upgrade_hals {
        if seen_base_keys.contains(&key) {
            continue;
        }
        let mut iter = ups.into_iter();
        if let Some(mut merged) = iter.next() {
            merged.optional = true;
            for up in iter {
                merged.hidl_versions.extend(up.hidl_versions);
                merged.aidl_versions.extend(up.aidl_versions);
                merged.instances.extend(up.instances);
            }
            merged.hidl_versions = dedup_preserve_order(merged.hidl_versions);
            merged.aidl_versions = dedup_preserve_order(merged.aidl_versions);
            merged.instances = dedup_preserve_order(merged.instances);
            out.hals.push(merged);
        }
    }

    out
}

fn merge_vintf_docs(docs: Vec<VintfDocument>, expected_root: &str) -> VintfDocument {
    let mut out = VintfDocument {
        root_tag: expected_root.to_string(),
        ..Default::default()
    };
    for single in docs {
        if out.doc_type.is_none() {
            out.doc_type = single.doc_type;
        }
        if let Some(tl) = single.target_level {
            out.target_level = Some(tl);
        }
        if let Some(lvl) = single.level {
            out.level = Some(lvl);
        }
        if single.is_legacy {
            out.is_legacy = true;
        }
        out.hals.extend(single.hals);
        out.source_files.extend(single.source_files);
    }
    out
}

// =============================================================================
// Compatibility Matching Engine
// =============================================================================

fn hidl_manifest_satisfies_matrix(
    manifest_vers: &[HidlVersionRange],
    matrix_vers: &[HidlVersionRange],
) -> bool {
    if matrix_vers.is_empty() {
        return true;
    }
    // A matrix HAL entry is satisfied if ANY matrix version range is satisfied by
    // ANY manifest version with matching major and manifest_minor >= matrix.min_minor.
    for mat in matrix_vers {
        for man in manifest_vers {
            if man.major == mat.major && man.max_minor >= mat.min_minor {
                return true;
            }
        }
    }
    false
}

fn aidl_manifest_satisfies_matrix(
    manifest_vers: &[AidlVersionRange],
    matrix_vers: &[AidlVersionRange],
) -> bool {
    if matrix_vers.is_empty() {
        return true;
    }
    // Forward-compatible AIDL: manifest version >= matrix minimum required version.
    for mat in matrix_vers {
        for man in manifest_vers {
            if man.max_version >= mat.min_version {
                return true;
            }
        }
    }
    false
}

fn instance_matches(manifest_inst: &VintfHalInstance, matrix_inst: &VintfHalInstance) -> bool {
    if manifest_inst.interface != matrix_inst.interface {
        return false;
    }
    if matrix_inst.is_regex {
        regex::Regex::new(&format!("^(?:{})$", matrix_inst.instance))
            .map(|re| re.is_match(&manifest_inst.instance))
            .unwrap_or(false)
    } else if manifest_inst.is_regex {
        regex::Regex::new(&format!("^(?:{})$", manifest_inst.instance))
            .map(|re| re.is_match(&matrix_inst.instance))
            .unwrap_or(false)
    } else {
        manifest_inst.instance == matrix_inst.instance
    }
}

fn format_hidl_list(vers: &[HidlVersionRange]) -> String {
    if vers.is_empty() {
        return "(none)".to_string();
    }
    vers.iter()
        .map(|v| {
            if v.min_minor == v.max_minor {
                format!("{}.{}", v.major, v.min_minor)
            } else {
                format!("{}.{}-{}", v.major, v.min_minor, v.max_minor)
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn format_aidl_list(vers: &[AidlVersionRange]) -> String {
    if vers.is_empty() {
        return "(none)".to_string();
    }
    vers.iter()
        .map(|v| {
            if v.min_version == v.max_version {
                format!("v{}", v.min_version)
            } else {
                format!("v{}-{}", v.min_version, v.max_version)
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Evaluates compatibility between a parsed VINTF manifest and compatibility matrix.
pub fn evaluate_vintf_docs(
    manifest: &VintfDocument,
    matrix: &VintfDocument,
    direction: VintfDirection,
) -> VintfCheckReport {
    let mut findings = Vec::new();

    // Index manifest HALs by (format, name).
    // Per AOSP libvintf, `<hal ... override="true">` replaces prior declarations of that HAL;
    // when it declares no versions and no instances (empty disable tag), it removes the HAL.
    let mut manifest_map: BTreeMap<(String, String), Vec<&VintfHalEntry>> = BTreeMap::new();
    for h in &manifest.hals {
        let key = (h.format.clone(), h.name.clone());
        let is_empty_disable = h.is_override
            && h.hidl_versions.is_empty()
            && h.aidl_versions.is_empty()
            && h.instances.is_empty();
        if is_empty_disable {
            manifest_map.remove(&key);
            continue;
        }
        if h.is_override {
            manifest_map.insert(key, vec![h]);
        } else {
            manifest_map.entry(key).or_default().push(h);
        }
    }

    // Target-level / FCM level check
    if let (Some(m_tl), Some(mat_lvl)) = (manifest.target_level, matrix.level) {
        if m_tl != mat_lvl {
            findings.push(VintfFinding {
                severity: VintfSeverity::Warn,
                code: "TARGET_LEVEL_MISMATCH".to_string(),
                hal: None,
                message: format!(
                    "FCM target-level divergence: manifest target-level={m_tl} vs matrix level={mat_lvl}"
                ),
            });
        } else {
            findings.push(VintfFinding {
                severity: VintfSeverity::Info,
                code: "TARGET_LEVEL_MATCH".to_string(),
                hal: None,
                message: format!("FCM level matches (target-level={m_tl}, matrix level={mat_lvl})"),
            });
        }
    }

    for req in &matrix.hals {
        let key = (req.format.clone(), req.name.clone());
        let Some(candidates) = manifest_map.get(&key) else {
            if req.optional {
                findings.push(VintfFinding {
                    severity: VintfSeverity::Warn,
                    code: "MISSING_OPTIONAL_HAL".to_string(),
                    hal: Some(req.name.clone()),
                    message: format!(
                        "Optional {} HAL '{}' in compatibility matrix is not present in manifest",
                        req.format.to_uppercase(),
                        req.name
                    ),
                });
            } else {
                findings.push(VintfFinding {
                    severity: VintfSeverity::Error,
                    code: "MISSING_REQUIRED_HAL".to_string(),
                    hal: Some(req.name.clone()),
                    message: format!(
                        "Required {} HAL '{}' in compatibility matrix is missing from manifest",
                        req.format.to_uppercase(),
                        req.name
                    ),
                });
            }
            continue;
        };

        // Aggregate and deduplicate all manifest versions & instances for this (format, name)
        let mut all_man_hidl = Vec::new();
        let mut all_man_aidl = Vec::new();
        let mut all_man_inst = Vec::new();
        for c in candidates {
            all_man_hidl.extend(c.hidl_versions.iter().cloned());
            all_man_aidl.extend(c.aidl_versions.iter().cloned());
            all_man_inst.extend(c.instances.iter().cloned());
        }
        let all_man_hidl = dedup_preserve_order(all_man_hidl);
        let all_man_aidl = dedup_preserve_order(all_man_aidl);
        let all_man_inst = dedup_preserve_order(all_man_inst);

        if req.format == "hidl" && !hidl_manifest_satisfies_matrix(&all_man_hidl, &req.hidl_versions) {
            findings.push(VintfFinding {
                severity: VintfSeverity::Error,
                code: "INCOMPATIBLE_HIDL_VERSION".to_string(),
                hal: Some(req.name.clone()),
                message: format!(
                    "HIDL HAL '{}' version mismatch: manifest provides [{}], matrix requires [{}]",
                    req.name,
                    format_hidl_list(&all_man_hidl),
                    format_hidl_list(&req.hidl_versions)
                ),
            });
            continue;
        }

        if req.format == "aidl" && !aidl_manifest_satisfies_matrix(&all_man_aidl, &req.aidl_versions) {
            findings.push(VintfFinding {
                severity: VintfSeverity::Error,
                code: "INCOMPATIBLE_AIDL_VERSION".to_string(),
                hal: Some(req.name.clone()),
                message: format!(
                    "AIDL HAL '{}' version mismatch: manifest provides [{}], matrix requires [{}]",
                    req.name,
                    format_aidl_list(&all_man_aidl),
                    format_aidl_list(&req.aidl_versions)
                ),
            });
            continue;
        }

        // Check required interface/instance entries if specified on both sides (or matrix)
        let mut seen_missing = BTreeSet::new();
        for req_inst in &req.instances {
            let matched = all_man_inst
                .iter()
                .any(|mi| instance_matches(mi, req_inst));
            if !matched {
                let id = format!("{}/{}", req_inst.interface, req_inst.instance);
                if seen_missing.insert(id.clone()) {
                    if req.optional {
                        findings.push(VintfFinding {
                            severity: VintfSeverity::Warn,
                            code: "MISSING_OPTIONAL_INSTANCE".to_string(),
                            hal: Some(req.name.clone()),
                            message: format!(
                                "Optional {} HAL '{}' missing instance '{}'",
                                req.format.to_uppercase(),
                                req.name,
                                id
                            ),
                        });
                    } else {
                        findings.push(VintfFinding {
                            severity: VintfSeverity::Error,
                            code: "MISSING_REQUIRED_INSTANCE".to_string(),
                            hal: Some(req.name.clone()),
                            message: format!(
                                "Required {} HAL '{}' missing instance '{}' in manifest",
                                req.format.to_uppercase(),
                                req.name,
                                id
                            ),
                        });
                    }
                }
            }
        }
    }

    let error_count = findings
        .iter()
        .filter(|f| f.severity == VintfSeverity::Error)
        .count();
    let warn_count = findings
        .iter()
        .filter(|f| f.severity == VintfSeverity::Warn)
        .count();
    let info_count = findings
        .iter()
        .filter(|f| f.severity == VintfSeverity::Info)
        .count();

    VintfCheckReport {
        direction,
        compatible: error_count == 0,
        error_count,
        warn_count,
        info_count,
        manifest_files: manifest.source_files.clone(),
        matrix_files: matrix.source_files.clone(),
        manifest_target_level: manifest.target_level,
        matrix_level: matrix.level,
        manifest_hal_count: manifest.hals.len(),
        matrix_hal_count: matrix.hals.len(),
        findings,
    }
}

/// Checks one manifest set against one compatibility matrix set.
pub fn check_vintf_pair(
    manifest_xmls: &[PathBuf],
    matrix_xmls: &[PathBuf],
    direction: VintfDirection,
) -> TsuResult<VintfCheckReport> {
    let manifest = parse_vintf_files(manifest_xmls, "manifest")?;
    if matrix_xmls.is_empty() {
        return Err(TsuError::InvalidArgument(
            "No VINTF compatibility-matrix XML files provided".to_string(),
        ));
    }
    let mut matrix_docs = Vec::with_capacity(matrix_xmls.len());
    for p in matrix_xmls {
        matrix_docs.push(parse_single_vintf_file(p, "compatibility-matrix")?);
    }
    let matrix = if direction == VintfDirection::FrameworkMatrixVsVendorManifest {
        combine_framework_matrices(matrix_docs, manifest.target_level)
    } else {
        merge_vintf_docs(matrix_docs, "compatibility-matrix")
    };
    Ok(evaluate_vintf_docs(&manifest, &matrix, direction))
}

/// Runs a bidirectional Android VINTF check:
/// 1) Framework compatibility matrix vs. Vendor manifest
/// 2) Vendor compatibility matrix vs. Framework manifest
pub fn check_vintf_bidirectional(
    framework_manifests: &[PathBuf],
    framework_matrices: &[PathBuf],
    vendor_manifests: &[PathBuf],
    vendor_matrices: &[PathBuf],
) -> TsuResult<VintfBidirectionalReport> {
    let fw_vs_vendor = if !vendor_manifests.is_empty() && !framework_matrices.is_empty() {
        Some(check_vintf_pair(
            vendor_manifests,
            framework_matrices,
            VintfDirection::FrameworkMatrixVsVendorManifest,
        )?)
    } else {
        None
    };

    let vendor_vs_fw = if !framework_manifests.is_empty() && !vendor_matrices.is_empty() {
        Some(check_vintf_pair(
            framework_manifests,
            vendor_matrices,
            VintfDirection::VendorMatrixVsFrameworkManifest,
        )?)
    } else {
        None
    };

    if fw_vs_vendor.is_none() && vendor_vs_fw.is_none() {
        return Err(TsuError::InvalidArgument(
            "Provide at least one manifest + compatibility-matrix pair to check".to_string(),
        ));
    }

    let error_count = fw_vs_vendor.as_ref().map(|r| r.error_count).unwrap_or(0)
        + vendor_vs_fw.as_ref().map(|r| r.error_count).unwrap_or(0);
    let warn_count = fw_vs_vendor.as_ref().map(|r| r.warn_count).unwrap_or(0)
        + vendor_vs_fw.as_ref().map(|r| r.warn_count).unwrap_or(0);

    Ok(VintfBidirectionalReport {
        compatible: error_count == 0,
        error_count,
        warn_count,
        framework_matrix_vs_vendor_manifest: fw_vs_vendor,
        vendor_matrix_vs_framework_manifest: vendor_vs_fw,
    })
}

/// Discovers `manifest*.xml` / `compatibility_matrix*.xml` fragments in an `etc/vintf` directory.
pub fn discover_vintf_xmls(vintf_dir: &Path) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let mut manifests = Vec::new();
    let mut matrices = Vec::new();

    if !vintf_dir.is_dir() {
        return (manifests, matrices);
    }
    for entry in walkdir::WalkDir::new(vintf_dir)
        .max_depth(3)
        .into_iter()
        .filter_map(|e| e.ok())
    {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        if !lower.ends_with(".xml") {
            continue;
        }
        if lower.contains("compatibility_matrix") {
            matrices.push(p.to_path_buf());
        } else if lower.contains("manifest") || p.parent().and_then(|d| d.file_name()).and_then(|n| n.to_str()) == Some("manifest") {
            manifests.push(p.to_path_buf());
        }
    }
    manifests.sort();
    matrices.sort();
    (manifests, matrices)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    const VENDOR_MANIFEST_OK: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<manifest version="1.0" type="device" target-level="8">
    <hal format="aidl">
        <name>android.hardware.power</name>
        <version>4</version>
        <interface>
            <name>IPower</name>
            <instance>default</instance>
        </interface>
    </hal>
    <hal format="hidl">
        <name>android.hardware.audio</name>
        <transport>hwbinder</transport>
        <fqname>@7.1::IDevicesFactory/default</fqname>
    </hal>
</manifest>
"#;

    const FW_MATRIX_OK: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<compatibility-matrix version="1.0" type="framework" level="8">
    <hal format="aidl" optional="false">
        <name>android.hardware.power</name>
        <version>2-4</version>
        <interface>
            <name>IPower</name>
            <instance>default</instance>
        </interface>
    </hal>
    <hal format="hidl" optional="false">
        <name>android.hardware.audio</name>
        <version>7.0-1</version>
        <interface>
            <name>IDevicesFactory</name>
            <instance>default</instance>
        </interface>
    </hal>
</compatibility-matrix>
"#;

    #[test]
    fn matching_aidl_and_hidl_manifest_and_matrix_passes() {
        let tmp = TempDir::new().unwrap();
        let man = tmp.path().join("manifest.xml");
        let mat = tmp.path().join("compatibility_matrix.xml");
        fs::write(&man, VENDOR_MANIFEST_OK).unwrap();
        fs::write(&mat, FW_MATRIX_OK).unwrap();

        let rep = check_vintf_pair(
            &[man],
            &[mat],
            VintfDirection::FrameworkMatrixVsVendorManifest,
        )
        .unwrap();
        assert!(rep.compatible, "Expected compatible, findings: {:?}", rep.findings);
        assert_eq!(rep.error_count, 0);
        assert_eq!(rep.warn_count, 0);
        assert_eq!(rep.manifest_target_level, Some(8));
        assert_eq!(rep.matrix_level, Some(8));
    }

    #[test]
    fn missing_required_hal_fails_with_error() {
        let tmp = TempDir::new().unwrap();
        let man = tmp.path().join("manifest.xml");
        let mat = tmp.path().join("compatibility_matrix.xml");
        fs::write(&man, VENDOR_MANIFEST_OK).unwrap();
        fs::write(
            &mat,
            r#"<compatibility-matrix version="1.0" type="framework" level="8">
                <hal format="aidl" optional="false">
                    <name>android.hardware.health</name>
                    <version>2</version>
                    <interface><name>IHealth</name><instance>default</instance></interface>
                </hal>
            </compatibility-matrix>"#,
        )
        .unwrap();

        let rep = check_vintf_pair(
            &[man],
            &[mat],
            VintfDirection::FrameworkMatrixVsVendorManifest,
        )
        .unwrap();
        assert!(!rep.compatible);
        assert_eq!(rep.error_count, 1);
        assert_eq!(rep.findings[1].code, "MISSING_REQUIRED_HAL");
        assert_eq!(
            rep.findings[1].hal.as_deref(),
            Some("android.hardware.health")
        );
    }

    #[test]
    fn missing_optional_hal_warns_only_and_stays_compatible() {
        let tmp = TempDir::new().unwrap();
        let man = tmp.path().join("manifest.xml");
        let mat = tmp.path().join("compatibility_matrix.xml");
        fs::write(&man, VENDOR_MANIFEST_OK).unwrap();
        fs::write(
            &mat,
            r#"<compatibility-matrix version="1.0" type="framework" level="8">
                <hal format="aidl" optional="true">
                    <name>android.hardware.biometrics.face</name>
                    <version>3</version>
                </hal>
            </compatibility-matrix>"#,
        )
        .unwrap();

        let rep = check_vintf_pair(
            &[man],
            &[mat],
            VintfDirection::FrameworkMatrixVsVendorManifest,
        )
        .unwrap();
        assert!(rep.compatible);
        assert_eq!(rep.error_count, 0);
        assert_eq!(rep.warn_count, 1);
        assert!(rep
            .findings
            .iter()
            .any(|f| f.code == "MISSING_OPTIONAL_HAL" && f.severity == VintfSeverity::Warn));
    }

    #[test]
    fn incompatible_aidl_and_hidl_versions_and_level_divergence_reported() {
        let tmp = TempDir::new().unwrap();
        let man = tmp.path().join("manifest.xml");
        let mat = tmp.path().join("compatibility_matrix.xml");
        fs::write(
            &man,
            r#"<manifest version="1.0" type="device" target-level="6">
                <hal format="aidl">
                    <name>android.hardware.power</name>
                    <version>1</version>
                    <interface><name>IPower</name><instance>default</instance></interface>
                </hal>
                <hal format="hidl">
                    <name>android.hardware.audio</name>
                    <version>6.0</version>
                    <interface><name>IDevicesFactory</name><instance>default</instance></interface>
                </hal>
            </manifest>"#,
        )
        .unwrap();
        fs::write(
            &mat,
            r#"<compatibility-matrix version="1.0" type="framework" level="8">
                <hal format="aidl">
                    <name>android.hardware.power</name>
                    <version>3</version>
                </hal>
                <hal format="hidl">
                    <name>android.hardware.audio</name>
                    <version>7.0-1</version>
                </hal>
            </compatibility-matrix>"#,
        )
        .unwrap();

        let rep = check_vintf_pair(
            &[man],
            &[mat],
            VintfDirection::FrameworkMatrixVsVendorManifest,
        )
        .unwrap();
        assert!(!rep.compatible);
        assert_eq!(rep.error_count, 2);
        assert_eq!(rep.warn_count, 1);
        assert!(rep
            .findings
            .iter()
            .any(|f| f.code == "INCOMPATIBLE_AIDL_VERSION"));
        assert!(rep
            .findings
            .iter()
            .any(|f| f.code == "INCOMPATIBLE_HIDL_VERSION"));
        assert!(rep
            .findings
            .iter()
            .any(|f| f.code == "TARGET_LEVEL_MISMATCH"));
    }

    #[test]
    fn bidirectional_audit_and_malformed_xml_rejection() {
        let tmp = TempDir::new().unwrap();
        let v_man = tmp.path().join("vendor_manifest.xml");
        let f_mat = tmp.path().join("fw_matrix.xml");
        let f_man = tmp.path().join("fw_manifest.xml");
        let v_mat = tmp.path().join("vendor_matrix.xml");

        fs::write(&v_man, VENDOR_MANIFEST_OK).unwrap();
        fs::write(&f_mat, FW_MATRIX_OK).unwrap();
        fs::write(
            &f_man,
            r#"<manifest version="1.0" type="framework">
                <hal format="hidl">
                    <name>android.frameworks.sensorservice</name>
                    <version>1.0</version>
                    <interface><name>ISensorManager</name><instance>default</instance></interface>
                </hal>
            </manifest>"#,
        )
        .unwrap();
        fs::write(
            &v_mat,
            r#"<compatibility-matrix version="1.0" type="device">
                <hal format="hidl" optional="false">
                    <name>android.frameworks.sensorservice</name>
                    <version>1.0</version>
                    <interface><name>ISensorManager</name><instance>default</instance></interface>
                </hal>
            </compatibility-matrix>"#,
        )
        .unwrap();

        let bi = check_vintf_bidirectional(&[f_man], &[f_mat], &[v_man], &[v_mat]).unwrap();
        assert!(bi.compatible);
        assert_eq!(bi.error_count, 0);
        assert!(bi.framework_matrix_vs_vendor_manifest.is_some());
        assert!(bi.vendor_matrix_vs_framework_manifest.is_some());

        let broken = tmp.path().join("broken.xml");
        fs::write(&broken, "<manifest><hal></wrong></manifest>").unwrap();
        assert!(parse_vintf_files(&[broken], "manifest").is_err());
    }

    #[test]
    fn override_true_disabled_optional_hal_passes_with_zero_errors() {
        let tmp = TempDir::new().unwrap();
        let man = tmp.path().join("vendor_manifest.xml");
        let mat = tmp.path().join("compatibility_matrix.2.xml");

        // Real Samsung One UI 2.0 pattern: empty override="true" disables QTI/deprecated HALs,
        // while a second override="true" with versions re-declares android.hardware.radio.
        fs::write(
            &man,
            r#"<manifest version="1.0" type="device" target-level="2">
                <hal format="hidl" override="true">
                    <name>android.hardware.radio.deprecated</name>
                    <transport>hwbinder</transport>
                </hal>
                <hal format="hidl" override="true">
                    <name>com.qualcomm.qti.dpm.api</name>
                    <transport>hwbinder</transport>
                </hal>
                <hal format="hidl" override="true">
                    <name>android.hardware.radio</name>
                    <transport>hwbinder</transport>
                </hal>
                <hal format="hidl" override="true">
                    <name>android.hardware.radio</name>
                    <transport>hwbinder</transport>
                    <version>1.4</version>
                    <interface><name>IRadio</name><instance>slot1</instance></interface>
                </hal>
            </manifest>"#,
        )
        .unwrap();
        fs::write(
            &mat,
            r#"<compatibility-matrix version="1.0" type="framework" level="2">
                <hal format="hidl" optional="true">
                    <name>android.hardware.radio.deprecated</name>
                    <version>1.0</version>
                </hal>
                <hal format="hidl" optional="true">
                    <name>com.qualcomm.qti.dpm.api</name>
                    <version>1.0</version>
                </hal>
                <hal format="hidl" optional="false">
                    <name>android.hardware.radio</name>
                    <version>1.0-4</version>
                    <interface><name>IRadio</name><instance>slot1</instance></interface>
                </hal>
            </compatibility-matrix>"#,
        )
        .unwrap();

        let rep = check_vintf_pair(
            &[man],
            &[mat],
            VintfDirection::FrameworkMatrixVsVendorManifest,
        )
        .unwrap();
        assert!(
            rep.compatible,
            "Disabled optional HALs must not emit errors; got: {:?}",
            rep.findings
        );
        assert_eq!(rep.error_count, 0);
        assert_eq!(rep.warn_count, 2);
        assert!(rep
            .findings
            .iter()
            .all(|f| f.code != "INCOMPATIBLE_HIDL_VERSION"));
    }

    #[test]
    fn multi_level_fcm_combines_higher_level_upgrades_for_target_level_2_vendor() {
        let tmp = TempDir::new().unwrap();
        let man = tmp.path().join("vendor_manifest.xml");
        let fcm1 = tmp.path().join("compatibility_matrix.1.xml");
        let fcm2 = tmp.path().join("compatibility_matrix.2.xml");
        let fcm4 = tmp.path().join("compatibility_matrix.4.xml");
        let legacy = tmp.path().join("compatibility_matrix.legacy.xml");

        fs::write(
            &man,
            r#"<manifest version="1.0" type="device" target-level="2">
                <hal format="hidl">
                    <name>android.hardware.audio</name>
                    <transport>hwbinder</transport>
                    <version>5.0</version>
                    <interface><name>IDevicesFactory</name><instance>default</instance></interface>
                    <fqname>@5.0::IDevicesFactory/default</fqname>
                </hal>
                <hal format="hidl">
                    <name>android.hardware.health</name>
                    <transport>hwbinder</transport>
                    <version>2.0</version>
                    <interface><name>IHealth</name><instance>default</instance></interface>
                    <fqname>@2.0::IHealth/default</fqname>
                </hal>
            </manifest>"#,
        )
        .unwrap();
        fs::write(
            &fcm1,
            r#"<compatibility-matrix version="1.0" type="framework" level="1">
                <hal format="hidl" optional="false">
                    <name>android.hardware.old_only</name>
                    <version>1.0</version>
                </hal>
            </compatibility-matrix>"#,
        )
        .unwrap();
        fs::write(
            &fcm2,
            r#"<compatibility-matrix version="1.0" type="framework" level="2">
                <hal format="hidl" optional="false">
                    <name>android.hardware.audio</name>
                    <version>2.0</version>
                    <interface><name>IDevicesFactory</name><instance>default</instance></interface>
                </hal>
                <hal format="hidl" optional="true">
                    <name>android.hardware.health</name>
                    <version>1.0</version>
                    <interface><name>IHealth</name><instance>default</instance></interface>
                </hal>
            </compatibility-matrix>"#,
        )
        .unwrap();
        fs::write(
            &fcm4,
            r#"<compatibility-matrix version="1.0" type="framework" level="4">
                <hal format="hidl" optional="false">
                    <name>android.hardware.audio</name>
                    <version>5.0</version>
                    <interface><name>IDevicesFactory</name><instance>default</instance></interface>
                </hal>
                <hal format="hidl" optional="false">
                    <name>android.hardware.health</name>
                    <version>2.0</version>
                    <interface><name>IHealth</name><instance>default</instance></interface>
                </hal>
                <hal format="hidl" optional="false">
                    <name>android.hardware.level4_only</name>
                    <version>1.0</version>
                </hal>
            </compatibility-matrix>"#,
        )
        .unwrap();
        fs::write(
            &legacy,
            r#"<compatibility-matrix version="1.0" type="framework" level="legacy">
                <hal format="hidl" optional="false">
                    <name>android.hardware.legacy_only</name>
                    <version>1.0</version>
                </hal>
            </compatibility-matrix>"#,
        )
        .unwrap();

        let rep = check_vintf_pair(
            &[man],
            &[fcm1, fcm2, fcm4, legacy],
            VintfDirection::FrameworkMatrixVsVendorManifest,
        )
        .unwrap();
        assert!(
            rep.compatible,
            "Upgraded audio@5.0 & health@2.0 must pass against combined FCM 2+4; got: {:?}",
            rep.findings
        );
        assert_eq!(rep.error_count, 0);
        assert_eq!(rep.matrix_level, Some(2));
        assert!(rep.findings.iter().any(|f| f.code == "TARGET_LEVEL_MATCH"));
    }

    #[test]
    fn duplicate_version_and_fqname_entries_are_deduplicated() {
        let tmp = TempDir::new().unwrap();
        let man = tmp.path().join("manifest.xml");
        let mat = tmp.path().join("matrix.xml");
        fs::write(
            &man,
            r#"<manifest version="1.0" type="device" target-level="2">
                <hal format="hidl">
                    <name>android.hardware.health</name>
                    <transport>hwbinder</transport>
                    <version>2.0</version>
                    <interface><name>IHealth</name><instance>default</instance><instance>sehhealth</instance></interface>
                    <fqname>@2.0::IHealth/default</fqname>
                    <fqname>@2.0::IHealth/sehhealth</fqname>
                </hal>
            </manifest>"#,
        )
        .unwrap();
        fs::write(
            &mat,
            r#"<compatibility-matrix version="1.0" type="framework" level="2">
                <hal format="hidl" optional="false">
                    <name>android.hardware.health</name>
                    <version>1.0</version>
                </hal>
            </compatibility-matrix>"#,
        )
        .unwrap();

        let doc = parse_vintf_files(&[man.clone()], "manifest").unwrap();
        assert_eq!(doc.hals[0].hidl_versions.len(), 1);
        assert_eq!(doc.hals[0].instances.len(), 2);

        let rep = check_vintf_pair(&[man], &[mat], VintfDirection::FrameworkMatrixVsVendorManifest)
            .unwrap();
        assert_eq!(rep.error_count, 1);
        let msg = &rep.findings.iter().find(|f| f.code == "INCOMPATIBLE_HIDL_VERSION").unwrap().message;
        assert!(
            msg.contains("manifest provides [2.0]"),
            "Expected deduplicated [2.0], got: {msg}"
        );
    }

    #[test]
    fn native_stable_c_fqname_without_double_colon_parses_cleanly() {
        let tmp = TempDir::new().unwrap();
        let man = tmp.path().join("mapper.mediatek.xml");
        fs::write(
            &man,
            r#"<manifest version="8.0" type="device">
                <hal format="native">
                    <name>mapper</name>
                    <fqname>@5.0/mediatek</fqname>
                </hal>
            </manifest>"#,
        )
        .unwrap();

        let doc = parse_vintf_files(&[man], "manifest").unwrap();
        assert_eq!(doc.hals.len(), 1);
        assert_eq!(doc.hals[0].format, "native");
        assert_eq!(doc.hals[0].name, "mapper");
        assert_eq!(doc.hals[0].instances.len(), 1);
        assert_eq!(doc.hals[0].instances[0].instance, "mediatek");
    }

    #[test]
    fn android16_v9_framework_matrix_defaults_omitted_optional_to_true_while_device_matrix_stays_required() {
        let tmp = TempDir::new().unwrap();
        let v_man = tmp.path().join("vendor_manifest.xml");
        let f_mat_v9 = tmp.path().join("compatibility_matrix.202504.xml");
        let f_man = tmp.path().join("fw_manifest.xml");
        let v_mat_v9 = tmp.path().join("vendor_matrix.xml");

        fs::write(
            &v_man,
            r#"<manifest version="9.0" type="device" target-level="202504">
                <hal format="aidl">
                    <name>android.hardware.power</name>
                    <version>5</version>
                    <interface><name>IPower</name><instance>default</instance></interface>
                </hal>
            </manifest>"#,
        )
        .unwrap();
        // Android 16 schema v9.0 framework matrix: omitted `optional` = optional=true,
        // explicit `optional="false"` = required.
        fs::write(
            &f_mat_v9,
            r#"<compatibility-matrix version="9.0" type="framework" level="202504">
                <hal format="aidl" optional="false">
                    <name>android.hardware.power</name>
                    <version>1-5</version>
                    <interface><name>IPower</name><instance>default</instance></interface>
                </hal>
                <hal format="aidl">
                    <name>android.hardware.automotive.vehicle</name>
                    <version>1-3</version>
                </hal>
            </compatibility-matrix>"#,
        )
        .unwrap();
        // Framework manifest missing beryl's required vendor.mediatek.hardware.mbrainj
        fs::write(
            &f_man,
            r#"<manifest version="9.0" type="framework"></manifest>"#,
        )
        .unwrap();
        fs::write(
            &v_mat_v9,
            r#"<compatibility-matrix version="9.0" type="device">
                <hal format="aidl">
                    <name>vendor.mediatek.hardware.mbrainj</name>
                    <version>1</version>
                </hal>
            </compatibility-matrix>"#,
        )
        .unwrap();

        let fw_rep = check_vintf_pair(
            &[v_man],
            &[f_mat_v9],
            VintfDirection::FrameworkMatrixVsVendorManifest,
        )
        .unwrap();
        assert!(
            fw_rep.compatible,
            "v9.0 framework matrix omitted-optional automotive HAL must warn only; got: {:?}",
            fw_rep.findings
        );
        assert_eq!(fw_rep.error_count, 0);
        assert_eq!(fw_rep.warn_count, 1);

        let vn_rep = check_vintf_pair(
            &[f_man],
            &[v_mat_v9],
            VintfDirection::VendorMatrixVsFrameworkManifest,
        )
        .unwrap();
        assert!(!vn_rep.compatible);
        assert_eq!(vn_rep.error_count, 1);
        assert_eq!(
            vn_rep.findings[0].hal.as_deref(),
            Some("vendor.mediatek.hardware.mbrainj")
        );
    }
}

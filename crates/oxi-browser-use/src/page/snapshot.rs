//! Pure-Rust CDP accessibility tree compaction, deterministic `e1..eN` refs, Shadow DOM &
//! iframe stitching, contextual search, and line-level smart diffs with full fidelity parity
//! against `packages/executor/src/snapshot.ts`.

use std::collections::{BTreeMap, HashMap, HashSet};

use futures_util::future::join3;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::PageError;
use super::cdp_client::{CdpClient, collect_frame_tree_children, frame_url};
use super::content::{is_secret_input_descriptor, scrub_sensitive_text};

const INTERACTIVE_ROLES: &[&str] = &[
    "button",
    "link",
    "textbox",
    "searchbox",
    "combobox",
    "listbox",
    "option",
    "checkbox",
    "radio",
    "switch",
    "slider",
    "spinbutton",
    "tab",
    "menuitem",
    "menuitemcheckbox",
    "menuitemradio",
    "treeitem",
];

const LANDMARK_ROLES: &[&str] = &[
    "banner",
    "navigation",
    "main",
    "complementary",
    "contentinfo",
    "form",
    "region",
    "search",
    "dialog",
    "alertdialog",
    "application",
];

const WRAPPER_ROLES: &[&str] = &[
    "generic",
    "none",
    "presentation",
    "inlinetextbox",
    "linebreak",
    "layouttable",
    "layouttablerow",
    "layouttablecell",
    "paragraph",
    "section",
    "div",
];

const LIVE_REGION_ROLES: &[&str] = &["alert", "status", "log"];

const OUTLINE_EXTRA_ROLES: &[&str] = &[
    "document",
    "rootwebarea",
    "heading",
    "iframe",
    "table",
    "tablist",
    "toolbar",
    "menu",
];

const MAX_LCS_DP_CELLS: usize = 400_000;

/// CDP Accessibility value payload (`Accessibility.AXValue`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RawAxValue {
    /// CDP AX value type name (e.g. `"string"`, `"boolean"`).
    #[serde(rename = "type", default)]
    pub value_type: Option<String>,
    /// Underlying JSON value.
    #[serde(default)]
    pub value: Option<Value>,
}

/// CDP Accessibility node property (`Accessibility.AXProperty`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RawAxProperty {
    /// Property name (e.g. `"checked"`, `"disabled"`, `"expanded"`, `"level"`, `"url"`).
    pub name: String,
    /// Property value.
    pub value: RawAxValue,
}

/// CDP Accessibility tree node (`Accessibility.AXNode`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RawAxNode {
    /// Unique AX node identifier within the frame.
    #[serde(alias = "nodeId")]
    pub node_id: String,
    /// Whether Chrome marked this AX node as ignored.
    #[serde(default)]
    pub ignored: bool,
    /// Accessible role.
    #[serde(default)]
    pub role: Option<RawAxValue>,
    /// Accessible name.
    #[serde(default)]
    pub name: Option<RawAxValue>,
    /// Accessible description.
    #[serde(default)]
    pub description: Option<RawAxValue>,
    /// Accessible value (never emitted for password or secret inputs).
    #[serde(default)]
    pub value: Option<RawAxValue>,
    /// Additional ARIA/CDP properties.
    #[serde(default)]
    pub properties: Vec<RawAxProperty>,
    /// Ordered child AX node IDs.
    #[serde(default, alias = "childIds")]
    pub child_ids: Vec<String>,
    /// Optional parent AX node ID.
    #[serde(default, alias = "parentId")]
    pub parent_id: Option<String>,
    /// Corresponding DOM `backendNodeId`, when backed by a DOM element.
    #[serde(default, alias = "backendDOMNodeId")]
    pub backend_dom_node_id: Option<i64>,
    /// Frame identifier owning this AX node, when present.
    #[serde(default, alias = "frameId")]
    pub frame_id: Option<String>,
}

/// CDP DOM node from either `DOM.getDocument({ depth: -1, pierce: true })` (nested tree) or
/// `DOM.getFlattenedDocument({ depth: -1, pierce: true })` (flat array).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RawDomNode {
    /// Per-document DOM node ID.
    #[serde(alias = "nodeId")]
    pub node_id: i64,
    /// Parent DOM node ID (present in flattened responses).
    #[serde(default, alias = "parentId")]
    pub parent_id: Option<i64>,
    /// Stable CDP backend DOM node ID.
    #[serde(alias = "backendNodeId")]
    pub backend_node_id: i64,
    /// DOM nodeType (`1` = element, `9` = document, `11` = document fragment / shadow root).
    #[serde(alias = "nodeType")]
    pub node_type: i32,
    /// DOM `nodeName`.
    #[serde(alias = "nodeName")]
    pub node_name: String,
    /// Lowercase local tag name when present.
    #[serde(default, alias = "localName")]
    pub local_name: Option<String>,
    /// Text node value when present.
    #[serde(default, alias = "nodeValue")]
    pub node_value: Option<String>,
    /// Flat alternating `[name, value, ...]` attribute list.
    #[serde(default)]
    pub attributes: Vec<String>,
    /// Shadow root type (`"open"` / `"closed"` / `"user-agent"`) when this node is a shadow root.
    #[serde(default, alias = "shadowRootType")]
    pub shadow_root_type: Option<String>,
    /// Attached shadow roots (pierced by CDP).
    #[serde(default, alias = "shadowRoots")]
    pub shadow_roots: Vec<RawDomNode>,
    /// Nested DOM child nodes (present in `DOM.getDocument` responses).
    #[serde(default)]
    pub children: Vec<RawDomNode>,
    /// Embedded document for same-origin `<iframe>` elements.
    #[serde(default, alias = "contentDocument")]
    pub content_document: Option<Box<RawDomNode>>,
    /// Owning frame identifier when present.
    #[serde(default, alias = "frameId")]
    pub frame_id: Option<String>,
}

/// Indexed DOM element metadata keyed by `backend_node_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomNodeMeta {
    /// Stable CDP `backendNodeId`.
    pub backend_node_id: i64,
    /// Lowercase element tag name.
    pub tag_name: String,
    /// Trimmed HTML `id` attribute, if non-empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Trimmed test ID attribute (`data-testid`, `data-test`, or `data-cy`), if non-empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_id: Option<String>,
    /// Parsed element attributes.
    pub attributes: BTreeMap<String, String>,
    /// Whether this element lives inside any Shadow DOM tree.
    pub in_shadow_dom: bool,
    /// Owning frame ID, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_id: Option<String>,
    /// Deterministic fallback CSS chain selector.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub css_selector: Option<String>,
    /// Whether `id` appears exactly once in this document.
    pub is_unique_id: bool,
    /// Whether `test_id` appears exactly once in this document.
    pub is_unique_test_id: bool,
}

/// Locator and provenance metadata attached to a deterministic snapshot ref (`e1`..`eN`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotRefTarget {
    /// Deterministic ref token (e.g. `"e1"`).
    pub ref_id: String,
    /// Normalized accessible role.
    pub role: String,
    /// Accessible name.
    pub name: String,
    /// Stable CDP `backendDOMNodeId`, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend_dom_node_id: Option<i64>,
    /// Owning CDP `frameId`, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_id: Option<String>,
    /// Owning frame URL, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_url: Option<String>,
    /// Opaque current history entry for saved references, when the browser supplies one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history_entry_id: Option<String>,
    /// Owning frame name, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_name: Option<String>,
    /// Flat CDP child session ID for OOPIF targets, when distinct from the main page session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// Owning OOPIF target ID for a verified inline document below that session's root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_root_frame_id: Option<String>,
    /// Lowercase HTML tag name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag_name: Option<String>,
    /// Trimmed HTML `id` attribute, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Trimmed `data-testid` / `data-test` / `data-cy` value, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_id: Option<String>,
    /// Whether `id` is unique within the frame document.
    pub is_unique_id: bool,
    /// Whether `test_id` is unique within the frame document.
    pub is_unique_test_id: bool,
    /// Deterministic CSS fallback selector.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub css_selector: Option<String>,
    /// Whether the target lives inside Shadow DOM.
    pub in_shadow_dom: bool,
    /// Zero-based index disambiguating duplicate `(frame, role, name)` peers.
    pub nth_index: usize,
}

/// Options controlling accessibility snapshot capture, formatting, filtering, and smart diffing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotOptions {
    /// Emit only landmarks, headings, live regions, structural containers, and interactive controls.
    #[serde(default)]
    pub outline: bool,
    /// Emit only interactive controls (`[ref=eN]`).
    #[serde(default)]
    pub interactive_only: bool,
    /// Optional case-insensitive substring or regex filter (when `search_is_regex` is `true` or
    /// wrapped in `/pattern/`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub search: Option<String>,
    /// Treat `search` as a regular expression instead of a case-insensitive substring.
    #[serde(default)]
    pub search_is_regex: bool,
    /// Context lines retained above and below each `search` match (default `5`).
    #[serde(default = "default_context_lines")]
    pub context_lines: usize,
    /// Maximum AX tree traversal depth (default `48`).
    #[serde(default = "default_max_depth")]
    pub max_depth: usize,
    /// Optional previous snapshot text for automatic smart diffing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_snapshot: Option<String>,
    /// Optional frame URL metadata attached to main-frame refs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_url: Option<String>,
    /// Optional frame name metadata attached to main-frame refs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_name: Option<String>,
}

const fn default_context_lines() -> usize {
    5
}

const fn default_max_depth() -> usize {
    48
}

impl Default for SnapshotOptions {
    fn default() -> Self {
        Self {
            outline: false,
            interactive_only: false,
            search: None,
            search_is_regex: false,
            context_lines: default_context_lines(),
            max_depth: default_max_depth(),
            previous_snapshot: None,
            frame_url: None,
            frame_name: None,
        }
    }
}

/// Classification of a [`SmartDiffResult`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SmartDiffKind {
    /// Current snapshot is byte-for-byte identical to the previous snapshot.
    Unchanged,
    /// Compact unified diff is smaller than the full snapshot and `< 50%` of lines changed.
    Diff,
    /// High change ratio or larger diff; emitted the full current snapshot instead.
    Full,
}

/// Smart diff comparison between two snapshots.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SmartDiffResult {
    /// Diff classification (`unchanged`, `diff`, or `full`).
    pub kind: SmartDiffKind,
    /// Rendered output (`"No changes"`, unified hunks, or full snapshot text).
    pub text: String,
    /// Effective line-change ratio in `[0.0, 1.0+]`.
    pub changed_ratio: f64,
    /// Count of added lines.
    pub added_lines: usize,
    /// Count of removed lines.
    pub removed_lines: usize,
}

/// Additional child frame AX + DOM trees stitched into a parent snapshot.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StitchedAxFrame {
    /// Child frame CDP `frameId`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_id: Option<String>,
    /// Child frame URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_url: Option<String>,
    /// Child frame name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_name: Option<String>,
    /// Flat CDP child session ID for OOPIF child frames.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// Child frame AX nodes.
    pub ax_nodes: Vec<RawAxNode>,
    /// Child frame DOM nodes.
    #[serde(default)]
    pub dom_nodes: Vec<RawDomNode>,
}

/// Complete compact accessibility snapshot result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SnapshotResult {
    /// Final rendered text (filtered and/or smart-diffed when requested).
    pub text: String,
    /// Full formatted snapshot text prior to search filtering and smart diffing.
    pub full_text: String,
    /// Deterministic ref map resolving `e1`..`eN` to DOM/ARIA/frame target metadata.
    pub refs: BTreeMap<String, SnapshotRefTarget>,
    /// Number of assigned interactive refs.
    pub ref_count: usize,
    /// Approximate LLM token count (`ceil(text.chars().count() / 4)`).
    pub approx_tokens: usize,
    /// Smart diff metadata when `previous_snapshot` was supplied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff: Option<SmartDiffResult>,
    /// Number of frames included (`1` main frame + stitched child/OOPIF frames).
    pub frame_count: usize,
    /// Number of interactive or named elements resolved inside Shadow DOM.
    pub shadow_element_count: usize,
}

fn parse_attributes(raw: &[String]) -> BTreeMap<String, String> {
    let mut attrs = BTreeMap::new();
    let (pairs, _) = raw.as_chunks::<2>();
    for [key, val] in pairs {
        attrs.insert(key.clone(), val.clone());
    }
    attrs
}

fn extract_test_id(attrs: &BTreeMap<String, String>) -> Option<(&'static str, String)> {
    for attr_name in ["data-testid", "data-test", "data-cy"] {
        if let Some(val) = attrs.get(attr_name) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some((attr_name, trimmed.to_owned()));
            }
        }
    }
    None
}

fn escape_css_attr_value(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

fn escape_css_identifier(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            out.push(ch);
        } else {
            out.push('\\');
            out.push(ch);
        }
    }
    out
}

#[derive(Debug, Clone)]
struct FlatDomEntry {
    node_id: i64,
    parent_id: Option<i64>,
    backend_node_id: i64,
    node_type: i32,
    tag_name: String,
    attrs: BTreeMap<String, String>,
    is_shadow_root: bool,
    in_shadow_dom: bool,
    frame_id: Option<String>,
}

/// Flatten either recursive `DOM.getDocument` trees or flat `DOM.getFlattenedDocument` arrays
/// into a unified list preserving parent pointers and Shadow DOM ancestry.
fn flatten_raw_dom_nodes(nodes: &[RawDomNode]) -> Vec<FlatDomEntry> {
    let mut flat = Vec::new();
    let mut seen_ids = HashSet::new();

    fn walk(
        node: &RawDomNode,
        inherited_parent: Option<i64>,
        inherited_in_shadow: bool,
        inherited_frame: Option<&str>,
        flat: &mut Vec<FlatDomEntry>,
        seen_ids: &mut HashSet<i64>,
    ) {
        let is_shadow_root = node.shadow_root_type.is_some();
        let in_shadow = inherited_in_shadow || is_shadow_root;
        let frame_id = node
            .frame_id
            .clone()
            .or_else(|| inherited_frame.map(str::to_owned));
        let tag_name = node
            .local_name
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(&node.node_name)
            .to_ascii_lowercase();
        let parent_id = node.parent_id.or(inherited_parent);

        if seen_ids.insert(node.node_id) {
            flat.push(FlatDomEntry {
                node_id: node.node_id,
                parent_id,
                backend_node_id: node.backend_node_id,
                node_type: node.node_type,
                tag_name,
                attrs: parse_attributes(&node.attributes),
                is_shadow_root,
                in_shadow_dom: in_shadow,
                frame_id: frame_id.clone(),
            });
        }

        for sr in &node.shadow_roots {
            walk(
                sr,
                Some(node.node_id),
                true,
                frame_id.as_deref(),
                flat,
                seen_ids,
            );
        }
        for child in &node.children {
            walk(
                child,
                Some(node.node_id),
                in_shadow,
                frame_id.as_deref(),
                flat,
                seen_ids,
            );
        }
        if let Some(doc) = &node.content_document {
            walk(
                doc,
                Some(node.node_id),
                false,
                frame_id.as_deref(),
                flat,
                seen_ids,
            );
        }
    }

    for node in nodes {
        walk(node, None, false, None, &mut flat, &mut seen_ids);
    }
    flat
}

/// Index CDP DOM nodes (from either `DOM.getDocument({ depth: -1, pierce: true })` or
/// `DOM.getFlattenedDocument({ depth: -1, pierce: true })`) by `backend_node_id`, tracking Shadow
/// DOM ancestry, unique `#id`, unique `data-testid`/`data-test`/`data-cy`, and fallback CSS
/// selectors.
#[must_use]
pub fn build_dom_metadata_index(nodes: &[RawDomNode]) -> HashMap<i64, DomNodeMeta> {
    let flat = flatten_raw_dom_nodes(nodes);
    let mut by_node_id: HashMap<i64, usize> = HashMap::with_capacity(flat.len());
    let mut id_counts: HashMap<String, usize> = HashMap::new();
    let mut test_id_counts: HashMap<String, usize> = HashMap::new();

    for (idx, entry) in flat.iter().enumerate() {
        by_node_id.insert(entry.node_id, idx);
        if let Some(id) = entry
            .attrs
            .get("id")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            *id_counts.entry(id.to_owned()).or_insert(0) += 1;
        }
        if let Some((_, tid)) = extract_test_id(&entry.attrs) {
            *test_id_counts.entry(tid).or_insert(0) += 1;
        }
    }

    let mut shadow_cache: HashMap<i64, bool> = HashMap::new();
    let is_in_shadow = |start_id: i64, cache: &mut HashMap<i64, bool>| -> bool {
        if let Some(&cached) = cache.get(&start_id) {
            return cached;
        }
        let mut visited = HashSet::new();
        let mut cursor = Some(start_id);
        let mut in_shadow = false;
        while let Some(nid) = cursor {
            if !visited.insert(nid) {
                break;
            }
            let Some(&idx) = by_node_id.get(&nid) else {
                break;
            };
            let entry = &flat[idx];
            if entry.is_shadow_root || entry.in_shadow_dom {
                in_shadow = true;
                break;
            }
            cursor = entry.parent_id;
        }
        cache.insert(start_id, in_shadow);
        in_shadow
    };

    let build_local_selector = |entry: &FlatDomEntry| -> Option<String> {
        let tag = &entry.tag_name;
        if tag.is_empty() || tag.starts_with('#') {
            return None;
        }
        if let Some((attr_name, tid)) = extract_test_id(&entry.attrs) {
            return Some(format!("[{attr_name}=\"{}\"]", escape_css_attr_value(&tid)));
        }
        if let Some(id) = entry
            .attrs
            .get("id")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            && id_counts.get(id).copied().unwrap_or(0) == 1
        {
            return Some(format!("#{}", escape_css_identifier(id)));
        }
        if let Some(name) = entry
            .attrs
            .get("name")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            return Some(format!("{tag}[name=\"{}\"]", escape_css_attr_value(name)));
        }
        if let Some(label) = entry
            .attrs
            .get("aria-label")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            return Some(format!(
                "{tag}[aria-label=\"{}\"]",
                escape_css_attr_value(label)
            ));
        }
        if let Some(ty) = entry
            .attrs
            .get("type")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            return Some(format!("{tag}[type=\"{}\"]", escape_css_attr_value(ty)));
        }
        Some(tag.clone())
    };

    let build_chain_selector = |start_idx: usize| -> Option<String> {
        let mut parts = Vec::new();
        let mut visited = HashSet::new();
        let mut cursor = Some(start_idx);
        let mut steps = 0usize;

        while let Some(idx) = cursor
            && steps < 6
        {
            let entry = &flat[idx];
            if !visited.insert(entry.node_id) {
                break;
            }
            if entry.node_type == 1
                && let Some(seg) = build_local_selector(entry)
            {
                let stop = seg.starts_with('#')
                    || seg.starts_with("[data-testid=")
                    || seg.starts_with("[data-test=")
                    || seg.starts_with("[data-cy=");
                parts.push(seg);
                if stop {
                    break;
                }
                steps += 1;
            }
            cursor = entry
                .parent_id
                .and_then(|pid| by_node_id.get(&pid).copied());
            if cursor.is_some_and(|pidx| flat[pidx].node_type == 9) {
                break;
            }
        }
        if parts.is_empty() {
            return None;
        }
        parts.reverse();
        Some(parts.join(" "))
    };

    let mut index = HashMap::new();
    for (idx, entry) in flat.iter().enumerate() {
        if entry.node_type != 1 {
            continue;
        }
        let id = entry
            .attrs
            .get("id")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let test_id = extract_test_id(&entry.attrs).map(|(_, val)| val);
        let is_unique_id = id
            .as_deref()
            .is_some_and(|i| id_counts.get(i).copied().unwrap_or(0) == 1);
        let is_unique_test_id = test_id
            .as_deref()
            .is_some_and(|t| test_id_counts.get(t).copied().unwrap_or(0) == 1);
        let in_shadow_dom = is_in_shadow(entry.node_id, &mut shadow_cache);
        let css_selector = build_chain_selector(idx);

        index.insert(
            entry.backend_node_id,
            DomNodeMeta {
                backend_node_id: entry.backend_node_id,
                tag_name: entry.tag_name.clone(),
                id,
                test_id,
                attributes: entry.attrs.clone(),
                in_shadow_dom,
                frame_id: entry.frame_id.clone(),
                css_selector,
                is_unique_id,
                is_unique_test_id,
            },
        );
    }
    index
}

fn read_ax_string(val: Option<&RawAxValue>) -> String {
    let Some(inner) = val.and_then(|v| v.value.as_ref()) else {
        return String::new();
    };
    match inner {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        _ => String::new(),
    }
}

fn collapse_inline_whitespace(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut prev_ws = true;
    for ch in text.chars() {
        if ch.is_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(ch);
            prev_ws = false;
        }
    }
    while out.ends_with(' ') {
        out.pop();
    }
    out
}

fn truncate_chars(text: &str, max_len: usize) -> String {
    let count = text.chars().count();
    if count <= max_len {
        return text.to_owned();
    }
    let keep = max_len.saturating_sub(1);
    let prefix: String = text.chars().take(keep).collect();
    format!("{prefix}…")
}

fn get_property_value<'a>(node: &'a RawAxNode, prop_name: &str) -> Option<&'a Value> {
    node.properties
        .iter()
        .find(|prop| prop.name == prop_name)
        .and_then(|prop| prop.value.value.as_ref())
}

struct FormattedNodeSpec<'a> {
    role: String,
    raw_role: String,
    name: String,
    value_text: String,
    annotations: Vec<String>,
    is_interactive: bool,
    is_landmark: bool,
    is_wrapper: bool,
    dom_meta: Option<&'a DomNodeMeta>,
}

fn is_dom_secret_input(meta: &DomNodeMeta) -> bool {
    let get_ci = |key: &str| {
        meta.attributes
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.as_str())
    };
    is_secret_input_descriptor(
        &meta.tag_name,
        get_ci("type"),
        get_ci("autocomplete"),
        get_ci("name"),
        get_ci("id"),
    )
}

fn analyze_ax_node<'a>(
    node: &RawAxNode,
    dom_index: &'a HashMap<i64, DomNodeMeta>,
) -> FormattedNodeSpec<'a> {
    let raw_role_str = read_ax_string(node.role.as_ref());
    let raw_role = if raw_role_str.is_empty() {
        "generic".to_owned()
    } else {
        raw_role_str
    };
    let role_lower = raw_role.to_ascii_lowercase();
    let normalized_role = match role_lower.as_str() {
        "rootwebarea" => "document".to_owned(),
        "statictext" => "text".to_owned(),
        "image" => "img".to_owned(),
        _ => role_lower.clone(),
    };

    let dom_meta = node.backend_dom_node_id.and_then(|bid| dom_index.get(&bid));
    let name = collapse_inline_whitespace(&read_ax_string(node.name.as_ref()));

    // STRICT BLIND-CREDENTIAL INVARIANT: never expose password/OTP/secret input values!
    let is_secret_input = dom_meta.is_some_and(is_dom_secret_input);
    let value_text = if is_secret_input {
        String::new()
    } else {
        let raw_val = read_ax_string(node.value.as_ref());
        let collapsed = collapse_inline_whitespace(&raw_val);
        if collapsed.is_empty() {
            String::new()
        } else {
            truncate_chars(&scrub_sensitive_text(&collapsed), 120)
        }
    };

    let mut annotations = Vec::new();
    if normalized_role == "heading"
        && let Some(level) = get_property_value(node, "level").and_then(Value::as_i64)
    {
        annotations.push(format!("level={level}"));
    }
    match get_property_value(node, "checked") {
        Some(Value::Bool(true)) => annotations.push("checked".to_owned()),
        Some(Value::String(s)) if s == "true" => annotations.push("checked".to_owned()),
        Some(Value::String(s)) if s == "mixed" => annotations.push("checked=mixed".to_owned()),
        _ => {}
    }
    match get_property_value(node, "expanded") {
        Some(Value::Bool(true)) => annotations.push("expanded".to_owned()),
        Some(Value::Bool(false)) => annotations.push("collapsed".to_owned()),
        _ => {}
    }
    if get_property_value(node, "selected").and_then(Value::as_bool) == Some(true) {
        annotations.push("selected".to_owned());
    }
    match get_property_value(node, "pressed") {
        Some(Value::Bool(true)) => annotations.push("pressed".to_owned()),
        Some(Value::String(s)) if s == "true" => annotations.push("pressed".to_owned()),
        Some(Value::String(s)) if s == "mixed" => annotations.push("pressed=mixed".to_owned()),
        _ => {}
    }
    if get_property_value(node, "disabled").and_then(Value::as_bool) == Some(true) {
        annotations.push("disabled".to_owned());
    }
    if get_property_value(node, "required").and_then(Value::as_bool) == Some(true) {
        annotations.push("required".to_owned());
    }
    match get_property_value(node, "invalid") {
        Some(Value::Bool(true)) => annotations.push("invalid".to_owned()),
        Some(Value::String(s)) if s != "false" && !s.is_empty() => {
            annotations.push("invalid".to_owned());
        }
        _ => {}
    }
    for (prop_name, label) in [
        ("valuemin", "min"),
        ("valuemax", "max"),
        ("valuenow", "now"),
    ] {
        if let Some(val) = get_property_value(node, prop_name) {
            match val {
                Value::Number(n) => annotations.push(format!("{label}={n}")),
                Value::String(s) if !s.is_empty() => annotations.push(format!("{label}={s}")),
                _ => {}
            }
        }
    }
    if normalized_role == "link"
        && let Some(url_str) = get_property_value(node, "url").and_then(Value::as_str)
        && !url_str.is_empty()
    {
        let safe_url = scrub_sensitive_text(url_str);
        annotations.push(format!("url={}", truncate_chars(&safe_url, 80)));
    }

    let focusable = get_property_value(node, "focusable").and_then(Value::as_bool) == Some(true);
    let editable = match get_property_value(node, "editable") {
        None | Some(Value::Bool(false)) => false,
        Some(Value::String(s)) if s == "false" || s.is_empty() => false,
        Some(_) => true,
    };
    let is_interactive = INTERACTIVE_ROLES.contains(&normalized_role.as_str())
        || editable
        || (focusable && matches!(normalized_role.as_str(), "gridcell" | "cell"));
    let is_landmark = LANDMARK_ROLES.contains(&normalized_role.as_str());
    let is_wrapper = !is_interactive
        && !is_landmark
        && (WRAPPER_ROLES.contains(&role_lower.as_str())
            || (matches!(role_lower.as_str(), "group" | "genericcontainer")
                && name.is_empty()
                && annotations.is_empty()));

    FormattedNodeSpec {
        role: normalized_role,
        raw_role,
        name,
        value_text,
        annotations,
        is_interactive,
        is_landmark,
        is_wrapper,
        dom_meta,
    }
}

fn should_emit_node(
    spec: &FormattedNodeSpec<'_>,
    options: &SnapshotOptions,
    has_visible_children: bool,
) -> bool {
    if options.interactive_only {
        return spec.is_interactive;
    }
    if options.outline {
        if LIVE_REGION_ROLES.contains(&spec.role.as_str()) {
            return has_visible_children || !spec.name.is_empty();
        }
        let raw_lower = spec.raw_role.to_ascii_lowercase();
        return LANDMARK_ROLES.contains(&spec.role.as_str())
            || LIVE_REGION_ROLES.contains(&spec.role.as_str())
            || OUTLINE_EXTRA_ROLES.contains(&raw_lower.as_str())
            || OUTLINE_EXTRA_ROLES.contains(&spec.role.as_str())
            || spec.is_interactive;
    }
    if LIVE_REGION_ROLES.contains(&spec.role.as_str()) && has_visible_children {
        return true;
    }
    if !spec.is_interactive
        && !spec.is_landmark
        && !matches!(
            spec.role.as_str(),
            "document" | "iframe" | "table" | "row" | "list"
        )
        && spec.name.is_empty()
        && spec.value_text.is_empty()
        && spec.annotations.is_empty()
    {
        return false;
    }
    true
}

struct BuildState {
    ref_counter: usize,
    refs: BTreeMap<String, SnapshotRefTarget>,
    role_name_counts: HashMap<String, usize>,
    shadow_element_count: usize,
}

struct FrameRenderContext<'a> {
    options: &'a SnapshotOptions,
    frame_id: Option<&'a str>,
    frame_url: Option<&'a str>,
    frame_name: Option<&'a str>,
    session_id: Option<&'a str>,
    inline_urls: &'a HashMap<&'a str, &'a str>,
}

fn is_ax_document(node: &RawAxNode) -> bool {
    node.role
        .as_ref()
        .and_then(|r| r.value.as_ref())
        .and_then(Value::as_str)
        .is_some_and(|role| role.eq_ignore_ascii_case("RootWebArea"))
}

fn json_quote(text: &str) -> String {
    serde_json::to_string(text).unwrap_or_else(|_| format!("\"{text}\""))
}

fn render_frame_tree(
    ax_nodes: &[RawAxNode],
    dom_index: &HashMap<i64, DomNodeMeta>,
    lines: &mut Vec<String>,
    base_depth: usize,
    frame_ctx: &FrameRenderContext<'_>,
    state: &mut BuildState,
) {
    if ax_nodes.is_empty() {
        return;
    }
    let mut by_id: HashMap<&str, &RawAxNode> = HashMap::with_capacity(ax_nodes.len());
    let mut child_id_set: HashSet<&str> = HashSet::new();
    for node in ax_nodes {
        by_id.insert(node.node_id.as_str(), node);
        for cid in &node.child_ids {
            child_id_set.insert(cid.as_str());
        }
    }
    let mut roots: Vec<&RawAxNode> = ax_nodes
        .iter()
        .filter(|n| !child_id_set.contains(n.node_id.as_str()))
        .collect();
    // A disconnected tree or a dangling parent cannot establish which
    // unidentified document belongs to the requested frame.
    let single_root = match roots.as_slice() {
        [root] if root.parent_id.is_none() => Some(*root),
        _ => None,
    };
    if roots.is_empty()
        && let Some(first) = ax_nodes.first()
    {
        roots.push(first);
    }

    let mut visited: HashSet<&str> = HashSet::new();

    fn has_visible_content<'a>(
        candidate: &'a RawAxNode,
        by_id: &HashMap<&'a str, &'a RawAxNode>,
        dom_index: &HashMap<i64, DomNodeMeta>,
        seen: &mut HashSet<&'a str>,
    ) -> bool {
        if !seen.insert(candidate.node_id.as_str()) {
            return false;
        }
        for cid in &candidate.child_ids {
            let Some(&child) = by_id.get(cid.as_str()) else {
                continue;
            };
            if child.ignored {
                if has_visible_content(child, by_id, dom_index, seen) {
                    return true;
                }
                continue;
            }
            let spec = analyze_ax_node(child, dom_index);
            if spec.role == "text" {
                if !spec.name.is_empty() {
                    return true;
                }
                continue;
            }
            if spec.is_interactive
                || !spec.name.is_empty()
                || !spec.value_text.is_empty()
                || !spec.annotations.is_empty()
            {
                return true;
            }
            if has_visible_content(child, by_id, dom_index, seen) {
                return true;
            }
        }
        false
    }

    struct VisitEnv<'a> {
        by_id: HashMap<&'a str, &'a RawAxNode>,
        dom_index: &'a HashMap<i64, DomNodeMeta>,
        base_depth: usize,
        frame_ctx: &'a FrameRenderContext<'a>,
        single_root: bool,
    }

    #[derive(Clone, Copy)]
    enum AxFrame<'a> {
        Root,
        Id(&'a str),
        Unknown,
    }

    #[derive(Clone, Copy)]
    struct Parent<'a> {
        name: &'a str,
        frame: AxFrame<'a>,
    }

    fn visit<'a>(
        node: &'a RawAxNode,
        depth: usize,
        parent: Option<Parent<'_>>,
        env: &VisitEnv<'a>,
        visited: &mut HashSet<&'a str>,
        lines: &mut Vec<String>,
        state: &mut BuildState,
    ) {
        if !visited.insert(node.node_id.as_str()) || depth > env.frame_ctx.options.max_depth {
            return;
        }
        // CDP often supplies frameId only on RootWebArea. Carry it through
        // skipped nodes too, but never cross an unidentified document boundary.
        let parent_name = parent.map_or("", |p| p.name);
        let frame = match (node.frame_id.as_deref(), parent) {
            (Some(""), _) => AxFrame::Unknown,
            (Some(id), _) if Some(id) == env.frame_ctx.frame_id => AxFrame::Root,
            (Some(id), _) => AxFrame::Id(id),
            (None, None) if env.single_root => AxFrame::Root,
            (None, Some(p)) if !is_ax_document(node) => p.frame,
            _ => AxFrame::Unknown,
        };
        let child_parent = Parent {
            name: parent_name,
            frame,
        };
        let children: Vec<&RawAxNode> = node
            .child_ids
            .iter()
            .filter_map(|cid| env.by_id.get(cid.as_str()).copied())
            .collect();

        if node.ignored {
            for child in children {
                visit(child, depth, Some(child_parent), env, visited, lines, state);
            }
            return;
        }

        let spec = analyze_ax_node(node, env.dom_index);

        if spec.role == "text" {
            if spec.name.is_empty() || spec.name == parent_name {
                return;
            }
            if env.frame_ctx.options.interactive_only || env.frame_ctx.options.outline {
                return;
            }
            let indent = "  ".repeat(depth);
            lines.push(format!(
                "{indent}- text: {}",
                json_quote(&truncate_chars(&spec.name, 160))
            ));
            return;
        }

        if spec.is_wrapper {
            for child in children {
                visit(child, depth, Some(child_parent), env, visited, lines, state);
            }
            return;
        }

        let mut assigned_ref: Option<String> = None;
        if spec.is_interactive {
            state.ref_counter += 1;
            let ref_id = format!("e{}", state.ref_counter);
            let ctx = env.frame_ctx;
            // DOM ancestry may refine the root fallback, but must never
            // override an inline AX document or bridge an unknown boundary.
            let owner = if matches!(frame, AxFrame::Root)
                && node.frame_id.is_none()
                && let Some(id) = spec.dom_meta.and_then(|m| m.frame_id.as_deref())
            {
                AxFrame::Id(id)
            } else {
                frame
            };
            let (frame_id, url, name, session_root_frame_id) = match owner {
                AxFrame::Unknown => (None, None, None, None),
                AxFrame::Id(id) if Some(id) != ctx.frame_id => {
                    let url = ctx.inline_urls.get(id).copied();
                    let root = ctx
                        .frame_id
                        .filter(|_| ctx.session_id.is_some() && url.is_some());
                    (Some(id), url, None, root)
                }
                AxFrame::Root | AxFrame::Id(_) => {
                    (ctx.frame_id, ctx.frame_url, ctx.frame_name, None)
                }
            };
            let frame_key = frame_id.or(url).unwrap_or("main");
            let session_key = ctx.session_id.unwrap_or_default();
            let dup_key = format!("{session_key}\0{frame_key}\0{}\0{}", spec.role, spec.name);
            let nth_index = state.role_name_counts.get(&dup_key).copied().unwrap_or(0);
            state.role_name_counts.insert(dup_key, nth_index + 1);
            let in_shadow_dom = spec.dom_meta.is_some_and(|m| m.in_shadow_dom);
            if in_shadow_dom {
                state.shadow_element_count += 1;
            }

            let target = SnapshotRefTarget {
                ref_id: ref_id.clone(),
                role: spec.role.clone(),
                name: spec.name.clone(),
                backend_dom_node_id: node.backend_dom_node_id,
                frame_id: frame_id.map(str::to_owned),
                frame_url: url.map(str::to_owned),
                history_entry_id: None,
                frame_name: name.map(str::to_owned),
                session_id: ctx.session_id.map(str::to_owned),
                session_root_frame_id: session_root_frame_id.map(str::to_owned),
                tag_name: spec.dom_meta.map(|m| m.tag_name.clone()),
                id: spec.dom_meta.and_then(|m| m.id.clone()),
                test_id: spec.dom_meta.and_then(|m| m.test_id.clone()),
                is_unique_id: spec.dom_meta.is_some_and(|m| m.is_unique_id),
                is_unique_test_id: spec.dom_meta.is_some_and(|m| m.is_unique_test_id),
                css_selector: spec.dom_meta.and_then(|m| m.css_selector.clone()),
                in_shadow_dom,
                nth_index,
            };
            state.refs.insert(ref_id.clone(), target);
            assigned_ref = Some(ref_id);
        } else if spec.dom_meta.is_some_and(|m| m.in_shadow_dom) && !spec.name.is_empty() {
            state.shadow_element_count += 1;
        }

        let has_vis_children = if LIVE_REGION_ROLES.contains(&spec.role.as_str()) {
            let mut seen = HashSet::new();
            has_visible_content(node, &env.by_id, env.dom_index, &mut seen)
        } else {
            false
        };

        let emit = should_emit_node(&spec, env.frame_ctx.options, has_vis_children);
        let next_depth = if emit { depth + 1 } else { depth };

        if emit {
            let indent_level = if env.frame_ctx.options.interactive_only {
                env.base_depth
            } else {
                depth
            };
            let indent = "  ".repeat(indent_level);
            let mut parts = vec![format!("- {}", spec.role)];
            if !spec.name.is_empty() {
                parts.push(json_quote(&truncate_chars(&spec.name, 120)));
            }
            if let Some(ref_id) = &assigned_ref {
                parts.push(format!("[ref={ref_id}]"));
            }
            if !spec.annotations.is_empty() {
                parts.push(format!("[{}]", spec.annotations.join(", ")));
            }
            if !spec.value_text.is_empty() && spec.value_text != spec.name {
                parts.push(format!("value={}", json_quote(&spec.value_text)));
            }
            if spec.dom_meta.is_some_and(|m| m.in_shadow_dom) {
                parts.push("[shadow]".to_owned());
            }
            lines.push(format!("{indent}{}", parts.join(" ")));
        }

        let effective_parent = if spec.name.is_empty() {
            parent_name
        } else {
            spec.name.as_str()
        };
        for child in children {
            visit(
                child,
                next_depth,
                Some(Parent {
                    name: effective_parent,
                    frame,
                }),
                env,
                visited,
                lines,
                state,
            );
        }
    }

    // The standalone formatter has no Page.getFrameTree. Only a single AX
    // document root can identify the frame described by the caller's options.
    let frame_ctx = FrameRenderContext {
        frame_id: frame_ctx.frame_id.or_else(|| {
            single_root
                .filter(|root| is_ax_document(root))
                .and_then(|root| root.frame_id.as_deref())
        }),
        ..*frame_ctx
    };
    let env = VisitEnv {
        by_id,
        dom_index,
        base_depth,
        frame_ctx: &frame_ctx,
        single_root: single_root.is_some(),
    };
    for root in roots {
        visit(root, base_depth, None, &env, &mut visited, lines, state);
    }
}

/// Filter multiline text by case-insensitive substring or regular expression, retaining
/// `±context_lines` around every match and joining disjoint hunks with `...`.
#[must_use]
pub fn filter_lines_with_context(
    text: &str,
    query: &str,
    is_regex: bool,
    context_lines: usize,
) -> String {
    if text.is_empty() {
        return String::new();
    }
    let lines: Vec<&str> = text.split('\n').collect();

    // Support `/pattern/` or `/pattern/i` syntax even when `is_regex` is false.
    let parsed_regex: Option<Regex> = if is_regex {
        Regex::new(query).ok()
    } else if query.len() >= 2 && query.starts_with('/') {
        if let Some(last_slash) = query[1..].rfind('/') {
            let pat = &query[1..=last_slash];
            let flags = &query[last_slash + 2..];
            if flags.chars().all(|c| matches!(c, 'i' | 'm' | 's' | 'g')) {
                let effective = if flags.contains('i') {
                    format!("(?i){pat}")
                } else {
                    pat.to_owned()
                };
                Regex::new(&effective).ok()
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    let lower_query = query.to_lowercase();
    let mut included = vec![false; lines.len()];
    let mut match_count = 0usize;

    for (i, line) in lines.iter().enumerate() {
        let matched = match &parsed_regex {
            Some(re) => re.is_match(line),
            None => line.to_lowercase().contains(&lower_query),
        };
        if matched {
            match_count += 1;
            let start = i.saturating_sub(context_lines);
            let end = (i + context_lines).min(lines.len().saturating_sub(1));
            for slot in &mut included[start..=end] {
                *slot = true;
            }
        }
    }

    if match_count == 0 {
        return format!("No matches for {}", json_quote(query));
    }

    let mut out = Vec::new();
    let mut in_gap = false;
    for (i, line) in lines.iter().enumerate() {
        if included[i] {
            if in_gap && !out.is_empty() {
                out.push("...");
            }
            in_gap = false;
            out.push(*line);
        } else if !out.is_empty() {
            in_gap = true;
        }
    }
    out.join("\n")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DiffOpKind {
    Equal,
    Del,
    Ins,
}

#[derive(Debug, Clone, Copy)]
struct DiffOp<'a> {
    kind: DiffOpKind,
    line: &'a str,
}

fn compute_line_diff_ops<'a>(prev_lines: &[&'a str], curr_lines: &[&'a str]) -> Vec<DiffOp<'a>> {
    let n = prev_lines.len();
    let m = curr_lines.len();

    let mut prefix = 0usize;
    while prefix < n && prefix < m && prev_lines[prefix] == curr_lines[prefix] {
        prefix += 1;
    }
    let mut suffix = 0usize;
    while suffix < n - prefix
        && suffix < m - prefix
        && prev_lines[n - 1 - suffix] == curr_lines[m - 1 - suffix]
    {
        suffix += 1;
    }

    let mid_prev = &prev_lines[prefix..n - suffix];
    let mid_curr = &curr_lines[prefix..m - suffix];
    let a_len = mid_prev.len();
    let b_len = mid_curr.len();

    let mut ops = Vec::with_capacity(n.max(m));
    for &line in &prev_lines[..prefix] {
        ops.push(DiffOp {
            kind: DiffOpKind::Equal,
            line,
        });
    }

    if a_len.saturating_mul(b_len) > MAX_LCS_DP_CELLS {
        for &line in mid_prev {
            ops.push(DiffOp {
                kind: DiffOpKind::Del,
                line,
            });
        }
        for &line in mid_curr {
            ops.push(DiffOp {
                kind: DiffOpKind::Ins,
                line,
            });
        }
    } else {
        let stride = b_len + 1;
        let mut dp = vec![0u32; (a_len + 1) * stride];
        for i in (0..a_len).rev() {
            let a_line = mid_prev[i];
            for j in (0..b_len).rev() {
                if a_line == mid_curr[j] {
                    dp[i * stride + j] = dp[(i + 1) * stride + (j + 1)] + 1;
                } else {
                    let down = dp[(i + 1) * stride + j];
                    let right = dp[i * stride + (j + 1)];
                    dp[i * stride + j] = down.max(right);
                }
            }
        }

        let mut i = 0usize;
        let mut j = 0usize;
        while i < a_len && j < b_len {
            if mid_prev[i] == mid_curr[j] {
                ops.push(DiffOp {
                    kind: DiffOpKind::Equal,
                    line: mid_prev[i],
                });
                i += 1;
                j += 1;
            } else {
                let down = dp[(i + 1) * stride + j];
                let right = dp[i * stride + (j + 1)];
                if down >= right {
                    ops.push(DiffOp {
                        kind: DiffOpKind::Del,
                        line: mid_prev[i],
                    });
                    i += 1;
                } else {
                    ops.push(DiffOp {
                        kind: DiffOpKind::Ins,
                        line: mid_curr[j],
                    });
                    j += 1;
                }
            }
        }
        while i < a_len {
            ops.push(DiffOp {
                kind: DiffOpKind::Del,
                line: mid_prev[i],
            });
            i += 1;
        }
        while j < b_len {
            ops.push(DiffOp {
                kind: DiffOpKind::Ins,
                line: mid_curr[j],
            });
            j += 1;
        }
    }

    for &line in &prev_lines[n - suffix..n] {
        ops.push(DiffOp {
            kind: DiffOpKind::Equal,
            line,
        });
    }
    ops
}

fn render_unified_hunks(ops: &[DiffOp<'_>], context_radius: usize) -> String {
    let change_indices: Vec<usize> = ops
        .iter()
        .enumerate()
        .filter_map(|(i, op)| (op.kind != DiffOpKind::Equal).then_some(i))
        .collect();
    if change_indices.is_empty() {
        return String::new();
    }

    let mut hunks: Vec<(usize, usize)> = Vec::new();
    for idx in change_indices {
        let start = idx.saturating_sub(context_radius);
        let end = (idx + context_radius).min(ops.len().saturating_sub(1));
        if let Some(last) = hunks.last_mut()
            && start <= last.1 + 1
        {
            last.1 = last.1.max(end);
        } else {
            hunks.push((start, end));
        }
    }

    let mut old_line_at = vec![1usize; ops.len() + 1];
    let mut new_line_at = vec![1usize; ops.len() + 1];
    let mut old_num = 1usize;
    let mut new_num = 1usize;
    for (i, op) in ops.iter().enumerate() {
        old_line_at[i] = old_num;
        new_line_at[i] = new_num;
        match op.kind {
            DiffOpKind::Equal => {
                old_num += 1;
                new_num += 1;
            }
            DiffOpKind::Del => old_num += 1,
            DiffOpKind::Ins => new_num += 1,
        }
    }
    old_line_at[ops.len()] = old_num;
    new_line_at[ops.len()] = new_num;

    let mut out = Vec::new();
    for (start, end) in hunks {
        let mut old_count = 0usize;
        let mut new_count = 0usize;
        let mut body = Vec::new();
        for op in &ops[start..=end] {
            match op.kind {
                DiffOpKind::Equal => {
                    old_count += 1;
                    new_count += 1;
                    body.push(format!(" {}", op.line));
                }
                DiffOpKind::Del => {
                    old_count += 1;
                    body.push(format!("-{}", op.line));
                }
                DiffOpKind::Ins => {
                    new_count += 1;
                    body.push(format!("+{}", op.line));
                }
            }
        }
        let old_start = old_line_at[start];
        let new_start = new_line_at[start];
        out.push(format!(
            "@@ -{old_start},{old_count} +{new_start},{new_count} @@"
        ));
        out.extend(body);
    }
    out.join("\n")
}

/// Compute a smart line-level snapshot diff:
/// - Returns [`SmartDiffKind::Unchanged`] (`"No changes"`) when identical.
/// - Returns [`SmartDiffKind::Diff`] (compact unified hunks) when `< 50%` of lines changed and
///   the diff is shorter than `current`.
/// - Returns [`SmartDiffKind::Full`] with `current` otherwise.
#[must_use]
pub fn create_smart_diff(previous: &str, current: &str) -> SmartDiffResult {
    if previous == current {
        return SmartDiffResult {
            kind: SmartDiffKind::Unchanged,
            text: "No changes".to_owned(),
            changed_ratio: 0.0,
            added_lines: 0,
            removed_lines: 0,
        };
    }

    let prev_lines: Vec<&str> = if previous.is_empty() {
        Vec::new()
    } else {
        previous.split('\n').collect()
    };
    let curr_lines: Vec<&str> = if current.is_empty() {
        Vec::new()
    } else {
        current.split('\n').collect()
    };

    let ops = compute_line_diff_ops(&prev_lines, &curr_lines);
    let mut added_lines = 0usize;
    let mut removed_lines = 0usize;
    for op in &ops {
        match op.kind {
            DiffOpKind::Ins => added_lines += 1,
            DiffOpKind::Del => removed_lines += 1,
            DiffOpKind::Equal => {}
        }
    }

    let denominator = prev_lines.len().max(curr_lines.len()).max(1) as f64;
    let changed_ratio = (added_lines + removed_lines) as f64 / (denominator * 2.0);
    let effective_ratio = added_lines.max(removed_lines) as f64 / denominator;
    let diff_text = render_unified_hunks(&ops, 3);

    if effective_ratio < 0.5
        && changed_ratio < 0.5
        && !diff_text.is_empty()
        && diff_text.len() < current.len()
    {
        return SmartDiffResult {
            kind: SmartDiffKind::Diff,
            text: diff_text,
            changed_ratio: effective_ratio,
            added_lines,
            removed_lines,
        };
    }

    SmartDiffResult {
        kind: SmartDiffKind::Full,
        text: current.to_owned(),
        changed_ratio: effective_ratio,
        added_lines,
        removed_lines,
    }
}

/// Pure-Rust accessibility snapshot formatter usable directly in unit tests without live Chrome.
#[must_use]
pub fn format_accessibility_snapshot(
    ax_nodes: &[RawAxNode],
    dom_nodes: &[RawDomNode],
    options: &SnapshotOptions,
    child_frames: &[StitchedAxFrame],
) -> SnapshotResult {
    let main_ctx = FrameRenderContext {
        options,
        frame_id: None,
        frame_url: options.frame_url.as_deref(),
        frame_name: options.frame_name.as_deref(),
        session_id: None,
        inline_urls: &HashMap::new(),
    };
    format_snapshot(ax_nodes, dom_nodes, main_ctx, child_frames, &HashMap::new())
}

type FrameTreeChild = (String, String, Option<String>);

fn format_snapshot(
    ax_nodes: &[RawAxNode],
    dom_nodes: &[RawDomNode],
    main_ctx: FrameRenderContext<'_>,
    child_frames: &[StitchedAxFrame],
    attached_frames: &HashMap<String, Vec<FrameTreeChild>>,
) -> SnapshotResult {
    let options = main_ctx.options;
    let mut state = BuildState {
        ref_counter: 0,
        refs: BTreeMap::new(),
        role_name_counts: HashMap::new(),
        shadow_element_count: 0,
    };

    let mut lines = Vec::new();
    let main_dom_index = build_dom_metadata_index(dom_nodes);
    render_frame_tree(
        ax_nodes,
        &main_dom_index,
        &mut lines,
        0,
        &main_ctx,
        &mut state,
    );

    for child in child_frames {
        let child_dom_index = build_dom_metadata_index(&child.dom_nodes);
        let label = child
            .frame_name
            .as_deref()
            .filter(|s| !s.is_empty())
            .or_else(|| child.frame_url.as_deref().filter(|s| !s.is_empty()))
            .or_else(|| child.frame_id.as_deref().filter(|s| !s.is_empty()))
            .unwrap_or("child");
        let safe_label = scrub_sensitive_text(label);
        lines.push(format!(
            "- iframe {}:",
            json_quote(&truncate_chars(&safe_label, 90))
        ));
        // An attached session has its own frame namespace, even when its
        // tree is unavailable to the standalone formatter.
        let attached_urls = child
            .session_id
            .as_ref()
            .map(|sid| inline_frame_urls(attached_frames.get(sid).map_or(&[], Vec::as_slice)));
        let child_ctx = FrameRenderContext {
            options,
            frame_id: child.frame_id.as_deref(),
            frame_url: child.frame_url.as_deref(),
            frame_name: child.frame_name.as_deref(),
            session_id: child.session_id.as_deref(),
            inline_urls: attached_urls.as_ref().unwrap_or(main_ctx.inline_urls),
        };
        render_frame_tree(
            &child.ax_nodes,
            &child_dom_index,
            &mut lines,
            1,
            &child_ctx,
            &mut state,
        );
    }

    let full_text = lines.join("\n").trim().to_owned();
    let searched_text = match options.search.as_deref() {
        Some(query) => filter_lines_with_context(
            &full_text,
            query,
            options.search_is_regex,
            options.context_lines,
        ),
        None => full_text.clone(),
    };

    let (final_text, diff) = match options.previous_snapshot.as_deref() {
        Some(prev) => {
            let computed = create_smart_diff(prev, &searched_text);
            let txt = computed.text.clone();
            (txt, Some(computed))
        }
        None => (searched_text, None),
    };

    let ref_count = state.refs.len();
    let approx_tokens = final_text.chars().count().div_ceil(4);

    SnapshotResult {
        text: final_text,
        full_text,
        refs: state.refs,
        ref_count,
        approx_tokens,
        diff,
        frame_count: 1 + child_frames.len(),
        shadow_element_count: state.shadow_element_count,
    }
}

/// Normalize a ref string (`"e3"`, `"@e3"`, `"[ref=e3]"`) into canonical `"e3"` form.
pub fn normalize_snapshot_ref(raw_ref: &str) -> Result<String, PageError> {
    let trimmed = raw_ref.trim();
    let lower = trimmed.to_ascii_lowercase();
    let candidate = if let Some(inner) = lower
        .strip_prefix("[ref=")
        .and_then(|s| s.strip_suffix(']'))
    {
        inner
    } else if let Some(inner) = lower.strip_prefix('@') {
        inner
    } else {
        lower.as_str()
    };

    if let Some(digits) = candidate.strip_prefix('e')
        && !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
    {
        return Ok(candidate.to_owned());
    }
    Err(PageError::InvalidRef(format!(
        "invalid snapshot ref {raw_ref:?}: expected e1..eN"
    )))
}

fn parse_dom_nodes_from_cdp(value: &Value) -> Vec<RawDomNode> {
    if let Some(root) = value.get("root")
        && let Ok(node) = serde_json::from_value::<RawDomNode>(root.clone())
    {
        return vec![node];
    }
    if let Some(nodes) = value.get("nodes")
        && let Ok(list) = serde_json::from_value::<Vec<RawDomNode>>(nodes.clone())
    {
        return list;
    }
    Vec::new()
}

fn parse_ax_nodes_from_cdp(value: &Value) -> Vec<RawAxNode> {
    value
        .get("nodes")
        .cloned()
        .and_then(|v| serde_json::from_value::<Vec<RawAxNode>>(v).ok())
        .unwrap_or_default()
}

async fn fetch_dom_nodes(client: &CdpClient, session_id: Option<&str>) -> Vec<RawDomNode> {
    if let Ok(doc) = client
        .send_on_session(
            session_id,
            "DOM.getDocument",
            json!({ "depth": -1, "pierce": true }),
        )
        .await
    {
        let parsed = parse_dom_nodes_from_cdp(&doc);
        if !parsed.is_empty() {
            return parsed;
        }
    }
    if let Ok(flat) = client
        .send_on_session(
            session_id,
            "DOM.getFlattenedDocument",
            json!({ "depth": -1, "pierce": true }),
        )
        .await
    {
        return parse_dom_nodes_from_cdp(&flat);
    }
    Vec::new()
}

// Index the live tree before skipping frames already present in the main AX
// response. A missing or ambiguous ID cannot establish a document URL.
fn inline_frame_urls(frames: &[FrameTreeChild]) -> HashMap<&str, &str> {
    let mut seen = HashSet::new();
    let mut urls = HashMap::new();
    for (id, url, _) in frames {
        if !seen.insert(id) {
            urls.remove(id.as_str());
        } else if !id.is_empty() && !url.is_empty() {
            urls.insert(id.as_str(), url.as_str());
        }
    }
    urls
}

/// Capture a live compact CDP accessibility snapshot across the main document, Shadow DOM,
/// same-origin child iframes, and attached OOPIF sessions.
pub async fn capture_accessibility_snapshot(
    client: &CdpClient,
    options: &SnapshotOptions,
) -> Result<SnapshotResult, PageError> {
    let default_sid = client.default_session_id();
    let sid = default_sid.as_deref();

    let (ax_res, main_dom_nodes, frame_tree_res) = join3(
        client.send_on_session(sid, "Accessibility.getFullAXTree", json!({})),
        fetch_dom_nodes(client, sid),
        client.send_on_session(sid, "Page.getFrameTree", json!({})),
    )
    .await;

    let main_ax_value = ax_res?;
    let main_ax_nodes = parse_ax_nodes_from_cdp(&main_ax_value);

    let mut seen_frame_ids = HashSet::new();
    let mut main_url = options
        .frame_url
        .clone()
        .unwrap_or_else(|| client.current_url());

    let mut cdp_child_frames = Vec::new();
    let mut main_id = None;
    if let Ok(frame_tree) = &frame_tree_res {
        if let Some(frame) = frame_tree.pointer("/frameTree/frame") {
            client.remember_main_frame(sid, frame);
            main_id = frame
                .get("id")
                .and_then(Value::as_str)
                .filter(|id| !id.is_empty());
            if let Some(url) = frame_url(frame).filter(|u| !u.is_empty()) {
                main_url = url;
            }
        }
        cdp_child_frames = collect_frame_tree_children(frame_tree, &mut seen_frame_ids);
    }

    for ax_node in &main_ax_nodes {
        if let Some(fid) = &ax_node.frame_id {
            seen_frame_ids.insert(fid.clone());
        }
    }

    let mut child_frames = Vec::new();
    let mut covered_urls = HashSet::new();
    if !main_url.is_empty() {
        covered_urls.insert(main_url.clone());
    }

    // 1. Same-origin / same-process child frames from `Page.getFrameTree`.
    let inline_urls = inline_frame_urls(&cdp_child_frames);
    for (fid, furl, fname) in &cdp_child_frames {
        if seen_frame_ids.contains(fid) {
            if !furl.is_empty() {
                covered_urls.insert(furl.clone());
            }
            continue;
        }
        if let Ok(child_ax_val) = client
            .send_on_session(
                sid,
                "Accessibility.getFullAXTree",
                json!({ "frameId": fid }),
            )
            .await
        {
            let child_ax_nodes = parse_ax_nodes_from_cdp(&child_ax_val);
            if !child_ax_nodes.is_empty() {
                seen_frame_ids.insert(fid.clone());
                if !furl.is_empty() {
                    covered_urls.insert(furl.clone());
                }
                child_frames.push(StitchedAxFrame {
                    frame_id: Some(fid.clone()),
                    frame_url: (!furl.is_empty()).then(|| furl.clone()),
                    frame_name: fname.clone(),
                    session_id: None,
                    ax_nodes: child_ax_nodes,
                    dom_nodes: main_dom_nodes.clone(),
                });
            }
        }
    }

    // 2. Attached OOPIF child sessions tracked on the client.
    let mut attached_frames = HashMap::new();
    for oopif in client.child_iframe_sessions() {
        let Some((oopif, tree)) = client.refresh_child_frame_tree(&oopif).await else {
            continue;
        };
        if !oopif.url.is_empty()
            && (oopif.url == "about:blank" || covered_urls.contains(&oopif.url))
        {
            continue;
        }
        let child_sid = Some(oopif.session_id.as_str());
        let _ = client
            .send_on_session(child_sid, "Accessibility.enable", json!({}))
            .await;
        let _ = client
            .send_on_session(child_sid, "DOM.enable", json!({}))
            .await;
        if let Ok(ax_val) = client
            .send_on_session(child_sid, "Accessibility.getFullAXTree", json!({}))
            .await
        {
            let oopif_ax = parse_ax_nodes_from_cdp(&ax_val);
            if oopif_ax.is_empty() {
                continue;
            }
            let oopif_dom = fetch_dom_nodes(client, child_sid).await;
            if !oopif.url.is_empty() {
                covered_urls.insert(oopif.url.clone());
            }
            attached_frames.insert(
                oopif.session_id.clone(),
                collect_frame_tree_children(&tree, &mut HashSet::new()),
            );
            child_frames.push(StitchedAxFrame {
                frame_id: (!oopif.target_id.is_empty()).then_some(oopif.target_id),
                frame_url: (!oopif.url.is_empty()).then_some(oopif.url),
                frame_name: (!oopif.title.is_empty()).then_some(oopif.title),
                session_id: Some(oopif.session_id),
                ax_nodes: oopif_ax,
                dom_nodes: oopif_dom,
            });
        }
    }

    let main_ctx = FrameRenderContext {
        options,
        frame_id: main_id,
        frame_url: (!main_url.is_empty()).then_some(main_url.as_str()),
        frame_name: options.frame_name.as_deref(),
        session_id: None,
        inline_urls: &inline_urls,
    };
    Ok(format_snapshot(
        &main_ax_nodes,
        &main_dom_nodes,
        main_ctx,
        &child_frames,
        &attached_frames,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attached_inline_refs_keep_their_document_and_session() -> Result<(), serde_json::Error> {
        let tree = json!({"frameTree": {
            "frame":{"id":"outer", "url":"https://widget.example/"},
            "childFrames":[
                {"frame":{"id":"nested", "url":"https://widget.example/form", "urlFragment":"#edit"}},
                {"frame":{"id":"ambiguous", "url":"https://widget.example/a"}},
                {"frame":{"id":"ambiguous", "url":"https://widget.example/b"}}
            ]
        }});
        let children = collect_frame_tree_children(&tree, &mut HashSet::new());
        let ax = parse_ax_nodes_from_cdp(&json!({"nodes": [
            {"nodeId":"1", "role":{"value":"RootWebArea"}, "childIds":["2","3","7","8","9"]},
            {"nodeId":"2", "role":{"value":"button"}},
            {"nodeId":"3", "role":{"value":"RootWebArea"}, "frameId":"nested", "childIds":["4","5"]},
            {"nodeId":"4", "role":{"value":"button"}, "frameId":"nested"},
            {"nodeId":"5", "ignored":true, "childIds":["6"]},
            {"nodeId":"6", "role":{"value":"button"}, "backendDOMNodeId":16},
            {"nodeId":"7", "role":{"value":"button"}, "frameId":"ambiguous"},
            {"nodeId":"8", "role":{"value":"button"}, "frameId":"missing"},
            {"nodeId":"9", "role":{"value":"RootWebArea"}, "childIds":["10"]},
            {"nodeId":"10", "role":{"value":"button"}, "backendDOMNodeId":20}
        ]}));
        let dom = parse_dom_nodes_from_cdp(&json!({"root":{
            "nodeId":1, "backendNodeId":11, "nodeType":9, "nodeName":"#document", "frameId":"outer",
            "children":[
                {"nodeId":6, "backendNodeId":16, "nodeType":1, "nodeName":"BUTTON"},
                {"nodeId":10, "backendNodeId":20, "nodeType":1, "nodeName":"BUTTON"}
            ]
        }}));
        let child = StitchedAxFrame {
            frame_id: Some("outer".into()),
            frame_url: Some("https://widget.example/".into()),
            frame_name: Some("Widget".into()),
            session_id: Some("child".into()),
            ax_nodes: ax,
            dom_nodes: dom,
        };
        let ctx = FrameRenderContext {
            options: &SnapshotOptions::default(),
            frame_id: Some("main"),
            frame_url: Some("https://app.example/"),
            frame_name: None,
            session_id: None,
            inline_urls: &HashMap::from([("missing", "https://app.example/embed")]),
        };
        let sessions = HashMap::from([("child".into(), children)]);
        let snapshot = format_snapshot(&[], &[], ctx, &[child], &sessions);
        let refs = &snapshot.refs;
        assert_eq!(refs["e1"].frame_id.as_deref(), Some("outer"));
        assert_eq!(
            refs["e1"].frame_url.as_deref(),
            Some("https://widget.example/")
        );
        let ordinary = json!(refs["e1"]);
        assert!(ordinary.get("session_root_frame_id").is_none());
        assert_eq!(
            serde_json::from_value::<SnapshotRefTarget>(ordinary)?,
            refs["e1"]
        );
        for key in ["e2", "e3"] {
            assert_eq!(refs[key].frame_id.as_deref(), Some("nested"));
            assert_eq!(
                refs[key].frame_url.as_deref(),
                Some("https://widget.example/form#edit")
            );
            assert_eq!(refs[key].session_id.as_deref(), Some("child"));
            assert_eq!(refs[key].session_root_frame_id.as_deref(), Some("outer"));
            assert_eq!(refs[key].frame_name, None);
        }
        assert_eq!(refs["e2"].nth_index, 0);
        assert_eq!(refs["e3"].nth_index, 1);
        for key in ["e4", "e5", "e6"] {
            assert_eq!(refs[key].frame_url, None);
            assert_eq!(refs[key].session_root_frame_id, None);
        }
        assert_eq!(refs["e6"].frame_id, None);
        Ok(())
    }

    #[test]
    fn attached_inline_refs_never_borrow_the_main_tree() {
        let ax = parse_ax_nodes_from_cdp(&json!({"nodes":[
            {"nodeId":"1", "role":{"value":"button"}, "frameId":"nested"}
        ]}));
        let child = StitchedAxFrame {
            frame_id: Some("outer".into()),
            frame_url: Some("https://widget.example/".into()),
            frame_name: None,
            session_id: Some("child".into()),
            ax_nodes: ax.clone(),
            dom_nodes: vec![],
        };
        let sibling = StitchedAxFrame {
            frame_id: Some("sibling".into()),
            frame_url: Some("https://other.example/".into()),
            session_id: Some("other".into()),
            ..child.clone()
        };
        let ctx = FrameRenderContext {
            options: &SnapshotOptions::default(),
            frame_id: Some("root"),
            frame_url: Some("https://app.example/"),
            frame_name: None,
            session_id: None,
            inline_urls: &HashMap::from([("nested", "https://app.example/embed")]),
        };
        let sibling_url = "https://other.example/embed";
        let sessions = HashMap::from([(
            "other".into(),
            vec![("nested".into(), sibling_url.into(), None)],
        )]);
        let snapshot = format_snapshot(&ax, &[], ctx, &[child, sibling], &sessions);
        assert_eq!(
            snapshot.refs["e1"].frame_url.as_deref(),
            Some("https://app.example/embed")
        );
        assert_eq!(snapshot.refs["e2"].frame_id.as_deref(), Some("nested"));
        assert_eq!(snapshot.refs["e2"].frame_url, None);
        assert_eq!(snapshot.refs["e3"].frame_url.as_deref(), Some(sibling_url));
        assert_eq!(
            snapshot.refs["e3"].session_root_frame_id.as_deref(),
            Some("sibling")
        );
        assert_eq!(snapshot.refs["e1"].session_root_frame_id, None);
        assert!(snapshot.refs.values().all(|target| target.nth_index == 0));
    }

    #[test]
    fn unlinked_ax_roots_do_not_inherit_the_primary_document() {
        let ctx = FrameRenderContext {
            options: &SnapshotOptions::default(),
            frame_id: Some("root"),
            frame_url: Some("https://app.example/"),
            frame_name: Some("main"),
            session_id: None,
            inline_urls: &HashMap::new(),
        };
        let ax = parse_ax_nodes_from_cdp(&json!({"nodes":[
            {"nodeId":"1", "role":{"value":"RootWebArea"}, "frameId":"root", "childIds":["2"]},
            {"nodeId":"2", "role":{"value":"button"}},
            {"nodeId":"3", "role":{"value":"RootWebArea"}, "childIds":["4","5"]},
            {"nodeId":"4", "role":{"value":"button"}},
            {"nodeId":"5", "role":{"value":"button"}, "frameId":"root"},
            {"nodeId":"6", "role":{"value":"RootWebArea"}, "childIds":["7"]},
            {"nodeId":"7", "role":{"value":"button"}}
        ]}));
        let snapshot = format_snapshot(&ax, &[], ctx, &[], &HashMap::new());
        for key in ["e1", "e3"] {
            assert_eq!(snapshot.refs[key].frame_id.as_deref(), Some("root"));
            assert_eq!(
                snapshot.refs[key].frame_url.as_deref(),
                Some("https://app.example/")
            );
        }
        for key in ["e2", "e4"] {
            assert_eq!(snapshot.refs[key].frame_id, None);
            assert_eq!(snapshot.refs[key].frame_url, None);
            assert_eq!(snapshot.refs[key].frame_name, None);
        }
        let orphan = parse_ax_nodes_from_cdp(&json!({"nodes":[
            {"nodeId":"1", "parentId":"absent", "role":{"value":"RootWebArea"}, "childIds":["2"]},
            {"nodeId":"2", "role":{"value":"button"}}
        ]}));
        let options = SnapshotOptions {
            frame_url: Some("https://app.example/".into()),
            ..SnapshotOptions::default()
        };
        let snapshot = format_accessibility_snapshot(&orphan, &[], &options, &[]);
        assert_eq!(snapshot.refs["e1"].frame_url, None);
    }

    #[test]
    fn inline_ax_descendants_keep_their_document_frame() {
        let ax = parse_ax_nodes_from_cdp(&json!({"nodes": [
            {"nodeId":"1", "role":{"value":"RootWebArea"}, "frameId":"root", "childIds":["2","7"]},
            {"nodeId":"2", "role":{"value":"RootWebArea"}, "frameId":"nested", "childIds":["3","4"]},
            {"nodeId":"3", "role":{"value":"button"}, "name":{"value":"Save"},
             "frameId":"nested", "backendDOMNodeId":31},
            {"nodeId":"4", "ignored":true, "childIds":["5"]},
            {"nodeId":"5", "role":{"value":"generic"}, "childIds":["6"]},
            {"nodeId":"6", "role":{"value":"button"}, "name":{"value":"Save"}, "backendDOMNodeId":32},
            {"nodeId":"7", "role":{"value":"button"}, "name":{"value":"Save"}}
        ]}));
        let options = SnapshotOptions {
            frame_url: Some("https://app.example/#main".into()),
            ..SnapshotOptions::default()
        };
        let snapshot = format_accessibility_snapshot(&ax, &[], &options, &[]);
        let refs = &snapshot.refs;
        assert_eq!(refs["e1"].frame_id.as_deref(), Some("nested"));
        assert_eq!(refs["e2"].frame_id.as_deref(), Some("nested"));
        assert_eq!(refs["e3"].frame_id.as_deref(), Some("root"));
        assert_eq!(refs["e1"].frame_url, None);
        assert_eq!(refs["e2"].frame_url, None);
        assert_eq!(refs["e3"].frame_url, options.frame_url);
        assert_eq!(refs["e1"].nth_index, 0);
        assert_eq!(refs["e2"].nth_index, 1);
        assert_eq!(refs["e3"].nth_index, 0);

        let tree = json!({"frameTree": {
            "frame":{"id":"root", "url":"https://app.example/", "urlFragment":"#main"},
            "childFrames":[{"frame":{
                "id":"nested", "url":"https://app.example/embed", "urlFragment":"#child"
            }}]
        }});
        let children = collect_frame_tree_children(&tree, &mut HashSet::new());
        let main = &tree["frameTree"]["frame"];
        let main_url = frame_url(main);
        let ctx = FrameRenderContext {
            options: &options,
            frame_id: main["id"].as_str(),
            frame_url: main_url.as_deref(),
            frame_name: None,
            session_id: None,
            inline_urls: &inline_frame_urls(&children),
        };
        let live = format_snapshot(&ax, &[], ctx, &[], &HashMap::new());
        for key in ["e1", "e2"] {
            assert_eq!(live.refs[key].frame_id.as_deref(), Some("nested"));
            assert_eq!(
                live.refs[key].frame_url.as_deref(),
                Some("https://app.example/embed#child")
            );
        }
        assert_eq!(live.refs["e3"].frame_url, options.frame_url);
        assert_eq!(live.full_text, snapshot.full_text);
    }

    #[test]
    fn unknown_inline_documents_do_not_borrow_the_main_frame() {
        let ax = parse_ax_nodes_from_cdp(&json!({"nodes": [
            {"nodeId":"1", "role":{"value":"RootWebArea"}, "childIds":["2","4","6"]},
            {"nodeId":"2", "role":{"value":"RootWebArea"}, "frameId":"missing", "childIds":["3"]},
            {"nodeId":"3", "role":{"value":"button"}},
            {"nodeId":"4", "role":{"value":"RootWebArea"}, "childIds":["5"]},
            {"nodeId":"5", "role":{"value":"button"}},
            {"nodeId":"6", "role":{"value":"button"}}
        ]}));
        let options = SnapshotOptions {
            frame_url: Some("https://app.example/".into()),
            frame_name: Some("main".into()),
            ..SnapshotOptions::default()
        };
        let offline = format_accessibility_snapshot(&ax, &[], &options, &[]);
        assert_eq!(offline.refs["e2"].frame_url, None);
        assert_eq!(offline.refs["e3"].frame_url, options.frame_url);
        let ctx = FrameRenderContext {
            options: &options,
            frame_id: Some("root"),
            frame_url: options.frame_url.as_deref(),
            frame_name: options.frame_name.as_deref(),
            session_id: None,
            inline_urls: &HashMap::new(),
        };
        let snapshot = format_snapshot(&ax, &[], ctx, &[], &HashMap::new());
        let refs = &snapshot.refs;
        assert_eq!(refs["e1"].frame_id.as_deref(), Some("missing"));
        assert_eq!(refs["e2"].frame_id, None);
        for key in ["e1", "e2"] {
            assert_eq!(refs[key].frame_url, None);
            assert_eq!(refs[key].frame_name, None);
        }
        assert_eq!(refs["e3"].frame_id.as_deref(), Some("root"));
        assert_eq!(refs["e3"].frame_url, options.frame_url);
    }
}

#![no_main]
// SPDX-License-Identifier: Apache-2.0
use libfuzzer_sys::fuzz_target;
use std::collections::BTreeMap;
use _core::dedup::{compute_merge_key, deduplicate, severity_rank, NormalizedFinding};

fn hex_window(data: &[u8], start: usize, max: usize) -> String {
    let slice = data.get(start..start.saturating_add(max).min(data.len())).unwrap_or(&[]);
    let mut out = String::with_capacity(slice.len() * 2);
    for b in slice {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn finding(data: &[u8], source_tool: &str, severity: &str, loc_suffix: &str) -> NormalizedFinding {
    let hash = hex_window(data, 0, 32);
    let mut location = hex_window(data, 32, 16);
    location.push_str(loc_suffix);
    NormalizedFinding {
        schema_version: 1,
        source_tool: source_tool.to_string(),
        rule_id: "FUZZ-001".to_string(),
        severity: severity.to_string(),
        asset_id: hex_window(data, 48, 16),
        asset_kind: "fuzz".to_string(),
        component_hash: Some(hash),
        location,
        message: String::from_utf8_lossy(data.get(..64).unwrap_or(&[])).into_owned(),
        evidence: BTreeMap::new(),
        framework_requirements: Vec::new(),
        sources: vec![source_tool.to_string()],
    }
}

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }
    // First finding exercises the merge-key hash on data-derived fields.
    let first = finding(data, "fuzz-a", "HIGH", "");
    let _ = compute_merge_key(&first);
    let _ = severity_rank(&first.severity);
    // Second finding shares component_hash/rule/location with the first
    // (same merge key) but differs in tool/severity, forcing a merge.
    // Third uses a different location (different merge key).
    let findings = vec![
        first,
        finding(data, "fuzz-b", "CRITICAL", ""),
        finding(data, "fuzz-c", "LOW", "-other"),
    ];
    let _ = deduplicate(findings);
});

// SPDX-License-Identifier: Apache-2.0
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NormalizedFinding {
    #[serde(rename = "schema", default = "default_schema")]
    pub schema_version: u8,
    pub source_tool: String,
    pub rule_id: String,
    pub severity: String,
    pub asset_id: String,
    #[serde(default = "default_asset_kind")]
    pub asset_kind: String,
    #[serde(default)]
    pub component_hash: Option<String>,
    #[serde(default)]
    pub location: String,
    pub message: String,
    #[serde(default)]
    pub evidence: BTreeMap<String, String>,
    #[serde(default)]
    pub framework_requirements: Vec<String>,
    #[serde(default)]
    pub sources: Vec<String>,
}

fn default_schema() -> u8 {
    1
}

fn default_asset_kind() -> String {
    "unknown".to_string()
}

pub fn severity_rank(sev: &str) -> u8 {
    match sev.to_ascii_uppercase().as_str() {
        "CRITICAL" => 4,
        "HIGH" => 3,
        "MEDIUM" => 2,
        "LOW" => 1,
        _ => 0,
    }
}

const ADVISORY_ID_PREFIXES: [&str; 10] = [
    "CVE-", "GHSA-", "PYSEC-", "OSV-", "RUSTSEC-", "DSA-", "USN-", "GO-", "SNYK-", "BIT-",
];

/// Advisory ids win over CWE so tools that attach CWE still merge on the CVE.
fn rule_or_cwe(f: &NormalizedFinding) -> &str {
    let upper = f.rule_id.to_ascii_uppercase();
    if ADVISORY_ID_PREFIXES.iter().any(|p| upper.starts_with(p)) {
        return &f.rule_id;
    }
    f.evidence
        .get("cwe")
        .map(String::as_str)
        .unwrap_or(&f.rule_id)
}

/// Deterministic merge key: `sha256(component_hash | rule_or_cwe | location)`.
pub fn compute_merge_key(f: &NormalizedFinding) -> String {
    let comp = f.component_hash.as_deref().unwrap_or(&f.asset_id);
    let rule_or_cwe = rule_or_cwe(f);
    let mut hasher = Sha256::new();
    hasher.update(comp.as_bytes());
    hasher.update(b"|");
    hasher.update(rule_or_cwe.as_bytes());
    hasher.update(b"|");
    hasher.update(f.location.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

/// Cross-tool finding deduplication index.
///
/// Primary map uses `std::collections::HashMap` (SipHash-1-3) because keys derive from
/// untrusted SARIF input (ADR-026). `FxHashMap` is restricted strictly to internal `u32` IDs.
pub struct FindingIndex {
    buckets: HashMap<String, Vec<NormalizedFinding>>,
}

impl Default for FindingIndex {
    fn default() -> Self {
        Self::new()
    }
}

impl FindingIndex {
    pub fn new() -> Self {
        Self {
            buckets: HashMap::new(),
        }
    }

    pub fn insert(&mut self, finding: NormalizedFinding) {
        let key = compute_merge_key(&finding);
        self.buckets.entry(key).or_default().push(finding);
    }

    pub fn into_merged(self) -> Vec<NormalizedFinding> {
        // Retain the bucket merge key for the final tie-break: `HashMap`
        // iteration order is randomized, so it must never decide output order.
        let mut merged: Vec<(String, NormalizedFinding)> = Vec::with_capacity(self.buckets.len());
        for (key, group) in self.buckets {
            if let Some(first) = group.first().cloned() {
                let mut acc = first;
                if acc.sources.is_empty() {
                    acc.sources.push(acc.source_tool.clone());
                }
                for item in group.into_iter().skip(1) {
                    if severity_rank(&item.severity) > severity_rank(&acc.severity) {
                        acc.severity = item.severity;
                    }
                    let mut incoming_sources = item.sources;
                    if incoming_sources.is_empty() {
                        incoming_sources.push(item.source_tool);
                    }
                    for s in incoming_sources {
                        if !acc.sources.contains(&s) {
                            acc.sources.push(s);
                        }
                    }
                    for req in item.framework_requirements {
                        if !acc.framework_requirements.contains(&req) {
                            acc.framework_requirements.push(req);
                        }
                    }
                    for (k, v) in item.evidence {
                        acc.evidence.entry(k).or_insert(v);
                    }
                }
                merged.push((key, acc));
            }
        }
        // Deterministic output order: (severity_rank DESC, rule_id ASC,
        // asset_id ASC, merge_key ASC, location ASC, component_hash ASC,
        // asset_kind ASC, source_tool ASC, message ASC). The merge key is
        // unique per bucket, so ties are fully broken without relying on
        // `HashMap` iteration order.
        merged.sort_by(|(a_key, a), (b_key, b)| {
            severity_rank(&b.severity)
                .cmp(&severity_rank(&a.severity))
                .then_with(|| a.rule_id.cmp(&b.rule_id))
                .then_with(|| a.asset_id.cmp(&b.asset_id))
                .then_with(|| a_key.cmp(b_key))
                .then_with(|| a.location.cmp(&b.location))
                .then_with(|| a.component_hash.cmp(&b.component_hash))
                .then_with(|| a.asset_kind.cmp(&b.asset_kind))
                .then_with(|| a.source_tool.cmp(&b.source_tool))
                .then_with(|| a.message.cmp(&b.message))
        });
        merged.into_iter().map(|(_, f)| f).collect()
    }
}

pub fn deduplicate(findings: Vec<NormalizedFinding>) -> Vec<NormalizedFinding> {
    let mut index = FindingIndex::new();
    for f in findings {
        index.insert(f);
    }
    index.into_merged()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    fn sample_finding(tool: &str, asset_id: &str, hash: &str) -> NormalizedFinding {
        NormalizedFinding {
            schema_version: 1,
            source_tool: tool.to_string(),
            rule_id: "MCP-001".to_string(),
            severity: "HIGH".to_string(),
            asset_id: asset_id.to_string(),
            asset_kind: "mcp_server".to_string(),
            component_hash: Some(hash.to_string()),
            location: "mcp.json".to_string(),
            message: "test".to_string(),
            evidence: BTreeMap::new(),
            framework_requirements: Vec::new(),
            sources: vec![tool.to_string()],
        }
    }

    #[test]
    fn collapses_duplicate_findings_and_preserves_sources() {
        let f1 = sample_finding("modelaudit", "srv-a", "deadbeef");
        let f2 = sample_finding("trivy", "srv-b", "deadbeef");
        let f3 = sample_finding("agent-bom", "srv-c", "deadbeef");
        let out = deduplicate(vec![f1, f2, f3]);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].sources, vec!["modelaudit", "trivy", "agent-bom"]);
    }

    #[test]
    fn sorts_deterministically_by_severity_rule_asset() {
        let low = NormalizedFinding {
            severity: "LOW".to_string(),
            rule_id: "R-1".to_string(),
            ..sample_finding("trivy", "b", "h1")
        };
        let crit = NormalizedFinding {
            severity: "CRITICAL".to_string(),
            rule_id: "R-2".to_string(),
            ..sample_finding("modelaudit", "a", "h2")
        };
        let out = deduplicate(vec![low, crit]);
        assert_eq!(out[0].severity, "CRITICAL");
        assert_eq!(out[1].severity, "LOW");
    }

    #[test]
    fn advisory_id_wins_over_cwe_in_merge_key() {
        let mut trivy = sample_finding("trivy", "requirements.txt", "req");
        trivy.component_hash = None;
        trivy.location = "requirements.txt".to_string();
        trivy.rule_id = "CVE-2018-18074".to_string();

        let mut agent_bom = trivy.clone();
        agent_bom.source_tool = "agent-bom".to_string();
        agent_bom.sources = vec!["agent-bom".to_string()];
        agent_bom
            .evidence
            .insert("cwe".to_string(), "CWE-522".to_string());

        let mut other = trivy.clone();
        other.rule_id = "CVE-2024-0001".to_string();
        other
            .evidence
            .insert("cwe".to_string(), "CWE-522".to_string());

        assert_eq!(compute_merge_key(&trivy), compute_merge_key(&agent_bom));
        assert_ne!(compute_merge_key(&trivy), compute_merge_key(&other));
        let merged = deduplicate(vec![trivy, agent_bom]);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].sources, vec!["trivy", "agent-bom"]);
    }

    #[test]
    fn output_order_independent_of_input_order_on_ties() {
        // Same severity/rule/asset ties must be broken by merge key /
        // location / component_hash, not by HashMap iteration order.
        let mk = |location: &str, hash: &str| NormalizedFinding {
            location: location.to_string(),
            component_hash: Some(hash.to_string()),
            ..sample_finding("trivy", "srv-x", hash)
        };
        let a = mk("a.json", "hash-a");
        let b = mk("b.json", "hash-b");
        let c = mk("c.json", "hash-c");
        let forward = deduplicate(vec![a.clone(), b.clone(), c.clone()]);
        let reversed = deduplicate(vec![c, b, a]);
        assert_eq!(forward, reversed);
        assert_eq!(forward.len(), 3);
    }

    #[test]
    fn dos_resistance_colliding_keys_linear_time() {
        let build = |n: usize| -> Vec<NormalizedFinding> {
            (0..n)
                .map(|i| {
                    let key = format!("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa_{i:08}");
                    sample_finding("trivy", &key, &key)
                })
                .collect()
        };

        let items_10k = build(10_000);
        let items_100k = build(100_000);

        let mut idx10 = FindingIndex::new();
        let t10 = Instant::now();
        for f in items_10k {
            idx10.insert(f);
        }
        let d10 = t10.elapsed().as_secs_f64().max(1e-6);

        let mut idx100 = FindingIndex::new();
        let t100 = Instant::now();
        for f in items_100k {
            idx100.insert(f);
        }
        let d100 = t100.elapsed().as_secs_f64();

        assert_eq!(idx10.into_merged().len(), 10_000);
        assert_eq!(idx100.into_merged().len(), 100_000);

        let ratio = d100 / d10;
        assert!(
            ratio < 15.0,
            "SipHash linear scaling violated: 100k/10k ratio = {ratio:.2} (d10={d10:.4}s, d100={d100:.4}s)"
        );
    }
}

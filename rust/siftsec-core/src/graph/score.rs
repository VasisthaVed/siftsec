// SPDX-License-Identifier: Apache-2.0
use crate::graph::reach::Witness;
use crate::graph::{ReachabilityResult, SecurityGraph};

pub fn score_witnesses(sg: &SecurityGraph, witnesses: Vec<Witness>) -> ReachabilityResult {
    if witnesses.is_empty() {
        return ReachabilityResult {
            schema: 1,
            reachable: false,
            witness_path: Vec::new(),
            hops: 0,
            reaches_sensitive: false,
            via_write_permission: false,
            severity: "INFO".to_string(),
            explanation:
                "No reachable path from an internet-exposed boundary to a sensitive data store."
                    .to_string(),
            witnesses: Vec::new(),
        };
    }

    // Semantics (matching the Python fallback): the SHORTEST path wins.
    // Write-vs-read discrimination is applied only among witnesses tied at
    // the minimum hop count: prefer a write-capable one there, otherwise the
    // first witness in deterministic (hops, start_idx, end_idx) order.
    // `via_write_permission`, `severity`, `hops`, and the explanation all
    // describe the chosen (shortest) path only.
    let chosen = witnesses
        .iter()
        .min_by(|a, b| {
            let a_hops = a.path.len().saturating_sub(1);
            let b_hops = b.path.len().saturating_sub(1);
            let a_start = a.path.first().map(|n| n.index()).unwrap_or(0);
            let b_start = b.path.first().map(|n| n.index()).unwrap_or(0);
            let a_end = a.path.last().map(|n| n.index()).unwrap_or(0);
            let b_end = b.path.last().map(|n| n.index()).unwrap_or(0);
            a_hops
                .cmp(&b_hops)
                .then_with(|| b.via_write_permission.cmp(&a.via_write_permission))
                .then_with(|| a_start.cmp(&b_start))
                .then_with(|| a_end.cmp(&b_end))
                .then_with(|| a.path.cmp(&b.path))
        })
        .unwrap_or(&witnesses[0]);

    let witness_path: Vec<String> = chosen
        .path
        .iter()
        .map(|idx| sg.graph[*idx].id.clone())
        .collect();
    let hops = witness_path.len().saturating_sub(1);
    let via_write = chosen.via_write_permission;
    let severity = if via_write { "CRITICAL" } else { "LOW" }.to_string();

    let start_id = witness_path.first().map(String::as_str).unwrap_or("");
    let end_id = witness_path.last().map(String::as_str).unwrap_or("");
    let perm_desc = if via_write {
        "write permission"
    } else {
        "read-only permission"
    };
    let explanation = format!(
        "Reachable in {hops} hops from boundary '{start_id}' to sensitive data_store '{end_id}' via {perm_desc}."
    );

    let all_witness_paths: Vec<Vec<String>> = witnesses
        .iter()
        .map(|w| w.path.iter().map(|idx| sg.graph[*idx].id.clone()).collect())
        .collect();

    ReachabilityResult {
        schema: 1,
        reachable: true,
        witness_path,
        hops,
        reaches_sensitive: true,
        via_write_permission: via_write,
        severity,
        explanation,
        witnesses: all_witness_paths,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph::{Edge, EdgeKind, GraphPayload, Node, NodeKind};

    #[test]
    fn rejects_unknown_schema_version() {
        let payload = GraphPayload {
            schema: 99,
            nodes: vec![],
            edges: vec![],
            max_hops: 8,
        };
        let res = SecurityGraph::build(payload);
        assert!(res.is_err());
    }

    #[test]
    fn write_vs_readonly_scoring_separates_critical_from_low() {
        let mk_payload = |action: &str| GraphPayload {
            schema: 1,
            max_hops: 8,
            nodes: vec![
                Node {
                    id: "nb-1".into(),
                    kind: NodeKind::Boundary,
                    sensitive: false,
                    boundary: true,
                    display_name: "notebook".into(),
                },
                Node {
                    id: "role-1".into(),
                    kind: NodeKind::Identity,
                    sensitive: false,
                    boundary: false,
                    display_name: "role".into(),
                },
                Node {
                    id: "s3-weights".into(),
                    kind: NodeKind::DataStore,
                    sensitive: true,
                    boundary: false,
                    display_name: "weights".into(),
                },
            ],
            edges: vec![
                Edge {
                    source: "nb-1".into(),
                    target: "role-1".into(),
                    kind: EdgeKind::UsesRole,
                    confidence: 1.0,
                    provenance: "test".into(),
                    actions: vec![],
                },
                Edge {
                    source: "role-1".into(),
                    target: "s3-weights".into(),
                    kind: EdgeKind::ReadsBucket,
                    confidence: 1.0,
                    provenance: "test".into(),
                    actions: vec![action.into()],
                },
            ],
        };

        let (sg_w, hops_w) = SecurityGraph::build(mk_payload("s3:*")).unwrap();
        let res_w = score_witnesses(
            &sg_w,
            crate::graph::reach::find_shortest_witnesses(&sg_w, hops_w),
        );
        assert!(res_w.reachable);
        assert!(res_w.via_write_permission);
        assert_eq!(res_w.severity, "CRITICAL");
        assert_eq!(res_w.witness_path.len(), 3);

        let (sg_r, hops_r) = SecurityGraph::build(mk_payload("s3:GetObject")).unwrap();
        let res_r = score_witnesses(
            &sg_r,
            crate::graph::reach::find_shortest_witnesses(&sg_r, hops_r),
        );
        assert!(res_r.reachable);
        assert!(!res_r.via_write_permission);
        assert_eq!(res_r.severity, "LOW");
    }

    fn node(id: &str, kind: NodeKind, sensitive: bool, boundary: bool) -> Node {
        Node {
            id: id.into(),
            kind,
            sensitive,
            boundary,
            display_name: id.into(),
        }
    }

    fn edge(source: &str, target: &str, kind: EdgeKind, action: &str) -> Edge {
        Edge {
            source: source.into(),
            target: target.into(),
            kind,
            confidence: 1.0,
            provenance: "test".into(),
            actions: if action.is_empty() {
                vec![]
            } else {
                vec![action.into()]
            },
        }
    }

    #[test]
    fn shortest_readonly_path_beats_longer_write_path() {
        // Short read-only path (2 hops) to one sensitive store vs a longer
        // write path (3 hops) to another: shortest wins, so severity/hops/
        // via_write describe the read-only path.
        let payload = GraphPayload {
            schema: 1,
            max_hops: 8,
            nodes: vec![
                node("nb-1", NodeKind::Boundary, false, true),
                node("role-read", NodeKind::Identity, false, false),
                node("s3-short", NodeKind::DataStore, true, false),
                node("mid-1", NodeKind::Identity, false, false),
                node("role-write", NodeKind::Identity, false, false),
                node("s3-long", NodeKind::DataStore, true, false),
            ],
            edges: vec![
                edge("nb-1", "role-read", EdgeKind::UsesRole, ""),
                edge(
                    "role-read",
                    "s3-short",
                    EdgeKind::ReadsBucket,
                    "s3:GetObject",
                ),
                edge("nb-1", "mid-1", EdgeKind::UsesRole, ""),
                edge("mid-1", "role-write", EdgeKind::UsesRole, ""),
                edge("role-write", "s3-long", EdgeKind::ReadsBucket, "s3:*"),
            ],
        };
        let (sg, hops) = SecurityGraph::build(payload).unwrap();
        let res = score_witnesses(&sg, crate::graph::reach::find_shortest_witnesses(&sg, hops));
        assert!(res.reachable);
        assert_eq!(res.hops, 2);
        assert!(!res.via_write_permission);
        assert_eq!(res.severity, "LOW");
        assert_eq!(res.witness_path, vec!["nb-1", "role-read", "s3-short"]);
        assert!(res.explanation.contains("read-only"));
    }

    #[test]
    fn equal_length_write_path_preferred_among_shortest() {
        // Two 2-hop paths: write discrimination applies within the tie.
        let payload = GraphPayload {
            schema: 1,
            max_hops: 8,
            nodes: vec![
                node("nb-1", NodeKind::Boundary, false, true),
                node("role-read", NodeKind::Identity, false, false),
                node("s3-read", NodeKind::DataStore, true, false),
                node("role-write", NodeKind::Identity, false, false),
                node("s3-write", NodeKind::DataStore, true, false),
            ],
            edges: vec![
                edge("nb-1", "role-read", EdgeKind::UsesRole, ""),
                edge(
                    "role-read",
                    "s3-read",
                    EdgeKind::ReadsBucket,
                    "s3:GetObject",
                ),
                edge("nb-1", "role-write", EdgeKind::UsesRole, ""),
                edge(
                    "role-write",
                    "s3-write",
                    EdgeKind::ReadsBucket,
                    "s3:PutObject",
                ),
            ],
        };
        let (sg, hops) = SecurityGraph::build(payload).unwrap();
        let res = score_witnesses(&sg, crate::graph::reach::find_shortest_witnesses(&sg, hops));
        assert!(res.reachable);
        assert_eq!(res.hops, 2);
        assert!(res.via_write_permission);
        assert_eq!(res.severity, "CRITICAL");
        assert_eq!(res.witness_path, vec!["nb-1", "role-write", "s3-write"]);
    }

    #[test]
    fn boundary_node_that_is_sensitive_data_store_is_reachable() {
        let payload = GraphPayload {
            schema: 1,
            max_hops: 8,
            nodes: vec![node("s3-public", NodeKind::DataStore, true, true)],
            edges: vec![],
        };
        let (sg, hops) = SecurityGraph::build(payload).unwrap();
        let res = score_witnesses(&sg, crate::graph::reach::find_shortest_witnesses(&sg, hops));
        assert!(res.reachable);
        assert!(res.reaches_sensitive);
        assert_eq!(res.hops, 0);
        assert_eq!(res.witness_path, vec!["s3-public"]);
        assert!(!res.via_write_permission);
        assert_eq!(res.severity, "LOW");
    }
}

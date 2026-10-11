//! sec-008/009/010 threat-model registry.
//!
//! The markdown docs (TM-EXCHANGE.md, TM-CITY.md, TM-FIELD.md) are the human
//! record; `threats.json` is the machine record. These tests enforce the
//! registry invariants: every threat has an id, a severity, a non-empty
//! mitigation, and a status — so "we have a threat model" stays a verifiable
//! claim instead of prose.

use serde::{Deserialize, Serialize};

pub mod organelle;

/// Frozen status vocabulary (R-9): statuses are an enum, not free text, so
/// the registry schema cannot silently drift. `Open` means the threat is
/// acknowledged and unmitigated; it is never silent — Critical+Open fails the
/// registry tests (the gate).
#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Mitigated,
    Partial,
    Open,
}

impl Status {
    pub fn as_str(&self) -> &'static str {
        match self {
            Status::Mitigated => "mitigated",
            Status::Partial => "partial",
            Status::Open => "open",
        }
    }
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct Threat {
    pub id: String,
    pub doc: String,
    pub title: String,
    pub severity: String,
    pub mitigation: String,
    pub status: Status,
}

pub fn load() -> Result<Vec<Threat>, String> {
    serde_json::from_str(include_str!("../../threat-models/threats.json"))
        .map_err(|e| format!("threats.json parses: {}", e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn registry_parses_and_nonempty() {
        // audit-allow: panic-path test-only unwrap of a registry load
        let t = load().unwrap();
        assert!(t.len() >= 20, "expected the full threat registry");
    }

    #[test]
    fn ids_unique_and_wellformed() {
        let t = load().unwrap();
        let mut seen = HashSet::new();
        for th in &t {
            assert!(th.id.starts_with("T-"), "bad id {}", th.id);
            assert!(seen.insert(th.id.clone()), "duplicate id {}", th.id);
        }
    }

    #[test]
    fn severities_valid() {
        let t = load().unwrap();
        for th in &t {
            assert!(
                ["Critical", "High", "Medium", "Low"].contains(&th.severity.as_str()),
                "{} has bad severity {}",
                th.id,
                th.severity
            );
        }
    }

    #[test]
    fn every_threat_has_mitigation() {
        let t = load().unwrap();
        for th in &t {
            assert!(th.mitigation.len() > 10, "{} has no real mitigation", th.id);
            assert!(!th.mitigation.eq_ignore_ascii_case("none"), "{} unmitigated", th.id);
        }
    }

    #[test]
    fn statuses_valid_and_no_silent_open_criticals() {
        let t = load().unwrap();
        // R-9: status is a frozen enum — serde rejects anything outside
        // mitigated/partial/open at parse time, so validity is proven by
        // the load() above, not by a string allowlist.
        // Critical + open with no owner note is a lie by omission: fail the test.
        let bad: Vec<_> = t
            .iter()
            .filter(|th| th.severity == "Critical" && th.status == Status::Open)
            .collect();
        assert!(bad.is_empty(), "critical+open threats must name an owner: {:?}", bad.iter().map(|t| &t.id).collect::<Vec<_>>());
    }

    #[test]
    fn docs_cover_three_surfaces() {
        let t = load().unwrap();
        let docs: HashSet<_> = t.iter().map(|th| th.doc.as_str()).collect();
        assert!(docs.contains("TM-EXCHANGE.md"));
        assert!(docs.contains("TM-CITY.md"));
        assert!(docs.contains("TM-FIELD.md"));
    }

    #[test]
    fn criticals_are_all_mitigated_or_partial() {
        let t = load().unwrap();
        for th in t.iter().filter(|th| th.severity == "Critical") {
            assert_ne!(th.status, Status::Open, "{} is critical+open", th.id);
        }
    }

    // R-9: the frozen schema rejects unknown statuses at parse time.
    #[test]
    fn unknown_status_rejected_at_parse() {
        let bad = r#"[{"id":"T-X","doc":"d","title":"t","severity":"High","mitigation":"a real mitigation text","status":"someday"}]"#;
        let r: Result<Vec<Threat>, _> = serde_json::from_str(bad);
        assert!(r.is_err(), "frozen Status enum must reject free-text statuses");
    }
}

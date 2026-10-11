//! threatmodel as an organelle (Tier A native migration).
//!
//! Three ReadOnly ops over the compiled-in threat registry:
//!   list  {}     -> every threat (id, doc, title, severity, mitigation, status)
//!   get   {id}   -> one threat
//!   stats {}     -> counts by severity and status
//!
//! Execution personality: pure in-memory computation over an include_str!
//! registry — no runtime fs, no network, no secrets. Stateless: suspend =
//! no-op, kill = drop in-flight. Resource envelope: 1 cpu, 128 MB, 30 s.

use organelle_host::{CallContext, HostRef, Organelle, OrganelleError};
use organelle_manifest::{
    Authority, Contract, MutationClass, OrganelleManifest, ReceiptPolicy, Transport, Valence,
    MANIFEST_SCHEMA_VERSION, RECEIPT_ALGORITHM,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::Arc;

use crate::{load, Threat};

fn manifest() -> OrganelleManifest {
    let id_schema = serde_json::json!({
        "type": "object",
        "required": ["id"],
        "properties": {"id": {"type": "string"}}
    });
    let empty_schema = serde_json::json!({"type": "object"});
    OrganelleManifest {
        schema_version: MANIFEST_SCHEMA_VERSION.to_string(),
        name: "threatmodel".to_string(),
        codon: "tm".to_string(),
        version: "0.1.0".to_string(),
        description: "threat-model registry: every threat's severity, mitigation, status (organelle)"
            .to_string(),
        contracts: vec![
            Contract {
                op: "list".to_string(),
                description: "return every threat in the registry".to_string(),
                input_schema: empty_schema.clone(),
                mutation_class: None, // organelle-level ReadOnly
                required_capability: None,
            },
            Contract {
                op: "get".to_string(),
                description: "return one threat by id".to_string(),
                input_schema: id_schema,
                mutation_class: None,
                required_capability: None,
            },
            Contract {
                op: "stats".to_string(),
                description: "counts by severity and status".to_string(),
                input_schema: empty_schema,
                mutation_class: None,
                required_capability: None,
            },
        ],
        authority: Authority {
            mutation_class: MutationClass::ReadOnly,
            declared_valence: Valence::Proven, // deterministic read of a machine-verified registry
            required_capability: None,
            granted_capabilities: vec![],
        },
        transports: Transport::all().to_vec(),
        receipt_policy: ReceiptPolicy {
            content_addressed: true,
            algorithm: RECEIPT_ALGORITHM.to_string(),
            chain: true,
        },
    }
}

pub struct ThreatmodelOrganelle {
    manifest: OrganelleManifest,
}

pub fn organelle() -> Arc<dyn Organelle> {
    Arc::new(ThreatmodelOrganelle { manifest: manifest() })
}

fn threats() -> Result<Vec<Threat>, OrganelleError> {
    load().map_err(|e| OrganelleError::failed(format!("registry load failed: {e}")))
}

impl Organelle for ThreatmodelOrganelle {
    fn manifest(&self) -> OrganelleManifest {
        self.manifest.clone()
    }

    fn handle(
        &self,
        _ctx: &CallContext,
        _host: &dyn HostRef,
        op: &str,
        input: Value,
    ) -> Result<Value, OrganelleError> {
        match op {
            "list" => {
                let t = threats()?;
                Ok(serde_json::json!({
                    "count": t.len(),
                    "threats": t,
                }))
            }
            "get" => {
                let id = input
                    .get("id")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| OrganelleError::failed("missing required input: id"))?;
                let t = threats()?;
                t.into_iter()
                    .find(|th| th.id == id)
                    .map(|th| serde_json::to_value(&th).unwrap())
                    .ok_or_else(|| OrganelleError::not_found(format!("unknown threat id '{id}'")))
            }
            "stats" => {
                let t = threats()?;
                let mut by_severity: BTreeMap<&str, usize> = BTreeMap::new();
                let mut by_status: BTreeMap<&str, usize> = BTreeMap::new();
                for th in &t {
                    *by_severity.entry(th.severity.as_str()).or_default() += 1;
                    *by_status.entry(th.status.as_str()).or_default() += 1;
                }
                Ok(serde_json::json!({
                    "total": t.len(),
                    "by_severity": by_severity,
                    "by_status": by_status,
                }))
            }
            _ => Err(OrganelleError::not_found(format!("unknown op {op}"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use organelle_host::Host;
    use organelle_manifest::validate_manifest_json;

    fn manifest_json() -> Value {
        let txt = include_str!("../organelles/threatmodel.manifest.json");
        serde_json::from_str(txt).expect("manifest JSON parses")
    }

    #[test]
    fn static_manifest_validates() {
        let v = manifest_json();
        let m = validate_manifest_json(&v).expect("static manifest must validate");
        assert_eq!(m.name, "threatmodel");
        assert_eq!(m.codon, "tm");
    }

    #[test]
    fn rust_manifest_matches_static_json() {
        let from_rust = serde_json::to_value(manifest()).unwrap();
        let from_file = manifest_json();
        assert_eq!(from_rust, from_file, "Rust manifest() and organelles/*.json must agree");
    }

    #[test]
    fn registers_and_serves_through_host_with_receipts() {
        let host = Host::new();
        host.register(organelle()).expect("registration must succeed");
        let ctx = CallContext::new("threatmodel-test", vec![]);

        let list = host.call(&ctx, "tm", "list", serde_json::json!({})).expect("list call");
        let count = list.output["count"].as_u64().expect("count");
        assert!(count >= 20, "expected the full registry, got {count}");

        let stats = host.call(&ctx, "tm", "stats", serde_json::json!({})).expect("stats call");
        assert_eq!(stats.output["total"].as_u64().unwrap(), count);

        let first_id = list.output["threats"][0]["id"].as_str().unwrap().to_string();
        let one = host
            .call(&ctx, "tm", "get", serde_json::json!({"id": first_id}))
            .expect("get call");
        assert_eq!(one.output["id"].as_str().unwrap(), first_id);

        // unknown id -> clean failure, still receipted
        assert!(host
            .call(&ctx, "tm", "get", serde_json::json!({"id": "T-NOPE"}))
            .is_err());

        let n = host.verify_chain().expect("receipt chain must verify");
        assert!(n >= 5, "register + 4 calls = >=5 receipts, got {n}");
    }
}

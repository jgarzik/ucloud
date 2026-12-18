use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use ucloud_core::{
    ClusterId, HaMode, NetworkId, NodeId, OrgId, WireGuardPeer,
};
use ucloud_pki::{
    cert_spki_pem, parse_cert_info, sign_dual_cms, sign_p384_cms,
    verify_cert_signed_by, verify_dual_cms,
    verify_dual_public_key_fingerprint, verify_p384_cms, CmsP384Signature,
    DualCmsSignature, DualRootKeypair, DualRootPublicKey,
};

use crate::canonical::to_canonical_json;
use crate::ManifestError;

pub const MANIFEST_SCHEMA_VERSION: u32 = 1;

/// Governance and signature threshold policy embedded in the authoritative root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GovernancePolicy {
    pub required_root_signatures: usize,
    pub crypto_suite: String,
    pub allow_agent_governance: bool,
    pub recovery_independent_of_cluster0: bool,
    /// Cluster 0 availability mode (one-way switch: `SingleNode` -> `Ha`).
    #[serde(default)]
    pub ha_mode: HaMode,
}

impl Default for GovernancePolicy {
    fn default() -> Self {
        Self {
            required_root_signatures: 1,
            crypto_suite: "ecdsa-p384+ml-dsa-87".to_string(),
            allow_agent_governance: false,
            recovery_independent_of_cluster0: true,
            ha_mode: HaMode::SingleNode,
        }
    }
}

/// Per-controller online issuing CA entry for HA Cluster 0 controllers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControllerCaEntry {
    pub controller_node_id: NodeId,
    pub hostname: String,
    pub cert_pem: String,
    pub revoked: bool,
}

/// Rarely changing authoritative root of trust for the entire organization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthoritativeSection {
    pub schema_version: u32,
    pub revision: u64,
    pub org_id: OrgId,
    pub org_name: String,
    pub org_domain: String,
    pub network_id: NetworkId,
    pub cluster0_id: ClusterId,
    pub root_public_key: DualRootPublicKey,
    pub governance_signers: Vec<DualRootPublicKey>,
    pub root_ca_cert_pem: String,
    pub identity_ca_cert_pem: String,
    pub infra_ca_cert_pem: String,
    /// Additional HA controller User/Identity CAs (surgically revocable).
    #[serde(default)]
    pub extra_identity_cas: Vec<ControllerCaEntry>,
    /// Additional HA controller Infrastructure CAs (surgically revocable).
    #[serde(default)]
    pub extra_infra_cas: Vec<ControllerCaEntry>,
    pub founding_admins: Vec<String>,
    pub governance: GovernancePolicy,
    pub issued_at: DateTime<Utc>,
}

impl AuthoritativeSection {
    /// Returns all active (non-revoked) User/Identity CA certificates.
    pub fn active_identity_ca_pems(&self) -> Vec<&str> {
        let mut out = vec![self.identity_ca_cert_pem.as_str()];
        for entry in &self.extra_identity_cas {
            if !entry.revoked {
                out.push(entry.cert_pem.as_str());
            }
        }
        out
    }

    /// Returns all active (non-revoked) Infrastructure CA certificates.
    pub fn active_infra_ca_pems(&self) -> Vec<&str> {
        let mut out = vec![self.infra_ca_cert_pem.as_str()];
        for entry in &self.extra_infra_cas {
            if !entry.revoked {
                out.push(entry.cert_pem.as_str());
            }
        }
        out
    }
}

/// Directory entry for a federated cluster.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterDirectoryEntry {
    pub cluster_id: ClusterId,
    pub name: String,
    pub is_cluster0: bool,
    pub endpoints: Vec<String>,
}

/// Periodically refreshed discovery hints signed by Cluster 0's controller.
///
/// Stale cache entries assist discovery but never independently confer
/// authority or override the Authoritative section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapCacheSection {
    pub revision: u64,
    pub org_id: OrgId,
    pub updated_at: DateTime<Utc>,
    pub cluster0_endpoints: Vec<String>,
    pub wireguard_peers: Vec<WireGuardPeer>,
    pub clusters: Vec<ClusterDirectoryEntry>,
    pub recovery_snapshot_refs: Vec<String>,
}

/// Portable, cryptographically authenticated Global Manifest ("cluster Bible").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GlobalManifest {
    pub authoritative: AuthoritativeSection,
    pub authoritative_signature: DualCmsSignature,
    pub bootstrap_cache: BootstrapCacheSection,
    pub bootstrap_cache_signature: CmsP384Signature,
}

impl GlobalManifest {
    /// Signs both sections independently and produces a verified manifest.
    pub fn build_and_sign(
        authoritative: AuthoritativeSection,
        root_signers: &[(&DualRootKeypair, &str)],
        bootstrap_cache: BootstrapCacheSection,
        cluster0_key_pem: &str,
        cluster0_cert_pem: &str,
    ) -> Result<Self, ManifestError> {
        let auth_bytes = to_canonical_json(&authoritative)?;
        let authoritative_signature =
            sign_dual_cms(auth_bytes.as_bytes(), root_signers)?;

        let cache_bytes = to_canonical_json(&bootstrap_cache)?;
        let bootstrap_cache_signature = sign_p384_cms(
            cache_bytes.as_bytes(),
            cluster0_key_pem,
            cluster0_cert_pem,
        )?;

        let manifest = Self {
            authoritative,
            authoritative_signature,
            bootstrap_cache,
            bootstrap_cache_signature,
        };
        manifest.verify()?;
        Ok(manifest)
    }

    /// Replaces only the Bootstrap Cache section without touching the offline
    /// Authoritative Root signature.
    pub fn refresh_bootstrap_cache(
        &self,
        new_cache: BootstrapCacheSection,
        cluster0_key_pem: &str,
        cluster0_cert_pem: &str,
    ) -> Result<Self, ManifestError> {
        if new_cache.org_id != self.authoritative.org_id {
            return Err(ManifestError::Verification(
                "bootstrap cache org_id mismatch".into(),
            ));
        }
        if new_cache.revision <= self.bootstrap_cache.revision {
            return Err(ManifestError::Downgrade(format!(
                "new cache revision {} must exceed {}",
                new_cache.revision, self.bootstrap_cache.revision
            )));
        }
        let cache_bytes = to_canonical_json(&new_cache)?;
        let sig = sign_p384_cms(
            cache_bytes.as_bytes(),
            cluster0_key_pem,
            cluster0_cert_pem,
        )?;
        let updated = Self {
            authoritative: self.authoritative.clone(),
            authoritative_signature: self.authoritative_signature.clone(),
            bootstrap_cache: new_cache,
            bootstrap_cache_signature: sig,
        };
        updated.verify()?;
        Ok(updated)
    }

    /// Updates and re-signs the Authoritative section using the offline Org
    /// Root (e.g. enabling HA or enrolling an additional HA controller CA).
    pub fn update_authoritative(
        &self,
        next_auth: AuthoritativeSection,
        root_signers: &[(&DualRootKeypair, &str)],
    ) -> Result<Self, ManifestError> {
        if next_auth.revision <= self.authoritative.revision {
            return Err(ManifestError::Downgrade(format!(
                "new authoritative revision {} must exceed {}",
                next_auth.revision, self.authoritative.revision
            )));
        }
        let auth_bytes = to_canonical_json(&next_auth)?;
        let authoritative_signature =
            sign_dual_cms(auth_bytes.as_bytes(), root_signers)?;
        let updated = Self {
            authoritative: next_auth,
            authoritative_signature,
            bootstrap_cache: self.bootstrap_cache.clone(),
            bootstrap_cache_signature: self.bootstrap_cache_signature.clone(),
        };
        self.verify_update(&updated)?;
        Ok(updated)
    }

    /// Verifies both sections, CA chains, and cross-section org binding.
    pub fn verify(&self) -> Result<(), ManifestError> {
        if self.authoritative.schema_version != MANIFEST_SCHEMA_VERSION {
            return Err(ManifestError::Verification(format!(
                "unsupported schema_version {}",
                self.authoritative.schema_version
            )));
        }
        if self.bootstrap_cache.org_id != self.authoritative.org_id {
            return Err(ManifestError::Verification(
                "bootstrap_cache.org_id does not match authoritative.org_id"
                    .into(),
            ));
        }

        // 1. Verify dual root key fingerprint, SPKI binding to Root CA cert,
        //    and dual-algorithm (P-384 CMS + ML-DSA-87) Authoritative sig.
        verify_dual_public_key_fingerprint(
            &self.authoritative.root_public_key,
        )?;
        let root_cert_spki =
            cert_spki_pem(&self.authoritative.root_ca_cert_pem)?;
        if root_cert_spki.trim()
            != self.authoritative.root_public_key.p384_spki_pem.trim()
        {
            return Err(ManifestError::Verification(
                "root_ca_cert_pem public key does not match root_public_key"
                    .into(),
            ));
        }

        let mut trusted_roots =
            vec![self.authoritative.root_public_key.clone()];
        for signer in &self.authoritative.governance_signers {
            verify_dual_public_key_fingerprint(signer)?;
            if !trusted_roots.contains(signer) {
                trusted_roots.push(signer.clone());
            }
        }
        let auth_bytes = to_canonical_json(&self.authoritative)?;
        verify_dual_cms(
            auth_bytes.as_bytes(),
            &self.authoritative_signature,
            &trusted_roots,
            self.authoritative
                .governance
                .required_root_signatures
                .max(1),
        )?;

        // 2. Verify all active functional intermediate CAs chain directly to
        //    the Org Root CA.
        for id_ca in self.authoritative.active_identity_ca_pems() {
            verify_cert_signed_by(
                id_ca,
                &self.authoritative.root_ca_cert_pem,
            )?;
        }
        for infra_ca in self.authoritative.active_infra_ca_pems() {
            verify_cert_signed_by(
                infra_ca,
                &self.authoritative.root_ca_cert_pem,
            )?;
        }

        // 3. Verify Bootstrap Cache signer cert is either the Org Root CA
        //    (genesis rev 1 during server-side CSR bootstrap) or a Cluster 0
        //    controller cert chaining to an active Infrastructure CA.
        let signer_pem = &self.bootstrap_cache_signature.signer_cert_pem;
        let is_org_root =
            signer_pem.trim() == self.authoritative.root_ca_cert_pem.trim();
        if !is_org_root {
            let signed_by_active_infra = self
                .authoritative
                .active_infra_ca_pems()
                .into_iter()
                .any(|ca| verify_cert_signed_by(signer_pem, ca).is_ok());
            if !signed_by_active_infra {
                return Err(ManifestError::Verification(
                    "bootstrap cache signer does not chain to an active Infra \
                     CA"
                    .into(),
                ));
            }
            let signer_info = parse_cert_info(signer_pem)?;
            let spiffe_prefix =
                format!("spiffe://{}/controller/", self.authoritative.org_id);
            let valid_controller_spiffe = signer_info
                .spiffe_uri
                .as_deref()
                .is_some_and(|u| u.starts_with(&spiffe_prefix));
            if !valid_controller_spiffe {
                return Err(ManifestError::Verification(format!(
                    "bootstrap cache must be signed by `{spiffe_prefix}*`"
                )));
            }
        }
        let cache_bytes = to_canonical_json(&self.bootstrap_cache)?;
        verify_p384_cms(
            cache_bytes.as_bytes(),
            &self.bootstrap_cache_signature,
        )?;
        Ok(())
    }

    /// Verifies that `candidate` is a valid, non-downgrading successor to `self`
    /// under the same trusted organizational root.
    pub fn verify_update(
        &self,
        candidate: &Self,
    ) -> Result<(), ManifestError> {
        candidate.verify()?;
        if candidate.authoritative.org_id != self.authoritative.org_id {
            return Err(ManifestError::Verification(
                "candidate manifest belongs to a different organization"
                    .into(),
            ));
        }
        if candidate.authoritative.root_public_key
            != self.authoritative.root_public_key
        {
            return Err(ManifestError::Verification(
                "candidate manifest changed root_public_key without rotation"
                    .into(),
            ));
        }
        if self.authoritative.governance.ha_mode == HaMode::Ha
            && candidate.authoritative.governance.ha_mode == HaMode::SingleNode
        {
            return Err(ManifestError::Downgrade(
                "HA mode is a one-way switch and cannot revert to single-node"
                    .into(),
            ));
        }
        if candidate.authoritative.revision < self.authoritative.revision {
            return Err(ManifestError::Downgrade(format!(
                "authoritative revision regressed from {} to {}",
                self.authoritative.revision, candidate.authoritative.revision
            )));
        }
        if candidate.bootstrap_cache.revision < self.bootstrap_cache.revision {
            return Err(ManifestError::Downgrade(format!(
                "bootstrap_cache revision regressed from {} to {}",
                self.bootstrap_cache.revision,
                candidate.bootstrap_cache.revision
            )));
        }
        Ok(())
    }

    /// Returns the combined PEM trust store (Root CA + all active CAs).
    pub fn ca_bundle_pem(&self) -> String {
        let mut out = self.authoritative.root_ca_cert_pem.clone();
        for ca in self.authoritative.active_identity_ca_pems() {
            out.push_str(ca);
        }
        for ca in self.authoritative.active_infra_ca_pems() {
            out.push_str(ca);
        }
        out
    }

    pub fn to_pretty_json(&self) -> Result<String, ManifestError> {
        serde_json::to_string_pretty(self)
            .map_err(|e| ManifestError::Serialization(e.to_string()))
    }

    pub fn from_json(raw: &str) -> Result<Self, ManifestError> {
        let parsed: Self = serde_json::from_str(raw)
            .map_err(|e| ManifestError::Serialization(e.to_string()))?;
        parsed.verify()?;
        Ok(parsed)
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use ucloud_core::{NodeId, PkiPolicy};
    use ucloud_pki::{generate_org_pki, issue_infra_cert, InfraCertRequest};

    use super::*;

    fn sample_manifest() -> (GlobalManifest, String, String) {
        let org_id = OrgId::new();
        let net_id = NetworkId::new();
        let clu0_id = ClusterId::new();
        let pki =
            generate_org_pki(&org_id, "acme", &PkiPolicy::default()).unwrap();

        let dns_names = vec!["c0.acme.ucloud".to_string()];
        let ip_addrs = vec!["10.90.0.1".parse::<IpAddr>().unwrap()];
        let ctl_cert = issue_infra_cert(
            &pki.infra_ca,
            &pki.root_ca_cert_pem,
            &InfraCertRequest {
                org_id: &org_id,
                common_name: "c0-controller",
                spiffe_path: "controller/cluster-0",
                dns_names: &dns_names,
                ip_addrs: &ip_addrs,
                ttl_days: 30,
            },
        )
        .unwrap();

        let auth = AuthoritativeSection {
            schema_version: MANIFEST_SCHEMA_VERSION,
            revision: 1,
            org_id: org_id.clone(),
            org_name: "acme".to_string(),
            org_domain: "acme.ucloud".to_string(),
            network_id: net_id,
            cluster0_id: clu0_id.clone(),
            root_public_key: pki.root_keypair.public_key().unwrap(),
            governance_signers: vec![],
            root_ca_cert_pem: pki.root_ca_cert_pem.clone(),
            identity_ca_cert_pem: pki.identity_ca.cert_pem.clone(),
            infra_ca_cert_pem: pki.infra_ca.cert_pem.clone(),
            extra_identity_cas: vec![],
            extra_infra_cas: vec![],
            founding_admins: vec!["alice".to_string()],
            governance: GovernancePolicy::default(),
            issued_at: Utc::now(),
        };

        let cache = BootstrapCacheSection {
            revision: 1,
            org_id,
            updated_at: Utc::now(),
            cluster0_endpoints: vec!["https://10.90.0.1:8443".to_string()],
            wireguard_peers: vec![WireGuardPeer {
                node_id: NodeId::new(),
                hostname: "c0-node0".to_string(),
                public_key: "dummy-wg-pub".to_string(),
                preshared_key_id: None,
                wireguard_ip: "10.90.0.1".parse().unwrap(),
                endpoint: Some("192.168.77.10:51820".to_string()),
                is_relay: true,
                is_workstation: false,
            }],
            clusters: vec![ClusterDirectoryEntry {
                cluster_id: clu0_id,
                name: "cluster-0".to_string(),
                is_cluster0: true,
                endpoints: vec!["https://10.90.0.1:8443".to_string()],
            }],
            recovery_snapshot_refs: vec![],
        };

        let ctl_key = ctl_cert.key_pem.clone().unwrap();
        let manifest = GlobalManifest::build_and_sign(
            auth,
            &[(&pki.root_keypair, &pki.root_ca_cert_pem)],
            cache,
            &ctl_key,
            &ctl_cert.cert_pem,
        )
        .unwrap();
        (manifest, ctl_key, ctl_cert.cert_pem.clone())
    }

    #[test]
    fn verifies_valid_manifest_and_detects_tampering() {
        let (manifest, ctl_key, ctl_cert) = sample_manifest();
        let json = manifest.to_pretty_json().unwrap();
        let reloaded = GlobalManifest::from_json(&json).unwrap();
        assert_eq!(reloaded.authoritative.org_name, "acme");

        // Tampering with authoritative org_name invalidates dual signature.
        let mut tampered = reloaded.clone();
        tampered.authoritative.org_name = "evil".to_string();
        assert!(tampered.verify().is_err());

        // Tampering with ML-DSA-87 signature alone fails verification.
        let mut pq_tampered = reloaded.clone();
        pq_tampered.authoritative_signature.mldsa87_signatures[0]
            .signature_b64 = "AAAA".to_string();
        assert!(pq_tampered.verify().is_err());

        // Refreshing bootstrap cache works online without touching root key.
        let mut next_cache = reloaded.bootstrap_cache.clone();
        next_cache.revision = 2;
        next_cache
            .cluster0_endpoints
            .push("https://192.168.77.10:8443".to_string());
        let refreshed = reloaded
            .refresh_bootstrap_cache(next_cache, &ctl_key, &ctl_cert)
            .unwrap();
        reloaded.verify_update(&refreshed).unwrap();
        // Downgrade from rev 2 back to rev 1 must be rejected.
        assert!(refreshed.verify_update(&reloaded).is_err());
    }

    #[test]
    fn rejects_bootstrap_cache_signed_by_worker_or_service_cert() {
        let org_id = OrgId::new();
        let net_id = NetworkId::new();
        let clu0_id = ClusterId::new();
        let pki =
            generate_org_pki(&org_id, "acme", &PkiPolicy::default()).unwrap();

        let worker_cert = issue_infra_cert(
            &pki.infra_ca,
            &pki.root_ca_cert_pem,
            &InfraCertRequest {
                org_id: &org_id,
                common_name: "worker-1",
                spiffe_path: "node/node_1",
                dns_names: &[],
                ip_addrs: &[],
                ttl_days: 30,
            },
        )
        .unwrap();

        let auth = AuthoritativeSection {
            schema_version: MANIFEST_SCHEMA_VERSION,
            revision: 1,
            org_id: org_id.clone(),
            org_name: "acme".to_string(),
            org_domain: "acme.ucloud".to_string(),
            network_id: net_id,
            cluster0_id: clu0_id,
            root_public_key: pki.root_keypair.public_key().unwrap(),
            governance_signers: vec![],
            root_ca_cert_pem: pki.root_ca_cert_pem.clone(),
            identity_ca_cert_pem: pki.identity_ca.cert_pem.clone(),
            infra_ca_cert_pem: pki.infra_ca.cert_pem.clone(),
            extra_identity_cas: vec![],
            extra_infra_cas: vec![],
            founding_admins: vec!["alice".to_string()],
            governance: GovernancePolicy::default(),
            issued_at: Utc::now(),
        };
        let cache = BootstrapCacheSection {
            revision: 1,
            org_id,
            updated_at: Utc::now(),
            cluster0_endpoints: vec!["https://evil:8443".to_string()],
            wireguard_peers: vec![],
            clusters: vec![],
            recovery_snapshot_refs: vec![],
        };

        let res = GlobalManifest::build_and_sign(
            auth,
            &[(&pki.root_keypair, &pki.root_ca_cert_pem)],
            cache,
            worker_cert.key_pem.as_deref().unwrap(),
            &worker_cert.cert_pem,
        );
        assert!(res.is_err());
    }
}

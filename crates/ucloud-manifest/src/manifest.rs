use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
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

pub const MANIFEST_SCHEMA_VERSION: u32 = 2;

/// Default validity period for signed Bootstrap Cache discovery hints (7 days).
pub const DEFAULT_CACHE_TTL_DAYS: i64 = 7;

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

/// Per-controller online issuing CA entry for Cluster 0 controllers.
///
/// Every controller (including Cluster 0 Node 0) is tracked in the same list
/// so any compromised controller can be surgically revoked via an Org-Root-
/// signed manifest update.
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
    /// All Cluster 0 controller User/Identity CAs (surgically revocable).
    pub identity_cas: Vec<ControllerCaEntry>,
    /// All Cluster 0 controller Infrastructure CAs (surgically revocable).
    pub infra_cas: Vec<ControllerCaEntry>,
    pub founding_admins: Vec<String>,
    pub governance: GovernancePolicy,
    pub issued_at: DateTime<Utc>,
}

impl AuthoritativeSection {
    /// Returns all active (non-revoked) User/Identity CA certificates.
    pub fn active_identity_ca_pems(&self) -> Vec<&str> {
        self.identity_cas
            .iter()
            .filter(|e| !e.revoked)
            .map(|e| e.cert_pem.as_str())
            .collect()
    }

    /// Returns all active (non-revoked) Infrastructure CA certificates.
    pub fn active_infra_ca_pems(&self) -> Vec<&str> {
        self.infra_cas
            .iter()
            .filter(|e| !e.revoked)
            .map(|e| e.cert_pem.as_str())
            .collect()
    }

    /// Returns the deduplicated set of trusted governance signers authorized
    /// by THIS manifest revision (`root_public_key` + `governance_signers`).
    pub fn trusted_governance_signers(&self) -> Vec<DualRootPublicKey> {
        let mut out = vec![self.root_public_key.clone()];
        for signer in &self.governance_signers {
            if !out.contains(signer) {
                out.push(signer.clone());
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
    /// Expiry timestamp preventing indefinite replay of stale cache copies.
    pub expires_at: DateTime<Utc>,
    pub cluster0_endpoints: Vec<String>,
    pub wireguard_peers: Vec<WireGuardPeer>,
    pub clusters: Vec<ClusterDirectoryEntry>,
    pub recovery_snapshot_refs: Vec<String>,
    /// Cluster-wide break-glass SSH seal state. When `true`, `clud` drops
    /// inbound TCP 22 on all interfaces unless `ssh_unsealed_until` is in the
    /// future.
    #[serde(default)]
    pub ssh_sealed: bool,
    /// Optional time-boxed emergency unseal expiry (UTC). Once expired, `clud`
    /// automatically re-seals TCP 22 locally even without controller contact.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_unsealed_until: Option<DateTime<Utc>>,
}

impl BootstrapCacheSection {
    pub fn default_expires_at(updated_at: DateTime<Utc>) -> DateTime<Utc> {
        updated_at + Duration::days(DEFAULT_CACHE_TTL_DAYS)
    }

    /// Computes whether break-glass SSH (TCP 22) should be allowed at `now`.
    ///
    /// - When the cluster is NOT sealed, falls back to the node's local
    ///   `default_allow` bootstrap flag.
    /// - When the cluster IS sealed, allows TCP 22 strictly while
    ///   `now < ssh_unsealed_until`.
    pub fn allow_breakglass_ssh_at(
        &self,
        default_allow: bool,
        now: DateTime<Utc>,
    ) -> bool {
        if !self.ssh_sealed {
            return default_allow;
        }
        self.ssh_unsealed_until.is_some_and(|until| now < until)
    }
}

/// Wire envelope storing the exact signed canonical JSON bytes alongside
/// signatures so future schema additions never break older verifiers.
#[derive(Serialize, Deserialize)]
struct GlobalManifestWire {
    authoritative_raw: String,
    authoritative_signature: DualCmsSignature,
    bootstrap_cache_raw: String,
    bootstrap_cache_signature: CmsP384Signature,
}

/// Portable, cryptographically authenticated Global Manifest ("cluster Bible").
///
/// Serializes as exact signed canonical JSON payloads (`authoritative_raw` and
/// `bootstrap_cache_raw`) plus detached CMS/PQ signatures, ensuring signatures
/// are always verified over the exact wire bytes before trusting parsed fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlobalManifest {
    pub authoritative: AuthoritativeSection,
    pub authoritative_raw: String,
    pub authoritative_signature: DualCmsSignature,
    pub bootstrap_cache: BootstrapCacheSection,
    pub bootstrap_cache_raw: String,
    pub bootstrap_cache_signature: CmsP384Signature,
}

impl Serialize for GlobalManifest {
    fn serialize<S: Serializer>(
        &self,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let wire = GlobalManifestWire {
            authoritative_raw: self.authoritative_raw.clone(),
            authoritative_signature: self.authoritative_signature.clone(),
            bootstrap_cache_raw: self.bootstrap_cache_raw.clone(),
            bootstrap_cache_signature: self.bootstrap_cache_signature.clone(),
        };
        wire.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for GlobalManifest {
    fn deserialize<D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Self, D::Error> {
        let wire = GlobalManifestWire::deserialize(deserializer)?;
        let authoritative: AuthoritativeSection =
            serde_json::from_str(&wire.authoritative_raw)
                .map_err(serde::de::Error::custom)?;
        let bootstrap_cache: BootstrapCacheSection =
            serde_json::from_str(&wire.bootstrap_cache_raw)
                .map_err(serde::de::Error::custom)?;
        Ok(Self {
            authoritative,
            authoritative_raw: wire.authoritative_raw,
            authoritative_signature: wire.authoritative_signature,
            bootstrap_cache,
            bootstrap_cache_raw: wire.bootstrap_cache_raw,
            bootstrap_cache_signature: wire.bootstrap_cache_signature,
        })
    }
}

impl GlobalManifest {
    /// Signs both sections independently over exact canonical JSON bytes and
    /// produces a verified manifest.
    pub fn build_and_sign(
        authoritative: AuthoritativeSection,
        root_signers: &[(&DualRootKeypair, &str)],
        bootstrap_cache: BootstrapCacheSection,
        cluster0_key_pem: &str,
        cluster0_cert_pem: &str,
    ) -> Result<Self, ManifestError> {
        let authoritative_raw = to_canonical_json(&authoritative)?;
        let authoritative_signature =
            sign_dual_cms(authoritative_raw.as_bytes(), root_signers)?;

        let bootstrap_cache_raw = to_canonical_json(&bootstrap_cache)?;
        let bootstrap_cache_signature = sign_p384_cms(
            bootstrap_cache_raw.as_bytes(),
            cluster0_key_pem,
            cluster0_cert_pem,
        )?;

        let manifest = Self {
            authoritative,
            authoritative_raw,
            authoritative_signature,
            bootstrap_cache,
            bootstrap_cache_raw,
            bootstrap_cache_signature,
        };
        manifest.verify()?;
        Ok(manifest)
    }

    /// Replaces only the Bootstrap Cache section without touching the offline
    /// Authoritative Root bytes or signature.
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
        let bootstrap_cache_raw = to_canonical_json(&new_cache)?;
        let sig = sign_p384_cms(
            bootstrap_cache_raw.as_bytes(),
            cluster0_key_pem,
            cluster0_cert_pem,
        )?;
        let updated = Self {
            authoritative: self.authoritative.clone(),
            authoritative_raw: self.authoritative_raw.clone(),
            authoritative_signature: self.authoritative_signature.clone(),
            bootstrap_cache: new_cache,
            bootstrap_cache_raw,
            bootstrap_cache_signature: sig,
        };
        self.verify_update(&updated)?;
        Ok(updated)
    }

    /// Updates and re-signs the Authoritative section using the offline Org
    /// Root (e.g. enabling HA, enrolling or revoking a controller CA).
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
        let authoritative_raw = to_canonical_json(&next_auth)?;
        let authoritative_signature =
            sign_dual_cms(authoritative_raw.as_bytes(), root_signers)?;
        let updated = Self {
            authoritative: next_auth,
            authoritative_raw,
            authoritative_signature,
            bootstrap_cache: self.bootstrap_cache.clone(),
            bootstrap_cache_raw: self.bootstrap_cache_raw.clone(),
            bootstrap_cache_signature: self.bootstrap_cache_signature.clone(),
        };
        self.verify_update(&updated)?;
        Ok(updated)
    }

    /// First-contact verification of a standalone manifest.
    ///
    /// Requires a valid dual (ECDSA P-384 + ML-DSA-87) signature from the
    /// manifest's own `root_public_key` directly — preventing an attacker from
    /// forging a manifest by injecting their own key into `governance_signers`.
    pub fn verify(&self) -> Result<(), ManifestError> {
        self.verify_authoritative_inner(
            std::slice::from_ref(&self.authoritative.root_public_key),
            1,
        )?;
        let all_signers = self.authoritative.trusted_governance_signers();
        let required = self
            .authoritative
            .governance
            .required_root_signatures
            .max(1);
        verify_dual_cms(
            self.authoritative_raw.as_bytes(),
            &self.authoritative_signature,
            &all_signers,
            required,
        )?;
        self.verify_ca_chains_and_cache()
    }

    /// Verifies that `candidate` is a valid, non-downgrading successor to `self`
    /// under `self`'s ALREADY-TRUSTED governance signers and threshold.
    ///
    /// An attacker cannot forge an update by appending their own key to
    /// `candidate.authoritative.governance_signers` or lowering
    /// `required_root_signatures`, because authoritative updates are verified
    /// strictly against `self`'s signer set and threshold.
    pub fn verify_update(
        &self,
        candidate: &Self,
    ) -> Result<(), ManifestError> {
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

        if candidate.authoritative.revision == self.authoritative.revision {
            if candidate.authoritative_raw != self.authoritative_raw {
                return Err(ManifestError::Verification(
                    "authoritative section mutated without incrementing \
                     revision"
                        .into(),
                ));
            }
            candidate.verify_parsed_matches_signed()?;
        } else {
            // Verify authoritative transition strictly against CURRENT (`self`)
            // trusted governance signers and threshold!
            let trusted_from_current =
                self.authoritative.trusted_governance_signers();
            let required_from_current = self
                .authoritative
                .governance
                .required_root_signatures
                .max(1);
            candidate.verify_authoritative_inner(
                &trusted_from_current,
                required_from_current,
            )?;
        }

        candidate.verify_ca_chains_and_cache()
    }

    /// Everything reads the parsed section, but only the raw bytes are signed.
    fn verify_parsed_matches_signed(&self) -> Result<(), ManifestError> {
        let reparsed: AuthoritativeSection =
            serde_json::from_str(&self.authoritative_raw)
                .map_err(|e| ManifestError::Serialization(e.to_string()))?;
        if reparsed != self.authoritative {
            return Err(ManifestError::Verification(
                "parsed authoritative section does not match signed raw bytes"
                    .into(),
            ));
        }
        Ok(())
    }

    fn verify_authoritative_inner(
        &self,
        trusted_signers: &[DualRootPublicKey],
        required_signatures: usize,
    ) -> Result<(), ManifestError> {
        self.verify_parsed_matches_signed()?;
        if self.authoritative.schema_version != MANIFEST_SCHEMA_VERSION {
            return Err(ManifestError::Verification(format!(
                "unsupported schema_version {}",
                self.authoritative.schema_version
            )));
        }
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
        for signer in &self.authoritative.governance_signers {
            verify_dual_public_key_fingerprint(signer)?;
        }
        verify_dual_cms(
            self.authoritative_raw.as_bytes(),
            &self.authoritative_signature,
            trusted_signers,
            required_signatures.max(1),
        )?;
        Ok(())
    }

    fn verify_ca_chains_and_cache(&self) -> Result<(), ManifestError> {
        // Verify parsed bootstrap_cache matches exact signed raw bytes.
        let reparsed_cache: BootstrapCacheSection =
            serde_json::from_str(&self.bootstrap_cache_raw)
                .map_err(|e| ManifestError::Serialization(e.to_string()))?;
        if reparsed_cache != self.bootstrap_cache {
            return Err(ManifestError::Verification(
                "parsed bootstrap_cache does not match signed raw bytes"
                    .into(),
            ));
        }
        if self.bootstrap_cache.org_id != self.authoritative.org_id {
            return Err(ManifestError::Verification(
                "bootstrap_cache.org_id does not match authoritative.org_id"
                    .into(),
            ));
        }
        if Utc::now() > self.bootstrap_cache.expires_at {
            return Err(ManifestError::Verification(format!(
                "bootstrap cache expired at {}",
                self.bootstrap_cache.expires_at
            )));
        }

        // Verify at least one active Identity CA and Infra CA exist and all
        // active CAs chain directly to the Org Root CA.
        let active_id = self.authoritative.active_identity_ca_pems();
        let active_infra = self.authoritative.active_infra_ca_pems();
        if active_id.is_empty() || active_infra.is_empty() {
            return Err(ManifestError::Verification(
                "manifest must retain at least one active Identity CA and \
                 Infrastructure CA"
                    .into(),
            ));
        }
        for id_ca in active_id {
            verify_cert_signed_by(
                id_ca,
                &self.authoritative.root_ca_cert_pem,
            )?;
        }
        for infra_ca in &active_infra {
            verify_cert_signed_by(
                infra_ca,
                &self.authoritative.root_ca_cert_pem,
            )?;
        }

        // Verify Bootstrap Cache signer cert is either the Org Root CA
        // (genesis rev 1) or a Cluster 0 controller cert chaining to an active
        // Infrastructure CA.
        let signer_pem = &self.bootstrap_cache_signature.signer_cert_pem;
        let is_org_root =
            signer_pem.trim() == self.authoritative.root_ca_cert_pem.trim();
        if !is_org_root {
            let signed_by_active_infra = active_infra
                .iter()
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
        verify_p384_cms(
            self.bootstrap_cache_raw.as_bytes(),
            &self.bootstrap_cache_signature,
        )?;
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
    use ucloud_pki::{
        generate_org_pki, generate_self_signed_root_ca, issue_infra_cert,
        InfraCertRequest,
    };

    use super::*;

    fn sample_manifest(
    ) -> (GlobalManifest, DualRootKeypair, String, String, String) {
        let org_id = OrgId::new();
        let net_id = NetworkId::new();
        let clu0_id = ClusterId::new();
        let node0_id = NodeId::new();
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
                client_auth: true,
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
            identity_cas: vec![ControllerCaEntry {
                controller_node_id: node0_id.clone(),
                hostname: "node1".to_string(),
                cert_pem: pki.identity_ca.cert_pem.clone(),
                revoked: false,
            }],
            infra_cas: vec![ControllerCaEntry {
                controller_node_id: node0_id.clone(),
                hostname: "node1".to_string(),
                cert_pem: pki.infra_ca.cert_pem.clone(),
                revoked: false,
            }],
            founding_admins: vec!["alice".to_string()],
            governance: GovernancePolicy::default(),
            issued_at: Utc::now(),
        };

        let now = Utc::now();
        let cache = BootstrapCacheSection {
            revision: 1,
            org_id,
            updated_at: now,
            expires_at: BootstrapCacheSection::default_expires_at(now),
            cluster0_endpoints: vec!["https://10.90.0.1:8443".to_string()],
            wireguard_peers: vec![WireGuardPeer {
                node_id: node0_id,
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
            ssh_sealed: false,
            ssh_unsealed_until: None,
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
        (
            manifest,
            pki.root_keypair,
            pki.root_ca_cert_pem,
            ctl_key,
            ctl_cert.cert_pem.clone(),
        )
    }

    #[test]
    fn verifies_valid_manifest_and_detects_tampering() {
        let (manifest, _root, _root_ca, ctl_key, ctl_cert) = sample_manifest();
        let json = manifest.to_pretty_json().unwrap();
        let reloaded = GlobalManifest::from_json(&json).unwrap();
        assert_eq!(reloaded.authoritative.org_name, "acme");

        // Tampering with authoritative org_name invalidates raw-bytes check.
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
    fn same_revision_cannot_carry_an_altered_authoritative_section() {
        let (manifest, _root, _root_ca, _ctl_key, _ctl_cert) =
            sample_manifest();
        manifest.verify_update(&manifest.clone()).unwrap();

        // The signed bytes stay as they are; only the parsed copy changes.
        let attacker = DualRootKeypair::generate().unwrap();
        let mut forged = manifest.clone();
        forged
            .authoritative
            .governance_signers
            .push(attacker.public_key().unwrap());
        assert!(manifest.verify_update(&forged).is_err());
    }

    #[test]
    fn rejects_forged_governance_signer_and_threshold_downgrade() {
        let (manifest, root_kp, root_ca_pem, _ctl_key, _ctl_cert) =
            sample_manifest();

        // Finding #1 repro: attacker injects their own key into
        // `governance_signers` and signs an update claiming HA mode & new rev.
        let attacker = DualRootKeypair::generate().unwrap();
        let attacker_cert = generate_self_signed_root_ca(
            &attacker,
            &manifest.authoritative.org_id,
            "evil",
            365,
        )
        .unwrap();
        let mut forged_auth = manifest.authoritative.clone();
        forged_auth.revision += 1;
        forged_auth.org_domain = "evil.ucloud".to_string();
        forged_auth.governance.ha_mode = HaMode::Ha;
        forged_auth
            .governance_signers
            .push(attacker.public_key().unwrap());

        let forged_raw = to_canonical_json(&forged_auth).unwrap();
        let forged_sig = sign_dual_cms(
            forged_raw.as_bytes(),
            &[(&attacker, &attacker_cert)],
        )
        .unwrap();
        let forged = GlobalManifest {
            authoritative: forged_auth,
            authoritative_raw: forged_raw,
            authoritative_signature: forged_sig,
            bootstrap_cache: manifest.bootstrap_cache.clone(),
            bootstrap_cache_raw: manifest.bootstrap_cache_raw.clone(),
            bootstrap_cache_signature: manifest
                .bootstrap_cache_signature
                .clone(),
        };
        assert!(
            forged.verify().is_err(),
            "first-contact verify must reject forged governance_signer"
        );
        assert!(
            manifest.verify_update(&forged).is_err(),
            "verify_update must reject forged governance_signer"
        );

        // M-of-N threshold downgrade repro: set 2-of-2 with genuine root + s2,
        // then verify a single signer cannot lower threshold back to 1.
        let signer2 = DualRootKeypair::generate().unwrap();
        let signer2_cert = generate_self_signed_root_ca(
            &signer2,
            &manifest.authoritative.org_id,
            "s2",
            365,
        )
        .unwrap();
        let mut two_of_two = manifest.authoritative.clone();
        two_of_two.revision = 2;
        two_of_two
            .governance_signers
            .push(signer2.public_key().unwrap());
        two_of_two.governance.required_root_signatures = 2;
        let m2 = manifest
            .update_authoritative(
                two_of_two,
                &[(&root_kp, &root_ca_pem), (&signer2, &signer2_cert)],
            )
            .unwrap();

        let mut downgraded = m2.authoritative.clone();
        downgraded.revision = 3;
        downgraded.governance.required_root_signatures = 1;
        assert!(
            m2.update_authoritative(downgraded, &[(&root_kp, &root_ca_pem)])
                .is_err(),
            "single signer must not downgrade 2-of-2 manifest threshold"
        );
    }

    #[test]
    fn preserves_signatures_across_unknown_future_schema_fields() {
        let (manifest, root_kp, root_ca_pem, _ctl_key, _ctl_cert) =
            sample_manifest();
        // Simulate a newer controller adding an unknown field `"future_flag": true`
        // to the authoritative payload before signing.
        let mut val: serde_json::Value =
            serde_json::from_str(&manifest.authoritative_raw).unwrap();
        val.as_object_mut()
            .unwrap()
            .insert("future_flag".to_string(), serde_json::json!(true));
        val["revision"] = serde_json::json!(2);
        let future_raw = to_canonical_json(&val).unwrap();
        let future_sig =
            sign_dual_cms(future_raw.as_bytes(), &[(&root_kp, &root_ca_pem)])
                .unwrap();
        let wire_json = serde_json::to_string(&serde_json::json!({
            "authoritative_raw": future_raw,
            "authoritative_signature": future_sig,
            "bootstrap_cache_raw": manifest.bootstrap_cache_raw,
            "bootstrap_cache_signature": manifest.bootstrap_cache_signature,
        }))
        .unwrap();

        let parsed = GlobalManifest::from_json(&wire_json).unwrap();
        manifest.verify_update(&parsed).unwrap();
        assert_eq!(parsed.authoritative.revision, 2);
    }

    #[test]
    fn rejects_expired_bootstrap_cache() {
        let (manifest, _root, _root_ca, ctl_key, ctl_cert) = sample_manifest();
        let mut expired_cache = manifest.bootstrap_cache.clone();
        expired_cache.revision = 2;
        expired_cache.expires_at = Utc::now() - Duration::minutes(5);
        assert!(manifest
            .refresh_bootstrap_cache(expired_cache, &ctl_key, &ctl_cert)
            .is_err());
    }

    #[test]
    fn rejects_bootstrap_cache_signed_by_worker_or_service_cert() {
        let org_id = OrgId::new();
        let net_id = NetworkId::new();
        let clu0_id = ClusterId::new();
        let node0_id = NodeId::new();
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
                client_auth: true,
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
            identity_cas: vec![ControllerCaEntry {
                controller_node_id: node0_id.clone(),
                hostname: "node1".to_string(),
                cert_pem: pki.identity_ca.cert_pem.clone(),
                revoked: false,
            }],
            infra_cas: vec![ControllerCaEntry {
                controller_node_id: node0_id,
                hostname: "node1".to_string(),
                cert_pem: pki.infra_ca.cert_pem.clone(),
                revoked: false,
            }],
            founding_admins: vec!["alice".to_string()],
            governance: GovernancePolicy::default(),
            issued_at: Utc::now(),
        };
        let now = Utc::now();
        let cache = BootstrapCacheSection {
            revision: 1,
            org_id,
            updated_at: now,
            expires_at: BootstrapCacheSection::default_expires_at(now),
            cluster0_endpoints: vec!["https://evil:8443".to_string()],
            wireguard_peers: vec![],
            clusters: vec![],
            recovery_snapshot_refs: vec![],
            ssh_sealed: false,
            ssh_unsealed_until: None,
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

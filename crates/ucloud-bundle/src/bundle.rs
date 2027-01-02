use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::Utc;
use rand::RngExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};
use ucloud_core::{
    ClusterConfig, ClusterId, NetworkId, NodeId, NodeRole, OrgId, PrincipalId,
    PrincipalKind, Role, WireGuardPeer,
};
use ucloud_manifest::{
    AuthoritativeSection, BootstrapCacheSection, ClusterDirectoryEntry,
    ControllerCaEntry, GlobalManifest, GovernancePolicy,
    MANIFEST_SCHEMA_VERSION,
};
use ucloud_pki::{
    generate_org_pki, issue_infra_cert, issue_user_cert, CaMaterial,
    InfraCertRequest, IssuedCertBundle, K3sCaBundle, OrgPkiBootstrap,
    RecoveryKit, UserCertRequest, WireGuardKeypair,
};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::BundleError;

/// Canonical signed bootstrap payload for Cluster 0 Node 0.
///
/// SECURITY INVARIANT: Never contains the offline Org Root private key.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct BootstrapBundle {
    pub version: u32,
    #[zeroize(skip)]
    pub config: ClusterConfig,
    #[zeroize(skip)]
    pub manifest: GlobalManifest,
    #[zeroize(skip)]
    pub node0_id: NodeId,
    #[zeroize(skip)]
    pub node0_wg_ip: Ipv4Addr,
    pub node0_wg_private_key: String,
    pub node0_wg_public_key: String,
    pub identity_ca: CaMaterial,
    pub infra_ca: CaMaterial,
    pub k3s_cas: K3sCaBundle,
    pub controller_cert: IssuedCertBundle,
    pub etcd_server_cert: IssuedCertBundle,
    pub etcd_peer_cert: IssuedCertBundle,
    pub etcd_client_cert: IssuedCertBundle,
    pub node0_cert: IssuedCertBundle,
    pub k3s_token: String,
    #[serde(default)]
    pub k3s_agent_token: String,
    #[serde(default)]
    pub acme_eab_kid: String,
    #[serde(default)]
    pub acme_eab_hmac_key_b64url: String,
    #[serde(default)]
    #[zeroize(skip)]
    pub admin_principal_id: Option<PrincipalId>,
}

/// Complete output of `init_organization`.
pub struct InitArtifacts {
    pub config: ClusterConfig,
    pub manifest: GlobalManifest,
    pub recovery_kit: RecoveryKit,
    pub shamir_shares: Vec<String>,
    pub admin_cert: IssuedCertBundle,
    pub bootstrap_bundle: BootstrapBundle,
}

/// Compact join bundle emitted by `clu node add` for worker/controller nodes.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct NodeJoinBundle {
    pub version: u32,
    #[zeroize(skip)]
    pub manifest: GlobalManifest,
    #[zeroize(skip)]
    pub node_id: NodeId,
    pub hostname: String,
    #[zeroize(skip)]
    pub role: NodeRole,
    #[zeroize(skip)]
    pub assigned_wg_ip: Ipv4Addr,
    pub wireguard_prefix_len: u8,
    pub wireguard_port: u16,
    pub keep_breakglass_ssh: bool,
    /// Whether `--storage` was given: the node may erase its unused disks and
    /// store volumes on everything it has.
    #[serde(default)]
    pub claim_storage: bool,
    pub join_token: String,
}

/// Compact user invite bundle emitted by `clu user add` and consumed by
/// `clu enroll`.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct UserInviteBundle {
    pub version: u32,
    #[zeroize(skip)]
    pub manifest: GlobalManifest,
    pub username: String,
    #[zeroize(skip)]
    pub role: Role,
    #[zeroize(skip)]
    pub kind: PrincipalKind,
    pub enroll_token: String,
}

impl UserInviteBundle {
    pub fn to_compact_string(&self) -> Result<String, BundleError> {
        let json = serde_json::to_vec(self)
            .map_err(|e| BundleError::Serialization(e.to_string()))?;
        Ok(format!("ucloud-invite-v1:{}", URL_SAFE_NO_PAD.encode(json)))
    }

    pub fn from_compact_string(raw: &str) -> Result<Self, BundleError> {
        let trimmed = raw.trim();
        let encoded =
            trimmed.strip_prefix("ucloud-invite-v1:").ok_or_else(|| {
                BundleError::Serialization(
                    "invite must start with `ucloud-invite-v1:`".into(),
                )
            })?;
        let bytes = URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|e| BundleError::Serialization(e.to_string()))?;
        let bundle: Self = serde_json::from_slice(&bytes)
            .map_err(|e| BundleError::Serialization(e.to_string()))?;
        bundle.manifest.verify()?;
        Ok(bundle)
    }
}

/// Wave 1 output of `init_org_root` (offline Org Root ceremony only).
///
/// Online CA private keys are NOT generated here — each Cluster 0 controller
/// generates its own CA keys locally during Wave 2 and submits only CSRs.
pub struct OrgRootArtifacts {
    pub org_id: OrgId,
    pub network_id: NetworkId,
    pub cluster0_id: ClusterId,
    pub config: ClusterConfig,
    pub root_ca_cert_pem: String,
    pub recovery_kit: RecoveryKit,
    pub shamir_shares: Vec<String>,
    pub mnemonic_24_words: zeroize::Zeroizing<String>,
    pub paper_backup_sheet: zeroize::Zeroizing<String>,
}

/// Public CSRs + WireGuard pubkey emitted by `clud keygen-controller` on the
/// server during Stage 2a. Contains ZERO private keys.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControllerCsrReport {
    pub version: u32,
    pub org_id: OrgId,
    pub hostname: String,
    pub identity_ca_csr_pem: String,
    pub infra_ca_csr_pem: String,
    pub wireguard_pubkey: String,
    pub pq_encapsulation_key_b64: String,
}

/// Optional HA Cluster 0 join parameters for secondary controllers (`node2`,
/// `node3`) after `clu cluster enable-ha` has been flipped.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct HaControllerJoinInfo {
    /// Existing `ucloud-etcd` initial-cluster string (e.g.
    /// `node1=https://10.90.0.1:2480,node2=https://10.90.0.2:2480`).
    pub etcd_initial_cluster: String,
    /// Existing primary `k3s` server URL over `wg0` (e.g. `https://10.90.0.1:6443`).
    pub k3s_server_url: String,
    /// Cluster `k3s` join token.
    pub k3s_token: String,
    /// Per-peer ML-KEM-derived WireGuard PSKs keyed by peer `NodeId`.
    #[zeroize(skip)]
    pub peer_psks: BTreeMap<NodeId, String>,
}

/// Signed public certs + manifest pushed to a controller during Stage 2b.
///
/// Contains NO Org Root private key and NO controller CA private keys (those
/// stay locally on the server where `clud keygen-controller` generated them).
#[derive(Clone, Serialize, Deserialize)]
pub struct ControllerApplyPayload {
    pub version: u32,
    pub config: ClusterConfig,
    pub manifest: GlobalManifest,
    pub node_id: NodeId,
    pub hostname: String,
    pub wireguard_ip: Ipv4Addr,
    pub wireguard_prefix_len: u8,
    pub external_endpoint: String,
    pub identity_ca_cert_pem: String,
    pub infra_ca_cert_pem: String,
    pub k3s_token: String,
    #[serde(default)]
    pub k3s_agent_token: String,
    #[serde(default)]
    pub acme_eab_kid: String,
    #[serde(default)]
    pub acme_eab_hmac_key_b64url: String,
    pub ha_join: Option<HaControllerJoinInfo>,
    /// Optional founding admin CSR generated locally on the admin's
    /// workstation during primary `node1` bootstrap; signed locally by
    /// `node1`'s `Identity CA` so neither private key ever crosses the wire.
    #[serde(default)]
    pub admin_csr_pem: Option<String>,
    /// Authoritative `PrincipalId` bound into both the founding admin's X.509
    /// SPIFFE URI and the seeded `PrincipalRecord` in `ucloud-etcd`.
    #[serde(default)]
    pub admin_principal_id: Option<PrincipalId>,
    /// Whether `--storage` was given: the node may erase its unused disks and
    /// store volumes on everything it has.
    #[serde(default)]
    pub claim_storage: bool,
}

/// Wave 1 ceremony: creates the deterministic 24-word BIP-39 Org Root
/// (ECDSA P-384 + ML-DSA-87), offline Root CA cert, and encrypted RecoveryKit.
pub fn init_org_root(
    config: &ClusterConfig,
    recovery_passphrase: Option<&str>,
) -> Result<OrgRootArtifacts, BundleError> {
    config.validate()?;
    let org_id = OrgId::new();
    let network_id = NetworkId::new();
    let cluster0_id = ClusterId::new();

    let root_kp = ucloud_pki::DualRootKeypair::generate()?;
    let root_ca_cert_pem = ucloud_pki::generate_self_signed_root_ca(
        &root_kp,
        &org_id,
        &config.org_name,
        config.pki.root_ca_ttl_days,
    )?;
    let (recovery_kit, shamir_shares) = seal_recovery(
        config,
        &org_id,
        &root_ca_cert_pem,
        &root_kp,
        recovery_passphrase,
    )?;
    let mnemonic_24_words = root_kp.to_mnemonic()?;
    let mut paper_backup_sheet =
        root_kp.format_paper_backup(&config.org_name, org_id.as_str())?;
    let network_footer = format!(
        "Network CIDRs (record in ucloud.toml for `clu recovery restore --config`):\n\
         wireguard_cidr = \"{}\"\n\
         service_cidr   = \"{}\"\n\
         pod_cidr       = \"{}\"\n\
         admin_username = \"{}\"\n",
        config.network.wireguard_cidr,
        config.network.service_cidr,
        config.network.pod_cidr,
        config.admin_username,
    );
    paper_backup_sheet.push_str(&network_footer);

    Ok(OrgRootArtifacts {
        org_id,
        network_id,
        cluster0_id,
        config: config.clone(),
        root_ca_cert_pem,
        recovery_kit,
        shamir_shares,
        mnemonic_24_words,
        paper_backup_sheet,
    })
}

/// Generates a random 32-byte enrollment token and its SHA-384 hex digest.
pub fn generate_secret_token() -> (String, String) {
    let raw: [u8; 32] = rand::rng().random();
    let token = URL_SAFE_NO_PAD.encode(raw);
    let hash_hex = hash_token_sha384(&token);
    (token, hash_hex)
}

pub fn hash_token_sha384(token: &str) -> String {
    let mut hasher = Sha384::new();
    hasher.update(b"ucloud-token-v1:");
    hasher.update(token.as_bytes());
    hex::encode(hasher.finalize())
}

struct Node0CertSet {
    controller: IssuedCertBundle,
    etcd_server: IssuedCertBundle,
    etcd_peer: IssuedCertBundle,
    etcd_client: IssuedCertBundle,
    node0: IssuedCertBundle,
}

/// Generates a new organization, dual-algorithm PKI, offline recovery kit,
/// founding admin cert, Global Manifest, and Node 0 bootstrap bundle.
pub fn init_organization(
    config: &ClusterConfig,
    recovery_passphrase: Option<&str>,
) -> Result<InitArtifacts, BundleError> {
    config.validate()?;

    let org_id = OrgId::new();
    let network_id = NetworkId::new();
    let cluster0_id = ClusterId::new();
    let node0_id = NodeId::new();
    let node0_wg_ip = config.node0_wireguard_ip()?;

    let pki = generate_org_pki(&org_id, &config.org_name, &config.pki)?;
    let (recovery_kit, shamir_shares) = seal_recovery(
        config,
        &org_id,
        &pki.root_ca_cert_pem,
        &pki.root_keypair,
        recovery_passphrase,
    )?;

    let wg_kp = WireGuardKeypair::generate();
    let certs =
        issue_node0_certs(config, &org_id, &node0_id, node0_wg_ip, &pki)?;

    let admin_principal_id = PrincipalId::new();
    let admin_cert = issue_user_cert(
        &pki.identity_ca,
        &pki.root_ca_cert_pem,
        &UserCertRequest {
            org_id: &org_id,
            principal_id: &admin_principal_id,
            username: &config.admin_username,
            kind: PrincipalKind::Human,
            role: Role::OrgAdmin,
            ttl_days: config.pki.user_cert_ttl_days,
        },
    )?;

    let manifest = build_initial_manifest(
        config,
        &org_id,
        &network_id,
        &cluster0_id,
        &node0_id,
        node0_wg_ip,
        &wg_kp,
        &pki,
        &certs.controller,
    )?;

    let k3s_token_bytes: [u8; 32] = rand::rng().random();
    let k3s_agent_bytes: [u8; 32] = rand::rng().random();
    let eab_key_bytes: [u8; 32] = rand::rng().random();
    let bootstrap_bundle = BootstrapBundle {
        version: 1,
        config: config.clone(),
        manifest: manifest.clone(),
        node0_id,
        node0_wg_ip,
        node0_wg_private_key: wg_kp.private_key_b64.clone(),
        node0_wg_public_key: wg_kp.public_key_b64.clone(),
        identity_ca: pki.identity_ca,
        infra_ca: pki.infra_ca,
        k3s_cas: pki.k3s_cas,
        controller_cert: certs.controller,
        etcd_server_cert: certs.etcd_server,
        etcd_peer_cert: certs.etcd_peer,
        etcd_client_cert: certs.etcd_client,
        node0_cert: certs.node0,
        k3s_token: hex::encode(k3s_token_bytes),
        k3s_agent_token: hex::encode(k3s_agent_bytes),
        acme_eab_kid: format!("ucloud-eab-{org_id}"),
        acme_eab_hmac_key_b64url: URL_SAFE_NO_PAD.encode(eab_key_bytes),
        admin_principal_id: Some(admin_principal_id),
    };

    Ok(InitArtifacts {
        config: config.clone(),
        manifest,
        recovery_kit,
        shamir_shares,
        admin_cert,
        bootstrap_bundle,
    })
}

fn issue_node0_certs(
    config: &ClusterConfig,
    org_id: &OrgId,
    node0_id: &NodeId,
    node0_wg_ip: Ipv4Addr,
    pki: &OrgPkiBootstrap,
) -> Result<Node0CertSet, BundleError> {
    let mut ctl_dns = vec![
        format!("c0.{}", config.org_domain),
        format!("ctl.{}", config.org_domain),
        "ucloud-ctl-acme.cert-manager.svc.cluster.local".to_string(),
        "ucloud-ctl-acme.cert-manager.svc".to_string(),
        config.node0.hostname.clone(),
        "localhost".to_string(),
    ];
    let mut ctl_ips =
        vec![IpAddr::V4(node0_wg_ip), IpAddr::V4(Ipv4Addr::LOCALHOST)];
    if let Ok(ip) = config.node0.endpoint.parse::<IpAddr>() {
        if !ctl_ips.contains(&ip) {
            ctl_ips.push(ip);
        }
    } else if !config.node0.endpoint.is_empty()
        && !ctl_dns.contains(&config.node0.endpoint)
    {
        ctl_dns.push(config.node0.endpoint.clone());
    }

    let controller = issue_infra_cert(
        &pki.infra_ca,
        &pki.root_ca_cert_pem,
        &InfraCertRequest {
            org_id,
            common_name: "ucloud-ctl-cluster0",
            spiffe_path: "controller/cluster-0",
            dns_names: &ctl_dns,
            ip_addrs: &ctl_ips,
            ttl_days: config.pki.node_cert_ttl_days,
            client_auth: true,
        },
    )?;

    let etcd_ips =
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST), IpAddr::V4(node0_wg_ip)];
    let etcd_dns = vec![
        "localhost".to_string(),
        format!("etcd.{}", config.org_domain),
        config.node0.hostname.clone(),
    ];
    let etcd_ttl = config.pki.intermediate_ca_ttl_days;
    let issue_etcd = |cn: &str, spiffe: &str| {
        issue_infra_cert(
            &pki.infra_ca,
            &pki.root_ca_cert_pem,
            &InfraCertRequest {
                org_id,
                common_name: cn,
                spiffe_path: spiffe,
                dns_names: &etcd_dns,
                ip_addrs: &etcd_ips,
                ttl_days: etcd_ttl,
                client_auth: true,
            },
        )
    };
    let etcd_server =
        issue_etcd("ucloud-etcd-server", "etcd/server/cluster-0")?;
    let etcd_peer = issue_etcd("ucloud-etcd-peer", "etcd/peer/cluster-0")?;
    let etcd_client =
        issue_etcd("ucloud-etcd-client", "etcd/client/ucloud-ctl")?;

    let node0_dns = vec![
        config.node0.hostname.clone(),
        format!("{}.nodes.{}", config.node0.hostname, config.org_domain),
    ];
    let node0 = issue_infra_cert(
        &pki.infra_ca,
        &pki.root_ca_cert_pem,
        &InfraCertRequest {
            org_id,
            common_name: &config.node0.hostname,
            spiffe_path: &format!("node/{node0_id}"),
            dns_names: &node0_dns,
            ip_addrs: &ctl_ips,
            ttl_days: config.pki.node_cert_ttl_days,
            client_auth: true,
        },
    )?;

    Ok(Node0CertSet {
        controller,
        etcd_server,
        etcd_peer,
        etcd_client,
        node0,
    })
}

#[allow(clippy::too_many_arguments)]
fn build_initial_manifest(
    config: &ClusterConfig,
    org_id: &OrgId,
    network_id: &NetworkId,
    cluster0_id: &ClusterId,
    node0_id: &NodeId,
    node0_wg_ip: Ipv4Addr,
    wg_kp: &WireGuardKeypair,
    pki: &OrgPkiBootstrap,
    controller_cert: &IssuedCertBundle,
) -> Result<GlobalManifest, BundleError> {
    let mut endpoints =
        vec![format!("https://{node0_wg_ip}:{}", config.network.api_port)];
    if config.network.expose_external_api {
        endpoints.push(format!(
            "https://{}:{}",
            config.node0.endpoint, config.network.api_port
        ));
    }

    let authoritative = AuthoritativeSection {
        schema_version: MANIFEST_SCHEMA_VERSION,
        revision: 1,
        org_id: org_id.clone(),
        org_name: config.org_name.clone(),
        org_domain: config.org_domain.clone(),
        network_id: network_id.clone(),
        cluster0_id: cluster0_id.clone(),
        root_public_key: pki.root_keypair.public_key()?,
        governance_signers: vec![],
        root_ca_cert_pem: pki.root_ca_cert_pem.clone(),
        identity_cas: vec![ControllerCaEntry {
            controller_node_id: node0_id.clone(),
            hostname: config.node0.hostname.clone(),
            cert_pem: pki.identity_ca.cert_pem.clone(),
            revoked: false,
        }],
        infra_cas: vec![ControllerCaEntry {
            controller_node_id: node0_id.clone(),
            hostname: config.node0.hostname.clone(),
            cert_pem: pki.infra_ca.cert_pem.clone(),
            revoked: false,
        }],
        founding_admins: vec![config.admin_username.clone()],
        governance: GovernancePolicy::default(),
        issued_at: Utc::now(),
    };

    let cache_now = Utc::now();
    let bootstrap_cache = BootstrapCacheSection {
        revision: 1,
        org_id: org_id.clone(),
        updated_at: cache_now,
        expires_at: BootstrapCacheSection::default_expires_at(cache_now),
        cluster0_endpoints: endpoints.clone(),
        wireguard_peers: vec![WireGuardPeer {
            node_id: node0_id.clone(),
            hostname: config.node0.hostname.clone(),
            public_key: wg_kp.public_key_b64.clone(),
            preshared_key_id: None,
            wireguard_ip: node0_wg_ip,
            endpoint: Some(format!(
                "{}:{}",
                config.node0.endpoint, config.network.wireguard_port
            )),
            is_relay: true,
            is_workstation: false,
        }],
        clusters: vec![ClusterDirectoryEntry {
            cluster_id: cluster0_id.clone(),
            name: "cluster-0".to_string(),
            is_cluster0: true,
            endpoints,
        }],
        recovery_snapshot_refs: vec![],
        ssh_sealed: false,
        ssh_unsealed_until: None,
    };

    let ctl_key = controller_cert
        .key_pem
        .as_deref()
        .ok_or_else(|| BundleError::Serialization("missing ctl key".into()))?;
    let manifest = GlobalManifest::build_and_sign(
        authoritative,
        &[(&pki.root_keypair, &pki.root_ca_cert_pem)],
        bootstrap_cache,
        ctl_key,
        &controller_cert.cert_pem,
    )?;
    Ok(manifest)
}

fn seal_recovery(
    config: &ClusterConfig,
    org_id: &OrgId,
    root_ca_cert_pem: &str,
    root: &ucloud_pki::DualRootKeypair,
    passphrase: Option<&str>,
) -> Result<(RecoveryKit, Vec<String>), BundleError> {
    if let (Some(t), Some(n)) =
        (config.pki.shamir_threshold, config.pki.shamir_shares)
    {
        let (kit, shares) = RecoveryKit::seal_with_shamir(
            org_id,
            &config.org_name,
            root_ca_cert_pem,
            root,
            t,
            n,
        )?;
        return Ok((kit, shares));
    }
    let pass = passphrase.ok_or_else(|| {
        BundleError::Serialization(
            "recovery passphrase required when Shamir split is disabled"
                .into(),
        )
    })?;
    let kit = RecoveryKit::seal_with_passphrase(
        org_id,
        &config.org_name,
        root_ca_cert_pem,
        root,
        pass,
    )?;
    Ok((kit, Vec::new()))
}

use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use ucloud_bundle::{NodeJoinBundle, UserInviteBundle};
use ucloud_core::{
    NodeCapabilities, NodeId, NodeRecord, NodeRole, PolicyConstraints,
    PrincipalKind, PrincipalRecord, Role, WireGuardPeer,
};
use ucloud_manifest::GlobalManifest;
use ucloud_pki::IssuedCertBundle;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthResponse {
    pub status: String,
    pub org_name: String,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorResponse {
    pub error: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateUserRequest {
    pub username: String,
    pub email: Option<String>,
    pub kind: PrincipalKind,
    pub role: Role,
    pub constraints: PolicyConstraints,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct CreateUserResponse {
    pub principal: PrincipalRecord,
    pub invite: UserInviteBundle,
    pub invite_compact: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserEnrollRequest {
    pub enroll_token: String,
    pub csr_pem: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct UserEnrollResponse {
    pub cert: IssuedCertBundle,
    pub manifest: GlobalManifest,
    pub k8s_namespace: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertRenewRequest {
    pub csr_pem: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateNodeRequest {
    pub hostname: String,
    pub role: NodeRole,
    pub endpoint: Option<String>,
    pub keep_breakglass_ssh: bool,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct CreateNodeResponse {
    pub node_id: NodeId,
    pub join_bundle: NodeJoinBundle,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeJoinRequest {
    pub join_token: String,
    pub csr_pem: String,
    pub wireguard_pubkey: String,
    pub endpoint: Option<String>,
    pub pq_encapsulation_key_b64: Option<String>,
    pub capabilities: NodeCapabilities,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct NodeJoinResponse {
    pub node: NodeRecord,
    pub node_cert: IssuedCertBundle,
    pub manifest: GlobalManifest,
    pub wireguard_peers: Vec<WireGuardPeer>,
    pub k3s_server_url: String,
    pub k3s_token: String,
    pub pq_psk_ciphertext_b64: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeHeartbeatRequest {
    pub capabilities: NodeCapabilities,
    pub k3s_ready: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeHeartbeatResponse {
    pub manifest: GlobalManifest,
    pub wireguard_peers: Vec<WireGuardPeer>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssueServiceCertRequest {
    pub common_name: String,
    pub dns_names: Vec<String>,
    pub ip_addrs: Vec<IpAddr>,
    pub csr_pem: String,
    pub ttl_days: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevokeResponse {
    pub revoked: bool,
    pub target: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AcmeDirectory {
    #[serde(rename = "newNonce")]
    pub new_nonce: String,
    #[serde(rename = "newAccount")]
    pub new_account: String,
    #[serde(rename = "newOrder")]
    pub new_order: String,
}

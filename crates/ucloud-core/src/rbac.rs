use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::CoreError;

/// Category of cryptographic principal in Ulti-cloud.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PrincipalKind {
    Human,
    Agent,
    Service,
}

impl fmt::Display for PrincipalKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Human => f.write_str("human"),
            Self::Agent => f.write_str("agent"),
            Self::Service => f.write_str("service"),
        }
    }
}

impl FromStr for PrincipalKind {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "human" => Ok(Self::Human),
            "agent" => Ok(Self::Agent),
            "service" => Ok(Self::Service),
            other => Err(CoreError::InvalidConfig(format!(
                "unknown principal kind `{other}`"
            ))),
        }
    }
}

/// Built-in opinionated RBAC roles.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum Role {
    /// Non-human cluster node identity (`clud`): strictly limited to own
    /// heartbeat, own certificate renewal, and manifest read.
    Node,
    Viewer,
    Developer,
    MaintenanceAgent,
    Operator,
    ClusterAdmin,
    OrgAdmin,
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Node => f.write_str("node"),
            Self::Viewer => f.write_str("viewer"),
            Self::Developer => f.write_str("developer"),
            Self::MaintenanceAgent => f.write_str("maintenance-agent"),
            Self::Operator => f.write_str("operator"),
            Self::ClusterAdmin => f.write_str("cluster-admin"),
            Self::OrgAdmin => f.write_str("org-admin"),
        }
    }
}

impl FromStr for Role {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "node" => Ok(Self::Node),
            "viewer" => Ok(Self::Viewer),
            "developer" => Ok(Self::Developer),
            "maintenance-agent" => Ok(Self::MaintenanceAgent),
            "operator" => Ok(Self::Operator),
            "cluster-admin" => Ok(Self::ClusterAdmin),
            "org-admin" => Ok(Self::OrgAdmin),
            other => Err(CoreError::InvalidConfig(format!(
                "unknown role `{other}`"
            ))),
        }
    }
}

/// Contextual constraints on delegated authority (especially for AI agents).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct PolicyConstraints {
    pub allowed_dns_suffixes: Vec<String>,
    pub max_concurrent_nodes: Option<u16>,
    pub can_modify_permissions: bool,
}

/// Operations guarded by `ucloud-ctl` authorization policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    ReadStatus,
    ReadManifest,
    NodeHeartbeat { node_id: String },
    RenewNodeCert { node_id: String },
    RenewSelfCert,
    ManageOwnWgDevice,
    RevokeWgDevice { owner_username: String },
    RequestKubeconfig,
    ElevateSelf,
    ManageOwnElevationAuth,
    IssueServiceCert { dns_names: Vec<String> },
    RevokeServiceCert { owner_username: String },
    ManageUsers,
    ManageUserQuotas,
    ManageStorage,
    ManageNodes,
    SealClusterSsh,
    ApplyMaintenance { target_node_count: u16 },
    UpgradeCluster,
    UpdateManifestCache,
    EnableHa,
    UpdateGovernance,
}

/// Authenticated caller identity extracted from an mTLS X.509 client cert.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallerIdentity {
    pub username: String,
    pub kind: PrincipalKind,
    pub role: Role,
    pub org_domain: String,
    pub constraints: PolicyConstraints,
    /// Present when authenticated via an active, server-verified
    /// `ElevationLeaseRecord` mTLS certificate.
    pub elevation_lease_id: Option<String>,
}

/// Evaluates whether `caller` is permitted to perform `action`.
///
/// Enforces the core security invariant that delegated principals (especially
/// maintenance agents) cannot amplify authority or issue certificates outside
/// their authorized DNS namespace.
pub fn authorize(
    caller: &CallerIdentity,
    action: &Action,
) -> Result<(), CoreError> {
    match action {
        Action::ReadManifest => Ok(()),
        Action::ReadStatus => {
            require_min_role(caller, Role::Viewer, "read cluster status")
        }
        Action::NodeHeartbeat { node_id } => {
            if (caller.role == Role::Node && caller.username == *node_id)
                || caller.role >= Role::OrgAdmin
            {
                Ok(())
            } else {
                Err(CoreError::Unauthorized(
                    "node may only report its own heartbeat".to_string(),
                ))
            }
        }
        Action::RenewNodeCert { node_id } => {
            if caller.role == Role::Node && caller.username == *node_id {
                Ok(())
            } else {
                Err(CoreError::Unauthorized(
                    "node may only renew its own certificate".to_string(),
                ))
            }
        }
        Action::RenewSelfCert => authorize_self_cert_renewal(caller),
        Action::ManageOwnWgDevice | Action::RequestKubeconfig => {
            if caller.kind == PrincipalKind::Service {
                Err(CoreError::Unauthorized(
                    "service/node identities cannot register workstation \
                     WireGuard devices or request user kubeconfigs"
                        .to_string(),
                ))
            } else {
                Ok(())
            }
        }
        Action::ElevateSelf | Action::ManageOwnElevationAuth => {
            if caller.kind == PrincipalKind::Human {
                Ok(())
            } else {
                Err(CoreError::Unauthorized(
                    "only human principals may enroll or use step-up elevation"
                        .to_string(),
                ))
            }
        }
        Action::RevokeWgDevice { owner_username } => {
            require_owner_or_admin(caller, owner_username, "WireGuard devices")
        }
        Action::IssueServiceCert { dns_names } => {
            authorize_service_cert(caller, dns_names)
        }
        Action::RevokeServiceCert { owner_username } => {
            require_owner_or_admin(caller, owner_username, "certificates")
        }
        Action::ManageUsers => {
            require_human_min_role(caller, Role::OrgAdmin, "manage users")
        }
        Action::ManageUserQuotas => require_human_min_role(
            caller,
            Role::ClusterAdmin,
            "manage user resource quotas",
        ),
        Action::ManageStorage => require_human_min_role(
            caller,
            Role::ClusterAdmin,
            "manage cluster storage pools",
        ),
        Action::ManageNodes => {
            require_min_role(caller, Role::ClusterAdmin, "manage nodes")
        }
        Action::SealClusterSsh => require_human_min_role(
            caller,
            Role::ClusterAdmin,
            "seal or unseal cluster break-glass SSH",
        ),
        Action::ApplyMaintenance { target_node_count } => {
            authorize_maintenance(caller, *target_node_count)
        }
        Action::UpgradeCluster => require_human_min_role(
            caller,
            Role::OrgAdmin,
            "upgrade cluster software",
        ),
        Action::UpdateManifestCache => require_min_role(
            caller,
            Role::ClusterAdmin,
            "update manifest bootstrap cache",
        ),
        Action::EnableHa | Action::UpdateGovernance => require_human_min_role(
            caller,
            Role::OrgAdmin,
            "modify HA or governance policy",
        ),
    }
}

fn require_owner_or_admin(
    caller: &CallerIdentity,
    owner_username: &str,
    resource: &str,
) -> Result<(), CoreError> {
    if caller.role >= Role::ClusterAdmin
        || (caller.kind != PrincipalKind::Service
            && caller.username == owner_username)
    {
        Ok(())
    } else {
        Err(CoreError::Unauthorized(format!(
            "`{}` cannot revoke {resource} owned by `{owner_username}`",
            caller.username
        )))
    }
}

fn authorize_self_cert_renewal(
    caller: &CallerIdentity,
) -> Result<(), CoreError> {
    if caller.role == Role::Node || caller.kind == PrincipalKind::Service {
        Err(CoreError::Unauthorized(
            "node/service identities must use node certificate renewal"
                .to_string(),
        ))
    } else if caller.elevation_lease_id.is_some() {
        Err(CoreError::Unauthorized(
            "ephemeral elevation lease certificates cannot mint standing \
             certificates"
                .to_string(),
        ))
    } else {
        Ok(())
    }
}

fn require_human_min_role(
    caller: &CallerIdentity,
    min: Role,
    verb: &str,
) -> Result<(), CoreError> {
    if caller.kind != PrincipalKind::Human {
        return Err(CoreError::Unauthorized(format!(
            "cannot {verb}: requires human `{min}`"
        )));
    }
    require_min_role(caller, min, verb)
}

fn require_min_role(
    caller: &CallerIdentity,
    min: Role,
    verb: &str,
) -> Result<(), CoreError> {
    if caller.role >= min {
        Ok(())
    } else if min >= Role::ClusterAdmin {
        Err(CoreError::Unauthorized(format!(
            "role `{}` cannot {verb} (requires `{min}`; elevate via `clu sudo`)",
            caller.role
        )))
    } else {
        Err(CoreError::Unauthorized(format!(
            "role `{}` cannot {verb} (requires `{min}`)",
            caller.role
        )))
    }
}

fn authorize_service_cert(
    caller: &CallerIdentity,
    dns_names: &[String],
) -> Result<(), CoreError> {
    if dns_names.is_empty() {
        return Err(CoreError::Unauthorized(
            "service cert requires at least one DNS name".to_string(),
        ));
    }
    if caller.role <= Role::Viewer {
        return Err(CoreError::Unauthorized(format!(
            "role `{}` cannot issue service certificates",
            caller.role
        )));
    }
    if caller.role >= Role::ClusterAdmin {
        return Ok(());
    }

    let user_suffix =
        format!(".{}.svc.{}", caller.username, caller.org_domain);
    for dns in dns_names {
        let in_user_ns = dns.ends_with(&user_suffix)
            && dns.len() > user_suffix.len()
            && !dns.contains('*');
        let in_explicit = caller
            .constraints
            .allowed_dns_suffixes
            .iter()
            .any(|s| dns.ends_with(s));
        if !in_user_ns && !in_explicit {
            return Err(CoreError::Unauthorized(format!(
                "`{}` may only issue certs under `*{user_suffix}` \
                 (rejected `{dns}`)",
                caller.username
            )));
        }
    }
    Ok(())
}

fn authorize_maintenance(
    caller: &CallerIdentity,
    target_node_count: u16,
) -> Result<(), CoreError> {
    if caller.role >= Role::Operator {
        return Ok(());
    }
    if caller.role == Role::MaintenanceAgent {
        let limit = caller.constraints.max_concurrent_nodes.unwrap_or(1);
        if target_node_count <= limit {
            return Ok(());
        }
        return Err(CoreError::Unauthorized(format!(
            "maintenance agent constrained to {limit} node(s) at a time \
             (requested {target_node_count})"
        )));
    }
    Err(CoreError::Unauthorized(format!(
        "role `{}` cannot execute maintenance operations (elevate via `clu sudo`)",
        caller.role
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caller(
        username: &str,
        kind: PrincipalKind,
        role: Role,
    ) -> CallerIdentity {
        CallerIdentity {
            username: username.to_string(),
            kind,
            role,
            org_domain: "acme.ucloud".to_string(),
            constraints: PolicyConstraints::default(),
            elevation_lease_id: None,
        }
    }

    #[test]
    fn developer_is_scoped_to_own_service_namespace() {
        let alice = caller("alice", PrincipalKind::Human, Role::Developer);
        let ok_action = Action::IssueServiceCert {
            dns_names: vec!["api.alice.svc.acme.ucloud".to_string()],
        };
        assert!(authorize(&alice, &ok_action).is_ok());

        let cross_user = Action::IssueServiceCert {
            dns_names: vec!["api.bob.svc.acme.ucloud".to_string()],
        };
        assert!(authorize(&alice, &cross_user).is_err());

        let wildcard = Action::IssueServiceCert {
            dns_names: vec!["*.alice.svc.acme.ucloud".to_string()],
        };
        assert!(authorize(&alice, &wildcard).is_err());
    }

    #[test]
    fn maintenance_agent_respects_concurrency_and_cannot_escalate() {
        let bot =
            caller("patch-bot", PrincipalKind::Agent, Role::MaintenanceAgent);
        assert!(authorize(
            &bot,
            &Action::ApplyMaintenance {
                target_node_count: 1
            }
        )
        .is_ok());
        assert!(authorize(
            &bot,
            &Action::ApplyMaintenance {
                target_node_count: 2
            }
        )
        .is_err());
        assert!(authorize(&bot, &Action::ManageUsers).is_err());
        assert!(authorize(&bot, &Action::UpdateGovernance).is_err());
    }

    #[test]
    fn agent_org_admin_cannot_modify_human_governance() {
        let agent_admin =
            caller("ai-root", PrincipalKind::Agent, Role::OrgAdmin);
        assert!(authorize(&agent_admin, &Action::UpdateGovernance).is_err());

        let human_admin =
            caller("alice", PrincipalKind::Human, Role::OrgAdmin);
        assert!(authorize(&human_admin, &Action::UpdateGovernance).is_ok());
        assert!(authorize(&human_admin, &Action::ManageStorage).is_ok());
        assert!(authorize(&agent_admin, &Action::ManageStorage).is_err());
        let dev = caller("alice", PrincipalKind::Human, Role::Developer);
        assert!(authorize(&dev, &Action::ManageStorage).is_err());
    }
}

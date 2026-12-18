use std::path::Path;
use std::process::Stdio;

use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tracing::{info, warn};
use ucloud_core::{PrincipalRecord, Role, UserQuotaDefaults};

/// Reconciles a per-user Kubernetes namespace, Pod Security baseline labels,
/// ResourceQuota, and X.509-bound RoleBinding inside k3s.
pub async fn reconcile_user_namespace(
    kubeconfig: Option<&Path>,
    principal: &PrincipalRecord,
    quotas: &UserQuotaDefaults,
) {
    let Some(kc_path) = kubeconfig else {
        return;
    };
    if !kc_path.exists() {
        return;
    }

    let manifest = render_user_k8s_yaml(principal, quotas);
    let result = apply_yaml(kc_path, &manifest).await;
    match result {
        Ok(()) => info!(
            user = %principal.username,
            namespace = %principal.k8s_namespace,
            "reconciled Kubernetes namespace and quota"
        ),
        Err(err) => warn!(
            user = %principal.username,
            error = %err,
            "failed to reconcile Kubernetes namespace (k3s may still be starting)"
        ),
    }
}

fn kubectl_bin() -> &'static str {
    if Path::new("/usr/local/bin/kubectl").exists() {
        "/usr/local/bin/kubectl"
    } else {
        "kubectl"
    }
}

/// Checks whether the local k3s API server is responding and whether
/// `cert-manager` has a ready deployment.
pub async fn probe_k8s_health(kubeconfig: Option<&Path>) -> (bool, bool) {
    let Some(kc_path) = kubeconfig else {
        return (false, false);
    };
    if !kc_path.exists() {
        return (false, false);
    }

    let bin = kubectl_bin();
    let k3s_ok = Command::new(bin)
        .env("KUBECONFIG", kc_path)
        .args(["get", "nodes", "--request-timeout=3s"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .is_ok_and(|s| s.success());

    if !k3s_ok {
        return (false, false);
    }

    let cm_ok = Command::new(bin)
        .env("KUBECONFIG", kc_path)
        .args([
            "-n",
            "cert-manager",
            "get",
            "deployment",
            "cert-manager",
            "-o",
            "jsonpath={.status.readyReplicas}",
            "--request-timeout=3s",
        ])
        .output()
        .await
        .is_ok_and(|out| {
            out.status.success()
                && String::from_utf8_lossy(&out.stdout)
                    .trim()
                    .parse::<u32>()
                    .unwrap_or(0)
                    >= 1
        });

    (k3s_ok, cm_ok)
}

pub fn render_user_k8s_yaml(
    principal: &PrincipalRecord,
    quotas: &UserQuotaDefaults,
) -> String {
    let ns = &principal.k8s_namespace;
    let user = &principal.username;
    let cluster_role = match principal.role {
        Role::OrgAdmin | Role::ClusterAdmin => "admin",
        Role::Operator | Role::Developer | Role::MaintenanceAgent => "edit",
        Role::Viewer => "view",
    };

    format!(
        concat!(
            "apiVersion: v1\n",
            "kind: Namespace\n",
            "metadata:\n",
            "  name: {ns}\n",
            "  labels:\n",
            "    ucloud.io/owner: {user}\n",
            "    pod-security.kubernetes.io/enforce: baseline\n",
            "    pod-security.kubernetes.io/warn: restricted\n",
            "---\n",
            "apiVersion: v1\n",
            "kind: ResourceQuota\n",
            "metadata:\n",
            "  name: ucloud-default-quota\n",
            "  namespace: {ns}\n",
            "spec:\n",
            "  hard:\n",
            "    requests.cpu: \"{cpu_req}\"\n",
            "    limits.cpu: \"{cpu_lim}\"\n",
            "    requests.memory: \"{mem_req}\"\n",
            "    limits.memory: \"{mem_lim}\"\n",
            "    pods: \"{pods}\"\n",
            "---\n",
            "apiVersion: rbac.authorization.k8s.io/v1\n",
            "kind: RoleBinding\n",
            "metadata:\n",
            "  name: ucloud-owner\n",
            "  namespace: {ns}\n",
            "subjects:\n",
            "  - kind: User\n",
            "    name: {user}\n",
            "    apiGroup: rbac.authorization.k8s.io\n",
            "roleRef:\n",
            "  kind: ClusterRole\n",
            "  name: {cluster_role}\n",
            "  apiGroup: rbac.authorization.k8s.io\n",
        ),
        ns = ns,
        user = user,
        cluster_role = cluster_role,
        cpu_req = quotas.cpu_requests,
        cpu_lim = quotas.cpu_limits,
        mem_req = quotas.memory_requests,
        mem_lim = quotas.memory_limits,
        pods = quotas.max_pods,
    )
}

async fn apply_yaml(kubeconfig: &Path, yaml: &str) -> Result<(), String> {
    let mut child = Command::new(kubectl_bin())
        .env("KUBECONFIG", kubeconfig)
        .args(["apply", "-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(yaml.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
    }
    let output = child.wait_with_output().await.map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use ucloud_core::{PolicyConstraints, PrincipalId, PrincipalKind};

    use super::*;

    #[test]
    fn renders_indented_user_namespace_yaml() {
        let principal = PrincipalRecord {
            principal_id: PrincipalId::new(),
            username: "bob".to_string(),
            email: None,
            kind: PrincipalKind::Human,
            role: Role::Developer,
            k8s_namespace: "u-bob".to_string(),
            constraints: PolicyConstraints::default(),
            revoked: false,
            created_at: Utc::now(),
            revoked_at: None,
        };
        let yaml =
            render_user_k8s_yaml(&principal, &UserQuotaDefaults::default());
        assert!(yaml.contains("metadata:\n  name: u-bob\n"));
        assert!(yaml.contains("spec:\n  hard:\n    requests.cpu:"));
        assert!(yaml.contains("subjects:\n  - kind: User\n    name: bob\n"));
    }
}

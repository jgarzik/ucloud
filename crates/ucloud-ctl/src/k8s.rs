use std::fmt::Write as _;
use std::path::Path;
use std::process::Stdio;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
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

/// Issues a short-lived bound ServiceAccount token inside `k3s` for `principal`.
///
/// Reconciles the user's namespace, ServiceAccount, and RBAC bindings first so
/// founding admins and newly enrolled users work out of the box.
pub async fn issue_user_kubeconfig_token(
    kubeconfig: Option<&Path>,
    principal: &PrincipalRecord,
    quotas: &UserQuotaDefaults,
    ttl_secs: u64,
) -> Result<String, String> {
    let kc_path = kubeconfig.filter(|p| p.exists()).ok_or_else(|| {
        "k3s kubeconfig not available on this controller".to_string()
    })?;

    let manifest = render_user_k8s_yaml(principal, quotas);
    apply_yaml(kc_path, &manifest).await?;

    let output = Command::new(kubectl_bin())
        .env("KUBECONFIG", kc_path)
        .args([
            "-n",
            &principal.k8s_namespace,
            "create",
            "token",
            "ucloud-user",
            &format!("--duration={ttl_secs}s"),
        ])
        .output()
        .await
        .map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr)
            .trim()
            .to_string());
    }
    let token = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if token.is_empty() {
        return Err("kubectl create token returned empty token".to_string());
    }
    Ok(token)
}

/// Immediately invalidates all issued `kubeconfig` tokens for `principal` by
/// deleting their `ServiceAccount` (and any admin `ClusterRoleBinding`).
pub async fn revoke_user_k8s_access(
    kubeconfig: Option<&Path>,
    principal: &PrincipalRecord,
) -> Result<(), String> {
    let Some(kc_path) = kubeconfig.filter(|p| p.exists()) else {
        return Ok(());
    };
    let bin = kubectl_bin();
    let sa_out = Command::new(bin)
        .env("KUBECONFIG", kc_path)
        .args([
            "-n",
            &principal.k8s_namespace,
            "delete",
            "serviceaccount",
            "ucloud-user",
            "--ignore-not-found",
            "--request-timeout=15s",
        ])
        .output()
        .await
        .map_err(|e| e.to_string())?;
    if !sa_out.status.success() {
        return Err(format!(
            "failed deleting ServiceAccount ucloud-user in {}: {}",
            principal.k8s_namespace,
            String::from_utf8_lossy(&sa_out.stderr).trim()
        ));
    }
    let crb_out = Command::new(bin)
        .env("KUBECONFIG", kc_path)
        .args([
            "delete",
            "clusterrolebinding",
            &format!("ucloud-admin-{}", principal.username),
            "--ignore-not-found",
            "--request-timeout=15s",
        ])
        .output()
        .await
        .map_err(|e| e.to_string())?;
    if !crb_out.status.success() {
        return Err(format!(
            "failed deleting ClusterRoleBinding for {}: {}",
            principal.username,
            String::from_utf8_lossy(&crb_out.stderr).trim()
        ));
    }
    Ok(())
}

/// Marks a Kubernetes node unschedulable prior to coordinated maintenance.
pub async fn cordon_k8s_node(
    kubeconfig: Option<&Path>,
    hostname: &str,
) -> Result<(), String> {
    let Some(kc_path) = kubeconfig.filter(|p| p.exists()) else {
        return Ok(());
    };
    let out = Command::new(kubectl_bin())
        .env("KUBECONFIG", kc_path)
        .args(["cordon", hostname, "--request-timeout=15s"])
        .output()
        .await
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(())
}

/// Drains evictable workloads off `hostname` while honoring PodDisruptionBudgets
/// unless `force` is set by an explicit admin override.
pub async fn drain_k8s_node(
    kubeconfig: Option<&Path>,
    hostname: &str,
    force: bool,
    timeout_secs: u64,
) -> Result<(), String> {
    let Some(kc_path) = kubeconfig.filter(|p| p.exists()) else {
        return Ok(());
    };
    let timeout_arg = format!("--timeout={timeout_secs}s");
    let mut args = vec![
        "drain",
        hostname,
        "--ignore-daemonsets",
        "--delete-emptydir-data",
        &timeout_arg,
    ];
    if force {
        args.push("--force");
        args.push("--disable-eviction");
    }
    let out = Command::new(kubectl_bin())
        .env("KUBECONFIG", kc_path)
        .args(&args)
        .output()
        .await
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(())
}

/// Marks a Kubernetes node schedulable again after post-reboot health recovery.
pub async fn uncordon_k8s_node(
    kubeconfig: Option<&Path>,
    hostname: &str,
) -> Result<(), String> {
    let Some(kc_path) = kubeconfig.filter(|p| p.exists()) else {
        return Ok(());
    };
    let out = Command::new(kubectl_bin())
        .env("KUBECONFIG", kc_path)
        .args(["uncordon", hostname, "--request-timeout=15s"])
        .output()
        .await
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(())
}

/// Reconciles the HA `Service/ucloud-ctl-acme` and `Endpoints/ucloud-ctl-acme`
/// inside the `cert-manager` namespace to point to all active controllers.
pub async fn reconcile_acme_service_endpoints(
    kubeconfig: Option<&Path>,
    controller_ips: &[std::net::Ipv4Addr],
    api_port: u16,
) {
    let Some(kc_path) = kubeconfig.filter(|p| p.exists()) else {
        return;
    };
    if controller_ips.is_empty() {
        return;
    }
    let mut addrs = String::new();
    for ip in controller_ips {
        let _ = writeln!(addrs, "      - ip: {ip}");
    }
    let yaml = format!(
        "apiVersion: v1\n\
         kind: Service\n\
         metadata:\n\
         \x20 name: ucloud-ctl-acme\n\
         \x20 namespace: cert-manager\n\
         spec:\n\
         \x20 ports:\n\
         \x20   - name: https\n\
         \x20     port: {api_port}\n\
         \x20     targetPort: {api_port}\n\
         \x20     protocol: TCP\n\
         ---\n\
         apiVersion: v1\n\
         kind: Endpoints\n\
         metadata:\n\
         \x20 name: ucloud-ctl-acme\n\
         \x20 namespace: cert-manager\n\
         subsets:\n\
         \x20 - addresses:\n\
         {addrs}\
         \x20   ports:\n\
         \x20     - name: https\n\
         \x20       port: {api_port}\n\
         \x20       protocol: TCP\n"
    );
    if let Err(err) = apply_yaml(kc_path, &yaml).await {
        warn!(error = %err, "failed to reconcile ucloud-ctl-acme Endpoints");
    }
}

/// Removes a revoked node object from Kubernetes (`kubectl delete node`).
pub async fn delete_k8s_node(
    kubeconfig: Option<&Path>,
    hostname: &str,
) -> Result<(), String> {
    let Some(kc_path) = kubeconfig.filter(|p| p.exists()) else {
        return Ok(());
    };
    let out = Command::new(kubectl_bin())
        .env("KUBECONFIG", kc_path)
        .args([
            "delete",
            "node",
            hostname,
            "--ignore-not-found",
            "--request-timeout=15s",
        ])
        .output()
        .await
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(())
}

/// Renders a standalone `kubeconfig` YAML pinned to the organization's Root CA.
pub fn render_kubeconfig_yaml(
    org_name: &str,
    username: &str,
    namespace: &str,
    server_url: &str,
    root_ca_pem: &str,
    bearer_token: &str,
) -> String {
    let ca_b64 = B64.encode(root_ca_pem.as_bytes());
    let ctx_name = format!("ucloud-{org_name}");
    let scoped_user = format!("{username}@{ctx_name}");
    format!(
        concat!(
            "apiVersion: v1\n",
            "kind: Config\n",
            "clusters:\n",
            "  - name: {ctx_name}\n",
            "    cluster:\n",
            "      server: {server_url}\n",
            "      certificate-authority-data: {ca_b64}\n",
            "contexts:\n",
            "  - name: {ctx_name}\n",
            "    context:\n",
            "      cluster: {ctx_name}\n",
            "      namespace: {namespace}\n",
            "      user: {scoped_user}\n",
            "current-context: {ctx_name}\n",
            "users:\n",
            "  - name: {scoped_user}\n",
            "    user:\n",
            "      token: {bearer_token}\n",
        ),
        ctx_name = ctx_name,
        scoped_user = scoped_user,
        server_url = server_url,
        ca_b64 = ca_b64,
        namespace = namespace,
        bearer_token = bearer_token,
    )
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
        Role::Viewer | Role::Node => "view",
    };

    let mut yaml = format!(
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
            "kind: ServiceAccount\n",
            "metadata:\n",
            "  name: ucloud-user\n",
            "  namespace: {ns}\n",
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
            "apiVersion: v1\n",
            "kind: LimitRange\n",
            "metadata:\n",
            "  name: ucloud-default-limits\n",
            "  namespace: {ns}\n",
            "spec:\n",
            "  limits:\n",
            "    - type: Container\n",
            "      defaultRequest:\n",
            "        cpu: \"100m\"\n",
            "        memory: \"128Mi\"\n",
            "      default:\n",
            "        cpu: \"500m\"\n",
            "        memory: \"512Mi\"\n",
            "---\n",
            "apiVersion: rbac.authorization.k8s.io/v1\n",
            "kind: RoleBinding\n",
            "metadata:\n",
            "  name: ucloud-owner\n",
            "  namespace: {ns}\n",
            "subjects:\n",
            "  - kind: ServiceAccount\n",
            "    name: ucloud-user\n",
            "    namespace: {ns}\n",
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
    );

    if matches!(principal.role, Role::OrgAdmin | Role::ClusterAdmin) {
        let _ = write!(
            yaml,
            concat!(
                "---\n",
                "apiVersion: rbac.authorization.k8s.io/v1\n",
                "kind: ClusterRoleBinding\n",
                "metadata:\n",
                "  name: ucloud-admin-{user}\n",
                "subjects:\n",
                "  - kind: ServiceAccount\n",
                "    name: ucloud-user\n",
                "    namespace: {ns}\n",
                "roleRef:\n",
                "  kind: ClusterRole\n",
                "  name: cluster-admin\n",
                "  apiGroup: rbac.authorization.k8s.io\n",
            ),
            user = user,
            ns = ns,
        );
    }
    yaml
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
        assert!(yaml.contains(
            "kind: ServiceAccount\nmetadata:\n  name: ucloud-user\n"
        ));
        assert!(yaml.contains("spec:\n  hard:\n    requests.cpu:"));
        assert!(yaml.contains(
            "subjects:\n  - kind: ServiceAccount\n    name: ucloud-user\n"
        ));
        assert!(!yaml.contains("kind: User"));
        assert!(!yaml.contains("kind: ClusterRoleBinding"));

        let mut admin = principal;
        admin.username = "alice".to_string();
        admin.k8s_namespace = "u-alice".to_string();
        admin.role = Role::OrgAdmin;
        let admin_yaml =
            render_user_k8s_yaml(&admin, &UserQuotaDefaults::default());
        assert!(admin_yaml.contains("kind: ClusterRoleBinding\n"));
        assert!(admin_yaml.contains("  name: ucloud-admin-alice\n"));
        assert!(admin_yaml.contains("kind: LimitRange\n"));
        assert!(admin_yaml.contains("  name: ucloud-default-limits\n"));
    }

    #[test]
    fn renders_indented_kubeconfig_yaml() {
        let kc = render_kubeconfig_yaml(
            "acme",
            "bob",
            "u-bob",
            "https://10.90.0.1:6443",
            "-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----\n",
            "eyJhbGciOi...",
        );
        assert!(kc.contains("clusters:\n  - name: ucloud-acme\n"));
        assert!(kc.contains("      server: https://10.90.0.1:6443\n"));
        assert!(kc.contains("      namespace: u-bob\n"));
        assert!(kc.contains("      user: bob@ucloud-acme\n"));
        assert!(kc.contains("users:\n  - name: bob@ucloud-acme\n"));
        assert!(kc.contains("      token: eyJhbGciOi...\n"));
    }
}

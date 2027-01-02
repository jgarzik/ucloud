use std::fmt::Write as _;
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tracing::{info, warn};
pub use ucloud_core::platform_bom::{
    parse_k3s_node_version, parse_k8s_major_minor, parse_semver_triple,
    platform_bom,
};
use ucloud_core::{
    parse_k8s_cpu_millis, parse_k8s_memory_bytes, DiskMediaType,
    NodeCapabilities, PrincipalRecord, Role, UserQuotaDefaults,
};

/// Reconciles a per-user Kubernetes namespace, Pod Security baseline labels,
/// ResourceQuota, and X.509-bound RoleBinding inside k3s.
///
/// Returns `Ok(())` when k3s is not attached or reconciliation succeeded, and
/// `Err(reason)` when applying or deleting the quota failed so callers can
/// surface status and schedule background retry.
pub async fn reconcile_user_namespace(
    kubeconfig: Option<&Path>,
    principal: &PrincipalRecord,
    quotas: &UserQuotaDefaults,
) -> Result<(), String> {
    let Some(kc_path) = kubeconfig else {
        return Ok(());
    };
    if !kc_path.exists() {
        return Ok(());
    }

    let manifest = render_user_k8s_yaml(principal, quotas);
    if let Err(err) = apply_yaml(kc_path, &manifest).await {
        warn!(
            user = %principal.username,
            error = %err,
            "failed to reconcile Kubernetes namespace (k3s may still be starting)"
        );
        return Err(err);
    }
    if quotas.is_unlimited() {
        if let Err(err) =
            delete_user_resource_quota(kc_path, &principal.k8s_namespace).await
        {
            warn!(
                user = %principal.username,
                error = %err,
                "failed to remove stale ResourceQuota for unlimited user"
            );
            return Err(err);
        }
    }
    cleanup_legacy_standing_admin_binding(kc_path, &principal.username).await;
    info!(
        user = %principal.username,
        namespace = %principal.k8s_namespace,
        "reconciled Kubernetes namespace and quota"
    );
    Ok(())
}

pub(crate) fn kubectl_bin() -> &'static str {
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

/// Pinned upstream `cert-manager` version from the embedded Platform BOM.
#[must_use]
pub fn cert_manager_version() -> &'static str {
    platform_bom().cert_manager.version.as_str()
}

/// Minimum Kubernetes minor version required by [`cert_manager_version`].
#[must_use]
pub fn cert_manager_min_k8s_minor() -> u32 {
    platform_bom().cert_manager.min_k8s_minor
}

/// Extracts a semver triple from a container image reference such as
/// `quay.io/jetstack/cert-manager-controller:v1.17.1` (with or without digest).
#[must_use]
pub fn parse_image_semver(image: &str) -> Option<(u32, u32, u32)> {
    let without_digest = image.trim().split('@').next()?;
    let tag = without_digest.rsplit_once(':')?.1;
    parse_semver_triple(tag)
}

/// Returns `true` when the cluster's Kubernetes version satisfies
/// [`CERT_MANAGER_MIN_K8S_MINOR`] and the installed `cert-manager` is older
/// than `target_version`.
#[must_use]
pub fn should_upgrade_cert_manager(
    k8s_ver: (u32, u32),
    installed_ver: (u32, u32, u32),
    target_version: &str,
) -> bool {
    let Some(target) = parse_semver_triple(target_version) else {
        return false;
    };
    (k8s_ver.0 > 1
        || (k8s_ver.0 == 1 && k8s_ver.1 >= cert_manager_min_k8s_minor()))
        && installed_ver < target
}

/// Renders the strategic merge patch injecting our Org Root CA bundle into the
/// `cert-manager` controller pod (`SSL_CERT_FILE`).
#[must_use]
pub fn render_cert_manager_ca_patch() -> String {
    serde_json::json!({
        "spec": {
            "template": {
                "spec": {
                    "volumes": [{
                        "name": "ucloud-root-ca",
                        "configMap": { "name": "ucloud-root-ca" }
                    }],
                    "containers": [{
                        "name": "cert-manager-controller",
                        "env": [{
                            "name": "SSL_CERT_FILE",
                            "value": "/etc/ssl/ucloud/root-ca.crt"
                        }],
                        "volumeMounts": [{
                            "name": "ucloud-root-ca",
                            "mountPath": "/etc/ssl/ucloud",
                            "readOnly": true
                        }]
                    }]
                }
            }
        }
    })
    .to_string()
}

fn classify_cert_manager_probe_output(
    status_ok: bool,
    stdout: &str,
    stderr: &str,
) -> Result<Option<(u32, u32, u32)>, String> {
    if !status_ok {
        let lower = stderr.to_ascii_lowercase();
        if lower.contains("notfound") || lower.contains("not found") {
            return Ok(None);
        }
        return Err(format!(
            "kubectl cert-manager probe failed: {}",
            stderr.trim()
        ));
    }
    parse_image_semver(stdout).map(Some).ok_or_else(|| {
        format!(
            "unable to parse cert-manager image version from `{}`",
            stdout.trim()
        )
    })
}

/// Probes the installed `cert-manager` deployment image version in the
/// `cert-manager` namespace, distinguishing `NotFound` (`Ok(None)`) from
/// transient `kubectl`/API/parse errors (`Err(...)`).
pub async fn probe_cert_manager_version_checked(
    kubeconfig: Option<&Path>,
) -> Result<Option<(u32, u32, u32)>, String> {
    let Some(kc_path) = kubeconfig.filter(|p| p.exists()) else {
        return Ok(None);
    };
    let out = Command::new(kubectl_bin())
        .env("KUBECONFIG", kc_path)
        .args([
            "-n",
            "cert-manager",
            "get",
            "deployment",
            "cert-manager",
            "-o",
            "jsonpath={.spec.template.spec.containers[0].image}",
            "--request-timeout=5s",
        ])
        .output()
        .await
        .map_err(|e| format!("running kubectl cert-manager probe: {e}"))?;
    classify_cert_manager_probe_output(
        out.status.success(),
        &String::from_utf8_lossy(&out.stdout),
        &String::from_utf8_lossy(&out.stderr),
    )
}

/// Best-effort read-only probe of the installed `cert-manager` version for
/// status/BOM display. Gate and reconciler code must use
/// [`probe_cert_manager_version_checked`] so transient failures never open
/// convergence gates.
pub async fn probe_cert_manager_version(
    kubeconfig: Option<&Path>,
) -> Option<(u32, u32, u32)> {
    probe_cert_manager_version_checked(kubeconfig)
        .await
        .ok()
        .flatten()
}

async fn cert_manager_has_org_ca_patch(kc_path: &Path) -> bool {
    let Ok(out) = Command::new(kubectl_bin())
        .env("KUBECONFIG", kc_path)
        .args([
            "-n",
            "cert-manager",
            "get",
            "deployment",
            "cert-manager",
            "-o",
            "jsonpath={.spec.template.spec.containers[0].env[*].name}",
            "--request-timeout=5s",
        ])
        .output()
        .await
    else {
        return false;
    };
    out.status.success()
        && String::from_utf8_lossy(&out.stdout)
            .split_whitespace()
            .any(|name| name == "SSL_CERT_FILE")
}

async fn cert_manager_deployments_ready(kc_path: &Path) -> bool {
    for deploy in [
        "cert-manager",
        "cert-manager-cainjector",
        "cert-manager-webhook",
    ] {
        let Ok(out) = Command::new(kubectl_bin())
            .env("KUBECONFIG", kc_path)
            .args([
                "-n",
                "cert-manager",
                "get",
                "deployment",
                deploy,
                "-o",
                "json",
                "--request-timeout=5s",
            ])
            .output()
            .await
        else {
            return false;
        };
        if !out.status.success() {
            return false;
        }
        let Ok(val) = serde_json::from_slice::<serde_json::Value>(&out.stdout)
        else {
            return false;
        };
        let desired = val
            .pointer("/spec/replicas")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(1);
        let ready = val
            .pointer("/status/readyReplicas")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(0);
        let updated = val
            .pointer("/status/updatedReplicas")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(0);
        let gen = val
            .pointer("/metadata/generation")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(0);
        let obs = val
            .pointer("/status/observedGeneration")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(-1);
        if gen == 0 || obs != gen || updated < desired || ready < desired {
            return false;
        }
    }
    true
}

/// Checks whether `cert-manager` is converged for the current Kubernetes
/// version (returns `Ok(())` if not installed, or if k8s `< min_minor` and
/// ready, or if installed `>= target`, CA patch present, and all 3
/// deployments are fully rolled out). Returns `Err(reason)` while waiting.
pub async fn check_cert_manager_converged(
    kubeconfig: Option<&Path>,
    k8s_ver: (u32, u32),
) -> Result<(), String> {
    let Some(kc_path) = kubeconfig.filter(|p| p.exists()) else {
        return Ok(());
    };
    let Some(installed) =
        probe_cert_manager_version_checked(Some(kc_path)).await?
    else {
        return Ok(());
    };
    let target_ver = cert_manager_version();
    if should_upgrade_cert_manager(k8s_ver, installed, target_ver) {
        return Err(format!(
            "cert-manager v{}.{}.{} -> {target_ver} upgrade pending",
            installed.0, installed.1, installed.2
        ));
    }
    if !cert_manager_has_org_ca_patch(kc_path).await {
        return Err(
            "cert-manager missing SSL_CERT_FILE Org Root CA patch".to_string()
        );
    }
    if !cert_manager_deployments_ready(kc_path).await {
        return Err("cert-manager deployments still rolling out".to_string());
    }
    Ok(())
}

pub(crate) async fn wait_cert_manager_rollout(
    kc_path: &Path,
) -> Result<(), String> {
    for deploy in [
        "deployment/cert-manager",
        "deployment/cert-manager-cainjector",
        "deployment/cert-manager-webhook",
    ] {
        run_kubectl(
            kc_path,
            &[
                "-n",
                "cert-manager",
                "rollout",
                "status",
                deploy,
                "--timeout=180s",
            ],
        )
        .await?;
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CertManagerReconcileAction {
    RepairCaPatchAndMarkDone,
    VerifyRolloutAndMarkDone,
    UpgradeToTarget,
    RepairCaPatchOnly,
    HoldForK8sUpgrade,
}

fn cert_manager_reconcile_action(
    k8s_ver: Option<(u32, u32)>,
    installed: (u32, u32, u32),
    target_ver: &str,
    has_ca_patch: bool,
) -> CertManagerReconcileAction {
    let Some(target) = parse_semver_triple(target_ver) else {
        return CertManagerReconcileAction::HoldForK8sUpgrade;
    };
    if installed >= target {
        return if has_ca_patch {
            CertManagerReconcileAction::VerifyRolloutAndMarkDone
        } else {
            CertManagerReconcileAction::RepairCaPatchAndMarkDone
        };
    }
    if k8s_ver.is_some_and(|kv| {
        should_upgrade_cert_manager(kv, installed, target_ver)
    }) {
        return CertManagerReconcileAction::UpgradeToTarget;
    }
    if !has_ca_patch {
        return CertManagerReconcileAction::RepairCaPatchOnly;
    }
    CertManagerReconcileAction::HoldForK8sUpgrade
}

/// Day-2 k8s-version-gated `cert-manager` reconciler.
///
/// Upgrades an existing `cert-manager` installation to [`CERT_MANAGER_VERSION`]
/// only once the live Kubernetes API server has reached at least `v1.34`,
/// re-applying the `ucloud-root-ca` ConfigMap and `SSL_CERT_FILE` deployment
/// patch afterward (and repairing a missing CA patch at any Kubernetes version
/// so pre-1.34 clusters never wedge at the add-on convergence gate).
pub async fn reconcile_cert_manager(
    kubeconfig: Option<&Path>,
    ca_bundle_pem: &str,
) -> Result<Option<String>, String> {
    let Some(kc_path) = kubeconfig.filter(|p| p.exists()) else {
        return Ok(None);
    };
    let Some(installed) =
        probe_cert_manager_version_checked(Some(kc_path)).await?
    else {
        return Ok(None);
    };
    let target_ver = cert_manager_version();
    let k8s_ver = probe_k8s_server_version(Some(kc_path)).await;
    let has_ca_patch = cert_manager_has_org_ca_patch(kc_path).await;

    match cert_manager_reconcile_action(
        k8s_ver,
        installed,
        target_ver,
        has_ca_patch,
    ) {
        CertManagerReconcileAction::RepairCaPatchAndMarkDone => {
            apply_cert_manager_org_ca(kc_path, ca_bundle_pem).await?;
            wait_cert_manager_rollout(kc_path).await?;
            Ok(Some(target_ver.to_string()))
        }
        CertManagerReconcileAction::VerifyRolloutAndMarkDone => {
            wait_cert_manager_rollout(kc_path).await?;
            Ok(Some(target_ver.to_string()))
        }
        CertManagerReconcileAction::RepairCaPatchOnly => {
            info!(
                installed = format!(
                    "v{}.{}.{}",
                    installed.0, installed.1, installed.2
                ),
                "repairing missing cert-manager SSL_CERT_FILE Org Root CA patch"
            );
            apply_cert_manager_org_ca(kc_path, ca_bundle_pem).await?;
            wait_cert_manager_rollout(kc_path).await?;
            Ok(None)
        }
        CertManagerReconcileAction::HoldForK8sUpgrade => Ok(None),
        CertManagerReconcileAction::UpgradeToTarget => {
            let kv = k8s_ver.unwrap_or((0, 0));
            info!(
                from = format!(
                    "v{}.{}.{}",
                    installed.0, installed.1, installed.2
                ),
                to = target_ver,
                k8s = format!("v{}.{}", kv.0, kv.1),
                "upgrading cert-manager to pinned release"
            );
            let manifest_url = format!(
                "https://github.com/cert-manager/cert-manager/releases/\
                 download/{target_ver}/cert-manager.yaml"
            );
            run_kubectl(kc_path, &["apply", "-f", &manifest_url]).await?;
            apply_cert_manager_org_ca(kc_path, ca_bundle_pem).await?;
            wait_cert_manager_rollout(kc_path).await?;
            info!(version = target_ver, "cert-manager upgrade complete");
            Ok(Some(target_ver.to_string()))
        }
    }
}

pub(crate) async fn apply_cert_manager_org_ca(
    kc_path: &Path,
    ca_bundle_pem: &str,
) -> Result<(), String> {
    let mut combined =
        std::fs::read_to_string("/etc/ssl/certs/ca-certificates.crt")
            .unwrap_or_default();
    if !combined.is_empty() && !combined.ends_with('\n') {
        combined.push('\n');
    }
    combined.push_str(ca_bundle_pem);

    let cm = serde_json::json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {
            "name": "ucloud-root-ca",
            "namespace": "cert-manager"
        },
        "data": {
            "root-ca.crt": combined
        }
    });
    apply_yaml(kc_path, &cm.to_string()).await?;
    let patch = render_cert_manager_ca_patch();
    run_kubectl(
        kc_path,
        &[
            "-n",
            "cert-manager",
            "patch",
            "deployment",
            "cert-manager",
            "--type=strategic",
            "-p",
            &patch,
        ],
    )
    .await
}

async fn run_kubectl(kc_path: &Path, args: &[&str]) -> Result<(), String> {
    let out = Command::new(kubectl_bin())
        .env("KUBECONFIG", kc_path)
        .args(args)
        .output()
        .await
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(())
}

/// Probes the live k3s API server version (`kubectl version -o json`) and
/// returns `(major, minor)` when reachable.
pub async fn probe_k8s_server_version(
    kubeconfig: Option<&Path>,
) -> Option<(u32, u32)> {
    let kc_path = kubeconfig.filter(|p| p.exists())?;
    let out = Command::new(kubectl_bin())
        .env("KUBECONFIG", kc_path)
        .args(["version", "-o", "json", "--request-timeout=5s"])
        .output()
        .await
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let val: serde_json::Value = serde_json::from_slice(&out.stdout).ok()?;
    let sv = val.get("serverVersion")?;
    if let Some(git_ver) = sv.get("gitVersion").and_then(|v| v.as_str()) {
        if let Some(parsed) = parse_k8s_major_minor(git_ver) {
            return Some(parsed);
        }
    }
    let major = sv
        .get("major")
        .and_then(|v| v.as_str())?
        .trim_end_matches('+')
        .parse::<u32>()
        .ok()?;
    let minor = sv
        .get("minor")
        .and_then(|v| v.as_str())?
        .trim_end_matches('+')
        .parse::<u32>()
        .ok()?;
    Some((major, minor))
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
    if quotas.is_unlimited() {
        let _ = delete_user_resource_quota(kc_path, &principal.k8s_namespace)
            .await;
    }
    cleanup_legacy_standing_admin_binding(kc_path, &principal.username).await;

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

/// Derives a valid Kubernetes RFC 1123 resource name for an ephemeral
/// elevation lease `ServiceAccount` and `ClusterRoleBinding`.
pub fn elevated_lease_k8s_name(lease_id: &str) -> String {
    let cleaned: String = lease_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('-');
    let short: String = trimmed.chars().take(36).collect();
    format!("ucloud-lease-{short}")
}

/// Dedicated system-owned Kubernetes namespace holding ephemeral `clu sudo`
/// elevation `ServiceAccount`s. Enforces Pod Security `restricted` and carries
/// ZERO user `RoleBinding`s so standing user credentials in `u-<user>` can
/// never mount or mint tokens for an active elevation `ServiceAccount`.
pub const ELEVATION_K8S_NAMESPACE: &str = "ucloud-elevation";

/// Renders the dedicated system-owned `ucloud-elevation` namespace + ephemeral
/// `ServiceAccount` + `ClusterRoleBinding` YAML for an active `clu sudo`
/// Kubernetes elevation lease.
pub fn render_elevated_lease_k8s_yaml(
    sa_name: &str,
    username: &str,
    lease_id: &str,
) -> String {
    format!(
        concat!(
            "apiVersion: v1\n",
            "kind: Namespace\n",
            "metadata:\n",
            "  name: {ns}\n",
            "  labels:\n",
            "    ucloud.io/system: elevation\n",
            "    pod-security.kubernetes.io/enforce: restricted\n",
            "---\n",
            "apiVersion: v1\n",
            "kind: ServiceAccount\n",
            "metadata:\n",
            "  name: {sa_name}\n",
            "  namespace: {ns}\n",
            "  labels:\n",
            "    ucloud.io/owner: {username}\n",
            "    ucloud.io/elevation-lease: {lease_id}\n",
            "---\n",
            "apiVersion: rbac.authorization.k8s.io/v1\n",
            "kind: ClusterRoleBinding\n",
            "metadata:\n",
            "  name: {sa_name}\n",
            "  labels:\n",
            "    ucloud.io/owner: {username}\n",
            "    ucloud.io/elevation-lease: {lease_id}\n",
            "subjects:\n",
            "  - kind: ServiceAccount\n",
            "    name: {sa_name}\n",
            "    namespace: {ns}\n",
            "roleRef:\n",
            "  kind: ClusterRole\n",
            "  name: cluster-admin\n",
            "  apiGroup: rbac.authorization.k8s.io\n",
        ),
        ns = ELEVATION_K8S_NAMESPACE,
        sa_name = sa_name,
        username = username,
        lease_id = lease_id,
    )
}

/// Provisions a dedicated ephemeral `ServiceAccount` + `ClusterRoleBinding`
/// (`cluster-admin`) inside the isolated `ucloud-elevation` namespace for an
/// active elevation lease and returns `(sa_name, namespace, jwt)`.
pub async fn issue_elevated_kubeconfig_token(
    kubeconfig: Option<&Path>,
    lease_id: &str,
    principal: &PrincipalRecord,
    quotas: &UserQuotaDefaults,
    ttl_secs: u64,
) -> Result<(String, String, String), String> {
    let kc_path = kubeconfig.filter(|p| p.exists()).ok_or_else(|| {
        "k3s kubeconfig not available on this controller".to_string()
    })?;

    let base_manifest = render_user_k8s_yaml(principal, quotas);
    apply_yaml(kc_path, &base_manifest).await?;
    if quotas.is_unlimited() {
        let _ = delete_user_resource_quota(kc_path, &principal.k8s_namespace)
            .await;
    }

    let sa_name = elevated_lease_k8s_name(lease_id);
    let lease_yaml = render_elevated_lease_k8s_yaml(
        &sa_name,
        &principal.username,
        lease_id,
    );
    if let Err(err) = apply_yaml(kc_path, &lease_yaml).await {
        let _ = revoke_elevated_k8s_lease(
            kubeconfig,
            &sa_name,
            ELEVATION_K8S_NAMESPACE,
        )
        .await;
        return Err(err);
    }

    // Kubernetes TokenRequest enforces a minimum duration of 600s (10m) on
    // older API servers, while instant revocation is guaranteed by deleting
    // the ClusterRoleBinding and ServiceAccount when the lease ends.
    let token_duration = ttl_secs.max(600);
    let output = Command::new(kubectl_bin())
        .env("KUBECONFIG", kc_path)
        .args([
            "-n",
            ELEVATION_K8S_NAMESPACE,
            "create",
            "token",
            &sa_name,
            &format!("--duration={token_duration}s"),
            "--request-timeout=8s",
        ])
        .output()
        .await
        .map_err(|e| e.to_string())?;
    if !output.status.success() {
        let _ = revoke_elevated_k8s_lease(
            kubeconfig,
            &sa_name,
            ELEVATION_K8S_NAMESPACE,
        )
        .await;
        return Err(String::from_utf8_lossy(&output.stderr)
            .trim()
            .to_string());
    }
    let token = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if token.is_empty() {
        let _ = revoke_elevated_k8s_lease(
            kubeconfig,
            &sa_name,
            ELEVATION_K8S_NAMESPACE,
        )
        .await;
        return Err("kubectl create token returned empty token".to_string());
    }
    Ok((sa_name, ELEVATION_K8S_NAMESPACE.to_string(), token))
}

/// Immediately invalidates an elevated Kubernetes lease token by deleting its
/// `ClusterRoleBinding` FIRST (fail-closed) and then its `ServiceAccount`.
///
/// Returns an error if the local controller kubeconfig is absent so callers
/// never clear `k8s_service_account` without confirmed deletion.
pub async fn revoke_elevated_k8s_lease(
    kubeconfig: Option<&Path>,
    sa_name: &str,
    namespace: &str,
) -> Result<(), String> {
    let Some(kc_path) = kubeconfig.filter(|p| p.exists()) else {
        return Err(
            "k3s kubeconfig not available on this controller; cannot confirm \
             elevation lease deletion"
                .to_string(),
        );
    };
    let bin = kubectl_bin();
    let crb_out = Command::new(bin)
        .env("KUBECONFIG", kc_path)
        .args([
            "delete",
            "clusterrolebinding",
            sa_name,
            "--ignore-not-found",
            "--request-timeout=8s",
        ])
        .output()
        .await
        .map_err(|e| e.to_string())?;
    if !crb_out.status.success() {
        return Err(format!(
            "failed deleting lease ClusterRoleBinding {sa_name}: {}",
            String::from_utf8_lossy(&crb_out.stderr).trim()
        ));
    }
    let sa_out = Command::new(bin)
        .env("KUBECONFIG", kc_path)
        .args([
            "-n",
            namespace,
            "delete",
            "serviceaccount",
            sa_name,
            "--ignore-not-found",
            "--request-timeout=8s",
        ])
        .output()
        .await
        .map_err(|e| e.to_string())?;
    if !sa_out.status.success() {
        return Err(format!(
            "failed deleting lease ServiceAccount {sa_name}: {}",
            String::from_utf8_lossy(&sa_out.stderr).trim()
        ));
    }
    Ok(())
}

/// Sweeps any orphaned `ucloud-lease-*` ClusterRoleBindings / ServiceAccounts
/// in k3s whose SA name is NOT in `active_sa_names` (e.g. left behind by a
/// controller crash mid-issuance).
pub async fn sweep_orphaned_k8s_elevation_leases<S: std::hash::BuildHasher>(
    kubeconfig: Option<&Path>,
    active_sa_names: &std::collections::HashSet<String, S>,
) -> Result<usize, String> {
    let Some(kc_path) = kubeconfig.filter(|p| p.exists()) else {
        return Ok(0);
    };
    let out = Command::new(kubectl_bin())
        .env("KUBECONFIG", kc_path)
        .args([
            "get",
            "clusterrolebinding",
            "-l",
            "ucloud.io/elevation-lease",
            "-o",
            "jsonpath={.items[*].metadata.name}",
            "--request-timeout=8s",
        ])
        .output()
        .await
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    let mut swept = 0;
    for name in String::from_utf8_lossy(&out.stdout).split_whitespace() {
        if !name.starts_with("ucloud-lease-") || active_sa_names.contains(name)
        {
            continue;
        }
        revoke_elevated_k8s_lease(kubeconfig, name, ELEVATION_K8S_NAMESPACE)
            .await?;
        swept += 1;
    }
    Ok(swept)
}

/// Removes all legacy pre-ZSP standing `ucloud-admin-*` ClusterRoleBindings
/// at controller startup so upgraded clusters revoke standing `cluster-admin`
/// immediately without waiting for admins to re-run `clu kubeconfig`.
pub async fn sweep_legacy_standing_admin_bindings(
    kubeconfig: Option<&Path>,
) -> Result<usize, String> {
    let Some(kc_path) = kubeconfig.filter(|p| p.exists()) else {
        return Err("k3s kubeconfig not yet available".to_string());
    };
    let out = Command::new(kubectl_bin())
        .env("KUBECONFIG", kc_path)
        .args([
            "get",
            "clusterrolebinding",
            "-o",
            "jsonpath={.items[*].metadata.name}",
            "--request-timeout=8s",
        ])
        .output()
        .await
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    let mut removed = 0;
    for name in String::from_utf8_lossy(&out.stdout).split_whitespace() {
        if !name.starts_with("ucloud-admin-") {
            continue;
        }
        let del = Command::new(kubectl_bin())
            .env("KUBECONFIG", kc_path)
            .args([
                "delete",
                "clusterrolebinding",
                name,
                "--ignore-not-found",
                "--request-timeout=8s",
            ])
            .output()
            .await
            .map_err(|e| e.to_string())?;
        if !del.status.success() {
            return Err(format!(
                "failed deleting legacy ClusterRoleBinding {name}: {}",
                String::from_utf8_lossy(&del.stderr).trim()
            ));
        }
        removed += 1;
    }
    Ok(removed)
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
            &format!("ucloud-viewer-{}", principal.username),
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

fn build_drain_args(
    hostname: &str,
    force: bool,
    timeout_secs: u64,
) -> Vec<String> {
    // Routine drains (`force == false`) protect user bare pods and respect
    // PodDisruptionBudgets. Only an explicit admin `force == true` passes
    // `--force` and `--disable-eviction`.
    let mut args = vec![
        "drain".to_string(),
        hostname.to_string(),
        "--ignore-daemonsets".to_string(),
        "--delete-emptydir-data".to_string(),
        format!("--timeout={timeout_secs}s"),
    ];
    if force {
        args.push("--force".to_string());
        args.push("--disable-eviction".to_string());
    }
    args
}

fn is_transient_longhorn_discovery_pod(
    name: &str,
    has_owner_refs: bool,
) -> bool {
    !has_owner_refs && name.starts_with("discover-proc-")
}

/// Longhorn deployments that `kubectl drain` cannot evict while a volume is in
/// use: each runs a single pod, and its disruption budget wants one running.
const LONGHORN_SINGLETONS: [&str; 2] = ["csi-attacher", "csi-provisioner"];

/// What has to happen to a Longhorn pod before its node can be drained.
#[derive(Debug, Clone, PartialEq, Eq)]
enum PreDrain {
    Leave,
    Delete(String),
    /// Delete the pod and wait until the deployment runs on another node.
    Move {
        pod: String,
        deployment: String,
    },
}

fn plan_pre_drain(pod: &serde_json::Value) -> PreDrain {
    let text = |path: &str| {
        pod.pointer(path)
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    let name = text("/metadata/name");
    let is_owned = pod
        .pointer("/metadata/ownerReferences")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|owners| !owners.is_empty());
    let app = text("/metadata/labels/app");
    if is_transient_longhorn_discovery_pod(&name, is_owned) {
        PreDrain::Delete(name)
    } else if is_owned && LONGHORN_SINGLETONS.contains(&app.as_str()) {
        PreDrain::Move {
            pod: name,
            deployment: app,
        }
    } else {
        PreDrain::Leave
    }
}

/// Clears Longhorn pods off the cordoned node `hostname` that a routine drain
/// would stop at, while the pods of users stay protected.
async fn clear_longhorn_drain_blockers(kc_path: &Path, hostname: &str) {
    let field_sel = format!("spec.nodeName={hostname}");
    let Ok(out) = Command::new(kubectl_bin())
        .env("KUBECONFIG", kc_path)
        .args(["-n", "longhorn-system", "get", "pods", "-o", "json"])
        .args(["--field-selector", &field_sel, "--request-timeout=10s"])
        .output()
        .await
    else {
        return;
    };
    let Ok(list) = serde_json::from_slice::<serde_json::Value>(&out.stdout)
    else {
        return;
    };
    let pods = list.get("items").and_then(serde_json::Value::as_array);
    for pod in pods.into_iter().flatten() {
        match plan_pre_drain(pod) {
            PreDrain::Leave => {}
            PreDrain::Delete(pod) => delete_longhorn_pod(kc_path, &pod).await,
            PreDrain::Move { pod, deployment } => {
                delete_longhorn_pod(kc_path, &pod).await;
                let target = format!("deployment/{deployment}");
                run_on_longhorn(
                    kc_path,
                    &["rollout", "status", &target, "--timeout=60s"],
                )
                .await;
            }
        }
    }
}

async fn delete_longhorn_pod(kc_path: &Path, pod: &str) {
    let args = ["delete", "pod", pod, "--ignore-not-found", "--timeout=45s"];
    run_on_longhorn(kc_path, &args).await;
}

/// Runs `kubectl` in Longhorn's namespace. Failures surface in the drain.
async fn run_on_longhorn(kc_path: &Path, args: &[&str]) {
    let _ = Command::new(kubectl_bin())
        .env("KUBECONFIG", kc_path)
        .args(["-n", "longhorn-system"])
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await;
}

/// Reduces the output of a failed drain to what stopped it. `kubectl` repeats
/// a line for each retry, every five seconds.
fn summarize_drain_error(stderr: &str) -> String {
    let mut causes: Vec<&str> = stderr
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("error when evicting"))
        .filter(|l| !l.contains("will retry"))
        .collect();
    causes.dedup();
    if causes.is_empty() {
        return stderr.trim().to_string();
    }
    causes.join("; ")
}

/// Drains evictable workloads off `hostname` while honoring PodDisruptionBudgets
/// and protecting bare user pods unless `force` is set by an explicit admin
/// override.
pub async fn drain_k8s_node(
    kubeconfig: Option<&Path>,
    hostname: &str,
    force: bool,
    timeout_secs: u64,
) -> Result<(), String> {
    let Some(kc_path) = kubeconfig.filter(|p| p.exists()) else {
        return Ok(());
    };
    if !force {
        clear_longhorn_drain_blockers(kc_path, hostname).await;
    }
    let args = build_drain_args(hostname, force, timeout_secs);
    let out = Command::new(kubectl_bin())
        .env("KUBECONFIG", kc_path)
        .args(&args)
        .output()
        .await
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(summarize_drain_error(&stderr));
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

/// Renders the HA `Service/ucloud-ctl-acme` and `EndpointSlice/ucloud-ctl-acme`
/// YAML inside the `cert-manager` namespace pointing to all active controllers.
#[must_use]
pub fn render_acme_endpoint_slice_yaml(
    controller_ips: &[std::net::Ipv4Addr],
    api_port: u16,
) -> String {
    let mut endpoints = String::new();
    for ip in controller_ips {
        let _ = write!(
            endpoints,
            "  - addresses:\n\
             \x20     - \"{ip}\"\n\
             \x20   conditions:\n\
             \x20     ready: true\n"
        );
    }
    format!(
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
         apiVersion: discovery.k8s.io/v1\n\
         kind: EndpointSlice\n\
         metadata:\n\
         \x20 name: ucloud-ctl-acme\n\
         \x20 namespace: cert-manager\n\
         \x20 labels:\n\
         \x20   kubernetes.io/service-name: ucloud-ctl-acme\n\
         addressType: IPv4\n\
         ports:\n\
         \x20 - name: https\n\
         \x20   port: {api_port}\n\
         \x20   protocol: TCP\n\
         endpoints:\n\
         {endpoints}"
    )
}

/// Reconciles the HA `Service/ucloud-ctl-acme` and
/// `EndpointSlice/ucloud-ctl-acme` inside the `cert-manager` namespace to point
/// to all active controllers, removing any legacy `v1 Endpoints` object.
/// Returns `true` when the `EndpointSlice` was successfully applied.
pub async fn reconcile_acme_service_endpoints(
    kubeconfig: Option<&Path>,
    controller_ips: &[std::net::Ipv4Addr],
    api_port: u16,
) -> bool {
    let Some(kc_path) = kubeconfig.filter(|p| p.exists()) else {
        return false;
    };
    if controller_ips.is_empty() {
        return false;
    }
    let yaml = render_acme_endpoint_slice_yaml(controller_ips, api_port);
    if let Err(err) = apply_yaml(kc_path, &yaml).await {
        warn!(error = %err, "failed to reconcile ucloud-ctl-acme EndpointSlice");
        return false;
    }
    // Remove deprecated legacy core/v1 Endpoints object left by pre-v0.3
    // bootstraps only after EndpointSlice is safely applied.
    let _ = Command::new(kubectl_bin())
        .env("KUBECONFIG", kc_path)
        .args([
            "-n",
            "cert-manager",
            "delete",
            "endpoints",
            "ucloud-ctl-acme",
            "--ignore-not-found",
            "--request-timeout=10s",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await;
    true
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

pub const CLUSTER_VIEWER_ROLE_NAME: &str = "ucloud-cluster-viewer";

/// Renders the standing read-only `ClusterRole/ucloud-cluster-viewer`.
///
/// Grants read-only cluster observability (nodes, namespaces, pods, logs,
/// events, deployments, metrics, cert-manager status) so operators and
/// admin-eligible humans can monitor cluster health without elevating.
/// Explicitly excludes `secrets`, `pods/exec`, `pods/attach`,
/// `pods/portforward`, and all mutating verbs.
pub fn render_cluster_viewer_role_yaml() -> &'static str {
    concat!(
        "apiVersion: rbac.authorization.k8s.io/v1\n",
        "kind: ClusterRole\n",
        "metadata:\n",
        "  name: ucloud-cluster-viewer\n",
        "rules:\n",
        "  - apiGroups: [\"\"]\n",
        "    resources:\n",
        "      - nodes\n",
        "      - namespaces\n",
        "      - pods\n",
        "      - pods/log\n",
        "      - pods/status\n",
        "      - services\n",
        "      - endpoints\n",
        "      - events\n",
        "      - configmaps\n",
        "      - persistentvolumes\n",
        "      - persistentvolumeclaims\n",
        "      - resourcequotas\n",
        "      - limitranges\n",
        "      - replicationcontrollers\n",
        "    verbs: [\"get\", \"list\", \"watch\"]\n",
        "  - apiGroups: [\"apps\"]\n",
        "    resources:\n",
        "      - deployments\n",
        "      - daemonsets\n",
        "      - replicasets\n",
        "      - statefulsets\n",
        "    verbs: [\"get\", \"list\", \"watch\"]\n",
        "  - apiGroups: [\"batch\"]\n",
        "    resources: [\"jobs\", \"cronjobs\"]\n",
        "    verbs: [\"get\", \"list\", \"watch\"]\n",
        "  - apiGroups: [\"networking.k8s.io\"]\n",
        "    resources: [\"ingresses\", \"networkpolicies\"]\n",
        "    verbs: [\"get\", \"list\", \"watch\"]\n",
        "  - apiGroups: [\"autoscaling\"]\n",
        "    resources: [\"horizontalpodautoscalers\"]\n",
        "    verbs: [\"get\", \"list\", \"watch\"]\n",
        "  - apiGroups: [\"policy\"]\n",
        "    resources: [\"poddisruptionbudgets\"]\n",
        "    verbs: [\"get\", \"list\", \"watch\"]\n",
        "  - apiGroups: [\"discovery.k8s.io\"]\n",
        "    resources: [\"endpointslices\"]\n",
        "    verbs: [\"get\", \"list\", \"watch\"]\n",
        "  - apiGroups: [\"metrics.k8s.io\"]\n",
        "    resources: [\"nodes\", \"pods\"]\n",
        "    verbs: [\"get\", \"list\"]\n",
        "  - apiGroups: [\"cert-manager.io\"]\n",
        "    resources:\n",
        "      - certificates\n",
        "      - certificaterequests\n",
        "      - issuers\n",
        "      - clusterissuers\n",
        "    verbs: [\"get\", \"list\", \"watch\"]\n",
        "  - apiGroups: [\"storage.k8s.io\"]\n",
        "    resources: [\"storageclasses\"]\n",
        "    verbs: [\"get\", \"list\", \"watch\"]\n",
        "  - apiGroups: [\"longhorn.io\"]\n",
        "    resources: [\"nodes\", \"volumes\", \"replicas\"]\n",
        "    verbs: [\"get\", \"list\", \"watch\"]\n",
    )
}

fn append_user_quota_yaml(
    yaml: &mut String,
    ns: &str,
    quotas: &UserQuotaDefaults,
) {
    if quotas.is_unlimited() {
        return;
    }
    let mut hard = String::new();
    if !quotas.cpu_requests.is_empty() {
        let _ =
            writeln!(hard, "    requests.cpu: \"{}\"", quotas.cpu_requests);
    }
    if !quotas.cpu_limits.is_empty() {
        let _ = writeln!(hard, "    limits.cpu: \"{}\"", quotas.cpu_limits);
    }
    if !quotas.memory_requests.is_empty() {
        let _ = writeln!(
            hard,
            "    requests.memory: \"{}\"",
            quotas.memory_requests
        );
    }
    if !quotas.memory_limits.is_empty() {
        let _ =
            writeln!(hard, "    limits.memory: \"{}\"", quotas.memory_limits);
    }
    if quotas.max_pods > 0 {
        let _ = writeln!(hard, "    pods: \"{}\"", quotas.max_pods);
    }
    if !hard.is_empty() {
        let _ = write!(
            yaml,
            concat!(
                "---\n",
                "apiVersion: v1\n",
                "kind: ResourceQuota\n",
                "metadata:\n",
                "  name: ucloud-default-quota\n",
                "  namespace: {ns}\n",
                "spec:\n",
                "  hard:\n",
                "{hard}",
            ),
            ns = ns,
            hard = hard,
        );
    }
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
        ),
        ns = ns,
        user = user,
    );

    append_user_quota_yaml(&mut yaml, ns, quotas);

    // Light defaultRequest enables Linux CFS fair sharing (`cpu.weight`) under
    // contention without imposing artificial hard CPU/RAM caps on unlimited
    // users. When an opt-in hard ResourceQuota constrains `limits.*`, supply
    // matching `default` limits clamped to the configured quota so pods
    // omitting explicit `resources:` still pass admission even under small caps.
    let (req_cpu, req_mem, limit_defaults) =
        render_limit_range_entries(quotas);

    let _ = write!(
        yaml,
        concat!(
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
            "        cpu: \"{req_cpu}\"\n",
            "        memory: \"{req_mem}\"\n",
            "{limit_defaults}",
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
        req_cpu = req_cpu,
        req_mem = req_mem,
        limit_defaults = limit_defaults,
        cluster_role = cluster_role,
    );

    append_user_cluster_bindings(&mut yaml, principal);
    yaml
}

fn clamp_cpu_millis(default_m: u64, cap: &str) -> u64 {
    if cap.is_empty() {
        return default_m;
    }
    parse_k8s_cpu_millis(cap).map_or(default_m, |c| default_m.min(c).max(1))
}

fn clamp_mem_mib(default_mib: u64, cap: &str) -> u64 {
    const MIB: u128 = 1024 * 1024;
    if cap.is_empty() {
        return default_mib;
    }
    parse_k8s_memory_bytes(cap).map_or(default_mib, |b| {
        let cap_mib = u64::try_from(b / MIB).unwrap_or(u64::MAX).max(1);
        default_mib.min(cap_mib)
    })
}

fn render_limit_range_entries(
    quotas: &UserQuotaDefaults,
) -> (String, String, String) {
    if quotas.is_unlimited() {
        return ("100m".to_string(), "128Mi".to_string(), String::new());
    }
    let lim_cpu_m = clamp_cpu_millis(500, &quotas.cpu_limits);
    let req_cpu_m = clamp_cpu_millis(
        clamp_cpu_millis(100, &quotas.cpu_requests),
        &quotas.cpu_limits,
    )
    .min(lim_cpu_m);
    let lim_mem_mib = clamp_mem_mib(512, &quotas.memory_limits);
    let req_mem_mib = clamp_mem_mib(
        clamp_mem_mib(128, &quotas.memory_requests),
        &quotas.memory_limits,
    )
    .min(lim_mem_mib);

    let mut limit_defaults = String::new();
    if !quotas.cpu_limits.is_empty() || !quotas.memory_limits.is_empty() {
        limit_defaults.push_str("      default:\n");
        if !quotas.cpu_limits.is_empty() {
            let _ = writeln!(limit_defaults, "        cpu: \"{lim_cpu_m}m\"");
        }
        if !quotas.memory_limits.is_empty() {
            let _ = writeln!(
                limit_defaults,
                "        memory: \"{lim_mem_mib}Mi\""
            );
        }
    }
    (
        format!("{req_cpu_m}m"),
        format!("{req_mem_mib}Mi"),
        limit_defaults,
    )
}

/// Removes `ResourceQuota/ucloud-default-quota` from a user's namespace when
/// running in `UserQuotaMode::Unlimited` (or after `clu user quota reset`).
async fn delete_user_resource_quota(
    kc_path: &Path,
    namespace: &str,
) -> Result<(), String> {
    let out = Command::new(kubectl_bin())
        .env("KUBECONFIG", kc_path)
        .args([
            "-n",
            namespace,
            "delete",
            "resourcequota",
            "ucloud-default-quota",
            "--ignore-not-found=true",
            "--request-timeout=5s",
        ])
        .output()
        .await
        .map_err(|e| format!("spawning kubectl delete resourcequota: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(format!("kubectl delete resourcequota failed: {stderr}"));
    }
    Ok(())
}

/// Renders `kubectl label node` arguments expressing discovered hardware
/// capabilities and site membership under the `ucloud.io/*` label namespace.
#[must_use]
pub fn render_node_capability_labels(
    site: &str,
    caps: &NodeCapabilities,
) -> Vec<String> {
    const GIB: u64 = 1024 * 1024 * 1024;
    let mem_gib = caps.memory_bytes / GIB;
    let has_nvme = caps
        .disks
        .iter()
        .any(|d| d.effective_media_type() == DiskMediaType::Nvme);
    let has_ssd = caps
        .disks
        .iter()
        .any(|d| d.effective_media_type() == DiskMediaType::Ssd);
    let has_hdd = caps
        .disks
        .iter()
        .any(|d| d.effective_media_type() == DiskMediaType::Hdd);
    let unclaimed = caps.disks.iter().filter(|d| d.is_unclaimed()).count();
    let gpu_count = caps.effective_gpu_count();

    let mut labels = vec![
        format!("ucloud.io/site={site}"),
        format!("ucloud.io/cpu-cores={}", caps.cpu_cores),
        format!("ucloud.io/memory-gib={mem_gib}"),
        format!("ucloud.io/storage-nvme={has_nvme}"),
        format!("ucloud.io/storage-ssd={has_ssd}"),
        format!("ucloud.io/storage-hdd={has_hdd}"),
        format!("ucloud.io/storage-unclaimed-disks={unclaimed}"),
        format!("ucloud.io/gpu-count={gpu_count}"),
    ];
    if let Some(root_media) = caps.root_media_type() {
        let val = match root_media {
            DiskMediaType::Nvme => "nvme",
            DiskMediaType::Ssd => "ssd",
            DiskMediaType::Hdd => "hdd",
        };
        labels.push(format!("ucloud.io/storage-root-media={val}"));
    } else {
        labels.push("ucloud.io/storage-root-media-".to_string());
    }
    if let Some(first_gpu) = caps.gpus.first() {
        labels.push(format!("ucloud.io/gpu-vendor={}", first_gpu.vendor));
    } else if gpu_count == 0 {
        labels.push("ucloud.io/gpu-vendor-".to_string());
    }
    labels
}

/// Applies `ucloud.io/*` hardware capability and site labels to a Kubernetes
/// node. Returns `true` when `kubectl label` succeeded.
pub async fn reconcile_node_labels(
    kubeconfig: Option<&Path>,
    hostname: &str,
    site: &str,
    caps: &NodeCapabilities,
) -> bool {
    let Some(kc_path) = kubeconfig.filter(|p| p.exists()) else {
        return false;
    };
    let label_args = render_node_capability_labels(site, caps);
    let mut cmd = Command::new(kubectl_bin());
    cmd.env("KUBECONFIG", kc_path)
        .args([
            "label",
            "node",
            hostname,
            "--overwrite",
            "--request-timeout=5s",
        ])
        .args(&label_args);
    match cmd.output().await {
        Ok(out) if out.status.success() => true,
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr);
            warn!(
                node = hostname,
                stderr = %stderr.trim(),
                "kubectl label node for hardware capabilities failed"
            );
            false
        }
        Err(err) => {
            warn!(
                node = hostname,
                error = %err,
                "failed to spawn kubectl label node"
            );
            false
        }
    }
}

/// Removes any pre-ZSP standing `ClusterRoleBinding/ucloud-admin-{user}` so
/// existing clusters upgraded to Zero Standing Privileges immediately revoke
/// standing `cluster-admin` bindings while keeping `ucloud-cluster-viewer`.
async fn cleanup_legacy_standing_admin_binding(
    kc_path: &Path,
    username: &str,
) {
    let _ = Command::new(kubectl_bin())
        .env("KUBECONFIG", kc_path)
        .args([
            "delete",
            "clusterrolebinding",
            &format!("ucloud-admin-{username}"),
            "--ignore-not-found",
            "--request-timeout=10s",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await;
}

fn append_user_cluster_bindings(
    yaml: &mut String,
    principal: &PrincipalRecord,
) {
    let user = &principal.username;
    let ns = &principal.k8s_namespace;
    if matches!(
        principal.role,
        Role::OrgAdmin | Role::ClusterAdmin | Role::Operator
    ) {
        let _ = write!(
            yaml,
            concat!(
                "---\n",
                "{viewer_role}",
                "---\n",
                "apiVersion: rbac.authorization.k8s.io/v1\n",
                "kind: ClusterRoleBinding\n",
                "metadata:\n",
                "  name: ucloud-viewer-{user}\n",
                "subjects:\n",
                "  - kind: ServiceAccount\n",
                "    name: ucloud-user\n",
                "    namespace: {ns}\n",
                "roleRef:\n",
                "  kind: ClusterRole\n",
                "  name: {viewer_role_name}\n",
                "  apiGroup: rbac.authorization.k8s.io\n",
            ),
            viewer_role = render_cluster_viewer_role_yaml(),
            viewer_role_name = CLUSTER_VIEWER_ROLE_NAME,
            user = user,
            ns = ns,
        );
    }
}

/// How long an applied object is trusted before it is applied again, which
/// repairs objects that someone edited or deleted.
const REAPPLY_INTERVAL: Duration = Duration::from_secs(600);

/// A Kubernetes object as last applied, so a polling reconciler does not apply
/// an unchanged one every time.
#[derive(Default)]
pub(crate) struct AppliedObject(Option<(String, Instant)>);

impl AppliedObject {
    fn is_current(&self, rendered: &str) -> bool {
        self.0.as_ref().is_some_and(|(previous, at)| {
            previous == rendered && at.elapsed() < REAPPLY_INTERVAL
        })
    }

    /// Applies `object` if it changed or is due; returns whether it did.
    pub(crate) async fn apply(
        &mut self,
        kubeconfig: &Path,
        object: &serde_json::Value,
    ) -> Result<bool, String> {
        let rendered = object.to_string();
        if self.is_current(&rendered) {
            return Ok(false);
        }
        apply_yaml(kubeconfig, &rendered).await?;
        self.0 = Some((rendered, Instant::now()));
        Ok(true)
    }
}

pub(crate) async fn apply_yaml(
    kubeconfig: &Path,
    yaml: &str,
) -> Result<(), String> {
    let mut child = Command::new(kubectl_bin())
        .env("KUBECONFIG", kubeconfig)
        .args(["apply", "-f", "-", "--request-timeout=8s"])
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
            quota_override: None,
        };
        let yaml =
            render_user_k8s_yaml(&principal, &UserQuotaDefaults::default());
        assert!(yaml.contains("metadata:\n  name: u-bob\n"));
        assert!(yaml.contains(
            "kind: ServiceAccount\nmetadata:\n  name: ucloud-user\n"
        ));
        // Unlimited default omits ResourceQuota and hard LimitRange defaults.
        assert!(!yaml.contains("kind: ResourceQuota"));
        assert!(!yaml.contains("      default:\n"));
        assert!(yaml.contains(
            "subjects:\n  - kind: ServiceAccount\n    name: ucloud-user\n"
        ));
        assert!(!yaml.contains("kind: User"));
        assert!(!yaml.contains("kind: ClusterRoleBinding"));

        // Opt-in fixed cap emits ResourceQuota with requested hard limits.
        let capped = UserQuotaDefaults {
            mode: ucloud_core::UserQuotaMode::Fixed,
            cpu_requests: String::new(),
            cpu_limits: String::new(),
            memory_requests: "16Gi".to_string(),
            memory_limits: "16Gi".to_string(),
            max_pods: 0,
        };
        let capped_yaml = render_user_k8s_yaml(&principal, &capped);
        assert!(capped_yaml.contains("kind: ResourceQuota\n"));
        assert!(capped_yaml.contains("limits.memory: \"16Gi\""));
        assert!(!capped_yaml.contains("limits.cpu:"));
        assert!(!capped_yaml.contains("pods:"));

        // Small cap clamps LimitRange defaults so pods without `resources:`
        // still pass admission (#11).
        let small_cap = UserQuotaDefaults {
            mode: ucloud_core::UserQuotaMode::Fixed,
            cpu_requests: "50m".to_string(),
            cpu_limits: "250m".to_string(),
            memory_requests: "64Mi".to_string(),
            memory_limits: "256Mi".to_string(),
            max_pods: 4,
        };
        let small_yaml = render_user_k8s_yaml(&principal, &small_cap);
        assert!(small_yaml.contains("        cpu: \"50m\"\n"));
        assert!(small_yaml.contains("        memory: \"64Mi\"\n"));
        assert!(small_yaml.contains("      default:\n"));
        assert!(small_yaml.contains("        cpu: \"250m\"\n"));
        assert!(small_yaml.contains("        memory: \"256Mi\"\n"));

        let mut admin = principal;
        admin.username = "alice".to_string();
        admin.k8s_namespace = "u-alice".to_string();
        admin.role = Role::OrgAdmin;
        let admin_yaml =
            render_user_k8s_yaml(&admin, &UserQuotaDefaults::default());
        assert!(admin_yaml.contains("kind: ClusterRoleBinding\n"));
        assert!(admin_yaml.contains("  name: ucloud-viewer-alice\n"));
        // Zero Standing Privileges: standing admin kubeconfig must NEVER bind
        // cluster-admin (cluster-admin is issued only via ephemeral `clu sudo`
        // lease ServiceAccounts).
        assert!(!admin_yaml.contains("  name: ucloud-admin-alice\n"));
        assert!(!admin_yaml.contains("  name: cluster-admin\n"));
        assert!(admin_yaml.contains("kind: LimitRange\n"));
        assert!(admin_yaml.contains("  name: ucloud-default-limits\n"));
    }

    #[test]
    fn renders_hardware_capability_labels_for_storage_and_gpu_nodes() {
        use ucloud_core::{DiskDevice, GpuDevice, GpuVendor};

        let cpu_node = NodeCapabilities {
            cpu_cores: 32,
            memory_bytes: 125 * 1024 * 1024 * 1024,
            gpu_count: 0,
            disks: vec![
                DiskDevice {
                    path: "/dev/nvme0n1".to_string(),
                    size_bytes: 1_000_000_000_000,
                    rotational: false,
                    mounted: true,
                    media_type: Some(DiskMediaType::Nvme),
                    model: None,
                    mountpoints: vec!["/".to_string()],
                    os_disk: true,
                    has_data: true,
                },
                DiskDevice {
                    path: "/dev/sda".to_string(),
                    size_bytes: 8_000_000_000_000,
                    rotational: true,
                    mounted: false,
                    media_type: Some(DiskMediaType::Hdd),
                    model: None,
                    mountpoints: Vec::new(),
                    os_disk: false,
                    has_data: false,
                },
            ],
            ..NodeCapabilities::default()
        };
        let labels = render_node_capability_labels("us", &cpu_node);
        assert!(labels.contains(&"ucloud.io/site=us".to_string()));
        assert!(labels.contains(&"ucloud.io/cpu-cores=32".to_string()));
        assert!(labels.contains(&"ucloud.io/memory-gib=125".to_string()));
        assert!(labels.contains(&"ucloud.io/storage-nvme=true".to_string()));
        assert!(labels.contains(&"ucloud.io/storage-ssd=false".to_string()));
        assert!(labels.contains(&"ucloud.io/storage-hdd=true".to_string()));
        assert!(labels
            .contains(&"ucloud.io/storage-unclaimed-disks=1".to_string()));
        assert!(labels.contains(&"ucloud.io/gpu-count=0".to_string()));
        assert!(labels.contains(&"ucloud.io/gpu-vendor-".to_string()));

        let mut gpu_node = cpu_node;
        gpu_node.gpu_count = 1;
        gpu_node.gpus = vec![GpuDevice {
            vendor: GpuVendor::Amd,
            model: "Radeon".to_string(),
            pci_address: "0000:02:00.0".to_string(),
            vendor_id: "0x1002".to_string(),
            device_id: "0x744c".to_string(),
            vram_bytes: Some(24 * 1024 * 1024 * 1024),
            driver: Some("amdgpu".to_string()),
            compute_ready: true,
        }];
        let gpu_labels = render_node_capability_labels("us", &gpu_node);
        assert!(gpu_labels.contains(&"ucloud.io/gpu-count=1".to_string()));
        assert!(gpu_labels.contains(&"ucloud.io/gpu-vendor=amd".to_string()));
    }

    #[test]
    fn cluster_viewer_role_is_strictly_read_only_and_scoped_by_role() {
        let role_yaml = render_cluster_viewer_role_yaml();
        assert!(role_yaml.contains("name: ucloud-cluster-viewer"));
        assert!(role_yaml.contains("metrics.k8s.io"));
        assert!(role_yaml.contains("pods/log"));
        assert!(role_yaml.contains("events"));
        for forbidden in [
            "secrets",
            "pods/exec",
            "pods/attach",
            "pods/portforward",
            "create",
            "update",
            "patch",
            "delete",
            "impersonate",
        ] {
            assert!(
                !role_yaml.contains(forbidden),
                "ucloud-cluster-viewer must not grant `{forbidden}`"
            );
        }

        let make = |username: &str, role: Role| PrincipalRecord {
            principal_id: PrincipalId::new(),
            username: username.to_string(),
            email: None,
            kind: PrincipalKind::Human,
            role,
            k8s_namespace: format!("u-{username}"),
            constraints: PolicyConstraints::default(),
            revoked: false,
            created_at: Utc::now(),
            revoked_at: None,
            quota_override: None,
        };

        let op_yaml = render_user_k8s_yaml(
            &make("op1", Role::Operator),
            &UserQuotaDefaults::default(),
        );
        assert!(op_yaml.contains("  name: ucloud-viewer-op1\n"));
        assert!(!op_yaml.contains("ucloud-admin-op1"));

        let viewer_yaml = render_user_k8s_yaml(
            &make("v1", Role::Viewer),
            &UserQuotaDefaults::default(),
        );
        assert!(!viewer_yaml.contains("ucloud-viewer-v1"));
        assert!(!viewer_yaml.contains("kind: ClusterRoleBinding"));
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

    #[test]
    fn renders_ephemeral_elevated_lease_sa_and_crb() {
        let sa = elevated_lease_k8s_name("el_0196abc-XYZ");
        assert_eq!(sa, "ucloud-lease-el-0196abc-xyz");
        let yaml = render_elevated_lease_k8s_yaml(&sa, "alice", "el_123");
        assert!(yaml.contains("kind: Namespace\n"));
        assert!(yaml.contains("  name: ucloud-elevation\n"));
        assert!(
            yaml.contains("pod-security.kubernetes.io/enforce: restricted\n")
        );
        assert!(yaml.contains("kind: ServiceAccount\n"));
        assert!(yaml.contains("  namespace: ucloud-elevation\n"));
        assert!(!yaml.contains("namespace: u-alice"));
        assert!(yaml.contains("  name: ucloud-lease-el-0196abc-xyz\n"));
        assert!(yaml.contains("  name: cluster-admin\n"));
        assert!(yaml.contains("ucloud.io/elevation-lease: el_123\n"));
    }

    #[tokio::test]
    async fn revoke_elevated_k8s_lease_errors_when_kubeconfig_unavailable() {
        let missing = Path::new("/nonexistent/ucloud-test-k3s.yaml");
        assert!(revoke_elevated_k8s_lease(
            None,
            "ucloud-lease-el-1",
            ELEVATION_K8S_NAMESPACE
        )
        .await
        .is_err());
        assert!(revoke_elevated_k8s_lease(
            Some(missing),
            "ucloud-lease-el-1",
            ELEVATION_K8S_NAMESPACE
        )
        .await
        .is_err());
    }

    #[test]
    fn parses_k8s_versions_and_renders_acme_endpoint_slice() {
        assert_eq!(parse_k8s_major_minor("v1.31.6+k3s1"), Some((1, 31)));
        assert_eq!(parse_k8s_major_minor("v1.37.4+k3s1"), Some((1, 37)));
        assert_eq!(parse_k8s_major_minor("1.34+"), Some((1, 34)));
        assert_eq!(parse_k8s_major_minor("not-a-version"), None);
        assert_eq!(
            parse_k3s_node_version("k3s version v1.31.6+k3s1 (15f95273)"),
            Some((1, 31))
        );
        assert_eq!(parse_k3s_node_version("v1.37.4+k3s1"), Some((1, 37)));
        assert_eq!(parse_k3s_node_version("unknown"), None);

        let yaml = render_acme_endpoint_slice_yaml(
            &[
                std::net::Ipv4Addr::new(10, 90, 0, 1),
                std::net::Ipv4Addr::new(10, 90, 0, 2),
            ],
            8443,
        );
        assert!(yaml.contains("apiVersion: discovery.k8s.io/v1\n"));
        assert!(yaml.contains("kind: EndpointSlice\n"));
        assert!(yaml.contains("kubernetes.io/service-name: ucloud-ctl-acme\n"));
        assert!(yaml.contains("- \"10.90.0.1\""));
        assert!(yaml.contains("- \"10.90.0.2\""));
        assert!(!yaml.contains("kind: Endpoints\n"));
    }

    #[test]
    fn cert_manager_upgrade_gate_requires_k8s_1_34_and_older_version() {
        assert_eq!(
            parse_image_semver(
                "quay.io/jetstack/cert-manager-controller:v1.17.1"
            ),
            Some((1, 17, 1))
        );
        assert_eq!(
            parse_image_semver(
                "quay.io/jetstack/cert-manager-controller:v1.22.0@sha256:abcd"
            ),
            Some((1, 22, 0))
        );
        // k8s 1.31..1.33 must NOT upgrade to cert-manager v1.22.0.
        let cm_ver = cert_manager_version();
        assert!(!should_upgrade_cert_manager((1, 31), (1, 17, 1), cm_ver));
        assert!(!should_upgrade_cert_manager((1, 33), (1, 17, 1), cm_ver));
        // k8s >= 1.34 upgrades v1.17.1 -> v1.22.0, and skips once on v1.22.0.
        assert!(should_upgrade_cert_manager((1, 34), (1, 17, 1), cm_ver));
        assert!(should_upgrade_cert_manager((1, 37), (1, 21, 4), cm_ver));
        assert!(!should_upgrade_cert_manager((1, 37), (1, 22, 0), cm_ver));

        let patch = render_cert_manager_ca_patch();
        assert!(patch.contains("SSL_CERT_FILE"));
        assert!(patch.contains("ucloud-root-ca"));
    }

    #[test]
    fn drain_args_protect_bare_pods_and_pdbs_unless_forced() {
        let normal = build_drain_args("worker-1", false, 120);
        assert!(normal.iter().any(|a| a == "--ignore-daemonsets"));
        assert!(normal.iter().any(|a| a == "--delete-emptydir-data"));
        assert!(
            !normal.iter().any(|a| a == "--force"),
            "routine drain must not pass --force so bare user pods survive"
        );
        assert!(
            !normal.iter().any(|a| a == "--disable-eviction"),
            "normal drain must respect PDBs"
        );

        let forced = build_drain_args("worker-1", true, 120);
        assert!(forced.iter().any(|a| a == "--force"));
        assert!(forced.iter().any(|a| a == "--disable-eviction"));

        // Transient Longhorn discovery pod matcher only targets unowned
        // `discover-proc-*` pods, never user bare pods or owned Longhorn pods.
        assert!(is_transient_longhorn_discovery_pod(
            "discover-proc-kubelet-cmdline",
            false
        ));
        assert!(is_transient_longhorn_discovery_pod(
            "discover-proc-k3s-cmdline",
            false
        ));
        assert!(!is_transient_longhorn_discovery_pod(
            "discover-proc-kubelet-cmdline",
            true
        ));
        assert!(!is_transient_longhorn_discovery_pod("my-bare-job", false));
    }

    #[tokio::test]
    async fn cert_manager_probe_error_does_not_open_convergence_gate() {
        let bad_kc = std::env::temp_dir()
            .join(format!("ucloud-bad-kc-{}.yaml", uuid::Uuid::now_v7()));
        std::fs::write(&bad_kc, "not: valid: kubeconfig").unwrap();

        let res = check_cert_manager_converged(Some(&bad_kc), (1, 34)).await;
        let _ = std::fs::remove_file(&bad_kc);
        assert!(
            res.is_err(),
            "a failed kubectl probe must keep waiting, not report cert-manager converged"
        );
    }

    #[test]
    fn cert_manager_probe_classifies_not_found_vs_errors_and_repairs_ca_patch_below_1_34(
    ) {
        // Finding 8: only NotFound returns Ok(None); transient errors and bad
        // tags return Err so the convergence gate keeps waiting.
        assert_eq!(
            classify_cert_manager_probe_output(
                false,
                "",
                "Error from server (NotFound): deployments.apps \"cert-manager\" not found",
            ),
            Ok(None)
        );
        assert!(classify_cert_manager_probe_output(
            false,
            "",
            "Unable to connect to the server: dial tcp 127.0.0.1:6443: i/o timeout",
        )
        .is_err());
        assert!(classify_cert_manager_probe_output(
            true,
            "quay.io/jetstack/cert-manager-controller:latest",
            "",
        )
        .is_err());
        assert_eq!(
            classify_cert_manager_probe_output(
                true,
                "quay.io/jetstack/cert-manager-controller:v1.17.1",
                "",
            ),
            Ok(Some((1, 17, 1)))
        );

        // Finding 9: below k3s 1.34, missing CA patch must still be repaired!
        let cm_ver = cert_manager_version();
        assert_eq!(
            cert_manager_reconcile_action(
                Some((1, 31)),
                (1, 17, 1),
                cm_ver,
                false,
            ),
            CertManagerReconcileAction::RepairCaPatchOnly
        );
        assert_eq!(
            cert_manager_reconcile_action(
                Some((1, 31)),
                (1, 17, 1),
                cm_ver,
                true,
            ),
            CertManagerReconcileAction::HoldForK8sUpgrade
        );
        assert_eq!(
            cert_manager_reconcile_action(
                Some((1, 34)),
                (1, 17, 1),
                cm_ver,
                false,
            ),
            CertManagerReconcileAction::UpgradeToTarget
        );
        assert_eq!(
            cert_manager_reconcile_action(
                Some((1, 37)),
                (1, 22, 0),
                cm_ver,
                false,
            ),
            CertManagerReconcileAction::RepairCaPatchAndMarkDone
        );
        assert_eq!(
            cert_manager_reconcile_action(
                Some((1, 37)),
                (1, 22, 0),
                cm_ver,
                true,
            ),
            CertManagerReconcileAction::VerifyRolloutAndMarkDone
        );
    }

    #[test]
    fn single_longhorn_controllers_move_before_a_drain() {
        let pod = |name: &str, app: &str| {
            serde_json::json!({"metadata": {
                "name": name,
                "labels": {"app": app},
                "ownerReferences": [{"kind": "ReplicaSet"}],
            }})
        };
        assert_eq!(
            plan_pre_drain(&pod(
                "csi-provisioner-58c9-q4gvq",
                "csi-provisioner"
            )),
            PreDrain::Move {
                pod: "csi-provisioner-58c9-q4gvq".into(),
                deployment: "csi-provisioner".into(),
            }
        );
        let manager = pod("longhorn-manager-gnp55", "longhorn-manager");
        assert_eq!(plan_pre_drain(&manager), PreDrain::Leave);
        let probe =
            serde_json::json!({"metadata": {"name": "discover-proc-x"}});
        assert_eq!(
            plan_pre_drain(&probe),
            PreDrain::Delete("discover-proc-x".into())
        );
    }

    #[test]
    fn drain_error_names_the_cause_once() {
        let retry = "error when evicting pods/\"db\" -n \"app\" (will retry \
                     after 5s): Cannot evict pod\n";
        let cause = "error when evicting pods/\"db\" -n \"app\": global \
                     timeout reached: 2m0s";
        let output = format!(
            "{}There are pending pods in node\n{cause}\n{cause}",
            retry.repeat(20)
        );
        assert_eq!(summarize_drain_error(&output), cause);
        assert_eq!(summarize_drain_error("no such node\n"), "no such node");
    }
}

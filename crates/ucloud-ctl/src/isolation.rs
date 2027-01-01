//! Keeps tenants from publishing services or reaching storage internals.
//!
//! Two Kubernetes objects carry the rules, and every controller keeps them in
//! place:
//!
//! - An admission policy rejects tenant `NodePort`, `LoadBalancer`, and
//!   `externalIPs` services. Each of those claims ports on every node, so one
//!   could take over the `ucloud-ctl` API port or another site's `443`.
//! - A network policy closes `longhorn-system`, whose API and UI have no login.

use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::path::Path;
use std::time::{Duration, Instant};

use ipnet::Ipv4Net;
use serde_json::{json, Value};
use tokio::process::Command;
use tracing::{info, warn};

use crate::k8s::{apply_yaml, kubectl_bin};
use crate::state::AppState;
use crate::storage::LONGHORN_NAMESPACE;

const POLL_INTERVAL: Duration = Duration::from_secs(10);

/// How long an applied rule set is trusted before it is applied again, which
/// repairs objects that someone edited or deleted.
const REAPPLY_INTERVAL: Duration = Duration::from_secs(600);

const TENANT_SERVICE_POLICY: &str = "ucloud-tenant-services";

/// Label that `ucloud-ctl` puts on every tenant namespace.
const TENANT_NAMESPACE_LABEL: &str = "ucloud.io/owner";

/// Longhorn ports that nodes themselves must reach: the webhooks (called by the
/// Kubernetes API server) and NFS (mounted by kubelet for shared volumes).
const LONGHORN_NODE_PORTS: [u16; 3] = [2049, 9501, 9502];

/// Renders the policy that keeps services in tenant namespaces private.
fn render_tenant_service_policy() -> Value {
    json!({
        "apiVersion": "v1",
        "kind": "List",
        "items": [
            {
                "apiVersion": "admissionregistration.k8s.io/v1",
                "kind": "ValidatingAdmissionPolicy",
                "metadata": { "name": TENANT_SERVICE_POLICY },
                "spec": {
                    "failurePolicy": "Fail",
                    "matchConstraints": {
                        "resourceRules": [{
                            "apiGroups": [""],
                            "apiVersions": ["v1"],
                            "operations": ["CREATE", "UPDATE"],
                            "resources": ["services"],
                        }],
                    },
                    "validations": [
                        {
                            "expression": "!has(object.spec.type) || \
                                object.spec.type in \
                                ['ClusterIP', 'ExternalName']",
                            "message": "services in user namespaces are \
                                private: use type ClusterIP, which pods and \
                                connected workstations can already reach",
                        },
                        {
                            "expression": "!has(object.spec.externalIPs) || \
                                size(object.spec.externalIPs) == 0",
                            "message": "services in user namespaces cannot \
                                claim externalIPs",
                        },
                    ],
                },
            },
            {
                "apiVersion": "admissionregistration.k8s.io/v1",
                "kind": "ValidatingAdmissionPolicyBinding",
                "metadata": { "name": TENANT_SERVICE_POLICY },
                "spec": {
                    "policyName": TENANT_SERVICE_POLICY,
                    "validationActions": ["Deny"],
                    "matchResources": {
                        "namespaceSelector": {
                            "matchExpressions": [{
                                "key": TENANT_NAMESPACE_LABEL,
                                "operator": "Exists",
                            }],
                        },
                    },
                },
            },
        ],
    })
}

/// Renders the policy that limits `longhorn-system` to its own pods, plus the
/// few ports that `node_ips` need.
fn render_longhorn_network_policy(node_ips: &BTreeSet<Ipv4Addr>) -> Value {
    let mut ingress = vec![json!({ "from": [{ "podSelector": {} }] })];

    // An empty `from` would match every source, so leave the rule out instead.
    if !node_ips.is_empty() {
        let from: Vec<Value> = node_ips
            .iter()
            .map(|ip| json!({ "ipBlock": { "cidr": format!("{ip}/32") } }))
            .collect();
        let ports: Vec<Value> = LONGHORN_NODE_PORTS
            .iter()
            .map(|port| json!({ "protocol": "TCP", "port": port }))
            .collect();
        ingress.push(json!({ "from": from, "ports": ports }));
    }

    json!({
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {
            "name": "ucloud-longhorn-internal",
            "namespace": LONGHORN_NAMESPACE,
        },
        "spec": {
            "podSelector": {},
            "policyTypes": ["Ingress"],
            "ingress": ingress,
        },
    })
}

/// Collects every address a node may use as the source of traffic to a pod.
///
/// Besides its own address, a node uses the first two addresses of its pod
/// range: `flannel.1` for pods on other nodes and `cni0` for local ones.
fn node_source_ips(nodes: &Value) -> BTreeSet<Ipv4Addr> {
    let mut ips = BTreeSet::new();
    for node in items(nodes) {
        let addresses = node
            .pointer("/status/addresses")
            .and_then(Value::as_array)
            .into_iter()
            .flatten();
        for address in addresses.filter(|a| a["type"] == "InternalIP") {
            let ip =
                address["address"].as_str().and_then(|ip| ip.parse().ok());
            ips.extend::<Option<Ipv4Addr>>(ip);
        }

        let pod_range: Option<Ipv4Net> = node
            .pointer("/spec/podCIDR")
            .and_then(Value::as_str)
            .and_then(|cidr| cidr.parse().ok());
        if let Some(range) = pod_range {
            let first = u32::from(range.network());
            ips.extend([Ipv4Addr::from(first), Ipv4Addr::from(first + 1)]);
        }
    }
    ips
}

/// Names tenant services that predate the admission policy and still claim
/// ports on the nodes. The policy only checks new and edited services.
fn public_tenant_services(services: &Value) -> Vec<String> {
    items(services)
        .filter_map(|service| {
            let namespace =
                service.pointer("/metadata/namespace")?.as_str()?;
            let name = service.pointer("/metadata/name")?.as_str()?;
            let spec = service.get("spec")?;
            let claims_node_ports = matches!(
                spec["type"].as_str(),
                Some("NodePort" | "LoadBalancer")
            );
            let claims_ips = spec["externalIPs"]
                .as_array()
                .is_some_and(|a| !a.is_empty());
            let public = claims_node_ports || claims_ips;
            (namespace.starts_with("u-") && public)
                .then(|| format!("{namespace}/{name}"))
        })
        .collect()
}

fn items(list: &Value) -> impl Iterator<Item = &Value> {
    list["items"].as_array().into_iter().flatten()
}

async fn get_json(kubeconfig: &Path, args: &[&str]) -> Result<Value, String> {
    let out = Command::new(kubectl_bin())
        .env("KUBECONFIG", kubeconfig)
        .args(["get", "-o", "json", "--request-timeout=8s"])
        .args(args)
        .output()
        .await
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    serde_json::from_slice(&out.stdout).map_err(|e| e.to_string())
}

/// An object as last applied, so unchanged rules are not applied every poll.
#[derive(Default)]
struct Applied(Option<(String, Instant)>);

impl Applied {
    fn is_current(&self, rendered: &str) -> bool {
        self.0.as_ref().is_some_and(|(previous, at)| {
            previous == rendered && at.elapsed() < REAPPLY_INTERVAL
        })
    }

    /// Applies `object` if it changed or is due; returns whether it did.
    async fn apply(
        &mut self,
        kubeconfig: &Path,
        object: &Value,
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

#[derive(Default)]
struct IsolationReconciler {
    tenant_services: Applied,
    longhorn: Applied,
}

impl IsolationReconciler {
    async fn reconcile(&mut self, kubeconfig: &Path) -> Result<(), String> {
        let policy = render_tenant_service_policy();
        if self.tenant_services.apply(kubeconfig, &policy).await? {
            info!("applied the tenant service policy");
            let services = get_json(kubeconfig, &["services", "-A"]).await?;
            let public = public_tenant_services(&services);
            if !public.is_empty() {
                warn!(
                    services = public.join(", "),
                    "user services created before the tenant service policy \
                     still claim ports on every node; delete them or change \
                     them to ClusterIP"
                );
            }
        }

        // Longhorn's chart creates the namespace some time after bootstrap.
        let namespaces = get_json(kubeconfig, &["namespaces"]).await?;
        let has_longhorn = items(&namespaces)
            .any(|ns| ns["metadata"]["name"] == LONGHORN_NAMESPACE);
        if !has_longhorn {
            return Ok(());
        }
        let nodes = get_json(kubeconfig, &["nodes"]).await?;
        let policy = render_longhorn_network_policy(&node_source_ips(&nodes));
        if self.longhorn.apply(kubeconfig, &policy).await? {
            info!("applied the Longhorn network policy");
        }
        Ok(())
    }
}

/// Keeps the isolation rules in place for as long as the controller runs.
pub(crate) fn spawn_isolation_reconcile_task(state: AppState) {
    tokio::spawn(async move {
        let mut reconciler = IsolationReconciler::default();
        loop {
            tokio::time::sleep(POLL_INTERVAL).await;
            let Some(kubeconfig) = state.kubeconfig().filter(|p| p.exists())
            else {
                continue;
            };
            if let Err(err) = reconciler.reconcile(kubeconfig).await {
                warn!(error = %err, "tenant isolation reconcile failed");
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tenant_service_policy_covers_only_tenant_namespaces() {
        let policy = render_tenant_service_policy();
        let binding = &policy["items"][1]["spec"];
        assert_eq!(binding["policyName"], TENANT_SERVICE_POLICY);
        assert_eq!(binding["validationActions"], json!(["Deny"]));
        let selector = &binding["matchResources"]["namespaceSelector"];
        assert_eq!(
            selector["matchExpressions"][0]["key"],
            TENANT_NAMESPACE_LABEL
        );
    }

    #[test]
    fn longhorn_policy_never_opens_to_every_source() {
        let policy = render_longhorn_network_policy(&BTreeSet::new());
        let rules = policy["spec"]["ingress"].as_array().unwrap();
        assert_eq!(rules.len(), 1, "no nodes means no node rule: {policy}");

        let node = BTreeSet::from([Ipv4Addr::new(10, 90, 0, 1)]);
        let policy = render_longhorn_network_policy(&node);
        let rule = &policy["spec"]["ingress"][1];
        assert_eq!(
            rule["from"],
            json!([{ "ipBlock": { "cidr": "10.90.0.1/32" } }])
        );
        assert_eq!(rule["ports"].as_array().unwrap().len(), 3);
    }

    #[test]
    fn node_source_ips_include_pod_range_gateways() {
        let nodes = json!({ "items": [{
            "spec": { "podCIDR": "10.91.2.0/24" },
            "status": { "addresses": [
                { "type": "InternalIP", "address": "10.90.0.3" },
                { "type": "Hostname", "address": "worker-1" },
            ]},
        }]});
        let expected = ["10.90.0.3", "10.91.2.0", "10.91.2.1"]
            .map(|ip| ip.parse().unwrap());
        assert_eq!(node_source_ips(&nodes), BTreeSet::from(expected));
    }

    #[test]
    fn finds_only_tenant_services_that_claim_node_ports() {
        let service = |ns: &str, name: &str, spec: Value| {
            json!({
                "metadata": { "namespace": ns, "name": name },
                "spec": spec,
            })
        };
        let services = json!({ "items": [
            service("u-bob", "web", json!({ "type": "ClusterIP" })),
            service("u-bob", "lb", json!({ "type": "LoadBalancer" })),
            service("u-eve", "ip", json!({ "externalIPs": ["192.0.2.1"] })),
            service("kube-system", "traefik",
                json!({ "type": "LoadBalancer" })),
        ]});
        assert_eq!(
            public_tenant_services(&services),
            ["u-bob/lb", "u-eve/ip"]
        );
    }
}

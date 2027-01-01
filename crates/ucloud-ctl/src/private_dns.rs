//! Resolves `<service>.<user>.svc.<org domain>` to the service's cluster IP.
//!
//! These are the names that service certificates are issued for. The cluster's
//! own DNS server answers them, so they work in pods and, through
//! [`PrivateDns`], on connected workstations.

use std::net::Ipv4Addr;
use std::time::Duration;

use serde_json::{json, Value};
use tracing::{info, warn};
use ucloud_api::PrivateDns;
use ucloud_core::ClusterConfig;

use crate::k8s::AppliedObject;
use crate::state::AppState;

const POLL_INTERVAL: Duration = Duration::from_secs(10);

/// `k3s` gives its DNS service the tenth address of the service range.
const CLUSTER_DNS_OFFSET: u32 = 10;

/// Returns what a workstation needs to resolve the cluster's private names.
pub(crate) fn private_dns(config: &ClusterConfig) -> PrivateDns {
    let first = u32::from(config.network.service_cidr.network());
    PrivateDns {
        server: Ipv4Addr::from(first + CLUSTER_DNS_OFFSET),
        domain: format!("svc.{}", config.org_domain),
    }
}

/// Renders the CoreDNS rule that maps private names to user namespaces.
///
/// `answer auto` restores the queried name in the reply, which resolvers
/// require.
fn render_rewrite_rule(domain: &str) -> String {
    let label = "([a-z0-9-]+)";
    let domain = domain.replace('.', r"\.");
    format!(
        "rewrite stop {{\n\
         \x20   name regex ^{label}\\.{label}\\.{domain}\\.$ \
         {{1}}.u-{{2}}.svc.cluster.local\n\
         \x20   answer auto\n\
         }}\n"
    )
}

/// Renders the ConfigMap that `k3s` merges into its CoreDNS configuration.
fn render_coredns_config(domain: &str) -> Value {
    json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": { "name": "coredns-custom", "namespace": "kube-system" },
        "data": { "ucloud-names.override": render_rewrite_rule(domain) },
    })
}

/// Keeps the naming rule in place for as long as the controller runs.
pub(crate) fn spawn_private_dns_reconcile_task(state: AppState) {
    tokio::spawn(async move {
        let dns = private_dns(state.config());
        let config = render_coredns_config(&dns.domain);
        let mut applied = AppliedObject::default();
        loop {
            tokio::time::sleep(POLL_INTERVAL).await;
            let Some(kubeconfig) = state.kubeconfig().filter(|p| p.exists())
            else {
                continue;
            };
            match applied.apply(kubeconfig, &config).await {
                Ok(true) => {
                    info!(domain = dns.domain, "applied private names");
                }
                Ok(false) => {}
                Err(err) => warn!(error = %err, "private names failed"),
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workstations_query_the_cluster_dns_service() {
        let mut config =
            ClusterConfig::with_defaults("acme", "alice", "127.0.0.1");
        config.network.service_cidr = "10.92.16.0/20".parse().unwrap();
        let dns = private_dns(&config);
        assert_eq!(dns.server, Ipv4Addr::new(10, 92, 16, 10));
        assert_eq!(dns.domain, "svc.acme.ucloud");
    }

    #[test]
    fn rewrite_rule_matches_whole_names_only() {
        let rule = render_rewrite_rule("svc.acme.ucloud");
        assert!(
            rule.contains(
                r"name regex ^([a-z0-9-]+)\.([a-z0-9-]+)\.svc\.acme\.ucloud\.$ {1}.u-{2}.svc.cluster.local"
            ),
            "{rule}"
        );
        assert!(rule.contains("answer auto"), "{rule}");
    }
}

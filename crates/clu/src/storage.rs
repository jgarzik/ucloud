use anyhow::{bail, Result};
use ucloud_api::{
    CreateStoragePoolRequest, SetNodeSiteRequest, StorageDfResponse,
    StoragePoolMutationResponse, StoragePoolStatus, UpdateStoragePoolRequest,
};
use ucloud_core::{
    validate_pool_name, validate_site_name, NodeRecord, StorageMediaFilter,
};

use crate::client::CluClient;
use crate::commands::resolve_node_by_target;
use crate::context::load_active_context;
use crate::format::{format_bytes_binary, print_table};

/// `clu df [--nodes] [--volumes] [--site <site>]` — single-server Linux
/// `df`-inspired cluster storage overview.
pub async fn cmd_storage_df(
    org: Option<&str>,
    endpoint: Option<String>,
    show_nodes: bool,
    show_volumes: bool,
    site_filter: Option<&str>,
) -> Result<()> {
    let ctx = load_active_context(org)?;
    let client = CluClient::connect(ctx, endpoint).await?;
    let df: StorageDfResponse = client.get_json("/v1/storage/df").await?;

    let engine_state = if df.engine_ready {
        "ready"
    } else {
        "initializing"
    };
    println!("Storage Engine: {} ({engine_state})", df.engine);

    if show_nodes {
        print_nodes_df(&df, site_filter);
        return Ok(());
    }
    if show_volumes {
        print_volumes_df(&df, site_filter);
        return Ok(());
    }
    print_pools_df(&df, site_filter);
    Ok(())
}

fn format_use_pct(used: u64, total: u64) -> String {
    if total == 0 {
        return "-".to_string();
    }
    let pct = (u128::from(used) * 100) / u128::from(total);
    format!("{pct}%")
}

fn print_pools_df(df: &StorageDfResponse, site_filter: Option<&str>) {
    let mut degraded_note = false;
    let rows: Vec<Vec<String>> = df
        .pools
        .iter()
        .filter(|p| {
            site_filter.is_none_or(|s| p.pool.site == s || p.pool.site == "*")
        })
        .map(|p| {
            let replicas = if p.effective_replicas < p.pool.replicas {
                degraded_note = true;
                format!(
                    "{} ({}/{}*)",
                    p.pool.replicas, p.effective_replicas, p.pool.replicas
                )
            } else {
                p.pool.replicas.to_string()
            };
            let nodes_str = if p.ready_nodes == p.eligible_nodes {
                p.ready_nodes.to_string()
            } else {
                format!("{}/{}", p.ready_nodes, p.eligible_nodes)
            };
            let class = if p.pool.is_default {
                format!("{} (default)", p.storage_class)
            } else {
                p.storage_class.clone()
            };
            vec![
                p.pool.name.clone(),
                p.pool.site.clone(),
                p.pool.media.to_string(),
                replicas,
                nodes_str,
                format_bytes_binary(p.raw_capacity_bytes),
                format_bytes_binary(p.usable_capacity_bytes),
                format_bytes_binary(p.used_bytes),
                format_bytes_binary(p.available_bytes),
                format_use_pct(p.used_bytes, p.usable_capacity_bytes),
                class,
            ]
        })
        .collect();
    if rows.is_empty() {
        println!("No matching storage pools.");
        return;
    }
    if let Some(site) = site_filter {
        let has_site_pool = df.pools.iter().any(|p| p.pool.site == site);
        if !has_site_pool {
            println!(
                "Note: no site-specific storage pools found for site `{site}` \
                 (showing site-agnostic pools only)."
            );
        }
    }
    print_table(
        &[
            "POOL", "SITE", "MEDIA", "REPLICAS", "NODES", "POOL RAW",
            "USABLE", "USED", "AVAIL", "USE%", "CLASS",
        ],
        &rows,
    );
    if degraded_note {
        println!(
            "* effective copies capped by ready nodes in pool; auto-promotes \
             when more nodes join."
        );
    }
}

fn print_nodes_df(df: &StorageDfResponse, site_filter: Option<&str>) {
    let rows: Vec<Vec<String>> = df
        .nodes
        .iter()
        .filter(|n| site_filter.is_none_or(|s| n.site == s))
        .map(|n| {
            let media =
                n.media.map_or_else(|| "-".to_string(), |m| m.to_string());
            let pools = if n.pools.is_empty() {
                "-".to_string()
            } else {
                n.pools.join(",")
            };
            vec![
                n.hostname.clone(),
                n.site.clone(),
                media,
                format_bytes_binary(n.fs_total_bytes),
                format_bytes_binary(n.fs_used_bytes),
                format_bytes_binary(n.reserved_bytes),
                format_bytes_binary(n.pool_available_bytes),
                format_use_pct(n.fs_used_bytes, n.fs_total_bytes),
                pools,
            ]
        })
        .collect();
    if rows.is_empty() {
        println!("No matching nodes.");
        return;
    }
    print_table(
        &[
            "NODE",
            "SITE",
            "MEDIA",
            "FS TOTAL",
            "USED",
            "RESERVE",
            "POOL AVAIL",
            "USE%",
            "POOLS",
        ],
        &rows,
    );
}

fn print_volumes_df(df: &StorageDfResponse, site_filter: Option<&str>) {
    let allowed_pools: Option<std::collections::HashSet<&str>> = site_filter
        .map(|s| {
            df.pools
                .iter()
                .filter(|p| p.pool.site == s || p.pool.site == "*")
                .map(|p| p.pool.name.as_str())
                .collect()
        });
    let rows: Vec<Vec<String>> = df
        .volumes
        .iter()
        .filter(|v| {
            allowed_pools.as_ref().is_none_or(|set| {
                v.pool_name.as_deref().is_some_and(|p| set.contains(p))
            })
        })
        .map(|v| {
            let pool = v
                .pool_name
                .as_deref()
                .unwrap_or(&v.storage_class)
                .to_string();
            let replicas = match (v.healthy_replicas, v.requested_replicas) {
                (Some(h), Some(r)) => format!("{h}/{r}"),
                (None, Some(r)) => format!("-/{r}"),
                _ => "-".to_string(),
            };
            let health = v.robustness.as_deref().unwrap_or("-").to_string();
            let node = v.attached_node.as_deref().unwrap_or("-").to_string();
            vec![
                v.namespace.clone(),
                v.pvc_name.clone(),
                pool,
                format_bytes_binary(v.size_bytes),
                replicas,
                health,
                node,
                v.phase.clone(),
            ]
        })
        .collect();
    if rows.is_empty() {
        println!("No persistent volumes found.");
        return;
    }
    print_table(
        &[
            "NAMESPACE",
            "VOLUME",
            "POOL",
            "SIZE",
            "REPLICAS",
            "HEALTH",
            "NODE",
            "PHASE",
        ],
        &rows,
    );
}

pub async fn cmd_storage_pool_list(
    org: Option<&str>,
    endpoint: Option<String>,
    site_filter: Option<&str>,
) -> Result<()> {
    cmd_storage_df(org, endpoint, false, false, site_filter).await
}

pub async fn cmd_storage_pool_show(
    org: Option<&str>,
    endpoint: Option<String>,
    name: &str,
) -> Result<()> {
    validate_pool_name(name)?;
    let ctx = load_active_context(org)?;
    let client = CluClient::connect(ctx, endpoint).await?;
    let p: StoragePoolStatus = client
        .get_json(&format!("/v1/storage/pools/{name}"))
        .await?;
    println!("Pool:           {}", p.pool.name);
    println!(
        "StorageClass:   {}{}",
        p.storage_class,
        if p.pool.is_default { " (default)" } else { "" }
    );
    println!("Site:           {}", p.pool.site);
    println!("Media:          {}", p.pool.media);
    println!(
        "Replicas:       {} (effective: {})",
        p.pool.replicas, p.effective_replicas
    );
    println!(
        "Nodes:          {}/{} ready",
        p.ready_nodes, p.eligible_nodes
    );
    println!(
        "Pool Raw:       {}",
        format_bytes_binary(p.raw_capacity_bytes)
    );
    println!(
        "Usable ({}x):    {}",
        p.effective_replicas,
        format_bytes_binary(p.usable_capacity_bytes)
    );
    println!(
        "Used ({}x):      {}",
        p.effective_replicas,
        format_bytes_binary(p.used_bytes)
    );
    println!(
        "Available ({}x): {}",
        p.effective_replicas,
        format_bytes_binary(p.available_bytes)
    );
    println!("Volumes:        {}", p.volume_count);
    println!(
        "Managed:        {}",
        if p.pool.auto_managed {
            "auto"
        } else {
            "custom"
        }
    );
    Ok(())
}

pub async fn cmd_storage_pool_create(
    org: Option<&str>,
    endpoint: Option<String>,
    name: String,
    site: String,
    media: StorageMediaFilter,
    replicas: u8,
    set_default: bool,
) -> Result<()> {
    validate_pool_name(&name)?;
    if site == "*" {
        if replicas != 1 {
            bail!(
                "site-agnostic pools (`--site '*'`) must use `--replicas 1` \
                 to prevent cross-WAN synchronous replication"
            );
        }
    } else {
        validate_site_name(&site)?;
    }
    let ctx = load_active_context(org)?;
    let client = CluClient::connect(ctx, endpoint).await?;
    let resp: StoragePoolMutationResponse = client
        .post_json(
            "/v1/storage/pools",
            &CreateStoragePoolRequest {
                name,
                site,
                media,
                replicas,
                set_default,
            },
        )
        .await?;
    println!(
        "Created storage pool `{}` (StorageClass `{}`{}, site={}, media={}, replicas={}).",
        resp.pool.name,
        resp.storage_class,
        if resp.pool.is_default { ", default" } else { "" },
        resp.pool.site,
        resp.pool.media,
        resp.pool.replicas
    );
    if !resp.k8s_applied {
        eprintln!(
            "Warning: pool persisted in Cluster 0, but Kubernetes sync is pending: {}",
            resp.k8s_error.as_deref().unwrap_or("unknown error")
        );
    }
    Ok(())
}

pub async fn cmd_storage_pool_update(
    org: Option<&str>,
    endpoint: Option<String>,
    name: &str,
    media: Option<StorageMediaFilter>,
    replicas: Option<u8>,
    set_default: Option<bool>,
) -> Result<()> {
    validate_pool_name(name)?;
    if media.is_none() && replicas.is_none() && set_default.is_none() {
        bail!(
            "nothing to update: pass at least one of `--media`, `--replicas`, \
             or `--default`"
        );
    }
    let ctx = load_active_context(org)?;
    let client = CluClient::connect(ctx, endpoint).await?;
    let resp: StoragePoolMutationResponse = client
        .put_json(
            &format!("/v1/storage/pools/{name}"),
            &UpdateStoragePoolRequest {
                media,
                replicas,
                set_default,
            },
        )
        .await?;
    println!(
        "Updated storage pool `{}` (StorageClass `{}`, site={}, media={}, replicas={}{}).",
        resp.pool.name,
        resp.storage_class,
        resp.pool.site,
        resp.pool.media,
        resp.pool.replicas,
        if resp.pool.is_default { ", default" } else { "" }
    );
    if !resp.k8s_applied {
        eprintln!(
            "Warning: pool persisted in Cluster 0, but Kubernetes sync is pending: {}",
            resp.k8s_error.as_deref().unwrap_or("unknown error")
        );
    }
    Ok(())
}

pub async fn cmd_storage_pool_set_default(
    org: Option<&str>,
    endpoint: Option<String>,
    name: &str,
) -> Result<()> {
    validate_pool_name(name)?;
    let ctx = load_active_context(org)?;
    let client = CluClient::connect(ctx, endpoint).await?;
    let resp: StoragePoolMutationResponse = client
        .post_empty(&format!("/v1/storage/pools/{name}/default"))
        .await?;
    println!(
        "Default storage pool set to `{}` (StorageClass `{}`).",
        resp.pool.name, resp.storage_class
    );
    if !resp.k8s_applied {
        eprintln!(
            "Warning: default updated in Cluster 0, but Kubernetes sync is pending: {}",
            resp.k8s_error.as_deref().unwrap_or("unknown error")
        );
    }
    Ok(())
}

pub async fn cmd_storage_pool_delete(
    org: Option<&str>,
    endpoint: Option<String>,
    name: &str,
) -> Result<()> {
    validate_pool_name(name)?;
    let ctx = load_active_context(org)?;
    let client = CluClient::connect(ctx, endpoint).await?;
    let resp: serde_json::Value = client
        .delete_json(&format!("/v1/storage/pools/{name}"))
        .await?;
    println!("Deleted storage pool `{name}`.");
    if resp.get("k8s_applied").and_then(serde_json::Value::as_bool)
        == Some(false)
    {
        eprintln!(
            "Warning: pool removed from Cluster 0, but deleting its \
             Kubernetes StorageClass failed: {}",
            resp.get("k8s_error")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("unknown error")
        );
    }
    Ok(())
}

pub async fn cmd_node_set_site(
    org: Option<&str>,
    endpoint: Option<String>,
    target: &str,
    site: &str,
) -> Result<()> {
    validate_site_name(site)?;
    let ctx = load_active_context(org)?;
    let client = CluClient::connect(ctx, endpoint).await?;
    let nodes: Vec<NodeRecord> = client.get_json("/v1/nodes").await?;
    let node = resolve_node_by_target(&nodes, target)?;
    let updated: NodeRecord = client
        .put_json(
            &format!("/v1/nodes/{}/site", node.node_id),
            &SetNodeSiteRequest {
                site: site.to_string(),
            },
        )
        .await?;
    println!(
        "Node `{}` ({}) site set to `{}`.",
        updated.hostname, updated.node_id, updated.site
    );
    Ok(())
}

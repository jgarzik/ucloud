use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::io::IsTerminal;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};
use dialoguer::Confirm;
use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};
use ucloud_api::{
    KubeconfigResponse, PrivateDns, RegisterWgDeviceRequest,
    RegisterWgDeviceResponse, RevokeResponse,
};
use ucloud_core::{NodeId, WgDeviceRecord, WireGuardPeer};
use ucloud_pki::{PqPskKeypair, WireGuardKeypair};
use zeroize::Zeroize;

use crate::client::CluClient;
use crate::context::{config_root, load_active_context, write_mode};
use crate::kubeconfig::merge_kubeconfig_file;
use crate::net::{
    find_route_conflicts, parse_wg_allowed_ips, read_host_ipv4_routes,
    RouteConflict,
};

/// Directory holding the root-owned config copies that `wg-quick` reads.
///
/// Ubuntu 26.04's AppArmor profile (`/etc/apparmor.d/wg-quick`) denies
/// `wg-quick` any config outside this directory, even when run as root.
const WG_QUICK_CONF_DIR: &str = "/etc/wireguard";

/// Locally persisted workstation WireGuard keypair and interface metadata.
#[derive(Clone, Serialize, Deserialize)]
pub struct LocalWgState {
    pub device_id: NodeId,
    pub device_name: String,
    pub wireguard_ip: Ipv4Addr,
    pub wireguard_prefix_len: u8,
    pub private_key_b64: String,
    pub public_key_b64: String,
    pub interface_name: String,
    pub config_path: PathBuf,
    /// Absent when the controller predates private names.
    #[serde(default)]
    pub private_dns: Option<PrivateDns>,
}

impl Drop for LocalWgState {
    fn drop(&mut self) {
        self.private_key_b64.zeroize();
    }
}

pub fn load_local_wg_state(ctx_dir: &Path) -> Option<LocalWgState> {
    let raw = std::fs::read_to_string(ctx_dir.join("wg.json")).ok()?;
    serde_json::from_str(&raw).ok()
}

pub fn default_device_name() -> String {
    let raw = std::fs::read_to_string("/etc/hostname")
        .ok()
        .or_else(|| std::env::var("HOSTNAME").ok())
        .unwrap_or_else(|| "workstation".to_string());
    let cleaned: String = raw
        .trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('-');
    if trimmed.is_empty() {
        "workstation".to_string()
    } else {
        trimmed.chars().take(48).collect()
    }
}

pub fn wg_iface_name(org_name: &str) -> String {
    let short: String = org_name
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .take(11)
        .collect();
    if short.is_empty() {
        "ucloud0".to_string()
    } else {
        format!("uc-{short}")
    }
}

/// Registers (or refreshes) this workstation's WireGuard keypair with Cluster 0
/// over mTLS and writes a ready-to-use `wg-quick` config file (`0600`).
pub async fn cmd_wg_config(
    org: Option<&str>,
    endpoint: Option<String>,
    device_name: Option<String>,
    out_path: Option<PathBuf>,
) -> Result<LocalWgState> {
    let ctx = load_active_context(org)?;
    let ctx_dir = ctx.dir.clone();
    let iface = wg_iface_name(&ctx.meta.org_name);
    let dev_name = device_name.unwrap_or_else(default_device_name);

    let (priv_key, pub_key) = match load_local_wg_state(&ctx_dir) {
        Some(prev) if prev.device_name == dev_name => {
            (prev.private_key_b64.clone(), prev.public_key_b64.clone())
        }
        _ => {
            let kp = WireGuardKeypair::generate();
            (kp.private_key_b64.clone(), kp.public_key_b64.clone())
        }
    };
    let pq_kp = PqPskKeypair::generate();

    let mut client = CluClient::connect(ctx, endpoint).await?;
    let resp: RegisterWgDeviceResponse = client
        .post_json(
            "/v1/wg/devices",
            &RegisterWgDeviceRequest {
                device_name: dev_name.clone(),
                wireguard_pubkey: pub_key.clone(),
                pq_encapsulation_key_b64: Some(pq_kp.encapsulation_key_b64()),
            },
        )
        .await?;
    client.ctx.update_manifest(resp.manifest)?;

    let psk = resp
        .pq_psk_ciphertext_b64
        .as_deref()
        .map(|ct| pq_kp.decapsulate_wg_psk(ct))
        .transpose()?;

    let preferred_host = client
        .last_successful_endpoint()
        .as_deref()
        .and_then(extract_url_host);
    let ordered_relays =
        prioritize_live_relay(&resp.relay_peers, preferred_host.as_deref());
    let conf = render_workstation_wg_conf(
        resp.device.wireguard_ip,
        resp.wireguard_prefix_len,
        &priv_key,
        &ordered_relays,
        &resp.routes,
        psk.as_deref().map(String::as_str),
    );
    let conf_path =
        out_path.unwrap_or_else(|| ctx_dir.join(format!("{iface}.conf")));
    write_mode(&conf_path, &conf, 0o600)?;

    let state = LocalWgState {
        device_id: resp.device.device_id.clone(),
        device_name: dev_name,
        wireguard_ip: resp.device.wireguard_ip,
        wireguard_prefix_len: resp.wireguard_prefix_len,
        private_key_b64: priv_key,
        public_key_b64: pub_key,
        interface_name: iface,
        config_path: conf_path.clone(),
        private_dns: resp.private_dns,
    };
    write_mode(
        &ctx_dir.join("wg.json"),
        &serde_json::to_string_pretty(&state)?,
        0o600,
    )?;

    println!(
        "Registered WireGuard device `{}` ({}) -> {}/{}",
        state.device_name,
        state.device_id,
        state.wireguard_ip,
        state.wireguard_prefix_len
    );
    println!("  Config: {}", conf_path.display());
    println!("  Routes: {}", resp.routes.join(", "));
    Ok(state)
}

/// Registers this workstation with Cluster 0 and brings up the WireGuard tunnel.
///
/// Pre-checks active host routes for CIDR overlaps before invoking `wg-quick`.
/// If another Ulti-cloud tunnel (`uc-*`) overlaps, `--replace` (or an
/// interactive confirmation) tears down the conflicting `uc-*` tunnel first;
/// overlaps with non-ucloud interfaces always fail safely.
pub async fn cmd_wg_up(
    org: Option<&str>,
    endpoint: Option<String>,
    device_name: Option<String>,
    replace: bool,
    seal: bool,
) -> Result<()> {
    // Pre-check route conflicts using saved local routes BEFORE registering
    // with Cluster 0 so a refused `clu wg up` never rotates the server-side
    // preshared key out from under an already-running tunnel.
    if let Ok(existing_ctx) = load_active_context(org) {
        if let Some(prev) = load_local_wg_state(&existing_ctx.dir) {
            if let Ok(prev_conf) = std::fs::read_to_string(&prev.config_path) {
                let prev_routes = parse_wg_allowed_ips(&prev_conf);
                if !prev_routes.is_empty() {
                    resolve_route_conflicts(
                        &prev_routes,
                        &prev.interface_name,
                        replace,
                    )?;
                }
            }
        }
    }

    let state =
        cmd_wg_config(org, endpoint.clone(), device_name, None).await?;
    let conf_text = std::fs::read_to_string(&state.config_path)?;
    let requested_routes: Vec<Ipv4Net> = parse_wg_allowed_ips(&conf_text);
    resolve_route_conflicts(
        &requested_routes,
        &state.interface_name,
        replace,
    )?;

    let staged_conf = stage_wg_quick_conf(&state)?;

    // Idempotent bounce only when the interface already exists (avoids noisy
    // `is not a WireGuard interface` output on first-time `clu wg up`).
    if Path::new("/sys/class/net")
        .join(&state.interface_name)
        .exists()
    {
        let _ = run_privileged("wg-quick", &["down", &staged_conf]);
    }
    run_privileged("wg-quick", &["up", &staged_conf])?;

    println!(
        "WireGuard interface `{}` is UP ({}/{}).",
        state.interface_name, state.wireguard_ip, state.wireguard_prefix_len
    );
    if let Some(dns) = &state.private_dns {
        announce_private_dns(&state.interface_name, dns);
    }
    if seal {
        println!("Verifying WireGuard + k3s health before sealing SSH...");
        crate::commands::cmd_cluster_seal_elevated(
            org,
            endpoint,
            Some("sealed via clu wg up --seal".to_string()),
            false,
            None,
        )
        .await?;
    }
    Ok(())
}

/// Turns on private service names and tells the user how it went.
///
/// A failure is not fatal, because the tunnel works without names.
fn announce_private_dns(iface: &str, dns: &PrivateDns) {
    match enable_private_dns(iface, dns) {
        Ok(()) => {
            println!("Services resolve at <service>.<user>.{}.", dns.domain);
        }
        Err(err) => eprintln!(
            "warning: private service names are off ({err:#}). To turn them \
             on, send DNS queries for `{}` to {}.",
            dns.domain, dns.server
        ),
    }
}

/// Sends queries for the cluster's domain, and only those, into the tunnel.
///
/// `systemd-resolved` forgets these settings when the interface goes away.
fn enable_private_dns(iface: &str, dns: &PrivateDns) -> Result<()> {
    let server = dns.server.to_string();
    // The `~` prefix routes queries without adding a search domain.
    let domain = format!("~{}", dns.domain);
    run_privileged("resolvectl", &["dns", iface, &server])?;
    run_privileged("resolvectl", &["domain", iface, &domain])?;
    run_privileged("resolvectl", &["default-route", iface, "no"])
}

fn resolve_route_conflicts(
    requested_routes: &[Ipv4Net],
    own_iface: &str,
    replace: bool,
) -> Result<()> {
    let conflicts = find_route_conflicts(
        requested_routes,
        own_iface,
        &read_host_ipv4_routes(),
    );
    if conflicts.is_empty() {
        return Ok(());
    }

    let non_ucloud: Vec<&RouteConflict> = conflicts
        .iter()
        .filter(|c| !c.is_ucloud_interface())
        .collect();
    if !non_ucloud.is_empty() {
        let details = format_conflicts(&non_ucloud);
        bail!(
            "refusing to bring up `{own_iface}`: cluster routes overlap \
             active non-Ulti-cloud host interface(s): {details}"
        );
    }

    let uc_ifaces: BTreeSet<String> =
        conflicts.iter().map(|c| c.iface.clone()).collect();
    let uc_list: Vec<String> = uc_ifaces.into_iter().collect();
    let details = format_conflicts(&conflicts.iter().collect::<Vec<_>>());

    let allow_replace = replace
        || (std::io::stdin().is_terminal()
            && Confirm::new()
                .with_prompt(format!(
                    "Route overlap with existing Ulti-cloud tunnel(s) ({details}). \
                     Bring down {} and bring up `{own_iface}`?",
                    uc_list.join(", ")
                ))
                .default(false)
                .interact()?);

    if !allow_replace {
        bail!(
            "cannot bring up `{own_iface}`: routes overlap active Ulti-cloud \
             tunnel(s) ({details}); re-run with `--replace` or run `clu wg \
             down` on the conflicting org first"
        );
    }

    for iface in &uc_list {
        println!("Bringing down conflicting tunnel `{iface}`...");
        teardown_ucloud_interface(iface)?;
    }
    Ok(())
}

fn format_conflicts(conflicts: &[&RouteConflict]) -> String {
    conflicts
        .iter()
        .map(|c| {
            format!("{} overlaps {} on {}", c.requested, c.existing, c.iface)
        })
        .collect::<Vec<_>>()
        .join("; ")
}

fn teardown_ucloud_interface(iface: &str) -> Result<()> {
    if let Ok(root) = config_root() {
        let ctx_root = root.join("contexts");
        if let Ok(entries) = std::fs::read_dir(&ctx_root) {
            for entry in entries.flatten() {
                if let Some(st) = load_local_wg_state(&entry.path()) {
                    if st.interface_name == iface && wg_quick_down(&st).is_ok()
                    {
                        return Ok(());
                    }
                }
            }
        }
    }
    if run_privileged("wg-quick", &["down", iface]).is_ok() {
        return Ok(());
    }
    // Fallback for orphaned `uc-*` interfaces whose config file is outside
    // the active UCLOUD_CONFIG_DIR: remove the WireGuard link directly.
    let safe_uc_name = (iface.starts_with("uc-") || iface == "ucloud0")
        && iface
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if !safe_uc_name {
        bail!("refusing to delete non-Ulti-cloud interface `{iface}`");
    }
    let status = if running_as_root() {
        Command::new("ip")
            .args(["link", "delete", "dev", iface])
            .status()
            .context("executing ip link delete")?
    } else {
        Command::new("sudo")
            .args(["ip", "link", "delete", "dev", iface])
            .status()
            .context("executing sudo ip link delete")?
    };
    if !status.success() {
        bail!("failed to tear down conflicting interface `{iface}`");
    }
    Ok(())
}

/// Orders `relay_peers` so the verified live controller matching
/// `preferred_host` (if any) appears first and receives the cluster CIDR
/// `AllowedIPs` routes.
pub fn prioritize_live_relay(
    relays: &[WireGuardPeer],
    preferred_host: Option<&str>,
) -> Vec<WireGuardPeer> {
    let mut ordered = relays.to_vec();
    let Some(host) = preferred_host else {
        return ordered;
    };
    if let Some(pos) = ordered.iter().position(|p| {
        p.wireguard_ip.to_string() == host
            || p.endpoint
                .as_deref()
                .and_then(|ep| ep.rsplit_once(':').map(|(h, _)| h))
                == Some(host)
    }) {
        if pos > 0 {
            let live = ordered.remove(pos);
            ordered.insert(0, live);
        }
    }
    ordered
}

fn extract_url_host(url: &str) -> Option<String> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .unwrap_or(url);
    let authority = rest.split('/').next()?;
    let host = if let Some(bracketed) = authority.strip_prefix('[') {
        bracketed.split(']').next()?
    } else {
        authority.split(':').next()?
    };
    if host.is_empty() {
        None
    } else {
        Some(host.to_string())
    }
}

/// Tears down the local Ulti-cloud WireGuard tunnel.
pub fn cmd_wg_down(org: Option<&str>) -> Result<()> {
    let ctx = load_active_context(org)?;
    let state = load_local_wg_state(&ctx.dir).ok_or_else(|| {
        anyhow::anyhow!(
            "no local WireGuard config found for `{}`; run `clu wg up` first",
            ctx.meta.org_name
        )
    })?;
    wg_quick_down(&state)?;
    println!("WireGuard interface `{}` is DOWN.", state.interface_name);
    Ok(())
}

/// Prints local WireGuard device registration and live tunnel status.
pub fn cmd_wg_status(org: Option<&str>) -> Result<()> {
    let ctx = load_active_context(org)?;
    let Some(state) = load_local_wg_state(&ctx.dir) else {
        println!(
            "No local WireGuard device configured for `{}`. \
             Run `clu wg up` or `clu wg config`.",
            ctx.meta.org_name
        );
        return Ok(());
    };
    println!("Device:    {} ({})", state.device_name, state.device_id);
    println!(
        "Overlay:   {}/{} ({})",
        state.wireguard_ip, state.wireguard_prefix_len, state.interface_name
    );
    println!("Config:    {}", state.config_path.display());

    let out = run_privileged_output("wg", &["show", &state.interface_name]);
    let iface_exists = Path::new("/sys/class/net")
        .join(&state.interface_name)
        .exists();
    println!(
        "{}",
        format_wg_tunnel_status(
            &state.interface_name,
            out.ok().as_deref(),
            iface_exists,
        )
    );
    Ok(())
}

fn format_wg_tunnel_status(
    iface: &str,
    wg_show_out: Option<&str>,
    iface_exists: bool,
) -> String {
    if let Some(text) = wg_show_out.map(str::trim).filter(|s| !s.is_empty()) {
        format!("\n{text}")
    } else if iface_exists {
        format!(
            "Tunnel:    up ({iface}; run `sudo wg show {iface}` for peer \
             handshakes)"
        )
    } else {
        "Tunnel:    down".to_string()
    }
}

/// Lists registered WireGuard workstation devices visible to the caller.
pub async fn cmd_wg_list(
    org: Option<&str>,
    endpoint: Option<String>,
) -> Result<()> {
    let ctx = load_active_context(org)?;
    let client = CluClient::connect(ctx, endpoint).await?;
    let mut devices: Vec<WgDeviceRecord> =
        client.get_json("/v1/wg/devices").await?;
    if devices.is_empty() {
        println!("No WireGuard workstation devices registered.");
        return Ok(());
    }
    devices.sort_by(|a, b| {
        a.owner_username
            .cmp(&b.owner_username)
            .then_with(|| a.device_name.cmp(&b.device_name))
    });
    let rows: Vec<Vec<String>> = devices
        .into_iter()
        .map(|d| {
            let st = if d.revoked { "REVOKED" } else { "active" };
            vec![
                d.owner_username,
                d.device_name,
                d.wireguard_ip.to_string(),
                st.to_string(),
                d.device_id.to_string(),
            ]
        })
        .collect();
    crate::format::print_table(
        &["OWNER", "DEVICE", "WG IP", "STATE", "ID"],
        &rows,
    );
    Ok(())
}

/// Revokes a registered WireGuard device and removes it from Cluster 0 peers.
pub async fn cmd_wg_revoke(
    org: Option<&str>,
    endpoint: Option<String>,
    device_id: &str,
) -> Result<()> {
    let ctx = load_active_context(org)?;
    let client = CluClient::connect(ctx, endpoint).await?;
    let resp: RevokeResponse = client
        .post_empty(&format!("/v1/wg/devices/{device_id}/revoke"))
        .await?;
    println!(
        "Revoked WireGuard device `{}` (revoked={})",
        resp.target, resp.revoked
    );
    Ok(())
}

/// Fetches a short-lived Kubernetes `kubeconfig` pinned to the org Root CA.
///
/// Writes `~/.config/ucloud/contexts/<org>/kubeconfig` and safely merges the
/// org-scoped `ucloud-<org>` context into `~/.kube/config` by default (pass
/// `--no-merge` to opt out, or `--out <path>` to target a specific file).
pub async fn cmd_kubeconfig(
    org: Option<&str>,
    endpoint: Option<String>,
    out_path: Option<PathBuf>,
    no_merge: bool,
) -> Result<()> {
    let ctx = load_active_context(org)?;
    let org_name = ctx.meta.org_name.clone();
    let per_org_path = ctx.dir.join("kubeconfig");
    let client = CluClient::connect(ctx, endpoint).await?;
    let resp: KubeconfigResponse = client.post_empty("/v1/kubeconfig").await?;

    if let Some(target) = out_path {
        if no_merge {
            write_mode(&target, &resp.kubeconfig_yaml, 0o600)?;
        } else {
            merge_kubeconfig_file(&target, &resp.kubeconfig_yaml)?;
        }
        println!(
            "Wrote kubeconfig (context `ucloud-{org_name}`, namespace `{}`, \
             server `{}`, TTL {}h) to {}",
            resp.namespace,
            resp.server_url,
            resp.expires_in_secs / 3600,
            target.display()
        );
        return Ok(());
    }

    write_mode(&per_org_path, &resp.kubeconfig_yaml, 0o600)?;
    println!(
        "Wrote kubeconfig (context `ucloud-{org_name}`, namespace `{}`, \
         server `{}`, TTL {}h) to {}",
        resp.namespace,
        resp.server_url,
        resp.expires_in_secs / 3600,
        per_org_path.display()
    );

    if !no_merge {
        let merge_target = resolve_merge_kubeconfig_path(
            std::env::var_os("KUBECONFIG").as_deref(),
            std::env::var_os("HOME").as_deref(),
        );
        if let Some(default_kube) = merge_target {
            merge_kubeconfig_file(&default_kube, &resp.kubeconfig_yaml)?;
            println!(
                "Merged context `ucloud-{org_name}` into {} (set as current-context).",
                default_kube.display()
            );
            println!("Run: kubectl --context ucloud-{org_name} get pods");
            return Ok(());
        }
    }
    println!("Run: export KUBECONFIG={}", per_org_path.display());
    Ok(())
}

/// Resolves the default kubeconfig merge target: the first non-empty path in
/// `KUBECONFIG` if set, otherwise `$HOME/.kube/config`.
pub fn resolve_merge_kubeconfig_path(
    kubeconfig_env: Option<&std::ffi::OsStr>,
    home_env: Option<&std::ffi::OsStr>,
) -> Option<PathBuf> {
    if let Some(kc) = kubeconfig_env {
        for p in std::env::split_paths(kc) {
            if !p.as_os_str().is_empty() {
                return Some(p);
            }
        }
    }
    home_env
        .filter(|h| !h.is_empty())
        .map(|h| PathBuf::from(h).join(".kube").join("config"))
}

pub fn render_workstation_wg_conf(
    local_ip: Ipv4Addr,
    prefix_len: u8,
    private_key_b64: &str,
    relay_peers: &[WireGuardPeer],
    routes: &[String],
    psk_b64: Option<&str>,
) -> String {
    let mut out = format!(
        "[Interface]\n\
         Address = {local_ip}/{prefix_len}\n\
         PrivateKey = {private_key_b64}\n\n"
    );
    let routable: Vec<&WireGuardPeer> = relay_peers
        .iter()
        .filter(|p| p.endpoint.is_some() && !p.public_key.is_empty())
        .collect();
    for (idx, peer) in routable.iter().enumerate() {
        out.push_str("[Peer]\n");
        let _ = writeln!(out, "PublicKey = {}", peer.public_key);
        if let Some(psk) = psk_b64 {
            let _ = writeln!(out, "PresharedKey = {psk}");
        }
        // WireGuard requires non-overlapping AllowedIPs across peers; route
        // cluster CIDRs via the primary relay and direct /32s to other relays.
        if idx == 0 && !routes.is_empty() {
            let _ = writeln!(out, "AllowedIPs = {}", routes.join(", "));
        } else {
            let _ = writeln!(out, "AllowedIPs = {}/32", peer.wireguard_ip);
        }
        if let Some(ep) = &peer.endpoint {
            let _ = writeln!(out, "Endpoint = {ep}");
        }
        out.push_str("PersistentKeepalive = 25\n\n");
    }
    out
}

/// Installs a root-only copy of the tunnel config where a confined `wg-quick`
/// may read it, and returns the copy's path.
///
/// The copy is named after the interface because `wg-quick` derives the
/// interface name from the file name.
fn stage_wg_quick_conf(state: &LocalWgState) -> Result<String> {
    let source = state
        .config_path
        .to_str()
        .context("non-UTF-8 WireGuard config path")?;
    let staged = format!("{WG_QUICK_CONF_DIR}/{}.conf", state.interface_name);
    run_privileged("install", &["-D", "-m", "600", source, &staged])?;
    Ok(staged)
}

/// Tears down the tunnel and removes the staged copy of its private key.
fn wg_quick_down(state: &LocalWgState) -> Result<()> {
    // Re-stage first: tunnels brought up by older `clu` have no staged copy.
    let staged_conf = stage_wg_quick_conf(state)?;
    let down = run_privileged("wg-quick", &["down", &staged_conf]);
    let removed = run_privileged("rm", &["-f", &staged_conf]);
    down.and(removed)
}

/// Runs `bin` as root, through `sudo` when needed, sharing the terminal.
fn run_privileged(bin: &str, args: &[&str]) -> Result<()> {
    let mut cmd = if running_as_root() {
        Command::new(bin)
    } else {
        let mut sudo = Command::new("sudo");
        sudo.arg(bin);
        sudo
    };
    let command_line = format!("{bin} {}", args.join(" "));
    let status = cmd
        .args(args)
        .status()
        .with_context(|| format!("executing `{command_line}`"))?;
    if !status.success() {
        bail!("`{command_line}` failed");
    }
    Ok(())
}

fn run_privileged_output(bin: &str, args: &[&str]) -> Result<String> {
    let out = if running_as_root() {
        Command::new(bin).args(args).output()?
    } else {
        let mut cmd = Command::new("sudo");
        cmd.arg("-n").arg(bin).args(args);
        cmd.output()?
    };
    if !out.status.success() {
        bail!("command `{bin}` failed");
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

fn running_as_root() -> bool {
    Command::new("id")
        .arg("-u")
        .output()
        .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).trim() == "0")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prioritizes_responding_live_relay_for_ha_failover() {
        let p1 = WireGuardPeer {
            node_id: NodeId::new(),
            hostname: "node1".to_string(),
            public_key: "PUBKEY_NODE1".to_string(),
            preshared_key_id: None,
            wireguard_ip: "10.143.0.1".parse().unwrap(),
            endpoint: Some("203.0.113.10:51820".to_string()),
            is_relay: true,
            is_workstation: false,
        };
        let p2 = WireGuardPeer {
            node_id: NodeId::new(),
            hostname: "node2".to_string(),
            public_key: "PUBKEY_NODE2".to_string(),
            preshared_key_id: None,
            wireguard_ip: "10.143.0.2".parse().unwrap(),
            endpoint: Some("203.0.113.11:51820".to_string()),
            is_relay: true,
            is_workstation: false,
        };
        let ordered = prioritize_live_relay(
            &[p1.clone(), p2.clone()],
            Some("203.0.113.11"),
        );
        assert_eq!(ordered[0].hostname, "node2");
        assert_eq!(ordered[1].hostname, "node1");

        let conf = render_workstation_wg_conf(
            "10.143.0.5".parse().unwrap(),
            20,
            "LOCAL_PRIV",
            &ordered,
            &[
                "10.143.0.0/20".to_string(),
                "10.143.16.0/20".to_string(),
                "10.143.128.0/17".to_string(),
            ],
            Some("PQ_PSK"),
        );
        // node2 (live relay) receives all cluster routes; node1 gets /32 only.
        let n2_pos = conf.find("PUBKEY_NODE2").unwrap();
        let n1_pos = conf.find("PUBKEY_NODE1").unwrap();
        let routes_pos = conf
            .find(
                "AllowedIPs = 10.143.0.0/20, 10.143.16.0/20, 10.143.128.0/17",
            )
            .unwrap();
        assert!(n2_pos < routes_pos && routes_pos < n1_pos);
        assert!(conf.contains("AllowedIPs = 10.143.0.1/32"));
    }

    #[test]
    fn resolves_kubeconfig_merge_path_from_env_or_home() {
        use std::ffi::OsStr;
        assert_eq!(
            resolve_merge_kubeconfig_path(
                Some(OsStr::new("/tmp/work.yaml:/tmp/other.yaml")),
                Some(OsStr::new("/home/alice")),
            ),
            Some(PathBuf::from("/tmp/work.yaml"))
        );
        assert_eq!(
            resolve_merge_kubeconfig_path(
                Some(OsStr::new("")),
                Some(OsStr::new("/home/alice")),
            ),
            Some(PathBuf::from("/home/alice/.kube/config"))
        );
        assert_eq!(
            resolve_merge_kubeconfig_path(
                None,
                Some(OsStr::new("/home/alice")),
            ),
            Some(PathBuf::from("/home/alice/.kube/config"))
        );
    }

    #[test]
    fn wg_status_reports_up_from_sysfs_even_without_wg_sudo() {
        let up = format_wg_tunnel_status("uc-work", None, true);
        assert!(up.contains("up (uc-work"));
        assert!(!up.contains("down"));

        let down = format_wg_tunnel_status("uc-home", None, false);
        assert_eq!(down, "Tunnel:    down");

        let rich = format_wg_tunnel_status(
            "uc-work",
            Some("interface: uc-work\n  public key: ABC\n"),
            true,
        );
        assert!(rich.contains("interface: uc-work"));
    }
}

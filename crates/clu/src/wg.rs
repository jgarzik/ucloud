use std::fmt::Write as _;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use ucloud_api::{
    KubeconfigResponse, RegisterWgDeviceRequest, RegisterWgDeviceResponse,
    RevokeResponse,
};
use ucloud_core::{NodeId, WgDeviceRecord, WireGuardPeer};
use ucloud_pki::{PqPskKeypair, WireGuardKeypair};
use zeroize::Zeroize;

use crate::client::CluClient;
use crate::context::{load_active_context, write_mode};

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

    let conf = render_workstation_wg_conf(
        resp.device.wireguard_ip,
        resp.wireguard_prefix_len,
        &priv_key,
        &resp.relay_peers,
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
pub async fn cmd_wg_up(
    org: Option<&str>,
    endpoint: Option<String>,
    device_name: Option<String>,
) -> Result<()> {
    let state = cmd_wg_config(org, endpoint, device_name, None).await?;
    let conf_str = state
        .config_path
        .to_str()
        .context("non-UTF-8 WireGuard config path")?;

    // Idempotent bounce if interface already exists.
    let _ = run_wg_quick("down", conf_str);
    run_wg_quick("up", conf_str)?;

    println!(
        "WireGuard interface `{}` is UP ({}/{}).",
        state.interface_name, state.wireguard_ip, state.wireguard_prefix_len
    );
    Ok(())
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
    let conf_str = state
        .config_path
        .to_str()
        .context("non-UTF-8 WireGuard config path")?;
    run_wg_quick("down", conf_str)?;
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
    match out {
        Ok(text) if !text.trim().is_empty() => println!("\n{}", text.trim()),
        _ => println!("Tunnel:    down (or `wg` requires sudo)"),
    }
    Ok(())
}

/// Lists registered WireGuard workstation devices visible to the caller.
pub async fn cmd_wg_list(
    org: Option<&str>,
    endpoint: Option<String>,
) -> Result<()> {
    let ctx = load_active_context(org)?;
    let client = CluClient::connect(ctx, endpoint).await?;
    let devices: Vec<WgDeviceRecord> =
        client.get_json("/v1/wg/devices").await?;
    for d in devices {
        let st = if d.revoked { "REVOKED" } else { "active" };
        println!(
            "{:<16} {:<16} {:<15} {:<8} {}",
            d.owner_username, d.device_name, d.wireguard_ip, st, d.device_id
        );
    }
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
pub async fn cmd_kubeconfig(
    org: Option<&str>,
    endpoint: Option<String>,
    out_path: Option<PathBuf>,
) -> Result<()> {
    let ctx = load_active_context(org)?;
    let default_path = ctx.dir.join("kubeconfig");
    let client = CluClient::connect(ctx, endpoint).await?;
    let resp: KubeconfigResponse = client.post_empty("/v1/kubeconfig").await?;

    let target = out_path.unwrap_or(default_path);
    write_mode(&target, &resp.kubeconfig_yaml, 0o600)?;
    println!(
        "Wrote kubeconfig (namespace `{}`, server `{}`, TTL {}h) to {}",
        resp.namespace,
        resp.server_url,
        resp.expires_in_secs / 3600,
        target.display()
    );
    println!("Run: export KUBECONFIG={}", target.display());
    Ok(())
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

fn run_wg_quick(action: &str, conf_path: &str) -> Result<()> {
    let status = if running_as_root() {
        Command::new("wg-quick")
            .args([action, conf_path])
            .status()
            .context("executing wg-quick")?
    } else {
        Command::new("sudo")
            .args(["wg-quick", action, conf_path])
            .status()
            .context("executing sudo wg-quick")?
    };
    if !status.success() {
        bail!("`wg-quick {action} {conf_path}` failed");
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

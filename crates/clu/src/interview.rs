use anyhow::{Context, Result};
use dialoguer::{Confirm, Input, Password, Select};
use ucloud_core::ClusterConfig;

use crate::net::allocate_auto_network;

/// Runs the streamlined 4-prompt offline Org Root configuration interview.
///
/// Decoupled from server provisioning: no Node 0 IP is required here, and
/// non-overlapping private CIDRs (`10.<64..=254>.0.0/16`) are auto-allocated
/// to avoid collisions across multiple clouds (`home`, `work`, etc.) and
/// active workstation routes.
pub fn run_interview(
    advanced: bool,
) -> Result<(ClusterConfig, Option<String>)> {
    println!("Ulti-cloud Org Root initialization (100% offline)");
    println!("Press Enter to accept opinionated defaults.\n");

    let org_name: String = Input::new()
        .with_prompt("1. Organization name (DNS-safe, e.g. home, work, acme)")
        .validate_with(|input: &String| {
            ucloud_core::validate_dns_label(input.trim(), "org_name")
                .map_err(|e| e.to_string())
        })
        .interact_text()?
        .trim()
        .to_string();

    let default_user =
        std::env::var("USER").unwrap_or_else(|_| "admin".to_string());
    let admin_username: String = Input::new()
        .with_prompt("2. Founding admin username")
        .default(default_user)
        .interact_text()?;

    let mut cfg = ClusterConfig::with_defaults(org_name, admin_username, "");
    cfg.network = allocate_auto_network()?;
    println!(
        "   Auto-allocated private network: {}",
        cfg.network.supernet_summary()
    );

    let recovery_modes = [
        "Passphrase-encrypted offline recovery kit (Recommended)",
        "Shamir M-of-N split shares (e.g. 2-of-3 quorum)",
    ];
    let rec_idx = Select::new()
        .with_prompt("3. Offline Org Root CA recovery protection")
        .items(recovery_modes)
        .default(0)
        .interact()?;

    let passphrase = if rec_idx == 1 {
        let threshold: u8 = Input::new()
            .with_prompt("   Shamir threshold (M)")
            .default(2)
            .interact_text()?;
        let shares: u8 = Input::new()
            .with_prompt("   Shamir total shares (N)")
            .default(3)
            .interact_text()?;
        cfg.pki.shamir_threshold = Some(threshold);
        cfg.pki.shamir_shares = Some(shares);
        None
    } else {
        let pass = Password::new()
            .with_prompt("   Recovery kit passphrase (min 12 chars)")
            .with_confirmation("   Confirm passphrase", "Passphrases differ")
            .interact()?;
        Some(pass)
    };

    let window: String = Input::new()
        .with_prompt("4. Autonomous Ubuntu maintenance window (UTC)")
        .default(cfg.maintenance.window_utc.clone())
        .interact_text()?;
    cfg.maintenance.window_utc = window;

    if advanced {
        prompt_advanced(&mut cfg)?;
    }

    cfg.validate()?;
    Ok((cfg, passphrase))
}

fn prompt_advanced(cfg: &mut ClusterConfig) -> Result<()> {
    let wg_cidr: String = Input::new()
        .with_prompt("WireGuard private overlay CIDR")
        .default(cfg.network.wireguard_cidr.to_string())
        .interact_text()?;
    cfg.network.wireguard_cidr =
        wg_cidr.parse().context("invalid WireGuard CIDR")?;

    let pod_cidr: String = Input::new()
        .with_prompt("k3s Pod CIDR")
        .default(cfg.network.pod_cidr.to_string())
        .interact_text()?;
    cfg.network.pod_cidr = pod_cidr.parse().context("invalid Pod CIDR")?;

    let svc_cidr: String = Input::new()
        .with_prompt("k3s Service CIDR")
        .default(cfg.network.service_cidr.to_string())
        .interact_text()?;
    cfg.network.service_cidr =
        svc_cidr.parse().context("invalid Service CIDR")?;

    cfg.node0.hostname = Input::new()
        .with_prompt("Node 0 hostname")
        .default(cfg.node0.hostname.clone())
        .interact_text()?;

    let endpoint: String = Input::new()
        .with_prompt(
            "Optional Node 0 IP/hostname (blank = decide at bootstrap)",
        )
        .allow_empty(true)
        .default(cfg.node0.endpoint.clone())
        .interact_text()?;
    cfg.node0.endpoint = endpoint.trim().to_string();

    cfg.pki.user_cert_ttl_days = Input::new()
        .with_prompt("User certificate TTL (days)")
        .default(cfg.pki.user_cert_ttl_days)
        .interact_text()?;

    cfg.node0.keep_breakglass_ssh = Confirm::new()
        .with_prompt("Keep rate-limited break-glass SSH (TCP/22) on Node 0?")
        .default(cfg.node0.keep_breakglass_ssh)
        .interact()?;

    cfg.deploy_cert_manager = Confirm::new()
        .with_prompt("Deploy cert-manager wired to ucloud-ctl ACME on Day 1?")
        .default(cfg.deploy_cert_manager)
        .interact()?;
    Ok(())
}

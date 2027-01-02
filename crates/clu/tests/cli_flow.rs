use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use chrono::Utc;
use tempfile::TempDir;
use tokio::net::TcpListener;
use ucloud_bundle::{init_organization, BootstrapBundle};
use ucloud_core::{ClusterConfig, Role};
use ucloud_ctl::{serve_tls, AppState, MemoryStore};

const TEST_SUDO_PASSPHRASE: &str = "cli-flow-sudo-passphrase-2026";

fn run_clu(cfg_dir: &Path, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_clu"))
        .env("UCLOUD_CONFIG_DIR", cfg_dir)
        .args(args)
        .output()
        .expect("failed to execute clu binary")
}

fn enroll_test_sudo(admin_cfg: &Path, endpoint: &str) {
    let out = Command::new(env!("CARGO_BIN_EXE_clu"))
        .env("UCLOUD_CONFIG_DIR", admin_cfg)
        .env("UCLOUD_ELEVATION_PASSPHRASE", TEST_SUDO_PASSPHRASE)
        .args(["--endpoint", endpoint, "sudo", "enroll"])
        .output()
        .expect("failed to execute clu sudo enroll");
    assert_ok(&out, "clu sudo enroll");
}

fn run_clu_sudo(
    admin_cfg: &Path,
    endpoint: &str,
    sub_args: &[&str],
) -> std::process::Output {
    let clu_bin = env!("CARGO_BIN_EXE_clu");
    let mut args = vec![
        "--endpoint",
        endpoint,
        "sudo",
        "--",
        clu_bin,
        "--endpoint",
        endpoint,
    ];
    args.extend_from_slice(sub_args);
    Command::new(clu_bin)
        .env("UCLOUD_CONFIG_DIR", admin_cfg)
        .env("UCLOUD_ELEVATION_PASSPHRASE", TEST_SUDO_PASSPHRASE)
        .args(&args)
        .output()
        .expect("failed to execute clu sudo -- clu ...")
}

fn assert_ok(out: &std::process::Output, label: &str) {
    assert!(
        out.status.success(),
        "{label} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn seed_test_org_for_cli(work: &Path, admin_cfg_dir: &Path) -> PathBuf {
    let init_out = work.join("init-out");
    std::fs::create_dir_all(&init_out).unwrap();
    let cfg = ClusterConfig::with_defaults("acme", "alice", "127.0.0.1");
    let art = init_organization(&cfg, Some("correct-horse-battery")).unwrap();

    std::fs::write(
        init_out.join("manifest.json"),
        art.manifest.to_pretty_json().unwrap(),
    )
    .unwrap();
    std::fs::write(
        init_out.join("recovery-kit.ucloud-recovery.json"),
        serde_json::to_string_pretty(&art.recovery_kit).unwrap(),
    )
    .unwrap();
    std::fs::write(
        init_out.join("bootstrap-bundle.json"),
        serde_json::to_string_pretty(&art.bootstrap_bundle).unwrap(),
    )
    .unwrap();

    // Populate admin CLI context and local Org Root record directly.
    let ctx_dir = admin_cfg_dir.join("contexts").join("acme");
    std::fs::create_dir_all(&ctx_dir).unwrap();
    std::fs::write(
        ctx_dir.join("manifest.json"),
        art.manifest.to_pretty_json().unwrap(),
    )
    .unwrap();
    std::fs::write(ctx_dir.join("client.crt"), &art.admin_cert.chain_pem)
        .unwrap();
    std::fs::write(
        ctx_dir.join("client.key"),
        art.admin_cert.key_pem.as_deref().unwrap(),
    )
    .unwrap();
    let meta = serde_json::json!({
        "org_name": "acme",
        "username": "alice",
        "role": Role::OrgAdmin,
        "k8s_namespace": "u-alice",
        "cert_issued_at": Utc::now(),
        "cert_expires_at": art.admin_cert.expires_at,
        "endpoint_override": null,
    });
    std::fs::write(
        ctx_dir.join("context.json"),
        serde_json::to_string_pretty(&meta).unwrap(),
    )
    .unwrap();
    std::fs::write(admin_cfg_dir.join("active-context"), "acme").unwrap();

    let roots_dir = admin_cfg_dir.join("roots");
    std::fs::create_dir_all(&roots_dir).unwrap();
    let local_root = serde_json::json!({
        "version": 1,
        "org_id": art.manifest.authoritative.org_id,
        "network_id": art.manifest.authoritative.network_id,
        "cluster0_id": art.manifest.authoritative.cluster0_id,
        "config": cfg,
        "root_ca_cert_pem": art.manifest.authoritative.root_ca_cert_pem,
        "recovery_kit": art.recovery_kit,
    });
    std::fs::write(
        roots_dir.join("acme.root.json"),
        serde_json::to_string_pretty(&local_root).unwrap(),
    )
    .unwrap();

    init_out
}

async fn spawn_ctl_from_bundle(
    bundle_path: &Path,
) -> (String, tokio::task::JoinHandle<()>) {
    let raw = std::fs::read_to_string(bundle_path).unwrap();
    let bundle: BootstrapBundle = serde_json::from_str(&raw).unwrap();
    let state = AppState::seed_from_bundle(
        Arc::new(MemoryStore::default()),
        &bundle,
        None,
    )
    .await
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!(
        "https://127.0.0.1:{}",
        listener.local_addr().unwrap().port()
    );
    let server = tokio::spawn(async move {
        let _ = serve_tls(listener, state).await;
    });
    (endpoint, server)
}

fn verify_shellcheck(scripts: &[PathBuf]) {
    if Command::new("shellcheck")
        .arg("--version")
        .status()
        .is_err()
    {
        return;
    }
    for script in scripts {
        let sc = Command::new("shellcheck").arg(script).output().unwrap();
        assert_ok(&sc, &format!("shellcheck {}", script.display()));
    }
}

fn verify_offline_artifacts(admin_cfg: &Path, init_out: &Path) {
    let inspect = run_clu(
        admin_cfg,
        &[
            "manifest",
            "inspect",
            init_out.join("manifest.json").to_str().unwrap(),
        ],
    );
    assert_ok(&inspect, "manifest inspect");
    assert!(String::from_utf8_lossy(&inspect.stdout)
        .contains("Global Manifest VERIFIED"));

    let rec = run_clu(
        admin_cfg,
        &[
            "recovery",
            "verify",
            "--kit",
            init_out
                .join("recovery-kit.ucloud-recovery.json")
                .to_str()
                .unwrap(),
            "--passphrase",
            "correct-horse-battery",
        ],
    );
    assert_ok(&rec, "recovery verify");
}

#[test]
fn clu_init_stage1_is_secret_free_and_restores_from_24_words() {
    let work = TempDir::new().unwrap();
    let cfg_dir = work.path().join("cfg");
    let restore_cfg = work.path().join("restore-cfg");
    let init_out = work.path().join("stage1-out");
    let preseed_path = work.path().join("preseed.toml");
    let preseed =
        ClusterConfig::with_defaults("ovhlab", "alice", "203.0.113.10");
    std::fs::write(&preseed_path, preseed.to_toml().unwrap()).unwrap();

    let out = run_clu(
        &cfg_dir,
        &[
            "init",
            "--config",
            preseed_path.to_str().unwrap(),
            "--output-dir",
            init_out.to_str().unwrap(),
            "--passphrase",
            "correct-horse-battery",
        ],
    );
    assert_ok(&out, "clu init stage1");

    // Stage 1 cloud-init and post-install script must be tiny, install
    // ansible-core, and contain zero private keys or certificates.
    let ci =
        std::fs::read_to_string(init_out.join("cloud-init.yaml")).unwrap();
    assert!(ci.len() < 2048, "stage1 cloud-init too large: {}", ci.len());
    assert!(ci.contains("ansible-core"));
    assert!(!ci.contains("PRIVATE KEY"));
    assert!(!ci.contains("BEGIN CERTIFICATE"));
    let pi =
        std::fs::read_to_string(init_out.join("post-install.sh")).unwrap();
    assert!(pi.starts_with("#!/usr/bin/env bash"));
    assert!(pi.contains("ansible-core"));
    assert!(!pi.contains("PRIVATE KEY"));
    verify_shellcheck(&[init_out.join("post-install.sh")]);
    // Without --ssh-pubkey, autoinstall.yaml must NOT be emitted (avoids
    // producing an un-loginable bare-metal host).
    assert!(!init_out.join("autoinstall.yaml").exists());

    // Wallet-grade discipline: `clu init` must NEVER write plaintext
    // `paper-backup.txt` to disk by default (stdout only).
    assert!(!init_out.join("paper-backup.txt").exists());
    let init_stdout = String::from_utf8_lossy(&out.stdout).to_string();

    // Running `clu init` a second time for the same org without `--force`
    // must fail instead of destroying the existing Org Root record!
    let dup = run_clu(
        &cfg_dir,
        &[
            "init",
            "--config",
            preseed_path.to_str().unwrap(),
            "--output-dir",
            init_out.to_str().unwrap(),
            "--passphrase",
            "correct-horse-battery",
        ],
    );
    assert!(
        !dup.status.success(),
        "second clu init without --force must fail"
    );

    let verify_out = run_clu(
        &cfg_dir,
        &[
            "recovery",
            "verify",
            "--kit",
            init_out
                .join("recovery-kit.ucloud-recovery.json")
                .to_str()
                .unwrap(),
            "--passphrase",
            "correct-horse-battery",
        ],
    );
    assert_ok(&verify_out, "recovery verify");
    let verify_text = String::from_utf8_lossy(&verify_out.stdout);
    let orig_fp = verify_text
        .lines()
        .find_map(|l| l.strip_prefix("  Fingerprint: "))
        .unwrap()
        .trim();

    verify_restore_and_cleanup(
        &cfg_dir,
        &restore_cfg,
        &init_out,
        &init_stdout,
        orig_fp,
    );
}

fn verify_restore_and_cleanup(
    cfg_dir: &Path,
    restore_cfg: &Path,
    init_out: &Path,
    init_stdout: &str,
    orig_fp: &str,
) {
    assert!(init_stdout.contains("wireguard_cidr = "));
    assert!(init_stdout.contains("service_cidr   = "));
    assert!(init_stdout.contains("pod_cidr       = "));
    let (org_id, mnemonic) = parse_paper_backup(init_stdout);

    // Restoring without `--config` (or `--allow-default-network`) must refuse
    // instead of silently fabricating wrong static CIDRs.
    let missing_cfg_restore = run_clu(
        restore_cfg,
        &[
            "recovery",
            "restore",
            "--org-name",
            "ovhlab",
            "--org-id",
            &org_id,
            "--mnemonic",
            &mnemonic,
            "--passphrase",
            "new-restored-passphrase",
        ],
    );
    assert!(!missing_cfg_restore.status.success());

    let restored = run_clu(
        restore_cfg,
        &[
            "recovery",
            "restore",
            "--org-name",
            "ovhlab",
            "--org-id",
            &org_id,
            "--config",
            init_out.join("ucloud.toml").to_str().unwrap(),
            "--mnemonic",
            &mnemonic,
            "--passphrase",
            "new-restored-passphrase",
        ],
    );
    assert_ok(&restored, "clu recovery restore");
    let restored_text = String::from_utf8_lossy(&restored.stdout);
    assert!(
        restored_text.contains(orig_fp),
        "restored fingerprint did not match original {orig_fp}:\n{restored_text}"
    );

    // Custom `--output-dir` must be tracked by `recovery cleanup` AND
    // `--remove-local-root` must delete BOTH roots/<org>.root.json AND
    // recovery-kit.ucloud-recovery.json so zero root material remains.
    let cleanup = run_clu(
        cfg_dir,
        &[
            "recovery",
            "cleanup",
            "--org",
            "ovhlab",
            "--yes",
            "--remove-local-root",
        ],
    );
    assert_ok(&cleanup, "clu recovery cleanup custom output_dir");
    assert!(!init_out.join("paper-backup.txt").exists());
    assert!(!init_out.join("recovery-kit.ucloud-recovery.json").exists());
    assert!(!cfg_dir.join("roots").join("ovhlab.root.json").exists());
}

fn parse_paper_backup(paper: &str) -> (String, String) {
    let org_line = paper
        .lines()
        .find(|l| l.starts_with("Organization:"))
        .unwrap();
    let org_id = org_line
        .split('(')
        .nth(1)
        .unwrap()
        .trim_end_matches(')')
        .trim()
        .to_string();
    let mut numbered: Vec<(usize, String)> = Vec::new();
    for line in paper.lines() {
        let toks: Vec<&str> = line.split_whitespace().collect();
        let mut i = 0;
        while i + 1 < toks.len() {
            if let Some(num_str) = toks[i].strip_suffix('.') {
                if let Ok(num) = num_str.parse::<usize>() {
                    numbered.push((num, toks[i + 1].to_string()));
                    i += 2;
                    continue;
                }
            }
            i += 1;
        }
    }
    numbered.sort_by_key(|(n, _)| *n);
    assert_eq!(numbered.len(), 24, "expected 24 words in paper-backup.txt");
    let mnemonic = numbered
        .into_iter()
        .map(|(_, w)| w)
        .collect::<Vec<_>>()
        .join(" ");
    (org_id, mnemonic)
}

fn verify_ha_switch_cli(admin_cfg: &Path, endpoint: &str) {
    let st = run_clu(admin_cfg, &["--endpoint", endpoint, "status"]);
    assert_ok(&st, "clu status");
    let st_text = String::from_utf8_lossy(&st.stdout);
    assert!(st_text.contains("Organization: acme"));
    assert!(st_text.contains("HA Mode:      single-node"));

    // Adding a controller before `clu cluster enable-ha` must fail cleanly.
    let blocked_ctrl = run_clu_sudo(
        admin_cfg,
        endpoint,
        &[
            "node",
            "add",
            "node2",
            "--role",
            "controller",
            "--ssh",
            "ubuntu@127.0.0.1",
        ],
    );
    assert!(!blocked_ctrl.status.success());
    assert!(String::from_utf8_lossy(&blocked_ctrl.stderr)
        .contains("clu cluster enable-ha"));

    // Standing admin cert without `clu sudo` MUST be rejected on mutating admin ops!
    let standing_denied = run_clu(
        admin_cfg,
        &["--endpoint", endpoint, "cluster", "seal", "--force"],
    );
    assert!(!standing_denied.status.success());
    assert!(
        String::from_utf8_lossy(&standing_denied.stderr).contains("403"),
        "expected 403 Forbidden for standing cluster seal, got: {}",
        String::from_utf8_lossy(&standing_denied.stderr)
    );

    // Flip permanent one-way HA switch via `clu sudo -- clu cluster enable-ha`.
    let ha_on = run_clu_sudo(
        admin_cfg,
        endpoint,
        &[
            "cluster",
            "enable-ha",
            "--yes",
            "--passphrase",
            "correct-horse-battery",
        ],
    );
    assert_ok(&ha_on, "clu sudo -- clu cluster enable-ha");

    // Seal and temporarily unseal break-glass SSH via `clu sudo`.
    assert_ok(
        &run_clu_sudo(
            admin_cfg,
            endpoint,
            &["cluster", "seal", "--force", "--reason", "cli flow seal"],
        ),
        "clu sudo -- clu cluster seal",
    );
    assert_ok(
        &run_clu_sudo(
            admin_cfg,
            endpoint,
            &["cluster", "unseal", "--ttl", "30m"],
        ),
        "clu sudo -- clu cluster unseal",
    );
    let st_ha = run_clu(admin_cfg, &["--endpoint", endpoint, "status"]);
    assert_ok(&st_ha, "clu status after enable-ha");
    assert!(
        String::from_utf8_lossy(&st_ha.stdout).contains("HA Mode:      ha")
    );

    // Verify automatic client failover when the first endpoint is dead.
    let failover_eps = format!("https://127.0.0.1:1,{endpoint}");
    let st_failover =
        run_clu(admin_cfg, &["--endpoint", &failover_eps, "status"]);
    assert_ok(&st_failover, "clu status automatic failover");
    assert!(String::from_utf8_lossy(&st_failover.stdout)
        .contains("HA Mode:      ha"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn clu_cli_end_to_end_init_user_enroll_cert_and_node() {
    let work = TempDir::new().unwrap();
    let admin_cfg = work.path().join("admin-cfg");
    let bob_cfg = work.path().join("bob-cfg");
    let init_out = seed_test_org_for_cli(work.path(), &admin_cfg);
    verify_offline_artifacts(&admin_cfg, &init_out);

    let (endpoint, server) =
        spawn_ctl_from_bundle(&init_out.join("bootstrap-bundle.json")).await;
    enroll_test_sudo(&admin_cfg, &endpoint);
    verify_ha_switch_cli(&admin_cfg, &endpoint);

    let invite = work.path().join("bob.invite");
    assert_ok(
        &run_clu_sudo(
            &admin_cfg,
            &endpoint,
            &[
                "user",
                "add",
                "bob",
                "--role",
                "developer",
                "--out",
                invite.to_str().unwrap(),
            ],
        ),
        "clu sudo -- clu user add",
    );
    assert_ok(
        &run_clu(
            &bob_cfg,
            &["--endpoint", &endpoint, "enroll", invite.to_str().unwrap()],
        ),
        "clu enroll",
    );

    let cert_out = work.path().join("bob-certs");
    assert_ok(
        &run_clu(
            &bob_cfg,
            &[
                "--endpoint",
                &endpoint,
                "cert",
                "issue",
                "web",
                "--dns",
                "web.bob.svc.acme.ucloud",
                "--out-dir",
                cert_out.to_str().unwrap(),
            ],
        ),
        "clu cert issue",
    );
    assert!(cert_out.join("web.crt").exists());
    assert!(cert_out.join("web.key").exists());

    assert_ok(
        &run_clu(&bob_cfg, &["--endpoint", &endpoint, "cert", "renew"]),
        "clu cert renew",
    );
    verify_wg_whoami_and_reinvite(
        work.path(),
        &admin_cfg,
        &bob_cfg,
        &endpoint,
    );

    let node_out = work.path().join("worker-1");
    let bundle =
        add_pull_worker(&admin_cfg, &endpoint, "worker-1", &node_out, &[]);
    assert_eq!(bundle["claim_storage"], false, "erasing disks needs a flag");
    let bundle = add_pull_worker(
        &admin_cfg,
        &endpoint,
        "worker-2",
        &work.path().join("worker-2"),
        &["--storage"],
    );
    assert_eq!(bundle["claim_storage"], true);
    assert!(node_out.join("cloud-init.yaml").exists());
    assert!(node_out.join("join.sh").exists());
    verify_maintenance_cli(&admin_cfg, &endpoint);

    verify_shellcheck(&[node_out.join("join.sh")]);
    server.abort();
}

/// Adds a worker without SSH and returns what it is told when it joins.
fn add_pull_worker(
    admin_cfg: &Path,
    endpoint: &str,
    name: &str,
    out_dir: &Path,
    flags: &[&str],
) -> serde_json::Value {
    let out = out_dir.to_str().unwrap();
    let args = [&["node", "add", name, "--out-dir", out], flags].concat();
    assert_ok(
        &run_clu_sudo(admin_cfg, endpoint, &args),
        "clu sudo -- clu node add",
    );
    let raw = std::fs::read_to_string(out_dir.join("join-bundle.json"));
    serde_json::from_str(&raw.unwrap()).unwrap()
}

fn verify_wg_whoami_and_reinvite(
    work: &Path,
    admin_cfg: &Path,
    bob_cfg: &Path,
    endpoint: &str,
) {
    let bob_wg_conf = work.join("bob-wg.conf");
    assert_ok(
        &run_clu(
            bob_cfg,
            &[
                "--endpoint",
                endpoint,
                "wg",
                "config",
                "--device",
                "laptop",
                "--out",
                bob_wg_conf.to_str().unwrap(),
            ],
        ),
        "clu wg config",
    );
    let wg_text = std::fs::read_to_string(&bob_wg_conf).unwrap();
    assert!(wg_text.contains("PresharedKey = "));
    assert!(wg_text.contains("AllowedIPs = 10.90.0.0/16, 10.92.0.0/16"));

    let who = run_clu(bob_cfg, &["whoami"]);
    assert_ok(&who, "clu whoami");
    let who_text = String::from_utf8_lossy(&who.stdout);
    assert!(who_text.contains("Principal:    bob (role: developer)"));
    assert!(who_text.contains("WireGuard:    10.90."));

    let reinv_file = work.join("bob-reinv.invite");
    assert_ok(
        &run_clu_sudo(
            admin_cfg,
            endpoint,
            &[
                "user",
                "invite",
                "bob",
                "--out",
                reinv_file.to_str().unwrap(),
            ],
        ),
        "clu sudo -- clu user invite",
    );
    assert!(std::fs::read_to_string(&reinv_file)
        .unwrap()
        .starts_with("ucloud-invite-v1:"));
}

fn verify_maintenance_cli(admin_cfg: &Path, endpoint: &str) {
    let st = run_clu(
        admin_cfg,
        &["--endpoint", endpoint, "maintenance", "status"],
    );
    assert_ok(&st, "clu maintenance status");
    assert!(String::from_utf8_lossy(&st.stdout)
        .contains("Paused:              no"));

    assert_ok(
        &run_clu_sudo(
            admin_cfg,
            endpoint,
            &["maintenance", "pause", "--reason", "release freeze"],
        ),
        "clu sudo -- clu maintenance pause",
    );
    let paused = run_clu(
        admin_cfg,
        &["--endpoint", endpoint, "maintenance", "status"],
    );
    assert_ok(&paused, "clu maintenance status paused");
    let paused_out = String::from_utf8_lossy(&paused.stdout);
    assert!(paused_out.contains("Paused:              YES"));
    assert!(paused_out.contains("release freeze"));

    assert_ok(
        &run_clu_sudo(admin_cfg, endpoint, &["node", "reboot", "worker-1"]),
        "clu sudo -- clu node reboot worker-1",
    );
    let nodes = run_clu(admin_cfg, &["--endpoint", endpoint, "node", "list"]);
    assert_ok(&nodes, "clu node list");
    let nodes_text = String::from_utf8_lossy(&nodes.stdout);
    assert!(nodes_text.contains("NODE") && nodes_text.contains("ENDPOINT"));
    assert!(nodes_text.contains("reboot-scheduled"));

    let node_show = run_clu(
        admin_cfg,
        &["--endpoint", endpoint, "node", "show", "node1"],
    );
    assert_ok(&node_show, "clu node show node1");
    let node_show_text = String::from_utf8_lossy(&node_show.stdout);
    assert!(node_show_text.contains("Node:          node1"));
    assert!(node_show_text.contains("Endpoint:"));
    assert!(node_show_text.contains("Hardware:"));

    let user_show =
        run_clu(admin_cfg, &["--endpoint", endpoint, "user", "show"]);
    assert_ok(&user_show, "clu user show");
    let user_show_text = String::from_utf8_lossy(&user_show.stdout);
    assert!(user_show_text.contains("Principal:    alice"));
    assert!(user_show_text.contains("standing: developer"));

    let user_ls = run_clu(admin_cfg, &["--endpoint", endpoint, "user", "ls"]);
    assert_ok(&user_ls, "clu user ls");
    assert!(String::from_utf8_lossy(&user_ls.stdout).contains("USER"));

    let cert_ls = run_clu(admin_cfg, &["--endpoint", endpoint, "cert", "ls"]);
    assert_ok(&cert_ls, "clu cert ls");
    assert!(String::from_utf8_lossy(&cert_ls.stdout).contains("EXPIRES"));

    let wg_ls = run_clu(admin_cfg, &["--endpoint", endpoint, "wg", "ls"]);
    assert_ok(&wg_ls, "clu wg ls");
    assert!(String::from_utf8_lossy(&wg_ls.stdout).contains("DEVICE"));

    let cl_status =
        run_clu(admin_cfg, &["--endpoint", endpoint, "cluster", "status"]);
    assert_ok(&cl_status, "clu cluster status");
    assert!(String::from_utf8_lossy(&cl_status.stdout).contains("HA Mode:"));

    let manifest_show = run_clu(admin_cfg, &["manifest", "show"]);
    assert_ok(&manifest_show, "clu manifest show");
    assert!(String::from_utf8_lossy(&manifest_show.stdout)
        .contains("Global Manifest VERIFIED"));

    assert_ok(
        &run_clu_sudo(admin_cfg, endpoint, &["maintenance", "resume"]),
        "clu sudo -- clu maintenance resume",
    );
}

#[test]
fn clu_init_multi_org_offline_auto_allocates_disjoint_cidrs() {
    let work = TempDir::new().unwrap();
    let cfg_dir = work.path().join("cfg");

    let home_toml = work.path().join("home.toml");
    std::fs::write(
        &home_toml,
        "org_name = \"home\"\nadmin_username = \"alice\"\n",
    )
    .unwrap();
    let work_toml = work.path().join("work.toml");
    std::fs::write(
        &work_toml,
        "org_name = \"work\"\nadmin_username = \"alice\"\n",
    )
    .unwrap();

    let out_home = run_clu(
        &cfg_dir,
        &[
            "init",
            "--config",
            home_toml.to_str().unwrap(),
            "--passphrase",
            "home-passphrase-1234",
        ],
    );
    assert_ok(&out_home, "clu init home");

    let out_work = run_clu(
        &cfg_dir,
        &[
            "init",
            "--config",
            work_toml.to_str().unwrap(),
            "--passphrase",
            "work-passphrase-1234",
            "--write-recovery-plaintext",
        ],
    );
    assert_ok(&out_work, "clu init work");

    // Default `home` init must NOT write plaintext paper-backup.txt; explicit
    // `--write-recovery-plaintext` on `work` writes it and triggers warning.
    assert!(!cfg_dir
        .join("init")
        .join("home")
        .join("paper-backup.txt")
        .exists());
    assert!(cfg_dir
        .join("init")
        .join("work")
        .join("paper-backup.txt")
        .exists());

    verify_shamir_init_stdout_only(work.path(), &cfg_dir);

    let home_cfg = ClusterConfig::from_toml(
        &std::fs::read_to_string(
            cfg_dir.join("init").join("home").join("ucloud.toml"),
        )
        .unwrap(),
    )
    .unwrap();
    let work_cfg = ClusterConfig::from_toml(
        &std::fs::read_to_string(
            cfg_dir.join("init").join("work").join("ucloud.toml"),
        )
        .unwrap(),
    )
    .unwrap();

    assert_eq!(home_cfg.node0.endpoint, "");
    assert_eq!(work_cfg.node0.endpoint, "");
    assert_eq!(home_cfg.network.wireguard_cidr.prefix_len(), 20);
    assert_eq!(home_cfg.network.service_cidr.prefix_len(), 20);
    assert_eq!(home_cfg.network.pod_cidr.prefix_len(), 17);

    for a in home_cfg.network.cidrs() {
        for b in work_cfg.network.cidrs() {
            assert!(
                !ucloud_core::cidrs_overlap(a, b),
                "expected disjoint home ({a}) and work ({b}) CIDRs"
            );
        }
    }

    verify_context_list_plaintext_cleanup(&cfg_dir);
}

fn verify_context_list_plaintext_cleanup(cfg_dir: &Path) {
    // Unified `clu context list` must display both init-only orgs, their
    // allocated networks, NO plaintext warning for `home`, and a plaintext
    // warning for `work` (which opted into `--write-recovery-plaintext`).
    let list_before = run_clu(cfg_dir, &["context", "list"]);
    assert_ok(&list_before, "clu context list (init-only)");
    let list_before_text = String::from_utf8_lossy(&list_before.stdout);
    assert!(list_before_text.contains("home"));
    assert!(list_before_text.contains("work"));
    assert!(list_before_text.contains("init-only"));
    let home_line = list_before_text
        .lines()
        .find(|l| l.contains("home"))
        .unwrap();
    assert!(!home_line.contains("WARN: plaintext backup"));
    let work_line_before = list_before_text
        .lines()
        .find(|l| l.contains("work"))
        .unwrap();
    assert!(work_line_before.contains("WARN: plaintext backup"));

    // Clean up plaintext paper backup for `work` and verify warning clears.
    let cleanup =
        run_clu(cfg_dir, &["recovery", "cleanup", "--org", "work", "--yes"]);
    assert_ok(&cleanup, "clu recovery cleanup work");
    assert!(!cfg_dir
        .join("init")
        .join("work")
        .join("paper-backup.txt")
        .exists());
    let list_after = run_clu(cfg_dir, &["context", "list"]);
    assert_ok(&list_after, "clu context list after cleanup");
    let work_line_after = String::from_utf8_lossy(&list_after.stdout)
        .lines()
        .find(|l| l.contains("work"))
        .unwrap()
        .to_string();
    assert!(
        !work_line_after.contains("WARN: plaintext backup"),
        "expected work warning cleared, got: {work_line_after}"
    );
}

fn verify_shamir_init_stdout_only(work: &Path, cfg_dir: &Path) {
    let shamir_toml = work.join("shamir.toml");
    std::fs::write(
        &shamir_toml,
        "org_name = \"vault\"\nadmin_username = \"alice\"\n\
         [pki]\nshamir_threshold = 2\nshamir_shares = 3\n",
    )
    .unwrap();
    let out_shamir = run_clu(
        cfg_dir,
        &["init", "--config", shamir_toml.to_str().unwrap()],
    );
    assert_ok(&out_shamir, "clu init shamir");
    let shamir_stdout = String::from_utf8_lossy(&out_shamir.stdout);
    assert!(shamir_stdout.contains("Share 1/3: ucloud-share-v1:"));
    assert!(shamir_stdout.contains("Share 3/3: ucloud-share-v1:"));
    assert!(!cfg_dir
        .join("init")
        .join("vault")
        .join("shamir-share-1.txt")
        .exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn offline_kit_enables_ha_and_recovers_admin_without_local_root() {
    let work = TempDir::new().unwrap();
    let admin_cfg = work.path().join("admin-cfg");
    let init_out = seed_test_org_for_cli(work.path(), &admin_cfg);
    let (endpoint, server) =
        spawn_ctl_from_bundle(&init_out.join("bootstrap-bundle.json")).await;

    // Remove the local Org Root record to simulate offline-only custody on a
    // daily-driver workstation.
    let cleanup = run_clu(
        &admin_cfg,
        &[
            "recovery",
            "cleanup",
            "--org",
            "acme",
            "--yes",
            "--remove-local-root",
        ],
    );
    assert_ok(&cleanup, "clu recovery cleanup --remove-local-root");
    assert!(!admin_cfg.join("roots").join("acme.root.json").exists());

    // `clu context list` should report `root offline`.
    let ctx_list = run_clu(&admin_cfg, &["context", "list"]);
    assert_ok(&ctx_list, "clu context list root offline");
    assert!(String::from_utf8_lossy(&ctx_list.stdout).contains("root offline"));

    // Governance ceremony succeeds by passing `--kit` from offline storage
    // under an elevated `clu sudo` lease.
    enroll_test_sudo(&admin_cfg, &endpoint);
    let kit_path = init_out.join("recovery-kit.ucloud-recovery.json");
    let ha_on = run_clu_sudo(
        &admin_cfg,
        &endpoint,
        &[
            "cluster",
            "enable-ha",
            "--yes",
            "--kit",
            kit_path.to_str().unwrap(),
            "--passphrase",
            "correct-horse-battery",
        ],
    );
    assert_ok(&ha_on, "clu sudo -- clu cluster enable-ha --kit");

    // Break-glass admin cert recovery also works purely from `--kit`.
    // Also verify Finding 16 & 17: if an unrelated local root exists for `home`
    // and the `acme` context belongs to non-admin developer `bob`, `--kit` for
    // `acme` still ignores `home` and never tries to recover as `bob`!
    let bob_meta = serde_json::json!({
        "org_name": "acme",
        "username": "bob",
        "role": Role::Developer,
        "k8s_namespace": "u-bob",
        "cert_issued_at": Utc::now(),
        "cert_expires_at": Utc::now() + chrono::Duration::days(7),
        "endpoint_override": null,
    });
    std::fs::write(
        admin_cfg.join("contexts").join("acme").join("context.json"),
        serde_json::to_string_pretty(&bob_meta).unwrap(),
    )
    .unwrap();
    // Without local `acme` root and with a developer context, recovery must
    // refuse to use `bob` and ask for `--username` (never pulling `home`).
    let no_user = run_clu(
        &admin_cfg,
        &[
            "--endpoint",
            &endpoint,
            "recovery",
            "admin-cert",
            "--kit",
            kit_path.to_str().unwrap(),
            "--passphrase",
            "correct-horse-battery",
        ],
    );
    assert!(!no_user.status.success());
    assert!(String::from_utf8_lossy(&no_user.stderr)
        .contains("pass `--username <user>`"));

    let recovered = run_clu(
        &admin_cfg,
        &[
            "--endpoint",
            &endpoint,
            "recovery",
            "admin-cert",
            "--username",
            "alice",
            "--kit",
            kit_path.to_str().unwrap(),
            "--passphrase",
            "correct-horse-battery",
        ],
    );
    assert_ok(&recovered, "clu recovery admin-cert --kit");
    assert!(String::from_utf8_lossy(&recovered.stdout)
        .contains("Recovered org-admin certificate for `alice`"));

    server.abort();
}

#[test]
fn clu_context_show_and_delete_cover_init_only_and_enrolled_orgs() {
    let work = TempDir::new().unwrap();
    let cfg_dir = work.path().join("cfg");
    let custom_out = work.path().join("custom-out");
    std::fs::create_dir_all(&custom_out).unwrap();
    std::fs::write(custom_out.join("keep-me.txt"), "user file").unwrap();

    let toml_path = work.path().join("lab.toml");
    std::fs::write(
        &toml_path,
        "org_name = \"lab\"\nadmin_username = \"alice\"\n",
    )
    .unwrap();
    assert_ok(
        &run_clu(
            &cfg_dir,
            &[
                "init",
                "--config",
                toml_path.to_str().unwrap(),
                "--output-dir",
                custom_out.to_str().unwrap(),
                "--passphrase",
                "lab-passphrase-1234",
            ],
        ),
        "clu init lab",
    );

    // `clu init` must automatically make the newly created org active so
    // subsequent commands (`context show`, `bootstrap`, etc.) target it
    // without requiring an extra `clu context use` step.
    let list_immediately = run_clu(&cfg_dir, &["context", "list"]);
    assert_ok(&list_immediately, "clu context list right after init");
    assert!(
        String::from_utf8_lossy(&list_immediately.stdout).contains("* lab")
    );

    // `clu context use lab` must succeed for an `init-only` org, mark `* lab`
    // in `clu context list`, make `clu context show` default to `lab`, and
    // give an actionable not-yet-bootstrapped message on `clu status`.
    let use_lab = run_clu(&cfg_dir, &["context", "use", "lab"]);
    assert_ok(&use_lab, "clu context use lab (init-only)");
    let list_lab = run_clu(&cfg_dir, &["context", "list"]);
    assert_ok(&list_lab, "clu context list after use lab");
    assert!(String::from_utf8_lossy(&list_lab.stdout).contains("* lab"));

    let show_default = run_clu(&cfg_dir, &["context", "show"]);
    assert_ok(&show_default, "clu context show (active init-only)");
    assert!(String::from_utf8_lossy(&show_default.stdout)
        .contains("Organization:  lab (lab.ucloud)"));

    let status_init_only = run_clu(&cfg_dir, &["status"]);
    assert!(!status_init_only.status.success());
    assert!(String::from_utf8_lossy(&status_init_only.stderr)
        .contains("not yet bootstrapped"));

    // `clu context show lab` prints IDs, CIDRs, fingerprint, and local paths.
    let show = run_clu(&cfg_dir, &["context", "show", "lab"]);
    assert_ok(&show, "clu context show lab");
    let show_text = String::from_utf8_lossy(&show.stdout);
    assert!(show_text.contains("Organization:  lab (lab.ucloud)"));
    assert!(show_text.contains("State:         init-only"));
    assert!(show_text.contains("Org ID:        org_"));
    assert!(show_text.contains("Root FP:       "));
    assert!(show_text.contains("Network:       10."));
    assert!(show_text.contains("cloud-init.yaml"));
    assert!(show_text.contains("post-install.sh"));

    // `clu context delete lab --yes` removes init-only root + ucloud files
    // without touching unrelated user files in custom `--output-dir`.
    assert_ok(
        &run_clu(&cfg_dir, &["context", "delete", "lab", "--yes"]),
        "clu context delete lab",
    );
    assert!(!cfg_dir.join("roots").join("lab.root.json").exists());
    assert!(!cfg_dir.join("active-context").exists());
    assert!(!custom_out
        .join("recovery-kit.ucloud-recovery.json")
        .exists());
    assert!(!custom_out.join("post-install.sh").exists());
    assert!(custom_out.join("keep-me.txt").exists());

    // Even if `active-context` is removed, a sole enrolled context must work
    // automatically without passing `--org`.
    let enrolled_cfg = work.path().join("enrolled-cfg");
    let _ = seed_test_org_for_cli(work.path(), &enrolled_cfg);
    std::fs::remove_file(enrolled_cfg.join("active-context")).unwrap();
    let who_sole = run_clu(&enrolled_cfg, &["whoami"]);
    assert_ok(&who_sole, "clu whoami without active-context (sole org)");
    assert!(String::from_utf8_lossy(&who_sole.stdout)
        .contains("Organization: acme (acme.ucloud)"));
    assert_ok(
        &run_clu(&enrolled_cfg, &["context", "use", "acme"]),
        "clu context use acme",
    );

    // For an enrolled org, `context delete` removes only context by default
    // and keeps the local Org Root unless `--purge-root` is passed.
    let show_enr = run_clu(&enrolled_cfg, &["context", "show"]);
    assert_ok(&show_enr, "clu context show enrolled");
    let show_enr_text = String::from_utf8_lossy(&show_enr.stdout);
    assert!(show_enr_text.contains("enrolled (org-admin, active)"));
    assert!(show_enr_text.contains("Principal:     alice"));

    assert_ok(
        &run_clu(&enrolled_cfg, &["context", "delete", "acme", "--yes"]),
        "clu context delete acme (context only)",
    );
    assert!(!enrolled_cfg.join("contexts").join("acme").exists());
    assert!(!enrolled_cfg.join("active-context").exists());
    assert!(enrolled_cfg.join("roots").join("acme.root.json").exists());

    assert_ok(
        &run_clu(
            &enrolled_cfg,
            &["context", "rm", "acme", "--purge-root", "--yes"],
        ),
        "clu context rm acme --purge-root",
    );
    assert!(!enrolled_cfg.join("roots").join("acme.root.json").exists());
}

const PTY_SUDO_TEST_SCRIPT: &str = r#"
import os, pty, select, sys

clu, cfg, ep, pw = sys.argv[1:5]
shell_cmd = f"""
set -e
UCLOUD_CONFIG_DIR="{cfg}" UCLOUD_ELEVATION_PASSPHRASE="{pw}" "{clu}" --endpoint "{ep}" sudo
UCLOUD_CONFIG_DIR="{cfg}" "{clu}" --endpoint "{ep}" cluster seal --force
UCLOUD_CONFIG_DIR="{cfg}" "{clu}" --endpoint "{ep}" sudo -- "{clu}" --endpoint "{ep}" cluster unseal --ttl 5m
UCLOUD_CONFIG_DIR="{cfg}" "{clu}" --endpoint "{ep}" sudo -k
if UCLOUD_CONFIG_DIR="{cfg}" "{clu}" --endpoint "{ep}" cluster seal --force; then
  echo "UNEXPECTED_AFTER_DROP"
  exit 99
fi
echo "PTY_SUDO_OK"
"""
pid, fd = pty.fork()
if pid == 0:
    os.execvp("/bin/sh", ["/bin/sh", "-c", shell_cmd])
out = bytearray()
while True:
    try:
        r, _, _ = select.select([fd], [], [], 30)
        if not r:
            break
        chunk = os.read(fd, 4096)
        if not chunk:
            break
        out.extend(chunk)
    except OSError:
        break
_, status = os.waitpid(pid, 0)
sys.stdout.buffer.write(out)
sys.exit(os.waitstatus_to_exitcode(status))
"#;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bare_clu_sudo_elevates_without_extra_shell_and_drops_on_k() {
    use std::io::Write as _;
    use std::process::Stdio;

    let work = TempDir::new().unwrap();
    let admin_cfg = work.path().join("admin-cfg");
    let init_out = seed_test_org_for_cli(work.path(), &admin_cfg);
    let (endpoint, server) =
        spawn_ctl_from_bundle(&init_out.join("bootstrap-bundle.json")).await;

    enroll_test_sudo(&admin_cfg, &endpoint);

    // Standing admin without `clu sudo` must be denied mutating admin ops.
    let denied = run_clu(
        &admin_cfg,
        &["--endpoint", &endpoint, "cluster", "seal", "--force"],
    );
    assert!(!denied.status.success());

    // 1. Inside a real PTY session: bare `clu sudo` elevates this terminal in
    //    tmpfs with NO extra shell; direct `clu` and `clu sudo -- ...` both
    //    succeed without re-prompting; `clu sudo -k` drops immediately.
    let clu_bin = env!("CARGO_BIN_EXE_clu");
    let pty_out = Command::new("python3")
        .args([
            "-c",
            PTY_SUDO_TEST_SCRIPT,
            clu_bin,
            admin_cfg.to_str().unwrap(),
            &endpoint,
            TEST_SUDO_PASSPHRASE,
        ])
        .output()
        .expect("running PTY sudo test via python3");
    assert_ok(
        &pty_out,
        "bare `clu sudo` PTY elevation without extra shell",
    );
    let pty_stdout = String::from_utf8_lossy(&pty_out.stdout);
    assert!(
        pty_stdout.contains("Break-glass SSH sealed cluster-wide")
            && pty_stdout.contains("Break-glass SSH temporarily unsealed")
            && pty_stdout.contains("PTY_SUDO_OK"),
        "expected full bare-sudo -> direct clu -> cached sudo -> drop flow:\n{pty_stdout}"
    );

    // 2. Explicit `clu sudo -s` launches an elevated subshell and revokes on exit.
    let mut child = Command::new(clu_bin)
        .env("UCLOUD_CONFIG_DIR", &admin_cfg)
        .env("UCLOUD_ELEVATION_PASSPHRASE", TEST_SUDO_PASSPHRASE)
        .env("SHELL", "/bin/sh")
        .args(["--endpoint", &endpoint, "sudo", "-s"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawning `clu sudo -s`");

    let script = format!(
        "test -n \"$UCLOUD_ELEVATION_LEASE\" && \
         test -n \"$KUBECONFIG\" && \
         \"{clu_bin}\" --endpoint \"{endpoint}\" cluster seal --force\n"
    );
    child
        .stdin
        .take()
        .unwrap()
        .write_all(script.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_ok(&out, "`clu sudo -s` elevated shell");
    assert!(String::from_utf8_lossy(&out.stdout)
        .contains("Break-glass SSH sealed cluster-wide"));

    let status =
        run_clu(&admin_cfg, &["--endpoint", &endpoint, "sudo", "status"]);
    assert_ok(&status, "clu sudo status after shell exit");
    assert!(String::from_utf8_lossy(&status.stdout)
        .contains("Active leases:  none"));

    server.abort();
}

fn run_clu_sudo_oneshot(
    cfg_dir: &Path,
    endpoint: &str,
    sub_args: &[&str],
) -> std::process::Output {
    let clu_bin = env!("CARGO_BIN_EXE_clu");
    let mut args = vec![
        "--endpoint",
        endpoint,
        "sudo",
        "--no-cache",
        "--",
        clu_bin,
        "--endpoint",
        endpoint,
    ];
    args.extend_from_slice(sub_args);
    Command::new(clu_bin)
        .env("UCLOUD_CONFIG_DIR", cfg_dir)
        .env("UCLOUD_ELEVATION_PASSPHRASE", TEST_SUDO_PASSPHRASE)
        .args(&args)
        .output()
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn clu_user_quota_and_node_ux_flows_work_end_to_end() {
    let work = TempDir::new().unwrap();
    let admin_cfg = work.path().join("admin-cfg");
    let init_out = seed_test_org_for_cli(work.path(), &admin_cfg);
    let (endpoint, server) =
        spawn_ctl_from_bundle(&init_out.join("bootstrap-bundle.json")).await;

    enroll_test_sudo(&admin_cfg, &endpoint);

    let st = run_clu(&admin_cfg, &["--endpoint", &endpoint, "status"]);
    assert_ok(&st, "clu status");
    assert!(String::from_utf8_lossy(&st.stdout).contains("User Quota:"));

    let u_show =
        run_clu(&admin_cfg, &["--endpoint", &endpoint, "user", "show"]);
    assert_ok(&u_show, "clu user show");
    assert!(String::from_utf8_lossy(&u_show.stdout).contains("Quota:"));

    let q_show = run_clu(
        &admin_cfg,
        &["--endpoint", &endpoint, "user", "quota", "show"],
    );
    assert_ok(&q_show, "clu user quota show");
    assert!(String::from_utf8_lossy(&q_show.stdout)
        .contains("Source:          cluster default"));

    // Standing admin cannot mutate quota (ZSP).
    let denied = run_clu(
        &admin_cfg,
        &[
            "--endpoint",
            &endpoint,
            "user",
            "quota",
            "set",
            "alice",
            "--cpu",
            "24",
            "--memory",
            "96Gi",
        ],
    );
    assert!(!denied.status.success());

    // Elevated admin sets per-user override with --cpu/--memory shorthands.
    let quota_set = run_clu_sudo_oneshot(
        &admin_cfg,
        &endpoint,
        &[
            "user",
            "quota",
            "set",
            "alice",
            "--cpu",
            "24",
            "--memory",
            "96Gi",
            "--max-pods",
            "64",
        ],
    );
    assert_ok(&quota_set, "clu sudo user quota set");
    let quota_set_stdout = String::from_utf8_lossy(&quota_set.stdout);
    assert!(quota_set_stdout.contains("Updated quota override for `alice`"));
    assert!(quota_set_stdout.contains("RAM req=96Gi / lim=96Gi"));

    let q_after = run_clu(
        &admin_cfg,
        &["--endpoint", &endpoint, "user", "quota", "show", "alice"],
    );
    assert_ok(&q_after, "clu user quota show after set");
    let q_after_out = String::from_utf8_lossy(&q_after.stdout);
    assert!(q_after_out.contains("per-user override"));
    assert!(q_after_out.contains("requests=96Gi, limits=96Gi"));
    assert!(q_after_out.contains("Max Pods:        64"));

    // Reset restores cluster default.
    let quota_reset = run_clu_sudo_oneshot(
        &admin_cfg,
        &endpoint,
        &["user", "quota", "reset", "alice"],
    );
    assert_ok(&quota_reset, "clu sudo user quota reset");
    assert!(String::from_utf8_lossy(&quota_reset.stdout)
        .contains("Reset quota for `alice`"));

    let nl = run_clu(&admin_cfg, &["--endpoint", &endpoint, "node", "list"]);
    assert_ok(&nl, "clu node list");
    assert!(String::from_utf8_lossy(&nl.stdout).contains("STORAGE"));

    let ns_all = run_clu(
        &admin_cfg,
        &["--endpoint", &endpoint, "node", "show", "--all"],
    );
    assert_ok(&ns_all, "clu node show --all");
    assert!(String::from_utf8_lossy(&ns_all.stdout).contains("Node:"));

    server.abort();
}

const PTY_TOTP_TEST_SCRIPT: &str = r#"
import base64, hashlib, hmac, os, pty, re, select, struct, subprocess, sys, time

clu_bin, cfg_dir, endpoint = sys.argv[1:4]
env = os.environ.copy()
env["UCLOUD_CONFIG_DIR"] = cfg_dir
env.pop("UCLOUD_ELEVATION_PASSPHRASE", None)

def totp_code(secret_b32: str, step: int) -> str:
    pad = "=" * ((8 - len(secret_b32) % 8) % 8)
    key = base64.b32decode(secret_b32 + pad, casefold=True)
    msg = struct.pack(">Q", step)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    off = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[off:off+4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"

def run_pty(args, feed_fn):
    master, slave = pty.openpty()
    proc = subprocess.Popen(
        [clu_bin, "--endpoint", endpoint, *args],
        stdin=slave, stdout=slave, stderr=slave, env=env, close_fds=True,
    )
    os.close(slave)
    buf = ""
    fed = False
    deadline = time.time() + 20
    while time.time() < deadline:
        r, _, _ = select.select([master], [], [], 0.2)
        if r:
            try:
                chunk = os.read(master, 4096).decode("utf-8", "replace")
            except OSError:
                break
            if not chunk:
                break
            buf += chunk
            if not fed:
                to_send = feed_fn(buf)
                if to_send is not None:
                    os.write(master, (to_send + "\n").encode())
                    fed = True
        elif proc.poll() is not None:
            break
    os.close(master)
    rc = proc.wait(timeout=10)
    return rc, buf

now_step = int(time.time()) // 30
secret_holder = []

def feed_enroll(buf: str):
    m = re.search(r"Secret \(Base32\):\s*([A-Z2-7]+)", buf)
    if m and "6-digit code" in buf:
        secret_holder.append(m.group(1))
        # Enroll using previous 30s window (valid under +/-1 skew) so current
        # window is immediately usable for elevation without a 30s sleep!
        return totp_code(m.group(1), now_step - 1)
    return None

rc, out = run_pty(["sudo", "enroll", "--factor", "totp"], feed_enroll)
assert rc == 0 and "Enrolled RFC 6238 TOTP" in out, f"enroll failed ({rc}):\n{out}"
secret = secret_holder[0]
cur_code = totp_code(secret, now_step)

# Elevate with current-window TOTP code -> must succeed!
rc2, out2 = run_pty(
    ["sudo", "--factor", "totp", "--no-cache", "--", clu_bin, "--endpoint", endpoint, "cluster", "seal", "--force"],
    lambda b: cur_code if "6-digit TOTP code" in b else None,
)
assert rc2 == 0 and "Break-glass SSH sealed cluster-wide" in out2, f"totp sudo failed ({rc2}):\n{out2}"

# Replaying the exact same TOTP code must be rejected!
rc3, out3 = run_pty(
    ["sudo", "--factor", "totp", "--no-cache", "--", clu_bin, "--endpoint", endpoint, "cluster", "seal", "--force"],
    lambda b: cur_code if "6-digit TOTP code" in b else None,
)
assert rc3 != 0, f"replayed TOTP code unexpectedly succeeded:\n{out3}"
print("PTY_TOTP_OK")
"#;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn clu_sudo_totp_enroll_elevate_and_replay_rejection_work_in_pty() {
    let work = TempDir::new().unwrap();
    let admin_cfg = work.path().join("admin-cfg");
    let init_out = seed_test_org_for_cli(work.path(), &admin_cfg);
    let (endpoint, server) =
        spawn_ctl_from_bundle(&init_out.join("bootstrap-bundle.json")).await;

    let clu_bin = env!("CARGO_BIN_EXE_clu");
    let pty_out = Command::new("python3")
        .args([
            "-c",
            PTY_TOTP_TEST_SCRIPT,
            clu_bin,
            admin_cfg.to_str().unwrap(),
            &endpoint,
        ])
        .output()
        .expect("running PTY TOTP test via python3");
    assert_ok(&pty_out, "clu sudo --factor totp PTY E2E");
    assert!(
        String::from_utf8_lossy(&pty_out.stdout).contains("PTY_TOTP_OK"),
        "missing PTY_TOTP_OK:\n{}",
        String::from_utf8_lossy(&pty_out.stdout)
    );

    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn clu_df_storage_pools_and_node_site_flows_work_end_to_end() {
    let work = TempDir::new().unwrap();
    let admin_cfg = work.path().join("admin-cfg");
    let init_out = seed_test_org_for_cli(work.path(), &admin_cfg);
    let (endpoint, server) =
        spawn_ctl_from_bundle(&init_out.join("bootstrap-bundle.json")).await;
    enroll_test_sudo(&admin_cfg, &endpoint);

    // Standing user can inspect `clu df` and `clu df --nodes`.
    let df0 = run_clu(&admin_cfg, &["--endpoint", &endpoint, "df"]);
    assert_ok(&df0, "clu df");
    let df0_txt = String::from_utf8_lossy(&df0.stdout);
    assert!(df0_txt.contains("Storage Engine: longhorn"));
    assert!(df0_txt.contains("default"));
    assert!(df0_txt.contains("scratch"));
    assert!(df0_txt.contains("ucloud (default)"));

    let df_nodes =
        run_clu(&admin_cfg, &["--endpoint", &endpoint, "df", "--nodes"]);
    assert_ok(&df_nodes, "clu df --nodes");
    assert!(String::from_utf8_lossy(&df_nodes.stdout).contains("node1"));

    // Standing user is denied mutating storage pools or node site without `clu sudo`.
    let denied = run_clu(
        &admin_cfg,
        &[
            "--endpoint",
            &endpoint,
            "storage",
            "pool",
            "create",
            "fast",
            "--site",
            "east",
            "--media",
            "nvme",
            "--replicas",
            "2",
        ],
    );
    assert!(!denied.status.success());
    let denied_err = String::from_utf8_lossy(&denied.stderr);
    assert!(
        denied_err.contains("403") && denied_err.contains("clu sudo"),
        "expected 403 + clu sudo hint, got: {denied_err}"
    );

    let denied_site = run_clu(
        &admin_cfg,
        &["--endpoint", &endpoint, "node", "set-site", "node1", "east"],
    );
    assert!(!denied_site.status.success());
    let denied_site_err = String::from_utf8_lossy(&denied_site.stderr);
    assert!(
        denied_site_err.contains("403")
            && denied_site_err.contains("clu sudo"),
        "expected 403 + clu sudo hint, got: {denied_site_err}"
    );

    // Elevated admin sets node1 site to `east` -> `east` auto-becomes default pool.
    let set_site = run_clu_sudo(
        &admin_cfg,
        &endpoint,
        &["node", "set-site", "node1", "east"],
    );
    assert_ok(&set_site, "clu sudo clu node set-site node1 east");
    assert!(String::from_utf8_lossy(&set_site.stdout)
        .contains("site set to `east`"));

    let df1 = run_clu(&admin_cfg, &["--endpoint", &endpoint, "df"]);
    assert_ok(&df1, "clu df after set-site");
    let df1_txt = String::from_utf8_lossy(&df1.stdout);
    assert!(df1_txt.contains("ucloud-east (default)"));

    let df_site = run_clu(
        &admin_cfg,
        &["--endpoint", &endpoint, "df", "--site", "east"],
    );
    assert_ok(&df_site, "clu df --site east");
    assert!(String::from_utf8_lossy(&df_site.stdout).contains("ucloud-east"));

    let df_vols =
        run_clu(&admin_cfg, &["--endpoint", &endpoint, "df", "--volumes"]);
    assert_ok(&df_vols, "clu df --volumes");
    assert!(String::from_utf8_lossy(&df_vols.stdout)
        .contains("No persistent volumes found."));

    // Elevated admin creates, lists, shows, updates, promotes default, and deletes.
    assert_storage_pool_crud_and_protections(&admin_cfg, &endpoint);

    server.abort();
}

fn assert_storage_pool_crud_and_protections(
    admin_cfg: &std::path::Path,
    endpoint: &str,
) {
    let create = run_clu_sudo(
        admin_cfg,
        endpoint,
        &[
            "storage",
            "pool",
            "create",
            "fast",
            "--site",
            "east",
            "--media",
            "nvme",
            "--replicas",
            "2",
        ],
    );
    assert_ok(&create, "clu storage pool create fast");
    assert!(String::from_utf8_lossy(&create.stdout)
        .contains("StorageClass `ucloud-fast`"));

    let pool_list = run_clu(
        admin_cfg,
        &["--endpoint", endpoint, "storage", "pool", "list"],
    );
    assert_ok(&pool_list, "clu storage pool list");
    assert!(String::from_utf8_lossy(&pool_list.stdout).contains("ucloud-fast"));

    let show = run_clu(
        admin_cfg,
        &["--endpoint", endpoint, "storage", "pool", "show", "fast"],
    );
    assert_ok(&show, "clu storage pool show fast");
    assert!(
        String::from_utf8_lossy(&show.stdout).contains("Media:          nvme")
    );

    // Empty `storage pool update` with no flags must fail client-side.
    let empty_upd = run_clu_sudo(
        admin_cfg,
        endpoint,
        &["storage", "pool", "update", "fast"],
    );
    assert!(!empty_upd.status.success());

    let upd = run_clu_sudo(
        admin_cfg,
        endpoint,
        &["storage", "pool", "update", "fast", "--replicas", "3"],
    );
    assert_ok(&upd, "clu storage pool update fast");
    assert!(String::from_utf8_lossy(&upd.stdout).contains("replicas=3"));

    // Promote `fast` to default, verify protected deletes fail, then restore `east`.
    let set_def = run_clu_sudo(
        admin_cfg,
        endpoint,
        &["storage", "pool", "set-default", "fast"],
    );
    assert_ok(&set_def, "clu storage pool set-default fast");
    assert!(String::from_utf8_lossy(&set_def.stdout)
        .contains("Default storage pool set to `fast`"));

    for protected in ["fast", "scratch", "east"] {
        let res = run_clu_sudo(
            admin_cfg,
            endpoint,
            &["storage", "pool", "delete", protected],
        );
        assert!(
            !res.status.success(),
            "deleting protected pool `{protected}` should fail"
        );
    }

    let restore_def = run_clu_sudo(
        admin_cfg,
        endpoint,
        &["storage", "pool", "set-default", "east"],
    );
    assert_ok(&restore_def, "clu storage pool set-default east");

    let del = run_clu_sudo(
        admin_cfg,
        endpoint,
        &["storage", "pool", "delete", "fast"],
    );
    assert_ok(&del, "clu storage pool delete fast");
    assert!(String::from_utf8_lossy(&del.stdout)
        .contains("Deleted storage pool `fast`"));
}

/// Stand-in for `sudo` that maps `/etc/wireguard` into `$FAKE_ROOT` and, like
/// Ubuntu 26.04's AppArmor profile, denies `wg-quick` any config outside it.
const FAKE_CONFINED_SUDO: &str = r#"#!/bin/sh
set -eu
echo "$*" >> "$FAKE_ROOT/sudo.log"
case "$1" in
install)
    mkdir -p "$FAKE_ROOT/etc/wireguard"
    install -m "$4" "$5" "$FAKE_ROOT$6"
    ;;
wg-quick)
    case "$3" in
    /etc/wireguard/*) cat "$FAKE_ROOT$3" > "$FAKE_ROOT/last-read.conf" ;;
    *) echo "wg-quick: $3: Permission denied" >&2; exit 1 ;;
    esac
    ;;
rm) rm -f "$FAKE_ROOT$3" ;;
*) echo "unexpected sudo command: $*" >&2; exit 1 ;;
esac
"#;

fn write_executable(path: &Path, script: &str) {
    std::fs::write(path, script).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))
        .unwrap();
}

fn run_clu_with_confined_sudo(
    cfg_dir: &Path,
    fake_root: &Path,
    args: &[&str],
) -> std::process::Output {
    let host_path = std::env::var("PATH").unwrap();
    Command::new(env!("CARGO_BIN_EXE_clu"))
        .env("UCLOUD_CONFIG_DIR", cfg_dir)
        .env("FAKE_ROOT", fake_root)
        .env("PATH", format!("{}/bin:{host_path}", fake_root.display()))
        .args(args)
        .output()
        .expect("failed to execute clu binary")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn clu_wg_up_and_down_work_under_ubuntu_apparmor_confinement() {
    let work = TempDir::new().unwrap();
    let cfg_dir = work.path().join("admin-cfg");
    let init_out = seed_test_org_for_cli(work.path(), &cfg_dir);
    let (endpoint, server) =
        spawn_ctl_from_bundle(&init_out.join("bootstrap-bundle.json")).await;

    let fake_root = work.path().join("fake-root");
    let bin_dir = fake_root.join("bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    write_executable(&bin_dir.join("sudo"), FAKE_CONFINED_SUDO);
    // Keeps `clu` on its unprivileged `sudo` path when CI runs as root.
    write_executable(&bin_dir.join("id"), "#!/bin/sh\necho 1000\n");

    let up = run_clu_with_confined_sudo(
        &cfg_dir,
        &fake_root,
        &["--endpoint", &endpoint, "wg", "up"],
    );
    assert_ok(&up, "clu wg up");
    let staged = fake_root.join("etc/wireguard/uc-acme.conf");
    let mode = std::fs::metadata(&staged).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600, "staged config holds a private key");
    assert_eq!(
        std::fs::read_to_string(fake_root.join("last-read.conf")).unwrap(),
        std::fs::read_to_string(cfg_dir.join("contexts/acme/uc-acme.conf"))
            .unwrap(),
    );

    let down =
        run_clu_with_confined_sudo(&cfg_dir, &fake_root, &["wg", "down"]);
    assert_ok(&down, "clu wg down");
    assert!(!staged.exists(), "`clu wg down` left a staged private key");
    let log = std::fs::read_to_string(fake_root.join("sudo.log")).unwrap();
    assert!(
        log.contains("wg-quick down /etc/wireguard/uc-acme.conf"),
        "sudo log:\n{log}"
    );
    server.abort();
}

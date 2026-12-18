use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use tempfile::TempDir;
use tokio::net::TcpListener;
use ucloud_bundle::BootstrapBundle;
use ucloud_core::ClusterConfig;
use ucloud_ctl::{serve_tls, AppState, MemoryStore};

fn run_clu(cfg_dir: &Path, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_clu"))
        .env("UCLOUD_CONFIG_DIR", cfg_dir)
        .args(args)
        .output()
        .expect("failed to execute clu binary")
}

fn assert_ok(out: &std::process::Output, label: &str) {
    assert!(
        out.status.success(),
        "{label} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn init_preseed_org(work: &Path, admin_cfg_dir: &Path) -> PathBuf {
    let init_out = work.join("init-out");
    let preseed_path = work.join("preseed.toml");
    let preseed = ClusterConfig::with_defaults("acme", "alice", "127.0.0.1");
    std::fs::write(&preseed_path, preseed.to_toml().unwrap()).unwrap();

    let out = run_clu(
        admin_cfg_dir,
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
    assert_ok(&out, "clu init");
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn clu_cli_end_to_end_init_user_enroll_cert_and_node() {
    let work = TempDir::new().unwrap();
    let admin_cfg = work.path().join("admin-cfg");
    let bob_cfg = work.path().join("bob-cfg");
    let init_out = init_preseed_org(work.path(), &admin_cfg);
    verify_offline_artifacts(&admin_cfg, &init_out);

    let (endpoint, server) =
        spawn_ctl_from_bundle(&init_out.join("bootstrap-bundle.json")).await;

    let st = run_clu(&admin_cfg, &["--endpoint", &endpoint, "status"]);
    assert_ok(&st, "clu status");
    assert!(String::from_utf8_lossy(&st.stdout).contains("Organization: acme"));

    let invite = work.path().join("bob.invite");
    assert_ok(
        &run_clu(
            &admin_cfg,
            &[
                "--endpoint",
                &endpoint,
                "user",
                "add",
                "bob",
                "--role",
                "developer",
                "--out",
                invite.to_str().unwrap(),
            ],
        ),
        "clu user add",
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

    let node_out = work.path().join("worker-1");
    assert_ok(
        &run_clu(
            &admin_cfg,
            &[
                "--endpoint",
                &endpoint,
                "node",
                "add",
                "worker-1",
                "--out-dir",
                node_out.to_str().unwrap(),
            ],
        ),
        "clu node add",
    );
    assert!(node_out.join("cloud-init.yaml").exists());
    assert!(node_out.join("join.sh").exists());

    verify_shellcheck(&[
        init_out.join("bootstrap.sh"),
        node_out.join("join.sh"),
    ]);
    server.abort();
}

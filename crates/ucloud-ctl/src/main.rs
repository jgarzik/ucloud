use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use tokio::net::TcpListener;
use tracing::info;
use ucloud_bundle::BootstrapBundle;
use ucloud_ctl::{
    serve_tls, AppState, ControllerKeys, EtcdStore, MemoryStore,
};

#[derive(Parser)]
#[command(
    name = "ucloud-ctl",
    version,
    about = "Unprivileged Cluster 0 controller, CA, and WireGuard coordinator"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the Cluster 0 mTLS HTTPS/JSON API and ACME issuer.
    Serve {
        /// Directory containing controller keys and optional first-boot seed.
        #[arg(long, default_value = "/var/lib/ucloud/ctl")]
        state_dir: PathBuf,

        /// Socket address to listen on.
        #[arg(long, default_value = "0.0.0.0:8443")]
        listen: SocketAddr,

        /// Dedicated `ucloud-etcd` endpoint (omit only with `--in-memory`).
        #[arg(long, default_value = "https://127.0.0.1:2479")]
        etcd_endpoint: String,

        /// Optional k3s kubeconfig path for automatic user namespace sync.
        #[arg(long, default_value = "/etc/rancher/k3s/k3s.yaml")]
        kubeconfig: PathBuf,

        /// Use in-memory storage (development and testing only).
        #[arg(long)]
        in_memory: bool,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".into()),
        )
        .init();

    let cli = Cli::parse();
    match cli.command {
        Commands::Serve {
            state_dir,
            listen,
            etcd_endpoint,
            kubeconfig,
            in_memory,
        } => {
            run_serve(
                &state_dir,
                listen,
                &etcd_endpoint,
                &kubeconfig,
                in_memory,
            )
            .await
        }
    }
}

async fn run_serve(
    state_dir: &Path,
    listen: SocketAddr,
    etcd_endpoint: &str,
    kubeconfig: &Path,
    in_memory: bool,
) -> Result<()> {
    let keys_path = state_dir.join("controller-keys.json");
    let seed_path = state_dir.join("seed-bundle.json");
    let keys_raw = std::fs::read_to_string(&keys_path)
        .with_context(|| format!("reading {}", keys_path.display()))?;
    let keys: ControllerKeys = serde_json::from_str(&keys_raw)?;

    let store: Arc<dyn ucloud_ctl::StateStore> = if in_memory {
        Arc::new(MemoryStore::default())
    } else {
        let etcd_ca = std::fs::read_to_string(state_dir.join("ca.crt"))
            .context("reading etcd CA bundle")?;
        let etcd_cert =
            std::fs::read_to_string(state_dir.join("etcd-client.crt"))
                .context("reading etcd client cert")?;
        let etcd_key =
            std::fs::read_to_string(state_dir.join("etcd-client.key"))
                .context("reading etcd client key")?;
        Arc::new(
            EtcdStore::connect_mtls(
                etcd_endpoint,
                &etcd_ca,
                &etcd_cert,
                &etcd_key,
            )
            .context("connecting to dedicated ucloud-etcd")?,
        )
    };

    let kc = Some(kubeconfig.to_path_buf());
    let state = init_state_with_retry(store, keys, &seed_path, kc).await?;
    state.set_keys_path(keys_path);

    let listener = TcpListener::bind(listen)
        .await
        .with_context(|| format!("binding {listen}"))?;
    serve_tls(listener, state).await?;
    Ok(())
}

async fn init_state_with_retry(
    store: Arc<dyn ucloud_ctl::StateStore>,
    keys: ControllerKeys,
    seed_path: &Path,
    kc: Option<PathBuf>,
) -> Result<AppState> {
    let mut last_err = None;
    for attempt in 1..=10 {
        let res = if seed_path.exists() {
            let seed_raw = std::fs::read_to_string(seed_path)?;
            let bundle: BootstrapBundle = serde_json::from_str(&seed_raw)?;
            match AppState::seed_from_bundle(
                Arc::clone(&store),
                &bundle,
                kc.clone(),
            )
            .await
            {
                Ok(state) => {
                    let _ = std::fs::remove_file(seed_path);
                    info!(
                        "seeded Cluster 0 state into datastore and removed seed"
                    );
                    Ok(state)
                }
                Err(err) => Err(err),
            }
        } else {
            AppState::load_existing(
                Arc::clone(&store),
                keys.clone(),
                kc.clone(),
            )
            .await
        };

        match res {
            Ok(state) => return Ok(state),
            Err(err) => {
                tracing::warn!(
                    attempt,
                    error = %err,
                    "datastore not yet ready; retrying"
                );
                last_err = Some(err);
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
        }
    }
    Err(anyhow::anyhow!(
        "failed to initialize ucloud-ctl state: {}",
        last_err.map_or_else(|| "unknown".into(), |e| e.to_string())
    ))
}

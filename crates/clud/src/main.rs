mod bootstrap;
mod daemon;
mod join;
mod os;

use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};

use crate::os::{OsDriver, UbuntuLtsDriver};

#[derive(Parser)]
#[command(
    name = "clud",
    about = "Privileged Ulti-cloud host OS and node lifecycle daemon"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Bootstrap Cluster 0 Node 0 from a signed BootstrapBundle.
    Bootstrap {
        #[arg(long)]
        bundle: PathBuf,
    },
    /// Join a worker or secondary controller node using a NodeJoinBundle.
    Join {
        #[arg(long)]
        bundle: PathBuf,
    },
    /// Run the continuous WireGuard/manifest/health reconciliation loop.
    Run {
        #[arg(long, default_value = "/var/lib/ucloud/node")]
        state_dir: PathBuf,
        #[arg(long, default_value_t = 30)]
        interval_secs: u64,
    },
    /// Print locally discovered host hardware and disk capabilities as JSON.
    Capabilities,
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
        Commands::Bootstrap { bundle } => {
            bootstrap::run_bootstrap(&bundle).await
        }
        Commands::Join { bundle } => join::run_join(&bundle).await,
        Commands::Run {
            state_dir,
            interval_secs,
        } => daemon::run_daemon(&state_dir, interval_secs).await,
        Commands::Capabilities => {
            let caps = UbuntuLtsDriver.collect_capabilities();
            println!("{}", serde_json::to_string_pretty(&caps)?);
            Ok(())
        }
    }
}

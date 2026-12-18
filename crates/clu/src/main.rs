mod client;
mod commands;
mod context;
mod interview;

use std::net::IpAddr;
use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};
use ucloud_core::{NodeRole, PrincipalKind, Role};

use crate::commands::{InitOpts, NodeAddOpts, SshPushOpts};

#[derive(Parser)]
#[command(
    name = "clu",
    version,
    about = "Ulti-cloud CLI for cluster administrators and users"
)]
struct Cli {
    /// Override active organization context.
    #[arg(long, global = true)]
    org: Option<String>,

    /// Override Cluster 0 API endpoint URL (e.g. https://127.0.0.1:8443).
    #[arg(long, global = true, env = "UCLOUD_ENDPOINT")]
    endpoint: Option<String>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Initialize a new organization, dual-algo PKI, Global Manifest, and Node 0 bundle.
    Init {
        /// Preseed TOML configuration file (skips interactive interview).
        #[arg(long)]
        config: Option<PathBuf>,

        /// Prompt for advanced network, PKI, and k3s overrides.
        #[arg(long)]
        advanced: bool,

        /// Output directory for generated manifest, recovery kit, and bundles.
        #[arg(long, short)]
        output_dir: Option<PathBuf>,

        /// Optional HTTPS base URL where `clud` and `ucloud-ctl` binaries live.
        #[arg(long)]
        binary_base_url: Option<String>,

        /// Recovery kit passphrase (or set UCLOUD_RECOVERY_PASSPHRASE).
        #[arg(long)]
        passphrase: Option<String>,
    },

    /// Push a Node 0 bootstrap bundle to an Ubuntu LTS host over SSH.
    Bootstrap {
        #[arg(long)]
        bundle: PathBuf,

        /// SSH target (e.g. ubuntu@192.168.77.10).
        #[arg(long)]
        ssh: String,

        #[arg(long, default_value_t = 22)]
        ssh_port: u16,

        #[arg(long)]
        ssh_key: Option<PathBuf>,

        /// Local directory containing prebuilt `clud` and `ucloud-ctl` binaries.
        #[arg(long)]
        stage_bins: Option<PathBuf>,

        #[arg(long)]
        binary_base_url: Option<String>,
    },

    /// Enroll this workstation using a single-use `ucloud-invite-v1:...` bundle.
    Enroll {
        /// Compact invite string or path to an invite file.
        invite: String,
    },

    /// Display Cluster 0 health, manifest revisions, and inventory summary.
    Status,

    /// Inspect, verify, and synchronize the Global Manifest.
    Manifest {
        #[command(subcommand)]
        action: ManifestCmd,
    },

    /// Verify offline Org Root recovery kits and Shamir share quorums.
    Recovery {
        #[command(subcommand)]
        action: RecoveryCmd,
    },

    /// Manage human, AI agent, and service principals.
    User {
        #[command(subcommand)]
        action: UserCmd,
    },

    /// Add, list, and revoke cluster nodes.
    Node {
        #[command(subcommand)]
        action: NodeCmd,
    },

    /// Issue, renew, list, and revoke X.509 certificates.
    Cert {
        #[command(subcommand)]
        action: CertCmd,
    },

    /// Switch between enrolled organization contexts.
    Context {
        #[command(subcommand)]
        action: ContextCmd,
    },
}

#[derive(Subcommand)]
enum ManifestCmd {
    /// Verify and display details of a Global Manifest file or active context.
    Inspect { file: Option<PathBuf> },
    /// Fetch and verify the latest Global Manifest from Cluster 0.
    Sync,
}

#[derive(Subcommand)]
enum RecoveryCmd {
    /// Verify that an offline recovery kit unseals cleanly.
    Verify {
        #[arg(long)]
        kit: PathBuf,
        #[arg(long)]
        passphrase: Option<String>,
        #[arg(long = "share")]
        shares: Vec<String>,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum CliRole {
    Viewer,
    Developer,
    MaintenanceAgent,
    Operator,
    ClusterAdmin,
    OrgAdmin,
}

impl From<CliRole> for Role {
    fn from(r: CliRole) -> Self {
        match r {
            CliRole::Viewer => Self::Viewer,
            CliRole::Developer => Self::Developer,
            CliRole::MaintenanceAgent => Self::MaintenanceAgent,
            CliRole::Operator => Self::Operator,
            CliRole::ClusterAdmin => Self::ClusterAdmin,
            CliRole::OrgAdmin => Self::OrgAdmin,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum CliKind {
    Human,
    Agent,
    Service,
}

impl From<CliKind> for PrincipalKind {
    fn from(k: CliKind) -> Self {
        match k {
            CliKind::Human => Self::Human,
            CliKind::Agent => Self::Agent,
            CliKind::Service => Self::Service,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum CliNodeRole {
    Worker,
    Controller,
}

impl From<CliNodeRole> for NodeRole {
    fn from(r: CliNodeRole) -> Self {
        match r {
            CliNodeRole::Worker => Self::Worker,
            CliNodeRole::Controller => Self::Controller,
        }
    }
}

#[derive(Subcommand)]
enum UserCmd {
    /// Create a user or AI agent principal and emit a single-use invite.
    Add {
        username: String,
        #[arg(long, value_enum, default_value_t = CliRole::Developer)]
        role: CliRole,
        #[arg(long, value_enum, default_value_t = CliKind::Human)]
        kind: CliKind,
        #[arg(long)]
        email: Option<String>,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// List principals registered in Cluster 0.
    List,
    /// Immediately revoke a principal.
    Revoke { username: String },
}

#[derive(Subcommand)]
enum NodeCmd {
    /// Register a new node and emit cloud-init / join script (or push via SSH).
    Add {
        hostname: String,
        #[arg(long, value_enum, default_value_t = CliNodeRole::Worker)]
        role: CliNodeRole,
        /// Optional static WireGuard endpoint (ip:port) for this node.
        #[arg(long)]
        node_endpoint: Option<String>,
        #[arg(long)]
        keep_breakglass_ssh: bool,
        #[arg(long)]
        out_dir: Option<PathBuf>,
        /// Optional SSH target (e.g. ubuntu@192.168.77.11) to push immediately.
        #[arg(long)]
        ssh: Option<String>,
        #[arg(long, default_value_t = 22)]
        ssh_port: u16,
        #[arg(long)]
        ssh_key: Option<PathBuf>,
        #[arg(long)]
        stage_bins: Option<PathBuf>,
        #[arg(long)]
        binary_base_url: Option<String>,
    },
    /// List registered nodes and their WireGuard mesh IPs.
    List,
    /// Revoke a node and remove it from the Global Manifest WireGuard cache.
    Revoke { node_id: String },
}

#[derive(Subcommand)]
enum CertCmd {
    /// Issue a namespace-scoped TLS/mTLS service certificate.
    Issue {
        name: String,
        #[arg(long = "dns", required = true)]
        dns_names: Vec<String>,
        #[arg(long = "ip")]
        ip_addrs: Vec<IpAddr>,
        #[arg(long)]
        ttl_days: Option<u32>,
        #[arg(long, default_value = ".")]
        out_dir: PathBuf,
    },
    /// Rotate your local client X.509 certificate over mTLS.
    Renew,
    /// List certificates visible to your role.
    List,
    /// Revoke an issued certificate by serial number.
    Revoke { serial: String },
}

#[derive(Subcommand)]
enum ContextCmd {
    /// List enrolled local organization contexts.
    List,
    /// Switch the active organization context.
    Use { org_name: String },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    dispatch(cli).await
}

async fn dispatch(cli: Cli) -> Result<()> {
    match cli.command {
        Command::Init {
            config,
            advanced,
            output_dir,
            binary_base_url,
            passphrase,
        } => commands::cmd_init(InitOpts {
            config,
            advanced,
            output_dir,
            binary_base_url,
            passphrase,
        }),
        Command::Bootstrap {
            bundle,
            ssh,
            ssh_port,
            ssh_key,
            stage_bins,
            binary_base_url,
        } => commands::cmd_bootstrap_ssh(SshPushOpts {
            bundle,
            target: ssh,
            port: ssh_port,
            ssh_key,
            stage_bins_dir: stage_bins,
            binary_base_url,
        }),
        Command::Enroll { invite } => {
            commands::cmd_enroll(&invite, cli.endpoint).await
        }
        Command::Status => {
            commands::cmd_status(cli.org.as_deref(), cli.endpoint).await
        }
        Command::Manifest { action } => match action {
            ManifestCmd::Inspect { file } => commands::cmd_manifest_inspect(
                file.as_deref(),
                cli.org.as_deref(),
            ),
            ManifestCmd::Sync => {
                commands::cmd_manifest_sync(cli.org.as_deref(), cli.endpoint)
                    .await
            }
        },
        Command::Recovery { action } => match action {
            RecoveryCmd::Verify {
                kit,
                passphrase,
                shares,
            } => commands::cmd_recovery_verify(&kit, passphrase, &shares),
        },
        Command::User { action } => {
            dispatch_user(action, cli.org.as_deref(), cli.endpoint).await
        }
        Command::Node { action } => {
            dispatch_node(action, cli.org, cli.endpoint).await
        }
        Command::Cert { action } => {
            dispatch_cert(action, cli.org.as_deref(), cli.endpoint).await
        }
        Command::Context { action } => match action {
            ContextCmd::List => commands::cmd_context_list(),
            ContextCmd::Use { org_name } => {
                commands::cmd_context_use(&org_name)
            }
        },
    }
}

async fn dispatch_user(
    action: UserCmd,
    org: Option<&str>,
    endpoint: Option<String>,
) -> Result<()> {
    match action {
        UserCmd::Add {
            username,
            role,
            kind,
            email,
            out,
        } => {
            commands::cmd_user_add(
                org,
                endpoint,
                username,
                email,
                kind.into(),
                role.into(),
                out,
            )
            .await
        }
        UserCmd::List => commands::cmd_user_list(org, endpoint).await,
        UserCmd::Revoke { username } => {
            commands::cmd_user_revoke(org, endpoint, &username).await
        }
    }
}

async fn dispatch_node(
    action: NodeCmd,
    org: Option<String>,
    endpoint: Option<String>,
) -> Result<()> {
    match action {
        NodeCmd::Add {
            hostname,
            role,
            node_endpoint,
            keep_breakglass_ssh,
            out_dir,
            ssh,
            ssh_port,
            ssh_key,
            stage_bins,
            binary_base_url,
        } => {
            commands::cmd_node_add(NodeAddOpts {
                org,
                endpoint,
                hostname,
                role: role.into(),
                node_endpoint,
                keep_breakglass_ssh,
                out_dir,
                ssh_target: ssh,
                ssh_port,
                ssh_key,
                stage_bins_dir: stage_bins,
                binary_base_url,
            })
            .await
        }
        NodeCmd::List => {
            commands::cmd_node_list(org.as_deref(), endpoint).await
        }
        NodeCmd::Revoke { node_id } => {
            commands::cmd_node_revoke(org.as_deref(), endpoint, &node_id).await
        }
    }
}

async fn dispatch_cert(
    action: CertCmd,
    org: Option<&str>,
    endpoint: Option<String>,
) -> Result<()> {
    match action {
        CertCmd::Issue {
            name,
            dns_names,
            ip_addrs,
            ttl_days,
            out_dir,
        } => {
            commands::cmd_cert_issue(
                org, endpoint, name, dns_names, ip_addrs, ttl_days, out_dir,
            )
            .await
        }
        CertCmd::Renew => commands::cmd_cert_renew(org, endpoint).await,
        CertCmd::List => commands::cmd_cert_list(org, endpoint).await,
        CertCmd::Revoke { serial } => {
            commands::cmd_cert_revoke(org, endpoint, &serial).await
        }
    }
}

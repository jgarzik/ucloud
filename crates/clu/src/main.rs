mod absence;
mod ansible;
mod ceremony;
mod client;
mod commands;
mod context;
mod distro;
mod format;
mod interview;
mod kubeconfig;
mod net;
mod storage;
mod sudo;
mod sudo_cache;
mod upgrade;
mod vault;
mod wg;

use std::net::IpAddr;
use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};
use ucloud_core::{NodeRole, OrgId, PrincipalKind, Role};

use crate::ansible::SshTarget;
use crate::ceremony::BootstrapCeremonyOpts;
use crate::commands::{InitOpts, NodeAddOpts};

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
    /// Initialize a new organization Org Root and secret-free Stage 1 cloud-init.
    Init {
        /// Preseed TOML configuration file (skips interactive interview).
        #[arg(long)]
        config: Option<PathBuf>,

        /// Prompt for advanced network, PKI, and k3s overrides.
        #[arg(long)]
        advanced: bool,

        /// Output directory for generated recovery kit and Stage 1 cloud-init
        /// (defaults to `<config_dir>/init/<org>`).
        #[arg(long, short)]
        output_dir: Option<PathBuf>,

        /// Recovery kit passphrase (prefer UCLOUD_RECOVERY_PASSPHRASE or prompt).
        #[arg(long)]
        passphrase: Option<String>,

        /// Optional SSH public key or path to embed in Stage 1 cloud-init and
        /// bare-metal autoinstall.yaml.
        #[arg(long)]
        ssh_pubkey: Option<String>,

        /// Skip interactive 2-word recovery phrase confirmation quiz.
        #[arg(long)]
        yes: bool,

        /// Write plaintext `paper-backup.txt` or `shamir-share-*.txt` to disk
        /// (NOT recommended on SSD/CoW filesystems; by default recovery secrets
        /// are displayed on stdout only and never touch disk).
        #[arg(long)]
        write_recovery_plaintext: bool,

        /// Allow overwriting an existing local Org Root record or output dir.
        #[arg(long)]
        force: bool,
    },

    /// Bootstrap Cluster 0 Node 0 over SSH via local Ansible CSR ceremony.
    Bootstrap(BootstrapArgs),

    /// Manage Cluster 0 lifecycle, status, HA mode, and break-glass SSH seal.
    Cluster {
        #[command(subcommand)]
        action: ClusterCmd,
    },

    /// Enroll this workstation using a single-use `ucloud-invite-v1:...` bundle.
    Enroll {
        /// Compact invite string or path to an invite file.
        invite: String,
        /// Allow overwriting an existing local context for the same org.
        #[arg(long)]
        force: bool,
    },

    /// Display Cluster 0 health, manifest revisions, and inventory summary.
    Status,

    /// Refresh verified Cluster Distribution package index (`clu pkg update`).
    Update {
        /// Specific configured source name to refresh (defaults to all enabled).
        #[arg(long)]
        source: Option<String>,
        /// Push a signed local archive directory for air-gapped clusters.
        #[arg(long)]
        from: Option<PathBuf>,
    },

    /// Zero-SSH rolling upgrade of the entire cluster from the Cluster Distribution.
    Upgrade(UpgradeArgs),

    /// Manage Cluster Distribution packages, repos, self-updates, and archives.
    Pkg {
        #[command(subcommand)]
        action: PkgCmd,
    },

    /// Display cluster-wide storage pool, node filesystem, and volume usage (`df`).
    Df {
        /// Show per-node root filesystem capacity, reserve, and pool membership.
        #[arg(long, conflicts_with = "volumes")]
        nodes: bool,
        /// Show Kubernetes PVCs and Longhorn replica health.
        #[arg(long)]
        volumes: bool,
        /// Filter output to a specific site (e.g. `us`, `eu`).
        #[arg(long)]
        site: Option<String>,
    },

    /// Manage declarative cluster storage pools and inspect volumes.
    Storage {
        #[command(subcommand)]
        action: StorageCmd,
    },

    /// Display active local principal, role, cert expiry, and WireGuard info.
    Whoami,

    /// Connect this workstation to the private WireGuard cluster fabric.
    Wg {
        #[command(subcommand)]
        action: WgCmd,
    },

    /// Fetch a short-lived Kubernetes kubeconfig pinned to the org Root CA.
    /// Writes to the context directory and safely merges `ucloud-<org>` into
    /// `~/.kube/config` by default (pass `--no-merge` to opt out).
    Kubeconfig {
        /// Output path for kubeconfig (merges into this file unless `--no-merge`).
        #[arg(long)]
        out: Option<PathBuf>,
        /// Do not merge into `~/.kube/config` (or overwrite `--out` directly).
        #[arg(long)]
        no_merge: bool,
    },

    /// Inspect, verify, and synchronize the Global Manifest.
    Manifest {
        #[command(subcommand)]
        action: ManifestCmd,
    },

    /// Verify, restore, recover admin access, and clean up offline Org Root backups.
    Recovery {
        #[command(subcommand)]
        action: RecoveryCmd,
    },

    /// Manage human, AI agent, and service principals.
    User {
        #[command(subcommand)]
        action: UserCmd,
    },

    /// Add, list, inspect, reboot, and revoke cluster nodes.
    Node {
        #[command(subcommand)]
        action: NodeCmd,
    },

    /// Inspect, pause, and resume coordinated cluster maintenance & reboots.
    Maintenance {
        #[command(subcommand)]
        action: MaintenanceCmd,
    },

    /// Issue, renew, list, and revoke X.509 certificates.
    Cert {
        #[command(subcommand)]
        action: CertCmd,
    },

    /// List, inspect, switch, and delete local organization contexts.
    Context {
        #[command(subcommand)]
        action: ContextCmd,
    },

    /// Temporarily elevate admin privileges via step-up auth (`clu sudo`).
    Sudo(SudoArgs),
}

#[derive(clap::Args)]
struct BootstrapArgs {
    /// SSH target (e.g. ubuntu@192.168.77.10).
    #[arg(long)]
    ssh: String,
    #[arg(long, default_value_t = 22)]
    ssh_port: u16,
    #[arg(long)]
    ssh_key: Option<PathBuf>,
    /// Override controller hostname during Stage 2 CSR ceremony.
    #[arg(long)]
    hostname: Option<String>,
    /// Site label for Node 0 (defaults to `default`; e.g. `us`, `eu`, `sgp`).
    #[arg(long)]
    site: Option<String>,
    /// Override external IP/hostname advertised in manifest and TLS SANs.
    #[arg(long)]
    node_endpoint: Option<String>,
    /// Optional secondary HA controller SSH targets.
    #[arg(long = "ha-peers", value_delimiter = ',')]
    ha_peers: Vec<String>,
    /// Automatically run `clu wg up` and `clu kubeconfig` after bootstrap.
    #[arg(long)]
    connect: bool,
    /// Seal break-glass SSH cluster-wide once `--connect` verifies WG + k3s.
    #[arg(long)]
    seal: bool,
    /// Local directory containing prebuilt `clud` and `ucloud-ctl` binaries.
    #[arg(long)]
    stage_bins: Option<PathBuf>,
    /// Path to a verified `ucloud-node_<ver>_<arch>.deb` package to install.
    #[arg(long)]
    deb: Option<PathBuf>,
    /// Path to an offline recovery kit (or `.root.json`).
    #[arg(long)]
    kit: Option<PathBuf>,
    /// Org Root passphrase (prefer UCLOUD_RECOVERY_PASSPHRASE or prompt).
    #[arg(long)]
    passphrase: Option<String>,
    /// Shamir shares if Org Root uses M-of-N recovery.
    #[arg(long = "share")]
    shares: Vec<String>,
    /// Cluster Distribution channel to seed (`testing` or `stable`).
    #[arg(long)]
    distro_channel: Option<String>,
    /// Offline signed Cluster Distribution directory to cache at bootstrap.
    #[arg(long)]
    distro_dir: Option<PathBuf>,
}

#[derive(clap::Args)]
struct SudoArgs {
    /// Drop/revoke active elevation lease(s) (`clu sudo -k`).
    #[arg(short = 'k', long = "drop")]
    drop_lease: bool,

    /// Elevate/prime this terminal's short-lived `tmpfs` lease without
    /// running a command or spawning a subshell (`clu sudo -v` or bare `clu sudo`).
    #[arg(short = 'v', long = "validate")]
    validate: bool,

    /// Explicitly launch an isolated elevated subshell (`clu sudo -s` or `clu sudo shell`).
    #[arg(short = 's', long = "shell")]
    shell: bool,

    /// Target elevated role (`org-admin` or `cluster-admin`).
    #[arg(long, value_enum)]
    role: Option<CliElevationRole>,

    /// Lease duration (e.g. `5m`, `15m`, max `60m`).
    #[arg(long)]
    ttl: Option<String>,

    /// Audit reason recorded on the elevation lease.
    #[arg(long)]
    reason: Option<String>,

    /// Step-up factor to use (`passphrase` or `totp`).
    #[arg(long, value_enum)]
    factor: Option<CliElevationFactor>,

    /// Read elevation passphrase non-interactively from file descriptor N.
    #[arg(long)]
    elevation_passphrase_fd: Option<u32>,

    /// Do not reuse or populate the per-terminal tmpfs elevation cache;
    /// revoke immediately when the command exits.
    #[arg(long)]
    no_cache: bool,

    #[command(subcommand)]
    action: Option<SudoCmd>,

    /// Command to execute elevated (`clu sudo <cmd>` or `clu sudo -- <cmd>`).
    #[arg(
        trailing_var_arg = true,
        allow_hyphen_values = true,
        value_name = "CMD"
    )]
    cmd: Vec<String>,
}

#[derive(Subcommand)]
enum ManifestCmd {
    /// Verify and display details of a Global Manifest file or active context.
    #[command(visible_alias = "show")]
    Inspect { file: Option<PathBuf> },
    /// Fetch and verify the latest Global Manifest from Cluster 0.
    Sync,
}

#[derive(Subcommand)]
enum ClusterCmd {
    /// Display Cluster 0 health, manifest revisions, and inventory summary.
    Status,
    /// Permanently switch Cluster 0 from single-node to HA mode (one-way)
    /// and optionally promote existing Ready workers in-place without SSH.
    EnableHa {
        /// Worker hostnames or IDs to promote into HA controllers (defaults
        /// to auto-selecting 2 Ready workers when available).
        #[arg(long, value_delimiter = ',')]
        nodes: Vec<String>,
        /// Flip `ha_mode = ha` only without promoting existing workers.
        #[arg(long)]
        no_promote: bool,
        /// Offline recovery kit path (optional if Org Root is stored locally).
        #[arg(long)]
        kit: Option<PathBuf>,
        #[arg(long)]
        passphrase: Option<String>,
        #[arg(long = "share")]
        shares: Vec<String>,
        /// Skip interactive confirmation prompt.
        #[arg(long)]
        yes: bool,
    },
    /// Seal break-glass SSH (TCP 22) cluster-wide across all nodes.
    Seal {
        /// Optional audit reason for sealing SSH.
        #[arg(long)]
        reason: Option<String>,
        /// Seal even if `k3s` is not yet reporting healthy.
        #[arg(long)]
        force: bool,
    },
    /// Temporarily unseal break-glass SSH for emergency maintenance (auto-reseals).
    Unseal {
        /// Mandatory auto-reseal window (e.g. `30m`, `1h`; default `30m`, max `2h`).
        #[arg(long, default_value = "30m")]
        ttl: String,
        /// Optional audit reason for unsealing SSH.
        #[arg(long)]
        reason: Option<String>,
    },
    /// Zero-SSH rolling upgrade of `ucloud-node` (.deb), `ucloud-etcd`, and `k3s`.
    Upgrade(UpgradeArgs),
}

#[derive(Subcommand)]
enum PkgCmd {
    /// Refresh verified distribution index (`clu update`).
    Update {
        #[arg(long)]
        source: Option<String>,
        #[arg(long)]
        from: Option<PathBuf>,
    },
    /// Plan or execute a full-stack Cluster Distribution upgrade (`clu upgrade`).
    Upgrade(UpgradeArgs),
    /// List packages across the active Cluster Distribution.
    List {
        /// Show only packages with a newer candidate available.
        #[arg(long)]
        upgradable: bool,
    },
    /// Show detailed metadata, dependencies, and config for a package.
    Info { name: String },
    /// Install an optional or standard package (and its dependencies).
    Install {
        name: String,
        #[arg(long)]
        no_wait: bool,
    },
    /// Remove a non-essential package after checking reverse dependencies.
    Remove {
        name: String,
        #[arg(long)]
        no_wait: bool,
    },
    /// Hold a package at its currently installed version.
    Hold { name: String },
    /// Remove a version hold on a package.
    Unhold { name: String },
    /// Set or unset per-package configuration overrides (`--set key=value`, `--unset key`).
    Config {
        name: String,
        #[arg(long = "set")]
        set: Vec<String>,
        #[arg(long = "unset")]
        unset: Vec<String>,
    },
    /// Manage Cluster Distribution archive repositories (`sources.list`).
    Repo {
        #[command(subcommand)]
        action: PkgRepoCmd,
    },
    /// Check or download a Sigstore-verified `clu` CLI update.
    SelfUpdate {
        #[arg(long, default_value = "stable")]
        channel: String,
        #[arg(long)]
        base_url: Option<String>,
        #[arg(long)]
        check: bool,
    },
    /// Validate, verify, or dual-sign local/mirror distribution archives.
    Archive {
        #[command(subcommand)]
        action: PkgArchiveCmd,
    },
}

#[derive(Subcommand)]
enum PkgRepoCmd {
    /// List configured distribution sources and TUF health state.
    List,
    /// Switch a source's channel (`testing` or `stable`).
    SetChannel {
        channel: String,
        #[arg(long)]
        source: Option<String>,
    },
    /// Add or replace a custom distribution source.
    Add {
        name: String,
        #[arg(long)]
        url: String,
        #[arg(long, default_value = "stable")]
        channel: String,
        #[arg(long, default_value_t = 500)]
        priority: i32,
        #[arg(long)]
        sigstore_repo: Option<String>,
        #[arg(long, default_value = ".github/workflows/publish.yml")]
        sigstore_workflow: String,
        #[arg(long, default_value = "refs/heads/main")]
        sigstore_ref: String,
        #[arg(long)]
        dual_key_file: Option<PathBuf>,
    },
    /// Remove a configured distribution source by name.
    Remove { name: String },
}

#[derive(Subcommand)]
enum PkgArchiveCmd {
    /// Validate a local archive directory against the Rust dependency solver.
    Check {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long, default_value = "testing")]
        channel: String,
    },
    /// Verify a local archive's Sigstore OIDC or P-384/ML-DSA-87 signature.
    Verify {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long, default_value = "testing")]
        channel: String,
        #[arg(long, default_value = "jgarzik/dist-ucloud")]
        repo: String,
        #[arg(long, default_value = ".github/workflows/publish.yml")]
        workflow: String,
        #[arg(long, default_value = "refs/heads/main")]
        git_ref: String,
        #[arg(long)]
        dual_key_file: Option<PathBuf>,
    },
    /// Dual-sign a private mirror's `Release.json` using an Org Root keypair.
    Sign {
        #[arg(long)]
        release: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        kit: Option<PathBuf>,
        #[arg(long)]
        passphrase: Option<String>,
        #[arg(long = "share")]
        shares: Vec<String>,
    },
}

#[derive(clap::Args)]
struct UpgradeArgs {
    /// Preview upgradable cluster components without changing anything.
    #[arg(long)]
    check: bool,
    /// Include host Ubuntu OS updates and coordinated node reboots.
    #[arg(long)]
    include_os: bool,
    /// Opt in immediately when a release is rolling out gradually (`phased_percent`).
    #[arg(long)]
    force_phased: bool,
    /// Upgrade `ucloud-node` only (skip automatic `etcd`/`k3s` BOM convergence).
    #[arg(long)]
    ucloud_only: bool,
    /// Pin a specific GitHub Release tag (defaults to latest upstream release).
    #[arg(long)]
    version: Option<String>,
    /// GitHub repository (`owner/repo`; defaults to `jgarzik/ucloud`).
    #[arg(long)]
    repo: Option<String>,
    /// Local `ucloud-node_<ver>_<arch>.deb` package(s) to stage over mTLS.
    #[arg(long = "deb")]
    debs: Vec<PathBuf>,
    /// Explicit target `k3s` version override (e.g. `v1.37.4+k3s1`).
    #[arg(long)]
    k3s_version: Option<String>,
    /// Explicit SHA-256 hex digest for `k3s` (`amd64`) when outside built-in catalog.
    #[arg(long, requires = "k3s_version")]
    k3s_sha256_amd64: Option<String>,
    /// Explicit SHA-256 hex digest for `k3s` (`arm64`) when outside built-in catalog.
    #[arg(long, requires = "k3s_version")]
    k3s_sha256_arm64: Option<String>,
    /// Explicit target `ucloud-etcd` version override (e.g. `v3.5.37`).
    #[arg(long)]
    etcd_version: Option<String>,
    /// Explicit SHA-256 hex digest for `etcd` tarball (`amd64`) when outside catalog.
    #[arg(long, requires = "etcd_version")]
    etcd_sha256_amd64: Option<String>,
    /// Explicit SHA-256 hex digest for `etcd` tarball (`arm64`) when outside catalog.
    #[arg(long, requires = "etcd_version")]
    etcd_sha256_arm64: Option<String>,
    /// Override Kubernetes node draining (`true` or `false`).
    #[arg(long)]
    drain: Option<bool>,
    /// Start the upgrade plan and exit immediately without waiting for completion.
    #[arg(long)]
    no_wait: bool,
    /// Skip `gh attestation verify` Keyless Sigstore OIDC check (verify SHA-256 only).
    #[arg(long)]
    skip_provenance: bool,
    #[command(subcommand)]
    action: Option<UpgradeCmd>,
}

#[derive(Subcommand)]
enum UpgradeCmd {
    /// Show active and last completed/aborted cluster upgrade plans.
    Status,
    /// Abort an active or paused cluster upgrade plan.
    Abort,
    /// Resume a paused cluster upgrade plan after investigating a rollback/failure.
    Retry {
        #[arg(long)]
        no_wait: bool,
    },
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
    /// Deterministically restore an Org Root from a 24-word BIP-39 phrase.
    Restore {
        #[arg(long)]
        org_name: String,
        #[arg(long)]
        org_id: OrgId,
        /// 24-word BIP-39 recovery phrase (prefer --mnemonic-file,
        /// UCLOUD_RECOVERY_MNEMONIC, or interactive prompt).
        #[arg(long)]
        mnemonic: Option<String>,
        /// File containing the 24-word BIP-39 recovery phrase.
        #[arg(long)]
        mnemonic_file: Option<PathBuf>,
        #[arg(long)]
        config: Option<PathBuf>,
        /// Allow restoring without `--config` using legacy static 10.90/91/92
        /// CIDRs (only for clusters created with static defaults).
        #[arg(long)]
        allow_default_network: bool,
        #[arg(long)]
        passphrase: Option<String>,
        #[arg(long)]
        out: Option<PathBuf>,
        /// Allow overwriting an existing local Org Root record.
        #[arg(long)]
        force: bool,
    },
    /// Mint a fresh org-admin client certificate using the offline Org Root
    /// (break-glass recovery when your 7-day admin cert has expired).
    AdminCert {
        /// Target org-admin username (defaults to the founding admin).
        #[arg(long)]
        username: Option<String>,
        /// Offline recovery kit path (optional if Org Root is stored locally).
        #[arg(long)]
        kit: Option<PathBuf>,
        #[arg(long)]
        passphrase: Option<String>,
        #[arg(long = "share")]
        shares: Vec<String>,
        /// Also reset enrolled step-up elevation factors and clear lockout.
        #[arg(long)]
        reset_elevation: bool,
    },
    /// Securely wipe lingering plaintext `paper-backup.txt` and Shamir share
    /// files after verifying an offline backup (optionally removing the local
    /// encrypted root file for offline-only custody).
    Cleanup {
        /// Extra directory to scan (e.g. a custom `--output-dir` from `clu init`).
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Skip confirmation prompt.
        #[arg(long)]
        yes: bool,
        /// Also remove `~/.config/ucloud/roots/<org>.root.json` and any local
        /// `recovery-kit.ucloud-recovery.json` copies so governance ceremonies
        /// require passing `--kit <offline-path>`.
        #[arg(long)]
        remove_local_root: bool,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum CliElevationRole {
    ClusterAdmin,
    OrgAdmin,
}

impl From<CliElevationRole> for Role {
    fn from(r: CliElevationRole) -> Self {
        match r {
            CliElevationRole::ClusterAdmin => Self::ClusterAdmin,
            CliElevationRole::OrgAdmin => Self::OrgAdmin,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum CliElevationFactor {
    Passphrase,
    Totp,
}

impl From<CliElevationFactor> for ucloud_core::ElevationFactorKind {
    fn from(f: CliElevationFactor) -> Self {
        match f {
            CliElevationFactor::Passphrase => Self::Passphrase,
            CliElevationFactor::Totp => Self::Totp,
        }
    }
}

#[derive(Subcommand)]
enum SudoCmd {
    /// Enroll a step-up authentication factor (`passphrase` or `totp`).
    Enroll {
        #[arg(long, value_enum)]
        factor: Option<CliElevationFactor>,
        #[arg(long)]
        elevation_passphrase_fd: Option<u32>,
    },
    /// Show elevation enrollment status, lockout state, and active leases.
    Status,
    /// Launch an isolated elevated subshell (`tmpfs` credentials, auto-revokes on exit).
    Shell {
        #[arg(long, value_enum)]
        role: Option<CliElevationRole>,
        #[arg(long)]
        ttl: Option<String>,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long, value_enum)]
        factor: Option<CliElevationFactor>,
        #[arg(long)]
        elevation_passphrase_fd: Option<u32>,
    },
    /// Immediately drop/revoke an active elevation lease and wipe tmpfs creds.
    Drop {
        /// Optional lease ID (defaults to current shell's lease or all own leases).
        lease_id: Option<String>,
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
    #[command(visible_alias = "ls")]
    List,
    /// Show detailed principal metadata, role, and constraints.
    #[command(visible_alias = "inspect")]
    Show {
        /// Principal username (defaults to active local principal).
        username: Option<String>,
    },
    /// Inspect or override a user's Kubernetes namespace resource quota.
    Quota {
        #[command(subcommand)]
        action: UserQuotaCmd,
    },
    /// Re-issue a single-use 24h enrollment invite for an active user.
    Invite {
        username: String,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Immediately revoke a principal (API, WireGuard, and Kubernetes).
    Revoke { username: String },
}

#[derive(Subcommand)]
enum UserQuotaCmd {
    /// Show a user's effective Kubernetes resource quota.
    Show {
        /// Principal username (defaults to active local principal).
        username: Option<String>,
    },
    /// Override a user's Kubernetes resource quota (requires `clu sudo`).
    Set {
        username: String,
        /// Shorthand setting both CPU requests and limits (e.g. `24`).
        #[arg(long)]
        cpu: Option<String>,
        /// Shorthand setting both memory requests and limits (e.g. `96Gi`).
        #[arg(long)]
        memory: Option<String>,
        #[arg(long)]
        cpu_requests: Option<String>,
        #[arg(long)]
        cpu_limits: Option<String>,
        #[arg(long)]
        memory_requests: Option<String>,
        #[arg(long)]
        memory_limits: Option<String>,
        #[arg(long)]
        max_pods: Option<u32>,
    },
    /// Clear a per-user override and restore the cluster default quota.
    Reset { username: String },
}

#[derive(Subcommand)]
enum WgCmd {
    /// Register workstation keys and write a ready-to-use wg-quick config.
    Config {
        #[arg(long)]
        device: Option<String>,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Register workstation keys and bring up the local WireGuard tunnel.
    Up {
        #[arg(long)]
        device: Option<String>,
        /// Automatically tear down another overlapping `uc-*` tunnel before
        /// bringing this tunnel up.
        #[arg(long)]
        replace: bool,
        /// Seal break-glass SSH cluster-wide once WireGuard and k3s are verified.
        #[arg(long)]
        seal: bool,
    },
    /// Tear down the local WireGuard tunnel.
    Down,
    /// Show local WireGuard device metadata and tunnel status.
    Status,
    /// List registered WireGuard workstation devices on Cluster 0.
    #[command(visible_alias = "ls")]
    List,
    /// Revoke a workstation WireGuard device immediately.
    Revoke { device_id: String },
}

#[derive(clap::Args)]
struct NodeAddArgs {
    /// Optional node hostname (auto-assigns `worker-1`, `worker-2`, ... or `node2`, ...).
    hostname: Option<String>,
    #[arg(long, value_enum, default_value_t = CliNodeRole::Worker)]
    role: CliNodeRole,
    /// Site of this node (e.g. `us`, `sgp`). Detected when left out.
    #[arg(long)]
    site: Option<String>,
    /// End of a rental: the worker leaves at 00:00 UTC on this date.
    #[arg(long, value_name = "YYYY-MM-DD")]
    until: Option<chrono::NaiveDate>,
    /// DESTRUCTIVE: erase all unused disks of this node, without asking, and
    /// store volumes on them and on its mounted data filesystems.
    #[arg(long)]
    storage: bool,
    /// Optional WireGuard endpoint (`host` or `host:port`; auto-inferred from `--ssh`, or `none` for NAT-only).
    #[arg(long)]
    node_endpoint: Option<String>,
    #[arg(long)]
    keep_breakglass_ssh: bool,
    #[arg(long)]
    out_dir: Option<PathBuf>,
    /// SSH target (e.g. `ubuntu@203.0.113.11`) to join immediately.
    #[arg(long)]
    ssh: Option<String>,
    #[arg(long, default_value_t = 22)]
    ssh_port: u16,
    #[arg(long)]
    ssh_key: Option<PathBuf>,
    #[arg(long)]
    stage_bins: Option<PathBuf>,
    /// Path to a verified `ucloud-node_<ver>_<arch>.deb` package to install.
    #[arg(long)]
    deb: Option<PathBuf>,
    #[arg(long)]
    binary_base_url: Option<String>,
    /// Offline recovery kit path (for controller ceremonies when root is offline).
    #[arg(long)]
    kit: Option<PathBuf>,
    #[arg(long)]
    passphrase: Option<String>,
    #[arg(long = "share")]
    shares: Vec<String>,
}

#[derive(Subcommand)]
enum NodeCmd {
    /// Register a new node and join via SSH (or emit pull-join artifacts).
    Add(Box<NodeAddArgs>),
    /// List registered nodes, endpoints, hardware summary, and mesh IPs.
    #[command(visible_alias = "ls")]
    List {
        /// Include revoked historical node records.
        #[arg(long)]
        all: bool,
    },
    /// Show full bare-metal hardware, network, and maintenance details for a node.
    #[command(visible_alias = "inspect")]
    Show {
        /// Node hostname or ID (`node_...`; defaults to the sole node if only one exists).
        node: Option<String>,
        /// Show full details for every active node in the cluster.
        #[arg(long)]
        all: bool,
    },
    /// Promote a Ready worker node in-place into an HA Cluster 0 controller (zero-SSH).
    Promote {
        /// Worker hostname or ID (`node_...`).
        node: String,
        /// Offline recovery kit path (optional if Org Root is stored locally).
        #[arg(long)]
        kit: Option<PathBuf>,
        #[arg(long)]
        passphrase: Option<String>,
        #[arg(long = "share")]
        shares: Vec<String>,
    },
    /// Schedule a coordinated drain + reboot for a node (by hostname or ID).
    Reboot {
        /// Node hostname or ID (`node_...`).
        node: String,
        /// Override maintenance pause, PDB drain blocks, or HA quorum checks.
        #[arg(long)]
        force: bool,
        /// Optional human-readable reason for the reboot.
        #[arg(long)]
        reason: Option<String>,
    },
    /// Set or update a node's site label (e.g. `us`, `sgp`; requires `clu sudo`).
    SetSite {
        /// Node hostname or ID (`node_...`).
        node: String,
        /// Site label (lowercase DNS label, e.g. `us`, `eu`, `sgp`).
        site: String,
    },
    /// Set the date on which an existing worker leaves, or `never` (requires
    /// `clu sudo`).
    SetUntil {
        /// Node hostname or ID (`node_...`).
        node: String,
        /// Leaves at 00:00 UTC on this date; its work moves off 3 days before.
        #[arg(value_name = "YYYY-MM-DD|never", value_parser = absence::parse_leaving)]
        date: absence::Leaving,
        /// Do not ask before a date that removes the worker right away.
        #[arg(long)]
        yes: bool,
    },
    /// Show silent and departing nodes, and set when silent workers are removed.
    Absence {
        /// Days of silence after which a worker stops counting as capacity.
        #[arg(long, value_name = "DAYS")]
        lost_after: Option<u32>,
        /// Days of silence after which a worker is removed, or `never`.
        #[arg(long, value_name = "DAYS|never", value_parser = absence::parse_limit)]
        remove_after: Option<absence::DayLimit>,
    },
    /// Revoke a node (workers directly; controllers via Org-Root CA revocation).
    Revoke {
        /// Node hostname or ID (`node_...`).
        node: String,
        /// Offline recovery kit path (for controller revocations when root is offline).
        #[arg(long)]
        kit: Option<PathBuf>,
        #[arg(long)]
        passphrase: Option<String>,
        #[arg(long = "share")]
        shares: Vec<String>,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum CliStorageMedia {
    Any,
    Nvme,
    Ssd,
    Hdd,
}

impl From<CliStorageMedia> for ucloud_core::StorageMediaFilter {
    fn from(m: CliStorageMedia) -> Self {
        match m {
            CliStorageMedia::Any => Self::Any,
            CliStorageMedia::Nvme => Self::Nvme,
            CliStorageMedia::Ssd => Self::Ssd,
            CliStorageMedia::Hdd => Self::Hdd,
        }
    }
}

#[derive(Subcommand)]
enum StorageCmd {
    /// Display cluster-wide storage pool, node, or volume usage (same as `clu df`).
    Df {
        #[arg(long, conflicts_with = "volumes")]
        nodes: bool,
        #[arg(long)]
        volumes: bool,
        #[arg(long)]
        site: Option<String>,
    },
    /// List persistent volumes (PVCs) and Longhorn replica health.
    #[command(visible_alias = "vol")]
    Volumes {
        #[arg(long)]
        site: Option<String>,
    },
    /// List, inspect, create, update, and delete declarative storage pools.
    Pool {
        #[command(subcommand)]
        action: StoragePoolCmd,
    },
}

#[derive(Subcommand)]
enum StoragePoolCmd {
    /// List declarative storage pools and honest capacity.
    #[command(visible_alias = "ls")]
    List {
        /// Filter output to a specific site (e.g. `us`, `eu`).
        #[arg(long)]
        site: Option<String>,
    },
    /// Show detailed configuration and capacity for one storage pool.
    #[command(visible_alias = "inspect")]
    Show { name: String },
    /// Create a custom declarative storage pool (requires `clu sudo`).
    Create {
        name: String,
        /// Target site name (e.g. `us`, `eu`) or `*` (1-copy local only).
        #[arg(long)]
        site: String,
        /// Media filter (`any`, `nvme`, `ssd`, `hdd`).
        #[arg(long, value_enum, default_value_t = CliStorageMedia::Any)]
        media: CliStorageMedia,
        /// Target replica count (1, 2, or 3).
        #[arg(long, default_value_t = 2, value_parser = clap::value_parser!(u8).range(1..=3))]
        replicas: u8,
        /// Make this pool the cluster default StorageClass.
        #[arg(long = "default")]
        set_default: bool,
    },
    /// Update a storage pool's media filter, replica count, or default flag (requires `clu sudo`).
    Update {
        name: String,
        #[arg(long, value_enum)]
        media: Option<CliStorageMedia>,
        #[arg(long, value_parser = clap::value_parser!(u8).range(1..=3))]
        replicas: Option<u8>,
        #[arg(long = "default")]
        set_default: bool,
    },
    /// Mark a storage pool as the cluster default StorageClass (requires `clu sudo`).
    SetDefault { name: String },
    /// Delete a custom storage pool (requires `clu sudo`).
    #[command(visible_aliases = ["rm", "remove"])]
    Delete { name: String },
}

#[derive(Subcommand)]
enum MaintenanceCmd {
    /// Show maintenance window, pause/circuit-breaker state, and active locks.
    Status,
    /// Pause automatic coordinated reboots cluster-wide.
    Pause {
        #[arg(long)]
        reason: Option<String>,
    },
    /// Resume automatic coordinated reboots (optionally clearing stuck locks).
    Resume {
        #[arg(long)]
        clear_locks: bool,
    },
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
    #[command(visible_alias = "ls")]
    List,
    /// Revoke an issued certificate by serial number.
    Revoke { serial: String },
}

#[derive(Subcommand)]
enum ContextCmd {
    /// List local organizations (initialized and enrolled).
    #[command(visible_alias = "ls")]
    List,
    /// Show full local configuration, IDs, CIDRs, and paths for an organization.
    #[command(visible_alias = "inspect")]
    Show {
        /// Organization name (defaults to `--org`, active context, or sole local org).
        org_name: Option<String>,
    },
    /// Switch the active enrolled organization context.
    Use { org_name: String },
    /// Delete a local organization context (and optionally its local Org Root).
    #[command(visible_aliases = ["rm", "remove"])]
    Delete {
        org_name: String,
        /// Also remove local Org Root (`roots/<org>.root.json`) and init
        /// artifacts when deleting an enrolled context (automatic for
        /// `init-only` organizations).
        #[arg(long)]
        purge_root: bool,
        /// Skip interactive confirmation prompt.
        #[arg(long)]
        yes: bool,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    Box::pin(dispatch(cli)).await
}

#[allow(clippy::too_many_lines)]
async fn dispatch(cli: Cli) -> Result<()> {
    match cli.command {
        Command::Init {
            config,
            advanced,
            output_dir,
            passphrase,
            ssh_pubkey,
            yes,
            write_recovery_plaintext,
            force,
        } => commands::cmd_init(InitOpts {
            config,
            advanced,
            output_dir,
            passphrase,
            ssh_pubkey,
            yes,
            write_recovery_plaintext,
            force,
        }),
        Command::Bootstrap(b) => {
            dispatch_bootstrap(cli.org, cli.endpoint, b).await
        }
        Command::Cluster { action } => {
            dispatch_cluster(action, cli.org.as_deref(), cli.endpoint).await
        }
        Command::Enroll { invite, force } => {
            commands::cmd_enroll(&invite, cli.endpoint, force).await
        }
        Command::Status => {
            commands::cmd_status(cli.org.as_deref(), cli.endpoint).await
        }
        Command::Update { source, from } => {
            distro::cmd_pkg_update(
                cli.org.as_deref(),
                cli.endpoint,
                source,
                from.as_deref(),
            )
            .await
        }
        Command::Upgrade(u) => {
            dispatch_upgrade_cmd(cli.org.as_deref(), cli.endpoint, u).await
        }
        Command::Pkg { action } => {
            dispatch_pkg(action, cli.org.as_deref(), cli.endpoint).await
        }
        Command::Df {
            nodes,
            volumes,
            site,
        } => {
            storage::cmd_storage_df(
                cli.org.as_deref(),
                cli.endpoint,
                nodes,
                volumes,
                site.as_deref(),
            )
            .await
        }
        Command::Storage { action } => {
            dispatch_storage(action, cli.org.as_deref(), cli.endpoint).await
        }
        Command::Whoami => commands::cmd_whoami(cli.org.as_deref()),
        Command::Wg { action } => {
            dispatch_wg(action, cli.org.as_deref(), cli.endpoint).await
        }
        Command::Kubeconfig { out, no_merge } => {
            wg::cmd_kubeconfig(cli.org.as_deref(), cli.endpoint, out, no_merge)
                .await
        }
        Command::Manifest { action } => {
            dispatch_manifest(action, cli.org.as_deref(), cli.endpoint).await
        }
        Command::Recovery { action } => {
            dispatch_recovery(action, cli.org.as_deref(), cli.endpoint).await
        }
        Command::User { action } => {
            dispatch_user(action, cli.org.as_deref(), cli.endpoint).await
        }
        Command::Node { action } => {
            dispatch_node(action, cli.org, cli.endpoint).await
        }
        Command::Maintenance { action } => {
            dispatch_maintenance(action, cli.org.as_deref(), cli.endpoint)
                .await
        }
        Command::Cert { action } => {
            dispatch_cert(action, cli.org.as_deref(), cli.endpoint).await
        }
        Command::Context { action } => {
            dispatch_context(action, cli.org.as_deref())
        }
        Command::Sudo(args) => {
            let code = dispatch_sudo(cli.org, cli.endpoint, args).await?;
            if code != 0 {
                std::process::exit(code);
            }
            Ok(())
        }
    }
}

async fn dispatch_sudo(
    org: Option<String>,
    endpoint: Option<String>,
    args: SudoArgs,
) -> Result<i32> {
    if args.drop_lease {
        sudo::cmd_sudo_drop(org.as_deref(), endpoint, None).await?;
        return Ok(0);
    }
    let base_role = args.role.map(Into::into);
    let base_factor = args.factor.map(Into::into);
    match args.action {
        Some(SudoCmd::Enroll {
            factor: f,
            elevation_passphrase_fd: fd,
        }) => {
            sudo::cmd_sudo_enroll(
                org.as_deref(),
                endpoint,
                f.map(Into::into).or(base_factor),
                fd.or(args.elevation_passphrase_fd),
            )
            .await?;
            Ok(0)
        }
        Some(SudoCmd::Status) => {
            sudo::cmd_sudo_status(org.as_deref(), endpoint).await?;
            Ok(0)
        }
        Some(SudoCmd::Shell {
            role: r,
            ttl: t,
            reason: rsn,
            factor: f,
            elevation_passphrase_fd: fd,
        }) => {
            sudo::cmd_sudo_shell(sudo::SudoOpts {
                org,
                endpoint,
                role: r.map(Into::into).or(base_role),
                ttl: t.or(args.ttl),
                reason: rsn.or(args.reason),
                factor: f.map(Into::into).or(base_factor),
                passphrase_fd: fd.or(args.elevation_passphrase_fd),
                no_cache: true,
            })
            .await
        }
        Some(SudoCmd::Drop { lease_id }) => {
            sudo::cmd_sudo_drop(org.as_deref(), endpoint, lease_id).await?;
            Ok(0)
        }
        None => {
            let opts = sudo::SudoOpts {
                org,
                endpoint,
                role: base_role,
                ttl: args.ttl,
                reason: args.reason,
                factor: base_factor,
                passphrase_fd: args.elevation_passphrase_fd,
                no_cache: args.no_cache,
            };
            if args.shell {
                sudo::cmd_sudo_shell(opts).await
            } else if args.validate || args.cmd.is_empty() {
                sudo::cmd_sudo_elevate(opts).await?;
                Ok(0)
            } else {
                sudo::cmd_sudo_exec(opts, &args.cmd).await
            }
        }
    }
}

fn dispatch_context(action: ContextCmd, org: Option<&str>) -> Result<()> {
    match action {
        ContextCmd::List => commands::cmd_context_list(),
        ContextCmd::Show { org_name } => {
            commands::cmd_context_show(org_name.as_deref(), org)
        }
        ContextCmd::Use { org_name } => commands::cmd_context_use(&org_name),
        ContextCmd::Delete {
            org_name,
            purge_root,
            yes,
        } => commands::cmd_context_delete(&org_name, purge_root, yes),
    }
}

async fn dispatch_upgrade_cmd(
    org: Option<&str>,
    endpoint: Option<String>,
    u: UpgradeArgs,
) -> Result<()> {
    let has_legacy_overrides = u.ucloud_only
        || u.version.is_some()
        || u.repo.is_some()
        || !u.debs.is_empty()
        || u.k3s_version.is_some()
        || u.etcd_version.is_some();

    match u.action {
        Some(UpgradeCmd::Status) => {
            if distro::try_distro_tx_status(org, endpoint.clone()).await? {
                return Ok(());
            }
            upgrade::cmd_cluster_upgrade_status(org, endpoint).await
        }
        Some(UpgradeCmd::Abort) => {
            if distro::try_distro_tx_abort(org, endpoint.clone()).await? {
                return Ok(());
            }
            upgrade::cmd_cluster_upgrade_abort(org, endpoint).await
        }
        Some(UpgradeCmd::Retry { no_wait }) => {
            let nw = no_wait || u.no_wait;
            if distro::try_distro_tx_retry(org, endpoint.clone(), nw).await? {
                return Ok(());
            }
            upgrade::cmd_cluster_upgrade_retry(org, endpoint, nw).await
        }
        None => {
            if !has_legacy_overrides
                && distro::try_distro_upgrade(distro::DistroUpgradeOpts {
                    org,
                    endpoint: endpoint.clone(),
                    check_only: u.check,
                    include_os: u.include_os,
                    force_phased: u.force_phased,
                    drain: u.drain,
                    no_wait: u.no_wait,
                })
                .await?
            {
                return Ok(());
            }
            upgrade::cmd_cluster_upgrade(upgrade::ClusterUpgradeOpts {
                org: org.map(str::to_string),
                endpoint,
                check: u.check,
                ucloud_only: u.ucloud_only,
                version: u.version,
                repo: u.repo,
                debs: u.debs,
                k3s_version: u.k3s_version,
                k3s_sha256_amd64: u.k3s_sha256_amd64,
                k3s_sha256_arm64: u.k3s_sha256_arm64,
                etcd_version: u.etcd_version,
                etcd_sha256_amd64: u.etcd_sha256_amd64,
                etcd_sha256_arm64: u.etcd_sha256_arm64,
                drain: u.drain,
                no_wait: u.no_wait,
                skip_provenance: u.skip_provenance,
            })
            .await
        }
    }
}

async fn dispatch_pkg(
    action: PkgCmd,
    org: Option<&str>,
    endpoint: Option<String>,
) -> Result<()> {
    match action {
        PkgCmd::Update { source, from } => {
            distro::cmd_pkg_update(org, endpoint, source, from.as_deref())
                .await
        }
        PkgCmd::Upgrade(u) => dispatch_upgrade_cmd(org, endpoint, u).await,
        PkgCmd::List { upgradable } => {
            distro::cmd_pkg_list(org, endpoint, upgradable).await
        }
        PkgCmd::Info { name } => {
            distro::cmd_pkg_info(org, endpoint, &name).await
        }
        PkgCmd::Install { name, no_wait } => {
            distro::cmd_pkg_install(org, endpoint, &name, no_wait).await
        }
        PkgCmd::Remove { name, no_wait } => {
            distro::cmd_pkg_remove(org, endpoint, &name, no_wait).await
        }
        PkgCmd::Hold { name } => {
            distro::cmd_pkg_hold(org, endpoint, &name, true).await
        }
        PkgCmd::Unhold { name } => {
            distro::cmd_pkg_hold(org, endpoint, &name, false).await
        }
        PkgCmd::Config { name, set, unset } => {
            distro::cmd_pkg_config(org, endpoint, &name, &set, &unset).await
        }
        PkgCmd::Repo { action } => {
            dispatch_pkg_repo(action, org, endpoint).await
        }
        PkgCmd::SelfUpdate {
            channel,
            base_url,
            check,
        } => {
            let ch: ucloud_distro::Channel = channel.parse()?;
            distro::cmd_pkg_self_update(ch, base_url, check).await
        }
        PkgCmd::Archive { action } => dispatch_pkg_archive(action, org),
    }
}

async fn dispatch_pkg_repo(
    action: PkgRepoCmd,
    org: Option<&str>,
    endpoint: Option<String>,
) -> Result<()> {
    match action {
        PkgRepoCmd::List => distro::cmd_repo_list(org, endpoint).await,
        PkgRepoCmd::SetChannel { channel, source } => {
            let ch: ucloud_distro::Channel = channel.parse()?;
            distro::cmd_repo_set_channel(org, endpoint, source, ch).await
        }
        PkgRepoCmd::Add {
            name,
            url,
            channel,
            priority,
            sigstore_repo,
            sigstore_workflow,
            sigstore_ref,
            dual_key_file,
        } => {
            let ch: ucloud_distro::Channel = channel.parse()?;
            distro::cmd_repo_add(
                org,
                endpoint,
                name,
                url,
                ch,
                priority,
                sigstore_repo,
                sigstore_workflow,
                sigstore_ref,
                dual_key_file.as_deref(),
            )
            .await
        }
        PkgRepoCmd::Remove { name } => {
            distro::cmd_repo_remove(org, endpoint, &name).await
        }
    }
}

fn dispatch_pkg_archive(
    action: PkgArchiveCmd,
    org: Option<&str>,
) -> Result<()> {
    match action {
        PkgArchiveCmd::Check { dir, channel } => {
            let ch: ucloud_distro::Channel = channel.parse()?;
            distro::cmd_archive_check(&dir, ch)
        }
        PkgArchiveCmd::Verify {
            dir,
            channel,
            repo,
            workflow,
            git_ref,
            dual_key_file,
        } => {
            let ch: ucloud_distro::Channel = channel.parse()?;
            distro::cmd_archive_verify(
                &dir,
                ch,
                repo,
                workflow,
                git_ref,
                dual_key_file.as_deref(),
            )
        }
        PkgArchiveCmd::Sign {
            release,
            out,
            kit,
            passphrase,
            shares,
        } => distro::cmd_archive_sign(
            &release,
            &out,
            org,
            kit.as_deref(),
            passphrase,
            &shares,
        ),
    }
}

async fn dispatch_cluster(
    action: ClusterCmd,
    org: Option<&str>,
    endpoint: Option<String>,
) -> Result<()> {
    match action {
        ClusterCmd::Status => commands::cmd_status(org, endpoint).await,
        ClusterCmd::EnableHa {
            nodes,
            no_promote,
            kit,
            passphrase,
            shares,
            yes,
        } => {
            ceremony::cmd_cluster_enable_ha(
                org,
                endpoint,
                &nodes,
                no_promote,
                kit.as_deref(),
                passphrase,
                &shares,
                yes,
            )
            .await
        }
        ClusterCmd::Seal { reason, force } => {
            commands::cmd_cluster_seal(org, endpoint, reason, force).await
        }
        ClusterCmd::Unseal { ttl, reason } => {
            commands::cmd_cluster_unseal(org, endpoint, Some(&ttl), reason)
                .await
        }
        ClusterCmd::Upgrade(u) => dispatch_upgrade_cmd(org, endpoint, u).await,
    }
}

async fn dispatch_manifest(
    action: ManifestCmd,
    org: Option<&str>,
    endpoint: Option<String>,
) -> Result<()> {
    match action {
        ManifestCmd::Inspect { file } => {
            commands::cmd_manifest_inspect(file.as_deref(), org)
        }
        ManifestCmd::Sync => commands::cmd_manifest_sync(org, endpoint).await,
    }
}

async fn dispatch_recovery(
    action: RecoveryCmd,
    org: Option<&str>,
    endpoint: Option<String>,
) -> Result<()> {
    match action {
        RecoveryCmd::Verify {
            kit,
            passphrase,
            shares,
        } => commands::cmd_recovery_verify(&kit, passphrase, &shares),
        RecoveryCmd::Restore {
            org_name,
            org_id,
            mnemonic,
            mnemonic_file,
            config,
            allow_default_network,
            passphrase,
            out,
            force,
        } => ceremony::cmd_recovery_restore(
            &org_name,
            &org_id,
            mnemonic,
            mnemonic_file.as_ref(),
            config.as_ref(),
            allow_default_network,
            passphrase,
            out.as_ref(),
            force,
        ),
        RecoveryCmd::AdminCert {
            username,
            kit,
            passphrase,
            shares,
            reset_elevation,
        } => {
            ceremony::cmd_recovery_admin_cert(
                org,
                username.as_deref(),
                endpoint,
                kit.as_deref(),
                passphrase,
                &shares,
                reset_elevation,
            )
            .await
        }
        RecoveryCmd::Cleanup {
            dir,
            yes,
            remove_local_root,
        } => commands::cmd_recovery_cleanup(
            org,
            dir.as_deref(),
            yes,
            remove_local_root,
        ),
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
        UserCmd::Show { username } => {
            commands::cmd_user_show(org, endpoint, username.as_deref()).await
        }
        UserCmd::Quota { action } => {
            dispatch_user_quota(action, org, endpoint).await
        }
        UserCmd::Invite { username, out } => {
            commands::cmd_user_invite(org, endpoint, &username, out).await
        }
        UserCmd::Revoke { username } => {
            commands::cmd_user_revoke(org, endpoint, &username).await
        }
    }
}

async fn dispatch_user_quota(
    action: UserQuotaCmd,
    org: Option<&str>,
    endpoint: Option<String>,
) -> Result<()> {
    match action {
        UserQuotaCmd::Show { username } => {
            commands::cmd_user_quota_show(org, endpoint, username.as_deref())
                .await
        }
        UserQuotaCmd::Set {
            username,
            cpu,
            memory,
            cpu_requests,
            cpu_limits,
            memory_requests,
            memory_limits,
            max_pods,
        } => {
            commands::cmd_user_quota_set(
                org,
                endpoint,
                &username,
                ucloud_api::SetUserQuotaRequest {
                    cpu_requests: cpu_requests.or_else(|| cpu.clone()),
                    cpu_limits: cpu_limits.or(cpu),
                    memory_requests: memory_requests
                        .or_else(|| memory.clone()),
                    memory_limits: memory_limits.or(memory),
                    max_pods,
                    reset: false,
                },
            )
            .await
        }
        UserQuotaCmd::Reset { username } => {
            commands::cmd_user_quota_set(
                org,
                endpoint,
                &username,
                ucloud_api::SetUserQuotaRequest {
                    reset: true,
                    ..ucloud_api::SetUserQuotaRequest::default()
                },
            )
            .await
        }
    }
}

async fn dispatch_wg(
    action: WgCmd,
    org: Option<&str>,
    endpoint: Option<String>,
) -> Result<()> {
    match action {
        WgCmd::Config { device, out } => {
            let _ = wg::cmd_wg_config(org, endpoint, device, out).await?;
            Ok(())
        }
        WgCmd::Up {
            device,
            replace,
            seal,
        } => wg::cmd_wg_up(org, endpoint, device, replace, seal).await,
        WgCmd::Down => wg::cmd_wg_down(org),
        WgCmd::Status => wg::cmd_wg_status(org),
        WgCmd::List => wg::cmd_wg_list(org, endpoint).await,
        WgCmd::Revoke { device_id } => {
            wg::cmd_wg_revoke(org, endpoint, &device_id).await
        }
    }
}

async fn dispatch_bootstrap(
    org: Option<String>,
    endpoint: Option<String>,
    b: BootstrapArgs,
) -> Result<()> {
    ceremony::cmd_bootstrap_ceremony(BootstrapCeremonyOpts {
        org,
        ssh: SshTarget {
            target: b.ssh,
            port: b.ssh_port,
            ssh_key: b.ssh_key,
        },
        hostname_override: b.hostname,
        site: b.site,
        node_endpoint: b.node_endpoint,
        ha_peers: b.ha_peers,
        connect: b.connect,
        seal: b.seal,
        stage_bins: b.stage_bins,
        deb: b.deb,
        kit: b.kit,
        passphrase: b.passphrase,
        shares: b.shares,
        endpoint_override: endpoint,
        distro_channel: b.distro_channel.map(|c| c.parse()).transpose()?,
        distro_dir: b.distro_dir,
    })
    .await
}

async fn dispatch_node(
    action: NodeCmd,
    org: Option<String>,
    endpoint: Option<String>,
) -> Result<()> {
    let org_name = org.as_deref();
    match action {
        NodeCmd::Add(args) => {
            let a = *args;
            commands::cmd_node_add(NodeAddOpts {
                org,
                endpoint,
                hostname: a.hostname,
                role: a.role.into(),
                site: a.site,
                until: a.until,
                claim_storage: a.storage,
                node_endpoint: a.node_endpoint,
                keep_breakglass_ssh: a.keep_breakglass_ssh,
                out_dir: a.out_dir,
                ssh_target: a.ssh,
                ssh_port: a.ssh_port,
                ssh_key: a.ssh_key,
                stage_bins_dir: a.stage_bins,
                deb: a.deb,
                binary_base_url: a.binary_base_url,
                kit: a.kit,
                passphrase: a.passphrase,
                shares: a.shares,
            })
            .await
        }
        NodeCmd::List { all } => {
            commands::cmd_node_list(org_name, endpoint, all).await
        }
        NodeCmd::Show { node, all } => {
            commands::cmd_node_show(org_name, endpoint, node.as_deref(), all)
                .await
        }
        NodeCmd::Promote {
            node,
            kit,
            passphrase,
            shares,
        } => {
            ceremony::cmd_node_promote(
                org_name,
                endpoint,
                &node,
                kit.as_deref(),
                passphrase,
                &shares,
            )
            .await
        }
        NodeCmd::Reboot {
            node,
            force,
            reason,
        } => {
            commands::cmd_node_reboot(org_name, endpoint, &node, force, reason)
                .await
        }
        NodeCmd::SetSite { node, site } => {
            storage::cmd_node_set_site(org_name, endpoint, &node, &site).await
        }
        NodeCmd::SetUntil { node, date, yes } => {
            absence::cmd_node_set_until(org_name, endpoint, &node, date, yes)
                .await
        }
        NodeCmd::Absence {
            lost_after,
            remove_after,
        } => {
            absence::cmd_node_absence(
                org_name,
                endpoint,
                lost_after,
                remove_after,
            )
            .await
        }
        NodeCmd::Revoke {
            node,
            kit,
            passphrase,
            shares,
        } => {
            commands::cmd_node_revoke(
                org_name,
                endpoint,
                &node,
                kit.as_deref(),
                passphrase,
                &shares,
            )
            .await
        }
    }
}

async fn dispatch_storage(
    action: StorageCmd,
    org: Option<&str>,
    endpoint: Option<String>,
) -> Result<()> {
    match action {
        StorageCmd::Df {
            nodes,
            volumes,
            site,
        } => {
            storage::cmd_storage_df(
                org,
                endpoint,
                nodes,
                volumes,
                site.as_deref(),
            )
            .await
        }
        StorageCmd::Volumes { site } => {
            storage::cmd_storage_df(
                org,
                endpoint,
                false,
                true,
                site.as_deref(),
            )
            .await
        }
        StorageCmd::Pool { action } => match action {
            StoragePoolCmd::List { site } => {
                storage::cmd_storage_pool_list(org, endpoint, site.as_deref())
                    .await
            }
            StoragePoolCmd::Show { name } => {
                storage::cmd_storage_pool_show(org, endpoint, &name).await
            }
            StoragePoolCmd::Create {
                name,
                site,
                media,
                replicas,
                set_default,
            } => {
                storage::cmd_storage_pool_create(
                    org,
                    endpoint,
                    name,
                    site,
                    media.into(),
                    replicas,
                    set_default,
                )
                .await
            }
            StoragePoolCmd::Update {
                name,
                media,
                replicas,
                set_default,
            } => {
                storage::cmd_storage_pool_update(
                    org,
                    endpoint,
                    &name,
                    media.map(Into::into),
                    replicas,
                    if set_default { Some(true) } else { None },
                )
                .await
            }
            StoragePoolCmd::SetDefault { name } => {
                storage::cmd_storage_pool_set_default(org, endpoint, &name)
                    .await
            }
            StoragePoolCmd::Delete { name } => {
                storage::cmd_storage_pool_delete(org, endpoint, &name).await
            }
        },
    }
}

async fn dispatch_maintenance(
    action: MaintenanceCmd,
    org: Option<&str>,
    endpoint: Option<String>,
) -> Result<()> {
    match action {
        MaintenanceCmd::Status => {
            commands::cmd_maintenance_status(org, endpoint).await
        }
        MaintenanceCmd::Pause { reason } => {
            commands::cmd_maintenance_pause(org, endpoint, reason).await
        }
        MaintenanceCmd::Resume { clear_locks } => {
            commands::cmd_maintenance_resume(org, endpoint, clear_locks).await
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upgrade_digest_flags_require_matching_component_version() {
        assert!(
            Cli::try_parse_from([
                "clu",
                "upgrade",
                "--k3s-sha256-amd64",
                "abc"
            ])
            .is_err(),
            "--k3s-sha256-amd64 without --k3s-version must be rejected"
        );
        assert!(
            Cli::try_parse_from([
                "clu",
                "cluster",
                "upgrade",
                "--etcd-sha256-arm64",
                "def",
            ])
            .is_err(),
            "--etcd-sha256-arm64 without --etcd-version must be rejected"
        );
        assert!(Cli::try_parse_from([
            "clu",
            "upgrade",
            "--k3s-version",
            "v1.37.4+k3s1",
            "--k3s-sha256-amd64",
            "abc",
        ])
        .is_ok());
        assert!(Cli::try_parse_from([
            "clu",
            "upgrade",
            "--etcd-version",
            "v3.5.37",
            "--etcd-sha256-arm64",
            "def",
        ])
        .is_ok());
    }
}

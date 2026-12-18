# Ulti-cloud administrator guide

This guide covers initializing a new Ulti-cloud organization, safeguarding
the offline Org Root CA, bootstrapping Cluster 0 Node 0 on Ubuntu 24.04 LTS,
and managing users, AI agents, nodes, and certificates.

## Prerequisites

- Target hosts running **Ubuntu 24.04 LTS** dedicated exclusively to
  Ulti-cloud (`clud` manages apt upgrades, `nftables`, WireGuard, and `k3s`).
- `clu` installed on your admin workstation.
- Prebuilt `clud` and `ucloud-ctl` binaries accessible either locally (for
  `--stage-bins`) or at an HTTPS URL (for `--binary-base-url`).

## Step 1: Initialize the organization

### Interactive interview (default)

Run `clu init` to walk through the 6-prompt opinionated configuration
interview:

```bash
clu init
```

Prompts cover:

1. Organization name (DNS-safe, e.g. `acme`, yielding `acme.ucloud`)
2. Founding admin username (defaults to `$USER`)
3. Cluster 0 Node 0 IP/hostname and delivery format (`cloud-init`,
   `autoinstall`, `script`, or `ssh`)
4. WireGuard overlay CIDR (default `10.90.0.0/16`)
5. Offline Org Root recovery protection (Argon2id passphrase or Shamir M-of-N
   split shares)
6. Autonomous Ubuntu maintenance window in UTC (default `03:00-05:00`)

Pass `--advanced` to customize pod/service CIDRs, certificate TTLs,
break-glass SSH, or Day 1 `cert-manager` deployment. Every interactive run
writes `ucloud.toml` so future runs are reproducible.

### Preseed configuration (`--config`)

Skip the interview completely with a TOML preseed file:

```toml
org_name = "acme"
org_domain = "acme.ucloud"
admin_username = "alice"
deploy_cert_manager = true

[node0]
hostname = "c0-node0"
endpoint = "192.168.77.10"
ssh_user = "ubuntu"
keep_breakglass_ssh = true
delivery = "cloud-init"
host_os = "ubuntu2404-lts"

[network]
wireguard_cidr = "10.90.0.0/16"
wireguard_port = 51820
pod_cidr = "10.91.0.0/16"
service_cidr = "10.92.0.0/16"
api_port = 8443
expose_external_api = true

[pki]
root_ca_ttl_days = 3650
intermediate_ca_ttl_days = 1095
user_cert_ttl_days = 7
node_cert_ttl_days = 30
service_cert_ttl_days = 14
# Optional Shamir quorum (omit to use Argon2id passphrase):
# shamir_threshold = 2
# shamir_shares = 3

[maintenance]
unattended_upgrades = true
auto_reboot = true
window_utc = "03:00-05:00"
max_concurrent_nodes = 1

[storage]
phase1_local_path = true
distributed_block_engine = "longhorn"
object_storage_engine = "garage"
auto_enable_distributed_min_nodes = 2

[user_quotas]
cpu_requests = "4"
cpu_limits = "8"
memory_requests = "8Gi"
memory_limits = "16Gi"
max_pods = 32
```

Run:

```bash
UCLOUD_RECOVERY_PASSPHRASE='your-strong-passphrase' \
  clu init --config ucloud.toml --output-dir ./acme-init
```

### Offline Org Root custody

`clu init` writes `recovery-kit.ucloud-recovery.json` (and `shamir-shares.txt`
when Shamir is enabled). The offline dual Org Root keypair (ECDSA P-384 +
ML-DSA-87) is **never** included in `bootstrap-bundle.json` and never touches
Cluster 0.

Verify your recovery kit before moving it to offline storage:

```bash
clu recovery verify --kit ./acme-init/recovery-kit.ucloud-recovery.json
```

For Shamir recovery kits, verify with any `M` shares:

```bash
clu recovery verify \
  --kit ./acme-init/recovery-kit.ucloud-recovery.json \
  --share 'ucloud-share-v1:...' \
  --share 'ucloud-share-v1:...'
```

Move the recovery kit (and distribute Shamir shares separately) to offline
media immediately after verification.

## Step 2: Bootstrap Cluster 0 Node 0

Choose any delivery method generated in `./acme-init/`:

- **Cloud VM (`cloud-init`):** Pass `cloud-init.yaml` as instance user-data
  (with `--binary-base-url` set during `clu init` so the host downloads `clud`
  and `ucloud-ctl`).
- **Bare metal ISO/PXE (`autoinstall`):** Serve `autoinstall.yaml` to Ubuntu
  Subiquity.
- **Existing Ubuntu 24.04 LTS host via SSH push:**

```bash
clu bootstrap \
  --bundle ./acme-init/bootstrap-bundle.json \
  --ssh ubuntu@192.168.77.10 \
  --stage-bins ./target/release
```

On Node 0, `clud bootstrap` configures:

1. Hostname, `unattended-upgrades`, and deny-by-default `nftables`
2. Native kernel WireGuard `wg0` (`10.90.0.1/16`)
3. Dedicated `ucloud-etcd.service` (mTLS, isolated from k3s)
4. Unprivileged `ucloud-ctl.service` (seeds `ucloud-etcd`, removes seed file)
5. `k3s` server with custom org-chained CAs under
   `/var/lib/rancher/k3s/server/tls/`
6. `cert-manager` + `ucloud-ca` `ClusterIssuer` pointing to `ucloud-ctl` ACME
7. `clud.service` reconciliation daemon, then shreds `bootstrap-bundle.json`

Verify Node 0 is active (your founding admin context was already saved by
`clu init`):

```bash
clu status
```

## Step 3: Manage users and AI agents

Add a human developer:

```bash
clu user add bob --role developer --email bob@acme.example
```

Add a constrained AI maintenance agent:

```bash
clu user add patch-bot --kind agent --role maintenance-agent --out bot.invite
```

Built-in roles: `viewer`, `developer`, `maintenance-agent`, `operator`,
`cluster-admin`, `org-admin`. Only human `org-admin` principals can authorize
governance updates; `maintenance-agent` principals are bounded to their
configured concurrency limit and cannot escalate permissions.

List or immediately revoke principals:

```bash
clu user list
clu user revoke bob
```

Revocation takes effect on the next mTLS API call or certificate renewal
attempt.

## Step 4: Onboard and manage nodes

### SSH push (reachable hosts)

```bash
clu node add worker-1 \
  --role worker \
  --node-endpoint 192.168.77.11:51820 \
  --ssh ubuntu@192.168.77.11 \
  --stage-bins ./target/release
```

### Pull join (NATted edge nodes or cloud-init VMs)

Omit `--ssh` to emit `cloud-init.yaml`, `join.sh`, and `join-bundle.json`
into `--out-dir`:

```bash
clu node add pi-edge-1 --role worker --out-dir ./pi-edge-1
```

Boot the node with `cloud-init.yaml` or execute `join.sh` on the host. The
node generates its own WireGuard, ECDSA P-384, and ML-KEM-1024 keys locally,
exchanges the single-use join token with Cluster 0, joins `wg0`, and starts
`k3s-agent`. Cluster 0 automatically increments and re-signs the Global
Manifest Bootstrap Cache so all peers converge via `clud`.

List or revoke nodes:

```bash
clu node list
clu node revoke <node-id>
```

Revoking a node removes it from the Global Manifest WireGuard peer cache and
rejects its mTLS credentials immediately.

## Operations and troubleshooting

- **Inspect host daemons on Node 0:**
  `systemctl status ucloud-etcd ucloud-ctl k3s clud`
- **Inspect WireGuard mesh:** `sudo wg show wg0`
- **Inspect firewall:** `sudo nft list table inet ucloud`
- **Verify Global Manifest integrity:** `clu manifest inspect`
- **Backup Cluster 0 org state:** Snapshot `ucloud-etcd` with `etcdctl` using
  the mTLS certs in `/var/lib/ucloud/ctl/` alongside a copy of `manifest.json`.
  Keep `recovery-kit.ucloud-recovery.json` offline and independent of Cluster 0.

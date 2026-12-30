# Ulti-cloud administrator guide

This guide covers initializing an Ulti-cloud organization's offline Org Root,
provisioning Ubuntu 24.04 LTS hosts with secret-free Stage 1 `cloud-init`,
bootstrapping Cluster 0 over local Ansible, switching to HA mode, and
managing users, AI agents, and nodes.

## Prerequisites

- Target hosts running **Ubuntu 24.04 LTS** dedicated exclusively to
  Ulti-cloud (`clud` manages apt upgrades, `nftables`, WireGuard, and `k3s`).
- `clu` installed on your admin workstation (no Ansible installation is
  required on your workstation; Stage 2 playbooks are embedded in `clu` and
  execute locally on each server).
- Prebuilt `clud` and `ucloud-ctl` binaries alongside `clu`, in
  `~/.local/lib/ucloud`, or on `$PATH` (override with `--stage-bins`).

## Step 1: Initialize the Org Root (Wave 1, 100% offline)

### Interactive interview (default)

Run `clu init` to create your Org Root keys and Root CA completely offline
(no servers or IPs required yet). You can initialize multiple organizations
side-by-side (for example `home` and `work`) on the same workstation:

```bash
clu init
```

Prompts cover:

1. Organization name (DNS-safe, e.g. `home`, `work`, `acme`)
2. Founding admin username (defaults to `$USER`)
3. Offline Org Root CA recovery protection (Argon2id passphrase or Shamir M-of-N
   split shares)
4. Autonomous Ubuntu maintenance window in UTC (default `03:00-05:00`)

`clu init` automatically allocates a fresh non-overlapping `10.<64..254>.0.0/16`
supernet (carved into `/20` WireGuard, `/20` Services, and `/17` Pods) that
avoids other locally initialized orgs, enrolled WireGuard tunnels, and active
workstation routes so multiple clouds can remain connected simultaneously.

Pass `--advanced` to customize CIDRs, Node 0 hostname/endpoint, certificate
TTLs, break-glass SSH, or Day 1 `cert-manager` deployment. Interactive runs
print your 24-word BIP-39 Org Root recovery sheet and run a 2-word
confirmation quiz (skip with `--yes` or `--config`).

### Preseed configuration (`--config`)

Skip the interview with a minimal TOML preseed (omitting `[node0]` and
`[network]` automatically allocates disjoint CIDRs and defers Node 0's IP
until `clu bootstrap`):

```toml
org_name = "acme"
admin_username = "alice"
```

Or specify every section explicitly:

```toml
org_name = "acme"
org_domain = "acme.ucloud"
admin_username = "alice"
deploy_cert_manager = true

[node0]
hostname = "node1"
endpoint = "203.0.113.10"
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

Optionally pass `--ssh-pubkey ~/.ssh/id_ed25519.pub` if your cloud provider
or KVM setup does not inject an `ubuntu` SSH key automatically. By default,
`clu init` **never** writes plaintext 24-word recovery phrases or Shamir
shares to disk (they are displayed on your terminal only, and the interactive
2-word confirmation quiz runs before any file is written). Pass
`--write-recovery-plaintext` only if you intentionally want `paper-backup.txt`
or `shamir-share-*.txt` written into `--output-dir` (for example onto an
encrypted USB volume or tmpfs).

### Offline Org Root custody and recovery

`clu init` stores only ciphertext on disk: a passphrase- or Shamir-sealed Org
Root record at `~/.config/ucloud/roots/<org>.root.json` (`0600`) and an
offline `recovery-kit.ucloud-recovery.json` in `--output-dir`.
The 24-word BIP-39 phrase displayed on stdout deterministically derives both
the ECDSA P-384 and ML-DSA-87 Org Root keypairs via `HKDF-SHA384`.

Verify your recovery kit before moving it offline:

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

To reconstruct your local Org Root on a new workstation from the paper backup
(passing `--config ucloud.toml` with the network CIDRs printed on
`paper-backup.txt`):

```bash
clu recovery restore \
  --org-name acme \
  --org-id org_... \
  --config ./acme-init/ucloud.toml \
  --mnemonic "word1 word2 ... word24"
```

Once you have verified your offline backup, wipe lingering plaintext
`paper-backup.txt` / `shamir-share-*.txt` files across both the default init
directory and any recorded `--output-dir` (pass `--dir <path>` to scan an
extra directory). Add `--remove-local-root` to also remove
`~/.config/ucloud/roots/<org>.root.json` and any local
`recovery-kit.ucloud-recovery.json` copies so daily-driver laptops hold zero
root material:

```bash
clu recovery cleanup --org acme
# Optional offline-only custody (pass `--kit /mnt/offline/recovery-kit.json`
# for future governance ceremonies):
clu recovery cleanup --org acme --remove-local-root
```

All Org-Root-signed commands (`bootstrap`, `cluster enable-ha`,
`node add --role controller`, `node revoke`, `recovery admin-cert`) accept
`--kit <path>` directly from offline media.

## Step 2: Provision servers (optional Stage 1 prep)

Attach **your own SSH public key** in your provider console and install
**Ubuntu 24.04 LTS**:

- **Cloud VMs (AWS, Hetzner, OVH Public Cloud, KVM):** optionally paste
  `./acme-init/cloud-init.yaml` (~250 bytes, **zero secrets**, preserves your
  provider-injected `ubuntu` SSH key unless `--ssh-pubkey` was passed) into
  user-data for one or many servers at once.
- **Dedicated / Bare Metal (OVH Dedicated, etc.):** leave the post-install
  script blank (or optionally paste `./acme-init/post-install.sh`, a tiny
  secret-free bash script).
- **Bare-metal ISO / PXE (Ubuntu Subiquity):** pass `--ssh-pubkey` to
  `clu init` and serve `./acme-init/autoinstall.yaml`.

Stage 1 scripts are optional whenever your Ubuntu 24.04 LTS host is reachable
over SSH: `clu bootstrap` and `clu node add --ssh` automatically install any
missing Stage 1 packages (`ansible-core`, `wireguard-tools`, `nftables`,
`unattended-upgrades`, `curl`, `ca-certificates`, `jq`) before running Stage 2.

## Step 3: Bootstrap Cluster 0 `node1` (Wave 2)

Once `node1` accepts SSH, run (add `--connect` to automatically run `clu wg up`
and `clu kubeconfig` once ready):

```bash
clu bootstrap \
  --org acme \
  --ssh ubuntu@203.0.113.10 \
  --connect
```

To bootstrap a 3-controller HA Cluster 0 in a single Org Root unlock, pass
`--ha-peers` (comma-separated `user@host` or `hostname=user@host`):

```bash
clu bootstrap \
  --org acme \
  --ssh ubuntu@203.0.113.10 \
  --ha-peers ubuntu@203.0.113.11,ubuntu@203.0.113.12 \
  --connect
```

What happens under the hood:

1. **Stage 2a:** `clu` uploads `clud`, `ucloud-ctl`, and the embedded Stage 2
   playbook to `/tmp/ucloud-stage/` and runs `ansible-playbook -c local` on
   `node1`. The playbook verifies SHA-256 digests and runs
   `clud keygen-controller`, which generates `node1`'s `User/Identity CA`,
   `Infrastructure CA`, and WireGuard keys locally (`0600`) and exports only
   public CSRs.
2. **Workstation signing:** `clu` unlocks your local Org Root in RAM, signs
   `node1`'s two CA CSRs, dual-signs genesis `GlobalManifest` rev 1
   (`ha_mode = single-node`), and generates your founding admin P-384 keypair
   and CSR locally.
3. **Stage 2b:** `clu` pushes only public signed certs, the manifest, and
   your admin CSR. `clud apply-controller` configures `nftables` (blocking
   pod access to `169.254.169.254/32`), brings up `wg0` (`10.90.0.1`), starts
   dedicated `ucloud-etcd` (`2479`/`2480`) and unprivileged `ucloud-ctl`
   (`8443`), initializes `k3s` with custom org-chained CAs, deploys
   `cert-manager` wired to `ClusterIssuer/ucloud-ca`, signs your founding
   admin CSR locally with `node1`'s `Identity CA`, starts `clud.service`, and
   shreds `/tmp/ucloud-stage/`.

Verify Cluster 0 is active, then connect your admin workstation to WireGuard
and fetch your standing (`ucloud-cluster-viewer` + personal namespace)
Kubernetes `kubeconfig`:

```bash
clu status
clu wg up --seal
clu kubeconfig
```

Expected `clu status` output shows `HA Mode: single-node (1 controller)`,
`k3s=ready`, and `cert-manager=ready`. Once `clu wg up` is active, `clu` and
`kubectl` reach Cluster 0 directly over the encrypted WireGuard overlay
(`10.90.0.1`).

## Step 4: Add worker nodes (single-node mode)

Cluster 0 remains in `single-node` mode as worker nodes join.

### SSH push via local Ansible (reachable hosts)

```bash
clu sudo -- clu node add worker-1 \
  --role worker \
  --node-endpoint 203.0.113.11:51820 \
  --ssh ubuntu@203.0.113.11 \
  --stage-bins ./target/release
```

### Pull join (NATted edge nodes or cloud-init VMs)

Omit `--ssh` to emit `cloud-init.yaml`, `join.sh`, and `join-bundle.json`
into `--out-dir`:

```bash
clu sudo -- clu node add pi-edge-1 --role worker --out-dir ./pi-edge-1
```

Each worker generates its own WireGuard, ECDSA P-384, and ML-KEM-1024 keys
locally, derives a post-quantum WireGuard `PresharedKey` with Cluster 0,
joins `wg0` and `k3s-agent`, and starts `clud.service`.

## Step 5: Enable HA mode and add secondary controllers

Adding controller nodes is blocked while Cluster 0 is in `single-node` mode.
When you are ready to run a multi-controller Cluster 0 (3 controllers
recommended for Raft quorum tolerance):

1. Flip the permanent one-way HA switch (requires a human `org-admin` and
   local Org Root unlock):

```bash
clu sudo -- clu cluster enable-ha
```

2. Join `node2` and `node3` as HA controllers using the Stage 2 local-Ansible
   CSR ceremony:

```bash
clu sudo --ttl 30m -- clu node add node2 \
  --role controller \
  --node-endpoint 203.0.113.12:51820 \
  --ssh ubuntu@203.0.113.12 \
  --stage-bins ./target/release

clu sudo --ttl 30m -- clu node add node3 \
  --role controller \
  --node-endpoint 203.0.113.13:51820 \
  --ssh ubuntu@203.0.113.13 \
  --stage-bins ./target/release
```

Each secondary controller generates its own per-host `User/Identity CA` and
`Infrastructure CA` keys locally, has its CSRs signed by your Org Root, joins
`ucloud-etcd` safely as a Raft learner before automatic promotion to a full
voting member over `wg0:2479`, joins `k3s server` over `wg0`, and shares
fresh 256-bit WireGuard preshared keys with peer controllers.

Verify HA quorum and inspect bare-metal node hardware/endpoints:

```bash
clu status
clu node list
clu node show node1
```

## Step 6: Manage users, AI agents, and nodes

Add a human developer:

```bash
clu sudo -- clu user add bob --role developer --email bob@acme.example
```

Add a constrained AI maintenance agent:

```bash
clu sudo -- clu user add patch-bot --kind agent --role maintenance-agent --out bot.invite
```

Built-in roles: `viewer`, `developer`, `maintenance-agent`, `operator`,
`cluster-admin`, `org-admin`. Only human `org-admin` principals can authorize
governance updates, manage users, or run `clu cluster enable-ha` (non-human
principals cannot be assigned `org-admin` or `cluster-admin`).

Re-issue a single-use 24h invite for an existing active user (onboarding a
second workstation or recovering from an expired client certificate without
revoking their identity):

```bash
clu sudo -- clu user invite bob --out bob-laptop2.invite
```

List (standing) or immediately revoke (elevated) principals, workstation
WireGuard devices, and nodes:

```bash
clu user list
clu sudo -- clu user revoke bob
clu wg list
clu sudo -- clu wg revoke <device-id>
clu node list
clu sudo -- clu node revoke <node-id>
```

Revoking a user cascades immediately across all three layers: mTLS API
authentication (`401`, with `principal_id` SPIFFE binding and cert revocation
so recreating a username later can never reactivate old certs or invites), all
owned workstation WireGuard peers (purged from `wg0` on every controller within
5 seconds), and Kubernetes `ServiceAccount` bindings (invalidating cached
`kubeconfig` tokens immediately).

Revoking an HA controller via `clu node revoke <controller-node-id>` unlocks
your offline Org Root to sign a new Global Manifest marking that controller's
Identity and Infrastructure CAs revoked, removes its `ucloud-etcd` Raft member
and `k3s` node, updates `cert-manager`'s HA ACME `Endpoints`, and strips its
WireGuard peer and PSKs.

If the sole `org-admin`'s 7-day client certificate expires, mint a fresh admin
certificate offline using your Org Root without rebuilding the cluster:

```bash
clu recovery admin-cert --org acme
```

## Step 7: Coordinated OS patching and reboots

Every node runs `unattended-upgrades` for Ubuntu security updates with
`Automatic-Reboot "false"`. Instead of rebooting simultaneously and breaking
Raft quorum, `clud` reports `/var/run/reboot-required` and its kernel
`boot_id` on each heartbeat while `ucloud-ctl` acts as the cluster reboot
coordinator:

- Enforces the UTC maintenance window (`[maintenance].window_utc`) and
  `max_concurrent_nodes` (default `1`).
- In `ha` mode, never reboots more than one controller at a time and blocks
  controller reboots unless all peer controllers are `Ready`.
- Cordons and drains workloads (honoring PodDisruptionBudgets unless `--force`
  is passed), grants a reboot lease, waits for the node to return with a new
  `boot_id` and active `k3s`/`k3s-agent`, and automatically uncordons it.
- Trips a circuit breaker (pausing automatic reboots) if a rebooted node does
  not recover within 15 minutes, preventing a bad kernel update from cascading.

Admin commands:

```bash
clu maintenance status
clu sudo -- clu maintenance pause --reason "release freeze"
clu sudo -- clu maintenance resume
clu sudo -- clu maintenance resume --clear-locks
clu sudo -- clu node reboot worker-1
clu sudo -- clu node reboot node2 --force
```

## Zero Standing Privileges (`clu sudo`) & Break-Glass SSH Seal

Ulti-cloud enforces **Zero Standing Privileges (ZSP)** for human
administrators across both `ucloud-ctl` and Kubernetes (`k3s`):

- **Standing day-to-day identity:** Admin-eligible accounts (`org-admin` and
  `cluster-admin`) authenticate day-to-day with non-admin standing credentials
  and receive read-only `ClusterRole/ucloud-cluster-viewer` observability
  (`kubectl get nodes`, `kubectl top`, `get pods -A`, `pods/log`, `events`,
  `cert-manager` status — explicitly excluding `Secrets`, `exec`, and all
  writes) plus `admin` in their own `u-<user>` namespace.
- **Step-up elevation (`clu sudo`):** Mutating admin APIs (`user add/revoke`,
  `node add/reboot/revoke`, `maintenance pause/resume`, `cluster seal/unseal`,
  `enable-ha`) and Kubernetes `cluster-admin` require an active server-verified
  elevation lease backed by Argon2id passphrase (RFC 9106) or TOTP (RFC 6238):
  ```bash
  clu sudo enroll                              # set passphrase or TOTP once
  clu sudo                                     # elevate this terminal (5m, no extra shell)
  clu sudo -v --ttl 15m                        # same as bare `clu sudo` (custom TTL)
  clu sudo clu cluster seal                    # prompts once, caches 5m in this terminal
  clu sudo kubectl -n kube-system get pods     # reuses terminal lease, no re-prompt
  clu sudo --no-cache -- clu cluster seal      # strict one-shot (instant drop)
  clu sudo -s --ttl 15m --reason "upgrade"     # optional elevated subshell
  clu sudo status                              # view enrollment & active leases
  clu sudo -k                                  # drop/revoke active lease immediately
  ```
  Elevated mTLS certificates and per-lease Kubernetes `ServiceAccount` tokens
  are stored strictly in `0700` `tmpfs` (`$XDG_RUNTIME_DIR` or `/dev/shm`,
  verified via `/proc/self/mountinfo`), never touch `~/.kube/config`, and are
  bound to your controlling TTY, POSIX session leader + start time, boot ID,
  and SSH/multiplexer context. Leases drop automatically on non-sliding TTL
  expiry, `clu sudo -k`, terminal disconnect (`SIGHUP`), session exit, or
  server-side revocation. Non-interactive / headless invocations never cache.
  After 5 consecutive failed step-up attempts, elevation enters a 15-minute
  exponential cooldown; lost factors or lockouts are reset offline via
  `clu recovery admin-cert --reset-elevation`.
- **Break-glass SSH sealing:** Once WireGuard and `k3s` are verified, seal TCP
  `22` cluster-wide through the signed Global Manifest (`clud` drops TCP `22`
  on all interfaces and auto-seals newly joined nodes):
  ```bash
  clu sudo -- clu cluster seal
  clu sudo -- clu cluster unseal --ttl 30m --reason "emergency host debug"
  ```
  Temporary unseal windows are capped at 2 hours and auto-reseal locally inside
  `clud` even if `ucloud-ctl` is temporarily unreachable.

## Firewall and network isolation

Every node runs a persistent deny-by-default `nftables` ruleset
(`ucloud-nftables.service`, `table inet ucloud`) dynamically reconciled by
`clud` from the signed Global Manifest:

- **Public/LAN interfaces:** open only UDP `51820` (WireGuard), optional TCP
  `8443` (`ucloud-ctl`, controlled by `[network].expose_external_api`),
  optional TCP `80`/`443` (`[network].expose_public_ingress`, default `false`),
  and optional rate-limited break-glass SSH (`22`).
- **Controller-only overlay ports (`wg0`):** TCP `2479`/`2480` (`ucloud-etcd`,
  with Raft peer port locked by `--peer-cert-allowed-cn=ucloud-etcd-peer`) and
  TCP `2379`/`2380` (`k3s` etcd) accept traffic strictly from controller
  WireGuard IPs.
- **Cluster-node-only overlay ports (`wg0`):** TCP `10250` (kubelet) and UDP
  `8472` (Flannel VXLAN) accept traffic strictly from registered cluster nodes.
- **Workstation `wg0` peers:** permitted on TCP `6443` (`k3s` API), `8443`
  (`ucloud-ctl`, with `/acme/*` rejected `403`), `80`/`443`, and ping only.
- **Pod interfaces (`cni0`, `flannel.1`):** permitted on host DNS (`53`),
  `6443`, `8443`, `80`/`443`, and authenticated kubelet (`10250`, for
  `metrics-server` / `kubectl top`, protected by `--anonymous-auth=false` and
  RBAC); host SSH, etcd, and IPv4/IPv6 cloud IMDS (`169.254.169.254`,
  `fd00:ec2::254`) are dropped.

## Operations and troubleshooting

- **Inspect host daemons on a controller:**
  `systemctl status ucloud-nftables wg-quick@wg0 ucloud-etcd ucloud-ctl k3s clud`
- **Automatic certificate rotation:** `clud` rotates node mTLS certificates
  automatically at half TTL (`POST /v1/nodes/{id}/renew`), and `ucloud-ctl`
  rotates its own TLS server certificate and hot-reloads its `TlsAcceptor`
  without restarting.
- **Internal ACME & `cert-manager`:** `ClusterIssuer/ucloud-ca` targets the
  HA Kubernetes `Service` `ucloud-ctl-acme.cert-manager.svc.cluster.local:8443`
  with RFC 8555 External Account Binding (`Secret/ucloud-acme-eab` stored only
  in the `cert-manager` namespace) and strict JWS/single-use nonce verification.
- **Inspect `ucloud-etcd` Raft members:**
  ```bash
  sudo etcdctl --endpoints=https://127.0.0.1:2479 \
    --cacert=/var/lib/ucloud/ctl/ca.crt \
    --cert=/var/lib/ucloud/ctl/etcd-client.crt \
    --key=/var/lib/ucloud/ctl/etcd-client.key member list
  ```
- **Inspect WireGuard mesh and PSKs:** `sudo wg show wg0`
- **Inspect firewall and IMDS drop rule:** `sudo nft list table inet ucloud`
- **Verify Global Manifest integrity:** `clu manifest inspect`
- **Backup Cluster 0 org state:** Snapshot `ucloud-etcd` with `etcdctl` using
  the mTLS certs in `/var/lib/ucloud/ctl/` alongside a copy of
  `manifest.json`. Keep your written 24-word paper backup (or Shamir shares)
  and `recovery-kit.ucloud-recovery.json` offline and independent of Cluster 0.

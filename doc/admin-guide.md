# Ulti-cloud administrator guide

This guide covers initializing an offline Org Root, provisioning Ubuntu LTS
(24.04+) hosts, bootstrapping Cluster 0, expanding to HA, and managing
inventory, service exposure, security elevation, and coordinated OS
maintenance. See [doc/reference.md](reference.md) for the full `ucloud.toml`
schema, firewall port matrix, CLI summary, and host troubleshooting commands.

## Prerequisites

- **Dedicated Ubuntu LTS (24.04+) hosts only:** Never join a shared server
  or keep personal or out-of-band data on a cluster node. Joining a VM or
  bare-metal machine cedes **100% exclusive control** of OS and non-OS
  resources (CPU, memory, network, firewall, packages, all storage devices,
  and bare-metal lifecycle). Cluster management holds blanket authority to
  overwrite, reformat, or delete any file, package, user account, service,
  or disk not mandated by the base OS or installed Ulti-cloud services;
  nothing under `/home`, `/root`, `/opt`, or `/tmp` is preserved.
- `clu` on your admin workstation (no Ansible installation required; Stage 2
  playbooks are embedded in `clu` and run locally on each server).
- Prebuilt `ucloud-node` `.deb` (`--deb`) or `clud` and `ucloud-ctl`
  binaries alongside `clu`, in `~/.local/lib/ucloud`, or on `$PATH`
  (override with `--stage-bins`).

## Step 1: Initialize the Org Root (offline)

### Interactive interview (default)

Run `clu init` to create your Org Root keys and Root CA completely offline
(no servers or IPs required). Multiple organizations (for example `home` and
`work`) coexist on one workstation:

```bash
clu init
```

Prompts cover organization name, founding admin username, offline recovery
protection (Argon2id passphrase or Shamir M-of-N shares), and UTC maintenance
window (default `03:00-05:00`).

`clu init` automatically allocates a disjoint `10.<64..254>.0.0/16` supernet
(`/20` WireGuard, `/20` Services, `/17` Pods) avoiding other local orgs and
active host routes so multiple clouds stay connected simultaneously. Pass
`--advanced` to customize CIDRs, hostnames, TTLs, break-glass SSH, or
`cert-manager`.

### Preseed configuration (`--config`)

Skip the interview with a minimal `ucloud.toml` (see
[doc/reference.md](reference.md) for all sections):

```toml
org_name = "acme"
admin_username = "alice"
```

Run:

```bash
UCLOUD_RECOVERY_PASSPHRASE='your-strong-passphrase' \
  clu init --config ucloud.toml --output-dir ./acme-init
```

Pass `--ssh-pubkey ~/.ssh/id_ed25519.pub` if your provider does not inject
an `ubuntu` SSH key automatically. By default, `clu init` **never** writes
plaintext recovery phrases or Shamir shares to disk (stdout-only plus a
2-word confirmation quiz). Pass `--write-recovery-plaintext` only when
targeting encrypted/offline media.

### Offline Org Root custody and recovery

`clu init` writes only ciphertext on disk:
`~/.config/ucloud/roots/<org>.root.json` (`0600`) and
`recovery-kit.ucloud-recovery.json`. The 24-word BIP-39 phrase displayed on
stdout deterministically derives both ECDSA P-384 and ML-DSA-87 Org Root
keypairs via `HKDF-SHA384`.

Verify your recovery kit before moving it offline:

```bash
clu recovery verify --kit ./acme-init/recovery-kit.ucloud-recovery.json
```

For Shamir kits, pass any `M` shares via `--share 'ucloud-share-v1:...'`.

To reconstruct a local Org Root on a new workstation from the 24-word phrase
and recorded network CIDRs (`ucloud.toml`):

```bash
clu recovery restore \
  --org-name acme \
  --org-id org_... \
  --config ./acme-init/ucloud.toml \
  --mnemonic "word1 word2 ... word24"
```

After verifying your offline backup, scrub any lingering plaintext files (add
`--remove-local-root` for zero-root-material offline custody):

```bash
clu recovery cleanup --org acme
clu recovery cleanup --org acme --remove-local-root
```

All Org-Root-signed commands (`bootstrap`, `cluster enable-ha`,
`node add --role controller`, `node promote`, `node revoke`,
`recovery admin-cert`) accept
`--kit <path>` directly from offline media.

## Step 2: Provision servers (optional Stage 1 prep)

Attach **your own SSH public key** in your provider console and install
**Ubuntu LTS (24.04+)**:

- **Cloud VMs (AWS, Hetzner, OVH Public Cloud, KVM):** optionally paste
  `./acme-init/cloud-init.yaml` (secret-free; preserves provider-injected
  `ubuntu` SSH keys unless `--ssh-pubkey` was passed) into user-data.
- **Dedicated / bare metal (OVH Dedicated, etc.):** leave the post-install
  script blank or optionally paste `./acme-init/post-install.sh`.
- **Bare-metal ISO / PXE (Ubuntu Subiquity):** pass `--ssh-pubkey` to
  `clu init` and serve `./acme-init/autoinstall.yaml`.

Stage 1 prep is optional whenever the host accepts SSH: `clu bootstrap` and
`clu node add --ssh` install missing host packages automatically.

## Step 3: Bootstrap Cluster 0

Once `node1` accepts SSH, bootstrap it, connect WireGuard + `kubeconfig`, and
seal break-glass SSH in one command:

```bash
clu bootstrap \
  --org acme \
  --ssh ubuntu@203.0.113.10 \
  --connect --seal
```

To bootstrap a 3-controller HA Cluster 0 in a single Org Root unlock, pass
`--ha-peers` (`user@host` or `hostname=user@host`):

```bash
clu bootstrap \
  --org acme \
  --ssh ubuntu@203.0.113.10 \
  --ha-peers ubuntu@203.0.113.11,ubuntu@203.0.113.12 \
  --connect --seal
```

During bootstrap, `clu` stages SHA-256 verified binaries, generates per-host
CA and WireGuard keys locally on `node1` (private keys never cross the wire),
signs the CA CSRs locally with your Org Root, starts `ucloud-etcd`,
`ucloud-ctl`, `k3s`, `cert-manager`, and `clud`, enrolls your `clu sudo`
step-up factor, brings up `wg0` and `kubeconfig`, verifies WireGuard + `k3s`,
and seals `TCP 22` cluster-wide.

Verify cluster health and inspect your node:

```bash
clu status
clu node list
clu node show
```

If you omitted `--connect --seal`, connect and seal manually once ready:

```bash
clu wg up --seal
clu kubeconfig
```

## Step 4: Add worker nodes

Cluster 0 remains in `single-node` mode as workers join. Elevate once via
`clu sudo` (or prefix individual commands with `clu sudo`):

### SSH push via local Ansible

```bash
clu sudo clu node add --ssh ubuntu@203.0.113.11
```

Hostnames (`worker-1`, `worker-2`, ...) and WireGuard endpoints are
auto-inferred from `--ssh` (pass an explicit hostname or `--node-endpoint`
only when overriding).

### Sites

A site is a group of nodes that reach each other within 10 ms. Ulti-cloud keeps
the copies of a volume within one site. It finds the site of a new node by
itself: the node measures the network delay to the others and joins the site
close by, usually within a minute. Until then, `clu node list` shows its site
as `detecting`. A node far from all sites starts a new one, such as `site-2`.

To use another name or to overrule the detection, set the site yourself. It
then stays as it is:

```bash
clu sudo clu node set-site worker-1 us
```

`clu node add` also takes `--site us`.

### Pull join (NATted edge nodes or cloud-init VMs)

Omit `--ssh` to emit `cloud-init.yaml`, `join.sh`, and `join-bundle.json`:

```bash
clu sudo clu node add pi-edge-1 --out-dir ./pi-edge-1
```

Each worker generates local WireGuard, P-384, and ML-KEM-1024 keys, joins
`wg0` and `k3s-agent`, starts `clud.service`, and applies the cluster's SSH
seal policy after `clud` is active.

## Storage pools (`clu df` and `clu storage`)

Ulti-cloud exposes distributed block storage through a three-layer Linux
model (**Disks → Storage Pools → Volumes**) backed by Longhorn V1, with a
clamped reserve on each filesystem (`15%`, floored at `15 GiB` / `20%` on
`<40 GiB` VMs, capped at `100 GiB`) protecting OS daemons and `k3s`:

- **Main filesystem:** By default, a node only adds the filesystem that holds
  `/var/lib/ucloud/storage`. Its other disks stay as they are.
- **All disks (`clu node add --storage`):** The node works out by itself what
  each disk can add to the pools of its site, with any disk layout:

  ```bash
  clu sudo clu node add --ssh ubuntu@203.0.113.11 --storage
  ```

  > **Warning:** `--storage` **erases** all unused disks, partitions, and RAID
  > arrays of that node without asking, even if they hold old data. Do not use
  > it on a server that is wired to a disk enclosure it shares with others.

  Mounted `ext4` and `xfs` filesystems are shared with the files on them.
  Partitions and RAID arrays keep their layout. Devices listed in `/etc/fstab`
  are never erased, so remove the entry of an old disk first. Later, the node
  also formats blank disks within about a minute of being added, but no others.
  `clu node show <node>` lists what is in use, and why other devices are not.
  The choice is made when a node is added. To change it, remove the node and add
  it again.
- **Zero-config defaults:** `ucloud-ctl` auto-maintains one 2-copy pool per
  active site (marking the primary site default, e.g. `ucloud` or
  `ucloud-us`) plus a cluster-wide 1-copy `strict-local` `scratch` pool
  (`ucloud-scratch`). Replicas stay strictly within one site (never
  replicated synchronously across WAN links). Single-node pools safely cap at
  1 copy and automatically promote both the `StorageClass` and existing
  volumes to 2 copies when a second node joins.
- **Inspect storage and manage custom tiers:**
  ```bash
  clu df                           # 1 line per pool (raw, usable, avail)
  clu df --nodes                   # per-node filesystems & reserve
  clu df --volumes                 # PVCs and Longhorn replica health

  clu sudo
  clu storage pool create fast --site us --media nvme --replicas 2
  clu storage pool set-default fast
  clu storage pool delete fast
  clu sudo -k
  ```

## Step 5: Enable HA mode and promote controllers

Cluster 0 starts in `single-node` mode and transitions to HA via a permanent
one-way switch (requires a human `org-admin` and a single Org Root unlock).

If you already have two `Ready` workers in the cluster, one command flips
`ha_mode = ha` and promotes both workers in-place over existing mTLS +
WireGuard heartbeats with **zero SSH** (`TCP 22` remains sealed):

```bash
clu sudo --ttl 30m clu cluster enable-ha
```

The command waits up to two minutes for workers that are not `Ready` yet, and
changes nothing if they do not get there.

If more than two `Ready` workers exist, select the two to promote explicitly
with `--nodes worker-1,worker-2`. You can also promote an individual worker
later (for example, to replace a lost controller) with:

```bash
clu sudo --ttl 30m clu node promote worker-3
```

To flip `ha_mode = ha` without promoting existing workers (so you can join
dedicated controller hosts over SSH instead), pass `--no-promote` and then add
secondary controllers:

```bash
clu sudo clu cluster enable-ha --no-promote

clu sudo --ttl 30m clu node add node2 \
  --role controller \
  --node-endpoint 203.0.113.12:51820 \
  --ssh ubuntu@203.0.113.12 \
  --stage-bins ./target/release

clu sudo --ttl 30m clu node add node3 \
  --role controller \
  --node-endpoint 203.0.113.13:51820 \
  --ssh ubuntu@203.0.113.13 \
  --stage-bins ./target/release
```

Verify HA quorum, update your workstation WireGuard relay routes, and inspect
node endpoints and hardware:

```bash
clu status
clu node list
clu node show node1
clu wg up
```

## Step 6: Manage users, AI agents, and nodes

Elevate this terminal once via `clu sudo` (5m non-sliding `tmpfs` lease),
run admin operations, and drop early with `clu sudo -k`:

```bash
clu sudo
clu user add bob --role developer --email bob@acme.example
clu user add patch-bot --kind agent --role maintenance-agent --out bot.invite
clu user invite bob --out bob-laptop2.invite
clu sudo -k
```

Built-in roles: `viewer`, `developer`, `maintenance-agent`, `operator`,
`cluster-admin`, `org-admin`. Non-human principals cannot hold `org-admin` or
`cluster-admin`.

Inspect inventory standing (no `clu sudo` needed), override per-user
Kubernetes quotas for large-RAM/CPU jobs, or revoke when elevated:

```bash
clu user list
clu user show bob
clu user quota show bob
clu wg list
clu node list             # add --all to include revoked nodes
clu node show node1       # or: clu node show --all

clu sudo
clu user quota set bob --cpu 24 --memory 96Gi --max-pods 64
clu user quota reset bob
clu user revoke bob
clu wg revoke <device-id>
clu node revoke <hostname-or-id>
clu sudo -k
```

By default (`[user_quotas].mode = "unlimited"`), Ulti-cloud follows the
single-server Linux model: user namespaces carry no hard `ResourceQuota` wall
and no default hard CPU/RAM ceiling so a sole user can consume ~100% of
available cluster resources, while `k3s` node reservations protect host/system
daemons and CFS fair sharing arbitrates contention. Apply opt-in per-user caps
(`clu sudo clu user quota set`) for noisy neighbors or AI agents, or opt into
cluster-wide caps via `[user_quotas].mode = "auto"` (half average non-revoked
node CPU/RAM, floored at `8` CPU / `16Gi`) or `"fixed"`. `clud` also discovers
host disks (OS vs. free NVMe/SSD/HDD) and compute GPUs (AMD/NVIDIA/Intel,
excluding BMCs), syncing `ucloud.io/*` capability labels onto Kubernetes
nodes.

Revoking a user cascades immediately across mTLS API auth (including
`principal_id` binding), workstation WireGuard peers, elevation leases, and
Kubernetes `ServiceAccount` bindings. Revoking an HA controller unlocks the
Org Root to revoke its CAs, removes its `ucloud-etcd` Raft member and `k3s`
node, and updates ACME endpoints.

If an `org-admin`'s 7-day client cert expires (or elevation auth is locked
out), recover offline via the Org Root:

```bash
clu recovery admin-cert --org acme
clu recovery admin-cert --org acme --reset-elevation
```

## Step 7: Coordinated OS patching and reboots

Every node runs `unattended-upgrades` with `Automatic-Reboot "false"`.
`clud` reports `/var/run/reboot-required` and its kernel `boot_id` on each
heartbeat while `ucloud-ctl` coordinates serial reboots:

- Enforces `[maintenance].window_utc` and `max_concurrent_nodes` (default `1`).
- In `ha` mode, never reboots more than one controller at a time and requires
  all peer controllers to be `Ready`.
- Cordons and drains workloads (honoring PodDisruptionBudgets unless `--force`
  is passed), verifies a new `boot_id` + healthy `k3s` on return, and trips a
  15-minute circuit breaker if a node stalls.

Inspect maintenance state standing, or pause/resume/reboot when elevated:

```bash
clu maintenance status
clu sudo clu maintenance pause --reason "release freeze"
clu sudo clu maintenance resume
clu sudo clu maintenance resume --clear-locks
clu sudo clu node reboot worker-1
clu sudo clu node reboot node2 --force
```

## Step 8: Cluster Distribution and zero-SSH rolling upgrades

Ulti-cloud manages the full cluster stack—host Ubuntu prerequisites,
`ucloud-node`, `ucloud-etcd`, `k3s`, `cert-manager`, `longhorn`, optional
add-ons, and `ucloud-cli`—as a signed Cluster Distribution published at
`jgarzik/dist-ucloud` (`testing` and `stable` channels). Cluster 0 verifies
Keyless Sigstore OIDC bundles natively in Rust (no `gh` or `gpg` CLI),
caches verified indexes in `ucloud-etcd`, and serves SHA-256-verified
artifacts to nodes over `wg0` mTLS while `TCP 22` remains sealed:

```bash
# Refresh verified distribution index (online or air-gap directory push).
# For air-gapped clusters, place downloaded artifacts under
# <dir>/artifacts/<sha256>.bin so `clu update --from` stages them to all
# controllers before `clu upgrade`.
clu sudo clu update
clu sudo clu update --from ./dist-ucloud-mirror/dists/stable

# Inspect packages, sources, and solved multi-phase upgrade plan (standing)
clu pkg list
clu pkg info longhorn
clu pkg repo list
clu upgrade --check

# Converge all cluster packages (add --include-os for Ubuntu updates/reboots)
clu sudo clu upgrade
clu sudo clu upgrade --include-os --force-phased

# Hold/unhold, configure overrides, install/remove optional packages, or
# switch channels
clu sudo clu pkg hold k3s
clu sudo clu pkg unhold k3s
clu sudo clu pkg config longhorn --set defaultSettings.defaultReplicaCount=3
clu sudo clu pkg config longhorn --unset defaultSettings.defaultReplicaCount
clu sudo clu pkg install longhorn
clu sudo clu pkg repo set-channel testing

# Inspect progress, resume after fixing a failure, or abort
clu upgrade status
clu sudo clu upgrade retry
clu sudo clu upgrade abort

# Verify and download a signed workstation CLI update
clu pkg self-update --check
clu pkg self-update

# Local developer / air-gap .deb escape hatch:
python3 scripts/build-deb.py --bin-dir target/release --out-dir target/debian
clu sudo clu upgrade --deb target/debian/ucloud-node_0.2.2_amd64.deb
```

`clu sudo clu upgrade` runs the declarative DAG solver inside `ucloud-ctl`:
if running `ucloud-node` is below `Release.min_ucloud_version`, Phase 1
upgrades `ucloud-node` first (controllers serially with HA quorum gating,
then workers) and the restarted controller automatically re-solves remaining
phases (`os-apt` prereqs, `ucloud-etcd`, interleaved minor-by-minor `k3s`
hops and verified `cert-manager`/`longhorn` phases, plus coordinated node
reboots when `--include-os` is set). Host drivers cache the prior `.deb` for
clean `dpkg -i` rollback and trip the circuit breaker on failure; stateful
Kubernetes drivers pause with diagnostics rather than blindly downgrading
CRDs or storage.

Offline nodes do not hold up an upgrade. A node counts as offline after two
minutes without a heartbeat:

- **Offline workers** are skipped once every other node is done. `clu upgrade
  status` lists them. Each one upgrades by itself after it reconnects, to the
  versions you approved for the rest of the cluster. A paused maintenance
  state, a package hold, a recalled version, or an expired package index holds
  this back, and `clu upgrade status` says so.
- **An offline controller** pauses the upgrade, because workers wait until every
  controller runs the new version. Bring it back and run `clu sudo clu upgrade
  retry`, or stop with `clu sudo clu upgrade abort`.

A worker can be away for so long that the package index no longer has every
step from its version. The rest of the cluster upgrades without it. If it comes
back, revoke it and add it again.

A returning worker gets one automatic attempt. If that fails, `clu upgrade
status` shows the reason and the cluster carries on without waiting. Run `clu
sudo clu upgrade` to try again.

## Servers that disappear

Servers die, get reclaimed by a provider, or stay unplugged for weeks. The
cluster carries on with the nodes that are present:

| A worker is silent for | What happens |
|---|---|
| 2 minutes | Upgrades stop waiting for it, and its disks no longer count as free space. |
| About 10 minutes | Pods of its `Deployment`s and `StatefulSet`s start on other nodes. Volumes with a copy elsewhere follow them. |
| 7 days | It is lost: it no longer counts toward capacity, automatic user quotas, storage pools, or upgrade plans. It counts again as soon as it returns. |
| 30 days | It is removed, as if by `clu node revoke`. To bring it back, add it again. |

```bash
clu node absence                                   # who is silent, what is next
clu sudo clu node absence --lost-after 3 --remove-after 14
clu sudo clu node absence --remove-after never
```

Volumes can move because Longhorn deletes the pods of a node that is down. To
keep those pods waiting for the node instead:

```bash
clu sudo clu pkg config longhorn \
  --set defaultSettings.nodeDownPodDeletionPolicy=do-nothing
```

If you know that a server is gone for good, run `clu sudo clu node revoke
<node>` right away. Its disks may still hold keys that the cluster trusts.

A worker stays past its limit, and `clu status` says why, while:

- it holds the only copy of a volume,
- more than half of the cluster is silent, which looks like a network fault, or
  was silent within the last day, or
- maintenance is paused.

### Rented servers

Give a worker that is already in the cluster an end date with `set-until`:

```bash
clu sudo clu node set-until rented-1 2027-02-28        # set or change the date
clu sudo clu node set-until rented-1 never             # keep the worker
```

For a new worker, pass the date when you add it:

```bash
clu sudo clu node add rented-2 --ssh ubuntu@203.0.113.11 --until 2027-01-31
```

Three days before the date, the worker takes no new work and Longhorn copies
its volumes elsewhere. Once every volume has a copy on another node, its pods
restart there. While a node-local volume remains, they keep running where they
are. At 00:00 UTC on the date the worker is removed, so choose the last day of
the rental or earlier.

Today's date removes the worker as soon as its work has moved, so `set-until`
asks first. Scripts confirm with `--yes`.

`clu node list` shows leaving dates, and `clu status` announces a departure once
work starts to move. If something cannot move, the worker stays
until that is resolved, and `clu node absence` shows what it is. Pausing
maintenance also holds a departure, but not its cancellation. A worker with a
leaving date cannot be promoted to a controller.

### What is never automatic

Controllers are never removed automatically. Time during which no controller
was running does not count as silence.

## Service exposure

Services are private by default. Pods and connected workstations reach them,
and nothing outside WireGuard does, whatever the service type:

- **User namespaces (`u-<user>`)** accept only `ClusterIP` and `ExternalName`
  services. `NodePort`, `LoadBalancer`, and `externalIPs` are rejected, because
  they claim ports on every node.
- **Other namespaces**, which only elevated admins can write to, accept every
  type. `NodePort` and `LoadBalancer` still answer only over WireGuard.
- **Longhorn's API and UI** are closed to workstations and to pods outside
  `longhorn-system`, because they have no login. Use `clu df --volumes`.

To serve `80` and `443` to the internet, set this in the `ucloud.toml` that you
pass to `clu init --config`. No `clu` command changes it later:

```toml
[network]
expose_public_ingress = true
```

This opens the ports on controllers only. It also makes **every** `Ingress` in
the cluster public, including those that users create in their own namespaces.
Leave it off unless you trust every user to publish.

The admission policy checks only new and edited services. List older user
services that still claim ports, then ask their owners to change them to
`ClusterIP` without `externalIPs`:

```bash
kubectl get services -A -o json | jq -r '.items[]
  | select(.metadata.namespace | startswith("u-"))
  | select(.spec.type == "NodePort" or .spec.type == "LoadBalancer"
      or .spec.externalIPs != null)
  | "\(.metadata.namespace)/\(.metadata.name)"'
```

## Zero Standing Privileges (`clu sudo`) and break-glass SSH seal

Ulti-cloud enforces **Zero Standing Privileges (ZSP)** across `ucloud-ctl`
and Kubernetes (`k3s`):

- **Standing identity:** Admin-eligible accounts run day-to-day with
  read-only `ClusterRole/ucloud-cluster-viewer` observability (`kubectl get
  nodes`, `kubectl top`, `get pods -A`, `pods/log`, `events`, `cert-manager`;
  no `Secrets`, `exec`, or writes) plus namespace `admin` in `u-<user>`.
- **Step-up elevation (`clu sudo`):** Mutating admin APIs and Kubernetes
  `cluster-admin` require an active lease backed by Argon2id passphrase
  (RFC 9106) or TOTP (RFC 6238):
  ```bash
  clu sudo enroll                          # set passphrase or TOTP once
  clu sudo                                 # elevate terminal (5m, no subshell)
  clu sudo -v --ttl 15m                    # elevate with custom TTL
  clu sudo clu cluster seal                # prompt once, cache 5m in terminal
  clu sudo kubectl get clusterrolebindings # reuse terminal lease, no prompt
  clu sudo --no-cache -- clu cluster seal  # strict one-shot (instant drop)
  clu sudo -s --ttl 15m --reason "upgrade" # optional elevated subshell
  clu sudo status                          # show enrollment, cache, and leases
  clu sudo -k                              # drop/revoke active lease now
  ```
  Elevated certs and ephemeral k3s `ServiceAccount` tokens live strictly in
  `0700` verified `tmpfs` (`$XDG_RUNTIME_DIR` or `/dev/shm` via
  `/proc/self/mountinfo`), never touch `~/.kube/config`, and are bound to
  your UID, boot ID, controlling TTY, POSIX session leader + start time, and
  SSH/multiplexer context. Leases drop automatically on non-sliding TTL
  expiry, `clu sudo -k`, `SIGHUP`, session exit, or server revocation. Five
  consecutive failed attempts trigger a 15-minute cooldown (resettable
  offline via `clu recovery admin-cert --reset-elevation`).
- **Break-glass SSH sealing:** Seal `TCP 22` cluster-wide once WireGuard and
  `k3s` are verified, and open time-boxed emergency windows (max 2h) that
  auto-reseal locally inside `clud` even if `ucloud-ctl` is unreachable:
  ```bash
  clu sudo clu cluster seal
  clu sudo clu cluster unseal --ttl 30m --reason "emergency host debug"
  ```

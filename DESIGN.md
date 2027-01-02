# Ulti-cloud architecture and design

This document presents Ulti-cloud's top-down architecture: founding
principles, runtime topology, crate and daemon boundaries, storage model,
cryptographic hierarchy, workstation networking, lifecycle flows, and
security invariants.

## Founding principles

Ulti-cloud organizes infrastructure into four abstractions:

- **Organization:** Overarching identity, governance, and PKI trust domain.
- **Network:** Authenticated, encrypted WireGuard connectivity domain.
- **Cluster:** Kubernetes scheduling, storage, and failure domain. Every
  organization has one logical **Cluster 0** as its operational brain.
- **Node:** Physical or virtual machine owned exclusively by the cluster as
  a disposable appliance contributing compute, memory, and storage.

Core commitments:

- **Federate globally, coordinate locally:** Cluster 0 governs identity,
  inventory, and policy; clusters retain local scheduling autonomy.
- **Standards over reinvention:** Linux, X.509, RFC 5652 CMS, RFC 8555 ACME,
  WireGuard, and Kubernetes. No SaaS or blockchain dependency.
- **Zero Standing Privileges and constrained delegation:** Humans elevate
  temporarily via server-verified step-up auth (`clu sudo`); AI agents are
  first-class X.509 principals bound by RBAC and operational constraints.
- **Autonomous lifecycle management:** Extend Ubuntu `unattended-upgrades` to
  the fleet with health-aware, quorum-safe coordinated maintenance.

### Node ownership model

Ulti-cloud treats every joined virtual machine or dedicated bare-metal server
as a single-purpose cluster appliance. Cluster management holds **100%
exclusive control** of the entire machine — OS and non-OS — with no
co-tenancy:

- **Total resource authority:** Cluster management owns all CPU, memory,
  accelerators, network interfaces, routing, firewall tables, kernel
  parameters, OS packages, systemd units, and storage devices (both OS and
  data disks), and assumes full host lifecycle responsibility — including
  bare-metal firmware updates.
- **Blanket reclamation permission:** Only the base host OS, installed
  Ulti-cloud cluster services, and cluster-managed state or storage volumes
  are preserved. Cluster management has implicit, unconditional authority to
  modify, overwrite, reformat, prune, or delete any other file, directory,
  package, user account, service, or block device without warning. Nothing
  in `/home`, `/root`, `/opt`, `/tmp`, or out-of-band mounts is preserved.
- **Ephemeral break-glass and disposability:** Break-glass SSH exists solely
  for time-boxed emergency recovery while unsealed (`clu cluster unseal`)
  and carries no persistence guarantee. Nodes are disposable: reimage and
  rejoin damaged machines rather than hand-repairing host state.
- **Current vs. planned enforcement:** Today `clud` enforces deny-by-default
  `nftables` (including IMDS drops and SSH sealing), WireGuard `wg0`,
  `sysctl`, `unattended-upgrades` with quorum-safe coordinated reboots, and
  zero-SSH rolling `ucloud-node` (`.deb`), `ucloud-etcd`, and `k3s`
  upgrades. On nodes added with `--storage`, it also erases and formats unused
  disks for the storage pools.
  Active unowned-file and package pruning and bare-metal firmware updates
  (`fwupd`) are tracked in [doc/roadmap.md](doc/roadmap.md).

### Single-server Linux experience at cluster scale

Ulti-cloud's second foundational pillar is replicating familiar single-server
Linux administration across a multi-node fleet for a lights-out 24/7/365
operating model. Most administrators, users, and AI agents already know single
Linux hosts — `ps` lists processes, `df` and `lsblk` guide storage planning,
`lscpu` / `/proc/cpuinfo` expose hardware, `kill` terminates runaways, `sudo`
elevates temporarily, `ulimit` sets optional caps, and `apt-get` /
`unattended-upgrades` keep long-running services patched. Ulti-cloud mirrors
that mental model cluster-wide:

- **Unbounded users by default:** On a single Linux server, a user can run
  arbitrary workloads and — when alone on the machine — consume nearly 100% of
  available CPU and RAM without asking an admin to raise an artificial quota.
  By default (`[user_quotas].mode = "unlimited"`), Ulti-cloud creates no hard
  `ResourceQuota` wall and no hard `LimitRange` CPU/RAM ceiling on user
  namespaces.
- **Neutral traffic cop under contention:** Every node reserves headroom for
  control-plane and OS survival (`k3s` `kube-reserved`, `system-reserved`, and
  `eviction-hard`, analogous to `system.slice` and `OOMScoreAdjust`). User
  containers receive light default `requests` so Linux CFS (`cpu.weight`)
  shares CPU fairly when multiple users contend, while bursting to 100% when
  cores are idle, and `kubelet` QoS eviction protects Guaranteed/Burstable
  workloads under memory pressure.
- **Opt-in `ulimit`-style guardrails:** Hard caps remain available where they
  belong — noisy neighbors, guest accounts, autonomous AI agents, or strict
  multi-tenant orgs — via `clu sudo clu user quota set|reset` (or opt-in
  cluster-wide `[user_quotas].mode = "auto"` / `"fixed"`).
- **Lights-out fleet operations:** Hardware inventory (`clu status`,
  `clu node list`, `clu node show`), `ucloud.io/*` capability labels,
  quorum-safe coordinated OS patching/reboots, and zero-SSH rolling software
  upgrades eliminate routine per-host babysitting.

## System topology

Privilege separation splits host OS ownership (`clud`) from CA, elevation,
and governance authority (`ucloud-ctl`):

```text
+-------------------------------------------------------------------------+
| Cluster 0 Controller Node(s) (Ubuntu LTS 24.04+, 1 node or 3-node HA)  |
|                                                                         |
|  [clud] (root)              OS owner: apt, nftables, wg0, disks, k3s    |
|  [ucloud-etcd] (unpriv)     Dedicated etcd v3 (2479/2480 mTLS Raft)     |
|  [ucloud-ctl]  (unpriv)     mTLS HTTPS/JSON API, per-host CAs, ACME     |
|  [k3s server]               Isolated embedded etcd + cert-manager       |
+-------------------------------------------------------------------------+
           ^                                              ^
           | WireGuard wg0 (UDP 51820, ML-KEM-1024 PSK)   | mTLS HTTPS (:8443)
           | k3s (6443) & ucloud-etcd (2479/2480) on wg0  | pinned to Manifest
           v                                              v
+----------------------------------------+    +---------------------------+
| Worker Node (Ubuntu LTS 24.04+)        |    | Admin / User Workstation  |
|  [clud] (root)   OS + wg0 + heartbeat  |    |  [clu] (unprivileged)     |
|  [k3s-agent]     kubelet + containerd  |    |  local P-384 keypair +    |
|  (no etcd, no ucloud-ctl, no CA keys)  |    |  verified manifest.json   |
+----------------------------------------+    +---------------------------+
```

### Host systemd boot dependency DAG

Every node boots with strict service ordering so firewall rules and the
encrypted overlay come up before any control-plane or workload traffic:

```text
network-online.target
  +--> ucloud-nftables.service  (replaces stock nftables.service; drops IMDS)
  +--> wg-quick@wg0.service     (overlay mesh; ML-KEM-1024 PSKs)
         |
         +--> [controller] ucloud-etcd.service --> ucloud-ctl.service
         +--> [controller] k3s.service         (or [worker] k3s-agent.service)
         +--> clud.service                     (heartbeat, local SSH reseal)
```

### Why `ucloud-etcd` is separate from `k3s` etcd

Co-locating organizational state inside `k3s`'s embedded etcd (`2379`/`2380`)
creates three failure modes:

1. **Repair deadlock:** If `k3s` crashes or fails an upgrade, the CA,
   WireGuard coordinator, and SSH unseal control plane die with it.
2. **Quota blast radius:** etcd locks read-only on `NOSPACE`. Workload churn
   must never freeze PKI issuance, revocations, or WireGuard reconciliation.
3. **Trust boundary:** Separating `ucloud-etcd` isolates org identity and
   revocation state from Kubernetes control-plane compromises.

`ucloud-etcd` runs as an unprivileged systemd unit on ports `2479` (client)
and `2480` (peer), bound strictly to loopback and `wg0`. `ucloud-ctl` talks
to it over mTLS via etcd's native v3 HTTP/JSON gRPC-Gateway (`/v3/kv/*`,
`/v3/cluster/member/*`).

## Component architecture and runtime loops

### Crate layering

The workspace splits cleanly into five shared libraries and three binaries,
with Stage 2 Ansible playbooks (`ansible/playbooks/*.yml`) embedded into
`clu` at compile time:

```text
ucloud-core       (domain types, TOML config, HaMode, RBAC, IDs)
    |
ucloud-pki        (BIP-39 P-384+ML-DSA-87 root, CMS, Shamir, CAs, ML-KEM-1024)
    |
ucloud-manifest   (RFC 8785 JCS Global Manifest, dual-sig & HaMode checks)
    |
    +--> ucloud-bundle  (Stage 1 secret-free prep, Stage 2 CSR payloads)
    +--> ucloud-api     (HTTP/JSON API contract, CA-pinned TLS 1.3 builders)
           |
           +--> ucloud-ctl  (unprivileged Cluster 0 API, CA, ACME, coordinator)
           +--> clud        (privileged host OS daemon & OsDriver)
           +--> clu         (workstation CLI + embedded Stage 2 playbooks)
```

### `ucloud-ctl` (unprivileged Cluster 0 control plane)

Serves the mTLS HTTPS/JSON API and embedded ACME v2 issuer on `:8443`, plus
background loops:

- **TLS hot-reloader and self-cert rotator:** Watches manifest CA bundle
  changes and rotates the controller's own TLS server certificate at 50% TTL,
  swapping `TlsAcceptor` in memory without dropping the process.
- **Elevation lease reaper and k8s sweeper:** Removes legacy pre-ZSP
  `ucloud-admin-*` bindings at startup, reaps expired `ElevationLease`
  records and their k3s `ServiceAccount`/`ClusterRoleBinding` objects, and
  sweeps orphaned `ucloud-lease-*` bindings.
- **Coordinated maintenance loop:** Evaluates maintenance windows, HA
  controller quorum gates, cordon/drain/reboot locks, post-boot `boot_id`
  recovery, and the 15-minute circuit breaker.
- **Isolation and naming reconcilers:** Keep the user service admission policy,
  the Longhorn network policy, and the CoreDNS rule for private service names
  in place, and restore them if someone edits or deletes them.

### `clud` (privileged host OS daemon)

Isolates host OS mutations behind the `OsDriver` trait (`UbuntuLtsDriver`
today; clean seam for Debian/Fedora/NixOS). Runs one-shot ceremony
subcommands (`keygen-controller`, `apply-controller`, `join`) and a daemon
mode. At startup the daemon applies the firewall from the verified local
`manifest.json`, so a new version's rules take effect without a reachable
controller. It then runs two independent ticks:

- **Heartbeat reconciler (5s):** Reports hardware inventory, `k3s` health,
  `boot_id`, and `/var/run/reboot-required` to Cluster 0. Applies firewall
  and SSH seal policy *first and independently* of `unattended-upgrades` and
  WireGuard (staging `wg syncconf` temp files under `/etc/wireguard/` for
  Ubuntu AppArmor compatibility), advancing `manifest.json` only after all
  reconciliation steps succeed. Rotates the node's mTLS cert at 50% TTL.
- **Local SSH auto-reseal tick:** Evaluates `ssh_unsealed_until` from the
  verified local `manifest.json` so temporary unseal windows re-close TCP 22
  on time even when `ucloud-ctl` is unreachable.

### `clu` (workstation CLI)

Unprivileged operator and user client managing local Org Root custody,
multi-org contexts, Stage 2 SSH/local-Ansible ceremonies, split-tunnel
WireGuard setup, safe `kubeconfig` merging, transparent half-TTL cert
renewal, and `clu sudo` `tmpfs` elevation caching.

## Control-plane storage boundary

`ucloud-ctl` accesses all state through the `StateStore` trait
(`EtcdV3HttpStore` with atomic etcd `txn` compare-and-swap in production;
`MemoryStore` in unit and integration tests). The keyspace separates
authoritative governance records from high-frequency telemetry:

- `/ucloud/manifest`, `/ucloud/config`, `/ucloud/ssh_policy`: authoritative
  cluster configuration and Global Manifest.
- `/ucloud/principals/{user}`, `/ucloud/certs/{serial}`,
  `/ucloud/tokens/{hash}`, `/ucloud/recovery-nonces/{hash}`: identity,
  revocation, and single-use replay guards.
- `/ucloud/nodes/{id}` vs. `/ucloud/node-status/{id}`: authoritative node
  records split from mutable 5-second heartbeat telemetry so heartbeats never
  race with control-plane revocations or reboot flags.
- `/ucloud/node-absence/*`, `/ucloud/node-until/{id}`,
  `/ucloud/node-teardown/{id}`: limits for silent nodes, planned departures,
  and removals that are not finished.
- `/ucloud/wg-devices/{id}`, `/ucloud/wg-ips/{ip}`, `/ucloud/psks/{a}/{b}`:
  workstation peers, IP reservations, and ML-KEM-1024 preshared keys.
- `/ucloud/elevation-auth/{user}`, `/ucloud/elevation-leases/{id}`: step-up
  verifiers, lockout counters, and active elevation leases.
- `/ucloud/maintenance/*`, `/ucloud/acme/*`: reboot locks, maintenance pause
  state, ACME EAB credentials, accounts, orders, and single-use nonces.
- `/ucloud/storage/pools/{name}`: declarative cluster storage pools
  (`site`, `media`, `replicas`, `is_default`).

## Cluster storage architecture (Disks -> Pools -> Volumes)

Ulti-cloud models distributed storage after single-server Linux LVM/ZFS
(`PV -> VG -> LV` / `vdev -> zpool -> dataset`) so cluster storage stays
legible at 1, 10, or 2,000 nodes:

- **Node storage (Disks):** A node contributes its main filesystem, below
  `/var/lib/ucloud/storage`. Erasing disks needs consent, so only nodes added
  with `clu node add --storage` use the rest. There, `clud` decides what each
  device can contribute, whatever the layout. Partitions and RAID arrays are
  taken as delivered. Every mounted `ext4` or `xfs` filesystem is shared:
  further ones take volumes in a `ucloud-storage` folder next to the files that
  are there, unless users other than root could replace that folder. Unused
  devices are formatted and mounted below `/var/lib/ucloud/disks`. While a node
  joins, that includes devices with old data. Later an admin may be working with
  a disk, so only whole disks that are blank are taken, and none if another
  volume driver could have attached them for a pod. The kernel decides what
  counts as unused: a device is formatted only after it was opened exclusively.
  Never touched are boot partitions, swap, volume group and inactive RAID
  members, devices that `fstab` or `crypttab` lists, disks that several
  connections lead to, and disks that are removable or not known to be local.
  Each filesystem becomes one Longhorn disk, unless an admin already made one
  there. `ucloud-ctl` adds these disks but never removes one, because it may
  hold the last copy of a volume.
- **Capacity:** `clud` reports honest
  `stat -f` totals (`total`, `used`, `available`), OS disk media type
  (`nvme`/`ssd`/`hdd`), and a clamped OS/container reserve (`15%`, floored
  at `15 GiB` or `20%` on `<40 GiB` VMs, capped at `100 GiB`) sitting safely
  above kubelet's 5% `nodefs` eviction line. Disks that only hold volumes
  reserve at most 5%. `clud` installs `open-iscsi`
  and `nfs-common`, enables `iscsid`, and permits Longhorn replication ports
  (`9500-9502`, `10000-32767/tcp`) strictly across cluster nodes on `wg0`.
  It also blacklists Longhorn's iSCSI disks (`IET VIRTUAL-DISK`) in
  `multipathd`, leaving real disks alone. Longhorn's `Multipathd` node
  condition still reports `False`, because it only checks whether the daemon
  is running.
- **Site detection:** Writes to a replicated volume wait for every copy, so a
  site is a group of nodes with little delay between them. On heartbeats, the
  controller asks a node without a site to time connections to up to three
  nodes of each site. Within 10 ms it joins the nearest one; otherwise it starts
  a new site. Of several new nodes, the oldest goes first, so that neighbors end
  up together. Nodes that older releases left in `default` are checked once if
  the cluster began in another site. An admin's choice always wins.
- **Storage Pools (`ucloud-etcd`):** Declarative selectors (`site`, `media`,
  `replicas`, `is_default`) reconciled 1:1 into Kubernetes `StorageClass`es
  (`ucloud` / `ucloud-<pool>`). By default, `ucloud-ctl` auto-maintains one
  2-copy pool per active `site` (primary site marked default) plus a
  cluster-wide 1-copy `strict-local` `scratch` pool. Admins can define custom
  tiers (`clu sudo clu storage pool create`) for dedicated NVMe or 3-copy
  workloads without hand-editing Longhorn YAML.
- **Longhorn V1 reconciliation and site confinement:** `ucloud-ctl` deploys
  pinned Longhorn (`v1.13.1`, stepping existing `v1.11.x` clusters through
  `v1.12.2` automatically) via k3s's built-in `helm.cattle.io/v1`
  `HelmChart`, tags Longhorn nodes (`site-<site>`) and disks
  (`media-<media>`), sets per-node `storageReserved`, and pins each sited
  `StorageClass` with `volumeBindingMode: WaitForFirstConsumer`,
  `nodeSelector: site-<site>`, and optional `diskSelector: media-<media>` so
  synchronous replicas and rebuilds stay within a single site and never cross
  high-latency WAN links (Kubernetes nodes also carry `ucloud.io/site` and
  `ucloud.io/storage-root-media` labels for pod co-location). On 1-node
  pools, effective copies cap to `1` and automatically promote both the
  `StorageClass` and existing volumes to `2` copies once a second ready node
  joins.

## Cryptographic posture and PKI hierarchy

256-bit ECC signatures are excluded. Ulti-cloud enforces **NIST P-384** as
the classical floor and **FIPS 204 ML-DSA-87** + **FIPS 203 ML-KEM-1024** for
post-quantum protection.

A 32-byte master seed (backed up as a 24-word BIP-39 phrase) derives both
ECDSA P-384 and ML-DSA-87 Org Root keypairs deterministically via
`HKDF-SHA384`. Restoring those 24 words offline reproduces the exact same
dual-algorithm Org Root.

```text
+-----------------------------------------------------------------------+
| Offline Org Root (24-word BIP-39 seed -> HKDF-SHA384 -> P-384+MLDSA87)|
| Sealed locally (Argon2id + ChaCha20Poly1305 or GF(256) Shamir M-of-N) |
+------------------+-----------------------------+----------------------+
                   |                             |
    signs Authoritative Root          signs per-controller CA CSRs
    (RFC 5652 CMS + ML-DSA-87)        (private keys stay on each host)
                   |           +-----------------+----------------+
                   v           v                                  v
         [Global Manifest]  [User/Identity CA(s)]       [Infrastructure CA(s)]
         (manifest.json)    EKU: clientAuth only        pathlen=1
                            pathlen=0                   nodes, API, services
                            humans, admins, AI agents   + k3s internal CAs
```

Functional CA separation enforces a hard cryptographic boundary:

- Each Cluster 0 controller generates its own `User/Identity CA` and
  `Infrastructure CA` private keys on disk and sends only public CSRs to
  `clu` for Org Root signing. Neither CA private keys nor admin private keys
  ever cross the wire.
- `ucloud-ctl` verifies client and node mTLS certificates against every active
  controller CA in the Global Manifest (`identity_cas` and `infra_cas`), so
  principals enrolled on one controller authenticate across all controllers.
- Compromising an `Infrastructure CA` or `k3s` cannot mint human or admin
  authentication certificates (`clientAuth` users chain strictly to an active
  `User/Identity CA`).
- `k3s`'s five internal CAs (`server-ca`, `client-ca`, `request-header-ca`,
  `etcd/server-ca`, `etcd/peer-ca`) chain under `Infrastructure CA` before
  `k3s` starts.
- TLS 1.3 uses `aws-lc-rs` with hybrid ML-KEM key exchange; node and
  workstation WireGuard enrollment derives FIPS 203 ML-KEM-1024 preshared
  keys reconciled into `wg0.conf` on both peers.

### Embedded RFC 8555 ACME v2 issuer (`cert-manager`)

To issue in-cluster workload certificates without requiring public DNS or
HTTP-01/DNS-01 challenges, `ucloud-ctl` embeds an RFC 8555 ACME v2 server
under `/acme/*`:

- Exposed to `cert-manager` via an internal HA Kubernetes `Service` +
  `EndpointSlice` (`ucloud-ctl-acme.cert-manager.svc.cluster.local:8443`)
  whose controller `wg0` IP list updates automatically as HA controllers join
  or are revoked.
- Authenticates `cert-manager` with RFC 8555 External Account Binding
  (`Secret/ucloud-acme-eab` stored only in the `cert-manager` namespace),
  ES256 JWS request signatures, and single-use replay nonces.
- Accepts requests strictly from cluster-internal addresses (loopback, `wg0`,
  `pod_cidr`) and rejects wildcards and reserved control-plane/node names.

## The Global Manifest

The Global Manifest (`manifest.json`) is the transport-independent root of
trust, encoded in RFC 8785 Canonical JSON (JCS) with two independently signed
sections:

1. **Authoritative section:** Immutable `OrgId`, `NetworkId`, `Cluster0Id`,
   dual root public key, root and per-controller CA inventories
   (`identity_cas`, `infra_cas`), founding admins, and `GovernancePolicy`
   (including one-way `ha_mode`). Dual-signed by the Offline Org Root (or CMS
   multisig quorum) with RFC 5652 CMS `SignedData` (P-384) and ML-DSA-87.
2. **Bootstrap cache section:** Cluster 0 API endpoints, WireGuard peer table,
   cluster directory, recovery snapshot refs, and break-glass SSH seal policy
   (`ssh_sealed`, `ssh_unsealed_until`). Signed by the Org Root at genesis
   rev 1 and online thereafter by any active Cluster 0 controller cert
   (`spiffe://<org_id>/controller/*` chained to an active `Infrastructure CA`).

Every verification checks both signatures, validates CA chains, binds
`bootstrap_cache.org_id == authoritative.org_id`, rejects monotonic revision
downgrades, and rejects reverting `ha_mode` from `ha` to `single-node`.

## Zero Standing Privileges (`clu sudo`) and SSH sealing

### Step-up privilege elevation

Human admins operate with Zero Standing Privileges across `ucloud-ctl` and
Kubernetes (`k3s`):

- **Standing identity:** Admin-eligible principals (`org-admin`,
  `cluster-admin`) receive standing `developer` permissions on `ucloud-ctl`
  (read-only cluster observability plus own namespace/certs/WG) and
  `ClusterRole/ucloud-cluster-viewer` in `k3s` (nodes, pods, logs, events,
  metrics, `cert-manager`; excludes `Secrets`, `exec`, and all writes) plus
  namespace `admin` in `u-<username>`.
- **Step-up verification:** `ucloud-ctl` runs pluggable `ElevationVerifier`
  backends (Argon2id passphrase per RFC 9106 and RFC 6238 TOTP with replay
  protection), serialized per username with atomic etcd CAS and bounded
  Argon2 concurrency, locking out after 5 consecutive failures.
- **Short-lived leases:** Verified step-up requests persist an
  `ElevationLeaseRecord` in etcd *before* provisioning k3s resources, mint a
  short-lived elevated client cert carrying `urn:ucloud:lease:<lease_id>` in
  its SAN URI, and create an isolated `ServiceAccount` + `cluster-admin`
  `ClusterRoleBinding` in the `ucloud-elevation` namespace (if k3s is down,
  the `ucloud-ctl` lease still issues so admins can recover/unseal).
- **Workstation `tmpfs` isolation:** `clu sudo` stores elevated credentials
  strictly in `0700` verified `tmpfs` (`$XDG_RUNTIME_DIR` or `/dev/shm` via
  `/proc/self/mountinfo`), bound to effective UID, `boot_id`, controlling TTY
  (`tty_nr`), POSIX session leader PID + start time, audit session, and
  SSH/multiplexer context. Leases drop automatically on non-sliding TTL
  expiry, `clu sudo -k`, `SIGHUP`, session exit, or server revocation.
- **Offline reset:** `clu recovery admin-cert --reset-elevation` revokes all
  prior certs, rotates `principal_id` (cryptographically invalidating even
  genesis/untracked certs), clears elevation factors/lockout, and revokes
  active leases.

### Break-glass SSH sealing

Once WireGuard overlay connectivity and `k3s` health are verified, an
elevated admin seals `TCP 22` cluster-wide (`clu cluster seal`). The policy
propagates in the signed Bootstrap Cache (`ssh_sealed = true`). `clud`
reconciles `nftables` first and independently of WireGuard/apt so an
unrelated error never blocks emergency `clu cluster unseal --ttl <dur>` (max
2h). Every node checks `ssh_unsealed_until` on a local tick and auto-reseals
TCP `22` when the window expires even if `ucloud-ctl` is unreachable.

## Workstation networking, multi-org supernets, and `kubeconfig`

A single workstation can administer and connect to multiple organizations
(for example `home` and `work`) simultaneously without CIDR collisions:

- **Disjoint supernet auto-allocation:** `clu init` scans existing local org
  configs and active host routes (`/proc/net/route`) and allocates a fresh
  non-overlapping `10.<64..254>.0.0/16` supernet carved into `/20` WireGuard,
  `/20` Services, and `/17` Pods.
- **Local state layout (`~/.config/ucloud/`):** Stores encrypted Org Roots
  under `roots/<org>.root.json` (`0600`), enrolled contexts under
  `contexts/<org>/` (`context.json`, `manifest.json`, `client.crt`,
  `client.key`, optional `wg.json` and `kubeconfig`), and the default org in
  `active-context` (auto-selecting a sole local org when unset).
- **Split-tunnel WireGuard (`clu wg up`):** Generates local X25519 and
  ephemeral ML-KEM-1024 keys, registers only public keys with Cluster 0,
  derives a post-quantum PSK, checks `/proc/net/route` for overlaps (offering
  `--replace` to swap conflicting `uc-*` tunnels), pins primary cluster
  routes to the live answering controller for HA failover, and brings up a
  per-org interface (`uc-<org>`).
- **Private service names:** `ucloud-ctl` adds a CoreDNS rewrite rule that maps
  `<service>.<user>.svc.<org>.ucloud` to the service in `u-<user>`. These are
  the names that service certificates already cover. `clu wg up` routes only
  that domain into the tunnel, so several organizations can be connected at once
  and other DNS queries never reach a cluster.
- **Multi-org `kubeconfig` merge (`clu kubeconfig`):** Fetches a 24h
  namespace-scoped `ServiceAccount` token over `wg0`, writes the per-org
  `kubeconfig`, and merges the `ucloud-<org>` cluster/user/context into
  `$KUBECONFIG` (or `~/.kube/config`) while preserving symlinks, creating a
  `0600` `.ucloud-bak` backup, and leaving unrelated clusters untouched.

## Key lifecycle flows

### Two-stage secret-free bootstrap

1. **Wave 1 (`clu init`):** Runs offline on the admin workstation. Allocates
   a disjoint supernet, derives the 24-word BIP-39 dual Org Root, runs a
   2-word confirmation quiz (stdout-only by default; plaintext recovery files
   are never written unless `--write-recovery-plaintext` is passed), saves
   encrypted ciphertext at `~/.config/ucloud/roots/<org>.root.json` and
   `recovery-kit.ucloud-recovery.json`, and emits optional secret-free Stage 1
   prep files (`cloud-init.yaml`, `post-install.sh`, and `autoinstall.yaml`
   with `--ssh-pubkey`).
2. **Wave 2 (`clu bootstrap --ssh`):** Connects over SSH to `node1` and runs
   embedded local Ansible playbooks (`ansible-playbook -c local`; zero
   Ansible required on the workstation):
   - **Stage 2a:** Installs missing Stage 1 packages, stages SHA-256 verified
     `clud` and `ucloud-ctl`, and runs `clud keygen-controller` to generate
     local CA and WireGuard private keys (`0600`), exporting only public CSRs.
   - **Workstation signing:** Unlocks the Org Root in RAM, signs both CA
     CSRs, generates the founding admin P-384 keypair and CSR, and dual-signs
     genesis `GlobalManifest` (`HaMode::SingleNode`).
   - **Stage 2b:** Pushes only public certs, manifest, and admin CSR.
     `clud apply-controller` applies `nftables`, brings up `wg0`, starts
     `ucloud-etcd` and `ucloud-ctl`, boots `k3s` with chained CAs, deploys
     `cert-manager` wired to `ClusterIssuer/ucloud-ca`, signs the founding
     admin CSR locally, starts `clud`, and shreds `/tmp/ucloud-stage` within
     the same SSH session.
   - **Post-genesis:** Enrolls the founding admin's `clu sudo` step-up
     factor, optionally expands `--ha-peers`, connects `--connect`, and seals
     `--seal` after verifying WireGuard overlay + `k3s` health.

### Single-node to HA progression

Cluster 0 bootstraps in `HaMode::SingleNode` and stays single-node as workers
join. Adding or promoting controllers is rejected until a human `org-admin`
flips the permanent one-way switch (`clu cluster enable-ha`), dual-signing an
authoritative manifest revision with `ha_mode = ha`. Removing controllers later
operates in degraded HA mode; the cluster never reverts to single-node.

Two paths expand Cluster 0 to a 3-controller Raft quorum:

- **Zero-SSH in-place promotion (`clu cluster enable-ha` /
  `clu node promote`):** When a single-node cluster has two `Ready` workers (or
  when `--nodes` selects them), `clu cluster enable-ha` unlocks the Org Root
  once, flips `ha_mode = ha`, and promotes each worker serially over existing
  mTLS + WireGuard `wg0` heartbeats while `TCP 22` remains permanently sealed:
  1. `ucloud-ctl` (`POST /v1/nodes/{id}/promote/begin`) queues a
     `GenerateCsrs` directive; the worker's `clud` generates fresh local
     Identity CA and Infrastructure CA keys while reusing its live `wg0`
     keypair and uploads only public CSRs (`POST /v1/nodes/{id}/promote/csrs`).
  2. `clu` signs both Sub-CA CSRs locally with the offline Org Root, appends
     them to a new authoritative Global Manifest revision, and commits
     (`POST /v1/nodes/{id}/promote/commit`). `ucloud-ctl` cordons/drains the
     worker, promotes `NodeRecord` preserving `node_id`, `wg0` IP, and existing
     ML-KEM-1024 WireGuard PSKs, and adds the host as a non-voting
     `ucloud-etcd` Raft learner. Only then does it publish the manifest that
     makes the new CAs trusted, so a failure up to that point leaves a plain
     worker. It refreshes `cert-manager` ACME `EndpointSlice` and stages
     `ApplyController`.
  3. On the next heartbeat, `clud` downloads `ucloud-ctl` over mTLS
     (`GET /v1/nodes/{id}/promote/binary/ucloud-ctl`), verifies its SHA-256
     digest, reconciles `wg0` and controller `nftables` while preserving the
     Global Manifest SSH seal policy, starts and promotes `ucloud-etcd`, starts
     `ucloud-ctl`, transitions `k3s-agent` to `k3s server`, and reports
     completion (`POST /v1/nodes/{id}/promote/result`).
- **Fresh secondary controller (`clu node add --role controller --ssh ...`):**
  1. Runs Stage 2a (`clud keygen-controller`) to generate per-host CA and
     WireGuard keys locally.
  2. Signs the CA CSRs with the Org Root and appends them to `identity_cas` and
     `infra_cas` in a new authoritative manifest revision.
  3. Registers with Cluster 0 (`POST /v1/controllers/register`), assigning
     256-bit WireGuard PSKs and adding a non-voting `ucloud-etcd` Raft learner.
  4. Runs Stage 2b: brings up `wg0`, starts `ucloud-etcd`, promotes the synced
     learner to a voting member over `wg0:2479`, starts `ucloud-ctl`, joins
     `k3s server` over `wg0`, and enables `clud.service`.

### Absent nodes

The cluster is whoever shows up. Work never waits long for a node that is
silent, and a worker that stays silent is removed, because a server that is
gone cannot say so and may leave trusted keys on its disks.

- **Silence is measured only while controllers run.** The database keeps the
  time since when controllers have been listening, and starts over after a gap
  of a day. A cluster that was switched off, or whose clock jumps, does not
  mistake its own absence for that of its workers.
- **Removal needs a healthy majority** and a usable copy of every volume on
  another node that is up and not leaving itself. Failing to check counts as
  unsafe. After most of the cluster was silent, a day must pass before anyone
  is removed for silence, so that slow returners are not taken for gone.
- **Leaving dates beat detection.** Work moves off a rented server while it
  still runs, which loses nothing. Detection is for servers that vanish without
  notice.
- **Controllers are exempt.** They hold Raft votes and signing keys, so
  removing one takes the Org Root.

### Controller revocation and offline recovery

- **Controller revocation (`clu node revoke <controller>`):** Unlocks the
  offline Org Root to sign a new authoritative Global Manifest marking that
  controller's Identity and Infrastructure CAs `revoked = true`, removes its
  `ucloud-etcd` Raft member and `k3s` node, updates `cert-manager`'s HA ACME
  `EndpointSlice`, and strips its WireGuard peer and PSKs across surviving
  nodes.
- **Offline admin recovery (`clu recovery admin-cert`):** Unlocks the Org
  Root offline to dual-sign a fresh `AdminRecoveryPayload` (carrying a
  single-use nonce and 5-minute timestamp window enforced via etcd CAS under
  `/ucloud/recovery-nonces/`). `ucloud-ctl` verifies the proof and issues a
  fresh admin certificate even if the sole `org-admin`'s standing cert
  expired or elevation auth was locked out (`--reset-elevation`).

### User enrollment, renewal, and service certificates

1. Admin runs `clu user add <name> --role <role>`. `ucloud-ctl` stores only
   the SHA-384 digest of a single-use 24h token, reconciles namespace
   `u-<name>` (`baseline` Pod Security, `ResourceQuota`, `LimitRange`), and
   emits a compact `ucloud-invite-v1:...` bundle.
2. User runs `clu enroll <invite>`. `clu` verifies the manifest, generates a
   local P-384 keypair and CSR, exchanges the token over CA-pinned TLS, and
   stores the short-lived cert (default 7d TTL).
3. Past 50% TTL, `clu` silently renews over mTLS (`POST /v1/certs/renew`).
   Revoking a user cascades across API mTLS, WireGuard peers, elevation
   leases, and Kubernetes ServiceAccounts immediately.
4. `clu cert issue` restricts `developer` principals to
   `*.<username>.svc.<org>.ucloud` (no wildcards). Workloads inside `k3s`
   request certificates through `cert-manager` and `ClusterIssuer/ucloud-ca`.

### Worker onboarding and coordinated OS maintenance

- **Worker onboarding (`clu node add --ssh ...`):** Pre-flights SSH,
  auto-infers hostname (`worker-1`, ...) and WireGuard endpoint, allocates
  the next `wg0` IP, and creates a single-use `NodeJoinBundle`. `clud join`
  generates local WireGuard, P-384, and ML-KEM-1024 keys, joins over
  CA-pinned TLS, installs `k3s-agent` and `clud.service`, applies the
  cluster's SSH seal policy only after `k3s-agent` and `clud` are active, and
  removes `/tmp/ucloud-stage` inside the same SSH session.
- **Coordinated reboots:** Nodes run `unattended-upgrades` with
  `Automatic-Reboot "false"`. `clud` reports `/var/run/reboot-required` and
  `boot_id` on heartbeats; `ucloud-ctl` enforces maintenance windows,
  concurrency limits, HA controller quorum gates, `kubectl drain`, post-boot
  `boot_id` verification, and a 15-minute circuit breaker.
- **Cluster Distribution and zero-SSH upgrades (`clu update`, `clu upgrade`,
  `clu pkg`):** Ulti-cloud operates a separate Debian/Ubuntu-style public
  Cluster Distribution archive (`jgarzik/dist-ucloud`, served via GitHub
  Pages CDN at `https://jgarzik.github.io/dist-ucloud/`) with `testing` and
  `stable` channels. Every `Release.json` is signed automatically in GitHub
  Actions with **Keyless Sigstore OIDC** (Fulcio + Rekor transparency log;
  zero stored signing keys) and verified natively in Rust by `ucloud-ctl` and
  `clu` against the embedded Sigstore Public Good trusted root (with optional
  native ECDSA P-384 + ML-DSA-87 archive keys for private/air-gapped
  mirrors). TUF-grade invariants enforce monotonic `serial` anti-rollback,
  bounded `valid_until` anti-freeze (auto-refreshed weekly in CI),
  repo/channel binding, exact `packages.json` byte size + SHA-256,
  Ubuntu-style `phased_percent` rollouts, and emergency `yanked` recalls.
  `ucloud-ctl` caches verified indexes in `ucloud-etcd` (polled every 6h with
  per-org jitter and `ETag` HTTP 304, or pushed offline via `clu update
  --from`) and serves SHA-256-verified artifacts to nodes over mTLS `wg0`. A
  generic DAG dependency and multi-hop solver plans all layers—host Ubuntu
  APT prereqs (`OsApt`), `ucloud-node` (`HostDeb` with cached previous `.deb`
  for consistent `dpkg -i` rollback), `ucloud-etcd` and `k3s` (`HostBinary`),
  verified `cert-manager` YAML (`K8sManifest`), verified `Longhorn` Helm
  `.tgz` delivered inline via `chartContent` (`HelmChart`), and coordinated
  `NodeReboot` phases—inside one durable HA-CAS transaction. Host drivers
  auto-rollback failed nodes and trip the circuit breaker (`Paused`), while
  stateful Kubernetes drivers never blindly downgrade CRDs or storage. Workers
  that stay offline are skipped; `ucloud-ctl` records the exact phases each one
  missed and replays them when it reconnects. Replaying, rather than solving
  again, keeps a returning node from installing a release no admin approved.

## Core security invariants

- Offline Org Root private keys never leave the admin workstation or offline
  `RecoveryKit`; Stage 1 prep files contain zero secrets.
- Per-controller CA private keys and user/admin private keys are generated
  locally on their hosts and never cross the network.
- `clu` and `clud` TLS clients pin exclusively to the organization's
  `GlobalManifest` CA bundle; system WebPKI roots are never trusted.
- Strict CA branch isolation: human/agent certs must chain to an active
  `User/Identity CA` with matching SPIFFE `principal_id` URI; node certs must
  chain to an active `Infrastructure CA` with a node SPIFFE URI; service
  certs cannot authenticate as API principals.
- `/acme/*` accepts requests only from cluster-internal addresses (loopback,
  `wg0`, `pod_cidr`), requires RFC 8555 EAB + single-use nonces, and rejects
  wildcards and reserved hostnames.
- Persistent `nftables` (`table inet ucloud`) enforces deny-by-default input:
  confines `ucloud-etcd` (`2479`/`2480`) and `k3s` etcd (`2379`/`2380`) to
  controller `wg0` IPs; confines Flannel (`8472/udp`) to cluster nodes;
  allows authenticated kubelet (`10250`) from cluster nodes and pods (for
  `metrics-server`); and drops pod traffic to IPv4/IPv6 cloud IMDS
  (`169.254.169.254/32`, `fd00:ec2::254/128`).
- Nodes trust each other's `wg0` addresses with etcd, kubelet, Longhorn and
  Flannel VXLAN. A node forwards its pods' packets with its own address, so
  the receiver cannot tell them apart. The `forward` chain of the sending node
  therefore limits pods to the ports that they may reach on their own node.
- Nodes forward only traffic that arrives on `wg0` or a pod interface. `k3s`
  redirects `NodePort` and `LoadBalancer` traffic around the input chain, so
  this default-deny forward policy is what keeps services off public NICs and
  stops LAN neighbors from routing to pod or service IPs. The one exception is
  `80`/`443` on controllers when `expose_public_ingress` is set. Established
  connections are re-checked against the current rules, so closing a port also
  cuts the clients already using it.
- User namespaces cannot claim node ports. An admission policy rejects
  `NodePort`, `LoadBalancer`, and `externalIPs` there, because each claims
  ports on every node and could take over the `ucloud-ctl` API or another
  site's `443`. Users can still create `Ingress` objects, which share
  `80`/`443`. Those are private unless `expose_public_ingress` is set, which
  makes every one of them public without further approval.
- Users can reach each other's pods and services, much like `localhost` on a
  shared Linux server. Longhorn is the exception, because its API and UI have
  no login: a network policy limits `longhorn-system` to its own pods plus the
  webhook and NFS ports that nodes need, and `clud` blocks those ports for
  workstations.
- Single-use enrollment, recovery, and node-join tokens are stored
  exclusively as SHA-384 digests and consumed atomically via etcd CAS.
- Delegated principals (including AI agents) cannot amplify authority, hold
  `org-admin`/`cluster-admin`, flip `ha_mode`, or modify governance.

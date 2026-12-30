# Ulti-cloud roadmap

Open milestones and planned phases.

## Phase 2B: Shared POSIX, object storage, and off-cluster backups

*(Phase 2A shipped Longhorn V1 distributed block storage, declarative
site-confined Storage Pools, `clu df` / `clu storage`, clamped OS reserves,
and automatic 1 -> 2 replica promotion.)*

- S3-compatible object storage via Garage (Rust, CRDT-based multi-site
  replication) or SeaweedFS, plus optional multi-node shared POSIX `/home`
  filesystems and off-site Longhorn snapshot backups.
- Optional automated wiping, formatting, and claiming of unclaimed raw
  non-OS block devices as extra Longhorn disks under the total node
  ownership contract, plus automatic AMD/NVIDIA Kubernetes GPU device plugin
  deployment and optional GPU node taints.
- Automated `ucloud-etcd` Raft snapshots replicated off-cluster and referenced
  in Global Manifest recovery metadata.

## Phase 3: Linux-inspired workload UX and autonomous host lifecycle

- Cluster-wide user workload commands in `clu` replicating single-server
  Linux ergonomics (`clu run`, `clu ps`, `clu top`, `clu logs`, `clu kill`,
  `clu df`, `clu ulimit`, `clu service`), plus cluster-wide fair-share
  queueing (Kueue `FairSharing`) and `PriorityClass` tiers for multi-user
  batch and GPU contention.
- Kubernetes `exec` credential plugin (`clu kube-credential`) so bare
  `kubectl` dynamically honors active per-terminal `clu sudo` leases without
  modifying `~/.kube/config`.
- Scheduled, unattended policy-window upgrades for `ucloud-node`,
  `ucloud-etcd`, and `k3s` extending the operator-triggered
  `clu cluster upgrade` engine.
- Active host drift reclamation in `clud` (pruning unowned packages,
  services, and out-of-band files) and bare-metal firmware lifecycle
  management (`fwupd` for BIOS, NVMe, and NIC updates coordinated through
  the cluster reboot lock).

## Phase 4: Federation and ecosystem expansion

- Subordinate clusters with per-cluster delegated Infrastructure CAs and
  offline local scheduling autonomy during WAN partitions.
- Additional `OsDriver` implementations (Debian, Fedora/Rocky, NixOS).
- RFC 10073 Composite ML-DSA-87+P-384 X.509 leaf certificates once upstream
  `k3s`/Go supports composite X.509 chains, plus YubiKey/PKCS#11 hardware
  root custody and optional Ethereum Safe recovery hooks.

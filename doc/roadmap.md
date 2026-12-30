# Ulti-cloud roadmap

Open milestones and planned phases.

## Phase 2: Shared storage and cluster services

- Automatic activation of Longhorn (distributed block and RWX shared
  filesystem) and Garage or SeaweedFS (S3-compatible object storage) once
  two or more storage-eligible nodes join.
- Automated wiping, formatting, and claiming of unclaimed non-OS-root block
  devices under the total node ownership contract, plus automatic AMD/NVIDIA
  Kubernetes GPU device plugin deployment and optional GPU node taints
  building on `clud` storage/GPU discovery and `ucloud.io/*` node labels.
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

# Ulti-cloud roadmap

Open milestones and planned phases.

## Phase 2: Shared storage and cluster services

- Automatic activation of Longhorn (distributed block and RWX shared
  filesystem) and Garage or SeaweedFS (S3-compatible object storage) once
  two or more storage-eligible nodes join.
- Hardware capability-aware scheduling labels (`clud` GPU and NVMe disk
  discovery mapped onto Kubernetes node labels and taints).
- Automated `ucloud-etcd` Raft snapshots replicated off-cluster and referenced
  in Global Manifest recovery metadata.

## Phase 3: Linux-inspired workload UX

- Cluster-wide user workload commands in `clu` abstracting Kubernetes
  complexity (`clu run`, `clu ps`, `clu top`, `clu logs`, `clu kill`,
  `clu df`, `clu ulimit`, `clu service`).
- Kubernetes `exec` credential plugin (`clu kube-credential`) so bare
  `kubectl` dynamically honors active per-terminal `clu sudo` leases without
  modifying `~/.kube/config`.
- Automated `k3s` version upgrades extending the OS reboot coordinator
  (`clu maintenance`) within policy windows.

## Phase 4: Federation and ecosystem expansion

- Subordinate clusters with per-cluster delegated Infrastructure CAs and
  offline local scheduling autonomy during WAN partitions.
- Additional `OsDriver` implementations (Debian, Fedora/Rocky, NixOS).
- RFC 10073 Composite ML-DSA-87+P-384 X.509 leaf certificates once upstream
  `k3s`/Go supports composite X.509 chains, plus YubiKey/PKCS#11 hardware
  root custody and optional Ethereum Safe recovery hooks.

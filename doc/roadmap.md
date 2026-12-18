# Ulti-cloud roadmap

Upcoming milestones beyond the zero-to-one Cluster 0, two-stage local-Ansible
bootstrap, HA Raft/k3s controllers, PKI, WireGuard PSKs, and `clu` foundation:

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
- Automated `k3s` version upgrades extending the built-in OS reboot
  coordinator (`clu maintenance`) within policy windows.

## Phase 4: Federation and ecosystem expansion

- Subordinate clusters with per-cluster delegated Infrastructure CAs and
  offline local scheduling autonomy during WAN partitions.
- Additional `OsDriver` implementations (Debian, Fedora/Rocky, NixOS).
- RFC 10073 Composite ML-DSA-87+P-384 X.509 leaf certificates once upstream
  `k3s`/Go supports composite X.509 chains, plus YubiKey/PKCS#11 hardware
  root custody and optional Ethereum Safe recovery hooks.

# Contributing to Ulti-cloud

Welcome to Ulti-cloud. This monorepo contains the Rust CLI, controller, node
daemon, cryptographic libraries, Stage 2 Ansible playbooks, and end-to-end
test harnesses.

## Prerequisites

- Rust 1.88+ with `rustfmt` and `clippy`
- `shellcheck` (validated automatically by `clu` integration tests)
- `ansible-core` and `ansible-lint` (for validating `ansible/playbooks/*.yml`)
- Python 3.12+
- Optional for KVM E2E tests: `/dev/kvm` access, `qemu-system-x86_64`,
  `qemu-img`, and `xorriso`

## Build, test, and debug

Run local builds and test suites under `nice`:

```bash
cargo fmt --all -- --check
nice cargo clippy --workspace --all-targets -- -D warnings
nice cargo test --workspace
ansible-lint ansible/playbooks/*.yml
```

Build release binaries and local Debian `.deb` packages:

```bash
nice cargo build --release --workspace
python3 scripts/build-deb.py --bin-dir target/release --out-dir target/debian
```

Targeted debugging tips:

- Run a single crate or integration test:
  `nice cargo test -p ucloud-ctl` or
  `nice cargo test -p clu --test cli_flow <test_name>`
- Enable verbose tracing logs on `ucloud-ctl` or `clud`:
  `RUST_LOG=ucloud_ctl=debug,clud=debug`
- Isolate local CLI state during manual testing without touching
  `~/.config/ucloud`: `UCLOUD_CONFIG_DIR=/tmp/ucloud-dev clu ...`

### Live QEMU/KVM E2E suites

Run the rootless Ubuntu LTS KVM harnesses (caches the Ubuntu cloud image
under `.e2e-cache/` and cleans up temporary disks and QEMU processes on exit):

```bash
nice python3 tests/e2e/run_kvm_e2e.py
nice python3 tests/e2e/run_workstation_e2e.py
nice python3 tests/e2e/run_reboot_e2e.py
nice python3 tests/e2e/run_promote_e2e.py
nice python3 tests/e2e/run_upgrade_e2e.py
nice python3 tests/e2e/run_archive_upgrade_e2e.py
nice python3 tests/e2e/run_node_lifecycle_e2e.py
nice python3 tests/e2e/run_hardware_quota_e2e.py
nice python3 tests/e2e/run_storage_e2e.py
nice python3 tests/e2e/run_ingress_e2e.py
nice python3 tests/e2e/run_placement_e2e.py
nice python3 tests/e2e/run_dead_worker_e2e.py
nice python3 tests/e2e/run_disks_e2e.py
```

- `run_kvm_e2e.py`: boots 4 VMs (`node1`, `worker-1`, `node2`, `node3`),
  upgrades 1 -> 2 -> 3 HA controllers (`ucloud-etcd` Raft + `k3s`), verifies
  `cert-manager` ACME issuance, ML-KEM-1024 WireGuard PSKs, ZSP `clu sudo`,
  SSH sealing, and 2/3 degraded quorum failover/recovery.
- `run_workstation_e2e.py`: proves live `clu wg up`, `clu kubeconfig` RBAC
  isolation over `wg0`, private service names on the workstation and in pods,
  `clu user invite`, and triple-layer revocation.
- `run_reboot_e2e.py`: proves persistent `ucloud-nftables.service` and
  `sysctl` across real OS reboots, `clu maintenance pause|resume`, serial
  cordon/drain/reboot/uncordon, and post-reboot recovery.
- `run_promote_e2e.py`: proves zero-SSH in-place worker-to-controller HA
  promotion (`clu cluster enable-ha`) while `TCP 22` remains sealed.
- `run_upgrade_e2e.py`: proves Day-1 `.deb` install, zero-SSH rolling
  `ucloud-node` `.deb` upgrades, broken-package auto-rollback + circuit
  breaker, and pinned `k3s`/`ucloud-etcd` rolling upgrades.
- `run_archive_upgrade_e2e.py`: upgrades from a signed package archive with one
  worker powered off and Longhorn running. Proves the upgrade finishes without
  that worker, and that the worker upgrades itself after it reconnects.
- `run_node_lifecycle_e2e.py`: moves pods and volume copies off a worker with a
  leaving date, but not while it holds a node-local volume, cancels and repeats
  the departure, and removes the worker.
- `run_dead_worker_e2e.py`: powers off a worker and proves that its pod restarts
  elsewhere with its data. Then removes the worker once it looks silent for 31
  days and no longer holds the last copy of a volume.
- `run_disks_e2e.py`: adds a worker with `--storage` that has an old data disk,
  an idle RAID, a filesystem in use, and a volume group member. Proves that
  Longhorn uses the first three, that a blank disk added later is used too, and
  that files and other disks with data survive. A worker without the flag must
  keep all its disks as they were.
- `run_placement_e2e.py`: proves that new nodes find their site by network
  delay.
- `run_hardware_quota_e2e.py`: proves real `lsblk -J` OS vs. unclaimed raw
  disk discovery (filtering read-only cloud-init ISOs), QEMU virtual VGA
  filtering, live `ucloud.io/*` `k3s` node labeling, and live `k3s`
  `ResourceQuota` admission enforcement via `clu user quota set|reset`.
- `run_storage_e2e.py`: proves live Longhorn V1 deployment via k3s
  `HelmChart`, honest `stat -f` capacity + `clu df`, 1-node 1-copy PVC ->
  2nd node auto-promotion to 2 replicas, site-confined 2-copy replication,
  shared (RWX) volumes mounted on both nodes, Longhorn access blocked for user
  pods and workstations, and volume survival across node loss.
- `run_ingress_e2e.py`: scans every TCP port from a non-member VM on the same
  LAN and proves services, pod IPs, and ClusterIPs stay private, that users
  cannot claim node ports, and that `expose_public_ingress` opens only
  `80`/`443` and cuts open connections when turned off.

## Workspace structure

Key crates in `crates/`:

- `ucloud-core` — domain types, TOML preseed config, `HaMode`, RBAC engine
- `ucloud-pki` — deterministic BIP-39 ECDSA P-384 + ML-DSA-87 dual root, CMS
  multisig, Shamir recovery kits, functional CAs, elevated CSRs, ML-KEM-1024
  WireGuard PSKs
- `ucloud-manifest` — RFC 8785 Canonical JSON Global Manifest with multi-CA,
  SSH seal policy, and one-way `HaMode` verification
- `ucloud-bundle` — Stage 1 secret-free `cloud-init`/`post-install.sh` and
  Stage 2 CSR ceremony payloads
- `ucloud-api` — HTTPS/JSON API contract and CA-pinned mTLS builders
- `ucloud-ctl` — unprivileged Cluster 0 controller (`ucloud-etcd` Raft,
  multi-CA auth, ZSP elevation leases, reboot coordinator, ACME v2)
- `clud` — privileged host OS and node daemon (`OsDriver`, Stage 2 CSR
  ceremony, WireGuard/nftables/k3s/cert-manager, local SSH auto-reseal)
- `clu` — admin and user CLI with embedded Stage 2 Ansible playbooks and
  session-bound `tmpfs` `clu sudo` cache

Stage 2 Ansible playbooks live under `ansible/playbooks/` and are embedded
into `clu` at compile time.

## Coding conventions

- **Line width:** Wrap Rust code (`rustfmt.toml`) and prose documentation at
  79–80 columns.
- **Safety and lints:** `unsafe_code = "forbid"`, `unused_must_use = "deny"`,
  `clippy::all = "deny"`, and `clippy::pedantic = "warn"`.
- **Small functions:** Prefer small, readable functions organized in logical
  code paragraphs. Comment intent and invariants rather than mechanics.
- **Git workflow:** Commit small, logical, bisectable commits to `updates`
  (merged into `main` via PR). Never amend commits and never create
  `CHANGELOG` or release-notes files; git history is the changelog.
- **Documentation:** Update affected docs in the same commit as code changes.
  Keep prose terse, present-tense, and sentence-cased.

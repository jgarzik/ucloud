# Contributing to Ulti-cloud

Welcome to Ulti-cloud. This monorepo contains the Rust CLI, controller, node
daemon, cryptographic libraries, Stage 2 Ansible playbooks, and end-to-end
test harnesses.

## Prerequisites

- Rust 1.88+ with `rustfmt` and `clippy`
- `shellcheck` (validated automatically by `clu` integration tests)
- `ansible-core` and `ansible-lint` (for validating `ansible/playbooks/*.yml`)
- Python 3.12+
- Optional for full 4-VM KVM E2E tests: `/dev/kvm` access,
  `qemu-system-x86_64`, `qemu-img`, and `xorriso`

## Build and verify

Always run local builds and test suites under `nice`:

```bash
cargo fmt --all -- --check
nice cargo clippy --workspace --all-targets -- -D warnings
nice cargo test --workspace
ansible-lint ansible/playbooks/*.yml
```

Run the full rootless 4-VM QEMU/KVM Ubuntu 24.04 LTS E2E suite (boots
`node1`, `worker-1`, `node2`, and `node3` simultaneously with the secret-free
Stage 1 `cloud-init.yaml`, upgrades 1 → 2 → 3 HA controllers with
`ucloud-etcd` Raft + `k3s` `control-plane,etcd`, verifies live `cert-manager`
issuance and ML-KEM-1024 WireGuard PSKs, powers off `node1` to test 2/3
degraded quorum failover and live writes, then powers `node1` back on to
verify Raft catch-up and multi-CA recovery):

```bash
nice python3 tests/e2e/run_kvm_e2e.py
nice python3 tests/e2e/run_workstation_e2e.py
nice python3 tests/e2e/run_reboot_e2e.py
```

`run_workstation_e2e.py` boots a Cluster 0 controller plus an unjoined Ubuntu
workstation VM to prove live admin and user `clu wg up` (ML-KEM-1024 PSK),
`clu kubeconfig` (`kubectl` RBAC isolation over `wg0`), `clu user invite`,
and triple-layer cascade revocation.

`run_reboot_e2e.py` boots a controller and worker VM to prove persistent
`ucloud-nftables.service` and `sysctl` hardening across real OS reboots,
`clu maintenance pause|resume`, strictly serial cordon/drain/reboot/uncordon,
and post-reboot `wg0`/`k3s`/`ucloud-etcd` recovery.

The KVM harness caches the Ubuntu cloud image under `.e2e-cache/` and cleans
up all temporary disks and QEMU processes on exit or `SIGINT`/`SIGTERM`.

## Workspace structure

Key crates in `crates/`:

- `ucloud-core` — domain types, TOML preseed config, `HaMode`, RBAC engine
- `ucloud-pki` — deterministic BIP-39 ECDSA P-384 + ML-DSA-87 dual root, CMS
  multisig, Shamir recovery kits, functional CAs, k3s CA chaining, ML-KEM-1024
  WireGuard PSKs
- `ucloud-manifest` — RFC 8785 Canonical JSON Global Manifest with multi-CA
  and one-way `HaMode` verification
- `ucloud-bundle` — Stage 1 secret-free `cloud-init`/`autoinstall`, CSR
  ceremony payloads, and legacy one-shot bundle emitters
- `ucloud-api` — HTTPS/JSON API contract and CA-pinned mTLS builders
- `ucloud-ctl` — unprivileged Cluster 0 controller (`ucloud-etcd` Raft,
  multi-CA auth, ACME v2)
- `clud` — privileged host OS and node daemon (`OsDriver`, Stage 2 CSR
  ceremony, WireGuard/nftables/k3s/cert-manager)
- `clu` — primary admin and user CLI with embedded Stage 2 Ansible playbooks

Stage 2 Ansible playbooks live under `ansible/playbooks/` and are embedded
directly into `clu` at compile time.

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

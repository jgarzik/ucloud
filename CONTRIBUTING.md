# Contributing to Ulti-cloud

Welcome to Ulti-cloud. This monorepo contains the Rust CLI, controller, node
daemon, cryptographic libraries, and end-to-end test harnesses.

## Prerequisites

- Rust 1.88+ with `rustfmt` and `clippy`
- `shellcheck` (validated automatically by `clu` integration tests)
- Python 3.12+
- Optional for full KVM E2E tests: `/dev/kvm` access, `qemu-system-x86_64`,
  `qemu-img`, and `xorriso`

## Build and verify

Always run local builds and test suites under `nice`:

```bash
cargo fmt --all -- --check
nice cargo clippy --workspace --all-targets -- -D warnings
nice cargo test --workspace
```

Run the full rootless QEMU/KVM Ubuntu 24.04 LTS E2E suite (boots two real
VMs, bootstraps Cluster 0, enrolls a user, and joins `worker-1` over native
WireGuard):

```bash
nice python3 tests/e2e/run_kvm_e2e.py
```

The KVM harness caches the Ubuntu cloud image under `.e2e-cache/` and cleans
up all temporary disks and QEMU processes on exit or `SIGINT`/`SIGTERM`.

## Workspace structure

Key crates in `crates/`:

- `ucloud-core` — domain types, TOML preseed config, RBAC and policy engine
- `ucloud-pki` — ECDSA P-384 + ML-DSA-87 dual root, CMS multisig, Shamir
  recovery kits, functional CAs, k3s CA chaining, ML-KEM-1024 WireGuard PSKs
- `ucloud-manifest` — RFC 8785 Canonical JSON Global Manifest
- `ucloud-bundle` — canonical bootstrap/join bundles and Ubuntu emitters
- `ucloud-api` — HTTPS/JSON API contract and CA-pinned mTLS builders
- `ucloud-ctl` — unprivileged Cluster 0 controller (`ucloud-etcd` + ACME)
- `clud` — privileged host OS and node daemon (`OsDriver` / `UbuntuLtsDriver`)
- `clu` — primary admin and user CLI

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

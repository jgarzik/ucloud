# Ulti-cloud

Ulti-cloud is an autonomous, self-hosted distributed computing environment
that presents the simplicity of a multi-user Linux server across heterogeneous
machines, networks, and locations.

Think of Ulti-cloud as an opinionated Linux distribution for a fleet of
computers. Kubernetes (`k3s`) orchestrates workloads, WireGuard forms the
private network fabric, and X.509 with post-quantum dual signatures anchors
all trust.

## Goals and non-goals

**Goals:**

- **Single-server Linux experience at cluster scale:** Replicate familiar
  single-server Linux administration (`ps`, `top`, `df`, `lsblk`, `lscpu`,
  `kill`, `sudo`, `ulimit`, `apt-get`) across a fleet for a lights-out
  24/7/365 experience. Users are unbounded by default — a sole user can
  consume ~100% of available cluster CPU and RAM, while contention across
  users is arbitrated via fair sharing and node system reservations, with
  opt-in per-user caps (`clu user quota set`) for noisy neighbors or agents.
- **Total node ownership:** Every joined VM or dedicated server is a
  disposable cluster appliance. Cluster management owns 100% of host
  resources — OS and non-OS, compute, memory, network, storage, and
  bare-metal lifecycle — with blanket authority to reconfigure, reclaim, or
  remove anything not mandated by the base host OS or installed cluster
  services. Privileged `clud` owns host administration (`unattended-upgrades`
  with coordinated reboots, deny-by-default `nftables`, WireGuard with
  ML-KEM-1024 PSKs, `k3s`, rolling upgrades), while unprivileged `ucloud-ctl`
  owns PKI, elevation leases, and governance.
- **Secret-free host prep and local-Ansible bootstrap:** Provision Ubuntu LTS
  (24.04+) hosts with optional secret-free Stage 1 prep, then run embedded
  Stage 2 local-Ansible CSR ceremonies where private keys never cross the
  wire.
- **Effortless X.509 and CA UX:** Deterministic 24-word BIP-39 Org Root
  (ECDSA P-384 + FIPS 204 ML-DSA-87), per-controller online CAs, automatic
  short-lived cert rotation, offline Org Root admin recovery, namespace-scoped
  service certs, and HA `cert-manager` wired to Cluster 0's ACME issuer.
- **Zero Standing Privileges (`clu sudo`) and SSH sealing:** Admin accounts
  run day-to-day with read-only cluster observability, elevate temporarily via
  Argon2id passphrase or RFC 6238 TOTP in session-bound `tmpfs`, and seal
  break-glass SSH (`TCP 22`) cluster-wide once WireGuard and `k3s` are ready.
- **Explicit single-node to HA progression:** Cluster 0 starts single-node
  even as workers join; a human `org-admin` flips a permanent one-way switch
  (`clu cluster enable-ha`) before expanding `ucloud-etcd` Raft and `k3s`.
- **Private by default:** Services are reachable only over WireGuard, at names
  such as `http://api.bob.svc.acme.ucloud`. Nodes never forward outside traffic
  to them unless an admin turns on public ingress.
- **Infrastructure independence:** No central SaaS provider, proprietary VPN
  coordinator, public DNS requirement, or blockchain dependency.

**Non-goals:**

- Sharing nodes with out-of-band host workloads, supporting unmanaged host
  OS layouts, or preserving non-cluster files on node disks.
- Exposing raw OpenSSL workflows, manual CA file juggling, or workstation
  Ansible setups to admins or users.

## Quick start

### Build from source

Requires Rust 1.88+ and `shellcheck` (for integration tests):

```bash
nice cargo build --release --workspace
nice cargo test --workspace
```

Binaries land in `target/release/`:

- `clu` — administrator and user CLI
- `ucloud-ctl` — unprivileged Cluster 0 controller, CA, and ACME issuer
- `clud` — privileged host OS and node lifecycle daemon

### Initialize and bootstrap Cluster 0 (admin)

Create your offline Org Root and non-overlapping private network supernet
(no servers required yet):

```bash
clu init
```

`clu init` stores only ciphertext on disk
(`~/.config/ucloud/roots/<org>.root.json` and an offline
`recovery-kit.ucloud-recovery.json`), prints your 24-word BIP-39 phrase to the
terminal only, and writes optional secret-free Stage 1 prep files
(`cloud-init.yaml`, `post-install.sh`, `ucloud.toml`).

Once an Ubuntu LTS (24.04+) server accepts SSH, bootstrap `node1`, connect
WireGuard + `kubeconfig`, and seal break-glass SSH:

```bash
clu bootstrap --org acme --ssh ubuntu@203.0.113.10 --connect --seal
```

Or bootstrap a 3-controller HA cluster in a single Org Root unlock:

```bash
clu bootstrap --org acme --ssh ubuntu@203.0.113.10 \
  --ha-peers ubuntu@203.0.113.11,ubuntu@203.0.113.12 --connect --seal
```

Inspect cluster health, packages, and bare-metal inventory standing (Zero
Standing Privileges), then elevate via `clu sudo` for mutating admin
operations:

```bash
clu status
clu df
clu pkg list
clu upgrade --check

clu sudo
clu update
clu upgrade
clu user add bob --role developer
clu node add --ssh ubuntu@203.0.113.20 --site us
clu sudo -k
```

To promote an existing single-node Cluster 0 with two `Ready` workers to HA
in-place (zero SSH, `TCP 22` remains sealed):

```bash
clu sudo --ttl 30m clu cluster enable-ha
```

See [doc/admin-guide.md](doc/admin-guide.md) to select specific workers
(`--nodes`) or join fresh controller hosts over SSH.

### Enroll, connect, and deploy (user)

Paste the single-use invite emitted by `clu user add`:

```bash
clu enroll 'ucloud-invite-v1:...'
clu wg up
clu kubeconfig
clu cert issue api --dns api.bob.svc.acme.ucloud --out-dir ./certs
```

`clu` generates ECDSA P-384 and WireGuard keys locally, derives a FIPS 203
ML-KEM-1024 WireGuard PSK with Cluster 0, merges a namespace-scoped
`kubeconfig` (`u-<username>`), and auto-renews your client cert over mTLS. A
service named `api` in Bob's namespace then opens at
`http://api.bob.svc.acme.ucloud`.

## Documentation

- [DESIGN.md](DESIGN.md) — founding principles, system architecture, PKI,
  ZSP elevation, and security invariants
- [doc/admin-guide.md](doc/admin-guide.md) — Org Root initialization, host
  provisioning, HA expansion, user/node management, and `clu sudo`
- [doc/user-guide.md](doc/user-guide.md) — workstation enrollment, WireGuard,
  Kubernetes access, and service certificates
- [doc/reference.md](doc/reference.md) — full `ucloud.toml` schema, firewall
  port matrix, CLI summary, and troubleshooting commands
- [CONTRIBUTING.md](CONTRIBUTING.md) — developer setup, debugging, linting,
  and KVM E2E test suites
- [doc/roadmap.md](doc/roadmap.md) — upcoming phases and open milestones

## License

Licensed under the [Apache License, Version 2.0](LICENSE).

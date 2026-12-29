# Ulti-cloud

Ulti-cloud is an autonomous, self-hosted, distributed computing environment
that presents the simplicity of a multi-user Linux server across heterogeneous
machines, networks, and locations.

Think of Ulti-cloud as an opinionated Linux distribution for a fleet of
computers. Kubernetes (`k3s`) is the workload orchestrator, WireGuard is the
private network fabric, and X.509 with post-quantum dual signatures is the
universal root of trust.

## Goals and non-goals

**Goals:**

- **Zero-secret cloud-init and local-Ansible bootstrap:** Provision Ubuntu
  24.04 LTS hosts with a tiny (~600-byte) secret-free Stage 1 `cloud-init`,
  then run embedded Stage 2 local-Ansible CSR ceremonies where private keys
  never cross the wire.
- **Effortless X.509 and CA UX:** Deterministic 24-word BIP-39 Org Root
  (ECDSA P-384 + FIPS 204 ML-DSA-87), per-controller online CAs, automatic
  short-lived user/node/controller certificate rotation, offline Org-Root admin
  cert recovery (`clu recovery admin-cert`), namespace-scoped service
  certificates, and HA `cert-manager` wired to Cluster 0's EAB-authenticated
  ACME issuer on Day 1.
- **Explicit single-node to HA progression:** Cluster 0 starts in single-node
  mode even as workers join; an org-admin flips a permanent one-way switch
  (`clu cluster enable-ha`) before expanding `ucloud-etcd` Raft and `k3s`
  controllers.
- **Full OS ownership:** A privileged host daemon (`clud`) manages the host OS
  (`unattended-upgrades` with cluster-coordinated serial reboots, persistent
  deny-by-default `nftables` with IMDS pod isolation, WireGuard with
  ML-KEM-1024 preshared keys, `k3s`), while unprivileged `ucloud-ctl` owns PKI,
  reboot coordination, and governance.
- **Infrastructure independence:** No central SaaS provider, proprietary VPN
  coordinator, public DNS requirement, or blockchain dependency.

**Non-goals:**

- Supporting arbitrary unmanaged host layouts where the cluster does not own
  the underlying OS.
- Exposing raw OpenSSL workflows, manual CA file juggling, or workstation
  Ansible setups to admins or users.

## Quick start

### Build from source

Requires Rust 1.88+ (tested on 1.100):

```bash
nice cargo build --workspace
nice cargo test --workspace
```

Binaries land in `target/debug/`:

- `clu` — primary CLI for administrators and users
- `ucloud-ctl` — unprivileged Cluster 0 controller, CA, and ACME issuer
- `clud` — privileged host OS and node lifecycle daemon

### Initialize an organization and bootstrap Cluster 0 (admin)

Run the 4-prompt 100%-offline Org Root interview (no servers required yet; or
bypass it with `--config ucloud.toml`):

```bash
clu init
```

`clu init` automatically allocates a fresh non-overlapping `10.<64..254>.0.0/16`
supernet (`/20` WireGuard, `/20` Services, `/17` Pods) avoiding other local
organizations and active host routes, and generates:

- `~/.config/ucloud/roots/<org>.root.json` — locally encrypted Org Root
  (Argon2id + ChaCha20Poly1305 or Shamir M-of-N)
- `recovery-kit.ucloud-recovery.json` — offline encrypted recovery kit
- Terminal-only 24-word BIP-39 recovery sheet (or Shamir shares) — printed to
  stdout and confirmed via quiz before saving; **never written in plaintext to
  disk by default** (pass `--write-recovery-plaintext` only when intentionally
  targeting offline/encrypted media)
- `cloud-init.yaml`, `post-install.sh` (and `autoinstall.yaml` when
  `--ssh-pubkey` is passed) — secret-free Stage 1 host prep (both optional
  when bootstrapping plain Ubuntu 24.04 LTS hosts over SSH; attach your own
  SSH public key in your provider console)
- `ucloud.toml` — reusable preseed configuration

Once you have an Ubuntu 24.04 LTS server ready, bootstrap `node1` over SSH
(zero private keys cross the wire; no Ansible needed on your laptop; `clud`
and `ucloud-ctl` are auto-discovered beside `clu`, in `~/.local/lib/ucloud`,
or on `$PATH`):

```bash
clu bootstrap --org acme --ssh ubuntu@203.0.113.10 --connect --seal
```

Or bootstrap a 3-controller HA cluster in a single Org Root unlock:

```bash
clu bootstrap --org acme --ssh ubuntu@203.0.113.10 \
  --ha-peers ubuntu@203.0.113.11,ubuntu@203.0.113.12 --connect --seal
```

`clu bootstrap` automatically enrolls your `clu sudo` step-up factor
(Argon2id passphrase or RFC 6238 TOTP). Check cluster health standing
(Zero Standing Privileges), then elevate via `clu sudo` for mutating admin
operations:

```bash
clu status
clu sudo -- clu user add bob --role developer
clu sudo -- clu node add worker-1 --ssh ubuntu@203.0.113.20
```

If you started single-node and later want multi-controller HA, flip the
permanent one-way switch and add secondary controllers (`node2`, `node3`):

```bash
clu sudo -- clu cluster enable-ha
clu sudo --ttl 30m -- clu node add node2 --role controller --ssh ubuntu@203.0.113.12
```

### Enroll, connect WireGuard, and deploy (user)

Paste the single-use invite emitted by `clu user add`:

```bash
clu enroll 'ucloud-invite-v1:...'
clu wg up
clu kubeconfig
clu cert issue api --dns api.bob.svc.acme.ucloud --out-dir ./certs
```

`clu` generates your ECDSA P-384 and WireGuard private keys locally (they
never leave your workstation), derives a FIPS 203 ML-KEM-1024 WireGuard
preshared key with Cluster 0, mints a short-lived Kubernetes `kubeconfig`
scoped to your namespace (`u-<username>`), and auto-renews your client
certificate transparently over mTLS.

## Documentation

- [DESIGN.md](DESIGN.md) — system architecture, PKI hierarchy, two-stage
  bootstrap, HA Raft expansion, and security invariants
- [doc/admin-guide.md](doc/admin-guide.md) — initializing the Org Root,
  two-stage OVH/cloud/bare-metal provisioning, enabling HA, and managing users
  and nodes
- [doc/user-guide.md](doc/user-guide.md) — enrolling with `clu`, managing
  contexts, issuing service certificates, and using Kubernetes namespaces
- [CONTRIBUTING.md](CONTRIBUTING.md) — development setup, linting, and live
  3-VM KVM E2E testing
- [doc/roadmap.md](doc/roadmap.md) — upcoming phases and open milestones

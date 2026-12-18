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

- **Zero-to-one opinionated bootstrap:** Take a fresh Ubuntu 24.04 LTS host
  to a live Cluster 0 controller from a single signed bootstrap bundle
  (`cloud-init`, Ubuntu `autoinstall`, shell script, or SSH push).
- **Effortless X.509 and CA UX:** Offline dual-algorithm Org Root CA
  (ECDSA P-384 + FIPS 204 ML-DSA-87), automatic short-lived client cert
  renewal, namespace-scoped service certificates, and `cert-manager` wired to
  Cluster 0's ACME issuer on Day 1.
- **Full OS ownership:** A privileged host daemon (`clud`) manages the entire
  host OS (`unattended-upgrades`, deny-by-default `nftables`, WireGuard,
  disks, `k3s`), while an unprivileged controller (`ucloud-ctl`) owns PKI and
  governance.
- **Infrastructure independence:** No central SaaS provider, proprietary VPN
  coordinator, public DNS requirement, or blockchain dependency.

**Non-goals:**

- Supporting arbitrary unmanaged host layouts where the cluster does not own
  the underlying OS.
- Exposing raw OpenSSL workflows or manual CA file juggling to admins or
  users.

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

### Initialize an organization (admin)

Run the 6-prompt opinionated configuration interview (or bypass it with
`--config ucloud.toml`):

```bash
clu init
```

`clu init` generates:

- `ucloud.toml` — reusable preseed configuration
- `manifest.json` — dual-signed Global Manifest (the cluster root of trust)
- `recovery-kit.ucloud-recovery.json` — offline Argon2id-encrypted Org Root
  keypair (move offline immediately)
- `bootstrap-bundle.json`, `cloud-init.yaml`, `autoinstall.yaml`, and
  `bootstrap.sh` — canonical Node 0 bootstrap artifacts (never containing the
  offline Root private key)

Bootstrap Node 0 over SSH (or boot a fresh VM with `cloud-init.yaml`):

```bash
clu bootstrap \
  --bundle ucloud-init-acme/bootstrap-bundle.json \
  --ssh ubuntu@192.168.77.10 \
  --stage-bins target/debug
```

Check cluster health, add a developer, and add a worker node:

```bash
clu status
clu user add bob --role developer
clu node add worker-1 --ssh ubuntu@192.168.77.11 --stage-bins target/debug
```

### Enroll and issue a service certificate (user)

Paste the single-use invite emitted by `clu user add`:

```bash
clu enroll 'ucloud-invite-v1:...'
clu cert issue api --dns api.bob.svc.acme.ucloud --out-dir ./certs
```

`clu` generates your ECDSA P-384 private key locally (it never leaves your
workstation) and auto-renews your short-lived client certificate transparently
over mTLS.

## Documentation

- [DESIGN.md](DESIGN.md) — system architecture, PKI hierarchy, process
  topology, and security invariants
- [doc/admin-guide.md](doc/admin-guide.md) — initializing Cluster 0, managing
  offline Root CA recovery, onboarding users and nodes
- [doc/user-guide.md](doc/user-guide.md) — enrolling with `clu`, managing
  contexts, issuing service certificates, and using Kubernetes namespaces
- [CONTRIBUTING.md](CONTRIBUTING.md) — development setup, linting, and testing
- [doc/roadmap.md](doc/roadmap.md) — upcoming phases and open milestones

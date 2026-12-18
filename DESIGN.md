# Ulti-cloud architecture and design

This document describes Ulti-cloud's top-down architecture, trust boundaries,
key lifecycle flows, and security invariants. See [notes.md](notes.md) for the
founding principles.

## System topology

Every organization has one logical **Cluster 0** (its operational brain) and
zero or more worker or subordinate cluster nodes. Privilege separation splits
host OS ownership from CA and governance authority:

```text
+-------------------------------------------------------------------------+
| Cluster 0 Controller Node (Ubuntu 24.04 LTS)                            |
|                                                                         |
|  [clud] (root)              OS owner: apt, nftables, wg0, disks, k3s    |
|  [ucloud-etcd] (unpriv)     Dedicated etcd v3 (mTLS) for org state      |
|  [ucloud-ctl]  (unpriv)     mTLS HTTPS/JSON API, CAs, ACME, WG coord    |
|  [k3s server]               Isolated embedded etcd + cert-manager       |
+-------------------------------------------------------------------------+
           ^                                              ^
           | WireGuard wg0 (UDP 51820, ML-KEM-1024 PSK)   | mTLS HTTPS (:8443)
           | k3s control plane (6443) strictly on wg0     | pinned to Manifest
           v                                              v
+----------------------------------------+    +---------------------------+
| Worker Node (Ubuntu 24.04 LTS)         |    | Admin / User Workstation  |
|  [clud] (root)   OS + wg0 + heartbeat  |    |  [clu] (unprivileged)     |
|  [k3s-agent]     kubelet + containerd  |    |  local P-384 keypair +    |
|  (no etcd, no ucloud-ctl, no CA keys)  |    |  verified manifest.json   |
+----------------------------------------+    +---------------------------+
```

### Why `ucloud-etcd` is separate from `k3s` etcd

`k3s` runs its embedded etcd inside the `k3s server` process. Co-locating
Ulti-cloud's organizational state inside k3s's embedded etcd creates three
failure modes:

1. **Repair chicken-and-egg:** If `k3s` crashes or fails an upgrade, the CA,
   WireGuard coordinator, and repair control plane die with it.
2. **Quota blast radius:** etcd enforces a strict storage cap and locks
   read-only on `NOSPACE`. Chatty Kubernetes workloads must never freeze org
   PKI issuance, revocations, or WireGuard peer updates.
3. **Trust boundary:** Separating `ucloud-etcd` isolates org identity and
   revocation state from Kubernetes control-plane compromises.

`ucloud-ctl` talks to dedicated `ucloud-etcd` over mTLS using etcd's native
v3 HTTP/JSON gRPC-Gateway (`/v3/kv/*`), avoiding any `protoc` build
dependency while retaining full Raft HA readiness.

## Cryptographic posture and PKI hierarchy

256-bit ECC signatures are excluded. Ulti-cloud enforces **NIST P-384** as
the classical floor and **FIPS 204 ML-DSA-87** + **FIPS 203 ML-KEM-1024** for
post-quantum protection.

```text
+-----------------------------------------------------------------------+
| Offline Org Root (Argon2id RecoveryKit + optional GF(256) Shamir M/N) |
| Keypair: ECDSA P-384 + ML-DSA-87 (never deployed to Cluster 0)        |
+------------------+------------------------------+---------------------+
                   |                              |
   signs Authoritative Root             signs 2 online CAs (P-384)
   (RFC 5652 CMS + ML-DSA-87)                     |
                   |            +-----------------+-----------------+
                   v            v                                   v
          [Global Manifest]  [User/Identity CA]              [Infrastructure CA]
          (manifest.json)    EKU: clientAuth only            pathlen=1
                             pathlen=0                       nodes, API, services
                             humans, admins, AI agents       + k3s internal CAs
```

Functional separation enforces a hard cryptographic firewall:

- A compromise of `Infrastructure CA` or `k3s` cannot mint human or admin
  authentication certificates (`clientAuth` users chain only to
  `User/Identity CA`).
- `User/Identity CA` carries `pathlen=0` and `clientAuth` EKU only; it cannot
  mint TLS server certs or sub-CAs.
- `k3s`'s five internal CAs (`server-ca`, `client-ca`, `request-header-ca`,
  `etcd/server-ca`, `etcd/peer-ca`) are automatically generated and chained
  under `Infrastructure CA` before `k3s` starts for the first time.
- TLS 1.3 uses `aws-lc-rs` with hybrid ML-KEM key exchange; node WireGuard
  enrollment derives post-quantum pre-shared keys via FIPS 203 ML-KEM-1024.

## The Global Manifest

The Global Manifest (`manifest.json`) is the transport-independent root of
trust. It uses RFC 8785 Canonical JSON (JCS) with two independently signed
sections:

1. **Authoritative section:** Immutable `OrgId`, `NetworkId`, `Cluster0Id`,
   dual root public key, root/intermediate CA certs, founding admins, and
   governance thresholds. Signed by the Offline Org Root (or CMS multisig
   quorum) using both RFC 5652 CMS `SignedData` (P-384) and ML-DSA-87.
2. **Bootstrap cache section:** Cluster 0 API endpoints, active WireGuard peer
   table, cluster directory, and recovery snapshot references. Signed online
   by Cluster 0's controller certificate (chained to `Infrastructure CA`).

Every verification checks both signatures, validates the full CA chain,
binds `bootstrap_cache.org_id == authoritative.org_id`, and rejects monotonic
revision downgrades (`verify_update`). Stale cache data assists discovery but
can never confer authority.

## Key lifecycle flows

### Zero-to-one bootstrap

1. `clu init` validates `ClusterConfig` (interactive interview or `--config`
   TOML preseed), generates the dual Org Root and functional CAs, seals the
   offline `RecoveryKit`, signs the initial `GlobalManifest`, and emits a
   canonical `BootstrapBundle` (which never contains the offline Root key).
2. `clud bootstrap` verifies `GlobalManifest`, hardens Ubuntu 24.04 LTS via
   `UbuntuLtsDriver`, brings up `wg0` and deny-by-default `nftables`, starts
   `ucloud-etcd`, starts unprivileged `ucloud-ctl` (which seeds `ucloud-etcd`
   and deletes the seed file), writes k3s custom CAs, installs `k3s`, deploys
   `cert-manager` wired to `ucloud-ctl`'s `/acme/directory`, starts `clud`,
   and removes the bootstrap bundle.

### User enrollment, renewal, and service certificates

1. Admin runs `clu user add <name> --role <role>`. `ucloud-ctl` creates the
   principal record, stores only the SHA-384 hash of a single-use 24h token,
   reconciles a Kubernetes namespace (`u-<name>`) with Pod Security `baseline`
   and `ResourceQuota`, and outputs a compact `ucloud-invite-v1:...` bundle.
2. User runs `clu enroll <invite>`. `clu` verifies the embedded
   `GlobalManifest`, generates a P-384 keypair and PKCS#10 CSR locally (the
   private key never leaves the workstation), exchanges the single-use token
   over CA-pinned TLS, and stores the short-lived cert (default 7d TTL).
3. Whenever a cert passes 50% of its TTL, `clu` silently renews it over mTLS
   via `POST /v1/certs/renew`. Revoking a principal or serial takes effect
   immediately on the next API or renewal request.
4. `clu cert issue` enforces strict namespace ownership: a `developer` may
   only mint certs under `*.<username>.svc.<org>.ucloud` (no wildcards).
   In-cluster workloads request TLS certs automatically through `cert-manager`
   and the `ucloud-ca` `ClusterIssuer`.

### Node onboarding

1. Admin runs `clu node add <hostname>` (SSH push or pull bundle).
   `ucloud-ctl` allocates the next free IP in `wireguard_cidr` and creates a
   single-use `NodeJoinBundle`.
2. `clud join` on the target Ubuntu host verifies `GlobalManifest`, generates
   local WireGuard, P-384 CSR, and ML-KEM-1024 keys, calls
   `POST /v1/nodes/join`, persists the updated `GlobalManifest`
   (monotonically incremented cache revision), reconciles `wg0`, installs
   `k3s-agent` bound to `wg0`, and enables `clud.service`.

## Core security invariants

- The offline Org Root private key never leaves the admin's workstation or
  offline `RecoveryKit` and is never embedded in any bootstrap or join bundle.
- `clu` and `clud` TLS clients pin exclusively to the organization's
  `GlobalManifest` CA bundle; system WebPKI roots are never trusted.
- `ucloud-ctl` enforces strict CA branch isolation on mTLS authentication:
  user/agent certs must chain to `User/Identity CA` with a matching SPIFFE
  principal URI, node certs must chain to `Infrastructure CA` with a node
  SPIFFE URI, and service certs cannot authenticate as API principals.
- `/acme/*` endpoints accept requests only from cluster-internal addresses
  (loopback, `wg0`, `pod_cidr`) and reject wildcards and reserved
  control-plane/node hostnames.
- Global Manifest Bootstrap Cache signatures must chain to `Infrastructure CA`
  and carry `spiffe://<org_id>/controller/cluster-0`.
- `k3s` (`6443`), `ucloud-etcd` (`2399`/`2400`), k3s embedded `etcd`
  (`2379`/`2380`), `kubelet` (`10250`), and Flannel (`8472/udp`) are
  restricted to `wg0` by deny-by-default `nftables`.
- Single-use enrollment and node-join tokens are stored exclusively as
  SHA-384 digests and rejected on replay or expiry.
- Delegated principals (including `maintenance-agent` AI principals) cannot
  amplify authority, modify governance, or exceed configured concurrency caps.

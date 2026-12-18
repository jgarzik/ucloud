# Ulti-cloud architecture and design

This document describes Ulti-cloud's top-down architecture, trust boundaries,
two-stage bootstrap, HA control-plane expansion, and security invariants. See
[notes.md](notes.md) for the founding principles.

## System topology

Every organization has one logical **Cluster 0** (its operational brain) and
zero or more worker or subordinate cluster nodes. Privilege separation splits
host OS ownership from CA and governance authority:

```text
+-------------------------------------------------------------------------+
| Cluster 0 Controller Node(s) (Ubuntu 24.04 LTS, 1 node or 3-node HA)   |
|                                                                         |
|  [clud] (root)              OS owner: apt, nftables, wg0, disks, k3s    |
|  [ucloud-etcd] (unpriv)     Dedicated etcd v3 (2399/2400 mTLS Raft)     |
|  [ucloud-ctl]  (unpriv)     mTLS HTTPS/JSON API, per-host CAs, ACME     |
|  [k3s server]               Isolated embedded etcd + cert-manager       |
+-------------------------------------------------------------------------+
           ^                                              ^
           | WireGuard wg0 (UDP 51820, ML-KEM-1024 PSK)   | mTLS HTTPS (:8443)
           | k3s (6443) & ucloud-etcd (2399/2400) on wg0  | pinned to Manifest
           v                                              v
+----------------------------------------+    +---------------------------+
| Worker Node (Ubuntu 24.04 LTS)         |    | Admin / User Workstation  |
|  [clud] (root)   OS + wg0 + heartbeat  |    |  [clu] (unprivileged)     |
|  [k3s-agent]     kubelet + containerd  |    |  local P-384 keypair +    |
|  (no etcd, no ucloud-ctl, no CA keys)  |    |  verified manifest.json   |
+----------------------------------------+    +---------------------------+
```

### Why `ucloud-etcd` is separate from `k3s` etcd

`k3s` runs its embedded etcd inside the `k3s server` process (ports
`2379`/`2380`). Co-locating Ulti-cloud's organizational state inside k3s's
embedded etcd creates three failure modes:

1. **Repair chicken-and-egg:** If `k3s` crashes or fails an upgrade, the CA,
   WireGuard coordinator, and repair control plane die with it.
2. **Quota blast radius:** etcd enforces a strict storage cap and locks
   read-only on `NOSPACE`. Chatty Kubernetes workloads must never freeze org
   PKI issuance, revocations, or WireGuard peer updates.
3. **Trust boundary:** Separating `ucloud-etcd` isolates org identity and
   revocation state from Kubernetes control-plane compromises.

`ucloud-etcd` runs as an unprivileged systemd unit on ports `2399` (client)
and `2400` (peer), bound strictly to loopback and `wg0`. `ucloud-ctl` talks to
it over mTLS via etcd's native v3 HTTP/JSON gRPC-Gateway (`/v3/kv/*`,
`/v3/cluster/member/*`), avoiding any `protoc` build dependency.

## Cryptographic posture and PKI hierarchy

256-bit ECC signatures are excluded. Ulti-cloud enforces **NIST P-384** as
the classical floor and **FIPS 204 ML-DSA-87** + **FIPS 203 ML-KEM-1024** for
post-quantum protection.

A single 32-byte master seed (backed up as a 24-word BIP-39 phrase) derives
both the ECDSA P-384 and ML-DSA-87 Org Root keypairs deterministically via
`HKDF-SHA384`. Restoring those 24 words offline reproduces the exact same
dual-algorithm Org Root.

```text
+-----------------------------------------------------------------------+
| Offline Org Root (24-word BIP-39 seed -> HKDF-SHA384 -> P-384+MLDSA87)|
| Sealed locally (Argon2id + ChaCha20Poly1305 or GF(256) Shamir M-of-N) |
+------------------+------------------------------+---------------------+
                   |                              |
    signs Authoritative Root           signs per-controller CA CSRs
    (RFC 5652 CMS + ML-DSA-87)         (private keys stay on each host)
                   |            +-----------------+-----------------+
                   v            v                                   v
          [Global Manifest]  [User/Identity CA(s)]          [Infrastructure CA(s)]
          (manifest.json)    EKU: clientAuth only           pathlen=1
                             pathlen=0                      nodes, API, services
                             humans, admins, AI agents      + k3s internal CAs
```

Functional separation enforces a hard cryptographic firewall:

- Every Cluster 0 controller (`node1`, `node2`, `node3`) generates its own
  local `User/Identity CA` and `Infrastructure CA` private keys on disk and
  sends only public CSRs to `clu` for Org Root signing. Neither CA private
  keys nor admin private keys ever cross the wire.
- `ucloud-ctl` verifies client and node mTLS certificates against every active
  controller CA listed in the Global Manifest (`active_identity_ca_pems` and
  `active_infra_ca_pems`), so a principal enrolled on `node2` authenticates
  seamlessly on `node1` and `node3`.
- Compromising an `Infrastructure CA` or `k3s` cannot mint human or admin
  authentication certificates (`clientAuth` users chain only to an active
  `User/Identity CA`).
- `k3s`'s five internal CAs (`server-ca`, `client-ca`, `request-header-ca`,
  `etcd/server-ca`, `etcd/peer-ca`) chain under `Infrastructure CA` before
  `k3s` starts.
- TLS 1.3 uses `aws-lc-rs` with hybrid ML-KEM key exchange; node WireGuard
  enrollment derives post-quantum preshared keys via FIPS 203 ML-KEM-1024 and
  reconciles them into `wg0.conf` on both peers.

## The Global Manifest

The Global Manifest (`manifest.json`) is the transport-independent root of
trust. It uses RFC 8785 Canonical JSON (JCS) with two independently signed
sections:

1. **Authoritative section:** Immutable `OrgId`, `NetworkId`, `Cluster0Id`,
   dual root public key, root and per-controller active CA certs
   (`identity_ca_cert_pem`, `infra_ca_cert_pem`, `extra_identity_cas`,
   `extra_infra_cas`), founding admins, and `GovernancePolicy` (including
   one-way `ha_mode`). Signed by the Offline Org Root (or CMS multisig quorum)
   using both RFC 5652 CMS `SignedData` (P-384) and ML-DSA-87.
2. **Bootstrap cache section:** Cluster 0 API endpoints, active WireGuard peer
   table, cluster directory, and recovery snapshot references. Signed by the
   Org Root CA at genesis rev 1, and online thereafter by any active Cluster 0
   controller cert (`spiffe://<org_id>/controller/*` chained to an active
   `Infrastructure CA`).

Every verification checks both signatures, validates all CA chains, binds
`bootstrap_cache.org_id == authoritative.org_id`, rejects monotonic revision
downgrades, and rejects any attempt to revert `ha_mode` from `ha` back to
`single-node`.

## Key lifecycle flows

### Two-stage secret-free bootstrap

1. **Wave 1 (`clu init`):** Runs locally on the admin's workstation. Derives
   the 24-word BIP-39 dual Org Root, runs an interactive 2-word backup
   confirmation quiz (skipped with `--config` or `--yes`), stores the sealed
   root at `~/.config/ucloud/roots/<org>.root.json`, writes `paper-backup.txt`
   and `recovery-kit.ucloud-recovery.json`, and emits a tiny (~600-byte),
   secret-free Stage 1 `cloud-init.yaml` and `autoinstall.yaml` that install
   `ansible-core` and core host packages.
2. **Wave 2 (`clu bootstrap --ssh`):** Connects over SSH to `node1` and runs
   embedded local Ansible playbooks (`ansible-playbook -c local` on the
   server; zero Ansible required on the workstation):
   - **Stage 2a:** Stages `clud` and `ucloud-ctl`, verifies SHA-256 digests,
     and runs `clud keygen-controller` to generate local CA and WireGuard
     private keys (`0600`) and emit only public CSRs (`controller-csrs.json`).
   - **Admin workstation:** Unlocks the local Org Root in RAM, signs the
     controller CA CSRs, generates the founding admin's local P-384 keypair
     and CSR, and dual-signs genesis `GlobalManifest` (`HaMode::SingleNode`).
   - **Stage 2b:** Pushes only public signed certs, the manifest, and the
     admin CSR (`controller-apply.json`) to `node1`. `clud apply-controller`
     hardens Ubuntu (`nftables` + IMDS pod drop), brings up `wg0`, starts
     `ucloud-etcd` (SHA-256 verified binary) and `ucloud-ctl`, initializes
     `k3s` with custom chained CAs, deploys `cert-manager` wired to
     `ucloud-ctl`'s ACME endpoint via `ClusterIssuer/ucloud-ca`, signs the
     founding admin CSR locally with `node1`'s `Identity CA`, starts `clud`,
     and shreds `/tmp/ucloud-stage`.

An air-gapped `--one-shot` mode on `clu init` remains available for legacy
single-pass `BootstrapBundle` provisioning.

### Single-node to HA progression

Cluster 0 always bootstraps in `HaMode::SingleNode` and stays in `SingleNode`
as worker nodes join. Adding secondary controllers is rejected until a human
`org-admin` runs the permanent one-way switch `clu cluster enable-ha`, which
signs an authoritative Global Manifest update setting `ha_mode = ha`.

Once HA is enabled, `clu node add <host> --role controller --ssh ...`:

1. Runs Stage 2a on the new host (`clud keygen-controller`) to generate
   per-host CA and WireGuard keys locally.
2. Signs the new controller's CA CSRs with the local Org Root and appends
   them to `extra_identity_cas` / `extra_infra_cas` in a new authoritative
   Global Manifest revision.
3. Calls `POST /v1/controllers/register` on Cluster 0, which persists the
   updated manifest, registers the controller node, assigns 256-bit WireGuard
   PSKs with existing controllers, refreshes the Bootstrap Cache, and adds the
   new peer to `ucloud-etcd` as a **non-voting Raft learner**
   (`isLearner: true`) so a 1-node cluster never loses write quorum before the
   new member comes online.
4. Runs Stage 2b on the new host: brings up `wg0`, starts `ucloud-etcd`
   (`--initial-cluster-state=existing`), promotes the synced Raft learner to a
   full voting member over `wg0:2399`, starts `ucloud-ctl`, joins `k3s server`
   over `wg0`, and enables `clud.service`.

### User enrollment, renewal, and service certificates

1. Admin runs `clu user add <name> --role <role>`. `ucloud-ctl` creates the
   principal record, stores only the SHA-384 digest of a single-use 24h token,
   reconciles a Kubernetes namespace (`u-<name>`) with Pod Security `baseline`
   and `ResourceQuota`, and outputs a compact `ucloud-invite-v1:...` bundle.
2. User runs `clu enroll <invite>`. `clu` verifies the embedded
   `GlobalManifest`, generates a P-384 keypair and PKCS#10 CSR locally,
   exchanges the one-time token over CA-pinned TLS, and stores the short-lived
   cert (default 7d TTL).
3. Whenever a cert passes 50% of its TTL, `clu` silently renews it over mTLS
   via `POST /v1/certs/renew`. Revoking a principal or serial takes effect
   immediately on the next API or renewal request.
4. `clu cert issue` enforces strict namespace ownership: a `developer` may
   only mint certs under `*.<username>.svc.<org>.ucloud` (no wildcards).
   In-cluster workloads request TLS certs automatically through `cert-manager`
   and the `ucloud-ca` `ClusterIssuer`.

### Worker node onboarding

1. Admin runs `clu node add <hostname> --ssh ...` (or omits `--ssh` for pull
   join). `ucloud-ctl` allocates the next free IP in `wireguard_cidr` and
   creates a single-use `NodeJoinBundle`.
2. Stage 2 local Ansible (`stage2-worker.yml`) verifies `clud`'s SHA-256
   digest and runs `clud join`, which generates local WireGuard, P-384 CSR,
   and ML-KEM-1024 keys, calls `POST /v1/nodes/join`, writes the derived
   WireGuard `PresharedKey` into `wg0.conf`, joins `k3s-agent` over `wg0`,
   enables `clud.service`, and shreds staging artifacts. Controllers receive
   the matching worker PSK on their next 5-second `clud` heartbeat.

## Core security invariants

- The offline Org Root private key never leaves the admin's workstation or
  offline `RecoveryKit`, and Stage 1 `cloud-init.yaml` contains zero secrets.
- Per-controller online CA private keys and founding admin private keys are
  generated locally on their respective hosts and never cross the network.
- `clu` and `clud` TLS clients pin exclusively to the organization's
  `GlobalManifest` CA bundle; system WebPKI roots are never trusted.
- `ucloud-ctl` enforces strict CA branch isolation across all active
  controller CAs: user/agent certs must chain to an active `User/Identity CA`
  with a matching SPIFFE principal URI, node certs must chain to an active
  `Infrastructure CA` with a node SPIFFE URI, and service certs cannot
  authenticate as API principals.
- `/acme/*` endpoints accept requests only from cluster-internal addresses
  (loopback, `wg0`, `pod_cidr`) and reject wildcards and reserved
  control-plane/node hostnames.
- `nftables` applies a deny-by-default input policy confining `k3s` (`6443`),
  `ucloud-etcd` (`2399`/`2400`), k3s embedded `etcd` (`2379`/`2380`),
  `kubelet` (`10250`), and Flannel (`8472/udp`) to `wg0`, and drops pod
  traffic to cloud IMDS (`169.254.169.254/32`) on `cni0` and `flannel.1`.
- Single-use enrollment and node-join tokens are stored exclusively as
  SHA-384 digests and rejected on replay or expiry.
- Delegated principals (including `maintenance-agent` AI principals) cannot
  amplify authority, flip `ha_mode`, modify governance, or exceed configured
  concurrency caps.

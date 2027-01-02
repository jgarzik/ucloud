# Ulti-cloud roadmap

Open milestones and planned phases.

## Private by default: onboarding and ingress

Goal: WireGuard is the only thing a cluster answers on, until someone asks for
a service to be public and an admin agrees.

Steps, in build order:

1. **Built-in tunnel.** `clu` and `clud` carry a userspace WireGuard client.
   `clu` then needs no root, and works in containers and for AI agents. `sudo`
   is only for the system tunnel that `kubectl` and browsers use.
2. **Short invites.** An invite shrinks from about 25,000 characters to about
   250: controller addresses and keys, the Org Root fingerprint, an expiry,
   and one secret. The manifest is fetched through the tunnel and checked
   against the fingerprint.
   - The secret derives one-time WireGuard keys that reach only the join API.
     The joining machine swaps its key for a permanent one.
   - A multi-use invite holds several keys, because machines sharing one key
     knock each other offline. Each machine picks a free one.
   - A used or revoked invite still gets an answer until it expires: when it
     was used, and by which device. Silence therefore means UDP is blocked.
   - An interrupted join can be rerun without spending another use.
   - `clu enroll` also brings up the tunnel and writes `kubeconfig`.
   - `clu node invite --uses 10 --ttl 1h` adds workers, never controllers.
     `clud join` asks before it takes over a machine.
   - `clu user invite` without a name invites the caller's own second device.
     Admins must use `clu sudo`.
3. **Recovery key, then close `8443`.** A WireGuard key derived from the Org
   Root reaches only the recovery API on every controller, so recovery works
   with SSH sealed. `clu` prints a card with controller addresses and public
   keys to keep with the 24 words.
   - New clusters never open `8443`, and `clu bootstrap` seals SSH by default.
   - On existing clusters `clu cluster seal` closes it, after listing users
     who have never connected over WireGuard and would be cut off.
   - Certificates renew for up to 30 days after they expire, if the device is
     not revoked. Revoking a device also revokes its certificate.
4. **Ingress on request.** `clu ingress request api --host api.example.com`
   waits for an admin. `clu ingress approve` opens it, and `clu ingress allow
   bob --host '*.bob.example.com'` approves matching requests in advance.
   - Ports open only on nodes chosen with `clu node edge add`, and only while
     an approved ingress needs them.
   - Raw TCP and UDP ports always need approval. System ports are refused.
   - The owner can close an ingress at any time. Revoking the owner closes it.
     Deleting the service closes its port, which reopens if the service
     returns within 7 days.
   - Public hostnames can use Let's Encrypt once an admin turns it on. It is an
     outside service and it publishes the hostnames.

## Node disks (`clu node add --storage`)

- Let an admin turn it on for a node that is already in the cluster.
- Finish a disk that was interrupted while it was being formatted. It now
  counts as a disk with content.
- Leave disks that Longhorn reports as not ready out of pool capacity. One
  case is a replaced disk that is mounted at the same place as the old one.
- Measure filesystems without delaying heartbeats when a disk hangs.

## Phase 2B: Shared POSIX, object storage, and off-cluster backups

*(Phase 2A shipped Longhorn V1 distributed block storage, declarative
site-confined Storage Pools, `clu df` / `clu storage`, clamped OS reserves,
and automatic 1 -> 2 replica promotion.)*

- S3-compatible object storage via Garage (Rust, CRDT-based multi-site
  replication) or SeaweedFS, plus optional multi-node shared POSIX `/home`
  filesystems and off-site Longhorn snapshot backups.
- Automatic AMD/NVIDIA Kubernetes GPU device plugin deployment and optional
  GPU node taints.
- Automated `ucloud-etcd` Raft snapshots replicated off-cluster and referenced
  in Global Manifest recovery metadata.

## Phase 3: Linux-inspired workload UX and autonomous host lifecycle

- Cluster-wide user workload commands in `clu` replicating single-server
  Linux ergonomics (`clu run`, `clu ps`, `clu top`, `clu logs`, `clu kill`,
  `clu ulimit`, `clu service`), plus cluster-wide fair-share queueing (Kueue
  `FairSharing`) and `PriorityClass` tiers for multi-user batch and GPU
  contention.
- Kubernetes `exec` credential plugin (`clu kube-credential`) so bare
  `kubectl` dynamically honors active per-terminal `clu sudo` leases without
  modifying `~/.kube/config`.
- Scheduled, unattended policy-window upgrades for `ucloud-node`,
  `ucloud-etcd`, and `k3s` extending the operator-triggered
  `clu cluster upgrade` engine.
- Active host drift reclamation in `clud` (pruning unowned packages,
  services, and out-of-band files) and bare-metal firmware lifecycle
  management (`fwupd` for BIOS, NVMe, and NIC updates coordinated through
  the cluster reboot lock).

## Phase 4: Federation and ecosystem expansion

- Subordinate clusters with per-cluster delegated Infrastructure CAs and
  offline local scheduling autonomy during WAN partitions.
- Additional `OsDriver` implementations (Debian, Fedora/Rocky, NixOS).
- RFC 10073 Composite ML-DSA-87+P-384 X.509 leaf certificates once upstream
  `k3s`/Go supports composite X.509 chains, plus YubiKey/PKCS#11 hardware
  root custody and optional Ethereum Safe recovery hooks.

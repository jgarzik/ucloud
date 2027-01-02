# Ulti-cloud user guide

This guide covers enrolling a workstation with `clu`, connecting WireGuard,
accessing Kubernetes, managing certificates, and switching organizations.

## Enroll your workstation

Your administrator creates your principal and sends a single-use invite
string (`ucloud-invite-v1:...`) or invite file valid for 24 hours.

Run `clu enroll`:

```bash
clu enroll 'ucloud-invite-v1:...'
# or from a file:
clu enroll ./bob.invite
```

`clu` verifies the embedded Global Manifest (ECDSA P-384 CMS + ML-DSA-87),
generates a local ECDSA P-384 keypair (never leaves your machine), exchanges
the one-time token over CA-pinned TLS, and saves your short-lived client
certificate (default 7d TTL) and `manifest.json` under
`~/.config/ucloud/contexts/<org>/`.

If Cluster 0 is behind a tunnel or non-default endpoint, pass `--endpoint`:

```bash
clu --endpoint https://127.0.0.1:8443 enroll ./bob.invite
```

## Inspect identity and cluster inventory

Check your local principal, role, elevation state, cert TTL, and WireGuard IP
offline:

```bash
clu whoami
```

Inspect cluster health, nodes, bare-metal hardware, and principals:

```bash
clu status             # or: clu cluster status (includes fleet capacity)
clu df                 # storage pools, honest capacity, and StorageClasses
clu df --volumes       # your PVCs and Longhorn replica health
clu node list          # alias: clu node ls (add --all for revoked nodes)
clu node show --all    # alias: clu node inspect [node]
clu user show          # alias: clu user inspect [user] (includes quota)
clu user quota show    # inspect your effective Kubernetes ResourceQuota
```

Verify or refresh your local signed Global Manifest when needed:

```bash
clu manifest inspect   # alias: clu manifest show
clu manifest sync
```

## Connect to the private WireGuard fabric

Connect your workstation to the cluster's private WireGuard overlay:

```bash
clu wg up
```

`clu` generates local X25519 and ephemeral FIPS 203 ML-KEM-1024 keys,
registers only the public keys with Cluster 0 (`POST /v1/wg/devices`),
writes a split-tunnel `wg-quick` config routing only the cluster's private
CIDRs, and checks active host routes for overlaps. Disjoint organizations
(for example `home` and `work`) stay connected simultaneously (`uc-home`,
`uc-work`); pass `clu wg up --replace` to swap an overlapping `uc-*` tunnel.

`clu wg up` also sends DNS queries for `svc.<org>.ucloud`, and no others, to the
cluster through `systemd-resolved`. Without `systemd-resolved` the tunnel still
works, and `clu` prints the DNS server to configure yourself.

While the tunnel is up, `clu` keeps a root-only copy of the config at
`/etc/wireguard/uc-<org>.conf`, the only directory Ubuntu 26.04's AppArmor
profile lets `wg-quick` read; `clu wg down` removes it. If you run `wg-quick`
yourself on a `clu wg config --out` file, copy it there first. Private service
names then need the DNS setup below, because only `clu wg up` does it for you:

```bash
# <dns-ip> is `private_dns.server` in ~/.config/ucloud/contexts/<org>/wg.json
sudo resolvectl dns uc-<org> <dns-ip>
sudo resolvectl domain uc-<org> '~svc.<org>.ucloud'
sudo resolvectl default-route uc-<org> no
```

Other WireGuard commands:

```bash
clu wg up --replace                 # Swap out an overlapping uc-* tunnel
clu wg config --out ./ucloud.conf   # Write config without running wg-quick
clu wg status                       # Show overlay IP and live handshake
clu wg down                         # Disconnect the tunnel
clu wg list                         # List registered workstation devices
clu wg revoke <device-id>           # Revoke a lost laptop immediately
```

## Access your Kubernetes namespace (`kubectl`)

Every principal receives a personal Kubernetes namespace (`u-<username>`)
with Pod Security `baseline`, fair-share `LimitRange` default requests (no
hard CPU/RAM wall by default, matching a single Linux server; admins may apply
opt-in per-user `ResourceQuota` caps), and scoped RBAC. Cluster nodes are
sealed, cluster-owned appliances with no host shell access or host-filesystem
persistence; store durable workload data in Kubernetes
`PersistentVolumeClaim`s or cluster-managed storage:

- `viewer`: read-only (`view`) in `u-<username>`.
- `developer` / `operator`: `edit` in `u-<username>` (`operator` also receives
  read-only `ucloud-cluster-viewer` across the cluster).
- `cluster-admin` / `org-admin`: standing `admin` in `u-<username>` plus
  read-only `ucloud-cluster-viewer` across the cluster (no standing
  `cluster-admin`; elevate via `clu sudo kubectl ...` when needed).

Volumes of a site pool, such as `ucloud-us`, can be used from every node, but
each write crosses the network to that site. If your cluster has several sites,
keep a pod next to its data:

```yaml
spec:
  nodeSelector:
    ucloud.io/site: us
```

Services in your namespace are private. Use the default `ClusterIP` type, and
open a service named `web` at `http://web.<username>.svc.<org>.ucloud`. The name
works in pods and on every workstation connected with `clu wg up`, and it is the
name that service certificates cover. `NodePort`, `LoadBalancer`, and
`externalIPs` are rejected, because they claim ports on every node. Other users
can reach your services too, so require a login for anything sensitive.

An `Ingress` in your namespace is also private, unless your administrator has
turned on public ingress for the cluster. Then it is open to the internet.

While connected to WireGuard (`clu wg up`), fetch a short-lived (24h)
`kubeconfig` pinned to your organization's Root CA:

```bash
clu kubeconfig
kubectl --context ucloud-<org> get pods
kubectl top nodes
kubectl top pods -A
```

By default, `clu kubeconfig` writes `~/.config/ucloud/contexts/<org>/kubeconfig`
and merges `ucloud-<org>` into `$KUBECONFIG` (or `~/.kube/config`),
preserving symlinks, creating a `0600` `.ucloud-bak` backup, and leaving
other orgs and external clusters untouched. Pass `--no-merge` to write only
the per-org file, or `--out <path>` to target a specific file.

If a Cluster 0 HA controller goes offline, re-running `clu wg up` and
`clu kubeconfig` fails over to a healthy controller.

## Certificate management

### Automatic client certificate renewal

Past 50% of its TTL (for example 3.5 days into a 7-day cert), `clu` silently
generates a fresh local keypair and CSR and rotates the cert over mTLS. Force
rotation immediately with:

```bash
clu cert renew
```

If your workstation is offline past expiry, ask your administrator for a
fresh single-use invite (`clu user invite`).

### Issue a service certificate

`developer` principals can mint TLS/mTLS certificates under
`*.<username>.svc.<org>.ucloud` (wildcards and other namespaces are
rejected):

```bash
clu cert issue my-api \
  --dns my-api.bob.svc.acme.ucloud \
  --out-dir ./my-api-tls
```

Writes `my-api.crt` (leaf + chain), `my-api.key` (`0600`), and `ca.crt`.

List or revoke certificates you own:

```bash
clu cert list
clu cert revoke <serial-hex>
```

### Automatic TLS inside Kubernetes (`cert-manager`)

Request a managed TLS `Secret` in your namespace via `ClusterIssuer/ucloud-ca`:

```yaml
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: my-api-tls
  namespace: u-bob
spec:
  secretName: my-api-tls
  dnsNames:
    - my-api.bob.svc.acme.ucloud
  issuerRef:
    name: ucloud-ca
    kind: ClusterIssuer
```

## Multiple organizations (contexts)

Manage multiple organizations (both initialized-only and enrolled):

```bash
clu context list
clu context show acme
clu context use acme
clu context delete old-org   # Removes context (add --purge-root for enrolled orgs)
```

Override the active organization for a single command with `--org <name>`, or
isolate all local state with `UCLOUD_CONFIG_DIR`.

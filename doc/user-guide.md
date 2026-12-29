# Ulti-cloud user guide

This guide covers enrolling your workstation with `clu`, managing
certificates and contexts, and running services on an Ulti-cloud cluster.

## Enroll your workstation

Your cluster administrator creates your principal and sends you a single-use
invite string (`ucloud-invite-v1:...`) or invite file valid for 24 hours.

Run `clu enroll`:

```bash
clu enroll 'ucloud-invite-v1:...'
```

Or pass a file path:

```bash
clu enroll ./bob.invite
```

What happens under the hood:

1. `clu` cryptographically verifies the embedded Global Manifest (both ECDSA
   P-384 CMS and post-quantum ML-DSA-87 signatures).
2. `clu` generates an ECDSA P-384 private key locally on your workstation.
   Your private key never leaves your machine.
3. `clu` sends a PKCS#10 CSR and the one-time token to Cluster 0 over TLS
   pinned exclusively to the organization's CA.
4. `clu` saves your short-lived client certificate (default 7-day TTL),
   private key (`0600`), and verified `manifest.json` under
   `~/.config/ucloud/contexts/<org>/`. In HA Cluster 0 deployments, your
   certificate authenticates seamlessly against every controller in the
   organization.

If Cluster 0 is behind a local tunnel or non-default endpoint, pass
`--endpoint`:

```bash
clu --endpoint https://127.0.0.1:8443 enroll ./bob.invite
```

## Inspect your identity and cluster status

Check your active local principal, role, namespace, client certificate TTL,
and WireGuard overlay IP offline:

```bash
clu whoami
```

Check Cluster 0 health, active nodes, and Kubernetes status:

```bash
clu status
```

Inspect and verify your local Global Manifest at any time:

```bash
clu manifest inspect
```

Refresh your local Bootstrap Cache (endpoints and WireGuard peers) from
Cluster 0:

```bash
clu manifest sync
```

## Connect to the private WireGuard fabric

Once enrolled, connect your laptop or desktop to the cluster's private
WireGuard overlay in one command:

```bash
clu wg up
```

What happens under the hood:

1. `clu` generates a local WireGuard X25519 keypair and an ephemeral FIPS 203
   ML-KEM-1024 keypair on your workstation (private keys never leave your
   machine).
2. `clu` registers only the public keys with Cluster 0 over mTLS
   (`POST /v1/wg/devices`), receives a dedicated overlay IP and ML-KEM-1024
   preshared key, pins primary cluster routes to the live healthy controller
   that answered the request (for seamless HA failover), and writes a
   split-tunnel `wg-quick` config routing only the cluster's private CIDRs
   (`wireguard_cidr`, `service_cidr`, `pod_cidr`).
3. Before invoking `wg-quick up`, `clu` checks active host routes for CIDR
   overlaps. Disjoint organizations (such as `home` and `work`) stay up
   simultaneously (`uc-home`, `uc-work`); if an older/external org overlaps an
   active `uc-*` tunnel, pass `clu wg up --replace` to cleanly swap tunnels.
4. Every Cluster 0 controller reconciles your peer and preshared key onto
   `wg0` within 5 seconds.

Other WireGuard commands:

```bash
clu wg up --replace                 # Swap out an overlapping uc-* tunnel
clu wg config --out ./ucloud.conf   # Write config without running wg-quick
clu wg status                       # Show overlay IP and live handshake
clu wg down                         # Disconnect the tunnel
clu wg list                         # List your registered workstation devices
clu wg revoke <device-id>           # Revoke a lost laptop immediately
```

## Access your Kubernetes namespace (`kubectl`)

Every user receives a personal Kubernetes namespace (`u-<username>`) with Pod
Security `baseline`, `ResourceQuota`, and role-scoped RBAC (`view` for
viewers, `edit` for developers/operators, `cluster-admin` for admins).

While connected to WireGuard (`clu wg up`), fetch a short-lived (24h)
`kubeconfig` pinned to your organization's Root CA:

```bash
clu kubeconfig
kubectl --context ucloud-<org> get pods
```

By default, `clu kubeconfig` writes `~/.config/ucloud/contexts/<org>/kubeconfig`
**and** safely merges the org-scoped context (`ucloud-<org>`, user
`<username>@ucloud-<org>`) into the first path of `$KUBECONFIG` (or
`~/.kube/config` if unset), preserving symlinks, creating a `0600`
`.ucloud-bak` backup, and leaving other Ulti-cloud orgs and external
Kubernetes clusters untouched. Pass `--no-merge` to write only the per-org
file (or `--out <path>` to target a specific kubeconfig).

If a Cluster 0 HA controller goes offline, re-running `clu wg up` and
`clu kubeconfig` automatically fails over to a healthy controller. If your
administrator revokes your principal (`clu user revoke`), your WireGuard peer
and Kubernetes `ServiceAccount` are deleted immediately so cached `kubeconfig`
tokens stop working at once.

## Certificate management

### Automatic client certificate renewal

`clu` checks your client certificate lifetime on every command. Once your
certificate passes 50% of its TTL (for example, 3.5 days into a 7-day
certificate), `clu` automatically generates a fresh local keypair and CSR,
rotates the certificate over mTLS, and replaces your local credentials
without prompting.

Force an immediate rotation at any time:

```bash
clu cert renew
```

If your workstation is offline past certificate expiration, ask your
administrator to issue a fresh single-use invite.

### Issue a service certificate

Every `developer` principal is automatically authorized to issue TLS/mTLS
certificates for services under `*.<username>.svc.<org>.ucloud` (wildcards
and other users' namespaces are rejected by Cluster 0):

```bash
clu cert issue my-api \
  --dns my-api.bob.svc.acme.ucloud \
  --out-dir ./my-api-tls
```

This writes three files to `./my-api-tls`:

- `my-api.crt` — signed leaf certificate plus Infrastructure CA and Org Root
  chain
- `my-api.key` — locally generated ECDSA P-384 private key (`0600`)
- `ca.crt` — organization CA trust bundle for verifying peer services

List or revoke certificates you own:

```bash
clu cert list
clu cert revoke <serial-hex>
```

### Automatic TLS inside Kubernetes (`cert-manager`)

Cluster 0 deploys `cert-manager` wired to `ucloud-ctl`'s ACME endpoint via
the `ucloud-ca` `ClusterIssuer`. Every user receives a personal Kubernetes
namespace (`u-<username>`) with Pod Security `baseline` and resource quotas.

Request a managed TLS Secret inside your namespace with a standard
`cert-manager` `Certificate`:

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

If you belong to more than one Ulti-cloud organization (for example `home`
and `work`), `clu context list` displays a unified status dashboard of both
initialized-only and enrolled organizations (network supernet, live WireGuard
status, certificate TTL, and backup warnings):

```bash
clu context list
clu context show acme
clu context use acme
clu context delete old-org           # Removes local context (add --purge-root for enrolled orgs)
```

Override the active organization for a single command using `--org <name>`,
or isolate configuration completely via `UCLOUD_CONFIG_DIR`.

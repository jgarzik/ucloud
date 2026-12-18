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

## Inspect cluster status and your manifest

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

If you belong to more than one Ulti-cloud organization, list and switch
contexts with `clu context`:

```bash
clu context list
clu context use acme
```

Override the active organization for a single command using `--org <name>`,
or isolate configuration completely via `UCLOUD_CONFIG_DIR`.

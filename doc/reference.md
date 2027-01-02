# Ulti-cloud reference

Configuration schema, firewall port isolation matrix, CLI command summary,
and host troubleshooting commands.

## Configuration (`ucloud.toml`)

Omit `[node0]` and `[network]` in a minimal preseed (`org_name` and
`admin_username` only) to auto-allocate disjoint private CIDRs and defer
Node 0's address until `clu bootstrap`:

```toml
org_name = "acme"
org_domain = "acme.ucloud"
admin_username = "alice"
deploy_cert_manager = true

[node0]
hostname = "node1"
endpoint = "203.0.113.10"
ssh_user = "ubuntu"
site = "default"
keep_breakglass_ssh = true
delivery = "cloud-init"
host_os = "ubuntu2404-lts"

[network]
wireguard_cidr = "10.90.0.0/16"
wireguard_port = 51820
pod_cidr = "10.91.0.0/16"
service_cidr = "10.92.0.0/16"
api_port = 8443
expose_external_api = true
expose_public_ingress = false

[pki]
root_ca_ttl_days = 3650
intermediate_ca_ttl_days = 1095
user_cert_ttl_days = 7
node_cert_ttl_days = 30
service_cert_ttl_days = 14
# Optional Shamir quorum (omit to use Argon2id passphrase):
# shamir_threshold = 2
# shamir_shares = 3

[maintenance]
unattended_upgrades = true
auto_reboot = true
window_utc = "03:00-05:00"
max_concurrent_nodes = 1

[storage]
phase1_local_path = true
distributed_block_engine = "longhorn" # installed once enrolled nodes >= min_nodes
object_storage_engine = "garage"
auto_enable_distributed_min_nodes = 1

[user_quotas]
mode = "unlimited" # "unlimited" (fair-share default), "auto", or "fixed"
cpu_requests = "8"
cpu_limits = "8"
memory_requests = "16Gi"
memory_limits = "16Gi"
max_pods = 32
```

## Firewall and network isolation

Every node runs a persistent deny-by-default `nftables` ruleset
(`ucloud-nftables.service`, `table inet ucloud`) dynamically reconciled by
`clud` from the signed Global Manifest. `clud` also applies it from the saved
manifest at every start, so a new version's rules take effect even when no
controller is reachable:

| Zone / interface | Permitted inbound traffic | Notes |
| --- | --- | --- |
| Public / LAN | `51820/udp` (WireGuard), optional `8443/tcp` (`ucloud-ctl`), optional `80`/`443/tcp` ingress (controllers, `expose_public_ingress`), optional rate-limited `22/tcp` | `NodePort` and `LoadBalancer` services are never reachable here; `22/tcp` dropped cluster-wide when SSH is sealed |
| Controller `wg0` | `2479`/`2480/tcp` (`ucloud-etcd`), `2379`/`2380/tcp` (`k3s` etcd) | Restricted to controller `wg0` IPs; Raft peers enforce `--peer-cert-allowed-cn=ucloud-etcd-peer` |
| Cluster-node `wg0` | `10250/tcp` (kubelet), `8472/udp` (Flannel VXLAN), `9500-9502`/`10000-32767/tcp` (Longhorn) | Restricted to registered cluster node `wg0` IPs |
| Workstation `wg0` | `6443/tcp` (`k3s` API), `8443/tcp` (`ucloud-ctl`), `80`/`443/tcp`, ICMP ping, all on controllers only; forwarded traffic to pods and to services of any type | `/acme/*` rejected `403` for workstations; Longhorn is closed to workstations and to pods outside `longhorn-system` |
| Pods (`cni0`, `flannel.1`) | `53` (DNS), `6443`, `8443`, `80`/`443`, authenticated `10250/tcp` (kubelet for `metrics-server`) | The same ports apply to all nodes. Host SSH, etcd, and IPv4/IPv6 IMDS (`169.254.169.254`, `fd00:ec2::254`) dropped |

## CLI command summary

Common aliases: `ls` works for every `list` command; `inspect` works for
`node`/`user`/`context`/`storage pool show`; `show` works for
`manifest inspect`; `rm`/`remove` works for `storage pool delete`; `vol`
works for `storage volumes`; `clu storage df` aliases `clu df`.

| Domain | Commands |
| --- | --- |
| Setup & contexts | `clu init`, `clu bootstrap`, `clu enroll`, `clu context list\|show\|use\|delete` |
| Cluster & status | `clu status` (`clu cluster status`), `clu whoami`, `clu cluster enable-ha\|upgrade\|seal\|unseal` |
| Elevation (`ZSP`) | `clu sudo [cmd]`, `clu sudo -v\|-k\|-s`, `clu sudo enroll\|status\|drop` |
| Inventory | `clu node list\|show\|add\|set-site\|set-until\|absence\|promote\|reboot\|revoke`, `clu user list\|show\|quota\|add\|invite\|revoke` |
| Storage | `clu df [--nodes\|--volumes\|--site]`, `clu storage pool list\|show\|create\|update\|set-default\|delete`, `clu storage volumes` |
| Networking & k8s | `clu wg up\|down\|status\|config\|list\|revoke`, `clu kubeconfig` |
| Certificates | `clu cert issue\|renew\|list\|revoke` |
| Maintenance | `clu maintenance status\|pause\|resume` |
| Trust & recovery | `clu manifest inspect\|sync`, `clu recovery verify\|restore\|admin-cert\|cleanup` |

## Node ownership, host daemons, and troubleshooting

Ulti-cloud owns every joined VM or bare-metal server in full (OS and non-OS,
compute, memory, network, all storage, and hardware lifecycle). Only the base
host OS, installed Ulti-cloud services, and cluster-managed state or storage
volumes are preserved; any unowned file, package, user, or block device is
expendable. On Ubuntu LTS hosts, the `ucloud-node` `.deb` package installs
`/usr/bin/clud` and `/usr/bin/ucloud-ctl`, held out of blind
`unattended-upgrades` so updates flow exclusively through
`clu cluster upgrade`.

- **Inspect controller daemons:**
  ```bash
  systemctl status ucloud-nftables wg-quick@wg0 ucloud-etcd ucloud-ctl k3s clud
  ```
- **Inspect `ucloud-etcd` Raft members:**
  ```bash
  sudo etcdctl --endpoints=https://127.0.0.1:2479 \
    --cacert=/var/lib/ucloud/ctl/ca.crt \
    --cert=/var/lib/ucloud/ctl/etcd-client.crt \
    --key=/var/lib/ucloud/ctl/etcd-client.key member list
  ```
- **Inspect WireGuard mesh and PSKs:** `sudo wg show wg0`
- **Inspect firewall rules and IMDS drops:** `sudo nft list table inet ucloud`
- **Find bridges the firewall blocks:** Nodes forward only cluster traffic, so
  guests behind Docker, libvirt, or other bridges lose their network. `clud`
  names such bridges at startup: `sudo journalctl -u clud | grep bridges`.
- **Check private service names:** On a connected workstation,
  `resolvectl domain uc-<org>` must list `~svc.<org>.ucloud`. Run `clu wg up`
  again if it does not. `ucloud-ctl` keeps the naming rule in
  `ConfigMap/coredns-custom` in `kube-system`.
- **Verify signed Global Manifest:** `clu manifest inspect`
- **Automatic certificate rotation:** `clud` rotates node mTLS certs at half
  TTL (`POST /v1/nodes/{id}/renew`), and `ucloud-ctl` rotates its TLS server
  cert and hot-reloads `TlsAcceptor` without restarting.
- **Internal ACME (`cert-manager`):** `ClusterIssuer/ucloud-ca` targets
  `ucloud-ctl-acme.cert-manager.svc.cluster.local:8443` with RFC 8555 EAB
  (`Secret/ucloud-acme-eab` in `cert-manager`) and single-use nonces.
- **Back up Cluster 0 state:** Snapshot `ucloud-etcd` with `etcdctl` using the
  mTLS certs in `/var/lib/ucloud/ctl/` alongside `manifest.json`. Keep your
  24-word recovery phrase (or Shamir shares) and
  `recovery-kit.ucloud-recovery.json` offline and independent of Cluster 0.

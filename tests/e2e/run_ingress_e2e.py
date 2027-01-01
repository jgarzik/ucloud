#!/usr/bin/env python3
"""Rootless 3-VM QEMU/KVM public port exposure E2E harness for Ulti-cloud.

Boots a controller, a worker, and an `outsider` that shares their LAN but is
not a cluster member, then attacks the cluster from the outsider:
  1. A tenant publishes a NodePort and a LoadBalancer service
  2. Full TCP scan: only break-glass SSH and the controller API may answer
  3. Routing at a pod IP or ClusterIP through either node goes nowhere
  4. Overlay, cross-node pod, DNS, and outbound pod traffic still work
  5. With `expose_public_ingress`, only 80/443 open, and only on that node

Self-cleaning: tears down QEMU processes and temp directories on exit or
SIGINT/SIGTERM.
"""

from __future__ import annotations

import shutil
import signal
import sys
import tempfile
import time
from collections.abc import Callable
from pathlib import Path

import run_kvm_e2e as kvm

OUTSIDER_LAN_IP = "192.168.77.99"
SSH_PORT = 22
API_PORT = 8443
NODE_PORT = 30999
LB_PORT = 5432
BODY = "tenant-web"
POD_CIDR = "10.91.0.0/16"
SERVICE_CIDR = "10.92.0.0/16"

TENANT_YAML = f"""
apiVersion: v1
kind: Pod
metadata: {{name: web, namespace: u-alice, labels: {{app: web}}}}
spec:
  nodeName: worker-1
  containers:
    - name: web
      image: busybox:1.36
      command: [sh, -c, "mkdir /w && echo {BODY} > /w/index.html && exec httpd -f -p 8080 -h /w"]
---
apiVersion: v1
kind: Pod
metadata: {{name: client, namespace: u-alice}}
spec:
  nodeName: worker-1
  containers:
    - {{name: client, image: "busybox:1.36", command: [sleep, "7200"]}}
---
apiVersion: v1
kind: Service
metadata: {{name: web-np, namespace: u-alice}}
spec:
  type: NodePort
  selector: {{app: web}}
  ports: [{{port: 80, targetPort: 8080, nodePort: {NODE_PORT}}}]
---
apiVersion: v1
kind: Service
metadata: {{name: web-lb, namespace: u-alice}}
spec:
  type: LoadBalancer
  selector: {{app: web}}
  ports: [{{port: {LB_PORT}, targetPort: 8080}}]
"""

# Prints the open ports, one per line. Filtered ports never answer, so the
# timeout bounds the scan.
SCANNER = """
import asyncio, sys

async def probe(port, slots):
    async with slots:
        try:
            conn = asyncio.open_connection(sys.argv[1], port)
            _, writer = await asyncio.wait_for(conn, 1.5)
        except (OSError, asyncio.TimeoutError):
            return
        writer.close()
        print(port)

async def main():
    slots = asyncio.Semaphore(900)
    await asyncio.gather(*(probe(p, slots) for p in range(1, 65536)))

asyncio.run(main())
"""


def log(msg: str) -> None:
    print(f"[e2e-ingress] {msg}", flush=True)


class Cluster:
    """SSH access to the lab VMs by name."""

    def __init__(self, key_path: Path, ssh_ports: dict[str, int]) -> None:
        self.key_path = key_path
        self.ssh_ports = ssh_ports

    def ssh(self, vm: str, command: str, check: bool = True) -> str:
        return kvm.ssh_exec(
            self.ssh_ports[vm], self.key_path, command, check
        ).stdout.strip()

    def kubectl(self, args: str, check: bool = True) -> str:
        return self.ssh("node1", f"sudo k3s kubectl {args}", check)

    def http_get(self, vm: str, url: str) -> str:
        return self.ssh(vm, f"curl -s -m 5 {url}", check=False)

    def scan(self, ip: str) -> set[int]:
        out = self.ssh(
            "outsider",
            f"ulimit -n 4096 && python3 - {ip} <<'EOF'\n{SCANNER}\nEOF",
        )
        return {int(line) for line in out.split()}


def boot_vms(
    work: Path, key_path: Path, stage1: str, vms: list[kvm.QemuVm]
) -> tuple[Cluster, int]:
    """Boots the controller, worker, and outsider; returns the API port too."""
    pubkey = key_path.with_suffix(".pub").read_text(encoding="utf-8")
    plain = f"#cloud-config\nssh_authorized_keys:\n  - {pubkey}"
    base_img = kvm.ensure_base_image()
    mcast_port = kvm.find_free_port()
    api_port = kvm.find_free_port()
    specs = [
        ("node1", kvm.NODE1_LAN_IP, "10", stage1, api_port, 3072),
        ("worker-1", kvm.WORKER1_LAN_IP, "11", stage1, None, 2560),
        ("outsider", OUTSIDER_LAN_IP, "99", plain, None, 1024),
    ]
    for name, lan_ip, mac, user_data, api, ram_mb in specs:
        iso = kvm.make_seed_iso(work, name, lan_ip, mac, user_data)
        ssh_port = kvm.find_free_port()
        vms.append(
            kvm.QemuVm(
                name, base_img, work, iso, ssh_port, api, mcast_port, mac, ram_mb
            )
        )
    cluster = Cluster(key_path, {vm.name: vm.ssh_port for vm in vms})
    return cluster, api_port


def init_org(bin_dir: Path, cfg: Path, work: Path, pubkey: Path) -> str:
    """Runs `clu init` with default exposure flags; returns the cloud-init."""
    preseed = work / "preseed.toml"
    preseed.write_text(
        'org_name = "e2e"\n'
        'admin_username = "alice"\n'
        "deploy_cert_manager = false\n\n"
        "[node0]\n"
        'hostname = "node1"\n'
        f'endpoint = "{kvm.NODE1_LAN_IP}"\n'
        'ssh_user = "ubuntu"\n\n'
        "[network]\n"
        'wireguard_cidr = "10.90.0.0/16"\n'
        f'pod_cidr = "{POD_CIDR}"\n'
        f'service_cidr = "{SERVICE_CIDR}"\n\n'
        "[storage]\n"
        "auto_enable_distributed_min_nodes = 9\n",
        encoding="utf-8",
    )
    out_dir = work / "init"
    kvm.run_clu(
        bin_dir,
        cfg,
        [
            "init",
            "--config",
            str(preseed),
            "--ssh-pubkey",
            str(pubkey),
            "--output-dir",
            str(out_dir),
            "--passphrase",
            kvm.RECOVERY_PASS,
        ],
    )
    return (out_dir / "cloud-init.yaml").read_text(encoding="utf-8")


def form_cluster(
    bin_dir: Path, cfg: Path, cluster: Cluster, api_port: int
) -> None:
    for name in ("node1", "worker-1"):
        kvm.wait_for_stage1_ready(
            name, cluster.ssh_ports[name], cluster.key_path
        )
    cluster.ssh("outsider", "cloud-init status --wait >/dev/null", check=False)

    def ssh_args(name: str) -> list[str]:
        return [
            "--ssh",
            "ubuntu@127.0.0.1",
            "--ssh-port",
            str(cluster.ssh_ports[name]),
            "--ssh-key",
            str(cluster.key_path),
            "--stage-bins",
            str(bin_dir),
        ]

    log("bootstrapping node1 and joining worker-1")
    kvm.run_clu(
        bin_dir,
        cfg,
        [
            "bootstrap",
            "--org",
            "e2e",
            *ssh_args("node1"),
            "--passphrase",
            kvm.RECOVERY_PASS,
        ],
    )
    api = f"https://127.0.0.1:{api_port}"
    kvm.run_clu(
        bin_dir,
        cfg,
        ["--endpoint", api, "sudo", "enroll", "--factor", "passphrase"],
    )
    kvm.run_clu_sudo(
        bin_dir,
        cfg,
        api,
        [
            "node",
            "add",
            "worker-1",
            "--node-endpoint",
            f"{kvm.WORKER1_LAN_IP}:51820",
            *ssh_args("worker-1"),
        ],
    )


def publish_tenant_services(cluster: Cluster) -> dict[str, str]:
    """Publishes the tenant services and waits until they work on `wg0`, so a
    later "blocked" result cannot just mean "not started yet"."""
    log("publishing a tenant NodePort and LoadBalancer")
    cluster.kubectl(f"apply -f - <<'EOF'\n{TENANT_YAML}\nEOF")
    cluster.kubectl(
        "-n u-alice wait --for=condition=Ready pod/web pod/client "
        "--timeout=240s"
    )

    def query(resource: str, path: str) -> str:
        return cluster.kubectl(f"get {resource} -o jsonpath='{{{path}}}'")

    addrs = {
        "pod": query("-n u-alice pod/web", ".status.podIP"),
        "service": query("-n u-alice svc/web-np", ".spec.clusterIP"),
        "worker_wg": query("node/worker-1", ".status.addresses[0].address"),
        "node1_wg": query("node/node1", ".status.addresses[0].address"),
    }

    def overlay_ready() -> bool:
        worker, node1 = addrs["worker_wg"], addrs["node1_wg"]
        urls = [f"http://{worker}:{LB_PORT}/", f"http://{worker}:{NODE_PORT}/"]
        bodies = [cluster.http_get("node1", url) for url in urls]
        traefik = [
            cluster.ssh(
                "node1",
                "curl -s -m 5 -o /dev/null -w '%{http_code}' "
                f"http://{ip}/",
                check=False,
            )
            for ip in (worker, node1)
        ]
        return bodies == [BODY, BODY] and traefik == ["404", "404"]

    wait_until("tenant services and Traefik on wg0", overlay_ready)
    return addrs


def wait_until(
    desc: str, ready: Callable[[], object], timeout: float = 300.0
) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if ready():
            return
        time.sleep(4)
    raise RuntimeError(f"timed out waiting for {desc}")


def assert_scan(cluster: Cluster, expected: dict[str, set[int]]) -> None:
    found = {ip: cluster.scan(ip) for ip in expected}
    assert found == expected, f"open ports: {found}, expected: {expected}"


def assert_not_a_router(cluster: Cluster, addrs: dict[str, str]) -> None:
    """The outsider must not reach cluster addresses by routing via a node."""
    targets = [
        f"http://{addrs['pod']}:8080/",
        f"http://{addrs['service']}/",
    ]
    leaks = []
    for via in (kvm.NODE1_LAN_IP, kvm.WORKER1_LAN_IP):
        for net in (POD_CIDR, SERVICE_CIDR):
            cluster.ssh("outsider", f"sudo ip route replace {net} via {via}")
        leaks += [
            f"{url} via {via}"
            for url in targets
            if cluster.http_get("outsider", url)
        ]
    for net in (POD_CIDR, SERVICE_CIDR):
        cluster.ssh("outsider", f"sudo ip route del {net}")
    assert not leaks, f"outsider reached cluster addresses: {leaks}"


def assert_cluster_traffic_works(
    cluster: Cluster, addrs: dict[str, str]
) -> None:
    in_pod = "-n u-alice exec client -- "
    same_node = f"{in_pod} wget -qO- -T 5 http://{addrs['pod']}:8080/"
    by_name = f"{in_pod} wget -qO- -T 5 http://web-np.u-alice/"
    assert cluster.kubectl(same_node) == BODY
    assert cluster.kubectl(by_name) == BODY

    cross_node = cluster.http_get("node1", f"http://{addrs['pod']}:8080/")
    assert cross_node == BODY, f"cross-node pod traffic broken: {cross_node!r}"

    # Resolving through an off-cluster server proves outbound NAT and replies.
    cluster.kubectl(f"{in_pod} nslookup -type=a ubuntu.com 10.0.2.3")


def enable_public_ingress(cluster: Cluster) -> None:
    """Flips node1's persisted exposure flag and restarts `clud`, which
    re-renders the firewall on its first heartbeat."""
    state = "/var/lib/ucloud/node/state.json"
    cluster.ssh(
        "node1",
        "sudo sed -i 's/\"expose_public_ingress\": false/"
        f"\"expose_public_ingress\": true/' {state} && "
        "sudo systemctl restart clud",
    )
    wait_until(
        "public ingress firewall rule",
        lambda: cluster.ssh(
            "node1",
            "sudo nft list chain inet ucloud forward | grep 'proto-dst'",
            check=False,
        ),
        timeout=60.0,
    )


def main() -> int:
    vms: list[kvm.QemuVm] = []
    work = Path(tempfile.mkdtemp(prefix="ucloud-ingress-e2e-"))

    def cleanup() -> None:
        for vm in vms:
            vm.stop()
        shutil.rmtree(work, ignore_errors=True)

    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))

    try:
        log("building workspace binaries with nice cargo build")
        kvm.run_cmd(
            ["nice", "cargo", "build", "--workspace"], cwd=kvm.REPO_ROOT
        )
        bin_dir = kvm.REPO_ROOT / "target" / "debug"
        key_path = work / "e2e_ed25519"
        kvm.run_cmd(
            ["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(key_path), "-q"]
        )
        cfg = work / "cfg"
        stage1 = init_org(bin_dir, cfg, work, key_path.with_suffix(".pub"))
        cluster, api_port = boot_vms(work, key_path, stage1, vms)
        form_cluster(bin_dir, cfg, cluster, api_port)
        addrs = publish_tenant_services(cluster)

        log("scanning every TCP port of both nodes from the outsider")
        closed_by_default = {
            kvm.NODE1_LAN_IP: {SSH_PORT, API_PORT},
            kvm.WORKER1_LAN_IP: set(),
        }
        assert_scan(cluster, closed_by_default)
        log("VERIFIED: no service port is reachable from outside")

        assert_not_a_router(cluster, addrs)
        log("VERIFIED: nodes do not route outsiders to pods or services")

        assert_cluster_traffic_works(cluster, addrs)
        log("VERIFIED: pod, service, DNS, and outbound traffic still work")

        enable_public_ingress(cluster)
        assert_scan(
            cluster,
            {
                kvm.NODE1_LAN_IP: {SSH_PORT, API_PORT, 80, 443},
                kvm.WORKER1_LAN_IP: set(),
            },
        )
        assert_not_a_router(cluster, addrs)
        log("VERIFIED: `expose_public_ingress` opens only 80/443 on node1")

        log("ALL PUBLIC PORT EXPOSURE E2E ASSERTIONS PASSED!")
        return 0
    finally:
        cleanup()


if __name__ == "__main__":
    raise SystemExit(main())

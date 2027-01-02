#!/usr/bin/env python3
"""Rootless 3-VM QEMU/KVM public port exposure E2E harness for Ulti-cloud.

Boots a controller, a worker, and an `outsider` that shares their LAN but is
not a cluster member, then attacks the cluster from the outsider:
  1. Tenants cannot create NodePort, LoadBalancer, or `externalIPs` services
  2. An admin publishes a NodePort and a LoadBalancer service
  3. Full TCP scan: only break-glass SSH and the controller API may answer
  4. Routing at a pod IP or ClusterIP through either node goes nowhere
  5. Overlay, cross-node pod, DNS, and outbound pod traffic still work
  6. With `expose_public_ingress`, only 80/443 open, and only on that node
  7. Closing ingress works with no controller and cuts open connections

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
BODY = "private-web"
ADMIN_NS = "platform"
NODE_STATE = "/var/lib/ucloud/node/state.json"
POD_CIDR = "10.91.0.0/16"
SERVICE_CIDR = "10.92.0.0/16"

# Lives outside the user namespaces, where admins may still publish services.
ADMIN_YAML = f"""
apiVersion: v1
kind: Namespace
metadata: {{name: {ADMIN_NS}}}
---
apiVersion: v1
kind: Pod
metadata: {{name: web, namespace: {ADMIN_NS}, labels: {{app: web}}}}
spec:
  nodeName: worker-1
  containers:
    - name: web
      image: busybox:1.36
      command: [sh, -c, "mkdir /w && echo {BODY} > /w/index.html && exec httpd -f -p 8080 -h /w"]
---
apiVersion: v1
kind: Pod
metadata: {{name: client, namespace: {ADMIN_NS}}}
spec:
  nodeName: worker-1
  containers:
    - {{name: client, image: "busybox:1.36", command: [sleep, "7200"]}}
---
apiVersion: v1
kind: Service
metadata: {{name: web-np, namespace: {ADMIN_NS}}}
spec:
  type: NodePort
  selector: {{app: web}}
  ports: [{{port: 80, targetPort: 8080, nodePort: {NODE_PORT}}}]
---
apiVersion: v1
kind: Service
metadata: {{name: web-lb, namespace: {ADMIN_NS}}}
spec:
  type: LoadBalancer
  selector: {{app: web}}
  ports: [{{port: {LB_PORT}, targetPort: 8080}}]
"""

# Service specs that would claim ports on every node. The LoadBalancer one
# takes over the controller API.
TENANT_PUBLIC_SPECS = {
    "NodePort": "{type: NodePort, ports: [{port: 80}]}",
    "LoadBalancer": f"{{type: LoadBalancer, ports: [{{port: {API_PORT}}}]}}",
    "externalIPs": (
        f"{{externalIPs: [{kvm.NODE1_LAN_IP}], ports: [{{port: 443}}]}}"
    ),
}

# Requests a page, waits for the file named in argv[2], then reuses the same
# connection. Prints whether the second request was answered.
HELD_CONNECTION = """
import os, socket, sys, time

conn = socket.create_connection((sys.argv[1], 80), 5)
conn.settimeout(8)

def answered():
    try:
        conn.sendall(b"GET / HTTP/1.1\\r\\nHost: held\\r\\n\\r\\n")
        return bool(conn.recv(4096))
    except OSError:
        return False

assert answered(), "connection never worked"
open(sys.argv[2] + ".open", "w").close()
while not os.path.exists(sys.argv[2]):
    time.sleep(0.2)
print("alive" if answered() else "cut")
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
    now = time.strftime("%H:%M:%S")
    print(f"{now} [e2e-ingress] {msg}", flush=True)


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


def assert_tenants_cannot_publish(cluster: Cluster) -> None:
    """Creates services as the tenant's own identity, not as an admin."""
    wait_until(
        "the tenant service policy",
        lambda: cluster.kubectl(
            "get validatingadmissionpolicybinding ucloud-tenant-services "
            "--ignore-not-found -o name",
        ),
        timeout=90.0,
    )
    time.sleep(5)  # the API server loads a new policy asynchronously

    def create(name: str, spec: str) -> str:
        return cluster.ssh(
            "node1",
            "sudo k3s kubectl --as=system:serviceaccount:u-alice:ucloud-user "
            "create -f - 2>&1 <<'EOF'\n"
            "{apiVersion: v1, kind: Service, metadata: "
            f"{{name: {name}, namespace: u-alice}}, spec: {spec}}}\nEOF",
            check=False,
        )

    for kind, spec in TENANT_PUBLIC_SPECS.items():
        out = create(f"tenant-{kind.lower()}", spec)
        assert "ucloud-tenant-services" in out, f"{kind} not denied: {out}"
    private = create("tenant-private", "{ports: [{port: 80}]}")
    assert "created" in private, f"ClusterIP service denied: {private}"


def publish_admin_services(cluster: Cluster) -> dict[str, str]:
    """Publishes the services and waits until they work on `wg0`, so a later
    "blocked" result cannot just mean "not started yet"."""
    log("publishing an admin NodePort and LoadBalancer")
    cluster.kubectl(f"apply -f - <<'EOF'\n{ADMIN_YAML}\nEOF")
    cluster.kubectl(
        f"-n {ADMIN_NS} wait --for=condition=Ready pod/web pod/client "
        "--timeout=240s"
    )

    def query(resource: str, path: str) -> str:
        return cluster.kubectl(f"get {resource} -o jsonpath='{{{path}}}'")

    addrs = {
        "pod": query(f"-n {ADMIN_NS} pod/web", ".status.podIP"),
        "service": query(f"-n {ADMIN_NS} svc/web-np", ".spec.clusterIP"),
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

    wait_until("admin services and Traefik on wg0", overlay_ready)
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
    """Compares a full scan with `expected`.

    The firewall limits new SSH connections per minute, and this harness uses
    that allowance too, so port 22 is probed again until it refills.
    """
    found = {ip: cluster.scan(ip) for ip in expected}
    for ip, ports in found.items():
        if SSH_PORT in expected[ip] - ports:
            wait_until(
                f"SSH on {ip}",
                lambda ip=ip: cluster.ssh(
                    "outsider",
                    f"timeout 3 bash -c '</dev/tcp/{ip}/{SSH_PORT}' "
                    "&& echo open",
                    check=False,
                ),
                timeout=90.0,
            )
            ports.add(SSH_PORT)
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
    in_pod = f"-n {ADMIN_NS} exec client -- "
    same_node = f"{in_pod} wget -qO- -T 5 http://{addrs['pod']}:8080/"
    by_name = f"{in_pod} wget -qO- -T 5 http://web-np.{ADMIN_NS}/"
    assert cluster.kubectl(same_node) == BODY
    assert cluster.kubectl(by_name) == BODY

    cross_node = cluster.http_get("node1", f"http://{addrs['pod']}:8080/")
    assert cross_node == BODY, f"cross-node pod traffic broken: {cross_node!r}"

    # Resolving through an off-cluster server proves outbound NAT and replies.
    cluster.kubectl(f"{in_pod} nslookup -type=a ubuntu.com 10.0.2.3")


def set_public_ingress(cluster: Cluster, enabled: bool) -> None:
    """Flips node1's persisted exposure flag and restarts `clud`, which
    renders the firewall from disk as it starts."""
    old, new = ("false", "true") if enabled else ("true", "false")
    flag = '"expose_public_ingress": '
    cluster.ssh(
        "node1",
        f"sudo sed -i 's/{flag}{old}/{flag}{new}/' {NODE_STATE} && "
        "sudo systemctl restart clud",
    )
    wait_until(
        f"public ingress firewall rule (enabled={enabled})",
        lambda: cluster.ssh(
            "node1",
            "sudo nft list chain inet ucloud forward | "
            "grep -q 'proto-dst' && echo true || echo false",
        )
        == new,
        timeout=60.0,
    )


def assert_closing_ingress_is_immediate(cluster: Cluster) -> None:
    """Closes ingress while no controller answers and a client is connected."""
    release = "/tmp/release"
    cluster.ssh(
        "outsider",
        f"cat > /tmp/held.py <<'EOF'\n{HELD_CONNECTION}\nEOF\n"
        f"nohup python3 /tmp/held.py {kvm.NODE1_LAN_IP} {release} "
        "> /tmp/held.out 2>&1 < /dev/null &",
    )
    wait_until(
        "a held ingress connection",
        lambda: cluster.ssh(
            "outsider", f"ls {release}.open", check=False
        ),
        timeout=30.0,
    )

    cluster.ssh("node1", "sudo systemctl stop ucloud-ctl")
    set_public_ingress(cluster, enabled=False)
    cluster.ssh("outsider", f"touch {release}")
    wait_until(
        "the held connection's result",
        lambda: cluster.ssh("outsider", "cat /tmp/held.out"),
        timeout=30.0,
    )
    result = cluster.ssh("outsider", "cat /tmp/held.out")
    assert result == "cut", f"open connection outlived the policy: {result}"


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
            ["nice", "cargo", "build", "--release", "--workspace"], cwd=kvm.REPO_ROOT
        )
        bin_dir = kvm.REPO_ROOT / "target" / "release"
        key_path = work / "e2e_ed25519"
        kvm.run_cmd(
            ["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(key_path), "-q"]
        )
        cfg = work / "cfg"
        stage1 = init_org(bin_dir, cfg, work, key_path.with_suffix(".pub"))
        cluster, api_port = boot_vms(work, key_path, stage1, vms)
        form_cluster(bin_dir, cfg, cluster, api_port)
        assert_tenants_cannot_publish(cluster)
        log("VERIFIED: tenants cannot claim ports on the nodes")

        addrs = publish_admin_services(cluster)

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

        set_public_ingress(cluster, enabled=True)
        assert_scan(
            cluster,
            {
                kvm.NODE1_LAN_IP: {SSH_PORT, API_PORT, 80, 443},
                kvm.WORKER1_LAN_IP: set(),
            },
        )
        assert_not_a_router(cluster, addrs)
        log("VERIFIED: `expose_public_ingress` opens only 80/443 on node1")

        assert_closing_ingress_is_immediate(cluster)
        log("VERIFIED: closing ingress needs no controller and cuts clients")

        log("ALL PUBLIC PORT EXPOSURE E2E ASSERTIONS PASSED!")
        return 0
    finally:
        cleanup()


if __name__ == "__main__":
    raise SystemExit(main())

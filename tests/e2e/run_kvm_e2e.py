#!/usr/bin/env python3
"""Rootless 4-VM QEMU/KVM HA upgrade and failover E2E harness for Ulti-cloud.

Boots four Ubuntu 24.04 LTS VMs (node1, worker-1, node2, node3) simultaneously
using the ACTUAL secret-free Stage 1 cloud-init.yaml emitted by `clu init`,
then exercises the full 1-node -> 3-controller HA upgrade and primary failover:
  1. `clu init` (Org Root 24-word recovery sheet + secret-free Stage 1 cloud-init)
  2. `clu bootstrap --ssh ...` on node1 (Stage 2 local Ansible + CSR ceremony)
  3. Live Kubernetes cert-manager `Certificate` issued via `ClusterIssuer: ucloud-ca`
  4. `clu node add worker-1 --ssh ...` (ML-KEM-1024 WireGuard PSK) in single-node
  5. Rejection of `clu node add node2 --role controller` before `enable-ha`
  6. `clu cluster enable-ha` (permanent one-way SingleNode -> HA switch)
  7. 1 -> 2 (`node2`) and 2 -> 3 (`node3`) HA controller upgrades, verifying all
     3 controllers are voting ucloud-etcd Raft members and k3s control-plane,etcd
  8. Hard power-off of `node1`: verifies automatic `clu` client failover past
     dead `node1`, `2/3 controllers ready, quorum healthy`, `node1` marked
     `offline`, live writes (`user add carol`, `enroll`, `cert issue`, `kubectl`)
     succeeding on 2/3 quorum
  9. Power `node1` back on: verifies clean auto-recovery of all services, Raft
     catch-up (`carol` replicated + multi-CA auth on `node1`), and return to
     `3/3 controllers ready, quorum healthy`

Self-cleaning: tears down QEMU processes and temp directories on exit or
SIGINT/SIGTERM.
"""

from __future__ import annotations

import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
CACHE_DIR = Path(
    os.environ.get("UCLOUD_E2E_CACHE", str(REPO_ROOT / ".e2e-cache"))
)
VM_IMAGE_URL = os.environ.get(
    "UCLOUD_VM_IMAGE_URL",
    "https://cloud-images.ubuntu.com/noble/current/"
    "noble-server-cloudimg-amd64.img",
)
VM_IMAGE_NAME = "noble-server-cloudimg-amd64.img"

NODE1_LAN_IP = "192.168.77.10"
WORKER1_LAN_IP = "192.168.77.11"
NODE2_LAN_IP = "192.168.77.12"
NODE3_LAN_IP = "192.168.77.13"
RECOVERY_PASS = "e2e-recovery-passphrase"


def log(msg: str) -> None:
    now = time.strftime("%H:%M:%S")
    print(f"{now} [e2e-kvm] {msg}", flush=True)


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def run_cmd(
    argv: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    merged = os.environ.copy()
    if env:
        merged.update(env)
    proc = subprocess.run(
        argv,
        cwd=str(cwd) if cwd else None,
        text=True,
        capture_output=True,
        env=merged,
        check=False,
    )
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"command failed ({proc.returncode}): {' '.join(argv)}\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc


def ensure_base_image() -> Path:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    img = CACHE_DIR / VM_IMAGE_NAME
    if img.exists() and img.stat().st_size > 100_000_000:
        return img
    tmp = CACHE_DIR / f"{VM_IMAGE_NAME}.part"
    log(f"downloading Ubuntu 24.04 cloud image to {img}")
    urllib.request.urlretrieve(VM_IMAGE_URL, tmp)
    tmp.replace(img)
    return img


def make_seed_iso(
    work: Path,
    name: str,
    lan_ip: str,
    mac_suffix: str,
    stage1_user_data: str,
) -> Path:
    seed_dir = work / f"seed-{name}"
    seed_dir.mkdir(parents=True, exist_ok=True)

    slirp_mac = f"52:54:00:12:34:{mac_suffix}"
    lan_mac = f"52:54:00:56:78:{mac_suffix}"
    meta_data = f"instance-id: {name}\nlocal-hostname: {name}\n"
    net_cfg = (
        "version: 2\n"
        "ethernets:\n"
        "  slirp0:\n"
        "    match:\n"
        f'      macaddress: "{slirp_mac}"\n'
        "    dhcp4: true\n"
        "  lan0:\n"
        "    match:\n"
        f'      macaddress: "{lan_mac}"\n'
        "    addresses:\n"
        f"      - {lan_ip}/24\n"
    )

    (seed_dir / "meta-data").write_text(meta_data, encoding="utf-8")
    (seed_dir / "user-data").write_text(stage1_user_data, encoding="utf-8")
    (seed_dir / "network-config").write_text(net_cfg, encoding="utf-8")

    iso_path = work / f"{name}-seed.iso"
    run_cmd(
        [
            "xorriso",
            "-as",
            "mkisofs",
            "-output",
            str(iso_path),
            "-volid",
            "cidata",
            "-joliet",
            "-rock",
            str(seed_dir / "user-data"),
            str(seed_dir / "meta-data"),
            str(seed_dir / "network-config"),
        ]
    )
    return iso_path


class QemuVm:
    def __init__(
        self,
        name: str,
        base_img: Path,
        work: Path,
        seed_iso: Path,
        ssh_port: int,
        api_port: int | None,
        mcast_port: int,
        mac_suffix: str,
        ram_mb: int = 2560,
    ) -> None:
        self.name = name
        self.ssh_port = ssh_port
        self.api_port = api_port
        self.disk = work / f"{name}.qcow2"
        self.serial_log = work / f"{name}.serial.log"
        run_cmd(
            [
                "qemu-img",
                "create",
                "-f",
                "qcow2",
                "-F",
                "qcow2",
                "-b",
                str(base_img),
                str(self.disk),
                "16G",
            ]
        )

        hostfwd = f"hostfwd=tcp:127.0.0.1:{ssh_port}-:22"
        if api_port is not None:
            hostfwd += f",hostfwd=tcp:127.0.0.1:{api_port}-:8443"

        self.argv = [
            "qemu-system-x86_64",
            "-name",
            name,
            "-machine",
            "type=q35,accel=kvm",
            "-cpu",
            "host",
            "-smp",
            "2",
            "-m",
            str(ram_mb),
            "-display",
            "none",
            "-serial",
            f"file:{self.serial_log}",
            "-drive",
            f"file={self.disk},if=virtio,format=qcow2",
            "-drive",
            f"file={seed_iso},if=virtio,media=cdrom,readonly=on",
            "-netdev",
            f"user,id=net0,{hostfwd}",
            "-device",
            f"virtio-net-pci,netdev=net0,mac=52:54:00:12:34:{mac_suffix}",
            "-netdev",
            f"socket,id=lan0,mcast=230.0.0.1:{mcast_port}",
            "-device",
            f"virtio-net-pci,netdev=lan0,mac=52:54:00:56:78:{mac_suffix}",
        ]
        self.proc: subprocess.Popen[bytes] | None = None
        self.start()

    def start(self) -> None:
        if self.proc is not None and self.proc.poll() is None:
            return
        log(f"starting VM {self.name} (ssh=127.0.0.1:{self.ssh_port})")
        self.proc = subprocess.Popen(
            self.argv,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    def stop(self) -> None:
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)


def ssh_exec(
    port: int,
    key_path: Path,
    command: str,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    return run_cmd(
        [
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "ConnectTimeout=10",
            "-p",
            str(port),
            "-i",
            str(key_path),
            "ubuntu@127.0.0.1",
            command,
        ],
        check=check,
    )


def wait_for_stage1_ready(
    name: str, port: int, key_path: Path, timeout: float = 300.0
) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        res = ssh_exec(
            port,
            key_path,
            "cloud-init status --wait >/dev/null 2>&1 || true; "
            "command -v ansible-playbook >/dev/null",
            False,
        )
        if res.returncode == 0:
            log(f"VM {name}: Stage 1 cloud-init complete (ansible-playbook ready)")
            return
        time.sleep(4)
    raise RuntimeError(f"timed out waiting for Stage 1 cloud-init on {name}")


E2E_SUDO_PASS = "e2e-sudo-elevation-passphrase-2026"


def run_clu(
    bin_dir: Path,
    cfg_dir: Path,
    args: list[str],
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    return run_cmd(
        [str(bin_dir / "clu"), *args],
        env={
            "UCLOUD_CONFIG_DIR": str(cfg_dir),
            "UCLOUD_SSH_KNOWN_HOSTS": "/dev/null",
            "UCLOUD_SSH_INSECURE_SKIP_VERIFY": "1",
            "UCLOUD_ELEVATION_PASSPHRASE": E2E_SUDO_PASS,
        },
        check=check,
    )


def run_clu_sudo(
    bin_dir: Path,
    cfg_dir: Path,
    endpoint: str,
    sub_args: list[str],
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    clu_bin = str(bin_dir / "clu")
    return run_clu(
        bin_dir,
        cfg_dir,
        ["--endpoint", endpoint, "sudo", "--", clu_bin, "--endpoint", endpoint, *sub_args],
        check=check,
    )


def verify_cert_manager_live_cert(node1_ssh: int, key_path: Path) -> None:
    """Applies a real Kubernetes Certificate via ClusterIssuer ucloud-ca."""
    log("verifying live cert-manager Certificate issuance via ucloud-ca")
    manifest = (
        "apiVersion: cert-manager.io/v1\n"
        "kind: Certificate\n"
        "metadata:\n"
        "  name: e2e-demo-tls\n"
        "  namespace: default\n"
        "spec:\n"
        "  secretName: e2e-demo-tls\n"
        "  dnsNames:\n"
        "    - demo.e2e.ucloud\n"
        "  issuerRef:\n"
        "    name: ucloud-ca\n"
        "    kind: ClusterIssuer\n"
    )
    ssh_exec(
        node1_ssh,
        key_path,
        f"cat <<'EOF' | sudo k3s kubectl apply -f -\n{manifest}EOF",
    )
    deadline = time.monotonic() + 120.0
    while time.monotonic() < deadline:
        res = ssh_exec(
            node1_ssh,
            key_path,
            "sudo k3s kubectl get certificate e2e-demo-tls -n default "
            "-o jsonpath='{.status.conditions[?(@.type==\"Ready\")].status}'",
            check=False,
        )
        if res.returncode == 0 and res.stdout.strip() == "True":
            log("cert-manager issued e2e-demo-tls (Ready=True)!")
            return
        time.sleep(3)
    diag = ssh_exec(
        node1_ssh,
        key_path,
        "sudo k3s kubectl describe certificate e2e-demo-tls -n default; "
        "sudo k3s kubectl describe clusterissuer ucloud-ca; "
        "sudo k3s kubectl describe certificaterequest -n default; "
        "sudo k3s kubectl get orders,challenges -A; "
        "sudo k3s kubectl logs -n cert-manager deploy/cert-manager --tail=30",
        check=False,
    )
    raise RuntimeError(
        f"cert-manager Certificate did not become Ready=True:\n{diag.stdout}"
    )


def wait_for_k8s_nodes_ready(
    ssh_port: int,
    key_path: Path,
    expected: list[str],
    controllers: list[str] | None = None,
    timeout: float = 150.0,
) -> None:
    controllers = controllers or []
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        res = ssh_exec(
            ssh_port,
            key_path,
            "sudo k3s kubectl get nodes --no-headers",
            check=False,
        )
        if res.returncode == 0:
            nodes: dict[str, tuple[str, str]] = {}
            for line in res.stdout.splitlines():
                parts = line.split()
                if len(parts) >= 3:
                    nodes[parts[0]] = (parts[1], parts[2])
            all_ready = all(
                nodes.get(n, ("", ""))[0] == "Ready" for n in expected
            )
            roles_ok = all(
                "control-plane" in nodes.get(c, ("", ""))[1]
                and "etcd" in nodes.get(c, ("", ""))[1]
                for c in controllers
            )
            if all_ready and roles_ok:
                log(f"k3s nodes Ready:\n{res.stdout.strip()}")
                return
        time.sleep(4)
    raise RuntimeError(
        f"k3s nodes did not reach Ready/roles ({expected}, ctrl={controllers})"
    )


def wait_for_status_contains(
    bin_dir: Path,
    cfg_dir: Path,
    endpoint: str,
    needle: str,
    timeout: float = 90.0,
) -> str:
    deadline = time.monotonic() + timeout
    last = ""
    while time.monotonic() < deadline:
        res = run_clu(
            bin_dir, cfg_dir, ["--endpoint", endpoint, "status"], check=False
        )
        if res.returncode == 0:
            last = res.stdout
            if needle in res.stdout:
                return res.stdout
        else:
            last = res.stderr
        time.sleep(4)
    raise RuntimeError(
        f"timed out waiting for status containing `{needle}`; last:\n{last}"
    )


def main() -> int:
    vms: list[QemuVm] = []
    work = Path(tempfile.mkdtemp(prefix="ucloud-kvm-e2e-"))

    def cleanup(*_args: Any) -> None:
        for vm in vms:
            vm.stop()
        shutil.rmtree(work, ignore_errors=True)

    signal.signal(signal.SIGINT, lambda *a: (cleanup(), sys.exit(130)))
    signal.signal(signal.SIGTERM, lambda *a: (cleanup(), sys.exit(143)))

    try:
        log("building workspace binaries with nice cargo build")
        run_cmd(["nice", "cargo", "build", "--release", "--workspace"], cwd=REPO_ROOT)
        bin_dir = REPO_ROOT / "target" / "release"
        base_img = ensure_base_image()

        key_path = work / "e2e_ed25519"
        run_cmd(
            [
                "ssh-keygen",
                "-t",
                "ed25519",
                "-N",
                "",
                "-f",
                str(key_path),
                "-q",
            ]
        )
        pubkey_path = work / "e2e_ed25519.pub"

        admin_cfg = work / "admin-cfg"
        carol_cfg = work / "carol-cfg"
        init_out = work / "init-out"
        preseed = work / "preseed.toml"
        preseed.write_text(
            'org_name = "e2e"\n'
            'org_domain = "e2e.ucloud"\n'
            'admin_username = "alice"\n'
            "deploy_cert_manager = true\n\n"
            "[node0]\n"
            'hostname = "node1"\n'
            f'endpoint = "{NODE1_LAN_IP}"\n'
            'ssh_user = "ubuntu"\n'
            "keep_breakglass_ssh = true\n"
            'delivery = "cloud-init"\n'
            'host_os = "ubuntu2404-lts"\n\n'
            "[network]\n"
            'wireguard_cidr = "10.90.0.0/16"\n'
            "wireguard_port = 51820\n"
            'pod_cidr = "10.91.0.0/16"\n'
            'service_cidr = "10.92.0.0/16"\n'
            "api_port = 8443\n"
            "expose_external_api = true\n\n"
            "[pki]\n"
            "root_ca_ttl_days = 3650\n"
            "intermediate_ca_ttl_days = 1095\n"
            "user_cert_ttl_days = 7\n"
            "node_cert_ttl_days = 30\n"
            "service_cert_ttl_days = 14\n\n"
            "[maintenance]\n"
            "unattended_upgrades = true\n"
            "auto_reboot = false\n"
            'window_utc = "03:00-05:00"\n'
            "max_concurrent_nodes = 1\n\n"
            "[storage]\n"
            "phase1_local_path = true\n"
            'distributed_block_engine = "longhorn"\n'
            'object_storage_engine = "garage"\n'
            "auto_enable_distributed_min_nodes = 2\n\n"
            "[user_quotas]\n"
            'cpu_requests = "2"\n'
            'cpu_limits = "4"\n'
            'memory_requests = "2Gi"\n'
            'memory_limits = "4Gi"\n'
            "max_pods = 16\n",
            encoding="utf-8",
        )

        # Wave 1: Org Root ceremony + secret-free Stage 1 cloud-init.
        log("running Wave 1 `clu init` (Org Root + secret-free Stage 1 cloud-init)")
        run_clu(
            bin_dir,
            admin_cfg,
            [
                "init",
                "--config",
                str(preseed),
                "--ssh-pubkey",
                str(pubkey_path),
                "--output-dir",
                str(init_out),
                "--passphrase",
                RECOVERY_PASS,
            ],
        )
        stage1_ci = (init_out / "cloud-init.yaml").read_text(encoding="utf-8")
        assert len(stage1_ci) < 2048, f"Stage 1 cloud-init too large: {len(stage1_ci)}"
        assert "ansible-core" in stage1_ci
        assert "PRIVATE KEY" not in stage1_ci
        assert "BEGIN CERTIFICATE" not in stage1_ci
        assert not (init_out / "paper-backup.txt").exists()

        # Boot all 4 VMs simultaneously using the SAME secret-free Stage 1 cloud-init.
        mcast_port = find_free_port()
        node1_ssh = find_free_port()
        node1_api = find_free_port()
        worker1_ssh = find_free_port()
        node2_ssh = find_free_port()
        node2_api = find_free_port()
        node3_ssh = find_free_port()
        node3_api = find_free_port()

        iso1 = make_seed_iso(work, "node1", NODE1_LAN_IP, "10", stage1_ci)
        isow = make_seed_iso(work, "worker-1", WORKER1_LAN_IP, "11", stage1_ci)
        iso2 = make_seed_iso(work, "node2", NODE2_LAN_IP, "12", stage1_ci)
        iso3 = make_seed_iso(work, "node3", NODE3_LAN_IP, "13", stage1_ci)

        vm_node1 = QemuVm(
            "node1", base_img, work, iso1, node1_ssh, node1_api, mcast_port, "10", ram_mb=2560
        )
        vm_worker1 = QemuVm(
            "worker-1", base_img, work, isow, worker1_ssh, None, mcast_port, "11", ram_mb=2048
        )
        vm_node2 = QemuVm(
            "node2", base_img, work, iso2, node2_ssh, node2_api, mcast_port, "12", ram_mb=2560
        )
        vm_node3 = QemuVm(
            "node3", base_img, work, iso3, node3_ssh, node3_api, mcast_port, "13", ram_mb=2560
        )
        vms.extend([vm_node1, vm_worker1, vm_node2, vm_node3])

        wait_for_stage1_ready("node1", node1_ssh, key_path)
        wait_for_stage1_ready("worker-1", worker1_ssh, key_path)
        wait_for_stage1_ready("node2", node2_ssh, key_path)
        wait_for_stage1_ready("node3", node3_ssh, key_path)

        # Wave 2: Stage 2 local-Ansible CSR bootstrap on node1.
        endpoint1 = f"https://127.0.0.1:{node1_api}"
        endpoint2 = f"https://127.0.0.1:{node2_api}"
        endpoint3 = f"https://127.0.0.1:{node3_api}"
        ha_endpoints = f"{endpoint1},{endpoint2},{endpoint3}"

        log("bootstrapping node1 via Stage 2 local-Ansible CSR ceremony")
        run_clu(
            bin_dir,
            admin_cfg,
            [
                "--org",
                "e2e",
                "--endpoint",
                endpoint1,
                "bootstrap",
                "--ssh",
                "ubuntu@127.0.0.1",
                "--ssh-port",
                str(node1_ssh),
                "--ssh-key",
                str(key_path),
                "--node-endpoint",
                NODE1_LAN_IP,
                "--stage-bins",
                str(bin_dir),
                "--passphrase",
                RECOVERY_PASS,
            ],
        )

        ssh_exec(
            node1_ssh,
            key_path,
            "systemctl is-active ucloud-etcd ucloud-ctl k3s clud && "
            "test ! -e /tmp/ucloud-stage",
        )
        nft = ssh_exec(node1_ssh, key_path, "sudo nft list ruleset").stdout
        assert "169.254.169.254" in nft, "IMDS drop rule missing in nftables"

        st = run_clu(bin_dir, admin_cfg, ["--endpoint", endpoint1, "status"])
        log(f"Cluster 0 single-node status:\n{st.stdout}")
        assert "Organization: e2e" in st.stdout
        assert "HA Mode:      single-node" in st.stdout

        # Live cert-manager Certificate issuance against ucloud-ca.
        verify_cert_manager_live_cert(node1_ssh, key_path)

        # Join worker-1 in single-node mode via Stage 2 local Ansible.
        log("joining worker-1 via Stage 2 local Ansible (single-node mode)")
        run_clu_sudo(
            bin_dir,
            admin_cfg,
            endpoint1,
            [
                "node",
                "add",
                "worker-1",
                "--node-endpoint",
                f"{WORKER1_LAN_IP}:51820",
                "--keep-breakglass-ssh",
                "--out-dir",
                str(work / "worker-1-join"),
                "--ssh",
                "ubuntu@127.0.0.1",
                "--ssh-port",
                str(worker1_ssh),
                "--ssh-key",
                str(key_path),
                "--stage-bins",
                str(bin_dir),
            ],
        )
        wait_for_k8s_nodes_ready(
            node1_ssh, key_path, ["node1", "worker-1"], controllers=["node1"]
        )

        time.sleep(7)
        wg1 = ssh_exec(node1_ssh, key_path, "sudo wg show wg0").stdout
        wgw = ssh_exec(worker1_ssh, key_path, "sudo wg show wg0").stdout
        assert "preshared key:" in wg1, f"node1 missing WG PSK:\n{wg1}"
        assert "preshared key:" in wgw, f"worker-1 missing WG PSK:\n{wgw}"

        # Cluster 0 MUST still be single-node; controller add MUST fail.
        st_w = run_clu(bin_dir, admin_cfg, ["--endpoint", endpoint1, "status"])
        assert "HA Mode:      single-node" in st_w.stdout
        blocked = run_clu_sudo(
            bin_dir,
            admin_cfg,
            endpoint1,
            [
                "node",
                "add",
                "node2",
                "--role",
                "controller",
                "--node-endpoint",
                f"{NODE2_LAN_IP}:51820",
                "--ssh",
                "ubuntu@127.0.0.1",
                "--ssh-port",
                str(node2_ssh),
                "--ssh-key",
                str(key_path),
                "--stage-bins",
                str(bin_dir),
                "--passphrase",
                RECOVERY_PASS,
            ],
            check=False,
        )
        assert blocked.returncode != 0, "controller add must fail in single-node"
        assert "clu cluster enable-ha" in blocked.stderr

        # Flip permanent one-way HA switch.
        log("flipping permanent one-way HA switch (`clu sudo -- clu cluster enable-ha`)")
        run_clu_sudo(
            bin_dir,
            admin_cfg,
            endpoint1,
            [
                "cluster",
                "enable-ha",
                "--yes",
                "--passphrase",
                RECOVERY_PASS,
            ],
        )

        # Upgrade 1 -> 2 (node2) and 2 -> 3 (node3).
        for ctrl_name, ctrl_ip, ctrl_ssh in [
            ("node2", NODE2_LAN_IP, node2_ssh),
            ("node3", NODE3_LAN_IP, node3_ssh),
        ]:
            log(f"joining HA controller {ctrl_name} via Stage 2 CSR ceremony")
            run_clu_sudo(
                bin_dir,
                admin_cfg,
                endpoint1,
                [
                    "node",
                    "add",
                    ctrl_name,
                    "--role",
                    "controller",
                    "--node-endpoint",
                    f"{ctrl_ip}:51820",
                    "--ssh",
                    "ubuntu@127.0.0.1",
                    "--ssh-port",
                    str(ctrl_ssh),
                    "--ssh-key",
                    str(key_path),
                    "--stage-bins",
                    str(bin_dir),
                    "--passphrase",
                    RECOVERY_PASS,
                ],
            )
            ssh_exec(
                ctrl_ssh,
                key_path,
                "systemctl is-active ucloud-etcd ucloud-ctl k3s clud",
            )

        # Verify all 3 controllers are voting Raft members in ucloud-etcd.
        etcd_members = ssh_exec(
            node1_ssh,
            key_path,
            "sudo etcdctl --endpoints=https://127.0.0.1:2479 "
            "--cacert=/var/lib/ucloud/ctl/ca.crt "
            "--cert=/var/lib/ucloud/ctl/etcd-client.crt "
            "--key=/var/lib/ucloud/ctl/etcd-client.key member list",
        ).stdout
        log(f"ucloud-etcd 3-node Raft members:\n{etcd_members.strip()}")
        for name in ("node1", "node2", "node3"):
            assert name in etcd_members, f"{name} missing from ucloud-etcd Raft"
        assert "true" not in etcd_members.lower(), (
            f"unexpected unpromoted learner:\n{etcd_members}"
        )

        # Verify all 4 k3s nodes Ready and all 3 controllers hold control-plane,etcd.
        wait_for_k8s_nodes_ready(
            node1_ssh,
            key_path,
            ["node1", "node2", "node3", "worker-1"],
            controllers=["node1", "node2", "node3"],
        )

        st_3 = wait_for_status_contains(
            bin_dir,
            admin_cfg,
            endpoint3,
            "HA Mode:      ha (3/3 controllers ready, quorum healthy)",
        )
        log(f"3-controller HA status (queried from node3):\n{st_3}")
        assert "Nodes:        4/4 ready" in st_3

        # FAILOVER TEST: hard power off primary controller node1!
        log("FAILOVER TEST: powering off primary controller node1!")
        vm_node1.stop()

        # Verify automatic `clu` failover past dead node1 -> node2/node3 AND
        # heartbeat-based liveness drops ready controllers to 2/3!
        st_degraded = wait_for_status_contains(
            bin_dir,
            admin_cfg,
            ha_endpoints,
            "HA Mode:      ha (2/3 controllers ready, quorum healthy)",
            timeout=90.0,
        )
        log(f"Failover status with node1 powered off:\n{st_degraded}")

        nodes_down = run_clu(
            bin_dir, admin_cfg, ["--endpoint", ha_endpoints, "node", "list"]
        ).stdout
        log(f"Node list with node1 powered off:\n{nodes_down.strip()}")
        assert any(
            line.startswith("node1 ") and "offline" in line
            for line in nodes_down.splitlines()
        ), f"expected node1 offline:\n{nodes_down}"

        # Verify live writes succeed on 2/3 quorum while node1 is dead:
        # create carol via failover endpoint, enroll on node3, issue cert on node2!
        log("verifying live writes & multi-CA auth while node1 is powered off")
        carol_invite = work / "carol.invite"
        run_clu_sudo(
            bin_dir,
            admin_cfg,
            ha_endpoints,
            [
                "user",
                "add",
                "carol",
                "--role",
                "developer",
                "--out",
                str(carol_invite),
            ],
        )
        run_clu(
            bin_dir,
            carol_cfg,
            ["--endpoint", endpoint3, "enroll", str(carol_invite)],
        )
        run_clu(
            bin_dir,
            carol_cfg,
            [
                "--endpoint",
                endpoint2,
                "cert",
                "issue",
                "app",
                "--dns",
                "app.carol.svc.e2e.ucloud",
                "--out-dir",
                str(work / "carol-certs"),
            ],
        )
        bad_cert = run_clu(
            bin_dir,
            carol_cfg,
            [
                "--endpoint",
                endpoint2,
                "cert",
                "issue",
                "steal",
                "--dns",
                "steal.alice.svc.e2e.ucloud",
                "--out-dir",
                str(work / "bad-certs"),
            ],
            check=False,
        )
        assert bad_cert.returncode != 0, "cross-namespace cert must fail"

        # Verify k3s API still healthy on node2 while node1 is powered off.
        k8s_failover = ssh_exec(
            node2_ssh, key_path, "sudo k3s kubectl get nodes --no-headers"
        ).stdout
        log(f"k3s nodes from node2 while node1 offline:\n{k8s_failover.strip()}")
        assert "node2" in k8s_failover and "node3" in k8s_failover

        # RECOVERY TEST: power node1 back on and verify clean quorum rejoin!
        log("RECOVERY TEST: powering node1 back on and verifying Raft rejoin")
        vm_node1.start()

        st_recovered = wait_for_status_contains(
            bin_dir,
            admin_cfg,
            endpoint1,
            "HA Mode:      ha (3/3 controllers ready, quorum healthy)",
            timeout=180.0,
        )
        log(f"Recovered node1 status:\n{st_recovered}")

        # Verify carol (created & enrolled on node3 while node1 was powered off)
        # replicated via ucloud-etcd Raft and authenticates directly on node1!
        carol_st = run_clu(
            bin_dir, carol_cfg, ["--endpoint", endpoint1, "status"]
        )
        assert "HA Mode:      ha (3/3 controllers ready, quorum healthy)" in carol_st.stdout
        log("carol (enrolled on node3 while node1 was off) authenticated on recovered node1!")

        log("ALL 4-VM (3-CONTROLLER HA UPGRADE + FAILOVER + RECOVERY) E2E ASSERTIONS PASSED!")
        return 0
    finally:
        cleanup()


if __name__ == "__main__":
    raise SystemExit(main())

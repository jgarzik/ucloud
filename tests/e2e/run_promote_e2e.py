#!/usr/bin/env python3
"""Rootless 3-VM QEMU/KVM zero-SSH HA promotion and failover E2E harness.

Boots three Ubuntu 24.04 LTS VMs (node1, worker-1, worker-2) simultaneously
using the secret-free Stage 1 cloud-init.yaml emitted by `clu init`, then
proves zero-SSH flag-day promotion from single-controller mode to 3-controller
HA mode while TCP 22 stays permanently sealed:

  1. `clu init` + `clu bootstrap` on node1 (single-node mode)
  2. `clu node add worker-1` and `clu node add worker-2` over SSH
  3. Deploy a live workload pod on worker-1
  4. `clu cluster seal` — verify TCP 22 is CLOSED on all 3 VMs
  5. ONE command: `clu sudo --ttl 30m -- clu cluster enable-ha --yes`
     with ZERO SSH flags while TCP 22 stays sealed on all 3 VMs!
  6. Verify TCP 22 is STILL closed on all 3 VMs and `clu status` reports
     `ha (3/3 controllers ready, quorum healthy)` from promoted controllers
  7. FAILOVER: hard power-off `node1`, verify `2/3 controllers ready`,
     live writes (`user add`, `enroll`, `cert issue`, `kubeconfig`) succeed
     on promoted `worker-1` + `worker-2`
  8. RECOVERY: power `node1` back on, verify `3/3 controllers ready` and
     Raft replication of users created during `node1` outage
  9. Final inspection (via temporary unseal): verify 3 voting `ucloud-etcd`
     Raft members (0 learners), 3 `k3s` `control-plane,etcd` Ready nodes,
     and `cert-manager` ACME `Endpoints` containing all 3 controller IPs
 10. Verify that a pod reaches the Kubernetes API of every controller, but
     etcd on none of them

Self-cleaning: tears down QEMU processes and temp directories on exit or
SIGINT/SIGTERM.
"""

from __future__ import annotations

import json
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
WORKER2_LAN_IP = "192.168.77.12"
RECOVERY_PASS = "e2e-recovery-passphrase"
E2E_SUDO_PASS = "e2e-sudo-elevation-passphrase-2026"


def log(msg: str) -> None:
    now = time.strftime("%H:%M:%S")
    print(f"{now} [e2e-promote] {msg}", flush=True)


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
        api_port: int,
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

        hostfwd = (
            f"hostfwd=tcp:127.0.0.1:{ssh_port}-:22,"
            f"hostfwd=tcp:127.0.0.1:{api_port}-:8443"
        )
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
        log(f"starting VM {self.name} (ssh=127.0.0.1:{self.ssh_port}, api=127.0.0.1:{self.api_port})")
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
    timeout: int = 10,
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
            f"ConnectTimeout={timeout}",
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
            check=False,
        )
        if res.returncode == 0:
            log(f"VM {name}: Stage 1 cloud-init complete")
            return
        time.sleep(4)
    raise RuntimeError(f"timed out waiting for Stage 1 cloud-init on {name}")


def wait_for_ssh_sealed(
    vms: list[QemuVm], key_path: Path, timeout: float = 60.0
) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        all_closed = True
        for vm in vms:
            res = ssh_exec(vm.ssh_port, key_path, "true", check=False, timeout=3)
            if res.returncode == 0:
                all_closed = False
                break
        if all_closed:
            log("verified TCP 22 is SEALED on all 3 VMs")
            return
        time.sleep(3)
    raise RuntimeError("SSH port 22 remained open after cluster seal")


def assert_ssh_still_sealed(vms: list[QemuVm], key_path: Path) -> None:
    for vm in vms:
        res = ssh_exec(vm.ssh_port, key_path, "true", check=False, timeout=3)
        assert res.returncode != 0, (
            f"SECURITY REGRESSION: TCP 22 opened on {vm.name} during promotion!"
        )
    log("verified TCP 22 stayed SEALED on all 3 VMs throughout promotion")


def wait_for_ssh_open(
    vm: QemuVm, key_path: Path, timeout: float = 60.0
) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        res = ssh_exec(vm.ssh_port, key_path, "true", check=False, timeout=3)
        if res.returncode == 0:
            return
        time.sleep(3)
    raise RuntimeError(f"timed out waiting for SSH to unseal on {vm.name}")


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
    ttl: str | None = None,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    clu_bin = str(bin_dir / "clu")
    sudo_prefix = ["--endpoint", endpoint, "sudo"]
    if ttl:
        sudo_prefix.extend(["--ttl", ttl])
    return run_clu(
        bin_dir,
        cfg_dir,
        [
            *sudo_prefix,
            "--",
            clu_bin,
            "--endpoint",
            endpoint,
            *sub_args,
        ],
        check=check,
    )


def wait_for_status_contains(
    bin_dir: Path,
    cfg_dir: Path,
    endpoint: str,
    needle: str,
    timeout: float = 120.0,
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


def wait_for_k8s_nodes_ready(
    ssh_port: int,
    key_path: Path,
    expected: list[str],
    controllers: list[str] | None = None,
    timeout: float = 150.0,
) -> None:
    controllers = controllers or []
    deadline = time.monotonic() + timeout
    last_out = ""
    while time.monotonic() < deadline:
        res = ssh_exec(
            ssh_port,
            key_path,
            "sudo k3s kubectl get nodes --no-headers",
            check=False,
        )
        if res.returncode == 0:
            last_out = res.stdout.strip()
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
                log(f"k3s nodes Ready:\n{last_out}")
                return
        time.sleep(4)
    raise RuntimeError(
        f"k3s nodes did not reach Ready/roles ({expected}, ctrl={controllers})\n"
        f"last:\n{last_out}"
    )


def assert_pods_cannot_reach_etcd(ssh_port: int, key_path: Path) -> None:
    """Probes all controllers from a pod on `node1`. A node forwards such
    packets with its own trusted address, so the peers cannot tell."""
    kubectl = "sudo k3s kubectl"
    overrides = json.dumps({"spec": {"nodeName": "node1"}})
    ssh_exec(
        ssh_port,
        key_path,
        f"{kubectl} run etcd-probe --image=busybox:1.36 --restart=Never "
        f"--overrides='{overrides}' --command -- sleep 3600 && "
        f"{kubectl} wait --for=condition=Ready pod/etcd-probe --timeout=180s",
    )

    probe = (
        "for ip in 10.90.0.1 10.90.0.2 10.90.0.3; do "
        "for port in 6443 2379 2380 2479 2480; do "
        "nc -z -w 3 $ip $port >/dev/null 2>&1 && echo $ip:$port; "
        "done; done; true"
    )
    opened = ssh_exec(
        ssh_port,
        key_path,
        f"{kubectl} exec etcd-probe -- sh -c '{probe}'",
    ).stdout.split()
    expected = [f"10.90.0.{host}:6443" for host in (1, 2, 3)]
    assert opened == expected, f"ports open to a pod: {opened}"
    log("verified that pods reach the Kubernetes API but not etcd")


def main() -> int:
    vms: list[QemuVm] = []
    work = Path(tempfile.mkdtemp(prefix="ucloud-promote-e2e-"))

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
        user_cfg = work / "user-cfg"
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

        log("Wave 1: `clu init`")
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

        mcast_port = find_free_port()
        node1_ssh, node1_api = find_free_port(), find_free_port()
        w1_ssh, w1_api = find_free_port(), find_free_port()
        w2_ssh, w2_api = find_free_port(), find_free_port()

        iso1 = make_seed_iso(work, "node1", NODE1_LAN_IP, "10", stage1_ci)
        isow1 = make_seed_iso(work, "worker-1", WORKER1_LAN_IP, "11", stage1_ci)
        isow2 = make_seed_iso(work, "worker-2", WORKER2_LAN_IP, "12", stage1_ci)

        vm_node1 = QemuVm(
            "node1", base_img, work, iso1, node1_ssh, node1_api, mcast_port, "10", ram_mb=2560
        )
        vm_w1 = QemuVm(
            "worker-1", base_img, work, isow1, w1_ssh, w1_api, mcast_port, "11", ram_mb=2560
        )
        vm_w2 = QemuVm(
            "worker-2", base_img, work, isow2, w2_ssh, w2_api, mcast_port, "12", ram_mb=2560
        )
        vms.extend([vm_node1, vm_w1, vm_w2])

        wait_for_stage1_ready("node1", node1_ssh, key_path)
        wait_for_stage1_ready("worker-1", w1_ssh, key_path)
        wait_for_stage1_ready("worker-2", w2_ssh, key_path)

        endpoint1 = f"https://127.0.0.1:{node1_api}"
        endpoint2 = f"https://127.0.0.1:{w1_api}"
        endpoint3 = f"https://127.0.0.1:{w2_api}"
        ha_endpoints = f"{endpoint1},{endpoint2},{endpoint3}"

        log("Wave 2: bootstrapping node1 (single-node mode)")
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

        # Join worker-1 and worker-2 as workers in single-node mode.
        for wname, wip, wssh in [
            ("worker-1", WORKER1_LAN_IP, w1_ssh),
            ("worker-2", WORKER2_LAN_IP, w2_ssh),
        ]:
            log(f"joining {wname} as worker in single-node mode")
            run_clu_sudo(
                bin_dir,
                admin_cfg,
                endpoint1,
                [
                    "node",
                    "add",
                    wname,
                    "--node-endpoint",
                    f"{wip}:51820",
                    "--keep-breakglass-ssh",
                    "--ssh",
                    "ubuntu@127.0.0.1",
                    "--ssh-port",
                    str(wssh),
                    "--ssh-key",
                    str(key_path),
                    "--stage-bins",
                    str(bin_dir),
                ],
            )

        wait_for_k8s_nodes_ready(
            node1_ssh,
            key_path,
            ["node1", "worker-1", "worker-2"],
            controllers=["node1"],
        )
        wait_for_status_contains(bin_dir, admin_cfg, endpoint1, "Nodes:        3/3 ready")

        # Deploy a test workload Deployment so drain/reschedule is exercised.
        log("deploying test workload before sealing & promotion")
        ssh_exec(
            node1_ssh,
            key_path,
            "sudo k3s kubectl create deployment promote-smoke "
            "--image=rancher/mirrored-pause:3.6 --replicas=2 && "
            "sudo k3s kubectl rollout status deployment/promote-smoke --timeout=90s",
        )

        # SEAL TCP 22 cluster-wide BEFORE promoting!
        log("sealing break-glass SSH (TCP 22) cluster-wide BEFORE promotion")
        run_clu_sudo(
            bin_dir,
            admin_cfg,
            endpoint1,
            [
                "cluster",
                "seal",
                "--force",
                "--reason",
                "pre-promotion e2e seal",
            ],
        )
        wait_for_ssh_sealed(vms, key_path)

        # FLAG-DAY ZERO-SSH MIGRATION: ONE COMMAND, ZERO SSH FLAGS!
        log(
            "RUNNING ONE-COMMAND ZERO-SSH HA MIGRATION "
            "(`clu sudo --ttl 30m -- clu cluster enable-ha --yes`)"
        )
        prom = run_clu_sudo(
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
            ttl="30m",
        )
        log(f"clu cluster enable-ha output:\n{prom.stdout}")

        # Verify TCP 22 stayed SEALED on all 3 VMs!
        assert_ssh_still_sealed(vms, key_path)

        # Verify 3/3 HA controllers healthy from promoted worker-2's own API!
        st3 = wait_for_status_contains(
            bin_dir,
            admin_cfg,
            endpoint3,
            "HA Mode:      ha (3/3 controllers ready, quorum healthy)",
            timeout=120.0,
        )
        log(f"3-controller HA status (queried directly from promoted worker-2):\n{st3}")
        assert "Nodes:        3/3 ready" in st3
        assert "SSH Policy:   sealed" in st3

        nl = run_clu(
            bin_dir, admin_cfg, ["--endpoint", endpoint2, "node", "list"]
        ).stdout
        log(f"Node list from promoted worker-1:\n{nl}")
        for host in ("node1", "worker-1", "worker-2"):
            assert any(
                line.startswith(f"{host} ") and "controller" in line
                for line in nl.splitlines()
            ), f"expected {host} to be controller:\n{nl}"

        # FAILOVER TEST: hard power-off node1 while TCP 22 is STILL sealed!
        log("FAILOVER TEST: powering off primary controller node1!")
        vm_node1.stop()

        st_deg = wait_for_status_contains(
            bin_dir,
            admin_cfg,
            ha_endpoints,
            "HA Mode:      ha (2/3 controllers ready, quorum healthy)",
            timeout=90.0,
        )
        log(f"Failover status with node1 powered off:\n{st_deg}")

        # Live write + multi-CA auth + kubeconfig on the 2 promoted workers!
        log("verifying live writes & multi-CA auth on promoted workers while node1 is dead")
        invite = work / "ha-user.invite"
        run_clu_sudo(
            bin_dir,
            admin_cfg,
            ha_endpoints,
            [
                "user",
                "add",
                "ha-user",
                "--role",
                "developer",
                "--out",
                str(invite),
            ],
        )
        run_clu(
            bin_dir,
            user_cfg,
            ["--endpoint", endpoint3, "enroll", str(invite)],
        )
        run_clu(
            bin_dir,
            user_cfg,
            [
                "--endpoint",
                endpoint2,
                "cert",
                "issue",
                "svc",
                "--dns",
                "svc.ha-user.svc.e2e.ucloud",
                "--out-dir",
                str(work / "user-certs"),
            ],
        )
        kc_out = work / "failover.kubeconfig"
        run_clu(
            bin_dir,
            admin_cfg,
            [
                "--endpoint",
                endpoint2,
                "kubeconfig",
                "--no-merge",
                "--out",
                str(kc_out),
            ],
        )
        assert kc_out.exists()

        # RECOVERY TEST: power node1 back on and verify 3/3 Raft rejoin!
        log("RECOVERY TEST: powering node1 back on")
        vm_node1.start()
        st_rec = wait_for_status_contains(
            bin_dir,
            admin_cfg,
            endpoint1,
            "HA Mode:      ha (3/3 controllers ready, quorum healthy)",
            timeout=180.0,
        )
        log(f"Recovered node1 status:\n{st_rec}")
        # Verify ha-user (created while node1 was dead) authenticates on node1!
        u_st = run_clu(bin_dir, user_cfg, ["--endpoint", endpoint1, "status"])
        assert "HA Mode:      ha (3/3 controllers ready, quorum healthy)" in u_st.stdout
        log("ha-user authenticated cleanly on recovered node1!")

        # Final post-mortem check via temporary unseal: inspect etcd Raft, k3s,
        # workload pods, and cert-manager ACME EndpointSlice.
        log("unsealing SSH briefly for final internal Raft/k3s/ACME verification")
        run_clu_sudo(
            bin_dir,
            admin_cfg,
            endpoint1,
            ["cluster", "unseal", "--ttl", "15m", "--reason", "e2e final inspect"],
        )
        wait_for_ssh_open(vm_node1, key_path)

        etcd_members = ssh_exec(
            node1_ssh,
            key_path,
            "sudo etcdctl --endpoints=https://127.0.0.1:2479 "
            "--cacert=/var/lib/ucloud/ctl/ca.crt "
            "--cert=/var/lib/ucloud/ctl/etcd-client.crt "
            "--key=/var/lib/ucloud/ctl/etcd-client.key member list",
        ).stdout
        log(f"ucloud-etcd 3-node Raft members:\n{etcd_members.strip()}")
        for host in ("node1", "worker-1", "worker-2"):
            assert host in etcd_members, f"{host} missing from ucloud-etcd Raft"
        assert "true" not in etcd_members.lower(), (
            f"unexpected unpromoted learner:\n{etcd_members}"
        )

        wait_for_k8s_nodes_ready(
            node1_ssh,
            key_path,
            ["node1", "worker-1", "worker-2"],
            controllers=["node1", "worker-1", "worker-2"],
        )

        acme_eps = ssh_exec(
            node1_ssh,
            key_path,
            "sudo k3s kubectl -n cert-manager get endpointslice ucloud-ctl-acme "
            "-o jsonpath='{.endpoints[*].addresses[*]}'",
        ).stdout
        log(f"cert-manager ACME EndpointSlice addresses: {acme_eps.strip()}")
        for ip in ("10.90.0.1", "10.90.0.2", "10.90.0.3"):
            assert ip in acme_eps, (
                f"missing controller {ip} in ACME EndpointSlice"
            )

        assert_pods_cannot_reach_etcd(node1_ssh, key_path)

        smoke_pods = ssh_exec(
            node1_ssh,
            key_path,
            "sudo k3s kubectl rollout status deployment/promote-smoke --timeout=60s && "
            "sudo k3s kubectl get pods -l app=promote-smoke -o wide",
        ).stdout
        log(f"test workload status after HA migration + failover:\n{smoke_pods.strip()}")

        log("ALL 3-VM ZERO-SSH HA PROMOTION + SEALED FAILOVER + RECOVERY ASSERTIONS PASSED!")
        return 0
    finally:
        cleanup()


if __name__ == "__main__":
    raise SystemExit(main())

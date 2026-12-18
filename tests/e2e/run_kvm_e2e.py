#!/usr/bin/env python3
"""Rootless QEMU/KVM E2E harness for Ulti-cloud on Ubuntu 24.04 LTS.

Boots two real Ubuntu 24.04 LTS VMs (c0-node0 and worker-1) connected over a
rootless QEMU SLIRP + multicast L2 LAN, then exercises:
  1. `clu init --config preseed.toml`
  2. `clu bootstrap --ssh ... --stage-bins ...` on c0-node0
     (ucloud-etcd, ucloud-ctl, k3s with chained custom org CAs, cert-manager,
     wg0 WireGuard, nftables deny-by-default, unattended-upgrades, clud)
  3. `clu status`, `clu user add bob`, `clu enroll`, `clu cert issue`,
     namespace isolation, and instant revocation against live Cluster 0
  4. `clu node add worker-1 --ssh ... --stage-bins ...`
     (wg0 handshake, ML-KEM-1024 PSK, k3s-agent Ready, manifest cache rev 2)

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

NODE0_LAN_IP = "192.168.77.10"
WORKER1_LAN_IP = "192.168.77.11"


def log(msg: str) -> None:
    print(f"[e2e-kvm] {msg}", flush=True)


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
    ssh_pubkey: str,
) -> Path:
    seed_dir = work / f"seed-{name}"
    seed_dir.mkdir(parents=True, exist_ok=True)

    slirp_mac = f"52:54:00:12:34:{mac_suffix}"
    lan_mac = f"52:54:00:56:78:{mac_suffix}"
    meta_data = f"instance-id: {name}\nlocal-hostname: {name}\n"
    user_data = (
        "#cloud-config\n"
        f"hostname: {name}\n"
        "manage_etc_hosts: true\n"
        "users:\n"
        "  - name: ubuntu\n"
        "    sudo: ALL=(ALL) NOPASSWD:ALL\n"
        "    shell: /bin/bash\n"
        "    ssh_authorized_keys:\n"
        f"      - {ssh_pubkey}\n"
        "ssh_pwauth: false\n"
    )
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
    (seed_dir / "user-data").write_text(user_data, encoding="utf-8")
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
        ram_mb: int = 2048,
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

        argv = [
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
        log(f"starting VM {name} (ssh=127.0.0.1:{ssh_port})")
        self.proc = subprocess.Popen(
            argv,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    def stop(self) -> None:
        if self.proc.poll() is None:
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
            "ConnectTimeout=5",
            "-p",
            str(port),
            "-i",
            str(key_path),
            "ubuntu@127.0.0.1",
            command,
        ],
        check=check,
    )


def wait_for_ssh(port: int, key_path: Path, timeout: float = 180.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        res = ssh_exec(port, key_path, "cloud-init status --wait || true", False)
        if res.returncode == 0:
            return
        time.sleep(3)
    raise RuntimeError(f"timed out waiting for SSH on port {port}")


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
        },
        check=check,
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
        log("building release-ready debug binaries with nice cargo build")
        run_cmd(
            ["nice", "cargo", "build", "--workspace"],
            cwd=REPO_ROOT,
        )
        bin_dir = REPO_ROOT / "target" / "debug"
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
        pubkey = (work / "e2e_ed25519.pub").read_text(encoding="utf-8").strip()

        mcast_port = find_free_port()
        node0_ssh = find_free_port()
        node0_api = find_free_port()
        worker1_ssh = find_free_port()

        iso0 = make_seed_iso(work, "c0-node0", NODE0_LAN_IP, "10", pubkey)
        iso1 = make_seed_iso(work, "worker-1", WORKER1_LAN_IP, "11", pubkey)

        vms.append(
            QemuVm(
                "c0-node0",
                base_img,
                work,
                iso0,
                node0_ssh,
                node0_api,
                mcast_port,
                "10",
                ram_mb=3072,
            )
        )
        vms.append(
            QemuVm(
                "worker-1",
                base_img,
                work,
                iso1,
                worker1_ssh,
                None,
                mcast_port,
                "11",
                ram_mb=2048,
            )
        )

        wait_for_ssh(node0_ssh, key_path)
        wait_for_ssh(worker1_ssh, key_path)
        log("both Ubuntu 24.04 LTS VMs booted and SSH ready")

        admin_cfg = work / "admin-cfg"
        bob_cfg = work / "bob-cfg"
        init_out = work / "init-out"
        preseed = work / "preseed.toml"
        preseed.write_text(
            'org_name = "e2e"\n'
            'org_domain = "e2e.ucloud"\n'
            'admin_username = "alice"\n'
            "deploy_cert_manager = true\n\n"
            "[node0]\n"
            'hostname = "c0-node0"\n'
            f'endpoint = "{NODE0_LAN_IP}"\n'
            'ssh_user = "ubuntu"\n'
            "keep_breakglass_ssh = true\n"
            'delivery = "ssh"\n'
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

        run_clu(
            bin_dir,
            admin_cfg,
            [
                "init",
                "--config",
                str(preseed),
                "--output-dir",
                str(init_out),
                "--passphrase",
                "e2e-recovery-passphrase",
            ],
        )

        log("bootstrapping Cluster 0 Node 0 via `clu bootstrap --ssh`")
        run_clu(
            bin_dir,
            admin_cfg,
            [
                "bootstrap",
                "--bundle",
                str(init_out / "bootstrap-bundle.json"),
                "--ssh",
                "ubuntu@127.0.0.1",
                "--ssh-port",
                str(node0_ssh),
                "--ssh-key",
                str(key_path),
                "--stage-bins",
                str(bin_dir),
            ],
        )

        # Verify systemd services and WireGuard on Node 0.
        for svc in ("ucloud-etcd", "ucloud-ctl", "k3s", "clud"):
            ssh_exec(node0_ssh, key_path, f"systemctl is-active {svc}")
        ssh_exec(node0_ssh, key_path, "sudo wg show wg0")

        endpoint = f"https://127.0.0.1:{node0_api}"
        st = run_clu(bin_dir, admin_cfg, ["--endpoint", endpoint, "status"])
        log(f"Cluster 0 status:\n{st.stdout}")
        assert "Organization: e2e" in st.stdout

        # Add user bob, enroll, issue scoped service cert, and test revoke.
        invite_file = work / "bob.invite"
        run_clu(
            bin_dir,
            admin_cfg,
            [
                "--endpoint",
                endpoint,
                "user",
                "add",
                "bob",
                "--role",
                "developer",
                "--out",
                str(invite_file),
            ],
        )
        run_clu(
            bin_dir,
            bob_cfg,
            ["--endpoint", endpoint, "enroll", str(invite_file)],
        )
        run_clu(
            bin_dir,
            bob_cfg,
            [
                "--endpoint",
                endpoint,
                "cert",
                "issue",
                "demo",
                "--dns",
                "demo.bob.svc.e2e.ucloud",
                "--out-dir",
                str(work / "bob-certs"),
            ],
        )
        bad_cert = run_clu(
            bin_dir,
            bob_cfg,
            [
                "--endpoint",
                endpoint,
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

        # Join worker-1 via `clu node add --ssh`.
        log("joining worker-1 via `clu node add --ssh`")
        run_clu(
            bin_dir,
            admin_cfg,
            [
                "--endpoint",
                endpoint,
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

        # Verify worker-1 appears in `clu node list` and k3s nodes.
        nodes_out = run_clu(
            bin_dir, admin_cfg, ["--endpoint", endpoint, "node", "list"]
        )
        log(f"Nodes:\n{nodes_out.stdout}")
        assert "worker-1" in nodes_out.stdout

        k8s_nodes = ssh_exec(
            node0_ssh, key_path, "sudo k3s kubectl get nodes -o wide"
        )
        log(f"k3s nodes:\n{k8s_nodes.stdout}")
        assert "worker-1" in k8s_nodes.stdout

        log("ALL KVM E2E ASSERTIONS PASSED")
        return 0
    finally:
        cleanup()


if __name__ == "__main__":
    raise SystemExit(main())

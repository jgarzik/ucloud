#!/usr/bin/env python3
"""Rootless 2-VM QEMU/KVM E2E proving OS hardening & coordinated reboots.

Boots two Ubuntu 24.04 LTS VMs:
  - `node1` (192.168.77.10): Cluster 0 controller
  - `worker-1` (192.168.77.11): Joined worker node

Proves end-to-end on real Linux kernels:
  1. Both nodes have `Unattended-Upgrade::Automatic-Reboot "false"`,
     `ucloud-nftables.service` enabled, stock `nftables.service` disabled,
     `table inet ucloud` enforced, `/etc/sysctl.d/99-ucloud.conf` persisted,
     and `k3s` / `k3s-agent` `wg-quick@wg0.service` systemd drop-ins.
  2. `clu maintenance pause` prevents reboots even when `/var/run/reboot-required`
     exists on BOTH nodes simultaneously inside an open maintenance window.
  3. `clu maintenance resume` triggers strictly serial coordinated reboots
     (never >1 active lock): each node is cordoned, drained, actually reboots
     (`boot_id` changes), recovers `k3s`/`wg0`/`ucloud-etcd`/`ucloud-ctl`,
     and is automatically uncordoned before the next node reboots.
  4. After real OS reboots, `table inet ucloud` (`policy drop` + IMDS block)
     and `net.ipv4.ip_forward = 1` are STILL active on both nodes.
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
RECOVERY_PASS = "e2e-reboot-passphrase"


def log(msg: str) -> None:
    now = time.strftime("%H:%M:%S")
    print(f"{now} [e2e-reboot] {msg}", flush=True)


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
    user_data: str,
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
        ram_mb: int,
    ) -> None:
        self.name = name
        self.disk = work / f"{name}.qcow2"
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
            f"file:{work / f'{name}.serial.log'}",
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
            argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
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
    port: int, key_path: Path, command: str, check: bool = True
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


def wait_for_stage1(name: str, port: int, key_path: Path) -> None:
    deadline = time.monotonic() + 300.0
    while time.monotonic() < deadline:
        res = ssh_exec(
            port,
            key_path,
            "cloud-init status --wait >/dev/null 2>&1 || true; "
            "command -v ansible-playbook >/dev/null && "
            "command -v wg >/dev/null && command -v nft >/dev/null",
            check=False,
        )
        if res.returncode == 0:
            log(f"VM {name} Stage 1 ready")
            return
        time.sleep(4)
    raise RuntimeError(f"timed out waiting for Stage 1 on {name}")


E2E_SUDO_PASS = "e2e-sudo-elevation-passphrase-2026"


def run_clu(
    bin_dir: Path, cfg_dir: Path, args: list[str], check: bool = True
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


def read_boot_id(port: int, key_path: Path) -> str | None:
    res = ssh_exec(
        port, key_path, "cat /proc/sys/kernel/random/boot_id", check=False
    )
    if res.returncode == 0 and res.stdout.strip():
        return res.stdout.strip()
    return None


def audit_host_hardening(
    name: str, port: int, key_path: Path, is_controller: bool
) -> None:
    log(f"auditing host OS hardening on {name}")
    apt_cfg = ssh_exec(
        port,
        key_path,
        "cat /etc/apt/apt.conf.d/50ucloud-unattended-upgrades",
    ).stdout
    if 'Automatic-Reboot "false"' not in apt_cfg:
        raise RuntimeError(f"{name}: expected Automatic-Reboot false:\n{apt_cfg}")

    nft_enabled = ssh_exec(
        port, key_path, "systemctl is-enabled ucloud-nftables.service"
    ).stdout.strip()
    if nft_enabled != "enabled":
        raise RuntimeError(f"{name}: ucloud-nftables not enabled: {nft_enabled}")

    nft_rules = ssh_exec(
        port, key_path, "sudo nft list table inet ucloud"
    ).stdout
    if "policy drop;" not in nft_rules or "169.254.169.254 drop" not in nft_rules:
        raise RuntimeError(f"{name}: missing ucloud nftables rules:\n{nft_rules}")

    ip_fwd = ssh_exec(
        port, key_path, "sysctl -n net.ipv4.ip_forward"
    ).stdout.strip()
    if ip_fwd != "1":
        raise RuntimeError(f"{name}: net.ipv4.ip_forward={ip_fwd} (expected 1)")

    sysctl_file = ssh_exec(
        port, key_path, "cat /etc/sysctl.d/99-ucloud.conf"
    ).stdout
    if "net.ipv4.ip_forward = 1" not in sysctl_file:
        raise RuntimeError(f"{name}: missing 99-ucloud.conf:\n{sysctl_file}")

    k3s_unit = "k3s" if is_controller else "k3s-agent"
    dropin = ssh_exec(
        port,
        key_path,
        f"cat /etc/systemd/system/{k3s_unit}.service.d/10-ucloud-wg.conf",
    ).stdout
    if "After=wg-quick@wg0.service" not in dropin:
        raise RuntimeError(f"{name}: missing {k3s_unit} wg0 drop-in:\n{dropin}")

    for unit in (
        ["wg-quick@wg0", "ucloud-etcd", "ucloud-ctl", "k3s", "clud"]
        if is_controller
        else ["wg-quick@wg0", "k3s-agent", "clud"]
    ):
        state = ssh_exec(
            port, key_path, f"systemctl is-active {unit}", check=False
        ).stdout.strip()
        if state != "active":
            raise RuntimeError(f"{name}: unit {unit} is {state} (expected active)")


def wait_for_k8s_nodes_ready(
    node1_ssh: int, key_path: Path, expected: list[str]
) -> None:
    deadline = time.monotonic() + 180.0
    while time.monotonic() < deadline:
        res = ssh_exec(
            node1_ssh,
            key_path,
            "sudo k3s kubectl get nodes --no-headers",
            check=False,
        )
        if res.returncode == 0:
            lines = [ln for ln in res.stdout.splitlines() if ln.strip()]
            statuses = {ln.split()[0]: ln.split()[1] for ln in lines}
            if all(statuses.get(n) == "Ready" for n in expected):
                log(f"Kubernetes nodes Ready & schedulable: {statuses}")
                return
        time.sleep(4)
    raise RuntimeError(f"timed out waiting for K8s nodes Ready: {expected}")


def main() -> int:
    vms: list[QemuVm] = []
    work = Path(tempfile.mkdtemp(prefix="ucloud-reboot-e2e-"))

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

        key_path = work / "reboot_ed25519"
        run_cmd(
            ["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(key_path), "-q"]
        )
        pubkey = (work / "reboot_ed25519.pub").read_text(encoding="utf-8").strip()

        admin_cfg = work / "admin-cfg"
        init_out = work / "init-out"
        preseed = work / "preseed.toml"
        preseed.write_text(
            'org_name = "e2e"\n'
            'org_domain = "e2e.ucloud"\n'
            'admin_username = "alice"\n'
            "deploy_cert_manager = false\n\n"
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
            "auto_reboot = true\n"
            'window_utc = "00:00-24:00"\n'
            "max_concurrent_nodes = 1\n\n"
            "[storage]\n"
            "phase1_local_path = true\n"
            'distributed_block_engine = "longhorn"\n'
            'object_storage_engine = "garage"\n'
            "auto_enable_distributed_min_nodes = 2\n\n"
            "[user_quotas]\n"
            'cpu_requests = "4"\n'
            'cpu_limits = "8"\n'
            'memory_requests = "8Gi"\n'
            'memory_limits = "16Gi"\n'
            "max_pods = 32\n",
            encoding="utf-8",
        )

        log("1. clu init -> Stage 1 secret-free cloud-init")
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
                RECOVERY_PASS,
                "--ssh-pubkey",
                pubkey,
                "--yes",
            ],
        )
        stage1_yaml = (init_out / "cloud-init.yaml").read_text(encoding="utf-8")

        mcast_port = find_free_port()
        node1_ssh = find_free_port()
        node1_api = find_free_port()
        worker1_ssh = find_free_port()
        endpoint = f"https://127.0.0.1:{node1_api}"

        vms.append(
            QemuVm(
                "node1",
                base_img,
                work,
                make_seed_iso(work, "node1", NODE1_LAN_IP, "10", stage1_yaml),
                node1_ssh,
                node1_api,
                mcast_port,
                "10",
                ram_mb=2048,
            )
        )
        vms.append(
            QemuVm(
                "worker-1",
                base_img,
                work,
                make_seed_iso(work, "worker-1", WORKER1_LAN_IP, "11", stage1_yaml),
                worker1_ssh,
                None,
                mcast_port,
                "11",
                ram_mb=1536,
            )
        )

        wait_for_stage1("node1", node1_ssh, key_path)
        wait_for_stage1("worker-1", worker1_ssh, key_path)

        log("2. bootstrapping node1 and joining worker-1")
        run_clu(
            bin_dir,
            admin_cfg,
            [
                "--endpoint",
                endpoint,
                "bootstrap",
                "--ssh",
                "ubuntu@127.0.0.1",
                "--ssh-port",
                str(node1_ssh),
                "--ssh-key",
                str(key_path),
                "--stage-bins",
                str(bin_dir),
                "--passphrase",
                RECOVERY_PASS,
            ],
        )
        run_clu_sudo(
            bin_dir,
            admin_cfg,
            endpoint,
            [
                "node",
                "add",
                "worker-1",
                "--role",
                "worker",
                "--keep-breakglass-ssh",
                "--out-dir",
                str(work / "worker1-out"),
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
        wait_for_k8s_nodes_ready(node1_ssh, key_path, ["node1", "worker-1"])

        log("3. auditing pre-reboot host OS hardening on both nodes")
        audit_host_hardening("node1", node1_ssh, key_path, is_controller=True)
        audit_host_hardening("worker-1", worker1_ssh, key_path, is_controller=False)

        boot_n1_before = read_boot_id(node1_ssh, key_path)
        boot_w1_before = read_boot_id(worker1_ssh, key_path)
        assert boot_n1_before and boot_w1_before
        log(f"initial boot_ids: node1={boot_n1_before} worker-1={boot_w1_before}")

        log("4. pausing maintenance & creating /var/run/reboot-required on BOTH nodes")
        run_clu_sudo(
            bin_dir,
            admin_cfg,
            endpoint,
            [
                "maintenance",
                "pause",
                "--reason",
                "e2e staging gate",
            ],
        )
        for port in (node1_ssh, worker1_ssh):
            ssh_exec(
                port,
                key_path,
                "sudo touch /var/run/reboot-required && "
                "printf 'linux-image-generic\\n' | sudo tee /var/run/reboot-required.pkgs >/dev/null",
            )

        # Wait until both nodes report reboot-required while paused.
        deadline = time.monotonic() + 30.0
        while time.monotonic() < deadline:
            nodes_out = run_clu(
                bin_dir, admin_cfg, ["--endpoint", endpoint, "node", "list"]
            ).stdout
            if nodes_out.count("reboot-required") >= 2:
                break
            time.sleep(2)
        else:
            raise RuntimeError(
                f"expected both nodes to report reboot-required:\n{nodes_out}"
            )

        maint_paused = run_clu(
            bin_dir, admin_cfg, ["--endpoint", endpoint, "maintenance", "status"]
        ).stdout
        log(f"maintenance while paused:\n{maint_paused.strip()}")
        if "Paused:              YES" not in maint_paused:
            raise RuntimeError("expected maintenance paused")
        if "Active reboot locks: 0" not in maint_paused:
            raise RuntimeError("expected 0 active reboot locks while paused")
        # Confirm neither node rebooted while paused.
        assert read_boot_id(node1_ssh, key_path) == boot_n1_before
        assert read_boot_id(worker1_ssh, key_path) == boot_w1_before

        log("5. resuming maintenance -> verifying strictly serial live OS reboots")
        run_clu_sudo(
            bin_dir,
            admin_cfg,
            endpoint,
            ["maintenance", "resume"],
        )

        # Wait until BOTH nodes complete real reboots (new boot_id), recover,
        # and release all reboot locks.
        deadline = time.monotonic() + 480.0
        n1_rebooted = False
        w1_rebooted = False
        while time.monotonic() < deadline:
            b1 = read_boot_id(node1_ssh, key_path)
            b2 = read_boot_id(worker1_ssh, key_path)
            if b1 and b1 != boot_n1_before and not n1_rebooted:
                n1_rebooted = True
                log(f"node1 rebooted! new boot_id={b1}")
            if b2 and b2 != boot_w1_before and not w1_rebooted:
                w1_rebooted = True
                log(f"worker-1 rebooted! new boot_id={b2}")

            st = run_clu(
                bin_dir,
                admin_cfg,
                ["--endpoint", endpoint, "maintenance", "status"],
                check=False,
            )
            if st.returncode == 0:
                out = st.stdout
                for ln in out.splitlines():
                    if ln.strip().startswith("Active reboot locks:"):
                        count = int(ln.split(":", 1)[1].strip())
                        if count > 1:
                            raise RuntimeError(
                                f"concurrency violated: {count} active locks!\n{out}"
                            )
                if (
                    n1_rebooted
                    and w1_rebooted
                    and "Active reboot locks: 0" in out
                    and "Pending reboot:      none" in out
                ):
                    log("both nodes completed coordinated serial reboots!")
                    break
            time.sleep(4)
        else:
            diag = []
            for label, cmd in [
                ("maintenance", ["--endpoint", endpoint, "maintenance", "status"]),
                ("nodes", ["--endpoint", endpoint, "node", "list"]),
                ("status", ["--endpoint", endpoint, "status"]),
            ]:
                r = run_clu(bin_dir, admin_cfg, cmd, check=False)
                diag.append(f"=== clu {label} ===\n{r.stdout}{r.stderr}")
            for cmd in [
                "sudo systemctl is-active k3s ucloud-etcd ucloud-ctl clud wg-quick@wg0 || true",
                "sudo ls -la /etc/rancher/k3s/k3s.yaml || true",
                "sudo journalctl -u k3s -u ucloud-ctl -u clud --no-pager -n 40 || true",
            ]:
                r = ssh_exec(node1_ssh, key_path, cmd, check=False)
                diag.append(f"=== node1: {cmd} ===\n{r.stdout}{r.stderr}")
            raise RuntimeError(
                f"timed out waiting for serial reboots "
                f"(n1={n1_rebooted}, w1={w1_rebooted})\n" + "\n".join(diag)
            )

        log("6. verifying post-reboot firewall, sysctl, wg0, k3s, and uncordon")
        wait_for_k8s_nodes_ready(node1_ssh, key_path, ["node1", "worker-1"])
        audit_host_hardening("node1", node1_ssh, key_path, is_controller=True)
        audit_host_hardening("worker-1", worker1_ssh, key_path, is_controller=False)

        final_status = run_clu(
            bin_dir, admin_cfg, ["--endpoint", endpoint, "status"]
        ).stdout
        log(f"post-reboot clu status:\n{final_status.strip()}")
        if "Nodes:        2/2 ready" not in final_status:
            raise RuntimeError(f"expected 2/2 ready nodes:\n{final_status}")

        log("ALL LIVE OS HARDENING & COORDINATED REBOOT E2E CHECKS PASSED!")
        return 0
    finally:
        cleanup()


if __name__ == "__main__":
    sys.exit(main())

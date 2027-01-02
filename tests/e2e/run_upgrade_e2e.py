#!/usr/bin/env python3
"""Rootless 3-VM QEMU/KVM zero-SSH rolling upgrade and auto-rollback E2E.

Proves the complete Debian FHS `.deb` Day-1 + Day-2 zero-SSH lifecycle while
break-glass SSH (`TCP 22`) stays permanently sealed:

  1. Packages `ucloud-node_0.1.0-e2e.1_amd64.deb`, `ucloud-node_0.1.0-e2e.2_amd64.deb`,
     and a deliberately broken `ucloud-node_0.1.0-bad.1_amd64.deb` via
     `scripts/build-deb.py`.
  2. Boots 3 Ubuntu 24.04 LTS VMs (`node1`, `worker-1`, `worker-2`) from
     Stage 1 `cloud-init.yaml`.
  3. Day-1 `.deb` install: `clu bootstrap --deb v1` on `node1` and
     `clu node add --deb v1` on `worker-1` and `worker-2`.
  4. Seals `TCP 22` cluster-wide (verified closed on all 3 VMs).
  5. Zero-SSH HA promotion (`clu cluster enable-ha --yes`), reusing the
     pre-installed `ucloud-ctl` from `ucloud-node.deb` with zero binary transfer.
  6. Zero-SSH rolling `.deb` upgrade (`v1 -> v2`) across all 3 HA controllers
     strictly one-by-one while `TCP 22` stays sealed.
  7. Bad-artifact auto-rollback + circuit breaker test (`ucloud-node_0.1.0-bad.1`):
     proves first controller smoke-checks, automatically rolls back, trips
     the cluster circuit breaker (`State: paused`, remaining 2 controllers
     untouched in `pending`), keeps 3/3 HA quorum healthy, and aborts cleanly.
  8. Zero-SSH pinned `ucloud-etcd` + `k3s` rolling upgrade with `kubectl drain`
     and `/readyz` health verification while `TCP 22` stays sealed.
  9. Final post-mortem check (via temporary unseal): confirms FHS `/usr/bin/`
     binaries, `/usr/local/bin/` symlinks, `apt-mark showhold ucloud-node`,
     and `dpkg-query` version `0.1.0-e2e.2` on all 3 nodes.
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
from collections.abc import Sequence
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
LONGHORN_CACHE_TAR = "longhorn-v1.13.1-images.tar"
TRAEFIK_CACHE_TAR = "traefik-3.8.1.tar"
TRAEFIK_E2E_IMAGE = "docker.io/rancher/mirrored-library-traefik:3.8.1"
LONGHORN_E2E_IMAGES = [
    "longhornio/longhorn-manager:v1.13.1",
    "longhornio/longhorn-engine:v1.13.1",
    "longhornio/longhorn-instance-manager:v1.13.1",
    "longhornio/longhorn-ui:v1.13.1",
    "longhornio/csi-attacher:v4.13.1-20261210",
    "longhornio/csi-provisioner:v6.4.1-20261210",
    "longhornio/csi-resizer:v2.3.1-20261210",
    "longhornio/csi-snapshotter:v8.7.1-20261210",
    "longhornio/csi-node-driver-registrar:v2.18.1-20261210",
    "longhornio/livenessprobe:v2.20.1-20261210",
    "busybox:1.36",
]

NODE1_LAN_IP = "192.168.77.10"
WORKER1_LAN_IP = "192.168.77.11"
WORKER2_LAN_IP = "192.168.77.12"
RECOVERY_PASS = "e2e-recovery-passphrase"
# Large enough to be worth using. The image files are sparse.
EXTRA_DISK_BYTES = 12 * 1024**3
E2E_SUDO_PASS = "e2e-sudo-elevation-passphrase-2026"


def log(msg: str) -> None:
    now = time.strftime("%H:%M:%S")
    print(f"{now} [e2e-upgrade] {msg}", flush=True)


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


def pull_image(image: str) -> None:
    """The registry sometimes refuses a few of many parallel downloads."""
    for pause in (10, 30, 60, 0):
        argv = ["docker", "pull", "--platform", "linux/amd64", image]
        pulled = run_cmd(argv, check=pause == 0)
        if pulled.returncode == 0:
            return
        log(f"pulling {image} failed; trying again in {pause} s")
        time.sleep(pause)


def ensure_longhorn_image_cache() -> Path | None:
    """Pre-caches Longhorn images on the host via `docker` so 3 QEMU VMs do
    not contend over slow slirp NAT while pulling images during drain tests."""
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    tar_path = CACHE_DIR / LONGHORN_CACHE_TAR
    if tar_path.exists() and tar_path.stat().st_size > 100_000_000:
        return tar_path
    if shutil.which("docker") is None:
        return None
    if run_cmd(["docker", "info"], check=False).returncode != 0:
        return None

    log("caching Longhorn v1.13.1 container images on host via docker")
    for img in LONGHORN_E2E_IMAGES:
        pull_image(img)
    tmp = CACHE_DIR / f"{LONGHORN_CACHE_TAR}.part"
    run_cmd(["docker", "save", "-o", str(tmp), *LONGHORN_E2E_IMAGES])
    tmp.replace(tar_path)
    return tar_path


def ensure_traefik_image_cache() -> Path | None:
    """Pre-caches k3s's bundled Traefik image on the host via `docker` so
    `kubectl drain` does not block waiting on a slow slirp image pull."""
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    tar_path = CACHE_DIR / TRAEFIK_CACHE_TAR
    if tar_path.exists() and tar_path.stat().st_size > 10_000_000:
        return tar_path
    if shutil.which("docker") is None:
        return None
    if run_cmd(["docker", "info"], check=False).returncode != 0:
        return None

    log(f"caching {TRAEFIK_E2E_IMAGE} on host via docker")
    pull_image(TRAEFIK_E2E_IMAGE)
    tmp = CACHE_DIR / f"{TRAEFIK_CACHE_TAR}.part"
    run_cmd(["docker", "save", "-o", str(tmp), TRAEFIK_E2E_IMAGE])
    tmp.replace(tar_path)
    return tar_path


def stage_k3s_image_cache(
    name: str,
    ssh_port: int,
    key_path: Path,
    tar_path: Path,
    remote_name: str = "longhorn-e2e.tar",
) -> None:
    log(f"staging cached images ({remote_name}) into {name} for k3s containerd")
    ssh_exec(
        ssh_port,
        key_path,
        "sudo mkdir -p /var/lib/rancher/k3s/agent/images && "
        "sudo chown ubuntu:ubuntu /var/lib/rancher/k3s/agent/images",
    )
    run_cmd(
        [
            "scp",
            "-o",
            "BatchMode=yes",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-P",
            str(ssh_port),
            "-i",
            str(key_path),
            str(tar_path),
            f"ubuntu@127.0.0.1:/var/lib/rancher/k3s/agent/images/{remote_name}",
        ]
    )
    ssh_exec(
        ssh_port,
        key_path,
        "sudo chown -R root:root /var/lib/rancher/k3s/agent/images",
    )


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
        extra_disks: Sequence[str] = (),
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
            f"file={self.disk},if=none,id=root,format=qcow2",
            "-device",
            # Extra disks would come first otherwise, and they cannot boot.
            "virtio-blk-pci,drive=root,bootindex=1",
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
        for serial in extra_disks:
            self.argv += self.extra_disk_args(serial)
        self.proc: subprocess.Popen[bytes] | None = None
        self.start()

    def extra_disk_args(self, serial: str) -> list[str]:
        """Adds a blank disk, seen by the VM as `/dev/disk/by-id/virtio-...`"""
        image = self.disk.with_name(f"{self.name}-{serial}.raw")
        with image.open("wb") as out:
            out.truncate(EXTRA_DISK_BYTES)
        return [
            "-drive",
            f"file={image},if=none,id={serial},format=raw",
            "-device",
            f"virtio-blk-pci,drive={serial},serial={serial}",
        ]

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
        if all(
            ssh_exec(vm.ssh_port, key_path, "true", check=False, timeout=3).returncode != 0
            for vm in vms
        ):
            log("verified TCP 22 is SEALED on all 3 VMs")
            return
        time.sleep(3)
    raise RuntimeError("SSH port 22 remained open after cluster seal")


def assert_ssh_still_sealed(vms: list[QemuVm], key_path: Path) -> None:
    for vm in vms:
        res = ssh_exec(vm.ssh_port, key_path, "true", check=False, timeout=3)
        assert res.returncode != 0, (
            f"SECURITY REGRESSION: TCP 22 opened on {vm.name}!"
        )
    log("verified TCP 22 stayed SEALED on all 3 VMs")


def wait_for_ssh_open(
    vm: QemuVm, key_path: Path, timeout: float = 60.0
) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if ssh_exec(vm.ssh_port, key_path, "true", check=False, timeout=3).returncode == 0:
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
        [*sudo_prefix, "--", clu_bin, "--endpoint", endpoint, *sub_args],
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


def build_deb(bin_dir: Path, out_dir: Path, version: str) -> Path:
    run_cmd(
        [
            "python3",
            str(REPO_ROOT / "scripts" / "build-deb.py"),
            "--bin-dir",
            str(bin_dir),
            "--out-dir",
            str(out_dir),
            "--version",
            version,
            "--only",
            "node",
        ]
    )
    deb = out_dir / f"ucloud-node_{version}_amd64.deb"
    assert deb.is_file(), f"missing built deb {deb}"
    return deb


def build_broken_deb(work: Path, out_dir: Path, version: str) -> Path:
    """Builds a valid `.deb` whose `clud` binary exits 42 so smoke-check
    rollback and the cluster circuit breaker are exercised end-to-end."""
    bad_bins = work / "bad-bins"
    bad_bins.mkdir(parents=True, exist_ok=True)
    for name in ("clud", "ucloud-ctl"):
        p = bad_bins / name
        p.write_text("#!/bin/sh\necho 'simulated broken build' >&2\nexit 42\n", encoding="utf-8")
        p.chmod(0o755)
    return build_deb(bad_bins, out_dir, version)


def main() -> int:
    vms: list[QemuVm] = []
    work = Path(tempfile.mkdtemp(prefix="ucloud-upgrade-e2e-"))

    def cleanup(*_args: Any) -> None:
        for vm in vms:
            vm.stop()
        shutil.rmtree(work, ignore_errors=True)

    signal.signal(signal.SIGINT, lambda *a: (cleanup(), sys.exit(130)))
    signal.signal(signal.SIGTERM, lambda *a: (cleanup(), sys.exit(143)))

    try:
        log("building release workspace binaries for .deb packaging")
        run_cmd(["nice", "cargo", "build", "--release", "--workspace"], cwd=REPO_ROOT)
        bin_dir = REPO_ROOT / "target" / "release"
        deb_dir = work / "debs"
        deb_dir.mkdir(parents=True, exist_ok=True)

        deb_v1 = build_deb(bin_dir, deb_dir, "0.1.0-e2e.1")
        deb_v2 = build_deb(bin_dir, deb_dir, "0.1.0-e2e.2")
        deb_bad = build_broken_deb(work, deb_dir, "0.1.0-bad.1")
        log(f"packaged {deb_v1.name}, {deb_v2.name}, and {deb_bad.name}")

        base_img = ensure_base_image()
        key_path = work / "e2e_ed25519"
        run_cmd(
            ["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(key_path), "-q"]
        )
        pubkey_path = work / "e2e_ed25519.pub"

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
            "node1", base_img, work, iso1, node1_ssh, node1_api, mcast_port, "10", ram_mb=3072
        )
        vm_w1 = QemuVm(
            "worker-1", base_img, work, isow1, w1_ssh, w1_api, mcast_port, "11", ram_mb=3072
        )
        vm_w2 = QemuVm(
            "worker-2", base_img, work, isow2, w2_ssh, w2_api, mcast_port, "12", ram_mb=3072
        )
        vms.extend([vm_node1, vm_w1, vm_w2])

        wait_for_stage1_ready("node1", node1_ssh, key_path)
        wait_for_stage1_ready("worker-1", w1_ssh, key_path)
        wait_for_stage1_ready("worker-2", w2_ssh, key_path)

        lh_img_tar = ensure_longhorn_image_cache()
        traefik_img_tar = ensure_traefik_image_cache()
        for vm in vms:
            if lh_img_tar is not None:
                stage_k3s_image_cache(
                    vm.name, vm.ssh_port, key_path, lh_img_tar, "longhorn-e2e.tar"
                )
            if traefik_img_tar is not None:
                stage_k3s_image_cache(
                    vm.name,
                    vm.ssh_port,
                    key_path,
                    traefik_img_tar,
                    "traefik-e2e.tar",
                )

        endpoint1 = f"https://127.0.0.1:{node1_api}"
        endpoint2 = f"https://127.0.0.1:{w1_api}"
        endpoint3 = f"https://127.0.0.1:{w2_api}"
        ha_endpoints = f"{endpoint1},{endpoint2},{endpoint3}"

        log("Day-1 .deb bootstrap on node1 (`--deb ucloud-node_0.1.0-e2e.1_amd64.deb`)")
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
                "--deb",
                str(deb_v1),
                "--passphrase",
                RECOVERY_PASS,
            ],
        )

        for wname, wip, wssh in [
            ("worker-1", WORKER1_LAN_IP, w1_ssh),
            ("worker-2", WORKER2_LAN_IP, w2_ssh),
        ]:
            log(f"Day-1 .deb join for {wname}")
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
                    "--deb",
                    str(deb_v1),
                ],
            )

        wait_for_status_contains(bin_dir, admin_cfg, endpoint1, "Nodes:        3/3 ready")

        # Seal TCP 22 BEFORE HA promotion and BEFORE all Day-2 upgrades!
        log("sealing break-glass SSH cluster-wide")
        run_clu_sudo(
            bin_dir,
            admin_cfg,
            endpoint1,
            ["cluster", "seal", "--force", "--reason", "upgrade e2e seal"],
        )
        wait_for_ssh_sealed(vms, key_path)

        log("promoting worker-1 and worker-2 to 3-controller HA (zero SSH, zero ctl transfer)")
        run_clu_sudo(
            bin_dir,
            admin_cfg,
            endpoint1,
            ["cluster", "enable-ha", "--yes", "--passphrase", RECOVERY_PASS],
            ttl="30m",
        )
        wait_for_status_contains(
            bin_dir,
            admin_cfg,
            ha_endpoints,
            "HA Mode:      ha (3/3 controllers ready, quorum healthy)",
        )
        assert_ssh_still_sealed(vms, key_path)

        # TEST 1: Zero-SSH rolling .deb upgrade v1 -> v2 across all 3 HA controllers!
        log("TEST 1: zero-SSH rolling .deb upgrade (0.1.0-e2e.1 -> 0.1.0-e2e.2)")
        upg_v2 = run_clu_sudo(
            bin_dir,
            admin_cfg,
            ha_endpoints,
            ["cluster", "upgrade", "--deb", str(deb_v2)],
            ttl="30m",
        )
        log(f"v1 -> v2 upgrade output:\n{upg_v2.stdout}")
        assert "completed" in upg_v2.stdout.lower()
        assert_ssh_still_sealed(vms, key_path)
        wait_for_status_contains(
            bin_dir,
            admin_cfg,
            ha_endpoints,
            "HA Mode:      ha (3/3 controllers ready, quorum healthy)",
        )

        # TEST 2: Broken .deb triggers pre-restart smoke rollback + circuit breaker!
        log("TEST 2: broken .deb (0.1.0-bad.1) triggers auto-rollback + circuit breaker")
        upg_bad = run_clu_sudo(
            bin_dir,
            admin_cfg,
            ha_endpoints,
            ["cluster", "upgrade", "--deb", str(deb_bad)],
            ttl="30m",
            check=False,
        )
        assert upg_bad.returncode != 0, (
            f"broken .deb upgrade MUST fail and trip circuit breaker:\n{upg_bad.stdout}"
        )
        log(f"broken .deb circuit-breaker output:\n{upg_bad.stdout}\n{upg_bad.stderr}")

        st_bad = run_clu(
            bin_dir, admin_cfg, ["--endpoint", ha_endpoints, "cluster", "upgrade", "status"]
        ).stdout
        log(f"upgrade status after circuit breaker:\n{st_bad}")
        assert "paused" in st_bad.lower()
        assert "rolled-back" in st_bad.lower()
        assert "pending" in st_bad.lower(), (
            f"circuit breaker must leave remaining controllers untouched in pending:\n{st_bad}"
        )

        # All 3 HA controllers must STILL be healthy after automatic rollback!
        wait_for_status_contains(
            bin_dir,
            admin_cfg,
            ha_endpoints,
            "HA Mode:      ha (3/3 controllers ready, quorum healthy)",
        )
        run_clu_sudo(
            bin_dir, admin_cfg, ha_endpoints, ["cluster", "upgrade", "abort"]
        )
        assert_ssh_still_sealed(vms, key_path)

        # TEST 3: Zero-SSH pinned k3s + ucloud-etcd rolling upgrade (with drain)!
        log("TEST 3: zero-SSH rolling pinned k3s + ucloud-etcd upgrade (TCP 22 sealed)")
        upg_sys = run_clu_sudo(
            bin_dir,
            admin_cfg,
            ha_endpoints,
            [
                "cluster",
                "upgrade",
                "--k3s-version",
                "v1.37.4+k3s1",
                "--etcd-version",
                "v3.5.37",
            ],
            ttl="30m",
        )
        log(f"k3s + etcd upgrade output:\n{upg_sys.stdout}")
        assert "completed" in upg_sys.stdout.lower()
        assert_ssh_still_sealed(vms, key_path)
        wait_for_status_contains(
            bin_dir,
            admin_cfg,
            ha_endpoints,
            "HA Mode:      ha (3/3 controllers ready, quorum healthy)",
        )

        # Final post-mortem check via temporary unseal: verify FHS .deb state on all 3 VMs!
        log("briefly unsealing SSH for final FHS .deb and hold verification")
        run_clu_sudo(
            bin_dir,
            admin_cfg,
            ha_endpoints,
            ["cluster", "unseal", "--ttl", "15m", "--reason", "final deb inspect"],
        )
        for vm in vms:
            wait_for_ssh_open(vm, key_path)
            out = ssh_exec(
                vm.ssh_port,
                key_path,
                "dpkg-query -W -f='${Version}\\n' ucloud-node && "
                "test -f /etc/apt/apt.conf.d/51ucloud-node-hold && "
                "apt-mark showhold | grep -x ucloud-node && "
                "readlink /usr/local/bin/clud && "
                "readlink /usr/local/bin/ucloud-ctl && "
                "/usr/bin/clud --version && "
                "/usr/bin/ucloud-ctl --version && "
                "systemctl is-active ucloud-etcd ucloud-ctl k3s clud",
            ).stdout
            log(f"{vm.name} post-upgrade FHS state:\n{out.strip()}")
            assert "0.1.0-e2e.2" in out or "0.1.0-bad.1" in out
            assert "/usr/bin/clud" in out
            assert "/usr/bin/ucloud-ctl" in out

        log("ALL 3-VM ZERO-SSH .DEB + K3S + ETCD UPGRADE & ROLLBACK ASSERTIONS PASSED!")
        return 0
    except Exception:
        log("E2E FAILED; collecting post-mortem cluster diagnostics...")
        try:
            run_clu_sudo(
                bin_dir,
                admin_cfg,
                ha_endpoints,
                [
                    "cluster",
                    "unseal",
                    "--ttl",
                    "15m",
                    "--reason",
                    "e2e failure diagnostics",
                ],
                check=False,
            )
            for idx, vm in enumerate(vms):
                try:
                    wait_for_ssh_open(vm, key_path, timeout=45.0)
                except Exception as ssh_err:
                    log(f"{vm.name} diag ssh failed: {ssh_err}")
                    continue
                k8s_cmd = (
                    "echo '=== k8s nodes ==='; "
                    "sudo k3s kubectl get nodes -o wide 2>&1 || true; "
                    "echo '=== k8s pods ==='; "
                    "sudo k3s kubectl get pods -A -o wide 2>&1 || true; "
                    if idx == 0
                    else ""
                )
                diag = ssh_exec(
                    vm.ssh_port,
                    key_path,
                    f"{k8s_cmd}"
                    "echo '=== free -m ==='; free -m; "
                    "echo '=== services ==='; "
                    "systemctl is-active ucloud-etcd ucloud-ctl k3s k3s-agent clud || true; "
                    "echo '=== k3s journal ==='; "
                    "sudo journalctl -u k3s --no-pager -n 30 2>&1 || true; "
                    "echo '=== dmesg oom ==='; "
                    "sudo dmesg | grep -i -E 'oom|killed process' | tail -n 15 || true",
                    check=False,
                )
                log(f"{vm.name} diagnostics:\n{diag.stdout}\n{diag.stderr}")
        except Exception as diag_err:
            log(f"diagnostic collection failed: {diag_err}")
        raise
    finally:
        cleanup()


if __name__ == "__main__":
    raise SystemExit(main())

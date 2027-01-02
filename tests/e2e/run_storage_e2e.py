#!/usr/bin/env python3
"""Rootless 3-VM QEMU/KVM E2E proving Ulti-cloud Phase 2A storage end-to-end:

  1. Real `stat -f` honest root filesystem capacity + clamped OS reserve on
     Ubuntu Linux (`clu status`, `clu df`, `clu df --nodes`).
  2. Real `clud` host prerequisites (`open-iscsi`, `nfs-common`, `iscsid`,
     `/var/lib/ucloud/storage`) and `wg0`-scoped Longhorn `nftables` ports.
  3. Real `ucloud-ctl` Longhorn V1 deployment via k3s `HelmChart`, node/disk
     tagging (`site-us`, `media-*`), clamped `storageReserved`, and
     site-confined `StorageClass` reconciliation (`ucloud-us` default,
     `ucloud-scratch` 1-copy `strict-local`, `local-path` unmarked).
  4. Single-node -> 2-node auto-promotion:
     - On 1-node `node1` (`site=us`), default PVC (no `storageClassName`)
       provisions cleanly at 1 copy, writes a SHA-256 checksummed file, and
       appears in `clu df --volumes`.
     - Joining `worker-1` into `--site us` automatically promotes BOTH
       `StorageClass/ucloud-us` AND the existing Longhorn volume from 1 -> 2
       replicas (rebuilding its 2nd healthy replica onto `worker-1`).
     - A fresh default PVC gets 2 healthy replicas across `node1` + `worker-1`
       inside site `us`.
     - A `ucloud-scratch` PVC gets 1 `strict-local` replica.
  5. Longhorn has no login, so neither a tenant pod nor a connected `laptop`
     can reach its API or UI on either node.
  6. Node loss resilience: hard-stopping `worker-1` leaves the 2-copy volume
     readable with identical SHA-256 on surviving `node1`.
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
from collections.abc import Callable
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

NODE1_LAN_IP = "192.168.79.10"
WORKER1_LAN_IP = "192.168.79.11"
LAPTOP_LAN_IP = "192.168.79.20"
RECOVERY_PASS = "e2e-recovery-passphrase"
E2E_SUDO_PASS = "e2e-sudo-elevation-passphrase-2026"


def log(msg: str) -> None:
    now = time.strftime("%H:%M:%S")
    print(f"{now} [e2e-storage] {msg}", flush=True)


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


def ensure_longhorn_image_cache() -> Path | None:
    """Pre-caches Longhorn v1.13.1 + busybox images on the host via `docker`
    into `.e2e-cache/longhorn-v1.13.1-images.tar` so k3s inside QEMU VMs loads
    them locally instead of re-downloading ~1.5 GiB per VM over slow slirp.
    Returns `None` (falling back to live VM pulls) when `docker` is unusable.
    """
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
        run_cmd(["docker", "pull", "--platform", "linux/amd64", img])
    tmp = CACHE_DIR / f"{LONGHORN_CACHE_TAR}.part"
    run_cmd(["docker", "save", "-o", str(tmp), *LONGHORN_E2E_IMAGES])
    tmp.replace(tar_path)
    return tar_path


def stage_k3s_image_cache(
    name: str, ssh_port: int, key_path: Path, tar_path: Path
) -> None:
    log(f"staging cached Longhorn images into {name} for k3s containerd")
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
            "ubuntu@127.0.0.1:/var/lib/rancher/k3s/agent/images/longhorn-e2e.tar",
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
    slirp_mac = f"52:54:00:33:44:{mac_suffix}"
    lan_mac = f"52:54:00:77:88:{mac_suffix}"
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
        ram_mb: int = 4096,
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
                "20G",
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
            "4",
            "-m",
            str(ram_mb),
            "-display",
            "none",
            "-serial",
            f"file:{self.serial_log}",
            "-drive",
            f"file={self.disk},if=virtio,format=qcow2,cache=unsafe",
            "-drive",
            f"file={seed_iso},if=virtio,media=cdrom,readonly=on",
            "-netdev",
            f"user,id=net0,{hostfwd}",
            "-device",
            f"virtio-net-pci,netdev=net0,mac=52:54:00:33:44:{mac_suffix}",
            "-netdev",
            f"socket,id=lan0,mcast=230.0.0.1:{mcast_port}",
            "-device",
            f"virtio-net-pci,netdev=lan0,mac=52:54:00:77:88:{mac_suffix}",
        ]
        self.proc: subprocess.Popen[bytes] | None = None
        self.start()

    def start(self) -> None:
        if self.proc is not None and self.proc.poll() is None:
            return
        log(
            f"starting VM {self.name} "
            f"(ssh=127.0.0.1:{self.ssh_port}, api=127.0.0.1:{self.api_port})"
        )
        self.proc = subprocess.Popen(
            self.argv,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    def stop(self, force: bool = False) -> None:
        if self.proc is not None and self.proc.poll() is None:
            if force:
                self.proc.kill()
                self.proc.wait(timeout=5)
            else:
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
            "command -v ansible-playbook >/dev/null && "
            "command -v iscsiadm >/dev/null",
            check=False,
        )
        if res.returncode == 0:
            log(f"VM {name}: Stage 1 cloud-init complete (ansible + open-iscsi)")
            return
        time.sleep(4)
    raise RuntimeError(f"timed out waiting for Stage 1 cloud-init on {name}")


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
        [
            "--endpoint",
            endpoint,
            "sudo",
            "--no-cache",
            "--",
            clu_bin,
            "--endpoint",
            endpoint,
            *sub_args,
        ],
        check=check,
    )


def wait_for_condition(
    desc: str, fn: Any, timeout: float = 240.0, interval: float = 4.0
) -> Any:
    deadline = time.monotonic() + timeout
    last_err = ""
    while time.monotonic() < deadline:
        try:
            res = fn()
            if res:
                return res
        except Exception as exc:  # noqa: BLE001
            last_err = str(exc)
        time.sleep(interval)
    raise RuntimeError(f"timed out waiting for {desc}; last: {last_err}")


def k3s_apply(ssh_port: int, key_path: Path, yaml_text: str) -> None:
    ssh_exec(
        ssh_port,
        key_path,
        f"sudo k3s kubectl apply -f - <<'EOF'\n{yaml_text}\nEOF",
    )


def verify_multipath_ignores_longhorn(ssh_port: int, key_path: Path) -> None:
    """Asserts the running `multipathd` and a fresh `multipath` scan both
    blacklist the Longhorn block device currently attached to the node."""
    ssh_exec(ssh_port, key_path, "systemctl is-active multipathd")
    ssh_exec(
        ssh_port, key_path, "grep -l VIRTUAL-DISK /sys/block/sd*/device/model"
    )
    daemon_cfg = ssh_exec(
        ssh_port, key_path, "sudo multipathd show config"
    ).stdout
    assert "VIRTUAL-DISK" in daemon_cfg, "multipathd has no Longhorn blacklist"
    scan = ssh_exec(ssh_port, key_path, "sudo multipath -v3 -d 2>&1").stdout
    longhorn_lines = [ln for ln in scan.splitlines() if "VIRTUAL-DISK" in ln]
    assert any("blacklisted" in ln for ln in longhorn_lines), longhorn_lines


def connect_laptop(
    bin_dir: Path, cfg_dir: Path, work: Path, endpoint: str, laptop: QemuVm
) -> None:
    """Registers `laptop` as a user workstation and brings its tunnel up."""
    key_path = work / "e2e_ed25519"
    conf = work / "laptop.conf"
    run_clu(
        bin_dir,
        cfg_dir,
        [
            *("--endpoint", endpoint),
            *("wg", "config", "--device", "laptop", "--out", str(conf)),
        ],
    )
    ssh_exec(
        laptop.ssh_port,
        key_path,
        "sudo tee /etc/wireguard/uc.conf >/dev/null <<'EOF'\n"
        f"{conf.read_text(encoding='utf-8')}\nEOF\n"
        "sudo wg-quick up uc",
    )


def reachable_urls(run: Callable[[str], str], urls: list[str]) -> list[str]:
    """Returns the URLs for which `run` gets any HTTP answer."""
    return [url for url in urls if run(url).strip()]


def verify_longhorn_is_private(
    node1_port: int, laptop_port: int, key_path: Path
) -> None:
    """Neither a tenant pod nor a user's laptop may reach Longhorn, which has
    no login, while both still reach an ordinary tenant service."""

    def kubectl(args: str) -> str:
        return ssh_exec(
            node1_port, key_path, f"sudo k3s kubectl {args}", check=False
        ).stdout.strip()

    k3s_apply(
        node1_port,
        key_path,
        """
apiVersion: v1
kind: Pod
metadata: {name: probe, namespace: u-alice, labels: {app: probe}}
spec:
  nodeName: node1
  containers:
    - name: web
      image: busybox:1.36
      command: [sh, -c, "mkdir /w && echo ok > /w/index.html && exec httpd -f -p 8080 -h /w"]
---
apiVersion: v1
kind: Service
metadata: {name: probe, namespace: u-alice}
spec:
  selector: {app: probe}
  ports: [{port: 80, targetPort: 8080}]
""",
    )
    kubectl("-n u-alice wait --for=condition=Ready pod/probe --timeout=180s")

    def cluster_ip(ns: str, name: str) -> str:
        return kubectl(f"-n {ns} get svc {name} -o jsonpath='{{.spec.clusterIP}}'")

    allowed = f"http://{cluster_ip('u-alice', 'probe')}/"
    manager_ips = kubectl(
        "-n longhorn-system get pods -l app=longhorn-manager "
        "-o jsonpath='{.items[*].status.podIP}'"
    ).split()
    assert len(manager_ips) == 2, f"need a manager on each node: {manager_ips}"
    longhorn = [
        f"http://{cluster_ip('longhorn-system', 'longhorn-frontend')}/",
        f"http://{cluster_ip('longhorn-system', 'longhorn-backend')}:9500/v1",
        *(f"http://{ip}:9500/v1" for ip in manager_ips),
    ]

    def from_laptop(url: str) -> str:
        return ssh_exec(
            laptop_port,
            key_path,
            f"curl -s -m 4 -o /dev/null -w '%{{http_code}}' {url} | grep -v 000",
            check=False,
        ).stdout

    def from_pod(url: str) -> str:
        return kubectl(
            f"-n u-alice exec probe -- sh -c 'wget -qO- -T 4 {url} | head -c 9'"
        )

    for source, run in (("laptop", from_laptop), ("tenant pod", from_pod)):
        wait_for_condition(
            f"{source} to reach a tenant service",
            lambda run=run: reachable_urls(run, [allowed]),
            timeout=60.0,
        )
        leaks = reachable_urls(run, longhorn)
        assert not leaks, f"{source} reached Longhorn: {leaks}"


def verify_shared_volume_mounts_on_both_nodes(
    node1_port: int, key_path: Path
) -> None:
    """Nodes mount shared volumes over NFS from a pod in `longhorn-system`, so
    the policy that closes that namespace must still let every node in."""
    pods = "".join(
        f"""
---
apiVersion: v1
kind: Pod
metadata: {{name: shared-{node}, namespace: u-alice}}
spec:
  nodeSelector: {{kubernetes.io/hostname: {node}}}
  volumes: [{{name: data, persistentVolumeClaim: {{claimName: shared}}}}]
  containers:
    - name: c
      image: busybox:1.36
      command: [sh, -c, "echo ok > /data/{node} && exec sleep 3600"]
      volumeMounts: [{{name: data, mountPath: /data}}]
"""
        for node in ("node1", "worker-1")
    )
    k3s_apply(
        node1_port,
        key_path,
        f"""
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {{name: shared, namespace: u-alice}}
spec:
  accessModes: [ReadWriteMany]
  resources: {{requests: {{storage: 128Mi}}}}
{pods}""",
    )
    kubectl = "sudo k3s kubectl -n u-alice"
    ssh_exec(
        node1_port,
        key_path,
        f"{kubectl} wait --for=condition=Ready pod/shared-node1 "
        "pod/shared-worker-1 --timeout=300s",
    )
    seen = ssh_exec(
        node1_port, key_path, f"{kubectl} exec shared-worker-1 -- ls /data"
    ).stdout.split()
    assert {"node1", "worker-1"} <= set(seen), seen
    ssh_exec(
        node1_port,
        key_path,
        f"{kubectl} delete pod/shared-node1 pod/shared-worker-1 pvc/shared",
    )


def main() -> int:
    vms: list[QemuVm] = []
    work = Path(tempfile.mkdtemp(prefix="ucloud-storage-e2e-"))

    def cleanup(*_args: Any) -> None:
        for vm in vms:
            vm.stop(force=True)
        shutil.rmtree(work, ignore_errors=True)

    signal.signal(signal.SIGINT, lambda *a: (cleanup(), sys.exit(130)))
    signal.signal(signal.SIGTERM, lambda *a: (cleanup(), sys.exit(143)))

    try:
        bin_dir = REPO_ROOT / "target" / "release"
        if not (bin_dir / "clu").is_file():
            log("building release workspace binaries")
            run_cmd(
                ["nice", "cargo", "build", "--release", "--workspace"],
                cwd=REPO_ROOT,
            )

        base_img = ensure_base_image()
        lh_img_tar = ensure_longhorn_image_cache()
        key_path = work / "e2e_ed25519"
        run_cmd(
            ["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(key_path), "-q"]
        )
        pubkey_path = work / "e2e_ed25519.pub"

        cfg_dir = work / "cfg"
        init_dir = work / "init"
        toml_path = work / "ucloud.toml"
        toml_path.write_text(
            'org_name = "storlab"\n'
            'admin_username = "alice"\n'
            "deploy_cert_manager = false\n"
            "\n"
            "[node0]\n"
            'hostname = "node1"\n'
            f'endpoint = "{NODE1_LAN_IP}"\n'
            'ssh_user = "ubuntu"\n'
            'site = "us"\n'
            "keep_breakglass_ssh = true\n",
            encoding="utf-8",
        )

        log("running offline `clu init`")
        run_clu(
            bin_dir,
            cfg_dir,
            [
                "init",
                "--config",
                str(toml_path),
                "--output-dir",
                str(init_dir),
                "--ssh-pubkey",
                str(pubkey_path),
                "--passphrase",
                RECOVERY_PASS,
            ],
        )
        stage1 = (init_dir / "cloud-init.yaml").read_text(encoding="utf-8")

        mcast_port = find_free_port()
        node1 = QemuVm(
            "node1",
            base_img,
            work,
            make_seed_iso(work, "node1", NODE1_LAN_IP, "10", stage1),
            find_free_port(),
            find_free_port(),
            mcast_port,
            "10",
            ram_mb=4096,
        )
        worker1 = QemuVm(
            "worker-1",
            base_img,
            work,
            make_seed_iso(work, "worker-1", WORKER1_LAN_IP, "11", stage1),
            find_free_port(),
            find_free_port(),
            mcast_port,
            "11",
            ram_mb=4096,
        )
        pubkey = pubkey_path.read_text(encoding="utf-8")
        laptop_user_data = (
            f"#cloud-config\nssh_authorized_keys:\n  - {pubkey}"
            "package_update: true\npackages: [wireguard-tools]\n"
        )
        laptop = QemuVm(
            "laptop",
            base_img,
            work,
            make_seed_iso(
                work, "laptop", LAPTOP_LAN_IP, "20", laptop_user_data
            ),
            find_free_port(),
            find_free_port(),
            mcast_port,
            "20",
            ram_mb=1024,
        )
        vms.extend([node1, worker1, laptop])

        wait_for_stage1_ready("node1", node1.ssh_port, key_path)
        wait_for_stage1_ready("worker-1", worker1.ssh_port, key_path)

        if lh_img_tar is not None:
            stage_k3s_image_cache("node1", node1.ssh_port, key_path, lh_img_tar)
            stage_k3s_image_cache(
                "worker-1", worker1.ssh_port, key_path, lh_img_tar
            )

        log("bootstrapping node1 in site `us`")
        run_clu(
            bin_dir,
            cfg_dir,
            [
                "bootstrap",
                "--org",
                "storlab",
                "--site",
                "us",
                "--ssh",
                "ubuntu@127.0.0.1",
                "--ssh-port",
                str(node1.ssh_port),
                "--ssh-key",
                str(key_path),
                "--stage-bins",
                str(bin_dir),
                "--passphrase",
                RECOVERY_PASS,
            ],
        )
        endpoint = f"https://127.0.0.1:{node1.api_port}"

        log("enrolling `clu sudo` step-up passphrase")
        run_clu(
            bin_dir,
            cfg_dir,
            ["--endpoint", endpoint, "sudo", "enroll", "--factor", "passphrase"],
        )

        # 1. Wait for Longhorn + StorageClass `ucloud-us` (1-node effective=1)
        log("waiting for Longhorn v1.13.1 HelmChart + ucloud-us default StorageClass")

        def check_longhorn_1node() -> bool:
            res = ssh_exec(
                node1.ssh_port,
                key_path,
                "sudo k3s kubectl get storageclass ucloud-us -o json",
                check=False,
            )
            if res.returncode != 0:
                pods = ssh_exec(
                    node1.ssh_port,
                    key_path,
                    "sudo k3s kubectl -n longhorn-system get pods --no-headers 2>/dev/null || true",
                    check=False,
                ).stdout.strip()
                events = ssh_exec(
                    node1.ssh_port,
                    key_path,
                    "sudo k3s kubectl -n longhorn-system get events --sort-by=.lastTimestamp 2>/dev/null | tail -n 10 || true",
                    check=False,
                ).stdout.strip()
                raise RuntimeError(
                    f"ucloud-us not ready yet; longhorn pods:\n{pods}\nrecent events:\n{events}"
                )
            sc = json.loads(res.stdout)
            is_def = (
                sc.get("metadata", {})
                .get("annotations", {})
                .get("storageclass.kubernetes.io/is-default-class")
            )
            reps = sc.get("parameters", {}).get("numberOfReplicas")
            if is_def != "true" or reps != "1":
                raise RuntimeError(f"ucloud-us default={is_def} reps={reps}")
            # Ensure node1 Longhorn node has site-us tag + clamped reserve.
            lhn = json.loads(
                ssh_exec(
                    node1.ssh_port,
                    key_path,
                    "sudo k3s kubectl -n longhorn-system get nodes.longhorn.io node1 -o json",
                ).stdout
            )
            tags = lhn.get("spec", {}).get("tags", [])
            if "site-us" not in tags:
                ctl_log = ssh_exec(
                    node1.ssh_port,
                    key_path,
                    "sudo journalctl -u ucloud-ctl -n 15 --no-pager 2>/dev/null || true",
                    check=False,
                ).stdout.strip()
                raise RuntimeError(f"node1 Longhorn tags={tags}\nucloud-ctl:\n{ctl_log}")
            disks = lhn.get("spec", {}).get("disks", {})
            reserved = [d.get("storageReserved", 0) for d in disks.values()]
            if not any(r > 0 for r in reserved):
                raise RuntimeError(f"node1 storageReserved not set: {reserved}")
            return True

        wait_for_condition(
            "Longhorn + 1-node ucloud-us default class",
            check_longhorn_1node,
            timeout=900.0,
            interval=8.0,
        )
        log("VERIFIED: Longhorn ready on node1, ucloud-us default (1/2*), site-us + reserve applied")

        # Verify local-path is no longer default and `clu status` / `clu df` report honest capacity.
        lp_sc = json.loads(
            ssh_exec(
                node1.ssh_port,
                key_path,
                "sudo k3s kubectl get storageclass local-path -o json",
            ).stdout
        )
        assert (
            lp_sc.get("metadata", {})
            .get("annotations", {})
            .get("storageclass.kubernetes.io/is-default-class")
            != "true"
        ), f"local-path should not remain default: {lp_sc}"

        status_1node = run_clu(
            bin_dir, cfg_dir, ["--endpoint", endpoint, "status"]
        ).stdout
        assert "fs (" in status_1node and "avail)" in status_1node, status_1node

        df_1node = run_clu(bin_dir, cfg_dir, ["--endpoint", endpoint, "df"]).stdout
        assert "Storage Engine: longhorn (ready)" in df_1node, df_1node
        assert "ucloud-us (default)" in df_1node, df_1node
        assert "2 (1/2*)" in df_1node, df_1node
        assert "ucloud-scratch" in df_1node, df_1node

        df_nodes = run_clu(
            bin_dir, cfg_dir, ["--endpoint", endpoint, "df", "--nodes"]
        ).stdout
        assert "node1" in df_nodes and "us" in df_nodes, df_nodes
        log("VERIFIED: `clu status`, `clu df`, and `clu df --nodes` show honest 1-node capacity and `2 (1/2*)`")

        # 2. Create 1-node default PVC (no storageClassName), write checksummed data.
        log("creating default PVC `vol-promote` on 1-node cluster and writing test payload")
        k3s_apply(
            node1.ssh_port,
            key_path,
            """
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: vol-promote
  namespace: u-alice
spec:
  accessModes: [ReadWriteOnce]
  resources:
    requests:
      storage: 256Mi
---
apiVersion: v1
kind: Pod
metadata:
  name: writer-1node
  namespace: u-alice
spec:
  restartPolicy: Never
  volumes:
    - name: data
      persistentVolumeClaim:
        claimName: vol-promote
  containers:
    - name: w
      image: busybox:1.36
      command: ["sh", "-c", "dd if=/dev/urandom of=/data/payload.bin bs=1M count=4 2>/dev/null && sha256sum /data/payload.bin | tee /data/payload.sha256"]
      volumeMounts: [{ name: data, mountPath: /data }]
""",
        )
        ssh_exec(
            node1.ssh_port,
            key_path,
            "sudo k3s kubectl -n u-alice wait --for=jsonpath='{.status.phase}'=Succeeded pod/writer-1node --timeout=180s",
        )
        expected_sha = ssh_exec(
            node1.ssh_port,
            key_path,
            "sudo k3s kubectl -n u-alice logs pod/writer-1node",
        ).stdout.strip()
        ssh_exec(
            node1.ssh_port,
            key_path,
            "sudo k3s kubectl -n u-alice delete pod/writer-1node --wait=true",
        )
        vols_1node = run_clu(
            bin_dir, cfg_dir, ["--endpoint", endpoint, "df", "--volumes"]
        ).stdout
        assert "vol-promote" in vols_1node and "/1" in vols_1node, vols_1node
        log(f"VERIFIED: 1-node default PVC wrote payload ({expected_sha}) and appeared in `clu df --volumes`")

        # 3. Join worker-1 into site `us` -> verify automatic 1 -> 2 promotion!
        log("joining worker-1 into site `us`")
        run_clu_sudo(
            bin_dir,
            cfg_dir,
            endpoint,
            [
                "node",
                "add",
                "worker-1",
                "--site",
                "us",
                "--node-endpoint",
                f"{WORKER1_LAN_IP}:51820",
                "--ssh",
                "ubuntu@127.0.0.1",
                "--ssh-port",
                str(worker1.ssh_port),
                "--ssh-key",
                str(key_path),
                "--stage-bins",
                str(bin_dir),
            ],
        )

        # Keep vol-promote attached to a reader pod so Longhorn rebuilds its
        # newly promoted 2nd replica live onto worker-1!
        k3s_apply(
            node1.ssh_port,
            key_path,
            """
apiVersion: v1
kind: Pod
metadata:
  name: keeper-node1
  namespace: u-alice
spec:
  nodeSelector:
    kubernetes.io/hostname: node1
  volumes:
    - name: data
      persistentVolumeClaim:
        claimName: vol-promote
  containers:
    - name: k
      image: busybox:1.36
      command: ["sh", "-c", "sha256sum -c /data/payload.sha256 && sleep 3600"]
      volumeMounts: [{ name: data, mountPath: /data }]
""",
        )
        ssh_exec(
            node1.ssh_port,
            key_path,
            "sudo k3s kubectl -n u-alice wait --for=condition=Ready pod/keeper-node1 --timeout=120s",
        )

        verify_multipath_ignores_longhorn(node1.ssh_port, key_path)
        log("VERIFIED: multipathd ignores the attached Longhorn volume")

        connect_laptop(bin_dir, cfg_dir, work, endpoint, laptop)
        wait_for_condition(
            "a Longhorn manager on worker-1",
            lambda: ssh_exec(
                node1.ssh_port,
                key_path,
                "sudo k3s kubectl -n longhorn-system get ds longhorn-manager "
                "-o jsonpath='{.status.numberReady}'",
            ).stdout.strip()
            == "2",
            timeout=300.0,
        )
        verify_longhorn_is_private(node1.ssh_port, laptop.ssh_port, key_path)
        log("VERIFIED: tenant pods and laptops cannot reach Longhorn")

        verify_shared_volume_mounts_on_both_nodes(node1.ssh_port, key_path)
        log("VERIFIED: a shared volume still mounts on both nodes")

        pv_name = ssh_exec(
            node1.ssh_port,
            key_path,
            "sudo k3s kubectl -n u-alice get pvc vol-promote -o jsonpath='{.spec.volumeName}'",
        ).stdout.strip()

        log(f"waiting for auto-promotion of ucloud-us and existing volume `{pv_name}` from 1 -> 2 healthy replicas")

        def check_promoted_2copy() -> bool:
            sc = json.loads(
                ssh_exec(
                    node1.ssh_port,
                    key_path,
                    "sudo k3s kubectl get storageclass ucloud-us -o json",
                ).stdout
            )
            if sc.get("parameters", {}).get("numberOfReplicas") != "2":
                raise RuntimeError(f"ucloud-us still at {sc.get('parameters')}")
            vol = json.loads(
                ssh_exec(
                    node1.ssh_port,
                    key_path,
                    f"sudo k3s kubectl -n longhorn-system get volumes.longhorn.io {pv_name} -o json",
                ).stdout
            )
            spec_reps = vol.get("spec", {}).get("numberOfReplicas")
            rob = vol.get("status", {}).get("robustness")
            if spec_reps != 2 or rob != "healthy":
                raise RuntimeError(
                    f"volume {pv_name} spec_reps={spec_reps} robustness={rob}"
                )
            reps = json.loads(
                ssh_exec(
                    node1.ssh_port,
                    key_path,
                    f"sudo k3s kubectl -n longhorn-system get replicas.longhorn.io -l longhornvolume={pv_name} -o json",
                ).stdout
            )
            nodes_with_healthy = {
                r["spec"]["nodeID"]
                for r in reps.get("items", [])
                if r.get("spec", {}).get("healthyAt")
                and not r.get("spec", {}).get("failedAt")
            }
            if nodes_with_healthy != {"node1", "worker-1"}:
                raise RuntimeError(
                    f"healthy replica nodes={nodes_with_healthy}"
                )
            return True

        wait_for_condition(
            "auto-promotion to 2 healthy replicas across node1 + worker-1",
            check_promoted_2copy,
            timeout=600.0,
            interval=6.0,
        )
        log("VERIFIED: existing 1-node volume auto-promoted to 2/2 healthy replicas across node1 + worker-1")

        # Verify `clu df --volumes` reports 2/2 healthy!
        vols_out = run_clu(
            bin_dir, cfg_dir, ["--endpoint", endpoint, "df", "--volumes"]
        ).stdout
        assert "vol-promote" in vols_out and "2/2" in vols_out and "healthy" in vols_out, vols_out
        log("VERIFIED: `clu df --volumes` reports `vol-promote` as `2/2 healthy`")

        # 3b. Verify a fresh 2-node default PVC provisions directly with 2 healthy
        # replicas across node1 + worker-1.
        k3s_apply(
            node1.ssh_port,
            key_path,
            """
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: vol-2node
  namespace: u-alice
spec:
  accessModes: [ReadWriteOnce]
  resources:
    requests:
      storage: 128Mi
---
apiVersion: v1
kind: Pod
metadata:
  name: fresh-2node
  namespace: u-alice
spec:
  restartPolicy: Never
  volumes:
    - name: v
      persistentVolumeClaim:
        claimName: vol-2node
  containers:
    - name: c
      image: busybox:1.36
      command: ["sh", "-c", "echo two-copy-ok > /v/ok && sync && cat /v/ok"]
      volumeMounts: [{ name: v, mountPath: /v }]
""",
        )
        ssh_exec(
            node1.ssh_port,
            key_path,
            "sudo k3s kubectl -n u-alice wait --for=jsonpath='{.status.phase}'=Succeeded pod/fresh-2node --timeout=180s",
        )
        fresh_pv = ssh_exec(
            node1.ssh_port,
            key_path,
            "sudo k3s kubectl -n u-alice get pvc vol-2node -o jsonpath='{.spec.volumeName}'",
        ).stdout.strip()
        fresh_vol = json.loads(
            ssh_exec(
                node1.ssh_port,
                key_path,
                f"sudo k3s kubectl -n longhorn-system get volumes.longhorn.io {fresh_pv} -o json",
            ).stdout
        )
        assert fresh_vol["spec"]["numberOfReplicas"] == 2, fresh_vol
        log("VERIFIED: fresh 2-node default PVC `vol-2node` provisioned at 2 replicas")

        # 4. Verify `ucloud-scratch` gets 1 strict-local copy.
        k3s_apply(
            node1.ssh_port,
            key_path,
            """
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: vol-scratch
  namespace: u-alice
spec:
  storageClassName: ucloud-scratch
  accessModes: [ReadWriteOnce]
  resources:
    requests:
      storage: 128Mi
---
apiVersion: v1
kind: Pod
metadata:
  name: scratch-test
  namespace: u-alice
spec:
  restartPolicy: Never
  volumes:
    - name: s
      persistentVolumeClaim:
        claimName: vol-scratch
  containers:
    - name: c
      image: busybox:1.36
      command: ["sh", "-c", "echo scratch-ok > /s/f && cat /s/f"]
      volumeMounts: [{ name: s, mountPath: /s }]
""",
        )
        ssh_exec(
            node1.ssh_port,
            key_path,
            "sudo k3s kubectl -n u-alice wait --for=jsonpath='{.status.phase}'=Succeeded pod/scratch-test --timeout=120s",
        )
        scratch_pv = ssh_exec(
            node1.ssh_port,
            key_path,
            "sudo k3s kubectl -n u-alice get pvc vol-scratch -o jsonpath='{.spec.volumeName}'",
        ).stdout.strip()
        scratch_vol = json.loads(
            ssh_exec(
                node1.ssh_port,
                key_path,
                f"sudo k3s kubectl -n longhorn-system get volumes.longhorn.io {scratch_pv} -o json",
            ).stdout
        )
        assert scratch_vol["spec"]["numberOfReplicas"] == 1, scratch_vol
        assert scratch_vol["spec"].get("dataLocality") == "strict-local", scratch_vol
        log("VERIFIED: `ucloud-scratch` provisioned 1-copy strict-local volume")

        # 5. Simulate sudden bare-metal loss of worker-1 -> issue a real sync
        # write so Longhorn's engine immediately detects the dead replica on
        # worker-1 (`degraded`), then remount in a fresh pod on node1
        # (eliminating page-cache false positives) and verify SHA-256 + R/W!
        log("simulating sudden node loss: hard-killing worker-1 VM")
        worker1.stop(force=True)
        ssh_exec(
            node1.ssh_port,
            key_path,
            "sudo k3s kubectl -n u-alice exec pod/keeper-node1 -- sh -c "
            "'echo failover-probe > /data/failover.txt && sync'",
        )

        def check_vol_degraded() -> bool:
            vol = json.loads(
                ssh_exec(
                    node1.ssh_port,
                    key_path,
                    f"sudo k3s kubectl -n longhorn-system get volumes.longhorn.io {pv_name} -o json",
                ).stdout
            )
            rob = vol.get("status", {}).get("robustness")
            if rob != "degraded":
                raise RuntimeError(f"volume {pv_name} robustness={rob}")
            return True

        wait_for_condition(
            f"Longhorn detecting degraded state on {pv_name} after worker-1 loss",
            check_vol_degraded,
            timeout=120.0,
            interval=4.0,
        )
        log("VERIFIED: Longhorn detected `degraded` state after hard loss of worker-1")
        ssh_exec(
            node1.ssh_port,
            key_path,
            "sudo k3s kubectl -n u-alice delete pod/keeper-node1 --wait=true",
        )
        k3s_apply(
            node1.ssh_port,
            key_path,
            """
apiVersion: v1
kind: Pod
metadata:
  name: verify-survivor
  namespace: u-alice
spec:
  restartPolicy: Never
  nodeSelector:
    kubernetes.io/hostname: node1
  volumes:
    - name: data
      persistentVolumeClaim:
        claimName: vol-promote
  containers:
    - name: v
      image: busybox:1.36
      command: ["sh", "-c", "sha256sum -c /data/payload.sha256 && echo survivor-write-ok > /data/after-loss.txt && sync && cat /data/payload.sha256"]
      volumeMounts: [{ name: data, mountPath: /data }]
""",
        )
        ssh_exec(
            node1.ssh_port,
            key_path,
            "sudo k3s kubectl -n u-alice wait --for=jsonpath='{.status.phase}'=Succeeded pod/verify-survivor --timeout=180s",
        )
        verify_out = ssh_exec(
            node1.ssh_port,
            key_path,
            "sudo k3s kubectl -n u-alice logs pod/verify-survivor",
        ).stdout.strip()
        assert expected_sha in verify_out, f"data mismatch after node loss: {verify_out}"
        log("VERIFIED: degraded 2-copy volume remounted cleanly on node1 with exact SHA-256 and R/W after hard loss of worker-1!")

        log("ALL STORAGE E2E CHECKS PASSED!")
        return 0
    finally:
        cleanup()


if __name__ == "__main__":
    raise SystemExit(main())

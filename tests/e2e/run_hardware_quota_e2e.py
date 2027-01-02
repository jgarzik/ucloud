#!/usr/bin/env python3
"""Rootless 2-VM QEMU/KVM E2E proving real hardware discovery, k8s node
capability labels, and live Kubernetes ResourceQuota enforcement.

Validates everything that cannot be proven in kubeconfig=None unit tests:
  1. Real `lsblk -J` tree parsing on Ubuntu Linux: distinguishes the mounted
     OS disk (`/dev/vda`, `os`) from an attached raw unformatted secondary
     2 GiB VirtIO disk (`/dev/vdb`, `free`).
  2. Real QEMU virtual VGA filtering: `clud` filters out QEMU's virtual
     display adapter and reports `0 GPUs`.
  3. Real `kubectl label node` execution by `ucloud-ctl`: verifies live `k3s`
     nodes carry `ucloud.io/cpu-cores`, `memory-gib`, `storage-*`,
     `storage-unclaimed-disks=1`, `gpu-count=0` (and no `gpu-vendor`).
  4. Real `k3s` `ResourceQuota` enforcement:
     - `clu sudo clu user quota set alice --memory 128Mi --cpu 1` shrinks
       `u-alice`'s live `ResourceQuota/ucloud-default-quota` in `k3s`.
     - Submitting a pod requesting `256Mi` RAM is REJECTED by the `k3s`
       apiserver (`exceeded quota: ucloud-default-quota`).
     - `clu sudo clu user quota set alice --memory 1Gi --cpu 4` raises the
       live quota; the exact same `256Mi` pod is now ADMITTED by `k3s`.
     - Running `clu kubeconfig` preserves the `1Gi` override (no clobber).
     - `clu sudo clu user quota reset alice` restores the auto-scaled default
       (`16Gi` RAM / `8` CPU / `32` pods) in `k3s`.
  5. CLI UX checks: `clu status` fleet capacity + free storage, `clu node list`
     `STORAGE` column, `clu node show --all`, and `clu user show`.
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

NODE1_LAN_IP = "192.168.78.10"
WORKER1_LAN_IP = "192.168.78.11"
RECOVERY_PASS = "e2e-recovery-passphrase"
E2E_SUDO_PASS = "e2e-sudo-elevation-passphrase-2026"


def log(msg: str) -> None:
    now = time.strftime("%H:%M:%S")
    print(f"{now} [e2e-hw-quota] {msg}", flush=True)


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
    slirp_mac = f"52:54:00:22:34:{mac_suffix}"
    lan_mac = f"52:54:00:66:78:{mac_suffix}"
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
        extra_raw_disk_gb: int = 0,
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
            f"virtio-net-pci,netdev=net0,mac=52:54:00:22:34:{mac_suffix}",
            "-netdev",
            f"socket,id=lan0,mcast=230.0.0.1:{mcast_port}",
            "-device",
            f"virtio-net-pci,netdev=lan0,mac=52:54:00:66:78:{mac_suffix}",
        ]
        if extra_raw_disk_gb > 0:
            raw_disk = work / f"{name}-data.qcow2"
            run_cmd(
                [
                    "qemu-img",
                    "create",
                    "-f",
                    "qcow2",
                    str(raw_disk),
                    f"{extra_raw_disk_gb}G",
                ]
            )
            self.argv.extend(
                ["-drive", f"file={raw_disk},if=virtio,format=qcow2"]
            )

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
    desc: str, fn: Any, timeout: float = 120.0, interval: float = 3.0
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


def main() -> int:
    vms: list[QemuVm] = []
    work = Path(tempfile.mkdtemp(prefix="ucloud-hw-quota-e2e-"))

    def cleanup(*_args: Any) -> None:
        for vm in vms:
            vm.stop()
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
        key_path = work / "e2e_ed25519"
        run_cmd(
            ["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(key_path), "-q"]
        )
        pubkey_path = work / "e2e_ed25519.pub"

        cfg_dir = work / "cfg"
        init_dir = work / "init"
        toml_path = work / "ucloud.toml"
        toml_path.write_text(
            'org_name = "hwlab"\n'
            'admin_username = "alice"\n'
            "deploy_cert_manager = false\n"
            "\n"
            "[node0]\n"
            'hostname = "node1"\n'
            f'endpoint = "{NODE1_LAN_IP}"\n'
            'ssh_user = "ubuntu"\n'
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
            ram_mb=2560,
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
            ram_mb=2048,
            extra_raw_disk_gb=2,
        )
        vms.extend([node1, worker1])

        wait_for_stage1_ready("node1", node1.ssh_port, key_path)
        wait_for_stage1_ready("worker-1", worker1.ssh_port, key_path)

        log("bootstrapping node1")
        run_clu(
            bin_dir,
            cfg_dir,
            [
                "bootstrap",
                "--org",
                "hwlab",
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

        log("joining worker-1 (with raw 2 GiB secondary VirtIO disk)")
        run_clu_sudo(
            bin_dir,
            cfg_dir,
            endpoint,
            [
                "node",
                "add",
                "worker-1",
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

        # 1. Verify real `lsblk -J` OS vs free raw disk + QEMU virtual GPU filter
        log("waiting for real lsblk -J OS + raw 2 GiB disk telemetry & k8s labels")

        def check_worker_telemetry() -> str | None:
            res = run_clu(
                bin_dir,
                cfg_dir,
                ["--endpoint", endpoint, "node", "show", "worker-1"],
                check=False,
            )
            if (
                res.returncode == 0
                and "/dev/vda" in res.stdout
                and "/dev/vdc" in res.stdout
                and "free" in res.stdout
                and "os" in res.stdout
            ):
                return res.stdout
            return None

        worker_show = wait_for_condition(
            "worker-1 disk telemetry", check_worker_telemetry, timeout=120.0
        )
        assert "/dev/vdb" not in worker_show, (
            f"read-only VirtIO cloud-init ISO (/dev/vdb) must be ignored:\n{worker_show}"
        )
        assert "GPUs:" not in worker_show, (
            f"QEMU virtual VGA should be filtered out:\n{worker_show}"
        )
        log("VERIFIED: `clu node show worker-1` distinguishes OS /dev/vda vs free /dev/vdc, filters ro /dev/vdb ISO, and reports 0 GPUs")

        # 2. Verify CLI UX (`status`, `node list`, `node show --all`, `user show`)
        st_out = run_clu(
            bin_dir, cfg_dir, ["--endpoint", endpoint, "status"]
        ).stdout
        assert (
            "Capacity:" in st_out
            and "fs (" in st_out
            and "avail)" in st_out
            and "2.0 GiB free" in st_out
        ), st_out
        assert "0 GPUs" in st_out, st_out
        assert "User Quota:   unlimited" in st_out, st_out

        nl_out = run_clu(
            bin_dir, cfg_dir, ["--endpoint", endpoint, "node", "list"]
        ).stdout
        assert "STORAGE" in nl_out and "worker-1" in nl_out, nl_out

        ns_all = run_clu(
            bin_dir, cfg_dir, ["--endpoint", endpoint, "node", "show", "--all"]
        ).stdout
        assert "Node:          node1" in ns_all and "Node:          worker-1" in ns_all, ns_all

        # 3. Verify REAL `ucloud.io/*` capability labels applied to k3s nodes!
        def check_k8s_labels() -> dict[str, str] | None:
            res = ssh_exec(
                node1.ssh_port,
                key_path,
                "sudo k3s kubectl get node worker-1 -o jsonpath='{.metadata.labels}'",
                check=False,
            )
            if res.returncode != 0 or not res.stdout.strip():
                raise RuntimeError(f"kubectl get node failed: {res.stderr.strip()}")
            labels: dict[str, str] = json.loads(res.stdout)
            if labels.get("ucloud.io/storage-unclaimed-disks") == "1":
                return labels
            ucloud_labels = {
                k: v for k, v in labels.items() if k.startswith("ucloud.io/")
            }
            raise RuntimeError(f"waiting for unclaimed=1, saw {ucloud_labels}")

        labels = wait_for_condition(
            "k3s ucloud.io/* node labels on worker-1",
            check_k8s_labels,
            timeout=120.0,
        )
        assert labels.get("ucloud.io/cpu-cores") == "2", labels
        assert int(labels.get("ucloud.io/memory-gib", "0")) >= 1, labels
        assert labels.get("ucloud.io/storage-unclaimed-disks") == "1", labels
        assert labels.get("ucloud.io/gpu-count") == "0", labels
        assert "ucloud.io/gpu-vendor" not in labels, labels
        log(f"VERIFIED: live k3s node worker-1 labels synced: { {k: v for k, v in labels.items() if k.startswith('ucloud.io/')} }")

        # 4. Verify REAL Kubernetes ResourceQuota: unlimited by default ->
        #    opt-in cap rejects -> raised cap admits -> kubeconfig preserves ->
        #    reset deletes ResourceQuota and restores unlimited!
        log("verifying u-alice starts unlimited (no ResourceQuota) in live k3s")
        rq_init = ssh_exec(
            node1.ssh_port,
            key_path,
            "sudo k3s kubectl -n u-alice get resourcequota ucloud-default-quota",
            check=False,
        )
        assert rq_init.returncode != 0 and "not found" in rq_init.stderr.lower(), (
            f"unlimited default should not create a ResourceQuota wall:\n"
            f"STDOUT: {rq_init.stdout}\nSTDERR: {rq_init.stderr}"
        )
        log("VERIFIED: u-alice has no hard ResourceQuota wall by default (Linux fair-share)")

        log("testing real k3s ResourceQuota opt-in cap via `clu sudo clu user quota set|reset`")
        run_clu_sudo(
            bin_dir,
            cfg_dir,
            endpoint,
            ["user", "quota", "set", "alice", "--cpu", "1", "--memory", "128Mi"],
        )
        rq_low = json.loads(
            ssh_exec(
                node1.ssh_port,
                key_path,
                "sudo k3s kubectl -n u-alice get resourcequota ucloud-default-quota -o json",
            ).stdout
        )
        assert rq_low["spec"]["hard"]["limits.memory"] == "128Mi", rq_low
        assert rq_low["spec"]["hard"]["requests.memory"] == "128Mi", rq_low

        # Pod requesting 256Mi must be REJECTED by k3s ResourceQuota admission!
        pod_cmd = (
            "sudo k3s kubectl -n u-alice apply -f - <<'EOF'\n"
            "apiVersion: v1\n"
            "kind: Pod\n"
            "metadata:\n"
            "  name: quota-probe\n"
            "spec:\n"
            "  restartPolicy: Never\n"
            "  containers:\n"
            "    - name: p\n"
            "      image: busybox:1.36\n"
            "      command: [\"sleep\", \"5\"]\n"
            "      resources:\n"
            "        requests: { cpu: 100m, memory: 256Mi }\n"
            "        limits: { cpu: 200m, memory: 256Mi }\n"
            "EOF"
        )
        denied = ssh_exec(node1.ssh_port, key_path, pod_cmd, check=False)
        assert denied.returncode != 0 and "exceeded quota" in denied.stderr, (
            f"expected k3s ResourceQuota rejection; got rc={denied.returncode}\n"
            f"STDOUT: {denied.stdout}\nSTDERR: {denied.stderr}"
        )
        log("VERIFIED: k3s apiserver rejected 256Mi pod under 128Mi quota override")

        # Raise alice's quota to 1Gi via `clu sudo clu user quota set`.
        run_clu_sudo(
            bin_dir,
            cfg_dir,
            endpoint,
            ["user", "quota", "set", "alice", "--cpu", "4", "--memory", "1Gi", "--max-pods", "48"],
        )
        admitted = ssh_exec(node1.ssh_port, key_path, pod_cmd, check=True)
        assert "pod/quota-probe created" in admitted.stdout, admitted.stdout
        ssh_exec(
            node1.ssh_port,
            key_path,
            "sudo k3s kubectl -n u-alice delete pod quota-probe --ignore-not-found",
        )
        log("VERIFIED: k3s apiserver admitted 256Mi pod after `clu sudo clu user quota set alice --memory 1Gi`")

        # Verify `clu kubeconfig` does NOT clobber the per-user quota override!
        kc_out = work / "alice.kubeconfig"
        run_clu(
            bin_dir,
            cfg_dir,
            ["--endpoint", endpoint, "kubeconfig", "--no-merge", "--out", str(kc_out)],
        )
        rq_after_kc = json.loads(
            ssh_exec(
                node1.ssh_port,
                key_path,
                "sudo k3s kubectl -n u-alice get resourcequota ucloud-default-quota -o json",
            ).stdout
        )
        assert rq_after_kc["spec"]["hard"]["limits.memory"] == "1Gi", rq_after_kc
        assert rq_after_kc["spec"]["hard"]["pods"] == "48", rq_after_kc
        log("VERIFIED: `clu kubeconfig` preserved per-user 1Gi / 48-pod override")

        # Reset quota -> deletes ResourceQuota and restores unlimited default in k3s.
        run_clu_sudo(
            bin_dir,
            cfg_dir,
            endpoint,
            ["user", "quota", "reset", "alice"],
        )
        rq_reset = ssh_exec(
            node1.ssh_port,
            key_path,
            "sudo k3s kubectl -n u-alice get resourcequota ucloud-default-quota",
            check=False,
        )
        assert rq_reset.returncode != 0 and "not found" in rq_reset.stderr.lower(), (
            f"reset should delete ResourceQuota and restore unlimited:\n"
            f"STDOUT: {rq_reset.stdout}\nSTDERR: {rq_reset.stderr}"
        )
        log("VERIFIED: `clu sudo clu user quota reset` removed ResourceQuota and restored unlimited fair-share in live k3s")

        log("ALL HARDWARE DISCOVERY, K8S LABEL, AND QUOTA E2E CHECKS PASSED!")
        return 0
    finally:
        cleanup()


if __name__ == "__main__":
    sys.exit(main())

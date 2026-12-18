#!/usr/bin/env python3
"""Rootless 3-VM QEMU/KVM E2E harness for Ulti-cloud on Ubuntu 24.04 LTS.

Boots three Ubuntu 24.04 LTS VMs (node1, node2, worker-1) simultaneously using
the ACTUAL secret-free Stage 1 cloud-init.yaml emitted by `clu init`, then
exercises the full two-stage production flow:
  1. `clu init` (Org Root 24-word recovery sheet + secret-free Stage 1 cloud-init)
  2. `clu bootstrap --ssh ...` on node1 (Stage 2 local Ansible + CSR ceremony,
     zero private keys over wire, ucloud-etcd, ucloud-ctl, k3s, cert-manager,
     wg0, nftables IMDS drop, clud)
  3. Live Kubernetes cert-manager `Certificate` issued via `ClusterIssuer: ucloud-ca`
  4. `clu node add worker-1 --ssh ...` (Stage 2 local Ansible + ML-KEM-1024 PSK)
     while Cluster 0 remains in single-node mode
  5. Rejection of `clu node add node2 --role controller` before `enable-ha`
  6. `clu cluster enable-ha` (permanent one-way SingleNode -> HA switch)
  7. `clu node add node2 --role controller --ssh ...` (per-controller CA CSR
     ceremony, ucloud-etcd Raft quorum expansion, k3s HA server, WireGuard PSK)
  8. Cross-controller mTLS & multi-CA auth (user enrolled on node2 authenticates
     on node1; all 3 nodes Ready in k3s)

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
RECOVERY_PASS = "e2e-recovery-passphrase"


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
    node1_ssh: int, key_path: Path, expected: list[str], timeout: float = 120.0
) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        res = ssh_exec(
            node1_ssh,
            key_path,
            "sudo k3s kubectl get nodes --no-headers",
            check=False,
        )
        if res.returncode == 0:
            ready_map: dict[str, bool] = {}
            for line in res.stdout.splitlines():
                parts = line.split()
                if len(parts) >= 2:
                    ready_map[parts[0]] = parts[1] == "Ready"
            if all(ready_map.get(name, False) for name in expected):
                log(f"k3s nodes Ready:\n{res.stdout.strip()}")
                return
        time.sleep(4)
    raise RuntimeError(f"k3s nodes did not all reach Ready: {expected}")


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
        run_cmd(["nice", "cargo", "build", "--workspace"], cwd=REPO_ROOT)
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
        pubkey_path = work / "e2e_ed25519.pub"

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
        assert (init_out / "paper-backup.txt").exists()

        # Boot all 3 VMs simultaneously using the SAME secret-free Stage 1 cloud-init.
        mcast_port = find_free_port()
        node1_ssh = find_free_port()
        node1_api = find_free_port()
        worker1_ssh = find_free_port()
        node2_ssh = find_free_port()
        node2_api = find_free_port()

        iso1 = make_seed_iso(work, "node1", NODE1_LAN_IP, "10", stage1_ci)
        isow = make_seed_iso(work, "worker-1", WORKER1_LAN_IP, "11", stage1_ci)
        iso2 = make_seed_iso(work, "node2", NODE2_LAN_IP, "12", stage1_ci)

        vms.append(
            QemuVm(
                "node1",
                base_img,
                work,
                iso1,
                node1_ssh,
                node1_api,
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
                isow,
                worker1_ssh,
                None,
                mcast_port,
                "11",
                ram_mb=2048,
            )
        )
        vms.append(
            QemuVm(
                "node2",
                base_img,
                work,
                iso2,
                node2_ssh,
                node2_api,
                mcast_port,
                "12",
                ram_mb=2560,
            )
        )

        wait_for_stage1_ready("node1", node1_ssh, key_path)
        wait_for_stage1_ready("worker-1", worker1_ssh, key_path)
        wait_for_stage1_ready("node2", node2_ssh, key_path)

        # Wave 2: Stage 2 local-Ansible CSR bootstrap on node1.
        endpoint1 = f"https://127.0.0.1:{node1_api}"
        endpoint2 = f"https://127.0.0.1:{node2_api}"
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
        log("joining worker-1 via Stage 2 local Ansible")
        run_clu(
            bin_dir,
            admin_cfg,
            [
                "--endpoint",
                endpoint1,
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
        wait_for_k8s_nodes_ready(node1_ssh, key_path, ["node1", "worker-1"])

        # Verify ML-KEM-1024 WireGuard preshared key is applied on both peers.
        time.sleep(7)
        wg1 = ssh_exec(node1_ssh, key_path, "sudo wg show wg0").stdout
        wgw = ssh_exec(worker1_ssh, key_path, "sudo wg show wg0").stdout
        assert "preshared key:" in wg1, f"node1 missing WG PSK:\n{wg1}"
        assert "preshared key:" in wgw, f"worker-1 missing WG PSK:\n{wgw}"

        # Cluster 0 MUST still be in single-node mode after adding a worker.
        st_w = run_clu(bin_dir, admin_cfg, ["--endpoint", endpoint1, "status"])
        assert "HA Mode:      single-node" in st_w.stdout

        # Adding a controller BEFORE `clu cluster enable-ha` MUST fail cleanly.
        blocked = run_clu(
            bin_dir,
            admin_cfg,
            [
                "--endpoint",
                endpoint1,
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

        # Flip the permanent one-way HA switch.
        log("flipping permanent one-way HA switch (`clu cluster enable-ha`)")
        run_clu(
            bin_dir,
            admin_cfg,
            [
                "--endpoint",
                endpoint1,
                "cluster",
                "enable-ha",
                "--yes",
                "--passphrase",
                RECOVERY_PASS,
            ],
        )

        # Join node2 as an HA controller via Stage 2 CSR ceremony.
        log("joining HA controller node2 via Stage 2 local-Ansible CSR ceremony")
        run_clu(
            bin_dir,
            admin_cfg,
            [
                "--endpoint",
                endpoint1,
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
        )

        ssh_exec(
            node2_ssh,
            key_path,
            "systemctl is-active ucloud-etcd ucloud-ctl k3s clud",
        )

        # Verify ucloud-etcd Raft has both node1 and node2.
        etcd_members = ssh_exec(
            node1_ssh,
            key_path,
            "sudo etcdctl --endpoints=https://127.0.0.1:2399 "
            "--cacert=/var/lib/ucloud/ctl/ca.crt "
            "--cert=/var/lib/ucloud/ctl/etcd-client.crt "
            "--key=/var/lib/ucloud/ctl/etcd-client.key member list",
        ).stdout
        log(f"ucloud-etcd Raft members:\n{etcd_members.strip()}")
        assert "node1" in etcd_members and "node2" in etcd_members

        # Verify all 3 Kubernetes nodes are Ready.
        wait_for_k8s_nodes_ready(
            node1_ssh, key_path, ["node1", "node2", "worker-1"]
        )

        # Verify node1-issued founding admin authenticates directly on node2!
        st_n2 = run_clu(bin_dir, admin_cfg, ["--endpoint", endpoint2, "status"])
        log(f"Cluster 0 HA status queried from node2:\n{st_n2.stdout}")
        assert "HA Mode:      ha (2/2 controllers ready" in st_n2.stdout

        # Cross-controller user enrollment + multi-CA auth:
        # Create bob on node1, enroll bob on node2 (signed by node2's local
        # Identity CA!), then issue bob's service cert on node1!
        invite_file = work / "bob.invite"
        run_clu(
            bin_dir,
            admin_cfg,
            [
                "--endpoint",
                endpoint1,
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
            ["--endpoint", endpoint2, "enroll", str(invite_file)],
        )
        run_clu(
            bin_dir,
            bob_cfg,
            [
                "--endpoint",
                endpoint1,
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
                endpoint1,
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

        log("ALL 3-VM LIVE KVM E2E ASSERTIONS PASSED!")
        return 0
    finally:
        cleanup()


if __name__ == "__main__":
    raise SystemExit(main())

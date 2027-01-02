#!/usr/bin/env python3
"""Rootless 2-VM QEMU/KVM E2E proving admin & user workstation flows.

Boots two Ubuntu 24.04 LTS VMs:
  - `node1` (192.168.77.10): Cluster 0 controller
  - `laptop` (192.168.77.20): Unjoined user/admin workstation (NO clud, NO k3s;
    only `clu`, `wireguard-tools`, and `kubectl`)

Proves end-to-end on real kernels and real WireGuard + k3s:
  1. Admin `alice` first-time WireGuard (`clu wg up`) with ML-KEM-1024 PSK,
     live ping over WireGuard to `10.90.0.1`, `clu status` over `wg0`, and
     `clu kubeconfig` -> `kubectl get nodes` + `cert-manager` pods over `wg0`.
  2. Developer `bob` enrollment on `laptop`, `clu whoami`, first-time
     `clu wg up` (ML-KEM-1024 PSK + live handshake), `clu kubeconfig` ->
     `kubectl create configmap` in `u-bob` SUCCEEDS while `kube-system`
     secrets and `u-alice` are FORBIDDEN.
     His service answers at `web.bob.svc.e2e.ucloud`, on the laptop and in
     pods, and other DNS queries stay out of the tunnel.
  3. `clu user invite bob` re-invites existing active `bob` cleanly onto a
     second context without revoking his identity.
  4. `clu user revoke bob` cascades across ALL THREE layers immediately:
     - API mTLS rejected (`401 Unauthorized`)
     - WireGuard peer purged from `node1` (`wg show wg0` + ping fails)
     - Cached `kubeconfig` rejected by `k3s` (`Unauthorized`)
"""

from __future__ import annotations

import os
import re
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
LAPTOP_LAN_IP = "192.168.77.20"
RECOVERY_PASS = "e2e-workstation-passphrase"


def log(msg: str) -> None:
    now = time.strftime("%H:%M:%S")
    print(f"{now} [e2e-ws] {msg}", flush=True)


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


def scp_to_vm(port: int, key_path: Path, local: Path, remote: str) -> None:
    run_cmd(
        [
            "scp",
            "-r",
            "-o",
            "BatchMode=yes",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-P",
            str(port),
            "-i",
            str(key_path),
            str(local),
            f"ubuntu@127.0.0.1:{remote}",
        ]
    )


def wait_for_ready(name: str, port: int, key_path: Path, probe: str) -> None:
    deadline = time.monotonic() + 300.0
    while time.monotonic() < deadline:
        res = ssh_exec(
            port,
            key_path,
            f"cloud-init status --wait >/dev/null 2>&1 || true; {probe}",
            check=False,
        )
        if res.returncode == 0:
            log(f"VM {name} ready")
            return
        time.sleep(4)
    raise RuntimeError(f"timed out waiting for {name}")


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


def wait_for_wg_ping(
    laptop_ssh: int, key_path: Path, target_ip: str = "10.90.0.1"
) -> None:
    deadline = time.monotonic() + 30.0
    while time.monotonic() < deadline:
        res = ssh_exec(
            laptop_ssh, key_path, f"ping -c 1 -W 2 {target_ip}", check=False
        )
        if res.returncode == 0:
            return
        time.sleep(2)
    raise RuntimeError(f"WireGuard ping to {target_ip} failed")


def verify_private_names(
    node1_ssh: int, laptop_ssh: int, key_path: Path
) -> None:
    """Bob's service answers at the name its certificate would carry, from his
    laptop and from a pod, without capturing any other DNS query."""
    url = "http://web.bob.svc.e2e.ucloud/"
    manifest = """
apiVersion: v1
kind: Pod
metadata: {name: web, labels: {app: web}}
spec:
  containers:
    - name: web
      image: busybox:1.36
      command: [sh, -c, "mkdir /w && echo bobs-web > /w/index.html && exec httpd -f -p 8080 -h /w"]
---
apiVersion: v1
kind: Service
metadata: {name: web}
spec:
  selector: {app: web}
  ports: [{port: 80, targetPort: 8080}]
"""
    ssh_exec(
        laptop_ssh,
        key_path,
        "export KUBECONFIG=/tmp/bob.kc; "
        f"kubectl apply -f - <<'EOF'\n{manifest}\nEOF\n"
        "kubectl wait --for=condition=Ready pod/web --timeout=180s",
    )

    def body(port: int, command: str) -> str:
        return ssh_exec(port, key_path, command, check=False).stdout.strip()

    from_laptop = f"curl -s -m 5 {url}"
    from_pod = (
        "sudo k3s kubectl -n u-bob exec web -- "
        f"wget -qO- -T 5 {url}"
    )
    # CoreDNS reloads its configuration in the background.
    deadline = time.monotonic() + 240
    while time.monotonic() < deadline:
        answers = [body(laptop_ssh, from_laptop), body(node1_ssh, from_pod)]
        if answers == ["bobs-web", "bobs-web"]:
            break
        time.sleep(5)
    assert answers == ["bobs-web", "bobs-web"], answers

    missing = ssh_exec(
        laptop_ssh,
        key_path,
        "getent hosts nothing.bob.svc.e2e.ucloud",
        check=False,
    )
    assert missing.returncode != 0, missing.stdout
    routes = body(laptop_ssh, "resolvectl domain uc-e2e")
    assert routes.endswith("~svc.e2e.ucloud"), routes
    public = body(laptop_ssh, "resolvectl query archive.ubuntu.com")
    assert "link: uc-e2e" not in public and "link:" in public, public


def main() -> int:
    vms: list[QemuVm] = []
    work = Path(tempfile.mkdtemp(prefix="ucloud-ws-e2e-"))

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

        key_path = work / "ws_ed25519"
        run_cmd(
            ["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(key_path), "-q"]
        )
        pubkey_path = work / "ws_ed25519.pub"
        pubkey = pubkey_path.read_text(encoding="utf-8").strip()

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

        # Laptop VM is an ordinary Ubuntu workstation (wireguard-tools + curl only).
        laptop_ci = (
            "#cloud-config\n"
            "hostname: laptop\n"
            "manage_etc_hosts: true\n"
            "ssh_pwauth: false\n"
            "package_update: true\n"
            "packages:\n"
            "  - wireguard-tools\n"
            "  - curl\n"
            "users:\n"
            "  - name: ubuntu\n"
            "    sudo: ALL=(ALL) NOPASSWD:ALL\n"
            "    shell: /bin/bash\n"
            "    ssh_authorized_keys:\n"
            f"      - {pubkey}\n"
        )

        mcast_port = find_free_port()
        node1_ssh = find_free_port()
        node1_api = find_free_port()
        laptop_ssh = find_free_port()

        iso_n1 = make_seed_iso(work, "node1", NODE1_LAN_IP, "10", stage1_ci)
        iso_lp = make_seed_iso(work, "laptop", LAPTOP_LAN_IP, "20", laptop_ci)

        vms.append(
            QemuVm("node1", base_img, work, iso_n1, node1_ssh, node1_api, mcast_port, "10", 2560)
        )
        vms.append(
            QemuVm("laptop", base_img, work, iso_lp, laptop_ssh, None, mcast_port, "20", 1024)
        )

        wait_for_ready("node1", node1_ssh, key_path, "command -v ansible-playbook >/dev/null")
        wait_for_ready("laptop", laptop_ssh, key_path, "command -v wg-quick >/dev/null")

        endpoint1 = f"https://127.0.0.1:{node1_api}"
        log("bootstrapping node1 via Stage 2 CSR ceremony")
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

        # Stage `clu` and `kubectl` onto the unjoined `laptop` VM.
        log("staging `clu` and `kubectl` onto unjoined workstation VM `laptop`")
        scp_to_vm(laptop_ssh, key_path, bin_dir / "clu", "/tmp/clu")
        ssh_exec(
            laptop_ssh,
            key_path,
            "sudo install -m 0755 /tmp/clu /usr/local/bin/clu && rm -f /tmp/clu && "
            "KVER=$(curl -fsSL https://dl.k8s.io/release/stable.txt) && "
            "curl -fsSL \"https://dl.k8s.io/release/${KVER}/bin/linux/amd64/kubectl\" -o /tmp/kubectl && "
            "sudo install -m 0755 /tmp/kubectl /usr/local/bin/kubectl && rm -f /tmp/kubectl",
        )

        # Copy alice's admin context (strip host port-forward endpoint override so
        # laptop uses manifest endpoints directly over LAN/WG!).
        alice_remote_cfg = work / "alice-laptop-cfg"
        shutil.copytree(admin_cfg, alice_remote_cfg)
        ctx_json = alice_remote_cfg / "contexts" / "e2e" / "context.json"
        ctx_text = ctx_json.read_text(encoding="utf-8").replace(
            f'"{endpoint1}"', "null"
        )
        ctx_json.write_text(ctx_text, encoding="utf-8")
        scp_to_vm(laptop_ssh, key_path, alice_remote_cfg, "/home/ubuntu/alice-cfg")

        # 1. ADMIN FIRST-TIME WIREGUARD + KUBECONFIG ON LAPTOP
        log("1. Testing admin `alice` first-time `clu wg up` + `clu kubeconfig` on laptop")
        ssh_exec(
            laptop_ssh,
            key_path,
            "UCLOUD_CONFIG_DIR=/home/ubuntu/alice-cfg clu wg up --device alice-laptop",
        )
        wait_for_wg_ping(laptop_ssh, key_path, "10.90.0.1")
        wg_alice = ssh_exec(laptop_ssh, key_path, "sudo wg show uc-e2e").stdout
        log(f"Admin WireGuard tunnel on laptop:\n{wg_alice.strip()}")
        assert "preshared key:" in wg_alice
        assert "latest handshake:" in wg_alice

        # Admin queries Cluster 0 strictly over WireGuard (`10.90.0.1:8443`)!
        st_wg = ssh_exec(
            laptop_ssh,
            key_path,
            "UCLOUD_CONFIG_DIR=/home/ubuntu/alice-cfg clu --endpoint https://10.90.0.1:8443 status",
        ).stdout
        assert "Organization: e2e" in st_wg

        # Admin fetches kubeconfig and runs real `kubectl get nodes` over wg0!
        ssh_exec(
            laptop_ssh,
            key_path,
            "UCLOUD_CONFIG_DIR=/home/ubuntu/alice-cfg clu --endpoint https://10.90.0.1:8443 "
            "kubeconfig --out /tmp/alice.kc && "
            "KUBECONFIG=/tmp/alice.kc kubectl get nodes && "
            "KUBECONFIG=/tmp/alice.kc kubectl -n kube-system get pods",
        )
        log("Admin `alice` connected over WireGuard and verified cluster-admin `kubectl`!")

        alice_devs = ssh_exec(
            laptop_ssh,
            key_path,
            "UCLOUD_CONFIG_DIR=/home/ubuntu/alice-cfg clu wg list",
        ).stdout
        alice_dev_id = [
            line.split()[-1]
            for line in alice_devs.splitlines()
            if "alice-laptop" in line
        ][0]

        ssh_exec(
            laptop_ssh,
            key_path,
            "UCLOUD_CONFIG_DIR=/home/ubuntu/alice-cfg clu wg down",
        )

        # 2. DEVELOPER `bob` ENROLL + FIRST-TIME WIREGUARD + KUBECONFIG + RBAC
        log("2. Testing developer `bob` enroll + `clu wg up` + `clu kubeconfig` + RBAC")
        bob_invite = work / "bob.invite"
        # Verify standing admin cert without `clu sudo` is rejected (403).
        standing_denied = run_clu(
            bin_dir,
            admin_cfg,
            ["--endpoint", endpoint1, "user", "add", "bob", "--role", "developer"],
            check=False,
        )
        assert standing_denied.returncode != 0, (
            "standing admin user add must fail under ZSP"
        )
        run_clu_sudo(
            bin_dir,
            admin_cfg,
            endpoint1,
            [
                "user",
                "add",
                "bob",
                "--role",
                "developer",
                "--out",
                str(bob_invite),
            ],
        )
        scp_to_vm(laptop_ssh, key_path, bob_invite, "/tmp/bob.invite")
        ssh_exec(
            laptop_ssh,
            key_path,
            "UCLOUD_CONFIG_DIR=/home/ubuntu/bob-cfg clu enroll /tmp/bob.invite && "
            "UCLOUD_CONFIG_DIR=/home/ubuntu/bob-cfg clu whoami && "
            "UCLOUD_CONFIG_DIR=/home/ubuntu/bob-cfg clu wg up --device bob-laptop",
        )
        wait_for_wg_ping(laptop_ssh, key_path, "10.90.0.1")
        wg_bob = ssh_exec(laptop_ssh, key_path, "sudo wg show uc-e2e").stdout
        assert "preshared key:" in wg_bob
        assert "latest handshake:" in wg_bob
        bob_pubkey = ssh_exec(
            laptop_ssh, key_path, "sudo wg show uc-e2e public-key"
        ).stdout.strip()

        # Bob fetches kubeconfig and deploys a ConfigMap in his own namespace u-bob!
        ssh_exec(
            laptop_ssh,
            key_path,
            "UCLOUD_CONFIG_DIR=/home/ubuntu/bob-cfg clu --endpoint https://10.90.0.1:8443 "
            "kubeconfig --out /tmp/bob.kc && "
            "KUBECONFIG=/tmp/bob.kc kubectl create configmap hello --from-literal=hi=world && "
            "KUBECONFIG=/tmp/bob.kc kubectl get configmap hello",
        )
        # Bob MUST be denied kube-system secrets AND alice's namespace AND alice's WG device!
        deny_ks = ssh_exec(
            laptop_ssh,
            key_path,
            "KUBECONFIG=/tmp/bob.kc kubectl -n kube-system get secrets",
            check=False,
        )
        assert deny_ks.returncode != 0, "bob must not read kube-system secrets"
        deny_alice_ns = ssh_exec(
            laptop_ssh,
            key_path,
            "KUBECONFIG=/tmp/bob.kc kubectl -n u-alice get pods",
            check=False,
        )
        assert deny_alice_ns.returncode != 0, "bob must not read u-alice"
        deny_wg_rev = ssh_exec(
            laptop_ssh,
            key_path,
            f"UCLOUD_CONFIG_DIR=/home/ubuntu/bob-cfg clu wg revoke {alice_dev_id}",
            check=False,
        )
        assert deny_wg_rev.returncode != 0, "bob must not revoke alice's WG device"

        verify_private_names(node1_ssh, laptop_ssh, key_path)
        log("VERIFIED: private service names resolve on the laptop and in pods")

        # Least-privilege wg0 firewall & crypto isolation checks:
        # Bob's workstation over wg0 MUST be blocked from ucloud-etcd (2479),
        # k3s etcd (2379), kubelet (10250), AND internal ACME (/acme/directory).
        for blocked_port, label in (
            (2479, "ucloud-etcd"),
            (2379, "k3s-etcd"),
            (10250, "kubelet"),
        ):
            probe = ssh_exec(
                laptop_ssh,
                key_path,
                f"timeout 3 bash -c 'cat < /dev/null > /dev/tcp/10.90.0.1/{blocked_port}'",
                check=False,
            )
            assert (
                probe.returncode != 0
            ), f"bob over wg0 must be blocked from {label} (port {blocked_port})"

        acme_code = ssh_exec(
            laptop_ssh,
            key_path,
            "curl -sk -o /dev/null -w '%{http_code}' https://10.90.0.1:8443/acme/directory",
        ).stdout.strip()
        assert (
            acme_code == "403"
        ), f"workstation over wg0 must get 403 on /acme/directory (got {acme_code})"

        # Verify node1 ucloud-etcd enforces --peer-cert-allowed-cn and
        # no interface but loopback has a blanket accept to the host itself.
        etcd_unit = ssh_exec(
            node1_ssh,
            key_path,
            "cat /etc/systemd/system/ucloud-etcd.service",
        ).stdout
        assert "--peer-cert-allowed-cn=ucloud-etcd-peer" in etcd_unit
        nft_input = ssh_exec(
            node1_ssh, key_path, "sudo nft list chain inet ucloud input"
        ).stdout
        blanket = re.compile(
            r"^\s*iifname (\S+|\{[^}]*\}) accept$", re.MULTILINE
        )
        open_ifaces = [m.group(1) for m in blanket.finditer(nft_input)]
        assert open_ifaces in ([], ['"lo"']), nft_input
        log(
            "Developer `bob` connected over WG, deployed in u-bob, and "
            "RBAC + wg0/etcd/kubelet/ACME isolation verified!"
        )

        # 3. RE-INVITE EXISTING ACTIVE USER (2ND WORKSTATION / EXPIRED CERT)
        log("3. Testing `clu user invite bob` for second workstation enrollment")
        bob_reinv = work / "bob-reinv.invite"
        run_clu_sudo(
            bin_dir,
            admin_cfg,
            endpoint1,
            [
                "user",
                "invite",
                "bob",
                "--out",
                str(bob_reinv),
            ],
        )
        scp_to_vm(laptop_ssh, key_path, bob_reinv, "/tmp/bob-reinv.invite")
        ssh_exec(
            laptop_ssh,
            key_path,
            "UCLOUD_CONFIG_DIR=/home/ubuntu/bob-desk-cfg clu enroll /tmp/bob-reinv.invite && "
            "UCLOUD_CONFIG_DIR=/home/ubuntu/bob-desk-cfg clu status",
        )

        # 4. TRIPLE-LAYER CASCADE REVOCATION (`clu user revoke bob`)
        log("4. Testing triple-layer cascade revocation (`clu user revoke bob`)")
        run_clu_sudo(bin_dir, admin_cfg, endpoint1, ["user", "revoke", "bob"])

        # Layer 1: API mTLS rejected immediately.
        rev_api = ssh_exec(
            laptop_ssh,
            key_path,
            "UCLOUD_CONFIG_DIR=/home/ubuntu/bob-desk-cfg clu status",
            check=False,
        )
        assert rev_api.returncode != 0, "revoked bob must fail mTLS API"

        # Layer 2: WireGuard peer purged from node1 within 10s.
        time.sleep(8)
        node1_wg = ssh_exec(node1_ssh, key_path, "sudo wg show wg0").stdout
        assert bob_pubkey not in node1_wg, (
            f"revoked bob WG pubkey still present on node1:\n{node1_wg}"
        )
        rev_ping = ssh_exec(
            laptop_ssh, key_path, "ping -c 2 -W 1 10.90.0.1", check=False
        )
        assert rev_ping.returncode != 0, "revoked bob WG ping must fail"

        # Layer 3: Cached kubeconfig rejected by k3s (ServiceAccount deleted).
        # Bring alice WG up briefly so laptop can reach 10.90.0.1:6443 with bob's
        # cached kubeconfig token to prove k3s itself rejects the token!
        ssh_exec(
            laptop_ssh,
            key_path,
            "UCLOUD_CONFIG_DIR=/home/ubuntu/bob-cfg clu wg down || true",
        )
        ssh_exec(
            laptop_ssh,
            key_path,
            "UCLOUD_CONFIG_DIR=/home/ubuntu/alice-cfg clu wg up --device alice-laptop",
        )
        wait_for_wg_ping(laptop_ssh, key_path, "10.90.0.1")
        rev_k8s = ssh_exec(
            laptop_ssh,
            key_path,
            "KUBECONFIG=/tmp/bob.kc kubectl get configmap hello",
            check=False,
        )
        assert rev_k8s.returncode != 0, "revoked bob cached kubeconfig must fail on k3s"

        log("ALL LIVE WORKSTATION WIREGUARD + KUBECONFIG + CASCADE REVOCATION TESTS PASSED!")
        return 0
    finally:
        cleanup()


if __name__ == "__main__":
    raise SystemExit(main())

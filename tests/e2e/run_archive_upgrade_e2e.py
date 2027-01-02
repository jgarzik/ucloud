#!/usr/bin/env python3
"""Rootless 3-VM QEMU/KVM cluster upgrade from a signed package archive.

Covers the upgrade path that admins use (`clu update`, then `clu upgrade`)
with one worker powered off:

  1. Boots a controller and two workers, with Longhorn running on all three.
  2. Publishes a signed offline archive with a newer `ucloud-node` and a new
     `k3s` build, and makes it the only package source.
  3. Powers off `worker-2` and upgrades. The upgrade must finish by itself,
     through the self-upgrade, the drains and the Longhorn checks, and must
     report that `worker-2` was skipped.
  4. Powers `worker-2` back on. It must upgrade with no admin action, end up
     schedulable, and leave the other nodes alone.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from run_upgrade_e2e import (
    NODE1_LAN_IP,
    RECOVERY_PASS,
    REPO_ROOT,
    WORKER1_LAN_IP,
    WORKER2_LAN_IP,
    QemuVm,
    build_deb,
    ensure_base_image,
    ensure_longhorn_image_cache,
    ensure_traefik_image_cache,
    find_free_port,
    log,
    make_seed_iso,
    run_clu,
    run_clu_sudo,
    run_cmd,
    ssh_exec,
    stage_k3s_image_cache,
    wait_for_stage1_ready,
    wait_for_status_contains,
)

OLD_VERSION = "0.1.0-e2e.1"
NEW_VERSION = "0.1.0-e2e.2"
# The same k3s binary under a newer build number: a real install, restart and
# drain without downloading a second release.
NEW_K3S_VERSION = "v1.37.4+k3s2"
ARCHIVE_REPO = "e2e/dist-ucloud"
NODE_IPS = {
    "node1": NODE1_LAN_IP,
    "worker-1": WORKER1_LAN_IP,
    "worker-2": WORKER2_LAN_IP,
}

PRESEED = f"""\
org_name = "e2e"
org_domain = "e2e.ucloud"
admin_username = "alice"
deploy_cert_manager = false

[node0]
hostname = "node1"
endpoint = "{NODE1_LAN_IP}"
ssh_user = "ubuntu"
keep_breakglass_ssh = true
delivery = "cloud-init"
host_os = "ubuntu2404-lts"

[network]
wireguard_cidr = "10.90.0.0/16"
wireguard_port = 51820
pod_cidr = "10.91.0.0/16"
service_cidr = "10.92.0.0/16"
api_port = 8443
expose_external_api = true

[maintenance]
unattended_upgrades = true
auto_reboot = false
window_utc = "03:00-05:00"
max_concurrent_nodes = 1

[storage]
phase1_local_path = true
distributed_block_engine = "longhorn"
auto_enable_distributed_min_nodes = 2
"""


def wait_until(
    what: str, check: Callable[[], bool], timeout: float
) -> None:
    """Polls `check` until it holds, treating failed commands as "not yet"."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            if check():
                return
        except (subprocess.SubprocessError, RuntimeError, ValueError):
            pass
        time.sleep(5)
    raise RuntimeError(f"timed out after {timeout:.0f}s waiting for {what}")


class Cluster:
    """A controller, its workers, and the admin who manages them."""

    workers: tuple[str, ...] = ("worker-1", "worker-2")
    preseed = PRESEED
    # Serial numbers of blank disks to add, by node.
    extra_disks: dict[str, tuple[str, ...]] = {}

    def __init__(self, work: Path, bin_dir: Path) -> None:
        self.work = work
        self.bin_dir = bin_dir
        self.cfg = work / "admin-cfg"
        self.key = work / "e2e_ed25519"
        self.vms: dict[str, QemuVm] = {}

    @property
    def endpoint(self) -> str:
        return f"https://127.0.0.1:{self.vms['node1'].api_port}"

    def clu(self, *args: str, check: bool = True) -> str:
        res = run_clu(
            self.bin_dir,
            self.cfg,
            ["--endpoint", self.endpoint, *args],
            check=check,
        )
        return res.stdout + res.stderr

    def clu_sudo(self, *args: str) -> str:
        res = run_clu_sudo(
            self.bin_dir, self.cfg, self.endpoint, list(args), ttl="60m"
        )
        return res.stdout + res.stderr

    def ssh(self, node: str, command: str, check: bool = True) -> str:
        port = self.vms[node].ssh_port
        return ssh_exec(port, self.key, command, check=check).stdout

    def kubectl_json(self, *args: str) -> Any:
        command = " ".join(["sudo k3s kubectl", *args, "-o json"])
        return json.loads(self.ssh("node1", command))

    def boot(self) -> None:
        run_cmd(
            ["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(self.key), "-q"]
        )
        preseed = self.work / "preseed.toml"
        preseed.write_text(self.preseed, encoding="utf-8")
        init_out = self.work / "init-out"
        run_clu(
            self.bin_dir,
            self.cfg,
            [
                "init",
                "--config",
                str(preseed),
                "--ssh-pubkey",
                f"{self.key}.pub",
                "--output-dir",
                str(init_out),
                "--passphrase",
                RECOVERY_PASS,
            ],
        )
        stage1 = (init_out / "cloud-init.yaml").read_text(encoding="utf-8")

        base_img = ensure_base_image()
        mcast_port = find_free_port()
        for name in ("node1", *self.workers):
            ip = NODE_IPS[name]
            suffix = ip.rsplit(".", 1)[1]
            self.vms[name] = QemuVm(
                name,
                base_img,
                self.work,
                make_seed_iso(self.work, name, ip, suffix, stage1),
                find_free_port(),
                find_free_port(),
                mcast_port,
                suffix,
                ram_mb=3072,
                extra_disks=self.extra_disks.get(name, ()),
            )
        for name, vm in self.vms.items():
            wait_for_stage1_ready(name, vm.ssh_port, self.key)
        self.preload_images()

    def preload_images(self) -> None:
        images = {
            "longhorn-e2e.tar": ensure_longhorn_image_cache(),
            "traefik-e2e.tar": ensure_traefik_image_cache(),
        }
        for vm in self.vms.values():
            for name, tar in images.items():
                if tar is not None:
                    stage_k3s_image_cache(
                        vm.name, vm.ssh_port, self.key, tar, name
                    )

    def install(
        self, deb: Path, add_flags: dict[str, list[str]] | None = None
    ) -> None:
        """Installs all nodes. `add_flags` has extra flags for
        `clu node add`, by worker."""
        log(f"installing {deb.name} on all nodes")
        ssh_args = ["--ssh", "ubuntu@127.0.0.1", "--ssh-key", str(self.key)]
        run_clu(
            self.bin_dir,
            self.cfg,
            [
                "--org",
                "e2e",
                "--endpoint",
                self.endpoint,
                "bootstrap",
                *ssh_args,
                "--ssh-port",
                str(self.vms["node1"].ssh_port),
                "--node-endpoint",
                NODE1_LAN_IP,
                "--deb",
                str(deb),
                "--passphrase",
                RECOVERY_PASS,
            ],
        )
        for name in self.workers:
            self.clu_sudo(
                "node",
                "add",
                name,
                "--node-endpoint",
                f"{NODE_IPS[name]}:51820",
                "--keep-breakglass-ssh",
                *(add_flags or {}).get(name, []),
                *ssh_args,
                "--ssh-port",
                str(self.vms[name].ssh_port),
                "--deb",
                str(deb),
            )
        count = len(self.vms)
        wait_for_status_contains(
            self.bin_dir,
            self.cfg,
            self.endpoint,
            f"Nodes:        {count}/{count} ready",
        )

    def longhorn_ready_count(self) -> int:
        """Counts nodes whose storage driver runs. It is installed last, and
        Longhorn cannot install it while a node is offline."""
        found = self.kubectl_json("-n longhorn-system get daemonset")["items"]
        for item in found:
            if item["metadata"]["name"] == "longhorn-csi-plugin":
                return int(item["status"].get("numberReady", 0))
        return 0

    def package_version(self, node: str) -> str:
        query = "dpkg-query -W -f='${Version}' ucloud-node"
        return self.ssh(node, query).strip()

    def clud_started(self, node: str) -> str:
        query = "systemctl show clud -p ActiveEnterTimestampMonotonic"
        return self.ssh(node, query).strip()

    def read_file(self, node: str, path: str, dest: Path) -> None:
        port = self.vms[node].ssh_port
        with dest.open("wb") as out:
            subprocess.run(
                [
                    "ssh",
                    "-i",
                    str(self.key),
                    "-p",
                    str(port),
                    "-o",
                    "StrictHostKeyChecking=no",
                    "-o",
                    "UserKnownHostsFile=/dev/null",
                    "-o",
                    "LogLevel=ERROR",
                    "ubuntu@127.0.0.1",
                    f"cat {path}",
                ],
                stdout=out,
                check=True,
                timeout=120,
            )

    def diagnose(self) -> None:
        log("upgrade status:\n" + self.clu("upgrade", "status", check=False))
        log("node list:\n" + self.clu("node", "list", check=False))
        for command in (
            "sudo k3s kubectl get nodes,pods -A -o wide",
            "sudo journalctl -u ucloud-ctl --no-pager -n 60",
        ):
            log(self.ssh("node1", f"{command} 2>&1 || true", check=False))

    def stop(self) -> None:
        for vm in self.vms.values():
            vm.stop()


def package(
    name: str, version: str, artifact: Path, url: str, **policy: Any
) -> dict[str, Any]:
    data = artifact.read_bytes()
    return {
        "name": name,
        "version": version,
        "summary": name,
        "priority": "essential",
        "target_scope": "controllers-first-then-workers",
        "quorum_gate": True,
        "catalog": [
            {
                "version": version,
                "artifacts": {
                    "amd64": {
                        "urls": [url],
                        "sha256": hashlib.sha256(data).hexdigest(),
                        "size": len(data),
                        "format": policy.pop("format"),
                    }
                },
            }
        ],
        **policy,
    }


def write_archive(cluster: Cluster, deb: Path, k3s: Path) -> Path:
    """Writes a signed archive directory that also carries its artifacts."""
    out = cluster.work / "archive"
    artifacts = out / "artifacts"
    artifacts.mkdir(parents=True)
    packages = [
        package(
            "ucloud-node",
            NEW_VERSION,
            deb,
            "https://archive.invalid/ucloud-node.deb",
            driver="host-deb",
            drain_policy="never",
            format="deb",
        ),
        package(
            "k3s",
            NEW_K3S_VERSION,
            k3s,
            "https://archive.invalid/k3s",
            driver="host-binary",
            drain_policy="always",
            step_policy="minor-by-minor",
            format="binary",
        ),
    ]
    for source in (deb, k3s):
        digest = hashlib.sha256(source.read_bytes()).hexdigest()
        shutil.copyfile(source, artifacts / f"{digest}.bin")

    index = json.dumps({"schema_version": 1, "packages": packages}).encode()
    (out / "packages.json").write_bytes(index)

    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    release = {
        "schema_version": 1,
        "repo": ARCHIVE_REPO,
        "channel": "stable",
        "release_id": f"{now:%Y.%m.%d}-1",
        "serial": 1,
        "published_at": f"{now:%Y-%m-%dT%H:%M:%SZ}",
        "valid_until": f"{now + dt.timedelta(days=7):%Y-%m-%dT%H:%M:%SZ}",
        # Forces the self-upgrade first, as every published release does.
        "min_ucloud_version": NEW_VERSION,
        "phased_percent": 100,
        "packages_index_path": "packages.json",
        "packages_index_sha256": hashlib.sha256(index).hexdigest(),
        "packages_index_size": len(index),
        "yanked": [],
        "advisories": [],
    }
    release_path = out / "Release.json"
    release_path.write_text(json.dumps(release), encoding="utf-8")
    run_clu(
        cluster.bin_dir,
        cluster.cfg,
        [
            "pkg",
            "archive",
            "sign",
            "--release",
            str(release_path),
            "--out",
            str(out / "Release.json.ucloud-sig.json"),
            "--passphrase",
            RECOVERY_PASS,
        ],
    )
    return out


def find_root_public_key(cluster: Cluster) -> dict[str, Any]:
    """Reads the public half of the key that signs the archive."""
    for path in sorted(cluster.work.rglob("*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (UnicodeDecodeError, ValueError):
            continue
        if isinstance(data, dict) and "root_public_key" in data:
            return dict(data["root_public_key"])
    raise RuntimeError("no recovery kit with a root public key was written")


def use_archive(cluster: Cluster, archive: Path) -> None:
    """Makes `archive` the only package source and loads it."""
    key_file = cluster.work / "archive-key.json"
    key_file.write_text(
        json.dumps(find_root_public_key(cluster)), encoding="utf-8"
    )
    cluster.clu_sudo(
        "pkg",
        "repo",
        "add",
        "e2e",
        "--url",
        "https://archive.invalid",
        "--sigstore-repo",
        ARCHIVE_REPO,
        "--dual-key-file",
        str(key_file),
    )
    cluster.clu_sudo("pkg", "repo", "remove", "official")
    log(cluster.clu_sudo("update", "--source", "e2e", "--from", str(archive)))


def verify_upgrade_without_worker(cluster: Cluster) -> None:
    log("powering off worker-2, then upgrading")
    cluster.vms["worker-2"].stop()
    wait_for_status_contains(
        cluster.bin_dir, cluster.cfg, cluster.endpoint, "Nodes:        2/3 ready"
    )

    started = time.monotonic()
    cluster.clu_sudo("upgrade", "--no-wait")

    def finished() -> bool:
        status = cluster.clu("upgrade", "status")
        return "Last transaction" in status and "[completed]" in status

    wait_until("the upgrade to finish without worker-2", finished, 1200)
    log(f"upgrade took {time.monotonic() - started:.0f}s")

    status = cluster.clu("upgrade", "status")
    log(f"status afterwards:\n{status}")
    assert "k3s" in status, "the k3s phase must have run as well"
    assert "worker-2 upgrades when it reconnects" in status
    for node in ("node1", "worker-1"):
        assert cluster.package_version(node) == NEW_VERSION, node


def verify_worker_catches_up(cluster: Cluster) -> None:
    others = ("node1", "worker-1")
    started_before = {n: cluster.clud_started(n) for n in others}

    log("powering worker-2 back on; nobody runs `clu upgrade` again")
    cluster.vms["worker-2"].start()

    def caught_up() -> bool:
        status = cluster.clu("upgrade", "status")
        return "Last transaction" in status and "worker-2 " in status and (
            "reconnects" not in status and "[completed]" in status
        )

    wait_until("worker-2 to catch up", caught_up, timeout=900)
    log(f"status afterwards:\n{cluster.clu('upgrade', 'status')}")

    assert cluster.package_version("worker-2") == NEW_VERSION
    node = cluster.kubectl_json("get node worker-2")
    assert not node["spec"].get("unschedulable"), "worker-2 is still cordoned"
    started_after = {n: cluster.clud_started(n) for n in others}
    assert started_after == started_before, "other nodes were upgraded again"


def main() -> int:
    work = Path(tempfile.mkdtemp(prefix="ucloud-archive-upgrade-e2e-"))
    bin_dir = REPO_ROOT / "target" / "release"
    cluster = Cluster(work, bin_dir)

    def cleanup() -> None:
        cluster.stop()
        shutil.rmtree(work, ignore_errors=True)

    signal.signal(signal.SIGINT, lambda *_: (cleanup(), sys.exit(130)))
    signal.signal(signal.SIGTERM, lambda *_: (cleanup(), sys.exit(143)))

    try:
        log("building release binaries")
        run_cmd(
            ["nice", "cargo", "build", "--release", "--workspace"],
            cwd=REPO_ROOT,
        )
        debs = work / "debs"
        debs.mkdir()
        old_deb = build_deb(bin_dir, debs, OLD_VERSION)
        new_deb = build_deb(bin_dir, debs, NEW_VERSION)

        cluster.boot()
        cluster.install(old_deb)
        log("waiting for Longhorn on all three nodes")
        wait_until(
            "Longhorn on 3 nodes",
            lambda: cluster.longhorn_ready_count() == 3,
            timeout=900,
        )

        k3s = work / "k3s"
        cluster.read_file("node1", "/usr/local/bin/k3s", k3s)
        use_archive(cluster, write_archive(cluster, new_deb, k3s))

        verify_upgrade_without_worker(cluster)
        verify_worker_catches_up(cluster)
        log("ALL ARCHIVE UPGRADE ASSERTIONS PASSED!")
        return 0
    except Exception:
        log("E2E FAILED; collecting diagnostics...")
        try:
            cluster.diagnose()
        except Exception as err:  # Keep the original failure visible.
            log(f"diagnostics failed: {err}")
        raise
    finally:
        cleanup()


if __name__ == "__main__":
    raise SystemExit(main())

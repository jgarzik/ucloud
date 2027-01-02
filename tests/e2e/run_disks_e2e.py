#!/usr/bin/env python3
"""Rootless 3-VM QEMU/KVM check that `node add --storage` uses all disks.

`worker-1` is added with the flag and has disks in many states:

  1. While joining, it erases and uses an unmounted disk with old data and an
     idle RAID. It shares a mounted filesystem without touching its files, and
     leaves the member of a volume group alone.
  2. Longhorn can store volumes on each of these disks, and does.
  3. A blank disk that is plugged in later is used as well. One with data is
     not, and `clu node show` says why.
  4. All of them are back after a reboot.

`worker-2` is added without the flag. None of its disks may change.
"""

from __future__ import annotations

import shutil
import signal
import sys
import tempfile
from pathlib import Path
from typing import Any

from run_archive_upgrade_e2e import OLD_VERSION, wait_until
from run_node_lifecycle_e2e import LifecycleCluster, start_keeper
from run_upgrade_e2e import REPO_ROOT, build_deb, log, run_cmd

WORKER = "worker-1"
BYSTANDER = "worker-2"
MAIN_PATH = "/var/lib/ucloud/storage"
CLAIMED_DIR = "/var/lib/ucloud/disks/"
SHARED_PATH = "/srv/data/ucloud-storage"

PREPARE_DISKS = """
set -eux
cd /dev/disk/by-id

# An old data disk that nobody mounts.
echo 'type=linux' | sudo sfdisk -q virtio-old
sudo udevadm settle
sudo mkfs.ext4 -q virtio-old-part1

# A filesystem that is in use.
sudo mkfs.ext4 -q virtio-shared
sudo mkdir -p /srv/data
echo '/dev/disk/by-id/virtio-shared /srv/data ext4 defaults 0 2' \
  | sudo tee -a /etc/fstab
sudo mount /srv/data
echo precious | sudo tee /srv/data/file

# An idle RAID, and a member of a volume group.
sudo mdadm --create /dev/md/idle --run --assume-clean --level=1 \
  --raid-devices=2 virtio-raid1 virtio-raid2
sudo mdadm --detail --scan | sudo tee -a /etc/mdadm/mdadm.conf
sudo update-initramfs -u
sudo pvcreate $PWD/virtio-lvm
sudo vgcreate someone $PWD/virtio-lvm

# A disk with data that is plugged in later.
sudo mkfs.ext4 -q virtio-later-full
"""

PREPARE_BYSTANDER = """
set -eux
cd /dev/disk/by-id
sudo mkfs.ext4 -q virtio-old
sudo mkfs.ext4 -q virtio-shared
sudo mkdir -p /srv/data
sudo mount virtio-shared /srv/data
"""

DRIVER = "/sys/bus/virtio/drivers/virtio_blk"


class DiskCluster(LifecycleCluster):
    extra_disks = {
        WORKER: (
            "old",
            "shared",
            "raid1",
            "raid2",
            "lvm",
            "later-full",
            "later-blank",
        ),
        BYSTANDER: ("old", "shared", "blank"),
    }

    def __init__(self, work: Path, bin_dir: Path) -> None:
        super().__init__(work, bin_dir)
        self.unplugged: dict[str, str] = {}

    def unplug(self, serial: str) -> None:
        """Takes a disk away from the kernel, as if it was not there yet."""
        name = self.ssh(
            WORKER, f"basename $(readlink /dev/disk/by-id/virtio-{serial})"
        ).strip()
        device = self.ssh(
            WORKER, f"basename $(readlink /sys/block/{name}/device)"
        ).strip()
        self.ssh(WORKER, f"echo {device} | sudo tee {DRIVER}/unbind")
        self.unplugged[serial] = device

    def plug_in(self, serial: str) -> None:
        device = self.unplugged.pop(serial)
        self.ssh(WORKER, f"echo {device} | sudo tee {DRIVER}/bind")

    def usable_disks(self, worker: str = WORKER) -> set[str]:
        """Paths on a worker that Longhorn can store volumes in."""
        node: dict[str, Any] = self.kubectl_json(
            f"-n longhorn-system get nodes.longhorn.io {worker}"
        )
        # Longhorn fills this in a little later.
        states = node["status"].get("diskStatus") or {}
        usable = set()
        for key, disk in node["spec"]["disks"].items():
            status = states.get(key, {})
            conditions = {
                c["type"]: c["status"] for c in status.get("conditions", [])
            }
            if (
                conditions.get("Ready") == "True"
                and conditions.get("Schedulable") == "True"
            ):
                usable.add(disk["path"].rstrip("/"))
        return usable

    def claimed(self) -> set[str]:
        return {p for p in self.usable_disks() if p.startswith(CLAIMED_DIR)}

    def volume_paths(self) -> set[str]:
        """Where the worker keeps its copies of volumes."""
        replicas = self.kubectl_json(
            "-n longhorn-system get replicas.longhorn.io"
        )["items"]
        return {
            r["spec"]["diskPath"].rstrip("/")
            for r in replicas
            if r["spec"].get("nodeID") == WORKER
        }

    def disk_state(self, worker: str) -> str:
        """Everything that claiming a disk would change."""
        return self.ssh(
            worker,
            "lsblk -rno SERIAL,NAME,FSTYPE,UUID,MOUNTPOINTS; cat /etc/fstab; "
            "sudo ls /srv/data",
        )

    def stop_using_main_disk(self) -> None:
        disks = self.kubectl_json(
            f"-n longhorn-system get nodes.longhorn.io {WORKER}"
        )["spec"]["disks"]
        for key, disk in disks.items():
            if disk["path"].rstrip("/") == MAIN_PATH:
                patch = (
                    '{"spec":{"disks":{"%s":{"allowScheduling":false}}}}' % key
                )
                self.patch_longhorn_node(WORKER, patch)

    def patch_longhorn_node(self, worker: str, patch: str) -> None:
        """Longhorn refuses changes while it updates the status of disks."""

        def accepted() -> bool:
            self.kubectl(
                f"-n longhorn-system patch nodes.longhorn.io {worker} "
                f"--type=merge -p '{patch}'"
            )
            return True

        wait_until(f"Longhorn to change {worker}", accepted, timeout=300)

    def diagnose(self) -> None:
        for command in (
            "lsblk -o NAME,SIZE,TYPE,FSTYPE,PTTYPE,SERIAL,MOUNTPOINTS",
            "cat /etc/fstab",
            "sudo journalctl -u clud --no-pager -n 60",
        ):
            log(self.ssh(WORKER, f"{command} 2>&1 || true", check=False))
        log(self.clu("node", "show", WORKER, check=False))
        log(
            self.kubectl(
                f"-n longhorn-system get nodes.longhorn.io {WORKER} -o yaml"
            )
        )
        super().diagnose()


def verify_delivered_disks_are_used(cluster: DiskCluster) -> None:
    log("waiting until Longhorn can use the disks of worker-1")
    wait_until(
        "the old disk, the RAID and the shared filesystem",
        lambda: len(cluster.claimed()) == 2
        and {MAIN_PATH, SHARED_PATH} <= cluster.usable_disks(),
        timeout=600,
    )
    assert cluster.ssh(WORKER, "cat /srv/data/file").strip() == "precious"
    assert "someone" in cluster.ssh(WORKER, "sudo vgs --noheadings")

    shown = cluster.clu("node", "show", WORKER)
    assert "/srv/data" in shown, shown
    assert "not used: belongs to a volume group" in shown, shown


def verify_volumes_land_on_them(cluster: DiskCluster) -> None:
    log("storing a volume without the main disk of worker-1")
    cluster.stop_using_main_disk()
    # Leaves worker-1 as the only place for the second copy.
    cluster.patch_longhorn_node(
        BYSTANDER, '{"spec":{"allowScheduling":false}}'
    )
    start_keeper(cluster)
    wait_until(
        "a copy on one of the further disks",
        lambda: bool(cluster.volume_paths())
        and MAIN_PATH not in cluster.volume_paths(),
        timeout=300,
    )


def verify_bystander(cluster: DiskCluster, before: str) -> None:
    log("checking that worker-2 kept its disks as they were")
    now = cluster.disk_state(BYSTANDER)
    assert now == before, f"before:\n{before}\nnow:\n{now}"
    wait_until(
        "Longhorn to use the main disk of worker-2",
        lambda: bool(cluster.usable_disks(BYSTANDER)),
        timeout=300,
    )
    assert cluster.usable_disks(BYSTANDER) == {MAIN_PATH}
    shown = cluster.clu("node", "show", BYSTANDER)
    assert "/srv/data" not in shown.split("Storage pool space:")[1], shown


def verify_disks_added_later(cluster: DiskCluster) -> None:
    log("plugging in a blank disk and one with data")
    cluster.plug_in("later-full")
    cluster.plug_in("later-blank")
    wait_until(
        "the blank disk to be used",
        lambda: len(cluster.claimed()) == 3,
        timeout=420,
    )
    wait_until(
        "the reason for the other one",
        lambda: "not used: has content"
        in cluster.clu("node", "show", WORKER),
        timeout=60,
    )
    full = "/dev/disk/by-id/virtio-later-full"
    kind = cluster.ssh(WORKER, f"sudo blkid -o value -s TYPE {full}")
    assert kind.strip() == "ext4"


def verify_reboot(cluster: DiskCluster) -> None:
    log("rebooting worker-1")
    before = cluster.claimed()
    assert len(before) == 3, before
    boot_id = "cat /proc/sys/kernel/random/boot_id"
    old_boot = cluster.ssh(WORKER, boot_id)
    cluster.ssh(WORKER, "sudo systemctl reboot", check=False)
    wait_until(
        "worker-1 to start again",
        lambda: cluster.ssh(WORKER, boot_id) != old_boot,
        timeout=300,
    )
    # The node does not wait for these disks when it boots.
    folders = {path.removesuffix("/ucloud-storage") for path in before}
    wait_until(
        "the claimed disks to be mounted",
        lambda: folders
        <= set(cluster.ssh(WORKER, "findmnt -rno TARGET -t ext4").split()),
        timeout=300,
    )
    wait_until(
        "Longhorn to use all disks again",
        lambda: cluster.claimed() == before and cluster.volumes_are_healthy(),
        timeout=600,
    )
    wait_until(
        "the pod to read its file again",
        lambda: cluster.keeper_exec("cat /data/file") == "precious",
        timeout=300,
    )


def main() -> int:
    work = Path(tempfile.mkdtemp(prefix="ucloud-disks-e2e-"))
    bin_dir = REPO_ROOT / "target" / "release"
    cluster = DiskCluster(work, bin_dir)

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
        cluster.boot()
        cluster.ssh(WORKER, PREPARE_DISKS)
        cluster.unplug("later-full")
        cluster.unplug("later-blank")
        cluster.ssh(BYSTANDER, PREPARE_BYSTANDER)
        before = cluster.disk_state(BYSTANDER)
        cluster.install(
            build_deb(bin_dir, debs, OLD_VERSION), {WORKER: ["--storage"]}
        )

        verify_delivered_disks_are_used(cluster)
        verify_volumes_land_on_them(cluster)
        verify_disks_added_later(cluster)
        # By now, worker-2 had several minutes to look for blank disks.
        verify_bystander(cluster, before)
        verify_reboot(cluster)
        log("ALL DISK ASSERTIONS PASSED!")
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

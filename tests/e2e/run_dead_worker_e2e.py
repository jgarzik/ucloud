#!/usr/bin/env python3
"""Rootless 2-VM QEMU/KVM proof that a cluster copes with a dead worker.

  1. Powers off the worker while it runs a pod that writes to a replicated
     volume. The pod must start on the controller with its data.
  2. Makes the worker look silent for 31 days. It must stay while it holds the
     only copy of a volume, and be removed after that.
"""

from __future__ import annotations

import datetime as dt
import shutil
import signal
import sys
import tempfile
from pathlib import Path

from run_archive_upgrade_e2e import OLD_VERSION, wait_until
from run_node_lifecycle_e2e import (
    LOCAL_VOLUME,
    LifecycleCluster,
    start_keeper,
    wait_until_longhorn_forgets,
)
from run_upgrade_e2e import REPO_ROOT, build_deb, log, run_cmd


class TwoNodeCluster(LifecycleCluster):
    workers = ("worker-1",)


def verify_work_survives_a_dead_worker(cluster: TwoNodeCluster) -> None:
    wait_until(
        "a volume copy on both nodes",
        lambda: min(map(cluster.copies_on, ("node1", "worker-1"))) == 1
        and cluster.volumes_are_healthy(),
        timeout=900,
    )
    log("powering off worker-1 while it runs the keeper pod")
    cluster.vms["worker-1"].stop()
    wait_until(
        "the keeper pod to move to node1",
        lambda: cluster.keeper_node() == "node1",
        timeout=1200,
    )
    assert cluster.keeper_exec("cat /data/file") == "precious"


def pretend_silent_for(
    cluster: TwoNodeCluster, hostname: str, days: int
) -> None:
    """Backdates the last heartbeat, and when controllers began listening."""
    then = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days)
    stamp = f"{then:%Y-%m-%dT%H:%M:%SZ}"
    nodes = cluster.etcd_values("/ucloud/nodes/")
    (node_id,) = (
        n["node_id"] for n in nodes.values() if n["hostname"] == hostname
    )
    for prefix in ("/ucloud/nodes/", "/ucloud/node-status/"):
        key = prefix + node_id
        record = cluster.etcd_values(key)[key]
        cluster.etcd_put(key, {**record, "last_seen": stamp})
    key = "/ucloud/node-absence/observation"
    observation = cluster.etcd_values(key)[key]
    cluster.etcd_put(
        key, {**observation, "since": stamp, "majority_since": stamp}
    )


def verify_removal_of_a_silent_worker(cluster: TwoNodeCluster) -> None:
    log("worker-1 is silent for 31 days and has the only copy of a volume")
    cluster.apply(LOCAL_VOLUME.replace("WORKER", "worker-1"))
    pretend_silent_for(cluster, "worker-1", days=31)

    wait_until(
        "the volume to hold up the removal",
        lambda: "only copy of 1 volume" in cluster.clu("status"),
        timeout=300,
    )
    absence = cluster.clu("node", "absence")
    log(absence)
    assert "only-here" in absence
    assert "worker-1" in cluster.k8s_nodes()

    cluster.kubectl("delete pv only-here")
    wait_until(
        "worker-1 to be removed",
        lambda: "worker-1" not in cluster.k8s_nodes(),
        timeout=300,
    )

    log("the data is still there on the last node")
    assert cluster.keeper_node() == "node1"
    assert cluster.keeper_exec("cat /data/file") == "precious"

    # Longhorn keeps a node on record while a volume has a stale copy there.
    cluster.kubectl("delete deploy/keeper pvc/keeper --timeout=180s")
    wait_until_longhorn_forgets(cluster, "worker-1")


def main() -> int:
    work = Path(tempfile.mkdtemp(prefix="ucloud-dead-worker-e2e-"))
    bin_dir = REPO_ROOT / "target" / "release"
    cluster = TwoNodeCluster(work, bin_dir)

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
        deb = build_deb(bin_dir, debs, OLD_VERSION)
        cluster.install(deb)
        log("waiting for Longhorn on both nodes")
        wait_until(
            "Longhorn on 2 nodes",
            lambda: cluster.longhorn_ready_count() == 2,
            timeout=900,
        )

        start_keeper(cluster)
        verify_work_survives_a_dead_worker(cluster)
        verify_removal_of_a_silent_worker(cluster)
        log("ALL DEAD WORKER ASSERTIONS PASSED!")
        return 0
    except Exception:
        log("E2E FAILED; collecting diagnostics...")
        try:
            log(cluster.clu("node", "absence", check=False))
            cluster.diagnose()
        except Exception as err:  # Keep the original failure visible.
            log(f"diagnostics failed: {err}")
        raise
    finally:
        cleanup()


if __name__ == "__main__":
    raise SystemExit(main())

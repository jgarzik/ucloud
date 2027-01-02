#!/usr/bin/env python3
"""Rootless 3-VM QEMU/KVM proof that workers can leave, planned or not.

  1. Boots a controller and two workers with Longhorn, and starts a pod that
     writes to a replicated volume on `worker-1`.
  2. Gives `worker-1` a leaving date two days ahead. Its pod and all volume
     copies must move while the node stays in the cluster.
  3. Cancels the departure. `worker-1` must take work again.
  4. Sets the date to today. `worker-1` must be removed, and its WireGuard
     peer with it, while the volume keeps its data.
  5. Powers off `worker-2` and makes it look silent for 31 days. It must stay
     while it holds the only copy of a volume, and be removed after that.
"""

from __future__ import annotations

import datetime as dt
import json
import shlex
import shutil
import signal
import sys
import tempfile
from pathlib import Path
from typing import Any

from run_archive_upgrade_e2e import OLD_VERSION, Cluster, wait_until
from run_upgrade_e2e import REPO_ROOT, build_deb, log, run_cmd

ETCDCTL = (
    "sudo etcdctl --endpoints=https://127.0.0.1:2479 "
    "--cacert=/var/lib/ucloud/ctl/ca.crt "
    "--cert=/var/lib/ucloud/ctl/etcd-client.crt "
    "--key=/var/lib/ucloud/ctl/etcd-client.key"
)

# Prefers worker-1 but may run anywhere.
KEEPER = """
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: keeper, namespace: default}
spec:
  accessModes: [ReadWriteOnce]
  resources: {requests: {storage: 128Mi}}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: keeper, namespace: default}
spec:
  replicas: 1
  strategy: {type: Recreate}
  selector: {matchLabels: {app: keeper}}
  template:
    metadata: {labels: {app: keeper}}
    spec:
      terminationGracePeriodSeconds: 1
      affinity:
        nodeAffinity:
          preferredDuringSchedulingIgnoredDuringExecution:
            - weight: 100
              preference:
                matchExpressions:
                  - key: kubernetes.io/hostname
                    operator: In
                    values: [worker-1]
      volumes:
        - name: data
          persistentVolumeClaim: {claimName: keeper}
      containers:
        - name: keeper
          image: busybox:1.36
          command: [sleep, "86400"]
          volumeMounts: [{name: data, mountPath: /data}]
"""

# A volume that exists on worker-2 only.
LOCAL_VOLUME = """
apiVersion: v1
kind: PersistentVolume
metadata: {name: only-here}
spec:
  capacity: {storage: 16Mi}
  accessModes: [ReadWriteOnce]
  persistentVolumeReclaimPolicy: Retain
  storageClassName: manual
  local: {path: /var/tmp}
  nodeAffinity:
    required:
      nodeSelectorTerms:
        - matchExpressions:
            - key: kubernetes.io/hostname
              operator: In
              values: [worker-2]
"""


class LifecycleCluster(Cluster):
    """Adds what this suite inspects and manipulates."""

    def kubectl(self, command: str) -> str:
        return self.ssh("node1", f"sudo k3s kubectl {command}")

    def apply(self, manifest: str) -> None:
        quoted = shlex.quote(manifest)
        self.ssh("node1", f"echo {quoted} | sudo k3s kubectl apply -f -")

    def etcd_values(self, prefix: str) -> dict[str, Any]:
        command = f"{ETCDCTL} get --prefix --print-value-only=false {prefix}"
        lines = self.ssh("node1", command).splitlines()
        return {
            key: json.loads(value)
            for key, value in zip(lines[::2], lines[1::2])
        }

    def etcd_put(self, key: str, value: Any) -> None:
        quoted = shlex.quote(json.dumps(value))
        self.ssh("node1", f"{ETCDCTL} put {key} {quoted}")

    def k8s_nodes(self) -> dict[str, Any]:
        items = self.kubectl_json("get nodes")["items"]
        return {n["metadata"]["name"]: n for n in items}

    def is_cordoned(self, node: str) -> bool:
        return bool(self.k8s_nodes()[node]["spec"].get("unschedulable"))

    def takes_volumes(self, node: str) -> bool:
        found = self.kubectl_json(
            f"-n longhorn-system get nodes.longhorn.io {node}"
        )["spec"]
        return found["allowScheduling"] and not found["evictionRequested"]

    def copies_on(self, node: str) -> int:
        replicas = self.kubectl_json(
            "-n longhorn-system get replicas.longhorn.io"
        )["items"]
        return sum(r["spec"].get("nodeID") == node for r in replicas)

    def keeper_node(self) -> str | None:
        """Where the keeper pod runs, if it is ready."""
        pods = self.kubectl_json("get pods -l app=keeper")["items"]
        for pod in pods:
            ready = any(
                c["type"] == "Ready" and c["status"] == "True"
                for c in pod["status"].get("conditions", [])
            )
            if ready and "deletionTimestamp" not in pod["metadata"]:
                return str(pod["spec"]["nodeName"])
        return None

    def keeper_exec(self, command: str) -> str:
        quoted = shlex.quote(command)
        return self.kubectl(f"exec deploy/keeper -- sh -c {quoted}").strip()

    def wireguard_peers(self) -> int:
        return len(self.ssh("node1", "sudo wg show wg0 peers").split())


def set_until(cluster: LifecycleCluster, when: str) -> None:
    log(cluster.clu_sudo("node", "set-until", "worker-1", when).strip())


def utc_date(days_ahead: int) -> str:
    today = dt.datetime.now(dt.timezone.utc).date()
    return (today + dt.timedelta(days=days_ahead)).isoformat()


def start_keeper(cluster: LifecycleCluster) -> None:
    cluster.apply(KEEPER)
    wait_until(
        "the keeper pod on worker-1",
        lambda: cluster.keeper_node() == "worker-1",
        timeout=600,
    )
    cluster.keeper_exec("echo precious > /data/file && sync")


def verify_work_moves_ahead_of_the_date(cluster: LifecycleCluster) -> None:
    log("worker-1 leaves in two days")
    set_until(cluster, utc_date(2))
    wait_until(
        "the keeper pod to move",
        lambda: cluster.keeper_node() not in (None, "worker-1"),
        timeout=900,
    )
    wait_until(
        "all volume copies to move",
        lambda: cluster.copies_on("worker-1") == 0,
        timeout=900,
    )
    assert cluster.is_cordoned("worker-1")
    assert cluster.keeper_exec("cat /data/file") == "precious"

    status = cluster.clu("status")
    assert "`worker-1` leaves the cluster on" in status, status
    log(cluster.clu("node", "absence"))


def verify_cancelling_restores_the_node(cluster: LifecycleCluster) -> None:
    log("worker-1 stays after all")
    set_until(cluster, "never")
    wait_until(
        "worker-1 to take work again",
        lambda: not cluster.is_cordoned("worker-1")
        and cluster.takes_volumes("worker-1"),
        timeout=300,
    )
    assert "leaves the cluster" not in cluster.clu("status")


def verify_removal_on_the_date(cluster: LifecycleCluster) -> None:
    log("worker-1 leaves today")
    assert cluster.wireguard_peers() >= 2
    peers = cluster.wireguard_peers()
    set_until(cluster, utc_date(0))
    wait_until(
        "worker-1 to be removed",
        lambda: "worker-1" not in cluster.k8s_nodes(),
        timeout=1500,
    )
    wait_until(
        "its WireGuard peer to be dropped",
        lambda: cluster.wireguard_peers() == peers - 1,
        timeout=180,
    )
    wait_until(
        "the keeper pod to run",
        lambda: cluster.keeper_node() is not None,
        timeout=600,
    )
    assert cluster.keeper_exec("cat /data/file") == "precious"
    assert not cluster.etcd_values("/ucloud/node-teardown/")
    assert not cluster.etcd_values("/ucloud/node-until/")


def pretend_silent_for(
    cluster: LifecycleCluster, hostname: str, days: int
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
    cluster.etcd_put(key, {**cluster.etcd_values(key)[key], "since": stamp})


def verify_removal_of_a_silent_worker(cluster: LifecycleCluster) -> None:
    log("powering off worker-2 while it holds the only copy of a volume")
    cluster.apply(LOCAL_VOLUME)
    cluster.kubectl("scale deploy/keeper --replicas=0")
    cluster.kubectl("wait --for=delete pod -l app=keeper --timeout=120s")
    cluster.vms["worker-2"].stop()
    pretend_silent_for(cluster, "worker-2", days=31)

    wait_until(
        "the volume to hold up the removal",
        lambda: "only copy of 1 volume" in cluster.clu("status"),
        timeout=300,
    )
    absence = cluster.clu("node", "absence")
    log(absence)
    assert "only-here" in absence
    assert "worker-2" in cluster.k8s_nodes()

    cluster.kubectl("delete pv only-here")
    wait_until(
        "worker-2 to be removed",
        lambda: "worker-2" not in cluster.k8s_nodes(),
        timeout=300,
    )

    log("the data is still there on the last node")
    cluster.kubectl("scale deploy/keeper --replicas=1")
    wait_until(
        "the keeper pod on node1",
        lambda: cluster.keeper_node() == "node1",
        timeout=900,
    )
    assert cluster.keeper_exec("cat /data/file") == "precious"


def main() -> int:
    work = Path(tempfile.mkdtemp(prefix="ucloud-node-lifecycle-e2e-"))
    bin_dir = REPO_ROOT / "target" / "release"
    cluster = LifecycleCluster(work, bin_dir)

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
        cluster.install(build_deb(bin_dir, debs, OLD_VERSION))
        log("waiting for Longhorn on all three nodes")
        wait_until(
            "Longhorn on 3 nodes",
            lambda: cluster.longhorn_ready_count() == 3,
            timeout=900,
        )

        start_keeper(cluster)
        verify_work_moves_ahead_of_the_date(cluster)
        verify_cancelling_restores_the_node(cluster)
        verify_removal_on_the_date(cluster)
        verify_removal_of_a_silent_worker(cluster)
        log("ALL NODE LIFECYCLE ASSERTIONS PASSED!")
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

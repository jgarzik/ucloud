#!/usr/bin/env python3
"""Rootless 3-VM QEMU/KVM proof that workers can leave, planned or not.

  1. Boots a controller and two workers with Longhorn, one of them added with
     a leaving date, and starts a pod that writes to a replicated volume on
     `worker-1`.
  2. Gives `worker-1` a leaving date two days ahead. Nothing may be stopped
     while a node-local volume is in use there. Once that is gone, the pod and
     all volume copies must move while the node stays in the cluster.
  3. Cancels the departure. `worker-1` must take work again.
  4. Sets the date to today. `worker-1` must be removed, and its WireGuard
     peer with it, while the volume keeps its data. Longhorn must forget it.
  5. Powers off `worker-2` while it runs the pod. The pod must start on the
     controller with its data.
  6. Makes `worker-2` look silent for 31 days. It must stay while it holds the
     only copy of a volume, and be removed after that.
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

# Prefers worker-1 but may run anywhere. It gives up on a dead node after 30
# seconds instead of the usual 5 minutes, to save time.
KEEPER = """
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: keeper, namespace: default}
spec:
  accessModes: [ReadWriteOnce]
  storageClassName: STORAGE_CLASS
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
      tolerations:
        - key: node.kubernetes.io/unreachable
          operator: Exists
          effect: NoExecute
          tolerationSeconds: 30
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

# A volume that exists on one worker only.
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
              values: [WORKER]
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

    def longhorn_nodes(self) -> set[str]:
        items = self.kubectl_json(
            "-n longhorn-system get nodes.longhorn.io"
        )["items"]
        return {n["metadata"]["name"] for n in items}

    def copies_on(self, node: str) -> int:
        replicas = self.kubectl_json(
            "-n longhorn-system get replicas.longhorn.io"
        )["items"]
        return sum(r["spec"].get("nodeID") == node for r in replicas)

    def volumes_are_healthy(self) -> bool:
        volumes = self.kubectl_json(
            "-n longhorn-system get volumes.longhorn.io"
        )["items"]
        return all(v["status"]["robustness"] == "healthy" for v in volumes)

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


def set_until(
    cluster: LifecycleCluster,
    when: str,
    *flags: str,
    worker: str = "worker-1",
) -> None:
    command = ("node", "set-until", worker, when, *flags)
    log(cluster.clu_sudo(*command).strip())


def utc_date(days_ahead: int) -> str:
    today = dt.datetime.now(dt.timezone.utc).date()
    return (today + dt.timedelta(days=days_ahead)).isoformat()


def verify_date_set_while_adding(cluster: LifecycleCluster) -> None:
    absence = cluster.clu("node", "absence")
    log(absence)
    assert utc_date(60) in absence
    assert f"starts to move {utc_date(57)}" in absence
    assert f"leaves {utc_date(60)}" in cluster.clu("node", "list")
    assert not cluster.is_cordoned("worker-2")
    set_until(cluster, "never", worker="worker-2")


def start_keeper(cluster: LifecycleCluster) -> None:
    def replicated_class() -> str | None:
        classes = cluster.kubectl_json("get storageclass")["items"]
        for found in classes:
            marks = found["metadata"].get("annotations", {})
            is_default = marks.get(
                "storageclass.kubernetes.io/is-default-class"
            )
            if (
                is_default == "true"
                and found["provisioner"] == "driver.longhorn.io"
            ):
                return str(found["metadata"]["name"])
        return None

    wait_until(
        "a replicated default storage class",
        lambda: replicated_class() is not None,
        timeout=600,
    )
    name = replicated_class()
    assert name is not None
    cluster.apply(KEEPER.replace("STORAGE_CLASS", name))
    wait_until(
        "the keeper pod on worker-1",
        lambda: cluster.keeper_node() == "worker-1",
        timeout=600,
    )
    cluster.keeper_exec("echo precious > /data/file && sync")


def host_storage_controllers_on_worker_1(cluster: LifecycleCluster) -> None:
    """Puts the pods that are hardest to evict on the node that leaves.

    Longhorn runs one of each, and while a volume is in use their disruption
    budgets allow no eviction at all."""
    others = "node1 worker-2"
    cluster.kubectl(f"cordon {others}")
    for app in ("csi-provisioner", "csi-attacher"):
        cluster.kubectl(f"-n longhorn-system delete pod -l app={app}")
        cluster.kubectl(
            f"-n longhorn-system rollout status deploy/{app} --timeout=120s"
        )
    cluster.kubectl(f"uncordon {others}")
    budgets = cluster.kubectl_json("-n longhorn-system get pdb")["items"]
    names = {b["metadata"]["name"] for b in budgets}
    assert {"csi-provisioner", "csi-attacher"} <= names, names


def verify_local_volume_prevents_draining(cluster: LifecycleCluster) -> None:
    log("worker-1 leaves in two days, but holds a node-local volume")
    cluster.apply(LOCAL_VOLUME.replace("WORKER", "worker-1"))
    set_until(cluster, utc_date(2))
    wait_until(
        "the volume to hold up the move",
        lambda: "only copy of 1 volume" in cluster.clu("node", "absence"),
        timeout=300,
    )
    assert cluster.is_cordoned("worker-1")
    assert cluster.keeper_node() == "worker-1", "pods must keep running"
    cluster.kubectl("delete pv only-here")


def verify_work_moves_ahead_of_the_date(cluster: LifecycleCluster) -> None:
    log("the volume is gone; now everything else can move")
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
    wait_until(
        "the cluster to report that the work has moved",
        lambda: "its work has moved" in cluster.clu("status"),
        timeout=300,
    )
    assert cluster.is_cordoned("worker-1")
    assert cluster.keeper_exec("cat /data/file") == "precious"

    status = cluster.clu("status")
    assert "`worker-1` leaves the cluster on" in status, status
    log(cluster.clu("node", "absence"))
    assert f"leaves {utc_date(2)}" in cluster.clu("node", "list")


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
    log("worker-1 leaves today, which needs a confirmation")
    try:
        set_until(cluster, utc_date(0))
    except RuntimeError as err:
        assert "Pass `--yes`" in str(err), err
    else:
        raise AssertionError("removed a worker without asking")
    assert "leaves" not in cluster.clu("node", "list")

    assert cluster.wireguard_peers() >= 2
    peers = cluster.wireguard_peers()
    set_until(cluster, utc_date(0), "--yes")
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
    wait_until_longhorn_forgets(cluster, "worker-1")
    assert not cluster.etcd_values("/ucloud/node-teardown/")
    assert not cluster.etcd_values("/ucloud/node-until/")


def wait_until_longhorn_forgets(
    cluster: LifecycleCluster, node: str
) -> None:
    wait_until(
        f"Longhorn to forget {node}",
        lambda: node not in cluster.longhorn_nodes(),
        timeout=300,
    )


def verify_work_survives_a_dead_worker(cluster: LifecycleCluster) -> None:
    log("powering off worker-2 while it runs the keeper pod")
    wait_until(
        "a volume copy on both nodes",
        lambda: min(map(cluster.copies_on, ("node1", "worker-2"))) == 1
        and cluster.volumes_are_healthy(),
        timeout=900,
    )
    cluster.kubectl("cordon node1")
    cluster.kubectl("delete pod -l app=keeper")
    wait_until(
        "the keeper pod on worker-2",
        lambda: cluster.keeper_node() == "worker-2",
        timeout=300,
    )
    cluster.kubectl("uncordon node1")
    cluster.vms["worker-2"].stop()
    wait_until(
        "the keeper pod to move to node1",
        lambda: cluster.keeper_node() == "node1",
        timeout=1200,
    )
    assert cluster.keeper_exec("cat /data/file") == "precious"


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
    observation = cluster.etcd_values(key)[key]
    cluster.etcd_put(
        key, {**observation, "since": stamp, "majority_since": stamp}
    )


def verify_removal_of_a_silent_worker(cluster: LifecycleCluster) -> None:
    log("worker-2 is silent for 31 days and has the only copy of a volume")
    cluster.apply(LOCAL_VOLUME.replace("WORKER", "worker-2"))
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
    assert cluster.keeper_node() == "node1"
    assert cluster.keeper_exec("cat /data/file") == "precious"

    # Longhorn keeps a node on record while a volume has a stale copy there.
    cluster.kubectl("delete deploy/keeper pvc/keeper --timeout=180s")
    wait_until_longhorn_forgets(cluster, "worker-2")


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
        deb = build_deb(bin_dir, debs, OLD_VERSION)
        cluster.install(deb, {"worker-2": ["--until", utc_date(60)]})
        log("waiting for Longhorn on all three nodes")
        wait_until(
            "Longhorn on 3 nodes",
            lambda: cluster.longhorn_ready_count() == 3,
            timeout=900,
        )

        verify_date_set_while_adding(cluster)
        start_keeper(cluster)
        host_storage_controllers_on_worker_1(cluster)
        verify_local_volume_prevents_draining(cluster)
        verify_work_moves_ahead_of_the_date(cluster)
        verify_cancelling_restores_the_node(cluster)
        verify_removal_on_the_date(cluster)
        verify_work_survives_a_dead_worker(cluster)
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

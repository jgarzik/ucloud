#!/usr/bin/env python3
"""Rootless 3-VM QEMU/KVM check that nodes find their site by themselves.

Runs without Longhorn, so it takes only a few minutes:

  1. Slows down the network of `worker-2`, as if it were on another continent.
  2. Adds both workers without naming a site. `worker-1` must join the site of
     `node1`, and `worker-2` must start one of its own, with its own pool.
  3. Renames the site of `node1`, and turns `worker-1` into a node from a
     release that did not detect sites. It must follow into the renamed site.
"""

from __future__ import annotations

import shutil
import signal
import sys
import tempfile
from pathlib import Path

from run_archive_upgrade_e2e import NODE_IPS, OLD_VERSION, PRESEED, wait_until
from run_node_lifecycle_e2e import LifecycleCluster
from run_upgrade_e2e import REPO_ROOT, build_deb, log, run_cmd

WITHOUT_LONGHORN = PRESEED.replace("min_nodes = 2", "min_nodes = 9")


class PlacementCluster(LifecycleCluster):
    preseed = WITHOUT_LONGHORN

    def preload_images(self) -> None:
        """Nothing here needs the large images."""

    def slow_down(self, node: str, delay: str) -> None:
        find = f"ip -br -4 addr | awk '/{NODE_IPS[node]}/ {{print $1}}'"
        self.ssh(
            node, f"sudo tc qdisc add dev $({find}) root netem delay {delay}"
        )

    def sites(self) -> dict[str, str]:
        nodes = self.etcd_values("/ucloud/nodes/").values()
        return {n["hostname"]: n["site"] for n in nodes}

    def forget_how_site_was_chosen(self, hostname: str) -> None:
        for key, node in self.etcd_values("/ucloud/nodes/").items():
            if node["hostname"] == hostname:
                del node["site_settled"]
                self.etcd_put(key, node)


def verify_new_nodes_find_their_site(cluster: PlacementCluster) -> None:
    log("waiting for both workers to find their site")
    expected = {"node1": "default", "worker-1": "default", "worker-2": "site-2"}
    wait_until(
        "every node to be placed",
        lambda: cluster.sites() == expected,
        timeout=120,
    )
    wait_until(
        "a pool for the new site",
        lambda: "site-2" in cluster.clu("storage", "pool", "list"),
        timeout=90,
    )


def verify_left_over_node_moves(cluster: PlacementCluster) -> None:
    log("worker-1 has a site that nobody chose, next to a renamed one")
    cluster.clu_sudo("node", "set-site", "node1", "us")
    cluster.forget_how_site_was_chosen("worker-1")
    expected = {"node1": "us", "worker-1": "us", "worker-2": "site-2"}
    wait_until(
        "worker-1 to follow node1",
        lambda: cluster.sites() == expected,
        timeout=120,
    )


def main() -> int:
    work = Path(tempfile.mkdtemp(prefix="ucloud-placement-e2e-"))
    bin_dir = REPO_ROOT / "target" / "release"
    cluster = PlacementCluster(work, bin_dir)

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
        cluster.slow_down("worker-2", "60ms")
        cluster.install(build_deb(bin_dir, debs, OLD_VERSION))

        verify_new_nodes_find_their_site(cluster)
        verify_left_over_node_moves(cluster)
        log("ALL PLACEMENT ASSERTIONS PASSED!")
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

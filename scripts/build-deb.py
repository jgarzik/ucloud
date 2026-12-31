#!/usr/bin/env python3
"""Build Debian FHS `.deb` packages for Ulti-cloud (`ucloud-node`, `ucloud-cli`).

Produces standard Debian packages using `dpkg-deb --root-owner-group --build`:
  - `ucloud-node_<version>_<arch>.deb`: `/usr/bin/clud`, `/usr/bin/ucloud-ctl`,
    `/etc/apt/apt.conf.d/51ucloud-node-hold`, and Debian maintainer scripts
    (`postinst`, `prerm`) maintaining `/usr/local/bin/` compatibility symlinks.
  - `ucloud-cli_<version>_<arch>.deb`: `/usr/bin/clu`.

Optionally emits `SHA256SUMS` and `release-manifest.json` for GitHub Releases
and zero-SSH `clu cluster upgrade`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import shutil
import subprocess
import tempfile
import tomllib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
PKG_DATA_DIR = REPO_ROOT / "packaging" / "debian" / "ucloud-node"


def detect_deb_arch() -> str:
    machine = platform.machine().lower()
    if machine in ("x86_64", "amd64"):
        return "amd64"
    if machine in ("aarch64", "arm64"):
        return "arm64"
    raise SystemExit(f"unsupported architecture: {machine}")


def read_workspace_version() -> str:
    cargo_toml = REPO_ROOT / "Cargo.toml"
    data = tomllib.loads(cargo_toml.read_text(encoding="utf-8"))
    return str(data["workspace"]["package"]["version"])


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def copy_exec(src: Path, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)
    dst.chmod(0o755)


def copy_file(src: Path, dst: Path, mode: int) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)
    dst.chmod(mode)


def dir_installed_size_kb(root: Path) -> int:
    total = 0
    for p in root.rglob("*"):
        if p.is_file() and not p.is_symlink():
            total += p.stat().st_size
    return max(1, (total + 1023) // 1024)


def run_dpkg_deb(stage_dir: Path, out_deb: Path) -> None:
    subprocess.run(
        [
            "dpkg-deb",
            "--root-owner-group",
            "--build",
            str(stage_dir),
            str(out_deb),
        ],
        check=True,
    )


def build_ucloud_node(
    bin_dir: Path, out_dir: Path, version: str, arch: str
) -> Path:
    clud_bin = bin_dir / "clud"
    ctl_bin = bin_dir / "ucloud-ctl"
    for b in (clud_bin, ctl_bin):
        if not b.is_file():
            raise SystemExit(f"missing binary: {b}")

    with tempfile.TemporaryDirectory(prefix="ucloud-node-deb-") as tmp:
        stage = Path(tmp) / "pkg"
        copy_exec(clud_bin, stage / "usr" / "bin" / "clud")
        copy_exec(ctl_bin, stage / "usr" / "bin" / "ucloud-ctl")
        copy_file(
            PKG_DATA_DIR / "51ucloud-node-hold",
            stage / "etc" / "apt" / "apt.conf.d" / "51ucloud-node-hold",
            0o644,
        )

        debian_dir = stage / "DEBIAN"
        debian_dir.mkdir(parents=True, exist_ok=True)
        size_kb = dir_installed_size_kb(stage)
        control = (
            "Package: ucloud-node\n"
            f"Version: {version}\n"
            "Section: admin\n"
            "Priority: optional\n"
            f"Architecture: {arch}\n"
            f"Installed-Size: {size_kb}\n"
            "Maintainer: Ulti-cloud Contributors <maintainers@ucloud.invalid>\n"
            "Homepage: https://github.com/jgarzik/ucloud\n"
            "Depends: ca-certificates, curl, jq, nftables, wireguard-tools\n"
            "Recommends: open-iscsi, nfs-common\n"
            "Description: Ulti-cloud host node agent (clud) and Cluster 0 controller (ucloud-ctl)\n"
            " Provides the hardened Ulti-cloud host daemon (clud) and unprivileged\n"
            " Cluster 0 controller, CA, and WireGuard coordinator (ucloud-ctl).\n"
        )
        (debian_dir / "control").write_text(control, encoding="utf-8")
        (debian_dir / "conffiles").write_text(
            "/etc/apt/apt.conf.d/51ucloud-node-hold\n", encoding="utf-8"
        )
        copy_file(PKG_DATA_DIR / "postinst", debian_dir / "postinst", 0o755)
        copy_file(PKG_DATA_DIR / "prerm", debian_dir / "prerm", 0o755)

        out_deb = out_dir / f"ucloud-node_{version}_{arch}.deb"
        run_dpkg_deb(stage, out_deb)
        return out_deb


def build_ucloud_cli(
    bin_dir: Path, out_dir: Path, version: str, arch: str
) -> Path:
    clu_bin = bin_dir / "clu"
    if not clu_bin.is_file():
        raise SystemExit(f"missing binary: {clu_bin}")

    with tempfile.TemporaryDirectory(prefix="ucloud-cli-deb-") as tmp:
        stage = Path(tmp) / "pkg"
        copy_exec(clu_bin, stage / "usr" / "bin" / "clu")

        debian_dir = stage / "DEBIAN"
        debian_dir.mkdir(parents=True, exist_ok=True)
        size_kb = dir_installed_size_kb(stage)
        control = (
            "Package: ucloud-cli\n"
            f"Version: {version}\n"
            "Section: admin\n"
            "Priority: optional\n"
            f"Architecture: {arch}\n"
            f"Installed-Size: {size_kb}\n"
            "Maintainer: Ulti-cloud Contributors <maintainers@ucloud.invalid>\n"
            "Homepage: https://github.com/jgarzik/ucloud\n"
            "Recommends: wireguard-tools, openssh-client\n"
            "Description: Ulti-cloud workstation CLI (clu)\n"
            " Command-line interface for initializing, bootstrapping, and operating\n"
            " Ulti-cloud organizations and Cluster 0 infrastructure.\n"
        )
        (debian_dir / "control").write_text(control, encoding="utf-8")

        out_deb = out_dir / f"ucloud-cli_{version}_{arch}.deb"
        run_dpkg_deb(stage, out_deb)
        return out_deb


def write_release_metadata(out_dir: Path, version: str, debs: list[Path]) -> None:
    entries = []
    sum_lines = []
    for deb in sorted(debs, key=lambda p: p.name):
        digest = sha256_file(deb)
        sum_lines.append(f"{digest}  {deb.name}\n")
        parts = deb.stem.split("_")
        pkg_name = parts[0] if len(parts) >= 3 else deb.stem
        arch = parts[-1] if len(parts) >= 3 else "unknown"
        entries.append(
            {
                "package": pkg_name,
                "filename": deb.name,
                "arch": arch,
                "sha256": digest,
                "size_bytes": deb.stat().st_size,
            }
        )

    bom_path = REPO_ROOT / "crates" / "ucloud-core" / "platform-bom.json"
    platform_bom = None
    if bom_path.is_file():
        raw_bom = json.loads(bom_path.read_text(encoding="utf-8"))
        platform_bom = {
            "ucloud_version": version,
            "etcd_version": raw_bom["etcd_version"],
            "k3s_version": raw_bom["k3s_version"],
            "cert_manager_version": raw_bom["cert_manager"]["version"],
            "longhorn_version": raw_bom["longhorn"]["version"],
        }

    (out_dir / "SHA256SUMS").write_text("".join(sum_lines), encoding="utf-8")
    manifest = {
        "schema_version": 1,
        "version": version,
        "artifacts": entries,
    }
    if platform_bom is not None:
        manifest["platform_bom"] = platform_bom
    (out_dir / "release-manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--bin-dir",
        type=Path,
        default=REPO_ROOT / "target" / "release",
        help="Directory containing compiled clud, ucloud-ctl, and clu binaries",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=REPO_ROOT / "target" / "debian",
        help="Output directory for generated .deb packages",
    )
    parser.add_argument(
        "--version",
        default=None,
        help="Debian package version (defaults to Cargo.toml workspace version)",
    )
    parser.add_argument(
        "--arch",
        default=None,
        help="Debian architecture (amd64 or arm64; defaults to host arch)",
    )
    parser.add_argument(
        "--only",
        choices=("all", "node", "cli"),
        default="all",
        help="Which packages to build",
    )
    parser.add_argument(
        "--write-manifest",
        action="store_true",
        help="Also emit SHA256SUMS and release-manifest.json for all .deb files in out-dir",
    )
    args = parser.parse_args()

    version = (args.version or read_workspace_version()).lstrip("v")
    arch = args.arch or detect_deb_arch()
    args.out_dir.mkdir(parents=True, exist_ok=True)

    built: list[Path] = []
    if args.only in ("all", "node"):
        built.append(build_ucloud_node(args.bin_dir, args.out_dir, version, arch))
    if args.only in ("all", "cli"):
        built.append(build_ucloud_cli(args.bin_dir, args.out_dir, version, arch))

    for deb in built:
        print(f"built {deb} ({deb.stat().st_size} bytes, sha256={sha256_file(deb)})")

    if args.write_manifest:
        all_debs = sorted(args.out_dir.glob("*.deb"))
        write_release_metadata(args.out_dir, version, all_debs)
        print(f"wrote {args.out_dir / 'SHA256SUMS'} and release-manifest.json")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

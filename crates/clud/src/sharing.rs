//! Reports the filesystems that take volumes, and the devices that do not.

use std::collections::BTreeSet;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use tracing::warn;
use ucloud_core::{DiskDevice, RootFilesystemStats, UnusedDevice};

use crate::claim::{claim_failure, list_block_devices, DISKS_DIR};
use crate::disks::{analyze, Finding, Occasion, SkipReason, Verdict};
use crate::os::{
    discover_storage_fs, nearest_existing_path,
    resolve_storage_media_for_path, UCLOUD_STORAGE_DATA_PATH,
};

/// What the disks of this node contribute besides the main filesystem.
#[derive(Debug, Clone, Default)]
pub struct Contribution {
    pub filesystems: Vec<RootFilesystemStats>,
    pub unused: Vec<UnusedDevice>,
}

/// Measures every further filesystem and makes it ready to take volumes.
pub fn discover_contribution(disks: &[DiskDevice]) -> Result<Contribution> {
    let findings = analyze(&list_block_devices()?, Occasion::Running);
    let main = nearest_existing_path(Path::new(UCLOUD_STORAGE_DATA_PATH));
    let filesystems = other_filesystems(&findings, &main)?
        .iter()
        .filter_map(|mountpoint| match share(mountpoint, disks) {
            Ok(stats) => Some(stats),
            Err(err) => {
                warn!(
                    at = %mountpoint.display(),
                    error = %format!("{err:#}"),
                    "cannot store volumes in this filesystem"
                );
                None
            }
        })
        .collect();
    Ok(Contribution {
        filesystems,
        unused: findings.iter().filter_map(unused_device).collect(),
    })
}

/// The mount points of all shared filesystems except the one that holds
/// `main`. Each filesystem counts once, however often it is mounted.
fn other_filesystems(
    findings: &[Finding],
    main: &Path,
) -> Result<Vec<PathBuf>> {
    let main_id = filesystem_id(main)?;
    let mut seen = BTreeSet::from([main_id]);
    Ok(findings
        .iter()
        .filter_map(|finding| match &finding.verdict {
            Verdict::Share { mountpoint } => Some(PathBuf::from(mountpoint)),
            Verdict::Claim | Verdict::Skip(_) => None,
        })
        .filter(|at| filesystem_id(at).is_ok_and(|id| seen.insert(id)))
        .collect())
}

fn filesystem_id(path: &Path) -> Result<u64> {
    let meta = std::fs::metadata(path)
        .with_context(|| format!("looking up {}", path.display()))?;
    Ok(meta.dev())
}

fn share(
    mountpoint: &Path,
    disks: &[DiskDevice],
) -> Result<RootFilesystemStats> {
    let media = resolve_storage_media_for_path(disks, mountpoint);
    let mut stats = discover_storage_fs(mountpoint, media)
        .context("its size is unknown")?;
    if mountpoint.starts_with(DISKS_DIR) {
        stats.reserved_bytes = reserve_of_claimed_disk(&stats);
    }
    // Longhorn does not create the folder of a disk that is added later.
    std::fs::create_dir_all(stats.volumes_path())
        .context("creating the folder for volumes")?;
    Ok(stats)
}

/// Nothing but volumes is stored on a claimed disk, so it needs less free
/// space than one that other software may fill.
fn reserve_of_claimed_disk(stats: &RootFilesystemStats) -> u64 {
    stats.reserved_bytes.min(stats.total_bytes / 20)
}

/// Describes a device that an admin could expect to be used.
fn unused_device(finding: &Finding) -> Option<UnusedDevice> {
    let reason = match finding.verdict {
        Verdict::Share { .. }
        | Verdict::Skip(
            SkipReason::System | SkipReason::Swap | SkipReason::TooSmall,
        ) => return None,
        Verdict::Skip(reason) => reason.to_string(),
        Verdict::Claim => claim_failure(&finding.device)
            .unwrap_or_else(|| "blank; will be formatted soon".to_string()),
    };
    Some(UnusedDevice {
        path: finding.path.to_string_lossy().into_owned(),
        size_bytes: finding.size_bytes,
        reason,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1 << 30;

    fn finding(path: &str, verdict: Verdict) -> Finding {
        Finding {
            device: path.trim_start_matches("/dev/").into(),
            path: path.into(),
            size_bytes: 1 << 40,
            verdict,
        }
    }

    #[test]
    fn main_filesystem_is_not_counted_twice() {
        let here = std::env::temp_dir();
        let shared = finding(
            "/dev/sdb",
            Verdict::Share {
                mountpoint: here.to_string_lossy().into_owned(),
            },
        );
        let twice = [shared.clone(), shared];

        let found = other_filesystems(&twice, &here).unwrap();
        assert_eq!(found, Vec::<PathBuf>::new());
        // `/proc` stands for any other filesystem.
        let found = other_filesystems(&twice, Path::new("/proc")).unwrap();
        assert_eq!(found, [here]);
    }

    #[test]
    fn only_surprising_devices_are_explained() {
        let reason = |verdict| {
            unused_device(&finding("/dev/sdb", verdict)).map(|u| u.reason)
        };
        assert_eq!(reason(Verdict::Skip(SkipReason::System)), None);
        assert_eq!(reason(Verdict::Skip(SkipReason::Swap)), None);
        assert_eq!(
            reason(Verdict::Skip(SkipReason::HasContent)).as_deref(),
            Some("has content")
        );
    }

    #[test]
    fn claimed_disks_keep_little_space_free() {
        let stats = |total_bytes| RootFilesystemStats {
            mountpoint: "/x".into(),
            total_bytes,
            used_bytes: 0,
            available_bytes: total_bytes,
            reserved_bytes: ucloud_core::compute_storage_reserve_bytes(
                total_bytes,
            ),
            media_type: None,
        };
        assert_eq!(reserve_of_claimed_disk(&stats(100 * GIB)), 5 * GIB);
        // Large disks are limited by the normal maximum.
        assert_eq!(reserve_of_claimed_disk(&stats(8192 * GIB)), 100 * GIB);
    }
}

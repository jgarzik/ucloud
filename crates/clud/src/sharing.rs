//! Reports the filesystems that take volumes, and the devices that do not.

use std::collections::BTreeSet;
use std::fs::{DirBuilder, Metadata};
use std::io::ErrorKind;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::Path;

use anyhow::{bail, Context, Result};
use ucloud_core::{DiskDevice, RootFilesystemStats, UnusedDevice};

use crate::claim::{claim_failure, list_block_devices, DISKS_DIR};
use crate::disks::{analyze, Finding, Occasion, SkipReason, Verdict};
use crate::os::{
    discover_storage_fs, nearest_existing_path,
    resolve_storage_media_for_path, UCLOUD_STORAGE_DATA_PATH,
};

const ROOT: u32 = 0;
const STICKY: u32 = 0o1000;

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
    let mut contribution = Contribution {
        filesystems: Vec::new(),
        unused: findings.iter().filter_map(unused_device).collect(),
    };
    for (finding, mountpoint) in other_filesystems(&findings, &main)? {
        match share(mountpoint, disks) {
            Ok(stats) => contribution.filesystems.push(stats),
            Err(err) => contribution
                .unused
                .push(describe(finding, format!("{err:#}"))),
        }
    }
    Ok(contribution)
}

/// All shared filesystems except the one that holds `main`, with their mount
/// points. Each filesystem counts once, however often it is mounted.
fn other_filesystems<'a>(
    findings: &'a [Finding],
    main: &Path,
) -> Result<Vec<(&'a Finding, &'a Path)>> {
    let main_id = filesystem_id(main)?;
    let mut seen = BTreeSet::from([main_id]);
    Ok(findings
        .iter()
        .filter_map(|finding| match &finding.verdict {
            Verdict::Share { mountpoint } => {
                Some((finding, Path::new(mountpoint)))
            }
            Verdict::Claim | Verdict::Skip(_) => None,
        })
        .filter(|(_, at)| filesystem_id(at).is_ok_and(|id| seen.insert(id)))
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
    prepare_folder(mountpoint, Path::new(&stats.volumes_path()), ROOT)?;
    Ok(stats)
}

/// Creates the folder for volumes, which Longhorn does not do by itself.
///
/// The filesystem may have been used by others. Nobody but `owner` may be able
/// to replace the folder, or to point it to another place.
fn prepare_folder(mountpoint: &Path, folder: &Path, owner: u32) -> Result<()> {
    let top = std::fs::symlink_metadata(mountpoint)?;
    // In a sticky folder, others can only replace their own files.
    let is_sticky = top.mode() & STICKY != 0;
    if top.uid() != owner || (is_writable_by_others(&top) && !is_sticky) {
        bail!("other users can change its top folder");
    }
    match DirBuilder::new().mode(0o700).create(folder) {
        Err(err) if err.kind() != ErrorKind::AlreadyExists => {
            return Err(err).context("creating the folder for volumes");
        }
        _ => {}
    }
    let found = std::fs::symlink_metadata(folder)?;
    let is_ours = found.is_dir()
        && found.uid() == owner
        && found.dev() == top.dev()
        && !is_writable_by_others(&found);
    if !is_ours {
        bail!("{} belongs to something else", folder.display());
    }
    Ok(())
}

fn is_writable_by_others(folder: &Metadata) -> bool {
    const GROUP_OR_OTHERS_WRITE: u32 = 0o022;
    folder.mode() & GROUP_OR_OTHERS_WRITE != 0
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
    Some(describe(finding, reason))
}

fn describe(finding: &Finding, reason: String) -> UnusedDevice {
    UnusedDevice {
        path: finding.path.to_string_lossy().into_owned(),
        size_bytes: finding.size_bytes,
        reason,
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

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
        assert_eq!(found, []);
        // `/proc` stands for any other filesystem.
        let found = other_filesystems(&twice, Path::new("/proc")).unwrap();
        assert_eq!(found, [(&twice[0], here.as_path())]);
    }

    #[test]
    fn folder_for_volumes_cannot_be_planted_by_others() {
        let top = std::env::temp_dir()
            .join(format!("clud-sharing-{}", uuid::Uuid::new_v4()));
        let folder = top.join("ucloud-storage");
        let set_mode = |path: &Path, mode| {
            let mode = std::fs::Permissions::from_mode(mode);
            std::fs::set_permissions(path, mode).unwrap();
        };
        std::fs::create_dir(&top).unwrap();
        set_mode(&top, 0o755);
        let me = std::fs::metadata(&top).unwrap().uid();
        let prepare = |owner| prepare_folder(&top, &folder, owner);

        assert!(prepare(me + 1).is_err(), "somebody else owns the top");
        set_mode(&top, 0o777);
        assert!(prepare(me).is_err(), "everybody can rename the folder");
        assert!(!folder.exists());

        set_mode(&top, 0o755);
        std::os::unix::fs::symlink("/", &folder).unwrap();
        assert!(prepare(me).is_err(), "a link leads elsewhere");
        std::fs::remove_file(&folder).unwrap();

        prepare(me).unwrap();
        assert_eq!(std::fs::metadata(&folder).unwrap().mode() & 0o777, 0o700);
        prepare(me).unwrap();
        set_mode(&folder, 0o1777);
        assert!(prepare(me).is_err(), "others can write to the folder");
        std::fs::remove_dir_all(&top).unwrap();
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

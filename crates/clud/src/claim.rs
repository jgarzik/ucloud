//! Formats and mounts the unused disks of a node for the storage pools.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use serde::Deserialize;
use tracing::{info, warn};
use uuid::Uuid;

use crate::disks::{analyze, BlockDevice, Finding, Occasion, Verdict};
use crate::os::{run_cmd, run_cmd_with_timeout, write_file_mode};

/// Where claimed disks are mounted.
pub const DISKS_DIR: &str = "/var/lib/ucloud/disks";
const FSTAB: &str = "/etc/fstab";

/// A broken disk can block `lsblk` for minutes.
const LIST_TIMEOUT: Duration = Duration::from_secs(5);

/// Linux's `O_EXCL`. For a block device, the kernel then refuses to open it if
/// a filesystem, RAID array, volume group or swap area is using it.
const OPEN_EXCLUSIVELY: i32 = 0o200;

/// How much to read at both ends of a disk to tell that it is blank.
/// Partition tables and most other formats leave traces there.
const BLANK_PROBE_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Deserialize)]
struct Lsblk {
    blockdevices: Vec<BlockDevice>,
}

/// Whether this node is being handed over or already at work. A worker that is
/// promoted to controller is at work, and its disks may hold data.
pub fn occasion_for(state_dir: &Path) -> Occasion {
    if state_dir.join("state.json").exists() {
        Occasion::Running
    } else {
        Occasion::Joining
    }
}

/// Why devices could not be claimed since `clud` started, by kernel name.
static FAILURES: Mutex<BTreeMap<String, String>> = Mutex::new(BTreeMap::new());

fn failures() -> MutexGuard<'static, BTreeMap<String, String>> {
    FAILURES.lock().expect("no thread panics holding this lock")
}

/// Why `device` could not be claimed, if that was tried.
pub fn claim_failure(device: &str) -> Option<String> {
    failures().get(device).cloned()
}

/// Claims all unused disks. Problems are logged, and each disk is tried once
/// for as long as it stays attached. The node is useful without it.
pub fn claim_unused_disks(occasion: Occasion) {
    let disks = match list_block_devices() {
        Ok(disks) => disks,
        Err(err) => {
            warn!(error = %format!("{err:#}"), "cannot look for unused disks");
            return;
        }
    };
    let findings = analyze(&disks, occasion);
    failures()
        .retain(|device, _| findings.iter().any(|f| f.device == *device));

    for finding in findings {
        let device = &finding.device;
        if finding.verdict != Verdict::Claim || claim_failure(device).is_some()
        {
            continue;
        }
        match claim(&finding, occasion) {
            Ok(at) => info!(device, at = %at.display(), "claimed unused disk"),
            Err(err) => {
                let reason = format!("{err:#}");
                warn!(device, reason, "left disk alone");
                failures().insert(device.clone(), reason);
            }
        }
    }
}

pub fn list_block_devices() -> Result<Vec<BlockDevice>> {
    let columns = "NAME,PATH,SIZE,RO,RM,TYPE,TRAN,MODEL,FSTYPE,PTTYPE,\
                   MOUNTPOINTS";
    let raw = run_cmd_with_timeout(
        "lsblk",
        &["--json", "--bytes", "--output", columns],
        LIST_TIMEOUT,
    )
    .context("listing disks failed or took too long")?;
    let mut tree: Lsblk =
        serde_json::from_str(&raw).context("reading the list of disks")?;
    for disk in &mut tree.blockdevices {
        if disk.name.starts_with("nvme") {
            disk.tran = nvme_transport(Path::new("/sys/block"), &disk.name);
        }
    }
    Ok(tree.blockdevices)
}

/// How an NVMe disk is connected, such as `nvme-pcie` or `nvme-tcp`. `lsblk`
/// calls all of them `nvme`. Returns `None` unless all paths to it agree.
fn nvme_transport(sys_block: &Path, name: &str) -> Option<String> {
    let device = sys_block.join(name).join("device");
    let read = |controller: &Path| {
        std::fs::read_to_string(controller.join("transport")).ok()
    };
    let transport = read(&device).or_else(|| {
        // With multipath support, this is a subsystem with its controllers.
        let controllers =
            std::fs::read_dir(&device).ok()?.flatten().filter(|entry| {
                is_nvme_controller(&entry.file_name().to_string_lossy())
            });
        let paths: Option<BTreeSet<String>> =
            controllers.map(|entry| read(&entry.path())).collect();
        let mut paths = paths?.into_iter();
        paths.next().filter(|_| paths.next().is_none())
    })?;
    Some(format!("nvme-{}", transport.trim()))
}

/// Whether `name` is like `nvme0`, and not like the disk `nvme0n1`.
fn is_nvme_controller(name: &str) -> bool {
    name.strip_prefix("nvme").is_some_and(|number| {
        !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit())
    })
}

fn claim(finding: &Finding, occasion: Occasion) -> Result<PathBuf> {
    let path = finding.path.as_path();
    let mut device = open_unused(path)?;
    if occasion == Occasion::Running && !is_blank(&mut device)? {
        bail!("it has content without a known format");
    }
    // The tools below open the device exclusively themselves.
    drop(device);

    let id = Uuid::new_v4();
    format_ext4(path, id)?;
    let mountpoint = Path::new(DISKS_DIR).join(id.to_string());
    std::fs::create_dir_all(&mountpoint)?;
    mount_at_every_boot(Path::new(FSTAB), id, &mountpoint)?;
    run_cmd("mount", &[&mountpoint.to_string_lossy()])?;
    Ok(mountpoint)
}

fn open_unused(path: &Path) -> Result<File> {
    let opened = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(OPEN_EXCLUSIVELY)
        .open(path);
    match opened {
        Err(err) if err.kind() == ErrorKind::ResourceBusy => {
            bail!("something on this node is using it")
        }
        other => Ok(other?),
    }
}

/// Whether both ends are zero. Other content has no signature that `lsblk`
/// would know, such as the data of an application that uses the raw disk.
fn is_blank(device: &mut File) -> Result<bool> {
    let size = device.seek(SeekFrom::End(0))?;
    for start in [0, size.saturating_sub(BLANK_PROBE_BYTES)] {
        device.seek(SeekFrom::Start(start))?;
        let mut content = Vec::new();
        device.take(BLANK_PROBE_BYTES).read_to_end(&mut content)?;
        if content.iter().any(|byte| *byte != 0) {
            return Ok(false);
        }
    }
    Ok(true)
}

fn format_ext4(path: &Path, id: Uuid) -> Result<()> {
    let path = path.to_string_lossy();
    run_cmd("wipefs", &["--all", &path])?;
    // No space is set aside for root, since only volumes are stored here.
    let id = id.to_string();
    run_cmd("mkfs.ext4", &["-q", "-m", "0", "-U", &id, &path])?;
    Ok(())
}

/// Adds the filesystem to `fstab`. The node must still boot without the disk.
fn mount_at_every_boot(
    fstab: &Path,
    id: Uuid,
    mountpoint: &Path,
) -> Result<()> {
    let mut content = std::fs::read_to_string(fstab)
        .with_context(|| format!("reading {}", fstab.display()))?;
    if !content.is_empty() && !content.ends_with('\n') {
        content.push('\n');
    }
    let at = mountpoint.display();
    let entry = format!("UUID={id} {at} ext4 defaults,noatime,nofail 0 2\n");
    write_file_mode(fstab, &(content + &entry), 0o644)
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    fn scratch_file(name: &str) -> PathBuf {
        let dir = std::env::temp_dir();
        dir.join(format!("clud-claim-{name}-{}", Uuid::new_v4()))
    }

    #[test]
    fn promoting_a_worker_is_not_a_handover() {
        let dir = scratch_file("state");
        std::fs::create_dir(&dir).unwrap();
        assert_eq!(occasion_for(&dir), Occasion::Joining);
        std::fs::write(dir.join("state.json"), "{}").unwrap();
        assert_eq!(occasion_for(&dir), Occasion::Running);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn nvme_disks_behind_a_network_are_told_apart() {
        let sys = scratch_file("sys");
        let connect = |folder: &str, transport: &str| {
            let at = sys.join(folder);
            std::fs::create_dir_all(&at).unwrap();
            std::fs::write(at.join("transport"), transport).unwrap();
        };
        connect("nvme0n1/device", "pcie\n");
        connect("nvme1n1/device", "tcp\n");
        connect("nvme2n1/device/nvme2", "pcie\n");
        connect("nvme3n1/device/nvme3", "pcie\n");
        connect("nvme3n1/device/nvme4", "rdma\n");

        let found = ["nvme0n1", "nvme1n1", "nvme2n1", "nvme3n1", "nvme9n1"]
            .map(|name| nvme_transport(&sys, name));
        std::fs::remove_dir_all(&sys).unwrap();
        let found = found.each_ref().map(Option::as_deref);
        let pcie = Some("nvme-pcie");
        assert_eq!(found, [pcie, Some("nvme-tcp"), pcie, None, None]);
    }

    #[test]
    fn content_at_either_end_means_not_blank() {
        let size = 3 * BLANK_PROBE_BYTES;
        let path = scratch_file("blank");
        for (position, blank) in
            [(None, true), (Some(0), false), (Some(size - 1), false)]
        {
            let mut file = File::create_new(&path).unwrap();
            file.set_len(size).unwrap();
            if let Some(position) = position {
                file.seek(SeekFrom::Start(position)).unwrap();
                file.write_all(b"x").unwrap();
            }
            let mut file = File::open(&path).unwrap();
            assert_eq!(is_blank(&mut file).unwrap(), blank, "{position:?}");
            std::fs::remove_file(&path).unwrap();
        }
    }

    #[test]
    fn fstab_keeps_its_entries_and_boots_without_the_disk() {
        let fstab = scratch_file("fstab");
        std::fs::write(&fstab, "LABEL=root / ext4 defaults 0 1").unwrap();
        let id = Uuid::new_v4();
        mount_at_every_boot(&fstab, id, Path::new("/mnt/x")).unwrap();

        let content = std::fs::read_to_string(&fstab).unwrap();
        std::fs::remove_file(&fstab).unwrap();
        let lines: Vec<_> = content.lines().collect();
        assert_eq!(lines[0], "LABEL=root / ext4 defaults 0 1");
        assert!(lines[1].starts_with(&format!("UUID={id} /mnt/x ext4 ")));
        assert!(lines[1].contains("nofail"));
        assert_eq!(lines.len(), 2);
    }
}

//! Decides what each disk of a node can contribute to the storage pools.
//!
//! Partitions and RAID arrays are taken as delivered. Filesystems that are in
//! use are shared, and unused devices are claimed: formatted and mounted. This
//! module only decides; the kernel has the last word, because a device is only
//! formatted after it could be opened exclusively.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};

use serde::Deserialize;

const GIB: u64 = 1024 * 1024 * 1024;

/// Smaller devices are boot partitions and leftovers.
const MIN_USEFUL_BYTES: u64 = 10 * GIB;

/// Longhorn stores volume copies in sparse files, which it supports only here.
const SUPPORTED_FILESYSTEMS: [&str; 2] = ["ext4", "xfs"];

/// Filesystems mounted here or below are never shared.
const SYSTEM_FOLDERS: [&str; 6] = [
    "/boot",
    "/tmp",
    "/var/tmp",
    "/run",
    "/media",
    "/var/lib/kubelet",
];

/// Connections that only lead to disks of this machine. Everything else may be
/// removable, or in use by other machines too.
const LOCAL_TRANSPORTS: [&str; 6] =
    ["nvme-pcie", "sata", "sas", "ata", "spi", "virtio"];

/// Device names that are virtual or reached through a network.
const IGNORED_NAMES: [&str; 9] = [
    "loop", "sr", "zram", "ram", "fd", "nbd", "rbd", "drbd", "zd",
];

/// One device in the tree printed by `lsblk --json --bytes`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct BlockDevice {
    pub name: String,
    #[serde(default)]
    pub path: PathBuf,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub ro: bool,
    #[serde(default)]
    pub rm: bool,
    #[serde(default, rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub tran: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    /// Identifies the disk itself, however many connections lead to it.
    #[serde(default)]
    pub wwn: Option<String>,
    #[serde(default)]
    pub serial: Option<String>,
    #[serde(default)]
    pub fstype: Option<String>,
    #[serde(default)]
    pub pttype: Option<String>,
    #[serde(default)]
    pub uuid: Option<String>,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub partuuid: Option<String>,
    #[serde(default)]
    pub partlabel: Option<String>,
    #[serde(default)]
    pub mountpoints: Vec<Option<String>>,
    /// Which folder of the filesystem is visible at each mount point.
    #[serde(default)]
    pub fsroots: Vec<Option<String>>,
    /// Whether `/etc/fstab` or `/etc/crypttab` names this device.
    #[serde(skip)]
    pub is_configured: bool,
    #[serde(default)]
    pub children: Vec<BlockDevice>,
}

/// When the analysis happens decides how much may be erased.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Occasion {
    /// The node is being handed over. Everything unused on it is ours.
    Joining,
    /// The node is at work. An admin may be busy with a disk, so only whole
    /// disks without any content are taken.
    Running,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Store volumes in the filesystem mounted here.
    Share {
        mountpoint: String,
    },
    /// Format the device and mount it.
    Claim,
    Skip(SkipReason),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkipReason {
    TooSmall,
    System,
    Swap,
    ReadOnly,
    MaybeShared,
    SeenTwice,
    Configured,
    UnsupportedFilesystem,
    PartOfRaid,
    PartOfLvm,
    HasContent,
}

impl fmt::Display for SkipReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooSmall => "too small",
            Self::System => "used by the system",
            Self::Swap => "used as swap",
            Self::ReadOnly => "read-only",
            Self::MaybeShared => "may be removable or shared",
            Self::SeenTwice => "two connections may lead to this disk",
            Self::Configured => "listed in fstab or crypttab but not in use",
            Self::UnsupportedFilesystem => "filesystem is not supported",
            Self::PartOfRaid => "belongs to a RAID that is not running",
            Self::PartOfLvm => "belongs to a volume group",
            Self::HasContent => "has content",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// Kernel name, such as `sda3` or `md4`.
    pub device: String,
    pub path: PathBuf,
    pub size_bytes: u64,
    pub verdict: Verdict,
}

/// Judges every device that could hold data by itself: disks, partitions, RAID
/// arrays and logical volumes that nothing else is built on.
#[must_use]
pub fn analyze(disks: &[BlockDevice], occasion: Occasion) -> Vec<Finding> {
    let repeated = repeated_identities(disks);
    let mut findings = BTreeMap::new();
    for disk in disks.iter().filter(|d| !is_ignored(d)) {
        let risk = if disk.rm || !is_local(disk) {
            Some(SkipReason::MaybeShared)
        } else if identity(disk).is_some_and(|id| repeated.contains(id)) {
            Some(SkipReason::SeenTwice)
        } else {
            None
        };
        let context = DiskContext {
            disk,
            risk,
            occasion,
        };
        collect(disk, &context, &mut findings);
    }
    findings.into_values().collect()
}

/// What matters about a disk for everything that is built on it.
#[derive(Clone, Copy)]
struct DiskContext<'a> {
    disk: &'a BlockDevice,
    /// Why nothing on this disk may be erased.
    risk: Option<SkipReason>,
    occasion: Occasion,
}

fn identity(disk: &BlockDevice) -> Option<&str> {
    let ids = [&disk.wwn, &disk.serial].into_iter().flatten();
    ids.map(|id| id.trim()).find(|id| !id.is_empty())
}

/// Identities that several disks have. The kernel lists a disk once for each
/// connection that leads to it, unless multipathing combines them.
fn repeated_identities(disks: &[BlockDevice]) -> BTreeSet<&str> {
    let mut seen = BTreeSet::new();
    disks
        .iter()
        .filter_map(identity)
        .filter(|id| !seen.insert(*id))
        .collect()
}

fn collect(
    device: &BlockDevice,
    context: &DiskContext<'_>,
    findings: &mut BTreeMap<String, Finding>,
) {
    let mut context = *context;
    if device.kind == "mpath" {
        context.risk = Some(SkipReason::MaybeShared);
    }
    for child in &device.children {
        collect(child, &context, findings);
    }
    if !device.children.is_empty() && mounts(device).is_empty() {
        return;
    }
    let finding = Finding {
        device: device.name.clone(),
        path: device.path.clone(),
        size_bytes: device.size,
        verdict: judge(device, &context),
    };
    // An array appears below each of its disks. All of them must allow erasing.
    let known = findings.get(&device.name);
    if known.is_none_or(|known| known.verdict == Verdict::Claim) {
        findings.insert(device.name.clone(), finding);
    }
}

fn judge(device: &BlockDevice, context: &DiskContext<'_>) -> Verdict {
    if let Some(verdict) = judge_mounted(device) {
        return verdict;
    }
    let disk = context.disk;
    let fstype = device.fstype.as_deref().unwrap_or_default();
    let is_whole_disk = device.name == disk.name;
    let is_blank = is_empty(device.fstype.as_deref())
        && is_empty(device.pttype.as_deref());
    let must_be_blank = context.occasion == Occasion::Running;

    let reason = if device.size < MIN_USEFUL_BYTES {
        SkipReason::TooSmall
    } else if disk.ro || device.ro {
        SkipReason::ReadOnly
    } else if let Some(risk) = context.risk {
        risk
    } else if fstype == "mpath_member" {
        SkipReason::MaybeShared
    } else if fstype == "swap" {
        SkipReason::Swap
    } else if fstype.ends_with("_raid_member") {
        SkipReason::PartOfRaid
    } else if fstype == "LVM2_member" {
        SkipReason::PartOfLvm
    } else if device.is_configured {
        SkipReason::Configured
    } else if must_be_blank && !(is_whole_disk && is_blank) {
        SkipReason::HasContent
    } else {
        return Verdict::Claim;
    };
    Verdict::Skip(reason)
}

/// Hardware RAID controllers and hypervisors do not name a connection.
fn is_local(disk: &BlockDevice) -> bool {
    match disk.tran.as_deref() {
        None | Some("") => !disk.name.starts_with("nvme"),
        Some(tran) => LOCAL_TRANSPORTS.contains(&tran),
    }
}

/// Judges a device that is in use, or returns `None` if it is not mounted.
fn judge_mounted(device: &BlockDevice) -> Option<Verdict> {
    let mounts = mounts(device);
    if mounts.is_empty() {
        return None;
    }
    let fstype = device.fstype.as_deref().unwrap_or_default();
    let skip = |reason| Some(Verdict::Skip(reason));
    if mounts.contains(&"[SWAP]") {
        return skip(SkipReason::Swap);
    }
    // Kubernetes may mount parts of a shared filesystem elsewhere too.
    let usable = mounts.iter().filter(|m| !is_for_system_only(m));
    let preference = |m: &&&str| (!shows_everything(device, m), m.len());
    let Some(mountpoint) = usable.min_by_key(preference) else {
        return skip(SkipReason::System);
    };
    if device.ro {
        return skip(SkipReason::ReadOnly);
    }
    if !SUPPORTED_FILESYSTEMS.contains(&fstype) {
        return skip(SkipReason::UnsupportedFilesystem);
    }
    if device.size < MIN_USEFUL_BYTES {
        return skip(SkipReason::TooSmall);
    }
    Some(Verdict::Share {
        mountpoint: (*mountpoint).to_string(),
    })
}

fn mounts(device: &BlockDevice) -> Vec<&str> {
    device
        .mountpoints
        .iter()
        .flatten()
        .map(String::as_str)
        .collect()
}

/// Whether `mountpoint` is not just a bind mount of some folder or file.
fn shows_everything(device: &BlockDevice, mountpoint: &str) -> bool {
    device
        .mountpoints
        .iter()
        .zip(&device.fsroots)
        .any(|(at, root)| {
            at.as_deref() == Some(mountpoint) && root.as_deref() == Some("/")
        })
}

/// Whether volumes must not be stored here: the system needs the space to
/// boot, deletes old files by itself, or unmounts the filesystem later.
fn is_for_system_only(mountpoint: &str) -> bool {
    SYSTEM_FOLDERS
        .iter()
        .any(|folder| Path::new(mountpoint).starts_with(folder))
}

fn is_empty(signature: Option<&str>) -> bool {
    signature.is_none_or(|s| s.trim().is_empty())
}

/// Leaves out devices that are not hardware, including attached volumes.
fn is_ignored(disk: &BlockDevice) -> bool {
    let is_volume = disk.model.as_deref().is_some_and(|m| {
        m.to_ascii_lowercase()
            .replace('_', "-")
            .contains("virtual-disk")
    });
    disk.kind != "disk"
        || disk.size == 0
        || is_volume
        || IGNORED_NAMES.iter().any(|n| is_numbered(&disk.name, n))
}

/// Whether `name` is `prefix` and a number, so `sr` matches `sr0` only.
fn is_numbered(name: &str, prefix: &str) -> bool {
    name.strip_prefix(prefix)
        .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const TIB: u64 = 1024 * GIB;

    fn device(name: &str, kind: &str, size: u64) -> BlockDevice {
        BlockDevice {
            name: name.into(),
            kind: kind.into(),
            size,
            ..Default::default()
        }
    }

    fn with_fs(mut dev: BlockDevice, fstype: &str) -> BlockDevice {
        dev.fstype = Some(fstype.into());
        dev
    }

    fn mounted(dev: BlockDevice, fstype: &str, at: &str) -> BlockDevice {
        let mut dev = with_fs(dev, fstype);
        dev.mountpoints = vec![Some(at.into())];
        dev
    }

    fn parent(
        mut dev: BlockDevice,
        children: Vec<BlockDevice>,
    ) -> BlockDevice {
        dev.children = children;
        dev
    }

    fn share(mountpoint: &str) -> Verdict {
        Verdict::Share {
            mountpoint: mountpoint.into(),
        }
    }

    fn verdict(
        disks: &[BlockDevice],
        name: &str,
        occasion: Occasion,
    ) -> Verdict {
        let mut found = analyze(disks, occasion);
        found.retain(|f| f.device == name);
        assert_eq!(found.len(), 1, "{name} must be judged once");
        found.remove(0).verdict
    }

    fn verdicts(
        disks: &[BlockDevice],
        occasion: Occasion,
    ) -> Vec<(String, Verdict)> {
        let found = analyze(disks, occasion).into_iter();
        found.map(|f| (f.device, f.verdict)).collect()
    }

    /// What happens to a second disk next to a normal OS disk.
    fn second_disk(disk: BlockDevice, occasion: Occasion) -> Verdict {
        let name = disk.name.clone();
        verdict(&[os_disk(), disk], &name, occasion)
    }

    fn os_disk() -> BlockDevice {
        parent(
            device("sda", "disk", TIB),
            vec![
                mounted(device("sda1", "part", GIB), "vfat", "/boot/efi"),
                mounted(device("sda2", "part", TIB - GIB), "ext4", "/"),
            ],
        )
    }

    #[test]
    fn os_disk_shares_only_its_root_filesystem() {
        for occasion in [Occasion::Joining, Occasion::Running] {
            let found = analyze(&[os_disk()], occasion);
            let verdicts: Vec<_> =
                found.iter().map(|f| f.verdict.clone()).collect();
            let boot = Verdict::Skip(SkipReason::System);
            assert_eq!(verdicts, [boot, share("/")]);
        }
    }

    #[test]
    fn folders_that_the_system_cleans_are_not_shared() {
        for at in ["/tmp", "/var/tmp", "/run/media/stick", "/boot/efi"] {
            let disk = mounted(device("sdb", "disk", TIB), "ext4", at);
            let got = second_disk(disk, Occasion::Joining);
            assert_eq!(got, Verdict::Skip(SkipReason::System), "{at}");
        }
        let mut disk = mounted(device("sdb", "disk", TIB), "ext4", "/tmpdata");
        disk.mountpoints.push(Some("/run/x".into()));
        let got = second_disk(disk, Occasion::Joining);
        assert_eq!(got, share("/tmpdata"));
    }

    #[test]
    fn separate_data_filesystem_is_used_wherever_it_is_mounted() {
        let data = mounted(device("sdb", "disk", TIB), "xfs", "/data");
        assert_eq!(second_disk(data, Occasion::Running), share("/data"));
    }

    #[test]
    fn mirror_is_judged_once_and_as_delivered() {
        let disks: Vec<_> = (b'a'..=b'f')
            .map(|letter| {
                let name = format!("sd{}", char::from(letter));
                let root = device("md3", "raid1", 7 * TIB);
                let member = parent(
                    device(&format!("{name}3"), "part", 7 * TIB),
                    vec![mounted(root, "ext4", "/")],
                );
                parent(device(&name, "disk", 7 * TIB), vec![member])
            })
            .collect();
        let found = analyze(&disks, Occasion::Joining);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].verdict, share("/"));
    }

    #[test]
    fn small_devices_are_only_called_small() {
        let mut setup_image = device("sdb", "disk", 372 * 1024);
        setup_image.ro = true;
        let got = second_disk(setup_image, Occasion::Running);
        assert_eq!(got, Verdict::Skip(SkipReason::TooSmall));
    }

    #[test]
    fn blank_disk_is_claimed_at_any_time() {
        for occasion in [Occasion::Joining, Occasion::Running] {
            let blank = device("sdb", "disk", TIB);
            assert_eq!(second_disk(blank, occasion), Verdict::Claim);
        }
    }

    #[test]
    fn old_data_is_erased_only_when_the_node_joins() {
        for fstype in ["ext4", "ntfs", "crypto_LUKS", "zfs_member"] {
            let old = with_fs(device("sdb", "disk", TIB), fstype);
            let joining = second_disk(old.clone(), Occasion::Joining);
            assert_eq!(joining, Verdict::Claim, "{fstype}");
            let running = second_disk(old, Occasion::Running);
            assert_eq!(running, Verdict::Skip(SkipReason::HasContent));
        }
    }

    #[test]
    fn unused_partitions_and_arrays_keep_their_layout() {
        let array = device("md9", "raid10", 20 * TIB);
        let member = |name: &str| {
            parent(device(name, "disk", 10 * TIB), vec![array.clone()])
        };
        let split = parent(
            device("sdd", "disk", TIB),
            vec![
                device("sdd1", "part", GIB),
                with_fs(device("sdd2", "part", TIB - GIB), "ext4"),
            ],
        );
        let disks = [os_disk(), member("sdb"), member("sdc"), split];
        let judged = |name: &str| verdict(&disks, name, Occasion::Joining);
        assert_eq!(judged("md9"), Verdict::Claim);
        assert_eq!(judged("sdd1"), Verdict::Skip(SkipReason::TooSmall));
        assert_eq!(judged("sdd2"), Verdict::Claim);
        let names: Vec<_> = analyze(&disks, Occasion::Joining)
            .into_iter()
            .map(|f| f.device)
            .collect();
        assert!(!names.contains(&"sdb".to_string()), "{names:?}");

        let untouched = verdict(&disks, "md9", Occasion::Running);
        assert_eq!(untouched, Verdict::Skip(SkipReason::HasContent));
    }

    /// Nothing in the device tree says whether these are in use elsewhere, for
    /// example by the array or volume group that holds the root filesystem.
    #[test]
    fn members_of_something_larger_are_never_claimed() {
        for (fstype, reason) in [
            ("linux_raid_member", SkipReason::PartOfRaid),
            ("LVM2_member", SkipReason::PartOfLvm),
            ("mpath_member", SkipReason::MaybeShared),
            ("swap", SkipReason::Swap),
        ] {
            let member = with_fs(device("sdb", "disk", TIB), fstype);
            let found = second_disk(member, Occasion::Joining);
            assert_eq!(found, Verdict::Skip(reason), "{fstype}");
        }
    }

    #[test]
    fn removable_shared_and_read_only_disks_are_never_claimed() {
        // `nvme` alone does not say whether there is a network in between.
        for tran in ["iscsi", "fc", "usb", "nvme-tcp", "nvme", "new"] {
            let mut disk = device("sdb", "disk", TIB);
            disk.tran = Some(tran.into());
            let found = second_disk(disk, Occasion::Joining);
            assert_eq!(
                found,
                Verdict::Skip(SkipReason::MaybeShared),
                "{tran}"
            );
        }
        let mut removable = device("sdb", "disk", TIB);
        removable.rm = true;
        let found = second_disk(removable, Occasion::Joining);
        assert_eq!(found, Verdict::Skip(SkipReason::MaybeShared));

        let mut locked = device("sdb", "disk", TIB);
        locked.ro = true;
        let found = second_disk(locked, Occasion::Joining);
        assert_eq!(found, Verdict::Skip(SkipReason::ReadOnly));
    }

    #[test]
    fn attached_volumes_and_virtual_devices_are_not_hardware() {
        let mut volume = device("sdb", "disk", TIB);
        volume.model = Some("VIRTUAL-DISK".into());
        let virtual_ones =
            ["loop0", "nbd1", "rbd0", "zram0"].map(|n| device(n, "disk", TIB));
        assert_eq!(analyze(&[volume], Occasion::Joining), []);
        assert_eq!(analyze(&virtual_ones, Occasion::Joining), []);
    }

    #[test]
    fn unsupported_filesystems_in_use_are_left_alone() {
        let data = mounted(device("sdb", "disk", TIB), "btrfs", "/data");
        let found = second_disk(data, Occasion::Joining);
        assert_eq!(found, Verdict::Skip(SkipReason::UnsupportedFilesystem));
    }

    #[test]
    fn reads_what_lsblk_prints() {
        let raw = r#"{"name": "nvme0n1", "size": 512110190592, "ro": false,
            "rm": false, "type": "disk", "tran": "nvme-pcie", "model": "X",
            "fstype": null, "pttype": null, "mountpoints": [null]}"#;
        let disk: BlockDevice = serde_json::from_str(raw).unwrap();
        assert_eq!(second_disk(disk, Occasion::Running), Verdict::Claim);
    }

    #[test]
    fn everything_on_a_shared_disk_is_shared() {
        let mut lun = device("sda", "disk", TIB);
        lun.tran = Some("sas".into());
        let mut map = device("mpatha", "mpath", TIB);
        map.children = vec![device("mpatha-part1", "part", TIB)];
        lun.children = vec![map];
        assert_eq!(
            verdicts(&[lun], Occasion::Joining),
            [(
                "mpatha-part1".to_string(),
                Verdict::Skip(SkipReason::MaybeShared)
            )]
        );

        // A volume that spans a local and a network disk.
        let volume = device("vg-data", "lvm", TIB);
        let mut local = device("sda", "disk", TIB);
        local.tran = Some("sata".into());
        local.children = vec![volume.clone()];
        let mut remote = device("sdb", "disk", TIB);
        remote.tran = Some("iscsi".into());
        remote.children = vec![volume];
        assert_eq!(
            verdicts(&[local, remote], Occasion::Joining),
            [(
                "vg-data".to_string(),
                Verdict::Skip(SkipReason::MaybeShared)
            )]
        );
    }

    #[test]
    fn disk_that_is_seen_twice_is_never_claimed() {
        let path_to_disk = |name: &str, wwn: &str| {
            let mut disk = device(name, "disk", TIB);
            disk.wwn = Some(wwn.into());
            // Namespaces of one NVMe disk have the same serial number.
            disk.serial = Some("S1".into());
            disk
        };
        let disks = [
            path_to_disk("sdb", "0x5000"),
            path_to_disk("sdc", "0x5000"),
            path_to_disk("sdd", "0x6000"),
        ];
        let twice = Verdict::Skip(SkipReason::SeenTwice);
        assert_eq!(
            verdicts(&disks, Occasion::Joining),
            [
                ("sdb".to_string(), twice.clone()),
                ("sdc".to_string(), twice),
                ("sdd".to_string(), Verdict::Claim)
            ]
        );
    }

    #[test]
    fn device_that_the_node_is_configured_to_use_is_left_alone() {
        let mut disk = with_fs(device("sdb", "disk", TIB), "ext4");
        disk.is_configured = true;
        assert_eq!(
            verdicts(&[disk], Occasion::Joining),
            [("sdb".to_string(), Verdict::Skip(SkipReason::Configured))]
        );
    }

    #[test]
    fn firmware_raid_members_are_never_claimed() {
        for kind in ["isw_raid_member", "ddf_raid_member"] {
            let disk = with_fs(device("sdb", "disk", TIB), kind);
            assert_eq!(
                verdicts(&[disk], Occasion::Joining),
                [("sdb".to_string(), Verdict::Skip(SkipReason::PartOfRaid))]
            );
        }
    }

    #[test]
    fn bind_mounts_do_not_change_where_volumes_go() {
        let mut disk = mounted(device("sdb", "disk", TIB), "xfs", "/data/big");
        disk.mountpoints.insert(0, Some("/srv".into()));
        disk.fsroots = vec![Some("/www".into()), Some("/".into())];
        assert_eq!(
            verdicts(&[disk], Occasion::Running),
            [("sdb".to_string(), share("/data/big"))]
        );
    }
}

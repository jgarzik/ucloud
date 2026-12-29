//! Session-bound `tmpfs`-only elevation lease cache for `clu sudo -- <cmd>`.
//!
//! Security model ("better safe than sorry", fail-closed on every check):
//! - **Memory-only (`tmpfs`/`ramfs`)**: verified via `/proc/self/mountinfo`.
//!   Never writes cached credentials to persistent disk; falls back to strict
//!   one-shot revoke-on-exit when no verified `tmpfs` is available.
//! - **Strict per-TTY & per-session binding**: bound to effective UID, kernel
//!   `boot_id`, controlling TTY device (`tty_nr != 0`), POSIX session leader
//!   PID (`sid`) + leader process `starttime` (defeating PID wrap/reuse),
//!   audit `loginuid`/`sessionid`, and SSH/multiplexer env hash (`SSH_CONNECTION`,
//!   `SSH_CLIENT`, `TMUX`, `STY`, `TERM_SESSION_ID`).
//! - **Non-sliding hard TTL**: server-enforced lease expiry is never extended
//!   by cache reuse.
//! - **Opportunistic stale-slot sweeper**: every `clu sudo` invocation scrubs
//!   expired, wrong-boot, or dead-session slots via secure file overwrite.

use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use ucloud_core::Role;

use crate::context::write_mode;
use crate::vault::secure_delete_file;

const CACHE_SCHEMA_VERSION: u32 = 1;
const MIN_REMAINING_SECS: i64 = 5;

/// Process & terminal identity binding that must match identically to reuse a
/// cached `clu sudo` lease.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionBinding {
    pub uid: u32,
    pub boot_id: String,
    pub tty_nr: i32,
    pub sid: u32,
    pub sid_starttime: u64,
    pub audit_session: String,
    pub ssh_context_hash: String,
}

/// Metadata persisted in `meta.json` (`0600`) inside a `tmpfs` cache slot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedLeaseMeta {
    pub version: u32,
    pub org_name: String,
    pub username: String,
    pub lease_id: String,
    pub role: Role,
    pub expires_at: DateTime<Utc>,
    pub has_kubeconfig: bool,
    pub endpoint: Option<String>,
    pub binding: SessionBinding,
}

/// Loaded valid cache slot ready for live controller verification and reuse.
#[derive(Debug, Clone)]
pub struct CachedLeaseSlot {
    pub dir: PathBuf,
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub kubeconfig_path: PathBuf,
    pub meta: CachedLeaseMeta,
}

/// Summary of stale/dead-session slots swept from `tmpfs` so callers can also
/// best-effort revoke orphaned leases on the controller.
#[derive(Debug, Default)]
pub struct SweptSlots {
    pub dead_session_leases: Vec<(String, String)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ProcStatFields {
    sid: u32,
    tty_nr: i32,
    starttime: u64,
}

impl SessionBinding {
    /// Captures the current process's TTY + session binding for caching.
    /// Returns `None` (fail-closed -> do not cache) if the process has no
    /// controlling terminal (`tty_nr == 0`), is detached, or `/proc` metadata
    /// cannot be verified.
    pub fn capture_current() -> Option<Self> {
        let uid = current_euid()?;
        let boot_id = read_boot_id()?;
        let self_stat = read_proc_stat("/proc/self/stat")?;
        if self_stat.tty_nr == 0 || self_stat.sid == 0 {
            return None;
        }
        let leader_stat =
            read_proc_stat(&format!("/proc/{}/stat", self_stat.sid))?;
        let audit_session = read_audit_session();
        let ssh_context_hash = hash_session_env();
        Some(Self {
            uid,
            boot_id,
            tty_nr: self_stat.tty_nr,
            sid: self_stat.sid,
            sid_starttime: leader_stat.starttime,
            audit_session,
            ssh_context_hash,
        })
    }

    /// Computes a deterministic, collision-resistant slot directory name for
    /// `(org_name, username, sid, tty_nr)`.
    pub fn slot_dir_name(&self, org_name: &str, username: &str) -> String {
        let mut h = Sha256::new();
        h.update(b"ucloud-sudo-slot-v1:");
        h.update(self.uid.to_le_bytes());
        h.update(b":");
        h.update(org_name.as_bytes());
        h.update(b":");
        h.update(username.as_bytes());
        h.update(b":");
        h.update(self.sid.to_le_bytes());
        h.update(b":");
        h.update(self.tty_nr.to_le_bytes());
        format!("slot-{}", hex::encode(&h.finalize()[..12]))
    }
}

/// Returns the current effective UID via `/proc/self` metadata (zero `unsafe`).
pub fn current_euid() -> Option<u32> {
    std::fs::metadata("/proc/self").ok().map(|m| m.uid())
}

/// Resolves and validates a strict `tmpfs`/`ramfs`-backed cache root directory
/// owned by `uid` with mode `0700` and no symlinks. Returns `None` if no
/// verified memory-backed directory is available (fail-closed).
pub fn verified_tmpfs_cache_root(uid: u32) -> Option<PathBuf> {
    let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").ok()?;
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            candidates.push(PathBuf::from(trimmed));
        }
    }
    candidates.push(PathBuf::from("/dev/shm"));

    for base in candidates {
        if !is_path_on_tmpfs(&base, &mountinfo) {
            continue;
        }
        let root = base.join(format!("ucloud-sudo-cache-{uid}"));
        if ensure_private_dir(&root, uid).is_ok() {
            return Some(root);
        }
    }
    None
}

/// Sweeps expired, corrupt, wrong-boot, or dead-session slots from `cache_root`.
pub fn sweep_stale_slots(cache_root: &Path, uid: u32) -> SweptSlots {
    let mut swept = SweptSlots::default();
    let current_boot = read_boot_id();
    let now = Utc::now();
    let Ok(entries) = std::fs::read_dir(cache_root) else {
        return swept;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !is_valid_slot_dir_name(&path) {
            continue;
        }
        if verify_private_dir(&path, uid).is_err() {
            wipe_cache_slot_dir(&path);
            continue;
        }
        let Ok(raw) = std::fs::read_to_string(path.join("meta.json")) else {
            wipe_cache_slot_dir(&path);
            continue;
        };
        let Ok(meta) = serde_json::from_str::<CachedLeaseMeta>(&raw) else {
            wipe_cache_slot_dir(&path);
            continue;
        };
        let expired = meta.version != CACHE_SCHEMA_VERSION
            || now >= meta.expires_at
            || current_boot.as_deref() != Some(meta.binding.boot_id.as_str());
        if expired {
            wipe_cache_slot_dir(&path);
            continue;
        }
        if !session_leader_alive(meta.binding.sid, meta.binding.sid_starttime)
        {
            swept
                .dead_session_leases
                .push((meta.org_name.clone(), meta.lease_id.clone()));
            wipe_cache_slot_dir(&path);
        }
    }
    swept
}

/// Loads a matching, unexpired, strictly bound cache slot for the current
/// terminal session, or returns `None` on any mismatch/missing file.
pub fn load_matching_slot(
    cache_root: &Path,
    binding: &SessionBinding,
    org_name: &str,
    username: &str,
    endpoint: Option<&str>,
) -> Option<CachedLeaseSlot> {
    let dir = cache_root.join(binding.slot_dir_name(org_name, username));
    if verify_private_dir(&dir, binding.uid).is_err() {
        return None;
    }
    let meta_path = dir.join("meta.json");
    let cert_path = dir.join("elevated.crt");
    let key_path = dir.join("elevated.key");
    let kubeconfig_path = dir.join("kubeconfig");
    for p in [&meta_path, &cert_path, &key_path, &kubeconfig_path] {
        if verify_private_file(p, binding.uid).is_err() {
            wipe_cache_slot_dir(&dir);
            return None;
        }
    }
    let raw = std::fs::read_to_string(&meta_path).ok()?;
    let meta: CachedLeaseMeta = serde_json::from_str(&raw).ok()?;
    if meta.version != CACHE_SCHEMA_VERSION
        || meta.org_name != org_name
        || meta.username != username
        || meta.endpoint.as_deref() != endpoint
        || meta.binding != *binding
    {
        wipe_cache_slot_dir(&dir);
        return None;
    }
    let remaining = (meta.expires_at - Utc::now()).num_seconds();
    if remaining <= MIN_REMAINING_SECS {
        wipe_cache_slot_dir(&dir);
        return None;
    }
    Some(CachedLeaseSlot {
        dir,
        cert_path,
        key_path,
        kubeconfig_path,
        meta,
    })
}

/// Persists an elevation lease into its session-bound `tmpfs` cache slot.
pub fn write_cache_slot(
    cache_root: &Path,
    meta: &CachedLeaseMeta,
    cert_chain_pem: &str,
    key_pem: &str,
    kubeconfig_yaml: Option<&str>,
) -> Result<CachedLeaseSlot> {
    ensure_private_dir(cache_root, meta.binding.uid)?;
    let dir = cache_root
        .join(meta.binding.slot_dir_name(&meta.org_name, &meta.username));
    if dir.exists() {
        wipe_cache_slot_dir(&dir);
    }
    std::fs::DirBuilder::new()
        .recursive(false)
        .mode(0o700)
        .create(&dir)
        .with_context(|| format!("creating cache slot {}", dir.display()))?;

    let cert_path = dir.join("elevated.crt");
    let key_path = dir.join("elevated.key");
    let kubeconfig_path = dir.join("kubeconfig");
    let meta_path = dir.join("meta.json");

    let write_res = (|| -> Result<()> {
        write_mode(&cert_path, cert_chain_pem, 0o600)?;
        write_mode(&key_path, key_pem, 0o600)?;
        write_mode(&kubeconfig_path, kubeconfig_yaml.unwrap_or(""), 0o600)?;
        let meta_json = serde_json::to_string_pretty(meta)?;
        write_mode(&meta_path, &meta_json, 0o600)?;
        Ok(())
    })();
    if let Err(err) = write_res {
        wipe_cache_slot_dir(&dir);
        return Err(err);
    }
    Ok(CachedLeaseSlot {
        dir,
        cert_path,
        key_path,
        kubeconfig_path,
        meta: meta.clone(),
    })
}

/// Wipes cached slots for `org_name` (all slots when `lease_id_filter` is
/// `None`, or only the matching lease ID when `Some`), returning all lease IDs
/// that were wiped so callers can revoke them on the controller too.
pub fn wipe_org_cache_slots(
    cache_root: &Path,
    org_name: &str,
    lease_id_filter: Option<&str>,
) -> Vec<String> {
    let mut wiped_leases = Vec::new();
    let Ok(entries) = std::fs::read_dir(cache_root) else {
        return wiped_leases;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !is_valid_slot_dir_name(&path) {
            continue;
        }
        let Ok(raw) = std::fs::read_to_string(path.join("meta.json")) else {
            continue;
        };
        let Ok(meta) = serde_json::from_str::<CachedLeaseMeta>(&raw) else {
            continue;
        };
        if meta.org_name != org_name {
            continue;
        }
        if let Some(target_id) = lease_id_filter {
            if meta.lease_id != target_id {
                continue;
            }
        }
        wiped_leases.push(meta.lease_id);
        wipe_cache_slot_dir(&path);
    }
    wiped_leases
}

/// Securely overwrites and deletes all files inside a `slot-*` cache directory.
pub fn wipe_cache_slot_dir(dir: &Path) {
    if dir.is_symlink() || !is_valid_slot_dir_name(dir) {
        return;
    }
    for name in ["elevated.key", "kubeconfig", "elevated.crt", "meta.json"] {
        let p = dir.join(name);
        if p.exists() && !p.is_symlink() {
            let _ = secure_delete_file(&p);
        }
    }
    let _ = std::fs::remove_dir(dir);
}

fn is_valid_slot_dir_name(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.starts_with("slot-"))
}

fn ensure_private_dir(dir: &Path, uid: u32) -> Result<()> {
    if dir.symlink_metadata().is_err() {
        std::fs::DirBuilder::new()
            .recursive(false)
            .mode(0o700)
            .create(dir)
            .with_context(|| format!("creating {}", dir.display()))?;
    }
    verify_private_dir(dir, uid)
}

fn verify_private_dir(dir: &Path, uid: u32) -> Result<()> {
    let meta = std::fs::symlink_metadata(dir)
        .with_context(|| format!("stat {}", dir.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        bail!("{} is not a real directory", dir.display());
    }
    if meta.uid() != uid {
        bail!("{} is not owned by current user", dir.display());
    }
    if (meta.permissions().mode() & 0o777) != 0o700 {
        bail!("{} does not have strict 0700 permissions", dir.display());
    }
    Ok(())
}

fn verify_private_file(path: &Path, uid: u32) -> Result<()> {
    let meta = std::fs::symlink_metadata(path)
        .with_context(|| format!("stat {}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        bail!("{} is not a regular file", path.display());
    }
    if meta.uid() != uid {
        bail!("{} is not owned by current user", path.display());
    }
    if (meta.permissions().mode() & 0o777) != 0o600 {
        bail!("{} does not have strict 0600 permissions", path.display());
    }
    Ok(())
}

fn session_leader_alive(sid: u32, expected_starttime: u64) -> bool {
    read_proc_stat(&format!("/proc/{sid}/stat"))
        .is_some_and(|st| st.starttime == expected_starttime)
}

fn read_boot_id() -> Option<String> {
    let raw =
        std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn read_audit_session() -> String {
    let loginuid = std::fs::read_to_string("/proc/self/loginuid")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let sessionid = std::fs::read_to_string("/proc/self/sessionid")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    format!("{loginuid}:{sessionid}")
}

fn hash_session_env() -> String {
    let mut h = Sha256::new();
    for var in [
        "SSH_CONNECTION",
        "SSH_CLIENT",
        "TMUX",
        "STY",
        "TERM_SESSION_ID",
    ] {
        h.update(var.as_bytes());
        h.update(b"=");
        if let Ok(val) = std::env::var(var) {
            h.update(val.as_bytes());
        }
        h.update(b"\0");
    }
    hex::encode(h.finalize())
}

fn read_proc_stat(path: &str) -> Option<ProcStatFields> {
    let raw = std::fs::read_to_string(path).ok()?;
    parse_proc_stat(&raw)
}

fn parse_proc_stat(raw: &str) -> Option<ProcStatFields> {
    let rparen = raw.rfind(')')?;
    let fields: Vec<&str> = raw[rparen + 1..].split_whitespace().collect();
    // Fields after `(comm)` start at field 3 (`state` = index 0):
    // field 6 (`session`) = index 3, field 7 (`tty_nr`) = index 4,
    // field 22 (`starttime`) = index 19.
    let sid = fields.get(3)?.parse::<u32>().ok()?;
    let tty_nr = fields.get(4)?.parse::<i32>().ok()?;
    let starttime = fields.get(19)?.parse::<u64>().ok()?;
    Some(ProcStatFields {
        sid,
        tty_nr,
        starttime,
    })
}

fn is_path_on_tmpfs(path: &Path, mountinfo: &str) -> bool {
    let Ok(canon) = std::fs::canonicalize(path) else {
        return false;
    };
    let Some(canon_str) = canon.to_str() else {
        return false;
    };
    mount_fstype_for_path(canon_str, mountinfo)
        .is_some_and(|fs| matches!(fs, "tmpfs" | "ramfs"))
}

fn mount_fstype_for_path<'a>(
    canon_path: &str,
    mountinfo: &'a str,
) -> Option<&'a str> {
    let mut best_len = 0usize;
    let mut best_fs: Option<&'a str> = None;
    for line in mountinfo.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let Some(raw_mp) = left.split_whitespace().nth(4) else {
            continue;
        };
        let mp = raw_mp.replace("\\040", " ");
        let matches = if mp == "/" {
            canon_path.starts_with('/')
        } else {
            canon_path == mp
                || canon_path
                    .strip_prefix(&mp)
                    .is_some_and(|rest| rest.starts_with('/'))
        };
        if matches && mp.len() >= best_len {
            best_len = mp.len();
            best_fs = right.split_whitespace().next();
        }
    }
    best_fs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_stat_even_with_parens_and_spaces_in_comm() {
        let sample = "4242 (my (weird) proc) S 100 4242 1234 34820 4242 \
                      4194304 10 0 0 0 1 2 0 0 20 0 1 0 9876543 1000 50";
        let parsed = parse_proc_stat(sample).unwrap();
        assert_eq!(parsed.sid, 1234);
        assert_eq!(parsed.tty_nr, 34820);
        assert_eq!(parsed.starttime, 9_876_543);
    }

    #[test]
    fn detects_tmpfs_vs_disk_mounts_via_longest_prefix() {
        let mountinfo = "\
22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
23 22 0:24 / /dev/shm rw,nosuid,nodev shared:4 - tmpfs tmpfs rw
24 22 0:55 / /run/user/1000 rw,nosuid,nodev shared:8 - tmpfs tmpfs rw
25 24 8:2 / /run/user/1000/disk rw - ext4 /dev/sdb1 rw
";
        assert_eq!(
            mount_fstype_for_path("/run/user/1000", mountinfo),
            Some("tmpfs")
        );
        assert_eq!(
            mount_fstype_for_path(
                "/dev/shm/ucloud-sudo-cache-1000",
                mountinfo
            ),
            Some("tmpfs")
        );
        assert_eq!(
            mount_fstype_for_path("/run/user/1000/disk/foo", mountinfo),
            Some("ext4")
        );
        assert_eq!(mount_fstype_for_path("/tmp/foo", mountinfo), Some("ext4"));
    }

    #[test]
    fn cache_slot_roundtrips_rejects_mismatched_binding_and_wipes_cleanly() {
        let tmp = tempfile::TempDir::new().unwrap();
        let uid = current_euid().unwrap();
        let cache_root = tmp.path().join("cache");
        ensure_private_dir(&cache_root, uid).unwrap();

        let self_stat = read_proc_stat("/proc/self/stat").unwrap();
        let binding = SessionBinding {
            uid,
            boot_id: read_boot_id().unwrap_or_else(|| "test-boot".into()),
            tty_nr: 34820,
            sid: self_stat.sid,
            sid_starttime: read_proc_stat(&format!(
                "/proc/{}/stat",
                self_stat.sid
            ))
            .map_or(1, |s| s.starttime),
            audit_session: "1000:1".into(),
            ssh_context_hash: "abc".into(),
        };
        let meta = CachedLeaseMeta {
            version: CACHE_SCHEMA_VERSION,
            org_name: "acme".into(),
            username: "alice".into(),
            lease_id: "el_cache_1".into(),
            role: Role::OrgAdmin,
            expires_at: Utc::now() + chrono::Duration::minutes(5),
            has_kubeconfig: true,
            endpoint: None,
            binding: binding.clone(),
        };

        let written = write_cache_slot(
            &cache_root,
            &meta,
            "CERT",
            "KEY",
            Some("apiVersion: v1\n"),
        )
        .unwrap();
        assert!(written.cert_path.exists());

        // Matching binding hits cleanly.
        let loaded =
            load_matching_slot(&cache_root, &binding, "acme", "alice", None)
                .unwrap();
        assert_eq!(loaded.meta.lease_id, "el_cache_1");

        // Different SSH context hash misses AND scrubs the slot.
        let mut other_ssh = binding.clone();
        other_ssh.ssh_context_hash = "different".into();
        assert!(load_matching_slot(
            &cache_root,
            &other_ssh,
            "acme",
            "alice",
            None
        )
        .is_none());
        assert!(!written.dir.exists());

        // Re-write and verify wipe_org_cache_slots scrubs and returns lease ID.
        let _ =
            write_cache_slot(&cache_root, &meta, "CERT", "KEY", None).unwrap();
        let wiped = wipe_org_cache_slots(&cache_root, "acme", None);
        assert_eq!(wiped, vec!["el_cache_1".to_string()]);
        assert!(load_matching_slot(
            &cache_root,
            &binding,
            "acme",
            "alice",
            None
        )
        .is_none());
    }

    #[test]
    fn sweep_removes_expired_and_dead_session_slots() {
        let tmp = tempfile::TempDir::new().unwrap();
        let uid = current_euid().unwrap();
        let cache_root = tmp.path().join("cache");
        ensure_private_dir(&cache_root, uid).unwrap();

        let boot_id = read_boot_id().unwrap_or_else(|| "test-boot".into());
        let dead_binding = SessionBinding {
            uid,
            boot_id,
            tty_nr: 34820,
            sid: 999_999_999,
            sid_starttime: 12345,
            audit_session: "1000:1".into(),
            ssh_context_hash: "dead".into(),
        };
        let meta = CachedLeaseMeta {
            version: CACHE_SCHEMA_VERSION,
            org_name: "acme".into(),
            username: "alice".into(),
            lease_id: "el_dead_sess".into(),
            role: Role::OrgAdmin,
            expires_at: Utc::now() + chrono::Duration::minutes(5),
            has_kubeconfig: false,
            endpoint: None,
            binding: dead_binding,
        };
        let written =
            write_cache_slot(&cache_root, &meta, "CERT", "KEY", None).unwrap();
        assert!(written.dir.exists());

        let swept = sweep_stale_slots(&cache_root, uid);
        assert!(!written.dir.exists());
        assert_eq!(
            swept.dead_session_leases,
            vec![("acme".to_string(), "el_dead_sess".to_string())]
        );
    }
}

use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use ucloud_bundle::{
    ControllerApplyPayload, ControllerCsrReport, NodeJoinBundle,
};
use ucloud_core::OrgId;
use ucloud_pki::IssuedCertBundle;

use crate::context::write_mode;

const PLAYBOOK_CTRL_PREP: &str =
    include_str!("../../../ansible/playbooks/stage2-controller-prep.yml");
const PLAYBOOK_CTRL_FINISH: &str =
    include_str!("../../../ansible/playbooks/stage2-controller-finish.yml");
const PLAYBOOK_WORKER: &str =
    include_str!("../../../ansible/playbooks/stage2-worker.yml");
const PLAYBOOK_DEB_INSTALL: &str =
    include_str!("../../../ansible/playbooks/stage2-deb-install.yml");

const REMOTE_STAGE_DIR: &str = "/tmp/ucloud-stage";

#[derive(Debug, Clone)]
pub struct SshTarget {
    pub target: String,
    pub port: u16,
    pub ssh_key: Option<PathBuf>,
}

/// Resolves the directory containing `clud` (and optionally `ucloud-ctl`).
///
/// Search order:
/// 1. Explicit `--stage-bins <dir>` (must contain all required binaries)
/// 2. Directory alongside the running `clu` binary
/// 3. `~/.local/lib/ucloud`, `/usr/local/lib/ucloud`, `/usr/lib/ucloud`
/// 4. Directories on `$PATH`
pub fn resolve_stage_bins_dir(
    explicit: Option<&Path>,
    required: &[&str],
) -> Result<PathBuf> {
    if let Some(dir) = explicit {
        for bin in required {
            if !dir.join(bin).is_file() {
                bail!(
                    "binary `{bin}` not found in {}; pass `--stage-bins <dir>`",
                    dir.display()
                );
            }
        }
        return Ok(dir.to_path_buf());
    }

    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            candidates.push(parent.to_path_buf());
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        candidates.push(PathBuf::from(home).join(".local/lib/ucloud"));
    }
    candidates.push(PathBuf::from("/usr/local/lib/ucloud"));
    candidates.push(PathBuf::from("/usr/lib/ucloud"));
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            if !dir.as_os_str().is_empty() {
                candidates.push(dir);
            }
        }
    }

    find_stage_bins_in_dirs(&candidates, required).ok_or_else(|| {
        anyhow::anyhow!(
            "could not find required binaries ({}) alongside `clu`, in \
             `~/.local/lib/ucloud`, or on `$PATH`; pass `--stage-bins <dir>`",
            required.join(", ")
        )
    })
}

pub fn find_stage_bins_in_dirs(
    candidates: &[PathBuf],
    required: &[&str],
) -> Option<PathBuf> {
    for dir in candidates {
        if required.iter().all(|bin| dir.join(bin).is_file()) {
            return Some(dir.clone());
        }
    }
    None
}

/// Ensures Stage 1 host prerequisites (`ansible-core`, `wireguard-tools`,
/// `nftables`, `curl`, `ca-certificates`, `unattended-upgrades`, `jq`) are
/// installed on a plain Ubuntu 24.04 LTS host. Waits for `cloud-init` and dpkg
/// locks to avoid races on freshly booted VMs; instant no-op when already
/// installed.
pub fn ensure_stage1_prereqs(ssh: &SshTarget) -> Result<()> {
    let cmd = "if ! command -v ansible-playbook >/dev/null 2>&1 \
        || ! command -v wg >/dev/null 2>&1 \
        || ! command -v nft >/dev/null 2>&1 \
        || ! command -v jq >/dev/null 2>&1 \
        || ! command -v curl >/dev/null 2>&1; then \
        echo 'Installing missing Stage 1 packages on Ubuntu host...' >&2 && \
        (command -v cloud-init >/dev/null 2>&1 && sudo cloud-init status --wait >/dev/null 2>&1 || true) && \
        sudo DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 update -qq && \
        sudo DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -y -qq \
          ansible-core curl ca-certificates wireguard-tools nftables \
          unattended-upgrades jq; \
        fi";
    ssh_run(ssh, cmd).context("installing Stage 1 host prerequisites over SSH")
}

/// Verifies SSH connectivity to `ssh` with a bounded timeout before mutating
/// any controller host.
pub fn ssh_check_reachable(ssh: &SshTarget) -> Result<()> {
    let mut cmd = Command::new("ssh");
    cmd.args([
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=10",
        "-p",
        &ssh.port.to_string(),
    ]);
    apply_ssh_host_opts(&mut cmd);
    if let Some(key) = &ssh.ssh_key {
        cmd.arg("-i").arg(key);
    }
    cmd.arg(&ssh.target).arg("true");
    let status = cmd.status().with_context(|| {
        format!("checking SSH reachability to {}", ssh.target)
    })?;
    if !status.success() {
        bail!(
            "SSH preflight check failed for {} (port {}); verify SSH access \
             before bootstrapping",
            ssh.target,
            ssh.port
        );
    }
    Ok(())
}

/// Returns `true` when `ssh` already hosts an initialized Cluster 0 controller
/// (`/etc/ucloud/manifest.json` exists or `ucloud-ctl.service` is active).
pub fn remote_controller_already_initialized(ssh: &SshTarget) -> Result<bool> {
    let out = ssh_run_capture(
        ssh,
        "if sudo test -f /etc/ucloud/manifest.json \
            || systemctl is-active --quiet ucloud-ctl.service 2>/dev/null; \
         then echo yes; else echo no; fi",
    )?;
    Ok(out.trim() == "yes")
}

pub fn sha256_file_hex(path: &Path) -> Result<String> {
    let bytes = std::fs::read(path)
        .with_context(|| format!("reading {} for SHA-256", path.display()))?;
    Ok(hex::encode(Sha256::digest(&bytes)))
}

struct StageCleanup {
    local_dir: PathBuf,
    remote_ssh: Option<SshTarget>,
}

impl Drop for StageCleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.local_dir);
        if let Some(ssh) = &self.remote_ssh {
            let _ = ssh_run(ssh, &format!("sudo rm -rf {REMOTE_STAGE_DIR}"));
        }
    }
}

/// Uploads and installs a SHA-256-verified `ucloud-node.deb` on a remote host
/// via local Ansible (`stage2-deb-install.yml`), then generates controller CSRs.
pub fn run_stage2_controller_prep_deb(
    ssh: &SshTarget,
    deb_path: &Path,
    org_id: &OrgId,
    hostname: &str,
) -> Result<ControllerCsrReport> {
    ucloud_core::validate_dns_label(hostname, "hostname")?;
    let deb_sha = sha256_file_hex(deb_path)?;

    let local_tmp = temp_stage_dir("prep-deb")?;
    let _cleanup = StageCleanup {
        local_dir: local_tmp.clone(),
        remote_ssh: None,
    };
    let pb_local = local_tmp.join("stage2-deb-install.yml");
    write_mode(&pb_local, PLAYBOOK_DEB_INSTALL, 0o600)?;

    ensure_stage1_prereqs(ssh)?;
    ssh_run(
        ssh,
        &format!(
            "mkdir -p {REMOTE_STAGE_DIR} && chmod 0700 {REMOTE_STAGE_DIR}"
        ),
    )?;
    scp_upload(
        ssh,
        deb_path,
        &format!("{REMOTE_STAGE_DIR}/ucloud-node.deb"),
    )?;
    scp_upload(
        ssh,
        &pb_local,
        &format!("{REMOTE_STAGE_DIR}/stage2-deb-install.yml"),
    )?;
    let cmd = format!(
        "sudo ansible-playbook -c local -i localhost, \
         {REMOTE_STAGE_DIR}/stage2-deb-install.yml \
         -e deb_sha256='{deb_sha}' && \
         sudo /usr/local/bin/clud keygen-controller \
         --org-id '{org_id}' --hostname '{hostname}' \
         --output {REMOTE_STAGE_DIR}/controller-csrs.json"
    );
    ssh_run(ssh, &cmd)?;

    let csr_local = local_tmp.join("controller-csrs.json");
    scp_download(
        ssh,
        &format!("{REMOTE_STAGE_DIR}/controller-csrs.json"),
        &csr_local,
    )?;
    let report: ControllerCsrReport = serde_json::from_str(
        &std::fs::read_to_string(&csr_local)
            .context("reading downloaded controller-csrs.json")?,
    )?;
    if report.org_id != *org_id {
        bail!(
            "controller CSR report org_id `{}` does not match `{org_id}`",
            report.org_id
        );
    }
    Ok(report)
}

/// Installs a SHA-256-verified `ucloud-node.deb` on a worker host and joins
/// Cluster 0, shredding `/tmp/ucloud-stage` inside the same SSH session.
pub fn run_stage2_worker_deb(
    ssh: &SshTarget,
    deb_path: &Path,
    join_bundle: &NodeJoinBundle,
) -> Result<()> {
    let deb_sha = sha256_file_hex(deb_path)?;

    let local_tmp = temp_stage_dir("worker-deb")?;
    let mut cleanup = StageCleanup {
        local_dir: local_tmp.clone(),
        remote_ssh: Some(ssh.clone()),
    };
    let bundle_local = local_tmp.join("join-bundle.json");
    let pb_local = local_tmp.join("stage2-deb-install.yml");
    write_mode(
        &bundle_local,
        &serde_json::to_string_pretty(join_bundle)?,
        0o600,
    )?;
    write_mode(&pb_local, PLAYBOOK_DEB_INSTALL, 0o600)?;

    ensure_stage1_prereqs(ssh)?;
    ssh_run(
        ssh,
        &format!(
            "mkdir -p {REMOTE_STAGE_DIR} && chmod 0700 {REMOTE_STAGE_DIR}"
        ),
    )?;
    scp_upload(
        ssh,
        deb_path,
        &format!("{REMOTE_STAGE_DIR}/ucloud-node.deb"),
    )?;
    scp_upload(
        ssh,
        &bundle_local,
        &format!("{REMOTE_STAGE_DIR}/join-bundle.json"),
    )?;
    scp_upload(
        ssh,
        &pb_local,
        &format!("{REMOTE_STAGE_DIR}/stage2-deb-install.yml"),
    )?;
    let cmd = format!(
        "sudo ansible-playbook -c local -i localhost, \
         {REMOTE_STAGE_DIR}/stage2-deb-install.yml \
         -e deb_sha256='{deb_sha}' && \
         sudo /usr/local/bin/clud join \
         --bundle {REMOTE_STAGE_DIR}/join-bundle.json && \
         sudo rm -rf {REMOTE_STAGE_DIR}"
    );
    ssh_run(ssh, &cmd)?;
    cleanup.remote_ssh = None;
    Ok(())
}

/// Runs Stage 2a on a remote controller host using local Ansible
/// (`ansible-playbook -c local`) and downloads ONLY public CSRs + pubkeys.
pub fn run_stage2_controller_prep(
    ssh: &SshTarget,
    bins_dir: &Path,
    org_id: &OrgId,
    hostname: &str,
) -> Result<ControllerCsrReport> {
    ucloud_core::validate_dns_label(hostname, "hostname")?;
    let clud_path = bins_dir.join("clud");
    let ctl_path = bins_dir.join("ucloud-ctl");
    let clud_sha = sha256_file_hex(&clud_path)?;
    let ctl_sha = sha256_file_hex(&ctl_path)?;

    let local_tmp = temp_stage_dir("prep")?;
    let _cleanup = StageCleanup {
        local_dir: local_tmp.clone(),
        remote_ssh: None,
    };
    let pb_local = local_tmp.join("stage2-controller-prep.yml");
    write_mode(&pb_local, PLAYBOOK_CTRL_PREP, 0o600)?;

    ensure_stage1_prereqs(ssh)?;
    ssh_run(
        ssh,
        &format!(
            "mkdir -p {REMOTE_STAGE_DIR} && chmod 0700 {REMOTE_STAGE_DIR}"
        ),
    )?;
    scp_upload(ssh, &clud_path, &format!("{REMOTE_STAGE_DIR}/clud"))?;
    scp_upload(ssh, &ctl_path, &format!("{REMOTE_STAGE_DIR}/ucloud-ctl"))?;
    scp_upload(
        ssh,
        &pb_local,
        &format!("{REMOTE_STAGE_DIR}/stage2-controller-prep.yml"),
    )?;

    let cmd = format!(
        "sudo ansible-playbook -c local -i localhost, \
         {REMOTE_STAGE_DIR}/stage2-controller-prep.yml \
         -e clud_sha256='{clud_sha}' \
         -e ucloud_ctl_sha256='{ctl_sha}' \
         -e org_id='{org_id}' \
         -e hostname='{hostname}'"
    );
    ssh_run(ssh, &cmd)?;

    let csr_local = local_tmp.join("controller-csrs.json");
    scp_download(
        ssh,
        &format!("{REMOTE_STAGE_DIR}/controller-csrs.json"),
        &csr_local,
    )?;
    let report: ControllerCsrReport = serde_json::from_str(
        &std::fs::read_to_string(&csr_local)
            .context("reading downloaded controller-csrs.json")?,
    )?;

    if report.org_id != *org_id {
        bail!(
            "controller CSR report org_id `{}` does not match `{org_id}`",
            report.org_id
        );
    }
    Ok(report)
}

/// Runs Stage 2b on a remote controller host using local Ansible, optionally
/// retrieving the founding admin's signed public certificate before shredding
/// `/tmp/ucloud-stage` (even on failure).
pub fn run_stage2_controller_finish(
    ssh: &SshTarget,
    payload: &ControllerApplyPayload,
    fetch_admin_cert: bool,
) -> Result<Option<IssuedCertBundle>> {
    let local_tmp = temp_stage_dir("finish")?;
    let mut cleanup = StageCleanup {
        local_dir: local_tmp.clone(),
        remote_ssh: Some(ssh.clone()),
    };
    let payload_local = local_tmp.join("controller-apply.json");
    let pb_local = local_tmp.join("stage2-controller-finish.yml");
    write_mode(
        &payload_local,
        &serde_json::to_string_pretty(payload)?,
        0o600,
    )?;
    write_mode(&pb_local, PLAYBOOK_CTRL_FINISH, 0o600)?;

    scp_upload(
        ssh,
        &payload_local,
        &format!("{REMOTE_STAGE_DIR}/controller-apply.json"),
    )?;
    scp_upload(
        ssh,
        &pb_local,
        &format!("{REMOTE_STAGE_DIR}/stage2-controller-finish.yml"),
    )?;

    // Execute Stage 2b, stream admin-cert.json (public cert chain, zero
    // private keys), and shred `/tmp/ucloud-stage` inside ONE SSH connection
    // so closing port 22 (`keep_breakglass_ssh = false`) never breaks
    // retrieval of the founding admin certificate.
    let admin_cert = if fetch_admin_cert {
        let cmd = format!(
            "sudo ansible-playbook -c local -i localhost, \
             {REMOTE_STAGE_DIR}/stage2-controller-finish.yml >&2 && \
             sudo cat {REMOTE_STAGE_DIR}/admin-cert.json && \
             sudo rm -rf {REMOTE_STAGE_DIR}"
        );
        let stdout = ssh_run_capture(ssh, &cmd)?;
        cleanup.remote_ssh = None;
        let cert: IssuedCertBundle = serde_json::from_str(&stdout)
            .context("parsing founding admin-cert.json from Stage 2b")?;
        Some(cert)
    } else {
        let cmd = format!(
            "sudo ansible-playbook -c local -i localhost, \
             {REMOTE_STAGE_DIR}/stage2-controller-finish.yml && \
             sudo rm -rf {REMOTE_STAGE_DIR}"
        );
        ssh_run(ssh, &cmd)?;
        cleanup.remote_ssh = None;
        None
    };

    Ok(admin_cert)
}

/// Runs Stage 2 worker join over local Ansible with SHA-256 verification.
pub fn run_stage2_worker(
    ssh: &SshTarget,
    bins_dir: &Path,
    join_bundle: &NodeJoinBundle,
) -> Result<()> {
    let clud_path = bins_dir.join("clud");
    let clud_sha = sha256_file_hex(&clud_path)?;

    let local_tmp = temp_stage_dir("worker")?;
    let mut cleanup = StageCleanup {
        local_dir: local_tmp.clone(),
        remote_ssh: Some(ssh.clone()),
    };
    let bundle_local = local_tmp.join("join-bundle.json");
    let pb_local = local_tmp.join("stage2-worker.yml");
    write_mode(
        &bundle_local,
        &serde_json::to_string_pretty(join_bundle)?,
        0o600,
    )?;
    write_mode(&pb_local, PLAYBOOK_WORKER, 0o600)?;

    ensure_stage1_prereqs(ssh)?;
    ssh_run(
        ssh,
        &format!(
            "mkdir -p {REMOTE_STAGE_DIR} && chmod 0700 {REMOTE_STAGE_DIR}"
        ),
    )?;
    scp_upload(ssh, &clud_path, &format!("{REMOTE_STAGE_DIR}/clud"))?;
    scp_upload(
        ssh,
        &bundle_local,
        &format!("{REMOTE_STAGE_DIR}/join-bundle.json"),
    )?;
    scp_upload(
        ssh,
        &pb_local,
        &format!("{REMOTE_STAGE_DIR}/stage2-worker.yml"),
    )?;

    let cmd = stage2_worker_remote_cmd(&clud_sha);
    ssh_run(ssh, &cmd)?;
    cleanup.remote_ssh = None;
    Ok(())
}

fn stage2_worker_remote_cmd(clud_sha: &str) -> String {
    format!(
        "sudo ansible-playbook -c local -i localhost, \
         {REMOTE_STAGE_DIR}/stage2-worker.yml \
         -e clud_sha256={clud_sha} && \
         sudo rm -rf {REMOTE_STAGE_DIR}"
    )
}

fn temp_stage_dir(tag: &str) -> Result<PathBuf> {
    let dir = std::env::temp_dir().join(format!(
        "clu-stage-{tag}-{}-{}",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
    ));
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)?;
    Ok(dir)
}

pub fn scp_upload(ssh: &SshTarget, local: &Path, remote: &str) -> Result<()> {
    let mut cmd = Command::new("scp");
    cmd.args(["-o", "BatchMode=yes", "-P", &ssh.port.to_string()]);
    apply_ssh_host_opts(&mut cmd);
    if let Some(key) = &ssh.ssh_key {
        cmd.arg("-i").arg(key);
    }
    cmd.arg(local).arg(format!("{}:{remote}", ssh.target));
    let status = cmd.status().context("running scp upload")?;
    if !status.success() {
        bail!("scp upload failed for {}", local.display());
    }
    Ok(())
}

pub fn scp_download(
    ssh: &SshTarget,
    remote: &str,
    local: &Path,
) -> Result<()> {
    let mut cmd = Command::new("scp");
    cmd.args(["-o", "BatchMode=yes", "-P", &ssh.port.to_string()]);
    apply_ssh_host_opts(&mut cmd);
    if let Some(key) = &ssh.ssh_key {
        cmd.arg("-i").arg(key);
    }
    cmd.arg(format!("{}:{remote}", ssh.target)).arg(local);
    let status = cmd.status().context("running scp download")?;
    if !status.success() {
        bail!("scp download failed for {remote}");
    }
    Ok(())
}

pub fn ssh_run(ssh: &SshTarget, remote_cmd: &str) -> Result<()> {
    let mut cmd = Command::new("ssh");
    cmd.args(["-o", "BatchMode=yes", "-p", &ssh.port.to_string()]);
    apply_ssh_host_opts(&mut cmd);
    if let Some(key) = &ssh.ssh_key {
        cmd.arg("-i").arg(key);
    }
    cmd.arg(&ssh.target).arg(remote_cmd);
    let status = cmd.status().context("running ssh command")?;
    if !status.success() {
        bail!("remote SSH command failed on {}", ssh.target);
    }
    Ok(())
}

pub fn ssh_run_capture(ssh: &SshTarget, remote_cmd: &str) -> Result<String> {
    let mut cmd = Command::new("ssh");
    cmd.args(["-o", "BatchMode=yes", "-p", &ssh.port.to_string()]);
    apply_ssh_host_opts(&mut cmd);
    if let Some(key) = &ssh.ssh_key {
        cmd.arg("-i").arg(key);
    }
    cmd.arg(&ssh.target)
        .arg(remote_cmd)
        .stderr(std::process::Stdio::inherit());
    let output = cmd.output().context("running ssh command")?;
    if !output.status.success() {
        bail!("remote SSH command failed on {}", ssh.target);
    }
    String::from_utf8(output.stdout)
        .context("decoding UTF-8 stdout from remote SSH command")
}

pub fn apply_ssh_host_opts(cmd: &mut Command) {
    let insecure = std::env::var("UCLOUD_SSH_INSECURE_SKIP_VERIFY")
        .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    if let Ok(kh) = std::env::var("UCLOUD_SSH_KNOWN_HOSTS") {
        if insecure {
            cmd.args(["-o", "StrictHostKeyChecking=no"]);
        } else {
            cmd.args(["-o", "StrictHostKeyChecking=accept-new"]);
        }
        cmd.args(["-o", &format!("UserKnownHostsFile={kh}")]);
    } else if insecure {
        cmd.args([
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
        ]);
    } else {
        cmd.args(["-o", "StrictHostKeyChecking=accept-new"]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn auto_discovers_stage_bins_across_candidate_dirs() {
        let dir1 = TempDir::new().unwrap();
        let dir2 = TempDir::new().unwrap();
        std::fs::write(dir1.path().join("clud"), b"bin").unwrap();
        std::fs::write(dir2.path().join("clud"), b"bin").unwrap();
        std::fs::write(dir2.path().join("ucloud-ctl"), b"bin").unwrap();

        let candidates =
            vec![dir1.path().to_path_buf(), dir2.path().to_path_buf()];
        let found_both =
            find_stage_bins_in_dirs(&candidates, &["clud", "ucloud-ctl"]);
        assert_eq!(found_both.as_deref(), Some(dir2.path()));

        let found_clud = find_stage_bins_in_dirs(&candidates, &["clud"]);
        assert_eq!(found_clud.as_deref(), Some(dir1.path()));

        let missing = find_stage_bins_in_dirs(&candidates, &["nonexistent"]);
        assert_eq!(missing, None);
    }

    #[test]
    fn stage2_worker_cleans_up_remote_stage_dir_within_same_ssh_session() {
        let cmd = stage2_worker_remote_cmd("deadbeef");
        assert!(
            cmd.contains(&format!("sudo rm -rf {REMOTE_STAGE_DIR}")),
            "worker Stage 2 must remove {REMOTE_STAGE_DIR} inside the same \
             SSH connection before TCP 22 is sealed: {cmd}"
        );
    }
}

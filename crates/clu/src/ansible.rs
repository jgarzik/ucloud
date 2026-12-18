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

const REMOTE_STAGE_DIR: &str = "/tmp/ucloud-stage";

#[derive(Debug, Clone)]
pub struct SshTarget {
    pub target: String,
    pub port: u16,
    pub ssh_key: Option<PathBuf>,
}

/// Resolves the directory containing `clud` (and optionally `ucloud-ctl`).
/// Defaults to the directory alongside the running `clu` binary.
pub fn resolve_stage_bins_dir(
    explicit: Option<&Path>,
    required: &[&str],
) -> Result<PathBuf> {
    let dir = match explicit {
        Some(p) => p.to_path_buf(),
        None => std::env::current_exe()
            .context("locating current `clu` executable")?
            .parent()
            .context("locating parent directory of `clu`")?
            .to_path_buf(),
    };
    for bin in required {
        let path = dir.join(bin);
        if !path.exists() {
            bail!(
                "binary `{bin}` not found in {}; pass `--stage-bins <dir>`",
                dir.display()
            );
        }
    }
    Ok(dir)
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
    let _cleanup = StageCleanup {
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

    let cmd = format!(
        "sudo ansible-playbook -c local -i localhost, \
         {REMOTE_STAGE_DIR}/stage2-worker.yml \
         -e clud_sha256={clud_sha}"
    );
    ssh_run(ssh, &cmd)?;
    Ok(())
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

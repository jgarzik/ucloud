use std::fmt::Write as _;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;

use crate::bundle::{BootstrapBundle, NodeJoinBundle};
use crate::BundleError;

/// Optional binary download base URL or local staging directory for `clud` and
/// `ucloud-ctl` during automated Ubuntu LTS provisioning.
#[derive(Debug, Clone, Default)]
pub struct BinarySource {
    pub base_url: Option<String>,
}

/// Emits a tiny (~600 byte), 100% SECRET-FREE Stage 1 Ubuntu 24.04 LTS
/// `#cloud-config` user-data YAML suitable for OVH, AWS, Hetzner, or KVM.
///
/// Installs only `ansible-core` and core host packages. Preserves vendor-
/// injected `ubuntu@$host` SSH keys unless `ssh_pubkey` is explicitly passed.
pub fn emit_stage1_cloud_init(
    hostname: Option<&str>,
    ssh_pubkey: Option<&str>,
) -> String {
    let mut out = String::from("#cloud-config\n");
    if let Some(host) = hostname {
        let _ = writeln!(out, "hostname: {host}");
    }
    out.push_str(concat!(
        "manage_etc_hosts: true\n",
        "ssh_pwauth: false\n",
        "package_update: true\n",
        "packages:\n",
        "  - ansible-core\n",
        "  - curl\n",
        "  - ca-certificates\n",
        "  - wireguard-tools\n",
        "  - nftables\n",
        "  - unattended-upgrades\n",
        "  - jq\n",
        "  - open-iscsi\n",
        "  - nfs-common\n",
    ));
    if let Some(key) = ssh_pubkey {
        let _ = write!(
            out,
            concat!(
                "users:\n",
                "  - name: ubuntu\n",
                "    sudo: ALL=(ALL) NOPASSWD:ALL\n",
                "    shell: /bin/bash\n",
                "    ssh_authorized_keys:\n",
                "      - {key}\n",
            ),
            key = key,
        );
    }
    out
}

/// Emits a tiny, 100% SECRET-FREE Stage 1 Ubuntu 24.04 LTS bash post-install
/// script suitable for bare-metal / dedicated server installers that accept a
/// post-install script rather than `#cloud-config` YAML (for example OVH
/// Dedicated Servers).
///
/// Uses `DPkg::Lock::Timeout=300` (avoiding `cloud-init status --wait`, which
/// deadlocks when `cloud-init` itself invokes the post-install hook) and
/// installs only `ansible-core` and core host packages. Preserves
/// provider-injected SSH keys.
pub fn emit_stage1_post_install_script() -> String {
    concat!(
        "#!/usr/bin/env bash\n",
        "set -euo pipefail\n",
        "export DEBIAN_FRONTEND=noninteractive\n",
        "apt-get -o DPkg::Lock::Timeout=300 update -qq\n",
        "apt-get -o DPkg::Lock::Timeout=300 install -y -qq \\\n",
        "  ansible-core \\\n",
        "  curl \\\n",
        "  ca-certificates \\\n",
        "  wireguard-tools \\\n",
        "  nftables \\\n",
        "  unattended-upgrades \\\n",
        "  jq \\\n",
        "  open-iscsi \\\n",
        "  nfs-common\n",
    )
    .to_string()
}

/// Emits a 100% SECRET-FREE Ubuntu Subiquity `autoinstall` YAML wrapping
/// Stage 1 `cloud-init`.
pub fn emit_stage1_autoinstall(
    hostname: &str,
    ssh_user: &str,
    ssh_pubkey: Option<&str>,
) -> String {
    let stage1 = emit_stage1_cloud_init(Some(hostname), ssh_pubkey);
    let indented = stage1
        .lines()
        .map(|l| format!("    {l}"))
        .collect::<Vec<_>>()
        .join("\n");
    format!(
        concat!(
            "#cloud-config\n",
            "autoinstall:\n",
            "  version: 1\n",
            "  identity:\n",
            "    hostname: {hostname}\n",
            "    username: {ssh_user}\n",
            "    password: '!'\n",
            "  ssh:\n",
            "    install-server: true\n",
            "    allow-pw: false\n",
            "  storage:\n",
            "    layout:\n",
            "      name: lvm\n",
            "  user-data:\n",
            "{indented}\n",
        ),
        hostname = hostname,
        ssh_user = ssh_user,
        indented = indented,
    )
}

/// Renders an Ubuntu 24.04 LTS `#cloud-config` user-data YAML that installs
/// and bootstraps Cluster 0 Node 0 from the signed `BootstrapBundle`.
pub fn emit_cloud_init_yaml(
    bundle: &BootstrapBundle,
    source: &BinarySource,
) -> Result<String, BundleError> {
    let bundle_json = serde_json::to_string_pretty(bundle)
        .map_err(|e| BundleError::Serialization(e.to_string()))?;
    let bundle_b64 = B64.encode(bundle_json.as_bytes());
    let script = emit_bootstrap_script_inner(source, true);
    let script_b64 = B64.encode(script.as_bytes());

    Ok(format!(
        concat!(
            "#cloud-config\n",
            "hostname: {hostname}\n",
            "manage_etc_hosts: true\n",
            "package_update: true\n",
            "packages:\n",
            "  - curl\n",
            "  - ca-certificates\n",
            "  - wireguard-tools\n",
            "  - nftables\n",
            "  - unattended-upgrades\n",
            "  - jq\n",
            "write_files:\n",
            "  - path: /etc/ucloud/bootstrap-bundle.json\n",
            "    permissions: '0600'\n",
            "    owner: root:root\n",
            "    encoding: b64\n",
            "    content: {bundle_b64}\n",
            "  - path: /usr/local/sbin/ucloud-bootstrap.sh\n",
            "    permissions: '0755'\n",
            "    owner: root:root\n",
            "    encoding: b64\n",
            "    content: {script_b64}\n",
            "runcmd:\n",
            "  - [ /usr/local/sbin/ucloud-bootstrap.sh ]\n",
        ),
        hostname = bundle.config.node0.hostname,
        bundle_b64 = bundle_b64,
        script_b64 = script_b64,
    ))
}

/// Renders an Ubuntu Subiquity `autoinstall` user-data YAML for bare-metal ISO
/// or PXE installation of Cluster 0 Node 0.
pub fn emit_autoinstall_yaml(
    bundle: &BootstrapBundle,
    source: &BinarySource,
) -> Result<String, BundleError> {
    let cloud_init = emit_cloud_init_yaml(bundle, source)?;
    let indented = cloud_init
        .lines()
        .map(|l| format!("    {l}"))
        .collect::<Vec<_>>()
        .join("\n");

    Ok(format!(
        concat!(
            "#cloud-config\n",
            "autoinstall:\n",
            "  version: 1\n",
            "  identity:\n",
            "    hostname: {hostname}\n",
            "    username: {ssh_user}\n",
            "    password: '!'\n",
            "  ssh:\n",
            "    install-server: {ssh_enabled}\n",
            "    allow-pw: false\n",
            "  storage:\n",
            "    layout:\n",
            "      name: lvm\n",
            "  user-data:\n",
            "{indented}\n",
        ),
        hostname = bundle.config.node0.hostname,
        ssh_user = bundle.config.node0.ssh_user,
        ssh_enabled = bundle.config.node0.keep_breakglass_ssh,
        indented = indented,
    ))
}

/// Renders a self-contained bash bootstrap script (shellcheck-clean) for
/// running directly on an Ubuntu 24.04 LTS host or pushing via SSH.
pub fn emit_bootstrap_script(
    bundle: &BootstrapBundle,
    source: &BinarySource,
) -> Result<String, BundleError> {
    let bundle_json = serde_json::to_string_pretty(bundle)
        .map_err(|e| BundleError::Serialization(e.to_string()))?;
    let bundle_b64 = B64.encode(bundle_json.as_bytes());
    let body = emit_bootstrap_script_inner(source, false);

    Ok(format!(
        "#!/usr/bin/env bash\n\
         set -euo pipefail\n\n\
         umask 077\n\
         mkdir -p /etc/ucloud\n\
         cat <<'UCLOUD_BUNDLE_EOF' | base64 -d > /etc/ucloud/bootstrap-bundle.json\n\
         {bundle_b64}\n\
         UCLOUD_BUNDLE_EOF\n\
         chmod 0600 /etc/ucloud/bootstrap-bundle.json\n\n\
         {body}"
    ))
}

/// Renders a cloud-init YAML for joining a worker or additional controller node.
pub fn emit_node_join_cloud_init(
    bundle: &NodeJoinBundle,
    source: &BinarySource,
) -> Result<String, BundleError> {
    let bundle_json = serde_json::to_string_pretty(bundle)
        .map_err(|e| BundleError::Serialization(e.to_string()))?;
    let bundle_b64 = B64.encode(bundle_json.as_bytes());
    let script = emit_node_join_script_inner(source, true);
    let script_b64 = B64.encode(script.as_bytes());

    Ok(format!(
        concat!(
            "#cloud-config\n",
            "hostname: {hostname}\n",
            "manage_etc_hosts: true\n",
            "package_update: true\n",
            "packages:\n",
            "  - curl\n",
            "  - ca-certificates\n",
            "  - wireguard-tools\n",
            "  - nftables\n",
            "  - unattended-upgrades\n",
            "write_files:\n",
            "  - path: /etc/ucloud/join-bundle.json\n",
            "    permissions: '0600'\n",
            "    owner: root:root\n",
            "    encoding: b64\n",
            "    content: {bundle_b64}\n",
            "  - path: /usr/local/sbin/ucloud-join.sh\n",
            "    permissions: '0755'\n",
            "    owner: root:root\n",
            "    encoding: b64\n",
            "    content: {script_b64}\n",
            "runcmd:\n",
            "  - [ /usr/local/sbin/ucloud-join.sh ]\n",
        ),
        hostname = bundle.hostname,
        bundle_b64 = bundle_b64,
        script_b64 = script_b64,
    ))
}

/// Renders a self-contained bash script for joining an existing Ubuntu LTS host.
pub fn emit_node_join_script(
    bundle: &NodeJoinBundle,
    source: &BinarySource,
) -> Result<String, BundleError> {
    let bundle_json = serde_json::to_string_pretty(bundle)
        .map_err(|e| BundleError::Serialization(e.to_string()))?;
    let bundle_b64 = B64.encode(bundle_json.as_bytes());
    let body = emit_node_join_script_inner(source, false);

    Ok(format!(
        "#!/usr/bin/env bash\n\
         set -euo pipefail\n\n\
         umask 077\n\
         mkdir -p /etc/ucloud\n\
         cat <<'UCLOUD_JOIN_EOF' | base64 -d > /etc/ucloud/join-bundle.json\n\
         {bundle_b64}\n\
         UCLOUD_JOIN_EOF\n\
         chmod 0600 /etc/ucloud/join-bundle.json\n\n\
         {body}"
    ))
}

fn emit_bootstrap_script_inner(
    source: &BinarySource,
    include_shebang: bool,
) -> String {
    let header = if include_shebang {
        "#!/usr/bin/env bash\nset -euo pipefail\n\n"
    } else {
        ""
    };
    let fetch_block = match &source.base_url {
        Some(url) => format!(
            "for bin in clud ucloud-ctl; do\n\
             \x20 if [ ! -x \"/usr/local/bin/$bin\" ]; then\n\
             \x20   curl -fsSL \"{url}/$bin\" -o \"/usr/local/bin/$bin\"\n\
             \x20   chmod 0755 \"/usr/local/bin/$bin\"\n\
             \x20 fi\n\
             done\n"
        ),
        None => "if [ ! -x /usr/local/bin/clud ] || [ ! -x /usr/local/bin/ucloud-ctl ]; then\n\
                  \x20 echo 'ERROR: stage /usr/local/bin/clud and /usr/local/bin/ucloud-ctl first' >&2\n\
                  \x20 exit 1\n\
                  fi\n"
            .to_string(),
    };

    format!(
        "{header}\
         cleanup() {{\n\
         \x20 rm -f /etc/ucloud/bootstrap-bundle.json\n\
         }}\n\
         trap cleanup EXIT\n\n\
         export DEBIAN_FRONTEND=noninteractive\n\
         if ! command -v wg >/dev/null 2>&1 || ! command -v nft >/dev/null 2>&1; then\n\
         \x20 apt-get update -qq\n\
         \x20 apt-get install -y -qq curl ca-certificates wireguard-tools nftables unattended-upgrades\n\
         fi\n\n\
         {fetch_block}\n\
         /usr/local/bin/clud bootstrap --bundle /etc/ucloud/bootstrap-bundle.json\n"
    )
}

fn emit_node_join_script_inner(
    source: &BinarySource,
    include_shebang: bool,
) -> String {
    let header = if include_shebang {
        "#!/usr/bin/env bash\nset -euo pipefail\n\n"
    } else {
        ""
    };
    let fetch_block = match &source.base_url {
        Some(url) => format!(
            "if [ ! -x /usr/local/bin/clud ]; then\n\
             \x20 tmp_bin=$(mktemp -d)\n\
             \x20 curl -fsSL \"{url}/clud\" -o \"$tmp_bin/clud\"\n\
             \x20 curl -fsSL \"{url}/clud.sha256\" -o \"$tmp_bin/clud.sha256\"\n\
             \x20 (cd \"$tmp_bin\" && sha256sum -c clud.sha256)\n\
             \x20 install -m 0755 \"$tmp_bin/clud\" /usr/local/bin/clud\n\
             \x20 rm -rf \"$tmp_bin\"\n\
             fi\n"
        ),
        None => "if [ ! -x /usr/local/bin/clud ]; then\n\
                  \x20 echo 'ERROR: stage /usr/local/bin/clud first (or re-run clu node add with --ssh or --binary-base-url)' >&2\n\
                  \x20 exit 1\n\
                  fi\n"
            .to_string(),
    };

    format!(
        "{header}\
         cleanup() {{\n\
         \x20 rm -f /etc/ucloud/join-bundle.json\n\
         }}\n\
         trap cleanup EXIT\n\n\
         export DEBIAN_FRONTEND=noninteractive\n\
         if ! command -v wg >/dev/null 2>&1 || ! command -v nft >/dev/null 2>&1; then\n\
         \x20 apt-get update -qq\n\
         \x20 apt-get install -y -qq curl ca-certificates wireguard-tools nftables unattended-upgrades\n\
         fi\n\n\
         {fetch_block}\n\
         /usr/local/bin/clud join --bundle /etc/ucloud/join-bundle.json\n"
    )
}

#[cfg(test)]
mod tests {
    use ucloud_core::ClusterConfig;

    use crate::bundle::{init_organization, UserInviteBundle};

    use super::*;

    #[test]
    fn bootstrap_bundle_never_leaks_offline_root_private_key() {
        let cfg =
            ClusterConfig::with_defaults("acme", "alice", "192.168.77.10");
        let artifacts =
            init_organization(&cfg, Some("very-secure-passphrase")).unwrap();
        let root_kp = artifacts
            .recovery_kit
            .unseal_with_passphrase("very-secure-passphrase")
            .unwrap();

        let bundle_json =
            serde_json::to_string(&artifacts.bootstrap_bundle).unwrap();
        assert!(!bundle_json.contains(root_kp.p384_private_key_pem()));

        let cloud_init = emit_cloud_init_yaml(
            &artifacts.bootstrap_bundle,
            &BinarySource::default(),
        )
        .unwrap();
        assert!(cloud_init.starts_with("#cloud-config"));
        assert!(cloud_init.contains("/etc/ucloud/bootstrap-bundle.json"));

        let autoinstall = emit_autoinstall_yaml(
            &artifacts.bootstrap_bundle,
            &BinarySource::default(),
        )
        .unwrap();
        assert!(autoinstall.contains("autoinstall:"));

        let script = emit_bootstrap_script(
            &artifacts.bootstrap_bundle,
            &BinarySource::default(),
        )
        .unwrap();
        assert!(script.starts_with("#!/usr/bin/env bash"));
        assert!(script.contains("clud bootstrap"));
    }

    #[test]
    fn stage1_cloud_init_is_tiny_and_secret_free() {
        let yaml = emit_stage1_cloud_init(None, None);
        assert!(yaml.len() < 1024, "Stage 1 cloud-init must stay tiny");
        assert!(yaml.contains("ansible-core"));
        assert!(!yaml.contains("PRIVATE KEY"));
        assert!(!yaml.contains("users:"));

        let with_key = emit_stage1_cloud_init(
            Some("node1"),
            Some("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAItest"),
        );
        assert!(with_key.contains("hostname: node1"));
        assert!(with_key.contains("packages:\n  - ansible-core\n"));
        assert!(with_key.contains("    ssh_authorized_keys:\n"));
        let auto = emit_stage1_autoinstall("node1", "ubuntu", None);
        assert!(auto.contains("autoinstall:\n  version: 1\n"));
        assert!(auto.contains("  user-data:\n    #cloud-config\n"));

        let post = emit_stage1_post_install_script();
        assert!(post.starts_with("#!/usr/bin/env bash\n"));
        assert!(post.contains("DPkg::Lock::Timeout=300"));
        assert!(!post.contains("cloud-init status --wait"));
    }

    #[test]
    fn user_invite_bundle_roundtrips_and_verifies_manifest() {
        let cfg =
            ClusterConfig::with_defaults("acme", "alice", "192.168.77.10");
        let artifacts =
            init_organization(&cfg, Some("very-secure-passphrase")).unwrap();
        let invite = UserInviteBundle {
            version: 1,
            manifest: artifacts.manifest,
            username: "bob".to_string(),
            role: ucloud_core::Role::Developer,
            kind: ucloud_core::PrincipalKind::Human,
            enroll_token: "secret-one-time-token".to_string(),
        };
        let encoded = invite.to_compact_string().unwrap();
        assert!(encoded.starts_with("ucloud-invite-v1:"));
        let decoded = UserInviteBundle::from_compact_string(&encoded).unwrap();
        assert_eq!(decoded.username, "bob");
        assert_eq!(decoded.role, ucloud_core::Role::Developer);
    }
}

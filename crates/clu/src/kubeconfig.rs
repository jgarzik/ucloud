use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

use crate::context::write_mode;

/// Parsed single-cluster kubeconfig fields produced by `ucloud-ctl`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KubeconfigEntry {
    pub cluster_name: String,
    pub context_name: String,
    pub user_name: String,
    pub namespace: String,
    pub server_url: String,
    pub ca_data_b64: String,
    pub bearer_token: String,
}

impl KubeconfigEntry {
    /// Extracts the cluster/context/user fields from a standalone kubeconfig
    /// YAML returned by `POST /v1/kubeconfig`.
    pub fn parse_from_ucloud_yaml(yaml: &str) -> Result<Self> {
        let mut section = "";
        let mut cluster_name = None;
        let mut context_name = None;
        let mut user_name = None;
        let mut namespace = None;
        let mut server_url = None;
        let mut ca_data_b64 = None;
        let mut bearer_token = None;

        for line in yaml.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if !line.starts_with(' ')
                && !line.starts_with('\t')
                && !line.starts_with('-')
            {
                if let Some((k, _)) = trimmed.split_once(':') {
                    section = k.trim();
                }
                continue;
            }
            let stripped = trimmed.strip_prefix("- ").unwrap_or(trimmed);
            let Some((k, v)) = stripped.split_once(':') else {
                continue;
            };
            let key = k.trim();
            let val = unquote_yaml_scalar(v.trim());
            match (section, key) {
                ("clusters", "name") => cluster_name = Some(val),
                ("clusters", "server") => server_url = Some(val),
                ("clusters", "certificate-authority-data") => {
                    ca_data_b64 = Some(val);
                }
                ("contexts", "name") => context_name = Some(val),
                ("contexts", "namespace") => namespace = Some(val),
                ("users", "name") => user_name = Some(val),
                ("users", "token") => bearer_token = Some(val),
                _ => {}
            }
        }

        Ok(Self {
            cluster_name: cluster_name
                .context("missing cluster name in kubeconfig")?,
            context_name: context_name
                .context("missing context name in kubeconfig")?,
            user_name: user_name.context("missing user name in kubeconfig")?,
            namespace: namespace.unwrap_or_else(|| "default".to_string()),
            server_url: server_url.context("missing server in kubeconfig")?,
            ca_data_b64: ca_data_b64
                .context("missing certificate-authority-data in kubeconfig")?,
            bearer_token: bearer_token
                .context("missing token in kubeconfig")?,
        })
    }

    fn render_cluster_item(&self, item_indent: &str) -> String {
        let prop = format!("{item_indent}  ");
        let sub = format!("{item_indent}    ");
        format!(
            "{item_indent}- name: {}\n\
             {prop}cluster:\n\
             {sub}server: {}\n\
             {sub}certificate-authority-data: {}\n",
            self.cluster_name, self.server_url, self.ca_data_b64
        )
    }

    fn render_context_item(&self, item_indent: &str) -> String {
        let prop = format!("{item_indent}  ");
        let sub = format!("{item_indent}    ");
        format!(
            "{item_indent}- name: {}\n\
             {prop}context:\n\
             {sub}cluster: {}\n\
             {sub}namespace: {}\n\
             {sub}user: {}\n",
            self.context_name,
            self.cluster_name,
            self.namespace,
            self.user_name
        )
    }

    fn render_user_item(&self, item_indent: &str) -> String {
        let prop = format!("{item_indent}  ");
        let sub = format!("{item_indent}    ");
        format!(
            "{item_indent}- name: {}\n\
             {prop}user:\n\
             {sub}token: {}\n",
            self.user_name, self.bearer_token
        )
    }
}

/// Safely merges `incoming_yaml` (returned by `ucloud-ctl`) into `target_path`
/// (`~/.kube/config`, `$KUBECONFIG`, or custom `--out`), preserving all
/// unrelated clusters, contexts, users, exec plugins, comments, and symlinks.
///
/// Writes a `0600` backup (`<target>.ucloud-bak`) whenever updating an
/// existing non-empty file.
pub fn merge_kubeconfig_file(
    target_path: &Path,
    incoming_yaml: &str,
) -> Result<()> {
    let write_target = resolve_symlink_target(target_path)?;
    if !write_target.exists() {
        return write_mode(&write_target, incoming_yaml, 0o600);
    }
    let existing = std::fs::read_to_string(&write_target)
        .with_context(|| format!("reading {}", write_target.display()))?;
    if existing.trim().is_empty() {
        return write_mode(&write_target, incoming_yaml, 0o600);
    }
    let merged = merge_kubeconfig_contents(&existing, incoming_yaml)?;
    let backup_path = backup_path_for(&write_target);
    write_mode(&backup_path, &existing, 0o600)?;
    write_mode(&write_target, &merged, 0o600)
}

fn resolve_symlink_target(path: &Path) -> Result<PathBuf> {
    if path.exists() {
        return std::fs::canonicalize(path)
            .with_context(|| format!("resolving {}", path.display()));
    }
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            let link = std::fs::read_link(path).with_context(|| {
                format!("reading symlink {}", path.display())
            })?;
            let resolved = if link.is_absolute() {
                link
            } else {
                path.parent().unwrap_or_else(|| Path::new(".")).join(link)
            };
            return Ok(resolved);
        }
    }
    Ok(path.to_path_buf())
}

fn backup_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".ucloud-bak");
    PathBuf::from(os)
}

/// Pure string-to-string merger supporting both YAML and JSON kubeconfigs.
pub fn merge_kubeconfig_contents(
    existing: &str,
    incoming_yaml: &str,
) -> Result<String> {
    let entry = KubeconfigEntry::parse_from_ucloud_yaml(incoming_yaml)?;
    if existing.trim_start().starts_with('{') {
        return merge_json_kubeconfig(existing, &entry);
    }
    merge_yaml_kubeconfig(existing, &entry)
}

fn merge_json_kubeconfig(
    existing: &str,
    entry: &KubeconfigEntry,
) -> Result<String> {
    let mut doc: serde_json::Value = serde_json::from_str(existing)
        .context("parsing existing JSON kubeconfig")?;
    let obj = doc
        .as_object_mut()
        .context("existing JSON kubeconfig must be an object")?;

    upsert_json_named(
        obj,
        "clusters",
        &entry.cluster_name,
        serde_json::json!({
            "name": entry.cluster_name,
            "cluster": {
                "server": entry.server_url,
                "certificate-authority-data": entry.ca_data_b64,
            }
        }),
    );
    upsert_json_named(
        obj,
        "contexts",
        &entry.context_name,
        serde_json::json!({
            "name": entry.context_name,
            "context": {
                "cluster": entry.cluster_name,
                "namespace": entry.namespace,
                "user": entry.user_name,
            }
        }),
    );
    upsert_json_named(
        obj,
        "users",
        &entry.user_name,
        serde_json::json!({
            "name": entry.user_name,
            "user": {
                "token": entry.bearer_token,
            }
        }),
    );
    obj.insert(
        "current-context".to_string(),
        serde_json::Value::String(entry.context_name.clone()),
    );
    Ok(format!("{}\n", serde_json::to_string_pretty(&doc)?))
}

fn upsert_json_named(
    root: &mut serde_json::Map<String, serde_json::Value>,
    section: &str,
    name: &str,
    item: serde_json::Value,
) {
    let arr = root
        .entry(section.to_string())
        .or_insert_with(|| serde_json::Value::Array(Vec::new()));
    if !arr.is_array() {
        *arr = serde_json::Value::Array(Vec::new());
    }
    if let Some(list) = arr.as_array_mut() {
        if let Some(slot) = list
            .iter_mut()
            .find(|v| v.get("name").and_then(|n| n.as_str()) == Some(name))
        {
            *slot = item;
        } else {
            list.push(item);
        }
    }
}

struct TopBlock {
    key: Option<String>,
    lines: Vec<String>,
}

fn merge_yaml_kubeconfig(
    existing: &str,
    entry: &KubeconfigEntry,
) -> Result<String> {
    let mut blocks = split_top_level_blocks(existing);
    let looks_like_kubeconfig = blocks.iter().any(|b| {
        matches!(
            b.key.as_deref(),
            Some("apiVersion" | "kind" | "clusters" | "contexts" | "users")
        )
    });
    if !looks_like_kubeconfig {
        bail!(
            "existing target file does not look like a Kubernetes kubeconfig; \
             refusing to overwrite (use `--no-merge` or `--out <path>`)"
        );
    }

    let mut saw_clusters = false;
    let mut saw_contexts = false;
    let mut saw_users = false;
    let mut saw_current = false;

    for block in &mut blocks {
        match block.key.as_deref() {
            Some("clusters") => {
                saw_clusters = true;
                block.lines = upsert_yaml_list_section(
                    &block.lines,
                    "clusters",
                    &entry.cluster_name,
                    |indent| entry.render_cluster_item(indent),
                )?;
            }
            Some("contexts") => {
                saw_contexts = true;
                block.lines = upsert_yaml_list_section(
                    &block.lines,
                    "contexts",
                    &entry.context_name,
                    |indent| entry.render_context_item(indent),
                )?;
            }
            Some("users") => {
                saw_users = true;
                block.lines = upsert_yaml_list_section(
                    &block.lines,
                    "users",
                    &entry.user_name,
                    |indent| entry.render_user_item(indent),
                )?;
            }
            Some("current-context") => {
                saw_current = true;
                block.lines =
                    vec![format!("current-context: {}", entry.context_name)];
            }
            _ => {}
        }
    }

    if !saw_clusters {
        blocks.push(TopBlock {
            key: Some("clusters".to_string()),
            lines: section_from_item(
                "clusters",
                &entry.render_cluster_item("  "),
            ),
        });
    }
    if !saw_contexts {
        blocks.push(TopBlock {
            key: Some("contexts".to_string()),
            lines: section_from_item(
                "contexts",
                &entry.render_context_item("  "),
            ),
        });
    }
    if !saw_users {
        blocks.push(TopBlock {
            key: Some("users".to_string()),
            lines: section_from_item("users", &entry.render_user_item("  ")),
        });
    }
    if !saw_current {
        blocks.push(TopBlock {
            key: Some("current-context".to_string()),
            lines: vec![format!("current-context: {}", entry.context_name)],
        });
    }

    let mut out = String::new();
    for block in blocks {
        for line in block.lines {
            out.push_str(&line);
            out.push('\n');
        }
    }
    Ok(out)
}

fn section_from_item(header: &str, item: &str) -> Vec<String> {
    let mut lines = vec![format!("{header}:")];
    lines.extend(item.lines().map(str::to_string));
    lines
}

fn split_top_level_blocks(yaml: &str) -> Vec<TopBlock> {
    let mut blocks: Vec<TopBlock> = Vec::new();
    for line in yaml.lines() {
        let is_top_key = !line.is_empty()
            && !line.starts_with(' ')
            && !line.starts_with('\t')
            && !line.starts_with('#')
            && !line.starts_with('-')
            && line.contains(':');
        if is_top_key {
            let key = line
                .split_once(':')
                .map(|(k, _)| k.trim().to_string())
                .filter(|k| !k.is_empty());
            blocks.push(TopBlock {
                key,
                lines: vec![line.to_string()],
            });
        } else if let Some(last) = blocks.last_mut() {
            last.lines.push(line.to_string());
        } else {
            blocks.push(TopBlock {
                key: None,
                lines: vec![line.to_string()],
            });
        }
    }
    blocks
}

fn upsert_yaml_list_section<F>(
    section_lines: &[String],
    section_name: &str,
    target_name: &str,
    render_item: F,
) -> Result<Vec<String>>
where
    F: FnOnce(&str) -> String,
{
    if let Some(header) = section_lines.first() {
        if let Some((_, rhs)) = header.split_once(':') {
            let without_comment = rhs.split('#').next().unwrap_or(rhs).trim();
            if !without_comment.is_empty()
                && without_comment != "[]"
                && without_comment != "null"
                && without_comment != "~"
            {
                bail!(
                    "kubeconfig section `{section_name}` uses inline YAML \
                     flow syntax (`{without_comment}`); refusing to merge to \
                     avoid dropping existing entries (pass `--no-merge` or \
                     normalize with `kubectl config view --raw`)"
                );
            }
        }
    }

    let body = section_lines.get(1..).unwrap_or(&[]);
    let mut prefix_lines: Vec<String> = Vec::new();
    let mut items: Vec<Vec<String>> = Vec::new();
    let mut item_indent_len: Option<usize> = None;

    for line in body {
        let trimmed = line.trim();
        let leading_spaces = line.len() - line.trim_start_matches(' ').len();
        let is_dash = trimmed == "-" || trimmed.starts_with("- ");
        let starts_new_item = match item_indent_len {
            None if is_dash => {
                item_indent_len = Some(leading_spaces);
                true
            }
            Some(expected) if is_dash && leading_spaces == expected => true,
            _ => false,
        };
        if starts_new_item {
            items.push(vec![line.clone()]);
        } else if let Some(cur) = items.last_mut() {
            cur.push(line.clone());
        } else if !trimmed.is_empty() {
            prefix_lines.push(line.clone());
        }
    }

    let indent_str = " ".repeat(item_indent_len.unwrap_or(2));
    let rendered_lines: Vec<String> = render_item(&indent_str)
        .lines()
        .map(str::to_string)
        .collect();

    let mut replaced = false;
    let mut kept_items: Vec<Vec<String>> = Vec::with_capacity(items.len() + 1);
    for item in items {
        if extract_yaml_item_name(&item, item_indent_len.unwrap_or(2))
            .as_deref()
            == Some(target_name)
        {
            if !replaced {
                kept_items.push(rendered_lines.clone());
                replaced = true;
            }
        } else {
            kept_items.push(item);
        }
    }
    if !replaced {
        kept_items.push(rendered_lines);
    }

    let mut out = vec![format!("{section_name}:")];
    out.extend(prefix_lines);
    for item in kept_items {
        out.extend(item);
    }
    Ok(out)
}

fn extract_yaml_item_name(
    item_lines: &[String],
    dash_indent: usize,
) -> Option<String> {
    let prop_indent = dash_indent + 2;
    for (idx, line) in item_lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if idx == 0 {
            if let Some(rest) = trimmed.strip_prefix("- ") {
                if let Some((k, v)) = rest.split_once(':') {
                    if k.trim() == "name" {
                        return Some(unquote_yaml_scalar(v.trim()));
                    }
                }
            }
            continue;
        }
        let leading = line.len() - line.trim_start_matches(' ').len();
        if leading == prop_indent {
            if let Some((k, v)) = trimmed.split_once(':') {
                if k.trim() == "name" {
                    return Some(unquote_yaml_scalar(v.trim()));
                }
            }
        }
    }
    None
}

fn unquote_yaml_scalar(raw: &str) -> String {
    let s = raw.trim();
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"'))
            || (s.starts_with('\'') && s.ends_with('\'')))
    {
        s[1..s.len() - 1].to_string()
    } else {
        s.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_ucloud_kc(org: &str, server: &str, token: &str) -> String {
        format!(
            concat!(
                "apiVersion: v1\n",
                "kind: Config\n",
                "clusters:\n",
                "  - name: ucloud-{org}\n",
                "    cluster:\n",
                "      server: {server}\n",
                "      certificate-authority-data: Q0E=\n",
                "contexts:\n",
                "  - name: ucloud-{org}\n",
                "    context:\n",
                "      cluster: ucloud-{org}\n",
                "      namespace: u-alice\n",
                "      user: alice@ucloud-{org}\n",
                "current-context: ucloud-{org}\n",
                "users:\n",
                "  - name: alice@ucloud-{org}\n",
                "    user:\n",
                "      token: {token}\n",
            ),
            org = org,
            server = server,
            token = token,
        )
    }

    #[test]
    fn merges_home_and_work_into_existing_kubectl_yaml_without_clobbering() {
        let existing_gke = "\
apiVersion: v1
clusters:
- cluster:
    certificate-authority-data: R0tF
    server: https://198.51.100.10
  name: gke-prod
contexts:
- context:
    cluster: gke-prod
    user: gke-user
  name: gke-prod
current-context: gke-prod
kind: Config
preferences: {}
users:
- name: gke-user
  user:
    exec:
      apiVersion: client.authentication.k8s.io/v1beta1
      command: gke-gcloud-auth-plugin
";

        let home_kc =
            sample_ucloud_kc("home", "https://10.143.0.1:6443", "tok-home-1");
        let work_kc =
            sample_ucloud_kc("work", "https://10.211.0.1:6443", "tok-work-1");

        let merged1 =
            merge_kubeconfig_contents(existing_gke, &home_kc).unwrap();
        let merged2 = merge_kubeconfig_contents(&merged1, &work_kc).unwrap();

        // Original GKE cluster + exec plugin remain intact alongside home + work.
        assert!(merged2.contains("name: gke-prod"));
        assert!(merged2.contains("command: gke-gcloud-auth-plugin"));
        assert!(merged2.contains("name: ucloud-home"));
        assert!(merged2.contains("name: alice@ucloud-home"));
        assert!(merged2.contains("token: tok-home-1"));
        assert!(merged2.contains("name: ucloud-work"));
        assert!(merged2.contains("name: alice@ucloud-work"));
        assert!(merged2.contains("token: tok-work-1"));
        assert!(merged2.contains("current-context: ucloud-work"));

        // Refreshing `home` (e.g. token rotation + HA failover to 10.143.0.2)
        // updates `ucloud-home` in-place without duplicating entries.
        let home_v2 =
            sample_ucloud_kc("home", "https://10.143.0.2:6443", "tok-home-2");
        let merged3 = merge_kubeconfig_contents(&merged2, &home_v2).unwrap();
        assert_eq!(merged3.matches("name: ucloud-home").count(), 2); // 1 cluster + 1 context
        assert_eq!(merged3.matches("name: alice@ucloud-home").count(), 1);
        assert!(merged3.contains("server: https://10.143.0.2:6443"));
        assert!(merged3.contains("token: tok-home-2"));
        assert!(!merged3.contains("tok-home-1"));
        assert!(merged3.contains("token: tok-work-1"));
        assert!(merged3.contains("current-context: ucloud-home"));
    }

    #[test]
    fn merges_into_empty_flow_lists_and_json_kubeconfig() {
        let empty_lists = "apiVersion: v1\nkind: Config\nclusters: []\ncontexts: []\nusers: []\n";
        let home_kc =
            sample_ucloud_kc("home", "https://10.143.0.1:6443", "tok1");
        let merged = merge_kubeconfig_contents(empty_lists, &home_kc).unwrap();
        assert!(merged.contains("clusters:\n  - name: ucloud-home\n"));
        assert!(merged.contains("users:\n  - name: alice@ucloud-home\n"));

        let json_kc = r#"{"apiVersion":"v1","kind":"Config","clusters":[{"name":"other","cluster":{"server":"https://192.0.2.1"}}],"contexts":[],"users":[]}"#;
        let merged_json =
            merge_kubeconfig_contents(json_kc, &home_kc).unwrap();
        let val: serde_json::Value =
            serde_json::from_str(&merged_json).unwrap();
        assert_eq!(val["clusters"].as_array().unwrap().len(), 2);
        assert_eq!(val["current-context"], "ucloud-home");
    }

    #[test]
    fn refuses_to_overwrite_non_kubeconfig_file() {
        let home_kc =
            sample_ucloud_kc("home", "https://10.143.0.1:6443", "tok1");
        assert!(merge_kubeconfig_contents("hello world\n", &home_kc).is_err());
    }

    #[test]
    fn refuses_inline_flow_list_to_prevent_data_loss() {
        let inline = "apiVersion: v1\nkind: Config\nclusters: []\n\
                      contexts: []\nusers: [{name: prod, user: {token: abc}}]\n";
        let home_kc =
            sample_ucloud_kc("home", "https://10.143.0.1:6443", "tok1");
        let err = merge_kubeconfig_contents(inline, &home_kc).unwrap_err();
        assert!(err.to_string().contains("inline YAML flow syntax"));
    }

    #[test]
    fn preserves_symlink_and_writes_backup_on_merge() {
        let dir = tempfile::TempDir::new().unwrap();
        let real_file = dir.path().join("dotfiles-kubeconfig");
        let link_file = dir.path().join("kube-config-link");
        let initial =
            sample_ucloud_kc("work", "https://10.211.0.1:6443", "tok-work");
        std::fs::write(&real_file, &initial).unwrap();
        std::os::unix::fs::symlink(&real_file, &link_file).unwrap();

        let home_kc =
            sample_ucloud_kc("home", "https://10.143.0.1:6443", "tok-home");
        merge_kubeconfig_file(&link_file, &home_kc).unwrap();

        // Symlink itself must remain a symlink, real target gets merged, and
        // `.ucloud-bak` preserves the pre-merge contents.
        assert!(std::fs::symlink_metadata(&link_file)
            .unwrap()
            .file_type()
            .is_symlink());
        let updated = std::fs::read_to_string(&real_file).unwrap();
        assert!(updated.contains("ucloud-work"));
        assert!(updated.contains("ucloud-home"));
        let backup =
            std::fs::read_to_string(backup_path_for(&real_file)).unwrap();
        assert_eq!(backup, initial);
    }
}

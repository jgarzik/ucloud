//! `clu node absence`: silent nodes and when they are removed.

use anyhow::Result;
use chrono::Utc;
use ucloud_api::{AbsencePolicy, AbsentNode, NodeAbsenceResponse};
use ucloud_core::{NodeRecord, NodeRole, NodeState};

use crate::client::CluClient;
use crate::context::load_active_context;
use crate::format::print_table;

const SECS_PER_DAY: i64 = 86_400;

/// A number of days, or no limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DayLimit {
    Days(u32),
    Never,
}

pub fn parse_limit(raw: &str) -> Result<DayLimit, String> {
    if raw.eq_ignore_ascii_case("never") {
        return Ok(DayLimit::Never);
    }
    raw.parse()
        .map(DayLimit::Days)
        .map_err(|_| "expected a number of days or `never`".into())
}

/// Names the state of `node`, with its age once it has been offline for days.
pub fn format_node_state(node: &NodeRecord) -> String {
    let state = format!("{:?}", node.state).to_lowercase();
    let days = (Utc::now() - node.last_seen).num_days();
    if node.state == NodeState::Offline && days > 0 {
        format!("{state} {days}d")
    } else {
        state
    }
}

pub async fn cmd_node_absence(
    org: Option<&str>,
    endpoint: Option<String>,
    lost_after: Option<u32>,
    remove_after: Option<DayLimit>,
) -> Result<()> {
    let ctx = load_active_context(org)?;
    let client = CluClient::connect(ctx, endpoint).await?;
    let mut resp: NodeAbsenceResponse =
        client.get_json("/v1/node-absence").await?;
    if lost_after.is_some() || remove_after.is_some() {
        let policy = changed_policy(resp.policy, lost_after, remove_after);
        resp = client.put_json("/v1/node-absence/policy", &policy).await?;
    }

    println!("{}", describe_policy(&resp.policy));
    if resp.absent.is_empty() {
        println!("No node is silent.");
        return Ok(());
    }
    let rows: Vec<Vec<String>> = resp
        .absent
        .iter()
        .map(|n| {
            vec![
                n.hostname.clone(),
                format_silence(n.silent_secs),
                describe_fate(n),
            ]
        })
        .collect();
    print_table(&["NODE", "SILENT", "WHAT HAPPENS"], &rows);
    for node in resp.absent.iter().filter(|n| !n.only_copies.is_empty()) {
        println!("Only on {}: {}", node.hostname, node.only_copies.join(", "));
    }
    Ok(())
}

fn changed_policy(
    current: AbsencePolicy,
    lost_after: Option<u32>,
    remove_after: Option<DayLimit>,
) -> AbsencePolicy {
    AbsencePolicy {
        lost_after_days: lost_after.unwrap_or(current.lost_after_days),
        remove_after_days: match remove_after {
            Some(DayLimit::Days(days)) => Some(days),
            Some(DayLimit::Never) => None,
            None => current.remove_after_days,
        },
    }
}

fn describe_policy(policy: &AbsencePolicy) -> String {
    let lost = format!(
        "A worker counts as lost after {} days of silence",
        policy.lost_after_days
    );
    match policy.remove_after_days {
        Some(days) => format!("{lost} and is removed after {days}."),
        None => format!("{lost} and is never removed automatically."),
    }
}

fn describe_fate(node: &AbsentNode) -> String {
    if node.role == NodeRole::Controller {
        return "controller; only an admin can remove it".into();
    }
    if let Some(reason) = &node.kept_because {
        return format!("due for removal, but {reason}");
    }
    let state = if node.lost { "lost" } else { "offline" };
    match node.remove_at {
        Some(at) => format!("{state}; removed on {}", at.format("%Y-%m-%d")),
        None => state.into(),
    }
}

fn format_silence(secs: i64) -> String {
    match secs {
        s if s >= SECS_PER_DAY => format!("{}d", s / SECS_PER_DAY),
        s if s >= 3600 => format!("{}h", s / 3600),
        s => format!("{}m", s / 60),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn day_limit_accepts_days_or_never() {
        assert_eq!(parse_limit("45"), Ok(DayLimit::Days(45)));
        assert_eq!(parse_limit("Never"), Ok(DayLimit::Never));
        assert!(parse_limit("-1").is_err());
        assert!(parse_limit("soon").is_err());
    }

    #[test]
    fn unset_options_keep_the_current_policy() {
        let current = AbsencePolicy::default();
        let changed = changed_policy(current, Some(3), None);
        assert_eq!(changed.lost_after_days, 3);
        assert_eq!(changed.remove_after_days, current.remove_after_days);
        let never = changed_policy(current, None, Some(DayLimit::Never));
        assert_eq!(never.remove_after_days, None);
    }
}

//! `clu node absence` and `clu node set-until`: nodes that are gone or going.

use anyhow::{bail, Result};
use chrono::{NaiveDate, Utc};
use ucloud_api::{
    AbsencePolicy, AbsentNode, DepartingNode, NodeAbsenceResponse,
    SetNodeUntilRequest,
};
use ucloud_core::{NodeId, NodeRecord, NodeRole, NodeState};

use crate::client::CluClient;
use crate::commands::resolve_node_by_target;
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
    print_absent(&resp.absent);
    print_departing(&resp.departing);
    Ok(())
}

fn print_absent(absent: &[AbsentNode]) {
    if absent.is_empty() {
        println!("No node is silent.");
        return;
    }
    let rows: Vec<Vec<String>> = absent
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
    for node in absent.iter().filter(|n| !n.only_copies.is_empty()) {
        println!("Only on {}: {}", node.hostname, node.only_copies.join(", "));
    }
}

fn print_departing(departing: &[DepartingNode]) {
    if departing.is_empty() {
        return;
    }
    let rows: Vec<Vec<String>> = departing
        .iter()
        .map(|n| {
            let leaves_on = n.until.map_or_else(
                || "stays".into(),
                |until| until.format("%Y-%m-%d").to_string(),
            );
            let work = match (n.until, n.moved_off) {
                (None, _) => "coming back",
                (Some(_), true) => "moved",
                (Some(_), false) => "on the node",
            };
            vec![
                n.hostname.clone(),
                leaves_on,
                work.into(),
                n.problem.clone().unwrap_or_else(|| "-".into()),
            ]
        })
        .collect();
    println!();
    print_table(&["NODE", "LEAVES ON", "WORK", "PROBLEM"], &rows);
}

/// When a worker leaves the cluster.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Leaving {
    On(NaiveDate),
    Never,
}

pub fn parse_leaving(raw: &str) -> Result<Leaving, String> {
    if raw.eq_ignore_ascii_case("never") {
        return Ok(Leaving::Never);
    }
    raw.parse()
        .map(Leaving::On)
        .map_err(|_| "expected a date like 2027-01-31, or `never`".into())
}

/// Catches mistakes before a node is created. The controller checks again.
pub fn check_leaving_date(role: NodeRole, date: NaiveDate) -> Result<()> {
    if role == NodeRole::Controller {
        bail!("`--until` works for workers only");
    }
    if date < Utc::now().date_naive() {
        bail!("`--until` is in the past");
    }
    Ok(())
}

pub async fn cmd_node_set_until(
    org: Option<&str>,
    endpoint: Option<String>,
    target: &str,
    leaving: Leaving,
) -> Result<()> {
    let ctx = load_active_context(org)?;
    let client = CluClient::connect(ctx, endpoint).await?;
    let nodes: Vec<NodeRecord> = client.get_json("/v1/nodes").await?;
    let node = resolve_node_by_target(&nodes, target)?;
    set_until(&client, &node.hostname, &node.node_id, leaving).await
}

/// Sets the leaving date of a node that was just created. A failure is only a
/// warning, because the node still has to receive its join bundle.
pub async fn set_first_date(
    client: &CluClient,
    hostname: &str,
    node_id: &NodeId,
    date: NaiveDate,
) {
    let leaving = Leaving::On(date);
    if let Err(err) = set_until(client, hostname, node_id, leaving).await {
        eprintln!(
            "WARNING: the leaving date was not set ({err:#}). Set it with \
             `clu node set-until {hostname} {date}`."
        );
    }
}

async fn set_until(
    client: &CluClient,
    hostname: &str,
    node_id: &NodeId,
    leaving: Leaving,
) -> Result<()> {
    let until = match leaving {
        Leaving::On(date) => Some(date),
        Leaving::Never => None,
    };
    let path = format!("/v1/nodes/{node_id}/until");
    let _resp: NodeAbsenceResponse = client
        .put_json(&path, &SetNodeUntilRequest { until })
        .await?;
    match until {
        Some(date) => println!(
            "`{hostname}` leaves the cluster on {date} at 00:00 UTC. Its work \
             moves to other nodes from 3 days before."
        ),
        None => println!("`{hostname}` has no leaving date."),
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
    fn leaving_accepts_a_date_or_never() {
        let date = NaiveDate::from_ymd_opt(2027, 1, 31).unwrap();
        assert_eq!(parse_leaving("2027-01-31"), Ok(Leaving::On(date)));
        assert_eq!(parse_leaving("never"), Ok(Leaving::Never));
        assert!(parse_leaving("31.01.2027").is_err());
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

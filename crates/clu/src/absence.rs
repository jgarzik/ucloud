//! `clu node absence` and `clu node set-until`: nodes that are gone or going.

use std::collections::HashMap;
use std::io::IsTerminal;

use anyhow::{bail, Result};
use chrono::{DateTime, NaiveDate, Utc};
use dialoguer::Confirm;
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
            vec![
                n.hostname.clone(),
                leaves_on,
                describe_work(n, Utc::now()),
                n.problem.clone().unwrap_or_else(|| "-".into()),
            ]
        })
        .collect();
    println!();
    print_table(&["NODE", "LEAVES ON", "WORK", "PROBLEM"], &rows);
}

fn describe_work(node: &DepartingNode, now: DateTime<Utc>) -> String {
    match node.moves_at {
        None => "coming back".into(),
        Some(at) if now < at => {
            format!("starts to move {}", at.format("%Y-%m-%d"))
        }
        Some(_) if node.moved_off => "moved".into(),
        Some(_) => "moving".into(),
    }
}

/// Looks up leaving dates by node. Controllers from before this feature have
/// none, and node lists work without them.
pub async fn load_departures(
    client: &CluClient,
) -> HashMap<NodeId, DepartingNode> {
    let found: Result<NodeAbsenceResponse> =
        client.get_json("/v1/node-absence").await;
    let departing = found.map(|resp| resp.departing).unwrap_or_default();
    departing
        .into_iter()
        .map(|n| (n.node_id.clone(), n))
        .collect()
}

/// Names the day on which a node leaves, if it has one.
pub fn format_leaving(node: Option<&DepartingNode>) -> Option<String> {
    let until = node?.until?;
    Some(format!("leaves {}", until.format("%Y-%m-%d")))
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
    if is_immediate(date, Utc::now()) {
        bail!("`--until` must be later than today (UTC)");
    }
    Ok(())
}

/// The day begins at 00:00 UTC, so a node that leaves today leaves now.
fn is_immediate(date: NaiveDate, now: DateTime<Utc>) -> bool {
    date <= now.date_naive()
}

/// Asks before a date that removes the node within minutes.
fn confirm_immediate_removal(hostname: &str) -> Result<()> {
    let warning = format!(
        "It is already past 00:00 UTC on that date. `{hostname}` will be \
         removed for good as soon as its work has moved."
    );
    if !std::io::stdin().is_terminal() {
        bail!("{warning} Pass `--yes` to confirm.");
    }
    println!("{warning}");
    let confirmed = Confirm::new()
        .with_prompt(format!("Remove `{hostname}` now?"))
        .default(false)
        .interact()?;
    if !confirmed {
        bail!("aborted; nothing was changed");
    }
    Ok(())
}

pub async fn cmd_node_set_until(
    org: Option<&str>,
    endpoint: Option<String>,
    target: &str,
    leaving: Leaving,
    yes: bool,
) -> Result<()> {
    let ctx = load_active_context(org)?;
    let client = CluClient::connect(ctx, endpoint).await?;
    let nodes: Vec<NodeRecord> = client.get_json("/v1/nodes").await?;
    let node = resolve_node_by_target(&nodes, target)?;
    // The controller refuses past dates, so there is nothing to confirm.
    let leaves_today = leaving == Leaving::On(Utc::now().date_naive());
    if leaves_today && !yes && node.role == NodeRole::Worker {
        confirm_immediate_removal(&node.hostname)?;
    }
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
    let resp: NodeAbsenceResponse = client
        .put_json(&path, &SetNodeUntilRequest { until })
        .await?;
    let departing = resp.departing.iter().find(|n| n.node_id == *node_id);
    println!("{}", describe_departure(hostname, departing, Utc::now()));
    Ok(())
}

fn describe_departure(
    hostname: &str,
    departing: Option<&DepartingNode>,
    now: DateTime<Utc>,
) -> String {
    let times = departing.and_then(|n| n.until.zip(n.moves_at));
    let Some((until, moves_at)) = times else {
        return format!("`{hostname}` has no leaving date.");
    };
    if now >= until {
        return format!(
            "`{hostname}` leaves the cluster as soon as its work has moved to \
             other nodes."
        );
    }
    let start = if now >= moves_at {
        "now".to_string()
    } else {
        format!("on {}", moves_at.format("%Y-%m-%d"))
    };
    format!(
        "`{hostname}` leaves the cluster on {} at 00:00 UTC. Its work starts \
         to move to other nodes {start}.",
        until.format("%Y-%m-%d")
    )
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
    use chrono::TimeDelta;

    use super::*;

    #[test]
    fn day_limit_accepts_days_or_never() {
        assert_eq!(parse_limit("45"), Ok(DayLimit::Days(45)));
        assert_eq!(parse_limit("Never"), Ok(DayLimit::Never));
        assert!(parse_limit("-1").is_err());
        assert!(parse_limit("soon").is_err());
    }

    #[test]
    fn departure_says_when_work_really_starts_to_move() {
        let now = Utc::now();
        let leaving_in = |days: i64| DepartingNode {
            node_id: NodeId::new(),
            hostname: "rented".into(),
            until: Some(now + TimeDelta::days(days)),
            moves_at: Some(now + TimeDelta::days(days - 3)),
            moved_off: false,
            problem: None,
        };
        let far = leaving_in(60);
        let start = (now + TimeDelta::days(57)).format("%Y-%m-%d").to_string();
        assert_eq!(
            describe_work(&far, now),
            format!("starts to move {start}")
        );
        let text = describe_departure("rented", Some(&far), now);
        assert!(text.ends_with(&format!("on {start}.")), "{text}");

        let near = leaving_in(2);
        assert_eq!(describe_work(&near, now), "moving");
        let text = describe_departure("rented", Some(&near), now);
        assert!(text.ends_with("other nodes now."), "{text}");

        let today = describe_departure("rented", Some(&leaving_in(0)), now);
        assert!(today.contains("as soon as"), "{today}");
        let never = describe_departure("rented", None, now);
        assert!(never.contains("no leaving date"), "{never}");
    }

    #[test]
    fn todays_date_counts_as_immediate() {
        let now = Utc::now();
        let today = now.date_naive();
        assert!(is_immediate(today, now));
        assert!(!is_immediate(today + TimeDelta::days(1), now));
        assert!(check_leaving_date(NodeRole::Worker, today).is_err());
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

//! Types for nodes that have gone silent or are due to leave.

use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use ucloud_core::{NodeId, NodeRole};

/// How long a silent worker keeps its place in the cluster.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AbsencePolicy {
    /// Days of silence after which a worker stops counting toward upgrade
    /// plans, capacity, quotas, and storage copies.
    pub lost_after_days: u32,
    /// Days of silence after which a worker is removed. `None` never does.
    pub remove_after_days: Option<u32>,
}

impl Default for AbsencePolicy {
    fn default() -> Self {
        Self {
            lost_after_days: 7,
            remove_after_days: Some(30),
        }
    }
}

impl AbsencePolicy {
    /// Ten years. Far longer limits would not fit into a date.
    const MAX_DAYS: u32 = 3650;

    /// Explains what is wrong with this policy, if anything.
    #[must_use]
    pub fn problem(&self) -> Option<&'static str> {
        if self.lost_after_days == 0 {
            return Some("a worker needs at least 1 day before it is lost");
        }
        if self
            .remove_after_days
            .is_some_and(|days| days < self.lost_after_days)
        {
            return Some("a worker cannot be removed before it is lost");
        }
        let longest = self.remove_after_days.unwrap_or(self.lost_after_days);
        if longest > Self::MAX_DAYS {
            return Some("limits cannot be longer than 3650 days");
        }
        None
    }
}

/// A node that has stopped sending heartbeats.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AbsentNode {
    pub node_id: NodeId,
    pub hostname: String,
    pub role: NodeRole,
    /// Time the cluster has spent waiting for this node. Time during which no
    /// controller was running does not count.
    pub silent_secs: i64,
    /// Whether the node no longer counts toward capacity and plans.
    pub lost: bool,
    /// When the node is removed unless it returns.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remove_at: Option<DateTime<Utc>>,
    /// Why the node is kept although `remove_at` has passed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kept_because: Option<String>,
    /// Volumes that would be lost with the node. Shown to operators only.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub only_copies: Vec<String>,
}

/// A worker with a date on which it leaves the cluster.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepartingNode {
    pub node_id: NodeId,
    pub hostname: String,
    /// `None` once the departure was called off, until the node is back in
    /// service.
    pub until: Option<DateTime<Utc>>,
    /// When its work starts to move to other nodes.
    pub moves_at: Option<DateTime<Utc>>,
    /// Whether its work has moved to other nodes.
    pub moved_off: bool,
    /// What is keeping it from moving its work or from leaving.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
}

/// Silent and departing nodes (`GET /v1/node-absence`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeAbsenceResponse {
    pub policy: AbsencePolicy,
    pub absent: Vec<AbsentNode>,
    #[serde(default)]
    pub departing: Vec<DepartingNode>,
}

/// Sets or clears a worker's leaving date (`PUT /v1/nodes/{id}/until`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetNodeUntilRequest {
    /// The node leaves at 00:00 UTC on this date. `None` keeps it for good.
    pub until: Option<NaiveDate>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absurd_limits_are_refused() {
        let policy = |lost, remove| AbsencePolicy {
            lost_after_days: lost,
            remove_after_days: remove,
        };
        assert_eq!(policy(1, Some(365)).problem(), None);
        assert!(policy(0, None).problem().is_some());
        assert!(policy(8, Some(7)).problem().is_some());
        assert!(policy(7, Some(u32::MAX)).problem().is_some());
        assert!(policy(u32::MAX, None).problem().is_some());
    }
}

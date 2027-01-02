//! Tracks workers that have been silent for days.
//!
//! Skipping a silent node is decided within minutes, in `liveness`. This
//! module covers the long term: a worker that stays away first stops counting
//! toward what the cluster plans with, and `removal` later removes it.

use axum::extract::State;
use axum::{Extension, Json};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use tracing::warn;
use ucloud_api::{AbsencePolicy, AbsentNode, NodeAbsenceResponse};
use ucloud_core::{
    authorize, Action, NodeId, NodeRecord, NodeRole, NodeState,
};

use crate::departure::{
    advance_departures, departing_nodes, departure_notices,
};
use crate::liveness::SILENT_NODE_GRACE_SECS;
use crate::removal::{reason_to_keep_absent, remove_long_absent};
use crate::retire::finish_teardowns;
use crate::server::{
    authenticate_caller, is_cluster_read_observer, PeerClientCert,
};
use crate::state::AppState;
use crate::store::{
    compare_and_put_json, create_json_if_absent, get_json, get_json_with_rev,
    put_json,
};
use crate::CtlError;

const POLICY_KEY: &str = "/ucloud/node-absence/policy";
const OBSERVATION_KEY: &str = "/ucloud/node-absence/observation";

/// How often the observation record is refreshed.
const OBSERVATION_STEP_MINS: i64 = 10;
/// A longer gap means no controller was listening, or the clock jumped.
const MAX_OBSERVATION_GAP_HOURS: i64 = 24;

/// After most of the cluster was silent, removal waits for this long, so that
/// nodes which reconnect slowly are not taken for gone.
const SETTLING_HOURS: i64 = 24;

/// How often silent nodes are looked at.
const TICK_SECS: u64 = 60;

/// Spawns the loop that keeps track of silent nodes.
pub(crate) fn spawn_node_lifecycle_task(state: AppState) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(TICK_SECS))
                .await;
            if let Err(err) = tick(&state, Utc::now()).await {
                warn!(error = %err, "failed looking after silent nodes");
            }
        }
    });
}

pub(crate) async fn tick(
    state: &AppState,
    now: DateTime<Utc>,
) -> Result<(), CtlError> {
    record_observation(state, now).await?;
    record_majority(state, now).await?;
    finish_teardowns(state, now).await?;
    advance_departures(state, now).await?;
    remove_long_absent(state, now).await
}

/// The period for which controllers have been listening for heartbeats.
///
/// After a long outage of the whole cluster every node looks silent. Silence
/// therefore counts only from `since`, which restarts after such an outage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Observation {
    pub since: DateTime<Utc>,
    pub last_tick: DateTime<Utc>,
    /// Since when at most half of the cluster has been silent.
    pub majority_since: Option<DateTime<Utc>>,
}

/// Notes that a controller is listening at `now`.
pub(crate) async fn record_observation(
    state: &AppState,
    now: DateTime<Utc>,
) -> Result<(), CtlError> {
    let fresh = Observation {
        since: now,
        last_tick: now,
        majority_since: None,
    };
    let Some((seen, rev)) =
        get_json_with_rev::<Observation>(state.store(), OBSERVATION_KEY)
            .await?
    else {
        create_json_if_absent(state.store(), OBSERVATION_KEY, &fresh).await?;
        return Ok(());
    };

    let gap = now - seen.last_tick;
    if gap.abs() < Duration::minutes(OBSERVATION_STEP_MINS) {
        return Ok(());
    }
    // A record from the future was written by a clock that ran ahead.
    let clock_ran_ahead = gap < Duration::zero();
    let next = if clock_ran_ahead
        || gap > Duration::hours(MAX_OBSERVATION_GAP_HOURS)
    {
        fresh
    } else {
        Observation {
            last_tick: now,
            ..seen
        }
    };
    compare_and_put_json(state.store(), OBSERVATION_KEY, rev, &next).await?;
    Ok(())
}

/// Notes when most of the cluster falls silent and when it is back.
async fn record_majority(
    state: &AppState,
    now: DateTime<Utc>,
) -> Result<(), CtlError> {
    let Some((seen, rev)) =
        get_json_with_rev::<Observation>(state.store(), OBSERVATION_KEY)
            .await?
    else {
        return Ok(());
    };
    let view = AbsenceView::load(state, now).await?;
    let fleet = state.load_merged_nodes().await?;
    let majority_since = if view.is_mostly_silent(&fleet) {
        None
    } else {
        seen.majority_since.or(Some(now))
    };
    if majority_since != seen.majority_since {
        let next = Observation {
            majority_since,
            ..seen
        };
        compare_and_put_json(state.store(), OBSERVATION_KEY, rev, &next)
            .await?;
    }
    Ok(())
}

/// Everything needed to judge how long nodes have been away.
#[derive(Debug, Clone)]
pub(crate) struct AbsenceView {
    pub policy: AbsencePolicy,
    pub now: DateTime<Utc>,
    observed_since: DateTime<Utc>,
    majority_since: Option<DateTime<Utc>>,
    local_node_id: Option<NodeId>,
}

impl AbsenceView {
    pub(crate) async fn load(
        state: &AppState,
        now: DateTime<Utc>,
    ) -> Result<Self, CtlError> {
        let observation: Option<Observation> =
            get_json(state.store(), OBSERVATION_KEY).await?;
        Ok(Self {
            policy: get_json(state.store(), POLICY_KEY)
                .await?
                .unwrap_or_default(),
            now,
            observed_since: observation.map_or(now, |o| o.since),
            majority_since: observation.and_then(|o| o.majority_since),
            local_node_id: state.local_node_id().cloned(),
        })
    }

    /// How long the cluster has been waiting to hear from `node`.
    pub(crate) fn silence(&self, node: &NodeRecord) -> Duration {
        if node.state == NodeState::Revoked
            || self.local_node_id.as_ref() == Some(&node.node_id)
        {
            return Duration::zero();
        }
        let waiting_since = node.last_seen.max(self.observed_since);
        (self.now - waiting_since).max(Duration::zero())
    }

    pub(crate) fn is_silent(&self, node: &NodeRecord) -> bool {
        self.silence(node).num_seconds() > SILENT_NODE_GRACE_SECS
    }

    /// Checks whether more than half of `fleet` is silent. That looks like a
    /// network fault rather than like servers that are gone.
    pub(crate) fn is_mostly_silent(&self, fleet: &[NodeRecord]) -> bool {
        let enrolled =
            || fleet.iter().filter(|n| n.state != NodeState::Revoked);
        let silent = enrolled().filter(|n| self.is_silent(n)).count();
        silent * 2 > enrolled().count()
    }

    /// Checks whether nodes had time to reconnect after a network fault.
    pub(crate) fn has_settled(&self) -> bool {
        self.majority_since.is_some_and(|since| {
            self.now - since >= Duration::hours(SETTLING_HOURS)
        })
    }

    /// Controllers are never lost: they hold database votes and signing keys,
    /// so an admin has to decide what happens to them.
    pub(crate) fn is_lost(&self, node: &NodeRecord) -> bool {
        node.role == NodeRole::Worker
            && self.silence(node)
                >= Duration::days(self.policy.lost_after_days.into())
    }

    /// When `node` is removed unless it returns.
    pub(crate) fn remove_at(
        &self,
        node: &NodeRecord,
    ) -> Option<DateTime<Utc>> {
        if node.role != NodeRole::Worker {
            return None;
        }
        let limit = Duration::days(self.policy.remove_after_days?.into());
        Some(self.now - self.silence(node) + limit)
    }

    fn describe(&self, node: &NodeRecord) -> AbsentNode {
        AbsentNode {
            node_id: node.node_id.clone(),
            hostname: node.hostname.clone(),
            role: node.role,
            silent_secs: self.silence(node).num_seconds(),
            lost: self.is_lost(node),
            remove_at: self.remove_at(node),
            kept_because: None,
            only_copies: Vec::new(),
        }
    }
}

/// Drops workers that have been away too long to plan with.
pub(crate) async fn without_lost(
    state: &AppState,
    mut nodes: Vec<NodeRecord>,
) -> Result<Vec<NodeRecord>, CtlError> {
    let view = AbsenceView::load(state, Utc::now()).await?;
    nodes.retain(|n| !view.is_lost(n));
    Ok(nodes)
}

/// Lists silent nodes, longest absence first.
pub(crate) async fn absent_nodes(
    state: &AppState,
    now: DateTime<Utc>,
) -> Result<Vec<AbsentNode>, CtlError> {
    let view = AbsenceView::load(state, now).await?;
    let fleet = state.load_merged_nodes().await?;
    let mut absent = Vec::new();
    for node in fleet.iter().filter(|n| view.is_silent(n)) {
        let mut entry = view.describe(node);
        if entry.remove_at.is_some_and(|at| at <= now) {
            if let Some(why) = reason_to_keep_absent(state, node, now).await? {
                entry.kept_because = Some(why.text);
                entry.only_copies = why.only_copies;
            }
        }
        absent.push(entry);
    }
    absent.sort_by_key(|n| (-n.silent_secs, n.hostname.clone()));
    Ok(absent)
}

/// One line per node that an admin should know about, for `clu status`.
pub(crate) async fn absence_notices(
    state: &AppState,
    now: DateTime<Utc>,
) -> Result<Vec<String>, CtlError> {
    let mut notices: Vec<String> = absent_nodes(state, now)
        .await?
        .iter()
        .filter(|n| n.lost || n.role == NodeRole::Controller)
        .map(describe_absence)
        .collect();
    notices.extend(departure_notices(state, now).await?);
    Ok(notices)
}

fn describe_absence(node: &AbsentNode) -> String {
    let host = &node.hostname;
    let days = node.silent_secs / 86_400;
    if node.role == NodeRole::Controller {
        return format!(
            "controller `{host}` is offline; controllers are never removed \
             automatically"
        );
    }
    let lost = format!(
        "`{host}` has been offline for {days} days and no longer counts \
         toward capacity"
    );
    if let Some(why) = &node.kept_because {
        return format!(
            "{lost}; it is due for removal, but {why} (see `clu node absence`)"
        );
    }
    match node.remove_at {
        Some(at) => format!(
            "{lost}; it is removed on {} unless it returns",
            at.format("%Y-%m-%d")
        ),
        None => lost,
    }
}

/// `GET /v1/node-absence`
pub async fn get_node_absence(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
) -> Result<Json<NodeAbsenceResponse>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::ReadStatus)?;
    let mut resp = absence_response(&state).await?;
    if !is_cluster_read_observer(&state, &caller).await {
        for node in &mut resp.absent {
            node.only_copies.clear();
        }
        for node in &mut resp.departing {
            node.problem = None;
        }
    }
    Ok(Json(resp))
}

/// `PUT /v1/node-absence/policy`
pub async fn set_absence_policy(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    Json(policy): Json<AbsencePolicy>,
) -> Result<Json<NodeAbsenceResponse>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::ManageNodes)?;
    if let Some(problem) = policy.problem() {
        return Err(CtlError::BadRequest(problem.into()));
    }
    put_json(state.store(), POLICY_KEY, &policy).await?;
    absence_response(&state).await.map(Json)
}

pub(crate) async fn absence_response(
    state: &AppState,
) -> Result<NodeAbsenceResponse, CtlError> {
    let now = Utc::now();
    Ok(NodeAbsenceResponse {
        policy: AbsenceView::load(state, now).await?.policy,
        absent: absent_nodes(state, now).await?,
        departing: departing_nodes(state).await?,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use crate::testing::{add_worker, single_node_state};

    use super::*;

    /// Pretends controllers have been listening since `since`.
    pub(crate) async fn observed_since(
        state: &AppState,
        since: DateTime<Utc>,
    ) {
        let observation = Observation {
            since,
            last_tick: Utc::now(),
            majority_since: Some(since),
        };
        put_json(state.store(), OBSERVATION_KEY, &observation)
            .await
            .unwrap();
    }

    pub(crate) async fn set_policy(state: &AppState, policy: AbsencePolicy) {
        put_json(state.store(), POLICY_KEY, &policy).await.unwrap();
    }

    #[tokio::test]
    async fn worker_is_lost_after_a_week_but_a_controller_never_is() {
        let state = single_node_state().await;
        let now = Utc::now();
        observed_since(&state, now - Duration::days(90)).await;
        let week = add_worker(&state, 11, now - Duration::days(8)).await;
        let recent = add_worker(&state, 12, now - Duration::days(6)).await;
        let mut controller = week.clone();
        controller.role = NodeRole::Controller;

        let view = AbsenceView::load(&state, now).await.unwrap();
        assert!(view.is_lost(&week));
        assert!(!view.is_lost(&recent));
        assert!(!view.is_lost(&controller));
        assert_eq!(view.remove_at(&controller), None);

        let fleet = state.load_merged_nodes().await.unwrap();
        let counted = without_lost(&state, fleet).await.unwrap();
        assert!(counted.iter().all(|n| n.node_id != week.node_id));
        assert!(counted.iter().any(|n| n.node_id == recent.node_id));
    }

    #[tokio::test]
    async fn nobody_is_lost_after_the_whole_cluster_was_off() {
        let state = single_node_state().await;
        let off_since = Utc::now();
        record_observation(&state, off_since).await.unwrap();
        let worker = add_worker(&state, 11, off_since).await;

        let back_on = off_since + Duration::days(60);
        record_observation(&state, back_on).await.unwrap();
        let view = AbsenceView::load(&state, back_on).await.unwrap();
        assert!(!view.is_lost(&worker));
        assert_eq!(view.silence(&worker), Duration::zero());
    }

    #[tokio::test]
    async fn count_recovers_from_a_clock_that_ran_ahead() {
        let state = single_node_state().await;
        let now = Utc::now();
        let wrong = now + Duration::days(40);
        record_observation(&state, wrong).await.unwrap();
        let worker = add_worker(&state, 11, now).await;

        record_observation(&state, now).await.unwrap();
        let soon = now + Duration::hours(1);
        let view = AbsenceView::load(&state, soon).await.unwrap();
        assert!(view.is_silent(&worker));
    }

    #[tokio::test]
    async fn controller_restarts_do_not_reset_the_count() {
        let state = single_node_state().await;
        let start = Utc::now();
        let worker = add_worker(&state, 11, start).await;
        for hours in (0..=8 * 24).step_by(12) {
            let now = start + Duration::hours(hours);
            record_observation(&state, now).await.unwrap();
        }

        let now = start + Duration::days(8);
        let view = AbsenceView::load(&state, now).await.unwrap();
        assert!(view.is_lost(&worker));
    }

    #[tokio::test]
    async fn upgrading_to_this_version_starts_the_count_afresh() {
        let state = single_node_state().await;
        let now = Utc::now();
        let worker = add_worker(&state, 11, now - Duration::days(200)).await;
        let view = AbsenceView::load(&state, now).await.unwrap();
        assert!(!view.is_lost(&worker), "nothing observed yet");
    }
}

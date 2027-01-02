//! Takes workers out of the cluster on a date set in advance.
//!
//! Rented servers have an end date. Moving work off beforehand, while the
//! server still runs, loses nothing. Waiting until it vanishes may.

use axum::extract::{Path, State};
use axum::{Extension, Json};
use chrono::{DateTime, Duration, NaiveDate, NaiveTime, Utc};
use serde::{Deserialize, Serialize};
use tracing::{info, warn};
use ucloud_api::{DepartingNode, NodeAbsenceResponse, SetNodeUntilRequest};
use ucloud_core::{
    authorize, Action, NodeId, NodeRecord, NodeRole, NodeState,
};

use crate::absence::{absence_response, without_lost, AbsenceView};
use crate::k8s::{cordon_k8s_node, drain_k8s_node, uncordon_k8s_node};
use crate::maintenance::load_maintenance_state;
use crate::removal::reason_to_keep;
use crate::retire::retire_worker;
use crate::server::{authenticate_caller, PeerClientCert};
use crate::state::AppState;
use crate::storage::{set_longhorn_eviction, LonghornEviction};
use crate::store::{
    compare_and_put_json, create_json_if_absent, get_json, get_json_with_rev,
    list_json,
};
use crate::CtlError;

const UNTIL_PREFIX: &str = "/ucloud/node-until/";

/// Work starts to move this long before a node leaves. Copying large volumes
/// takes time, and an admin needs time to act if something cannot move.
const LEAD_DAYS: i64 = 3;
/// Moving is repeated at this interval, since an upgrade or a reboot may make
/// the node schedulable again.
const RETRY_MINS: i64 = 10;
const DRAIN_TIMEOUT_SECS: u64 = 120;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Departure {
    node_id: NodeId,
    /// `None` once an admin decided that the node stays.
    until: Option<DateTime<Utc>>,
    /// Whether the node has been closed to new work.
    moving: bool,
    moved_off: bool,
    last_attempt: Option<DateTime<Utc>>,
    problem: Option<String>,
}

impl Departure {
    fn new(node_id: NodeId) -> Self {
        Self {
            node_id,
            until: None,
            moving: false,
            moved_off: false,
            last_attempt: None,
            problem: None,
        }
    }

    fn moves_at(&self) -> Option<DateTime<Utc>> {
        self.until.map(|until| until - Duration::days(LEAD_DAYS))
    }

    fn is_close(&self, now: DateTime<Utc>) -> bool {
        self.moves_at().is_some_and(|at| now >= at)
    }

    fn is_due(&self, now: DateTime<Utc>) -> bool {
        self.until.is_some_and(|until| now >= until)
    }

    fn tried_recently(&self, now: DateTime<Utc>) -> bool {
        self.last_attempt
            .is_some_and(|at| now - at < Duration::minutes(RETRY_MINS))
    }
}

fn until_key(node_id: &NodeId) -> String {
    format!("{UNTIL_PREFIX}{node_id}")
}

/// Advances every planned departure by one step.
pub(crate) async fn advance_departures(
    state: &AppState,
    now: DateTime<Utc>,
) -> Result<(), CtlError> {
    let departures: Vec<Departure> =
        list_json(state.store(), UNTIL_PREFIX).await?;
    if departures.is_empty() {
        return Ok(());
    }
    let paused = load_maintenance_state(state).await?.paused;
    let fleet = state.load_merged_nodes().await?;
    for departure in departures {
        let node = fleet.iter().find(|n| {
            n.node_id == departure.node_id && n.state != NodeState::Revoked
        });
        let Some(node) = node else {
            let key = until_key(&departure.node_id);
            state.store().delete(&key).await?;
            continue;
        };
        let leaves = departure.is_close(now) && node.role == NodeRole::Worker;
        // Maintenance that is paused must not prevent undoing.
        let step = match (leaves, paused) {
            (true, true) => Ok(()),
            (true, false) => advance(state, node, now).await,
            (false, _) => keep_in_service(state, node, now).await,
        };
        if let Err(err) = step {
            warn!(node = %node.hostname, error = %err, "departure step failed");
        }
    }
    Ok(())
}

/// Undoes the preparations for a departure that was called off or postponed,
/// or that no longer applies because the worker became a controller.
async fn keep_in_service(
    state: &AppState,
    node: &NodeRecord,
    now: DateTime<Utc>,
) -> Result<(), CtlError> {
    let key = until_key(&node.node_id);
    let Some((mut departure, rev)) =
        get_json_with_rev::<Departure>(state.store(), &key).await?
    else {
        return Ok(());
    };
    let is_worker = node.role == NodeRole::Worker;
    if is_worker && departure.is_close(now) {
        return Ok(());
    }
    if departure.moving {
        reopen(state, node).await?;
    }
    if departure.until.is_none() || !is_worker {
        state.store().compare_and_delete(&key, rev).await?;
    } else if departure.moving {
        departure = Departure {
            until: departure.until,
            ..Departure::new(departure.node_id)
        };
        compare_and_put_json(state.store(), &key, rev, &departure).await?;
    }
    Ok(())
}

/// Lets `node` take pods and volume copies again.
async fn reopen(state: &AppState, node: &NodeRecord) -> Result<(), CtlError> {
    set_longhorn_eviction(state, &node.hostname, LonghornEviction::Off)
        .await
        .map_err(CtlError::Internal)?;
    uncordon_k8s_node(state.kubeconfig(), &node.hostname)
        .await
        .map_err(CtlError::Internal)?;
    info!(node = %node.hostname, "node stays; it takes new work again");
    Ok(())
}

/// Moves work off `node` and removes it once its date has come.
async fn advance(
    state: &AppState,
    node: &NodeRecord,
    now: DateTime<Utc>,
) -> Result<(), CtlError> {
    let Some(mut departure) = claim_attempt(state, &node.node_id, now).await?
    else {
        return Ok(());
    };
    departure.problem = reason_to_stay(state, node, &departure, now).await?;
    departure.moved_off = departure.problem.is_none();
    // An admin may have changed the date in the meantime. That wins.
    if !save_outcome(state, &departure).await? {
        // Another controller may have reopened the node during this attempt,
        // which then closed it again.
        if was_called_off(state, &node.node_id, now).await? {
            reopen(state, node).await?;
        }
        return Ok(());
    }
    if departure.is_due(now)
        && departure.moved_off
        && retire_worker(state, &node.node_id).await?.newly_revoked
    {
        state.store().delete(&until_key(&node.node_id)).await?;
        info!(node = %node.hostname, "node left the cluster as planned");
    }
    Ok(())
}

/// Moves work off `node` and explains what, if anything, is left on it.
async fn reason_to_stay(
    state: &AppState,
    node: &NodeRecord,
    departure: &Departure,
    now: DateTime<Utc>,
) -> Result<Option<String>, CtlError> {
    if node.role != NodeRole::Worker {
        let text = "it has become a controller; revoke it by hand";
        return Ok(Some(text.into()));
    }
    if AbsenceView::load(state, now).await?.is_silent(node) {
        // Nothing can be drained, and it may still return before its date.
        if !departure.is_due(now) {
            return Ok(Some("it is offline".into()));
        }
    } else if let Some(problem) = move_work_off(state, node, now).await? {
        return Ok(Some(problem));
    }
    let keep = reason_to_keep(state, node, now).await?;
    Ok(keep.map(|why| why.text))
}

/// Records the start of an attempt, so that only one controller makes it and
/// an interrupted one is still undone if the departure is called off.
async fn claim_attempt(
    state: &AppState,
    node_id: &NodeId,
    now: DateTime<Utc>,
) -> Result<Option<Departure>, CtlError> {
    let key = until_key(node_id);
    let Some((mut departure, rev)) =
        get_json_with_rev::<Departure>(state.store(), &key).await?
    else {
        return Ok(None);
    };
    if !departure.is_close(now) || departure.tried_recently(now) {
        return Ok(None);
    }
    departure.moving = true;
    departure.last_attempt = Some(now);
    let claimed =
        compare_and_put_json(state.store(), &key, rev, &departure).await?;
    Ok(claimed.then_some(departure))
}

async fn save_outcome(
    state: &AppState,
    departure: &Departure,
) -> Result<bool, CtlError> {
    let key = until_key(&departure.node_id);
    let Some((current, rev)) =
        get_json_with_rev::<Departure>(state.store(), &key).await?
    else {
        return Ok(false);
    };
    if current.until != departure.until
        || current.last_attempt != departure.last_attempt
    {
        return Ok(false);
    }
    compare_and_put_json(state.store(), &key, rev, departure).await
}

/// Checks whether the node is to stay in service after all.
async fn was_called_off(
    state: &AppState,
    node_id: &NodeId,
    now: DateTime<Utc>,
) -> Result<bool, CtlError> {
    let departure: Option<Departure> =
        get_json(state.store(), &until_key(node_id)).await?;
    Ok(!departure.is_some_and(|d| d.is_close(now)))
}

/// Moves volumes first and pods second. A pod whose data exists only on this
/// node could not start anywhere else, so it keeps running here meanwhile.
async fn move_work_off(
    state: &AppState,
    node: &NodeRecord,
    now: DateTime<Utc>,
) -> Result<Option<String>, CtlError> {
    if let Err(problem) = close(state, &node.hostname).await {
        return Ok(Some(problem));
    }
    if let Some(why) = reason_to_keep(state, node, now).await? {
        return Ok(Some(why.text));
    }
    let kubeconfig = state.kubeconfig();
    let drained =
        drain_k8s_node(kubeconfig, &node.hostname, false, DRAIN_TIMEOUT_SECS)
            .await;
    Ok(drained.err())
}

/// Stops new pods and volume copies, and starts moving existing copies away.
async fn close(state: &AppState, hostname: &str) -> Result<(), String> {
    cordon_k8s_node(state.kubeconfig(), hostname).await?;
    set_longhorn_eviction(state, hostname, LonghornEviction::On).await
}

/// Drops nodes that new volumes must not rely on: lost ones and leaving ones.
pub(crate) async fn staying_nodes(
    state: &AppState,
    nodes: Vec<NodeRecord>,
) -> Result<Vec<NodeRecord>, CtlError> {
    let departures: Vec<Departure> =
        list_json(state.store(), UNTIL_PREFIX).await?;
    let mut staying = without_lost(state, nodes).await?;
    staying.retain(|n| {
        !departures
            .iter()
            .any(|d| d.moving && d.node_id == n.node_id)
    });
    Ok(staying)
}

/// Lists planned departures, soonest first.
pub(crate) async fn departing_nodes(
    state: &AppState,
) -> Result<Vec<DepartingNode>, CtlError> {
    let departures: Vec<Departure> =
        list_json(state.store(), UNTIL_PREFIX).await?;
    if departures.is_empty() {
        return Ok(Vec::new());
    }
    let fleet = state.load_merged_nodes().await?;
    let mut departing: Vec<DepartingNode> = departures
        .into_iter()
        .filter_map(|d| {
            let node = fleet.iter().find(|n| {
                n.node_id == d.node_id && n.state != NodeState::Revoked
            })?;
            Some(DepartingNode {
                hostname: node.hostname.clone(),
                until: d.until,
                moves_at: d.moves_at(),
                moved_off: d.moved_off,
                problem: d.problem,
                node_id: d.node_id,
            })
        })
        .collect();
    departing
        .sort_by(|a, b| (a.until, &a.hostname).cmp(&(b.until, &b.hostname)));
    Ok(departing)
}

/// One line per node that leaves soon or should have left, for `clu status`.
/// Details may name other people's pods, so they are left out.
pub(crate) async fn departure_notices(
    state: &AppState,
    now: DateTime<Utc>,
) -> Result<Vec<String>, CtlError> {
    let departing = departing_nodes(state).await?;
    Ok(departing
        .iter()
        .filter(|n| n.moves_at.is_none_or(|at| now >= at))
        .map(|n| describe_departure(n, now))
        .collect())
}

fn describe_departure(node: &DepartingNode, now: DateTime<Utc>) -> String {
    let host = &node.hostname;
    let Some(until) = node.until else {
        return format!("`{host}` stays; it is being put back in service");
    };
    let date = until.format("%Y-%m-%d");
    if now >= until {
        return format!(
            "`{host}` was due to leave on {date} and is still here (see `clu \
             node absence`)"
        );
    }
    let progress = match (node.moved_off, &node.problem) {
        (true, _) => "its work has moved to other nodes",
        (false, None) => "its work is moving to other nodes",
        (false, Some(_)) => {
            "its work could not be moved yet (see `clu node absence`)"
        }
    };
    format!("`{host}` leaves the cluster on {date}; {progress}")
}

/// Fails if `node` has a leaving date, for operations that need it to stay.
pub(crate) async fn refuse_if_leaving(
    state: &AppState,
    node: &NodeRecord,
) -> Result<(), CtlError> {
    let departure: Option<Departure> =
        get_json(state.store(), &until_key(&node.node_id)).await?;
    if departure.is_none() {
        return Ok(());
    }
    let host = &node.hostname;
    Err(CtlError::Conflict(format!(
        "`{host}` has a leaving date; clear it with `clu node set-until \
         {host} never`, and try again in a minute"
    )))
}

/// `PUT /v1/nodes/{node_id}/until`
pub async fn set_node_until(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    Path(node_id): Path<String>,
    Json(req): Json<SetNodeUntilRequest>,
) -> Result<Json<NodeAbsenceResponse>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::ManageNodes)?;
    let node_id = NodeId::parse(&node_id)
        .map_err(|e| CtlError::BadRequest(e.to_string()))?;
    schedule_departure(&state, &node_id, req.until, Utc::now()).await?;
    absence_response(&state).await.map(Json)
}

async fn schedule_departure(
    state: &AppState,
    node_id: &NodeId,
    date: Option<NaiveDate>,
    now: DateTime<Utc>,
) -> Result<(), CtlError> {
    let node: NodeRecord =
        get_json(state.store(), &format!("/ucloud/nodes/{node_id}"))
            .await?
            .filter(|n: &NodeRecord| n.state != NodeState::Revoked)
            .ok_or_else(|| CtlError::NotFound(format!("node `{node_id}`")))?;
    if date.is_some() && node.role == NodeRole::Controller {
        return Err(CtlError::BadRequest(format!(
            "`{}` is a controller; controllers leave only through `clu node \
             revoke`",
            node.hostname
        )));
    }
    if date.is_some_and(|d| d < now.date_naive()) {
        return Err(CtlError::BadRequest("that date is in the past".into()));
    }
    let until = date.map(|d| d.and_time(NaiveTime::MIN).and_utc());

    let key = until_key(node_id);
    for _ in 0..8 {
        let saved = match get_json_with_rev::<Departure>(state.store(), &key)
            .await?
        {
            Some((mut departure, rev)) => {
                departure.until = until;
                departure.last_attempt = None;
                departure.problem = None;
                compare_and_put_json(state.store(), &key, rev, &departure)
                    .await?
            }
            None if until.is_none() => return Ok(()),
            None => {
                let mut departure = Departure::new(node_id.clone());
                departure.until = until;
                create_json_if_absent(state.store(), &key, &departure).await?
            }
        };
        if saved {
            return Ok(());
        }
    }
    Err(CtlError::Conflict(
        "the leaving date kept changing; try again".into(),
    ))
}

#[cfg(test)]
mod tests {
    use ucloud_core::MaintenanceState;

    use crate::absence::tests::observed_since;
    use crate::maintenance::MAINTENANCE_STATE_KEY;
    use crate::removal::nodes_that_keep_copies;
    use crate::store::put_json;
    use crate::testing::{add_worker, single_node_state};

    use super::*;

    fn date(days_from_today: i64) -> NaiveDate {
        Utc::now().date_naive() + Duration::days(days_from_today)
    }

    async fn cluster() -> (AppState, NodeRecord, DateTime<Utc>) {
        let state = single_node_state().await;
        let now = Utc::now();
        observed_since(&state, now - Duration::days(365)).await;
        add_worker(&state, 11, now).await;
        let leaving = add_worker(&state, 12, now).await;
        (state, leaving, now)
    }

    async fn departure_of(
        state: &AppState,
        node: &NodeRecord,
    ) -> Option<Departure> {
        get_json(state.store(), &until_key(&node.node_id))
            .await
            .unwrap()
    }

    async fn is_revoked(state: &AppState, node: &NodeRecord) -> bool {
        let fleet = state.load_merged_nodes().await.unwrap();
        fleet.iter().any(|n| {
            n.node_id == node.node_id && n.state == NodeState::Revoked
        })
    }

    #[tokio::test]
    async fn work_moves_three_days_ahead_and_the_node_stays_until_its_date() {
        let (state, node, now) = cluster().await;
        schedule_departure(&state, &node.node_id, Some(date(10)), now)
            .await
            .unwrap();
        advance_departures(&state, now).await.unwrap();
        assert!(!departure_of(&state, &node).await.unwrap().moving);

        schedule_departure(&state, &node.node_id, Some(date(2)), now)
            .await
            .unwrap();
        advance_departures(&state, now).await.unwrap();
        let departure = departure_of(&state, &node).await.unwrap();
        assert!(departure.moving && departure.moved_off);
        assert!(!is_revoked(&state, &node).await);
    }

    #[tokio::test]
    async fn node_is_removed_on_its_date() {
        let (state, node, now) = cluster().await;
        schedule_departure(&state, &node.node_id, Some(date(0)), now)
            .await
            .unwrap();
        advance_departures(&state, now).await.unwrap();
        assert!(is_revoked(&state, &node).await);
        assert_eq!(departure_of(&state, &node).await, None);
    }

    #[tokio::test]
    async fn calling_it_off_puts_the_node_back_in_service() {
        let (state, node, now) = cluster().await;
        schedule_departure(&state, &node.node_id, Some(date(2)), now)
            .await
            .unwrap();
        advance_departures(&state, now).await.unwrap();

        schedule_departure(&state, &node.node_id, Some(date(60)), now)
            .await
            .unwrap();
        advance_departures(&state, now).await.unwrap();
        let postponed = departure_of(&state, &node).await.unwrap();
        assert!(!postponed.moving && !postponed.moved_off);

        schedule_departure(&state, &node.node_id, None, now)
            .await
            .unwrap();
        advance_departures(&state, now).await.unwrap();
        assert_eq!(departure_of(&state, &node).await, None);
        assert!(!is_revoked(&state, &node).await);
    }

    #[tokio::test]
    async fn leaving_node_gets_no_new_volume_copies() {
        let (state, node, now) = cluster().await;
        let is_counted = || async {
            let fleet = state.load_merged_nodes().await.unwrap();
            let staying = staying_nodes(&state, fleet).await.unwrap();
            staying.iter().any(|n| n.node_id == node.node_id)
        };
        schedule_departure(&state, &node.node_id, Some(date(2)), now)
            .await
            .unwrap();
        assert!(is_counted().await, "nothing has moved yet");
        advance_departures(&state, now).await.unwrap();
        assert!(!is_counted().await);

        schedule_departure(&state, &node.node_id, None, now)
            .await
            .unwrap();
        advance_departures(&state, now).await.unwrap();
        assert!(is_counted().await, "it stays after all");
    }

    #[tokio::test]
    async fn date_changed_during_an_attempt_wins() {
        let (state, node, now) = cluster().await;
        schedule_departure(&state, &node.node_id, Some(date(0)), now)
            .await
            .unwrap();
        let attempt = claim_attempt(&state, &node.node_id, now)
            .await
            .unwrap()
            .expect("first attempt");
        schedule_departure(&state, &node.node_id, None, now)
            .await
            .unwrap();
        assert!(!save_outcome(&state, &attempt).await.unwrap());
        let current = departure_of(&state, &node).await.unwrap();
        assert!(current.moving, "still has to be undone");
    }

    #[tokio::test]
    async fn two_leaving_nodes_do_not_vouch_for_each_other() {
        let (state, node, now) = cluster().await;
        let fleet = state.load_merged_nodes().await.unwrap();
        let other = fleet.iter().find(|n| n.hostname == "worker-11").unwrap();
        for leaving in [&node, other] {
            let id = &leaving.node_id;
            schedule_departure(&state, id, Some(date(0)), now)
                .await
                .unwrap();
            claim_attempt(&state, id, now).await.unwrap().unwrap();
        }
        let hosts = nodes_that_keep_copies(&state, &node, now).await.unwrap();
        assert!(!hosts.contains(&other.hostname), "{hosts:?}");
    }

    #[tokio::test]
    async fn attempt_notices_that_the_departure_was_called_off() {
        let (state, node, now) = cluster().await;
        let id = &node.node_id;
        for new_date in [None, Some(date(60))] {
            schedule_departure(&state, id, Some(date(1)), now)
                .await
                .unwrap();
            claim_attempt(&state, id, now).await.unwrap().unwrap();
            assert!(!was_called_off(&state, id, now).await.unwrap());

            schedule_departure(&state, id, new_date, now).await.unwrap();
            advance_departures(&state, now).await.unwrap();
            assert!(was_called_off(&state, id, now).await.unwrap());
        }
    }

    #[tokio::test]
    async fn departure_can_be_called_off_while_maintenance_is_paused() {
        let (state, node, now) = cluster().await;
        schedule_departure(&state, &node.node_id, Some(date(2)), now)
            .await
            .unwrap();
        advance_departures(&state, now).await.unwrap();
        pause_maintenance(&state).await;

        schedule_departure(&state, &node.node_id, None, now)
            .await
            .unwrap();
        let listed = departing_nodes(&state).await.unwrap();
        assert_eq!(listed.len(), 1, "visible until it is back in service");
        assert!(refuse_if_leaving(&state, &node).await.is_err());
        advance_departures(&state, now).await.unwrap();
        assert_eq!(departure_of(&state, &node).await, None);
        refuse_if_leaving(&state, &node).await.unwrap();
    }

    #[tokio::test]
    async fn promoted_worker_stays_and_takes_volumes_again() {
        let (state, mut node, now) = cluster().await;
        schedule_departure(&state, &node.node_id, Some(date(2)), now)
            .await
            .unwrap();
        advance_departures(&state, now).await.unwrap();

        node.role = NodeRole::Controller;
        let key = format!("/ucloud/nodes/{}", node.node_id);
        put_json(state.store(), &key, &node).await.unwrap();
        advance_departures(&state, now).await.unwrap();
        assert_eq!(departure_of(&state, &node).await, None);
    }

    async fn pause_maintenance(state: &AppState) {
        let paused = MaintenanceState {
            paused: true,
            ..Default::default()
        };
        put_json(state.store(), MAINTENANCE_STATE_KEY, &paused)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn paused_maintenance_keeps_the_node() {
        let (state, node, now) = cluster().await;
        schedule_departure(&state, &node.node_id, Some(date(0)), now)
            .await
            .unwrap();
        pause_maintenance(&state).await;
        advance_departures(&state, now).await.unwrap();
        assert!(!is_revoked(&state, &node).await);
    }

    #[tokio::test]
    async fn past_dates_and_controllers_are_refused() {
        let (state, mut node, now) = cluster().await;
        let id = node.node_id.clone();
        let past = schedule_departure(&state, &id, Some(date(-1)), now).await;
        assert!(matches!(past, Err(CtlError::BadRequest(_))));

        node.role = NodeRole::Controller;
        let key = format!("/ucloud/nodes/{id}");
        put_json(state.store(), &key, &node).await.unwrap();
        let ctrl = schedule_departure(&state, &id, Some(date(9)), now).await;
        assert!(matches!(ctrl, Err(CtlError::BadRequest(_))));
    }
}

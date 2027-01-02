//! Works out in which site a node is, so that nobody has to say.
//!
//! Volume copies within a site are written at the same time, so a site is a
//! group of nodes that reach each other quickly. A new node measures the delay
//! to some nodes of every site and joins the one close by. Without any, it
//! starts a site of its own.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use chrono::{DateTime, Duration, Utc};
use tracing::{info, warn};
use ucloud_api::NodeDelay;
use ucloud_core::{
    NodeRecord, NodeState, StoragePoolRecord, DEFAULT_NODE_SITE,
    DETECTING_SITE,
};

use crate::error::CtlError;
use crate::liveness::SILENT_NODE_GRACE_SECS;
use crate::state::AppState;
use crate::storage::{ensure_node_site_move_safe, STORAGE_POOL_PREFIX};
use crate::store::{compare_and_put_json, get_json_with_rev, list_json};

/// Every write to a replicated volume waits for the other copy. Up to this
/// delay, the disks still matter more than the network.
const MAX_DELAY_WITHIN_SITE_US: u32 = 10_000;

/// A few nodes per site are enough, and keep measuring cheap in a large fleet.
const LANDMARKS_PER_SITE: usize = 3;

/// How long a new node waits for answers from every site, or for an older new
/// node that may be next to it.
const PATIENCE_MINUTES: i64 = 10;

#[derive(Debug, PartialEq, Eq)]
enum Placement {
    /// More measurements, or another node's placement, are needed first.
    Wait(Vec<Ipv4Addr>),
    Join(String),
    StartSite,
    /// It has been in this site all along, and no other one is close.
    Stay,
}

/// Places `node` if its site is open. Returns the addresses that it should
/// measure the delay to. Logs problems, since the next heartbeat tries again.
pub(crate) async fn place_node(
    state: &AppState,
    node: &mut NodeRecord,
    delays: &[NodeDelay],
    now: DateTime<Utc>,
) -> Vec<Ipv4Addr> {
    match try_to_place(state, node, delays, now).await {
        Ok(measure) => measure,
        Err(err) => {
            warn!(
                node = %node.hostname,
                error = %err,
                "could not work out the site of a node yet"
            );
            Vec::new()
        }
    }
}

async fn try_to_place(
    state: &AppState,
    node: &mut NodeRecord,
    delays: &[NodeDelay],
    now: DateTime<Utc>,
) -> Result<Vec<Ipv4Addr>, CtlError> {
    if node.site_settled
        || ![DETECTING_SITE, DEFAULT_NODE_SITE].contains(&node.site.as_str())
    {
        return Ok(Vec::new());
    }
    let fleet = state.load_merged_nodes().await?;
    if !needs_site(node, &fleet) {
        return Ok(Vec::new());
    }

    let site = match decide(node, &fleet, delays, now) {
        Placement::Wait(measure) => return Ok(measure),
        Placement::Join(site) => site,
        Placement::Stay => node.site.clone(),
        Placement::StartSite => {
            let pools: Vec<StoragePoolRecord> =
                list_json(state.store(), STORAGE_POOL_PREFIX).await?;
            name_new_site(&fleet, &pools)
        }
    };
    settle(state, node, site).await?;
    Ok(Vec::new())
}

/// Whether the site of `node` is still open.
///
/// Releases that did not detect sites put nodes into the default one when
/// nobody named any. If the cluster began elsewhere, that says nothing.
fn needs_site(node: &NodeRecord, fleet: &[NodeRecord]) -> bool {
    if node.site_settled || node.state == NodeState::Revoked {
        return false;
    }
    let first = fleet
        .iter()
        .filter(|n| n.is_placed())
        .min_by_key(|n| n.enrolled_at);
    node.site == DETECTING_SITE
        || (node.site == DEFAULT_NODE_SITE
            && first.is_some_and(|n| n.site != DEFAULT_NODE_SITE))
}

fn decide(
    node: &NodeRecord,
    fleet: &[NodeRecord],
    delays: &[NodeDelay],
    now: DateTime<Utc>,
) -> Placement {
    let landmarks = pick_landmarks(node, fleet, now);
    let delay_to = |ip: &Ipv4Addr| {
        let found = delays.iter().filter(|d| d.wireguard_ip == *ip);
        found.map(|d| d.round_trip_us).min()
    };
    let nearest_in = |ips: &[Ipv4Addr]| ips.iter().filter_map(delay_to).min();
    let measured: BTreeMap<&str, u32> = landmarks
        .iter()
        .filter_map(|(site, ips)| Some((*site, nearest_in(ips)?)))
        .collect();

    let nearest = measured.iter().min_by_key(|(_, delay)| **delay);
    if let Some((site, delay)) = nearest {
        if *delay <= MAX_DELAY_WITHIN_SITE_US {
            return Placement::Join((*site).to_string());
        }
    }

    let is_new = node.site == DETECTING_SITE;
    let heard_all = measured.len() == landmarks.len();
    let waited = is_new && is_past_patience(node, now);
    if measured.is_empty()
        || !(heard_all || waited)
        || (is_new && follows_another(node, fleet, now))
    {
        return Placement::Wait(landmarks.into_values().flatten().collect());
    }
    if is_new {
        Placement::StartSite
    } else {
        Placement::Stay
    }
}

/// Picks running nodes of every other site whose own site is certain.
fn pick_landmarks<'a>(
    node: &NodeRecord,
    fleet: &'a [NodeRecord],
    now: DateTime<Utc>,
) -> BTreeMap<&'a str, Vec<Ipv4Addr>> {
    let mut candidates: Vec<&NodeRecord> = fleet
        .iter()
        .filter(|n| n.is_placed() && !needs_site(n, fleet))
        .filter(|n| n.site != node.site && is_up(n, now))
        .collect();
    candidates.sort_by_key(|n| n.enrolled_at);

    let mut landmarks: BTreeMap<&str, Vec<Ipv4Addr>> = BTreeMap::new();
    for candidate in candidates {
        let ips = landmarks.entry(&candidate.site).or_default();
        if ips.len() < LANDMARKS_PER_SITE {
            ips.push(candidate.wireguard_ip);
        }
    }
    landmarks
}

/// Whether an older node is about to be placed too. Two new nodes that are
/// next to each other must not each start a site.
fn follows_another(
    node: &NodeRecord,
    fleet: &[NodeRecord],
    now: DateTime<Utc>,
) -> bool {
    let age = |n: &NodeRecord| (n.enrolled_at, n.node_id.to_string());
    fleet.iter().any(|n| {
        n.site == DETECTING_SITE
            && n.state != NodeState::Revoked
            && is_up(n, now)
            && !is_past_patience(n, now)
            && age(n) < age(node)
    })
}

fn is_up(node: &NodeRecord, now: DateTime<Utc>) -> bool {
    now - node.last_seen <= Duration::seconds(SILENT_NODE_GRACE_SECS)
}

fn is_past_patience(node: &NodeRecord, now: DateTime<Utc>) -> bool {
    now - node.enrolled_at > Duration::minutes(PATIENCE_MINUTES)
}

/// Names a site after its number, skipping names that are in use.
fn name_new_site(fleet: &[NodeRecord], pools: &[StoragePoolRecord]) -> String {
    let taken: BTreeSet<&str> = fleet
        .iter()
        .map(|n| n.site.as_str())
        .chain(
            pools
                .iter()
                .flat_map(|p| [p.name.as_str(), p.site.as_str()]),
        )
        .collect();
    let mut number = 2;
    while taken.contains(format!("site-{number}").as_str()) {
        number += 1;
    }
    format!("site-{number}")
}

/// Records the site, unless an admin or another controller was faster.
async fn settle(
    state: &AppState,
    node: &mut NodeRecord,
    site: String,
) -> Result<(), CtlError> {
    let key = format!("/ucloud/nodes/{}", node.node_id);
    if node.site == DEFAULT_NODE_SITE {
        ensure_node_site_move_safe(state, &key, &site).await?;
    }
    let Some((mut record, rev)) =
        get_json_with_rev::<NodeRecord>(state.store(), &key).await?
    else {
        return Ok(());
    };
    if record.site_settled || record.state == NodeState::Revoked {
        return Ok(());
    }
    record.site.clone_from(&site);
    record.site_settled = true;
    if compare_and_put_json(state.store(), &key, rev, &record).await? {
        info!(node = %node.hostname, site, "worked out the site of a node");
        node.site = site;
        node.site_settled = true;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use ucloud_core::StorageMediaFilter;

    use crate::store::{get_json, put_json};
    use crate::testing::{add_worker, single_node_state};

    use super::*;

    const NEAR: u32 = 900;
    const FAR: u32 = 227_000;
    const NOTHING: [Ipv4Addr; 0] = [];

    fn delay(node: &NodeRecord, round_trip_us: u32) -> NodeDelay {
        NodeDelay {
            wireguard_ip: node.wireguard_ip,
            round_trip_us,
        }
    }

    /// A worker that enrolled at `age` before now and is in `site`.
    async fn worker(
        state: &AppState,
        ip: u8,
        site: &str,
        age: Duration,
    ) -> NodeRecord {
        let mut node = add_worker(state, ip, Utc::now()).await;
        node.site = site.into();
        node.enrolled_at = Utc::now() - age;
        save(state, &node).await;
        node
    }

    async fn save(state: &AppState, node: &NodeRecord) {
        let key = format!("/ucloud/nodes/{}", node.node_id);
        put_json(state.store(), &key, node).await.unwrap();
    }

    /// Two old sites, `us` and `sgp`, and no other node.
    async fn two_sites() -> (AppState, NodeRecord, NodeRecord) {
        let state = single_node_state().await;
        let mut first = state.load_merged_nodes().await.unwrap().remove(0);
        first.site = "us".into();
        first.enrolled_at = Utc::now() - Duration::days(90);
        save(&state, &first).await;
        let sgp = worker(&state, 11, "sgp", Duration::days(80)).await;
        (state, first, sgp)
    }

    async fn place(
        state: &AppState,
        node: &mut NodeRecord,
        delays: &[NodeDelay],
    ) -> Vec<Ipv4Addr> {
        try_to_place(state, node, delays, Utc::now()).await.unwrap()
    }

    #[tokio::test]
    async fn new_node_measures_and_joins_the_site_close_by() {
        let (state, us, sgp) = two_sites().await;
        let mut new =
            worker(&state, 20, DETECTING_SITE, Duration::zero()).await;

        let mut measure = place(&state, &mut new, &[]).await;
        measure.sort();
        let mut everyone = vec![us.wireguard_ip, sgp.wireguard_ip];
        everyone.sort();
        assert_eq!(measure, everyone);

        let delays = [delay(&us, NEAR), delay(&sgp, FAR)];
        assert_eq!(place(&state, &mut new, &delays).await, NOTHING);
        assert_eq!(new.site, "us");

        let key = format!("/ucloud/nodes/{}", new.node_id);
        let saved: NodeRecord =
            get_json(state.store(), &key).await.unwrap().unwrap();
        assert_eq!(saved.site, "us");
        assert!(saved.site_settled);
    }

    #[tokio::test]
    async fn distant_node_starts_a_site_only_when_all_sites_are_far() {
        let (state, us, sgp) = two_sites().await;
        let mut new =
            worker(&state, 20, DETECTING_SITE, Duration::zero()).await;

        let only_us = [delay(&us, FAR)];
        assert_ne!(place(&state, &mut new, &only_us).await, NOTHING);
        assert_eq!(new.site, DETECTING_SITE);

        place(&state, &mut new, &[delay(&us, FAR), delay(&sgp, FAR)]).await;
        assert_eq!(new.site, "site-2");
    }

    #[tokio::test]
    async fn unreachable_site_does_not_hold_up_a_node_forever() {
        let (state, us, _) = two_sites().await;
        let age = Duration::minutes(PATIENCE_MINUTES + 1);
        let mut new = worker(&state, 20, DETECTING_SITE, age).await;
        assert_ne!(place(&state, &mut new, &[]).await, NOTHING);
        place(&state, &mut new, &[delay(&us, FAR)]).await;
        assert_eq!(new.site, "site-2");
    }

    #[tokio::test]
    async fn neighbors_that_join_together_share_a_new_site() {
        let (state, us, sgp) = two_sites().await;
        let far = [delay(&us, FAR), delay(&sgp, FAR)];
        let minute = Duration::minutes(1);
        let mut older = worker(&state, 20, DETECTING_SITE, minute).await;
        let mut newer =
            worker(&state, 21, DETECTING_SITE, Duration::zero()).await;

        place(&state, &mut newer, &far).await;
        assert_eq!(newer.site, DETECTING_SITE, "the older one goes first");
        place(&state, &mut older, &far).await;
        assert_eq!(older.site, "site-2");

        let measure = place(&state, &mut newer, &far).await;
        assert!(measure.contains(&older.wireguard_ip));
        let delays = [far[0], far[1], delay(&older, NEAR)];
        place(&state, &mut newer, &delays).await;
        assert_eq!(newer.site, "site-2");
    }

    #[tokio::test]
    async fn nodes_that_nobody_placed_move_to_the_site_close_by() {
        let (state, us, sgp) = two_sites().await;
        let day = Duration::days(1);
        let mut left_over = worker(&state, 20, DEFAULT_NODE_SITE, day).await;
        let mut distant = worker(&state, 21, DEFAULT_NODE_SITE, day).await;
        let mut chosen = worker(&state, 22, DEFAULT_NODE_SITE, day).await;
        chosen.site_settled = true;
        save(&state, &chosen).await;

        let near_us = [delay(&us, NEAR), delay(&sgp, FAR)];
        place(&state, &mut left_over, &near_us).await;
        assert_eq!(left_over.site, "us");
        assert_eq!(place(&state, &mut chosen, &near_us).await, NOTHING);
        assert_eq!(chosen.site, DEFAULT_NODE_SITE);

        place(&state, &mut distant, &[delay(&us, FAR), delay(&sgp, FAR)])
            .await;
        assert_eq!(distant.site, DEFAULT_NODE_SITE);
        assert!(distant.site_settled, "there is no need to measure again");
    }

    #[tokio::test]
    async fn cluster_that_began_in_the_default_site_stays_there() {
        let state = single_node_state().await;
        let mut first = state.load_merged_nodes().await.unwrap().remove(0);
        let east = worker(&state, 11, "east", Duration::zero()).await;
        let delays = [delay(&east, NEAR)];
        assert_eq!(place(&state, &mut first, &delays).await, NOTHING);
        assert_eq!(first.site, DEFAULT_NODE_SITE);
    }

    #[test]
    fn new_sites_avoid_names_in_use() {
        let pool = StoragePoolRecord {
            name: "site-2".into(),
            site: "us".into(),
            media: StorageMediaFilter::Any,
            replicas: 2,
            is_default: false,
            auto_managed: false,
            created_at: Utc::now(),
        };
        assert_eq!(name_new_site(&[], &[]), "site-2");
        assert_eq!(name_new_site(&[], &[pool]), "site-3");
    }
}

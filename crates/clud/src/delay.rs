//! Measures the network delay to other nodes, which shows where this node is.

use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use tokio::net::TcpStream;
use tokio::task::JoinSet;
use ucloud_api::NodeDelay;

/// The kubelet's port, which cluster nodes open to each other.
const PROBE_PORT: u16 = 10250;

/// The first try also sets up the WireGuard session, so it takes longer.
const TRIES: u32 = 4;
const TIMEOUT: Duration = Duration::from_secs(2);

/// Measures the delay to all `nodes` at once. Leaves out nodes that do not
/// answer.
pub async fn measure_delays(nodes: Vec<Ipv4Addr>) -> Vec<NodeDelay> {
    let mut probes = JoinSet::new();
    for wireguard_ip in nodes {
        probes.spawn(async move {
            let target = SocketAddr::from((wireguard_ip, PROBE_PORT));
            let round_trip_us = measure_round_trip_us(target).await?;
            Some(NodeDelay {
                wireguard_ip,
                round_trip_us,
            })
        });
    }
    probes.join_all().await.into_iter().flatten().collect()
}

/// Returns the shortest of several tries, which is the least disturbed one.
///
/// Gives up when one gets no answer, since the next heartbeat has to wait.
async fn measure_round_trip_us(target: SocketAddr) -> Option<u32> {
    let mut shortest = time_one_answer(target).await?;
    for _ in 1..TRIES {
        shortest = shortest.min(time_one_answer(target).await?);
    }
    u32::try_from(shortest.as_micros()).ok()
}

/// Opening a connection takes one round trip. So does being refused.
async fn time_one_answer(target: SocketAddr) -> Option<Duration> {
    let start = Instant::now();
    let answer = tokio::time::timeout(TIMEOUT, TcpStream::connect(target));
    match answer.await.ok()? {
        Ok(_) => Some(start.elapsed()),
        Err(err) if err.kind() == ErrorKind::ConnectionRefused => {
            Some(start.elapsed())
        }
        Err(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener;

    use super::*;

    #[tokio::test]
    async fn open_and_closed_ports_both_count_as_answers() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        assert!(measure_round_trip_us(target).await.is_some());
        drop(listener);
        assert!(measure_round_trip_us(target).await.is_some());
    }
}

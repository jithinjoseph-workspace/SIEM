use std::sync::OnceLock;
use std::time::Duration;

use axum::{extract::State, Json};
use rdkafka::consumer::{BaseConsumer, Consumer};
use rdkafka::error::KafkaResult;
use rdkafka::{ClientConfig, Offset, TopicPartitionList};
use serde_json::{json, Value};

use crate::api::AppState;

const TOPIC: &str = "ndr-events";
const GROUP: &str = "ndr-engine-group";
const WAIT: Duration = Duration::from_secs(3);

/// Reads Kafka's state straight from Kafka: this used `docker exec` into the brokers, which needed
/// the Docker socket in every engine (root on the host for anyone who broke into one).
/// Never subscribes, so it is not a member of the engines' group: it only reads the group's state.
fn observer() -> &'static BaseConsumer {
    static C: OnceLock<BaseConsumer> = OnceLock::new();
    C.get_or_init(|| {
        ClientConfig::new()
            .set("bootstrap.servers", provigil_common::kafka::KafkaConfig::from_env().brokers)
            .set("group.id", GROUP)
            .set("enable.auto.commit", "false")
            .create()
            .expect("Kafka client creation failed")
    })
}

/// The engines reading ndr-events right now: each one's client id (ndr-engine-<n>) and its partitions.
pub fn engines() -> KafkaResult<Vec<(String, Vec<i32>)>> {
    let list = observer().fetch_group_list(Some(GROUP), WAIT)?;
    let mut out: Vec<(String, Vec<i32>)> = list.groups().iter()
        .flat_map(|g| g.members())
        .map(|m| (m.client_id().to_string(), m.assignment().and_then(assigned).unwrap_or_default()))
        .collect();
    out.sort();
    Ok(out)
}

/// ndr-events partitions in a member's assignment (Kafka consumer protocol: a version, then
/// per topic its name and partitions, then user data).
fn assigned(b: &[u8]) -> Option<Vec<i32>> {
    let mut i = 2; // version
    let mut take = |n: usize| { let s = b.get(i..i + n)?; i += n; Some(s) };
    let mut out = Vec::new();
    for _ in 0..i32::from_be_bytes(take(4)?.try_into().ok()?) {
        let len = i16::from_be_bytes(take(2)?.try_into().ok()?).max(0) as usize;
        let name = take(len)?.to_vec();
        for _ in 0..i32::from_be_bytes(take(4)?.try_into().ok()?) {
            let p = i32::from_be_bytes(take(4)?.try_into().ok()?);
            if name == TOPIC.as_bytes() { out.push(p); }
        }
    }
    Some(out)
}

fn status() -> KafkaResult<Value> {
    let c = observer();
    let md = c.fetch_metadata(Some(TOPIC), WAIT)?;
    let parts = md.topics().first().map(|t| t.partitions()).unwrap_or(&[]);
    let replication_factor = parts.first().map(|p| p.replicas().len()).unwrap_or(0);
    let ids = |v: &[i32]| v.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(",");

    // brokers: those Kafka lists are up; one that holds a replica but is not listed is down
    let up: Vec<i32> = md.brokers().iter().map(|b| b.id()).collect();
    let mut brokers: Vec<(i32, Value)> = md.brokers().iter()
        .map(|b| (b.id(), json!({ "id": b.id(), "host": b.host(), "status": "healthy" })))
        .collect();
    let mut down: Vec<i32> = parts.iter().flat_map(|p| p.replicas().iter().copied()).filter(|id| !up.contains(id)).collect();
    down.sort();
    down.dedup();
    brokers.extend(down.into_iter().map(|id| (id, json!({ "id": id, "host": format!("broker {id}"), "status": "unreachable" }))));
    brokers.sort_by_key(|(id, _)| *id);

    let partitions: Vec<Value> = parts.iter().map(|p| json!({
        "partition":     p.id(),
        "leader_broker": p.leader(),
        "replicas":      ids(p.replicas()),
        "isr":           ids(p.isr()),
        "in_sync":       p.isr().len() == p.replicas().len(),
    })).collect();

    // the engines' read position per partition against the end of the partition
    let members = engines().unwrap_or_default();
    let mut tpl = TopicPartitionList::new();
    for p in parts { tpl.add_partition(TOPIC, p.id()); }
    let committed = c.committed_offsets(tpl, WAIT)?;
    let mut total_lag = 0i64;
    let consumers: Vec<Value> = committed.elements().iter().map(|e| {
        let end = c.fetch_watermarks(TOPIC, e.partition(), WAIT).map(|(_, high)| high).ok();
        let at = match e.offset() { Offset::Offset(n) => Some(n), _ => None };
        let lag = match (at, end) { (Some(a), Some(h)) => (h - a).max(0), _ => 0 };
        total_lag += lag;
        let engine = members.iter().find(|(_, ps)| ps.contains(&e.partition())).map(|(n, _)| n.as_str()).unwrap_or("-");
        json!({
            "partition":      e.partition(),
            "current_offset": at.map_or(json!("-"), |n| json!(n)),
            "log_end_offset": end.map_or(json!("-"), |n| json!(n)),
            "lag":            lag,
            "engine":         engine,
        })
    }).collect();

    Ok(json!({
        "topic":              TOPIC,
        "partition_count":    parts.len(),
        "replication_factor": replication_factor,
        "brokers":            brokers.into_iter().map(|(_, b)| b).collect::<Vec<_>>(),
        "partitions":         partitions,
        "consumers":          consumers,
        "total_lag":          total_lag,
    }))
}

pub async fn kafka_status(_state: State<AppState>) -> Json<Value> {
    // librdkafka calls block: off the async runtime
    let r = tokio::task::spawn_blocking(status).await.map_err(|e| e.to_string()).and_then(|r| r.map_err(|e| e.to_string()));
    Json(r.unwrap_or_else(|e| {
        tracing::warn!("Kafka status: {e}");
        json!({ "topic": TOPIC, "partition_count": 0, "replication_factor": 0, "brokers": [],
                "partitions": [], "consumers": [], "total_lag": 0, "error": e })
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assignment(topics: &[(&str, &[i32])]) -> Vec<u8> {
        let mut b = vec![0, 1];
        b.extend((topics.len() as i32).to_be_bytes());
        for (t, ps) in topics {
            b.extend((t.len() as i16).to_be_bytes());
            b.extend(t.as_bytes());
            b.extend((ps.len() as i32).to_be_bytes());
            for p in *ps { b.extend(p.to_be_bytes()); }
        }
        b.extend(0i32.to_be_bytes()); // empty user data
        b
    }

    #[test]
    fn a_members_partitions_are_read_from_its_assignment() {
        assert_eq!(assigned(&assignment(&[("ndr-events", &[0, 2])])), Some(vec![0, 2]));
        assert_eq!(assigned(&assignment(&[("other", &[5]), ("ndr-events", &[1])])), Some(vec![1]));
        assert_eq!(assigned(&assignment(&[])), Some(vec![]));
        let full = assignment(&[("ndr-events", &[0, 2])]);
        assert_eq!(assigned(&full[..full.len() - 9]), None, "a cut-off assignment is not read");
    }
}

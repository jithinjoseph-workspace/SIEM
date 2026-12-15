//! What the NDR engine and siem-api ask of each other for a response, through Valkey, which both
//! already use. Each does only its own part: siem-api keeps the client's guardrails and the chained
//! approval records and uses the firewalls, clouds, switches and PC agents; the NDR engine uses the
//! sensor and runs an NDR playbook an admin approved.
//!
//! The question is a key that expires, its id goes on the other side's list, and the answer is a
//! key of its own. A question nobody takes in time is withdrawn, so nothing runs later by surprise.

use std::time::Duration;

use redis::aio::ConnectionLike;
use redis::cmd;
use serde::{Deserialize, Serialize};

use super::{SoarContext, SoarNativePlaybook};

pub const TO_SIEM: &str = "provigil:soar:to_siem";
pub const TO_NDR: &str = "provigil:soar:to_ndr";

/// How long the other side has to take a question, and then to answer it.
const TAKE: Duration = Duration::from_secs(10);
const ANSWER: Duration = Duration::from_secs(90);
const POLL: Duration = Duration::from_millis(200);

#[derive(Debug, Serialize, Deserialize)]
pub enum Ask {
    /// May this playbook action run on this network detection now?
    Gate { playbook: SoarNativePlaybook, hit: SoarContext },
    /// May this person do `action` to `ip` with the sensor? (recorded; the protected list applies)
    Manual { tenant: String, user: String, action: String, ip: String },
    /// Block at the client's firewall and cloud.
    Block { tenant: String, ip: String, hours: u64, by: String, reason: String },
    /// Isolate with a switch, a cloud or our agent on the PC.
    Isolate { tenant: String, ip: String, enforcement: Option<String>, vlan: Option<u16>, by: String, reason: String },
    /// To the NDR engine: an admin approved this held playbook action.
    RunApproved { tenant: String, playbook_id: String, hit: SoarContext },
}

/// What happened, or (run status, why not).
pub type Answer = Result<String, (String, String)>;

fn failed(why: String) -> Answer {
    Err(("failed".into(), why))
}

/// Asks the other server and waits. No answer is a refusal.
pub async fn ask<C: ConnectionLike + Send>(c: &mut C, to: &str, question: &Ask) -> Answer {
    let who = if to == TO_SIEM { "SIEM server" } else { "NDR engine" };
    let id = uuid::Uuid::new_v4().to_string();
    let (q, a) = (format!("{to}:q:{id}"), format!("{to}:a:{id}"));
    let body = serde_json::to_string(question).unwrap_or_default();
    let sent: redis::RedisResult<()> = redis::pipe()
        .cmd("SET").arg(&q).arg(body).arg("EX").arg(TAKE.as_secs() + 5).ignore()
        .cmd("RPUSH").arg(to).arg(&id).ignore()
        .cmd("EXPIRE").arg(to).arg(60).ignore()
        .query_async(c)
        .await;
    if let Err(e) = sent {
        return failed(format!("Nothing was done: the {who} could not be asked ({e})"));
    }
    let start = std::time::Instant::now();
    let mut taken = false;
    while start.elapsed() < TAKE + ANSWER {
        tokio::time::sleep(POLL).await;
        let got: redis::RedisResult<Option<String>> = cmd("GETDEL").arg(&a).query_async(c).await;
        if let Ok(Some(t)) = got {
            return serde_json::from_str(&t).unwrap_or_else(|e| failed(format!("The {who}'s answer was not understood: {e}")));
        }
        if !taken && start.elapsed() >= TAKE {
            let withdrawn: redis::RedisResult<u64> = cmd("DEL").arg(&q).query_async(c).await;
            match withdrawn {
                Ok(0) => taken = true,
                _ => return failed(format!("Nothing was done: the {who} did not answer")),
            }
        }
    }
    failed(format!("The {who} took the request but did not say how it went; check before trying again"))
}

/// The next question waiting on list `me`; None when there is none.
pub async fn next<C: ConnectionLike + Send>(c: &mut C, me: &str) -> redis::RedisResult<Option<(String, Ask)>> {
    loop {
        let id: Option<String> = cmd("LPOP").arg(me).query_async(c).await?;
        let Some(id) = id else { return Ok(None) };
        // gone: the asker stopped waiting
        let body: Option<String> = cmd("GETDEL").arg(format!("{me}:q:{id}")).query_async(c).await?;
        match body.map(|b| serde_json::from_str(&b)) {
            Some(Ok(q)) => return Ok(Some((id, q))),
            Some(Err(e)) => reply(c, me, &id, &failed(format!("The request was not understood: {e}"))).await,
            None => {}
        }
    }
}

pub async fn reply<C: ConnectionLike + Send>(c: &mut C, me: &str, id: &str, answer: &Answer) {
    let body = serde_json::to_string(answer).unwrap_or_default();
    let r: redis::RedisResult<()> = cmd("SET").arg(format!("{me}:a:{id}")).arg(body).arg("EX").arg(120).query_async(c).await;
    if let Err(e) = r {
        tracing::warn!("SOAR: an answer could not be returned: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `VALKEY_URL=redis://127.0.0.1:6379 cargo test -p provigil-common --features soar -- --ignored handoff`
    #[tokio::test]
    #[ignore = "needs Valkey"]
    async fn a_question_is_answered_once_and_withdrawn_when_nobody_takes_it() {
        let url = std::env::var("VALKEY_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379".into());
        let mut c = redis::Client::open(url).unwrap().get_multiplexed_async_connection().await.unwrap();
        let list = format!("provigil:soar:test:{}", uuid::Uuid::new_v4());
        let q = Ask::Manual { tenant: "t".into(), user: "ann".into(), action: "manual_isolate".into(), ip: "10.0.0.9".into() };

        let (mut other, me) = (c.clone(), list.clone());
        let server = tokio::spawn(async move {
            loop {
                if let Some((id, Ask::Manual { user, .. })) = next(&mut other, &me).await.unwrap() {
                    return reply(&mut other, &me, &id, &Ok(format!("hello {user}"))).await;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });
        assert_eq!(ask(&mut c, &list, &q).await, Ok("hello ann".into()));
        server.await.unwrap();

        let (_, why) = ask(&mut c, &list, &q).await.unwrap_err();
        assert!(why.starts_with("Nothing was done"), "{why}");
        assert!(next(&mut c, &list).await.unwrap().is_none(), "withdrawn: a server that comes back later does not act on it");
    }
}

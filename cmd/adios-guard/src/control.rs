//! Control protocol for the panel: one JSON request per connection, one JSON reply.
//!
//! The panel decides who may do what (a user may lift only a ban on their own
//! address); this socket is reachable only by the panel's group.

use crate::shared::Shared;
use adios_guard_core::engine::BanScope;
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::IpAddr;

pub const MAX_REQUEST: usize = 4096;

#[derive(Debug, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case")]
pub enum ControlRequest {
    /// Counters and table sizes.
    Status,
    /// Every active response (delay, challenge or ban).
    List,
    /// The response for one address, if any.
    Lookup { ip: String },
    /// Lift the response for one address.
    Lift { ip: String },
    /// Ban an address by hand.
    Ban {
        ip: String,
        secs: u32,
        #[serde(default)]
        all_ports: bool,
    },
    /// Recent incidents, oldest first.
    Incidents {
        #[serde(default)]
        since: u64,
        #[serde(default)]
        limit: Option<usize>,
    },
    /// Logins and websites under a distributed attack.
    Attacked,
}

fn ip_arg(s: &str) -> Result<IpAddr, Value> {
    s.parse()
        .map_err(|_| json!({"ok": false, "error": "invalid IP address"}))
}

pub fn handle(s: &mut Shared, raw: &[u8], now: u64) -> Value {
    if raw.len() > MAX_REQUEST {
        return json!({"ok": false, "error": "request too large"});
    }
    let req: ControlRequest = match serde_json::from_slice(raw) {
        Ok(r) => r,
        Err(_) => return json!({"ok": false, "error": "invalid request"}),
    };
    match req {
        ControlRequest::Status => {
            let (tokens, passes) = s.gate.counts();
            json!({
                "ok": true,
                "stats": s.stats,
                "tracked": s.engine.tracked(),
                "dropped": s.engine.dropped(),
                "active": s.engine.active(now).count(),
                "challenge_tokens": tokens,
                "passes": passes,
            })
        }
        ControlRequest::List => {
            let mut list: Vec<Value> = s
                .engine
                .active(now)
                .map(|(k, d)| json!({"source": k, "decision": d}))
                .collect();
            list.sort_by(|a, b| a["source"].as_str().cmp(&b["source"].as_str()));
            json!({"ok": true, "active": list})
        }
        ControlRequest::Lookup { ip } => match ip_arg(&ip) {
            Ok(ip) => json!({"ok": true, "decision": s.engine.decision(ip, now)}),
            Err(e) => e,
        },
        ControlRequest::Lift { ip } => match ip_arg(&ip) {
            Ok(ip) => json!({"ok": true, "lifted": s.lift(ip)}),
            Err(e) => e,
        },
        ControlRequest::Ban {
            ip,
            secs,
            all_ports,
        } => match ip_arg(&ip) {
            Ok(ip) => {
                let scope = if all_ports {
                    BanScope::All
                } else {
                    BanScope::Services
                };
                match s.manual_ban(ip, secs, scope, now) {
                    Ok(d) => json!({"ok": true, "decision": d}),
                    Err(e) => json!({"ok": false, "error": e.to_string()}),
                }
            }
            Err(e) => e,
        },
        ControlRequest::Incidents { since, limit } => {
            let limit = limit.unwrap_or(200).min(2000);
            json!({"ok": true, "incidents": s.incidents_since(since, limit)})
        }
        ControlRequest::Attacked => {
            let list: Vec<Value> = s
                .engine
                .attacked_targets(now)
                .into_iter()
                .map(|(f, target, until)| json!({"family": f, "target": target, "until": until}))
                .collect();
            json!({"ok": true, "attacked": list})
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shared::tests::shared;

    #[test]
    fn ban_lookup_lift_and_errors() {
        let mut s = shared();
        let r = handle(&mut s, br#"{"op":"ban","ip":"203.0.113.9","secs":600}"#, 10);
        assert_eq!(r["ok"], true);
        assert_eq!(s.pending_bans.len(), 1);
        let r = handle(&mut s, br#"{"op":"lookup","ip":"203.0.113.9"}"#, 11);
        assert_eq!(r["decision"]["reason"], "manual");
        let r = handle(&mut s, br#"{"op":"list"}"#, 11);
        assert_eq!(r["active"][0]["source"], "203.0.113.9");
        let r = handle(&mut s, br#"{"op":"lift","ip":"203.0.113.9"}"#, 12);
        assert_eq!(r["lifted"]["reason"], "manual");
        assert_eq!(s.pending_unbans.len(), 1);
        assert_eq!(
            handle(&mut s, br#"{"op":"lookup","ip":"x"}"#, 12)["ok"],
            false
        );
        assert_eq!(
            handle(&mut s, br#"{"op":"ban","ip":"192.0.2.1","secs":60}"#, 12)["ok"],
            false
        );
        assert_eq!(handle(&mut s, b"{", 12)["ok"], false);
        assert_eq!(handle(&mut s, br#"{"op":"status"}"#, 12)["ok"], true);
        assert_eq!(
            handle(&mut s, br#"{"op":"incidents","limit":5}"#, 12)["ok"],
            true
        );
        assert_eq!(
            handle(&mut s, br#"{"op":"attacked"}"#, 12)["attacked"],
            json!([])
        );
    }
}

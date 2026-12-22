//! Control protocol for the panel: one JSON request per connection, one JSON reply.
//!
//! The panel decides who may do what (a user may lift only a ban on their own
//! address); this socket is reachable only by the panel's group.

use crate::shared::Shared;
use coco_guard_core::engine::{Active, BanScope};
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::IpAddr;

pub const MAX_REQUEST: usize = 4096;

#[derive(Debug, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case")]
pub enum ControlRequest {
    /// Counters and table sizes.
    Status,
    /// Every active response (delay, challenge or ban). `trusted` and
    /// `cloudflare` mark sources on the allow list and in Cloudflare's
    /// networks: nothing outside this server may be told to block them.
    List,
    /// The response for one address, if any: the server's, or else one that
    /// holds for a single `site`.
    Lookup { ip: String },
    /// Lift every response for one address.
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
    /// Websites that may be behind Cloudflare: the panel looks their public
    /// addresses up and sends them with `confirm-proxied`.
    Proxied,
    /// Every public address of such a website, or none when it is not one of
    /// this server's.
    ConfirmProxied {
        host: String,
        #[serde(default)]
        addresses: Vec<IpAddr>,
    },
}

/// Websites asked about at once; the rest wait for the panel's next round.
const PROXIED_BATCH: usize = 50;

/// Adds the site a response is limited to, and whose address the source is.
fn with_site(mut row: Value, a: Option<&Active<'_>>) -> Value {
    if let Some((site, via)) = a.and_then(|a| a.site) {
        row["site"] = json!(site);
        row["via"] = json!(via);
    }
    row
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
                .map(|a| {
                    let mut row = json!({"source": a.key, "decision": a.decision});
                    if s.engine.trusted(a.key.addr()) {
                        row["trusted"] = json!(true);
                    }
                    if s.proxied.covers(a.key.addr()) {
                        row["cloudflare"] = json!(true);
                    }
                    with_site(row, Some(&a))
                })
                .collect();
            list.sort_by(|a, b| {
                let by = |v: &Value, k: &str| v[k].as_str().map(str::to_string);
                (by(a, "source"), by(a, "site")).cmp(&(by(b, "source"), by(b, "site")))
            });
            json!({"ok": true, "active": list})
        }
        ControlRequest::Lookup { ip } => match ip_arg(&ip) {
            Ok(ip) => {
                let a = s.engine.decision(ip, now);
                let row = json!({"ok": true, "decision": a.map(|a| a.decision)});
                with_site(row, a.as_ref())
            }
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
        ControlRequest::Proxied => {
            json!({"ok": true, "hosts": s.proxied.wanted(now, PROXIED_BATCH)})
        }
        ControlRequest::ConfirmProxied { host, addresses } => {
            json!({"ok": true, "proxied": s.proxied_answer(&host, &addresses, now)})
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shared::tests::shared;
    use coco_guard_core::logparse::parse_web_login;

    #[test]
    fn sites_behind_cloudflare() {
        let mut s = shared();
        let edge = "172.68.1.2".parse().unwrap();
        s.proxied
            .note(edge, Some("203.0.113.5"), "Shop.example", 10);
        let r = handle(&mut s, br#"{"op":"proxied"}"#, 10);
        assert_eq!(r["hosts"], json!(["shop.example"]));
        let confirm = br#"{"op":"confirm-proxied","host":"shop.example","addresses":["104.16.0.1","2606:4700::1"]}"#;
        assert_eq!(handle(&mut s, confirm, 10)["proxied"], true);
        assert_eq!(
            handle(&mut s, br#"{"op":"proxied"}"#, 10)["hosts"],
            json!([])
        );
        assert!(s.dirty);

        for host in ["shop.example", "blog.example"] {
            let line = format!("172.68.1.2\t{host}\tPOST\t/wp-login.php\t\t200\t203.0.113.5");
            for _ in 0..8 {
                s.on_web(parse_web_login(&line).unwrap(), 11);
            }
        }
        // blog.example is not confirmed: held against Cloudflare's address.
        let r = handle(&mut s, br#"{"op":"list"}"#, 12);
        let row = |i: usize| {
            let a = &r["active"][i];
            [&a["source"], &a["site"], &a["via"]].map(|v| v.as_str().unwrap().to_string())
        };
        assert_eq!(row(0), ["172.68.1.2", "blog.example", "edge"]);
        assert_eq!(row(1), ["203.0.113.5", "shop.example", "visitor"]);
        assert_eq!(r["active"][0]["cloudflare"], true);
        assert_eq!(r["active"][1]["cloudflare"], Value::Null);
        // An address of the allow list, named in the header.
        let line = "172.68.1.2\tshop.example\tPOST\t/wp-login.php\t\t200\t192.0.2.7";
        for _ in 0..8 {
            s.on_web(parse_web_login(line).unwrap(), 11);
        }
        let l = handle(&mut s, br#"{"op":"list"}"#, 12);
        let of = |ip: &str| {
            l["active"]
                .as_array()
                .unwrap()
                .iter()
                .find(|a| a["source"] == ip)
                .unwrap()["trusted"]
                .clone()
        };
        assert_eq!(
            (of("192.0.2.7"), of("203.0.113.5")),
            (json!(true), Value::Null)
        );
        let lookup = br#"{"op":"lookup","ip":"203.0.113.5"}"#;
        let r = handle(&mut s, lookup, 12);
        assert_eq!(
            (&r["site"], &r["decision"]["step"]["step"]),
            (&json!("shop.example"), &json!("delay"))
        );
        // A response of the whole server is shown first.
        handle(&mut s, br#"{"op":"ban","ip":"203.0.113.5","secs":600}"#, 12);
        let r = handle(&mut s, lookup, 12);
        assert_eq!(
            (&r["site"], &r["decision"]["reason"]),
            (&Value::Null, &json!("manual"))
        );
        let r = handle(&mut s, br#"{"op":"lift","ip":"203.0.113.5"}"#, 13);
        assert_eq!(r["lifted"]["reason"], "manual");
        assert_eq!(handle(&mut s, lookup, 13)["decision"], Value::Null);

        // The site left Cloudflare.
        let gone = br#"{"op":"confirm-proxied","host":"shop.example"}"#;
        assert_eq!(handle(&mut s, gone, 14)["proxied"], false);
        let bad = br#"{"op":"confirm-proxied","host":"shop.example","addresses":["x"]}"#;
        assert_eq!(handle(&mut s, bad, 14)["ok"], false);
    }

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

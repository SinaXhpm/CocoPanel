//! The gate's small HTTP/1.x surface for nginx. Only nginx reaches the
//! socket, so requests are short and well-formed; anything else is rejected.

use crate::shared::Shared;
use coco_guard_core::gate::{self, Answer, VerifyError, TOKEN_BYTES};
use coco_guard_core::proxy::FORWARDED_HEADER;
use std::net::IpAddr;

/// Room for every header a visitor can get past nginx (four buffers of
/// 8 KiB) and what nginx adds. A login check that is not answered opens the
/// login, so no request nginx passes on may be refused for its size.
pub const MAX_HEAD: usize = 64 * 1024;
pub const MAX_BODY: usize = 1024;

#[derive(Debug, Default)]
pub struct Request {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Request {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Parses a request head (without the final blank line). Returns the request
/// and its declared body length. Only the headers the gate reads are kept,
/// and bytes that are not UTF-8 are replaced: neither the number of a
/// visitor's headers nor what is in them may leave a check unanswered.
pub fn parse_head(head: &[u8]) -> Option<(Request, usize)> {
    let text = String::from_utf8_lossy(head);
    let mut lines = text.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let method = first.next()?.to_string();
    let target = first.next()?;
    let version = first.next()?;
    if !version.starts_with("HTTP/1.") || !target.starts_with('/') {
        return None;
    }
    let path = target.split('?').next().unwrap_or(target).to_string();
    let mut headers = Vec::new();
    let mut len = 0usize;
    for l in lines {
        let Some((k, v)) = l.split_once(':') else {
            continue;
        };
        let (k, v) = (k.trim(), v.trim());
        if k.eq_ignore_ascii_case("content-length") {
            len = v.parse().ok()?;
            if len > MAX_BODY {
                return None;
            }
        }
        if k.eq_ignore_ascii_case("transfer-encoding") {
            return None;
        }
        let read = k.eq_ignore_ascii_case("cookie")
            || k.get(..7)
                .is_some_and(|p| p.eq_ignore_ascii_case("x-coco-"));
        if read {
            headers.push((k.to_string(), v.to_string()));
        }
    }
    Some((
        Request {
            method,
            path,
            headers,
            body: Vec::new(),
        },
        len,
    ))
}

#[derive(Debug)]
pub struct Response {
    pub status: u16,
    pub headers: Vec<(&'static str, String)>,
    pub body: Vec<u8>,
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        429 => "Too Many Requests",
        _ => "Service Unavailable",
    }
}

impl Response {
    fn new(status: u16) -> Self {
        Response {
            status,
            headers: vec![("Cache-Control", "no-store".into())],
            body: Vec::new(),
        }
    }

    fn html(status: u16, body: String) -> Self {
        let mut r = Response::new(status);
        r.headers
            .push(("Content-Type", "text/html; charset=utf-8".into()));
        r.headers.push(("X-Robots-Tag", "noindex".into()));
        r.body = body.into_bytes();
        r
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = format!("HTTP/1.1 {} {}\r\n", self.status, reason(self.status));
        for (k, v) in &self.headers {
            // Values are produced here, never copied from requests.
            out.push_str(&format!("{k}: {v}\r\n"));
        }
        out.push_str(&format!(
            "Content-Length: {}\r\nConnection: close\r\n\r\n",
            self.body.len()
        ));
        let mut b = out.into_bytes();
        b.extend_from_slice(&self.body);
        b
    }
}

fn simple_page(title: &str, text: &str) -> String {
    format!(
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><title>{title}</title></head>\
<body style=\"font:16px/1.5 system-ui,sans-serif;max-width:32rem;margin:4rem auto;padding:0 1rem\">\
<h1>{title}</h1><p>{text}</p></body></html>\n"
    )
}

/// Routes one request. `random` supplies fresh token bytes.
pub fn route<R: FnMut() -> Option<[u8; TOKEN_BYTES]>>(
    s: &mut Shared,
    req: &Request,
    now: u64,
    mut random: R,
    wait_secs: u64,
) -> Response {
    if req.path == "/challenge.js" {
        let mut r = Response::new(200);
        r.headers[0].1 = "public, max-age=86400".into();
        r.headers.push((
            "Content-Type",
            "application/javascript; charset=utf-8".into(),
        ));
        r.body = gate::CHALLENGE_JS.as_bytes().to_vec();
        return r;
    }
    let ip: Option<IpAddr> = req.header("X-Coco-IP").and_then(|v| v.parse().ok());
    let host = req.header("X-Coco-Host").unwrap_or("");
    let Some(ip) = ip.filter(|_| !host.is_empty() && host.len() <= 253) else {
        return Response::new(400);
    };
    let forwarded = req.header(FORWARDED_HEADER);
    let client = s.client(ip, forwarded, host, now);
    let secure = req.header("X-Coco-Proto") == Some("https");

    let verdict = |v: &str| {
        let mut r = Response::new(403);
        r.headers.push(("X-Coco-Verdict", v.into()));
        r
    };
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/check") => {
            s.proxied.note(ip, forwarded, host, now);
            let ask = gate::Ask {
                client,
                host,
                login: req.header("X-Coco-Login") == Some("1"),
                whole_site: req.header(gate::SITE_HEADER) == Some("1"),
                cookie: req.header("Cookie").unwrap_or(""),
            };
            match s.gate.answer(&s.engine, &ask, now) {
                Answer::Pass => Response::new(204),
                // On a site in under-attack mode a 401 is a protected
                // folder's password prompt, so the challenge is a 403.
                Answer::Challenge if ask.whole_site => verdict("challenge"),
                Answer::Challenge => Response::new(401),
                Answer::Delay(secs) => {
                    let mut r = verdict("delay");
                    r.headers.push(("Retry-After", secs.max(1).to_string()));
                    r
                }
                Answer::Block => verdict("block"),
            }
        }
        ("GET", "/challenge") => {
            let Some(rnd) = random() else {
                return Response::new(503);
            };
            s.stats.challenges += 1;
            let token = s.gate.issue(client.ip, host, now, rnd);
            Response::html(403, gate::challenge_page(&token, wait_secs, false))
        }
        ("POST", "/verify") => {
            let body = std::str::from_utf8(&req.body).unwrap_or("");
            let token = body
                .split('&')
                .find_map(|kv| kv.strip_prefix("token="))
                .unwrap_or("");
            let Some(rnd) = random() else {
                return Response::new(503);
            };
            match s.gate.verify(token, client.ip, host, now, rnd) {
                Ok(pass) => {
                    s.stats.passes += 1;
                    let mut r = Response::new(204);
                    let ttl = s.gate.limits().pass_ttl_secs;
                    r.headers
                        .push(("Set-Cookie", gate::pass_cookie(&pass, secure, ttl)));
                    r
                }
                Err(VerifyError::TooEarly) => Response::new(429),
                Err(_) => Response::new(403),
            }
        }
        ("GET", "/denied") => match req.header("X-Coco-Verdict") {
            Some("delay") => {
                let retry: u32 = req
                    .header("X-Coco-Retry")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(60)
                    .clamp(1, 86_400);
                let mut r = Response::html(
                    429,
                    simple_page(
                        "Too many login attempts",
                        &format!("Please wait {retry} seconds before trying again."),
                    ),
                );
                r.headers.push(("Retry-After", retry.to_string()));
                r
            }
            // A site in under-attack mode: 503, so crawlers and feed
            // readers come back later.
            Some("challenge") => {
                let Some(rnd) = random() else {
                    return Response::new(503);
                };
                s.stats.challenges += 1;
                let token = s.gate.issue(client.ip, host, now, rnd);
                let mut r = Response::html(503, gate::challenge_page(&token, wait_secs, true));
                r.headers
                    .push(("Retry-After", gate::SITE_RETRY_SECS.to_string()));
                r
            }
            Some("block") => Response::html(
                403,
                simple_page(
                    "Access blocked",
                    "Your address is blocked after repeated failed logins. The site owner can lift the block in the control panel.",
                ),
            ),
            // Another 403 of the site, such as a blocked address.
            _ => Response::html(
                403,
                simple_page("Access denied", "You may not open this page."),
            ),
        },
        _ => Response::new(404),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shared::tests::shared;
    use coco_guard_core::logparse::parse_web_login;

    fn req(method: &str, path: &str, headers: &[(&str, &str)], body: &str) -> Request {
        Request {
            method: method.into(),
            path: path.into(),
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            body: body.as_bytes().to_vec(),
        }
    }

    #[test]
    fn parses_heads() {
        let (r, len) = parse_head(
            b"POST /verify?x=1 HTTP/1.0\r\nX-Coco-IP: 203.0.113.5\r\nContent-Length: 38",
        )
        .unwrap();
        assert_eq!(
            (r.method.as_str(), r.path.as_str(), len),
            ("POST", "/verify", 38)
        );
        assert_eq!(r.header("x-coco-ip"), Some("203.0.113.5"));
        assert!(parse_head(b"GET /x HTTP/1.1\r\nContent-Length: 99999").is_none());
        assert!(parse_head(b"GET /x HTTP/1.1\r\nTransfer-Encoding: chunked").is_none());
        assert!(parse_head(b"GET x HTTP/1.1").is_none());
        assert!(parse_head(b"\xff\xfe").is_none());
    }

    /// An unanswered check opens the login, so a visitor's headers must not
    /// be able to cause one.
    #[test]
    fn a_visitors_headers_cannot_break_the_check() {
        let mut head = b"GET /check HTTP/1.0\r\nX-Coco-IP: 203.0.113.5\r\nno colon".to_vec();
        for i in 0..500 {
            head.extend_from_slice(format!("\r\nX-Junk-{i}: {i}").as_bytes());
        }
        head.extend_from_slice(b"\r\nX-Bytes: \xff\xfe\r\nCookie: a=\xff; coco_pass=ab");
        head.extend_from_slice(b"\r\nX-Coco-Host: blog.example\r\nX-Coco-Login: 1");
        let (r, len) = parse_head(&head).unwrap();
        assert_eq!((r.path.as_str(), len), ("/check", 0));
        assert_eq!(r.header("X-Coco-Host"), Some("blog.example"));
        assert_eq!(r.header("X-Coco-Login"), Some("1"));
        assert_eq!(
            gate::cookie_value(r.header("Cookie").unwrap(), gate::PASS_COOKIE),
            Some("ab")
        );
        assert_eq!(r.headers.len(), 4, "only what the gate reads is kept");
        const { assert!(MAX_HEAD > 4 * 8192 + 4096) };
    }

    #[test]
    fn full_challenge_flow() {
        let mut s = shared();
        let mut n = 0u8;
        let mut rnd = || {
            n += 1;
            Some([n; 16])
        };
        let h = [
            ("X-Coco-IP", "203.0.113.5"),
            ("X-Coco-Host", "blog.example"),
            ("X-Coco-Login", "1"),
            ("X-Coco-Proto", "https"),
        ];
        assert_eq!(
            route(&mut s, &req("GET", "/check", &h, ""), 100, &mut rnd, 3).status,
            204
        );

        // Eight failed logins earn a delay, eight more a challenge.
        let line = "203.0.113.5\tblog.example\tPOST\t/wp-login.php\t\t200";
        for _ in 0..8 {
            s.on_auth(&parse_web_login(line).unwrap(), 100);
        }
        let r = route(&mut s, &req("GET", "/check", &h, ""), 101, &mut rnd, 3);
        assert_eq!(r.status, 403);
        assert!(r
            .headers
            .iter()
            .any(|(k, v)| *k == "X-Coco-Verdict" && v == "delay"));
        for _ in 0..8 {
            s.on_auth(&parse_web_login(line).unwrap(), 200);
        }
        assert_eq!(
            route(&mut s, &req("GET", "/check", &h, ""), 201, &mut rnd, 3).status,
            401
        );

        let page = route(&mut s, &req("GET", "/challenge", &h, ""), 201, &mut rnd, 3);
        let body = String::from_utf8(page.body).unwrap();
        let token = body
            .split("data-token=\"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap()
            .to_string();
        assert_eq!(
            route(
                &mut s,
                &req("POST", "/verify", &h, &format!("token={token}")),
                202,
                &mut rnd,
                3
            )
            .status,
            429
        );

        let page = route(&mut s, &req("GET", "/challenge", &h, ""), 210, &mut rnd, 3);
        let body = String::from_utf8(page.body).unwrap();
        let token = body
            .split("data-token=\"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap()
            .to_string();
        let ok = route(
            &mut s,
            &req("POST", "/verify", &h, &format!("token={token}")),
            214,
            &mut rnd,
            3,
        );
        assert_eq!(ok.status, 204);
        let cookie = ok
            .headers
            .iter()
            .find(|(k, _)| *k == "Set-Cookie")
            .unwrap()
            .1
            .clone();
        assert!(cookie.ends_with("; Secure"));
        let pass = cookie.split(';').next().unwrap();

        let mut with_cookie = h.to_vec();
        with_cookie.push(("Cookie", pass));
        assert_eq!(
            route(
                &mut s,
                &req("GET", "/check", &with_cookie, ""),
                220,
                &mut rnd,
                3
            )
            .status,
            204
        );
        // Ordinary pages are not challenged.
        let page_req = [
            ("X-Coco-IP", "203.0.113.5"),
            ("X-Coco-Host", "blog.example"),
        ];
        assert_eq!(
            route(
                &mut s,
                &req("GET", "/check", &page_req, ""),
                220,
                &mut rnd,
                3
            )
            .status,
            204
        );
    }

    #[test]
    fn whole_site_flow() {
        let mut s = shared();
        let mut n = 0u8;
        let mut rnd = || {
            n += 1;
            Some([n; 16])
        };
        let h = [
            ("X-Coco-IP", "203.0.113.5"),
            ("X-Coco-Host", "shop.example"),
            ("X-Coco-Site", "1"),
            ("X-Coco-Proto", "https"),
        ];
        // No pass: a 403 asking for the challenge, never a 401, which is a
        // protected folder's password prompt.
        let r = route(&mut s, &req("GET", "/check", &h, ""), 100, &mut rnd, 3);
        assert_eq!(r.status, 403);
        assert!(r
            .headers
            .iter()
            .any(|(k, v)| *k == "X-Coco-Verdict" && v == "challenge"));
        // nginx shows it through @coco_denied: a 503 challenge page.
        let mut denied = h.to_vec();
        denied.push(("X-Coco-Verdict", "challenge"));
        let page = route(
            &mut s,
            &req("GET", "/denied", &denied, ""),
            100,
            &mut rnd,
            3,
        );
        assert_eq!(page.status, 503);
        assert!(page
            .headers
            .iter()
            .any(|(k, v)| *k == "Retry-After" && v == "300"));
        let body = String::from_utf8(page.body).unwrap();
        assert!(body.contains("protecting itself from an attack"));
        let token = body
            .split("data-token=\"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap()
            .to_string();
        let ok = route(
            &mut s,
            &req("POST", "/verify", &h, &format!("token={token}")),
            104,
            &mut rnd,
            3,
        );
        assert_eq!(ok.status, 204);
        let cookie = ok
            .headers
            .iter()
            .find(|(k, _)| *k == "Set-Cookie")
            .unwrap()
            .1
            .clone();
        assert!(cookie.contains("; HttpOnly; SameSite=Lax") && cookie.ends_with("; Secure"));
        let pass = cookie.split(';').next().unwrap();
        let mut with = h.to_vec();
        with.push(("Cookie", pass));
        assert_eq!(
            route(&mut s, &req("GET", "/check", &with, ""), 105, &mut rnd, 3).status,
            204
        );
        // Not on another site.
        let mut other = with.clone();
        other[1] = ("X-Coco-Host", "blog.example");
        assert_eq!(
            route(&mut s, &req("GET", "/check", &other, ""), 105, &mut rnd, 3).status,
            403
        );
        // Another 403 of the site, such as a blocked address: a plain page.
        let plain = route(&mut s, &req("GET", "/denied", &h, ""), 105, &mut rnd, 3);
        assert_eq!(plain.status, 403);
        assert!(String::from_utf8(plain.body)
            .unwrap()
            .contains("Access denied"));
    }

    #[test]
    fn denied_pages_and_bad_requests() {
        let mut s = shared();
        let mut rnd = || Some([1u8; 16]);
        let h = [
            ("X-Coco-IP", "203.0.113.5"),
            ("X-Coco-Host", "a.example"),
            ("X-Coco-Verdict", "delay"),
            ("X-Coco-Retry", "42"),
        ];
        let r = route(&mut s, &req("GET", "/denied", &h, ""), 1, &mut rnd, 3);
        assert_eq!(r.status, 429);
        assert!(r
            .headers
            .iter()
            .any(|(k, v)| *k == "Retry-After" && v == "42"));
        assert_eq!(
            route(&mut s, &req("GET", "/check", &[], ""), 1, &mut rnd, 3).status,
            400
        );
        assert_eq!(
            route(&mut s, &req("GET", "/nope", &h, ""), 1, &mut rnd, 3).status,
            404
        );
        assert_eq!(
            route(
                &mut s,
                &req("GET", "/challenge.js", &[], ""),
                1,
                &mut rnd,
                3
            )
            .status,
            200
        );
        let mut no_rng = || None;
        assert_eq!(
            route(&mut s, &req("GET", "/challenge", &h, ""), 1, &mut no_rng, 3).status,
            503
        );
        let bytes = Response::new(204).to_bytes();
        assert!(bytes.starts_with(b"HTTP/1.1 204 No Content\r\n"));
    }
}

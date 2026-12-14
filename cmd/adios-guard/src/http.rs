//! The gate's small HTTP/1.x surface for nginx. Only nginx reaches the
//! socket, so requests are short and well-formed; anything else is rejected.

use crate::shared::Shared;
use adios_guard_core::engine::WebVerdict;
use adios_guard_core::gate::{self, VerifyError, TOKEN_BYTES};
use std::net::IpAddr;

pub const MAX_HEAD: usize = 8192;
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
/// and its declared body length.
pub fn parse_head(head: &[u8]) -> Option<(Request, usize)> {
    let text = std::str::from_utf8(head).ok()?;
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
        if l.is_empty() {
            continue;
        }
        let (k, v) = l.split_once(':')?;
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
        if headers.len() >= 32 {
            return None;
        }
        headers.push((k.to_string(), v.to_string()));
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
    let ip: Option<IpAddr> = req.header("X-Adios-IP").and_then(|v| v.parse().ok());
    let host = req.header("X-Adios-Host").unwrap_or("");
    let Some(ip) = ip.filter(|_| !host.is_empty() && host.len() <= 253) else {
        return Response::new(400);
    };
    let secure = req.header("X-Adios-Proto") == Some("https");

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/check") => {
            let login = req.header("X-Adios-Login") == Some("1");
            match s.engine.web_verdict(ip, host, login, now) {
                WebVerdict::Allow => Response::new(204),
                WebVerdict::Challenge => {
                    if s.gate
                        .has_pass(req.header("Cookie").unwrap_or(""), ip, host, now)
                    {
                        Response::new(204)
                    } else {
                        Response::new(401)
                    }
                }
                WebVerdict::Delay(secs) => {
                    let mut r = Response::new(403);
                    r.headers.push(("X-Adios-Verdict", "delay".into()));
                    r.headers.push(("Retry-After", secs.max(1).to_string()));
                    r
                }
                WebVerdict::Block => {
                    let mut r = Response::new(403);
                    r.headers.push(("X-Adios-Verdict", "block".into()));
                    r
                }
            }
        }
        ("GET", "/challenge") => {
            let Some(rnd) = random() else {
                return Response::new(503);
            };
            s.stats.challenges += 1;
            let token = s.gate.issue(ip, host, now, rnd);
            Response::html(403, gate::challenge_page(&token, wait_secs))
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
            match s.gate.verify(token, ip, host, now, rnd) {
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
        ("GET", "/denied") => {
            if req.header("X-Adios-Verdict") == Some("delay") {
                let retry: u32 = req
                    .header("X-Adios-Retry")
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
            } else {
                Response::html(
                    403,
                    simple_page(
                        "Access blocked",
                        "Your address is blocked after repeated failed logins. The site owner can lift the block in the control panel.",
                    ),
                )
            }
        }
        _ => Response::new(404),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shared::tests::shared;
    use adios_guard_core::logparse::parse_web_login;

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
            b"POST /verify?x=1 HTTP/1.0\r\nX-Adios-IP: 203.0.113.5\r\nContent-Length: 38",
        )
        .unwrap();
        assert_eq!(
            (r.method.as_str(), r.path.as_str(), len),
            ("POST", "/verify", 38)
        );
        assert_eq!(r.header("x-adios-ip"), Some("203.0.113.5"));
        assert!(parse_head(b"GET /x HTTP/1.1\r\nContent-Length: 99999").is_none());
        assert!(parse_head(b"GET /x HTTP/1.1\r\nTransfer-Encoding: chunked").is_none());
        assert!(parse_head(b"GET x HTTP/1.1").is_none());
        assert!(parse_head(b"\xff\xfe").is_none());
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
            ("X-Adios-IP", "203.0.113.5"),
            ("X-Adios-Host", "blog.example"),
            ("X-Adios-Login", "1"),
            ("X-Adios-Proto", "https"),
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
            .any(|(k, v)| *k == "X-Adios-Verdict" && v == "delay"));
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
            ("X-Adios-IP", "203.0.113.5"),
            ("X-Adios-Host", "blog.example"),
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
    fn denied_pages_and_bad_requests() {
        let mut s = shared();
        let mut rnd = || Some([1u8; 16]);
        let h = [
            ("X-Adios-IP", "203.0.113.5"),
            ("X-Adios-Host", "a.example"),
            ("X-Adios-Verdict", "delay"),
            ("X-Adios-Retry", "42"),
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

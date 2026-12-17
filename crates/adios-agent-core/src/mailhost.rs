//! Per-domain mail host settings rendered from every account: which TLS
//! certificate Postfix and Dovecot present for a mail hostname (SNI), and
//! which DKIM selector Rspamd signs with.

use crate::validate::{normalize_domain, validate_rel_clean_path};
use crate::Result;
use std::collections::BTreeMap;

/// One mail domain: its certificate files, if it has TLS, and its DKIM
/// selector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailHost {
    pub domain: String,
    pub cert_file: Option<String>,
    pub key_file: Option<String>,
    pub dkim_selector: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RenderedMailHosts {
    /// `tls_server_sni_maps` source (`postmap -F`): name, key file, chain file.
    pub postfix_sni: String,
    /// Dovecot `local_name` blocks, included from 99-adios.conf.
    pub dovecot_sni: String,
    /// Rspamd `selector_map`: domain and selector, for non-default selectors.
    pub dkim_selectors: String,
    /// Every hosted domain, comma-separated: postsrsd leaves their senders
    /// alone (`SRS_EXCLUDE_DOMAINS`) and rewrites only foreign ones.
    pub srs_exclude: String,
}

const HEADER: &str = "# AdiosPanel: managed by adios-agent\n";

fn safe_path(p: &str) -> bool {
    p.starts_with('/') && validate_rel_clean_path(&p[1..]).is_ok()
}

/// Mail clients connect as `mail.<domain>` or `<domain>`; both get the
/// domain's certificate. Duplicate domains keep the first entry.
pub fn render_mail_hosts(hosts: &[MailHost]) -> Result<RenderedMailHosts> {
    let mut by_domain: BTreeMap<String, &MailHost> = BTreeMap::new();
    for h in hosts {
        let d = normalize_domain(&h.domain)?;
        by_domain.entry(d).or_insert(h);
    }
    let mut out = RenderedMailHosts {
        postfix_sni: HEADER.into(),
        dovecot_sni: HEADER.into(),
        dkim_selectors: HEADER.into(),
        srs_exclude: by_domain.keys().cloned().collect::<Vec<_>>().join(",") + "\n",
    };
    for (d, h) in &by_domain {
        if let (Some(cert), Some(key)) = (&h.cert_file, &h.key_file) {
            if !safe_path(cert) || !safe_path(key) {
                return Err("unsafe certificate path".into());
            }
            for name in [format!("mail.{d}"), d.clone()] {
                out.postfix_sni.push_str(&format!("{name} {key} {cert}\n"));
                out.dovecot_sni.push_str(&format!(
                    "local_name {name} {{\n  ssl_server_cert_file = {cert}\n  ssl_server_key_file = {key}\n}}\n"
                ));
            }
        }
        let sel = crate::mail::validate_dkim_selector(&h.dkim_selector)?;
        if sel != "default" {
            out.dkim_selectors.push_str(&format!("{d} {sel}\n"));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(d: &str, tls: bool, sel: &str) -> MailHost {
        MailHost {
            domain: d.into(),
            cert_file: tls.then(|| format!("/etc/adios/tls/{d}/fullchain.pem")),
            key_file: tls.then(|| format!("/etc/adios/tls/{d}/privkey.pem")),
            dkim_selector: sel.into(),
        }
    }

    #[test]
    fn renders_sni_and_selectors() {
        let r = render_mail_hosts(&[
            host("Shop.Example", true, "s2026"),
            host("plain.example", false, "default"),
            host("shop.example", false, "other"),
        ])
        .unwrap();
        assert_eq!(
            r.postfix_sni,
            "# AdiosPanel: managed by adios-agent\n\
             mail.shop.example /etc/adios/tls/Shop.Example/privkey.pem /etc/adios/tls/Shop.Example/fullchain.pem\n\
             shop.example /etc/adios/tls/Shop.Example/privkey.pem /etc/adios/tls/Shop.Example/fullchain.pem\n"
        );
        assert!(r.dovecot_sni.contains(
            "local_name mail.shop.example {\n  ssl_server_cert_file = /etc/adios/tls/Shop.Example/fullchain.pem\n"
        ));
        assert!(!r.postfix_sni.contains("plain.example"));
        assert_eq!(r.srs_exclude, "plain.example,shop.example\n");
        assert_eq!(
            r.dkim_selectors,
            "# AdiosPanel: managed by adios-agent\nshop.example s2026\n"
        );
        for bad in [
            MailHost {
                cert_file: Some("/etc/adios/tls/../../root/key".into()),
                ..host("x.example", true, "default")
            },
            host("x.example", false, "Bad Selector"),
            host("not a domain", false, "default"),
        ] {
            assert!(render_mail_hosts(&[bad]).is_err());
        }
    }
}

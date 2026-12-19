"use strict";
(function () {
  let csrfToken = "";
  let sessionRole = "";

  const $ = (id) => document.getElementById(id);
  const el = (tag, cls, text) => {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined) node.textContent = text;
    return node;
  };
  const searchAliases = {
    "addon domains": "domains",
    "domain pointers": "domains",
    "parked": "domains",
    "multiphp": "domains",
    "ssl": "domains",
    "zone editor": "dns",
    "spf": "email",
    "dkim": "email",
    "dmarc": "email",
    "email": "email",
    "mailscanner": "email",
    "deliverability": "email",
    "diagnose": "email",
    "quarantine": "email",
    "mail queue": "email",
    "outgoing spam": "email",
    "mailbox": "email",
    "forwarder": "email",
    "tls-rpt": "email",
    "cron": "security",
    "ssh": "security",
    "sftp": "security",
    "firewall": "security",
    "nftables": "security",
    "country blocks": "security",
    "monitoring": "monitoring",
    "usage": "monitoring",
    "cpu": "monitoring",
    "ram": "monitoring",
    "bandwidth": "monitoring",
    "mariadb": "services",
    "postgresql": "services",
    "database": "services",
    "docker": "services",
    "podman": "services",
    "containers": "services",
    "tuning": "services",
    "whmcs": "migrate",
    "cpanel": "migrate",
    "directadmin": "migrate",
    "snapshot": "migrate",
    "2fa": "security",
    "audit": "security",
    "malware": "security",
    "backup": "backups",
    "restore": "backups",
    "cpmove": "backups",
    "brute force": "security",
    "under attack": "security",
    "ddos": "security",
    "ban": "security",
    "waf": "security",
    "modsecurity": "security",
    "snuffleupagus": "security",
    "accounts": "accounts"
  };

  async function api(method, path, body) {
    const opts = { method, credentials: "same-origin", headers: {} };
    if (body !== undefined) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
    if (method !== "GET" && csrfToken) {
      opts.headers["X-CSRF-Token"] = csrfToken;
    }
    const res = await fetch(path, opts);
    const data = await res.json().catch(() => ({ ok: false, error: "Invalid JSON response" }));
    if (!res.ok || !data.ok) {
      const err = new Error(data.error || ("HTTP " + res.status));
      err.data = data;
      throw err;
    }
    return data;
  }

  function showTab(name) {
    document.querySelectorAll(".tab").forEach((b) => {
      b.classList.toggle("active", b.dataset.tab === name);
    });
    document.querySelectorAll(".panel").forEach((p) => {
      p.classList.toggle("hidden", p.id !== "tab-" + name);
    });
    if (name === "domains") {
      loadAcmeSettings();
    } else if (name === "backups") {
      loadUploadSettings();
      loadOffsite();
    } else if (name === "email") {
      refreshEmailHub();
    } else if (name === "monitoring") {
      refreshMonitoring();
    } else if (name === "security") {
      refreshGuard();
      loadUnderAttack();
      loadFirewall();
    } else if (name === "dns") {
      loadDNSSECRollovers();
    }
  }

  function showEmailView(name) {
    document.querySelectorAll(".subtab").forEach((b) => {
      b.classList.toggle("active", b.dataset.emailView === name);
    });
    document.querySelectorAll(".email-subview").forEach((v) => {
      v.classList.toggle("hidden", v.id !== "email-view-" + name);
    });
    if (name === "policy") {
      loadSenders();
      loadSpamFilter();
    }
  }

  function setStatus(text) {
    $("statusBar").textContent = text;
  }

  function bindJsonForm(id, url, buildPayload, okMsg, outId, afterOk) {
    $(id).addEventListener("submit", async (ev) => {
      ev.preventDefault();
      try {
        const res = await api("POST", url, buildPayload(ev.target));
        ev.target.querySelectorAll('input[type="password"]').forEach((el) => {
          el.value = "";
        });
        setStatus(okMsg);
        if (outId) {
          $(outId).textContent = JSON.stringify(res, null, 2);
        }
        if (afterOk) {
          afterOk(res);
        }
      } catch (e) {
        setStatus("Error: " + e.message);
      }
    });
  }

  async function refreshAccounts() {
    try {
      const data = await api("GET", "/api/v1/accounts");
      const list = data.accounts || [];
      if (list.length === 0) {
        $("accountsTable").textContent = "No provisioned accounts yet.";
        return;
      }
      const ul = document.createElement("ul");
      list.forEach((a) => {
        const li = document.createElement("li");
        li.textContent = `${a.account} (${a.domain}) — owner=${a.owner}, plan=${a.plan}, status=${a.suspended ? "suspended" : "active"}, gen=${a.generation}`;
        ul.appendChild(li);
      });
      $("accountsTable").replaceChildren(ul);
      const first = list[0];
      if (first) {
        ["diagAccount", "spamAccount", "policyAccount", "mbAccount", "fwdAccount", "rptAccount", "ftpAccount"].forEach((id) => {
          if ($(id) && !$(id).value) $(id).value = first.account;
        });
        if ($("diagDomain") && !$("diagDomain").value) $("diagDomain").value = first.domain;
        if ($("spamSender") && !$("spamSender").value) $("spamSender").value = "info@" + first.domain;
      }
    } catch (e) {
      $("accountsTable").textContent = e.message;
    }
  }

  function enterSession(info) {
    // The server's PHP for new sites, where it is not the forms' 8.4. The
    // default value survives the forms' reset() after a submit.
    if (info.default_php) {
      document.querySelectorAll("input[name=php_version]").forEach((input) => {
        input.defaultValue = info.default_php;
        input.value = info.default_php;
      });
    }
    csrfToken = info.csrf_token || "";
    sessionRole = info.role || "";
    $("loginView").classList.add("hidden");
    $("navControls").classList.remove("hidden");
    $("roleBadge").textContent = `${info.username} (${info.role})`;
    $("roleBadge").classList.remove("hidden");
    if (sessionRole === "mailbox" || sessionRole === "ftp") {
      // A mailbox's or FTP account's own login sees its own page only.
      $("globalSearch").classList.add("hidden");
      enterSubSession(sessionRole);
      return;
    }
    $("appView").classList.remove("hidden");
    document.querySelectorAll(".admin-only").forEach((n) => n.classList.toggle("hidden", sessionRole !== "admin"));
    document.querySelectorAll(".staff-only").forEach((n) => n.classList.toggle("hidden", sessionRole === "user"));
    if (info.mfa_setup_required) {
      // Admins and resellers can do nothing else until 2FA is on.
      $("mfaNotice").classList.remove("hidden");
      showTab("security");
      return;
    }
    refreshAccounts();
    loadMyAlerts();
  }

  $("loginForm").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    $("loginMsg").textContent = "";
    const fd = new FormData(ev.target);
    try {
      const info = await api("POST", "/api/v1/auth/login", Object.fromEntries(fd));
      enterSession(info);
    } catch (e) {
      $("loginMsg").textContent = e.message;
    }
  });

  $("logoutBtn").addEventListener("click", async () => {
    await api("POST", "/api/v1/auth/logout", {});
    location.reload();
  });

  $("themeToggle").addEventListener("click", () => {
    document.body.classList.toggle("dark");
  });

  $("globalSearch").addEventListener("input", (ev) => {
    const q = ev.target.value.trim().toLowerCase();
    for (const [alias, tab] of Object.entries(searchAliases)) {
      if (q && alias.includes(q)) {
        showTab(tab);
        break;
      }
    }
  });

  document.querySelectorAll(".tab").forEach((btn) => {
    btn.addEventListener("click", () => showTab(btn.dataset.tab));
  });

  $("createAcctForm").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    try {
      await api("POST", "/api/v1/accounts", Object.fromEntries(new FormData(ev.target)));
      setStatus("Account created cleanly.");
      ev.target.reset();
      refreshAccounts();
    } catch (e) {
      setStatus("Error: " + e.message);
    }
  });

  $("addDomainForm").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const payload = { action: "add", ...Object.fromEntries(new FormData(ev.target)) };
    try {
      await api("POST", "/api/v1/domains", payload);
      setStatus("Domain added cleanly.");
    } catch (e) {
      setStatus("Error: " + e.message);
    }
  });

  $("dnsForm").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const fd = Object.fromEntries(new FormData(ev.target));
    const payload = { account: fd.account, domain: fd.domain, zone_text: fd.zone_text };
    if (fd.new_ipv4) {
      payload.ip_rewrite = { new_ipv4: fd.new_ipv4, ensure_service_subdomains: true };
    }
    try {
      await api("POST", "/api/v1/dns", payload);
      setStatus("DNS zone validated and applied.");
    } catch (e) {
      setStatus("Error: " + e.message);
    }
  });

  // ---------- DNSSEC ----------
  const dnssecTarget = () => {
    const f = $("dnssecForm");
    return { account: f.elements.account.value.trim(), domain: f.elements.domain.value.trim() };
  };
  const unixDate = (secs) => (secs ? new Date(secs * 1000).toLocaleDateString() : "");
  const registrarText = {
    published: "The registrar publishes a matching DS record.",
    missing: "The registrar has no DS record yet: give it one of those above.",
    mismatch: "The registrar's DS record does not match: validating resolvers cannot reach the domain.",
    none: "",
    unknown: "Whether the registrar has the DS record is not known right now."
  };
  function rolloverText(ro) {
    if (ro.kind === "ksk") {
      if (ro.phase === "active") {
        return ro.new_ds_published
          ? "A new KSK signs beside the old one; the registrar has its DS record, and the old key retires two days after it showed."
          : "A new KSK signs beside the old one. Add its DS record at the registrar; the old one may stay.";
      }
      if (ro.phase === "retired") return "The old KSK stopped signing and leaves the zone soon.";
      return "A new KSK is being published; it signs within a few hours.";
    }
    if (ro.kind === "zsk") return "The ZSK is being replaced; nothing to do at the registrar.";
    if (ro.ksk_wanted) return "A KSK rollover starts within a few minutes.";
    if (!ro.auto) return "Automatic ZSK rollovers are off on this server.";
    return "The ZSK is replaced every " + ro.zsk_days + " days, next around " + unixDate(ro.zsk_due) + ".";
  }
  function renderDNSSEC(res) {
    const view = $("dnssecView");
    if (!res.enabled) {
      view.replaceChildren(el("p", "", "DNSSEC is off for this domain."), el("p", "", registrarText[res.registrar.status] || ""));
      return;
    }
    const parts = [el("p", "", "Signed. The DS records for the registrar:")];
    res.ds.forEach((d) => parts.push(el("code", "", d), el("br")));
    parts.push(el("p", "", registrarText[res.registrar.status] || ""));
    const ro = res.rollover;
    if (ro) {
      parts.push(el("p", "", rolloverText(ro)));
      if ((ro.new_ds || []).length && !ro.new_ds_published) {
        parts.push(el("p", "", "The new DS record:"));
        ro.new_ds.forEach((d) => parts.push(el("code", "", d), el("br")));
      }
      if (ro.last_error) parts.push(el("p", "", "Last problem: " + ro.last_error));
      else if (ro.failing) parts.push(el("p", "", "The last step did not go through; the panel tries again."));
    }
    view.replaceChildren(...parts);
  }
  async function loadDNSSEC() {
    const t = dnssecTarget();
    if (!t.account || !t.domain) return;
    try {
      renderDNSSEC(await api("GET", "/api/v1/dns/dnssec?account=" + encodeURIComponent(t.account) + "&domain=" + encodeURIComponent(t.domain)));
    } catch (e) {
      setStatus("DNSSEC: " + e.message);
    }
  }
  $("dnssecForm").addEventListener("submit", (ev) => {
    ev.preventDefault();
    loadDNSSEC();
  });
  [["dnssecOnBtn", true], ["dnssecOffBtn", false]].forEach(([id, enabled]) => {
    $(id).addEventListener("click", async () => {
      const t = dnssecTarget();
      if (!enabled && !confirm("Stop signing " + t.domain + "? Remove its DS record at the registrar first, or validating resolvers cannot reach it.")) return;
      try {
        await api("POST", "/api/v1/dns/dnssec", { ...t, enabled });
        setStatus(enabled ? "DNSSEC is on for " + t.domain + "." : "DNSSEC is off for " + t.domain + ".");
        loadDNSSEC();
      } catch (e) {
        setStatus("DNSSEC: " + e.message);
      }
    });
  });
  $("dnssecKskBtn").addEventListener("click", async () => {
    const t = dnssecTarget();
    if (!confirm("Replace the KSK of " + t.domain + "? You will need to give the registrar a new DS record; until then both keys sign.")) return;
    try {
      const res = await api("POST", "/api/v1/dns/dnssec/ksk", t);
      setStatus(res.queued ? "The KSK rollover starts after the one under way." : "The KSK rollover starts within a few minutes.");
      loadDNSSEC();
    } catch (e) {
      setStatus("DNSSEC: " + e.message);
    }
  });
  function renderRollovers(res) {
    const f = $("dnssecRolloverForm");
    f.elements.enabled.checked = res.settings.enabled;
    f.elements.zsk_days.value = res.settings.zsk_days;
    const rows = (res.zones || []).map((z) => {
      const state = z.kind ? z.kind.toUpperCase() + " rollover, " + z.phase : (z.ksk_wanted ? "KSK rollover asked for" : "idle");
      return el("li", "", z.domain + " (" + z.account + "): " + state + (z.last_error ? " \u2022 " + z.last_error : ""));
    });
    $("dnssecRollovers").replaceChildren(rows.length ? el("ul") : el("span", "", "No signed zones."));
    if (rows.length) $("dnssecRollovers").firstChild.replaceChildren(...rows);
  }
  async function loadDNSSECRollovers() {
    if (sessionRole !== "admin") return;
    try {
      renderRollovers(await api("GET", "/api/v1/dns/dnssec/rollover"));
    } catch (e) {
      setStatus("DNSSEC rollovers: " + e.message);
    }
  }
  $("dnssecRolloverForm").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const f = ev.target;
    try {
      renderRollovers(await api("POST", "/api/v1/dns/dnssec/rollover", { enabled: f.elements.enabled.checked, zsk_days: Number(f.elements.zsk_days.value) }));
      setStatus("Rollover settings saved.");
    } catch (e) {
      setStatus("DNSSEC rollovers: " + e.message);
    }
  });

  bindJsonForm(
    "dbProvForm",
    "/api/v1/services",
    (form) => {
      const fd = Object.fromEntries(new FormData(form));
      return {
        kind: "db-provision",
        account: fd.account,
        engine: fd.engine,
        db_name: fd.db_name,
        db_user: fd.db_user,
        host: fd.host,
        secret: fd.secret
      };
    },
    "Database provisioned safely.",
    "servicesOut"
  );

  bindJsonForm(
    "dbLockForm",
    "/api/v1/services",
    (form) => ({
      kind: "db-lock",
      account: form.elements.account.value,
      read_only: form.elements.read_only.checked
    }),
    "Database write-lock policy updated.",
    "servicesOut"
  );

  bindJsonForm(
    "containerForm",
    "/api/v1/services",
    (form) => {
      const fd = Object.fromEntries(new FormData(form));
      return {
        kind: "containers",
        account: fd.account,
        containers: [
          {
            Name: fd.name,
            Image: fd.image,
            MemoryMaxMiB: Number(fd.memory_max_mib),
            CPUQuotaPercent: Number(fd.cpu_quota_percent),
            PidsLimit: Number(fd.pids_limit),
            StorageMiB: Number(fd.storage_mib)
          }
        ]
      };
    },
    "Rootless container workload applied.",
    "servicesOut"
  );

  bindJsonForm(
    "tuningForm",
    "/api/v1/tuning",
    (form) => {
      const fd = Object.fromEntries(new FormData(form));
      return {
        profile: {
          cpu_cores: Number(fd.cpu_cores),
          total_ram_mib: Number(fd.total_ram_mib),
          disk_kind: fd.disk_kind,
          active_accounts: Number(fd.active_accounts),
          host_databases: true,
          enable_clamav: false
        },
        apply_databases: form.elements.apply_databases.checked,
        apply_sysctl: form.elements.apply_sysctl.checked
      };
    },
    "Host hardware auto-tuning applied.",
    "servicesOut"
  );

  $("snapshotForm").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const fd = Object.fromEntries(new FormData(ev.target));
    try {
      await api("POST", "/api/v1/snapshots", {
        snapshot_id: fd.snapshot_id,
        account: fd.account || "",
        reason: fd.reason,
        include_databases: true,
        include_dns: true
      });
      setStatus("Pre-migration snapshot created safely.");
    } catch (e) {
      setStatus("Error: " + e.message);
    }
  });

  $("whmcsForm").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    try {
      const res = await api("POST", "/api/v1/whmcs/connect", Object.fromEntries(new FormData(ev.target)));
      setStatus("WHMCS paired: " + JSON.stringify(res.result));
    } catch (e) {
      setStatus("Error: " + e.message);
    }
  });

  $("setupTotpBtn").addEventListener("click", async () => {
    try {
      const res = await api("POST", "/api/v1/auth/totp/setup", {});
      $("totpUriOut").textContent = res.otpauth_uri;
    } catch (e) {
      setStatus("Error: " + e.message);
    }
  });

  $("enableTotpForm").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    try {
      await api("POST", "/api/v1/auth/totp/enable", Object.fromEntries(new FormData(ev.target)));
      setStatus("TOTP 2FA enabled.");
      if (!$("mfaNotice").classList.contains("hidden")) {
        $("mfaNotice").classList.add("hidden");
        refreshAccounts();
        refreshGuard();
      }
    } catch (e) {
      setStatus("Error: " + e.message);
    }
  });

  // --- Login protection, malware scan, PHP protection and WAF ---

  const fmtTime = (secs) => (secs ? new Date(secs * 1000).toLocaleString() : "");

  // Builds a table from rows of cell values; strings become text nodes.
  function table(headers, rows) {
    const t = el("table", "sec-table");
    const head = el("tr");
    headers.forEach((h) => head.appendChild(el("th", "", h)));
    t.appendChild(head);
    rows.forEach((cells) => {
      const tr = el("tr");
      cells.forEach((c) => {
        const td = el("td");
        if (c instanceof Node) td.appendChild(c); else td.textContent = c === undefined || c === null ? "" : String(c);
        tr.appendChild(td);
      });
      t.appendChild(tr);
    });
    return t;
  }

  function button(label, onClick, cls) {
    const b = el("button", cls || "secondary", label);
    b.type = "button";
    b.addEventListener("click", onClick);
    return b;
  }

  function describeStep(d) {
    if (!d || !d.step) return "";
    const s = d.step;
    const mins = Math.round((s.secs || 0) / 60);
    return s.step === "ban" ? `blocked ${mins} min` : s.step === "challenge" ? `browser check ${mins} min` : `slowed ${mins} min`;
  }

  async function refreshMyIp() {
    try {
      const res = await api("GET", "/api/v1/security/my-ip");
      const d = res.decision;
      $("myIpOut").textContent = d
        ? `Your address ${res.ip} is ${describeStep(d)} (${d.reason}, ${d.family}) until ${fmtTime(d.until)}.`
        : `Your address ${res.ip} is not blocked.`;
      $("liftMyIpBtn").classList.toggle("hidden", !d);
    } catch (e) {
      $("myIpOut").textContent = e.message;
      $("liftMyIpBtn").classList.add("hidden");
    }
  }

  function incidentDetails(i) {
    if (i.kind === "auth") return `${i.reason} ${describeStep({ step: i.response })}`;
    if (i.kind === "waf") return `${i.blocked ? "blocked" : "logged"} ${i.method} ${i.path}`;
    return `${i.action}: ${i.message}`;
  }

  function fill(id, node) {
    const box = $(id);
    box.textContent = "";
    box.appendChild(node);
  }

  async function refreshGuard() {
    refreshMyIp();
    $("guardAdmin").classList.toggle("hidden", sessionRole !== "admin");
    $("guardMine").classList.toggle("hidden", sessionRole === "admin");
    if (sessionRole !== "admin") {
      refreshOwnGuard();
      return;
    }
    try {
      const o = await api("GET", "/api/v1/security/overview");
      const st = (o.status && o.status.stats) || {};
      $("guardStatusOut").textContent = `Bans so far: ${st.bans || 0} · challenges: ${st.challenges || 0} · tracked sources: ${o.status.tracked || 0}`;
      const rows = (o.active || []).map((a) => [
        a.source,
        describeStep(a.decision),
        a.decision.reason,
        a.decision.family,
        fmtTime(a.decision.until),
        button("Lift", async () => {
          try {
            await api("POST", "/api/v1/security/lift", { ip: a.source.replace(/\/64$/, "") });
            setStatus(`Lifted ${a.source}.`);
            refreshGuard();
          } catch (e) {
            setStatus("Error: " + e.message);
          }
        }),
      ]);
      const box = $("guardActiveTable");
      box.textContent = "";
      box.appendChild(rows.length ? table(["Source", "Response", "Reason", "Service", "Until", ""], rows) : el("span", "msg", "Nothing is blocked."));
      const inc = await api("GET", "/api/v1/security/incidents?limit=50");
      const irows = (inc.incidents || []).slice().reverse().map((i) => [
        fmtTime(i.at),
        i.kind,
        i.source || i.client_ip || i.account || "",
        i.target || i.host || "",
        incidentDetails(i),
      ]);
      const ibox = $("guardIncidents");
      ibox.textContent = "";
      ibox.appendChild(irows.length ? table(["Time", "Kind", "Source", "Target", "Details"], irows) : el("span", "msg", "No events yet."));
    } catch (e) {
      $("guardStatusOut").textContent = e.message;
    }
  }

  // Resellers and users: blocks, attacks and events aimed at their own
  // accounts. Only an admin can lift a block on another address.
  async function refreshOwnGuard() {
    $("guardMineOut").textContent = "";
    try {
      const o = await api("GET", "/api/v1/security/overview");
      const rows = (o.active || []).map((a) => [
        a.account, a.source, describeStep(a.decision), a.decision.reason, a.decision.family, fmtTime(a.decision.until),
      ]);
      fill("guardMineActive", rows.length ? table(["Account", "Source", "Response", "Reason", "Service", "Until"], rows)
        : el("span", "msg", "No address is blocked for attacking your accounts."));
      const arows = (o.attacked || []).map((a) => [a.account, a.target, a.family, fmtTime(a.until)]);
      fill("guardMineAttacked", arows.length ? table(["Account", "Login or site", "Service", "Until"], arows)
        : el("span", "msg", "None of your accounts is under attack from many addresses."));
      const inc = await api("GET", "/api/v1/security/incidents?limit=50");
      const irows = (inc.incidents || []).slice().reverse().map((i) => [
        fmtTime(i.at),
        i.account,
        i.kind,
        i.source || i.client_ip || "",
        i.target || i.host || "",
        incidentDetails(i),
      ]);
      fill("guardMineIncidents", irows.length ? table(["Time", "Account", "Kind", "Source", "Target", "Details"], irows)
        : el("span", "msg", "No recent events for your accounts."));
    } catch (e) {
      $("guardMineOut").textContent = e.message;
    }
  }

  $("guardRefreshBtn").addEventListener("click", refreshGuard);
  $("guardMineRefreshBtn").addEventListener("click", refreshGuard);

  // Under-attack mode: a switch and the paths that skip the browser check
  // for each site the login manages; admins also switch every site.
  let uaAllOn = false;

  function uaRow(s, guardDown) {
    const on = el("input");
    on.type = "checkbox";
    on.checked = !!s.on;
    // Without the guard a site can only go out of the mode.
    on.disabled = guardDown && !s.on;
    on.setAttribute("aria-label", "Under-attack mode for " + s.domain);
    const paths = el("input");
    paths.value = (s.exempt_paths || []).join(", ");
    paths.placeholder = "e.g. /api, /webhooks/stripe";
    paths.setAttribute("aria-label", "Paths of " + s.domain + " that skip the check");
    const save = button("Save", async () => {
      const exempt = paths.value.split(/[\s,]+/).filter(Boolean);
      if (on.checked && !s.on && !confirm("Every visitor of " + s.domain + " will have to pass the browser check; visitors without JavaScript, feed readers, apps and other servers will not get through, except on the paths listed. Turn it on?")) {
        return;
      }
      try {
        await api("POST", "/api/v1/web/under-attack", { account: s.account, domain: s.domain, on: on.checked, exempt_paths: exempt });
        setStatus(on.checked ? s.domain + " is in under-attack mode." : s.domain + " is out of under-attack mode.");
        loadUnderAttack();
      } catch (e) {
        // The edits stay, to be fixed.
        setStatus("Under-attack mode: " + e.message);
      }
    });
    return [s.domain, s.account, on, paths, save];
  }

  async function loadUnderAttack() {
    let res;
    try {
      res = await api("GET", "/api/v1/web/under-attack");
    } catch (e) {
      // A plan without web settings, or a login without sites.
      $("uaCard").classList.add("hidden");
      return;
    }
    $("uaCard").classList.remove("hidden");
    uaAllOn = !!res.all_sites;
    const down = res.guard !== "ok";
    $("uaGuardDown").classList.toggle("hidden", !down);
    $("uaGuardDown").textContent = res.guard === "off"
      ? "This panel does not use the security guard, so under-attack mode cannot be turned on."
      : "The security guard does not answer: sites in under-attack mode show every visitor \"temporarily unavailable\" until it does, and the mode cannot be turned on meanwhile.";
    $("uaAllText").textContent = uaAllOn
      ? "Every site of this server is in under-attack mode."
      : "Under-attack mode for every site of this server at once, each with its own paths:";
    $("uaAllBtn").textContent = uaAllOn ? "Turn off for every site" : "Turn on for every site";
    $("uaAllBtn").disabled = down && !uaAllOn;
    $("uaStatusOut").textContent = uaAllOn
      ? "The server's switch puts every site in the mode; a site's own switch counts again once it is off."
      : "";
    const sites = res.sites || [];
    fill("uaSites", sites.length
      ? table(["Site", "Account", "On", "Paths that skip the check (up to " + res.max_exempt_paths + ")", ""], sites.map((s) => uaRow(s, down)))
      : el("span", "msg", "No sites yet."));
  }

  $("uaRefreshBtn").addEventListener("click", loadUnderAttack);

  $("uaAllBtn").addEventListener("click", async () => {
    const on = !uaAllOn;
    if (on && !confirm("Every visitor of every site on this server will have to pass the browser check; visitors without JavaScript, feed readers and other servers will not get through, except on each site's own paths. Turn it on?")) {
      return;
    }
    try {
      const res = await api("POST", "/api/v1/web/under-attack/all", { on });
      let msg = on ? "Every site is in under-attack mode." : "Under-attack mode for every site is off; sites switched on one by one stay on.";
      if (res.failed && res.failed.length) msg += " Not changed (their plan is missing): " + res.failed.join(", ") + ".";
      setStatus(msg);
    } catch (e) {
      setStatus("Under-attack mode: " + e.message);
    }
    loadUnderAttack();
  });

  $("liftMyIpBtn").addEventListener("click", async () => {
    try {
      await api("POST", "/api/v1/security/lift", {});
      setStatus("The block on your address was lifted.");
      refreshMyIp();
    } catch (e) {
      setStatus("Error: " + e.message);
    }
  });

  $("guardBanForm").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    try {
      await api("POST", "/api/v1/security/ban", {
        ip: fd.get("ip").trim(),
        secs: Number(fd.get("minutes")) * 60,
        all_ports: fd.get("all_ports") === "on",
      });
      setStatus("Address blocked.");
      ev.target.reset();
      refreshGuard();
    } catch (e) {
      setStatus("Error: " + e.message);
    }
  });

  async function fileAction(account, action, path) {
    try {
      const res = await api("POST", "/api/v1/security/malware/action", { account, action, path });
      const r = res.result || {};
      setStatus(r.action === "none" ? r.reason : `${path}: ${r.action}${r.quarantine_id ? " (quarantine ID " + r.quarantine_id + ")" : ""}`);
    } catch (e) {
      setStatus("Error: " + e.message);
    }
  }

  $("malwareScanForm").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const account = new FormData(ev.target).get("account").trim();
    const out = $("malwareOut");
    out.textContent = "Scanning…";
    try {
      const res = await api("POST", "/api/v1/security/malware/scan", { account });
      const r = res.report || {};
      out.textContent = "";
      out.appendChild(el("p", "msg", `Scanned ${r.files_scanned || 0} files in ${r.elapsed_ms || 0} ms${r.truncated ? " (stopped early: " + r.truncated + ")" : ""}.`));
      const rows = (r.flagged || []).map((f) => [
        f.path,
        f.verdict,
        f.score,
        (f.findings || []).concat(f.signals || []).join(", "),
        f.suggested === "review" ? "review by hand" : button(f.suggested === "clean" ? "Clean" : "Quarantine", () => fileAction(account, f.suggested, f.path)),
      ]);
      out.appendChild(rows.length ? table(["File", "Verdict", "Score", "Evidence", "Action"], rows) : el("span", "msg", "No malware found."));
    } catch (e) {
      out.textContent = e.message;
    }
  });

  $("malwareRestoreForm").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    try {
      const res = await api("POST", "/api/v1/security/malware/action", {
        account: fd.get("account").trim(),
        action: "restore",
        quarantine_id: fd.get("quarantine_id").trim(),
      });
      setStatus(`Restored ${res.result && res.result.path}.`);
    } catch (e) {
      setStatus("Error: " + e.message);
    }
  });

  const splitList = (v) => (v || "").split(",").map((x) => x.trim()).filter(Boolean);

  bindJsonForm("phpGuardForm", "/api/v1/security/php-guard", (f) => {
    const fd = new FormData(f);
    return {
      account: fd.get("account").trim(),
      policy: { Mode: fd.get("Mode"), Profile: fd.get("Profile"), AllowFunctions: splitList(fd.get("AllowFunctions")) },
    };
  }, "PHP protection applied.");

  $("wafForm").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    const spec = { DefaultMode: fd.get("DefaultMode"), CrsDir: fd.get("CrsDir").trim(), CrsVersion: fd.get("CrsVersion").trim() };
    const domains = (fd.get("Domains") || "").trim();
    try {
      if (domains) spec.Domains = JSON.parse(domains);
      await api("POST", "/api/v1/security/waf", { spec });
      setStatus("WAF settings applied.");
    } catch (e) {
      setStatus("Error: " + e.message);
    }
  });

  // --- Account backups ---

  let backupPoll = null;
  const fmtBytes = (n) => (n ? (n >= 1 << 30 ? (n / (1 << 30)).toFixed(1) + " GiB" : n >= 1 << 20 ? (n / (1 << 20)).toFixed(1) + " MiB" : Math.max(1, Math.round(n / 1024)) + " KiB") : "");
  const jobState = (j) => (j ? j.state + (j.error ? ": " + j.error : "") : "");
  const problems = (n) => (n === 1 ? "1 problem" : `${n} problems`);

  // What the backup's check found. Only a check made for this account since
  // the backup was made counts for a restore.
  function checkState(b) {
    const j = b.inspect;
    if (!j || j.state !== "done") return jobState(j);
    if (b.restore_refused && b.restore_refused.code === "check-needed") return "done, out of date";
    const n = j.check ? j.check.hold_count : 0;
    return n ? `done: ${problems(n)}` : "done";
  }

  function showRefusal(id, holds, count) {
    const box = $("backupPlan");
    box.textContent = "";
    box.appendChild(el("h3", "", `Backup ${id} was not restored: its check found ${problems(count)}`));
    const list = el("ul");
    holds.forEach((h) => list.appendChild(el("li", "", h)));
    if (count > holds.length) list.appendChild(el("li", "", `and ${count - holds.length} more`));
    box.appendChild(list);
  }

  // A backup is restored only after a check that found no problems. Restore
  // starts the check when there is none, or when it is out of date.
  async function restoreBackup(account, b) {
    const why = b.restore_refused || {};
    if (why.code === "check-needed") {
      return backupAction("/api/v1/backups/restore", { account, backup_id: b.id, mode: "inspect" }, "A backup is checked before it is restored. Checking it now: press Restore again when the check is done.", account);
    }
    if (why.code === "check-running") return setStatus("The backup is still being checked. Press Restore again when the check is done.");
    if (why.code === "held") {
      const c = (b.inspect && b.inspect.check) || {};
      setStatus("Restore refused. Nothing was changed.");
      return showRefusal(b.id, c.holds || [], c.hold_count || 0);
    }
    if (why.code) return setStatus("Restore refused: " + why.message);
    if (!confirm(`Restore backup ${b.id} into ${account}? Files with the same names are replaced.`)) return;
    try {
      await api("POST", "/api/v1/backups/restore", { account, backup_id: b.id, mode: "unpack" });
      setStatus("Restoring…");
    } catch (e) {
      setStatus("Error: " + e.message);
      if (e.data && e.data.code === "held") showRefusal(b.id, e.data.holds || [], e.data.hold_count || 0);
    }
    refreshBackups(account);
  }

  async function backupAction(path, body, msg, account) {
    try {
      await api("POST", path, body);
      setStatus(msg);
      refreshBackups(account);
    } catch (e) {
      setStatus("Error: " + e.message);
    }
  }

  async function showPlan(account, id) {
    const box = $("backupPlan");
    box.textContent = "Reading the backup…";
    try {
      const res = await api("GET", `/api/v1/backups/plan?account=${encodeURIComponent(account)}&backup_id=${encodeURIComponent(id)}`);
      const r = res.report;
      box.textContent = "";
      box.appendChild(el("h3", "", `What backup ${id} holds (${res.source_format} format)`));
      box.appendChild(table(["Item", "Count or detail"], [
        ["Domains", (r.domains || []).map((d) => `${d.domain} (${d.kind})`).join(", ")],
        ["Mailboxes", r.mailboxes_preserved],
        ["Forwarders", r.forwarders_count],
        ["Databases", (r.databases || []).map((d) => d.db_name).join(", ")],
        ["DNS zones", (r.dns_zones || []).join(", ")],
        ["SSL certificates", r.tls_certs_count],
        ["Cron jobs", r.cron_jobs_count],
        ["Needs attention", (r.holds || []).concat(r.warnings || []).join(" · ") || "nothing"],
      ]));
    } catch (e) {
      box.textContent = e.message;
    }
  }

  async function refreshBackups(account) {
    if (!account) return;
    const box = $("backupList");
    try {
      const res = await api("GET", "/api/v1/backups?account=" + encodeURIComponent(account));
      const list = res.backups || [];
      let busy = false;
      const rows = list.map((b) => {
        const jobs = [b.status, b.inspect, b.restore];
        if (jobs.some((j) => j && (j.state === "queued" || j.state === "running"))) busy = true;
        const actions = el("span");
        const ready = b.file && (!b.status || b.status.state === "done");
        if (ready) {
          actions.appendChild(button("Check", () => backupAction("/api/v1/backups/restore", { account, backup_id: b.id, mode: "inspect" }, "Checking the backup…", account)));
          if (b.inspect && b.inspect.state === "done") actions.appendChild(button("What's inside", () => showPlan(account, b.id)));
          actions.appendChild(button("Restore", () => restoreBackup(account, b)));
        }
        actions.appendChild(button("Delete", () => {
          if (confirm(`Delete backup ${b.id}?`)) backupAction("/api/v1/backups/delete", { account, backup_id: b.id }, "Backup deleted.", account);
        }));
        return [b.id, b.file || "", fmtBytes(b.bytes), jobState(b.status), checkState(b), jobState(b.restore), actions];
      });
      box.textContent = "";
      box.appendChild(rows.length ? table(["Backup", "File", "Size", "Backup job", "Check", "Restore", ""], rows) : el("span", "msg", "No backups yet."));
      refreshUploads(account);
      clearTimeout(backupPoll);
      if (busy) backupPoll = setTimeout(() => refreshBackups(account), 5000);
    } catch (e) {
      box.textContent = e.message;
    }
  }

  $("backupForm").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    const account = fd.get("account").trim();
    await backupAction("/api/v1/backups", { account, format: fd.get("format") }, "Backup started. It runs in the background.", account);
  });

  $("backupListBtn").addEventListener("click", () => {
    refreshBackups(new FormData($("backupForm")).get("account").trim());
  });

  // --- Backup uploads, in chunks that survive a dropped connection ---

  async function loadUploadSettings() {
    try {
      const res = await api("GET", "/api/v1/backups/upload-settings");
      $("uploadRow").classList.toggle("hidden", !res.may_upload);
      if (sessionRole === "admin") {
        const f = $("uploadSettingsForm").elements;
        f.users_may_upload.checked = res.settings.users_may_upload;
        f.user_max_gib.value = res.settings.user_max_gib;
        f.max_gib.value = res.settings.max_gib;
      }
    } catch (e) {
      setStatus("Uploads: " + e.message);
    }
  }

  $("uploadSettingsForm").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const f = ev.target.elements;
    try {
      await api("POST", "/api/v1/backups/upload-settings", {
        users_may_upload: f.users_may_upload.checked,
        user_max_gib: Number(f.user_max_gib.value) || 0,
        max_gib: Number(f.max_gib.value) || 0,
      });
      setStatus("Upload settings saved.");
    } catch (e) {
      setStatus("Uploads: " + e.message);
    }
  });

  async function refreshUploads(account) {
    const box = $("uploadList");
    try {
      const res = await api("GET", "/api/v1/backups/uploads?account=" + encodeURIComponent(account));
      const rows = (res.uploads || []).map((u) => [
        u.name,
        `${fmtBytes(u.received) || "0 KiB"} of ${fmtBytes(u.size)}`,
        "choose the same file and press Upload to continue",
        button("Cancel", async () => {
          try {
            await api("DELETE", "/api/v1/backups/uploads/" + u.id);
            refreshUploads(account);
          } catch (e) {
            setStatus("Uploads: " + e.message);
          }
        }),
      ]);
      box.replaceChildren(...(rows.length ? [el("h4", "", "Unfinished uploads"), table(["File", "Received", "", ""], rows)] : []));
    } catch (e) {
      box.textContent = "";
    }
  }

  async function uploadBackup() {
    const account = backupAccount();
    const file = $("uploadFile").files[0];
    if (!account || !file) return setStatus("Enter the account and choose a backup file first.");
    const bar = $("uploadProgress");
    const msg = $("uploadMsg");
    const show = (done) => {
      bar.classList.remove("hidden");
      bar.value = Math.floor((done / file.size) * 100);
      msg.textContent = `${fmtBytes(done) || "0 KiB"} of ${fmtBytes(file.size)}`;
    };
    $("uploadBtn").disabled = true;
    try {
      const up = await api("POST", "/api/v1/backups/uploads", { account, name: file.name, size: file.size });
      let offset = up.received;
      let failures = 0;
      show(offset);
      while (offset < file.size) {
        const end = Math.min(offset + up.chunk_size, file.size);
        let res = null;
        let data = {};
        try {
          res = await fetch(`/api/v1/backups/uploads/${up.id}?offset=${offset}`, {
            method: "PUT",
            credentials: "same-origin",
            headers: { "X-CSRF-Token": csrfToken, "Content-Type": "application/octet-stream" },
            body: file.slice(offset, end),
          });
          data = await res.json().catch(() => ({}));
        } catch (e) {
          res = null;
        }
        if (res && res.ok) {
          offset = data.received;
          failures = 0;
          show(offset);
          continue;
        }
        if (res && [403, 404, 413].includes(res.status)) throw new Error(data.error || "HTTP " + res.status);
        // The server says how much it has; continue from there.
        if (typeof data.received === "number") offset = data.received;
        if (++failures > 5) throw new Error("the connection keeps failing. Choose the same file later to continue where it stopped");
        msg.textContent = "Connection problem, trying again…";
        await new Promise((r) => setTimeout(r, 2000 * failures));
      }
      msg.textContent = "Handing the backup to the server…";
      await api("POST", `/api/v1/backups/uploads/${up.id}/finish`, {});
      setStatus("Backup uploaded. Check it, then restore it.");
      msg.textContent = "";
      bar.classList.add("hidden");
      $("uploadFile").value = "";
      refreshBackups(account);
    } catch (e) {
      setStatus("Upload: " + e.message);
      refreshUploads(account);
    } finally {
      $("uploadBtn").disabled = false;
    }
  }
  $("uploadBtn").addEventListener("click", uploadBackup);

  // --- Off-server copies (nightly, restic) ---

  const backupAccount = () => new FormData($("backupForm")).get("account").trim();
  const when = (unix) => (unix ? new Date(unix * 1000).toLocaleString() : "");

  async function refreshOffsite() {
    const account = backupAccount();
    if (!account) return setStatus("Enter the account first.");
    const box = $("offsiteList");
    box.textContent = "Asking the backup target…";
    try {
      const res = await api("GET", "/api/v1/backups/offsite/snapshots?account=" + encodeURIComponent(account));
      const last = res.last;
      $("offsiteLast").textContent = last
        ? `Last night: ${last.state === "done" ? "backed up" : "failed"} at ${when(last.finished)}${last.error ? " (" + last.error + ")" : ""}`
        : "";
      if (!res.configured) {
        box.replaceChildren(el("span", "msg", "Off-server backups are not set up on this server."));
        return;
      }
      if (res.unavailable) {
        box.replaceChildren(el("span", "msg", "Off-server copies are unavailable on this server: " + res.unavailable));
        return;
      }
      const rows = (res.snapshots || []).map((s) => [
        new Date(s.time).toLocaleString(),
        fmtBytes(s.bytes),
        button("Bring back to this server", () =>
          backupAction("/api/v1/backups/offsite/fetch", { account, snapshot_id: s.short_id || s.id },
            "Copying the backup to this server. It appears in the list above.", account)),
      ]);
      box.replaceChildren(rows.length ? table(["Backup from", "Size", ""], rows) : el("span", "msg", "No off-server copies yet."));
    } catch (e) {
      box.textContent = e.message;
    }
  }
  $("offsiteListBtn").addEventListener("click", refreshOffsite);

  function showOffsiteKind() {
    const kind = $("offsiteForm").elements.kind.value;
    document.querySelectorAll(".offsite-kind").forEach((d) => d.classList.toggle("hidden", d.dataset.kind !== kind));
  }
  $("offsiteForm").elements.kind.addEventListener("change", showOffsiteKind);

  function describeRun(run) {
    if (!run || !run.started) return "No nightly backup has run yet.";
    const failed = (run.results || []).filter((r) => r.state !== "done");
    const server = run.server ? (run.server.state === "done" ? "backed up" : run.server.state + (run.server.error ? " (" + run.server.error + ")" : "")) : "not included";
    let text = `Last run ${when(run.started)}: ${run.accounts - run.failed} of ${run.accounts} accounts backed up; server settings: ${server}; old backups: ${run.retention}; check: ${run.check}.`;
    if (failed.length) text += " Failed: " + failed.map((r) => `${r.account} (${r.error})`).join("; ");
    return text;
  }

  let offsiteServer = "";
  async function loadOffsite() {
    if (sessionRole !== "admin") return;
    try {
      const res = await api("GET", "/api/v1/backups/offsite");
      const f = $("offsiteForm").elements;
      const st = res.settings;
      f.enabled.checked = st.enabled;
      f.kind.value = st.kind || "";
      f.endpoint.value = st.endpoint || "";
      f.bucket.value = st.bucket || "";
      f.region.value = st.region || "";
      f.access_key.value = st.access_key || "";
      f.secret_key.value = "";
      f.secret_key.placeholder = st.secret_key_set ? "Secret access key: saved (type to replace)" : "Secret access key";
      f.host.value = st.host || "";
      f.port.value = st.port || "";
      f.user.value = st.user || "";
      f.s3path.value = st.kind === "s3" ? st.path : "";
      f.sftppath.value = st.kind === "sftp" ? st.path : "";
      f.localpath.value = st.kind === "local" ? st.path : "";
      f.time.value = st.time || "02:30";
      f.cpu_percent.value = st.cpu_percent || 50;
      f.keep_daily.value = st.keep_daily || 7;
      f.keep_weekly.value = st.keep_weekly;
      f.keep_monthly.value = st.keep_monthly;
      f.password.value = "";
      f.password.placeholder = st.password_set ? "Repository password: saved (type to replace)" : "Repository password (leave empty to make one)";
      f.server_name.value = st.server_name || "";
      const status = res.status || {};
      // Without a usable restic: why, and nothing to turn on or run. Backups
      // that are on can still be turned off.
      const why = status.unavailable || "";
      $("offsiteUnavailable").textContent = why && why + (st.enabled
        ? " Nightly backups are on, but cannot run until it is installed."
        : " Nightly backups can be turned on once it is installed.");
      $("offsiteUnavailable").classList.toggle("hidden", !why);
      f.enabled.disabled = !!why && !st.enabled;
      $("offsiteRunBtn").disabled = !!why;
      offsiteServer = (status.settings && status.settings.server_name) || st.server_name || status.server_name || "";
      $("offsiteKey").textContent = status.ssh_public_key || "(made when you save an SFTP target)";
      $("offsiteStatus").textContent = res.status_error ? "The agent did not answer: " + res.status_error : describeRun(status.last_run);
      showOffsiteKind();
    } catch (e) {
      setStatus("Backups: " + e.message);
    }
  }

  $("offsiteForm").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const f = ev.target.elements;
    const kind = f.kind.value;
    const body = {
      enabled: f.enabled.checked, kind,
      path: kind === "s3" ? f.s3path.value : kind === "sftp" ? f.sftppath.value : kind === "local" ? f.localpath.value : "",
      endpoint: f.endpoint.value, bucket: f.bucket.value, region: f.region.value,
      access_key: f.access_key.value, secret_key: f.secret_key.value,
      host: f.host.value, port: Number(f.port.value) || 0, user: f.user.value,
      time: f.time.value, cpu_percent: Number(f.cpu_percent.value) || 0,
      keep_daily: Number(f.keep_daily.value) || 0, keep_weekly: Number(f.keep_weekly.value) || 0, keep_monthly: Number(f.keep_monthly.value) || 0,
      password: f.password.value, server_name: f.server_name.value,
    };
    setStatus("Testing the backup target…");
    try {
      const res = await api("POST", "/api/v1/backups/offsite", body);
      const r = res.result || {};
      setStatus(r.initialized ? "Saved. A new backup repository was created at the target." : "Saved. The backup target works.");
      if (r.ssh_public_key) $("offsiteKey").textContent = r.ssh_public_key;
      loadOffsite();
    } catch (e) {
      setStatus("Backups: " + e.message);
      if (kind === "sftp") loadOffsite();
    }
  });

  $("offsiteRunBtn").addEventListener("click", async () => {
    try {
      await api("POST", "/api/v1/backups/offsite/run");
      setStatus("The nightly backup started. It runs in the background.");
    } catch (e) {
      setStatus("Backups: " + e.message);
    }
  });

  $("offsiteRecoveryBtn").addEventListener("click", async () => {
    const box = $("offsiteRecovery");
    if (!box.classList.contains("hidden")) {
      box.classList.add("hidden");
      box.textContent = "";
      return;
    }
    try {
      const r = await api("POST", "/api/v1/backups/offsite/recovery");
      const where = r.kind === "s3" ? `s3:https://${r.endpoint}/${r.bucket}${r.path ? "/" + r.path : ""}` : r.kind === "sftp" ? `sftp:${r.user}@${r.host}:${r.path}` : r.path;
      box.replaceChildren(
        el("p", "", "Keep these somewhere safe, away from this server. Without the password nobody can restore these backups."),
        el("p", "mono", "Repository: " + where),
        el("p", "mono", "Password: " + r.password),
        el("p", "msg", `To restore on a new server, enter the same target and password there, with ${offsiteServer || "this server's name"} as the server name.`)
      );
      box.classList.remove("hidden");
    } catch (e) {
      setStatus("Backups: " + e.message);
    }
  });

  $("verifyAuditBtn").addEventListener("click", async () => {
    try {
      const res = await api("GET", "/api/v1/audit");
      $("auditOut").textContent = JSON.stringify(res, null, 2);
    } catch (e) {
      $("auditOut").textContent = e.message;
    }
  });

  function renderDiagReport(report) {
    $("diagResultBox").classList.remove("hidden");
    const ring = $("diagScoreRing");
    ring.textContent = `${report.score}`;
    ring.className = "score-ring " + (report.score >= 85 ? "score-good" : report.score >= 60 ? "score-warn" : "score-bad");
    $("diagHeadline").textContent = `${report.domain} — Grade ${report.grade} (${report.score}/100)`;
    $("diagSummary").textContent = report.summary;
    $("diagFixedZoneOut").textContent = report.fixed_zone_text || "No DNS changes needed — zone looks complete.";

    const cards = (report.checks || []).map((c) => {
      const card = el("div", "check-card");
      const top = el("div", "card-top");
      top.append(el("strong", "", c.title), el("span", "pill pill-" + (c.status === "pass" ? "pass" : c.status === "fail" ? "fail" : "warn"), c.status.toUpperCase()));
      card.append(top, el("p", "msg", c.explanation));
      if (c.fix_summary) {
        card.append(el("div", "hint-box", "Fix: " + c.fix_summary));
      }
      if (c.recommended_record) {
        card.append(el("div", "mono", c.recommended_record));
      }
      return card;
    });
    $("diagChecksList").replaceChildren(...cards);
  }

  async function runDiagnose(autoFix) {
    const fd = Object.fromEntries(new FormData($("diagForm")));
    try {
      const res = await api("POST", "/api/v1/email/diagnose", {
        account: fd.account,
        domain: fd.domain,
        server_hostname: fd.server_hostname || "",
        server_ipv4: fd.server_ipv4 || "",
        ptr_hostname: fd.ptr_hostname || "",
        dkim_public_txt: fd.dkim_public_txt || "",
        zone_text: fd.zone_text || "",
        scenario: fd.scenario || "all",
        auto_fix: autoFix
      });
      renderDiagReport(res.report);
      setStatus(autoFix ? "DNS auto-fix applied and re-scored." : "Deliverability auto-diagnose completed.");
    } catch (e) {
      setStatus("Error: " + e.message);
    }
  }

  async function runEmailAction(action, eventId, account) {
    try {
      await api("POST", "/api/v1/email/action", { action, event_id: eventId || 0, account: account || "" });
      setStatus("Central email action applied: " + action);
      refreshEmailHub();
    } catch (e) {
      setStatus("Error: " + e.message);
    }
  }

  async function refreshEmailHub() {
    const q = encodeURIComponent($("mailSearchInput").value.trim());
    const dir = encodeURIComponent($("mailDirFilter").value);
    const st = encodeURIComponent($("mailStatusFilter").value);
    try {
      const [data, logins] = await Promise.all([
        api("GET", `/api/v1/email/overview?q=${q}&direction=${dir}&status=${st}`),
        subLoginMap("").catch(() => ({}))
      ]);
      const stats = data.stats || {};
      $("kpiDelivered").textContent = String(stats.delivered || 0);
      $("kpiQuarantined").textContent = String(stats.quarantined || 0);
      $("kpiHeld").textContent = String(stats.held || 0);
      $("kpiBad").textContent = String((stats.deferred || 0) + (stats.bounced || 0));

      const evNodes = (data.events || []).map((ev) => {
        const card = el("div", "mail-event-card");
        const top = el("div", "card-top");
        const dirBadge = el("span", "pill", `${(ev.direction || "").toUpperCase()} • ${ev.status.toUpperCase()}`);
        const scoreCls = ev.spam_score >= 7.5 ? "pill-fail" : ev.spam_score >= 3.5 ? "pill-warn" : "pill-pass";
        top.append(el("strong", "", `${ev.sender} -> ${ev.recipient}`), dirBadge, el("span", "pill " + scoreCls, `Spam ${Number(ev.spam_score).toFixed(1)}`));
        card.append(top, el("div", "msg", `Subject: ${ev.subject || "(none)"} • Account: ${ev.account}`));
        if (ev.source_script) {
          card.append(el("div", "mono", "PHP Script: " + ev.source_script));
        }
        if (ev.diagnosis_hint) {
          card.append(el("div", "hint-box", ev.diagnosis_hint));
        }
        const actRow = el("div", "mail-actions");
        [["release", "Release"], ["train-ham", "Not Spam"], ["train-spam", "Mark Spam"], ["delete", "Delete"]].forEach(([act, lbl]) => {
          if (act.startsWith("train-") && (sessionRole !== "admin" || !ev.queue_id)) return;
          const btn = el("button", "secondary", lbl);
          btn.type = "button";
          btn.addEventListener("click", () => runEmailAction(act, ev.id, ev.account));
          actRow.appendChild(btn);
        });
        if (ev.direction === "inbound" && ev.sender) {
          [["block", "Block sender"], ["allow", "Allow sender"]].forEach(([list, lbl]) => {
            const btn = el("button", "secondary", lbl);
            btn.type = "button";
            btn.addEventListener("click", () => changeSenders(ev.account, list, [ev.sender], []));
            actRow.appendChild(btn);
          });
        }
        const holdBtn = el("button", "secondary", ev.status === "held" ? "Unhold Account" : "Hold Account");
        holdBtn.type = "button";
        holdBtn.addEventListener("click", () => runEmailAction(ev.status === "held" ? "unhold-sender" : "hold-sender", ev.id, ev.account));
        actRow.appendChild(holdBtn);
        card.appendChild(actRow);
        return card;
      });
      if (evNodes.length === 0) {
        $("mailEventsList").textContent = "No matching mail events in scope.";
      } else {
        $("mailEventsList").replaceChildren(...evNodes);
      }

      const mbNodes = (data.mailboxes || []).map((m) => {
        const card = el("div", "check-card");
        const top = el("div", "card-top");
        top.append(el("strong", "", m.email), el("span", "pill pill-pass", `${m.quota_mib || "Plan"} MiB`));
        const delBtn = el("button", "secondary", "Remove");
        delBtn.type = "button";
        delBtn.addEventListener("click", async () => {
          await api("POST", "/api/v1/email/mailbox", { action: "delete", account: m.account, email: m.email });
          refreshEmailHub();
        });
        const acts = el("div", "mail-actions");
        acts.append(panelLoginButton(m.account, "mailbox", m.email, logins["mailbox " + m.email], refreshEmailHub), delBtn);
        card.append(top, acts);
        return card;
      });
      const boxes = (data.mailboxes || []).map((m) => m.email);
      $("doctorMailboxes").replaceChildren(...boxes.map((addr) => {
        const o = document.createElement("option");
        o.value = addr;
        return o;
      }));
      if (boxes.length === 1 && !$("doctorAddress").value) $("doctorAddress").value = boxes[0];
      if (mbNodes.length === 0) {
        $("mailboxList").textContent = "No mailboxes configured yet.";
      } else {
        $("mailboxList").replaceChildren(...mbNodes);
      }

      const polNodes = (data.policies || []).map((p) => {
        const card = el("div", "check-card");
        const badge = el("span", "pill " + (p.outbound_hold ? "pill-fail" : "pill-pass"), p.outbound_hold ? "OUTBOUND HELD" : p.spam_preset.toUpperCase());
        const top = el("div", "card-top");
        top.append(el("strong", "", `${p.account} (${p.outbound_hourly_limit}/hr)`), badge);
        card.append(top);
        return card;
      });
      const fwdNodes = (data.forwarders || []).map((f) => {
        const card = el("div", "check-card");
        card.append(el("strong", "", f.source), el("div", "msg", "-> " + (f.destinations || []).join(", ")));
        return card;
      });
      const combined = [...polNodes, ...fwdNodes];
      if (combined.length === 0) {
        $("forwarderList").textContent = "No forwarders or custom policies yet.";
      } else {
        $("forwarderList").replaceChildren(...combined);
      }

      const rptNodes = (data.reports || []).map((r) => {
        const card = el("div", "check-card");
        const top = el("div", "card-top");
        const cls = r.fail_count > 0 ? "pill-warn" : "pill-pass";
        top.append(
          el("strong", "", `${r.domain} (${r.report_kind.toUpperCase()})`),
          el("span", "pill " + cls, `Pass ${r.pass_count} / Fail ${r.fail_count}`)
        );
        card.append(top, el("div", "msg", `Reporter: ${r.org_name} • Report ID: ${r.report_id}`));
        return card;
      });
      if (rptNodes.length === 0) {
        $("domainReportsList").textContent = "No DMARC or TLS-RPT reports collected yet.";
      } else {
        $("domainReportsList").replaceChildren(...rptNodes);
      }
    } catch (e) {
      setStatus("Email Hub error: " + e.message);
    }
  }

  document.querySelectorAll(".subtab").forEach((btn) => {
    btn.addEventListener("click", () => showEmailView(btn.dataset.emailView));
  });
  document.querySelectorAll("#diagScenarioChips .chip").forEach((chip) => {
    chip.addEventListener("click", () => {
      document.querySelectorAll("#diagScenarioChips .chip").forEach((c) => c.classList.remove("active"));
      chip.classList.add("active");
      $("diagScenario").value = chip.dataset.scenario;
    });
  });

  $("diagForm").addEventListener("submit", (ev) => {
    ev.preventDefault();
    runDiagnose(false);
  });
  $("autoFixDnsBtn").addEventListener("click", () => runDiagnose(true));
  $("ensureDkimBtn").addEventListener("click", async () => {
    try {
      const res = await api("POST", "/api/v1/email/action", {
        action: "ensure-dkim",
        account: $("diagAccount").value,
        domain: $("diagDomain").value
      });
      if (res.details && res.details.dkim_public_txt && $("diagForm").elements.dkim_public_txt) {
        $("diagForm").elements.dkim_public_txt.value = res.details.dkim_public_txt;
      }
      setStatus("DKIM key verified / fetched for " + $("diagDomain").value);
    } catch (e) {
      setStatus("Error: " + e.message);
    }
  });
  // ---------- Mail Doctor ----------
  let doctorProblem = "send";
  const LEVEL_ICON = { ok: "\u2714", info: "i", wait: "\u231B", warn: "!", fail: "\u2716" };
  const ACTION_LABEL = {
    "unblock-sender": "Unblock this sender",
    "allow-sender": "Always allow this sender",
    "lift-ban": "Lift the block",
    "fix-dns": "Check and fix DNS",
    "mailbox-settings": "Open mailbox settings"
  };
  // An address and the "@domain" entries that would block it.
  const blockKeys = (v) => {
    const out = [v];
    const parts = (v.includes("@") ? v.split("@")[1] : v.replace(/^@/, "")).split(".");
    for (let i = 0; i < parts.length - 1; i++) out.push("@" + parts.slice(i).join("."));
    return out;
  };
  document.querySelectorAll(".doctor-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      doctorProblem = btn.dataset.problem;
      document.querySelectorAll(".doctor-btn").forEach((b) => {
        b.classList.toggle("active", b === btn);
        b.setAttribute("aria-pressed", String(b === btn));
      });
      $("doctorOtherLabel").textContent = doctorProblem === "send" ? "Who were you writing to?" : "Who was writing to you?";
      $("doctorResult").classList.add("hidden");
    });
  });
  function doctorAction(action, value, ctx) {
    if (!ACTION_LABEL[action]) return null;
    const btn = el("button", "secondary doctor-act", ACTION_LABEL[action]);
    btn.type = "button";
    btn.addEventListener("click", async () => {
      try {
        if (action === "fix-dns") {
          $("diagAccount").value = ctx.account;
          $("diagDomain").value = value || ctx.address.split("@")[1];
          showEmailView("diagnose");
          runDiagnose(false);
          return;
        }
        if (action === "mailbox-settings") {
          $("mbAccount").value = ctx.account;
          showEmailView("policy");
          return;
        }
        if (action === "unblock-sender") {
          await api("POST", "/api/v1/email/senders", { account: ctx.account, list: "block", remove: blockKeys(value) });
        } else if (action === "allow-sender") {
          await api("POST", "/api/v1/email/senders", { account: ctx.account, list: "allow", add: [value] });
        } else if (action === "lift-ban") {
          await api("POST", "/api/v1/security/lift", { ip: value });
        }
        setStatus("Done. Checking again...");
        runDoctor();
      } catch (e) {
        setStatus("Error: " + e.message);
      }
    });
    return btn;
  }
  function renderDoctor(res) {
    const ctx = { account: res.account, address: res.address };
    const v = res.verdict || {};
    const lvl = v.level || "info";
    const text = el("div", "");
    text.append(el("h3", "", v.headline || ""));
    if (v.fix) text.append(el("p", "msg", v.fix));
    $("doctorVerdict").className = "doctor-verdict lvl-" + lvl;
    $("doctorVerdict").replaceChildren(el("span", "big", LEVEL_ICON[lvl] || "i"), text);

    $("doctorChecks").replaceChildren(...(res.checks || []).map((c) => {
      const li = document.createElement("li");
      const body = el("div", "");
      body.append(el("strong", "", c.title));
      if (c.detail) body.append(el("div", "msg", c.detail));
      if (c.level !== "ok") {
        if (c.fix) body.append(el("div", "doctor-fix", c.fix));
        const b = doctorAction(c.action, c.action_value, ctx);
        if (b) body.append(b);
      }
      li.append(el("span", "doctor-dot " + c.level, LEVEL_ICON[c.level] || "-"), body);
      return li;
    }));

    const dir = res.problem === "send" ? "out" : "in";
    const msgs = (res.messages || []).filter((m) => m.direction === dir);
    $("doctorMsgTitle").textContent = res.problem === "send" ? "Mail you sent recently" : "Mail sent to you recently";
    const box = $("doctorMessages");
    if (!res.traced) {
      box.replaceChildren(el("p", "msg", "The mail logs could not be read right now, so only the quick checks ran."));
    } else if (msgs.length === 0) {
      box.replaceChildren(el("p", "msg", "No matching mail in this time."));
    } else {
      box.replaceChildren(...msgs.map((m) => {
        const ex = m.explanation || {};
        const card = el("div", "check-card");
        const top = el("div", "card-top");
        const pill = { ok: "pill-pass", fail: "pill-fail" }[ex.level] || "pill-warn";
        top.append(el("strong", "", ex.headline || m.status), el("span", "pill " + pill, m.status));
        const peers = m.direction === "out" ? (m.to || []).join(", ") : m.from;
        const who = peers ? (m.direction === "out" ? "to " : "from ") + peers : (m.direction === "out" ? "outgoing" : "incoming");
        const via = { "mail-app": " \u2022 sent from a mail app", website: " \u2022 sent by a website" }[m.via] || "";
        card.append(top, el("div", "msg", new Date(m.ts * 1000).toLocaleString() + " \u2022 " + who + via));
        if (ex.detail) card.append(el("div", "", ex.detail));
        if (ex.fix && ex.level !== "ok") card.append(el("div", "hint-box", ex.fix));
        if (ex.level !== "ok") {
          const b = doctorAction(ex.action, ex.action_value, ctx);
          if (b) card.append(b);
        }
        return card;
      }));
    }
    if (res.truncated) box.append(el("p", "msg", "The log was very large; only its newest part was read."));
    $("doctorResult").classList.remove("hidden");
  }
  async function runDoctor() {
    const address = $("doctorAddress").value.trim();
    if (!address) {
      setStatus("Enter your email address.");
      return;
    }
    const btn = $("doctorRunBtn");
    btn.disabled = true;
    btn.textContent = "Checking...";
    try {
      const res = await api("POST", "/api/v1/email/doctor", {
        address,
        problem: doctorProblem,
        other: $("doctorOther").value.trim(),
        hours: Number($("doctorHours").value)
      });
      renderDoctor(res);
      setStatus("");
    } catch (e) {
      setStatus("Mail Doctor: " + e.message);
    } finally {
      btn.disabled = false;
      btn.textContent = "Find the problem";
    }
  }
  $("doctorForm").addEventListener("submit", (ev) => {
    ev.preventDefault();
    runDoctor();
  });

  // ---------- Filters and autoreply ----------
  const FILTER_FIELDS = [["from", "From"], ["to", "To or Cc"], ["subject", "Subject"], ["body", "Message text"]];
  const FILTER_OPS = [["contains", "contains"], ["is", "is exactly"]];
  const FILTER_ACTIONS = [
    ["move", "move to folder"], ["copy", "copy to folder"], ["forward", "forward to"],
    ["forward-copy", "forward a copy to"], ["discard", "delete"], ["mark-read", "mark as read"]
  ];
  const needsTarget = (a) => ["move", "copy", "forward", "forward-copy"].includes(a);
  function selectOf(options, value) {
    const sel = document.createElement("select");
    options.forEach(([v, label]) => {
      const o = document.createElement("option");
      o.value = v;
      o.textContent = label;
      sel.appendChild(o);
    });
    if (value) sel.value = value;
    return sel;
  }
  function filterRow(rule) {
    const r = rule || { Field: "from", Op: "contains", Value: "", Action: "move", Target: "" };
    const row = el("div", "row filter-rule");
    const field = selectOf(FILTER_FIELDS, r.Field);
    const op = selectOf(FILTER_OPS, r.Op);
    const value = document.createElement("input");
    value.placeholder = "value, e.g. boss@company.com";
    value.value = r.Value || "";
    const action = selectOf(FILTER_ACTIONS, r.Action);
    const target = document.createElement("input");
    target.value = r.Target || "";
    const del = el("button", "secondary", "\u00d7");
    del.type = "button";
    del.title = "Remove this rule";
    del.addEventListener("click", () => row.remove());
    const sync = () => {
      target.classList.toggle("hidden", !needsTarget(action.value));
      target.placeholder = action.value.startsWith("forward") ? "address" : "folder, e.g. Work";
    };
    action.addEventListener("change", sync);
    sync();
    row.append(el("span", "", "If"), field, op, value, el("span", "", "then"), action, target, del);
    row.read = () => ({ Field: field.value, Op: op.value, Value: value.value.trim(), Action: action.value, Target: needsTarget(action.value) ? target.value.trim() : "" });
    return row;
  }
  // The editor's fields: filterRules, arEnabled and so on for the owner's
  // editor, subFilterRules, subArEnabled and so on for a mailbox's own.
  const filterField = (prefix, name) => $(prefix ? prefix + name[0].toUpperCase() + name.slice(1) : name);
  function showFilters(prefix, f) {
    const field = (name) => filterField(prefix, name);
    field("filterRules").replaceChildren(...(f.Rules || []).map(filterRow));
    const a = f.Autoreply || {};
    field("arEnabled").checked = !!a.Enabled;
    field("arSubject").value = a.Subject || "";
    field("arMessage").value = a.Message || "";
    field("arStart").value = a.Start || "";
    field("arEnd").value = a.End || "";
    field("arDays").value = a.Days || 1;
  }
  function readFilters(prefix) {
    const field = (name) => filterField(prefix, name);
    const rules = [...field("filterRules").querySelectorAll(".filter-rule")].map((r) => r.read()).filter((r) => r.Value);
    const filters = { Rules: rules };
    if (field("arEnabled").checked || field("arSubject").value.trim()) {
      filters.Autoreply = {
        Enabled: field("arEnabled").checked,
        Subject: field("arSubject").value.trim(),
        Message: field("arMessage").value,
        Days: Number(field("arDays").value) || 1,
        Start: field("arStart").value,
        End: field("arEnd").value
      };
    }
    return filters;
  }
  async function loadFilters() {
    const email = $("filterMailbox").value.trim();
    if (!email) return;
    try {
      const res = await api("GET", "/api/v1/email/filters?email=" + encodeURIComponent(email));
      showFilters("", res.filters || {});
      $("filterEditor").classList.remove("hidden");
    } catch (e) {
      setStatus("Filters: " + e.message);
    }
  }
  $("filterLoadBtn").addEventListener("click", loadFilters);
  $("filterAddBtn").addEventListener("click", () => $("filterRules").appendChild(filterRow()));
  $("filterSaveBtn").addEventListener("click", async () => {
    try {
      await api("POST", "/api/v1/email/filters", { email: $("filterMailbox").value.trim(), filters: readFilters("") });
      setStatus("Filters saved for " + $("filterMailbox").value.trim() + ".");
    } catch (e) {
      setStatus(e.message);
    }
  });

  // ---------- Panel sign-in of mailboxes and FTP accounts ----------
  // The mailbox and FTP logins of one account ("" for all the caller's),
  // by "kind name".
  async function subLoginMap(account) {
    const res = await api("GET", "/api/v1/sublogins" + (account ? "?account=" + encodeURIComponent(account) : ""));
    const map = {};
    (res.logins || []).forEach((l) => {
      map[l.kind + " " + l.name] = l;
    });
    return map;
  }
  function panelLoginButton(account, kind, name, login, after) {
    const on = !!(login && login.enabled);
    const btn = el("button", "secondary", on ? "Panel sign-in: on" : "Panel sign-in: off");
    btn.type = "button";
    btn.title = on ? "Turn its panel sign-in off" : "Let it sign in to this panel with its own address and password";
    btn.addEventListener("click", async () => {
      try {
        await api("POST", "/api/v1/sublogins", { account, kind, name, enabled: !on });
        setStatus(`Panel sign-in ${on ? "off" : "on"} for ${name}.`);
        after();
      } catch (e) {
        setStatus("Error: " + e.message);
      }
    });
    return btn;
  }

  // ---------- FTP accounts ----------
  async function loadFtp() {
    const account = $("ftpAccount").value.trim();
    if (!account) return;
    try {
      const [res, logins] = await Promise.all([
        api("GET", "/api/v1/ftp?account=" + encodeURIComponent(account)),
        subLoginMap(account)
      ]);
      const list = res.ftp || [];
      const rows = list.map((f) => {
        const card = el("div", "check-card");
        const top = el("div", "card-top");
        const where = f.folder === "." ? "the whole home" : f.folder || "missing from the FTP server's list";
        top.append(el("strong", "", f.login), el("span", "msg", where + (f.quota_mib ? `, ${f.quota_mib} MiB` : "")));
        const acts = el("div", "mail-actions");
        if (f.login.includes("@")) acts.append(panelLoginButton(account, "ftp", f.login, logins["ftp " + f.login], loadFtp));
        const pw = document.createElement("input");
        pw.type = "password";
        pw.placeholder = "New password";
        pw.autocomplete = "new-password";
        const setPw = el("button", "secondary", "Set password");
        setPw.type = "button";
        setPw.addEventListener("click", async () => {
          if (!pw.value) return;
          try {
            await api("POST", "/api/v1/ftp", { account, action: "password", login: f.login, password: pw.value });
            pw.value = "";
            setStatus("Password set for " + f.login + ".");
            loadFtp();
          } catch (e) {
            setStatus("Error: " + e.message);
          }
        });
        const del = el("button", "secondary", "Delete");
        del.type = "button";
        del.addEventListener("click", async () => {
          if (!confirm("Delete the FTP account " + f.login + "? Its files stay.")) return;
          try {
            await api("POST", "/api/v1/ftp", { account, action: "delete", login: f.login });
            setStatus("Deleted " + f.login + ".");
            loadFtp();
          } catch (e) {
            setStatus("Error: " + e.message);
          }
        });
        acts.append(pw, setPw, del);
        card.append(top, acts);
        return card;
      });
      const used = el("p", "msg", res.max === undefined ? `${list.length} FTP accounts.` : `${list.length} of ${res.max} FTP accounts in use.`);
      $("ftpList").replaceChildren(used, ...rows);
    } catch (e) {
      setStatus("FTP: " + e.message);
    }
  }
  $("ftpLoadBtn").addEventListener("click", loadFtp);
  $("ftpAddForm").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const fd = Object.fromEntries(new FormData(ev.target));
    try {
      await api("POST", "/api/v1/ftp", {
        account: $("ftpAccount").value.trim(),
        action: "add",
        login: fd.login.trim(),
        password: fd.password,
        folder: fd.folder.trim(),
        quota_mib: Number(fd.quota_mib) || 0
      });
      ev.target.reset();
      setStatus("FTP account added.");
      loadFtp();
    } catch (e) {
      setStatus("Error: " + e.message);
    }
  });

  // ---------- A mailbox's or FTP account's own page ----------
  const subStatus = (text) => {
    $("subStatus").textContent = text;
  };
  function enterSubSession(role) {
    const mail = role === "mailbox";
    $("subView").classList.remove("hidden");
    $("subMailbox").classList.toggle("hidden", !mail);
    $("subFtp").classList.toggle("hidden", mail);
    $("subPasswordNote").textContent = mail
      ? "Your mail app and webmail use this password too."
      : "Your FTP program uses this password too.";
    if (mail) {
      $("subWebmail").href = `https://${location.hostname}:2096/`;
      loadSubMailbox();
    } else {
      loadSubFtp();
    }
  }
  async function loadSubMailbox() {
    try {
      const m = await api("GET", "/api/v1/sub/mailbox");
      $("subMailTitle").textContent = m.email;
      const f = $("subForwardForm").elements;
      const to = m.forward_to || [];
      f.forward_to.value = to.join("\n");
      f.keep_copy.checked = to.length === 0 || !!m.keep_copy;
      const s = m.spam || {};
      $("subSpam").textContent = `Protection level: ${s.preset || "balanced"}. Greylisting of unknown senders: ${s.greylist ? "on" : "off"}. ` +
        `Mail scoring ${(s.quarantine_tenths || 0) / 10} or more goes to Junk; ${(s.reject_tenths || 0) / 10} or more is refused.`;
      showFilters("sub", m.filters || {});
    } catch (e) {
      subStatus("Error: " + e.message);
      return;
    }
    try {
      const u = await api("GET", "/api/v1/sub/mailbox/usage");
      $("subMailUsage").textContent = `${u.messages} messages, ${fmtBytes(u.bytes) || "0 KiB"}` +
        (u.quota_mib ? ` of ${u.quota_mib} MiB` : "") + (u.truncated ? " (counted in part)" : "");
    } catch (e) {
      $("subMailUsage").textContent = "How much mail it holds is not known right now.";
    }
  }
  $("subForwardForm").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const f = ev.target.elements;
    const list = f.forward_to.value.split(/[\s,;]+/).filter(Boolean);
    try {
      await api("POST", "/api/v1/sub/mailbox/forwarders", { forward_to: list, keep_copy: f.keep_copy.checked });
      subStatus(list.length ? "Forwarding saved." : "Forwarding is off.");
    } catch (e) {
      subStatus("Error: " + e.message);
    }
  });
  $("subFilterAddBtn").addEventListener("click", () => $("subFilterRules").appendChild(filterRow()));
  $("subFilterSaveBtn").addEventListener("click", async () => {
    try {
      await api("POST", "/api/v1/sub/mailbox/filters", { filters: readFilters("sub") });
      subStatus("Filters saved.");
    } catch (e) {
      subStatus(e.message);
    }
  });
  $("subPasswordForm").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const fd = Object.fromEntries(new FormData(ev.target));
    try {
      await api("POST", "/api/v1/sub/password", { current_password: fd.current_password, new_password: fd.new_password });
      ev.target.reset();
      subStatus("Password changed. Use the new one from now on.");
    } catch (e) {
      subStatus("Error: " + e.message);
    }
  });

  let subPath = ".";
  const subJoin = (dir, name) => (dir === "." ? name : dir + "/" + name);
  async function loadSubFtp() {
    try {
      const f = await api("GET", "/api/v1/sub/ftp");
      $("subFtpTitle").textContent = f.login;
      $("subFtpInfo").textContent = (f.folder === "." ? "Your folder is the account's whole home" : `Your folder is ${f.folder}`) +
        (f.quota_mib ? `, with room for ${f.quota_mib} MiB` : "") + ". Here and over FTP you see only this folder.";
    } catch (e) {
      subStatus("Error: " + e.message);
    }
    listSubFiles(".");
  }
  async function listSubFiles(dir) {
    try {
      const res = await api("GET", "/api/v1/files?path=" + encodeURIComponent(dir));
      subPath = dir;
      $("subFilesPath").textContent = "/" + (dir === "." ? "" : dir);
      $("subFilesUp").disabled = dir === ".";
      const rows = (res.entries || []).map((e) => {
        const p = subJoin(dir, e.name);
        const card = el("div", "check-card");
        const top = el("div", "card-top");
        if (e.type === "dir") {
          const open = el("button", "secondary", e.name + "/");
          open.type = "button";
          open.addEventListener("click", () => listSubFiles(p));
          top.append(open);
        } else if (e.type === "file") {
          const a = el("a", "", e.name);
          a.href = "/api/v1/files/download?path=" + encodeURIComponent(p);
          top.append(a, el("span", "msg", fmtBytes(e.size) || "empty"));
        } else {
          top.append(el("span", "", e.name), el("span", "msg", e.type));
        }
        const del = el("button", "secondary", "Delete");
        del.type = "button";
        del.addEventListener("click", async () => {
          if (!confirm("Delete " + p + "?")) return;
          try {
            await api("POST", "/api/v1/files/action", { op: "delete", path: p });
            listSubFiles(dir);
          } catch (err) {
            subStatus("Error: " + err.message);
          }
        });
        top.append(del);
        card.append(top);
        return card;
      });
      if (rows.length === 0) {
        $("subFilesList").replaceChildren(el("p", "msg", "This folder is empty."));
      } else {
        $("subFilesList").replaceChildren(...rows);
      }
      if (res.truncated) $("subFilesList").append(el("p", "msg", "Only the first entries are shown."));
    } catch (e) {
      subStatus("Error: " + e.message);
    }
  }
  $("subFilesUp").addEventListener("click", () => {
    const i = subPath.lastIndexOf("/");
    listSubFiles(i < 0 ? "." : subPath.slice(0, i));
  });
  $("subMkdirBtn").addEventListener("click", async () => {
    const name = $("subNewFolder").value.trim();
    if (!name) return;
    try {
      await api("POST", "/api/v1/files/action", { op: "mkdir", path: subJoin(subPath, name) });
      $("subNewFolder").value = "";
      listSubFiles(subPath);
    } catch (e) {
      subStatus("Error: " + e.message);
    }
  });
  // Uploads go 192 KiB at a time through the file manager's writes.
  $("subUploadBtn").addEventListener("click", async () => {
    const file = $("subUploadFile").files[0];
    if (!file) return;
    if (file.size > 16 << 20) {
      subStatus("Files over 16 MiB go over FTP.");
      return;
    }
    const p = subJoin(subPath, file.name);
    try {
      const data = new Uint8Array(await file.arrayBuffer());
      const step = 192 << 10;
      for (let off = 0; off === 0 || off < data.length; off += step) {
        const part = data.subarray(off, off + step);
        let bin = "";
        for (let i = 0; i < part.length; i++) bin += String.fromCharCode(part[i]);
        await api("POST", "/api/v1/files/write", { path: p, content_b64: btoa(bin), append: off > 0 });
        subStatus(`Uploading ${file.name}: ${Math.round((Math.min(off + step, data.length) / Math.max(data.length, 1)) * 100)}%`);
      }
      $("subUploadFile").value = "";
      subStatus("Uploaded " + file.name + ".");
      listSubFiles(subPath);
    } catch (e) {
      subStatus("Error: " + e.message);
    }
  });

  // ---------- Free SSL certificates ----------
  const CA_NAMES = { letsencrypt: "Let's Encrypt", google: "Google Trust Services", zerossl: "ZeroSSL", sslcom: "SSL.com", actalis: "Actalis" };
  const day = (unix) => (unix ? new Date(unix * 1000).toISOString().slice(0, 10) : "");
  let sslPoll = null;

  function sslRow(account, c, auto) {
    const row = el("div", "card ssl-row");
    const head = el("div", "row");
    const left = c.not_after ? Math.floor((c.not_after * 1000 - Date.now()) / 86400000) : null;
    let kind = "info";
    let text = "No certificate";
    if (c.state === "ok") {
      kind = left !== null && left < 14 ? "warn" : "ok";
      text = left !== null ? `Valid until ${day(c.not_after)} (${left} days left)` : "Installed";
    } else if (c.state === "issuing") {
      kind = "wait";
      text = "Getting a certificate\u2026";
    } else if (c.state === "failed") {
      kind = "fail";
      text = c.not_after ? `Renewal failed; the current one is valid until ${day(c.not_after)}` : "No certificate yet";
    }
    head.append(el("strong", "", c.domain), el("span", "badge ssl-state " + kind, text));
    row.append(head);
    if (c.source === "custom") {
      row.append(el("p", "msg", "Uploaded certificate. It is not renewed automatically."));
    } else if (c.ca && c.state !== "issuing") {
      row.append(el("p", "msg", `From ${CA_NAMES[c.ca] || c.ca} for ${c.names.join(", ")}. Renews around ${day(c.renew_at)}.`));
    }
    if (c.state === "failed" && c.last_error) {
      const why = /[.!?]$/.test(c.last_error) ? c.last_error : c.last_error + ".";
      row.append(el("p", "msg", `Why: ${why}${c.renew_at ? ` It is tried again around ${day(c.renew_at)}.` : ""}`));
    }
    if (auto && c.state !== "issuing") {
      const b = el("button", "secondary", c.state === "ok" && c.source === "acme" ? "Renew now" : "Get free certificate");
      b.type = "button";
      b.addEventListener("click", () => issueCert(account, c.domain));
      row.append(b);
    }
    return row;
  }

  async function loadCerts() {
    const account = $("sslAccount").value.trim();
    clearTimeout(sslPoll);
    if (!account) return;
    try {
      const res = await api("GET", "/api/v1/ssl?account=" + encodeURIComponent(account));
      const rows = res.certificates.map((c) => sslRow(account, c, res.auto));
      if (!res.auto) rows.unshift(el("p", "msg", "Automatic certificates are turned off on this server. You can still upload a certificate below."));
      $("sslList").replaceChildren(...rows);
      if (res.certificates.some((c) => c.state === "issuing")) sslPoll = setTimeout(loadCerts, 4000);
    } catch (e) {
      setStatus("SSL: " + e.message);
    }
  }

  async function issueCert(account, domain) {
    try {
      await api("POST", "/api/v1/ssl/issue", { account, domain });
      setStatus(`Getting a certificate for ${domain}. This takes up to a minute.`);
    } catch (e) {
      setStatus("SSL: " + e.message);
    }
    loadCerts();
  }

  // The account the Cloudflare box shows; saving acts on it, not on
  // whatever is typed in the field since.
  let cfAccount = "";

  async function loadCloudflare(account) {
    try {
      const res = await api("GET", "/api/v1/ssl/cloudflare?account=" + encodeURIComponent(account));
      $("cfState").textContent = res.set
        ? `${account} has a token. It reaches ${res.domains.join(", ")} (Cloudflare zones: ${res.zones.join(", ")}).`
        : `${account} has no Cloudflare token.`;
      $("cfToken").placeholder = res.set ? "Paste a new token to replace it" : "Cloudflare API token";
      $("cfRemoveBtn").classList.toggle("hidden", !res.set);
      $("cfBox").classList.remove("hidden");
      cfAccount = account;
    } catch (e) {
      $("cfBox").classList.add("hidden");
      cfAccount = "";
      setStatus("Cloudflare: " + e.message);
    }
  }

  async function saveCloudflare(remove) {
    const account = cfAccount;
    const token = $("cfToken").value.trim();
    if (!account) return;
    if (!remove && !token) {
      setStatus("Paste the Cloudflare API token first.");
      return;
    }
    if (remove && !confirm(`Remove the Cloudflare token of ${account}?`)) return;
    try {
      const res = await api("POST", "/api/v1/ssl/cloudflare", remove ? { account, remove: true } : { account, token });
      $("cfToken").value = "";
      let msg = remove ? "Cloudflare token removed." : `Cloudflare token saved. It reaches ${res.domains.join(", ")}.`;
      if (res.left_behind.length) msg += ` Remove these check records in Cloudflare if they stay: ${res.left_behind.join(", ")}.`;
      setStatus(msg);
    } catch (e) {
      setStatus("Cloudflare: " + e.message);
    }
    loadCloudflare(account);
  }

  function showSSL() {
    loadCerts();
    const account = $("sslAccount").value.trim();
    $("cfToken").value = "";
    if (account) loadCloudflare(account);
  }

  $("sslLoadBtn").addEventListener("click", showSSL);
  $("sslAccount").addEventListener("keydown", (ev) => {
    if (ev.key === "Enter") showSSL();
  });
  $("cfSaveBtn").addEventListener("click", () => saveCloudflare(false));
  $("cfRemoveBtn").addEventListener("click", () => saveCloudflare(true));

  function caRow(ca, used) {
    const row = el("div", "card ca-row");
    row.dataset.ca = ca.id;
    const head = el("div", "row");
    const use = document.createElement("input");
    use.type = "checkbox";
    use.className = "ca-use";
    use.checked = used;
    const up = el("button", "secondary ca-move", "\u2191");
    const down = el("button", "secondary ca-move", "\u2193");
    up.type = down.type = "button";
    up.title = "Try earlier";
    down.title = "Try later";
    up.addEventListener("click", () => row.previousElementSibling && row.parentNode.insertBefore(row, row.previousElementSibling));
    down.addEventListener("click", () => row.nextElementSibling && row.parentNode.insertBefore(row.nextElementSibling, row));
    const lab = el("label", "row");
    lab.append(use, document.createTextNode(" " + ca.name));
    head.append(lab, up, down);
    if (ca.www_only) head.append(el("span", "badge", "domain + www only"));
    row.append(head);
    if (ca.needs_eab) {
      row.append(el("p", "msg", ca.steps));
      const kid = document.createElement("input");
      kid.className = "ca-kid";
      kid.autocomplete = "off";
      kid.placeholder = ca.eab_set ? "EAB KID: saved (type to replace)" : "EAB KID";
      const mac = document.createElement("input");
      mac.className = "ca-mac";
      mac.type = "password";
      mac.autocomplete = "off";
      mac.placeholder = ca.eab_set ? "EAB HMAC key: saved" : "EAB HMAC key";
      row.append(kid, mac);
    }
    return row;
  }

  async function loadAcmeSettings() {
    if (sessionRole !== "admin") return;
    try {
      const res = await api("GET", "/api/v1/ssl/settings");
      const f = $("acmeSettingsForm");
      f.elements.enabled.checked = res.enabled;
      $("acmeUnavailable").classList.toggle("hidden", res.available);
      const byId = Object.fromEntries(res.cas.map((c) => [c.id, c]));
      const ordered = [...res.order.filter((id) => byId[id]), ...res.cas.map((c) => c.id).filter((id) => !res.order.includes(id))];
      $("acmeCAs").replaceChildren(...ordered.map((id) => caRow(byId[id], res.order.includes(id))));
    } catch (e) {
      setStatus("SSL settings: " + e.message);
    }
  }

  $("acmeSettingsForm").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const rows = [...$("acmeCAs").querySelectorAll(".ca-row")];
    const body = {
      enabled: ev.target.elements.enabled.checked,
      order: rows.filter((r) => r.querySelector(".ca-use").checked).map((r) => r.dataset.ca),
      eab: {}
    };
    rows.forEach((r) => {
      const kid = r.querySelector(".ca-kid");
      const mac = r.querySelector(".ca-mac");
      if (kid && mac && kid.value.trim() && mac.value.trim()) body.eab[r.dataset.ca] = { kid: kid.value.trim(), hmac_key: mac.value.trim() };
    });
    try {
      await api("POST", "/api/v1/ssl/settings", body);
      setStatus("SSL settings saved.");
      loadAcmeSettings();
    } catch (e) {
      setStatus("SSL settings: " + e.message);
    }
  });

  // ---------- Blocked and allowed senders ----------
  function renderSenders(res) {
    $("senderAccount").value = res.account;
    [["block", "senderBlockList", "Nothing blocked."], ["allow", "senderAllowList", "Nothing allowed."]].forEach(([list, id, empty]) => {
      const items = res[list] || [];
      if (items.length === 0) {
        $(id).replaceChildren(el("span", "msg", empty));
        return;
      }
      $(id).replaceChildren(...items.map((entry) => {
        const chip = el("span", "chip", entry + " ");
        const x = el("button", "chip-x", "\u00d7");
        x.type = "button";
        x.title = "Remove";
        x.addEventListener("click", () => changeSenders(res.account, list, [], [entry]));
        chip.appendChild(x);
        return chip;
      }));
    });
  }
  async function loadSenders() {
    const account = $("senderAccount").value.trim();
    if (!account) return;
    try {
      renderSenders(await api("GET", "/api/v1/email/senders?account=" + encodeURIComponent(account)));
    } catch (e) {
      setStatus("Sender lists: " + e.message);
    }
  }
  async function changeSenders(account, list, add, remove) {
    try {
      const res = await api("POST", "/api/v1/email/senders", { account, list, add, remove });
      renderSenders(res);
      setStatus(add.length ? `${add.join(", ")} ${list === "block" ? "blocked" : "allowed"} for ${account}.` : "Sender list updated.");
    } catch (e) {
      setStatus("Sender lists: " + e.message);
    }
  }
  $("senderLoadBtn").addEventListener("click", loadSenders);
  $("senderForm").addEventListener("submit", (ev) => {
    ev.preventDefault();
    const entry = $("senderInput").value.trim();
    const account = $("senderAccount").value.trim();
    if (!entry || !account) {
      setStatus("Enter the account and an email address or domain.");
      return;
    }
    const list = (ev.submitter && ev.submitter.dataset.list) || "block";
    changeSenders(account, list, [entry], []).then(() => { $("senderInput").value = ""; });
  });

  // ---------- Server-wide blocklists (admin) ----------
  let spamFilterSaved = {};
  async function loadSpamFilter() {
    if (sessionRole !== "admin") return;
    try {
      const res = await api("GET", "/api/v1/email/spam-filter");
      const f = $("spamFilterForm");
      const st = res.settings || {};
      spamFilterSaved = st;
      f.elements.dqs_key.value = "";
      f.elements.dqs_key.placeholder = st.spamhaus_dqs_key_set ? "Saved (type a new key to replace it)" : "Not set";
      $("dqsRemoveBtn").classList.toggle("hidden", !st.spamhaus_dqs_key_set);
      f.elements.global_block.value = (st.global_block || []).join("\n");
      f.elements.global_allow.value = (st.global_allow || []).join("\n");
      $("extraBlocklists").replaceChildren(...(res.available_blocklists || []).map((b) => {
        const lab = el("label", "row");
        const cb = document.createElement("input");
        cb.type = "checkbox";
        cb.name = "extra";
        cb.value = b.name;
        cb.checked = (st.extra_blocklists || []).includes(b.name);
        lab.append(cb, document.createTextNode(" " + b.note));
        return lab;
      }));
    } catch (e) {
      setStatus("Blocklists: " + e.message);
    }
  }
  $("spamFilterForm").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const f = ev.target;
    const lines = (v) => v.split("\n").map((x) => x.trim()).filter(Boolean);
    const body = {
      extra_blocklists: [...f.querySelectorAll("input[name=extra]:checked")].map((c) => c.value),
      global_block: lines(f.elements.global_block.value),
      global_allow: lines(f.elements.global_allow.value)
    };
    if (f.elements.dqs_key.value.trim()) body.spamhaus_dqs_key = f.elements.dqs_key.value.trim();
    try {
      await api("POST", "/api/v1/email/spam-filter", body);
      setStatus("Spam blocklists saved.");
      loadSpamFilter();
    } catch (e) {
      setStatus("Blocklists: " + e.message);
    }
  });
  // Removes only the key: the lists go back as they were saved.
  $("dqsRemoveBtn").addEventListener("click", async () => {
    if (!confirm("Remove the saved Spamhaus DQS key? Spamhaus is then asked through its free public list again.")) return;
    const st = spamFilterSaved;
    try {
      await api("POST", "/api/v1/email/spam-filter", {
        spamhaus_dqs_key: "",
        extra_blocklists: st.extra_blocklists || [],
        global_block: st.global_block || [],
        global_allow: st.global_allow || []
      });
      setStatus("The Spamhaus DQS key was removed.");
      loadSpamFilter();
    } catch (e) {
      setStatus("Blocklists: " + e.message);
    }
  });

  $("refreshEmailBtn").addEventListener("click", refreshEmailHub);
  $("filterMailBtn").addEventListener("click", refreshEmailHub);
  $("flushQueueBtn").addEventListener("click", () => runEmailAction("flush-queue", 0, $("diagAccount").value));

  $("spamCheckForm").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const fd = Object.fromEntries(new FormData(ev.target));
    try {
      const res = await api("POST", "/api/v1/email/spam-check", {
        account: fd.account,
        sender: fd.sender,
        recipient: fd.recipient,
        subject: fd.subject,
        body: fd.body,
        auth_mode: fd.auth_mode,
        source_script: fd.source_script || "",
        record_event: ev.target.elements.record_event.checked
      });
      const rpt = res.report;
      const box = el("div", "check-card");
      const vCls = rpt.verdict === "spam-risk" ? "pill-fail" : rpt.verdict === "caution" ? "pill-warn" : "pill-pass";
      const top = el("div", "card-top");
      top.append(el("strong", "", `Outgoing Score ${(rpt.score_tenths / 10).toFixed(1)}`), el("span", "pill " + vCls, rpt.verdict.toUpperCase()));
      box.append(top);
      (rpt.rules_fired || []).forEach((h) => {
        box.append(el("div", "msg", `${h.rule} (${(h.score_tenths / 10).toFixed(1)}): ${h.reason}`));
      });
      (rpt.fixes || []).forEach((fx) => {
        box.append(el("div", "hint-box", "Fix: " + fx));
      });
      $("spamCheckResult").replaceChildren(box);
      setStatus(res.auto_held_account ? "Spam risk triggered automatic account outbound hold!" : "Outgoing spam check completed.");
      refreshEmailHub();
    } catch (e) {
      setStatus("Error: " + e.message);
    }
  });

  bindJsonForm(
    "mailPolicyForm",
    "/api/v1/email/policy",
    (form) => {
      const fd = Object.fromEntries(new FormData(form));
      return {
        account: fd.account,
        spam_preset: fd.spam_preset,
        greylist: form.elements.greylist.checked,
        outbound_hourly_limit: Number(fd.outbound_hourly_limit),
        outbound_hold: form.elements.outbound_hold.checked,
        dkim_selector: fd.dkim_selector || "default"
      };
    },
    "Central email policy saved cleanly.",
    "",
    refreshEmailHub
  );

  bindJsonForm(
    "createMailboxForm",
    "/api/v1/email/mailbox",
    (form) => {
      const fd = Object.fromEntries(new FormData(form));
      return {
        action: "create",
        account: fd.account,
        email: fd.email,
        password: fd.password,
        quota_mib: Number(fd.quota_mib)
      };
    },
    "Mailbox created cleanly.",
    "",
    refreshEmailHub
  );

  bindJsonForm(
    "createForwarderForm",
    "/api/v1/email/mailbox",
    (form) => {
      const fd = Object.fromEntries(new FormData(form));
      return {
        action: "forwarder-save",
        account: fd.account,
        source: fd.source,
        destinations: (fd.destinations_csv || "").split(",").map((v) => v.trim()).filter(Boolean)
      };
    },
    "Mail forwarder saved.",
    "",
    refreshEmailHub
  );

  bindJsonForm(
    "reportIngestForm",
    "/api/v1/email/reports",
    (form) => Object.fromEntries(new FormData(form)),
    "DMARC / TLS-RPT report processed.",
    "",
    refreshEmailHub
  );

  bindJsonForm(
    "acctActionForm",
    "/api/v1/accounts/action",
    (form) => {
      const fd = Object.fromEntries(new FormData(form));
      return {
        action: fd.action,
        account: fd.account,
        plan: fd.plan || "",
        reason: fd.reason || "",
        password: fd.password || "",
        keep_dns: form.elements.keep_dns.checked
      };
    },
    "Account lifecycle action applied.",
    "",
    refreshAccounts
  );

  bindJsonForm(
    "tlsDomainForm",
    "/api/v1/domains",
    (form) => {
      const fd = Object.fromEntries(new FormData(form));
      return {
        action: "tls",
        account: fd.account,
        domain: fd.domain,
        cert_pem: fd.cert_pem,
        key_pem: fd.key_pem,
        force_https: form.elements.force_https.checked
      };
    },
    "SSL/TLS certificate installed cleanly.",
    ""
  );

  bindJsonForm(
    "removeDomainForm",
    "/api/v1/domains",
    (form) => ({
      action: "remove",
      account: form.elements.account.value,
      domain: form.elements.domain.value
    }),
    "Domain removed safely.",
    ""
  );

  bindJsonForm(
    "sshForm",
    "/api/v1/services",
    (form) => {
      const fd = Object.fromEntries(new FormData(form));
      return {
        kind: "ssh",
        account: fd.account,
        shell: fd.shell,
        ssh_keys: (fd.ssh_keys || "").split(/\r?\n/).map((s) => s.trim()).filter(Boolean),
        keys_only: form.elements.keys_only.checked
      };
    },
    "SSH/SFTP policy updated cleanly.",
    ""
  );

  // --- Alerts (admin) ---

  async function loadAlerts() {
    if (sessionRole !== "admin") return;
    try {
      const [res, cfg] = await Promise.all([api("GET", "/api/v1/alerts"), api("GET", "/api/v1/alerts/settings")]);
      const since = (unix) => new Date(unix * 1000).toLocaleString();
      const items = (res.open || []).map((a) => {
        const card = el("div", "card alert-item");
        card.append(el("span", "badge sev-" + a.severity, a.severity), el("strong", "", " " + a.title));
        if (a.detail) card.append(el("p", "msg", a.detail));
        card.append(el("p", "msg", "Since " + since(a.opened_at)));
        return card;
      });
      $("alertOpen").replaceChildren(...(items.length ? items : [el("p", "msg", "No problems right now.")]));
      showAlertBadge(res.open || []);
      const d = res.delivery;
      $("alertDelivery").textContent = d && d.results
        ? `Last report ${since(d.time)}: ` + Object.entries(d.results).map(([k, v]) => `${k} ${v === "ok" ? "delivered" : "failed (" + v + ")"}`).join(", ")
        : "";
      const st = cfg.settings;
      const f = $("alertForm").elements;
      f.enabled.checked = st.enabled;
      f.emails.value = (st.emails || []).join("\n");
      f.mail_via.value = st.mail_via;
      ["smtp_host", "smtp_port", "smtp_security", "smtp_user", "smtp_from", "telegram_chat", "webhook_url",
        "summary_hour", "disk_warn", "disk_high", "disk_critical", "mail_queue_max", "reminder_hours"].forEach((k) => { f[k].value = st[k] ?? ""; });
      f.daily_summary.checked = st.daily_summary;
      f.smtp_password.value = f.telegram_token.value = f.webhook_secret.value = "";
      f.smtp_password.placeholder = st.smtp_password_set ? "Password: saved (type to replace)" : "Password";
      f.telegram_token.placeholder = st.telegram_token_set ? "Telegram bot token: saved (type to replace)" : "Telegram bot token from @BotFather (optional)";
      f.webhook_secret.placeholder = st.webhook_secret_set ? "Webhook secret: saved (type to replace)" : "Webhook secret, signs each call (optional)";
      showAlertSmtp();
    } catch (e) {
      setStatus("Alerts: " + e.message);
    }
  }

  function showAlertSmtp() {
    document.querySelector(".alert-smtp").classList.toggle("hidden", $("alertForm").elements.mail_via.value !== "smtp");
  }
  $("alertForm").elements.mail_via.addEventListener("change", showAlertSmtp);

  $("alertForm").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const f = ev.target.elements;
    const num = (k) => Number(f[k].value) || 0;
    try {
      await api("POST", "/api/v1/alerts/settings", {
        enabled: f.enabled.checked,
        emails: f.emails.value.split("\n").map((x) => x.trim()).filter(Boolean),
        mail_via: f.mail_via.value,
        smtp_host: f.smtp_host.value, smtp_port: num("smtp_port"), smtp_security: f.smtp_security.value,
        smtp_user: f.smtp_user.value, smtp_password: f.smtp_password.value, smtp_from: f.smtp_from.value,
        telegram_token: f.telegram_token.value, telegram_chat: f.telegram_chat.value,
        webhook_url: f.webhook_url.value, webhook_secret: f.webhook_secret.value,
        daily_summary: f.daily_summary.checked, summary_hour: num("summary_hour"),
        disk_warn: num("disk_warn"), disk_high: num("disk_high"), disk_critical: num("disk_critical"),
        mail_queue_max: num("mail_queue_max"), reminder_hours: num("reminder_hours"),
      });
      setStatus("Alert settings saved.");
      loadAlerts();
    } catch (e) {
      setStatus("Alerts: " + e.message);
    }
  });

  $("alertCheckBtn").addEventListener("click", async () => {
    setStatus("Checking the server…");
    try {
      const r = await api("POST", "/api/v1/alerts/check");
      setStatus(`Checked: ${r.open} open problem(s), ${r.new} new, ${r.solved} solved.`);
      loadAlerts();
      loadBlocklists();
    } catch (e) {
      setStatus("Alerts: " + e.message);
    }
  });

  $("alertTestBtn").addEventListener("click", async () => {
    try {
      const r = await api("POST", "/api/v1/alerts/test");
      setStatus("Test: " + Object.entries(r.results).map(([k, v]) => `${k} ${v === "ok" ? "sent" : "failed: " + v}`).join("; "));
      loadAlerts();
    } catch (e) {
      setStatus("Alerts: " + e.message);
    }
  });

  // The number of open problems on the Monitoring tab, in the colour of the worst.
  function showAlertBadge(open) {
    const worst = ["critical", "high", "warning"].find((s) => open.some((a) => a.severity === s)) || "warning";
    const badge = $("monAlertBadge");
    badge.textContent = String(open.length);
    badge.title = open.length === 1 ? "1 open problem" : `${open.length} open problems`;
    badge.className = "badge sev-" + worst + (open.length ? "" : " hidden");
  }

  // --- Alerts (account owners and resellers): their own accounts' problems ---

  async function loadMyAlerts() {
    if (!sessionRole || sessionRole === "admin") return;
    const mine = sessionRole === "user";
    try {
      const res = await api("GET", "/api/v1/alerts");
      const when = (unix) => new Date(unix * 1000).toLocaleString();
      const item = (a, solved) => {
        const card = el("div", "card alert-item");
        card.append(el("span", "badge sev-" + a.severity, a.severity), el("strong", "", " " + a.title));
        if (!solved && a.detail) card.append(el("p", "msg", a.detail));
        const at = solved ? "Solved " + when(a.resolved_at) : "Since " + when(a.opened_at);
        card.append(el("p", "msg", mine ? at : `Account ${a.account} · ${at}`));
        return card;
      };
      const open = res.open || [];
      const solved = res.resolved || [];
      const h = res.reminder_hours || 0;
      const every = h === 24 ? "once a day" : h % 24 === 0 ? `every ${h / 24} days` : h === 1 ? "every hour" : `every ${h} hours`;
      const mailed = ["when it starts", "when it gets worse"].concat(h > 0 ? [`again ${every} while it lasts`] : [], ["and when it is solved"]);
      $("myAlertIntro").textContent = res.checking === false
        ? (mine ? "Your hosting provider has turned the server's checks off, so problems are not found or mailed now."
          : "An admin has turned the server's checks off, so problems are not found or mailed now.")
        : (mine
          ? "The panel checks your account's disk space and monthly traffic, your sites' certificates, your domains' DNSSEC and your API tokens every 5 minutes."
          : "The panel checks the disk space and monthly traffic of your accounts, their sites' certificates, their domains' DNSSEC and their API tokens every 5 minutes.")
          + " A problem is mailed to you " + mailed.join(", ") + ".";
      $("myAlertOpen").replaceChildren(...(open.length ? open.map((a) => item(a, false))
        : [el("p", "msg", mine ? "Nothing is wrong with your account right now." : "Nothing is wrong with your accounts right now.")]));
      $("myAlertSolved").replaceChildren(...(solved.length ? solved.map((a) => item(a, true)) : [el("p", "msg", "Nothing was solved in the last 7 days.")]));
      showAlertBadge(open);
      const m = res.mail || {};
      $("myAlertMail").checked = !!m.enabled;
      $("myAlertMailOut").textContent = !m.email
        ? "You have no contact address here, so these mails cannot reach you. " + (mine ? "Your hosting provider can add one." : "An admin can add one.")
        : m.enabled ? `They go to ${m.email}.`
          : "They are off. " + (mine ? "Mails about attacks on your account and about new sign-ins still come." : "Mails about new sign-ins to your login still come.");
      $("myAlertsCard").classList.remove("hidden");
    } catch (e) {
      setStatus("Alerts: " + e.message);
    }
  }

  $("myAlertMail").addEventListener("change", async (ev) => {
    const on = ev.target.checked;
    try {
      await api("POST", "/api/v1/alerts/mail", { enabled: on });
      setStatus(on ? "You get mail about these problems again." : "No more mail about these problems.");
    } catch (e) {
      ev.target.checked = !on;
      setStatus("Alerts: " + e.message);
    }
    loadMyAlerts();
  });

  // --- Blocklists and Prometheus metrics (admin) ---

  async function loadBlocklists() {
    if (sessionRole !== "admin") return;
    try {
      const r = await api("GET", "/api/v1/alerts/blocklists");
      if (!r.checked_at) {
        $("blocklistStatus").replaceChildren(el("p", "msg", "Not checked yet: the first check runs with the alert checks once alerts are on."));
        return;
      }
      const states = { listed: ["pill-fail", "listed"], not_listed: ["pill-pass", "not listed"], unknown: ["pill-warn", "not checked"] };
      const rows = (r.results || []).map((x) => {
        const [cls, label] = states[x.state] || ["pill-warn", x.state];
        const link = el("a", "", "Look up");
        link.href = x.lookup;
        link.target = "_blank";
        link.rel = "noopener noreferrer";
        return [x.address, x.list_name, el("span", "pill " + cls, label), x.reason || "", link];
      });
      const parts = [el("p", "msg", `Last check ${fmtTime(r.checked_at)}; the next one runs after ${fmtTime(r.next_at)}.`)];
      if (r.skipped) parts.push(el("p", "msg", `${r.skipped} more public address(es) were left out: at most 32 are checked.`));
      parts.push(rows.length ? table(["Address", "List", "Status", "Details", ""], rows) : el("p", "msg", "This server has no public address to check."));
      $("blocklistStatus").replaceChildren(...parts);
    } catch (e) {
      setStatus("Blocklists: " + e.message);
    }
  }

  function showPrometheus(r) {
    const f = $("promForm").elements;
    f.enabled.checked = r.enabled;
    f.allow_cidrs.value = (r.allow_cidrs || []).join("\n");
    $("promNewTokenBtn").disabled = !r.enabled;
    $("promState").textContent = r.enabled
      ? `On: https://${location.hostname}:2087${r.path}, token made ${fmtTime(r.token_created)}.`
      : "Off: /metrics answers like a page that does not exist.";
    const box = $("promToken");
    if (r.token) {
      box.replaceChildren(
        el("p", "", "The scrape token, shown only now. Put it in a file for Prometheus (authorization: credentials_file); the panel keeps only its fingerprint."),
        el("p", "mono", r.token)
      );
      box.classList.remove("hidden");
    } else if (!r.enabled) {
      box.replaceChildren();
      box.classList.add("hidden");
    }
  }

  async function loadPrometheus() {
    if (sessionRole !== "admin") return;
    try {
      showPrometheus(await api("GET", "/api/v1/monitoring/prometheus"));
    } catch (e) {
      setStatus("Metrics: " + e.message);
    }
  }

  async function savePrometheus(newToken) {
    const f = $("promForm").elements;
    try {
      const r = await api("POST", "/api/v1/monitoring/prometheus", {
        enabled: f.enabled.checked,
        allow_cidrs: f.allow_cidrs.value.split("\n").map((x) => x.trim()).filter(Boolean),
        new_token: newToken,
      });
      showPrometheus(r);
      setStatus(r.token ? "Metrics on. Copy the scrape token now: it is not shown again." : r.enabled ? "Metrics settings saved." : "Metrics off. No scrape token works while they are off.");
    } catch (e) {
      setStatus("Metrics: " + e.message);
    }
  }

  $("promForm").addEventListener("submit", (ev) => {
    ev.preventDefault();
    savePrometheus(false);
  });

  $("promNewTokenBtn").addEventListener("click", () => {
    if (confirm("Make a new scrape token? The current one stops working at once.")) savePrometheus(true);
  });

  async function refreshMonitoring() {
    loadAlerts();
    loadMyAlerts();
    loadBlocklists();
    loadPrometheus();
    try {
      const data = await api("GET", "/api/v1/monitoring");
      const mh = data.mail_health || {};
      $("monAcctsCount").textContent = String(data.accounts_count || 0);
      $("monHeldCount").textContent = String(mh.held_accounts || 0);
      $("monQuarCount").textContent = String(mh.quarantined_mail || 0);
      $("monDelivCount").textContent = String(mh.delivery_issues || 0);
      const rows = data.usage || [];
      if (rows.length === 0) {
        $("monUsageList").textContent = "No provisioned accounts in scope yet.";
        return;
      }
      const fmtMiB = (b) => ((Number(b) || 0) / (1024 * 1024)).toFixed(1) + " MiB";
      const cards = rows.map((u) => {
        const card = el("div", "check-card");
        const top = el("div", "card-top");
        const qCls = u.exceeded_100 ? "pill-fail" : u.warning_80 ? "pill-warn" : "pill-pass";
        top.append(el("strong", "", `${u.user} (${u.domain}) — ${u.plan}`), el("span", "pill " + qCls, `Disk ${u.quota_percent || 0}%`));
        const details = `Disk: ${fmtMiB(u.disk_used_bytes)} / ${u.disk_limit_mib || 0} MiB • DB: ${fmtMiB(u.db_used_bytes)} • Containers: ${u.container_count || 0} (${fmtMiB(u.container_storage_bytes)}) • BW: ${fmtMiB(u.monthly_bandwidth_bytes)}`;
        card.append(top, el("div", "msg", details));
        if (u.cgroup) {
          card.append(el("div", "mono", `Cgroup RAM=${fmtMiB(u.cgroup.memory_current_bytes)}, PIDs=${u.cgroup.pids_current || 0}, OOMKills=${u.cgroup.oom_kill_count || 0}, CPU=${u.cgroup.cpu_usage_usec || 0}us`));
        }
        return card;
      });
      $("monUsageList").replaceChildren(...cards);
    } catch (e) {
      $("monUsageList").textContent = "Monitoring error: " + e.message;
    }
  }

  $("refreshMonBtn").addEventListener("click", refreshMonitoring);

  bindJsonForm(
    "cronForm",
    "/api/v1/services",
    (form) => {
      const fd = Object.fromEntries(new FormData(form));
      return {
        kind: "cron",
        account: fd.account,
        jobs: [{ Name: fd.name, Schedule: fd.schedule, Command: fd.command }]
      };
    },
    "Account cron job configured safely.",
    ""
  );

  // --- Host firewall (admins): rules on trial, profiles, country blocks ---

  // ISO 3166-1 codes and names (and XK, which DB-IP uses for Kosovo).
  const COUNTRIES = ("AD Andorra|AE United Arab Emirates|AF Afghanistan|AG Antigua and Barbuda|AI Anguilla|AL Albania|" +
    "AM Armenia|AO Angola|AQ Antarctica|AR Argentina|AS American Samoa|AT Austria|AU Australia|AW Aruba|AX Åland Islands|" +
    "AZ Azerbaijan|BA Bosnia and Herzegovina|BB Barbados|BD Bangladesh|BE Belgium|BF Burkina Faso|BG Bulgaria|BH Bahrain|" +
    "BI Burundi|BJ Benin|BL Saint Barthélemy|BM Bermuda|BN Brunei|BO Bolivia|BQ Caribbean Netherlands|BR Brazil|BS Bahamas|" +
    "BT Bhutan|BV Bouvet Island|BW Botswana|BY Belarus|BZ Belize|CA Canada|CC Cocos (Keeling) Islands|CD DR Congo|" +
    "CF Central African Republic|CG Congo|CH Switzerland|CI Côte d'Ivoire|CK Cook Islands|CL Chile|CM Cameroon|CN China|" +
    "CO Colombia|CR Costa Rica|CU Cuba|CV Cape Verde|CW Curaçao|CX Christmas Island|CY Cyprus|CZ Czechia|DE Germany|" +
    "DJ Djibouti|DK Denmark|DM Dominica|DO Dominican Republic|DZ Algeria|EC Ecuador|EE Estonia|EG Egypt|EH Western Sahara|" +
    "ER Eritrea|ES Spain|ET Ethiopia|FI Finland|FJ Fiji|FK Falkland Islands|FM Micronesia|FO Faroe Islands|FR France|" +
    "GA Gabon|GB United Kingdom|GD Grenada|GE Georgia|GF French Guiana|GG Guernsey|GH Ghana|GI Gibraltar|GL Greenland|" +
    "GM Gambia|GN Guinea|GP Guadeloupe|GQ Equatorial Guinea|GR Greece|GS South Georgia and the South Sandwich Islands|" +
    "GT Guatemala|GU Guam|GW Guinea-Bissau|GY Guyana|HK Hong Kong|HM Heard Island and McDonald Islands|HN Honduras|" +
    "HR Croatia|HT Haiti|HU Hungary|ID Indonesia|IE Ireland|IL Israel|IM Isle of Man|IN India|IO British Indian Ocean Territory|" +
    "IQ Iraq|IR Iran|IS Iceland|IT Italy|JE Jersey|JM Jamaica|JO Jordan|JP Japan|KE Kenya|KG Kyrgyzstan|KH Cambodia|" +
    "KI Kiribati|KM Comoros|KN Saint Kitts and Nevis|KP North Korea|KR South Korea|KW Kuwait|KY Cayman Islands|KZ Kazakhstan|" +
    "LA Laos|LB Lebanon|LC Saint Lucia|LI Liechtenstein|LK Sri Lanka|LR Liberia|LS Lesotho|LT Lithuania|LU Luxembourg|" +
    "LV Latvia|LY Libya|MA Morocco|MC Monaco|MD Moldova|ME Montenegro|MF Saint Martin|MG Madagascar|MH Marshall Islands|" +
    "MK North Macedonia|ML Mali|MM Myanmar|MN Mongolia|MO Macao|MP Northern Mariana Islands|MQ Martinique|MR Mauritania|" +
    "MS Montserrat|MT Malta|MU Mauritius|MV Maldives|MW Malawi|MX Mexico|MY Malaysia|MZ Mozambique|NA Namibia|" +
    "NC New Caledonia|NE Niger|NF Norfolk Island|NG Nigeria|NI Nicaragua|NL Netherlands|NO Norway|NP Nepal|NR Nauru|NU Niue|" +
    "NZ New Zealand|OM Oman|PA Panama|PE Peru|PF French Polynesia|PG Papua New Guinea|PH Philippines|PK Pakistan|PL Poland|" +
    "PM Saint Pierre and Miquelon|PN Pitcairn Islands|PR Puerto Rico|PS Palestine|PT Portugal|PW Palau|PY Paraguay|QA Qatar|" +
    "RE Réunion|RO Romania|RS Serbia|RU Russia|RW Rwanda|SA Saudi Arabia|SB Solomon Islands|SC Seychelles|SD Sudan|" +
    "SE Sweden|SG Singapore|SH Saint Helena|SI Slovenia|SJ Svalbard and Jan Mayen|SK Slovakia|SL Sierra Leone|SM San Marino|" +
    "SN Senegal|SO Somalia|SR Suriname|SS South Sudan|ST São Tomé and Príncipe|SV El Salvador|SX Sint Maarten|SY Syria|" +
    "SZ Eswatini|TC Turks and Caicos Islands|TD Chad|TF French Southern Territories|TG Togo|TH Thailand|TJ Tajikistan|" +
    "TK Tokelau|TL Timor-Leste|TM Turkmenistan|TN Tunisia|TO Tonga|TR Türkiye|TT Trinidad and Tobago|TV Tuvalu|TW Taiwan|" +
    "TZ Tanzania|UA Ukraine|UG Uganda|UM U.S. Minor Outlying Islands|US United States|UY Uruguay|UZ Uzbekistan|" +
    "VA Vatican City|VC Saint Vincent and the Grenadines|VE Venezuela|VG British Virgin Islands|VI U.S. Virgin Islands|" +
    "VN Vietnam|VU Vanuatu|WF Wallis and Futuna|WS Samoa|XK Kosovo|YE Yemen|YT Mayotte|ZA South Africa|ZM Zambia|ZW Zimbabwe")
    .split("|").map((s) => [s.slice(0, 2), s.slice(3)]);
  const countryNames = new Map(COUNTRIES);
  const countryLabel = (cc) => `${countryNames.get(cc) || cc} (${cc})`;

  // The panel port this browser uses: the agent checks that a new
  // connection from this address to it would get through the new rules.
  const panelPort = () => Number(location.port) || (location.protocol === "http:" ? 80 : 443);

  let fwTrial = null;
  let fwTimer = 0;
  let fwRetries = 0;
  let fwTrialSecs = 120;
  // Edits in the form stay until they are applied or the admin refreshes.
  let fwDirty = false;
  const fw = $("fwForm").elements;
  $("fwForm").addEventListener("input", () => {
    fwDirty = true;
  });
  $("fwForm").addEventListener("change", () => {
    fwDirty = true;
  });

  fw.BlockedCountries.replaceChildren(...COUNTRIES.map(([cc]) => {
    const o = el("option", "", countryLabel(cc));
    o.value = cc;
    return o;
  }));

  function fwShowBlocked() {
    const picked = Array.from(fw.BlockedCountries.selectedOptions, (o) => countryLabel(o.value));
    $("fwBlockedSummary").textContent = picked.length ? "Blocking: " + picked.join(", ") : "No country blocked.";
  }
  fw.BlockedCountries.addEventListener("change", fwShowBlocked);

  const listOf = (text) => String(text || "").split(/[\s,]+/).filter(Boolean);
  function portsOf(text, what) {
    return listOf(text).map((p) => {
      const n = Number(p);
      if (!Number.isInteger(n) || n < 1 || n > 65535) throw new Error(`${what}: "${p}" is not a port number`);
      return n;
    });
  }

  function fwSpecFromForm() {
    const port = (name, what) => {
      const n = Number(fw[name].value);
      if (!Number.isInteger(n) || n < 1 || n > 65535) throw new Error(what + " must be a port number");
      return n;
    };
    return {
      SshPort: port("SshPort", "The SSH port"),
      UserPanelPort: port("UserPanelPort", "The user panel port"),
      AdminPanelPort: port("AdminPanelPort", "The admin panel port"),
      WebmailPort: port("WebmailPort", "The webmail port"),
      TcpPorts: portsOf(fw.TcpPorts.value, "Open TCP ports"),
      UdpPorts: portsOf(fw.UdpPorts.value, "Open UDP ports"),
      AdminAllowCidrs: listOf(fw.AdminAllowCidrs.value),
      EnableFtpPassive: fw.EnableFtpPassive.checked,
      RestrictOutboundSmtp: fw.RestrictOutboundSmtp.checked,
      BlockedCountries: Array.from(fw.BlockedCountries.selectedOptions, (o) => o.value),
      CountryScope: fw.CountryScope.value,
      CountryAllowCidrs: listOf(fw.CountryAllowCidrs.value)
    };
  }

  function fwFillForm(spec) {
    ["SshPort", "UserPanelPort", "AdminPanelPort", "WebmailPort"].forEach((k) => {
      fw[k].value = String(spec[k] || fw[k].defaultValue);
    });
    fw.TcpPorts.value = (spec.TcpPorts || []).join(", ");
    fw.UdpPorts.value = (spec.UdpPorts || []).join(", ");
    fw.AdminAllowCidrs.value = (spec.AdminAllowCidrs || []).join(", ");
    fw.EnableFtpPassive.checked = !!spec.EnableFtpPassive;
    fw.RestrictOutboundSmtp.checked = spec.RestrictOutboundSmtp !== false;
    fw.CountryScope.value = spec.CountryScope === "logins" ? "logins" : "all";
    fw.CountryAllowCidrs.value = (spec.CountryAllowCidrs || []).join(", ");
    const blocked = new Set(spec.BlockedCountries || []);
    blocked.forEach((cc) => {
      // A code the list here lacks still shows.
      if (!countryNames.has(cc) && !Array.from(fw.BlockedCountries.options).some((o) => o.value === cc)) {
        const o = el("option", "", cc);
        o.value = cc;
        fw.BlockedCountries.appendChild(o);
      }
    });
    Array.from(fw.BlockedCountries.options).forEach((o) => {
      o.selected = blocked.has(o.value);
    });
    fwShowBlocked();
  }

  function fwShowCheck(warnings, counts) {
    const box = $("fwWarnings");
    box.replaceChildren(...(warnings || []).map((w) => el("div", "", "Warning: " + w)));
    const sizes = Object.entries(counts || {}).map(([cc, n]) => `${countryLabel(cc)} ${n[0]} IPv4 and ${n[1]} IPv6`);
    if (sizes.length) box.appendChild(el("div", "", "Address ranges blocked: " + sizes.join("; ") + "."));
  }

  function fwTick() {
    if (!fwTrial) return;
    const left = Math.max(0, Math.round((fwTrial.endsAt - performance.now()) / 1000));
    const what = fwTrial.label ? `The firewall rules of profile "${fwTrial.label}"` : "New firewall rules";
    $("fwTrialText").textContent = left > 0
      ? `${what} are on trial. Unless you keep them, the server puts the previous rules back in ${left} s.`
      : "The trial is over: the server is putting the previous rules back.";
    if (left === 0) {
      clearInterval(fwTimer);
      setTimeout(loadFirewall, 5000);
    }
  }

  function fwSummary(spec) {
    const s = spec || {};
    const parts = [`SSH ${s.SshPort || 22}`];
    const admin = (s.AdminAllowCidrs || []).length;
    parts.push(admin ? `admin panel from ${admin} network(s)` : "admin panel from anywhere");
    const cc = (s.BlockedCountries || []).length;
    if (cc) parts.push(`${cc} countr${cc === 1 ? "y" : "ies"} blocked${s.CountryScope === "logins" ? " (logins)" : ""}`);
    return parts.join(", ");
  }

  function fwRenderCountries(st) {
    const lines = [];
    const d = st.countries;
    if (!d) {
      lines.push("No country data yet: download it before blocking countries.");
    } else if (d.error) {
      lines.push("The kept country data cannot be read: " + d.error);
    } else {
      lines.push(`Release ${d.release}, downloaded ${fmtTime(d.fetched)}: ${d.countries} countries, ${d.ranges_v4} IPv4 and ${d.ranges_v6} IPv6 ranges.`);
    }
    const u = st.update;
    if (u) {
      lines.push(u.ok ? `Last checked ${fmtTime(u.attempted)}: release ${u.release}.`
        : `The update of ${fmtTime(u.attempted)} failed: ${u.error}. The kept data stays in use.`);
    }
    const c = st.committed;
    const blocked = (c && c.spec && c.spec.BlockedCountries) || [];
    if (blocked.length) {
      const counts = c.counts || {};
      lines.push("Blocked now: " + blocked.map((cc) => {
        const n = counts[cc] || [0, 0];
        return `${countryLabel(cc)}, ${n[0]} IPv4 and ${n[1]} IPv6 ranges`;
      }).join("; ") + (c.spec.CountryScope === "logins" ? " (logins only)." : "."));
    } else {
      lines.push("No country is blocked.");
    }
    $("fwCountries").replaceChildren(...lines.map((l) => el("div", "", l)));
  }

  function fwRenderProfiles(list, active) {
    const rows = (list || []).map((p) => {
      const actions = el("span");
      actions.append(
        button("Apply", () => fwSend("/api/v1/firewall/profiles/apply", { name: p.name, port: panelPort() }, `Profile "${p.name}"`)),
        button("Edit", () => {
          fwFillForm(p.spec || {});
          fwDirty = true;
          $("fwProfileForm").elements.name.value = p.name;
          setStatus(`Profile "${p.name}" is in the form: change it, then apply it or save it again.`);
        }),
        button("Delete", async () => {
          if (!confirm(`Delete the profile "${p.name}"? The rules in force do not change.`)) return;
          try {
            await api("POST", "/api/v1/firewall/profiles/delete", { name: p.name });
            setStatus(`Profile "${p.name}" deleted.`);
          } catch (e) {
            setStatus("Firewall: " + e.message);
          }
          loadFirewall();
        })
      );
      return [p.name + (p.name === active ? " (in force)" : ""), fwSummary(p.spec), fmtTime(p.updated_at), p.updated_by, actions];
    });
    fill("fwProfiles", rows.length ? table(["Profile", "Rules", "Saved", "By", ""], rows)
      : el("span", "msg", "No profiles yet. Save the rules above under a name to switch to them with one click."));
  }

  function fwRender(res) {
    const st = res.status || {};
    fwTrialSecs = st.trial_secs || fwTrialSecs;
    const c = st.committed;
    const lines = [];
    if (st.managed === false) lines.push("This server's agent does not load firewall rules (ManageFirewall is off): changes are only recorded.");
    if (c) {
      lines.push(`The confirmed rules were kept ${fmtTime(c.at)}${c.label ? ` (profile "${c.label}")` : ""}.`);
      if (c.country_error) lines.push("They run without their country blocks: " + c.country_error);
    } else if (st.legacy) {
      lines.push("Rules from an older AdiosPanel release are in force; applying rules here replaces them.");
    } else {
      lines.push("No AdiosPanel firewall rules are in force yet.");
    }
    lines.push(`Your address: ${res.client_ip}.`);
    $("fwStatusOut").textContent = lines.join(" ");
    const u = st.last_undone;
    $("fwLastUndo").textContent = u ? `Last undone ${fmtTime(u.at)}${u.label ? ` (profile "${u.label}")` : ""}: ${u.reason}.` : "";
    clearInterval(fwTimer);
    const t = st.trial;
    if (t) {
      const left = Math.max(0, (t.deadline || 0) - (st.now || 0));
      fwTrial = { id: t.id, label: t.label || "", endsAt: performance.now() + left * 1000 };
      $("fwTrial").classList.remove("hidden");
      fwTick();
      if (left > 0) fwTimer = setInterval(fwTick, 1000);
    } else {
      fwTrial = null;
      $("fwTrial").classList.add("hidden");
    }
    const live = (t && t.spec) || (c && c.spec);
    if (live && !fwDirty) fwFillForm(live);
    fwRenderCountries(st);
    fwRenderProfiles(res.profiles, c && c.label);
  }

  async function loadFirewall() {
    if (sessionRole !== "admin") return;
    try {
      const res = await api("GET", "/api/v1/firewall");
      fwRetries = 0;
      fwRender(res);
    } catch (e) {
      $("fwStatusOut").textContent = "Firewall: " + e.message;
      // While rules are on trial the page may not reach the panel for a
      // moment; it asks again until the server has undone them.
      if (fwTrial && fwRetries++ < 24) setTimeout(loadFirewall, 5000);
    }
  }

  // Applies rules or a profile on trial. Rules that would shut this
  // address out are refused until the admin agrees.
  async function fwSend(path, body, what) {
    try {
      let res;
      try {
        res = await api("POST", path, body);
      } catch (e) {
        if (!(e.data && e.data.lockout)) throw e;
        const why = (e.data.warnings || []).join("\n");
        if (!confirm(`${why}\n\nApply them anyway? You then have ${fwTrialSecs} s to keep them from an address they let in; otherwise the server undoes them by itself.`)) {
          setStatus("Nothing changed.");
          return;
        }
        res = await api("POST", path, Object.assign({}, body, { accept_lockout: true }));
      }
      fwDirty = false;
      fwShowCheck(res.warnings);
      setStatus(`${what} on trial: keep them within ${Math.round(fwTrialSecs / 60)} minutes, or they are undone.`);
    } catch (e) {
      setStatus("Firewall: " + e.message);
    }
    loadFirewall();
  }

  $("fwForm").addEventListener("submit", (ev) => {
    ev.preventDefault();
    let spec;
    try {
      spec = fwSpecFromForm();
    } catch (e) {
      setStatus("Firewall: " + e.message);
      return;
    }
    fwSend("/api/v1/firewall", { spec, port: panelPort() }, "The new rules are");
  });

  $("fwCheckBtn").addEventListener("click", async () => {
    try {
      const res = await api("POST", "/api/v1/firewall", { spec: fwSpecFromForm(), port: panelPort(), dry_run: true });
      fwShowCheck(res.warnings, res.counts);
      setStatus(res.lockout ? "These rules would shut your address out of the panel." : "The rules check out; nothing was changed.");
    } catch (e) {
      setStatus("Firewall: " + e.message);
    }
  });

  $("fwKeepBtn").addEventListener("click", async () => {
    if (!fwTrial) return;
    try {
      await api("POST", "/api/v1/firewall/confirm", { trial: fwTrial.id, port: panelPort() });
      fwDirty = false;
      setStatus("The new firewall rules are kept.");
    } catch (e) {
      setStatus("Firewall: " + e.message);
    }
    loadFirewall();
  });

  $("fwUndoBtn").addEventListener("click", async () => {
    if (!fwTrial) return;
    try {
      await api("POST", "/api/v1/firewall/undo", { trial: fwTrial.id });
      fwDirty = false;
      setStatus("The previous firewall rules are back.");
    } catch (e) {
      setStatus("Firewall: " + e.message);
    }
    loadFirewall();
  });

  $("fwProfileForm").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const name = ev.target.elements.name.value.trim();
    try {
      await api("POST", "/api/v1/firewall/profiles", { name, spec: fwSpecFromForm() });
      setStatus(`Profile "${name}" saved. Apply it from the list to put it in force.`);
      ev.target.reset();
    } catch (e) {
      setStatus("Firewall: " + e.message);
    }
    loadFirewall();
  });

  $("fwCountriesBtn").addEventListener("click", async () => {
    try {
      const res = await api("POST", "/api/v1/firewall/countries/update", {});
      setStatus(res.started ? "The country data is downloading in the background; refresh in a minute."
        : "This server's agent starts no background jobs (ManageServices is off).");
    } catch (e) {
      setStatus("Firewall: " + e.message);
    }
  });

  $("fwRefreshBtn").addEventListener("click", () => {
    fwDirty = false;
    loadFirewall();
  });
  fwShowBlocked();

  api("GET", "/api/v1/auth/me").then(enterSession).catch(() => {});
})();

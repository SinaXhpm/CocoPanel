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
      throw new Error(data.error || ("HTTP " + res.status));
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
    if (name === "email") {
      refreshEmailHub();
    } else if (name === "monitoring") {
      refreshMonitoring();
    }
  }

  function showEmailView(name) {
    document.querySelectorAll(".subtab").forEach((b) => {
      b.classList.toggle("active", b.dataset.emailView === name);
    });
    document.querySelectorAll(".email-subview").forEach((v) => {
      v.classList.toggle("hidden", v.id !== "email-view-" + name);
    });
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
        ["diagAccount", "spamAccount", "policyAccount", "mbAccount", "fwdAccount", "rptAccount"].forEach((id) => {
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
    csrfToken = info.csrf_token || "";
    sessionRole = info.role || "";
    $("loginView").classList.add("hidden");
    $("appView").classList.remove("hidden");
    $("navControls").classList.remove("hidden");
    $("roleBadge").textContent = `${info.username} (${info.role})`;
    $("roleBadge").classList.remove("hidden");
    refreshAccounts();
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
    } catch (e) {
      setStatus("Error: " + e.message);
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
      const data = await api("GET", `/api/v1/email/overview?q=${q}&direction=${dir}&status=${st}`);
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
        card.append(top, delBtn);
        return card;
      });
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
      const splitList = (s) => (s || "").split(",").map((v) => v.trim()).filter(Boolean);
      return {
        account: fd.account,
        spam_preset: fd.spam_preset,
        greylist: form.elements.greylist.checked,
        outbound_hourly_limit: Number(fd.outbound_hourly_limit),
        outbound_hold: form.elements.outbound_hold.checked,
        dkim_selector: fd.dkim_selector || "default",
        allowlist: splitList(fd.allowlist_csv),
        blocklist: splitList(fd.blocklist_csv)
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

  async function refreshMonitoring() {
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

  bindJsonForm(
    "firewallForm",
    "/api/v1/services",
    (form) => {
      const fd = Object.fromEntries(new FormData(form));
      return {
        kind: "firewall",
        firewall: {
          SshPort: Number(fd.ssh_port),
          UserPanelPort: Number(fd.user_panel_port),
          AdminPanelPort: Number(fd.admin_panel_port),
          WebmailPort: Number(fd.webmail_port),
          AdminAllowCidrs: (fd.admin_allow_cidrs || "").split(",").map((s) => s.trim()).filter(Boolean),
          RestrictOutboundSmtp: form.elements.restrict_outbound_smtp.checked
        }
      };
    },
    "Host nftables firewall applied cleanly.",
    ""
  );

  api("GET", "/api/v1/auth/me").then(enterSession).catch(() => {});
})();

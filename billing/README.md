# Running the billing inventory service

> **Installed servers use the panel instead.** Since December 2026 the panel itself serves the WHM API 1 (`/json-api/` on 2087) and DirectAdmin API (`/CMD_` on 2222) calls below, with an admin's or reseller's panel API token as the credential, so accounts a billing system creates appear in the panel and get their login. See "Billing systems" in `cmd/adios-panel/README.md`. This standalone service remains for publishing inventory from elsewhere.

`adios-billing` exposes reseller-scoped inventory over the WHM API 1 and DirectAdmin legacy HTTP formats. Each process serves one protocol. Both can read the same SQLite WAL database. The executable starts listening only when invoked with `serve`. It accepts TLS connections directly and checks the client's socket address against the credential's CIDR. Deploy it where that address identifies the billing client. Forwarded-IP headers do not participate in authentication.

## Publish account inventory

Build on a development or CI machine with Go 1.26 or newer. Install the resulting binary for an unprivileged service account. Run the following examples as that account in a disposable Debian guest.

```sh
go build -o adios-billing ./cmd/adios-billing
state="$HOME/adios-billing-state"
mkdir -m 700 -p "$state"
./adios-billing publish -state "$state" < snapshot.json
```

The publisher supplies a complete observed inventory for one owner and a timestamp in RFC3339 format. For example, this synthetic snapshot publishes one plan and one account with 1.5 MiB of disk usage. Monthly account counters apply to the observation month in the service's local timezone. The publisher must provide fresh measurements for subsequent periods.

```json
{
  "Owner": "seller",
  "AsOf": "2026-12-01T12:00:00Z",
  "Plans": [{"Name": "small", "Permissions": {"Creatable": true, "Viewable": true},
             "Limits": {"DiskMiB": 256, "MonthlyTrafficMiB": -1, "FTPAccounts": 0}}],
  "Accounts": [{
    "User": "alice", "Owner": "seller", "Domain": "alice.example.test",
    "Plan": "small", "Role": "user", "Disk": {"UsedBytes": 1572864, "LimitMiB": 256},
    "MonthlyBandwidthBytes": 2097152
  }],
  "ResellerIPs": ["192.0.2.10"],
  "Reports": [{
    "Year": 2026, "Month": 12, "Reseller": "seller",
    "Accounts": [{
      "Account": {"User": "alice", "Owner": "seller", "Domain": "alice.example.test"},
      "Bytes": 2097152, "LimitBytes": 1073741824
    }]
  }]
}
```

Publishing replaces that owner's current account and plan lists atomically. A report replaces the specified month. Other months remain available. Retrying an identical publication succeeds. The store rejects conflicting snapshots with the same timestamp, older publications, duplicate accounts and foreign-owner records. An omitted IP list means its data is unavailable. An empty list means the reseller has no assigned addresses.

Plan limits support disk space, monthly traffic, mailboxes, databases, FTP accounts and subdomains. A limit of zero denies allocation, -1 means unlimited, and omission means the publisher has no observation. Set `Reseller` to true for a DirectAdmin reseller package. Reseller and ordinary packages have separate namespacing. WHM package permission filters require explicit permission observations.

## Issue credentials and serve

Use the real billing client address and an appropriate expiry. Each `issue` command prints a random token once. Supply it to the billing client as the WHM token or DirectAdmin login key. Only its SHA-256 digest is stored. The following example permits read operations from localhost.

```sh
./adios-billing issue -state "$state" -owner seller -protocol whm \
  -cidr 127.0.0.1/32 -expires 2027-01-01T00:00:00Z \
  -commands listaccts,listpkgs,accountsummary,showbw
./adios-billing issue -state "$state" -owner seller -protocol directadmin \
  -cidr 127.0.0.1/32 -expires 2027-01-01T00:00:00Z \
  -commands API_LOGIN_TEST,API_PACKAGES_USER,API_SHOW_USERS,API_SHOW_USER_CONFIG,API_SHOW_USER_USAGE,API_SHOW_RESELLER_IPS
```

Start each listener in its own service process. Supply a certificate valid for the hostname used by the billing client.

```sh
./adios-billing serve -state "$state" -protocol whm -listen 127.0.0.1:2087 -cert chain.pem -key key.pem
./adios-billing serve -state "$state" -protocol directadmin -listen 127.0.0.1:2222 -cert chain.pem -key key.pem
```

### Share the management listener on 2087

When management nginx owns port 2087, use systemd socket activation for the WHM backend. The example assumes dedicated OS accounts named `adios-billing` and `adios-management-nginx`. Only the management nginx worker may connect to this socket. Keep customer nginx under a separate UID.

Use the following settings in `adios-billing-whm.socket`.

```ini
[Socket]
ListenStream=/run/adios-billing-whm.sock
SocketUser=adios-management-nginx
SocketMode=0600
RemoveOnStop=yes

[Install]
WantedBy=sockets.target
```

In the matching `adios-billing-whm.service`, systemd passes the listening descriptor to the unprivileged inventory process.

```ini
[Service]
User=adios-billing
StateDirectory=adios-billing
StateDirectoryMode=0700
ExecStart=/usr/bin/adios-billing serve -state /var/lib/adios-billing -protocol whm -systemd-socket
NoNewPrivileges=yes
```

Add this location inside the management TLS server. Publish snapshots and issue tokens using the same state directory as the service. Start the socket unit to opt in. The proxy replaces the client-address header with the connected client's address. Using the connection address assumes WHMCS connects directly to management nginx.

```nginx
location /json-api/ {
    access_log off;
    proxy_set_header X-Adios-Client-IP $remote_addr;
    proxy_pass http://unix:/run/adios-billing-whm.sock;
}
```

`adios-billing revoke -state "$state" -owner seller -protocol whm` immediately invalidates all WHM inventory tokens for that reseller. DirectAdmin tokens have a separate scope.

## Integration status

For quota-backed package changes, add `-quota-socket /run/adios-quota.sock` to each enabled listener and issue a credential with the WHM `changepackage` or DirectAdmin `API_MODIFY_USER` grant. Run the listener as the panel UID configured in the agent. Set the agent policy's `Owners` map to the reseller for each eligible account, for example `"Owners":{"alice":"seller"}`. Root policy and published inventory must agree on the target disk limit. See the [quota agent setup](../cmd/adios-quota-agent/README.md).

Changes apply to existing ordinary accounts whose source and target packages have matching published limits for bandwidth, mailboxes, databases, FTP accounts and subdomains. The agent applies the target plan's disk and inode ceilings. A billing disk limit of -1 maps to an unlimited kernel quota. A zero-byte billing allowance cannot be enforced by this backend.

The service persists a generation before dispatch, rechecks the credential and ownership, and publishes the new plan and disk ceiling after the agent confirms. Retry the same package after a lost response. An identical inventory publication remains safe to retry. New observations must postdate overlapping package changes.

For full account lifecycle orchestration (`createacct`/`API_ACCOUNT_USER`, `suspendacct`/`unsuspendacct`/`removeacct`/`API_SELECT_USERS`, `changepackage`/`API_MODIFY_USER`, and `passwd`/`API_USER_PASSWD`), pass `-agent-socket /run/adios-agent.sock -identity-dir /var/lib/adios-account-id` to `adios-billing serve` and issue tokens with `-commands all` (or `-full-lifecycle` on `whmcs-connect`). `internal/agentclient` hashes billing passwords in-memory into `$6$` SHA-512 crypt shadows without persisting secrets or hashes in `billing.sqlite3`. Live usage metering feedback, SSO tokens, and licensed WHMCS integration tests remain pending.

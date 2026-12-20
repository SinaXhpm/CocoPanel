# Suspend or resume customer websites

`coco-web-access` is an unprivileged Linux command for the panel operator. It controls incoming HTTP and HTTPS requests for a tenant project. The PHP-FPM pool continues running. Existing connections, mail, databases, shell access and billing account status have separate lifecycles.

Build with `CGO_ENABLED=0 go build -o coco-web-access ./cmd/coco-web-access`. Create the persistent state directory once, substituting the panel's service account.

```sh
install -d -o coco-panel -g coco-panel -m 0711 /var/lib/coco-web-access
```

Use the tenant's immutable numeric project ID. Generate the ingress rule with `coco-web-access nginx -project 701`. Install the resulting directives at the start of every customer-facing nginx `server` block for that project, including HTTPS and aliases, before other server-level rewrites or returns. Validate the customer configuration with `nginx -t` and reload the customer instance. Keep the management listener independent.

Run transitions as the panel service account.

```sh
coco-web-access resume  -project 701 -generation 1
coco-web-access suspend -project 701 -generation 2
coco-web-access resume  -project 701 -generation 3
coco-web-access status  -project 701
```

A missing record denies access. Each transition replaces one file atomically and syncs its directory before reporting success. Its contents hold the generation, and its execute bit lets nginx test the decision without opening or running the file. The generated rule disables the nginx open-file cache at server scope so the next request sees the transition. A retry of the same generation and decision succeeds. Older generations and conflicting decisions fail.

Keep the state directory and its parents outside tenant-writable paths. Give nginx traversal access to every parent. Use the same `-state` path when generating rules and applying transitions. Keep project IDs dedicated to their original tenants.

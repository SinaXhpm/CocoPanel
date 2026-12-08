# Plan PHP-FPM pools

Build with `go build -o adios-fpm-plan ./cmd/adios-fpm-plan`. Run `adios-fpm-plan < budgets.json` as an ordinary user. It writes one JSON row per account and PHP version with suggested `pm` and `pm.max_children` settings.

```json
{
  "hostMiB": 2048,
  "reserveMiB": 768,
  "accounts": [
    {
      "name": "alice", "limitMiB": 768, "reserveMiB": 128,
      "pools": [
        {"phpVersion": "8.3", "budgetMiB": 320, "reserveMiB": 64, "workerMiB": 96, "concurrencyCap": 4},
        {"phpVersion": "8.4", "budgetMiB": 320, "reserveMiB": 64, "workerMiB": 80, "concurrencyCap": 4}
      ]
    },
    {
      "name": "bob", "limitMiB": 512, "reserveMiB": 96,
      "pools": [
        {"phpVersion": "8.4", "budgetMiB": 384, "reserveMiB": 64, "workerMiB": 80, "concurrencyCap": 8, "pinnedMaxChildren": 2}
      ]
    }
  ]
}
```

In this example Alice's pools receive two and three on-demand workers. Bob's pin limits his pool to two. The host reserve covers the OS and shared services. Account reserves cover account nginx and other tenant processes. A pool reserve covers its master, shared allocations such as OPcache and safety margin. Supply representative incremental memory per busy worker with headroom, measured for that workload and PHP version. Measure shared memory once.

The planner checks that all declared account limits fit simultaneously after the host reserve and that all pool budgets fit after each account reserve. It takes the smaller of the concurrency cap and the available pool memory divided by worker size, rounding down. An infeasible pin or a pool unable to fit one worker rejects the entire plan. Pass an empty pools array to budget for an account running no PHP. Planning reads its inputs from stdin. Applying configurations and collecting live worker measurements are separate operations.

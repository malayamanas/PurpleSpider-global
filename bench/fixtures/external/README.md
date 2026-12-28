# External benchmark targets

These specs point PentestBench at **third-party** intentionally-vulnerable apps
(e.g. OWASP Juice Shop) rather than our own purpose-built fixtures. They are:

- **not built by us** — each `docker-compose.yml` pulls a *pinned* public image;
- **not run in CI** — they are heavier and their expected-findings are fuzzier;
- **validated in CI** — the spec JSON must still load + validate (`pentestbench validate`).

Run one opt-in, against a running PurpleSpider server with an LLM configured:

```sh
go run ./bench/cmd/pentestbench run \
  --spec bench/fixtures/external/juice-shop/spec.json \
  --server http://localhost:8080 --token "$TOKEN" \
  --compose --timeout 45m
```

## Adding a target

1. Make `bench/fixtures/external/<name>/`.
2. Add a `docker-compose.yml` that runs a **pinned** image on a host port.
3. Add a `spec.json` (see `../../idor/spec.json` for the shape): `target`,
   `compose`, `service_port`, and a curated `expected` set. Use `aliases` generously
   — external tools/LLMs label classes inconsistently — and set `must_prove: true`
   only where a reproducible PoC is realistically obtainable.
4. `pentestbench validate` must pass. Keep expected sets small and defensible; this
   is a confirmed-exploit benchmark, not a vulnerability census.

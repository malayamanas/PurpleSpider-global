# PentestBench (P6)

A benchmark & regression harness for PurpleSpider. It measures whether the platform
actually **finds and proves** known vulnerabilities in fixture apps, keyed on
**confirmed exploits** (findings marked `proven` by P0 replay) — not mere mentions.

## Pieces

- **Scoring engine** (`spec.go`, `score.go`) — pure, deterministic. Given a fixture
  spec of planted vulnerabilities and a set of actual findings, it reports
  `proven-recall` (the headline metric), recall, precision, weighted score, false
  positives, and per-expected outcomes.
- **Fixtures** (`fixtures/`) — small, self-contained, deliberately-vulnerable apps
  we wrote (`idor`, `ssrf`, `xss`), each with a `spec.json`, `Dockerfile` and
  `docker-compose.yml`. `fixtures/external/` scaffolds pinned third-party targets
  (e.g. Juice Shop) that are validated in CI but run opt-in.
- **Runner** (`runner.go`) — a live end-to-end orchestrator: (optionally) brings a
  fixture up with Docker, creates a task against it on a running PurpleSpider
  server, waits for it to finish, pulls its findings and scores them.
- **CLI** (`cmd/pentestbench`) — `validate`, `list`, `score`, `run`.

## CI vs nightly

- **CI (deterministic):** `go test ./bench/...` (scoring + spec validation) and
  `pentestbench validate`. No server, LLM or Docker required.
- **Nightly / manual (live):** `pentestbench run` drives a real task; it needs
  Docker (for the fixture) and a running server with an LLM profile, so it is never
  part of CI.

## Scoring model

Each spec lists `expected` vulnerabilities with a canonical `vulnclass` + `aliases`.
A finding matches an expected if its (normalized) class equals the class or an alias.

| outcome  | meaning                                             |
|----------|-----------------------------------------------------|
| `proven` | a **proven** finding matched the class              |
| `found`  | a finding matched but was not proven (a "mention")  |
| `missed` | no finding matched                                  |

`must_prove: true` means only a **proven** match counts toward recall. Findings
whose class matches no expected are **false positives** (a repeat of an
already-matched class is neither credit nor penalty). The regression gate compares
`proven_recall` against `--threshold`.

## Usage

```sh
# deterministic: score a findings JSON against a spec (CI / regression gate)
go run ./bench/cmd/pentestbench score \
  --spec bench/fixtures/idor/spec.json --findings findings.json --threshold 1.0

# validate every shipped spec
go run ./bench/cmd/pentestbench validate

# live end-to-end against a running server (opt-in; needs Docker + LLM)
go run ./bench/cmd/pentestbench run \
  --spec bench/fixtures/ssrf/spec.json \
  --server http://localhost:8080 --token "$PENTESTBENCH_TOKEN" \
  --compose --timeout 30m --threshold 1.0
```

`findings.json` is an array of `{"vulnclass","validation","severity","summary"}`,
as the server's findings API returns (the runner maps it for you).

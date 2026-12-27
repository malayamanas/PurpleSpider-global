# PurpleSpider enhancement — implementation status ledger

This ledger is the anti-drift spine for [`enhancement-plan-openhack.md`](./enhancement-plan-openhack.md).
Every initiative is tracked here against **reality**: an item is only `done` when
the build compiles and its tests pass, with the command output recorded. "Self-
observed" means each claim below is backed by evidence, never by assertion.

**Working mode:** one initiative at a time, then pause for review. Each lands on
its own branch via a PR (never merged by the agent). Start order follows the
plan's sequencing (P3 enabler → P0 → …).

Legend: ☐ not started · ◐ in progress · ☑ done (evidence recorded)

| ID | Initiative | Status | Branch / PR |
|----|------------|--------|-------------|
| P3 | Per-run sandbox + egress control | ◐ egress allowlist proxy done (PR #3); container isolation remaining | `feat/p3-egress-allowlist-proxy` → [PR #3](https://github.com/malayamanas/PurpleSpider-global/pull/3) |
| P0 | Finding validation & "Proven" status | ☐ | — |
| P4 | "Copy for Agent" remediation hand-off | ☐ | — |
| P1 | Grey-box source-code ingestion | ☐ | — |
| P2 | Per-role test users → authZ matrix | ☐ | — |
| P5 | Vulnerability chaining as findings | ☐ | — |
| P6 | Benchmark & regression harness | ☐ | — |
| P7 | Surfacing & polish ($ cost, graph, agent-CLI) | ☐ | — |

---

## P3 — Per-run sandbox + egress control

**Design decision (recorded to prevent drift):** PurpleSpider already has
per-run work dirs (`agent.ensureRunDir`), proxy-env injection into tool Bash
(`agent.proxyEnv` → `HTTP(S)_PROXY`/`ALL_PROXY` + CA), a recording traffic
proxy, and a guard `preToolUse` hook. It also already has a **block-then-allow
scope gate** (`db.EvaluateAssetGate`) — but it is only enforced at the
**prompt/graph layer** (asset inserts, intents), never at the network layer.
The plan's P3 explicitly calls for "scope enforcement at the network layer, not
just prompt-level." So P3 is split:

### P3a — Egress allowlist proxy — ☑ DONE (this PR)

- **What:** new `sandbox/` package with an HTTP + CONNECT forward proxy
  (`sandbox.AllowlistProxy`) that evaluates every outbound target against a
  `ScopeGate` *before any bytes reach it*. Out-of-scope egress returns 403 (plain
  HTTP) or a refused tunnel (CONNECT); every decision emits an `EgressEvent` for
  auditing.
- **Scope binding (no reimplementation):** `sandbox.NewScopeGate(block, allow)`
  adapts the task's real intercept rules and delegates the allow/deny decision to
  the canonical `db.EvaluateAssetGate`. The same rules that gate asset inserts now
  gate live egress, so the two layers can never disagree.
- **Acceptance criteria & evidence:**
  - [x] In-scope HTTP request passes through to upstream — `TestHTTPAllowedPassesThrough`.
  - [x] Out-of-scope HTTP request is blocked **before** the upstream is reached (403, upstream hit count 0) — `TestHTTPDeniedBlockedBeforeUpstream`.
  - [x] In-scope HTTPS tunnels via CONNECT — `TestConnectAllowedTunnels`.
  - [x] Out-of-scope CONNECT is refused, no tunnel — `TestConnectDeniedNoTunnel`.
  - [x] Block rule beats allow rule (precedence) — `TestScopeGateBlockTakesPrecedence`.
  - [x] Allowlist denies unlisted targets; unconfigured = permissive (matches prompt-layer gate) — `TestScopeGateAllowlistSemantics`, `TestScopeGatePermissiveWhenUnconfigured`.
  - [x] IP vs domain classification is correct — `TestScopeGateIPClassifiedFromDomain`, `TestSplitHostPort`.
- **Verification (2026-12-27):**
  - `go vet ./sandbox/` → clean.
  - `go test ./sandbox/ -count=1 -v` → **10/10 PASS** (`ok … /sandbox 1.399s`).
  - `go build ./...` → exit 0 (no import cycle; whole module builds).

### P3b — Per-run container isolation + wiring — ☐ REMAINING (tracked, next review)

Deliberately **not** bundled into P3a. Flipping the live worker exec path
(`actool.NewBash().Call` on the host) to run inside an ephemeral per-task
container, and routing `agent.proxyEnv` at the new allowlist proxy by default,
are behavior changes to a running product. They need their own reviewed PR and
are environment-dependent (Colima only shares `$HOME`). Planned sub-steps:

- [ ] Wire `AllowlistProxy` into the engine: start one per task bound to that
      task's scope, point `proxyEnv` at it (opt-in setting first, default-on later).
- [ ] Route `EgressEvent`s into the activity/command log for the UI.
- [ ] Per-task ephemeral container for tool exec + PoC replay (enabler for P0),
      with teardown on completion.

---

## P0–P7 — acceptance criteria (to be filled as each is implemented)

Criteria are drafted at the start of each initiative so "done" is defined before
code is written, then checked off with evidence here. Not yet started.

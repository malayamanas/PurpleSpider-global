# PurpleSpider enhancement — implementation status ledger

This ledger is the anti-drift spine for [`enhancement-plan-openhack.md`](./enhancement-plan-openhack.md).
Every initiative is tracked here against **reality**: an item is only `done` when
the build compiles and its tests pass, with the command output recorded. "Self-
observed" means each claim below is backed by evidence, never by assertion.

**Working mode:** one initiative at a time, then pause for review. Work lands on
a feature branch via a PR; the maintainer merges (single-maintainer repo, so PRs
are merged directly to `main` on request after the build/test gate is green).
Start order follows the plan's sequencing (P3 enabler → P0 → …).

Legend: ☐ not started · ◐ in progress · ☑ done (evidence recorded)

| ID | Initiative | Status | Branch / PR |
|----|------------|--------|-------------|
| P3 | Per-run sandbox + egress control | ◐ P3a egress allowlist proxy ☑ MERGED (PR #3, 7 security rounds); P3b container isolation + wiring remaining | [PR #3](https://github.com/malayamanas/PurpleSpider-global/pull/3) merged → `main` `07e17f6` |
| P0 | Finding validation & "Proven" status | ☑ core (schema + validated/proven axis + PoC emit + overclaim warn + badge) on `feat/p0-finding-validation`; replay via existing retest engine | `feat/p0-finding-validation` |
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

### P3a — Egress allowlist proxy — ☑ DONE & MERGED (PR #3 → `main` 07e17f6, 2026-12-27)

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
- **Security hardening (automated review, addressed before merge):**
  - *DNS-rebinding / check-then-resolve (HIGH):* added a shared dialer with a
    `ControlContext` hook (`DialGuard.CheckResolvedIP`) that checks the IP
    **actually dialed** against block rules, for both CONNECT and HTTP. The
    resolved-IP check enforces block rules only (not the allowlist), so an
    in-scope domain resolving to an un-blocked address still works while a
    rebind to a blocked IP (incl. cloud-metadata 169.254.169.254) is refused.
  - *Parser differential / un-normalized host (HIGH):* `canonicalHost` now
    IDNA-maps, lowercases, strips the trailing dot, and normalizes IP literals
    before the gate, and the same canonical host is pinned on the outbound
    request so decision and connection cannot diverge.
  - *URL block rules fail-open (MEDIUM):* the gate now receives the real request
    URL on the HTTP path (no more fabricated `host:port`); CONNECT passes `""`
    because the path is inside TLS — documented as the inherent limit of any
    forward proxy, with host/IP/domain/CIDR rules still enforced on CONNECT.
- **Security hardening round 2 (automated review, addressed before merge):**
  - *Allowlist bypass via attacker URL (HIGH, self-introduced by round 1):* the
    full request URL was used for **both** block and allow matching, so a
    `fuzzy_url` allow rule could be satisfied by attacker-controlled URL text.
    Fixed by splitting evaluation — **allow** now matches host/IP plus a URL
    *synthesized from the canonical host+port* (never the request URL);
    **block** matches host/IP plus normalized request-URL variants (fail-closed).
  - *Incomplete host canonicalization (HIGH):* `canonicalHost` now maps unicode
    dot separators, strips all trailing dots, rejects empty labels and IDNA
    failures, rejects unspecified addresses, and **fails closed** (returns
    not-ok → 403) instead of falling through.
  - *Unspecified-address bypass (MEDIUM):* `0.0.0.0`/`::` (which route to
    loopback and dodge `127.0.0.0/8`/`::1` blocks) are denied in both `Check`
    and `CheckResolvedIP`.
  - *CONNECT URL block fail-open (MEDIUM):* CONNECT now synthesizes
    `https://host[:port]/` so host-level URL block rules bite (path still
    unseen — inherent TLS-tunnel limit, documented).
  - *URL block bypass via encoding (MEDIUM):* block matching normalizes URL
    variants — strips userinfo/fragment, percent-decodes the path, resolves dot
    segments and duplicate slashes, drops the query.
  - *Unbracketed IPv6 (MEDIUM):* outbound host always built with
    `net.JoinHostPort` (brackets IPv6).
- **Security hardening round 3 (automated review, addressed before merge):**
  - *Allowlist substring bypass via synthesized URL (MEDIUM, self-introduced by
    round 2):* the round-2 "host-anchored synthesized allow URL" still used the
    substring matcher, so a crafted suffix host (`in-scope.example.evil.com`)
    could satisfy a `fuzzy_url` allow rule. **Reverted** — the allow pass now
    matches host/IP **only**, never any URL. URL-typed *allow* rules are not
    honored for egress (fail closed, documented); host matching stays identical
    to db's prompt-layer semantics (no divergent custom logic).
  - *Default-port block regression (HIGH):* forcing an explicit `:80`/`:443`
    into the match URL made port-less `exact_url` block rules miss.
    `blockURLCandidates` now emits **both** port-less and explicit-default-port
    forms (and non-default ports as-is).
  - *Encoding differential (MEDIUM):* block candidates now include the **fully
    decoded** path (not re-encoded via `URL.String()`) and a percent-decoded
    query, and preserve a trailing slash.
- **Security hardening round 4 (automated review, addressed before merge):**
  All three were URL-string matching in `blockURLCandidates` — the same class as
  rounds 2–3. (The user chose to keep URL matching at this layer and continue
  hardening round-by-round rather than drop it; tradeoff surfaced and recorded.)
  - *Percent-encoded rule patterns (MEDIUM):* block candidates now emit each path
    in **both** its decoded and canonically re-encoded form.
  - *Trailing slash (MEDIUM):* every non-root path is emitted **both** with and
    without a trailing slash, regardless of request form.
  - *Query fail-open (MEDIUM):* replaced strict `url.QueryUnescape` (which
    returns nothing usable on a single malformed escape) with **lenient
    per-component** decoding — each `&`/`=` component decoded independently,
    malformed `%XX` left literal.
  These candidates are strictly additive: more block matches can only deny.
- **Security hardening round 5 (automated review, addressed before merge):**
  Two more URL-matching findings in `blockURLCandidates`. The reviewer's *root*
  fix (normalize the block **rule pattern** itself) would diverge from db's
  shared matcher — the prompt layer has the identical property — so per the
  user's round-by-round choice these are the "at minimum" additive request-side
  forms:
  - *Path differential (MEDIUM):* also emit the request's original
    `u.EscapedPath()` and uncleaned decoded path, across every authority form
    (incl. the explicit `:80`/`:443` that `handleHTTP` produces).
  - *Query differential (MEDIUM):* add a `+`-preserving decode and both `+` and
    `%20` space re-encodings alongside the raw and space-decoded forms.
- **Security hardening round 6 (automated review — convergence fix):**
  Rounds 2–5 normalized only the request side, which can never fully close a
  parser differential because the rule pattern is matched as-written. Round 6
  implements the reviewer's root fix in a way that still reuses db's matcher:
  **canonicalize both sides to one normal form.**
  - `canonURL` / `canonPercent`: RFC 3986 §6.2.2 normalization — lowercase
    scheme/host, drop default port, uppercase `%XX`, decode only unreserved
    chars (so `%2f`/`%2F` both stay `%2F` and never collapse to a separator),
    remove dot-segments/dup-slashes, lenient-decode query.
  - Request side emits the single `canonURL(request)` candidate.
  - `expandURLBlockRules` appends canonicalized copies of each `exact_url` /
    `fuzzy_url` **block** rule (block-only, additive, fail-closed; local to the
    egress gate — original rules and the prompt layer unchanged).
  This closes `%2f`↔`%2F`, `%61pi%2Fadmin`, `/./api%2Fadmin`, `+`↔`%20`, `%3D`
  and mixed encodings, and should end the recurring URL-matching differentials
  since both sides are now compared in one form.
- **Security hardening round 7 (automated review — canonicalizer refinements):**
  Three refinements of the round-6 both-sides canonicalization:
  - *Appended-query bypass (MEDIUM):* canonical candidate now emitted with AND
    without its query (base and base+query), via `canonURLParts` returning the
    two separately.
  - *Reserved-char differential (MEDIUM):* `expandURLBlockRules` now appends a
    **fully-decoded** `exact_url` copy too (not just reserved-encoded), so
    `%40`↔`@`, `%3A`↔`:`, `%2F`↔`/` line up with the request's decoded candidate.
  - *Host normalization mismatch (MEDIUM):* `canonURLParts` uses `canonicalHost`
    (shared with the request path) instead of `strings.ToLower`; a rule whose
    host fails canonicalization keeps its original literal rule enforced (never
    silently unblocked).
- **Verification (2026-12-27):**
  - `go vet ./sandbox/` → clean.
  - `go test ./sandbox/ -count=1 -v` → **31/31 PASS** (10 original + 21 added across seven hardening rounds).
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

## P0 — Finding validation & "Proven" status — ☑ CORE DONE (branch `feat/p0-finding-validation`, 2026-12-28)

**Why:** OpenHack's headline trust feature, and it fixes the real overclaim defect
(a low-severity finding summarised as a confirmed bypass). A finding must not read as
"confirmed" unless a PoC actually reproduced it.

**Design decision (recorded to prevent drift):** two operator forks were put to the
user before coding, and shaped the implementation:
1. *Overclaim gate strength* → **soft (warn + annotate)**, not a hard block. `prove_goal`
   still marks the goal met, but when the evidence is a finding that is not `proven` it
   appends an explicit overclaim-guard warning telling the agent to attach a PoC and run
   a replay. Non-blocking, so no existing task stalls.
2. *Replay executor* → **reuse the existing finding-retest engine**, not a new
   worker-inline replayer (which would want P3b's sandbox). A retest already re-runs a
   finding against the live target; a `reproduced` verdict is exactly the "proven" signal.

This folds the plan's named `submit_poc` / `validate_finding` tools into reality's
existing surfaces rather than adding parallel ones: the PoC is emitted at report time
(`report_finding`'s new `poc` field) and validated by the existing retest. The
`validation` axis is **orthogonal** to the triage `status` — status is human
disposition, validation is "did a PoC reproduce it".

**What shipped:**
- **Schema (`db/schema.sql`):** `findings` gains `validation` (`unverified|validated|
  proven`, default `unverified`), `validated_at`, `poc`, `replay_evidence`, plus an
  `idx_findings_validation` index. Added to both `CREATE TABLE` and idempotent `ALTER`s.
- **`db/findings.go`:** `ValidationUnverified/Validated/Proven` + `ValidFindingValidation`;
  `DBFinding`/`FindingMeta` fields; `validation`+`validated_at` added to `findingSelectCols`
  (+ all three scanners: `scanFindings`, `GetFinding`, `ListFindingsForExport`); new
  `SetFindingPoCByNodeID` (unverified→validated, never downgrades proven), `MarkFindingProven`
  (+ `markFindingProvenTx`), `FindingValidationByNodeID`.
- **`db/finding_traffic.go`:** `RecordFindingInput.PoC` threaded into the insert; a PoC at
  report time records the finding as `validated`.
- **`db/finding_retests.go`:** `FinishFindingRetest` now, on a `reproduced` verdict, lifts the
  finding to `proven` + stamps `validated_at` + stores the retest conclusion/evidence as
  `replay_evidence` — symmetric to the pre-existing `fixed`→status path. Triage status is
  left untouched (orthogonal axis).
- **`agent/tools.go`:** `report_finding` gains an optional `poc` param; `prove_goal` appends
  the overclaim warning via `proveValidationWarning` / pure `validationWarningText`.
- **Surfacing:** `server/dto.go` emits `validation`/`validated_at` (+ `poc`/`replay_evidence`
  on the detail endpoint); `web` gets a `validation` status domain + `Validated`/`Proven`
  badge (findings table + detail header) and PoC / replay-evidence cards on the detail page;
  i18n labels added to all five locales.

**Acceptance criteria & evidence (all tests green on a clean Postgres):**
- [x] Finding reported without a PoC is `unverified`; with a PoC is `validated` — `db.TestRecordFindingValidationFromPoC`.
- [x] `SetFindingPoCByNodeID` lifts unverified→validated and never downgrades a proven finding — `db.TestSetFindingPoCByNodeID`.
- [x] `MarkFindingProven` sets proven + `validated_at`, persists replay evidence, and empty replay evidence keeps the prior capture — `db.TestMarkFindingProven`.
- [x] A `reproduced` retest marks the finding `proven` (+ replay evidence); `fixed`/`inconclusive`/non-completed do not — `db.TestRetestReproducedMarksProven`.
- [x] The pre-existing retest `fixed`→status contract still holds (no regression) — `db.TestRetestFixedTriageOnlyAfterSuccessfulCompletion`.
- [x] Overclaim warning fires for unverified/validated, is silent for proven/unknown, names the node — `agent.TestValidationWarningText`.
- [x] `ValidFindingValidation` whitelist — `db.TestValidFindingValidation`.

**Verification (2026-12-28):** `go build ./...` = 0; `go vet ./...` = 0. Per-package on a
*clean* Postgres (DB tests are environment-gated, so a throwaway `postgres:16` container was
stood up): `./db` ✓, `./agent` ✓, `./server` ✓ (each run alone — running all packages against
one shared DB produces cross-package state-pollution failures in tests unrelated to findings,
e.g. seed-translation deltas and TempDir `RemoveAll` races; none reference findings/validation
and each package is green in its own clean-DB run). Frontend: `tsc --noEmit` = 0, `biome check`
= 0 (pre-existing `any` warnings only), `check:i18n` all locales match.

**Deferred (explicitly out of this core slice):**
- Worker-inline automated PoC replay / self-validation (the P3b-dependent path the user
  deferred): the agent emits the PoC; reproduction currently runs through the retest engine.
- Gating the *manual* `confirmed` triage status on `proven` (server/UI triage concern);
  the agent overclaim path (`prove_goal`) is the one this slice guards.

---

## P0–P7 — acceptance criteria (to be filled as each is implemented)

Criteria are drafted at the start of each initiative so "done" is defined before
code is written, then checked off with evidence here. Not yet started.

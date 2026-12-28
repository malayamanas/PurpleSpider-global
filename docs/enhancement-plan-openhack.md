# PurpleSpider enhancement plan — competitive analysis vs. OpenHack

Status: **in implementation.** Author-reviewed against the current codebase on 2026-12-27;
P0–P6 and two of three P7 items shipped and merged to `main` as of 2026-12-28. The
per-initiative status tags and the "Decisions made (interactive)" subsection below record
what was actually built and the scope choices the maintainer made at each step; the detailed
anti-drift log with merge SHAs lives in [`enhancement-status.md`](./enhancement-status.md).

## 1. Where this comes from

[OpenHack](https://openhack.com) is a local, open-source AI pentester released by Hadrian
(v2.1, 2026-12-18, now AGPL-3.0; earlier releases MIT). It is the closest competitor to
PurpleSpider's upstream (ARTEX) and markets itself as "the same harness that outperformed
both Strix and ARTEX" on its own self-made benchmark (**PentestBench** — self-reported, judged
by a single model, and it trailed on 4 of 17 apps, so treat the claim with caution).

This plan is derived from two sources:

- The product launch video (`openhack-pentest-launch.mp4`), frame-extracted and read.
- OSINT (news/listing coverage — see Sources at the end).

Everything below is **our own design** for PurpleSpider. We do not copy OpenHack's code,
assets, or branding; we target the same capability gaps on our own architecture.

## 2. What OpenHack does that PurpleSpider does not (observed)

| # | OpenHack capability | In PurpleSpider today? |
|---|---|---|
| A | **Verified "Proven" findings** — each finding ships an executable PoC (Python) the system *ran* to confirm; status badges `Validated · Proven` | ❌ Evidence is PoC *text* only; nothing re-runs it. No proven/validated state. |
| B | **Source-code scan + live pentest together** (grey-box): reads the repo (honours `.gitignore`/`.openhackignore`, read-not-execute) and correlates with the running app | ❌ Pure black-box; no repo ingestion. |
| C | **Per-role test users** ("add one account per role so the pentest can check what each role can reach") → systematic authZ-matrix testing | ⚠️ Discovers creds as assets, but no structured per-role test-user *input*. |
| D | **"Copy for Agent"** — hand a finding (impact + steps + request/response + PoC) straight to a coding agent (Claude Code/Codex) to fix | ❌ Has findings + reporter, no one-click agent-fix export. |
| E | **Vulnerability chaining as first-class** (`W1-CHAIN-01 … chained together and exploited`) | ⚠️ Findings are individual; lineage exists but no chain finding. |
| F | **Attack-surface graph**: route-level Sankey, "routes never probed" highlighting, click a flow to the finding | ⚠️ Has an asset-coverage graph / exploration path; less route-centric. |
| G | **Per-run sandbox + egress proxy**, reproducible ("building the egress proxy / pentest engine") | ⚠️ Runs tools; isolation/egress story less explicit. |
| H | **Live cost/spend** per engagement and per run | ⚠️ `db/llm_usage.go` tracks token spend per task/agent/model; $ not surfaced. |
| I | **Benchmark harness** (repeatable vulnerable-app suite) | ❌ None. |
| J | Many agent backends incl. **Claude Code / Codex CLIs** (not just API keys) | ⚠️ API-style providers + self-hosted; no agent-CLI backend. |

## 3. What PurpleSpider already has (do not rebuild)

Multi-provider LLM profiles (incl. self-hosted/open endpoints), multi-agent orchestration
(planner / worker / reporter), the exploration graph (`exploration_nodes`), findings with
vulnclass/severity/evidence/report (`findings`), a recording traffic proxy with evidence
binding, assets + asset-coverage graph, intercept rules / guard / approvals, skills, MCP,
notifications, reports, retests, and token-usage accounting (`db/llm_usage.go`).

PurpleSpider is already at parity or ahead on: provider flexibility, approval/guard safety,
traffic evidence, MCP, and the skills system. The gaps are concentrated in **trust of
findings, grey-box context, authZ coverage, and remediation hand-off.**

## 4. Prioritized initiatives

### P0 — Finding validation & "Proven" status — ✅ MERGED (`704d064`)  *(highest value; also fixes a real defect)*
**Why:** This is OpenHack's headline trust feature, and it directly addresses the overclaim
bug we just fixed in the planner (a low-severity "weak email validation" finding was summarized
as a confirmed "mail-header-injection bypass"). A finding should not be "confirmed" unless an
executable PoC reproduced it.

**What:**
- Have the worker emit, alongside `evidence`, a **self-contained executable PoC** (script +
  expected-success assertion) for each candidate finding.
- Add a **replay step**: run the PoC in the per-run sandbox (see P3) against the target and
  record pass/fail + captured request/response.
- Extend `findings` with a validation state: `unverified | validated | proven` (+
  `validated_at`, `poc_artifact`, `replay_evidence`). Only `prove_goal` / "confirmed" when
  `proven`. Surface a `Validated · Proven` badge.
- Gate severity escalation on demonstrated impact (ties into the planner prompt rule already
  added in `agent/planner.go`).

**Where:** `agent/worker.go`, `agent/tools*.go` (new `submit_poc` / `validate_finding`),
`db/exploration.go` + `findings` schema migration, reporter.

**Effort:** L. **Impact:** very high (trust + regression protection).

### P1 — Grey-box source-code ingestion — ✅ MERGED (`d05eae9`)
**Why:** OpenHack's "scan your code AND pentest your running app" is its biggest functional
differentiator. Repo context lets the agent enumerate routes, spot secrets/logic flaws, and
confirm live exploitation faster and with higher precision.

**What:**
- Optional **read-only repo mount** per task (path or git URL), honouring `.gitignore` and a
  new `.purplespiderignore`; **read, never execute** (run interpreters with `-I`, treat as
  untrusted per repo hygiene rules).
- New read tools for the worker: `code_search`, `read_file`, `list_routes` (framework-aware
  route extraction) feeding the exploration graph as `kind=code_fact` nodes.
- Correlate code findings with live findings (link a source sink to the confirmed live vuln).

**Where:** new `codescan/` package, worker tools, `exploration_nodes` (`kind=code_fact`),
task-creation wizard (source path field — OpenHack shows a "Source code" field).

**Effort:** L. **Impact:** high. **Risk:** sandbox/secret-handling discipline is mandatory.

### P2 — Per-role test users → authorization-matrix testing — ✅ MERGED (`94897e5`)
**Why:** Broken access control / IDOR / privilege-escalation are the highest-yield web classes
(the sample run's criticals were all authZ). Structured per-role creds make this systematic
rather than opportunistic.

**What:**
- Task input: a list of `{role, username/email, password, notes}` accounts (+ custom headers),
  as OpenHack's wizard does.
- An **authZ-matrix routine**: for each discovered endpoint, replay across roles + unauth and
  diff responses (403→200 elevation, cross-tenant object access) — emit findings with the
  role/evidence.

**Where:** task model + wizard, a new skill `authz-matrix`, worker tools, intercept/guard
respected.

**Effort:** M. **Impact:** high.

### P3 — Per-run sandbox + egress control (enabler for P0/P1) — ◐ P3a + P3b steps 1–2 MERGED (`07e17f6`, `19abf19`); step 3 (container) foundation on `main`, full Linux wiring deferred
**Why:** Reproducible PoC replay and safe repo handling both need a clean, isolated, per-run
execution environment with controlled egress (scope enforcement at the network layer, not just
prompt-level).

**What:** a per-task ephemeral sandbox (container) with an **egress allowlist proxy** bound to
the task scope; tool execution and PoC replay run inside it; teardown on completion.

**Where:** new `sandbox/` package; integrate with the existing traffic proxy and scope rules.

**Effort:** M–L. **Impact:** high (safety + P0 correctness). Note Colima only shares `$HOME`.

### P4 — "Copy for Agent" remediation hand-off — ✅ MERGED (`60c776e`)  *(quick win)*
**Why:** Low effort, high perceived value; turns findings into fixes.
**What:** per-finding export that packages impact + steps + request/response + PoC + (if P1)
source location into a ready-to-paste remediation prompt; optional **MCP endpoint** so a coding
agent (Claude Code/Codex) can pull open findings directly.
**Where:** findings UI action + `server` export endpoint + optional MCP tool.
**Effort:** S. **Impact:** medium-high.

### P5 — Vulnerability chaining as first-class findings — ✅ MERGED (`6123310`)
**Why:** Real impact is usually a chain, not a single primitive.
**What:** a `kind=chain` finding that links ordered member findings with a combined
impact/severity and a single end-to-end PoC (reuses P0 replay).
**Where:** `exploration_nodes`, findings, planner (it already reasons about serial chains via
TodoWrite — promote that into a stored chain finding).
**Effort:** M. **Impact:** medium-high.

### P6 — Benchmark & regression harness (our "PentestBench") — ✅ MERGED (`7d147f6`)
**Why:** Measure whether changes help, catch regressions (e.g. the planner overclaim), and
answer OpenHack's "beats ARTEX" claim with our own reproducible numbers.
**What:** a curated set of intentionally-vulnerable apps + a scored runner (confirmed-exploit
metric, not mentions) run in CI/nightly.
**Where:** new `bench/` + compose fixtures.
**Effort:** M. **Impact:** medium (compounding).

### P7 — Surfacing & polish (lower effort) — ◐ per-task $ cost (`e3cca8a`) + attack-surface overlay (`bdda221`) MERGED; agent-CLI backends pending
- **Per-task $ cost**: price `db/llm_usage` token totals and show cost per task/run.
- **Attack-surface graph**: route-centric view + "never probed" highlighting + chain overlay.
- **Agent-CLI backends** (Claude Code / Codex) as an optional provider type.

## 4a. Decisions made (interactive)

Each initiative was scoped with the maintainer before building; these are the choices
that shaped what shipped (drawn from the working session's prompts and selections).

**Ordering choices.** P4 (quick win) was pulled ahead of P1; P3b step 3 was done before
P2 (so authZ testing could land on a settled containment story). Otherwise the plan's
sequencing held.

- **P0 — validation/Proven:** built as the orthogonal `unverified | validated | proven`
  axis (separate from triage `status`); PoC supplied marks `validated`, a reproduced
  retest marks `proven`; the agent overclaim path (`prove_goal`) is gated on it. Replay
  reuses the existing retest engine rather than a new worker-inline replayer (the
  sandbox-dependent inline path was explicitly deferred).
- **P1 — grey-box ingestion:** *containment* = **proceed host-side now, hygiene-hardened**
  (true container isolation deferred to P3b step 3); *scope* = **full P1 in one branch**
  (mount + read tools + code facts + correlation); *source* = **local path + git URL clone**.
- **P2 — authZ matrix:** *execution* = a **deterministic `authz_probe` tool + an
  `authz-matrix` skill** (not a purely prompt-driven routine); *role auth* = **full account
  shape, headers primary** (`{role, origin, username/email, password, notes, headers}`;
  headers replay credentials, origin-bound; username/password for agent login). Read-only
  probes; credentials bound to a declared origin after security review.
- **P3 — sandbox + egress:** step 3 (per-task container) scoped as **build it fully, opt-in,
  default OFF, component-tested; maintainer verifies live**; *image* = **configurable, no
  default bundled**; *first slice* = **containerized exec + egress firewall (sidecar)**;
  *gating* = **a new opt-in setting, default OFF, fail-closed**. When asked what mattered
  most, the maintainer chose **containment completeness**, which drove the
  **assembly-layer deferred-tool closure** (host-exec tools excluded by construction —
  zero-residual). Full same-host Linux wiring remains a documented follow-up.
- **P4 — Copy-for-Agent:** finding → ready-to-paste remediation prompt **plus an inbound
  MCP server** (JSON-RPC) exposing `list_findings` + `get_remediation_prompt`.
- **P5 — chaining:** *creation* = **both** — a `report_chain` agent tool + skill **and** an
  operator builder; *UI* = **full interactive builder**. A chain is a first-class
  `kind=chain` finding reusing P0 validation/proven.
- **P6 — PentestBench:** *runner* = **both, fully built now** — a deterministic scoring
  engine + CLI **and** a live-e2e orchestrator; *fixtures* = **both** — purpose-built
  self-contained apps (idor/ssrf/xss) **and** external-target scaffolding (Juice Shop).
  Headline metric = **proven-recall** (confirmed exploits, not mentions). CI runs the
  deterministic parts only.
- **P7 — surfacing & polish:** *scope* = **all three sub-features**, built in sequence with
  a checkpoint between each. Per-task $ cost (pricing package + editable price table) and
  the attack-surface overlay (vuln/chain rings on the existing coverage graph) shipped;
  **agent-CLI backends** (Claude Code / Codex as a provider type) are the remaining item.

## 5. Suggested sequencing

1. **P3 sandbox** (enabler) → **P0 validation/Proven** (trust; pairs with today's planner fix).
2. **P4 Copy-for-Agent** (quick win) in parallel.
3. **P1 source ingestion** → unlocks grey-box precision and feeds P2.
4. **P2 authZ-matrix**, then **P5 chaining**.
5. **P6 benchmark** stood up early-ish so every later change is measured; **P7** opportunistic.

**Actual order built:** P3a → P3b (steps 1–2) → P0 → P4 → P1 → P3b step 3 → P2 → P5 → P6 →
P7a ($ cost) → P7b (attack-surface overlay). Remaining: P7c (agent-CLI backends) and the
P3b step-3 Linux same-host follow-ups. Each initiative was built on its own feature branch,
verified (build + tests + lint, DB suites on a throwaway Postgres), taken through automated
security-review rounds, then merged to `main`.

## 6. Risks & notes

- **Licensing:** PurpleSpider is an AGPL fork of ARTEX; OpenHack is AGPL. We implement our own
  designs — no code/asset/branding reuse. Keep clean-room.
- **Safety:** P1/P3 execute near untrusted repos and live targets; enforce read-not-execute,
  `-I` interpreters, egress allowlists, and the existing guard/approval path.
- **Benchmark honesty:** publish method + per-app results; avoid the self-graded single-judge
  weakness OpenHack is criticized for.
- **Don't rebuild parity items** (§3).

## Sources
- [OpenHack open-sources an AI pentester that runs on your machine (Dealroom)](https://app.dealroom.co/news/note/openhack-open-sources-an-ai-pentester-that-runs-on-your-machine)
- [OpenHack 2.1 release notes (ai-tldr.dev)](https://ai-tldr.dev/releases/openhackai-openhack-2-1/)
- [OpenHack listing (everydev.ai)](https://www.everydev.ai/tools/openhack)
- [Hadrian: OpenHack finds bugs better with AI pentesting (Security Boulevard)](https://securityboulevard.com/2026/05/hadrian-openhack-finds-bugs-better-with-ai-pentesting/)
- [OpenHack: Open-source AI-powered vulnerability research (Help Net Security)](https://www.helpnetsecurity.com/?p=371593)
- [Benchmarking AI pentesting tools: a practical comparison (Escape)](https://escape.tech/blog/benchmarking-agentic-ai-pentesting-tools/)
- [AI pentesting benchmarks are so bad, we made a new one (Ethiack)](https://ethiack.com/info-hub/research/ai-pentesting-benchmarks-are-so-bad-we-made-a-new-one)
- Product launch video: `openhack-pentest-launch.mp4` (frame analysis).

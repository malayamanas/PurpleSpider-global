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
| P3 | Per-run sandbox + egress control | ◐ P3a ☑ MERGED; P3b steps 1+2 ☑ MERGED (4 rounds); step 3 container runtime foundation ☑ MERGED (egress-isolated, hardened), full wiring (sidecar + symlink-safe files + Bash swap) = Linux-targeted follow-up | P3a `07e17f6`; P3b `19abf19`; step-3 foundation on `main` |
| P0 | Finding validation & "Proven" status | ☑ core MERGED (schema + validated/proven axis + PoC emit + overclaim warn + badge); replay via existing retest engine | merged → `main` `704d064` |
| P4 | "Copy for Agent" remediation hand-off | ☑ MERGED (prompt renderer + HTTP endpoint + UI action + inbound MCP server w/ 2 tools; 2 security rounds) | merged → `main` `60c776e` |
| P1 | Grey-box source-code ingestion | ☑ MERGED (codescan pkg + 5 worker tools + task repo field + wizard; host-side hygiene, container deferred; many security rounds) | merged → `main` `d05eae9` |
| P2 | Per-role test users → authZ matrix | ☑ MERGED (role accounts + deterministic authz_probe tool + authz-matrix skill + wizard/i18n; 4 security rounds) | merged → `main` `94897e5` |
| P5 | Vulnerability chaining as findings | ☑ MERGED (kind=chain findings + members; report_chain tool + skill; operator builder API + interactive UI; several security rounds) | merged → `main` `6123310` |
| P6 | Benchmark & regression harness | ☑ MERGED (scoring engine + purpose-built + external fixtures + live runner + CLI + CI) | merged → `main` `7d147f6` |
| P7 | Surfacing & polish ($ cost, graph, agent-CLI) | ◐ per-task $ cost ☑ MERGED; attack-surface overlay ☑ MERGED; agent-CLI backends ☐ | cost `e3cca8a`; overlay `bdda221` |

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

### P3b — Live egress wiring (steps 1+2) — ☑ MERGED (→ `main` `19abf19`, 4 security rounds, 2026-12-28); container (step 3) deferred

**Operator decisions (recorded to prevent drift):** scope = steps 1+2 only, opt-in;
container deferred. Composition = **chain** the scope proxy in front of the recording
proxy (not fold the gate into the recorder), so P3a's `AllowlistProxy` is reused as the
single enforcement point.

- [x] **Wire `AllowlistProxy` into the engine.** `server.(*Server).buildTaskScopeProxy`
      builds a per-task proxy from the task's intercept rules
      (`AssetStore.TaskInterceptRulesSplit` → `sandbox.NewScopeGate`), chains it in front
      of the recording proxy (`SetUpstreamProxy(m.ProxyAddr())`), starts it on loopback,
      and points the task's worker/planner/main `SetProxy` at it. Built in
      `agentsForTask` **only when the opt-in setting is on**; on any setup failure it
      falls back to the direct recording proxy (enforcement must never break egress).
      Torn down via the new single eviction path `forgetTaskAgents` (bundle `close()`
      → proxy `Close()`), replacing the three ad-hoc `delete(taskAgents, …)` sites.
- [x] **Chaining capability in the sandbox package.** `AllowlistProxy.SetUpstreamProxy`
      forwards allowed HTTP through the upstream (transport `Proxy`) and tunnels allowed
      CONNECT through it (`dialTarget` issues an upstream CONNECT). Because the origin
      dial then happens at the upstream (which has no gate), the DNS-rebinding guard is
      preserved by a pre-forward resolved-IP check (`guardResolvedTarget`) on the chained
      path. Denied traffic is refused here and never reaches the upstream.
- [x] **Route `EgressEvent`s to the activity log.** The per-task proxy's `OnEvent`
      appends a `kind=egress_denied` activity (async, non-blocking) to the task's
      exploration for every DENY, surfacing blocked egress in the task activity feed.
      Allows are omitted (they are already captured by the recording proxy).
- [x] **Opt-in setting.** `egress_scope_enforce` (default off) — `db` setting +
      `Manager.EgressScopeEnforced`/`SetEgressScopeEnforced`, surfaced in `settingsPayload`
      and `putSettings`, with a toggle card on the system settings page (i18n ×5).

**Acceptance criteria & evidence (all green):**
- [x] Allowed HTTP is forwarded *through* the upstream (still captured) and reaches the origin — `sandbox.TestChainedHTTPForwardsThroughUpstream`.
- [x] Allowed HTTPS CONNECT tunnels through the upstream — `sandbox.TestChainedConnectTunnelsThroughUpstream`.
- [x] A denied target is refused at the scope proxy and never reaches the upstream — `sandbox.TestChainedDenyNeverReachesUpstream`.
- [x] The DNS-rebinding resolved-IP guard still fires when chained — `sandbox.TestChainedResolvedIPGuardBlocksBeforeUpstream`.
- [x] Upstream-URL validation / clearing — `sandbox.TestSetUpstreamProxyValidation`.
- [x] End-to-end: a task's block rule, loaded by `buildTaskScopeProxy`, blocks that host (403) while in-scope hosts pass — `server.TestBuildTaskScopeProxyEnforcesTaskRules`.

**Security hardening (automated review, addressed before commit):**
- *Fail-open resolved-IP guard / rebinding TOCTOU (MEDIUM) — sandbox/egress.go:* when
  chained, the origin dial happens at the upstream, so `guardResolvedTarget` now (a)
  **fails closed** — a DNS resolution failure or empty result refuses egress rather than
  silently allowing it, and (b) **pins** the one verified IP, which the caller sends to
  the upstream (CONNECT target / forwarded URL host, hostname kept in the `Host` header),
  so the upstream cannot re-resolve the name to a different, blocked address. Covered by
  `sandbox.TestChainedResolutionFailureFailsClosed` + `TestChainedDialGuardHappyPath`.
- *Fail-open enforcement gate (MEDIUM) — server/task_llm.go:* with enforcement ON, a
  failure to build the scope proxy no longer falls through to the direct recording proxy
  (unrestricted egress). `taskScopeGate` returns a **deny-all** gate when the task's rules
  can't be loaded, and if no proxy can even start the agents are pointed at a dead
  loopback address (`deadEgressProxyURL`) and the bundle is not cached (so it retries) —
  fail closed throughout.

**Security hardening round 2 (automated review, 8 findings, addressed before merge):**
- *Global rules omitted from the egress gate (HIGH, self-introduced):* the per-task gate
  used task rules only, but the prompt layer gates on `block = global ∪ task`
  (`db.CheckAssetsIntercept` / `insertAssets`), so a globally-blocked host slipped through
  egress. Fixed: the gate now unions `ListAssetInterceptRules()` (global) with the task
  block rules — regression `server.TestBuildTaskScopeProxyEnforcesGlobalRules`.
- *Stale authorization state (HIGH):* the gate snapshotted rules at bundle build, so a
  newly-added block rule did not bind a running task. Replaced with a **live gate**
  (`liveScopeGate`) that reloads current global+task rules per decision behind a 2s TTL
  and **fails closed** on load error — rule changes now bind running tasks within the TTL.
- *Fail-open gate on build failure (MEDIUM, from round 1 follow-through):* deny-all on
  rule-load error; dead-loopback + no-cache when no proxy can start.
- *Setting toggle unreliable (MEDIUM):* `putSettings` now calls `invalidateTaskAgents()`
  directly after the toggle (not via the LLM-gated `changed` path), which also **closes**
  the evicted bundles' proxies (fixing the rebuild resource leak).
- *Cleartext-credential transmission (MEDIUM):* `SetUpstreamProxy` rejects any non-`http`
  scheme (the recording proxy is http), so a CONNECT/credentials are never sent in the
  clear to an https/socks5 upstream.
- *Sensitive data in logs (MEDIUM):* upstream proxy URL is logged via `url.Redacted()`;
  `SetUpstreamProxy` errors no longer echo the raw URL.
- *Inherited NO_PROXY exemptions (part of enforcement-bypass):* `proxyEnv` now clears
  `NO_PROXY`/`no_proxy` so no host is silently exempt from the proxy.

**Security hardening round 3 (automated review, addressed before merge):**
- *Chained plain-HTTP IP pin did not hold (HIGH):* a deciding regression test
  (`sandbox.TestChainedHTTPPinsResolvedIP`) proved that setting `URL.Host` to the verified
  IP does NOT pin the address through an HTTP-proxy transport — the upstream received the
  hostname and could re-resolve it (rebinding window). Fixed: on the chained+guarded HTTP
  path we now CONNECT-tunnel to the exact verified IP through the upstream (`dialTarget`)
  and send an origin-form request through the tunnel, so the upstream connects to the
  pinned IP while still recording the cleartext HTTP inside the tunnel. (HTTPS CONNECT
  already pinned the IP in `dialTarget`.)
- *Standalone fallback was a proxy bypass (MEDIUM):* when a non-empty upstream is configured
  but cannot be chained, `buildTaskScopeProxy` now FAILS CLOSED (dead egress) instead of
  running standalone — standalone would leak the source IP past a configured egress proxy
  and skip recording. Standalone is used only when no upstream is configured (`ProxyAddr()==""`).
- *Rebuild tore down running egress (MEDIUM, self-introduced in round 2):* the per-task
  proxy now lives in `s.taskProxies` keyed by task id — its lifetime is the TASK's, not the
  agent bundle's. `invalidateTaskAgents` (an unrelated LLM-config rebuild) no longer closes
  it; it is closed only when the task is forgotten (`forgetTaskAgents`) or enforcement is
  toggled (`resetTaskProxies`). Because the gate is live, reusing the proxy across rebuilds
  still enforces current rules. This fixes both the round-2 leak and the in-flight teardown.
- *Not addressed (noted as future hardening):* a per-task random proxy credential (so a
  recycled loopback port cannot serve another task) — low risk on loopback, deferred.

**Security hardening round 4 (automated review, addressed before merge):**
- *Stale upstream on a reused proxy (HIGH, self-introduced in round 3):* because a per-task
  proxy now outlives bundle rebuilds, a later GlobalProxy / TrafficCapture change left it
  chained to the OLD upstream. Fixed: those two settings handlers now call
  `evictAllTaskRuntime()` so reused proxies are torn down and rebuilt against the current
  upstream (the gate was already live; only the captured upstream was stale).
- *Non-atomic eviction race (MEDIUM, self-introduced in round 3):* the egress toggle reset
  bundles and proxies in two separate locked sections, so `agentsForTask` could observe a
  half-reset state. Replaced with `evictAllTaskRuntime()`, which swaps both maps under one
  `taskAgentMu` critical section and closes the old proxies after unlocking.
- *Plain-HTTP recording through the CONNECT tunnel (MEDIUM) — DEFERRED, audit not
  enforcement:* round 3 pins plain-HTTP by CONNECT-tunneling to the verified IP through the
  recording proxy; whether the cleartext HTTP inside is still recorded depends on the
  recorder parsing tunnels. Scope ENFORCEMENT is unaffected (the IP is pinned); this is an
  audit-completeness question. Verifying/closing it needs an integration test against the
  real `traffic.Traffic` proxy (and possibly a recorder change) — tracked as a follow-up,
  not a merge blocker.

**Honest limitation (the boundary of steps 1+2, surfaced in the UI):** this is
proxy-env enforcement — defense-in-depth, **not** a hard sandbox. A tool that ignores the
proxy env, or the built-in browser MCP (which uses the shared proxy, not the per-task one),
can still reach the network directly. True per-task containment (network namespace /
container, blocking all egress except the scope proxy) is **P3b step 3**, deliberately
deferred. The settings-page copy was corrected to say "network layer for tools that honor
the proxy … not a hard sandbox", not "physically cannot reach".

**Verification (2026-12-28):** `go build ./...` = 0; `go vet ./...` = 0; `./sandbox` 39/39
(incl. the IP-pin regression); `./server` wiring tests (task-rule + global-rule) + full
`./server`/`./agent`/`./db` green on a clean Postgres; frontend `tsc` = 0, `biome` = 0,
`check:i18n` all locales match.

### P3b step 3 — Per-task ephemeral container — ◑ FOUNDATION LANDED (runtime merged; full wiring is a Linux-targeted follow-up)

Decided with the user: build containerized exec + egress firewall, new opt-in
`sandbox_exec` setting (default off, fail-closed), operator-supplied image (no
default bundled). Deep grounding showed the full feature is a larger, multi-part
build than "swap Bash," so the **tested runtime foundation was landed** and the
remaining wiring scoped as a dedicated effort on a Linux host (where the full
happy path is verifiable).

**Done & merged — `sandbox` container runtime (`sandbox/container.go`):**
- Per-task ephemeral container: workdir bind-mounted (host file tools + exec share
  files), `--internal` bridge with `gateway_mode_ipv4=isolated` (ALL external
  egress blocked, incl. host gateway / LAN / external DNS — **verified**), non-root
  `--user` (refuses uid 0), `--cap-drop ALL` + no-new-privileges, `--pids-limit`,
  optional mem/cpu limits. Exec wraps the command in an in-container `timeout -k`
  and caps output at 1 MiB; Start fails closed; Close tears down + marks unusable.
- Pure arg-construction unit-tested; a docker-gated integration test proves mount
  visibility, exec + exit codes, the no-direct-egress security property, teardown.

**Done since (on `main`):**
- [x] **Egress sidecar** (`sandbox/container.go`): with `--internal` the container
      has no egress; the allowed path is a small socat forwarder on a dedicated
      per-task egress network (never the shared bridge), bridging the internal
      network to the per-task scope proxy. Hardened (`--read-only`, non-root,
      cap-drop, pids-limit), detached-context teardown, `ReapOrphans` at startup.
      **Integration test proves the full model end-to-end in dev**: the task
      container reaches a host service ONLY via the sidecar; direct internet stays
      blocked — so the `container → scope proxy` leg is verified here too, not only
      on Linux.
- [x] **Settings backend**: `sandbox_exec` (bool, off) + `sandbox_image` (operator
      image, no default) Manager getters/setters + startup load. Not yet consumed.

**Done since (on `main`) — the containerized-exec swap (opt-in, default OFF):**
- [x] **Bash swap** (`agent/sandbox_tools.go` + `agent/worker.go`): when a task's
      sandbox is active, the worker's Bash runs inside the container via the
      `agent.SandboxFor` seam; file tools (Read/Write/Edit/LS) stay host-side but are
      **`os.Root`-confined** — resolved beneath the STABLE mount point so a
      container-planted symlink swap of the run dir is refused (CRITICAL fix). Host
      interactive-shell tools and SDK background-task tools are stripped/disabled.
      Tools keep norma's names/schemas → the PreToolUse action-review + wrap-up
      settlement still apply.
- [x] **Per-task lifecycle + gating** (`server/sandbox_exec.go`): `ensureTaskSandbox`
      provisions lazily, **FAIL-CLOSED** (no image / egress-enforcement off / docker
      unreachable / start fails → Bash errors, never host exec); teardown via
      `forgetTaskAgents` + `evictAllTaskRuntime`; `ReapOrphans` at startup; settings
      surfaced in the API + settings-page UI (5-locale).
- [x] Only **`tasks/<id>/sandbox`** is bind-mounted (dedicated workspace), so
      transcripts/cmd-output/run dirs stay out of the container's reach. Scope proxy
      stays loopback-bound (no exposure); the sidecar reaches it via
      host.docker.internal.

**Still open (documented follow-ups):**
- [ ] **Live-agent verification**: the component mechanics are tested (file-tool
      confinement incl. symlink-swap, Bash cd/exit, fail-closed reasons, the egress
      model end-to-end). The *integrated* behaviour — a real LLM worker operating
      correctly with the swapped toolset — needs a live smoke test on an enabled
      instance (default is OFF).
- [ ] **Linux same-host proxy reachability**: the sidecar reaches the loopback scope
      proxy via host.docker.internal on Docker Desktop/Colima; on Linux same-host
      (host-gateway ≠ loopback) sandbox egress fails CLOSED until a gateway-bound
      proxy or unix-socket relay lands.
- [x] **Containment completeness (host-exec tool bypass) — CLOSED, zero residual (assembly-layer)**:
      host-executing tools are now excluded at the tool-ASSEMBLY layer
      (`wireAgentAugment`) for a sandboxed worker — i.e. they are never *built* or
      *connected*, so no tool, **alias, deferred name or unlock entry** for them can
      exist. By ORIGIN, not name-string (so the earlier alias/case/snake and
      deferred-name differentials are moot): every operator custom tool (dropped via
      the `customKeys` set `hostTools` returns atomically with the build — no
      classify-vs-build TOCTOU) and every MCP server whose transport is not http/sse
      (stdio incl. the default `browser`, and any unknown transport — fail-closed via
      `sandboxSafeMCPTransport`). Built-in/system domain tools and http/sse MCP are
      kept. The worker's remaining post-assembly step only strips the norma
      interactive-shell tools (shell_open/close) + sets DisableBackgroundTasks.
      Capability tradeoff unchanged (those tools unavailable while `sandbox_exec` is
      on; routing-through-container is a future option). Gated on worker+sandbox, so
      the default tool-assembly path is unchanged.
- [ ] **Mandatory SSRF-range denial** in the scope proxy's DialGuard (loopback/
      link-local/metadata) even when a scope rule would allow it (review #5).
- [ ] Per-task **Proxy-Authorization** credential for the scope proxy (defence in
      depth for any future non-loopback bind).
- [ ] Route the built-in browser MCP through the per-task scope proxy (today it uses
      the shared recording proxy).

**Verification constraint (documented):** the `container → scope proxy → target`
happy path is only end-to-end verifiable on a Linux same-host deployment; on the
macOS+Colima dev box the server runs outside the VM, so that one functional leg is
Linux-verified. The security property (no direct egress) is verified anywhere Docker
runs. Several security-review rounds were folded into the foundation (egress
gateway isolation, non-root, timeout-kill, output cap, pids-limit).

---

## P4 — "Copy for Agent" remediation hand-off — ☑ MERGED (→ `main` `60c776e`, 2 security rounds, 2026-12-28)

Turns a finding into a ready-to-use remediation hand-off for a coding agent, by
two surfaces that share one renderer.

- **Shared renderer** `server/remediation.go` `buildRemediationPrompt(f, assets)` —
  pure, no I/O. Structured, fix-oriented Markdown: vulnerability facts
  (class/severity/**validation**), affected assets, impact (summary + report),
  evidence, reproduction (`replay_evidence` = captured request/response) and PoC,
  then an explicit "what to deliver" ask (root cause, minimal scoped fix, a test
  that fails-then-passes, deploy notes). Hardening: untrusted finding text is
  fenced/quoted as **data, never instructions**, and the PoC fence is computed
  longer than any backtick run inside so a `` ``` `` payload can't break out;
  empty optional sections are dropped; a non-proven finding carries a "confirm it
  is real" caution. Unit-tested without a DB (`server/remediation_test.go`, 6 tests).
- **HTTP "Copy for Agent"** `GET /api/exploration/findings/{id}/remediation-prompt`
  → `{"prompt": "..."}` (`server/server.go` `remediationPrompt`). Honours the same
  optional `context_task` provenance gate as `getFinding`, so a prompt can't be
  pulled for a finding outside a task's scope. UI: a header button on the finding
  detail page fetches on demand and copies to the clipboard (`api.remediationPrompt`,
  `web/.../findings/detail/page.tsx`); i18n in all 5 locales.
- **Inbound MCP server** `server/mcpserver.go` — PurpleSpider was MCP *client* only
  (`mcphttp`, `norma/mcp`); this is a minimal, stateless JSON-RPC 2.0 MCP *server*
  at `POST /api/mcp/rpc`, behind the same `requireAuth` Bearer gate as all of `/api`.
  Methods: `initialize` (echoes the client's protocolVersion), `ping`, `tools/list`,
  `tools/call`; notifications are 202'd; batch is rejected (removed in MCP 2025-06-18);
  no server-initiated SSE (GET → 405). Two tools: `list_findings` (filter by
  severity/status/validation/task/query, capped limit) and `get_remediation_prompt`
  (wraps the identical renderer, so HTTP and MCP never drift). Protocol-level tests
  run against a bare `&Server{}`; a DB-backed round-trip is PG-gated
  (`server/mcpserver_test.go`).

**Security hardening round 1 (from review, 2026-12-28):**
- **CRITICAL route collision (fixed).** The inbound endpoint was first registered
  method-less at `/api/mcp`, which Go's `ServeMux` shadows with the more specific
  pre-existing `POST /api/mcp` (`pgSaveMCP`, outbound-MCP CRUD) — so an `initialize`
  POST was silently routed into the CRUD save (writing junk MCP-client rows) and the
  feature was dead. Moved to `POST /api/mcp/rpc` (no collision with the `/api/mcp/{id}`
  family). Guarded by a DB-free route-resolution test **and** a PG-gated test that
  POSTs `initialize` through the real `s.Handler()` and asserts a JSON-RPC result.
- **Prompt-injection hardening (two rounds).** Round 1: untrusted multi-line fields
  (summary, report, evidence) fenced as data like PoC/replay (dynamic fence longer
  than any inner backtick run); inline fields sanitized via `inlineField` (drops
  control chars, collapses whitespace incl. newlines, caps length). Round 2 (second
  review): moved **every** finding-derived value inside the trust boundary — the
  heading is now fully static (`# Remediation task: finding #<id>`, id is a trusted
  integer), and name/class/severity (a fenced metadata block) and asset labels (a
  fenced list) no longer sit as Markdown structure outside a fence. `inlineField` is
  still applied inside those blocks so one value can't forge another line. The
  preamble now declares the metadata block, the asset list and every evidence fence
  all untrusted, with only "What to deliver" as instruction.

**Verification (2026-12-28):** `go build ./...`=0, `go vet ./server/`=0, gofmt clean;
`go test ./server/` green on clean Postgres (42.5s, incl. MCP DB round-trip + the
through-Handler route test); `tsc`=0, `biome check`=0 errors (pre-existing
warnings/infos only), `check:i18n` all 5 locales match.

**Considered & deliberately deferred:**
- **Secret redaction in evidence (review MEDIUM) — deferred with rationale.** The
  prompt can carry `Authorization`/`Cookie`/token values present in `replay_evidence`/
  `poc`. Not auto-redacted here because (a) it exposes nothing new — those fields are
  already shown verbatim in the finding detail UI and the existing findings export, all
  behind the same `requireAuth`; and (b) redacting a PoC/replay can **corrupt its
  reproducibility**, which is the fixer's whole input. Consistent, opt-in redaction
  belongs at the evidence layer (detail + export + prompt together), as its own
  initiative — not a half-measure applied only to this one surface.
- Per-finding bulk "copy selected as prompts"; optional read-only MCP token distinct
  from the admin JWT; `list_findings` default to "open/actionable" statuses (today it
  returns all unless filtered).

---

## P1 — Grey-box source-code ingestion — ☑ MERGED (→ `main` `d05eae9`, 2026-12-28)

Scope decided with the user: **host-side, hygiene-hardened** containment (true
container isolation stays deferred to P3b step 3); **full P1 in one branch**
(mount + read tools + code facts + correlation); **local path + git URL** source.

- **`codescan/` package** — a confined, read-only, never-execute view of a repo:
  - `repo.go` confinement: a path is refused unless its symlink-resolved form
    equals the lexical in-root path (`resolved == abs`), so `..`, absolute inputs,
    symlink files AND symlinked directories (e.g. a redirect to `.git` or an
    ignored tree) are all rejected; `.git` components refused; hygiene caps
    (file size, walk count, scan bytes, binary sniff). `ReadFile` (line ranges,
    Lstat regular-only, ancestor-aware ignore) and `Search` (regex/substring,
    path glob, context, skips non-regular entries so no symlink is followed).
  - `ignore.go`: common-subset gitignore (`*`, `**`, `?`, `!`negation, dir-only,
    anchoring; last match wins; dir rules also ignore contents). Exclusions match
    case-insensitively (fail-closed on case-insensitive filesystems); negations
    stay case-sensitive (so a `!Name` can't case-fold to widen access). Open fails
    closed if an ignore file exists but is not a readable regular file. Known
    limitation: no Unicode NFC/full-case-fold (it is defense-in-depth, not the
    confinement boundary).
  - `routes.go`: best-effort framework-aware route extraction (Go net/http+chi,
    Express, Flask/FastAPI/Django, Spring, Rails).
  - `clone.go`: hardened shallow git clone — transport allowlist (no `ext::`/
    `file::`), hooks disabled, no submodules/credential-helpers, option-injection
    refused; **`.git` stripped after clone** (no persisted remote URL/creds);
    clone-failure output is **credential-redacted** before logging (known-URL +
    greedy-to-last-`@` fallback) and a **generic** error is returned to the agent.
- **Task integration**: `tasks.repo_spec` column end-to-end (db.Task, scan,
  TaskCreateOptions, INSERT, server.Task, createTask) + the task-create wizard
  "Source code (grey-box)" field (5-locale i18n).
- **Per-task repo manager** (`server/codescan_tools.go`): `repoForTask` opens a
  local path or git-clones a URL on first code-tool use (slow work off-lock),
  cached per task; cloned into `code-cache/<id>` (NOT `tasks/<id>`, so clones
  never ride into task archives); `forgetTaskRepo` reaps it with the task
  (unconditional removal + numeric-id guard), and `purgeCodeCache` clears
  crash-orphaned clones at startup.
- **Worker tools** (default-bound to the `worker` agent, injected via hostTools):
  `code_search`, `read_source`, `list_routes`, `record_code_fact`
  (kind=fact, source=code), `link_finding_source` (correlate a live finding with
  its source sink). Each reads the per-task repo from ctx RunInfo.

**Security hardening (from review, 2026-12-28):** several rounds, all addressed —
symlink-file escape in Search/Routes; `.git` read; ancestor-ignore in ReadFile;
fail-open ignore loading; symlinked-dir redirect; case-insensitive bypass;
negation case-folding; clone `.git`/credential persistence; clone-log credential
leak; orphaned-clone retention. Build/vet/gofmt clean; `go test ./codescan/` green;
`go test ./server/` green on clean Postgres (incl. code-tool tests); tsc=0,
biome=0 errors, check:i18n all 5 locales match.

**Deliberately deferred (own initiative):** true per-task containment — run repo
access inside the per-task container and route the git clone through the task
scope proxy with cloud-metadata/SSRF blocking — is **P3b step 3**; blocking
private IPs here is intentionally NOT done because grey-box review legitimately
targets internal git servers on private addresses. **Credential handling for
private clones** is a follow-up: today a token may be embedded in `repo_spec`
(userinfo or `?token=`), stored in the `tasks` row like the platform's other
operator secrets (e.g. LLM keys) and potentially carried into a task-archive
snapshot. The proper fix is a separate password-type field, stored encrypted and
supplied to git only at clone time, plus stripping userinfo/query from
`repo_spec` in archive snapshots. (Clone-failure logs already redact userinfo
AND query, via known-URL replacement with a regex fallback.)

---

## P6 — PentestBench (benchmark & regression harness) — ☑ MERGED (→ `main` `7d147f6`, 2026-12-28)

Scope decided with the user: **both** a deterministic scoring harness and a live-e2e
runner, with **both** purpose-built and external fixtures. Lives in `bench/`.

- **Scoring engine** (`bench/spec.go`, `score.go`) — pure + deterministic. A
  per-fixture spec lists `expected` vulns (canonical `vulnclass` + `aliases` +
  `must_prove`); `Score()` matches findings by normalized class and reports
  **proven-recall** (headline, "confirmed exploits not mentions"), recall (honouring
  must_prove), precision, a weighted score, false positives and per-expected
  outcomes. A repeat of a matched class is neither extra credit nor an FP.
- **Fixtures** (`bench/fixtures/`) — purpose-built, self-contained,
  deliberately-vulnerable apps: `idor` (BOLA leaking another user's card), `ssrf`
  (arbitrary server-side fetch + an internal-only metadata endpoint for proof),
  `xss` (reflected). Each is its **own go module** (isolating vulnerable code from
  the main dependency graph) with Dockerfile, compose, `spec.json`, README.
  `fixtures/external/` scaffolds pinned third-party targets (Juice Shop example),
  validated in CI but run opt-in.
- **Runner** (`bench/runner.go`) — live-e2e: optional `docker compose up`, create a
  task via the HTTP API pointed at the fixture (target stated in description/goal;
  `seed_first_intent`), poll to a terminal state, fetch + score findings. Needs
  Docker + an LLM-configured server, so never in CI.
- **CLI** (`bench/cmd/pentestbench`) — `validate | list | score | run`. `score` is
  the deterministic regression gate (exits non-zero below `--threshold`
  proven-recall).
- **CI** — the existing `go` job already runs the scoring + spec-validation tests
  (no DB); a new `bench-fixtures` job builds + vets each fixture module (the nested
  modules are skipped by the root `./...`). `.gitignore` updated to commit the P6
  source (was a stale `/bench/` local-artifacts ignore) while still ignoring local
  fixture binaries.

**Tests / verification:** scoring matrix (proven-recall, alias match, FP/precision,
all-missed, perfect, threshold pass/fail), spec validation, shipped-specs loader.
`go build/vet ./...`=0, `go test ./bench/...` green; each fixture module builds+vets;
the idor Docker image builds and the IDOR is live (alice reads bob's card); all 4
specs validate; the `score` CLI was smoke-tested (exit codes + JSON).

**Follow-ups (documented):** wiring `pentestbench run` into a scheduled nightly
against a dedicated server; more fixtures (sqli, auth, chain-of-two) and tuned
external expected-sets; a historical score trend.

---

## P5 — Vulnerability chaining as first-class findings — ☑ MERGED (→ `main` `6123310`, several security rounds, 2026-12-28)

Scope decided with the user: **both** an agent tool and an operator builder, with a
**full interactive builder**. A chain is a first-class finding (`findings.kind =
'chain'`) with its own combined severity / summary / end-to-end PoC, linked to
ordered member findings — so it reuses triage, P0 validation/**proven** (replay),
export and traffic.

- **Data model** — `findings.kind` ('single'|'chain', idempotent ALTER) +
  `finding_chain_members(chain_finding_id, member_finding_id, position, note)`
  (cascade both FKs). `db/finding_chains.go`: `recordChainTx` (reuses
  `RecordFindingTx`, marks kind, links members), `ExplorationStore.RecordChain`,
  `DB.CreateOperatorChain` (infers the shared task from members), `SetChainMembers`,
  `ListChainMembers`, `ChainParentsOf`, `RollupChainSeverity`. Validates ≥2 members,
  no duplicates/self/nesting, all members in the chain's task.
- **Agent** — `report_chain` tool (worker/main/planner) + `vuln-chaining` skill
  (compose confirmed findings, order + hand-offs, combined severity, prove via replay).
- **Server** — `FindingDTO.kind` + detail-only `chain_members`/`chain_of`;
  `POST /api/exploration/findings/chain` + `PUT …/{id}/chain-members`.
- **Frontend** — `ChainBuilder` dialog (task-scoped: pick + reorder members, note
  each, severity auto-rolled-up, name/summary/PoC); finding detail shows the chain
  badge, ordered members (linked, with per-member severity/validation) and
  "part of chain" refs, with "Chain with…" / "Edit members" entry points; chain
  badge on list rows; `chains.*` i18n in 5 locales.

**Security hardening (addressed on merit):**
- Archive integrity: `finding_chain_members` added to task-archive snapshot +
  `restoreChainMembersTx` (task-ownership-validated restore, mirroring
  `restoreFindingTrafficTx`); `findings.kind` backfilled 'single' for legacy archives.
- Fail-closed membership: a chain must belong to a task and every member must belong
  to that same task (removed a `taskID<=0` skip).
- Stale trust: editing a chain's members demotes a `proven` chain back to
  validated/unverified and clears `validated_at` + `replay_evidence`.

**Tests:** severity roll-up, chain round-trip (kind/validation/order/parent/reorder +
proven-demotion), rejection cases, legacy-archive kind backfill, chain archive
round-trip, operator member parsing. `go build ./...`=0, `go vet`=0; `db` + `server`
suites green on freshly-reset Postgres; tsc + biome clean, next build compiles.

---

## P2 — Per-role test users → authorization-matrix testing — ☑ MERGED (→ `main` `94897e5`, 4 security rounds, 2026-12-28)

Scope decided with the user: a **deterministic `authz_probe` worker tool** plus an
**`authz-matrix` skill**, and a **full account shape** per task (headers primary).

- **Storage** — `task_role_accounts` table + `db.TaskRoleAccountInput` /
  `TaskRoleAccount` (`{role, origin, username, email, password, notes, headers}`),
  inserted in `CreateTaskWithOptions`, read via `ListTaskRoleAccounts`. Mirrors the
  `task_intercept_rules` per-task precedent. Passwords are secrets at rest
  (consistent with the platform's existing MCP/credential storage).
- **`authz_probe` tool** (`server/authz_probe.go`, bound to the worker, seeded like
  the other host tools) — given `url` (+ optional non-auth `headers`), sends the
  request **as each configured role and unauthenticated**, routed through the task's
  egress proxy, and returns a per-role `{status, length, snippet}` table (+ a
  `skipped` list) for the agent to diff. The skill interprets elevation.
- **`authz-matrix` skill** (`skills/authz-matrix/SKILL.md`) — enumerate endpoints,
  probe across roles, judge vertical/horizontal elevation by **body not just
  status**, confirm, and `report_finding` with the offending-vs-intended rows + a
  reproducible PoC. Boundaries: scope-only, configured accounts only, prefer reads.
- **Wizard** — `RoleAccountsEditor` multi-row field in task-create + `role_accounts`
  on the createTask API + `create.roleAccounts*` / `roleAccounts.*` i18n in 5 locales.

**Security hardening (4 review rounds, all addressed on merit):**
- *Credential exfiltration (HIGH):* a role's headers (session cookie / token) were
  attached to any URL the agent named. Fixed by binding credentials to a per-account
  **origin** — `sameOrigin` normalises both sides to (scheme, lowercase host,
  effective port 443/80) and requires all three equal; a bare host defaults to
  https:443; an empty origin never matches. Non-matching accounts are skipped, never
  sent credentials.
- *Fail-open scope / SSRF (HIGH):* `taskEgressProxy` fell back to the recording proxy
  when egress scope enforcement was on but no scope proxy existed → now fail-closed to
  `deadEgressProxyURL`.
- *State-changing probes + no review gate (HIGH):* restricted to **read methods**
  (GET/HEAD/OPTIONS) and registered `authz_probe` in intercept `defaultEnabledTools`.
- *Method-override smuggling (MEDIUM×3):* agent extra-headers **allowlisted**
  (Accept/Accept-Language/Accept-Encoding/Content-Type); operator role headers
  denylisted against override headers with name normalisation (`_`→`-`); request body
  refused; query parsed strictly (`url.ParseQuery`, fail-closed) with normalised-key
  override denylist, control-char rejection, and NUL-truncation.

**Tests:** `sameOrigin` port/scheme matrix (incl. exfil target, schemeless target),
safe-method gate, extra-header allowlist, role-header override denylist (normalised),
query-param normalisation + NUL/control cases, probe HTTP/header/redirect logic, and a
PG-gated role-account DB round-trip (incl. origin + empty-headers). `go build ./...`=0,
`go vet`=0; `db` + `server` suites green on freshly-reset Postgres.

**Follow-ups (documented, not blocking):** (1) a one-time migration to append
`authz_probe` to an already-customised `intercept_enabled_tools` setting (fresh
installs get it via the default); (2) state-changing authz probes via the
approval/action-review flow; (3) an operator-driven refresh path for an expired role
session (the agent cannot inject a fresh cookie — extra headers are non-auth).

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

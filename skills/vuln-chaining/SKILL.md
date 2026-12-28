---
name: vuln-chaining
description: Use this skill to compose already-confirmed findings into a single end-to-end attack chain finding when the real impact comes from chaining primitives (e.g. open-redirect → token theft → account takeover) rather than any one finding alone.
---

# Vulnerability Chaining

Real-world impact is usually a **chain**, not a single primitive. A reflected
parameter, a permissive CORS policy, and a long-lived token are each "medium" on
their own but together are account takeover. This skill turns that reasoning —
which you already do when planning serial steps — into a **stored `kind=chain`
finding** with a combined severity and one end-to-end proof.

A chain is itself a finding, so it inherits triage, validation/**proven** (P0
replay), export and traffic. Build it from findings you have **already reported**.

---

## When to chain

Chain when a sequence of this task's findings composes into impact greater than any
member alone, and you can state the **order** and the **hand-off** between steps
(what the output of step _n_ gives the attacker for step _n+1_). Typical shapes:

- Entry → pivot → objective (SSRF → metadata creds → privilege escalation).
- Primitive → amplification (open redirect → OAuth token leak → ATO).
- Info leak → targeted exploit (verbose error → exact version → known RCE).

Do **not** chain unrelated findings just to inflate severity, and do not chain a
single finding — a chain needs **two or more** members.

---

## Method

1. **Confirm the members first.** Each member must already be a reported finding in
   THIS task (via `report_finding`). Note each one's `finding_id` (the standalone
   record id from the report_finding result — not the exploration node id). Prefer
   members that are themselves validated/proven.
2. **Order them.** List the members earliest-step-first. For each, know the hand-off:
   what it yields that the next step consumes.
3. **Build the end-to-end PoC.** Compose the members' PoCs into one script/sequence
   that runs the whole chain in order, ending with an explicit success assertion
   (the observable objective — "logged in as victim", "read /etc/shadow"). Run it.
   Only claim what you actually reproduced.
4. **Set the combined severity.** Usually **≥ the most severe member**; a chain that
   reaches a far worse objective (e.g. ATO, RCE) is rated by the objective, not the
   weakest link.
5. **Report with `report_chain`**: `name`, `severity`, `summary` (how the members
   compose), `poc` (the end-to-end reproduction), and `members` as the ordered list
   of `{finding_id, note}` where `note` states that member's role in the chain.
6. **Prove it.** The chain becomes `validated` when it carries a PoC; run a retest to
   reproduce it end-to-end and let it become `proven`, exactly like a single finding.

---

## Boundaries

- Members must be findings **in this task**; you cannot chain across tasks, and a
  chain cannot contain another chain.
- Reference real `finding_id`s — never invent ids or members. If a step you need is
  not yet a finding, report it first, then chain.
- The PoC must be one you actually ran end-to-end. Do not fabricate a chain whose
  steps you only reasoned about but did not execute.
- Editing a chain's members later invalidates a prior `proven` status (it must be
  re-proven), so get the membership right before proving.

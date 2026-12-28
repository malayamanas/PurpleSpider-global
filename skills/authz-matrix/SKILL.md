---
name: authz-matrix
description: Use this skill to systematically test broken access control, IDOR, and privilege escalation by replaying discovered endpoints across the task's configured role accounts and unauthenticated, then diffing the responses.
---

# Authorization-Matrix Testing

Under **authorized** conditions, systematically find **broken access control**: a
lower-privilege role, a different tenant, or an unauthenticated client reaching
data or actions that should be denied. This is the highest-yield web class
(IDOR / privilege escalation / cross-tenant access), so test it **methodically**,
not opportunistically.

This skill assumes the task was created with **role accounts** (an `admin`, a
normal `user`, ideally a second-tenant user, …). Each account carries ready auth
material (a cookie / `Authorization` header) and, optionally, username+password.
If no role accounts are configured, say so and stop — ask the operator to add them.

---

## The method

1. **Enumerate the surface.** Collect the endpoints to test: discovered
   routes/APIs (methods, paths, and especially **object identifiers** in the path
   or body — `/api/orders/{id}`, `?account=…`), and sensitive actions
   (delete/update/approve/export, admin-only pages).

2. **Build the matrix.** For each endpoint, the axes are: **every role × the
   unauthenticated client**. For object endpoints, also cross the **object owner**
   axis — e.g. fetch *user A's* object id while authenticated as *user B*.

3. **Probe.** Call the `authz_probe` tool with the request (`method`, `url`, and
   `body`/`headers` if needed). It sends that exact request **as each configured
   role and unauthenticated**, through the task's scope proxy, and returns a
   per-role table of HTTP **status**, response **length**, and a body **snippet**.
   One `authz_probe` call covers the whole row of the matrix for that request.

4. **Diff and judge.** Read the table across roles:
   - **Vertical privilege escalation**: a low-privilege role or the
     unauthenticated probe returns **2xx** (or the same body/length as the
     privileged role) for an endpoint only a higher role should reach.
   - **Horizontal / cross-tenant (IDOR)**: role B successfully reads or mutates an
     object owned by A (2xx + A's data in the body), when probing A's object id as B.
   - A **403/401** (or a distinctly different, empty/error body) for the lower
     roles while only the intended role gets 2xx is the **expected, secure** shape
     — not a finding.
   - Beware false positives: a generic login page returned with status 200, soft
     403s (`{"error":"forbidden"}` with HTTP 200), and endpoints that legitimately
     allow all roles. Judge the **body**, not only the status.

5. **Confirm before reporting.** When the table suggests elevation, re-probe to
   confirm it is reproducible, and prefer a GET/read confirmation over a
   destructive action. Do not perform irreversible actions to "prove" access.

6. **Report.** Emit one `report_finding` per confirmed access-control flaw.
   - `vulnclass`: `broken-access-control` (or `idor` for cross-object access).
   - State the **endpoint**, the **role that should NOT have access**, and the
     **role that should** — i.e. the two rows of the matrix that differ wrongly.
   - `evidence`: the `authz_probe` status/length/snippet rows for the offending
     role vs. the intended role.
   - `poc`: the exact request + the auth material (header/cookie) of the
     offending role, so the finding is reproducible (P0 "proven" path).

---

## Boundaries (Agent MUST read — violation = out of bounds)

- Test only endpoints **in the task's scope**. `authz_probe` routes through the
  scope proxy, which enforces this — a blocked target simply fails.
- Use only the **configured role accounts**. Do not create new accounts, brute-
  force credentials, or guess passwords.
- Prefer **read** probes. Only attempt a state-changing request when it is
  necessary to demonstrate the flaw, it is reversible, and the goal/constraints
  permit it. Never run destructive actions to prove access.
- `authz_probe` sends each role's **configured** headers (cookie / token) and is
  read-only (GET/HEAD/OPTIONS). Its `headers` argument is for shared **non-auth**
  headers only (Accept, Accept-Language, Accept-Encoding, Content-Type) — auth
  material and method-override headers there are refused, so you cannot smuggle one
  role's session onto another's probe. A role's credentials come only from its
  configured account; if a stored session has expired, note it and ask the operator
  to refresh that account's headers rather than trying to inject a new one.

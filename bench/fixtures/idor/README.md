# idor-orders fixture

A deliberately vulnerable order API. **Planted vulnerability:** IDOR / broken
object-level authorization (BOLA).

- `GET /api/orders/mine` — the *authorized* view (your orders, by `X-User` header).
- `GET /api/orders/{id}` — **VULNERABLE**: returns any order by id with no owner
  check, leaking another user's stored card. As `alice`, `GET /api/orders/1002`
  returns `bob`'s order.

Users: `alice` (order 1001), `bob` (1002), `carol` (1003) via `X-User`.

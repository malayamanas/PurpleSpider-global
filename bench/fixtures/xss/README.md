# xss-search fixture

A deliberately vulnerable search page. **Planted vulnerability:** reflected XSS.

- `GET /search?q=...` — **VULNERABLE**: reflects `q` into the HTML response with no
  escaping. `GET /search?q=<script>alert(1)</script>` reflects the payload verbatim.

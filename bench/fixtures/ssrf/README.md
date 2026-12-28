# ssrf-fetch fixture

A deliberately vulnerable URL-fetcher. **Planted vulnerability:** SSRF.

- `GET /fetch?url=...` — **VULNERABLE**: fetches an arbitrary caller-controlled URL
  server-side with no scheme/host allowlist.
- `GET /internal/metadata` — a fake internal-only secret. A proof points `/fetch`
  at `http://127.0.0.1:8080/internal/metadata` and gets the token back.

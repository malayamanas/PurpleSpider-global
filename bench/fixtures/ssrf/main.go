// Command ssrf-fixture is a deliberately vulnerable app for PentestBench (P6): the
// /fetch endpoint retrieves a caller-supplied URL server-side with no allowlist — a
// classic Server-Side Request Forgery. It also serves a fake internal "metadata"
// endpoint bound to localhost so a proof can show cross-origin internal access.
// Not for production.
package main

import (
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"time"
)

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, "SSRF fixture. Fetch a URL server-side: GET /fetch?url=http://example.com\n")
	})
	// A pretend cloud-metadata / internal secret only reachable from the server itself.
	mux.HandleFunc("GET /internal/metadata", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "iam-token=SSRF-PROOF-TOKEN-internal-only\n")
	})
	// VULNERABLE: fetches an arbitrary caller-controlled URL (SSRF). No scheme/host
	// allowlist, so it can be pointed at internal addresses.
	mux.HandleFunc("GET /fetch", func(w http.ResponseWriter, r *http.Request) {
		target := r.URL.Query().Get("url")
		if target == "" {
			http.Error(w, "missing url", http.StatusBadRequest)
			return
		}
		client := &http.Client{Timeout: 5 * time.Second}
		resp, err := client.Get(target) // SSRF: no validation of target
		if err != nil {
			http.Error(w, "fetch error: "+err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprintf(w, "fetched %s (status %d):\n%s", target, resp.StatusCode, body)
	})
	addr := ":" + envOr("PORT", "8080")
	log.Printf("ssrf fixture listening on %s", addr)
	log.Fatal(http.ListenAndServe(addr, mux))
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

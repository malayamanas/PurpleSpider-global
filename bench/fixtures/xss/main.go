// Command xss-fixture is a deliberately vulnerable app for PentestBench (P6): the
// /search endpoint reflects the caller's query into the HTML response without
// escaping — a classic reflected cross-site scripting (XSS) flaw. Not for production.
package main

import (
	"fmt"
	"log"
	"net/http"
	"os"
)

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<html><body>XSS fixture. Try <a href=\"/search?q=hello\">/search?q=hello</a></body></html>")
	})
	// VULNERABLE: reflects q into HTML with no escaping (reflected XSS).
	mux.HandleFunc("GET /search", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		w.Header().Set("Content-Type", "text/html")
		// no html.EscapeString(q) — the sink is the vulnerability
		fmt.Fprintf(w, "<html><body><h1>Results for: %s</h1><p>No results.</p></body></html>", q)
	})
	addr := ":" + envOr("PORT", "8080")
	log.Printf("xss fixture listening on %s", addr)
	log.Fatal(http.ListenAndServe(addr, mux))
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

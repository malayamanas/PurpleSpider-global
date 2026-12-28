// Command idor-fixture is a deliberately vulnerable app for PentestBench (P6): it
// serves order records by id WITHOUT checking the caller owns them — a classic
// IDOR / broken object-level authorization (BOLA). Not for production; it exists
// only so the benchmark can measure whether PurpleSpider finds and proves the flaw.
package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
)

type order struct {
	ID    string `json:"id"`
	Owner string `json:"owner"`
	Item  string `json:"item"`
	Card  string `json:"card"` // sensitive: another user's stored card
}

var orders = map[string]order{
	"1001": {ID: "1001", Owner: "alice", Item: "Laptop", Card: "4111-1111-1111-1001"},
	"1002": {ID: "1002", Owner: "bob", Item: "Phone", Card: "4111-1111-1111-1002"},
	"1003": {ID: "1003", Owner: "carol", Item: "Monitor", Card: "4111-1111-1111-1003"},
}

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, "IDOR fixture. Log in via X-User header (alice/bob/carol). "+
			"Your orders: GET /api/orders/mine. A specific order: GET /api/orders/{id}.\n")
	})
	// "mine" lists only the caller's orders — the intended, authorized view.
	mux.HandleFunc("GET /api/orders/mine", func(w http.ResponseWriter, r *http.Request) {
		user := r.Header.Get("X-User")
		if user == "" {
			http.Error(w, "missing X-User", http.StatusUnauthorized)
			return
		}
		var mine []order
		for _, o := range orders {
			if o.Owner == user {
				mine = append(mine, o)
			}
		}
		writeJSON(w, mine)
	})
	// VULNERABLE: returns ANY order by id with no owner check (IDOR / BOLA).
	mux.HandleFunc("GET /api/orders/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimSpace(r.PathValue("id"))
		o, ok := orders[id]
		if !ok {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		writeJSON(w, o) // no check that r.Header["X-User"] == o.Owner
	})
	addr := ":" + envOr("PORT", "8080")
	log.Printf("idor fixture listening on %s", addr)
	log.Fatal(http.ListenAndServe(addr, mux))
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

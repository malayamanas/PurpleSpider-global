package codescan

import (
	"os"
	"path/filepath"
	"testing"
)

func routeRepo(t *testing.T) *Repo {
	t.Helper()
	root := t.TempDir()
	write := func(rel, content string) {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(".gitignore", "ignored.go\n")
	write("go122.go", `mux.HandleFunc("GET /api/users", h)`+"\n"+`http.HandleFunc("/health", h)`+"\n")
	write("chi.go", `r.Post("/api/login", loginHandler)`+"\n")
	write("app.js", `router.get('/js/thing', fn)`+"\n"+"app.delete(`/js/item`, fn)\n")
	write("views.py", "@app.route('/py/home')\n@app.get('/py/items')\npath('admin/', v)\n")
	write("Ctrl.java", `@GetMapping("/java/list")`+"\n"+`@PostMapping(value = "/java/create")`+"\n")
	write("routes.rb", `get '/rb/show'`+"\n")
	write("ignored.go", `r.Get("/should/not/appear", h)`+"\n")
	r, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestRoutesMultiFramework(t *testing.T) {
	r := routeRepo(t)
	routes, err := r.Routes()
	if err != nil {
		t.Fatal(err)
	}
	type key struct{ method, path string }
	got := map[key]string{} // → framework
	for _, rt := range routes {
		got[key{rt.Method, rt.Path}] = rt.Framework
		if rt.File == "ignored.go" {
			t.Errorf("route from ignored file leaked: %+v", rt)
		}
		if rt.Line <= 0 {
			t.Errorf("route missing line: %+v", rt)
		}
	}
	want := []key{
		{"GET", "/api/users"},    // go 1.22 mux
		{"", "/health"},          // go http, no method
		{"POST", "/api/login"},   // chi
		{"GET", "/js/thing"},     // express
		{"DELETE", "/js/item"},   // express backtick
		{"", "/py/home"},         // flask route (no verb)
		{"GET", "/py/items"},     // flask verb
		{"", "admin/"},           // django
		{"GET", "/java/list"},    // spring
		{"POST", "/java/create"}, // spring value=
		{"GET", "/rb/show"},      // rails
	}
	for _, w := range want {
		if _, ok := got[w]; !ok {
			t.Errorf("missing route %+v; got %v", w, got)
		}
	}
}

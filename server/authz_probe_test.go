package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A server that authorises by the X-Role header: admin → 200 admin-data, else 403.
func authzTestServer() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Role") == "admin" {
			w.WriteHeader(200)
			_, _ = w.Write([]byte("admin-data: secret"))
			return
		}
		w.WriteHeader(403)
		_, _ = w.Write([]byte("forbidden"))
	}))
}

func TestAuthzOneProbeAppliesRoleHeaders(t *testing.T) {
	srv := authzTestServer()
	defer srv.Close()
	s := &Server{}
	client := srv.Client()

	admin := s.authzOneProbe(context.Background(), client, "GET", srv.URL, "", nil, "admin", map[string]string{"X-Role": "admin"})
	if admin.Status != 200 || !strings.Contains(admin.Snippet, "admin-data") {
		t.Errorf("admin probe: status=%d snippet=%q", admin.Status, admin.Snippet)
	}
	unauth := s.authzOneProbe(context.Background(), client, "GET", srv.URL, "", nil, "(unauthenticated)", nil)
	if unauth.Status != 403 {
		t.Errorf("unauth probe should be 403, got %d", unauth.Status)
	}
	// A low-privilege role (wrong header) is also denied.
	low := s.authzOneProbe(context.Background(), client, "GET", srv.URL, "", nil, "user", map[string]string{"X-Role": "user"})
	if low.Status != 403 {
		t.Errorf("low-role probe should be 403, got %d", low.Status)
	}
}

func TestAuthzOneProbeExtraHeadersWin(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(r.Header.Get("X-Role")))
	}))
	defer srv.Close()
	s := &Server{}
	// role sets X-Role=user; the shared extra header overrides it to admin.
	r := s.authzOneProbe(context.Background(), srv.Client(), "GET", srv.URL, "",
		map[string]string{"X-Role": "admin"}, "user", map[string]string{"X-Role": "user"})
	if r.Snippet != "admin" {
		t.Errorf("extra header should win: got %q", r.Snippet)
	}
}

func TestAuthzOneProbeDoesNotFollowRedirects(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/login", 302)
	}))
	defer srv.Close()
	s := &Server{}
	// A redirect-following client would resolve to 200; our probe client must not.
	r := s.authzOneProbe(context.Background(), s.authzProbeClientDirect(), "GET", srv.URL, "", nil, "x", nil)
	if r.Status != 302 {
		t.Errorf("probe must not follow redirects: got %d", r.Status)
	}
}

func TestSameOrigin(t *testing.T) {
	cases := []struct {
		target, origin string
		want           bool
	}{
		{"https://app.test/x", "", false},                      // empty origin never matches (creds never sent)
		{"https://app.test/x", "app.test", true},               // bare host defaults to https:443
		{"https://app.test/x", "https://app.test", true},       // scheme + default port match
		{"https://app.test/x", "http://app.test", false},       // scheme mismatch
		{"http://app.test/x", "app.test", false},               // bare host defaults to https, target is http
		{"https://app.test/x", "other.test", false},            // host mismatch
		{"https://app.test:8443/x", "app.test:8443", true},     // explicit port matches
		{"https://app.test:8443/x", "https://app.test", false}, // origin default 443 != target 8443
		{"https://app.test:8443/x", "app.test:9000", false},    // port mismatch
		{"https://app.test:443/x", "https://app.test", true},   // explicit 443 == default 443
		{"https://app.test/x", "https://APP.TEST", true},       // host case-insensitive
		{"https://evil.test/x", "app.test", false},             // exfil target rejected
		{"not a url", "app.test", false},                       // unparseable target
		{"app.test/x", "app.test", false},                      // target without scheme rejected
	}
	for _, c := range cases {
		if got := sameOrigin(c.target, c.origin); got != c.want {
			t.Errorf("sameOrigin(%q,%q)=%v want %v", c.target, c.origin, got, c.want)
		}
	}
}

func TestDisallowedExtraHeader(t *testing.T) {
	// allowlisted headers pass (case / underscore normalised)
	if _, bad := disallowedExtraHeader(map[string]string{"Accept": "x", "content_type": "y"}); bad {
		t.Error("allowlisted extra headers should pass")
	}
	// any other header is refused, including method-override however spelled
	for _, h := range []string{"Cookie", "X-HTTP-Method-Override", "x_http_method_override", "X-Role"} {
		if _, bad := disallowedExtraHeader(map[string]string{h: "v"}); !bad {
			t.Errorf("extra header %q should be refused", h)
		}
	}
}

func TestRoleHeaderBad(t *testing.T) {
	// operator role headers may carry auth
	if roleHeaderBad(map[string]string{"Cookie": "sid=1", "Authorization": "Bearer x"}) {
		t.Error("auth role headers should be allowed")
	}
	// but not method-override, however spelled
	for _, h := range []string{"X-HTTP-Method-Override", "x_http_method", "X_METHOD_OVERRIDE"} {
		if !roleHeaderBad(map[string]string{h: "DELETE"}) {
			t.Errorf("role header %q should be refused", h)
		}
	}
}

func TestMethodOverrideParamNormalize(t *testing.T) {
	for _, k := range []string{"_method", "_METHOD", "x-http-method-override", "x.method.override", "x method override"} {
		if !methodOverrideParams[normalizeParamName(k)] {
			t.Errorf("query param %q should normalise to an override param", k)
		}
	}
	if methodOverrideParams[normalizeParamName("page")] {
		t.Error("ordinary param should not match")
	}
	// NUL-truncation: a key a downstream parser cuts at NUL still normalises to the
	// override name, and control chars are detected.
	if !methodOverrideParams[normalizeParamName("_method\x00x")] {
		t.Error("_method\\x00x should normalise to _method")
	}
	for _, k := range []string{"_method\x00", "_method\x00x", "foo\x01"} {
		if !hasControlRune(k) {
			t.Errorf("%q should be flagged as containing a control rune", k)
		}
	}
	if hasControlRune("_method") {
		t.Error("plain key should have no control rune")
	}
}

func TestAuthzSafeMethod(t *testing.T) {
	for _, m := range []string{"GET", "HEAD", "OPTIONS"} {
		if !authzSafeMethod(m) {
			t.Errorf("%s should be safe", m)
		}
	}
	for _, m := range []string{"POST", "PUT", "DELETE", "PATCH"} {
		if authzSafeMethod(m) {
			t.Errorf("%s should NOT be safe", m)
		}
	}
}

// authzProbeClientDirect is a test helper: the probe client with no proxy.
func (s *Server) authzProbeClientDirect() *http.Client {
	return &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

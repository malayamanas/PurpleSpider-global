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

// authzProbeClientDirect is a test helper: the probe client with no proxy.
func (s *Server) authzProbeClientDirect() *http.Client {
	return &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

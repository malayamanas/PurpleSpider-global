package sandbox

import (
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
)

// gateAllowing returns a gate that permits only the named hosts.
func gateAllowing(hosts ...string) ScopeGate {
	set := map[string]bool{}
	for _, h := range hosts {
		set[h] = true
	}
	return GateFunc(func(host string, _ int, _ string) Decision {
		if set[host] {
			return Decision{Allowed: true}
		}
		return Decision{Allowed: false, Reason: "host " + host + " not in allowlist"}
	})
}

// ipBlockingGate allows every name but blocks every resolved IP, modeling a
// check-then-resolve / DNS-rebinding target: the name passes, the address does
// not.
type ipBlockingGate struct{}

func (ipBlockingGate) Check(string, int, string) Decision { return Decision{Allowed: true} }
func (ipBlockingGate) CheckResolvedIP(ip net.IP, _ int) Decision {
	return Decision{Allowed: false, Reason: "resolved IP " + ip.String() + " is blocked"}
}

// clientThrough builds an http.Client whose egress goes through proxyURL and
// which accepts the test TLS server's self-signed cert.
func clientThrough(t *testing.T, proxyURL string) *http.Client {
	t.Helper()
	pu, err := url.Parse(proxyURL)
	if err != nil {
		t.Fatalf("parse proxy url: %v", err)
	}
	return &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(pu),
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // test-only self-signed upstream
		},
	}
}

func TestSplitHostPort(t *testing.T) {
	cases := []struct {
		in       string
		def      int
		wantHost string
		wantPort int
	}{
		{"example.com:8443", 80, "example.com", 8443},
		{"example.com", 443, "example.com", 443},
		{"10.0.0.5:9000", 80, "10.0.0.5", 9000},
		{"[::1]:7000", 80, "::1", 7000},
		{"[2001:db8::1]", 443, "2001:db8::1", 443},
		{"", 80, "", 80},
	}
	for _, c := range cases {
		h, p := splitHostPort(c.in, c.def)
		if h != c.wantHost || p != c.wantPort {
			t.Errorf("splitHostPort(%q,%d) = (%q,%d), want (%q,%d)", c.in, c.def, h, p, c.wantHost, c.wantPort)
		}
	}
}

func TestHTTPAllowedPassesThrough(t *testing.T) {
	var hits int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&hits, 1)
		_, _ = io.WriteString(w, "upstream-ok")
	}))
	defer upstream.Close()

	upURL, _ := url.Parse(upstream.URL)
	proxy := NewAllowlistProxy(gateAllowing(upURL.Hostname()))
	addr, err := proxy.Start("127.0.0.1:0")
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	defer proxy.Close()

	resp, err := clientThrough(t, "http://"+addr).Get(upstream.URL)
	if err != nil {
		t.Fatalf("GET through proxy: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(body) != "upstream-ok" {
		t.Fatalf("got %d %q, want 200 upstream-ok", resp.StatusCode, body)
	}
	if atomic.LoadInt32(&hits) != 1 {
		t.Fatalf("upstream hit %d times, want 1", hits)
	}
}

func TestHTTPDeniedBlockedBeforeUpstream(t *testing.T) {
	var hits int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	var ev EgressEvent
	// Allowlist deliberately does NOT contain the upstream host.
	proxy := NewAllowlistProxy(gateAllowing("in-scope.example"))
	proxy.OnEvent = func(e EgressEvent) { ev = e }
	addr, err := proxy.Start("127.0.0.1:0")
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	defer proxy.Close()

	resp, err := clientThrough(t, "http://"+addr).Get(upstream.URL)
	if err != nil {
		t.Fatalf("GET through proxy: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("got %d, want 403", resp.StatusCode)
	}
	if atomic.LoadInt32(&hits) != 0 {
		t.Fatalf("upstream was reached %d times despite deny", hits)
	}
	if ev.Allowed || ev.Reason == "" {
		t.Fatalf("expected a deny event with a reason, got %+v", ev)
	}
}

func TestConnectAllowedTunnels(t *testing.T) {
	var hits int32
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&hits, 1)
		_, _ = io.WriteString(w, "tls-ok")
	}))
	defer upstream.Close()

	upURL, _ := url.Parse(upstream.URL)
	proxy := NewAllowlistProxy(gateAllowing(upURL.Hostname()))
	addr, err := proxy.Start("127.0.0.1:0")
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	defer proxy.Close()

	resp, err := clientThrough(t, "http://"+addr).Get(upstream.URL)
	if err != nil {
		t.Fatalf("HTTPS GET through CONNECT: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(body) != "tls-ok" {
		t.Fatalf("got %d %q, want 200 tls-ok", resp.StatusCode, body)
	}
	if atomic.LoadInt32(&hits) != 1 {
		t.Fatalf("tls upstream hit %d times, want 1", hits)
	}
}

func TestConnectDeniedNoTunnel(t *testing.T) {
	var hits int32
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	proxy := NewAllowlistProxy(gateAllowing("in-scope.example"))
	addr, err := proxy.Start("127.0.0.1:0")
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	defer proxy.Close()

	resp, err := clientThrough(t, "http://"+addr).Get(upstream.URL)
	if err == nil {
		resp.Body.Close()
		t.Fatalf("expected CONNECT to be refused, got status %d", resp.StatusCode)
	}
	if atomic.LoadInt32(&hits) != 0 {
		t.Fatalf("tls upstream reached %d times despite deny", hits)
	}
}

func TestNilGateDefaultsToAllowAll(t *testing.T) {
	p := NewAllowlistProxy(nil)
	if d := p.gate.Check("anything.example", 443, ""); !d.Allowed {
		t.Fatalf("nil gate should default to AllowAll, got %+v", d)
	}
}

func TestCanonicalHost(t *testing.T) {
	cases := []struct {
		in     string
		want   string
		wantOK bool
	}{
		{"EXAMPLE.COM", "example.com", true},
		{"example.com.", "example.com", true},
		{"example.com..", "example.com", true},   // multiple trailing dots
		{"example.com\u3002", "example.com", true}, // ideographic full stop
		{"ExAmPlE.CoM.", "example.com", true},
		{" example.com ", "example.com", true},
		{"127.0.0.1", "127.0.0.1", true},
		{"[::1]", "::1", true},
		{"münchen.de", "xn--mnchen-3ya.de", true},
		// fail closed:
		{"", "", false},
		{"0.0.0.0", "", false},   // unspecified → never a target
		{"::", "", false},        // unspecified v6
		{"exa mple.com", "", false}, // space → IDNA failure
		{"a..b", "", false},      // empty label
		{".", "", false},         // only a dot
	}
	for _, c := range cases {
		got, ok := canonicalHost(c.in)
		if got != c.want || ok != c.wantOK {
			t.Errorf("canonicalHost(%q) = (%q,%v), want (%q,%v)", c.in, got, ok, c.want, c.wantOK)
		}
	}
}

// TestDialGuardBlocksResolvedIPHTTP proves the resolved-IP guard blocks a dial
// whose name passed the allow check: the HTTP path returns a gateway error and
// the upstream is never reached.
func TestDialGuardBlocksResolvedIPHTTP(t *testing.T) {
	var hits int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	var dialEv EgressEvent
	proxy := NewAllowlistProxy(ipBlockingGate{})
	proxy.OnEvent = func(e EgressEvent) {
		if e.Method == "DIAL" {
			dialEv = e
		}
	}
	addr, err := proxy.Start("127.0.0.1:0")
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	defer proxy.Close()

	resp, err := clientThrough(t, "http://"+addr).Get(upstream.URL)
	if err == nil {
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusBadGateway {
			t.Fatalf("want 502 (dial blocked), got %d", resp.StatusCode)
		}
	}
	if atomic.LoadInt32(&hits) != 0 {
		t.Fatalf("upstream reached %d times despite resolved-IP block", hits)
	}
	if dialEv.Allowed || dialEv.Method != "DIAL" {
		t.Fatalf("expected a DIAL deny event, got %+v", dialEv)
	}
}

// TestDialGuardBlocksResolvedIPConnect proves the same for the CONNECT path.
func TestDialGuardBlocksResolvedIPConnect(t *testing.T) {
	var hits int32
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	proxy := NewAllowlistProxy(ipBlockingGate{})
	addr, err := proxy.Start("127.0.0.1:0")
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	defer proxy.Close()

	resp, err := clientThrough(t, "http://"+addr).Get(upstream.URL)
	if err == nil {
		resp.Body.Close()
		t.Fatalf("expected CONNECT dial to be refused, got status %d", resp.StatusCode)
	}
	if atomic.LoadInt32(&hits) != 0 {
		t.Fatalf("tls upstream reached %d times despite resolved-IP block", hits)
	}
}

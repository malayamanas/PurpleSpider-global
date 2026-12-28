package sandbox

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
)

// eventSink captures proxy events from any goroutine for later assertions.
type eventSink struct {
	mu     sync.Mutex
	events []EgressEvent
}

func (s *eventSink) on(e EgressEvent) {
	s.mu.Lock()
	s.events = append(s.events, e)
	s.mu.Unlock()
}

func (s *eventSink) sawHost(host string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.events {
		if e.Host == host {
			return true
		}
	}
	return false
}

func (s *eventSink) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.events)
}

func (s *eventSink) hostsSeen() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, len(s.events))
	for i, e := range s.events {
		out[i] = e.Host
	}
	return out
}

// startUpstreamProxy starts a permissive AllowlistProxy that stands in for the
// recording/MITM proxy, recording every target it is asked to reach.
func startUpstreamProxy(t *testing.T) (proxyURL string, sink *eventSink) {
	t.Helper()
	sink = &eventSink{}
	up := NewAllowlistProxy(AllowAll)
	up.OnEvent = sink.on
	addr, err := up.Start("127.0.0.1:0")
	if err != nil {
		t.Fatalf("start upstream proxy: %v", err)
	}
	t.Cleanup(func() { _ = up.Close() })
	return "http://" + addr, sink
}

// startScopeProxy starts a scope-enforcing proxy chained to upstreamURL.
func startScopeProxy(t *testing.T, gate ScopeGate, upstreamURL string) (addr string, own *eventSink) {
	t.Helper()
	own = &eventSink{}
	p := NewAllowlistProxy(gate)
	p.OnEvent = own.on
	if err := p.SetUpstreamProxy(upstreamURL); err != nil {
		t.Fatalf("set upstream: %v", err)
	}
	a, err := p.Start("127.0.0.1:0")
	if err != nil {
		t.Fatalf("start scope proxy: %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return a, own
}

// An allowed plain-HTTP request is forwarded THROUGH the upstream proxy (so it is
// still captured), and reaches the origin.
func TestChainedHTTPForwardsThroughUpstream(t *testing.T) {
	var originHits int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&originHits, 1)
		_, _ = io.WriteString(w, "origin-ok")
	}))
	defer origin.Close()
	originHost := mustHost(t, origin.URL)

	upURL, upSink := startUpstreamProxy(t)
	scopeAddr, _ := startScopeProxy(t, gateAllowing(originHost), upURL)

	resp, err := clientThrough(t, "http://"+scopeAddr).Get(origin.URL)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(body) != "origin-ok" {
		t.Fatalf("got %d %q, want 200 origin-ok", resp.StatusCode, body)
	}
	if atomic.LoadInt32(&originHits) != 1 {
		t.Fatalf("origin hit %d times, want 1", originHits)
	}
	if !upSink.sawHost(originHost) {
		t.Fatalf("upstream proxy was bypassed: it never saw host %q (events=%d)", originHost, upSink.count())
	}
}

// An allowed HTTPS CONNECT is tunneled THROUGH the upstream proxy to the origin.
func TestChainedConnectTunnelsThroughUpstream(t *testing.T) {
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "tls-origin-ok")
	}))
	defer origin.Close()
	originHost := mustHost(t, origin.URL)

	upURL, upSink := startUpstreamProxy(t)
	scopeAddr, _ := startScopeProxy(t, gateAllowing(originHost), upURL)

	resp, err := clientThrough(t, "http://"+scopeAddr).Get(origin.URL)
	if err != nil {
		t.Fatalf("CONNECT GET: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(body) != "tls-origin-ok" {
		t.Fatalf("got %d %q, want 200 tls-origin-ok", resp.StatusCode, body)
	}
	if !upSink.sawHost(originHost) {
		t.Fatalf("CONNECT did not tunnel through upstream: upstream never saw %q", originHost)
	}
}

// A denied target is refused at the scope proxy and NEVER forwarded to the upstream.
func TestChainedDenyNeverReachesUpstream(t *testing.T) {
	var originHits int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&originHits, 1)
	}))
	defer origin.Close()

	upURL, upSink := startUpstreamProxy(t)
	// Allowlist does NOT contain the origin host.
	scopeAddr, _ := startScopeProxy(t, gateAllowing("in-scope.example"), upURL)

	resp, err := clientThrough(t, "http://"+scopeAddr).Get(origin.URL)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("got %d, want 403", resp.StatusCode)
	}
	if atomic.LoadInt32(&originHits) != 0 {
		t.Fatalf("origin reached %d times despite deny", originHits)
	}
	if upSink.count() != 0 {
		t.Fatalf("upstream proxy was reached %d times despite deny", upSink.count())
	}
}

// Even when chained (so the origin dial happens at the upstream, not via this proxy's
// ControlContext), the DialGuard resolved-IP block is still enforced BEFORE forwarding.
func TestChainedResolvedIPGuardBlocksBeforeUpstream(t *testing.T) {
	var originHits int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&originHits, 1)
	}))
	defer origin.Close()

	upURL, upSink := startUpstreamProxy(t)
	// ipBlockingGate allows the name but blocks every resolved IP (rebinding model).
	scopeAddr, scopeSink := startScopeProxy(t, ipBlockingGate{}, upURL)

	resp, err := clientThrough(t, "http://"+scopeAddr).Get(origin.URL)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("got %d, want 403 (resolved-IP guard)", resp.StatusCode)
	}
	if atomic.LoadInt32(&originHits) != 0 {
		t.Fatalf("origin reached despite blocked resolved IP")
	}
	if upSink.count() != 0 {
		t.Fatalf("upstream reached despite blocked resolved IP")
	}
	// A DIAL deny event must have been emitted by the pre-forward guard.
	sawDial := false
	scopeSink.mu.Lock()
	for _, e := range scopeSink.events {
		if e.Method == "DIAL" && !e.Allowed {
			sawDial = true
		}
	}
	scopeSink.mu.Unlock()
	if !sawDial {
		t.Fatalf("expected a DIAL deny event from the pre-forward guard")
	}
}

// ipAllowingGate is a DialGuard that allows every name AND every resolved IP — used to
// exercise the chained pin/fail-closed path on the happy and resolution-failure cases.
type ipAllowingGate struct{}

func (ipAllowingGate) Check(string, int, string) Decision   { return Decision{Allowed: true} }
func (ipAllowingGate) CheckResolvedIP(net.IP, int) Decision { return Decision{Allowed: true} }

// With a DialGuard gate and a resolvable allowed host, the chained request still succeeds
// (the pinned-IP path must not break the happy path).
func TestChainedDialGuardHappyPath(t *testing.T) {
	var hits int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&hits, 1)
		_, _ = io.WriteString(w, "ok")
	}))
	defer origin.Close()

	upURL, upSink := startUpstreamProxy(t)
	scopeAddr, _ := startScopeProxy(t, ipAllowingGate{}, upURL)

	resp, err := clientThrough(t, "http://"+scopeAddr).Get(origin.URL)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("got %d, want 200", resp.StatusCode)
	}
	if atomic.LoadInt32(&hits) != 1 {
		t.Fatalf("origin hit %d, want 1", hits)
	}
	if !upSink.sawHost(mustHost(t, origin.URL)) {
		t.Fatalf("expected the request to route through the upstream")
	}
}

// A DialGuard gate chained to an upstream must FAIL CLOSED when the host cannot be
// resolved: egress is refused (403) and the upstream is never reached. (.invalid never
// resolves, per RFC 6761.)
func TestChainedResolutionFailureFailsClosed(t *testing.T) {
	upURL, upSink := startUpstreamProxy(t)
	scopeAddr, _ := startScopeProxy(t, ipAllowingGate{}, upURL)

	resp, err := clientThrough(t, "http://"+scopeAddr).Get("http://nonexistent-host.invalid/")
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("got %d, want 403 (fail closed on resolution failure)", resp.StatusCode)
	}
	if upSink.count() != 0 {
		t.Fatalf("upstream reached %d times despite unresolvable host", upSink.count())
	}
}

// On the chained plain-HTTP path with a DialGuard gate, the request the upstream proxy
// receives must target the PINNED resolved IP, never the hostname — otherwise the
// upstream could re-resolve the name to a rebind address. Uses "localhost" (a hostname,
// not an IP literal) so the pin is observable: the upstream must see an IP literal.
func TestChainedHTTPPinsResolvedIP(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer origin.Close()
	port := mustPort(t, origin.URL)

	upURL, upSink := startUpstreamProxy(t)
	scopeAddr, _ := startScopeProxy(t, ipAllowingGate{}, upURL)

	// Request the hostname form; the pinned IP (not "localhost") must reach the upstream.
	resp, err := clientThrough(t, "http://"+scopeAddr).Get("http://localhost:" + port + "/")
	if err == nil {
		resp.Body.Close()
	}
	var sawHostname, sawIP bool
	for _, h := range upSink.hostsSeen() {
		if h == "localhost" {
			sawHostname = true
		}
		if net.ParseIP(h) != nil {
			sawIP = true
		}
	}
	if sawHostname {
		t.Fatalf("PIN BROKEN: upstream received hostname 'localhost' — rebinding window open (hosts=%v)", upSink.hostsSeen())
	}
	if !sawIP {
		t.Fatalf("expected the upstream to receive the pinned IP literal, got hosts=%v", upSink.hostsSeen())
	}
}

func TestSetUpstreamProxyValidation(t *testing.T) {
	p := NewAllowlistProxy(AllowAll)
	if err := p.SetUpstreamProxy("://nohost"); err == nil {
		t.Fatalf("expected error for URL with no host")
	}
	if err := p.SetUpstreamProxy("http://127.0.0.1:8080"); err != nil {
		t.Fatalf("valid upstream rejected: %v", err)
	}
	if !p.chained() {
		t.Fatalf("expected chained after setting upstream")
	}
	if err := p.SetUpstreamProxy(""); err != nil {
		t.Fatalf("clearing upstream errored: %v", err)
	}
	if p.chained() {
		t.Fatalf("expected standalone after clearing upstream")
	}
}

func mustHost(t *testing.T, rawURL string) string {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("parse %q: %v", rawURL, err)
	}
	return u.Hostname()
}

func mustPort(t *testing.T, rawURL string) string {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("parse %q: %v", rawURL, err)
	}
	return u.Port()
}

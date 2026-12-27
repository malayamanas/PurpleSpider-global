// Package sandbox provides per-run isolation primitives for PurpleSpider.
//
// The first primitive is an egress allowlist forward proxy: a scope-enforcing
// HTTP/CONNECT proxy that decides, at connection time, whether an outbound
// request to a given host/IP is within the task's authorized scope. This moves
// scope enforcement from the prompt/graph layer (where asset inserts and
// intents are already gated via db.EvaluateAssetGate) down to the network
// layer, so a tool — or a replayed proof-of-concept — physically cannot reach
// an out-of-scope destination even if the model is steered to try.
//
// The core proxy here takes a ScopeGate interface and has no database
// dependency, so it is deterministically testable. The adapter that builds a
// ScopeGate from the live task scope rules lives in dbgate.go and reuses the
// canonical matcher in package db (no reimplemented matching).
//
// # Enforcement model (and its limits)
//
// Two checks run on every outbound connection:
//
//  1. A NAME check (ScopeGate.Check) on the canonicalized host/URL, before any
//     dial. Canonicalization (IDNA → ASCII, lowercase, trailing-dot strip,
//     IP-literal normalization) closes parser-differential bypasses.
//  2. A RESOLVED-IP check (DialGuard.CheckResolvedIP) via the dialer's
//     ControlContext hook, on the IP actually dialed. This defeats DNS
//     rebinding / check-then-resolve bypasses where a permitted name resolves
//     to a blocked address.
//
// Limit: for CONNECT (HTTPS) the request path is inside the TLS tunnel and a
// forward proxy cannot see it, so path-scoped URL rules (exact_url/fuzzy_url
// with a path) cannot be enforced on CONNECT — only host/IP/domain/CIDR rules
// are. Path-level inspection requires the separate TLS-terminating recording
// proxy. On the plain-HTTP path the full URL is checked.
package sandbox

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/net/idna"
)

// Decision is the outcome of a scope check for one egress target.
type Decision struct {
	Allowed bool
	// Reason is a human-readable explanation when Allowed is false; empty when
	// allowed.
	Reason string
}

// ScopeGate decides whether egress to a single target is permitted. host is the
// canonicalized hostname or IP literal (no port); port is the TCP port (0 if
// unknown); rawURL is the full request URL when available (plain-HTTP path) and
// "" when it is not (CONNECT tunnels, whose path is encrypted). Implementations
// must be safe for concurrent use.
type ScopeGate interface {
	Check(host string, port int, rawURL string) Decision
}

// DialGuard is an optional capability of a ScopeGate: when implemented, the
// proxy consults it at connect time with the IP actually resolved/dialed, so
// block rules defeat DNS rebinding and numeric-host evasions. It must check
// ONLY deny/block rules — the hostname was already allow-checked by Check, and
// re-applying an allowlist to a raw IP would wrongly reject in-scope domains
// whose addresses are not individually allowlisted.
type DialGuard interface {
	CheckResolvedIP(ip net.IP, port int) Decision
}

// GateFunc adapts a plain function to ScopeGate.
type GateFunc func(host string, port int, rawURL string) Decision

// Check implements ScopeGate.
func (f GateFunc) Check(host string, port int, rawURL string) Decision { return f(host, port, rawURL) }

// AllowAll is a ScopeGate that permits every target. Use only in contexts where
// scope is enforced elsewhere; it is the explicit, named opposite of a real
// allowlist so a permissive default is never silent.
var AllowAll ScopeGate = GateFunc(func(string, int, string) Decision { return Decision{Allowed: true} })

// EgressEvent records one proxy decision for logging/auditing.
type EgressEvent struct {
	Method  string // "CONNECT" for tunnels, "DIAL" for a resolved-IP check, else the HTTP method
	Host    string
	Port    int
	Allowed bool
	Reason  string // deny reason; empty when allowed
}

// AllowlistProxy is a forward proxy (plain HTTP + CONNECT tunneling) that
// enforces a ScopeGate on every target before any bytes reach it.
type AllowlistProxy struct {
	gate ScopeGate

	// OnEvent, if set, is called for every decision. It must not block.
	OnEvent func(EgressEvent)

	// DialTimeout bounds the time to establish an upstream connection.
	DialTimeout time.Duration

	dialer    *net.Dialer
	transport *http.Transport

	mu  sync.Mutex
	ln  net.Listener
	srv *http.Server
}

// NewAllowlistProxy builds a proxy enforcing gate. A nil gate is treated as
// AllowAll (explicit, not silent: callers choosing no enforcement pass AllowAll
// or nil deliberately). If gate implements DialGuard, resolved IPs are checked
// against block rules at dial time for both the CONNECT and HTTP paths.
func NewAllowlistProxy(gate ScopeGate) *AllowlistProxy {
	if gate == nil {
		gate = AllowAll
	}
	p := &AllowlistProxy{
		gate:        gate,
		DialTimeout: 30 * time.Second,
	}
	p.dialer = &net.Dialer{
		Timeout:   p.DialTimeout,
		KeepAlive: 30 * time.Second,
	}
	if dg, ok := gate.(DialGuard); ok {
		p.dialer.ControlContext = func(_ context.Context, _, address string, _ syscall.RawConn) error {
			hostStr, portStr, err := net.SplitHostPort(address)
			if err != nil {
				return nil
			}
			ip := net.ParseIP(strings.Trim(hostStr, "[]"))
			if ip == nil {
				// ControlContext always receives a resolved IP literal; a
				// non-IP here would mean the stdlib changed, so fail safe.
				return fmt.Errorf("egress denied: unresolved dial address %q", address)
			}
			port, _ := strconv.Atoi(portStr)
			if d := dg.CheckResolvedIP(ip, port); !d.Allowed {
				p.emit(EgressEvent{Method: "DIAL", Host: ip.String(), Port: port, Allowed: false, Reason: d.Reason})
				return fmt.Errorf("egress denied by scope (resolved IP %s): %s", ip, d.Reason)
			}
			return nil
		}
	}
	p.transport = &http.Transport{
		Proxy:               nil, // never chain to an ambient proxy; we are the egress point
		DialContext:         p.dialer.DialContext,
		ForceAttemptHTTP2:   false,
		MaxIdleConns:        100,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	return p
}

// emit reports an event if a handler is registered.
func (p *AllowlistProxy) emit(ev EgressEvent) {
	if p.OnEvent != nil {
		p.OnEvent(ev)
	}
}

// decide runs the name gate and emits the decision event.
func (p *AllowlistProxy) decide(method, host string, port int, rawURL string) Decision {
	d := p.gate.Check(host, port, rawURL)
	p.emit(EgressEvent{Method: method, Host: host, Port: port, Allowed: d.Allowed, Reason: d.Reason})
	return d
}

// canonicalHost normalizes a hostname so the gate and the dial target can never
// disagree on identity: IP literals are canonicalized via net.ParseIP; domains
// are lowercased, trailing-dot stripped, and IDNA-mapped to ASCII. A host that
// fails IDNA conversion falls through lowercased (the resolved-IP check remains
// the backstop for anything that still resolves).
func canonicalHost(host string) string {
	h := strings.TrimSpace(strings.Trim(host, "[]"))
	h = strings.TrimSuffix(h, ".")
	if ip := net.ParseIP(h); ip != nil {
		return ip.String()
	}
	h = strings.ToLower(h)
	if ascii, err := idna.Lookup.ToASCII(h); err == nil && ascii != "" {
		return ascii
	}
	return h
}

// ServeHTTP implements http.Handler: CONNECT requests are tunneled, every other
// method is forwarded as a plain-HTTP proxy request. Both paths are gated.
func (p *AllowlistProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	p.handleHTTP(w, r)
}

// splitHostPort parses a target into (host, port), applying defaultPort when the
// authority carries none.
func splitHostPort(authority string, defaultPort int) (string, int) {
	authority = strings.TrimSpace(authority)
	if authority == "" {
		return "", defaultPort
	}
	if host, portStr, err := net.SplitHostPort(authority); err == nil {
		port := defaultPort
		if n, err := strconv.Atoi(portStr); err == nil {
			port = n
		}
		return strings.Trim(host, "[]"), port
	}
	// No port present.
	return strings.Trim(authority, "[]"), defaultPort
}

func (p *AllowlistProxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	host, port := splitHostPort(r.Host, 443)
	host = canonicalHost(host)
	if host == "" {
		http.Error(w, "missing CONNECT target", http.StatusBadRequest)
		return
	}
	// rawURL is "" for CONNECT: the path is inside the TLS tunnel and not
	// visible to a forward proxy. Host/IP/domain/CIDR rules still apply.
	if d := p.decide(http.MethodConnect, host, port, ""); !d.Allowed {
		http.Error(w, "egress denied by scope: "+d.Reason, http.StatusForbidden)
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "connection hijacking unsupported", http.StatusInternalServerError)
		return
	}

	target := net.JoinHostPort(host, strconv.Itoa(port))
	// p.dialer carries the ControlContext resolved-IP guard (if any).
	upstream, err := p.dialer.DialContext(r.Context(), "tcp", target)
	if err != nil {
		http.Error(w, "upstream dial failed: "+err.Error(), http.StatusBadGateway)
		return
	}

	client, _, err := hj.Hijack()
	if err != nil {
		upstream.Close()
		return
	}
	// Tell the client the tunnel is open, then splice both directions.
	if _, err := client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		client.Close()
		upstream.Close()
		return
	}

	done := make(chan struct{}, 2)
	pipe := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		// Half-close so the peer sees EOF instead of hanging.
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}
	go pipe(upstream, client)
	go pipe(client, upstream)
	<-done
	<-done
	client.Close()
	upstream.Close()
}

func (p *AllowlistProxy) handleHTTP(w http.ResponseWriter, r *http.Request) {
	// A forward-proxy request carries an absolute URI, so r.URL has a host.
	if !r.URL.IsAbs() || r.URL.Host == "" {
		http.Error(w, "this is a forward proxy; use an absolute-URI request or CONNECT", http.StatusBadRequest)
		return
	}
	defaultPort := 80
	if r.URL.Scheme == "https" {
		defaultPort = 443
	}
	host, port := splitHostPort(r.URL.Host, defaultPort)
	host = canonicalHost(host)

	outReq := r.Clone(r.Context())
	outReq.RequestURI = "" // required for client-side requests
	outReq.Header.Del("Proxy-Connection")
	// Pin the request to the canonical host so the gate decision and the actual
	// connection cannot diverge.
	if port == defaultPort {
		outReq.URL.Host = host
	} else {
		outReq.URL.Host = net.JoinHostPort(host, strconv.Itoa(port))
	}
	outReq.Host = outReq.URL.Host

	// On the plain-HTTP path the full URL (including path) is visible, so pass
	// it for exact_url/fuzzy_url rules.
	if d := p.decide(r.Method, host, port, outReq.URL.String()); !d.Allowed {
		http.Error(w, "egress denied by scope: "+d.Reason, http.StatusForbidden)
		return
	}

	resp, err := p.transport.RoundTrip(outReq)
	if err != nil {
		http.Error(w, "upstream request failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

// Start begins listening on addr (use "127.0.0.1:0" for an ephemeral loopback
// port) and serves in a background goroutine. It returns the bound address.
func (p *AllowlistProxy) Start(addr string) (string, error) {
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return "", err
	}
	p.mu.Lock()
	p.ln = ln
	p.srv = &http.Server{
		Handler:           p,
		ReadHeaderTimeout: 15 * time.Second,
	}
	srv := p.srv
	p.mu.Unlock()

	go func() { _ = srv.Serve(ln) }()
	return ln.Addr().String(), nil
}

// ProxyURL returns the http:// URL a client should use to reach a started
// proxy, or "" if not started.
func (p *AllowlistProxy) ProxyURL() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ln == nil {
		return ""
	}
	return "http://" + p.ln.Addr().String()
}

// Close stops the proxy and releases its listener.
func (p *AllowlistProxy) Close() error {
	p.mu.Lock()
	srv := p.srv
	p.mu.Unlock()
	if srv == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return srv.Shutdown(ctx)
}

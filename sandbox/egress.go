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
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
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

	// upstream, when set, is an HTTP proxy that every ALLOWED request is forwarded
	// to instead of being dialed directly — used to chain this scope-enforcing
	// proxy in front of the recording/MITM proxy so permitted traffic is still
	// captured. nil = this proxy dials origins itself (the standalone mode).
	upstream *url.URL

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

// SetUpstreamProxy chains this proxy in front of an upstream HTTP proxy (e.g. the
// recording/MITM proxy): every ALLOWED request is forwarded there instead of being
// dialed directly, so permitted traffic is still captured, while denied traffic is
// refused here and never reaches the upstream. It must be called before Start. An
// empty rawURL clears any upstream (standalone mode). Because the origin dial then
// happens at the upstream (which has no scope gate), the DialGuard rebinding check is
// applied here as a pre-forward resolution check (see guardResolvedTarget) instead of
// via the dialer's ControlContext.
func (p *AllowlistProxy) SetUpstreamProxy(rawURL string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if strings.TrimSpace(rawURL) == "" {
		p.upstream = nil
		p.transport.Proxy = nil
		return nil
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid upstream proxy URL: %w", err)
	}
	if u.Host == "" {
		return fmt.Errorf("upstream proxy URL has no host")
	}
	// Only a plaintext http upstream is supported. dialTarget speaks the CONNECT
	// handshake (and any proxy credentials) in cleartext over the TCP connection, so an
	// https or socks5 upstream would leak credentials / not speak the expected protocol;
	// reject them rather than transmit in the clear. The recording proxy is http.
	if u.Scheme != "http" {
		return fmt.Errorf("unsupported upstream proxy scheme %q (only http is supported)", u.Scheme)
	}
	p.upstream = u
	// The plain-HTTP path forwards through the upstream automatically via the
	// transport's Proxy func; the CONNECT path chains explicitly in dialTarget.
	p.transport.Proxy = http.ProxyURL(u)
	return nil
}

// dialTarget opens a connection to host:port. With no upstream it dials the origin
// directly (the dialer carries the ControlContext resolved-IP guard). With an upstream
// it dials the upstream proxy and issues a CONNECT to the origin through it, returning
// the tunneled connection.
func (p *AllowlistProxy) dialTarget(ctx context.Context, host string, port int) (net.Conn, error) {
	target := net.JoinHostPort(host, strconv.Itoa(port))
	p.mu.Lock()
	up := p.upstream
	p.mu.Unlock()
	if up == nil {
		return p.dialer.DialContext(ctx, "tcp", target)
	}
	proxyConn, err := p.dialer.DialContext(ctx, "tcp", up.Host)
	if err != nil {
		return nil, fmt.Errorf("dial upstream proxy: %w", err)
	}
	connReq := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Opaque: target},
		Host:   target,
		Header: make(http.Header),
	}
	if u := up.User; u != nil {
		if pw, ok := u.Password(); ok {
			connReq.SetBasicAuth(u.Username(), pw)
			connReq.Header.Set("Proxy-Authorization", connReq.Header.Get("Authorization"))
			connReq.Header.Del("Authorization")
		}
	}
	if err := connReq.Write(proxyConn); err != nil {
		proxyConn.Close()
		return nil, fmt.Errorf("write upstream CONNECT: %w", err)
	}
	br := bufio.NewReader(proxyConn)
	resp, err := http.ReadResponse(br, connReq)
	if err != nil {
		proxyConn.Close()
		return nil, fmt.Errorf("read upstream CONNECT response: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		proxyConn.Close()
		return nil, fmt.Errorf("upstream CONNECT to %s failed: %s", target, resp.Status)
	}
	// Any bytes the upstream buffered past the response header belong to the tunnel,
	// so serve reads through br (bufferedConn) rather than the raw conn.
	return &bufferedConn{Conn: proxyConn, r: br}, nil
}

// guardResolvedTarget is the chained analogue of the dialer's ControlContext hook
// (which, when chained, only sees the loopback upstream address). It resolves host,
// applies the DialGuard block-rule check to every resolved IP, and returns ONE verified
// IP to PIN — so the caller can send that exact address to the upstream and the upstream
// cannot re-resolve host to a different (blocked) address (closing the DNS-rebinding
// TOCTOU window). It FAILS CLOSED: a resolution failure, an empty result, or any blocked
// IP returns a non-nil error (egress refused), never a silent allow. When the gate has
// no IP-level rules (not a DialGuard) it returns (nil, nil): no pin, forward by hostname.
func (p *AllowlistProxy) guardResolvedTarget(ctx context.Context, host string, port int) (net.IP, error) {
	dg, ok := p.gate.(DialGuard)
	if !ok {
		return nil, nil
	}
	if ip := net.ParseIP(host); ip != nil {
		if d := dg.CheckResolvedIP(ip, port); !d.Allowed {
			p.emit(EgressEvent{Method: "DIAL", Host: ip.String(), Port: port, Allowed: false, Reason: d.Reason})
			return nil, fmt.Errorf("egress denied by scope (IP %s): %s", ip, d.Reason)
		}
		return ip, nil
	}
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		reason := "cannot resolve host"
		if err != nil {
			reason = err.Error()
		}
		p.emit(EgressEvent{Method: "DIAL", Host: host, Port: port, Allowed: false, Reason: reason})
		return nil, fmt.Errorf("egress denied (fail-closed): cannot verify address of %s: %s", host, reason)
	}
	for _, ip := range ips {
		if d := dg.CheckResolvedIP(ip, port); !d.Allowed {
			p.emit(EgressEvent{Method: "DIAL", Host: ip.String(), Port: port, Allowed: false, Reason: d.Reason})
			return nil, fmt.Errorf("egress denied by scope (resolved IP %s): %s", ip, d.Reason)
		}
	}
	// Pin the first verified address: the upstream connects to exactly this IP, so it
	// cannot re-resolve host to a different address between our check and its dial.
	return ips[0], nil
}

// bufferedConn is a net.Conn whose reads are served from a bufio.Reader that may hold
// bytes already pulled off the socket (e.g. tunnel bytes buffered after a CONNECT
// response). Writes and all other operations pass through to the underlying conn.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) { return c.r.Read(b) }

// chained reports whether an upstream proxy is configured.
func (p *AllowlistProxy) chained() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.upstream != nil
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

// unicodeDotReplacer maps the IDNA label separators (ideographic full stop,
// fullwidth full stop, halfwidth ideographic full stop) to an ASCII dot so a
// trailing unicode dot cannot survive canonicalization.
var unicodeDotReplacer = strings.NewReplacer("\u3002", ".", "\uFF0E", ".", "\uFF61", ".")

// canonicalHost normalizes a hostname so the gate decision and the dial target
// can never disagree on identity, and fails CLOSED: IP literals are
// canonicalized via net.ParseIP (and unspecified addresses rejected); domains
// have all unicode/ASCII trailing dots stripped, are IDNA-mapped and lowercased
// by idna.Lookup, and are rejected outright on IDNA failure or empty labels
// rather than falling through to a form that might differ from what is dialed.
// ok is false when the host must be denied.
func canonicalHost(host string) (canon string, ok bool) {
	h := strings.TrimSpace(strings.Trim(host, "[]"))
	h = unicodeDotReplacer.Replace(h)
	h = strings.TrimRight(h, ".")
	if h == "" {
		return "", false
	}
	if ip := net.ParseIP(h); ip != nil {
		if ip.IsUnspecified() {
			return "", false
		}
		return ip.String(), true
	}
	ascii, err := idna.Lookup.ToASCII(h)
	if err != nil || ascii == "" {
		return "", false
	}
	for _, label := range strings.Split(ascii, ".") {
		if label == "" {
			return "", false
		}
	}
	// A mapped host may still be an IP literal (e.g. fullwidth digits).
	if ip := net.ParseIP(ascii); ip != nil {
		if ip.IsUnspecified() {
			return "", false
		}
		return ip.String(), true
	}
	return ascii, true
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
	rawHost, port := splitHostPort(r.Host, 443)
	host, ok := canonicalHost(rawHost)
	if !ok {
		http.Error(w, "egress denied by scope: invalid or unspecified CONNECT host", http.StatusForbidden)
		return
	}
	// The request path is inside the TLS tunnel and invisible to a forward
	// proxy, so path-scoped URL rules cannot be enforced on CONNECT. We still
	// synthesize https://host[:port]/ so host-level URL *block* rules bite
	// (fail-closed); host/IP/domain/CIDR rules apply as usual.
	connectURL := "https://" + net.JoinHostPort(host, strconv.Itoa(port)) + "/"
	if d := p.decide(http.MethodConnect, host, port, connectURL); !d.Allowed {
		http.Error(w, "egress denied by scope: "+d.Reason, http.StatusForbidden)
		return
	}
	// When chained to an upstream proxy the origin dial happens there, so apply the
	// resolved-IP block guard here before forwarding (no-op in standalone mode), and
	// pin the verified IP so the upstream connects to exactly it (no re-resolution).
	dialHost := host
	if p.chained() {
		ip, err := p.guardResolvedTarget(r.Context(), host, port)
		if err != nil {
			http.Error(w, "egress denied by scope: "+err.Error(), http.StatusForbidden)
			return
		}
		if ip != nil {
			dialHost = ip.String()
		}
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "connection hijacking unsupported", http.StatusInternalServerError)
		return
	}

	// dialTarget dials the origin directly (ControlContext guard) or CONNECTs through
	// the upstream proxy when chained. dialHost is the pinned IP when chained+guarded.
	upstream, err := p.dialTarget(r.Context(), dialHost, port)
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
	rawHost, port := splitHostPort(r.URL.Host, defaultPort)
	host, ok := canonicalHost(rawHost)
	if !ok {
		http.Error(w, "egress denied by scope: invalid or unspecified host", http.StatusForbidden)
		return
	}

	outReq := r.Clone(r.Context())
	outReq.RequestURI = "" // required for client-side requests
	outReq.Header.Del("Proxy-Connection")
	// Pin the request to the canonical host so the gate decision and the actual
	// connection cannot diverge. net.JoinHostPort brackets IPv6 literals.
	outReq.URL.Host = net.JoinHostPort(host, strconv.Itoa(port))
	outReq.Host = outReq.URL.Host

	// On the plain-HTTP path the full URL (including path) is visible, so pass
	// it for exact_url/fuzzy_url rules.
	if d := p.decide(r.Method, host, port, outReq.URL.String()); !d.Allowed {
		http.Error(w, "egress denied by scope: "+d.Reason, http.StatusForbidden)
		return
	}
	// When chained, the transport sends the request to the upstream proxy in absolute
	// form; the upstream then RESOLVES the authority itself. Setting outReq.URL.Host to a
	// verified IP does NOT reliably pin the address — the upstream may re-resolve the
	// hostname (reopening the rebinding window). So when a DialGuard verified a resolved
	// IP, we CONNECT-tunnel to that exact IP through the upstream ourselves (dialTarget)
	// and send an origin-form request through the tunnel; the upstream still records the
	// cleartext HTTP inside the tunnel but connects to exactly the pinned IP.
	rt := p.transport
	if p.chained() {
		ip, err := p.guardResolvedTarget(r.Context(), host, port)
		if err != nil {
			http.Error(w, "egress denied by scope: "+err.Error(), http.StatusForbidden)
			return
		}
		if ip != nil {
			outReq.Host = net.JoinHostPort(host, strconv.Itoa(port)) // Host header keeps the name
			pinned := net.JoinHostPort(ip.String(), strconv.Itoa(port))
			outReq.URL.Host = pinned
			pinnedTr := &http.Transport{
				Proxy:             nil, // dialTarget already tunnels through the upstream
				DisableKeepAlives: true,
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return p.dialTarget(ctx, ip.String(), port)
				},
			}
			defer pinnedTr.CloseIdleConnections()
			rt = pinnedTr
		}
	}

	resp, err := rt.RoundTrip(outReq)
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

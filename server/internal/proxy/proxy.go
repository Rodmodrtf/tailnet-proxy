// Package proxy is the Tailnet Proxy server: an HTTPS (TLS) web proxy that a
// browser with the Tailnet Proxy extension uses to reach a private network —
// typically a Tailscale tailnet — and, optionally, a list of routed websites.
// It never proxies to anything else.
//
// The protocol is shared with superui (the router UI this started in):
//   - CONNECT host:port and absolute-URI HTTP requests, with
//     Proxy-Authorization: Basic <any name>:<token>
//   - GET /.superui/routes   (Authorization: Bearer <token>) → routed domains
//   - GET /.superui/devices  (Bearer) → the tailnet's devices
//   - GET /.superui/ping     → 204, a latency probe
package proxy

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Config is the server's configuration (see cmd/tailnet-proxy for the
// environment variables that fill it).
type Config struct {
	Hostname   string       // public name of the proxy (certificate, setup codes)
	PublicPort int          // port browsers connect to (setup codes)
	DataDir    string       // users.json, ACME cache
	Allow      []*net.IPNet // destinations allowed (default: the tailnet)
	Suffix     string       // MagicDNS suffix for short names (e.g. tail1234.ts.net)
	RoutesFile string       // optional: one domain per line, allowed through the proxy
	DNS        string       // optional resolver host:port (e.g. 100.100.100.100:53)
	TrustIP    bool         // remember a browser's address after it logs in (12 h)
	// NoAddressSignIn: no address is ever trusted (no /.superui/session,
	// no TrustIP); every connection must carry the login
	NoAddressSignIn bool
	TSSocket        string // optional tailscaled socket for the device list
	MaxConns        int
	Routes          []string          // routed websites (domains), in addition to RoutesFile
	Via             map[string]string // routed domain -> WireGuard tunnel name ("" = this server's internet)
	Tunnels         []string          // names of the running tunnels (ways out for personal routes)
}

// Node is an embedded tailnet node: when active, tailnet traffic and the
// device list go through it instead of the host's network.
type Node interface {
	Active() bool
	Resolver() *net.Resolver
	Dial(ctx context.Context, network, addr string) (net.Conn, error)
	StatusJSON(ctx context.Context) ([]byte, error)
}

// Dialer connects through a WireGuard tunnel (names resolve through the
// tunnel's DNS).
type Dialer interface {
	Dial(ctx context.Context, network, addr string) (net.Conn, error)
}

// DefaultAllow is the Tailscale address space.
func DefaultAllow() []*net.IPNet {
	var out []*net.IPNet
	for _, c := range []string{"100.64.0.0/10", "fd7a:115c:a1e0::/48"} {
		_, n, _ := net.ParseCIDR(c)
		out = append(out, n)
	}
	return out
}

// User is one browser login.
type User struct {
	Name     string `json:"name"`
	Hash     string `json:"hash"`   // sha256 of the token
	Routes   bool   `json:"routes"` // may use the routed websites
	Created  int64  `json:"created"`
	LastUsed int64  `json:"last_used,omitempty"`
	LastIP   string `json:"last_ip,omitempty"`
	// Sites: this login's own routed websites (domain -> way out: "" this
	// server, a tunnel name or exit:<node>), added from the extension
	Sites map[string]string `json:"sites,omitempty"`
}

// Server is a running proxy.
type Server struct {
	cfgp     atomic.Pointer[Config]
	autoSfx  atomic.Value // tailnet DNS suffix learned from tailscaled
	mu       sync.Mutex
	fails    map[string][]time.Time
	sessions map[string]session
	active   int
	resolver atomic.Pointer[net.Resolver]
	fwd      *httputil.ReverseProxy
	started  time.Time
	node     Node
	tunnel   func(name string) (Dialer, bool)
	names    atomic.Pointer[nameCache]
	own      ownAddrs
	conns    map[uint64]*Conn
	connID   uint64
	events   []Event
}

// SetNetwork plugs in the embedded node and the tunnels (call before serving).
func (s *Server) SetNetwork(node Node, tunnel func(name string) (Dialer, bool)) {
	s.node, s.tunnel = node, tunnel
}

func (s *Server) nodeActive() bool { return s.node != nil && s.node.Active() }

// c returns the current configuration.
func (s *Server) c() Config { return *s.cfgp.Load() }

// Config returns the current configuration.
func (s *Server) Config() Config { return s.c() }

// SetConfig replaces the configuration (takes effect for new connections).
func (s *Server) SetConfig(cfg Config) {
	if cfg.MaxConns == 0 {
		cfg.MaxConns = 256
	}
	if len(cfg.Allow) == 0 {
		cfg.Allow = DefaultAllow()
	}
	r := net.DefaultResolver
	if cfg.DNS != "" {
		dns := cfg.DNS
		r = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, dns)
		}}
	}
	s.resolver.Store(r)
	s.cfgp.Store(&cfg)
}

// Suffix is the tailnet DNS suffix: configured, else learned from tailscaled.
func (s *Server) Suffix() string {
	if c := s.c(); c.Suffix != "" {
		return c.Suffix
	}
	v, _ := s.autoSfx.Load().(string)
	return v
}

type session struct {
	user  string
	until time.Time
}

const (
	failLimit  = 10
	failWindow = 15 * time.Minute
	sessionTTL = 12 * time.Hour
	// signInTTL: an extension sign-in (renewed by the extension every
	// minute; ended by it when turned off)
	signInTTL = 30 * time.Minute
)

// New creates a server.
func New(cfg Config) *Server {
	s := &Server{fails: map[string][]time.Time{}, sessions: map[string]session{}, conns: map[uint64]*Conn{}, started: time.Now()}
	s.SetConfig(cfg)
	go s.sweep(context.Background())
	s.fwd = &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.Header.Del("Proxy-Authorization")
			pr.Out.Header.Del("Proxy-Connection")
		},
		Transport: &http.Transport{DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			u, _ := ctx.Value(userKey{}).(User)
			return s.dial(ctx, addr, u)
		}, MaxIdleConns: 32, IdleConnTimeout: 90 * time.Second, ResponseHeaderTimeout: 60 * time.Second},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			http.Error(w, "tailnet proxy: "+err.Error(), http.StatusBadGateway)
		},
	}
	return s
}

type userKey struct{}

// ---------------------------------------------------------------- users

func (s *Server) usersPath() string { return filepath.Join(s.c().DataDir, "users.json") }

// Users returns the logins.
func (s *Server) Users() []User {
	var l []User
	b, err := os.ReadFile(s.usersPath())
	if err == nil {
		_ = json.Unmarshal(b, &l)
	}
	return l
}

func (s *Server) saveUsers(l []User) error {
	b, _ := json.MarshalIndent(l, "", "  ")
	if err := os.MkdirAll(s.c().DataDir, 0o700); err != nil {
		return err
	}
	tmp := s.usersPath() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.usersPath())
}

// AddUser creates a login and returns its token.
func (s *Server) AddUser(name string, routes bool) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 40 {
		return "", fmt.Errorf("give the login a short name")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.Users()
	for _, u := range l {
		if strings.EqualFold(u.Name, name) {
			return "", fmt.Errorf("%q already exists", name)
		}
	}
	tok, hash, err := newToken()
	if err != nil {
		return "", err
	}
	l = append(l, User{Name: name, Hash: hash, Routes: routes, Created: time.Now().Unix()})
	s.logLocked("login_added", "", name, "")
	return tok, s.saveUsers(l)
}

// RemoveUser deletes a login.
func (s *Server) RemoveUser(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.Users()
	for i, u := range l {
		if u.Name == name {
			for ip, ss := range s.sessions {
				if ss.user == name {
					delete(s.sessions, ip)
				}
			}
			s.logLocked("login_removed", "", name, "")
			return s.saveUsers(append(l[:i], l[i+1:]...))
		}
	}
	return fmt.Errorf("no login called %q", name)
}

// SetupCode packs what the extension needs into one pasteable string.
func (s *Server) SetupCode(name, token string) string {
	cf := s.c()
	c := map[string]any{"h": cf.Hostname, "p": cf.PublicPort, "t": token, "n": name, "s": s.Suffix(), "short": s.Suffix() != ""}
	b, _ := json.Marshal(c)
	return "tailnet-proxy:" + base64.RawURLEncoding.EncodeToString(b)
}

// passwordToken: the token from a password typed into the browser's own
// login box — the token itself, or (easier to find) the whole setup code.
func passwordToken(p string) string {
	p = strings.TrimSpace(p)
	for _, pre := range []string{"tailnet-proxy:", "superui-proxy:"} {
		if !strings.HasPrefix(p, pre) {
			continue
		}
		raw := strings.TrimRight(strings.TrimPrefix(p, pre), "=")
		b, err := base64.RawURLEncoding.DecodeString(raw)
		if err != nil {
			b, err = base64.RawStdEncoding.DecodeString(raw)
		}
		var c struct {
			T string `json:"t"`
		}
		if err == nil && json.Unmarshal(b, &c) == nil && c.T != "" {
			return c.T
		}
	}
	return p
}

func (s *Server) auth(r *http.Request) (User, bool) {
	tok := ""
	if h := r.Header.Get("Proxy-Authorization"); strings.HasPrefix(h, "Basic ") {
		b, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(h, "Basic "))
		if err != nil {
			return User{}, false
		}
		_, tok, _ = strings.Cut(string(b), ":")
		tok = passwordToken(tok)
	} else if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		tok = strings.TrimPrefix(h, "Bearer ")
	} else {
		return User{}, false
	}
	sum := sha256.Sum256([]byte(tok))
	want := hex.EncodeToString(sum[:])
	ip := clientIP(r)
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.Users()
	for i, u := range l {
		if subtle.ConstantTimeCompare([]byte(u.Hash), []byte(want)) == 1 {
			if time.Since(time.Unix(u.LastUsed, 0)) > time.Minute || u.LastIP != ip {
				l[i].LastUsed, l[i].LastIP = time.Now().Unix(), ip
				_ = s.saveUsers(l)
			}
			return u, true
		}
	}
	return User{}, false
}

func (s *Server) sessionUser(ip string) (User, bool) {
	if s.c().NoAddressSignIn {
		return User{}, false
	}
	s.mu.Lock()
	ss, ok := s.sessions[ip]
	if ok && time.Now().After(ss.until) {
		delete(s.sessions, ip)
		ok = false
	}
	s.mu.Unlock()
	if !ok {
		return User{}, false
	}
	for _, u := range s.Users() {
		if u.Name == ss.user {
			return u, true
		}
	}
	return User{}, false
}

func (s *Server) trust(ip, user string) {
	if !s.c().TrustIP || s.c().NoAddressSignIn {
		return
	}
	s.mu.Lock()
	s.sessions[ip] = session{user, time.Now().Add(sessionTTL)}
	s.mu.Unlock()
}

// signIn trusts ip for the login (explicit sign-in by the extension; works
// whether or not TrustIP is on).
func (s *Server) signIn(ip, user string) {
	s.mu.Lock()
	if ss, ok := s.sessions[ip]; !ok || ss.user != user || time.Now().After(ss.until) {
		s.logLocked("signin", ip, user, "")
	}
	s.sessions[ip] = session{user, time.Now().Add(signInTTL)}
	s.mu.Unlock()
}

// signOut forgets ip's session if it belongs to user (the extension was
// turned off or forgot its login).
func (s *Server) signOut(ip, user string) {
	s.mu.Lock()
	if ss, ok := s.sessions[ip]; ok && ss.user == user {
		delete(s.sessions, ip)
		s.logLocked("signout", ip, user, "")
	}
	s.mu.Unlock()
}

func (s *Server) blocked(ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	cut := time.Now().Add(-failWindow)
	ts := s.fails[ip][:0]
	for _, t := range s.fails[ip] {
		if t.After(cut) {
			ts = append(ts, t)
		}
	}
	if len(ts) == 0 {
		delete(s.fails, ip)
		return false
	}
	s.fails[ip] = ts
	return len(ts) >= failLimit
}

func (s *Server) fail(ip string) {
	s.mu.Lock()
	s.fails[ip] = append(s.fails[ip], time.Now())
	n := len(s.fails[ip])
	s.mu.Unlock()
	if n == failLimit {
		s.Log("blocked", ip, "", "too many wrong logins")
		log.Printf("too many wrong logins from %s — blocked for %s", ip, failWindow)
	}
}

// ---------------------------------------------------------------- routing

// Routes is the routed-domain list: the configured ones plus RoutesFile
// (one per line, # comments).
func (s *Server) Routes() []string {
	c := s.c()
	lines := append([]string{}, c.Routes...)
	if c.RoutesFile != "" {
		if b, err := os.ReadFile(c.RoutesFile); err == nil {
			lines = append(lines, strings.Split(string(b), "\n")...)
		}
	}
	seen := map[string]bool{}
	var out []string
	for _, l := range lines {
		l = NormDomain(strings.SplitN(l, "#", 2)[0])
		if l != "" && !seen[l] {
			seen[l] = true
			out = append(out, l)
		}
	}
	sort.Strings(out)
	return out
}

// NormDomain lower-cases a domain and strips "*.", a scheme or a path.
func NormDomain(d string) string {
	d = strings.ToLower(strings.TrimSpace(d))
	d = strings.TrimPrefix(strings.TrimPrefix(d, "https://"), "http://")
	if i := strings.IndexAny(d, "/:"); i >= 0 {
		d = d[:i]
	}
	d = strings.TrimSuffix(strings.TrimPrefix(d, "*."), ".")
	if strings.Count(d, ".") >= 2 { // www.bbc.co.uk -> bbc.co.uk (covers www too)
		d = strings.TrimPrefix(d, "www.")
	}
	return d
}

func routed(host string, routes []string) bool {
	_, ok := routeFor(host, routes)
	return ok
}

// routeFor returns the routed domain that covers host.
func routeFor(host string, routes []string) (string, bool) {
	best := ""
	for _, d := range routes {
		if (host == d || strings.HasSuffix(host, "."+d)) && len(d) > len(best) {
			best = d
		}
	}
	return best, best != ""
}

// ExitPrefix marks a via that is a tailnet exit node ("exit:x25").
const ExitPrefix = "exit:"

// ViaName is where a routed domain goes out: a tunnel name, or "" for this
// server's own internet.
func (s *Server) ViaName(domain string) string { return s.c().Via[domain] }

func (s *Server) allowedIP(ip net.IP) bool {
	for _, n := range s.c().Allow {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// nameCache maps tailnet names to addresses (from the embedded node).
type nameCache struct {
	at time.Time
	ip map[string]net.IP
}

func (s *Server) nodeLookup(ctx context.Context, host string) net.IP {
	nc := s.names.Load()
	if nc == nil || time.Since(nc.at) > 15*time.Second {
		b, err := s.node.StatusJSON(ctx)
		if err != nil {
			return nil
		}
		var st struct {
			Self *peer
			Peer map[string]*peer
		}
		if json.Unmarshal(b, &st) != nil {
			return nil
		}
		nc = &nameCache{at: time.Now(), ip: map[string]net.IP{}}
		all := []*peer{st.Self}
		for _, p := range st.Peer {
			all = append(all, p)
		}
		for _, p := range all {
			if p == nil || len(p.TailscaleIPs) == 0 {
				continue
			}
			ip := net.ParseIP(p.TailscaleIPs[0])
			fq := strings.ToLower(strings.TrimSuffix(p.DNSName, "."))
			nc.ip[fq] = ip
			nc.ip[strings.SplitN(fq, ".", 2)[0]] = ip
		}
		s.names.Store(nc)
	}
	return nc.ip[host]
}

// resolve maps a tailnet host (name or address) to an address the proxy may
// connect to.
func (s *Server) resolve(ctx context.Context, host string) (net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		if !s.allowedIP(ip) {
			return nil, fmt.Errorf("%s isn't an allowed address", host)
		}
		return ip, nil
	}
	if s.nodeActive() {
		if ip := s.nodeLookup(ctx, host); ip != nil {
			return ip, nil
		}
		if sfx := s.Suffix(); sfx != "" && strings.HasSuffix(host, "."+sfx) {
			if ip := s.nodeLookup(ctx, strings.TrimSuffix(host, "."+sfx)); ip != nil {
				return ip, nil
			}
		}
	}
	if sfx := s.Suffix(); !strings.Contains(host, ".") && sfx != "" {
		host += "." + sfx
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ips, err := s.resolver.Load().LookupIPAddr(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("%s: not found", host)
	}
	for _, a := range ips {
		if s.allowedIP(a.IP) {
			return a.IP, nil
		}
	}
	return nil, fmt.Errorf("%s isn't on your tailnet or in the routed websites", host)
}

func (s *Server) dial(ctx context.Context, hostport string, u User) (net.Conn, error) {
	h, p, err := net.SplitHostPort(hostport)
	if err != nil {
		return nil, err
	}
	h = strings.ToLower(strings.TrimSuffix(h, "."))
	d := net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	if _, via, ok := s.routeOf(h, u); ok && net.ParseIP(h) == nil {
		if strings.HasPrefix(via, ExitPrefix) {
			// out through a tailnet exit node (e.g. a router at home)
			if !s.nodeActive() {
				return nil, fmt.Errorf("exit node %s needs the built-in Tailscale node", strings.TrimPrefix(via, ExitPrefix))
			}
			ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			ips, err := s.node.Resolver().LookupIP(ctx, "ip4", h)
			if err != nil || len(ips) == 0 {
				if ips, err = s.resolver.Load().LookupIP(ctx, "ip4", h); err != nil || len(ips) == 0 {
					return nil, fmt.Errorf("%s: couldn't look it up", h)
				}
			}
			ip, err := s.publicDest(ctx, h, ips)
			if err != nil {
				return nil, err
			}
			return s.node.Dial(ctx, "tcp", net.JoinHostPort(ip.String(), p))
		} else if via != "" {
			var t Dialer
			ok := false
			if s.tunnel != nil {
				t, ok = s.tunnel(via)
			}
			if !ok {
				return nil, fmt.Errorf("tunnel %q is down", via)
			}
			ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			return t.Dial(ctx, "tcp", net.JoinHostPort(h, p))
		}
		lctx, cancel := context.WithTimeout(ctx, 8*time.Second)
		defer cancel()
		ips, err := s.resolver.Load().LookupIP(lctx, "ip", h)
		if err != nil || len(ips) == 0 {
			return nil, fmt.Errorf("%s: couldn't look it up", h)
		}
		ip, err := s.publicDest(ctx, h, ips)
		if err != nil {
			return nil, err
		}
		return d.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), p))
	}
	ip, err := s.resolve(ctx, h)
	if err != nil {
		return nil, err
	}
	addr := net.JoinHostPort(ip.String(), p)
	if s.nodeActive() {
		ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		return s.node.Dial(ctx, "tcp", addr)
	}
	return d.DialContext(ctx, "tcp", addr)
}

// ---------------------------------------------------------------- HTTP

func clientIP(r *http.Request) string {
	h, _, _ := net.SplitHostPort(r.RemoteAddr)
	return h
}

func (s *Server) track(d int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if d > 0 && s.active >= s.c().MaxConns {
		return false
	}
	s.active += d
	return true
}

// ServeHTTP handles proxy requests and the extension's endpoints.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if r.Method != http.MethodConnect && !r.URL.IsAbs() {
		s.selfEndpoint(w, r, ip)
		return
	}
	if s.blocked(ip) {
		http.Error(w, "too many wrong logins — try again later", http.StatusTooManyRequests)
		return
	}
	u, ok := s.auth(r)
	if ok && r.Header.Get("Proxy-Authorization") != "" {
		s.trust(ip, u.Name)
	} else if r.Header.Get("Proxy-Authorization") == "" {
		u, ok = s.sessionUser(ip)
	} else {
		ok = false
	}
	if !ok {
		if r.Header.Get("Proxy-Authorization") != "" {
			s.fail(ip)
		}
		w.Header().Set("Proxy-Authenticate", `Basic realm="Tailnet Proxy"`)
		http.Error(w, "proxy login required", http.StatusProxyAuthRequired)
		return
	}
	if !s.track(1) {
		http.Error(w, "proxy busy", http.StatusServiceUnavailable)
		return
	}
	defer s.track(-1)
	target := r.Host
	if r.Method != http.MethodConnect {
		target = r.URL.Host
	}
	cn := s.openConn(u, ip, target)
	defer s.closeConn(cn)
	if r.Method != http.MethodConnect {
		r.Header.Del("Proxy-Authorization")
		s.fwd.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), userKey{}, u)))
		return
	}
	up, err := s.dial(r.Context(), r.Host, u)
	if err != nil {
		http.Error(w, "tailnet proxy: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer up.Close()
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "unsupported", http.StatusInternalServerError)
		return
	}
	cl, buf, err := hj.Hijack()
	if err != nil {
		return
	}
	defer cl.Close()
	_, _ = cl.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
	done := make(chan struct{}, 2)
	go func() {
		if n := buf.Reader.Buffered(); n > 0 {
			b, _ := buf.Reader.Peek(n)
			_, _ = counter{up, cn.out}.Write(b)
		}
		_, _ = io.Copy(counter{up, cn.out}, cl)
		if c, ok := up.(*net.TCPConn); ok {
			_ = c.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(counter{cl, cn.in}, up)
		done <- struct{}{}
	}()
	<-done
}

func (s *Server) selfEndpoint(w http.ResponseWriter, r *http.Request, ip string) {
	path := strings.Replace(r.URL.Path, "/.tailnet-proxy/", "/.superui/", 1)
	// the extension calls these from its service worker without host
	// permissions: allow it cross-origin (bearer token, no cookies)
	if strings.HasPrefix(path, "/.superui/") {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		if r.Method == http.MethodOptions {
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
			w.Header().Set("Access-Control-Max-Age", "86400")
			w.WriteHeader(http.StatusNoContent)
			return
		}
	}
	if r.Method == http.MethodGet && path == "/.superui/ping" {
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent)
		return
	}
	signOut := r.Method == http.MethodDelete && path == "/.superui/session"
	sites := path == "/.superui/sites" && (r.Method == http.MethodPost || r.Method == http.MethodDelete)
	if !signOut && !sites && (r.Method != http.MethodGet || (path != "/.superui/routes" && path != "/.superui/devices" && path != "/.superui/session")) {
		http.Error(w, "Not found", http.StatusNotFound)
		return
	}
	if s.blocked(ip) {
		http.Error(w, "too many wrong logins — try again later", http.StatusTooManyRequests)
		return
	}
	u, ok := s.auth(r)
	if !ok {
		if r.Header.Get("Authorization") != "" {
			s.fail(ip)
		}
		http.Error(w, "login required", http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if sites {
		s.sitesEndpoint(w, r, u)
		return
	}
	if signOut {
		s.signOut(ip, u.Name)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		return
	}
	if path == "/.superui/session" && s.c().NoAddressSignIn {
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "address_signin_off"})
		return
	}
	if path == "/.superui/session" {
		// the extension (2.2+) signs this browser's address in with its
		// token, so proxied requests need no per-request login
		s.signIn(ip, u.Name)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "until": time.Now().Add(signInTTL).Unix()})
		return
	}
	if path == "/.superui/devices" {
		_ = json.NewEncoder(w).Encode(map[string]any{"devices": s.devices(r.Context())})
		return
	}
	doms := []string{}
	tun := map[string]string{}
	mine := map[string]string{}
	paths := []Path{}
	if u.Routes {
		doms = append(doms, s.Routes()...)
		for _, d := range doms {
			tun[d] = s.pathLabel(s.ViaName(d))
		}
		// the login's own websites (a server route for the same domain wins)
		mine = s.sitesFor(u)
		for _, d := range sortedKeys(mine) {
			if _, ok := tun[d]; !ok {
				doms = append(doms, d)
				tun[d] = mine[d]
			}
		}
		paths = s.Paths()
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"domains": doms, "tunnels": tun, "port": s.c().PublicPort, "suffix": s.Suffix(),
		"routes": map[bool]string{true: "all", false: "none"}[u.Routes], "address_signin": !s.c().NoAddressSignIn,
		"mine": mine, "paths": paths})
}

// Status is a snapshot for the admin page.
type Status struct {
	Started  int64    `json:"started"`
	Active   int      `json:"active"`
	Blocked  []string `json:"blocked"`
	Sessions int      `json:"sessions"`
}

// Stats returns the current status.
func (s *Server) Stats() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := Status{Started: s.started.Unix(), Active: s.active, Blocked: []string{}}
	for ip, ts := range s.fails {
		if len(ts) >= failLimit {
			st.Blocked = append(st.Blocked, ip)
		}
	}
	for _, ss := range s.sessions {
		if time.Now().Before(ss.until) {
			st.Sessions++
		}
	}
	return st
}

// Unblock clears all login blocks.
func (s *Server) Unblock() {
	s.mu.Lock()
	s.fails = map[string][]time.Time{}
	s.mu.Unlock()
}

// SetUserRoutes allows or denies a login the routed websites.
func (s *Server) SetUserRoutes(name string, routes bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.Users()
	for i := range l {
		if l[i].Name == name {
			l[i].Routes = routes
			return s.saveUsers(l)
		}
	}
	return fmt.Errorf("no login called %q", name)
}

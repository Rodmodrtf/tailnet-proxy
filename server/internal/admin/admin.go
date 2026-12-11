// Package admin is the server's web UI: a first-run setup guide, status,
// logins, routed websites and settings. It listens on its own port, answers
// only private addresses (your LAN, the tailnet, the machine itself) and
// needs an admin password.
package admin

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"embed"
	"encoding/hex"
	"encoding/json"
	"io"
	"io/fs"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/Rodmodrtf/tailnet-proxy/server/internal/proxy"
	"github.com/Rodmodrtf/tailnet-proxy/server/internal/settings"
)

//go:embed ui
var uiFS embed.FS

// CertInfo reports the proxy's certificate (set by main).
type CertInfo struct {
	Until  int64  `json:"until"` // 0: none served yet
	Issuer string `json:"issuer"`
	Error  string `json:"error"`
}

// Admin is the web UI handler.
type Admin struct {
	Store   *settings.Store
	Proxy   *proxy.Server
	Base    proxy.Config // environment-only parts (data dir, socket…)
	Cert    func() CertInfo
	Version string

	mu       sync.Mutex
	sessions map[string]time.Time
	fails    []time.Time
}

const cookieName = "tp_admin"

func privateSource(r *http.Request) bool {
	h, _, _ := net.SplitHostPort(r.RemoteAddr)
	ip := net.ParseIP(h)
	_, cgnat, _ := net.ParseCIDR("100.64.0.0/10")
	return ip != nil && (ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || cgnat.Contains(ip))
}

// Handler returns the UI + API.
func (a *Admin) Handler() http.Handler {
	a.sessions = map[string]time.Time{}
	mux := http.NewServeMux()
	ui, _ := fs.Sub(uiFS, "ui")
	mux.Handle("/", http.FileServer(http.FS(ui)))
	mux.HandleFunc("GET /api/state", a.state)
	mux.HandleFunc("POST /api/setup", a.setup)
	mux.HandleFunc("POST /api/login", a.login)
	mux.HandleFunc("POST /api/logout", a.logout)
	mux.HandleFunc("GET /api/status", a.auth(a.status))
	mux.HandleFunc("GET /api/settings", a.auth(a.settingsGet))
	mux.HandleFunc("POST /api/settings", a.auth(a.settingsSet))
	mux.HandleFunc("GET /api/users", a.auth(a.users))
	mux.HandleFunc("POST /api/users", a.auth(a.userAdd))
	mux.HandleFunc("POST /api/users/delete", a.auth(a.userDel))
	mux.HandleFunc("POST /api/users/routes", a.auth(a.userRoutes))
	mux.HandleFunc("POST /api/routes", a.auth(a.routesSet))
	mux.HandleFunc("POST /api/check", a.auth(a.check))
	mux.HandleFunc("POST /api/unblock", a.auth(a.unblock))
	mux.HandleFunc("POST /api/password", a.auth(a.password))
	mux.HandleFunc("POST /api/guide-done", a.auth(a.guideDone))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !privateSource(r) {
			http.Error(w, "not available", http.StatusForbidden)
			return
		}
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'")
		// state-changing calls must carry a custom header: a page on another
		// site can't add one to a cross-site request
		if r.Method == http.MethodPost && r.Header.Get("X-TP") != "1" {
			http.Error(w, "missing header", http.StatusForbidden)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		mux.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func readJSON(r *http.Request, v any) error {
	b, err := io.ReadAll(r.Body)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// ---------------------------------------------------------------- sessions

func (a *Admin) newSession(w http.ResponseWriter, r *http.Request) {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	tok := hex.EncodeToString(b)
	a.mu.Lock()
	for k, t := range a.sessions {
		if time.Now().After(t) {
			delete(a.sessions, k)
		}
	}
	a.sessions[tok] = time.Now().Add(12 * time.Hour)
	a.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: tok, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: r.TLS != nil, MaxAge: 12 * 3600})
}

func (a *Admin) loggedIn(r *http.Request) bool {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	t, ok := a.sessions[c.Value]
	return ok && time.Now().Before(t)
}

func (a *Admin) auth(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !a.loggedIn(r) {
			fail(w, http.StatusUnauthorized, "sign in")
			return
		}
		h(w, r)
	}
}

func (a *Admin) rateLimited() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	cut := time.Now().Add(-10 * time.Minute)
	k := a.fails[:0]
	for _, t := range a.fails {
		if t.After(cut) {
			k = append(k, t)
		}
	}
	a.fails = k
	return len(a.fails) >= 10
}

func (a *Admin) state(w http.ResponseWriter, r *http.Request) {
	s := a.Store.Get()
	writeJSON(w, 200, map[string]any{"has_admin": s.AdminHash != "", "logged_in": a.loggedIn(r), "guide_done": s.GuideDone, "version": a.Version})
}

func (a *Admin) setup(w http.ResponseWriter, r *http.Request) {
	var req struct{ Password string }
	if readJSON(r, &req) != nil || len(req.Password) < 10 {
		fail(w, 400, "choose a password of at least 10 characters")
		return
	}
	h, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	if _, err := a.Store.Update(func(s *settings.Settings) error {
		if s.AdminHash != "" {
			return errString("an admin password is already set — sign in")
		}
		s.AdminHash = string(h)
		return nil
	}); err != nil {
		fail(w, 400, err.Error())
		return
	}
	a.newSession(w, r)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

type errString string

func (e errString) Error() string { return string(e) }

func (a *Admin) login(w http.ResponseWriter, r *http.Request) {
	if a.rateLimited() {
		fail(w, 429, "too many attempts — wait 10 minutes")
		return
	}
	var req struct{ Password string }
	_ = readJSON(r, &req)
	if bcrypt.CompareHashAndPassword([]byte(a.Store.Get().AdminHash), []byte(req.Password)) != nil {
		a.mu.Lock()
		a.fails = append(a.fails, time.Now())
		a.mu.Unlock()
		time.Sleep(500 * time.Millisecond)
		fail(w, 401, "wrong password")
		return
	}
	a.newSession(w, r)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (a *Admin) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(cookieName); err == nil {
		a.mu.Lock()
		delete(a.sessions, c.Value)
		a.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", MaxAge: -1})
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (a *Admin) password(w http.ResponseWriter, r *http.Request) {
	var req struct{ Old, New string }
	if readJSON(r, &req) != nil || len(req.New) < 10 {
		fail(w, 400, "the new password needs at least 10 characters")
		return
	}
	if bcrypt.CompareHashAndPassword([]byte(a.Store.Get().AdminHash), []byte(req.Old)) != nil {
		fail(w, 401, "the current password is wrong")
		return
	}
	h, _ := bcrypt.GenerateFromPassword([]byte(req.New), bcrypt.DefaultCost)
	if _, err := a.Store.Update(func(s *settings.Settings) error { s.AdminHash = string(h); return nil }); err != nil {
		fail(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// ---------------------------------------------------------------- data

func (a *Admin) apply() { a.Proxy.SetConfig(settings.Apply(a.Store.Get(), a.Base)) }

func (a *Admin) status(w http.ResponseWriter, r *http.Request) {
	s := a.Store.Get()
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	writeJSON(w, 200, map[string]any{
		"version": a.Version, "hostname": s.Hostname, "public_port": s.PublicPort, "tls": s.TLS,
		"proxy": a.Proxy.Stats(), "tailscale": a.Proxy.Tailscale(ctx), "cert": a.Cert(),
		"logins": len(a.Proxy.Users()), "routes": len(a.Proxy.Routes()), "suffix": a.Proxy.Suffix(),
		"guide_done": s.GuideDone,
	})
}

func (a *Admin) settingsGet(w http.ResponseWriter, r *http.Request) {
	s := a.Store.Get()
	s.AdminHash = ""
	writeJSON(w, 200, s)
}

func (a *Admin) settingsSet(w http.ResponseWriter, r *http.Request) {
	var in settings.Settings
	if err := readJSON(r, &in); err != nil {
		fail(w, 400, "bad request")
		return
	}
	s, err := a.Store.Update(func(s *settings.Settings) error {
		s.Hostname, s.PublicPort, s.TLS, s.ACMEEmail = in.Hostname, in.PublicPort, in.TLS, in.ACMEEmail
		s.CertFile, s.KeyFile, s.Allow, s.Suffix, s.DNS, s.TrustIP = in.CertFile, in.KeyFile, in.Allow, in.Suffix, in.DNS, in.TrustIP
		return nil
	})
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	a.apply()
	s.AdminHash = ""
	writeJSON(w, 200, s)
}

func (a *Admin) guideDone(w http.ResponseWriter, r *http.Request) {
	_, _ = a.Store.Update(func(s *settings.Settings) error { s.GuideDone = true; return nil })
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (a *Admin) users(w http.ResponseWriter, r *http.Request) {
	l := a.Proxy.Users()
	for i := range l {
		l[i].Hash = ""
	}
	if l == nil {
		l = []proxy.User{}
	}
	writeJSON(w, 200, map[string]any{"users": l})
}

func (a *Admin) userAdd(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name   string
		Routes bool
	}
	if readJSON(r, &req) != nil {
		fail(w, 400, "bad request")
		return
	}
	if a.Store.Get().Hostname == "" {
		fail(w, 400, "set the proxy's hostname first (Settings) — the setup code contains it")
		return
	}
	tok, err := a.Proxy.AddUser(req.Name, req.Routes)
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]string{"token": tok, "code": a.Proxy.SetupCode(strings.TrimSpace(req.Name), tok)})
}

func (a *Admin) userDel(w http.ResponseWriter, r *http.Request) {
	var req struct{ Name string }
	_ = readJSON(r, &req)
	if err := a.Proxy.RemoveUser(req.Name); err != nil {
		fail(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (a *Admin) userRoutes(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name   string
		Routes bool
	}
	_ = readJSON(r, &req)
	if err := a.Proxy.SetUserRoutes(req.Name, req.Routes); err != nil {
		fail(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (a *Admin) routesSet(w http.ResponseWriter, r *http.Request) {
	var req struct{ Routes []string }
	if readJSON(r, &req) != nil {
		fail(w, 400, "bad request")
		return
	}
	s, err := a.Store.Update(func(s *settings.Settings) error { s.Routes = req.Routes; return nil })
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	a.apply()
	writeJSON(w, 200, map[string]any{"routes": s.Routes})
}

func (a *Admin) unblock(w http.ResponseWriter, r *http.Request) {
	a.Proxy.Unblock()
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// check: does the hostname point at this network's public address, and does
// a TLS connection to hostname:port reach this proxy with a valid certificate?
func (a *Admin) check(w http.ResponseWriter, r *http.Request) {
	s := a.Store.Get()
	out := map[string]any{}
	if s.Hostname == "" {
		fail(w, 400, "set the hostname first")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	// public DNS
	pub := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "udp", "1.1.1.1:53")
	}}
	addrs, err := pub.LookupHost(ctx, s.Hostname)
	dns := map[string]any{"addresses": addrs}
	if err != nil {
		dns["error"] = "no DNS record for " + s.Hostname + " yet"
	}
	// this network's public IPv4
	myIP := ""
	if req, _ := http.NewRequestWithContext(ctx, "GET", "https://api.ipify.org", nil); req != nil {
		if resp, err := http.DefaultClient.Do(req); err == nil {
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 64))
			resp.Body.Close()
			myIP = strings.TrimSpace(string(b))
		}
	}
	dns["public_ip"] = myIP
	match := false
	for _, x := range addrs {
		match = match || x == myIP
	}
	dns["ok"] = err == nil && (match || myIP == "")
	out["dns"] = dns
	// reachability + certificate
	reach := map[string]any{}
	d := &net.Dialer{Timeout: 10 * time.Second}
	conn, err := tls.DialWithDialer(d, "tcp", net.JoinHostPort(s.Hostname, itoa(s.PublicPort)), &tls.Config{ServerName: s.Hostname})
	if err != nil {
		reach["ok"] = false
		reach["error"] = err.Error()
	} else {
		cs := conn.ConnectionState()
		conn.Close()
		reach["ok"] = true
		if len(cs.PeerCertificates) > 0 {
			reach["cert_until"] = cs.PeerCertificates[0].NotAfter.Unix()
			reach["issuer"] = cs.PeerCertificates[0].Issuer.Organization
		}
	}
	out["reach"] = reach
	writeJSON(w, 200, out)
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

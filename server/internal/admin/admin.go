// Package admin is the server's web UI: a first-run setup guide, status,
// logins, routed websites and settings. It listens on its own port, answers
// only private addresses (your LAN, the tailnet, the machine itself) and
// needs an admin password.
package admin

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"embed"
	"encoding/hex"
	"encoding/json"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/Rodmodrtf/tailnet-proxy/server/internal/proxy"
	"github.com/Rodmodrtf/tailnet-proxy/server/internal/settings"
	"github.com/Rodmodrtf/tailnet-proxy/server/internal/tsnode"
	"github.com/Rodmodrtf/tailnet-proxy/server/internal/wgtun"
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
	Node    *tsnode.Node   // embedded Tailscale node
	Tunnels *wgtun.Manager // WireGuard tunnels
	TSAdmin string         // port to serve this UI on the tailnet ("" = no)
	// ExtraHosts: more names this page may be opened by (TP_ADMIN_HOSTS),
	// besides IP addresses, single-label and local/tailnet names
	ExtraHosts []string
	exitErr    string

	mu        sync.Mutex
	sessions  map[string]time.Time
	fails     map[string][]time.Time // per source address
	setupCode string                 // first run: printed to the log, needed to claim the server
	upd       updateInfo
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
	a.fails = map[string][]time.Time{}
	if a.Store.Get().AdminHash == "" {
		b := make([]byte, 5)
		_, _ = rand.Read(b)
		a.setupCode = strings.ToUpper(hex.EncodeToString(b))
		log.Printf("admin page first-run setup code: %s (enter it with the new admin password)", a.setupCode)
	}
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
	mux.HandleFunc("GET /api/tailscale", a.auth(a.tsGet))
	mux.HandleFunc("POST /api/tailscale", a.auth(a.tsSet))
	mux.HandleFunc("POST /api/tailscale/logout", a.auth(a.tsLogout))
	mux.HandleFunc("GET /api/tunnels", a.auth(a.tunGet))
	mux.HandleFunc("POST /api/tunnels", a.auth(a.tunSet))
	mux.HandleFunc("POST /api/tunnels/delete", a.auth(a.tunDel))
	mux.HandleFunc("POST /api/tunnels/toggle", a.auth(a.tunToggle))
	mux.HandleFunc("GET /api/activity", a.auth(a.activity))
	mux.HandleFunc("POST /api/sessions/end", a.auth(a.sessionEnd))
	mux.HandleFunc("POST /api/users/reissue", a.auth(a.userReissue))
	mux.HandleFunc("POST /api/users/rename", a.auth(a.userRename))
	mux.HandleFunc("POST /api/users/sites/delete", a.auth(a.userSiteDel))
	mux.HandleFunc("GET /api/devices", a.auth(a.devices))
	mux.HandleFunc("GET /api/update", a.auth(a.update))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !privateSource(r) {
			http.Error(w, "not available", http.StatusForbidden)
			return
		}
		if !a.allowedHost(r.Host) {
			http.Error(w, "Open this page by the server's IP address or tailnet name (or add this name to TP_ADMIN_HOSTS).", http.StatusForbidden)
			return
		}
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		// the UI is embedded in the binary: always revalidate, so a browser
		// never keeps running an older app.js after an update
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-cache")
		}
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

// allowedHost: the Host header must be an IP address, a single-label,
// local or tailnet name, or one listed in ExtraHosts. A web page that
// re-points its own domain at this server (DNS rebinding) is refused.
func (a *Admin) allowedHost(host string) bool {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.ToLower(strings.TrimSuffix(strings.Trim(host, "[]"), "."))
	if host == "" || net.ParseIP(host) != nil || !strings.Contains(host, ".") {
		return true
	}
	for _, sfx := range []string{".ts.net", ".local", ".lan", ".home.arpa", ".internal", ".localhost", ".home"} {
		if strings.HasSuffix(host, sfx) {
			return true
		}
	}
	if sfx := a.Proxy.Suffix(); sfx != "" && strings.HasSuffix(host, "."+strings.ToLower(sfx)) {
		return true
	}
	for _, x := range a.ExtraHosts {
		if x = strings.ToLower(strings.TrimSpace(x)); x != "" && host == x {
			return true
		}
	}
	return false
}

func srcIP(r *http.Request) string {
	h, _, _ := net.SplitHostPort(r.RemoteAddr)
	return h
}

// rateLimited: 10 wrong passwords per address in 10 minutes (one address
// can't lock the others out).
func (a *Admin) rateLimited(ip string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	cut := time.Now().Add(-10 * time.Minute)
	for k, ts := range a.fails {
		keep := ts[:0]
		for _, t := range ts {
			if t.After(cut) {
				keep = append(keep, t)
			}
		}
		if len(keep) == 0 {
			delete(a.fails, k)
		} else {
			a.fails[k] = keep
		}
	}
	return len(a.fails[ip]) >= 10
}

func (a *Admin) state(w http.ResponseWriter, r *http.Request) {
	s := a.Store.Get()
	writeJSON(w, 200, map[string]any{"has_admin": s.AdminHash != "", "logged_in": a.loggedIn(r), "guide_done": s.GuideDone, "version": a.Version,
		"needs_code": s.AdminHash == "" && a.setupCode != ""})
}

func (a *Admin) setup(w http.ResponseWriter, r *http.Request) {
	var req struct{ Password, Code string }
	if readJSON(r, &req) != nil || len(req.Password) < 10 {
		fail(w, 400, "choose a password of at least 10 characters")
		return
	}
	if a.rateLimited(srcIP(r)) {
		fail(w, 429, "too many attempts — wait 10 minutes")
		return
	}
	code := strings.ToUpper(strings.TrimSpace(req.Code))
	if a.setupCode == "" || subtle.ConstantTimeCompare([]byte(code), []byte(a.setupCode)) != 1 {
		a.mu.Lock()
		a.fails[srcIP(r)] = append(a.fails[srcIP(r)], time.Now())
		a.mu.Unlock()
		fail(w, 401, "wrong setup code — it's in the container's log (docker logs tailnet-proxy)")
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
	if a.rateLimited(srcIP(r)) {
		fail(w, 429, "too many attempts — wait 10 minutes")
		return
	}
	var req struct{ Password string }
	_ = readJSON(r, &req)
	if bcrypt.CompareHashAndPassword([]byte(a.Store.Get().AdminHash), []byte(req.Password)) != nil {
		a.mu.Lock()
		a.fails[srcIP(r)] = append(a.fails[srcIP(r)], time.Now())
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
	// every other signed-in browser has to sign in again
	keep := ""
	if c, err := r.Cookie(cookieName); err == nil {
		keep = c.Value
	}
	a.mu.Lock()
	for k := range a.sessions {
		if k != keep {
			delete(a.sessions, k)
		}
	}
	a.mu.Unlock()
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// ---------------------------------------------------------------- data

// Apply pushes the settings to the proxy, the Tailscale node and the tunnels.
func (a *Admin) Apply() {
	st := a.Store.Get()
	a.Proxy.SetConfig(settings.Apply(st, a.Base))
	if a.Node != nil {
		a.Node.Apply(tsnode.Config{Enabled: st.TSEmbedded, Hostname: st.TSHostname, AuthKey: st.TSAuthKey,
			ControlURL: st.TSControlURL, Dir: filepath.Join(a.Base.DataDir, "tailscale"), AdminPort: a.TSAdmin})
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		e := ""
		if err := a.Node.SetExitNode(ctx, st.ExitNode()); err != nil {
			e = err.Error()
		}
		a.mu.Lock()
		a.exitErr = e
		a.mu.Unlock()
		cancel()
	}
	if a.Tunnels != nil {
		want := map[string]string{}
		for _, t := range st.Tunnels {
			if t.Enabled {
				want[t.Name] = t.Conf
			}
		}
		a.Tunnels.Sync(want)
	}
}

func (a *Admin) apply() { a.Apply() }

// redact hides secrets from the settings sent to the browser.
func redact(s settings.Settings) settings.Settings {
	s.AdminHash = ""
	if s.TSAuthKey != "" {
		s.TSAuthKey = "(set)"
	}
	for i := range s.Tunnels {
		s.Tunnels[i].Conf = ""
	}
	return s
}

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
	writeJSON(w, 200, redact(a.Store.Get()))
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
		s.NoAddressSignIn = in.NoAddressSignIn
		return nil
	})
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	a.apply()
	writeJSON(w, 200, redact(s))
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
	var req struct {
		Routes []string
		Via    map[string]string
	}
	if readJSON(r, &req) != nil {
		fail(w, 400, "bad request")
		return
	}
	s, err := a.Store.Update(func(s *settings.Settings) error {
		s.Routes = req.Routes
		if req.Via != nil {
			s.Via = req.Via
		}
		return nil
	})
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	a.apply()
	writeJSON(w, 200, map[string]any{"routes": s.Routes, "via": s.Via})
}

func (a *Admin) unblock(w http.ResponseWriter, r *http.Request) {
	var req struct{ IP string }
	_ = readJSON(r, &req)
	if req.IP != "" {
		a.Proxy.UnblockIP(req.IP)
		writeJSON(w, 200, map[string]bool{"ok": true})
		return
	}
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
	// the record may point at this network's outgoing address (home router
	// with a port forward) or straight at one of this machine's own
	// addresses (a VPS, even when its outgoing traffic leaves elsewhere,
	// e.g. through an exit node or VPN)
	own := map[string]bool{}
	if as, e := net.InterfaceAddrs(); e == nil {
		for _, x := range as {
			if n, ok := x.(*net.IPNet); ok {
				own[n.IP.String()] = true
			}
		}
	}
	match, local := false, false
	for _, x := range addrs {
		match = match || x == myIP
		local = local || own[x]
	}
	dns["local"] = local
	dns["ok"] = err == nil && (match || local || myIP == "")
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
	// a record that reaches this proxy with a valid certificate is right,
	// whatever the outgoing address looks like
	if dns["ok"] != true && err == nil && reach["ok"] == true {
		dns["ok"] = true
		dns["note"] = "points elsewhere than this server's outgoing address (" + myIP + "), but connections to it reach this proxy — fine"
	}
	writeJSON(w, 200, out)
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

// ---------------------------------------------------------------- tailscale

func (a *Admin) tsGet(w http.ResponseWriter, r *http.Request) {
	st := a.Store.Get()
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	out := map[string]any{"embedded": st.TSEmbedded, "hostname": st.TSHostname, "has_key": st.TSAuthKey != "",
		"control_url": st.TSControlURL, "socket": a.Base.TSSocket, "admin_port": a.TSAdmin}
	if a.Node != nil {
		out["node"] = a.Node.Info(ctx)
		out["exit_nodes"] = a.Node.ExitNodes(ctx)
		a.mu.Lock()
		out["exit_node"], out["exit_error"] = st.ExitNode(), a.exitErr
		a.mu.Unlock()
	}
	out["status"] = a.Proxy.Tailscale(ctx)
	writeJSON(w, 200, out)
}

func (a *Admin) tsSet(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Embedded   bool
		Hostname   string
		AuthKey    string
		ClearKey   bool   `json:"clear_key"`
		ControlURL string `json:"control_url"`
	}
	if readJSON(r, &req) != nil {
		fail(w, 400, "bad request")
		return
	}
	_, err := a.Store.Update(func(s *settings.Settings) error {
		s.TSEmbedded, s.TSHostname, s.TSControlURL = req.Embedded, req.Hostname, req.ControlURL
		if k := strings.TrimSpace(req.AuthKey); k != "" {
			s.TSAuthKey = k
		} else if req.ClearKey {
			s.TSAuthKey = ""
		}
		return nil
	})
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	a.apply()
	a.tsGet(w, r)
}

func (a *Admin) tsLogout(w http.ResponseWriter, r *http.Request) {
	if a.Node == nil {
		fail(w, 400, "no embedded node")
		return
	}
	// a used one-off key can't log in again: forget it
	_, _ = a.Store.Update(func(s *settings.Settings) error { s.TSAuthKey = ""; return nil })
	a.apply()
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	_ = a.Node.Logout(ctx)
	a.tsGet(w, r)
}

// ---------------------------------------------------------------- tunnels

func (a *Admin) tunGet(w http.ResponseWriter, r *http.Request) {
	st := a.Store.Get()
	stats := map[string]wgtun.Stats{}
	if a.Tunnels != nil {
		for _, x := range a.Tunnels.Stats() {
			stats[x.Name] = x
		}
	}
	used := map[string][]string{}
	for d, t := range st.Via {
		used[t] = append(used[t], d)
	}
	l := []map[string]any{}
	for _, t := range st.Tunnels {
		e := map[string]any{"name": t.Name, "enabled": t.Enabled, "domains": used[t.Name]}
		if c, err := wgtun.Parse(t.Conf); err == nil {
			e["endpoint"] = c.Peers[0].Endpoint
			e["address"] = c.Addresses[0].String()
			e["dns"] = c.DNS[0].String()
		}
		if x, ok := stats[t.Name]; ok {
			e["stats"] = x
		}
		l = append(l, e)
	}
	writeJSON(w, 200, map[string]any{"tunnels": l})
}

func (a *Admin) tunSet(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name, Old, Conf string
	}
	if readJSON(r, &req) != nil {
		fail(w, 400, "bad request")
		return
	}
	if strings.TrimSpace(req.Conf) != "" {
		if _, err := wgtun.Parse(req.Conf); err != nil {
			fail(w, 400, "that WireGuard config doesn't work: "+err.Error())
			return
		}
	}
	_, err := a.Store.Update(func(s *settings.Settings) error {
		name := strings.TrimSpace(req.Name)
		old := req.Old
		if old == "" {
			if strings.TrimSpace(req.Conf) == "" {
				return errString("paste or upload the tunnel's WireGuard config")
			}
			s.Tunnels = append(s.Tunnels, settings.Tunnel{Name: name, Conf: req.Conf, Enabled: true})
			return nil
		}
		for i := range s.Tunnels {
			if s.Tunnels[i].Name == old {
				s.Tunnels[i].Name = name
				if strings.TrimSpace(req.Conf) != "" {
					s.Tunnels[i].Conf = req.Conf
				}
				for d, t := range s.Via {
					if t == old {
						s.Via[d] = name
					}
				}
				return nil
			}
		}
		return errString("no tunnel called " + old)
	})
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	a.apply()
	a.tunGet(w, r)
}

func (a *Admin) tunDel(w http.ResponseWriter, r *http.Request) {
	var req struct{ Name string }
	_ = readJSON(r, &req)
	_, err := a.Store.Update(func(s *settings.Settings) error {
		var keep []settings.Tunnel
		for _, t := range s.Tunnels {
			if t.Name != req.Name {
				keep = append(keep, t)
			}
		}
		s.Tunnels = keep
		for d, t := range s.Via {
			if t == req.Name {
				delete(s.Via, d) // its websites go back to this server's internet
			}
		}
		return nil
	})
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	a.apply()
	a.tunGet(w, r)
}

func (a *Admin) tunToggle(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name    string
		Enabled bool
	}
	_ = readJSON(r, &req)
	_, err := a.Store.Update(func(s *settings.Settings) error {
		for i := range s.Tunnels {
			if s.Tunnels[i].Name == req.Name {
				s.Tunnels[i].Enabled = req.Enabled
			}
		}
		return nil
	})
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	a.apply()
	a.tunGet(w, r)
}

// ---------------------------------------------------------------- activity

func (a *Admin) activity(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, a.Proxy.Activity())
}

func (a *Admin) sessionEnd(w http.ResponseWriter, r *http.Request) {
	var req struct{ IP string }
	_ = readJSON(r, &req)
	a.Proxy.EndSession(req.IP)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (a *Admin) userReissue(w http.ResponseWriter, r *http.Request) {
	var req struct{ Name string }
	_ = readJSON(r, &req)
	if a.Store.Get().Hostname == "" {
		fail(w, 400, "set the proxy's hostname first (Settings) — the setup code contains it")
		return
	}
	tok, err := a.Proxy.ReissueUser(req.Name)
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]string{"code": a.Proxy.SetupCode(req.Name, tok)})
}

func (a *Admin) userRename(w http.ResponseWriter, r *http.Request) {
	var req struct{ Old, Name string }
	_ = readJSON(r, &req)
	if err := a.Proxy.RenameUser(req.Old, req.Name); err != nil {
		fail(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (a *Admin) userSiteDel(w http.ResponseWriter, r *http.Request) {
	var req struct{ Name, Domain string }
	_ = readJSON(r, &req)
	if err := a.Proxy.RemoveUserSite(req.Name, req.Domain); err != nil {
		fail(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (a *Admin) devices(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	writeJSON(w, 200, map[string]any{"devices": a.Proxy.Devices(ctx)})
}

// ---------------------------------------------------------------- updates

type updateInfo struct {
	at     time.Time
	latest string
}

// update reports the newest release tag (checked at most every 6 hours).
func (a *Admin) update(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	u := a.upd
	a.mu.Unlock()
	if time.Since(u.at) > 6*time.Hour {
		ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
		defer cancel()
		u.at = time.Now()
		if req, err := http.NewRequestWithContext(ctx, "GET", "https://api.github.com/repos/Rodmodrtf/tailnet-proxy/tags?per_page=20", nil); err == nil {
			req.Header.Set("Accept", "application/vnd.github+json")
			if resp, err := http.DefaultClient.Do(req); err == nil {
				var tags []struct{ Name string }
				if resp.StatusCode == 200 && json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&tags) == nil {
					for _, t := range tags {
						if newer(t.Name, u.latest) {
							u.latest = t.Name
						}
					}
				}
				resp.Body.Close()
			}
		}
		a.mu.Lock()
		a.upd = u
		a.mu.Unlock()
	}
	writeJSON(w, 200, map[string]any{"current": a.Version, "latest": u.latest, "newer": newer(u.latest, a.Version)})
}

// newer: is version a (vX.Y.Z) newer than b? A non-version b counts as older.
func newer(a, b string) bool {
	pa, oka := semver(a)
	pb, okb := semver(b)
	if !oka {
		return false
	}
	if !okb {
		return b == "" || b != "dev"
	}
	for i := range pa {
		if pa[i] != pb[i] {
			return pa[i] > pb[i]
		}
	}
	return false
}

func semver(v string) ([3]int, bool) {
	var p [3]int
	parts := strings.Split(strings.TrimPrefix(v, "v"), ".")
	if len(parts) != 3 {
		return p, false
	}
	for i, x := range parts {
		n := 0
		for _, c := range x {
			if c < '0' || c > '9' {
				return p, false
			}
			n = n*10 + int(c-'0')
		}
		p[i] = n
	}
	return p, true
}

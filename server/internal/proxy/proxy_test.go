package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// end to end: a TLS proxy, a login, a target on an allowed network and one
// on a network that isn't allowed.
func TestProxyEndToEnd(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "hello from the tailnet") }))
	defer target.Close()

	dir := t.TempDir()
	routes := filepath.Join(dir, "routes.txt")
	os.WriteFile(routes, []byte("# comment\nexample.org\n*.example.net\n"), 0o600)
	_, lo, _ := net.ParseCIDR("127.0.0.0/8") // stands in for the tailnet
	s := New(Config{Hostname: "proxy.test", PublicPort: 443, DataDir: dir, Allow: []*net.IPNet{lo}, RoutesFile: routes, TrustIP: false})
	tok, err := s.AddUser("laptop", true)
	if err != nil {
		t.Fatal(err)
	}
	px := httptest.NewTLSServer(s)
	defer px.Close()

	pool := x509.NewCertPool()
	pool.AddCert(px.Certificate())
	pu, _ := url.Parse(px.URL)
	client := func(user *url.Userinfo) *http.Client {
		pu := *pu
		pu.User = user
		return &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(&pu), TLSClientConfig: &tls.Config{RootCAs: pool}}}
	}

	// no login -> 407
	if r, err := client(nil).Get(target.URL); err != nil || r.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("no login: %v %v", r, err)
	}
	// with login -> the target answers
	r, err := client(url.UserPassword("x", tok)).Get(target.URL)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(r.Body)
	if string(b) != "hello from the tailnet" {
		t.Fatalf("got %q", b)
	}
	// a destination outside the allowed networks -> refused
	if r, err := client(url.UserPassword("x", tok)).Get("http://8.8.8.8/"); err != nil || r.StatusCode != http.StatusBadGateway {
		t.Fatalf("public address must be refused: %v %v", r, err)
	}
	// wrong token -> 407
	if r, err := client(url.UserPassword("x", "tp_wrong")).Get(target.URL); err != nil || r.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("wrong token: %v %v", r, err)
	}

	// the extension's endpoints
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	req, _ := http.NewRequest("GET", px.URL+"/.superui/routes", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rr, err := hc.Do(req)
	if err != nil || rr.StatusCode != 200 {
		t.Fatalf("routes: %v %v", rr, err)
	}
	var j struct {
		Domains []string `json:"domains"`
		Port    int      `json:"port"`
	}
	json.NewDecoder(rr.Body).Decode(&j)
	if len(j.Domains) != 2 || j.Domains[0] != "example.net" || j.Port != 443 {
		t.Fatalf("routes: %+v", j)
	}
	if p, _ := hc.Get(px.URL + "/.superui/ping"); p == nil || p.StatusCode != 204 {
		t.Fatal("ping")
	}
	if p, _ := hc.Get(px.URL + "/.superui/routes"); p == nil || p.StatusCode != 401 {
		t.Fatal("routes without login must be refused")
	}

	// extension 2.2: sign the address in, then proxy without credentials
	if r, _ := client(nil).Get(target.URL); r == nil || r.StatusCode != http.StatusProxyAuthRequired {
		t.Fatal("before sign-in a request without credentials must get 407")
	}
	req, _ = http.NewRequest("GET", px.URL+"/.superui/session", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	if rr, err := hc.Do(req); err != nil || rr.StatusCode != 200 || rr.Header.Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("session: %v %v", rr, err)
	}
	r, err = client(nil).Get(target.URL)
	if err != nil || r.StatusCode != 200 {
		t.Fatalf("after sign-in: %v %v", r, err)
	}
	// CORS preflight for the extension
	pre, _ := http.NewRequest("OPTIONS", px.URL+"/.superui/session", nil)
	if rr, err := hc.Do(pre); err != nil || rr.StatusCode != 204 || !strings.Contains(rr.Header.Get("Access-Control-Allow-Headers"), "Authorization") {
		t.Fatalf("preflight: %v %v", rr, err)
	}
}

func TestSetupCodeAndUsers(t *testing.T) {
	s := New(Config{Hostname: "proxy.example.com", PublicPort: 443, DataDir: t.TempDir(), Suffix: "tail1.ts.net"})
	tok, err := s.AddUser("a", false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddUser("A", false); err == nil {
		t.Fatal("duplicate name accepted")
	}
	if c := s.SetupCode("a", tok); len(c) < 40 || c[:14] != "tailnet-proxy:" {
		t.Fatal(c)
	}
	if err := s.RemoveUser("a"); err != nil || len(s.Users()) != 0 {
		t.Fatal("remove")
	}
}

// fakeDialer records what a tunnel was asked to reach and connects to a
// local server instead.
type fakeDialer struct {
	addr string
	got  []string
}

func (f *fakeDialer) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	f.got = append(f.got, addr)
	var d net.Dialer
	return d.DialContext(ctx, network, f.addr)
}

// fakeNode stands in for the embedded Tailscale node.
type fakeNode struct {
	addr string
	got  []string
}

func (n *fakeNode) Active() bool { return true }
func (n *fakeNode) Resolver() *net.Resolver {
	return &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("no dns") }}
}
func (n *fakeNode) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	n.got = append(n.got, addr)
	var d net.Dialer
	return d.DialContext(ctx, network, n.addr)
}
func (n *fakeNode) StatusJSON(context.Context) ([]byte, error) {
	return []byte(`{"BackendState":"Running","MagicDNSSuffix":"tail1.ts.net.","Self":{"HostName":"tp","DNSName":"tp.tail1.ts.net.","TailscaleIPs":["100.64.0.1"]},
"Peer":{"nodekey:1":{"HostName":"nas","DNSName":"nas.tail1.ts.net.","OS":"linux","TailscaleIPs":["100.64.0.9"],"Online":true}}}`), nil
}

func TestViaTunnelAndNode(t *testing.T) {
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "via "+r.Host) }))
	defer web.Close()
	addr := web.Listener.Addr().String()
	s := New(Config{DataDir: t.TempDir(), Routes: []string{"bbc.co.uk", "example.org"}, Via: map[string]string{"bbc.co.uk": "uk"}})
	tun := &fakeDialer{addr: addr}
	node := &fakeNode{addr: addr}
	s.SetNetwork(node, func(name string) (Dialer, bool) { return tun, name == "uk" })
	u := User{Routes: true}
	get := func(hostport string) string {
		c, err := s.dial(context.Background(), hostport, u)
		if err != nil {
			return "error: " + err.Error()
		}
		defer c.Close()
		io.WriteString(c, "GET / HTTP/1.0\r\nHost: "+hostport+"\r\n\r\n")
		b, _ := io.ReadAll(c)
		return string(b)
	}
	if r := get("www.bbc.co.uk:80"); !strings.Contains(r, "via www.bbc.co.uk") || len(tun.got) != 1 || tun.got[0] != "www.bbc.co.uk:80" {
		t.Fatalf("tunnel route: %q %v", r, tun.got)
	}
	// MagicDNS short and full names go through the node
	if r := get("nas:80"); !strings.Contains(r, "via nas") || node.got[0] != "100.64.0.9:80" {
		t.Fatalf("node: %q %v", r, node.got)
	}
	if r := get("nas.tail1.ts.net:80"); !strings.Contains(r, "via nas") {
		t.Fatalf("node fqdn: %q", r)
	}
	if d := s.devices(context.Background()); len(d) != 1 || d[0].Name != "nas" || !d[0].Online {
		t.Fatalf("devices %+v", d)
	}
	// a routed name that points at a private address is refused, whether it
	// leaves through an exit node or this server's own internet
	_, port, _ := net.SplitHostPort(addr)
	for _, via := range []string{"exit:x25", ""} {
		s.SetConfig(Config{DataDir: t.TempDir(), Routes: []string{"localhost"}, Via: map[string]string{"localhost": via}})
		node.got = nil
		if r := get("localhost:" + port); !strings.Contains(r, "private address") || len(node.got) != 0 {
			t.Fatalf("private routed name via %q: %q %v", via, r, node.got)
		}
	}
	// a tunnel that's down fails closed (no leak through this server)
	s.SetConfig(Config{DataDir: t.TempDir(), Routes: []string{"itv.com"}, Via: map[string]string{"itv.com": "gone"}})
	if r := get("itv.com:443"); !strings.Contains(r, `tunnel "gone" is down`) {
		t.Fatalf("down tunnel: %q", r)
	}
	// not routed, not on the tailnet -> refused
	if r := get("example.com:80"); !strings.HasPrefix(r, "error:") {
		t.Fatalf("internet: %q", r)
	}
}

func TestPublicDest(t *testing.T) {
	s := New(Config{DataDir: t.TempDir()})
	for ip, want := range map[string]bool{
		"127.0.0.1": false, "10.1.2.3": false, "192.168.0.1": false, "172.17.0.1": false,
		"169.254.169.254": false, "100.100.100.100": false, "::1": false, "fd7a:115c:a1e0::1": false,
		"fe80::1": false, "::ffff:127.0.0.1": false, "0.0.0.0": false,
		"1.1.1.1": true, "2606:4700:4700::1111": true,
	} {
		_, err := s.publicDest(context.Background(), "x", []net.IP{net.ParseIP(ip)})
		if (err == nil) != want {
			t.Errorf("%s: public=%v, want %v", ip, err == nil, want)
		}
	}
	// the first safe address wins
	ip, err := s.publicDest(context.Background(), "x", []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("1.1.1.1")})
	if err != nil || ip.String() != "1.1.1.1" {
		t.Fatalf("mixed: %v %v", ip, err)
	}
}

func TestSignOut(t *testing.T) {
	s := New(Config{DataDir: t.TempDir()})
	s.signIn("203.0.113.4", "a")
	s.signOut("203.0.113.4", "b") // someone else's token can't end it
	s.mu.Lock()
	ss, ok := s.sessions["203.0.113.4"]
	s.mu.Unlock()
	if !ok {
		t.Fatal("signed out by another login")
	}
	if d := time.Until(ss.until); d > signInTTL || d < signInTTL-time.Minute {
		t.Fatalf("ttl %v", d)
	}
	s.signOut("203.0.113.4", "a")
	s.mu.Lock()
	_, ok = s.sessions["203.0.113.4"]
	s.mu.Unlock()
	if ok {
		t.Fatal("still signed in")
	}
}

func TestSessionEndpoint(t *testing.T) {
	s := New(Config{DataDir: t.TempDir()})
	tok, err := s.AddUser("a", true)
	if err != nil {
		t.Fatal(err)
	}
	do := func(method string) int {
		r := httptest.NewRequest(method, "/.superui/session", nil)
		r.RemoteAddr = "203.0.113.4:5555"
		r.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w.Code
	}
	if c := do(http.MethodGet); c != 200 {
		t.Fatalf("sign in: %d", c)
	}
	if _, ok := s.sessionUser("203.0.113.4"); !ok {
		t.Fatal("not signed in")
	}
	if c := do(http.MethodDelete); c != 200 {
		t.Fatalf("sign out: %d", c)
	}
	if _, ok := s.sessionUser("203.0.113.4"); ok {
		t.Fatal("still signed in")
	}
	// preflight allows DELETE
	r := httptest.NewRequest(http.MethodOptions, "/.superui/session", nil)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if !strings.Contains(w.Header().Get("Access-Control-Allow-Methods"), "DELETE") {
		t.Fatal("preflight")
	}
}

func TestAddressSignInOff(t *testing.T) {
	s := New(Config{DataDir: t.TempDir(), TrustIP: true, NoAddressSignIn: true})
	tok, err := s.AddUser("a", true)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, "/.superui/session", nil)
	r.RemoteAddr = "203.0.113.4:5555"
	r.Header.Set("Authorization", "Bearer "+tok)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "address_signin_off") {
		t.Fatalf("session: %d %s", w.Code, w.Body)
	}
	s.signIn("203.0.113.4", "a") // even a leftover session is ignored
	s.trust("203.0.113.4", "a")
	if _, ok := s.sessionUser("203.0.113.4"); ok {
		t.Fatal("address trusted")
	}
}

func TestActivity(t *testing.T) {
	s := New(Config{DataDir: t.TempDir(), Routes: []string{"bbc.co.uk"}, Via: map[string]string{"bbc.co.uk": "uk"}})
	if _, err := s.AddUser("a", true); err != nil {
		t.Fatal(err)
	}
	u := s.Users()[0]
	c := s.openConn(u, "203.0.113.4", "www.bbc.co.uk:443")
	c.out.Add(10)
	s.signIn("203.0.113.4", "a")
	for i := 0; i < failLimit; i++ {
		s.fail("198.51.100.7")
	}
	a := s.Activity()
	if len(a.Conns) != 1 || a.Conns[0].Via != "tunnel uk" || a.Conns[0].Out != 10 {
		t.Fatalf("conns %+v", a.Conns)
	}
	if len(a.Sessions) != 1 || len(a.Blocked) != 1 || a.Blocked[0].IP != "198.51.100.7" {
		t.Fatalf("sessions %+v blocked %+v", a.Sessions, a.Blocked)
	}
	kinds := []string{}
	for _, e := range a.Events {
		kinds = append(kinds, e.Kind)
	}
	if strings.Join(kinds, ",") != "blocked,signin,login_added" {
		t.Fatalf("events %v", kinds)
	}
	s.closeConn(c)
	s.EndSession("203.0.113.4")
	s.UnblockIP("198.51.100.7")
	if a := s.Activity(); len(a.Conns)+len(a.Sessions)+len(a.Blocked) != 0 {
		t.Fatalf("after cleanup %+v", a)
	}
	if err := s.RenameUser("a", "b"); err != nil || s.Users()[0].Name != "b" {
		t.Fatal("rename", err)
	}
	old := s.Users()[0].Hash
	if tok, err := s.ReissueUser("b"); err != nil || tok == "" || s.Users()[0].Hash == old {
		t.Fatal("reissue", err)
	}
}

func TestPersonalSites(t *testing.T) {
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "via "+r.Host) }))
	defer web.Close()
	s := New(Config{DataDir: t.TempDir(), Routes: []string{"bbc.co.uk"}, Tunnels: []string{"uk"}})
	tun := &fakeDialer{addr: web.Listener.Addr().String()}
	s.SetNetwork(nil, func(name string) (Dialer, bool) { return tun, name == "uk" })
	tokA, _ := s.AddUser("a", true)
	_, _ = s.AddUser("b", true)
	_, _ = s.AddUser("c", false)
	call := func(method, path, body, tok string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.RemoteAddr = "203.0.113.4:5555"
		r.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	if w := call("POST", "/.superui/sites", `{"domain":"https://www.iplayer.example/watch","via":"uk"}`, tokA); w.Code != 200 || !strings.Contains(w.Body.String(), `"domain":"iplayer.example"`) {
		t.Fatalf("add: %d %s", w.Code, w.Body)
	}
	if w := call("POST", "/.superui/sites", `{"domain":"x.example","via":"nope"}`, tokA); w.Code != 400 {
		t.Fatalf("unknown way out accepted: %d", w.Code)
	}
	if _, err := s.SetUserSite("c", "x.example", ""); err == nil {
		t.Fatal("login without routes added a site")
	}
	// a's routes list carries it; b's doesn't
	w := call("GET", "/.superui/routes", "", tokA)
	if !strings.Contains(w.Body.String(), `"iplayer.example"`) || !strings.Contains(w.Body.String(), `"mine":{"iplayer.example":"uk"}`) || !strings.Contains(w.Body.String(), `"id":"uk"`) {
		t.Fatalf("routes for a: %s", w.Body)
	}
	var ua, ub User
	for _, u := range s.Users() {
		if u.Name == "a" {
			ua = u
		} else if u.Name == "b" {
			ub = u
		}
	}
	// only a's connections use it, through the chosen tunnel
	c, err := s.dial(context.Background(), "www.iplayer.example:80", ua)
	if err != nil || len(tun.got) != 1 || tun.got[0] != "www.iplayer.example:80" {
		t.Fatalf("a dial: %v %v", err, tun.got)
	}
	c.Close()
	if _, err := s.dial(context.Background(), "www.iplayer.example:80", ub); err == nil {
		t.Fatal("b reached a's personal site")
	}
	if w := call("DELETE", "/.superui/sites?domain=iplayer.example", "", tokA); w.Code != 200 {
		t.Fatalf("remove: %d %s", w.Code, w.Body)
	}
	if len(s.Users()[0].Sites) != 0 {
		t.Fatal("still there")
	}
}

func TestSetupCodeAsPassword(t *testing.T) {
	s := New(Config{Hostname: "proxy.example.com", PublicPort: 443, DataDir: t.TempDir()})
	tok, _ := s.AddUser("a", true)
	code := s.SetupCode("a", tok)
	for _, pw := range []string{tok, code, "  " + code + " "} {
		r := httptest.NewRequest("CONNECT", "100.64.0.9:22", nil)
		r.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("anything:"+pw)))
		if u, ok := s.auth(r); !ok || u.Name != "a" {
			t.Fatalf("password %q not accepted", pw)
		}
	}
	if passwordToken("tailnet-proxy:not-base64!") == "" {
		t.Fatal("garbage became empty")
	}
}

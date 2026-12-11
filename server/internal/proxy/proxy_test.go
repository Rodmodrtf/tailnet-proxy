package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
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
	if rr, err := hc.Do(pre); err != nil || rr.StatusCode != 204 || rr.Header.Get("Access-Control-Allow-Headers") != "Authorization" {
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
	// out through an exit node: the node dials the looked-up address
	s.SetConfig(Config{DataDir: t.TempDir(), Routes: []string{"localhost"}, Via: map[string]string{"localhost": "exit:x25"}})
	node.got = nil
	_, port, _ := net.SplitHostPort(addr)
	if r := get("localhost:" + port); !strings.Contains(r, "via localhost") || len(node.got) != 1 || node.got[0] != "127.0.0.1:"+port {
		t.Fatalf("exit node: %q %v", r, node.got)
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

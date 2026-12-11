package proxy

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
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

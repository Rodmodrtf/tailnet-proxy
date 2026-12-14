package admin

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Rodmodrtf/tailnet-proxy/server/internal/proxy"
	"github.com/Rodmodrtf/tailnet-proxy/server/internal/settings"
)

func newAdmin(t *testing.T) (*Admin, http.Handler) {
	dir := t.TempDir()
	st, err := settings.Open(dir, settings.Settings{})
	if err != nil {
		t.Fatal(err)
	}
	a := &Admin{Store: st, Proxy: proxy.New(proxy.Config{DataDir: dir}), Cert: func() CertInfo { return CertInfo{} }, Version: "v2.3.0"}
	return a, a.Handler()
}

func call(h http.Handler, method, path, body, host, ip string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Host = host
	r.RemoteAddr = ip + ":1234"
	r.Header.Set("X-TP", "1")
	for _, c := range cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestSetupNeedsCode(t *testing.T) {
	a, h := newAdmin(t)
	if a.setupCode == "" {
		t.Fatal("no setup code on first run")
	}
	if w := call(h, "POST", "/api/setup", `{"password":"0123456789ab"}`, "192.168.1.5:8080", "192.168.1.9"); w.Code != 401 {
		t.Fatalf("setup without code: %d", w.Code)
	}
	if w := call(h, "POST", "/api/setup", `{"password":"0123456789ab","code":"`+strings.ToLower(a.setupCode)+`"}`, "192.168.1.5:8080", "192.168.1.9"); w.Code != 200 {
		t.Fatalf("setup with code: %d %s", w.Code, w.Body)
	}
}

func TestAllowedHost(t *testing.T) {
	a, _ := newAdmin(t)
	a.ExtraHosts = []string{"admin.example.com"}
	for host, want := range map[string]bool{
		"192.168.1.5:8080": true, "[fd7a::1]:8080": true, "interserver:8080": true, "tp.tail1234.ts.net": true,
		"nas.local": true, "admin.example.com": true, "evil.example.com": false, "rebind.attacker.net:8080": false,
	} {
		if got := a.allowedHost(host); got != want {
			t.Errorf("%s: %v, want %v", host, got, want)
		}
	}
}

func TestLoginLimitPerAddress(t *testing.T) {
	a, h := newAdmin(t)
	call(h, "POST", "/api/setup", `{"password":"0123456789ab","code":"`+a.setupCode+`"}`, "10.0.0.1", "10.0.0.2")
	for i := 0; i < 10; i++ {
		call(h, "POST", "/api/login", `{"password":"wrong"}`, "10.0.0.1", "10.0.0.66")
	}
	if w := call(h, "POST", "/api/login", `{"password":"0123456789ab"}`, "10.0.0.1", "10.0.0.66"); w.Code != 429 {
		t.Fatalf("attacker not limited: %d", w.Code)
	}
	if w := call(h, "POST", "/api/login", `{"password":"0123456789ab"}`, "10.0.0.1", "10.0.0.2"); w.Code != 200 {
		t.Fatalf("owner locked out: %d", w.Code)
	}
}

func TestPasswordChangeEndsOtherSessions(t *testing.T) {
	a, h := newAdmin(t)
	w := call(h, "POST", "/api/setup", `{"password":"0123456789ab","code":"`+a.setupCode+`"}`, "10.0.0.1", "10.0.0.2")
	c1 := w.Result().Cookies()[0]
	c2 := call(h, "POST", "/api/login", `{"password":"0123456789ab"}`, "10.0.0.1", "10.0.0.3").Result().Cookies()[0]
	if w := call(h, "POST", "/api/password", `{"old":"0123456789ab","new":"abcdefghijkl"}`, "10.0.0.1", "10.0.0.2", c1); w.Code != 200 {
		t.Fatalf("change: %d", w.Code)
	}
	if w := call(h, "GET", "/api/status", "", "10.0.0.1", "10.0.0.2", c1); w.Code != 200 {
		t.Fatalf("own session ended: %d", w.Code)
	}
	if w := call(h, "GET", "/api/status", "", "10.0.0.1", "10.0.0.3", c2); w.Code != 401 {
		t.Fatalf("other session kept: %d", w.Code)
	}
}

func TestNewer(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{{"v2.3.0", "v2.2.0", true}, {"v2.2.0", "v2.2.0", false}, {"v2.10.0", "v2.9.9", true}, {"v2.3.0", "dev", false}, {"v2.3.0", "", true}, {"junk", "v1.0.0", false}} {
		if got := newer(c.a, c.b); got != c.want {
			t.Errorf("newer(%q,%q)=%v", c.a, c.b, got)
		}
	}
}

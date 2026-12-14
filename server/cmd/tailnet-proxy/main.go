// Command tailnet-proxy runs the Tailnet Proxy server, or manages its logins.
//
//	tailnet-proxy serve                 run the proxy (default)
//	tailnet-proxy user add NAME [--no-routes]
//	tailnet-proxy user list
//	tailnet-proxy user rm NAME
//
// Configuration comes from environment variables (see README):
//
//	TP_HOSTNAME     public name browsers use, e.g. proxy.example.com (required)
//	TP_LISTEN       listen address (default :8443)
//	TP_PUBLIC_PORT  port browsers connect to (default 443)
//	TP_TLS          acme | files (default acme: Let's Encrypt for TP_HOSTNAME)
//	TP_ACME_EMAIL   contact email for Let's Encrypt (optional)
//	TP_CERT_FILE, TP_KEY_FILE   certificate files when TP_TLS=files
//	TP_DATA         data directory (default /data)
//	TP_ALLOW        extra destination networks, comma-separated CIDRs (the
//	                tailnet 100.64.0.0/10 + fd7a:115c:a1e0::/48 is always allowed)
//	TP_SUFFIX       tailnet DNS suffix for short names (auto with TP_TS_SOCKET)
//	TP_ROUTES_FILE  optional file of website domains to route (one per line)
//	TP_DNS          resolver host:port (e.g. 100.100.100.100:53 for MagicDNS)
//	TP_TS_SOCKET    tailscaled socket (device list, DNS suffix)
//	TP_TRUST_IP     remember a browser's address after it logs in (default true)
//	TP_TS_AUTHKEY   join the tailnet with an embedded Tailscale node (no
//	                tailscaled needed); or switch it on in the admin UI
//	TP_TS_HOSTNAME  the embedded node's machine name (default tailnet-proxy)
//	TP_TS_ADMIN     port for the admin UI on the tailnet (default 8080, "off")
//	TP_ADMIN_LISTEN admin web UI (default :8080; "off" disables). It answers
//	                only private addresses (LAN, tailnet, loopback).
//
// After the first start, the admin web UI's settings (DATA/settings.json)
// take over from TP_HOSTNAME … TP_TRUST_IP.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme/autocert"

	"github.com/Rodmodrtf/tailnet-proxy/server/internal/admin"
	"github.com/Rodmodrtf/tailnet-proxy/server/internal/proxy"
	"github.com/Rodmodrtf/tailnet-proxy/server/internal/settings"
	"github.com/Rodmodrtf/tailnet-proxy/server/internal/tsnode"
	"github.com/Rodmodrtf/tailnet-proxy/server/internal/wgtun"
)

// Version is set at build time (-ldflags "-X main.Version=…").
var Version = "dev"

func env(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func config() (proxy.Config, error) {
	c := proxy.Config{
		Hostname:        strings.ToLower(env("TP_HOSTNAME", "")),
		DataDir:         env("TP_DATA", "/data"),
		Suffix:          strings.TrimSuffix(env("TP_SUFFIX", ""), "."),
		RoutesFile:      env("TP_ROUTES_FILE", ""),
		DNS:             env("TP_DNS", ""),
		TSSocket:        env("TP_TS_SOCKET", ""),
		TrustIP:         env("TP_TRUST_IP", "true") != "false",
		NoAddressSignIn: env("TP_ADDRESS_SIGNIN", "true") == "false",
		Allow:           proxy.DefaultAllow(),
	}
	p, err := strconv.Atoi(env("TP_PUBLIC_PORT", "443"))
	if err != nil || p < 1 || p > 65535 {
		return c, fmt.Errorf("TP_PUBLIC_PORT must be a port number")
	}
	c.PublicPort = p
	for _, x := range strings.Split(env("TP_ALLOW", ""), ",") {
		if x = strings.TrimSpace(x); x == "" {
			continue
		}
		_, n, err := net.ParseCIDR(x)
		if err != nil {
			return c, fmt.Errorf("TP_ALLOW: %q isn't a CIDR", x)
		}
		c.Allow = append(c.Allow, n)
	}
	return c, nil
}

// envSettings seeds settings.json on the first start.
func envSettings(c proxy.Config) settings.Settings {
	s := settings.Settings{Hostname: c.Hostname, PublicPort: c.PublicPort, TLS: env("TP_TLS", "acme"), ACMEEmail: env("TP_ACME_EMAIL", ""),
		CertFile: env("TP_CERT_FILE", ""), KeyFile: env("TP_KEY_FILE", ""), Suffix: c.Suffix, DNS: c.DNS, TrustIP: c.TrustIP, NoAddressSignIn: c.NoAddressSignIn,
		TSAuthKey: env("TP_TS_AUTHKEY", ""), TSHostname: env("TP_TS_HOSTNAME", "")}
	s.TSEmbedded = s.TSAuthKey != "" || env("TP_TS_EMBEDDED", "") == "true"
	for _, x := range strings.Split(env("TP_ALLOW", ""), ",") {
		if x = strings.TrimSpace(x); x != "" {
			s.Allow = append(s.Allow, x)
		}
	}
	_ = settings.Validate(&s)
	return s
}

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)
	cfg, err := config()
	if err != nil {
		log.Fatal(err)
	}
	store, err := settings.Open(cfg.DataDir, envSettings(cfg))
	if err != nil {
		log.Fatal(err)
	}
	base := cfg
	cfg = settings.Apply(store.Get(), base)
	args := os.Args[1:]
	if len(args) == 0 || args[0] == "serve" {
		serve(cfg, base, store)
		return
	}
	if args[0] != "user" || len(args) < 2 {
		usage()
	}
	s := proxy.New(cfg)
	switch args[1] {
	case "add":
		if len(args) < 3 {
			usage()
		}
		routes := !(len(args) > 3 && args[3] == "--no-routes")
		tok, err := s.AddUser(args[2], routes)
		if err != nil {
			log.Fatal(err)
		}
		if cfg.Hostname == "" {
			log.Fatal("set the hostname first (admin web UI → Settings, or TP_HOSTNAME)")
		}
		fmt.Printf("Login %q created. Shown once — keep it safe.\n\nToken:      %s\nSetup code: %s\n\nPaste the setup code into the Tailnet Proxy extension (Settings).\n", args[2], tok, s.SetupCode(args[2], tok))
	case "list":
		for _, u := range s.Users() {
			last := "never"
			if u.LastUsed > 0 {
				last = time.Unix(u.LastUsed, 0).Format("2006-01-02 15:04") + " from " + u.LastIP
			}
			fmt.Printf("%-20s routes=%-5v last used %s\n", u.Name, u.Routes, last)
		}
	case "rm":
		if len(args) < 3 {
			usage()
		}
		if err := s.RemoveUser(args[2]); err != nil {
			log.Fatal(err)
		}
		fmt.Println("removed", args[2])
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: tailnet-proxy [serve] | user add NAME [--no-routes] | user list | user rm NAME")
	os.Exit(2)
}

// certs picks the certificate per connection from the current settings, and
// remembers what was served (for the admin page).
type certs struct {
	store *settings.Store
	acme  *autocert.Manager
	mu    sync.Mutex
	info  admin.CertInfo
	file  *tls.Certificate
	fkey  string
}

func (c *certs) get(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	s := c.store.Get()
	var crt *tls.Certificate
	var err error
	if s.TLS == "files" {
		c.mu.Lock()
		key := s.CertFile + "|" + s.KeyFile
		if fi, e := os.Stat(s.CertFile); e == nil {
			key += "|" + fi.ModTime().String() // re-read after a renewal
		}
		if c.file == nil || c.fkey != key {
			var x tls.Certificate
			if x, err = tls.LoadX509KeyPair(s.CertFile, s.KeyFile); err == nil {
				c.file, c.fkey = &x, key
			}
		}
		crt = c.file
		c.mu.Unlock()
	} else {
		c.acme.Email = s.ACMEEmail
		crt, err = c.acme.GetCertificate(hello)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil {
		if !strings.Contains(err.Error(), "acme/autocert: missing server name") {
			c.info.Error = err.Error()
		}
		return nil, err
	}
	if crt != nil {
		leaf := crt.Leaf
		if leaf == nil && len(crt.Certificate) > 0 {
			leaf, _ = x509.ParseCertificate(crt.Certificate[0])
		}
		if leaf != nil && hello.ServerName == s.Hostname {
			c.info = admin.CertInfo{Until: leaf.NotAfter.Unix()}
			if len(leaf.Issuer.Organization) > 0 {
				c.info.Issuer = leaf.Issuer.Organization[0]
			}
		}
	}
	return crt, nil
}

func (c *certs) status() admin.CertInfo {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.info
}

func serve(cfg, base proxy.Config, store *settings.Store) {
	s := proxy.New(cfg)
	cs := &certs{store: store}
	cs.acme = &autocert.Manager{
		Prompt: autocert.AcceptTOS,
		Cache:  autocert.DirCache(cfg.DataDir + "/acme"),
		HostPolicy: func(_ context.Context, host string) error {
			if h := store.Get().Hostname; h != "" && strings.EqualFold(host, h) {
				return nil
			}
			return fmt.Errorf("unknown host %q", host)
		},
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1", "acme-tls/1"}, GetCertificate: cs.get}
	if hp := env("TP_HTTP_LISTEN", ""); hp != "" { // optional HTTP-01 on port 80
		go func() { log.Println(http.ListenAndServe(hp, cs.acme.HTTPHandler(nil))) }()
	}
	al := env("TP_ADMIN_LISTEN", ":8080")
	a := &admin.Admin{Store: store, Proxy: s, Base: base, Cert: cs.status, Version: Version, Tunnels: wgtun.NewManager(),
		ExtraHosts: strings.Split(env("TP_ADMIN_HOSTS", ""), ",")}
	ah := a.Handler()
	if p := env("TP_TS_ADMIN", "8080"); p != "off" && al != "off" {
		a.TSAdmin = p
	}
	a.Node = tsnode.New(ah)
	s.SetNetwork(a.Node, func(name string) (proxy.Dialer, bool) {
		t, ok := a.Tunnels.Get(name)
		return t, ok
	})
	go a.Apply() // start the Tailscale node and the tunnels
	if al != "off" {
		go func() {
			srv := &http.Server{Addr: al, Handler: ah, ReadHeaderTimeout: 10 * time.Second}
			log.Printf("admin web UI on %s (LAN/tailnet only)", al)
			log.Println(srv.ListenAndServe())
		}()
	}
	ln, err := net.Listen("tcp", env("TP_LISTEN", ":8443"))
	if err != nil {
		log.Fatal(err)
	}
	srv := &http.Server{Handler: s, ReadHeaderTimeout: 15 * time.Second, IdleTimeout: 2 * time.Minute,
		ErrorLog: log.New(io.Discard, "", 0)}
	h := store.Get().Hostname
	if h == "" {
		h = "(not set yet — open the admin web UI)"
	}
	log.Printf("Tailnet Proxy %s on %s for %s; %d login(s)", Version, ln.Addr(), h, len(s.Users()))
	if err := srv.Serve(tls.NewListener(ln, tlsCfg)); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}

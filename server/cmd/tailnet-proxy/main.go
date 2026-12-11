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
package main

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/acme/autocert"

	"github.com/Rodmodrtf/tailnet-proxy/server/internal/proxy"
)

func env(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func config() (proxy.Config, error) {
	c := proxy.Config{
		Hostname:   strings.ToLower(env("TP_HOSTNAME", "")),
		DataDir:    env("TP_DATA", "/data"),
		Suffix:     strings.TrimSuffix(env("TP_SUFFIX", ""), "."),
		RoutesFile: env("TP_ROUTES_FILE", ""),
		DNS:        env("TP_DNS", ""),
		TSSocket:   env("TP_TS_SOCKET", ""),
		TrustIP:    env("TP_TRUST_IP", "true") != "false",
		Allow:      proxy.DefaultAllow(),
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

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)
	cfg, err := config()
	if err != nil {
		log.Fatal(err)
	}
	args := os.Args[1:]
	if len(args) == 0 || args[0] == "serve" {
		serve(cfg)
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
			log.Fatal("set TP_HOSTNAME first (the setup code contains it)")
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

func serve(cfg proxy.Config) {
	if cfg.Hostname == "" {
		log.Fatal("TP_HOSTNAME is required (the public name browsers connect to)")
	}
	s := proxy.New(cfg)
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}
	switch env("TP_TLS", "acme") {
	case "acme":
		m := &autocert.Manager{
			Prompt:     autocert.AcceptTOS,
			HostPolicy: autocert.HostWhitelist(cfg.Hostname),
			Cache:      autocert.DirCache(cfg.DataDir + "/acme"),
			Email:      env("TP_ACME_EMAIL", ""),
		}
		tlsCfg.GetCertificate = m.GetCertificate
		tlsCfg.NextProtos = append(tlsCfg.NextProtos, "acme-tls/1") // TLS-ALPN-01 on the same port
		if hp := env("TP_HTTP_LISTEN", ""); hp != "" {              // optional HTTP-01 on port 80
			go func() { log.Println(http.ListenAndServe(hp, m.HTTPHandler(nil))) }()
		}
	case "files":
		cert, err := tls.LoadX509KeyPair(env("TP_CERT_FILE", ""), env("TP_KEY_FILE", ""))
		if err != nil {
			log.Fatalf("TP_CERT_FILE/TP_KEY_FILE: %v", err)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	default:
		log.Fatal("TP_TLS must be acme or files")
	}
	ln, err := net.Listen("tcp", env("TP_LISTEN", ":8443"))
	if err != nil {
		log.Fatal(err)
	}
	srv := &http.Server{Handler: s, ReadHeaderTimeout: 15 * time.Second, IdleTimeout: 2 * time.Minute,
		ErrorLog: log.New(io.Discard, "", 0)}
	log.Printf("Tailnet Proxy on %s for %s (browsers use port %d); %d login(s)", ln.Addr(), cfg.Hostname, cfg.PublicPort, len(s.Users()))
	if err := srv.Serve(tls.NewListener(ln, tlsCfg)); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}

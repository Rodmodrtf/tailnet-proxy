package proxy

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"
)

// Routed websites must be on the public internet. A routed name that
// resolves to a private, loopback or link-local address (or to this server)
// would otherwise let a login reach the admin UI, the Docker host, the LAN
// or a cloud metadata service.
var nonPublic = func() []*net.IPNet {
	var out []*net.IPNet
	for _, c := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
		"169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.168.0.0/16",
		"198.18.0.0/15", "224.0.0.0/3",
		"::/127", "fc00::/7", "fe80::/10", "ff00::/8",
	} {
		_, n, _ := net.ParseCIDR(c)
		out = append(out, n)
	}
	return out
}()

func isPublicIP(ip net.IP) bool {
	for _, n := range nonPublic {
		if n.Contains(ip) {
			return false
		}
	}
	return true
}

// ownAddrs: this machine's interface addresses plus what the proxy's own
// public name resolves to (the Docker host's address), cached briefly.
type ownAddrs struct {
	mu   sync.Mutex
	at   time.Time
	name string
	set  map[string]bool
}

func (o *ownAddrs) has(ctx context.Context, r *net.Resolver, name string, ip net.IP) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.set == nil || o.name != name || time.Since(o.at) > 10*time.Minute {
		set := map[string]bool{}
		if as, err := net.InterfaceAddrs(); err == nil {
			for _, a := range as {
				if n, ok := a.(*net.IPNet); ok {
					set[n.IP.String()] = true
				}
			}
		}
		if name != "" {
			lctx, cancel := context.WithTimeout(ctx, 3*time.Second)
			if ips, err := r.LookupIP(lctx, "ip", name); err == nil {
				for _, a := range ips {
					set[a.String()] = true
				}
			}
			cancel()
		}
		o.set, o.name, o.at = set, name, time.Now()
	}
	return o.set[ip.String()]
}

// publicDest picks the first address that is safe to dial for a routed
// website.
func (s *Server) publicDest(ctx context.Context, host string, ips []net.IP) (net.IP, error) {
	for _, ip := range ips {
		if isPublicIP(ip) && !s.own.has(ctx, s.resolver.Load(), s.c().Hostname, ip) {
			return ip, nil
		}
	}
	return nil, fmt.Errorf("%s points to a private address — routed websites must be on the public internet", host)
}

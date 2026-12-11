package proxy

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"sort"
	"strings"
	"time"
)

// Device is one tailnet device for the extension's list.
type Device struct {
	Name   string `json:"name"`
	DNS    string `json:"dns"`
	IP     string `json:"ip"`
	OS     string `json:"os"`
	Online bool   `json:"online"`
}

// devices asks tailscaled's local API (when its socket is shared with this
// container) for the tailnet's devices. Without it the list is empty.
func (s *Server) devices(ctx context.Context) []Device {
	out := []Device{}
	if s.cfg.TSSocket == "" {
		return out
	}
	c := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", s.cfg.TSSocket)
		}}}
	req, _ := http.NewRequestWithContext(ctx, "GET", "http://local-tailscaled.sock/localapi/v0/status", nil)
	resp, err := c.Do(req)
	if err != nil {
		return out
	}
	defer resp.Body.Close()
	var st struct {
		MagicDNSSuffix string
		Self           peer
		Peer           map[string]peer
	}
	if json.NewDecoder(resp.Body).Decode(&st) != nil {
		return out
	}
	if s.cfg.Suffix == "" {
		s.cfg.Suffix = strings.TrimSuffix(st.MagicDNSSuffix, ".")
	}
	for _, p := range st.Peer {
		out = append(out, p.device())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

type peer struct {
	HostName     string
	DNSName      string
	OS           string
	TailscaleIPs []string
	Online       bool
}

func (p peer) device() Device {
	dns := strings.SplitN(strings.TrimSuffix(p.DNSName, "."), ".", 2)[0]
	name := p.HostName
	if name == "" || name == "localhost" {
		name = dns
	}
	d := Device{Name: name, DNS: dns, OS: p.OS, Online: p.Online}
	if len(p.TailscaleIPs) > 0 {
		d.IP = p.TailscaleIPs[0]
	}
	return d
}

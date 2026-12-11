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
	sock := s.c().TSSocket
	if sock == "" {
		return out
	}
	c := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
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
	if sfx := strings.TrimSuffix(st.MagicDNSSuffix, "."); sfx != "" {
		s.autoSfx.Store(sfx)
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

// TailscaleInfo is the node's state for the admin page.
type TailscaleInfo struct {
	Available bool   `json:"available"` // tailscaled socket configured and answering
	State     string `json:"state"`     // Running, NeedsLogin, …
	Name      string `json:"name"`
	IP        string `json:"ip"`
	Tailnet   string `json:"tailnet"`
	Peers     int    `json:"peers"`
	Online    int    `json:"online"`
}

// Tailscale reports the local node's state via tailscaled's local API.
func (s *Server) Tailscale(ctx context.Context) TailscaleInfo {
	sock := s.c().TSSocket
	if sock == "" {
		return TailscaleInfo{}
	}
	c := &http.Client{Timeout: 8 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		}}}
	req, _ := http.NewRequestWithContext(ctx, "GET", "http://local-tailscaled.sock/localapi/v0/status", nil)
	resp, err := c.Do(req)
	if err != nil {
		return TailscaleInfo{}
	}
	defer resp.Body.Close()
	var st struct {
		BackendState   string
		MagicDNSSuffix string
		CurrentTailnet *struct{ Name string }
		Self           peer
		Peer           map[string]peer
	}
	if json.NewDecoder(resp.Body).Decode(&st) != nil {
		return TailscaleInfo{}
	}
	ti := TailscaleInfo{Available: true, State: st.BackendState, Name: st.Self.device().DNS, Peers: len(st.Peer)}
	if len(st.Self.TailscaleIPs) > 0 {
		ti.IP = st.Self.TailscaleIPs[0]
	}
	if st.CurrentTailnet != nil {
		ti.Tailnet = st.CurrentTailnet.Name
	}
	for _, p := range st.Peer {
		if p.Online {
			ti.Online++
		}
	}
	if sfx := strings.TrimSuffix(st.MagicDNSSuffix, "."); sfx != "" {
		s.autoSfx.Store(sfx)
	}
	return ti
}

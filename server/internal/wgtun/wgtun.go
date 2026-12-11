// Package wgtun runs WireGuard tunnels in user space (wireguard-go on a
// gVisor netstack): no kernel module, no NET_ADMIN. Routed websites can be
// sent out through a tunnel, with DNS through the tunnel's resolver.
package wgtun

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// Conf is a parsed wg-quick configuration.
type Conf struct {
	PrivateKey string
	Addresses  []netip.Addr
	DNS        []netip.Addr
	MTU        int
	Peers      []Peer
}

// Peer is one [Peer] section.
type Peer struct {
	PublicKey, PresharedKey, Endpoint string
	AllowedIPs                        []string
	Keepalive                         int
}

func keyHex(b64 string) (string, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil || len(b) != 32 {
		return "", fmt.Errorf("invalid key")
	}
	return hex.EncodeToString(b), nil
}

// Parse reads a wg-quick config (the file VPN providers hand out).
func Parse(text string) (Conf, error) {
	var c Conf
	sec := ""
	var p *Peer
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		l := strings.TrimSpace(strings.SplitN(sc.Text(), "#", 2)[0])
		if l == "" {
			continue
		}
		if strings.HasPrefix(l, "[") {
			sec = strings.ToLower(strings.Trim(l, "[]"))
			if sec == "peer" {
				c.Peers = append(c.Peers, Peer{})
				p = &c.Peers[len(c.Peers)-1]
			}
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			continue
		}
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		switch sec {
		case "interface":
			switch k {
			case "privatekey":
				c.PrivateKey = v
			case "address":
				for _, a := range strings.Split(v, ",") {
					pf, err := netip.ParsePrefix(strings.TrimSpace(a))
					if err != nil {
						ad, err2 := netip.ParseAddr(strings.TrimSpace(a))
						if err2 != nil {
							return c, fmt.Errorf("Address %q", a)
						}
						c.Addresses = append(c.Addresses, ad)
						continue
					}
					c.Addresses = append(c.Addresses, pf.Addr())
				}
			case "dns":
				for _, a := range strings.Split(v, ",") {
					if ad, err := netip.ParseAddr(strings.TrimSpace(a)); err == nil {
						c.DNS = append(c.DNS, ad)
					}
				}
			case "mtu":
				c.MTU, _ = strconv.Atoi(v)
			}
		case "peer":
			switch k {
			case "publickey":
				p.PublicKey = v
			case "presharedkey":
				p.PresharedKey = v
			case "endpoint":
				p.Endpoint = v
			case "allowedips":
				for _, a := range strings.Split(v, ",") {
					p.AllowedIPs = append(p.AllowedIPs, strings.TrimSpace(a))
				}
			case "persistentkeepalive":
				p.Keepalive, _ = strconv.Atoi(v)
			}
		}
	}
	switch {
	case c.PrivateKey == "":
		return c, fmt.Errorf("no PrivateKey in [Interface]")
	case len(c.Addresses) == 0:
		return c, fmt.Errorf("no Address in [Interface]")
	case len(c.Peers) == 0:
		return c, fmt.Errorf("no [Peer]")
	}
	for _, pe := range c.Peers {
		if pe.PublicKey == "" || pe.Endpoint == "" {
			return c, fmt.Errorf("each [Peer] needs PublicKey and Endpoint")
		}
	}
	if c.MTU == 0 {
		c.MTU = 1420
	}
	if len(c.DNS) == 0 {
		c.DNS = []netip.Addr{netip.MustParseAddr("1.1.1.1")}
	}
	return c, nil
}

// uapi turns a config into wireguard-go's configuration protocol.
func (c Conf) uapi() (string, error) {
	var b strings.Builder
	k, err := keyHex(c.PrivateKey)
	if err != nil {
		return "", fmt.Errorf("PrivateKey: %v", err)
	}
	fmt.Fprintf(&b, "private_key=%s\n", k)
	for _, p := range c.Peers {
		pk, err := keyHex(p.PublicKey)
		if err != nil {
			return "", fmt.Errorf("PublicKey: %v", err)
		}
		fmt.Fprintf(&b, "public_key=%s\n", pk)
		if p.PresharedKey != "" {
			psk, err := keyHex(p.PresharedKey)
			if err != nil {
				return "", fmt.Errorf("PresharedKey: %v", err)
			}
			fmt.Fprintf(&b, "preshared_key=%s\n", psk)
		}
		ep, err := resolveEndpoint(p.Endpoint)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "endpoint=%s\n", ep)
		ka := p.Keepalive
		if ka == 0 {
			ka = 25
		}
		fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", ka)
		for _, a := range p.AllowedIPs {
			fmt.Fprintf(&b, "allowed_ip=%s\n", a)
		}
	}
	return b.String(), nil
}

func resolveEndpoint(ep string) (string, error) {
	h, port, err := net.SplitHostPort(ep)
	if err != nil {
		return "", fmt.Errorf("Endpoint %q: %v", ep, err)
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		return netip.AddrPortFrom(ip, 0).Addr().String() + ":" + port, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", h)
	if err != nil || len(ips) == 0 {
		return "", fmt.Errorf("Endpoint %s: can't resolve", h)
	}
	return net.JoinHostPort(ips[0].String(), port), nil
}

// Tunnel is one running tunnel.
type Tunnel struct {
	Name string
	conf Conf
	dev  *device.Device
	net  *netstack.Net
}

// Stats is a tunnel's state for the admin page.
type Stats struct {
	Name          string `json:"name"`
	Up            bool   `json:"up"`
	Error         string `json:"error,omitempty"`
	Endpoint      string `json:"endpoint"`
	Address       string `json:"address"`
	LastHandshake int64  `json:"last_handshake"`
	Rx            int64  `json:"rx"`
	Tx            int64  `json:"tx"`
}

// Manager runs the configured tunnels.
type Manager struct {
	mu   sync.Mutex
	tuns map[string]*Tunnel
	errs map[string]string
	text map[string]string // config text each tunnel runs with
}

// NewManager returns an empty manager.
func NewManager() *Manager {
	return &Manager{tuns: map[string]*Tunnel{}, errs: map[string]string{}, text: map[string]string{}}
}

// Sync brings the running tunnels in line with want (name -> config text,
// only enabled ones). Unchanged tunnels keep running.
func (m *Manager) Sync(want map[string]string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for name, t := range m.tuns {
		if txt, ok := want[name]; !ok || txt != m.text[name] {
			t.dev.Close()
			delete(m.tuns, name)
			delete(m.text, name)
		}
	}
	for name := range m.errs {
		if _, ok := want[name]; !ok {
			delete(m.errs, name)
		}
	}
	for name, txt := range want {
		if _, ok := m.tuns[name]; ok {
			continue
		}
		t, err := start(name, txt)
		if err != nil {
			m.errs[name] = err.Error()
			continue
		}
		delete(m.errs, name)
		m.tuns[name], m.text[name] = t, txt
	}
}

func start(name, txt string) (*Tunnel, error) {
	c, err := Parse(txt)
	if err != nil {
		return nil, err
	}
	u, err := c.uapi()
	if err != nil {
		return nil, err
	}
	tdev, tnet, err := netstack.CreateNetTUN(c.Addresses, c.DNS, c.MTU)
	if err != nil {
		return nil, err
	}
	dev := device.NewDevice(tdev, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	if err := dev.IpcSet(u); err != nil {
		dev.Close()
		return nil, err
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, err
	}
	return &Tunnel{Name: name, conf: c, dev: dev, net: tnet}, nil
}

// Get returns a running tunnel.
func (m *Manager) Get(name string) (*Tunnel, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.tuns[name]
	return t, ok
}

// Dial connects through the tunnel; names resolve through the tunnel's DNS.
func (t *Tunnel) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	return t.net.DialContext(ctx, network, addr)
}

// Lookup resolves a name through the tunnel's DNS.
func (t *Tunnel) Lookup(ctx context.Context, host string) ([]string, error) {
	return t.net.LookupContextHost(ctx, host)
}

// Stats returns every configured tunnel's state.
func (m *Manager) Stats() []Stats {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Stats
	for name, t := range m.tuns {
		st := Stats{Name: name, Up: true, Endpoint: t.conf.Peers[0].Endpoint, Address: t.conf.Addresses[0].String()}
		if s, err := t.dev.IpcGet(); err == nil {
			for _, l := range strings.Split(s, "\n") {
				k, v, _ := strings.Cut(l, "=")
				n, _ := strconv.ParseInt(v, 10, 64)
				switch k {
				case "last_handshake_time_sec":
					if n > st.LastHandshake {
						st.LastHandshake = n
					}
				case "rx_bytes":
					st.Rx += n
				case "tx_bytes":
					st.Tx += n
				}
			}
		}
		out = append(out, st)
	}
	for name, e := range m.errs {
		out = append(out, Stats{Name: name, Error: e})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

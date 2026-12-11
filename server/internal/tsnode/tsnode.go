// Package tsnode runs an embedded Tailscale node (tsnet) inside the proxy,
// so the container joins the tailnet itself: no tailscaled sidecar, no
// NET_ADMIN, no /dev/net/tun.
package tsnode

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"tailscale.com/ipn"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
)

// Config is the node's configuration.
type Config struct {
	Enabled    bool
	Hostname   string
	AuthKey    string
	ControlURL string
	Dir        string // state directory
	AdminPort  string // also serve the admin page on the tailnet ("" = no)
}

// Info is the node's state for the admin page.
type Info struct {
	Enabled bool   `json:"enabled"`
	State   string `json:"state"` // Starting, NeedsLogin, Running, …
	AuthURL string `json:"auth_url,omitempty"`
	Name    string `json:"name,omitempty"`
	DNSName string `json:"dns_name,omitempty"`
	IP      string `json:"ip,omitempty"`
	Tailnet string `json:"tailnet,omitempty"`
	Error   string `json:"error,omitempty"`
}

// Node is the embedded node (zero value: off).
type Node struct {
	mu    sync.Mutex
	srv   *tsnet.Server
	cfg   Config
	admin http.Handler
	err   string
	exit  string // wanted exit node (machine name), "" = none
}

// ExitNode is a tailnet device that offers to be an exit node.
type ExitNode struct {
	Name   string `json:"name"`
	DNS    string `json:"dns"`
	Online bool   `json:"online"`
	Active bool   `json:"active"` // this node uses it now
}

// New returns a node that serves admin on the tailnet when it is up.
func New(admin http.Handler) *Node { return &Node{admin: admin} }

// Apply starts, restarts or stops the node to match cfg.
func (n *Node) Apply(cfg Config) {
	n.mu.Lock()
	defer n.mu.Unlock()
	same := cfg.Enabled == n.cfg.Enabled && cfg.Hostname == n.cfg.Hostname && cfg.ControlURL == n.cfg.ControlURL &&
		cfg.Dir == n.cfg.Dir && cfg.AdminPort == n.cfg.AdminPort
	if same && n.srv != nil && cfg.AuthKey == n.cfg.AuthKey {
		return
	}
	if same && n.srv != nil && cfg.AuthKey != n.cfg.AuthKey && n.running() {
		n.cfg = cfg // a new key is only needed to log in again
		return
	}
	if n.srv != nil {
		n.srv.Close()
		n.srv = nil
	}
	n.cfg, n.err = cfg, ""
	if !cfg.Enabled {
		return
	}
	if cfg.Hostname == "" {
		cfg.Hostname = "tailnet-proxy"
	}
	if err := os.MkdirAll(cfg.Dir, 0o700); err != nil {
		n.err = err.Error()
		return
	}
	s := &tsnet.Server{Dir: cfg.Dir, Hostname: cfg.Hostname, AuthKey: cfg.AuthKey, ControlURL: cfg.ControlURL,
		Logf: func(string, ...any) {}, UserLogf: func(string, ...any) {}}
	if err := s.Start(); err != nil {
		n.err = err.Error()
		return
	}
	n.srv = s
	go n.afterUp(s, cfg)
}

func (n *Node) running() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	lc, err := n.srv.LocalClient()
	if err != nil {
		return false
	}
	st, err := lc.StatusWithoutPeers(ctx)
	return err == nil && st.BackendState == "Running"
}

// afterUp waits for the node to log in, then accepts subnet routes and
// opens the admin page on the tailnet.
func (n *Node) afterUp(s *tsnet.Server, cfg Config) {
	ctx, cancel := context.WithTimeout(context.Background(), 24*time.Hour)
	defer cancel()
	if _, err := s.Up(ctx); err != nil {
		return
	}
	if lc, err := s.LocalClient(); err == nil {
		_, _ = lc.EditPrefs(ctx, &ipn.MaskedPrefs{RouteAllSet: true, Prefs: ipn.Prefs{RouteAll: true}})
	}
	n.mu.Lock()
	want := n.exit
	n.mu.Unlock()
	_ = n.applyExit(ctx, s, want)
	if cfg.AdminPort != "" && n.admin != nil {
		if ln, err := s.Listen("tcp", ":"+cfg.AdminPort); err == nil {
			go func() { _ = (&http.Server{Handler: n.admin, ReadHeaderTimeout: 10 * time.Second}).Serve(ln) }()
		}
	}
}

func (n *Node) server() *tsnet.Server {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.srv
}

// Active reports whether the node is enabled (the proxy then uses it for
// tailnet traffic instead of the host's network).
func (n *Node) Active() bool { return n.server() != nil }

// Dial connects to a tailnet address through the node.
func (n *Node) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	s := n.server()
	if s == nil {
		return nil, errors.New("the Tailscale node is off")
	}
	return s.Dial(ctx, network, addr)
}

// StatusJSON is the node's status in tailscaled's local-API format.
func (n *Node) StatusJSON(ctx context.Context) ([]byte, error) {
	s := n.server()
	if s == nil {
		return nil, errors.New("off")
	}
	lc, err := s.LocalClient()
	if err != nil {
		return nil, err
	}
	st, err := lc.Status(ctx)
	if err != nil {
		return nil, err
	}
	return json.Marshal(st)
}

// Info reports the node's state.
func (n *Node) Info(ctx context.Context) Info {
	n.mu.Lock()
	s, cfg, e := n.srv, n.cfg, n.err
	n.mu.Unlock()
	in := Info{Enabled: cfg.Enabled, Error: e}
	if s == nil {
		if cfg.Enabled {
			in.State = "Stopped"
		}
		return in
	}
	lc, err := s.LocalClient()
	if err != nil {
		in.State, in.Error = "Starting", err.Error()
		return in
	}
	st, err := lc.StatusWithoutPeers(ctx)
	if err != nil {
		in.State = "Starting"
		return in
	}
	in.State, in.AuthURL = st.BackendState, st.AuthURL
	if st.Self != nil && st.BackendState == "Running" {
		in.Name = st.Self.HostName
		in.DNSName = trimDot(st.Self.DNSName)
		if len(st.Self.TailscaleIPs) > 0 {
			in.IP = st.Self.TailscaleIPs[0].String()
		}
	}
	if st.CurrentTailnet != nil {
		in.Tailnet = st.CurrentTailnet.Name
	}
	return in
}

func trimDot(s string) string {
	if len(s) > 0 && s[len(s)-1] == '.' {
		return s[:len(s)-1]
	}
	return s
}

// Logout logs the node out of the tailnet and forgets its state, so it can
// join again (another account, a new key).
func (n *Node) Logout(ctx context.Context) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.srv != nil {
		if lc, err := n.srv.LocalClient(); err == nil {
			_ = lc.Logout(ctx)
		}
		n.srv.Close()
		n.srv = nil
	}
	if n.cfg.Dir != "" {
		_ = os.RemoveAll(filepath.Clean(n.cfg.Dir))
	}
	cfg := n.cfg
	n.cfg = Config{}
	n.mu.Unlock()
	n.Apply(cfg) // start fresh (shows a new login link)
	n.mu.Lock()
	return nil
}

// SetExitNode chooses the exit node routed websites may leave through
// (by machine name; "" clears it). Only connections the proxy sends through
// the node use it: the server's own traffic is not affected.
func (n *Node) SetExitNode(ctx context.Context, name string) error {
	n.mu.Lock()
	n.exit = name
	s := n.srv
	n.mu.Unlock()
	if s == nil {
		return nil
	}
	return n.applyExit(ctx, s, name)
}

func (n *Node) applyExit(ctx context.Context, s *tsnet.Server, name string) error {
	lc, err := s.LocalClient()
	if err != nil {
		return err
	}
	st, err := lc.Status(ctx)
	if err != nil || st.BackendState != "Running" {
		return err
	}
	var id tailcfg.StableNodeID
	if name != "" {
		for _, p := range st.Peer {
			if p.ExitNodeOption && sameName(p.HostName, p.DNSName, name) {
				id = p.ID
			}
		}
		if id == "" {
			return fmt.Errorf("%s isn't an exit node on this tailnet", name)
		}
	}
	prefs, err := lc.GetPrefs(ctx)
	if err == nil && prefs.ExitNodeID == id {
		return nil
	}
	_, err = lc.EditPrefs(ctx, &ipn.MaskedPrefs{ExitNodeIDSet: true, ExitNodeIPSet: true, Prefs: ipn.Prefs{ExitNodeID: id}})
	return err
}

func sameName(host, dns, name string) bool {
	name = strings.ToLower(name)
	short := strings.ToLower(strings.SplitN(dns, ".", 2)[0])
	return strings.EqualFold(host, name) || short == name
}

// ExitNodes lists the tailnet devices that offer to be exit nodes.
func (n *Node) ExitNodes(ctx context.Context) []ExitNode {
	out := []ExitNode{}
	s := n.server()
	if s == nil {
		return out
	}
	lc, err := s.LocalClient()
	if err != nil {
		return out
	}
	st, err := lc.Status(ctx)
	if err != nil {
		return out
	}
	for _, p := range st.Peer {
		if p.ExitNodeOption {
			out = append(out, ExitNode{Name: strings.ToLower(strings.SplitN(p.DNSName, ".", 2)[0]), DNS: trimDot(p.DNSName), Online: p.Online, Active: p.ExitNode})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Resolver looks names up through the node (MagicDNS 100.100.100.100, which
// forwards through the exit node when one is in use).
func (n *Node) Resolver() *net.Resolver {
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return n.Dial(ctx, network, "100.100.100.100:53")
	}}
}

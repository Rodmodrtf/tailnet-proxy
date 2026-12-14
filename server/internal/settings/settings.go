// Package settings keeps the server's settings in DATA/settings.json (edited
// in the admin web UI). Environment variables only seed the first run.
package settings

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"github.com/Rodmodrtf/tailnet-proxy/server/internal/proxy"
)

// Settings are what the admin UI edits.
type Settings struct {
	Hostname   string   `json:"hostname"`
	PublicPort int      `json:"public_port"`
	TLS        string   `json:"tls"` // acme | files
	ACMEEmail  string   `json:"acme_email"`
	CertFile   string   `json:"cert_file"`
	KeyFile    string   `json:"key_file"`
	Allow      []string `json:"allow"` // extra CIDRs (the tailnet is always allowed)
	Suffix     string   `json:"suffix"`
	DNS        string   `json:"dns"`
	TrustIP    bool     `json:"trust_ip"`
	// NoAddressSignIn: never trust a browser's address; every proxy
	// connection must carry the login (extension 2.4+ "secure login")
	NoAddressSignIn bool     `json:"no_address_signin,omitempty"`
	Routes          []string `json:"routes"`
	// Via sends a routed domain out through a WireGuard tunnel (by name)
	// instead of this server's own internet.
	Via map[string]string `json:"via,omitempty"`
	// embedded Tailscale node (instead of the host's tailscaled)
	TSEmbedded   bool   `json:"ts_embedded"`
	TSHostname   string `json:"ts_hostname,omitempty"`
	TSAuthKey    string `json:"ts_auth_key,omitempty"`
	TSControlURL string `json:"ts_control_url,omitempty"`
	// userspace WireGuard tunnels
	Tunnels []Tunnel `json:"tunnels,omitempty"`
	// admin
	AdminHash string `json:"admin_hash,omitempty"`
	GuideDone bool   `json:"guide_done,omitempty"`
}

// Tunnel is one WireGuard tunnel (a wg-quick config).
type Tunnel struct {
	Name    string `json:"name"`
	Conf    string `json:"conf"`
	Enabled bool   `json:"enabled"`
}

// clone deep-copies the slices and maps.
func (s Settings) clone() Settings {
	c := s
	c.Allow = append([]string{}, s.Allow...)
	c.Routes = append([]string{}, s.Routes...)
	c.Tunnels = append([]Tunnel{}, s.Tunnels...)
	c.Via = map[string]string{}
	for k, v := range s.Via {
		c.Via[k] = v
	}
	return c
}

// Store loads and saves settings.
type Store struct {
	mu   sync.Mutex
	path string
	s    Settings
}

// Open loads DATA/settings.json, or starts from def (the environment).
func Open(dataDir string, def Settings) (*Store, error) {
	st := &Store{path: filepath.Join(dataDir, "settings.json"), s: def}
	b, err := os.ReadFile(st.path)
	if err == nil {
		if err := json.Unmarshal(b, &st.s); err != nil {
			return nil, fmt.Errorf("%s: %v", st.path, err)
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	return st, nil
}

// Get returns a copy.
func (st *Store) Get() Settings {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.s.clone()
}

// Update validates and saves a change.
func (st *Store) Update(fn func(*Settings) error) (Settings, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	c := st.s.clone()
	if err := fn(&c); err != nil {
		return st.s, err
	}
	if err := Validate(&c); err != nil {
		return st.s, err
	}
	b, _ := json.MarshalIndent(c, "", "  ")
	if err := os.MkdirAll(filepath.Dir(st.path), 0o700); err != nil {
		return st.s, err
	}
	tmp := st.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return st.s, err
	}
	if err := os.Rename(tmp, st.path); err != nil {
		return st.s, err
	}
	st.s = c
	return c, nil
}

var (
	tunRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,31}$`)
	nodeRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

var hostRe = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$`)

// Validate normalises and checks settings.
func Validate(s *Settings) error {
	s.Hostname = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s.Hostname), "."))
	if s.Hostname != "" && !hostRe.MatchString(s.Hostname) {
		return fmt.Errorf("the hostname should look like proxy.example.com")
	}
	if s.PublicPort == 0 {
		s.PublicPort = 443
	}
	if s.PublicPort < 1 || s.PublicPort > 65535 {
		return fmt.Errorf("the port must be 1-65535")
	}
	if s.TLS == "" {
		s.TLS = "acme"
	}
	if s.TLS != "acme" && s.TLS != "files" {
		return fmt.Errorf("certificate: acme or files")
	}
	if s.TLS == "files" && (s.CertFile == "" || s.KeyFile == "") {
		return fmt.Errorf("give the certificate and key file paths")
	}
	var allow []string
	for _, a := range s.Allow {
		if a = strings.TrimSpace(a); a == "" {
			continue
		}
		if !strings.Contains(a, "/") {
			if ip := net.ParseIP(a); ip != nil {
				if ip.To4() != nil {
					a += "/32"
				} else {
					a += "/128"
				}
			}
		}
		if _, _, err := net.ParseCIDR(a); err != nil {
			return fmt.Errorf("%q isn't a network (e.g. 192.168.1.0/24)", a)
		}
		allow = append(allow, a)
	}
	s.Allow = allow
	s.Suffix = strings.TrimPrefix(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s.Suffix)), "."), "*.")
	if s.DNS = strings.TrimSpace(s.DNS); s.DNS != "" {
		if _, _, err := net.SplitHostPort(s.DNS); err != nil {
			s.DNS = net.JoinHostPort(s.DNS, "53")
		}
	}
	seen := map[string]bool{}
	var routes []string
	for _, r := range s.Routes {
		r = proxy.NormDomain(r)
		if r == "" || seen[r] {
			continue
		}
		if !hostRe.MatchString(r) {
			return fmt.Errorf("%q isn't a domain name", r)
		}
		seen[r] = true
		routes = append(routes, r)
	}
	s.Routes = routes
	names := map[string]bool{}
	for i := range s.Tunnels {
		t := &s.Tunnels[i]
		t.Name = strings.TrimSpace(t.Name)
		if !tunRe.MatchString(t.Name) {
			return fmt.Errorf("tunnel name %q: letters, digits, space . _ - (up to 32)", t.Name)
		}
		if strings.EqualFold(t.Name, "this server") || names[strings.ToLower(t.Name)] {
			return fmt.Errorf("tunnel name %q is taken", t.Name)
		}
		names[strings.ToLower(t.Name)] = true
	}
	via := map[string]string{}
	for d, t := range s.Via {
		d = proxy.NormDomain(d)
		if t == "" || !seen[d] {
			continue // only for routed domains
		}
		if strings.HasPrefix(t, proxy.ExitPrefix) {
			name := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(t, proxy.ExitPrefix)))
			if !nodeRe.MatchString(name) {
				return fmt.Errorf("exit node %q isn't a machine name", name)
			}
			t = proxy.ExitPrefix + name
			for _, o := range via {
				if strings.HasPrefix(o, proxy.ExitPrefix) && o != t {
					return fmt.Errorf("the built-in Tailscale node uses one exit node at a time — pick the same one for every website")
				}
			}
			via[d] = t
			continue
		}
		found := false
		for _, tu := range s.Tunnels {
			if tu.Name == t {
				found = true
			}
		}
		if !found {
			return fmt.Errorf("no tunnel called %q", t)
		}
		via[d] = t
	}
	s.Via = via
	s.TSHostname = strings.ToLower(strings.TrimSpace(s.TSHostname))
	if s.TSHostname != "" && !nodeRe.MatchString(s.TSHostname) {
		return fmt.Errorf("the Tailscale machine name should be like tailnet-proxy (letters, digits, -)")
	}
	s.TSAuthKey = strings.TrimSpace(s.TSAuthKey)
	s.TSControlURL = strings.TrimSpace(s.TSControlURL)
	if s.TSControlURL != "" && !strings.HasPrefix(s.TSControlURL, "https://") && !strings.HasPrefix(s.TSControlURL, "http://") {
		return fmt.Errorf("the control server should be a URL (e.g. https://headscale.example.com)")
	}
	return nil
}

// Apply turns settings into the proxy's configuration.
func Apply(s Settings, base proxy.Config) proxy.Config {
	c := base
	c.Hostname, c.PublicPort, c.Suffix, c.DNS, c.TrustIP, c.Routes = s.Hostname, s.PublicPort, s.Suffix, s.DNS, s.TrustIP, s.Routes
	c.Via = s.Via
	c.NoAddressSignIn = s.NoAddressSignIn
	c.Tunnels = nil
	for _, t := range s.Tunnels {
		if t.Enabled {
			c.Tunnels = append(c.Tunnels, t.Name)
		}
	}
	c.Allow = proxy.DefaultAllow()
	for _, a := range s.Allow {
		if _, n, err := net.ParseCIDR(a); err == nil {
			c.Allow = append(c.Allow, n)
		}
	}
	return c
}

// ExitNode is the exit node routed websites use ("" = none).
func (s Settings) ExitNode() string {
	for _, v := range s.Via {
		if strings.HasPrefix(v, proxy.ExitPrefix) {
			return strings.TrimPrefix(v, proxy.ExitPrefix)
		}
	}
	return ""
}

package proxy

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strings"
)

var domainRe = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$`)

// Personal routes: a login (one browser) can route extra websites for itself
// from the extension's popup ("Route this site"), through this server's
// internet, one of its tunnels or the active exit node. Other logins don't
// see them. They live in users.json next to the login.

const maxSites = 200

// Path is one way out a routed website can take.
type Path struct {
	ID    string `json:"id"`    // "" = this server, a tunnel name, or exit:<node>
	Label string `json:"label"` // for people
}

// Paths lists the ways out a personal route may use.
func (s *Server) Paths() []Path {
	c := s.c()
	out := []Path{{ID: "", Label: "this server"}}
	for _, t := range c.Tunnels {
		out = append(out, Path{ID: t, Label: "tunnel " + t})
	}
	if x := s.exitNode(); x != "" {
		out = append(out, Path{ID: ExitPrefix + x, Label: "exit node " + x})
	}
	return out
}

// exitNode is the exit node the server routes use (one at a time).
func (s *Server) exitNode() string {
	for _, v := range s.c().Via {
		if strings.HasPrefix(v, ExitPrefix) {
			return strings.TrimPrefix(v, ExitPrefix)
		}
	}
	return ""
}

func (s *Server) pathLabel(via string) string {
	switch {
	case via == "":
		return "this server"
	case strings.HasPrefix(via, ExitPrefix):
		return strings.TrimPrefix(via, ExitPrefix) + " (exit node)"
	}
	return via
}

// routeOf says whether host is a routed website for u and how it leaves:
// the server's routes first, then u's own.
func (s *Server) routeOf(host string, u User) (dom, via string, ok bool) {
	if !u.Routes {
		return "", "", false
	}
	if d, ok := routeFor(host, s.Routes()); ok {
		return d, s.ViaName(d), true
	}
	if len(u.Sites) > 0 {
		keys := make([]string, 0, len(u.Sites))
		for d := range u.Sites {
			keys = append(keys, d)
		}
		if d, ok := routeFor(host, keys); ok {
			return d, u.Sites[d], true
		}
	}
	return "", "", false
}

// SetUserSite adds or changes one of a login's own routed websites.
func (s *Server) SetUserSite(name, domain, via string) (string, error) {
	d := NormDomain(domain)
	if !strings.Contains(d, ".") || !domainRe.MatchString(d) {
		return "", fmt.Errorf("%q isn't a website name", domain)
	}
	okVia := false
	for _, p := range s.Paths() {
		okVia = okVia || p.ID == via
	}
	if !okVia {
		return "", fmt.Errorf("%q isn't one of this server's ways out", via)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.Users()
	for i := range l {
		if l[i].Name != name {
			continue
		}
		if !l[i].Routes {
			return "", fmt.Errorf("this login may not use routed websites")
		}
		if l[i].Sites == nil {
			l[i].Sites = map[string]string{}
		}
		if _, ok := l[i].Sites[d]; !ok && len(l[i].Sites) >= maxSites {
			return "", fmt.Errorf("too many routed websites for one login (%d)", maxSites)
		}
		l[i].Sites[d] = via
		s.logLocked("site_added", "", name, d+" via "+s.pathLabel(via))
		return d, s.saveUsers(l)
	}
	return "", fmt.Errorf("no login called %q", name)
}

// RemoveUserSite removes one of a login's own routed websites.
func (s *Server) RemoveUserSite(name, domain string) error {
	d := NormDomain(domain)
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.Users()
	for i := range l {
		if l[i].Name == name {
			if _, ok := l[i].Sites[d]; !ok {
				return fmt.Errorf("%s isn't one of %s's websites", d, name)
			}
			delete(l[i].Sites, d)
			s.logLocked("site_removed", "", name, d)
			return s.saveUsers(l)
		}
	}
	return fmt.Errorf("no login called %q", name)
}

// sitesFor is a login's own websites, sorted, with their path labels.
func (s *Server) sitesFor(u User) map[string]string {
	out := map[string]string{}
	for d, v := range u.Sites {
		out[d] = s.pathLabel(v)
	}
	return out
}

// sitesEndpoint: POST {domain, via} adds or changes one of the caller's own
// routed websites, DELETE ?domain= removes it.
func (s *Server) sitesEndpoint(w http.ResponseWriter, r *http.Request, u User) {
	var err error
	d := ""
	if r.Method == http.MethodDelete {
		d = r.URL.Query().Get("domain")
		err = s.RemoveUserSite(u.Name, d)
	} else {
		var req struct{ Domain, Via string }
		if e := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); e != nil {
			err = fmt.Errorf("bad request")
		} else {
			d, err = s.SetUserSite(u.Name, req.Domain, req.Via)
		}
	}
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": err.Error()})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "domain": d})
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

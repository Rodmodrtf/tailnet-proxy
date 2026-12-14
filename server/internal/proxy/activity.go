package proxy

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"sort"
	"strings"
	"sync/atomic"
	"time"
)

// What the admin page's Activity view shows: open connections, remembered
// addresses, blocked addresses and a short log of notable events. All in
// memory; nothing here is written to disk.

// Conn is one open proxy connection.
type Conn struct {
	ID     uint64 `json:"id"`
	User   string `json:"user"`
	IP     string `json:"ip"`
	Target string `json:"target"`
	Via    string `json:"via"`
	Since  int64  `json:"since"`
	In     int64  `json:"in"`  // bytes from the destination so far
	Out    int64  `json:"out"` // bytes to the destination so far
	in     *atomic.Int64
	out    *atomic.Int64
}

// Event is one line of the activity log.
type Event struct {
	At     int64  `json:"at"`
	Kind   string `json:"kind"` // signin, signout, blocked, login_added, …
	IP     string `json:"ip,omitempty"`
	User   string `json:"user,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// SessionInfo is one remembered browser address.
type SessionInfo struct {
	IP    string `json:"ip"`
	User  string `json:"user"`
	Until int64  `json:"until"`
}

// BlockInfo is one address blocked for wrong logins.
type BlockInfo struct {
	IP    string `json:"ip"`
	Until int64  `json:"until"`
}

const maxEvents = 200

// Log adds an event to the activity log.
func (s *Server) Log(kind, ip, user, detail string) {
	s.mu.Lock()
	s.logLocked(kind, ip, user, detail)
	s.mu.Unlock()
}

func (s *Server) logLocked(kind, ip, user, detail string) {
	s.events = append(s.events, Event{At: time.Now().Unix(), Kind: kind, IP: ip, User: user, Detail: detail})
	if len(s.events) > maxEvents {
		s.events = append([]Event(nil), s.events[len(s.events)-maxEvents:]...)
	}
}

// viaLabel says how a destination leaves the server (for the Activity view).
func (s *Server) viaLabel(hostport string, u User) string {
	h := hostport
	if x, _, err := net.SplitHostPort(hostport); err == nil {
		h = x
	}
	h = strings.ToLower(strings.TrimSuffix(h, "."))
	if dom, ok := routeFor(h, s.Routes()); ok && u.Routes {
		if v := s.ViaName(dom); strings.HasPrefix(v, ExitPrefix) {
			return "exit node " + strings.TrimPrefix(v, ExitPrefix)
		} else if v != "" {
			return "tunnel " + v
		}
		return "this server"
	}
	return "tailnet"
}

func (s *Server) openConn(u User, ip, target string) *Conn {
	c := &Conn{User: u.Name, IP: ip, Target: target, Via: s.viaLabel(target, u), Since: time.Now().Unix(), in: new(atomic.Int64), out: new(atomic.Int64)}
	s.mu.Lock()
	s.connID++
	c.ID = s.connID
	s.conns[c.ID] = c
	s.mu.Unlock()
	return c
}

func (s *Server) closeConn(c *Conn) {
	s.mu.Lock()
	delete(s.conns, c.ID)
	s.mu.Unlock()
}

// Activity is the Activity view's data.
type Activity struct {
	Conns    []Conn        `json:"conns"`
	Sessions []SessionInfo `json:"sessions"`
	Blocked  []BlockInfo   `json:"blocked"`
	Events   []Event       `json:"events"`
}

// Activity returns a snapshot, newest first.
func (s *Server) Activity() Activity {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	a := Activity{Conns: []Conn{}, Sessions: []SessionInfo{}, Blocked: []BlockInfo{}, Events: []Event{}}
	for _, c := range s.conns {
		x := *c
		x.In, x.Out = c.in.Load(), c.out.Load()
		a.Conns = append(a.Conns, x)
	}
	sort.Slice(a.Conns, func(i, j int) bool { return a.Conns[i].ID > a.Conns[j].ID })
	for ip, ss := range s.sessions {
		if now.Before(ss.until) {
			a.Sessions = append(a.Sessions, SessionInfo{IP: ip, User: ss.user, Until: ss.until.Unix()})
		}
	}
	sort.Slice(a.Sessions, func(i, j int) bool { return a.Sessions[i].IP < a.Sessions[j].IP })
	for ip, ts := range s.fails {
		if len(ts) >= failLimit {
			a.Blocked = append(a.Blocked, BlockInfo{IP: ip, Until: ts[len(ts)-failLimit].Add(failWindow).Unix()})
		}
	}
	sort.Slice(a.Blocked, func(i, j int) bool { return a.Blocked[i].IP < a.Blocked[j].IP })
	for i := len(s.events) - 1; i >= 0; i-- {
		a.Events = append(a.Events, s.events[i])
	}
	return a
}

// EndSession forgets a remembered address (that browser must sign in again).
func (s *Server) EndSession(ip string) {
	s.mu.Lock()
	if ss, ok := s.sessions[ip]; ok {
		delete(s.sessions, ip)
		s.logLocked("session_ended", ip, ss.user, "by the admin")
	}
	s.mu.Unlock()
}

// UnblockIP lifts the block on one address.
func (s *Server) UnblockIP(ip string) {
	s.mu.Lock()
	delete(s.fails, ip)
	s.mu.Unlock()
}

// sweep drops old failures and expired sessions now and then, so neither
// map grows with addresses that never come back.
func (s *Server) sweep(ctx context.Context) {
	t := time.NewTicker(5 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		now := time.Now()
		s.mu.Lock()
		for ip, ts := range s.fails {
			if len(ts) == 0 || now.Sub(ts[len(ts)-1]) > failWindow {
				delete(s.fails, ip)
			}
		}
		for ip, ss := range s.sessions {
			if now.After(ss.until) {
				delete(s.sessions, ip)
			}
		}
		s.mu.Unlock()
	}
}

// ReissueUser gives a login a new token (the old setup code stops working at
// once) and returns it.
func (s *Server) ReissueUser(name string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.Users()
	for i := range l {
		if l[i].Name == name {
			tok, hash, err := newToken()
			if err != nil {
				return "", err
			}
			l[i].Hash = hash
			for ip, ss := range s.sessions {
				if ss.user == name {
					delete(s.sessions, ip)
				}
			}
			s.logLocked("login_reissued", "", name, "")
			return tok, s.saveUsers(l)
		}
	}
	return "", fmt.Errorf("no login called %q", name)
}

// RenameUser renames a login (its token stays the same).
func (s *Server) RenameUser(old, name string) error {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 40 {
		return fmt.Errorf("give the login a short name")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.Users()
	idx := -1
	for i, u := range l {
		if u.Name == old {
			idx = i
		} else if strings.EqualFold(u.Name, name) {
			return fmt.Errorf("%q already exists", name)
		}
	}
	if idx < 0 {
		return fmt.Errorf("no login called %q", old)
	}
	l[idx].Name = name
	for ip, ss := range s.sessions {
		if ss.user == old {
			s.sessions[ip] = session{name, ss.until}
		}
	}
	s.logLocked("login_renamed", "", name, "was "+old)
	return s.saveUsers(l)
}

func newToken() (tok, hash string, err error) {
	b := make([]byte, 20)
	if _, err = rand.Read(b); err != nil {
		return "", "", err
	}
	tok = "tp_" + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b))
	h := sha256.Sum256([]byte(tok))
	return tok, hex.EncodeToString(h[:]), nil
}

// counter counts bytes written through it.
type counter struct {
	w io.Writer
	n *atomic.Int64
}

func (c counter) Write(b []byte) (int, error) {
	n, err := c.w.Write(b)
	c.n.Add(int64(n))
	return n, err
}

// Devices lists the tailnet's devices (for the admin page).
func (s *Server) Devices(ctx context.Context) []Device { return s.devices(ctx) }

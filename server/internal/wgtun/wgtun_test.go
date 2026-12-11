package wgtun

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

func keypair(t *testing.T) (priv, pub []byte) {
	priv = make([]byte, 32)
	_, _ = rand.Read(priv)
	priv[0] &= 248
	priv[31] = (priv[31] & 127) | 64
	pub, err := curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	return
}

func TestParse(t *testing.T) {
	_, pub := keypair(t)
	c, err := Parse(fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = 10.2.0.2/32, fd00::2/128  # comment
DNS = 10.2.0.1
[Peer]
PublicKey = %s
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 198.51.100.7:51820
`, base64.StdEncoding.EncodeToString(pub), base64.StdEncoding.EncodeToString(pub)))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Addresses) != 2 || c.DNS[0].String() != "10.2.0.1" || c.Peers[0].AllowedIPs[1] != "::/0" || c.MTU != 1420 {
		t.Fatalf("parsed %+v", c)
	}
	if _, err := Parse("[Interface]\nAddress = 10.0.0.1/32\n"); err == nil {
		t.Fatal("missing key accepted")
	}
}

// TestTunnel runs a WireGuard "VPN server" (userspace, with a web server
// inside it) and checks that a Manager tunnel reaches it.
func TestTunnel(t *testing.T) {
	sPriv, sPub := keypair(t)
	cPriv, cPub := keypair(t)

	// server side
	stun, snet, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.9.0.1")}, nil, 1420)
	if err != nil {
		t.Fatal(err)
	}
	sdev := device.NewDevice(stun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	defer sdev.Close()
	udp, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	port := udp.LocalAddr().(*net.UDPAddr).Port
	udp.Close()
	if err := sdev.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=%d\npublic_key=%s\nallowed_ip=10.9.0.2/32\n",
		hex.EncodeToString(sPriv), port, hex.EncodeToString(cPub))); err != nil {
		t.Fatal(err)
	}
	if err := sdev.Up(); err != nil {
		t.Fatal(err)
	}
	ln, err := snet.ListenTCP(&net.TCPAddr{Port: 80})
	if err != nil {
		t.Fatal(err)
	}
	go http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "hello from the tunnel") }))

	// client side, as the proxy runs it
	m := NewManager()
	conf := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.9.0.2/32\nDNS = 10.9.0.1\n\n[Peer]\nPublicKey = %s\nEndpoint = 127.0.0.1:%d\nAllowedIPs = 10.9.0.0/24\n",
		base64.StdEncoding.EncodeToString(cPriv), base64.StdEncoding.EncodeToString(sPub), port)
	m.Sync(map[string]string{"vpn": conf})
	tun, ok := m.Get("vpn")
	if !ok {
		t.Fatalf("tunnel didn't start: %+v", m.Stats())
	}
	hc := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DialContext: tun.Dial}}
	resp, err := hc.Get("http://10.9.0.1/")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "hello from the tunnel" {
		t.Fatalf("got %q", b)
	}
	st := m.Stats()
	if len(st) != 1 || !st[0].Up || st[0].LastHandshake == 0 || st[0].Rx == 0 {
		t.Fatalf("stats %+v", st)
	}
	// a broken config is reported, and Sync with nothing stops everything
	m.Sync(map[string]string{"bad": "[Interface]\n"})
	if st := m.Stats(); len(st) != 1 || st[0].Error == "" || !strings.Contains(st[0].Error, "PrivateKey") {
		t.Fatalf("stats %+v", st)
	}
	m.Sync(nil)
	if len(m.Stats()) != 0 {
		t.Fatal("not stopped")
	}
}

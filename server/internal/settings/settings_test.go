package settings

import "testing"

func TestValidate(t *testing.T) {
	s := Settings{Hostname: " Proxy.Example.COM. ", Allow: []string{"192.168.1.0/24", "10.0.0.5", ""}, Routes: []string{"https://www.bbc.co.uk/iplayer", "*.itv.com", "itv.com", "BBC.co.uk"}, DNS: "100.100.100.100"}
	if err := Validate(&s); err != nil {
		t.Fatal(err)
	}
	if s.Hostname != "proxy.example.com" || s.PublicPort != 443 || s.TLS != "acme" || s.DNS != "100.100.100.100:53" {
		t.Fatalf("%+v", s)
	}
	if len(s.Allow) != 2 || s.Allow[1] != "10.0.0.5/32" {
		t.Fatalf("allow %v", s.Allow)
	}
	if len(s.Routes) != 2 || s.Routes[0] != "bbc.co.uk" || s.Routes[1] != "itv.com" {
		t.Fatalf("routes %v", s.Routes)
	}
	for _, bad := range []Settings{{Hostname: "not a host"}, {PublicPort: 70000}, {Allow: []string{"nope"}}, {TLS: "files"}} {
		b := bad
		if Validate(&b) == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

package main

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/miekg/dns"
)

type capture struct {
	dns.ResponseWriter
	remote net.Addr
	answer *dns.Msg
}

func (w *capture) RemoteAddr() net.Addr      { return w.remote }
func (w *capture) WriteMsg(m *dns.Msg) error { w.answer = m; return nil }

func TestHomeNetwork(t *testing.T) {
	dir := t.TempDir()
	h := &homeServer{Dir: dir, Clients: netip.MustParsePrefix("192.168.1.0/24")}
	g := &gateway{home: h, upstream: "127.0.0.1:0"}
	g.current.Store(&snapshot{})
	t.Setenv("DATABASE_URL", "invalid")
	c := mountConsole(http.NewServeMux(), g)
	apply := func(x change) string {
		x.Revision = c.state.Revision
		token, e := c.apply(context.Background(), x)
		if e != nil {
			t.Fatal(e)
		}
		return token
	}
	apply(change{Action: "policy", Profile: "custom", Policy: profile{Block: []string{"school.test"}}})
	apply(change{Action: "lan", Profile: "custom", ID: "192.168.1.42"})
	token := apply(change{Action: "add", Profile: "family", Name: "Browser"})
	c = mountConsole(http.NewServeMux(), g)
	if len(c.state.Devices) != 1 || c.state.LAN != "family" {
		t.Fatal("lost settings")
	}
	for _, v := range c.state.Devices {
		if v.Hash != digest(token) {
			t.Fatal("lost token")
		}
	}
	fi, err := os.Stat(filepath.Join(dir, "settings.json"))
	if err != nil || fi.Mode().Perm() != 0600 {
		t.Fatal("permissions")
	}
	query := func(ip string) int {
		w := &capture{remote: &net.UDPAddr{IP: net.ParseIP(ip), Port: 1234}}
		h.serveDNS(c, w, new(dns.Msg).SetQuestion("school.test.", dns.TypeA))
		if w.answer == nil {
			return -1
		}
		return w.answer.Rcode
	}
	if query("192.168.1.42") != dns.RcodeNameError || query("192.168.1.41") != dns.RcodeServerFailure || query("192.168.2.42") != -1 {
		t.Fatal("client isolation")
	}
	apply(change{Action: "unmap", Profile: "custom", ID: "192.168.1.42"})
	if query("192.168.1.42") != dns.RcodeServerFailure {
		t.Fatal("stale override")
	}
	apply(change{Action: "lan", Profile: "custom"})
	if query("192.168.1.41") != dns.RcodeNameError {
		t.Fatal("default")
	}
	if _, e := c.apply(context.Background(), change{Revision: c.state.Revision, Action: "lan", Profile: "custom", ID: "8.8.8.8"}); e == nil {
		t.Fatal("accepted external client")
	}
}
func TestHomeConfig(t *testing.T) {
	if trustedRange(netip.MustParsePrefix("10.0.0.0/7")) || !trustedRange(netip.MustParsePrefix("fd00::/64")) {
		t.Fatal("network boundary")
	}
	for _, v := range []string{"http://invalid", "8.8.8.8:53", "127.0.0.1:53"} {
		if validResolver(v, "127.0.0.1:53") {
			t.Fatal(v)
		}
	}
	dir := t.TempDir()
	if _, e := localCert(dir, "localhost"); e != nil {
		t.Fatal(e)
	}
	if _, e := localCert(dir, "other.test"); e == nil {
		t.Fatal("certificate hostname mismatch")
	}
}

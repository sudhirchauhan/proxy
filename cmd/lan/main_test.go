package main

import (
	"crypto/tls"
	"github.com/miekg/dns"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func TestBridge(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/child/dns-query" {
			t.Error("wrong profile or method")
			w.WriteHeader(403)
			return
		}
		b, _ := io.ReadAll(r.Body)
		q := new(dns.Msg)
		if q.Unpack(b) != nil || q.Id != 0 || len(q.Extra) > 0 {
			t.Error("unexpected metadata")
			return
		}
		a := new(dns.Msg).SetReply(q)
		switch q.Question[0].Name {
		case "blocked.test.":
			a.Rcode = dns.RcodeNameError
		case "revoked.test.":
			w.WriteHeader(403)
			return
		case "redirect.test.":
			http.Redirect(w, r, "https://example.com", 307)
			return
		default:
			for i := 0; i < 45; i++ {
				rr, _ := dns.NewRR("large.test. 10 IN A 192.0.2.1")
				a.Answer = append(a.Answer, rr)
			}
		}
		data, _ := a.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(data)
	}))
	defer upstream.Close()
	cfg := config{Listen: netip.MustParseAddrPort("127.0.0.1:5354"), Routes: []route{
		{netip.MustParsePrefix("127.0.0.0/8"), "https://example.com/parent/dns-query"},
		{netip.MustParsePrefix("127.0.0.1/32"), upstream.URL + "/child/dns-query"}}}
	if e := cfg.validate(); e != nil {
		t.Fatal(e)
	}
	r := newRelay(cfg)
	r.client.Transport = upstream.Client().Transport
	for _, ip := range []string{"192.168.1.2", "203.0.113.1"} {
		if r.cfg.match(netip.MustParseAddr(ip)) != "" {
			t.Fatal("untrusted client")
		}
	}
	cfg.Listen = netip.MustParseAddrPort("0.0.0.0:53")
	if cfg.validate() == nil {
		t.Fatal("wildcard accepted")
	}
	for _, network := range []string{"udp", "tcp", "tcp-tls"} {
		t.Run(network, func(t *testing.T) {
			s := &dns.Server{Handler: r}
			var addr string
			var e error
			client := dns.Client{Net: network, Timeout: 2 * time.Second}
			if network == "udp" {
				s.PacketConn, e = net.ListenPacket("udp", "127.0.0.1:0")
				if e != nil {
					t.Fatal(e)
				}
				addr = s.PacketConn.LocalAddr().String()
			} else {
				s.Listener, e = net.Listen("tcp", "127.0.0.1:0")
				if e != nil {
					t.Fatal(e)
				}
				if network == "tcp-tls" {
					s.Listener = tls.NewListener(s.Listener, upstream.TLS)
					client.TLSConfig = &tls.Config{RootCAs: upstream.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs, ServerName: "127.0.0.1"}
				}
				addr = s.Listener.Addr().String()
			}
			go s.ActivateAndServe()
			defer s.Shutdown()
			for domain, code := range map[string]int{"large": 0, "blocked": 3, "revoked": 5, "redirect": 2} {
				q := new(dns.Msg).SetQuestion(domain+".test.", dns.TypeA)
				a, _, e := client.Exchange(q, addr)
				if e != nil {
					t.Fatal(e)
				}
				if a.Rcode != code || a.Id != q.Id || a.Truncated != (network == "udp" && domain == "large") {
					t.Fatalf("%s: %v", domain, a)
				}
			}
		})
	}
}

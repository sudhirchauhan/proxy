// Command lan bridges trusted LAN DNS clients to a managed HomeShield DoH URL.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

type route struct {
	Clients  netip.Prefix `json:"clients"`
	Endpoint string       `json:"endpoint"`
}
type config struct {
	Listen    netip.AddrPort `json:"listen"`
	Routes    []route        `json:"routes"`
	TLSCert   string         `json:"tls_cert,omitempty"`
	TLSKey    string         `json:"tls_key,omitempty"`
	TLSPort   uint16         `json:"tls_port,omitempty"`
	Bootstrap string         `json:"bootstrap,omitempty"`
}

func local(ip netip.Addr) bool { return ip.IsLoopback() || ip.IsPrivate() }
func (c config) validate() error {
	if !local(c.Listen.Addr()) || c.Listen.Port() == 0 || len(c.Routes) == 0 {
		return errors.New("specify a private or loopback address, port and at least one route")
	}
	if c.TLSPort != 0 && (c.TLSCert == "" || c.TLSKey == "" || c.TLSPort == c.Listen.Port()) {
		return errors.New("DoT requires a separate port, certificate and key")
	}
	if c.Bootstrap != "" {
		if _, err := netip.ParseAddr(c.Bootstrap); err != nil {
			return errors.New("bootstrap must be an IP address")
		}
	}
	seen := map[netip.Prefix]bool{}
	for _, r := range c.Routes {
		p := r.Clients
		if !p.IsValid() || !privatePrefix(p) || p != p.Masked() || !local(p.Addr()) || seen[p] || p.Addr().BitLen() != c.Listen.Addr().BitLen() {
			return errors.New("invalid or duplicate client network")
		}
		seen[p] = true
		u, e := url.Parse(r.Endpoint)
		if e != nil || u.Scheme != "https" || u.User != nil || u.Hostname() == "" || u.RawQuery != "" || u.Fragment != "" || !strings.HasSuffix(u.Path, "/dns-query") {
			return errors.New("expected a private HTTPS DNS endpoint")
		}
	}
	return nil
}
func (c config) match(ip netip.Addr) string {
	if !local(ip) {
		return ""
	}
	best := -1
	endpoint := ""
	for _, r := range c.Routes {
		if r.Clients.Contains(ip) && r.Clients.Bits() > best {
			best = r.Clients.Bits()
			endpoint = r.Endpoint
		}
	}
	return endpoint
}

type relay struct {
	cfg    config
	client http.Client
	slots  chan struct{}
	mu     sync.Mutex
	second int64
	used   int
}

func newRelay(c config) *relay {
	tr := &http.Transport{Proxy: http.ProxyFromEnvironment, ForceAttemptHTTP2: true, MaxIdleConnsPerHost: 16, IdleConnTimeout: 60 * time.Second}
	if c.Bootstrap != "" {
		// Avoid a DNS dependency cycle when this host is also the LAN resolver.
		resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort(c.Bootstrap, "53"))
		}}
		tr.DialContext = (&net.Dialer{Resolver: resolver}).DialContext
	}
	return &relay{cfg: c, slots: make(chan struct{}, 32), client: http.Client{Transport: tr, Timeout: 6 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}
func (r *relay) allow() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if now := time.Now().Unix(); r.second != now {
		r.used = 0
		r.second = now
	}
	r.used++
	return r.used <= 200
}
func (r *relay) resolve(ip netip.Addr, q *dns.Msg) *dns.Msg {
	fail := func(code int) *dns.Msg { return new(dns.Msg).SetRcode(q, code) }
	endpoint := r.cfg.match(ip)
	if endpoint == "" || q.Response || len(q.Question) != 1 || q.Opcode != dns.OpcodeQuery {
		return fail(dns.RcodeRefused)
	}
	question := q.Question[0]
	if question.Qclass != dns.ClassINET || question.Qtype == dns.TypeAXFR || question.Qtype == dns.TypeIXFR || question.Qtype == dns.TypeANY {
		return fail(dns.RcodeRefused)
	}
	if !r.allow() {
		return fail(dns.RcodeServerFailure)
	}
	select {
	case r.slots <- struct{}{}:
		defer func() { <-r.slots }()
	default:
		return fail(dns.RcodeServerFailure)
	}
	clean := new(dns.Msg).SetQuestion(question.Name, question.Qtype)
	clean.Id = 0
	if opt := q.IsEdns0(); opt != nil {
		clean.SetEdns0(1232, opt.Do())
	}
	data, e := clean.Pack()
	if e != nil {
		return fail(dns.RcodeFormatError)
	}
	res, e := r.client.Post(endpoint, "application/dns-message", bytes.NewReader(data))
	if e != nil {
		return fail(dns.RcodeServerFailure)
	}
	defer res.Body.Close()
	if res.StatusCode == 403 || res.StatusCode == 401 {
		return fail(dns.RcodeRefused)
	}
	if res.StatusCode != 200 || res.Header.Get("Content-Type") != "application/dns-message" {
		return fail(dns.RcodeServerFailure)
	}
	wire, e := io.ReadAll(io.LimitReader(res.Body, 65536))
	var a dns.Msg
	if e != nil || len(wire) > 65535 || a.Unpack(wire) != nil || !a.Response || a.Id != 0 || a.Opcode != dns.OpcodeQuery || len(a.Question) != 1 || a.Question[0] != question {
		return fail(dns.RcodeServerFailure)
	}
	a.Id = q.Id
	a.RecursionAvailable = true
	return &a
}
func (r *relay) ServeDNS(w dns.ResponseWriter, q *dns.Msg) {
	addr, e := netip.ParseAddrPort(w.RemoteAddr().String())
	if e != nil {
		return
	}
	a := r.resolve(addr.Addr().Unmap(), q)
	if _, ok := w.RemoteAddr().(*net.UDPAddr); ok {
		size := 512
		if opt := q.IsEdns0(); opt != nil {
			size = min(1232, max(512, int(opt.UDPSize())))
		}
		a.Truncate(size)
	}
	_ = w.WriteMsg(a)
}
func main() {
	path := flag.String("config", "homeshield.lan.json", "owner-only JSON configuration")
	flag.Parse()
	f, e := os.Open(*path)
	if e != nil {
		log.Fatal("cannot open configuration")
	}
	info, e := f.Stat()
	if e != nil || info.Mode().Perm()&0077 != 0 {
		log.Fatal("protect configuration with chmod 600")
	}
	var cfg config
	d := json.NewDecoder(f)
	d.DisallowUnknownFields()
	if d.Decode(&cfg) != nil || d.Decode(new(any)) != io.EOF {
		log.Fatal("invalid configuration")
	}
	f.Close()
	if e = cfg.validate(); e != nil {
		log.Fatal(e)
	}
	r := newRelay(cfg)
	servers := []*dns.Server{{Addr: cfg.Listen.String(), Net: "udp", UDPSize: 4096, Handler: r}, {Addr: cfg.Listen.String(), Net: "tcp", Handler: r}}
	if cfg.TLSPort != 0 {
		cert, e := tls.LoadX509KeyPair(cfg.TLSCert, cfg.TLSKey)
		if e != nil {
			log.Fatal("cannot load TLS pair")
		}
		servers = append(servers, &dns.Server{Net: "tcp-tls", Addr: netip.AddrPortFrom(cfg.Listen.Addr(), cfg.TLSPort).String(), TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, Handler: r})
	}
	for _, s := range servers {
		go func() { fmt.Println(s.Net, s.Addr); log.Fatal(s.ListenAndServe()) }()
	}
	select {}
}

// Require the entire prefix to be within one private or loopback block.
func privatePrefix(p netip.Prefix) bool {
	for _, block := range []string{"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "::1/128", "fc00::/7"} {
		network := netip.MustParsePrefix(block)
		if network.Contains(p.Addr()) && p.Bits() >= network.Bits() {
			return true
		}
	}
	return false
}

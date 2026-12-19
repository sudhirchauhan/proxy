package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

type homeServer struct {
	Dir                       string `json:"-"`
	Address                   string
	Clients                   netip.Prefix
	DNS, DoT, HTTPS, Admin    string
	Host                      string
	Queries, Blocks, Failures atomic.Uint64 `json:"-"`
}

func option(name, fallback string) string {
	if v := os.Getenv("HS_" + name); v != "" {
		return v
	}
	return fallback
}
func writeFile(path string, data []byte) error {
	f, e := os.CreateTemp(filepath.Dir(path), ".pending-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	_, e = f.Write(data)
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e != nil {
		return e
	}
	if ce != nil {
		return ce
	}
	return os.Rename(f.Name(), path)
}
func localCert(dir, host string) (tls.Certificate, error) {
	crt, key := filepath.Join(dir, "server.crt"), filepath.Join(dir, "server.key")
	if _, err := os.Stat(crt); os.IsNotExist(err) {
		if _, err = os.Stat(key); !os.IsNotExist(err) {
			return tls.Certificate{}, errors.New("missing server.crt alongside existing key")
		}
		priv, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil {
			return tls.Certificate{}, e
		}
		now := time.Now()
		cert := &x509.Certificate{SerialNumber: big.NewInt(now.UnixNano()), Subject: pkix.Name{CommonName: host}, NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(1, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		if ip := net.ParseIP(host); ip != nil {
			cert.IPAddresses = []net.IP{ip}
		} else {
			cert.DNSNames = []string{host}
		}
		der, e := x509.CreateCertificate(rand.Reader, cert, cert, &priv.PublicKey, priv)
		if e != nil {
			return tls.Certificate{}, e
		}
		raw, e := x509.MarshalECPrivateKey(priv)
		if e != nil {
			return tls.Certificate{}, e
		}
		if e = writeFile(key, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: raw})); e != nil {
			return tls.Certificate{}, e
		}
		if e = writeFile(crt, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})); e != nil {
			return tls.Certificate{}, e
		}
	}
	pair, e := tls.LoadX509KeyPair(crt, key)
	if e != nil {
		return pair, e
	}
	cert, e := x509.ParseCertificate(pair.Certificate[0])
	if e != nil {
		return pair, e
	}
	if time.Now().After(cert.NotAfter) || time.Now().Before(cert.NotBefore) {
		return pair, errors.New("TLS certificate outside validity period")
	}
	return pair, cert.VerifyHostname(host)
}
func (h *homeServer) permits(remote string) bool {
	a, e := netip.ParseAddrPort(remote)
	ip := a.Addr().Unmap()
	return e == nil && (ip.IsPrivate() || ip.IsLoopback()) && h.Clients.Contains(ip)
}
func (h *homeServer) serveDNS(c *console, w dns.ResponseWriter, q *dns.Msg) {
	if !h.permits(w.RemoteAddr().String()) {
		return
	}
	select {
	case c.slots <- struct{}{}:
		defer func() { <-c.slots }()
	default:
		return
	}
	if len(q.Question) != 1 || q.Response {
		return
	}
	h.Queries.Add(1)
	c.mu.RLock()
	name := c.state.LAN
	addr, _ := netip.ParseAddrPort(w.RemoteAddr().String())
	if specific := c.state.Assignments[addr.Addr().Unmap().String()]; specific != "" {
		name = specific
	}
	p, ok := c.state.Profiles[name]
	c.mu.RUnlock()
	var a *dns.Msg
	if !ok || !ready(q.Question[0].Name) {
		a = new(dns.Msg).SetRcode(q, dns.RcodeServerFailure)
	} else {
		s := c.g.current.Load()
		if s.blocked(p, q.Question[0].Name, time.Now()) {
			h.Blocks.Add(1)
		}
		a = c.g.resolve(s, p, q)
	}
	if a.Rcode == dns.RcodeServerFailure {
		h.Failures.Add(1)
	}
	a.RecursionAvailable = true
	if _, ok := w.RemoteAddr().(*net.UDPAddr); ok {
		size := 512
		if opt := q.IsEdns0(); opt != nil {
			size = min(1232, max(512, int(opt.UDPSize())))
		}
		a.Truncate(size)
	}
	_ = w.WriteMsg(a)
}

func trustedRange(network netip.Prefix) bool {
	for _, cidr := range []string{"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "::1/128", "fc00::/7"} {
		p := netip.MustParsePrefix(cidr)
		if p.Contains(network.Addr()) && network.Bits() >= p.Bits() {
			return true
		}
	}
	return false
}
func startHome(dir string) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	info, e := os.Stat(dir)
	if e != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return errors.New("use a private data directory (chmod 700)")
	}
	h := &homeServer{Dir: dir, Address: option("BIND", "127.0.0.1")}
	ip, e := netip.ParseAddr(h.Address)
	if e != nil || !(ip.IsLoopback() || ip.IsPrivate()) {
		return errors.New("HS_BIND must be a private or loopback IP")
	}
	h.Clients, e = netip.ParsePrefix(option("CLIENTS", ip.String()+fmt.Sprintf("/%d", ip.BitLen())))
	if e != nil || h.Clients != h.Clients.Masked() || !h.Clients.Contains(ip) || !trustedRange(h.Clients) {
		return errors.New("HS_CLIENTS must be a network containing HS_BIND")
	}
	h.Host = option("HOST", h.Address)
	if net.ParseIP(h.Host) == nil && !valid([]string{h.Host}) {
		return errors.New("invalid HS_HOST")
	}
	h.DNS = net.JoinHostPort(h.Address, option("DNS_PORT", "5354"))
	h.DoT = net.JoinHostPort(h.Address, option("DOT_PORT", "8853"))
	h.HTTPS = net.JoinHostPort(h.Host, option("DOH_PORT", "8443"))
	h.Admin = net.JoinHostPort("127.0.0.1", option("ADMIN_PORT", "8181"))
	listener, e := net.Listen("tcp", h.Admin)
	if e != nil {
		return e
	}
	defer listener.Close()
	pair, e := localCert(dir, h.Host)
	if e != nil {
		return e
	}
	keyFile := filepath.Join(dir, "admin.key")
	key, e := os.ReadFile(keyFile)
	if os.IsNotExist(e) {
		key = []byte(randomID(32))
		e = writeFile(keyFile, key)
	}
	if e != nil || len(bytes.TrimSpace(key)) < 32 {
		return errors.New("invalid admin.key")
	}
	primary, backup := os.Getenv("HS_UPSTREAM"), os.Getenv("HS_BACKUP")
	if primary == "" {
		primary = "https://cloudflare-dns.com/dns-query"
		if backup == "" {
			backup = "https://dns.google/dns-query"
		}
	}
	for _, resolver := range []string{primary, backup} {
		if resolver != "" && !validResolver(resolver, h.DNS) {
			return errors.New("use an HTTPS upstream or a different private TCP address and port")
		}
	}
	g := &gateway{home: h, upstream: primary, standby: backup}
	g.current.Store(&snapshot{devices: map[string]profile{"parent": {}, "child": {Categories: []string{"ads", "tracker", "adult", "gambling"}, Quiet: &schedule{"social", "21:00", "07:00"}}}})
	admin := http.NewServeMux()
	c := mountConsole(admin, g)
	c.key = strings.TrimSpace(string(key))
	admin.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/console", 302) })
	admin.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		if !ready("example.com.") {
			w.WriteHeader(503)
			return
		}
		w.Write([]byte("ok"))
	})
	admin.HandleFunc("GET /server.crt", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-pem-file")
		http.ServeFile(w, r, filepath.Join(dir, "server.crt"))
	})
	certConfig := &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}
	api := http.NewServeMux()
	api.HandleFunc("/d/{token}/dns-query", func(w http.ResponseWriter, r *http.Request) {
		if !h.permits(r.RemoteAddr) {
			w.WriteHeader(403)
			return
		}
		c.doh(w, r)
	})
	secure := &http.Server{Addr: net.JoinHostPort(h.Address, option("DOH_PORT", "8443")), TLSConfig: certConfig, Handler: api, ReadTimeout: 8 * time.Second, WriteTimeout: 12 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16384}
	go func() { log.Fatal(secure.ListenAndServeTLS("", "")) }()
	for _, network := range []string{"udp", "tcp", "tcp-tls"} {
		s := &dns.Server{Addr: h.DNS, Net: network, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) { h.serveDNS(c, w, q) }), UDPSize: 4096, IdleTimeout: func() time.Duration { return 30 * time.Second }}
		if network == "tcp-tls" {
			s.Addr = h.DoT
			s.TLSConfig = certConfig
		}
		go func() { log.Fatal(s.ListenAndServe()) }()
	}
	feedFile = filepath.Join(dir, "feeds.json")
	var cache diskFeeds
	if decode(feedFile, &cache) == nil && cache.valid() {
		live.Store(cache.unpack())
	}
	go updateLoop()
	log.Printf("HomeShield console http://%s/console | key file %s | DNS %s | DoT %s | DoH %s", h.Admin, keyFile, h.DNS, h.DoT, h.HTTPS)
	server := http.Server{Handler: admin, ReadTimeout: 5 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16384}
	return server.Serve(listener)
}

var feedFile string

type diskFeeds struct {
	Updated         time.Time
	Threat, Privacy domainSet
	Categories      map[string]domainSet
}

func (d diskFeeds) valid() bool {
	return !d.Updated.After(time.Now()) && len(d.Threat) > 1000 && len(d.Privacy) > 1000 && len(d.Categories["social"]) > 1000 && len(d.Categories["adult"]) > 1000 && len(d.Categories["gambling"]) > 1000
}
func (d diskFeeds) unpack() *lists {
	l := &lists{Updated: d.Updated, Threat: d.Threat, Privacy: d.Privacy, Categories: d.Categories, ThreatCount: len(d.Threat), PrivacyCount: len(d.Privacy), Counts: map[string]int{}}
	for k, v := range d.Categories {
		l.Counts[k] = len(v)
	}
	return l
}
func cacheLists(l *lists) error {
	if feedFile == "" {
		return nil
	}
	b, e := json.Marshal(diskFeeds{l.Updated, l.Threat, l.Privacy, l.Categories})
	if e != nil {
		return e
	}
	return writeFile(feedFile, b)
}

func validResolver(server, local string) bool {
	if strings.HasPrefix(server, "https://") {
		u, e := url.Parse(server)
		return e == nil && u.Hostname() != "" && u.User == nil && u.Fragment == ""
	}
	a, e := netip.ParseAddrPort(server)
	return e == nil && a.Port() != 0 && (a.Addr().IsLoopback() || a.Addr().IsPrivate()) && a.String() != local
}

// Keep TLS hostname verification while avoiding a bootstrap lookup via ourselves.
func upstreamTransport() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	dial := t.DialContext
	t.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		switch addr {
		case "cloudflare-dns.com:443":
			addr = "1.1.1.1:443"
		case "dns.google:443":
			addr = "8.8.8.8:443"
		}
		return dial(ctx, network, addr)
	}
	return t
}

var httpsDNS = &http.Client{Transport: upstreamTransport(), Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func exchange(server string, q *dns.Msg) (*dns.Msg, error) {
	if !strings.HasPrefix(server, "https://") {
		client := dns.Client{Net: "tcp", Timeout: 1500 * time.Millisecond}
		a, _, err := client.Exchange(q, server)
		return a, err
	}
	data, e := q.Pack()
	if e != nil {
		return nil, e
	}
	response, e := httpsDNS.Post(server, "application/dns-message", bytes.NewReader(data))
	if e != nil {
		return nil, e
	}
	defer response.Body.Close()
	if response.StatusCode != 200 || response.Header.Get("Content-Type") != "application/dns-message" {
		return nil, errors.New("DoH unavailable")
	}
	wire, e := io.ReadAll(io.LimitReader(response.Body, 65536))
	if e != nil {
		return nil, e
	}
	a := new(dns.Msg)
	if len(wire) > 65535 || a.Unpack(wire) != nil || !a.Response || a.Id != q.Id || len(a.Question) != 1 || a.Question[0] != q.Question[0] {
		return nil, errors.New("invalid upstream answer")
	}
	return a, nil
}

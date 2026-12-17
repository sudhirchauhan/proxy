package main

import (
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	reg "homeshield/internal/registry"
)

type bucket struct {
	second int64
	count  int
}

func (t *trial) allow(key string) bool {
	t.limitMu.Lock()
	defer t.limitMu.Unlock()
	now := time.Now().Unix()
	b := t.limits[key]
	if b.second != now {
		b = bucket{second: now}
	}
	b.count++
	t.limits[key] = b
	return b.count <= 250
}

// A credential failure differs from a policy block. Always authorize before
// querying the shared resolver, including on a reused TLS connection.
func (t *trial) answer(transport, selector string, q *dns.Msg) (*dns.Msg, int) {
	fail := func(code, status int) (*dns.Msg, int) { return new(dns.Msg).SetRcode(q, code), status }
	idx := t.index.Load()
	if idx == nil {
		return fail(dns.RcodeRefused, 503)
	}
	key := reg.LookupKey(selector)
	b, ok := idx.Active[key]
	if !ok || b.Transport != transport {
		if !t.allow("") {
			return fail(dns.RcodeRefused, 429)
		}
		return fail(dns.RcodeRefused, 403)
	}
	if !t.allow(key) {
		return fail(dns.RcodeRefused, 429)
	}
	if q.Response || q.Opcode != dns.OpcodeQuery || len(q.Question) != 1 {
		return fail(dns.RcodeFormatError, 400)
	}
	v := q.Question[0]
	n := strings.ToLower(v.Name)
	// dnscrypt-proxy probes the root and a random negative name before
	// accepting a DoH endpoint. Neither probe may leave the private resolver.
	if b.Platform == "openwrt" && transport == "doh" && v.Qclass == dns.ClassINET && v.Qtype == dns.TypeNS {
		if n == "." {
			return fail(dns.RcodeRefused, 200)
		}
		if label, zone, _ := strings.Cut(n, "."); len(label) == 16 && zone == "test.dnscrypt." && valid([]string{label}) {
			return fail(dns.RcodeNameError, 200)
		}
	}
	if v.Qclass != dns.ClassINET || (v.Qtype != dns.TypeA && v.Qtype != dns.TypeAAAA) || (!strings.HasSuffix(n, ".test.") && !strings.HasSuffix(n, ".fixture.")) || !valid([]string{strings.TrimSuffix(n, ".")}) {
		return fail(dns.RcodeRefused, 403)
	}
	s := t.g.current.Load()
	p, ok := s.devices[b.Profile]
	if !ok || p.Revoked {
		return fail(dns.RcodeRefused, 403)
	}
	p.Block = append(b.Deny[:len(b.Deny):len(b.Deny)], p.Block...)
	// Never pass client metadata, flags or additional records to upstream.
	clean := new(dns.Msg).SetQuestion(v.Name, v.Qtype)
	clean.Id = q.Id
	if opt := q.IsEdns0(); opt != nil && opt.Do() {
		clean.SetEdns0(1232, true)
	}
	a := t.probe(idx, key, clean, p, s)
	if a == nil {
		a = t.g.resolve(s, p, clean)
	}
	// A sibling edit must not interrupt this lookup. Discard results
	// from retired keys or a policy changed during recursion.
	if latest := t.index.Load(); latest != idx {
		if latest == nil {
			return fail(dns.RcodeRefused, 503)
		}
		now, ok := latest.Active[key]
		if !ok || now.Transport != transport {
			return fail(dns.RcodeRefused, 403)
		}
		if now.Profile != b.Profile || !slices.Equal(now.Deny, b.Deny) {
			return fail(dns.RcodeServerFailure, 200)
		}
	}
	return a, 200
}

func (t *trial) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if t.hostedHost != "" {
		if r.Method == "GET" && r.URL.Path == "/healthz" {
			if !t.healthy() {
				w.WriteHeader(503)
				return
			}
			w.WriteHeader(200)
			return
		}
		if r.Host != t.hostedHost || r.Header.Get("X-Forwarded-Proto") != "https" {
			w.WriteHeader(403)
			return
		}
		if r.Method == "GET" && r.URL.Path == "/" {
			http.Redirect(w, r, "/household", http.StatusFound)
			return
		}
	} else if r.TLS == nil || r.TLS.ServerName != "dns.home.test" || (r.Host != "dns.home.test" && r.Host != "dns.home.test:19443") {
		w.WriteHeader(403)
		return
	}
	if !strings.HasPrefix(r.URL.Path, "/d/") {
		t.enrollmentHTTP(w, r)
		return
	}
	path := strings.Split(r.URL.Path, "/")
	if len(path) != 4 || path[1] != "d" || path[3] != "dns-query" || r.URL.RawPath != "" {
		w.WriteHeader(403)
		return
	}
	select {
	case t.slots <- struct{}{}:
		defer func() { <-t.slots }()
	default:
		w.WriteHeader(429)
		return
	}
	var data []byte
	var err error
	switch r.Method {
	case "GET":
		raw, ok := strings.CutPrefix(r.URL.RawQuery, "dns=")
		if !ok || len(raw) > 5462 {
			w.WriteHeader(400)
			return
		}
		data, err = base64.RawURLEncoding.Strict().DecodeString(raw)
	case "POST":
		if r.Header.Get("Content-Type") != "application/dns-message" {
			w.WriteHeader(415)
			return
		}
		if r.URL.RawQuery != "" {
			w.WriteHeader(400)
			return
		}
		data, err = io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	default:
		w.WriteHeader(405)
		return
	}
	var q dns.Msg
	if err != nil || len(data) > 4096 || q.Unpack(data) != nil {
		w.WriteHeader(400)
		return
	}
	a, code := t.answer("doh", path[2], &q)
	if code != 200 {
		w.WriteHeader(code)
		return
	}
	wire, e := a.Pack()
	if e != nil {
		w.WriteHeader(500)
		return
	}
	w.Header().Set("Content-Type", "application/dns-message")
	w.Write(wire)
}

func (t *trial) dot(conn net.Conn, config *tls.Config) {
	defer conn.Close()
	c := tls.Server(conn, config)
	c.SetDeadline(time.Now().Add(4 * time.Second))
	if c.Handshake() != nil {
		return
	}
	label, ok := strings.CutSuffix(strings.ToLower(c.ConnectionState().ServerName), ".home.test")
	if !ok {
		label = ""
	}
	var size [2]byte
	for {
		c.SetDeadline(time.Now().Add(30 * time.Second))
		if _, e := io.ReadFull(c, size[:]); e != nil {
			return
		}
		n := binary.BigEndian.Uint16(size[:])
		if n < 12 || n > 4096 {
			return
		}
		wire := make([]byte, n)
		var q dns.Msg
		if _, e := io.ReadFull(c, wire); e != nil || q.Unpack(wire) != nil {
			return
		}
		a, _ := t.answer("dot", label, &q)
		wire, e := a.Pack()
		if e != nil || len(wire) > 65535 {
			return
		}
		binary.BigEndian.PutUint16(size[:], uint16(len(wire)))
		if _, e = c.Write(append(size[:], wire...)); e != nil {
			return
		}
	}
}

type bounded struct {
	net.Listener
	slots chan struct{}
}
type held struct {
	net.Conn
	release func()
}

func (h *held) Close() error { h.release(); return h.Conn.Close() }
func (l bounded) Accept() (net.Conn, error) {
	for {
		c, e := l.Listener.Accept()
		if e != nil {
			return nil, e
		}
		select {
		case l.slots <- struct{}{}:
			return &held{c, sync.OnceFunc(func() { <-l.slots })}, nil
		default:
			c.Close()
		}
	}
}
func (t *trial) listen(lab string) error {
	cert, e := tls.LoadX509KeyPair(filepath.Join(lab, "cert.pem"), filepath.Join(lab, "key.pem"))
	if e != nil {
		return errors.New("private TLS credentials unavailable")
	}
	config := &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
	dot, e := net.Listen("tcp", "127.0.0.1:19530")
	if e != nil {
		return e
	}
	doh, e := net.Listen("tcp", "127.0.0.1:19443")
	if e != nil {
		dot.Close()
		return e
	}
	server := &http.Server{Handler: t, TLSConfig: config.Clone(), ReadTimeout: 5 * time.Second, WriteTimeout: 8 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192, ErrorLog: log.New(io.Discard, "", 0)}
	go func() {
		if server.ServeTLS(bounded{doh, make(chan struct{}, 64)}, "", "") != nil {
			log.Fatal("private DoH stopped")
		}
	}()
	go func() {
		l := bounded{dot, make(chan struct{}, 64)}
		for {
			c, e := l.Accept()
			if e != nil {
				log.Fatal("private DoT stopped")
			}
			go t.dot(c, config)
		}
	}()
	return nil
}

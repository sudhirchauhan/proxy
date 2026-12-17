package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	reg "homeshield/internal/registry"
)

// Run the real binary, TLS stack, operator socket, Unbound and signed fixture
// authority. Never print URLs, selectors or the client query on failure.
func TestPrivateLab(t *testing.T) {
	lab := os.Getenv("PRIVATE_LAB")
	if lab == "" {
		t.Skip("run ./lab/run.sh private-test")
	}
	dir := filepath.Join(t.TempDir(), "state")
	check(t, reg.Init(dir))
	var core *exec.Cmd
	stop := func() {
		if core != nil {
			core.Process.Kill()
			core.Wait()
			core = nil
		}
	}
	defer stop()
	start := func() {
		core = exec.Command(filepath.Join(lab, "core"), "-private", dir, "-dir", lab)
		core.Dir = lab
		check(t, core.Start())
		for i := 0; i < 150; i++ {
			if _, e := reg.Call(dir, reg.Request{Op: "read"}); e == nil {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatal("private resolver startup failed")
	}
	start()
	s := reg.Empty()
	call := func(r reg.Request) reg.Reply { t.Helper(); v, e := reg.Call(dir, r); check(t, e); return v }
	edit := func(c reg.Change) {
		t.Helper()
		c.Revision = s.Revision
		s = call(reg.Request{Op: "apply", Change: c}).State
	}
	h1, h2 := reg.ID(), reg.ID()
	for _, h := range []string{h1, h2} {
		edit(reg.Change{Action: "household", Home: h, Profile: "parent"})
	}
	homes := []string{h1, h1, h2, h1}
	var ids, hosts, paths []string
	for i, name := range []string{"phone", "tablet", "other", "sibling"} {
		id := reg.ID()
		ids = append(ids, id)
		p := "inherit"
		if i == 1 {
			p = "child"
		}
		edit(reg.Change{Action: "register", Home: homes[i], ID: id, Alias: name, Profile: p})
		for _, tr := range []string{"dot", "doh"} {
			key := reg.Selector()
			if tr == "dot" {
				hosts = append(hosts, key)
			} else {
				paths = append(paths, key)
			}
			edit(reg.Change{Action: "issue", Home: homes[i], ID: id, Transport: tr, Hash: reg.Digest(key)})
		}
	}
	pem, e := os.ReadFile(filepath.Join(lab, "cert.pem"))
	check(t, e)
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		t.Fatal("test CA")
	}
	tlsConf := func(n string) *tls.Config {
		return &tls.Config{ServerName: n + ".home.test", RootCAs: roots, MinVersion: tls.VersionTLS12}
	}
	dot := map[string]*dns.Conn{}
	var tr *http.Transport
	client := &http.Client{Timeout: 4 * time.Second}
	fresh := func() {
		for k, c := range dot {
			c.Close()
			delete(dot, k)
		}
		if tr != nil {
			tr.CloseIdleConnections()
		}
		tr = &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: tlsConf("dns"), DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", "127.0.0.1:19443")
		}}
		client.Transport = tr
	}
	fresh()
	defer fresh()
	reused := false
	lookup := func(method, key, name string, want int) {
		t.Helper()
		q := new(dns.Msg).SetQuestion(name+".", dns.TypeA)
		q.SetEdns0(1232, true)
		var a *dns.Msg
		if method == "dot" {
			c := dot[key]
			if c == nil {
				conn, e := tls.Dial("tcp", "127.0.0.1:19530", tlsConf(key))
				if e != nil {
					t.Fatal("TLS failed")
				}
				c = &dns.Conn{Conn: conn}
				dot[key] = c
			}
			check(t, c.SetDeadline(time.Now().Add(4*time.Second)))
			check(t, c.WriteMsg(q))
			var e error
			a, e = c.ReadMsg()
			check(t, e)
		} else {
			wire, e := q.Pack()
			check(t, e)
			url := "https://dns.home.test:19443/d/" + key + "/dns-query"
			var body io.Reader
			if method == "GET" {
				url += "?dns=" + base64.RawURLEncoding.EncodeToString(wire)
			} else {
				body = bytes.NewReader(wire)
			}
			req, e := http.NewRequest(method, url, body)
			check(t, e)
			req.Header.Set("Content-Type", "application/dns-message")
			req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { reused = info.Reused }}))
			res, e := client.Do(req)
			if e != nil {
				t.Fatal("private HTTPS failed")
			}
			defer res.Body.Close()
			if res.ProtoMajor != 2 || res.Header.Get("Cache-Control") != "no-store" {
				t.Fatal("HTTP/2 or cache header missing")
			}
			if want == dns.RcodeRefused && !strings.HasSuffix(name, ".check.test") && res.StatusCode != 403 {
				t.Fatal("expected HTTP denial")
			}
			if want == dns.RcodeRefused && res.StatusCode == 403 {
				return
			}
			if res.StatusCode != 200 {
				t.Fatalf("unexpected HTTP %d", res.StatusCode)
			}
			data, e := io.ReadAll(res.Body)
			check(t, e)
			a = new(dns.Msg)
			check(t, a.Unpack(data))
		}
		if a.Id != q.Id || a.Rcode != want || (want == 0 && len(a.Answer) == 0) || (want != 0 && (len(a.Answer) != 0 || a.AuthenticatedData)) {
			t.Fatalf("%s expected %d got %d, answers %d", method, want, a.Rcode, len(a.Answer))
		}
	}
	all := func(i int, name string, want int) {
		t.Helper()
		lookup("dot", hosts[i], name, want)
		lookup("GET", paths[i], name, want)
		lookup("POST", paths[i], name, want)
	}
	for _, i := range []int{0, 1, 2, 3, 1, 0} {
		code := 0
		if i == 1 {
			code = 3
		}
		all(i, "ads.test", code)
		all(i, "school.test", 0)
		all(i, "phishing.test", 3)
	}
	all(0, "valid.fixture", 0)
	all(0, "bogus.fixture", 2)
	lookup("dot", paths[0], "school.test", 5)
	lookup("GET", hosts[0], "school.test", 5)
	lookup("POST", reg.Selector(), "school.test", 5)
	lookup("dot", reg.Selector(), "school.test", 5)
	edit(reg.Change{Action: "household-deny", Home: h1, Deny: []string{"school.test"}})
	all(0, "school.test", 3)
	all(1, "school.test", 3)
	all(2, "school.test", 0)
	edit(reg.Change{Action: "household-deny", Home: h1})
	edit(reg.Change{Action: "device-deny", Home: h1, ID: ids[0], Deny: []string{"upi.test"}})
	all(0, "upi.test", 3)
	all(3, "upi.test", 0)
	for _, p := range []string{"child", "inherit"} {
		edit(reg.Change{Action: "assign", Home: h1, ID: ids[0], Profile: p})
		code := 0
		if p == "child" {
			code = 3
		}
		all(0, "ads.test", code)
		all(3, "ads.test", 0)
	}
	for _, method := range []string{"dot", "GET", "POST"} {
		transport, key := "doh", paths[0]
		if method == "dot" {
			transport, key = "dot", hosts[0]
		}
		nonce := call(reg.Request{Op: "begin", Change: reg.Change{Home: h1, ID: ids[0], Transport: transport, Revision: s.Revision}}).Nonce
		all(1, nonce+".check.test", 5)
		lookup(method, key, nonce+".check.test", 0)
		lookup(method, key, nonce+".probe.phishing.test", 3)
		r := reg.Request{Op: "result", Nonce: nonce}
		if !call(r).Passed || call(r).Passed {
			t.Fatal("challenge must pass only once")
		}
		lookup(method, key, nonce+".check.test", 5)
	}
	newHost := reg.Selector()
	edit(reg.Change{Action: "rotate", Home: h1, ID: ids[0], Transport: "dot", Hash: reg.Digest(newHost)})
	lookup("dot", hosts[0], "school.test", 5)
	hosts[0] = newHost
	all(0, "school.test", 0)
	feed := filepath.Join(lab, "feed.json")
	data, e := os.ReadFile(feed)
	check(t, e)
	check(t, os.WriteFile(feed, []byte("{}"), 0600))
	time.Sleep(1200 * time.Millisecond)
	edit(reg.Change{Action: "revoke", Home: h1, ID: ids[0]})
	lookup("GET", paths[0], "school.test", 5)
	if !reused {
		t.Fatal("revocation must apply on existing HTTP/2 connection")
	}
	all(0, "school.test", 5)
	if !reused {
		t.Fatal("expected HTTP/2 reuse")
	}
	all(3, "school.test", 0)
	all(1, "ads.test", 3)
	all(2, "school.test", 0)
	fresh()
	all(0, "school.test", 5)
	check(t, os.WriteFile(feed, data, 0600))
	stop()
	start()
	fresh()
	all(0, "school.test", 5)
	all(3, "school.test", 0)
	// Issue new settings to the same alias without reviving either old selector.
	replacement := reg.Selector()
	edit(reg.Change{Action: "issue", Home: h1, ID: ids[0], Transport: "doh", Hash: reg.Digest(replacement)})
	lookup("POST", replacement, "school.test", 0)
	all(0, "school.test", 5)
	if os.Getenv("M2_BENCH") != "" {
		stats := func(label string, n int, f func(int)) {
			samples := make([]time.Duration, n)
			for i := range samples {
				if n == 1000 && i%200 == 0 {
					time.Sleep(time.Second)
				}
				begin := time.Now()
				f(i)
				samples[i] = time.Since(begin)
			}
			sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
			t.Logf("%s n=%d p50=%s p95=%s p99=%s", label, n, samples[n/2-1], samples[n*95/100-1], samples[n*99/100-1])
		}
		stats("edit through three verified answers", 100, func(i int) {
			edit(reg.Change{Action: "assign", Home: h1, ID: ids[3], Profile: []string{"parent", "child"}[i%2]})
			all(3, "ads.test", 3*(i%2))
		})
		for _, m := range []string{"dot", "GET", "POST"} {
			key := paths[3]
			if m == "dot" {
				key = hosts[3]
			}
			stats(m+" warm loopback", 1000, func(i int) {
				lookup(m, key, "school.test", 0)
			})
		}
	}
}

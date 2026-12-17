package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"github.com/miekg/dns"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"testing"
	"time"
)

func check(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}
func TestRules(t *testing.T) {
	s, e := load("lab")
	check(t, e)
	p := s.devices["child"]
	p.AllowExact = []string{"phishing.test", "learn.ads.test"}
	for _, v := range []struct {
		name, clock string
		block       bool
	}{
		{"Social.TEST.", "20:59", false}, {"social.test", "21:00", true}, {"social.test", "00:00", true}, {"social.test", "06:59", true}, {"social.test", "07:00", false},
		{"phishing.test", "12:00", true}, {"a.malware.test", "12:00", true}, {"notmalware.test", "12:00", false}, {"learn.ads.test", "12:00", false}, {"sub.learn.ads.test", "12:00", true}, {"gambling.test", "12:00", true}, {"adult.test", "12:00", true}, {"tracker.test", "12:00", true},
	} {
		at, e := time.ParseInLocation("15:04", v.clock, ist)
		check(t, e)
		if s.blocked(p, v.name, at.UTC()) != v.block {
			t.Error(v)
		}
	}
}
func TestEncrypted(t *testing.T) {
	dir := os.Getenv("LAB")
	if dir == "" {
		t.Skip("run lab/run.sh test")
	}
	read := func(name string) []byte { data, e := os.ReadFile(dir + "/" + name); check(t, e); return data }
	write := func(name string, data []byte) {
		check(t, os.WriteFile(dir+"/stage", data, 0600))
		check(t, os.Rename(dir+"/stage", dir+"/"+name))
		time.Sleep(1200 * time.Millisecond)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(read("cert.pem")) {
		t.Fatal("certificate")
	}
	dot := map[string]*dns.Conn{}
	for _, id := range []string{"parent", "child", "unknown"} {
		c, e := tls.Dial("tcp", "127.0.0.1:18530", &tls.Config{RootCAs: roots, ServerName: id + ".home.test"})
		check(t, e)
		defer c.Close()
		dot[id] = &dns.Conn{Conn: c}
	}
	// Use the parent's SNI for both HTTP paths to verify path precedence.
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "parent.home.test"}, ForceAttemptHTTP2: true}
	defer tr.CloseIdleConnections()
	client := http.Client{Transport: tr, Timeout: 3 * time.Second}
	query := func(method, id, name string, want int) {
		t.Helper()
		q := new(dns.Msg).SetQuestion(name+".test.", dns.TypeA)
		var a *dns.Msg
		if method == "DoT" {
			c := dot[id]
			check(t, c.SetDeadline(time.Now().Add(3*time.Second)))
			check(t, c.WriteMsg(q))
			var e error
			a, e = c.ReadMsg()
			check(t, e)
		} else {
			wire, e := q.Pack()
			check(t, e)
			url := "https://127.0.0.1:18443/" + id + "/dns-query"
			var body io.Reader
			if method == "GET" {
				url += "?dns=" + base64.RawURLEncoding.EncodeToString(wire)
			} else {
				body = bytes.NewReader(wire)
			}
			req, e := http.NewRequest(method, url, body)
			check(t, e)
			req.Header.Set("Content-Type", "application/dns-message")
			req.Header.Set("Accept", "application/dns-message")
			res, e := client.Do(req)
			check(t, e)
			defer res.Body.Close()
			if res.StatusCode != 200 || res.ProtoMajor != 2 {
				t.Fatal(res.Status, res.Proto)
			}
			buf, e := io.ReadAll(res.Body)
			check(t, e)
			a = new(dns.Msg)
			check(t, a.Unpack(buf))
		}
		if a.Rcode != want || a.Id != q.Id || (want == 0 && len(a.Answer) == 0) || (want != 0 && (len(a.Answer) > 0 || a.AuthenticatedData)) {
			t.Fatalf("%s %s %s want %d got %v", method, id, name, want, a)
		}
	}
	for _, name := range []string{"valid.fixture.", "bogus.fixture."} {
		c := dot["parent"]
		q := new(dns.Msg).SetQuestion(name, dns.TypeA)
		q.SetEdns0(1232, true)
		check(t, c.SetDeadline(time.Now().Add(6*time.Second)))
		check(t, c.WriteMsg(q))
		a, e := c.ReadMsg()
		check(t, e)
		if name == "valid.fixture." && (!a.AuthenticatedData || len(a.Answer) == 0) || name == "bogus.fixture." && a.Rcode != dns.RcodeServerFailure {
			t.Fatalf("DNSSEC %s: %v", name, a)
		}
		t.Log("DNSSEC", name, dns.RcodeToString[a.Rcode], a.AuthenticatedData)
	}
	query("DoT", "unknown", "school", 5)
	for _, method := range []string{"GET", "POST", "DoT"} {
		query(method, "parent", "ads", 0)
		query(method, "child", "ads", 3)
		query(method, "parent", "ads", 0)
		query(method, "child", "upi", 0)
		query(method, "parent", "phishing", 3)
		query(method, "child", "malware", 3)
	}
	var times []time.Duration
	for i := 0; i < 100; i++ {
		start := time.Now()
		query("DoT", "parent", "school", 0)
		times = append(times, time.Since(start))
	}
	sort.Slice(times, func(i, j int) bool { return times[i] < times[j] })
	t.Log("loopback DoT 100 warm fixture queries p95", times[94])
	feed := read("feed.json")
	write("feed.json", bytes.Replace(feed, []byte("malware.test"), []byte("malware.test\",\"upi.test"), 1))
	query("POST", "child", "upi", 3)
	write("feed.json", []byte("{}"))
	query("DoT", "parent", "upi", 3)
	write("feed.json", feed)
	query("DoT", "child", "upi", 0)
	policy := strings.Replace(string(read("policy.json")), `"child": {`, `"child": {"revoked":true,`, 1)
	write("feed.json", []byte("{}"))
	write("policy.json", []byte(policy))
	query("DoT", "child", "school", 5)
	query("GET", "child", "school", 5)
	write("feed.json", feed)
	query("DoT", "child", "school", 5)
	query("DoT", "parent", "school", 0)
}

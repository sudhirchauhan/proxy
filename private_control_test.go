package main

import (
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/miekg/dns"
	reg "homeshield/internal/registry"
)

func TestPrivateControl(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	check(t, reg.Init(dir))
	g := &gateway{}
	s, e := load("lab")
	check(t, e)
	g.current.Store(s)
	trial, e := newTrial(g, dir)
	check(t, e)
	h, id, key := reg.ID(), reg.ID(), reg.Selector()
	action := func(c reg.Change) {
		t.Helper()
		c.Revision = trial.state.Revision
		r := reg.Request{Op: "apply", Change: c}
		_, e := trial.operate(r)
		check(t, e)
		if _, e = trial.operate(r); e == nil {
			t.Fatal("concurrent stale update succeeded")
		}
	}
	action(reg.Change{Action: "household", Home: h, Profile: "parent"})
	action(reg.Change{Action: "register", Home: h, ID: id, Alias: "tester", Profile: "inherit"})
	c := reg.Change{Action: "issue", Home: h, ID: id, Transport: "dot", Hash: reg.Digest(key)}
	action(c)
	begin := func() string {
		c.Revision = trial.state.Revision
		reply, e := trial.operate(reg.Request{Op: "begin", Change: c})
		check(t, e)
		return reply.Nonce
	}
	probe := func(nonce string) {
		t.Helper()
		for _, tail := range []string{".check.test.", ".probe.phishing.test."} {
			q := new(dns.Msg).SetQuestion(nonce+tail, dns.TypeAAAA)
			ans, _ := trial.answer("dot", key, q)
			if tail == ".check.test." && (len(ans.Answer) != 1 || ans.Answer[0].Header().Ttl != 0) {
				t.Fatal("missing fresh IPv6 answer")
			}
		}
	}
	reject := func(nonce string) {
		t.Helper()
		r, e := trial.operate(reg.Request{Op: "result", Nonce: nonce})
		if e != nil || r.Passed {
			t.Fatal("unexpected verification")
		}
	}
	nonce := begin()
	probe(nonce)
	trial.checks[nonce].until = time.Now().Add(-time.Second)
	reject(nonce)
	nonce = begin()
	probe(nonce)
	action(reg.Change{Action: "assign", Home: h, ID: id, Profile: "child"})
	reject(nonce)
	q := new(dns.Msg).SetQuestion("example.com.", dns.TypeA)
	if _, code := trial.answer("dot", key, q); code != 403 {
		t.Fatal("real name accepted")
	}
	for {
		second := time.Now().Unix()
		trial.limits[reg.Digest(key)] = bucket{second: second, count: 250}
		_, code := trial.answer("dot", key, q)
		if time.Now().Unix() != second {
			continue
		}
		if code != 429 {
			t.Fatal("rate limit not enforced")
		}
		break
	}
	check(t, os.WriteFile(filepath.Join(dir, "seal"), nil, 0600))
	if _, e = trial.operate(reg.Request{Op: "validate"}); e == nil || trial.index.Load() != nil {
		t.Fatal("bad storage should suspend DNS")
	}
	if _, code := trial.answer("dot", key, q); code != 503 {
		t.Fatal("still serving after storage failure")
	}
}

// Hold an upstream answer across a revision change. A sibling edit must not
// interrupt it, while retirement must discard the otherwise valid response.
func TestPrivateInFlight(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	check(t, reg.Init(dir))
	l, e := net.Listen("tcp", "127.0.0.1:0")
	check(t, e)
	defer l.Close()
	g := &gateway{upstream: l.Addr().String()}
	s, e := load("lab")
	check(t, e)
	g.current.Store(s)
	trial, e := newTrial(g, dir)
	check(t, e)
	h, d, key := reg.ID(), reg.ID(), reg.Selector()
	edit := func(c reg.Change) {
		t.Helper()
		c.Revision = trial.state.Revision
		_, err := trial.operate(reg.Request{Op: "apply", Change: c})
		check(t, err)
	}
	edit(reg.Change{Action: "household", Home: h, Profile: "parent"})
	edit(reg.Change{Action: "register", Home: h, ID: d, Alias: "tablet", Profile: "inherit"})
	edit(reg.Change{Action: "issue", Home: h, ID: d, Transport: "dot", Hash: reg.Digest(key)})
	for _, retire := range []bool{false, true} {
		codes := make(chan int, 1)
		go func() {
			_, code := trial.answer("dot", key, new(dns.Msg).SetQuestion("school.test.", dns.TypeA))
			codes <- code
		}()
		check(t, l.(*net.TCPListener).SetDeadline(time.Now().Add(3*time.Second)))
		conn, e := l.Accept()
		check(t, e)
		c := &dns.Conn{Conn: conn}
		check(t, c.SetDeadline(time.Now().Add(3*time.Second)))
		q, e := c.ReadMsg()
		check(t, e)
		want := 200
		if retire {
			edit(reg.Change{Action: "revoke", Home: h, ID: d})
			want = 403
		} else {
			edit(reg.Change{Action: "household", Home: reg.ID(), Profile: "child"})
		}
		check(t, c.WriteMsg(new(dns.Msg).SetReply(q)))
		c.Close()
		if code := <-codes; code != want {
			t.Fatalf("in-flight request got %d want %d", code, want)
		}
	}
}

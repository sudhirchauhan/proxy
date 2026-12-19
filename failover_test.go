package main

import (
	"github.com/miekg/dns"
	"os"
	"testing"
)

func TestResolverFailover(t *testing.T) {
	if os.Getenv("LAB") == "" {
		t.Skip("lab/run.sh test")
	}
	s, e := load("lab")
	check(t, e)
	for _, pair := range [][2]string{{"127.0.0.1:15353", ""}, {"127.0.0.1:15355", ""}, {"127.0.0.1:1", "127.0.0.1:15355"}, {"127.0.0.1:1", "127.0.0.1:1"}} {
		g := gateway{upstream: pair[0], standby: pair[1]}
		g.current.Store(s)
		q := new(dns.Msg).SetQuestion("school.test.", dns.TypeA)
		a := g.answer("child", q)
		if pair[0] == pair[1] {
			if a.Rcode != dns.RcodeServerFailure {
				t.Fatal("both offline")
			}
		} else if a.Rcode != 0 || len(a.Answer) == 0 {
			t.Fatalf("no valid answer for %v", pair)
		}
		if g.answer("child", new(dns.Msg).SetQuestion("ads.test.", dns.TypeA)).Rcode != 3 {
			t.Fatal("lost filtering during failure")
		}
	}
}

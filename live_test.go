package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

func TestLive(t *testing.T) {
	if os.Getenv("TEST_FEEDS") == "" {
		t.Skip("set TEST_FEEDS=1 for HTTPS list integration")
	}
	check(t, refresh())
	defer live.Store(nil)
	s, err := load("lab")
	check(t, err)
	l := live.Load()
	t.Log(l.ThreatCount, l.PrivacyCount)
	for name := range l.Threat {
		if !s.blocked(s.devices["parent"], name, time.Now()) {
			t.Fatal("threat passed")
		}
		break
	}
	for id, p := range s.devices {
		if s.blocked(p, "www.google-analytics.com.", time.Now()) != (id == "child") {
			t.Fatal("tracking decision", id)
		}
	}
}
func TestRegistry(t *testing.T) {
	token := strings.Repeat("a", 64)
	ids, e := registry(fmt.Sprintf(`{"%x":"child"}`, sha256.Sum256([]byte(token))))
	check(t, e)
	if !authorized(ids, "Bearer "+token, "child") || authorized(ids, "Bearer "+token, "parent") || authorized(ids, "Bearer "+token+"1", "child") || authorized(nil, "Bearer "+token, "child") {
		t.Fatal("credential scope")
	}
	for _, n := range []string{"localhost.", "example.local.", "127.0.0.1", "meta.internal", "example.test."} {
		if publicName(n) {
			t.Error(n)
		}
	}
	if !publicName("www.example.org.") {
		t.Fatal("valid name")
	}
	if _, e = parseList(strings.NewReader("# Number of entries: 12000\none.example\n")); e == nil {
		t.Fatal("partial feed")
	}
}

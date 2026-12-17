package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func TestManagedProfiles(t *testing.T) {
	t.Setenv("DATABASE_URL", "")
	key := strings.Repeat("a", 48)
	t.Setenv("ADMIN_KEY", key)
	g := new(gateway)
	s, e := load("lab")
	check(t, e)
	g.current.Store(s)
	m := http.NewServeMux()
	mountConsole(m, g)
	post := func(x change, auth string, status int) string {
		t.Helper()
		data, _ := json.Marshal(x)
		req := httptest.NewRequest("POST", "/manage", bytes.NewReader(data))
		req.Header.Set("Authorization", "Bearer "+auth)
		w := httptest.NewRecorder()
		m.ServeHTTP(w, req)
		if w.Code != status {
			t.Fatalf("expected %d got %d", status, w.Code)
		}
		if status != 200 {
			return ""
		}
		var res struct {
			Token string
			State settings
		}
		check(t, json.Unmarshal(w.Body.Bytes(), &res))
		return res.Token
	}
	post(change{Action: "read"}, "wrong", 401)
	add := change{Action: "add", Name: "phone", Profile: "child"}
	token := post(add, key, 200)
	post(add, key, 409)
	req := httptest.NewRequest("POST", "/manage", strings.NewReader(`{"Action":"read"}`))
	req.Header.Set("Authorization", "Bearer "+key)
	w := httptest.NewRecorder()
	m.ServeHTTP(w, req)
	if len(token) != 64 || strings.Contains(w.Body.String(), token) {
		t.Fatal("device key handling")
	}
	var result struct{ State settings }
	check(t, json.Unmarshal(w.Body.Bytes(), &result))
	id := ""
	for k := range result.State.Devices {
		id = k
	}
	verify := func(secret string, expected int) {
		t.Helper()
		data, e := new(dns.Msg).SetQuestion("ads.test.", dns.TypeA).Pack()
		check(t, e)
		req := httptest.NewRequest("POST", "/d/"+secret+"/dns-query", bytes.NewReader(data))
		req.Header.Set("Content-Type", "application/dns-message")
		out := httptest.NewRecorder()
		m.ServeHTTP(out, req)
		if out.Code != expected {
			t.Fatalf("HTTP %d", out.Code)
		}
		if expected == 200 {
			var a dns.Msg
			check(t, a.Unpack(out.Body.Bytes()))
			if a.Rcode != dns.RcodeNameError {
				t.Fatal("missing block")
			}
		}
	}
	verify(token, 200)
	post(change{Action: "policy", Profile: "child", Revision: 1, Policy: profile{Block: []string{"ads.test"}, AllowExact: []string{"ads.test"}}}, key, 409)
	rotated := post(change{Action: "rotate", ID: id, Profile: "child", Revision: 1}, key, 200)
	verify(token, 403)
	verify(rotated, 200)
	post(change{Action: "revoke", ID: id, Profile: "child", Revision: 2}, key, 200)
	verify(rotated, 403)
}

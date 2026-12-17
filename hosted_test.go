package main

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	reg "homeshield/internal/registry"
)

func TestHosted(t *testing.T) {
	const host = "trial-name.onrender.com"
	const origin = "https://" + host
	key := reg.Selector()
	g := &gateway{}
	s, err := load("lab")
	check(t, err)
	g.current.Store(s)
	dir := filepath.Join(t.TempDir(), "trial")
	for _, config := range [][2]string{{"example.org", key}, {host + "/path", key}, {host, ""}} {
		if _, err = newHosted(g, dir, config[0], config[1]); err == nil {
			t.Fatal("invalid launch settings accepted")
		}
	}
	server, err := newHosted(g, dir, host, key)
	check(t, err)
	call := func(path, token, body, hostname, proto, source string, expected int) string {
		t.Helper()
		method := "GET"
		if body != "" {
			method = "POST"
		}
		r := httptest.NewRequest(method, "http://"+hostname+path, strings.NewReader(body))
		r.Header.Set("X-Forwarded-Proto", proto)
		r.Header.Set("X-Forwarded-Host", "untrusted.test")
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", source)
		w := httptest.NewRecorder()
		server.ServeHTTP(w, r)
		if w.Code != expected || strings.Contains(w.Body.String(), key) {
			t.Fatalf("%s returned status %d or leaked manager key", path, w.Code)
		}
		return w.Body.String()
	}
	call("/household", "", "", "untrusted.test", "https", origin, 403)
	call("/household", "", "", host, "http", origin, 403)
	call("/household", "", "", host, "https", origin, 200)
	call("/console", "", "", host, "https", origin, 404)
	call("/api/devices", key, "", host, "https", "https://other.test", 403)
	call("/api/devices", "", "", host, "https", origin, 401)
	var invite invitation
	body := fmt.Sprintf(`{"Alias":"Tablet","Profile":"child","Revision":%d}`, server.state.Revision)
	check(t, json.Unmarshal([]byte(call("/api/devices", key, body, host, "https", origin, 200)), &invite))
	token, ok := strings.CutPrefix(invite.Link, origin+"/enroll#")
	if !ok || reg.LookupKey(token) == "" {
		t.Fatal("invalid hosted link")
	}
	for _, platform := range []string{"android", "companion", "apple", "openwrt"} {
		call("/api/claim", token, `{"Platform":"`+platform+`"}`, host, "https", origin, 400)
	}
	const claim = `{"Platform":"browser"}`
	result := call("/api/claim", token, claim, host, "https", origin, 200)
	if !strings.Contains(result, origin+"/d/") {
		t.Fatal("wrong endpoint")
	}
	call("/api/claim", token, claim, host, "https", origin, 410)
	server.index.Store(nil)
	call("/healthz", "", "", "localhost", "", "", 503)
}

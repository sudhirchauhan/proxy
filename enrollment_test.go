package main

import (
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	reg "homeshield/internal/registry"
)

func TestEnrollment(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "lab")
	check(t, reg.Init(dir))
	g := &gateway{}
	s, e := load("lab")
	check(t, e)
	g.current.Store(s)
	server, e := newTrial(g, dir)
	check(t, e)
	apply := func(c reg.Change) {
		t.Helper()
		c.Revision = server.state.Revision
		_, err := server.operate(reg.Request{Op: "apply", Change: c})
		check(t, err)
	}
	home, manager, other := reg.ID(), reg.Selector(), reg.Selector()
	for h, token := range map[string]string{home: manager, reg.ID(): other} {
		apply(reg.Change{Action: "household", Home: h, Profile: "parent"})
		apply(reg.Change{Action: "access", Home: h, Hash: reg.Digest("manager:" + token)})
	}
	request := func(method, path, auth, body, origin string) (int, string) {
		req := httptest.NewRequest(method, enrollmentOrigin+"/api/"+path, strings.NewReader(body))
		req.TLS = &tls.ConnectionState{ServerName: "dns.home.test"}
		req.Header.Set("Origin", origin)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+auth)
		w := httptest.NewRecorder()
		server.ServeHTTP(w, req)
		return w.Code, w.Body.String()
	}
	post := func(path, token string, in enrollmentRequest, want int) string {
		t.Helper()
		b, e := json.Marshal(in)
		check(t, e)
		code, body := request("POST", path, token, string(b), enrollmentOrigin)
		if code != want {
			t.Fatalf("%s want %d got %d", path, want, code)
		}
		return body
	}
	invite := func(path, alias string) invitation {
		t.Helper()
		var v invitation
		body := post(path, manager, enrollmentRequest{Revision: server.state.Revision, Alias: alias, Profile: "child"}, 200)
		check(t, json.Unmarshal([]byte(body), &v))
		png, err := base64.StdEncoding.DecodeString(v.QR)
		if err != nil || !strings.HasPrefix(string(png), "\x89PNG") || !strings.HasPrefix(v.Link, enrollmentOrigin+"/enroll#") || v.Expires-time.Now().Unix() > 900 || v.Expires-time.Now().Unix() < 895 {
			t.Fatal("invalid QR or lifetime")
		}
		return v
	}
	secret := func(v invitation) string { return strings.Split(v.Link, "#")[1] }
	if code, _ := request("GET", "devices", manager, "", "https://other.invalid"); code != 403 {
		t.Fatal("foreign origin")
	}
	if code, _ := request("GET", "devices", "", "", ""); code != 401 {
		t.Fatal("no auth")
	}
	initial := invite("devices", "Study tablet")
	device := "devices/" + initial.ID
	if code, list := request("GET", "devices", other, "", ""); code != 200 || strings.Contains(list, "Study tablet") {
		t.Fatal("other household visible")
	}
	post(device+"/rotate", other, enrollmentRequest{Revision: server.state.Revision}, 404)
	post("devices", manager, enrollmentRequest{Revision: server.state.Revision, Profile: "parent", Alias: "study tablet"}, 409)
	post(device+"/assign", manager, enrollmentRequest{Revision: 1, Profile: "parent"}, 409)
	second := invite(device+"/enrollment", "")
	post("claim", secret(initial), enrollmentRequest{Platform: "browser"}, 410)
	post("claim", secret(second), enrollmentRequest{Platform: "invalid"}, 400)
	// Reload pending state, then race two independent claimants.
	server, e = newTrial(g, dir)
	check(t, e)
	type result struct {
		code int
		body string
	}
	results := make(chan result, 2)
	for range 2 {
		go func() {
			code, data := request("POST", "claim", secret(second), `{"Platform":"browser"}`, "")
			results <- result{code, data}
		}()
	}
	winners := 0
	var out map[string]string
	for range 2 {
		r := <-results
		if r.code == 200 {
			winners++
			check(t, json.Unmarshal([]byte(r.body), &out))
		} else if r.code != 410 {
			t.Fatal("claim failed")
		}
	}
	if winners != 1 || out["Profile"] != "child" {
		t.Fatal("expected one successful claim")
	}
	key := strings.Split(out["Endpoint"], "/")[4]
	if code, _ := request("GET", "devices", key, "", ""); code != 401 {
		t.Fatal("client can manage household")
	}
	if code, list := request("GET", "devices", manager, "", ""); code != 200 || !strings.Contains(list, "Check needed") || strings.Contains(list, key) || strings.Contains(list, reg.Digest(key)) {
		t.Fatal("unsafe list")
	}
	data, e := os.ReadFile(filepath.Join(dir, "registry.json"))
	check(t, e)
	for _, value := range []string{key, secret(second), manager} {
		if strings.Contains(string(data), value) {
			t.Fatal("secret persisted")
		}
	}
	post("profile", key, enrollmentRequest{}, 403)
	var start struct{ Nonce string }
	check(t, json.Unmarshal([]byte(post("check", key, enrollmentRequest{}, 200)), &start))
	finish := enrollmentRequest{Nonce: start.Nonce}
	probe := func(name string, want int) {
		t.Helper()
		ans, code := server.answer("doh", key, new(dns.Msg).SetQuestion(name+".", dns.TypeA))
		if code != 200 || ans.Rcode != want {
			t.Fatal("unexpected DNS result")
		}
	}
	probe(start.Nonce+".check.test", 0)
	if !strings.Contains(post("result", key, finish, 200), "false") {
		t.Fatal("only one probe received")
	}
	// A simultaneous enrollment in a different household must not erase
	// the first probe or invalidate this credential.
	post("devices", other, enrollmentRequest{Revision: server.state.Revision, Alias: "Other device", Profile: "parent"}, 200)
	probe(start.Nonce+".probe.phishing.test", 3)
	if !strings.Contains(post("result", key, finish, 200), "true") {
		t.Fatal("check failed")
	}
	post("result", key, finish, 410)
	server, e = newTrial(g, dir)
	check(t, e)
	if listDevices(server.state, home)[0].Status != "Verified" {
		t.Fatal("lost verification")
	}
	post(device+"/assign", manager, enrollmentRequest{Revision: server.state.Revision, Profile: "parent"}, 200)
	if listDevices(server.state, home)[0].Status != "Check needed" {
		t.Fatal("stale verification")
	}
	next := invite(device+"/rotate", "")
	post("check", key, enrollmentRequest{}, 403)
	if _, code := server.answer("doh", key, new(dns.Msg).SetQuestion("school.test.", dns.TypeA)); code != 403 {
		t.Fatal("rotated key active")
	}
	post("claim", secret(next), enrollmentRequest{Platform: "android"}, 200)
	rev, _ := json.Marshal(enrollmentRequest{Revision: server.state.Revision})
	if code, _ := request("DELETE", device, manager, string(rev), ""); code != 200 || listDevices(server.state, home)[0].Status != "Revoked" {
		t.Fatal("revoke failed")
	}
	exp := invite(device+"/enrollment", "")
	d := server.state.Devices[exp.ID]
	d.Expires = time.Now().Unix() - 1
	server.state.Devices[exp.ID] = d
	check(t, reg.Save(dir, server.state))
	post("claim", secret(exp), enrollmentRequest{Platform: "apple"}, 410)
	pending := invite(device+"/enrollment", "")
	apply(reg.Change{Action: "access-off", Home: home})
	post("claim", secret(pending), enrollmentRequest{Platform: "openwrt"}, 410)
	if code, _ := request("GET", "devices", manager, "", ""); code != 401 {
		t.Fatal("old key works")
	}
}

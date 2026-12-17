package main

import (
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/skip2/go-qrcode"
	reg "homeshield/internal/registry"
)

//go:embed lab/enrollment.html
var householdPage []byte

//go:embed lab/enrollment.js
var householdJS []byte

//go:embed lab/enrollment.css
var householdCSS []byte

const enrollmentOrigin = "https://dns.home.test:19443"

type enrollmentRequest struct {
	Alias, Profile, Platform, Nonce string
	Revision                        uint64
}
type deviceRow struct {
	ID, Alias, Profile, Assignment, Platform, Status string
	Expires                                          int64
}
type invitation struct {
	ID, Link, QR string
	Expires      int64
}

func listDevices(s reg.State, home string) []deviceRow {
	rows := []deviceRow{}
	for _, id := range slices.Sorted(maps.Keys(s.Devices)) {
		d := s.Devices[id]
		if d.Home != home {
			continue
		}
		status := "Registered"
		switch {
		case d.Revoked:
			status = "Revoked"
		case d.Invitation != "":
			status = "Pending"
			if d.Expires <= time.Now().Unix() {
				status = "Expired"
			}
		case len(d.Keys) > 0:
			status = "Verified"
			for _, k := range d.Keys {
				if !k.Verified {
					status = "Check needed"
				}
			}
		}
		rows = append(rows, deviceRow{id, d.Alias, d.Effective(s.Homes[home]), d.Profile, d.Platform, status, d.Expires})
	}
	slices.SortFunc(rows, func(a, b deviceRow) int { return strings.Compare(strings.ToLower(a.Alias), strings.ToLower(b.Alias)) })
	return rows
}
func (t *trial) enrollmentHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self' https://*.check.test https://*.probe.phishing.test; img-src data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	if r.URL.RawPath != "" || r.URL.RawQuery != "" || "https://"+r.Host != t.origin() {
		w.WriteHeader(404)
		return
	}
	switch r.Method + " " + r.URL.Path {
	case "GET /household", "GET /enroll":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(householdPage)
		return
	case "GET /enrollment.js":
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		w.Write(householdJS)
		return
	case "GET /enrollment.css":
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		w.Write(householdCSS)
		return
	}
	if !strings.HasPrefix(r.URL.Path, "/api/") {
		w.WriteHeader(404)
		return
	}
	if o := r.Header.Get("Origin"); o != "" && o != t.origin() {
		w.WriteHeader(403)
		return
	}
	if !t.allow("web") {
		w.WriteHeader(429)
		return
	}
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || reg.LookupKey(token) == "" {
		w.WriteHeader(401)
		return
	}
	var in enrollmentRequest
	if r.Method != "GET" {
		if r.Header.Get("Content-Type") != "application/json" {
			w.WriteHeader(415)
			return
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048))
		dec.DisallowUnknownFields()
		if dec.Decode(&in) != nil || dec.Decode(new(any)) != io.EOF {
			w.WriteHeader(400)
			return
		}
	}
	out, code := t.enroll(r.Method, r.URL.Path, token, in)
	if code != 200 {
		w.WriteHeader(code)
		return
	}
	if data, ok := out.([]byte); ok {
		w.Header().Set("Content-Disposition", `attachment; filename="HomeShield.mobileconfig"`)
		w.Header().Set("Content-Type", "application/x-apple-aspen-config")
		w.Write(data)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out)
}

// The CLI and web requests share the same serialization and durable commit.
// No HTTP input can set household identity, generated selectors or pass state.
func (t *trial) enroll(method, path, token string, in enrollmentRequest) (any, int) {
	t.operator.Lock()
	defer t.operator.Unlock()
	if t.index.Load() == nil {
		return nil, 503
	}
	s := t.state
	apply := func(c reg.Change) error {
		_, err := t.operateLocked(reg.Request{Op: "apply", Change: c})
		return err
	}
	if method == "POST" && path == "/api/claim" {
		if t.hostedHost != "" && in.Platform != "browser" {
			return nil, 400
		}
		tr := "doh"
		switch in.Platform {
		case "android":
			tr = "dot"
		case "browser", "apple", "openwrt", "companion":
		default:
			return nil, 400
		}
		invite := reg.Digest("invite:" + token)
		for id, d := range s.Devices {
			if d.Invitation != invite || d.Expires <= time.Now().Unix() {
				continue
			}
			selector := reg.Selector()
			c := reg.Change{Action: "claim", Home: d.Home, ID: id, Revision: s.Revision, Transport: tr, Hash: reg.Digest(selector), Invitation: invite, Platform: in.Platform}
			if apply(c) != nil {
				return nil, 409
			}
			endpoint := t.origin() + "/d/" + selector + "/dns-query"
			if tr == "dot" {
				endpoint = selector + ".home.test"
			}
			return map[string]string{"Endpoint": endpoint, "Profile": d.Effective(s.Homes[d.Home]), "Alias": d.Alias}, 200
		}
		return nil, 410
	}
	if method == "POST" && (path == "/api/check" || path == "/api/result" || path == "/api/profile") {
		hash := reg.Digest(token)
		for id, d := range s.Devices {
			for tr, k := range d.Keys {
				if k.Hash != hash {
					continue
				}
				if path == "/api/profile" {
					if d.Platform != "apple" {
						return nil, 403
					}
					return appleProfile(id, token)
				}
				c := reg.Change{Home: d.Home, ID: id, Transport: tr, Revision: s.Revision, Hash: hash}
				if path == "/api/check" {
					reply, err := t.operateLocked(reg.Request{Op: "begin", Change: c})
					if err != nil {
						return nil, 409
					}
					return map[string]string{"Nonce": reply.Nonce}, 200
				}
				t.checksMu.Lock()
				check := t.checks[in.Nonce]
				valid := check != nil && check.hash == hash && check.rev == s.Revision && time.Now().Before(check.until)
				passed := valid && check.positive && check.negative
				if passed {
					delete(t.checks, in.Nonce)
				}
				t.checksMu.Unlock()
				if !valid {
					return nil, 410
				}
				if passed && !k.Verified {
					c.Action = "verified"
					if apply(c) != nil {
						return nil, 409
					}
				}
				return map[string]bool{"Passed": passed}, 200
			}
		}
		return nil, 403
	}
	home := ""
	auth := reg.Digest("manager:" + token)
	for id, h := range s.Homes {
		if subtle.ConstantTimeCompare([]byte(h.Access), []byte(auth)) == 1 {
			home = id
			break
		}
	}
	if home == "" {
		return nil, 401
	}
	if method == "GET" && path == "/api/devices" {
		return map[string]any{"Devices": listDevices(s, home), "Revision": s.Revision}, 200
	}
	if in.Revision != s.Revision {
		return nil, 409
	}
	c := reg.Change{Home: home, Revision: s.Revision}
	if method == "POST" && path == "/api/devices" {
		c.ID = reg.ID()
		c.Alias = strings.TrimSpace(in.Alias)
		c.Profile = in.Profile
		c.Action = "enroll"
	} else {
		parts := strings.Split(path, "/")
		if len(parts) < 4 || parts[2] != "devices" {
			return nil, 404
		}
		c.ID = parts[3]
		d, ok := s.Devices[c.ID]
		if !ok || d.Home != home {
			return nil, 404
		}
		switch {
		case method == "DELETE" && len(parts) == 4:
			c.Action = "revoke"
		case method == "POST" && len(parts) == 5 && parts[4] == "enrollment":
			c.Action = "invite"
		case method == "POST" && len(parts) == 5 && parts[4] == "rotate":
			c.Action = "replace"
		case method == "POST" && len(parts) == 5 && parts[4] == "assign":
			c.Action = "assign"
			c.Profile = in.Profile
		default:
			return nil, 404
		}
	}
	if c.Action == "revoke" || c.Action == "assign" {
		if apply(c) != nil {
			return nil, 409
		}
		return map[string]bool{"Applied": true}, 200
	}
	secret := reg.Selector()
	c.Invitation = reg.Digest("invite:" + secret)
	link := t.origin() + "/enroll#" + secret
	png, err := qrcode.Encode(link, qrcode.Medium, 384)
	if err != nil {
		return nil, 500
	}
	if apply(c) != nil {
		return nil, 409
	}
	return invitation{c.ID, link, base64.StdEncoding.EncodeToString(png), t.state.Devices[c.ID].Expires}, 200
}

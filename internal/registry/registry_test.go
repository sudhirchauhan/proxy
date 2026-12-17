package registry

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLifecycle(t *testing.T) {
	s := Empty()
	h, h2, d := ID(), ID(), ID()
	token := Selector()
	k := LookupKey(token)
	if k == "" || k != Digest(token) || LookupKey(strings.ToUpper(token)) != "" || LookupKey(token[:51]+"b") != "" {
		t.Fatal("selector encoding")
	}
	apply := func(c Change) {
		t.Helper()
		c.Revision = s.Revision
		n, e := s.Apply(c)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = n.Apply(c); e == nil {
			t.Fatal("stale write accepted")
		}
		s = n
	}
	reject := func(c Change) {
		t.Helper()
		c.Revision = s.Revision
		if _, e := s.Apply(c); e == nil {
			t.Fatalf("invalid %s accepted", c.Action)
		}
	}
	for _, id := range []string{h, h2} {
		apply(Change{Action: "household", Home: id, Profile: "parent"})
	}
	apply(Change{Action: "register", Home: h, ID: d, Alias: "Tablet", Profile: "inherit"})
	reject(Change{Action: "register", Home: h, ID: ID(), Alias: "tablet", Profile: "parent"})
	reject(Change{Action: "register", Home: h, ID: ID(), Alias: "new\nline", Profile: "parent"})
	reject(Change{Action: "device-deny", Home: h, ID: d, Deny: []string{"invalid..test"}})
	reject(Change{Action: "assign", Home: h, ID: d, Profile: "unknown"})
	reject(Change{Action: "assign", Home: h2, ID: d, Profile: "parent"})
	reject(Change{Action: "revoke", Home: h2, ID: d})
	issue := Change{Action: "issue", Home: h, ID: d, Transport: "dot", Hash: k}
	apply(issue)
	reject(issue)
	reject(Change{Action: "issue", Home: h, ID: d, Transport: "doh", Hash: k})
	apply(Change{Action: "default", Home: h, Profile: "child"})
	idx, e := s.Compile()
	if e != nil || idx.Active[k].Profile != "child" {
		t.Fatal("default was not inherited")
	}
	old := s
	apply(Change{Action: "revoke", Home: h, ID: d})
	if old.Devices[d].Keys["dot"].Hash != k || s.Retired[k] == 0 {
		t.Fatal("mutated active snapshot or lost tombstone")
	}
	reject(issue)
	dir := filepath.Join(t.TempDir(), "private")
	if Init(dir) != nil || Init(dir) == nil {
		t.Fatal("initialization must be exclusive")
	}
	if Save(dir, s) != nil {
		t.Fatal("save")
	}
	restored, e := Load(dir)
	if e != nil || restored.Retired[k] == 0 {
		t.Fatal("recovery")
	}
	f := filepath.Join(dir, "registry.json")
	b, e := os.ReadFile(f)
	if e != nil || strings.Contains(string(b), token) {
		t.Fatal("secret in registry")
	}
	if os.Chmod(f, 0644) != nil {
		t.Fatal("chmod")
	}
	if _, e = Load(dir); e == nil {
		t.Fatal("readable registry accepted")
	}
	os.Chmod(f, 0600)
	os.WriteFile(f, []byte("{}"), 0600)
	if _, e = Load(dir); e == nil {
		t.Fatal("bad revision accepted")
	}
}

// Package registry implements the owner-local, synthetic DNS trial.
package registry

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"maps"
	"regexp"
	"strings"
	"time"
	"unicode"
)

type State struct {
	Version  int
	Revision uint64
	Homes    map[string]Home
	Devices  map[string]Device
	Retired  map[string]uint64
}
type Home struct {
	Access  string `json:",omitempty"`
	Profile string
	Deny    []string
}
type Device struct {
	Invitation           string `json:",omitempty"`
	Expires              int64  `json:",omitempty"`
	Platform             string `json:",omitempty"`
	Revoked              bool   `json:",omitempty"`
	Home, Alias, Profile string
	Deny                 []string
	Keys                 map[string]Key
}
type Key struct {
	Hash       string
	Generation uint64
	Verified   bool `json:",omitempty"`
}
type Binding struct {
	Platform           string
	Transport, Profile string
	Deny               []string
}
type Index struct {
	Revision uint64
	Active   map[string]Binding
}
type Change struct {
	Invitation, Platform                              string
	Revision                                          uint64
	Action, Home, ID, Alias, Profile, Transport, Hash string
	Deny                                              []string
}

func Empty() State {
	return State{1, 1, map[string]Home{}, map[string]Device{}, map[string]uint64{}}
}
func ID() string {
	var b [16]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

var encoding = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

func Selector() string {
	var b [32]byte
	rand.Read(b[:])
	return encoding.EncodeToString(b[:])
}
func Digest(v string) string {
	b := sha256.Sum256([]byte(v))
	return hex.EncodeToString(b[:])
}
func LookupKey(s string) string {
	if len(s) != 52 {
		return ""
	}
	b, e := encoding.DecodeString(s)
	if e != nil || encoding.EncodeToString(b) != s {
		return ""
	}
	return Digest(s)
}

var idPattern = regexp.MustCompile("^[0-9a-f]{32}$")
var hashPattern = regexp.MustCompile("^[0-9a-f]{64}$")
var domain = regexp.MustCompile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")

func validList(names []string) bool {
	if len(names) > 100 {
		return false
	}
	for _, n := range names {
		if !strings.HasSuffix(n, ".test") || len(n) > 253 {
			return false
		}
		for _, l := range strings.Split(n, ".") {
			if !domain.MatchString(l) {
				return false
			}
		}
	}
	return true
}
func profileOK(p string) bool { return p == "parent" || p == "child" }
func (d Device) Effective(h Home) string {
	if d.Profile == "inherit" {
		return h.Profile
	}
	return d.Profile
}
func (s State) Compile() (*Index, error) {
	idx := &Index{s.Revision, map[string]Binding{}}
	if s.Version != 1 || s.Revision == 0 || s.Homes == nil || s.Devices == nil || s.Retired == nil {
		return nil, errors.New("invalid registry format")
	}
	used := map[string]bool{}
	for id, h := range s.Homes {
		if h.Access != "" {
			if !hashPattern.MatchString(h.Access) || used[h.Access] {
				return nil, errors.New("invalid household access")
			}
			used[h.Access] = true
		}
		if !idPattern.MatchString(id) || !profileOK(h.Profile) || !validList(h.Deny) {
			return nil, errors.New("invalid household, profile or deny list")
		}
	}
	for hash, r := range s.Retired {
		if !hashPattern.MatchString(hash) || r == 0 || r > s.Revision {
			return nil, errors.New("invalid retired key")
		}
	}
	aliases := map[string]bool{}
	for id, d := range s.Devices {
		h, ok := s.Homes[d.Home]
		if d.Invitation != "" {
			if !hashPattern.MatchString(d.Invitation) || used[d.Invitation] || d.Expires <= 0 || len(d.Keys) > 0 || d.Revoked {
				return nil, errors.New("invalid pending enrollment")
			}
			used[d.Invitation] = true
		} else if d.Expires != 0 || d.Revoked && len(d.Keys) != 0 {
			return nil, errors.New("invalid device state")
		}
		if !ok || !idPattern.MatchString(id) || !profileOK(d.Effective(h)) || !validList(d.Deny) || d.Keys == nil {
			return nil, errors.New("invalid device, profile or deny list")
		}
		a := d.Home + strings.ToLower(d.Alias)
		if aliases[a] || len(d.Alias) > 80 || strings.TrimSpace(d.Alias) != d.Alias || d.Alias == "" || strings.IndexFunc(d.Alias, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
			return nil, errors.New("invalid or duplicate device alias")
		}
		aliases[a] = true
		for t, k := range d.Keys {
			_, exists := idx.Active[k.Hash]
			if (t != "dot" && t != "doh") || !hashPattern.MatchString(k.Hash) || exists || s.Retired[k.Hash] != 0 || k.Generation == 0 || k.Generation > s.Revision {
				return nil, errors.New("invalid, reused or retired key")
			}
			idx.Active[k.Hash] = Binding{d.Platform, t, d.Effective(h), append(append([]string{}, h.Deny...), d.Deny...)}
		}
	}
	return idx, nil
}

// Apply builds a new snapshot without mutating the one serving readers.
func (s State) Apply(c Change) (State, error) {
	if c.Revision != s.Revision {
		return s, errors.New("stale revision, review the change again")
	}
	n := State{1, s.Revision + 1, maps.Clone(s.Homes), maps.Clone(s.Devices), maps.Clone(s.Retired)}
	h, home := s.Homes[c.Home]
	d, found := s.Devices[c.ID]
	if c.Action != "household" && !home {
		return s, errors.New("unknown household")
	}
	switch c.Action {
	case "household":
		if home {
			return s, errors.New("household already exists")
		}
		n.Homes[c.Home] = Home{Profile: c.Profile}
	case "access", "access-off":
		h.Access = c.Hash
		n.Homes[c.Home] = h
		for id, dev := range n.Devices {
			if dev.Home == c.Home && dev.Invitation != "" {
				dev.Invitation = ""
				dev.Expires = 0
				n.Devices[id] = dev
			}
		}
	case "default":
		h.Profile = c.Profile
		n.Homes[c.Home] = h
	case "household-deny":
		h.Deny = c.Deny
		n.Homes[c.Home] = h
	case "register", "enroll":
		if found {
			return s, errors.New("device already exists")
		}
		d = Device{Home: c.Home, Alias: c.Alias, Profile: c.Profile, Keys: map[string]Key{}}
		if c.Action == "enroll" {
			d.invite(c.Invitation)
		}
		n.Devices[c.ID] = d
	default:
		if !found || d.Home != c.Home {
			return s, errors.New("device unavailable in this household")
		}
		d.Keys = maps.Clone(d.Keys)
		switch c.Action {
		case "assign":
			d.Profile = c.Profile
		case "device-deny":
			d.Deny = c.Deny
		case "invite", "replace":
			if len(d.Keys) > 0 && c.Action != "replace" {
				return s, errors.New("rotate active credentials explicitly")
			}
			d.retire(n)
			d.invite(c.Invitation)
		case "verified":
			k, ok := d.Keys[c.Transport]
			if !ok || k.Hash != c.Hash {
				return s, errors.New("inactive credential")
			}
			k.Verified = true
			d.Keys[c.Transport] = k
		case "issue", "rotate", "claim":
			if c.Action == "claim" && (d.Invitation == "" || d.Invitation != c.Invitation || d.Expires <= time.Now().Unix()) {
				return s, errors.New("invalid invitation")
			}
			d.Invitation = ""
			d.Expires = 0
			d.Revoked = false
			d.Platform = c.Platform
			old, active := d.Keys[c.Transport]
			if active != (c.Action == "rotate") {
				return s, errors.New("use issue for new settings or rotate for existing settings")
			}
			if active {
				n.Retired[old.Hash] = n.Revision
			}
			d.Keys[c.Transport] = Key{Hash: c.Hash, Generation: n.Revision}
		case "revoke":
			d.retire(n)
			d.Invitation = ""
			d.Expires = 0
			d.Revoked = true
		default:
			return s, errors.New("unknown device operation")
		}
		n.Devices[c.ID] = d
	}
	if c.Action == "assign" || c.Action == "device-deny" || c.Action == "default" || c.Action == "household-deny" {
		for id, dev := range n.Devices {
			if dev.Home != c.Home || c.ID != "" && id != c.ID {
				continue
			}
			dev.Keys = maps.Clone(dev.Keys)
			for tr, k := range dev.Keys {
				k.Verified = false
				dev.Keys[tr] = k
			}
			n.Devices[id] = dev
		}
	}
	_, err := n.Compile()
	if err != nil {
		return s, err
	}
	return n, nil
}

func (d *Device) invite(hash string) {
	d.Invitation = hash
	d.Expires = time.Now().Add(15 * time.Minute).Unix()
	d.Revoked = false
	d.Platform = ""
}
func (d *Device) retire(s State) {
	for _, k := range d.Keys {
		s.Retired[k.Hash] = s.Revision
	}
	clear(d.Keys)
}

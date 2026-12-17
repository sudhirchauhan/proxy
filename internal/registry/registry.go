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
	Profile string
	Deny    []string
}
type Device struct {
	Home, Alias, Profile string
	Deny                 []string
	Keys                 map[string]Key
}
type Key struct {
	Hash       string
	Generation uint64
}
type Binding struct {
	Transport, Profile string
	Deny               []string
}
type Index struct {
	Revision uint64
	Active   map[string]Binding
}
type Change struct {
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
	for id, h := range s.Homes {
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
			idx.Active[k.Hash] = Binding{t, d.Effective(h), append(append([]string{}, h.Deny...), d.Deny...)}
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
	case "default":
		h.Profile = c.Profile
		n.Homes[c.Home] = h
	case "household-deny":
		h.Deny = c.Deny
		n.Homes[c.Home] = h
	case "register":
		if found {
			return s, errors.New("device already exists")
		}
		n.Devices[c.ID] = Device{Home: c.Home, Alias: c.Alias, Profile: c.Profile, Keys: map[string]Key{}}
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
		case "issue", "rotate":
			old, active := d.Keys[c.Transport]
			if active != (c.Action == "rotate") {
				return s, errors.New("use issue for new settings or rotate for existing settings")
			}
			if active {
				n.Retired[old.Hash] = n.Revision
			}
			d.Keys[c.Transport] = Key{c.Hash, n.Revision}
		case "revoke":
			if len(d.Keys) == 0 {
				return s, errors.New("no active settings")
			}
			for _, k := range d.Keys {
				n.Retired[k.Hash] = n.Revision
			}
			clear(d.Keys)
		default:
			return s, errors.New("unknown device operation")
		}
		n.Devices[c.ID] = d
	}
	_, err := n.Compile()
	if err != nil {
		return s, err
	}
	return n, nil
}

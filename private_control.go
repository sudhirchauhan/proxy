package main

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/miekg/dns"
	reg "homeshield/internal/registry"
)

type trial struct {
	hostedHost string
	operator   sync.Mutex
	g          *gateway
	dir        string
	index      atomic.Pointer[reg.Index]
	// Single writer. DNS queries only need the immutable index.
	state    reg.State
	checksMu sync.Mutex
	checks   map[string]*challenge
	limitMu  sync.Mutex
	limits   map[string]bucket
	slots    chan struct{}
}
type challenge struct {
	hash               string
	rev                uint64
	until              time.Time
	positive, negative bool
}

func newTrial(g *gateway, dir string) (*trial, error) {
	s, e := reg.Load(dir)
	if e != nil {
		return nil, e
	}
	idx, e := s.Compile()
	if e != nil {
		return nil, e
	}
	t := &trial{g: g, dir: dir, state: s, checks: map[string]*challenge{}, limits: map[string]bucket{}, slots: make(chan struct{}, 64)}
	t.index.Store(idx)
	return t, nil
}

// Serialize operator requests over a private Unix socket. Hold the directory
// lock for the server lifetime so a second process cannot publish stale state.
func (t *trial) control(listener net.Listener, lock *os.File) {
	defer lock.Close()
	for {
		c, e := listener.Accept()
		if e != nil {
			t.index.Store(nil)
			return
		}
		c.SetDeadline(time.Now().Add(3 * time.Second))
		var r reg.Request
		if json.NewDecoder(io.LimitReader(c, 65536)).Decode(&r) == nil {
			reply, err := t.operate(r)
			if err != nil {
				reply.Error = err.Error()
			}
			json.NewEncoder(c).Encode(reply)
		}
		c.Close()
	}
}
func (t *trial) operate(r reg.Request) (reg.Reply, error) {
	t.operator.Lock()
	defer t.operator.Unlock()
	return t.operateLocked(r)
}

func (t *trial) operateLocked(r reg.Request) (reg.Reply, error) {
	var out reg.Reply
	if t.index.Load() == nil {
		return out, errors.New("private DNS suspended after storage failure")
	}
	switch r.Op {
	case "read":
		out.State = t.state
	case "validate", "apply":
		disk, e := reg.Load(t.dir)
		if e != nil || !reflect.DeepEqual(disk, t.state) {
			t.index.Store(nil)
			return out, errors.New("registry inconsistent, check storage")
		}
		if r.Op == "validate" {
			out.State = t.state
			break
		}
		next, e := t.state.Apply(r.Change)
		if e != nil {
			return out, e
		}
		idx, e := next.Compile()
		if e != nil {
			return out, e
		}
		if reg.Save(t.dir, next) != nil {
			t.index.Store(nil)
			return out, errors.New("storage failure, DNS suspended until recovery")
		}
		// Editing one device must not cancel another device's enrollment.
		// Carry a check forward only if its credential and policy are unchanged.
		t.checksMu.Lock()
		prev := t.index.Load()
		now := time.Now()
		for nonce, check := range t.checks {
			binding, ok := idx.Active[check.hash]
			if !ok || !now.Before(check.until) || !reflect.DeepEqual(prev.Active[check.hash], binding) {
				delete(t.checks, nonce)
				continue
			}
			check.rev = idx.Revision
		}
		t.state = next
		t.index.Store(idx)
		t.checksMu.Unlock()
		t.limitMu.Lock()
		for key := range t.limits {
			if _, ok := idx.Active[key]; key != "" && !ok {
				delete(t.limits, key)
			}
		}
		t.limitMu.Unlock()
		out.State = next
	case "begin", "result":
		t.checksMu.Lock()
		defer t.checksMu.Unlock()
		now := time.Now()
		for id, p := range t.checks {
			if !now.Before(p.until) {
				delete(t.checks, id)
			}
		}
		if r.Op == "begin" {
			c := r.Change
			d, ok := t.state.Devices[c.ID]
			k, active := d.Keys[c.Transport]
			if !ok || !active || d.Home != c.Home || c.Revision != t.state.Revision {
				return out, errors.New("settings unavailable")
			}
			if len(t.checks) >= 64 {
				return out, errors.New("too many checks")
			}
			out.Nonce = reg.ID()
			t.checks[out.Nonce] = &challenge{hash: k.Hash, rev: t.state.Revision, until: now.Add(time.Minute)}
		} else {
			p := t.checks[r.Nonce]
			delete(t.checks, r.Nonce)
			out.Passed = p != nil && p.positive && p.negative && p.rev == t.state.Revision
		}
	default:
		return out, errors.New("unknown operator request")
	}
	return out, nil
}

// Both probes require the expected route. Reserved names never reach recursion.
func (t *trial) probe(idx *reg.Index, hash string, q *dns.Msg, p profile, s *snapshot) *dns.Msg {
	n := strings.ToLower(q.Question[0].Name)
	nonce, tail, _ := strings.Cut(n, ".")
	if !strings.HasSuffix(n, ".check.test.") && !strings.HasSuffix(n, ".probe.phishing.test.") {
		return nil
	}
	refuse := new(dns.Msg).SetRcode(q, dns.RcodeRefused)
	t.checksMu.Lock()
	defer t.checksMu.Unlock()
	c := t.checks[nonce]
	if c == nil || c.hash != hash || c.rev != idx.Revision || !time.Now().Before(c.until) {
		return refuse
	}
	switch tail {
	case "check.test.":
		if s.blocked(p, n, time.Now()) {
			return refuse
		}
		a := new(dns.Msg).SetReply(q)
		h := dns.RR_Header{Name: q.Question[0].Name, Rrtype: q.Question[0].Qtype, Class: dns.ClassINET}
		if h.Rrtype == dns.TypeA {
			a.Answer = []dns.RR{&dns.A{Hdr: h, A: net.IPv4(192, 0, 2, 99)}}
		} else {
			a.Answer = []dns.RR{&dns.AAAA{Hdr: h, AAAA: net.ParseIP("2001:db8::99")}}
		}
		c.positive = true
		return a
	case "probe.phishing.test.":
		if s.blocked(p, n, time.Now()) {
			c.negative = true
			return new(dns.Msg).SetRcode(q, dns.RcodeNameError)
		}
	}
	return refuse
}

func startPrivate(g *gateway, dir, lab string) error {
	if !reg.Private(dir) {
		return errors.New("invalid private directory")
	}
	lock, e := os.Open(dir)
	if e != nil {
		return e
	}
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		lock.Close()
		return errors.New("registry already active")
	}
	t, e := newTrial(g, dir)
	if e != nil {
		return e
	}
	path := filepath.Join(dir, "operator.sock")
	if f, err := os.Lstat(path); err == nil && f.Mode()&os.ModeSocket != 0 {
		os.Remove(path)
	}
	listener, e := net.Listen("unix", path)
	if e != nil {
		return e
	}
	if e = os.Chmod(path, 0600); e != nil {
		return e
	}
	if e = t.listen(lab); e != nil {
		return e
	}
	go t.control(listener, lock)
	return nil
}

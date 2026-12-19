package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

type schedule struct{ Category, Start, End string }
type profile struct {
	Revoked                       bool
	Categories, Block, AllowExact []string
	Quiet                         *schedule
}
type snapshot struct {
	devices map[string]profile
	feed    map[string]domainSet
}

var ist = time.FixedZone("IST", 19800)
var label = regexp.MustCompile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")

func decode(path string, v any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err = d.Decode(v); err != nil {
		return err
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}

func valid(names []string) bool {
	for _, name := range names {
		if len(name) > 253 {
			return false
		}
		for _, l := range strings.Split(name, ".") {
			if !label.MatchString(l) {
				return false
			}
		}
	}
	return true
}

type domainSet map[string]bool

// Match whole labels only, with lookup cost independent of feed size.
func (set domainSet) matches(name string) bool {
	for {
		if set[name] {
			return true
		}
		_, suffix, found := strings.Cut(name, ".")
		if !found {
			return false
		}
		name = suffix
	}
}

func load(dir string) (*snapshot, error) {
	var raw map[string][]string
	if err := decode(dir+"/feed.json", &raw); err != nil {
		return nil, err
	}
	feed := make(map[string]domainSet)
	for k, list := range raw {
		if !valid(list) {
			return nil, errors.New("invalid domain")
		}
		set := make(domainSet, len(list))
		for _, name := range list {
			set[name] = true
		}
		feed[k] = set
	}
	return withPolicy(dir, feed)
}

func withPolicy(dir string, feed map[string]domainSet) (*snapshot, error) {
	s := &snapshot{feed: feed}
	if err := decode(dir+"/policy.json", &s.devices); err != nil {
		return nil, err
	}
	for _, key := range []string{"malware", "phishing", "ads", "tracker", "gambling", "adult", "social"} {
		if len(s.feed[key]) == 0 {
			return nil, errors.New("incomplete feed")
		}
	}
	for _, id := range []string{"parent", "child"} {
		p, ok := s.devices[id]
		if !ok || !valid(p.Block) || !valid(p.AllowExact) {
			return nil, errors.New("invalid profile")
		}
		for _, c := range p.Categories {
			if len(s.feed[c]) == 0 {
				return nil, errors.New("missing category")
			}
		}
		if q := p.Quiet; q != nil {
			for _, v := range []string{q.Start, q.End} {
				t, e := time.Parse("15:04", v)
				if e != nil || t.Format("15:04") != v {
					return nil, errors.New("invalid clock")
				}
			}
			if q.Start == q.End || len(s.feed[q.Category]) == 0 {
				return nil, errors.New("invalid schedule")
			}
		}
	}
	if s.blocked(s.devices["parent"], "school.test.", time.Now()) {
		return nil, errors.New("control blocked")
	}
	return s, nil
}

func matches(name string, list []string) bool {
	for _, d := range list {
		if name == d || strings.HasSuffix(name, "."+d) {
			return true
		}
	}
	return false
}

func (s *snapshot) category(c, n string) bool {
	l := live.Load()
	return s.feed[c].matches(n) || l != nil && l.Categories[c].matches(n)
}

func (s *snapshot) blocked(p profile, domain string, now time.Time) bool {
	n := strings.TrimSuffix(strings.ToLower(domain), ".")
	if l := live.Load(); l != nil && l.Threat.matches(n) {
		return true
	}
	if s.feed["malware"].matches(n) || s.feed["phishing"].matches(n) || matches(n, p.Block) {
		return true
	}
	if q := p.Quiet; q != nil && s.category(q.Category, n) {
		t := now.In(ist).Format("15:04")
		if q.Start < q.End && t >= q.Start && t < q.End || q.Start > q.End && (t >= q.Start || t < q.End) {
			return true
		}
	}
	for _, a := range p.AllowExact {
		if n == a {
			return false
		}
	}
	for _, c := range p.Categories {
		if l := live.Load(); l != nil && (c == "ads" || c == "tracker") && l.Privacy.matches(n) {
			return true
		}
		if s.category(c, n) {
			return true
		}
	}
	return false
}

type gateway struct {
	home     *homeServer
	current  atomic.Pointer[snapshot]
	upstream string
	standby  string
}

func (g *gateway) answer(id string, r *dns.Msg) *dns.Msg {
	fail := func(code int) *dns.Msg { return new(dns.Msg).SetRcode(r, code) }
	s := g.current.Load()
	p, ok := s.devices[id]
	if !ok || p.Revoked {
		return fail(dns.RcodeRefused)
	}
	return g.resolve(s, p, r)
}
func (g *gateway) resolve(s *snapshot, p profile, r *dns.Msg) *dns.Msg {
	fail := func(code int) *dns.Msg { return new(dns.Msg).SetRcode(r, code) }
	if len(r.Question) != 1 || r.Opcode != dns.OpcodeQuery || r.Response {
		return fail(dns.RcodeFormatError)
	}
	q := r.Question[0]
	if q.Qclass != dns.ClassINET || q.Qtype == dns.TypeAXFR || q.Qtype == dns.TypeIXFR {
		return fail(dns.RcodeRefused)
	}
	now := time.Now()
	if s.blocked(p, q.Name, now) {
		return fail(dns.RcodeNameError)
	}
	// Rebuild to drop client-supplied metadata and prevent DNSSEC checking bypass.
	query := new(dns.Msg).SetQuestion(q.Name, q.Qtype)
	if opt := r.IsEdns0(); opt != nil {
		query.SetEdns0(1232, opt.Do())
	}
	a, err := exchange(g.upstream, query)
	// Only retry transport failures. Never retry a policy or DNSSEC response.
	if err != nil && g.standby != "" {
		a, err = exchange(g.standby, query)
	}
	if err != nil {
		return fail(dns.RcodeServerFailure)
	}
	for _, rr := range a.Answer {
		if c, ok := rr.(*dns.CNAME); ok && s.blocked(p, c.Target, now) {
			return fail(dns.RcodeNameError)
		}
	}
	a.Id = r.Id
	return a
}

func main() {
	dir := flag.String("dir", "lab", "directory containing feed and policy")
	private := flag.String("private", "", "owner-only M2 registry directory")
	hosted := flag.Bool("hosted", false, "disposable HTTPS trial behind Render's edge")
	home := flag.String("home", "", "Standalone private data directory")
	flag.Parse()
	if *home != "" {
		log.Fatal(startHome(*home))
	}
	g := gateway{upstream: "127.0.0.1:15353", standby: os.Getenv("HS_STANDBY")}
	s, e := load(*dir)
	if e != nil {
		log.Fatal(e)
	}
	g.current.Store(s)
	if *hosted {
		if *private != "" {
			log.Fatal("choose one trial mode")
		}
		log.Fatal(serveHosted(&g, *dir))
	}
	if *private != "" {
		if err := startPrivate(&g, *private, *dir); err != nil {
			log.Fatal(err)
		}
	} else {
		if port := os.Getenv("DEMO_PORT"); port != "" {
			go updateLoop()
			go serveDemo(port, &g)
		}
		for id, port := range map[string]int{"parent": 15351, "child": 15352} {
			handler := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) { _ = w.WriteMsg(g.answer(id, r)) })
			go func() { log.Fatal(dns.ListenAndServe(fmt.Sprintf("127.0.0.1:%d", port), "tcp", handler)) }()
		}
	}
	failed := false
	for range time.Tick(time.Second) {
		next, err := load(*dir)
		if err != nil {
			if !failed {
				log.Print("invalid update, retaining previous feed")
			}
			// A broken feed must not delay a valid device revocation.
			if policy, e := withPolicy(*dir, g.current.Load().feed); e == nil {
				g.current.Store(policy)
			}
			failed = true
			continue
		}
		g.current.Store(next)
		failed = false
	}
}

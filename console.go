package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	_ "github.com/lib/pq"
	"github.com/miekg/dns"
)

//go:embed lab/console.html
var consoleHTML []byte

type device struct{ Name, Profile, Hash string }
type settings struct {
	LAN         string
	Assignments map[string]string
	Revision    int
	Profiles    map[string]profile
	Devices     map[string]device
}
type console struct {
	mu          sync.RWMutex
	state       settings
	db          *sql.DB
	key         string
	g           *gateway
	slots       chan struct{}
	lastRefresh time.Time
}

func (c *console) open(url string) error {
	if url == "" {
		return nil
	}
	db, err := sql.Open("postgres", url)
	if err != nil {
		return err
	}
	db.SetMaxOpenConns(2)
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	_, err = db.ExecContext(ctx, "CREATE TABLE IF NOT EXISTS dns_settings (id integer PRIMARY KEY, revision integer NOT NULL, config jsonb NOT NULL)")
	if err != nil {
		return err
	}
	raw, _ := json.Marshal(c.state)
	_, err = db.ExecContext(ctx, "INSERT INTO dns_settings VALUES (1,0,$1) ON CONFLICT DO NOTHING", string(raw))
	if err != nil {
		return err
	}
	var data []byte
	if err = db.QueryRowContext(ctx, "SELECT config FROM dns_settings WHERE id=1").Scan(&data); err != nil {
		return err
	}
	c.db = db
	var saved settings
	if err = json.Unmarshal(data, &saved); err != nil {
		return err
	}
	c.state = saved
	return nil
}

func mountConsole(m *http.ServeMux, g *gateway) *console {
	c := &console{key: os.Getenv("ADMIN_KEY"), g: g, slots: make(chan struct{}, 32)}
	c.state = settings{Profiles: g.current.Load().devices, Devices: map[string]device{}}
	if g.home != nil {
		c.state.LAN = "family"
		c.state.Assignments = map[string]string{}
		var saved settings
		if err := decode(filepath.Join(g.home.Dir, "settings.json"), &saved); err == nil {
			if _, ok := saved.Profiles[saved.LAN]; !ok || saved.Devices == nil || saved.Assignments == nil {
				log.Fatal("incomplete settings.json")
			}
			c.state = saved
		} else if !os.IsNotExist(err) {
			log.Fatal("cannot read settings.json")
		}
	} else if err := c.open(os.Getenv("DATABASE_URL")); err != nil {
		log.Fatal("settings store unavailable")
	}
	// Add missing defaults without overwriting existing household rules.
	profiles := map[string]profile{
		"essential": {},
		"privacy":   {Categories: []string{"ads", "tracker"}},
		"family":    {Categories: []string{"ads", "tracker", "adult", "gambling"}},
		"custom":    {},
	}
	for name, p := range c.state.Profiles {
		profiles[name] = p
	}
	c.state.Profiles = profiles
	m.HandleFunc("GET /console", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if g.home != nil {
			page := strings.NewReplacer("the ADMIN_KEY from your Render service’s Environment page", "the contents of admin.key in your private data directory", "Public lab", "Home", "Try the public DNS comparison", "HomeShield standalone", "The public lab keeps its own example policies.", "", "and Unbound", "and configured resolver", "the Render hostname", "the upstream hostname", "which Render cannot expose on port 853", "with a publicly trusted certificate on port 853").Replace(string(consoleHTML))
			io.WriteString(w, page)
		} else {
			w.Write(consoleHTML)
		}
	})
	m.HandleFunc("POST /manage", c.manage)
	m.HandleFunc("/d/{token}/dns-query", c.doh)
	return c
}

func digest(t string) string { v := sha256.Sum256([]byte(t)); return hex.EncodeToString(v[:]) }
func randomID(n int) string {
	v := make([]byte, n)
	if _, err := rand.Read(v); err != nil {
		panic(err)
	}
	return hex.EncodeToString(v)
}

type change struct {
	Action, ID, Name, Profile, Domain string
	Revision                          int
	Policy                            profile
}

func validPolicy(p profile) bool {
	if p.Revoked || len(p.Block)+len(p.AllowExact) > 500 {
		return false
	}
	for _, list := range [][]string{p.Block, p.AllowExact} {
		for _, n := range list {
			if !valid([]string{n}) || !strings.Contains(n, ".") {
				return false
			}
		}
	}
	for _, a := range p.AllowExact {
		if matches(a, p.Block) {
			return false
		}
	}
	for _, cat := range p.Categories {
		if !slices.Contains([]string{"adult", "gambling", "social", "ads", "tracker"}, cat) {
			return false
		}
	}
	if q := p.Quiet; q != nil {
		if q.Category != "social" || q.Start == q.End {
			return false
		}
		for _, t := range []string{q.Start, q.End} {
			if _, err := time.Parse("15:04", t); err != nil || len(t) != 5 {
				return false
			}
		}
	}
	return true
}

// Serialize writes and publish only after the database accepted this revision.
func (c *console) apply(ctx context.Context, x change) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if x.Revision != c.state.Revision {
		return "", errors.New("Settings changed. Reload before editing.")
	}
	data, _ := json.Marshal(c.state)
	var next settings
	if err := json.Unmarshal(data, &next); err != nil {
		return "", errors.New("Invalid settings")
	}
	d, exists := next.Devices[x.ID]
	token := ""
	if _, ok := next.Profiles[x.Profile]; !ok {
		return "", errors.New("Select a profile")
	}
	switch x.Action {
	case "lan", "unmap":
		if c.g.home == nil {
			return "", errors.New("Standalone only")
		}
		if x.ID == "" && x.Action == "lan" {
			next.LAN = x.Profile
			break
		}
		ip, err := netip.ParseAddr(x.ID)
		if err != nil || !c.g.home.permits(netip.AddrPortFrom(ip, 53).String()) {
			return "", errors.New("Enter an IP in the configured client network")
		}
		if x.Action == "unmap" {
			delete(next.Assignments, ip.String())
		} else {
			next.Assignments[ip.String()] = x.Profile
		}
	case "policy":
		if !validPolicy(x.Policy) {
			return "", errors.New("Check domains, rule conflicts and schedule times.")
		}
		next.Profiles[x.Profile] = x.Policy
	case "add", "assign", "rotate", "revoke":
		if x.Action != "add" && !exists {
			return "", errors.New("Device unavailable")
		}
		if x.Action == "add" {
			if len(next.Devices) >= 100 || strings.TrimSpace(x.Name) == "" || len(x.Name) > 80 {
				return "", errors.New("Check device name or 100-device limit")
			}
			x.ID = randomID(12)
			d = device{Name: strings.TrimSpace(x.Name), Profile: x.Profile}
		}
		if x.Action == "assign" {
			d.Profile = x.Profile
		}
		if x.Action == "add" || x.Action == "rotate" {
			token = randomID(32)
			d.Hash = digest(token)
		}
		if x.Action == "revoke" {
			delete(next.Devices, x.ID)
		} else {
			next.Devices[x.ID] = d
		}
	default:
		return "", errors.New("Unknown operation")
	}
	next.Revision++
	if c.db != nil {
		raw, _ := json.Marshal(next)
		res, e := c.db.ExecContext(ctx, "UPDATE dns_settings SET config=$1,revision=$2 WHERE id=1 AND revision=$3", string(raw), next.Revision, x.Revision)
		if e != nil {
			return "", errors.New("Database write failed. No change applied.")
		}
		if count, e := res.RowsAffected(); e != nil || count != 1 {
			return "", errors.New("Database revision changed. Restart this instance.")
		}
	}
	if c.g.home != nil {
		raw, err := json.Marshal(next)
		if err != nil || writeFile(filepath.Join(c.g.home.Dir, "settings.json"), raw) != nil {
			return "", errors.New("Failed to save settings")
		}
	}
	c.state = next
	return token, nil
}

func (c *console) manage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if len(c.key) < 32 || subtle.ConstantTimeCompare([]byte("Bearer "+c.key), []byte(r.Header.Get("Authorization"))) != 1 {
		http.Error(w, "Check the operator key.", 401)
		return
	}
	var x change
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 65536))
	dec.DisallowUnknownFields()
	if dec.Decode(&x) != nil || dec.Decode(new(any)) != io.EOF {
		http.Error(w, "Invalid request", 400)
		return
	}
	out := map[string]any{}
	switch x.Action {
	case "read":
	case "refresh":
		c.mu.Lock()
		if updating.Load() || time.Since(c.lastRefresh) < time.Minute {
			c.mu.Unlock()
			http.Error(w, "Wait one minute between updates.", 429)
			return
		}
		c.lastRefresh = time.Now()
		select {
		case trigger <- struct{}{}:
		default:
		}
		c.mu.Unlock()
	case "test", "testNetwork":
		n := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(x.Domain), "."))
		if !publicName(n) && !(valid([]string{n}) && strings.HasSuffix(n, ".test")) {
			http.Error(w, "Enter a domain without a URL or port.", 400)
			return
		}
		if x.Action == "testNetwork" {
			if c.g.home == nil {
				http.Error(w, "Use the console on your DNS server.", 409)
				return
			}
			results := make(map[string]string)
			for _, network := range []string{"udp", "tcp"} {
				client := dns.Client{Net: network, Timeout: 7 * time.Second}
				answer, _, err := client.ExchangeContext(r.Context(), new(dns.Msg).SetQuestion(n+".", dns.TypeA), c.g.home.DNS)
				if err != nil {
					results[network] = "No response"
					continue
				}
				results[network] = dns.RcodeToString[answer.Rcode]
				if answer.Truncated {
					results[network] += " (truncated)"
				}
				for _, record := range answer.Answer {
					if ip, ok := record.(*dns.A); ok {
						results[network] += " " + ip.A.String()
					}
				}
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(results)
			return
		}
		c.mu.RLock()
		p, ok := c.state.Profiles[x.Profile]
		c.mu.RUnlock()
		if !ok {
			http.Error(w, "Unknown profile", 400)
			return
		}
		if !ready(n + ".") {
			http.Error(w, "Live feeds unavailable", 503)
			return
		}
		s := c.g.current.Load()
		a := c.g.resolve(s, p, new(dns.Msg).SetQuestion(n+".", dns.TypeA))
		out["Code"] = dns.RcodeToString[a.Rcode]
		out["Blocked"] = s.blocked(p, n, time.Now())
		var addresses []string
		for _, rr := range a.Answer {
			if ip, ok := rr.(*dns.A); ok {
				addresses = append(addresses, ip.A.String())
			}
		}
		out["Addresses"] = addresses
	default:
		ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
		defer cancel()
		token, e := c.apply(ctx, x)
		if e != nil {
			http.Error(w, e.Error(), 409)
			return
		}
		out["Token"] = token
	}
	c.mu.RLock()
	state := c.state
	c.mu.RUnlock()
	out["State"] = state
	if h := c.g.home; h != nil {
		out["Home"] = h
		out["Stats"] = []uint64{h.Queries.Load(), h.Blocks.Load(), h.Failures.Load()}
	}
	out["Feeds"] = live.Load()
	out["Updating"] = updating.Load()
	out["Failed"] = refreshFailed.Load()
	out["Persistent"] = c.db != nil
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out)
}

func ready(name string) bool {
	l := live.Load()
	return strings.HasSuffix(name, ".test.") || l != nil && time.Since(l.Updated) < 48*time.Hour
}
func (c *console) doh(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	h := digest(r.PathValue("token"))
	c.mu.RLock()
	var p profile
	found := false
	for _, d := range c.state.Devices {
		if d.Hash == h {
			p, found = c.state.Profiles[d.Profile]
			break
		}
	}
	c.mu.RUnlock()
	if !found {
		w.WriteHeader(403)
		return
	}
	select {
	case c.slots <- struct{}{}:
		defer func() { <-c.slots }()
	default:
		w.WriteHeader(429)
		return
	}
	var data []byte
	var err error
	switch r.Method {
	case "POST":
		if r.Header.Get("Content-Type") != "application/dns-message" {
			w.WriteHeader(415)
			return
		}
		data, err = io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	case "GET":
		data, err = base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
	default:
		w.WriteHeader(405)
		return
	}
	var q dns.Msg
	if err != nil || len(data) > 4096 || q.Unpack(data) != nil || q.Response || q.Opcode != dns.OpcodeQuery || len(q.Question) != 1 {
		w.WriteHeader(400)
		return
	}
	n := strings.ToLower(q.Question[0].Name)
	if !ready(n) {
		w.WriteHeader(503)
		return
	}
	a := c.g.resolve(c.g.current.Load(), p, &q)
	wire, err := a.Pack()
	if err != nil {
		w.WriteHeader(500)
		return
	}
	w.Header().Set("Content-Type", "application/dns-message")
	w.Write(wire)
}

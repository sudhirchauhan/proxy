package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

type lists struct {
	Threat, Privacy domainSet `json:"-"`
	ThreatCount     int       `json:"threats"`
	PrivacyCount    int       `json:"privacy"`
	Updated         time.Time `json:"updated"`
}

var live atomic.Pointer[lists]

func parseList(r io.Reader) (domainSet, error) {
	sc := bufio.NewScanner(r)
	count := -1
	names := domainSet{}
	for sc.Scan() {
		n := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(n, "# Number of entries: ") {
			count, _ = strconv.Atoi(strings.TrimPrefix(n, "# Number of entries: "))
		}
		if n == "" || strings.HasPrefix(n, "#") {
			continue
		}
		if !strings.Contains(n, ".") || !valid([]string{n}) || len(names) >= 500000 {
			return nil, errors.New("invalid list entry or size")
		}
		names[n] = true
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if count != len(names) || count < 10000 {
		return nil, fmt.Errorf("entry count %d, expected %d", len(names), count)
	}
	for _, control := range []string{"example.com", "www.npci.org.in", "www.rbi.org.in", "www.india.gov.in", "raw.githubusercontent.com", "school.test"} {
		if names.matches(control) {
			return nil, errors.New("control domain blocked")
		}
	}
	return names, nil
}

func fetchList(name string) (domainSet, error) {
	client := http.Client{Timeout: 45 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Get("https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/" + name + "-onlydomains.txt")
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return nil, errors.New(res.Status)
	}
	limit := &io.LimitedReader{R: res.Body, N: 16 << 20}
	set, err := parseList(limit)
	if limit.N == 0 {
		return nil, errors.New("oversize feed")
	}
	return set, err
}
func refresh() error {
	a, err := fetchList("tif.mini")
	if err != nil {
		return err
	}
	b, err := fetchList("light")
	if err != nil {
		return err
	}
	if old := live.Load(); old != nil && (len(a) < len(old.Threat)/2 || len(b) < len(old.Privacy)/2) {
		return errors.New("feed shrank unexpectedly")
	}
	live.Store(&lists{a, b, len(a), len(b), time.Now().UTC()})
	return nil
}
func updateLoop() {
	for {
		if err := refresh(); err != nil {
			log.Println("feed refresh failed", err)
			time.Sleep(10 * time.Minute)
		} else {
			time.Sleep(8 * time.Hour)
		}
	}
}

// Only store SHA-256 digests of random, high-entropy bearer tokens.
func registry(raw string) (map[string]string, error) {
	var ids map[string]string
	if raw == "" {
		return nil, nil
	}
	if err := json.Unmarshal([]byte(raw), &ids); err != nil {
		return nil, errors.New("invalid device registry")
	}
	for hash, id := range ids {
		if _, e := hex.DecodeString(hash); e != nil || len(hash) != 64 || (id != "parent" && id != "child") {
			return nil, errors.New("invalid device entry")
		}
	}
	return ids, nil
}
func authorized(ids map[string]string, auth, id string) bool {
	token, ok := strings.CutPrefix(auth, "Bearer ")
	digest := sha256.Sum256([]byte(token))
	return ok && len(token) >= 32 && id != "" && ids[hex.EncodeToString(digest[:])] == id
}
func publicName(name string) bool {
	n := strings.TrimSuffix(strings.ToLower(name), ".")
	if _, e := netip.ParseAddr(n); e == nil {
		return false
	}
	return strings.Contains(n, ".") && valid([]string{n}) && !matches(n, []string{"test", "fixture", "localhost", "local", "internal", "arpa", "invalid", "example", "onion"})
}

func feedStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(live.Load())
}
func devices() map[string]string {
	ids, e := registry(os.Getenv("DEVICE_HASHES"))
	if e != nil {
		log.Fatal(e)
	}
	return ids
}

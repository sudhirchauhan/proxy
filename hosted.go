package main

import (
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"time"

	"github.com/miekg/dns"
	reg "homeshield/internal/registry"
)

// Only the dedicated Render service may terminate TLS before the gateway.
// Never derive enrollment links from client-supplied forwarding headers.
var renderHost = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,61}[a-z0-9]\.onrender\.com$`)

func (t *trial) origin() string {
	if t.hostedHost != "" {
		return "https://" + t.hostedHost
	}
	return enrollmentOrigin
}

func newHosted(g *gateway, dir, host, key string) (*trial, error) {
	if !renderHost.MatchString(host) || reg.LookupKey(key) == "" {
		return nil, errors.New("hosted trial requires a Render hostname and a valid TRIAL_MANAGER_KEY")
	}
	if err := reg.Init(dir); err != nil {
		return nil, err
	}
	t, err := newTrial(g, dir)
	if err != nil {
		return nil, err
	}
	t.hostedHost = host
	home := reg.ID()
	for _, c := range []reg.Change{
		{Action: "household", Home: home, Profile: "parent"},
		{Action: "access", Home: home, Hash: reg.Digest("manager:" + key)},
	} {
		c.Revision = t.state.Revision
		if _, err = t.operate(reg.Request{Op: "apply", Change: c}); err != nil {
			return nil, err
		}
	}
	return t, nil
}

func serveHosted(g *gateway, lab string) error {
	port, err := strconv.ParseUint(os.Getenv("PORT"), 10, 16)
	if err != nil || port == 0 {
		return errors.New("invalid PORT")
	}
	t, err := newHosted(g, filepath.Join(lab, "hosted-state"), os.Getenv("RENDER_EXTERNAL_HOSTNAME"), os.Getenv("TRIAL_MANAGER_KEY"))
	os.Unsetenv("TRIAL_MANAGER_KEY")
	if err != nil {
		return err
	}
	l, err := net.Listen("tcp", ":"+strconv.Itoa(int(port)))
	if err != nil {
		return err
	}
	server := &http.Server{Handler: t, ReadTimeout: 5 * time.Second, WriteTimeout: 8 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192, ErrorLog: log.New(io.Discard, "", 0)}
	return server.Serve(bounded{l, make(chan struct{}, 64)})
}

func (t *trial) healthy() bool {
	if t.index.Load() == nil {
		return false
	}
	a := t.g.answer("parent", new(dns.Msg).SetQuestion("school.test.", dns.TypeA))
	if a.Rcode != dns.RcodeSuccess || len(a.Answer) != 1 {
		return false
	}
	ip, ok := a.Answer[0].(*dns.A)
	return ok && ip.A.String() == "192.0.2.1"
}

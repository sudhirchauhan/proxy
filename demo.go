package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/miekg/dns"
)

//go:embed lab/demo.html
var page []byte

func serveDemo(port string, g *gateway) {
	cert, e := os.ReadFile("cert.pem")
	if e != nil {
		log.Fatal(e)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(cert) {
		log.Fatal("missing lab certificate")
	}
	client := http.Client{Timeout: 4 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "parent.home.test"}, ForceAttemptHTTP2: true}}
	send := func(id string, q *dns.Msg) ([]byte, error) {
		wire, e := q.Pack()
		if e != nil {
			return nil, e
		}
		res, e := client.Post("https://127.0.0.1:18443/"+id+"/dns-query", "application/dns-message", bytes.NewReader(wire))
		if e != nil {
			return nil, e
		}
		defer res.Body.Close()
		if res.StatusCode != 200 {
			return nil, io.ErrUnexpectedEOF
		}
		return io.ReadAll(io.LimitReader(res.Body, 65535))
	}
	mux := http.NewServeMux()
	mountConsole(mux, g)
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(page)
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		data, e := send("parent", new(dns.Msg).SetQuestion("school.test.", dns.TypeA))
		var a dns.Msg
		if e != nil || a.Unpack(data) != nil || len(a.Answer) == 0 {
			w.WriteHeader(503)
			return
		}
		w.Write([]byte("ok"))
	})
	ids := devices()
	mux.HandleFunc("GET /feeds", feedStatus)
	slots := make(chan struct{}, 16)
	mux.HandleFunc("/{id}/dns-query", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if id != "parent" && id != "child" {
			http.NotFound(w, r)
			return
		}
		var data []byte
		var err error
		switch r.Method {
		case "GET":
			data, err = base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
		case "POST":
			if r.Header.Get("Content-Type") != "application/dns-message" {
				w.WriteHeader(415)
				return
			}
			data, err = io.ReadAll(http.MaxBytesReader(w, r.Body, 1024))
		default:
			w.WriteHeader(405)
			return
		}
		var q dns.Msg
		if err != nil || len(data) > 1024 || q.Unpack(data) != nil || len(q.Question) != 1 || q.Response || q.Opcode != dns.OpcodeQuery {
			w.WriteHeader(400)
			return
		}
		question := q.Question[0]
		real := true
		switch strings.ToLower(question.Name) {
		case "school.test.", "social.test.", "ads.test.", "upi.test.", "adult.test.", "tracker.test.", "gambling.test.", "phishing.test.", "malware.test.":
			real = false
		case "example.com.", "www.google-analytics.com.", "www.npci.org.in.":
		default:
			if r.Method != "POST" || !publicName(question.Name) || !authorized(ids, r.Header.Get("Authorization"), id) {
				w.WriteHeader(403)
				return
			}
		}
		if real {
			l := live.Load()
			if l == nil || time.Since(l.Updated) > 48*time.Hour {
				w.WriteHeader(503)
				return
			}
		}
		if (question.Qtype != dns.TypeA && !(real && question.Qtype == dns.TypeAAAA)) || question.Qclass != dns.ClassINET {
			w.WriteHeader(403)
			return
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			w.WriteHeader(429)
			return
		}
		clean := new(dns.Msg).SetQuestion(question.Name, question.Qtype)
		clean.Id = q.Id
		out, e := send(id, clean)
		if e != nil {
			w.WriteHeader(502)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		w.Header().Set("Cache-Control", "no-store")
		w.Write(out)
	})
	server := http.Server{Addr: ":" + port, Handler: mux, ReadTimeout: 5 * time.Second, WriteTimeout: 8 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16384}
	log.Fatal(server.ListenAndServe())
}

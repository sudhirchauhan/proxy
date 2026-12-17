// Command authority serves a private signed test zone for the Unbound lab.
package main

import (
	"crypto"
	"github.com/miekg/dns"
	"log"
	"os"
	"time"
)

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
func main() {
	key := &dns.DNSKEY{Hdr: dns.RR_Header{Name: "fixture.", Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 60}, Flags: 257, Protocol: 3, Algorithm: dns.ECDSAP256SHA256}
	private, err := key.Generate(256)
	must(err)
	records := map[string][]dns.RR{}
	sign := func(rr dns.RR) {
		now := time.Now()
		sig := &dns.RRSIG{Hdr: dns.RR_Header{Name: rr.Header().Name, Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: 60}, Algorithm: key.Algorithm, KeyTag: key.KeyTag(), SignerName: key.Hdr.Name, Inception: uint32(now.Add(-time.Minute).Unix()), Expiration: uint32(now.Add(24 * time.Hour).Unix())}
		must(sig.Sign(private.(crypto.Signer), []dns.RR{rr}))
		records[rr.Header().Name] = []dns.RR{rr, sig}
	}
	sign(key)
	for _, name := range []string{"valid", "bogus"} {
		rr, e := dns.NewRR(name + ".fixture. 60 IN A 192.0.2.11")
		must(e)
		sign(rr)
		// Change the signed data after signing to exercise validation failure.
		if name == "bogus" {
			rr.(*dns.A).A[3] ^= 1
		}
	}
	must(os.WriteFile("anchor.key", []byte(key.String()+"\n"), 0600))
	h := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		a := new(dns.Msg).SetReply(q)
		a.Authoritative = true
		if len(q.Question) == 1 {
			question := q.Question[0]
			if rr := records[question.Name]; len(rr) > 0 && rr[0].Header().Rrtype == question.Qtype {
				a.Answer = rr
			} else {
				a.Rcode = dns.RcodeRefused
			}
		}
		a.SetEdns0(1232, true)
		_ = w.WriteMsg(a)
	})
	must(dns.ListenAndServe("127.0.0.1:15354", "udp", h))
}

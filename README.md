# HomeShield DNS lab

This local proof of concept exercises encrypted DNS and policy enforcement for two synthetic devices. It has no account, billing, dashboard or query-history dependency.
## Try the browser demo on Render

Use **New → Blueprint** in the Render dashboard and choose the repository containing render.yaml. Review the free Singapore web service before deploying. The Docker image starts the lab and binds the single public HTTP listener to Render's PORT. Render handles HTTPS. Health checks use /healthz and exercise a real lab lookup. Allow time for the initial build and free service cold starts.

Open the assigned HTTPS URL. The page compares two DNS-over-HTTPS POST responses for the selected sample. Try ads.test (parent allowed, child blocked), school.test (both allowed) and phishing.test (both blocked). The browser sends DNS packets only for the selected test name. No device settings need changing.

The demo accepts GET and POST on /parent/dns-query and /child/dns-query. Only the listed synthetic A records are allowed. Other domains return HTTP 403. Do not configure it as your everyday DNS server. Android Private DNS requires a separate public DoT endpoint, which this Render web service does not expose. The signed DNSSEC fixtures are only tested locally. Restart the demo before the internal one-year TLS certificate expires.

To reproduce the web service locally, run `docker build -t homeshield-demo .` and `docker run --rm -p 127.0.0.1:10000:10000 homeshield-demo`. Visit port 10000 on your machine.


## Run

Use Linux, Bash, OpenSSL, Go 1.24+, Unbound and dnsdist with OpenSSL and nghttp2. Tested with Debian 13, Go 1.24.4, Unbound 1.26.2 and dnsdist 1.9.16. On Debian 13 the package names are golang-go, openssl, unbound and dnsdist. Run the lab as an ordinary user in a trusted workspace.

```sh
go test ./...       # rule tests only, encrypted test skips outside the lab
./lab/run.sh test   # start the stack, run integration tests, then stop
./lab/run.sh        # interactive mode, Ctrl+C to stop
```

The runner generates a one-day test certificate and a private DNSSEC fixture in a temporary directory. It copies the sample JSON there. During an interactive run, edit those copies to try changes. The runner prints the path and removes the directory on exit. Never install this test certificate as a system trust anchor.

| Endpoint on loopback | Parent | Child |
|---|---|---|
| DoT on 18530, TLS server name | parent.home.test | child.home.test |
| DoH on 18443, HTTPS path | /parent/dns-query | /child/dns-query |
| Internal policy TCP port | 15351 | 15352 |

Use parent.home.test as the HTTPS server name for both paths. For example, with the Knot DNS client set LAB to the temporary directory printed by the runner, then compare the two answers.

```sh
for id in parent child; do
  kdig @127.0.0.1 -p 18530 +tls +tls-ca="$LAB/cert.pem" +tls-hostname="$id.home.test" +tls-sni="$id.home.test" ads.test A
done
```

The expected results are 192.0.2.3 and NXDOMAIN. The automated suite uses Go and does not require kdig.

## How it works

dnsdist selects a dedicated backend socket for each TLS hostname or HTTP path. Its plaintext listener on 15350 refuses queries. Go evaluates an immutable snapshot on every request and checks CNAME targets on return. Allowed queries go to Unbound over TCP on 15353. Unbound serves local test records and queries a private signed authority on UDP 15354 for fixture names. The trust anchor only covers that zone. Use synthetic names only. Other names may trigger external recursion.

The service polls policy.json and feed.json once a second. Use atomic file replacement. Rules use lowercase ASCII DNS names without trailing dots. Threat and explicit blocks take priority, then IST quiet hours, exact allows and category restrictions. Lists match the name and its subdomains. Set the child profile's revoked field to true to refuse its next queries after reload. The previous validated feed stays in memory on a bad update. Startup requires valid files.

The test exercises HTTP/2 GET and POST, shared HTTPS hostname with distinct paths, persistent DoT, unknown SNI, DNSSEC success and failure, live feed changes, malformed feed recovery and revocation. The p95 sample measures 100 sequential loopback DoT requests on an open connection to a local record. It does not measure Indian network latency or sustained capacity.

## Before a field trial

- Replace the two predictable test identifiers and per-device ports with scalable, revocable provisioning. Local clients can reach the internal ports directly. Keep all listeners private.
- Configure public DNSSEC trust anchors, certificate renewal, abuse controls, redundant endpoints and durable signed revisions. The local test keys expire. Never publish this lab as a resolver.
- Review commercial feed rights and implement authenticated fetching. The sample lists are synthetic. Automatic local reload does not download live threat intelligence.
- Test Android, OpenWrt, network changes and failover on Indian broadband and mobile networks.

## Verification and design

Run `python3 lab/check-demo.py https://YOUR-SERVICE.onrender.com` with the assigned service URL to check both DNS profiles, GET and POST, and rejection of arbitrary names.

[Product requirements](docs/PRD.md) · [Engineering plan](docs/IMPLEMENTATION_PLAN.md) · [DNS journeys](docs/DNS_JOURNEYS.md) · [Mockups](docs/dns/overview.jpg)

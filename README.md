# HomeShield DNS

[Run the container service and onboard DNS clients](docs/DNS_ONBOARDING.md).

Run a standalone household DNS filter on Linux with a local dashboard, persistent device rules, IST schedules, automatically refreshed feeds and optional Pi-hole or AdGuard Home integration. Start from a checkout with Go 1.24+.

```sh
./homeshield
```

Open [the local console](http://127.0.0.1:8181). Read the operator key in a second terminal with `cat ~/.homeshield/admin.key`. Standard DNS listens on loopback port 5354, DNS over TLS on 8853 and DNS over HTTPS on 8443. The app uses Cloudflare and Google over HTTPS by default. Set HS_UPSTREAM to use local Unbound.

[Installation, LAN settings, trust and rollback](gateway/README.md) · Run `./gateway/package.sh` to create standalone Linux archives with the dashboard and an optional systemd service.

## Other trials

[Start the M2 trial](docs/TRIAL.md) · Run `./lab/enroll.sh --browser` on a Linux desktop to open an isolated Chromium session and compare two device policies.

[Automated device enrollment](docs/ENROLLMENT.md) · Run `./lab/enroll.sh` for a disposable household with one-time QR setup and DNS checks.

[M2 private lab and setup guide](docs/M2.md) · Run `./lab/run.sh private-test` to check per-device DoH and DoT isolation, rotation and revocation without starting the public demo.

[Open the Singapore trial](https://homeshield-dns-lab.onrender.com/). This proof of concept exercises encrypted DNS and policy enforcement for two profiles. It has no account, billing, dashboard or query-history dependency.
## Hosted DNS management

Open [the console](https://homeshield-dns-lab.onrender.com/console). In the Render service Environment tab, reveal **ADMIN_KEY**, copy it into the operator field and unlock. Keep the key private. Lock the console when done. Changing the operator key requires a service redeploy.

1. In Devices, choose a profile and create a URL. Copy the private URL immediately. The server retains its digest only. The path is a bearer credential that can appear in hosting and client logs. Never share it or paste it into a public tool.
2. Select Verify endpoint for a real example.com lookup. Configure a custom DoH client using Setup. This verifies the endpoint separately from installation on a device.
3. In Policies, change a category, bedtime in IST, exact exception or blocked suffix. Save to apply it to every managed device on the selected profile. Mandatory threat rules, explicit blocks and bedtime override exceptions. Ads and trackers use one combined feed.
4. In Tester, enter a hostname and select a saved profile. Try ads.test before and after changing the combined filter. Device URLs and the tester use the same policy engine and Unbound directly. The public comparison and legacy bearer endpoints retain their fixed profiles through dnsdist.
5. Switch profiles without replacing the URL. Rotate a lost credential, or revoke it to remove the device. New requests with invalid credentials return 403. Previously cached answers can persist.
6. Overview shows resolver health, entry counts, download time and manual feed refresh. Export settings downloads a human-readable snapshot without secrets or hashes. Recreate profiles and issue fresh URLs manually after database loss.

The single-instance console uses ADMIN_KEY (at least 32 random characters) and DATABASE_URL (PostgreSQL with TLS). Without a key administrative calls are denied. Without a database the operator sees a temporary-storage warning. Keep one replica. Database revisions guard conflicting saves and runtime state is held in memory between writes. The current Singapore free database expires **16 January 2027**. Export or migrate before expiry. Failed database startup prevents the configured service from starting. The Blueprint alone does not provision these two settings.

## Try the browser demo on Render

Use **New → Blueprint** in the Render dashboard and choose the repository containing render.yaml. Review the free Singapore web service before deploying. The Docker image starts the lab and binds the single public HTTP listener to Render's PORT. Render handles HTTPS. Health checks use /healthz and exercise a real lab lookup. Allow time for the initial build and free service cold starts.

Open the assigned HTTPS URL. The page compares two DNS-over-HTTPS POST responses for the selected sample. Try ads.test (parent allowed, child blocked), school.test (both allowed) and phishing.test (both blocked). The browser sends DNS packets only for the selected test name. No device settings need changing.

The demo accepts GET and POST on /parent/dns-query and /child/dns-query. Public queries cover the listed synthetic A records and three real names. Other public internet names require authenticated POST. Do not configure it as your everyday DNS server. Android Private DNS requires a separate public DoT endpoint, which this Render web service does not expose. The signed DNSSEC fixtures are only tested locally. Restart the demo before the internal one-year TLS certificate expires.

To reproduce the web service locally, run `docker build -t homeshield-demo .` and `docker run --rm -p 127.0.0.1:10000:10000 homeshield-demo`. Visit port 10000 on your machine.


## Live filters and device access

Web mode downloads [HaGeZi](https://github.com/hagezi/dns-blocklists) TIF Mini (mandatory threats), Multi LIGHT (ads and tracking), NSFW, Gambling Mini and Social over HTTPS on startup and every eight hours. Check [source licensing](https://github.com/hagezi/dns-blocklists/blob/main/LICENSE) before commercial use. The live lists complement the synthetic fixtures. Category decisions include both live lists and local test fixtures.

The service checks entry counts, domain syntax, control names and unexpectedly large drops before switching both lists together. A failed update retries after ten minutes. The last good set stays in memory until restart. Live web lookups return 503 until the first download succeeds or if the last successful download is older than 48 hours. /feeds shows download time and counts. This does not verify publisher freshness or a detached signature.

### Provision a test client

1. Run `go run ./cmd/device child /private/path/phone.token` on a trusted machine in the checkout. Use a unique file for every device. Choose parent or child. The command creates a mode-0600 random credential and prints only a JSON mapping of its SHA-256 digest to the profile.
2. Merge the new mapping into the existing DEVICE_HASHES JSON object in Render Environment. Save and redeploy. Never place the token itself in Git, a URL or that mapping. To revoke, remove its digest, redeploy and confirm HTTP 403 on a non-demo name. This registry loads at startup. Existing replicas can accept an old token until replaced.
3. Use a DoH client capable of sending an Authorization Bearer header with the token. POST application/dns-message to the matching profile path. Only A and AAAA questions are supported for real names. The public sample names remain available without credentials. The token selects one profile and does not authenticate the physical device. Keep tokens private.
4. Verify the child configuration with `python3 lab/check-live.py https://homeshield-dns-lab.onrender.com --child-token /private/path/phone.token`. Omit the flag for public checks. The script checks wrong-profile denial, IPv4 and IPv6 records. It refuses redirects.

### Trial from India

On an Android browser, compare www.google-analytics.com (Parent resolves, Child returns NXDOMAIN) and www.npci.org.in (both should resolve). The test looks up names without visiting those sites. NXDOMAIN alone cannot distinguish an upstream negative answer from filtering. Run the benchmark once on broadband and once with Wi-Fi off. Note city, carrier, network type, successes, median and p95. It measures 20 browser round trips including HTTPS to Singapore. Results stay on screen. This does not test system Private DNS or other apps.

For real recursion, the Docker service uses Unbound with Debian root trust anchors. Its network must allow direct outbound DNS and HTTPS feed access. Environments restricting outbound DNS may return SERVFAIL despite passing synthetic tests. Keep the trial separate from everyday browsing.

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

dnsdist selects a dedicated backend socket for each TLS hostname or HTTP path. Its plaintext listener on 15350 refuses queries. Go evaluates an immutable snapshot on every request and checks CNAME targets on return. Allowed queries go to Unbound over TCP on 15353. Unbound serves local test records and queries a private signed authority on UDP 15354 for fixture names. The generated anchor covers only that zone. Docker web mode also loads the public root key. Use synthetic names only. Other names may trigger external recursion.

The service polls policy.json and feed.json once a second. Use atomic file replacement. Rules use lowercase ASCII DNS names without trailing dots. Threat and explicit blocks take priority, then IST quiet hours, exact allows and category restrictions. Lists match the name and its subdomains. Set the child profile's revoked field to true to refuse its next queries after reload. The previous validated feed stays in memory on a bad update. Startup requires valid files.

The test exercises HTTP/2 GET and POST, shared HTTPS hostname with distinct paths, persistent DoT, unknown SNI, DNSSEC success and failure, live feed changes, malformed feed recovery and revocation. The p95 sample measures 100 sequential loopback DoT requests on an open connection to a local record. It does not measure Indian network latency or sustained capacity.

## Before a field trial

- Replace the two predictable test identifiers and per-device ports with scalable, revocable provisioning. Local clients can reach the internal ports directly. Keep all listeners private.
- Validate ongoing root key rotation, certificate renewal, abuse controls, redundant endpoints and durable signed revisions. The local test keys expire. Never publish this lab as a resolver.
- Review commercial feed rights, add provenance checks and persist validated feeds across restarts.
- Test Android, OpenWrt, network changes and failover on Indian broadband and mobile networks.

## Verification and design

Run `python3 lab/check-demo.py https://YOUR-SERVICE.onrender.com` with the assigned service URL to check both DNS profiles, GET and POST, and rejection of arbitrary names.

[Product requirements](docs/PRD.md) · [Engineering plan](docs/IMPLEMENTATION_PLAN.md) · [DNS journeys](docs/DNS_JOURNEYS.md) · [Mockups](docs/dns/overview.jpg)

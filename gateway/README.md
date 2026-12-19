# HomeShield standalone

One process serves one household. The local web console, filtering engine, DNS listeners, settings and feed cache run on your computer. No Render account, database, container or operator environment variable is required. Use an always-on Linux machine with an accurate clock, system CA certificates and internet access.

## Launch

From a Linux release directory run `./homeshield`. From the repository root the same command builds first with Go 1.24 or later. Use `./gateway/package.sh` to build Linux x86-64 and ARM64 archives in .local-bin. For a manual build run `CGO_ENABLED=0 go build -o /tmp/hs .` then `/tmp/hs -home "$HOME/.homeshield"`.

1. In a second terminal read `cat ~/.homeshield/admin.key`. Open http://127.0.0.1:8181 and paste the key. For a remote server use SSH local forwarding of port 8181. Keep the console on loopback.
2. On Overview select Refresh status after initial download. A fresh install needs all five HaGeZi feeds. Refresh runs every eight hours and retries failures after ten minutes. Real lookups fail closed without a valid snapshot under 48 hours old. Keep this machine's system DNS independent for feed downloads and custom upstream names.
3. Try the checks below. In Policies add example.com to Family's block list and save. Confirm NXDOMAIN, remove the rule, then verify the original answer returns. The console's Tester checks the saved policy. Check your client separately.
4. Use Overview to change the default Family policy or enter a client IP to override it. Reserve addresses in DHCP. A router that proxies all DNS appears as a single client. Standard DNS and DoT share IP assignments. In Devices create, rotate or revoke a per-device DoH URL. Keep it private.
5. Lock the console. Stop with Ctrl+C after restoring client DNS. Back up the entire private directory while stopped, including settings.json after the first edit, server.key, server.crt and admin.key. Keep mode 700 on the directory. Restore it before starting. Use one instance per directory. Delete only admin.key while stopped to issue a new operator key on restart.

```sh
dig @127.0.0.1 -p 5354 example.com
dig @127.0.0.1 -p 5354 +tcp www.google-analytics.com
openssl s_client -connect 127.0.0.1:8853 -verify_ip 127.0.0.1 \
  -CAfile ~/.homeshield/server.crt -verify_return_error </dev/null
```

## LAN installation

Use a reserved private address on the server. Start with these settings on first launch, replacing the example IP and subnet. Ports below 1024 can require a service capability. On Linux grant CAP_NET_BIND_SERVICE to the installed binary through systemd or setcap. Avoid running the console as root. Keep UDP and TCP 53, TCP 853 and TCP 8443 restricted to this subnet at the firewall. Never port-forward a resolver from the internet.

```sh
HS_BIND=192.168.1.10 HS_CLIENTS=192.168.1.0/24 HS_DNS_PORT=53 HS_DOT_PORT=853 ./homeshield
```

Use the server IP as the router DHCP DNS address only after testing directly. Save previous addresses first. Check IPv6 settings and disable independent browser DNS where network policy is required. A secondary unfiltered resolver bypasses rules. Restore original DHCP settings, reconnect clients and clear caches for rollback.

| Setting | Default | Purpose |
|---|---|---|
| HS_DATA | ~/.homeshield | Launcher data directory |
| HS_BIND, HS_CLIENTS | 127.0.0.1, bind address only | One private or loopback IP and allowed CIDR |
| HS_ADMIN_PORT | 8181 | Local HTTP console |
| HS_DNS_PORT | 5354 | UDP and TCP |
| HS_DOT_PORT, HS_DOH_PORT | 8853, 8443 | DNS over TLS and HTTPS |
| HS_HOST | bind IP | TLS certificate identity and DoH URL hostname |
| HS_UPSTREAM, HS_BACKUP | Cloudflare DoH, Google DoH | Remote validating resolvers see forwarded queries. A custom primary disables the default backup. |

Encrypted clients must trust the server. Verify the certificate fingerprint over a trusted channel before installing it. The generated certificate lasts one year. To change the identity or renew, stop the app, back up and replace both server.crt (PEM chain) and server.key, then restart. For Android Private DNS use a resolvable hostname in HS_HOST, a publicly trusted matching certificate and port 853. Use a DoH-capable client for individual URLs. The generated loopback certificate cannot serve another hostname.

For local DNSSEC validation use a configured validating Unbound with `HS_UPSTREAM=127.0.0.1:5335`. Optionally specify a second private TCP address or HTTPS URL in HS_BACKUP. Transport errors trigger retry. DNSSEC failures returned as SERVFAIL are final. Avoid upstream loops. HomeShield stores aggregate counters in memory. Upstream resolvers, client software and optional frontends have their own privacy settings.

## AdGuard Home and Pi-hole

With standalone running on the same host and network namespace, set the only upstream in AdGuard Home to `127.0.0.1:5354` or in Pi-hole to `127.0.0.1#5354`. Let the frontend listen on 53. For separate machines use the private address and allow the frontend in HS_CLIENTS. A container has its own loopback by default. Remove fallback resolvers, review logging, disable caching during testing and check both blocked and allowed domains through the frontend. All clients behind it share the frontend's HomeShield policy. Direct DoH clients keep individual policies.

## Optional hosted gateway

Use this alternative when you already have a working hosted HomeShield HTTPS URL. In the hosted console create a device and expand Normal DNS. Download the matching gateway configuration. Treat the file as a credential. For a direct LAN relay choose the direct option, then run from the repository root.

```sh
chmod 600 homeshield.lan.json
go build -o .local-bin/hs-lan ./cmd/lan
.local-bin/hs-lan -config homeshield.lan.json
```

The JSON includes listen and routes with clients CIDR and endpoint URL. More specific subnets win. Optional bootstrap takes a resolver IP. Optional tls_port, tls_cert and tls_key together enable DoT. Restrict the firewall to trusted clients.

For Docker choose the AdGuard or Pi-hole download, which uses an internal relay at 127.0.0.1 port 15535. Save as gateway/homeshield.lan.json, then run exactly one profile.

```sh
cd gateway
chmod 600 homeshield.lan.json
export LAN_UID=$(id -u) LAN_GID=$(id -g)
docker compose --profile adguard up -d --build
dig @127.0.0.1 -p 5354 example.com
dig @127.0.0.1 -p 5354 +tcp www.google-analytics.com
docker compose --profile adguard down
```

Substitute pihole for adguard in both commands to switch. These DNS-only examples publish no management ports. LAN_IP and LAN_PORT override the loopback and 5354 defaults. Set host firewall rules before exposing Docker ports. Frontend traffic shares one private URL. Revoke it when retiring the gateway. Render web services expose HTTPS only.

## Optional Linux service

For unattended startup on a systemd host, stop the foreground instance. This starts a separate household with new settings in /var/lib/homeshield. Put any LAN settings in /etc/homeshield.env before first start, one KEY=value per line. From the release directory run the following commands. From a source checkout run ./homeshield once first and use gateway/homeshield.service as the source unit path.

```sh
sudo install -m 0755 .local-bin/homeshield /usr/local/bin/homeshield
sudo install -m 0644 homeshield.service /etc/systemd/system/homeshield.service
sudo systemctl daemon-reload
sudo systemctl enable --now homeshield.service
sudo systemctl status homeshield.service
sudo cat /var/lib/homeshield/admin.key
```

Open the same console on loopback. Use `sudo systemctl disable --now homeshield.service` after restoring previous client settings to stop automatic startup.

## Direct DNS frontend containers

Use `compose.direct.yaml` to connect a frontend to the HomeShield DNS listener over ordinary DNS. The console shows the exact upstream values and can test both transports. Use an IPv4 address for this Compose example.

Start HomeShield on a private IP reachable from the Docker network. If Docker runs on the same server, HomeShield can see the container's bridge IP as the source. Allow the specific frontend source in your network design, or run the frontend on another machine covered by HS_CLIENTS. Use the DNS tester to check HomeShield first, then query the frontend directly.

```sh
cd gateway
export HOMESHIELD_IP=192.168.1.10
export HOMESHIELD_PORT=5354
docker compose -f compose.direct.yaml --profile adguard up -d
dig @127.0.0.1 -p 5353 example.com
dig @127.0.0.1 -p 5353 +tcp www.google-analytics.com
docker compose -f compose.direct.yaml --profile adguard down
```

Use `pihole` in place of `adguard` to run Pi-hole. Both profiles publish only DNS. After testing, set LAN_IP to the frontend host's private address and LAN_PORT to 53 for router use. Restrict that listener to your LAN. The sample frontends use HomeShield for filtering and share a single upstream policy.

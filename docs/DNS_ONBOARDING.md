# Onboard a HomeShield DNS client

## Start the container service

Use Docker Compose on a Linux host with a reserved private IPv4 address. This stack uses host networking to preserve client IPs. Unbound listens on loopback and performs DNSSEC-validating recursion. Allow outbound UDP and TCP 53 for Unbound and HTTPS for HomeShield's feed downloads.

From the repository root, build the image and start the services.

```sh
docker compose -f gateway/compose.service.yaml build homeshield
docker compose -f gateway/compose.service.yaml up -d
docker compose -f gateway/compose.service.yaml exec -T homeshield cat /app/state/admin.key
```

Open http://127.0.0.1:8181 on the server and unlock the dashboard. For remote administration use SSH local forwarding with `ssh -L 8181:127.0.0.1:8181 user@server`. Wait for the initial threat feeds in Overview. The named volume keeps settings, feed snapshots, credentials, and TLS files. Keep backups private and retain the volume when restarting.

For network access set these values before starting or recreating the stack. Replace the sample address and network with your actual values.

```sh
export HS_BIND=192.168.1.10
export HS_CLIENTS=192.168.1.0/24
export HS_DNS_PORT=53
export HS_DOT_PORT=853
export HS_DOH_PORT=8443
docker compose -f gateway/compose.service.yaml up -d
```

Set the bind IP and TLS name before first startup. If you started with loopback and change the name, replace the certificate and matching key in the volume while HomeShield is stopped. Restrict DNS ports to the trusted LAN with the host firewall. Keep the management port and Unbound's port 5335 on loopback.

### Install a certificate for encrypted DNS

Set `HS_TLS_DIR` to the absolute path of a private directory containing `server.crt` and `server.key`. Set `HS_HOST` to the matching DNS name. Stop HomeShield, install the pair into the named volume, and recreate the service.

```sh
docker compose -f gateway/compose.service.yaml stop homeshield
docker compose -f gateway/compose.service.yaml run --rm --no-deps --user 0 \
  -v "${HS_TLS_DIR:?Set HS_TLS_DIR}:/tls:ro" homeshield sh -ec \
  'install -m 0600 -o 10001 -g 10001 /tls/server.crt /tls/server.key /app/state/'
docker compose -f gateway/compose.service.yaml up -d homeshield
```

Repeat after renewal. Keep the TLS directory outside version control and use a name available through your LAN's bootstrap DNS.

## Plain DNS over UDP and TCP

1. In **Overview → Normal DNS**, pick a default profile. Optionally reserve a client's IP on the router and assign that IP a different profile.
2. Run **Test UDP and TCP**. From the client, run the checks below before changing its DNS settings.
3. Set the server IP in the device's DNS settings or advertise it through router DHCP. Standard client settings use port 53. Renew the DHCP lease and clear stale DNS caches. Other resolvers advertised through DHCP, IPv6 or browser Secure DNS can bypass the selected policy.

```sh
dig @192.168.1.10 example.com
dig @192.168.1.10 +tcp www.google-analytics.com
```

With Family selected and current feeds, expect an address for example.com and NXDOMAIN for the analytics domain. Use `-p 5354` for a default loopback test on the host.

### AdGuard Home or Pi-hole

Choose one frontend. Keep the HomeShield listener on port 5354 and give the frontend port 53 for client onboarding. The default frontend test port is 5353.

```sh
export HS_DNS_PORT=5354
export FRONTEND_PORT=53
docker compose -f gateway/compose.service.yaml --profile adguard up -d
```

Use `--profile pihole` for Pi-hole. Stop the first frontend before switching. Repeat the UDP and TCP checks against the frontend on port 53. The supplied configurations use standard DNS to forward to HomeShield, which applies filtering before asking Unbound. All clients behind the frontend share the HomeShield policy of the frontend's source address. These presets expose only the DNS integration for client use. If you already manage a frontend elsewhere, copy its upstream value from the HomeShield dashboard and remove other upstreams.

## DNS over TLS

1. Give the service a hostname, set `HS_HOST` to that name, and make it resolve to the LAN IP using a resolver the client already trusts. Install matching PEM files `server.crt` and `server.key` in the settings volume before starting. Restrict the key to the HomeShield service user. Android Private DNS requires a publicly trusted chain and TCP port 853.
2. On Android, open **Settings → Network & internet → Private DNS → Private DNS provider hostname**. Enter the hostname by itself and save. For a lab DoT client that supports a custom trust store, you can trust the generated certificate after verifying its fingerprint and configure port 8853 explicitly.
3. Verify from the client with `kdig @192.168.1.10 -p 853 +tls +tls-ca +tls-host=dns.example.net example.com`, substituting your hostname. For a lab certificate use `+tls-ca=server.crt`. DoT uses the default or client IP policy.

## DNS over HTTPS

1. Under **Devices**, choose a profile and create a private device URL. Copy the complete URL including its path. Install a trusted matching certificate or configure a lab client to trust the verified generated certificate. Use TCP 8443 by default.
2. In a client that accepts a custom DoH URL, paste the full address. For example, in Firefox open **Settings → Privacy & Security → DNS over HTTPS**, select Max Protection, choose a custom provider, and paste the URL. This changes DNS for Firefox.
3. Test using the command below. The URL is a credential. Rotate it in Devices if exposed.

```sh
# Encoded DNS question for example.com A
curl --fail --cacert server.crt -H 'Accept: application/dns-message' \
  "$DOH_URL?dns=AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE" | od -An -tx1
```

A successful DNS answer starts with a zero message ID and has RCODE 0 in the low four bits of the fourth byte. For publicly trusted certificates omit the custom CA option. Use a second profile or a temporary explicit block to confirm that the selected device receives the assigned policy. DoH uses the URL's policy. Restore the previous router or client DNS settings before stopping the stack. For Android, restore its previous Private DNS setting. For Firefox, restore its previous DNS over HTTPS setting.

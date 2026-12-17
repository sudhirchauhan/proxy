#!/bin/sh
# Run on a prepared OpenWrt lab router with dnscrypt-proxy2 installed.
set -eu
umask 077
dir=/etc/homeshield-lab
service=/etc/init.d/homeshield-lab
section='dhcp.@dnsmasq[0].server'
# A more specific exception preserves the existing lab bootstrap DNS.
routes='/test/127.0.0.1#5059 /fixture/127.0.0.1#5059 /home.test/#'
die() { echo "$1" >&2; exit 1; }
[ "$(id -u)" = 0 ] && [ -f /etc/openwrt_release ] || die "Use an OpenWrt lab router as administrator."
[ -z "$(uci changes dhcp)" ] || die "Resolve pending DHCP edits first."
uci -q get 'dhcp.@dnsmasq[0]' >/dev/null || die "No dnsmasq instance."
[ -z "$(uci -q get 'dhcp.@dnsmasq[1]' || true)" ] || die "Multiple instances require manual setup."
remove_routes() {
  for rule in $routes; do uci -q del_list "$section=$rule" || true; done
  uci commit dhcp
  /etc/init.d/dnsmasq restart
}
stop_proxy() {
  if [ -x "$service" ]; then
    "$service" stop || true
    "$service" disable || true
  fi
  rm -f "$service" "$dir/proxy.toml" "$dir/installed"
  rmdir "$dir" || true
}
case "${1:-}" in
 remove)
  [ -f "$dir/installed" ] || die "No HomeShield lab installation."
  remove_routes
  stop_proxy
  echo "Removed the HomeShield lab routes and proxy."
  exit 0 ;;
 install)
  [ "$#" = 2 ] && [ -f "$2" ] || die "Supply the downloaded TOML file." ;;
 *) die "Usage: sh homeshield.sh install homeshield.toml | remove" ;;
esac
[ ! -e "$service" ] && [ ! -e "$dir" ] || die "Remove any previous lab installation first."
proxy=$(command -v dnscrypt-proxy) || die "Install dnscrypt-proxy2 first."
case "$proxy" in /usr/sbin/dnscrypt-proxy|/usr/bin/dnscrypt-proxy) ;; *) die "Unsupported proxy path.";; esac
existing=$(uci -q get "$section" || true)
case "$existing" in */test/*|*/fixture/*|*/home.test/*) die "Existing lab routes require manual review.";; esac
if netstat -ln | grep -q ':5059 '; then die "Port 5059 is already in use."; fi
mkdir "$dir"
rollback() {
  set +e
  if [ -f "$dir/routing" ]; then remove_routes; rm -f "$dir/routing"; fi
  stop_proxy
}
trap rollback EXIT
trap 'exit 1' HUP INT TERM
# Use only the stamp from the download. Never run arbitrary TOML as root.
stamp=$(sed -n "s/^stamp = '\(sdns:\/\/[a-zA-Z0-9_-]*\)'$/\1/p" "$2")
case "$stamp" in sdns://Ag*) ;; *) die "Invalid HomeShield DoH configuration.";; esac
[ "$(printf '%s' "$stamp" | wc -l)" -eq 0 ] || die "Expected one stamp."
cat > "$dir/proxy.toml" <<CONFIG
server_names = ['homeshield']
listen_addresses = ['127.0.0.1:5059']
ignore_system_dns = false
bootstrap_resolvers = []
netprobe_timeout = 0
block_undelegated = false
cache = false
[static.'homeshield']
stamp = '$stamp'
CONFIG
"$proxy" -config "$dir/proxy.toml" -check >/dev/null 2>&1 || die "Invalid proxy configuration."
cat > "$service" <<SERVICE
#!/bin/sh /etc/rc.common
USE_PROCD=1
START=95
start_service() {
  procd_open_instance
  procd_set_param command "$proxy" -config "$dir/proxy.toml"
  procd_set_param respawn
  procd_close_instance
}
SERVICE
chmod 700 "$service"
"$service" enable
"$service" start
sleep 2
"$service" running || die "Private proxy did not start."
touch "$dir/routing"
for rule in $routes; do uci add_list "$section=$rule"; done
uci commit dhcp
/etc/init.d/dnsmasq restart
nslookup school.test 127.0.0.1 2>/dev/null | grep -q '192\.0\.2\.1' || die "Control lookup failed. Rolling back."
mv "$dir/routing" "$dir/installed"
trap - EXIT HUP INT TERM
echo "Lab routing enabled. Check DNS from a connected client."

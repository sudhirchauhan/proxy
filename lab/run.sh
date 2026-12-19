#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
mode=${1:-}
manager_key=${TRIAL_MANAGER_KEY:-}
unset TRIAL_MANAGER_KEY
if [[ $mode == private ]]; then
  state=$(realpath "${2:-.homeshield}")
  [[ -f "$state/registry.json" ]] || { echo "Run device init first" >&2; exit 1; }
fi
tmp=$(mktemp -d)
pids=()
cleanup() {
  for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
  wait || true
  rm -rf -- "$tmp"
}
trap cleanup EXIT
trap "exit 130" INT TERM
if [[ $mode == private-test && -z ${M2_BENCH:-} ]]; then
  go build -race -o "$tmp/core" .
  go build -o "$tmp/authority" ./cmd/authority
elif [[ -x bin/core && $mode != private-test ]]; then
  cp bin/core bin/authority "$tmp/"
else
  go build -o "$tmp/core" .
  go build -o "$tmp/authority" ./cmd/authority
fi
cp lab/*.json "$tmp/"
cd "$tmp"
days=1
if [[ ${1:-} == web ]]; then days=365; fi
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout key.pem -out cert.pem -days "$days" -subj /CN=home.test -addext 'subjectAltName=DNS:*.home.test'
if [[ $mode == private ]]; then
  if [[ -n ${LAB_CERT:-} || -n ${LAB_KEY:-} ]]; then
    cp -- "$LAB_CERT" cert.pem
    cp -- "$LAB_KEY" key.pem
  fi
  if [[ -z ${PROFILE_CERT:-} && -z ${PROFILE_KEY:-} ]]; then
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout signer.key -out signer.crt -days 1 -subj "/CN=HomeShield Lab Test Signer"
    export PROFILE_CERT="$tmp/signer.crt" PROFILE_KEY="$tmp/signer.key"
  fi
fi
./authority &
pids+=($!)
for i in {1..50}; do [[ -s anchor.key ]] && break; sleep .05; done
config="$root/lab/unbound.conf"
if [[ ${1:-} == web && -r /usr/share/dns/root.key ]]; then
  sed '/^server:/a\  trust-anchor-file: "/usr/share/dns/root.key"' "$config" > unbound.conf
  config="$tmp/unbound.conf"
fi
if [[ $mode == private || $mode == private-test || $mode == hosted ]]; then
  kill -0 "${pids[0]}"
  # No Internet recursion or DNSSEC key-tag probes outside the fixture zone.
  printf '\nserver:\n  local-zone: "." refuse\n  local-zone: "fixture." transparent\n  trust-anchor-signaling: no\n  verbosity: 0\n' >> private.conf
  cat "$config" private.conf > local.conf
  config="$tmp/local.conf"
fi
if [[ $mode == web || $mode == test ]]; then
  # Independent caches and sockets. Both use exactly the same trust anchors.
  sed 's/127.0.0.1@15353/127.0.0.1@15355/' "$config" > standby.conf
  export HS_STANDBY=127.0.0.1:15355
  supervise() {
    local child
    trap 'kill "$child" 2>/dev/null || true; wait "$child" || true; exit' TERM INT
    while true; do
      unbound -d -c "$1" &
      child=$!
      echo "$child" > "$2.pid"
      wait "$child" || true
      sleep 1
    done
  }
  supervise "$config" primary &
  pids+=($!)
  supervise "$tmp/standby.conf" standby &
  pids+=($!)
else
  unbound -d -c "$config" &
  pids+=($!)
fi
if [[ ${1:-} == web ]]; then export DEMO_PORT="${PORT:-10000}"; fi
if [[ $mode == private-test ]]; then
  sleep .2
  for pid in "${pids[@]}"; do kill -0 "$pid"; done
  cd "$root"
  PRIVATE_LAB="$tmp" go test -race -count=1 -run '^TestPrivateLab$' -v .
  exit
fi
if [[ $mode == hosted ]]; then
  TRIAL_MANAGER_KEY="$manager_key" ./core -dir "$tmp" -hosted &
  pids+=($!)
  unset manager_key
  wait -n
  exit 1
fi
if [[ $mode == private ]]; then
  ./core -dir "$tmp" -private "$state" &
  pids+=($!)
  sleep 1
  for pid in "${pids[@]}"; do kill -0 "$pid"; done
  echo "Private lab on loopback only. DoH 19443, DoT 19530. Test certificate $tmp/cert.pem"
  wait -n
  exit
fi
./core -dir "$tmp" &
pids+=($!)
dnsdist -C "$root/lab/dnsdist.conf" --supervised --disable-syslog &
pids+=($!)
sleep 2
for pid in "${pids[@]}"; do kill -0 "$pid"; done
cd "$root"
if [[ ${1:-} == test ]]; then
  LAB="$tmp" go test -count=1 -v .
else
  echo "Local DNS lab in $tmp (Ctrl+C to stop)"
  wait -n
  exit 1
fi

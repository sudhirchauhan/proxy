#!/usr/bin/env bash
# Standalone, disposable enrollment trial. Use the device CLI for an existing lab.
set -euo pipefail
cd "$(dirname "$0")/.."
case ${1:-} in
  --browser)
    browser=$(command -v chromium || command -v google-chrome || command -v chromium-browser) ||
      { echo "Install Chromium or Chrome to use --browser" >&2; exit 1; }
    ;;
  "") browser= ;;
  *) echo "Usage: ./lab/enroll.sh [--browser]" >&2; exit 2 ;;
esac
umask 077
tmp=$(mktemp -d)
pid=
browser_pid=
cleanup(){
  if [[ -n "$browser_pid" ]]; then
    kill "$browser_pid" 2>/dev/null || true
    wait "$browser_pid" || true
  fi
  if [[ -n "$pid" ]];then
    kill "$pid" 2>/dev/null || true
    wait "$pid" || true
  fi
  rm -rf -- "$tmp"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
go build -o "$tmp/device" ./cmd/device
device(){ "$tmp/device" -dir "$tmp/state" -yes "$@"; }
device init
if [[ -n "$browser" ]]; then
  export LAB_CERT="$tmp/local.pem" LAB_KEY="$tmp/local.key"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
    -keyout "$LAB_KEY" -out "$LAB_CERT" -subj /CN=home.test -addext 'subjectAltName=DNS:*.home.test'
  pin=$(openssl x509 -in "$LAB_CERT" -pubkey -noout | openssl pkey -pubin -outform der |
        openssl dgst -sha256 -binary | openssl base64 -A)
fi
./lab/run.sh private "$tmp/state" &
pid=$!
for i in {1..300};do
  [[ -S "$tmp/state/operator.sock" ]] && break
  kill -0 "$pid"
  sleep .2
done
device household add parent
home=$(device status | awk '/^Household /{print $2}')
device access "$home" "$tmp/manager.token"
echo "Temporary household key file: $tmp/manager.token"
echo "Stopping this demo discards the temporary household and invalidates its links."
if [[ -n "$browser" ]]; then
  echo "Open the printed key file to sign in. Close this temporary browser to end the trial."
  "$browser" --no-first-run --no-default-browser-check --user-data-dir="$tmp/browser" \
    --host-resolver-rules="MAP dns.home.test 127.0.0.1" --ignore-certificate-errors-spki-list="$pin" \
    --disable-background-networking --no-proxy-server https://dns.home.test:19443/household \
    >"$tmp/browser.log" 2>&1 &
  browser_pid=$!
  wait -n || { echo "Lab or browser exited with an error. Check Chromium and available ports." >&2; exit 1; }
else
  wait "$pid"
fi

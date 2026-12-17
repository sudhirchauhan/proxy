#!/usr/bin/env bash
# Standalone, disposable enrollment trial. Use the device CLI for an existing lab.
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
tmp=$(mktemp -d)
pid=
cleanup(){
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
wait "$pid"

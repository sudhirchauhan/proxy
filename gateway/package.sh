#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
dest=${1:-.local-bin}
mkdir -p "$dest"
for arch in amd64 arm64; do
  name=homeshield-linux-$arch
  folder="$dest/$name"
  mkdir -p "$folder/.local-bin"
  GOOS=linux GOARCH=$arch CGO_ENABLED=0 go build -trimpath -o "$folder/.local-bin/homeshield" .
  cp homeshield gateway/homeshield.service "$folder/"
  cp gateway/README.md "$folder/README.md"
  tar -C "$dest" -czf "$dest/$name.tar.gz" "$name"
done
(cd "$dest" && sha256sum homeshield-linux-amd64.tar.gz homeshield-linux-arm64.tar.gz >SHA256SUMS)

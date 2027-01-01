#!/bin/sh
# Builds release binaries for every supported platform into dist/.
set -eu
cd "$(dirname "$0")/.."
VERSION="${VERSION:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}"
TARGETS="${TARGETS:-linux/amd64 linux/arm64 linux/386 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64 freebsd/amd64}"
mkdir -p dist
for t in $TARGETS; do
  os="${t%/*}" arch="${t#*/}" ext=""
  [ "$os" = windows ] && ext=".exe"
  out="dist/httpxray_${VERSION}_${os}_${arch}${ext}"
  CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath \
    -ldflags "-s -w -X github.com/8GROPHY/httpxray/internal/cli.Version=$VERSION" -o "$out" ./cmd/httpxray
  echo "$out"
done
(cd dist && sha256sum "httpxray_${VERSION}_"* > SHA256SUMS)

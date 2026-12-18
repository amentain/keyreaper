#!/bin/sh
# Build the release binaries and checksums.txt.
#
#   scripts/build-release.sh VERSION [OUTDIR]
#
# VERSION is the version without the leading "v" (0.2.0); OUTDIR defaults
# to dist. Asset names are keyreaper-<os>-<arch>: `keyreaper update`
# looks for exactly these, so do not rename them.
set -eu

version=${1:?usage: scripts/build-release.sh VERSION [OUTDIR]}
out=${2:-dist}

platforms="
linux/amd64
linux/arm64
darwin/amd64
darwin/arm64
freebsd/amd64
freebsd/arm64
"

mkdir -p "$out"
for p in $platforms; do
	os=${p%/*} arch=${p#*/}
	echo "build $os/$arch"
	CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath \
		-ldflags "-s -w -X main.version=$version" \
		-o "$out/keyreaper-$os-$arch" ./cmd/keyreaper
done

cd "$out"
if command -v sha256sum >/dev/null 2>&1; then
	sha256sum keyreaper-* >checksums.txt
else
	shasum -a 256 keyreaper-* >checksums.txt
fi
cat checksums.txt

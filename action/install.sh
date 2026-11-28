#!/bin/sh
# Install a pinned leash release for this runner's platform. Used by the GitHub Action.
#   usage: install.sh VERSION [DIR]      e.g. install.sh v0.1.0 "$RUNNER_TEMP/leash"
# Prints the installed binary's path. The archive must match the SHA-256 pinned for it in checksums.txt beside
# this script, i.e. in the commit the Action is pinned to. The release's own SHA256SUMS is not trusted: whoever
# can replace a release asset can replace that file too. Unpinned versions, mismatches and unknown platforms fail.
set -eu

version=${1:?usage: install.sh VERSION [DIR]}
dir=${2:-${RUNNER_TEMP:-${TMPDIR:-/tmp}}/leash-$version}
base=${LEASH_DOWNLOAD_URL:-https://github.com/Business-Blacksmiths/leash/releases/download}
sums=$(dirname "$0")/checksums.txt

die() {
  echo "leash install: $*" >&2
  exit 1
}

case $(uname -s)/$(uname -m) in
Linux/x86_64) target=x86_64-unknown-linux-musl ;;
Linux/aarch64) target=aarch64-unknown-linux-musl ;;
Darwin/x86_64) target=x86_64-apple-darwin ;;
Darwin/arm64) target=aarch64-apple-darwin ;;
*) die "unsupported platform: $(uname -s) $(uname -m)" ;;
esac
archive=leash-$version-$target.tar.gz

# Look up the pin before downloading anything: checksums.txt is also the allowlist of versions.
[ -f "$sums" ] || die "missing $sums"
want=$(awk -v f="$archive" '$2 == f { print $1 }' "$sums")
[ ${#want} -eq 64 ] && [ -z "$(printf %s "$want" | tr -d 0-9a-f)" ] ||
  die "no single pinned SHA-256 for $archive in $sums"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
curl -fsSL --retry 3 --proto-redir =https -o "$tmp/$archive" "$base/$version/$archive"

if command -v sha256sum >/dev/null; then got=$(sha256sum "$tmp/$archive"); else got=$(shasum -a 256 "$tmp/$archive"); fi
got=${got%% *}
[ "$got" = "$want" ] || die "checksum mismatch for $archive: pinned $want, downloaded $got"

# Only now does anything from the download reach disk outside $tmp, executable bit included.
mkdir -p "$dir"
tar -xzf "$tmp/$archive" -C "$dir" leash
echo "$dir/leash"

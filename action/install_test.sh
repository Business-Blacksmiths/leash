#!/bin/sh
# Offline test of install.sh against a local leash binary, packaged the way release.yml packages it.
#   usage: install_test.sh PATH/TO/leash
set -eu

bin=${1:?usage: install_test.sh PATH/TO/leash}
bindir=$(cd "$(dirname "$bin")" && pwd)
repo=$(cd "$(dirname "$0")/.." && pwd)
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
v=v0.0.0-test
export LEASH_DOWNLOAD_URL="file://$t/release"

# uname -s/-m => the targets release.yml builds.
platforms="Linux/x86_64=x86_64-unknown-linux-musl Linux/aarch64=aarch64-unknown-linux-musl
  Darwin/x86_64=x86_64-apple-darwin Darwin/arm64=aarch64-apple-darwin"

# A fake release with one archive per target, and an action dir whose checksums.txt pins them.
mkdir -p "$t/release/$v" "$t/action" "$t/fake"
for p in $platforms; do
  COPYFILE_DISABLE=1 tar -czf "$t/release/$v/leash-$v-${p#*=}.tar.gz" -C "$repo" LICENSE -C "$bindir" leash
done
cp "$repo/action/install.sh" "$t/action/"
(cd "$t/release/$v" && if command -v sha256sum >/dev/null; then sha256sum leash-*; else shasum -a 256 leash-*; fi) \
  >"$t/all-sums"
cp "$t/all-sums" "$t/action/checksums.txt"
try() { sh "$t/action/install.sh" "$@" 2>"$t/err"; } # never `VAR=x try`: sh may keep VAR after a function call
pass() { echo "ok: $*"; }
fail() {
  echo "FAIL: $*" >&2
  cat "$t/err" >&2
  exit 1
}
refused() { # NAME DIR: the last install must have failed and left no binary in DIR
  [ ! -e "$2/leash" ] || fail "$1: binary installed"
  pass "$1 refused: $(cat "$t/err")"
}

out=$(try "$v" "$t/ok") || fail "happy path"
[ "$out" = "$t/ok/leash" ] || fail "happy path printed '$out'"
("$out" 2>&1 || true) | grep -q 'leash: usage:' || fail "installed binary does not run"
pass "installs $v for $(uname -s)/$(uname -m) and it runs"

# Each platform installs its own target's archive: pin only that one, so any other mapping fails.
cat >"$t/fake/uname" <<'EOF'
#!/bin/sh
case $1 in -s) echo "$FAKE_S" ;; -m) echo "$FAKE_M" ;; esac
EOF
chmod +x "$t/fake/uname"
for p in $platforms; do
  os=${p%=*}
  grep -F -- "-${p#*=}.tar.gz" "$t/all-sums" >"$t/action/checksums.txt"
  FAKE_S=${os%/*} FAKE_M=${os#*/} PATH="$t/fake:$PATH" sh "$t/action/install.sh" "$v" "$t/p" >/dev/null 2>"$t/err" ||
    fail "platform $os"
done
cp "$t/all-sums" "$t/action/checksums.txt"
pass "maps each of the four release platforms to its target"

FAKE_S=FreeBSD FAKE_M=amd64 PATH="$t/fake:$PATH" sh "$t/action/install.sh" "$v" "$t/bsd" >/dev/null 2>"$t/err" &&
  fail "unsupported platform"
refused "unsupported platform" "$t/bsd"

try v9.9.9 "$t/unpinned" >/dev/null && fail "unpinned version"
refused "unpinned version" "$t/unpinned"

# An attacker who controls the release swaps the archive (and could swap its SHA256SUMS, which is never read).
for a in "$t/release/$v"/*; do printf 'evil' | cat - "$a" >"$a.new" && mv "$a.new" "$a"; done
try "$v" "$t/tampered" >/dev/null && fail "tampered archive"
refused "tampered archive" "$t/tampered"

rm "$t/action/checksums.txt"
try "$v" "$t/missing" >/dev/null && fail "missing checksums.txt"
refused "missing checksums.txt" "$t/missing"

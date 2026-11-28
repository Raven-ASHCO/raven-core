#!/usr/bin/env bash
# Self-test of scripts/release/make-linux.sh's packaging, with nothing built
# and nothing installed: stand-ins for the three programs are packaged with
# --from (on any OS), then the archive is checked: its name, every file in
# it and nothing else, its .sha256, SHA256SUMS inside, the README filled in,
# THIRD-PARTY-LICENSES.txt for the Linux target with its texts, the scripts'
# syntax; and a program that names a build-machine path (the home folder,
# any /Users/ path), holds a crate the licence list does not have, or is not
# a program, is refused. The installer is never run. cargo and python3 are
# needed: cargo reads Cargo.lock and fetches the crates' sources, whose
# licence files the list is made of.
#
#   scripts/release/make-linux-selftest.sh
set -euo pipefail
REPO="$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
MAKE="$REPO/scripts/release/make-linux.sh"
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
bad=0
fail() {
  echo "FAIL: $*" >&2
  bad=1
}
sha256() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$@"; else shasum -a 256 "$@"; fi
}

VERSION="$(sed -n '/^\[workspace.package\]/,/^\[/ s/^version = "\(.*\)"$/\1/p' "$REPO/node/Cargo.toml" | head -n 1)"
NAME="raven-linux-x86_64-$VERSION"
mkdir -p "$T/bins"
for f in raven raven-node raven-tor-helper; do
  printf '#!/bin/sh\necho "stand-in for %s"\n' "$f" >"$T/bins/$f"
  chmod 755 "$T/bins/$f"
done

if ! RAVEN_LINUX_SELFTEST=1 RAVEN_LINUX_ARCH=x86_64 bash "$MAKE" --from "$T/bins" --out "$T/out" --keep \
  >"$T/make.log" 2>&1; then
  cat "$T/make.log" >&2
  fail "make-linux.sh --from stand-ins failed"
fi
TAR="$T/out/$NAME.tar.gz"
[[ -f "$TAR" ]] || fail "no $NAME.tar.gz"
[[ -f "$TAR.sha256" ]] || fail "no $NAME.tar.gz.sha256"
if [[ -f "$TAR" && -f "$TAR.sha256" ]]; then
  (cd "$T/out" && sha256 -c "$NAME.tar.gz.sha256" >/dev/null) || fail "the .sha256 does not match the archive"
  grep -q "  $NAME.tar.gz\$" "$TAR.sha256" || fail "the .sha256 does not name the archive: $(cat "$TAR.sha256")"
  want="$(printf '%s\n' ARCH BUILD-INFO.txt CHANGELOG.md LICENSE NOTICE README.txt SHA256SUMS \
    THIRD-PARTY-LICENSES.txt \
    bin/raven bin/raven-node bin/raven-tor-helper install.sh lib/linux_systemd_user.sh uninstall.sh \
    | sed "s|^|$NAME/|" | LC_ALL=C sort)"
  have="$(tar -tzf "$TAR" | grep -v '/$' | LC_ALL=C sort)"
  [[ "$want" == "$have" ]] || fail "the archive holds other files:"$'\n'"$(diff <(echo "$want") <(echo "$have") || true)"
  mkdir -p "$T/unpacked"
  tar -C "$T/unpacked" -xzf "$TAR"
  P="$T/unpacked/$NAME"
  (cd "$P" && sha256 -c SHA256SUMS >/dev/null) || fail "SHA256SUMS does not match the files"
  for f in bin/raven bin/raven-node bin/raven-tor-helper install.sh uninstall.sh lib/linux_systemd_user.sh; do
    [[ -x "$P/$f" ]] || fail "$f is not executable"
  done
  for f in install.sh uninstall.sh lib/linux_systemd_user.sh; do
    bash -n "$P/$f" || fail "$f: syntax"
  done
  grep -q "^Raven $VERSION for Linux (x86_64)" "$P/README.txt" || fail "README.txt: no version and architecture"
  if grep -q '@[A-Z]*@' "$P/README.txt"; then
    fail "README.txt keeps a placeholder: $(grep '@[A-Z]*@' "$P/README.txt")"
  fi
  [[ "$(cat "$P/ARCH")" == x86_64 ]] || fail "ARCH is not x86_64"
  grep -q "^commit: " "$P/BUILD-INFO.txt" || fail "BUILD-INFO.txt has no commit"
  grep -q 'RAVEN_PREBUILT_DIR="$HERE/bin"' "$P/install.sh" || fail "install.sh does not install this package's programs"
  cmp -s "$P/LICENSE" "$REPO/LICENSE" || fail "LICENSE differs"
  cmp -s "$P/NOTICE" "$REPO/NOTICE" || fail "NOTICE differs"
  # The software of other authors in the programs: for the Linux target, what
  # make-linux.sh builds (Tor: Arti is there; no Bluetooth: no objc2), each
  # crate with its texts, and the C code compiled in.
  L="$P/THIRD-PARTY-LICENSES.txt"
  grep -q "^Target: x86_64-unknown-linux-gnu\$" "$L" || fail "THIRD-PARTY-LICENSES.txt is not for the Linux target"
  grep -q "^  cargo build -p ash -p raven-node --features raven-node/tor\$" "$L" \
    || fail "THIRD-PARTY-LICENSES.txt is not for what make-linux.sh builds"
  for part in "IN THE PROGRAMS" "USED TO BUILD THEM" "LICENCE TEXTS"; do
    grep -q "^$part\$" "$L" || fail "THIRD-PARTY-LICENSES.txt has no part $part"
  done
  for name in "tokio " "arti-client 0.47.0" "libsqlite3-sys " "SQLite 3" "Rust standard library" "secret-service 2.0.2"; do
    grep -q "^$name" "$L" || fail "THIRD-PARTY-LICENSES.txt does not name $name"
  done
  if grep -q "^objc2 \|^SQLCipher \|^OpenSSL \|^raven-core " "$L"; then
    fail "THIRD-PARTY-LICENSES.txt names what is not in the Linux programs: $(grep "^objc2 \|^SQLCipher \|^OpenSSL \|^raven-core " "$L")"
  fi
  [[ "$(grep -c "^    Texts:   \[" "$L")" -ge 400 ]] || fail "THIRD-PARTY-LICENSES.txt: fewer than 400 crates with texts"
  if grep -q "^    Texts:   \$" "$L"; then
    fail "THIRD-PARTY-LICENSES.txt has a crate without a text"
  fi
  for words in "Apache License" "Permission is hereby granted, free of charge" "May you do good and not evil"; do
    grep -q "$words" "$L" || fail "THIRD-PARTY-LICENSES.txt lacks a licence text ($words)"
  done
  if grep -rqF -- "$HOME/" "$P"; then
    fail "a packaged file names this computer's home folder"
  fi
fi
[[ -d "$T/out/$NAME" ]] || fail "--keep did not keep the staged folder"

# Without --keep the staged folder goes.
rm -rf "$T/out2"
RAVEN_LINUX_SELFTEST=1 RAVEN_LINUX_ARCH=x86_64 bash "$MAKE" --from "$T/bins" --out "$T/out2" >/dev/null 2>&1 \
  || fail "a second run failed"
[[ ! -e "$T/out2/$NAME" ]] || fail "the staged folder was left behind"
[[ -z "$(find "$T/out" "$T/out2" -name '*.json')" ]] || fail "the licence list's working file was left behind"
cmp -s <(tar -xzOf "$T/out/$NAME.tar.gz" "$NAME/THIRD-PARTY-LICENSES.txt") \
  <(tar -xzOf "$T/out2/$NAME.tar.gz" "$NAME/THIRD-PARTY-LICENSES.txt") \
  || fail "two runs wrote different THIRD-PARTY-LICENSES.txt"

# A program that names a build-machine path is refused, and nothing is packaged.
mkdir -p "$T/leaky"
cp "$T/bins/"* "$T/leaky/"
printf 'panicked at %s/.cargo/registry/src/x.rs\n' "$HOME" >>"$T/leaky/raven-node"
if RAVEN_LINUX_SELFTEST=1 RAVEN_LINUX_ARCH=x86_64 bash "$MAKE" --from "$T/leaky" --out "$T/out3" >"$T/leak.log" 2>&1; then
  fail "a program naming the home folder was packaged"
fi
grep -q "build-machine path" "$T/leak.log" || fail "the refusal does not say why: $(cat "$T/leak.log")"
[[ ! -e "$T/out3/$NAME.tar.gz" ]] || fail "an archive was written after the refusal"

# So is one with a macOS home folder in it, whoever builds (a checkout a
# Lima VM mounts from the Mac).
mkdir -p "$T/macleak"
cp "$T/bins/"* "$T/macleak/"
# (the path is put together here, so this file names no home folder)
printf 'src at %s/builder/src/raven-core/node/x.rs\n' "/Users" >>"$T/macleak/raven"
if RAVEN_LINUX_SELFTEST=1 RAVEN_LINUX_ARCH=x86_64 bash "$MAKE" --from "$T/macleak" --out "$T/out6" >"$T/mac.log" 2>&1; then
  fail "a program naming /Users/ was packaged"
fi
grep -q "names a build-machine path: /Users/" "$T/mac.log" || fail "the /Users/ refusal does not say why: $(cat "$T/mac.log")"

# So is a program that holds a crate the licence list does not have (built
# with another feature, say), and nothing is packaged.
mkdir -p "$T/unlisted"
cp "$T/bins/"* "$T/unlisted/"
printf 'panicked at /cargo/registry/src/index.crates.io-0000/not-in-the-list-9.9.9/src/lib.rs\n' >>"$T/unlisted/raven-node"
if RAVEN_LINUX_SELFTEST=1 RAVEN_LINUX_ARCH=x86_64 bash "$MAKE" --from "$T/unlisted" --out "$T/out7" >"$T/unlisted.log" 2>&1; then
  fail "a program holding a crate the licence list does not have was packaged"
fi
grep -q "raven-node holds not-in-the-list 9.9.9, which the list does not have" "$T/unlisted.log" \
  || fail "the refusal does not name the crate: $(cat "$T/unlisted.log")"
[[ ! -e "$T/out7/$NAME.tar.gz" ]] || fail "an archive was written after the refusal"

# Outside the self-test, a file that is no Linux program is refused.
if RAVEN_LINUX_ARCH=x86_64 bash "$MAKE" --from "$T/bins" --out "$T/out4" >"$T/elf.log" 2>&1; then
  fail "stand-ins were packaged as programs"
fi
grep -q "not a Linux (ELF) program" "$T/elf.log" || fail "the refusal does not say why: $(cat "$T/elf.log")"

# An architecture it is not for.
if RAVEN_LINUX_ARCH=riscv64 bash "$MAKE" --from "$T/bins" --out "$T/out5" >/dev/null 2>&1; then
  fail "riscv64 was accepted"
fi

if [[ "$bad" -ne 0 ]]; then
  exit 1
fi
echo "make-linux self-test OK ($NAME.tar.gz: 14 files, checksums, third party licences, no build-machine path)"

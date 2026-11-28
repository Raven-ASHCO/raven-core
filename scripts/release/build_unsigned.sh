#!/usr/bin/env bash
# Build unsigned release layout for ash + raven-node (+ optional raven-swarm).
# Does NOT sign or notarize — see docs/SIGNING_NOTARIZATION_CHECKLIST.md.
set -euo pipefail
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
NODE="$REPO/node"
source "${HOME}/.cargo/env" 2>/dev/null || true
VER="${RAVEN_RELEASE_VERSION:-0.1.1-serverless}"
HOST="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="${RAVEN_RELEASE_OUT:-$REPO/dist/raven-serverless-${VER}-${HOST}-${ARCH}-${STAMP}}"
command -v python3 >/dev/null 2>&1 || {
  echo "build_unsigned: python3 is needed (it writes THIRD-PARTY-LICENSES.txt)" >&2
  exit 1
}
# A folder this run makes goes again when its licence step fails (below).
fresh_out=0
[[ -e "$OUT" ]] || fresh_out=1
mkdir -p "$OUT/bin" "$OUT/scripts" "$OUT/docs"

echo "Building release binaries…"
# --locked: ship exactly the audited Cargo.lock. No features: the offline
# release tool (ash feature `release-tool`, Phase 6 P6.46) is never built
# for a release (node/scripts/release_tool_feature_audit.sh checks this line).
(cd "$NODE" && cargo build --locked -p raven-node -p ash -p raven-swarm --release -q)

install -m 755 "$NODE/target/release/ash" "$OUT/bin/ash"
install -m 755 "$NODE/target/release/raven-node" "$OUT/bin/raven-node"
install -m 755 "$NODE/target/release/raven-swarm" "$OUT/bin/raven-swarm"
# Safe product alias (never /bin/ash)
ln -sfn ash "$OUT/bin/raven"
# The layout ships these four and nothing else (never raven-release).
for f in "$OUT"/bin/*; do
  case "$(basename "$f")" in
    ash | raven | raven-node | raven-swarm) ;;
    *)
      echo "unexpected file in the release layout: $f" >&2
      exit 1
      ;;
  esac
done

cp "$NODE/scripts/install/"*.sh "$OUT/scripts/" 2>/dev/null || true
cp "$NODE/scripts/install/"*.ps1 "$OUT/scripts/" 2>/dev/null || true
cp "$NODE/scripts/install/"*.md "$OUT/scripts/" 2>/dev/null || true
cp "$REPO/docs/INSTALL_macOS.md" "$OUT/docs/" 2>/dev/null || true
cp "$REPO/docs/INSTALL_Linux.md" "$OUT/docs/" 2>/dev/null || true
cp "$REPO/docs/INSTALL_Windows.md" "$OUT/docs/" 2>/dev/null || true
cp "$REPO/docs/SIGNING_NOTARIZATION_CHECKLIST.md" "$OUT/docs/" 2>/dev/null || true
cp "$REPO/docs/SERVERLESS_MODEL.md" "$OUT/docs/" 2>/dev/null || true

# The licences go with the programs: Raven's own (LICENSE, NOTICE), and
# THIRD-PARTY-LICENSES.txt for the software of other authors compiled into
# them: the packages built above, for this computer's target. The script
# stops when a crate has no licence text, and its scan stops when a program
# holds a crate the list does not have (the two lines must name the same
# packages; its self-test checks that). Programs without their licence texts
# are not left to be shipped: the folder goes when this run made it, else
# its programs and the list do.
install -m 644 "$REPO/LICENSE" "$OUT/LICENSE"
install -m 644 "$REPO/NOTICE" "$OUT/NOTICE"
LICENCES="$REPO/scripts/release/third_party_licences.py"
LIST="$(mktemp "${TMPDIR:-/tmp}/raven-licences.XXXXXX")"
trap 'rm -f "$LIST"' EXIT
licences_failed() {
  if [[ "$fresh_out" == 1 ]]; then
    rm -rf "${OUT:?}"
  else
    rm -rf "${OUT:?}/bin"
    rm -f "$OUT/THIRD-PARTY-LICENSES.txt"
  fi
  echo "build_unsigned: $1 (above); the programs were removed from $OUT" >&2
  exit 1
}
python3 -I "$LICENCES" write --label "Raven core $VER ($HOST $ARCH)" \
  --select "-p raven-node -p ash -p raven-swarm" \
  --out "$OUT/THIRD-PARTY-LICENSES.txt" --json "$LIST" \
  || licences_failed "THIRD-PARTY-LICENSES.txt could not be written"
python3 -I "$LICENCES" scan --list "$LIST" --at-least 100 \
  "$OUT/bin/ash" "$OUT/bin/raven-node" "$OUT/bin/raven-swarm" \
  || licences_failed "a program holds software THIRD-PARTY-LICENSES.txt does not have"

cat >"$OUT/README.txt" <<EOF
RAVEN Serverless Terminal Messaging — unsigned release layout
version=$VER
host=$HOST-$ARCH
built_utc=$STAMP
binaries=ash, raven (symlink), raven-node, raven-swarm
licences=LICENSE and NOTICE (Raven: GNU AGPL-3.0-or-later), THIRD-PARTY-LICENSES.txt
  (the software of other authors in these programs, with its licence texts)

THIS ARCHIVE IS NOT NOTARIZED / NOT AUTHENTICODE-SIGNED.
See docs/SIGNING_NOTARIZATION_CHECKLIST.md for operator signing steps.

Quick start:
  ./bin/ash --data-dir ./raven-data init
  ./bin/ash --data-dir ./raven-data doctor
  ./bin/raven-node lan-default --data-dir ./raven-data
  ./bin/raven-node service --data-dir ./raven-data --lan-listen 127.0.0.1:PORT

PORT is this profile's LAN port, the one \`raven-node lan-default --data-dir\`
prints (127.0.0.1:PORT): 7420, or a port a new profile picked for itself.
LAN exposure is opt-in: the bare service default (auto) can listen on every
interface (0.0.0.0) on that port, so always pass an explicit address; use
--lan-listen <this-host-LAN-IP>:PORT to accept LAN peers. See
docs/INSTALL_*.md.
EOF

(
  cd "$OUT"
  find . -type f ! -name 'SHA256SUMS.txt' -print0 | LC_ALL=C sort -z | xargs -0 shasum -a 256
) >"$OUT/SHA256SUMS.txt"

# Tarball
PARENT="$(dirname "$OUT")"
BASE="$(basename "$OUT")"
TAR="$PARENT/${BASE}.tar.gz"
tar -C "$PARENT" -czf "$TAR" "$BASE"
shasum -a 256 "$TAR" | tee "$PARENT/${BASE}.tar.gz.sha256"

echo "OUT=$OUT"
echo "TAR=$TAR"
echo "UNSIGNED_RELEASE_OK"

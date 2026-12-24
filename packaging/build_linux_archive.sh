#!/usr/bin/env bash
# Build, package, and qualify a GNU/Linux Memoria binary against Debian 12 (glibc 2.36).
set -euo pipefail

if [ "$#" -lt 3 ] || [ "$#" -gt 4 ]; then
  echo "Usage: $0 <target> <version> <output-tar-gz> [max-glibc]" >&2
  exit 2
fi

TARGET="$1"
EXPECTED_VERSION="$2"
OUTPUT_TAR_GZ="$3"
MAX_GLIBC="${4:-2.36}"
CONTAINER_CMD="${CONTAINER_CMD:-docker}"
PYTHON_BIN="${PYTHON_BIN:-python3}"
BUILD_IMAGE="${MEMORIA_LINUX_BUILD_IMAGE:-rust:1-bookworm}"
RUNTIME_IMAGE="${MEMORIA_LINUX_RUNTIME_IMAGE:-debian:12-slim}"

case "$TARGET" in
  x86_64-unknown-linux-gnu|aarch64-unknown-linux-gnu) ;;
  *)
    echo "Unsupported GNU/Linux target: $TARGET" >&2
    exit 2
    ;;
esac

WORK_ROOT="$(pwd)"
OUT_ABS="$OUTPUT_TAR_GZ"
case "$OUT_ABS" in
  /*) ;;
  *) OUT_ABS="$WORK_ROOT/$OUT_ABS" ;;
esac
mkdir -p "$(dirname "$OUT_ABS")"

STAGING_DIR="$(mktemp -d "${RUNNER_TEMP:-/tmp}/memoria-linux-compat.XXXXXX")"
STAGING_DIR="$(cd "$STAGING_DIR" && pwd -P)"
trap 'rm -rf "$STAGING_DIR"' EXIT
mkdir -p "$STAGING_DIR/build-out" "$STAGING_DIR/extracted"

"$CONTAINER_CMD" run --rm \
  -v "$WORK_ROOT:/src:ro" \
  -v "$STAGING_DIR/build-out:/out" \
  -e EXPECTED_TARGET="$TARGET" \
  -e CARGO_HOME=/tmp/cargo \
  -e CARGO_TARGET_DIR=/tmp/target \
  "$BUILD_IMAGE" \
  sh -eu -c '
    grep -q "VERSION_ID=\"12\"" /etc/os-release
    ldd --version | head -n 1 | grep -q "2.36"
    rustc -vV | grep -Fx "host: $EXPECTED_TARGET"
    mkdir -p /tmp/work
    cp -a /src/Cargo.toml /src/Cargo.lock /src/README.md /src/src /src/crates /tmp/work/
    cd /tmp/work
    cargo build --release --locked --bin memoria
    install -m 0755 /tmp/target/release/memoria /out/memoria
    readelf -V /out/memoria > /out/readelf-V.txt
  '

"$PYTHON_BIN" - "$STAGING_DIR/build-out/memoria" "$OUT_ABS" <<'PY'
import gzip, sys, tarfile
binary_path, archive_path = sys.argv[1], sys.argv[2]
with gzip.GzipFile(archive_path, "wb", mtime=0) as stream:
    with tarfile.open(mode="w", fileobj=stream) as archive:
        with open(binary_path, "rb") as binary:
            entry = tarfile.TarInfo("memoria")
            entry.size = binary.seek(0, 2)
            binary.seek(0)
            entry.mode = 0o755
            archive.addfile(entry, binary)
PY

# Qualify the ACTUAL extracted release archive binary (never the unarchived build tree).
tar -xzf "$OUT_ABS" -C "$STAGING_DIR/extracted" memoria
chmod 0755 "$STAGING_DIR/extracted/memoria"

if command -v readelf >/dev/null 2>&1; then
  "$PYTHON_BIN" "$WORK_ROOT/packaging/release.py" check-glibc \
    "$STAGING_DIR/extracted/memoria" --max-glibc "$MAX_GLIBC"
else
  # macOS hosts testing Linux archives via Podman/Docker use readelf inside the Linux container.
  "$CONTAINER_CMD" run --rm --network=none \
    -v "$STAGING_DIR/extracted:/check:ro" \
    "$BUILD_IMAGE" \
    readelf -V /check/memoria > "$STAGING_DIR/extracted-readelf-V.txt"
  "$PYTHON_BIN" - "$STAGING_DIR/extracted/memoria" "$STAGING_DIR/extracted-readelf-V.txt" "$MAX_GLIBC" "$WORK_ROOT/packaging" <<'PY'
import json, pathlib, sys
binary_path, readelf_path, max_glibc, pkg_dir = sys.argv[1:5]
sys.path.insert(0, pkg_dir)
import release
report = release.verify_linux_binary_glibc(
    binary_path,
    max_glibc=max_glibc,
    readelf_output=pathlib.Path(readelf_path).read_text(encoding="utf-8"),
)
print(json.dumps(report, sort_keys=True))
PY
fi

# Execute the extracted binary offline in the declared oldest userspace (Debian 12 / glibc 2.36).
VERSION_JSON="$("$CONTAINER_CMD" run --rm --network=none \
  -v "$STAGING_DIR/extracted:/check:ro" \
  "$RUNTIME_IMAGE" \
  sh -eu -c '
    grep -q "VERSION_ID=\"12\"" /etc/os-release
    ldd --version | head -n 1 | grep -q "2.36"
    /check/memoria schema >/dev/null
    /check/memoria --version
  ')"

printf '%s\n' "$VERSION_JSON"
"$PYTHON_BIN" - "$VERSION_JSON" "$EXPECTED_VERSION" <<'PY'
import json, sys
info = json.loads(sys.argv[1])
expected = sys.argv[2]
assert info["name"] == "memoria", info
assert info["crate_name"] == "memoria-ai", info
assert info["version"] == expected, info
assert info["decapod_required_for_core"] is False, info
PY

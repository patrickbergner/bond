#!/usr/bin/env bash
#
# Builds the release packages from what build.sh left in the repository root,
# one zip per platform, and SHA256SUMS.txt over them. Run build.sh first; this
# script builds none of the binaries.
set -euo pipefail

# Every path below is written from the repository root.
cd "$(dirname "${BASH_SOURCE[0]}")/.."

for tool in go unzip sha256sum; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "error: $tool not found on PATH" >&2
        exit 1
    fi
done

VERSION="${BOND_VERSION:-$(cat VERSION)}"
if [ -z "$VERSION" ]; then
    echo "error: VERSION is missing or empty; it is the only place the release is named" >&2
    exit 1
fi

DIST="dist"
STAGE="$DIST/stage"
ROOT="bond-${VERSION}"

# Reproducible archives: every file is given the commit timestamp
if [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
    SOURCE_DATE_EPOCH="$(git log -1 --format=%ct 2>/dev/null || date +%s)"
fi

# tag           the word in the archive name
# binary        what build.sh produced
# exe           what it is called inside the archive
TARGETS=(
    "windows-amd64 bond-windows-amd64.exe bond.exe"
    "windows-arm64 bond-windows-arm64.exe bond.exe"
    "linux-amd64   bond-linux-amd64       bond"
    "linux-arm64   bond-linux-arm64       bond"
    "macos-arm64   bond-macos-arm64       bond"
)

CONTENTS=(config.sample.json readme.txt LICENSE LICENSES-third-party.txt)

rm -rf "$STAGE"
rm -f "$DIST"/bond-*.zip "$DIST"/SHA256SUMS.txt
mkdir -p "$STAGE"

for spec in "${TARGETS[@]}"; do
    read -r tag binary exe <<<"$spec"

    if [ ! -f "$binary" ]; then
        echo "error: $binary is not here; run ./build.sh first" >&2
        exit 1
    fi

    dir="$STAGE/$tag/$ROOT"
    mkdir -p "$dir"

    cp "$binary" "$dir/$exe"
    cp config.sample.json "$dir/config.sample.json"
    cp LICENSE "$dir/LICENSE"
    cp LICENSES-third-party.txt "$dir/LICENSES-third-party.txt"

    # Windows packages get CRLF readme.txt
    if [ "$exe" = bond.exe ]; then
        sed 's/\r*$/\r/' "$DIST/readme.txt" >"$dir/readme.txt"
    else
        cp "$DIST/readme.txt" "$dir/readme.txt"
    fi

    # Not the zip program: it takes the executable bit from the disk, where a
    # checkout on Windows has none, and Git Bash does not come with it.
    archive="$DIST/bond-$VERSION-$tag.zip"
    go run ./tools/zip -exec "$exe" -time "$SOURCE_DATE_EPOCH" "$archive" "$dir"

    # Read the archive back and check what is actually in it
    actual="$(unzip -Z1 "$archive" | grep -v '/$' | LC_ALL=C sort)"
    expected="$(printf '%s\n' "$ROOT/$exe" "${CONTENTS[@]/#/$ROOT/}" | LC_ALL=C sort)"
    if [ "$actual" != "$expected" ]; then
        echo "error: unexpected layout in $archive" >&2
        diff <(printf '%s\n' "$expected") <(printf '%s\n' "$actual") >&2 || true
        exit 1
    fi
    mode="$(unzip -Z "$archive" "$ROOT/$exe" | awk '{ print $1 }')"
    if [ "$mode" != "-rwxr-xr-x" ]; then
        echo "error: $ROOT/$exe in $archive has mode $mode, not -rwxr-xr-x" >&2
        exit 1
    fi

    echo "Packaged $archive"
done

rm -rf "$STAGE"

(cd "$DIST" && sha256sum bond-"$VERSION"-*.zip >SHA256SUMS.txt)

echo "Done: bond ${VERSION}, ${#TARGETS[@]} packages in ${DIST}/"

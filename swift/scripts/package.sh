#!/usr/bin/env bash
# Build a multi-platform Swift 6 `staticLibrary` `.artifactbundle` via Zig and
# stage a standalone, symlink-free `decaf448` Swift package ready for:
#   - `swift package-registry publish <scope>.decaf448 <version>` (SE-0292)
#   - Pushing to a dedicated Git repository / Swift Package Index (no Zig needed by consumers)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SWIFT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${SWIFT_DIR}/.." && pwd)"

ZIG_BIN="${ZIG:-zig}"
OPTIMIZE="${DECAF448_ZIG_OPTIMIZE:-ReleaseFast}"
VERSION="0.2.0"
HOST_ONLY=0
SKIP_VERIFY=0
OUT_DIR="${SWIFT_DIR}/dist/decaf448"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --version)
            VERSION="$2"
            shift 2
            ;;
        --out-dir)
            OUT_DIR="$2"
            shift 2
            ;;
        --host-only)
            HOST_ONLY=1
            shift
            ;;
        --skip-verify)
            SKIP_VERIFY=1
            shift
            ;;
        -h|--help)
            cat <<'EOF'
Usage: ./swift/scripts/package.sh [options]

Options:
  --version <ver>   Artifactbundle version string (default: 0.2.0)
  --out-dir <dir>   Output directory for staged Swift package (default: swift/dist/decaf448)
  --host-only       Only compile the host macOS/Linux target (fast local verification)
  --skip-verify     Skip running `swift test` inside the staged package
EOF
            exit 0
            ;;
        *)
            echo "Unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

if ! command -v "${ZIG_BIN}" >/dev/null 2>&1; then
    echo "error: '${ZIG_BIN}' not found on PATH (set ZIG=/path/to/zig)" >&2
    exit 1
fi

C_API_ZIG="${REPO_ROOT}/src/c_api.zig"
DECAF_H="${REPO_ROOT}/include/decaf448.h"
if [[ ! -f "${C_API_ZIG}" || ! -f "${DECAF_H}" ]]; then
    echo "error: missing Zig/C sources in ${REPO_ROOT}" >&2
    exit 1
fi

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/decaf448-swift-pkg.XXXXXX")"
trap 'rm -rf "${WORK_DIR}"' EXIT

export ZIG_LOCAL_CACHE_DIR="${WORK_DIR}/zig-local-cache"
export ZIG_GLOBAL_CACHE_DIR="${WORK_DIR}/zig-global-cache"

# Format: "<variant-id>|<zig-target-triple>|<swift-artifactbundle-triples-json>"
ALL_TARGETS=(
    'macos-arm64|aarch64-macos.14.0-none|["arm64-apple-macosx"]'
    'macos-x86_64|x86_64-macos.14.0-none|["x86_64-apple-macosx"]'
    'ios-arm64|aarch64-ios.16.0-none|["arm64-apple-ios"]'
    'ios-arm64-simulator|aarch64-ios.16.0-simulator|["arm64-apple-ios-simulator"]'
    'ios-x86_64-simulator|x86_64-ios.16.0-simulator|["x86_64-apple-ios-simulator"]'
    'linux-x86_64-gnu|x86_64-linux-gnu|["x86_64-unknown-linux-gnu"]'
    'linux-aarch64-gnu|aarch64-linux-gnu|["aarch64-unknown-linux-gnu"]'
    'linux-x86_64-musl|x86_64-linux-musl|["x86_64-unknown-linux-musl"]'
    'linux-aarch64-musl|aarch64-linux-musl|["aarch64-unknown-linux-musl"]'
)

if [[ "${HOST_ONLY}" -eq 1 ]]; then
    UNAME_S="$(uname -s)"
    UNAME_M="$(uname -m)"
    case "${UNAME_S}-${UNAME_M}" in
        Darwin-arm64)   TARGETS=('macos-arm64|aarch64-macos.14.0-none|["arm64-apple-macosx"]') ;;
        Darwin-x86_64)  TARGETS=('macos-x86_64|x86_64-macos.14.0-none|["x86_64-apple-macosx"]') ;;
        Linux-x86_64)   TARGETS=('linux-x86_64-gnu|x86_64-linux-gnu|["x86_64-unknown-linux-gnu"]') ;;
        Linux-aarch64|Linux-arm64) TARGETS=('linux-aarch64-gnu|aarch64-linux-gnu|["aarch64-unknown-linux-gnu"]') ;;
        *)
            echo "error: unsupported --host-only platform ${UNAME_S}-${UNAME_M}" >&2
            exit 1
            ;;
    esac
else
    TARGETS=("${ALL_TARGETS[@]}")
fi

rm -rf "${OUT_DIR}"
mkdir -p "${OUT_DIR}/Artifacts/_CDecaf448.artifactbundle/include"
BUNDLE_DIR="${OUT_DIR}/Artifacts/_CDecaf448.artifactbundle"

cp "${DECAF_H}" "${BUNDLE_DIR}/include/decaf448.h"
cp "${SWIFT_DIR}/Sources/_CDecaf448/include/module.modulemap" "${BUNDLE_DIR}/include/module.modulemap"

VARIANTS_JSON=""
for entry in "${TARGETS[@]}"; do
    IFS='|' read -r variant_id zig_triple swift_triples <<< "${entry}"
    echo "==> Building libdecaf448.a for ${variant_id} (${zig_triple}, ${OPTIMIZE})..."

    variant_dir="${BUNDLE_DIR}/${variant_id}"
    mkdir -p "${variant_dir}"

    "${ZIG_BIN}" build-lib \
        -static \
        "-O${OPTIMIZE}" \
        -fPIC \
        -target "${zig_triple}" \
        "-femit-bin=${variant_dir}/libdecaf448.a" \
        "-Mroot=${C_API_ZIG}"

    rm -f "${variant_dir}"/*.o "${variant_dir}"/*.a.o

    variant_entry=$(cat <<EOF
          {
            "path": "${variant_id}/libdecaf448.a",
            "supportedTriples": ${swift_triples},
            "staticLibraryMetadata": {
              "headerPaths": ["include"],
              "moduleMapPath": "include/module.modulemap"
            }
          }
EOF
)
    if [[ -z "${VARIANTS_JSON}" ]]; then
        VARIANTS_JSON="${variant_entry}"
    else
        VARIANTS_JSON="${VARIANTS_JSON},
${variant_entry}"
    fi
done

cat > "${BUNDLE_DIR}/info.json" <<EOF
{
  "schemaVersion": "1.0",
  "artifacts": {
    "_CDecaf448": {
      "version": "${VERSION}",
      "type": "staticLibrary",
      "variants": [
${VARIANTS_JSON}
      ]
    }
  }
}
EOF

# Stage standalone, symlink-free Swift package sources & metadata.
cp "${SWIFT_DIR}/Package.swift" "${OUT_DIR}/Package.swift"
cp "${SWIFT_DIR}/README.md" "${OUT_DIR}/README.md"
cp "${SWIFT_DIR}/package-metadata.json" "${OUT_DIR}/package-metadata.json"
cp "${REPO_ROOT}/LICENSE" "${OUT_DIR}/LICENSE"

cp -RL "${SWIFT_DIR}/Sources/Decaf448" "${OUT_DIR}/Sources_Decaf448_tmp"
mkdir -p "${OUT_DIR}/Sources"
mv "${OUT_DIR}/Sources_Decaf448_tmp" "${OUT_DIR}/Sources/Decaf448"

cp -RL "${SWIFT_DIR}/Tests/Decaf448Tests" "${OUT_DIR}/Tests_tmp"
mkdir -p "${OUT_DIR}/Tests"
mv "${OUT_DIR}/Tests_tmp" "${OUT_DIR}/Tests/Decaf448Tests"

echo "==> Staged standalone Swift package at: ${OUT_DIR}"

if [[ "${SKIP_VERIFY}" -eq 0 ]] && command -v swift >/dev/null 2>&1; then
    echo "==> Verifying staged package with ZIG=/nonexistent (proving zero Zig dependency)..."
    (
        cd "${OUT_DIR}"
        ZIG=/nonexistent DECAF448_LIB_DIR="" swift test
    )
fi

echo "==> Done! Ready to publish '${OUT_DIR}' (version ${VERSION})."

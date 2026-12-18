#!/usr/bin/env bash
# Cross-compile prebuilt `libdecaf448` CodeAssets across all 12 Flutter mobile & desktop
# targets via Zig and stage a standalone, symlink-free `pub.dev` package requiring zero Zig
# on consumer machines.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FLUTTER_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${FLUTTER_DIR}/.." && pwd)"

export PATH="/opt/homebrew/bin:/usr/local/bin:${PATH}"

ZIG_BIN="${ZIG:-zig}"
OPTIMIZE="${DECAF448_ZIG_OPTIMIZE:-ReleaseFast}"
VERSION="0.2.0"
HOST_ONLY=0
SKIP_VERIFY=0
OUT_DIR="${FLUTTER_DIR}/dist/decaf448"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --version)
            VERSION="$2"
            shift 2
            ;;
        --out-dir|-o)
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
Usage: ./flutter/scripts/package.sh [options]

Options:
  --version <ver>   Package version string (default: 0.2.0)
  --out-dir <dir>   Output directory for staged pub.dev package (default: flutter/dist/decaf448)
  --host-only       Only compile the host desktop target (fast local verification)
  --skip-verify     Skip running `dart analyze` + `dart test` with ZIG=/nonexistent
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

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/decaf448-flutter-pkg.XXXXXX")"
trap 'rm -rf "${WORK_DIR}"' EXIT

export ZIG_LOCAL_CACHE_DIR="${WORK_DIR}/zig-local-cache"
export ZIG_GLOBAL_CACHE_DIR="${WORK_DIR}/zig-global-cache"

# Format: "<variant-id>|<zig-target-triple>|<out-filename>|<link-mode>|<extra-flags>"
ALL_TARGETS=(
    "macos-arm64|aarch64-macos.14.0|libdecaf448.dylib|-dynamic|-fstrip -fPIC"
    "macos-x64|x86_64-macos.14.0|libdecaf448.dylib|-dynamic|-fstrip -fPIC"
    "ios-arm64|aarch64-ios.16.0-none|libdecaf448.a|-static|-fPIC"
    "ios-arm64-simulator|aarch64-ios.16.0-simulator|libdecaf448.dylib|-dynamic|-fstrip -fPIC -fallow-shlib-undefined"
    "ios-x64-simulator|x86_64-ios.16.0-simulator|libdecaf448.dylib|-dynamic|-fstrip -fPIC -fallow-shlib-undefined"
    "android-arm64|aarch64-linux-android|libdecaf448.so|-dynamic|-fstrip -fPIC"
    "android-arm|arm-linux-androideabi|libdecaf448.so|-dynamic|-fstrip -fPIC"
    "android-x64|x86_64-linux-android|libdecaf448.so|-dynamic|-fstrip -fPIC"
    "linux-x64|x86_64-linux-gnu|libdecaf448.so|-dynamic|-fstrip -fPIC"
    "linux-arm64|aarch64-linux-gnu|libdecaf448.so|-dynamic|-fstrip -fPIC"
    "windows-x64|x86_64-windows-gnu|decaf448.dll|-dynamic|-fstrip"
    "windows-arm64|aarch64-windows-gnu|decaf448.dll|-dynamic|-fstrip"
)

if [[ "${HOST_ONLY}" -eq 1 ]]; then
    UNAME_S="$(uname -s)"
    UNAME_M="$(uname -m)"
    case "${UNAME_S}-${UNAME_M}" in
        Darwin-arm64)              TARGETS=("macos-arm64|aarch64-macos.14.0|libdecaf448.dylib|-dynamic|-fstrip -fPIC") ;;
        Darwin-x86_64)             TARGETS=("macos-x64|x86_64-macos.14.0|libdecaf448.dylib|-dynamic|-fstrip -fPIC") ;;
        Linux-x86_64)              TARGETS=("linux-x64|x86_64-linux-gnu|libdecaf448.so|-dynamic|-fstrip -fPIC") ;;
        Linux-aarch64|Linux-arm64) TARGETS=("linux-arm64|aarch64-linux-gnu|libdecaf448.so|-dynamic|-fstrip -fPIC") ;;
        *)
            echo "error: unsupported --host-only platform ${UNAME_S}-${UNAME_M}" >&2
            exit 1
            ;;
    esac
else
    TARGETS=("${ALL_TARGETS[@]}")
fi

rm -rf "${OUT_DIR}"
mkdir -p "${OUT_DIR}/hook" "${OUT_DIR}/prebuilt"

sed "s/^version: .*/version: ${VERSION}/" "${FLUTTER_DIR}/pubspec.yaml" > "${OUT_DIR}/pubspec.yaml"
cp "${FLUTTER_DIR}/analysis_options.yaml" "${OUT_DIR}/analysis_options.yaml"
cp "${FLUTTER_DIR}/README.md" "${OUT_DIR}/README.md"
cp "${FLUTTER_DIR}/CHANGELOG.md" "${OUT_DIR}/CHANGELOG.md"
cp "${REPO_ROOT}/LICENSE" "${OUT_DIR}/LICENSE"
cp "${FLUTTER_DIR}/hook/build.dart" "${OUT_DIR}/hook/build.dart"
cat > "${OUT_DIR}/.pubignore" <<'EOF'
.dart_tool/
build/
pubspec.lock
EOF

cp -RL "${FLUTTER_DIR}/lib" "${OUT_DIR}/lib"
cp -RL "${FLUTTER_DIR}/test" "${OUT_DIR}/test"

for entry in "${TARGETS[@]}"; do
    IFS='|' read -r variant_id zig_triple out_name link_mode extra_flags <<< "${entry}"
    echo "==> Building ${out_name} for ${variant_id} (${zig_triple}, ${OPTIMIZE})..."

    variant_dir="${OUT_DIR}/prebuilt/${variant_id}"
    mkdir -p "${variant_dir}"

    # shellcheck disable=SC2206
    flag_arr=(${extra_flags})

    "${ZIG_BIN}" build-lib \
        "${link_mode}" \
        "-O${OPTIMIZE}" \
        ${flag_arr[@]+"${flag_arr[@]}"} \
        -target "${zig_triple}" \
        "-femit-bin=${variant_dir}/${out_name}" \
        "-Mroot=${C_API_ZIG}"

    rm -f "${variant_dir}"/*.lib "${variant_dir}"/*.pdb "${variant_dir}"/*.o "${variant_dir}"/*.a.o
done

echo "==> Staged standalone Flutter/Dart package at: ${OUT_DIR} (version ${VERSION})"

if [[ "${SKIP_VERIFY}" -eq 0 ]] && command -v dart >/dev/null 2>&1; then
    echo "==> Verifying staged Flutter/Dart package with ZIG=/nonexistent (proving zero Zig dependency)..."
    cp -R "${OUT_DIR}" "${WORK_DIR}/pub-verify"
    (
        cd "${WORK_DIR}/pub-verify"
        ZIG=/nonexistent DECAF448_LIB_DIR="" DECAF448_LIB_PATH="" dart pub get
        ZIG=/nonexistent DECAF448_LIB_DIR="" DECAF448_LIB_PATH="" dart analyze --fatal-infos
        ZIG=/nonexistent DECAF448_LIB_DIR="" DECAF448_LIB_PATH="" dart test -r expanded
        dart pub publish --dry-run
    )
fi

echo "==> Done! Ready to publish '${OUT_DIR}' (version ${VERSION})."

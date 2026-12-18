#!/usr/bin/env bash
# Cross-compile zero-libc static `libdecaf448.a` archives across all 6 Go desktop/server
# platforms via Zig and stage a standalone, symlink-free Go module ready for publishing
# without requiring Zig on consumer machines.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${GO_DIR}/.." && pwd)"

ZIG_BIN="${ZIG:-zig}"
OPTIMIZE="${DECAF448_ZIG_OPTIMIZE:-ReleaseFast}"
VERSION="0.2.0"
HOST_ONLY=0
SKIP_VERIFY=0
OUT_DIR="${GO_DIR}/dist/decaf448"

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
Usage: ./go/scripts/package.sh [options]

Options:
  --version <ver>   Release version label (default: 0.2.0)
  --out-dir <dir>   Output directory for staged Go module (default: go/dist/decaf448)
  --host-only       Only compile the host GOOS/GOARCH static library (fast local check)
  --skip-verify     Skip running `go test` with ZIG=/nonexistent in the staged module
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

detect_go() {
    if [[ -n "${GO:-}" && -x "${GO}" ]]; then
        echo "${GO}"
        return 0
    fi
    if command -v go >/dev/null 2>&1; then
        command -v go
        return 0
    fi
    local cand
    for cand in \
        "/opt/homebrew/bin/go" \
        "/usr/local/go/bin/go" \
        "/usr/local/bin/go" \
        "${HOME}"/SDK/go*/bin/go \
        "${HOME}/go/bin/go"
    do
        if [[ -x "${cand}" ]]; then
            echo "${cand}"
            return 0
        fi
    done
    return 1
}

C_API_ZIG="${REPO_ROOT}/src/c_api.zig"
DECAF_H="${REPO_ROOT}/include/decaf448.h"
if [[ ! -f "${C_API_ZIG}" || ! -f "${DECAF_H}" ]]; then
    echo "error: missing Zig/C sources in ${REPO_ROOT}" >&2
    exit 1
fi

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/decaf448-go-pkg.XXXXXX")"
trap 'rm -rf "${WORK_DIR}"' EXIT

export ZIG_LOCAL_CACHE_DIR="${WORK_DIR}/zig-local-cache"
export ZIG_GLOBAL_CACHE_DIR="${WORK_DIR}/zig-global-cache"

# Format: "<goos_goarch>|<zig-target-triple>|<use_pic>"
ALL_TARGETS=(
    "darwin_arm64|aarch64-macos.14.0-none|1"
    "darwin_amd64|x86_64-macos.14.0-none|1"
    "linux_amd64|x86_64-linux-gnu|1"
    "linux_arm64|aarch64-linux-gnu|1"
    "windows_amd64|x86_64-windows-gnu|0"
    "windows_arm64|aarch64-windows-gnu|0"
)

if [[ "${HOST_ONLY}" -eq 1 ]]; then
    UNAME_S="$(uname -s)"
    UNAME_M="$(uname -m)"
    case "${UNAME_S}-${UNAME_M}" in
        Darwin-arm64)              TARGETS=("darwin_arm64|aarch64-macos.14.0-none|1") ;;
        Darwin-x86_64)             TARGETS=("darwin_amd64|x86_64-macos.14.0-none|1") ;;
        Linux-x86_64)              TARGETS=("linux_amd64|x86_64-linux-gnu|1") ;;
        Linux-aarch64|Linux-arm64) TARGETS=("linux_arm64|aarch64-linux-gnu|1") ;;
        *)
            echo "error: unsupported --host-only platform ${UNAME_S}-${UNAME_M}" >&2
            exit 1
            ;;
    esac
else
    TARGETS=("${ALL_TARGETS[@]}")
fi

rm -rf "${OUT_DIR}"
mkdir -p "${OUT_DIR}/include" "${OUT_DIR}/testdata"
cp "${DECAF_H}" "${OUT_DIR}/include/decaf448.h"
cp "${REPO_ROOT}/tests/rfc9496.txt" "${OUT_DIR}/testdata/rfc9496.txt"
cp "${GO_DIR}/go.mod" "${OUT_DIR}/go.mod"
cp "${GO_DIR}/README.md" "${OUT_DIR}/README.md"
cp "${REPO_ROOT}/LICENSE" "${OUT_DIR}/LICENSE"

for src_file in \
    errors.go \
    ffi.go \
    util.go \
    decaf448.go \
    keys.go \
    decaf448_test.go \
    rfc9496_test.go \
    ffi_test.go
do
    cp "${GO_DIR}/${src_file}" "${OUT_DIR}/${src_file}"
done

# Strip the opt-in build tag so the staged module statically links prebuilt libdecaf448.a by default.
sed '/^\/\/go:build decaf448_static$/d' "${GO_DIR}/native_static.go" > "${OUT_DIR}/native_static.go"

for entry in "${TARGETS[@]}"; do
    IFS='|' read -r target_id zig_triple use_pic <<< "${entry}"
    echo "==> Building static libdecaf448.a for ${target_id} (${zig_triple}, ${OPTIMIZE})..."

    target_dir="${OUT_DIR}/prebuilt/${target_id}"
    mkdir -p "${target_dir}"

    pic_flag=()
    if [[ "${use_pic}" == "1" ]]; then
        pic_flag=(-fPIC)
    fi

    "${ZIG_BIN}" build-lib \
        -static \
        "-O${OPTIMIZE}" \
        -fstrip \
        ${pic_flag[@]+"${pic_flag[@]}"} \
        -target "${zig_triple}" \
        "-femit-bin=${target_dir}/libdecaf448.a" \
        "-Mroot=${C_API_ZIG}"

    rm -f "${target_dir}"/*.o "${target_dir}"/*.a.o
done

echo "==> Staged standalone Go module at: ${OUT_DIR} (version ${VERSION})"

if [[ "${SKIP_VERIFY}" -eq 0 ]] && GO_BIN="$(detect_go)"; then
    echo "==> Verifying staged Go module with ZIG=/nonexistent (proving zero Zig dependency)..."
    (
        cd "${OUT_DIR}"
        ZIG=/nonexistent DECAF448_LIB_DIR="" DECAF448_LIB_PATH="" CGO_ENABLED=1 "${GO_BIN}" vet ./...
        ZIG=/nonexistent DECAF448_LIB_DIR="" DECAF448_LIB_PATH="" CGO_ENABLED=1 "${GO_BIN}" test -v -count=1 ./...
    )
fi

echo "==> Done! Ready to publish '${OUT_DIR}' (version ${VERSION})."

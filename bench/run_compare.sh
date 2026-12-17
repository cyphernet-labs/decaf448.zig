#!/usr/bin/env bash
# Builds `decaf448.zig` (Zig ReleaseFast), optionally `decaf448` (Gig -> C11 -O3)
# and Mike Hamburg's `libdecaf` (clang -O3), and runs the cross-implementation
# RFC 9496 Decaf448 benchmark suite (`bench/compare`).
#
# Environment variables:
#   GIG_BIN         Path to `gig` compiler binary (auto-detected on PATH if omitted)
#   GIG_LIB_DIR     Path to Gig `lib/` directory (required when GIG_BIN is set)
#   LIBDECAF_SRC    Path to `libdecaf` checkout (cloned into `.zig-cache/bench-deps/libdecaf`
#                   when `--with-libdecaf` is passed and LIBDECAF_SRC is unset)

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK_DIR="${REPO_ROOT}/.zig-cache/bench-deps"
mkdir -p "${WORK_DIR}"

CC_BIN="${CC:-/usr/bin/clang}"
FEATURES=()

echo "[1/3] Building decaf448.zig (ReleaseFast)..."
(cd "${REPO_ROOT}" && zig build -Doptimize=ReleaseFast)
export DECAF448_ZIG_LIB_DIR="${REPO_ROOT}/zig-out/lib"

# Optional Gig build (renamed symbols `gig_decaf448_*` to coexist in one process).
GIG_BIN="${GIG_BIN:-$(command -v gig || true)}"
if [[ -n "${GIG_BIN}" ]]; then
    if [[ -z "${GIG_LIB_DIR:-}" ]]; then
        GIG_LIB_DIR="$(cd "$(dirname "${GIG_BIN}")/../.." && pwd)/lib"
    fi
    echo "[2/3] Building decaf448 (Gig -OReleaseFast -> C11 -O3)..."
    mkdir -p "${WORK_DIR}/gig"
    "${GIG_BIN}" build-lib --zig-lib-dir "${GIG_LIB_DIR}" -ofmt=c -OReleaseFast \
        "${REPO_ROOT}/gig/src/c_api.gig" -femit-bin="${WORK_DIR}/gig/decaf448_gig_raw.c"
    sed 's/decaf448_/gig_decaf448_/g' "${WORK_DIR}/gig/decaf448_gig_raw.c" > "${WORK_DIR}/gig/decaf448_gig.c"
    "${CC_BIN}" -O3 -std=c11 -fno-strict-aliasing -Wno-everything \
        -I "${GIG_LIB_DIR}" -c "${WORK_DIR}/gig/decaf448_gig.c" -o "${WORK_DIR}/gig/decaf448_gig.o"
    ar rcs "${WORK_DIR}/gig/libdecaf448_gig.a" "${WORK_DIR}/gig/decaf448_gig.o"
    export DECAF448_GIG_LIB_DIR="${WORK_DIR}/gig"
    FEATURES+=("with_gig")
else
    echo "[2/3] Skipping Gig benchmark (set GIG_BIN=/path/to/gig to enable)."
fi

# Optional C `libdecaf` build (`--with-libdecaf` or `LIBDECAF_SRC=/path/to/libdecaf`).
WANT_LIBDECAF=0
for arg in "$@"; do
    if [[ "${arg}" == "--with-libdecaf" ]]; then
        WANT_LIBDECAF=1
    fi
done
if [[ -n "${LIBDECAF_SRC:-}" ]]; then
    WANT_LIBDECAF=1
fi

if [[ "${WANT_LIBDECAF}" -eq 1 ]]; then
    LIBDECAF_SRC="${LIBDECAF_SRC:-${WORK_DIR}/libdecaf-src}"
    if [[ ! -d "${LIBDECAF_SRC}/src/GENERATED" ]]; then
        echo "[2b/3] Cloning Mike Hamburg's libdecaf into ${LIBDECAF_SRC}..."
        git clone --depth 1 https://github.com/RishabhRD/libdecaf.git "${LIBDECAF_SRC}"
    fi
    echo "[2b/3] Building libdecaf (C reference, -O3)..."
    mkdir -p "${WORK_DIR}/libdecaf"
    for src in \
        "${LIBDECAF_SRC}/src/utils.c" \
        "${LIBDECAF_SRC}/src/p448/arch_ref64/f_impl.c" \
        "${LIBDECAF_SRC}/src/p448/f_arithmetic.c" \
        "${LIBDECAF_SRC}/src/GENERATED/c/p448/f_generic.c" \
        "${LIBDECAF_SRC}/src/GENERATED/c/ed448goldilocks/decaf.c" \
        "${LIBDECAF_SRC}/src/GENERATED/c/ed448goldilocks/decaf_tables.c" \
        "${LIBDECAF_SRC}/src/GENERATED/c/ed448goldilocks/scalar.c"; do
        "${CC_BIN}" -O3 -std=c11 \
            -I"${LIBDECAF_SRC}/src/GENERATED/include" \
            -I"${LIBDECAF_SRC}/src/GENERATED/c" \
            -I"${LIBDECAF_SRC}/src/GENERATED/c/p448" \
            -I"${LIBDECAF_SRC}/src/GENERATED/c/ed448goldilocks" \
            -I"${LIBDECAF_SRC}/src/include" \
            -I"${LIBDECAF_SRC}/src/include/arch_ref64" \
            -I"${LIBDECAF_SRC}/src/p448" \
            -I"${LIBDECAF_SRC}/src/p448/arch_ref64" \
            -c "${src}" -o "${WORK_DIR}/libdecaf/$(basename "${src}" .c).o"
    done
    ar rcs "${WORK_DIR}/libdecaf/libdecaf_c.a" "${WORK_DIR}/libdecaf"/*.o
    export LIBDECAF_LIB_DIR="${WORK_DIR}/libdecaf"
    FEATURES+=("with_libdecaf")
fi

echo "[3/3] Running cross-implementation benchmark suite..."
if [[ "${#FEATURES[@]}" -gt 0 ]]; then
    IFS=, eval 'FEATURE_LIST="${FEATURES[*]}"'
    (cd "${REPO_ROOT}/bench/compare" && cargo run --release --features "${FEATURE_LIST}")
else
    (cd "${REPO_ROOT}/bench/compare" && cargo run --release)
fi

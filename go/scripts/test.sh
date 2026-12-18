#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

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
    echo "ERROR: 'go' toolchain not found on PATH or standard SDK locations (set GO=/path/to/go)." >&2
    exit 1
}

GO_BIN="$(detect_go)"
export PATH="$(dirname "${GO_BIN}"):/opt/homebrew/bin:/usr/local/bin:${PATH}"

cd "${GO_DIR}"
echo "==> Running go vet ($( "${GO_BIN}" version ))..."
CGO_ENABLED=1 "${GO_BIN}" vet ./...

echo "==> Running Decaf448 Go unit, RFC 9496, and C ABI tests..."
CGO_ENABLED=1 "${GO_BIN}" test -v -count=1 ./...

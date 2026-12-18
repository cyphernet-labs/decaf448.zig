#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FLUTTER_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

export PATH="/opt/homebrew/bin:/usr/local/bin:${PATH}"

detect_dart() {
    if [[ -n "${DART:-}" && -x "${DART}" ]]; then
        echo "${DART}"
        return 0
    fi
    if command -v dart >/dev/null 2>&1; then
        command -v dart
        return 0
    fi
    if command -v flutter >/dev/null 2>&1; then
        local flutter_bin
        flutter_bin="$(command -v flutter)"
        local sibling_dart
        sibling_dart="$(dirname "${flutter_bin}")/dart"
        if [[ -x "${sibling_dart}" ]]; then
            echo "${sibling_dart}"
            return 0
        fi
    fi
    echo "ERROR: 'dart' / 'flutter' SDK not found on PATH (install Flutter or set DART=/path/to/dart)." >&2
    exit 1
}

DART_BIN="$(detect_dart)"

cd "${FLUTTER_DIR}"
echo "==> Resolving Dart/Flutter package dependencies ($( "${DART_BIN}" --version ))..."
"${DART_BIN}" pub get

echo "==> Running dart analyze --fatal-infos..."
"${DART_BIN}" analyze --fatal-infos

echo "==> Running Decaf448 Flutter/Dart unit, RFC 9496, and C ABI tests..."
"${DART_BIN}" test -r expanded

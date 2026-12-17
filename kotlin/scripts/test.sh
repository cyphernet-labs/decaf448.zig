#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
KOTLIN_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO_ROOT="$(cd "$KOTLIN_DIR/.." && pwd)"

java_major_version() {
    local java_bin="$1"
    "$java_bin" -version 2>&1 | awk -F '[\".-]' '/version/ { print $2; exit }'
}

detect_java_home() {
    if [[ -n "${JAVA_HOME:-}" && -x "$JAVA_HOME/bin/java" ]]; then
        local ver
        ver="$(java_major_version "$JAVA_HOME/bin/java" || echo 0)"
        if [[ "$ver" =~ ^[0-9]+$ ]] && (( ver >= 22 )); then
            echo "$JAVA_HOME"
            return 0
        fi
    fi

    local candidates=(
        "/Applications/IntelliJ IDEA.app/Contents/jbr/Contents/Home"
        "/Applications/IntelliJ IDEA CE.app/Contents/jbr/Contents/Home"
        "/Applications/Android Studio.app/Contents/jbr/Contents/Home"
        "/Applications/Android Studio Preview.app/Contents/jbr/Contents/Home"
        "$HOME/Applications/IntelliJ IDEA.app/Contents/jbr/Contents/Home"
    )
    if command -v /usr/libexec/java_home >/dev/null 2>&1; then
        local mac_jh
        mac_jh="$(/usr/libexec/java_home -v 22+ 2>/dev/null || true)"
        if [[ -n "$mac_jh" ]]; then
            candidates=("$mac_jh" "${candidates[@]}")
        fi
    fi
    if command -v java >/dev/null 2>&1; then
        local path_java
        path_java="$(command -v java)"
        local ver
        ver="$(java_major_version "$path_java" || echo 0)"
        if [[ "$ver" =~ ^[0-9]+$ ]] && (( ver >= 22 )); then
            local resolved_home
            resolved_home="$("$path_java" -XshowSettings:properties -version 2>&1 | awk -F ' = ' '/java.home/ { print $2; exit }')"
            if [[ -n "$resolved_home" && -x "$resolved_home/bin/java" ]]; then
                echo "$resolved_home"
                return 0
            fi
        fi
    fi

    for cand in "${candidates[@]}"; do
        if [[ -x "$cand/bin/java" ]]; then
            local ver
            ver="$(java_major_version "$cand/bin/java" || echo 0)"
            if [[ "$ver" =~ ^[0-9]+$ ]] && (( ver >= 22 )); then
                echo "$cand"
                return 0
            fi
        fi
    done

    echo "ERROR: OpenJDK 22+ is required for java.lang.foreign.* (Project Panama FFM)." >&2
    exit 1
}

detect_kotlinc() {
    if [[ -n "${KOTLINC:-}" && -x "$KOTLINC" ]]; then
        echo "$KOTLINC"
        return 0
    fi
    if command -v kotlinc >/dev/null 2>&1; then
        command -v kotlinc
        return 0
    fi
    local candidates=(
        "/opt/homebrew/bin/kotlinc"
        "/usr/local/bin/kotlinc"
        "/Applications/IntelliJ IDEA.app/Contents/plugins/Kotlin/kotlinc/bin/kotlinc"
        "/Applications/IntelliJ IDEA CE.app/Contents/plugins/Kotlin/kotlinc/bin/kotlinc"
        "/Applications/Android Studio.app/Contents/plugins/Kotlin/kotlinc/bin/kotlinc"
        "/Applications/Android Studio Preview.app/Contents/plugins/Kotlin/kotlinc/bin/kotlinc"
    )
    for cand in "${candidates[@]}"; do
        if [[ -x "$cand" ]]; then
            echo "$cand"
            return 0
        fi
    done

    echo "ERROR: kotlinc not found on PATH or standard installation paths." >&2
    exit 1
}

resolve_kotlin_lib_dir() {
    local kotlinc_bin="$1"
    local direct_home
    direct_home="$(cd "$(dirname "$kotlinc_bin")/.." && pwd)"
    if [[ -f "$direct_home/lib/kotlin-stdlib.jar" ]]; then
        echo "$direct_home/lib"
        return 0
    fi
    if [[ -f "$direct_home/libexec/lib/kotlin-stdlib.jar" ]]; then
        echo "$direct_home/libexec/lib"
        return 0
    fi
    if [[ -L "$kotlinc_bin" ]]; then
        local real_bin
        real_bin="$(python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$kotlinc_bin")"
        local real_home
        real_home="$(cd "$(dirname "$real_bin")/.." && pwd)"
        if [[ -f "$real_home/lib/kotlin-stdlib.jar" ]]; then
            echo "$real_home/lib"
            return 0
        fi
        if [[ -f "$real_home/libexec/lib/kotlin-stdlib.jar" ]]; then
            echo "$real_home/libexec/lib"
            return 0
        fi
    fi
    echo "ERROR: Could not locate kotlin-stdlib.jar relative to $kotlinc_bin" >&2
    exit 1
}

JAVA_HOME="$(detect_java_home)"
export JAVA_HOME
JAVA_BIN="$JAVA_HOME/bin/java"

KOTLINC_BIN="$(detect_kotlinc)"
KOTLIN_LIB_DIR="$(resolve_kotlin_lib_dir "$KOTLINC_BIN")"
KOTLIN_STDLIB_JAR="$KOTLIN_LIB_DIR/kotlin-stdlib.jar"
KOTLIN_TEST_JAR="$KOTLIN_LIB_DIR/kotlin-test.jar"
KOTLIN_TEST_JUNIT5_JAR="$KOTLIN_LIB_DIR/kotlin-test-junit5.jar"

if [[ ! -f "$KOTLIN_STDLIB_JAR" || ! -f "$KOTLIN_TEST_JAR" ]]; then
    echo "ERROR: Missing kotlin-stdlib.jar or kotlin-test.jar under $KOTLIN_LIB_DIR" >&2
    exit 1
fi

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/decaf448-kotlin-test.XXXXXX")"
trap 'rm -rf "$WORK_DIR"' EXIT

echo "Using JAVA_HOME=$JAVA_HOME"
echo "Using KOTLINC=$KOTLINC_BIN (lib=$KOTLIN_LIB_DIR)"

MAIN_JAR="$WORK_DIR/decaf448.jar"
TEST_JAR="$WORK_DIR/decaf448-test.jar"
JUNIT_STUB_JAR="$WORK_DIR/junit-jupiter-stub.jar"
JUNIT_STUB_SRC="$WORK_DIR/JUnitJupiterTestStub.kt"

printf '%s\n' \
    'package org.junit.jupiter.api' \
    '@Target(AnnotationTarget.FUNCTION)' \
    '@Retention(AnnotationRetention.RUNTIME)' \
    'annotation class Test' > "$JUNIT_STUB_SRC"

COMMON_KOTLINC_FLAGS=(-Werror -jvm-target 22)

"$KOTLINC_BIN" "${COMMON_KOTLINC_FLAGS[@]}" "$JUNIT_STUB_SRC" -d "$JUNIT_STUB_JAR"

TEST_COMPILE_JARS="$KOTLIN_TEST_JAR:$JUNIT_STUB_JAR"
if [[ -f "$KOTLIN_TEST_JUNIT5_JAR" ]]; then
    TEST_COMPILE_JARS="$TEST_COMPILE_JARS:$KOTLIN_TEST_JUNIT5_JAR"
fi

echo "[1/2] Compiling io.cyphernet.decaf448..."
"$KOTLINC_BIN" "${COMMON_KOTLINC_FLAGS[@]}" \
    "$KOTLIN_DIR"/src/main/kotlin/io/cyphernet/decaf448/*.kt \
    -d "$MAIN_JAR"

echo "[2/2] Compiling io.cyphernet.decaf448 tests..."
"$KOTLINC_BIN" "${COMMON_KOTLINC_FLAGS[@]}" \
    -cp "$MAIN_JAR:$TEST_COMPILE_JARS" \
    "-Xfriend-paths=$MAIN_JAR" \
    "$KOTLIN_DIR"/src/test/kotlin/io/cyphernet/decaf448/*.kt \
    -d "$TEST_JAR"

RUNTIME_CP="$KOTLIN_STDLIB_JAR:$KOTLIN_TEST_JAR:$JUNIT_STUB_JAR:$MAIN_JAR:$TEST_JAR"

echo "Running Kotlin/JVM Project Panama test suite..."
(
    cd "$REPO_ROOT"
    "$JAVA_BIN" --enable-native-access=ALL-UNNAMED -ea \
        -cp "$RUNTIME_CP" \
        io.cyphernet.decaf448.TestMainKt
)

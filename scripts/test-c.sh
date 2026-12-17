#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

OS="$(uname -s)"
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
PROFILE="${DRYEXEC_PROFILE:-debug}"
LIB_DIR="$TARGET_DIR/$PROFILE"

if ! command -v cbindgen >/dev/null 2>&1; then
    echo "ERROR: cbindgen is required to verify include/dryexec.h drift. Install: cargo install --locked cbindgen"
    exit 1
fi

echo "==> Verifying include/dryexec.h matches cbindgen output..."
cbindgen --config crates/dry-exec-c/cbindgen.toml --crate dry-exec-c | diff -u include/dryexec.h -

echo "==> Building dry-exec-c ($PROFILE)..."
if [ "$PROFILE" = "release" ]; then
    cargo build --release -p dry-exec-c
else
    cargo build -p dry-exec-c
fi

TMP_OUT="$(mktemp -d)"
trap 'rm -rf "$TMP_OUT"' EXIT

if [ "$OS" = "Darwin" ]; then
    SHARED_LIB="$LIB_DIR/libdryexec.dylib"
    STATIC_LIBS=("$LIB_DIR/libdryexec.a" -framework Security -lpthread -ldl -lm)
    RPATH_FLAG="-Wl,-rpath,$LIB_DIR"
else
    SHARED_LIB="$LIB_DIR/libdryexec.so"
    STATIC_LIBS=("$LIB_DIR/libdryexec.a" -lpthread -ldl -lm)
    RPATH_FLAG="-Wl,-rpath,$LIB_DIR"
fi

echo "==> Running C99 test suite (dynamic link)..."
cc -std=c99 -Wall -Wextra -Werror -pedantic -Iinclude \
    tests/c/test_libdryexec.c "$SHARED_LIB" "$RPATH_FLAG" \
    -o "$TMP_OUT/test_libdryexec_dyn"
"$TMP_OUT/test_libdryexec_dyn"

echo "==> Running C99 test suite (static link)..."
cc -std=c99 -Wall -Wextra -Werror -pedantic -Iinclude \
    tests/c/test_libdryexec.c "${STATIC_LIBS[@]}" \
    -o "$TMP_OUT/test_libdryexec_stat"
"$TMP_OUT/test_libdryexec_stat"

echo "==> Verifying C++17 example compilation and link..."
c++ -std=c++17 -Wall -Wextra -Werror -pedantic -Iinclude \
    -x c++ examples/c/workspace_trial.c -x none "$SHARED_LIB" "$RPATH_FLAG" \
    -o "$TMP_OUT/workspace_trial_cpp"

echo "==> Verifying exported C symbols and zero Python runtime dependency..."
if [ "$OS" = "Darwin" ]; then
    SYMS="$(nm -gU "$SHARED_LIB")"
    DEPS="$(otool -L "$SHARED_LIB")"
else
    SYMS="$(nm -D --defined-only "$SHARED_LIB")"
    DEPS="$(ldd "$SHARED_LIB")"
fi

if ! printf '%s\n' "$SYMS" | grep -q 'dryexec_trial_run'; then
    echo "ERROR: missing dryexec_trial_run symbol in $SHARED_LIB"
    exit 1
fi
if printf '%s\n' "$DEPS" | grep -iq 'python'; then
    echo "ERROR: libdryexec unexpectedly links Python:"
    printf '%s\n' "$DEPS"
    exit 1
fi

echo "==> libdryexec C/C++ verification passed."

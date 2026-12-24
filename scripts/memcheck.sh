#!/bin/sh
# the memcheck sweep of the unit set (the test infra T-B14): every
# ctest binary rides valgrind memcheck against the release build -
# the fd-leak class (the P7S-08 / P6S-36 / P6S-37 shapes) and the
# heap misuses surface as the definite and the indirect leaks or the
# invalid reads, the run fails hard on any of them
#
# usage: scripts/memcheck.sh [test names...]   (WSL, valgrind required)
#   BUILD=build/linux-asan   - the sanitizer build rides too (the
#   valgrind and the asan never mix in one binary, the asan preset
#   stays out of the default sweep)
# the exit: non-zero on any valgrind error or a failed binary
set -u

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BUILD=${BUILD:-$ROOT/build/linux-release}
LOGDIR=${LOGDIR:-$ROOT/build/memcheck}
SUPP="$ROOT/scripts/valgrind.supp"

command -v valgrind >/dev/null 2>&1 || {
    echo "memcheck: valgrind is required" >&2
    exit 1
}
[ -d "$BUILD" ] || {
    echo "memcheck: the build is missing: $BUILD" >&2
    exit 1
}

mkdir -p "$LOGDIR"

# the sweep marker: the pins that read the supervisor overhead (the
# valgrind fds of the child, the timing shapes) relax under it - the
# memory contract stays the verdict

export S3_TEST_MEMCHECK=1

if [ $# -gt 0 ]; then

    BINARIES=""

    for name in "$@"; do
        [ -x "$BUILD/$name" ] || {
            echo "memcheck: no binary $name in $BUILD" >&2
            exit 1
        }
        BINARIES="$BINARIES $BUILD/$name"
    done

else
    BINARIES=$(ls "$BUILD"/test_* 2>/dev/null)
fi

FAILS=0
TOTAL=0

for bin in $BINARIES; do

    name=$(basename "$bin")
    TOTAL=$((TOTAL + 1))
    log="$LOGDIR/$name.log"

    # the definite and the indirect leaks are the errors (the exit
    # 97), the still-reachable blocks of the libc and the openssl
    # internals stay out of the verdict; the test binary's own
    # chatter rides /dev/null, the valgrind report keeps the log;
    # the forked serve children of the fixture legs stay silent -
    # the child inherits the parent heap at the fork and the _exit
    # snapshot of it is noise by construction

    if valgrind --leak-check=full \
                --show-leak-kinds=definite,indirect \
                --errors-for-leak-kinds=definite,indirect \
                --track-origins=yes \
                --child-silent-after-fork=yes \
                --suppressions="$SUPP" \
                --error-exitcode=97 \
                --log-file="$log" \
                "$bin" >/dev/null 2>&1; then
        echo "memcheck: $name OK"
        rm -f "$log"

    else
        rc=$?

        if [ "$rc" -eq 97 ]; then
            echo "memcheck: $name ERRORS (see $log)"

        else
            echo "memcheck: $name FAILED rc=$rc (see $log)"
        fi

        FAILS=$((FAILS + 1))
    fi
done

echo "memcheck: $((TOTAL - FAILS))/$TOTAL binaries clean"

[ "$FAILS" -eq 0 ]

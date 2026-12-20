#!/bin/sh
# the utmp/wtmp session accounting e2e (the backlogged item 16): the
# pty session surfaces in the redirected utmp the way sshd surfaces
# in the system one, and the slot dies with the session
#
#   1. the startup sweep: the dead-pid tail seeded before the start
#      flips to the DEAD_PROCESS by the time the listener is up
#   2. the pty session: the USER_PROCESS record carries the url user
#      and the peer address, the logout rewrites the slot and the
#      wtmp keeps both records
#   3. the exec leg without a pty leaves no record (the sshd parity)
#   4. the --utmp off control: the accounting stays silent - no
#      record, the startup carries the off line
#   5. the absent infrastructure (both database files missing, the
#      systemd builds without the utmp): the startup stays silent -
#      the two-tier diagnostics of the item 18 (the misconfiguration
#      warn rides only the present-but-unwritable shape)
#
# the verdicts: UTMP-E2E OK / FAILED
#
# usage: interop/utmp-e2e.sh   (WSL)
# requires: the daemon and the client built (build/linux-release),
# python3 (the utmp record walker), script(1) (the pty console)
set -u

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BUILD=${BUILD:-$ROOT/build/linux-release}
BIN=${SSH3C_SERVER_BIN:-$BUILD/ssh3-server}

die() {
    echo "utmp-e2e: $1" >&2
    exit 1
}

[ -x "$BIN" ] || die "the daemon is not built: $BIN"
[ -x "$BUILD/ssh3" ] || die "the product client is not built: $BUILD/ssh3"
command -v python3 >/dev/null 2>&1 || die "python3 is required"
command -v script >/dev/null 2>&1 || die "script(1) is required"

FAILURES=0

pass() {
    echo "   PASS: $1"
}

fail() {
    echo "   FAIL: $1"
    FAILURES=$((FAILURES + 1))
}

SRVPIDS=

cleanup() {

    for p in $SRVPIDS; do
        kill "$p" 2>/dev/null
        wait "$p" 2>/dev/null
    done

    if [ -n "${UTMP_E2E_KEEP:-}" ]; then
        echo "utmp-e2e: the work dir kept: $WORK" >&2
        return
    fi

    rm -rf "$WORK"
}

trap cleanup EXIT INT TERM

WORK=$(mktemp -d /tmp/s3cutmp.XXXXXX)

S_LOG="$WORK/srv.log"

# the empty pair: the startup sweep walks them, the legs append

: > "$WORK/utmp"
: > "$WORK/wtmp"

# the utmp record shape: the glibc slot of 384 bytes
#   ut_type(2) pad(2) ut_pid(4) line(32) id(4) user(32) host(256)
#   exit(4) session(4) tv(8) addr(16) reserved(20); the legs walk it
#   with the inline python3 heredocs below

# the dead pid: a child the shell already reaped

sh -c 'exit 0' &
DEAD_PID=$!
wait "$DEAD_PID" 2>/dev/null

# seed the stale tail straight into the redirected utmp

python3 - "$WORK/utmp" pts/9 ts/9 stale "$DEAD_PID" <<'PYEOF'
import struct
import sys

TYPE_USER_PROCESS = 7

FMT = "<h 2x i 32s 4s 32s 256s h h i i i 4i 20x"

rec = struct.pack(
    FMT,
    TYPE_USER_PROCESS,
    int(sys.argv[5]),
    sys.argv[2].encode(),
    sys.argv[3].encode(),
    sys.argv[4].encode(),
    b"",
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
)

with open(sys.argv[1], "ab") as f:
    f.write(rec)
PYEOF

# the keys and the self-signed pair of the stand

openssl genpkey -algorithm ed25519 -out "$WORK/priv.pem" 2>/dev/null || die "openssl genpkey failed"

{
    printf '\000\000\000\013ssh-ed25519\000\000\000\040'
    openssl pkey -in "$WORK/priv.pem" -pubout -outform DER 2>/dev/null | tail -c 32
} | base64 | tr -d '\n' > "$WORK/blob.pub"

printf 'ssh-ed25519 %s utmp-e2e\n' "$(cat "$WORK/blob.pub")" > "$WORK/authorized_keys"

openssl req -x509 -newkey rsa:2048 -nodes -keyout "$WORK/key.pem" -out "$WORK/cert.pem" \
    -days 2 -subj /CN=utmp-e2e 2>/dev/null || die "openssl req failed"

mkdir -p "$WORK/home/.ssh3"

S_PID=

# the daemon port, the paths, the log name and the extra flags ride
# the globals (the function must not run in the $( ) subshell: the
# SRVPIDS bookkeeping would land in the subshell and the cleanup
# would kill nothing - the leak shape the pam e2e caught)

SRV_PORT=0
U_PATH="$WORK/utmp"
W_PATH="$WORK/wtmp"
S_LOG_NAME="srv.log"
SRV_FLAGS=

start_srv() {
    SRV_PORT=$((49600 + ($$ % 400)))

    nohup env SSH3C_PROTO=1 \
        S3_UTMP_PATH="$U_PATH" S3_WTMP_PATH="$W_PATH" \
        "$BIN" -3 -l "127.0.0.1:$SRV_PORT" -c "$WORK/cert.pem" -k "$WORK/key.pem" \
        -K "$WORK/authorized_keys" $SRV_FLAGS > "$WORK/$S_LOG_NAME" 2>&1 < /dev/null &
    S_PID=$!
    SRVPIDS="$SRVPIDS $S_PID"

    S_J=0

    while [ "$S_J" -lt 50 ]; do

        if grep -q INTEROP-LISTEN "$WORK/$S_LOG_NAME" 2>/dev/null; then
            return 0
        fi

        sleep 0.1
        S_J=$((S_J + 1))
    done

    return 1
}

start_srv || die "the daemon did not start"

PORT=$SRV_PORT

printf '%s x509-certificate %s\n' "127.0.0.1:$PORT/ssh3-term" \
    "$(openssl x509 -in "$WORK/cert.pem" -outform DER | base64 -w0)" \
    > "$WORK/home/.ssh3/known_hosts"

echo "== leg 1: the startup sweep flips the dead tail"

if [ "$(python3 - "$WORK/utmp" <<'PYEOF'
import struct
import sys

FMT = "<h 2x i 32s 4s 32s 256s h h i i i 4i 20x"

blob = open(sys.argv[1], "rb").read()

n = 0

for off in range(0, len(blob) - len(blob) % 384, 384):
    if struct.unpack_from(FMT, blob, off)[0] == 8:
        n += 1

print(n)
PYEOF
)" -ge 1 ]; then
    pass "the seeded stale tail flipped to the DEAD_PROCESS"
else
    fail "the stale tail survived the startup sweep"
fi

echo "== leg 2: the pty session rides utmp and dies with the session"

echo 'exit' | HOME="$WORK/home" timeout -k 5 30 \
    script -qec "$BUILD/ssh3 -i $WORK/priv.pem client@127.0.0.1:$PORT/ssh3-term" \
    /dev/null > /dev/null 2>&1

# the lifecycle assertion rides both databases: the wtmp keeps the
# login of client (the USER_PROCESS with the identity), the slot of
# the same line ends as the DEAD_PROCESS (the identity cleared) - the
# line rides the lowest free pts, the lookup crosses the two

STALE=0
VERDICT=none

while [ "$STALE" -lt 50 ]; do

    VERDICT=$(python3 - "$WORK/utmp" "$WORK/wtmp" <<'PYEOF'
import struct
import sys

FMT = "<h 2x i 32s 4s 32s 256s h h i i i 4i 20x"


def recs(path):
    blob = open(path, "rb").read()

    return [
        struct.unpack_from(FMT, blob, off)
        for off in range(0, len(blob) - len(blob) % 384, 384)
    ]


logins = {
    r[2].split(b"\0")[0]
    for r in recs(sys.argv[2])
    if r[0] == 7 and r[4].split(b"\0")[0] == b"client"
}

dead = {r[2].split(b"\0")[0] for r in recs(sys.argv[1]) if r[0] == 8}

hit = sorted(logins & dead)

print(hit[0].decode() if hit else "none")
PYEOF
)

    case "$VERDICT" in
    none) sleep 0.1 && STALE=$((STALE + 1)) ;;
    *) break ;;
    esac
done

case "$VERDICT" in
none) fail "the login of client never died as the slot" ;;
*) pass "the login of client rode the slot and died on it ($VERDICT)" ;;
esac

WTMP_N=$(python3 - "$WORK/wtmp" <<'PYEOF'
import struct
import sys

blob = open(sys.argv[1], "rb").read()

print(len(blob) // 384)
PYEOF
)

if [ "$WTMP_N" -ge 2 ]; then
    pass "the wtmp keeps the history ($WTMP_N records)"
else
    fail "the wtmp lost the history ($WTMP_N records of 2)"
fi

echo "== leg 3: the exec without a pty leaves no record"

HOME="$WORK/home" timeout -k 5 30 "$BUILD/ssh3" -T -i "$WORK/priv.pem" \
    "client@127.0.0.1:$PORT/ssh3-term" "printf S3-EXEC-NOPTY" > /dev/null 2>&1

sleep 1

LIVE_N=$(python3 - "$WORK/utmp" <<'PYEOF'
import struct
import sys

FMT = "<h 2x i 32s 4s 32s 256s h h i i i 4i 20x"

blob = open(sys.argv[1], "rb").read()

n = 0

for off in range(0, len(blob) - len(blob) % 384, 384):
    if struct.unpack_from(FMT, blob, off)[0] == 7:
        n += 1

print(n)
PYEOF
)

if [ "$LIVE_N" -eq 0 ]; then
    pass "the exec leg left no USER_PROCESS record"
else
    fail "the exec leg wrote a record ($LIVE_N live)"
fi

stop_server() {
    sudo -n kill -TERM "$1" >/dev/null 2>&1
    wait "$1" 2>/dev/null
}

echo "== leg 4: the --utmp off control keeps the accounting silent"

U_PATH="$WORK/utmp"
W_PATH="$WORK/wtmp"
S_LOG_NAME="srv4.log"
SRV_FLAGS="--utmp off"

stop_daemon() {
    kill -TERM "$S_PID" >/dev/null 2>&1
    wait "$S_PID" 2>/dev/null
}

stop_daemon
start_srv || die "the leg-4 daemon did not start"

if grep -q "utmp session accounting off (--utmp off)" "$WORK/srv4.log"; then
    pass "the startup carries the --utmp off line"
else
    fail "no --utmp off startup line: $(tail -2 "$WORK/srv4.log")"
fi

echo 'exit' | HOME="$WORK/home" timeout -k 5 30 \
    script -qec "$BUILD/ssh3 -i $WORK/priv.pem client@127.0.0.1:$SRV_PORT/ssh3-term" \
    /dev/null > /dev/null 2>&1

sleep 1

OFF_N=$(python3 - "$WORK/utmp" <<'PYEOF'
import struct
import sys

FMT = "<h 2x i 32s 4s 32s 256s h h i i i 4i 20x"

blob = open(sys.argv[1], "rb").read()

n = 0

for off in range(0, len(blob) - len(blob) % 384, 384):
    if struct.unpack_from(FMT, blob, off)[0] == 7:
        n += 1

print(n)
PYEOF
)

if [ "$OFF_N" -eq 0 ]; then
    pass "the --utmp off session left no USER_PROCESS record"
else
    fail "the --utmp off session wrote a record ($OFF_N live)"
fi

echo "== leg 5: the absent infrastructure stays silent (the item 18 two-tier)"

U_PATH="$WORK/absent/utmp"
W_PATH="$WORK/absent/wtmp"
S_LOG_NAME="srv5.log"
SRV_FLAGS=

stop_daemon
start_srv || die "the leg-5 daemon did not start"

if grep -q "no utmp infrastructure on this host" "$WORK/srv5.log"; then
    pass "the absent infrastructure rides the silent info line"
else
    fail "no absent-infrastructure line: $(tail -2 "$WORK/srv5.log")"
fi

if grep -q "utmp not writable" "$WORK/srv5.log"; then
    fail "the misconfiguration warn fired on the absent infrastructure"
else
    pass "no misconfiguration warn on the absent infrastructure"
fi

echo

if [ "$FAILURES" -eq 0 ]; then
    echo "UTMP-E2E OK"
else
    echo "UTMP-E2E FAILED: $FAILURES"
    exit 1
fi

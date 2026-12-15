#!/bin/sh
# the PAM session registration e2e (the backlogged item 17): the pty
# session of the root-run daemon registers in the logind session
# store (loginctl) - the w(1)/who(1) visibility on the systemd hosts
#
#   1. the pty session with UsePAM on: the logind session of the
#      service ssh3d appears, closes with the session
#   2. the UsePAM off control: no logind session
#
# the verdicts: PAM-E2E OK / FAILED
#
# usage: sudo interop/pam-e2e.sh   (WSL, the root run needs the
# /etc/pam.d/ssh3d write and the logind query)
set -u

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BUILD=${BUILD:-$ROOT/build/linux-release}
BIN=${SSH3C_SERVER_BIN:-$BUILD/ssh3-server}

die() {
    echo "pam-e2e: $1" >&2
    exit 1
}

[ "$(id -u)" = "0" ] || die "run as root (the pam config + the logind query)"
[ -x "$BIN" ] || die "the daemon is not built: $BIN"
[ -x "$BUILD/ssh3" ] || die "the product client is not built: $BUILD/ssh3"
command -v loginctl >/dev/null 2>&1 || die "loginctl is required"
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

    rm -rf "$WORK"
}

trap cleanup EXIT INT TERM

WORK=$(mktemp -d /tmp/s3cpam.XXXXXX)

S_LOG="$WORK/srv.log"

: > "$WORK/utmp"

# the service config of the stand: the deterministic permit + the
# systemd hook (the logind session the legs query)

mkdir -p /etc/pam.d
printf 'account sufficient pam_permit.so\nsession required pam_permit.so\nsession optional pam_systemd.so\n' \
    > /etc/pam.d/ssh3d

# the keys and the self-signed pair

openssl genpkey -algorithm ed25519 -out "$WORK/priv.pem" 2>/dev/null || die "openssl genpkey failed"

{
    printf '\000\000\000\013ssh-ed25519\000\000\000\040'
    openssl pkey -in "$WORK/priv.pem" -pubout -outform DER 2>/dev/null | tail -c 32
} | base64 | tr -d '\n' > "$WORK/blob.pub"

printf 'ssh-ed25519 %s pam-e2e\n' "$(cat "$WORK/blob.pub")" > "$WORK/authorized_keys"

openssl req -x509 -newkey rsa:2048 -nodes -keyout "$WORK/key.pem" -out "$WORK/cert.pem" \
    -days 2 -subj /CN=pam-e2e 2>/dev/null || die "openssl req failed"

mkdir -p "$WORK/home/.ssh3"

S_PID=

start_srv() {
    S_P=$((49700 + ($$ % 300)))

    setsid nohup env SSH3C_PROTO=1 "$BIN" -3 -l "127.0.0.1:$S_P" \
        -c "$WORK/cert.pem" -k "$WORK/key.pem" \
        -K "$WORK/authorized_keys" > "$S_LOG" 2>&1 < /dev/null &
    S_PID=$!
    SRVPIDS="$SRVPIDS $S_PID"

    S_J=0

    while [ "$S_J" -lt 50 ]; do

        if grep -q INTEROP-LISTEN "$S_LOG" 2>/dev/null; then
            grep -oE 'port=[0-9]+' "$S_LOG" | head -1 | cut -d= -f2
            return 0
        fi

        sleep 0.1
        S_J=$((S_J + 1))
    done

    return 1
}

# the logind session count of the service ssh3d

pam_sessions() {
    loginctl list-sessions --no-legend 2>/dev/null | grep -c " ssh3d " || true
}

echo "== leg 1: the pty session registers in the logind"

PORT=$(start_srv) || die "the daemon did not start"

printf '%s x509-certificate %s\n' "127.0.0.1:$PORT/ssh3-term" \
    "$(openssl x509 -in "$WORK/cert.pem" -outform DER | base64 -w0)" \
    > "$WORK/home/.ssh3/known_hosts"

BEFORE=$(pam_sessions)

echo 'loginctl list-sessions --no-legend | grep ssh3d; w; sleep 1; exit' | HOME="$WORK/home" timeout -k 5 30 \
    script -qec "$BUILD/ssh3 -i $WORK/priv.pem max@127.0.0.1:$PORT/ssh3-term" \
    /dev/null > "$WORK/session.out" 2>&1

if tr -d '\r' < "$WORK/session.out" | grep -q "ssh3d"; then
    pass "the ssh3d logind session visible inside the pty (loginctl + w)"
else
    fail "no ssh3d logind session inside the pty session"
fi

echo "== leg 2: the session closed with the pty (the grace poll)"

S_I=0

while [ "$S_I" -lt 40 ]; do

    if [ "$(pam_sessions)" -le "$BEFORE" ]; then
        break
    fi

    sleep 0.25
    S_I=$((S_I + 1))
done

if [ "$(pam_sessions)" -le "$BEFORE" ]; then
    pass "the logind session closed with the pty session"
else
    fail "the logind session leaks"
fi

echo "== leg 3: the UsePAM off keeps the logind clean (the control)"

S2_P=$((49700 + ($$ % 300) + 100))

setsid nohup env SSH3C_PROTO=1 SSH3_USE_PAM=0 "$BIN" -3 -l "127.0.0.1:$S2_P" \
    -c "$WORK/cert.pem" -k "$WORK/key.pem" \
    -K "$WORK/authorized_keys" > "$WORK/srv2.log" 2>&1 < /dev/null &
S_PID2=$!
SRVPIDS="$SRVPIDS $S_PID2"

S_J=0

while [ "$S_J" -lt 50 ]; do

    if grep -q "port=$S2_P" "$WORK/srv2.log" 2>/dev/null; then
        break
    fi

    sleep 0.1
    S_J=$((S_J + 1))
done

printf '%s x509-certificate %s\n' "127.0.0.1:$S2_P/ssh3-term" \
    "$(openssl x509 -in "$WORK/cert.pem" -outform DER | base64 -w0)" \
    > "$WORK/home/.ssh3/known_hosts"

BEFORE2=$(pam_sessions)

echo 'exit' | HOME="$WORK/home" timeout -k 5 30 \
    script -qec "$BUILD/ssh3 -i $WORK/priv.pem max@127.0.0.1:$S2_P/ssh3-term" \
    /dev/null > /dev/null 2>&1

AFTER2=$(pam_sessions)

if [ "$AFTER2" -le "$BEFORE2" ]; then
    pass "the UsePAM off keeps the logind clean"
else
    fail "the UsePAM off still registers ($BEFORE2 -> $AFTER2)"
fi

echo

if [ "$FAILURES" -eq 0 ]; then
    echo "PAM-E2E OK"
else
    echo "PAM-E2E FAILED: $FAILURES"
    exit 1
fi

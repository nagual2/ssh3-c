#!/bin/sh
# the session parking lot e2e (the wave 16): the interactive session
# of the first dial parks when the connection dies (the ~. escape
# disconnect rides the teardown CC), the re-dial with the same
# session token attaches the OLD shell - the output produced while
# parked replays through the ring, the fresh dial (no token) rides a
# fresh session.  Verdict: SESSION-PARK-E2E OK / FAILED

set -u

# the build rides the tree of the script (the S3SP_BUILD pin overrides
# for the debug runs against a foreign build)

BUILD=${S3SP_BUILD:-$(cd "$(dirname "$0")/.." && pwd)/build/linux-release}
BIN=$BUILD/ssh3-server
CLI=$BUILD/ssh3

# the optional pin of the tree (the debug run): S3OPT_WORK + S3OPT_KEEP

if [ -n "${S3OPT_WORK:-}" ]; then
    WORK=$S3OPT_WORK
    rm -rf "$WORK"
    mkdir -p "$WORK"
else
    WORK=$(mktemp -d /tmp/s3parke2e.XXXXXX)
fi

FAILURES=0

pass() {
    echo "   PASS: $1"
}

fail() {
    echo "   FAIL: $1"
    FAILURES=$((FAILURES + 1))
}

die() {
    echo "session-park-e2e: $1" >&2
    exit 1
}

[ -x "$BIN" ] || die "the daemon is not built: $BIN"
[ -x "$CLI" ] || die "the product client is not built: $CLI"

SRVPID=
SRVPORT=
SRVLOG=

CLI1PID=

cleanup() {

    if [ -n "$CLI1PID" ]; then
        kill -9 "$CLI1PID" 2>/dev/null
        CLI1PID=
    fi

    if [ -n "$SRVPID" ]; then
        kill "$SRVPID" 2>/dev/null
        wait "$SRVPID" 2>/dev/null
        SRVPID=
    fi

    [ -n "${S3OPT_KEEP:-}" ] || rm -rf "$WORK"
}

trap cleanup EXIT INT TERM

# the identity: the PKCS8 ed25519 of the client (the cert-verify
# shape), the authorized_keys line built by hand

openssl genpkey -algorithm ed25519 -out "$WORK/priv.pem" 2>/dev/null || die "openssl genpkey failed"

{
    printf '\000\000\000\013ssh-ed25519\000\000\000\040'
    openssl pkey -in "$WORK/priv.pem" -pubout -outform DER 2>/dev/null | tail -c 32
} | base64 | tr -d '\n' > "$WORK/blob.pub"

printf 'ssh-ed25519 %s session-park-e2e\n' "$(cat "$WORK/blob.pub")" > "$WORK/authorized_keys"

# the daemon certificate: the self-signed pair, the client legs ride
# -insecure (the park semantics need no trust)

# the daemon port: the free ephemeral pick (the bind race is the
# price of the one-shot run)

SRVPORT=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()') ||
    die "the free port pick failed"

SRVLOG="$WORK/srv.log"

openssl req -x509 -newkey rsa:2048 -nodes -keyout "$WORK/srv.key" -out "$WORK/srv.pem" \
    -days 2 -subj //CN=session-park-e2e 2>/dev/null || die "the daemon cert failed"

setsid nohup env SSH3C_PROTO=1 SSH3_SESSION_PARK_SECONDS=30 "$BIN" -3 -l "127.0.0.1:$SRVPORT" \
    -c "$WORK/srv.pem" -k "$WORK/srv.key" -K "$WORK/authorized_keys" > "$SRVLOG" 2>&1 < /dev/null &
SRVPID=$!

i=0

while [ "$i" -lt 50 ]; do

    if grep -q INTEROP-LISTEN "$SRVLOG" 2>/dev/null; then
        break
    fi

    if ! kill -0 "$SRVPID" 2>/dev/null; then
        die "the daemon died on the start ($(tail -2 "$SRVLOG" | tr '\n' ' '))"
    fi

    sleep 0.1
    i=$((i + 1))
done

grep -q INTEROP-LISTEN "$SRVLOG" || die "the daemon did not announce the listener"

# the fifo of the first dial: the stdin lives (the shell stays open
# while the commands feed), the ~. escape disconnects

mkfifo "$WORK/in.fifo"

S3_SESSION_TOKEN=aabbccdd00112233445566778899aabb \
    setsid nohup "$CLI" -insecure -i "$WORK/priv.pem" \
    "client@127.0.0.1:$SRVPORT/ssh3-term" < "$WORK/in.fifo" > "$WORK/run1.out" 2>&1 &
CLI1PID=$!

# the fifo opens when the client reads it

exec 9> "$WORK/in.fifo"

i=0

while [ "$i" -lt 50 ]; do

    if grep -q INTEROP-LISTEN "$SRVLOG" 2>/dev/null && [ -n "$(cat "$WORK/run1.out" 2>/dev/null)" ]; then
        break
    fi

    sleep 0.1
    i=$((i + 1))
done

# the old session streams the marker series: the kill lands mid-run,
# the head of the series dies with the failed send, the tail flows
# into the parked ring (the parked pump drains the pty master)

printf "for i in 1 2 3 4 5 6 7 8 9 10; do echo PARK-M-\$i; sleep 1; done\n" >&9
sleep 1

# the disconnect: the client dies, the dead UDP port echoes the next
# server send - the fast close of the wave 12, the park rides under
# the token

kill -9 "$CLI1PID" 2>/dev/null
CLI1PID=

i=0

while [ "$i" -lt 100 ]; do

    if grep -q "INTEROP-SESSION-PARK" "$SRVLOG" 2>/dev/null; then
        break
    fi

    sleep 0.2
    i=$((i + 1))
done

grep -q "INTEROP-SESSION-PARK" "$SRVLOG" && pass "the session parked on the connection death" ||
    fail "the park did not ride ($(grep -cE 'PARK|CANCEL|ATTACH' "$SRVLOG") markers)"

# the re-dial: the same token, the exec form - the attach rides at
# the exec dispatch and the command of the re-dial is a NO-OP (the
# original command already runs in the parked child): the parked+live
# markers deliver, the command never runs twice (the wave 17)

S3_SESSION_TOKEN=aabbccdd00112233445566778899aabb \
    timeout -k 5 60 "$CLI" -n -insecure -i "$WORK/priv.pem" \
    "client@127.0.0.1:$SRVPORT/ssh3-term" "echo ATTACH-RIDE" \
    < /dev/null > "$WORK/run2.out" 2>&1

grep -q "INTEROP-SESSION-ATTACH" "$SRVLOG" && pass "the re-dial attached the parked session" ||
    fail "the attach did not ride"

grep -qE "PARK-M-[2-9]|PARK-M-10" "$WORK/run2.out" &&
    pass "the parked command output delivered (the ring + the live tail)" ||
    fail "the command output is missing ($(tail -2 "$WORK/run2.out" | tr '\n' ' '))"

grep -q "ATTACH-RIDE" "$WORK/run2.out" &&
    fail "the re-dial command re-ran (the no-op exec broke)" ||
    pass "the re-dial command stayed a no-op (the command ran once)"

# the control: the fresh dial (no token) - the new session, no parked
# replay

timeout 30 "$CLI" -n -insecure -i "$WORK/priv.pem" \
    "client@127.0.0.1:$SRVPORT/ssh3-term" "echo FRESH-RIDE" < /dev/null > "$WORK/run3.out" 2> "$WORK/run3.err"

grep -q "FRESH-RIDE" "$WORK/run3.out" && pass "the fresh dial rides a fresh session" ||
    fail "the fresh dial broke"

grep -q "PARKED-MARK" "$WORK/run3.out" && fail "the fresh dial replayed the parked ring" ||
    pass "the fresh dial carries no parked replay"

# the -n command shape of the MCP drivers (the wave 21): stdout carries
# the command output alone and stderr stays empty - no banner, no
# client line rides the scripted run

[ "$(cat "$WORK/run3.out")" = "FRESH-RIDE" ] && pass "the -n run prints the command output alone" ||
    fail "the -n run prints extra lines ($(tr '\n' '|' < "$WORK/run3.out"))"

[ ! -s "$WORK/run3.err" ] && pass "the -n run prints nothing on stderr" ||
    fail "the -n run prints on stderr ($(head -c 120 "$WORK/run3.err"))"

# the reconnect verdict (the wave 21): the re-dial of a lost session
# rides into the SAME session or closes the connection.  The linux
# repro arms the loss through the SSH3C_RECONNECT_DIAG file (the win
# console rides the real loss into the same dispatch): the live server
# parks the session under the token and the re-dial attaches it; the
# restarted server parked nothing - the default closes with the single
# line and the command never runs twice, --reconnect-new-session opens
# the fresh session

T2=00112233445566778899aabbccddeeff

wait_marker() {
    # wait_marker <file> <text>: the bounded wait for a client output

    i=0

    while [ "$i" -lt 150 ]; do
        grep -q "$2" "$1" 2>/dev/null && return 0
        sleep 0.1
        i=$((i + 1))
    done

    return 1
}

restart_daemon() {
    # restart_daemon <log>: the hard death of the daemon (the reboot
    # shape: the lot dies with the process) and the fresh one on the
    # same port

    kill -9 "$SRVPID" 2>/dev/null
    wait "$SRVPID" 2>/dev/null
    SRVPID=

    SRVLOG=$1

    setsid nohup env SSH3C_PROTO=1 SSH3_SESSION_PARK_SECONDS=30 "$BIN" -3 -l "127.0.0.1:$SRVPORT" \
        -c "$WORK/srv.pem" -k "$WORK/srv.key" -K "$WORK/authorized_keys" > "$SRVLOG" 2>&1 < /dev/null &
    SRVPID=$!

    i=0

    while [ "$i" -lt 50 ]; do
        grep -q INTEROP-LISTEN "$SRVLOG" 2>/dev/null && return 0
        sleep 0.1
        i=$((i + 1))
    done

    return 1
}

# A: the server lives - the re-dial attaches the parked session, the
# command of the first dial finishes there (it never runs again)

# the markers before the leg: the in-process re-dial must add one park
# and one attach of its own

PARKS0=$(grep -c "INTEROP-SESSION-PARK" "$SRVLOG")
ATTACHES0=$(grep -c "INTEROP-SESSION-ATTACH" "$SRVLOG")

S3_SESSION_TOKEN=$T2 SSH3C_RECONNECT_DIAG="$WORK/trig-a" \
    timeout -k 5 60 "$CLI" -n -insecure -i "$WORK/priv.pem" \
    "client@127.0.0.1:$SRVPORT/ssh3-term" "echo V-A-START; sleep 3; echo V-A-TAIL" \
    < /dev/null > "$WORK/run-a.out" 2> "$WORK/run-a.err" &
CLIA=$!

wait_marker "$WORK/run-a.out" "V-A-START" || fail "A: the first session did not start"

: > "$WORK/trig-a"

wait "$CLIA"
RCA=$?

ATTACHES=$(grep -c "INTEROP-SESSION-ATTACH" "$SRVLOG")
PARKS=$(grep -c "INTEROP-SESSION-PARK" "$SRVLOG")

[ "$RCA" = "0" ] && pass "A: the re-dial into the parked session ends clean (exit 0)" ||
    fail "A: exit $RCA ($(head -c 160 "$WORK/run-a.err"))"

[ "$((ATTACHES - ATTACHES0))" -ge 1 ] && [ "$((PARKS - PARKS0))" -ge 1 ] &&
    pass "A: the in-process re-dial parked and attached the session" ||
    fail "A: the in-process re-dial did not attach (park +$((PARKS - PARKS0)), attach +$((ATTACHES - ATTACHES0)))"

[ "$(grep -c "V-A-START" "$WORK/run-a.out")" = "1" ] && grep -q "V-A-TAIL" "$WORK/run-a.out" &&
    pass "A: the output of the first session delivered, the command ran once" ||
    fail "A: the output of the attached session is missing"

grep -q "session is gone" "$WORK/run-a.err" && fail "A: the attached re-dial printed the refusal" ||
    pass "A: no refusal line on the attached re-dial"

# B: the server restarts while the session runs - the default closes
# the connection: the single line on stderr, the command never runs
# again

S3_SESSION_TOKEN=$T2 SSH3C_RECONNECT_DIAG="$WORK/trig-b" \
    timeout -k 5 60 "$CLI" -n -insecure -i "$WORK/priv.pem" \
    "client@127.0.0.1:$SRVPORT/ssh3-term" "echo V-B-START; sleep 6; echo V-B-RAN" \
    < /dev/null > "$WORK/run-b.out" 2> "$WORK/run-b.err" &
CLIB=$!

wait_marker "$WORK/run-b.out" "V-B-START" || fail "B: the first session did not start"

restart_daemon "$WORK/srv-b.log" || die "B: the restarted daemon did not announce the listener"

: > "$WORK/trig-b"

wait "$CLIB"
RCB=$?

[ "$RCB" = "255" ] && pass "B: the default closes the connection (exit 255)" ||
    fail "B: exit $RCB ($(head -c 160 "$WORK/run-b.err"))"

grep -q "the session is gone on the server" "$WORK/run-b.err" && pass "B: the single line names the lost session" ||
    fail "B: the refusal line is missing"

! grep -q "V-B-RAN" "$WORK/run-b.out" && pass "B: the command did not run in a new session" ||
    fail "B: the command ran again on the restarted server"

[ "$(cat "$WORK/run-b.out")" = "V-B-START" ] && pass "B: stdout carries the command output alone" ||
    fail "B: stdout carries extra lines"

[ "$(wc -l < "$WORK/run-b.err")" = "1" ] && pass "B: stderr carries the one line (no banner)" ||
    fail "B: stderr lines: $(wc -l < "$WORK/run-b.err")"

# C: the same restart with --reconnect-new-session - the fresh session
# opens, the command runs there

S3_SESSION_TOKEN=$T2 SSH3C_RECONNECT_DIAG="$WORK/trig-c" \
    timeout -k 5 60 "$CLI" -n --reconnect-new-session -insecure -i "$WORK/priv.pem" \
    "client@127.0.0.1:$SRVPORT/ssh3-term" "echo V-C-START; sleep 4; echo V-C-RAN" \
    < /dev/null > "$WORK/run-c.out" 2> "$WORK/run-c.err" &
CLIC=$!

wait_marker "$WORK/run-c.out" "V-C-START" || fail "C: the first session did not start"

restart_daemon "$WORK/srv-c.log" || die "C: the restarted daemon did not announce the listener"

: > "$WORK/trig-c"

wait "$CLIC"
RCC=$?

[ "$RCC" = "0" ] && pass "C: --reconnect-new-session rides into the fresh session (exit 0)" ||
    fail "C: exit $RCC ($(head -c 160 "$WORK/run-c.err"))"

[ "$(grep -c "V-C-START" "$WORK/run-c.out")" = "2" ] && grep -q "V-C-RAN" "$WORK/run-c.out" &&
    pass "C: the command ran in the new session (its first line twice)" ||
    fail "C: the fresh session did not run the command"

! grep -q "session is gone" "$WORK/run-c.err" && pass "C: no refusal line with the key" ||
    fail "C: the refusal line rode despite the key"

if [ "$FAILURES" = "0" ]; then
    echo "SESSION-PARK-E2E OK"
else
    echo "SESSION-PARK-E2E FAILED: $FAILURES leg(s)"
    exit 1
fi

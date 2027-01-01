/*
 * Copyright (C) 2026 the ssh3-c authors
 */

/*
 * the product ssh3 client (P9 wave 3, stage A, Windows): the CLI
 * shape of the Go fork cmd/ssh3.go over the client modules the
 * interop harness proved -- dial+handshake, the h3 extended CONNECT
 * with the auth header, the session channel and the s3_ssh3_session_cli
 * pump.  One connection carries one interactive or exec session:
 *
 *   ssh3 [options] [user@]host[:port][/path] [command...]
 *
 * with a command the session is the exec request (the remote
 * stdout/stderr land on the local fds, the exit-status becomes the
 * process exit code); the piped stdin rides the exec (the ssh(1)
 * canon), the pipe EOF half-closes the write side, the fin rides at
 * the open only when no stdin rides (-n, the console stdin stays
 * unarmed: the console bytes racing the fin rode garbage into the
 * session channel); without a command the session
 * is pty-req+shell over the console: the raw-mode stdin (the console
 * API twin of the termios branch), UTF-8 code pages, the real window
 * size in the pty-req and the window-change request on the resize.
 * When the stdin is not a console (a pipe), the pty-req rides anyway
 * with the 80x24 default (the RequestTTY=force shape): the C server
 * keeps a bare shell request in the harness echo mode, the pty-req is
 * the wire announcement of the session intent; the pipe pumps through
 * the remote line discipline, the pipe EOF closes the write side
 *
 * the server certificate pins TOFU-style: ~/.ssh3/known_hosts holds
 * "host:port/path x509-certificate <base64 DER>" lines (the Go client
 * format), an exact match connects, a mismatch refuses, an unknown
 * host asks on a console (a non-interactive session refuses, like the
 * reference ask mode)
 *
 * the auth rides the -i PEM key (the Bearer JWT, EdDSA/ES256/RS256)
 * or the -U user:pass (the Basic scheme); the harness kept the
 * test-token default, the product sends no header without an option
 *
 * the client logic is portable (docs/PLAN.md 8.1): the win32 legs keep
 * the console API, the named pipes and WinSock, the unix legs ride the
 * termios tty helpers of s3_ssh3_session_cli, the SIGINT/SIGTERM
 * shutdown flag and the SIGWINCH resize, and the UDS transports of the
 * local agent and the control master
 */

/*
 * the GNU getopt permutation (the [user@]host operand rides after the
 * options, the ssh shape) needs getopt.h: the bare _POSIX_C_SOURCE
 * pin of the build redirects unistd.h to the strict __posix_getopt,
 * which stops at the first non-option (_DEFAULT_SOURCE does not help,
 * the explicit _POSIX_C_SOURCE suppresses the implicit-POSIX path);
 * getopt.h defines _GETOPT_H and the redirect stays off
 */

#if !(S3_WIN32)
#include <getopt.h>
#endif

#if (S3_WIN32)

#include <fcntl.h>
#include <io.h>
#include <process.h>
#include <unistd.h>

#include <ws2tcpip.h>

#include <s3_os_init.h>
#include <s3_win_console.h>

#else

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <termios.h>
#include <unistd.h>

#include <netinet/in.h>

/*
 * the unix twins of the winsock names the shared body rides: the raw
 * sockets are ints, the half-close constant and the BSD typedefs hide
 * behind _DEFAULT_SOURCE the build does not set
 */

typedef int            SOCKET;
typedef unsigned int   u_int;
typedef unsigned short u_short;

#define INVALID_SOCKET  (-1)
#define closesocket(fd) close(fd)
#define SD_SEND         SHUT_WR
#define _isatty         isatty

#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <time.h>

#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <s3_core.h>
#include <s3_h3.h>
#include <s3_h3_uni.h>
#include <s3_nonblocking.h>
#include <s3_udp_buffers.h>
#include <s3_quic.h>
#include <s3_quic_connection.h>
#include <s3_quic_output.h>
#include <s3_quic_streams.h>
#include <s3_ssh3_aia.h>
#include <s3_trust_store.h>
#include <s3_ssh3_channel.h>
#include <s3_ssh3_compress.h>
#include <s3_ssh3_frame.h>
#include <s3_ssh3_agent.h>
#include <s3_ssh3_cm.h>
#include <s3_ssh3_dgram.h>
#include <s3_ssh3_forward.h>
#include <s3_ssh3_message.h>
#include <s3_ssh3_oidc.h>
#include <s3_ssh3_agent_client.h>
#include <s3_ssh3_oidc_client.h>
#include <s3_ssh3_request.h>
#include <s3_ssh3_reverse.h>
#include <s3_ssh3_session_cli.h>
#include <s3_ssh3_sftp_cli.h>
#include <s3_ssh3_version.h>
#include <s3_ssh3_wire.h>
#include <s3_ssh3_hostkey.h>
#include <s3_ssh3_sshfp.h>
#include <s3_ssl.h>

#if defined(__linux__)
#include <s3_cmsg.h>
#endif

#if (S3_WIN32)

/* shellapi rides after the s3 headers: the windows.h came in through
 * them, the LEAN_AND_MEAN build does not pull it on its own (the
 * ShellExecuteA of the oidc provider tab) */

#include <shellapi.h>

#endif

/*
 * the platform shims of the shared body: the known_hosts label, the
 * raw fd write of the sinks and the control-plane handle (the sync
 * named pipe handle of the win master, the plain fd of the unix one)
 */

#if (S3_WIN32)
#define S3_CLI_KH_LABEL  "%USERPROFILE%\\.ssh3\\known_hosts"
#define S3_CLI_H_INVALID INVALID_HANDLE_VALUE
typedef HANDLE s3_cli_cm_h_t;
#define s3_cli_fd_write _write
#else
#define S3_CLI_KH_LABEL  "~/.ssh3/known_hosts"
#define S3_CLI_H_INVALID (-1)
typedef int s3_cli_cm_h_t;
#define s3_cli_fd_write  write
#endif

/*
 * the channel maxPacketSize of the reference, 30000 on both sides
 * (docs/P4-WIRE.md 5)
 */
#define S3_CLI_CHANNEL_MAX_PACKET 30000

/* the tick of the console pump, the keystroke latency bound */
#define S3_CLI_TICK_MS 30

/* the stdin ring of the reader thread, a power of two */
#define S3_CLI_RING_SIZE 8192
#define S3_CLI_RING_MASK (S3_CLI_RING_SIZE - 1)

/* the parked send tail of the channel (the 94 frames, the sftp shape) */
#define S3_CLI_OUTBOX 33000

/* the CONNECT response accumulator, the status section only */
#define S3_CLI_RESP_MAX 16384

/*
 * the setup deadline after the dial: 30 s by default - QUIC rides the
 * connectionless UDP and a dead server gives no refused signal (no
 * RST like the TCP connect), the bring-up without a deadline would
 * hang forever against the unreachable host (the B9-3 finding, the
 * windows client hang); the ssh(1) ConnectTimeout unset canon (0 =
 * not armed) returns with -o ConnectTimeout=0.  A non-zero value
 * arms the deadline of the handshake, the CONNECT and the channel
 * bring-up (the session itself runs without a deadline, the long
 * exec is legitimate)
 */
#define S3_CLI_SETUP_TIMEOUT 30000

/*
 * the automatic reconnect interval of the hold (the wave 17): the
 * banner retries the dial on its own while the window hangs - the
 * parked session of the server attaches the old shell when it
 * answers
 */

#define S3_CLI_RECONNECT_INTERVAL 30000

/*
 * the reconnect budget of the automatic mode (the -n): the retries
 * cover the server parking window (the SSH3_SESSION_PARK_SECONDS
 * default of 300 s) - the wave 24 schedule spends ~10 attempts in
 * the first 30 s window, the 30 s steps of the tail cover the park
 * with ten more, the budget resets on the first successful ride -
 * the continuous outage exhausts it, the script exits with the error
 */

#define S3_CLI_RECONNECT_BUDGET_RETRIES 24

/*
 * the dial retry schedule of the startup (the wave 24): the first
 * five seconds re-dial every second (the fast failures of a dead
 * window surface at once), then the re-dial steps to five seconds
 * until the thirty-second window ends - after it the hold takes the
 * run (the banner, the Ctrl+R, the 30 s auto-retry of the wave 17)
 */

#define S3_CLI_DIAL_FAST_STEP  1000  /* the re-dial step of the first span */
#define S3_CLI_DIAL_SLOW_STEP  5000  /* the re-dial step of the tail span */
#define S3_CLI_DIAL_FAST_SPAN  5000  /* the fast-step span from the dial start */
#define S3_CLI_DIAL_TOTAL_SPAN 30000 /* the silent re-dial span, then the hold */
#define S3_CLI_DIAL_WAIT_SLICE 200   /* the sleep slice of the silent re-dial wait */

/*
 * the quic conf guard of the same wave: the engine timer reads a 0
 * as "fire at once" (s3_event_add_timer keys on now+timer), so the
 * no-deadline canon is a day-sized value, not a zero - the server
 * LoginGraceTime (120 s) and the negotiated idle close end a stalled
 * handshake for real
 */
#define S3_CLI_HS_CONF_TIMEOUT (24 * 60 * 60 * 1000)

/* the ssh exit code of the transport failures, the OpenSSH parity */
#define S3_CLI_EXIT_ERROR 255

/* the sftp op failure (the remote refused the transfer), the scp parity */
#define S3_CLI_EXIT_SFTP 1

/* the in-flight 94 frame of the sftp driver direction (the harness
 * shape: one frame below the channel maxPacketSize, a partial send
 * parks its tail) */
#define S3_CLI_SFTP_FRAME 33000

/* the receive accumulator cap of the sftp channel (the driver window
 * is 32 inflight requests, an endless stream is a peer bug) */
#define S3_CLI_SFTP_BUF_MAX (16 << 20)

/*
 * the compression of the channel body (PLAN.md 9, B8): the flag of the
 * -C option, the algorithm negotiated with the peer (the intersection
 * of the peer's capability and the local codecs) and the scratch of
 * the decoded payload (the peer sends frames below the advertised
 * channel max packet size)
 */

static unsigned s3_cli_compress_flag;     /* the -C option */
static unsigned s3_cli_compress_disabled; /* the -Cnone marker: the explicit off */
static uint32_t s3_cli_compress_mask;     /* the capability of the peer */
static uint32_t s3_cli_compress_alg;      /* the negotiated algorithm */

/*
 * the codec contexts of the negotiated algorithm (the audit fix wave):
 * the resident states behind the frame seam - the encode side for the
 * sftp driver and the bulk forwards out, the decode side for the
 * inbound frames; created with the negotiation, a NULL rides plain
 * (and the inbound NULL refuses the compressed frame)
 */

static s3_ssh3_compress_ctx_t *s3_cli_compress_enc;
static s3_ssh3_compress_ctx_t *s3_cli_compress_dec;

/* the pinned codec of the -C option (the automatic pick when the flag
 * rides without a name; the benchmark of the codecs pins one) */

static uint32_t s3_cli_compress_pin;

/*
 * the word after the -C flag: a host shape (the user@, the port, the
 * path or the dot of a fqdn) is the destination of the run, not the
 * name of a codec
 */

static int
s3_cli_compress_word_is_host(const char *word)
{
    return strchr(word, '@') != NULL || strchr(word, ':') != NULL || strchr(word, '/') != NULL ||
           strchr(word, '.') != NULL;
}

/*
 * the name of a codec ("zstd", "deflate", "lz4" or the plain id of
 * the wire: "3", "1", "2"); S3_SSH3_COMPRESS_NONE when the name is
 * unknown
 */

static uint32_t
s3_cli_compress_name_parse(const char *name)
{
    return s3_ssh3_compress_by_name((const u_char *)name, s3_strlen(name));
}

/* the compression report: the compressed frames, the plain bytes they
 * carried and the bytes on the wire */

static size_t s3_cli_compress_frames;
static size_t s3_cli_compress_plain;
static size_t s3_cli_compress_packed;

/* the payload bytes of the last built frame (the compression report) */

static size_t s3_cli_sftp_wire;

static u_char s3_cli_sftp_plain[S3_CLI_CHANNEL_MAX_PACKET + 1024];

#define S3_CLI_ES256_HALF 32

/* the fresh window of the Bearer JWT, the reference jwtExpiryMinutes
 * tightened to the session length */
#define S3_CLI_JWT_EXP_FRESH 600

/* the key file cap of the -i loader (the PEM and the OpenSSH armor
 * both, an identity is a few KiB) */
#define S3_CLI_KEY_FILE_MAX (64 * 1024)

/* the OpenSSH private key container magic (PROTOCOL.key of OpenSSH) */
#define S3_CLI_OSSH_MAGIC "openssh-key-v1"

#if (S3_WIN32)

/* the console input flags the raw mode drops and adds */
#ifndef ENABLE_VIRTUAL_TERMINAL_INPUT
#define ENABLE_VIRTUAL_TERMINAL_INPUT 0x0004
#endif
#ifndef ENABLE_VIRTUAL_TERMINAL_PROCESSING
#define ENABLE_VIRTUAL_TERMINAL_PROCESSING 0x0004
#endif

/*
 * the saved console mode masquerades as the termios state: the tty
 * helper signatures stay the module contract (the header forward
 * declares the struct), the win build completes it locally
 */
struct termios {
    DWORD mode;
};

#endif

enum {
    S3_CLI_AUTH_NONE = 0,
    S3_CLI_AUTH_BASIC,
    S3_CLI_AUTH_PUBKEY,
    S3_CLI_AUTH_AGENT,
    S3_CLI_AUTH_OIDC
};

/* the session state machine of the main loop */

enum {
    S3_CLI_PH_DIAL = 0, /* the handshake in flight */
    S3_CLI_PH_CTRL,     /* the CONNECT in flight */
    S3_CLI_PH_SESSION   /* the channel lives */
};

static s3_log_t         s3_cli_log;
static s3_event_ctx_t   s3_cli_ctx;
static s3_connection_t *s3_cli_conn; /* the udp connection */
static s3_connection_t *s3_cli_ctrl; /* the CONNECT stream */
static s3_connection_t *s3_cli_chan; /* the session channel */

/*
 * the peer-advertised maxPacketSize of the session channel (P2-1): the
 * confirmation parse keeps it, the send path chunks by it instead of
 * the local constant - the reference WriteData() honors the peer bound
 */
static uint64_t       s3_cli_ch_peer_mps = S3_CLI_CHANNEL_MAX_PACKET;
static s3_quic_conf_t s3_cli_conf;
static uint64_t       s3_cli_conv_id;
/* the dial peer, the family rides -4/-6 (the storage carries the v6
 * form, the socklen follows the family) */
static struct sockaddr_storage s3_cli_sa;
static socklen_t               s3_cli_sa_len;
static unsigned                s3_cli_phase;
static s3_msec_t               s3_cli_deadline;
static s3_msec_t               s3_cli_dial_t0;   /* the start of the dial sequence, 0 = unset */
static s3_msec_t               s3_cli_redial_at; /* the silent re-dial moment of the schedule */

/* the bring-up facts the main loop acts on */

static unsigned         s3_cli_hs_done;
static unsigned         s3_cli_req_sent;
static unsigned         s3_cli_status_seen;
static unsigned         s3_cli_status;
static unsigned         s3_cli_ch_sent;
static unsigned         s3_cli_early_done; /* the 0-RTT CONNECT flew (the stage 2) */
static unsigned         s3_cli_retry_wait; /* the 425 of the early flight, the retry waits */
static unsigned         s3_cli_retry_used; /* the one-shot guard of the early-flight retry */
static s3_connection_t *s3_cli_ctrl_dead;  /* the stream the 425/401 retry retired */
static unsigned         s3_cli_verdict;

/* the verdict of the session: the winning 98 exit-status */

static uint64_t s3_cli_exit_code;

/* the options */

static unsigned    s3_cli_auth;
static char        s3_cli_user[128];
static char        s3_cli_host[256];
static unsigned    s3_cli_port;
static char        s3_cli_path[384];    /* the operand path, the default /ssh3-term */
static char        s3_cli_target[640];  /* the CONNECT :path with the ?user= */
static char        s3_cli_hostkey[768]; /* the known_hosts key, host:port/path */
static char        s3_cli_keyfile[1024];
static char        s3_cli_agent_keyfile[1024]; /* the --agent-key pubkey match */
static char        s3_cli_certfile[1024];      /* the --cert of the phase 3 */
static char        s3_cli_certkey[1024];       /* the --key of the phase 3 */
static char        s3_cli_basic[512];
static char        s3_cli_bearer[2048];
static const char *s3_cli_auth_value;

/* the --oidc-* mode: the issuer and the audience (the client id of
 * the token) ride the long flags, --oidc-token feeds the raw
 * id_token (the CI/headless bypass, S3_OIDC_NO_BROWSER keeps the
 * tab closed for the full flow) */

static const char *s3_cli_oidc_issuer;
static char        s3_cli_agent_sock[256]; /* the SSH_AUTH_SOCK snapshot */
static const char *s3_cli_oidc_aud;
static const char *s3_cli_oidc_raw;
static char        s3_cli_oidc_bearer[S3_SSH3_OIDC_CLI_TOKEN_MAX + 8];

static char *s3_cli_cmd; /* the joined exec text, NULL = shell */

/*
 * the ssh(1)-canon option states (P8 wave 1): the "have" flags track
 * the explicit command-line sets, the -F config applies only to the
 * unset ones (the CLI wins); the pending note queue carries the
 * deprecated warnings so -q still silences them when it rides after
 * the deprecated flag in the argv
 */

static unsigned s3_cli_have_user;      /* -l, -o User= or the operand user@ */
static unsigned s3_cli_have_port;      /* -p or -o Port= */
static unsigned s3_cli_port_operand;   /* the operand carried its own port */
static unsigned s3_cli_have_keyfile;   /* -i or -o IdentityFile= */
static unsigned s3_cli_have_escape;    /* -e or -o EscapeChar= */
static unsigned s3_cli_have_strict;    /* -o strict-host-key-checking= */
static unsigned s3_cli_have_sshfp;     /* -o VerifyHostKeyDNS= */
static unsigned s3_cli_have_master;    /* -M or -o ControlMaster= */
static unsigned s3_cli_have_agent;     /* -A/-X or -o ForwardAgent= */
static unsigned s3_cli_have_jump;      /* -J jump or -o ProxyJump= */
static unsigned s3_cli_vcount;         /* the -v counter (1 info, 2 debug, 3+ all) */
static unsigned s3_cli_quiet;          /* -q seen */
static unsigned s3_cli_level_explicit; /* -v or --log-level seen, quiet yields */

static char s3_cli_login[128]; /* the -l user, the operand wins on a conflict */

/* the escape char of the interactive session, -1 disabled ("none") */

static int s3_cli_escape_ch = '~';

/* the family pick of the dial: -4 pins the v4, -6 pins the v6, the
 * unforced default passes AF_UNSPEC (the ssh(1) canon: both families
 * resolve, the first answer picks the socket family, the literal
 * dials its own) */

static int s3_cli_family = AF_UNSPEC;

/* -N holds the forwards without the session channel, -n leaves the
 * stdin unpumped, the pty policy rides -t/-tt/-T (0 auto keeps the
 * stage-A behavior exact) */

static unsigned s3_cli_no_session;
static unsigned s3_cli_no_stdin;

/* the -f background run (the ssh2 canon): the flag gates the
 * parent-side refusals and the post-verdict detach, the done flag
 * fires once (the section parse may land twice) */

static unsigned s3_cli_fork_bg;

#if !(S3_WIN32)
static unsigned s3_cli_bg_done;
#endif

enum {
    S3_CLI_PTY_AUTO = 0,    /* the console pty, the pipe 80x24 force */
    S3_CLI_PTY_FORCE,       /* -t: a local tty is required */
    S3_CLI_PTY_FORCE_NOTTY, /* -tt: the pty rides even without a local one */
    S3_CLI_PTY_NEVER        /* -T: no pty-req at all */
};

static unsigned s3_cli_pty_mode;
static unsigned s3_cli_pty_tcount; /* -tt wins over the first -t */

/* the -F config file: NULL = the default path, empty text = disabled
 * (-F none, -F /dev/null) */

static char     s3_cli_cfg_path[1024];
static unsigned s3_cli_cfg_off;
static unsigned s3_cli_cfg_explicit; /* the -F file rides, the default one may miss */

/* the subsystem name of -s: only "sftp" is served, the transfer
 * specifier then rides the first positional word */

static unsigned s3_cli_sftp_spec_mode;

/* the pending notes: the deprecated warnings queue here, the end of
 * the parse flushes them unless -q silenced the run */

#define S3_CLI_NOTES_MAX 16

static char    *s3_cli_notes[S3_CLI_NOTES_MAX];
static unsigned s3_cli_notes_n;

/* the -J jump chain (the [user@]host[:port] segments of the comma
 * spec, the ssh2 ProxyJump shape) and the tunnel state (the interop
 * shape: every hop conversation bridges the next leg's datagrams
 * through a loopback socket pair, the last bridge carries the
 * destination conn; the reference walks the same loop hop by hop,
 * each hop dialed through the local udp relay of the previous one) */

#define S3_CLI_JUMP_INNER_MTU  1200
#define S3_CLI_JUMP_DGRAM_SIZE 1352
#define S3_CLI_JUMP_DGRAM_MIN  1202
#define S3_CLI_JUMP_MAX_HOPS   8

/*
 * the per-level cost of the datagram budget (the reference
 * tunnelDatagramOverhead): the QUIC packet overhead plus the SSH3
 * datagram framing of the level above, so hop k pins at the inner
 * floor plus (n - k) levels of headroom and the chain that does not
 * fit the standard path refuses instead of silently breaking
 */

#define S3_CLI_JUMP_LEVEL_OVERHEAD 48
#define S3_CLI_JUMP_OUTER_MTU      1452

/* the phase 1 deadline (the tunnel bring-up), the wrong jump host
 * refuses inside it */

#define S3_CLI_JUMP_TIMEOUT 10000

typedef struct s3_cli_jump_hop_s s3_cli_jump_hop_t;

/* the bridge toward the next leg: the loopback socket pair, the a
 * side is the quic fd of the next conversation (the next hop or the
 * destination), the b side is the tunnel side the hop channel feeds */

typedef struct {
    SOCKET             a, b;
    struct sockaddr_in sa; /* the b address (the next conn dials it) */
    s3_connection_t   *bc; /* the b event connection */
    u_char             frame[S3_CLI_JUMP_OUTER_MTU + 16];
    size_t             parked;
} s3_cli_jump_bridge_t;

struct s3_cli_jump_hop_s {
    char        user[128];
    char        host[256];
    unsigned    port;                                   /* 0 asks the 443 default at the resolve */
    char        target[384];                            /* the CONNECT ?user= path */
    char        hostkey[768];                           /* the known_hosts key of the hop */
    char        bearer[S3_SSH3_OIDC_CLI_TOKEN_MAX + 8]; /* the jwt or the oidc id_token */
    const char *auth;                                   /* the jump CONNECT auth value */
    struct sockaddr_storage sa;                         /* the resolved hop */
    socklen_t               sa_len;
    struct sockaddr_storage
                     tgt; /* the channel target: the next hop, the last one rides the destination */
    socklen_t        tgt_len;
    s3_connection_t *cli; /* the hop udp connection */
    s3_quic_conf_t   conf;
    s3_connection_t *stream; /* the CONNECT stream */
    s3_connection_t *channel;
    uint64_t         conv_id;
    uint64_t         ch_id;
    unsigned         hs;
    unsigned         req_sent;
    unsigned         ch_sent;
    unsigned         ch_confirmed;
    unsigned         mtu_pin;    /* the path mtu cap of this level (0 rides the discovery) */
    unsigned         dgram_need; /* the peer datagram acceptance this level's channel wants */
    unsigned         bridge_cap; /* the packet cap of the next level this hop carries */
    s3_connection_t *inner;      /* the next leg conn this bridge tunnels */
    unsigned         mtu_capped; /* the one-shot bridge demotion of inner is done (spec 16.4) */
    u_char           ch_buf[64]; /* the receive accumulator (the 91 confirmation) */
    size_t           ch_len;
    s3_cli_jump_bridge_t *bridge; /* toward the next leg */
};

static unsigned             s3_cli_jump_on;
static s3_cli_jump_hop_t    s3_cli_jump_hops[S3_CLI_JUMP_MAX_HOPS];
static unsigned             s3_cli_jump_n; /* the chain length */
static s3_cli_jump_bridge_t s3_cli_jump_bridges[S3_CLI_JUMP_MAX_HOPS];

/* the destination bridge handoff: the a side becomes the inner quic
 * fd in the main flow, the b address is the peer the inner conn dials */

static SOCKET             s3_cli_bridge_a = INVALID_SOCKET;
static struct sockaddr_in s3_cli_bridge_sa;

/*
 * the -o options (the backlog 7, the fork keys, case-insensitive):
 * the insecure run accepts any server certificate (the chain verdict
 * the ssl layer records stays unconsumed, the TOFU pin store is the
 * check it skips), the strict-host-key-checking picks the host
 * verification policy (CERT-VERIFICATION-CANON.md 2.3: ask is the
 * default and prompts on a console, yes refuses, no warns and
 * accepts, accept-new auto-pins the unknown first use), the
 * verifyhostkeydns rides the SSHFP records of the zone (RFC 4255;
 * no is the default: an ordinary run carries no DNS round-trip)
 */

enum {
    S3_CLI_SHK_ASK = 0,   /* the default: the console prompt decides, a pipe session refuses */
    S3_CLI_SHK_YES,       /* the unverifiable or changed host refuses at once */
    S3_CLI_SHK_NO,        /* warn and accept (the self-signed first use still pins) */
    S3_CLI_SHK_ACCEPT_NEW /* the unknown first use auto-pins, the changed host refuses */
};

static unsigned          s3_cli_opt_insecure;
static s3_trust_policy_t s3_cli_trust_policy = S3_TRUST_POLICY_OWN;
static unsigned          s3_cli_opt_strict;

enum { S3_CLI_SSHFP_NO = 0, S3_CLI_SSHFP_ASK, S3_CLI_SSHFP_YES };

static unsigned s3_cli_opt_sshfp;

/* the -o ConnectTimeout (the seconds; -1 = the key unset, the 30 s
 * default rides; 0 = the deadline not armed, the ssh(1) unset canon) */

static long s3_cli_connect_timeout = -1;

/* the sftp transfer mode of the -J form (the harness shape): the
 * channel type is "sftp", the scp-style driver of s3_ssh3_sftp_cli
 * runs over the 94 payloads, the verdict rides the driver state */

#define S3_CLI_SFTP_NONE 0
#define S3_CLI_SFTP_PUT  1
#define S3_CLI_SFTP_GET  2

static unsigned   s3_cli_sftp_mode;
static char      *s3_cli_sftp_local;
static char      *s3_cli_sftp_remote;
static unsigned   s3_cli_sftp_recursive;
static s3_pool_t *s3_cli_sftp_pool;

/*
 * the process-lifetime strings of the run (the exec command, the sftp
 * operands, the notes) ride one pool: they live to the exit and die
 * there - the canon "the small things die with the pool", no point
 * free lists
 */

static s3_pool_t         *s3_cli_pool;
static s3_ssh3_sftp_cli_t s3_cli_sftp;
static unsigned           s3_cli_sftp_started;
static unsigned           s3_cli_sftp_parked; /* the flush parks on the stream window */

/* the in-flight 94 frame (the tail parks, the write event retries) */

static u_char s3_cli_sftp_frame[S3_CLI_SFTP_FRAME];

static size_t s3_cli_sftp_frame_sent;
static size_t s3_cli_sftp_frame_total;

/* the pending driver bytes of the driver direction (the pool of the
 * out accum rides malloc, the transfer lives one session) */

static u_char *s3_cli_sftp_out;
static size_t  s3_cli_sftp_out_cap;
static size_t  s3_cli_sftp_out_len;

/* the receive accumulator of the sftp channel (the 91 and the 94) */

static u_char *s3_cli_sftp_buf;
static size_t  s3_cli_sftp_buf_cap;
static size_t  s3_cli_sftp_buf_len;

/* the 91 confirmation of the sftp channel (the channel reader and
 * the pump gate on it) */

static unsigned s3_cli_ch_confirmed;

/* === the -L forwards (the stage B): the local listeners bridge into
 * the direct-tcp/direct-udp channels of the CONNECT conversation === */

#define S3_CLI_FWD_TCP   1
#define S3_CLI_FWD_UDP   2
#define S3_CLI_FWD_SOCKS 3 /* the -D dynamic forward, the SOCKS listener */

/* the spec and the concurrent shapes the client budget allows */

#define S3_CLI_FWD_MAX         8
#define S3_CLI_FWD_TCP_CONNS   16
#define S3_CLI_FWD_UDP_SRCS    8
#define S3_CLI_FWD_UDP_PENDING 8

/* the in-flight 94 frame of one bridge (the sftp rationale: one
 * frame below the channel maxPacketSize) */

#define S3_CLI_FWD_FRAME 33000

/* the scratch of the decoded forward payload (the compressed frames of
 * the channel body, PLAN.md 9, B8) */

static u_char s3_cli_fwd_plain[S3_CLI_FWD_FRAME + 1024];

/* the local read chunk and the parked caps of one bridge */

#define S3_CLI_FWD_CHUNK    16384
#define S3_CLI_FWD_PARK_MAX (512 * 1024)

/* the datagram budget: the transport parameter is 1352, the dgram
 * envelope (the two varints) rides on top */

#define S3_CLI_FWD_UDP_DATAGRAM 1200

typedef struct {
    unsigned kind;        /* S3_CLI_FWD_TCP, S3_CLI_FWD_UDP or S3_CLI_FWD_SOCKS */
    unsigned bind_family; /* AF_INET or AF_INET6, the listener socket */
    unsigned bind_addr;   /* the network order ipv4 (AF_INET binds) */
    u_char   bind_v6[16];
    unsigned bind_port;
    unsigned target_addr;   /* the network order ipv4 of the target */
    unsigned target_family; /* 4 or 6, the wire target family */
    u_char   target_ip[16]; /* the wire ip bytes of the target */
    unsigned target_port;
    char     text[128]; /* the spec shape of the logs */
} s3_cli_fwd_spec_t;

static s3_cli_fwd_spec_t s3_cli_fwd_specs[S3_CLI_FWD_MAX];
static unsigned          s3_cli_fwd_count;
static unsigned          s3_cli_fwd_ready;

/* one local tcp connection of a tcp forward: the channel opens per
 * accepted socket, both directions park and drain on the tick */

/* the socks handshake states of the -D conn (the bridge arms after
 * the target request answers) */

#define S3_CLI_SOCKS_STEP_GREET 0
#define S3_CLI_SOCKS_STEP_REQ   1
#define S3_CLI_SOCKS_STEP_V4    2

typedef struct {
    unsigned         used;
    unsigned         dead;
    unsigned         spec;
    SOCKET           fd;
    s3_connection_t *evc;      /* the event connection of the fd */
    s3_connection_t *chan;     /* the quic stream, NULL until opened */
    uint64_t         peer_mps; /* the peer-advertised maxPacketSize (P2-1) */
    unsigned         hdr_sent; /* the direct-tcp header parks until sent */
    unsigned         confirmed;
    unsigned         chan_fin;      /* the channel fin: the local write closes */
    unsigned         local_eof;     /* the local eof: the fin rides the channel */
    unsigned         chan_fin_sent; /* the fin waits for the park drain */
    u_char           hdr[64];       /* the parked direct-tcp header */
    size_t           hdr_len;
    u_char          *frame; /* the in-flight 94 frame */
    size_t           frame_sent;
    size_t           frame_total;
    u_char          *chan_acc; /* the channel stream accumulator (the 91, the 94) */
    size_t           chan_acc_len;
    size_t           chan_acc_cap;
    u_char          *to_chan; /* the parked channel bytes */
    size_t           to_chan_len;
    size_t           to_chan_cap;
    u_char          *to_local; /* the parked local bytes */
    size_t           to_local_len;
    size_t           to_local_cap;
    s3_pool_t       *pool; /* the fixed-size buffers of this conn die here */
    /* the -D socks leg: the per-conn handshake state and the per-conn
     * target (the request names it, the spec holds the listener) */
    unsigned socks;
    unsigned socks_step;
    unsigned t_family; /* 4 or 6, the wire target family */
    u_char   t_ip[16];
    unsigned t_port;
    u_char   socks_buf[320];
    size_t   socks_len;
} s3_cli_fwd_tcp_conn_t;

static s3_cli_fwd_tcp_conn_t s3_cli_fwd_conns[S3_CLI_FWD_TCP_CONNS];

static SOCKET s3_cli_fwd_listen[S3_CLI_FWD_MAX]; /* INVALID_SOCKET when free */

/* one udp forward spec: one local socket, one direct-udp channel per
 * source address, the pre-91 datagrams park per source */

typedef struct {
    unsigned           used;
    s3_connection_t   *chan;
    uint64_t           chan_id;
    unsigned           confirmed;
    unsigned           hdr_sent;
    unsigned           pend_head;
    unsigned           pend_count;
    u_short            pend_len[S3_CLI_FWD_UDP_PENDING];
    u_char             pend[S3_CLI_FWD_UDP_PENDING][S3_CLI_FWD_UDP_DATAGRAM];
    struct sockaddr_in src;
    /* the parked direct-udp header (the tick retries it) and the
     * tiny accumulator of the 91 confirmation */
    u_char hdr_park[64];
    size_t hdr_len;
    u_char conf_acc[16];
    size_t conf_len;
} s3_cli_fwd_udp_src_t;

typedef struct {
    unsigned             used;
    SOCKET               fd;
    s3_connection_t     *evc;
    unsigned             src_count;
    s3_cli_fwd_udp_src_t srcs[S3_CLI_FWD_UDP_SRCS];
} s3_cli_fwd_udp_t;

static s3_cli_fwd_udp_t s3_cli_fwd_udp[S3_CLI_FWD_MAX];

/* === the reverse forwards (-R): the control channels of the specs,
 * the server binds the listeners; the server-initiated forwarded-*
 * channels bridge into the local targets (the -N hold shape of the
 * -L run) === */

#define S3_CLI_REV_MAX     16
#define S3_CLI_REV_BRIDGES 16

static s3_ssh3_reverse_spec_t   s3_cli_rspec[S3_CLI_REV_MAX];
static unsigned                 s3_cli_rspec_count;
static unsigned                 s3_cli_rev_ready;
static s3_ssh3_forward_target_t s3_cli_rtarget[S3_CLI_REV_MAX];
static char                     s3_cli_rtarget_text[S3_CLI_REV_MAX][64];

/* the control channel of one spec: the header and the bind request
 * ride one send, the 91 and the reply accumulate */

typedef struct {
    s3_connection_t *sc;
    u_char           frame[512]; /* the header + the bind request */
    size_t           frame_len;
    u_char           acc[512];
    size_t           acc_len;
    unsigned         replied;
    unsigned         ok;
} s3_cli_rev_ctrl_t;

static s3_cli_rev_ctrl_t s3_cli_rev_ctrl[S3_CLI_REV_MAX];

/* the park bound of the bridge buffers (the -L shapes) */

#define S3_CLI_REV_BUF_MAX (256 * 1024)

typedef struct {
    unsigned         used;
    unsigned         kind; /* S3_SSH3_REVERSE_PROTO_TCP or UDP */
    unsigned         spec;
    s3_connection_t *sc;
    uint64_t         ch_id;
    uint64_t         peer_mps; /* the peer-advertised maxPacketSize (P2-1) */
    SOCKET           fd;
    unsigned         confirmed;
    unsigned         chan_fin;      /* the channel saw the fin */
    unsigned         local_eof;     /* the socket saw the eof */
    unsigned         chan_fin_sent; /* the channel fin rode once */
    u_char          *acc;           /* the channel payloads awaiting the socket */
    size_t           acc_len;       /* the total bytes (the ready + the tail) */
    size_t           acc_pay;       /* the ready bytes at the acc front */
    size_t           acc_cap;
    u_char          *to_chan; /* the socket bytes awaiting the 94 */
    size_t           to_chan_len;
    size_t           to_chan_cap;
    u_char          *frame; /* the in-flight 94 frame */
    size_t           frame_sent;
    size_t           frame_total;
    s3_pool_t       *pool; /* the fixed-size buffers of this bridge die here */
} s3_cli_rev_bridge_t;

static s3_cli_rev_bridge_t s3_cli_rev_bridge[S3_CLI_REV_BRIDGES];

/*
 * the parked datagrams of the bridges not armed yet: the server
 * forwards the first datagrams while the channel header still parses
 * (the stream and the QUIC datagrams race), the park replays them
 * when the bridge arms
 */

#define S3_CLI_REV_PARK_MAX 16
#define S3_CLI_REV_PARK_DG  1300

typedef struct {
    unsigned used;
    uint64_t ch_id;
    size_t   len;
    u_char   dg[S3_CLI_REV_PARK_DG];
} s3_cli_rev_park_t;

static s3_cli_rev_park_t s3_cli_rev_park[S3_CLI_REV_PARK_MAX];

/* the per-accept header slots: the partial headers of the concurrent
 * server channels keep apart */

#define S3_CLI_REV_ACCEPTS 8

typedef struct {
    unsigned         used;
    s3_connection_t *sc;
    u_char           hdr[128];
    size_t           len;
} s3_cli_rev_acc_t;

static s3_cli_rev_acc_t s3_cli_rev_acc[S3_CLI_REV_ACCEPTS];

/* the ::ffff:0.0.0.0/96 prefix of the v4-mapped v6 form (the wire
 * shape of the fork forwarded-* headers, the net.IP.To16() shape) */

static const u_char s3_cli_rev_v4_mapped_prefix[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};

/* === the agent forwarding (-X) and the ControlMaster (-M/-U/-O,
 * the stage B): the UDS shapes of the reference live on the named
 * pipes of the Windows OpenSSH agent, byte mode, the first
 * instance semantics; the unix legs ride the plain stream sockets
 * (the SSH_AUTH_SOCK of the session, the $TMPDIR control socket) === */

#if (S3_WIN32)
#define S3_CLI_AGENT_PIPE_DEFAULT "\\\\.\\pipe\\openssh-ssh-agent"
#endif

/* the CM pipe cap and the conn shapes (the interop rationale) */

#define S3_CLI_CM_BUF_INIT  4096
#define S3_CLI_CM_FRAME_CAP 33000 /* the 94 frame park, the sftp shape */
#define S3_CLI_CM_TICK_MS   30

/* the in-flight 94 frame of the agent bridge (the tail parks) */

static unsigned s3_cli_agent_mode;
#if (S3_WIN32)
static HANDLE s3_cli_agent_pipe;
#else
static int s3_cli_agent_fd = -1;
#endif
static s3_pool_t       *s3_cli_agent_pool; /* the dial state of the agent module */
static unsigned         s3_cli_agent_bridged;
static s3_connection_t *s3_cli_agent_sc; /* the agent-connection channel */
static uint64_t         s3_cli_agent_peer_mps = S3_CLI_CHANNEL_MAX_PACKET; /* P2-1 */
static u_char           s3_cli_agent_hdr[64];
static size_t           s3_cli_agent_hdr_len;
static u_char          *s3_cli_agent_in; /* the channel bytes to the pipe */
static size_t           s3_cli_agent_in_len;
static size_t           s3_cli_agent_in_cap;
static u_char           s3_cli_agent_frame[S3_CLI_SFTP_FRAME];
static size_t           s3_cli_agent_frame_sent;
static size_t           s3_cli_agent_frame_total;

/* the reply accumulator of the pipe direction (the 94 frames build
 * from it under the channel maxPacketSize) */

static u_char s3_cli_agent_acc[16384];
static size_t s3_cli_agent_acc_len;

/* the channel stream accumulator of the agent bridge (the 91 and
 * the 94 parse before the pipe) */

static u_char *s3_cli_agent_chacc;
static size_t  s3_cli_agent_chacc_len;
static size_t  s3_cli_agent_chacc_cap;

/* the CM master: one control/attach pipe conn each, the shared
 * session table of the codec, one run per slave session */

#define S3_CLI_CM_CMD_MAX 768

enum { S3_CLI_CM_CONN_CONTROL = 0, S3_CLI_CM_CONN_IO = 1, S3_CLI_CM_CONN_STDERR = 2 };

typedef struct s3_cli_cm_conn_s s3_cli_cm_conn_t;
typedef struct s3_cli_cm_run_s  s3_cli_cm_run_t;

struct s3_cli_cm_conn_s {
    unsigned          used;
    unsigned          dead;
    unsigned          close_due; /* the ticks left before the done reply close */
    s3_cli_cm_h_t     h;         /* the connected pipe instance (sync) */
    u_char            rbuf[8192];
    s3_pool_t        *pool;
    s3_ssh3_cm_srv_t  srv;
    unsigned          kind;
    s3_cli_cm_run_t  *run;
    u_char           *out; /* the parked replies between the flushes */
    size_t            out_len;
    size_t            out_cap;
    s3_cli_cm_conn_t *next;
    s3_cli_cm_conn_t *grave_next; /* the dying list of the graveyard sweep */
};

struct s3_cli_cm_run_s {
    u_char            token[S3_SSH3_CM_TOKEN_LEN];
    unsigned          used : 1;
    unsigned          ch_confirmed : 1;
    unsigned          bridged : 1;
    unsigned          finalized : 1;
    unsigned          exit_queued : 1;
    uint64_t          exit_code;
    uint64_t          peer_mps; /* the peer-advertised maxPacketSize (P2-1) */
    s3_connection_t  *chan;     /* the ssh3 session channel */
    u_char           *ch_buf;   /* the channel parse accumulator */
    size_t            ch_len;
    size_t            ch_cap;
    u_char           *stdin_buf; /* the io bytes awaiting the 94 frames */
    size_t            stdin_len;
    size_t            stdin_cap;
    u_char           *pend_out; /* the session output before the attach */
    size_t            pend_out_len;
    size_t            pend_out_cap;
    u_char           *pend_err; /* the session stderr before the attach */
    size_t            pend_err_len;
    size_t            pend_err_cap;
    unsigned          pend_due_out : 1; /* the flush waits out the reply read */
    unsigned          pend_due_err : 1;
    unsigned          close_lag : 1; /* the conns close one tick after the drain */
    u_char            frame[S3_CLI_CM_FRAME_CAP];
    size_t            frame_sent;
    size_t            frame_total;
    s3_cli_cm_conn_t *control;
    s3_cli_cm_conn_t *io;
    s3_cli_cm_conn_t *err;
};

static unsigned              s3_cli_cm_master;
static char                  s3_cli_cm_path[256]; /* the pipe name */
static const char           *s3_cli_cm_op;        /* the -O op, NULL */
static char                 *s3_cli_cm_exec;      /* the -e command of the slave */
static s3_ssh3_cm_sessions_t s3_cli_cm_table;
static s3_cli_cm_run_t       s3_cli_cm_runs[S3_SSH3_CM_SRV_SESSIONS];
static s3_cli_cm_conn_t     *s3_cli_cm_conns;
static s3_cli_cm_conn_t     *s3_cli_cm_graveyard; /* the dying conns, the pools die on the tick */
static s3_cli_cm_conn_t     *s3_cli_cm_cur;       /* the conn whose srv_input runs */

/* the listening transport: the blocking ConnectNamedPipe lives in its
 * own accept thread on win (the sync server shape of the reference
 * mux, the tick drains the accepted handles); the unix master accepts
 * on the event loop and pumps the conns on the tick - the conn io is
 * the poll/read/write of the wrappers below in both shapes.  The
 * overlapped shape proved flaky across the mingw builds here */

#if (S3_WIN32)

#define S3_CLI_CM_ACC_QUEUE 8

static HANDLE           s3_cli_cm_listen_h; /* the thread sets, the teardown closes */
static HANDLE           s3_cli_cm_acc_thread;
static volatile LONG    s3_cli_cm_acc_run;    /* the thread lifetime flag */
static HANDLE           s3_cli_cm_acc_armed;  /* the first instance is up */
static volatile LONG    s3_cli_cm_acc_failed; /* the create error, the master refuses */
static HANDLE           s3_cli_cm_acc_queue[S3_CLI_CM_ACC_QUEUE];
static LONG             s3_cli_cm_acc_head;
static LONG             s3_cli_cm_acc_tail;
static CRITICAL_SECTION s3_cli_cm_acc_cs;
static unsigned         s3_cli_cm_acc_cs_init;

#else

static int              s3_cli_cm_listen_fd = -1; /* the accepted-on-event socket */
static s3_connection_t *s3_cli_cm_listen_c;

#endif

static unsigned  s3_cli_cm_listening;
static unsigned  s3_cli_cm_stop;
static unsigned  s3_cli_cm_stop_lag; /* the verdict waits the stop reply */
static unsigned  s3_cli_cm_pipe_name_called;
static s3_msec_t s3_cli_cm_started_ms;
static s3_msec_t s3_cli_cm_activity;

/* the slave and the control op: the sequential Call client over the
 * sync pipe handle, no quic state */

/* the h3 response side (the :status section, the ctrl read handler) */

static s3_h3_parse_headers_t s3_cli_h3parse;
static u_char                s3_cli_resp[S3_CLI_RESP_MAX];
static size_t                s3_cli_resp_len;

/* the session pump */

static s3_ssh3_session_cli_t s3_cli_sess;
static unsigned              s3_cli_closed; /* the channel fin seen */

/* the parked channel send (the stdin and window-change frames) */

static u_char s3_cli_outbox[S3_CLI_OUTBOX];
static size_t s3_cli_outbox_sent;
static size_t s3_cli_outbox_len;

/* the console side: the raw mode, the reader thread and the ring of
 * win (the console read is not selectable), the event-driven stdin of
 * unix; the pipe mode shares the eof flag */

#if (S3_WIN32)
static HANDLE s3_cli_in_h;
static HANDLE s3_cli_out_h;
static DWORD  s3_cli_in_saved;

static CRITICAL_SECTION s3_cli_ring_cs;
static u_char           s3_cli_ring[S3_CLI_RING_SIZE];
static size_t           s3_cli_ring_head;
static size_t           s3_cli_ring_tail;
static uintptr_t        s3_cli_thread;
static unsigned         s3_cli_ring_ready; /* the ring cs lives (the B22 gate) */
#endif

/*
 * the inactive-window state (the PuTTY canon): the connection died,
 * the interactive console window holds with the (inactive) mark, the
 * Ctrl+R arms the reconnect and the outer main loop re-dials the
 * resolved peer; the Ctrl+C and the window close exit. the flag arms
 * on the win console only, the unix run keeps it zero
 */

static unsigned s3_cli_reconnect_pending;
static unsigned s3_cli_retry_count; /* the continuous-outage retries of the -n */

/* the channel death mark (the recv error or the server fin before
 * the verdict): the interactive hold fires on it at once - the quic
 * finalize of a dead conn may ride the PTO probes for minutes, the
 * window must not wait for the grave-wagon */

static unsigned s3_cli_chan_dead;

/* the rendered-output mark (the wave 22): the session produced
 * anything through the channel sinks - only then the loss wording
 * talks about a session; before the first byte the hold rides the
 * not-established shape (the loss wording would lie) */

static unsigned s3_cli_chan_out_seen;
static unsigned s3_cli_tickets_at_dial;

static unsigned s3_cli_console; /* the stdin is a console */
static unsigned s3_cli_raw;     /* the raw mode is on */
static unsigned s3_cli_tty;     /* the pty was requested (a console) */

#if (S3_WIN32)
static unsigned s3_cli_stdin_eof;
static unsigned s3_cli_fin_sent;
static unsigned s3_cli_stop;
#else
static struct termios        s3_cli_saved_termios; /* the raw mode undoes */
static volatile sig_atomic_t s3_cli_winch;         /* SIGWINCH seen, the tick resizes */
static volatile sig_atomic_t s3_cli_stdin_eof;
static unsigned              s3_cli_fin_sent;
static volatile sig_atomic_t s3_cli_stop;
#endif

/* the pump arms once per process, both platforms (the wave 23 re-dial
 * idempotence: the fd 0 of the re-dials is the same pipe, the second
 * add_event would refuse EEXIST) */

static unsigned s3_cli_stdin_armed;

static uint64_t    s3_cli_win_w;
static uint64_t    s3_cli_win_h;
static s3_event_t *s3_cli_tick;

static unsigned s3_cli_rc;

static void      s3_cli_usage(const char *prog);
static unsigned  s3_cli_escape_live(void);
static void      s3_cli_note(const char *fmt, ...);
static void      s3_cli_notes_flush(void);
static char     *s3_cli_join_words(char **argv, size_t first, size_t argc);
static s3_int_t  s3_cli_sftp_spec_parse(const char *rest);
static s3_int_t  s3_cli_sftp_positional_parse(const char *src, const char *dst);
static s3_int_t  s3_cli_basic_parse(const char *userpass);
static s3_int_t  s3_cli_jump_parse(const char *spec);
static s3_int_t  s3_cli_escape_parse(const char *arg);
static size_t    s3_cli_escape_feed(const u_char *src, size_t n, u_char *dst);
static void      s3_cli_escape_list_forwards(void);
static void      s3_cli_escape_suspend(void);
static void      s3_cli_escape_drop(void);
static s3_int_t  s3_cli_cfg_load(const char *host);
static s3_int_t  s3_cli_fwd_parse(const char *arg);
static s3_int_t  s3_cli_fwd_bind_parse(const char *host, size_t len, s3_cli_fwd_spec_t *spec);
static s3_int_t  s3_cli_socks_parse(const char *arg);
static int       s3_cli_streq_ci(const char *a, const char *b);
static int       s3_cli_opt_key_eq(const char *a, const char *b);
static void      s3_cli_note(const char *fmt, ...);
static unsigned  s3_cli_escape_live(void);
static void      s3_cli_operand_host(const char *src, size_t len);
static s3_int_t  s3_cli_cfg_pattern_match(const char *pat, const char *host);
static unsigned  s3_cli_cfg_host_block(const char *patterns, const char *host);
static s3_int_t  s3_cli_cfg_fwd_join(char *out, size_t cap, const char *val);
static s3_int_t  s3_cli_cfg_apply(const char *key, const char *val);
static void      s3_cli_b64std(const u_char *src, size_t len, char *dst);
static void      s3_cli_b64url(const u_char *src, size_t len, char *dst);
static size_t    s3_cli_b64dec(const char *src, u_char *dst, size_t cap);
static void      s3_cli_sha256_fp(const u_char *der, size_t len, char *fp);
static s3_int_t  s3_cli_jwt_sign(EVP_PKEY *key, const char *alg, const u_char *msg, size_t msglen,
                                 u_char *sig, size_t *siglen);
static s3_int_t  s3_cli_ssh_u32(const u_char **pos, const u_char *end, uint32_t *val);
static s3_int_t  s3_cli_ssh_string(const u_char **pos, const u_char *end, s3_str_t *out);
static EVP_PKEY *s3_cli_ossh_ed25519(const u_char **pos, const u_char *end);
static EVP_PKEY *s3_cli_ossh_ec256(const u_char **pos, const u_char *end);
static EVP_PKEY *s3_cli_ossh_rsa(const u_char **pos, const u_char *end);
static EVP_PKEY *s3_cli_openssh_key(const char *buf);
static s3_int_t  s3_cli_jwt_build(SSL *ssl);
static s3_int_t  s3_cli_jwt_build_agent(SSL *ssl, const char *user, char *out, size_t cap);
static s3_int_t  s3_cli_jwt_claims_seg(SSL *ssl, const char *user, const char *alg, char *seg,
                                       size_t seg_cap, size_t *tlen);
static s3_int_t  s3_cli_jwt_token_assemble(const char *seg, size_t tlen, const u_char *sig,
                                           size_t siglen, char *out, size_t cap);
static s3_int_t  s3_cli_oidc_acquire(SSL *ssl, char *bearer, size_t cap);
static uintptr_t s3_cli_h3_field_l(u_char *p, const char *name, const char *value);
static size_t    s3_cli_h3_section(u_char *p);
static s3_int_t  s3_cli_tofu_prepare(void);
static s3_int_t  s3_cli_cert_check(void);
static s3_int_t  s3_cli_cert_check_conn(s3_connection_t *conn, const char *hostkey);
static s3_int_t  s3_cli_shk_parse(const char *val);
static s3_int_t  s3_cli_sshfp_parse(const char *val);
static s3_int_t  s3_cli_opt_parse(const char *arg);
static u_char   *s3_cli_session_request(u_char *p, s3_ssh3_request_kind_t kind, unsigned want_reply,
                                        const s3_ssh3_request_t *body);
static void      s3_cli_chan_park(const u_char *buf, size_t len);
static void      s3_cli_outbox_flush(void);
static void      s3_cli_out_sink(void *arg, const s3_str_t *data);
static void      s3_cli_err_sink(void *arg, const s3_str_t *data);
static void      s3_cli_exit_cb(void *arg, uint64_t code);
static void      s3_cli_chan_read(s3_event_t *ev);
static void      s3_cli_ctrl_read(s3_event_t *ev);
static void      s3_cli_client_stream(s3_connection_t *c, s3_quic_stream_t *qs);
static void      s3_cli_datagram(s3_connection_t *c, s3_chain_t *data);
static s3_int_t  s3_cli_console_init(void);
static void      s3_cli_console_done(void);
static s3_int_t  s3_cli_console_winsize(uint64_t *width, uint64_t *height);
static s3_int_t  s3_cli_kh_path(char *buf, size_t cap);
static s3_int_t  s3_cli_kh_append(const char *kh_path, const char *body);
static const char *s3_cli_agent_open(void);
static void        s3_cli_msleep(unsigned ms);
static s3_int_t    s3_cli_net_init(void);
static void        s3_cli_net_cleanup(void);
static unsigned    s3_cli_pid(void);
#if (S3_WIN32)
static unsigned __stdcall s3_cli_reader(void *arg);
#else
static void s3_cli_stdin_read(s3_event_t *ev);
#endif
static void     s3_cli_tick_handler(s3_event_t *ev);
static void     s3_cli_teardown(void);
static void     s3_cli_teardown_net(void);
static void     s3_cli_reconnect_reset(void);
static void     s3_cli_tick_arm(void);
static void     s3_cli_wait_wake(s3_event_t *ev);
static s3_int_t s3_cli_sftp_append(const u_char *data, size_t n);
static void     s3_cli_sftp_finish(void);
static void     s3_cli_sftp_pump(void);
static void     s3_cli_sftp_write(s3_event_t *ev);
static void     s3_cli_sftp_start(void);
static void     s3_cli_sftp_read(s3_event_t *ev);
static s3_int_t s3_cli_fwd_parse(const char *arg);
static s3_int_t s3_cli_fwd_listeners_start(void);
static void     s3_cli_fwd_tcp_accept(s3_event_t *ev);
static void     s3_cli_fwd_socks_accept(s3_event_t *ev);
static void     s3_cli_fwd_socks_local_read(s3_event_t *ev);
static s3_int_t s3_cli_fwd_conn_open(s3_cli_fwd_tcp_conn_t *fc, unsigned t_family,
                                     const u_char *t_ip, unsigned t_port);
static void     s3_cli_fwd_tcp_local_read(s3_event_t *ev);
static void     s3_cli_fwd_tcp_chan_read(s3_event_t *ev);
static void     s3_cli_fwd_tcp_flush(s3_cli_fwd_tcp_conn_t *fc);
static void     s3_cli_fwd_tcp_drop(s3_cli_fwd_tcp_conn_t *fc);
static void     s3_cli_fwd_udp_local_read(s3_event_t *ev);
static void     s3_cli_fwd_udp_chan_read(s3_event_t *ev);
static void     s3_cli_fwd_udp_pump(s3_cli_fwd_udp_t *uf);
static void     s3_cli_fwd_datagram(s3_chain_t *data);
static void     s3_cli_fwd_tick(void);
static s3_int_t s3_cli_rev_parse_spec(const char *arg);
static s3_int_t s3_cli_rev_open_pending(void);
static void     s3_cli_rev_accept(s3_connection_t *c);
static void     s3_cli_rev_accept_read(s3_event_t *ev);
static void     s3_cli_rev_stream_read(s3_event_t *ev);
static void     s3_cli_rev_ctrl_read(s3_event_t *ev);
static void     s3_cli_rev_pump(void);
static unsigned s3_cli_rev_datagram(s3_chain_t *data);
static void     s3_cli_rev_teardown(unsigned quic_alive);
static void     s3_cli_finalize(s3_connection_t *c);
static void     s3_cli_agent_accept(s3_connection_t *c);
static void     s3_cli_agent_read(s3_event_t *ev);
static void     s3_cli_agent_teardown(const char *why);
static void     s3_cli_agent_pump(void);
static void     s3_cli_jump_datagram(s3_connection_t *c, s3_chain_t *data);
static unsigned s3_cli_jump_dcid_match(s3_cli_jump_hop_t *hop, const u_char *data, size_t len);
static void     s3_cli_jump_cap_inner(s3_cli_jump_hop_t *hop, const u_char *data, size_t len);
static void     s3_cli_jump_bridge_read(s3_event_t *ev);
static void     s3_cli_jump_bridge_flush(s3_cli_jump_hop_t *hop);
static s3_int_t s3_cli_jump_bridge_create(s3_event_ctx_t *ctx, s3_cli_jump_hop_t *hop);
static void     s3_cli_jump_ch_read(s3_event_t *ev);
static size_t   s3_cli_jump_h3_section(s3_cli_jump_hop_t *hop, u_char *p);
static unsigned s3_cli_jump_chain_gone(void);
static s3_int_t s3_cli_jwt_build_user(SSL *ssl, const char *user, char *out, size_t cap);
static s3_int_t s3_cli_jump_dial(s3_event_ctx_t *ctx, s3_cli_jump_hop_t *hop, s3_fd_t fd,
                                 const struct sockaddr *peer, socklen_t peer_len, s3_msec_t start,
                                 s3_msec_t timeout);
#if (S3_WIN32)
static void s3_cli_cm_acc_push(HANDLE h);
static unsigned __stdcall s3_cli_cm_accept_thread(void *arg);
#else
static void s3_cli_cm_accept_ev(s3_event_t *ev);
#endif
static void     s3_cli_cm_listen_open(void);
static void     s3_cli_cm_accepts_drain(void);
static void     s3_cli_cm_acc_thread_stop(void);
static int      s3_cli_cm_h_poll(s3_cli_cm_h_t h);
static ssize_t  s3_cli_cm_h_read(s3_cli_cm_h_t h, u_char *buf, size_t cap);
static ssize_t  s3_cli_cm_h_write(s3_cli_cm_h_t h, const u_char *data, size_t n);
static void     s3_cli_cm_h_close(s3_cli_cm_h_t h);
static unsigned s3_cli_cm_h_valid(s3_cli_cm_h_t h);
static void     s3_cli_cm_conn_new(s3_cli_cm_h_t h);
static void     s3_cli_cm_conn_feed(s3_cli_cm_conn_t *conn, const u_char *data, size_t n);
static void     s3_cli_cm_conn_flush(s3_cli_cm_conn_t *conn);
static void     s3_cli_cm_conn_send(s3_cli_cm_conn_t *conn, const u_char *data, size_t n);
static void     s3_cli_cm_conn_close(s3_cli_cm_conn_t *conn);
static void     s3_cli_cm_run_finalize(s3_cli_cm_run_t *run, uint64_t code);
static void s3_cli_cm_run_pend(s3_cli_cm_run_t *run, unsigned err, const u_char *data, size_t n);
static void s3_cli_cm_run_pend_flush(s3_cli_cm_run_t *run, unsigned err);
static void s3_cli_cm_run_stdin(s3_cli_cm_run_t *run, const u_char *data, size_t len);
static void s3_cli_cm_run_send_exit(s3_cli_cm_run_t *run, uint64_t code);
static void s3_cli_cm_shutdown(void);
static void s3_cli_cm_tick(void);
static int  s3_cli_cm_slave_run(void);
static int  s3_cli_cm_control_op(void);

/*
 * the usage: the stage-A option set (the keys the Go fork shares,
 * -i, -U, -v) plus the stage-B session shapes; the log level moved
 * to -l (the stage-B contract puts -L on the local forwards)
 */

static void
s3_cli_usage(const char *prog)
{
    fprintf(stderr,
            "usage: %s [options] [user@]host[:port][/path] [command...]\n"
            "\n the ssh(1) canon:\n"
            "  -4 | -6     the address family of the dial (the v4 default)\n"
            "  -A          the agent forwarding: the server-initiated\n"
            "              agent-connection channels bridge into the local agent\n"
#if (S3_WIN32)
            "              pipe (SSH_AUTH_SOCK when it names a pipe, the OpenSSH\n"
            "              for Windows agent pipe otherwise)\n"
#else
            "              socket (the SSH_AUTH_SOCK of the session)\n"
#endif
            "  -D [bind:]port  the dynamic (SOCKS5, SOCKS4 fallback) forward:\n"
            "              the local listener answers the CONNECT requests and\n"
            "              bridges every target into a direct-tcp channel\n"
            "              (repeatable, the bind defaults to 127.0.0.1)\n"
            "  -e char     the escape character of the interactive session\n"
            "              (the default ~, ^x is the control code, none is off;\n"
            "              at a line start: . drops, ^Z suspends, # lists the\n"
            "              forwards, V version, ? help, ~~ rides literal)\n"
            "  -F file     the ssh_config (the default ~/.ssh/config reads\n"
            "              when it exists; none or /dev/null disables; the\n"
            "              keys: HostName, Port, User, IdentityFile,\n"
            "              ForwardAgent, LocalForward, RemoteForward,\n"
            "              DynamicForward, ProxyJump, EscapeChar,\n"
            "              StrictHostKeyChecking, ControlMaster, ControlPath,\n"
            "              ControlPersist)\n"
            "  -i keyfile  pubkey auth: sign the Bearer JWT with the PEM private\n"
            "              key (ed25519, P-256 or RSA)\n"
            "  -J [user@]host[:port]  the proxy jump (the comma chain of\n"
            "              hops rides, every hop carries its own user@)\n"
            "  -l login    the login name (the operand user wins on a conflict)\n"
            "  -L [bind:]port:host:hostport  the local tcp forward: every\n"
            "              accepted connection rides a direct-tcp channel of\n"
            "              the same conversation to the target (repeatable,\n"
            "              the bind defaults to 127.0.0.1, the bracketed ipv6\n"
            "              bind rides)\n"
            "  -M          the control master: the control socket serves the\n"
            "              slaves and the ops, the sessions ride the same\n"
            "              connection\n"
            "  -f          the background run after the auth verdict: the refusals\n"
            "              gate the interactive configs before the dial, the child\n"
            "              holds the session or the forwards (unix, the win run\n"
            "              warns and stays foreground)\n"
            "  -n          the stdin stays /dev/null (no pump)\n"
            "  -N          no session, the forwards hold the run\n"
            "  -O check|stop|exit  the control op against the -S master\n"
            "  -p port     the port of the target (the default 443)\n"
            "  -q          quiet: the errors only\n"
            "  -R [bind:]port[/tcp|/udp]:host:port  the reverse forward: the\n"
            "              server binds the port and mirrors every accepted\n"
            "              connection or datagram back into the client-side\n"
            "              target (repeatable, the ephemeral 0 asks the\n"
            "              server-chosen port, the run holds like -L)\n"
            "  -s subsystem  only sftp is served: the put|get:local:remote\n"
            "              specifier rides the first word after the operand\n"
            "  -r          the recursive sftp put|get (the directory walk)\n"
            "  -S path     the control master socket (the master, the slave\n"
            "              and the ops; the slave command rides the positional\n"
            "              words: %s -S path [words...])\n"
            "  -t | -tt    force the pty (-tt even without a local tty)\n"
            "  -T          never request the pty\n"
            "  -V          version\n"
            "  -h          this help\n"
            "  -v          verbose (repeatable: -vv debug, -vvv everything)\n"
            "  -o Key=Value  the client option (repeatable, case-insensitive):\n"
            "              insecure, strict-host-key-checking, verifyhostkeydns,\n"
            "              forwardagent, port, user, identityfile, localforward,\n"
            "              remoteforward, dynamicforward, proxyjump,\n"
            "              escapechar, controlmaster, controlpath,\n"
            "              controlpersist, truststore (own|system: the anchor\n"
            "              set of the dial - own carries the embedded roots\n"
            "              and the user bundles, system adds the platform\n"
            "              store; the default own); the unknown key refuses\n"
            "              with the list (exit 255)\n"
            "  -x | -Y     accepted, ignored (no X11)\n"
            "\n the deprecated aliases (the legacy shapes ride):\n"
            "  -X          the agent forwarding (use -A)\n"
            "  -J put|get:local:remote  the sftp transfer (use --sftp)\n"
            "  -U path     the control master socket (use -S)\n"
            "  -L tcp://[bind:]port/host/port  the legacy local forward\n"
            "              (use -L port:host:hostport)\n"
            "\n the project extensions (no ssh2 twin):\n"
            "  -L udp://[bind:]port/host/port  the local udp forward over the\n"
            "              datagrams\n"
            "  -R ...[/tcp|/udp]  the reverse protocol infix (the tcp default)\n"
            "  -U user:pass  the Basic auth (deprecated, use --password),\n"
            "              the ?user= of the target\n"
            "  -r          with the transfers: the recursive tree\n"
            "  --log-level 0..9|all  the s3 log level of stderr, the numeric\n"
            "              twin of -v (5 warn = the default, 7 = -v, all = -vvv);\n"
            "              the client logs to stderr only, there is no log file\n"
            "  --password user:pass  the Basic auth (RFC 7617), the ?user=\n"
            "              of the target\n"
            "  --agent-key pubfile  the JWT signs with the ssh-agent key\n"
            "              whose public part matches pubfile (SSH_AUTH_SOCK,\n"
            "              ed25519 or rsa)\n"
            "  --trust-store own|system  the anchor set of the dial (the\n"
            "              -o TrustStore twin; the default own)\n"
            "  --reconnect-new-session  the re-dial of a lost session opens\n"
            "              a fresh session when the server parked nothing (the\n"
            "              default closes the connection instead)\n"
            "  --cert pem --key pem  the client certificate of the phase\n"
            "              3: the pair rides the CertificateRequest of the\n"
            "              server (--client-cert-ca wiring of the server)\n"
            "  --sftp put|get:local:remote | SRC DST  the transfer: the\n"
            "              positional form derives the direction from the\n"
            "              leading colon of the remote operand (the session\n"
            "              host implied), get: carries local first\n"
            "  --oidc-issuer url --oidc-audience id: the OIDC login (the\n"
            "              provider tab opens, the id_token rides the CONNECT\n"
            "              Bearer; S3_OIDC_NO_BROWSER keeps the tab closed,\n"
            "              --oidc-token feeds the raw id_token)\n"
            "  --help      this help\n"
            "  -C [none|zstd|deflate|lz4]  the compression of the channel\n"
            "              body rides by default (the both-directions canon,\n"
            "              the peer must announce the capability); -Cnone is\n"
            "              the explicit off, a codec name pins it\n"
            "  -insecure   the test-mode TLS: any peer certificate is\n"
            "              accepted (the chain verdict and the pin store\n"
            "              skip; the -o insecure twin)\n"
            "  -strict-host-key-checking ask|yes|no|accept-new  the host\n"
            "              verification policy as a flag (ask is the\n"
            "              default: the console prompt decides; the bare\n"
            "              form refuses: the value would eat the\n"
            "              destination)\n"
            " the connection loss on a win console: the window holds with\n"
            " the (inactive) title mark, the Ctrl+R re-dials the resolved\n"
            " peer (the Ctrl+C and the window close exit)\n"
            " no command opens an interactive shell (pty on a console, the\n"
            " stdin pipe pumps without one), a command runs exec (the\n"
            " piped stdin rides the exec, the console stdin stays off);\n"
            " the server certificate pins into %s\n",
            prog, prog, S3_CLI_KH_LABEL);
}

/*
 * the standard base64 of RFC 4648 with padding (the Basic scheme, the
 * known_hosts DER)
 */

static void
s3_cli_b64std(const u_char *src, size_t len, char *dst)
{
    static const char tab[65] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                                "abcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t            i, o = 0;

    for (i = 0; i + 3 <= len; i += 3) {
        unsigned v = ((unsigned)src[i] << 16) | ((unsigned)src[i + 1] << 8) | src[i + 2];

        dst[o++] = tab[(v >> 18) & 0x3f];
        dst[o++] = tab[(v >> 12) & 0x3f];
        dst[o++] = tab[(v >> 6) & 0x3f];
        dst[o++] = tab[v & 0x3f];
    }

    if (len - i == 1) {
        unsigned v = (unsigned)src[i] << 16;

        dst[o++] = tab[(v >> 18) & 0x3f];
        dst[o++] = tab[(v >> 12) & 0x3f];
        dst[o++] = '=';
        dst[o++] = '=';

    } else if (len - i == 2) {
        unsigned v = ((unsigned)src[i] << 16) | ((unsigned)src[i + 1] << 8);

        dst[o++] = tab[(v >> 18) & 0x3f];
        dst[o++] = tab[(v >> 12) & 0x3f];
        dst[o++] = tab[(v >> 6) & 0x3f];
        dst[o++] = '=';
    }

    dst[o] = '\0';
}

/* the unpadded base64url of the JWT segments (RFC 7515) */

static void
s3_cli_b64url(const u_char *src, size_t len, char *dst)
{
    static const char tab[65] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                                "abcdefghijklmnopqrstuvwxyz0123456789-_";
    size_t            i, o = 0;

    for (i = 0; i + 3 <= len; i += 3) {
        unsigned v = ((unsigned)src[i] << 16) | ((unsigned)src[i + 1] << 8) | src[i + 2];

        dst[o++] = tab[(v >> 18) & 0x3f];
        dst[o++] = tab[(v >> 12) & 0x3f];
        dst[o++] = tab[(v >> 6) & 0x3f];
        dst[o++] = tab[v & 0x3f];
    }

    if (len - i == 1) {
        unsigned v = (unsigned)src[i] << 16;

        dst[o++] = tab[(v >> 18) & 0x3f];
        dst[o++] = tab[(v >> 12) & 0x3f];

    } else if (len - i == 2) {
        unsigned v = ((unsigned)src[i] << 16) | ((unsigned)src[i + 1] << 8);

        dst[o++] = tab[(v >> 18) & 0x3f];
        dst[o++] = tab[(v >> 12) & 0x3f];
        dst[o++] = tab[(v >> 6) & 0x3f];
    }

    dst[o] = '\0';
}

/*
 * the strict std base64 decode of the pins (RFC 4648): a wrong byte
 * or an overrun ends the decode, the answer is the bytes decoded so
 * far (the caller compares the length first)
 */

static size_t
s3_cli_b64dec(const char *src, u_char *dst, size_t cap)
{
    unsigned carry = 0;
    size_t   i, o = 0, n = strlen(src);

    for (i = 0; i < n; i++) {

        char     c = src[i];
        unsigned v;

        if (c >= 'A' && c <= 'Z') {
            v = (unsigned)(c - 'A');

        } else if (c >= 'a' && c <= 'z') {
            v = (unsigned)(c - 'a') + 26;

        } else if (c >= '0' && c <= '9') {
            v = (unsigned)(c - '0') + 52;

        } else if (c == '+') {
            v = 62;

        } else if (c == '/') {
            v = 63;

        } else if (c == '=') {
            break;

        } else {
            return 0;
        }

        carry = (carry << 6) | v;

        switch (i % 4) {

        case 0:
            /* the first sextet parks in the carry */
            break;

        case 1:
            if (o >= cap) {
                return 0;
            }

            dst[o++] = (u_char)((carry >> 4) & 0xff);
            carry &= 0xf;
            break;

        case 2:
            if (o >= cap) {
                return 0;
            }

            dst[o++] = (u_char)((carry >> 2) & 0xff);
            carry &= 0x3;
            break;

        default:
            if (o >= cap) {
                return 0;
            }

            dst[o++] = (u_char)(carry & 0xff);
            carry = 0;
            break;
        }
    }

    return o;
}

/* the OpenSSH-shape fingerprint, "SHA256:" + the unpadded base64 */

static void
s3_cli_sha256_fp(const u_char *der, size_t len, char *fp)
{
    u_char md[EVP_MAX_MD_SIZE];
    u_int  mdlen = 0;

    if (EVP_Digest(der, len, md, &mdlen, EVP_sha256(), NULL) != 1) {
        fp[0] = '\0';

        return;
    }

    memcpy(fp, "SHA256:", sizeof("SHA256:") - 1);
    s3_cli_b64url(md, mdlen, fp + sizeof("SHA256:") - 1);
}

/*
 * the exclusive tmp of the known_hosts rewrite: the random suffix
 * rides the OpenSSL RNG, the O_EXCL refuses the preplant (the pass
 * 5 review P2 - the predictable <path>.tmp let the local attacker
 * race the symlink); the EEXIST collision retries a fresh suffix.
 * The text-mode open keeps the win line endings the fopen("w")
 * shape carried
 */

#if (S3_WIN32)
#define S3_CLI_TMP_TEXT O_TEXT
#else
#define S3_CLI_TMP_TEXT 0
#endif

static int
s3_cli_tmp_open(const char *path, char *tmp, size_t tmp_cap)
{
    static const char digits[] = "0123456789abcdef";
    static const char tail[] = ".tmp";

    u_char rnd[4];
    size_t plen = strlen(path);
    int    fd, attempt, k;

    if (plen + 1 + sizeof(rnd) * 2 + sizeof(tail) > tmp_cap) {
        return -1;
    }

    for (attempt = 0; attempt < 8; attempt++) {

        if (RAND_bytes(rnd, sizeof(rnd)) != 1) {
            return -1;
        }

        memcpy(tmp, path, plen);
        tmp[plen] = '.';

        for (k = 0; k < (int)sizeof(rnd); k++) {
            tmp[plen + 1 + k * 2] = digits[rnd[k] >> 4];
            tmp[plen + 2 + k * 2] = digits[rnd[k] & 0xf];
        }

        memcpy(tmp + plen + 1 + sizeof(rnd) * 2, tail, sizeof(tail));

        fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | S3_CLI_TMP_TEXT, 0600);

        if (fd >= 0) {
            return fd;
        }

        if (errno != EEXIST) {
            return -1;
        }
    }

    return -1;
}

/* === the platform primitives of the shared body: the net bootstrap,
 * the signal flags, the sleep and the pid of the sequential paths and
 * the known_helpers of the pin store === */

#if (S3_WIN32)

static s3_int_t
s3_cli_net_init(void)
{
    WSADATA wsd;

    if (WSAStartup(MAKEWORD(2, 2), &wsd) != 0) {
        fprintf(stderr, "ssh3: WSAStartup failed\n");
        return S3_ERROR;
    }

    return S3_OK;
}

static void
s3_cli_net_cleanup(void)
{
    WSACleanup();
}

static unsigned
s3_cli_pid(void)
{
    return (unsigned)GetCurrentProcessId();
}

static void
s3_cli_msleep(unsigned ms)
{
    Sleep(ms);
}

/*
 * the known_hosts path of the pin store: the profile home and the
 * backslash separators of the windows shape
 */

static s3_int_t
s3_cli_kh_path(char *buf, size_t cap)
{
    const char *home = getenv("USERPROFILE");

    if (home == NULL || home[0] == '\0') {
        return S3_ERROR;
    }

    snprintf(buf, cap, "%s\\.ssh3\\known_hosts", home);

    return S3_OK;
}

/* the ticket cache path of the 0-RTT stage 2 (the same home) */

static s3_int_t
s3_cli_tickets_path(char *buf, size_t cap)
{
    const char *home = getenv("USERPROFILE");

    if (home == NULL || home[0] == '\0') {
        return S3_ERROR;
    }

    snprintf(buf, cap, "%s\\.ssh3\\tickets", home);

    return S3_OK;
}

/* the pin appends, the .ssh3 dir creates on demand */

static s3_int_t
s3_cli_kh_append(const char *kh_path, const char *body)
{
    HANDLE kh;
    char   line[17408];
    int    len;
    DWORD  put = 0;

    {
        char        dir[1024];
        const char *slash = strrchr(kh_path, '\\');
        size_t      dlen = (size_t)(slash - kh_path);

        if (slash == NULL || dlen >= sizeof(dir)) {
            return S3_ERROR;
        }

        memcpy(dir, kh_path, dlen);
        dir[dlen] = '\0';

        CreateDirectoryA(dir, NULL);
    }

    kh = CreateFileA(kh_path, FILE_APPEND_DATA, FILE_SHARE_READ, NULL, OPEN_ALWAYS,
                     FILE_ATTRIBUTE_NORMAL, NULL);

    if (kh == INVALID_HANDLE_VALUE) {
        return S3_ERROR;
    }

    len = snprintf(line, sizeof(line), "%s\r\n", body);

    if (len < 0 || (size_t)len >= sizeof(line) || !WriteFile(kh, line, (DWORD)len, &put, NULL) ||
        put != (DWORD)len) {
        CloseHandle(kh);
        return S3_ERROR;
    }

    CloseHandle(kh);

    return S3_OK;
}

/*
 * the pin of the key rewrites (the renewal re-pin, the canon 2.4):
 * the pin lines of the key drop, the new line appends; the temp file
 * + MoveFileEx keeps the store atomic-ish, the missing store rides
 * the plain append
 */

static s3_int_t
s3_cli_kh_replace(const char *kh_path, const char *hostkey, const char *body)
{
    char        line[17408], tmp[1060], dir[1024];
    const char *slash = strrchr(kh_path, '\\');
    size_t      dlen = slash != NULL ? (size_t)(slash - kh_path) : 0;
    FILE       *src, *dst;
    int         tfd;
    unsigned    dropped = 0;

    if (slash == NULL || dlen >= sizeof(dir)) {
        return S3_ERROR;
    }

    memcpy(dir, kh_path, dlen);
    dir[dlen] = '\0';

    CreateDirectoryA(dir, NULL);

    src = fopen(kh_path, "r");

    if (src == NULL) {
        return s3_cli_kh_append(kh_path, body);
    }

    tfd = s3_cli_tmp_open(kh_path, tmp, sizeof(tmp));

    if (tfd < 0) {
        fclose(src);
        return S3_ERROR;
    }

    dst = fdopen(tfd, "w");

    if (dst == NULL) {
        close(tfd);
        fclose(src);
        return S3_ERROR;
    }

    while (fgets(line, sizeof(line), src) != NULL) {

        char *sp1, *sp2, *nl;

        nl = strchr(line, '\n');

        if (nl != NULL) {
            *nl = '\0';
        }

        sp1 = strchr(line, ' ');

        if (sp1 == NULL) {
            fprintf(dst, "%s\n", line);
            continue;
        }

        sp2 = strchr(sp1 + 1, ' ');

        if (sp2 == NULL) {
            fprintf(dst, "%s\n", line);
            continue;
        }

        *sp1 = '\0';
        *sp2 = '\0';

        if (strcmp(line, hostkey) == 0 && strcmp(sp1 + 1, "x509-certificate") == 0) {
            dropped = 1;
            continue;
        }

        fprintf(dst, "%s %s %s\n", line, sp1 + 1, sp2 + 1);
    }

    fprintf(dst, "%s\n", body);

    fclose(src);

    if (fclose(dst) != 0) {
        (void)remove(tmp);
        return S3_ERROR;
    }

    if (!dropped) {
        /* the key rode no pin line: nothing to rewrite, the store
         * keeps the plain append shape */
        (void)remove(tmp);
        return s3_cli_kh_append(kh_path, body);
    }

    if (!MoveFileExA(tmp, kh_path, MOVEFILE_REPLACE_EXISTING)) {
        (void)remove(tmp);
        return S3_ERROR;
    }

    return S3_OK;
}

#else

static void
s3_cli_sig_stop(int sig)
{
    (void)sig;

    /* the async-signal-safe flag raise: the tick and the sequential
     * loops watch it, the teardown does the work (the server shape) */

    s3_cli_stop = 1;
}

static void
s3_cli_sig_winch(int sig)
{
    (void)sig;

    s3_cli_winch = 1;
}

static s3_int_t
s3_cli_net_init(void)
{
    struct sigaction act;

    /* the writes of the teardown must not die on the half-closed
     * sockets, the flags raise the shutdown and the resize */

    (void)signal(SIGPIPE, SIG_IGN);

    s3_memzero(&act, sizeof(act));

    act.sa_handler = s3_cli_sig_stop;

    if (sigaction(SIGINT, &act, NULL) == -1 || sigaction(SIGTERM, &act, NULL) == -1) {
        return S3_ERROR;
    }

    act.sa_handler = s3_cli_sig_winch;

    if (sigaction(SIGWINCH, &act, NULL) == -1) {
        return S3_ERROR;
    }

    return S3_OK;
}

static void
s3_cli_net_cleanup(void)
{
}

static unsigned
s3_cli_pid(void)
{
    return (unsigned)getpid();
}

static void
s3_cli_msleep(unsigned ms)
{
    struct timespec ts;

    ts.tv_sec = (time_t)(ms / 1000);
    ts.tv_nsec = (long)(ms % 1000) * 1000000L;

    (void)nanosleep(&ts, NULL);
}

/*
 * the known_hosts path of the pin store: the home and the slash
 * separators of the unix shape
 */

static s3_int_t
s3_cli_kh_path(char *buf, size_t cap)
{
    const char *home = getenv("HOME");

    if (home == NULL || home[0] == '\0') {
        return S3_ERROR;
    }

    snprintf(buf, cap, "%s/.ssh3/known_hosts", home);

    return S3_OK;
}

/* the ticket cache path of the 0-RTT stage 2 (the same home) */

static s3_int_t
s3_cli_tickets_path(char *buf, size_t cap)
{
    const char *home = getenv("HOME");

    if (home == NULL || home[0] == '\0') {
        return S3_ERROR;
    }

    snprintf(buf, cap, "%s/.ssh3/tickets", home);

    return S3_OK;
}

/* the pin appends, the .ssh3 dir creates on demand (the owner only) */

static s3_int_t
s3_cli_kh_append(const char *kh_path, const char *body)
{
    char        line[17408];
    int         fd, len;
    char        dir[1024];
    const char *slash = strrchr(kh_path, '/');
    size_t      dlen = slash != NULL ? (size_t)(slash - kh_path) : 0;

    if (dlen > 0 && dlen < sizeof(dir)) {

        memcpy(dir, kh_path, dlen);
        dir[dlen] = '\0';

        (void)mkdir(dir, 0700);
    }

    fd = open(kh_path, O_WRONLY | O_CREAT | O_APPEND, 0600);

    if (fd < 0) {
        return S3_ERROR;
    }

    len = snprintf(line, sizeof(line), "%s\n", body);

    if (len < 0 || (size_t)len >= sizeof(line) || write(fd, line, (size_t)len) != (ssize_t)len) {
        close(fd);
        return S3_ERROR;
    }

    close(fd);

    return S3_OK;
}

/*
 * the pin of the key rewrites (the renewal re-pin, the canon 2.4):
 * the pin lines of the key drop, the new line appends; the temp file
 * + rename keeps the store atomic-ish (0600 preserved), the missing
 * store rides the plain append
 */

static s3_int_t
s3_cli_kh_replace(const char *kh_path, const char *hostkey, const char *body)
{
    char        line[17408], tmp[1060], dir[1024];
    const char *slash = strrchr(kh_path, '/');
    size_t      dlen = slash != NULL ? (size_t)(slash - kh_path) : 0;
    FILE       *src, *dst;
    int         fd, tfd;
    unsigned    dropped = 0;

    if (dlen > 0 && dlen < sizeof(dir)) {

        memcpy(dir, kh_path, dlen);
        dir[dlen] = '\0';

        (void)mkdir(dir, 0700);
    }

    snprintf(tmp, sizeof(tmp), "%s.tmp", kh_path);

    src = fopen(kh_path, "r");

    if (src == NULL) {
        /* nothing to rewrite: the first pin of the key appends */
        return s3_cli_kh_append(kh_path, body);
    }

    fd = s3_cli_tmp_open(kh_path, tmp, sizeof(tmp));

    if (fd < 0) {
        fclose(src);
        return S3_ERROR;
    }

    tfd = fd;
    dst = fdopen(tfd, "w");

    if (dst == NULL) {
        close(tfd);
        fclose(src);
        return S3_ERROR;
    }

    while (fgets(line, sizeof(line), src) != NULL) {

        char *sp1, *sp2, *nl;

        nl = strchr(line, '\n');

        if (nl != NULL) {
            *nl = '\0';
        }

        sp1 = strchr(line, ' ');

        if (sp1 == NULL) {
            fprintf(dst, "%s\n", line);
            continue;
        }

        sp2 = strchr(sp1 + 1, ' ');

        if (sp2 == NULL) {
            fprintf(dst, "%s\n", line);
            continue;
        }

        *sp1 = '\0';
        *sp2 = '\0';

        if (strcmp(line, hostkey) == 0 && strcmp(sp1 + 1, "x509-certificate") == 0) {
            dropped = 1;
            continue;
        }

        fprintf(dst, "%s %s %s\n", line, sp1 + 1, sp2 + 1);
    }

    fprintf(dst, "%s\n", body);

    fclose(src);

    if (fclose(dst) != 0) {
        (void)unlink(tmp);
        return S3_ERROR;
    }

    if (!dropped) {
        /* the key rode no pin line: nothing to rewrite, the store
         * keeps the plain append shape */
        (void)unlink(tmp);
        return s3_cli_kh_append(kh_path, body);
    }

    if (rename(tmp, kh_path) != 0) {
        (void)unlink(tmp);
        return S3_ERROR;
    }

    return S3_OK;
}

#endif

/*
 * the signature over the signing input, the key type decides the
 * shape (the port of the harness s3_interop_jwt_sign): the ed25519
 * signs PureEdDSA one-shot, the P-256 signs ECDSA-SHA256 into the raw
 * r||s pair the server verifier expects, the RSA signs
 * RSASSA-PKCS1-v1_5-SHA256
 */

static s3_int_t
s3_cli_jwt_sign(EVP_PKEY *key, const char *alg, const u_char *msg, size_t msglen, u_char *sig,
                size_t *siglen)
{
    EVP_MD_CTX *md;
    s3_int_t    rc = S3_ERROR;

    md = EVP_MD_CTX_new();

    if (md == NULL) {
        return S3_ERROR;
    }

    if (strcmp(alg, "EdDSA") == 0) {

        if (EVP_DigestSignInit(md, NULL, NULL, NULL, key) != 1) {
            goto done;
        }

    } else {

        if (EVP_DigestSignInit(md, NULL, EVP_sha256(), NULL, key) != 1) {
            goto done;
        }
    }

    if (EVP_DigestSign(md, sig, siglen, msg, msglen) != 1) {
        goto done;
    }

    if (strcmp(alg, "ES256") == 0) {

        /* the DER ECDSA-SIG comes back, the verifier wants r||s */

        const unsigned char *der = sig;
        ECDSA_SIG           *ec = d2i_ECDSA_SIG(NULL, &der, (long)*siglen);
        const BIGNUM        *r, *s;

        if (ec == NULL) {
            goto done;
        }

        ECDSA_SIG_get0(ec, &r, &s);

        if (BN_bn2binpad(r, sig, S3_CLI_ES256_HALF) != S3_CLI_ES256_HALF ||
            BN_bn2binpad(s, sig + S3_CLI_ES256_HALF, S3_CLI_ES256_HALF) != S3_CLI_ES256_HALF) {
            ECDSA_SIG_free(ec);
            goto done;
        }

        ECDSA_SIG_free(ec);
        *siglen = 2 * S3_CLI_ES256_HALF;
    }

    rc = S3_OK;

done:

    EVP_MD_CTX_free(md);

    return rc;
}

/* the ssh wire primitives of the openssh container walk: the
 * big-endian uint32 and the length-prefixed string as a view over the
 * decode buffer (no intermediate allocations) */

static s3_int_t
s3_cli_ssh_u32(const u_char **pos, const u_char *end, uint32_t *val)
{
    if (end - *pos < 4) {
        return S3_ERROR;
    }

    *val = ((uint32_t)(*pos)[0] << 24) | ((uint32_t)(*pos)[1] << 16) | ((uint32_t)(*pos)[2] << 8) |
           (uint32_t)(*pos)[3];

    *pos += 4;

    return S3_OK;
}

static s3_int_t
s3_cli_ssh_string(const u_char **pos, const u_char *end, s3_str_t *out)
{
    uint32_t len;

    if (s3_cli_ssh_u32(pos, end, &len) != S3_OK || (size_t)(end - *pos) < len) {
        return S3_ERROR;
    }

    out->data = (u_char *)*pos;
    out->len = len;

    *pos += len;

    return S3_OK;
}

/* the ssh-ed25519 privkey: the 64-byte blob of seed||pub, the seed
 * rides the first half */

static EVP_PKEY *
s3_cli_ossh_ed25519(const u_char **pos, const u_char *end)
{
    s3_str_t pub, priv;

    if (s3_cli_ssh_string(pos, end, &pub) != S3_OK || s3_cli_ssh_string(pos, end, &priv) != S3_OK ||
        priv.len != 64) {
        return NULL;
    }

    return EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, priv.data, 32);
}

/*
 * the ecdsa-sha2-nistp256 privkey: string "nistp256", string point
 * (the 0x04 uncompressed form), mpint scalar, into the provider key
 * (the s3_ssh3_jwt_key_ec256 shape plus the private param); the param
 * builder takes the scalar, the plain construct_BN drops the private
 * half when the wire mpint carries its sign guard byte
 */

static EVP_PKEY *
s3_cli_ossh_ec256(const u_char **pos, const u_char *end)
{
    static s3_str_t curve = s3_string("nistp256");

    OSSL_PARAM_BLD *bld;
    OSSL_PARAM     *params = NULL;
    EVP_PKEY_CTX   *ctx;
    EVP_PKEY       *key = NULL;
    BIGNUM         *d = NULL;
    s3_str_t        name, q, priv;

    if (s3_cli_ssh_string(pos, end, &name) != S3_OK || name.len != curve.len ||
        s3_memcmp(name.data, curve.data, curve.len) != 0 ||
        s3_cli_ssh_string(pos, end, &q) != S3_OK || q.len == 0 || q.data[0] != 0x04 ||
        s3_cli_ssh_string(pos, end, &priv) != S3_OK || priv.len == 0 || priv.len > 66) {
        return NULL;
    }

    /* the mpint sign guard byte rides out with the BIGNUM convert */

    d = BN_bin2bn(priv.data, (int)priv.len, NULL);

    if (d == NULL) {
        return NULL;
    }

    bld = OSSL_PARAM_BLD_new();

    if (bld != NULL) {

        if (OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME, "prime256v1", 0) ==
                1 &&
            OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, q.data, q.len) == 1 &&
            OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_PRIV_KEY, d) == 1 &&
            (params = OSSL_PARAM_BLD_to_param(bld)) != NULL) {

            ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);

            if (ctx != NULL) {

                if (EVP_PKEY_fromdata_init(ctx) == 1) {
                    (void)EVP_PKEY_fromdata(ctx, &key, EVP_PKEY_KEYPAIR, params);
                }

                EVP_PKEY_CTX_free(ctx);
            }
        }

        OSSL_PARAM_BLD_free(bld);
    }

    OSSL_PARAM_free(params);
    BN_clear_free(d);

    return key;
}

/*
 * the ssh-rsa privkey: mpint n, e, d, iqmp, p, q in this order, into
 * the provider key through the param builder (the
 * s3_ssh3_jwt_key_rsa shape); the CRT exponents the wire omits derive
 * from the factors, the coefficient rides the blob
 */

static EVP_PKEY *
s3_cli_ossh_rsa(const u_char **pos, const u_char *end)
{
    OSSL_PARAM_BLD *bld;
    OSSL_PARAM     *params = NULL;
    EVP_PKEY_CTX   *ctx;
    EVP_PKEY       *key = NULL;
    BN_CTX         *bnctx = NULL;
    BIGNUM         *n, *e, *d, *iqmp, *p, *q, *pm1, *qm1, *dmp1, *dmq1;
    s3_str_t        n_s, e_s, d_s, iqmp_s, p_s, q_s;

    n = e = d = iqmp = p = q = pm1 = qm1 = dmp1 = dmq1 = NULL;

    if (s3_cli_ssh_string(pos, end, &n_s) != S3_OK || s3_cli_ssh_string(pos, end, &e_s) != S3_OK ||
        s3_cli_ssh_string(pos, end, &d_s) != S3_OK ||
        s3_cli_ssh_string(pos, end, &iqmp_s) != S3_OK ||
        s3_cli_ssh_string(pos, end, &p_s) != S3_OK || s3_cli_ssh_string(pos, end, &q_s) != S3_OK) {
        return NULL;
    }

    /* the mpint sign guard byte rides out with the BIGNUM convert */

    n = BN_bin2bn(n_s.data, (int)n_s.len, NULL);
    e = BN_bin2bn(e_s.data, (int)e_s.len, NULL);
    d = BN_bin2bn(d_s.data, (int)d_s.len, NULL);
    iqmp = BN_bin2bn(iqmp_s.data, (int)iqmp_s.len, NULL);
    p = BN_bin2bn(p_s.data, (int)p_s.len, NULL);
    q = BN_bin2bn(q_s.data, (int)q_s.len, NULL);

    if (n == NULL || e == NULL || d == NULL || iqmp == NULL || p == NULL || q == NULL) {
        goto done;
    }

    bnctx = BN_CTX_new();

    if (bnctx == NULL) {
        goto done;
    }

    pm1 = BN_new();
    qm1 = BN_new();
    dmp1 = BN_new();
    dmq1 = BN_new();

    if (pm1 == NULL || qm1 == NULL || dmp1 == NULL || dmq1 == NULL) {
        goto done;
    }

    /* dP = d mod (p-1), dQ = d mod (q-1): the wire keeps the factors
     * and the coefficient only */

    if (BN_sub(pm1, p, BN_value_one()) != 1 || BN_sub(qm1, q, BN_value_one()) != 1 ||
        BN_mod(dmp1, d, pm1, bnctx) != 1 || BN_mod(dmq1, d, qm1, bnctx) != 1) {
        goto done;
    }

    bld = OSSL_PARAM_BLD_new();

    if (bld != NULL) {

        if (OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_N, n) == 1 &&
            OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_E, e) == 1 &&
            OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_D, d) == 1 &&
            OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_FACTOR1, p) == 1 &&
            OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_FACTOR2, q) == 1 &&
            OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_EXPONENT1, dmp1) == 1 &&
            OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_EXPONENT2, dmq1) == 1 &&
            OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_COEFFICIENT1, iqmp) == 1 &&
            (params = OSSL_PARAM_BLD_to_param(bld)) != NULL) {

            ctx = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL);

            if (ctx != NULL) {

                if (EVP_PKEY_fromdata_init(ctx) == 1) {
                    (void)EVP_PKEY_fromdata(ctx, &key, EVP_PKEY_KEYPAIR, params);
                }

                EVP_PKEY_CTX_free(ctx);
            }
        }

        OSSL_PARAM_BLD_free(bld);
    }

done:

    BN_clear_free(d);
    BN_clear_free(p);
    BN_clear_free(q);
    BN_free(n);
    BN_free(e);
    BN_free(iqmp);
    BN_free(pm1);
    BN_free(qm1);
    BN_clear_free(dmp1);
    BN_clear_free(dmq1);
    BN_CTX_free(bnctx);
    OSSL_PARAM_free(params);

    return key;
}

/*
 * the OpenSSH private key container (PROTOCOL.key of OpenSSH): the
 * armor wraps the base64 of
 *
 *   "openssh-key-v1\0" string ciphername string kdfname
 *   string kdfoptions uint32 nkeys string pubkey string privkey
 *
 * the unencrypted privkey (both "none") opens with the checkint
 * pair, then string alg, string pub, string priv, string comment,
 * the 1.. padding.  Only the single-key unencrypted container parses
 * here -- the Go fork behaviour; an encrypted one names the
 * ssh-keygen conversion instead of failing as "not a PEM private
 * key".  The buffer is the NUL-terminated key file text
 */

static EVP_PKEY *
s3_cli_openssh_key(const char *buf)
{
    static const char begin[] = "-----BEGIN OPENSSH PRIVATE KEY-----";
    static const char end[] = "-----END OPENSSH PRIVATE KEY-----";

    char          b64[S3_CLI_KEY_FILE_MAX];
    u_char        blob[S3_CLI_KEY_FILE_MAX];
    u_char        algname[64];
    const u_char *bpos, *bend;
    const char   *p, *stop;
    EVP_PKEY     *key = NULL;
    s3_str_t      cipher, kdf, kdfopt, pub, priv, algs;
    size_t        i, blen;
    uint32_t      check1, check2, nkeys;

    p = strstr(buf, begin);

    if (p == NULL) {
        return NULL;
    }

    p += sizeof(begin) - 1;

    stop = strstr(p, end);

    if (stop == NULL) {
        s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "%s ends inside the OpenSSH armor",
                     s3_cli_keyfile);
        return NULL;
    }

    /* the armor body rides as one line: the breaks (and the CR of a
     * windows-written file) drop before the decode */

    for (i = 0; p < stop && i + 1 < sizeof(b64); p++) {

        if (*p != '\r' && *p != '\n' && *p != ' ' && *p != '\t') {
            b64[i++] = *p;
        }
    }

    b64[i] = '\0';

    blen = s3_cli_b64dec(b64, blob, sizeof(blob));

    if (blen < sizeof(S3_CLI_OSSH_MAGIC) ||
        s3_memcmp(blob, S3_CLI_OSSH_MAGIC, sizeof(S3_CLI_OSSH_MAGIC) - 1) != 0) {
        s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "%s is not an openssh-key-v1 blob",
                     s3_cli_keyfile);
        return NULL;
    }

    /* the magic is the NUL-terminated 15 bytes, the walk starts
     * behind it */

    bpos = blob + sizeof(S3_CLI_OSSH_MAGIC);
    bend = blob + blen;

    if (s3_cli_ssh_string(&bpos, bend, &cipher) != S3_OK ||
        s3_cli_ssh_string(&bpos, bend, &kdf) != S3_OK ||
        s3_cli_ssh_string(&bpos, bend, &kdfopt) != S3_OK ||
        s3_cli_ssh_u32(&bpos, bend, &nkeys) != S3_OK ||
        s3_cli_ssh_string(&bpos, bend, &pub) != S3_OK) {
        s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "%s is a truncated openssh-key-v1 blob",
                     s3_cli_keyfile);
        return NULL;
    }

    if (cipher.len != 4 || s3_memcmp(cipher.data, "none", 4) != 0 || kdf.len != 4 ||
        s3_memcmp(kdf.data, "none", 4) != 0) {
        s3_log_error(S3_LOG_ERR, &s3_cli_log, 0,
                     "the key is passphrase-protected, convert:"
                     " ssh-keygen -p -m PEM -f %s -N \"\"",
                     s3_cli_keyfile);
        return NULL;
    }

    if (nkeys != 1) {
        s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the multi-key container of %s is not supported",
                     s3_cli_keyfile);
        return NULL;
    }

    if (s3_cli_ssh_string(&bpos, bend, &priv) != S3_OK) {
        s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "%s is a truncated openssh-key-v1 blob",
                     s3_cli_keyfile);
        return NULL;
    }

    bpos = priv.data;
    bend = priv.data + priv.len;

    if (s3_cli_ssh_u32(&bpos, bend, &check1) != S3_OK ||
        s3_cli_ssh_u32(&bpos, bend, &check2) != S3_OK || check1 != check2) {
        s3_log_error(S3_LOG_ERR, &s3_cli_log, 0,
                     "the checkint pair of %s does not match (a corrupt key)", s3_cli_keyfile);
        return NULL;
    }

    if (s3_cli_ssh_string(&bpos, bend, &algs) != S3_OK || algs.len == 0 ||
        algs.len >= sizeof(algname)) {
        s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "%s has no algorithm in the private section",
                     s3_cli_keyfile);
        return NULL;
    }

    memcpy(algname, algs.data, algs.len);
    algname[algs.len] = '\0';

    if (s3_memcmp(algname, "ssh-ed25519", sizeof("ssh-ed25519") - 1) == 0) {
        key = s3_cli_ossh_ed25519(&bpos, bend);

    } else if (s3_memcmp(algname, "ssh-rsa", sizeof("ssh-rsa") - 1) == 0) {
        key = s3_cli_ossh_rsa(&bpos, bend);

    } else if (s3_memcmp(algname, "ecdsa-sha2-nistp256", sizeof("ecdsa-sha2-nistp256") - 1) == 0) {
        key = s3_cli_ossh_ec256(&bpos, bend);

    } else {
        s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the unsupported openssh key type %s", algname);
        return NULL;
    }

    if (key == NULL) {
        s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the %s private section of %s did not parse",
                     algname, s3_cli_keyfile);
    }

    return key;
}

/*
 * the Bearer JWT of the -i mode, built once after the handshake (the
 * jti binds the live TLS exporter) and before the CONNECT; the claim
 * set is the reference BuildJWTBearerToken() (see the header contract
 * of s3_ssh3_auth_jwt)
 */

static s3_int_t
s3_cli_jwt_build_user(SSL *ssl, const char *user, char *out, size_t cap)
{
    char        seg[1024];
    u_char      sig[1024];
    BIO        *bio;
    EVP_PKEY   *key = NULL;
    FILE       *kf;
    char       *buf;
    const char *ossh;
    size_t      len;
    unsigned    ok;
    const char *alg;
    size_t      tlen, siglen;
    s3_int_t    rc;

    /* the file loads once: the OpenSSH container takes its parser,
     * the PEM and PKCS#8 bodies stay with the OpenSSL reader */

    kf = fopen(s3_cli_keyfile, "rb");

    if (kf == NULL) {
        s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "cannot open key file %s", s3_cli_keyfile);
        return S3_ERROR;
    }

    buf = malloc(S3_CLI_KEY_FILE_MAX + 1);

    if (buf == NULL) {
        fclose(kf);
        s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the key file buffer failed");
        return S3_ERROR;
    }

    len = fread(buf, 1, S3_CLI_KEY_FILE_MAX, kf);
    ok = (ferror(kf) == 0);
    fclose(kf);

    if (!ok) {
        s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the key file %s read failed", s3_cli_keyfile);
        free(buf);
        return S3_ERROR;
    }

    buf[len] = '\0';

    ossh = strstr(buf, "-----BEGIN OPENSSH PRIVATE KEY-----");

    if (ossh != NULL) {
        key = s3_cli_openssh_key(buf);
        free(buf);

        /* the parser logs the specific reason, the generic line does
         * not repeat it */

        if (key == NULL) {
            return S3_ERROR;
        }

    } else {
        /* the mem BIO is a view: the buffer lives until the PEM
         * reader is done with it */

        bio = BIO_new_mem_buf(buf, (int)len);

        if (bio == NULL) {
            free(buf);
            s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the key file buffer failed");
            return S3_ERROR;
        }

        key = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);
        BIO_free(bio);
        free(buf);

        if (key == NULL) {
            s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "%s is not a PEM private key", s3_cli_keyfile);
            return S3_ERROR;
        }
    }

    switch (EVP_PKEY_get_base_id(key)) {

    case EVP_PKEY_ED25519:
        alg = "EdDSA";
        break;

    case EVP_PKEY_RSA:
        alg = "RS256";
        break;

    case EVP_PKEY_EC:

    {
        char grp[64];

        if (EVP_PKEY_get_group_name(key, grp, sizeof(grp), NULL) != 1 ||
            (strcmp(grp, "prime256v1") != 0 && strcmp(grp, "P-256") != 0)) {
            s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the EC key wants P-256");
            EVP_PKEY_free(key);
            return S3_ERROR;
        }
    }

        alg = "ES256";
        break;

    default:
        s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "unsupported key type");
        EVP_PKEY_free(key);
        return S3_ERROR;
    }

    if ((size_t)EVP_PKEY_get_size(key) > sizeof(sig)) {
        s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the key is too large");
        EVP_PKEY_free(key);
        return S3_ERROR;
    }

    if (s3_cli_jwt_claims_seg(ssl, user, alg, seg, sizeof(seg), &tlen) != S3_OK) {
        EVP_PKEY_free(key);
        return S3_ERROR;
    }

    siglen = sizeof(sig);

    if (s3_cli_jwt_sign(key, alg, (const u_char *)seg, tlen, sig, &siglen) != S3_OK) {
        s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the signing failed (%s)", alg);
        EVP_PKEY_free(key);
        return S3_ERROR;
    }

    EVP_PKEY_free(key);

    rc = s3_cli_jwt_token_assemble(seg, tlen, sig, siglen, out, cap);

    return rc;
}

/* the claims and the signing input: the exporter, the jti, the fresh
 * window and the two url segments joined by the dot; the alg names
 * the JOSE family of the signer (the keyfile EVP or the agent reply) */

static s3_int_t
s3_cli_jwt_claims_seg(SSL *ssl, const char *user, const char *alg, char *seg, size_t seg_cap,
                      size_t *tlen)
{
    static const char label[] = "EXPORTER-SSH3";

    char      header[64], payload[512], jti[64], user_esc[512];
    u_char    conv[32];
    long long iat, exp;
    s3_int_t  elen;
    size_t    hlen, plen;

    (void)seg_cap;

    if (ssl == NULL || SSL_export_keying_material(ssl, conv, sizeof(conv), label, sizeof(label) - 1,
                                                  NULL, 0, 0) != 1) {
        s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the exporter failed");
        return S3_ERROR;
    }

    /* the jti of the reference: the base64.StdEncoding of the conv id */

    s3_cli_b64std(conv, sizeof(conv), jti);

    iat = (long long)time(NULL);
    exp = iat + S3_CLI_JWT_EXP_FRESH;

    /* the login rides the JSON escape (P2-4): a quote or a backslash
     * in the username would otherwise split or duplicate the claims,
     * and the audit asks for the escape regardless of the server's
     * exact-match refusal */

    elen = s3_json_escape((const u_char *)user, strlen(user), (u_char *)user_esc, sizeof(user_esc));

    if (elen < 0) {
        s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the login does not escape into the claims");
        return S3_ERROR;
    }

    hlen = (size_t)snprintf(header, sizeof(header), "{\"alg\":\"%s\",\"typ\":\"JWT\"}", alg);
    plen = (size_t)snprintf(payload, sizeof(payload),
                            "{\"iss\":\"%s\",\"iat\":%lld,\"exp\":%lld,\"sub\":\"ssh3\","
                            "\"aud\":\"unused\",\"client_id\":\"ssh3-%s\",\"jti\":\"%s\"}",
                            user_esc, iat, exp, user_esc, jti);

    if (hlen >= sizeof(header) || plen >= sizeof(payload)) {
        s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the claim buffers overflow");
        return S3_ERROR;
    }

    /* the signing input: the two url segments joined by the dot */

    s3_cli_b64url((const u_char *)header, hlen, seg);
    *tlen = strlen(seg);
    seg[*tlen] = '.';
    (*tlen)++;

    s3_cli_b64url((const u_char *)payload, plen, seg + *tlen);
    *tlen += strlen(seg + *tlen);

    return S3_OK;
}

/* the token assemble: the seg, the dot and the url signature under the
 * Bearer scheme */

static s3_int_t
s3_cli_jwt_token_assemble(const char *seg, size_t tlen, const u_char *sig, size_t siglen, char *out,
                          size_t cap)
{
    char tok[1200];

    if (tlen + 1 + siglen * 4 / 3 + 4 >= sizeof(tok)) {
        s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the token buffer overflow");
        return S3_ERROR;
    }

    memcpy(tok, seg, tlen);
    tok[tlen++] = '.';
    s3_cli_b64url(sig, siglen, tok + tlen);

    if (strlen(tok) + strlen("Bearer ") + 1 > cap) {
        s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the bearer buffer overflow");
        return S3_ERROR;
    }

    snprintf(out, cap, "Bearer %s", tok);

    return S3_OK;
}

/* the agent path of the backlog row 13: the pubkey file names the
 * agent key, the agent signs the same claim set over SSH_AUTH_SOCK,
 * the JOSE alg rides the signature blob the agent returned; the
 * server sees the ordinary JWT (the authorized keys loop), the agent
 * never crosses the session wire */

static s3_int_t
s3_cli_jwt_build_agent(SSL *ssl, const char *user, char *out, size_t cap)
{
    u_char      blob[1024], sig[1024];
    size_t      blen = 0, siglen = 0, tlen = 0;
    char        seg[1024], alg[16];
    const char *jalg = NULL;
    s3_int_t    rc;

    if (s3_ssh3_agent_cli_pubkey_file(s3_cli_agent_keyfile, blob, sizeof(blob), &blen) != S3_OK) {
        s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "cannot read the agent pubkey %s",
                     s3_cli_agent_keyfile);
        return S3_ERROR;
    }

    /* the JOSE alg of the request: the blob head names the key type,
     * the agent reply confirms it (the rsa carries the sha-256 flag) */

    if (blen >= 15 && memcmp(blob, "\000\000\000\013ssh-ed25519", 15) == 0) {
        jalg = "EdDSA";
    } else if (blen >= 16 && memcmp(blob, "\000\000\000\007ssh-rsa", 11) == 0) {
        jalg = "RS256";
    } else {
        s3_log_error(S3_LOG_ERR, &s3_cli_log, 0,
                     "the agent key wants ed25519 or rsa (the %uz-byte blob)", blen);
        return S3_ERROR;
    }

    if (s3_cli_jwt_claims_seg(ssl, user, jalg, seg, sizeof(seg), &tlen) != S3_OK) {
        return S3_ERROR;
    }

    rc = s3_ssh3_agent_cli_sign(s3_cli_agent_sock, blob, blen, (const u_char *)seg, tlen, sig,
                                sizeof(sig), &siglen, alg, sizeof(alg));

    if (rc == S3_DECLINED) {
        s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the agent does not hold the key of %s",
                     s3_cli_agent_keyfile);
        return S3_ERROR;
    }

    if (rc != S3_OK) {
        s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the agent signing failed (%s)",
                     s3_cli_agent_sock);
        return S3_ERROR;
    }

    if (strcmp(alg, jalg) != 0) {
        s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the agent signed %s but the key blob names %s",
                     alg, jalg);
        return S3_ERROR;
    }

    rc = s3_cli_jwt_token_assemble(seg, tlen, sig, siglen, out, cap);

    return rc;
}

/* the main conversation wrapper: the JWT rides the live TLS exporter
 * and feeds the session auth value; the agent kind routes to the
 * agent signer */

static s3_int_t
s3_cli_jwt_build(SSL *ssl)
{
    if (s3_cli_auth == S3_CLI_AUTH_AGENT) {

        if (s3_cli_jwt_build_agent(ssl, s3_cli_user, s3_cli_bearer, sizeof(s3_cli_bearer)) !=
            S3_OK) {
            return S3_ERROR;
        }

        s3_cli_auth_value = s3_cli_bearer;

        return S3_OK;
    }

    if (s3_cli_jwt_build_user(ssl, s3_cli_user, s3_cli_bearer, sizeof(s3_cli_bearer)) != S3_OK) {
        return S3_ERROR;
    }

    s3_cli_auth_value = s3_cli_bearer;

    return S3_OK;
}

/*
 * the OIDC acquire of the --oidc-* mode, the shape of the reference
 * auth/oidc Connect(): the conversation nonce derives from the live
 * TLS session (the base64 of the EXPORTER-SSH3 32-byte exporter, the
 * same bytes the C and the Go servers verify against), the loopback
 * listener takes the provider redirect, the code exchanges under
 * PKCE and the id_token verifies locally before it rides the
 * CONNECT.  --oidc-token feeds the raw id_token instead (the CI and
 * the headless runs); S3_OIDC_NO_BROWSER keeps the tab closed, the
 * url always prints on the stderr.  The bearer lands in the
 * caller's buffer: the main conn points s3_cli_auth_value at its
 * own, every jump hop rides its own (each hop conversation carries
 * its own exporter, the token of one hop never serves another)
 */

static s3_int_t
s3_cli_oidc_acquire(SSL *ssl, char *bearer, size_t cap)
{
    char                    nonce[64], code[S3_SSH3_OIDC_CLI_CODE_MAX];
    char                    token[S3_SSH3_OIDC_CLI_TOKEN_MAX];
    const char             *ca_file, *no_browser;
    s3_ssh3_oidc_provider_t prov;
    s3_ssh3_oidc_flow_t     flow;

    if (bearer == NULL || cap == 0) {
        return S3_ERROR;
    }

    if (s3_cli_oidc_raw != NULL) {

        /* the raw id_token rides as-is (the CI and the negatives) */

        snprintf(bearer, cap, "Bearer %s", s3_cli_oidc_raw);

        return S3_OK;
    }

    if (ssl == NULL) {
        return S3_ERROR;
    }

    if (s3_ssh3_oidc_conversation_nonce(ssl, nonce) != S3_OK) {
        s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "oidc: the conversation nonce failed");
        return S3_ERROR;
    }

    ca_file = getenv("S3_OIDC_CA_FILE");

    if (s3_ssh3_oidc_discover(s3_cli_oidc_issuer, ca_file, &prov) != S3_OK) {
        s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "oidc: the provider discovery failed");
        return S3_ERROR;
    }

    if (s3_ssh3_oidc_flow_init(&flow, prov.authorization_endpoint, s3_cli_oidc_aud, nonce) !=
        S3_OK) {
        s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "oidc: the flow init failed");
        return S3_ERROR;
    }

    /* the harness marker the oidc-e2e redirect driver greps; the
     * stderr keeps the human copy readable */

    fprintf(stderr, "OIDC-AUTHORIZE-URL: %s\n", flow.authorize_url);

    no_browser = getenv("S3_OIDC_NO_BROWSER");

    if (no_browser == NULL) {

#if (S3_WIN32)

        /* the shell association opens the provider tab; the failure
         * is non-fatal: the url prints above, the manual tab works
         * the same */

        {
            HINSTANCE inst =
                ShellExecuteA(NULL, "open", flow.authorize_url, NULL, NULL, SW_SHOWNORMAL);

            if ((uintptr_t)inst <= 32) {
                s3_log_error(S3_LOG_INFO, &s3_cli_log, 0, "oidc: the browser open failed");
            }
        }

#else

        {
            pid_t pid = fork();

            if (pid == 0) {
                execlp("xdg-open", "xdg-open", flow.authorize_url, (char *)NULL);
                _exit(127);
            }

            if (pid < 0) {
                s3_log_error(S3_LOG_INFO, &s3_cli_log, 0, "oidc: the browser spawn failed");
            }
        }

#endif
    }

    if (s3_ssh3_oidc_flow_wait_code(&flow, code, sizeof(code)) != S3_OK) {
        s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "oidc: no redirect code");
        return S3_ERROR;
    }

    if (s3_ssh3_oidc_client_token(s3_cli_oidc_issuer, s3_cli_oidc_aud, ca_file, &flow, code, token,
                                  sizeof(token)) != S3_OK) {
        s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "oidc: the token exchange failed");
        return S3_ERROR;
    }

    snprintf(bearer, cap, "Bearer %s", token);

    return S3_OK;
}

static uintptr_t
s3_cli_h3_field_l(u_char *p, const char *name, const char *value)
{
    s3_str_t n, v;

    n.data = (u_char *)name;
    n.len = strlen(name);
    v.data = (u_char *)value;
    v.len = strlen(value);

    return s3_h3_encode_field_l(p, &n, &v);
}

/*
 * the version string of this build: the base string plus the
 * capability field of the compression (PLAN.md 9, B8) - the runtime
 * form, the capability depends on the compiled-in codecs.  the same
 * value rides the measure pass and the write pass of the request
 * builder
 */

static char s3_cli_version[192];

static const char *
s3_cli_version_string(void)
{
    size_t len = s3_ssh3_version_string((u_char *)s3_cli_version, sizeof(s3_cli_version) - 1);

    if (len == 0) {
        s3_cli_version[0] = '\0';
        return s3_cli_version;
    }

    s3_cli_version[len] = '\0';

    return s3_cli_version;
}

/*
 * the hop defaults: the port asks the 443 default, a spec without a
 * user@ borrows the main login (the ssh2 shape), the CONNECT target
 * rides the default path with the hop login, the known_hosts key
 * mirrors the jump CONNECT target (/ssh3-term)
 */

static void
s3_cli_jump_hop_defaults(s3_cli_jump_hop_t *hop)
{
    char user[sizeof(hop->user)];
    char host[sizeof(hop->host)];

    if (hop->user[0] == '\0') {
        snprintf(hop->user, sizeof(hop->user), "%s", s3_cli_user);
    }

    /* the compose rides the known-size locals: the analyzer cannot
     * size the chain-array members through the inlined hop pointer,
     * the bounded copies close its false truncation positives */

    memcpy(user, hop->user, sizeof(user));
    user[sizeof(user) - 1] = '\0';

    memcpy(host, hop->host, sizeof(host));
    host[sizeof(host) - 1] = '\0';

    if (user[0] != '\0') {
        snprintf(hop->target, sizeof(hop->target), "/ssh3-term?user=%s", user);

    } else {
        snprintf(hop->target, sizeof(hop->target), "%s", "/ssh3-term");
    }

    if (hop->port == 0) {
        hop->port = 443;
    }

    /* the bracket form of the v6 hop host (the canon of the
     * known_hosts key, the tofu_prepare twin) */

    if (strchr(host, ':') != NULL) {
        snprintf(hop->hostkey, sizeof(hop->hostkey), "[%s]:%u%s", host, hop->port, "/ssh3-term");
    } else {
        snprintf(hop->hostkey, sizeof(hop->hostkey), "%s:%u%s", host, hop->port, "/ssh3-term");
    }
}

/*
 * the extended CONNECT request section: a zero prefix plus the
 * literal field lines, it decodes against any peer QPACK state (the
 * harness shape); the :authority carries the real host:port, the
 * :path the ?user= target; the jump conversation reuses the same
 * shape with its own authority, target and auth (the bearer of the
 * jump exporter)
 */

/*
 * the 0-RTT flight of the stage 2: the conf init callback rides the
 * early-data branch of the stream init - the only place where the
 * EARLY window exists (the handshake processing holds it).  the
 * cert pin checks first (the peer certificate exists since the
 * ServerHello), the CONNECT flies without the authorization field
 * (RFC 8470: the auth stays out of the replay window), the server
 * answers 425 and the post-handshake retry carries the credentials.
 * the jump chain rides its own per-hop shaping and stays 1-RTT
 */

static unsigned s3_cli_early_done;

/*
 * the attach verdict of a re-dial (the wave 21): the server answers the
 * token-carrying CONNECT with x-ssh3-session-attached - 1 when the
 * parked session of the token was found, 0 when a fresh session would
 * open; the previous releases and the foreign servers carry no field.
 * A reconnect rides into the SAME session or closes the connection,
 * --reconnect-new-session allows the fresh one.
 */

#define S3_CLI_ATTACH_UNKNOWN 0
#define S3_CLI_ATTACH_YES     1
#define S3_CLI_ATTACH_NO      2

static unsigned s3_cli_attach_state;          /* the answer of the current dial */
static unsigned s3_cli_resp_done;             /* the header section of the answer is over */
static unsigned s3_cli_reconnect_dial;        /* a session of this process was lost */
static unsigned s3_cli_reconnect_new_session; /* --reconnect-new-session */

/* SSH3C_RECONNECT_DIAG: the linux repro of the reconnect (the e2e
 * gate) - the file named by it arms the loss of the live session once */

#if !(S3_WIN32)

static const char *s3_cli_reconnect_diag;
static unsigned    s3_cli_reconnect_diag_read;

#endif

/*
 * the session token of the wave 16: the 16 random bytes hexed, sent
 * on every non-early CONNECT; the reconnect of the same process
 * carries the same token - the server parks the dying session under
 * it and the next dial attaches the old shell instead of the fresh
 * one.  S3_SESSION_TOKEN overrides the generation (the deterministic
 * e2e and the scheduler diagnostics)
 */

static char s3_cli_session_token[33];

static void
s3_cli_session_token_init(void)
{
    u_char rnd[16];
    int    i;

    if (s3_cli_session_token[0] != '\0') {
        return;
    }

    {
        const char *env = getenv("S3_SESSION_TOKEN");

        if (env != NULL && strlen(env) == 32) {

            /* the override is the test and the scheduler shape
             * (P6A-11): the deterministic token is the weaker
             * secret, the operator learns it from the stderr */

            memcpy(s3_cli_session_token, env, 33);

            s3_cli_note("ssh3: S3_SESSION_TOKEN rides the deterministic session token");

            return;
        }
    }

    if (RAND_bytes(rnd, sizeof(rnd)) != 1) {
        return;
    }

    for (i = 0; i < 16; i++) {
        snprintf(s3_cli_session_token + i * 2, 3, "%02x", rnd[i]);
    }
}

static size_t s3_cli_h3_section_ex(u_char *p, const char *authority, const char *target,
                                   const char *auth, const char *session_token);

static s3_int_t
s3_cli_early_init(s3_connection_t *c)
{
    char    authority[320];
    u_char  frame[1024];
    u_char *buf = frame, *heap = NULL, *p;
    size_t  sec_len, alloc, total;
    ssize_t m;

    s3_cli_early_done = 1;

    /*
     * the pin check runs when the peer certificate has arrived (the
     * chain verdict recorded) - the EARLY write keys exist before the
     * ServerHello (the flight is protected by the ticket PSK), a cold
     * loopback pass may reach the early branch before the certificate
     * does; the skipped check is not a hole: the early CONNECT
     * carries no credentials (the RFC 8470 canon) and the
     * post-handshake retry rides behind the host verification of the
     * handshake block (the B17 order)
     */

    if (s3_ssl_chain_seen(SSL_get_app_data(c->ssl->connection)) &&
        SSL_get1_peer_certificate(c->ssl->connection) != NULL &&
        s3_cli_cert_check_conn(c, s3_cli_hostkey) != S3_OK) {
        return S3_ERROR;
    }

    if (s3_h3_get_session(c) == NULL && s3_h3_init_session(c) != S3_OK) {
        fprintf(stderr, "ssh3: the h3 session init failed\n");
        return S3_ERROR;
    }

    memset(&s3_cli_h3parse, 0, sizeof(s3_cli_h3parse));

    s3_cli_ctrl = s3_quic_open_stream(c, 1);

    if (s3_cli_ctrl == NULL) {
        fprintf(stderr, "ssh3: the stream open failed\n");
        return S3_ERROR;
    }

    s3_cli_ctrl->read->handler = s3_cli_ctrl_read;
    s3_cli_ctrl->read->data = s3_cli_ctrl;
    s3_cli_ctrl->read->active = 1;

    snprintf(authority, sizeof(authority), "%s:%u", s3_cli_host, s3_cli_port);

    sec_len = s3_cli_h3_section_ex(NULL, authority, s3_cli_target, NULL, NULL);

    alloc = s3_ssh3_frame_headers_overhead(sec_len) + sec_len;

    /* the rule stays the guard even for the credential-free early
     * flight (the C-45): the oversized section takes the heap frame
     * of the measured size instead of the stack write */

    if (s3_ssh3_frame_headers_fits(sec_len, sizeof(frame)) != S3_OK) {

        heap = malloc(alloc);

        if (heap == NULL) {
            fprintf(stderr, "ssh3: the CONNECT frame alloc failed\n");
            return S3_ERROR;
        }

        buf = heap;
    }

    p = buf;
    p = (u_char *)s3_h3_encode_varlen_int(p, S3_H3_FRAME_HEADERS);
    p = (u_char *)s3_h3_encode_varlen_int(p, sec_len);
    sec_len = s3_cli_h3_section_ex(p, authority, s3_cli_target, NULL, NULL);
    total = (size_t)(p - buf) + sec_len;

    /* the write pass must land the measured form, a divergence
     * refuses before the send */

    if (total != alloc) {
        fprintf(stderr, "ssh3: the CONNECT section size diverged\n");
        free(heap);
        return S3_ERROR;
    }

    m = s3_quic_stream_send(s3_cli_ctrl, buf, total);

    /* the transport copies the consumed bytes into the send buffer,
     * the frame is dead on return (the S3_AGAIN consumed nothing) */

    free(heap);

    if (m != (ssize_t)total && m != (ssize_t)S3_AGAIN) {
        fprintf(stderr, "ssh3: the CONNECT send failed\n");
        return S3_ERROR;
    }

    if (m == (ssize_t)total) {
        s3_cli_req_sent = 1;
    }

    return S3_OK;
}

/*
 * the h3 CONNECT section builder: the authority of the run, the
 * target and the auth value (NULL = no authorization field)
 */

static size_t
s3_cli_h3_section_ex(u_char *p, const char *authority, const char *target, const char *auth,
                     const char *session_token)
{
    u_char *start = p;

    if (p == NULL) {
        size_t n = (size_t)s3_h3_encode_field_section_prefix(NULL, 0, 0, 0);

        n += (size_t)s3_cli_h3_field_l(NULL, ":method", "CONNECT");
        n += (size_t)s3_cli_h3_field_l(NULL, ":protocol", "ssh3");
        n += (size_t)s3_cli_h3_field_l(NULL, ":scheme", "https");
        n += (size_t)s3_cli_h3_field_l(NULL, ":authority", authority);
        n += (size_t)s3_cli_h3_field_l(NULL, ":path", target);
        n += (size_t)s3_cli_h3_field_l(NULL, "user-agent", s3_cli_version_string());

        if (session_token != NULL) {
            n += (size_t)s3_cli_h3_field_l(NULL, "x-ssh3-session-token", session_token);
        }

        if (auth != NULL) {
            n += (size_t)s3_cli_h3_field_l(NULL, "authorization", auth);
        }

        return n;
    }

    p = (u_char *)s3_h3_encode_field_section_prefix(p, 0, 0, 0);
    p = (u_char *)s3_cli_h3_field_l(p, ":method", "CONNECT");
    p = (u_char *)s3_cli_h3_field_l(p, ":protocol", "ssh3");
    p = (u_char *)s3_cli_h3_field_l(p, ":scheme", "https");
    p = (u_char *)s3_cli_h3_field_l(p, ":authority", authority);
    p = (u_char *)s3_cli_h3_field_l(p, ":path", target);
    p = (u_char *)s3_cli_h3_field_l(p, "user-agent", s3_cli_version_string());

    if (session_token != NULL) {
        p = (u_char *)s3_cli_h3_field_l(p, "x-ssh3-session-token", session_token);
    }

    if (auth != NULL) {
        p = (u_char *)s3_cli_h3_field_l(p, "authorization", auth);
    }

    return (size_t)(p - start);
}

static size_t
s3_cli_h3_section(u_char *p)
{
    char authority[320];

    snprintf(authority, sizeof(authority), "%s:%u", s3_cli_host, s3_cli_port);

    return s3_cli_h3_section_ex(p, authority, s3_cli_target, s3_cli_auth_value,
                                s3_cli_session_token[0] != '\0' ? s3_cli_session_token : NULL);
}

/* the jump CONNECT section: the hop authority, the hop target
 * (?user= of the hop login) and the hop auth value */

static size_t
s3_cli_jump_h3_section(s3_cli_jump_hop_t *hop, u_char *p)
{
    char authority[320];

    snprintf(authority, sizeof(authority), "%s:%u", hop->host, hop->port);

    return s3_cli_h3_section_ex(p, authority, hop->target, hop->auth, NULL);
}

/*
 * the ssh_config host pattern of the -F loader: the exact name, the
 * `*` and `?` wildcards, case-insensitive (the bracket classes stay
 * out, the common shapes cover); S3_OK on a match.  The recursion
 * rides the NUL-terminated pattern tail (the caller bound the copy)
 */

static s3_int_t
s3_cli_cfg_pattern_match(const char *pat, const char *host)
{
    size_t i, j = 0;

    for (i = 0; pat[i] != '\0'; i++) {

        char pc = pat[i], hc = host[j];

        if (pc >= 'A' && pc <= 'Z') {
            pc = (char)(pc - 'A' + 'a');
        }

        if (hc >= 'A' && hc <= 'Z') {
            hc = (char)(hc - 'A' + 'a');
        }

        if (pc == '*') {

            size_t k;

            if (pat[i + 1] == '\0') {
                return 1; /* the trailing star spans the rest */
            }

            for (k = j;; k++) {

                if (s3_cli_cfg_pattern_match(pat + i + 1, host + k) == 1) {
                    return 1;
                }

                if (host[k] == '\0') {
                    return 0;
                }
            }
        }

        if (hc == '\0') {
            return 0;
        }

        if (pc != '?' && pc != hc) {
            return 0;
        }

        j++;
    }

    return (host[j] == '\0');
}

/*
 * the -F config loader (the mini ssh_config): the Host blocks pick
 * the keys, the first obtained value wins per key (the ssh2 shape),
 * the command-line sets stay (the CLI wins), the forwards append;
 * the keys: HostName, Port, User, IdentityFile, ForwardAgent,
 * LocalForward, RemoteForward, DynamicForward, ProxyJump, EscapeChar,
 * StrictHostKeyChecking, ControlMaster, ControlPath, ControlPersist;
 * the unknown keys ignore silently.  The host name rides the operand
 * (the HostName substitution lands after the match)
 */

static unsigned
s3_cli_cfg_host_block(const char *patterns, const char *host)
{
    unsigned    matched = 0, negated = 0;
    const char *p = patterns;

    while (*p != '\0') {

        const char *f = p;

        while (*p != '\0' && *p != ',' && *p != ' ' && *p != '\t') {
            p++;
        }

        if (p > f) {

            if (*f == '!') {
                negated |= (s3_cli_cfg_pattern_match(f + 1, host) == 1) ? 1u : 0u;
            } else {
                matched |= (s3_cli_cfg_pattern_match(f, host) == 1) ? 1u : 0u;
            }
        }

        while (*p == ',' || *p == ' ' || *p == '\t') {
            p++;
        }
    }

    return (matched && !negated) ? 1u : 0u;
}

static s3_int_t
s3_cli_cfg_apply(const char *key, const char *val)
{
    if (s3_cli_streq_ci(key, "hostname") == 0) {

        if (strlen(val) >= sizeof(s3_cli_host)) {
            fprintf(stderr, "ssh3: the config HostName is too long\n");
            return S3_ERROR;
        }

        snprintf(s3_cli_host, sizeof(s3_cli_host), "%s", val);

        return S3_OK;
    }

    if (s3_cli_streq_ci(key, "port") == 0) {

        unsigned v = (unsigned)atoi(val);

        if (v == 0 || v > 65535) {
            fprintf(stderr, "ssh3: the config Port wants 1..65535\n");
            return S3_ERROR;
        }

        if (!s3_cli_have_port && !s3_cli_port_operand) {
            s3_cli_port = v;
        }

        return S3_OK;
    }

    if (s3_cli_streq_ci(key, "user") == 0) {

        if (!s3_cli_have_user && strlen(val) < sizeof(s3_cli_user)) {
            snprintf(s3_cli_user, sizeof(s3_cli_user), "%s", val);
            s3_cli_have_user = 1;
        }

        return S3_OK;
    }

    if (s3_cli_streq_ci(key, "identityfile") == 0) {

        if (s3_cli_have_keyfile) {
            return S3_OK; /* the first identity wins */
        }

        if (strlen(val) >= sizeof(s3_cli_keyfile)) {
            fprintf(stderr, "ssh3: the config IdentityFile is too long\n");
            return S3_ERROR;
        }

        /* the ~/ head expands against the home (the ssh2 shape) */

        if (val[0] == '~' && (val[1] == '/' || val[1] == '\0')) {

#if (S3_WIN32)
            const char *home = getenv("USERPROFILE");
#else
            const char *home = getenv("HOME");
#endif

            if (home != NULL) {
                snprintf(s3_cli_keyfile, sizeof(s3_cli_keyfile), "%s%s", home, val + 1);
            } else {
                snprintf(s3_cli_keyfile, sizeof(s3_cli_keyfile), "%s", val + 1);
            }

        } else {
            snprintf(s3_cli_keyfile, sizeof(s3_cli_keyfile), "%s", val);
        }

        s3_cli_auth = S3_CLI_AUTH_PUBKEY;
        s3_cli_have_keyfile = 1;

        return S3_OK;
    }

    if (s3_cli_streq_ci(key, "forwardagent") == 0) {

        if (!s3_cli_have_agent &&
            (s3_cli_streq_ci(val, "yes") == 0 || s3_cli_streq_ci(val, "1") == 0)) {
            s3_cli_agent_mode = 1;
            s3_cli_have_agent = 1;
        }

        return S3_OK;
    }

    if (s3_cli_streq_ci(key, "localforward") == 0) {

        char joined[300];

        if (s3_cli_cfg_fwd_join(joined, sizeof(joined), val) != S3_OK) {
            fprintf(stderr, "ssh3: the config LocalForward is too long\n");
            return S3_ERROR;
        }

        return s3_cli_fwd_parse(joined);
    }

    if (s3_cli_streq_ci(key, "remoteforward") == 0) {

        char joined[600];

        if (s3_cli_cfg_fwd_join(joined, sizeof(joined), val) != S3_OK) {
            fprintf(stderr, "ssh3: the config RemoteForward is too long\n");
            return S3_ERROR;
        }

        return s3_cli_rev_parse_spec(joined);
    }

    if (s3_cli_streq_ci(key, "dynamicforward") == 0) {

        char joined[300];

        if (s3_cli_cfg_fwd_join(joined, sizeof(joined), val) != S3_OK) {
            fprintf(stderr, "ssh3: the config DynamicForward is too long\n");
            return S3_ERROR;
        }

        return s3_cli_socks_parse(joined);
    }

    if (s3_cli_streq_ci(key, "proxyjump") == 0) {

        if (s3_cli_have_jump) {
            return S3_OK;
        }

        if (s3_cli_streq_ci(val, "none") == 0) {
            s3_cli_jump_on = 0;
            s3_cli_jump_n = 0;
            s3_cli_have_jump = 1;
            return S3_OK;
        }

        return s3_cli_jump_parse(val);
    }

    if (s3_cli_streq_ci(key, "escapechar") == 0) {

        if (!s3_cli_have_escape) {
            return s3_cli_escape_parse(val);
        }

        return S3_OK;
    }

    if (s3_cli_streq_ci(key, "stricthostkeychecking") == 0) {

        s3_int_t v;

        if (s3_cli_have_strict) {
            return S3_OK;
        }

        v = s3_cli_shk_parse(val);

        if (v < 0) {
            return S3_OK;
        }

        s3_cli_opt_strict = (unsigned)v;
        s3_cli_have_strict = 1;

        return S3_OK;
    }

    if (s3_cli_streq_ci(key, "verifyhostkeydns") == 0) {

        s3_int_t v;

        if (s3_cli_have_sshfp) {
            return S3_OK;
        }

        v = s3_cli_sshfp_parse(val);

        if (v < 0) {
            return S3_OK;
        }

        s3_cli_opt_sshfp = (unsigned)v;
        s3_cli_have_sshfp = 1;

        return S3_OK;
    }

    if (s3_cli_streq_ci(key, "controlmaster") == 0) {

        if (s3_cli_have_master) {
            return S3_OK;
        }

        if (s3_cli_streq_ci(val, "yes") == 0 || s3_cli_streq_ci(val, "auto") == 0 ||
            strcmp(val, "1") == 0) {

            if (s3_cli_streq_ci(val, "auto") == 0) {
                s3_cli_note("ssh3: ControlMaster=auto is not implemented yet, acting as yes");
            }

            s3_cli_cm_master = 1;
            s3_cli_have_master = 1;
        }

        return S3_OK;
    }

    if (s3_cli_streq_ci(key, "controlpath") == 0) {

        if (s3_cli_cm_path[0] != '\0') {
            return S3_OK;
        }

        if (strlen(val) >= sizeof(s3_cli_cm_path)) {
            fprintf(stderr, "ssh3: the config ControlPath is too long\n");
            return S3_ERROR;
        }

        memcpy(s3_cli_cm_path, val, strlen(val) + 1);
        s3_cli_cm_pipe_name_called = 1;

        return S3_OK;
    }

    if (s3_cli_streq_ci(key, "controlpersist") == 0) {

        if (s3_cli_streq_ci(val, "no") == 0 || strcmp(val, "0") == 0) {
            return S3_OK;
        }

        s3_cli_note("ssh3: control persist is not implemented yet, master dies with the session");

        return S3_OK;
    }

    if (s3_cli_streq_ci(key, "truststore") == 0) {

        s3_trust_policy_t v;

        /* the security knob rides fail-closed (P6A-03): the
         * unparsable value refuses the config the way the CLI form
         * does - the silent default would quietly drop the anchors
         * from the system store on a typo */

        if (s3_trust_policy_parse(val, &v) == 0) {
            s3_cli_trust_policy = v;
            return S3_OK;
        }

        s3_cli_note("ssh3: unparsable TrustStore value, refusing the config");

        return S3_ERROR;
    }

    /* the unknown key ignores silently (the ssh2 tolerance of the
     * newer keywords in the older clients) */

    return S3_OK;
}

/* the ssh2 config forward value ([bind:]port host:port, the two
 * whitespace tokens) joins into the spec shape port:host:port; the
 * single-token form rides as is */

static s3_int_t
s3_cli_cfg_fwd_join(char *out, size_t cap, const char *val)
{
    const char *sp = val;
    size_t      a;

    while (*sp != '\0' && *sp != ' ' && *sp != '\t') {
        sp++;
    }

    if (*sp == '\0') {

        /* the single-token form: the DynamicForward shape or a bare
         * spec (the parser rejects what it cannot ride) */

        if (strlen(val) >= cap) {
            return S3_ERROR;
        }

        memcpy(out, val, strlen(val) + 1);

        return S3_OK;
    }

    a = (size_t)(sp - val);

    while (*sp == ' ' || *sp == '\t') {
        sp++;
    }

    if (*sp == '\0' || a + 1 + strlen(sp) >= cap) {
        return S3_ERROR;
    }

    memcpy(out, val, a);
    out[a] = ':';
    memcpy(out + a + 1, sp, strlen(sp) + 1);

    return S3_OK;
}

static s3_int_t
s3_cli_cfg_load(const char *host)
{
    FILE    *f;
    char     line[2048];
    unsigned active = 0;

    f = fopen(s3_cli_cfg_path, "r");

    if (f == NULL) {

        /* the explicit -F wants the file (the ssh2 refusal), the
         * default path may not exist at all */

        if (s3_cli_cfg_explicit) {
            fprintf(stderr, "ssh3: cannot open the config %s\n", s3_cli_cfg_path);
            return S3_ERROR;
        }

        return S3_OK;
    }

    while (fgets(line, sizeof(line), f) != NULL) {

        char *p = line, *key, *val, *end;

        /* the trailing newline and the comment strip */

        end = line + strlen(line);

        while (end > line && (end[-1] == '\n' || end[-1] == '\r')) {
            *--end = '\0';
        }

        while (*p == ' ' || *p == '\t') {
            p++;
        }

        if (*p == '#' || *p == '\0' || *p == ';') {
            continue;
        }

        /* the inline comment (the space-hash) strips */

        {

            char *h = strchr(p, '#');

            if (h != NULL && h != p && (h[-1] == ' ' || h[-1] == '\t')) {
                *h = '\0';
            }
        }

        key = p;

        while (*p != '\0' && *p != ' ' && *p != '\t' && *p != '=') {
            p++;
        }

        if (*p == '=') {

            /* the Key=Value form (the ssh2 accepts both) */

            *p = '\0';
            p++;

            if (*p == ' ') {
                p++;
            }

        } else if (*p != '\0') {

            *p = '\0';
            p++;

            while (*p == ' ' || *p == '\t') {
                p++;
            }

        } else {
            continue; /* the key without a value */
        }

        val = p;

        while (*p == ' ' || *p == '\t') {
            p++;
        }

        val = p;

        end = val + strlen(val);

        while (end > val && (end[-1] == ' ' || end[-1] == '\t')) {
            *--end = '\0';
        }

        if (*val == '"') {

            char *q = strchr(val + 1, '"');

            if (q != NULL) {
                *q = '\0';
                val++;
            }
        }

        /* the end-of-line backslash continuation stays out (the
         * common single-line configs cover) */

        if (s3_cli_streq_ci(key, "host") == 0) {
            active = s3_cli_cfg_host_block(val, host);
            continue;
        }

        if (!active) {
            continue;
        }

        if (s3_cli_cfg_apply(key, val) != S3_OK) {
            fclose(f);
            return S3_ERROR;
        }
    }

    fclose(f);

    return S3_OK;
}

static const char s3_cli_opt_keys[] =
    "insecure, strict-host-key-checking, verifyhostkeydns, forwardagent, port, user, identityfile,"
    " localforward, remoteforward, dynamicforward, proxyjump, escapechar, controlmaster,"
    " controlpath, controlpersist, connecttimeout, truststore";

/* the ASCII case-insensitive compare of the -o texts (the fork
 * accepts any case of the key and the value) */

static int
s3_cli_streq_ci(const char *a, const char *b)
{
    while (*a != '\0' && *b != '\0') {

        char ca = *a, cb = *b;

        if (ca >= 'A' && ca <= 'Z') {
            ca = (char)(ca - 'A' + 'a');
        }

        if (cb >= 'A' && cb <= 'Z') {
            cb = (char)(cb - 'A' + 'a');
        }

        if (ca != cb) {
            return 1;
        }

        a++;
        b++;
    }

    return (*a != *b);
}

/*
 * the -o key fold: the ASCII case and the '-'/'_' separators ride
 * out (the ssh2 camel canon StrictHostKeyChecking, the hyphen form
 * and the shell underscore land on one key); the shape of the
 * return rides s3_cli_streq_ci: 0 equal, 1 differ
 */

static int
s3_cli_opt_key_eq(const char *a, const char *b)
{
    for (;;) {

        int ca, cb;

        while (*a == '-' || *a == '_') {
            a++;
        }

        while (*b == '-' || *b == '_') {
            b++;
        }

        if (*a == '\0' || *b == '\0') {
            break;
        }

        ca = *(const unsigned char *)a;
        cb = *(const unsigned char *)b;

        if (ca >= 'A' && ca <= 'Z') {
            ca += 'a' - 'A';
        }

        if (cb >= 'A' && cb <= 'Z') {
            cb += 'a' - 'A';
        }

        if (ca != cb) {
            return 1;
        }

        a++;
        b++;
    }

    return !(*a == '\0' && *b == '\0');
}

/*
 * the pending note of the parse: the deprecated warnings queue here
 * (a fixed budget, the overflow drops), the end of the parse flushes
 * them to the stderr unless -q silenced the run
 */

static void
s3_cli_note(const char *fmt, ...)
{
    va_list ap;
    char    buf[512];

    if (s3_cli_notes_n >= S3_CLI_NOTES_MAX) {
        return;
    }

    va_start(ap, fmt);
    (void)vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);

    if (s3_cli_pool == NULL) {
        s3_cli_pool = s3_create_pool(S3_DEFAULT_POOL_SIZE, &s3_cli_log);
    }

    s3_cli_notes[s3_cli_notes_n++] = s3_palloc(s3_cli_pool, strlen(buf) + 1);

    if (s3_cli_notes[s3_cli_notes_n - 1] != NULL) {
        strcpy(s3_cli_notes[s3_cli_notes_n - 1], buf);
    } else {
        s3_cli_notes_n--; /* the pool is out: the note drops silently */
    }
}

static void
s3_cli_notes_flush(void)
{
    unsigned i;

    for (i = 0; i < s3_cli_notes_n; i++) {
        fprintf(stderr, "%s\n", s3_cli_notes[i]);
        s3_cli_notes[i] = NULL;
    }

    s3_cli_notes_n = 0;
}

/* the trailing words join into one command text (the ssh shape), the
 * malloc rides the caller free (the exec text and the slave command
 * both live one process run) */

static char *
s3_cli_join_words(char **argv, size_t first, size_t argc)
{
    size_t i, cmdlen = 1;
    char  *cmd;

    for (i = first; i < argc; i++) {
        cmdlen += strlen(argv[i]) + 1;
    }

    if (s3_cli_pool == NULL) {
        s3_cli_pool = s3_create_pool(S3_DEFAULT_POOL_SIZE, &s3_cli_log);
    }

    cmd = s3_palloc(s3_cli_pool, cmdlen);

    if (cmd == NULL) {
        return NULL;
    }

    cmd[0] = '\0';

    for (i = first; i < argc; i++) {

        if (i > first) {
            strncat(cmd, " ", cmdlen - strlen(cmd) - 1);
        }

        strncat(cmd, argv[i], cmdlen - strlen(cmd) - 1);
    }

    return cmd;
}

/*
 * the transfer specifier put|get:local:remote (the -J legacy shape,
 * the --sftp and the -s sftp word share it): a colon right behind the
 * drive letter rides the path, the next one ends the local side (the
 * remote is the unix path of the server)
 */

static s3_int_t
s3_cli_sftp_spec_parse(const char *rest)
{
    const char *sep;
    size_t      len;

    if (strncmp(rest, "put:", 4) == 0) {
        s3_cli_sftp_mode = S3_CLI_SFTP_PUT;
        rest += 4;

    } else if (strncmp(rest, "get:", 4) == 0) {
        s3_cli_sftp_mode = S3_CLI_SFTP_GET;
        rest += 4;

    } else {
        fprintf(stderr, "ssh3: the transfer spec wants put|get:local:remote\n");
        return S3_ERROR;
    }

    sep = strchr(rest, ':');

    if (sep == rest + 1 &&
        ((rest[0] >= 'A' && rest[0] <= 'Z') || (rest[0] >= 'a' && rest[0] <= 'z'))) {
        sep = strchr(sep + 1, ':');
    }

    if (sep == NULL || sep == rest || sep[1] == '\0') {
        fprintf(stderr, "ssh3: the transfer spec wants put|get:local:remote\n");
        return S3_ERROR;
    }

    len = (size_t)(sep - rest);
    if (s3_cli_pool == NULL) {
        s3_cli_pool = s3_create_pool(S3_DEFAULT_POOL_SIZE, &s3_cli_log);
    }

    s3_cli_sftp_local = s3_palloc(s3_cli_pool, len + 1);

    if (s3_cli_sftp_local == NULL) {
        fprintf(stderr, "ssh3: out of memory\n");
        return S3_ERROR;
    }

    memcpy(s3_cli_sftp_local, rest, len);
    s3_cli_sftp_local[len] = '\0';

    len = strlen(sep + 1);
    s3_cli_sftp_remote = s3_palloc(s3_cli_pool, len + 1);

    if (s3_cli_sftp_remote == NULL) {
        fprintf(stderr, "ssh3: out of memory\n");
        return S3_ERROR;
    }

    memcpy(s3_cli_sftp_remote, sep + 1, len + 1);

    return S3_OK;
}

/*
 * the Basic auth spec user:pass: the header builds in s3_cli_basic,
 * the username before the colon feeds the ?user= target (the
 * --password canon, the -U spelling rides it deprecated)
 */

static s3_int_t
s3_cli_basic_parse(const char *userpass)
{
    const char *sep = strchr(userpass, ':');
    size_t      ulen = strlen(userpass);

    if (sep == NULL || ulen > 300) {
        fprintf(stderr, "ssh3: --password wants user:pass\n");
        return S3_ERROR;
    }

    memcpy(s3_cli_basic, "Basic ", sizeof("Basic ") - 1);
    s3_cli_b64std((const u_char *)userpass, ulen, s3_cli_basic + sizeof("Basic ") - 1);

    if ((size_t)(sep - userpass) >= sizeof(s3_cli_user)) {
        fprintf(stderr, "ssh3: the user name is too long\n");
        return S3_ERROR;
    }

    memcpy(s3_cli_user, userpass, (size_t)(sep - userpass));
    s3_cli_user[sep - userpass] = '\0';

    s3_cli_auth = S3_CLI_AUTH_BASIC;
    s3_cli_auth_value = s3_cli_basic;

    return S3_OK;
}

/*
 * the positional transfer spec (the scp canon): the remote operand
 * rides the leading colon (the session host implied), the direction
 * derives from which side carries it; the put|get: forms stay the
 * explicit aliases
 */

static s3_int_t
s3_cli_sftp_positional_parse(const char *src, const char *dst)
{
    unsigned    src_remote = (src[0] == ':');
    unsigned    dst_remote = (dst[0] == ':');
    const char *local, *remote;

    if (src_remote == dst_remote) {
        fprintf(stderr, "ssh3: --sftp wants exactly one remote operand with the leading colon "
                        "(--sftp ./file :/remote/path or --sftp :/remote/path ./file)\n");
        return S3_ERROR;
    }

    if (dst_remote) {
        s3_cli_sftp_mode = S3_CLI_SFTP_PUT;
        local = src;
        remote = dst + 1;

    } else {
        s3_cli_sftp_mode = S3_CLI_SFTP_GET;
        local = dst;
        remote = src + 1;
    }

    if (*local == '\0' || *remote == '\0') {
        fprintf(stderr, "ssh3: --sftp wants both paths non-empty\n");
        return S3_ERROR;
    }

    if (s3_cli_pool == NULL) {
        s3_cli_pool = s3_create_pool(S3_DEFAULT_POOL_SIZE, &s3_cli_log);
    }

    s3_cli_sftp_local = s3_palloc(s3_cli_pool, strlen(local) + 1);

    if (s3_cli_sftp_local == NULL) {
        fprintf(stderr, "ssh3: out of memory\n");
        return S3_ERROR;
    }

    strcpy(s3_cli_sftp_local, local);

    s3_cli_sftp_remote = s3_palloc(s3_cli_pool, strlen(remote) + 1);

    if (s3_cli_sftp_remote == NULL) {
        fprintf(stderr, "ssh3: out of memory\n");
        return S3_ERROR;
    }

    strcpy(s3_cli_sftp_remote, remote);

    return S3_OK;
}

/*
 * the jump spec (the ssh2 ProxyJump shape): the comma chain of
 * [user@]host[:port] segments, every segment rides its own hop, the
 * port defaults to 443 at the resolve.  A fresh parse rebuilds the
 * chain (the last -J / ProxyJump wins, the ssh_config shape)
 */

static s3_int_t
s3_cli_jump_hop_parse_one(s3_cli_jump_hop_t *hop, const char *spec)
{
    const char *s = spec, *at, *colon;
    size_t      len;

    at = strchr(s, '@');

    if (at != NULL) {

        if ((size_t)(at - s) >= sizeof(hop->user)) {
            fprintf(stderr, "ssh3: the jump user name is too long\n");
            return S3_ERROR;
        }

        memcpy(hop->user, s, (size_t)(at - s));
        hop->user[at - s] = '\0';
        s = at + 1;
    }

    /* the bracketed ipv6 hop ([::1] or [::1]:port, the ssh2 Host
     * entry shape): the literal colons stay inside the fences, the
     * port splits behind the closing one; the bare form keeps the
     * host:port split */

    if (*s == '[') {

        const char *end = strchr(s + 1, ']');

        if (end == NULL) {
            fprintf(stderr, "ssh3: bad jump host in %s (the unclosed bracket)\n", spec);
            return S3_ERROR;
        }

        len = (size_t)(end - s - 1);
        s++;

        if (end[1] == ':') {

            hop->port = (unsigned)atoi(end + 2);

            if (hop->port == 0 || hop->port > 65535) {
                fprintf(stderr, "ssh3: bad jump port in %s\n", spec);
                return S3_ERROR;
            }
        }

    } else if ((colon = strchr(s, ':')) != NULL) {

        hop->port = (unsigned)atoi(colon + 1);

        if (hop->port == 0 || hop->port > 65535) {
            fprintf(stderr, "ssh3: bad jump port in %s\n", spec);
            return S3_ERROR;
        }

        len = (size_t)(colon - s);

    } else {
        len = strlen(s);
    }

    if (len == 0 || len >= sizeof(hop->host)) {
        fprintf(stderr, "ssh3: bad jump host in %s\n", spec);
        return S3_ERROR;
    }

    memcpy(hop->host, s, len);
    hop->host[len] = '\0';

    return S3_OK;
}

static s3_int_t
s3_cli_jump_parse(const char *spec)
{
    const char *s = spec;

    /* the transfer spec of the legacy -J never lands here (the
     * caller forked it off), the chain rebuilds from scratch (the
     * last spec wins) */

    s3_cli_jump_n = 0;

    for (;;) {

        const char        *comma = strchr(s, ',');
        size_t             len = comma != NULL ? (size_t)(comma - s) : strlen(s);
        char               seg[512];
        s3_cli_jump_hop_t *hop;

        if (s3_cli_jump_n >= S3_CLI_JUMP_MAX_HOPS) {
            fprintf(stderr, "ssh3: the jump chain rides at most %u hops\n", S3_CLI_JUMP_MAX_HOPS);
            return S3_ERROR;
        }

        if (len == 0 || len >= sizeof(seg)) {
            fprintf(stderr, "ssh3: bad jump host in %s\n", spec);
            return S3_ERROR;
        }

        memcpy(seg, s, len);
        seg[len] = '\0';

        hop = &s3_cli_jump_hops[s3_cli_jump_n++];
        s3_memzero(hop, sizeof(*hop));

        if (s3_cli_jump_hop_parse_one(hop, seg) != S3_OK) {
            s3_cli_jump_n = 0;
            return S3_ERROR;
        }

        if (comma == NULL) {
            break;
        }

        s = comma + 1;
    }

    s3_cli_jump_on = 1;
    s3_cli_have_jump = 1;

    return S3_OK;
}

/*
 * the escape character spec (the ssh2 -e shape): one character, the
 * ^x form is the control code, "none" disables the processor
 */

static s3_int_t
s3_cli_escape_parse(const char *arg)
{
    s3_cli_have_escape = 1;

    if (strcmp(arg, "none") == 0) {
        s3_cli_escape_ch = -1;
        return S3_OK;
    }

    if (strlen(arg) == 2 && arg[0] == '^') {

        if (arg[1] == '?') {
            s3_cli_escape_ch = 127;
            return S3_OK;
        }

        s3_cli_escape_ch = arg[1] & 0x1f;
        return S3_OK;
    }

    if (strlen(arg) != 1 || (u_char)arg[0] < 32 || (u_char)arg[0] > 126) {
        fprintf(stderr, "ssh3: -e wants one character, ^x or none\n");
        return S3_ERROR;
    }

    s3_cli_escape_ch = (u_char)arg[0];

    return S3_OK;
}

/* the escape processor lives in the interactive console shell only:
 * no exec, no pipe, no sftp, no master, a live escape char */

static unsigned
s3_cli_escape_live(void)
{
    return (s3_cli_escape_ch >= 0 && s3_cli_console && s3_cli_tty && s3_cli_cmd == NULL);
}

/* the operand host text: the bracketed ipv6 strips (the dial and the
 * known_hosts key both ride the bare form) */

static void
s3_cli_operand_host(const char *src, size_t len)
{
    if (len >= 2 && src[0] == '[' && src[len - 1] == ']') {
        memcpy(s3_cli_host, src + 1, len - 2);
        s3_cli_host[len - 2] = '\0';
        return;
    }

    memcpy(s3_cli_host, src, len);
    s3_cli_host[len] = '\0';
}

/* the escape processor state: the escape char is live at the start
 * of a line only, a hit waits for the command byte */

static unsigned s3_cli_esc_hit;
static unsigned s3_cli_esc_line_start = 1;

/* the local listeners of the forwards, the ~# listing */

static void
s3_cli_escape_list_forwards(void)
{
    unsigned i;

    for (i = 0; i < s3_cli_fwd_count; i++) {
        fprintf(stderr, "the forward %u: %s\n", (unsigned)i, s3_cli_fwd_specs[i].text);
    }

    for (i = 0; i < s3_cli_rspec_count; i++) {
        fprintf(stderr, "the reverse forward %u: %s -> %s\n", (unsigned)i,
                s3_cli_rspec[i].bind_host[0] ? s3_cli_rspec[i].bind_host : "*",
                s3_cli_rtarget_text[i]);
    }
}

/* the ~^Z suspend (the unix leg): the cooked terminal back, the
 * SIGTSTP to the process group, the raw mode on the return */

static void
s3_cli_escape_suspend(void)
{
#if !(S3_WIN32)

    if (s3_cli_raw) {
        (void)s3_ssh3_session_cli_tty_restore(0, &s3_cli_saved_termios);
        s3_cli_raw = 0;
    }

    (void)kill(0, SIGTSTP);

    /* the shell continued us: the raw mode of the session lifetime
     * rides again */

    if (s3_ssh3_session_cli_tty_raw(0, &s3_cli_saved_termios) == S3_OK) {
        s3_cli_raw = 1;
    }

#else
    fprintf(stderr, "ssh3: the suspend escape is unsupported on this platform\n");
#endif
}

/* the ~. drop: the graceful close of the session, the ssh exit code
 * 255 (the transport shape of the reference) */

static void
s3_cli_escape_drop(void)
{
    s3_cli_verdict = 1;
    s3_cli_exit_code = S3_CLI_EXIT_ERROR;
}

/*
 * the escape processor of the interactive console session: the bytes
 * filter into dst (the passed-through ones), the commands ride the
 * stderr and the session verdict; the caller gates the console+pty
 * shell shape and a live escape char
 */

static size_t
s3_cli_escape_feed(const u_char *src, size_t n, u_char *dst)
{
    size_t i, o = 0;

    for (i = 0; i < n; i++) {

        u_char b = src[i];

        if (s3_cli_esc_hit) {

            s3_cli_esc_hit = 0;

            if (b == (u_char)'.') {
                s3_cli_escape_drop();
                s3_cli_esc_line_start = 0;
                continue;
            }

            if (b == (u_char)s3_cli_escape_ch) {

                /* the doubled escape rides as the literal byte */

                s3_cli_esc_line_start = 0;
                dst[o++] = b;
                continue;
            }

            if (b == 0x1a) { /* ^Z */
                s3_cli_escape_suspend();
                s3_cli_esc_line_start = 0;
                continue;
            }

            if (b == '#') {
                s3_cli_escape_list_forwards();
                s3_cli_esc_line_start = 0;
                continue;
            }

            if (b == 'V') {
                fprintf(stderr, "ssh3 version %s\n", S3_SSH3_VERSION_STRING);
                s3_cli_esc_line_start = 0;
                continue;
            }

            /* the unknown and the ? both take the short help, the
             * bytes stay swallowed (the session keeps the line) */

            fprintf(stderr,
                    "ssh3 escape commands: %c. drop the session, %c%c suspend (unix),"
                    " %c# list the forwards, %cV version, %c? help, %c%c the literal"
                    " escape\n",
                    s3_cli_escape_ch, s3_cli_escape_ch, '^', s3_cli_escape_ch, s3_cli_escape_ch,
                    s3_cli_escape_ch, s3_cli_escape_ch, s3_cli_escape_ch);

            s3_cli_esc_line_start = 0;
            continue;
        }

        if (s3_cli_esc_line_start && b == (u_char)s3_cli_escape_ch) {
            s3_cli_esc_hit = 1;
            continue;
        }

        s3_cli_esc_line_start = (b == LF || b == CR);
        dst[o++] = b;
    }

    return o;
}

/*
 * the OpenSSH value set of strict-host-key-checking (the fork form,
 * case-insensitive: ask, yes|true|on, no|false|off, accept-new);
 * -1 rides the caller's refusal
 */

static s3_int_t
s3_cli_shk_parse(const char *val)
{
    if (s3_cli_streq_ci(val, "ask") == 0) {
        return S3_CLI_SHK_ASK;
    }

    if (s3_cli_streq_ci(val, "yes") == 0 || s3_cli_streq_ci(val, "true") == 0 ||
        s3_cli_streq_ci(val, "on") == 0) {
        return S3_CLI_SHK_YES;
    }

    if (s3_cli_streq_ci(val, "no") == 0 || s3_cli_streq_ci(val, "false") == 0 ||
        s3_cli_streq_ci(val, "off") == 0) {
        return S3_CLI_SHK_NO;
    }

    if (s3_cli_streq_ci(val, "accept-new") == 0) {
        return S3_CLI_SHK_ACCEPT_NEW;
    }

    return -1;
}

/* the VerifyHostKeyDNS value set (the OpenSSH keywords): no (the
 * default), ask, yes; -1 rides the caller's refusal */

static s3_int_t
s3_cli_sshfp_parse(const char *val)
{
    if (val[0] == '\0' || s3_cli_streq_ci(val, "no") == 0 || s3_cli_streq_ci(val, "false") == 0 ||
        s3_cli_streq_ci(val, "off") == 0 || strcmp(val, "0") == 0) {
        return S3_CLI_SSHFP_NO;
    }

    if (s3_cli_streq_ci(val, "ask") == 0) {
        return S3_CLI_SSHFP_ASK;
    }

    if (s3_cli_streq_ci(val, "yes") == 0 || s3_cli_streq_ci(val, "true") == 0 ||
        s3_cli_streq_ci(val, "on") == 0 || strcmp(val, "1") == 0) {
        return S3_CLI_SSHFP_YES;
    }

    return -1;
}

static s3_int_t
s3_cli_opt_parse(const char *arg)
{
    char        key[64], val[1024];
    const char *eq;
    size_t      n;

    /* the bare boolean key (the -insecure and
     * -strict-host-key-checking flag shape of the fork) rides the
     * affirmative value; anything else wants Key=Value */

    if (arg != NULL && strchr(arg, '=') == NULL) {

        if (s3_cli_opt_key_eq(arg, "insecure") == 0) {
            s3_cli_opt_insecure = 1;
            return S3_OK;
        }

        if (s3_cli_opt_key_eq(arg, "strict-host-key-checking") == 0) {
            s3_cli_opt_strict = S3_CLI_SHK_YES;
            s3_cli_have_strict = 1;
            return S3_OK;
        }

        fprintf(stderr, "ssh3: -o wants Key=Value (the supported keys: %s)\n", s3_cli_opt_keys);
        return S3_ERROR;
    }

    if (arg == NULL || (eq = strchr(arg, '=')) == NULL) {
        fprintf(stderr, "ssh3: -o wants Key=Value (the supported keys: %s)\n", s3_cli_opt_keys);
        return S3_ERROR;
    }

    /* the key: bounded, lowercased in place (the fork accepts any
     * case); the value stays raw (the paths of the identity and the
     * control socket are case sensitive), the booleans compare
     * case-insensitively */

    n = (size_t)(eq - arg);

    if (n >= sizeof(key)) {
        fprintf(stderr, "ssh3: the -o key is too long (the supported keys: %s)\n", s3_cli_opt_keys);
        return S3_ERROR;
    }

    memcpy(key, arg, n);
    key[n] = '\0';

    {
        char *c;

        for (c = key; *c != '\0'; c++) {

            if (*c >= 'A' && *c <= 'Z') {
                *c = (char)(*c - 'A' + 'a');
            }
        }
    }

    n = strlen(eq + 1);

    if (n >= sizeof(val)) {
        fprintf(stderr, "ssh3: the -o value of %s is too long\n", key);
        return S3_ERROR;
    }

    memcpy(val, eq + 1, n + 1);

    if (s3_cli_opt_key_eq(key, "insecure") == 0) {

        if (s3_cli_streq_ci(val, "yes") == 0 || s3_cli_streq_ci(val, "true") == 0 ||
            strcmp(val, "1") == 0) {
            s3_cli_opt_insecure = 1;

        } else if (s3_cli_streq_ci(val, "no") == 0 || s3_cli_streq_ci(val, "false") == 0 ||
                   strcmp(val, "0") == 0) {
            s3_cli_opt_insecure = 0;

        } else {
            fprintf(stderr, "ssh3: -o insecure wants yes|no|true|false|1|0\n");
            return S3_ERROR;
        }

        return S3_OK;
    }

    if (s3_cli_opt_key_eq(key, "strict-host-key-checking") == 0) {

        s3_int_t v = s3_cli_shk_parse(val);

        if (v < 0) {
            fprintf(stderr, "ssh3: -o strict-host-key-checking wants ask|yes|no|accept-new\n");
            return S3_ERROR;
        }

        s3_cli_opt_strict = (unsigned)v;
        s3_cli_have_strict = 1;

        return S3_OK;
    }

    if (s3_cli_opt_key_eq(key, "verifyhostkeydns") == 0) {

        s3_int_t v = s3_cli_sshfp_parse(val);

        if (v < 0) {
            fprintf(stderr, "ssh3: -o VerifyHostKeyDNS wants yes|ask|no\n");
            return S3_ERROR;
        }

        s3_cli_opt_sshfp = (unsigned)v;
        s3_cli_have_sshfp = 1;

        return S3_OK;
    }

    if (s3_cli_opt_key_eq(key, "truststore") == 0) {

        s3_trust_policy_t v;

        if (s3_trust_policy_parse(val, &v) != 0) {
            fprintf(stderr, "ssh3: -o TrustStore= wants own|system\n");
            return S3_ERROR;
        }

        s3_cli_trust_policy = v;

        return S3_OK;
    }

    if (s3_cli_opt_key_eq(key, "connecttimeout") == 0) {

        /* the ssh(1) canon: the seconds, 0 = the deadline not armed */

        long v = atol(val);

        if (v < 0 || v > 86400) {
            fprintf(stderr, "ssh3: -o ConnectTimeout wants 0..86400 seconds\n");
            return S3_ERROR;
        }

        s3_cli_connect_timeout = v * 1000;

        return S3_OK;
    }

    /* the ssh2 canon keys (the P8 wave): each maps onto the twin
     * short flag, the CLI-wins tracking rides along */

    if (s3_cli_opt_key_eq(key, "port") == 0) {

        unsigned v = (unsigned)atoi(val);

        if (v == 0 || v > 65535) {
            fprintf(stderr, "ssh3: -o Port= wants a port 1..65535\n");
            return S3_ERROR;
        }

        s3_cli_port = v;
        s3_cli_have_port = 1;

        return S3_OK;
    }

    if (s3_cli_opt_key_eq(key, "user") == 0) {

        if (strlen(val) >= sizeof(s3_cli_user)) {
            fprintf(stderr, "ssh3: -o User= is too long\n");
            return S3_ERROR;
        }

        memcpy(s3_cli_user, val, strlen(val) + 1);
        s3_cli_have_user = 1;

        return S3_OK;
    }

    if (s3_cli_opt_key_eq(key, "identityfile") == 0) {

        /* the ssh2 repeatable list carries one identity here, the
         * first wins and the rest note */

        if (s3_cli_have_keyfile) {
            s3_cli_note("ssh3: the additional IdentityFile rides ignored (one identity: %s)", val);
            return S3_OK;
        }

        if (strlen(val) >= sizeof(s3_cli_keyfile)) {
            fprintf(stderr, "ssh3: -o IdentityFile= is too long\n");
            return S3_ERROR;
        }

        snprintf(s3_cli_keyfile, sizeof(s3_cli_keyfile), "%s", val);
        s3_cli_auth = S3_CLI_AUTH_PUBKEY;
        s3_cli_have_keyfile = 1;

        return S3_OK;
    }

    if (s3_cli_opt_key_eq(key, "forwardagent") == 0) {

        if (s3_cli_streq_ci(val, "yes") == 0 || strcmp(val, "1") == 0) {
            s3_cli_agent_mode = 1;

        } else if (s3_cli_streq_ci(val, "no") == 0 || strcmp(val, "0") == 0) {
            s3_cli_agent_mode = 0;

        } else {
            fprintf(stderr, "ssh3: -o ForwardAgent= wants yes|no\n");
            return S3_ERROR;
        }

        s3_cli_have_agent = 1;

        return S3_OK;
    }

    if (s3_cli_opt_key_eq(key, "localforward") == 0) {
        return s3_cli_fwd_parse(val);
    }

    if (s3_cli_opt_key_eq(key, "remoteforward") == 0) {
        return s3_cli_rev_parse_spec(val);
    }

    if (s3_cli_opt_key_eq(key, "dynamicforward") == 0) {
        return s3_cli_socks_parse(val);
    }

    if (s3_cli_opt_key_eq(key, "proxyjump") == 0) {

        if (s3_cli_streq_ci(val, "none") == 0) {
            s3_cli_jump_on = 0;
            s3_cli_jump_n = 0;
            s3_cli_have_jump = 1;
            return S3_OK;
        }

        return s3_cli_jump_parse(val);
    }

    if (s3_cli_opt_key_eq(key, "escapechar") == 0) {
        return s3_cli_escape_parse(val);
    }

    if (s3_cli_opt_key_eq(key, "controlmaster") == 0) {

        if (s3_cli_streq_ci(val, "yes") == 0 || strcmp(val, "1") == 0) {
            s3_cli_cm_master = 1;

        } else if (s3_cli_streq_ci(val, "auto") == 0) {

            /* the auto dial-probe mode lives in the interop harness
             * only, the product client rides the master branch with
             * the documented note */

            s3_cli_cm_master = 1;
            s3_cli_note("ssh3: ControlMaster=auto is not implemented yet, acting as yes");

        } else if (s3_cli_streq_ci(val, "no") == 0 || strcmp(val, "0") == 0) {
            s3_cli_cm_master = 0;

        } else {
            fprintf(stderr, "ssh3: -o ControlMaster= wants yes|no|auto\n");
            return S3_ERROR;
        }

        s3_cli_have_master = 1;

        return S3_OK;
    }

    if (s3_cli_opt_key_eq(key, "controlpath") == 0) {

        if (strlen(val) >= sizeof(s3_cli_cm_path)) {
            fprintf(stderr, "ssh3: -o ControlPath= is too long\n");
            return S3_ERROR;
        }

        memcpy(s3_cli_cm_path, val, strlen(val) + 1);
        s3_cli_cm_pipe_name_called = 1;

        return S3_OK;
    }

    if (s3_cli_opt_key_eq(key, "controlpersist") == 0) {

        if (s3_cli_streq_ci(val, "no") == 0 || strcmp(val, "0") == 0) {

            /* the default shape: the master dies with the client */

            return S3_OK;
        }

        /* yes or the seconds form: the detached master of the
         * harness lives there only, the documented lacuna notes */

        s3_cli_note("ssh3: control persist is not implemented yet, master dies with the session");

        return S3_OK;
    }

    fprintf(stderr, "ssh3: the -o key \"%s\" is not supported (the supported keys: %s)\n", key,
            s3_cli_opt_keys);

    return S3_ERROR;
}

/*
 * the host verification of the DER (the canon 2.1-2.5 machine, the
 * s3_hostkey_decide output enforced here): S3_OK when the
 * certificate rides (a pin match, a CA-anchored chain with SAN, an
 * accepted first use or a legitimate renewal), S3_DECLINED when the
 * host is unverifiable or the user declined (or the session is not a
 * console), S3_ERROR on a changed certificate (the MITM shape); the
 * line format is the Go client one; the -o insecure skips the whole
 * question, the -o strict-host-key-checking picks the policy (ask
 * prompts, yes refuses, no warns and accepts, accept-new auto-pins
 * the unknown first use), the -o VerifyHostKeyDNS rides the SSHFP
 * records of the zone
 */

/* the -f gate helper: the target is pinned already (the pin text of
 * the host rides the known_hosts file, the first token matches the
 * parse the cert check runs) - the unix leg only, the win gate
 * passes everything */

#if !(S3_WIN32)
static unsigned
s3_cli_bg_host_pinned(void)
{
    char     line[17408], kh_path[1024];
    FILE    *f;
    unsigned pinned = 0;

    if (s3_cli_kh_path(kh_path, sizeof(kh_path)) != S3_OK) {
        return 0;
    }

    f = fopen(kh_path, "r");

    if (f == NULL) {
        return 0;
    }

    while (fgets(line, sizeof(line), f) != NULL) {

        char *sp, *nl;

        nl = strchr(line, '\n');

        if (nl != NULL) {
            *nl = '\0';
        }

        sp = strchr(line, ' ');

        if (sp == NULL) {
            continue;
        }

        *sp = '\0';

        if (strcmp(line, s3_cli_hostkey) == 0) {
            pinned = 1;
            break;
        }
    }

    fclose(f);

    return pinned;
}
#endif

/*
 * the -f gate (the ssh2 canon, the эталон cmd/background.go): every
 * refusal rides the parent before the dial - the backgrounded child
 * cannot prompt and would die silently.  The interactive set of this
 * client: the OIDC browser flow, the TOFU ask on an unpinned host
 * and the control master (the эталон form); the Basic credentials
 * embed in the run and the passphrase-protected keys refuse at load,
 * so no password gate rides here
 */

static s3_int_t
s3_cli_fork_bg_validate(void)
{
    if (!s3_cli_fork_bg) {
        return S3_OK;
    }

#if (S3_WIN32)

    /* the win leg has no session detach (the эталон stance): the run
     * stays foreground, the gate passes everything */

    fprintf(stderr, "ssh3: -f: backgrounding is unavailable on windows, "
                    "running the session in the foreground\n");
    s3_cli_fork_bg = 0;

    return S3_OK;

#else

    if (s3_cli_cmd == NULL && !s3_cli_no_session && s3_cli_fwd_count == 0 &&
        s3_cli_rspec_count == 0 && !s3_cli_sftp_mode) {
        fprintf(stderr, "ssh3: -f: nothing to keep running in the background: "
                        "give a remote command, -N or a forward (-L/-D/-R/--sftp)\n");
        return S3_ERROR;
    }

    if (s3_cli_oidc_issuer != NULL && s3_cli_oidc_raw == NULL) {
        fprintf(stderr, "ssh3: -f: the OIDC flow opens a browser and cannot run "
                        "in the background (the raw --oidc-token rides)\n");
        return S3_ERROR;
    }

    if (s3_cli_cm_master) {
        fprintf(stderr, "ssh3: -f: the control master combination refuses -f "
                        "(the эталон form): drop -f\n");
        return S3_ERROR;
    }

    if (s3_cli_opt_strict == S3_CLI_SHK_ASK && !s3_cli_opt_insecure && !s3_cli_bg_host_pinned()) {
        fprintf(stderr, "ssh3: -f: the default ask policy cannot prompt in the "
                        "background and the host is not pinned yet: pin it (run "
                        "once without -f) or pass -o strict-host-key-checking=no\n");
        return S3_ERROR;
    }

    return S3_OK;

#endif
}

static s3_int_t
s3_cli_tofu_prepare(void)
{
    /*
     * the ssh2 canon of the key text: the v6 host rides the bracket
     * form ([::1]:443) - the bare "::1:443" never parses back
     */

    if (strchr(s3_cli_host, ':') != NULL) {
        snprintf(s3_cli_hostkey, sizeof(s3_cli_hostkey), "[%s]:%u%s", s3_cli_host, s3_cli_port,
                 s3_cli_path);
    } else {
        snprintf(s3_cli_hostkey, sizeof(s3_cli_hostkey), "%s:%u%s", s3_cli_host, s3_cli_port,
                 s3_cli_path);
    }

    return S3_OK;
}

/*
 * the known_hosts walk of one target key: the classification of the
 * raw DER against the pin lines (UNKNOWN / MATCHES / CHANGED) and,
 * when pins != NULL, the collection of the pinned DER blobs of the
 * key (the ssl store anchors, canon 2.2); der == NULL rides the
 * collection only (the pre-dial loader), the classification is
 * UNKNOWN then; the missing store rides UNKNOWN with nothing
 * collected
 */

static s3_hostkey_pin_t
s3_cli_kh_walk(const char *hostkey, const u_char *der, size_t derlen, u_char pins[][8192],
               size_t pinlens[], unsigned pins_cap, unsigned *npins)
{
    char             line[17408], kh_path[1024];
    u_char           dec[8192];
    s3_hostkey_pin_t st = S3_HOSTKEY_UNKNOWN;
    FILE            *f;

    if (npins != NULL) {
        *npins = 0;
    }

    if (s3_cli_kh_path(kh_path, sizeof(kh_path)) != S3_OK) {
        return S3_HOSTKEY_UNKNOWN;
    }

    /* the ANSI file surface: the getenv and the CRT open share the
     * codepage, the pins are ASCII */

    f = fopen(kh_path, "r");

    if (f == NULL) {
        return S3_HOSTKEY_UNKNOWN;
    }

    while (fgets(line, sizeof(line), f) != NULL) {

        char  *sp1, *sp2, *nl;
        size_t dlen;

        nl = strchr(line, '\n');

        if (nl != NULL) {
            *nl = '\0';
        }

        sp1 = strchr(line, ' ');

        if (sp1 == NULL) {
            continue;
        }

        sp2 = strchr(sp1 + 1, ' ');

        if (sp2 == NULL) {
            continue;
        }

        *sp1 = '\0';
        *sp2 = '\0';

        if (strcmp(line, hostkey) != 0 || strcmp(sp1 + 1, "x509-certificate") != 0) {
            continue;
        }

        /* the pin compares on the raw DER bytes; the truncated line
         * rides nothing (the store keeps the real peer certificates) */

        dlen = s3_cli_b64dec(sp2 + 1, dec, sizeof(dec));

        if (dlen == 0) {
            continue;
        }

        if (st == S3_HOSTKEY_UNKNOWN) {
            st = S3_HOSTKEY_CHANGED;
        }

        if (der != NULL && dlen == derlen && memcmp(dec, der, derlen) == 0) {
            st = S3_HOSTKEY_MATCHES;
        }

        if (pins != NULL && *npins < pins_cap) {
            memcpy(pins[*npins], dec, dlen);
            pinlens[*npins] = dlen;
            (*npins)++;
        }
    }

    fclose(f);

    return st;
}

/* the pinned anchors ride the client ssl store before the dial (canon
 * 2.2: the anchor is the pins union the system CAs; the Go fork adds
 * the pinned certificates to the pool the same way); the insecure run
 * loads no anchors (canon 2.1) */

static void
s3_cli_load_pins(s3_ssl_t *ssl, const char *hostkey)
{
    u_char   pins[8][8192];
    size_t   lens[8];
    unsigned i, n;

    if (s3_cli_opt_insecure) {
        return;
    }

    (void)s3_cli_kh_walk(hostkey, NULL, 0, pins, lens, 8, &n);

    for (i = 0; i < n; i++) {

        if (s3_ssl_client_add_pin(ssl, pins[i], lens[i]) != S3_OK) {
            s3_log_error(S3_LOG_ERR, &s3_cli_log, 0,
                         "the pinned anchor of %s rides not the ssl store", hostkey);
        }
    }
}

/*
 * the SAN check of the target (canon 2.2): the IP literal checks the
 * iPAddress SAN (the binary form), a name checks the dNSName SAN (the
 * RFC 6125 wildcard semantics of the default flags); the hostkey text
 * rides "host:port/path", the bracket form unwraps first
 */

static unsigned
s3_cli_san_ok(X509 *cert, const char *hostkey)
{
    char        host[300];
    const char *src, *close_br, *slash, *colon;
    size_t      n;
    u_char      ipbin[16];

    if (hostkey[0] == '[') {

        close_br = strchr(hostkey, ']');

        if (close_br == NULL) {
            return 0;
        }

        src = hostkey + 1;
        n = (size_t)(close_br - src);

    } else {

        slash = strchr(hostkey, '/');

        n = slash != NULL ? (size_t)(slash - hostkey) : strlen(hostkey);

        colon = memchr(hostkey, ':', n);

        if (colon != NULL) {
            n = (size_t)(colon - hostkey);
        }

        src = hostkey;
    }

    if (n == 0 || n >= sizeof(host)) {
        return 0;
    }

    memcpy(host, src, n);
    host[n] = '\0';

    /* the v4 literal first, the v6 second; inet_pton refuses the
     * scope suffix, the canon key text carries none */

    if (inet_pton(AF_INET, host, ipbin) == 1) {
        return X509_check_ip(cert, ipbin, 4, 0) == 1;
    }

    if (inet_pton(AF_INET6, host, ipbin) == 1) {
        return X509_check_ip(cert, ipbin, 16, 0) == 1;
    }

    return X509_check_host(cert, host, strlen(host), 0, NULL) == 1;
}

/*
 * the host verification of one connection (CERT-VERIFICATION-CANON.md
 * 2.1-2.5, the s3_hostkey_decide machine): the chain verdict the
 * record-only verify callback recorded, the SAN of the target, the
 * self-signed shape, the pin classification of the known_hosts store
 * and the SSHFP verdict ride the machine together; the app enforces
 * the output before any credential goes out (the B17 order). S3_OK
 * when the certificate rides (pinned, CA-anchored or accepted),
 * S3_DECLINED when the host is unknown or the user declined,
 * S3_ERROR on a changed certificate (the MITM shape)
 */

static s3_int_t
s3_cli_cert_check_conn(s3_connection_t *conn, const char *hostkey)
{
    char                 fp[64], pin_b64[16384], kh_path[1024];
    u_char              *der = NULL;
    size_t               derlen;
    X509                *cert;
    long                 chain_err;
    unsigned             self_signed, san_ok, sshfp_verified = 0, sshfp_mismatch = 0;
    s3_hostkey_pin_t     pin;
    s3_hostkey_verdict_t verdict;

    /* the -o insecure (canon 2.1): the whole question skips - the
     * chain verdict the ssl layer recorded stays unconsumed, the pin
     * store neither reads nor writes; the dev-only marker rides the
     * log */

    if (s3_cli_opt_insecure) {

        s3_log_error(S3_LOG_INFO, &s3_cli_log, 0,
                     "TLS host verification disabled (-insecure), dev only");

        return S3_OK;
    }

    /* the leaf of the handshake, the i2d form the pins store; the
     * pin store is sized for the certificates of the real peers */

    cert = SSL_get1_peer_certificate(conn->ssl->connection);

    if (cert == NULL) {
        s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the server presented no certificate");
        return S3_ERROR;
    }

    derlen = (size_t)i2d_X509(cert, &der);

    if (derlen == 0 || der == NULL) {
        X509_free(cert);
        return S3_ERROR;
    }

    if (derlen > 8192) {
        s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the certificate is too large to pin");
        OPENSSL_free(der);
        X509_free(cert);
        return S3_ERROR;
    }

    s3_cli_sha256_fp(der, derlen, fp);

    /* the chain verdict (the wave A record-only callback): X509_V_OK
     * when the chain reached a system CA or a pinned anchor, the
     * first fatal X509_V_ERR_* otherwise */

    chain_err = s3_ssl_chain_err(SSL_get_app_data(conn->ssl->connection));

    /*
     * the AIA chase (PLAN.md 10, T2, canon 2.6): the missing-issuer
     * class of the recorded error walks the caIssuers urls of the
     * presented certificates and rebuilds the chain offline - the
     * fetched intermediates ride the gate only (never the store), so
     * the verdict below sees the completed chain as any other.  The
     * machine input re-reads the fresh verdict, the ssh3 layer
     * enforces it before any credential rides (the B17 order)
     */

    if (chain_err != X509_V_OK &&
        s3_ssh3_aia_complete(conn->ssl->connection, chain_err, &s3_cli_log) == S3_OK) {
        chain_err = X509_V_OK;
    }

    self_signed = X509_self_signed(cert, 1) == 1;
    san_ok = s3_cli_san_ok(cert, hostkey);

    /* the SSHFP verdict (canon 2.5, the -o VerifyHostKeyDNS): the
     * blocking UDP exchange of the raw resolver, the CLI context
     * only; the digests ride the same DER bytes the pin compares */

    if (s3_cli_opt_sshfp != S3_CLI_SSHFP_NO) {

        char              qname[300], errbuf[256];
        s3_pool_t        *pool = s3_create_pool(1024, &s3_cli_log);
        s3_sshfp_rec_t    matched;
        s3_sshfp_status_t st;

        if (pool != NULL && s3_sshfp_query_name(hostkey, qname, sizeof(qname)) == S3_OK) {

            st = s3_sshfp_check(qname, cert, NULL, 0, pool, &matched, errbuf, sizeof(errbuf));

            switch (st) {
            case S3_SSHFP_VERIFIED:
                sshfp_verified = 1;
                s3_log_error(S3_LOG_INFO, &s3_cli_log, 0,
                             "SSHFP verification of %s succeeded (algorithm %d, digest %d)",
                             hostkey, matched.algorithm, matched.digest_type);
                break;

            case S3_SSHFP_MISMATCH:
                sshfp_mismatch = 1;
                s3_log_error(S3_LOG_WARN, &s3_cli_log, 0,
                             "the SSHFP records published for %s do not match the presented"
                             " host key",
                             qname);
                break;

            case S3_SSHFP_NO_RECORDS:
                s3_log_error(S3_LOG_INFO, &s3_cli_log, 0, "no SSHFP record is published for %s",
                             qname);
                break;

            default:
                s3_log_error(S3_LOG_INFO, &s3_cli_log, 0,
                             "the SSHFP lookup of %s failed (%s), the signal is soft", qname,
                             errbuf[0] != '\0' ? errbuf : "no answer");
                break;
            }

        } else {
            s3_log_error(S3_LOG_INFO, &s3_cli_log, 0,
                         "the SSHFP lookup of %s cannot start, the signal is soft", hostkey);
        }

        if (pool != NULL) {
            s3_destroy_pool(pool);
        }
    }

    pin = s3_cli_kh_walk(hostkey, der, derlen, NULL, NULL, 0, NULL);

    verdict =
        s3_hostkey_decide(pin, chain_err, self_signed, san_ok, (s3_hostkey_shk_t)s3_cli_opt_strict,
                          sshfp_verified, sshfp_mismatch);

    switch (verdict) {

    case S3_HOSTKEY_ACCEPT:

        /* the machine accepted without a pin write: the plain ride
         * (the pinned match, the CA-anchored first contact) or the
         * explicit no-policy warns */

        if (s3_cli_opt_strict == S3_CLI_SHK_NO && pin != S3_HOSTKEY_MATCHES) {
            s3_log_error(S3_LOG_INFO, &s3_cli_log, 0,
                         "the certificate of %s is accepted without a pin"
                         " (strict-host-key-checking=no, certificate %s)",
                         hostkey, fp);
        }

        OPENSSL_free(der);
        X509_free(cert);

        return S3_OK;

    case S3_HOSTKEY_ACCEPT_PIN:

        /* the pin writes: the renewal re-pins (the canon 2.4 wording
         * of the log), the first use appends (the accept-new canon or
         * the no-policy self-signed shape) */

        if (s3_cli_kh_path(kh_path, sizeof(kh_path)) != S3_OK) {
            s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the home directory is not set, cannot pin");
            OPENSSL_free(der);
            X509_free(cert);
            return S3_ERROR;
        }

        s3_cli_b64std(der, derlen, pin_b64);

        if (pin == S3_HOSTKEY_CHANGED) {

            /* the replace rides the composed line of the new pin */

            {
                char body[17408];

                snprintf(body, sizeof(body), "%s x509-certificate %s", hostkey, pin_b64);

                if (s3_cli_kh_replace(kh_path, hostkey, body) != S3_OK) {
                    s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the known_hosts rewrite failed");
                    OPENSSL_free(der);
                    X509_free(cert);
                    return S3_ERROR;
                }
            }

            /* the rotation is a security-relevant event, the plain
             * stderr line keeps it visible on the quiet run (the
             * s3 log rides the verbose level) */

            fprintf(stderr, "certificate rotated, chain valid: re-pinned %s (%s)\n", hostkey, fp);

        } else {

            char body[17408];

            snprintf(body, sizeof(body), "%s x509-certificate %s", hostkey, pin_b64);

            if (s3_cli_kh_append(kh_path, body) != S3_OK) {
                s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the known_hosts append failed");
                OPENSSL_free(der);
                X509_free(cert);
                return S3_ERROR;
            }

            if (s3_cli_opt_strict == S3_CLI_SHK_NO) {
                s3_log_error(S3_LOG_INFO, &s3_cli_log, 0,
                             "strict-host-key-checking=no: pinned the first-use certificate"
                             " of %s (%s)",
                             hostkey, fp);
            } else {
                fprintf(stderr, "accept-new: pinned the first-use certificate of %s (%s)\n",
                        hostkey, fp);
            }
        }

        OPENSSL_free(der);
        X509_free(cert);

        return S3_OK;

    case S3_HOSTKEY_ASK:

        /* the TOFU question (the ask default): a pipe session
         * refuses, the console decides */

        if (!s3_cli_console) {

            s3_log_error(S3_LOG_ERR, &s3_cli_log, 0,
                         "the authenticity of %s cannot be established (certificate %s) and the"
                         " session is not interactive, aborting",
                         hostkey, fp);

            OPENSSL_free(der);
            X509_free(cert);

            return S3_DECLINED;
        }

        fprintf(stderr,
                "The authenticity of host %s cannot be established.\n"
                "Certificate fingerprint: %s\n"
                "Do you want to add this certificate to %s (yes/no)? ",
                hostkey, fp, S3_CLI_KH_LABEL);
        fflush(stderr);

        {
            char answer[16];

            if (fgets(answer, sizeof(answer), stdin) == NULL) {
                answer[0] = '\0';
            }

            answer[strcspn(answer, "\r\n")] = '\0';

            if (strcmp(answer, "yes") != 0 && strcmp(answer, "y") != 0) {
                fprintf(stderr, "Host key verification failed.\n");
                OPENSSL_free(der);
                X509_free(cert);
                return S3_DECLINED;
            }
        }

        if (s3_cli_kh_path(kh_path, sizeof(kh_path)) != S3_OK) {
            s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the home directory is not set, cannot pin");
            OPENSSL_free(der);
            X509_free(cert);
            return S3_ERROR;
        }

        s3_cli_b64std(der, derlen, pin_b64);

        {
            char body[17408];

            snprintf(body, sizeof(body), "%s x509-certificate %s", hostkey, pin_b64);

            if (s3_cli_kh_append(kh_path, body) != S3_OK) {
                s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the known_hosts append failed");
                OPENSSL_free(der);
                X509_free(cert);
                return S3_ERROR;
            }
        }

        fprintf(stderr, "Pinned %s (%s)\n", hostkey, fp);

        OPENSSL_free(der);
        X509_free(cert);

        return S3_OK;

    case S3_HOSTKEY_DECLINE:
    default:

        if (pin == S3_HOSTKEY_CHANGED) {

            /* the MITM shape of the changed pin: the OpenSSH-style
             * warning with the remediation (the canon 2.3 reject) */

            s3_log_error(S3_LOG_ERR, &s3_cli_log, 0,
                         "WARNING: the certificate of %s does not match the pin in known_hosts"
                         " (received %s): a machine-in-the-middle attack or a server change",
                         hostkey, fp);

            OPENSSL_free(der);
            X509_free(cert);

            return S3_ERROR;
        }

        if (sshfp_mismatch) {

            s3_log_error(S3_LOG_ERR, &s3_cli_log, 0,
                         "the host key presented by %s does not match any of the SSHFP records"
                         " published for it (RFC 4255): this can be a machine-in-the-middle"
                         " attack, or a stale SSHFP record. If the change is legitimate, update"
                         " the SSHFP records of the host, or connect again with"
                         " -o StrictHostKeyChecking=no",
                         hostkey);

        } else if (s3_cli_opt_strict == S3_CLI_SHK_YES) {

            s3_log_error(S3_LOG_ERR, &s3_cli_log, 0,
                         "the authenticity of %s cannot be established (certificate %s) and"
                         " strict-host-key-checking=yes refuses an unpinned host",
                         hostkey, fp);

        } else {

            s3_log_error(S3_LOG_ERR, &s3_cli_log, 0,
                         "the authenticity of %s cannot be established (certificate %s): the"
                         " certificate is not verifiable, refusing",
                         hostkey, fp);
        }

        OPENSSL_free(der);
        X509_free(cert);

        return S3_DECLINED;
    }
}

/* the main connection check: the destination host key against the
 * connection that carries the session */

static s3_int_t
s3_cli_cert_check(void)
{
    return s3_cli_cert_check_conn(s3_cli_conn, s3_cli_hostkey);
}

/*
 * the 98 builder: the message type varint, the envelope and the
 * encoded body of the request, appended at p (the harness shape);
 * the encoded body parks in the connection pool, so an exec command
 * of any length rides
 */

static u_char *
s3_cli_session_request(u_char *p, s3_ssh3_request_kind_t kind, unsigned want_reply,
                       const s3_ssh3_request_t *body)
{
    s3_ssh3_msg_request_t env;
    u_char               *enc;
    size_t                n;
    const char           *type;

    p = (u_char *)s3_ssh3_encode_varint(p, S3_SSH3_MSG_CHANNEL_REQUEST);

    type = s3_ssh3_request_type_str(kind);

    n = (size_t)s3_ssh3_request_encode_body(NULL, body);

    enc = s3_pnalloc(s3_cli_conn->pool, n ? n : 1);

    if (enc == NULL) {
        s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "out of memory for the request body");
        exit(S3_CLI_EXIT_ERROR);
    }

    (void)s3_ssh3_request_encode_body(enc, body);

    memset(&env, 0, sizeof(env));

    env.request_type.data = (u_char *)type;
    env.request_type.len = strlen(type);
    env.want_reply = want_reply;
    env.body.data = enc;
    env.body.len = n;

    return (u_char *)s3_ssh3_msg_encode_request(p, &env);
}

/*
 * the parked channel send: the frame bytes copy into the outbox and
 * drain on the ticks; the caller builds one frame per call, the flush
 * below retries the tail (the byte stream keeps the offset)
 */

static void
s3_cli_chan_park(const u_char *buf, size_t len)
{
    if (s3_cli_outbox_len + len > sizeof(s3_cli_outbox)) {
        s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the channel outbox overflow");
        exit(S3_CLI_EXIT_ERROR);
    }

    memcpy(s3_cli_outbox + s3_cli_outbox_len, buf, len);
    s3_cli_outbox_len += len;

    s3_cli_outbox_flush();
}

static void
s3_cli_outbox_flush(void)
{
    /* no session channel yet: the parked input rides when the 200
     * opens the channel (the outbox is the parking lot, the early
     * stdin bytes of a pty run - a typed-ahead line or the answer a
     * policy consumed differently - must not finalize the run); the
     * fin of the exec shape closed the write side, nothing rides */

    if (s3_cli_chan == NULL || s3_cli_fin_sent) {
        return;
    }

    while (s3_cli_outbox_sent < s3_cli_outbox_len) {

        ssize_t m = s3_quic_stream_send(s3_cli_chan, s3_cli_outbox + s3_cli_outbox_sent,
                                        s3_cli_outbox_len - s3_cli_outbox_sent);

        if (m == (ssize_t)S3_AGAIN) {
            /* the window reopens, the tick retries */
            return;
        }

        if (m <= 0) {
            s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the channel send failed");
            s3_cli_chan = NULL;
            s3_quic_finalize_connection(((s3_quic_stream_t *)s3_cli_ctrl->data)->parent, 0,
                                        "channel send failed");
            return;
        }

        s3_cli_outbox_sent += (size_t)m;
    }

    s3_cli_outbox_sent = 0;
    s3_cli_outbox_len = 0;
}

/* the stdout sink of the pump: the raw fd write, no stdio buffering */

static void
s3_cli_out_sink(void *arg, const s3_str_t *data)
{
    size_t off = 0;

    (void)arg;

    while (off < data->len) {

        ssize_t n = s3_cli_fd_write(1, data->data + off, data->len - off);

        if (n <= 0) {
            break;
        }

        off += (size_t)n;
    }
}

static void
s3_cli_err_sink(void *arg, const s3_str_t *data)
{
    size_t off = 0;

    (void)arg;

    while (off < data->len) {

        ssize_t n = s3_cli_fd_write(2, data->data + off, data->len - off);

        if (n <= 0) {
            break;
        }

        off += (size_t)n;
    }
}

static void
s3_cli_exit_cb(void *arg, uint64_t code)
{
    (void)arg;

    if (!s3_cli_verdict) {
        s3_cli_verdict = 1;
        s3_cli_exit_code = code;
    }
}

/*
 * the session channel reader: the chunks land in the pump, the sinks
 * take the payloads straight to the fds; the fin before the verdict
 * is the transport error, after it the session is complete
 */

static void
s3_cli_chan_read(s3_event_t *ev)
{
    s3_connection_t *sc = ev->data;
    u_char           buf[16384];

    for (;;) {

        ssize_t n = sc->recv(sc, buf, sizeof(buf));

        if (getenv("S3_PARK_DIAG") != NULL) {

            /* the payload stays out of the diag (P6A-10): the session
             * traffic rides the length alone */

            fprintf(stderr, "CHAN-DIAG recv n=%zd\n", n);
            fflush(stderr);
        }

        if (n == (ssize_t)S3_AGAIN) {
            return;
        }

        if (n == 0) {

            /* the server fin: after the verdict the session is
             * complete, before it the server broke the contract */

            s3_cli_closed = 1;

            if (!s3_cli_verdict) {
                s3_log_error(S3_LOG_ERR, &s3_cli_log, 0,
                             "the channel closed without an exit-status");
                s3_cli_rc = S3_CLI_EXIT_ERROR;
                s3_cli_chan_dead = 1;
                s3_quic_finalize_connection(((s3_quic_stream_t *)sc->data)->parent, 0,
                                            "closed without exit-status");
            }

            return;
        }

        if (n < 0) {
            s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the channel recv failed");
            s3_cli_rc = S3_CLI_EXIT_ERROR;
            s3_cli_chan_dead = 1;
            s3_quic_finalize_connection(((s3_quic_stream_t *)sc->data)->parent, 0,
                                        "channel recv error");
            return;
        }

        if (s3_ssh3_session_cli_input(&s3_cli_sess, buf, (size_t)n) != S3_OK) {
            s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the session protocol violation");
            s3_cli_rc = S3_CLI_EXIT_ERROR;
            s3_quic_finalize_connection(((s3_quic_stream_t *)sc->data)->parent, 0,
                                        "session protocol violation");
            return;
        }

        s3_cli_chan_out_seen = 1;
    }
}

/*
 * the CONNECT response reader: the :status field of the first
 * section is the verdict (200 opens the channel, anything else ends
 * the run)
 */

static void
s3_cli_ctrl_read(s3_event_t *ev)
{
    s3_connection_t *sc = ev->data;
    s3_connection_t *pc;
    s3_buf_t         b;
    s3_int_t         rc;

    /*
     * the stream the 425/401 retry retired: the server closed it, the
     * posted events of it are noise (the pointer form, the jump hops
     * share this handler with their own streams - the global s3_cli_ctrl
     * does not name them)
     */

    if (sc == s3_cli_ctrl_dead) {
        return;
    }

    if (s3_cli_status_seen) {
        return;
    }

    pc = ((s3_quic_stream_t *)sc->data)->parent;

    for (;;) {

        ssize_t n =
            sc->recv(sc, s3_cli_resp + s3_cli_resp_len, sizeof(s3_cli_resp) - s3_cli_resp_len);

        if (n == (ssize_t)S3_AGAIN) {
            return;
        }

        if (n <= 0) {
            s3_log_error(S3_LOG_ERR, &s3_cli_log, 0,
                         "the response stream closed without a :status");
            s3_cli_rc = S3_CLI_EXIT_ERROR;
            s3_quic_finalize_connection(pc, 0, "closed without status");
            return;
        }

        s3_cli_resp_len += (size_t)n;

        b.pos = s3_cli_resp;
        b.last = s3_cli_resp + s3_cli_resp_len;

        for (;;) {

            rc = s3_h3_parse_headers(pc, &s3_cli_h3parse, &b);

            if (rc == S3_AGAIN || rc == S3_BUSY) {
                break;
            }

            if (rc == S3_OK || rc == S3_DONE) {

                s3_str_t *name = &s3_cli_h3parse.field_rep.field.name;

                /* the end of the header section: the reconnect verdict
                 * waits for it (a split response must not decide early) */

                if (rc == S3_DONE) {
                    s3_cli_resp_done = 1;
                }
                s3_str_t *value = &s3_cli_h3parse.field_rep.field.value;

                if (name->len == 7 && memcmp(name->data, ":status", 7) == 0) {

                    unsigned code = 0;
                    size_t   i;

                    for (i = 0; i < value->len && i < 3; i++) {
                        code = code * 10 + (unsigned)(value->data[i] - '0');
                    }

                    s3_cli_status = code;
                    s3_cli_status_seen = 1;

                    if ((code == 425 || code == 401) && s3_cli_early_done && !s3_cli_retry_used) {

                        /*
                         * RFC 8470: the CONNECT of the early flight
                         * may be replayed, the server answers 425
                         * until its handshake completes - the retry
                         * carries the credentials (the auth stays
                         * out of the replay window, the backlog #6
                         * canon).  a 401 lands the same way on the
                         * loopback race: the early CONNECT arrives
                         * when the server handshake is already done
                         * and the auth-less request draws the plain
                         * refusal - the one-shot retry (the gate is
                         * the empty auth of the flight; the refusal
                         * of the real credentials rides the retry
                         * WITH the auth and terminates) reopens the
                         * stream post-handshake
                         */

                        s3_cli_retry_wait = 1;
                        s3_cli_retry_used = 1;
                        s3_cli_req_sent = 0;
                        s3_cli_status_seen = 1; /* the old-stream events stay muted */
                        s3_cli_ctrl_dead = sc;
                        s3_cli_ctrl = NULL;

                        return;
                    }

                    if (code != 200) {
                        s3_log_error(S3_LOG_ERR, &s3_cli_log, 0,
                                     "the server refused the session (HTTP %ud)", code);
                        s3_cli_rc = S3_CLI_EXIT_ERROR;
                        s3_quic_finalize_connection(pc, 0, "connect refused");
                        return;
                    }

                    /* the server header follows the status: the
                     * capability of the peer rides it (PLAN.md 9, B8) */

                    continue;
                }

                if (name->len == 23 && memcmp(name->data, "x-ssh3-session-attached", 23) == 0) {

                    /* the attach verdict of the server (the wave 21) */

                    s3_cli_attach_state = (value->len == 1 && value->data[0] == '1')
                                              ? S3_CLI_ATTACH_YES
                                              : S3_CLI_ATTACH_NO;

                    continue;
                }

                if (name->len == 6 && memcmp(name->data, "server", 6) == 0) {

                    s3_ssh3_version_t ver;

                    s3_memzero(&ver, sizeof(ver));

                    if (s3_ssh3_version_parse(value->data, value->len, &ver) == S3_OK) {

                        s3_cli_compress_mask = ver.compress_mask;

                        /* the retry contract of the peer: the ssh3-c
                         * servers answer 425/authless-401 and take
                         * the fresh-CONNECT retry, the foreign ones
                         * may just drop the connection - the early
                         * flight gates on the flag (persisted with
                         * the ticket) */

                        if (s3_cli_conf.ssl != NULL) {
                            unsigned was = s3_cli_conf.ssl->server_c;

                            s3_cli_conf.ssl->server_c =
                                (ver.implementation.len == 6 &&
                                 s3_memcmp(ver.implementation.data, "ssh3-c", 6) == 0);

                            /*
                             * the cache line rewrites at once: the
                             * NST of the handshake may have landed
                             * it before this header (the flag was
                             * the default then), the next dial must
                             * not read the stale value
                             */

                            if (!was && s3_cli_conf.ssl->server_c &&
                                s3_cli_conf.ssl->stored_session != NULL &&
                                s3_cli_conf.ssl->ticket_path[0] != '\0') {
                                s3_ssl_ticket_persist(s3_cli_conf.ssl,
                                                      s3_cli_conf.ssl->stored_session);
                            }
                        }

                        /*
                         * the decode side rides the peer's pick over
                         * this client's announcement - the convention
                         * both sides compute the same way: the peer
                         * may send any codec this build announced, so
                         * the inbound frames decode even without -C
                         * (the audit fix wave; the inbound gate still
                         * refuses a codec outside the announcement)
                         */

                        if (s3_cli_compress_dec == NULL) {
                            s3_cli_compress_dec = s3_ssh3_compress_ctx_create(
                                s3_ssh3_compress_prefer(s3_ssh3_compress_available() &
                                                        s3_cli_compress_mask),
                                1);
                        }

                        /* the both-directions canon (the parity
                         * backlog 8): the build's codecs ride by
                         * default, -C pins, -Cnone is the explicit
                         * off; the notes stay on the explicit -C (the
                         * default rides silent) */

                        if (s3_cli_compress_flag ||
                            (s3_ssh3_compress_available() != 0 && !s3_cli_compress_disabled)) {

                            if (s3_cli_compress_pin != S3_SSH3_COMPRESS_NONE) {

                                /*
                                 * the pinned codec: the peer must be
                                 * able to decode it - no silent
                                 * fallback to another codec
                                 */

                                if ((s3_cli_compress_mask &
                                     s3_ssh3_compress_bit(s3_cli_compress_pin)) == 0) {
                                    fprintf(stderr,
                                            "ssh3: the peer does not support the %s compression\n",
                                            s3_ssh3_compress_name(s3_cli_compress_pin));
                                    s3_cli_rc = S3_CLI_EXIT_ERROR;
                                    s3_quic_finalize_connection(pc, 0, "no common codec");
                                    return;
                                }

                                s3_cli_compress_alg = s3_cli_compress_pin;

                            } else {
                                s3_cli_compress_alg = s3_ssh3_compress_choose(s3_cli_compress_mask);
                            }

                            if (s3_cli_compress_alg != S3_SSH3_COMPRESS_NONE) {

                                /* the encode context grows once per
                                 * run, the frames only reset the state
                                 * (the audit fix wave); a failed
                                 * create rides plain */

                                s3_cli_compress_enc =
                                    s3_ssh3_compress_ctx_create(s3_cli_compress_alg, 0);

                                if (s3_cli_compress_enc == NULL) {
                                    s3_cli_compress_alg = S3_SSH3_COMPRESS_NONE;
                                    fprintf(stderr,
                                            "ssh3: the compression of the channel body stays "
                                            "off (the codec context failed)\n");
                                } else if (s3_cli_compress_flag) {
                                    fprintf(stderr,
                                            "ssh3: the compression of the channel body is on "
                                            "(%s)\n",
                                            s3_ssh3_compress_name(s3_cli_compress_alg));
                                }

                            } else if (s3_cli_compress_flag) {
                                fprintf(stderr,
                                        "ssh3: the peer does not support the compression of "
                                        "the channel body\n");
                            }
                        }
                    }

                    continue;
                }

                if (rc == S3_DONE) {

                    if (!s3_cli_status_seen) {
                        s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the response has no :status");
                        s3_cli_rc = S3_CLI_EXIT_ERROR;
                        s3_quic_finalize_connection(pc, 0, "no status");
                        return;
                    }

                    /* the header section is over: the session may start
                     * (the status was seen) */

                    return;
                }

                continue;
            }

            s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the response parse failed");
            s3_cli_rc = S3_CLI_EXIT_ERROR;
            s3_quic_finalize_connection(pc, 0, "response parse error");
            return;
        }

        /* the consumed bytes compact to the front */

        s3_cli_resp_len = (size_t)(b.last - b.pos);
        memmove(s3_cli_resp, b.pos, s3_cli_resp_len);
    }
}

/*
 * the peer streams: the uni ones belong to the h3 session port, the
 * bidi ones are the server-initiated channels (the agent connections,
 * out of the stage-A scope, refused)
 */

static void
s3_cli_client_stream(s3_connection_t *c, s3_quic_stream_t *qs)
{
    if ((qs->id & 0x3) == 0x1) {

        if (s3_cli_agent_mode && s3_cli_agent_sc == NULL) {

            /* the server-initiated agent-connection channel: the
             * bridge accepts it when -X asked for the forwarding */

            s3_cli_agent_accept(c);
            return;
        }

        if (s3_cli_rspec_count) {

            /* the server-initiated forwarded-* channel of the -R
             * run: the accept reader dispatches the types (the
             * unexpected ones refuse) */

            s3_cli_rev_accept(c);
            return;
        }

        (void)s3_quic_cancelable_stream(c);
        (void)s3_quic_shutdown_stream(c, S3_RDWR_SHUTDOWN);

        return;
    }

    if (s3_h3_get_session(qs->parent) == NULL && s3_h3_init_session(qs->parent) != S3_OK) {
        s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the lazy h3 init failed");
        return;
    }

    s3_h3_init_stream(c);
}

/* the datagrams: the reverse bridges route them first (the channel
 * ids of the -R never collide with the client-side ids of the -L),
 * the udp forwards next, the other runs drain */

static void
s3_cli_datagram(s3_connection_t *c, s3_chain_t *data)
{
    if (s3_cli_rev_datagram(data) == 1) {
        return;
    }

    if (s3_cli_fwd_count) {
        s3_cli_fwd_datagram(data);
    }

    (void)c;
}

/* === the sftp transfer mode (-J put|get, the stage B) === */

/*
 * the driver bytes of the cli direction: the requests of
 * s3_ssh3_sftp_cli drain here, the pump chunks them into the 94
 * frames under the channel maxPacketSize; the accum rides malloc
 * (the transfer lives one session, the process exits after it)
 */

static s3_int_t
s3_cli_sftp_append(const u_char *data, size_t n)
{
    if (s3_cli_sftp_out_len + n > s3_cli_sftp_out_cap) {

        size_t  cap = s3_cli_sftp_out_cap ? s3_cli_sftp_out_cap : 65536;
        u_char *grown;

        while (cap < s3_cli_sftp_out_len + n) {
            cap += 65536;
        }

        grown = realloc(s3_cli_sftp_out, cap);

        if (grown == NULL) {
            return S3_ERROR;
        }

        s3_cli_sftp_out = grown;
        s3_cli_sftp_out_cap = cap;
    }

    memcpy(s3_cli_sftp_out + s3_cli_sftp_out_len, data, n);
    s3_cli_sftp_out_len += n;

    return S3_OK;
}

/*
 * the verdict of the finished driver: FX_OK exits zero, anything
 * else the scp parity exit 1 (the transport failures exit 255)
 */

static void
s3_cli_sftp_finish(void)
{
    uint32_t status = s3_ssh3_sftp_cli_status(&s3_cli_sftp);

    if (s3_cli_verdict) {
        return;
    }

    s3_cli_verdict = 1;

    if (s3_ssh3_sftp_cli_finished(&s3_cli_sftp) && status == S3_SSH3_SFTP_FX_OK) {
        s3_cli_exit_code = 0;

    } else {
        s3_cli_exit_code = S3_CLI_EXIT_SFTP;
    }

    /* the compression report (PLAN.md 9, B8): the frames sent, the
     * plain bytes they carried and the bytes on the wire */

    if (s3_cli_compress_frames > 0) {
        fprintf(stderr,
                "ssh3: the compression of the channel body: %lu frames, %lu bytes -> %lu bytes\n",
                (unsigned long)s3_cli_compress_frames, (unsigned long)s3_cli_compress_plain,
                (unsigned long)s3_cli_compress_packed);
    }
}

/*
 * the cli direction: the drained requests chunk into the 94 frames
 * under the channel maxPacketSize (a 32 KiB WRITE body overflows one
 * frame), a partial send parks the tail on the static frame buffer;
 * the retry rides the write event and the tick.  The pump gates on
 * the 91: the INIT waits until the server confirmed the channel
 */

static void
s3_cli_sftp_pump(void)
{
    u_char  buf[65536];
    ssize_t n, m;
    size_t  chunk;

    if (s3_cli_chan == NULL || !s3_cli_ch_confirmed) {
        return;
    }

    for (;;) {

        n = s3_ssh3_sftp_cli_output(&s3_cli_sftp, buf, sizeof(buf));

        if (n <= 0) {
            break;
        }

        if (s3_cli_sftp_append(buf, (size_t)n) != S3_OK) {
            s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the sftp buffer growth failed");
            s3_cli_chan = NULL;
            s3_quic_finalize_connection(((s3_quic_stream_t *)s3_cli_ctrl->data)->parent, 0,
                                        "sftp buffer growth failed");
            return;
        }
    }

    while (s3_cli_sftp_out_len > 0 || s3_cli_sftp_frame_sent < s3_cli_sftp_frame_total) {

        if (s3_cli_sftp_frame_sent == s3_cli_sftp_frame_total) {

            chunk = s3_ssh3_channel_chunk_size(s3_cli_ch_peer_mps, 0);

            if (chunk > s3_cli_sftp_out_len) {
                chunk = s3_cli_sftp_out_len;
            }

            /* the frame of the chunk: the compressed form when the
             * negotiation settled on an algorithm, the plain one
             * otherwise (PLAN.md 9, B8) */

            if (s3_ssh3_frame_data_build(s3_cli_sftp_frame, sizeof(s3_cli_sftp_frame),
                                         &s3_cli_sftp_frame_total, s3_cli_compress_enc,
                                         s3_cli_sftp_out, chunk, &s3_cli_sftp_wire) != S3_OK) {
                s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the sftp frame does not fit");
                s3_cli_rc = S3_CLI_EXIT_ERROR;
                s3_cli_chan = NULL;
                s3_quic_finalize_connection(((s3_quic_stream_t *)s3_cli_ctrl->data)->parent, 0,
                                            "the sftp frame does not fit");
                return;
            }

            if (s3_cli_sftp_wire < chunk) {
                s3_cli_compress_frames++;
                s3_cli_compress_plain += chunk;
                s3_cli_compress_packed += s3_cli_sftp_wire;
            }

            s3_cli_sftp_frame_sent = 0;

            memmove(s3_cli_sftp_out, s3_cli_sftp_out + chunk, s3_cli_sftp_out_len - chunk);
            s3_cli_sftp_out_len -= chunk;
        }

        m = s3_quic_stream_send(s3_cli_chan, s3_cli_sftp_frame + s3_cli_sftp_frame_sent,
                                s3_cli_sftp_frame_total - s3_cli_sftp_frame_sent);

        if (m == (ssize_t)S3_AGAIN) {

            /* the window closed: the write event and the short
             * tick retry the tail */

            s3_cli_sftp_parked = 1;

            return;
        }

        if (m <= 0) {
            s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the sftp channel send failed");
            s3_cli_chan = NULL;
            s3_quic_finalize_connection(((s3_quic_stream_t *)s3_cli_ctrl->data)->parent, 0,
                                        "sftp send failed");
            return;
        }

        s3_cli_sftp_frame_sent += (size_t)m;
    }

    s3_cli_sftp_parked = 0;
}

/*
 * the write readiness of the sftp channel: the quic layer posts this
 * when the peer reopens the stream window, the pump resumes there
 */

static void
s3_cli_sftp_write(s3_event_t *ev)
{
    ev->ready = 0;

    if (s3_cli_verdict) {
        return;
    }

    s3_cli_sftp_pump();
}

/* the driver bring-up: put/get or their -r forms, verify on (the
 * checksum tail proves the byte-exactness against the server side) */

static void
s3_cli_sftp_start(void)
{
    s3_int_t rc;

    s3_cli_sftp_pool = s3_create_pool(S3_DEFAULT_POOL_SIZE, &s3_cli_log);

    if (s3_cli_sftp_pool == NULL) {
        s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the sftp pool failed");
        s3_cli_rc = S3_CLI_EXIT_ERROR;
        s3_quic_finalize_connection(((s3_quic_stream_t *)s3_cli_ctrl->data)->parent, 0,
                                    "sftp pool failed");
        return;
    }

    if (s3_ssh3_sftp_cli_init(&s3_cli_sftp, s3_cli_sftp_pool, NULL, NULL) != S3_OK) {
        s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the sftp driver init failed");
        s3_cli_rc = S3_CLI_EXIT_ERROR;
        s3_quic_finalize_connection(((s3_quic_stream_t *)s3_cli_ctrl->data)->parent, 0,
                                    "sftp init failed");
        return;
    }

    /* the READ bound follows the channel maxPacketSize this side
     * announced: the DATA replies of the peer stay under it */

    s3_ssh3_sftp_cli_channel_max_packet(&s3_cli_sftp, S3_CLI_CHANNEL_MAX_PACKET);

    if (s3_cli_sftp_mode == S3_CLI_SFTP_PUT) {

        if (s3_cli_sftp_recursive) {
            rc = s3_ssh3_sftp_cli_put_r(&s3_cli_sftp, s3_cli_sftp_local, s3_cli_sftp_remote, 0, 1);

        } else {
            rc = s3_ssh3_sftp_cli_put(&s3_cli_sftp, s3_cli_sftp_local, s3_cli_sftp_remote, 0, 1);
        }

    } else {

        if (s3_cli_sftp_recursive) {
            rc = s3_ssh3_sftp_cli_get_r(&s3_cli_sftp, s3_cli_sftp_remote, s3_cli_sftp_local, 0, 1);

        } else {
            rc = s3_ssh3_sftp_cli_get(&s3_cli_sftp, s3_cli_sftp_remote, s3_cli_sftp_local, 0, 1);
        }
    }

    if (rc != S3_OK) {
        s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the sftp op start failed");
        s3_cli_rc = S3_CLI_EXIT_ERROR;
        s3_quic_finalize_connection(((s3_quic_stream_t *)s3_cli_ctrl->data)->parent, 0,
                                    "sftp start failed");
        return;
    }

    s3_cli_sftp_started = 1;
}

/*
 * the sftp channel reader: the 91 confirms the channel, the 94
 * payloads feed the driver; the verdict lands from the driver state,
 * the fin before it is the transport error
 */

static void
s3_cli_sftp_read(s3_event_t *ev)
{
    s3_connection_t *sc = ev->data;
    const u_char    *pos, *end;
    ssize_t          n;

    if (s3_cli_verdict) {
        return;
    }

    for (;;) {

        if (s3_cli_sftp_buf_len == s3_cli_sftp_buf_cap) {

            size_t  cap;
            u_char *grown;

            /* the accumulator bound: a full buffer with no complete
             * frame inside is a peer trickling bytes */

            if (s3_cli_sftp_buf_cap >= S3_CLI_SFTP_BUF_MAX) {
                s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the sftp channel buffer overgrown");
                s3_cli_rc = S3_CLI_EXIT_ERROR;
                s3_quic_finalize_connection(((s3_quic_stream_t *)sc->data)->parent, 0,
                                            "sftp buffer overgrown");
                return;
            }

            cap = s3_cli_sftp_buf_cap + 262144;

            if (cap > S3_CLI_SFTP_BUF_MAX) {
                cap = S3_CLI_SFTP_BUF_MAX;
            }

            grown = realloc(s3_cli_sftp_buf, cap);

            if (grown == NULL) {
                s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the sftp buffer growth failed");
                s3_cli_rc = S3_CLI_EXIT_ERROR;
                s3_quic_finalize_connection(((s3_quic_stream_t *)sc->data)->parent, 0,
                                            "sftp buffer growth failed");
                return;
            }

            s3_cli_sftp_buf = grown;
            s3_cli_sftp_buf_cap = cap;
        }

        n = sc->recv(sc, s3_cli_sftp_buf + s3_cli_sftp_buf_len,
                     s3_cli_sftp_buf_cap - s3_cli_sftp_buf_len);

        if (n == (ssize_t)S3_AGAIN) {
            return;
        }

        if (n <= 0) {
            s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the sftp channel closed early");
            s3_cli_rc = S3_CLI_EXIT_ERROR;
            s3_quic_finalize_connection(((s3_quic_stream_t *)sc->data)->parent, 0,
                                        "sftp channel closed");
            return;
        }

        s3_cli_sftp_buf_len += (size_t)n;

        pos = s3_cli_sftp_buf;
        end = s3_cli_sftp_buf + s3_cli_sftp_buf_len;

        while (pos < end) {

            const u_char *msg = pos;
            uint64_t      type;

            if (s3_ssh3_parse_varint(&pos, end, &type) != S3_OK) {
                pos = msg;
                break;
            }

            if (type == S3_SSH3_MSG_CHANNEL_OPEN_CONFIRMATION) {

                s3_ssh3_msg_open_confirmation_t conf;

                if (s3_ssh3_msg_parse_open_confirmation(&pos, end, &conf) != S3_OK) {
                    pos = msg;
                    break;
                }

                s3_cli_ch_peer_mps = conf.max_packet_size;
                s3_cli_ch_confirmed = 1;

                /* the ride resets the reconnect budget of the
                 * automatic mode (the continuous outage exhausts
                 * it, the fresh ride restarts the window) */

                s3_cli_retry_count = 0;

                /* the channel is confirmed: the parked INIT rides */

                s3_cli_sftp_pump();

                continue;
            }

            if (type == S3_SSH3_MSG_CHANNEL_DATA || type == S3_SSH3_MSG_CHANNEL_DATA_COMPRESSED) {

                s3_str_t payload;
                s3_int_t rc;

                /* the plain frame gives a view into the receive buffer,
                 * the compressed one is decoded into the scratch (the
                 * compression of the channel body, PLAN.md 9, B8) */

                rc = s3_ssh3_frame_data_parse(&pos, end, type, s3_ssh3_compress_available(),
                                              s3_cli_compress_dec, s3_cli_sftp_plain,
                                              sizeof(s3_cli_sftp_plain), &payload);

                if (rc == S3_ERROR) {
                    pos = msg;
                    break;
                }

                if (rc != S3_OK) {
                    s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the sftp payload does not decode");
                    s3_cli_rc = S3_CLI_EXIT_ERROR;
                    s3_quic_finalize_connection(((s3_quic_stream_t *)sc->data)->parent, 0,
                                                "sftp payload decode error");
                    return;
                }

                if (s3_ssh3_sftp_cli_input(&s3_cli_sftp, payload.data, payload.len) != S3_OK) {
                    s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the sftp protocol violation");
                    s3_cli_rc = S3_CLI_EXIT_ERROR;
                    s3_quic_finalize_connection(((s3_quic_stream_t *)sc->data)->parent, 0,
                                                "sftp protocol violation");
                    return;
                }

                if (s3_ssh3_sftp_cli_finished(&s3_cli_sftp)) {
                    s3_cli_sftp_finish();
                    continue;
                }

                /* the replies woke the driver: the next train rides
                 * out at once, not on the tick */

                s3_cli_sftp_pump();

                continue;
            }

            s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the sftp unexpected message %llu",
                         (unsigned long long)type);
            s3_cli_rc = S3_CLI_EXIT_ERROR;
            s3_quic_finalize_connection(((s3_quic_stream_t *)sc->data)->parent, 0,
                                        "sftp unexpected message");
            return;
        }

        s3_cli_sftp_buf_len = (size_t)(end - pos);
        memmove(s3_cli_sftp_buf, pos, s3_cli_sftp_buf_len);

        if (s3_cli_verdict) {
            return;
        }
    }
}

/* === the -L forwards (the stage B) === */

/*
 * the -L spec of the URL form: tcp://[bind:]port/host/port, udp
 * likewise; the bind defaults to the loopback (the OpenSSH shape),
 * the target is the raw ipv4 the server dials (the wire extension
 * carries no names)
 */

/*
 * the bind side of a forward spec: the v4 literal, the bracketed v6
 * literal or the "*" wildcard (the listener binds it, the wire never
 * carries it); the port rides the caller value
 */

static s3_int_t
s3_cli_fwd_bind_parse(const char *host, size_t len, s3_cli_fwd_spec_t *spec)
{
    char text[128];
    char colon6[64];

    if (len == 0 || len >= sizeof(text)) {
        return S3_ERROR;
    }

    memcpy(text, host, len);
    text[len] = '\0';

    /* the "*" wildcard rides the any-bind of both families */

    if (strcmp(text, "*") == 0) {
        spec->bind_family = AF_INET;
        spec->bind_addr = htonl(INADDR_ANY);
        return S3_OK;
    }

    /* the bracketed ipv6: [::1] shape, the brackets strip */

    if (text[0] == '[') {

        size_t n = strlen(text);

        if (n < 2 || text[n - 1] != ']' || n - 2 >= sizeof(colon6)) {
            return S3_ERROR;
        }

        memcpy(colon6, text + 1, n - 2);
        colon6[n - 2] = '\0';

        {
            u_char v6[16];

            if (inet_pton(AF_INET6, colon6, v6) != 1) {
                return S3_ERROR;
            }

            spec->bind_family = AF_INET6;
            memcpy(spec->bind_v6, v6, 16);
        }

        return S3_OK;
    }

    {
        struct in_addr a;

        if (inet_pton(AF_INET, text, &a) != 1) {
            return S3_ERROR;
        }

        spec->bind_family = AF_INET;
        spec->bind_addr = (unsigned)a.s_addr;
    }

    return S3_OK;
}

/*
 * the -L local forward spec: the ssh2 canon [bind_address:]port:host:
 * hostport (TCP, repeatable, the bracketed v6 bind), the tcp:// scheme
 * head is the deprecated legacy alias, the udp:// head stays the
 * project extension (the datagram forwards); the target host is a v4
 * literal or a name resolved AF_INET client-side (the direct-tcp
 * target extension carries the raw ipv4)
 */

static s3_int_t
s3_cli_fwd_parse(const char *arg)
{
    s3_cli_fwd_spec_t *spec;
    const char        *s = arg;
    unsigned           kind = S3_CLI_FWD_TCP;
    unsigned           port, tport;

    if (strncmp(s, "tcp://", 6) == 0) {
        /* the legacy shape rides the same finalize, deprecated */

        s3_cli_note("ssh3: -L tcp:// is deprecated, use [bind:]port:host:hostport");
        s += 6;

    } else if (strncmp(s, "udp://", 6) == 0) {

        /* the project extension keeps its shape */

        s += 6;
        kind = S3_CLI_FWD_UDP;
    }

    if (kind == S3_CLI_FWD_UDP) {

        /* the legacy udp shape: [bind:]port/host/port */

        const char *slash, *slash2;
        char        authority[128], host[128];
        char       *colon;

        slash = strchr(s, '/');

        if (slash == NULL || slash == s || (size_t)(slash - s) >= sizeof(authority)) {
            fprintf(stderr, "ssh3: -L wants udp://[bind:]port/host/port\n");
            return S3_ERROR;
        }

        memcpy(authority, s, (size_t)(slash - s));
        authority[slash - s] = '\0';

        s = slash + 1;
        slash2 = strchr(s, '/');

        if (slash2 == NULL || slash2 == s || (size_t)(slash2 - s) >= sizeof(host) ||
            strlen(slash2 + 1) == 0 || strlen(slash2 + 1) > 5) {
            fprintf(stderr, "ssh3: -L wants udp://[bind:]port/host/port\n");
            return S3_ERROR;
        }

        memcpy(host, s, (size_t)(slash2 - s));
        host[slash2 - s] = '\0';

        colon = strchr(authority, ':');

        if (s3_cli_fwd_count >= S3_CLI_FWD_MAX) {
            fprintf(stderr, "ssh3: too many -L forwards\n");
            return S3_ERROR;
        }

        spec = &s3_cli_fwd_specs[s3_cli_fwd_count];

        memset(spec, 0, sizeof(*spec));

        spec->kind = S3_CLI_FWD_UDP;

        if (colon != NULL) {
            *colon = '\0';

            if (colon == authority ||
                s3_cli_fwd_bind_parse(authority, (size_t)(colon - authority), spec) != S3_OK) {
                fprintf(stderr, "ssh3: -L bind %s is not an address\n", authority);
                return S3_ERROR;
            }

            port = (unsigned)atoi(colon + 1);

        } else {
            spec->bind_family = AF_INET;
            spec->bind_addr = htonl(INADDR_LOOPBACK);
            port = (unsigned)atoi(authority);
        }

        if (port == 0 || port > 65535) {
            fprintf(stderr, "ssh3: -L bad bind port in %s\n", arg);
            return S3_ERROR;
        }

        spec->bind_port = port;

        {
            struct in_addr a;
            const char    *h6 = host;
            char           nobr[64];
            size_t         hl6 = strlen(host);
            unsigned       family = 0;

            /* the v6 literal rides raw or bracketed (the URI host may
             * keep the ssh2 brackets) */

            if (host[0] == '[' && hl6 >= 3 && host[hl6 - 1] == ']' && hl6 < sizeof(nobr)) {
                memcpy(nobr, host + 1, hl6 - 2);
                nobr[hl6 - 2] = '\0';
                h6 = nobr;
            }

            if (inet_pton(AF_INET, host, &a) == 1) {
                family = 4;
                spec->target_addr = (unsigned)a.s_addr;
                memcpy(spec->target_ip, &a, 4);

            } else if (inet_pton(AF_INET6, h6, spec->target_ip) == 1) {
                family = 6;
            }

            if (family == 0) {
                fprintf(stderr, "ssh3: -L target %s:%s is not an ipv4/ipv6 socket\n", host,
                        slash2 + 1);
                return S3_ERROR;
            }

            spec->target_family = family;
        }

        tport = (unsigned)atoi(slash2 + 1);

        if (tport == 0 || tport > 65535) {
            fprintf(stderr, "ssh3: -L target %s:%s is not an ipv4 socket\n", host, slash2 + 1);
            return S3_ERROR;
        }

        spec->target_port = tport;
        snprintf(spec->text, sizeof(spec->text), "%s", arg);

        s3_cli_fwd_count++;

        return S3_OK;
    }

    /*
     * the canon (and the deprecated tcp:// through it): the colons
     * split outside the brackets, the bind side brackets v6
     */

    {

        const char *cpos[3];
        unsigned    ncol = 0;
        unsigned    in_brackets = 0;
        const char *p = s;
        const char *bind_f = NULL, *port_f, *host_f, *tport_f;
        size_t      bind_len = 0, port_len, host_len, tport_len;

        while (*p != '\0') {

            if (*p == '[') {
                in_brackets = 1;

            } else if (*p == ']') {
                in_brackets = 0;

            } else if (*p == ':' && !in_brackets) {

                if (ncol >= 3) {
                    fprintf(stderr, "ssh3: -L wants [bind:]port:host:hostport\n");
                    return S3_ERROR;
                }

                cpos[ncol++] = p;
            }

            p++;
        }

        if (ncol == 2) {

            /* port:host:hostport, the loopback bind implied */

            port_f = s;
            port_len = (size_t)(cpos[0] - s);
            host_f = cpos[0] + 1;
            host_len = (size_t)(cpos[1] - cpos[0] - 1);
            tport_f = cpos[1] + 1;
            tport_len = strlen(tport_f);

        } else if (ncol == 3) {

            /* bind:port:host:hostport */

            bind_f = s;
            bind_len = (size_t)(cpos[0] - s);
            port_f = cpos[0] + 1;
            port_len = (size_t)(cpos[1] - cpos[0] - 1);
            host_f = cpos[1] + 1;
            host_len = (size_t)(cpos[2] - cpos[1] - 1);
            tport_f = cpos[2] + 1;
            tport_len = strlen(tport_f);

        } else {
            fprintf(stderr, "ssh3: -L wants [bind:]port:host:hostport\n");
            return S3_ERROR;
        }

        /* the port fields: decimal digits only, the uint16 range */

        port = 0;

        {

            size_t k;

            for (k = 0; k < port_len; k++) {

                if (port_f[k] < '0' || port_f[k] > '9' || port > 6553) {
                    port = 0;
                    break;
                }

                port = port * 10 + (unsigned)(port_f[k] - '0');
            }

            if (k != port_len || port == 0 || port > 65535) {
                fprintf(stderr, "ssh3: -L bad bind port in %s\n", arg);
                return S3_ERROR;
            }
        }

        tport = 0;

        {

            size_t k;

            for (k = 0; k < tport_len; k++) {

                if (tport_f[k] < '0' || tport_f[k] > '9' || tport > 6553) {
                    tport = 0;
                    break;
                }

                tport = tport * 10 + (unsigned)(tport_f[k] - '0');
            }

            if (k != tport_len || tport == 0 || tport > 65535) {
                fprintf(stderr, "ssh3: -L bad target port in %s\n", arg);
                return S3_ERROR;
            }
        }

        if (s3_cli_fwd_count >= S3_CLI_FWD_MAX) {
            fprintf(stderr, "ssh3: too many -L forwards\n");
            return S3_ERROR;
        }

        spec = &s3_cli_fwd_specs[s3_cli_fwd_count];

        memset(spec, 0, sizeof(*spec));

        spec->kind = S3_CLI_FWD_TCP;

        /* the bind side: absent keeps the loopback */

        if (bind_f == NULL) {
            spec->bind_family = AF_INET;
            spec->bind_addr = htonl(INADDR_LOOPBACK);

        } else if (s3_cli_fwd_bind_parse(bind_f, bind_len, spec) != S3_OK) {
            fprintf(stderr, "ssh3: -L bind is not an address: %.*s\n", (int)bind_len, bind_f);
            return S3_ERROR;
        }

        spec->bind_port = port;

        /* the target host: a v4/v6 literal or a name resolved
         * AF_UNSPEC (the family rides the wire target, the v6 hop
         * chains dial the same shape) */

        {

            struct addrinfo hints, *res = NULL;
            char            thtext[128];

            if (host_len == 0 || host_len >= sizeof(thtext)) {
                fprintf(stderr, "ssh3: -L bad target host in %s\n", arg);
                return S3_ERROR;
            }

            memcpy(thtext, host_f, host_len);
            thtext[host_len] = '\0';

            /* the ssh2 bracket canon: the target host may arrive as
             * [::1], the resolvers want the bare address */

            if (thtext[0] == '[') {
                size_t tl = strlen(thtext);

                if (tl >= 2 && thtext[tl - 1] == ']') {
                    memmove(thtext, thtext + 1, tl - 2);
                    thtext[tl - 2] = '\0';
                }
            }

            memset(&hints, 0, sizeof(hints));
            hints.ai_family = AF_UNSPEC;
            hints.ai_socktype = SOCK_DGRAM;

            if (inet_pton(AF_INET, thtext, &spec->target_addr) == 1) {
                spec->target_family = 4;
                memcpy(spec->target_ip, &spec->target_addr, 4);

            } else if (inet_pton(AF_INET6, thtext, spec->target_ip) == 1) {
                spec->target_family = 6;

            } else if (getaddrinfo(thtext, NULL, &hints, &res) == 0 && res != NULL) {

                if (res->ai_family == AF_INET6) {
                    struct sockaddr_in6 *sa6 = (struct sockaddr_in6 *)res->ai_addr;

                    spec->target_family = 6;
                    memcpy(spec->target_ip, &sa6->sin6_addr, 16);

                } else {
                    struct sockaddr_in *sa = (struct sockaddr_in *)res->ai_addr;

                    spec->target_family = 4;
                    spec->target_addr = sa->sin_addr.s_addr;
                    memcpy(spec->target_ip, &sa->sin_addr, 4);
                }

                freeaddrinfo(res);

            } else {
                fprintf(stderr, "ssh3: the -L target %s resolves nowhere\n", thtext);
                return S3_ERROR;
            }
        }

        spec->target_port = tport;
        snprintf(spec->text, sizeof(spec->text), "%s", arg);

        s3_cli_fwd_count++;
    }

    return S3_OK;
}

/*
 * the -D dynamic forward spec: [bind:]port, the bind defaults to the
 * loopback (the ssh2 shape, repeatable); the listener speaks the
 * SOCKS5 CONNECT (the SOCKS4 fallback) and bridges every request
 * target into the direct-tcp channels of the same conversation
 */

static s3_int_t
s3_cli_socks_parse(const char *arg)
{
    s3_cli_fwd_spec_t *spec;
    const char        *colon = NULL, *p = arg;
    unsigned           in_brackets = 0, port;

    while (*p != '\0') {

        if (*p == '[') {
            in_brackets = 1;

        } else if (*p == ']') {
            in_brackets = 0;

        } else if (*p == ':' && !in_brackets) {
            colon = p;
            break;
        }

        p++;
    }

    if (s3_cli_fwd_count >= S3_CLI_FWD_MAX) {
        fprintf(stderr, "ssh3: too many -D forwards\n");
        return S3_ERROR;
    }

    spec = &s3_cli_fwd_specs[s3_cli_fwd_count];

    memset(spec, 0, sizeof(*spec));

    spec->kind = S3_CLI_FWD_SOCKS;

    if (colon != NULL) {

        if (s3_cli_fwd_bind_parse(arg, (size_t)(colon - arg), spec) != S3_OK) {
            fprintf(stderr, "ssh3: -D bind is not an address: %.*s\n", (int)(colon - arg), arg);
            return S3_ERROR;
        }

        port = (unsigned)atoi(colon + 1);

    } else {
        spec->bind_family = AF_INET;
        spec->bind_addr = htonl(INADDR_LOOPBACK);
        port = (unsigned)atoi(arg);
    }

    if (port == 0 || port > 65535) {
        fprintf(stderr, "ssh3: -D bad port in %s\n", arg);
        return S3_ERROR;
    }

    spec->bind_port = port;

    snprintf(spec->text, sizeof(spec->text), "socks://%s", arg);

    s3_cli_fwd_count++;

    return S3_OK;
}

/*
 * the listeners of the -L specs: the tcp ones listen and register the
 * accept reads, the udp ones bind and register the datagram reads
 */

static s3_int_t
s3_cli_fwd_listeners_start(void)
{
    unsigned i;

    for (i = 0; i < s3_cli_fwd_count; i++) {

        s3_cli_fwd_spec_t *spec = &s3_cli_fwd_specs[i];
        SOCKET             fd;
        s3_connection_t   *c;
        unsigned           is_stream = (spec->kind != S3_CLI_FWD_UDP);
        int                af = (spec->bind_family == AF_INET6) ? AF_INET6 : AF_INET;

        fd = (is_stream) ? socket(af, SOCK_STREAM, 0) : socket(af, SOCK_DGRAM, 0);

        if (fd == INVALID_SOCKET) {
            s3_log_error(S3_LOG_ERR, &s3_cli_log, s3_socket_errno, "socket() failed for %s",
                         spec->text);
            return S3_ERROR;
        }

        if (af == AF_INET6) {

            struct sockaddr_in6 sa6;

            memset(&sa6, 0, sizeof(sa6));

            sa6.sin6_family = AF_INET6;
            sa6.sin6_port = htons((u_short)spec->bind_port);
            memcpy(&sa6.sin6_addr, spec->bind_v6, 16);

            if (bind(fd, (struct sockaddr *)&sa6, sizeof(sa6)) != 0) {
                s3_log_error(S3_LOG_ERR, &s3_cli_log, s3_socket_errno, "bind() failed for %s",
                             spec->text);
                closesocket(fd);
                return S3_ERROR;
            }

        } else {

            struct sockaddr_in sa;

            memset(&sa, 0, sizeof(sa));

            sa.sin_family = AF_INET;
            sa.sin_addr.s_addr = spec->bind_addr;
            sa.sin_port = htons((u_short)spec->bind_port);

            if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
                s3_log_error(S3_LOG_ERR, &s3_cli_log, s3_socket_errno, "bind() failed for %s",
                             spec->text);
                closesocket(fd);
                return S3_ERROR;
            }
        }

        if (is_stream && listen(fd, 8) != 0) {
            s3_log_error(S3_LOG_ERR, &s3_cli_log, s3_socket_errno, "listen() failed for %s",
                         spec->text);
            closesocket(fd);
            return S3_ERROR;
        }

        if (s3_nonblocking(fd) != S3_OK) {
            closesocket(fd);
            return S3_ERROR;
        }

        c = s3_get_connection(&s3_cli_ctx, fd);

        if (c == NULL) {
            closesocket(fd);
            return S3_ERROR;
        }

        c->read->handler = (spec->kind == S3_CLI_FWD_UDP)     ? s3_cli_fwd_udp_local_read
                           : (spec->kind == S3_CLI_FWD_SOCKS) ? s3_cli_fwd_socks_accept
                                                              : s3_cli_fwd_tcp_accept;
        c->read->data = c; /* the select module contract: data is the conn */

        /* the spec index rides the free data of the raw connection */

        c->data = (void *)(uintptr_t)i;

        c->read->active = 1;

        if (s3_event_actions.add_event(c->read, S3_READ_EVENT, 0) != S3_OK) {
            closesocket(fd);
            return S3_ERROR;
        }

        if (is_stream) {
            s3_cli_fwd_listen[i] = fd;

        } else {
            s3_cli_fwd_udp[i].used = 1;
            s3_cli_fwd_udp[i].fd = fd;
            s3_cli_fwd_udp[i].evc = c;
        }

        s3_log_error(S3_LOG_INFO, &s3_cli_log, 0, "forwarding %s", spec->text);
    }

    return S3_OK;
}

/* the parked buffer growth of the bridges (16 KiB steps) */

static s3_int_t
s3_cli_fwd_park_grow(u_char **buf, size_t *cap, size_t need)
{
    u_char *grown;
    size_t  want = *cap ? *cap : 16384;

    if (need <= *cap) {
        return S3_OK;
    }

    while (want < need) {
        want += 16384;
    }

    grown = realloc(*buf, want);

    if (grown == NULL) {
        return S3_ERROR;
    }

    *buf = grown;
    *cap = want;

    return S3_OK;
}

/* the full drop of one bridge: the socket and the channel go, the
 * slot returns to the accept budget */

static void
s3_cli_fwd_tcp_drop(s3_cli_fwd_tcp_conn_t *fc)
{
    if (fc->dead) {
        return;
    }

    fc->dead = 1;

    if (fc->evc != NULL) {
        s3_close_connection(fc->evc);
        fc->evc = NULL;
        fc->fd = INVALID_SOCKET; /* the close_connection owns the fd already */
    }

    if (fc->fd != INVALID_SOCKET) {
        closesocket(fc->fd);
        fc->fd = INVALID_SOCKET;
    }

    if (fc->chan != NULL) {

        /* the quic stream ops ride the live connection only: the
         * idle close tears the streams down first, the cleanup of
         * the dead stream state would deref it */

        if (s3_cli_conn != NULL && s3_quic_get_connection(s3_cli_conn) != NULL) {
            (void)s3_quic_shutdown_stream(fc->chan, S3_RDWR_SHUTDOWN);
            s3_close_connection(fc->chan);
        }

        fc->chan = NULL;
    }

    /* the frame dies with the conn pool; the growing accumulators
     * stay the malloc/realloc kind and free pointwise */

    free(fc->chan_acc);
    free(fc->to_chan);
    free(fc->to_local);

    fc->chan_acc = NULL;
    fc->to_chan = NULL;
    fc->to_local = NULL;

    if (fc->pool != NULL) {
        s3_destroy_pool(fc->pool);
        fc->pool = NULL;
    }

    fc->used = 0;
}

/*
 * the parked drains of one bridge: the direct-tcp header first, the
 * 94 frame tail, the parked payload of the local direction; the tick
 * and the write events call it
 */

static void
s3_cli_fwd_tcp_flush(s3_cli_fwd_tcp_conn_t *fc)
{
    ssize_t m;

    if (fc->dead) {
        return;
    }

    /* the parked header of the channel */

    if (fc->chan != NULL && !fc->hdr_sent && fc->hdr_len > 0) {

        m = s3_quic_stream_send(fc->chan, fc->hdr, fc->hdr_len);

        if (m == (ssize_t)S3_AGAIN) {
            return;
        }

        if (m <= 0) {
            s3_cli_fwd_tcp_drop(fc);
            return;
        }

        fc->hdr_sent = 1;
    }

    /* the payload into the channel: the 94 frames under the channel
     * maxPacketSize, a partial send parks the tail; the frames ride
     * behind the 91 confirmation (the header goes at once) */

    while (fc->chan != NULL && fc->chan_fin == 0 && fc->confirmed &&
           (fc->to_chan_len > 0 || fc->frame_sent < fc->frame_total)) {

        if (fc->frame_sent == fc->frame_total) {

            size_t chunk = s3_ssh3_channel_chunk_size(
                fc->peer_mps ? fc->peer_mps : S3_CLI_CHANNEL_MAX_PACKET, 0);

            if (chunk > fc->to_chan_len) {
                chunk = fc->to_chan_len;
            }

            /* the frame of the chunk: the compressed form when the
             * peer can decode it, the plain one otherwise (the
             * compression of the channel body, PLAN.md 9, B8) */

            if (s3_ssh3_frame_data_build(fc->frame, S3_CLI_FWD_FRAME, &fc->frame_total,
                                         s3_cli_compress_enc, fc->to_chan, chunk, NULL) != S3_OK) {
                s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the forward frame does not fit");
                s3_cli_rc = S3_CLI_EXIT_ERROR;
                s3_quic_finalize_connection(((s3_quic_stream_t *)fc->chan->data)->parent, 0,
                                            "the forward frame does not fit");
                return;
            }

            fc->frame_sent = 0;

            memmove(fc->to_chan, fc->to_chan + chunk, fc->to_chan_len - chunk);
            fc->to_chan_len -= chunk;
        }

        m = s3_quic_stream_send(fc->chan, fc->frame + fc->frame_sent,
                                fc->frame_total - fc->frame_sent);

        if (m == (ssize_t)S3_AGAIN) {
            return;
        }

        if (m <= 0) {
            s3_cli_fwd_tcp_drop(fc);
            return;
        }

        fc->frame_sent += (size_t)m;
    }

    /* the local eof rides after the park: the fin cannot jump the
     * queued payload (the quic layer marks the stream DATA_SENT at
     * once, the parked bytes would die behind it) */

    if (fc->local_eof && !fc->chan_fin_sent && fc->chan != NULL && fc->to_chan_len == 0 &&
        fc->frame_sent == fc->frame_total) {
        (void)s3_quic_shutdown_stream(fc->chan, S3_WRITE_SHUTDOWN);
        fc->chan_fin_sent = 1;
    }

    /* the parked payload into the local socket */

    while (!fc->dead && fc->to_local_len > 0) {

        int n = (int)send(fc->fd, (const char *)fc->to_local, (int)fc->to_local_len, 0);

        if (n > 0) {
            memmove(fc->to_local, fc->to_local + n, fc->to_local_len - (size_t)n);
            fc->to_local_len -= (size_t)n;
            continue;
        }

        /* the local socket still blocks, the tick retries */

        break;
    }
}

/*
 * the channel reader of one bridge: the 91 confirms (the parked
 * payload rides), the 94 payloads go to the local socket; the fin
 * half-closes the local write side
 */

static void
s3_cli_fwd_tcp_chan_read(s3_event_t *ev)
{
    s3_cli_fwd_tcp_conn_t *fc = ev->data;

    if (fc->dead) {
        return;
    }

    for (;;) {

        ssize_t n;

        if (fc->chan_acc_len == fc->chan_acc_cap) {

            size_t  cap;
            u_char *grown;

            /* the accumulator bound: a full buffer with no complete
             * frame inside is a peer trickling bytes */

            if (fc->chan_acc_cap >= S3_CLI_FWD_PARK_MAX) {
                s3_cli_fwd_tcp_drop(fc);
                return;
            }

            cap = fc->chan_acc_cap + 262144;

            grown = realloc(fc->chan_acc, cap);

            if (grown == NULL) {
                s3_cli_fwd_tcp_drop(fc);
                return;
            }

            fc->chan_acc = grown;
            fc->chan_acc_cap = cap;
        }

        n = fc->chan->recv(fc->chan, fc->chan_acc + fc->chan_acc_len,
                           fc->chan_acc_cap - fc->chan_acc_len);

        if (n == (ssize_t)S3_AGAIN) {
            return;
        }

        if (n == 0) {

            /* the server fin: the target closed the write side, the
             * local write side closes (the half-close) */

            fc->chan_fin = 1;

            (void)shutdown(fc->fd, SD_SEND);

            if (fc->local_eof) {
                s3_cli_fwd_tcp_drop(fc);
            }

            return;
        }

        if (n < 0) {
            s3_cli_fwd_tcp_drop(fc);
            return;
        }

        fc->chan_acc_len += (size_t)n;

        {
            const u_char *pos = fc->chan_acc;
            const u_char *end = fc->chan_acc + fc->chan_acc_len;

            while (pos < end) {

                const u_char *msg = pos;
                uint64_t      type;

                if (s3_ssh3_parse_varint(&pos, end, &type) != S3_OK) {
                    pos = msg;
                    break;
                }

                if (type == S3_SSH3_MSG_CHANNEL_OPEN_CONFIRMATION) {

                    s3_ssh3_msg_open_confirmation_t conf;

                    if (fc->confirmed) {
                        s3_cli_fwd_tcp_drop(fc);
                        return;
                    }

                    if (s3_ssh3_msg_parse_open_confirmation(&pos, end, &conf) != S3_OK) {
                        pos = msg;
                        break;
                    }

                    fc->peer_mps = conf.max_packet_size;
                    fc->confirmed = 1;

                    /* the confirmation opens the pump: the parked
                     * payload rides at once */

                    s3_cli_fwd_tcp_flush(fc);

                    if (fc->dead) {
                        return;
                    }

                    continue;
                }

                if (type == S3_SSH3_MSG_CHANNEL_DATA ||
                    type == S3_SSH3_MSG_CHANNEL_DATA_COMPRESSED) {

                    s3_str_t data;
                    size_t   off = 0;
                    s3_int_t rc;

                    if (!fc->confirmed) {
                        s3_cli_fwd_tcp_drop(fc);
                        return;
                    }

                    rc = s3_ssh3_frame_data_parse(&pos, end, type, s3_ssh3_compress_available(),
                                                  s3_cli_compress_dec, s3_cli_fwd_plain,
                                                  sizeof(s3_cli_fwd_plain), &data);

                    if (rc == S3_ERROR) {
                        pos = msg;
                        break;
                    }

                    if (rc != S3_OK) {
                        s3_log_error(S3_LOG_ERR, &s3_cli_log, 0,
                                     "the forward payload does not decode");
                        s3_cli_rc = S3_CLI_EXIT_ERROR;
                        s3_quic_finalize_connection(((s3_quic_stream_t *)fc->chan->data)->parent, 0,
                                                    "the forward payload decode error");
                        return;
                    }

                    /* the payload parks or rides the local socket */

                    while (off < data.len) {

                        int m = (int)send(fc->fd, (const char *)data.data + off,
                                          (int)(data.len - off), 0);

                        if (m > 0) {
                            off += (size_t)m;
                            continue;
                        }

                        /* the local socket blocked: the rest parks */

                        if (fc->to_local_len + (data.len - off) > S3_CLI_FWD_PARK_MAX) {
                            s3_cli_fwd_tcp_drop(fc);
                            return;
                        }

                        if (s3_cli_fwd_park_grow(&fc->to_local, &fc->to_local_cap,
                                                 fc->to_local_len + (data.len - off)) != S3_OK) {
                            s3_cli_fwd_tcp_drop(fc);
                            return;
                        }

                        memcpy(fc->to_local + fc->to_local_len, data.data + off, data.len - off);
                        fc->to_local_len += data.len - off;
                        off = data.len;
                    }

                    continue;
                }

                /* the other channel messages do not exist here */

                s3_cli_fwd_tcp_drop(fc);
                return;
            }

            fc->chan_acc_len = (size_t)(end - pos);
            memmove(fc->chan_acc, pos, fc->chan_acc_len);
        }

        if (fc->dead) {
            return;
        }
    }
}

/*
 * the local reader of one bridge: the socket bytes wrap into the 94
 * frames, the eof sends the channel fin (the half-close)
 */

static void
s3_cli_fwd_tcp_local_read(s3_event_t *ev)
{
    s3_connection_t       *c = ev->data;
    s3_cli_fwd_tcp_conn_t *fc = (s3_cli_fwd_tcp_conn_t *)c->data;
    u_char                 buf[S3_CLI_FWD_CHUNK];

    if (fc->dead || fc->local_eof) {
        return;
    }

    for (;;) {

        int n = recv(fc->fd, (char *)buf, sizeof(buf), 0);

        if (n > 0) {

            if (fc->to_chan_len + (size_t)n > S3_CLI_FWD_PARK_MAX) {
                s3_cli_fwd_tcp_drop(fc);
                return;
            }

            if (s3_cli_fwd_park_grow(&fc->to_chan, &fc->to_chan_cap, fc->to_chan_len + (size_t)n) !=
                S3_OK) {
                s3_cli_fwd_tcp_drop(fc);
                return;
            }

            memcpy(fc->to_chan + fc->to_chan_len, buf, (size_t)n);
            fc->to_chan_len += (size_t)n;

            s3_cli_fwd_tcp_flush(fc);

            if (fc->dead) {
                return;
            }

            continue;
        }

        if (n == 0 || s3_socket_errno != S3_EAGAIN) {

            /* the eof or a broken local socket: the fin rides the
             * channel when the parked payload drained (the quic fin
             * jumps the queue otherwise, the parked bytes die) */

            fc->local_eof = 1;

            (void)s3_event_actions.del_event(fc->evc->read, S3_READ_EVENT, 0);

            if (fc->chan != NULL && fc->to_chan_len == 0 && fc->frame_sent == fc->frame_total) {
                (void)s3_quic_shutdown_stream(fc->chan, S3_WRITE_SHUTDOWN);
                fc->chan_fin_sent = 1;
            }

            if (fc->chan_fin) {
                s3_cli_fwd_tcp_drop(fc);
            }

            return;
        }

        /* WSAEWOULDBLOCK: done for now */

        return;
    }
}

/*
 * the accept of a tcp listener: one bridge per accepted socket, the
 * direct-tcp header with the target extension rides at once
 */

/*
 * the direct-tcp channel open of one bridge conn: the header and the
 * target extension build once, the send parks on the write readiness
 * (the per-conn target: the -L spec names it, the -D socks request
 * does)
 */

static s3_int_t
s3_cli_fwd_conn_open(s3_cli_fwd_tcp_conn_t *fc, unsigned t_family, const u_char *t_ip,
                     unsigned t_port)
{
    s3_ssh3_channel_t        h;
    s3_ssh3_forward_target_t t;
    u_char                  *p;
    ssize_t                  m;

    fc->chan = s3_quic_open_stream(s3_cli_conn, 1);

    if (fc->chan == NULL) {
        return S3_ERROR;
    }

    /* the fixed-size frame rides the conn pool (the canon: it dies
     * with the conn); the growing accumulators stay the
     * malloc/realloc/free kind - the pool does not fit the growth */

    if (fc->pool == NULL) {
        fc->pool = s3_create_pool(S3_DEFAULT_POOL_SIZE, &s3_cli_log);
    }

    if (fc->pool == NULL) {
        return S3_ERROR;
    }

    fc->frame = s3_palloc(fc->pool, S3_CLI_FWD_FRAME);

    if (fc->frame == NULL) {
        return S3_ERROR;
    }

    memset(&h, 0, sizeof(h));

    h.conversation_stream_id = s3_cli_conv_id;
    h.max_packet_size = S3_CLI_CHANNEL_MAX_PACKET;
    h.type.data = (u_char *)S3_SSH3_CHANNEL_TYPE_DIRECT_TCP;
    h.type.len = strlen(S3_SSH3_CHANNEL_TYPE_DIRECT_TCP);

    t.family = t_family;
    t.ip_len = (t_family == 6) ? 16 : 4;
    memcpy(t.ip, t_ip, t.ip_len);
    t.port = (uint16_t)t_port;

    p = fc->hdr;
    p = (u_char *)s3_ssh3_channel_build_header(p, &h);
    p = s3_ssh3_forward_build_target(p, &t);

    fc->hdr_len = (size_t)(p - fc->hdr);

    m = s3_quic_stream_send(fc->chan, fc->hdr, fc->hdr_len);

    if (m == (ssize_t)S3_AGAIN) {

        /* the tiny header parks, the flush retries */

    } else if (m <= 0) {
        return S3_ERROR;

    } else {
        fc->hdr_sent = 1;
    }

    return S3_OK;
}

static void
s3_cli_fwd_tcp_accept(s3_event_t *ev)
{
    s3_connection_t       *lc = ev->data;
    unsigned               spec = (unsigned)(uintptr_t)lc->data;
    s3_cli_fwd_tcp_conn_t *fc = NULL;
    unsigned               k;

    for (;;) {

        SOCKET             fd;
        struct sockaddr_in peer;
        socklen_t          plen = sizeof(peer);
        s3_connection_t   *c;

        fd = accept(s3_cli_fwd_listen[spec], (struct sockaddr *)&peer, &plen);

        if (fd == INVALID_SOCKET) {

            /* WSAEWOULDBLOCK or a transient: the next event retries */

            return;
        }

        for (k = 0; k < S3_CLI_FWD_TCP_CONNS; k++) {

            if (!s3_cli_fwd_conns[k].used) {
                fc = &s3_cli_fwd_conns[k];
                break;
            }
        }

        if (fc == NULL) {

            /* the bridge budget is out: the socket refuses */

            closesocket(fd);
            continue;
        }

        if (s3_nonblocking(fd) != S3_OK) {
            closesocket(fd);
            continue;
        }

        c = s3_get_connection(&s3_cli_ctx, fd);

        if (c == NULL) {
            closesocket(fd);
            continue;
        }

        memset(fc, 0, sizeof(*fc));

        fc->used = 1;
        fc->spec = spec;
        fc->fd = fd;
        fc->evc = c;

        if (s3_cli_fwd_conn_open(fc, s3_cli_fwd_specs[spec].target_family,
                                 s3_cli_fwd_specs[spec].target_ip,
                                 s3_cli_fwd_specs[spec].target_port) != S3_OK) {
            s3_cli_fwd_tcp_drop(fc);
            continue;
        }

        fc->chan->read->handler = s3_cli_fwd_tcp_chan_read;
        fc->chan->read->data = fc;
        fc->chan->read->active = 1;

        c->read->handler = s3_cli_fwd_tcp_local_read;
        c->read->data = c; /* the select module contract: data is the conn */
        c->data = fc;      /* the bridge rides the free data of the raw conn */
        c->read->active = 1;

        if (s3_event_actions.add_event(c->read, S3_READ_EVENT, 0) != S3_OK) {
            s3_cli_fwd_tcp_drop(fc);
            continue;
        }
    }
}

/*
 * the -D socks accept: the same conn budget and local setup as the
 * -L accept, the channel opens only after the SOCKS handshake names
 * the target (RFC 1928, the CONNECT command; the SOCKS4 request is
 * the fallback shape)
 */

static void
s3_cli_fwd_socks_accept(s3_event_t *ev)
{
    s3_connection_t       *lc = ev->data;
    unsigned               spec = (unsigned)(uintptr_t)lc->data;
    s3_cli_fwd_tcp_conn_t *fc = NULL;
    unsigned               k;

    for (;;) {

        SOCKET             fd;
        struct sockaddr_in peer;
        socklen_t          plen = sizeof(peer);
        s3_connection_t   *c;

        fd = accept(s3_cli_fwd_listen[spec], (struct sockaddr *)&peer, &plen);

        if (fd == INVALID_SOCKET) {
            return;
        }

        for (k = 0; k < S3_CLI_FWD_TCP_CONNS; k++) {

            if (!s3_cli_fwd_conns[k].used) {
                fc = &s3_cli_fwd_conns[k];
                break;
            }
        }

        if (fc == NULL) {
            closesocket(fd);
            continue;
        }

        if (s3_nonblocking(fd) != S3_OK) {
            closesocket(fd);
            continue;
        }

        c = s3_get_connection(&s3_cli_ctx, fd);

        if (c == NULL) {
            closesocket(fd);
            continue;
        }

        memset(fc, 0, sizeof(*fc));

        fc->used = 1;
        fc->spec = spec;
        fc->fd = fd;
        fc->evc = c;
        fc->socks = 1;
        fc->socks_step = S3_CLI_SOCKS_STEP_GREET;

        c->read->handler = s3_cli_fwd_socks_local_read;
        c->read->data = c;
        c->data = fc;
        c->read->active = 1;

        if (s3_event_actions.add_event(c->read, S3_READ_EVENT, 0) != S3_OK) {
            s3_cli_fwd_tcp_drop(fc);
            continue;
        }
    }
}

/* the socks failure reply of the v5 shape (the code rides the
 * RFC 1928 table), the conn drops after it */

static void
s3_cli_fwd_socks_fail(s3_cli_fwd_tcp_conn_t *fc, u_char code)
{
    u_char reply[8] = {5, 0, 0, 1, 0, 0, 0, 0};

    reply[1] = code;

    (void)send(fc->fd, (const char *)reply, sizeof(reply), 0);
    fc->dead = 1;
}

/* the socks success reply: the v5 form rides a zero bind addr, the
 * v4 form the granted port and the target ip */

static void
s3_cli_fwd_socks_ok(s3_cli_fwd_tcp_conn_t *fc, unsigned v4)
{
    u_char reply[10];

    memset(reply, 0, sizeof(reply));

    reply[0] = 0;
    reply[1] = 0x5a;
    reply[2] = (u_char)((fc->t_port >> 8) & 0xff);
    reply[3] = (u_char)(fc->t_port & 0xff);
    reply[4] = (u_char)(v4 & 0xff);
    reply[5] = (u_char)((v4 >> 8) & 0xff);
    reply[6] = (u_char)((v4 >> 16) & 0xff);
    reply[7] = (u_char)((v4 >> 24) & 0xff);

    (void)send(fc->fd, (const char *)reply, 8, 0);
}

/* the v5 success reply of the CONNECT (RFC 1928): the BND rides the
 * zero address of the target family (ATYP 1/4) - the clients read
 * the bound port only */

static void
s3_cli_fwd_socks_ok5(s3_cli_fwd_tcp_conn_t *fc)
{
    u_char reply[22];

    memset(reply, 0, sizeof(reply));

    reply[0] = 5;
    reply[3] = (fc->t_family == 6) ? 4 : 1;

    (void)send(fc->fd, (const char *)reply, (fc->t_family == 6) ? 22 : 10, 0);
}

/* the client-side resolve of the socks target (the wire rides the
 * raw ip bytes of either family, the names never cross the channel) */

static s3_int_t
s3_cli_fwd_socks_resolve(s3_cli_fwd_tcp_conn_t *fc, const char *host)
{
    struct addrinfo     hints, *res = NULL;
    struct sockaddr_in  sa4;
    struct sockaddr_in6 sa6;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;

    if (inet_pton(AF_INET, host, &sa4.sin_addr) == 1) {
        fc->t_family = 4;
        memcpy(fc->t_ip, &sa4.sin_addr, 4);
        return S3_OK;
    }

    if (inet_pton(AF_INET6, host, &sa6.sin6_addr) == 1) {
        fc->t_family = 6;
        memcpy(fc->t_ip, &sa6.sin6_addr, 16);
        return S3_OK;
    }

    if (getaddrinfo(host, NULL, &hints, &res) != 0 || res == NULL) {
        return S3_ERROR;
    }

    if (res->ai_family == AF_INET6 && res->ai_addrlen >= sizeof(sa6)) {

        memcpy(&sa6, res->ai_addr, sizeof(sa6));
        fc->t_family = 6;
        memcpy(fc->t_ip, &sa6.sin6_addr, 16);

    } else if (res->ai_addrlen >= sizeof(sa4)) {

        memcpy(&sa4, res->ai_addr, sizeof(sa4));
        fc->t_family = 4;
        memcpy(fc->t_ip, &sa4.sin_addr, 4);

    } else {
        freeaddrinfo(res);
        return S3_ERROR;
    }

    freeaddrinfo(res);

    return S3_OK;
}

/*
 * the socks handshake pump: the greeting and the request parse out
 * of the accumulated bytes, the bridge arms once the target names
 * (the direct-tcp channel rides the same conn_open the -L shapes)
 */

static void
s3_cli_fwd_socks_local_read(s3_event_t *ev)
{
    s3_connection_t       *c = ev->data;
    s3_cli_fwd_tcp_conn_t *fc = c->data;

    for (;;) {

        ssize_t n;

        n = recv(fc->fd, (char *)fc->socks_buf + fc->socks_len,
                 sizeof(fc->socks_buf) - fc->socks_len, 0);

        if (n < 0) {

            if (s3_socket_errno == S3_EAGAIN) {
                return;
            }

            s3_cli_fwd_tcp_drop(fc);
            return;
        }

        if (n == 0) {
            s3_cli_fwd_tcp_drop(fc);
            return;
        }

        fc->socks_len += (size_t)n;

        if (fc->socks_step == S3_CLI_SOCKS_STEP_GREET) {

            /* the v5 greeting: VER NMETHODS METHODS, the no-auth
             * method answers; the v4 request (VER 4) skips straight
             * to the fallback parse */

            if (fc->socks_len < 2) {
                return;
            }

            if (fc->socks_buf[0] == 4) {
                fc->socks_step = S3_CLI_SOCKS_STEP_V4;
                continue;
            }

            if (fc->socks_buf[0] != 5) {
                s3_cli_fwd_socks_fail(fc, 1);
                s3_cli_fwd_tcp_drop(fc);
                return;
            }

            if (fc->socks_len < (size_t)(2 + fc->socks_buf[1])) {
                return;
            }

            {
                u_char reply[2] = {5, 0};

                (void)send(fc->fd, (const char *)reply, sizeof(reply), 0);
            }

            fc->socks_len = 0;
            fc->socks_step = S3_CLI_SOCKS_STEP_REQ;
            return;

        } else if (fc->socks_step == S3_CLI_SOCKS_STEP_REQ) {

            /* the v5 request: VER CMD RSV ATYP ADDR PORT, the
             * CONNECT only; the ipv4, the domain and the ipv6 atyp
             * parse (the ipv6 target refuses, the wire rides v4) */

            u_char  atyp;
            size_t  need;
            char    host[64];
            u_short port;

            if (fc->socks_len < 4) {
                return;
            }

            if (fc->socks_buf[0] != 5) {
                s3_cli_fwd_socks_fail(fc, 1);
                s3_cli_fwd_tcp_drop(fc);
                return;
            }

            if (fc->socks_buf[1] != 1) {
                s3_cli_fwd_socks_fail(fc, 7); /* the command not supported */
                s3_cli_fwd_tcp_drop(fc);
                return;
            }

            atyp = fc->socks_buf[3];

            if (atyp == 1) {
                need = 4 + 4 + 2;

                if (fc->socks_len < need) {
                    return;
                }

                snprintf(host, sizeof(host), "%u.%u.%u.%u", (unsigned)fc->socks_buf[4],
                         (unsigned)fc->socks_buf[5], (unsigned)fc->socks_buf[6],
                         (unsigned)fc->socks_buf[7]);

            } else if (atyp == 3) {

                u_char dlen = fc->socks_buf[4];

                need = 4 + 1 + (size_t)dlen + 2;

                if (fc->socks_len < need) {
                    return;
                }

                if (dlen == 0 || dlen >= sizeof(host)) {
                    s3_cli_fwd_socks_fail(fc, 1);
                    s3_cli_fwd_tcp_drop(fc);
                    return;
                }

                memcpy(host, fc->socks_buf + 5, dlen);
                host[dlen] = '\0';

            } else if (atyp == 4) {

                /* the v6 target: the 16 bytes become the address
                 * text, the resolve fast-paths the literal */

                need = 4 + 16 + 2;

                if (fc->socks_len < need) {
                    return;
                }

                if (inet_ntop(AF_INET6, fc->socks_buf + 4, host, sizeof(host)) == NULL) {
                    s3_cli_fwd_socks_fail(fc, 1);
                    s3_cli_fwd_tcp_drop(fc);
                    return;
                }

            } else {
                s3_cli_fwd_socks_fail(fc, 1);
                s3_cli_fwd_tcp_drop(fc);
                return;
            }

            {
                size_t tail = need;

                port = (u_short)((fc->socks_buf[tail - 2] << 8) | fc->socks_buf[tail - 1]);
            }

            if (port == 0) {
                s3_cli_fwd_socks_fail(fc, 1);
                s3_cli_fwd_tcp_drop(fc);
                return;
            }

            if (s3_cli_fwd_socks_resolve(fc, host) != S3_OK) {
                s3_cli_fwd_socks_fail(fc, 4); /* the host unreachable */
                s3_cli_fwd_tcp_drop(fc);
                return;
            }

            fc->t_port = port;

            s3_cli_fwd_socks_ok5(fc);

            fc->socks_len = 0;
            fc->socks_step = 3; /* the bridged shape, no parse left */

            if (s3_cli_fwd_conn_open(fc, fc->t_family, fc->t_ip, fc->t_port) != S3_OK) {
                s3_cli_fwd_tcp_drop(fc);
                return;
            }

            fc->chan->read->handler = s3_cli_fwd_tcp_chan_read;
            fc->chan->read->data = fc;
            fc->chan->read->active = 1;

            /* the local read hands over to the bridge pump */

            c->read->handler = s3_cli_fwd_tcp_local_read;
            c->read->active = 1;

            return;

        } else if (fc->socks_step == S3_CLI_SOCKS_STEP_V4) {

            /* the socks4 request: VER CMD PORT(2) ADDR(4) USERID NUL,
             * the CONNECT only, the 0.0.0.x remote-id form stays
             * out (the plain v4 fallback) */

            size_t i;

            if (fc->socks_len < 8) {
                return;
            }

            if (fc->socks_buf[1] != 1) {
                s3_cli_fwd_tcp_drop(fc);
                return;
            }

            /* the userid rides to the NUL (the len bound guards) */

            for (i = 4; i < fc->socks_len && i < sizeof(fc->socks_buf); i++) {

                if (fc->socks_buf[i] == 0) {
                    break;
                }
            }

            if (i >= fc->socks_len) {
                return; /* the NUL waits in the next read */
            }

            {
                unsigned port = (unsigned)((fc->socks_buf[2] << 8) | fc->socks_buf[3]);
                unsigned addr = ((unsigned)fc->socks_buf[7] << 24) |
                                ((unsigned)fc->socks_buf[6] << 16) |
                                ((unsigned)fc->socks_buf[5] << 8) | (unsigned)fc->socks_buf[4];
                struct in_addr a;

                a.s_addr = addr;

                if (addr == 0 || port == 0) {
                    s3_cli_fwd_tcp_drop(fc);
                    return;
                }

                fc->t_family = 4;
                memcpy(fc->t_ip, &a, 4);
                fc->t_port = port;

                s3_cli_fwd_socks_ok(fc, a.s_addr);

                fc->socks_len = 0;
                fc->socks_step = 3;

                if (s3_cli_fwd_conn_open(fc, fc->t_family, fc->t_ip, fc->t_port) != S3_OK) {
                    s3_cli_fwd_tcp_drop(fc);
                    return;
                }

                fc->chan->read->handler = s3_cli_fwd_tcp_chan_read;
                fc->chan->read->data = fc;
                fc->chan->read->active = 1;

                c->read->handler = s3_cli_fwd_tcp_local_read;
                c->read->active = 1;

                return;
            }

        } else {

            /* the bridged conn landed here late: the bytes ride the
             * bridge pump once */

            c->read->handler = s3_cli_fwd_tcp_local_read;
            c->read->active = 1;

            s3_cli_fwd_tcp_local_read(ev);

            return;
        }
    }
}

/*
 * the local datagram read of one udp forward: the source finds its
 * channel (one direct-udp per source address), the datagram rides
 * the QUIC DATAGRAM frame with the (conversation, channel) envelope
 */

static void
s3_cli_fwd_udp_local_read(s3_event_t *ev)
{
    s3_connection_t      *c = ev->data;
    unsigned              spec = (unsigned)(uintptr_t)c->data;
    s3_cli_fwd_udp_t     *uf = &s3_cli_fwd_udp[spec];
    s3_cli_fwd_spec_t    *sp = &s3_cli_fwd_specs[spec];
    u_char                buf[S3_CLI_FWD_UDP_DATAGRAM];
    struct sockaddr_in    from;
    socklen_t             flen = sizeof(from);
    s3_cli_fwd_udp_src_t *src = NULL;
    unsigned              k;

    for (;;) {

        int n = recvfrom(uf->fd, (char *)buf, sizeof(buf), 0, (struct sockaddr *)&from, &flen);

        if (n < 0) {

#if (S3_WIN32)
            if (s3_socket_errno == WSAEMSGSIZE) {

                /* the oversized datagram drops (the udp semantics) */

                continue;
            }
#endif

            /* the transient errors retry on the next event */

            return;
        }

        if (n == 0) {
            return;
        }

        for (k = 0; k < S3_CLI_FWD_UDP_SRCS; k++) {

            s3_cli_fwd_udp_src_t *s = &uf->srcs[k];

            if (s->used && s->src.sin_addr.s_addr == from.sin_addr.s_addr &&
                s->src.sin_port == from.sin_port) {
                src = s;
                break;
            }
        }

        if (src == NULL) {

            for (k = 0; k < S3_CLI_FWD_UDP_SRCS; k++) {

                if (!uf->srcs[k].used) {
                    src = &uf->srcs[k];
                    break;
                }
            }

            if (src == NULL) {

                /* the source budget is out: the datagram drops */

                continue;
            }

            memset(src, 0, sizeof(*src));

            src->used = 1;
            src->src = from;
            uf->src_count++;

            /* the direct-udp channel of the source opens here: the
             * header parks, the tick (and the confirmation read)
             * carry it out */

            src->chan = s3_quic_open_stream(s3_cli_conn, 1);

            if (src->chan == NULL) {
                src->used = 0;
                uf->src_count--;
                continue;
            }

            src->chan_id = ((s3_quic_stream_t *)src->chan->data)->id;

            {
                s3_ssh3_channel_t        h;
                s3_ssh3_forward_target_t t;
                u_char                  *p;

                memset(&h, 0, sizeof(h));

                h.conversation_stream_id = s3_cli_conv_id;
                h.max_packet_size = S3_CLI_CHANNEL_MAX_PACKET;
                h.type.data = (u_char *)S3_SSH3_CHANNEL_TYPE_DIRECT_UDP;
                h.type.len = strlen(S3_SSH3_CHANNEL_TYPE_DIRECT_UDP);

                t.family = sp->target_family;
                t.ip_len = (sp->target_family == 6) ? 16 : 4;
                memcpy(t.ip, sp->target_ip, t.ip_len);
                t.port = (uint16_t)sp->target_port;

                p = src->hdr_park;
                p = (u_char *)s3_ssh3_channel_build_header(p, &h);
                p = s3_ssh3_forward_build_target(p, &t);

                src->hdr_len = (size_t)(p - src->hdr_park);
            }

            src->chan->read->handler = s3_cli_fwd_udp_chan_read;
            src->chan->read->data = src;
            src->chan->read->active = 1;
        }

        /* the datagram rides at once on a confirmed channel, the
         * pre-91 datagrams park */

        if (!src->confirmed) {

            if (src->pend_count >= S3_CLI_FWD_UDP_PENDING) {
                continue;
            }

            {
                unsigned tail = (src->pend_head + src->pend_count) % S3_CLI_FWD_UDP_PENDING;

                memcpy(src->pend[tail], buf, (size_t)n);
                src->pend_len[tail] = (u_short)n;
                src->pend_count++;
            }

            continue;
        }

        {
            u_char  dg[S3_CLI_FWD_UDP_DATAGRAM + 16];
            u_char *p;

            p = s3_ssh3_dgram_encode(dg, s3_cli_conv_id, src->chan_id, buf, (size_t)n);

            (void)s3_quic_send_datagram(s3_cli_conn, dg, (size_t)(p - dg));
        }
    }
}

/*
 * the channel reader of a udp source: the 91 confirms, the parked
 * datagrams ride; anything else on the stream is a violation
 */

static void
s3_cli_fwd_udp_chan_read(s3_event_t *ev)
{
    s3_cli_fwd_udp_src_t *src = ev->data;
    u_char                buf[64];

    if (!src->used || src->confirmed) {
        return;
    }

    for (;;) {

        ssize_t n = src->chan->recv(src->chan, buf, sizeof(buf));

        if (n == (ssize_t)S3_AGAIN) {
            return;
        }

        if (n <= 0) {

            /* the fin or the error: the source dies with its channel */

            src->used = 0;
            s3_close_connection(src->chan);
            src->chan = NULL;

            return;
        }

        if (src->conf_len + (size_t)n > sizeof(src->conf_acc)) {

            /* only the tiny 91 lives here, more is a violation */

            src->used = 0;
            s3_close_connection(src->chan);
            src->chan = NULL;

            return;
        }

        memcpy(src->conf_acc + src->conf_len, buf, (size_t)n);
        src->conf_len += (size_t)n;

        {
            const u_char *pos = src->conf_acc;
            const u_char *end = src->conf_acc + src->conf_len;
            uint64_t      type;

            if (s3_ssh3_parse_varint(&pos, end, &type) != S3_OK) {
                return; /* a split type varint waits for the next recv */
            }

            if (type != S3_SSH3_MSG_CHANNEL_OPEN_CONFIRMATION) {
                src->used = 0;
                s3_close_connection(src->chan);
                src->chan = NULL;
                return;
            }

            {
                s3_ssh3_msg_open_confirmation_t conf;

                if (s3_ssh3_msg_parse_open_confirmation(&pos, end, &conf) != S3_OK) {
                    return; /* a split body waits */
                }

                src->confirmed = 1;
            }
        }
    }
}

/*
 * the incoming datagrams of the udp forwards: the envelope names the
 * conversation and the channel, the payload rides the source socket
 */

static void
s3_cli_fwd_datagram(s3_chain_t *data)
{
    u_char        flat[S3_CLI_FWD_UDP_DATAGRAM + 16];
    u_char       *p;
    size_t        len = 0;
    s3_chain_t   *cl;
    const u_char *pos, *end;
    uint64_t      csid, chid;
    s3_str_t      payload;
    unsigned      i, k;

    for (cl = data; cl != NULL; cl = cl->next) {
        len += s3_buf_size(cl->buf);
    }

    if (len == 0 || len > sizeof(flat)) {
        return;
    }

    p = flat;

    for (cl = data; cl != NULL; cl = cl->next) {
        p = s3_cpymem(p, cl->buf->pos, s3_buf_size(cl->buf));
    }

    pos = flat;
    end = flat + len;

    if (s3_ssh3_dgram_parse(&pos, end, &csid, &chid, &payload) != S3_OK) {
        return;
    }

    if (csid != s3_cli_conv_id) {
        return;
    }

    for (i = 0; i < s3_cli_fwd_count; i++) {

        s3_cli_fwd_udp_t *uf = &s3_cli_fwd_udp[i];

        if (!uf->used) {
            continue;
        }

        for (k = 0; k < S3_CLI_FWD_UDP_SRCS; k++) {

            s3_cli_fwd_udp_src_t *s = &uf->srcs[k];

            if (s->used && s->confirmed && s->chan_id == chid) {
                (void)sendto(uf->fd, (const char *)payload.data, (int)payload.len, 0,
                             (struct sockaddr *)&s->src, sizeof(s->src));
                return;
            }
        }
    }
}

/* the parked drains of the udp forwards: the channel headers and the
 * pre-91 datagrams ride here (the tick) */

static void
s3_cli_fwd_udp_pump(s3_cli_fwd_udp_t *uf)
{
    unsigned k;

    for (k = 0; k < S3_CLI_FWD_UDP_SRCS; k++) {

        s3_cli_fwd_udp_src_t *src = &uf->srcs[k];

        if (!src->used) {
            continue;
        }

        if (!src->hdr_sent) {

            ssize_t m = s3_quic_stream_send(src->chan, src->hdr_park, src->hdr_len);

            if (m == (ssize_t)S3_AGAIN) {
                return;
            }

            if (m <= 0) {
                src->used = 0;
                (void)s3_quic_shutdown_stream(src->chan, S3_RDWR_SHUTDOWN);
                s3_close_connection(src->chan);
                src->chan = NULL;
                uf->src_count--;
                continue;
            }

            src->hdr_sent = 1;
        }

        while (src->confirmed && src->pend_count > 0) {

            u_char  dg[S3_CLI_FWD_UDP_DATAGRAM + 16];
            u_char *p;

            p = s3_ssh3_dgram_encode(dg, s3_cli_conv_id, src->chan_id, src->pend[src->pend_head],
                                     src->pend_len[src->pend_head]);

            if (s3_quic_send_datagram(s3_cli_conn, dg, (size_t)(p - dg)) != S3_OK) {
                return;
            }

            src->pend_head = (src->pend_head + 1) % S3_CLI_FWD_UDP_PENDING;
            src->pend_count--;
        }
    }
}

/* the tick of the forward run: the tcp bridges and the udp sources
 * drain their parked bytes */

static void
s3_cli_fwd_tick(void)
{
    unsigned i;

    for (i = 0; i < S3_CLI_FWD_TCP_CONNS; i++) {

        if (s3_cli_fwd_conns[i].used) {
            s3_cli_fwd_tcp_flush(&s3_cli_fwd_conns[i]);
        }
    }

    for (i = 0; i < s3_cli_fwd_count; i++) {

        if (s3_cli_fwd_udp[i].used) {
            s3_cli_fwd_udp_pump(&s3_cli_fwd_udp[i]);
        }
    }
}

/* === the reverse port forwarding (-R): the client opens one
 * "reverse-forward" control channel per spec, the bind request rides
 * the channel data, every server-initiated forwarded-tcp/udp channel
 * whose header target matches a resolved spec bridges into the local
 * target (the reference client/reverse_forward.go shape) === */

/*
 * the fatal protocol break of the reverse run: the connection
 * finalizes with the reason, the main loop picks the rc up on its
 * liveness check (the sftp shape)
 */

static void
s3_cli_finalize(s3_connection_t *c)
{
    if (c != NULL && s3_quic_get_connection(c) != NULL) {
        s3_quic_finalize_connection(c, 0, "the reverse forward failed");
    }
}

/*
 * the spec parse of one -R argument: the reference shape
 * [bind:]port[/tcp|/udp]:host:port; the target resolves where the
 * client runs (a bad target refuses before anything is sent), the
 * canonical text rides the bind request
 */

static s3_int_t
s3_cli_rev_parse_spec(const char *arg)
{
    s3_ssh3_reverse_spec_t *spec;
    char                    text[64];

    /* the bare port (no target colons) is the stdio forward request,
     * the ssh2 shape this client does not serve -- the clean refusal
     * beats the generic parse error */

    if (strchr(arg, ':') == NULL) {
        fprintf(stderr, "ssh3: stdio forward is not supported\n");
        return S3_ERROR;
    }

    if (s3_cli_rspec_count >= S3_CLI_REV_MAX) {
        fprintf(stderr, "ssh3: too many -R forwards (the bound is %u)\n", S3_CLI_REV_MAX);
        return S3_ERROR;
    }

    spec = &s3_cli_rspec[s3_cli_rspec_count];

    if (s3_ssh3_reverse_parse_spec(arg, spec) != S3_OK) {
        fprintf(stderr, "ssh3: bad -R spec: %s\n", arg);
        return S3_ERROR;
    }

    if (s3_ssh3_reverse_resolve_target(spec, &s3_cli_rtarget[s3_cli_rspec_count]) != S3_OK) {
        fprintf(stderr, "ssh3: the -R target resolves nowhere: %s:%u\n", spec->target_host,
                (unsigned)spec->target_port);
        return S3_ERROR;
    }

    /* the target dials in its resolved family (the v4 literal, the
     * v6 literal or the name over AF_UNSPEC): the wire form of the
     * channel target carries both, the refusal of a v6 target would
     * strand a port the server already bound - the unreachable
     * target fails the bridge dial at the accept instead */

    if (s3_ssh3_reverse_target_ntop(&s3_cli_rtarget[s3_cli_rspec_count], text, sizeof(text)) !=
        S3_OK) {
        fprintf(stderr, "ssh3: the -R target of %s:%u has no canonical text\n", spec->target_host,
                (unsigned)spec->target_port);
        return S3_ERROR;
    }

    s3_memcpy(s3_cli_rtarget_text[s3_cli_rspec_count], text, strlen(text) + 1);
    s3_cli_rspec_count++;

    return S3_OK;
}

/* the control channel of a stream connection, NULL when none rides it */

static s3_cli_rev_ctrl_t *
s3_cli_rev_ctrl_of(s3_connection_t *sc)
{
    unsigned i;

    for (i = 0; i < s3_cli_rspec_count; i++) {

        if (s3_cli_rev_ctrl[i].sc == sc) {
            return &s3_cli_rev_ctrl[i];
        }
    }

    return NULL;
}

/* the bridge of a channel id, NULL when none rides it */

static s3_cli_rev_bridge_t *
s3_cli_rev_bridge_of(uint64_t ch_id)
{
    unsigned i;

    for (i = 0; i < S3_CLI_REV_BRIDGES; i++) {

        if (s3_cli_rev_bridge[i].used && s3_cli_rev_bridge[i].ch_id == ch_id) {
            return &s3_cli_rev_bridge[i];
        }
    }

    return NULL;
}

/* the bridge of a stream connection, NULL when none rides it */

static s3_cli_rev_bridge_t *
s3_cli_rev_bridge_of_sc(s3_connection_t *sc)
{
    unsigned i;

    for (i = 0; i < S3_CLI_REV_BRIDGES; i++) {

        if (s3_cli_rev_bridge[i].used && s3_cli_rev_bridge[i].sc == sc) {
            return &s3_cli_rev_bridge[i];
        }
    }

    return NULL;
}

/*
 * the -R spec of the resolved target: the allow-list of the incoming
 * forwarded-* channels (a compromised server must not reach the local
 * endpoints uninvited); returns the spec index, -1 when nothing
 * matches
 */

static int
s3_cli_rev_spec_of(unsigned proto, const s3_ssh3_forward_target_t *t)
{
    unsigned i;

    for (i = 0; i < s3_cli_rspec_count; i++) {

        const s3_ssh3_forward_target_t *rt = &s3_cli_rtarget[i];

        if (s3_cli_rspec[i].proto != proto || rt->port != t->port) {
            continue;
        }

        /* the exact ip of the resolution, or the v4-mapped form the
         * server sends in the forwarded-* headers (the
         * net.IP.To16() shape: every v4 target rides the 16-byte
         * ::ffff:a.b.c.d, family 6) */

        if (rt->family == t->family && rt->ip_len == t->ip_len &&
            s3_memcmp(rt->ip, t->ip, t->ip_len) == 0) {
            return (int)i;
        }

        if (t->family == 6 && t->ip_len == 16 && rt->family == 4 && rt->ip_len == 4 &&
            s3_memcmp(t->ip, s3_cli_rev_v4_mapped_prefix, 12) == 0 &&
            s3_memcmp(t->ip + 12, rt->ip, 4) == 0) {
            return (int)i;
        }

        /* the plain v4 zero (the unspecified 0.0.0.0) matches too */

        if (t->ip_len == (t->family == 6 ? 16u : 4u)) {

            size_t z;

            for (z = 0; z < t->ip_len; z++) {

                if (t->ip[z] != 0) {
                    break;
                }
            }

            if (z == t->ip_len) {
                return (int)i;
            }
        }
    }

    return -1;
}

/*
 * one bridge dies: the socket and the stream close, the buffers free;
 * quic_alive=0 skips the stream ops (the idle close already tore the
 * streams down, the shutdown would deref the freed state)
 */

static void
s3_cli_rev_bridge_kill(s3_cli_rev_bridge_t *b, const char *why)
{
    if (why != NULL) {
        s3_log_error(S3_LOG_INFO, &s3_cli_log, 0, "the reverse bridge down: %s", why);
    }

    if (b->fd != INVALID_SOCKET) {
        (void)closesocket(b->fd);
        b->fd = INVALID_SOCKET;
    }

    if (b->sc != NULL) {

        if (s3_cli_conn == NULL || s3_quic_get_connection(s3_cli_conn) == NULL) {
            b->sc = NULL; /* the stream is the idle-close loss, the ops ride dead */

        } else {
            (void)s3_quic_shutdown_stream(b->sc, S3_RDWR_SHUTDOWN);
            s3_close_connection(b->sc);
            b->sc = NULL;
        }
    }

    /* the growing accumulators stay the malloc/realloc kind; the
     * frame dies with the bridge pool */

    free(b->acc);
    free(b->to_chan);

    b->acc = NULL;
    b->to_chan = NULL;
    b->frame = NULL;
    b->acc_len = 0;
    b->acc_pay = 0;
    b->to_chan_len = 0;
    b->frame_sent = b->frame_total = 0;
    b->used = 0;

    if (b->pool != NULL) {
        s3_destroy_pool(b->pool);
        b->pool = NULL;
    }
}

/*
 * one server-initiated forwarded-* channel bridges: the 91 answers
 * the opener header, the local target dials, the pump rides the tick
 */

static void
s3_cli_rev_bridge_start(s3_connection_t *sc, unsigned spec_ix, unsigned proto, const u_char *tail,
                        size_t tail_len)
{
    s3_cli_rev_bridge_t *b;
    u_char               out[32];
    u_char              *p;
    size_t               total;
    ssize_t              m;

    b = &s3_cli_rev_bridge[0]; /* the take below fills it */

    {
        unsigned i;

        for (i = 0; i < S3_CLI_REV_BRIDGES; i++) {

            if (!s3_cli_rev_bridge[i].used) {
                b = &s3_cli_rev_bridge[i];
                break;
            }
        }

        if (b->used) {
            s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the reverse bridge table is full");
            (void)s3_quic_cancelable_stream(sc);
            (void)s3_quic_shutdown_stream(sc, S3_RDWR_SHUTDOWN);
            s3_close_connection(sc);
            return;
        }
    }

    s3_memzero(b, sizeof(*b));

    b->fd = INVALID_SOCKET;

    /* the 91 with our maxPacketSize, the shape of the server */

    {
        s3_ssh3_msg_open_confirmation_t conf;

        s3_memzero(&conf, sizeof(conf));
        conf.max_packet_size = S3_CLI_CHANNEL_MAX_PACKET;

        p = out;
        p = (u_char *)s3_ssh3_encode_varint(p, S3_SSH3_MSG_CHANNEL_OPEN_CONFIRMATION);
        p = (u_char *)s3_ssh3_msg_encode_open_confirmation(p, &conf);

        total = (size_t)(p - out);

        m = s3_quic_stream_send(sc, out, total);

        if (m != (ssize_t)total) {
            s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the reverse bridge confirmation send failed");
            (void)s3_quic_cancelable_stream(sc);
            (void)s3_quic_shutdown_stream(sc, S3_RDWR_SHUTDOWN);
            s3_close_connection(sc);
            return;
        }
    }

    /* the local half: the dial of the spec target in its resolved
     * family (the v4 literal, the v6 literal or the AAAA name), the
     * nonblocking socket */

    {
        struct sockaddr_storage sa;
        socklen_t               sa_len;

        s3_memzero(&sa, sizeof(sa));

        if (s3_cli_rtarget[spec_ix].family == 6) {

            struct sockaddr_in6 *sa6 = (struct sockaddr_in6 *)&sa;

            sa6->sin6_family = AF_INET6;
            s3_memcpy(&sa6->sin6_addr, s3_cli_rtarget[spec_ix].ip, 16);
            sa6->sin6_port = htons(s3_cli_rtarget[spec_ix].port);
            sa_len = sizeof(*sa6);

        } else {

            struct sockaddr_in *sa4 = (struct sockaddr_in *)&sa;

            sa4->sin_family = AF_INET;
            s3_memcpy(&sa4->sin_addr, s3_cli_rtarget[spec_ix].ip, 4);
            sa4->sin_port = htons(s3_cli_rtarget[spec_ix].port);
            sa_len = sizeof(*sa4);
        }

        b->fd = socket(sa.ss_family,
                       (proto == S3_SSH3_REVERSE_PROTO_UDP) ? SOCK_DGRAM : SOCK_STREAM, 0);

        if (b->fd == INVALID_SOCKET) {
            s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the reverse bridge socket failed");
            (void)s3_quic_cancelable_stream(sc);
            (void)s3_quic_shutdown_stream(sc, S3_RDWR_SHUTDOWN);
            s3_close_connection(sc);
            return;
        }

        if (connect(b->fd, (const struct sockaddr *)&sa, sa_len) != 0 ||
            s3_nonblocking(b->fd) != S3_OK) {
            s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the local -R target is unreachable");
            (void)closesocket(b->fd);
            b->fd = INVALID_SOCKET;
            (void)s3_quic_cancelable_stream(sc);
            (void)s3_quic_shutdown_stream(sc, S3_RDWR_SHUTDOWN);
            s3_close_connection(sc);
            return;
        }
    }

    b->used = 1;
    b->kind = proto;
    b->spec = spec_ix;
    b->sc = sc;
    b->ch_id = ((s3_quic_stream_t *)sc->data)->id;
    b->confirmed = 1;

    /* the parked datagrams of the startup race replay into the
     * socket at once (the router parked them while the header
     * parsed) */

    if (proto == S3_SSH3_REVERSE_PROTO_UDP) {

        unsigned k;

        for (k = 0; k < S3_CLI_REV_PARK_MAX; k++) {

            s3_cli_rev_park_t *pk = &s3_cli_rev_park[k];

            if (pk->used && pk->ch_id == b->ch_id) {
                (void)send(b->fd, (const char *)pk->dg, (int)pk->len, 0);
                pk->used = 0;
            }
        }
    }

    /* the header tail (the first bytes of the stream after the
     * header) rides the accumulator, the bridge never loses them */

    if (tail_len > 0) {

        b->acc_cap = tail_len + 16384;
        b->acc = malloc(b->acc_cap);

        if (b->acc == NULL) {
            s3_cli_rev_bridge_kill(b, "the bridge buffer growth failed");
            (void)s3_quic_cancelable_stream(sc);
            (void)s3_quic_shutdown_stream(sc, S3_RDWR_SHUTDOWN);
            s3_close_connection(sc);
            return;
        }

        s3_memcpy(b->acc, tail, tail_len);
        b->acc_len = tail_len;
    }

    s3_log_error(S3_LOG_INFO, &s3_cli_log, 0, "the reverse bridge armed: kind=%s spec=%u",
                 (proto == S3_SSH3_REVERSE_PROTO_UDP) ? "udp" : "tcp", spec_ix);

    /* the stream read: the 94 payloads ride the local socket, the
     * fin closes the write side (the half-close contract of the
     * relay) */

    sc->read->handler = s3_cli_rev_stream_read;
    sc->read->data = sc;
    sc->read->active = 1;

    if (sc->read->ready) {
        sc->read->handler(sc->read);
    }
}

/* the -R accept hook: the server-initiated stream arms the accept
 * reader (the header rides the slot table, the dispatch lands there) */

static void
s3_cli_rev_accept(s3_connection_t *c)
{
    c->read->handler = s3_cli_rev_accept_read;
    c->read->data = c;
    c->read->active = 1;

    /* the header may have landed before the arming */

    if (c->read->ready) {
        c->read->handler(c->read);
    }
}

/*
 * the accept reader of the server-initiated bidi streams: the
 * forwarded-* types bridge through the -R table, everything else
 * refuses (the allow-list of the client); the partial headers of the
 * concurrent channels keep apart in the accept slots
 */

static void
s3_cli_rev_accept_read(s3_event_t *ev)
{
    s3_connection_t  *sc = ev->data;
    s3_cli_rev_acc_t *a = NULL;
    const u_char     *pos, *end;
    s3_ssh3_channel_t hdr;
    ssize_t           n;
    unsigned          j;

    for (j = 0; j < S3_CLI_REV_ACCEPTS; j++) {

        if (s3_cli_rev_acc[j].used && s3_cli_rev_acc[j].sc == sc) {
            a = &s3_cli_rev_acc[j];
            break;
        }
    }

    if (a == NULL) {

        for (j = 0; j < S3_CLI_REV_ACCEPTS; j++) {

            if (!s3_cli_rev_acc[j].used) {
                s3_cli_rev_acc[j].used = 1;
                s3_cli_rev_acc[j].sc = sc;
                s3_cli_rev_acc[j].len = 0;
                a = &s3_cli_rev_acc[j];
                break;
            }
        }

        if (a == NULL) {
            s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the reverse accept table is full");
            (void)s3_quic_cancelable_stream(sc);
            (void)s3_quic_shutdown_stream(sc, S3_RDWR_SHUTDOWN);
            s3_close_connection(sc);
            return;
        }
    }

    for (;;) {

        if (a->len == sizeof(a->hdr)) {
            s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the server channel header is too big");
            s3_cli_rev_teardown(1);
            s3_cli_rc = S3_CLI_EXIT_ERROR;
            s3_cli_finalize(s3_cli_conn);
            return;
        }

        n = sc->recv(sc, a->hdr + a->len, sizeof(a->hdr) - a->len);

        if (n == (ssize_t)S3_AGAIN) {
            return;
        }

        if (n <= 0) {
            s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the server channel closed before the header");
            s3_cli_rev_teardown(1);
            s3_cli_rc = S3_CLI_EXIT_ERROR;
            s3_cli_finalize(s3_cli_conn);
            return;
        }

        a->len += (size_t)n;

        pos = a->hdr;
        end = a->hdr + a->len;

        if (s3_ssh3_channel_parse_header(&pos, end, &hdr) != S3_OK) {
            continue; /* the header tail waits for the next recv */
        }

        if (hdr.conversation_stream_id != s3_cli_conv_id) {
            s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the server channel conversation mismatch");
            s3_cli_rev_teardown(1);
            s3_cli_rc = S3_CLI_EXIT_ERROR;
            s3_cli_finalize(s3_cli_conn);
            return;
        }

        a->used = 0;
        a->sc = NULL;

        if (hdr.type.len == strlen(S3_SSH3_CHANNEL_TYPE_FORWARDED_TCP) &&
            s3_memcmp(hdr.type.data, S3_SSH3_CHANNEL_TYPE_FORWARDED_TCP, hdr.type.len) == 0) {

            s3_ssh3_forward_target_t target;
            int                      spec_ix;

            if (s3_ssh3_forward_parse_target(&pos, end, &target) != S3_OK) {
                s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "bad forwarded-tcp target");
                s3_cli_rev_teardown(1);
                s3_cli_rc = S3_CLI_EXIT_ERROR;
                s3_cli_finalize(s3_cli_conn);
                return;
            }

            spec_ix = s3_cli_rev_spec_of(S3_SSH3_REVERSE_PROTO_TCP, &target);

            if (spec_ix < 0) {

                /* the allow-list of the client (the S2-03 symmetry):
                 * a forwarded-* channel of a target no -R asked for
                 * refuses */

                s3_log_error(S3_LOG_ERR, &s3_cli_log, 0,
                             "rejecting an unexpected server channel towards the target "
                             "%u.%u.%u.%u:%u",
                             target.ip[0], target.ip[1], target.ip[2], target.ip[3],
                             (unsigned)target.port);

                (void)s3_quic_cancelable_stream(sc);
                (void)s3_quic_shutdown_stream(sc, S3_RDWR_SHUTDOWN);
                s3_close_connection(sc);
                return;
            }

            s3_cli_rev_bridge_start(sc, (unsigned)spec_ix, S3_SSH3_REVERSE_PROTO_TCP, pos,
                                    (size_t)(end - pos));
            return;
        }

        if (hdr.type.len == strlen(S3_SSH3_CHANNEL_TYPE_FORWARDED_UDP) &&
            s3_memcmp(hdr.type.data, S3_SSH3_CHANNEL_TYPE_FORWARDED_UDP, hdr.type.len) == 0) {

            s3_ssh3_forward_target_t target;
            int                      spec_ix;

            if (s3_ssh3_forward_parse_target(&pos, end, &target) != S3_OK) {
                s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "bad forwarded-udp target");
                s3_cli_rev_teardown(1);
                s3_cli_rc = S3_CLI_EXIT_ERROR;
                s3_cli_finalize(s3_cli_conn);
                return;
            }

            spec_ix = s3_cli_rev_spec_of(S3_SSH3_REVERSE_PROTO_UDP, &target);

            if (spec_ix < 0) {

                s3_log_error(S3_LOG_ERR, &s3_cli_log, 0,
                             "rejecting an unexpected server channel towards the target "
                             "%u.%u.%u.%u:%u",
                             target.ip[0], target.ip[1], target.ip[2], target.ip[3],
                             (unsigned)target.port);

                (void)s3_quic_cancelable_stream(sc);
                (void)s3_quic_shutdown_stream(sc, S3_RDWR_SHUTDOWN);
                s3_close_connection(sc);
                return;
            }

            s3_cli_rev_bridge_start(sc, (unsigned)spec_ix, S3_SSH3_REVERSE_PROTO_UDP, pos,
                                    (size_t)(end - pos));
            return;
        }

        /* the unexpected type: the refusal of the reference loop */

        s3_log_error(S3_LOG_ERR, &s3_cli_log, 0,
                     "rejecting an unexpected server channel of type %.*s", (int)hdr.type.len,
                     (const char *)hdr.type.data);

        (void)s3_quic_cancelable_stream(sc);
        (void)s3_quic_shutdown_stream(sc, S3_RDWR_SHUTDOWN);
        s3_close_connection(sc);

        return;
    }
}

/*
 * the channel side of a tcp bridge: the 94 payloads ride the local
 * socket, the fin of the peer closes the write side of the socket and
 * the drain finishes the bridge (the half-close contract)
 */

static void
s3_cli_rev_stream_read(s3_event_t *ev)
{
    s3_connection_t     *sc = ev->data;
    s3_cli_rev_bridge_t *b = s3_cli_rev_bridge_of_sc(sc);
    const u_char        *pos, *end;
    ssize_t              n;

    if (b == NULL) {
        return; /* the bridge died, the tail events are noise */
    }

    for (;;) {

        if (b->acc_len == b->acc_cap) {

            size_t  cap;
            u_char *grown;

            if (b->acc_cap >= S3_CLI_REV_BUF_MAX) {
                s3_cli_rev_bridge_kill(b, "the bridge buffer overgrown");
                return;
            }

            cap = b->acc_cap + 32768;

            if (cap > S3_CLI_REV_BUF_MAX) {
                cap = S3_CLI_REV_BUF_MAX;
            }

            grown = realloc(b->acc, cap);

            if (grown == NULL) {
                s3_cli_rev_bridge_kill(b, "the bridge buffer growth failed");
                return;
            }

            b->acc = grown;
            b->acc_cap = cap;
        }

        n = sc->recv(sc, b->acc + b->acc_len, b->acc_cap - b->acc_len);

        if (n == (ssize_t)S3_AGAIN) {
            return;
        }

        if (n == 0) {

            /* the channel fin: the local write side closes (the
             * half-close of the reference relay), the tick drains
             * the tail and ends the bridge */

            b->chan_fin = 1;

            if (b->fd != INVALID_SOCKET) {
                (void)shutdown(b->fd, SD_SEND);
            }

            return;
        }

        if (n < 0) {
            s3_cli_rev_bridge_kill(b, "the bridge stream recv error");
            return;
        }

        b->acc_len += (size_t)n;

        /*
         * the message walk with the write cursor: the payload of
         * every 94 compacts to the front (behind the bytes the pump
         * still owes the socket), the partial tail rides behind; the
         * udp bridge carries no stream payloads (the datagrams ride
         * the QUIC datagram path), a 94 there is a protocol break
         */

        {
            u_char *w = b->acc + b->acc_pay;

            pos = b->acc + b->acc_pay;
            end = b->acc + b->acc_len;

            while (pos < end) {

                const u_char *msg = pos;
                uint64_t      type;

                if (s3_ssh3_parse_varint(&pos, end, &type) != S3_OK) {
                    pos = msg;
                    break;
                }

                if (type == S3_SSH3_MSG_CHANNEL_OPEN_CONFIRMATION) {

                    s3_ssh3_msg_open_confirmation_t conf;

                    if (s3_ssh3_msg_parse_open_confirmation(&pos, end, &conf) != S3_OK) {
                        pos = msg;
                        break;
                    }

                    b->peer_mps = conf.max_packet_size;
                    b->confirmed = 1;
                    continue;
                }

                if (type == S3_SSH3_MSG_CHANNEL_DATA ||
                    type == S3_SSH3_MSG_CHANNEL_DATA_COMPRESSED) {

                    s3_str_t data;
                    s3_int_t rc;
                    size_t   tail_len;

                    if (!b->confirmed) {
                        s3_cli_rev_bridge_kill(b, "the bridge data before the confirmation");
                        return;
                    }

                    /*
                     * the both forms ride one parser: the peer may
                     * compress by the capability it read in our
                     * version string, the plain form keeps the same
                     * bytes (the B16 cross leg: the fork server
                     * compresses its forwarded-tcp writes)
                     */

                    rc = s3_ssh3_frame_data_parse(&pos, end, type, s3_ssh3_compress_available(),
                                                  s3_cli_compress_dec, s3_cli_fwd_plain,
                                                  sizeof(s3_cli_fwd_plain), &data);

                    if (rc == S3_ERROR) {
                        pos = msg;
                        break;
                    }

                    if (rc != S3_OK) {
                        s3_cli_rev_bridge_kill(b, "the bridge payload does not decode");
                        return;
                    }

                    if (b->kind == S3_SSH3_REVERSE_PROTO_UDP) {
                        s3_cli_rev_bridge_kill(b, "the bridge udp stream data");
                        return;
                    }

                    tail_len = (size_t)(end - pos);

                    /*
                     * the payload parks at w, the unparsed tail rides
                     * beyond it: the decoded form is longer than the
                     * wire frame (the compressed body), so the move
                     * order follows the payload source - the 94 view
                     * dies with the frame region and copies first,
                     * the 192 scratch survives it and the tail
                     * relocates first; one order for both forms
                     * clobbered the tail with the previous payload
                     * (the raw probe bytes sat where the next frame
                     * header belonged, the B16 hexdump)
                     */

                    if ((size_t)(w - b->acc) + data.len + tail_len > b->acc_cap) {

                        /* the same growth shape as the recv path: the
                         * decoded body of one frame rides the buffer
                         * next to the tail, the seed cap does not
                         * always hold it */

                        size_t  w_off = (size_t)(w - b->acc);
                        size_t  pos_off = (size_t)(pos - b->acc);
                        size_t  view_off = 0;
                        size_t  cap;
                        u_char *grown;

                        if (type == S3_SSH3_MSG_CHANNEL_DATA) {
                            view_off = (size_t)(data.data - b->acc);
                        }

                        if (b->acc_cap >= S3_CLI_REV_BUF_MAX) {
                            s3_cli_rev_bridge_kill(b, "the bridge buffer overgrown");
                            return;
                        }

                        cap = b->acc_cap + 32768;

                        if (cap > S3_CLI_REV_BUF_MAX) {
                            cap = S3_CLI_REV_BUF_MAX;
                        }

                        grown = realloc(b->acc, cap);

                        if (grown == NULL) {
                            s3_cli_rev_bridge_kill(b, "the bridge buffer growth failed");
                            return;
                        }

                        b->acc = grown;
                        b->acc_cap = cap;
                        w = b->acc + w_off;
                        pos = b->acc + pos_off;
                        end = pos + tail_len;

                        if (type == S3_SSH3_MSG_CHANNEL_DATA) {
                            data.data = b->acc + view_off;
                        }
                    }

                    if (type == S3_SSH3_MSG_CHANNEL_DATA) {

                        if (data.len > 0) {
                            s3_memmove(w, data.data, data.len);
                        }

                        if (tail_len > 0) {
                            s3_memmove(w + data.len, pos, tail_len);
                        }

                    } else {

                        if (tail_len > 0) {
                            s3_memmove(w + data.len, pos, tail_len);
                        }

                        if (data.len > 0) {
                            s3_memmove(w, data.data, data.len);
                        }
                    }

                    w += data.len;
                    pos = w;
                    end = w + tail_len;

                    continue;
                }

                s3_cli_rev_bridge_kill(b, "the bridge unexpected message");
                return;
            }

            /* the ready bytes and the unparsed tail ride the front */

            b->acc_pay = (size_t)(w - b->acc);

            if (pos < end) {
                s3_memmove(w, pos, (size_t)(end - pos));
                w += (size_t)(end - pos);
            }

            b->acc_len = (size_t)(w - b->acc);

            /*
             * the inline flush of the ready bytes: the read loop would
             * otherwise outrun the pump tick and overgrow the
             * accumulator (the probe writes back-to-back); the
             * loopback target sends drain at once, the EAGAIN case
             * waits for the pump tick
             */

            while (b->acc_pay > 0) {

                ssize_t m = send(b->fd, (const char *)b->acc, (int)b->acc_pay, 0);

                if (m > 0) {

                    size_t tail = b->acc_len - b->acc_pay;

                    s3_memmove(b->acc, b->acc + m, b->acc_pay - (size_t)m + tail);
                    b->acc_pay -= (size_t)m;
                    b->acc_len -= (size_t)m;

                    continue;
                }

                break; /* EAGAIN or error, the pump tick resumes */
            }
        }
    }
}

/*
 * the tick of the bridges: the channel payloads ride the sockets, the
 * socket bytes wrap into the 94 frames (the tail parks), the udp
 * bridges pump their datagrams
 */

static void
s3_cli_rev_pump(void)
{
    u_char   buf[16384];
    unsigned i;

    for (i = 0; i < S3_CLI_REV_BRIDGES; i++) {

        s3_cli_rev_bridge_t *b = &s3_cli_rev_bridge[i];

        if (!b->used) {
            continue;
        }

        if (b->kind == S3_SSH3_REVERSE_PROTO_UDP) {

            /* the udp bridge: the socket datagrams ride the channel
             * with the ids prefix (docs/P4-WIRE.md 3.2), the inbound
             * ones came through the datagram router */

            for (;;) {

                ssize_t n = recv(b->fd, (char *)buf, sizeof(buf), 0);
                u_char  dg[2048];
                u_char *p;

                if (n > 0 && (size_t)n + 16 > sizeof(dg)) {
                    continue; /* the datagram path is lossy by design */
                }

                if (n < 0 && s3_socket_errno == S3_EAGAIN) {
                    break;
                }

                if (n < 0) {
                    s3_cli_rev_bridge_kill(b, "the local -R udp target read failed");
                    break;
                }

                if (n == 0) {

                    /* the zero-length datagram is a datagram (RFC 768):
                     * the tunnel drops it (the inbound router drops the
                     * empty payload the same way), it does not close the
                     * bridge - the half-close is the tcp leg's shape */

                    continue;
                }

                p = s3_ssh3_dgram_encode(dg, s3_cli_conv_id, b->ch_id, buf, (size_t)n);

                if (s3_quic_send_datagram(s3_cli_conn, dg, (size_t)(p - dg)) != S3_OK) {
                    break;
                }
            }

            continue;
        }

        /* the tcp bridge, the ready channel payloads first (the
         * partial tail stays behind them) */

        while (b->acc_pay > 0) {

            ssize_t m = send(b->fd, (const char *)b->acc, (int)b->acc_pay, 0);

            if (m > 0) {

                size_t tail = b->acc_len - b->acc_pay;

                s3_memmove(b->acc, b->acc + m, b->acc_pay - (size_t)m + tail);
                b->acc_pay -= (size_t)m;
                b->acc_len -= (size_t)m;

                continue;
            }

            if (m < 0 && s3_socket_errno == S3_EAGAIN) {
                break;
            }

            s3_cli_rev_bridge_kill(b, "the local -R target write failed");
            break;
        }

        if (!b->used) {
            continue;
        }

        /* the socket replies, the 94 frames under the maxPacketSize */

        if (!b->local_eof) {

            for (;;) {

                ssize_t n = recv(b->fd, (char *)buf, sizeof(buf), 0);

                if (n > 0) {

                    if (b->to_chan_len + (size_t)n > S3_CLI_REV_BUF_MAX) {
                        s3_cli_rev_bridge_kill(b, "the bridge buffer overgrown");
                        break;
                    }

                    if (b->to_chan_cap == 0) {
                        b->to_chan_cap = 16384;
                        b->to_chan = malloc(b->to_chan_cap);
                    }

                    while (b->to_chan_len + (size_t)n > b->to_chan_cap) {
                        u_char *grown = realloc(b->to_chan, b->to_chan_cap + 32768);

                        if (grown == NULL) {
                            s3_cli_rev_bridge_kill(b, "the bridge buffer growth failed");
                            break;
                        }

                        b->to_chan = grown;
                        b->to_chan_cap += 32768;
                    }

                    if (!b->used) {
                        break;
                    }

                    s3_memcpy(b->to_chan + b->to_chan_len, buf, (size_t)n);
                    b->to_chan_len += (size_t)n;

                    continue;
                }

                if (n == 0) {

                    /* the local target closed its write side: the
                     * channel fin rides once the tail drained (the
                     * half-close of the reference relay) */

                    b->local_eof = 1;
                    break;
                }

                if (s3_socket_errno == S3_EAGAIN) {
                    break;
                }

                s3_cli_rev_bridge_kill(b, "the local -R target read error");
                break;
            }

            if (!b->used) {
                continue;
            }
        }

        while (b->to_chan_len > 0 || b->frame_sent < b->frame_total) {

            if (b->frame_sent == b->frame_total) {

                size_t chunk;

                /* the chunk rides the frame capacity behind the peer
                 * rule (the C-24: the hostile maxPacketSize may
                 * announce the 16 MiB over the 33000 pool block) */

                chunk =
                    s3_ssh3_frame_data_chunk(b->peer_mps ? b->peer_mps : S3_CLI_CHANNEL_MAX_PACKET,
                                             b->to_chan_len, S3_CLI_FWD_FRAME);

                if (b->frame == NULL) {

                    /* the fixed-size frame rides the bridge pool (the
                     * canon: it dies with the bridge); the growing
                     * acc/to_chan stay the malloc/realloc kind - the
                     * pool does not fit the growth */

                    if (b->pool == NULL) {
                        b->pool = s3_create_pool(S3_DEFAULT_POOL_SIZE, &s3_cli_log);
                    }

                    if (b->pool == NULL) {
                        s3_cli_rev_bridge_kill(b, "the bridge frame alloc failed");
                        break;
                    }

                    b->frame = s3_palloc(b->pool, S3_CLI_FWD_FRAME);

                    if (b->frame == NULL) {
                        s3_cli_rev_bridge_kill(b, "the bridge frame alloc failed");
                        break;
                    }
                }

                /* the builder is the fail-closed guard behind the
                 * clamp: nothing truncates, nothing overruns */

                if (s3_ssh3_frame_data_build(b->frame, S3_CLI_FWD_FRAME, &b->frame_total, NULL,
                                             b->to_chan, chunk, NULL) != S3_OK) {
                    s3_cli_rev_bridge_kill(b, "the bridge frame build failed");
                    break;
                }

                b->frame_sent = 0;

                s3_memmove(b->to_chan, b->to_chan + chunk, b->to_chan_len - chunk);
                b->to_chan_len -= chunk;
            }

            {
                ssize_t m = s3_quic_stream_send(b->sc, b->frame + b->frame_sent,
                                                b->frame_total - b->frame_sent);

                if (m == (ssize_t)S3_AGAIN) {
                    break; /* the window reopens on the next tick */
                }

                if (m <= 0) {
                    s3_cli_rev_bridge_kill(b, "the bridge stream send failed");
                    break;
                }

                b->frame_sent += (size_t)m;
            }
        }

        if (!b->used) {
            continue;
        }

        /* the local eof: the channel fin rides once the tail is out */

        if (b->local_eof && !b->chan_fin_sent && b->to_chan_len == 0 &&
            b->frame_sent == b->frame_total) {

            (void)s3_quic_shutdown_stream(b->sc, S3_WRITE_SHUTDOWN);
            b->chan_fin_sent = 1;
        }

        /* the both-sides-closed bridge ends (the partial tail is a
         * loss, the channel is closing) */

        if (b->chan_fin && b->local_eof && b->acc_pay == 0 && b->to_chan_len == 0 &&
            b->frame_sent == b->frame_total) {
            s3_cli_rev_bridge_kill(b, NULL);
            continue;
        }
    }
}

/*
 * the datagram router of the udp bridges: the datagrams prefixed with
 * a bridge channel id ride into the local socket; 1 rides back when
 * the datagram was consumed (the -L router then skips it)
 */

static unsigned
s3_cli_rev_datagram(s3_chain_t *data)
{
    u_char               flat[S3_CLI_FWD_UDP_DATAGRAM + 16];
    u_char              *p;
    size_t               len = 0;
    s3_chain_t          *cl;
    const u_char        *pos, *end;
    uint64_t             csid, chid;
    s3_str_t             payload;
    s3_cli_rev_bridge_t *b;

    if (s3_cli_rspec_count == 0) {
        return 0;
    }

    for (cl = data; cl != NULL; cl = cl->next) {
        len += s3_buf_size(cl->buf);
    }

    if (len > sizeof(flat)) {
        return 0;
    }

    p = flat;

    for (cl = data; cl != NULL; cl = cl->next) {
        p = s3_cpymem(p, cl->buf->pos, s3_buf_size(cl->buf));
    }

    pos = flat;
    end = flat + len;

    if (s3_ssh3_dgram_parse(&pos, end, &csid, &chid, &payload) != S3_OK) {
        return 0;
    }

    if (csid != s3_cli_conv_id) {
        return 0;
    }

    b = s3_cli_rev_bridge_of(chid);

    if (b == NULL || b->kind != S3_SSH3_REVERSE_PROTO_UDP) {

        /* the bridge not armed yet: the datagram parks for the
         * replay (the startup race); a datagram that matches a -L
         * source id is not ours, the -L router routes it */

        unsigned i, k;

        for (i = 0; i < s3_cli_fwd_count; i++) {

            for (k = 0; k < S3_CLI_FWD_UDP_SRCS; k++) {

                if (s3_cli_fwd_udp[i].srcs[k].used && s3_cli_fwd_udp[i].srcs[k].chan_id == chid) {
                    return 0;
                }
            }
        }

        for (i = 0; i < S3_CLI_REV_PARK_MAX; i++) {

            s3_cli_rev_park_t *pk = &s3_cli_rev_park[i];

            if (!pk->used) {

                if (payload.len <= S3_CLI_REV_PARK_DG) {

                    pk->used = 1;
                    pk->ch_id = chid;
                    pk->len = payload.len;
                    s3_memcpy(pk->dg, payload.data, payload.len);
                }

                break;
            }
        }

        return 1;
    }

    if (payload.len > 0 && send(b->fd, (const char *)payload.data, (int)payload.len, 0) < 0) {

        /* the udp loss stays a loss (RFC 768) */
    }

    return 1;
}

/*
 * the control channel of one -R spec: the header and the bind request
 * ride one send, the reply comes back as the channel data
 */

static s3_int_t
s3_cli_rev_ctrl_open(unsigned i)
{
    s3_cli_rev_ctrl_t        *rc = &s3_cli_rev_ctrl[i];
    s3_connection_t          *sc;
    s3_ssh3_channel_t         hdr;
    s3_ssh3_reverse_request_t req;
    s3_str_t                  bind, target;
    u_char                    reqbuf[256];
    u_char                   *rp;
    u_char                   *p;
    ssize_t                   m;

    if (rc->sc != NULL) {
        return S3_OK;
    }

    sc = s3_quic_open_stream(s3_cli_conn, 1);

    if (sc == NULL) {
        return S3_ERROR;
    }

    sc->read->handler = s3_cli_rev_ctrl_read;
    sc->read->data = sc;
    sc->read->active = 1;

    s3_memzero(&hdr, sizeof(hdr));

    hdr.conversation_stream_id = s3_cli_conv_id;
    hdr.max_packet_size = S3_CLI_CHANNEL_MAX_PACKET;
    hdr.type.data = (u_char *)S3_SSH3_CHANNEL_TYPE_REVERSE_FORWARD;
    hdr.type.len = strlen(S3_SSH3_CHANNEL_TYPE_REVERSE_FORWARD);

    bind.data = (u_char *)s3_cli_rspec[i].bind_host;
    bind.len = strlen(s3_cli_rspec[i].bind_host);

    target.data = (u_char *)s3_cli_rtarget_text[i];
    target.len = strlen(s3_cli_rtarget_text[i]);

    req.proto = s3_cli_rspec[i].proto;
    req.bind_address = bind;
    req.bind_port = s3_cli_rspec[i].bind_port;
    req.target_address = target;
    req.target_port = s3_cli_rspec[i].target_port;

    /* the request rides the channel data (the reference WriteData):
     * one 94 message, the payload is the SSHString of the request */

    rp = s3_ssh3_reverse_build_request(reqbuf, &req);

    if (rp == NULL) {
        s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the reverse request build failed");
        (void)s3_quic_cancelable_stream(sc);
        (void)s3_quic_shutdown_stream(sc, S3_RDWR_SHUTDOWN);
        s3_close_connection(sc);
        return S3_ERROR;
    }

    p = rc->frame;
    p = (u_char *)s3_ssh3_channel_build_header(p, &hdr);
    p = (u_char *)s3_ssh3_encode_varint(p, S3_SSH3_MSG_CHANNEL_DATA);
    p = (u_char *)s3_ssh3_encode_sshstring(p, reqbuf, (size_t)(rp - reqbuf));
    rc->frame_len = (size_t)(p - rc->frame);

    m = s3_quic_stream_send(sc, rc->frame, rc->frame_len);

    if (m != (ssize_t)rc->frame_len) {
        s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the reverse request send failed");
        (void)s3_quic_cancelable_stream(sc);
        (void)s3_quic_shutdown_stream(sc, S3_RDWR_SHUTDOWN);
        s3_close_connection(sc);
        return S3_ERROR;
    }

    rc->sc = sc;

    if (sc->read->ready) {
        sc->read->handler(sc->read);
    }

    return S3_OK;
}

/* the reply read of a control channel (the 91 rides first) */

static void
s3_cli_rev_ctrl_read(s3_event_t *ev)
{
    s3_connection_t   *sc = ev->data;
    s3_cli_rev_ctrl_t *rc = s3_cli_rev_ctrl_of(sc);
    const u_char      *pos, *end;
    ssize_t            n;
    unsigned           ix;

    if (rc == NULL) {
        return;
    }

    ix = (unsigned)(rc - s3_cli_rev_ctrl);

    for (;;) {

        if (rc->acc_len == sizeof(rc->acc)) {
            s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the reverse reply is too big");
            s3_cli_rev_teardown(1);
            s3_cli_rc = S3_CLI_EXIT_ERROR;
            s3_cli_finalize(s3_cli_conn);
            return;
        }

        n = sc->recv(sc, rc->acc + rc->acc_len, sizeof(rc->acc) - rc->acc_len);

        if (n == (ssize_t)S3_AGAIN) {
            return;
        }

        if (n == 0) {

            /* the server closed the control channel: a reply-less
             * close is the unsupported-server shape (the reference
             * comment), a post-reply close is the normal end */

            if (!rc->replied) {
                s3_log_error(S3_LOG_ERR, &s3_cli_log, 0,
                             "the server does not support reverse forwarding (the control "
                             "channel closed without a reply)");
                s3_cli_rev_teardown(1);
                s3_cli_rc = S3_CLI_EXIT_ERROR;
                s3_cli_finalize(s3_cli_conn);
                return;
            }

            rc->sc = NULL;
            return;
        }

        if (n < 0) {
            s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the reverse control channel recv error");
            s3_cli_rev_teardown(1);
            s3_cli_rc = S3_CLI_EXIT_ERROR;
            s3_cli_finalize(s3_cli_conn);
            return;
        }

        rc->acc_len += (size_t)n;

        pos = rc->acc;
        end = rc->acc + rc->acc_len;

        while (pos < end) {

            const u_char *msg = pos;
            uint64_t      type;

            if (s3_ssh3_parse_varint(&pos, end, &type) != S3_OK) {
                pos = msg;
                break;
            }

            if (type == S3_SSH3_MSG_CHANNEL_OPEN_CONFIRMATION) {

                s3_ssh3_msg_open_confirmation_t conf;

                if (s3_ssh3_msg_parse_open_confirmation(&pos, end, &conf) != S3_OK) {
                    pos = msg;
                    break;
                }

                continue;
            }

            if (type == S3_SSH3_MSG_CHANNEL_DATA) {

                s3_ssh3_msg_data_t      data;
                s3_ssh3_reverse_reply_t reply;

                if (s3_ssh3_msg_parse_data(&pos, end, &data) != S3_OK) {
                    pos = msg;
                    break;
                }

                {
                    const u_char *rpos = data.data.data;
                    const u_char *rend = data.data.data + data.data.len;

                    if (s3_ssh3_reverse_parse_reply(&rpos, rend, &reply) != S3_OK) {
                        s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the reverse reply parse failed");
                        s3_cli_rev_teardown(1);
                        s3_cli_rc = S3_CLI_EXIT_ERROR;
                        s3_cli_finalize(s3_cli_conn);
                        return;
                    }
                }

                rc->replied = 1;

                if (s3_ssh3_reverse_reply_ok(&reply)) {

                    rc->ok = 1;

                    s3_log_error(S3_LOG_INFO, &s3_cli_log, 0,
                                 "the reverse bind %u holds the port %u", ix,
                                 (unsigned)reply.bound_port);

                    /* the runner marker (the S3CLI-AGENT-BRIDGE
                     * shape): the e2e reads the bound port out of it */

                    printf("SSH3-RFWD-OK spec=%u port=%u\n", ix, (unsigned)reply.bound_port);
                    fflush(stdout);

                } else {

                    /* the refused bind fails the run (the -L listener
                     * bind failure shape) */

                    s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the reverse bind %u denied: %.*s", ix,
                                 (int)reply.error_utf8.len, (const char *)reply.error_utf8.data);

                    printf("SSH3-RFWD-DENIED spec=%u reason=%.*s\n", ix, (int)reply.error_utf8.len,
                           (const char *)reply.error_utf8.data);
                    fflush(stdout);

                    s3_cli_rev_teardown(1);
                    s3_cli_rc = S3_CLI_EXIT_ERROR;
                    s3_cli_finalize(s3_cli_conn);
                    return;
                }

                /* the reference client closes the control channel
                 * after the reply, the fin rides the write side */

                (void)s3_quic_shutdown_stream(sc, S3_WRITE_SHUTDOWN);

                continue;
            }

            s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the reverse control unexpected message %llu",
                         (unsigned long long)type);
            s3_cli_rev_teardown(1);
            s3_cli_rc = S3_CLI_EXIT_ERROR;
            s3_cli_finalize(s3_cli_conn);
            return;
        }

        rc->acc_len = (size_t)(end - pos);
        s3_memmove(rc->acc, pos, rc->acc_len);
    }
}

/* the next pending control channel opens, one per call */

static s3_int_t
s3_cli_rev_open_pending(void)
{
    static unsigned opened;

    while (opened < s3_cli_rspec_count) {

        if (s3_cli_rev_ctrl_open(opened) != S3_OK) {
            return S3_ERROR;
        }

        opened++;
    }

    return S3_OK;
}

/* the whole reverse state dies (the teardown and the fatal exits) */

static void
s3_cli_rev_teardown(unsigned quic_alive)
{
    unsigned i;

    for (i = 0; i < S3_CLI_REV_BRIDGES; i++) {

        if (s3_cli_rev_bridge[i].used) {
            s3_cli_rev_bridge_kill(&s3_cli_rev_bridge[i], NULL);
        }
    }

    for (i = 0; i < s3_cli_rspec_count; i++) {

        if (s3_cli_rev_ctrl[i].sc != NULL) {

            if (quic_alive) {
                (void)s3_quic_shutdown_stream(s3_cli_rev_ctrl[i].sc, S3_RDWR_SHUTDOWN);
                s3_close_connection(s3_cli_rev_ctrl[i].sc);
            }

            s3_cli_rev_ctrl[i].sc = NULL;
        }
    }

    for (i = 0; i < S3_CLI_REV_ACCEPTS; i++) {
        s3_cli_rev_acc[i].used = 0;
        s3_cli_rev_acc[i].sc = NULL;
    }
}

/*
 * the local half of the agent bridge: the named pipe of the Windows
 * OpenSSH agent on win (SSH_AUTH_SOCK when it names a pipe, the
 * default agent pipe otherwise), the SSH_AUTH_SOCK stream socket on
 * unix (the dial of s3_ssh3_agent, the nonblocking fd); NULL rides
 * back on success, the teardown reason otherwise
 */

static const char *
s3_cli_agent_open(void)
{
#if (S3_WIN32)
    const char *sock;
    wchar_t     wpipe[256];
    int         wn;

    /* the SSH_AUTH_SOCK when it names a pipe, the OpenSSH for
     * Windows agent pipe otherwise */

    sock = getenv("SSH_AUTH_SOCK");

    if (sock != NULL && strncmp(sock, "\\\\", 2) == 0) {
        wn = MultiByteToWideChar(CP_UTF8, 0, sock, -1, wpipe, 256);
    } else {
        wn = MultiByteToWideChar(CP_UTF8, 0, S3_CLI_AGENT_PIPE_DEFAULT, -1, wpipe, 256);
    }

    if (wn <= 0) {
        return "the agent pipe name failed";
    }

    s3_cli_agent_pipe =
        CreateFileW(wpipe, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);

    if (s3_cli_agent_pipe == INVALID_HANDLE_VALUE) {
        s3_cli_agent_pipe = NULL;
        return "the local agent pipe is not open";
    }

    return NULL;
#else
    const char *sock = getenv("SSH_AUTH_SOCK");
    s3_str_t    path;

    if (sock == NULL || sock[0] == '\0') {
        return "SSH_AUTH_SOCK is unset";
    }

    if (s3_cli_agent_pool == NULL) {

        s3_cli_agent_pool = s3_create_pool(S3_DEFAULT_POOL_SIZE, &s3_cli_log);

        if (s3_cli_agent_pool == NULL) {
            return "the agent pool failed";
        }
    }

    path.data = (u_char *)sock;
    path.len = strlen(sock);

    s3_cli_agent_fd = s3_ssh3_agent_dial(s3_cli_agent_pool, &path);

    if (s3_cli_agent_fd < 0) {
        s3_cli_agent_fd = -1;
        return "the local agent socket is not open";
    }

    return NULL;
#endif
}

/* the channel bytes ride the transport: all of them on the sync win
 * pipe, the accepted prefix of the nonblocking unix socket (the tick
 * retries the tail, S3_AGAIN says the transport took nothing) */

static ssize_t
s3_cli_agent_send(const u_char *data, size_t n)
{
#if (S3_WIN32)
    DWORD put = 0;

    if (!WriteFile(s3_cli_agent_pipe, data, (DWORD)n, &put, NULL) || put == 0) {
        return -1;
    }

    return (ssize_t)put;
#else
    ssize_t m = send(s3_cli_agent_fd, data, n, 0);

    if (m > 0) {
        return m;
    }

    if (m < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
        return (ssize_t)S3_AGAIN;
    }

    return -1;
#endif
}

/* the transport replies: the arrived bytes, S3_AGAIN when the
 * transport is idle, -1 when it is gone */

static ssize_t
s3_cli_agent_recv(u_char *buf, size_t cap)
{
#if (S3_WIN32)
    DWORD avail = 0, got = 0;

    if (!PeekNamedPipe(s3_cli_agent_pipe, NULL, 0, NULL, &avail, NULL)) {
        return -1;
    }

    if (avail == 0) {
        return (ssize_t)S3_AGAIN;
    }

    if (avail > (DWORD)cap) {
        avail = (DWORD)cap;
    }

    if (!ReadFile(s3_cli_agent_pipe, buf, avail, &got, NULL) || got == 0) {
        return -1;
    }

    return (ssize_t)got;
#else
    ssize_t n = recv(s3_cli_agent_fd, buf, cap, 0);

    if (n > 0) {
        return n;
    }

    if (n == 0) {
        return -1; /* the orderly close of the agent */
    }

    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
        return (ssize_t)S3_AGAIN;
    }

    return -1;
#endif
}

static void
s3_cli_agent_teardown(const char *why)
{
    if (!s3_cli_agent_bridged && s3_cli_agent_sc == NULL) {
        return;
    }

    s3_log_error(S3_LOG_INFO, &s3_cli_log, 0, "the agent bridge down: %s", why);

#if (S3_WIN32)
    if (s3_cli_agent_pipe != NULL && s3_cli_agent_pipe != INVALID_HANDLE_VALUE) {
        CancelIoEx(s3_cli_agent_pipe, NULL);
        CloseHandle(s3_cli_agent_pipe);
        s3_cli_agent_pipe = NULL;
    }
#else
    if (s3_cli_agent_fd >= 0) {
        s3_ssh3_agent_close_fd(s3_cli_agent_fd);
        s3_cli_agent_fd = -1;
    }
#endif

    if (s3_cli_agent_sc != NULL) {
        (void)s3_quic_shutdown_stream(s3_cli_agent_sc, S3_RDWR_SHUTDOWN);
        s3_close_connection(s3_cli_agent_sc);
        s3_cli_agent_sc = NULL;
    }

    s3_cli_agent_bridged = 0;
    s3_cli_agent_in_len = 0;
    s3_cli_agent_frame_sent = s3_cli_agent_frame_total = 0;
    s3_cli_agent_hdr_len = 0;
}

/* the server-initiated bidi stream of the agent channel: the first
 * one bridges, the unexpected ones shut down */

static void
s3_cli_agent_accept(s3_connection_t *c)
{
    c->read->handler = s3_cli_agent_read;
    c->read->data = c;
    c->read->active = 1;

    /* the header may have landed before the arming */

    if (c->read->ready) {
        c->read->handler(c->read);
    }
}

static s3_int_t
s3_cli_agent_in_append(const u_char *data, size_t n)
{
    if (s3_cli_agent_in_len + n > s3_cli_agent_in_cap) {

        size_t  cap = s3_cli_agent_in_cap ? s3_cli_agent_in_cap : 16384;
        u_char *grown;

        while (cap < s3_cli_agent_in_len + n) {
            cap += 16384;
        }

        grown = realloc(s3_cli_agent_in, cap);

        if (grown == NULL) {
            return S3_ERROR;
        }

        s3_cli_agent_in = grown;
        s3_cli_agent_in_cap = cap;
    }

    memcpy(s3_cli_agent_in + s3_cli_agent_in_len, data, n);
    s3_cli_agent_in_len += n;

    return S3_OK;
}

/* the header phase of the accepted channel: the 90 checks, the 91
 * answers, the local agent pipe dials, the bridge lives */

static void
s3_cli_agent_read(s3_event_t *ev)
{
    s3_connection_t *sc = ev->data;
    const u_char    *pos, *end;
    ssize_t          n;

    if (s3_cli_agent_bridged) {
        return; /* the pump rides the tick */
    }

    n = sc->recv(sc, s3_cli_agent_hdr + s3_cli_agent_hdr_len,
                 sizeof(s3_cli_agent_hdr) - s3_cli_agent_hdr_len);

    if (n == (ssize_t)S3_AGAIN) {
        return;
    }

    if (n <= 0) {
        s3_cli_agent_teardown("closed before the header");
        return;
    }

    s3_cli_agent_hdr_len += (size_t)n;

    pos = s3_cli_agent_hdr;
    end = s3_cli_agent_hdr + s3_cli_agent_hdr_len;

    {
        s3_ssh3_channel_t hdr;

        if (s3_ssh3_channel_parse_header(&pos, end, &hdr) != S3_OK) {

            if (s3_cli_agent_hdr_len == sizeof(s3_cli_agent_hdr)) {
                s3_cli_agent_teardown("bad agent channel header");
            }

            return; /* the header tail waits for the next recv */
        }

        if (hdr.conversation_stream_id != s3_cli_conv_id ||
            hdr.type.len != strlen(S3_SSH3_CHANNEL_TYPE_AGENT) ||
            memcmp(hdr.type.data, S3_SSH3_CHANNEL_TYPE_AGENT, hdr.type.len) != 0) {
            s3_cli_agent_teardown("unexpected server channel");
            return;
        }
    }

    /* the 91 with our maxPacketSize, the shape of the server */

    {
        s3_ssh3_msg_open_confirmation_t conf;
        u_char                          out[32];
        u_char                         *p;
        size_t                          total;
        ssize_t                         m;

        memset(&conf, 0, sizeof(conf));
        conf.max_packet_size = S3_CLI_CHANNEL_MAX_PACKET;

        p = out;
        p = (u_char *)s3_ssh3_encode_varint(p, S3_SSH3_MSG_CHANNEL_OPEN_CONFIRMATION);
        p = (u_char *)s3_ssh3_msg_encode_open_confirmation(p, &conf);

        total = (size_t)(p - out);

        m = s3_quic_stream_send(sc, out, total);

        if (m != (ssize_t)total) {
            s3_cli_agent_teardown("confirmation send failed");
            return;
        }
    }

    /* the local half: the agent transport of the platform */

    {
        const char *why = s3_cli_agent_open();

        if (why != NULL) {
            s3_cli_agent_teardown(why);
            return;
        }
    }

    s3_cli_agent_sc = sc;
    s3_cli_agent_bridged = 1;

    printf("S3CLI-AGENT-BRIDGE\n");
    fflush(stdout);

    /* the header tail rides the channel parse (the 91 and the 94
     * of the bridge stream) */

    if (end - pos > 0) {

        size_t tail = (size_t)(end - pos);

        if (tail > s3_cli_agent_chacc_cap) {

            u_char *grown = realloc(s3_cli_agent_chacc, tail);

            if (grown == NULL) {
                s3_cli_agent_teardown("the agent buffer growth failed");
                return;
            }

            s3_cli_agent_chacc = grown;
            s3_cli_agent_chacc_cap = tail;
        }

        memcpy(s3_cli_agent_chacc, pos, tail);
        s3_cli_agent_chacc_len = tail;
    }

    s3_cli_agent_pump();
}

/* both directions: the channel payloads ride the pipe, the pipe
 * replies wrap into the 94 frames (the tail parks) */

static void
s3_cli_agent_pump(void)
{
    u_char buf[16384];

    if (!s3_cli_agent_bridged || s3_cli_agent_sc == NULL) {
        return;
    }

    for (;;) {

        ssize_t n;

        if (s3_cli_agent_chacc_len == s3_cli_agent_chacc_cap) {

            size_t  cap;
            u_char *grown;

            cap = s3_cli_agent_chacc_cap + 16384;
            grown = realloc(s3_cli_agent_chacc, cap);

            if (grown == NULL) {
                s3_cli_agent_teardown("the agent buffer growth failed");
                return;
            }

            s3_cli_agent_chacc = grown;
            s3_cli_agent_chacc_cap = cap;
        }

        n = s3_cli_agent_sc->recv(s3_cli_agent_sc, s3_cli_agent_chacc + s3_cli_agent_chacc_len,
                                  s3_cli_agent_chacc_cap - s3_cli_agent_chacc_len);

        if (n == (ssize_t)S3_AGAIN) {
            break;
        }

        if (n <= 0) {
            s3_cli_agent_teardown("the agent channel closed");
            return;
        }

        s3_cli_agent_chacc_len += (size_t)n;

        {
            const u_char *pos = s3_cli_agent_chacc;
            const u_char *end = s3_cli_agent_chacc + s3_cli_agent_chacc_len;

            while (pos < end) {

                const u_char *msg = pos;
                uint64_t      type;

                if (s3_ssh3_parse_varint(&pos, end, &type) != S3_OK) {
                    pos = msg;
                    break;
                }

                if (type == S3_SSH3_MSG_CHANNEL_OPEN_CONFIRMATION) {

                    s3_ssh3_msg_open_confirmation_t conf;

                    if (s3_ssh3_msg_parse_open_confirmation(&pos, end, &conf) != S3_OK) {
                        pos = msg;
                        break;
                    }

                    s3_cli_agent_peer_mps = conf.max_packet_size;
                    continue;
                }

                if (type == S3_SSH3_MSG_CHANNEL_DATA) {

                    s3_ssh3_msg_data_t data;

                    if (s3_ssh3_msg_parse_data(&pos, end, &data) != S3_OK) {
                        pos = msg;
                        break;
                    }

                    /* the probe bytes ride the pipe */

                    if (data.data.len > 0 &&
                        s3_cli_agent_in_append(data.data.data, data.data.len) != S3_OK) {
                        s3_cli_agent_teardown("the agent buffer growth failed");
                        return;
                    }

                    continue;
                }

                s3_cli_agent_teardown("the agent unexpected message");
                return;
            }

            s3_cli_agent_chacc_len = (size_t)(end - pos);
            memmove(s3_cli_agent_chacc, pos, s3_cli_agent_chacc_len);
        }
    }

    /* the channel bytes ride the transport (the tail parks for the
     * next tick when the nonblocking socket takes a prefix) */

    while (s3_cli_agent_in_len > 0) {

        ssize_t put = s3_cli_agent_send(s3_cli_agent_in, s3_cli_agent_in_len);

        if (put == (ssize_t)S3_AGAIN) {
            return; /* the transport took nothing, the tick retries */
        }

        if (put <= 0) {
            s3_cli_agent_teardown("the agent transport write failed");
            return;
        }

        memmove(s3_cli_agent_in, s3_cli_agent_in + put, s3_cli_agent_in_len - (size_t)put);
        s3_cli_agent_in_len -= (size_t)put;
    }

    /* the replies drain until the transport runs idle */

    for (;;) {

        ssize_t got = s3_cli_agent_recv(buf, sizeof(buf));
        ssize_t m;
        size_t  chunk;

        if (got == (ssize_t)S3_AGAIN) {
            break;
        }

        if (got <= 0) {
            s3_cli_agent_teardown("the agent transport read failed");
            return;
        }

        /* the reply bytes accumulate into the 94 frames under the
         * channel maxPacketSize, a partial send parks the tail */

        {
            size_t  piece = sizeof(s3_cli_agent_acc) - s3_cli_agent_acc_len;
            u_char *p;

            if (piece > (size_t)got) {
                piece = (size_t)got;
            }

            memcpy(s3_cli_agent_acc + s3_cli_agent_acc_len, buf, piece);
            s3_cli_agent_acc_len += piece;

            /* the byte stream sends whatever accumulated: a partial
             * frame is the wire shape, the wait would strand the
             * short answers of the agent */

            chunk = s3_ssh3_channel_chunk_size(s3_cli_agent_peer_mps, 0);

            if (chunk > s3_cli_agent_acc_len) {
                chunk = s3_cli_agent_acc_len;
            }

            p = s3_cli_agent_frame;
            p = (u_char *)s3_ssh3_encode_varint(p, S3_SSH3_MSG_CHANNEL_DATA);
            p = (u_char *)s3_ssh3_encode_varint(p, chunk);
            memcpy(p, s3_cli_agent_acc, chunk);

            s3_cli_agent_frame_total = (size_t)(p - s3_cli_agent_frame) + chunk;
            s3_cli_agent_frame_sent = 0;

            memmove(s3_cli_agent_acc, s3_cli_agent_acc + chunk, s3_cli_agent_acc_len - chunk);
            s3_cli_agent_acc_len -= chunk;
        }

        m = s3_quic_stream_send(s3_cli_agent_sc, s3_cli_agent_frame + s3_cli_agent_frame_sent,
                                s3_cli_agent_frame_total - s3_cli_agent_frame_sent);

        if (m == (ssize_t)S3_AGAIN) {
            return; /* the tick retries the parked tail */
        }

        if (m <= 0) {
            s3_cli_agent_teardown("the agent channel send failed");
            return;
        }

        s3_cli_agent_frame_sent += (size_t)m;
    }
}

/* === the proxy jump (-J [user@]host[:port], the tunnel and the
 * loopback bridge, the interop shape): phase 1 dials the jump host
 * byte-for-byte like the normal run, the direct-udp channel to the
 * inner server address tunnels the inner connection, the loopback
 * socket pair feeds it; the inner conn then dials against the tunnel
 * side with the path mtu pinned to the 1200 floor === */

/*
 * the hop lookup for the shared handlers: the datagram handler rides
 * the connection pointer, the channel reader rides the channel
 * pointer (the machine carries per-level state, the pointers key it)
 */

static s3_cli_jump_hop_t *
s3_cli_jump_hop_by_conn(s3_connection_t *c)
{
    unsigned i;

    for (i = 0; i < s3_cli_jump_n; i++) {

        if (s3_cli_jump_hops[i].cli == c) {
            return &s3_cli_jump_hops[i];
        }
    }

    return NULL;
}

static s3_cli_jump_hop_t *
s3_cli_jump_hop_by_channel(s3_connection_t *c)
{
    unsigned i;

    for (i = 0; i < s3_cli_jump_n; i++) {

        if (s3_cli_jump_hops[i].channel == c) {
            return &s3_cli_jump_hops[i];
        }
    }

    return NULL;
}

/* the bridge read handler rides the b-side connection pointer (the
 * event layer owns ev->data, the hop lookup goes through the bridge
 * map) */

static s3_cli_jump_hop_t *
s3_cli_jump_hop_by_bridge(s3_connection_t *c)
{
    unsigned i;

    for (i = 0; i < s3_cli_jump_n; i++) {

        if (s3_cli_jump_hops[i].bridge != NULL && s3_cli_jump_hops[i].bridge->bc == c) {
            return &s3_cli_jump_hops[i];
        }
    }

    return NULL;
}

/*
 * the packet DCID of the bridge return path (RFC 9000, 12.2: the cid
 * bytes ride the header in the clear): the long header carries the
 * length, the short one rides the local cid length of the next conn
 * - the match against the next conn's client ids pins the demotion
 * target (the DCID-based demotion of the spec 16.4)
 */

static unsigned
s3_cli_jump_dcid_match(s3_cli_jump_hop_t *hop, const u_char *data, size_t len)
{
    s3_quic_connection_t *qc;
    s3_queue_t           *q;
    s3_quic_client_id_t  *cid;
    const u_char         *id;
    size_t                idlen = 0;

    if (hop->inner == NULL || len < 7) {
        return 0;
    }

    if (data[0] & 0x80) {

        /* the long header: the version rides [1..4], the dcid
         * length byte 5, the cid bytes follow (the version
         * negotiation shape parses the same way) */

        idlen = data[5];

        if (idlen == 0 || idlen > S3_QUIC_CID_LEN_MAX || 6 + idlen > len) {
            return 0;
        }

        id = data + 6;

    } else if (data[0] & 0x40) {

        /* the short header: the dcid is the next conn's local cid,
         * its length rides the client id list (the header
         * protection never covers the cid bytes) */

        id = data + 1;

    } else {
        return 0;
    }

    qc = s3_quic_get_connection(hop->inner);

    if (qc == NULL) {
        return 0;
    }

    for (q = s3_queue_head(&qc->client_ids); q != s3_queue_sentinel(&qc->client_ids);
         q = s3_queue_next(q)) {
        cid = s3_queue_data(q, s3_quic_client_id_t, queue);

        if (idlen != 0 && cid->len != idlen) {
            continue;
        }

        if (idlen == 0 && (cid->len == 0 || 1 + cid->len > len)) {
            continue;
        }

        if (s3_memcmp(id, cid->id, cid->len) == 0) {
            return 1;
        }
    }

    return 0;
}

/*
 * the one-shot demotion of the next leg conn (spec 16.4): the quic-go
 * peers ack any probe size, the return packets of the next leg grow
 * past the bridge budget and the hop's output builder drops them -
 * the oversized return datagram is the evidence, the DCID pins the
 * conn, the cap rides the tunnel budget minus the bridge overhead
 */

static void
s3_cli_jump_cap_inner(s3_cli_jump_hop_t *hop, const u_char *data, size_t len)
{
    s3_quic_connection_t *tq;
    size_t                ovr;

    if (hop->mtu_capped || hop->inner == NULL) {
        return;
    }

    if (!s3_cli_jump_dcid_match(hop, data, len)) {
        return;
    }

    tq = s3_quic_get_connection(hop->cli);

    if (tq == NULL || tq->path == NULL || tq->path->mtu <= hop->bridge_cap) {
        return;
    }

    /* the bridge level overhead: the hop conn's current packet
     * budget minus the next leg's datagram cap */

    ovr = tq->path->mtu - hop->bridge_cap;

    s3_quic_conn_mtu_cap_tunnel(hop->inner, hop->cli, ovr);

    hop->mtu_capped = 1;
}

/*
 * the datagram handler of a hop conversation: the tunnel frames
 * carry the prefix of the hop channel, the payloads are the raw quic
 * packets of the next leg, one send() into the bridge socket b
 * delivers them; a dropped datagram stays a loss the next leg
 * recovers from (RFC 768, RFC 9002)
 */

static void
s3_cli_jump_datagram(s3_connection_t *c, s3_chain_t *data)
{
    s3_cli_jump_hop_t *hop;
    u_char             flat[S3_CLI_JUMP_OUTER_MTU + 16];
    u_char            *p;
    size_t             len = 0;
    s3_chain_t        *cl;
    const u_char      *pos, *end;
    uint64_t           csid, chid;
    s3_str_t           payload;
    ssize_t            n;

    hop = s3_cli_jump_hop_by_conn(c);

    if (hop == NULL || hop->bridge == NULL || hop->bridge->b == INVALID_SOCKET) {
        return;
    }

    for (cl = data; cl != NULL; cl = cl->next) {
        len += s3_buf_size(cl->buf);
    }

    if (len > sizeof(flat)) {
        return;
    }

    p = flat;

    for (cl = data; cl != NULL; cl = cl->next) {
        p = s3_cpymem(p, cl->buf->pos, s3_buf_size(cl->buf));
    }

    pos = flat;
    end = flat + len;

    if (s3_ssh3_dgram_parse(&pos, end, &csid, &chid, &payload) != S3_OK) {
        return;
    }

    if (csid != hop->conv_id || chid != hop->ch_id) {
        return;
    }

    if (payload.len > hop->bridge_cap) {

        /*
         * the return packet of the next leg outran the bridge
         * budget: the packet DCID pins the next conn and the
         * one-shot demotion caps its path at the bridge reality
         * (spec 16.4); the current datagram drops, the QUIC
         * retransmission rides the shrunk size
         */

        s3_cli_jump_cap_inner(hop, payload.data, payload.len);

        return;
    }

    n = send(hop->bridge->b, (const char *)payload.data, payload.len, 0);

    (void)n; /* a short send is a loss the next leg recovers from */
}

/*
 * the tunnel side of a bridge: the quic packets of the next leg recv
 * straight behind the prefix (the payload bytes never move), one
 * datagram per send; the congested channel parks the frame and puts
 * the read event to sleep until the flush drains it
 */

static void
s3_cli_jump_bridge_read(s3_event_t *ev)
{
    s3_cli_jump_hop_t    *hop = s3_cli_jump_hop_by_bridge(ev->data);
    s3_cli_jump_bridge_t *br;
    size_t                pre;
    ssize_t               n;

    if (hop == NULL || hop->bridge == NULL) {
        return;
    }

    br = hop->bridge;

    if (br->parked > 0) {
        return;
    }

    pre = s3_ssh3_dgram_prefix_size(hop->conv_id, hop->ch_id);

    for (;;) {

        n = recv(br->b, (char *)br->frame + pre, sizeof(br->frame) - pre, 0);

        if (n < 0) {

            if (s3_socket_errno == S3_EAGAIN) {
                return;
            }

            /* the bridge socket died: the next leg has no transport
             * left, the verdict ends the run */

            s3_cli_verdict = 1;
            s3_cli_exit_code = S3_CLI_EXIT_ERROR;

            return;
        }

        if (n == 0) {
            /* a zero-length datagram carries nothing */
            continue;
        }

        if ((size_t)n > hop->bridge_cap) {
            /* the next level pins below the cap, the rest drops */
            continue;
        }

        {
            u_char *p = br->frame;
            size_t  len;

            p = (u_char *)s3_ssh3_encode_varint(p, hop->conv_id);
            p = (u_char *)s3_ssh3_encode_varint(p, hop->ch_id);

            len = (size_t)(p - br->frame) + (size_t)n;

            if (s3_quic_send_datagram(hop->cli, br->frame, len) != S3_OK) {

                /* the channel is full: park the frame, the read
                 * event sleeps until the flush drains the queue */

                br->parked = len;

                (void)s3_event_actions.del_event(br->bc->read, S3_READ_EVENT, 0);

                return;
            }
        }
    }
}

/* the parked frame retries each pass, the read event wakes on success */

static void
s3_cli_jump_bridge_flush(s3_cli_jump_hop_t *hop)
{
    s3_cli_jump_bridge_t *br;

    if (hop == NULL || hop->bridge == NULL) {
        return;
    }

    br = hop->bridge;

    if (br->parked == 0) {
        return;
    }

    if (s3_quic_send_datagram(hop->cli, br->frame, br->parked) != S3_OK) {
        /* still congested, the next pass retries */
        return;
    }

    br->parked = 0;

    (void)s3_event_actions.add_event(br->bc->read, S3_READ_EVENT, 0);
}

/* any hop conversation gone strands the chain, the run ends */

static unsigned
s3_cli_jump_chain_gone(void)
{
    unsigned i;

    for (i = 0; i < s3_cli_jump_n; i++) {

        if (s3_cli_jump_hops[i].cli != NULL &&
            s3_quic_get_connection(s3_cli_jump_hops[i].cli) == NULL) {
            return 1;
        }
    }

    return 0;
}

/*
 * the loopback socket pair of a hop: two udp sockets bound to
 * 127.0.0.1:0 and connected to each other, a becomes the fd of the
 * next conversation, b is the tunnel side the bridge reads
 */

static s3_int_t
s3_cli_jump_bridge_create(s3_event_ctx_t *ctx, s3_cli_jump_hop_t *hop)
{
    struct sockaddr_in    a, b;
    socklen_t             len;
    s3_cli_jump_bridge_t *br;

    br = &s3_cli_jump_bridges[hop - s3_cli_jump_hops];
    hop->bridge = br;

    s3_memzero(&a, sizeof(a));
    s3_memzero(&b, sizeof(b));

    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    br->a = socket(AF_INET, SOCK_DGRAM, 0);
    br->b = socket(AF_INET, SOCK_DGRAM, 0);

    if (br->a == INVALID_SOCKET || br->b == INVALID_SOCKET) {
        return S3_ERROR;
    }

    if (s3_nonblocking((s3_fd_t)br->a) != S3_OK || s3_nonblocking((s3_fd_t)br->b) != S3_OK) {
        return S3_ERROR;
    }

    if (bind(br->a, (struct sockaddr *)&a, sizeof(a)) != 0) {
        return S3_ERROR;
    }

    len = sizeof(a);

    if (getsockname(br->a, (struct sockaddr *)&a, &len) != 0) {
        return S3_ERROR;
    }

    b = a;
    b.sin_port = 0;

    if (bind(br->b, (struct sockaddr *)&b, sizeof(b)) != 0) {
        return S3_ERROR;
    }

    len = sizeof(b);

    if (getsockname(br->b, (struct sockaddr *)&b, &len) != 0) {
        return S3_ERROR;
    }

    br->sa = b;

    if (connect(br->a, (struct sockaddr *)&b, sizeof(b)) != 0 ||
        connect(br->b, (struct sockaddr *)&a, sizeof(a)) != 0) {
        return S3_ERROR;
    }

    br->bc = s3_get_connection(ctx, (s3_fd_t)br->b);

    if (br->bc == NULL) {
        return S3_ERROR;
    }

    br->bc->read->handler = s3_cli_jump_bridge_read;

    return s3_event_actions.add_event(br->bc->read, S3_READ_EVENT, 0);
}

/*
 * the hop channel reader: the direct-udp channel carries no stream
 * data, the tunnel lives once the 91 confirmation came back
 */

static void
s3_cli_jump_ch_read(s3_event_t *ev)
{
    s3_cli_jump_hop_t *hop;
    s3_connection_t   *sc;
    const u_char      *pos, *end;
    ssize_t            n;

    hop = s3_cli_jump_hop_by_channel(ev->data);

    if (hop == NULL || hop->ch_confirmed) {
        return;
    }

    sc = ev->data;

    n = sc->recv(sc, hop->ch_buf + hop->ch_len, sizeof(hop->ch_buf) - hop->ch_len);

    if (n == (ssize_t)S3_AGAIN) {
        return;
    }

    if (n <= 0) {
        fprintf(stderr, "ssh3: the jump channel closed before the confirmation\n");
        s3_cli_verdict = 1;
        s3_cli_exit_code = S3_CLI_EXIT_ERROR;
        return;
    }

    hop->ch_len += (size_t)n;

    pos = hop->ch_buf;
    end = hop->ch_buf + hop->ch_len;

    while (pos < end) {

        const u_char *msg = pos;
        uint64_t      type;

        if (s3_ssh3_parse_varint(&pos, end, &type) != S3_OK) {
            /* a partial type varint, the next recv completes it */
            pos = msg;
            break;
        }

        if (type == S3_SSH3_MSG_CHANNEL_OPEN_CONFIRMATION) {

            s3_ssh3_msg_open_confirmation_t conf;

            if (s3_ssh3_msg_parse_open_confirmation(&pos, end, &conf) != S3_OK) {
                pos = msg;
                break;
            }

            hop->ch_confirmed = 1;
            continue;
        }

        fprintf(stderr, "ssh3: unexpected jump channel message %llu\n", (unsigned long long)type);
        s3_cli_verdict = 1;
        s3_cli_exit_code = S3_CLI_EXIT_ERROR;
        return;
    }

    /* the consumed bytes compact to the front of the accumulator */

    hop->ch_len = (size_t)(end - pos);
    s3_memmove(hop->ch_buf, pos, hop->ch_len);
}

/*
 * one hop of the jump chain: the connection runs the normal h3
 * bring-up, the CONNECT answers 200 and the direct-udp channel to
 * the next leg confirms; the hop conversation stays open for the
 * whole run, its events ride the same loop the destination conn uses
 * below.  The first hop rides its own socket (the caller dials the
 * resolved hop address), the deeper hops dial through the previous
 * hop's bridge socket pair.  The -i mode builds the JWT of the hop
 * exporter (the bearer binds the live TLS session), the -U mode
 * rides the Basic string unchanged
 */

static s3_int_t
s3_cli_jump_dial(s3_event_ctx_t *ctx, s3_cli_jump_hop_t *hop, s3_fd_t fd,
                 const struct sockaddr *peer, socklen_t peer_len, s3_msec_t start,
                 s3_msec_t timeout)
{
    u_char                alpn_wire[8];
    s3_str_t              alpn;
    s3_quic_conf_t       *conf = &hop->conf;
    s3_quic_connection_t *qc;
    s3_uint_t             i;
    unsigned              outermost = (hop == &s3_cli_jump_hops[0]);

    /* the shared h3 response state resets per hop: the CONNECT and
     * the :status of the previous leg replay clean */

    s3_cli_status_seen = 0;
    s3_cli_status = 0;
    s3_cli_resp_len = 0;
    s3_memzero(&s3_cli_h3parse, sizeof(s3_cli_h3parse));

    hop->cli = s3_get_connection(ctx, fd);

    if (hop->cli == NULL) {
        fprintf(stderr, "ssh3: the jump connection alloc failed\n");
        return S3_ERROR;
    }

    hop->cli->pool = s3_create_pool((size_t)S3_DEFAULT_POOL_SIZE, &s3_cli_log);

    if (hop->cli->pool == NULL) {
        return S3_ERROR;
    }

    hop->cli->sockaddr = (struct sockaddr *)s3_palloc(hop->cli->pool, peer_len);

    if (hop->cli->sockaddr == NULL) {
        return S3_ERROR;
    }

    s3_memcpy(hop->cli->sockaddr, peer, peer_len);
    hop->cli->socklen = peer_len;

    alpn_wire[0] = (u_char)2;
    alpn_wire[1] = 'h';
    alpn_wire[2] = '3';

    alpn.data = alpn_wire;
    alpn.len = 3;

    s3_memzero(conf, sizeof(s3_quic_conf_t));

    conf->ssl = s3_ssl_client_create(&s3_cli_log, &alpn);

    if (conf->ssl == NULL) {
        fprintf(stderr, "ssh3: the jump ssl init failed\n");
        return S3_ERROR;
    }

    /* the trust store of the hop rides the session policy (the
     * wave 14), the pins land behind it */

    if (s3_trust_store_build(conf->ssl->ctx, s3_cli_trust_policy, &s3_cli_log) != S3_OK) {
        s3_log_error(S3_LOG_ERR, &s3_cli_log, 0, "the trust store build failed");
        return S3_ERROR;
    }

    /* the pinned anchors of the hop ride the hop store before the
     * dial (canon 2.2, the main conn loads its own) */

    s3_cli_load_pins(conf->ssl, hop->hostkey);

    conf->ctx = ctx;
    conf->handshake_timeout = timeout;
    /* the 24 h idle of the ssh2 canon (the wave 1d, the same window
     * the home conf rides): the jump conversation stays alive while
     * the inner conn parks */
    conf->idle_timeout = (24 * 60 * 60 * 1000);
    conf->keepalive = 1;
    conf->stream_buffer_size = 1 << 20;
    conf->max_concurrent_streams_bidi = 16;
    conf->max_concurrent_streams_uni = 16;
    conf->active_connection_id_limit = 8;

    /*
     * the tunnel frames carry the 1200-byte inner packets with the
     * prefix on top, the advertised acceptance must cover them
     */

    conf->max_datagram_frame_size = S3_CLI_JUMP_DGRAM_SIZE;
    conf->datagram_handler = s3_cli_jump_datagram;

    /* the server's uni streams go to the session port, like at home */

    conf->stream_handler = s3_cli_client_stream;

    for (i = 0; i < S3_QUIC_AV_KEY_LEN; i++) {
        conf->av_token_key[i] = (u_char)(0xa0 + i);
        conf->sr_token_key[i] = (u_char)(0xb0 + i);
    }

    if (s3_event_actions.add_event(hop->cli->read, S3_READ_EVENT, 0) != S3_OK) {
        return S3_ERROR;
    }

    if (s3_quic_connect(hop->cli, conf) != S3_OK) {
        fprintf(stderr, "ssh3: the jump connect failed\n");
        return S3_ERROR;
    }

    for (;;) {

        s3_event_process_posted(ctx, &ctx->posted_events);

        s3_process_events_and_timers(ctx);

        qc = s3_quic_get_connection(hop->cli);

        if (qc == NULL) {
            fprintf(stderr, "ssh3: the jump connection is gone\n");
            return S3_ERROR;
        }

        /* the deeper hops live inside the previous hop's datagrams:
         * the level budget pins BOTH ends of the discovery (mtu and
         * max_mtu), the binary search below the cap would never
         * reach the budget (the midpoint probe) and the dgram frame
         * of the next level would park forever */

        if (!outermost && qc->path != NULL && hop->mtu_pin != 0) {
            qc->path->max_mtu = hop->mtu_pin;
            qc->path->mtu = hop->mtu_pin;
        }

        if (!hop->hs && hop->cli->ssl != NULL && hop->cli->ssl->handshaked) {

            /* the hostkey gate: the chain verdict, the SAN, the pins
             * and the SSHFP policy of the hop ride the same machine
             * as the main conn (the canon 2.2-2.5), and it closes
             * before any credential goes out */

            if (s3_cli_cert_check_conn(hop->cli, hop->hostkey) != S3_OK) {
                return S3_ERROR;
            }

            hop->hs = 1;

            /* the h3 session first, the same the main run does */

            if (s3_h3_get_session(hop->cli) == NULL && s3_h3_init_session(hop->cli) != S3_OK) {
                fprintf(stderr, "ssh3: the jump h3 session init failed\n");
                return S3_ERROR;
            }

            hop->stream = s3_quic_open_stream(hop->cli, 1);

            if (hop->stream == NULL) {
                fprintf(stderr, "ssh3: the jump stream open failed\n");
                return S3_ERROR;
            }

            hop->conv_id = ((s3_quic_stream_t *)hop->stream->data)->id;

            hop->stream->read->handler = s3_cli_ctrl_read;
            hop->stream->read->data = hop->stream;
            hop->stream->read->active = 1;

            /*
             * the transport parameters are final at the handshake: a
             * jump peer that cannot take this level's tunnel frames
             * is a configuration error, fail at once
             */

            if (qc->ctp.max_datagram_frame_size < hop->dgram_need) {
                fprintf(stderr,
                        "ssh3: the jump peer max_datagram_frame_size %u is below the tunnel "
                        "need %u (the jump server wants -d %u)\n",
                        (unsigned)qc->ctp.max_datagram_frame_size, hop->dgram_need,
                        S3_CLI_JUMP_DGRAM_SIZE);
                return S3_ERROR;
            }

            /* the hop auth rides the same scheme: the JWT of the
             * hop exporter for the -i mode, the Basic string for
             * the -U mode, the per-hop oidc flow for the --oidc-*
             * (each hop conversation carries its own exporter and
             * its own nonce, the token of one hop never serves
             * another) */

            if (s3_cli_auth == S3_CLI_AUTH_PUBKEY) {

                if (s3_cli_jwt_build_user(hop->cli->ssl->connection, hop->user, hop->bearer,
                                          sizeof(hop->bearer)) != S3_OK) {
                    return S3_ERROR;
                }

                hop->auth = hop->bearer;

            } else if (s3_cli_auth == S3_CLI_AUTH_BASIC) {
                hop->auth = s3_cli_basic;

            } else if (s3_cli_auth == S3_CLI_AUTH_OIDC) {

                if (s3_cli_oidc_acquire(hop->cli->ssl->connection, hop->bearer,
                                        sizeof(hop->bearer)) != S3_OK) {
                    return S3_ERROR;
                }

                hop->auth = hop->bearer;
            }
        }

        if (hop->hs && !hop->req_sent) {

            u_char  frame[1024];
            u_char *buf = frame, *heap = NULL, *p;
            size_t  sec_len, alloc, total;
            ssize_t m;

            sec_len = s3_cli_jump_h3_section(hop, NULL);

            alloc = s3_ssh3_frame_headers_overhead(sec_len) + sec_len;

            /* the hop bearer rides the authorization (the C-45): the
             * oversized section takes the heap frame of the measured
             * size, the rule stays the guard */

            if (s3_ssh3_frame_headers_fits(sec_len, sizeof(frame)) != S3_OK) {

                heap = malloc(alloc);

                if (heap == NULL) {
                    fprintf(stderr, "ssh3: the jump CONNECT frame alloc failed\n");
                    return S3_ERROR;
                }

                buf = heap;
            }

            p = buf;
            p = (u_char *)s3_h3_encode_varlen_int(p, S3_H3_FRAME_HEADERS);
            p = (u_char *)s3_h3_encode_varlen_int(p, sec_len);
            sec_len = s3_cli_jump_h3_section(hop, p);
            total = (size_t)(p - buf) + sec_len;

            /* the write pass must land the measured form, a
             * divergence refuses before the send */

            if (total != alloc) {
                fprintf(stderr, "ssh3: the jump CONNECT section size diverged\n");
                free(heap);
                return S3_ERROR;
            }

            m = s3_quic_stream_send(hop->stream, buf, total);

            /* the transport copies the consumed bytes into the send
             * buffer, the frame is dead on return (the S3_AGAIN
             * consumed nothing) */

            free(heap);

            if (m == (ssize_t)S3_AGAIN) {
                /* the window opens on the write event, retried next pass */
            } else if (m != (ssize_t)total) {
                fprintf(stderr, "ssh3: the jump request send failed\n");
                return S3_ERROR;

            } else {
                hop->req_sent = 1;
            }
        }

        if (s3_cli_status_seen && hop->channel == NULL) {

            /* the direct-udp channel comes up right after the 200:
             * the target extension carries the next leg address (the
             * next hop, the last hop rides the destination), the 91
             * confirmation completes the tunnel */

            hop->channel = s3_quic_open_stream(hop->cli, 1);

            if (hop->channel == NULL) {
                fprintf(stderr, "ssh3: the jump channel open failed\n");
                return S3_ERROR;
            }

            hop->ch_id = ((s3_quic_stream_t *)hop->channel->data)->id;

            hop->channel->read->handler = s3_cli_jump_ch_read;
            hop->channel->read->data = hop->channel;
            hop->channel->read->active = 1;
        }

        if (s3_cli_status_seen && !hop->ch_sent) {

            u_char                   frame[1024];
            u_char                  *p;
            s3_ssh3_channel_t        hdr;
            s3_ssh3_forward_target_t target;
            size_t                   total;
            ssize_t                  m;

            s3_memzero(&hdr, sizeof(hdr));

            hdr.conversation_stream_id = hop->conv_id;
            hdr.max_packet_size = S3_CLI_CHANNEL_MAX_PACKET;
            hdr.type.data = (u_char *)S3_SSH3_CHANNEL_TYPE_DIRECT_UDP;
            hdr.type.len = strlen(S3_SSH3_CHANNEL_TYPE_DIRECT_UDP);

            p = frame;
            p = (u_char *)s3_ssh3_channel_build_header(p, &hdr);

            /* the family-tagged target extension (the wire shape of
             * the v6 wave): the resolved family of the next leg
             * rides, the 4- or the 16-byte form follows */

            if (hop->tgt.ss_family == AF_INET6) {

                struct sockaddr_in6 *in6 = (struct sockaddr_in6 *)&hop->tgt;

                target.family = 6;
                target.ip_len = 16;
                memcpy(target.ip, &in6->sin6_addr, 16);
                target.port = ntohs(in6->sin6_port);

            } else {

                struct sockaddr_in *in = (struct sockaddr_in *)&hop->tgt;

                target.family = 4;
                target.ip_len = 4;
                memcpy(target.ip, &in->sin_addr, 4);
                target.port = ntohs(in->sin_port);
            }

            p = s3_ssh3_forward_build_target(p, &target);

            total = (size_t)(p - frame);

            m = s3_quic_stream_send(hop->channel, frame, total);

            if (m == (ssize_t)S3_AGAIN) {
                /* the window opens on the write event, retried next pass */
            } else if (m != (ssize_t)total) {
                fprintf(stderr, "ssh3: the jump channel send failed\n");
                return S3_ERROR;

            } else {
                hop->ch_sent = 1;
            }
        }

        if (hop->ch_confirmed) {
            return S3_OK;
        }

        if (s3_current_msec - start > timeout) {
            fprintf(stderr, "ssh3: the jump tunnel timed out (hs=%u req=%u status=%u ch=%u)\n",
                    hop->hs, hop->req_sent, s3_cli_status_seen, hop->ch_sent);
            return S3_ERROR;
        }
    }
}

/* === the ControlMaster (-M): the control plane rides the named
 * pipe instances of win and the stream sockets of unix, the session
 * channels ride the shared connection === */

/* the control endpoint name: the FNV of the home behind the pipe
 * namespace of win, the $TMPDIR socket of unix (the sun_path cap
 * guards the custom TMPDIR, the per-user hash keeps the uniqueness) */

static void
s3_cli_cm_pipe_name(char *out, size_t size)
{
#if (S3_WIN32)
    const char *home = getenv("USERPROFILE");
    const char *s = home != NULL ? home : "ssh3";
    uint64_t    h = 0xcbf29ce484222325ULL;

    while (*s != '\0') {
        h ^= (u_char)*s++;
        h *= 0x100000001b3ULL;
    }

    snprintf(out, size, "\\\\.\\pipe\\ssh3-cm-%08x%08x", (unsigned)(h >> 32), (unsigned)h);
#else
    const char *home = getenv("HOME");
    const char *s = home != NULL ? home : "ssh3";
    const char *tmp = getenv("TMPDIR");
    uint64_t    h = 0xcbf29ce484222325ULL;

    while (*s != '\0') {
        h ^= (u_char)*s++;
        h *= 0x100000001b3ULL;
    }

    if (tmp == NULL || strlen(tmp) + 26 >= sizeof(((struct sockaddr_un *)NULL)->sun_path)) {
        tmp = "/tmp";
    }

    snprintf(out, size, "%s/ssh3-cm-%08x%08x", tmp, (unsigned)(h >> 32), (unsigned)h);
#endif
}

/*
 * the control-plane transport primitives, the shape both the tick
 * pump of the master conns and the sequential slave client need: the
 * poll of the arrived bytes, the read and the write with the parked
 * tails, the plain close of the client half.  The win sync named pipe
 * and the unix stream socket answer the same three-state contract:
 * S3_AGAIN says "nothing yet, alive", the negative says "gone"
 */

static unsigned
s3_cli_cm_h_valid(s3_cli_cm_h_t h)
{
#if (S3_WIN32)
    return (h != NULL && h != INVALID_HANDLE_VALUE) ? 1u : 0u;
#else
    return h >= 0;
#endif
}

static int
s3_cli_cm_h_poll(s3_cli_cm_h_t h)
{
#if (S3_WIN32)
    DWORD avail = 0;

    if (!PeekNamedPipe(h, NULL, 0, NULL, &avail, NULL)) {
        return -1;
    }

    return avail > 0 ? 1 : 0;
#else
    struct pollfd pfd;
    int           r;

    pfd.fd = h;
    pfd.events = POLLIN | POLLHUP;
    pfd.revents = 0;

    r = poll(&pfd, 1, 0);

    if (r < 0) {
        return errno == EINTR ? 0 : -1;
    }

    return r > 0 ? 1 : 0;
#endif
}

static ssize_t
s3_cli_cm_h_read(s3_cli_cm_h_t h, u_char *buf, size_t cap)
{
#if (S3_WIN32)
    DWORD got = 0;

    if (!ReadFile(h, buf, (DWORD)cap, &got, NULL) || got == 0) {
        return 0; /* the eof shape of the pipe */
    }

    return (ssize_t)got;
#else
    ssize_t n = read(h, buf, cap);

    if (n > 0) {
        return n;
    }

    if (n == 0) {
        return 0; /* the peer closed */
    }

    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
        return (ssize_t)S3_AGAIN;
    }

    return -1;
#endif
}

static ssize_t
s3_cli_cm_h_write(s3_cli_cm_h_t h, const u_char *data, size_t n)
{
#if (S3_WIN32)
    DWORD put = 0;

    if (!WriteFile(h, data, (DWORD)n, &put, NULL) || put == 0) {
        return -1;
    }

    return (ssize_t)put;
#else
    ssize_t m = write(h, data, n);

    if (m > 0) {
        return m;
    }

    if (m < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
        return (ssize_t)S3_AGAIN;
    }

    return -1;
#endif
}

static void
s3_cli_cm_h_close(s3_cli_cm_h_t h)
{
#if (S3_WIN32)
    CloseHandle(h);
#else
    close(h);
#endif
}

#if (S3_WIN32)

/* the accept thread: the blocking ConnectNamedPipe loop, the
 * connected handles queue for the tick (the sync server shape; a
 * client that connected between the create and the connect answers
 * ERROR_PIPE_CONNECTED and rides the queue the same way) */

static void
s3_cli_cm_acc_push(HANDLE h)
{
    EnterCriticalSection(&s3_cli_cm_acc_cs);

    if (s3_cli_cm_acc_head - s3_cli_cm_acc_tail < S3_CLI_CM_ACC_QUEUE) {
        s3_cli_cm_acc_queue[s3_cli_cm_acc_head++ % S3_CLI_CM_ACC_QUEUE] = h;

    } else {
        CloseHandle(h); /* the queue overflow, the client retries */
    }

    LeaveCriticalSection(&s3_cli_cm_acc_cs);
}

static unsigned __stdcall s3_cli_cm_accept_thread(void *arg)
{
    wchar_t w[256];
    int     wn;
    DWORD   err;

    (void)arg;

    wn = MultiByteToWideChar(CP_UTF8, 0, s3_cli_cm_path, -1, w, 256);

    if (wn <= 0) {
        s3_cli_cm_acc_failed = 1;
        SetEvent(s3_cli_cm_acc_armed);
        return 0;
    }

    while (s3_cli_cm_acc_run) {

        s3_cli_cm_listen_h =
            CreateNamedPipeW(w, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                             PIPE_UNLIMITED_INSTANCES, 65536, 65536, 0, NULL);

        if (s3_cli_cm_listen_h == INVALID_HANDLE_VALUE) {
            s3_cli_cm_acc_failed = GetLastError();
            SetEvent(s3_cli_cm_acc_armed);
            break;
        }

        SetEvent(s3_cli_cm_acc_armed); /* the first instance is up */

        if (ConnectNamedPipe(s3_cli_cm_listen_h, NULL)) {
            s3_cli_cm_acc_push(s3_cli_cm_listen_h);

        } else {

            err = GetLastError();

            if (err == ERROR_PIPE_CONNECTED) {
                s3_cli_cm_acc_push(s3_cli_cm_listen_h);

            } else if (err == ERROR_OPERATION_ABORTED || !s3_cli_cm_acc_run) {
                CloseHandle(s3_cli_cm_listen_h);
                s3_cli_cm_listen_h = INVALID_HANDLE_VALUE;
                break;

            } else {

                /* the client died between the create and the
                 * connect: the instance re-arms */

                DisconnectNamedPipe(s3_cli_cm_listen_h);
                CloseHandle(s3_cli_cm_listen_h);
                s3_cli_cm_listen_h = INVALID_HANDLE_VALUE;
            }
        }

        s3_cli_cm_listen_h = INVALID_HANDLE_VALUE;
    }

    return 0;
}

#else

/* the unix accept: the listening socket rides the event loop, every
 * accepted fd becomes a tick-pumped conn at once (the backlog holds
 * the arrivals between the events, no thread and no queue) */

static void
s3_cli_cm_accept_ev(s3_event_t *ev)
{
    (void)ev;

    for (;;) {

        int cfd = accept(s3_cli_cm_listen_fd, NULL, NULL);

        if (cfd < 0) {

            /* EAGAIN or a transient: the next event retries */

            return;
        }

        s3_cli_cm_conn_new(cfd);
    }
}

#endif

static void
s3_cli_cm_listen_open(void)
{
    if (s3_cli_cm_pipe_name_called == 0) {
        s3_cli_cm_pipe_name(s3_cli_cm_path, sizeof(s3_cli_cm_path));
        s3_cli_cm_pipe_name_called = 1;
    }

#if (S3_WIN32)

    /* the win bring-up: the CS, the armed event and the accept thread
     * (the tick drains the connected handles it queues) */

    if (s3_cli_cm_acc_cs_init == 0) {
        InitializeCriticalSection(&s3_cli_cm_acc_cs);
        s3_cli_cm_acc_cs_init = 1;
    }

    s3_cli_cm_acc_armed = CreateEventW(NULL, TRUE, FALSE, NULL);

    if (s3_cli_cm_acc_armed == NULL) {
        s3_cli_rc = S3_CLI_EXIT_ERROR;
        s3_quic_finalize_connection(((s3_quic_stream_t *)s3_cli_ctrl->data)->parent, 0,
                                    "the control pipe failed");
        return;
    }

    s3_cli_cm_acc_run = 1;

    s3_cli_cm_acc_thread = (HANDLE)_beginthreadex(NULL, 0, s3_cli_cm_accept_thread, NULL, 0, NULL);

    if (s3_cli_cm_acc_thread == NULL) {
        s3_cli_cm_acc_run = 0;
        s3_cli_rc = S3_CLI_EXIT_ERROR;
        s3_quic_finalize_connection(((s3_quic_stream_t *)s3_cli_ctrl->data)->parent, 0,
                                    "the control pipe failed");
        return;
    }

    if (WaitForSingleObject(s3_cli_cm_acc_armed, 5000) != WAIT_OBJECT_0 || s3_cli_cm_acc_failed) {

        if (s3_cli_cm_acc_failed == ERROR_ACCESS_DENIED) {
            fprintf(stderr, "ssh3: a control master is already running on %s\n", s3_cli_cm_path);
        } else if (s3_cli_cm_acc_failed) {
            fprintf(stderr, "ssh3: CreateNamedPipeW(%s) failed (%lu)\n", s3_cli_cm_path,
                    (unsigned long)s3_cli_cm_acc_failed);
        } else {
            fprintf(stderr, "ssh3: the control pipe did not come up\n");
        }

        s3_cli_cm_acc_run = 0;
        CancelSynchronousIo(s3_cli_cm_acc_thread);
        WaitForSingleObject(s3_cli_cm_acc_thread, 2000);
        s3_cli_rc = S3_CLI_EXIT_ERROR;
        s3_quic_finalize_connection(((s3_quic_stream_t *)s3_cli_ctrl->data)->parent, 0,
                                    "the control pipe failed");
        return;
    }

#else

    /* the unix bring-up: the stream socket, the stale-socket probe
     * (a live master answers, a dead one unlinks) and the bind on the
     * event loop (the accepts ride the read events, no thread) */

    {
        struct sockaddr_un sa;
        s3_cli_cm_h_t      probe;
        s3_connection_t   *c;
        int                fd;
        int                bound, ce;
        mode_t             mask;

        fd = socket(AF_UNIX, SOCK_STREAM, 0);

        if (fd < 0) {
            fprintf(stderr, "ssh3: socket() failed for the control socket\n");
            s3_cli_rc = S3_CLI_EXIT_ERROR;
            s3_quic_finalize_connection(((s3_quic_stream_t *)s3_cli_ctrl->data)->parent, 0,
                                        "the control socket failed");
            return;
        }

        memset(&sa, 0, sizeof(sa));

        sa.sun_family = AF_UNIX;

        if (strlen(s3_cli_cm_path) >= sizeof(sa.sun_path)) {
            fprintf(stderr, "ssh3: the control socket path %s is too long\n", s3_cli_cm_path);
            close(fd);
            s3_cli_rc = S3_CLI_EXIT_ERROR;
            s3_quic_finalize_connection(((s3_quic_stream_t *)s3_cli_ctrl->data)->parent, 0,
                                        "the control socket failed");
            return;
        }

        memcpy(sa.sun_path, s3_cli_cm_path, strlen(s3_cli_cm_path));

        probe = socket(AF_UNIX, SOCK_STREAM, 0);

        if (probe >= 0) {

            if (connect(probe, (struct sockaddr *)&sa, sizeof(sa)) == 0) {
                fprintf(stderr, "ssh3: a control master is already running on %s\n",
                        s3_cli_cm_path);
                close(probe);
                close(fd);
                s3_cli_rc = S3_CLI_EXIT_ERROR;
                s3_quic_finalize_connection(((s3_quic_stream_t *)s3_cli_ctrl->data)->parent, 0,
                                            "the control socket failed");
                return;
            }

            close(probe);

            /* only the refused probe is the genuinely stale socket
             * of a dead master (the C-57), the bind replaces it; the
             * missing node rides the plain bind, any other verdict (a
             * foreign socket this side may not judge) refuses */

            ce = errno;

            if (ce == ECONNREFUSED) {
                (void)unlink(s3_cli_cm_path);

            } else if (ce != ENOENT) {
                fprintf(stderr, "ssh3: the control socket %s exists (connect: %s)\n",
                        s3_cli_cm_path, strerror(ce));
                close(fd);
                s3_cli_rc = S3_CLI_EXIT_ERROR;
                s3_quic_finalize_connection(((s3_quic_stream_t *)s3_cli_ctrl->data)->parent, 0,
                                            "the control socket failed");
                return;
            }
        }

        /* the node must not accept before it is 0600 (the C-57): the
         * umask pins the mode at the bind, the chmod pins it again
         * past the inherited umask, both before the listen */

        mask = umask(S_IRWXG | S_IRWXO);

        bound = bind(fd, (struct sockaddr *)&sa, sizeof(sa)) == 0;

        (void)umask(mask);

        if (!bound || chmod(s3_cli_cm_path, 0600) != 0 || listen(fd, 16) != 0) {
            fprintf(stderr, "ssh3: the control socket %s failed (%s)\n", s3_cli_cm_path,
                    strerror(errno));
            close(fd);
            s3_cli_rc = S3_CLI_EXIT_ERROR;
            s3_quic_finalize_connection(((s3_quic_stream_t *)s3_cli_ctrl->data)->parent, 0,
                                        "the control socket failed");
            return;
        }

        if (s3_nonblocking((s3_fd_t)fd) != S3_OK) {
            close(fd);
            s3_cli_rc = S3_CLI_EXIT_ERROR;
            s3_quic_finalize_connection(((s3_quic_stream_t *)s3_cli_ctrl->data)->parent, 0,
                                        "the control socket failed");
            return;
        }

        c = s3_get_connection(&s3_cli_ctx, (s3_fd_t)fd);

        if (c == NULL) {
            close(fd);
            s3_cli_rc = S3_CLI_EXIT_ERROR;
            s3_quic_finalize_connection(((s3_quic_stream_t *)s3_cli_ctrl->data)->parent, 0,
                                        "the control socket failed");
            return;
        }

        c->read->handler = s3_cli_cm_accept_ev;
        c->read->data = c; /* the select module contract: data is the conn */
        c->read->active = 1;

        if (s3_event_actions.add_event(c->read, S3_READ_EVENT, 0) != S3_OK) {
            s3_close_connection(c);
            s3_cli_rc = S3_CLI_EXIT_ERROR;
            s3_quic_finalize_connection(((s3_quic_stream_t *)s3_cli_ctrl->data)->parent, 0,
                                        "the control socket failed");
            return;
        }

        s3_cli_cm_listen_fd = fd;
        s3_cli_cm_listen_c = c;
    }

#endif

    s3_cli_cm_listening = 1;
    s3_cli_cm_started_ms = s3_current_msec;
    s3_cli_cm_activity = s3_current_msec;

    printf("S3CM-MASTER-LISTEN path=%s\n", s3_cli_cm_path);
    fflush(stdout);
}

static s3_cli_cm_run_t *
s3_cli_cm_run_alloc(void)
{
    uint32_t i;

    for (i = 0; i < S3_SSH3_CM_SRV_SESSIONS; i++) {

        if (!s3_cli_cm_runs[i].used) {
            memset(&s3_cli_cm_runs[i], 0, sizeof(s3_cli_cm_runs[i]));
            s3_cli_cm_runs[i].used = 1;
            s3_cli_cm_runs[i].peer_mps = S3_CLI_CHANNEL_MAX_PACKET;

            return &s3_cli_cm_runs[i];
        }
    }

    return NULL;
}

static s3_cli_cm_run_t *
s3_cli_cm_run_by_token(const u_char token[S3_SSH3_CM_TOKEN_LEN])
{
    uint32_t i;

    for (i = 0; i < S3_SSH3_CM_SRV_SESSIONS; i++) {

        if (s3_cli_cm_runs[i].used &&
            memcmp(s3_cli_cm_runs[i].token, token, S3_SSH3_CM_TOKEN_LEN) == 0) {
            return &s3_cli_cm_runs[i];
        }
    }

    return NULL;
}

static s3_cli_cm_run_t *
s3_cli_cm_run_by_chan(s3_connection_t *chan)
{
    uint32_t i;

    for (i = 0; i < S3_SSH3_CM_SRV_SESSIONS; i++) {

        if (s3_cli_cm_runs[i].used && s3_cli_cm_runs[i].chan == chan) {
            return &s3_cli_cm_runs[i];
        }
    }

    return NULL;
}

static unsigned
s3_cli_cm_runs_live(void)
{
    unsigned n = 0;
    uint32_t i;

    for (i = 0; i < S3_SSH3_CM_SRV_SESSIONS; i++) {
        n += s3_cli_cm_runs[i].used && !s3_cli_cm_runs[i].finalized;
    }

    return n;
}

/* the accept stop: the flag drops, the blocking connect cancels, the
 * pending instance and the queued handles close (the pipe name dies
 * with them, no stale file on the pipe shape); the unix listener
 * closes on the event loop, the socket path unlinks with it */

static void
s3_cli_cm_acc_thread_stop(void)
{
#if (S3_WIN32)
    LONG head, tail;

    if (s3_cli_cm_acc_thread == NULL) {
        return;
    }

    s3_cli_cm_acc_run = 0;

    if (s3_cli_cm_listen_h != NULL && s3_cli_cm_listen_h != INVALID_HANDLE_VALUE) {
        CancelIoEx(s3_cli_cm_listen_h, NULL);
        DisconnectNamedPipe(s3_cli_cm_listen_h);
        CloseHandle(s3_cli_cm_listen_h);
        s3_cli_cm_listen_h = INVALID_HANDLE_VALUE;
    }

    CancelSynchronousIo(s3_cli_cm_acc_thread);
    WaitForSingleObject(s3_cli_cm_acc_thread, 2000);
    CloseHandle(s3_cli_cm_acc_thread);
    s3_cli_cm_acc_thread = NULL;

    EnterCriticalSection(&s3_cli_cm_acc_cs);

    for (head = s3_cli_cm_acc_head, tail = s3_cli_cm_acc_tail; tail < head; tail++) {
        CloseHandle(s3_cli_cm_acc_queue[tail % S3_CLI_CM_ACC_QUEUE]);
    }

    s3_cli_cm_acc_head = s3_cli_cm_acc_tail = 0;

    LeaveCriticalSection(&s3_cli_cm_acc_cs);
#else
    if (s3_cli_cm_listen_c != NULL) {

        s3_close_connection(s3_cli_cm_listen_c); /* the fd goes with it */

        s3_cli_cm_listen_c = NULL;
        s3_cli_cm_listen_fd = -1;

        (void)unlink(s3_cli_cm_path);
    }
#endif
}

/* the master stops: the listening instance drops, the pipe name
 * dies with the handle (no stale file on the pipe shape) */

static void
s3_cli_cm_shutdown(void)
{
    if (s3_cli_cm_stop) {
        return;
    }

    s3_cli_cm_stop = 1;

    s3_cli_cm_acc_thread_stop();

    s3_cli_cm_listening = 0;
}

static s3_int_t
s3_cli_cm_out_append(s3_cli_cm_conn_t *conn, const u_char *data, size_t n)
{
    u_char *grown;
    size_t  want;

    if (conn->out_cap - conn->out_len < n) {

        want = conn->out_cap != 0 ? conn->out_cap : S3_CLI_CM_BUF_INIT;

        while (want - conn->out_len < n) {
            want *= 2;
        }

        grown = s3_pnalloc(conn->pool, want);

        if (grown == NULL) {
            return S3_ERROR;
        }

        if (conn->out_len > 0) {
            memcpy(grown, conn->out, conn->out_len);
        }

        conn->out = grown;
        conn->out_cap = want;
    }

    if (n > 0) {
        memcpy(conn->out + conn->out_len, data, n);
        conn->out_len += n;
    }

    return S3_OK;
}

/* the parked replies drain into the sync write (a control-plane
 * reply is under the pipe buffer, the write completes at once; the
 * partial send parks the tail for the next tick) */

static void
s3_cli_cm_conn_flush(s3_cli_cm_conn_t *conn)
{
    ssize_t put;

    if (conn->dead || conn->out_len == 0) {
        return;
    }

    put = s3_cli_cm_h_write(conn->h, conn->out, conn->out_len);

    if (put == (ssize_t)S3_AGAIN) {

        /* the unix socket took nothing, the tick retries */

        return;
    }

    if (put <= 0) {

        s3_cli_cm_conn_close(conn);
        return;
    }

    conn->out_len -= (size_t)put;

    if (conn->out_len > 0) {
        memmove(conn->out, conn->out + put, conn->out_len);
    }
}

static void
s3_cli_cm_conn_send(s3_cli_cm_conn_t *conn, const u_char *data, size_t n)
{
    if (conn == NULL || conn->dead || n == 0) {
        return;
    }

    if (s3_cli_cm_out_append(conn, data, n) != S3_OK) {
        s3_cli_cm_conn_close(conn);
        return;
    }

    s3_cli_cm_conn_flush(conn);
}

/* the conn close: the run pointers sweep, the handle drops, the
 * pool lives to the graveyard tick (the callers iterate) */

static void
s3_cli_cm_conn_close(s3_cli_cm_conn_t *conn)
{
    s3_cli_cm_conn_t **link;
    s3_cli_cm_run_t   *run = conn->run;

    if (conn->dead) {
        return;
    }

    conn->dead = 1;

    for (link = &s3_cli_cm_conns; *link != NULL; link = &(*link)->next) {

        if (*link == conn) {
            *link = conn->next;
            break;
        }
    }

    if (run != NULL) {

        if (run->control == conn) {
            run->control = NULL;

            if (!run->finalized) {

                /* the slave ended the control conn before the exit
                 * status: the session slot frees, the bridge closes */

                s3_cli_cm_run_finalize(run, 255);
            }
        }

        if (run->io == conn) {
            run->io = NULL;
        }

        if (run->err == conn) {
            run->err = NULL;
        }

        if (run->finalized && run->control == NULL && run->io == NULL && run->err == NULL) {

            /* the finished run whose conns all left */

            (void)s3_ssh3_cm_sessions_release(&s3_cli_cm_table, run->token);
            memset(run, 0, sizeof(*run));
        }
    }

    if (s3_cli_cm_h_valid(conn->h)) {
#if (S3_WIN32)
        DisconnectNamedPipe(conn->h); /* the server half answers the client */
#endif
        s3_cli_cm_h_close(conn->h);
        conn->h = S3_CLI_H_INVALID;
    }

    /* the pool lives to the graveyard sweep of the tick: the srv
     * under it may be mid-input in the caller's frame */

    conn->pool = NULL;

    if (s3_cli_cm_graveyard == NULL) {
        s3_cli_cm_graveyard = conn;
        conn->grave_next = NULL;

    } else {
        conn->grave_next = s3_cli_cm_graveyard;
        s3_cli_cm_graveyard = conn;
    }
}

/* the peer eof: the half-close semantics of the reference */

static void
s3_cli_cm_conn_eof(s3_cli_cm_conn_t *conn)
{
    if (conn->kind == S3_CLI_CM_CONN_IO && conn->run != NULL && conn->run->bridged) {

        if (conn->run->chan != NULL) {
            (void)s3_quic_shutdown_stream(conn->run->chan, S3_WRITE_SHUTDOWN);

        } else {
            s3_cli_cm_conn_close(conn);
        }

        return;
    }

    if (conn->kind == S3_CLI_CM_CONN_STDERR && conn->run != NULL) {

        if (conn->run->finalized) {
            s3_cli_cm_conn_close(conn);
        }

        /* else: the stderr conn waits for the session end */

        return;
    }

    s3_cli_cm_conn_close(conn);
}

/* the stdin direction: the io bytes chunk into the 94 frames, a
 * partial send parks the tail (the tick retries) */

static void
s3_cli_cm_run_stdin_pump(s3_cli_cm_run_t *run)
{
    size_t  chunk;
    ssize_t m;

    while (run->stdin_len > 0 || run->frame_sent < run->frame_total) {

        if (run->frame_sent == run->frame_total) {

            /* the chunk rides the frame capacity behind the peer
             * rule (the C-54: the hostile maxPacketSize overruns the
             * inline frame array into the neighbouring fields of the
             * static session array) */

            chunk =
                s3_ssh3_frame_data_chunk(run->peer_mps ? run->peer_mps : S3_CLI_CHANNEL_MAX_PACKET,
                                         run->stdin_len, S3_CLI_CM_FRAME_CAP);

            /* the builder is the fail-closed guard behind the
             * clamp: nothing truncates, nothing overruns */

            if (s3_ssh3_frame_data_build(run->frame, S3_CLI_CM_FRAME_CAP, &run->frame_total, NULL,
                                         run->stdin_buf, chunk, NULL) != S3_OK) {
                s3_cli_cm_run_finalize(run, 255);
                return;
            }

            run->frame_sent = 0;

            memmove(run->stdin_buf, run->stdin_buf + chunk, run->stdin_len - chunk);
            run->stdin_len -= chunk;
        }

        m = s3_quic_stream_send(run->chan, run->frame + run->frame_sent,
                                run->frame_total - run->frame_sent);

        if (m == (ssize_t)S3_AGAIN) {
            return;
        }

        if (m <= 0) {
            s3_cli_cm_run_finalize(run, 255);
            return;
        }

        run->frame_sent += (size_t)m;
    }
}

static void
s3_cli_cm_run_stdin(s3_cli_cm_run_t *run, const u_char *data, size_t len)
{
    u_char *grown;
    size_t  cap;

    if (run->stdin_cap - run->stdin_len < len) {

        cap = run->stdin_cap != 0 ? run->stdin_cap : S3_CLI_CM_BUF_INIT;

        while (cap - run->stdin_len < len) {
            cap *= 2;
        }

        grown = realloc(run->stdin_buf, cap);

        if (grown == NULL) {
            s3_cli_cm_run_finalize(run, 255);
            return;
        }

        run->stdin_buf = grown;
        run->stdin_cap = cap;
    }

    memcpy(run->stdin_buf + run->stdin_len, data, len);
    run->stdin_len += len;

    s3_cli_cm_run_stdin_pump(run);
}

/* the exit status of the verdict, queued on the control conn */

/* the pre-attach session bytes: the exec output may beat the slave
 * attach conns, the buffers flush on the bridge */

static void
s3_cli_cm_run_pend(s3_cli_cm_run_t *run, unsigned err, const u_char *data, size_t n)
{
    u_char **buf = err ? &run->pend_err : &run->pend_out;
    size_t  *len = err ? &run->pend_err_len : &run->pend_out_len;
    size_t  *cap = err ? &run->pend_err_cap : &run->pend_out_cap;
    u_char  *grown;
    size_t   want;

    /* the NULL buffer is the flushed state (the C-56: the stale
     * len/cap would point the memcpy past it), the room recomputes
     * from zero */

    if (*buf == NULL || *cap - *len < n) {

        want = *cap != 0 ? *cap : S3_CLI_CM_BUF_INIT;

        while (want - *len < n) {
            want *= 2;
        }

        grown = realloc(*buf, want);

        if (grown == NULL) {
            s3_cli_cm_run_finalize(run, 255);
            return;
        }

        *buf = grown;
        *cap = want;
    }

    memcpy(*buf + *len, data, n);
    *len += n;
}

static void
s3_cli_cm_run_pend_flush(s3_cli_cm_run_t *run, unsigned err)
{
    u_char          **buf = err ? &run->pend_err : &run->pend_out;
    size_t           *len = err ? &run->pend_err_len : &run->pend_out_len;
    size_t           *cap = err ? &run->pend_err_cap : &run->pend_out_cap;
    s3_cli_cm_conn_t *conn = err ? run->err : run->io;

    if (conn != NULL && *len > 0) {
        s3_cli_cm_conn_send(conn, *buf, *len);
    }

    free(*buf);

    /* the buffer dies whole (the C-56): the stale len/cap would let
     * the next pend memcpy to NULL + the stale offset */

    *buf = NULL;
    *len = 0;
    *cap = 0;
}

static void
s3_cli_cm_run_send_exit(s3_cli_cm_run_t *run, uint64_t code)
{
    u_char   es[8];
    u_char   fr[S3_SSH3_CM_HEADER_LEN + sizeof(es)];
    s3_str_t pl;
    u_char  *p;

    if (run->control == NULL || run->exit_queued) {
        return;
    }

    run->exit_queued = 1;

    pl.data = es;
    pl.len = sizeof(es);

    (void)s3_ssh3_cm_encode_exit_status(es, code);

    p = fr;
    p = (u_char *)s3_ssh3_cm_encode_frame(p, S3_SSH3_CM_MSG_EXIT_STATUS, &pl);

    s3_cli_cm_conn_send(run->control, fr, (size_t)(p - fr));
}

/* the session teardown: the verdict, the slot release, the channel
 * shut (the attach guards of the reference) */

static void
s3_cli_cm_run_finalize(s3_cli_cm_run_t *run, uint64_t code)
{
    if (run->finalized) {
        return;
    }

    run->finalized = 1;
    run->exit_code = code;

    if (run->bridged) {
        s3_cli_cm_run_send_exit(run, code);
        (void)s3_ssh3_cm_sessions_release(&s3_cli_cm_table, run->token);
    }

    if (run->chan != NULL) {

        /* the quic stream ops ride the live connection only */

        if (s3_cli_conn != NULL && s3_quic_get_connection(s3_cli_conn) != NULL) {
            (void)s3_quic_shutdown_stream(run->chan, S3_RDWR_SHUTDOWN);
            s3_close_connection(run->chan);
        }

        run->chan = NULL;
    }

    printf("S3CM-MASTER-SESSION-DONE exit=%llu\n", (unsigned long long)code);
    fflush(stdout);

    if (!run->bridged) {

        /* the attach is still ahead: the run, the token slot and
         * the control conn live until the bridge arrives or the
         * slave vanishes (the conn close paths answer both) */

        return;
    }

    if (run->control != NULL) {
        s3_cli_cm_conn_close(run->control);
    }

    if (run->io != NULL) {
        s3_cli_cm_conn_close(run->io);
    }

    if (run->err != NULL) {
        s3_cli_cm_conn_close(run->err);
    }

    if (run->used && run->finalized && run->control == NULL && run->io == NULL &&
        run->err == NULL) {

        (void)s3_ssh3_cm_sessions_release(&s3_cli_cm_table, run->token);
        memset(run, 0, sizeof(*run));
    }
}

/* the run channel reader: the 91, the 94 dispatch to the attached
 * conns, the 98 exit-status request of the server */

static void
s3_cli_cm_run_read(s3_event_t *ev)
{
    s3_connection_t *chan = ev->data;
    s3_cli_cm_run_t *run = s3_cli_cm_run_by_chan(chan);
    const u_char    *pos, *end;
    ssize_t          n;

    if (run == NULL || run->finalized) {
        /* the tail events of a finished session are noise */
        return;
    }

    for (;;) {

        if (run->ch_len == run->ch_cap) {

            size_t  cap;
            u_char *grown;

            /* the accumulator bound: a full buffer with no complete
             * frame inside is a peer trickling bytes */

            if (run->ch_cap >= S3_CLI_FWD_PARK_MAX) {
                s3_cli_cm_run_finalize(run, 255);
                return;
            }

            cap = run->ch_cap + 262144;

            grown = realloc(run->ch_buf, cap);

            if (grown == NULL) {
                s3_cli_cm_run_finalize(run, 255);
                return;
            }

            run->ch_buf = grown;
            run->ch_cap = cap;
        }

        n = chan->recv(chan, run->ch_buf + run->ch_len, run->ch_cap - run->ch_len);

        if (n == (ssize_t)S3_AGAIN) {
            return;
        }

        if (n <= 0) {

            /* the server fin before the exit status maps to 255 */

            fprintf(stderr, "ssh3-cm: the run channel %s (n=%d)\n", n == 0 ? "closed" : "errored",
                    (int)n);
            s3_cli_cm_run_finalize(run, 255);
            return;
        }

        run->ch_len += (size_t)n;

        pos = run->ch_buf;
        end = run->ch_buf + run->ch_len;

        while (pos < end) {

            uint64_t type;

            if (s3_ssh3_parse_varint(&pos, end, &type) != S3_OK) {
                break;
            }

            if (type == S3_SSH3_MSG_CHANNEL_OPEN_CONFIRMATION) {

                s3_ssh3_msg_open_confirmation_t conf;

                if (s3_ssh3_msg_parse_open_confirmation(&pos, end, &conf) != S3_OK) {
                    break;
                }

                run->peer_mps = conf.max_packet_size;
                run->ch_confirmed = 1;

                continue;
            }

            if (type == S3_SSH3_MSG_CHANNEL_DATA) {

                s3_ssh3_msg_data_t msg;

                if (!run->ch_confirmed) {
                    s3_cli_cm_run_finalize(run, 255);
                    return;
                }

                if (s3_ssh3_msg_parse_data(&pos, end, &msg) != S3_OK) {
                    break;
                }

                /* the session stdout rides the io attachment (the
                 * pre-attach bytes buffer) */

                if (run->io != NULL) {
                    s3_cli_cm_conn_send(run->io, msg.data.data, msg.data.len);
                } else {
                    s3_cli_cm_run_pend(run, 0, msg.data.data, msg.data.len);
                }

                continue;
            }

            if (type == S3_SSH3_MSG_CHANNEL_EXTENDED_DATA) {

                s3_ssh3_msg_extended_data_t xmsg;

                if (s3_ssh3_msg_parse_extended_data(&pos, end, &xmsg) != S3_OK) {
                    break;
                }

                /* the session stderr rides the stderr attachment
                 * (the pre-attach bytes buffer) */

                if (run->err != NULL) {
                    s3_cli_cm_conn_send(run->err, xmsg.data.data, xmsg.data.len);
                } else {
                    s3_cli_cm_run_pend(run, 1, xmsg.data.data, xmsg.data.len);
                }

                continue;
            }

            if (type == S3_SSH3_MSG_CHANNEL_REQUEST) {

                s3_ssh3_msg_request_t env;
                s3_ssh3_request_t     body;
                const u_char         *bpos;
                s3_int_t              rc;

                if (s3_ssh3_msg_parse_request_envelope(&pos, end, &env) != S3_OK) {

                    /* a partial envelope, the parse left pos untouched */

                    break;
                }

                bpos = pos;

                rc = s3_ssh3_request_parse_body(&bpos, end, &env.request_type, &body);

                if (rc == S3_OK) {

                    if (body.kind == S3_SSH3_REQ_EXIT_STATUS) {
                        s3_cli_cm_run_finalize(run, body.u.exit_status.status);
                        return;
                    }

                    /* the request replies without the verdict drain */

                    continue;
                }

                /* an unknown request type: its body has no length
                 * prefix, the buffer tail drains */

                pos = end;

                continue;
            }

            /* the open failure or the unknown message ends the session */

            s3_cli_cm_run_finalize(run, 255);

            return;
        }

        run->ch_len = (size_t)(end - pos);
        memmove(run->ch_buf, pos, run->ch_len);
    }
}

/* the srv callbacks; the codec dispatch runs inside the feed of the
 * current connection, s3_cli_cm_cur names it */

static s3_int_t
s3_cli_cm_cb_open_session(void *ctx, const s3_ssh3_cm_open_session_t *req,
                          u_char token[S3_SSH3_CM_TOKEN_LEN], const char **err)
{
    s3_cli_cm_run_t  *run;
    s3_connection_t  *chan;
    s3_ssh3_channel_t hdr;
    s3_ssh3_request_t exec;
    u_char            frame[2048];
    u_char           *p;
    char              cmd[S3_CLI_CM_CMD_MAX];
    size_t            cl, total;
    ssize_t           m;
    uint32_t          j;

    (void)ctx;

    /* the codec allocs the slot after this callback, the room
     * checks here */

    if (s3_cli_cm_table.count >= S3_SSH3_CM_SRV_SESSIONS) {
        *err = "too many sessions";

        return S3_ERROR;
    }

    if (req->ncommand == 0) {
        *err = "empty command";

        return S3_ERROR;
    }

    /* the command list joins with spaces, the reference strings.Join */

    cl = 0;

    for (j = 0; j < req->ncommand; j++) {

        if (cl + req->command[j].len + 2 > sizeof(cmd)) {
            *err = "command too long";

            return S3_ERROR;
        }

        memcpy(cmd + cl, req->command[j].data, req->command[j].len);
        cl += req->command[j].len;
        cmd[cl++] = ' ';
    }

    cmd[cl - 1] = '\0';

    run = s3_cli_cm_run_alloc();

    if (run == NULL) {
        *err = "too many sessions";

        return S3_ERROR;
    }

    if (RAND_bytes(token, S3_SSH3_CM_TOKEN_LEN) != 1) {
        *err = "token generation failed";
        memset(run, 0, sizeof(*run));

        return S3_ERROR;
    }

    /* the session channel of the shared connection: the header and
     * the exec request in one send */

    chan = s3_quic_open_stream(s3_cli_conn, 1);

    if (chan == NULL) {
        *err = "channel open failed";
        memset(run, 0, sizeof(*run));

        return S3_ERROR;
    }

    memset(&hdr, 0, sizeof(hdr));

    hdr.conversation_stream_id = s3_cli_conv_id;
    hdr.max_packet_size = S3_CLI_CHANNEL_MAX_PACKET;
    hdr.type.data = (u_char *)S3_SSH3_CHANNEL_TYPE_SESSION;
    hdr.type.len = strlen(S3_SSH3_CHANNEL_TYPE_SESSION);

    memset(&exec, 0, sizeof(exec));

    exec.kind = S3_SSH3_REQ_EXEC;
    exec.u.exec.command.data = (u_char *)cmd;
    exec.u.exec.command.len = strlen(cmd);

    p = frame;
    p = (u_char *)s3_ssh3_channel_build_header(p, &hdr);
    p = s3_cli_session_request(p, S3_SSH3_REQ_EXEC, 1, &exec);

    total = (size_t)(p - frame);

    m = s3_quic_stream_send(chan, frame, total);

    if (m != (ssize_t)total) {
        (void)s3_quic_shutdown_stream(chan, S3_RDWR_SHUTDOWN);
        *err = "channel send failed";
        memset(run, 0, sizeof(*run));

        return S3_ERROR;
    }

    chan->read->handler = s3_cli_cm_run_read;
    chan->read->data = chan;
    chan->read->active = 1;

    memcpy(run->token, token, S3_SSH3_CM_TOKEN_LEN);
    run->chan = chan;
    run->control = s3_cli_cm_cur;

    if (run->control != NULL) {
        run->control->run = run;
        run->control->kind = S3_CLI_CM_CONN_CONTROL;
    }

    return S3_OK;
}

static void
s3_cli_cm_cb_bridge(void *ctx, const u_char token[S3_SSH3_CM_TOKEN_LEN])
{
    s3_cli_cm_run_t *run = s3_cli_cm_run_by_token(token);

    (void)ctx;

    if (run == NULL) {
        return;
    }

    run->bridged = 1;

    if (s3_cli_cm_cur != NULL) {
        run->io = s3_cli_cm_cur;
        s3_cli_cm_cur->run = run;
        s3_cli_cm_cur->kind = S3_CLI_CM_CONN_IO;
    }

    /* the flush waits out the tick: the slave reads the attach
     * reply with the serial cli, the raw behind it in one chunk
     * would kill the parse */

    run->pend_due_out = 1;

    if (run->finalized) {

        /* the verdict beat the attach: the attach replies are on
         * the wire already, the exit status rides after them, the
         * run unwinds when the slave conns close */

        s3_cli_cm_run_send_exit(run, run->exit_code);
    }
}

static void
s3_cli_cm_cb_bridge_stderr(void *ctx, const u_char token[S3_SSH3_CM_TOKEN_LEN])
{
    s3_cli_cm_run_t *run = s3_cli_cm_run_by_token(token);

    (void)ctx;

    if (run == NULL) {
        return;
    }

    if (s3_cli_cm_cur != NULL && s3_cli_cm_cur->run == NULL) {
        run->err = s3_cli_cm_cur;
        s3_cli_cm_cur->run = run;
        s3_cli_cm_cur->kind = S3_CLI_CM_CONN_STDERR;
    }

    run->pend_due_err = 1;

    if (run->finalized) {
        s3_cli_cm_run_send_exit(run, run->exit_code);
    }
}

static s3_int_t
s3_cli_cm_cb_status(void *ctx, s3_ssh3_cm_status_t *st)
{
    (void)ctx;

    st->path = s3_cli_cm_path;
    st->pid = (int)s3_cli_pid();
    st->protocol = S3_SSH3_CM_VERSION;
    st->uptime_s = (double)(s3_current_msec - s3_cli_cm_started_ms) / 1000.0;
    st->sessions = (int)s3_cli_cm_table.count;
    st->forwards = 0;

    return S3_OK;
}

/* the per-conn feed: the codec pumps until the io or the stderr
 * bridge owns the attachment */

static void
s3_cli_cm_conn_feed(s3_cli_cm_conn_t *conn, const u_char *data, size_t n)
{
    u_char obuf[16384];
    size_t off = 0;

    while (off < n && !conn->dead) {

        size_t piece = n - off;

        if (piece > sizeof(obuf)) {
            piece = sizeof(obuf);
        }

        s3_cli_cm_activity = s3_current_msec;

        if (conn->kind != S3_CLI_CM_CONN_IO || conn->run == NULL || !conn->run->bridged) {

            s3_cli_cm_cur = conn;

            if (s3_ssh3_cm_srv_input(&conn->srv, data + off, piece) != S3_OK) {
                s3_cli_cm_cur = NULL;
                s3_cli_cm_conn_close(conn);
                return;
            }

            s3_cli_cm_cur = NULL;

            for (;;) {

                ssize_t m = s3_ssh3_cm_srv_output(&conn->srv, obuf, sizeof(obuf));

                if (m <= 0) {
                    break;
                }

                s3_cli_cm_conn_send(conn, obuf, (size_t)m);

                if (conn->dead) {
                    return;
                }
            }

            if (s3_ssh3_cm_srv_done(&conn->srv)) {

                if (s3_ssh3_cm_srv_shutdown(&conn->srv)) {
                    s3_cli_cm_shutdown();
                }

                /* the reply is on the wire: the close waits a few
                   ticks, the serial client reads it before the
                   disconnect */

                conn->close_due = 3;

                return;
            }

        } else if (conn->run->chan == NULL) {

            /* the verdict beat the attach: the late stdin drops */

        } else {

            /* the bridged io attachment feeds the session stdin */

            s3_cli_cm_run_stdin(conn->run, data + off, piece);

            if (conn->run->finalized) {
                return;
            }
        }

        off += piece;
    }
}

/* the new conn of one connected transport half (the pipe instance of
 * the accept queue on win, the accepted socket of the event loop on
 * unix, the tick pumps both) */

static void
s3_cli_cm_conn_new(s3_cli_cm_h_t h)
{
    static s3_ssh3_cm_srv_cbs_t cbs;
    s3_pool_t                  *pool;
    s3_cli_cm_conn_t           *conn;

    if (cbs.open_session == NULL) {
        cbs.open_session = s3_cli_cm_cb_open_session;
        cbs.bridge = s3_cli_cm_cb_bridge;
        cbs.bridge_stderr = s3_cli_cm_cb_bridge_stderr;
        cbs.status = s3_cli_cm_cb_status;
    }

#if (S3_WIN32)
#else
    /* the tick pump gates the reads on poll() and parks the partial
     * writes, the nonblocking fd makes both shapes honest */

    if (s3_nonblocking((s3_fd_t)h) != S3_OK) {
        close(h);
        return;
    }
#endif

    pool = s3_create_pool(S3_DEFAULT_POOL_SIZE, &s3_cli_log);

    if (pool == NULL) {
        s3_cli_cm_h_close(h);
        return;
    }

    conn = s3_pcalloc(pool, sizeof(*conn));

    if (conn == NULL) {
        s3_destroy_pool(pool);
        s3_cli_cm_h_close(h);
        return;
    }

    conn->h = h;
    conn->pool = pool;
    conn->kind = S3_CLI_CM_CONN_CONTROL;

    if (s3_ssh3_cm_srv_init(&conn->srv, pool, &s3_cli_cm_table, &cbs, NULL) != S3_OK) {
        s3_destroy_pool(pool);
        s3_cli_cm_h_close(h);
        return;
    }

    conn->next = s3_cli_cm_conns;
    s3_cli_cm_conns = conn;

    s3_cli_cm_activity = s3_current_msec;
}

/* the accepted handles of the accept thread drain into the conns (the
 * unix accepts land on the event loop, the drain is a no-op there) */

static void
s3_cli_cm_accepts_drain(void)
{
#if (S3_WIN32)
    LONG head, tail;

    if (s3_cli_cm_stop) {
        return;
    }

    EnterCriticalSection(&s3_cli_cm_acc_cs);

    for (head = s3_cli_cm_acc_head, tail = s3_cli_cm_acc_tail; tail < head; tail++) {

        HANDLE h = s3_cli_cm_acc_queue[tail % S3_CLI_CM_ACC_QUEUE];

        s3_cli_cm_acc_queue[tail % S3_CLI_CM_ACC_QUEUE] = NULL;

        LeaveCriticalSection(&s3_cli_cm_acc_cs);

        s3_cli_cm_conn_new(h);

        EnterCriticalSection(&s3_cli_cm_acc_cs);
    }

    s3_cli_cm_acc_tail = tail;

    LeaveCriticalSection(&s3_cli_cm_acc_cs);
#endif
}

/* the per-conn tick: the arrived bytes feed the codec, the reply
 * flushes, the shutdown drains */

static void
s3_cli_cm_conn_tick(s3_cli_cm_conn_t *conn)
{
    if (conn->dead) {
        return;
    }

    if (conn->close_due) {

        /* the done reply drained: the close waits out the counter,
           the client polls the pipe every tick */

        conn->close_due--;

        if (conn->close_due == 0) {
            s3_cli_cm_conn_close(conn);
        }

        return;
    }

    s3_cli_cm_conn_flush(conn);

    if (conn->dead) {
        return;
    }

    if (conn->out_len == 0 && s3_ssh3_cm_srv_shutdown(&conn->srv)) {

        /* the stop reply drained, the master closes with it */

        s3_cli_cm_shutdown();
        s3_cli_cm_conn_close(conn);
        return;
    }

    /* the arrived bytes feed the codec until the transport runs idle
     * (the eof of the peer rides the read of zero) */

    for (;;) {

        ssize_t n;

        if (s3_cli_cm_h_poll(conn->h) < 0) {
            s3_cli_cm_conn_eof(conn);
            return;
        }

        if (s3_cli_cm_h_poll(conn->h) == 0) {
            break;
        }

        n = s3_cli_cm_h_read(conn->h, conn->rbuf, sizeof(conn->rbuf));

        if (n == (ssize_t)S3_AGAIN) {
            break;
        }

        if (n <= 0) {
            s3_cli_cm_conn_eof(conn);
            return;
        }

        s3_cli_cm_conn_feed(conn, conn->rbuf, (size_t)n);

        if (conn->dead) {
            return;
        }
    }
}

/* the master tick: the accept drain, the conn pumps, the idle close
 * with no live sessions and no control traffic */

static void
s3_cli_cm_tick(void)
{
    uint32_t i;

    s3_cli_cm_accepts_drain();

    if (s3_cli_cm_stop) {
        return;
    }

    {
        s3_cli_cm_conn_t *conn = s3_cli_cm_conns;

        while (conn != NULL) {

            s3_cli_cm_conn_t *next = conn->next;

            s3_cli_cm_conn_tick(conn);

            conn = next;
        }
    }

    for (i = 0; i < S3_SSH3_CM_SRV_SESSIONS; i++) {

        s3_cli_cm_run_t *run = &s3_cli_cm_runs[i];

        if (!run->used) {
            continue;
        }

        if (run->pend_due_out && run->io != NULL) {
            run->pend_due_out = 0;
            s3_cli_cm_run_pend_flush(run, 0);
        }

        if (run->pend_due_err && run->err != NULL) {
            run->pend_due_err = 0;
            s3_cli_cm_run_pend_flush(run, 1);
        }

        if (run->bridged && !run->finalized &&
            (run->stdin_len > 0 || run->frame_sent < run->frame_total)) {
            s3_cli_cm_run_stdin_pump(run);
        }

        if (run->finalized && run->bridged && run->exit_queued && !run->pend_due_out &&
            !run->pend_due_err) {

            /* the verdict beat the bridge: the exit status is on the
               control conn, the pending output drained - one tick of
               grace for the slave reads, then the conns close and
               the slave sees the EOFs */

            if (run->close_lag) {

                if (run->control != NULL) {
                    s3_cli_cm_conn_close(run->control);
                }

                if (run->io != NULL) {
                    s3_cli_cm_conn_close(run->io);
                }

                if (run->err != NULL) {
                    s3_cli_cm_conn_close(run->err);
                }

                if (run->used && run->control == NULL && run->io == NULL && run->err == NULL) {
                    (void)s3_ssh3_cm_sessions_release(&s3_cli_cm_table, run->token);
                    memset(run, 0, sizeof(*run));
                }

            } else {
                run->close_lag = 1;
            }
        }
    }

    /* the graveyard: the dead conns' pools die here, a tick after
     * the close (the srv frames of the close may still unwind) */

    if (s3_cli_cm_graveyard != NULL) {

        s3_cli_cm_conn_t *grave = s3_cli_cm_graveyard;

        s3_cli_cm_graveyard = NULL;

        while (grave != NULL) {

            s3_cli_cm_conn_t *next_grave = grave->grave_next;

            if (grave->pool != NULL) {
                s3_destroy_pool(grave->pool);
            }

            grave = next_grave;
        }
    }

    if (s3_cli_cm_runs_live() == 0 && s3_current_msec - s3_cli_cm_activity >= 60000) {

        /* the idle master closes: the clean stop */

        s3_cli_cm_shutdown();
        s3_cli_verdict = 1;
        s3_cli_exit_code = 0;
    }
}

/* the dial of the slave and the control ops: the busy-pipe wait of
 * win, the backlog-retry connect of unix (the handle is sync for the
 * sequential client in both shapes) */

static s3_cli_cm_h_t
s3_cli_cm_dial(const char *path)
{
#if (S3_WIN32)
    wchar_t w[256];
    int     wn;

    wn = MultiByteToWideChar(CP_UTF8, 0, path, -1, w, 256);

    if (wn <= 0) {
        return S3_CLI_H_INVALID;
    }

    for (;;) {

        HANDLE h = CreateFileW(w, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);

        if (h != INVALID_HANDLE_VALUE) {
            return h;
        }

        if (GetLastError() != ERROR_PIPE_BUSY) {
            return S3_CLI_H_INVALID;
        }

        if (!WaitNamedPipeW(w, 2000)) {
            return S3_CLI_H_INVALID;
        }
    }
#else
    struct sockaddr_un sa;
    s3_msec_t          deadline;
    int                fd;

    fd = socket(AF_UNIX, SOCK_STREAM, 0);

    if (fd < 0) {
        return S3_CLI_H_INVALID;
    }

    memset(&sa, 0, sizeof(sa));

    sa.sun_family = AF_UNIX;

    if (strlen(path) >= sizeof(sa.sun_path)) {
        close(fd);
        return S3_CLI_H_INVALID;
    }

    memcpy(sa.sun_path, path, strlen(path));

    /* the full accept backlog of the master holds the connect for a
     * while: retry inside the wait window the win shape gives */

    deadline = s3_current_msec + 2000;

    for (;;) {

        if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) == 0) {
            return fd;
        }

        if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR && errno != EPROTOTYPE) {
            close(fd);
            return S3_CLI_H_INVALID;
        }

        s3_time_update();

        if (s3_current_msec >= deadline) {
            close(fd);
            return S3_CLI_H_INVALID;
        }

        s3_cli_msleep(10);
    }
#endif
}

/* one sequential Call of the protocol: the frame out, the reply
 * back (the sync handle, the poll loop of the reference) */

static s3_int_t
s3_cli_cm_call(s3_cli_cm_h_t h, s3_ssh3_cm_cli_t *cli, uint8_t type, const s3_str_t *payload,
               s3_str_t *reply, unsigned *is_error, s3_msec_t deadline, const char *what)
{
    u_char  buf[8192];
    ssize_t m;

    if (s3_ssh3_cm_cli_call(cli, type, payload) != S3_OK) {
        fprintf(stderr, "ssh3: %s: the call queue failed\n", what);
        return S3_ERROR;
    }

    for (;;) {

        /* the requests drain (the sync write carries the frame) */

        for (;;) {

            ssize_t put;

            m = s3_ssh3_cm_cli_output(cli, buf, sizeof(buf));

            if (m <= 0) {
                break;
            }

            put = s3_cli_cm_h_write(h, buf, (size_t)m);

            if (put != (ssize_t)m) {
                fprintf(stderr, "ssh3: %s: the pipe write failed\n", what);
                return S3_ERROR;
            }
        }

        /* the reply poll: the arrived bytes feed the cli */

        for (;;) {

            ssize_t got;

            if (s3_cli_cm_h_poll(h) < 0) {
                fprintf(stderr, "ssh3: %s: the pipe closed\n", what);

                return S3_ERROR;
            }

            if (s3_cli_cm_h_poll(h) == 0) {
                break;
            }

            got = s3_cli_cm_h_read(h, buf, sizeof(buf));

            if (got <= 0 || got == (ssize_t)S3_AGAIN) {
                fprintf(stderr, "ssh3: %s: the pipe read failed\n", what);
                return S3_ERROR;
            }

            if (s3_ssh3_cm_cli_input(cli, buf, (size_t)got) != S3_OK) {
                fprintf(stderr, "ssh3: %s: the protocol input failed\n", what);
                return S3_ERROR;
            }
        }

        {
            s3_str_t r;
            unsigned err_flag;

            if (cli->has_reply) {

                /* the reply landed, possibly with the bridge tail of
                   an attach conn in the same chunk: the violation
                   flag then names the raw tail (it stays in the pend
                   for the raw pump), the call itself won */

                if (reply != NULL) {
                    reply->data = cli->reply;
                    reply->len = cli->reply_len;
                }

                if (is_error != NULL) {
                    *is_error = cli->is_error;
                }

                return S3_OK;
            }

            if (s3_ssh3_cm_cli_reply(cli, &r, &err_flag) == S3_OK) {

                if (reply != NULL) {
                    reply->data = r.data;
                    reply->len = r.len;
                }

                if (is_error != NULL) {
                    *is_error = err_flag;
                }

                return S3_OK;
            }
        }

        if (s3_ssh3_cm_cli_protocol_error(cli)) {
            fprintf(stderr, "ssh3: %s: the protocol violation\n", what);
            return S3_ERROR;
        }

        /* no event loop runs here, the clock ticks by hand */

        s3_time_update();

        if (s3_current_msec >= deadline) {
            fprintf(stderr, "ssh3: %s: timed out\n", what);
            return S3_ERROR;
        }

        s3_cli_msleep(10);
    }
}

/* one attach conn of the slave: the hello and the ATTACH of the
 * token (stderr first, like the reference) */

static s3_int_t
s3_cli_cm_attach(s3_cli_cm_h_t *h_out, const char *path, const u_char token[S3_SSH3_CM_TOKEN_LEN],
                 uint8_t kind, s3_msec_t deadline, u_char **leftover, size_t *leftover_len)
{
    s3_pool_t       *pool;
    s3_ssh3_cm_cli_t cli;
    u_char           enc[S3_SSH3_CM_TOKEN_LEN + 1];
    s3_str_t         pl, reply;
    unsigned         is_error;
    s3_cli_cm_h_t    h;

    pool = s3_create_pool(S3_DEFAULT_POOL_SIZE, &s3_cli_log);

    if (pool == NULL) {
        return S3_ERROR;
    }

    h = s3_cli_cm_dial(path);

    if (!s3_cli_cm_h_valid(h)) {
        fprintf(stderr, "ssh3: attach: could not reach the control master\n");
        s3_destroy_pool(pool);
        return S3_ERROR;
    }

    if (s3_ssh3_cm_cli_init(&cli, pool) != S3_OK) {
        s3_cli_cm_h_close(h);
        s3_destroy_pool(pool);
        return S3_ERROR;
    }

    if (s3_cli_cm_call(h, &cli, S3_SSH3_CM_MSG_HELLO, NULL, &reply, &is_error, deadline,
                       "attach hello") != S3_OK ||
        is_error) {
        s3_cli_cm_h_close(h);
        s3_destroy_pool(pool);
        return S3_ERROR;
    }

    memcpy(enc, token, S3_SSH3_CM_TOKEN_LEN);
    enc[S3_SSH3_CM_TOKEN_LEN] = kind;

    pl.data = enc;
    pl.len = sizeof(enc);

    if (s3_cli_cm_call(h, &cli, S3_SSH3_CM_MSG_ATTACH, &pl, &reply, &is_error, deadline,
                       "attach") != S3_OK ||
        is_error) {
        fprintf(stderr, "ssh3: attach refused: %.*s\n", is_error ? (int)reply.len : 0,
                is_error ? (const char *)reply.data : "");
        s3_cli_cm_h_close(h);
        s3_destroy_pool(pool);
        return S3_ERROR;
    }

    /* the pre-attach session bytes may ride behind the reply (the
     * master flushes the bridge at once): the cli leftover hands
     * them to the raw pump */

    *leftover = NULL;
    *leftover_len = 0;

    if (cli.pend_len > 0) {
        u_char *copy = malloc(cli.pend_len);

        if (copy != NULL) {
            memcpy(copy, cli.pend, cli.pend_len);
            *leftover = copy;
            *leftover_len = cli.pend_len;
        }
    }

    s3_destroy_pool(pool);

    *h_out = h;

    return S3_OK;
}

/* the slave (-U pipe -e cmd): the control conn carries the session
 * request and the exit status, the stderr and io attachments bridge
 * on their own connections (stderr first); the io rides fd 1, the
 * err rides fd 2 */

static int
s3_cli_cm_slave_run(void)
{
    s3_pool_t       *pool;
    s3_ssh3_cm_cli_t cli;
    s3_cli_cm_h_t    control = S3_CLI_H_INVALID, hio = S3_CLI_H_INVALID, herr = S3_CLI_H_INVALID;
    s3_ssh3_cm_open_session_t req;
    s3_str_t                  payload, reply;
    u_char                   *enc;
    unsigned                  is_error;
    u_char                   *out_buf = NULL, *err_buf = NULL;
    size_t                    out_len = 0, out_cap = 0, err_len = 0, err_cap = 0;
    s3_msec_t                 deadline;
    uint64_t                  code = 256;
    unsigned                  got_exit = 0, io_eof = 0, err_eof = 0;
    u_char                   *io_left = NULL, *err_left = NULL;
    size_t                    io_left_len = 0, err_left_len = 0;
    int                       rc_exit = 1;
    s3_ssh3_cm_frame_t        fr;
    s3_int_t                  rc;
    uintptr_t                 size;
    static u_char             tin[8192]; /* the control conn frame scanner */
    static size_t             tin_len;

    pool = s3_create_pool(S3_DEFAULT_POOL_SIZE, &s3_cli_log);

    if (pool == NULL) {
        return 1;
    }

    /* the sequential run starts cold: the monotonic clock never
     * ticked here, the deadlines ride the first update */

    s3_time_update();

    deadline = s3_current_msec + 30000;

    control = s3_cli_cm_dial(s3_cli_cm_path);

    if (!s3_cli_cm_h_valid(control)) {
        fprintf(stderr, "ssh3: no control master is listening on %s\n", s3_cli_cm_path);
        goto done;
    }

    if (s3_ssh3_cm_cli_init(&cli, pool) != S3_OK) {
        goto done;
    }

    /* the version handshake */

    if (s3_cli_cm_call(control, &cli, S3_SSH3_CM_MSG_HELLO, NULL, &reply, &is_error, deadline,
                       "hello") != S3_OK ||
        is_error) {
        fprintf(stderr, "ssh3: the peer on %s is not a control master\n", s3_cli_cm_path);
        goto done;
    }

    /* the session request: one command string, no env, no agent */

    memset(&req, 0, sizeof(req));

    req.ncommand = 1;
    req.command[0].data = (u_char *)s3_cli_cm_exec;
    req.command[0].len = strlen(s3_cli_cm_exec);

    size = s3_ssh3_cm_encode_open_session(NULL, &req);
    enc = s3_pnalloc(pool, size);

    if (enc == NULL) {
        goto done;
    }

    (void)s3_ssh3_cm_encode_open_session(enc, &req);

    payload.data = enc;
    payload.len = size;

    if (s3_cli_cm_call(control, &cli, S3_SSH3_CM_MSG_OPEN_SESSION, &payload, &reply, &is_error,
                       deadline, "open_session") != S3_OK) {
        goto done;
    }

    if (is_error) {
        fprintf(stderr, "ssh3: session refused: %.*s\n", (int)reply.len, (const char *)reply.data);
        goto done;
    }

    if (reply.len != S3_SSH3_CM_TOKEN_LEN) {
        fprintf(stderr, "ssh3: malformed session token reply (%zu bytes)\n", reply.len);
        goto done;
    }

    /* the stderr stream attaches before the io stream (the
     * reference order) */

    if (s3_cli_cm_attach(&herr, s3_cli_cm_path, reply.data, S3_SSH3_CM_STREAM_STDERR, deadline,
                         &err_left, &err_left_len) != S3_OK ||
        s3_cli_cm_attach(&hio, s3_cli_cm_path, reply.data, S3_SSH3_CM_STREAM_IO, deadline, &io_left,
                         &io_left_len) != S3_OK) {
        goto done;
    }

    /* the pre-read leftovers of the attach conns (the master may
     * flush the bridge behind the attach reply) */

    if (io_left_len > 0) {
        out_buf = realloc(out_buf, io_left_len);
        memcpy(out_buf, io_left, io_left_len);
        out_len = io_left_len;
        out_cap = io_left_len;
        free(io_left);
    }

    if (err_left_len > 0) {
        err_buf = realloc(err_buf, err_left_len);
        memcpy(err_buf, err_left, err_left_len);
        err_len = err_left_len;
        err_cap = err_left_len;
        free(err_left);
    }

    /* the control conn tail: the frames that rode behind the
       open_session reply stay in the cli pend, the exit scanner
       takes them before the pipe reads */

    if (cli.pend_len > 0 && cli.pend_len <= sizeof(tin)) {
        memcpy(tin + tin_len, cli.pend, cli.pend_len);
        tin_len += cli.pend_len;

        {
            const u_char *scan2 = tin;
            const u_char *end2 = tin + tin_len;

            while (scan2 < end2) {

                rc = s3_ssh3_cm_frame(&scan2, end2, &fr);

                if (rc == S3_AGAIN) {
                    break;
                }

                if (rc != S3_OK) {
                    goto done;
                }

                if (fr.type == S3_SSH3_CM_MSG_EXIT_STATUS &&
                    s3_ssh3_cm_decode_exit_status(&fr.payload, &code) == S3_OK) {
                    got_exit = 1;
                }
            }

            tin_len = (size_t)(end2 - scan2);
            memmove(tin, scan2, tin_len);
        }
    }

    while ((!got_exit || !io_eof || !err_eof) && !s3_cli_stop) {

        /* no event loop runs here, the clock ticks by hand */

        s3_time_update();

        if (s3_current_msec >= deadline) {
            fprintf(stderr, "ssh3: slave timed out\n");
            goto done;
        }

        /* the control conn: the exit status of the bridge */

        if (!got_exit) {

            int avail = s3_cli_cm_h_poll(control);

            if (avail < 0) {
                code = 255;
                got_exit = 1;
            }

            while (avail > 0) {

                u_char buf[8192];

                ssize_t got = s3_cli_cm_h_read(control, buf, sizeof(buf));

                if (got <= 0 || got == (ssize_t)S3_AGAIN) {
                    code = 255;
                    got_exit = 1;
                    break;
                }

                /* the session tail: the exit status frame */

                {
                    const u_char *scan2, *end2;

                    if (tin_len + got <= sizeof(tin)) {
                        memcpy(tin + tin_len, buf, got);
                        tin_len += got;
                    }

                    scan2 = tin;
                    end2 = tin + tin_len;

                    while (scan2 < end2) {

                        rc = s3_ssh3_cm_frame(&scan2, end2, &fr);

                        if (rc == S3_AGAIN) {
                            break;
                        }

                        if (rc != S3_OK) {
                            goto done;
                        }

                        if (fr.type == S3_SSH3_CM_MSG_EXIT_STATUS &&
                            s3_ssh3_cm_decode_exit_status(&fr.payload, &code) == S3_OK) {
                            got_exit = 1;
                        }
                    }

                    tin_len = (size_t)(end2 - scan2);
                    memmove(tin, scan2, tin_len);
                }

                avail = s3_cli_cm_h_poll(control);

                if (avail < 0) {
                    code = 255;
                    got_exit = 1;
                    break;
                }
            }
        }

        /* the io and err conns: the session streams */

        {
            struct {
                s3_cli_cm_h_t h;
                unsigned     *eof;
                u_char      **buf;
                size_t       *len;
                size_t       *cap;
                int           fd;
            } sides[2];

            unsigned k;

            sides[0].h = hio;
            sides[0].eof = &io_eof;
            sides[0].buf = &out_buf;
            sides[0].len = &out_len;
            sides[0].cap = &out_cap;
            sides[0].fd = 1;

            sides[1].h = herr;
            sides[1].eof = &err_eof;
            sides[1].buf = &err_buf;
            sides[1].len = &err_len;
            sides[1].cap = &err_cap;
            sides[1].fd = 2;

            for (k = 0; k < 2; k++) {

                int avail;

                if (*sides[k].eof) {
                    continue;
                }

                avail = s3_cli_cm_h_poll(sides[k].h);

                if (avail < 0) {
                    *sides[k].eof = 1;
                    continue;
                }

                while (avail > 0) {

                    u_char  sbuf[16384];
                    ssize_t got = s3_cli_cm_h_read(sides[k].h, sbuf, sizeof(sbuf));

                    if (got <= 0 || got == (ssize_t)S3_AGAIN) {
                        *sides[k].eof = 1;
                        break;
                    }

                    /* the stream bytes grow the side accum */

                    {
                        u_char *grown;
                        size_t  want = *sides[k].cap != 0 ? *sides[k].cap : S3_CLI_CM_BUF_INIT;

                        while (want - *sides[k].len < (size_t)got) {
                            want *= 2;
                        }

                        grown = realloc(*sides[k].buf, want);

                        if (grown == NULL) {
                            goto done;
                        }

                        *sides[k].buf = grown;
                        *sides[k].cap = want;
                    }

                    memcpy(*sides[k].buf + *sides[k].len, sbuf, (size_t)got);
                    *sides[k].len += (size_t)got;

                    avail = s3_cli_cm_h_poll(sides[k].h);

                    if (avail < 0) {
                        *sides[k].eof = 1;
                        break;
                    }
                }
            }
        }

        if (!got_exit || !io_eof || !err_eof) {
            s3_cli_msleep(5);
        }
    }

    /* the session verdict: the io to fd 1, the err to fd 2 */

    if (out_len > 0) {
        ssize_t put = s3_cli_fd_write(1, out_buf, out_len);

        (void)put; /* the verdict is out, the drain is best effort */
    }

    if (err_len > 0) {
        ssize_t put = s3_cli_fd_write(2, err_buf, err_len);

        (void)put;
    }

    rc_exit = (code == 0) ? 0 : (int)(code & 0xff);

    printf("S3CM-SLAVE-DONE exit=%llu\n", (unsigned long long)code);
    fflush(stdout);

done:

    if (s3_cli_cm_h_valid(control)) {
        s3_cli_cm_h_close(control);
    }

    if (s3_cli_cm_h_valid(hio)) {
        s3_cli_cm_h_close(hio);
    }

    if (s3_cli_cm_h_valid(herr)) {
        s3_cli_cm_h_close(herr);
    }

    free(out_buf);
    free(err_buf);
    s3_destroy_pool(pool);

    return rc_exit;
}

/* the control ops (-O check|stop|exit): the sequential client, the
 * check prints the status JSON, the stop/exit drain the reply */

static int
s3_cli_cm_control_op(void)
{
    s3_pool_t       *pool;
    s3_ssh3_cm_cli_t cli;
    s3_cli_cm_h_t    h;
    s3_str_t         op, reply;
    unsigned         is_error;
    s3_msec_t        deadline;
    int              rc = 1;

    pool = s3_create_pool(S3_DEFAULT_POOL_SIZE, &s3_cli_log);

    if (pool == NULL) {
        return 1;
    }

    /* the sequential run starts cold: the monotonic clock never
     * ticked here, the deadlines ride the first update */

    s3_time_update();

    deadline = s3_current_msec + 10000;

    h = s3_cli_cm_dial(s3_cli_cm_path);

    if (!s3_cli_cm_h_valid(h)) {
        fprintf(stderr, "ssh3: no control master is listening on %s\n", s3_cli_cm_path);
        s3_destroy_pool(pool);
        return 1;
    }

    if (s3_ssh3_cm_cli_init(&cli, pool) != S3_OK) {
        s3_destroy_pool(pool);
        return 1;
    }

    if (s3_cli_cm_call(h, &cli, S3_SSH3_CM_MSG_HELLO, NULL, &reply, &is_error, deadline, "hello") !=
            S3_OK ||
        is_error) {
        s3_destroy_pool(pool);
        return 1;
    }

    op.data = (u_char *)s3_cli_cm_op;
    op.len = strlen(s3_cli_cm_op);

    {
        /* the wire payload: the u32 length plus the op name */

        u_char   *enc;
        uintptr_t n = s3_ssh3_cm_encode_control_op(NULL, &op);
        s3_str_t  pl;

        enc = s3_pnalloc(pool, n);

        if (enc == NULL) {
            s3_destroy_pool(pool);
            return 1;
        }

        (void)s3_ssh3_cm_encode_control_op(enc, &op);

        pl.data = enc;
        pl.len = n;

        if (s3_cli_cm_call(h, &cli, S3_SSH3_CM_MSG_CONTROL_OP, &pl, &reply, &is_error, deadline,
                           s3_cli_cm_op) != S3_OK) {
            s3_destroy_pool(pool);
            return 1;
        }
    }

    if (is_error) {
        fprintf(stderr, "ssh3: %s refused: %.*s\n", s3_cli_cm_op, (int)reply.len,
                (const char *)reply.data);

    } else {
        printf("%.*s\n", (int)reply.len, (const char *)reply.data);
        rc = 0;
    }

    s3_cli_cm_h_close(h);
    s3_destroy_pool(pool);

    return rc;
}

/*
 * the pump tick of the session and of the sftp run: one timer event
 * on the ctx pool (it outlives the connection pool: the quic layer
 * closes the connection inside the event loop, a tick node freed with
 * the connection pool is walked by the next expire pass — the
 * 2026-10-15 0xC0000005 in s3_event_expire_timers), the handler
 * re-arms itself
 */

static void
s3_cli_tick_arm(void)
{
    if (s3_cli_tick != NULL) {
        return;
    }

    s3_cli_tick = s3_pnalloc(s3_cli_ctx.pool, sizeof(s3_event_t));

    if (s3_cli_tick == NULL) {
        fprintf(stderr, "ssh3: out of memory\n");
        return;
    }

    memset(s3_cli_tick, 0, sizeof(s3_event_t));

    s3_cli_tick->handler = s3_cli_tick_handler;
    s3_cli_tick->log = &s3_cli_log;

    s3_event_add_timer(s3_cli_tick, S3_CLI_TICK_MS);
}

/*
 * the console bring-up of the session: win drops the line, echo and
 * processed input, passes the VT escapes and parks the reader thread
 * on the console handle (the console read is not selectable); unix
 * rides the raw termios of the session_cli helper and hands the
 * selectable stdin to the event loop
 */

static s3_int_t
s3_cli_console_init(void)
{
#if (S3_WIN32)
    DWORD mode;

    /* the reconnect re-entry: the console lives from the first session
     * (the raw mode, the ring, the reader thread), the re-init would
     * re-arm the section and park the second reader - the hold feeds
     * the same ring, the state is reentered as is */

    if (s3_cli_ring_ready) {
        return S3_OK;
    }

    s3_cli_in_h = GetStdHandle(STD_INPUT_HANDLE);
    s3_cli_out_h = GetStdHandle(STD_OUTPUT_HANDLE);

    if (s3_cli_console) {

        if (GetConsoleMode(s3_cli_in_h, &s3_cli_in_saved)) {

            mode = s3_cli_in_saved;
            mode &= ~(DWORD)(ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT | ENABLE_PROCESSED_INPUT);
            mode |= ENABLE_WINDOW_INPUT | ENABLE_VIRTUAL_TERMINAL_INPUT;

            if (!SetConsoleMode(s3_cli_in_h, mode)) {
                return S3_ERROR;
            }

            if (s3_cli_out_h != INVALID_HANDLE_VALUE && GetConsoleMode(s3_cli_out_h, &mode)) {
                (void)SetConsoleMode(s3_cli_out_h, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
            }

            (void)SetConsoleCP(65001);
            (void)SetConsoleOutputCP(65001);

            s3_cli_raw = 1;
        }
    }

    InitializeCriticalSection(&s3_cli_ring_cs);
    s3_cli_ring_ready = 1;

    /* the -n run: the stdin stays unpumped (the EOF semantics of
     * /dev/null), no reader thread rides.  The exec run pumps the
     * piped stdin (the ssh(1) canon: the bytes ride the session
     * channel, the pipe EOF half-closes the write side); the console
     * stdin stays unarmed - the console bytes racing the fin rode
     * garbage into the session channel.  The ring critical section
     * lives until the teardown in every shape: the session tick
     * enters it unconditionally, an early delete here rode the tick
     * into a freed section (the B22 segfault) */

    if (s3_cli_no_stdin || (s3_cli_cmd != NULL && s3_cli_console)) {
        return S3_OK;
    }

    s3_cli_thread = _beginthreadex(NULL, 0, s3_cli_reader, NULL, 0, NULL);

    if (s3_cli_thread == 0) {
        DeleteCriticalSection(&s3_cli_ring_cs);
        return S3_ERROR;
    }

    s3_cli_stdin_armed = 1; /* the pump arms once per process, both platforms */

    return S3_OK;
#else
    s3_connection_t *c;

    /* the idempotence of the re-dials: the pump arms once per
     * process (the fd 0 of the re-dials is the same pipe, the second
     * add_event would refuse EEXIST) */

    if (s3_cli_stdin_armed) {
        return S3_OK;
    }

    if (s3_cli_console) {

        /* the raw mode of the session lifetime, the teardown restores */

        if (s3_ssh3_session_cli_tty_raw(0, &s3_cli_saved_termios) != S3_OK) {
            return S3_ERROR;
        }

        s3_cli_raw = 1;
    }

    /* the stdin rides the event loop: the handler chunks the bytes
     * into the channel frames directly (the ring of the win build
     * exists because the console read is not selectable there); the
     * exec run pumps the piped stdin (the ssh(1) canon), the console
     * stdin of an exec stays unarmed - the console bytes racing the
     * fin rode garbage into the session channel */

    if (s3_cli_no_stdin || (s3_cli_cmd != NULL && s3_cli_console)) {
        return S3_OK;
    }

    if (s3_nonblocking((s3_fd_t)0) != S3_OK) {
        return S3_ERROR;
    }

    c = s3_get_connection(&s3_cli_ctx, (s3_fd_t)0);

    if (c == NULL) {
        return S3_ERROR;
    }

    c->read->handler = s3_cli_stdin_read;
    c->read->data = c; /* the select module contract: data is the conn */
    c->read->active = 1;

    if (s3_event_actions.add_event(c->read, S3_READ_EVENT, 0) != S3_OK) {
        return S3_ERROR;
    }

    s3_cli_stdin_armed = 1;

    return S3_OK;
#endif
}

/* the saved terminal state back (the thread of win joins first) */

static void
s3_cli_console_done(void)
{
#if (S3_WIN32)
    if (s3_cli_ring_ready) {

        if (s3_cli_thread != 0) {

            s3_cli_stop = 1;

            /* the reader parks in ReadFile(); the console read wakes on
             * the input or the handle close, the pipe read wakes on the
             * writer close -- the main path reached the session end, the
             * cancel is best effort */

            CancelIoEx(s3_cli_in_h, NULL);

            WaitForSingleObject((HANDLE)s3_cli_thread, 1000);
            CloseHandle((HANDLE)s3_cli_thread);
            s3_cli_thread = 0;
        }

        /* the ring section dies once, after the tick consumer is
         * gone (the B22: an early delete rode the tick into the
         * freed section) */

        DeleteCriticalSection(&s3_cli_ring_cs);
        s3_cli_ring_ready = 0;
    }

    if (s3_cli_raw) {
        (void)SetConsoleMode(s3_cli_in_h, s3_cli_in_saved);
        s3_cli_raw = 0;
    }
#else
    if (s3_cli_raw) {
        (void)s3_ssh3_session_cli_tty_restore(0, &s3_cli_saved_termios);
        s3_cli_raw = 0;
    }
#endif
}

/*
 * the loss wording (the wave 22): the session that rendered anything
 * is the loss the banner names, the death before the first byte rides
 * the honest not-established shape
 */

static const char *
s3_cli_loss_line(void)
{
    if (s3_cli_chan_out_seen) {
        return "ssh3 - the connection is lost: all sessions inactive";
    }

    return "ssh3 - the session did not come up: the connection dropped";
}

/*
 * the dial schedule of the wave 24: the per-attempt step from the
 * dial start - the first five seconds ride the one-second step (the
 * fast failures of a dead window surface at once), the tail rides
 * the five-second step, the total window hands the run to the hold
 * (the banner, the Ctrl+R, the 30 s auto-retry of the wave 17); the
 * -n run keeps the re-dials past the window at the reconnect
 * interval until the budget answers (the server parking window)
 *
 * 0 = the window is over (the hold of the interactive shape)
 */

static s3_msec_t
s3_cli_dial_step(s3_msec_t now)
{
    s3_msec_t elapsed;

    if (s3_cli_dial_t0 == 0) {
        s3_cli_dial_t0 = now;
    }

    elapsed = now - s3_cli_dial_t0;

    if (elapsed < S3_CLI_DIAL_FAST_SPAN) {
        return S3_CLI_DIAL_FAST_STEP;
    }

    if (elapsed < S3_CLI_DIAL_TOTAL_SPAN) {
        return S3_CLI_DIAL_SLOW_STEP;
    }

    return s3_cli_no_stdin ? S3_CLI_RECONNECT_INTERVAL : 0;
}

#if (S3_WIN32)

/*
 * the interactive shape the inactive window serves: the plain pty
 * console without the exec, the sftp, the forwards or the master -
 * the reconnect resets the session state only, the shapes carrying
 * the listeners or the master keep the single-run contract
 */

static unsigned
s3_cli_inactive_gate(void)
{
    return s3_cli_console && s3_cli_tty && s3_cli_cmd == NULL && !s3_cli_sftp_spec_mode &&
           s3_cli_fwd_count == 0 && s3_cli_rspec_count == 0 && !s3_cli_cm_master &&
           !s3_cli_no_session && !s3_cli_no_stdin && !s3_cli_jump_on;
}

/*
 * the pre-dial variant of the wave 16: the same interactive shape
 * minus the tty - the tty arms with the session bring-up, the dial
 * failures land on the hold before any session existed
 */

static unsigned
s3_cli_inactive_gate_predial(void)
{
    return s3_cli_console && s3_cli_cmd == NULL && !s3_cli_sftp_spec_mode &&
           s3_cli_fwd_count == 0 && s3_cli_rspec_count == 0 && !s3_cli_cm_master &&
           !s3_cli_no_session && !s3_cli_no_stdin && !s3_cli_jump_on;
}

/* the console title (the PuTTY shape): the window carries the peer
 * while the session lives, the mark rides the inactive hold; the
 * internal text is utf-8, the console api is wide */

static void
s3_cli_console_title(const char *mark)
{
    wchar_t wide[256];
    char    text[256];

    if (s3_cli_user[0] != '\0') {
        snprintf(text, sizeof(text), "ssh3 %s@%s:%u%s", s3_cli_user, s3_cli_host, s3_cli_port,
                 mark);

    } else {
        snprintf(text, sizeof(text), "ssh3 %s:%u%s", s3_cli_host, s3_cli_port, mark);
    }

    if (MultiByteToWideChar(CP_UTF8, 0, text, -1, wide, (int)(sizeof(wide) / sizeof(wide[0]))) >
        0) {
        (void)SetConsoleTitleW(wide);
    }
}

/* the inactive-window key: the raw console bytes, the session is
 * gone - no key carries the remote meaning anymore. Ctrl+R (0x12)
 * reconnects, Ctrl+C (0x03) exits, the rest is noise */

enum { S3_CLI_INACT_IGNORE = 0, S3_CLI_INACT_RECONNECT, S3_CLI_INACT_EXIT };

static unsigned
s3_cli_inactive_key(u_char b)
{
    if (b == 0x12) {
        return S3_CLI_INACT_RECONNECT;
    }

    if (b == 0x03) {
        return S3_CLI_INACT_EXIT;
    }

    return S3_CLI_INACT_IGNORE;
}

/*
 * the inactive hold: the window stays, the banner tells the loss,
 * Ctrl+R re-dials the resolved peer in the same process (the full
 * fresh dial, the PuTTY Restart Session canon), Ctrl+C exits. the
 * reader thread and the ring are alive (the console_done of the
 * full teardown has not run), the poll drains the raw bytes
 */

static unsigned s3_cli_inactive_wait_text(const char *line1, const char *mark);

static unsigned
s3_cli_inactive_wait(void)
{
    return s3_cli_inactive_wait_text(s3_cli_loss_line(), " (inactive)");
}

/*
 * the banner variant of the wave 16: the dial failures hold the
 * window with their own wording (the session never existed - the
 * loss wording would lie)
 */

static unsigned
s3_cli_inactive_wait_text(const char *line1, const char *mark)
{
    u_char   chunk[64];
    size_t   len;
    unsigned k;
    unsigned rc = S3_CLI_INACT_IGNORE;
    int      ms = 0; /* the hold dwell of the wave 17: the automatic retry */

    /* the hold ends the dial sequence: the retry (the auto one or the
     * Ctrl+R) starts a fresh schedule (the wave 24) */

    s3_cli_dial_t0 = 0;

    s3_cli_console_title(mark);

    fprintf(stderr, "%s\n", line1);
    fprintf(stderr, "      the auto-reconnect every %d s - Ctrl+R retry now, Ctrl+C exit\n",
            S3_CLI_RECONNECT_INTERVAL / 1000);

    while (rc == S3_CLI_INACT_IGNORE) {

        Sleep(30);
        ms += 30;

        if (!s3_cli_ring_ready) {
            break; /* the console died under the hold - exit the plain way */
        }

        /* the automatic retry of the wave 17: the same reconnect the
         * Ctrl+R rides - the parked session of the server attaches
         * the old shell when it answers.  the pending dispatch of the
         * outer cycle dials through the reconnect_reset */

        if (ms >= S3_CLI_RECONNECT_INTERVAL) {
            s3_cli_reconnect_pending = 1;
            s3_cli_console_title("");
            fprintf(stderr, "      reconnecting...\n");

            return S3_CLI_INACT_RECONNECT;
        }

        len = 0;

        EnterCriticalSection(&s3_cli_ring_cs);

        while (s3_cli_ring_tail != s3_cli_ring_head && len < sizeof(chunk)) {
            chunk[len++] = s3_cli_ring[s3_cli_ring_tail];
            s3_cli_ring_tail = (s3_cli_ring_tail + 1) & S3_CLI_RING_MASK;
        }

        LeaveCriticalSection(&s3_cli_ring_cs);

        for (k = 0; k < len; k++) {

            rc = s3_cli_inactive_key(chunk[k]);

            if (rc != S3_CLI_INACT_IGNORE) {
                break;
            }
        }
    }

    if (rc == S3_CLI_INACT_RECONNECT) {

        s3_cli_reconnect_pending = 1;

        s3_cli_console_title("");

        fprintf(stderr, "      reconnecting...\n");
    }

    return rc;
}

#endif

#if (S3_WIN32)

/*
 * the reader thread: the stdin bytes land in the ring, the pipe EOF
 * arms the fin flag; the console read returns per keystroke in the
 * raw mode, the pipe read blocks until the data
 */

static unsigned __stdcall s3_cli_reader(void *arg)
{
    u_char buf[4096];

    (void)arg;

    for (;;) {

        DWORD n = 0;

        if (s3_cli_stop) {
            return 0;
        }

        if (!ReadFile(s3_cli_in_h, buf, sizeof(buf), &n, NULL)) {

            /* the cancelled or broken stdin: a pipe reports the
             * broken writer as an error, the semantics is the eof */

            EnterCriticalSection(&s3_cli_ring_cs);
            s3_cli_stdin_eof = 1;
            LeaveCriticalSection(&s3_cli_ring_cs);

            return 0;
        }

        if (n == 0) {

            EnterCriticalSection(&s3_cli_ring_cs);
            s3_cli_stdin_eof = 1;
            LeaveCriticalSection(&s3_cli_ring_cs);

            return 0;
        }

        EnterCriticalSection(&s3_cli_ring_cs);

        {
            DWORD i;

            for (i = 0; i < n; i++) {

                u_char b = buf[i];
                u_char filtered[8];
                size_t flen;

                /* the escape processor of the interactive console
                 * shell filters the bytes before the ring */

                if (s3_cli_escape_live()) {

                    flen = s3_cli_escape_feed(&b, 1, filtered);

                } else {
                    flen = 1;
                    filtered[0] = b;
                }

                for (size_t k = 0; k < flen; k++) {

                    size_t next = (s3_cli_ring_head + 1) & S3_CLI_RING_MASK;

                    if (next == s3_cli_ring_tail) {
                        /* the ring full drops the byte: the echo runs
                         * ahead of the window, the user keeps typing */
                        continue;
                    }

                    s3_cli_ring[s3_cli_ring_head] = filtered[k];
                    s3_cli_ring_head = next;
                }
            }
        }

        LeaveCriticalSection(&s3_cli_ring_cs);
    }
}

#else

/*
 * the stdin of the event loop: the bytes chunk into the 94 frames at
 * once (the ring of the win build exists because the console read is
 * not selectable there), the eof arms the fin flag of the tick; the
 * handler stops reading when the window is tight, the outbox of one
 * frame holds the parked tail
 */

static void
s3_cli_stdin_read(s3_event_t *ev)
{
    u_char chunk[4096];

    (void)ev;

    if (s3_cli_chan == NULL || s3_cli_stop || s3_cli_verdict) {
        return;
    }

    for (;;) {

        ssize_t n;
        u_char  frame[sizeof(chunk) + 8];
        u_char  filtered[sizeof(chunk)];
        u_char *src = chunk;
        size_t  len, overhead;
        u_char *p;

        if (s3_cli_fin_sent) {

            /* the write side is gone (the -n or the console exec
             * fin, or the pumped pipe already rode its eof), the
             * late stdin has no transport to ride -- the win shape
             * would fail the channel send, the eof gate stays
             * honest */

            return;
        }

        if (s3_cli_outbox_len > 0) {
            return; /* the window is tight, the tick drains first */
        }

        n = read(0, chunk, sizeof(chunk));

        if (n > 0) {

            len = (size_t)n;

            /* the escape processor of the interactive console shell
             * filters the bytes before they ride the channel */

            if (s3_cli_escape_live()) {
                len = s3_cli_escape_feed(chunk, len, filtered);
                src = filtered;
            }

            if (len == 0) {
                continue;
            }

            p = frame;
            p = (u_char *)s3_ssh3_encode_varint(p, S3_SSH3_MSG_CHANNEL_DATA);
            p = (u_char *)s3_ssh3_encode_varint(p, (uint64_t)len);
            memcpy(p, src, len);

            overhead = (size_t)(p - frame) + len;

            s3_cli_chan_park(frame, overhead);

            continue;
        }

        if (n == 0) {

            s3_cli_stdin_eof = 1;

            return;
        }

        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return; /* the buffer ran dry, the next event re-fires */
        }

        if (errno == EINTR) {
            continue;
        }

        /* the broken stdin reads like the eof */

        s3_cli_stdin_eof = 1;

        return;
    }
}

#endif

/*
 * the console window size for the pty-req and the window-change: the
 * visible window of the screen buffer on win (the size lives on the
 * output side), the tty helper of the session_cli on unix
 */

static s3_int_t
s3_cli_console_winsize(uint64_t *width, uint64_t *height)
{
#if (S3_WIN32)
    CONSOLE_SCREEN_BUFFER_INFO info;

    if (!s3_cli_console) {
        return S3_DECLINED;
    }

    if (s3_cli_out_h == INVALID_HANDLE_VALUE || !GetConsoleScreenBufferInfo(s3_cli_out_h, &info)) {
        return S3_ERROR;
    }

    *width = (uint64_t)(info.srWindow.Right - info.srWindow.Left + 1);
    *height = (uint64_t)(info.srWindow.Bottom - info.srWindow.Top + 1);

    return S3_OK;
#else

    /* the tty helper of the session_cli: the columns and the rows of
     * the window, S3_DECLINED on the non-tty like the win guard */

    if (!s3_cli_console) {
        return S3_DECLINED;
    }

    return s3_ssh3_session_cli_tty_winsize(0, width, height);
#endif
}

/*
 * the console tick: the ring drains into the 94 frames, the pipe eof
 * closes the write side, the resize rides the window-change request;
 * the tick re-arms itself for the session lifetime
 */

static void
s3_cli_tick_handler(s3_event_t *ev)
{
#if (S3_WIN32)
    u_char frame[S3_CLI_RING_SIZE + 8];
#endif

    if (s3_quic_get_connection(s3_cli_conn) == NULL) {

        /*
         * the quic layer closed the connection (the idle timeout, the
         * peer close, the error): the channels and the pools are gone
         * under this tick — no tick work, no re-arm; the main loop
         * picks the verdict up on its liveness check
         */

        return;
    }

    if (s3_cli_fwd_count || s3_cli_rspec_count) {

        /* the forward run: the parked drains ride the tick (the
         * local socket writes park rarely, the echo paths stay
         * hot); the console machinery stays off.  The -R run rides
         * the same shape (the -N hold): the bridges and the control
         * channels pump on the tick */

        if (s3_cli_fwd_count) {
            s3_cli_fwd_tick();
        }

        if (s3_cli_rspec_count) {
            s3_cli_rev_pump();
        }

        /* the signal stop ends the hold run (the verdict of the
         * master shape): the tick stops re-arming, the main loop
         * picks the verdict up */

        if (s3_cli_stop && !s3_cli_verdict) {
            s3_cli_verdict = 1;
            s3_cli_exit_code = 0;
        }

        if (!s3_cli_stop && !s3_cli_verdict) {
            s3_event_add_timer(ev, S3_CLI_TICK_MS);
        }

        return;
    }

    if (s3_cli_cm_master) {

        /* the control master run: the accept poll and the conn
         * pumps ride the tick, the stop and the idle close set the
         * verdict */

        s3_cli_cm_tick();

        if (s3_cli_cm_stop && !s3_cli_verdict) {

            /* the stop op reply is on the wire: the master lives a
               few ticks more, the serial stop client reads it
               before the process exit closes the pipe */

            if (s3_cli_cm_stop_lag == 0) {
                s3_cli_cm_stop_lag = 4;

            } else if (--s3_cli_cm_stop_lag == 0) {
                s3_cli_verdict = 1;
                s3_cli_exit_code = 0;
            }
        }

        if (!s3_cli_stop && !s3_cli_verdict) {
            s3_event_add_timer(ev, S3_CLI_CM_TICK_MS);
        }

        return;
    }

    if (s3_cli_sftp_mode) {

        /* the sftp run: the pump rides the tick (the window reopens
         * ride the write event earlier); the console machinery
         * stays off, no ring is initialized */

        if (s3_cli_chan == NULL || s3_cli_verdict) {
            return;
        }

        if (s3_cli_sftp_started) {
            s3_cli_sftp_pump();
        }

        if (!s3_cli_stop && !s3_cli_verdict) {
            s3_event_add_timer(ev, s3_cli_sftp_parked ? 2 : S3_CLI_TICK_MS);
        }

        return;
    }

    if (s3_cli_chan == NULL) {
        return;
    }

    /* the agent bridge pump rides the session tick */

    if (s3_cli_agent_bridged) {
        s3_cli_agent_pump();
    }

    /* the parked tail first: the window may have opened */

    if (s3_cli_outbox_len > 0) {
        s3_cli_outbox_flush();
    }

#if (S3_WIN32)

    /* the stdin ring into the data frames, one frame per tick keeps
     * the outbox bounded by the ring size (the unix build parks the
     * frames straight in the stdin read event); the -n run pumps no
     * stdin at all */

    if (!s3_cli_no_stdin && !s3_cli_chan_dead) {

        for (;;) {

            u_char  chunk[S3_CLI_RING_SIZE];
            size_t  len = 0, overhead;
            u_char *p;

            EnterCriticalSection(&s3_cli_ring_cs);

            while (s3_cli_ring_tail != s3_cli_ring_head && len < sizeof(chunk)) {
                chunk[len++] = s3_cli_ring[s3_cli_ring_tail];
                s3_cli_ring_tail = (s3_cli_ring_tail + 1) & S3_CLI_RING_MASK;
            }

            LeaveCriticalSection(&s3_cli_ring_cs);

            if (len == 0) {
                break;
            }

            p = frame;
            p = (u_char *)s3_ssh3_encode_varint(p, S3_SSH3_MSG_CHANNEL_DATA);
            p = (u_char *)s3_ssh3_encode_varint(p, len);
            memcpy(p, chunk, len);

            overhead = (size_t)(p - frame) + len;

            s3_cli_chan_park(frame, overhead);

            if (s3_cli_outbox_len > 0) {
                /* the window is tight, the rest waits for the next tick */
                break;
            }
        }
    }

#endif

    /* the pipe eof: the fin lets the remote shell see the eof (the
     * console stdin never reports one, the gate rides the real stdin
     * kind, not the requested session shape) */

    if (!s3_cli_fin_sent && !s3_cli_console && s3_cli_outbox_len == 0 && s3_cli_stdin_eof) {

        if (s3_quic_shutdown_stream(s3_cli_chan, S3_WRITE_SHUTDOWN) == S3_OK) {
            s3_cli_fin_sent = 1;
        }
    }

    /* the resize: the geometry change rides the window-change request
     * (win polls the console every tick, unix rides the SIGWINCH) */

    if (s3_cli_tty) {

        unsigned changed = 0;
        uint64_t w = 0, h = 0;

#if (S3_WIN32)
        changed = 1; /* the console geometry polls every tick */
#else
        if (s3_cli_winch) {
            s3_cli_winch = 0;
            changed = 1;
        }
#endif

        if (changed && s3_cli_console_winsize(&w, &h) == S3_OK && w > 0 && h > 0 &&
            (w != s3_cli_win_w || h != s3_cli_win_h)) {

            s3_ssh3_request_t wc;
            u_char            req[128];
            u_char           *p;

            memset(&wc, 0, sizeof(wc));

            wc.kind = S3_SSH3_REQ_WINDOW_CHANGE;
            wc.u.window_change.width = w;
            wc.u.window_change.height = h;
            wc.u.window_change.pixel_width = 0;
            wc.u.window_change.pixel_height = 0;

            p = s3_cli_session_request(req, S3_SSH3_REQ_WINDOW_CHANGE, 0, &wc);

            s3_cli_chan_park(req, (size_t)(p - req));

            s3_cli_win_w = w;
            s3_cli_win_h = h;
        }
    }

    if (!s3_cli_stop) {
        s3_event_add_timer(ev, S3_CLI_TICK_MS);
    }
}

/* the wake of the ticket-collection wait: the timer fires, the
 * pump loop re-reads the clock and the ticket counter */
static void
s3_cli_wait_wake(s3_event_t *ev)
{
    (void)ev;
}

int
main(int argc, char **argv)
{
    int                   opt;
    char                 *operand = NULL;
    const char           *at, *colon, *slash;
    size_t                i;
    s3_str_t              alpn;
    u_char                alpn_wire[8];
    s3_fd_t               fd;
    s3_connection_t      *cli;
    s3_quic_connection_t *qc;
    struct addrinfo       hints, *res = NULL;
    struct sockaddr_in    sa4;
    struct sockaddr_in6   sa6;
    s3_int_t              rc;
    const char           *treason;

#if (S3_WIN32)
    /* the console host of the window (PLAN.md 35): a launch the system
     * delegated to another terminal re-launches itself through conhost.exe
     * and this process exits; the re-launched run applies the console
     * block of its shortcut inside the call */

    {
        int conhost_rc;

        if (s3_win_console_ensure(&conhost_rc) == S3_OK) {
            return conhost_rc;
        }
    }
#endif

    /* the net bootstrap (the winsock startup of win, the signal flags
     * of unix) */

    if (s3_cli_net_init() != S3_OK) {
        fprintf(stderr, "ssh3: the net bootstrap failed\n");
        return S3_CLI_EXIT_ERROR;
    }

#if (S3_WIN32)
    /* the stdout/stderr in the binary mode: the channel bytes are
     * opaque (the remote pty owns the line discipline) */

    (void)_setmode(1, _O_BINARY);
    (void)_setmode(2, _O_BINARY);
#endif

    s3_cli_log.fd = S3_INVALID_FILE;
    s3_cli_log.log_level = S3_LOG_WARN;

    /*
     * the -privkey alias of the Go fork client (cmd/ssh3.go): the
     * muscle memory of the reference users maps onto -i
     */

    for (opt = 1; opt < argc; opt++) {

        if (strcmp(argv[opt], "-privkey") == 0) {
            argv[opt] = (char *)"-i";
        }
    }

    /*
     * the long forms ride the pre-scan before the short getopt (the
     * server shape): --log-level carries the s3 log level the -l
     * login key vacated, --help spells the usage, --sftp carries the
     * transfer spec the -J key gave back.  the destination index
     * comes from a quiet getopt walk with the POSIX stop (the leading
     * '+' of the opt string): the pre-scan and the parse ride the
     * option region only, the command words keep their dashes (the
     * ssh shape)
     */

    {
        /*
         * the destination index: the walk mirrors the getopt shape (the
         * '+' stop, the value-taking shorts, the optional -C) - the
         * command words keep their dashes (the ssh shape)
         */

        static const char valshort[] = "DeFiJlLpStoURO";

        int   dest;
        int   n, m, keep, drop;
        char *value;

        dest = argc;

        for (n = 1; n < argc; n++) {

            if (argv[n][0] != '-' || argv[n][1] == '\0') {
                dest = n;
                break;
            }

            if (argv[n][1] == '-') {

                /* the pre-scan long forms with a value eat the next
                 * word, the rest ride word-wise */

                if (strcmp(argv[n], "--log-level") == 0 || strcmp(argv[n], "--password") == 0 ||
                    strcmp(argv[n], "--sftp") == 0 || strcmp(argv[n], "--agent-key") == 0 ||
                    strcmp(argv[n], "--trust-store") == 0 || strcmp(argv[n], "--cert") == 0 ||
                    strcmp(argv[n], "--key") == 0 ||
                    (argv[n][0] == '-' && argv[n][1] != '-' && argv[n][1] != '\0' &&
                     s3_cli_opt_key_eq(argv[n] + 1, "strict-host-key-checking") == 0)) {
                    n++;
                }

                continue;
            }

            {
                const char *q;

                for (q = argv[n] + 1; *q != '\0'; q++) {

                    if (*q == 'C') {
                        /* the optional value attaches only (-Cname) */
                        break;
                    }

                    if (strchr(valshort, *q) != NULL) {

                        if (q[1] == '\0') {
                            n++; /* the value rides the next word */
                        }

                        break;
                    }
                }
            }
        }

        for (n = 1; n < dest && n < argc;) {

            keep = 1;
            drop = 0;
            value = NULL;

            if (strcmp(argv[n], "--log-level") == 0 && n + 1 < argc) {

                if (strcmp(argv[n + 1], "all") == 0) {
                    s3_cli_log.log_level = S3_LOG_DEBUG_ALL;
                    s3_cli_level_explicit = 1;
                    value = argv[n + 1];

                } else {

                    long        lvl = atol(argv[n + 1]);
                    const char *t = argv[n + 1];

                    if (*t == '\0' || (lvl == 0 && strcmp(t, "0") != 0) || lvl < 0 || lvl > 9) {
                        fprintf(stderr, "ssh3: --log-level wants 0..9 or all\n");
                        s3_cli_net_cleanup();
                        return S3_CLI_EXIT_ERROR;
                    }

                    s3_cli_log.log_level = (s3_uint_t)lvl;
                    s3_cli_level_explicit = 1;
                    value = argv[n + 1];
                }

            } else if (strcmp(argv[n], "--help") == 0) {
                s3_cli_usage(argv[0]);
                s3_cli_net_cleanup();
                return 0;

            } else if (strcmp(argv[n], "--trust-store") == 0 && n + 1 < argc) {

                /* the trust policy of the dial (the wave 14): the
                 * own set or the system union, the bad value stops
                 * the run before any dial */

                if (s3_trust_policy_parse(argv[n + 1], &s3_cli_trust_policy) != 0) {
                    fprintf(stderr, "ssh3: --trust-store wants own|system\n");
                    s3_cli_net_cleanup();
                    return S3_CLI_EXIT_ERROR;
                }

                value = argv[n + 1];

            } else if (strcmp(argv[n], "--cert") == 0 && n + 1 < argc) {

                /* the client certificate of the phase 3: the PEM of
                 * the leaf (the chain file rides too); the server
                 * sees it on the CertificateRequest */

                if (strlen(argv[n + 1]) >= sizeof(s3_cli_certfile)) {
                    fprintf(stderr, "ssh3: --cert path is too long\n");
                    s3_cli_net_cleanup();
                    return S3_CLI_EXIT_ERROR;
                }

                snprintf(s3_cli_certfile, sizeof(s3_cli_certfile), "%s", argv[n + 1]);

                value = argv[n + 1];

            } else if (strcmp(argv[n], "--key") == 0 && n + 1 < argc) {

                if (strlen(argv[n + 1]) >= sizeof(s3_cli_certkey)) {
                    fprintf(stderr, "ssh3: --key path is too long\n");
                    s3_cli_net_cleanup();
                    return S3_CLI_EXIT_ERROR;
                }

                snprintf(s3_cli_certkey, sizeof(s3_cli_certkey), "%s", argv[n + 1]);

                value = argv[n + 1];

            } else if (strcmp(argv[n], "--agent-key") == 0 && n + 1 < argc) {

                /* the agent auth (the backlog row 13): the pubkey file
                 * names the agent key, the socket rides SSH_AUTH_SOCK;
                 * the long form only (the cli canon of 2026-10-27) */

                if (strlen(argv[n + 1]) >= sizeof(s3_cli_agent_keyfile)) {
                    fprintf(stderr, "ssh3: --agent-key path is too long\n");
                    s3_cli_net_cleanup();
                    return S3_CLI_EXIT_ERROR;
                }

                snprintf(s3_cli_agent_keyfile, sizeof(s3_cli_agent_keyfile), "%s", argv[n + 1]);
                s3_cli_auth = S3_CLI_AUTH_AGENT;

                value = argv[n + 1];

            } else if (strcmp(argv[n], "--password") == 0 && n + 1 < argc) {

                /* the Basic auth of the cli canon (the long key: the
                 * ssh2 has no twin, the -U spelling rides it
                 * deprecated) */

                if (s3_cli_basic_parse(argv[n + 1]) != S3_OK) {
                    s3_cli_net_cleanup();
                    return S3_CLI_EXIT_ERROR;
                }

                value = argv[n + 1];

            } else if (strcmp(argv[n], "--sftp") == 0 && n + 1 < argc) {

                if (strncmp(argv[n + 1], "put:", 4) == 0 || strncmp(argv[n + 1], "get:", 4) == 0) {

                    /* the explicit put|get: alias form */

                    if (s3_cli_sftp_spec_parse(argv[n + 1]) != S3_OK) {
                        s3_cli_net_cleanup();
                        return S3_CLI_EXIT_ERROR;
                    }

                    value = argv[n + 1];

                } else {

                    /* the positional scp canon: two operands, the
                     * leading colon names the remote side */

                    if (n + 2 >= argc) {
                        fprintf(stderr, "ssh3: --sftp wants SRC DST (the remote side carries the "
                                        "leading colon)\n");
                        s3_cli_net_cleanup();
                        return S3_CLI_EXIT_ERROR;
                    }

                    if (s3_cli_sftp_positional_parse(argv[n + 1], argv[n + 2]) != S3_OK) {
                        s3_cli_net_cleanup();
                        return S3_CLI_EXIT_ERROR;
                    }

                    /* the --sftp word and both operands leave */

                    drop = 3;
                    keep = 0;
                }

            } else if (strcmp(argv[n], "--oidc-issuer") == 0 && n + 1 < argc) {

                /* the OIDC login flow of the --oidc-* mode (the long
                 * keys: no ssh2 twin to mirror): the issuer feeds the
                 * discovery, the audience is the client id of the
                 * token, --oidc-token feeds the raw id_token for the
                 * headless runs (S3_OIDC_NO_BROWSER keeps the tab
                 * closed for the full flow) */

                if (s3_cli_oidc_issuer != NULL) {
                    fprintf(stderr, "ssh3: --oidc-issuer is set twice\n");
                    s3_cli_net_cleanup();
                    return S3_CLI_EXIT_ERROR;
                }

                s3_cli_oidc_issuer = argv[n + 1];
                value = argv[n + 1];

            } else if (strcmp(argv[n], "--oidc-audience") == 0 && n + 1 < argc) {

                if (s3_cli_oidc_aud != NULL) {
                    fprintf(stderr, "ssh3: --oidc-audience is set twice\n");
                    s3_cli_net_cleanup();
                    return S3_CLI_EXIT_ERROR;
                }

                s3_cli_oidc_aud = argv[n + 1];
                value = argv[n + 1];

            } else if (strcmp(argv[n], "--oidc-token") == 0 && n + 1 < argc) {

                if (s3_cli_oidc_raw != NULL) {
                    fprintf(stderr, "ssh3: --oidc-token is set twice\n");
                    s3_cli_net_cleanup();
                    return S3_CLI_EXIT_ERROR;
                }

                s3_cli_oidc_raw = argv[n + 1];
                value = argv[n + 1];

            } else if (strcmp(argv[n], "--reconnect-new-session") == 0) {

                /* the re-dial of a lost session may open a fresh one when
                 * the server parked nothing (the wave 21): the default
                 * closes the connection instead */

                s3_cli_reconnect_new_session = 1;

                /* the flag word alone leaves the command line */

                drop = 1;

            } else if (strcmp(argv[n], "-C") == 0 && n + 1 < argc && argv[n + 1][0] != '-') {

                /*
                 * the pinned codec of the -C flag (the separated form:
                 * "-C zstd"): the word names the codec, so it leaves
                 * the command line - otherwise it would ride the
                 * destination of the run.  a word that carries a host
                 * shape (the user@, the port, the path or the dot of a
                 * fqdn) is the destination, and the flag rides without
                 * a name: the automatic pick
                 */

                const char *word = argv[n + 1];
                uint32_t    alg = s3_cli_compress_name_parse(word);

                if (strcmp(word, "none") == 0) {

                    /* the explicit off wins over the default */

                    s3_cli_compress_disabled = 1;
                    s3_cli_compress_flag = 0;

                    drop = 2;

                } else if (alg == S3_SSH3_COMPRESS_NONE) {

                    if (!s3_cli_compress_word_is_host(word)) {
                        fprintf(stderr,
                                "ssh3: unknown compression codec: %s "
                                "(the known ones: zstd, deflate, lz4)\n",
                                word);
                        s3_cli_net_cleanup();
                        return S3_CLI_EXIT_ERROR;
                    }

                    /* the destination of the run: the flag keeps the
                     * automatic pick */

                } else {

                    if ((s3_ssh3_compress_available() & s3_ssh3_compress_bit(alg)) == 0) {
                        fprintf(stderr, "ssh3: the %s codec is not in this build\n", word);
                        s3_cli_net_cleanup();
                        return S3_CLI_EXIT_ERROR;
                    }

                    s3_cli_compress_flag = 1;
                    s3_cli_compress_pin = alg;

                    /* the flag and the name leave the command line */

                    drop = 2;
                }

            } else if (argv[n][0] == '-' && argv[n][1] != '-' && argv[n][1] != '\0' &&
                       s3_cli_opt_key_eq(argv[n] + 1, "insecure") == 0) {

                /* the test-mode TLS as a flag: the pin check skips
                 * entirely - the -o insecure twin rides the same
                 * variable (s3_cli_cert_check_conn short-circuits) */

                s3_cli_opt_insecure = 1;

                /* the flag word alone leaves the command line */

                drop = 1;

            } else if (argv[n][0] == '-' && argv[n][1] != '-' && argv[n][1] != '\0' &&
                       s3_cli_opt_key_eq(argv[n] + 1, "strict-host-key-checking") == 0) {

                /*
                 * the unknown-host policy of the TOFU as a flag: the
                 * value rides the next word (yes|no|accept-new, the
                 * case rides the -o machinery). the bare form refuses:
                 * an optional value would eat the destination of the
                 * run
                 */

                if (n + 1 >= argc || (s3_cli_streq_ci(argv[n + 1], "yes") != 0 &&
                                      s3_cli_streq_ci(argv[n + 1], "no") != 0 &&
                                      s3_cli_streq_ci(argv[n + 1], "ask") != 0 &&
                                      s3_cli_streq_ci(argv[n + 1], "accept-new") != 0)) {
                    fprintf(stderr,
                            "ssh3: -strict-host-key-checking wants ask|yes|no|accept-new\n");
                    s3_cli_net_cleanup();
                    return S3_CLI_EXIT_ERROR;
                }

                char buf[64];

                snprintf(buf, sizeof(buf), "strict-host-key-checking=%s", argv[n + 1]);

                /* the -o machinery applies it: the same precedence,
                 * the CLI beats the config -F spelling */

                if (s3_cli_opt_parse(buf) != S3_OK) {
                    s3_cli_net_cleanup();
                    return S3_CLI_EXIT_ERROR;
                }

                value = argv[n + 1];
            }

            if (value != NULL) {
                drop = 2;
            }

            if (drop > 0) {

                for (m = n; m + drop < argc; m++) {
                    argv[m] = argv[m + drop];
                }

                argc -= drop;
                keep = 0;
            }

            if (keep) {
                n++;
            }
        }
    }

    /* the leading '+' pins the POSIX walk: the parsing stops at the
     * destination operand, the command words ride verbatim (the ssh
     * shape; the GNU permutation ate the dashed command words) */

    while ((opt = getopt(argc, argv, "+46AC::D:e:F:fi:J:l:L:MnNp:qrS:s:tTo:VvxXYU:R:O:h")) != -1) {

        switch (opt) {

        case 'i':

            if (!s3_cli_have_keyfile) {
                s3_cli_have_keyfile = 1;
                snprintf(s3_cli_keyfile, sizeof(s3_cli_keyfile), "%s", optarg);
                s3_cli_auth = S3_CLI_AUTH_PUBKEY;
            }

            break;

        case 'U': {

            /* the value shape decides: the control endpoint head
             * names the control master (the -S shape now, the -U
             * spelling deprecated), anything else is the Basic
             * user:pass (the HTTP spec carries no ssh2 twin) */

#if (S3_WIN32)
            if (optarg[0] == '\\' && optarg[1] == '\\') {
#else
            if (optarg[0] == '/') {
#endif

                s3_cli_note("ssh3: -U with a control path is deprecated, use -S");

                if (strlen(optarg) >= sizeof(s3_cli_cm_path)) {
                    fprintf(stderr, "ssh3: -S control path is too long\n");
                    return S3_CLI_EXIT_ERROR;
                }

                snprintf(s3_cli_cm_path, sizeof(s3_cli_cm_path), "%s", optarg);
                s3_cli_cm_pipe_name_called = 1;

                break;
            }

            {

                /* the Basic user:pass of the -U spelling: the canon
                 * rides --password, the -U key stays the deprecated
                 * alias (the fork's -U is the transfer, the collision
                 * the cli canon decision splits) */

                s3_cli_note("ssh3: -U user:pass is deprecated, use --password");

                if (s3_cli_basic_parse(optarg) != S3_OK) {
                    return S3_CLI_EXIT_ERROR;
                }
            }

            break;
        }

        case 'S':

            /* the control master path (the ssh2 ControlPath shape):
             * the master, the slave and the -O ops all ride it */

            if (strlen(optarg) >= sizeof(s3_cli_cm_path)) {
                fprintf(stderr, "ssh3: -S control path is too long\n");
                return S3_CLI_EXIT_ERROR;
            }

            snprintf(s3_cli_cm_path, sizeof(s3_cli_cm_path), "%s", optarg);
            s3_cli_cm_pipe_name_called = 1;

            break;

        case 'M':
            s3_cli_cm_master = 1;
            s3_cli_have_master = 1;
            break;

        case 'e':

            /* the escape character of the interactive session (the
             * ssh2 shape); the slave command moved to the positional
             * words of the -S run */

            if (s3_cli_escape_parse(optarg) != S3_OK) {
                return S3_CLI_EXIT_ERROR;
            }

            break;

        case 'O':
            s3_cli_cm_op = optarg;
            break;

        case 'A':
            s3_cli_agent_mode = 1;
            s3_cli_have_agent = 1;
            break;

        case 'X':
            s3_cli_note("ssh3: -X is deprecated, use -A");
            s3_cli_agent_mode = 1;
            s3_cli_have_agent = 1;
            break;

        case 'x':
        case 'Y':
            s3_cli_note("ssh3: X11 forwarding is not supported by ssh3, ignoring");
            break;

        case 'J': {

            /* the fork decision: the put|get head stays the legacy
             * transfer (deprecated), everything else is the ssh2
             * proxy jump spec */

            if (strncmp(optarg, "put:", 4) == 0 || strncmp(optarg, "get:", 4) == 0) {
                s3_cli_note("ssh3: -J transfer is deprecated, use --sftp");

                if (s3_cli_sftp_spec_parse(optarg) != S3_OK) {
                    return S3_CLI_EXIT_ERROR;
                }

                break;
            }

            if (s3_cli_jump_parse(optarg) != S3_OK) {
                return S3_CLI_EXIT_ERROR;
            }

            break;
        }

        case 's':

            /* the subsystem name: only the sftp driver is served,
             * the transfer spec rides the first positional word */

            if (strcmp(optarg, "sftp") != 0) {
                fprintf(stderr, "ssh3: only the sftp subsystem is supported\n");
                return S3_CLI_EXIT_ERROR;
            }

            s3_cli_sftp_spec_mode = 1;
            break;

        case 'L':

            if (s3_cli_fwd_parse(optarg) != S3_OK) {
                return S3_CLI_EXIT_ERROR;
            }

            break;

        case 'D':

            /* the dynamic forward (the ssh2 shape): the SOCKS
             * listener, the request names the target per connection */

            if (s3_cli_socks_parse(optarg) != S3_OK) {
                return S3_CLI_EXIT_ERROR;
            }

            break;

        case 'R':

            /* the reverse forward: the spec parses now, the control
             * channel opens after the 200 */

            if (s3_cli_rev_parse_spec(optarg) != S3_OK) {
                return S3_CLI_EXIT_ERROR;
            }

            break;

        case 'r':
            s3_cli_sftp_recursive = 1;
            break;

        case 'o':

            /* the client option: the unknown key or the bad value
             * exits 255 with the supported list */

            if (s3_cli_opt_parse(optarg) != S3_OK) {
                return S3_CLI_EXIT_ERROR;
            }

            break;

        case 'v':
            s3_cli_vcount++;
            s3_cli_level_explicit = 1;
            break;

        case 'l':

            /* the login name (the ssh2 shape); the numeric level of
             * the legacy -l refuses with the long form hint */

            {
                const char *t = optarg;
                unsigned    digits = (*t != '\0');

                for (; *t != '\0'; t++) {

                    if (*t < '0' || *t > '9') {
                        digits = 0;
                        break;
                    }
                }

                if (digits) {
                    fprintf(stderr, "ssh3: -l takes a login name now, use --log-level for "
                                    "the s3 log level\n");
                    return S3_CLI_EXIT_ERROR;
                }
            }

            if (strlen(optarg) >= sizeof(s3_cli_login)) {
                fprintf(stderr, "ssh3: the login name is too long\n");
                return S3_CLI_EXIT_ERROR;
            }

            snprintf(s3_cli_login, sizeof(s3_cli_login), "%s", optarg);
            s3_cli_have_user = 1;
            break;

        case 'p':

            /* the port of the target (the ssh2 shape), the operand
             * port yields */

            {
                unsigned v = (unsigned)atoi(optarg);

                if (v == 0 || v > 65535) {
                    fprintf(stderr, "ssh3: -p wants a port 1..65535\n");
                    return S3_CLI_EXIT_ERROR;
                }

                s3_cli_port = v;
                s3_cli_have_port = 1;
            }

            break;

        case '4':
            s3_cli_family = AF_INET;
            break;

        case '6':
            s3_cli_family = AF_INET6;
            break;

        case 'N':
            s3_cli_no_session = 1;
            break;

        case 'n':
            s3_cli_no_stdin = 1;
            break;

        case 't':
            s3_cli_pty_mode =
                (++s3_cli_pty_tcount >= 2) ? S3_CLI_PTY_FORCE_NOTTY : S3_CLI_PTY_FORCE;
            break;

        case 'T':
            s3_cli_pty_mode = S3_CLI_PTY_NEVER;
            s3_cli_pty_tcount = 0;
            break;

        case 'q':
            s3_cli_quiet = 1;
            break;

        case 'F':

            /* the config file: "none" and /dev/null disable the
             * whole config incl. the default read */

            if (strcmp(optarg, "none") == 0 || strcmp(optarg, "/dev/null") == 0) {
                s3_cli_cfg_off = 1;
                s3_cli_cfg_path[0] = '\0';

                break;
            }

            if (strlen(optarg) >= sizeof(s3_cli_cfg_path)) {
                fprintf(stderr, "ssh3: -F path is too long\n");
                return S3_CLI_EXIT_ERROR;
            }

            snprintf(s3_cli_cfg_path, sizeof(s3_cli_cfg_path), "%s", optarg);
            s3_cli_cfg_explicit = 1;
            break;

        case 'f':

            /* the -f background run (the ssh2 canon): the parent-side
             * gate refuses the interactive configs, the detach rides
             * the auth verdict */

            s3_cli_fork_bg = 1;
            break;

        case 'C':
            /* the compression of the channel body (PLAN.md 9, B8): the
             * both-directions canon - the build's codecs ride by
             * default (the peer mask decides whether it happens),
             * "-Cnone" is the explicit off; the codec name rides the
             * flag attached ("-Czstd", "-C=zstd") and pins the
             * algorithm; the separated form ("-C zstd") is parsed by
             * the pre-scan above */

            s3_cli_compress_flag = 1;

            if (optarg != NULL) {

                const char *name = optarg;

                if (*name == '=') {
                    name++;
                }

                if (strcmp(name, "none") == 0) {

                    /* the explicit off wins over the default */

                    s3_cli_compress_disabled = 1;
                    s3_cli_compress_flag = 0;
                    s3_cli_compress_pin = S3_SSH3_COMPRESS_NONE;

                    break;
                }

                s3_cli_compress_pin =
                    s3_ssh3_compress_by_name((const u_char *)name, s3_strlen(name));

                if (s3_cli_compress_pin == S3_SSH3_COMPRESS_NONE) {
                    fprintf(stderr,
                            "ssh3: unknown compression codec: %s "
                            "(the known ones: zstd, deflate, lz4)\n",
                            name);
                    s3_cli_net_cleanup();
                    return S3_CLI_EXIT_ERROR;
                }

                if ((s3_ssh3_compress_available() & s3_ssh3_compress_bit(s3_cli_compress_pin)) ==
                    0) {
                    fprintf(stderr, "ssh3: the %s codec is not in this build\n", name);
                    s3_cli_net_cleanup();
                    return S3_CLI_EXIT_ERROR;
                }
            }

            break;

        case 'V':
            printf("ssh3 version %s\n", S3_SSH3_VERSION_STRING);
            s3_cli_net_cleanup();
            return 0;

        case 'h':
            s3_cli_usage(argv[0]);
            s3_cli_net_cleanup();
            return 0;

        default:
            s3_cli_usage(argv[0]);
            s3_cli_net_cleanup();
            return S3_CLI_EXIT_ERROR;
        }
    }

    /* the slave and the control ops ride no server connection: the
     * control pipe serves them, the run returns before the dial */

    if (s3_cli_cm_op != NULL) {

        if (!s3_cli_cm_pipe_name_called) {
            fprintf(stderr, "ssh3: -O wants -S "
#if (S3_WIN32)
                            "\\\\pipe-name"
#else
                            "socket-path"
#endif
                            "\n");
            s3_cli_net_cleanup();
            return S3_CLI_EXIT_ERROR;
        }

        s3_cli_notes_flush();
        return s3_cli_cm_control_op();
    }

    /*
     * the slave of the control master (the ssh mux shape): a set
     * control path with no -M and no -O means the positional words
     * are the exec command of one session through the master
     */

    if (s3_cli_cm_path[0] != '\0' && !s3_cli_cm_master) {

        if (optind >= argc) {
            fprintf(stderr, "ssh3: the slave wants a command\n");
            s3_cli_net_cleanup();
            return S3_CLI_EXIT_ERROR;
        }

        s3_cli_cm_exec = s3_cli_join_words(argv, (size_t)optind, (size_t)argc);

        if (s3_cli_cm_exec == NULL) {
            fprintf(stderr, "ssh3: out of memory\n");
            s3_cli_net_cleanup();
            return S3_CLI_EXIT_ERROR;
        }

        s3_cli_notes_flush();

        return s3_cli_cm_slave_run();
    }

    if (optind >= argc) {
        s3_cli_usage(argv[0]);
        s3_cli_net_cleanup();
        return S3_CLI_EXIT_ERROR;
    }

    operand = argv[optind++];

    /* the operand: [user@]host[:port][/path], the defaults are the
     * 443 port and the /ssh3-term path (the Go fork parity); the
     * -p/-o Port= wins over the operand port, the operand user wins
     * over the -l login (the ssh2 conflict shape) */

    at = strchr(operand, '@');

    if (at != NULL) {

        if ((size_t)(at - operand) >= sizeof(s3_cli_user)) {
            fprintf(stderr, "ssh3: the user name is too long\n");
            return S3_CLI_EXIT_ERROR;
        }

        if (s3_cli_have_user) {
            s3_cli_note("ssh3: the operand user overrides the -l login");
        }

        memcpy(s3_cli_user, operand, (size_t)(at - operand));
        s3_cli_user[at - operand] = '\0';
        s3_cli_have_user = 1;

        operand = (char *)at + 1;
    }

    /* the bracketed ipv6 operand ([::1]:port): the port colon is the
     * one outside the brackets, the brackets strip off the host */

    slash = strchr(operand, '/');

    {

        const char *lim = (slash != NULL) ? slash : operand + strlen(operand);
        const char *p = operand;
        unsigned    in_brackets = 0;

        colon = NULL;

        while (p < lim) {

            if (*p == '[') {
                in_brackets = 1;

            } else if (*p == ']') {
                in_brackets = 0;

            } else if (*p == ':' && !in_brackets) {
                colon = p;
                break;
            }

            p++;
        }
    }

    /* the bare ipv6 shape: the colon inside the remainder means the
     * operand rides the unbracketed literal (the port of the dial
     * never carries a colon) - the honest refusal names the
     * bracketed form instead of the misleading "cannot resolve
     * <first label>" */

    if (colon != NULL) {

        const char *lim2 = (slash != NULL) ? slash : operand + strlen(operand);

        if (memchr(colon + 1, ':', (size_t)(lim2 - colon - 1)) != NULL) {
            fprintf(stderr, "ssh3: the bare IPv6 rides the bracketed form: user@[addr]:port\n");
            return S3_CLI_EXIT_ERROR;
        }
    }

    if (slash != NULL) {

        unsigned oport;

        if (strlen(slash) >= sizeof(s3_cli_path)) {
            fprintf(stderr, "ssh3: the path is too long\n");
            return S3_CLI_EXIT_ERROR;
        }

        /*
         * the bare trailing slash (the ssh2 finger habit: user@host/)
         * carries no path - the default /ssh3-term rides instead of
         * shaping the CONNECT :path into "/" the server gate answers
         * 400 to (the srv-dev stand finding)
         */

        if (slash[1] != '\0') {
            snprintf(s3_cli_path, sizeof(s3_cli_path), "%s", slash);
        }

        if (colon != NULL) {

            oport = (unsigned)atoi(colon + 1);

            if (oport == 0 || oport > 65535 || (size_t)(colon - operand) >= sizeof(s3_cli_host)) {
                fprintf(stderr,
                        "ssh3: bad port in %s (the IPv6 literal rides the bracketed form: "
                        "user@[addr]:port)\n",
                        argv[optind - 1]);
                return S3_CLI_EXIT_ERROR;
            }

            s3_cli_port_operand = 1;

            if (!s3_cli_have_port) {
                s3_cli_port = oport;
            }

            s3_cli_operand_host(operand, (size_t)(colon - operand));

        } else {

            if ((size_t)(slash - operand) >= sizeof(s3_cli_host)) {
                fprintf(stderr, "ssh3: the host is too long\n");
                return S3_CLI_EXIT_ERROR;
            }

            s3_cli_operand_host(operand, (size_t)(slash - operand));
        }

    } else if (colon != NULL) {

        unsigned oport = (unsigned)atoi(colon + 1);

        if (oport == 0 || oport > 65535 || (size_t)(colon - operand) >= sizeof(s3_cli_host)) {
            fprintf(stderr,
                    "ssh3: bad port in %s (the IPv6 literal rides the bracketed form: "
                    "user@[addr]:port)\n",
                    argv[optind - 1]);
            return S3_CLI_EXIT_ERROR;
        }

        s3_cli_port_operand = 1;

        if (!s3_cli_have_port) {
            s3_cli_port = oport;
        }

        s3_cli_operand_host(operand, (size_t)(colon - operand));

    } else {

        if (strlen(operand) >= sizeof(s3_cli_host)) {
            fprintf(stderr, "ssh3: the host is too long\n");
            return S3_CLI_EXIT_ERROR;
        }

        s3_cli_operand_host(operand, strlen(operand));
    }

    /* the default rides when no operand path landed (no slash, or the
     * bare trailing slash) */

    if (s3_cli_path[0] == '\0') {
        snprintf(s3_cli_path, sizeof(s3_cli_path), "/ssh3-term");
    }

    if (s3_cli_host[0] == '\0') {
        s3_cli_usage(argv[0]);
        return S3_CLI_EXIT_ERROR;
    }

    /* the transfer spec of -s sftp rides the first positional word
     * after the operand, the rest refuses */

    if (s3_cli_sftp_spec_mode) {

        if (optind >= argc) {
            fprintf(stderr, "ssh3: -s sftp wants a put|get:local:remote specifier\n");
            return S3_CLI_EXIT_ERROR;
        }

        if (s3_cli_sftp_spec_parse(argv[optind++]) != S3_OK) {
            return S3_CLI_EXIT_ERROR;
        }
    }

    /* the console detection rides the -t check, the config question
     * and the session */

    s3_cli_console = _isatty(0) ? 1u : 0u;

    /* the credential kind the command line chose: the snapshot rides
     * the oidc conflict check before the config defaults land (the
     * config IdentityFile yields to the explicit --oidc-*, the flag
     * -i/-U refuses the mix) */

    {
        static unsigned s3_cli_auth_flag_kind;

        s3_cli_auth_flag_kind = s3_cli_auth;

        if (s3_cli_oidc_issuer != NULL || s3_cli_oidc_raw != NULL) {

            if (s3_cli_auth_flag_kind != S3_CLI_AUTH_NONE) {
                fprintf(stderr, "ssh3: --oidc-* excludes -i and -U\n");
                return S3_CLI_EXIT_ERROR;
            }
        }

        if (s3_cli_agent_keyfile[0] != '\0') {

            if (s3_cli_auth_flag_kind != S3_CLI_AUTH_NONE &&
                s3_cli_auth_flag_kind != S3_CLI_AUTH_AGENT) {
                fprintf(stderr, "ssh3: --agent-key excludes -i, --password and --oidc-*\n");
                return S3_CLI_EXIT_ERROR;
            }
        }
    }

    /* the -t force without a local tty is the ssh2 refusal */

    if (s3_cli_pty_mode == S3_CLI_PTY_FORCE && !s3_cli_console) {
        fprintf(stderr, "ssh3: no tty present, the -t force cannot ride\n");
        return S3_CLI_EXIT_ERROR;
    }

    /* the config file: the -F path wins, the default one reads when
     * it exists; the values land only on the options the command
     * line left unset, the forwards append */

    if (!s3_cli_cfg_off) {

        if (s3_cli_cfg_path[0] == '\0') {

#if (S3_WIN32)
            {
                const char *home = getenv("USERPROFILE");

                if (home != NULL) {
                    snprintf(s3_cli_cfg_path, sizeof(s3_cli_cfg_path), "%s\\.ssh\\config", home);
                }
            }
#else
            {
                const char *home = getenv("HOME");

                if (home != NULL) {
                    snprintf(s3_cli_cfg_path, sizeof(s3_cli_cfg_path), "%s/.ssh/config", home);
                }
            }
#endif
        }

        if (s3_cli_cfg_path[0] != '\0' && s3_cli_cfg_load(s3_cli_host) != S3_OK) {
            return S3_CLI_EXIT_ERROR;
        }
    }

    /* the port settles after the config: the -p and the operand port
     * both beat it, the 443 default stays the last resort */

    if (s3_cli_port == 0) {
        s3_cli_port = 443;
    }

    /* the -l login lands when neither the operand nor the -U Basic
     * head named a user (the -o User= and the config User write the
     * user buffer directly) */

    if (s3_cli_have_user && s3_cli_user[0] == '\0') {
        snprintf(s3_cli_user, sizeof(s3_cli_user), "%s", s3_cli_login);
    }

    /* the level of the run: the explicit -v/--log-level wins over
     * the -q, the quiet alone rides the errors */

    if (!s3_cli_level_explicit && s3_cli_quiet) {
        s3_cli_log.log_level = S3_LOG_ERR;

    } else if (s3_cli_level_explicit && !s3_cli_vcount) {

        /* the explicit --log-level keeps its value, an explicit -v
         * count overrides it below */
    }

    if (s3_cli_vcount >= 3) {
        s3_cli_log.log_level = S3_LOG_DEBUG_ALL;

    } else if (s3_cli_vcount == 2) {
        s3_cli_log.log_level = S3_LOG_DEBUG;

    } else if (s3_cli_vcount == 1) {
        s3_cli_log.log_level = S3_LOG_INFO;
    }

    s3_cli_notes_flush();

    /* the mode interlocks of the stage B shapes */

    if (s3_cli_cm_master &&
        (s3_cli_sftp_mode || s3_cli_fwd_count || s3_cli_rspec_count || s3_cli_jump_on)) {
        fprintf(stderr, "ssh3: -M rides no -J, -L, -R, --sftp or a command\n");
        return S3_CLI_EXIT_ERROR;
    }

    if (s3_cli_cm_op != NULL && (s3_cli_cm_master || s3_cli_sftp_mode || s3_cli_fwd_count ||
                                 s3_cli_rspec_count || s3_cli_jump_on)) {
        fprintf(stderr, "ssh3: -O rides no -M, -J, -L or -R\n");
        return S3_CLI_EXIT_ERROR;
    }

    /* the -N holds the forwards only: a command and the sftp driver
     * both refuse (the ssh2 shape) */

    if (s3_cli_no_session) {

        if (optind < argc) {
            fprintf(stderr, "ssh3: Cannot execute command with -N\n");
            return S3_CLI_EXIT_ERROR;
        }

        if (s3_cli_sftp_mode || s3_cli_cm_master) {
            fprintf(stderr, "ssh3: -N rides no --sftp and no -M\n");
            return S3_CLI_EXIT_ERROR;
        }
    }

    /*
     * the sftp transfer and the master carry no exec words; the
     * forwards ride the command (the ssh2 shape: -L/-R with a command
     * runs it over the session while the forwards stay up, the B16
     * CLI note)
     */

    if ((s3_cli_sftp_mode || s3_cli_cm_master) && optind < argc) {
        fprintf(stderr, "ssh3: the sftp transfer and the master take no command\n");
        return S3_CLI_EXIT_ERROR;
    }

    if (s3_cli_sftp_mode && (s3_cli_fwd_count || s3_cli_rspec_count)) {
        fprintf(stderr, "ssh3: the sftp transfer and the forwards do not ride one session\n");
        return S3_CLI_EXIT_ERROR;
    }

    /* the trailing words join into the exec command (the ssh shape) */

    if (optind < argc) {

        s3_cli_cmd = s3_cli_join_words(argv, (size_t)optind, (size_t)argc);

        if (s3_cli_cmd == NULL) {
            fprintf(stderr, "ssh3: out of memory\n");
            return S3_CLI_EXIT_ERROR;
        }
    }

    /* the auth consistency: the pubkey wants the bare username, the
     * Basic one carried its own; the JWT username validates like the
     * harness (the claim set embeds it verbatim); the oidc mode
     * excludes the other credentials and wants both its flags (the
     * raw --oidc-token rides without the issuer/audience pair) */

    /* the oidc mode overrides the config defaults (the config
     * IdentityFile is a default, the explicit --oidc-* wins); the
     * flag-vs-flag conflict (-i/-U together with --oidc-*) died
     * before the config read */

    if (s3_cli_oidc_issuer != NULL || s3_cli_oidc_raw != NULL) {

        if (s3_cli_oidc_issuer != NULL && s3_cli_oidc_aud == NULL) {
            fprintf(stderr,
                    "ssh3: --oidc-issuer wants --oidc-audience (the client id of the token)\n");
            return S3_CLI_EXIT_ERROR;
        }

        s3_cli_auth = S3_CLI_AUTH_OIDC;
    }

    /* the agent mode overrides the config defaults the same way (the
     * config IdentityFile is a default, the explicit --agent-key
     * wins); the socket snapshot rides here, the JWT build reads it */

    if (s3_cli_agent_keyfile[0] != '\0') {

#if (S3_WIN32)

        /*
         * the pipe resolution of the bridge (the OpenSSH for Windows
         * agent): the SSH_AUTH_SOCK when it names a pipe, the default
         * agent pipe otherwise - the module falls back to the same
         * default when the snapshot carries nothing
         */

        const char *sock = getenv("SSH_AUTH_SOCK");

        if (sock != NULL && strncmp(sock, "\\\\", 2) == 0) {
            snprintf(s3_cli_agent_sock, sizeof(s3_cli_agent_sock), "%s", sock);
        } else {
            s3_cli_agent_sock[0] = '\0'; /* the module default pipe rides */
        }

        s3_cli_auth = S3_CLI_AUTH_AGENT;

#else

        const char *sock = getenv("SSH_AUTH_SOCK");

        if (sock == NULL || sock[0] == '\0') {
            fprintf(stderr, "ssh3: --agent-key wants SSH_AUTH_SOCK (no agent is running)\n");
            return S3_CLI_EXIT_ERROR;
        }

        snprintf(s3_cli_agent_sock, sizeof(s3_cli_agent_sock), "%s", sock);
        s3_cli_auth = S3_CLI_AUTH_AGENT;

#endif
    }

    if (s3_cli_auth == S3_CLI_AUTH_OIDC) {

        if (s3_cli_oidc_issuer == NULL && s3_cli_oidc_raw == NULL) {
            fprintf(stderr, "ssh3: --oidc-audience without --oidc-issuer\n");
            return S3_CLI_EXIT_ERROR;
        }

        /* the jump chain rides the per-hop flows: every hop
         * conversation carries its own exporter and its own nonce,
         * the dial runs the acquire once per hop (the url prints
         * per hop, the browser opens per hop) */
    }

    if (s3_cli_auth == S3_CLI_AUTH_PUBKEY) {

        if (strchr(s3_cli_user, ':') != NULL) {
            fprintf(stderr, "ssh3: -i wants the bare user@ username\n");
            return S3_CLI_EXIT_ERROR;
        }

        for (i = 0; s3_cli_user[i] != '\0'; i++) {

            u_char ch = (u_char)s3_cli_user[i];

            if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                  (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '@' || ch == '-')) {
                fprintf(stderr, "ssh3: bad username byte %c for the JWT claim\n", ch);
                return S3_CLI_EXIT_ERROR;
            }
        }
    }

    if (s3_cli_user[0] != '\0') {
        snprintf(s3_cli_target, sizeof(s3_cli_target), "%s?user=%s", s3_cli_path, s3_cli_user);

    } else {
        snprintf(s3_cli_target, sizeof(s3_cli_target), "%s", s3_cli_path);
    }

    /* the hop defaults: the port asks the 443 default, a spec
     * without a user@ borrows the main login (the ssh2 shape), the
     * CONNECT target rides the default path with the hop login */

    if (s3_cli_jump_on) {

        for (i = 0; i < s3_cli_jump_n && i < S3_CLI_JUMP_MAX_HOPS; i++) {
            s3_cli_jump_hop_defaults(&s3_cli_jump_hops[i]);
        }
    }

    (void)s3_cli_tofu_prepare();

    if (s3_cli_fork_bg_validate() != S3_OK) {
        s3_cli_net_cleanup();
        return S3_CLI_EXIT_ERROR;
    }

    /* the resolution first: the unforced literal dials its own
     * family (the inet_pton fast-path, the scope-id forms fall back
     * to the resolver), the name rides getaddrinfo - the unforced
     * run passes AF_UNSPEC and takes the first answer (the ssh
     * order), the -4/-6 pick filters at the hints; the chain targets
     * carry the resolved family-tagged form on the wire */

    s3_cli_session_token_init();

#if (S3_WIN32)
    /* the wave 16: the console comes up before the first dial - the
     * hold of the dial failures needs the ring and the reader alive
     * (the gate keeps the shape: the plain interactive console); the
     * full init rides after the event context on every platform
     * (the wave 23) */

    if (s3_cli_inactive_gate_predial()) {
        (void)s3_cli_console_init();
    }
#endif

    memset(&sa4, 0, sizeof(sa4));
    memset(&sa6, 0, sizeof(sa6));

    if (s3_cli_family == AF_UNSPEC && inet_pton(AF_INET, s3_cli_host, &sa4.sin_addr) == 1) {
        sa4.sin_family = AF_INET;
        sa4.sin_port = htons((u_short)s3_cli_port);
        memcpy(&s3_cli_sa, &sa4, sizeof(sa4));
        s3_cli_sa_len = sizeof(sa4);

    } else if (s3_cli_family == AF_UNSPEC &&
               inet_pton(AF_INET6, s3_cli_host, &sa6.sin6_addr) == 1) {
        sa6.sin6_family = AF_INET6;
        sa6.sin6_port = htons((u_short)s3_cli_port);
        memcpy(&s3_cli_sa, &sa6, sizeof(sa6));
        s3_cli_sa_len = sizeof(sa6);

    } else {

        memset(&hints, 0, sizeof(hints));
        hints.ai_family = s3_cli_family;
        hints.ai_socktype = SOCK_DGRAM;

        if (getaddrinfo(s3_cli_host, NULL, &hints, &res) != 0 || res == NULL) {
            fprintf(stderr, "ssh3: cannot resolve %s\n", s3_cli_host);

            if (strchr(s3_cli_host, ':') != NULL) {
                fprintf(stderr,
                        "ssh3: the IPv6 literal rides the bracketed form: user@[addr]:port\n");
            }

            s3_cli_net_cleanup();
            return S3_CLI_EXIT_ERROR;
        }

        s3_cli_sa_len = res->ai_addrlen;
        memcpy(&s3_cli_sa, res->ai_addr, s3_cli_sa_len);

        if (s3_cli_sa.ss_family == AF_INET6) {
            ((struct sockaddr_in6 *)&s3_cli_sa)->sin6_port = htons((u_short)s3_cli_port);

        } else {
            ((struct sockaddr_in *)&s3_cli_sa)->sin_port = htons((u_short)s3_cli_port);
        }

        freeaddrinfo(res);
    }

    if (s3_event_ctx_init(&s3_cli_ctx, &s3_cli_log) != S3_OK) {
        fprintf(stderr, "ssh3: the event context failed\n");
        s3_cli_net_cleanup();
        return S3_CLI_EXIT_ERROR;
    }

    /*
     * the reconnect loop (the PuTTY Restart Session canon): the
     * interactive console window holds the (inactive) mark on the
     * connection loss and re-dials the resolved peer on the Ctrl+R;
     * the resolution and the option parsing live outside - the peer
     * stays the PuTTY-fixed one, the non-interactive shapes keep the
     * single-run contract (the reconnect_pending never arms)
     */

    for (;;) {

        /*
         * the silent re-dial wait of the wave 24 schedule: the dispatch
         * armed the moment, the loop holds until it in the sleep slices
         * (the signal stop cuts the wait short).  The net is torn down
         * by now and the event context is gone with it, so the wait
         * pumps nothing: the epoll of a dead context answers EBADF on
         * every pass, the win select has no descriptor left and reports
         * each idle slice as an alert
         */

        if (s3_cli_redial_at != 0) {

            while (!s3_cli_stop && s3_current_msec < s3_cli_redial_at) {
                s3_cli_msleep(S3_CLI_DIAL_WAIT_SLICE);
                s3_time_update();
            }

            s3_cli_redial_at = 0;
        }

        /* the resolution first: the unforced literal dials its own
         * family (the inet_pton fast-path, the scope-id forms fall back
         * to the resolver), the name rides getaddrinfo - the unforced
         * run passes AF_UNSPEC and takes the first answer (the ssh
         * order), the -4/-6 pick filters at the hints; the chain targets
         * carry the resolved family-tagged form on the wire */

        memset(&sa4, 0, sizeof(sa4));
        memset(&sa6, 0, sizeof(sa6));

        if (s3_cli_family == AF_UNSPEC && inet_pton(AF_INET, s3_cli_host, &sa4.sin_addr) == 1) {
            sa4.sin_family = AF_INET;
            sa4.sin_port = htons((u_short)s3_cli_port);
            memcpy(&s3_cli_sa, &sa4, sizeof(sa4));
            s3_cli_sa_len = sizeof(sa4);

        } else if (s3_cli_family == AF_UNSPEC &&
                   inet_pton(AF_INET6, s3_cli_host, &sa6.sin6_addr) == 1) {
            sa6.sin6_family = AF_INET6;
            sa6.sin6_port = htons((u_short)s3_cli_port);
            memcpy(&s3_cli_sa, &sa6, sizeof(sa6));
            s3_cli_sa_len = sizeof(sa6);

        } else {

            memset(&hints, 0, sizeof(hints));
            hints.ai_family = s3_cli_family;
            hints.ai_socktype = SOCK_DGRAM;

            if (getaddrinfo(s3_cli_host, NULL, &hints, &res) != 0 || res == NULL) {
                fprintf(stderr, "ssh3: cannot resolve %s\n", s3_cli_host);
                s3_cli_net_cleanup();
                return S3_CLI_EXIT_ERROR;
            }

            s3_cli_sa_len = res->ai_addrlen;
            memcpy(&s3_cli_sa, res->ai_addr, s3_cli_sa_len);

            if (s3_cli_sa.ss_family == AF_INET6) {
                ((struct sockaddr_in6 *)&s3_cli_sa)->sin6_port = htons((u_short)s3_cli_port);

            } else {
                ((struct sockaddr_in *)&s3_cli_sa)->sin_port = htons((u_short)s3_cli_port);
            }

            freeaddrinfo(res);
        }

        if (s3_event_ctx_init(&s3_cli_ctx, &s3_cli_log) != S3_OK) {
            fprintf(stderr, "ssh3: the event context failed\n");
            s3_cli_net_cleanup();
            return S3_CLI_EXIT_ERROR;
        }

        /*
         * the jump phase: the tunnel to the inner server comes up first
         * (the jump dial runs its own loop on the same event context),
         * the inner conn then rides the bridge socket a
         */

        if (s3_cli_jump_on) {

            struct addrinfo jhints, *jres = NULL;
            unsigned        k;

            /* the hop resolution: the -4/-6 pick forces every hop like
             * the destination, the unforced run lets each hop take its
             * own family from the first answer (the ssh order) */

            memset(&jhints, 0, sizeof(jhints));
            jhints.ai_family = s3_cli_family;
            jhints.ai_socktype = SOCK_DGRAM;

            for (k = 0; k < s3_cli_jump_n; k++) {

                s3_cli_jump_hop_t *hop = &s3_cli_jump_hops[k];

                if (getaddrinfo(hop->host, NULL, &jhints, &jres) != 0 || jres == NULL) {
                    fprintf(stderr, "ssh3: cannot resolve the jump host %s\n", hop->host);
                    s3_cli_net_cleanup();
                    return S3_CLI_EXIT_ERROR;
                }

                memcpy(&hop->sa, jres->ai_addr, jres->ai_addrlen);
                hop->sa_len = jres->ai_addrlen;

                if (hop->sa.ss_family == AF_INET6) {
                    ((struct sockaddr_in6 *)&hop->sa)->sin6_port = htons((u_short)hop->port);

                } else {
                    ((struct sockaddr_in *)&hop->sa)->sin_port = htons((u_short)hop->port);
                }

                freeaddrinfo(jres);
                jres = NULL;
            }

            /* the channel targets: hop k tunnels hop k+1, the last one
             * tunnels the destination (s3_cli_sa, resolved above) */

            for (k = 0; k < s3_cli_jump_n; k++) {

                s3_cli_jump_hop_t *hop = &s3_cli_jump_hops[k];

                if (k + 1 < s3_cli_jump_n) {
                    memcpy(&hop->tgt, &s3_cli_jump_hops[k + 1].sa, s3_cli_jump_hops[k + 1].sa_len);
                    hop->tgt_len = s3_cli_jump_hops[k + 1].sa_len;

                } else {
                    memcpy(&hop->tgt, &s3_cli_sa, s3_cli_sa_len);
                    hop->tgt_len = s3_cli_sa_len;
                }
            }

            /* the packet budgets of the chain (the reference shape):
             * every level eats the datagram overhead of the level above
             * it, the innermost stays at the QUIC floor, the chain that
             * does not fit the standard path refuses cleanly */

            if (S3_CLI_JUMP_INNER_MTU + s3_cli_jump_n * S3_CLI_JUMP_LEVEL_OVERHEAD >
                S3_CLI_JUMP_OUTER_MTU) {
                fprintf(stderr, "ssh3: the jump chain is too long for the QUIC datagram budget\n");
                s3_cli_net_cleanup();
                return S3_CLI_EXIT_ERROR;
            }

            for (k = 0; k < s3_cli_jump_n; k++) {

                s3_cli_jump_hop_t *hop = &s3_cli_jump_hops[k];

                /* hop k pins at the floor plus the levels it carries
                 * (the outermost rides the discovery instead) */

                if (k > 0) {
                    hop->mtu_pin =
                        S3_CLI_JUMP_INNER_MTU + (s3_cli_jump_n - k) * S3_CLI_JUMP_LEVEL_OVERHEAD;
                }

                /* the channel of hop k carries the packets of the level
                 * k+1, the peer acceptance must cover them with the
                 * framing margin; the bridge and the datagram handler
                 * drop above the same cap (the fixed 1200 floor would
                 * cut the deeper levels' packets) */

                hop->bridge_cap =
                    S3_CLI_JUMP_INNER_MTU + (s3_cli_jump_n - 1 - k) * S3_CLI_JUMP_LEVEL_OVERHEAD;

                hop->dgram_need = hop->bridge_cap + S3_CLI_JUMP_LEVEL_OVERHEAD;
            }

            /* the dial chain: the first hop rides its own socket, every
             * deeper hop dials through the previous hop's bridge; each
             * dial runs its own 10s bound (the wrong hop host refuses
             * cleanly well inside the session shape) */

            for (k = 0; k < s3_cli_jump_n; k++) {

                s3_cli_jump_hop_t *hop = &s3_cli_jump_hops[k];
                s3_fd_t            fd;
                s3_msec_t          jstart = s3_current_msec;

                if (k == 0) {

                    fd = (s3_fd_t)socket(hop->sa.ss_family, SOCK_DGRAM, 0);

                    if (fd == (s3_fd_t)INVALID_SOCKET) {
                        fprintf(stderr, "ssh3: the jump socket failed\n");
                        s3_cli_net_cleanup();
                        return S3_CLI_EXIT_ERROR;
                    }

                    /* the carrier socket of the quic datagrams: the
                     * platform defaults drop the big datagrams (the
                     * windows rcvbuf rides 64 K) */

                    s3_udp_buffers(fd);

                    if (s3_nonblocking(fd) != S3_OK) {
                        fprintf(stderr, "ssh3: the jump nonblocking mode failed\n");
                        s3_cli_net_cleanup();
                        return S3_CLI_EXIT_ERROR;
                    }

                    if (s3_cli_jump_dial(&s3_cli_ctx, hop, fd, (struct sockaddr *)&hop->sa,
                                         hop->sa_len, jstart, S3_CLI_JUMP_TIMEOUT) != S3_OK) {
                        s3_cli_net_cleanup();
                        return S3_CLI_EXIT_ERROR;
                    }

                } else {

                    /* the bridge of the previous hop tunnels this one:
                     * its a side becomes the hop's quic fd, the b
                     * address the peer */

                    if (s3_cli_jump_bridge_create(&s3_cli_ctx, &s3_cli_jump_hops[k - 1]) != S3_OK) {
                        fprintf(stderr, "ssh3: the jump bridge create failed\n");
                        s3_cli_net_cleanup();
                        return S3_CLI_EXIT_ERROR;
                    }

                    fd = (s3_fd_t)s3_cli_jump_hops[k - 1].bridge->a;
                    s3_cli_jump_hops[k - 1].bridge->a = INVALID_SOCKET;

                    if (s3_cli_jump_dial(&s3_cli_ctx, hop, fd,
                                         (struct sockaddr *)&s3_cli_jump_hops[k - 1].bridge->sa,
                                         sizeof(struct sockaddr_in), jstart,
                                         S3_CLI_JUMP_TIMEOUT) != S3_OK) {
                        s3_cli_net_cleanup();
                        return S3_CLI_EXIT_ERROR;
                    }

                    /* the previous hop's bridge tunnels this conn: the
                     * inner reference rides the bridge (the demotion
                     * target of spec 16.4); a fresh conn resets the
                     * one-shot */

                    s3_cli_jump_hops[k - 1].inner = hop->cli;
                    s3_cli_jump_hops[k - 1].mtu_capped = 0;
                }
            }

            /* the destination bridge: the a side becomes the inner quic
             * fd below, the b address the peer; the h3 globals the
             * tunnel runs touched reset for the inner phase (the
             * CONNECT and the :status replay clean) */

            if (s3_cli_jump_bridge_create(&s3_cli_ctx, &s3_cli_jump_hops[s3_cli_jump_n - 1]) !=
                S3_OK) {
                fprintf(stderr, "ssh3: the jump bridge create failed\n");
                s3_cli_net_cleanup();
                return S3_CLI_EXIT_ERROR;
            }

            s3_cli_bridge_a = s3_cli_jump_hops[s3_cli_jump_n - 1].bridge->a;
            s3_cli_jump_hops[s3_cli_jump_n - 1].bridge->a = INVALID_SOCKET;
            s3_cli_bridge_sa = s3_cli_jump_hops[s3_cli_jump_n - 1].bridge->sa;

            s3_cli_hs_done = 0;
            s3_cli_req_sent = 0;
            s3_cli_status_seen = 0;
            s3_cli_status = 0;
            s3_cli_resp_len = 0;
            s3_memzero(&s3_cli_h3parse, sizeof(s3_cli_h3parse));
        }

        if (s3_cli_jump_on) {

            /* the inner quic rides the bridge socket a, its peer is the
             * tunnel side b: the packets loop through the kernel and the
             * bridge wraps them into the jump channel datagrams */

            fd = (s3_fd_t)s3_cli_bridge_a;
            s3_cli_bridge_a = INVALID_SOCKET;

        } else {

            /* the socket rides the resolved family: the unforced dial
             * picks it from the answer, AF_UNSPEC is not a socket
             * family */

            fd = (s3_fd_t)socket(s3_cli_sa.ss_family, SOCK_DGRAM, 0);

            if (fd == (s3_fd_t)INVALID_SOCKET) {
                fprintf(stderr, "ssh3: socket() failed\n");
                s3_cli_net_cleanup();
                return S3_CLI_EXIT_ERROR;
            }

#if defined(MSG_ERRQUEUE) && defined(__linux__)

            /*
             * the errqueue of the dial (the wave 23): the PTB of the
             * foreign kernel joins and the unreachable reports arrive
             * here - the option rides the code alone, no system
             * setting
             */

            (void)s3_enable_recverr(fd, (struct sockaddr *)&s3_cli_sa);
#endif

            /* the socket buffers of the QUIC dial: the peer rides the
             * 65K datagrams (the max_udp_payload_size of the
             * handshake) and the burst of a session replay arrives in
             * a couple of them - the default ~200 KiB rcvbuf of the
             * loopback burst shape dropped whole datagrams and the
             * stream frames with them (the wave 16 replay leg: the
             * client saw the channel header and the silence) */

            {
                int buf_sz = 1024 * 1024;

                (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, (const char *)&buf_sz, sizeof(buf_sz));
                (void)setsockopt(fd, SOL_SOCKET, SO_SNDBUF, (const char *)&buf_sz, sizeof(buf_sz));
            }

            if (s3_nonblocking(fd) != S3_OK) {
                fprintf(stderr, "ssh3: the nonblocking mode failed\n");
                closesocket((SOCKET)fd);
                s3_cli_net_cleanup();
                return S3_CLI_EXIT_ERROR;
            }
        }

        cli = s3_get_connection(&s3_cli_ctx, fd);

        if (cli == NULL) {
            fprintf(stderr, "ssh3: the connection alloc failed\n");
            closesocket((SOCKET)fd);
            s3_cli_net_cleanup();
            return S3_CLI_EXIT_ERROR;
        }

        s3_cli_conn = cli;

        if (s3_cli_jump_on) {

            /* the destination bridge tunnels the main conn (the inner
             * phase): the last hop's bridge carries it, the one-shot
             * demotion of spec 16.4 rides the same reference */

            s3_cli_jump_hops[s3_cli_jump_n - 1].inner = cli;
            s3_cli_jump_hops[s3_cli_jump_n - 1].mtu_capped = 0;
        }

        cli->pool = s3_create_pool((size_t)S3_DEFAULT_POOL_SIZE, &s3_cli_log);

        if (cli->pool == NULL) {
            s3_cli_teardown();
            return S3_CLI_EXIT_ERROR;
        }

        cli->sockaddr = s3_palloc(cli->pool, sizeof(s3_cli_sa));

        if (cli->sockaddr == NULL) {
            s3_cli_teardown();
            return S3_CLI_EXIT_ERROR;
        }

        if (s3_cli_jump_on) {
            memcpy(cli->sockaddr, &s3_cli_bridge_sa, sizeof(s3_cli_bridge_sa));
            cli->socklen = sizeof(s3_cli_bridge_sa);

        } else {
            memcpy(cli->sockaddr, &s3_cli_sa, s3_cli_sa_len);
            cli->socklen = s3_cli_sa_len;
        }

        alpn_wire[0] = (u_char)2;
        alpn_wire[1] = 'h';
        alpn_wire[2] = '3';

        alpn.data = alpn_wire;
        alpn.len = 3;

        memset(&s3_cli_conf, 0, sizeof(s3_cli_conf));

        s3_cli_conf.ssl = s3_ssl_client_create(&s3_cli_log, &alpn);

        if (s3_cli_conf.ssl == NULL) {
            fprintf(stderr, "ssh3: the ssl init failed\n");
            s3_cli_teardown();
            return S3_CLI_EXIT_ERROR;
        }

        /* the client certificate of the phase 3: the pair loads into
         * the ctx, the CertificateRequest of the server carries it;
         * the mismatch refuses at the dial (the canon of the ssl) */

        if (s3_cli_certfile[0] != '\0' || s3_cli_certkey[0] != '\0') {

            if (s3_cli_certfile[0] == '\0' || s3_cli_certkey[0] == '\0') {
                fprintf(stderr, "ssh3: --cert and --key ride together\n");
                s3_cli_teardown();
                return S3_CLI_EXIT_ERROR;
            }

            if (SSL_CTX_use_certificate_chain_file(s3_cli_conf.ssl->ctx, s3_cli_certfile) != 1 ||
                SSL_CTX_use_PrivateKey_file(s3_cli_conf.ssl->ctx, s3_cli_certkey,
                                            SSL_FILETYPE_PEM) != 1 ||
                SSL_CTX_check_private_key(s3_cli_conf.ssl->ctx) != 1) {
                fprintf(stderr, "ssh3: the client certificate load failed\n");
                s3_ssl_error(&s3_cli_log, 0, "the client certificate load");
                s3_cli_teardown();
                return S3_CLI_EXIT_ERROR;
            }
        }

        /* the trust store of the dial (PLAN.md 14, phase 1a): the
         * policy picks the anchor set - the own set (the embedded
         * roots + the user bundles) or the system union */

        if (s3_trust_store_build(s3_cli_conf.ssl->ctx, s3_cli_trust_policy, &s3_cli_log) != S3_OK) {
            fprintf(stderr, "ssh3: the trust store build failed\n");
            s3_cli_teardown();
            return S3_CLI_EXIT_ERROR;
        }

        /* the pinned anchors ride the store before the dial (canon 2.2:
         * the anchor of the chain is the pins union the system CAs) */

        s3_cli_load_pins(s3_cli_conf.ssl, s3_cli_hostkey);

        /*
         * the ticket persistence of the 0-RTT stage 2: the cache line of
         * this host loads at the dial, the new-session callback rewrites
         * the file on every fresh ticket
         */

        {
            char tpath[1024];
            char tkey[300];

            if (s3_cli_tickets_path(tpath, sizeof(tpath)) == S3_OK) {

                snprintf(tkey, sizeof(tkey), "%s:%u", s3_cli_host, s3_cli_port);

                snprintf(s3_cli_conf.ssl->ticket_path, sizeof(s3_cli_conf.ssl->ticket_path), "%s",
                         tpath);
                snprintf(s3_cli_conf.ssl->ticket_key, sizeof(s3_cli_conf.ssl->ticket_key), "%s",
                         tkey);

                rc = s3_ssl_ticket_load(s3_cli_conf.ssl, &treason);

                /* the cache diag of the cold dial: the -v marker of
                 * the reason (the missing file, the foreign host, the
                 * expiry, the damage) - the plain run stays silent */

                if (s3_cli_vcount >= 1 || s3_cli_level_explicit) {
                    fprintf(stderr, rc == S3_OK ? "SSH3-TICKET-LOADED\n" : "SSH3-TICKET-COLD %s\n",
                            rc == S3_OK ? "" : treason);
                }

                s3_cli_tickets_at_dial = s3_cli_conf.ssl->tickets_n;

                /* the warm cache arms the 0-RTT flight: the CONNECT
                 * leaves inside the early-data branch of the stream init
                 * (the jump chain dials its own confs and stays 1-RTT);
                 * the flight rides only the peers carrying the ssh3-c
                 * retry contract (the flag of the cache line) */

                if (!s3_cli_jump_on && s3_cli_conf.ssl->stored_session != NULL &&
                    s3_cli_conf.ssl->server_c) {
                    s3_cli_conf.init = s3_cli_early_init;
                }
            }
        }

        s3_cli_conf.ctx = &s3_cli_ctx;
        s3_cli_conf.handshake_timeout = S3_CLI_HS_CONF_TIMEOUT;
        /* the 24 h idle of the ssh2 canon (the wave 1d, the fork mirror
         * of both sides): a silent session lives, the negotiated minimum
         * keeps the peer's window in charge; the keepalive tick rides
         * half the negotiated window (the quiet tail -f shape) */
        s3_cli_conf.idle_timeout = (24 * 60 * 60 * 1000);
        s3_cli_conf.keepalive = 1;
        s3_cli_conf.stream_buffer_size = 1 << 20;
        s3_cli_conf.max_concurrent_streams_bidi = 16;
        s3_cli_conf.max_concurrent_streams_uni = 16;
        s3_cli_conf.active_connection_id_limit = 8;
        s3_cli_conf.max_datagram_frame_size = 1352;
        s3_cli_conf.datagram_handler = s3_cli_datagram;
        s3_cli_conf.stream_handler = s3_cli_client_stream;

        for (i = 0; i < S3_QUIC_AV_KEY_LEN; i++) {
            s3_cli_conf.av_token_key[i] = (u_char)(0xa0 + i);
            s3_cli_conf.sr_token_key[i] = (u_char)(0xb0 + i);
        }

        if (s3_event_actions.add_event(cli->read, S3_READ_EVENT, 0) != S3_OK) {
            s3_cli_teardown();
            return S3_CLI_EXIT_ERROR;
        }

        if (s3_quic_connect(cli, &s3_cli_conf) != S3_OK) {
            fprintf(stderr, "ssh3: the connect failed\n");

            /* the wave 24: the fast re-dial inside the window (the
             * schedule arms the wait, the loop top holds the run), the
             * window end hands the run to the hold */

            if (!s3_cli_no_stdin && s3_cli_dial_step(s3_current_msec) != 0) {
                s3_cli_redial_at = s3_current_msec + s3_cli_dial_step(s3_current_msec);
                s3_cli_teardown_net();
                s3_cli_reconnect_reset();
                continue;
            }

#if (S3_WIN32)
            /* the wave 16: the hold of the dial failure - the window
             * stays, the retry rides Ctrl+R, the exit rides Ctrl+C */

            if (s3_cli_inactive_gate_predial() && s3_cli_ring_ready) {
                unsigned krc = s3_cli_inactive_wait_text(
                    "ssh3 - the connection could not be established", " (not connected)");

                if (krc == S3_CLI_INACT_RECONNECT) {
                    s3_cli_reconnect_pending = 1;
                    s3_cli_teardown_net();
                    s3_cli_reconnect_reset();
                    continue;
                }
            }
#endif

            s3_cli_teardown();
            return S3_CLI_EXIT_ERROR;
        }

        /* the setup deadline rides 0 (not armed) unless the
         * S3_CLI_SETUP_TIMEOUT above carries a real window */

        /* the -o ConnectTimeout overrides the 30 s total window (the
         * seconds of the ssh(1) canon; 0 = the deadline not armed - the
         * ssh(1) unset canon). The per-attempt step rides the wave 24
         * schedule: the first five seconds arm a second, the tail arms
         * five, the window end hands the run to the hold */

        {
            s3_msec_t setup = (s3_cli_connect_timeout >= 0) ? (s3_msec_t)s3_cli_connect_timeout
                                                            : S3_CLI_SETUP_TIMEOUT;
            s3_msec_t step = s3_cli_dial_step(s3_current_msec);

            if (setup != 0 && setup < step) {
                step = setup;
            }

            s3_cli_deadline = (setup != 0) ? s3_current_msec + step : 0;
        }
        s3_cli_rc = 0;
        s3_cli_phase = S3_CLI_PH_DIAL;

        for (;;) {

            s3_event_process_posted(&s3_cli_ctx, &s3_cli_ctx.posted_events);

            s3_process_events_and_timers(&s3_cli_ctx);

            /* the signal stop of the dial and of the CONNECT wait (the
             * B13 tail): a client stuck on an unreachable peer answers
             * SIGTERM instead of holding the loop to its deadline - the
             * session phases keep their own graceful shapes */

            if (s3_cli_stop && s3_cli_phase != S3_CLI_PH_SESSION) {
                fprintf(stderr, "ssh3: terminated\n");
                s3_cli_rc = S3_CLI_EXIT_ERROR;
                break;
            }

#if (S3_WIN32)
            /* the interactive hold fires on the channel death, not on the
             * quic grave-wagon: the finalize of a dead conn rides the PTO
             * probes for minutes, the window must hold at once */

            /* the automatic mode (-n): the silent reconnect, no
             * banners - the retries cover the server parking window
             * (the wave 17), the budget check rides the dispatch */

            if (s3_cli_chan_dead && s3_cli_no_stdin) {
                s3_cli_reconnect_pending = 1;
                break;
            }

            if (s3_cli_chan_dead && s3_cli_inactive_gate()) {
                s3_cli_rc = S3_CLI_EXIT_ERROR;
                (void)s3_cli_inactive_wait(); /* the reconnect_pending rides */
                break;
            }
#else
            /* the diag shape of the linux repro: the same hold without the
             * win guard, the banner proves the chain end to end */

            if (s3_cli_chan_dead && s3_cli_console && s3_cli_tty && s3_cli_cmd == NULL) {
                s3_cli_rc = S3_CLI_EXIT_ERROR;
                fprintf(stderr, "%s\n", s3_cli_loss_line());
                (void)s3_quic_close_connection(s3_cli_conn, S3_OK);
                break;
            }
#endif

            /* the jump chain: a dead hop conversation strands the
             * destination conn, the run ends; the parked frames retry */

            if (s3_cli_jump_on) {

                if (s3_cli_jump_chain_gone()) {
                    fprintf(stderr, "ssh3: the jump connection is gone\n");
                    s3_cli_rc = S3_CLI_EXIT_ERROR;
                    break;
                }

                for (i = 0; i < s3_cli_jump_n; i++) {
                    s3_cli_jump_bridge_flush(&s3_cli_jump_hops[i]);
                }
            }

            qc = s3_quic_get_connection(cli);

            if (qc == NULL) {

#if (S3_WIN32)
                /* the interactive window holds (the PuTTY canon): the
                 * banner marks the inactive state, the Ctrl+R arms the
                 * reconnect (the outer main loop re-dials), the Ctrl+C
                 * and the window close exit */

                /* the automatic mode (-n): the silent reconnect (the
                 * wave 17) */

                if (s3_cli_no_stdin) {
                    s3_cli_reconnect_pending = 1;
                    break;
                }

                if (s3_cli_inactive_gate()) {
                    s3_cli_rc = S3_CLI_EXIT_ERROR;
                    (void)s3_cli_inactive_wait(); /* the reconnect_pending rides */
                    break;
                }
#endif

                fprintf(stderr, "ssh3: the connection is gone\n");
                s3_cli_rc = S3_CLI_EXIT_ERROR;
                break;
            }

            /* the inner connection lives inside the jump tunnel: the path
             * mtu discovery pins at the 1200 floor, the escalating probes
             * would not fit the tunnel datagrams (the reference turns the
             * discovery off for its --proxy-jump the same way) */

            if (s3_cli_jump_on && qc->path != NULL && qc->path->max_mtu > S3_CLI_JUMP_INNER_MTU) {
                qc->path->max_mtu = S3_CLI_JUMP_INNER_MTU;
            }

#if !(S3_WIN32)

            /*
             * the linux repro of the reconnect (the e2e gate of the wave
             * 21): the file named by SSH3C_RECONNECT_DIAG arms the loss
             * of the live session once - the win console rides the real
             * loss into the same dispatch, the plain run never reads it
             */

            if (!s3_cli_reconnect_diag_read) {
                s3_cli_reconnect_diag_read = 1;
                s3_cli_reconnect_diag = getenv("SSH3C_RECONNECT_DIAG");
            }

            if (s3_cli_reconnect_diag != NULL && s3_cli_phase == S3_CLI_PH_SESSION &&
                access(s3_cli_reconnect_diag, F_OK) == 0) {
                s3_cli_reconnect_diag = NULL;
                s3_cli_reconnect_pending = 1;
                break;
            }
#endif

            /* the handshake: the cert pins, the JWT signs, the h3
             * session and the CONNECT stream come up */

            if (!s3_cli_hs_done && cli->ssl != NULL && cli->ssl->handshaked) {

                s3_cli_hs_done = 1;

                /* the resumption marker: the debug output (-v or the
                 * explicit --log-level) - the plain run keeps the stderr
                 * clean */

                if (s3_cli_vcount >= 1 || s3_cli_level_explicit) {
                    fprintf(stderr, "SSH3-SESSION-REUSED %d\n",
                            SSL_session_reused(cli->ssl->connection));
                }

                if (s3_cli_cert_check() != S3_OK) {
                    s3_cli_rc = S3_CLI_EXIT_ERROR;
                    break;
                }

                /*
                 * the early flight rode the ticket PSK: when the session
                 * did not resume (the daemon restarted, its ticket keys
                 * are gone), the server silently ignores the whole flight
                 * and no :status ever answers - the CONNECT re-rides THE
                 * SAME stream (the server side of it sits open and empty,
                 * a fresh bidi would land in the channel dispatch), now
                 * with the credentials (a resumed session never lands
                 * here: the server answers the flight with the 200 or the
                 * 425 of the replay window)
                 */

                if (s3_cli_early_done && !s3_cli_status_seen && s3_cli_ctrl != NULL &&
                    s3_cli_req_sent && SSL_session_reused(cli->ssl->connection) == 0) {

                    s3_cli_req_sent = 0;
                    s3_cli_status = 0;
                    s3_cli_resp_len = 0;

                    s3_cli_attach_state = S3_CLI_ATTACH_UNKNOWN;
                    s3_cli_resp_done = 0;

                    memset(&s3_cli_h3parse, 0, sizeof(s3_cli_h3parse));
                }

                if ((s3_cli_auth == S3_CLI_AUTH_PUBKEY || s3_cli_auth == S3_CLI_AUTH_AGENT) &&
                    s3_cli_jwt_build(cli->ssl->connection) != S3_OK) {
                    s3_cli_rc = S3_CLI_EXIT_ERROR;
                    break;
                }

                if (s3_cli_auth == S3_CLI_AUTH_OIDC) {

                    if (s3_cli_oidc_acquire(cli->ssl->connection, s3_cli_oidc_bearer,
                                            sizeof(s3_cli_oidc_bearer)) != S3_OK) {
                        s3_cli_rc = S3_CLI_EXIT_ERROR;
                        break;
                    }

                    s3_cli_auth_value = s3_cli_oidc_bearer;
                }

                if (s3_h3_get_session(cli) == NULL && s3_h3_init_session(cli) != S3_OK) {
                    fprintf(stderr, "ssh3: the h3 session init failed\n");
                    s3_cli_rc = S3_CLI_EXIT_ERROR;
                    break;
                }

                /* the 0-RTT flight opened the stream already: the h3
                 * session and the parse state ride, the open stays away;
                 * the 425 retry opens its stream in the CONNECT block */

                if (s3_cli_ctrl == NULL && !s3_cli_retry_wait) {

                    memset(&s3_cli_h3parse, 0, sizeof(s3_cli_h3parse));

                    s3_cli_ctrl = s3_quic_open_stream(cli, 1);

                    if (s3_cli_ctrl == NULL) {
                        fprintf(stderr, "ssh3: the stream open failed\n");
                        s3_cli_rc = S3_CLI_EXIT_ERROR;
                        break;
                    }

                    s3_cli_ctrl->read->handler = s3_cli_ctrl_read;
                    s3_cli_ctrl->read->data = s3_cli_ctrl;
                    s3_cli_ctrl->read->active = 1;
                }
            }

            /* the CONNECT section rides the first writable pass; the 425
             * retry reopens the stream (the early flight lost it) and
             * rides the credentials now */

            if (s3_cli_hs_done && !s3_cli_req_sent) {

                u_char  frame[1024];
                u_char *buf = frame, *heap = NULL, *p;
                size_t  sec_len, alloc, total;
                ssize_t m;

                if (s3_cli_retry_wait) {

                    s3_cli_retry_wait = 0;
                    s3_cli_status_seen = 0;
                    s3_cli_status = 0;
                    s3_cli_resp_len = 0;

                    s3_cli_attach_state = S3_CLI_ATTACH_UNKNOWN;
                    s3_cli_resp_done = 0;

                    memset(&s3_cli_h3parse, 0, sizeof(s3_cli_h3parse));

                    s3_cli_ctrl = s3_quic_open_stream(cli, 1);

                    if (s3_cli_ctrl == NULL) {
                        fprintf(stderr, "ssh3: the retry stream open failed\n");
                        s3_cli_rc = S3_CLI_EXIT_ERROR;
                        break;
                    }

                    s3_cli_ctrl->read->handler = s3_cli_ctrl_read;
                    s3_cli_ctrl->read->data = s3_cli_ctrl;
                    s3_cli_ctrl->read->active = 1;
                }

                sec_len = s3_cli_h3_section(NULL);

                alloc = s3_ssh3_frame_headers_overhead(sec_len) + sec_len;

                /* the auth value of the OIDC ride crosses any fixed
                 * stack frame (the ~8.2 KiB id_token bearer, the
                 * C-45): the oversized section takes the heap frame
                 * of the measured size, the rule stays the guard */

                if (s3_ssh3_frame_headers_fits(sec_len, sizeof(frame)) != S3_OK) {

                    heap = malloc(alloc);

                    if (heap == NULL) {
                        fprintf(stderr, "ssh3: the CONNECT frame alloc failed\n");
                        s3_cli_rc = S3_CLI_EXIT_ERROR;
                        break;
                    }

                    buf = heap;
                }

                p = buf;
                p = (u_char *)s3_h3_encode_varlen_int(p, S3_H3_FRAME_HEADERS);
                p = (u_char *)s3_h3_encode_varlen_int(p, sec_len);
                sec_len = s3_cli_h3_section(p);
                total = (size_t)(p - buf) + sec_len;

                /* the write pass must land the measured form, a
                 * divergence refuses before the send */

                if (total != alloc) {
                    fprintf(stderr, "ssh3: the CONNECT section size diverged\n");
                    free(heap);
                    s3_cli_rc = S3_CLI_EXIT_ERROR;
                    break;
                }

                m = s3_quic_stream_send(s3_cli_ctrl, buf, total);

                /* the transport copies the consumed bytes into the
                 * send buffer, the frame is dead on return (the
                 * S3_AGAIN consumed nothing) */

                free(heap);

                if (m == (ssize_t)S3_AGAIN) {
                    /* the window opens on the write event */
                } else if (m != (ssize_t)total) {
                    fprintf(stderr, "ssh3: the CONNECT send failed\n");
                    s3_cli_rc = S3_CLI_EXIT_ERROR;
                    break;

                } else {
                    s3_cli_req_sent = 1;
                }
            }

            /*
             * the reconnect verdict (the wave 21): a re-dial after a lost
             * session rides into the SAME session or closes the
             * connection - the ssh3-c server of this release names the
             * outcome in x-ssh3-session-attached (the absent field of
             * the previous releases and the foreign servers keeps the
             * previous shape).  The fresh answer closes the run unless
             * --reconnect-new-session rides; a response split on the
             * wire waits for the end of its header section - the
             * branches below must not start a session on a half-read
             * verdict
             */

            if (s3_cli_reconnect_dial && !s3_cli_no_session && !s3_cli_cm_master &&
                !s3_cli_jump_on && s3_cli_status_seen && s3_cli_status == 200) {

                if (!s3_cli_resp_done) {
                    continue;
                }

                if (s3_cli_attach_state == S3_CLI_ATTACH_NO && !s3_cli_reconnect_new_session) {

                    /*
                     * the plain exit: the common teardown closes the
                     * connection once - a close here would meet its own
                     * second one (the "already closed" alert on stderr
                     * of the scripted -n run)
                     */

                    fprintf(stderr, "ssh3: the session is gone on the server, the reconnect opens "
                                    "no new session (--reconnect-new-session allows it)\n");
                    s3_cli_rc = S3_CLI_EXIT_ERROR;
                    break;
                }
            }

#if !(S3_WIN32)

            /* the -f detach (the ssh2 canon, the эталон cmd/background.go):
             * the verdict is in, the session and the forwards start in the
             * child - the parent reports the pid and exits 0, the child
             * takes the new session, the /dev/null stdio and the loop with
             * the inherited connection (the exit skips the teardown: the
             * state belongs to the child now) */

            if (s3_cli_fork_bg && !s3_cli_bg_done && s3_cli_status_seen && s3_cli_status == 200) {

                pid_t bgpid;

                s3_cli_bg_done = 1;

                bgpid = fork();

                if (bgpid < 0) {
                    fprintf(stderr, "ssh3: -f: the fork failed\n");
                    s3_cli_rc = S3_CLI_EXIT_ERROR;
                    break;
                }

                if (bgpid > 0) {
                    fprintf(stderr, "ssh3: -f: the session continues in the background (pid %d)\n",
                            (int)bgpid);
                    exit(0);
                }

                (void)setsid();

                /* the -f implies -n (the ssh2 canon): the stdin of the
                 * child rides /dev/null and the epoll of that stdin
                 * refuses (EPERM on the plain char device) - the no-pump
                 * flag keeps the console init off the stdin */

                s3_cli_no_stdin = 1;

                {
                    int nfd = open("/dev/null", O_RDWR);

                    if (nfd >= 0) {
                        (void)dup2(nfd, 0);
                        (void)dup2(nfd, 1);
                        (void)dup2(nfd, 2);

                        if (nfd > 2) {
                            (void)close(nfd);
                        }
                    }
                }
            }

#endif

            /* the 200 brings the -L listeners up: the forward run carries
             * no session channel, the bridges live on the event loop; the
             * conversation id of the CONNECT stream names every direct-*
             * channel the bridges open (the -R run stamps the same) */

            if (s3_cli_status_seen && s3_cli_status == 200 && s3_cli_fwd_count &&
                !s3_cli_fwd_ready) {

                s3_cli_conv_id = ((s3_quic_stream_t *)s3_cli_ctrl->data)->id;

                if (s3_cli_fwd_listeners_start() != S3_OK) {
                    s3_cli_rc = S3_CLI_EXIT_ERROR;
                    break;
                }

                s3_cli_fwd_ready = 1;
                s3_cli_phase = S3_CLI_PH_SESSION;

                s3_cli_tick_arm();

                if (s3_cli_tick == NULL) {
                    s3_cli_rc = S3_CLI_EXIT_ERROR;
                    break;
                }
            }

            /* the 200 opens the -R control channels: one per spec, the
             * bind request rides the channel data (the conversation of
             * the CONNECT stream rides the headers and the datagram
             * prefixes); the -R run carries no session channel, the run
             * holds like the -L one */

            if (s3_cli_status_seen && s3_cli_status == 200 && s3_cli_rspec_count &&
                !s3_cli_rev_ready) {

                s3_cli_conv_id = ((s3_quic_stream_t *)s3_cli_ctrl->data)->id;

                if (s3_cli_rev_open_pending() != S3_OK) {
                    s3_cli_rc = S3_CLI_EXIT_ERROR;
                    break;
                }

                s3_cli_rev_ready = 1;
                s3_cli_phase = S3_CLI_PH_SESSION;

                s3_cli_tick_arm();

                if (s3_cli_tick == NULL) {
                    s3_cli_rc = S3_CLI_EXIT_ERROR;
                    break;
                }
            }

            /* the 200 opens the control pipe of the master: the sessions
             * of the slaves ride the same connection */

            if (s3_cli_status_seen && s3_cli_status == 200 && s3_cli_cm_master &&
                !s3_cli_cm_listening && !s3_cli_cm_stop) {

                s3_cli_cm_listen_open();

                if (s3_cli_rc != 0) {
                    break;
                }

                s3_cli_phase = S3_CLI_PH_SESSION;

                s3_cli_tick_arm();

                if (s3_cli_tick == NULL) {
                    s3_cli_rc = S3_CLI_EXIT_ERROR;
                    break;
                }
            }

            /* the 200 opens the session channel: the forwards carry a
             * session only under a command (the ssh2 shape), the
             * forward-only run, the master and the -N hold none) */

            if (s3_cli_status_seen && s3_cli_status == 200 && !s3_cli_cm_master &&
                !s3_cli_no_session && s3_cli_chan == NULL &&
                (s3_cli_cmd != NULL || (!s3_cli_fwd_count && s3_cli_rspec_count == 0))) {

                s3_cli_chan = s3_quic_open_stream(cli, 1);

                if (s3_cli_chan == NULL) {
                    fprintf(stderr, "ssh3: the channel open failed\n");
                    s3_cli_rc = S3_CLI_EXIT_ERROR;
                    break;
                }

                s3_cli_conv_id = ((s3_quic_stream_t *)s3_cli_ctrl->data)->id;

                if (s3_cli_sftp_mode) {
                    s3_cli_chan->read->handler = s3_cli_sftp_read;

                } else {
                    s3_cli_chan->read->handler = s3_cli_chan_read;
                }

                s3_cli_chan->read->data = s3_cli_chan;
                s3_cli_chan->read->active = 1;

                if (s3_cli_sftp_mode) {

                    /* the pump rides the write readiness: the quic layer
                     * posts the write event when the peer reopens the
                     * stream window, the parked frame resumes there */

                    s3_cli_chan->write->handler = s3_cli_sftp_write;
                    s3_cli_chan->write->data = s3_cli_chan;
                    s3_cli_chan->write->active = 1;
                }
            }

            /* the header plus the session requests ride one send */

            if (s3_cli_status_seen && s3_cli_status == 200 && !s3_cli_cm_master &&
                !s3_cli_no_session && !s3_cli_ch_sent &&
                (s3_cli_cmd != NULL || (!s3_cli_fwd_count && s3_cli_rspec_count == 0))) {

                u_char            frame[2048];
                u_char           *p;
                s3_ssh3_channel_t hdr;
                size_t            total;
                ssize_t           m;

                memset(&hdr, 0, sizeof(hdr));

                hdr.conversation_stream_id = s3_cli_conv_id;
                hdr.max_packet_size = S3_CLI_CHANNEL_MAX_PACKET;

                if (s3_cli_sftp_mode) {

                    /* the sftp transfer rides the "sftp" channel type,
                     * no session request follows the header */

                    hdr.type.data = (u_char *)S3_SSH3_CHANNEL_TYPE_SFTP;
                    hdr.type.len = strlen(S3_SSH3_CHANNEL_TYPE_SFTP);

                } else {
                    hdr.type.data = (u_char *)S3_SSH3_CHANNEL_TYPE_SESSION;
                    hdr.type.len = strlen(S3_SSH3_CHANNEL_TYPE_SESSION);
                }

                p = frame;
                p = (u_char *)s3_ssh3_channel_build_header(p, &hdr);

                if (s3_cli_sftp_mode) {

                    /* the sftp channel: the header alone rides, the
                     * driver start follows the send */

                } else {

                    /*
                     * the pty policy (the ssh2 shape): the shell wants
                     * the pty by default (the console with the real
                     * geometry, the pipe with the 80x24 force), -T drops
                     * it entirely; the exec rides without a pty unless
                     * -t/-tt force one.  The -X/-A mode announces the
                     * agent trigger on the LARVAL session first
                     */

                    unsigned want_pty = 0;

                    if (s3_cli_cmd != NULL) {
                        want_pty = (s3_cli_pty_mode == S3_CLI_PTY_FORCE ||
                                    s3_cli_pty_mode == S3_CLI_PTY_FORCE_NOTTY);

                    } else {
                        want_pty = (s3_cli_pty_mode != S3_CLI_PTY_NEVER);
                    }

                    if (s3_cli_agent_mode) {

                        static const char trigger[] = S3_SSH3_AGENT_TRIGGER;

                        s3_ssh3_msg_data_t marker;

                        memset(&marker, 0, sizeof(marker));

                        marker.data.data = (u_char *)trigger;
                        marker.data.len = sizeof(trigger) - 1;

                        p = (u_char *)s3_ssh3_encode_varint(p, S3_SSH3_MSG_CHANNEL_DATA);
                        p = (u_char *)s3_ssh3_msg_encode_data(p, &marker);
                    }

                    if (want_pty) {

                        s3_ssh3_request_t pty;

                        memset(&pty, 0, sizeof(pty));

                        pty.kind = S3_SSH3_REQ_PTY;
                        pty.u.pty.term.data = (u_char *)"xterm-256color";
                        pty.u.pty.term.len = strlen("xterm-256color");

                        if (s3_cli_console &&
                            s3_cli_console_winsize(&s3_cli_win_w, &s3_cli_win_h) == S3_OK &&
                            s3_cli_win_w != 0 && s3_cli_win_h != 0) {
                            /* the real geometry of the console */
                        } else {
                            s3_cli_win_w = 80;
                            s3_cli_win_h = 24;
                        }

                        pty.u.pty.width = s3_cli_win_w;
                        pty.u.pty.height = s3_cli_win_h;
                        pty.u.pty.pixel_width = 0;
                        pty.u.pty.pixel_height = 0;
                        pty.u.pty.modes.data = NULL;
                        pty.u.pty.modes.len = 0;

                        p = s3_cli_session_request(p, S3_SSH3_REQ_PTY, 1, &pty);

                        s3_cli_tty = 1;
                    }

                    if (s3_cli_cmd != NULL) {

                        /* the exec: the command with the reply wanted, the
                         * fin rides right behind it */

                        s3_ssh3_request_t exec;

                        memset(&exec, 0, sizeof(exec));

                        exec.kind = S3_SSH3_REQ_EXEC;
                        exec.u.exec.command.data = (u_char *)s3_cli_cmd;
                        exec.u.exec.command.len = strlen(s3_cli_cmd);

                        p = s3_cli_session_request(p, S3_SSH3_REQ_EXEC, 1, &exec);

                    } else {

                        /* the shell request closes the header */

                        s3_ssh3_request_t shell;

                        memset(&shell, 0, sizeof(shell));
                        shell.kind = S3_SSH3_REQ_SHELL;

                        p = s3_cli_session_request(p, S3_SSH3_REQ_SHELL, 1, &shell);
                    }
                }

                total = (size_t)(p - frame);

                m = s3_quic_stream_send(s3_cli_chan, frame, total);

                if (m == (ssize_t)S3_AGAIN) {
                    /* retried on the write event */
                } else if (m != (ssize_t)total) {
                    fprintf(stderr, "ssh3: the channel send failed\n");
                    s3_cli_rc = S3_CLI_EXIT_ERROR;
                    break;

                } else {
                    s3_cli_ch_sent = 1;

                    if (s3_cli_sftp_mode) {

                        /* the sftp driver: the INIT parks until the 91
                         * confirms the channel, the first pump pass
                         * rides the confirmation read */

                        s3_cli_sftp_start();

                        s3_cli_tick_arm();

                        if (s3_cli_tick == NULL) {
                            s3_cli_rc = S3_CLI_EXIT_ERROR;
                            break;
                        }

                        s3_cli_phase = S3_CLI_PH_SESSION;

                    } else {

                        /* the exec fin rides at the open only when no
                         * stdin rides the channel (-n, the console):
                         * the piped stdin keeps the write side open,
                         * its EOF half-closes (the tick gate) */

                        if (s3_cli_cmd != NULL && (s3_cli_no_stdin || s3_cli_console) &&
                            s3_quic_shutdown_stream(s3_cli_chan, S3_WRITE_SHUTDOWN) != S3_OK) {
                            fprintf(stderr, "ssh3: the channel fin failed\n");
                            s3_cli_rc = S3_CLI_EXIT_ERROR;
                            break;
                        }

                        /* the session pump lives on the console tick */

                        if (s3_ssh3_session_cli_init(&s3_cli_sess, cli->pool, s3_cli_out_sink, NULL,
                                                     s3_cli_err_sink, NULL, s3_cli_exit_cb,
                                                     NULL) != S3_OK) {
                            fprintf(stderr, "ssh3: the session init failed\n");
                            s3_cli_rc = S3_CLI_EXIT_ERROR;
                            break;
                        }

                        /* the decode side of the 192 session frames (B19):
                         * the server header has been parsed by now, the
                         * context exists whenever the server announced the
                         * codecs */

                        s3_cli_sess.compress_dec = s3_cli_compress_dec;

                        if (s3_cli_console_init() != S3_OK) {
                            fprintf(stderr, "ssh3: the console init failed\n");
                            s3_cli_rc = S3_CLI_EXIT_ERROR;
                            break;
                        }

#if (S3_WIN32)
                        /* the session title (the PuTTY canon): the window
                         * carries the peer while the session lives, the
                         * (inactive) mark rides the loss */

                        s3_cli_console_title("");
#endif

                        s3_cli_tick_arm();

                        if (s3_cli_tick == NULL) {
                            s3_cli_rc = S3_CLI_EXIT_ERROR;
                            break;
                        }

                        s3_cli_phase = S3_CLI_PH_SESSION;
                    }
                }
            }

            /* the -N hold: the session channel never comes, the event
             * pump keeps the conn alive until it dies (the verdict then
             * rides the gone-conn check at the loop head) */

            if (s3_cli_status_seen && s3_cli_status == 200 && s3_cli_no_session &&
                s3_cli_phase != S3_CLI_PH_SESSION) {

                s3_cli_phase = S3_CLI_PH_SESSION;

                s3_cli_tick_arm();

                if (s3_cli_tick == NULL) {
                    s3_cli_rc = S3_CLI_EXIT_ERROR;
                    break;
                }
            }

            if (s3_cli_verdict) {
                break;
            }

            /* the setup deadline guards the bring-up only; the session
             * runs without one (the long exec is legitimate); 0 = the
             * deadline is not armed (the ConnectTimeout unset canon) */

            if (s3_cli_phase != S3_CLI_PH_SESSION && s3_cli_deadline != 0 &&
                s3_current_msec > s3_cli_deadline) {

                s3_msec_t step = s3_cli_dial_step(s3_current_msec);

                if (step != 0) {

                    /*
                     * the silent re-dial of the wave 24 schedule: the
                     * step arms the wait, the loop top holds the run
                     * until it - no banner inside the window
                     */

                    s3_cli_redial_at = s3_current_msec + step;
                    s3_cli_reconnect_pending = 1;
                    break;
                }

                fprintf(stderr, "ssh3: the setup timed out (hs=%u req=%u status=%u ch=%u)\n",
                        s3_cli_hs_done, s3_cli_req_sent, s3_cli_status_seen, s3_cli_ch_sent);

#if (S3_WIN32)
                /* the wave 16: the hold of the timeout - the server
                 * may be slow (the loaded peer), the retry rides
                 * Ctrl+R, the exit rides Ctrl+C */

                if (s3_cli_inactive_gate_predial() && s3_cli_ring_ready) {
                    unsigned krc = s3_cli_inactive_wait_text(
                        "ssh3 - the connection could not be established (timeout)",
                        " (not connected)");

                    if (krc == S3_CLI_INACT_RECONNECT) {
                        s3_cli_reconnect_pending = 1;
                        break; /* the pending dispatch re-dials */
                    }
                }
#endif

                s3_cli_rc = S3_CLI_EXIT_ERROR;
                break;
            }
        }

        /*
         * the single-run ticket collection (the wave 13): the exec
         * one-shot closes before the server NST flight arrives, the
         * cache keeps the burned ticket and the next dial rides the
         * cold 1-RTT; the pump runs until the fresh ticket lands or
         * the deadline passes - the usual cost is ~0 (the flight is
         * in the first frames), the dead conn and the reconnect
         * hold skip the wait
         */

        if (!s3_cli_reconnect_pending && !s3_cli_chan_dead && s3_cli_conf.ssl != NULL &&
            s3_cli_conf.ssl->tickets_n == s3_cli_tickets_at_dial) {

            /*
             * the wait timer caps the epoll block: the idle timer of
             * the conn rides 24 h, the bare deadline loop hangs
             * inside the epoll wait when the exec closes faster than
             * the NST flight (the jump shape) and the clock check
             * never runs
             */

            s3_event_t wait_ev;
            s3_msec_t  until = s3_current_msec + 200;

            memset(&wait_ev, 0, sizeof(wait_ev));
            wait_ev.handler = s3_cli_wait_wake;
            wait_ev.log = &s3_cli_log;

            s3_event_add_timer(&wait_ev, 200);

            while (s3_cli_conf.ssl->tickets_n == s3_cli_tickets_at_dial &&
                   s3_current_msec < until) {
                s3_event_process_posted(&s3_cli_ctx, &s3_cli_ctx.posted_events);
                s3_process_events_and_timers(&s3_cli_ctx);
            }

            if (wait_ev.timer_set) {
                s3_event_del_timer(&wait_ev);
            }
        }

        if (s3_cli_reconnect_pending) {

            s3_cli_reconnect_pending = 0;

            /* the loss of a session that lived: every later dial of this
             * process is a re-dial (the verdict of the wave 21); a dial
             * that never reached its 200 leaves the flag alone - the
             * retries of the first dial ride the fresh shape */

            if (s3_cli_status_seen && s3_cli_status == 200) {
                s3_cli_reconnect_dial = 1;
            }

            /* the automatic mode (-n): the retries cover the server
             * parking window, the exhausted budget exits the script
             * with the error (the single line, no banners) */

            if (s3_cli_no_stdin) {
                s3_cli_retry_count++;

                if (s3_cli_retry_count > S3_CLI_RECONNECT_BUDGET_RETRIES) {
                    fprintf(stderr, "ssh3: the reconnect budget exhausted (the server session "
                                    "parking window)\n");
                    s3_cli_rc = S3_CLI_EXIT_ERROR;
                    break;
                }
            }

            s3_cli_teardown_net();

            s3_cli_reconnect_reset();

            continue;
        }

#if (S3_WIN32)

        /*
         * the safety net of the interactive shape (the wave 22): a
         * failure that missed both holds (the death between the
         * dispatches, the conn teardown without the channel mark)
         * keeps the window with the honest wording - the retry and
         * the exit stay on the same keys
         */

        if (s3_cli_rc != 0 && s3_cli_inactive_gate() && s3_cli_status_seen) {
            s3_cli_rc = S3_CLI_EXIT_ERROR;
            (void)s3_cli_inactive_wait();
        }

#endif

        break;
    }

    s3_cli_teardown();

    if (s3_cli_rc != 0) {
        return S3_CLI_EXIT_ERROR;
    }

    return (int)(s3_cli_exit_code & 0xff);
}

/*
 * the common teardown: the console restores first (the user keeps
 * the shell), then the harness-owned streams, the quic close and the
 * posted drain of the exit paths (the P7.2 shape); the winsock
 * bootstrap closes with it (the process exits after this shape)
 */

static void
s3_cli_teardown(void)
{
    s3_cli_console_done();

    s3_cli_teardown_net();

    /* the words of the command line outlive every dial of the run: the
     * pool goes with the process teardown alone */

    if (s3_cli_pool != NULL) {
        s3_destroy_pool(s3_cli_pool);
        s3_cli_pool = NULL;
    }

    s3_cli_net_cleanup();
}

/*
 * the net teardown: the codec contexts, the harness-owned streams,
 * the quic close and the posted drain of the exit paths - the shape
 * of the reconnect (the console, the reader and the ring survive,
 * the fresh dial re-enters the bring-up); the winsock bootstrap
 * stays alive (the re-dial rides the same WSAStartup)
 */

static void
s3_cli_teardown_net(void)
{
    s3_quic_connection_t *qc;
    unsigned              i;
    unsigned              quic_alive;

    /* the codec contexts of the channel body die with the run (the
     * audit fix wave) */

    s3_ssh3_compress_ctx_destroy(s3_cli_compress_enc);
    s3_ssh3_compress_ctx_destroy(s3_cli_compress_dec);
    s3_cli_compress_enc = NULL;
    s3_cli_compress_dec = NULL;

    /* the agent bridge and the control pipe close before the wire */

    s3_cli_agent_teardown("teardown");

    if (s3_cli_agent_pool != NULL) {
        s3_destroy_pool(s3_cli_agent_pool);
        s3_cli_agent_pool = NULL;
    }

    if (s3_cli_cm_master) {

        s3_cli_cm_conn_t *conn = s3_cli_cm_conns;

        s3_cli_cm_shutdown();

        while (conn != NULL) {

            s3_cli_cm_conn_t *next = conn->next;

            if (s3_cli_cm_h_valid(conn->h)) {
#if (S3_WIN32)
                DisconnectNamedPipe(conn->h);
#endif
                s3_cli_cm_h_close(conn->h);
                conn->h = S3_CLI_H_INVALID;
            }

            conn = next;
        }
    }

    /* the -L listeners and the bridges close before the wire; the
     * quic stream ops ride the live connection only (the idle close
     * already tore the streams down, the shutdown would deref the
     * freed state) */

    quic_alive = (s3_cli_conn != NULL && s3_quic_get_connection(s3_cli_conn) != NULL) ? 1u : 0u;

    if (s3_cli_fwd_ready) {

        unsigned k;

        for (k = 0; k < S3_CLI_FWD_TCP_CONNS; k++) {

            if (s3_cli_fwd_conns[k].used) {
                s3_cli_fwd_tcp_drop(&s3_cli_fwd_conns[k]);
            }
        }

        for (k = 0; k < s3_cli_fwd_count; k++) {

            unsigned j;

            if (s3_cli_fwd_listen[k] != INVALID_SOCKET) {
                closesocket(s3_cli_fwd_listen[k]);
                s3_cli_fwd_listen[k] = INVALID_SOCKET;
            }

            for (j = 0; j < S3_CLI_FWD_UDP_SRCS; j++) {

                s3_cli_fwd_udp_src_t *src = &s3_cli_fwd_udp[k].srcs[j];

                if (src->used && src->chan != NULL) {

                    if (quic_alive) {
                        (void)s3_quic_shutdown_stream(src->chan, S3_RDWR_SHUTDOWN);
                    }

                    s3_close_connection(src->chan);
                    src->chan = NULL;
                }

                src->used = 0;
            }

            if (s3_cli_fwd_udp[k].used) {

                if (s3_cli_fwd_udp[k].evc != NULL) {
                    s3_close_connection(s3_cli_fwd_udp[k].evc);
                    s3_cli_fwd_udp[k].fd = INVALID_SOCKET; /* the conn owns the fd */
                }

                if (s3_cli_fwd_udp[k].fd != INVALID_SOCKET && s3_cli_fwd_udp[k].fd != 0) {
                    closesocket(s3_cli_fwd_udp[k].fd);
                }

                s3_cli_fwd_udp[k].used = 0;
            }
        }
    }

    /* the -R bridges and the control channels close the same way
     * (the server-initiated streams ride the same liveness guard) */

    if (s3_cli_rspec_count) {
        s3_cli_rev_teardown(quic_alive);
        s3_cli_rev_ready = 0;
    }

    if (s3_cli_tick != NULL && s3_cli_tick->timer_set) {
        s3_event_del_timer(s3_cli_tick);
        s3_cli_tick = NULL;
    }

    if (s3_cli_ctrl != NULL) {
        s3_close_connection(s3_cli_ctrl);
        s3_cli_ctrl = NULL;
    }

    if (s3_cli_chan != NULL) {
        s3_close_connection(s3_cli_chan);
        s3_cli_chan = NULL;
    }

    if (s3_cli_conn != NULL) {
        /* the graceful close: the CC frame (NO_ERROR) must reach the
         * server, the silent abort of the first shape left the daemon
         * holding the connection (its zstd contexts, its pools) until
         * the idle timeout - a bench stand of ~60 sessions exhausted
         * the daemon; S3_OK sends the CC and parks the finish on the
         * close timer, the posted passes below complete it */

        (void)s3_quic_close_connection(s3_cli_conn, S3_OK);
    }

    /* the close parked on the drain timer drops and completes inside
     * the posted passes (the daemon shutdown tail trick) */

    if (s3_cli_conn != NULL) {

        qc = s3_quic_get_connection(s3_cli_conn);

        if (qc != NULL && qc->close.timer_set) {
            s3_event_del_timer(&qc->close);
            s3_post_event(&qc->close, &s3_cli_ctx.posted_events);
        }
    }

    for (i = 0; i < 64; i++) {

        if (s3_cli_conn == NULL || (s3_quic_get_connection(s3_cli_conn) == NULL &&
                                    s3_queue_empty(&s3_cli_ctx.posted_events))) {
            break;
        }

        s3_event_process_posted(&s3_cli_ctx, &s3_cli_ctx.posted_events);
    }

    if (s3_cli_conf.ssl != NULL) {
        s3_ssl_free(s3_cli_conf.ssl);
        s3_cli_conf.ssl = NULL;
    }

    if (s3_cli_conn != NULL) {
        closesocket((SOCKET)s3_cli_conn->fd);
        s3_cli_conn = NULL;
    }

    /* the jump chain: the hop conns and the bridge sockets close
     * with the wire (the pools ride the conn close) */

    for (i = 0; i < s3_cli_jump_n; i++) {

        s3_cli_jump_hop_t    *hop = &s3_cli_jump_hops[i];
        s3_cli_jump_bridge_t *br = hop->bridge;
        unsigned              j;

        if (hop->cli != NULL) {

            if (hop->conf.ssl != NULL) {
                s3_ssl_free(hop->conf.ssl);
                hop->conf.ssl = NULL;
            }

            closesocket((SOCKET)hop->cli->fd);
            hop->cli = NULL;
        }

        if (br == NULL) {
            continue;
        }

        for (j = 0; j < 2; j++) {

            SOCKET *s = j == 0 ? &br->a : &br->b;

            if (*s != INVALID_SOCKET) {
                closesocket(*s);
                *s = INVALID_SOCKET;
            }
        }
    }

    if (s3_cli_bridge_a != INVALID_SOCKET) {
        closesocket(s3_cli_bridge_a);
        s3_cli_bridge_a = INVALID_SOCKET;
    }

    s3_event_ctx_shutdown(&s3_cli_ctx);

    /* the command, the sftp operands and the notes ride the client pool:
     * the words of the command line live the whole process, the re-dial
     * of a reconnect sends the command again (the wave 21 - the pool
     * used to die here and the fresh session of the re-dial rode the
     * freed text), s3_cli_teardown() releases it; the cm exec and the
     * sftp io buffers stay the malloc kind */

    free(s3_cli_cm_exec);
    s3_cli_cm_exec = NULL;

    free(s3_cli_sftp_out);
    s3_cli_sftp_out = NULL;

    free(s3_cli_sftp_buf);
    s3_cli_sftp_buf = NULL;
}

/*
 * the reconnect reset: the session and the bring-up facts die with
 * the net teardown, the console (the ring, the reader, the raw mode)
 * survives - the stale keys of the dead session drop, the fresh dial
 * re-enters the bring-up (the PuTTY Restart Session canon)
 */

static void
s3_cli_reconnect_reset(void)
{
    s3_cli_hs_done = 0;
    s3_cli_req_sent = 0;
    s3_cli_status_seen = 0;
    s3_cli_status = 0;
    s3_cli_ch_sent = 0;
    s3_cli_ch_confirmed = 0;
    s3_cli_early_done = 0;
    s3_cli_retry_wait = 0;
    s3_cli_retry_used = 0;
    s3_cli_ctrl_dead = NULL;
    s3_cli_conv_id = 0;
    s3_cli_phase = S3_CLI_PH_DIAL;
    s3_cli_verdict = 0;
    s3_cli_exit_code = 0;
    s3_cli_rc = 0;
    s3_cli_closed = 0;
    s3_cli_stdin_eof = 0;
    s3_cli_fin_sent = 0;
    s3_cli_outbox_sent = 0;
    s3_cli_outbox_len = 0;
    s3_cli_esc_hit = 0;
    s3_cli_esc_line_start = 1;
    s3_cli_chan_dead = 0;
    s3_cli_chan_out_seen = 0;

    /* the attach verdict dies with the answer of the dead dial (the
     * wave 21); the reconnect_dial stays: every later dial re-enters */

    s3_cli_attach_state = S3_CLI_ATTACH_UNKNOWN;
    s3_cli_resp_done = 0;

    memset(&s3_cli_h3parse, 0, sizeof(s3_cli_h3parse));

#if (S3_WIN32)
    if (s3_cli_ring_ready) {
        EnterCriticalSection(&s3_cli_ring_cs);
        s3_cli_ring_tail = s3_cli_ring_head;
        LeaveCriticalSection(&s3_cli_ring_cs);
    }
#endif
}

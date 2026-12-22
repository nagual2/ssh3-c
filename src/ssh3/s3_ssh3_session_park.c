/*
 * Copyright (C) 2026 the ssh3-c authors
 */

/*
 * the session parking lot (s3_ssh3_session_park.h): the detached
 * pty sessions of the dead connections, the bounded ring of their
 * output, the lazy expiry and the token+user re-attach lookup.
 * The parked drain rides a periodic timer (the 250 ms of the
 * sess_timer shape): the recycled watch connections of a detached
 * session do not deliver the readiness reliably (the instance and
 * the closed flags of the previous life), the timer is dumb and
 * cheap - the parked sessions are few
 */

#include <s3_core.h>
#include <s3_ssh3_session_park.h>
#include <s3_ssh3_session_srv.h>

#include <stdio.h>
#include <signal.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define S3_PARK_USER_MAX 128
#define S3_PARK_TIMER_MS 500

struct s3_ssh3_session_park_s {
    s3_pool_t             *sess_pool; /* owns the session struct */
    s3_ssh3_session_srv_t *sess;
    char                   user[S3_PARK_USER_MAX];
    char                   token[S3_SSH3_PARK_TOKEN_LEN + 1];
    char                   agent_path[256];
    s3_uint_t              compress_alg;

    /* the verdict of the parked life (P6S-18): the reap answers once,
     * the code and the signal stay on the record for the diag */

    unsigned reaped : 1;
    uint64_t reap_code;
    char     reap_signal[24];

    /* the output ring of the parked life (the drop-oldest on full) */

    u_char ring[S3_SSH3_PARK_RING_SIZE];
    size_t ring_head; /* the read position */
    size_t ring_len;

    time_t     parked_at;
    s3_event_t park_timer; /* the periodic drain */
    unsigned   used : 1;
};

static s3_ssh3_session_park_t **s3_park_table;
static unsigned                 s3_park_max;
static unsigned                 s3_park_lifetime;
static unsigned                 s3_park_count;

static void s3_park_kill_locked(s3_ssh3_session_park_t *p);
static void s3_park_drain_cb(void *ctx);
static void s3_park_ring_append(s3_ssh3_session_park_t *p, const u_char *buf, size_t len);
static int  s3_park_token_eq(const char *a, const char *b);

unsigned
s3_ssh3_session_park_max(void)
{
    return s3_park_max;
}

void
s3_ssh3_session_park_setup(unsigned max, unsigned lifetime_sec)
{
    s3_park_lifetime = lifetime_sec;

    if (max == s3_park_max) {
        return;
    }

    /* the live records die on any re-setup (the tests and the daemon
     * reload shape); the production rides one setup at the main - the
     * reload loss rides the operator's stderr once (P6S-19) */

    if (s3_park_table != NULL) {
        unsigned i, live = 0;

        for (i = 0; i < s3_park_max; i++) {

            if (s3_park_table[i] != NULL) {
                live++;
                s3_park_kill_locked(s3_park_table[i]);
            }
        }

        if (live > 0) {
            s3_log_error(S3_LOG_WARN, &s3_stderr_log, 0,
                         "the park re-setup killed %u live parked sessions", live);
        }

        free(s3_park_table);
        s3_park_table = NULL;
        s3_park_count = 0;
    }

    s3_park_max = max;

    if (s3_park_max > 0) {
        s3_park_table = calloc(s3_park_max, sizeof(s3_ssh3_session_park_t *));
    }
}

unsigned
s3_ssh3_session_park_count(void)
{
    return s3_park_count;
}

/*
 * the parked pump callback of the session watchdog: the reap timer
 * of the module re-arms itself through this callback and the ring
 * holds the shell output for the re-attach replay (the fresh event
 * timer of the first shape never expired in the daemon context)
 */

static void
s3_park_drain_cb(void *ctx)
{
    s3_ssh3_session_park_t *p = ctx;

    s3_ssh3_session_park_drain(p);
}

/* the token compare of the fixed 32-hex shape: the constant-time
 * walk of both tails (P6S-15 - the strcmp shortcut leaks the match
 * length to a timed attach probe); the caller token of another
 * length mismatches before the walk - the stored token rides the
 * fixed shape since the add gate, the caller's own strlen is no
 * oracle */

static int
s3_park_token_eq(const char *a, const char *b)
{
    unsigned d = 0;
    size_t   i;

    if (strlen(a) != S3_SSH3_PARK_TOKEN_LEN || strlen(b) != S3_SSH3_PARK_TOKEN_LEN) {
        return 0;
    }

    for (i = 0; i < S3_SSH3_PARK_TOKEN_LEN; i++) {
        d |= (unsigned)(u_char)a[i] ^ (unsigned)(u_char)b[i];
    }

    return d == 0;
}

/* the ring append, the drop-oldest on the full ring */

static void
s3_park_ring_append(s3_ssh3_session_park_t *p, const u_char *buf, size_t len)
{
    size_t k;

    if (len >= sizeof(p->ring)) {
        len = sizeof(p->ring);
    }

    if (p->ring_len + len > sizeof(p->ring)) {
        size_t drop = p->ring_len + len - sizeof(p->ring);

        p->ring_head = (p->ring_head + drop) % sizeof(p->ring);
        p->ring_len -= drop;
    }

    for (k = 0; k < len; k++) {
        p->ring[(p->ring_head + p->ring_len) % sizeof(p->ring)] = buf[k];
        p->ring_len++;
    }
}

static void
s3_park_kill_locked(s3_ssh3_session_park_t *p)
{
    s3_ssh3_session_srv_t *s = p->sess;

    if (s != NULL) {

        s->pump_cb = NULL;
        s->pump_ctx = NULL;

        s3_ssh3_session_srv_unwatch(s);

        /* the slot ends with the child: the expired, the evicted and
         * the teardown-drained records ride the same funnel */

        s3_ssh3_session_srv_utmp_end(s);

        /* the pam session ends with the holder pool (the item 17) */

        s3_ssh3_session_srv_pam_end(s);

        if (s->pid > 0) {
            (void)kill((pid_t)s->pid, SIGKILL);
            (void)waitpid((pid_t)s->pid, NULL, 0);
        }

        /*
         * the fd close of the killed parking (the PASS-7 P7S-08
         * finding): the pty master and the pipe ends stayed open on
         * every kill - the reap funnel closed them, the park funnel
         * rides the same close after the reaping
         */

        s3_ssh3_session_srv_close_fds(s);
    }

    if (p->sess_pool != NULL) {
        s3_destroy_pool(p->sess_pool);
    }

    free(p);
}

s3_ssh3_session_park_t *
s3_ssh3_session_park_add(s3_pool_t *watch_pool, s3_log_t *log, s3_pool_t *sess_pool,
                         s3_ssh3_session_srv_t *sess, const char *user, const char *token,
                         const char *agent_path, s3_uint_t compress_alg, time_t now)
{
    s3_ssh3_session_park_t *p, *victim = NULL;
    unsigned                i, victim_age = 0;

    if (s3_park_max == 0 || s3_park_table == NULL || sess_pool == NULL || sess == NULL ||
        user == NULL || token == NULL) {
        return NULL;
    }

    /* the identity and the token are the attach keys (P6S-16): the
     * unrepresentable shapes refuse the record whole - the truncated
     * user of a 127-char prefix would attach foreign, the token rides
     * the fixed 32-hex of the daemon generator */

    if (strlen(token) != S3_SSH3_PARK_TOKEN_LEN || strlen(user) >= S3_PARK_USER_MAX) {
        return NULL;
    }

    s3_ssh3_session_park_sweep(now);

    if (s3_park_count >= s3_park_max) {

        /* the oldest record dies for the fresh entry */

        for (i = 0; i < s3_park_max; i++) {
            if (s3_park_table[i] == NULL) {
                continue;
            }

            if (victim == NULL || (unsigned)s3_park_table[i]->parked_at < victim_age) {
                victim_age = (unsigned)s3_park_table[i]->parked_at;
                victim = s3_park_table[i];
            }
        }

        if (victim == NULL) {
            return NULL;
        }

        s3_park_kill_locked(victim);
        s3_park_count--;

        for (i = 0; i < s3_park_max; i++) {
            if (s3_park_table[i] == victim) {
                s3_park_table[i] = NULL;
                break;
            }
        }
    }

    p = calloc(1, sizeof(s3_ssh3_session_park_t));

    if (p == NULL) {
        return NULL;
    }

    memcpy(p->user, user, strlen(user) + 1);
    memcpy(p->token, token, S3_SSH3_PARK_TOKEN_LEN + 1);
    p->compress_alg = compress_alg;
    p->sess_pool = sess_pool;
    p->sess = sess;

    if (agent_path != NULL && agent_path[0] != '\0') {

        /* the truncated agent socket lands a dead socket on the
         * re-attach - the operator learns it (P6S-16) */

        if (strlen(agent_path) >= sizeof(p->agent_path)) {
            s3_log_error(S3_LOG_WARN, log, 0,
                         "the agent path exceeds the park record, the re-attach agent rides lost");
        }

        strncpy(p->agent_path, agent_path, sizeof(p->agent_path) - 1);
    }

    p->parked_at = now;
    p->used = 1;

    (void)watch_pool;

    /*
     * the parked drain takes the seat of the old channel pump: the
     * reap watchdog of the module (100 ms, re-arms itself through
     * the callback) keeps draining the pty into the ring - the
     * markers of the parked shell hold for the re-attach replay
     */

    sess->pump_cb = s3_park_drain_cb;
    sess->pump_ctx = p;

    for (i = 0; i < s3_park_max; i++) {

        if (s3_park_table[i] != NULL) {
            continue;
        }

        s3_park_table[i] = p;
        s3_park_count++;

        /* the session watch stays alive across the park: the fd
         * readiness wakes the parked drain (and the reap watchdog
         * ticks as the backstop) */

        s3_ssh3_session_park_drain(p);

        return p;
    }

    free(p);

    return NULL;
}

void
s3_ssh3_session_park_sweep(time_t now)
{
    unsigned i;

    if (s3_park_table == NULL) {
        return;
    }

    for (i = 0; i < s3_park_max; i++) {

        s3_ssh3_session_park_t *p = s3_park_table[i];

        if (p == NULL) {
            continue;
        }

        if ((unsigned long)now >= (unsigned long)p->parked_at + s3_park_lifetime) {
            s3_park_table[i] = NULL;
            s3_park_count--;
            s3_park_kill_locked(p);
        }
    }
}

s3_ssh3_session_park_t *
s3_ssh3_session_park_find(const char *user, const char *token, time_t now)
{
    unsigned i;

    /* the NULL user is the legitimate token-only lookup (the
     * ghost-identity sessions run under the daemon identity) */

    if (s3_park_table == NULL || token == NULL) {
        return NULL;
    }

    s3_ssh3_session_park_sweep(now);

    for (i = 0; i < s3_park_max; i++) {

        s3_ssh3_session_park_t *p = s3_park_table[i];

        if (p == NULL) {
            continue;
        }

        if (getenv("S3_PARK_DIAG") != NULL) {

            /* the token values stay out of the log (P6A-10): the
             * identity and the lengths carry the attach diag */

            fprintf(stderr,
                    "PARK-DIAG find rec-user=%s rec-token-len=%zu vs user=%s"
                    " token-len=%zu reaped=%u code=%llu signal=%s\n",
                    p->user, strlen(p->token), user != NULL ? user : "NULL",
                    token != NULL ? strlen(token) : 0, p->reaped, (unsigned long long)p->reap_code,
                    p->reap_signal);
            fflush(stderr);
        }

        /* the strict identity (P6S-15): the empty-user record (the
         * ghost identity of the daemon) answers the token-only lookup
         * alone - the named user never grabs the foreign slot on a
         * guessed or stolen token */

        if (s3_park_token_eq(p->token, token) &&
            ((user == NULL && p->user[0] == '\0') ||
             (user != NULL && p->user[0] != '\0' && strcmp(p->user, user) == 0))) {
            return p;
        }
    }

    return NULL;
}

void
s3_ssh3_session_park_take(s3_ssh3_session_park_t *p, s3_pool_t **sess_pool,
                          s3_ssh3_session_srv_t **sess, char *agent_path, size_t agent_cap,
                          s3_uint_t *compress_alg)
{
    unsigned i;

    /* the parked drain stops: the timer dies, the attaching channel
     * re-arms the fd watches of the live pump */

    if (p->sess != NULL) {
        p->sess->pump_cb = NULL;
        p->sess->pump_ctx = NULL;
    }

    *sess_pool = p->sess_pool;
    *sess = p->sess;
    *compress_alg = p->compress_alg;

    if (agent_path != NULL && agent_cap > 0) {
        strncpy(agent_path, p->agent_path, agent_cap - 1);
        agent_path[agent_cap - 1] = '\0';
    }

    if (s3_park_table != NULL) {

        for (i = 0; i < s3_park_max; i++) {

            if (s3_park_table[i] == p) {
                s3_park_table[i] = NULL;
                break;
            }
        }
    }

    if (s3_park_count > 0) {
        s3_park_count--;
    }

    free(p);
}

void
s3_ssh3_session_park_drain(s3_ssh3_session_park_t *p)
{
    s3_ssh3_session_srv_t *s = p->sess;
    u_char                 buf[4096];
    ssize_t                r, e;
    uint64_t               code;
    s3_str_t               name;
    unsigned               core;

    if (s == NULL) {
        return;
    }

    for (;;) {

        /* the stdout rides the ring before the stderr read (P6S-14):
         * the shared scratch of the two reads overwrote the stdout
         * bytes - the ring carried the stderr twice and the stdout
         * never landed */

        r = s3_ssh3_session_srv_read_output(s, buf, sizeof(buf));

        if (r > 0) {
            s3_park_ring_append(p, buf, (size_t)r);
        }

        /* the stderr pipe of the pipe-shaped sessions (the exec runs
         * without a pty) drains into the same ring */

        e = s3_ssh3_session_srv_read_stderr(s, buf, sizeof(buf));

        if (e > 0) {
            s3_park_ring_append(p, buf, (size_t)e);
        }

        if (getenv("S3_PARK_DIAG") != NULL) {
            fprintf(stderr, "PARK-DIAG drain r=%zd e=%zd\n", r, e);
            fflush(stderr);
        }

        if (r <= 0) {
            break;
        }
    }

    /* the parked child may exit while parked: the verdict rides the
     * re-attach pump pass, the fds close here; the code and the
     * signal stay on the record for the diag (P6S-18) */

    if (s3_ssh3_session_srv_reap(s, &code, &name, &core) == S3_OK) {
        s->exited = 1;

        p->reaped = 1;
        p->reap_code = code;
        snprintf(
            p->reap_signal, sizeof(p->reap_signal), "%.*s",
            (int)(name.len < sizeof(p->reap_signal) - 1 ? name.len : sizeof(p->reap_signal) - 1),
            name.data != NULL ? (const char *)name.data : "");
    }
}

size_t
s3_ssh3_session_park_ring_take(s3_ssh3_session_park_t *p, u_char *out, size_t cap)
{
    size_t n = p->ring_len < cap ? p->ring_len : cap;
    size_t i;

    for (i = 0; i < n; i++) {
        out[i] = p->ring[(p->ring_head + i) % sizeof(p->ring)];
    }

    p->ring_head = (p->ring_head + n) % sizeof(p->ring);
    p->ring_len -= n;

    return n;
}

s3_pool_t *
s3_ssh3_session_park_pool(s3_ssh3_session_park_t *p)
{
    return p->sess_pool;
}

void
s3_ssh3_session_park_kill(s3_ssh3_session_park_t *p)
{
    unsigned i;

    if (s3_park_table != NULL) {

        for (i = 0; i < s3_park_max; i++) {

            if (s3_park_table[i] == p) {
                s3_park_table[i] = NULL;
                break;
            }
        }
    }

    if (s3_park_count > 0) {
        s3_park_count--;
    }

    s3_park_kill_locked(p);
}

void
s3_ssh3_session_park_teardown(void)
{
    unsigned i;

    if (s3_park_table == NULL) {
        return;
    }

    for (i = 0; i < s3_park_max; i++) {

        if (s3_park_table[i] != NULL) {
            s3_park_kill_locked(s3_park_table[i]);
            s3_park_table[i] = NULL;
        }
    }

    s3_park_count = 0;
}

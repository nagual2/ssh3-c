/*
 * Copyright (C) 2026 the ssh3-c authors
 */

/*
 * the utmp/wtmp session accounting (the backlogged item 16): the
 * glibc utmpx surface over the redirected paths - the login writes
 * the USER_PROCESS record the way agetty/sshd do (the bare line
 * without the /dev/ prefix, the slot id from the last component's
 * tail, the pid of the child), the logout rewrites the slot to the
 * DEAD_PROCESS only for its own pid (P7S-01 - a reused line never
 * kills a live record), the startup sweep flips the records whose
 * pid no longer exists (the crash tails).  the writability rides
 * the writer's own open - the permission/absence walls decline the
 * leg as "accounting off" with a one-time operator warn (P7S-03,
 * no access() probe in between).  the non-glibc legs (musl: alpine,
 * openwrt) keep no utmp database - the module compiles to the
 * honest decline stub there
 */

#define _XOPEN_SOURCE   700
#define _DEFAULT_SOURCE 1

#include <s3_core.h>

#include <s3_ssh3_utmp.h>

#if defined(__GLIBC__)

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

#include <sys/time.h>
#include <unistd.h>
#include <utmp.h>
#include <utmpx.h>

/* the database paths: the explicit override wins over the env hooks,
 * the env hooks win over the system defaults */

static char s3_utmp_db_file[1024];
static char s3_utmp_wt_file[1024];

/* the run-time switch of the accounting (the item 18): the default
 * rides on, the admin knob turns the probes, the writes and the
 * startup sweep off on the hosts where the accounting is known dead */

static unsigned s3_utmp_on = 1;
static unsigned s3_utmp_warned = 0;

/* the write verdict (P7S-03): the access() probe is gone - the
 * effective-uid open inside the writer is the only truth (no
 * probe-to-write race, no real-vs-effective split); the permission
 * and absence walls decline the leg as "the accounting is off" and
 * warn the operator once, the rest stays a real error */

static s3_int_t
s3_utmp_write_fail(int err)
{
    if (err == EACCES || err == EPERM || err == EROFS || err == ENOENT || err == ENOTDIR) {

        if (!s3_utmp_warned) {
            s3_utmp_warned = 1;

            s3_log_error(S3_LOG_WARN, &s3_stderr_log, err,
                         "utmp/wtmp not writable, the session accounting stays off");
        }

        return S3_DECLINED;
    }

    return S3_ERROR;
}

void
s3_ssh3_utmp_enabled(unsigned on)
{
    s3_utmp_on = on;
}

static const char *
s3_utmp_db_path(void)
{
    const char *env;

    if (s3_utmp_db_file[0] != '\0') {
        return s3_utmp_db_file;
    }

    /* the env hooks are the test and dev legs (P7S-04): the
     * privileged daemon never takes the write paths from the
     * environment - the redirect of the root-owned records to an
     * env-chosen file is the escalation surface; the too-long value
     * is refused whole (the silent snprintf truncation is gone) */

    if (geteuid() != 0) {

        env = getenv("S3_UTMP_PATH");

        if (env != NULL && strlen(env) < sizeof(s3_utmp_db_file)) {
            snprintf(s3_utmp_db_file, sizeof(s3_utmp_db_file), "%s", env);
        }
    }

    if (s3_utmp_db_file[0] == '\0') {
        snprintf(s3_utmp_db_file, sizeof(s3_utmp_db_file), "%s", "/var/run/utmp");
    }

    return s3_utmp_db_file;
}

static const char *
s3_utmp_wt_path(void)
{
    const char *env;

    if (s3_utmp_wt_file[0] != '\0') {
        return s3_utmp_wt_file;
    }

    /* the same env-hook gate as the database path above (P7S-04) */

    if (geteuid() != 0) {

        env = getenv("S3_WTMP_PATH");

        if (env != NULL && strlen(env) < sizeof(s3_utmp_wt_file)) {
            snprintf(s3_utmp_wt_file, sizeof(s3_utmp_wt_file), "%s", env);
        }
    }

    if (s3_utmp_wt_file[0] == '\0') {
        snprintf(s3_utmp_wt_file, sizeof(s3_utmp_wt_file), "%s", "/var/log/wtmp");
    }

    return s3_utmp_wt_file;
}

/* the bare line: the /dev/ prefix drops ("pts/N" for the slot) */

static void
s3_utmp_line_of(const char *tty, char *line, size_t size)
{
    if (strncmp(tty, "/dev/", 5) == 0) {
        tty += 5;
    }

    snprintf(line, size, "%s", tty);
}

/* the slot id: the last component's tail of four - the sshd/agetty
 * convention ("pts/7" ids as "7"); the whole-line tail made "ts/7"
 * and split the slots from the host writers (P7S-02) */

static void
s3_utmp_id_of(const char *line, char *id)
{
    const char *comp;
    size_t      len;

    memset(id, 0, 5);

    comp = strrchr(line, '/');
    comp = (comp != NULL) ? comp + 1 : line;

    len = strlen(comp);

    if (len >= 4) {
        memcpy(id, comp + len - 4, 4);

    } else if (len > 0) {
        memcpy(id, comp, len);
    }
}

/* the record: the identity fields zeroed first, the clock last */

static void
s3_utmp_fill(struct utmpx *u, int type, const char *line, int pid, const char *user,
             const char *host)
{
    struct timeval tv;
    char           id[5];

    memset(u, 0, sizeof(*u));

    s3_utmp_id_of(line, id);
    memcpy(u->ut_id, id, sizeof(u->ut_id));

    snprintf(u->ut_line, sizeof(u->ut_line), "%s", line);

    u->ut_type = type;
    u->ut_pid = pid;

    if (user != NULL) {
        snprintf(u->ut_user, sizeof(u->ut_user), "%s", user);
    }

    if (host != NULL) {

        /* the host arrives from the un-terminated text buffers of the
         * os layer: only the printable bytes ride into the record,
         * the first control byte ends the string - the stack garbage
         * behind the text never reaches utmp */

        size_t i = 0;

        for (; host[i] != '\0' && i < sizeof(u->ut_host) - 1; i++) {

            if ((unsigned char)host[i] < 0x20 || (unsigned char)host[i] > 0x7e) {
                break;
            }

            u->ut_host[i] = host[i];
        }

        u->ut_host[i] = '\0';
    }

    (void)gettimeofday(&tv, NULL);

    u->ut_tv.tv_sec = tv.tv_sec;
    u->ut_tv.tv_usec = tv.tv_usec;
}

s3_int_t
s3_ssh3_utmp_login(const char *user, const char *tty_name, int pid, const char *host)
{
    struct utmpx u;
    char         line[sizeof(u.ut_line)];
    const char  *db, *wt;
    int          err;

    /* the run-time switch of the item 18 rides first: the off keeps
     * the probes, the writes and the warn away entirely */

    if (!s3_utmp_on) {
        return S3_DECLINED;
    }

    if (user == NULL || *user == '\0' || tty_name == NULL || *tty_name == '\0' || pid <= 0) {
        return S3_DECLINED;
    }

    db = s3_utmp_db_path();
    wt = s3_utmp_wt_path();

    s3_utmp_line_of(tty_name, line, sizeof(line));
    s3_utmp_fill(&u, USER_PROCESS, line, pid, user, host != NULL ? host : "");

    if (utmpxname(db) != 0) {
        return S3_ERROR;
    }

    setutxent();

    if (pututxline(&u) == NULL) {
        err = errno;
        endutxent();
        return s3_utmp_write_fail(err);
    }

    endutxent();

    /*
     * the wtmp verdict (P8S-11): updwtmpx answers void - the open
     * probe classifies the permission wall for the one-time warn and
     * never for the policy (the utmp slot above carries the verdict,
     * the login stays S3_OK; the probe gates no decision, so the
     * P7S-03 probe concern stays out)
     */

    {
        int wfd = open(wt, O_WRONLY | O_APPEND);

        if (wfd < 0) {
            (void)s3_utmp_write_fail(errno);
        } else {
            (void)close(wfd);
        }
    }

    updwtmpx(wt, &u);

    return S3_OK;
}

s3_int_t
s3_ssh3_utmp_logout(const char *tty_line, int pid)
{
    struct utmpx   probe;
    struct utmpx   dead;
    struct utmpx  *found;
    struct timeval tv;
    char           line[sizeof(probe.ut_line)];
    const char    *db, *wt;
    int            err;

    if (!s3_utmp_on) {
        return S3_DECLINED;
    }

    if (pid <= 0 || tty_line == NULL || *tty_line == '\0') {
        return S3_DECLINED;
    }

    db = s3_utmp_db_path();
    wt = s3_utmp_wt_path();

    s3_utmp_line_of(tty_line, line, sizeof(line));

    memset(&probe, 0, sizeof(probe));

    probe.ut_type = USER_PROCESS;
    snprintf(probe.ut_line, sizeof(probe.ut_line), "%s", line);

    if (utmpxname(db) != 0) {
        return S3_ERROR;
    }

    setutxent();

    found = getutxline(&probe);

    if (found == NULL) {
        endutxent();
        return S3_DECLINED;
    }

    /* the pid gate (P7S-01): the line could be reused by another
     * writer - flipping a foreign slot kills a live record; the pid
     * is a dead parameter no more */

    if (found->ut_pid != pid) {
        endutxent();
        return S3_DECLINED;
    }

    /* the found record flips in place (the byte copy keeps the id and
     * the line exactly as stored - the pututxline seek matches the
     * slot), the identity zeroes, the clock moves to now */

    dead = *found;

    dead.ut_type = DEAD_PROCESS;

    s3_memzero(dead.ut_user, sizeof(dead.ut_user));
    s3_memzero(dead.ut_host, sizeof(dead.ut_host));
    s3_memzero(dead.ut_addr_v6, sizeof(dead.ut_addr_v6));

    (void)gettimeofday(&tv, NULL);

    dead.ut_tv.tv_sec = tv.tv_sec;
    dead.ut_tv.tv_usec = tv.tv_usec;

    if (pututxline(&dead) == NULL) {
        err = errno;
        endutxent();
        return s3_utmp_write_fail(err);
    }

    endutxent();

    updwtmpx(wt, &dead);

    return S3_OK;
}

s3_int_t
s3_ssh3_utmp_sweep(void)
{
    struct utmpx   probe;
    struct utmpx   dead;
    struct utmpx  *u;
    struct timeval tv;
    const char    *db, *wt;
    int            n = 0, i, cleaned = 0, err;

    /* the collected dead slots: the line and the pid together - the
     * second pass flips only the record the first pass saw (the line
     * could be rewritten by a live writer between the passes) */

    struct {
        char line[32];
        int  pid;
    } slots[64];

    if (!s3_utmp_on) {
        return S3_DECLINED;
    }

    db = s3_utmp_db_path();
    wt = s3_utmp_wt_path();

    /* the first pass collects the dead pids, the second rewrites the
     * slots one by one - the pututxline seek never mixes with the
     * getutxent iteration */

    if (utmpxname(db) != 0) {
        return S3_ERROR;
    }

    setutxent();

    while (n < 64 && (u = getutxent()) != NULL) {

        if (u->ut_type != USER_PROCESS || u->ut_pid <= 0 || strncmp(u->ut_line, "pts/", 4) != 0) {
            continue;
        }

        if (kill((pid_t)u->ut_pid, 0) == 0 || errno != ESRCH) {
            continue;
        }

        snprintf(slots[n].line, sizeof(slots[n].line), "%s", u->ut_line);
        slots[n].pid = u->ut_pid;
        n++;
    }

    endutxent();

    for (i = 0; i < n; i++) {

        memset(&probe, 0, sizeof(probe));

        probe.ut_type = USER_PROCESS;
        memcpy(probe.ut_line, slots[i].line, sizeof(probe.ut_line));

        if (utmpxname(db) != 0) {
            return cleaned > 0 ? cleaned : S3_ERROR;
        }

        setutxent();

        u = getutxline(&probe);

        if (u == NULL) {
            endutxent();
            continue;
        }

        /* the pid gate again (P7S-01): the record the first pass saw
         * could be gone - the rewritten slot of a live writer stays */

        if (u->ut_pid != slots[i].pid) {
            endutxent();
            continue;
        }

        /* the found record flips in place: the byte copy keeps the id
         * and the line exactly as stored, the pututxline seek matches
         * the slot of a foreign writer too (the odd id of a foreign
         * seed rewrites instead of appending) */

        dead = *u;

        dead.ut_type = DEAD_PROCESS;

        s3_memzero(dead.ut_user, sizeof(dead.ut_user));
        s3_memzero(dead.ut_host, sizeof(dead.ut_host));
        s3_memzero(dead.ut_addr_v6, sizeof(dead.ut_addr_v6));

        (void)gettimeofday(&tv, NULL);

        dead.ut_tv.tv_sec = tv.tv_sec;
        dead.ut_tv.tv_usec = tv.tv_usec;

        if (pututxline(&dead) != NULL) {
            cleaned++;
            updwtmpx(wt, &dead);

        } else {
            err = errno;
            (void)s3_utmp_write_fail(err);
        }

        endutxent();
    }

    return cleaned;
}

void
s3_ssh3_utmp_paths(const char *utmp, const char *wtmp)
{
    if (utmp != NULL) {
        snprintf(s3_utmp_db_file, sizeof(s3_utmp_db_file), "%s", utmp);
    }

    if (wtmp != NULL) {
        snprintf(s3_utmp_wt_file, sizeof(s3_utmp_wt_file), "%s", wtmp);
    }
}

s3_int_t
s3_ssh3_utmp_infra_present(void)
{
    struct stat st;

    /* the infrastructure is present when either database file exists
     * on the host: the write path may work there (the writable or the
     * group fix rides), the absent both - the utmp-less shape (the
     * systemd builds without utmp, the musl legs) */

    if (stat(s3_utmp_db_path(), &st) == 0 || stat(s3_utmp_wt_path(), &st) == 0) {
        return S3_OK;
    }

    return S3_DECLINED;
}

#else /* the non-glibc legs: the honest decline stub */

s3_int_t
s3_ssh3_utmp_login(const char *user, const char *tty_name, int pid, const char *host)
{
    (void)user;
    (void)tty_name;
    (void)pid;
    (void)host;

    return S3_DECLINED;
}

s3_int_t
s3_ssh3_utmp_logout(const char *tty_line, int pid)
{
    (void)tty_line;
    (void)pid;

    return S3_DECLINED;
}

s3_int_t
s3_ssh3_utmp_sweep(void)
{
    return S3_DECLINED;
}

void
s3_ssh3_utmp_paths(const char *utmp, const char *wtmp)
{
    (void)utmp;
    (void)wtmp;
}

s3_int_t
s3_ssh3_utmp_infra_present(void)
{
    return S3_DECLINED;
}

void
s3_ssh3_utmp_enabled(unsigned on)
{
    (void)on;
}

#endif

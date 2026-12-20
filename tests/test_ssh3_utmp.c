/*
 * Copyright (C) 2026 the ssh3-c authors
 */

/*
 * the utmp/wtmp session accounting units (the backlogged item 16):
 * the login round-trip over the redirected paths (the USER_PROCESS
 * record in utmp with the user/line/id/pid/host fields, the wtmp
 * append), the logout rewrite to the DEAD_PROCESS, the unknown-line
 * decline, the dead-pid sweep that spares the live neighbour and the
 * unwritable-path decline
 */

#include <stdio.h>
#include <string.h>

#include <fcntl.h>
#include <signal.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <utmpx.h>

#include <s3_core.h>
#include <s3_ssh3_utmp.h>
#include "s3_test.h"

#if defined(__GLIBC__)

static char s_utmp_path[256];
static char s_wtmp_path[256];

/* the temp pair: the empty files exist so the W_OK probe passes */

static void
s3_utmp_make_paths(void)
{
    char utmp[] = "/tmp/ssh3_utmp_test_XXXXXX";
    char wtmp[] = "/tmp/ssh3_utmp_test_XXXXXX";
    int  utmp_fd, wtmp_fd;

    utmp_fd = mkstemp(utmp);
    S3_ASSERT(utmp_fd >= 0);

    if (utmp_fd >= 0) {
        (void)close(utmp_fd);
    }

    wtmp_fd = mkstemp(wtmp);
    S3_ASSERT(wtmp_fd >= 0);

    if (wtmp_fd >= 0) {
        (void)close(wtmp_fd);
    }

    snprintf(s_utmp_path, sizeof(s_utmp_path), "%s", utmp);
    snprintf(s_wtmp_path, sizeof(s_wtmp_path), "%s", wtmp);

    s3_ssh3_utmp_paths(s_utmp_path, s_wtmp_path);
}

static void
s3_utmp_drop_paths(void)
{
    (void)unlink(s_utmp_path);
    (void)unlink(s_wtmp_path);
}

/* the record scan: the first entry of the type on the line, NULL absent */

static struct utmpx *
s3_utmp_find(int type, const char *path, const char *line, struct utmpx *out)
{
    struct utmpx *u;

    if (utmpxname(path) != 0) {
        return NULL;
    }

    setutxent();

    while ((u = getutxent()) != NULL) {

        if (u->ut_type == type && strncmp(u->ut_line, line, sizeof(u->ut_line)) == 0) {
            *out = *u;
            endutxent();
            return out;
        }
    }

    endutxent();

    return NULL;
}

static int
s3_utmp_count(const char *path)
{
    struct utmpx *u;
    int           n = 0;

    if (utmpxname(path) != 0) {
        return -1;
    }

    setutxent();

    while ((u = getutxent()) != NULL) {
        n++;
    }

    endutxent();

    return n;
}

/* the fork helpers: one exited child (the dead pid), one paused one */

static pid_t
s3_utmp_dead_pid(void)
{
    pid_t pid = fork();

    if (pid == 0) {
        _exit(0);
    }

    if (pid > 0) {
        (void)waitpid(pid, NULL, 0);
    }

    return pid;
}

static pid_t
s3_utmp_live_pid(void)
{
    pid_t pid = fork();

    if (pid == 0) {

        for (;;) {
            (void)pause();
        }
    }

    return pid;
}

/* the fake USER_PROCESS record straight into the redirected database */

static void
s3_utmp_seed(const char *path, const char *line, int pid)
{
    struct utmpx u;

    memset(&u, 0, sizeof(u));

    u.ut_type = USER_PROCESS;
    u.ut_pid = pid;

    snprintf(u.ut_line, sizeof(u.ut_line), "%s", line);
    memcpy(u.ut_id, line + strlen(line) - 4, 4);
    snprintf(u.ut_user, sizeof(u.ut_user), "seed");

    if (utmpxname(path) != 0) {
        return;
    }

    setutxent();
    (void)pututxline(&u);
    endutxent();
}

#endif /* the glibc runner of the helpers above */

int
test_ssh3_utmp(void)
{
#if !defined(__GLIBC__)

    /* the musl legs keep no utmp database: the stub declines, the
     * lifecycle legs ride the glibc runner */

    printf("SKIP (non-glibc)\n");

    /* the counter rides the return: the static of the test header
     * stays referenced on the musl runner too (the unused-variable
     * tripwire of -Werror) */

    return s3_test_failures;

#else

    struct utmpx  u;
    struct utmpx *hit;
    pid_t         dead, live;
    int           n;

    s3_utmp_make_paths();

    /* the login: the USER_PROCESS record rides utmp with the fields */

    S3_ASSERT(s3_ssh3_utmp_login("max", "/dev/pts/7", 4242, "192.0.2.10:4433") == S3_OK);

    hit = s3_utmp_find(USER_PROCESS, s_utmp_path, "pts/7", &u);
    S3_ASSERT(hit != NULL);

    if (hit != NULL) {
        S3_ASSERT(u.ut_pid == 4242);
        S3_ASSERT(strncmp(u.ut_user, "max", sizeof(u.ut_user)) == 0);
        S3_ASSERT(strncmp(u.ut_host, "192.0.2.10:4433", sizeof(u.ut_host)) == 0);
        S3_ASSERT(memcmp(u.ut_id, "ts/7", 4) == 0);
    }

    S3_ASSERT(s3_utmp_count(s_wtmp_path) == 1);

    /* the logout: the same slot flips to the DEAD_PROCESS, wtmp appends */

    S3_ASSERT(s3_ssh3_utmp_logout("pts/7", 4242) == S3_OK);

    hit = s3_utmp_find(DEAD_PROCESS, s_utmp_path, "pts/7", &u);
    S3_ASSERT(hit != NULL);

    if (hit != NULL) {
        S3_ASSERT(u.ut_user[0] == '\0');
        S3_ASSERT(u.ut_host[0] == '\0');
    }

    S3_ASSERT(s3_utmp_count(s_wtmp_path) == 2);

    /* the unknown line: nothing to clean, no writes */

    n = s3_utmp_count(s_wtmp_path);

    S3_ASSERT(s3_ssh3_utmp_logout("pts/99", 99) == S3_DECLINED);
    S3_ASSERT(s3_utmp_count(s_wtmp_path) == n);

    /* the host sanity: the control bytes of the un-terminated os
     * text buffers never reach the record - the string ends at the
     * first byte outside the printable range */

    S3_ASSERT(s3_ssh3_utmp_login("max", "pts/8", 4243, "192.0.2.9:999\x02junk") == S3_OK);

    hit = s3_utmp_find(USER_PROCESS, s_utmp_path, "pts/8", &u);
    S3_ASSERT(hit != NULL);

    if (hit != NULL) {
        S3_ASSERT(strncmp(u.ut_host, "192.0.2.9:999", 13) == 0);
        S3_ASSERT(u.ut_host[13] == '\0');
    }

    /* the sweep: the dead neighbour flips, the live one stays */

    dead = s3_utmp_dead_pid();
    live = s3_utmp_live_pid();

    s3_utmp_seed(s_utmp_path, "pts/3", (int)dead);
    s3_utmp_seed(s_utmp_path, "pts/4", (int)live);

    S3_ASSERT(s3_ssh3_utmp_sweep() >= 1);

    hit = s3_utmp_find(DEAD_PROCESS, s_utmp_path, "pts/3", &u);
    S3_ASSERT(hit != NULL);

    hit = s3_utmp_find(USER_PROCESS, s_utmp_path, "pts/4", &u);
    S3_ASSERT(hit != NULL);

    (void)kill(live, SIGKILL);
    (void)waitpid(live, NULL, 0);

    /* the unwritable path: the decline, no crash */

    s3_ssh3_utmp_paths("/nonexistent-ssh3-utmp-dir/utmp", s_wtmp_path);

    S3_ASSERT(s3_ssh3_utmp_login("u", "pts/5", 1, "") == S3_DECLINED);

    s3_utmp_drop_paths();

    /* the host classification of the item 18: the fixture files
       exist - the infrastructure present; the absent pair - the
       utmp-less shape (the systemd builds without utmp, the musl
       legs) */

    s3_utmp_make_paths();

    S3_ASSERT(s3_ssh3_utmp_infra_present() == S3_OK);

    s3_ssh3_utmp_paths("/nonexistent-ssh3-utmp-dir/utmp", "/nonexistent-ssh3-utmp-dir/wtmp");

    S3_ASSERT(s3_ssh3_utmp_infra_present() == S3_DECLINED);

    s3_utmp_make_paths();

    /* the run-time switch of the item 18: the off skips the probes
       and the writes entirely (the explicit admin knob), the on
       restores the round-trip */

    s3_ssh3_utmp_enabled(0);

    S3_ASSERT(s3_ssh3_utmp_login("max", "/dev/pts/9", 4244, "192.0.2.10") == S3_DECLINED);
    S3_ASSERT(s3_ssh3_utmp_logout("pts/9", 4244) == S3_DECLINED);
    S3_ASSERT(s3_ssh3_utmp_sweep() == S3_DECLINED);

    n = s3_utmp_count(s_wtmp_path);

    S3_ASSERT(s3_ssh3_utmp_login("max", "/dev/pts/9", 4245, "192.0.2.10") == S3_DECLINED);
    S3_ASSERT(s3_utmp_count(s_wtmp_path) == n);

    s3_ssh3_utmp_enabled(1);

    S3_ASSERT(s3_ssh3_utmp_login("max", "/dev/pts/9", 4246, "192.0.2.10") == S3_OK);
    S3_ASSERT(s3_ssh3_utmp_logout("pts/9", 4246) == S3_OK);

    return s3_test_failures;

#endif /* the glibc runner */
}

S3_TEST_MAIN(test_ssh3_utmp)

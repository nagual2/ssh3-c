/*
 * Copyright (C) 2026 the ssh3-c authors
 */

/*
 * the PAM session registration (the backlogged item 17) - the host
 * libpam surface of the acct + the session steps, the sshd shape
 * minus the pam_authenticate (the auth stays ours): the forked
 * holder process keeps the pam handle alive for the whole session
 * and takes the session scope of pam_systemd onto itself - the
 * daemon never enters a session cgroup, so the session end cannot
 * kill it
 *
 * the pipes: the holder writes the verdict ("0" ok / "1" + the
 * pam_strerror tail) and sleeps on the command pipe; the end is the
 * command pipe close - the holder runs the pam_close_session in the
 * same process the open ran in (the pam state) and exits
 */

#if defined(S3_HAVE_PAM)

#include <s3_core.h>

#include <s3_ssh3_pam.h>

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <security/pam_appl.h>
#include <security/_pam_types.h>

#define S3_SSH3_PAM_END_GRACE_MS     2000
#define S3_SSH3_PAM_VERDICT_MS       10000
#define S3_SSH3_PAM_VERDICT_TOTAL_MS 12000
#define S3_SSH3_PAM_AUTH_TOTAL_MS    15000
#define S3_SSH3_PAM_KILL_GRACE_MS    1000

/* the cgroup path cap of the scope (the session-N.scope depth) */

#define S3_SSH3_PAM_SCOPE_MAX 160

/* the verdict pipe frame cap: the verdict byte + the pam env entries
 * + the scope path */

#define S3_SSH3_PAM_VERDICT_BUF 1024

struct s3_ssh3_pam_session_s {
    pid_t pid;   /* the holder child, the session scope leader */
    int   pidfd; /* the pidfd of the holder, -1 on the pre-5.3 kernels */
    int   cmd;   /* the command pipe write end, the close ends it */

    /* the pam env of the open ("NAME=VALUE"), the pool owns them */

    char **env;

    /* the logind session scope cgroup path, empty without the move */

    char scope[S3_SSH3_PAM_SCOPE_MAX];
};

/* the conversation: the acct + the session legs of our shape never
 * ask for the credentials (the auth stays ours), a prompt is the
 * misconfigured stack - refuse instead of hanging */

static int
s3_ssh3_pam_conv(int msgc, const struct pam_message **msg, struct pam_response **resp,
                 void *appdata)
{
    (void)msgc;
    (void)msg;
    (void)resp;
    (void)appdata;

    return PAM_CONV_ERR;
}

s3_int_t
s3_ssh3_pam_available(void)
{
    return 1;
}

/*
 * the conversation of the authenticate: the PAM_PROMPT_ECHO_OFF
 * prompt takes the password (the sshd shape of the password auth),
 * the info and the error texts (the faillock walls, the pam_echo of
 * the stacks) ride as the NULL responses - the strict single-message
 * gate used to PAM_CONV_ERR the whole stack on the first text line
 * (P8S-06); the echo prompts and the binary prompts are the
 * misconfigured stack - refuse instead of echoing secrets
 */

static int
s3_ssh3_pam_auth_conv(int msgc, const struct pam_message **msg, struct pam_response **resp,
                      void *appdata)
{
    const char          *password = appdata;
    struct pam_response *r;
    int                  i;

    if (msgc <= 0 || msg == NULL || resp == NULL || password == NULL) {
        return PAM_CONV_ERR;
    }

    r = calloc((size_t)msgc, sizeof(struct pam_response));

    if (r == NULL) {
        return PAM_BUF_ERR;
    }

    for (i = 0; i < msgc; i++) {

        if (msg[i] == NULL) {
            free(r);
            return PAM_CONV_ERR;
        }

        if (msg[i]->msg_style == PAM_PROMPT_ECHO_OFF) {

            r[i].resp = strdup(password);

            if (r[i].resp == NULL) {
                free(r);
                return PAM_BUF_ERR;
            }

        } else if (msg[i]->msg_style == PAM_TEXT_INFO || msg[i]->msg_style == PAM_ERROR_MSG) {
            r[i].resp = NULL;

        } else {
            free(r);
            return PAM_CONV_ERR;
        }
    }

    *resp = r;

    return PAM_SUCCESS;
}

s3_int_t
s3_ssh3_pam_service_present(const char *service)
{
    char path[256];
    int  n;

    n = snprintf(path, sizeof(path), "/etc/pam.d/%s",
                 service != NULL ? service : S3_SSH3_PAM_DEFAULT_SERVICE);

    /* the silent truncation used to probe a path nobody read
     * (P8S-07) - the too-long service is the absent config */

    if (n < 0 || (size_t)n >= sizeof(path)) {
        return 0;
    }

    return access(path, R_OK) == 0 ? 1 : 0;
}

/*
 * the bounded verdict wait of the auth child: the deadline covers
 * the read and the reap - the wedged backend (the networked acct of
 * the sssd leg) costs the call, never the daemon (P8S-03: the
 * blocking pam_authenticate used to ride the event loop whole).  the
 * frame is the verdict byte + the NUL-terminated text tail
 */

/*
 * the pidfd of the Linux 5.3+: the stable handle of the child,
 * poll-able like a descriptor (the termination rides POLLIN) and
 * immune to the pid reuse - the -1 answers the older kernels and the
 * callers keep their blocking shape there (P9S-01)
 */

static int
s3_ssh3_pam_pidfd_open(pid_t pid)
{
#ifdef SYS_pidfd_open
    return (int)syscall(SYS_pidfd_open, pid, 0);
#else
    (void)pid;
    return -1;
#endif
}

/* the final reap of the child that survived the SIGKILL: the pidfd
 * bounds the wait - the D-state shape that outlives the grace stays
 * unreaped and named (the fds and the memory die at the real exit;
 * the blocking waitpid of the old shape froze the loop forever) */

static void
s3_ssh3_pam_reap_killed(pid_t pid, int pfd)
{
    int status;

    if (pfd >= 0) {

        struct pollfd pf = {.fd = pfd, .events = POLLIN, .revents = 0};

        if (poll(&pf, 1, S3_SSH3_PAM_KILL_GRACE_MS) > 0 && (pf.revents & (POLLIN | POLLHUP)) != 0) {
            (void)waitpid(pid, &status, WNOHANG);
            return;
        }

        s3_log_error(S3_LOG_ALERT, &s3_stderr_log, 0,
                     "pam child %lld stays unreaped (the uninterruptible sleep)", (long long)pid);

        return;
    }

    (void)waitpid(pid, &status, 0);
}

static s3_int_t
s3_ssh3_pam_auth_wait(pid_t pid, int vfd, int pfd, char *errbuf, size_t errsz)
{
    char            buf[300];
    struct timespec t0;
    size_t          len = 0;
    int             timed_out = 0;

    (void)clock_gettime(CLOCK_MONOTONIC, &t0);
    (void)fcntl(vfd, F_SETFL, O_NONBLOCK);

    while (len < sizeof(buf)) {

        struct pollfd   pf = {.fd = vfd, .events = POLLIN, .revents = 0};
        struct timespec t1;
        long long       remain;
        ssize_t         k;

        (void)clock_gettime(CLOCK_MONOTONIC, &t1);

        remain = (long long)S3_SSH3_PAM_AUTH_TOTAL_MS -
                 ((long long)(t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000);

        if (remain <= 0) {
            break;
        }

        if (poll(&pf, 1,
                 (int)(remain < (long long)S3_SSH3_PAM_VERDICT_MS ? remain
                                                                  : S3_SSH3_PAM_VERDICT_MS)) <= 0 ||
            !(pf.revents & POLLIN)) {
            /* the deadline or the close: the partial frame rides below */

            break;
        }

        k = read(vfd, buf + len, sizeof(buf) - len);

        if (k <= 0) {
            /* the EOF: the child is done (or died right after) */

            break;
        }

        len += (size_t)k;

        if (memchr(buf, '\0', len) != NULL) {
            /* the whole frame: the verdict byte + the text */

            break;
        }
    }

    /* the reap rides the rest of the deadline: the graceful child
     * exits fast, the wedge takes the kill - the final reap bounds
     * its wait by the pidfd, never the loop */

    for (;;) {

        struct timespec t1;
        long long       elapsed;
        int             status;

        if (waitpid(pid, &status, WNOHANG) != 0) {
            break;
        }

        (void)clock_gettime(CLOCK_MONOTONIC, &t1);

        elapsed = (long long)(t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000;

        if (elapsed >= (long long)S3_SSH3_PAM_AUTH_TOTAL_MS) {
            (void)kill(pid, SIGKILL);
            timed_out = 1;
            break;
        }

        (void)usleep(50 * 1000);
    }

    s3_ssh3_pam_reap_killed(pid, pfd);

    (void)close(vfd);

    if (timed_out) {

        if (errbuf != NULL && errsz > 0) {
            snprintf(errbuf, errsz, "pam authenticate timed out");
        }

        return S3_DECLINED;
    }

    if (len == 0 || (buf[0] != '0' && buf[0] != '1')) {

        if (errbuf != NULL && errsz > 0) {
            snprintf(errbuf, errsz,
                     len == 0 ? "the pam auth child died before the verdict"
                              : "the pam auth verdict is malformed");
        }

        return S3_ERROR;
    }

    if (buf[0] == '1' && errbuf != NULL && errsz > 0 && len > 1) {
        snprintf(errbuf, errsz, "%.*s", (int)strnlen(buf + 1, len - 1), buf + 1);
    }

    return buf[0] == '0' ? S3_OK : S3_DECLINED;
}

/*
 * the authenticate core of the item 19 (the confdir form serves the
 * stands, NULL rides /etc/pam.d): the empty stack of a missing config
 * answers no-op success for anything - the service presence gates
 * before the call, the verdict fails closed when the config vanished
 * under the running daemon.  the pam calls ride the forked child with
 * the bounded wait (P8S-03): the blocking backends and the password
 * copies die with the child, the daemon loop never stalls past the
 * deadline
 */

static s3_int_t
s3_ssh3_pam_auth_run(const char *confdir, const char *service, const char *user,
                     const char *password, char *errbuf, size_t errsz)
{
    int   v[2];
    pid_t pid;

    if (service == NULL || *service == '\0' || user == NULL || *user == '\0' || password == NULL) {
        return S3_DECLINED;
    }

    /* the missing config fails closed: the empty stack of libpam
     * would accept anything */

    if (confdir != NULL) {

        char path[512];
        int  pn;

        pn = snprintf(path, sizeof(path), "%s/%s", confdir, service);

        /* the silent truncation used to gate a path nobody read
         * (P8S-07) - the too-long pair is the absent config */

        if (pn < 0 || (size_t)pn >= sizeof(path)) {

            if (errbuf != NULL && errsz > 0) {
                snprintf(errbuf, errsz, "the pam service config %s/%s is too long", confdir,
                         service);
            }

            return S3_DECLINED;
        }

        if (access(path, R_OK) != 0) {

            if (errbuf != NULL && errsz > 0) {
                snprintf(errbuf, errsz, "the pam service config %s is missing", path);
            }

            return S3_DECLINED;
        }

    } else {

        if (s3_ssh3_pam_service_present(service) != 1) {

            if (errbuf != NULL && errsz > 0) {
                snprintf(errbuf, errsz, "the pam service config /etc/pam.d/%s is missing", service);
            }

            return S3_DECLINED;
        }
    }

    if (pipe(v) != 0) {
        return S3_ERROR;
    }

    pid = fork();

    if (pid < 0) {
        (void)close(v[0]);
        (void)close(v[1]);
        return S3_ERROR;
    }

    if (pid == 0) {

        /* the auth child: the pam state never rides the daemon - the
         * fd hygiene of the holder (P8S-02) keeps the daemon fds
         * away, the password copies die with the child (P8S-06) */

        struct pam_conv conv = {.conv = s3_ssh3_pam_auth_conv, .appdata_ptr = (void *)password};
        pam_handle_t   *pamh = NULL;
        char            frame[300];
        struct rlimit   rl;
        size_t          off;
        int             fd, lim, fn, rc;

        (void)close(v[0]);

        if (v[1] != 3 && dup2(v[1], 3) != 3) {
            _exit(127);
        }

        lim = 4096;

        if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY &&
            rl.rlim_cur < (rlim_t)lim) {
            lim = (int)rl.rlim_cur;
        }

        for (fd = 4; fd < lim; fd++) {
            (void)close(fd);
        }

        rc = confdir != NULL ? pam_start_confdir(service, user, &conv, confdir, &pamh)
                             : pam_start(service, user, &conv, &pamh);

        if (rc == PAM_SUCCESS) {

            rc = pam_authenticate(pamh, 0);

            if (rc == PAM_SUCCESS) {
                fn = snprintf(frame, sizeof(frame), "0");
                pam_end(pamh, PAM_SUCCESS);
            } else {
                fn = snprintf(frame, sizeof(frame), "1%s", pam_strerror(pamh, rc));
                pam_end(pamh, rc);
            }

        } else {
            fn = snprintf(frame, sizeof(frame), "1pam_start: %s", pam_strerror(NULL, rc));
        }

        /* the snprintf length rides the untruncated would-be size
         * (P9S-02): the truncation must clamp the write to the frame,
         * the raw fn reads the stack past it; the encoding failure
         * rides the empty frame - the parent reads the malformed
         * verdict and declines fail-closed */

        if (fn < 0) {
            fn = 0;
        }

        if (fn >= (int)sizeof(frame)) {
            fn = (int)sizeof(frame) - 1;
        }

        off = 0;

        while (off < (size_t)fn) {

            ssize_t w = write(3, frame + off, (size_t)fn - off);

            if (w <= 0) {
                _exit(2);
            }

            off += (size_t)w;
        }

        /* the child owns the copy-on-write image of the password: the
         * scrub before the exit keeps the secret out of the heap the
         * child leaves behind (the daemon side never holds it past
         * the caller) */

        explicit_bzero((void *)password, strlen(password) + 1);

        _exit(0);
    }

    (void)close(v[1]);

    {
        /* the pidfd of the auth child: the wait never blocks past
         * the kill grace (P9S-01) */

        int      pfd = s3_ssh3_pam_pidfd_open(pid);
        s3_int_t rc = s3_ssh3_pam_auth_wait(pid, v[0], pfd, errbuf, errsz);

        if (pfd >= 0) {
            (void)close(pfd);
        }

        return rc;
    }
}

s3_int_t
s3_ssh3_pam_authenticate(const char *service, const char *user, const char *password, char *errbuf,
                         size_t errsz)
{
    if (errbuf != NULL && errsz > 0) {
        errbuf[0] = '\0';
    }

    return s3_ssh3_pam_auth_run(NULL, service, user, password, errbuf, errsz);
}

s3_int_t
s3_ssh3_pam_authenticate_confdir(const char *confdir, const char *service, const char *user,
                                 const char *password, char *errbuf, size_t errsz)
{
    if (errbuf != NULL && errsz > 0) {
        errbuf[0] = '\0';
    }

    return s3_ssh3_pam_auth_run(confdir, service, user, password, errbuf, errsz);
}

/* the NUL-terminated string frame of the verdict pipe */

static int
s3_ssh3_pam_write_str(int fd, const char *s)
{
    size_t n = strlen(s) + 1;

    return write(fd, s, n) == (ssize_t)n ? 0 : -1;
}

/*
 * the cgroup v2 path of the calling process, the "0::" prefix and the
 * line tail stripped; the empty answer rides the hosts without the
 * unified hierarchy
 */

static void
s3_ssh3_pam_cgroup_scope(char *buf, size_t cap)
{
    char  line[512];
    FILE *f;

    buf[0] = '\0';

    f = fopen("/proc/self/cgroup", "r");

    if (f == NULL) {
        return;
    }

    /* the "0::" line rides the walk, not the first line (P8S-08): on
     * the hybrid v1/v2 hosts the unified line is not the first - the
     * first-line read used to answer the empty scope quietly */

    while (fgets(line, sizeof(line), f) != NULL) {

        const char *p;
        size_t      n;

        if (strncmp(line, "0::", 3) != 0) {
            continue;
        }

        p = line + 3;
        n = strlen(p);

        while (n > 0 && (p[n - 1] == '\n' || p[n - 1] == '\r')) {
            n--;
        }

        if (n >= cap) {
            n = cap - 1;
        }

        memcpy(buf, p, n);
        buf[n] = '\0';

        break;
    }

    (void)fclose(f);
}

/* the holder child body: the acct + the session open, the verdict
 * ride out, then the command pipe carries the end; the confdir form
 * serves the stands (NULL rides /etc/pam.d) */

static void
s3_ssh3_pam_holder(int service_pipe, int cmd_pipe, const char *confdir, const char *service,
                   const char *user, const char *host, const char *tty)
{
    struct pam_conv conv = {.conv = s3_ssh3_pam_conv, .appdata_ptr = NULL};
    pam_handle_t   *pamh = NULL;
    char            pre[S3_SSH3_PAM_SCOPE_MAX], post[S3_SSH3_PAM_SCOPE_MAX];
    char            err[256];
    char          **list;
    size_t          i;
    int             rc, n;
    char            byte;

    rc = confdir != NULL
             ? pam_start_confdir(service != NULL ? service : S3_SSH3_PAM_DEFAULT_SERVICE, user,
                                 &conv, confdir, &pamh)
             : pam_start(service != NULL ? service : S3_SSH3_PAM_DEFAULT_SERVICE, user, &conv,
                         &pamh);

    if (rc != PAM_SUCCESS) {
        n = snprintf(err, sizeof(err), "1pam_start: %s", pam_strerror(NULL, rc));

        /* the snprintf length rides the would-be size (P9S-02,
         * P10S-02): the clamp keeps the write inside the frame */

        if (n < 0 || (size_t)n >= sizeof(err)) {
            n = (int)sizeof(err) - 1;
        }

        if (write(service_pipe, err, (size_t)n) < 0) {
            _exit(1);
        }
        _exit(1);
    }

    (void)pam_set_item(pamh, PAM_RHOST, host != NULL ? host : "");
    (void)pam_set_item(pamh, PAM_TTY, tty != NULL ? tty : "");

    /* the cgroup of the holder rides the capture before the open: the
     * path change over it is the only proof the open created the scope
     * (the BUSY shape and the non-logind stacks keep the holder where
     * it was) */

    s3_ssh3_pam_cgroup_scope(pre, sizeof(pre));

    rc = pam_acct_mgmt(pamh, 0);

    if (rc != PAM_SUCCESS) {
        n = snprintf(err, sizeof(err), "1acct: %s", pam_strerror(pamh, rc));

        if (n < 0 || (size_t)n >= sizeof(err)) {
            n = (int)sizeof(err) - 1;
        }

        if (write(service_pipe, err, (size_t)n) < 0) {
            _exit(1);
        }
        pam_end(pamh, rc);
        _exit(1);
    }

    rc = pam_open_session(pamh, 0);

    if (rc != PAM_SUCCESS) {
        n = snprintf(err, sizeof(err), "1open: %s", pam_strerror(pamh, rc));

        if (n < 0 || (size_t)n >= sizeof(err)) {
            n = (int)sizeof(err) - 1;
        }

        if (write(service_pipe, err, (size_t)n) < 0) {
            _exit(1);
        }
        pam_end(pamh, rc);
        _exit(1);
    }

    if (write(service_pipe, "0", 1) < 0) {
        _exit(1);
    }

    /*
     * the env block of the session rides the same pipe (the XDG_* set
     * the stack quoted), the empty entry ends it; then the scope path
     * - the cgroup the open moved the holder into, empty when the
     * path stayed (the BUSY shape) or left the session units; the
     * pipe close is the EOF the parent reads the block to
     */

    list = pam_getenvlist(pamh);

    for (i = 0; list != NULL && list[i] != NULL; i++) {

        if (list[i][0] != '\0' && s3_ssh3_pam_write_str(service_pipe, list[i]) != 0) {
            _exit(1);
        }
    }

    if (list != NULL) {

        for (i = 0; list[i] != NULL; i++) {
            free(list[i]);
        }

        free(list);
    }

    if (write(service_pipe, "", 1) < 0) {
        _exit(1);
    }

    s3_ssh3_pam_cgroup_scope(post, sizeof(post));

    if (s3_strcmp(pre, post) == 0 || strstr(post, ".scope") == NULL) {
        post[0] = '\0';
    }

    if (s3_ssh3_pam_write_str(service_pipe, post) != 0) {
        _exit(1);
    }

    (void)close(service_pipe);

    /* the session lifetime: the command pipe close (the parent end
     * call or the daemon death) runs the close here */

    while (read(cmd_pipe, &byte, 1) == 1) {
    }

    (void)pam_close_session(pamh, 0);
    pam_end(pamh, PAM_SUCCESS);

    _exit(0);
}

s3_int_t
s3_ssh3_pam_session_start(s3_pool_t *pool, const char *service, const char *user, const char *host,
                          const char *tty, s3_ssh3_pam_session_t **out, char *errbuf, size_t errsz)
{
    return s3_ssh3_pam_session_start_confdir(pool, NULL, service, user, host, tty, out, errbuf,
                                             errsz);
}

s3_int_t
s3_ssh3_pam_session_start_confdir(s3_pool_t *pool, const char *confdir, const char *service,
                                  const char *user, const char *host, const char *tty,
                                  s3_ssh3_pam_session_t **out, char *errbuf, size_t errsz)
{
    s3_ssh3_pam_session_t *pam;
    int                    to_child[2], from_child[2];
    pid_t                  pid;
    char                   buf[S3_SSH3_PAM_VERDICT_BUF];
    ssize_t                n;

    if (out != NULL) {
        *out = NULL;
    }

    if (errbuf != NULL && errsz > 0) {
        errbuf[0] = '\0';
    }

    if (pool == NULL || service == NULL || *service == '\0' || user == NULL || *user == '\0' ||
        out == NULL) {
        return S3_DECLINED;
    }

    /*
     * the missing config fails closed before the fork (P8S-04): the
     * holder used to pam_start blind - the empty stack of the missing
     * service file answers the no-op success for the whole session
     * half; the too-long pair is the absent config (P8S-07)
     */

    if (confdir != NULL) {

        char path[512];
        int  pn;

        pn = snprintf(path, sizeof(path), "%s/%s", confdir, service);

        if (pn < 0 || (size_t)pn >= sizeof(path) || access(path, R_OK) != 0) {

            if (errbuf != NULL && errsz > 0) {
                snprintf(errbuf, errsz, "the pam service config %s/%s is missing or too long",
                         confdir, service);
            }

            return S3_DECLINED;
        }

    } else if (s3_ssh3_pam_service_present(service) != 1) {

        if (errbuf != NULL && errsz > 0) {
            snprintf(errbuf, errsz, "the pam service config /etc/pam.d/%s is missing", service);
        }

        return S3_DECLINED;
    }

    if (pipe(to_child) != 0) {
        return S3_ERROR;
    }

    if (pipe(from_child) != 0) {
        (void)close(to_child[0]);
        (void)close(to_child[1]);
        return S3_ERROR;
    }

    pid = fork();

    if (pid < 0) {
        (void)close(to_child[0]);
        (void)close(to_child[1]);
        (void)close(from_child[0]);
        (void)close(from_child[1]);
        return S3_ERROR;
    }

    if (pid == 0) {

        /* the holder: the pam state lives here the whole session */

        struct rlimit rl;
        int           fd, lim;

        (void)close(from_child[0]);
        (void)close(to_child[1]);
        (void)dup2(to_child[0], STDIN_FILENO);

        if (to_child[0] != STDIN_FILENO) {
            (void)close(to_child[0]);
        }

        /*
         * the fd hygiene (P8S-02): the holder pins the service pipe
         * on the 3 and closes everything above the stdio - the
         * listener, the accepted connections and the foreign pty
         * masters used to ride into the holder alive, and the port of
         * a restarted daemon stayed held until the last holder died
         */

        if (from_child[1] != 3 && dup2(from_child[1], 3) != 3) {
            _exit(127);
        }

        lim = 4096;

        if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY &&
            rl.rlim_cur < (rlim_t)lim) {
            lim = (int)rl.rlim_cur;
        }

        for (fd = 4; fd < lim; fd++) {
            (void)close(fd);
        }

        s3_ssh3_pam_holder(3, STDIN_FILENO, confdir, service, user, host, tty);
        _exit(0);
    }

    (void)close(to_child[0]);
    (void)close(from_child[1]);

    {
        /* the pidfd of the holder: the end never blocks past the
         * kill grace (P9S-01) */

        int pfd = s3_ssh3_pam_pidfd_open(pid);

        pam = s3_palloc(pool, sizeof(s3_ssh3_pam_session_t));

        if (pam == NULL) {
            (void)close(from_child[0]);
            (void)close(to_child[1]);
            (void)kill(pid, SIGKILL);
            s3_ssh3_pam_reap_killed(pid, pfd);
            return S3_ERROR;
        }

        pam->pid = pid;
        pam->pidfd = pfd;
        pam->cmd = to_child[1];
        pam->env = NULL;
        pam->scope[0] = '\0';
    }

    /*
     * the verdict frame: "0" ok / "1" + the pam_strerror of the step
     * that denied (the support line of the host policy); the ok frame
     * carries the pam env block and the scope path before the holder
     * closes the pipe.  the read never blocks the daemon: the poll
     * carries the verdict timeout - a hanging pam module (the
     * networked acct backends) turns into the per-session decline,
     * never the daemon freeze
     */

    (void)fcntl(from_child[0], F_SETFL, O_NONBLOCK);

    {
        size_t          total = 0;
        struct timespec t0, t1;

        (void)clock_gettime(CLOCK_MONOTONIC, &t0);

        while (total < sizeof(buf) - 1) {

            struct pollfd pf = {.fd = from_child[0], .events = POLLIN, .revents = 0};
            long long     remain;
            ssize_t       k;

            (void)clock_gettime(CLOCK_MONOTONIC, &t1);

            remain =
                (long long)S3_SSH3_PAM_VERDICT_TOTAL_MS -
                ((long long)(t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000);

            /*
             * the total deadline of the frame (P8S-03): the per-poll
             * timeout alone let the "dripping" holder pull the loop
             * forever - the registration costs the session its cap,
             * never the daemon
             */

            if (remain <= 0) {
                break;
            }

            if (poll(&pf, 1,
                     (int)(remain < (long long)S3_SSH3_PAM_VERDICT_MS ? remain
                                                                      : S3_SSH3_PAM_VERDICT_MS)) <=
                    0 ||
                !(pf.revents & POLLIN)) {
                /* the deadline: a module wedged between the verdict
                 * and the close - the partial frame rides below */

                break;
            }

            k = read(from_child[0], buf + total, sizeof(buf) - 1 - total);

            if (k <= 0) {
                /* the EOF or the wedge: the frame is complete (or the
                 * holder died right after the verdict bytes) */

                break;
            }

            total += (size_t)k;
        }

        n = (ssize_t)total;
    }

    if (n <= 0) {
        (void)close(from_child[0]);
        (void)close(to_child[1]);
        (void)kill(pid, SIGKILL);
        s3_ssh3_pam_reap_killed(pid, pam->pidfd);

        if (errbuf != NULL && errsz > 0) {
            snprintf(errbuf, errsz, "pam holder died before the verdict");
        }

        return S3_ERROR;
    }

    buf[n] = '\0';

    if (buf[0] != '0') {

        if (errbuf != NULL && errsz > 0) {
            snprintf(errbuf, errsz, "%s", buf + 1);
        }

        (void)close(from_child[0]);
        (void)close(to_child[1]);
        (void)kill(pid, SIGKILL);
        s3_ssh3_pam_reap_killed(pid, pam->pidfd);

        return S3_DECLINED;
    }

    /*
     * the env entries + the scope of the ok frame: the entries are
     * NUL-terminated, the empty entry ends the env block, the tail is
     * the scope path.  the parse keeps the session registered on the
     * partial frame - the entries are the enhancement of the session
     * context, never the policy; the scope tail rides only behind the
     * whole env block and only NUL-terminated (P8S-05: the deadline
     * mid-frame used to land the unterminated env line in the scope
     * whole, and the truncated tail used to pass for the path)
     */

    {
        const char *q = buf + 1;
        const char *end = buf + n;
        size_t      count = 0;
        const char *z;
        int         whole = 0;

        /* the pass counts the env entries, the pool frame allocates
         * once, the second pass copies them out */

        while ((z = memchr(q, '\0', (size_t)(end - q))) != NULL) {

            if (z == q) {
                q = z + 1;
                whole = 1;
                break;
            }

            count++;
            q = z + 1;
        }

        if (count > 0) {

            const char *r = buf + 1;
            size_t      k = 0;

            pam->env = s3_palloc(pool, (count + 1) * sizeof(char *));

            if (pam->env != NULL) {

                while (k < count && (z = memchr(r, '\0', (size_t)(end - r))) != NULL && z != r) {

                    pam->env[k] = s3_palloc(pool, (size_t)(z - r) + 1);

                    if (pam->env[k] == NULL) {
                        break;
                    }

                    memcpy(pam->env[k], r, (size_t)(z - r) + 1);
                    k++;
                    r = z + 1;
                }

                pam->env[k] = NULL;
            }
        }

        if (whole && q < end) {

            const char *z2 = memchr(q, '\0', (size_t)(end - q));

            if (z2 != NULL && z2 + 1 == end && (size_t)(z2 - q) < sizeof(pam->scope)) {

                size_t sn = (size_t)(z2 - q);

                memcpy(pam->scope, q, sn);
                pam->scope[sn] = '\0';
            }
        }
    }

    /* the service pipe is done: the verdict rode, the end rides the
     * command pipe close */

    (void)close(from_child[0]);

    *out = pam;

    return S3_OK;
}

void
s3_ssh3_pam_session_end(s3_ssh3_pam_session_t *session)
{
    int      status;
    unsigned ms;

    if (session == NULL) {
        return;
    }

    /* the command pipe close ends the holder: the pam_close_session
     * runs in the holder (the same process the open ran in), the
     * grace rides before the kill (the logind round trip) */

    (void)close(session->cmd);

    for (ms = 0; ms < S3_SSH3_PAM_END_GRACE_MS; ms += 50) {

        if (waitpid(session->pid, &status, WNOHANG) != 0) {
            if (session->pidfd >= 0) {
                (void)close(session->pidfd);
                session->pidfd = -1;
            }
            return;
        }

        (void)usleep(50 * 1000);
    }

    (void)kill(session->pid, SIGKILL);

    /*
     * the final reap (P9S-01): the pidfd bounds the wait - the
     * D-state shape that outlives the grace stays unreaped and named
     * instead of blocking the loop forever (the fds and the memory
     * die at the real exit)
     */

    if (session->pidfd >= 0) {

        struct pollfd pf = {.fd = session->pidfd, .events = POLLIN, .revents = 0};

        if (poll(&pf, 1, S3_SSH3_PAM_KILL_GRACE_MS) > 0 && (pf.revents & (POLLIN | POLLHUP)) != 0) {
            (void)waitpid(session->pid, &status, WNOHANG);
        } else {
            s3_log_error(S3_LOG_ALERT, &s3_stderr_log, 0,
                         "pam holder %lld stays unreaped (the uninterruptible sleep)",
                         (long long)session->pid);
        }

        (void)close(session->pidfd);
        session->pidfd = -1;

        return;
    }

    (void)waitpid(session->pid, &status, 0);
}

char *const *
s3_ssh3_pam_session_env(const s3_ssh3_pam_session_t *session)
{
    if (session == NULL) {
        return NULL;
    }

    return session->env;
}

const char *
s3_ssh3_pam_session_scope(const s3_ssh3_pam_session_t *session)
{
    if (session == NULL) {
        return "";
    }

    return session->scope;
}

s3_int_t
s3_ssh3_pam_session_pid(const s3_ssh3_pam_session_t *session)
{
    if (session == NULL) {
        return -1;
    }

    return (s3_int_t)session->pid;
}

#else /* the builds without the pam headers: the decline stub */

#include <s3_core.h>

#include <s3_ssh3_pam.h>

#include <stdio.h>
#include <unistd.h>

s3_int_t
s3_ssh3_pam_session_start(s3_pool_t *pool, const char *service, const char *user, const char *host,
                          const char *tty, s3_ssh3_pam_session_t **out, char *errbuf, size_t errsz)
{
    (void)pool;
    (void)service;
    (void)user;
    (void)host;
    (void)tty;
    (void)out;

    /*
     * the stub names the reason: the declined begin without the text
     * reads as the host policy denial in the runtime logs - the
     * support line the live deployment missed (the deb built without
     * the pam headers refused every pty session with an empty
     * verdict)
     */

    if (errbuf != NULL && errsz > 0) {
        snprintf(errbuf, errsz, "the build carries no pam support");
    }

    return S3_DECLINED;
}

s3_int_t
s3_ssh3_pam_session_start_confdir(s3_pool_t *pool, const char *confdir, const char *service,
                                  const char *user, const char *host, const char *tty,
                                  s3_ssh3_pam_session_t **out, char *errbuf, size_t errsz)
{
    (void)confdir;

    return s3_ssh3_pam_session_start(pool, service, user, host, tty, out, errbuf, errsz);
}

void
s3_ssh3_pam_session_end(s3_ssh3_pam_session_t *session)
{
    (void)session;
}

char *const *
s3_ssh3_pam_session_env(const s3_ssh3_pam_session_t *session)
{
    (void)session;

    return NULL;
}

const char *
s3_ssh3_pam_session_scope(const s3_ssh3_pam_session_t *session)
{
    (void)session;

    return "";
}

s3_int_t
s3_ssh3_pam_session_pid(const s3_ssh3_pam_session_t *session)
{
    (void)session;

    return -1;
}

s3_int_t
s3_ssh3_pam_available(void)
{
    return 0;
}

/*
 * the service presence rides the host check on the stub builds too:
 * the wiring never calls the authenticate without the libpam (the
 * start gate refuses the use-pam on), the gate of the item 19 asks
 * the config presence at the startup
 */

s3_int_t
s3_ssh3_pam_service_present(const char *service)
{
    char path[256];
    int  n;

    n = snprintf(path, sizeof(path), "/etc/pam.d/%s",
                 service != NULL ? service : S3_SSH3_PAM_DEFAULT_SERVICE);

    if (n < 0 || (size_t)n >= sizeof(path)) {
        return 0;
    }

    return access(path, R_OK) == 0 ? 1 : 0;
}

/*
 * the uniform API surface across the builds: the wiring may call the
 * authenticate from any TU, the stub keeps the symbol with the same
 * fail-closed decline the session stub rides (the availability gate
 * keeps the real calls away at the runtime)
 */

s3_int_t
s3_ssh3_pam_authenticate(const char *service, const char *user, const char *password, char *errbuf,
                         size_t errsz)
{
    (void)service;
    (void)user;
    (void)password;

    if (errbuf != NULL && errsz > 0) {
        snprintf(errbuf, errsz, "the build carries no pam support");
    }

    return S3_DECLINED;
}

s3_int_t
s3_ssh3_pam_authenticate_confdir(const char *confdir, const char *service, const char *user,
                                 const char *password, char *errbuf, size_t errsz)
{
    (void)confdir;
    (void)service;
    (void)user;
    (void)password;

    if (errbuf != NULL && errsz > 0) {
        snprintf(errbuf, errsz, "the build carries no pam support");
    }

    return S3_DECLINED;
}

#endif

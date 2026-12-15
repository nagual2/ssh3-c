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
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include <security/pam_appl.h>
#include <security/_pam_types.h>

#define S3_SSH3_PAM_END_GRACE_MS 2000
#define S3_SSH3_PAM_VERDICT_MS   10000

struct s3_ssh3_pam_session_s {
    pid_t pid; /* the holder child, the session scope leader */
    int   cmd; /* the command pipe write end, the close ends it */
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

/* the holder child body: the acct + the session open, the verdict
 * ride out, then the command pipe carries the end */

static void
s3_ssh3_pam_holder(int service_pipe, int cmd_pipe, const char *service, const char *user,
                   const char *host, const char *tty)
{
    struct pam_conv conv = {.conv = s3_ssh3_pam_conv, .appdata_ptr = NULL};
    pam_handle_t   *pamh = NULL;
    char            err[256];
    int             rc, n;
    char            byte;

    rc = pam_start(service != NULL ? service : S3_SSH3_PAM_DEFAULT_SERVICE, user, &conv, &pamh);

    if (rc != PAM_SUCCESS) {
        n = snprintf(err, sizeof(err), "1pam_start: %s", pam_strerror(NULL, rc));
        if (write(service_pipe, err, (size_t)n) < 0) {
            _exit(1);
        }
        _exit(1);
    }

    (void)pam_set_item(pamh, PAM_RHOST, host != NULL ? host : "");
    (void)pam_set_item(pamh, PAM_TTY, tty != NULL ? tty : "");

    rc = pam_acct_mgmt(pamh, 0);

    if (rc != PAM_SUCCESS) {
        n = snprintf(err, sizeof(err), "1acct: %s", pam_strerror(pamh, rc));
        if (write(service_pipe, err, (size_t)n) < 0) {
            _exit(1);
        }
        pam_end(pamh, rc);
        _exit(1);
    }

    rc = pam_open_session(pamh, 0);

    if (rc != PAM_SUCCESS) {
        n = snprintf(err, sizeof(err), "1open: %s", pam_strerror(pamh, rc));
        if (write(service_pipe, err, (size_t)n) < 0) {
            _exit(1);
        }
        pam_end(pamh, rc);
        _exit(1);
    }

    if (write(service_pipe, "0", 1) < 0) {
        _exit(1);
    }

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
    s3_ssh3_pam_session_t *pam;
    int                    to_child[2], from_child[2];
    pid_t                  pid;
    char                   buf[256];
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

        (void)close(from_child[0]);
        (void)close(to_child[1]);
        (void)dup2(to_child[0], STDIN_FILENO);

        if (to_child[0] != STDIN_FILENO) {
            (void)close(to_child[0]);
        }

        s3_ssh3_pam_holder(from_child[1], STDIN_FILENO, service, user, host, tty);
        _exit(0);
    }

    (void)close(to_child[0]);
    (void)close(from_child[1]);

    pam = s3_palloc(pool, sizeof(s3_ssh3_pam_session_t));

    if (pam == NULL) {
        (void)close(from_child[0]);
        (void)close(to_child[1]);
        (void)kill(pid, SIGKILL);
        (void)waitpid(pid, NULL, 0);
        return S3_ERROR;
    }

    pam->pid = pid;
    pam->cmd = to_child[1];

    /* the verdict line: "0" ok / "1" + the pam_strerror of the step
     * that denied (the support line of the host policy).  the read
     * never blocks the daemon: the poll carries the verdict timeout -
     * a hanging pam module (the networked acct backends) turns into
     * the per-session decline, never the daemon freeze */

    (void)fcntl(from_child[0], F_SETFL, O_NONBLOCK);

    {
        struct pollfd pf = {.fd = from_child[0], .events = POLLIN, .revents = 0};

        n = 0;

        if (poll(&pf, 1, S3_SSH3_PAM_VERDICT_MS) > 0 && (pf.revents & POLLIN)) {
            n = read(from_child[0], buf, sizeof(buf) - 1);
        }
    }

    if (n <= 0) {
        (void)close(from_child[0]);
        (void)close(to_child[1]);
        (void)kill(pid, SIGKILL);
        (void)waitpid(pid, NULL, 0);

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
        (void)waitpid(pid, NULL, 0);

        return S3_DECLINED;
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
            return;
        }

        (void)usleep(50 * 1000);
    }

    (void)kill(session->pid, SIGKILL);
    (void)waitpid(session->pid, &status, 0);
}

#else /* the builds without the pam headers: the decline stub */

#include <s3_core.h>

#include <s3_ssh3_pam.h>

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
    (void)errbuf;
    (void)errsz;

    return S3_DECLINED;
}

void
s3_ssh3_pam_session_end(s3_ssh3_pam_session_t *session)
{
    (void)session;
}

s3_int_t
s3_ssh3_pam_available(void)
{
    return 0;
}

#endif

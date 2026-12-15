/*
 * Copyright (C) 2026 the ssh3-c authors
 */

#ifndef _S3_SSH3_PAM_H_INCLUDED_
#define _S3_SSH3_PAM_H_INCLUDED_

#include <s3_core.h>

/* the pam service name the daemon rides (the config the packages
 * ship at /etc/pam.d/<service>) */

#define S3_SSH3_PAM_DEFAULT_SERVICE "ssh3d"

typedef struct s3_ssh3_pam_session_s s3_ssh3_pam_session_t;

/*
 * the PAM session registration (the backlogged item 17): the acct +
 * the open session steps ride the host libpam the way sshd rides them
 * - the logind visibility of the w(1)/who(1)/loginctl(1) tools on the
 * systemd hosts comes from pam_systemd in the host session stack
 *
 * the handle is the forked holder process: the pam calls run in the
 * child (the session scope of pam_systemd takes the child and only
 * the child - the long-lived daemon never enters a session cgroup),
 * the parent holds the pipe to wake it; the end wakes the child, the
 * child closes the session and exits
 *
 * the sshd shape: the auth stays ours (the pubkey path skips the
 * pam_authenticate), the pam legs are the acct and the session only;
 * the pty and the exec sessions carry it (the exec rides the "ssh"
 * PAM_TTY kludge of OpenSSH, the utmp slot stays pty-only)
 *
 * the builds without the pam headers (the musl legs, the forced
 * S3_WITH_PAM=OFF) compile to the decline stub - the verdict of the
 * begin is S3_DECLINED and the accounting stays off
 */

/*
 * the account check + the session open of the host stack: the config
 * of the service name rides /etc/pam.d/<service>; the host account
 * policy (the expiry, the faillock, the nologin, the access rules,
 * the GPO of the central directory) denies AFTER our own
 * authentication passed - the sshd canon: the session refuses
 *
 * S3_OK when the session registered; S3_DECLINED when the host
 * policy denied (errbuf carries the pam_strerror of the failing
 * step); S3_ERROR on the pam plumbing failures
 */

s3_int_t s3_ssh3_pam_session_start(s3_pool_t *pool, const char *service, const char *user,
                                   const char *host, const char *tty, s3_ssh3_pam_session_t **out,
                                   char *errbuf, size_t errsz);

/* the session close of the handle the start returned (the paired
 * close rides the same process the open ran in - the pam state) */

void s3_ssh3_pam_session_end(s3_ssh3_pam_session_t *session);

/*
 * the pam environment of the open session (the "NAME=VALUE" entries
 * the stack quoted - the XDG_* set of pam_systemd), NULL ends the
 * array; the pool of the start owns the strings
 */

char *const *s3_ssh3_pam_session_env(const s3_ssh3_pam_session_t *session);

/*
 * the cgroup path of the logind session scope the open created (the
 * holder moved into it), empty on the hosts without the move (the
 * BUSY-in-a-session shape, the non-logind stacks); the child of the
 * spawn rides the path into the session unit (the cgroup.procs write)
 */

const char *s3_ssh3_pam_session_scope(const s3_ssh3_pam_session_t *session);

/* 1 when the build links the host libpam (the flag of the server
 * refuses to start with the use-pam on without it) */

s3_int_t s3_ssh3_pam_available(void);

#endif /* _S3_SSH3_PAM_H_INCLUDED_ */

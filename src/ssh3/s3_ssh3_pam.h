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

/*
 * the stand/test variant with the explicit config directory (the
 * pam_start_confdir of libpam), the same verdicts; the missing
 * config of the pair fails closed like the /etc/pam.d leg (P8S-04)
 */

s3_int_t s3_ssh3_pam_session_start_confdir(s3_pool_t *pool, const char *confdir,
                                           const char *service, const char *user, const char *host,
                                           const char *tty, s3_ssh3_pam_session_t **out,
                                           char *errbuf, size_t errsz);

/* the session close of the handle the start returned (the paired
 * close rides the same process the open ran in - the pam state) */

void s3_ssh3_pam_session_end(s3_ssh3_pam_session_t *session);

/*
 * the authenticate of the Basic system-password leg (the backlogged
 * item 19): the password rides the PAM_PROMPT_ECHO_OFF conversation
 * into the host stack (pam_unix, sssd, krb5) - the sshd UsePAM canon
 * for the passwords; no session legs here (the acct + the session
 * stay in s3_ssh3_pam_session_start at the spawn), no holder (the
 * one-shot call rides the same accepted blocking shape as the
 * session verdict)
 *
 * S3_OK when the stack accepts; S3_DECLINED when the stack refuses or
 * the service config of /etc/pam.d is missing (the empty stack of
 * libpam answers no-op success for anything - the silent hole, the
 * missing config fails closed; errbuf carries the pam_strerror or the
 * missing-config text); S3_ERROR on the pam plumbing failures
 */

s3_int_t s3_ssh3_pam_authenticate(const char *service, const char *user, const char *password,
                                  char *errbuf, size_t errsz);

/* the stand/test variant with the explicit config directory (the
 * pam_start_confdir of libpam), the same verdicts */

s3_int_t s3_ssh3_pam_authenticate_confdir(const char *confdir, const char *service,
                                          const char *user, const char *password, char *errbuf,
                                          size_t errsz);

/* 1 when the service config of /etc/pam.d is readable - the startup
 * gate of the use-pam on (the missing config fails the start before
 * the first accept-anything verdict) */

s3_int_t s3_ssh3_pam_service_present(const char *service);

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

/*
 * the holder pid of the live handle: the diag and the test legs read
 * the fd table of the holder (the fd hygiene pin of P8S-02), the
 * absent handle answers -1
 */

s3_int_t s3_ssh3_pam_session_pid(const s3_ssh3_pam_session_t *session);

/* 1 when the build links the host libpam (the flag of the server
 * refuses to start with the use-pam on without it) */

s3_int_t s3_ssh3_pam_available(void);

#endif /* _S3_SSH3_PAM_H_INCLUDED_ */

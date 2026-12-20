/*
 * Copyright (C) 2026 the ssh3-c authors
 */

#ifndef _S3_SSH3_UTMP_H_INCLUDED_
#define _S3_SSH3_UTMP_H_INCLUDED_

#include <s3_core.h>

/*
 * the utmp/wtmp session accounting (the backlogged item 16): the pty
 * sessions surface in w(1)/who(1)/last(1) the way sshd(8) surfaces
 * them - the USER_PROCESS record lands on the pty spawn, the
 * DEAD_PROCESS rewrite lands on the teardown, the dead-pid tails of
 * a crashed daemon are swept on the next start.  the unix legs only,
 * the windows build never compiles the module
 *
 * the paths default to /var/run/utmp and /var/log/wtmp and ride the
 * S3_UTMP_PATH / S3_WTMP_PATH env hooks (the e2e legs); the explicit
 * s3_ssh3_utmp_paths() wins over both
 */

/*
 * the USER_PROCESS record for the tty (the ptsname form "/dev/pts/N"
 * or the bare line "pts/N" - the /dev/ prefix is stripped here) and
 * the wtmp append; S3_DECLINED when the utmp database is not
 * writable (the unprivileged run outside the utmp group), S3_ERROR
 * when the write itself failed
 */

s3_int_t s3_ssh3_utmp_login(const char *user, const char *tty_name, int pid, const char *host);

/*
 * the DEAD_PROCESS rewrite of the line slot (the lookup rides the
 * line, the entry keeps the line and zeroes the identity) plus the
 * wtmp append; S3_DECLINED when the line holds no USER_PROCESS
 * record (nothing to clean)
 */

s3_int_t s3_ssh3_utmp_logout(const char *tty_line, int pid);

/*
 * the stale sweep of the startup: the USER_PROCESS records on the
 * pts/ lines whose pid no longer exists (the crash tails) flip to
 * the DEAD_PROCESS; returns the cleaned count, S3_DECLINED when the
 * database is not writable
 */

s3_int_t s3_ssh3_utmp_sweep(void);

/* the explicit override of both database paths (the test hook) */

void s3_ssh3_utmp_paths(const char *utmp, const char *wtmp);

/*
 * the host classification of the accounting (the backlogged item 18):
 * the infrastructure is present when at least one of the two database
 * files exists on the host - the write path may work; the absent
 * shape (both files missing: the systemd builds without the utmp
 * infrastructure, the musl legs) is the expected norm of the host,
 * not a misconfiguration
 *
 * S3_OK when the infrastructure is present; S3_DECLINED when both
 * files are absent
 */

s3_int_t s3_ssh3_utmp_infra_present(void);

/*
 * the run-time switch of the accounting (the item 18): off skips the
 * probes, the writes and the startup sweep entirely - the explicit
 * admin knob (--utmp on|off / SSH3_UTMP) for the hosts where the
 * accounting is known dead; the default rides on
 */

void s3_ssh3_utmp_enabled(unsigned on);

#endif /* _S3_SSH3_UTMP_H_INCLUDED_ */

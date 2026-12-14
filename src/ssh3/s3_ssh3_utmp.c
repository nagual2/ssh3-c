/*
 * Copyright (C) 2026 the ssh3-c authors
 */

/*
 * the utmp/wtmp session accounting (the backlogged item 16) - the
 * red-leg stub: every verdict declines, the paths hook is a no-op,
 * the green wave replaces the bodies with the utmpx surface
 */

#include <s3_core.h>

#include <s3_ssh3_utmp.h>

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

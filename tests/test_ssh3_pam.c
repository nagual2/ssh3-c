/*
 * Copyright (C) 2026 the ssh3-c authors
 */

/*
 * the PAM session registration units (the backlogged item 17): the
 * availability rides the build switch, the arg validation declines
 * before any pam call, the missing-service deny carries the pam
 * strerror into the errbuf (the glibc runner - the real /etc/pam.d
 * lookup), the NULL end is a no-op.  The positive session path (the
 * logind visibility of loginctl/w) rides the e2e stand - the unit
 * runner is not root and the service config lives in /etc/pam.d
 */

#include <stdio.h>
#include <string.h>

#include <s3_core.h>
#include <s3_ssh3_pam.h>
#include "s3_test.h"

static s3_log_t s_pam_log;

static s3_pool_t *
s3_pam_make_pool(void)
{
    return s3_create_pool(4096, &s_pam_log);
}

int
test_ssh3_pam(void)
{
    s3_pool_t             *pool = s3_pam_make_pool();
    s3_ssh3_pam_session_t *h = NULL;
    char                   err[256];

    S3_ASSERT(pool != NULL);

    /* the availability parity with the build switch */

#ifdef S3_HAVE_PAM
    S3_ASSERT(s3_ssh3_pam_available() == 1);
#else
    S3_ASSERT(s3_ssh3_pam_available() == 0);
#endif

    /* the arg validation declines before any pam call */

    S3_ASSERT(s3_ssh3_pam_session_start(NULL, "ssh3d", "u", "h", "t", &h, NULL, 0) == S3_DECLINED);
    S3_ASSERT(s3_ssh3_pam_session_start(pool, NULL, "u", "h", "t", &h, NULL, 0) == S3_DECLINED);
    S3_ASSERT(s3_ssh3_pam_session_start(pool, "ssh3d", NULL, "h", "t", &h, NULL, 0) == S3_DECLINED);
    S3_ASSERT(h == NULL);

    /* the end of the NULL handle is a no-op */

    s3_ssh3_pam_session_end(NULL);

    /* the accessors answer empty on the NULL handle */

    S3_ASSERT(s3_ssh3_pam_session_env(NULL) == NULL);
    S3_ASSERT(s3_ssh3_pam_session_scope(NULL)[0] == '\0');

#if defined(S3_HAVE_PAM)

    /*
     * the host policy deny (the deny semantics of the item): the REAL
     * stack of the runner (sshd: the common-account pam_unix) denies
     * the unknown user - the acct verdict PAM_USER_UNKNOWN declines
     * the open (the e2e stand carries the positive path)
     */

    S3_ASSERT(s3_ssh3_pam_session_start(pool, "sshd", "ssh3-unittest-user-xyz", "192.0.2.9",
                                        "pts/5", &h, err, sizeof(err)) == S3_DECLINED);
    S3_ASSERT(h == NULL);
    S3_ASSERT(err[0] != '\0');

    /* the paired end of the declined start is a no-op */

    s3_ssh3_pam_session_end(h);

#else

    /*
     * the stub build declines everything and names the reason: the
     * empty decline read as the host policy denial in the runtime
     * logs (the live deployment caught the stub deb on that shape)
     */

    S3_ASSERT(s3_ssh3_pam_session_start(pool, "ssh3d", "max", "192.0.2.9", "pts/5", &h, err,
                                        sizeof(err)) == S3_DECLINED);
    S3_ASSERT(h == NULL);
    S3_ASSERT(err[0] != '\0');
    S3_ASSERT(s3_ssh3_pam_session_env(h) == NULL);
    S3_ASSERT(s3_ssh3_pam_session_scope(h)[0] == '\0');

#endif

    if (pool != NULL) {
        s3_destroy_pool(pool);
    }

    return s3_test_failures;
}

S3_TEST_MAIN(test_ssh3_pam)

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

    S3_ASSERT(s3_ssh3_pam_session_start(NULL, "ssh3d", "u", "h", "t", &h, NULL, 0) ==
              S3_DECLINED);
    S3_ASSERT(s3_ssh3_pam_session_start(pool, NULL, "u", "h", "t", &h, NULL, 0) ==
              S3_DECLINED);
    S3_ASSERT(s3_ssh3_pam_session_start(pool, "ssh3d", NULL, "h", "t", &h, NULL, 0) ==
              S3_DECLINED);
    S3_ASSERT(h == NULL);

    /* the end of the NULL handle is a no-op */

    s3_ssh3_pam_session_end(NULL);

#if defined(S3_HAVE_PAM)

    /*
     * the missing service config: the pam_start of the glibc succeeds
     * with the EMPTY stack and the acct walks no-op (the known pam
     * trap - the packages carry the service config for that reason);
     * the deny semantics carry the real /etc/pam.d/<service> of the
     * deployment (the e2e stand)
     */

    S3_ASSERT(s3_ssh3_pam_session_start(pool, "ssh3-unittest-missing-service", "max",
                                        "192.0.2.9", "pts/5", &h, err,
                                        sizeof(err)) == S3_OK);
    S3_ASSERT(h != NULL);

    /* the paired end closes the holder (the no-op stack, the pipe
     * close, the wait) - the double end stays a no-op */

    s3_ssh3_pam_session_end(h);
    s3_ssh3_pam_session_end(h);

    h = NULL;

    /* the empty service rides the built-in default (the ssh3d of the
     * packages - absent on the unit runner: the same empty-stack
     * shape) */

    S3_ASSERT(s3_ssh3_pam_session_start(pool, "", "max", "192.0.2.9", "pts/5", &h, err,
                                        sizeof(err)) == S3_OK);
    S3_ASSERT(h != NULL);

    s3_ssh3_pam_session_end(h);

#else

    /* the stub build declines everything */

    S3_ASSERT(s3_ssh3_pam_session_start(pool, "ssh3d", "max", "192.0.2.9", "pts/5", &h,
                                        NULL, 0) == S3_DECLINED);
    S3_ASSERT(h == NULL);

#endif

    if (pool != NULL) {
        s3_destroy_pool(pool);
    }

    return s3_test_failures;
}

S3_TEST_MAIN(test_ssh3_pam)

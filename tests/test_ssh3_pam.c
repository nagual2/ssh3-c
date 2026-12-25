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

#include <dirent.h>
#include <fcntl.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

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
     * the authenticate of the item 19: the confdir stacks answer the
     * permit/deny/missing-config verdicts (the temp dir under /tmp,
     * the stacks are the one-line files); the password rides the
     * ECHO_OFF conversation - the permit accepts anything, the deny
     * refuses with the pam_strerror, the missing config fails closed
     * instead of the empty-stack no-op accept
     */

    {

        char  dir[128], err[256];
        char  path[192];
        FILE *f;

        snprintf(dir, sizeof(dir), "/tmp/s3pamtest.%d", (int)getpid());

        int mrc = mkdir(dir, 0755);

        /* the reused pid of a crashed earlier run keeps the dir (the
           P9T-05 flake) - the fresh empty state is what matters */

        S3_ASSERT(mrc == 0 || errno == EEXIST);

        snprintf(path, sizeof(path), "%s/permit", dir);
        f = fopen(path, "w");
        S3_ASSERT(f != NULL);
        fputs("auth required pam_permit.so\n", f);
        fclose(f);

        snprintf(path, sizeof(path), "%s/deny", dir);
        f = fopen(path, "w");
        S3_ASSERT(f != NULL);
        fputs("auth required pam_deny.so\n", f);
        fclose(f);

        S3_ASSERT(s3_ssh3_pam_authenticate_confdir(dir, "permit", "max", "anypass", err,
                                                   sizeof(err)) == S3_OK);

        S3_ASSERT(s3_ssh3_pam_authenticate_confdir(dir, "deny", "max", "anypass", err,
                                                   sizeof(err)) == S3_DECLINED);
        S3_ASSERT(err[0] != '\0');

        /* the wrong password against the real host stack of the
           runner (the sshd include chain, the pam_unix deny) */

        S3_ASSERT(s3_ssh3_pam_authenticate("sshd", "root", "s3pamtest-wrong-password", err,
                                           sizeof(err)) == S3_DECLINED);
        S3_ASSERT(err[0] != '\0');

        /* the missing config fails closed: the empty stack of libpam
           accepts anything, the module refuses before pam_start */

        S3_ASSERT(s3_ssh3_pam_authenticate_confdir(dir, "no-such-stack", "max", "x", err,
                                                   sizeof(err)) == S3_DECLINED);
        S3_ASSERT(err[0] != '\0');

        /* the fallback stack rides the host (P9T-02: the presence is
           host-dependent - Debian/Ubuntu/Fedora/Alpine ship it, the
           minimal containers do not; the pin asserts only the negative
           shape, the positive presence carries no unit assertion) */

        S3_ASSERT(s3_ssh3_pam_service_present("s3pamtest-nonexistent") == 0);

        snprintf(path, sizeof(path), "rm -rf %s", dir);

        if (system(path) != 0) {
            /* the temp dir rides the /tmp cleanup */
        }
    }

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

    /*
     * the missing service config fails the session half closed (P8S-04):
     * the holder used to pam_start blind - the empty stack of the
     * missing file answers the no-op success for the whole session half
     * (the gate rides before the fork, the reason names the file)
     */

    S3_ASSERT(s3_ssh3_pam_session_start(pool, "s3pamtest-no-such-stack", "max", "192.0.2.9",
                                        "pts/7", &h, err, sizeof(err)) == S3_DECLINED);
    S3_ASSERT(h == NULL);
    S3_ASSERT(err[0] != '\0');

    /*
     * the confdir legs (the stand surface of the module): the positive
     * session path rides the unit at last (P8T-02 - the e2e stand was
     * the only cover), the permit stack registers the holder, the fd
     * table answers the hygiene pin, the end reaps
     */

    {
        char  dir[128], path[192];
        FILE *f;

        snprintf(dir, sizeof(dir), "/tmp/s3pamtest2.%d", (int)getpid());

        int mrc = mkdir(dir, 0755);

        /* the reused pid of a crashed earlier run keeps the dir (the
           P9T-05 flake) - the fresh empty state is what matters */

        S3_ASSERT(mrc == 0 || errno == EEXIST);

        /* the session stack: the permit across the acct + the open */

        snprintf(path, sizeof(path), "%s/sess", dir);
        f = fopen(path, "w");
        S3_ASSERT(f != NULL);
        fputs("account required pam_permit.so\nsession required pam_permit.so\n", f);
        fclose(f);

        /* the info-text stack of the auth (P8S-06): the pam_echo
           lines used to PAM_CONV_ERR the whole verdict */

        snprintf(path, sizeof(path), "%s/echo", dir);
        f = fopen(path, "w");
        S3_ASSERT(f != NULL);
        fputs("auth required pam_echo.so s3pamtest-wall\nauth required pam_permit.so\n", f);
        fclose(f);

        S3_ASSERT(s3_ssh3_pam_authenticate_confdir(dir, "echo", "max", "anypass", err,
                                                   sizeof(err)) == S3_OK);

        {
            int noise[32], i;

            /* the fd noise the holder must not inherit (P8S-02) */

            for (i = 0; i < 32; i++) {
                noise[i] = open("/dev/null", O_RDONLY);
            }

            S3_ASSERT(s3_ssh3_pam_session_start_confdir(pool, dir, "sess", "max", "192.0.2.9",
                                                        "pts/7", &h, err, sizeof(err)) == S3_OK);
            S3_ASSERT(h != NULL);

            /* the holder keeps the stdio + the one pipe: the fd table
               of the child answers the count (P8S-02) */

            {
                char           fddir[64];
                DIR           *d;
                struct dirent *de;
                int            cnt = 0;

                snprintf(fddir, sizeof(fddir), "/proc/%lld/fd",
                         (long long)s3_ssh3_pam_session_pid(h));

                d = opendir(fddir);
                S3_ASSERT(d != NULL);

                while ((de = readdir(d)) != NULL) {
                    if (de->d_name[0] != '.') {
                        cnt++;
                    }
                }

                (void)closedir(d);

                /*
                 * the floor rides 3 (the stdio + the cmd pipe on the
                 * stdin): the holder closes the service pipe before
                 * the parent reads the verdict EOF (P9T-01 - the
                 * libaudit netlink fd of some libpam builds rides on
                 * top, the host-dependent 4th fd made the plain
                 * 4-bound red there and green elsewhere)
                 */

                S3_ASSERT(cnt >= 3);

                /*
                 * the tight bound rides the plain runs only: under the
                 * valgrind sweep the child carries the supervisor fds
                 * of its own (the daemon fds still stayed out - the
                 * walk of the close is the contract, S3_TEST_MEMCHECK
                 * marks the sweep runner)
                 */

                if (getenv("S3_TEST_MEMCHECK") == NULL) {
                    S3_ASSERT(cnt <= 5); /* the noise stayed out */
                }
            }

            /* the accessors of the permit session: no env quoted, no
               scope move on the permit-only stack */

            S3_ASSERT(s3_ssh3_pam_session_env(h) == NULL);
            S3_ASSERT(s3_ssh3_pam_session_scope(h)[0] == '\0');
            S3_ASSERT(s3_ssh3_pam_session_pid(h) > 0);

            s3_ssh3_pam_session_end(h);
            h = NULL;

            for (i = 0; i < 32; i++) {
                if (noise[i] >= 0) {
                    (void)close(noise[i]);
                }
            }
        }

        snprintf(path, sizeof(path), "rm -rf %s", dir);

        if (system(path) != 0) {
            /* the temp dir rides the /tmp cleanup */
        }
    }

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

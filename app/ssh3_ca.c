/*
 * Copyright (C) 2026 the ssh3-c authors
 */

/*
 * the CLI of the own certification authority (the wave 19, PLAN.md
 * 19): init / sign-server / sign-client / revoke / rotate over the
 * state directory of s3_ssh3_ca
 *
 * the state directory resolves SSH3_CA_DIR first, then ~/.ssh3/ca -
 * the same shape the daemon and the client ride for their ssh3 home
 */

#include <s3_core.h>
#include <s3_palloc.h>
#include <s3_ssh3_ca.h>

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if (S3_WIN32)
#include <direct.h>
#else
#include <pwd.h>
#include <unistd.h>
#endif

static s3_log_t s3_ca_log = {0, S3_INVALID_FILE};

static void
usage(FILE *out)
{
    fprintf(out, "usage: ssh3-ca <command> [args]\n\n"
                 "the own certification authority of the ssh3-c set (the root,\n"
                 "the issuance and the revocation of the state directory):\n\n"
                 "  init <dir>\n"
                 "              generate the root (ed25519, 10 years) and the\n"
                 "              state index; an existing state declines\n"
                 "  sign-server <csr> <out>\n"
                 "              issue the server cert of the CSR (the SAN of\n"
                 "              the request, 825 days, chain + root in out)\n"
                 "  sign-client <csr> <out> <user>\n"
                 "              issue the client cert, the CN rides the user\n"
                 "              (the mapping of the server auth)\n"
                 "  revoke <serial|cert.pem>\n"
                 "              mark the cert revoked, regenerate crl.pem\n"
                 "  rotate\n"
                 "              back the state aside, fresh root; the old\n"
                 "              certs need the re-issuance\n\n"
                 "the state directory: SSH3_CA_DIR, the remembered init "
                 "<dir> (~/.ssh3/ca.dir) or ~/.ssh3/ca\n");
}

/* the home of the user (the marker and the default state live here) */

static int
s3_ca_home(char *buf, size_t len)
{
#if (S3_WIN32)
    const char *home = getenv("USERPROFILE");

    if (home == NULL || home[0] == '\0') {
        return -1;
    }

    (void)snprintf(buf, len, "%s", home);

    return 0;
#else
    const char *home = getenv("HOME");

    if (home == NULL || home[0] == '\0') {
        struct passwd *pw = getpwuid(getuid());

        if (pw == NULL || pw->pw_dir == NULL) {
            return -1;
        }

        home = pw->pw_dir;
    }

    (void)snprintf(buf, len, "%s", home);

    return 0;
#endif
}

/* the state directory: the env rides first, the remembered init
 * <dir> marker second (P6A-02 - the explicit init used to create a
 * root no later command ever saw), the home default last */

static int
s3_ca_dir(char *buf, size_t len)
{
    const char *env = getenv("SSH3_CA_DIR");
    char        home[512], marker[640], line[512];
    FILE       *f;

    if (env != NULL && env[0] != '\0') {
        (void)snprintf(buf, len, "%s", env);
        return 0;
    }

    if (s3_ca_home(home, sizeof(home)) != 0) {
        return -1;
    }

    /* the explicit bound compose: the format-truncation tripwire of
     * gcc reads the unknown len against the home tail */

    {
        size_t hn = strlen(home);
        size_t tail = hn + (sizeof("\\.ssh3\\ca") > sizeof("/.ssh3/ca") ? sizeof("\\.ssh3\\ca")
                                                                        : sizeof("/.ssh3/ca"));

        if (tail > len) {
            return -1;
        }
    }

#if (S3_WIN32)
    (void)snprintf(marker, sizeof(marker), "%s\\.ssh3\\ca.dir", home);
#else
    (void)snprintf(marker, sizeof(marker), "%s/.ssh3/ca.dir", home);
#endif

    f = fopen(marker, "r");

    if (f != NULL) {

        if (fgets(line, sizeof(line), f) != NULL) {

            size_t n = strlen(line);
            int    whole = strchr(line, '\n') != NULL;

            while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r')) {
                line[--n] = '\0';
            }

            /* the unterminated line is the corrupt marker (P8A-02):
             * the silent tail used to open a foreign root from a
             * truncated path - the corrupt marker falls to the home
             * default with the operator line */

            if (!whole && !feof(f)) {
                fprintf(stderr,
                        "ssh3-ca: the marker %s is corrupt (the line is "
                        "unterminated), the home default rides\n",
                        marker);
            } else if (n > 0) {

                (void)snprintf(buf, len, "%s", line);
                (void)fclose(f);
                return 0;
            }
        }

        (void)fclose(f);
    }

    {
        size_t hn = strlen(home);

#if (S3_WIN32)
        (void)memcpy(buf, home, hn);
        (void)memcpy(buf + hn, "\\.ssh3\\ca", sizeof("\\.ssh3\\ca"));
#else
        (void)memcpy(buf, home, hn);
        (void)memcpy(buf + hn, "/.ssh3/ca", sizeof("/.ssh3/ca"));
#endif
    }

    return 0;
}

int
main(int argc, char **argv)
{
    char dir[512], home[512];

    if (argc < 2 || strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0) {
        usage(stdout);
        return argc < 2 ? 1 : 0;
    }

    if (s3_ca_dir(dir, sizeof(dir)) != 0) {
        fprintf(stderr, "ssh3-ca: the state directory is unresolved (no "
                        "SSH3_CA_DIR, no home)\n");
        return 1;
    }

    if (strcmp(argv[1], "init") == 0) {

        char       *resolved;
        const char *target = argc >= 3 ? argv[2] : dir;

        if (s3_ssh3_ca_init(target, NULL) != S3_OK) {
            fprintf(stderr,
                    "ssh3-ca: the state of %s was not created (an "
                    "existing ca.key declines)\n",
                    target);
            return 1;
        }

        /* the marker rides the canonical absolute path (P8A-02): the
         * raw argv used to resolve from the cwd of the following
         * command - the relative init made a root no later command
         * saw.  the NULL target lets the resolver allocate (P9A-01:
         * the fixed 512 slot overflowed the stack when the canonical
         * form of a long cwd rode past it) */

#if (S3_WIN32)
        resolved = _fullpath(NULL, target, 0);
#else
        resolved = realpath(target, NULL);
#endif
        if (resolved == NULL) {
            fprintf(stderr, "ssh3-ca: the canonical path of %s is unresolved\n", target);
            return 1;
        }

        target = resolved;

        printf("the CA state of %s rides: ca.key + ca.pem + index\n", target);

        /* the explicit directory rides the marker (P6A-02): the
         * following commands open the same root - the unremembered
         * init signed with the stale home root silently */

        if (strcmp(target, dir) != 0 && s3_ca_home(home, sizeof(home)) == 0) {
            char  marker[640];
            FILE *f;

#if (S3_WIN32)
            (void)snprintf(marker, sizeof(marker), "%s\\.ssh3\\ca.dir", home);
#else
            (void)snprintf(marker, sizeof(marker), "%s/.ssh3/ca.dir", home);
#endif

            f = fopen(marker, "w");

            if (f != NULL) {
                (void)fprintf(f, "%s\n", target);
                (void)fclose(f);

                printf("the following commands ride %s (the marker rides the same file)\n", target);
            } else {

                /* the operator learns the marker died (P8A-03): the
                 * silent skip used to leave the next command on the
                 * stale home root */

                fprintf(stderr, "ssh3-ca: the marker %s is not written (%s)\n", marker,
                        strerror(errno));
            }
        }

        free(resolved);

        return 0;
    }

    if (strcmp(argv[1], "sign-server") == 0 || strcmp(argv[1], "sign-client") == 0) {

        s3_pool_t    *pool;
        s3_ssh3_ca_t *ca = NULL;
        const char   *csr, *out, *user;
        char          serial[64];

        if (strcmp(argv[1], "sign-server") == 0) {
            if (argc != 4) {
                usage(stderr);
                return 1;
            }

            csr = argv[2];
            out = argv[3];
            user = NULL;
        } else {
            if (argc != 5) {
                usage(stderr);
                return 1;
            }

            csr = argv[2];
            out = argv[3];
            user = argv[4];
        }

        pool = s3_create_pool(4096, &s3_ca_log);

        if (pool == NULL || s3_ssh3_ca_open(dir, pool, NULL, &ca) != S3_OK) {
            fprintf(stderr,
                    "ssh3-ca: the state of %s is unreadable (run "
                    "init first)\n",
                    dir);
            return 1;
        }

        memset(serial, 0, sizeof(serial));

        if (s3_ssh3_ca_sign(ca, csr, out,
                            strcmp(argv[1], "sign-client") == 0 ? S3_SSH3_CA_CLIENT
                                                                : S3_SSH3_CA_SERVER,
                            user, serial, sizeof(serial)) != S3_OK) {
            fprintf(stderr,
                    "ssh3-ca: the CSR of %s did not issue (the body "
                    "is unreadable or the signature is broken)\n",
                    csr);
            return 1;
        }

        printf("%s issued: %s (serial %s)\n", argv[1], out, serial);

        return 0;
    }

    if (strcmp(argv[1], "revoke") == 0) {

        s3_pool_t    *pool;
        s3_ssh3_ca_t *ca = NULL;

        if (argc != 3) {
            usage(stderr);
            return 1;
        }

        pool = s3_create_pool(4096, &s3_ca_log);

        if (pool == NULL || s3_ssh3_ca_open(dir, pool, NULL, &ca) != S3_OK) {
            fprintf(stderr,
                    "ssh3-ca: the state of %s is unreadable (run "
                    "init first)\n",
                    dir);
            return 1;
        }

        if (s3_ssh3_ca_revoke(ca, argv[2]) == S3_OK) {
            printf("revoked: %s (crl.pem regenerated)\n", argv[2]);

            return 0;
        }

        fprintf(stderr,
                "ssh3-ca: the revoke of %s declined (the serial is "
                "unknown or the state is frozen)\n",
                argv[2]);

        return 1;
    }

    if (strcmp(argv[1], "rotate") == 0) {

        size_t retired = 0;

        if (s3_ssh3_ca_rotate(dir, NULL, &retired) != S3_OK) {
            fprintf(stderr,
                    "ssh3-ca: the rotation of %s failed (the backup "
                    "rename or the fresh init)\n",
                    dir);
            return 1;
        }

        printf("the CA rotated: the old state backs aside, %zu cert(s) "
               "need the re-issuance\n",
               retired);

        return 0;
    }

    fprintf(stderr, "ssh3-ca: unknown command %s\n", argv[1]);
    usage(stderr);

    return 1;
}

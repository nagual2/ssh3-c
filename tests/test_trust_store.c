/*
 * Copyright (C) 2026 the ssh3-c authors
 */

/*
 * the trust store of the wave 14 (PLAN.md 14, phase 1a): the policy
 * parse, the own build (the embedded roots + the bundle overlays),
 * the system build (the platform paths + the own set, the union
 * never worse than the system alone), the test bundle path hook.
 * The verified update leg (the pass 6 P6S-08) rides the real
 * transport against a loopback TLS endpoint: the self-signed peer
 * the unverified shape accepted refuses, the anchor carrying the
 * endpoint lands the bundle
 */

#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <errno.h>
#include <sys/stat.h>
#include <time.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#if (S3_WIN32)
#include <direct.h>
#else
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/wait.h>
#endif

#include <s3_core.h>
#include <s3_trust_store.h>

#if !defined(S3_WIN32)
#include <s3_nonblocking.h>
#endif

/* the cert fixture and the log of the harness only: the client and
 * the lockstep machines stay out (the unused statics of -Werror) */

#define S3_TEST_TLS_NO_CLIENT
#define S3_TEST_TLS_NO_LOCKSTEP

#include "s3_quic_tls_helper.h"

/* the endpoint shape of the verified dial (P7S-11): the self-signed
 * peer carrying the loopback IP SANs - the IP literal of the dial
 * pins against the iPAddress list now, the bare CN rode the chain
 * check alone (the loopback legs are unix-only) */

#if !defined(S3_WIN32)

static int
s3_test_tls_gen_cert_ip(u_char *cert, size_t *cert_len, u_char *key, size_t *key_len)
{
    BIO            *rbio, *kbio, *wbio;
    X509           *x509 = NULL;
    EVP_PKEY       *pkey = NULL;
    X509_EXTENSION *ext;
    u_char         *pem;
    long            n;
    int             ok = -1;

    if (s3_test_tls_gen_cert(cert, cert_len, key, key_len) != 0) {
        return -1;
    }

    rbio = BIO_new_mem_buf(cert, (int)*cert_len);
    kbio = BIO_new_mem_buf(key, (int)*key_len);

    if (rbio != NULL && kbio != NULL) {
        x509 = PEM_read_bio_X509(rbio, NULL, NULL, NULL);
        pkey = PEM_read_bio_PrivateKey(kbio, NULL, NULL, NULL);
    }

    BIO_free(rbio);
    BIO_free(kbio);

    if (x509 == NULL || pkey == NULL) {
        X509_free(x509);
        EVP_PKEY_free(pkey);
        return -1;
    }

    ext = X509V3_EXT_nconf_nid(NULL, NULL, NID_subject_alt_name, "IP:127.0.0.1,IP:::1");

    /* X509_sign rides the signature size - the success is the
     * positive return, the == 1 form misreads the 71-byte EC DER */

    if (ext != NULL && X509_add_ext(x509, ext, -1) == 1 &&
        X509_sign(x509, pkey, EVP_sha256()) > 0) {
        wbio = BIO_new(BIO_s_mem());

        if (wbio != NULL && PEM_write_bio_X509(wbio, x509) == 1) {
            n = BIO_get_mem_data(wbio, &pem);

            if (n > 0) {
                *cert_len = (size_t)n;
                memcpy(cert, pem, *cert_len);
                ok = 0;
            }
        }

        BIO_free(wbio);
    }

    X509_EXTENSION_free(ext);
    X509_free(x509);
    EVP_PKEY_free(pkey);

    return ok;
}

#endif /* !S3_WIN32 */

/* the env write of the test (the CRT of the windows leg carries no
 * setenv): the SSL_CERT_FILE mechanics of the system union test */

static void
s3_test_env_set(const char *key, const char *val)
{
#if (S3_WIN32)
    (void)_putenv_s(key, val);
#else
    (void)setenv(key, val, 1);
#endif
}

static void
s3_test_dir_make(const char *dir)
{
#if (S3_WIN32)
    (void)_mkdir(dir);
#else
    (void)mkdir(dir, 0700);
#endif
}

static int
test_policy_parse(void)
{
    s3_trust_policy_t p = S3_TRUST_POLICY_OWN;

    S3_ASSERT(s3_trust_policy_parse("own", &p) == 0 && p == S3_TRUST_POLICY_OWN);
    S3_ASSERT(s3_trust_policy_parse("OWN", &p) == 0 && p == S3_TRUST_POLICY_OWN);
    S3_ASSERT(s3_trust_policy_parse("system", &p) == 0 && p == S3_TRUST_POLICY_SYSTEM);
    S3_ASSERT(s3_trust_policy_parse("System", &p) == 0 && p == S3_TRUST_POLICY_SYSTEM);
    S3_ASSERT(s3_trust_policy_parse("bogus", &p) != 0);
    S3_ASSERT(s3_trust_policy_parse("", &p) != 0);
    S3_ASSERT(s3_trust_policy_parse(NULL, &p) != 0);

    /* the names ride back (the error messages and the logs) */

    S3_ASSERT(strcmp(s3_trust_policy_name(S3_TRUST_POLICY_OWN), "own") == 0);
    S3_ASSERT(strcmp(s3_trust_policy_name(S3_TRUST_POLICY_SYSTEM), "system") == 0);

    return s3_test_failures;
}

static unsigned
s3_store_certs(SSL_CTX *ctx)
{
    return sk_X509_OBJECT_num(X509_STORE_get0_objects(SSL_CTX_get_cert_store(ctx)));
}

static int
test_build_own(void)
{
    SSL_CTX *ctx;

    s3_test_tls_log_init();

    ctx = SSL_CTX_new(TLS_client_method());
    S3_ASSERT(ctx != NULL);

    /* the own policy: the embedded ISRG pair rides, the absent
     * bundle files ride quiet (the plain fresh-home shape) */

    S3_ASSERT(s3_trust_store_build(ctx, S3_TRUST_POLICY_OWN, &s3_test_tls_log) == S3_OK);
    S3_ASSERT(s3_store_certs(ctx) >= 2);

    SSL_CTX_free(ctx);

    /* the second build rides the duplicates as no-ops (the re-dial
     * of the same process re-runs the bootstrap) */

    ctx = SSL_CTX_new(TLS_client_method());
    S3_ASSERT(ctx != NULL);
    S3_ASSERT(s3_trust_store_build(ctx, S3_TRUST_POLICY_OWN, &s3_test_tls_log) == S3_OK);
    S3_ASSERT(s3_store_certs(ctx) >= 2);
    SSL_CTX_free(ctx);

    return s3_test_failures;
}

static int
test_build_system_union(void)
{
    SSL_CTX *ctx_own, *ctx_sys;
    unsigned own_n, sys_n;
    char     path[128];

    s3_test_tmp_template(path, sizeof(path), "s3tscpXXXXXX");
    int      fd;
    FILE    *f;

    s3_test_tls_log_init();

    ctx_own = SSL_CTX_new(TLS_client_method());
    ctx_sys = SSL_CTX_new(TLS_client_method());
    S3_ASSERT(ctx_own != NULL && ctx_sys != NULL);

    S3_ASSERT(s3_trust_store_build(ctx_own, S3_TRUST_POLICY_OWN, &s3_test_tls_log) == S3_OK);

    own_n = s3_store_certs(ctx_own);

    /* the deterministic platform set: SSL_CERT_FILE is read by
     * set_default_verify_paths at the call time - one generated
     * certificate rides the system side and the union contract
     * shows its strict part without any host guarantee */

    {
        u_char cert[4096], key[4096];
        size_t cert_len = 0, key_len = 0;

        S3_ASSERT(s3_test_tls_gen_cert(cert, &cert_len, key, &key_len) == 0);

        fd = mkstemp(path);
        S3_ASSERT(fd != -1);

        f = fopen(path, "wb");
        S3_ASSERT(f != NULL);
        fwrite(cert, 1, cert_len, f);
        (void)fclose(f);
    }

    s3_test_env_set("SSL_CERT_FILE", path);

    S3_ASSERT(s3_trust_store_build(ctx_sys, S3_TRUST_POLICY_SYSTEM, &s3_test_tls_log) == S3_OK);

    sys_n = s3_store_certs(ctx_sys);

    /* the union contract: at least the own set, strictly more with
     * the platform certificate present (the unix strict part rides
     * the SSL_CERT_FILE fixture; the win strict part rides the
     * machine stores - the assert rides the unix leg only) */

    S3_ASSERT(sys_n >= own_n);

#if !(S3_WIN32)
    S3_ASSERT(sys_n == own_n + 1);
#endif

    s3_test_env_set("SSL_CERT_FILE", "");
    (void)unlink(path);

    SSL_CTX_free(ctx_own);
    SSL_CTX_free(ctx_sys);

    return s3_test_failures;
}

/*
 * the trust update of the wave 14 phase 1c: the fetched bundle body
 * validates (every PEM block a certificate, the count floor), the
 * landing is atomic (tmp+rename) into the state dir, the manifest
 * names the source and the sha256; the fetch hook carries the
 * fixture (zero network)
 */

static char        s3_update_dir[1024];
static s3_str_t    s3_update_body;
static const char *s3_update_hook_url;

static s3_int_t
s3_test_update_fetch(const char *url, s3_str_t *out)
{
    s3_update_hook_url = url;

    out->data = s3_alloc(s3_update_body.len + 1, &s3_test_tls_log);
    memcpy(out->data, s3_update_body.data, s3_update_body.len);
    out->len = s3_update_body.len;

    return S3_OK;
}

static int
test_update(void)
{
    char        line[160], cmd[1100];
    u_char      cert[4096], key[4096];
    size_t      cert_len = 0, key_len = 0;
    FILE       *f;
    const char *bundle;

    s3_test_tls_log_init();

    {
        char tup[128];

        s3_test_tmp_template(tup, sizeof(tup), "s3tup");
        snprintf(s3_update_dir, sizeof(s3_update_dir), "%s.%d", tup, (int)getpid());
    }

    s3_test_dir_make(s3_update_dir);

    /* the fixture: the two generated PEM certificates glued (the
     * count floor of the product rides 30, the test hook points
     * lower) */

    S3_ASSERT(s3_test_tls_gen_cert(cert, &cert_len, key, &key_len) == 0);

    s3_update_body.len = cert_len * 2;
    s3_update_body.data = s3_alloc(s3_update_body.len, &s3_test_tls_log);
    memcpy(s3_update_body.data, cert, cert_len);
    memcpy(s3_update_body.data + cert_len, cert, cert_len);

    s3_trust_update_set_dir(s3_update_dir);
    s3_trust_update_set_min_certs(2);
    s3_trust_update_set_fetch(s3_test_update_fetch);

    S3_ASSERT(s3_trust_update_run("https://trust.example/bundle.pem", &s3_test_tls_log) == S3_OK);
    S3_ASSERT(strcmp(s3_update_hook_url, "https://trust.example/bundle.pem") == 0);

    bundle = s3_trust_bundle_path_get();
    S3_ASSERT(bundle != NULL);

    f = fopen(bundle, "rb");
    S3_ASSERT(f != NULL);
    S3_ASSERT(fgets(line, sizeof(line), f) != NULL);
    S3_ASSERT(strncmp(line, "-----BEGIN CERTIFICATE-----", 27) == 0);
    (void)fclose(f);

    /* the manifest names the source and the sha256 of the body */

    {
        char mpath[1200];

        snprintf(mpath, sizeof(mpath), "%s/trust-bundle.pem.man", s3_update_dir);

        f = fopen(mpath, "rb");
        S3_ASSERT(f != NULL);
        S3_ASSERT(fgets(line, sizeof(line), f) != NULL);
        S3_ASSERT(strstr(line, "https://trust.example/bundle.pem") == line);
        S3_ASSERT(fgets(line, sizeof(line), f) != NULL);
        S3_ASSERT(strlen(line) == 65); /* the sha256 hex + the newline */
        (void)fclose(f);
    }

    /* the invalid body refuses: the truncated pem block never
     * lands (the store copy of the previous run stays) */

    s3_update_body.len = 40;
    memcpy(s3_update_body.data, "-----BEGIN CERTIFICATE-----\nnot-a-cert\n", 40);

    S3_ASSERT(s3_trust_update_run("https://trust.example/bad.pem", &s3_test_tls_log) != S3_OK);

    /* the count floor refuses the single-cert body */

    s3_trust_update_set_min_certs(30);

    S3_ASSERT(s3_test_tls_gen_cert(cert, &cert_len, key, &key_len) == 0);
    memcpy(s3_update_body.data, cert, cert_len);
    s3_update_body.len = cert_len;

    S3_ASSERT(s3_trust_update_run("https://trust.example/one.pem", &s3_test_tls_log) != S3_OK);

    s3_trust_update_set_min_certs(0);
    s3_trust_update_set_fetch(NULL);
    s3_trust_update_set_dir(NULL);

    snprintf(cmd, sizeof(cmd), "rm -rf %s", s3_update_dir);

    if (system(cmd) != 0) {
        /* the wipe of the test dir is best effort */
    }

    return s3_test_failures;
}

static int
test_bundle_overlay(void)
{
    SSL_CTX *ctx;
    char     path[128];

    s3_test_tmp_template(path, sizeof(path), "s3tbndXXXXXX");
    int      fd;
    FILE    *f;
    unsigned before, after;

    s3_test_tls_log_init();

    /* the generated self-signed certificate rides the overlay
     * fixture (the content of the file is arbitrary trust, the
     * store counts it) */

    {
        u_char cert[4096], key[4096];
        size_t cert_len = 0, key_len = 0;

        S3_ASSERT(s3_test_tls_gen_cert(cert, &cert_len, key, &key_len) == 0);

        fd = mkstemp(path);
        S3_ASSERT(fd != -1);
        (void)close(fd);

        f = fopen(path, "wb");
        S3_ASSERT(f != NULL);
        fwrite(cert, 1, cert_len, f);
        (void)fclose(f);
    }

    ctx = SSL_CTX_new(TLS_client_method());
    S3_ASSERT(ctx != NULL);

    S3_ASSERT(s3_trust_store_build(ctx, S3_TRUST_POLICY_OWN, &s3_test_tls_log) == S3_OK);
    before = s3_store_certs(ctx);

    /* the overlay hook points the build at the fixture (the test
     * twin of ~/.ssh3/trust-bundle.pem) */

    s3_trust_store_set_bundle_path(path);

    S3_ASSERT(s3_trust_store_build(ctx, S3_TRUST_POLICY_OWN, &s3_test_tls_log) == S3_OK);
    after = s3_store_certs(ctx);

    /* the self-signed fixture is a duplicate of nothing: the count
     * grows by the overlay entry */

    S3_ASSERT(after == before + 1);

    /* the NULL restores the default path */

    s3_trust_store_set_bundle_path(NULL);

    (void)unlink(path);
    SSL_CTX_free(ctx);

    return s3_test_failures;
}

/*
 * the verified update leg (the pass 6 P6S-08): the default fetch
 * refuses the plain http scheme before any dial, the self-signed
 * https endpoint refuses against the client anchors (the SSH3_CA_
 * BUNDLE the chase store rides), the anchor carrying the endpoint
 * verifies and the bundle lands.  The forked one-shot TLS server is
 * the test_ssh3_aia canon shape; the fork legs ride the posix build,
 * the windows leg keeps the scheme refusal
 */

#if !defined(S3_WIN32)

static int
s3_up_tcp_listen(unsigned *port_out)
{
    struct sockaddr_in a;
    socklen_t          alen = sizeof(a);
    int                fd;

    fd = socket(AF_INET, SOCK_STREAM, 0);

    if (fd == -1) {
        return -1;
    }

    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(0x7f000001);
    a.sin_port = 0;

    if (bind(fd, (struct sockaddr *)&a, sizeof(a)) != 0 || listen(fd, 8) != 0 ||
        getsockname(fd, (struct sockaddr *)&a, &alen) != 0) {
        s3_test_close(fd);

        return -1;
    }

    *port_out = ntohs(a.sin_port);

    return fd;
}

/* the stale connections of a leg drain behind the fetch: the failed
 * handshake of leg A must not ride into the accept of leg B */

static void
s3_up_drain(int lfd)
{
    for (;;) {

        int cfd = accept(lfd, NULL, NULL);

        if (cfd == -1) {
            return;
        }

        s3_test_close(cfd);
    }
}

/* the dial of the parent may take a beat behind the fork and the
 * listener rides non-blocking (the drain left it there): the accept
 * waits the bounded window - the aia canon shape */

static int
s3_up_accept_wait(int lfd, time_t deadline)
{
    for (;;) {

        int cfd = accept(lfd, NULL, NULL);

        if (cfd != -1) {
            return cfd;
        }

        if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
            return -1;
        }

        if (time(NULL) >= deadline) {
            return -1;
        }

        usleep(20000);
    }
}

static void
s3_up_https_serve(int lfd, X509 *cert, EVP_PKEY *key, const char *body, size_t blen)
{
    char           hdr[128], req[1024];
    SSL_CTX       *sctx;
    SSL           *ssl;
    int            cfd, n;
    struct timeval tv;

    cfd = s3_up_accept_wait(lfd, time(NULL) + 5);

    if (cfd == -1) {
        return;
    }

    tv.tv_sec = 5;
    tv.tv_usec = 0;

    (void)setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    sctx = SSL_CTX_new(TLS_server_method());

    if (sctx == NULL || SSL_CTX_use_certificate(sctx, cert) != 1 ||
        SSL_CTX_use_PrivateKey(sctx, key) != 1) {

        ERR_clear_error();
        SSL_CTX_free(sctx);
        s3_test_close(cfd);

        return;
    }

    ssl = SSL_new(sctx);

    if (ssl == NULL) {
        ERR_clear_error();
        SSL_CTX_free(sctx);
        s3_test_close(cfd);

        return;
    }

    SSL_set_fd(ssl, cfd);

    if (SSL_accept(ssl) != 1) {

        /* the refused leg A lands here: the client walked away from
         * the handshake the anchors did not verify */

        ERR_clear_error();
        SSL_free(ssl);
        SSL_CTX_free(sctx);
        s3_test_close(cfd);

        return;
    }

    (void)SSL_read(ssl, req, sizeof(req));

    n = snprintf(hdr, sizeof(hdr),
                 "HTTP/1.1 200 OK\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n", blen);

    (void)SSL_write(ssl, hdr, n);
    (void)SSL_write(ssl, body, (int)blen);
    (void)SSL_shutdown(ssl);

    SSL_free(ssl);
    SSL_CTX_free(sctx);
    s3_test_close(cfd);
}

static pid_t
s3_up_fork_serve(int lfd, X509 *cert, EVP_PKEY *key, const char *body, size_t blen)
{
    pid_t pid = fork();

    if (pid == 0) {
        s3_up_https_serve(lfd, cert, key, body, blen);
        _exit(0);
    }

    return pid;
}

#endif /* !S3_WIN32 */

static int
test_update_verified(void)
{
    char updir[1024], cmd[1100];

    s3_test_tls_log_init();

    {
        char tuv[128];

        s3_test_tmp_template(tuv, sizeof(tuv), "s3tuv");
        snprintf(updir, sizeof(updir), "%s.%d", tuv, (int)getpid());
    }

    s3_test_dir_make(updir);

    s3_trust_update_set_dir(updir);
    s3_trust_update_set_min_certs(2);
    s3_trust_update_set_fetch(NULL);

    /* the scheme refusal rides before any dial: the roots that
     * anchor every later dial do not ride the plaintext (the port 1
     * refuses too - the assertion holds both before and after the
     * fix, the contract is the shape) */

    S3_ASSERT(s3_trust_update_run("http://127.0.0.1:1/bundle.pem", &s3_test_tls_log) != S3_OK);

    /* the dial policy gates the operator url too (P7S-11): the
     * private literal refuses before any dial */

    S3_ASSERT(s3_trust_update_run("https://10.0.0.5/bundle.pem", &s3_test_tls_log) != S3_OK);

#if !defined(S3_WIN32)

    {
        char        bundle[1200], url[128], line[160];
        u_char      ep_pem[4096], key[4096], cert[4096], body[8192];
        size_t      ep_len = 0, key_len = 0, cert_len = 0, body_len;
        const char *landed;
        FILE       *f;
        int         lfd, wst = 0;
        unsigned    port = 0;
        X509       *tls_cert;
        EVP_PKEY   *tls_key;
        BIO        *bio;
        pid_t       pid;

        lfd = s3_up_tcp_listen(&port);
        S3_ASSERT(lfd != -1);

        /* the listener rides non-blocking for the whole leg pair:
         * the accept-wait loop of the serve children and the drain
         * share the shape */

        S3_ASSERT(s3_nonblocking(lfd) == S3_OK);

        snprintf(url, sizeof(url), "https://127.0.0.1:%u/bundle.pem", port);

        /* the endpoint fixture: the PEM strings of the gen helper
         * read back into the server objects, the body carries the
         * same PEM glued twice (the floor of two certificates); the
         * endpoint carries the loopback IP SAN - the verified dial
         * pins the IP literal against it (P7S-11) */

        S3_ASSERT(s3_test_tls_gen_cert_ip(ep_pem, &ep_len, key, &key_len) == 0);

        body_len = ep_len * 2;

        S3_ASSERT(body_len <= sizeof(body));

        memcpy(body, ep_pem, ep_len);
        memcpy(body + ep_len, ep_pem, ep_len);

        bio = BIO_new_mem_buf(ep_pem, (int)ep_len);
        S3_ASSERT(bio != NULL);
        tls_cert = PEM_read_bio_X509(bio, NULL, NULL, NULL);
        BIO_free(bio);
        S3_ASSERT(tls_cert != NULL);

        bio = BIO_new_mem_buf(key, (int)key_len);
        S3_ASSERT(bio != NULL);
        tls_key = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);
        BIO_free(bio);
        S3_ASSERT(tls_key != NULL);

        /* leg A: the bundle of unrelated trust refuses the endpoint
         * - the pre-fix shape rode the answer in over the
         * unauthenticated TLS and landed it */

        S3_ASSERT(s3_test_tls_gen_cert(cert, &cert_len, key, &key_len) == 0);

        snprintf(bundle, sizeof(bundle), "%s/unrelated.pem", updir);

        f = fopen(bundle, "wb");
        S3_ASSERT(f != NULL);
        fwrite(cert, 1, cert_len, f);
        (void)fclose(f);

        s3_test_env_set("SSH3_CA_BUNDLE", bundle);

        /* the loopback mirror rides the corporate-PKI escape: the
         * dial policy refuses the private literal without it (the
         * unset rides right after the legs) */

        setenv("S3_AIA_ALLOW_PRIVATE", "1", 1);

        pid = s3_up_fork_serve(lfd, tls_cert, tls_key, (const char *)body, body_len);
        S3_ASSERT(pid != -1);

        S3_ASSERT(s3_trust_update_run(url, &s3_test_tls_log) != S3_OK);

        (void)waitpid(pid, &wst, 0);
        s3_up_drain(lfd);

        snprintf(bundle, sizeof(bundle), "%s/trust-bundle.pem", updir);
        f = fopen(bundle, "rb");
        S3_ASSERT(f == NULL); /* the unverified answer did not land */

        /* leg B: the bundle carrying the endpoint anchors it alone
         * (the PARTIAL_CHAIN semantics of the chase store) - the
         * same answer now lands */

        snprintf(bundle, sizeof(bundle), "%s/anchored.pem", updir);

        bio = BIO_new_file(bundle, "w");
        S3_ASSERT(bio != NULL);
        S3_ASSERT(PEM_write_bio_X509(bio, tls_cert) == 1);
        BIO_free(bio);

        s3_test_env_set("SSH3_CA_BUNDLE", bundle);

        pid = s3_up_fork_serve(lfd, tls_cert, tls_key, (const char *)body, body_len);
        S3_ASSERT(pid != -1);

        S3_ASSERT(s3_trust_update_run(url, &s3_test_tls_log) == S3_OK);

        (void)waitpid(pid, &wst, 0);
        s3_up_drain(lfd);

        unsetenv("S3_AIA_ALLOW_PRIVATE");

        landed = s3_trust_bundle_path_get();
        S3_ASSERT(landed != NULL);
        S3_ASSERT(strstr(landed, "trust-bundle.pem") != NULL);

        f = fopen(landed, "rb");
        S3_ASSERT(f != NULL);
        S3_ASSERT(fgets(line, sizeof(line), f) != NULL);
        S3_ASSERT(strncmp(line, "-----BEGIN CERTIFICATE-----", 27) == 0);
        (void)fclose(f);

        X509_free(tls_cert);
        EVP_PKEY_free(tls_key);
        s3_test_close(lfd);
    }

#endif /* !S3_WIN32 */

    s3_test_env_set("SSH3_CA_BUNDLE", "");
    s3_trust_update_set_min_certs(0);
    s3_trust_update_set_dir(NULL);

    snprintf(cmd, sizeof(cmd), "rm -rf %s", updir);

    if (system(cmd) != 0) {
        /* the wipe of the test dir is best effort */
    }

    return s3_test_failures;
}

static int
test_trust_store(void)
{
    (void)setvbuf(stdout, NULL, _IONBF, 0);

    test_policy_parse();
    test_build_own();
    test_build_system_union();
    test_bundle_overlay();
    test_update();
    test_update_verified();

    OPENSSL_cleanup();

    return s3_test_failures;
}

S3_TEST_MAIN(test_trust_store)

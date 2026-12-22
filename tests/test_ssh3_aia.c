/*
 * Copyright (C) 2026 the ssh3-c authors
 */

/*
 * the AIA chase units (PLAN.md 10, T1 + T2, canon 2.6): the caIssuers
 * extraction, the answer parsing, the offline gate, the cache round
 * trip, the chase walk (success, two fetches, depth cap, budget,
 * rogue answers), the stale and the poisoned cache shapes and the T1
 * bootstrap of the embedded roots plus the user bundle.
 *
 * The network rides the fetch hook - the unit tests never dial out:
 * the hook answers from the in-memory PEM of the fixture certificates,
 * and the "zero network" legs arm the hook to fail on any call (a
 * call would fail the leg, the canon warm-cache semantics is what
 * rides the assertion).
 */

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#if (S3_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <sys/socket.h>
#endif

#include <s3_nonblocking.h>
#include <s3_https_fetch.h>
#include <s3_ssh3_aia.h>
#include "s3_test.h"

#if (S3_WIN32)
#include <direct.h>
#else
#include <fcntl.h>
#include <netdb.h>
#include <setjmp.h>
#include <signal.h>
#include <sys/wait.h>
#endif

#if (S3_WIN32)
#define s3_aia_setenv(k, v) _putenv_s(k, v)
#else
#define s3_aia_setenv(k, v) setenv(k, v, 1)
#endif

static s3_log_t s3_aia_test_log;

/*
 * the fixture: the anchor root, the intermediate, the leaf, a wrong
 * certificate (signed by the root, no usable caIssuers URI), a rogue
 * self-signed CA, a self-signed leaf, the two-fetch chain (leafA <-
 * b1 <- b2 <- root) and the deep chain for the depth cap (leaf2 <-
 * c1 <- ... <- c9 <- rogue, the top rides outside the anchors)
 */

static EVP_PKEY *fx_root_key;
static X509     *fx_root;

static EVP_PKEY *fx_i1_key;
static X509     *fx_i1;

static EVP_PKEY *fx_leaf_key;
static X509     *fx_leaf;

static EVP_PKEY *fx_wrong_key;
static X509     *fx_wrong;

static EVP_PKEY *fx_rogue_key;
static X509     *fx_rogue;

static EVP_PKEY *fx_self_key;
static X509     *fx_self;

static EVP_PKEY *fx_la_key, *fx_b1_key, *fx_b2_key;
static X509     *fx_la, *fx_b1, *fx_b2;

#define S3_AIA_CHAIN_N 10 /* leaf2 + 9 intermediates */

static EVP_PKEY *fx_chain_key[S3_AIA_CHAIN_N];
static X509     *fx_chain[S3_AIA_CHAIN_N];

/* the PEM texts of the hook answers (the caIssuers bodies) */

static char fx_pem_i1[2048], fx_pem_rogue[2048], fx_pem_b1[2048], fx_pem_b2[2048],
    fx_pem_chain[S3_AIA_CHAIN_N][2048];

/* the urls the fixture AIA extensions announce */

static const char *fx_url_i1 = "http://127.0.0.1:48080/inter.pem";
static const char *fx_url_b1 = "http://127.0.0.1:48080/chain-a.pem";
static const char *fx_url_b2 = "http://127.0.0.1:48080/chain-b.pem";
static char        fx_url_chain[S3_AIA_CHAIN_N][64];

/* the work tree of the cache legs (the HOME of the run) */

static char s3_aia_work[1024];

/* the fetch hook: the url map of the caIssuers answers, the call
 * counter and the forced failure of the offline legs */

typedef struct {
    const char *url;
    const char *pem;
} s3_aia_hook_entry_t;

static s3_aia_hook_entry_t s3_aia_hook_map[16];
static unsigned            s3_aia_hook_n;
static int                 s3_aia_hook_calls;
static int                 s3_aia_hook_fail;

static void
s3_aia_hook_reset(void)
{
    s3_aia_hook_n = 0;
    s3_aia_hook_calls = 0;
    s3_aia_hook_fail = 0;
}

static void
s3_aia_hook_add(const char *url, const char *pem)
{
    if (s3_aia_hook_n < sizeof(s3_aia_hook_map) / sizeof(s3_aia_hook_map[0])) {
        s3_aia_hook_map[s3_aia_hook_n].url = url;
        s3_aia_hook_map[s3_aia_hook_n].pem = pem;
        s3_aia_hook_n++;
    }
}

static s3_int_t
s3_aia_hook_fetch(const char *url, unsigned timeout_sec, s3_str_t *body)
{
    unsigned i;

    (void)timeout_sec;

    s3_aia_hook_calls++;

    if (s3_aia_hook_fail) {
        return S3_ERROR;
    }

    for (i = 0; i < s3_aia_hook_n; i++) {

        size_t len;

        if (strcmp(s3_aia_hook_map[i].url, url) != 0) {
            continue;
        }

        len = strlen(s3_aia_hook_map[i].pem);
        body->data = s3_alloc(len, NULL);

        if (body->data == NULL) {
            return S3_ERROR;
        }

        memcpy(body->data, s3_aia_hook_map[i].pem, len);
        body->len = len;

        return S3_OK;
    }

    return S3_ERROR;
}

/* the DER SHA-256 of a certificate as hex (the fingerprint compare of
 * the cache round trip and the embedded roots) */

static int
s3_aia_der_sha256(X509 *cert, char *hex, size_t cap)
{
    u_char  *der = NULL;
    int      der_len;
    u_char   md[EVP_MAX_MD_SIZE];
    unsigned md_len;
    size_t   i;

    der_len = i2d_X509(cert, &der);

    if (der_len <= 0 || !EVP_Digest(der, (size_t)der_len, md, &md_len, EVP_sha256(), NULL)) {
        OPENSSL_free(der);
        ERR_clear_error();
        return -1;
    }

    OPENSSL_free(der);

    if (cap < (size_t)md_len * 2 + 1) {
        return -1;
    }

    for (i = 0; i < md_len; i++) {
        sprintf(hex + i * 2, "%02x", md[i]);
    }

    return 0;
}

static int
s3_aia_der_equal(X509 *a, X509 *b)
{
    u_char *da = NULL, *db = NULL;
    int     la, lb, eq;

    la = i2d_X509(a, &da);
    lb = i2d_X509(b, &db);

    eq = la > 0 && la == lb && memcmp(da, db, (size_t)la) == 0;

    OPENSSL_free(da);
    OPENSSL_free(db);

    return eq;
}

static char *
s3_aia_pem_of(X509 *cert, char *buf, size_t cap)
{
    BIO    *bio;
    u_char *p = NULL;
    long    len;

    bio = BIO_new(BIO_s_mem());

    if (bio == NULL || PEM_write_bio_X509(bio, cert) != 1) {
        BIO_free(bio);
        ERR_clear_error();
        return NULL;
    }

    len = BIO_get_mem_data(bio, &p);

    if (len <= 0 || (size_t)len >= cap) {
        BIO_free(bio);
        return NULL;
    }

    memcpy(buf, p, (size_t)len);
    buf[len] = '\0';

    BIO_free(bio);

    return buf;
}

/* the certificate factory: the subject CN, the issuer (NULL = self),
 * the CA flag, the SAN and the AIA ext text; the EC P-256 keys keep
 * the fixture fast */

static long s3_aia_serial = 100;

static int
s3_aia_cert_make(EVP_PKEY **out_key, X509 **out_cert, const char *cn, X509 *issuer,
                 EVP_PKEY *issuer_key, int ca, const char *san, const char *aia)
{
    EVP_PKEY       *pkey;
    X509           *x;
    X509_NAME      *name;
    X509_EXTENSION *ext;

    pkey = EVP_EC_gen("P-256");

    if (pkey == NULL) {
        return -1;
    }

    x = X509_new();

    if (x == NULL) {
        EVP_PKEY_free(pkey);
        return -1;
    }

    X509_set_version(x, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(x), (int)s3_aia_serial++);
    X509_gmtime_adj(X509_getm_notBefore(x), 0);
    X509_gmtime_adj(X509_getm_notAfter(x), 31536000);
    X509_set_pubkey(x, pkey);

    name = X509_get_subject_name(x);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const unsigned char *)cn, -1, -1, 0);

    if (ca) {
        ext = X509V3_EXT_nconf_nid(NULL, NULL, NID_basic_constraints, "critical,CA:TRUE");

        if (ext == NULL || X509_add_ext(x, ext, -1) != 1) {
            X509_EXTENSION_free(ext);
            X509_free(x);
            EVP_PKEY_free(pkey);
            ERR_clear_error();
            return -1;
        }

        X509_EXTENSION_free(ext);
    }

    if (san != NULL) {
        ext = X509V3_EXT_nconf_nid(NULL, NULL, NID_subject_alt_name, san);

        if (ext == NULL || X509_add_ext(x, ext, -1) != 1) {
            X509_EXTENSION_free(ext);
            X509_free(x);
            EVP_PKEY_free(pkey);
            ERR_clear_error();
            return -1;
        }

        X509_EXTENSION_free(ext);
    }

    if (aia != NULL) {
        ext = X509V3_EXT_nconf_nid(NULL, NULL, NID_info_access, aia);

        if (ext == NULL || X509_add_ext(x, ext, -1) != 1) {
            X509_EXTENSION_free(ext);
            X509_free(x);
            EVP_PKEY_free(pkey);
            ERR_clear_error();
            return -1;
        }

        X509_EXTENSION_free(ext);
    }

    /* the self-signed form rides the subject as the issuer */

    X509_set_issuer_name(x, issuer != NULL ? X509_get_subject_name(issuer) : name);

    if (X509_sign(x, issuer_key != NULL ? issuer_key : pkey, EVP_sha256()) == 0) {
        X509_free(x);
        EVP_PKEY_free(pkey);
        ERR_clear_error();
        return -1;
    }

    *out_key = pkey;
    *out_cert = x;

    return 0;
}

static X509_STORE *
s3_aia_store_root(void)
{
    X509_STORE *store = X509_STORE_new();

    if (store == NULL) {
        return NULL;
    }

    if (X509_STORE_add_cert(store, fx_root) != 1) {
        X509_STORE_free(store);
        ERR_clear_error();
        return NULL;
    }

    return store;
}

/* the count of the store certificates matching the subject needle */

static int
s3_aia_store_count(X509_STORE *store, const char *needle)
{
    STACK_OF(X509_OBJECT) * objs;
    int n, i, hits = 0;

    if (store == NULL) {
        return -1;
    }

    objs = X509_STORE_get0_objects(store);
    n = sk_X509_OBJECT_num(objs);

    for (i = 0; i < n; i++) {

        X509_OBJECT *o = sk_X509_OBJECT_value(objs, i);
        char         buf[256];

        if (X509_OBJECT_get_type(o) != X509_LU_X509) {
            continue;
        }

        X509_NAME_oneline(X509_get_subject_name(X509_OBJECT_get0_X509(o)), buf, sizeof(buf));

        if (strstr(buf, needle) != NULL) {
            hits++;
        }
    }

    return hits;
}

static void
s3_aia_work_reset(void)
{
    DIR           *dir;
    struct dirent *e;
    char           path[1300]; /* the work (1024) + the separator + the d_name (255) */

    dir = opendir(s3_aia_work);

    if (dir != NULL) {

        while ((e = readdir(dir)) != NULL) {

            if (e->d_name[0] == '.') {
                continue;
            }

            snprintf(path, sizeof(path), "%s/%s", s3_aia_work, e->d_name);
            (void)unlink(path);
        }

        closedir(dir);
    }
}

/* the plain TLS 1.3 handshake over a BIO pair: the client carries the
 * store of the anchors (the complete() gate reads it), the server
 * presents the certificate alone (leaf-only) */

static SSL *
s3_aia_client_ssl(SSL_CTX **ctx_out, SSL_CTX **srv_ctx_out, SSL **srv_out, X509 *leaf,
                  EVP_PKEY *leaf_key, X509 *anchor)
{
    SSL_CTX *cctx, *sctx;
    SSL     *cli, *srv;
    BIO     *b1, *b2;
    int      done_c = 0, done_s = 0, iter;

    cctx = SSL_CTX_new(TLS_client_method());
    sctx = SSL_CTX_new(TLS_server_method());

    if (cctx == NULL || sctx == NULL) {
        SSL_CTX_free(cctx);
        SSL_CTX_free(sctx);
        ERR_clear_error();
        return NULL;
    }

    /* the record-only shape: the handshake never aborts on the chain,
     * the store carries the anchors for the chase gate */

    SSL_CTX_set_verify(cctx, SSL_VERIFY_NONE, NULL);

    if (X509_STORE_add_cert(SSL_CTX_get_cert_store(cctx), anchor) != 1 ||
        SSL_CTX_use_certificate(sctx, leaf) != 1 || SSL_CTX_use_PrivateKey(sctx, leaf_key) != 1) {
        ERR_clear_error();
        SSL_CTX_free(cctx);
        SSL_CTX_free(sctx);
        return NULL;
    }

    cli = SSL_new(cctx);
    srv = SSL_new(sctx);

    b1 = BIO_new(BIO_s_bio());
    b2 = BIO_new(BIO_s_bio());

    if (cli == NULL || srv == NULL || b1 == NULL || b2 == NULL || BIO_make_bio_pair(b1, b2) != 1) {
        SSL_free(cli);
        SSL_free(srv);
        BIO_free(b1);
        BIO_free(b2);
        SSL_CTX_free(cctx);
        SSL_CTX_free(sctx);
        ERR_clear_error();
        return NULL;
    }

    SSL_set_bio(cli, b1, b1);
    SSL_set_bio(srv, b2, b2);

    SSL_set_connect_state(cli);
    SSL_set_accept_state(srv);

    for (iter = 0; iter < 100 && !(done_c && done_s); iter++) {

        if (!done_c) {
            int rc = SSL_connect(cli);

            if (rc == 1) {
                done_c = 1;

            } else {
                int err = SSL_get_error(cli, rc);

                if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
                    goto failed;
                }
            }
        }

        if (!done_s) {
            int rc = SSL_accept(srv);

            if (rc == 1) {
                done_s = 1;

            } else {
                int err = SSL_get_error(srv, rc);

                if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
                    goto failed;
                }
            }
        }
    }

    if (!(done_c && done_s)) {
        goto failed;
    }

    *ctx_out = cctx;
    *srv_ctx_out = sctx;
    *srv_out = srv;

    return cli;

failed:

    ERR_clear_error();
    SSL_free(cli);
    SSL_free(srv);
    SSL_CTX_free(cctx);
    SSL_CTX_free(sctx);

    return NULL;
}

/*
 * the legs
 */

static int
test_caissuers_url(void)
{
    char url[S3_AIA_URL_MAX];

    /* the leaf announces the caIssuers URI of its issuer */

    S3_ASSERT(s3_ssh3_aia_caissuers_url(fx_leaf, url, sizeof(url)) == S3_OK);
    S3_ASSERT(strcmp(url, fx_url_i1) == 0);

    /* the root carries no AIA at all */

    S3_ASSERT(s3_ssh3_aia_caissuers_url(fx_root, url, sizeof(url)) == S3_DECLINED);

    /* the non-URI locations ride past (the registeredID shape) */

    S3_ASSERT(s3_ssh3_aia_caissuers_url(fx_wrong, url, sizeof(url)) == S3_DECLINED);

    /* the oversized url refuses (the buffer bound) */

    S3_ASSERT(s3_ssh3_aia_caissuers_url(fx_leaf, url, 8) == S3_DECLINED);

    /* the argument guards */

    S3_ASSERT(s3_ssh3_aia_caissuers_url(NULL, url, sizeof(url)) == S3_ERROR);

    return s3_test_failures;
}

static int
test_parse_body(void)
{
    X509   *cert;
    u_char *der = NULL;
    int     der_len;

    /* the PEM form (the servers in the wild serve it) */

    cert = s3_ssh3_aia_parse_body((const u_char *)fx_pem_i1, strlen(fx_pem_i1));
    S3_ASSERT(cert != NULL);
    S3_ASSERT(s3_aia_der_equal(cert, fx_i1));
    X509_free(cert);

    /* the DER form (the RFC 5280 answer) */

    der_len = i2d_X509(fx_i1, &der);
    S3_ASSERT(der_len > 0);

    cert = s3_ssh3_aia_parse_body(der, (size_t)der_len);
    S3_ASSERT(cert != NULL);
    S3_ASSERT(s3_aia_der_equal(cert, fx_i1));
    X509_free(cert);
    OPENSSL_free(der);

    /* the garbage refuses */

    S3_ASSERT(s3_ssh3_aia_parse_body((const u_char *)"hello", 5) == NULL);
    S3_ASSERT(s3_ssh3_aia_parse_body(NULL, 5) == NULL);
    S3_ASSERT(s3_ssh3_aia_parse_body((const u_char *)fx_pem_i1, 0) == NULL);

    /* the body cap rides the parse too */

    {
        u_char *big = malloc(S3_AIA_FETCH_BYTES_MAX + 1);

        if (big != NULL) {
            memset(big, 0x30, S3_AIA_FETCH_BYTES_MAX + 1);
            S3_ASSERT(s3_ssh3_aia_parse_body(big, S3_AIA_FETCH_BYTES_MAX + 1) == NULL);
            free(big);
        }
    }

    return s3_test_failures;
}

static int
test_gate(void)
{
    X509_STORE *store = s3_aia_store_root();
    STACK_OF(X509) * untrusted;
    X509    *rogue_leaf;
    unsigned ok;

    S3_ASSERT(store != NULL);

    /* the complete chain: the leaf through the intermediate into the
     * anchor of the store */

    untrusted = sk_X509_new_null();
    sk_X509_push(untrusted, fx_i1);

    ok = s3_ssh3_aia_gate(fx_leaf, untrusted, store, X509_PURPOSE_SSL_SERVER);
    S3_ASSERT(ok == 1);

    sk_X509_free(untrusted);

    /* the missing intermediate: the gate refuses */

    ok = s3_ssh3_aia_gate(fx_leaf, NULL, store, X509_PURPOSE_SSL_SERVER);
    S3_ASSERT(ok == 0);

    /* the rogue chain: the leaf of the rogue CA builds nothing into
     * the anchor store - the fetched material rides the untrusted
     * side only, this is what neutralizes a MITM answer */

    {
        EVP_PKEY *rl_key;

        S3_ASSERT(s3_aia_cert_make(&rl_key, &rogue_leaf, "aia-test-rogue-leaf", fx_rogue,
                                   fx_rogue_key, 0, NULL, NULL) == 0);

        untrusted = sk_X509_new_null();
        sk_X509_push(untrusted, fx_rogue);

        ok = s3_ssh3_aia_gate(rogue_leaf, untrusted, store, X509_PURPOSE_SSL_SERVER);
        S3_ASSERT(ok == 0);

        sk_X509_free(untrusted);
        X509_free(rogue_leaf);
        EVP_PKEY_free(rl_key);
    }

    /* the anchors are the argument of the guard */

    S3_ASSERT(s3_ssh3_aia_gate(fx_leaf, NULL, NULL, X509_PURPOSE_SSL_SERVER) == 0);

    X509_STORE_free(store);

    return s3_test_failures;
}

static int
test_cache(void)
{
    char  path[1200];
    X509 *cert;

    /* the path form: the SHA-256 of the url, the .pem suffix */

    S3_ASSERT(s3_ssh3_aia_cache_path(s3_aia_work, fx_url_i1, path, sizeof(path)) == S3_OK);
    S3_ASSERT(strncmp(path, s3_aia_work, strlen(s3_aia_work)) == 0);

    {
        const char *file = strrchr(path, '/');

        S3_ASSERT(file != NULL);
        file++;

        S3_ASSERT(strlen(file) == 64 + 4);
        S3_ASSERT(strcmp(file + 64, ".pem") == 0);
    }

    /* the round trip: the stored certificate rides back identical */

    S3_ASSERT(s3_ssh3_aia_cache_store(s3_aia_work, fx_url_i1, fx_i1) == S3_OK);

    cert = s3_ssh3_aia_cache_load(s3_aia_work, fx_url_i1);
    S3_ASSERT(cert != NULL);
    S3_ASSERT(s3_aia_der_equal(cert, fx_i1));
    X509_free(cert);

    /* the miss of an unrecorded url */

    S3_ASSERT(s3_ssh3_aia_cache_load(s3_aia_work, "http://127.0.0.1:48080/none.pem") == NULL);

    /* the poisoned file is a plain miss, not a crash */

    {
        FILE *f = fopen(path, "w");

        S3_ASSERT(f != NULL);
        fputs("poisoned", f);
        fclose(f);

        S3_ASSERT(s3_ssh3_aia_cache_load(s3_aia_work, fx_url_i1) == NULL);
    }

    /* the argument guards */

    S3_ASSERT(s3_ssh3_aia_cache_store(NULL, fx_url_i1, fx_i1) == S3_ERROR);
    S3_ASSERT(s3_ssh3_aia_cache_load(NULL, fx_url_i1) == NULL);
    S3_ASSERT(s3_ssh3_aia_cache_path(NULL, fx_url_i1, path, sizeof(path)) == S3_ERROR);

    return s3_test_failures;
}

static int
test_chase_once(void)
{
    X509_STORE *store = s3_aia_store_root();
    STACK_OF(X509) * presented, *fetched = NULL;
    s3_ssh3_aia_chase_t ch;

    S3_ASSERT(store != NULL);

    /* the plain walk: the leaf-only presentation, the hook serves the
     * intermediate, the gate lands the chain in the anchor */

    s3_aia_hook_reset();
    s3_aia_hook_add(fx_url_i1, fx_pem_i1);

    s3_ssh3_aia_chase_init(&ch, store, NULL);
    ch.fetch = s3_aia_hook_fetch;

    presented = sk_X509_new_null();
    sk_X509_push(presented, fx_leaf);

    S3_ASSERT(s3_ssh3_aia_chase_once(&ch, presented, 0, &fetched) == S3_OK);
    S3_ASSERT(fetched != NULL);
    S3_ASSERT(sk_X509_num(fetched) == 1);
    S3_ASSERT(s3_aia_der_equal(sk_X509_value(fetched, 0), fx_i1));
    S3_ASSERT(s3_aia_hook_calls == 1);

    sk_X509_pop_free(fetched, X509_free);
    sk_X509_free(presented);

    /* the two-fetch walk: leafA <- b1 <- b2 <- root, the intermediate
     * and its issuer both ride the caIssuers answers */

    s3_aia_hook_reset();

    s3_aia_hook_add(fx_url_b1, fx_pem_b1);
    s3_aia_hook_add(fx_url_b2, fx_pem_b2);

    s3_ssh3_aia_chase_init(&ch, store, NULL);
    ch.fetch = s3_aia_hook_fetch;

    presented = sk_X509_new_null();
    sk_X509_push(presented, fx_la);

    S3_ASSERT(s3_ssh3_aia_chase_once(&ch, presented, 0, &fetched) == S3_OK);
    S3_ASSERT(fetched != NULL);
    S3_ASSERT(sk_X509_num(fetched) == 2);
    S3_ASSERT(s3_aia_der_equal(sk_X509_value(fetched, 0), fx_b1));
    S3_ASSERT(s3_aia_der_equal(sk_X509_value(fetched, 1), fx_b2));
    S3_ASSERT(s3_aia_hook_calls == 2);

    sk_X509_pop_free(fetched, X509_free);
    sk_X509_free(presented);

    /* the rogue answer: the certificate that did not issue the child
     * never enters the chase */

    s3_aia_hook_reset();
    s3_aia_hook_add(fx_url_i1, fx_pem_rogue);

    s3_ssh3_aia_chase_init(&ch, store, NULL);
    ch.fetch = s3_aia_hook_fetch;

    presented = sk_X509_new_null();
    sk_X509_push(presented, fx_leaf);

    S3_ASSERT(s3_ssh3_aia_chase_once(&ch, presented, 0, &fetched) == S3_DECLINED);
    S3_ASSERT(fetched == NULL);
    S3_ASSERT(s3_aia_hook_calls == 1);

    sk_X509_free(presented);

    /* the self-referential AIA: the answer is the child itself, the
     * issuer check refuses and the walk stops (the anchors here are
     * the rogue, so the loop control does not pass early) */

    s3_aia_hook_reset();
    s3_aia_hook_add(fx_url_i1, fx_pem_i1);

    {
        X509_STORE *rogue_store = X509_STORE_new();

        S3_ASSERT(rogue_store != NULL);
        S3_ASSERT(X509_STORE_add_cert(rogue_store, fx_rogue) == 1);

        s3_ssh3_aia_chase_init(&ch, rogue_store, NULL);
        ch.fetch = s3_aia_hook_fetch;

        presented = sk_X509_new_null();
        sk_X509_push(presented, fx_i1);

        S3_ASSERT(s3_ssh3_aia_chase_once(&ch, presented, 0, &fetched) == S3_DECLINED);
        S3_ASSERT(fetched == NULL);
        S3_ASSERT(s3_aia_hook_calls == 1);

        sk_X509_free(presented);
        X509_STORE_free(rogue_store);
    }

    X509_STORE_free(store);

    return s3_test_failures;
}

static int
test_chase_cache(void)
{
    X509_STORE *store = s3_aia_store_root();
    STACK_OF(X509) * presented, *fetched = NULL;
    s3_ssh3_aia_chase_t ch;

    S3_ASSERT(store != NULL);

    /* the warm cache keeps the pass off the network entirely: the
     * hook is armed to fail on any call, a call would fail the leg */

    s3_aia_work_reset();
    s3_aia_hook_reset();
    s3_aia_hook_fail = 1;

    S3_ASSERT(s3_ssh3_aia_cache_store(s3_aia_work, fx_url_i1, fx_i1) == S3_OK);

    s3_ssh3_aia_chase_init(&ch, store, s3_aia_work);
    ch.fetch = s3_aia_hook_fetch;

    presented = sk_X509_new_null();
    sk_X509_push(presented, fx_leaf);

    S3_ASSERT(s3_ssh3_aia_chase_once(&ch, presented, 1, &fetched) == S3_OK);
    S3_ASSERT(fetched != NULL);
    S3_ASSERT(sk_X509_num(fetched) == 1);
    S3_ASSERT(s3_aia_hook_calls == 0); /* zero network, the canon 2.6 warm shape */

    sk_X509_pop_free(fetched, X509_free);
    sk_X509_free(presented);

    /* the stale entry (a certificate that does not issue the child)
     * falls through to the network and gets rewritten behind it */

    s3_aia_work_reset();
    s3_aia_hook_reset();

    S3_ASSERT(s3_ssh3_aia_cache_store(s3_aia_work, fx_url_i1, fx_wrong) == S3_OK);
    s3_aia_hook_add(fx_url_i1, fx_pem_i1);

    s3_ssh3_aia_chase_init(&ch, store, s3_aia_work);
    ch.fetch = s3_aia_hook_fetch;

    presented = sk_X509_new_null();
    sk_X509_push(presented, fx_leaf);

    S3_ASSERT(s3_ssh3_aia_chase_once(&ch, presented, 1, &fetched) == S3_OK);
    S3_ASSERT(fetched != NULL);
    S3_ASSERT(s3_aia_hook_calls == 1);

    sk_X509_pop_free(fetched, X509_free);
    sk_X509_free(presented);

    {
        X509 *cert = s3_ssh3_aia_cache_load(s3_aia_work, fx_url_i1);

        S3_ASSERT(cert != NULL);
        S3_ASSERT(s3_aia_der_equal(cert, fx_i1)); /* the fresh answer behind the stale one */
        X509_free(cert);
    }

    /* the poisoned entry and the offline network: the passes decline
     * and never wedge (the canon stale/poisoned shape) */

    s3_aia_work_reset();
    s3_aia_hook_reset();
    s3_aia_hook_fail = 1;

    S3_ASSERT(s3_ssh3_aia_cache_store(s3_aia_work, fx_url_i1, fx_wrong) == S3_OK);

    s3_ssh3_aia_chase_init(&ch, store, s3_aia_work);
    ch.fetch = s3_aia_hook_fetch;

    presented = sk_X509_new_null();
    sk_X509_push(presented, fx_leaf);

    S3_ASSERT(s3_ssh3_aia_chase_once(&ch, presented, 1, &fetched) == S3_DECLINED);
    S3_ASSERT(s3_ssh3_aia_chase_once(&ch, presented, 0, &fetched) == S3_DECLINED);
    S3_ASSERT(fetched == NULL);

    sk_X509_free(presented);

    X509_STORE_free(store);

    return s3_test_failures;
}

static int
test_chase_caps(void)
{
    X509_STORE *store = s3_aia_store_root();
    STACK_OF(X509) * presented, *fetched = NULL;
    s3_ssh3_aia_chase_t ch;
    unsigned            i;

    S3_ASSERT(store != NULL);

    /* the depth cap: the chain runs 9 intermediates deep with the top
     * riding outside the anchors, the walk stops at 8 fetches and the
     * incomplete chain declines */

    s3_aia_hook_reset();

    for (i = 0; i + 1 < (unsigned)S3_AIA_CHAIN_N; i++) {
        s3_aia_hook_add(fx_url_chain[i], fx_pem_chain[i + 1]);
    }

    s3_ssh3_aia_chase_init(&ch, store, NULL);
    ch.fetch = s3_aia_hook_fetch;

    presented = sk_X509_new_null();
    sk_X509_push(presented, fx_chain[0]);

    S3_ASSERT(s3_ssh3_aia_chase_once(&ch, presented, 0, &fetched) == S3_DECLINED);
    S3_ASSERT(fetched == NULL);
    S3_ASSERT(s3_aia_hook_calls == S3_AIA_DEPTH_MAX);

    sk_X509_free(presented);

    /* the budget: the expired deadline stops the walk before any
     * fetch */

    s3_aia_hook_reset();

    s3_ssh3_aia_chase_init(&ch, store, NULL);
    ch.fetch = s3_aia_hook_fetch;
    ch.deadline = (unsigned long)time(NULL) - 1;

    presented = sk_X509_new_null();
    sk_X509_push(presented, fx_leaf);

    S3_ASSERT(s3_ssh3_aia_chase_once(&ch, presented, 0, &fetched) == S3_DECLINED);
    S3_ASSERT(fetched == NULL);
    S3_ASSERT(s3_aia_hook_calls == 0);

    sk_X509_free(presented);

    /* the argument guards */

    s3_ssh3_aia_chase_init(&ch, store, NULL);
    ch.fetch = s3_aia_hook_fetch;

    presented = sk_X509_new_null();
    sk_X509_push(presented, fx_leaf);

    S3_ASSERT(s3_ssh3_aia_chase_once(&ch, NULL, 0, &fetched) == S3_ERROR);
    S3_ASSERT(s3_ssh3_aia_chase_once(NULL, presented, 0, &fetched) == S3_ERROR);

    sk_X509_free(presented);

    X509_STORE_free(store);

    return s3_test_failures;
}

/*
 * the loopback listener of the real-transport legs (the fetch units
 * below): the ephemeral port of 127.0.0.1, the fd out
 */

static int
s3_aia_tcp_listen(unsigned *port_out)
{
    struct sockaddr_in a;
    socklen_t          alen = sizeof(a);
    int volatile fd; /* volatile: the caller leg carries sigsetjmp */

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

/* the stale connections of a leg drain behind the fetch: the backlog
 * keeps the abandoned dials of the failed handshakes alive and the
 * next child would accept the dead one instead of its own */

#if !defined(S3_WIN32)

static void
s3_aia_tcp_drain(int lfd)
{
    /* the portable non-blocking switch (the fcntl shape is posix only) */

    if (s3_nonblocking(lfd) != S3_OK) {
        return;
    }

    for (;;) {

        int cfd = accept(lfd, NULL, NULL);

        if (cfd == -1) {
            return;
        }

        s3_test_close(cfd);
    }
}

#endif /* !S3_WIN32: every caller of the drain rides the posix legs */

/*
 * the stall leg of the real fetch (the A-2 residual): the endpoint
 * that accepts and then never sends and never closes must ride the
 * fetch deadline out - the pre-fix shape retried the SO_RCVTIMEO
 * reads forever, the watchdog below caps the leg itself (the RED run
 * demonstrated the stall safely instead of hanging the suite)
 */

#if !defined(S3_WIN32)

static sigjmp_buf s3_aia_stall_jmp;
static sig_atomic_t volatile s3_aia_stall_fired;

static void
s3_aia_stall_watch(int sig)
{
    (void)sig;

    s3_aia_stall_fired = 1;
    siglongjmp(s3_aia_stall_jmp, 1);
}

#endif

static int
test_fetch_stall(void)
{
    char     url[128];
    int      lfd;
    unsigned port = 0;

    lfd = s3_aia_tcp_listen(&port);
    S3_ASSERT(lfd != -1);

    snprintf(url, sizeof(url), "http://127.0.0.1:%u/stall", port);

    /* nothing accepts, nothing reads, nothing writes back - the
     * request rides the kernel backlog alone */

#if !defined(S3_WIN32)

    time_t t0 = time(NULL);

    (void)signal(SIGALRM, s3_aia_stall_watch);
    s3_aia_stall_fired = 0;

    if (sigsetjmp(s3_aia_stall_jmp, 1) == 0) {

        s3_str_t resp;
        unsigned status = 0;
        s3_int_t volatile rc = S3_ERROR;

        s3_str_null(&resp);

        alarm(8);

        rc = s3_https_fetch_to(url, "GET", NULL, NULL, NULL, 2, &status, &resp);

        alarm(0);

        S3_ASSERT(rc == S3_ERROR);
        S3_ASSERT(resp.data == NULL);

        /* the deadline, not the watchdog, rode the failure out */

        S3_ASSERT((long)(time(NULL) - t0) < 8);
    }

    else {

        printf("the stall fetch rode past the 8s watchdog\n");
        S3_ASSERT(s3_aia_stall_fired == 0);
    }

    (void)signal(SIGALRM, SIG_DFL);
#else
    {
        s3_str_t resp;
        unsigned status = 0;

        S3_ASSERT(s3_https_fetch_to(url, "GET", NULL, NULL, NULL, 2, &status, &resp) == S3_ERROR);
    }
#endif

    s3_test_close(lfd);

    return s3_test_failures;
}

/*
 * the rebinding leg of the chase (the A-1 residual): the policy pass
 * vets the resolver answer, the dial must ride the vetted list only -
 * the hook answers the public documentation address first and the
 * loopback on every next call (the rebind shape); the loopback
 * listener counts the arrivals, the pre-fix shape dialed it behind
 * the second resolution
 */

static int s3_aia_rebind_calls;

static s3_int_t
s3_aia_rebind_resolve(const char *host, struct sockaddr_storage *addrs, size_t *n, size_t cap)
{
    struct sockaddr_in *a4;

    (void)host;
    (void)cap;

    s3_aia_rebind_calls++;

    memset(&addrs[0], 0, sizeof(addrs[0]));

    a4 = (struct sockaddr_in *)&addrs[0];
    a4->sin_family = AF_INET;
    a4->sin_port = 0;

    if (s3_aia_rebind_calls == 1) {
        (void)inet_pton(AF_INET, "192.0.2.1", &a4->sin_addr);

    } else {
        (void)inet_pton(AF_INET, "127.0.0.1", &a4->sin_addr);
    }

    *n = 1;

    return S3_OK;
}

static int
test_chase_rebind(void)
{
    char      url[128], aia[160];
    int       lfd, cfd;
    unsigned  port = 0;
    X509     *leaf;
    EVP_PKEY *leaf_key;
    STACK_OF(X509) * presented, *fetched = NULL;
    X509_STORE         *store;
    s3_ssh3_aia_chase_t ch;
    s3_int_t            rc;

    /* the attacker endpoint: the listener never accepts during the
     * call - a post-fix dial must never arrive (the loopback answer
     * of the rebind never surfaces) */

    lfd = s3_aia_tcp_listen(&port);
    S3_ASSERT(lfd != -1);

    snprintf(url, sizeof(url), "http://localhost:%u/attacker.pem", port);
    snprintf(aia, sizeof(aia), "caIssuers;URI:%s", url);

    S3_ASSERT(s3_aia_cert_make(&leaf_key, &leaf, "aia-rebind-leaf", fx_rogue, fx_rogue_key, 0, NULL,
                               aia) == 0);

    store = s3_aia_store_root();
    S3_ASSERT(store != NULL);

    /* the default transport (no fetch hook): the vet pass rides the
     * counting resolve stub */

    s3_ssh3_aia_set_fetch(NULL);
    s3_ssh3_aia_set_resolve(s3_aia_rebind_resolve);
    s3_aia_rebind_calls = 0;

    presented = sk_X509_new_null();
    S3_ASSERT(presented != NULL);
    S3_ASSERT(sk_X509_push(presented, leaf) == 1);

    s3_ssh3_aia_chase_init(&ch, store, NULL);
    ch.deadline = (unsigned long)time(NULL) + 3;

    rc = s3_ssh3_aia_chase_once(&ch, presented, 0, &fetched);

    S3_ASSERT(rc == S3_DECLINED);
    S3_ASSERT(fetched == NULL);

    /* the single resolution of the walk: the vet pass called, the
     * fetch never resolved again */

    S3_ASSERT(s3_aia_rebind_calls == 1);

    /* the loopback endpoint stayed quiet */

    S3_ASSERT(s3_nonblocking(lfd) == S3_OK);

    cfd = accept(lfd, NULL, NULL);
    S3_ASSERT(cfd == -1);

    if (cfd != -1) {
        s3_test_close(cfd);
    }

    s3_test_close(lfd);

    sk_X509_pop_free(presented, X509_free);

    if (fetched != NULL) {
        sk_X509_pop_free(fetched, X509_free);
    }

    /* the declined chase leaves the presented stack whole - the pop
     * above freed the leaf already; the extra X509_free rode the
     * double free (the memcheck sweep catch) */

    EVP_PKEY_free(leaf_key);
    X509_STORE_free(store);

    s3_ssh3_aia_set_resolve(NULL);
    s3_ssh3_aia_set_fetch(NULL);

    return s3_test_failures;
}

#if !defined(S3_WIN32)

/*
 * the https endpoint of the chase-auth legs (the review F-3): the
 * forked one-shot server presents the self-signed endpoint
 * certificate and answers the PEM body once (the unix-only legs, the
 * fork canon of the one-shot test servers)
 */

static int
s3_aia_https_serve(int lfd, X509 *cert, EVP_PKEY *key, const char *body)
{
    struct timeval tv;
    SSL_CTX       *sctx;
    SSL           *ssl;
    char           hdr[128];
    long           blen = (long)strlen(body);
    time_t         deadline = time(NULL) + 5;
    int            cfd = -1, n;

    /* the dial of the parent may take a beat behind the fork: the
     * listener rides non-blocking (the drain helper), the accept
     * waits the bounded window */

    for (;;) {

        cfd = accept(lfd, NULL, NULL);

        if (cfd != -1) {
            break;
        }

        if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
            return -1;
        }

        if (time(NULL) >= deadline) {
            return -1;
        }

        usleep(20000);
    }

    tv.tv_sec = 5;
    tv.tv_usec = 0;

    (void)setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    sctx = SSL_CTX_new(TLS_server_method());

    if (sctx == NULL || SSL_CTX_use_certificate(sctx, cert) != 1 ||
        SSL_CTX_use_PrivateKey(sctx, key) != 1) {

        if (getenv("S3_CERT_DIAG") != NULL) {
            unsigned long e = ERR_peek_last_error();
            char          buf[128];

            ERR_error_string_n(e, buf, sizeof(buf));
            fprintf(stderr, "SERVE-DIAG ctx failed ctx=%p %s\n", (void *)sctx,
                    e ? buf : "no queue");
            fflush(stderr);
        }

        ERR_clear_error();
        SSL_CTX_free(sctx);
        s3_test_close(cfd);
        return -1;
    }

    ssl = SSL_new(sctx);

    if (ssl == NULL) {
        ERR_clear_error();
        SSL_CTX_free(sctx);
        s3_test_close(cfd);
        return -1;
    }

    SSL_set_fd(ssl, cfd);

    if (SSL_accept(ssl) != 1) {

        if (getenv("S3_CERT_DIAG") != NULL) {
            unsigned long e = ERR_peek_last_error();
            char          buf[128];

            ERR_error_string_n(e, buf, sizeof(buf));
            fprintf(stderr, "SERVE-DIAG accept failed ret_err=%d %s\n", SSL_get_error(ssl, -1),
                    e ? buf : "no queue");
            fflush(stderr);
        }

        ERR_clear_error();
        SSL_free(ssl);
        SSL_CTX_free(sctx);
        s3_test_close(cfd);
        return -1;
    }

    /* the request of the fetch drains (one write, best effort), the
     * answer rides, the close is the EOF of the response read */

    {
        char req[1024];

        (void)SSL_read(ssl, req, sizeof(req));
    }

    n = snprintf(hdr, sizeof(hdr),
                 "HTTP/1.1 200 OK\r\nContent-Length: %ld\r\nConnection: close\r\n\r\n", blen);

    (void)SSL_write(ssl, hdr, n);
    (void)SSL_write(ssl, body, (int)blen);
    (void)SSL_shutdown(ssl);

    SSL_free(ssl);
    SSL_CTX_free(sctx);
    s3_test_close(cfd);

    return 0;
}

static pid_t
s3_aia_fork_serve(int lfd, X509 *cert, EVP_PKEY *key, const char *body)
{
    pid_t pid = fork();

    if (pid == 0) {
        (void)s3_aia_https_serve(lfd, cert, key, body);
        _exit(0);
    }

    return pid;
}

static int
test_fetch_auth(void)
{
    char        url[128], aia[160], bundle[1200];
    unsigned    port = 0;
    int         lfd, wst = 0;
    X509       *tls_cert, *leaf;
    EVP_PKEY   *tls_key, *leaf_key;
    pid_t       pid;
    X509_STORE *store;

    lfd = s3_aia_tcp_listen(&port);
    S3_ASSERT(lfd != -1);

    /* the endpoint carries the loopback IP SAN: the verified chase
     * pins the IP literal of the dial against it (P7S-11) */

    S3_ASSERT(s3_aia_cert_make(&tls_key, &tls_cert, "aia-tls-endpoint", NULL, NULL, 0,
                               "IP:127.0.0.1,IP:::1", NULL) == 0);

    snprintf(bundle, sizeof(bundle), "%s/auth-bundle.pem", s3_aia_work);
    snprintf(url, sizeof(url), "https://127.0.0.1:%u/inter.pem", port);

    /* the os-layer contract: the chase entry with the empty store
     * refuses the self-signed endpoint the unverified stock shape
     * accepted (the F-3 hole), the endpoint cert anchors alone (the
     * client PARTIAL_CHAIN semantics) and the body rides.  One child
     * per fetch, the backlog drains behind every leg */

    store = X509_STORE_new();
    S3_ASSERT(store != NULL);

    pid = s3_aia_fork_serve(lfd, tls_cert, tls_key, fx_pem_i1);
    S3_ASSERT(pid != -1);

    {
        s3_str_t resp;
        unsigned st = 0;

        s3_str_null(&resp);
        S3_ASSERT(s3_https_fetch_chase(url, 3, NULL, 0, store, &st, &resp) == S3_ERROR);
        S3_ASSERT(resp.data == NULL);
    }

    (void)waitpid(pid, &wst, 0);
    s3_aia_tcp_drain(lfd);
    X509_STORE_free(store);

    store = X509_STORE_new();
    S3_ASSERT(store != NULL);
    S3_ASSERT(X509_STORE_add_cert(store, tls_cert) == 1);
    X509_STORE_set_flags(store, X509_V_FLAG_PARTIAL_CHAIN);

    pid = s3_aia_fork_serve(lfd, tls_cert, tls_key, fx_pem_i1);
    S3_ASSERT(pid != -1);

    {
        s3_str_t resp;
        unsigned st = 0;

        s3_str_null(&resp);
        S3_ASSERT(s3_https_fetch_chase(url, 3, NULL, 0, store, &st, &resp) == S3_OK);
        S3_ASSERT(st == 200);
        S3_ASSERT(resp.len == strlen(fx_pem_i1));
        S3_ASSERT(memcmp(resp.data, fx_pem_i1, resp.len) == 0);

        s3_free(resp.data);
    }

    (void)waitpid(pid, &wst, 0);
    s3_aia_tcp_drain(lfd);
    X509_STORE_free(store);

    /* the wiring leg: the default fetch builds the chase store from
     * the client trust (the SSH3_CA_BUNDLE env the app rides); the
     * ALLOW_PRIVATE opt carries the loopback literal past the host
     * policy.  The bundle without the endpoint refuses the dial - the
     * pre-fix shape rode the answer in over the unauthenticated TLS
     * and completed the chain anyway; the bundle carrying the
     * endpoint verifies and the same answer completes the chain */

    {
        STACK_OF(X509) * presented, *fetched = NULL;
        X509_STORE         *anchors;
        BIO                *out;
        s3_ssh3_aia_chase_t ch;
        s3_int_t            rc;

        snprintf(aia, sizeof(aia), "caIssuers;URI:%s", url);
        S3_ASSERT(s3_aia_cert_make(&leaf_key, &leaf, "aia-auth-leaf", fx_i1, fx_i1_key, 0, NULL,
                                   aia) == 0);

        anchors = s3_aia_store_root();
        S3_ASSERT(anchors != NULL);

        presented = sk_X509_new_null();
        S3_ASSERT(presented != NULL);
        S3_ASSERT(sk_X509_push(presented, leaf) == 1);

        out = BIO_new_file(bundle, "w");
        S3_ASSERT(out != NULL);
        S3_ASSERT(PEM_write_bio_X509(out, fx_root) == 1);
        BIO_free(out);

        s3_aia_setenv("S3_AIA_ALLOW_PRIVATE", "1");
        s3_aia_setenv("SSH3_CA_BUNDLE", bundle);
        s3_ssh3_aia_set_fetch(NULL);
        s3_ssh3_aia_set_resolve(NULL);

        s3_ssh3_aia_chase_init(&ch, anchors, NULL);
        ch.deadline = (unsigned long)time(NULL) + 4;

        pid = s3_aia_fork_serve(lfd, tls_cert, tls_key, fx_pem_i1);
        S3_ASSERT(pid != -1);

        rc = s3_ssh3_aia_chase_once(&ch, presented, 0, &fetched);

        S3_ASSERT(rc == S3_DECLINED);
        S3_ASSERT(fetched == NULL);

        (void)waitpid(pid, &wst, 0);
        s3_aia_tcp_drain(lfd);

        out = BIO_new_file(bundle, "w");
        S3_ASSERT(out != NULL);
        S3_ASSERT(PEM_write_bio_X509(out, tls_cert) == 1);
        BIO_free(out);

        pid = s3_aia_fork_serve(lfd, tls_cert, tls_key, fx_pem_i1);
        S3_ASSERT(pid != -1);

        rc = s3_ssh3_aia_chase_once(&ch, presented, 0, &fetched);

        S3_ASSERT(rc == S3_OK);
        S3_ASSERT(fetched != NULL);
        S3_ASSERT(sk_X509_num(fetched) == 1);

        (void)waitpid(pid, &wst, 0);
        s3_aia_tcp_drain(lfd);

        sk_X509_pop_free(fetched, X509_free);
        sk_X509_pop_free(presented, X509_free);
        X509_STORE_free(anchors);

        /* the leaf rode the presented stack into the chase and the
         * pop above freed it - the extra X509_free rode the double
         * free (the memcheck sweep catch, the third fixture of the
         * same ownership shape) */

        EVP_PKEY_free(leaf_key);

        s3_aia_setenv("SSH3_CA_BUNDLE", "");
        s3_ssh3_aia_set_fetch(NULL);
    }

#if (S3_WIN32)
    _putenv_s("S3_AIA_ALLOW_PRIVATE", "");
#else
    unsetenv("S3_AIA_ALLOW_PRIVATE");
#endif

    s3_test_close(lfd);
    (void)unlink(bundle);
    X509_free(tls_cert);
    EVP_PKEY_free(tls_key);

    return s3_test_failures;
}

#endif /* !S3_WIN32 */

/*
 * the url policy of the chase (the pass 5 review P1): the range
 * rules over the resolved addresses, the admissibility of the urls -
 * the literals, the resolved answers (the injected resolve hook),
 * the control bytes, the schemes, the allow-private env
 */

static s3_int_t
s3_test_policy_resolve(const char *host, struct sockaddr_storage *addrs, size_t *n, size_t cap)
{
    struct sockaddr_in *a4;
    const char         *answer;

    (void)host;
    (void)cap;

    /* the stub answers with the address the leg planted: the verdict
     * rides the S3_TEST_POLICY_ADDR env of the leg */

    answer = getenv("S3_TEST_POLICY_ADDR");

    if (answer == NULL) {
        return S3_ERROR;
    }

    s3_memzero(&addrs[0], sizeof(addrs[0]));

    a4 = (struct sockaddr_in *)&addrs[0];
    a4->sin_family = AF_INET;
    a4->sin_port = 0;

    if (inet_pton(AF_INET, answer, &a4->sin_addr) != 1) {
        return S3_ERROR;
    }

    *n = 1;

    return S3_OK;
}

static int
test_url_policy(void)
{
    struct sockaddr_in  a4;
    struct sockaddr_in6 a6;

    /* the v4 range rules */

    memset(&a4, 0, sizeof(a4));
    a4.sin_family = AF_INET;

#define S3_T_V4(text, expect)                                                                      \
    do {                                                                                           \
        S3_ASSERT(inet_pton(AF_INET, text, &a4.sin_addr) == 1);                                    \
        S3_ASSERT(s3_ssh3_aia_addr_private((const struct sockaddr *)&a4) == (expect));             \
    } while (0)

    S3_T_V4("127.0.0.1", 1);
    S3_T_V4("10.0.0.1", 1);
    S3_T_V4("172.16.5.5", 1);
    S3_T_V4("192.168.1.1", 1);
    S3_T_V4("169.254.9.9", 1);
    S3_T_V4("100.64.0.1", 1);
    S3_T_V4("0.0.0.0", 1);
    S3_T_V4("255.255.255.255", 1);
    S3_T_V4("224.0.0.1", 1);
    S3_T_V4("1.1.1.1", 0);
    S3_T_V4("8.8.8.8", 0);
    S3_T_V4("52.1.2.3", 0);

#undef S3_T_V4

    /* the v6 range rules */

    memset(&a6, 0, sizeof(a6));
    a6.sin6_family = AF_INET6;

#define S3_T_V6(text, expect)                                                                      \
    do {                                                                                           \
        S3_ASSERT(inet_pton(AF_INET6, text, &a6.sin6_addr) == 1);                                  \
        S3_ASSERT(s3_ssh3_aia_addr_private((const struct sockaddr *)&a6) == (expect));             \
    } while (0)

    S3_T_V6("::1", 1);
    S3_T_V6("::", 1);
    S3_T_V6("fd00::1", 1);
    S3_T_V6("fc00::1", 1);
    S3_T_V6("fe80::1", 1);
    S3_T_V6("ff02::1", 1);
    S3_T_V6("::ffff:127.0.0.1", 1);
    S3_T_V6("::ffff:1.1.1.1", 0);
    S3_T_V6("2606:4700::1111", 0);

    /* the other v4-embedded shapes ride the v4 rules (P6S-30): the
     * NAT64 (64:ff9b::/96), the v4-compatible (::a.b.c.d) and the
     * 6to4 (2002::/16) carry the v4 address behind the prefix */

    S3_T_V6("64:ff9b::127.0.0.1", 1);
    S3_T_V6("64:ff9b::1.1.1.1", 0);
    S3_T_V6("::127.0.0.1", 1);
    S3_T_V6("::1.1.1.1", 0);
    S3_T_V6("2002:7f00:1::", 1);
    S3_T_V6("2002:808:808::", 0);

#undef S3_T_V6

    /* the literals: the bans and the admissions, no resolver rides */

    S3_ASSERT(s3_ssh3_aia_url_admissible("http://127.0.0.1:48080/inter.pem") == 0);
    S3_ASSERT(s3_ssh3_aia_url_admissible("http://[::1]/x") == 0);
    S3_ASSERT(s3_ssh3_aia_url_admissible("http://[::1]:8443/x") == 0);
    S3_ASSERT(s3_ssh3_aia_url_admissible("http://10.1.2.3/aia") == 0);
    S3_ASSERT(s3_ssh3_aia_url_admissible("http://[fd00::5]/aia") == 0);
    S3_ASSERT(s3_ssh3_aia_url_admissible("http://1.1.1.1/aia") == 1);
    S3_ASSERT(s3_ssh3_aia_url_admissible("http://1.1.1.1:8080/aia") == 1);
    S3_ASSERT(s3_ssh3_aia_url_admissible("http://[2606:4700::1111]/aia") == 1);

    /* the control bytes: the CRLF of the request-line injection and
     * the header shaping refuse on the whole string */

    S3_ASSERT(s3_ssh3_aia_url_admissible(
                  "http://1.1.1.1/a\r\nInjected: 1\r\n\r\nGET /s HTTP/1.1\r\n") == 0);
    S3_ASSERT(s3_ssh3_aia_url_admissible("http://1.1.1.1/a\nb") == 0);
    S3_ASSERT(s3_ssh3_aia_url_admissible("http://1.1.1.1/a\tb") == 0);
    S3_ASSERT(s3_ssh3_aia_url_admissible("http://1.1.1.1/a b") == 0);
    S3_ASSERT(s3_ssh3_aia_url_admissible("http://exa\rmple.com/a") == 0);

    /* the schemes: the http family only, the case folded */

    S3_ASSERT(s3_ssh3_aia_url_admissible("ftp://1.1.1.1/a") == 0);
    S3_ASSERT(s3_ssh3_aia_url_admissible("file:///etc/passwd") == 0);
    S3_ASSERT(s3_ssh3_aia_url_admissible("gopher://1.1.1.1/") == 0);
    S3_ASSERT(s3_ssh3_aia_url_admissible("1.1.1.1/a") == 0);
    S3_ASSERT(s3_ssh3_aia_url_admissible("HTTP://1.1.1.1/a") == 1);
    S3_ASSERT(s3_ssh3_aia_url_admissible("HTTPS://1.1.1.1/a") == 1);
    S3_ASSERT(s3_ssh3_aia_url_admissible("https://1.1.1.1/a") == 1);

    /* the unbracketed multi-colon shape is not the fetcher form */

    S3_ASSERT(s3_ssh3_aia_url_admissible("http://::1/x") == 0);

    /* the names walk the resolved answers: the injected resolve hook
     * answers what the leg plants, the network stays out */

    s3_ssh3_aia_set_resolve(s3_test_policy_resolve);

    s3_aia_setenv("S3_TEST_POLICY_ADDR", "10.0.0.5");
    S3_ASSERT(s3_ssh3_aia_url_admissible("http://policy.example/aia") == 0);

    s3_aia_setenv("S3_TEST_POLICY_ADDR", "93.184.216.34");
    S3_ASSERT(s3_ssh3_aia_url_admissible("http://policy.example/aia") == 1);

    /* the resolve failure refuses - the dial would fail the same */

    s3_aia_setenv("S3_TEST_POLICY_ADDR", "not-an-address");
    S3_ASSERT(s3_ssh3_aia_url_admissible("http://policy.example/aia") == 0);

    /* the allow-private env restores the unrestricted dial (the
     * corporate PKI knob), the control bytes stay refused with it */

    s3_aia_setenv("S3_AIA_ALLOW_PRIVATE", "1");
    S3_ASSERT(s3_ssh3_aia_url_admissible("http://127.0.0.1:48080/inter.pem") == 1);
    S3_ASSERT(s3_ssh3_aia_url_admissible("http://1.1.1.1/a\r\nb") == 0);

#if (S3_WIN32)
    _putenv_s("S3_AIA_ALLOW_PRIVATE", "");
    _putenv_s("S3_TEST_POLICY_ADDR", "");
#else
    unsetenv("S3_AIA_ALLOW_PRIVATE");
    unsetenv("S3_TEST_POLICY_ADDR");
#endif

    s3_ssh3_aia_set_resolve(NULL);

    return s3_test_failures;
}

static int
test_bootstrap(void)
{
    SSL_CTX    *ctx;
    X509_STORE *store;
    char        path[1100], hex[128];
    FILE       *f;

    s3_aia_work_reset();
    s3_aia_setenv("SSH3_CA_BUNDLE", "");

    /* the plain bootstrap: the two embedded ISRG roots ride the store,
     * no bundle file around; the DER fingerprints pin the
     * byte-exactness of the generated snapshot */

    ctx = SSL_CTX_new(TLS_client_method());
    S3_ASSERT(ctx != NULL);

    S3_ASSERT(s3_ssh3_aia_trust_bootstrap(ctx, &s3_aia_test_log) == S3_OK);

    store = SSL_CTX_get_cert_store(ctx);
    S3_ASSERT(s3_aia_store_count(store, "ISRG Root X1") == 1);
    S3_ASSERT(s3_aia_store_count(store, "ISRG Root X2") == 1);
    S3_ASSERT(s3_aia_store_count(store, "ISRG Root") == 2);

    SSL_CTX_free(ctx);

    /* the user bundle next to known_hosts (the default path of the
     * HOME): the test CA rides in */

    snprintf(path, sizeof(path), "%s/.ssh3", s3_aia_work);
#if (S3_WIN32)
    (void)_mkdir(path);
#else
    (void)mkdir(path, 0700);
#endif

    snprintf(path, sizeof(path), "%s/.ssh3/ca-bundle.pem", s3_aia_work);

    f = fopen(path, "w");
    S3_ASSERT(f != NULL);
    fputs(fx_pem_i1, f); /* any usable PEM certificate rides the bundle */
    fclose(f);

    ctx = SSL_CTX_new(TLS_client_method());
    S3_ASSERT(ctx != NULL);

    S3_ASSERT(s3_ssh3_aia_trust_bootstrap(ctx, &s3_aia_test_log) == S3_OK);
    S3_ASSERT(s3_aia_store_count(SSL_CTX_get_cert_store(ctx), "ISRG Root") == 2);
    S3_ASSERT(s3_aia_store_count(SSL_CTX_get_cert_store(ctx), "CN=aia-test-i1") == 1);

    SSL_CTX_free(ctx);

    /* the env override: the broken file loses only its own trust, the
     * roots stay (the Go buildClientCAPool shape, never fatal) */

    snprintf(path, sizeof(path), "%s/broken.pem", s3_aia_work);

    f = fopen(path, "w");
    S3_ASSERT(f != NULL);
    fputs("not a bundle", f);
    fclose(f);

    s3_aia_setenv("SSH3_CA_BUNDLE", path);

    ctx = SSL_CTX_new(TLS_client_method());
    S3_ASSERT(ctx != NULL);

    S3_ASSERT(s3_ssh3_aia_trust_bootstrap(ctx, &s3_aia_test_log) == S3_OK);
    S3_ASSERT(s3_aia_store_count(SSL_CTX_get_cert_store(ctx), "ISRG Root") == 2);
    S3_ASSERT(s3_aia_store_count(SSL_CTX_get_cert_store(ctx), "CN=aia-test-i1") == 0);

    SSL_CTX_free(ctx);

    /* the bundle path form: the env wins, the default rides the home */

    {
        char bp[1100];

        s3_aia_setenv("SSH3_CA_BUNDLE", "/tmp/override.pem");
        S3_ASSERT(s3_ssh3_aia_bundle_path(bp, sizeof(bp)) == S3_OK);
        S3_ASSERT(strcmp(bp, "/tmp/override.pem") == 0);

        s3_aia_setenv("SSH3_CA_BUNDLE", "");
        S3_ASSERT(s3_ssh3_aia_bundle_path(bp, sizeof(bp)) == S3_OK);
        S3_ASSERT(strstr(bp, "ca-bundle.pem") != NULL);
        S3_ASSERT(strstr(bp, ".ssh3") != NULL);
    }

    s3_aia_setenv("SSH3_CA_BUNDLE", "");

    /* the fingerprint pin of the embedded roots (the DER SHA-256 the
     * generator verified, the same pair the Go fork pins) */

    {
        const char *x1 = "96bcec06264976f37460779acf28c5a7cfe8a3c0aae11a8ffcee05c0bddf08c6";
        const char *x2 = "69729b8e15a86efc177a57afb7171dfc64add28c2fca8cf1507e34453ccb1470";

        ctx = SSL_CTX_new(TLS_client_method());
        S3_ASSERT(ctx != NULL);
        S3_ASSERT(s3_ssh3_aia_trust_bootstrap(ctx, &s3_aia_test_log) == S3_OK);

        store = SSL_CTX_get_cert_store(ctx);

        {
            STACK_OF(X509_OBJECT) *objs = X509_STORE_get0_objects(store);
            int n = sk_X509_OBJECT_num(objs), seen = 0, i;

            for (i = 0; i < n; i++) {

                X509_OBJECT *o = sk_X509_OBJECT_value(objs, i);
                X509        *cert;

                if (X509_OBJECT_get_type(o) != X509_LU_X509) {
                    continue;
                }

                cert = X509_OBJECT_get0_X509(o);

                if (s3_aia_der_sha256(cert, hex, sizeof(hex)) != 0) {
                    continue;
                }

                if (strcmp(hex, x1) == 0 || strcmp(hex, x2) == 0) {
                    seen++;
                }
            }

            S3_ASSERT(seen == 2);
        }

        SSL_CTX_free(ctx);
    }

    return s3_test_failures;
}

static int
test_complete(void)
{
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL     *srv = NULL, *cli;

    s3_aia_work_reset();

    /* the trigger classes ride before any connection state: the
     * expired chain is nothing a chase can fix, the clean verdict
     * does not chase */

    S3_ASSERT(s3_ssh3_aia_complete(NULL, X509_V_ERR_CERT_HAS_EXPIRED, &s3_aia_test_log) ==
              S3_DECLINED);
    S3_ASSERT(s3_ssh3_aia_complete(NULL, X509_V_OK, &s3_aia_test_log) == S3_DECLINED);

    s3_aia_hook_reset();

    /* the fetch hook rides the process-wide override: the complete()
     * builds its own chase struct, the units never dial out */

    s3_ssh3_aia_set_fetch(s3_aia_hook_fetch);

    /* the plain leg: the leaf-only server, the hook serves the
     * intermediate, the chase completes the chain against the anchor
     * store of the connection ctx */

    s3_aia_hook_add(fx_url_i1, fx_pem_i1);

    cli = s3_aia_client_ssl(&cctx, &sctx, &srv, fx_leaf, fx_leaf_key, fx_root);
    S3_ASSERT(cli != NULL);

    /* the peer certificate of the handshake (the get1 ref frees) */

    {
        X509 *peer = SSL_get1_peer_certificate(cli);

        S3_ASSERT(peer != NULL);
        X509_free(peer);
    }

    S3_ASSERT(s3_ssh3_aia_complete(cli, X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY,
                                   &s3_aia_test_log) == S3_OK);
    S3_ASSERT(s3_aia_hook_calls == 1);

    /* the cache of the chase state holds the fetched intermediate
     * (the chase wrote under the HOME of the run) */

    {
        char  cdir[1024];
        X509 *cert;

        S3_ASSERT(s3_ssh3_aia_cache_dir(cdir, sizeof(cdir)) == S3_OK);

        cert = s3_ssh3_aia_cache_load(cdir, fx_url_i1);
        S3_ASSERT(cert != NULL);
        S3_ASSERT(s3_aia_der_equal(cert, fx_i1));
        X509_free(cert);
    }

    SSL_free(srv);
    SSL_free(cli);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    /* the self-signed leaf: the TOFU territory of 2.3, the chase
     * stays out (no hook call) */

    s3_aia_hook_reset();

    cli = s3_aia_client_ssl(&cctx, &sctx, &srv, fx_self, fx_self_key, fx_root);
    S3_ASSERT(cli != NULL);

    S3_ASSERT(s3_ssh3_aia_complete(cli, X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY,
                                   &s3_aia_test_log) == S3_DECLINED);
    S3_ASSERT(s3_aia_hook_calls == 0);

    SSL_free(srv);
    SSL_free(cli);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    /* the default transport rides back (the last leg ran hookless) */

    s3_ssh3_aia_set_fetch(NULL);

    return s3_test_failures;
}

static int
test_chase_dir(void)
{
    char dir[1024];

    /* the HOME of the run rides the work tree */

    S3_ASSERT(s3_ssh3_aia_cache_dir(dir, sizeof(dir)) == S3_OK);
    S3_ASSERT(strstr(dir, ".ssh3") != NULL);
    S3_ASSERT(strstr(dir, "aia-cache") != NULL);

    return s3_test_failures;
}

/* the fixture release: the sanitizer legs demand the free */

static void
s3_aia_fixture_free(void)
{
    unsigned i;

    X509_free(fx_root);
    EVP_PKEY_free(fx_root_key);
    X509_free(fx_i1);
    EVP_PKEY_free(fx_i1_key);
    X509_free(fx_leaf);
    EVP_PKEY_free(fx_leaf_key);
    X509_free(fx_wrong);
    EVP_PKEY_free(fx_wrong_key);
    X509_free(fx_rogue);
    EVP_PKEY_free(fx_rogue_key);
    X509_free(fx_self);
    EVP_PKEY_free(fx_self_key);

    X509_free(fx_la);
    EVP_PKEY_free(fx_la_key);
    X509_free(fx_b1);
    EVP_PKEY_free(fx_b1_key);
    X509_free(fx_b2);
    EVP_PKEY_free(fx_b2_key);

    for (i = 0; i < (unsigned)S3_AIA_CHAIN_N; i++) {
        X509_free(fx_chain[i]);
        EVP_PKEY_free(fx_chain_key[i]);
    }
}

/*
 * the units pin of the fetch timeout pair (the pass over the
 * winsock canon: the unix timeval carries the seconds, the winsock
 * dword carries the milliseconds - the flat timeval of the first
 * cut put the little-endian tv_sec dword under the winsock read and
 * the windows fetch died in 5 MILLISECONDS, every WAN handshake
 * with it).  The loopback pair of one process: the connect rides
 * the backlog, the accept takes it - no fork, no network
 */

static int
test_fetch_timeout_units(void)
{
    struct sockaddr_in a;
    socklen_t          alen;
    int                lfd, cfd, sfd;
    unsigned           port;

    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(0x7f000001);
    a.sin_port = 0;

    lfd = socket(AF_INET, SOCK_STREAM, 0);
    S3_ASSERT(lfd != -1);
    S3_ASSERT(bind(lfd, (struct sockaddr *)&a, sizeof(a)) == 0);
    S3_ASSERT(listen(lfd, 4) == 0);

    alen = sizeof(a);
    S3_ASSERT(getsockname(lfd, (struct sockaddr *)&a, &alen) == 0);
    port = ntohs(a.sin_port);

    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(0x7f000001);
    a.sin_port = htons(port);

    cfd = socket(AF_INET, SOCK_STREAM, 0);
    S3_ASSERT(cfd != -1);
    S3_ASSERT(connect(cfd, (struct sockaddr *)&a, sizeof(a)) == 0);

    sfd = accept(lfd, NULL, NULL);
    S3_ASSERT(sfd != -1);

    s3_https_socket_timeouts(cfd, 5);

#if (S3_WIN32)
    {
        DWORD to = 0;

        alen = (socklen_t)sizeof(to);

        S3_ASSERT(getsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, (char *)&to, &alen) == 0);
        S3_ASSERT(to == 5000);
        S3_ASSERT(getsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, (char *)&to, &alen) == 0);
        S3_ASSERT(to == 5000);
    }
#else
    {
        struct timeval tv;

        tv.tv_sec = 0;
        tv.tv_usec = 0;
        alen = (socklen_t)sizeof(tv);

        S3_ASSERT(getsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, &alen) == 0);
        S3_ASSERT(tv.tv_sec == 5 && tv.tv_usec == 0);
        S3_ASSERT(getsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, &alen) == 0);
        S3_ASSERT(tv.tv_sec == 5 && tv.tv_usec == 0);
    }
#endif

    s3_test_close(cfd);
    s3_test_close(sfd);
    s3_test_close(lfd);

    return s3_test_failures;
}

int
test_ssh3_aia(void)
{
    char leaf_aia[128];

    s3_aia_serial = 100;

    /* the work tree of the cache legs: the TMPDIR of the run */

    {
        const char *tmp = getenv("TMPDIR");

        if (tmp == NULL || tmp[0] == '\0') {
            tmp = getenv("TEMP");
        }

        if (tmp == NULL || tmp[0] == '\0') {
            tmp = getenv("TMP");
        }

        if (tmp == NULL || tmp[0] == '\0') {
            tmp = ".";
        }

        snprintf(s3_aia_work, sizeof(s3_aia_work), "%s/ssh3-aia-test", tmp);

#if (S3_WIN32)
        (void)_mkdir(s3_aia_work);
#else
        (void)mkdir(s3_aia_work, 0700);
#endif
        s3_aia_work_reset();
    }

    /* the HOME of the module: the cache dir and the bundle default
     * ride the work tree of the run */

    s3_aia_setenv("HOME", s3_aia_work);
    s3_aia_setenv("USERPROFILE", s3_aia_work);
    s3_aia_setenv("SSH3_CA_BUNDLE", "");

    /* the fixture of the run */

    S3_ASSERT(
        s3_aia_cert_make(&fx_root_key, &fx_root, "aia-test-root", NULL, NULL, 1, NULL, NULL) == 0);
    S3_ASSERT(s3_aia_cert_make(&fx_i1_key, &fx_i1, "aia-test-i1", fx_root, fx_root_key, 1, NULL,
                               "caIssuers;URI:http://127.0.0.1:48080/inter.pem") == 0);

    snprintf(leaf_aia, sizeof(leaf_aia), "caIssuers;URI:%s", fx_url_i1);
    S3_ASSERT(s3_aia_cert_make(&fx_leaf_key, &fx_leaf, "aia-test-leaf", fx_i1, fx_i1_key, 0,
                               "DNS:localhost,IP:127.0.0.1", leaf_aia) == 0);

    /* the wrong certificate: signed by the root, announces only the
     * registeredID location (no usable caIssuers URI) */

    S3_ASSERT(s3_aia_cert_make(&fx_wrong_key, &fx_wrong, "aia-test-wrong", fx_root, fx_root_key, 0,
                               NULL, "caIssuers;RID:1.2.3.4") == 0);

    S3_ASSERT(s3_aia_cert_make(&fx_rogue_key, &fx_rogue, "aia-test-rogue", NULL, NULL, 1, NULL,
                               NULL) == 0);

    S3_ASSERT(
        s3_aia_cert_make(&fx_self_key, &fx_self, "aia-test-self", NULL, NULL, 0, NULL, NULL) == 0);

    /* the two-fetch chain: leafA <- b1 <- b2 <- root */

    S3_ASSERT(s3_aia_cert_make(&fx_b2_key, &fx_b2, "aia-test-b2", fx_root, fx_root_key, 1, NULL,
                               NULL) == 0);
    S3_ASSERT(s3_aia_cert_make(&fx_b1_key, &fx_b1, "aia-test-b1", fx_b2, fx_b2_key, 1, NULL,
                               "caIssuers;URI:http://127.0.0.1:48080/chain-b.pem") == 0);
    snprintf(leaf_aia, sizeof(leaf_aia), "caIssuers;URI:%s", fx_url_b1);
    S3_ASSERT(s3_aia_cert_make(&fx_la_key, &fx_la, "aia-test-leafA", fx_b1, fx_b1_key, 0, NULL,
                               leaf_aia) == 0);

    /* the deep chain of the depth cap: leaf2 <- c1 <- ... <- c9, the
     * top rides outside the anchor store (the rogue signs it) */

    {
        int i;

        for (i = S3_AIA_CHAIN_N - 1; i >= 0; i--) {

            X509     *issuer = (i == S3_AIA_CHAIN_N - 1) ? fx_rogue : fx_chain[i + 1];
            EVP_PKEY *ikey = (i == S3_AIA_CHAIN_N - 1) ? fx_rogue_key : fx_chain_key[i + 1];
            char      aia[96];

            if (i < S3_AIA_CHAIN_N - 2) {
                snprintf(fx_url_chain[i], sizeof(fx_url_chain[i]), "http://127.0.0.1:48080/c%d.pem",
                         i + 1);
                snprintf(aia, sizeof(aia), "caIssuers;URI:%s", fx_url_chain[i]);

            } else {
                aia[0] = '\0';
            }

            S3_ASSERT(s3_aia_cert_make(&fx_chain_key[i], &fx_chain[i],
                                       i == 0 ? "aia-test-leaf2" : "aia-test-cn", issuer, ikey,
                                       i != 0, NULL, i < S3_AIA_CHAIN_N - 2 ? aia : NULL) == 0);
        }
    }

    S3_ASSERT(s3_aia_pem_of(fx_i1, fx_pem_i1, sizeof(fx_pem_i1)) != NULL);
    S3_ASSERT(s3_aia_pem_of(fx_rogue, fx_pem_rogue, sizeof(fx_pem_rogue)) != NULL);
    S3_ASSERT(s3_aia_pem_of(fx_b1, fx_pem_b1, sizeof(fx_pem_b1)) != NULL);
    S3_ASSERT(s3_aia_pem_of(fx_b2, fx_pem_b2, sizeof(fx_pem_b2)) != NULL);

    {
        int i;

        for (i = 0; i < S3_AIA_CHAIN_N; i++) {
            S3_ASSERT(s3_aia_pem_of(fx_chain[i], fx_pem_chain[i], sizeof(fx_pem_chain[i])) != NULL);
        }
    }

    (void)test_chase_dir();
    (void)test_caissuers_url();
    (void)test_parse_body();
    (void)test_gate();
    (void)test_cache();
    (void)test_chase_once();
    (void)test_chase_cache();
    (void)test_chase_caps();
    (void)test_bootstrap();
    (void)test_complete();
    (void)test_fetch_stall();
    (void)test_fetch_timeout_units();
    (void)test_chase_rebind();
#if !defined(S3_WIN32)
    (void)test_fetch_auth();
#endif
    (void)test_url_policy();

    s3_aia_fixture_free();

    return s3_test_failures;
}

S3_TEST_MAIN(test_ssh3_aia)

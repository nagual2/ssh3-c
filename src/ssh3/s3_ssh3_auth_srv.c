/*
 * Copyright (C) 2026 the ssh3-c authors
 *
 * the server auth verifiers of the reference server_auth/ chain
 * (docs/P4-WIRE.md 7), the wire-level shape: the Basic credentials of
 * the authorization header, the username of the CONNECT target, the
 * default identities chain of the session user, the harness password
 * file (the plaintext fixture form standing in for the unix shadow
 * check), the unix shadow check itself (the second password backend,
 * PLAN.md 8.2: getpwnam + getspnam + crypt_r) and the sshd
 * authorized_keys iterator; the wiring picks the checks it speaks
 */
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <s3_core.h>

#include <pwd.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#ifdef S3_HAVE_CRYPT_R
#include <crypt.h>
#endif

#include <shadow.h>

#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <s3_ssh3_auth_srv.h>

/* the file fixture cap, a bigger file is a wiring mistake */

#define S3_SSH3_AUTH_FILE_MAX (1024 * 1024)

/*
 * the strict standard base64 of the Basic scheme (+/,=): the padding
 * ends the final quantum only, the unpadded full quanta decode like
 * base64.StdEncoding does; the result lands in place, the output
 * never overruns the input position
 */

static s3_int_t
s3_ssh3_auth_b64_sextet(u_char c, s3_uint_t *value)
{
    if (c >= 'A' && c <= 'Z') {
        *value = (s3_uint_t)(c - 'A');
        return S3_OK;
    }

    if (c >= 'a' && c <= 'z') {
        *value = (s3_uint_t)(c - 'a') + 26;
        return S3_OK;
    }

    if (c >= '0' && c <= '9') {
        *value = (s3_uint_t)(c - '0') + 52;
        return S3_OK;
    }

    if (c == '+') {
        *value = 62;
        return S3_OK;
    }

    if (c == '/') {
        *value = 63;
        return S3_OK;
    }

    return S3_ERROR;
}

static s3_int_t
s3_ssh3_auth_b64_decode(u_char *data, size_t len, size_t *dlen)
{
    s3_uint_t v[4];
    size_t    n, i, out, pad;
    u_char    c;

    /* the quantum shape: the ragged payload is garbage */

    if (len == 0 || len % 4 != 0) {
        return S3_ERROR;
    }

    out = 0;

    for (n = 0; n < len; n += 4) {

        pad = 0;

        for (i = 0; i < 4; i++) {

            c = data[n + i];

            if (c == '=') {

                /* the padding lives at the tail of the final quantum */

                if (n + 4 != len || i < 2) {
                    return S3_ERROR;
                }

                pad++;
                v[i] = 0;

                continue;
            }

            if (pad > 0) {
                /* the data behind the padding */
                return S3_ERROR;
            }

            if (s3_ssh3_auth_b64_sextet(c, &v[i]) != S3_OK) {
                return S3_ERROR;
            }
        }

        data[out++] = (u_char)((v[0] << 2) | (v[1] >> 4));

        if (pad < 2) {
            data[out++] = (u_char)(((v[1] & 0xf) << 4) | (v[2] >> 2));
        }

        if (pad < 1) {
            data[out++] = (u_char)(((v[2] & 0x3) << 6) | v[3]);
        }
    }

    *dlen = out;

    return S3_OK;
}

s3_int_t
s3_ssh3_auth_basic_decode(const s3_str_t *header, s3_str_t *user, s3_str_t *pass)
{
    static const s3_str_t scheme = s3_string("Basic");

    const u_char *space, *colon;
    u_char       *base;
    size_t        dlen;
    s3_int_t      rc;

    s3_str_null(user);
    s3_str_null(pass);

    /* the exact-case scheme token, one space, like the client sends */

    space = memchr(header->data, ' ', header->len);

    if (space == NULL) {

        if (header->len != scheme.len || s3_memcmp(header->data, scheme.data, scheme.len) != 0) {
            return S3_DECLINED;
        }

        /* "Basic" alone: the scheme is ours, the payload is missing */

        return S3_ERROR;
    }

    if ((size_t)(space - header->data) != scheme.len ||
        s3_memcmp(header->data, scheme.data, scheme.len) != 0) {
        return S3_DECLINED;
    }

    base = (u_char *)space + 1;
    dlen = header->len - (size_t)(space - header->data) - 1;

    rc = s3_ssh3_auth_b64_decode(base, dlen, &dlen);

    if (rc != S3_OK) {
        return S3_ERROR;
    }

    /* the views split on the first colon of the decoded region */

    colon = memchr(base, ':', dlen);

    if (colon == NULL) {
        return S3_ERROR;
    }

    user->data = base;
    user->len = (size_t)(colon - base);

    pass->data = (u_char *)colon + 1;
    pass->len = dlen - user->len - 1;

    if (user->len == 0 || pass->len == 0) {
        s3_str_null(user);
        s3_str_null(pass);
        return S3_ERROR;
    }

    return S3_OK;
}

s3_int_t
s3_ssh3_auth_user_from_path(const s3_str_t *path, s3_str_t *user)
{
    static const s3_str_t param = s3_string("user=");

    const u_char *p, *end, *amp, *value;
    size_t        vlen;

    s3_str_null(user);

    /* the query begins at the '?', the parameters split on '&' */

    p = memchr(path->data, '?', path->len);

    if (p == NULL) {
        return S3_DECLINED;
    }

    p++;
    end = path->data + path->len;

    while (p < end) {

        /* the parameter name must match whole, the value stays raw */

        if ((size_t)(end - p) > param.len && s3_memcmp(p, param.data, param.len) == 0) {

            value = p + param.len;

            amp = memchr(value, '&', (size_t)(end - value));
            vlen = (amp != NULL) ? (size_t)(amp - value) : (size_t)(end - value);

            /* the first user parameter decides, the empty is absent */

            if (vlen == 0) {
                return S3_DECLINED;
            }

            user->data = (u_char *)value;
            user->len = vlen;

            return S3_OK;
        }

        amp = memchr(p, '&', (size_t)(end - p));

        if (amp == NULL) {
            break;
        }

        p = amp + 1;
    }

    return S3_DECLINED;
}

/*
 * the plain session names only: the same charset the -K %u expansion
 * guards (no leading dot, no separator) - a username is never a path
 * fragment
 */

static s3_int_t
s3_ssh3_auth_plain_name(const s3_str_t *user)
{
    size_t i;

    if (user->len == 0 || user->len > 255 || user->data[0] == '.') {
        return S3_ERROR;
    }

    for (i = 0; i < user->len; i++) {

        u_char c = user->data[i];

        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
              c == '.' || c == '_' || c == '-')) {
            return S3_ERROR;
        }
    }

    return S3_OK;
}

s3_int_t
s3_ssh3_auth_default_chain(const s3_str_t *user, char *buf, size_t size,
                           const char *paths[S3_SSH3_AUTH_CHAIN_MAX], unsigned *n)
{
    static const char *suffix[S3_SSH3_AUTH_CHAIN_MAX] = {"/.ssh3/authorized_identities",
                                                         "/.ssh/authorized_keys"};

    char           name[256];
    struct passwd *pw;
    size_t         left = size;
    unsigned       i;

    *n = 0;

    if (s3_ssh3_auth_plain_name(user) != S3_OK) {
        return S3_ERROR;
    }

    s3_memcpy(name, user->data, user->len);
    name[user->len] = '\0';

    pw = getpwnam(name);

    /* the unknown user, or a home-less one: the CWD-relative read the
     * reference's path.Join() would produce with an empty home is not
     * reproduced here */

    if (pw == NULL || pw->pw_dir == NULL || pw->pw_dir[0] == '\0') {
        return S3_ERROR;
    }

    for (i = 0; i < S3_SSH3_AUTH_CHAIN_MAX; i++) {

        int m;

        if (left == 0) {
            return S3_ERROR;
        }

        m = snprintf(buf, left, "%s%s", pw->pw_dir, suffix[i]);

        if (m < 0 || (size_t)m >= left) {
            return S3_ERROR;
        }

        paths[i] = buf;
        buf += (size_t)m + 1;
        left -= (size_t)m + 1;
    }

    *n = S3_SSH3_AUTH_CHAIN_MAX;

    return S3_OK;
}

s3_int_t
s3_ssh3_auth_password_file_check(const char *path, const s3_str_t *user, const s3_str_t *pass)
{
    u_char  *buf, *p, *end, *nl, *line_end, *colon;
    size_t   n;
    long     size;
    FILE    *f;
    s3_int_t rc;

    f = fopen(path, "rb");

    if (f == NULL) {
        return S3_ERROR;
    }

    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return S3_ERROR;
    }

    size = ftell(f);

    if (size < 0 || size > S3_SSH3_AUTH_FILE_MAX) {
        fclose(f);
        return S3_ERROR;
    }

    rewind(f);

    buf = s3_alloc((size_t)size + 1, NULL);

    if (buf == NULL) {
        fclose(f);
        return S3_ERROR;
    }

    if (size > 0 && fread(buf, 1, (size_t)size, f) != (size_t)size) {
        s3_free(buf);
        fclose(f);
        return S3_ERROR;
    }

    fclose(f);

    p = buf;
    end = buf + size;

    rc = S3_DECLINED;

    while (p < end) {

        nl = memchr(p, '\n', (size_t)(end - p));

        line_end = (nl != NULL) ? nl : end;

        /* CRLF: the carriage return dies with the line end */

        if (line_end > p && line_end[-1] == '\r') {
            line_end--;
        }

        if (line_end > p && *p != '#') {

            colon = memchr(p, ':', (size_t)(line_end - p));

            if (colon != NULL) {

                /*
                 * the first line with the matching user decides, the
                 * later duplicates never resurrect the verdict
                 */

                if ((size_t)(colon - p) == user->len && s3_memcmp(p, user->data, user->len) == 0) {
                    n = (size_t)(line_end - colon) - 1;

                    /*
                     * the PermitEmptyPasswords=no analog: a line with an
                     * empty password is a deployment mistake, it never
                     * authenticates (the empty Basic credential rides
                     * the same decline)
                     */

                    if (n == 0) {
                        rc = S3_DECLINED;
                        break;
                    }

                    /*
                     * the password is a secret: the compare is the
                     * constant-time one (the length check in front of
                     * it leaks nothing but the length)
                     */

                    rc = (n == pass->len && s3_memcmp_ct(colon + 1, pass->data, pass->len) == 0)
                             ? S3_OK
                             : S3_DECLINED;

                    break;
                }
            }
        }

        p = (nl != NULL) ? nl + 1 : end;
    }

    s3_free(buf);

    return rc;
}

/*
 * the system password verifier (the shadow step, PLAN.md 8.2).  The
 * name guard is the plain-name charset of the identities chain (the
 * username never reaches the NSS as a path fragment), the hash
 * resolves from the shadow entry with the passwd field as the
 * fallback of the shadow-less systems, the crypt verdict rides the
 * check below; the euid 0 gate is the fail-closed shape - the
 * unprivileged daemon cannot read the shadow and answers nothing but
 * the decline
 */

static s3_int_t
s3_ssh3_auth_name_copy(const s3_str_t *user, char *name, size_t size)
{
    if (s3_ssh3_auth_plain_name(user) != S3_OK || user->len >= size) {
        return S3_ERROR;
    }

    s3_memcpy(name, user->data, user->len);
    name[user->len] = '\0';

    return S3_OK;
}

/*
 * the non-password records of the password databases refuse before
 * any crypt: the empty field, the "x" of a hash living in the shadow
 * file that was not fetched, the "*" of the disabled login and the
 * "!" prefix of the locked one ("!!" rides the prefix)
 */

static s3_int_t
s3_ssh3_auth_hash_usable(const char *hash)
{
    if (hash == NULL || hash[0] == '\0') {
        return S3_DECLINED;
    }

    if (hash[0] == '*' || hash[0] == '!') {
        return S3_DECLINED;
    }

    if (hash[0] == 'x' && hash[1] == '\0') {
        return S3_DECLINED;
    }

    return S3_OK;
}

s3_int_t
s3_ssh3_auth_password_hash_check(const s3_str_t *pass, const char *hash)
{
#ifdef S3_HAVE_CRYPT_R
    char              key[512];
    struct crypt_data data;
    char             *got;
    size_t            n;
#endif

    if (s3_ssh3_auth_hash_usable(hash) != S3_OK) {
        return S3_DECLINED;
    }

#ifdef S3_HAVE_CRYPT_R

    /*
     * the crypt key is a C string: the zero-copy view of the Basic
     * payload copies into the bounded buffer, an over-cap key is a
     * refusal (an unusable credential never matches)
     */

    if (pass->data == NULL || pass->len == 0 || pass->len >= sizeof(key)) {
        return S3_DECLINED;
    }

    /*
     * the SSHole hardening (the OpenSSH 10.6p2 alignment): a password
     * above the 256-byte boundary never reaches the crypt — the long
     * key shapes of the musl crypt are the reported bypass primitive,
     * and no honest credential rides that far
     */

    if (pass->len > 256) {
        return S3_DECLINED;
    }

    s3_memcpy(key, pass->data, pass->len);
    key[pass->len] = '\0';

    s3_memzero(&data, sizeof(data));

    got = crypt_r(key, hash, &data);

    if (got == NULL) {
        return S3_DECLINED;
    }

    /*
     * the equal-length comparison: crypt_r answers the "*0" failure
     * string instead of NULL when the salt does not parse (the shape
     * check above keeps the marker records out), a mismatching shape
     * is a decline like a mismatching digest
     */

    n = strlen(hash);

    if (strlen(got) != n) {
        return S3_DECLINED;
    }

    /* the digest is a secret: the constant-time compare */

    return (s3_memcmp_ct((const u_char *)got, (const u_char *)hash, n) == 0) ? S3_OK : S3_DECLINED;

#else

    /*
     * the build without crypt_r verifies nothing: the fail-closed
     * decline, the deployment keeps the file backend
     */

    (void)pass;

    return S3_DECLINED;

#endif
}

s3_int_t
s3_ssh3_auth_password_system_check(const s3_str_t *user, const s3_str_t *pass)
{
    char           name[256];
    struct passwd *pw;
    struct spwd   *sp;
    const char    *hash;

    /* the fail-closed privilege gate: the shadow is the root read,
     * the unprivileged daemon never answers a verdict from it (the
     * wiring warns at the startup, the attempts decline here) */

    if (geteuid() != 0) {
        return S3_DECLINED;
    }

    if (s3_ssh3_auth_name_copy(user, name, sizeof(name)) != S3_OK) {
        return S3_DECLINED;
    }

    pw = getpwnam(name);

    if (pw == NULL) {
        return S3_DECLINED;
    }

    /* the shadow entry overrides the passwd field: the "x" of the
     * passwd line points here, the shadow-less systems keep the real
     * hash in the passwd field itself */

    hash = pw->pw_passwd;

    sp = getspnam(name);

    if (sp != NULL && sp->sp_pwdp != NULL && sp->sp_pwdp[0] != '\0') {
        hash = sp->sp_pwdp;
    }

    return s3_ssh3_auth_password_hash_check(pass, hash);
}

s3_int_t
s3_ssh3_auth_system_user_known(const s3_str_t *user)
{
    char           name[256];
    struct passwd *pw;

    if (s3_ssh3_auth_name_copy(user, name, sizeof(name)) != S3_OK) {
        return S3_DECLINED;
    }

    pw = getpwnam(name);

    return (pw != NULL) ? S3_OK : S3_DECLINED;
}

/*
 * the sshd authorized_keys iterator.  The first token decides between
 * the options and the keytype: a token with ',' or '=' or without the
 * ssh-/ecdsa-/sk- stem is an options prefix, skipped wholesale to the
 * first space outside the quotes (the quoted values ride the scan
 * unparsed - the documented simplification against the full sshd
 * option grammar, an unterminated quote is S3_ERROR); behind the
 * keytype sits the base64 blob, the comment to the line end is
 * ignored
 */

s3_int_t
s3_ssh3_auth_authorized_keys_next(const u_char **pos, const u_char *end, s3_str_t *keytype,
                                  s3_str_t *b64)
{
    const u_char *p, *nl, *next, *line_end, *tok, *tok_end, *q;
    size_t        tlen;
    unsigned      in_quote, is_options, stem;

    p = *pos;

    while (p < end) {

        nl = memchr(p, '\n', (size_t)(end - p));

        next = (nl != NULL) ? nl + 1 : end;
        line_end = (nl != NULL) ? nl : end;

        /* CRLF: the carriage return dies with the line end */

        if (line_end > p && line_end[-1] == '\r') {
            line_end--;
        }

        if (line_end == p || *p == '#') {
            /* the empty lines and the comments skip */
            p = next;
            continue;
        }

        /* the first token (to the first space) is the shape detector */

        tok_end = p;

        while (tok_end < line_end && *tok_end != ' ') {
            tok_end++;
        }

        tlen = (size_t)(tok_end - p);

        is_options = (memchr(p, ',', tlen) != NULL || memchr(p, '=', tlen) != NULL);

        if (!is_options) {

            stem = ((tlen >= 4 && s3_memcmp(p, "ssh-", 4) == 0) ||
                    (tlen >= 6 && s3_memcmp(p, "ecdsa-", 6) == 0) ||
                    (tlen >= 3 && s3_memcmp(p, "sk-", 3) == 0));

            is_options = !stem;
        }

        if (is_options) {

            /* the prefix runs to the first space outside the quotes */

            q = p;
            in_quote = 0;

            while (q < line_end) {

                if (*q == '"') {
                    in_quote = !in_quote;

                } else if (*q == ' ' && !in_quote) {
                    break;
                }

                q++;
            }

            if (in_quote) {
                /* the quote of the options prefix never closed */
                return S3_ERROR;
            }

            p = q;
        }

        /* the keytype token */

        while (p < line_end && *p == ' ') {
            p++;
        }

        tok = p;

        while (p < line_end && *p != ' ') {
            p++;
        }

        if (p == tok) {
            /* nothing behind the options prefix */
            return S3_ERROR;
        }

        keytype->data = (u_char *)tok;
        keytype->len = (size_t)(p - tok);

        /* the base64 blob, the comment behind it is ignored */

        while (p < line_end && *p == ' ') {
            p++;
        }

        tok = p;

        while (p < line_end && *p != ' ') {
            p++;
        }

        if (p == tok) {
            /* the keytype without the blob */
            return S3_ERROR;
        }

        b64->data = (u_char *)tok;
        b64->len = (size_t)(p - tok);

        *pos = next;

        return S3_OK;
    }

    *pos = p;

    return S3_DONE;
}

/*
 * the identity mapping of the client certificate (the phase 3,
 * PLAN.md 14): the SAN URI (spki:user) wins, then the SAN email
 * (the local part), then the CN — the user name of the session.
 * The getpwnam gate rides the caller (the auth user gate of the
 * server), the mapping only names
 */

/* the identity candidate scan (P6S-55): the embedded NUL of an
 * ASN.1 string ("root\0x") truncates the C-string name to the front
 * part - the candidates carrying one decline instead of mapping a
 * half name */

static int
s3_ssh3_cert_text_clean(const char *data, size_t len)
{
    return memchr(data, 0, len) == NULL;
}

s3_int_t
s3_ssh3_auth_cert_user(X509 *cert, char *buf, size_t cap)
{
    GENERAL_NAMES *sans;
    const char    *email = NULL;
    size_t         email_len = 0;
    s3_int_t       rc = S3_DECLINED;
    int            i, n;

    if (cert == NULL || buf == NULL || cap == 0) {
        return S3_ERROR;
    }

    /* the mapper owns the buf: the caller passes the uninitia­lized
     * one, the email fallback checks the emptiness */

    buf[0] = '\0';

    sans = X509_get_ext_d2i(cert, NID_subject_alt_name, NULL, NULL);

    if (sans != NULL) {

        n = sk_GENERAL_NAME_num(sans);

        for (i = 0; i < n && rc != S3_OK; i++) {

            GENERAL_NAME *gn = sk_GENERAL_NAME_value(sans, i);
            const char   *text;
            size_t        tlen;

            if (gn->type == GEN_URI) {

                text = (const char *)ASN1_STRING_get0_data(gn->d.uniformResourceIdentifier);
                tlen = (size_t)ASN1_STRING_length(gn->d.uniformResourceIdentifier);

                /* the spki:user form of the ssh3 uri canon: the hit
                 * ends the walk - the spki wins over every email the
                 * certificate carries, wherever the entries sit in
                 * the SAN order (P6S-54) */

                if (tlen > 5 && s3_strncmp(text, "spki:", 5) == 0) {
                    text += 5;
                    tlen -= 5;

                    if (tlen > 0 && tlen < cap && s3_ssh3_cert_text_clean(text, tlen)) {
                        memcpy(buf, text, tlen);
                        buf[tlen] = '\0';
                        rc = S3_OK;
                    }
                }

            } else if (gn->type == GEN_EMAIL && email == NULL) {

                /* the first email rides the fallback only - the walk
                 * continues, the spki of a later entry still wins */

                text = (const char *)ASN1_STRING_get0_data(gn->d.rfc822Name);
                tlen = (size_t)ASN1_STRING_length(gn->d.rfc822Name);

                if (tlen > 0 && tlen < cap && s3_ssh3_cert_text_clean(text, tlen)) {
                    email = text;
                    email_len = tlen;
                }
            }
        }

        /* the email fallback: every spki of the certificate had its
         * say before the email lands (the sans live until here) */

        if (rc != S3_OK && email != NULL && email_len < cap) {
            memcpy(buf, email, email_len);
            buf[email_len] = '\0';
            rc = S3_OK;
        }

        GENERAL_NAMES_free(sans);
    }

    if (rc != S3_OK) {

        /* the CN fallback: the last common name of the subject (the
         * index walk runs to the end of the entries) */

        {
            X509_NAME *name = X509_get_subject_name(cert);
            int        ni = -1, last = -1;

            while ((ni = X509_NAME_get_index_by_NID(name, NID_commonName, ni)) >= 0) {
                last = ni;
            }

            if (last >= 0) {

                ASN1_STRING *cn_asn = X509_NAME_ENTRY_get_data(X509_NAME_get_entry(name, last));
                const char  *cdata = (const char *)ASN1_STRING_get0_data(cn_asn);

                size_t clen = (size_t)ASN1_STRING_length(cn_asn);

                if (clen > 0 && clen < cap && s3_ssh3_cert_text_clean(cdata, clen)) {
                    memcpy(buf, cdata, clen);
                    buf[clen] = '\0';
                    rc = S3_OK;
                }
            }
        }
    }

    return rc;
}

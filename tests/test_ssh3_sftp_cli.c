/*
 * Copyright (C) 2026 the ssh3-c authors
 *
 * the client SFTP driver against the canned in-memory server: the
 * fake server parses the drained requests through the codec and
 * answers from an in-memory table of the files, the loopback round
 * trip is synchronous; the scenarios pin the round trips of put and
 * get, the resume, the checksum verification, the recursive walks,
 * the in-flight window of the streaming trains and the protocol
 * pins of the ordered reply pipeline
 */

#include <s3_core.h>

#include <dirent.h>
#include <errno.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include <s3_ssh3_sftp_cli.h>
#include <s3_ssh3_sftp_codec.h>

#include "s3_test.h"

/* the in-memory table limits of the fake server */

#define S3_TEST_MAX_NODES   64
#define S3_TEST_MAX_HANDLES 16
#define S3_TEST_NAME_MAX    256

#define S3_TEST_BIG_LEN (100 * 1024)

/* the payload offset the corruption test flips, inside chunk two */

#define S3_TEST_CORRUPT_AT 50000

typedef struct {
    char     name[S3_TEST_NAME_MAX];
    u_char  *data;
    size_t   len;
    size_t   cap;
    uint32_t mtime; /* the stamped mtime, the SETSTAT of the client lands here */
    int      is_dir;
    int      hostile; /* the listing serves the escape spelling verbatim (SF-7) */
} s3_test_node_t;

typedef struct {
    char id[16];
    int  used;
    int  node;
    int  is_dir;
    int  listed; /* the READDIR batch already served */
} s3_test_handle_t;

typedef struct {
    s3_test_node_t   nodes[S3_TEST_MAX_NODES];
    int              node_count;
    s3_test_handle_t handles[S3_TEST_MAX_HANDLES];
    long             corrupt;   /* the WRITE byte to flip, -1 off */
    long             shrink;    /* the READ offset whose serve truncates the node, -1 off */
    long             read_cap;  /* the DATA payload cap per READ reply, -1 off */
    long             bad_count; /* the NAME count the body does not carry, 0 off (SF-6) */
} s3_test_fs_t;

typedef struct {
    unsigned calls;
    uint64_t sent;
    uint64_t total;
} s3_test_progress_t;

static uint32_t
s3_test_next_rand(uint32_t *state)
{
    *state = *state * 1103515245u + 12345u;

    return *state >> 16;
}

static s3_pool_t *
s3_test_make_pool(s3_log_t *log)
{
    log->log_level = S3_LOG_ALERT;
    log->fd = S3_INVALID_FILE;

    return s3_create_pool(S3_DEFAULT_POOL_SIZE, log);
}

static void
s3_test_progress(void *arg, uint64_t sent, uint64_t total)
{
    s3_test_progress_t *p = arg;

    p->calls++;
    p->sent = sent;
    p->total = total;
}

static void
s3_test_write_local(const char *path, const u_char *data, size_t len)
{
    FILE *f;

    f = fopen(path, "wb");
    S3_ASSERT(f != NULL);
    S3_ASSERT(fwrite(data, 1, len, f) == len);
    S3_ASSERT(fclose(f) == 0);
}

static void
s3_test_read_local(const char *path, u_char *buf, size_t len)
{
    FILE *f;

    f = fopen(path, "rb");
    S3_ASSERT(f != NULL);
    S3_ASSERT(fread(buf, 1, len, f) == len);
    S3_ASSERT(fgetc(f) == EOF);
    S3_ASSERT(fclose(f) == 0);
}

/* the backdate of one local file, the R7 resume tests need it */

static void
s3_test_set_local_mtime(const char *path, uint32_t t)
{
    struct timeval tv[2];

    tv[0].tv_sec = (time_t)t;
    tv[0].tv_usec = 0;
    tv[1] = tv[0];

    S3_ASSERT(utimes(path, tv) == 0);
}

static void
s3_test_rm_rf(const char *path)
{
    struct dirent *de;
    struct stat    st;
    DIR           *dir;
    char           child[512];

    if (lstat(path, &st) != 0) {
        return;
    }

    if (!S_ISDIR(st.st_mode)) {
        (void)unlink(path);
        return;
    }

    dir = opendir(path);

    if (dir != NULL) {

        while ((de = readdir(dir)) != NULL) {

            if (de->d_name[0] == '.' &&
                (de->d_name[1] == '\0' || (de->d_name[1] == '.' && de->d_name[2] == '\0'))) {
                continue;
            }

            snprintf(child, sizeof(child), "%s/%s", path, de->d_name);
            s3_test_rm_rf(child);
        }

        (void)closedir(dir);
    }

    (void)rmdir(path);
}

static s3_test_node_t *
s3_test_node_find(s3_test_fs_t *fs, const char *name)
{
    int i;

    for (i = 0; i < fs->node_count; i++) {

        if (strcmp(fs->nodes[i].name, name) == 0) {
            return &fs->nodes[i];
        }
    }

    return NULL;
}

static s3_test_node_t *
s3_test_node_add(s3_test_fs_t *fs, const char *name, int is_dir)
{
    s3_test_node_t *n;

    if (fs->node_count >= S3_TEST_MAX_NODES) {
        return NULL;
    }

    n = &fs->nodes[fs->node_count++];
    s3_memzero(n, sizeof(*n));
    n->is_dir = is_dir;
    snprintf(n->name, sizeof(n->name), "%s", name);

    return n;
}

static int
s3_test_node_write(s3_test_node_t *n, uint64_t off, const u_char *data, size_t len)
{
    u_char *p;
    size_t  cap;
    size_t  need = (size_t)(off + len);

    if (need > n->cap) {

        cap = n->cap ? n->cap : 4096;

        while (cap < need) {
            cap *= 2;
        }

        p = realloc(n->data, cap);

        if (p == NULL) {
            return -1;
        }

        n->data = p;
        n->cap = cap;
    }

    s3_memcpy(n->data + off, data, len);

    if (need > n->len) {
        n->len = need;
    }

    return 0;
}

/* the seed of the remote side: the file node with the given bytes */

static s3_test_node_t *
s3_test_fs_seed(s3_test_fs_t *fs, const char *name, const u_char *data, size_t len)
{
    s3_test_node_t *n;

    n = s3_test_node_add(fs, name, 0);

    if (n == NULL || s3_test_node_write(n, 0, data, len) != 0) {
        return NULL;
    }

    return n;
}

/* releases the node payloads of the fake filesystem (the leak check
 * of the sanitizer runs counts every byte the tests allocated) */

static void
s3_test_fs_free(s3_test_fs_t *fs)
{
    int i;

    for (i = 0; i < fs->node_count; i++) {
        free(fs->nodes[i].data);
        fs->nodes[i].data = NULL;
        fs->nodes[i].len = 0;
        fs->nodes[i].cap = 0;
    }
}

static s3_test_handle_t *
s3_test_handle_open(s3_test_fs_t *fs, int node, int is_dir)
{
    s3_test_handle_t *h;
    int               i;

    for (i = 0; i < S3_TEST_MAX_HANDLES; i++) {

        if (!fs->handles[i].used) {
            break;
        }
    }

    if (i == S3_TEST_MAX_HANDLES) {
        return NULL;
    }

    h = &fs->handles[i];
    s3_memzero(h, sizeof(*h));
    h->used = 1;
    h->node = node;
    h->is_dir = is_dir;
    snprintf(h->id, sizeof(h->id), "h%d", i);

    return h;
}

static s3_test_handle_t *
s3_test_handle_find(s3_test_fs_t *fs, const s3_str_t *id)
{
    int i;

    for (i = 0; i < S3_TEST_MAX_HANDLES; i++) {

        if (fs->handles[i].used && strlen(fs->handles[i].id) == id->len &&
            s3_memcmp(fs->handles[i].id, id->data, id->len) == 0) {
            return &fs->handles[i];
        }
    }

    return NULL;
}

static void
s3_test_node_attrs(s3_ssh3_sftp_attrs_t *a, const s3_test_node_t *n)
{
    s3_memzero(a, sizeof(*a));

    a->flags = S3_SSH3_SFTP_ATTR_SIZE | S3_SSH3_SFTP_ATTR_PERMISSION | S3_SSH3_SFTP_ATTR_ACMODTIME;
    a->size = n->len;
    a->perms = n->is_dir ? 040755 : 0100644;
    a->atime = n->mtime;
    a->mtime = n->mtime;
}

static u_char *
s3_test_srv_status(u_char *w, uint32_t id, uint32_t code)
{
    s3_str_t msg = s3_string("");

    return (u_char *)s3_ssh3_sftp_encode_status(w, id, code, &msg);
}

/* the parsed path lands NUL-terminated into a bounded stack buffer */

static int
s3_test_path_copy(const s3_str_t *s, char *out, size_t cap)
{
    if (s->len >= cap) {
        return -1;
    }

    s3_memcpy(out, s->data, s->len);
    out[s->len] = '\0';

    return 0;
}

static int
s3_test_child_of(const char *dir, const char *name)
{
    size_t dl = strlen(dir);

    if (strncmp(name, dir, dl) != 0 || name[dl] != '/') {
        return 0;
    }

    return strchr(name + dl + 1, '/') == NULL;
}

static u_char *
s3_test_srv_reply(s3_test_fs_t *fs, s3_ssh3_sftp_pkt_t *pkt, u_char *w)
{
    s3_ssh3_sftp_attrs_t attrs;
    s3_ssh3_sftp_name_t  names[S3_TEST_MAX_NODES];
    s3_test_handle_t    *h;
    s3_test_node_t      *n;
    s3_str_t             path, handle, data;
    char                 path_buf[S3_TEST_NAME_MAX];
    char                 evil[64];
    const char          *base;
    uint32_t             pflags, len, count, i;
    uint64_t             offset;
    size_t               avail;

    switch (pkt->type) {

    case S3_SSH3_SFTP_INIT:
        return (u_char *)s3_ssh3_sftp_encode_version(w, S3_SSH3_SFTP_PROTOCOL_VERSION);

    case S3_SSH3_SFTP_STAT:

        if (s3_ssh3_sftp_parse_path_body(&pkt->body, &path) != S3_OK ||
            s3_test_path_copy(&path, path_buf, sizeof(path_buf)) != 0) {
            S3_ASSERT(!"broken STAT");
            return w;
        }

        n = s3_test_node_find(fs, path_buf);

        if (n == NULL) {
            return s3_test_srv_status(w, pkt->request_id, S3_SSH3_SFTP_FX_NO_SUCH_FILE);
        }

        s3_test_node_attrs(&attrs, n);

        return (u_char *)s3_ssh3_sftp_encode_attrs(w, pkt->request_id, &attrs);

    case S3_SSH3_SFTP_MKDIR: {
        const u_char *mp = pkt->body.data, *mend = pkt->body.data + pkt->body.len;

        /* the mkdir body rides the path and the attribute block */

        if (s3_ssh3_sftp_parse_string(&mp, mend, &path) != S3_OK ||
            s3_ssh3_sftp_parse_attrs(&mp, mend, &attrs) != S3_OK || mp != mend ||
            s3_test_path_copy(&path, path_buf, sizeof(path_buf)) != 0) {
            S3_ASSERT(!"broken MKDIR");
            return w;
        }

        if (s3_test_node_find(fs, path_buf) != NULL) {
            return s3_test_srv_status(w, pkt->request_id, S3_SSH3_SFTP_FX_FAILURE);
        }

        if (s3_test_node_add(fs, path_buf, 1) == NULL) {
            return s3_test_srv_status(w, pkt->request_id, S3_SSH3_SFTP_FX_FAILURE);
        }

        return s3_test_srv_status(w, pkt->request_id, S3_SSH3_SFTP_FX_OK);
    }

    case S3_SSH3_SFTP_OPENDIR:

        if (s3_ssh3_sftp_parse_path_body(&pkt->body, &path) != S3_OK ||
            s3_test_path_copy(&path, path_buf, sizeof(path_buf)) != 0) {
            S3_ASSERT(!"broken OPENDIR");
            return w;
        }

        n = s3_test_node_find(fs, path_buf);

        if (n == NULL || !n->is_dir) {
            return s3_test_srv_status(w, pkt->request_id, S3_SSH3_SFTP_FX_NO_SUCH_FILE);
        }

        h = s3_test_handle_open(fs, (int)(n - fs->nodes), 1);

        if (h == NULL) {
            return s3_test_srv_status(w, pkt->request_id, S3_SSH3_SFTP_FX_FAILURE);
        }

        handle.len = strlen(h->id);
        handle.data = (u_char *)h->id;

        return (u_char *)s3_ssh3_sftp_encode_handle(w, pkt->request_id, &handle);

    case S3_SSH3_SFTP_OPEN:

        if (s3_ssh3_sftp_parse_open_body(&pkt->body, &path, &pflags, &attrs) != S3_OK ||
            s3_test_path_copy(&path, path_buf, sizeof(path_buf)) != 0) {
            S3_ASSERT(!"broken OPEN");
            return w;
        }

        n = s3_test_node_find(fs, path_buf);

        if (pflags & S3_SSH3_SFTP_FXF_WRITE) {

            if (n == NULL) {
                n = s3_test_node_add(fs, path_buf, 0);
            }

            if (n == NULL || n->is_dir) {
                return s3_test_srv_status(w, pkt->request_id, S3_SSH3_SFTP_FX_FAILURE);
            }

            if (pflags & S3_SSH3_SFTP_FXF_TRUNC) {
                n->len = 0;
            }

        } else {

            if (n == NULL || n->is_dir) {
                return s3_test_srv_status(w, pkt->request_id, S3_SSH3_SFTP_FX_NO_SUCH_FILE);
            }
        }

        h = s3_test_handle_open(fs, (int)(n - fs->nodes), 0);

        if (h == NULL) {
            return s3_test_srv_status(w, pkt->request_id, S3_SSH3_SFTP_FX_FAILURE);
        }

        handle.len = strlen(h->id);
        handle.data = (u_char *)h->id;

        return (u_char *)s3_ssh3_sftp_encode_handle(w, pkt->request_id, &handle);

    case S3_SSH3_SFTP_CLOSE:

        if (s3_ssh3_sftp_parse_handle_body(&pkt->body, &handle) != S3_OK) {
            S3_ASSERT(!"broken CLOSE");
            return w;
        }

        h = s3_test_handle_find(fs, &handle);

        if (h == NULL) {
            return s3_test_srv_status(w, pkt->request_id, S3_SSH3_SFTP_FX_FAILURE);
        }

        h->used = 0;

        return s3_test_srv_status(w, pkt->request_id, S3_SSH3_SFTP_FX_OK);

    case S3_SSH3_SFTP_READ:

        if (s3_ssh3_sftp_parse_read_body(&pkt->body, &handle, &offset, &len) != S3_OK) {
            S3_ASSERT(!"broken READ");
            return w;
        }

        h = s3_test_handle_find(fs, &handle);

        if (h == NULL || h->is_dir || h->node < 0) {
            return s3_test_srv_status(w, pkt->request_id, S3_SSH3_SFTP_FX_FAILURE);
        }

        n = &fs->nodes[h->node];

        /* the shrink hook of the mid-train scenario: the node vanishes
         * under the served READ, the reply rides empty (or EOF-shaped
         * empty) while the younger reads of the train stay in flight */

        if (fs->shrink >= 0 && (uint64_t)fs->shrink == offset) {
            n->len = 0;
        }

        if (offset >= n->len) {
            count = 0;

        } else {
            avail = n->len - (size_t)offset;
            count = avail < (size_t)len ? (uint32_t)avail : len;
        }

        /* the read_cap hook of the short-read scenarios: the server
         * answers under the peer's channel packet bound, like the
         * harness readChunk() capping at maxPacketSize - 512 */

        if (fs->read_cap >= 0 && count > (size_t)fs->read_cap) {
            count = (size_t)fs->read_cap;
        }

        data.len = count;
        data.data = n->data + offset;

        return (u_char *)s3_ssh3_sftp_encode_data(w, pkt->request_id, &data);

    case S3_SSH3_SFTP_WRITE:

        if (s3_ssh3_sftp_parse_write_body(&pkt->body, &handle, &offset, &data) != S3_OK) {
            S3_ASSERT(!"broken WRITE");
            return w;
        }

        h = s3_test_handle_find(fs, &handle);

        if (h == NULL || h->is_dir || h->node < 0) {
            return s3_test_srv_status(w, pkt->request_id, S3_SSH3_SFTP_FX_FAILURE);
        }

        n = &fs->nodes[h->node];

        if (s3_test_node_write(n, offset, data.data, data.len) != 0) {
            return s3_test_srv_status(w, pkt->request_id, S3_SSH3_SFTP_FX_FAILURE);
        }

        /* the corruption hook of the verification scenario */

        if (fs->corrupt >= 0 && (uint64_t)fs->corrupt >= offset &&
            (uint64_t)fs->corrupt < offset + data.len) {
            n->data[fs->corrupt] ^= 0xff;
        }

        return s3_test_srv_status(w, pkt->request_id, S3_SSH3_SFTP_FX_OK);

    case S3_SSH3_SFTP_SETSTAT:

        if (s3_ssh3_sftp_parse_setstat_body(&pkt->body, &path, &attrs) != S3_OK ||
            s3_test_path_copy(&path, path_buf, sizeof(path_buf)) != 0) {
            S3_ASSERT(!"broken SETSTAT");
            return w;
        }

        /* the real server honors the timestamp form only */

        if (!(attrs.flags & S3_SSH3_SFTP_ATTR_ACMODTIME) ||
            (attrs.mtime == 0 && attrs.atime == 0)) {
            return s3_test_srv_status(w, pkt->request_id, S3_SSH3_SFTP_FX_OP_UNSUPPORTED);
        }

        n = s3_test_node_find(fs, path_buf);

        if (n == NULL) {
            return s3_test_srv_status(w, pkt->request_id, S3_SSH3_SFTP_FX_NO_SUCH_FILE);
        }

        n->mtime = attrs.mtime;

        return s3_test_srv_status(w, pkt->request_id, S3_SSH3_SFTP_FX_OK);

    case S3_SSH3_SFTP_READDIR:

        if (s3_ssh3_sftp_parse_handle_body(&pkt->body, &handle) != S3_OK) {
            S3_ASSERT(!"broken READDIR");
            return w;
        }

        h = s3_test_handle_find(fs, &handle);

        if (h == NULL || !h->is_dir || h->node < 0) {
            return s3_test_srv_status(w, pkt->request_id, S3_SSH3_SFTP_FX_FAILURE);
        }

        if (h->listed) {
            return s3_test_srv_status(w, pkt->request_id, S3_SSH3_SFTP_FX_EOF);
        }

        if (fs->bad_count > 0) {

            /* the hostile count (SF-6): a well-formed frame whose
             * count claims far more entries than the body carries */

            u_char *r = w;

            r[0] = 0;
            r[1] = 0;
            r[2] = 0;
            r[3] = 9; /* the length: the type, the id, the count */
            r[4] = S3_SSH3_SFTP_NAME;
            r[5] = (u_char)(pkt->request_id >> 24);
            r[6] = (u_char)(pkt->request_id >> 16);
            r[7] = (u_char)(pkt->request_id >> 8);
            r[8] = (u_char)pkt->request_id;
            r[9] = (u_char)(((uint32_t)fs->bad_count) >> 24);
            r[10] = (u_char)(((uint32_t)fs->bad_count) >> 16);
            r[11] = (u_char)(((uint32_t)fs->bad_count) >> 8);
            r[12] = (u_char)fs->bad_count;

            return r + 13;
        }

        count = 0;

        for (i = 0; (int)i < fs->node_count; i++) {

            n = &fs->nodes[i];

            if (!s3_test_child_of(fs->nodes[h->node].name, n->name)) {
                continue;
            }

            base = strrchr(n->name, '/') + 1;

            if (n->hostile) {

                /* the hostile listing (SF-7): the crafted entry name
                 * rides the parent-relative escape spelling verbatim
                 * (one hostile node per fs, the buffer is reused) */

                snprintf(evil, sizeof(evil), "../../%s", base);
                names[count].filename.len = strlen(evil);
                names[count].filename.data = (u_char *)evil;

            } else {
                names[count].filename.len = strlen(base);
                names[count].filename.data = (u_char *)base;
            }

            names[count].longname.len = 0;
            names[count].longname.data = (u_char *)"";

            s3_test_node_attrs(&names[count].attrs, n);
            count++;
        }

        h->listed = 1;

        return (u_char *)s3_ssh3_sftp_encode_name(w, pkt->request_id, names, count);

    default:
        S3_ASSERT(!"the fake server got an unexpected packet type");
        return w;
    }
}

/*
 * the request side of the loopback: the pending output drains into
 * the carry (a window drain slices the frame tail), the whole frames
 * answer into the bounded reply buffer and the counts land in the
 * optional meters; an unanswered tail rides the next round
 */

static void
s3_test_cli_drain(s3_test_fs_t *fs, s3_ssh3_sftp_cli_t *cli, u_char *carry, size_t *carry_len,
                  unsigned *writes, unsigned *reads, unsigned *frames, u_char *rep, size_t rep_cap,
                  size_t *rep_len)
{
    s3_ssh3_sftp_pkt_t pkt;
    const u_char      *p, *end, *msg;
    size_t             cap = (size_t)S3_SSH3_SFTP_CLI_INFLIGHT * (S3_SSH3_SFTP_CLI_CHUNK + 512);
    ssize_t            n;
    u_char            *w;

    while (*carry_len < cap &&
           (n = s3_ssh3_sftp_cli_output(cli, carry + *carry_len, cap - *carry_len)) > 0) {
        *carry_len += (size_t)n;
    }

    p = carry;
    end = carry + *carry_len;
    w = rep + *rep_len;

    while (p < end) {

        msg = p;

        /* the S3_AGAIN of the codec reads as the partial tail here */

        if (s3_ssh3_sftp_codec_frame(&p, end, &pkt) != S3_OK) {
            p = msg;
            break;
        }

        if ((size_t)(w - rep) + S3_SSH3_SFTP_CLI_CHUNK + 512 > rep_cap) {

            /* the reply budget is out: the frame stays for the next
             * round, the caller feeds what rode already */

            p = msg;
            break;
        }

        w = s3_test_srv_reply(fs, &pkt, w);

        if (writes != NULL && pkt.type == S3_SSH3_SFTP_WRITE) {
            (*writes)++;
        }

        if (reads != NULL && pkt.type == S3_SSH3_SFTP_READ) {
            (*reads)++;
        }

        if (frames != NULL) {
            (*frames)++;
        }
    }

    *rep_len = (size_t)(w - rep);

    *carry_len = (size_t)(end - p);

    if (*carry_len > 0) {
        s3_memmove(carry, p, *carry_len);
    }
}

/* the heap buffer of one loopback side, the drain cap */

static u_char *
s3_test_cli_side_buf(void)
{
    u_char *buf =
        s3_alloc((size_t)S3_SSH3_SFTP_CLI_INFLIGHT * (S3_SSH3_SFTP_CLI_CHUNK + 512), NULL);

    S3_ASSERT(buf != NULL);

    return buf;
}

/*
 * the loopback: the requests drain to the fake server, the replies
 * ride in, until the operation leaves the RUN state
 */

static void
s3_test_cli_run(s3_test_fs_t *fs, s3_ssh3_sftp_cli_t *cli)
{
    u_char *carry = s3_test_cli_side_buf();
    u_char *rep = s3_test_cli_side_buf();
    size_t  carry_len = 0, rep_len;

    rep_len = 0;

    while (!s3_ssh3_sftp_cli_finished(cli)) {

        s3_test_cli_drain(fs, cli, carry, &carry_len, NULL, NULL, NULL, rep,
                          (size_t)S3_SSH3_SFTP_CLI_INFLIGHT * (S3_SSH3_SFTP_CLI_CHUNK + 512),
                          &rep_len);

        if (rep_len > 0) {
            S3_ASSERT(s3_ssh3_sftp_cli_input(cli, rep, rep_len) == S3_OK);
            rep_len = 0;
            continue;
        }

        S3_ASSERT(!"the driver stalled with no request in flight");
        break;
    }

    s3_free(carry);
    s3_free(rep);
}

static void
s3_test_fill(u_char *buf, size_t len, uint32_t seed)
{
    size_t i;

    for (i = 0; i < len; i++) {
        buf[i] = (u_char)(s3_test_next_rand(&seed) & 0xff);
    }
}

/*
 * the pipeline probe: the loopback round trip of s3_test_cli_run with
 * the burst metering — the frames of one drain pass are the in-flight
 * window, the WRITE/READ totals land in the out parameters, the stall
 * assert of the base loop holds
 */

static void
s3_test_cli_probe(s3_test_fs_t *fs, s3_ssh3_sftp_cli_t *cli, unsigned *max_burst, unsigned *writes,
                  unsigned *reads)
{
    u_char  *carry = s3_test_cli_side_buf();
    u_char  *rep = s3_test_cli_side_buf();
    size_t   carry_len = 0, rep_len;
    size_t   cap = (size_t)S3_SSH3_SFTP_CLI_INFLIGHT * (S3_SSH3_SFTP_CLI_CHUNK + 512);
    unsigned frames;

    *max_burst = 0;
    *writes = 0;
    *reads = 0;

    rep_len = 0;

    while (!s3_ssh3_sftp_cli_finished(cli)) {

        frames = 0;

        s3_test_cli_drain(fs, cli, carry, &carry_len, writes, reads, &frames, rep, cap, &rep_len);

        if (frames > *max_burst) {
            *max_burst = frames;
        }

        if (rep_len > 0) {
            S3_ASSERT(s3_ssh3_sftp_cli_input(cli, rep, rep_len) == S3_OK);
            rep_len = 0;
            continue;
        }

        S3_ASSERT(!"the driver stalled with no request in flight");
        break;
    }

    s3_free(carry);
    s3_free(rep);
}

/*
 * the init pins, the immediate local failures (the missing local
 * file, the -r over a plain file) and the BUSY of the running op
 */

static int
s3_test_cli_lifecycle(void)
{
    s3_log_t           log;
    s3_pool_t         *pool;
    s3_ssh3_sftp_cli_t cli;
    s3_test_fs_t       fs;
    char               dir[64], local[128];
    u_char             small[64];

    s3_test_fill(small, sizeof(small), 7);

    pool = s3_test_make_pool(&log);
    S3_ASSERT(pool != NULL);

    s3_memzero(&fs, sizeof(fs));
    fs.corrupt = -1;
    fs.shrink = -1;
    fs.read_cap = -1;

    S3_ASSERT(s3_ssh3_sftp_cli_init(&cli, pool, NULL, NULL) == S3_OK);
    S3_ASSERT(cli.state == S3_SSH3_SFTP_CLI_IDLE);
    S3_ASSERT(cli.next_id == 0);
    S3_ASSERT(cli.pend == NULL && cli.pend_len == 0 && cli.pend_cap == 0);
    S3_ASSERT(cli.out == NULL && cli.out_len == 0 && cli.out_cap == 0);
    S3_ASSERT(cli.op == NULL);
    S3_ASSERT(s3_ssh3_sftp_cli_finished(&cli) == 0);
    S3_ASSERT(s3_ssh3_sftp_cli_status(&cli) == S3_SSH3_SFTP_FX_OK);

    /* the NULL operands decline */

    S3_ASSERT(s3_ssh3_sftp_cli_put(&cli, NULL, "/x", 0, 0) == S3_ERROR);
    S3_ASSERT(s3_ssh3_sftp_cli_put(&cli, local, NULL, 0, 0) == S3_ERROR);

    snprintf(dir, sizeof(dir), "/tmp/s3sftpcliXXXXXX");
    S3_ASSERT(mkdtemp(dir) != NULL);
    snprintf(local, sizeof(local), "%s/absent.bin", dir);

    /* the missing local file fails immediately, before the wire */

    S3_ASSERT(s3_ssh3_sftp_cli_put(&cli, local, "/absent.bin", 0, 0) == S3_ERROR);
    S3_ASSERT(cli.state == S3_SSH3_SFTP_CLI_FAIL);
    S3_ASSERT(s3_ssh3_sftp_cli_finished(&cli) == 1);
    S3_ASSERT(s3_ssh3_sftp_cli_status(&cli) == S3_SSH3_SFTP_FX_FAILURE);

    /* the -r over a plain file is the walk that cannot start */

    snprintf(local, sizeof(local), "%s/plain.bin", dir);
    s3_test_write_local(local, small, sizeof(small));

    S3_ASSERT(s3_ssh3_sftp_cli_init(&cli, pool, NULL, NULL) == S3_OK);
    S3_ASSERT(s3_ssh3_sftp_cli_put_r(&cli, local, "/tree", 0, 0) == S3_ERROR);
    S3_ASSERT(cli.state == S3_SSH3_SFTP_CLI_FAIL);
    S3_ASSERT(s3_ssh3_sftp_cli_status(&cli) == S3_SSH3_SFTP_FX_FAILURE);

    /* the running op refuses the second one */

    S3_ASSERT(s3_ssh3_sftp_cli_init(&cli, pool, NULL, NULL) == S3_OK);
    S3_ASSERT(s3_ssh3_sftp_cli_get(&cli, "/whatever", local, 0, 0) == S3_OK);
    S3_ASSERT(cli.state == S3_SSH3_SFTP_CLI_RUN);
    S3_ASSERT(s3_ssh3_sftp_cli_get(&cli, "/other", local, 0, 0) == S3_BUSY);
    S3_ASSERT(s3_ssh3_sftp_cli_put(&cli, local, "/other", 0, 0) == S3_BUSY);

    s3_test_fs_free(&fs);
    s3_test_rm_rf(dir);

    s3_destroy_pool(pool);

    return s3_test_failures;
}

/* the upload round trip: 100 KiB of random bytes through the chunks */

static int
s3_test_cli_put_roundtrip(void)
{
    s3_log_t           log;
    s3_pool_t         *pool;
    s3_ssh3_sftp_cli_t cli;
    s3_test_fs_t       fs;
    s3_test_progress_t prog;
    u_char             data[S3_TEST_BIG_LEN], back[S3_TEST_BIG_LEN];
    char               dir[64], local[160], local2[160];
    s3_test_node_t    *n;

    s3_test_fill(data, sizeof(data), 42);

    pool = s3_test_make_pool(&log);
    S3_ASSERT(pool != NULL);

    s3_memzero(&fs, sizeof(fs));
    fs.corrupt = -1;
    fs.shrink = -1;
    fs.read_cap = -1;
    s3_memzero(&prog, sizeof(prog));

    S3_ASSERT(s3_ssh3_sftp_cli_init(&cli, pool, s3_test_progress, &prog) == S3_OK);

    snprintf(dir, sizeof(dir), "/tmp/s3sftpcliXXXXXX");
    S3_ASSERT(mkdtemp(dir) != NULL);
    snprintf(local, sizeof(local), "%s/big.bin", dir);
    s3_test_write_local(local, data, sizeof(data));

    S3_ASSERT(s3_ssh3_sftp_cli_put(&cli, local, "/big.bin", 0, 0) == S3_OK);
    S3_ASSERT(cli.state == S3_SSH3_SFTP_CLI_RUN);

    s3_test_cli_run(&fs, &cli);

    S3_ASSERT(cli.state == S3_SSH3_SFTP_CLI_DONE);
    S3_ASSERT(s3_ssh3_sftp_cli_finished(&cli) == 1);
    S3_ASSERT(s3_ssh3_sftp_cli_status(&cli) == S3_SSH3_SFTP_FX_OK);

    /* nothing waits in the out buffer after the verdict */

    S3_ASSERT(s3_ssh3_sftp_cli_output(&cli, back, 1) == 0);

    n = s3_test_node_find(&fs, "/big.bin");
    S3_ASSERT(n != NULL);
    S3_ASSERT(n->len == sizeof(data));
    S3_ASSERT(n->data != NULL && s3_memcmp(n->data, data, sizeof(data)) == 0);

    /* the progress rode every WRITE ack to the total */

    S3_ASSERT(prog.calls > 0);
    S3_ASSERT(prog.total == sizeof(data));
    S3_ASSERT(prog.sent == sizeof(data));

    /* the finished driver resets: the same instance downloads back */

    snprintf(local2, sizeof(local2), "%s/back.bin", dir);

    S3_ASSERT(s3_ssh3_sftp_cli_get(&cli, "/big.bin", local2, 0, 0) == S3_OK);

    s3_test_cli_run(&fs, &cli);

    S3_ASSERT(cli.state == S3_SSH3_SFTP_CLI_DONE);
    S3_ASSERT(s3_ssh3_sftp_cli_status(&cli) == S3_SSH3_SFTP_FX_OK);

    s3_test_read_local(local2, back, sizeof(back));
    S3_ASSERT(s3_memcmp(back, data, sizeof(data)) == 0);

    s3_test_fs_free(&fs);
    s3_test_rm_rf(dir);

    s3_destroy_pool(pool);

    return s3_test_failures;
}

/* the download round trip: the remote bytes land exactly */

static int
s3_test_cli_get_roundtrip(void)
{
    s3_log_t           log;
    s3_pool_t         *pool;
    s3_ssh3_sftp_cli_t cli;
    s3_test_fs_t       fs;
    u_char             data[S3_TEST_BIG_LEN], back[S3_TEST_BIG_LEN];
    char               dir[64], local[160];

    s3_test_fill(data, sizeof(data), 99);

    pool = s3_test_make_pool(&log);
    S3_ASSERT(pool != NULL);

    s3_memzero(&fs, sizeof(fs));
    fs.corrupt = -1;
    fs.shrink = -1;
    fs.read_cap = -1;

    S3_ASSERT(s3_test_fs_seed(&fs, "/get.bin", data, sizeof(data)) != NULL);

    S3_ASSERT(s3_ssh3_sftp_cli_init(&cli, pool, NULL, NULL) == S3_OK);

    snprintf(dir, sizeof(dir), "/tmp/s3sftpcliXXXXXX");
    S3_ASSERT(mkdtemp(dir) != NULL);
    snprintf(local, sizeof(local), "%s/out.bin", dir);

    S3_ASSERT(s3_ssh3_sftp_cli_get(&cli, "/get.bin", local, 0, 0) == S3_OK);
    S3_ASSERT(cli.state == S3_SSH3_SFTP_CLI_RUN);

    s3_test_cli_run(&fs, &cli);

    S3_ASSERT(cli.state == S3_SSH3_SFTP_CLI_DONE);
    S3_ASSERT(s3_ssh3_sftp_cli_status(&cli) == S3_SSH3_SFTP_FX_OK);

    s3_test_read_local(local, back, sizeof(back));
    S3_ASSERT(s3_memcmp(back, data, sizeof(data)) == 0);

    s3_test_fs_free(&fs);
    s3_test_rm_rf(dir);

    s3_destroy_pool(pool);

    return s3_test_failures;
}

/* the resume: the remote prefix of 60K continues from the offset */

static int
s3_test_cli_resume_put(void)
{
    s3_log_t           log;
    s3_pool_t         *pool;
    s3_ssh3_sftp_cli_t cli;
    s3_test_fs_t       fs;
    u_char             data[S3_TEST_BIG_LEN];
    char               dir[64], local[160];
    s3_test_node_t    *n;

    s3_test_fill(data, sizeof(data), 7);

    pool = s3_test_make_pool(&log);
    S3_ASSERT(pool != NULL);

    s3_memzero(&fs, sizeof(fs));
    fs.corrupt = -1;
    fs.shrink = -1;
    fs.read_cap = -1;

    S3_ASSERT(s3_test_fs_seed(&fs, "/cont.bin", data, 60000) != NULL);

    S3_ASSERT(s3_ssh3_sftp_cli_init(&cli, pool, NULL, NULL) == S3_OK);

    snprintf(dir, sizeof(dir), "/tmp/s3sftpcliXXXXXX");
    S3_ASSERT(mkdtemp(dir) != NULL);
    snprintf(local, sizeof(local), "%s/cont.bin", dir);
    s3_test_write_local(local, data, sizeof(data));

    S3_ASSERT(s3_ssh3_sftp_cli_put(&cli, local, "/cont.bin", 1, 0) == S3_OK);

    s3_test_cli_run(&fs, &cli);

    S3_ASSERT(cli.state == S3_SSH3_SFTP_CLI_DONE);
    S3_ASSERT(s3_ssh3_sftp_cli_status(&cli) == S3_SSH3_SFTP_FX_OK);

    /* the tail appended from the offset, the total matches */

    n = s3_test_node_find(&fs, "/cont.bin");
    S3_ASSERT(n != NULL);
    S3_ASSERT(n->len == sizeof(data));
    S3_ASSERT(n->data != NULL && s3_memcmp(n->data, data, sizeof(data)) == 0);

    s3_test_fs_free(&fs);
    s3_test_rm_rf(dir);

    s3_destroy_pool(pool);

    return s3_test_failures;
}

/*
 * the resume over the equal sizes and the equal mtimes skips the
 * write, the verify tail only: the remote keeps its own bytes even
 * when they differ from the local ones (the mtime is the content
 * witness, R7)
 */

static int
s3_test_cli_resume_put_equal(void)
{
    s3_log_t           log;
    s3_pool_t         *pool;
    s3_ssh3_sftp_cli_t cli;
    s3_test_fs_t       fs;
    u_char             data[S3_TEST_BIG_LEN], rmt[S3_TEST_BIG_LEN];
    char               dir[64], local[160];
    s3_test_node_t    *n;
    uint32_t           t0;

    s3_test_fill(data, sizeof(data), 11);
    s3_test_fill(rmt, sizeof(rmt), 12);

    pool = s3_test_make_pool(&log);
    S3_ASSERT(pool != NULL);

    s3_memzero(&fs, sizeof(fs));
    fs.corrupt = -1;
    fs.shrink = -1;
    fs.read_cap = -1;

    /* the remote of the same size and the stamped mtime: a past
     * transfer left it there */

    n = s3_test_fs_seed(&fs, "/cont.bin", rmt, sizeof(rmt));
    S3_ASSERT(n != NULL);

    t0 = (uint32_t)time(NULL) - 7200;
    n->mtime = t0;

    S3_ASSERT(s3_ssh3_sftp_cli_init(&cli, pool, NULL, NULL) == S3_OK);

    snprintf(dir, sizeof(dir), "/tmp/s3sftpcliXXXXXX");
    S3_ASSERT(mkdtemp(dir) != NULL);
    snprintf(local, sizeof(local), "%s/cont.bin", dir);
    s3_test_write_local(local, data, sizeof(data));
    s3_test_set_local_mtime(local, t0);

    S3_ASSERT(s3_ssh3_sftp_cli_put(&cli, local, "/cont.bin", 1, 0) == S3_OK);

    s3_test_cli_run(&fs, &cli);

    S3_ASSERT(cli.state == S3_SSH3_SFTP_CLI_DONE);
    S3_ASSERT(s3_ssh3_sftp_cli_status(&cli) == S3_SSH3_SFTP_FX_OK);

    /* the skip: the remote bytes survive untouched */

    n = s3_test_node_find(&fs, "/cont.bin");
    S3_ASSERT(n != NULL);
    S3_ASSERT(n->len == sizeof(rmt));
    S3_ASSERT(n->data != NULL && s3_memcmp(n->data, rmt, sizeof(rmt)) == 0);

    s3_test_fs_free(&fs);
    s3_test_rm_rf(dir);

    s3_destroy_pool(pool);

    return s3_test_failures;
}

/* the resume against the larger remote fails like in the reference */

static int
s3_test_cli_resume_put_larger(void)
{
    s3_log_t           log;
    s3_pool_t         *pool;
    s3_ssh3_sftp_cli_t cli;
    s3_test_fs_t       fs;
    u_char             data[S3_TEST_BIG_LEN], extra[8];
    char               dir[64], local[160];

    s3_test_fill(data, sizeof(data), 13);
    s3_test_fill(extra, sizeof(extra), 14);

    pool = s3_test_make_pool(&log);
    S3_ASSERT(pool != NULL);

    s3_memzero(&fs, sizeof(fs));
    fs.corrupt = -1;
    fs.shrink = -1;
    fs.read_cap = -1;

    S3_ASSERT(s3_test_fs_seed(&fs, "/cont.bin", data, sizeof(data)) != NULL);
    S3_ASSERT(s3_test_node_write(s3_test_node_find(&fs, "/cont.bin"), sizeof(data), extra,
                                 sizeof(extra)) == 0);

    S3_ASSERT(s3_ssh3_sftp_cli_init(&cli, pool, NULL, NULL) == S3_OK);

    snprintf(dir, sizeof(dir), "/tmp/s3sftpcliXXXXXX");
    S3_ASSERT(mkdtemp(dir) != NULL);
    snprintf(local, sizeof(local), "%s/cont.bin", dir);
    s3_test_write_local(local, data, sizeof(data));

    S3_ASSERT(s3_ssh3_sftp_cli_put(&cli, local, "/cont.bin", 1, 0) == S3_OK);

    s3_test_cli_run(&fs, &cli);

    S3_ASSERT(cli.state == S3_SSH3_SFTP_CLI_FAIL);
    S3_ASSERT(s3_ssh3_sftp_cli_status(&cli) == S3_SSH3_SFTP_FX_FAILURE);

    s3_test_fs_free(&fs);
    s3_test_rm_rf(dir);

    s3_destroy_pool(pool);

    return s3_test_failures;
}

/*
 * the R7 core, the upload side: a source rewritten in place (the same
 * size, the new mtime) re-transfers under --continue instead of the
 * stale-content skip of the size-only decision
 */

static int
s3_test_cli_resume_put_mtime_stale(void)
{
    s3_log_t           log;
    s3_pool_t         *pool;
    s3_ssh3_sftp_cli_t cli;
    s3_test_fs_t       fs;
    u_char             v1[S3_TEST_BIG_LEN], v2[S3_TEST_BIG_LEN];
    char               dir[64], local[160];
    s3_test_node_t    *n;
    uint32_t           t0, t1;

    s3_test_fill(v1, sizeof(v1), 41);
    s3_test_fill(v2, sizeof(v2), 42);

    t0 = (uint32_t)time(NULL) - 7200;
    t1 = t0 + 3600;

    pool = s3_test_make_pool(&log);
    S3_ASSERT(pool != NULL);

    s3_memzero(&fs, sizeof(fs));
    fs.corrupt = -1;
    fs.shrink = -1;
    fs.read_cap = -1;

    /* the past transfer: the remote carries v1 and the stamped mtime */

    n = s3_test_fs_seed(&fs, "/cont.bin", v1, sizeof(v1));
    S3_ASSERT(n != NULL);
    n->mtime = t0;

    S3_ASSERT(s3_ssh3_sftp_cli_init(&cli, pool, NULL, NULL) == S3_OK);

    snprintf(dir, sizeof(dir), "/tmp/s3sftpcliXXXXXX");
    S3_ASSERT(mkdtemp(dir) != NULL);
    snprintf(local, sizeof(local), "%s/cont.bin", dir);

    s3_test_write_local(local, v1, sizeof(v1));
    s3_test_set_local_mtime(local, t0);

    S3_ASSERT(s3_ssh3_sftp_cli_put(&cli, local, "/cont.bin", 1, 0) == S3_OK);
    s3_test_cli_run(&fs, &cli);

    S3_ASSERT(cli.state == S3_SSH3_SFTP_CLI_DONE);

    /* the equal size and mtime: the remote bytes survive */

    n = s3_test_node_find(&fs, "/cont.bin");
    S3_ASSERT(n != NULL && n->data != NULL);
    S3_ASSERT(s3_memcmp(n->data, v1, sizeof(v1)) == 0);

    /* the rewrite in place: the same size, the new mtime */

    s3_test_write_local(local, v2, sizeof(v2));
    s3_test_set_local_mtime(local, t1);

    S3_ASSERT(s3_ssh3_sftp_cli_put(&cli, local, "/cont.bin", 1, 0) == S3_OK);
    s3_test_cli_run(&fs, &cli);

    S3_ASSERT(cli.state == S3_SSH3_SFTP_CLI_DONE);
    S3_ASSERT(s3_ssh3_sftp_cli_status(&cli) == S3_SSH3_SFTP_FX_OK);

    /* the stale content cannot hide behind the equal length */

    n = s3_test_node_find(&fs, "/cont.bin");
    S3_ASSERT(n != NULL && n->data != NULL);
    S3_ASSERT(n->len == sizeof(v2));
    S3_ASSERT(s3_memcmp(n->data, v2, sizeof(v2)) == 0);
    S3_ASSERT(n->mtime == t1);

    s3_test_fs_free(&fs);
    s3_test_rm_rf(dir);

    s3_destroy_pool(pool);

    return s3_test_failures;
}

/* the fresh upload stamps the remote with the source mtime (R7) */

static int
s3_test_cli_put_stamps_remote_mtime(void)
{
    s3_log_t           log;
    s3_pool_t         *pool;
    s3_ssh3_sftp_cli_t cli;
    s3_test_fs_t       fs;
    u_char             data[4096];
    char               dir[64], local[160];
    s3_test_node_t    *n;
    uint32_t           t1;

    s3_test_fill(data, sizeof(data), 43);

    t1 = (uint32_t)time(NULL) - 3600;

    pool = s3_test_make_pool(&log);
    S3_ASSERT(pool != NULL);

    s3_memzero(&fs, sizeof(fs));
    fs.corrupt = -1;
    fs.shrink = -1;
    fs.read_cap = -1;

    S3_ASSERT(s3_ssh3_sftp_cli_init(&cli, pool, NULL, NULL) == S3_OK);

    snprintf(dir, sizeof(dir), "/tmp/s3sftpcliXXXXXX");
    S3_ASSERT(mkdtemp(dir) != NULL);
    snprintf(local, sizeof(local), "%s/f.bin", dir);
    s3_test_write_local(local, data, sizeof(data));
    s3_test_set_local_mtime(local, t1);

    S3_ASSERT(s3_ssh3_sftp_cli_put(&cli, local, "/f.bin", 0, 0) == S3_OK);
    s3_test_cli_run(&fs, &cli);

    S3_ASSERT(cli.state == S3_SSH3_SFTP_CLI_DONE);
    S3_ASSERT(s3_ssh3_sftp_cli_status(&cli) == S3_SSH3_SFTP_FX_OK);

    n = s3_test_node_find(&fs, "/f.bin");
    S3_ASSERT(n != NULL);
    S3_ASSERT(n->mtime == t1);

    s3_test_fs_free(&fs);
    s3_test_rm_rf(dir);

    s3_destroy_pool(pool);

    return s3_test_failures;
}

/*
 * the R7 core, the download side: the local copy inherits the remote
 * mtime, so a remote rewrite in place (the same size, the new mtime)
 * re-transfers under --continue instead of the size-only skip
 */

static int
s3_test_cli_resume_get_mtime_stale(void)
{
    s3_log_t           log;
    s3_pool_t         *pool;
    s3_ssh3_sftp_cli_t cli;
    s3_test_fs_t       fs;
    u_char             v1[4096], v2[4096], got[4096];
    char               dir[64], local[160];
    s3_test_node_t    *n;
    struct stat        st;
    uint32_t           t0, t1;

    s3_test_fill(v1, sizeof(v1), 44);
    s3_test_fill(v2, sizeof(v2), 45);

    t0 = (uint32_t)time(NULL) - 7200;
    t1 = t0 + 3600;

    pool = s3_test_make_pool(&log);
    S3_ASSERT(pool != NULL);

    s3_memzero(&fs, sizeof(fs));
    fs.corrupt = -1;
    fs.shrink = -1;
    fs.read_cap = -1;

    n = s3_test_fs_seed(&fs, "/g.bin", v1, sizeof(v1));
    S3_ASSERT(n != NULL);
    n->mtime = t0;

    S3_ASSERT(s3_ssh3_sftp_cli_init(&cli, pool, NULL, NULL) == S3_OK);

    snprintf(dir, sizeof(dir), "/tmp/s3sftpcliXXXXXX");
    S3_ASSERT(mkdtemp(dir) != NULL);
    snprintf(local, sizeof(local), "%s/g.bin", dir);

    S3_ASSERT(s3_ssh3_sftp_cli_get(&cli, "/g.bin", local, 0, 0) == S3_OK);
    s3_test_cli_run(&fs, &cli);

    S3_ASSERT(cli.state == S3_SSH3_SFTP_CLI_DONE);

    /* the local copy inherited the remote mtime */

    S3_ASSERT(stat(local, &st) == 0);
    S3_ASSERT((uint32_t)st.st_mtime == t0);

    /* the remote rewrite in place: the same size, the new mtime */

    n = s3_test_node_find(&fs, "/g.bin");
    S3_ASSERT(n != NULL);
    S3_ASSERT(s3_test_node_write(n, 0, v2, sizeof(v2)) == 0);
    n->mtime = t1;

    S3_ASSERT(s3_ssh3_sftp_cli_get(&cli, "/g.bin", local, 1, 0) == S3_OK);
    s3_test_cli_run(&fs, &cli);

    S3_ASSERT(cli.state == S3_SSH3_SFTP_CLI_DONE);
    S3_ASSERT(s3_ssh3_sftp_cli_status(&cli) == S3_SSH3_SFTP_FX_OK);

    s3_test_read_local(local, got, sizeof(got));
    S3_ASSERT(s3_memcmp(got, v2, sizeof(v2)) == 0);

    S3_ASSERT(stat(local, &st) == 0);
    S3_ASSERT((uint32_t)st.st_mtime == t1);

    s3_test_fs_free(&fs);
    s3_test_rm_rf(dir);

    s3_destroy_pool(pool);

    return s3_test_failures;
}

/*
 * the R7 rule over the upload tree: the per-file resume decision sees
 * the stamped mtimes, the rewritten member re-transfers
 */

static int
s3_test_cli_put_r_mtime_stale(void)
{
    s3_log_t           log;
    s3_pool_t         *pool;
    s3_ssh3_sftp_cli_t cli;
    s3_test_fs_t       fs;
    u_char             v1[1000], v2[1000];
    char               dir[64], root[160], path[512];
    s3_test_node_t    *n;
    uint32_t           t0, t1;

    s3_test_fill(v1, sizeof(v1), 46);
    s3_test_fill(v2, sizeof(v2), 47);

    t0 = (uint32_t)time(NULL) - 7200;
    t1 = t0 + 3600;

    pool = s3_test_make_pool(&log);
    S3_ASSERT(pool != NULL);

    s3_memzero(&fs, sizeof(fs));
    fs.corrupt = -1;
    fs.shrink = -1;
    fs.read_cap = -1;

    S3_ASSERT(s3_ssh3_sftp_cli_init(&cli, pool, NULL, NULL) == S3_OK);

    snprintf(dir, sizeof(dir), "/tmp/s3sftpcliXXXXXX");
    S3_ASSERT(mkdtemp(dir) != NULL);
    snprintf(root, sizeof(root), "%s/root", dir);
    S3_ASSERT(mkdir(root, 0755) == 0);
    snprintf(path, sizeof(path), "%s/a", root);
    S3_ASSERT(mkdir(path, 0755) == 0);

    snprintf(path, sizeof(path), "%s/a/1.txt", root);
    s3_test_write_local(path, v1, sizeof(v1));
    s3_test_set_local_mtime(path, t0);

    S3_ASSERT(s3_ssh3_sftp_cli_put_r(&cli, root, "/tree", 0, 0) == S3_OK);
    s3_test_cli_run(&fs, &cli);

    S3_ASSERT(cli.state == S3_SSH3_SFTP_CLI_DONE);
    S3_ASSERT(s3_ssh3_sftp_cli_status(&cli) == S3_SSH3_SFTP_FX_OK);

    /* the stamp rode the SETSTAT of the walk */

    n = s3_test_node_find(&fs, "/tree/a/1.txt");
    S3_ASSERT(n != NULL);
    S3_ASSERT(n->mtime == t0);

    /* the rewrite in place: the same size, the new mtime */

    s3_test_write_local(path, v2, sizeof(v2));
    s3_test_set_local_mtime(path, t1);

    S3_ASSERT(s3_ssh3_sftp_cli_put_r(&cli, root, "/tree", 1, 0) == S3_OK);
    s3_test_cli_run(&fs, &cli);

    S3_ASSERT(cli.state == S3_SSH3_SFTP_CLI_DONE);
    S3_ASSERT(s3_ssh3_sftp_cli_status(&cli) == S3_SSH3_SFTP_FX_OK);

    n = s3_test_node_find(&fs, "/tree/a/1.txt");
    S3_ASSERT(n != NULL && n->data != NULL);
    S3_ASSERT(s3_memcmp(n->data, v2, sizeof(v2)) == 0);
    S3_ASSERT(n->mtime == t1);

    s3_test_fs_free(&fs);
    s3_test_rm_rf(dir);

    s3_destroy_pool(pool);

    return s3_test_failures;
}

/*
 * the R7 rule over the download tree: the NAME batch carries the
 * mtimes, the local copies inherit them, the rewritten remote member
 * re-transfers
 */

static int
s3_test_cli_get_r_mtime_stale(void)
{
    s3_log_t           log;
    s3_pool_t         *pool;
    s3_ssh3_sftp_cli_t cli;
    s3_test_fs_t       fs;
    u_char             v1[1000], v2[1000], got[1000];
    char               dir[64], root[160], path[512];
    s3_test_node_t    *n;
    struct stat        st;
    uint32_t           t0, t1;

    s3_test_fill(v1, sizeof(v1), 48);
    s3_test_fill(v2, sizeof(v2), 49);

    t0 = (uint32_t)time(NULL) - 7200;
    t1 = t0 + 3600;

    pool = s3_test_make_pool(&log);
    S3_ASSERT(pool != NULL);

    s3_memzero(&fs, sizeof(fs));
    fs.corrupt = -1;
    fs.shrink = -1;
    fs.read_cap = -1;

    S3_ASSERT(s3_test_node_add(&fs, "/tree", 1) != NULL);
    S3_ASSERT(s3_test_node_add(&fs, "/tree/a", 1) != NULL);
    n = s3_test_fs_seed(&fs, "/tree/a/1.txt", v1, sizeof(v1));
    S3_ASSERT(n != NULL);
    n->mtime = t0;

    S3_ASSERT(s3_ssh3_sftp_cli_init(&cli, pool, NULL, NULL) == S3_OK);

    snprintf(dir, sizeof(dir), "/tmp/s3sftpcliXXXXXX");
    S3_ASSERT(mkdtemp(dir) != NULL);
    snprintf(root, sizeof(root), "%s/dl", dir);

    S3_ASSERT(s3_ssh3_sftp_cli_get_r(&cli, "/tree", root, 0, 0) == S3_OK);
    s3_test_cli_run(&fs, &cli);

    S3_ASSERT(cli.state == S3_SSH3_SFTP_CLI_DONE);
    S3_ASSERT(s3_ssh3_sftp_cli_status(&cli) == S3_SSH3_SFTP_FX_OK);

    /* the local copy inherited the remote mtime of the NAME batch */

    snprintf(path, sizeof(path), "%s/a/1.txt", root);
    S3_ASSERT(stat(path, &st) == 0);
    S3_ASSERT((uint32_t)st.st_mtime == t0);

    /* the remote rewrite in place: the same size, the new mtime */

    n = s3_test_node_find(&fs, "/tree/a/1.txt");
    S3_ASSERT(n != NULL);
    S3_ASSERT(s3_test_node_write(n, 0, v2, sizeof(v2)) == 0);
    n->mtime = t1;

    S3_ASSERT(s3_ssh3_sftp_cli_get_r(&cli, "/tree", root, 1, 0) == S3_OK);
    s3_test_cli_run(&fs, &cli);

    S3_ASSERT(cli.state == S3_SSH3_SFTP_CLI_DONE);
    S3_ASSERT(s3_ssh3_sftp_cli_status(&cli) == S3_SSH3_SFTP_FX_OK);

    s3_test_read_local(path, got, sizeof(got));
    S3_ASSERT(s3_memcmp(got, v2, sizeof(v2)) == 0);

    S3_ASSERT(stat(path, &st) == 0);
    S3_ASSERT((uint32_t)st.st_mtime == t1);

    s3_test_fs_free(&fs);
    s3_test_rm_rf(dir);

    s3_destroy_pool(pool);

    return s3_test_failures;
}

/*
 * the checksum verification: the corrupted WRITE byte must fail the
 * verify=1 run, ride unnoticed with verify=0 and pass the clean run
 */

static int
s3_test_cli_verify(void)
{
    s3_log_t           log;
    s3_pool_t         *pool;
    s3_ssh3_sftp_cli_t cli;
    s3_test_fs_t       fs;
    u_char             data[S3_TEST_BIG_LEN];
    char               dir[64], local[160];

    s3_test_fill(data, sizeof(data), 21);

    pool = s3_test_make_pool(&log);
    S3_ASSERT(pool != NULL);

    snprintf(dir, sizeof(dir), "/tmp/s3sftpcliXXXXXX");
    S3_ASSERT(mkdtemp(dir) != NULL);
    snprintf(local, sizeof(local), "%s/v.bin", dir);
    s3_test_write_local(local, data, sizeof(data));

    /* the corrupting server, the verify on: the mismatch must fail */

    s3_memzero(&fs, sizeof(fs));
    fs.corrupt = -1;
    fs.shrink = -1;
    fs.read_cap = -1;
    fs.corrupt = S3_TEST_CORRUPT_AT;

    S3_ASSERT(s3_ssh3_sftp_cli_init(&cli, pool, NULL, NULL) == S3_OK);
    S3_ASSERT(s3_ssh3_sftp_cli_put(&cli, local, "/v1.bin", 0, 1) == S3_OK);

    s3_test_cli_run(&fs, &cli);

    S3_ASSERT(cli.state == S3_SSH3_SFTP_CLI_FAIL);
    S3_ASSERT(s3_ssh3_sftp_cli_status(&cli) == S3_SSH3_SFTP_FX_FAILURE);

    /* the same corruption with the verify off lands unnoticed */

    s3_test_fs_free(&fs);

    s3_memzero(&fs, sizeof(fs));
    fs.corrupt = -1;
    fs.shrink = -1;
    fs.read_cap = -1;
    fs.corrupt = S3_TEST_CORRUPT_AT;

    S3_ASSERT(s3_ssh3_sftp_cli_init(&cli, pool, NULL, NULL) == S3_OK);
    S3_ASSERT(s3_ssh3_sftp_cli_put(&cli, local, "/v2.bin", 0, 0) == S3_OK);

    s3_test_cli_run(&fs, &cli);

    S3_ASSERT(cli.state == S3_SSH3_SFTP_CLI_DONE);
    S3_ASSERT(s3_ssh3_sftp_cli_status(&cli) == S3_SSH3_SFTP_FX_OK);

    /* the clean server with the verify on: the SHA-256 tails match */

    s3_test_fs_free(&fs);

    s3_memzero(&fs, sizeof(fs));
    fs.corrupt = -1;
    fs.shrink = -1;
    fs.read_cap = -1;

    S3_ASSERT(s3_ssh3_sftp_cli_init(&cli, pool, NULL, NULL) == S3_OK);
    S3_ASSERT(s3_ssh3_sftp_cli_put(&cli, local, "/v3.bin", 0, 1) == S3_OK);

    s3_test_cli_run(&fs, &cli);

    S3_ASSERT(cli.state == S3_SSH3_SFTP_CLI_DONE);
    S3_ASSERT(s3_ssh3_sftp_cli_status(&cli) == S3_SSH3_SFTP_FX_OK);

    s3_test_fs_free(&fs);
    s3_test_rm_rf(dir);

    s3_destroy_pool(pool);

    return s3_test_failures;
}

/* the missing remote file: the FAIL carries the NO_SUCH_FILE code */

static int
s3_test_cli_get_missing(void)
{
    s3_log_t           log;
    s3_pool_t         *pool;
    s3_ssh3_sftp_cli_t cli;
    s3_test_fs_t       fs;
    char               dir[64], local[160];

    pool = s3_test_make_pool(&log);
    S3_ASSERT(pool != NULL);

    s3_memzero(&fs, sizeof(fs));
    fs.corrupt = -1;
    fs.shrink = -1;
    fs.read_cap = -1;

    S3_ASSERT(s3_ssh3_sftp_cli_init(&cli, pool, NULL, NULL) == S3_OK);

    snprintf(dir, sizeof(dir), "/tmp/s3sftpcliXXXXXX");
    S3_ASSERT(mkdtemp(dir) != NULL);
    snprintf(local, sizeof(local), "%s/never.bin", dir);

    S3_ASSERT(s3_ssh3_sftp_cli_get(&cli, "/missing.bin", local, 0, 0) == S3_OK);

    s3_test_cli_run(&fs, &cli);

    S3_ASSERT(cli.state == S3_SSH3_SFTP_CLI_FAIL);
    S3_ASSERT(s3_ssh3_sftp_cli_status(&cli) == S3_SSH3_SFTP_FX_NO_SUCH_FILE);

    s3_test_fs_free(&fs);
    s3_test_rm_rf(dir);

    s3_destroy_pool(pool);

    return s3_test_failures;
}

/*
 * the missing roots of the walks: the -r download over the absent
 * remote tree fails clean (the root stat dies on the empty frame
 * stack, the terminal FAIL of the file_fail fix), the -r upload over
 * the absent local tree refuses before the wire
 */

static int
s3_test_cli_walk_missing(void)
{
    s3_log_t           log;
    s3_pool_t         *pool;
    s3_ssh3_sftp_cli_t cli;
    s3_test_fs_t       fs;
    char               dir[64], local[160];

    pool = s3_test_make_pool(&log);
    S3_ASSERT(pool != NULL);

    s3_memzero(&fs, sizeof(fs));
    fs.corrupt = -1;
    fs.shrink = -1;
    fs.read_cap = -1;

    S3_ASSERT(s3_ssh3_sftp_cli_init(&cli, pool, NULL, NULL) == S3_OK);

    snprintf(dir, sizeof(dir), "/tmp/s3sftpcliXXXXXX");
    S3_ASSERT(mkdtemp(dir) != NULL);
    snprintf(local, sizeof(local), "%s/dl", dir);

    /* the absent remote root: the root stat fails, the walk cannot
     * resume the empty frame stack, the op dies with the code */

    S3_ASSERT(s3_ssh3_sftp_cli_get_r(&cli, "/absent-tree", local, 0, 0) == S3_OK);

    s3_test_cli_run(&fs, &cli);

    S3_ASSERT(cli.state == S3_SSH3_SFTP_CLI_FAIL);
    S3_ASSERT(s3_ssh3_sftp_cli_status(&cli) == S3_SSH3_SFTP_FX_NO_SUCH_FILE);

    /* the absent local root: the immediate refusal, before the wire */

    S3_ASSERT(s3_ssh3_sftp_cli_init(&cli, pool, NULL, NULL) == S3_OK);
    S3_ASSERT(cli.state == S3_SSH3_SFTP_CLI_IDLE);

    S3_ASSERT(s3_ssh3_sftp_cli_put_r(&cli, local, "/tree", 0, 0) == S3_ERROR);
    S3_ASSERT(cli.state == S3_SSH3_SFTP_CLI_FAIL);
    S3_ASSERT(s3_ssh3_sftp_cli_status(&cli) == S3_SSH3_SFTP_FX_FAILURE);

    /* the plain file of the -r upload: the walk cannot start either */

    S3_ASSERT(s3_ssh3_sftp_cli_init(&cli, pool, NULL, NULL) == S3_OK);

    snprintf(local, sizeof(local), "%s/plain.bin", dir);
    s3_test_write_local(local, (const u_char *)"x", 1);

    S3_ASSERT(s3_ssh3_sftp_cli_put_r(&cli, local, "/tree", 0, 0) == S3_ERROR);
    S3_ASSERT(cli.state == S3_SSH3_SFTP_CLI_FAIL);
    S3_ASSERT(s3_ssh3_sftp_cli_status(&cli) == S3_SSH3_SFTP_FX_FAILURE);

    s3_test_fs_free(&fs);
    s3_test_rm_rf(dir);

    s3_destroy_pool(pool);

    return s3_test_failures;
}

/* the recursive upload: the local tree lands whole in the memory fs */

static void
s3_test_make_tree(const char *root)
{
    char   path[512];
    u_char a[1000], b[2000], c[3000];

    s3_test_fill(a, sizeof(a), 31);
    s3_test_fill(b, sizeof(b), 32);
    s3_test_fill(c, sizeof(c), 33);

    snprintf(path, sizeof(path), "%s/a", root);
    S3_ASSERT(mkdir(path, 0755) == 0 || errno == EEXIST);

    snprintf(path, sizeof(path), "%s/a/b", root);
    S3_ASSERT(mkdir(path, 0755) == 0 || errno == EEXIST);
    (void)errno;

    snprintf(path, sizeof(path), "%s/3.txt", root);
    s3_test_write_local(path, a, sizeof(a));

    snprintf(path, sizeof(path), "%s/a/1.txt", root);
    s3_test_write_local(path, b, sizeof(b));

    snprintf(path, sizeof(path), "%s/a/b/2.txt", root);
    s3_test_write_local(path, c, sizeof(c));
}

static int
s3_test_cli_put_r(void)
{
    s3_log_t           log;
    s3_pool_t         *pool;
    s3_ssh3_sftp_cli_t cli;
    s3_test_fs_t       fs;
    u_char             a[1000], b[2000], c[3000];
    char               dir[64], root[160];
    s3_test_node_t    *n;

    s3_test_fill(a, sizeof(a), 31);
    s3_test_fill(b, sizeof(b), 32);
    s3_test_fill(c, sizeof(c), 33);

    pool = s3_test_make_pool(&log);
    S3_ASSERT(pool != NULL);

    s3_memzero(&fs, sizeof(fs));
    fs.corrupt = -1;
    fs.shrink = -1;
    fs.read_cap = -1;

    S3_ASSERT(s3_ssh3_sftp_cli_init(&cli, pool, NULL, NULL) == S3_OK);

    snprintf(dir, sizeof(dir), "/tmp/s3sftpcliXXXXXX");
    S3_ASSERT(mkdtemp(dir) != NULL);
    snprintf(root, sizeof(root), "%s/root", dir);
    S3_ASSERT(mkdir(root, 0755) == 0);

    s3_test_make_tree(root);

    S3_ASSERT(s3_ssh3_sftp_cli_put_r(&cli, root, "/tree", 0, 0) == S3_OK);
    S3_ASSERT(cli.state == S3_SSH3_SFTP_CLI_RUN);

    s3_test_cli_run(&fs, &cli);

    S3_ASSERT(cli.state == S3_SSH3_SFTP_CLI_DONE);
    S3_ASSERT(s3_ssh3_sftp_cli_status(&cli) == S3_SSH3_SFTP_FX_OK);

    /* the whole tree, the directories included */

    n = s3_test_node_find(&fs, "/tree");
    S3_ASSERT(n != NULL && n->is_dir);

    n = s3_test_node_find(&fs, "/tree/a");
    S3_ASSERT(n != NULL && n->is_dir);

    n = s3_test_node_find(&fs, "/tree/a/b");
    S3_ASSERT(n != NULL && n->is_dir);

    n = s3_test_node_find(&fs, "/tree/3.txt");
    S3_ASSERT(n != NULL && !n->is_dir);
    S3_ASSERT(n == NULL || n->len == sizeof(a));
    S3_ASSERT(n == NULL || (n->data != NULL && s3_memcmp(n->data, a, sizeof(a)) == 0));

    n = s3_test_node_find(&fs, "/tree/a/1.txt");
    S3_ASSERT(n != NULL && !n->is_dir);
    S3_ASSERT(n == NULL || n->len == sizeof(b));
    S3_ASSERT(n == NULL || (n->data != NULL && s3_memcmp(n->data, b, sizeof(b)) == 0));

    n = s3_test_node_find(&fs, "/tree/a/b/2.txt");
    S3_ASSERT(n != NULL && !n->is_dir);
    S3_ASSERT(n == NULL || n->len == sizeof(c));
    S3_ASSERT(n == NULL || (n->data != NULL && s3_memcmp(n->data, c, sizeof(c)) == 0));

    s3_test_fs_free(&fs);
    s3_test_rm_rf(dir);

    s3_destroy_pool(pool);

    return s3_test_failures;
}

/* the recursive download: the remote tree lands whole on the disk */

static void
s3_test_seed_tree(s3_test_fs_t *fs)
{
    u_char a[1000], b[2000], c[3000];

    s3_test_fill(a, sizeof(a), 31);
    s3_test_fill(b, sizeof(b), 32);
    s3_test_fill(c, sizeof(c), 33);

    S3_ASSERT(s3_test_node_add(fs, "/tree", 1) != NULL);
    S3_ASSERT(s3_test_node_add(fs, "/tree/a", 1) != NULL);
    S3_ASSERT(s3_test_node_add(fs, "/tree/a/b", 1) != NULL);
    S3_ASSERT(s3_test_fs_seed(fs, "/tree/3.txt", a, sizeof(a)) != NULL);
    S3_ASSERT(s3_test_fs_seed(fs, "/tree/a/1.txt", b, sizeof(b)) != NULL);
    S3_ASSERT(s3_test_fs_seed(fs, "/tree/a/b/2.txt", c, sizeof(c)) != NULL);
}

static void
s3_test_check_tree(const char *root)
{
    u_char      a[1000], b[2000], c[3000];
    char        path[512];
    struct stat st;

    s3_test_fill(a, sizeof(a), 31);
    s3_test_fill(b, sizeof(b), 32);
    s3_test_fill(c, sizeof(c), 33);

    snprintf(path, sizeof(path), "%s/a/b", root);
    S3_ASSERT(stat(path, &st) == 0 && S_ISDIR(st.st_mode));

    snprintf(path, sizeof(path), "%s/3.txt", root);
    S3_ASSERT(stat(path, &st) == 0 && S_ISREG(st.st_mode) && st.st_size == sizeof(a));
    {
        u_char got[sizeof(a)];
        s3_test_read_local(path, got, sizeof(got));
        S3_ASSERT(s3_memcmp(got, a, sizeof(a)) == 0);
    }

    snprintf(path, sizeof(path), "%s/a/1.txt", root);
    S3_ASSERT(stat(path, &st) == 0 && S_ISREG(st.st_mode) && st.st_size == sizeof(b));
    {
        u_char got[sizeof(b)];
        s3_test_read_local(path, got, sizeof(got));
        S3_ASSERT(s3_memcmp(got, b, sizeof(b)) == 0);
    }

    snprintf(path, sizeof(path), "%s/a/b/2.txt", root);
    S3_ASSERT(stat(path, &st) == 0 && S_ISREG(st.st_mode) && st.st_size == sizeof(c));
    {
        u_char got[sizeof(c)];
        s3_test_read_local(path, got, sizeof(got));
        S3_ASSERT(s3_memcmp(got, c, sizeof(c)) == 0);
    }
}

static int
s3_test_cli_get_r(void)
{
    s3_log_t           log;
    s3_pool_t         *pool;
    s3_ssh3_sftp_cli_t cli;
    s3_test_fs_t       fs;
    char               dir[64], root[160];

    pool = s3_test_make_pool(&log);
    S3_ASSERT(pool != NULL);

    s3_memzero(&fs, sizeof(fs));
    fs.corrupt = -1;
    fs.shrink = -1;
    fs.read_cap = -1;
    s3_test_seed_tree(&fs);

    S3_ASSERT(s3_ssh3_sftp_cli_init(&cli, pool, NULL, NULL) == S3_OK);

    snprintf(dir, sizeof(dir), "/tmp/s3sftpcliXXXXXX");
    S3_ASSERT(mkdtemp(dir) != NULL);
    snprintf(root, sizeof(root), "%s/dl", dir);

    /* the local root does not exist: the walk creates the levels */

    S3_ASSERT(s3_ssh3_sftp_cli_get_r(&cli, "/tree", root, 0, 0) == S3_OK);
    S3_ASSERT(cli.state == S3_SSH3_SFTP_CLI_RUN);

    s3_test_cli_run(&fs, &cli);

    S3_ASSERT(cli.state == S3_SSH3_SFTP_CLI_DONE);
    S3_ASSERT(s3_ssh3_sftp_cli_status(&cli) == S3_SSH3_SFTP_FX_OK);

    s3_test_check_tree(root);

    s3_test_fs_free(&fs);
    s3_test_rm_rf(dir);

    s3_destroy_pool(pool);

    return s3_test_failures;
}

/*
 * the hostile listing of the download walk (SF-7): the entry name
 * with the escape spelling fails the transfer, nothing lands outside
 * the destination tree
 */

static int
s3_test_cli_get_r_hostile(void)
{
    s3_log_t           log;
    s3_pool_t         *pool;
    s3_ssh3_sftp_cli_t cli;
    s3_test_fs_t       fs;
    s3_test_node_t    *nv;
    u_char             data[100];
    char               dir[64], root[256], esc[256];
    struct stat        st;

    pool = s3_test_make_pool(&log);
    S3_ASSERT(pool != NULL);

    s3_memzero(&fs, sizeof(fs));
    fs.corrupt = -1;
    fs.shrink = -1;
    fs.read_cap = -1;

    s3_test_fill(data, sizeof(data), 41);

    S3_ASSERT(s3_test_node_add(&fs, "/hdir", 1) != NULL);
    S3_ASSERT(s3_test_fs_seed(&fs, "/hdir/ok.txt", data, sizeof(data)) != NULL);

    nv = s3_test_node_add(&fs, "/hdir/escaped.txt", 0);
    S3_ASSERT(nv != NULL);
    nv->hostile = 1;
    S3_ASSERT(s3_test_node_write(nv, 0, data, sizeof(data)) == 0);

    S3_ASSERT(s3_ssh3_sftp_cli_init(&cli, pool, NULL, NULL) == S3_OK);

    snprintf(dir, sizeof(dir), "/tmp/s3sftpcliXXXXXX");
    S3_ASSERT(mkdtemp(dir) != NULL);

    /* the destination sits levels deep: the escape spelling of the
     * hostile entry resolves inside the mkdtemp root itself */

    snprintf(root, sizeof(root), "%s/a/b/dl", dir);
    snprintf(esc, sizeof(esc), "%s/a/escaped.txt", dir);

    S3_ASSERT(s3_ssh3_sftp_cli_get_r(&cli, "/hdir", root, 0, 0) == S3_OK);
    S3_ASSERT(cli.state == S3_SSH3_SFTP_CLI_RUN);

    s3_test_cli_run(&fs, &cli);

    /* the hostile entry fails the transfer */

    S3_ASSERT(s3_ssh3_sftp_cli_finished(&cli) == 1);
    S3_ASSERT(s3_ssh3_sftp_cli_status(&cli) != S3_SSH3_SFTP_FX_OK);

    /* and nothing was written outside the destination */

    S3_ASSERT(stat(esc, &st) != 0 && errno == ENOENT);

    s3_test_fs_free(&fs);
    s3_test_rm_rf(dir);

    s3_destroy_pool(pool);

    return s3_test_failures;
}

/*
 * the hostile count of the NAME batch (SF-6): the count field claims
 * the entries the body does not carry, the parse refuses before any
 * allocation of the claimed size
 */

static int
s3_test_cli_bad_name_count(void)
{
    s3_log_t           log;
    s3_pool_t         *pool;
    s3_ssh3_sftp_cli_t cli;
    s3_test_fs_t       fs;
    s3_ssh3_sftp_pkt_t pkt;
    u_char             data[64], req[16384], rep[4096];
    char               dir[64], root[160];
    const u_char      *p, *end;
    ssize_t            n;
    uintptr_t          rlen;
    int                served = 0;

    pool = s3_test_make_pool(&log);
    S3_ASSERT(pool != NULL);

    s3_memzero(&fs, sizeof(fs));
    fs.corrupt = -1;
    fs.shrink = -1;
    fs.read_cap = -1;

    s3_test_fill(data, sizeof(data), 43);

    S3_ASSERT(s3_test_node_add(&fs, "/bdir", 1) != NULL);
    S3_ASSERT(s3_test_fs_seed(&fs, "/bdir/x.bin", data, sizeof(data)) != NULL);

    S3_ASSERT(s3_ssh3_sftp_cli_init(&cli, pool, NULL, NULL) == S3_OK);

    snprintf(dir, sizeof(dir), "/tmp/s3sftpcliXXXXXX");
    S3_ASSERT(mkdtemp(dir) != NULL);
    snprintf(root, sizeof(root), "%s/dl", dir);

    S3_ASSERT(s3_ssh3_sftp_cli_get_r(&cli, "/bdir", root, 0, 0) == S3_OK);

    /* the walk is serial: the well-formed legs answer through the
     * fake server, the READDIR reply rides the hostile count frame */

    while ((n = s3_ssh3_sftp_cli_output(&cli, req, sizeof(req))) > 0) {

        p = req;
        end = req + (size_t)n;

        while (p < end) {

            S3_ASSERT(s3_ssh3_sftp_codec_frame(&p, end, &pkt) == S3_OK);

            if (pkt.type == S3_SSH3_SFTP_READDIR) {

                u_char  *w = rep;
                uint32_t count = 0xFFFFFFF0u;

                /* one well-formed frame: the type, the id, the count
                 * of the entries the body does not carry */

                *w++ = 0;
                *w++ = 0;
                *w++ = 0;
                *w++ = 9;
                *w++ = S3_SSH3_SFTP_NAME;
                *w++ = (u_char)(pkt.request_id >> 24);
                *w++ = (u_char)(pkt.request_id >> 16);
                *w++ = (u_char)(pkt.request_id >> 8);
                *w++ = (u_char)pkt.request_id;
                *w++ = (u_char)(count >> 24);
                *w++ = (u_char)(count >> 16);
                *w++ = (u_char)(count >> 8);
                *w++ = (u_char)count;

                rlen = (uintptr_t)w - (uintptr_t)rep;

                /* the parse refuses the claim without the allocation */

                S3_ASSERT(s3_ssh3_sftp_cli_input(&cli, rep, (size_t)rlen) == S3_ERROR);

                served = 1;

                break;
            }

            rlen = (uintptr_t)s3_test_srv_reply(&fs, &pkt, rep) - (uintptr_t)rep;
            S3_ASSERT(rlen > 0);
            S3_ASSERT(s3_ssh3_sftp_cli_input(&cli, rep, (size_t)rlen) == S3_OK);
        }

        if (served) {
            break;
        }
    }

    S3_ASSERT(served == 1);

    s3_test_fs_free(&fs);
    s3_test_rm_rf(dir);

    s3_destroy_pool(pool);

    return s3_test_failures;
}

/*
 * the protocol pin: the reply id must match the last request, the
 * pipeline never retransmits, a foreign id is a protocol error
 */

static int
s3_test_cli_bad_id(void)
{
    s3_log_t             log;
    s3_pool_t           *pool;
    s3_ssh3_sftp_cli_t   cli;
    s3_test_fs_t         fs;
    s3_ssh3_sftp_attrs_t attrs;
    u_char               rep[128], req[65536];
    char                 dir[64], local[160];
    uintptr_t            len;
    ssize_t              n;

    pool = s3_test_make_pool(&log);
    S3_ASSERT(pool != NULL);

    s3_memzero(&fs, sizeof(fs));
    fs.corrupt = -1;
    fs.shrink = -1;
    fs.read_cap = -1;

    s3_test_fill(rep, 16, 5);
    S3_ASSERT(s3_test_fs_seed(&fs, "/f.bin", rep, 16) != NULL);

    S3_ASSERT(s3_ssh3_sftp_cli_init(&cli, pool, NULL, NULL) == S3_OK);

    snprintf(dir, sizeof(dir), "/tmp/s3sftpcliXXXXXX");
    S3_ASSERT(mkdtemp(dir) != NULL);
    snprintf(local, sizeof(local), "%s/f.bin", dir);

    S3_ASSERT(s3_ssh3_sftp_cli_get(&cli, "/f.bin", local, 0, 0) == S3_OK);

    /* the STAT rode out, the reply answers a foreign id: the id of
     * the request that has not flown yet */

    n = s3_ssh3_sftp_cli_output(&cli, req, sizeof(req));
    S3_ASSERT(n > 0);

    s3_memzero(&attrs, sizeof(attrs));
    attrs.flags = S3_SSH3_SFTP_ATTR_SIZE | S3_SSH3_SFTP_ATTR_PERMISSION;
    attrs.size = 16;
    attrs.perms = 0100644;

    len = s3_ssh3_sftp_encode_attrs(NULL, cli.next_id, &attrs);
    S3_ASSERT(len <= sizeof(rep));
    (void)s3_ssh3_sftp_encode_attrs(rep, cli.next_id, &attrs);

    S3_ASSERT(s3_ssh3_sftp_cli_input(&cli, rep, (size_t)len) == S3_ERROR);

    /* the idle driver refuses every frame too */

    S3_ASSERT(s3_ssh3_sftp_cli_init(&cli, pool, NULL, NULL) == S3_OK);

    len = s3_ssh3_sftp_encode_attrs(NULL, 0, &attrs);
    (void)s3_ssh3_sftp_encode_attrs(rep, 0, &attrs);

    S3_ASSERT(s3_ssh3_sftp_cli_input(&cli, rep, (size_t)len) == S3_ERROR);

    s3_test_fs_free(&fs);
    s3_test_rm_rf(dir);

    s3_destroy_pool(pool);

    return s3_test_failures;
}

/*
 * the upload window: one MiB rides the INFLIGHT train, the burst
 * metering pins the window and the landing stays byte-exact
 */

static int
s3_test_cli_put_pipeline(void)
{
    s3_log_t           log;
    s3_pool_t         *pool;
    s3_ssh3_sftp_cli_t cli;
    s3_test_fs_t       fs;
    s3_test_node_t    *n;
    u_char            *data;
    char               dir[64], local[160];
    size_t             len = (size_t)S3_SSH3_SFTP_CLI_INFLIGHT * S3_SSH3_SFTP_CLI_CHUNK;
    unsigned           burst, writes, reads;

    data = s3_alloc(len, NULL);
    S3_ASSERT(data != NULL);

    s3_test_fill(data, len, 4242);

    pool = s3_test_make_pool(&log);
    S3_ASSERT(pool != NULL);

    s3_memzero(&fs, sizeof(fs));
    fs.corrupt = -1;
    fs.shrink = -1;
    fs.read_cap = -1;

    S3_ASSERT(s3_ssh3_sftp_cli_init(&cli, pool, NULL, NULL) == S3_OK);

    snprintf(dir, sizeof(dir), "/tmp/s3sftpcliXXXXXX");
    S3_ASSERT(mkdtemp(dir) != NULL);
    snprintf(local, sizeof(local), "%s/one.bin", dir);
    s3_test_write_local(local, data, len);

    S3_ASSERT(s3_ssh3_sftp_cli_put(&cli, local, "/one.bin", 0, 0) == S3_OK);

    s3_test_cli_probe(&fs, &cli, &burst, &writes, &reads);

    S3_ASSERT(cli.state == S3_SSH3_SFTP_CLI_DONE);
    S3_ASSERT(cli.status == S3_SSH3_SFTP_FX_OK);

    /* the window rides full: the whole train left before the first
     * reply round (the init and the open ride alone) */

    S3_ASSERT(burst == S3_SSH3_SFTP_CLI_INFLIGHT);
    S3_ASSERT(writes == S3_SSH3_SFTP_CLI_INFLIGHT);
    S3_ASSERT(reads == 0);

    n = s3_test_node_find(&fs, "/one.bin");
    S3_ASSERT(n != NULL);
    S3_ASSERT(n->len == len);
    S3_ASSERT(s3_memcmp(n->data, data, len) == 0);

    s3_test_fs_free(&fs);
    s3_test_rm_rf(dir);
    s3_destroy_pool(pool);
    s3_free(data);

    return s3_test_failures;
}

/* the download window: the same pins on the READ train */

static int
s3_test_cli_get_pipeline(void)
{
    s3_log_t           log;
    s3_pool_t         *pool;
    s3_ssh3_sftp_cli_t cli;
    s3_test_fs_t       fs;
    u_char            *data, *back;
    char               dir[64], local[160];
    size_t             len = (size_t)S3_SSH3_SFTP_CLI_INFLIGHT * S3_SSH3_SFTP_CLI_CHUNK;
    unsigned           burst, writes, reads;

    data = s3_alloc(len, NULL);
    back = s3_alloc(len, NULL);
    S3_ASSERT(data != NULL && back != NULL);

    s3_test_fill(data, len, 777);

    pool = s3_test_make_pool(&log);
    S3_ASSERT(pool != NULL);

    s3_memzero(&fs, sizeof(fs));
    fs.corrupt = -1;
    fs.shrink = -1;
    fs.read_cap = -1;

    S3_ASSERT(s3_test_fs_seed(&fs, "/one.bin", data, len) != NULL);
    S3_ASSERT(s3_ssh3_sftp_cli_init(&cli, pool, NULL, NULL) == S3_OK);

    snprintf(dir, sizeof(dir), "/tmp/s3sftpcliXXXXXX");
    S3_ASSERT(mkdtemp(dir) != NULL);
    snprintf(local, sizeof(local), "%s/one.bin", dir);

    S3_ASSERT(s3_ssh3_sftp_cli_get(&cli, "/one.bin", local, 0, 0) == S3_OK);

    s3_test_cli_probe(&fs, &cli, &burst, &writes, &reads);

    S3_ASSERT(cli.state == S3_SSH3_SFTP_CLI_DONE);
    S3_ASSERT(cli.status == S3_SSH3_SFTP_FX_OK);

    S3_ASSERT(burst == S3_SSH3_SFTP_CLI_INFLIGHT);
    S3_ASSERT(writes == 0);
    S3_ASSERT(reads == S3_SSH3_SFTP_CLI_INFLIGHT);

    s3_test_read_local(local, back, len);
    S3_ASSERT(s3_memcmp(back, data, len) == 0);

    s3_test_fs_free(&fs);
    s3_test_rm_rf(dir);
    s3_destroy_pool(pool);
    s3_free(data);
    s3_free(back);

    return s3_test_failures;
}

/*
 * the train tails: the chunks land exactly, the partial tail keeps
 * its size, a whole-chunk file sends no empty tail, an empty file
 * sends no WRITE at all
 */

static int
s3_test_cli_train_tails(void)
{
    s3_log_t           log;
    s3_pool_t         *pool;
    s3_ssh3_sftp_cli_t cli;
    s3_test_fs_t       fs;
    s3_test_node_t    *n;
    u_char            *data;
    char               dir[64], local[160];
    size_t             len = 2 * S3_SSH3_SFTP_CLI_CHUNK + 17;
    size_t             sizes[] = {S3_SSH3_SFTP_CLI_CHUNK - 1, S3_SSH3_SFTP_CLI_CHUNK,
                                  (size_t)(S3_SSH3_SFTP_CLI_CHUNK + 1), 0};
    unsigned           burst, writes, reads, want, i;

    data = s3_alloc(len, NULL);
    S3_ASSERT(data != NULL);

    s3_test_fill(data, len, 99);

    pool = s3_test_make_pool(&log);
    S3_ASSERT(pool != NULL);

    snprintf(dir, sizeof(dir), "/tmp/s3sftpcliXXXXXX");
    S3_ASSERT(mkdtemp(dir) != NULL);
    snprintf(local, sizeof(local), "%s/tail.bin", dir);

    for (i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {

        s3_memzero(&fs, sizeof(fs));
        fs.corrupt = -1;
        fs.shrink = -1;
        fs.read_cap = -1;

        S3_ASSERT(s3_ssh3_sftp_cli_init(&cli, pool, NULL, NULL) == S3_OK);

        s3_test_write_local(local, data, sizes[i]);

        S3_ASSERT(s3_ssh3_sftp_cli_put(&cli, local, "/tail.bin", 0, 0) == S3_OK);

        s3_test_cli_probe(&fs, &cli, &burst, &writes, &reads);

        S3_ASSERT(cli.state == S3_SSH3_SFTP_CLI_DONE);
        S3_ASSERT(cli.status == S3_SSH3_SFTP_FX_OK);

        /* the chunk count only: ceil(size / CHUNK) WRITEs, no empty
         * tail request, the whole window never leaves for the tails */

        want = (unsigned)((sizes[i] + S3_SSH3_SFTP_CLI_CHUNK - 1) / S3_SSH3_SFTP_CLI_CHUNK);
        S3_ASSERT(writes == want);
        S3_ASSERT(reads == 0);
        S3_ASSERT(burst <= S3_SSH3_SFTP_CLI_INFLIGHT);

        n = s3_test_node_find(&fs, "/tail.bin");
        S3_ASSERT(n != NULL);
        S3_ASSERT(n->len == sizes[i]);

        if (sizes[i] > 0) {
            S3_ASSERT(s3_memcmp(n->data, data, sizes[i]) == 0);
        }

        /* the node payloads of this iteration die here: the next one
         * memzeros the table (the sanitizer counts every byte) */

        s3_test_fs_free(&fs);
    }

    s3_test_fs_free(&fs);
    s3_test_rm_rf(dir);
    s3_destroy_pool(pool);
    s3_free(data);

    return s3_test_failures;
}

/*
 * the mid-train end of the stream: the remote size dies under an
 * outstanding window, the empty reply of the served READ fails the
 * transfer honestly (the younger replies cannot re-phase)
 */

static int
s3_test_cli_get_shrunk_midtrain(void)
{
    s3_log_t           log;
    s3_pool_t         *pool;
    s3_ssh3_sftp_cli_t cli;
    s3_test_fs_t       fs;
    u_char            *data;
    char               dir[64], local[160];
    size_t             len = 3 * S3_SSH3_SFTP_CLI_CHUNK;
    unsigned           burst, writes, reads;

    data = s3_alloc(len, NULL);
    S3_ASSERT(data != NULL);

    s3_test_fill(data, len, 31);

    pool = s3_test_make_pool(&log);
    S3_ASSERT(pool != NULL);

    s3_memzero(&fs, sizeof(fs));
    fs.corrupt = -1;
    fs.shrink = S3_SSH3_SFTP_CLI_CHUNK; /* the second READ of the train kills the node */

    S3_ASSERT(s3_test_fs_seed(&fs, "/f.bin", data, len) != NULL);
    S3_ASSERT(s3_ssh3_sftp_cli_init(&cli, pool, NULL, NULL) == S3_OK);

    snprintf(dir, sizeof(dir), "/tmp/s3sftpcliXXXXXX");
    S3_ASSERT(mkdtemp(dir) != NULL);
    snprintf(local, sizeof(local), "%s/f.bin", dir);

    S3_ASSERT(s3_ssh3_sftp_cli_get(&cli, "/f.bin", local, 0, 0) == S3_OK);

    s3_test_cli_probe(&fs, &cli, &burst, &writes, &reads);

    S3_ASSERT(s3_ssh3_sftp_cli_finished(&cli) == 1);
    S3_ASSERT(cli.state == S3_SSH3_SFTP_CLI_FAIL);
    S3_ASSERT(cli.status == S3_SSH3_SFTP_FX_FAILURE);

    s3_test_fs_free(&fs);
    s3_test_rm_rf(dir);
    s3_destroy_pool(pool);
    s3_free(data);

    return s3_test_failures;
}

/*
 * the short-read server under the announced bound: the READ requests
 * stay under maxPacketSize - 512, so the capped replies of the
 * dialect server (the harness readChunk()) never go short and the
 * download lands byte-exact
 */

static int
s3_test_cli_get_short_reads(void)
{
    s3_log_t           log;
    s3_pool_t         *pool;
    s3_ssh3_sftp_cli_t cli;
    s3_test_fs_t       fs;
    u_char            *data, *back;
    char               dir[64], local[160];
    size_t             len = 100000;

    data = s3_alloc(len, NULL);
    back = s3_alloc(len, NULL);
    S3_ASSERT(data != NULL && back != NULL);

    s3_test_fill(data, len, 41);

    pool = s3_test_make_pool(&log);
    S3_ASSERT(pool != NULL);

    s3_memzero(&fs, sizeof(fs));
    fs.corrupt = -1;
    fs.shrink = -1;
    fs.read_cap = 29488; /* the 30000 packet bound minus the 512 reserve */

    S3_ASSERT(s3_test_fs_seed(&fs, "/short.bin", data, len) != NULL);
    S3_ASSERT(s3_ssh3_sftp_cli_init(&cli, pool, NULL, NULL) == S3_OK);
    s3_ssh3_sftp_cli_channel_max_packet(&cli, 30000);

    snprintf(dir, sizeof(dir), "/tmp/s3sftpcliXXXXXX");
    S3_ASSERT(mkdtemp(dir) != NULL);
    snprintf(local, sizeof(local), "%s/short.bin", dir);

    S3_ASSERT(s3_ssh3_sftp_cli_get(&cli, "/short.bin", local, 0, 0) == S3_OK);

    s3_test_cli_run(&fs, &cli);

    S3_ASSERT(cli.state == S3_SSH3_SFTP_CLI_DONE);
    S3_ASSERT(s3_ssh3_sftp_cli_status(&cli) == S3_SSH3_SFTP_FX_OK);

    s3_test_read_local(local, back, len);
    S3_ASSERT(s3_memcmp(back, data, len) == 0);

    s3_test_fs_free(&fs);
    s3_test_rm_rf(dir);
    s3_destroy_pool(pool);
    s3_free(data);
    s3_free(back);

    return s3_test_failures;
}

/*
 * the short-reply pin: a DATA reply shorter than the requested chunk
 * of the drained train means the positional window mis-phased, the
 * transfer fails honestly instead of hanging (the bound keeps a
 * dialect server out of this path)
 */

static int
s3_test_cli_short_reply_fails(void)
{
    s3_log_t           log;
    s3_pool_t         *pool;
    s3_ssh3_sftp_cli_t cli;
    s3_test_fs_t       fs;
    u_char            *data;
    char               dir[64], local[160];
    size_t             len = 100000;

    data = s3_alloc(len, NULL);
    S3_ASSERT(data != NULL);

    s3_test_fill(data, len, 43);

    pool = s3_test_make_pool(&log);
    S3_ASSERT(pool != NULL);

    s3_memzero(&fs, sizeof(fs));
    fs.corrupt = -1;
    fs.shrink = -1;
    fs.read_cap = 29488; /* the default 32K READs all go short */

    S3_ASSERT(s3_test_fs_seed(&fs, "/short.bin", data, len) != NULL);
    S3_ASSERT(s3_ssh3_sftp_cli_init(&cli, pool, NULL, NULL) == S3_OK);

    snprintf(dir, sizeof(dir), "/tmp/s3sftpcliXXXXXX");
    S3_ASSERT(mkdtemp(dir) != NULL);
    snprintf(local, sizeof(local), "%s/short.bin", dir);

    S3_ASSERT(s3_ssh3_sftp_cli_get(&cli, "/short.bin", local, 0, 0) == S3_OK);

    s3_test_cli_run(&fs, &cli);

    S3_ASSERT(s3_ssh3_sftp_cli_finished(&cli) == 1);
    S3_ASSERT(cli.state == S3_SSH3_SFTP_CLI_FAIL);
    S3_ASSERT(cli.status == S3_SSH3_SFTP_FX_FAILURE);

    s3_test_fs_free(&fs);
    s3_test_rm_rf(dir);
    s3_destroy_pool(pool);
    s3_free(data);

    return s3_test_failures;
}

/*
 * the pin of the train: the reply of a request that has not flown
 * (the id behind the oldest outstanding) is a protocol error
 */

static int
s3_test_cli_train_bad_id(void)
{
    s3_log_t           log;
    s3_pool_t         *pool;
    s3_ssh3_sftp_cli_t cli;
    s3_test_fs_t       fs;
    s3_ssh3_sftp_pkt_t pkt;
    s3_str_t           handle;
    u_char            *data, *req;
    u_char             rep[128];
    const u_char      *p, *end;
    char               dir[64], local[160];
    size_t             data_len = 2 * S3_SSH3_SFTP_CLI_CHUNK;
    size_t             req_cap = (size_t)S3_SSH3_SFTP_CLI_INFLIGHT * (S3_SSH3_SFTP_CLI_CHUNK + 512);
    uintptr_t          len;
    ssize_t            n, total;
    uint32_t           skip_id;

    data = s3_alloc(data_len, NULL);
    req = s3_alloc(req_cap, NULL);
    S3_ASSERT(data != NULL && req != NULL);

    s3_test_fill(data, data_len, 3);

    pool = s3_test_make_pool(&log);
    S3_ASSERT(pool != NULL);

    s3_memzero(&fs, sizeof(fs));
    fs.corrupt = -1;
    fs.shrink = -1;
    fs.read_cap = -1;

    S3_ASSERT(s3_ssh3_sftp_cli_init(&cli, pool, NULL, NULL) == S3_OK);

    snprintf(dir, sizeof(dir), "/tmp/s3sftpcliXXXXXX");
    S3_ASSERT(mkdtemp(dir) != NULL);
    snprintf(local, sizeof(local), "%s/f.bin", dir);
    s3_test_write_local(local, data, data_len);

    S3_ASSERT(s3_ssh3_sftp_cli_put(&cli, local, "/f.bin", 0, 0) == S3_OK);

    /* the init round */

    n = s3_ssh3_sftp_cli_output(&cli, req, req_cap);
    S3_ASSERT(n > 0);

    len = s3_ssh3_sftp_encode_version(NULL, S3_SSH3_SFTP_PROTOCOL_VERSION);
    S3_ASSERT(len <= sizeof(rep));
    (void)s3_ssh3_sftp_encode_version(rep, S3_SSH3_SFTP_PROTOCOL_VERSION);
    S3_ASSERT(s3_ssh3_sftp_cli_input(&cli, rep, (size_t)len) == S3_OK);

    /* the open round: the handle wakes the WRITE train */

    n = s3_ssh3_sftp_cli_output(&cli, req, req_cap);
    S3_ASSERT(n > 0);

    p = req;
    end = req + (size_t)n;
    S3_ASSERT(s3_ssh3_sftp_codec_frame(&p, end, &pkt) == S3_OK);
    S3_ASSERT(pkt.type == S3_SSH3_SFTP_OPEN);

    handle.len = 2;
    handle.data = (u_char *)"h0";

    len = s3_ssh3_sftp_encode_handle(NULL, pkt.request_id, &handle);
    S3_ASSERT(len <= sizeof(rep));
    (void)s3_ssh3_sftp_encode_handle(rep, pkt.request_id, &handle);
    S3_ASSERT(s3_ssh3_sftp_cli_input(&cli, rep, (size_t)len) == S3_OK);

    /* the train: both WRITEs ride one drain, the reply of the first
     * rides in, the reply of the second answers the id behind it:
     * the pin refuses the request that has not flown */

    total = 0;

    while ((n = s3_ssh3_sftp_cli_output(&cli, req + total, req_cap - (size_t)total)) > 0) {
        total += n;
    }

    S3_ASSERT(total > 0);

    p = req;
    end = req + (size_t)total;
    S3_ASSERT(s3_ssh3_sftp_codec_frame(&p, end, &pkt) == S3_OK);
    S3_ASSERT(pkt.type == S3_SSH3_SFTP_WRITE);

    len = (uintptr_t)(s3_test_srv_status(rep, pkt.request_id, S3_SSH3_SFTP_FX_OK) - rep);
    S3_ASSERT(s3_ssh3_sftp_cli_input(&cli, rep, (size_t)len) == S3_OK);

    S3_ASSERT(s3_ssh3_sftp_codec_frame(&p, end, &pkt) == S3_OK);
    S3_ASSERT(pkt.type == S3_SSH3_SFTP_WRITE);

    skip_id = pkt.request_id + 1;

    len = (uintptr_t)(s3_test_srv_status(rep, skip_id, S3_SSH3_SFTP_FX_OK) - rep);
    S3_ASSERT(s3_ssh3_sftp_cli_input(&cli, rep, (size_t)len) == S3_ERROR);

    s3_test_fs_free(&fs);
    s3_test_rm_rf(dir);
    s3_destroy_pool(pool);
    s3_free(data);
    s3_free(req);

    return s3_test_failures;
}

static int
s3_test_ssh3_sftp_cli(void)
{
    (void)s3_test_cli_lifecycle();
    (void)s3_test_cli_put_roundtrip();
    (void)s3_test_cli_get_roundtrip();
    (void)s3_test_cli_resume_put();
    (void)s3_test_cli_resume_put_equal();
    (void)s3_test_cli_resume_put_larger();
    (void)s3_test_cli_resume_put_mtime_stale();
    (void)s3_test_cli_put_stamps_remote_mtime();
    (void)s3_test_cli_resume_get_mtime_stale();
    (void)s3_test_cli_put_r_mtime_stale();
    (void)s3_test_cli_get_r_mtime_stale();
    (void)s3_test_cli_verify();
    (void)s3_test_cli_get_missing();
    (void)s3_test_cli_walk_missing();
    (void)s3_test_cli_put_r();
    (void)s3_test_cli_get_r();
    (void)s3_test_cli_get_r_hostile();
    (void)s3_test_cli_bad_name_count();
    (void)s3_test_cli_bad_id();
    (void)s3_test_cli_put_pipeline();
    (void)s3_test_cli_get_pipeline();
    (void)s3_test_cli_train_tails();
    (void)s3_test_cli_get_shrunk_midtrain();
    (void)s3_test_cli_get_short_reads();
    (void)s3_test_cli_short_reply_fails();
    (void)s3_test_cli_train_bad_id();

    return s3_test_failures;
}

S3_TEST_MAIN(s3_test_ssh3_sftp_cli)

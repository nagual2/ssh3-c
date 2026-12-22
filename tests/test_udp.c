/*
 * Copyright (C) 2026 the ssh3-c authors
 */

/*
 * tests for the udp event path: pseudo connections on a listening
 * socket and the shared recv semantics, then two listeners on
 * different ports running in one context with the interleaved
 * datagrams (the per-listener receive holders), then the sendmsg
 * chain over a real socket - the EMSGSIZE fallback keeps the iovec
 * vector inside its storage for the rounds that follow it, then the
 * stale ICMP report of the shared socket: the send answers soft on
 * the sockets with the errqueue on, IPv4 and IPv6 alike
 */

#include <s3_core.h>

#include <s3_nonblocking.h>
#include <s3_udp_sendmsg_chain.h>

#if (S3_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>

#include <s3_cmsg.h>
#endif

#include <unistd.h>

#include "s3_test.h"

#define S3_TEST_DGRAM1 "hello"
#define S3_TEST_DGRAM2 "world"

static s3_connection_t *s3_test_udp_accepted;
static int              s3_test_udp_accepts;
static int              s3_test_udp_reads;
static ssize_t          s3_test_udp_read_n;
static u_char           s3_test_udp_read_buf[64];

/* the two-listener scenario tracks the listeners separately */

static s3_connection_t *s3_test_udp_accepted_a;
static s3_connection_t *s3_test_udp_accepted_b;
static int              s3_test_udp_accepts_a;
static int              s3_test_udp_accepts_b;
static int              s3_test_udp_reads_a;
static int              s3_test_udp_reads_b;
static ssize_t          s3_test_udp_read_n_a;
static ssize_t          s3_test_udp_read_n_b;
static u_char           s3_test_udp_read_buf_a[64];
static u_char           s3_test_udp_read_buf_b[64];

static void
s3_test_udp_read_handler(s3_event_t *ev)
{
    s3_connection_t *c = (s3_connection_t *)ev->data;

    s3_test_udp_read_n = c->recv(c, s3_test_udp_read_buf, sizeof(s3_test_udp_read_buf));
    s3_test_udp_reads++;
}

static void
s3_test_udp_read_handler_a(s3_event_t *ev)
{
    s3_connection_t *c = (s3_connection_t *)ev->data;

    s3_test_udp_read_n_a = c->recv(c, s3_test_udp_read_buf_a, sizeof(s3_test_udp_read_buf_a));
    s3_test_udp_reads_a++;
}

static void
s3_test_udp_read_handler_b(s3_event_t *ev)
{
    s3_connection_t *c = (s3_connection_t *)ev->data;

    s3_test_udp_read_n_b = c->recv(c, s3_test_udp_read_buf_b, sizeof(s3_test_udp_read_buf_b));
    s3_test_udp_reads_b++;
}

static void
s3_test_udp_accept_handler(s3_connection_t *c)
{
    s3_test_udp_accepted = c;
    s3_test_udp_accepts++;

    c->read->handler = s3_test_udp_read_handler;
}

static void
s3_test_udp_accept_handler_a(s3_connection_t *c)
{
    s3_test_udp_accepted_a = c;
    s3_test_udp_accepts_a++;

    c->read->handler = s3_test_udp_read_handler_a;
}

static void
s3_test_udp_accept_handler_b(s3_connection_t *c)
{
    s3_test_udp_accepted_b = c;
    s3_test_udp_accepts_b++;

    c->read->handler = s3_test_udp_read_handler_b;
}

static int
s3_test_udp_single(void)
{
    int                lsd, csd;
    ssize_t            n;
    socklen_t          slen;
    u_char             buf[64];
    s3_event_ctx_t     ctx;
    s3_connection_t   *lc, *c;
    s3_udp_listen_t    ul;
    struct sockaddr_in sa;

    S3_ASSERT(s3_event_ctx_init(&ctx, &s3_stderr_log) == S3_OK);

    /* the listening udp socket */

    lsd = socket(AF_INET, SOCK_DGRAM, 0);
    S3_ASSERT(lsd != -1);
    S3_ASSERT(s3_nonblocking(lsd) == S3_OK);

    s3_memzero(&sa, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;

    S3_ASSERT(bind(lsd, (struct sockaddr *)&sa, sizeof(sa)) == 0);

    slen = sizeof(sa);
    S3_ASSERT(getsockname(lsd, (struct sockaddr *)&sa, &slen) == 0);

    lc = s3_get_connection(&ctx, lsd);
    S3_ASSERT(lc != NULL);

    /* a real listening socket knows its local address */

    lc->sockaddr = (struct sockaddr *)s3_palloc(ctx.pool, slen);
    S3_ASSERT(lc->sockaddr != NULL);
    s3_memcpy(lc->sockaddr, &sa, slen);
    lc->socklen = slen;

    /* the client socket */

    csd = socket(AF_INET, SOCK_DGRAM, 0);
    S3_ASSERT(csd != -1);
    S3_ASSERT(s3_nonblocking(csd) == S3_OK);

    s3_memzero(&ul, sizeof(ul));
    ul.connection = lc;
    ul.ctx = &ctx;
    ul.handler = s3_test_udp_accept_handler;
    s3_rbtree_init(&ul.rbtree, &ul.sentinel, s3_udp_rbtree_insert_value);

    lc->data = &ul;
    lc->read->handler = s3_event_recvmsg;

    S3_ASSERT(s3_event_actions.add_event(lc->read, S3_READ_EVENT, 0) == S3_OK);

    /* two datagrams from the client */

    S3_ASSERT(sendto(csd, S3_TEST_DGRAM1, sizeof(S3_TEST_DGRAM1) - 1, 0, (struct sockaddr *)&sa,
                     slen) == (ssize_t)(sizeof(S3_TEST_DGRAM1) - 1));

    S3_ASSERT(sendto(csd, S3_TEST_DGRAM2, sizeof(S3_TEST_DGRAM2) - 1, 0, (struct sockaddr *)&sa,
                     slen) == (ssize_t)(sizeof(S3_TEST_DGRAM2) - 1));

    /* the first iteration accepts the pseudo connection */

    s3_process_events_and_timers(&ctx);

    S3_ASSERT(s3_test_udp_accepts == 1);

    c = s3_test_udp_accepted;
    S3_ASSERT(c != NULL);

    if (c == NULL) {
        /* avoid a cascade of failures after a broken accept */

        (void)s3_test_close(csd);
        (void)s3_test_close(lsd);
        s3_destroy_pool(ctx.pool);

        return s3_test_failures;
    }

    S3_ASSERT(c->recv == s3_udp_shared_recv);
    S3_ASSERT(c->send_chain == s3_udp_sendmsg_chain);
    S3_ASSERT(c->shared == 1);
    S3_ASSERT(c->read->active == 1);
    S3_ASSERT(c->udp != NULL);

    /* the first datagram is consumed via the shared recv */

    n = c->recv(c, buf, sizeof(buf));
    S3_ASSERT(n == (ssize_t)(sizeof(S3_TEST_DGRAM1) - 1));
    S3_ASSERT(s3_memcmp(buf, S3_TEST_DGRAM1, n) == 0);

    /* the buffer was consumed; the next read returns S3_AGAIN */

    S3_ASSERT(c->recv(c, buf, sizeof(buf)) == (ssize_t)S3_AGAIN);

    /* the second iteration delivers the second datagram through
       the read handler of the same pseudo connection */

    s3_process_events_and_timers(&ctx);

    S3_ASSERT(s3_test_udp_accepts == 1); /* no new pseudo connection */
    S3_ASSERT(s3_test_udp_reads == 1);
    S3_ASSERT(s3_test_udp_read_n == (ssize_t)(sizeof(S3_TEST_DGRAM2) - 1));
    S3_ASSERT(s3_memcmp(s3_test_udp_read_buf, S3_TEST_DGRAM2, s3_test_udp_read_n) == 0);

    /* closing the pseudo connection removes it from the rbtree */

    s3_close_connection(c);

    S3_ASSERT(ul.rbtree.root == &ul.sentinel);

    (void)s3_test_close(csd);
    (void)s3_test_close(lsd);

    s3_destroy_pool(ctx.pool);

    return s3_test_failures;
}

/*
 * the two listeners of one context: the datagrams arrive interleaved
 * on different ports, every listener delivers its own into its own
 * receive holder (the process-wide holder would cross them)
 */
static int
s3_test_udp_multi(void)
{
    int                lsd_a, lsd_b, csd;
    ssize_t            n;
    socklen_t          slen;
    u_char             buf[64];
    s3_event_ctx_t     ctx;
    s3_connection_t   *lc_a, *lc_b, *c_a, *c_b;
    s3_udp_listen_t    ul_a, ul_b;
    struct sockaddr_in sa_a, sa_b;

    s3_test_udp_accepts_a = 0;
    s3_test_udp_accepts_b = 0;
    s3_test_udp_reads_a = 0;
    s3_test_udp_reads_b = 0;

    S3_ASSERT(s3_event_ctx_init(&ctx, &s3_stderr_log) == S3_OK);

    /* the two listening udp sockets on different ports */

    lsd_a = socket(AF_INET, SOCK_DGRAM, 0);
    S3_ASSERT(lsd_a != -1);
    S3_ASSERT(s3_nonblocking(lsd_a) == S3_OK);

    lsd_b = socket(AF_INET, SOCK_DGRAM, 0);
    S3_ASSERT(lsd_b != -1);
    S3_ASSERT(s3_nonblocking(lsd_b) == S3_OK);

    s3_memzero(&sa_a, sizeof(sa_a));
    sa_a.sin_family = AF_INET;
    sa_a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa_a.sin_port = 0;

    S3_ASSERT(bind(lsd_a, (struct sockaddr *)&sa_a, sizeof(sa_a)) == 0);

    slen = sizeof(sa_a);
    S3_ASSERT(getsockname(lsd_a, (struct sockaddr *)&sa_a, &slen) == 0);

    s3_memzero(&sa_b, sizeof(sa_b));
    sa_b.sin_family = AF_INET;
    sa_b.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa_b.sin_port = 0;

    S3_ASSERT(bind(lsd_b, (struct sockaddr *)&sa_b, sizeof(sa_b)) == 0);

    slen = sizeof(sa_b);
    S3_ASSERT(getsockname(lsd_b, (struct sockaddr *)&sa_b, &slen) == 0);

    lc_a = s3_get_connection(&ctx, lsd_a);
    S3_ASSERT(lc_a != NULL);

    lc_b = s3_get_connection(&ctx, lsd_b);
    S3_ASSERT(lc_b != NULL);

    lc_a->sockaddr = (struct sockaddr *)s3_palloc(ctx.pool, sizeof(sa_a));
    S3_ASSERT(lc_a->sockaddr != NULL);
    s3_memcpy(lc_a->sockaddr, &sa_a, sizeof(sa_a));
    lc_a->socklen = sizeof(sa_a);

    lc_b->sockaddr = (struct sockaddr *)s3_palloc(ctx.pool, sizeof(sa_b));
    S3_ASSERT(lc_b->sockaddr != NULL);
    s3_memcpy(lc_b->sockaddr, &sa_b, sizeof(sa_b));
    lc_b->socklen = sizeof(sa_b);

    /* the client socket */

    csd = socket(AF_INET, SOCK_DGRAM, 0);
    S3_ASSERT(csd != -1);
    S3_ASSERT(s3_nonblocking(csd) == S3_OK);

    s3_memzero(&ul_a, sizeof(ul_a));
    ul_a.connection = lc_a;
    ul_a.ctx = &ctx;
    ul_a.handler = s3_test_udp_accept_handler_a;
    s3_rbtree_init(&ul_a.rbtree, &ul_a.sentinel, s3_udp_rbtree_insert_value);

    s3_memzero(&ul_b, sizeof(ul_b));
    ul_b.connection = lc_b;
    ul_b.ctx = &ctx;
    ul_b.handler = s3_test_udp_accept_handler_b;
    s3_rbtree_init(&ul_b.rbtree, &ul_b.sentinel, s3_udp_rbtree_insert_value);

    lc_a->data = &ul_a;
    lc_a->read->handler = s3_event_recvmsg;

    lc_b->data = &ul_b;
    lc_b->read->handler = s3_event_recvmsg;

    S3_ASSERT(s3_event_actions.add_event(lc_a->read, S3_READ_EVENT, 0) == S3_OK);
    S3_ASSERT(s3_event_actions.add_event(lc_b->read, S3_READ_EVENT, 0) == S3_OK);

    /* one datagram to each listener, the first iteration accepts both */

    S3_ASSERT(sendto(csd, "alpha", 5, 0, (struct sockaddr *)&sa_a, sizeof(sa_a)) == 5);
    S3_ASSERT(sendto(csd, "beta", 4, 0, (struct sockaddr *)&sa_b, sizeof(sa_b)) == 4);

    s3_process_events_and_timers(&ctx);

    S3_ASSERT(s3_test_udp_accepts_a == 1);
    S3_ASSERT(s3_test_udp_accepts_b == 1);

    c_a = s3_test_udp_accepted_a;
    c_b = s3_test_udp_accepted_b;

    S3_ASSERT(c_a != NULL && c_b != NULL && c_a != c_b);

    if (c_a == NULL || c_b == NULL) {
        /* avoid a cascade of failures after a broken accept */

        (void)s3_test_close(csd);
        (void)s3_test_close(lsd_a);
        (void)s3_test_close(lsd_b);
        s3_destroy_pool(ctx.pool);

        return s3_test_failures;
    }

    /* every listener parked its own datagram in its own holder */

    n = c_a->recv(c_a, buf, sizeof(buf));
    S3_ASSERT(n == 5);
    S3_ASSERT(n < 0 || s3_memcmp(buf, "alpha", 5) == 0);

    n = c_b->recv(c_b, buf, sizeof(buf));
    S3_ASSERT(n == 4);
    S3_ASSERT(n < 0 || s3_memcmp(buf, "beta", 4) == 0);

    /* the interleaved round: the read handlers carry the own payloads */

    S3_ASSERT(sendto(csd, "gamma", 5, 0, (struct sockaddr *)&sa_a, sizeof(sa_a)) == 5);

    s3_process_events_and_timers(&ctx);

    S3_ASSERT(s3_test_udp_accepts_a == 1); /* no new pseudo connection */
    S3_ASSERT(s3_test_udp_reads_a == 1);
    S3_ASSERT(s3_test_udp_read_n_a == 5);
    S3_ASSERT(s3_memcmp(s3_test_udp_read_buf_a, "gamma", 5) == 0);
    S3_ASSERT(s3_test_udp_reads_b == 0);

    S3_ASSERT(sendto(csd, "delta", 5, 0, (struct sockaddr *)&sa_b, sizeof(sa_b)) == 5);

    s3_process_events_and_timers(&ctx);

    S3_ASSERT(s3_test_udp_accepts_b == 1);
    S3_ASSERT(s3_test_udp_reads_b == 1);
    S3_ASSERT(s3_test_udp_read_n_b == 5);
    S3_ASSERT(s3_memcmp(s3_test_udp_read_buf_b, "delta", 5) == 0);
    S3_ASSERT(s3_test_udp_reads_a == 1);

    s3_close_connection(c_a);
    s3_close_connection(c_b);

    S3_ASSERT(ul_a.rbtree.root == &ul_a.sentinel);
    S3_ASSERT(ul_b.rbtree.root == &ul_b.sentinel);

    (void)s3_test_close(csd);
    (void)s3_test_close(lsd_a);
    (void)s3_test_close(lsd_b);

    s3_destroy_pool(ctx.pool);

    return s3_test_failures;
}

/*
 * the EMSGSIZE fallback of s3_udp_sendmsg_chain: the first datagram
 * of the chain exceeds the path limit and goes out part by part, the
 * rounds that follow must build their datagrams from the start of the
 * vector storage again - the builder counts its room from the pointer
 * it is given, so an advanced pointer writes past the stack array
 * (the F-1 regression: the oversize parts ride the fallback one by
 * one, then 16 small parts need the full nalloc room again)
 */

#define S3_TEST_FB_BIG    40000
#define S3_TEST_FB_SMALL  100
#define S3_TEST_FB_PARTS  16
#define S3_TEST_FB_DGRAMS 4

static u_char s3_test_udp_fb_recv[65536];
static size_t s3_test_udp_fb_size[16];
static int    s3_test_udp_fb_dgrams;

static u_char
s3_test_udp_fb_byte(int part, size_t off)
{
    return (u_char)((part * 7 + off) & 0xff);
}

static int
s3_test_udp_fb_verify(int idx, size_t len)
{
    size_t j;
    u_char want;

    for (j = 0; j < len; j++) {

        if (idx < 2) {
            /* the oversized parts of the first datagram */

            want = s3_test_udp_fb_byte(idx + 1, j);

        } else if (idx == 2) {
            /* the small parts go out coalesced into one datagram */

            want = s3_test_udp_fb_byte(100 + (int)(j / S3_TEST_FB_SMALL), j % S3_TEST_FB_SMALL);

        } else {
            /* the tail datagram */

            want = s3_test_udp_fb_byte(200, j);
        }

        if (s3_test_udp_fb_recv[j] != want) {
            return -1;
        }
    }

    return 0;
}

static void
s3_test_udp_fb_drain(int rsd)
{
    ssize_t n;

    for (;;) {
        /* the winsock recvfrom takes char *: the unsigned buffer rides the cast */

        n = recvfrom(rsd, (void *)s3_test_udp_fb_recv, sizeof(s3_test_udp_fb_recv), 0, NULL, NULL);

        if (n <= 0) {
            break;
        }

        if (s3_test_udp_fb_dgrams <
            (int)(sizeof(s3_test_udp_fb_size) / sizeof(s3_test_udp_fb_size[0]))) {
            s3_test_udp_fb_size[s3_test_udp_fb_dgrams] = (size_t)n;

            /* the receive buffer is the datagram just read, verify it now */

            S3_ASSERT(s3_test_udp_fb_verify(s3_test_udp_fb_dgrams, (size_t)n) == 0);
        }

        s3_test_udp_fb_dgrams++;
    }
}

static int
s3_test_udp_sendmsg_chain_fallback(void)
{
    int                rsd, ssd, i, opt;
    size_t             j;
    socklen_t          slen;
    u_char            *p;
    s3_buf_t          *b;
    s3_chain_t        *chain, **tail, *cl, *out;
    s3_event_ctx_t     ctx;
    s3_connection_t   *c;
    struct sockaddr_in sa;

    s3_test_udp_fb_dgrams = 0;
    s3_memzero(s3_test_udp_fb_size, sizeof(s3_test_udp_fb_size));

    S3_ASSERT(s3_event_ctx_init(&ctx, &s3_stderr_log) == S3_OK);

    /* the receiver: a generous buffer, the queue holds the whole run */

    rsd = socket(AF_INET, SOCK_DGRAM, 0);
    S3_ASSERT(rsd != -1);
    S3_ASSERT(s3_nonblocking(rsd) == S3_OK);

    opt = 1 << 20;
    (void)setsockopt(rsd, SOL_SOCKET, SO_RCVBUF, (const void *)&opt, sizeof(opt));

    s3_memzero(&sa, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;

    S3_ASSERT(bind(rsd, (struct sockaddr *)&sa, sizeof(sa)) == 0);

    slen = sizeof(sa);
    S3_ASSERT(getsockname(rsd, (struct sockaddr *)&sa, &slen) == 0);

    /* the sender: a write-ready connection with the peer address set */

    ssd = socket(AF_INET, SOCK_DGRAM, 0);
    S3_ASSERT(ssd != -1);
    S3_ASSERT(s3_nonblocking(ssd) == S3_OK);

    c = s3_get_connection(&ctx, ssd);
    S3_ASSERT(c != NULL);

    c->write->ready = 1;

    c->sockaddr = (struct sockaddr *)s3_palloc(ctx.pool, sizeof(sa));
    S3_ASSERT(c->sockaddr != NULL);
    s3_memcpy(c->sockaddr, &sa, sizeof(sa));
    c->socklen = sizeof(sa);

    /*
     * the chain: datagram one coalesces two big non-contiguous bufs
     * into 80000 bytes - past every udp path limit, the sendmsg
     * answers EMSGSIZE deterministically; the slack in the allocations
     * keeps the bufs non-contiguous, so no coalescing hides a part
     */

    chain = NULL;
    tail = &chain;

    for (i = 0; i < 2; i++) {
        p = s3_palloc(ctx.pool, S3_TEST_FB_BIG + 16);
        S3_ASSERT(p != NULL);

        for (j = 0; j < S3_TEST_FB_BIG; j++) {
            p[16 + j] = s3_test_udp_fb_byte(i + 1, j);
        }

        b = s3_calloc_buf(ctx.pool);
        S3_ASSERT(b != NULL);
        b->pos = p + 16;
        b->last = p + 16 + S3_TEST_FB_BIG;
        b->memory = 1;

        if (i == 1) {
            b->flush = 1;
        }

        cl = s3_alloc_chain_link(ctx.pool);
        S3_ASSERT(cl != NULL);
        cl->buf = b;
        cl->next = NULL;
        *tail = cl;
        tail = &cl->next;
    }

    /*
     * datagram two: more non-contiguous small parts than the builder
     * has room for after the fallback consumed two of the nalloc
     * slots - with the vector left advanced this writes past the
     * stack array (asan: the stack-buffer-overflow in the builder)
     */

    for (i = 0; i < S3_TEST_FB_PARTS; i++) {
        p = s3_palloc(ctx.pool, 256);
        S3_ASSERT(p != NULL);

        for (j = 0; j < S3_TEST_FB_SMALL; j++) {
            p[8 + j] = s3_test_udp_fb_byte(100 + i, j);
        }

        b = s3_calloc_buf(ctx.pool);
        S3_ASSERT(b != NULL);
        b->pos = p + 8;
        b->last = p + 8 + S3_TEST_FB_SMALL;
        b->memory = 1;

        if (i == S3_TEST_FB_PARTS - 1) {
            b->flush = 1;
        }

        cl = s3_alloc_chain_link(ctx.pool);
        S3_ASSERT(cl != NULL);
        cl->buf = b;
        cl->next = NULL;
        *tail = cl;
        tail = &cl->next;
    }

    /* the tail datagram: the loop must reach it after the fallback */

    p = s3_palloc(ctx.pool, 256);
    S3_ASSERT(p != NULL);

    for (j = 0; j < S3_TEST_FB_SMALL; j++) {
        p[8 + j] = s3_test_udp_fb_byte(200, j);
    }

    b = s3_calloc_buf(ctx.pool);
    S3_ASSERT(b != NULL);
    b->pos = p + 8;
    b->last = p + 8 + S3_TEST_FB_SMALL;
    b->memory = 1;
    b->flush = 1;

    cl = s3_alloc_chain_link(ctx.pool);
    S3_ASSERT(cl != NULL);
    cl->buf = b;
    cl->next = NULL;
    *tail = cl;
    tail = &cl->next;

    /* the whole chain goes out: the call returns with nothing left.
     * The windows sndbuf is smaller than the linux one - the first
     * pass stops on the WSAEWOULDBLOCK of the oversized fallback
     * (WIN-UDP-1), the drained receiver frees the buffer and the
     * walk resumes */

    out = s3_udp_sendmsg_chain(c, chain, 0);

    {
        int pass;

        for (pass = 0; out != NULL && pass < 64; pass++) {
            s3_test_udp_fb_drain(rsd);
            out = s3_udp_sendmsg_chain(c, out, 0);
        }

        S3_ASSERT(out == NULL);
    }

    s3_test_udp_fb_drain(rsd);

    S3_ASSERT(s3_test_udp_fb_dgrams == S3_TEST_FB_DGRAMS);

    /*
     * every datagram arrived and arrived whole: the oversized parts
     * one by one, the small run coalesced, the tail intact
     */

    S3_ASSERT(s3_test_udp_fb_dgrams > 0 && s3_test_udp_fb_size[0] == S3_TEST_FB_BIG);
    S3_ASSERT(s3_test_udp_fb_dgrams > 1 && s3_test_udp_fb_size[1] == S3_TEST_FB_BIG);
    S3_ASSERT(s3_test_udp_fb_dgrams > 2 &&
              s3_test_udp_fb_size[2] == (size_t)(S3_TEST_FB_PARTS * S3_TEST_FB_SMALL));
    S3_ASSERT(s3_test_udp_fb_dgrams > 3 && s3_test_udp_fb_size[3] == (size_t)S3_TEST_FB_SMALL);

    (void)s3_test_close(ssd);
    (void)s3_test_close(rsd);

    s3_destroy_pool(ctx.pool);

    return s3_test_failures;
}

/*
 * the stale ICMP report of the shared socket (the wave 18 errqueue
 * split): the server answers a datagram to a peer that is already
 * gone, the kernel keeps the report on the socket, and the next
 * sendmsg of an innocent datagram fails with ECONNREFUSED - the
 * datagram itself never leaves.  On a socket with the errqueue on the
 * send answers the soft S3_AGAIN (the push cycle re-arms the retry),
 * the fatal S3_ERROR closes a fresh connection that never talked to
 * the dead peer.  The split asked the kernel for the IPv4 option
 * only, so every IPv6 listener (the dual-stack [::] bind included)
 * answered fatal: two clients in a row on one socket, the second one
 * hung until its connect timeout.
 */

#if !defined(S3_WIN32) && defined(IP_RECVERR) && defined(IPV6_RECVERR)

#define S3_TEST_UDP_STALE    1
#define S3_TEST_STALE_ROUNDS 200
#define S3_TEST_STALE_PAUSE  5000 /* us */

static void
s3_test_udp_loop_addr(int family, struct sockaddr *sa, socklen_t *len)
{
    /* sa is a sockaddr_storage: the template clears the whole storage */

    s3_memzero(sa, sizeof(struct sockaddr_storage));

    if (family == AF_INET) {
        ((struct sockaddr_in *)sa)->sin_family = AF_INET;
        ((struct sockaddr_in *)sa)->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        *len = sizeof(struct sockaddr_in);

        return;
    }

    ((struct sockaddr_in6 *)sa)->sin6_family = AF_INET6;
    s3_memcpy(&((struct sockaddr_in6 *)sa)->sin6_addr, &in6addr_loopback, sizeof(struct in6_addr));
    *len = sizeof(struct sockaddr_in6);
}

static int
s3_test_udp_bound(int family, struct sockaddr *sa, socklen_t *len)
{
    /*
     * a non-blocking datagram socket bound on the loopback of the
     * family: sa carries the address template (the port 0) in and
     * takes the bound address back, -1 when the family is absent
     */

    int       fd;
    socklen_t slen;

    fd = socket(family, SOCK_DGRAM, 0);

    if (fd == -1) {
        return -1;
    }

    if (s3_nonblocking(fd) != S3_OK || bind(fd, sa, *len) != 0) {
        (void)s3_test_close(fd);

        return -1;
    }

    slen = sizeof(struct sockaddr_storage);

    if (getsockname(fd, sa, &slen) != 0) {
        (void)s3_test_close(fd);

        return -1;
    }

    *len = slen;

    return fd;
}

static int
s3_test_udp_stale_report(int family)
{
    int                     ssd, dsd, rsd, i, n, rc;
    socklen_t               slen, dlen, llen;
    ssize_t                 sn;
    struct pollfd           pfd;
    struct sockaddr_storage sa, da, la;
    u_char                  buf[8];
    struct iovec            iov;
    struct msghdr           msg;
    s3_event_ctx_t          ctx;
    s3_connection_t        *c;

    s3_test_udp_loop_addr(family, (struct sockaddr *)&sa, &slen);
    s3_test_udp_loop_addr(family, (struct sockaddr *)&da, &dlen);
    s3_test_udp_loop_addr(family, (struct sockaddr *)&la, &llen);

    /* the live peer of the innocent datagram */

    rsd = s3_test_udp_bound(family, (struct sockaddr *)&la, &llen);

    if (rsd == -1) {
        /* no loopback of this family on the host: nothing to prove */

        return s3_test_failures;
    }

    S3_ASSERT(s3_event_ctx_init(&ctx, &s3_stderr_log) == S3_OK);

    /* the shared socket of the server: bound, the errqueue on */

    ssd = s3_test_udp_bound(family, (struct sockaddr *)&sa, &slen);
    S3_ASSERT(ssd != -1);
    S3_ASSERT(s3_enable_recverr(ssd, (struct sockaddr *)&sa) == S3_OK);

    /* the peer that goes away: a bound port, closed before the answer */

    dsd = s3_test_udp_bound(family, (struct sockaddr *)&da, &dlen);
    S3_ASSERT(dsd != -1);
    (void)s3_test_close(dsd);

    S3_ASSERT(sendto(ssd, "x", 1, 0, (struct sockaddr *)&da, dlen) == 1);

    /* the report of the dead port lands on the shared socket */

    s3_memzero(&pfd, sizeof(pfd));
    pfd.fd = ssd;

    for (i = 0; i < S3_TEST_STALE_ROUNDS; i++) {
        n = poll(&pfd, 1, 10);

        if (n > 0 && (pfd.revents & POLLERR)) {
            break;
        }
    }

    S3_ASSERT(i < S3_TEST_STALE_ROUNDS);

    usleep(S3_TEST_STALE_PAUSE);

    /* the innocent datagram goes to the live peer */

    c = s3_get_connection(&ctx, ssd);
    S3_ASSERT(c != NULL);
    c->write->ready = 1;

    s3_memcpy(buf, "live", 4);

    iov.iov_base = buf;
    iov.iov_len = 4;

    s3_memzero(&msg, sizeof(msg));
    msg.msg_name = &la;
    msg.msg_namelen = llen;
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;

    /* the first send consumes the stale report: soft, nothing leaves */

    sn = s3_sendmsg(c, &msg, 0);
    S3_ASSERT(sn == (ssize_t)S3_AGAIN);
    S3_ASSERT(c->write->error == 0);

    /* the report is spent: the retry of the push cycle goes out */

    sn = s3_sendmsg(c, &msg, 0);
    S3_ASSERT(sn == (ssize_t)4);

    s3_memzero(&pfd, sizeof(pfd));
    pfd.fd = rsd;
    pfd.events = POLLIN;

    for (i = 0; i < S3_TEST_STALE_ROUNDS && poll(&pfd, 1, 10) <= 0; i++) {
        /* the datagram rides the loopback: it lands within a few rounds */
    }

    rc = recvfrom(rsd, buf, sizeof(buf), 0, NULL, NULL);
    S3_ASSERT(rc == 4);
    S3_ASSERT(rc == 4 && s3_memcmp(buf, "live", 4) == 0);

    (void)s3_test_close(ssd);
    (void)s3_test_close(rsd);

    s3_destroy_pool(ctx.pool);

    return s3_test_failures;
}

#endif /* !S3_WIN32 && IP_RECVERR && IPV6_RECVERR */

int
s3_test_udp(void)
{
    /* all scenarios count into the shared s3_test_failures */

    (void)s3_test_udp_single();
    (void)s3_test_udp_multi();
    (void)s3_test_udp_sendmsg_chain_fallback();

#if defined(S3_TEST_UDP_STALE)
    (void)s3_test_udp_stale_report(AF_INET);
    (void)s3_test_udp_stale_report(AF_INET6);
#endif

    return s3_test_failures;
}

S3_TEST_MAIN(s3_test_udp)

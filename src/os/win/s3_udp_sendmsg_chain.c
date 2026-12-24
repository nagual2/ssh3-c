/*
 * Copyright (C) Igor Sysoev
 * Copyright (C) Nginx, Inc.
 * Copyright (C) 2026 the ssh3-c authors
 */

#include <s3_core.h>

#include <s3_udp_msg.h>
#include <s3_udp_sendmsg_chain.h>

static s3_chain_t *s3_udp_output_chain_to_iovec(s3_iovec_t *vec, s3_chain_t *in, s3_log_t *log);
static ssize_t     s3_sendmsg_vec(s3_connection_t *c, s3_iovec_t *vec);
static s3_chain_t *s3_chain_update_sent(s3_chain_t *in, off_t sent);

s3_chain_t *
s3_udp_sendmsg_chain(s3_connection_t *c, s3_chain_t *in, off_t limit)
{
    ssize_t      n;
    off_t        send;
    s3_chain_t  *cl;
    s3_event_t  *wev;
    s3_iovec_t   vec, one;
    struct iovec iovs[S3_IOVS_PREALLOCATE];

    wev = c->write;

    if (!wev->ready) {
        return in;
    }

    /*
     * the maximum limit size is the maximum signed value - the page
     * size; the size_t maximum casts to a negative off_t
     */

    if (limit == 0 || limit > (off_t) (S3_MAX_OFF_T_VALUE - s3_pagesize)) {
        limit = S3_MAX_OFF_T_VALUE - s3_pagesize;
    }

    send = 0;

    vec.iovs = iovs;
    vec.nalloc = S3_IOVS_PREALLOCATE;

    for (;;) {

        /* create the iovec and coalesce the neighbouring bufs */

        cl = s3_udp_output_chain_to_iovec(&vec, in, c->log);

        if (cl == S3_CHAIN_ERROR) {
            return S3_CHAIN_ERROR;
        }

        if (cl && cl->buf->in_file) {
            s3_log_error(S3_LOG_ALERT, c->log, 0, "file buf in sendmsg");
            return S3_CHAIN_ERROR;
        }

        if (cl == in) {
            return in;
        }

        send += (off_t)vec.size;

        n = s3_sendmsg_vec(c, &vec);

        if (n == (ssize_t)S3_ERROR) {
            return S3_CHAIN_ERROR;
        }

        if (n == (ssize_t)S3_DECLINED) {

            /*
             * WSAEMSGSIZE: the coalesced datagram exceeded the path
             * limit, fall back to sending each part as an individual
             * datagram
             */

            for (; vec.count; vec.iovs++, vec.count--) {
                one.iovs = vec.iovs;
                one.count = 1;
                one.nalloc = 1;
                one.size = vec.iovs->iov_len;

                n = s3_sendmsg_vec(c, &one);

                if (n == (ssize_t)S3_DECLINED) {

                    /* the datagram is too large for the path, drop it */

                    s3_log_error(S3_LOG_ALERT, c->log, 0,
                                 "sendmsg() dropped an oversized datagram");

                    in = s3_chain_update_sent(in, (off_t)one.size);
                    continue;
                }

                if (n == (ssize_t)S3_ERROR) {
                    return S3_CHAIN_ERROR;
                }

                if (n == (ssize_t)S3_AGAIN) {
                    wev->ready = 0;
                    return in;
                }

                c->sent += n;

                in = s3_chain_update_sent(in, n);
            }

            /*
             * the builder counts its room from the pointer it is
             * given, restore the vector to its storage
             */

            vec.iovs = iovs;
            vec.nalloc = S3_IOVS_PREALLOCATE;

            if (send >= limit || in == NULL) {
                return in;
            }

            continue;
        }

        if (n == (ssize_t)S3_AGAIN) {
            wev->ready = 0;
            return in;
        }

        c->sent += n;

        in = s3_chain_update_sent(in, n);

        if (send >= limit || in == NULL) {
            return in;
        }
    }
}

static s3_chain_t *
s3_udp_output_chain_to_iovec(s3_iovec_t *vec, s3_chain_t *in, s3_log_t *log)
{
    size_t        total, size;
    u_char       *prev;
    s3_uint_t     n, flush;
    s3_chain_t   *cl;
    struct iovec *iov;

    cl = in;
    iov = NULL;
    prev = NULL;
    total = 0;
    n = 0;
    flush = 0;

    for (; in && !flush; in = in->next) {

        if (in->buf->flush || in->buf->last_buf) {
            flush = 1;
        }

        if (s3_buf_special(in->buf)) {
            continue;
        }

        if (in->buf->in_file) {
            break;
        }

        if (!s3_buf_in_memory(in->buf)) {
            s3_log_error(S3_LOG_ALERT, log, 0, "bad buf in output chain");
            return S3_CHAIN_ERROR;
        }

        size = in->buf->last - in->buf->pos;

        if (n > 0 && prev == in->buf->pos) {
            iov->iov_len += size;

        } else {
            if (n == vec->nalloc) {
                s3_log_error(S3_LOG_ALERT, log, 0, "too many parts in a datagram");
                return S3_CHAIN_ERROR;
            }

            iov = &vec->iovs[n++];

            iov->iov_base = (void *)in->buf->pos;
            iov->iov_len = size;
        }

        prev = in->buf->pos + size;
        total += size;
    }

    if (!flush) {
        vec->count = 0;
        vec->size = 0;
        return cl;
    }

    /* zero-sized datagram; pretend to have at least 1 iov */

    if (n == 0) {
        iov = &vec->iovs[n++];
        iov->iov_base = NULL;
        iov->iov_len = 0;
    }

    vec->count = n;
    vec->size = total;

    return in;
}

static ssize_t
s3_sendmsg_vec(s3_connection_t *c, s3_iovec_t *vec)
{
    DWORD     sent, flags;
    ssize_t   n;
    s3_err_t  err;
    WSABUF    wbuf[S3_IOVS_PREALLOCATE];
    s3_uint_t i;

    for (i = 0; i < vec->count; i++) {
        wbuf[i].buf = (char *)vec->iovs[i].iov_base;
        wbuf[i].len = (ULONG)vec->iovs[i].iov_len;
    }

    /*
     * the gso-less platform sends each packet of the coalesced chain
     * as its own datagram: the single WSASendTo of the whole vector
     * glues the quic packets into one oversized datagram - the peer
     * parses only the leading packet and the tail of the flight
     * starves the acks (the win e2e death of the big flow legs).  the
     * unix mirror rides UDP_SEGMENT for the same split
     */

    if (vec->count > 1) {

        ssize_t total = 0;

        for (i = 0; i < vec->count; i++) {

            sent = 0;
            flags = 0;

            if (WSASendTo((SOCKET)c->fd, &wbuf[i], 1, &sent, flags, c->sockaddr,
                          (int)c->socklen, NULL, NULL) == SOCKET_ERROR) {
                err = s3_socket_errno;

                if (err == S3_EINTR) {
                    i--;
                    continue;
                }

                if (err == S3_EAGAIN) {
                    return total > 0 ? total : (ssize_t)S3_AGAIN;
                }

                if (err == S3_EMSGSIZE) {

                    /* the single packet over the path limit: drop it,
                     * the peer recovers through the loss detection */

                    s3_log_error(S3_LOG_ALERT, c->log, 0,
                                 "sendmsg() dropped an oversized datagram");
                    continue;
                }

                c->write->error = 1;
                s3_log_error(S3_LOG_ERR, c->log, err, "WSASendTo() failed");
                return (ssize_t)S3_ERROR;
            }

            total += (ssize_t)sent;
        }

        return total;
    }

    sent = 0;
    flags = 0;

eintr:

    /* the destination address of the connection, like msg.msg_name */

    if (WSASendTo((SOCKET)c->fd, wbuf, (DWORD)vec->count, &sent, flags, c->sockaddr,
                  (int)c->socklen, NULL, NULL) == SOCKET_ERROR) {
        err = s3_socket_errno;

        switch (err) {

        case S3_EAGAIN:
            s3_log_debug0(S3_LOG_DEBUG_EVENT, c->log, err, "WSASendTo() not ready");
            return (ssize_t)S3_AGAIN;

        case S3_EINTR:
            s3_log_debug0(S3_LOG_DEBUG_EVENT, c->log, err, "WSASendTo() was interrupted");
            goto eintr;

        case S3_EMSGSIZE:

            /*
             * the datagram is too large for the path; returned instead of
             * an error, so that the caller can fall back to sending the
             * chain as individual datagrams
             */

            s3_log_debug0(S3_LOG_DEBUG_EVENT, c->log, err, "WSASendTo() datagram too large");
            return (ssize_t)S3_DECLINED;

        default:
            c->write->error = 1;
            s3_log_error(S3_LOG_ERR, c->log, err, "WSASendTo() failed");
            return (ssize_t)S3_ERROR;
        }
    }

    n = (ssize_t)sent;

    return n;
}

ssize_t
s3_sendmsg(s3_connection_t *c, s3_udp_msg_t *msg, int flags)
{
    DWORD    sent;
    WSABUF   wbuf[S3_IOVS_PREALLOCATE];
    size_t   i, count;
    s3_err_t err;
    int      rc;

    (void)flags;

    count = (msg->msg_iovlen <= S3_IOVS_PREALLOCATE) ? msg->msg_iovlen : S3_IOVS_PREALLOCATE;

    for (i = 0; i < count; i++) {
        wbuf[i].buf = (char *)msg->msg_iov[i].iov_base;
        wbuf[i].len = (ULONG)msg->msg_iov[i].iov_len;
    }

    sent = 0;

    rc = WSASendTo((SOCKET)c->fd, wbuf, (DWORD)count, &sent, 0, (struct sockaddr *)msg->msg_name,
                   (int)msg->msg_namelen, NULL, NULL);

    if (rc == SOCKET_ERROR) {
        err = s3_socket_errno;

        switch (err) {

        case S3_EAGAIN:
            s3_log_debug0(S3_LOG_DEBUG_EVENT, c->log, err, "WSASendTo() not ready");
            return (ssize_t)S3_AGAIN;

        case S3_EMSGSIZE:

            /*
             * the datagram is too large for the path; returned instead
             * of an error, the same contract as the unix s3_sendmsg()
             */

            s3_log_debug0(S3_LOG_DEBUG_EVENT, c->log, err, "WSASendTo() datagram too large");
            return (ssize_t)S3_DECLINED;

        default:
            c->write->error = 1;
            s3_log_error(S3_LOG_ERR, c->log, err, "WSASendTo() failed");
            return (ssize_t)S3_ERROR;
        }
    }

    return (ssize_t)sent;
}

static s3_chain_t *
s3_chain_update_sent(s3_chain_t *in, off_t sent)
{
    off_t size;

    for (; in; in = in->next) {

        if (s3_buf_special(in->buf)) {
            continue;
        }

        if (sent == 0) {
            break;
        }

        size = s3_buf_size(in->buf);

        if (sent >= size) {
            sent -= size;
            in->buf->pos = in->buf->last;
            in->buf->file_pos = in->buf->file_last;
            continue;
        }

        in->buf->pos += sent;
        in->buf->file_pos += sent;

        break;
    }

    return in;
}

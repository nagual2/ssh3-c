/*
 * Copyright (C) 2026 the ssh3-c authors
 */

#include <s3_core.h>

#include <s3_udp_buffers.h>

#include <sys/socket.h>

/* the buffer sizes of the quic carrier sockets: the receive window
 * carries the burst the peer sends inside one pump pass, the send
 * window the mirror */

#define S3_UDP_RCVBUF 4194304
#define S3_UDP_SNDBUF 1048576

void
s3_udp_buffers(s3_fd_t fd)
{
    int size;

    size = S3_UDP_RCVBUF;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, (const void *)&size, sizeof(size));

    size = S3_UDP_SNDBUF;
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDBUF, (const void *)&size, sizeof(size));
}

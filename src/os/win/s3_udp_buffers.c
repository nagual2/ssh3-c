/*
 * Copyright (C) 2026 the ssh3-c authors
 */

#include <s3_core.h>

#include <s3_udp_buffers.h>

#include <winsock2.h>
#include <ws2tcpip.h>

/* the buffer sizes of the quic carrier sockets: the receive window
 * carries the burst the peer sends inside one pump pass, the send
 * window the mirror - the windows defaults (the 64 K rcvbuf) drop
 * the 64 K datagrams */

#define S3_UDP_RCVBUF 4194304
#define S3_UDP_SNDBUF 1048576

void
s3_udp_buffers(s3_fd_t fd)
{
    DWORD size;

    size = S3_UDP_RCVBUF;
    (void)setsockopt((SOCKET)fd, SOL_SOCKET, SO_RCVBUF, (const char *)&size, sizeof(size));

    size = S3_UDP_SNDBUF;
    (void)setsockopt((SOCKET)fd, SOL_SOCKET, SO_SNDBUF, (const char *)&size, sizeof(size));
}

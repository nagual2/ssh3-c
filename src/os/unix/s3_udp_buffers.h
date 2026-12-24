/*
 * Copyright (C) 2026 the ssh3-c authors
 */

#ifndef _S3_UDP_BUFFERS_H_INCLUDED_
#define _S3_UDP_BUFFERS_H_INCLUDED_

#include <s3_core.h>

/*
 * the udp socket buffer sizing of the datagram transports: the
 * platform defaults drop the big datagrams (the windows rcvbuf rides
 * 64 K against the 64 K datagrams of the big-datagram legs) - the
 * sizes ride best-effort, the setsockopt refusals stay silent
 */

void s3_udp_buffers(s3_fd_t fd);

#endif /* _S3_UDP_BUFFERS_H_INCLUDED_ */

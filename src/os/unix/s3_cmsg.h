/*
 * Copyright (C) Nginx, Inc.
 * Copyright (C) 2026 the ssh3-c authors
 */

#ifndef _S3_CMSG_H_INCLUDED_
#define _S3_CMSG_H_INCLUDED_

#include <sys/socket.h>
#include <netinet/in.h>

#include <s3_base.h>

/*
 * the local address ancillary data of the reference
 * (NGX_HAVE_ADDRINFO_CMSG); the CMake build defines the macro when
 * IP_PKTINFO/IPV6_RECVPKTINFO are available (porting map 4.5.11)
 */
#if (S3_HAVE_ADDRINFO_CMSG)

typedef struct {
    struct in_pktinfo pktinfo;
#if defined(IPV6_RECVPKTINFO)
    struct in6_pktinfo pktinfo6;
#endif
} s3_addrinfo_t;

/*
 * reads the received packet local address into sockaddr and returns
 * the consumed control data size (0 when the cmsg is a different one)
 */
size_t s3_get_srcaddr_cmsg(struct cmsghdr *cmsg, struct sockaddr *sockaddr);

/*
 * writes sockaddr into the control data and returns the size to add
 * to msg_controllen (0 when the address family is not supported); the
 * level and the type of the control message are set here
 */
size_t s3_set_srcaddr_cmsg(struct cmsghdr *cmsg, struct sockaddr *sockaddr);

/*
 * enables the local address ancillary data of a wildcard datagram
 * socket (a no-op for a socket bound to a specific address); without
 * it the kernel never delivers the pktinfo control message
 */
s3_int_t s3_enable_pktinfo(int fd, struct sockaddr *sockaddr);

#endif /* S3_HAVE_ADDRINFO_CMSG */

/*
 * enables the errqueue of a datagram socket (the fast close, the
 * wave 18): the ICMP errors of the sent datagrams deliver with the
 * option on, the listener drain closes the dead peer connections; a
 * no-op where the platform has no IP_RECVERR
 */
s3_int_t s3_enable_recverr(int fd, struct sockaddr *sockaddr);

/*
 * the classification of one errqueue record (the wave 18 refinement):
 * the PTB record shrinks the probe ceiling of the offending path
 * (RFC 9000, 14.3 - the connection lives), the dead record keeps the
 * fast close, the unknown record parses into nothing and rides the
 * caller default
 */

#if defined(MSG_ERRQUEUE) && defined(__linux__)

typedef enum { S3_UDP_ERR_UNKNOWN = 0, S3_UDP_ERR_PTB, S3_UDP_ERR_DEAD } s3_udp_err_class_t;

typedef struct {
    s3_udp_err_class_t cls;
    int                family; /* the offending datagram family, 0 when absent */
    size_t             mtu;    /* the reported IP-level MTU of a PTB, 0 when absent */
} s3_udp_err_info_t;

/*
 * classifies one errqueue record: ctrl/ctrl_len ride the control data
 * of the MSG_ERRQUEUE recvmsg() (the kernel sock_extended_err), the
 * v4 PTB is the frag-needed destination-unreachable, the v6 one is
 * the packet-too-big type
 */
void s3_udp_err_parse(u_char *ctrl, size_t ctrl_len, s3_udp_err_info_t *ei);

#endif /* MSG_ERRQUEUE && __linux__ */

#endif /* _S3_CMSG_H_INCLUDED_ */

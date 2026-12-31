/*
 * Copyright (C) Nginx, Inc.
 * Copyright (C) 2026 the ssh3-c authors
 */

#include <arpa/inet.h>

#include <s3_cmsg.h>

#if (S3_HAVE_ADDRINFO_CMSG)

size_t
s3_get_srcaddr_cmsg(struct cmsghdr *cmsg, struct sockaddr *sockaddr)
{
#if defined(IPV6_RECVPKTINFO)
    struct in6_pktinfo  *pktinfo6;
    struct sockaddr_in6 *sin6;
#endif
    struct in_pktinfo  *pktinfo;
    struct sockaddr_in *sin;

    if (cmsg->cmsg_level == SOL_IP && cmsg->cmsg_type == IP_PKTINFO &&
        sockaddr->sa_family == AF_INET) {
        pktinfo = (struct in_pktinfo *)CMSG_DATA(cmsg);

        sin = (struct sockaddr_in *)sockaddr;
        sin->sin_addr = pktinfo->ipi_addr;

        return CMSG_SPACE(sizeof(struct in_pktinfo));
    }

#if defined(IPV6_RECVPKTINFO)

    if (cmsg->cmsg_level == SOL_IPV6 && cmsg->cmsg_type == IPV6_PKTINFO &&
        sockaddr->sa_family == AF_INET6) {
        pktinfo6 = (struct in6_pktinfo *)CMSG_DATA(cmsg);

        sin6 = (struct sockaddr_in6 *)sockaddr;
        sin6->sin6_addr = pktinfo6->ipi6_addr;

        return CMSG_SPACE(sizeof(struct in6_pktinfo));
    }

#endif

    (void)sockaddr;

    return 0;
}

size_t
s3_set_srcaddr_cmsg(struct cmsghdr *cmsg, struct sockaddr *sockaddr)
{
#if defined(IPV6_RECVPKTINFO)
    struct in6_pktinfo  *pktinfo6;
    struct sockaddr_in6 *sin6;
#endif
    struct in_pktinfo  *pktinfo;
    struct sockaddr_in *sin;

    /*
     * the family of the local address decides the control message, and
     * the level and the type are set here: the caller only reserves
     * the space (the reference decides the same way, the level and
     * the type are its own, src/os/unix/ngx_udp_sendmsg_chain.c)
     */

    if (sockaddr->sa_family == AF_INET) {
        sin = (struct sockaddr_in *)sockaddr;

        cmsg->cmsg_level = SOL_IP;
        cmsg->cmsg_type = IP_PKTINFO;
        cmsg->cmsg_len = CMSG_LEN(sizeof(struct in_pktinfo));
        pktinfo = (struct in_pktinfo *)CMSG_DATA(cmsg);

        s3_memzero(pktinfo, sizeof(struct in_pktinfo));
        pktinfo->ipi_spec_dst = sin->sin_addr;

        return CMSG_SPACE(sizeof(struct in_pktinfo));
    }

#if defined(IPV6_RECVPKTINFO)

    if (sockaddr->sa_family == AF_INET6) {
        sin6 = (struct sockaddr_in6 *)sockaddr;

        cmsg->cmsg_level = SOL_IPV6;
        cmsg->cmsg_type = IPV6_PKTINFO;
        cmsg->cmsg_len = CMSG_LEN(sizeof(struct in6_pktinfo));
        pktinfo6 = (struct in6_pktinfo *)CMSG_DATA(cmsg);

        s3_memzero(pktinfo6, sizeof(struct in6_pktinfo));
        pktinfo6->ipi6_addr = sin6->sin6_addr;
        pktinfo6->ipi6_ifindex = sin6->sin6_scope_id;

        return CMSG_SPACE(sizeof(struct in6_pktinfo));
    }

#endif

    (void)cmsg;

    return 0;
}

s3_int_t
s3_enable_pktinfo(int fd, struct sockaddr *sockaddr)
{
    int value;

    /*
     * the local address ancillary data of a wildcard datagram socket:
     * without the option the kernel never delivers the pktinfo control
     * message and the local address of a packet stays unknown (the
     * reference sets the option in the listening socket setup,
     * src/core/ngx_connection.c)
     */

    value = 1;

    if (sockaddr->sa_family == AF_INET) {

        struct sockaddr_in *sin = (struct sockaddr_in *)sockaddr;

        if (sin->sin_addr.s_addr != htonl(INADDR_ANY)) {
            /* not a wildcard: the local address is known already */
            return S3_OK;
        }

        if (setsockopt(fd, SOL_IP, IP_PKTINFO, &value, sizeof(value)) == -1) {
            return S3_ERROR;
        }

        return S3_OK;
    }

#if defined(IPV6_RECVPKTINFO)

    if (sockaddr->sa_family == AF_INET6) {

        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)sockaddr;

        if (!IN6_IS_ADDR_UNSPECIFIED(&sin6->sin6_addr)) {
            /* not a wildcard: the local address is known already */
            return S3_OK;
        }

        if (setsockopt(fd, SOL_IPV6, IPV6_RECVPKTINFO, &value, sizeof(value)) == -1) {
            return S3_ERROR;
        }

        return S3_OK;
    }

#endif

    return S3_OK;
}

#endif /* S3_HAVE_ADDRINFO_CMSG */

s3_int_t
s3_enable_recverr(int fd, struct sockaddr *sockaddr)
{
    int value = 1;

    /*
     * the errqueue of the fast close (the wave 18): the kernel
     * delivers the ICMP errors of the sent datagrams only with the
     * option on, the listener drain reads them via MSG_ERRQUEUE and
     * closes the connection of the dead peer before the retransmit
     * timeout burns the parked session output
     */

#if defined(IP_RECVERR) && defined(IPV6_RECVERR)

    if (sockaddr->sa_family == AF_INET) {
        if (setsockopt(fd, SOL_IP, IP_RECVERR, &value, sizeof(value)) == -1) {
            return S3_ERROR;
        }

        return S3_OK;
    }

    if (sockaddr->sa_family == AF_INET6) {
        if (setsockopt(fd, SOL_IPV6, IPV6_RECVERR, &value, sizeof(value)) == -1) {
            return S3_ERROR;
        }

        return S3_OK;
    }

#else

    (void)fd;
    (void)value;

#endif

    (void)sockaddr;

    return S3_OK;
}

/*
 * the errqueue classification (the wave 18 refinement): the kernel
 * delivers one sock_extended_err per failed datagram, the ICMP shapes
 * carry the type and the code of the report
 */

#if defined(MSG_ERRQUEUE) && defined(__linux__)
#include <linux/errqueue.h>

void
s3_udp_err_parse(u_char *ctrl, size_t ctrl_len, s3_udp_err_info_t *ei)
{
    struct msghdr             mh;
    struct cmsghdr           *cmsg;
    struct sock_extended_err *ee;

    s3_memzero(ei, sizeof(s3_udp_err_info_t));

    s3_memzero(&mh, sizeof(mh));
    mh.msg_control = ctrl;
    mh.msg_controllen = ctrl_len;

    for (cmsg = CMSG_FIRSTHDR(&mh); cmsg != NULL; cmsg = CMSG_NXTHDR(&mh, cmsg)) {

        if (cmsg->cmsg_level == SOL_IP && cmsg->cmsg_type == IP_RECVERR &&
            cmsg->cmsg_len >= CMSG_LEN(sizeof(struct sock_extended_err))) {

            ee = (struct sock_extended_err *)CMSG_DATA(cmsg);

            if (ee->ee_origin == SO_EE_ORIGIN_ICMP && ee->ee_type == 3 && ee->ee_code == 4) {

                /* the destination-unreachable / frag-needed: the
                 * datagram exceeded a hop PMTU, the ee_info carries
                 * the reported packet size (the header included) */

                ei->cls = S3_UDP_ERR_PTB;
                ei->family = AF_INET;
                ei->mtu = ee->ee_info;

            } else {

                ei->cls = S3_UDP_ERR_DEAD;
                ei->family = AF_INET;
            }

            return;
        }

        if (cmsg->cmsg_level == SOL_IPV6 && cmsg->cmsg_type == IPV6_RECVERR &&
            cmsg->cmsg_len >= CMSG_LEN(sizeof(struct sock_extended_err))) {

            ee = (struct sock_extended_err *)CMSG_DATA(cmsg);

            if (ee->ee_origin == SO_EE_ORIGIN_ICMP6 && ee->ee_type == 2) {

                /* the packet-too-big: the same PTB shape of IPv6 */

                ei->cls = S3_UDP_ERR_PTB;
                ei->family = AF_INET6;
                ei->mtu = ee->ee_info;

            } else {

                ei->cls = S3_UDP_ERR_DEAD;
                ei->family = AF_INET6;
            }

            return;
        }
    }
}

#endif /* MSG_ERRQUEUE && __linux__ */

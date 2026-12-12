/*
 * Copyright (C) 2026 the ssh3-c authors
 */

#ifndef _S3_HTTPS_FETCH_H_INCLUDED_
#define _S3_HTTPS_FETCH_H_INCLUDED_

#include <openssl/x509.h>

#include <s3_base.h>
#include <s3_str.h>

#if (S3_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <sys/socket.h>
#endif

/*
 * the minimal HTTP/1.1 client of the OIDC layer: one blocking
 * request/response over an OpenSSL BIO (https://) or a plain socket
 * (http://, the loopback test issuers), Connection: close, no
 * redirects, no chunked responses (the OIDC endpoints answer
 * Content-Length bodies); no curl/libcurl in the product
 */

/*
 * url:            "https://host[:port]/path" or "http://..."
 * method:         "GET" or "POST"
 * body:           the request body view, NULL for GET
 * content_type:   the entity header for a body, NULL defaults to
 *                 application/x-www-form-urlencoded
 * ca_file:        the PEM trust store for the https peer, NULL
 *                 disables the peer verification (the loopback test
 *                 issuers ship a self-signed certificate)
 * status:         the response status code, may be NULL
 * response:       S3_OK fills the view over an s3_alloc()ed buffer,
 *                 the caller s3_free()s response->data; S3_ERROR on
 *                 any transport, TLS or HTTP framing failure
 */

s3_int_t s3_https_fetch(const char *url, const char *method, const s3_str_t *body,
                        const char *content_type, const char *ca_file, unsigned *status,
                        s3_str_t *response);

/*
 * the timeout twin: the same one blocking request, the socket timeout
 * of one phase (connect, handshake, read) rides the caller - the AIA
 * chase passes the 5s per-fetch cap of the canon there, the OIDC
 * callers keep the s3_https_fetch default
 */

s3_int_t s3_https_fetch_to(const char *url, const char *method, const s3_str_t *body,
                           const char *content_type, const char *ca_file, unsigned timeout_sec,
                           unsigned *status, s3_str_t *response);

/*
 * the chase transport of the AIA walk: the same one GET, with the
 * dials bound to the vetted resolver answers of the policy pass
 * (addrs NULL or empty - the fetcher resolves the host itself, the
 * stock shape of the callers without the policy pass: the second
 * resolution would reopen the rebinding window the vet closed) and
 * the https peer verified against the store (NULL - the OpenSSL
 * default verify paths; plain http dials ride without TLS).  The
 * store rides one up_ref per dial, the response shape is the fetch
 * one
 */

s3_int_t s3_https_fetch_chase(const char *url, unsigned timeout_sec,
                              const struct sockaddr_storage *addrs, size_t n_addr,
                              X509_STORE *store, unsigned *status, s3_str_t *response);

/*
 * the socket timeout pair of the fetch (the SO_RCVTIMEO and the
 * SO_SNDTIMEO of one connected socket) in the platform units - the
 * timeval of the seconds on the unix, the dword of the milliseconds
 * on the winsock (the SSHFP rule; the flat timeval of the first cut
 * rode the little-endian tv_sec into the winsock read as 5
 * MILLISECONDS and every WAN handshake of the windows fetch died in
 * the read).  sec is the caller-shaped cap of one phase
 */

void s3_https_socket_timeouts(int fd, long sec);

#endif /* _S3_HTTPS_FETCH_H_INCLUDED_ */

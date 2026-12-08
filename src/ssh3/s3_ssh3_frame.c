/*
 * Copyright (C) 2026 the ssh3-c authors
 *
 * the channel data frame: the plain form (94) and the compressed form
 * (192, PLAN.md 9, B8)
 */

#include <s3_core.h>

#include <string.h>

#include <s3_ssh3_channel.h>
#include <s3_ssh3_compress.h>
#include <s3_ssh3_frame.h>
#include <s3_ssh3_message.h>
#include <s3_ssh3_wire.h>

/*
 * the header room the compressed frame reserves before the payload:
 * the type (two bytes), the algorithm (one) and the string length (up
 * to five) - the length of the compressed payload never crosses the
 * channel packet limit, so the varint of the length takes four bytes
 */

#define S3_SSH3_FRAME_COMPRESSED_ROOM 16

s3_int_t
s3_ssh3_frame_data_build(u_char *buf, size_t cap, size_t *frame_len, s3_ssh3_compress_ctx_t *ctx,
                         const u_char *payload, size_t payload_len, size_t *wire_len)
{
    size_t   plain_len;
    size_t   bound;
    size_t   packed_len = 0;
    u_char  *p;
    uint32_t algorithm = s3_ssh3_compress_ctx_algorithm(ctx);

    plain_len = s3_ssh3_varint_size(S3_SSH3_MSG_CHANNEL_DATA) + s3_ssh3_sshstring_size(payload_len);

    if (algorithm == S3_SSH3_COMPRESS_NONE || plain_len > cap) {
        goto plain;
    }

    bound = s3_ssh3_compress_bound(algorithm, payload_len);

    if (bound == 0 || bound + S3_SSH3_FRAME_COMPRESSED_ROOM > cap) {
        goto plain;
    }

    if (s3_ssh3_compress_ctx_encode(ctx, buf + S3_SSH3_FRAME_COMPRESSED_ROOM,
                                    cap - S3_SSH3_FRAME_COMPRESSED_ROOM, &packed_len, payload,
                                    payload_len) != S3_OK) {
        goto plain;
    }

    /* the cutoff: the compressed form that is not smaller travels as
     * the plain frame (the ZFS fast levels) */

    if (packed_len >= payload_len) {
        goto plain;
    }

    p = buf;
    p = (u_char *)s3_ssh3_encode_varint(p, S3_SSH3_MSG_CHANNEL_DATA_COMPRESSED);
    p = (u_char *)s3_ssh3_encode_varint(p, algorithm);
    p = (u_char *)s3_ssh3_encode_varint(p, packed_len);

    memmove(p, buf + S3_SSH3_FRAME_COMPRESSED_ROOM, packed_len);

    *frame_len = (size_t)(p - buf) + packed_len;

    if (wire_len != NULL) {
        *wire_len = packed_len;
    }

    return S3_OK;

plain:

    if (plain_len > cap) {
        return S3_ERROR;
    }

    p = buf;
    p = (u_char *)s3_ssh3_encode_varint(p, S3_SSH3_MSG_CHANNEL_DATA);
    p = (u_char *)s3_ssh3_encode_varint(p, payload_len);
    s3_memcpy(p, payload, payload_len);

    *frame_len = plain_len;

    if (wire_len != NULL) {
        *wire_len = payload_len;
    }

    return S3_OK;
}

s3_int_t
s3_ssh3_frame_data_parse(const u_char **pos, const u_char *end, uint64_t type, uint32_t decode_mask,
                         s3_ssh3_compress_ctx_t *ctx, u_char *scratch, size_t scratch_cap,
                         s3_str_t *payload)
{
    if (type == S3_SSH3_MSG_CHANNEL_DATA) {

        s3_ssh3_msg_data_t data;

        if (s3_ssh3_msg_parse_data(pos, end, &data) != S3_OK) {
            return S3_ERROR;
        }

        *payload = data.data;

        return S3_OK;
    }

    if (type == S3_SSH3_MSG_CHANNEL_DATA_COMPRESSED) {

        s3_ssh3_msg_compressed_data_t msg;
        size_t                        plain_len = 0;
        uint32_t                      algorithm;
        s3_int_t                      rc;

        if (s3_ssh3_msg_parse_compressed_data(pos, end, &msg) != S3_OK) {
            return S3_ERROR;
        }

        /*
         * the fail-closed gate of the audit fix wave: a compressed
         * frame is a protocol violation unless THIS side announced
         * the codec - the sender picks any codec of the receiver's
         * announcement, so the wire id must sit in the announced mask
         * (an unknown id and an id past 32 bits refuse before the
         * truncation, SPEC-wire.md 15.2).  a side that announced
         * nothing (the mask of zero, the build without codecs)
         * refuses every compressed frame
         */

        algorithm = (uint32_t)msg.algorithm;

        if (msg.algorithm != (uint64_t)algorithm ||
            (s3_ssh3_compress_bit(algorithm) & decode_mask) == 0) {
            return S3_DECLINED;
        }

        if (scratch == NULL) {
            return S3_DECLINED;
        }

        /* the context is the fast path of the expected codec: a legal
         * but unexpected id (the sender pinned another common codec)
         * decodes through the one-shot form */

        if (ctx != NULL && algorithm == s3_ssh3_compress_ctx_algorithm(ctx)) {
            rc = s3_ssh3_compress_ctx_decode(ctx, scratch, scratch_cap, &plain_len, msg.data.data,
                                             msg.data.len);
        } else {
            rc = s3_ssh3_compress_decode(scratch, scratch_cap, &plain_len, algorithm, msg.data.data,
                                         msg.data.len);
        }

        if (rc != S3_OK) {
            /* the frame is whole but the payload does not decode: a
             * protocol violation, not a partial frame */

            return S3_DECLINED;
        }

        payload->data = scratch;
        payload->len = plain_len;

        return S3_OK;
    }

    return S3_ERROR;
}

/* the h3 HEADERS frame type of the CONNECT envelope (src/h3 defines
 * the value; the ssh3 layer only carries the capacity arithmetic) */

#define S3_SSH3_FRAME_HEADERS_TYPE 0x1

size_t
s3_ssh3_frame_headers_overhead(size_t sec_len)
{
    /* the type varint 0x01 is always the 1-byte form, the length
     * rides the RFC 9000 varint */

    return s3_ssh3_varint_size(S3_SSH3_FRAME_HEADERS_TYPE) + s3_ssh3_varint_size(sec_len);
}

s3_int_t
s3_ssh3_frame_headers_fits(size_t sec_len, size_t cap)
{
    size_t overhead = s3_ssh3_frame_headers_overhead(sec_len);

    if (overhead > cap || sec_len > cap - overhead) {
        return S3_DECLINED;
    }

    return S3_OK;
}

size_t
s3_ssh3_frame_data_chunk(uint64_t max_packet_size, size_t pending, size_t frame_cap)
{
    size_t chunk;

    /* the advertisement rides the channel bounds first (the F-1
     * clamp of the chunk rule), the pending count caps it to the
     * bytes in hand */

    chunk = s3_ssh3_channel_chunk_size(max_packet_size, 0);

    if (chunk > pending) {
        chunk = pending;
    }

    /* the frame capacity is the hard bound: the chunk shrinks until
     * the plain 94 frame - the type varint, the length varint and
     * the payload - fits it; a shrinking chunk may shrink its own
     * length varint, so the room recomputes per step */

    while (chunk > 0) {

        size_t overhead =
            s3_ssh3_varint_size(S3_SSH3_MSG_CHANNEL_DATA) + s3_ssh3_varint_size(chunk);
        size_t room = frame_cap > overhead ? frame_cap - overhead : 0;

        if (chunk <= room) {
            break;
        }

        chunk = room;
    }

    return chunk;
}

/*
 * Copyright (C) 2026 the ssh3-c authors
 *
 * the frame capacity rules of the audit wave: the HEADERS envelope of
 * the CONNECT request (the C-45 stack frame) and the largest data
 * chunk a frame buffer carries (the C-24/C-54 pumps)
 */

#include <s3_core.h>

#include <s3_h3.h>

#include <s3_ssh3_channel.h>
#include <s3_ssh3_frame.h>
#include <s3_ssh3_message.h>
#include <s3_ssh3_wire.h>

#include "s3_test.h"

static int
s3_test_headers_overhead(void)
{
    size_t sec;

    /* the type varint 0x01 is always the 1-byte form, the length
     * rides the RFC 9000 varint - the same bytes the h3 encoder
     * writes, so the overhead must match the real encoder at every
     * varint boundary */

    for (sec = 0; sec <= 200; sec++) {
        S3_ASSERT(s3_ssh3_frame_headers_overhead(sec) ==
                  1 + (size_t)s3_h3_encode_varlen_int(NULL, sec));
    }

    S3_ASSERT(s3_ssh3_frame_headers_overhead(16383) == 3);
    S3_ASSERT(s3_ssh3_frame_headers_overhead(16384) == 5);
    S3_ASSERT(s3_ssh3_frame_headers_overhead((1u << 30) - 1) == 5);
    S3_ASSERT(s3_ssh3_frame_headers_overhead(1u << 30) == 9);

    return s3_test_failures;
}

static int
s3_test_headers_fits(void)
{
    /* the C-45 rule: the CONNECT envelope of the ~8.2 KiB OIDC
     * bearer refuses the 1024-byte stack frame, the ordinary section
     * fits it; the exact-fit boundary rides both ways */

    S3_ASSERT(s3_ssh3_frame_headers_fits(8200, 1024) != S3_OK);
    S3_ASSERT(s3_ssh3_frame_headers_fits(900, 1024) == S3_OK);

    S3_ASSERT(s3_ssh3_frame_headers_fits(0, 2) == S3_OK);
    S3_ASSERT(s3_ssh3_frame_headers_fits(0, 1) != S3_OK);
    S3_ASSERT(s3_ssh3_frame_headers_fits(61, 63) == S3_OK);
    S3_ASSERT(s3_ssh3_frame_headers_fits(61, 62) != S3_OK);
    S3_ASSERT(s3_ssh3_frame_headers_fits(16381, 16384) == S3_OK);
    S3_ASSERT(s3_ssh3_frame_headers_fits(16381, 16383) != S3_OK);

    /* the rule and the overhead agree: the cap carries the envelope
     * exactly when it carries overhead + the section */

    S3_ASSERT(s3_ssh3_frame_headers_fits(8200, s3_ssh3_frame_headers_overhead(8200) + 8200) ==
              S3_OK);
    S3_ASSERT(s3_ssh3_frame_headers_fits(8200, s3_ssh3_frame_headers_overhead(8200) + 8199) !=
              S3_OK);

    return s3_test_failures;
}

static int
s3_test_data_chunk(void)
{
    static const struct {
        uint64_t mps;
        size_t   pending;
        size_t   cap;
        size_t   chunk;
    } vec[] = {
        /* the conforming advertisement rides the channel rule, the
         * pending bounds it below, zero pending rides nothing */

        {30000, 65536, 33000, 29997},
        {30000, 100, 33000, 100},
        {30000, 0, 33000, 0},

        /* the hostile advertisement (the C-24 shape): the peer
         * announces the 16 MiB ceiling, the pending rides the 256 KiB
         * receive buffer, the 33000 frame bounds the chunk (the
         * length varint of the shrunk chunk keeps the 4-byte form) */

        {S3_SSH3_CHANNEL_MAX_PACKET_LIMIT, 256 * 1024, 33000, 32994},
        {S3_SSH3_CHANNEL_MAX_PACKET_LIMIT, 16384, 16381, 16375},

        /* the tiny caps: the varint of the chunk itself re-shrinks
         * the room (the loop), the exact-fit boundary rides, the
         * 3-byte buffer carries nothing (the envelope alone) */

        {30000, 1000, 4, 0},
        {4096, 1, 4, 1},
        {4096, 1000, 3, 0},
    };

    size_t i;

    for (i = 0; i < sizeof(vec) / sizeof(vec[0]); i++) {
        S3_ASSERT(s3_ssh3_frame_data_chunk(vec[i].mps, vec[i].pending, vec[i].cap) == vec[i].chunk);
    }

    return s3_test_failures;
}

static int
s3_test_data_chunk_fits_builder(void)
{
    static u_char payload[256 * 1024];
    u_char        buf[33000];
    size_t        cap, frame_len, chunk, wire_len, i;

    for (i = 0; i < sizeof(payload); i++) {
        payload[i] = (u_char)(i * 7 + 3);
    }

    /* every chunk the helper returns builds whole inside its cap:
     * the pumps ride the builder behind the clamp, the builder
     * refusal would mean the clamp lost the envelope */

    for (cap = 3; cap <= 33000; cap = cap * 2 + 1) {

        chunk = s3_ssh3_frame_data_chunk(S3_SSH3_CHANNEL_MAX_PACKET_LIMIT, sizeof(payload), cap);

        if (chunk == 0) {
            S3_ASSERT(cap < 4);
            continue;
        }

        S3_ASSERT(s3_ssh3_frame_data_build(buf, cap, &frame_len, NULL, payload, chunk, &wire_len) ==
                  S3_OK);
        S3_ASSERT(frame_len == s3_ssh3_varint_size(S3_SSH3_MSG_CHANNEL_DATA) +
                                   s3_ssh3_varint_size(chunk) + chunk);
        S3_ASSERT(frame_len <= cap);
        S3_ASSERT(wire_len == chunk);
    }

    return s3_test_failures;
}

static int
s3_test_ssh3_frame(void)
{
    (void)s3_test_headers_overhead();
    (void)s3_test_headers_fits();
    (void)s3_test_data_chunk();
    (void)s3_test_data_chunk_fits_builder();

    return s3_test_failures;
}

S3_TEST_MAIN(s3_test_ssh3_frame)

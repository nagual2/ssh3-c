# PASS-5 line-by-line review — part 3 of 7 (`src/event/quic` entire tree, minus `s3_ssl.{c,h}`)

Reviewer: engineer. Baseline: branch `review/pass5-line-review` = `origin/main` **880a48a** (`v0.5.16`),
clean tree. REPORT-ONLY — no code changes, no GitHub ops, no PRs.

Scope of this file: **all** of `src/event/quic/` except `s3_ssl.{c,h}` (covered in part 1):
`s3_quic.c`, `s3_quic_transport.c`, `s3_quic_streams.c`, `s3_quic_output.c`, `s3_quic_ack.c`,
`s3_quic_protection.c`, `s3_quic_ssl.c`, `s3_quic_connid.c`, `s3_quic_migration.c`,
`s3_quic_tokens.c`, `s3_quic_frames.c` and every `s3_quic_*.h` (16 630 lines total, 15 202 in scope).

Severity: **P0** exploitable memory-safety / auth bypass · **P1** remotely reachable DoS or
trust/key-material weakness · **P2** hardening / local-only / correctness · **obs** observation, no
action demanded. Findings already covered in part 1 (`s3_ssl.c`) and part 2 (`src/h3`, `src/core`) are
not re-flagged; where this part touches them it only records the cross-reference.

Method: every listed file read in full, in order, against RFC 9000/9001/9002/9221 and RFC 9438
(CUBIC); the pass-3 residuals (I3-5, I3-6, §11.5, §13.2, §13.3) re-checked at their code sites against
today's `main`. No new tooling was run: the 48/48 ctest baseline established for part 1 stands, and
this part is a reading review (see §11 for what was and was not executed).

---

## 0. Headline

**No P0 and no P1 found in this part.** The packet-protection, header-protection, PN-decoding, CID,
ACK-arithmetic and flow-control paths are a faithful and, as far as line-by-line reading reaches,
correct port of the nginx reference, including the places where the reference itself is loose. What is
left is hardening: three places where an interface contract is enforced by the caller only (§1.1, §1.2,
§2.1), one spec-conformance gap that has no safety effect (§2.2, duplicate transport parameters), and a
set of observations about single-threaded-only staging buffers and interop edges.

Two pass-3 residuals are **closed as fixed** (I3-6, and the `initial_max_streams_*` half of §11.5);
the rest are **re-stated as still open** with today's line numbers (§10).

---

## 1. `src/event/quic/s3_quic_protection.c` (+ `s3_quic_protection.h`) — AEAD, HP, key schedule

Read in full (1 085 + 118 lines). The layout is the nginx one: one `EVP_CIPHER_CTX` per
(level, direction) for AEAD plus a second one for header protection, secrets/IV/HP key stored as
fixed-size `s3_quic_md_t`/`s3_quic_iv_t`.

### 1.1 P2 — `s3_quic_crypto_common()` subtracts the tag length without checking the input length

`s3_quic_protection.c:407-431`:

```c
static s3_int_t
s3_quic_crypto_common(s3_quic_secret_t *s, s3_str_t *out, const u_char *nonce, s3_str_t *in,
                      s3_str_t *ad, s3_log_t *log)
{
    ...
    if (enc == 0) {
        in->len -= S3_QUIC_TAG_LEN;
```

`in->len` is `size_t`; on the decrypt direction the tag is stripped by **subtraction**, with no
`in->len >= S3_QUIC_TAG_LEN` test in this function. Today the only caller is `s3_quic_decrypt()`,
which has already rejected `len < S3_QUIC_TAG_LEN + 4` (`:988-990`), so the subtraction cannot
underflow on the live path. But `s3_quic_crypto_open()`/`s3_quic_crypto_seal()` are **exported on
purpose** — the header says so at `s3_quic_protection.h:107-112` ("the reference keeps
`ngx_quic_crypto_open()` static; ssh3-c exposes it for the unit tests and the future ssl layer") — and
a caller that hands them a 0–15-byte `in` gets `in->len = 2^64 - k`, which is then passed straight to
`EVP_CipherUpdate(ctx, out->data, &len, in->data, in->len)` (`:444`): an out-of-bounds read of
essentially unbounded length, into `out->data` (the caller's buffer) — a straight heap over-read and
over-write of `out`.

Impact: unreachable in-tree today, reachable by any embedder or test that uses the documented public
seam. Two lines (`if (enc == 0 && in->len < S3_QUIC_TAG_LEN) return S3_ERROR;`, or a length argument)
remove the class permanently.

### 1.2 P2 — `s3_quic_create_packet()`'s HP sample bound is the caller's, not the function's

`s3_quic_protection.c:791-794`:

```c
    sample = &out.data[4 - pkt->num_len];
    if (s3_quic_crypto_hp(secret, mask, sample, pkt->log) != S3_OK) {
```

The HP cipher is ChaCha20 or AES-CTR used with `sample` as the 16-byte counter block
(`s3_quic_crypto_hp()`, `:503-529`: `EVP_EncryptInit_ex(ctx, NULL, NULL, NULL, in)`), so the sample
read is **16 bytes** at `out.data + (4 - num_len)`. `out.len = pkt->payload.len + S3_QUIC_TAG_LEN`
(`:775`), hence the requirement is `pkt->payload.len >= 4 - num_len`. That invariant is held by both
producers — `s3_quic_output_packet()` (`s3_quic_output.c:674-675`,
`min_payload = s3_max(min_payload, pad)`), and `s3_quic_frame_sendto()` (`s3_quic_output.c:1414-1424`,
which additionally floors at `20 - num_len`) — but nothing in `s3_quic_encrypt()` states or checks it,
and `s3_quic_encrypt()` is also exported. A short payload (or a future caller that forgets the pad)
turns into a 4–19-byte frame read past `out.data` into whatever follows the output buffer.

Both §1.1 and §1.2 are the same shape: **an internal invariant that the exported entry points do not
assert.** Not exploitable as the tree stands.

### 1.3 obs — two copies of the same HKDF-Expand prefix, only one of them bounds-checked

`s3_quic_protection.c:236-257` (`s3_quic_hkdf_expand`, used by every key derivation) writes
`info[0..2]`, copies the label at `&info[3]` and terminates it, into `uint8_t info[20]`, computing
`info_len = 2 + 1 + h->label_len + 1`; there is **no** `info_len <= sizeof(info)` check. The sibling
`s3_quic_derive_key()` (`:852-892`) builds the identical structure and does check it (`:878-881`).
Every in-tree label is ≤ 13 bytes (`"tls13 client in"` 15 → info_len 19; `"tls13 quic ku"` 13 → 17;
`"tls13 quic hp"` 13 → 17; a session-ticket label would be the first to break it), so the missing
check is dormant — but the stricter copy is the *stateless-reset/token* path while the *key schedule*
is the loose one, which is the wrong way round. `info[1] = h->out_len` also truncates a `size_t` to a
byte; out_len is always 12/16/32/48 here.

### 1.4 obs — operator precedence in the PN write-back (inherited, benign)

`s3_quic_protection.c:1042-1044`:

```c
    do {
        ad.data[ad.len - pnl] = pn >> (8 * (pnl - 1)) % 256;
    } while (--pnl);
```

`%` binds tighter than `>>`, so this is `pn >> ((8 * (pnl - 1)) % 256)`, not
`(pn >> (8 * (pnl - 1))) % 256`. For the reachable `pnl` range 1..4 the two agree exactly
(`8*(pnl-1) % 256` = 0/8/16/24), and the byte is truncated by the `u_char` store either way, so the
AAD reconstruction is correct — verified against the RFC 9001 §5.4.1 reconstruction rule. It is the
reference's own expression (nginx has the same line), so this is recorded as an observation only: it
becomes wrong the day `pnl` can exceed 32.

### 1.5 Verified correct (no finding) — the parts that carry the security weight

- **Initial secrets / key schedule** (`:129-233`, `:540-606`): the RFC 9001 §5.2 salt
  (`38 76 2c f7 … 7f 0a`), the label order `client in → quic key → quic iv → quic hp` (and the server
  quartet) and the SHA-256 HKDF-Extract/Expand calls are right; the role→secret mapping is
  `client_enc = is_client` for the *encrypt* context and `!client_enc` for the other, which is
  RFC 9001 §5.1's "each endpoint writes with its own secret".
- **Direction selection in encrypt/decrypt** (`:781-782`, `:971-974`) is consistent with that mapping
  in both roles (`pkt->client`/`keys->is_client`), which is the ssh3-c addition over the
  server-only reference; I checked all four (role × direction) combinations and the client secret is
  used to write on a client and to read on a server in every one.
- **Nonce construction** (`:932-943`): `nonce[len-8] ^= (pn >> 56) & 0x3f` — RFC 9001 §5.3, including
  the 0x3f mask on the top byte.
- **PN decoding** (`s3_quic_parse_pn`, `:894-930`): `pn_nbits = min(len*8, 62)`, `pn_win = 1 <<
  pn_nbits`, `expected = largest + 1`, the RFC 9000 A.3 `candidate` reconstruction and the two
  correction branches with the `candidate < (1<<62) - pn_win` guard, and the signed `s3_max()` update
  of `largest_pn`. The `(int64_t)(expected_pn - pn_hwin)` comparison is signed-cast on a value that can
  wrap when `largest_pn` is small; the wrap-into-negative makes the first branch not taken, which is
  the same result the RFC's 2^62 arithmetic gives. Correct.
- **Header protection application/removal** (`:1000-1004`, `:796-801`): only the low bits of
  `flags[0]` (mask `0x0F` long / `0x1F` short) and the PN bytes are XORed; the fixed bit and the long
  header type bits are preserved. `s3_quic_pkt_hp_mask()` (`s3_quic_transport.h:37`) matches.
- **Reserved bits / zero-length packet** (`:1056-1080`): checked *after* HP removal and after a
  successful AEAD open, with `PROTOCOL_VIOLATION` — RFC 9000 §17.2/§12.4.
- **Retry integrity tag** (`:808-850`): RFC 9001 §5.8's fixed key
  (`be 0c 69 0b 9f 66 57 5a 1d 76 6b 54 e3 68 c8 4e`), nonce (`46 15 99 d3 5d 63 2b f2 23 98 25 bb`)
  and the pseudo-packet layout (`odcid_len | odcid | 0xff | version | dcid_len | dcid | scid_len |
  scid | token`) are correct, and the tag is written past `start` so `res->data/res->len` describe
  exactly the retry packet. Verification of a *received* retry is in `s3_quic_tokens.c` (§6).
- **Key update** (`:643-735`): RFC 9001 §6 — `keys_switch()` frees the retiring AEAD contexts and swaps
  `next_key` in (`:643-657`), `keys_update()` derives `secret = HKDF-Expand-Label(cur, "quic ku")`
  then key/iv from it, cleanses the *old* secret after use (`:721-725`), and reuses the HP key by
  value because HP keys do not change on key update. The `hp_ctx` alias this creates
  (`next->client.hp_ctx = current->client.hp_ctx`, `:693`, `:698`) is **single-ownership by
  construction**: `keys_cleanup()` frees `hp_ctx` only from `secrets[]` (`:743-745` →
  `s3_quic_keys_discard()` → `s3_quic_crypto_hp_cleanup()`) and deliberately only frees `ctx` from
  `next_key` (`:747-750`). No double free, no leak, no use-after-free — I traced the full
  update → switch → update → cleanup cycle.
- **Key-phase switch decision** (`s3_quic.c:1331-1347`): the phase is flipped and the keys switched
  only after `s3_quic_decrypt()` returned `S3_OK`, i.e. only for a packet that authenticated under the
  *next* key; `KEY_UPDATE_ERROR`-class mistakes (switching on an unauthenticated header) are therefore
  not possible. If the next key is not yet available the packet is dropped and the connection keeps
  the current keys (`:1010-1017`) — RFC 9001 §6.3 permits discarding rather than buffering.

---

## 2. `src/event/quic/s3_quic_transport.c` (+ `s3_quic_transport.h`) — header and frame parsing

Read in full (2 338 + 347 lines). This is the pre-authentication attack surface: every byte here
arrives before a single frame is authenticated (Initial packets excepted, which are authenticated by
the initial keys anyone can derive).

### 2.1 P2 — a received transport parameter may be duplicated; the last one silently wins

`s3_quic_transport.c:1939-2005` walks the extension with `while (p < end)`, parses `id` and `len`,
bounds `len` against the remaining bytes (`:1981`), dispatches into a sub-window `[p, p+len)`, skips
unknown ids on `S3_DECLINED` (`:1999-2002`) and advances by `len`. There is **no seen-set**: the same
`id` may appear twice and the second occurrence overwrites the first in `dst`.

RFC 9000 §7.4 makes a duplicate transport parameter a `TRANSPORT_PARAMETER_ERROR` ("An endpoint MUST
treat receipt of ... a transport parameter that it has previously received as a connection error").
The practical consequence here is not memory safety — every value is re-validated by
`s3_quic_apply_transport_params()` after the whole extension is parsed (`s3_quic.c:47-128`) — but it
is a spec deviation a peer can rely on: a middlebox or a proxy that rewrites one occurrence while the
endpoint reads the other is exactly the disagreement the rule exists to prevent, and it is cheap to
fix with a 128-bit seen bitmap over the ≤ 0x40 parameter ids.

Everything else in this function checks out: the id/len varints are `NULL`-checked, the length gate
precedes dispatch, the sub-parser is handed exactly `[p, p+len)`, and the trailing-garbage check
(`:2007-2013`) makes `p == end` mandatory.

### 2.2 P2 — `s3_quic_create_transport_params()` takes a buffer end and never looks at it

`s3_quic_transport.c:2126-2133`:

```c
ssize_t
s3_quic_create_transport_params(u_char *pos, u_char *end, s3_quic_tp_t *tp, size_t *clen)
{
    ...
    /* the nginx signature keeps end; the buffer is sized by the caller */
    (void)end;
```

The function computes the length first and then writes exactly that many bytes into `pos`, with no
comparison against `end`. Today there is one caller (`s3_quic_ssl.c:658-666`) which sizes the
allocation from the same computation in the same call, so it is correct — but the `end` argument is a
trap for the next caller, and the same "the caller owns the invariant" shape as §1.1/§1.2. Either
drop the argument or assert `p <= end` at the end.

Also note `*clen` is captured mid-function (`:2184-2186`), before `max_ack_delay`, `ack_delay_exponent`,
the datagram parameter and the three CID strings are added. That is deliberate (the 0-RTT copy of the
parameters is meant to stop there, and the caller here passes `&clen` and then ignores it), but a
reader will read it as a bug: the comment says "parameters listed above will be saved in 0-RTT context",
and it is worth making the partial length a named constant or a comment at the call site.

### 2.3 Verified correct — the frame parser

- `s3_quic_parse_int()` (`:93-120`): `len = 1 << (*p >> 6)`, `value = *p & 0x3f`, and the
  `(size_t)(end - p) < len - 1` gate before the `while (--len)` accumulation. Every varint read in
  the tree goes through it, and every call site checks the `NULL`. This is the single most important
  primitive in the file and it is right, including the 8-byte case (`len - 1 == 7`).
- **Frame type bound vs the permission table.** `:682` rejects `varint > S3_QUIC_FT_LAST` (0x31) and
  `s3_quic_frame_allowed()` indexes `s3_quic_frame_masks[frame_type]` (`:1238`). I counted the table:
  entries 0x00–0x1E (31), the 0x1F–0x2F gap (17), 0x30–0x31 (2) = **50 entries for indices 0–49**,
  so the index cannot leave the array. The 0x1F–0x2F gap is denied by its `0x0` masks (RFC 9000 §12.4
  "unknown frame types are a connection error"), and the per-packet-type masks (Initial `8`,
  Handshake `4`, 0-RTT `2`, 1-RTT `1`) encode Table 3 correctly — ACK in `0xD`, PATH_RESPONSE only in
  `0x1`, CONNECTION_CLOSE in `0xF`, CONNECTION_CLOSE_APP in `0x3`. The two server-only frames are
  admitted for a *client* in 1-RTT only (`:1222-1236`), which is exactly the ssh3-c addition.
  The only residual hazard is structural: the table is positional with no `static_assert` on its
  size, so a future *inserted* (not appended) frame type silently shifts every mask after it. A
  `sizeof(masks) == S3_QUIC_FT_LAST + 1` assert costs nothing.
- **STREAM without LEN** (`:908-911`): `f->u.stream.length = end - p` — RFC 9000 §19.8's "extends to
  the end of the packet", and the subsequent `s3_quic_read_bytes` still bounds it against `end`.
- **NEW_CONNECTION_ID** (`:796-831`): `retire > seqnum` rejected, `len` bounded 1..20 before the copy
  into `f->u.ncid.cid[20]`, and the 16-byte SR token read with `s3_quic_copy_bytes`.
- **ACK / ACK_ECN** (`:726-791`): `range_count` is a varint but the loop is bounded by the *packet*
  (the first out-of-data `s3_quic_parse_int` fails), and `ranges_length` is derived from the parsed
  span, so it can never exceed the frame. Confirmed by reading, not just by the pass-3 note.
- **Long header** (`:283-436`): version, both CID lengths (≤ 20), then the token length for Initial
  (varint, then `read_bytes`), then the packet-length varint with
  `varint > (data + len) - p` rejected *before* `pkt->len` is narrowed to the packet end (`:426-433`).
  That ordering is what makes packet coalescing safe: `handle_datagram()` advances by `pkt.len`, which
  is now the packet, not the datagram.
- **Version negotiation packet construction** (`:476-503`) copies `pkt->dcid`/`pkt->scid` (both ≤ 20
  by the parser) into the caller's 64K buffer; the caller (`s3_quic_output.c:909-938`) supplies the
  buffer and the length is `1 + 4 + 1 + dcid + 1 + scid + 4*nversions`, bounded.

### 2.4 obs — a Version Negotiation packet is never processed, and often not even parsed

`parse_packet()` (`:222-253`) calls `parse_long_header()` first, which rejects any long-header packet
without the Fixed Bit (`:301-304`). RFC 9000 §17.2.1 defines the Version Negotiation packet's second
byte as 7 *Unused* bits plus the header-form bit — there is no fixed bit to require. Then
`version == 0` is turned into `S3_ERROR` (`:239-242`), which `s3_quic_handle_packet()` maps to
`S3_DECLINED` (`s3_quic.c:1057-1059`), i.e. the packet is dropped and the datagram is finished.

Net effect: ssh3-c as a client cannot act on a VN packet; if the server only speaks another version
the connection dies on the handshake timer instead of failing fast with a clear error. With a single
supported version and no downgrade-protection state to keep, that is a liveness/UX gap, not a security
one — recorded so the next person does not read the missing VN handling as an oversight in the parser.

---

## 3. `src/event/quic/s3_quic.c` — connection bring-up, receive loop, teardown

Read in full (2 247 lines).

### 3.1 P2 — the receive plaintext is a function-static buffer

`s3_quic.c:1211-1217`:

```c
static s3_int_t
s3_quic_handle_payload(s3_connection_t *c, s3_quic_header_t *pkt)
{
    ...
    static u_char         buf[S3_QUIC_MAX_UDP_PAYLOAD_SIZE];
```

Every decrypted packet of every connection is written into one 65 527-byte static array, and
`pkt->payload` (plus every frame's `data` chain) points into it for the duration of
`s3_quic_handle_frames()`. The size arithmetic is exact and safe: `ad.len + (len - pnl) - TAG ≤
pkt->len ≤ 65527` (§1.5), and no frame handler retains the pointer — stream data is copied by
`s3_quic_write_buffer()`, and the DATAGRAM handler is documented as call-scoped
(`s3_quic.c:1779-1788`). What it costs is reentrancy: this is the same constraint as the GSO staging
buffer of pass-3 §11.5, but on the *receive* path of every packet rather than an optional send
fast-path, so it belongs on the same list. A second event loop in the same process (two `s3_event_ctx_t`
instances, which the API allows) would corrupt both connections' packets.

The same pattern recurs at `s3_quic_output.c:147` (`dst`), `:423-424` (GSO `dst` + `preserved_pnum`),
`:640` (`src`), `:914` (VN `buf`), `:1094-1095` (`src`/`dst` of the early CC), `:1376-1377`
(`src`/`dst` of `frame_sendto`) and `s3_quic.c:659` (`buffer` in the input handler). All of them are
single-threaded-event-loop only; none of them is documented as a library-wide constraint in
`s3_quic.h`, which is where an embedder would look.

### 3.2 Verified correct — the 3× anti-amplification limit (focus item)

`s3_quic_output.c:1506-1523` is the only implementation, and every send path funnels through it:

```c
size_t
s3_quic_path_limit(s3_connection_t *c, s3_quic_path_t *path, size_t size)
{
    if (!path->validated) {
        max = path->received * 3;
        max = (path->sent >= max) ? 0 : max - path->sent;
        if ((off_t)size > max) {
            return max;
        }
    }
    return size;
}
```

- `path->received` is advanced once per datagram, in `s3_quic_set_path()` (`s3_quic_migration.c:382`,
  `path->received += pkt->raw->last - pkt->raw->start`), i.e. **before** any response is generated and
  by the whole datagram length, which is the conservative direction.
- `path->sent` is advanced by the bytes actually handed to `sendmsg()` — `s3_quic_create_datagrams()`
  (`s3_quic_output.c:220`, `path->sent += len` after a successful send), `s3_quic_create_segments()`
  (`:483`), and `s3_quic_frame_sendto()` (`:1482`, `path->sent += sent`).
- It is consulted per coalesced datagram (`:158`, `len = s3_quic_path_limit(c, path, path->mtu)`) and
  per standalone packet (`:1387`), and the datagram builder cannot exceed the returned `max` because
  every packet is built with `max` as its ceiling (`s3_quic_output_packet(..., len, ...)`).
- A path becomes `validated` only through a decrypted Handshake packet
  (`s3_quic.c:1278-1290`), a valid PATH_RESPONSE (`s3_quic_migration.c:179`), an authenticated token
  at accept time (`s3_quic.c:331`), or because it is the client's own path
  (`s3_quic.c:2219`) — the last is correct per RFC 9000 §8.1 (only the server is amplification-limited).
- PATH_RESPONSE and PATH_CHALLENGE expansions are capped the same way
  (`s3_quic_migration.c:71`, `:599`), and both fall back to `min = 0` rather than sending a 1200-byte
  datagram the budget does not allow — RFC 9000 §8.2.1/§8.2.2's "unless the anti-amplification limit
  does not permit".

No defect found in the limit itself. The one caveat is inherited from the reference and is written in
the code at `s3_quic_migration.c:375-381`: garbage that fails to decrypt is still counted as
`received`, and a packet whose decryption fails on the *first* datagram of a new path leaves
`path->received` at 0 for the response attempt (the connection error then cannot be sent). Both are
conservative (they reduce, never increase, what is sent).

### 3.3 P2 — the client discards its Handshake keys before the handshake is confirmed

`s3_quic_ssl.c:604-609`:

```c
    if (qc->client && s3_quic_output(c) != S3_OK) {
        return S3_ERROR;
    }

    s3_quic_discard_ctx(c, S3_QUIC_ENCRYPTION_HANDSHAKE);
```

This runs as soon as `SSL_is_init_finished()` turns true on the client, i.e. when the client has
processed the server's Finished and handed over its own. RFC 9001 §4.1.2 is explicit that a client
confirms the handshake when it *receives HANDSHAKE_DONE*, and §4.9.2 requires the Handshake keys to be
discarded at confirmation — not at completion. The code knows about the distinction (`:1746` in
`s3_quic.c` discards again on HANDSHAKE_DONE, and `qc->handshake_confirmed` exists), so this is a
deliberate early discard, and the comment explains why it was needed (the client's Finished has to
leave the wire before the context goes away).

Impact: if the client's Finished (or the server's last Handshake flight) is lost, the client can no
longer decrypt the server's Handshake retransmissions *and* has already freed its own queued Handshake
frames (`s3_quic_discard_ctx()` drops `ctx->sent` and `ctx->frames`, `s3_quic.c:1374-1392`), so the
handshake can never complete: the client PTOs PINGs it cannot get answered and dies on
`handshake_timeout`. That is a liveness failure under ordinary loss, not an attacker-triggerable one,
hence P2 — but for a client that runs over real networks it is worth a look, because the fix is small
(discard on HANDSHAKE_DONE only, or keep the Handshake `sent` queue until then).

### 3.4 obs — the client adopts the peer's SCID without checking the packet's DCID

`s3_quic.c:1089-1098` copies `pkt->scid` into `qc->path->cid` on the first Initial from the server,
with a length sanity check (1..20) but **without** the `s3_quic_check_csid()` test that the server
branch applies (`:1115`). The packet still has to authenticate under the initial keys, so a blind
off-path attacker cannot move the CID, but a peer (or an on-path attacker able to forge an Initial
before the real server's arrives) can pin the client's DCID to a CID the real server never chose.
Consequence is a dead connection, not a compromise. Note the design constraint documented at
`:2035-2042` — the short-header parser reads exactly `S3_QUIC_SERVER_CID_LEN` (20) bytes
unconditionally (`s3_quic_transport.c:228`), and the client's own SCID is always 20 bytes, so the
*receive* direction is sound; only the adopted transmit DCID can take any length.

### 3.5 Verified correct — teardown and memory lifetime on close

`s3_quic_close_connection()` (`:745-895`) was read against the "memory lifetime on close" focus:

- Frames are dropped from `frames`/`sent` for all three send contexts **before** anything else
  (`:766-769`), then the CONNECTION_CLOSE is emitted per level that still has write keys (`:809-823`),
  then `qc->closing` is set so a re-entry does not repeat the work.
- Streams are closed through `s3_quic_close_streams()`; when it returns `S3_AGAIN` the function
  returns early (`:842-844`) and the teardown resumes from the close event that the stream cleanup
  posts (`s3_quic_streams.c:1199-1203`). That deferral is why the rest of the function is idempotent:
  `qc->close.timer_set` gates the final `return` at `:866`, and `qc->close.posted` is deleted at
  `:870` before the sockets and keys are torn down.
- **Posted events are all accounted for**: `push` (`:858`), `key_update` (`:862`), `close` (`:870`).
  `path_validation` is never posted — I grepped the whole tree: it is only ever armed as a *timer*
  (`s3_quic_migration.c:679`) and deleted at `:854-855`, so there is no dangling posted event on the
  list after the pool is destroyed. (The posted-event processor deletes each event before invoking
  its handler, `src/event/s3_event_posted.c:22`, so a handler that destroys the pool — as
  `s3_quic_close_handler()` does — is safe.)
- Keys are cleansed and freed (`s3_quic_keys_cleanup()`, §1.5), `c->udp` is cleared before
  `s3_ssl_shutdown()` (`:881-887`) so the SSL callbacks see a connection without QUIC state, and the
  pool destroy at `:894` takes the connection, the QUIC state, the frames, the buffers and the stream
  pools with it.
- `s3_quic_close_socket()` (`:502-521`) removes the socket from the listener rbtree before returning it
  to the free list, and `s3_quic_close_sockets()` drains the whole list, so no rbtree node survives
  into a freed pool.

One observation: `s3_quic_discard_ctx()` (`:1350-1405`) frees `ctx->sent` frames through
`s3_quic_congestion_ack()` and then frees `ctx->frames`, but **not** `ctx->sending`. In this port
`sending` is always drained by `s3_quic_commit_send()` or `s3_quic_revert_send()` within the same
`s3_quic_output()` call, and `s3_quic_discard_ctx()` is only reached from packet handling, so it
cannot be non-empty — but the asymmetry is worth a comment, because a frame left in `sending` across a
discard would be leaked (pool memory, so bounded).

### 3.6 obs — the flood heuristic's direction

`s3_quic.c:1021-1030`:

```c
        qc->received += (off_t)size;

        if ((uint64_t)(c->sent + qc->received) / 8 >
            (qc->streams.sent + qc->streams.recv_last) + 1048576) {
```

Read as written: "if the bytes on the wire exceed eight times the application-visible stream progress
plus 1 MiB, call it a flood". That is the right shape for the attack it targets (a peer that keeps the
connection busy without ever letting the application drain anything), and the constant term keeps a
fresh connection safe. Two notes: `qc->streams.recv_last` is the *flow-control* watermark, not what
the application consumed, so a peer that fills the window and stalls is caught only after the 1 MiB
slack; and the check runs after the datagram was already processed, so the closing error is generated
one datagram late. Neither is a defect; recording the semantics because the expression is dense.

---

## 4. `src/event/quic/s3_quic_ack.c` — ACK arithmetic, RTT, loss detection, CUBIC

Read in full (1 390 lines). This is the file the "ACK/arithmetic and loss detection integer math" focus
points at.

### 4.1 Verified correct — `s3_quic_ack_packet()`'s range algebra (the highest-risk loop)

`s3_quic_ack_packet()` (`:1126-1356`) maintains `largest_range`, `first_range` and up to
`S3_QUIC_MAX_RANGES` (10) `(gap, range)` pairs. I traced every branch for the array bound, because the
`insert:` label is reachable from three places with different `i`:

- `pn > base`, new gap (`:1207-1220`): `i = 0`, and when `nranges == 10` an ACK is sent first
  (`:1194-1205`) — but `s3_quic_send_ack()` **does not reset the ranges** (it only builds a frame from
  them, `s3_quic_output.c:1271-1336`), so `nranges` is still 10 at `insert:`, the `nranges++` is
  skipped and the `memmove` of `10 - 0 - 1 = 9` elements overwrites the *oldest* range. Bounded.
- Gap split (`:1281-1300`): `i` is the index of the range being split (0..9), `r->gap` is written
  in place, then `insert:` does `memmove(&ranges[i+1], &ranges[i], sizeof * (nranges - i - 1))`. For
  `i = 9` the count is 0 (address one-past-the-end, no bytes moved); for `i < 9` the destination's
  last byte is `ranges[10]`-1. Bounded — **but only because `send_ack()` leaves `nranges` alone.** If
  anyone ever "fixes" `send_ack()` to reset the range set (which is what the ACK-tracking RFC 9000
  §13.2.4 logic might invite), `nranges - i - 1` underflows to `SIZE_MAX` and this becomes a
  heap smash. This is the single most fragile invariant in the file and deserves a comment at both
  ends.
- Tail insert (`:1330-1341`): guarded by `nranges == MAX` → `send_ack_range()` instead, so `gap =
  smallest - 2 - pn` is only computed when `pn < smallest - 1`, i.e. the subtraction cannot wrap.

Other checks in the same function: `first_range > largest` rejected before `min = largest -
first_range` (`:115-121`); the per-range loop re-checks `gap + 2 > min` and `range > max` before each
subtraction (`:168-182`), so a hostile ACK cannot drive `min` below zero; `pn >= smallest && pn <=
largest` short-circuits a duplicate before the gap walk (`:1231-1233`).

### 4.2 Verified correct — RTT, PTO and loss timers

- `s3_quic_rtt_sample()` (`:192-233`) follows RFC 9002 §5.3: first sample seeds `min_rtt`, `avg_rtt`
  and `rttvar = latest/2`; later samples cap `ack_delay` at `max_ack_delay` only for the application
  level after the handshake (`:215-217`), subtract it only when `min_rtt + ack_delay < latest_rtt`
  (`:221-223`), and use the EWMA forms `rttvar += (|avg - adjusted| >> 2) - (rttvar >> 2)` and
  `avg += (adjusted >> 3) - (avg >> 3)`. The `s3_abs()` on the difference is cast through
  `s3_msec_int_t`, so a negative difference is handled.
- `s3_quic_pto()` (`:1002-1020`) = `avg_rtt + max(4*rttvar, 1ms) [+ max_ack_delay for 1-RTT after the
  handshake]` — RFC 9002 A.8, with the max_ack_delay term correctly conditioned on
  `level == APPLICATION && ssl->handshaked`.
- `s3_quic_set_lost_timer()` (`:923-1000`) computes the earliest loss deadline (time threshold **or**
  packet threshold, `:953-963`) and the earliest PTO (`:966-976`), prefers loss, and reinstalls the
  handler accordingly (`:986-996`). `s3_quic_packet_threshold()` (`:66-86`) implements the
  `(pnum - oldest_sent)/2` variant with a floor of `S3_QUIC_PKT_THR` (3) — RFC 9002 §6.1.1's
  "max(kPacketThreshold, ...)".
- `s3_quic_detect_lost()` (`:563-648`) walks `sent` in order, stops at `pnum > largest_ack`, and
  declares a packet lost on either threshold; the persistent-congestion test (`:638-643`) needs ≥ 2
  lost packets and a span longer than `s3_quic_pcg_duration()` (`:650-664`), and the two
  signed-difference comparisons correctly express "the lost interval does not overlap the ACKed
  interval". `s3_quic_persistent_congestion()` (`:666-681`) collapses the window to `2*mtu` and moves
  `recovery_start` to before the oldest outstanding packet.
- `s3_quic_pto_handler()` (`:1037-1124`): two PING probes per expired space, `pto_count++`, and the
  local dead-path guard at `:1108-1114` closes after 6 unanswered PTOs. That cap is also what keeps
  `s3_quic_pto(c, ctx) << qc->pto_count` (`:968`, `:1065`) inside the shift range — worth knowing,
  since an uncapped `pto_count` would be undefined behaviour on a `s3_msec_t`.
- `s3_quic_congestion_ack()`/`s3_quic_congestion_lost()` (`:325-429`, `:806-871`) implement RFC 9438:
  `beta = 7/10` multiplicative decrease with fast convergence (`w_max = window*(10+7)/20` when
  shrinking, `:856`), `ssthresh = in_flight*7/10` with a `2*mtu` floor, and the CUBIC `w_cubic`
  computed by `s3_quic_congestion_cubic()` (`:431-479`) as `t^3/cc + w_max` with `cc =
  1e10/mtu/C`. The `t > ±1e6 ms` clamps (`:447-455`) keep `t*t*t` from overflowing `int64_t`, and
  `(uint64_t)w > S3_QUIC_MAX_SIZE_T` clamps the saturated value. `s3_quic_congestion_cubic_time()`
  (`:873-921`) is the Newton-Raphson cube root of RFC 9438 Figure 2 with the same saturation guard.

### 4.3 obs — `ack_delay` is attacker-scalable before the cap applies

`:213`:

```c
        ack_delay = (ack->delay << qc->ctp.ack_delay_exponent) / 1000;
```

`ack->delay` is a 62-bit varint from the wire and `ack_delay_exponent` can be up to 20, so the shift
can overflow `uint64_t` and wrap to a small value. The effect is bounded: the result is only used when
`min_rtt + ack_delay < latest_rtt` and is subtracted from `latest_rtt`, so a wrapped value can only
*shrink* the RTT estimate, and `avg_rtt`/`rttvar` are EWMA-smoothed. Not a defect; a `if (ack->delay >
(UINT64_MAX >> exp))` clamp would make the intent explicit. (Same expression in the reference.)

### 4.4 obs — `in_flight` is decremented without a floor, and two early returns skip it

`:349` (`cg->in_flight -= f->plen;`) and `:827` have no `in_flight >= plen` guard, and both functions
return *before* the subtraction when `f->pnum < qc->rst_pnum` (`:341`, `:821`). The accounting is
consistent as long as every frame charged at `s3_quic_commit_send()` (`s3_quic_output.c:259`) is
released exactly once through one of those two functions, which I traced and believe holds. An
underflow here would be a permanent stall (a 2^64 `in_flight` never drops below `window`), not memory
corruption — which is why it is worth a guard rather than an audit each time the paths change.

---

## 5. `src/event/quic/s3_quic_output.c` — packet assembly, GSO, retry, stateless reset

Read in full (1 614 lines). The 3× limit is covered in §3.2; the rest:

### 5.1 Verified correct — retry integrity, stateless reset sizing, CC

- `s3_quic_send_retry()` (`:1161-1226`) builds the token into `tbuf[S3_QUIC_TOKEN_BUF_SIZE]` (92
  bytes) and the packet into `buf[256]`; the widest layout is `1 + 20 (odcid) + 1 + 4 + 1 + 20 + 1 +
  20 + 92 (token) + 16 (itag) = 176`, so the 256-byte buffer has 80 bytes of slack, and
  `s3_quic_new_token()` enforces the token length against `token->len` itself
  (`s3_quic_tokens.c:151-154`). Returns `S3_ABORT` so at most one Retry leaves per datagram
  (RFC 9000 §17.2.5.1).
- `s3_quic_send_stateless_reset()` (`:940-994`): the length is `pkt->len - 1` for short packets up to
  `S3_QUIC_MIN_SR_PACKET` and otherwise `rnd % (max - MIN_SR) + MIN_SR` with `max = min(1200,
  pkt->len)`. The `% 0` case is unreachable because `pkt->len <= 43` takes the first branch
  (`:960-963`), and `len - S3_QUIC_SR_TOKEN_LEN >= 25 > 0` there; the response is never longer than
  the request, so a stateless reset cannot be used for amplification. `buf[0]` is forced to
  short-header form with the fixed bit set (`:977-978`), and the token is derived from the packet's
  DCID (`:982`).
- `s3_quic_stateless_reset_filter()` (`:996-1043`) is a per-second 64 KiB bitmap keyed by
  `SHA1(addr|salt)`; the per-source rate is 3/second and only the 4th hit suppresses the reset. This is
  the reference's design and it is the right shape for "don't answer a spoofed flood".
- `s3_quic_send_cc()` (`:1045-1082`) rate-limits repeated CONNECTION_CLOSE to one per second and
  never sends while `draining`; `s3_quic_send_early_cc()` (`:1084-1159`) derives throw-away initial
  keys from the received DCID, builds the frame, encrypts, sends and cleans the keys up on every exit
  path.
- `s3_quic_set_packet_number()` (`:880-907`): `delta = ctx->pnum - ctx->largest_ack` where
  `largest_ack` may be `S3_QUIC_UNSET_PN` (2^64-1); the subtraction wraps to `pnum + 1`, which yields
  the correct 1-byte encoding at the start. RFC 9000 §17.1 / Appendix A.2.
- `s3_quic_output_packet()` (`:624-790`): the frame loop stops on `len >= max_payload`, splits
  CRYPTO/STREAM frames via `s3_quic_split_frame()`, drops an oversized DATAGRAM frame and continues
  with the rest (`:700-716`, a documented local divergence), pads to `min_payload` which is at least
  the 4-byte HP sample requirement (`:674-675`), and only charges the packet length to the *first*
  frame of the packet (`:772-777`) — the nginx scheme for congestion accounting.
- `s3_quic_path_limit()` and the coalescing loop: see §3.2.

### 5.2 obs — `s3_quic_payload_size()` can under-fill by one byte at a varint boundary

`:505-537` computes the long-header size as `fixed + varint_len(pkt_len - fixed) + num_len + TAG` and
returns `pkt_len - that`. If `pkt_len - fixed` is exactly 64 (a 2-byte varint), the recomputed
`rem_len` is `pkt_len - fixed - 2 = 62` (a 1-byte varint), so the actual packet is one byte shorter
than the budget. That is the safe direction (never a write past `max`), it wastes one byte of payload
in a narrow size window, and it is the reference's arithmetic. Recorded so the next reader does not
mistake it for an overflow.

### 5.3 obs — `s3_quic_frame_sendto()` frees the frame on every failure path but reports `S3_AGAIN`

`:1404-1435` frees the frame and returns `S3_AGAIN` when the congestion window is full, when the
payload does not fit, or when `min_payload > max_payload`. Two of the three callers check only for
`S3_ERROR` (`s3_quic_migration.c:73`, `:607`; `s3_quic_ack.c:1089`), so a probe or a PATH_CHALLENGE
that does not fit is silently dropped — which is the intended "the probe will be retried by the path
timer" behaviour, but it means `S3_AGAIN` from this function must never be treated as "retry with the
same frame". Worth a one-line contract comment in `s3_quic_output.h`, where the prototype currently
says nothing.

---

## 6. `src/event/quic/s3_quic_tokens.c` (+ `.h`) — address-validation tokens

Read in full (336 + 33 lines).

### 6.1 Verified correct — token encrypt/decrypt (and the pass-3 hardening item is now fixed)

- `s3_quic_new_token()` (`:108-195`): the plaintext is `SHA1(addr)[20] | time_t | is_retry | odcid_len
  | odcid` into a 64-byte stack buffer, and the **odcid length is now checked against
  `S3_QUIC_MAX_CID_LEN` before the copy** (`:125-128`) — this closes the pass-3 §13.3.2/§13.4(6)
  hardening item, which is no longer a residual.
- The output buffer is checked against `iv + plaintext + tag` before the first write (`:151-154`), the
  IV is fresh from `RAND_bytes` (`:163`), and the tag is appended after `EVP_EncryptFinal_ex`.
- `s3_quic_validate_token()` (`:197-336`): both a lower and an upper bound on `pkt->token.len`
  (`:221-227`) keep `len = token.len - iv - tag` inside `tdec[64]`; the tag is set **before**
  `EVP_DecryptFinal_ex` (`:248-257`) so no plaintext is trusted before authentication; `total` is the
  sum of the two lengths; the expiry is read only after `total >= 20 + sizeof(time_t) + 2`
  (`:262-264`); the embedded ODCID length is rejected above 20 and the remaining-bytes check
  `(tdec + total - p) < odcid.len` precedes the copy (`:279-290`).
- **The `pkt->odcid = pkt->dcid` alias is gone** (`:304-315`): both branches now copy into
  `pkt->odcid_buf`, which closes the second half of pass-3 §13.4(6). The comment explains exactly why.
- `s3_quic_address_hash()` (`:22-79`) hashes `socklen` bytes of the sockaddr (the whole sockaddr, or
  just the address when `no_port`), and the `no_port` flag is `!is_retry` on both sides (`:130`,
  `:273`) — a retry token is bound to the address *and* port, a NEW_TOKEN token to the address only.
  Correct per RFC 9000 §8.1.2/§8.1.3, and the two sides agree.
- `s3_quic_new_sr_token()` (`:81-106`) mixes the 32-byte key with a zeroed 32-bit worker index and
  derives a 16-byte per-CID token through `s3_quic_derive_key()`; deterministic per CID,
  unpredictable without the key.

### 6.2 obs — `s3_quic_address_hash()` returns a zero hash on failure instead of an error

`:64-76`: if any EVP call fails, the function zeroes `buf` and returns `void`. The caller then encrypts
a token bound to `SHA1(0…)`, i.e. every address validates against every token issued during that
failure. `EVP_DigestInit_ex`/`Update`/`Final` on SHA-1 only fail on allocation failure, so this is
theoretical — but the function has a `s3_int_t`-shaped job and a `void` signature, and a `return
S3_ERROR` would let `s3_quic_new_token()` refuse instead of issuing an address-agnostic token.

---

## 7. `src/event/quic/s3_quic_connid.c` (+ `.h`) — connection-ID lifecycle

Read in full (485 + 27 lines).

### 7.1 P2 — CIDs and stateless-reset tokens are compared with `strncmp`, which stops at a NUL

`s3_quic_connid.c:125-141`:

```c
    if (cid) {
        if (cid->len != f->len || s3_strncmp(cid->id, f->cid, f->len) != 0 ||
            s3_strncmp(cid->sr_token, f->srt, S3_QUIC_SR_TOKEN_LEN) != 0) {
            qc->error = S3_QUIC_ERR_PROTOCOL_VIOLATION;
```

`s3_strncmp` is `strncmp` (`src/core/s3_base.h:131`). Both operands are **binary**: a 20-byte CID and a
16-byte SR token. A CID or token whose first byte is `0x00` compares equal to any other value that
shares the prefix up to the first NUL, so a peer that reuses a sequence number for a *different* CID or
token is not caught whenever the common prefix contains a zero byte — the check that exists to enforce
RFC 9000 §19.15's "same sequence number, same CID" rule degrades to a probabilistic one (≈ 1/256 for
the token, more for a crafted CID).

Impact is contained: the *old* CID stays installed, so nothing is mis-addressed and no memory is
reused; the consequence is that a peer can keep a stale CID alive against the protocol rule, and the
mismatch goes undetected. It is the reference's own expression (nginx has `ngx_strncmp` in the same
two places), so this is an inherited defect — but it is a two-word fix (`s3_memcmp`) in a security-
relevant comparison, which is why it is P2 rather than obs.

### 7.2 Verified correct — retirement and issuance

- Retire-before-issue ordering: `s3_quic_handle_new_connection_id_frame()` retires every CID with
  `seqnum < f->retire` (`:167-181`) **before** the `nclient_ids > active_connection_id_limit` check
  (`:185-198`), and uses `>` (not `>=`), so an issue that legally retires first cannot trip the limit.
- `Retire Prior To` values that do not increase are ignored (`:155-163`), and a NEW_CONNECTION_ID whose
  sequence number is already retired is answered with RETIRE (`:87-110`).
- `s3_quic_retire_client_id()` (`:203-247`) only ever hands out a `!used` CID as the replacement
  (`s3_quic_next_client_id()`, `:310-329`), and closes the socket/path before the CID is reused.
- `s3_quic_handle_retire_connection_id_frame()` (`:362-419`): `seqnum >= server_seqnum` and "retiring
  the DCID of the packet that carries the frame" are both `PROTOCOL_VIOLATION` (`:370-401`), the
  socket is closed before the count is replenished (`:411-415`), and the replenish is capped at
  `min(S3_QUIC_MAX_SERVER_IDS = 8, ctp.active_connection_id_limit)` (`:463`).
- `s3_quic_free_client_id()` now guards the decrement (`:355-357`, `if (qc->nclient_ids > 0)`), which
  closes pass-3 §13.4(6)'s "unguarded `qc->nclient_ids--`" item.

### 7.3 obs — `s3_quic_create_client_id()` copies an unbounded `id->len` into `id[20]`

`:288-295` does `cid->len = id->len; s3_memcpy(cid->id, id->data, id->len);` into
`u_char id[S3_QUIC_CID_LEN_MAX]` (`s3_quic_connection.h:72`) with no bound check of its own. Both
callers are bounded — the NEW_CONNECTION_ID parser rejects `len` outside 1..20
(`s3_quic_transport.c:817-819`) and the two internal callers pass 20-byte buffers — so this is the
same "contract enforced by the caller" shape as §1.1/§1.2/§2.2, in the one place where an overflow
would be a straight heap smash of the CID table. A single `if (id->len > sizeof(cid->id)) return NULL;`
closes it.

---

## 8. `src/event/quic/s3_quic_migration.c` (+ `.h`) — paths, validation, MTU discovery

Read in full (1 042 + 38 lines).

### 8.1 Verified correct — path validation and the 3× limit interaction

- `s3_quic_handle_path_challenge_frame()` (`:30-97`) answers on the path the challenge arrived on,
  expands to 1200 bytes only when the budget allows (`:71`), and adds a non-probing PING when the
  challenge came on the active path (RFC 9000 §9.3.3).
- `s3_quic_handle_path_response_frame()` (`:99-208`) validates only paths in `VALIDATING` state and
  only on a matching 8-byte challenge (`:117-127`), then resets the congestion controller and RTT
  estimator unless the only change is the port (`:145-177`) — RFC 9000 §9.4.
- `s3_quic_validate_path()` (`:537-566`) draws **16 bytes** of fresh randomness into
  `path->challenge[2][8]` (`:551`), sends both challenges, and arms the timer with
  `max(pto, 1000)`. `s3_quic_expire_path_validation()` (`:754-809`) retries
  `S3_QUIC_PATH_RETRIES` (3) times with exponential backoff, then reverts to the backup path or fails
  the connection with `NO_VIABLE_PATH` — RFC 9000 §9.3.2/§9.3.3.
- `s3_quic_set_path()` (`:282-389`): a packet from an unknown address only creates a PROBE path when
  it is the highest-numbered packet of its space (`:334-341`), which is the guard against CID
  exhaustion by probing; `pkt->rebound` is set when the socket was already used (`:366-368`); and
  `path->received` is advanced for the whole datagram (`:382`).
- `s3_quic_handle_migration()` (`:447-535`): client side ignores peer migration entirely (`:458-466`);
  server side only acts on the highest-numbered non-probing packet (`:476-478`), validates the old
  path on a rebind (`:488-494`), demotes the old path to BACKUP or frees it, and switches the active
  path — RFC 9000 §9.3.
- MTU discovery (`:615-647`, `:811-954`, `:956-988`): `mtud = mtu*2` capped at
  `ctp.max_udp_payload_size`; probes are PINGs sent with `ignore_loss`/`ignore_congestion`; the
  EMSGSIZE rejection is detected via `s3_socket_errno` (`:946`); a probe ACK raises `path->mtu` to
  `mtud` and restarts discovery. `path->mtu_pnum[path->tries]` (`:930`) is indexed 0..2 — bounded by
  `S3_QUIC_PATH_RETRIES` and by the callers' increment discipline (`:823`, `:868`), which is the only
  thing keeping it in range; a `tries < S3_QUIC_PATH_RETRIES` assert before the store would make that
  explicit.
- `s3_quic_set_path_timer()` (`:649-684`) picks the earliest `expires` across non-idle paths and arms
  `qc->path_validation`, deleting it when no path needs it. `s3_event_add_timer()` is idempotent and
  applies nginx's 500 ms lazy-delay (`src/event/s3_event_timer.c`), so a re-arm within that window is
  a no-op — harmless here because the timer is only ever used to *notice* an expiry that the handler
  re-checks against `s3_current_msec` (`:712-716`).

### 8.2 obs — `path->tries` carries two different meanings

`s3_quic_validate_path()` resets `tries = 0` for path validation, `s3_quic_expire_path_mtu_delay()`
resets it for MTU discovery (`:823`), and both use the same field with different bounds
(`< S3_QUIC_PATH_RETRIES` in both, but the MTU path also uses it as the `mtu_pnum` index). A path that
migrates into `VALIDATING` while a MTU probe is outstanding resets the counter that the probe array is
indexed by. No out-of-bounds results today (the array is fully re-initialised to `S3_QUIC_UNSET_PN` at
`:827-829` on every delay expiry, and `tries` is reset before any probe), but two counters would be
clearer.

### 8.3 The pass-3 §13.2 liveness residual — resolved, no defect

Pass-3 left open: "toward a path whose source address is spoofed the server neither sends data nor
emits a PATH_CHALLENGE — 0 datagrams, 0 bytes", asking whether a *genuine* rebinding client would get
its challenge. Reading the code answers it: a long-header packet from a new address is rejected before
any crypto with `S3_ABORT` and no output (`s3_quic.c:1102-1112`, "too early migration attempt"), which
is correct — an attacker cannot move a connection with an Initial. A 1-RTT packet from a new address
can only be decrypted by the genuine peer, and then `s3_quic_handle_frames()` sees
`pkt->path != qc->path && nonprobing` (`s3_quic.c:1690-1702`) and calls `s3_quic_handle_migration()`,
which calls `s3_quic_validate_path()` for the new path (or for the old one on a rebind) — so the
challenge **is** sent, on the path it must be sent on, and the pass-3 probe's zero bytes were the
correct behaviour toward a spoofer. Residual 7 can be closed.

---

## 9. `src/event/quic/s3_quic_streams.c` (+ `.h`) — stream state and flow control

Read in full (1 868 + 78 lines).

### 9.1 Verified correct — flow control (focus item)

- `s3_quic_control_flow()` (`:1710-1745`): `last <= recv_last` is a no-op; `len = last - recv_last` is
  wrap-free because `last` is a 62-bit sum (`:1303-1304`, `f->offset + f->length`, both ≤ 2^62-1);
  the stream and connection watermarks advance and are each compared against their advertised maxima
  with `FLOW_CONTROL_ERROR`. **The pass-3 §11.5(a) observation is still accurate**: the counters move
  *before* the limit test, so on a violation they have already been advanced — harmless because the
  very next statement tears the connection down, but it does mean the function must never be reused
  on a path that can continue after `S3_ERROR`.
- `s3_quic_update_flow()` (`:1747-1783`) advances `recv_offset` and re-grants credit when
  `recv_max_data <= recv_offset + recv_window/2` — RFC 9000 §4.2's half-window rule — for the stream
  (`s3_quic_update_max_stream_data()`) and the connection (`s3_quic_update_max_data()`). Both send the
  new limit and only when it actually changed (`:1802`, `:1837`), so the window cannot regress.
- Receive side: `s3_quic_handle_stream_frame()` (`:1284-1362`) rejects a STREAM frame on our own
  uni stream (`:1297-1301`), enforces the final size in both directions (`:1316-1325`), gates the
  write on flow control (`:1332`), skips data already read (`:1336-1338`), records the FIN, and only
  then writes into the receive buffer at `f->offset` (`:1345`). `RESET_STREAM` (`:1508-1571`) applies
  the same final-size rules and then charges the final size to flow control. `MAX_STREAM_DATA`
  (`:1451-1506`) ignores a decrease (`:1477-1479`), flushes the newly granted window, and re-arms the
  writer.
- Send side: `s3_quic_stream_send_chain()` (`:1001-1056`) bounds the write by
  `acked + stream_buffer_size - sent` (the reference's unacked-bytes budget) and by the caller's
  `limit`, then `s3_quic_stream_flush()` (`:1058-1134`) frames at most
  `min(conn_send_max - conn_send_offset, stream_send_max - stream_send_offset)` bytes, sets FIN exactly
  when the final size is reached, and advances both offsets by what was framed.
- Stream IDs and limits: `s3_quic_get_stream()` (`:423-576`) enforces the role/initiator rules for
  both directions (`:445-525`) and creates every intermediate stream when an id arrives out of order,
  bounded by the advertised `initial_max_streams_*` — which is why the "huge stream id" loop
  `for (; min_id <= id; min_id += 4)` (`:538`) cannot be driven by a peer past its own stream limit.
  `s3_quic_close_stream()` (`:1168-1236`) grants one MAX_STREAMS back for each closed peer-initiated
  stream.
- `s3_quic_create_stream()` (`:715-874`) correctly mirrors the bidi/uni credit assignment
  (`:820-855`), including the ssh3-c ownership fix for uni streams (`s3_quic_stream_is_own_uni()`,
  `:1250-1256`), and unwinds the pool, the pseudo connection and the free list on every failure path.

### 9.2 obs — `flow = qs->acked + stream_buffer_size - qs->sent` can underflow

`:1022`: `flow` is `uint64_t`; if `sent` ever exceeded `acked + buffer_size` the subtraction wraps to a
huge value and the send window becomes effectively infinite (bytes are buffered until the pool grows).
The invariant holds as long as every byte added to `qs->sent` is later counted into `qs->acked` through
`s3_quic_handle_stream_ack()` — which is true for the current framing (a lost frame is re-queued as the
same object, not duplicated). Same expression as the reference; a `if (qs->sent > qs->acked +
stream_buffer_size) flow = 0;` guard would make the wrap impossible rather than merely unreachable.

### 9.3 obs — the stream pseudo connection shares the parent's file descriptor

`s3_quic_create_stream()` calls `s3_get_connection(qc->ctx, c->fd)` (`:784`) and sets
`sc->shared = 1` (`:796`) so the descriptor is not closed with the stream. That is the reference's
design (an nginx stream is a connection on the parent's fd), and it is what lets `sc->read`/`sc->write`
carry the stream's readiness through the same event loop. The consequence to be aware of: every stream
of a connection is a `s3_connection_t` in the same connection array as its parent, and the number of
simultaneous streams is therefore bounded by the pool's connection slots, not only by the transport
parameters.

---

## 10. `src/event/quic/s3_quic_frames.c` (+ `.h`) — frame and buffer pools

Read in full (591 + 36 lines).

- `s3_quic_alloc_buf()`/`s3_quic_free_buf()` (`:26-97`) implement the reference's shadow-buffer scheme
  with a reference count kept in `s3_buf_t.num`; `s3_quic_clone_buf()` bumps it and the free path only
  returns the memory to the free list when the count reaches zero (`:84-96`). I traced
  split → clone → free on both halves and the count is balanced.
- `s3_quic_split_frame()` (`:266-336`): refuses a frame whose payload is ≤ the requested length, caps
  the shrink against `of->length` (`:295-297`), re-serialises both halves (`:300`, `:326`), moves the
  tail chain to the new frame and clears FIN on the head (`:329-331`). The `*nf = *f` copy at `:322`
  copies the queue links, which `s3_queue_insert_after()` immediately overwrites — the reference does
  the same.
- `s3_quic_read_buffer()`/`s3_quic_write_buffer()`/`s3_quic_skip_buffer()` (`:370-582`) are the
  hole-aware chain walkers; the `sync` flag marks an unfilled hole, the write path fills it with
  `memcpy` and only then clears the flag (`:553-575`), and `qb->size` counts only bytes that were
  actually written (`:555`), which is what the stream `recv.size == recv_final_size` test depends on.
- `s3_quic_alloc_frame()` (`:157-189`) enforces `qc->max_frames` and reports "quic flood detected"
  when exhausted — the frame-allocation half of the DoS budget.

One observation: `s3_quic_alloc_buf()` leaks the `s3_buf_t` it took from `free_shadow_bufs` when the
`S3_QUIC_BUFFER_SIZE` allocation fails (`:54-57`), and `s3_quic_alloc_chain()` leaks the buf when
`cl->buf` allocation fails (`:464-467`). Both are pool allocations on an OOM path that ends the
connection anyway; recorded for completeness, not worth a change.

---

## 11. `src/event/quic/s3_quic_ssl.c` (+ `.h`) — the OpenSSL 3.5 QUIC-TLS seam

Read in full (796 + 26 lines). The pass-3 §10.2/§13.1 reading of this file is confirmed still accurate.

### 11.1 P2 — a leftover diagnostic `fprintf(stderr, …)` on a reachable path

`s3_quic_ssl.c:787-793`:

```c
    if (qc->conf->ssl->stored_session != NULL &&
        SSL_set_quic_tls_early_data_enabled(ssl_conn->connection, 1) == 0) {
        fprintf(stderr, "DIAG-CLI-ENABLE-REFUSED\n");
        s3_log_error(S3_LOG_INFO, c->log, 0,
                     "quic early data not enabled (the session carries no 0-RTT ticket)");
        ERR_clear_error();
    }
```

An unconditional write to the process's standard error, not gated by a debug macro or the log level,
on a path that runs whenever a client resumes a session that carries no 0-RTT ticket. It is the only
`fprintf` in the whole `src/event/quic` tree, it duplicates the `s3_log_error()` two lines below, and
it is the sort of marker that ends up in a release because nobody re-read the line. It also bypasses
whatever log destination the embedder configured, which for a library is the wrong surface entirely.
(P2: not a security defect, but it is an artefact that should not ship.)

### 11.2 obs — `SSL_CIPHER_get_id()` on a possibly-NULL cipher

`s3_quic_cbs_yield_secret()` (`:200-279`) does `cipher = SSL_get_current_cipher(ssl_conn);` and passes
`(uint32_t)SSL_CIPHER_get_id(cipher)` straight into the key schedule (`:251-253`). For the
`OSSL_RECORD_PROTECTION_LEVEL_NONE` arm (`:222-224`) a cipher has not necessarily been negotiated yet,
so a NULL dereference is one callback-ordering change away. OpenSSL's QUIC-TLS API does not currently
invoke the callback at NONE level, and the reference has the same shape, so this is defensive only —
but the arm exists in the code and would be the crash site if it ever fired. A
`if (cipher == NULL) { qc->error = …; return 1; }` costs one line.

### 11.3 Verified correct — the callbacks and the handshake pump

- `s3_quic_cbs_send()` (`:60-132`) refuses to send before the client's transport parameters have been
  seen on the server (`:97-104`, RFC 9001 §8.2) and refuses a missing ALPN on the server (`:84-90`);
  the client's ALPN is checked after the handshake instead (`:551-562`), which is the only point at
  which the negotiated value exists.
- `s3_quic_cbs_recv_rcd()`/`s3_quic_cbs_release_rcd()` (`:134-198`) hand OpenSSL a view of the crypto
  stream and release exactly what it consumed through `s3_quic_read_buffer()`, with a NULL-connection
  guard on the release path (`:182-185`) for the "closed during the handshake" case.
- `s3_quic_cbs_got_transport_params()` (`:281-317`) starts from the current defaults (`ctp = qc->ctp`)
  so an omitted parameter keeps its default, parses into a **stack copy** and only commits through
  `s3_quic_apply_transport_params()`, which validates before `s3_memcpy(&qc->ctp, …)`
  (`s3_quic.c:112`). The pass-3 §11.5 alias observation (the `s3_str_t` members of `qc->ctp` pointing
  into the TLS extension buffer) is **still true and still dormant**: I re-checked every reader of
  `qc->ctp` and they all take scalars, so nothing dereferences those strings after the callback.
- `s3_quic_handle_crypto_frame()` (`:344-412`) enforces the 64 KiB crypto buffer bound
  (`last > ctx->crypto.offset + S3_QUIC_MAX_BUFFERED` → `CRYPTO_BUFFER_EXCEEDED`, `:380-383`), drops
  duplicates, and pumps the handshake (`SSL_do_handshake()`) or the post-handshake reader
  (`SSL_read(…, NULL, 0)`, `:441`) as appropriate. The server refusing post-handshake CRYPTO from a
  client (`:358-372`) is correct for TLS 1.3.
- `s3_quic_handshake()` (`:468-641`) drives the whole state machine: `SSL_do_handshake()`, the
  `handshake_rejected`/`qc->error`/`WANT_READ` split, the 0-RTT stream start on the early keys
  (`:524-540`), ALPN confirmation, HANDSHAKE_DONE and NEW_TOKEN on the server, the key-update
  pre-generation (RFC 9001 §9.5), the client's output flush before the handshake context is dropped,
  MTU discovery, the server's socket fan-out, and the post-handshake ticket pump. The only defect on
  this path is the early discard of §3.3.
- `s3_quic_ssl_tls_init()` (`:643-681`) registers the `OSSL_DISPATCH` table, sizes and serialises the
  local transport parameters, and installs them. `s3_quic_init_connection()` (`:683-729`) creates the
  server-side SSL, derives the local stateless-reset token from the freshly issued CID, and arms 0-RTT.
  `s3_quic_client_init_connection()` (`:731-796`) allocates the client SSL, restores a stored session,
  sets ALPN and connect state, and arms 0-RTT only when a session was restored.

### 11.4 obs — the client SSL leaks on the early error paths

`s3_quic_client_init_connection()` returns `S3_ERROR` at `:747-749` (SSL_new failed — nothing to free)
and at `:767-770` (ALPN refused) *after* `SSL_new()` succeeded but *before* `c->ssl` is assigned
(`:772`). On the second path the `SSL *` is never `SSL_free()`d: the `s3_ssl_conn_t` wrapper is
pool-allocated and goes away with the pool, the OpenSSL object does not. One-shot failure at connect
time, so the leak is bounded by the number of failed connects in a process lifetime — worth an
`SSL_free()` in the error path, not urgent.

---

## 12. Pass-3 residuals re-checked at today's `main`

| Residual (pass-3 doc) | Site today | Status |
|---|---|---|
| **I3-5** `disable_active_migration` parsed and emitted, never enforced | `s3_quic_transport.c:1803-1815` (parse), `:2176-2179`/`:2243-2246` (emit), `s3_quic_migration.c` (no enforcement) | **Still open.** Unchanged, still unreachable: `s3_quic_conf_t.disable_active_migration` exists (`s3_quic.h:132`) and is copied into `tp` (`s3_quic_transport.c:2119`), but no `app/` code sets it. The in-code comment now documents the decision. RFC 9000 §9 still wants an error when a peer migrates after we advertised the flag; keep as an embedder-only item. |
| **I3-6** idle re-arm sites pass a possibly-zero timeout to `s3_event_add_timer()` | `s3_quic.c:147-161` (`s3_quic_arm_idle_timer()`), callers `s3_quic.c:125`, `:192`, `:741`, `s3_quic_output.c:127`, `:1498` | **Closed as fixed.** Every site now goes through `s3_quic_arm_idle_timer()`, which deletes the timer when the effective timeout is 0 ("no limit", RFC 9000 §10.1) instead of arming a 0 timer. `s3_quic_idle_timeout()` (`s3_quic.c:131-144`) computes the effective `min` with 0 = no-limit handled. No remaining raw `s3_event_add_timer(c->read, …)` in the tree. |
| **§11.5(a)** `control_flow()` advances before testing | `s3_quic_streams.c:1730-1742` | **Still true, still harmless** (§9.1). |
| **§11.5(b)** ACK-ECN has no arithmetic | `s3_quic_transport.c:726-791` | **Still true** — counters are parsed and logged only. |
| **§11.5(c)** non-reentrant `static` GSO buffer | `s3_quic_output.c:423-424` | **Still true, and wider than pass-3 recorded**: the receive plaintext (`s3_quic.c:1217`), the datagram buffer (`s3_quic_output.c:147`), the packet buffer (`:640`), the VN buffer (`:914`), the early-CC buffers (`:1094-1095`) and `frame_sendto`'s buffers (`:1376-1377`) are all function-static (§3.1). |
| **§11.5(d)** `qc->ctp` string aliases into the TLS extension buffer | `s3_quic.c:112` + `s3_quic_ssl.c:298-305` | **Still true and still dormant** — re-verified every `qc->ctp` reader (§11.3). |
| **§11.5(e)** unbounded `initial_max_streams_*` | `s3_quic_transport.c:1882-1895`, `s3_quic.c:109-110` | **Still true, and still only a permission**: the value bounds what *we* may open; the out-of-order stream creation loop is bounded by it (`s3_quic_streams.c:538`), so a huge advertisement lets us open many streams but allocates nothing. RFC 9000 §18.2's "reject above 2^60" is still unimplemented. |
| **§11.5(f)** IPv4 source-address cmsg never attached | `s3_quic_output.c:538-542`, `:856-867` → `s3_set_srcaddr_cmsg()` | **Still true** (unchanged; the second cmsg is created but the IPv4 branch requires a level/type the QUIC caller never sets). |
| **§13.2** spoofed-path liveness | `s3_quic.c:1102-1112`, `s3_quic_migration.c:447-535` | **Closed, no defect** — see §8.3: a spoofer cannot decrypt a 1-RTT packet, and a genuine rebinding peer does get its PATH_CHALLENGE. |
| **§13.3.2** missing `odcid->len` bound in `s3_quic_new_token()`; `pkt->odcid = pkt->dcid` alias | `s3_quic_tokens.c:125-128`, `:299-319` | **Closed as fixed** — both present (§6.1). |
| **§13.3.3** CID counted but not freed in `s3_quic_retire_client_id()`; unguarded `nclient_ids--` | `s3_quic_connid.c:213-247`, `:355-357` | **Half closed.** The `nclient_ids--` guard is there (`:355`). The "used CID attached to no path returns `S3_OK` without retiring" (`:246`) is **still true**: the `while` over `qc->paths` can fall through for a `used` CID whose path was already freed, leaving it in `client_ids` and counted. Peer-only self-harm, as pass-3 said. |

No regression found in any of the above: every site that pass-3 described as fixed is fixed at
`880a48a`, and every site it described as open is still open in the same shape.

---

## 13. Findings summary for this part

**P0: none. P1: none.**

P2 (8):

1. §1.1 `s3_quic_protection.c:423` — `in->len -= S3_QUIC_TAG_LEN` unguarded in the exported
   `s3_quic_crypto_open()`/`seal()`; size_t underflow → unbounded `EVP_CipherUpdate`.
2. §1.2 `s3_quic_protection.c:791` — the 16-byte HP sample bound is enforced only by the two callers'
   padding, not by `s3_quic_encrypt()`.
3. §2.1 `s3_quic_transport.c:1939-2005` — duplicate transport parameters accepted, last wins
   (RFC 9000 §7.4 requires a connection error).
4. §2.2 `s3_quic_transport.c:2126-2133` — `create_transport_params()` ignores its `end` argument.
5. §3.1 `s3_quic.c:1217` (and six more sites) — per-packet plaintext and every packet buffer are
   function-statics: single-event-loop only, undocumented as an API constraint.
6. §3.3 `s3_quic_ssl.c:604-609` — the client discards Handshake keys at handshake *completion* instead
   of confirmation; a lost Finished or server flight wedges the handshake permanently.
7. §7.1 `s3_quic_connid.c:131-132` — CIDs and SR tokens compared with `strncmp` (NUL-terminated) on
   binary data, so a reused sequence number with a different CID/token can go undetected.
8. §11.1 `s3_quic_ssl.c:789` — leftover `fprintf(stderr, "DIAG-CLI-ENABLE-REFUSED\n")` on a reachable
   path.

Observations (18): §1.3 (two HKDF prefix builders, one checked), §1.4 (PN write-back precedence),
2.4 (VN never processed), §3.4 (client adopts SCID without a DCID check), §3.5 (`ctx->sending` not
drained by `discard_ctx`), §3.6 (flood heuristic semantics), §4.3 (`ack_delay` shift), §4.4
(`in_flight` floor), §5.2 (`payload_size` under-fill by one byte), §5.3 (`frame_sendto` frees the frame
but returns `S3_AGAIN`), §6.2 (zero address hash on EVP failure), §7.3 (`create_client_id` copies an
unbounded length), §8.2 (`path->tries` double meaning), §9.2 (`flow` underflow shape), §9.3 (streams
share the parent fd), §10 (two OOM leaks), §11.2 (NULL cipher), §11.4 (client SSL leak on the ALPN error
path).

**What this part did not do:** no new runtime probe was run — the 48/48 ctest baseline of part 1 stands
and this part is a reading review, so the two P2 items that would benefit from a probe (§3.3's
loss-wedge, §7.1's `strncmp`) are argued from the code only. The `s3_ssl.{c,h}` file itself is out of
scope here (part 1, §7) and its findings are not re-stated.

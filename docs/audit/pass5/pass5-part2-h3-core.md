# PASS-5 line-by-line review — part 2 of 7 (`src/h3` entire tree, `src/core` entire tree)

Reviewer: engineer. Baseline: local branch `review/pass5-line-review` off `origin/main` **880a48a (v0.5.16)**,
working tree clean. REPORT-ONLY — no code changes, no GitHub ops.

Severity legend (same as part 1, `pass5-line-review.md`):
**P0** exploitable memory-safety / auth bypass · **P1** remotely reachable DoS or trust/key-material weakness ·
**P2** hardening / local-only / correctness · **obs** observation, no action demanded.

Already covered by part 1 and **not re-flagged here**: FZ1 (`s3_h3_parse.c:4823-4828`, `:4876-4881`) and FZ2
(`:4886-4925`) — verified present and correct there, and re-read again in context in §1.1 below.
Part-1 O-1.1 (stale `value.len` on the empty-value parks at `:5055`, `:5166`, `:5290`) is **closed as harmless**
in §1.2 with the reason part 1 did not have (the per-field `s3_memzero`).

Files in scope: `src/h3/{s3_h3.h, s3_h3_parse.{c,h}, s3_h3_table.{c,h}, s3_h3_encode.{c,h}, s3_h3_uni.{c,h}}`,
`src/core/{s3_base.h, s3_buf.{c,h}, s3_core.h, s3_crc32.{c,h}, s3_log.{c,h}, s3_palloc.{c,h}, s3_queue.h,
s3_rbtree.{c,h}, s3_str.h, s3_string.{c,h}}` — 11 492 lines total, of which `s3_h3_parse.c` is 6082 (≈4150 of
those are the static HPACK Huffman decode table at `:81-4237`; the code is `:1-80` + `:4238-6082`).

Summary of findings: **0 × P0, 1 × P1, 7 × P2, 17 × obs** (see the table in §6). The one P1 is B-1 (dynamic
table memory never returned, pre-auth, ~170× amplification); the most likely P0-in-waiting is B-2
(`s3_h3_enc_insert`'s 1024-byte stack buffer, guard after the write, unreachable from today's single caller).

---

## 1. `src/h3/s3_h3_parse.c` — QPACK / HTTP/3 state machines

Port fidelity: the whole file is a close port of nginx `ngx_http_v3_parse.c` + `ngx_http_huff_decode.c`, and
every state machine was compared arm-by-arm against the reference shape. The varlen-int, prefix-int, literal,
field-representation, control, settings, encoder, decoder, data and uni machines are structurally identical to
the reference; the differences are the ssh3-c additions (the FZ1/FZ2 parks, the size caps, the `S3_*` error
returns) and they are all on the conservative side.

### 1.1 Correct by inspection (no finding)

- `:4338-4418` `s3_h3_parse_varlen_int` — 8 bytes max, the 4 length forms keyed on the two leading bits, the
  final `& 0x3fffffffffffffff` mask. No path reads past `b->last`; the `st->state` walk is
  `sw_start→2→3→4→5→6→7→8` and every arm either `goto done` (which resets `st->state = sw_start`) or advances.
- `:4238-4306` the Huffman decoder — `s3_h3_huff_decode_codes[256][16]` (`:88`, declared at `:81-86`) is indexed
  by `[*state][bits]` where `state` is a `u_char` (0–255, so the first dimension is exactly covered) and `bits`
  is a nibble (0–15); the struct fields are all `u_char`, so no state value can overflow the next index. The
  "bad code" test (`code.next == *state`, `:4294`) is the reference's illegal-transition marker, `last` resets
  `*state` to 0 (`:4281`) so a value can be decoded with the same state across `S3_AGAIN` re-entries, and the
  write is `*(*dst)++` into the reservation the literal parser made. The 4150-line table itself was checked
  structurally (256 groups of 16, the `/* n */` index comments ascending and matching, every `emit` byte 0/1).
- `:4420-4475` `s3_h3_parse_prefix_int` — the only place an unbounded integer could be assembled, and the
  `st->shift == 56 && ((ch & 0x80) || (st->value & 0xc000000000000000))` guard (`:4455`) is checked **before**
  the continuation test, so the maximum accepted value is < 2^62 and the `<< 56` addition cannot set bit 63.
  `st->shift`/`st->value` are re-initialised in `sw_start`, so a re-entry after `S3_AGAIN` cannot carry a stale
  shift. This is the gate that makes every `st->index` / `st->length` in the file ≤ 2^62.
- `:4477-4618` `s3_h3_parse_headers` — the frame-type rejection matrix matches RFC 9114 §7.2.2 (v2 frames +
  DATA/GOAWAY/SETTINGS/MAX_PUSH_ID/CANCEL_PUSH/PUSH_PROMISE refused on a request stream); a zero-length HEADERS
  is `FRAME_ERROR`; the `st->length == 0 && rc == S3_AGAIN` pairs at `:4557` and `:4587` are the correct
  "frame ended mid-element" refusals; the local-buffer split (`start_local`/`end_local`, `:4308-4323`) keeps
  every sub-parser inside the declared frame length, and `end_local` charges exactly the consumed bytes
  (`*pn -= loc->pos - b->pos`) before publishing `b->pos`, so a sub-parser cannot eat the next frame.
- `:4620-4702` `s3_h3_parse_field_section_prefix` — negative-base refusal at `:4684`, and the base arithmetic
  (`insert_count - delta_base - 1` / `insert_count + delta_base`) is done only after `s3_h3_decode_insert_count`
  has bounded `insert_count`, so neither branch can wrap.
- `:4704-4786` `s3_h3_parse_field_rep` — the 5 representation dispatch on the top three bits is the RFC 9204
  §4.5.2/4.5.3 table, and `st->state = sw_start` on the `S3_DONE` path only, so a partial field line resumes in
  the same representation.
- `:4940-4994` / `:4996-5090` / `:5194-5236` — the dynamic-index conversion `st->index = st->base - st->index - 1`
  can underflow to ~2^64 when `index >= base`, but `s3_h3_lookup` (`table.c:505`) tests `index < dt->base` first
  and then `index - dt->base >= dt->nelts`, so both the underflowed value and a post-base `base + index` are
  rejected as `DECOMPRESSION_FAILED` before `dt->elts[...]` is touched. No OOB.
- `:6014-6082` `s3_h3_parse_uni` — type dispatch on the varlen value; the unknown-type arm consumes the buffer
  and returns `S3_AGAIN` (see obs O-1.4).

### 1.2 The empty-value parks are safe *because* of the per-field memzero (closes part-1 O-1.1)

Part 1 flagged `:5055`, `:5166`, `:5290` (`st->value.data = (u_char *)""` with `st->value.len` left alone) as a
log-only over-read. It is worth recording *why* it cannot be more than that, because the reason is not local to
those lines: `s3_h3_parse_field_rep` zeroes the whole field state once per field line —

`s3_h3_parse.c:4721`
```c
        s3_memzero(&st->field, sizeof(s3_h3_parse_field_t));
        st->field.base = base;
```

— so at every one of the three parks `st->value.len` is **0**, not stale, and the downstream consumer
(`app/ssh3_server.c:1796 s3_srv_h3_store`, which does `memcpy(dst, value->data, min(value->len, size-1))`)
copies zero bytes. The parks are therefore correct as written; the only reader that could ever see a non-zero
length there is the debug log (`%V`), exactly as part 1 said. **No new finding** — recorded so the next reader
does not have to re-derive it. (If the memzero is ever moved or the parks are copied to a site outside
`field_rep`, this becomes a real over-read; worth a one-line comment at the memzero.)

### 1.3 P2 — unbounded per-connection pool amplification from dynamic-table references

`s3_h3_parse_lookup` copies every dynamic-table name and value into the **connection** pool:

`s3_h3_parse.c:5341-5361`
```c
    if (name) {
        p = s3_pnalloc(c->pool, name->len + 1);
        ...
        s3_memcpy(p, name->data, name->len);
    }
    if (value) {
        p = s3_pnalloc(c->pool, value->len + 1);
```

The copy itself is the reference behaviour (nginx does the same, because a dynamic entry can be evicted
mid-section). What is not bounded here is the *count*: `s3_h3_parse_headers` loops `sw_field_rep` until the
frame length is exhausted and there is no field-count limit, no total field-section byte limit, and
`c->pool` is the connection pool (never reset per request). One indexed field line is 1–3 bytes on the wire and
copies up to `2 × (S3_H3_MAX_TABLE_CAPACITY − 32)` = ~8 KiB from the table into the pool, so a peer that has
filled the dynamic table with a couple of maximum-size entries can turn a 1-byte field line into an ~8 KiB
pool allocation, repeatable for the life of the connection: roughly a 4000× wire-to-memory amplification with
no ceiling. The static-table path (`s3_h3_lookup_static`) does not copy, so only dynamic references are
affected, and the table needs the peer's encoder stream to fill it first (see B-1 for the cheaper variant of
the same primitive).

Fix direction (not applied): bound the per-section field count and total decoded field bytes (nginx's
`large_client_header_buffers` shape), and/or keep the copy but account it against a per-request budget.

### 1.4 obs — insert-buffer overflow is reported as an internal error, not an encoder-stream error

`s3_h3_parse.c:4840-4846`
```c
            if (st->buf) {
                if ((size_t)(st->buf->end - st->buf->last) < n + 1) {
                    s3_log_error(S3_LOG_INFO, c->log, 0, "not enough dynamic table capacity");

                    st->last = NULL;
                    return S3_ERROR;
                }
```

nginx returns `NGX_HTTP_V3_ERR_ENCODER_STREAM_ERROR` here. `S3_ERROR` is the "internal error" code the app
maps to "shut the stream down" (`app/ssh3_server.c:2933`), so the peer is not told *why*, and a future caller
that distinguishes recoverable QPACK errors from internal ones would mis-handle it. Cosmetic today.

### 1.5 obs — zero-length field name aborts without restoring `st->state`

`s3_h3_parse.c:5126-5128` (`field_l`) and `:5769-5771` (`field_iln`) both
```c
            if (st->literal.length == 0) {
                return S3_ERROR;
            }
```
leave `st->state` in the middle of the machine. This is the same shape part 1 flagged as O-1.2 (the
`s3_h3_parse_field_lpbi()` error path that FZ1 had to defend against), and it is harmless only because every
current caller drops the stream/connection on `S3_ERROR`. The `s3_h3_insert` gate at `table.c:212`
(`name->len == 0 → ENCODER_STREAM_ERROR`) already makes the empty name unreachable on the encoder side, so the
two guards are consistent; the note is that "reset state on error" is still the missing convention.

### 1.6 obs — duplicate / contradictory SETTINGS are accepted silently

`s3_h3_parse_settings` (`:5481-5531`) walks id/value pairs and calls `s3_h3_set_param` per pair with no
duplicate detection, so a peer can send `QPACK_MAX_TABLE_CAPACITY` twice. RFC 9114 §7.2.8 makes a duplicate
identifier a `SETTINGS_ERROR`; here the second value wins for `h3c->peer_capacity` while
`s3_h3_enc_capacity` (`table.c:895`) refuses to shrink the encoder table, so the two records can disagree (see
obs B-6). One `if (id <= last_id) return SETTINGS_ERROR` closes it. Not a memory-safety issue.

### 1.7 obs — `s3_h3_parse_uni` unknown-stream arm swallows data and never completes

`s3_h3_parse.c:6076-6079`
```c
        case sw_unknown:

            b->pos = b->last;
            return S3_AGAIN;
```
An unknown uni stream type is drained into the void for the life of the stream. That is the right *shape* for
a stream this side does not care about, but the function never returns `S3_DONE` for it, so the integration
layer cannot tell "finished" from "still skipping" — a peer can keep such a stream open indefinitely and the
state machine will keep answering `S3_AGAIN`. The comment at `:6038-6043` says registration is P3-wave-2 work;
this note is just that the unknown arm will need a terminal state then.

### 1.8 obs — DATA frame length is not capped anywhere in the parser

`s3_h3_parse_data:5981-5992` accepts any `st->length` up to 2^62 for a DATA frame and hands it to the caller as
`S3_OK` with `st->length` set. That is correct layering (the body is the caller's to stream), but there is no
`S3_H3_MAX_*` constant in this file for it, unlike the field-size cap at `:30`, so any future body-size limit
has to be invented by the caller. Noted for the P3 session layer, not a defect.


---

## 2. `src/h3/s3_h3_table.c` (+ `s3_h3_table.h`) — static table, dynamic table, encoder side

The static table (`:31-133`) is the RFC 9204 Appendix A list verbatim: 99 entries, indices 0–98, in the
canonical order (`:authority`/`""` at 0 … `x-frame-options`/`sameorigin` at 98). Spot-checked against the RFC
at every 10th index and at the four entries the server's own verdict depends on (`:method`, `:path`,
`:authority`, `authorization` at 15–21, 1, 0, 84). `s3_h3_lookup_static` bounds-checks `index >= nelts`
(`:473`) before touching the array, so a static index of 99+ is `DECOMPRESSION_FAILED`, not an OOB read.

The dynamic table is the nginx structure ported to pool memory: `elts` is an array of `(capacity/32)+1`
pointers (`:330`, `:901`), each entry costs `name->len + value->len + 32` (`:12`), so `nelts ≤ capacity/32 + 1`
holds by construction and the `+1` slot absorbs the transient `nelts+1` between `insert` (`:246`) and `evict`
(`:251`). Verified: an entry can never be larger than `capacity` (`:221`), so the accounting cannot make
`dt->size` exceed the sum of the live entries, which is what `s3_h3_evict`'s `while (dt->size > target)` loop
relies on.

### B-1 (P1) — the dynamic table never gives memory back: two unbounded-growth primitives, both pre-auth

Both sides of the table allocate from the **connection pool** and nothing is ever released before the
connection dies. `s3_h3_cleanup_table` (`:347-355`) is deliberately empty:

```c
void
s3_h3_cleanup_table(s3_h3_session_t *h3c)
{
    /* ssh3-c: the entries and the index array live in the connection
     * pool (nginx frees the malloc'ed ones here); nothing to release */
    (void)h3c;
}
```

and `s3_h3_evict` drops the *bookkeeping* only:

`s3_h3_table.c:370-385`
```c
    while (dt->size > target) {
        field = dt->elts[n++];
        size = s3_h3_table_entry_size(&field->name, &field->value);
        ...
        /* ssh3-c: pool memory, no per-entry free (nginx: ngx_free) */
        dt->size -= size;
    }
```

The reference (`ngx_http_v3_insert` / `ngx_http_v3_evict`) `ngx_alloc`s each entry and `ngx_free`s it on
eviction, which is what makes the table's 4 KiB capacity a real memory bound. Here it is only a *bookkeeping*
bound, and there are two ways for a peer to exploit the gap. Both are reachable on the encoder uni stream
before any authentication — the CONNECT request (which carries the JWT) is a later, separate stream.

**(a) capacity oscillation, ≈170× amplification.** `s3_h3_set_capacity` re-allocates the index array whenever
the new capacity is larger than the previous one:

`:317-340`
```c
    if (s3_h3_evict(c, capacity) != S3_OK) { ... }

    dt = &h3c->table;
    max = capacity / 32;
    prev_max = dt->capacity / 32;

    if (max > prev_max) {
        elts = s3_palloc(c->pool, (max + 1) * sizeof(void *));
```
Alternating `Set Dynamic Table Capacity 4096` (4 bytes on the wire) and `… 32` (2 bytes) makes
`max > prev_max` true on every other instruction, so each 6-byte cycle allocates a fresh 129-pointer array
(1032 bytes) and abandons the old one. A peer can leak ~1 KiB of daemon memory per 6 bytes it sends, with no
ceiling and no authentication. The old array is *also* still referenced by nothing, so this is pure garbage.

**(b) insert churn, ≈1:1.** Every `Insert With Literal Name` / `Insert With Name Reference` /
`Duplicate` instruction allocates `sizeof(s3_h3_field_t) + name->len + value->len` (`:233`) from the pool and,
after eviction, releases nothing. The table's own size accounting stays ≤ 4096 while the process grows by up to
4 KiB per instruction, so a long-lived connection grows the daemon without limit (no amplification beyond the
huffman 8/5, but no ceiling either, and the peer's protocol obligation — "the table is 4 KiB" — is what makes
this a surprise rather than an ordinary upload).

Fix direction (not applied): keep the entries in `ngx_alloc`-style heap and `free()` them in `s3_h3_evict`, or
keep the pool but recycle the slots (the table's live set is already bounded, so a fixed array of
`capacity/32 + 1` pre-allocated entries would remove both primitives); and only re-allocate `elts` when the
capacity *shrinks* below the allocated size, never on a grow-back.

### B-2 (P2) — `s3_h3_enc_insert` writes an unbounded instruction into a 1024-byte stack buffer; the guard is after the write

`s3_h3_table.c:918-950`
```c
static s3_int_t
s3_h3_enc_insert(s3_connection_t *pc, s3_str_t *name, s3_str_t *value)
{
    u_char                 buf[1024], *p;
    ...
    p = (u_char *)s3_h3_encode_insert_literal(p, name, value);
    n = (size_t)(p - buf);

    if (n > sizeof(buf) || s3_h3_enc_send_instruction(pc, buf, n) != S3_OK) {
        return S3_DECLINED;
    }
```
`s3_h3_encode_insert_literal` (`s3_h3_encode.c:612-629`) is a pure writer — `1 + prefix(name->len,6) +
name->len + prefix(value->len,7) + value->len` bytes, no capacity argument — so the `n > sizeof(buf)` test can
only ever observe an overflow that has already happened. Any name+value pair above ~1018 bytes smashes the
frame of `s3_h3_enc_insert` (and the caller's `p` / return address) with attacker-adjacent data.

**Reachability today: none.** The only production caller of the encoder path is
`app/ssh3_server.c:1956-1963`, which encodes exactly one field, `server: <version string>`, with the value
capped at 191 bytes by `u_char version[192]`. That is why this is P2 and not P0 — but it is a P0 the moment a
caller encodes a peer-influenced or long header (a `:authority` with a long host, an echoed request field, a
longer version string), and the guard being *after* the write means it will not help when that day comes. The
one-line fix is to measure first (`s3_h3_encode_insert_literal(NULL, name, value)` already returns the exact
size, `:618-621`) and `DECLINED` before writing, or to size `buf` from the table capacity (4096 + 40).

### B-3 (P2) — `s3_h3_insert` / `s3_h3_enc_insert` memcpy with a zero length and a NULL source

`s3_h3_table.c:242-244`
```c
    field->value.data = s3_cpymem(field->name.data, name->data, name->len);
    field->value.len = value->len;
    s3_memcpy(field->value.data, value->data, value->len);
```
Both the name and the value go through `memcpy`-family calls unconditionally. A zero-length string with
`data == NULL` is legal as an `s3_str_t` everywhere else in the tree (`s3_str.h`), and `memcpy(dst, NULL, 0)`
is UB — the two parsers work around it by parking the static `""` (`parse.c:5693-5698`, `:5809-5814`, with a
comment naming exactly this trap), which means the *API* is unsafe and two call sites remember. `s3_h3_insert`
and `s3_h3_enc_insert` are both exported (`s3_h3_table.h:41`, `:59`); a `value->len ? memcpy : (void)0`, or
normalising at the top of each function, removes the class.

### B-4 (obs) — `s3_h3_enc_lookup` computes an underflowed relative index on the "already present" probe

`s3_h3_table.c:1013`
```c
            *index = (s3_uint_t)(et->ack_insert_count - 1 - k);
```
The `acked_only` guard at `:994` keeps `k + 1 <= ack_insert_count`, so the subtraction is sound on the
reference path (`s3_h3_enc_field:1035`). The second probe (`:1043`, `acked_only = 0`) deliberately scans
unacked entries too, where `k` can be ≥ `ack_insert_count` and the result wraps to ~2^64 — harmless only
because that caller discards `index` (`if (… != S3_OK) { (void)s3_h3_enc_insert(...); }`). Any future reuse of
that out-parameter would emit a bogus index; computing it under `if (k < et->ack_insert_count)` costs nothing.

### B-5 (obs) — `s3_h3_enc_capacity` records a capacity it refuses to apply

`s3_h3_table.c:892-897`
```c
    h3c->peer_capacity = capacity;
    et = &h3c->encoder;

    if (capacity == 0 || capacity <= et->capacity) {
        return S3_OK;
    }
```
`peer_capacity` (the gate `s3_h3_enc_field:1031` reads) always takes the new value, while the table itself is
only ever grown. A peer that sends `QPACK_MAX_TABLE_CAPACITY` twice with a decreasing value (obs 1.6) leaves
the encoder inserting into a table larger than the peer now advertises. Self-inflicted on the peer's decoder,
and SETTINGS arrive once in practice, so this is dormant — but the two records should move together.

### B-6 (obs) — `s3_h3_evict` has no `n < dt->nelts` guard

`:370-379` walks `dt->elts[n++]` until `dt->size <= target`, trusting that `size` is exactly the sum of the
live entries' sizes. It is today (both sides compute the size with the same macro, `:12`), so the loop is
correct. A defensive `if (n >= dt->nelts) break;` (or an assertion) would keep a future accounting slip from
turning into an array walk over uninitialised pointers, which is the worst failure mode in this file.

### B-7 (obs) — `s3_h3_inc_insert_count` can be made to wrap, but the guard fires first

`:454-460`
```c
    et->ack_insert_count += inc;

    if (et->ack_insert_count > et->insert_count) {
        ...
        et->ack_insert_count = et->insert_count;
        return S3_H3_ERR_DECODER_STREAM_ERROR;
    }
```
`inc` is attacker-chosen (≤ 2^62 by the prefix-int cap). A single `inc > insert_count` is caught, clamped and
turned into a stream error, so reaching the 2^64 wrap needs the count to already be near 2^64 — impossible
after the first bogus increment. Correct as written; noted because the `+=` before the check is the shape that
usually is not.

---

## 3. `src/h3/s3_h3_encode.c` — field/instruction encoders and the Huffman encoder

No memory-safety finding of its own (B-2 is the caller's buffer). The measure/write convention was checked
pair by pair, because that is where this file can hurt a caller:

- `s3_h3_huff_encode` (`:176-248`) uses the **source length as its destination capacity**: every write is
  preceded by `if (hlen + sizeof(buf) >= len) return 0;` (`:213`, `:236`), so it never writes more than `len`
  bytes and declines instead. It also declines exactly when the Huffman form is not shorter, which is what makes
  the callers' `hlen == 0 → raw form` fallback safe: a decline implies `huff_len ≥ len`, so the raw write always
  fits inside the reservation the measure made for the Huffman form (I checked the prefix-int growth case too —
  `prefix_int(NULL, len, 3)` ≥ `prefix_int(NULL, huff_len, 3)` whenever `len ≤ huff_len`, so the extra prefix
  byte is covered as well).
- `s3_h3_huff_len` (`:160-174`) and `s3_h3_huff_encode` walk the same two tables with the same per-symbol
  lengths, so the measure is exact rather than an upper bound.
- `s3_h3_encode_field_l` / `_lri` / `_lpbi` (`:392-497`, `:513-555`) — the `p == NULL` measure branch returns
  exactly what the write branch writes; the `p1/p2` dance (write the plain length, then rewrite the Huffman
  length and `memmove` the payload down) is bounded by the measure in both forms. Correct, but the contract is
  implicit: none of these takes a capacity, and every one of them writes at least `len` bytes into `p`. The
  one caller that got it wrong is B-2.
- `s3_h3_encode_prefix_int` (`:310-346`) — `1 << prefix` is fine for the prefixes used (3,4,5,6,7,8); the
  continuation loop is bounded by `value >= 128`, i.e. at most 10 bytes, inside `S3_H3_PREFIX_INT_LEN` (11,
  `s3_h3.h:18`). `s3_h3_send_inc_insert_count`'s `u_char buf[S3_H3_PREFIX_INT_LEN]` (`table.c:713`) is
  therefore correctly sized for the largest `inc` the prefix-int parser can produce.
- `s3_h3_encode_varlen_int` (`:261-308`) — writes 8 bytes for anything above 2^30 with no check that the value
  fits the 62-bit form; callers pass frame lengths the caller itself computed, so the only failure mode is an
  invalid frame on the wire, not an overflow.
- `s3_h3_encode.h` and `s3_h3_uni.h` were checked against the definitions: every prototype has exactly one
  definition with a matching signature, and `s3_h3_parse.h`'s public trio (`parse_headers`/`parse_data`/
  `parse_uni` + `s3_h3_huff_decode`) matches too. No stale or missing declaration.

---

## 4. `src/h3/s3_h3_uni.c` (+ `s3_h3_uni.h`) — uni-stream registration, session bring-up, send helpers

The registration/lifecycle shape is sound: `s3_h3_register_uni_stream` refuses a second stream on the same
slot (`created_streams & (1u << index)`, `:270-276`, index ∈ 0–5 so the shift is in range), the unknown-type
arm returns `S3_DECLINED` and the caller switches to the discard handler with `STOP_SENDING` (`:382-398`),
which is the RFC 9114 §6.2 behaviour (and the B20 fix the comments describe), and `s3_h3_init_session`
registers its pool cleanup *before* it creates anything (`:940-946`), so a partial bring-up still cleans up.

### U-1 (P2) — the flood check's denominator is dead, so it is a fixed 8 MiB lifetime cap

`s3_h3_uni.c:998-1014`
```c
    h3c = s3_h3_uni_get_session(c);

    if (h3c->total_bytes / 8 > h3c->payload_bytes + 1048576) {
        s3_log_error(S3_LOG_INFO, c->log, 0, "http3 flood detected");
```
`h3c->payload_bytes` is **never incremented anywhere in the tree** (`grep payload_bytes`: declaration at
`s3_h3.h:109`, this read, and `tests/test_h3_uni.c:425` asserting it is 0). The condition therefore degenerates
to `total_bytes > 8 MiB`, i.e. a *lifetime* cap on the connection's control-plane traffic rather than the
ratio-of-payload heuristic the reference has. Two consequences worth knowing:

- the check is the only thing bounding B-1's pool growth per connection: an attacker gets 8 MiB of
  control-plane wire, which at the oscillation amplification below is already ~1.4 GiB of pool;
- `total_bytes` is also incremented by *our own* sends (`:555`, `:621`, `:667`, `:718`, `:762`, `:805`,
  `table.c:740`), so a busy but legitimate session counts toward its own flood budget. With today's traffic
  (a few bytes per response) that is far from 8 MiB, but the check as written is not the one the comment
  describes; incrementing `payload_bytes` on the bidi data path (or dropping the `/8` ratio and naming the
  constant) is the fix.

### U-2 (P2) — a closed flow-control window is treated as a fatal connection error in all five send helpers

`s3_h3_uni.c:623-627` (and the identical shape at `:669-673`, `:720-724`, `:764-768`, `:807-811`, plus the
bring-up send at `:557-561`)
```c
    m = s3_quic_stream_send(cc, buf, n);

    if (m != (ssize_t)n) {
        goto failed;
    }
```
`s3_quic_stream_send` (`src/event/quic/s3_quic_streams.c:976-999`) returns `S3_AGAIN` when the peer's
`max_stream_data` window is closed and a **short count** when it opens partially — both are ordinary, resumable
states, and the app's own h3 send path handles exactly that (`app/ssh3_server.c:1972-1984` queues the tail on
`S3_AGAIN`). Here every non-full send falls into `failed:`, which calls `s3_quic_finalize_connection(...,
S3_H3_ERR_EXCESSIVE_LOAD, ...)` and closes the stream. A peer that advertises a zero uni-stream window (or just
runs a tight window while a decoder instruction is in flight) makes the daemon tear the session down. The
`failed:` labels should distinguish `S3_AGAIN`/short (re-arm, retry) from `S3_ERROR`.

### U-3 (obs) — the registration trigger is a magic enum value

`s3_h3_uni.c:56` + `:378`
```c
#define S3_H3_UNI_PARSE_TYPE_STATE 1
...
        if (!us->registered && us->parse.state > S3_H3_UNI_PARSE_TYPE_STATE) {
```
`S3_H3_UNI_PARSE_TYPE_STATE` mirrors the *anonymous* enum inside `s3_h3_parse_uni` (`parse.c:6018`, where
`sw_type` happens to be 1). The two files are coupled by a number with no compile-time tie: reordering that
enum (a routine edit) silently disables uni-stream registration, and the symptom would be "the peer's control
stream is never registered" rather than a build failure. Exporting the enum, or a `s3_h3_parse_uni_typed(st)`
predicate, removes the trap.

### U-4 (obs) — `s3_h3_close_uni_stream` writes through `us->parent` with no liveness check

`s3_h3_uni.c:205-209`
```c
    us = c->read->data;

    if (us != NULL && us->index >= 0) {
        s3_h3_get_session(us->parent)->known_streams[us->index] = NULL;
    }
```
Two unchecked dereferences (`us->parent` → the parent connection, then its `data` → the session). During an
orderly teardown this is fine: the session lives in the parent pool, and the pool is only freed after its
cleanup handlers have run. But nginx guards exactly this spot with `c->destroyed` because a stream event can
outlive the connection object, and the ssh3-c quic layer keeps posting stream events from per-context queues
(`s3_post_event`). If a stream event ever fires after the parent pool is destroyed, this is a write into freed
memory. A `us->parent != NULL && s3_quic_get_connection(us->parent) != NULL` guard, or a `parent->destroyed`
flag, makes it explicit.

### U-5 (obs) — the dummy read handler treats "no data" as a protocol violation

`s3_h3_uni.c:478-484`
```c
    if (rev->ready) {
        if (c->recv(c, &ch, 1) != 0) {
            s3_quic_finalize_connection(us->parent, S3_H3_ERR_NO_ERROR, NULL);
```
`c->recv` returns `S3_AGAIN` for "nothing available" (the same call is used that way in the read handler at
`:334`), and this test accepts only `0`. Under a stale `ready` flag that is a spurious `NO_ERROR` connection
finalize. Also, EOF (`0`) is accepted silently and the handler returns with the stream still armed, where the
reference finalizes. Cosmetic-to-annoying; the check should be `n > 0` for the violation.

### U-6 (obs) — session-pointer NULL discipline is inconsistent across the h3 layer

`s3_h3_get_session(c)` is a bare `(s3_h3_session_t *)(c)->data` macro (`s3_h3.h:75`). Two call sites check it
(`table.c:449`, `table.c:884`), while `register_uni_stream` (`uni.c:229`), `uni_read_handler` (`uni.c:341`),
`check_flood` (`uni.c:1005`), `reset_stream` (`uni.c:871`) and `s3_h3_insert`/`s3_h3_lookup` (`table.c:218`,
`:502`) dereference it directly. Today the session is allocated in `s3_h3_init_session` before any stream can
be handled, so the invariant holds — but the half-checked style suggests it is not obvious to the authors
either, and a NULL session in `check_flood` is a NULL deref on the first byte of a uni stream.

---

## 5. `src/core` — pool, buffers, strings, log, queue, rbtree, crc32

This is the nginx core subset, and it is a *faithful* subset: `s3_palloc.c` is `ngx_palloc.c` line for line
(`palloc_small`/`palloc_block`'s `failed > 4` current-block advance, `palloc_large`'s four-slot reuse loop,
`pfree`'s large-only contract, the cleanup list), `s3_rbtree.c` is `ngx_rbtree.c` including the delete fixup
and the DEBUG block that nulls the removed node, `s3_queue.h` is `ngx_queue.h` including the stable merge sort,
`s3_buf.c` is the `ngx_buf.c` chain helpers, and `s3_crc32.c` is the standard reflected CRC-32 with the table
built on first use (single-threaded event loop, so the unsynchronised lazy init is fine). Nothing in the tree
needs an rbtree or the chain helpers yet, so most of this is dormant — but it was read line by line because
everything above it allocates from it.

### K-1 (P2) — `s3_create_pool` has no minimum-size guard, and `S3_MIN_POOL_SIZE` is defined but never used

`s3_palloc.c:43-54`
```c
    p = s3_memalign(S3_POOL_ALIGNMENT, size, log);
    ...
    p->d.last = (u_char *)p + sizeof(s3_pool_t);
    p->d.end = (u_char *)p + size;
    ...
    size = size - sizeof(s3_pool_t);
    p->max = (size < S3_MAX_ALLOC_FROM_POOL) ? size : S3_MAX_ALLOC_FROM_POOL;
```
With `size < sizeof(s3_pool_t)` (72 bytes on LP64) `p->d.last` already sits past `p->d.end`, the subtraction
underflows to ~2^64, and `p->max` becomes the page-size cap. The next `s3_palloc(pool, n)` then takes the
small path, computes `(size_t)(p->d.end - m) >= size` on a *negative* difference — which is huge — and writes
at `p->d.last`, i.e. past the block it just allocated. `S3_MIN_POOL_SIZE` (`s3_palloc.h:26`) exists for exactly
this check and is referenced nowhere (grep: the definition only). All current callers pass ≥ 1024
(`S3_DEFAULT_POOL_SIZE` everywhere, `app/ssh3_client.c:5167` the smallest), so this is latent; a two-line guard
using the already-defined macro removes it.

### K-2 (P2) — the log macros dereference the handle that the core function tolerates being NULL

`s3_log.h:30-36`
```c
#define s3_log_error(level, log, ...)                                                              \
    if ((log)->log_level >= level)                                                                 \
    s3_log_error_core(level, log, __VA_ARGS__)
```
but `s3_log_error_core` is written for a NULL handle:

`s3_log.c:49`
```c
    fd = (log != NULL && log->fd != S3_INVALID_FILE) ? log->fd : STDERR_FILENO;
```
So the NULL branch is unreachable through the macros: a pool created as `s3_create_pool(size, NULL)` — which
`s3_palloc_large:210` and `s3_memalign:396` both look prepared for, since they pass `pool->log` straight into
`s3_log_error` — crashes on the first allocation failure instead of logging to stderr. Either add
`(log) == NULL ||` to the four macros or drop the NULL tolerance from the core function; the current split is
the worst of both.

### K-3 (obs) — `s3_sprintf` is unbounded by contract; `s3_snprintf`/`s3_slprintf` are the bounded forms

`s3_string.c:14-25` passes `last = (u_char *)-1`, which is the nginx design (`ngx_sprintf` is for callers that
have already measured). It is worth stating in the header (`s3_string.h:36`) that this form cannot fail safely:
the in-tree users are `src/os/{unix,win}/s3_sock_ntop.c:132-141`, whose buffers are `S3_INET6_ADDRSTRLEN`-sized
and whose worst case is 39 bytes, so they are fine — and part 1's §4 already flagged the one caller elsewhere
(`s3_ssh3_aia.c:589`) that relies on a hard-wired digest length instead.

### K-4 (obs) — `%*s` takes a `size_t`, not the printf `int`

`s3_string.c:106-108` (`slen = va_arg(args, size_t)`) is documented in `s3_string.h:18`, and it is the right
choice for a size_t length — but it differs from C's `*` convention, so a caller writing `%*s, (int)len, p`
leaves the upper half of the vararg slot undefined and `slen` becomes garbage. `s3_sprintf_str` then clamps to
`last - buf` (`:340`), so the failure mode is a truncated log line rather than a crash. No caller does it today.

### K-5 (obs) — `s3_pool_cleanup_add` hands back uninitialised pool memory

`s3_palloc.c:298-326` allocates the node with `s3_palloc` and the data block with `s3_palloc` (not `pcalloc`),
so a caller that wants a zeroed block has to ask for it. `s3_h3_check_insert_count` (`table.c:609-619`) works
around this by hand (`block->queue.prev = NULL;` is the "not queued" sentinel) — correct, but it is the kind of
manual initialisation a `s3_pcalloc` in `s3_pool_cleanup_add` would make unnecessary. No bug.

### K-6 (obs) — the string helpers are all correct, including the JSON escaper's capacity math

For the record, since `s3_json_escape` is the one helper with a capacity contract: `s3_string.c:384-433` sizes
each case with the terminator included (`n + 3 > cap` for a 2-byte escape, `n + 7 > cap` for `\u00xx`, `n + 2 >
cap` for a plain byte), so the trailing `dst[n] = '\0'` is always inside `cap`, and `cap == 0` is refused up
front. `s3_memcmp_ct` (`:435-446`) folds with a `volatile` accumulator and never exits early — the property the
JWT/SSHFP comparisons need. Both correct.

---

## 6. Findings summary for this part

| sev | id | one line |
|-----|----|----------|
| P1 | B-1 | dynamic table allocates from the pool and never frees on evict: capacity oscillation ≈170× amplification and insert churn ≈1:1, both pre-auth, bounded only by the (broken) 8 MiB flood cap |
| P2 | 1.3 | indexed dynamic references copy up to ~8 KiB into the connection pool per 1–3 wire bytes, no field-count or section-size cap |
| P2 | B-2 | `s3_h3_enc_insert` encodes into `u_char buf[1024]` with the size check after the write (latent P0; only caller passes ≤191 bytes) |
| P2 | B-3 | `s3_h3_insert`/`s3_h3_enc_insert` memcpy a possibly-NULL `data` with a zero length |
| P2 | U-1 | `s3_h3_check_flood`'s `payload_bytes` is never incremented → a fixed 8 MiB lifetime cap, not a ratio |
| P2 | U-2 | all five uni-stream send helpers treat `S3_AGAIN`/short sends as fatal connection errors |
| P2 | K-1 | `s3_create_pool` has no minimum-size guard; `S3_MIN_POOL_SIZE` is defined and unused |
| P2 | K-2 | the log macros dereference a handle the core function explicitly tolerates as NULL |
| obs | 1.4, 1.5, 1.6, 1.7, 1.8, B-4, B-5, B-6, B-7, U-3, U-4, U-5, U-6, K-3, K-4, K-5, K-6 | see the sections above |

No P0 in this part: every remotely reachable parser path I walked is bounded before it writes, the FZ1/FZ2
fixes hold up in context, and the two places that could become P0 (`s3_h3_enc_insert`'s stack buffer, the
`us->parent` deref in `s3_h3_close_uni_stream`) are unreachable with today's callers.

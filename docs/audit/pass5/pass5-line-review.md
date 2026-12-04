# PASS-5 line-by-line review — part 1 of 2 (trust / ticket / H3 code)

Reviewer: engineer. Baseline **v0.5.6** → **origin/main 880a48a (v0.5.16)**.
Branch: `review/pass5-line-review` (local, off `origin/main`). REPORT-ONLY — no code changes, no GitHub ops.
Scope of this file: `src/h3/s3_h3_parse.c` (FZ1/FZ2 re-verification), `src/ssh3/s3_ssh3_hostkey.{c,h}`,
`s3_ssh3_trust_roots.c`, `s3_ssh3_sshfp.{c,h}`, `s3_ssh3_aia.{c,h}`, `s3_ssh3_agent_client.{c,h}`,
`src/event/quic/s3_ssl.{c,h}`.

Severity: **P0** exploitable memory-safety/auth bypass · **P1** remotely reachable DoS / trust or key-material
weakness · **P2** hardening / local-only / correctness · **obs** observation, no action demanded.

---

## 1. `src/h3/s3_h3_parse.c` (+59) — FZ1 / FZ2 re-verification

Verdict: **both fixes are present in `main` and are correct.** The fixes did land despite PRs #13/#14 being
closed unmerged (squashed/landed separately); `tests/test_h3_literal_restart.c` (179 lines) and
`tests/test_h3_huffman_restart.c` (204 lines) exist and are registered in `CMakeLists.txt:581-582`;
`test_pool` is registered at `CMakeLists.txt:560` and gated at `:173`.

### FZ1 — literal write past its own reservation

`s3_h3_parse.c:4823-4828` (sw_start, zero-length literal):

```c
            if (n == 0) {
                st->value.data = (u_char *)"";
                st->value.len = 0;
                st->state = sw_start;
                return S3_DONE;
            }
```

`s3_h3_parse.c:4876-4881` (sw_value, stale zero counter on re-entry):

```c
            if (st->length == 0) {
                st->value.data = (u_char *)"";
                st->value.len = 0;
                st->state = sw_start;
                return S3_DONE;
            }
```

Both guards sit **before** the allocation (`s3_pnalloc`, :4852) and before the `st->length--` write counter, so
the underflow to `2^64-1` and the unbounded `*st->last++` loop are both unreachable. `value.len` is explicitly
zeroed, which is *stricter* than the pre-existing empty-value paths in the same file (:5055, :5166, :5290 set
`data` only) — see obs O-1.1. Correct.

### FZ2 — countdown charged after the decode

`s3_h3_parse.c:4886-4900`:

```c
            ch = *b->pos++;
            ...
            st->length--;
            if (st->huffman) {
                if (s3_h3_huff_decode(&st->huffstate, &ch, 1, &st->last, st->length == 0, c->log) != S3_OK) {
```

The decrement moved ahead of the decode, and the "last byte" flag passed to the decoder was re-based from
`st->length == 1` to `st->length == 0`. Those two changes are **equivalent for the success path** (flag true
exactly on the final byte) and correct for the failure path (input is consumed and the high-nibble byte may
already be written, so the budget must be spent). Correct.

`s3_h3_parse.c:4919-4924` — new pure-EOS padding refusal:

```c
            if (st->huffman && st->value.len == 0) {
                s3_log_error(S3_LOG_INFO, c->log, 0, "client sent invalid encoded field line");
                return S3_ERROR;
            }
```

Sound, and has **no false-positive risk**: a zero-length value never reaches sw_value (parked at :4823), and the
shortest HPACK Huffman code is 5 bits, so any ≥1-byte input that decodes emits at least one symbol. `len == 0`
therefore means EOS-as-data or padding-only input, which is exactly what must be refused.

**O-1.1 (obs)** `s3_h3_parse.c:5055`, `:5166`, `:5290` — pre-existing (not in this delta) empty-value paths set
`st->value.data = (u_char *)""` but leave `st->value.len` stale. Only the debug log (`%V`, :5068/:5188) consumes
those before they are overwritten, so this is a log-only over-read today; the new FZ1 parks do it right and the
old sites would be worth aligning when the file is next touched.

**O-1.2 (obs)** The FZ1 park at :4876 turns the formerly-UB stale re-entry into a *silently accepted empty value*
rather than a parse error. Empty header values are legal in HTTP/3, so this is not a smuggling vector by itself,
but the underlying caller bug (`s3_h3_parse_field_lpbi()` failing the post-base table lookup without restoring
its own state — see the FZ1 test's own header comment) is still there; the literal machine is now merely immune
to it. Cheap follow-up: have that caller reset `st->state` on the error path.

---

## 2. `src/ssh3/s3_ssh3_hostkey.{c,h}` (+142/+53) — verdict machine

Pure function, no I/O, no allocation; the whole matrix of CERT-VERIFICATION-CANON 2.3-2.5 is one `switch`
(`s3_ssh3_hostkey.c:16-141`). Line-by-line it is **correct and internally consistent**:

- `:26-28` the SSHFP gate runs before every pin row and declines on `sshfp_mismatch` unless the policy is the
  explicit `no`. Matches canon 2.5 (a zone that vouches for another key *is* the MITM shape).
- `:40-45` pin match + clean chain → ACCEPT; broken chain on a matched pin → refuse except `no` (the stale-anchor
  case). Right.
- `:49-89` CHANGED: CA-valid + SAN hit → ACCEPT_PIN (renewal); CA-valid + SAN miss → refuse; self-signed
  rotation only through SSHFP. Right.
- `:94-140` UNKNOWN: first contact CA-valid + SAN hit accepts under every policy and pins only under
  `accept-new`; self-signed first contact pins under `no`/`accept-new`, asks under `ask`, refuses under `yes`.
  Right, and the `default:` arm at `:131` fails closed for an out-of-range enum.

**O-2.1 (obs)** `s3_ssh3_hostkey.c:91` — `case S3_HOSTKEY_UNKNOWN: default:` merges an out-of-range pin value
into the first-contact row, so a corrupted/garbage `pin` input is treated as "no pin recorded" and can be
*accepted* (via the CA-valid branch). Not reachable today (the caller computes the enum itself), but a separate
`default: return S3_HOSTKEY_DECLINE;` would fail closed for free.

**O-2.2 (P2)** `s3_ssh3_hostkey.c:26` — SSHFP runs over plain DNS unless the resolver validates DNSSEC; an
off-path attacker who can answer for the zone gets an unauthenticated **veto** (forcing DECLINE) and can never
force an accept (suppressing the record is trivial). Fail-closed, so this is a DoS/availability note, not a
trust break: worth stating in the docs rather than fixing.

## 3. `src/ssh3/s3_ssh3_trust_roots.c` (+202) — embedded ISRG roots

Generated hex snapshot of **ISRG Root X1 + ISRG Root X2 only** (2729 bytes, both PEM blocks present and
well-formed: `-----BEGIN/END CERTIFICATE-----` at `:27-146` and `:148-197`). `s3_ssh3_trust_roots_pem_len = 2729`
(`:200`) matches the array exactly — I counted the initialiser (2729 bytes). The doc comment's SHA-256 pins for
both roots (`:14-17`) match the published Let's Encrypt values.

`aia.c:176-245` merges this into the **existing** `SSL_CTX_get_cert_store()` and then adds the user bundle with
`SSL_CTX_load_verify_locations()` — the result is a strict superset of the system store, exactly as the header
claims. No path replaces the system store. Correct.

**O-3.1 (P2)** `s3_ssh3_trust_roots.c:200` — the length is a hand-maintained constant with no compile-time tie
to the array. A generator or hand-edit slip that changes the array without the constant makes
`BIO_new_mem_buf(..., (int)s3_ssh3_trust_roots_pem_len)` (`aia.c:197`) read past the object (short length is
benign, long length is an over-read). One `_Static_assert(sizeof(s3_ssh3_trust_roots_pem) == s3_ssh3_trust_roots_pem_len)`
(or `sizeof`-derived length) removes the class. The two agree today.

**O-3.2 (P2, policy)** `aia.c:203` — the embedded ISRG roots are added unconditionally, so the client trusts
Let's Encrypt even on a host whose admin deliberately removed those roots from the system store (the
"we don't trust this CA here" case). That is the documented design (T1 gives the win build its anchors), but it
is a trust-policy override the user cannot switch off — worth an env/`-o` opt-out.

## 4. `src/ssh3/s3_ssh3_aia.{c,h}` (+1071/+143) — AIA chase

### P1 — SSRF + HTTP request injection from the peer's certificate

`s3_ssh3_aia.c:328-354` (default transport) takes the URL straight out of the **peer's** AIA extension
(`s3_ssh3_aia_caissuers_url()`, `:356-411`) and hands it to the generic fetcher with no scheme, host, port or
private-address policy at all:

```c
    if (s3_https_fetch_to(url, "GET", NULL, NULL, NULL, S3_AIA_FETCH_TIMEOUT_SEC, &status, &out) != S3_OK) {
```

The only URL policy in the unit is a length check. `http://` is deliberately accepted (`:321-326` comment:
"plain http is the common caIssuers shape"). Worse, the fetcher interpolates the URL's host and path **raw** into
the request (`s3_https_fetch.c:362-368`):

```c
    req_n = snprintf(req, sizeof(req),
                     "%s %.*s HTTP/1.1\r\n"
                     "Host: %s\r\n"
```

and `s3_https_url_split()` (`s3_https_fetch.c:45-101`) performs **no CR/LF/space rejection** on either the host
or the path. Consequences, all reachable by any server that presents a leaf signed by a CA the client does not
hold (trivial to mint; the chase triggers *before* the host-key verdict, so a server that would be DECLINEd still
gets its URLs fetched):

1. **Blind SSRF** — `http://169.254.169.254/latest/meta-data/...`, `http://127.0.0.1:<port>/`, any RFC1918
   address, up to `S3_AIA_DEPTH_MAX` (8) requests per connection, 256 KiB read each. No response is returned to
   the peer, but the request itself is a side effect on internal services, and the timing/`S3_OK` difference is
   an oracle the peer can partly observe through whether the chase completes.
2. **HTTP request smuggling / header injection** — an AIA URI containing `\r\n` in the path or host injects
   arbitrary headers and a second request line into the outbound request, to a host of the attacker's choosing.

Fix direction (not applied — report only): allow only `https`/`http` to a host that is (a) not a literal
private/loopback/link-local address and (b) resolved only once, plus a hard reject of any byte `< 0x21` or
`0x7f` in host/path inside `s3_https_url_split()`; and cap the total chase by the *whole* budget rather than per
fetch. Note there is **no redirect following** in the fetcher (single request, `Connection: close`), so the
redirect-to-`file://` class does not exist here — the injection above is the real one.

### P2 — chase budget can be exceeded

`s3_ssh3_aia.c:749`, `:841` check `time(NULL) >= ch->deadline` *before* each fetch, and each fetch may burn
`S3_AIA_FETCH_TIMEOUT_SEC` (5 s) on connect **and** again on handshake **and** again on read (`s3_https_fetch.c:104-113`
sets the timeout per phase). With `S3_AIA_DEPTH_MAX = 8` a single dial can therefore stall far past
`S3_AIA_BUDGET_SEC = 20` (worst case ≈ 8 × 15 s = 120 s, and the `-insecure`-free path has no outer deadline).
A peer can use this to hold client connections open.

### P2 — cache: unbounded growth, no O_NOFOLLOW, poisoned writes persisted

- `s3_ssh3_aia.c:663` `open(path, O_WRONLY|O_CREAT|O_TRUNC, 0600)` — correct mode (0600) and correct `0600` on
  the directory (`:62` `mkdir(dir, 0700)`), but **no `O_NOFOLLOW`/`O_EXCL`**: a symlink planted at the hash path
  by anything that can write `~/.ssh3/aia-cache/` is followed and truncated. Same-account local only, hence P2.
- `s3_ssh3_aia.c:779-781` stores **every** parsed answer before the issuer check, and the cache key is the
  SHA-256 of an attacker-chosen URL, so a hostile peer can add up to 8 × 256 KiB of cache files per connection
  with no eviction and no total-size cap. Disk-fill primitive against the client's home.
- `s3_ssh3_aia.c:589-591` `sprintf(hex + i * 2, "%02x", md[i])` — bounded today only because `EVP_sha256()` is
  hard-wired (32 bytes into a 129-byte buffer); `md_len` is never checked against `EVP_MAX_MD_SIZE`, so any
  future switch to a longer digest is an overflow. `snprintf` + a `md_len` guard is free.

### Correct by inspection (no finding)

- `:396-405` URI copy: `len == 0` and `len >= cap` both `continue`, `uri->data` is never dereferenced when the
  length is 0, and a negative `ASN1_IA5STRING.length` casts to a huge `size_t` and is rejected by the same check.
- `:418` `parse_body` caps the input at `S3_AIA_FETCH_BYTES_MAX` and bounds `d2i_X509`/`PEM_read_bio_X509` by it.
- `:488-504` the gate sets `PARTIAL_CHAIN` and clears the OpenSSL error queue after each probe, so a failed gate
  cannot poison the caller's error stack. Fetched certs ride the **untrusted** stack only (`:890-916`) — the
  anchors are never mutated, which is the hard rule of the unit and it holds.
- `:960-1015`, `:1059-1068` reference counting in `s3_ssh3_aia_complete()` is balanced: `leaf` gets
  `get1` + `up_ref` and is freed twice; each chain cert gets two `up_ref`s and two `pop_free`s; the union stack
  at `:911` is freed with `sk_X509_free()` (no cert ownership), as documented.
- `:967-972` a self-signed leaf never triggers a chase; `:946-954` only the three missing-issuer codes trigger.

**O-4.1 (P2)** `:870` `(void)sk_X509_push(fetched, issuer)` — the return value is dropped, so on allocation
failure the cert leaks and the walk continues with a `top` that is not in `fetched`; the final gate then declines
and the cert is never freed. OOM-only, one line to fix.

---

## 5. `src/ssh3/s3_ssh3_sshfp.{c,h}` (+1416/+191) — DNS SSHFP lookup

The unit is a self-contained UDP DNS client (resolv.conf / `S3_SSHFP_DNS` / Windows adapter enumeration) with a
hand-rolled message parser. I walked every parse path against a hostile datagram; **no memory-safety finding**.

Correct by inspection:

- `:147-197` `name_encode`: per-label `label_len > 63` and `n + 1 + label_len + 1 > cap` before the copy, the
  wire maximum enforced after the terminator; no overflow path.
- `:259-325` `name_skip`: every offset checked against `len` before use, `0x40`/`0x80` label types refused, the
  compression-pointer walk capped by `S3_SSHFP_DNS_POINTERS_MAX` (so a forward/looping pointer terminates), and
  `next` latched on the first pointer so the caller resumes in the right place.
- `:370-417` `response_parse`: `off + 10 > len` and `off + rdlength > len` before every read, `rdlength >= 2`
  gates `fp_len = rdlength - 2`, records beyond `S3_SSHFP_RECORDS_MAX` are dropped (fail-closed), and every
  offset is bounded by the ≤ 64 KiB datagram so no size_t wrap is reachable.
- `:710-749` `rec_matches`: digest type whitelisted, `fp_len` pinned to 20/32 *before* the digest is taken (so the
  32-byte `digest[]` on `:712` can never be overrun), and the compare is `s3_memcmp_ct`.
- `:1012-1101` `server_split`: port digits validated, `v > 65535` checked before the multiply *and* after the loop;
  the bracket form strips `[]` correctly (contrast with the `query_name` path at `:551-564`, which sets
  `*close = '\0'` **before** the `memmove` and is therefore also correct — I checked that one twice because the
  off-by-one looked wrong at first read).
- `:1151-1274` `exchange`: connected UDP socket (kernel filters source addr/port), 16-bit id compared before the
  parse, TC bit → next server, `recv` length drives the parser, and every failure path closes the fd exactly once.
- `:1349-1395` `check`: `RAND_bytes` failure degrades to id 0 with a comment that names the risk; `i2d_X509`
  double-call pattern is correct; `NO_RECORDS` short-circuits the remaining servers on purpose.

**O-5.1 (P2)** `:1220-1223` — the answer is matched on the **transaction id only**; the question section (QNAME,
QTYPE, QCLASS) is parsed-and-skipped but never compared. With a connected socket the source is pinned, so the
residual risk is a blind off-path spoofer guessing the id (1/65 536 per try) *and* the port. Comparing the question
against the query would close it for a few lines. Related: `:1258-1261` treats an unauthenticated `NXDOMAIN` from
the first answering server as final, so anyone on the DNS path can suppress the check entirely (they can also just
answer nothing — SSHFP over plain DNS is advisory, which is O-2.2's point).

**O-5.2 (obs)** `:1246-1252` — "name exists, publishes nothing" (`rcode 0`, 0 answers) is `NO_RECORDS`, same as
`NXDOMAIN`; both are silently non-verdicts. Fine for the matrix, but the distinction is lost in the log text.

## 6. known_hosts / ticket paths and perms (in `app/ssh3_client.c`, adjacent to this delta)

The pin store and the 0-RTT ticket cache both live under `$HOME/.ssh3/`:

- `app/ssh3_client.c:1896-1908` (`known_hosts`), `:1912-1924` (`tickets`) — `snprintf` into the caller's buffer with
  **no return-value check**, so an over-long `$HOME` silently truncates the path and the store lands somewhere
  else (P2, cosmetic-to-annoying rather than exploitable).
- `app/ssh3_client.c:1942`, `:1985` `mkdir(dir, 0700)`; `:1945` `open(kh_path, O_WRONLY|O_CREAT|O_APPEND, 0600)`;
  `:1997` `open(tmp, O_WRONLY|O_CREAT|O_TRUNC, 0600)` — the **modes are right** (owner-only dir and file, no
  world-readable pins).
- **O-6.1 (P2)** `:1988` `snprintf(tmp, sizeof(tmp), "%s.tmp", kh_path)` — a *predictable* temp name with
  `O_TRUNC` and no `O_EXCL`/`O_NOFOLLOW`, so a symlink planted at `known_hosts.tmp` (or at `known_hosts` for the
  append path) by anything running as the same user is followed and truncated. Same-account only, but
  `mkstemp()` + `fchmod()` + `rename()` is the standard shape and removes the class.
- `:1951` the append builds one `char line[17408]` and rejects a longer body — correct; the 17 KiB frame matches
  the pin line size, so no truncation of a legitimate pin.

---

## 7. `src/event/quic/s3_ssl.{c,h}` (+822/+91) — session tickets, 0-RTT, verify callback

### P2 — ticket-cache load decodes into a fixed buffer with no capacity check

`s3_ssl.c:500` sizes the line buffer as `1024 + sizeof(der)*2 + 2` (5122 B) while `der` is only `u_char der[2048]`
(`:477`). The hex field starts at `line + klen + 3`, so a line can carry ≈ 5119 hex chars, and
`s3_ssl_ticket_unhex()` (`:270-311`) writes `strlen(hex)/2` bytes **into `der` without knowing its size**:

```c
        if (!s3_ssl_ticket_unhex(der, &dlen, hex) || dlen == 0) {
```

 up to ~2559 bytes into a 2048-byte stack buffer, i.e. a ~511-byte stack smash from a malformed
`~/.ssh3/tickets` line. The persist side *does* check (`:348 (size_t)len > sizeof(der)`), so the writer can never
produce it — this needs a corrupted or hand-crafted cache file, hence P2 and not P0. The one-line fix is
`s3_ssl_ticket_unhex(u_char *dst, size_t cap, ...)` with `cap` checked inside the loop, mirroring the `hex()`
signature at `:249` which already takes `dst_cap`.

### P2 — legacy 48-byte ticket key: HMAC and AES halves are swapped

`s3_ssl.c:764-773`:

```c
    } else if (n == 48) {
        s3_memcpy(ssl->ticket_key_name, buf, 16);
        s3_memset(ssl->ticket_hmac_key, 0, 32);
        s3_memcpy(ssl->ticket_hmac_key, buf + 32, 16);
        s3_memcpy(ssl->ticket_aes_key, buf + 16, 16);
```

The nginx 48-byte layout this comment claims to mirror is `name(16) | hmac_key(16) | aes_key(16)`, i.e. HMAC at
`buf+16` and AES at `buf+32`. The code reads them the other way round. It is self-consistent (both directions use
the same mapping), so the daemon's own tickets still work; what breaks is interoperability with a key file
generated by nginx/OpenSSL tooling and the tickets issued under it — the exact case the 48-byte branch exists for.

### P2 — 0-RTT is accepted with anti-replay switched off, and nothing in the code enforces the invariant

`s3_ssl.c:225-235`:

```c
    SSL_CTX_set_options(ssl->ctx, SSL_OP_NO_ANTI_REPLAY);
```

That disables OpenSSL's ticket single-use tracking on the **server** ctx, and early data *is* armed on both sides
(`s3_quic_ssl.c:723` server, `:787` client, via `SSL_set_quic_tls_early_data_enabled(..., 1)`). The comment says
"the ssh3 layer owns the replay business (the 425/401 retry contract, the auth rides outside the early window)" —
but I could not find that contract in the tree: the only replay machinery anywhere is the **JWT jti ring**
(`s3_ssh3_auth_jwt.c:1216-1248`), which runs in the 1-RTT phase, and there is no per-frame check that refuses
state-changing frames at `S3_QUIC_ENCRYPTION_EARLY_DATA` (`s3_quic.c:1235-1236` only *labels* the packet level).
So RFC 9001 §9.2's "MUST NOT accept 0-RTT without single-use" currently rests on an unenforced design invariant.
If today's early flight really is only the CONNECT request head, this is P2 and the fix is documentation + a test
that pins "no auth bytes at EARLY level"; if anything state-changing ever rides early data it becomes P1.

### Correct by inspection

- `:595-662` the ticket key callback follows the nginx sample exactly: fresh IV + encrypt + HMAC on `enc == 1`,
  name compare with `s3_memcmp` and a **return 0** (plain 1-RTT, not an error) on a name miss, `return 2` for the
  TLS 1.3 in-place renew, `-1` on any init failure. `RAND_bytes` failure refuses the ticket rather than reusing an IV.
- `:664-705` key generation: 80 bytes of `RAND_bytes` at 0600, `s3_memzero` of the stack copy, layout
  `name(16)|hmac(32)|aes(32)` matching the callback's field widths.
- `:707-794` key file load: short/unreadable files regenerate instead of failing closed-open, and the
  `n == 80` / `n == 48` split never reads past what `read()` returned.
- `:829-859` new-session callback: ownership of the session is transferred exactly once, the previous stored
  session is freed, and the persist runs after the store so a persist failure cannot lose the in-process ticket.
- `:868-893` verify callback: `chain_seen` + first-error-only recording, always `return 1` — the record-only
  design the ssh3 layer depends on (B17 order). Every enforcement therefore *must* happen in the app, and
  `app/ssh3_client.c:5102-5155` does exactly that before any credential rides.

### Observations

- **O-7.1 (P2)** `:437-465` the persist writes `body` and `newline` with one `write()` each and treats `w >= 0` as
  success, so a short write (ENOSPC, signal) silently produces a truncated cache file, then `rename()`s it into
  place over the good one. Looping the write (or checking `w == strlen`) keeps the old file intact.
- **O-7.2 (P2)** `:396` `snprintf(tmp, ..., "%s.tmp", ssl->ticket_path)` + `O_TRUNC`, no `O_EXCL`/`O_NOFOLLOW` —
  the same predictable-temp-name class as `known_hosts.tmp` (O-6.1). Owner-only directory makes it local-only.
- **O-7.3 (obs)** `:722-760` an existing key file is used whatever its mode; the 0600 is only applied when the
  file is *created* (`:680`). A key file left 0644 by an older build stays readable. A `fstat` + `chmod` on open
  would close it.

## 8. `src/ssh3/s3_ssh3_agent_client.{c,h}` (+474/+65) — ssh-agent client

### P2 — `req_sign` has no output-capacity contract

`s3_ssh3_agent_client.c:162-196` writes `4 + 1 + 4 + blen + 4 + dlen + 4` bytes into `p` with no capacity
argument, and both callers hand it a fixed `u_char req[8192]` (`:334` win, `:402` unix). Today the only caller
(`app/ssh3_client.c:2767-2800`) feeds `blob[1024]` and `seg[1024]`, i.e. ≤ 2061 bytes, so it cannot overflow —
but nothing in the function or its signature stops the next caller from doing so, and `blen`/`dlen` are
`(uint32_t)`-truncated on the wire. A `cap` parameter (or an internal `if (blen + dlen + 13 > cap) return 0;`)
makes the contract explicit.

### P2 — the agent socket is trusted without any identity check

`:395-472` `connect()`s to `SSH_AUTH_SOCK` and signs; there is **no `SO_PEERCRED`/`getpeereid` check** and no
`lstat` of the path (nothing in the tree does — `grep SO_PEERCRED` is empty). Whoever controls the socket path
receives a signing request for the JWT claim set. The path comes from the environment, so this is same-user/local
only and matches what OpenSSH itself does, but for a client that is otherwise careful (pins, SSHFP, AIA gate) it is
an inconsistency worth one `getsockopt(SO_PEERCRED)` + uid compare on Linux.

### Observations

- **O-8.1 (obs)** `:441-446` the unix leg does a single `read(fd, reply, 4)` and errors on anything but exactly 4
  bytes; a stream socket is free to return 1–3 bytes, and the Windows leg (`:361-369`) loops correctly. Same for
  the payload loop at `:457` which is fine. Aligning the unix framing read with the Windows loop removes a
  spurious failure mode.
- **O-8.2 (obs)** `:300-311` `parse_sign` validates `slen <= sig_cap` and `p + slen == end` — good — but the
  `alen + 4` comparison at `:281` and `slen` at `:300` are 32-bit-derived size_t arithmetic that would wrap on a
  32-bit build (`alen` is attacker/agent-controlled up to `0xffffffff`). 64-bit targets are unaffected; the same
  note applies to `parse_identities` `:227`.
- **O-8.3 (obs)** `app/ssh3_client.c:2787` checks `blen >= 16` but compares only 11 bytes of the `ssh-rsa` blob
  head (the length prefix + name is 11) — harmless, just an off-by-five in the guard.

---

## 9. ctest baseline (both presets, this tree)

Rebuilt detached with `pass4/build_ossl.sh` (OpenSSL 3.5.0 at `/opt/openssl35` was gone after the environment
rebuild; the script regenerated it), on branch `review/pass5-line-review` = `origin/main` 880a48a:

- `linux-release`: **48/48 passed, 0 failed**
- `linux-asan`: **48/48 passed, 0 failed**

Both include `test_h3_literal_restart` and `test_h3_huffman_restart` (the FZ1/FZ2 pins) and the new
`test_ssh3_aia`, `test_ssh3_hostkey`, `test_sshfp`, `test_ssh3_agent_client` units. Logs:
`/home/team/shared/pass4/logs/ctest_linux-{release,asan}.log`. No sanitizer report in either run.

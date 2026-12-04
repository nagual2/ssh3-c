# PASS-5 · Часть 4 — остаток `src/event` (без quic) + весь `src/os`

**Базлайн:** `review/pass5-line-review` @ `880a48a` (v0.5.16) · **Метод:** построчное чтение, report-only (ни одного изменения кода, ни одной операции на GitHub).
**Скоуп:** `src/event/{s3_event.c,s3_event.h,s3_event_posted.c,s3_event_timer.c,s3_event_udp.c,s3_connection.c,s3_connection.h,modules/*}` (2 627 строк) + `src/os/**` unix+win целиком (2 626 строк) = **5 253 строки**.
**Легенда severity** — как в ч.1–3: P0 = эксплуатация/порча памяти на достижимом пути, P1 = серьёзный дефект (безопасность/DoS/порча при реалистичном триггере), P2 = корректность/устойчивость с ограниченной достижимостью, obs = наблюдение/стиль/инвариант без прямого импакта.

Не переоткрываю: A-1 (SSRF + CRLF в `s3_https_fetch.c:45-101,362-368`) — подтверждён и здесь, но разобран в ч.1; A-2 (бюджет AIA) — учтён, ниже только *дополняющие* корневые причины (см. F-2, F-3). QUIC-часть `src/event/quic` — ч.3.

## Сводка части 4

| id | sev | где | суть |
|---|---|---|---|
| F-1 | **P1** | `os/unix/s3_udp_sendmsg_chain.c:76-113`, `os/win/s3_udp_sendmsg_chain.c:78-115` | EMSGSIZE-фолбэк сдвигает `vec.iovs`, но не `vec.nalloc` → запись iovec за границу стекового массива |
| F-2 | P2 | `os/unix/s3_https_fetch.c:137-146,269-271` | нет таймаута на connect (setsockopt после `BIO_do_connect`) и бесконечный цикл на `BIO_should_retry` |
| F-3 | P2 | `os/unix/s3_https_fetch.c:159-176` + `ssh3/s3_ssh3_aia.c:336` | AIA-fetch идёт с `ca_file=NULL` → `SSL_VERIFY_NONE` (и допускает `http://`) — цепочка тянется по неаутентифицированному каналу |
| F-4 | P2 | `os/unix/s3_https_fetch.c:370-395` | `snprintf`-усечение не проверяется, `req_len += req_n` (would-be длина) → `memcpy` тела за 8-КиБ стековый `req[]` |
| F-5 | P2 | `event/s3_event_udp.c:202-215` | жёсткая ошибка `recvmsg()` не гасит событие → LT-петля busy-spin с ALERT-логом |
| F-6 | P2 | `event/s3_connection.c:67-119` | соединения не переиспользуются: `s3_get_connection()` pcalloc'ит из ctx-пула навсегда, `s3_close_connection()` память не возвращает (nginx — free-list) |
| F-7 | P2 | `event/modules/s3_epoll_module.c:22-23,33-53,63-77` + `event/s3_event_timer.c:14,22-30` | процесс-глобальные `s3_ep`/`s3_event_list`/`s3_event_timer_rbtree`: второй ctx перецеливает таймеры первого, `s3_epoll_done()` любого ctx закрывает epoll обоим |
| F-8 | P2 | `event/modules/s3_epoll_module.c:90-110` vs `:187-188` | `add_event()` никогда не ставит EPOLLET, `add_connection()` — всегда; MOD через `add_event` молча снимает edge-режим; `instance` не переключается (оба события `instance=1`) → stale-guard вырожден в `fd == -1` |
| F-9 | P2 | `event/s3_event.c:48-58` | `s3_event_ctx_init()` течёт пулом (и epoll-fd) на путях ошибки `timer_init`/`actions.init` |
| F-10 | P2 | `event/s3_event_udp.c:604-624` | `s3_udp_shared_recv()` молча обрезает датаграмму по `size` — вызывающий не может отличить усечение от полной датаграммы |
| F-11 | P2 | `os/unix/s3_udp_sendmsg_chain.c:37-128` | `send`-аккаунтинг считает байты до фактической отправки и не считает фолбэк → `limit` не соблюдается (частичная отправка / бесконечная петля при `n==0`) |
| F-12 | obs | `event/s3_event_udp.c:780-854` | `s3_udp_key_text()` при переполнении `s3_slprintf` возвращает `last` → усечённые ключи молча коллидируют |
| F-13 | obs | `event/s3_event_udp.c:286-297,367-376` | pseudo-connection: `rev->active/ready` воскрешаются после `handler()`, который мог закрыть соединение; новому клиенту `rev->ready` не выставляется |
| F-14 | obs | `os/unix/s3_cmsg.c:22-44` | `s3_get_srcaddr_cmsg()` не проверяет `cmsg_len >= CMSG_LEN(...)` перед чтением `CMSG_DATA` |
| F-15 | obs | `os/unix/s3_errno.c:62-68` | `s3_strerror()` обрезает по `len` без NUL-терминации |
| F-16 | obs | `os/unix/s3_sock_ntop.c:13-66` | `socklen` игнорируется (чтение `sin_addr` за коротким sockaddr); `AF_UNIX`/прочее → 0 без различения ошибки |
| F-17 | obs | `os/win/s3_udp_sendmsg_chain.c:278-283` | `s3_sendmsg()` (win) молча усекает `msg_iovlen` до 16 |
| F-18 | obs | `os/win/s3_udp_recv.c:42-131` | IOCP-ветка: повторный `WSARecv` не армится после успешной выдачи датаграммы (только через seam), `rev->ready` — единственный guard от «second wsa post» |
| F-19 | P2 | `event/modules/s3_select_module.c:154-180,199-225` | повторный `add_event` дублирует запись в `event_index` и накручивает `max_read` → `FD_SETSIZE`-отказ после ~64 ре-армов, `del_event` снимает только первое вхождение |
| F-20 | P2 | `event/modules/s3_iocp_module.c:102-127` | повторная ассоциация сокета с портом (`CreateIoCompletionPort`) возвращает `ERROR_INVALID_PARAMETER` → второй `add_event` на IOCP всегда ошибка (+ лишний kick-комплишн на каждый вызов) |
| F-21 | P2 | `os/win/s3_udp_msg.h:20-23` | переопределение `struct iovec` после `winsock2.h` — win32-сборка не компилируется (статически; Windows-тулчейна в окружении нет) |
| F-22 | obs | `os/win/s3_errno.c:24-25` | `FormatMessageA(FROM_SYSTEM)` не форматирует WSA-коды → «Unknown error» для всех сокетных ошибок |
| F-23 | obs | `event/modules/s3_epoll_module.c:241` | `(int)timer` без клампа к `INT_MAX` → таймер >24.8 сут превращается в бесконечное ожидание |
| F-24 | obs | `event/s3_event_udp.c:481-509` | `local_sockaddr` выделяется по длине peer-адреса, заполняется по длине local — инвариант `local_socklen <= socklen` не проверяется |
| F-25 | obs | `event/s3_event_timer.c:87-97` | `del_timer` удаляет узел без проверки `timer_set` — безопасно только благодаря проверкам у вызывающих |
| F-26 | obs | `event/s3_event.c:86-92` | `S3_POST_EVENTS` не выставляется никогда; epoll вызывает обработчики до таймеров, select — после |
| F-27 | obs | `os/unix/s3_sock_ntop.c` vs `os/win/s3_sock_ntop.c` | unix/win копии идентичны (и `s3_udp_sendmsg_chain.c` почти) — фиксы F-1/F-11/F-16 нужны дважды |
| F-28 | obs | `os/unix/s3_udp_sendmsg_chain.c:207-223` | plain-UDP send не прикрепляет pktinfo (`s3_set_srcaddr_cmsg` используется только в QUIC-пути) — ответ wildcard-листенера уйдёт не с того адреса |

---

## F-1 · P1 · EMSGSIZE-фолбэк ломает `vec` и пишет iovec за границу стекового массива

`src/os/unix/s3_udp_sendmsg_chain.c:39-41,76-113` (идентично `src/os/win/s3_udp_sendmsg_chain.c:40-42,78-115`)

```c
    vec.iovs = iovs;                 /* struct iovec iovs[S3_IOVS_PREALLOCATE]; // 16 */
    vec.nalloc = S3_IOVS_PREALLOCATE;
    ...
        if (n == (ssize_t)S3_DECLINED) {
            for (; vec.count; vec.iovs++, vec.count--) {   /* iovs сдвигается, nalloc — нет */
                ...
            }
            if (send >= limit || in == NULL) { return in; }
            continue;                                       /* -> снова в builder */
        }
```

`s3_udp_output_chain_to_iovec()` (`:131-205`) индексирует `vec->iovs[n++]` с границей `n == vec->nalloc`. После фолбэк-цикла `vec.iovs` указывает на `iovs + k` (k = число отправленных по частям iov, до 15), а `vec.nalloc` остаётся 16, поэтому builder пишет до `iovs[k + 15]` — до **240 байт за концом стекового массива** `struct iovec iovs[16]`, в стек `s3_udp_sendmsg_chain()`.

Достижимость: нужен `sendmsg()==EMSGSIZE` (коалесцированная датаграмма больше path-MTU/65507 — на UDP штатно для крупных QUIC-датаграмм с DF) и непустой остаток цепочки после фолбэка. `gso_enabled` в `s3_quic_conf_t` подтверждает, что крупные датаграммы — штатный режим. Порча стека (запись указателей+длин) = потенциальный контроль потока при удалённом триггере → P1 (не P0 только потому, что нужен EMSGSIZE и ≥2 iov в цепочке).

Фикс (не применён): сохранять базу (`struct iovec *base = vec.iovs`) и восстанавливать `vec.iovs = base` после фолбэка (либо отдельный `one`-цикл по `vec.iovs[i]`, не трогая `vec`).

---

## F-2 · P2 · `s3_https_fetch`: нет таймаута на connect, бесконечный цикл на retry

`src/os/unix/s3_https_fetch.c:137-146`

```c
    if (BIO_do_connect(bio) != 1) { ... }     /* блокирующий connect, дефолтный SYN-retry ядра ~130 c */
    fd = BIO_get_fd(bio, NULL);
    if (fd >= 0) { s3_https_socket_timeout(fd, timeout_sec); }   /* SO_RCVTIMEO/SO_SNDTIMEO — уже поздно */
```

`SO_SNDTIMEO` не ограничивает `connect(2)` — параметр `timeout_sec` (15 c, у AIA `S3_AIA_FETCH_TIMEOUT_SEC`) на фазу connect не действует вообще. Один fetch к «чёрной дыре» держит вызывающего ~130 c (tcp_syn_retries), умножаясь на depth/фазы chase — это второй, независимый от A-2 механизм перерасхода бюджета.

`src/os/unix/s3_https_fetch.c:257-275`

```c
        got = BIO_read(bio, buf + n, (int)(cap - n));
        ...
        if (BIO_should_retry(bio)) { continue; }        /* без счётчика и без дедлайна */
```

С выставленным `SO_RCVTIMEO` «зависший» сервер даёт `BIO_read()==-1` + `BIO_should_retry()==1` каждые 15 c, и цикл `continue` крутится **вечно** (busy-loop по 15-секундным таймаутам). Верхней границы по времени у fetch нет; `S3_HTTPS_RESPONSE_MAX` ограничивает только объём. Для AIA это peer-контролируемый хост (сертификат задаёт URL) → удержание клиента на неопределённый срок; для OIDC — зависание логина.

Фикс: `BIO_set_nbio`/неблокирующий connect с `poll`+дедлайн, общий монотонный дедлайн на весь fetch, счётчик retry.

---

## F-3 · P2 · AIA тянет цепочку по неаутентифицированному TLS (и по plain HTTP)

`src/os/unix/s3_https_fetch.c:159-176`

```c
    if (ca_file != NULL) { ... SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL); }
    else {
        /* the loopback test issuers ship a self-signed certificate */
        SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    }
```

`src/ssh3/s3_ssh3_aia.c:336`

```c
    if (s3_https_fetch_to(url, "GET", NULL, NULL, NULL, S3_AIA_FETCH_TIMEOUT_SEC, &status, &out) != S3_OK)
```

Единственный «боевой» вызывающий без `ca_file` — именно AIA-chase: `ca_file == NULL` → `SSL_VERIFY_NONE`, а `s3_https_url_split()` принимает и `http://` (`:57-60`, `tls=0`). Т.е. промежуточные сертификаты для построения цепи приходят по каналу, который не аутентифицирует сервер (и может быть открытым текстом). Компенсация частичная: подменённый intermediate всё равно должен сойтись подписью к доверенному root в `X509_verify_cert`, поэтому это не прямой trust-break, но (а) снимается аутентификация источника и (б) вместе с A-1 даёт полностью управляемый исходящий запрос. Отдельно от A-1 (там — SSRF/инъекция, здесь — режим верификации).

Фикс: `SSL_VERIFY_PEER` всегда (системный или pinned store), `http://` запретить политикой (см. A-1).

---

## F-4 · P2 · `req_len += req_n` после усечённого `snprintf` → `memcpy` тела за `req[8192]`

`src/os/unix/s3_https_fetch.c:362-395`

```c
    if (req_n <= 0 || (size_t)req_n + blen + 128 > sizeof(req)) { ... return S3_ERROR; }
    req_len = (size_t)req_n;
    if (blen > 0) {
        req_n = snprintf(req + req_len, sizeof(req) - req_len,
                         "Content-Type: %s\r\nContent-Length: %zu\r\n\r\n", content_type, blen);
        if (req_n <= 0) { ... }              /* усечение (req_n > sizeof(req)-req_len) НЕ проверяется */
        req_len += (size_t)req_n;            /* snprintf возвращает would-be длину */
        s3_memcpy(req + req_len, body->data, blen);   /* запись за req[8192] */
```

Запас `+128` покрывает типовой `Content-Type`, поэтому сегодня все вызовы (`oidc`, `oidc_client`, `aia`) с литералами безопасны. Но контракт `s3_https_fetch_to()` принимает произвольный `content_type`: строка длиннее ~128 − len("Content-Length: N\r\n\r\n") даёт `req_len > sizeof(req)` и запись тела за стековый буфер. Латентный stack overflow на публичном API — P2 (нужен не-литеральный content_type).

Фикс: проверять `req_n >= (int)(sizeof(req) - req_len)` и считать `req_len` от фактической записи.

---

## F-5 · P2 · Жёсткая ошибка `recvmsg()` не гасит событие → busy-spin

`src/event/s3_event_udp.c:202-215`

```c
    n = s3_udp_recvmsg(lc->fd, &msg);
    if (n == -1) {
        err = s3_socket_errno;
        if (err == S3_EAGAIN || err == S3_EINTR) { ... return; }
        s3_log_error(S3_LOG_ALERT, ev->log, err, "recvmsg() failed");
        return;                        /* ev->ready/active/error не трогаются */
    }
```



---

## F-6 · P2 · Соединения не переиспользуются — монотонный рост ctx-пула

`src/event/s3_connection.c:17-27` и `:116-118`

```c
    c  = s3_pcalloc(ctx->pool, sizeof(s3_connection_t));      /* на каждое соединение */
    rev = s3_pcalloc(ctx->pool, sizeof(s3_event_t));
    wev = s3_pcalloc(ctx->pool, sizeof(s3_event_t));
    ...
    if (c->pool != NULL) { s3_destroy_pool(c->pool); }        /* освобождается только c->pool */
```

`ctx->pool` создаётся один раз (`s3_event.c:43`, 16 КиБ) и живёт до `s3_event_ctx_shutdown()`. `s3_close_connection()` освобождает только `c->pool`, а сам `s3_connection_t` + два `s3_event_t` (≈250–350 Б) остаются в ctx-пуле **навсегда**; free-list'а нет (`grep s3_free_connection` — пусто; в nginx `ngx_free_connection()` возвращает соединение в `ngx_connection_t`-массив). Т.е. рост пропорционален числу соединений **за всё время работы**, а не одновременных: сервер с реверс-листенерами/реконнектами клиентов течёт ~0.3 КиБ на соединение без потолка (10⁶ соединений ≈ 300 МиБ). Дополнительно `s3_get_connection()` при отказе `rev`/`wev` возвращает NULL без лога и без освобождения `c` (утечка в пуле, obs).

---

## F-7 · P2 · Процесс-глобальные `s3_ep` / `s3_event_list` / `s3_event_timer_rbtree` — два ctx мешают друг другу

`src/event/modules/s3_epoll_module.c:22-23,33-53,63-77`, `src/event/s3_event_timer.c:14,22-30`

```c
static int                 s3_ep = -1;
static struct epoll_event *s3_event_list = NULL;
...
static void s3_epoll_done(s3_event_ctx_t *ctx) { if (s3_ep != -1) { close(s3_ep); s3_ep = -1; } ... }
```
```c
static s3_rbtree_t *s3_event_timer_rbtree = NULL;   /* перезаписывается каждым ctx_init */
```

- второй `s3_event_ctx_init()` **перецеливает** `s3_event_timer_rbtree` на своё дерево — все последующие `s3_event_add_timer()`/`del_timer()` первого ctx (у них нет аргумента ctx) уходят в чужое дерево, а `s3_event_expire_timers(ctx1)` крутит пустое дерево ctx1 → таймеры первого контекста не истекают никогда (зависшие handshake/idle-таймауты, утечка соединений);
- `s3_event_ctx_shutdown(ctx1)` вызывает `s3_epoll_done()` → закрывает общий `s3_ep`; `epoll_wait` второго ctx после этого возвращает EBADF, `s3_process_events_and_timers()` игнорирует код возврата (`s3_event.c:88`) → busy-spin.


---

## F-8 · P2 · EPOLLET: `add_event` его не ставит, `add_connection` ставит; `instance` не переключается

`src/event/modules/s3_epoll_module.c:90-110` vs `:187-199`, `src/event/s3_connection.c:56-57`

```c
    /* add_event */      ee.events = events | (uint32_t)flags;   /* flags у всех вызывающих == 0 */
    /* add_connection */ ee.events = EPOLLIN | EPOLLOUT | EPOLLET | EPOLLRDHUP;
```
```c
    rev->instance = 1;
    wev->instance = 1;                    /* nginx: rev->instance = !wev->instance */
```

1. `add_connection`/`del_connection` **не вызываются ниоткуда** (`grep` по `src`/`app` — только объявления в `s3_event.h` и комментарии): ветка EPOLLET — мёртвый код, а `src/os/unix/s3_nonblocking.c:16-22` документирует инвариант «a connection is registered with EPOLLET», которого в реальности нет. Любой fd, попавший в epoll через `add_connection`, а затем MOD'нутый через `add_event`, **молча теряет EPOLLET** (смешение edge/level на одном fd).
2. `instance` у read и write всегда `1` и никогда не инвертируется, поэтому stale-guard в `process_events` (`:272,277,327`) вырождается в проверку `c->fd == -1`: защита работает только пока закрытое соединение не переиспользуется. Сейчас соединения вообще не переиспользуются (F-6), т.е. два дефекта маскируют друг друга — починка F-6 без этой делает stale-событие на новом соединении реальным.
3. `EPOLLRDHUP` добавляется только на read-событии и только через `add_event`; при `add_connection` он есть всегда — несогласованный `pending_eof`.

---

## F-9 · P2 · `s3_event_ctx_init()` течёт пулом и epoll-fd на путях ошибки

`src/event/s3_event.c:43-58`

```c
    ctx->pool = s3_create_pool((size_t)S3_DEFAULT_POOL_SIZE, log);
    if (ctx->pool == NULL) { return S3_ERROR; }
    if (s3_event_timer_init(ctx) != S3_OK) { return S3_ERROR; }      /* pool не уничтожен */
    ...
    if (s3_event_actions.init(ctx) != S3_OK) { return S3_ERROR; }    /* pool + s3_ep не уничтожены */
```


---

## F-10 · P2 · `s3_udp_shared_recv()` молча обрезает датаграмму

`src/event/s3_event_udp.c:604-624`

```c
    n = (ssize_t)s3_min(c->udp->len, size);
    s3_memcpy(buf, c->udp->buffer, n);
    c->udp->buffer = NULL;  c->udp->len = 0;
```


---

## F-11 · P2 · Аккаунтинг `limit`/`send` в sendmsg-chain не соответствует фактической отправке

`src/os/unix/s3_udp_sendmsg_chain.c:61,109-127` (и win-копия `:62,111-129`)

```c
        send += (off_t)vec.size;          /* до фактической отправки */
        n = s3_sendmsg_vec(c, &vec);
        if (n == (ssize_t)S3_AGAIN) { wev->ready = 0; return in; }   /* send уже увеличен */
        ...
        if (send >= limit || in == NULL) { return in; }
```

`send` считается по размеру **собранной** датаграммы, а не по `n`; при `S3_AGAIN` байты не ушли, но лимит уже «израсходован». В EMSGSIZE-фолбэке (`:76-113`) `send` не увеличивается вовсе — цикл может отправить неограниченно много датаграмм при заданном `limit` (единственный ограничитель — `in == NULL`). Для QUIC это означает, что `limit` (send-квота на один вызов) не соблюдается, и вызывающий не может рассчитывать на бюджет.


## F-12 · obs · Усечённые ключи псевдо-соединений молча коллидируют

`src/event/s3_event_udp.c:780-854`

```c
        len = s3_slprintf(buf + len, last, "]:%uD", (s3_uint32_t)ntohs(sin6->sin6_port)) - buf;
        ...
        len = s3_slprintf(buf + len, last, "@%uD", ...) - buf;
```
`s3_slprintf()` при нехватке места возвращает `last`, т.е. `key->len == max` без признака ошибки. Буфер `text[S3_UDP_KEY_MAX]` = `sizeof(sockaddr_storage)` (128) при фактической потребности ≤ 52, так что усечение недостижимо; но контракт функции не отличает «ровно влезло» от «обрезано», и при смене `S3_UDP_KEY_MAX`/добавлении суффикса два разных пира получат один ключ (и одно псевдо-соединение).

## F-13 · obs · Воскрешение `rev->active/ready` после обработчика, который мог закрыть соединение

`src/event/s3_event_udp.c:286-297` (и quic-ветка `:568-582`)

```c
        rev->ready = 1;  rev->active = 0;
        rev->handler(rev);
        if (c->udp != NULL) { c->udp->buffer = NULL; c->udp->len = 0; }
        rev->ready = 0;  rev->active = 1;         /* даже если handler закрыл c (c->fd == -1) */
```
`rev` живёт в ctx-пуле, поэтому записи не UAF, но закрытому псевдо-соединению возвращается `active = 1` — событие выглядит живым для любого последующего кода (и для `s3_event_actions.del_event`, который по `active` решает MOD/DEL). Плюс на пути нового клиента (`:367-376`) `rev->ready` не выставляется вовсе, хотя «первая датаграмма уже в `c->udp->buffer`» — обработчик листенера получает событие с `ready == 0`.

## F-14 · obs · `s3_get_srcaddr_cmsg()` не проверяет `cmsg_len`

`src/os/unix/s3_cmsg.c:22-30,34-42`

```c
    if (cmsg->cmsg_level == SOL_IP && cmsg->cmsg_type == IP_PKTINFO && sockaddr->sa_family == AF_INET) {
        pktinfo = (struct in_pktinfo *)CMSG_DATA(cmsg);
        sin->sin_addr = pktinfo->ipi_addr;                  /* cmsg_len не сверяется с CMSG_LEN */
```
`CMSG_FIRSTHDR/NXTHDR` проверяют `cmsg_len` только на попадание в `msg_controllen`; усечённый (`MSG_CTRUNC`) или укороченный cmsg с валидными level/type даст чтение за границей control-буфера. Источник — ядро, поэтому obs; проверка `cmsg_len >= CMSG_LEN(sizeof(struct in_pktinfo))` стоит одну строку.

## F-15 · obs · `s3_strerror()` обрезает без NUL-терминации

`src/os/unix/s3_errno.c:62-68`

```c
    n = s3_strlen(msg);
    if (n > len) { n = len; }
    return (u_char *)s3_cpymem(errbuf, msg, n);
```
Возвращается указатель на конец, а не длина; при `n == len` строка не терминирована (nginx резервирует байт под `\0`). Лог-код печатает по `len`/`%*s`, поэтому сегодня без импакта, но любой `%s`-потребитель `errbuf` прочитает за границей.

## F-16 · obs · `s3_sock_ntop()` игнорирует `socklen` и не различает «неизвестное семейство» и ошибку

`src/os/unix/s3_sock_ntop.c:13-22,61-65` (win-копия идентична)

```c
    (void)socklen;
    switch (sa->sa_family) {
    case AF_INET: sin = (struct sockaddr_in *)sa; p = (u_char *)&sin->sin_addr;   /* чтение 4 байт по sa */
    default: return 0;                                                            /* = «ошибка» для вызывающего */
```
Для `AF_INET` при `socklen < sizeof(struct sockaddr_in)` читаются байты за переданной структурой; возврат `0` для `AF_UNIX`/`AF_UNSPEC` неотличим от неудачи `s3_inet6_ntop()`. Все текущие вызывающие передают полные структуры — obs.

## F-17 · obs · win `s3_sendmsg()` молча усекает iovec-массив

`src/os/win/s3_udp_sendmsg_chain.c:278-283`

```c
    count = (msg->msg_iovlen <= S3_IOVS_PREALLOCATE) ? msg->msg_iovlen : S3_IOVS_PREALLOCATE;
```
Датаграмма из >16 iov отправляется частично (хвост теряется) без ошибки/лога — контракт `sendmsg` нарушен молча. Достижимо только через прямой вызов `s3_sendmsg()` (win), цепочный путь ограничен 16 в builder'е.

## F-18 · obs · win IOCP-приём: повторное армирование только через seam

`src/os/win/s3_udp_recv.c:42-65,67-71`

```c
    if (rev->complete) { ... if (rev->available > 0) { ... return n; }   /* выдали датаграмму — и НЕ армим следующую */
    if (!rev->ready) { s3_log_error(S3_LOG_ALERT, c->log, 0, "second wsa post"); return S3_AGAIN; }
```
После успешной выдачи датаграммы `WSARecv` не переармируется: следующий приём возможен только если вызывающий снова войдёт в `s3_event_recvmsg()` (seam армит в конце). Если потребитель (`c->recv`) не вызывается повторно, приём на сокете останавливается — молчаливая потеря датаграмм до следующего внешнего толчка. Плюс: `rev->ready` — единственный барьер против двойного поста, и он ставится/снимается в нескольких местах.

## F-19 · P2 · select-модуль: повторный `add_event` дублирует индекс и накручивает `max_read`

`src/event/modules/s3_select_module.c:154-180,199-225`

```c
    if (event == S3_READ_EVENT) { FD_SET((SOCKET)c->fd, &master_read_fd_set); max_read++; }
    ...
    event_index[nevents++] = ev;                    /* без проверки ev->active */
```
```c
    for (i = 0; i < nevents; i++) { if (event_index[i] != ev) continue;   /* удаляется только ПЕРВОЕ вхождение */
        nevents--; event_index[i] = event_index[nevents]; return S3_OK; }
```

- инкрементит `max_read`/`max_write`, даже если дескриптор уже в наборе;
- добавляет **ещё одну** запись `event_index[]` для того же `ev`.


---

## F-20 · P2 · IOCP-модуль: повторная ассоциация сокета с портом возвращает ошибку

`src/event/modules/s3_iocp_module.c:102-127`

```c
    c->read->active = 1;  c->write->active = 1;
    if (CreateIoCompletionPort((HANDLE)c->fd, iocp, (ULONG_PTR)S3_IOCP_IO, 0) == NULL) { ... return S3_ERROR; }
    if (event == S3_READ_EVENT) { ... PostQueuedCompletionStatus(... kick ...); }
```

Win32: ассоциация handle↔порт **необратима**; повторный `CreateIoCompletionPort()` с уже ассоциированным handle возвращает NULL с `ERROR_INVALID_PARAMETER`. Все вызывающие в `src`/`app` ре-армят чтение повторными `add_event()` → на IOCP-бэкенде второй и последующие вызовы падают в S3_ERROR (и, если бы не падали, каждый вызов постит лишний «kick»-комплишн, а seam `s3_event_recvmsg()` трактует kick как приказ армить приём → второй `WSARecv` поверх in-flight, что ловит только ALERT «second wsa post» в `src/os/win/s3_udp_recv.c:67-71`).


---

## F-21 · P2 · win32: переопределение `struct iovec` в `s3_udp_msg.h` — блокер сборки

`src/os/win/s3_udp_msg.h:20-23`

```c
#include <winsock2.h>
#include <ws2tcpip.h>
...
struct iovec {
    void  *iov_base;
    size_t iov_len;
};
```

`ws2def.h` (втягивается `winsock2.h`) уже определяет `struct iovec { u_long iov_len; char *iov_base; }`. Повторное определение в том же TU — ошибка компиляции (MSVC C2011 / mingw «redefinition of 'struct iovec'»), причём `s3_udp_sendmsg_chain.c` (win) использует оба (`WSABUF` + `struct iovec`). Windows-дерево в текущем виде не собирается. Проверено статически — Windows-тулчейна в этом окружении нет, поэтому не P1: возможно, целевая сборка просто не ведётся. Фикс: собственное имя (`s3_udp_iov_t`) без переопределения POSIX-имени.

---

## F-22 · obs · win `s3_strerror()` не умеет форматировать WSA-коды

`src/os/win/s3_errno.c:24-25` + `src/os/win/s3_errno.h:69`

```c
    n = FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, NULL, err, ...);
```
```c
#define s3_socket_errno WSAGetLastError()
```


---

## F-23 · obs · epoll_wait: таймаут не ограничен `INT_MAX`

`src/event/modules/s3_epoll_module.c:241`

```c
    events = epoll_wait(s3_ep, s3_event_list, (int)S3_EPOLL_EVENTS, (int)timer);
```

`timer` — `s3_msec_t` (мс). При таймере дальше ~24.8 сут `(int)timer` переполняется в отрицательное значение → `epoll_wait` ждёт **бесконечно**, т.е. таймер не сработает никогда. Сегодня все таймеры секундного масштаба (handshake/idle/keepalive), поэтому obs; но `s3_event_add_timer()` не ограничивает вход.

---

## F-24 · obs · `c->local_sockaddr` выделяется по длине peer-адреса, заполняется по длине local

`src/event/s3_event_udp.c:481-509`

```c
    if (have_lsa) {
        c->local_sockaddr = s3_palloc(c->pool, socklen);         /* socklen — длина ПИРА */
        local_socklen = (lsa.ss_family == AF_INET) ? sizeof(struct sockaddr_in)
                                                   : sizeof(struct sockaddr_in6);
        s3_memcpy(c->local_sockaddr, &lsa, local_socklen);       /* длина ЛОКАЛЬНОГО */
```


---

## F-25 · obs · `s3_event_del_timer()` удаляет узел без проверки `timer_set`

`src/event/s3_event_timer.c:87-97`

```c
void s3_event_del_timer(s3_event_t *ev) { s3_rbtree_delete(s3_event_timer_rbtree, &ev->timer); ev->timer_set = 0; }
```


---

## F-26 · obs · `S3_POST_EVENTS` не выставляется никогда; порядок обработчиков различается между бэкендами

`src/event/s3_event.c:86-92`

```c
    flags = S3_UPDATE_TIME;                       /* S3_POST_EVENTS не добавляется */
    (void)s3_event_actions.process_events(ctx, timer, flags);
    s3_event_expire_timers(ctx);
    s3_event_process_posted(ctx, &ctx->posted_events);
```


---

## F-27 · obs · unix/win копии `s3_sock_ntop.c` и `s3_udp_sendmsg_chain.c` идентичны

`src/os/unix/s3_sock_ntop.c` vs `src/os/win/s3_sock_ntop.c` — diff пуст (кроме `#include`); `s3_udp_sendmsg_chain.c` — идентичен по логике (включая F-1 и F-11). Любой фикс F-1/F-11/F-16 обязан быть применён дважды, иначе платформы расходятся; для `s3_sock_ntop.c` разница вообще не нужна (код не платформозависим).

---

## F-28 · obs · `s3_udp_sendmsg_chain` (plain UDP) не прикрепляет pktinfo к ответу

`src/os/unix/s3_udp_sendmsg_chain.c:207-223`

`msg.msg_control` не заполняется, хотя `s3_set_srcaddr_cmsg()` существует и используется в QUIC-пути (`src/event/quic/s3_quic_output.c:541,866`). Для wildcard-листенера plain-UDP псевдо-соединения ответ уйдёт с адреса по умолчанию, а не с того, на который пришёл пакет (nginx прикрепляет srcaddr именно здесь). На практике plain-UDP путь сегодня используется только P1-совместимым кодом без wildcard, поэтому obs, а не P2.

---

## Чисто по инспекции (часть 4)

- **Таймеры:** rbtree-минимум, «duplicate keys ok» (комментарий `:16-20`), ленивый ре-арм `S3_TIMER_LAZY_DELAY` и сброс `timer_set` при истечении — корректны; `s3_event_expire_timers()` устойчив к удалению/переустановке таймера из обработчика (узел вынут из дерева **до** вызова `handler`).
- **Posted-очередь:** FIFO (`insert_tail` + `head`), `s3_delete_posted_event()` вызывается при закрытии соединения (`s3_connection.c:85-91`) — висячих указателей в очереди не остаётся; `while (!empty)` корректно дообрабатывает события, постированные из обработчиков.
- **epoll:** `EPOLLERR|EPOLLHUP` → форс `EPOLLIN|EPOLLOUT` (как в nginx), повторная проверка `c->fd == -1`/`instance` перед write-путём, `del_event` с `S3_CLOSE_EVENT` не трогает ядро (fd закрывается сразу) — корректно; `ee.data.ptr` использует младший бит (выравнивание ≥2 гарантировано).
- **UDP glue:** буфер приёма `S3_UDP_DGRAM_SIZE` (65535) на листенер, `msg_controllen` считается от `CMSG_SPACE` обоих pktinfo, ключ псевдо-соединения (FNV-1a + `memcmp` с длиной) — сравнение и вставка согласованы (включая wildcard-суффикс `@port`); `socklen` пира клампится к `sizeof(sockaddr_storage)` до любого копирования (в т.ч. `s3_quic_deliver()`, где приёмник — `sockaddr_storage`).
- **`s3_https_fetch`:** границы `host[256]`/`port[8]` проверяются до копирования, cap ответа 4 МиБ с удвоением и корректным `realloc`-фейлом, тело вырезается `memmove` в начало того же буфера, `SSL_CTX`/`BIO` освобождаются на всех путях кроме OOM-ветки `BIO_new(BIO_f_ssl())` (obs).
- **`s3_cmsg.c`:** `s3_set_srcaddr_cmsg()` выставляет `cmsg_level/type/len` и обнуляет полезную нагрузку; IPv4-mapped выбор семейства совпадает с `s3_enable_pktinfo()`.
- **`s3_inet6_ntop()`** (обе копии) — структурно совпадает с `ngx_inet6_ntop()`, включая `::ffff:a.b.c.d`; буфера `S3_INET6_ADDRSTRLEN` хватает на худший случай (45 симв.).
- **errno-маппинг** unix: имена POSIX-кодов 1:1, `S3_EAGAIN == EAGAIN`, XSI/`strerrordesc_np` выбор сделан под фактический feature-set сборки.

## Итог части 4

| severity | кол-во | id |
|---|---|---|
| P0 | 0 | — |
| P1 | **1** | F-1 |
| P2 | 13 | F-2…F-11, F-19, F-20, F-21 |
| obs | 14 | F-12…F-18, F-22…F-28 |


# PASS-9, часть 1 — дельта `fb0b2e5..60d3ca9` (v0.5.31 → origin/main)

**Базлайн:** `fb0b2e5` (v0.5.31, PASS-8) · **Верх:** `origin/main` = `60d3ca9` · **Дельта:** 12 коммитов, 34 файла, **+1 955 / −161** (src 16 файлов +840/−119, app 3 +125/−21, tests 9 +287/−19, interop не тронут, +544 строк — копии отчётов PASS-8 в `docs/audit/pass8/`, +151 `docs/PLAN.md`) · **Дерево:** `/home/team/ssh3-c` (worktree `/home/team/p9-wt` на `60d3ca9`), номера строк — от `60d3ca9` · **Метод:** построчная дельта + перепроверка прошлых находок по коду + ctest в обоих пресетах, report-only.

---

## 0. Метод, окружение, оговорки

**0.1. Report-only.** Ни одной правки кода, ни одной операции на GitHub (кроме read-only `gh run list/view` для проверки T-B14).

**0.2. Окружение.** Бокс пересоздан: OpenSSL 3.5.0 пересобран `/home/team/shared/rebuild-ossl.sh` → `/opt/openssl35`; доустановлены `ninja-build`, `libpam0g-dev`, `libzstd-dev`, `liblz4-dev`, `valgrind` (valgrind — только для проверки T-B14, в свип не входит). Сборка off-tree: `/tmp/p9/rel`, `/tmp/p9/asan`, Ninja + gcc, `S3_HAVE_PAM=1`, кодеки zlib/lz4/zstd, `nproc=2`.

**0.3. Windows — статически.** mingw/MSVC нет; `os/win/*`, `#if (S3_WIN32)` в `s3_ssh3_ca.c`, `app/ssh3_ca.c` прочитаны, но не собраны и не запущены. Все WIN-вердикты ниже — **static-only**.

**0.4. Что не читалось.** `docs/PLAN.md` (+151), `docs/audit/pass8/*` (копии сданных отчётов PASS-8); `interop/` в дельту не входит; `app/ssh3_server.c` — по хункам и целевым участкам (не целиком).

**0.5. Severity** — та же шкала, что PASS-5 §1.5 / PASS-8 §1.6: P0 — порча памяти на достижимом пути; P1 — серьёзный дефект безопасности/DoS/порчи при реалистичном триггере; P2 — корректность/устойчивость с ограниченной достижимостью; obs — наблюдение/латентное/стиль. Id: `P9S-*` — `src/`, `P9A-*` — `app/`, `P9T-*` — `tests/`.

---

## 1. Инвентарь дельты (34 файла)

| область | файлы | +/− | как читано |
|---|---|---|---|
| `src/ssh3/s3_ssh3_pam.c` (+443/−75), `.h` (+23/−2) | 2 | +466/−77 | **изменённые функции целиком + полный diff** (P8S-01…-08 фиксы) |
| `src/ssh3/s3_ssh3_session_srv.c` (+14/−1) | 1 | +14/−1 | хунк + весь `pam_begin` |
| `src/ssh3/s3_ssh3_ca.c` (+99/−7), `s3_ssh3_auth_srv.c` (+25/−8), `s3_ssh3_utmp.c` (+19) | 3 | +143/−15 | хунки + контекст вызовов (PASS-6 остаток + P6S-55) |
| `src/event/modules/s3_select_module.c` (+24/−7), `s3_connection.c` (+7/−2), `s3_event_timer.c` (+9/−14) | 3 | +40/−23 | хунки целиком |
| `src/h3/s3_h3_uni.c` (+24/−1), `s3_h3_table.c` (+10) | 2 | +34/−1 | хунки + семантика `s3_quic_stream_send` |
| `src/os/unix/s3_udp_buffers.{c,h}` (новые 28+19), `src/os/win/s3_udp_buffers.{c,h}` (новые 30+19), `src/os/win/s3_udp_sendmsg_chain.c` (+52) | 5 | +148 | **новые файлы целиком**; win — static-only |
| `app/ssh3_ca.c` (+43/−7), `app/ssh3_server.c` (+75/−14), `app/ssh3_client.c` (+7) | 3 | +125/−21 | хунки + контекст (marker, cert parse, log filter, udp buffers) |
| `tests/` 9 файлов (`test_ssh3_pam.c` +144/−8, `test_ssh3_session_srv.c` +52, `test_ssh3_ca.c` +17/−5, `test_trust_store.c` +24/−4, `test_quic_ssl.c` +12/−3, `test_h3_uni.c` +16, `test_quic_e2e.c` +5, `s3_quic_tls_helper.h` +35, `s3_test.h` +1) | 9 | +287/−19 | целиком изменённые части, линза «тесты, которые лгут» |
| `CMakeLists.txt` (+2), `CMakePresets.json` (+1/−1), `scripts/memcheck.sh` (+6) | 3 | +9/−1 | целиком |
| `docs/PLAN.md` (+151), `docs/audit/pass8/*` (+544) | 3 | +695 | **не читались** |

Коммиты: `5ba30ef` fix(event), `beb2d2d` fix(ca), `ae99438` fix(h3/auth), `819bf04` docs(plan) — остаток PASS-6; `32616f6` docs(pass8) + `cde6c07` merge; `5eb5d06` fix(pam) **P8S-01**; `6c64762` fix(pam) **P8S-02…-08, P8S-11, P8T-02, P8T-04**; `c4af85e` fix(app) **P8A-01…-04**; `4bc3707` fix(win) **WIN-UNI-1/CA-1/E2E-1**; `98e54fb` test(win) гигиена стенда; `60d3ca9` test(memcheck) маркер `S3_TEST_MEMCHECK`.

---

## 2. `src/ssh3/s3_ssh3_pam.c` — построчно (центр дельты)

### 2.1. P8S-01 — исправление (`s3_ssh3_session_srv.c:1784-1786`)

```c
1772  if (s == NULL || s->utmp_user[0] == '\0') { return S3_DECLINED; }
1784  if (s->pam_session != NULL) { return S3_OK; }
```
Гейт разделён как заявлено: нет сессии/пустая личность — `S3_DECLINED`; уже зарегистрированная — `S3_OK`, хендл и `pam_err` не трогаются (env/scope к этому моменту уже применены в первом вызове, `:1827-1863`). Повторный `pty` и `exec` после `pty` теперь проходят. **P8S-01 FIXED** (чтение пути: клиент `ssh3_client.c:17603/17621` → `app/ssh3_server.c:7430-7436`/`:7483-7489` → `pam_begin`).

Замечание к фиксу: `pam_begin` идемпотентен **по указателю**, а не по личности: если `utmp_user` сменился бы между запросами (сегодня `utmp_user` пишется один раз на канал — `session_srv.c`), второй вызов вернул бы `S3_OK` для чужой личности. Сегодня недостижимо; obs, не находка.

### 2.2. Auth-половина: fork + bounded wait (`s3_ssh3_pam.c:101-146, 176-283, 297-438`)

**P8S-03 (auth) — исправлено наполовину.** `s3_ssh3_pam_auth_run` теперь: pipe → `fork` → ребёнок делает `pam_start`/`pam_authenticate`, пишет кадр `"0"`/`"1"+strerror`, `_exit`; родитель — `s3_ssh3_pam_auth_wait` с общим дедлайном `S3_SSH3_PAM_AUTH_TOTAL_MS = 15000` (`:44`) на чтение **и** reap. Блокирующего `pam_authenticate` на цикле событий больше нет.

**P9S-01 (P2, остаток P8S-03) — цикл всё ещё стоит до 15 с, а финальный reap неограничен.**
`s3_ssh3_pam.c:247-251`:
```c
if (elapsed >= (long long)S3_SSH3_PAM_AUTH_TOTAL_MS) {
    (void)kill(pid, SIGKILL);
    (void)waitpid(pid, &status, 0);   /* блокирующий */
    break;
}
```
- до 15 с блокировки единственного потока событий на каждую попытку Basic-аутентификации (раньше — бесконечно; теперь ограничено, но 15 с на попытку — всё ещё вектор: перебор паролей на «залипающем» бэкенде sssd/сети притормаживает весь демон; раньше вызов был один на соединение, теперь на каждую попытку);
- если ребёнок в непрерываемом ожидании ядра (D-state: сетевой ФС/acct), `SIGKILL` его не убивает, и `waitpid(...,0)` **блокирует цикл навсегда** — «bounded» держится только для прерываемых снов. Нужен `waitpid(..., WNOHANG)` в цикле с дедлайном (или `pidfd`), а не блокирующий reap.
- `s3_ssh3_pam_session_end` (`:971-997`) дельтой **не тронут**: 2 с `usleep`-цикла + тот же блокирующий `waitpid` после `SIGKILL` (`:995-996`) на каждый teardown/убийство парковки. Половина P8S-03 про `session_end` осталась как была.

**P9S-02 (obs, латентный P2) — длина `snprintf` используется как длина записи.**
`s3_ssh3_pam.c:401-423` (новый auth-ребёнок):
```c
char frame[300];
fn = snprintf(frame, sizeof(frame), "1%s", pam_strerror(pamh, rc));   /* :404 */
...
while (off < (size_t)fn) { write(3, frame + off, (size_t)fn - off); ... }  /* :414-423 */
```
`snprintf` возвращает **сколько хотелось бы** записать; при усечении `fn > 300`, и цикл пишет за пределы `frame` (чтение стека + мусор в кадре). Сегодня `pam_strerror` Linux-PAM короток (таблица + «Unknown PAM error»), поэтому латентно. Тот же паттерн **унаследован** в holder'е (`:549-551`, `:569-571`, `:580-582`: `n = snprintf(err, 256, …); write(service_pipe, err, (size_t)n)`), он в базлайне. Фикс — `if (fn >= sizeof(frame)) fn = sizeof(frame) - 1;` или `write` по `strlen`.

**P9S-03 (obs) — `s3_ssh3_pam_auth_conv` (`:101-146`):**
- теперь отвечает паролем на **каждый** `PAM_PROMPT_ECHO_OFF` сообщения (`:125-132`); раньше любой `msgc != 1` отвергался. Стек с вторым echo-off промптом (OTP/второй фактор) получит пароль ещё раз — утечки за пределы выбранного стека нет, но каждая копия — отдельный `strdup` в куче ребёнка, а `explicit_bzero` (`:430`) затирает только исходный `password`; копии `r[i].resp` не затираются (ребёнок умирает, страницы возвращаются ОС);
- на путях ошибки (`:120-123`, `:129-131`, `:137-140`) `free(r)` без освобождения уже сделанных `strdup` — утечка в ребёнке, который сразу выходит; obs.
- `PAM_TEXT_INFO`/`PAM_ERROR_MSG` → `resp = NULL` (`:134-135`) — **P8S-06 FIXED** (стек `pam_echo` проходит; проверено юнитом, см. §5).

**P9S-04 (obs) — гигиена fd ограничена сверху 4096.** `:382-391` (auth-ребёнок) и `:758-767` (holder):
```c
lim = 4096;
if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY && rl.rlim_cur < (rlim_t)lim)
    lim = (int)rl.rlim_cur;
for (fd = 4; fd < lim; fd++) (void)close(fd);
```
Демон с поднятым `RLIMIT_NOFILE` (типично 1M) и открытым fd > 4095 передаст его ребёнку. На практике у демона десятки fd; `close_range(4, ~0U, 0)` был бы точен. **P8S-02 в целом FIXED** (listener/принятые соединения/чужие pty-master'ы закрываются; проверено тестом, см. P9T-01/§5).

**P9S-05 (obs) — auth-ребёнок не отрывает stdio/tty и наследует диспозиции сигналов.** `:363-433`: fd 0/1/2 остаются stdio демона (PAM-модуль, пишущий в stdout/tty, пишет в лог/терминал демона); обработчики сигналов демона (SIGPIPE и т.п.) наследуются до `_exit`. Holder хотя бы перенаправляет stdin на cmd-пайп (`:740`), auth-ребёнок — нет. Латентно/obs.

**P9S-06 (obs) — частичный кадр по дедлайну оставляет PAM-сессию без `pam_close_session`.** `:843-856` (родитель) при таймауте 12 с рвёт чтение и позже закрывает read-end (`:963`); holder, ещё пишущий env/scope (`:604`, `:618`, `:628`), получает `EPIPE`/SIGPIPE и умирает на `_exit(1)` **до** `pam_close_session` (`:632-643`). Сессия logind/PAM остаётся открытой; `session_end` потом делает `kill`/`waitpid` по мёртвому pid (безвредно). Достижимо только при «залипшем» >12 с holder'е (сетевой acct/pam_systemd) — obs.

### 2.3. Session-половина (`:529-968`)

- **P8S-04 FIXED:** гейт наличия конфига до fork — `:685-709` (confdir) и `:702` (`/etc/pam.d/<service>`); причина называет файл; `auth_run` — `:310-349`. `s3_ssh3_pam_service_present` (`:148-165`) с проверкой усечения.
- **P8S-05 FIXED:** `:898-957` — флаг `whole` ставится только на пустой env-записи (`:910-913`), scope берётся лишь при `whole && q < end` и только если хвост NUL-терминирован ровно до конца кадра (`:946-957`). Незавершённая env-строка больше не уезжает в `pam->scope`.
- **P8S-07 FIXED:** проверки `snprintf` в `service_present` (`:154-162`), `auth_run` (`:315-328`), `session_start_confdir` (`:690-700`).
- **P8S-08 FIXED:** `s3_ssh3_pam_cgroup_scope` (`:496-520`) идёт по строкам и якорит `"0::"` в начале строки (`strncmp`), а не `strstr` по первой строке. Усечение `n >= cap → cap-1` (`:512-514`) осталось молчаливым — как P8S-10.
- Дедлайн кадра вердикта: `:807-830` — `S3_SSH3_PAM_VERDICT_TOTAL_MS = 12000` (`:43`) на общий цикл (раньше — 10 с на итерацию без общего предела). **P8S-03 (session-чтение) FIXED.**
- `confdir`-вариант (`:654-968`): путь `confdir/service` проверяется на усечение и `access(R_OK)` до fork; сервис NULL отсечён раньше (`:673`). Новый публичный API `s3_ssh3_pam_session_start_confdir` + `s3_ssh3_pam_session_pid` (`:1019-1027`), stub-ветки дополнены (`:1065-1074`, `:1093-1100`).
- `holder` теперь получает `confdir` (`:530-546`) и пинит сервис-пайп на fd 3 (`:754-756`), закрывая 4..lim (`:765-767`); `dup2`/`close` для `to_child[0]` корректны (`:738-744`).
- **P8S-09** (положительное) сохраняется: `S3_DECLINED` до `pam_start`, `pam_end` на всех путях (`:402`, `:405`), в `errbuf` только `pam_strerror`, session-разговор всегда `PAM_CONV_ERR` (`:72-82`), убитый holder `waitpid`-ится.
- **P8S-10 STILL PRESENT** (файл `session_srv.c` не менялся в этой части): env/scope доезжают до ребёнка только при `run_as_name == utmp_user` (`session_srv.c:1827-1863`), `pam_scope[168]`/`path[256]` могут усечься молча.

---

## 3. Остальной `src/`

### 3.1. `s3_ssh3_ca.c` (PASS-6 CA-остаток `beb2d2d` + `s3_ca_rename_replace`)

- `s3_ca_key_write` (`:67-118`): `O_EXCL` (`:79`), `EEXIST → S3_DECLINED` (`:82`), `fflush`+`fsync`/`_commit` после `BIO_free` (`:105-118`). `s3_ssh3_ca_init` при `EEXIST` возвращает `S3_ERROR` (`rc` инициализирован `S3_ERROR`, `:266`) — повторный `init` на существующем состоянии теперь честно падает (CLI печатает «an existing ca.key declines», `app/ssh3_ca.c:198-203`). **P6S-03 FIXED.**
- `s3_ssh3_ca_open` (`:406`): `strlen(dir) >= S3_CA_PATH_MAX` (именованная константа вместо `sizeof(state->dir)` до присваивания) — **P6S-02 FIXED**, значение то же (512).
- `sign`: при отказе `s3_ca_index_append` — `unlink(out_path)` (`:740`) — **P6S-04 FIXED**; индекс пишется с `fflush`+`fsync`/`_commit` (`:799-812`) — **P6S-07**.
- `s3_ca_rename_replace` (`:774-780`): `MoveFileExA(..., MOVEFILE_REPLACE_EXISTING)` на win, `rename` на unix; применён к индексу (`:888`) и CRL (`:1081`) — **P6S-07/WIN-CA-1 (rename)**, static-only для win. `windows.h` приходит через `s3_base.h` ← `s3_core.h` ← `s3_ssh3_ca.h` — включение есть.
- `index_mark_revoke`: guard коротких строк `strlen(line) < 2` (`:867-871`) — **P6S-05 FIXED** (порядок: `first == NULL` проверен раньше, `:860`).
- `crl_rebuild`: строгая проверка 16 hex перед `BN_hex2bn` (`:996-1012`), невалидная строка → `X509_REVOKED_free` + `continue` — **P6S-06 FIXED**.
- `rotate`: суффикс pid при коллизии бэкапа (`:1183-1191`) — **P6S-07 FIXED**.

### 3.2. `s3_ssh3_auth_srv.c` (`ae99438`, P6S-55)

- `s3_ssh3_cert_text_clean` (`:789-792`, `memchr(data, 0, len) == NULL`), применён к SAN URI (`:838`), rfc822 (`:853`) и CN (`:892`) — встроенный NUL больше не режет имя молча.
- CN-фолбэк: обход до **последнего** CN (`:878-884`), как и обещал комментарий. **P6S-55 FIXED.**

### 3.3. `s3_ssh3_utmp.c` (P8S-11)

- `:269-286`: `open(wt, O_WRONLY|O_APPEND)` — классификация стены прав через `s3_utmp_write_fail(errno)` (одноразовый WARN), затем `updwtmpx`; возврат по-прежнему `S3_OK` (`:288`). Вердикт в `wtmp` **не** входит в результат — **P8S-11 остаётся открытым по конструкции**, задокументировано комментарием (`:269-277`); проба решения не гейтит (P7S-03 не воскрешён).
- **P9S-07 (obs):** проба делит **тот же** одноразовый флаг `s3_utmp_warned` (`:24-34`) с путём отказа `pututxline`. Текст предупреждения — «utmp/wtmp not writable, the session accounting stays off», хотя utmp **записан** (врёт оператору); и наоборот — съеденный флаг заглушит настоящее предупреждение о падении utmp позже. Плюс `open` без `O_CREAT`: отсутствие `/var/log/wtmp` (ENOENT) даёт тот же WARN.

### 3.4. event / h3

- `s3_connection.c:139`: `s3_event_timer_close_audit(c, fd)` перенесён **до** `closesocket`/`s3_destroy_pool` — **P6S-49 FIXED** (дамп больше не читает освобождённую память).
- `s3_event_timer.c`: `s3_timer_dump_on` — int, резолвится один раз в `s3_event_timer_init` (`:21`, `:34`); горячие пути читают его (`:100`, `:140`, `:154`, `:173`) — **P6S-50 FIXED**. Замечание: env читается на каждый `ctx_init`, а не один раз на процесс — безвредно.
- `s3_select_module.c`: `s3_select_init` (`:99-102`) сбрасывает `master_*_fd_set`, `nevents`, `max_read`, `max_write` на каждый `ctx_init` — **P6S-51/WIN-UNI-1 (unix-часть) FIXED**. **P9S-10 (obs):** бэкенд остаётся процесс-глобальным; сброс на каждом init означает, что два **одновременно живых** ctx в одном процессе теперь гарантированно затирают состояние друг друга (раньше — делили, тоже не поддерживалось). В приложении/тестах ctx'ы последовательные; допущение стало жёстче.
- `s3_select_repair_fd_sets` (`:344-346`): `if (ev == NULL || ev->data == NULL) continue;` — **P6S-51 FIXED** (слепая каст-деref по `c->fd` снят).
- `s3_h3_table.c:407-409`: `if (n >= dt->nelts) break;` в `s3_h3_evict` — **P6S-47 FIXED** (дрейф учёта больше не читает `elts[n]` за массивом).
- `s3_h3_uni.c:571-600`: переполнение хвоста uni-потока — сначала `s3_quic_stream_send(c, us->tail, us->tail_len)` (`:588`), затем если всё равно не влезает — debug-лог и `return S3_OK` (`:596-598`), кадр дропается. **P6S-46 FIXED.** **P9S-11 (obs, положительное/нейтральное):** `s3_quic_stream_send` (`s3_quic_streams.c:979-1002`) возвращает `≤ size` либо `S3_AGAIN`/`S3_ERROR`; `if (m > 0)` отсекает оба отрицательных кода, так что `tail_len -= m` не может уйти в underflow; ошибка отправки при этом проглатывается как дроп кадра (соединение живёт, `wev->error` всплывёт сам).

### 3.5. `src/os/*` (новые файлы целиком)

- `unix/s3_udp_buffers.c` (28 строк): `SO_RCVBUF = 4 MiB`, `SO_SNDBUF = 1 MiB`, оба `setsockopt` — best-effort, ошибки молча (`:17-27`). Целочисленных переполнений/усечений нет (константы `int`). **P9S-08 (obs):** на стоковом Linux `net.core.rmem_max` (208 KiB) молча урежет 4 MiB до ~416 KiB (ядро удваивает) — заявленная «4 MiB receive window» на дефолтном хосте не достигается; `setsockopt` не сообщает об этом. Для датаграмм 64 КБ (win-стенд) запас есть, для unix — просто нет эффекта выше rmem_max. Не дефект, но ожидание в комментарии сильнее реальности.
- `win/s3_udp_buffers.c` (30 строк): то же через `DWORD size`/`(SOCKET)fd`; static-only.
- `win/s3_udp_sendmsg_chain.c:236-286` (`vec->count > 1` → по одному `WSASendTo` на пакет): цикл корректен по `EINTR` (`i--` при `i==0` уходит в `SIZE_MAX`, затем `i++` → 0), по `EAGAIN` возвращает уже отправленный префикс (`total > 0 ? total : S3_AGAIN`, `:263-264`), по `EMSGSIZE` — дроп пакета и `continue` (`:265-274`), фатальная ошибка — `c->write->error = 1` + `S3_ERROR` (`:276-279`). **P9S-09 (obs, static-only, латентный):** в ветке `EMSGSIZE` дропнутый пакет не добавляет байт в `total`, а последующие пакеты добавляют (`:280`) — возвращаемое число байт перестаёт быть длиной отправленного **префикса** вектора; вызывающий, вычитающий `total` из очереди вывода, сдвинет учёт (часть пакетов уйдёт повторно с неверного смещения, часть — «как отправленные»). Проявляется только на `EMSGSIZE` в середине вектора (редко на пакетах 1200 байт). Проверено чтением; mingw нет.
- `CMakeLists.txt`: оба файла `s3_udp_buffers.c` в соответствующих списках (`:83` win, `:398` unix). `app/ssh3_client.c:16667`, `app/ssh3_server.c:9547`, `tests/test_quic_e2e.c:504/592`, `tests/test_h3_uni.c:113/200` вызывают `s3_udp_buffers` сразу после создания сокета, до `nonblocking` — корректно.

---

## 4. `app/`

### 4.1. `app/ssh3_ca.c`

- **P8A-01 FIXED** (`app/ssh3_server.c:8803-8805`): перед разбором формы `--client-cert` сбрасываются **оба** флага (`none = 0; require = 0;`), затем выставляется один — `--client-cert none --client-cert require` даёт `require=2, none=0`.
- **P8A-02 FIXED**: маркер пишется каноническим абсолютным путём — `realpath(target, real)` (`app/ssh3_ca.c:215`), `target = real` (`:221`), `fprintf(f, "%s\n", target)`; на win `_fullpath(real, target, sizeof(real))` (`:213`). Чтение маркера (`:136-156`): `whole = strchr(line, '\n') != NULL`; при `!whole && !feof(f)` — «corrupt» в stderr и откат на домашний путь.
- **P8A-03 FIXED**: при отказе `fopen(marker,"w")` — `fprintf(stderr, "ssh3-ca: the marker %s is not written (%s)\n", marker, strerror(errno))` (`:248-254`). Проверено живьём: прогон `ssh3-ca init myca` с `HOME=/tmp/hh` (без `~/.ssh3`) напечатал ровно это сообщение.
- **P8A-04 FIXED** (`app/ssh3_server.c`): `s3_srv_log_name` (`:641-664`, печатаемые 0x20..0x7e, иначе `'?'`, усечение на 127) на всех шести `user=`-площадках: `:2384`, `:3065`, `:3802`, `:4732`, `:6226`, `:6886`.
- **P9A-01 (P1) — `realpath` пишет в `char real[512]` без ограничения: переполнение стека.**
  `app/ssh3_ca.c:196` (`char real[512];`) + `:215` (`if (realpath(target, real) == NULL)`). POSIX требует для не-NULL `resolved` буфер `PATH_MAX`; glibc пишет полный канонический путь без проверки длины. Путь достижим: `ssh3-ca init <относительный>` из каталога с длинным cwd — `s3_ssh3_ca_init("myca")` создаёт состояние (короткий относительный путь проходит), а `realpath("myca", real)` разворачивает cwd+`/myca` > 512.
  **PoC (воспроизведено, ASAN-сборка `ssh3-ca` из `/tmp/p9/asan`, cwd 542 символа):**
  ```
  ==23789==ERROR: AddressSanitizer: stack-buffer-overflow
  WRITE of size 548 at ... in realpath
    #1 in main /home/team/p9-wt/app/ssh3_ca.c:215
  Address ... is located in stack of thread T0 at offset 1888 in frame main app/ssh3_ca.c:180
    [1376, 1888) 'real' (line 196)
    [1952, 2592) 'marker' (line 230)  <== Memory access ... partially underflows this variable
  ```
  Переполнение затирает соседний кадр (`marker[640]` и дальше по стеку). Содержимое — символы пути (cwd оператора), не атакующего; путь локальный CLI, не демон и не сеть → **P1** (по рубрике это «порча памяти на достижимом пути»; понижено с P0, т.к. нет удалённой/привилегированной границы). Фикс: `realpath(target, NULL)` + `free`, либо `char real[PATH_MAX]`.
  `app/ssh3_ca.c` в набор тестов не входит (T-B7) — ASAN-пресет это не ловит.
- **P9A-02 (obs):** `line[512]` (`app/ssh3_ca.c:95`) против маркера, который может держать путь до 639 символов (`marker[640]`): легитимный канонический путь ≥ 512 читается `fgets` куском без `\n`, `!whole && !feof` → объявляется «corrupt» и берётся домашний корень. Поведение fail-closed и с сообщением (лучше прежнего молчаливого усечения), но текст врёт («corrupt» вместо «too long»), и `init` длину цели не ограничивает.
- **P9A-03 (obs):** фильтр `s3_srv_log_name` покрывает только `user=`; в той же строке `INTEROP-CHANNEL-ACCEPT ... type=%.*s` (`app/ssh3_server.c:6884-6887`) тип заголовка идёт сырым. LF в значении заголовка парсер HTTP/3, вероятно, не пропускает, но прочие CTL не фильтруются — не проверял парсер заголовков; отметить для PASS-10/сводки.

### 4.2. `app/ssh3_client.c` / `ssh3_server.c` (udp buffers)

`app/ssh3_client.c:16667`, `app/ssh3_server.c:9547`: `s3_udp_buffers(fd)` на несущем QUIC-сокете до `s3_nonblocking`. Единственные места создания carrier-сокетов в app — покрыты.

---

## 5. Тесты дельты (линза «тесты, которые лгут») + memcheck (T-B14)

### 5.1. `tests/test_ssh3_pam.c` (+144/−8)

**P9T-01 (P2) — новая положительная леги (P8T-02) красная детерминированно в обоих пресетах: `cnt >= 4` неверен.**
`tests/test_ssh3_pam.c:240`:
```c
S3_ASSERT(cnt >= 4); /* the stdio + the service pipe */
...
if (getenv("S3_TEST_MEMCHECK") == NULL) { S3_ASSERT(cnt <= 5); }   /* :250-251 */
```
Holder закрывает сервис-пайп (fd 3) **до** того, как родитель увидит EOF вердикта (`s3_ssh3_pam.c:632` → родитель `read()==0`, `:845-849`), поэтому к моменту чтения `/proc/<pid>/fd` у holder'а остаются только 0/1/2 = **3** fd, и `cnt >= 4` падает всегда. Валидная граница — `cnt >= 3` (или `>= 1`). Последствия:
- `linux-release`: **57/58** (FAIL `tests/test_ssh3_pam.c:240: cnt >= 4`); `linux-asan`: **57/58**, тот же ассерт;
- под valgrind с `S3_TEST_MEMCHECK=1` тот же бинарь проходит (rc=0, проверено: `valgrind … /tmp/p9/rel/test_ssh3_pam` → `OK`) — потому что супервизор valgrind добавляет fd'ы ребёнку и `>= 4` случайно выполняется, а `<= 5` под маркером пропускается. **То есть ночной свип после `60d3ca9` позеленеет, а обычный ctest останется красным** — ровно наоборот к заявленному в коммите «the plain ctest rides green».
- Сам гард гигиены (`cnt <= 5` на обычных прогонах) корректен и ловит шумовые 32 fd из `:147-149`.

**P9T-02 (obs) — тавтологический ассерт (P8T-04 «исправлен» в ничто).** `tests/test_ssh3_pam.c:128-130`:
```c
if (s3_ssh3_pam_service_present("other") == 1) {
    S3_ASSERT(s3_ssh3_pam_service_present("other") == 1);
}
```
Проверяет то же условие, что уже проверено в `if`; никогда не падает. Семантический пин `other` исчез целиком (хост-зависимость снята, но и утверждение тоже).

**P9T-03 (obs) — `s.pam_session = &s;` фабрикует состояние.** `tests/test_ssh3_session_srv.c:1227`: в слот `pam_session` кладётся указатель на саму структуру сессии как «не-NULL маркер». Тест проверяет только ранний возврат `pam_begin` (NULL → DECLINED, пустая личность → DECLINED, ненулевой указатель → OK без изменений). Реальная последовательность pty→exec через `app/` по-прежнему не исполняется (T-B7 открыт); тест сломается, если `pam_begin` когда-нибудь разыменует хендл.

**P9T-04 (obs)** — `tests/test_ssh3_ca.c:428` `S3_ASSERT(rc == S3_ERROR || rc == S3_OK);` принимает оба исхода, поэтому pid-тай-брейк rotate (`:431 retired2 == 0` — только в ветке `S3_OK`) регрессию обратно в отказ не поймает. Плюс отладочный `fprintf(stderr, "main entered\n")` в `main` (`:482`).

**P9T-05 (obs)** — `tests/test_ssh3_pam.c:87`/`:182`: `mkdir("/tmp/s3pamtest.<pid>") == 0` и `mkdir("/tmp/s3pamtest2.<pid>") == 0`; залипший каталог от упавшего прогона с тем же pid (переиспользование pid) валит лег.

**P9T-06 (obs)** — `tests/test_ssh3_pam.c:198`: стек `pam_echo.so` требует `libpam-modules` на раннере; здесь прошло (юнит дошёл до `cnt >= 4`), но это новая хост-зависимость.

Остальное в `test_ssh3_pam.c`: `fopen`-леги теперь с `S3_ASSERT(f != NULL)` (`:99`/`:101` и др.) — **P8T-02 частично закрыт**; `session_start("sshd", …) == S3_DECLINED` (`:148-150`) и `authenticate("sshd","root",…) == S3_DECLINED` (`:111`) — по-прежнему зависят от хостовых стеков (`/etc/pam.d/sshd`), **P8T-01 STILL PRESENT**; `S3_ASSERT(s3_ssh3_pam_session_start(pool, "s3pamtest-no-such-stack", …) == S3_DECLINED)` (`:164-166`) — настоящий гард P8S-04; `pam_echo` лег (`:201-202`) — настоящий гард P8S-06; `permit`-сессия с `env == NULL`/`scope[0]=='\0'`/`pid > 0`/`session_end` (`:258-262`) — настоящие гарды.

### 5.2. Остальные тесты

- `test_h3_uni.c:376-383`: guard после pump-цикла — при незавершённом хендшейке возвращает `s3_test_failures`; выше стоит `S3_ASSERT(i < S3_TEST_PUMP_LIMIT)` (`:372`), так что в случае сталла счётчик уже ≥ 1 и «тихого PASS» нет. Не лгущий тест. `env->cli` разыменовывается без NULL-проверки (`:381`), но `env->cli` создаётся в `env_init` под ассертом — ок.
- `test_quic_ssl.c`, `test_trust_store.c`: шаблоны `mkstemp` переведены на `s3_test_tmp_template` (`tests/s3_quic_tls_helper.h:260-275`: `TEMP`→`TMP`→`/tmp`); буфер 128 — усечение каталога даст падение леги, не тихий пропуск.
- `tests/s3_test.h:82`: `setvbuf(stderr, NULL, _IONBF, 0)` — гигиена стенда, безвредно.
- `tests/test_ssh3_ca.c:418-432`: см. P9T-04.

### 5.3. T-B14 — ночной valgrind-свип: **РАБОТАЕТ**, проверено по истории запусков

- `.github/workflows/memcheck.yml`: триггеры `schedule: cron '41 4 * * *'` + `workflow_dispatch` (не на PR/push); раннер `ubuntu-24.04`, ставит `ninja-build libpam0g-dev valgrind`, собирает OpenSSL 3.5.9 (кэш) и `linux-release`-пресет, запускает `sh scripts/memcheck.sh`; на падении — артефакт `build/memcheck/`.
- `scripts/memcheck.sh`: `valgrind --leak-check=full --show-leak-kinds=definite,indirect --errors-for-leak-kinds=definite,indirect --track-origins=yes --child-silent-after-fork=yes --suppressions=scripts/valgrind.supp --error-exitcode=97` по **всем** `build/linux-release/test_*` (58 бинарей); в дельте добавлен `export S3_TEST_MEMCHECK=1` (`scripts/memcheck.sh:35`).
- **История запусков (`gh run list --workflow=memcheck.yml`):** 2026-12-24 11:55 UTC — `failure`, 2m50s, `memcheck: test_ssh3_pam FAILED rc=1`, `57/58 binaries clean` (это состояние до `60d3ca9` — ровно тот красный лег, который чинит маркер); 2026-12-23 11:48 UTC — `success`. Свип реально исполняется по расписанию и покрывает все 58 бинарей.
- Локально подтверждено: `S3_TEST_MEMCHECK=1 valgrind … test_ssh3_pam` → `OK` (rc=0). **T-B14: FIXED и работает**; оговорка — только nightly, на PR/push valgrind не идёт, и fd-класс (P8S-02) им покрыт лишь через `cnt <= 5`/`>= 4`, который сам сейчас красный (P9T-01).

---

## 6. Перепроверка находок прошлых проходов (по коду на `60d3ca9`)

| id | вердикт | где (`60d3ca9`) |
|---|---|---|
| **P8S-01** | **FIXED** | `s3_ssh3_session_srv.c:1784-1786` (идемпотентный OK); юнит `test_ssh3_session_srv.c:1203-1246` (см. P9T-03); сквозной путь `app/` не исполняется (T-B7) |
| **P8S-02** | **FIXED** | `s3_ssh3_pam.c:754-767` (holder), `:378-391` (auth-ребёнок); остатки P9S-04 (cap 4096), P9S-05; тест-гард `cnt <= 5` красный по нижней границе (P9T-01) |
| **P8S-03** | **ЧАСТИЧНО** | чтение вердикта — общий дедлайн 12 с (`:807-830`); `pam_authenticate` — fork + 15 с (`:355-437`, `:176-283`); `session_end` не тронут (`:986-996`, 2 с + блокирующий reap); блокирующий `waitpid` после SIGKILL (`:248-249`) → **P9S-01** |
| **P8S-04** | **FIXED** | `:685-709`, `:310-349`; юнит `test_ssh3_pam.c:164-166` |
| **P8S-05** | **FIXED** | `:898-957` (`whole` + NUL-терминированный хвост) |
| **P8S-06** | **FIXED** | `:101-146` (TEXT_INFO/ERROR_MSG → NULL); юнит `test_ssh3_pam.c:201-202`; остатки P9S-03 |
| **P8S-07** | **FIXED** | `:154-162`, `:315-328`, `:690-700` |
| **P8S-08** | **FIXED** | `:496-520` (`0::` по префиксу строки) |
| **P8S-09** | положительное, без изменений | `:72-82`, `:402-405`, `:548-554` |
| **P8S-10** | **STILL PRESENT** | `session_srv.c:1827-1863` (env/scope только при `run_as_name == utmp_user`), `pam_scope[168]`/`path[256]` усечения |
| **P8S-11** | **ИЗМЕНЕНО, остаётся открытым по конструкции** | `s3_ssh3_utmp.c:269-288`: проба+WARN, возврат `S3_OK`; новый **P9S-07** (общий флаг, вводящий в заблуждение текст) |
| **P8A-01** | **FIXED** | `app/ssh3_server.c:8803-8805` |
| **P8A-02** | **FIXED** | `app/ssh3_ca.c:206-222`, `:136-156`; но фикс внёс **P9A-01 (P1)** и **P9A-02** |
| **P8A-03** | **FIXED** | `app/ssh3_ca.c:248-254` (проверено живьём) |
| **P8A-04** | **FIXED** | `app/ssh3_server.c:641-664` + 6 площадок (`:2384`, `:3065`, `:3802`, `:4732`, `:6226`, `:6886`); остаток P9A-03 (`type=%.*s`) |
| **P8T-01** | **STILL PRESENT** | `tests/test_ssh3_pam.c:111`, `:148-150` (хостовые стеки `sshd`) |
| **P8T-02** | **FIXED (по существу), но новая лега красная** | `tests/test_ssh3_pam.c:164-262`; `fopen` с ассертами; см. P9T-01 |
| **P8T-03** | **STILL PRESENT** | `tests/test_ssh3_utmp.c` в дельту не входит; root-skip EACCES-лега не исполняется (ctest идёт от root) |
| **P8T-04** | **CHANGED → тавтология** | `tests/test_ssh3_pam.c:128-130` → **P9T-02** |
| **P8T-05** | положительное, без изменений | `tests/test_session_park.c`, `test_ssh3_utmp.c` не тронуты |
| **P8T-06 / WIN-UNI-1** | **FIXED (static-only для win)** | `src/event/modules/s3_select_module.c:99-102` (сброс состояния на `ctx_init`); `tests/test_h3_uni.c:376-383` (guard); unix-часть компилируется и проходит ctest |
| **P8T-07 / WIN-E2E-1** | **FIXED (static-only для win)** | `src/os/win/s3_udp_sendmsg_chain.c:243-285` (по пакету на `WSASendTo`), `s3_udp_buffers` (win 64 KiB→4 MiB rcvbuf); unix-зеркало — `s3_udp_buffers.c`; остаток P9S-09 |
| **P8T-08 / WIN-CA-1** | **FIXED (static-only для win)** | `CMakePresets.json:76` (`-Wl,--stack,8388608`), `s3_ssh3_ca.c:774-780` (`MoveFileExA REPLACE_EXISTING`), `:806` (`_commit`), `app/ssh3_ca.c:213` (`_fullpath`) |
| **P8T-09 / WIN-UDP-1** | **FIXED (static-only для win)** | тот же `s3_udp_sendmsg_chain.c`/`s3_udp_buffers` |
| **P6S-36 / P6S-37** | **FIXED, без изменений** | `s3_https_fetch.c` в дельту не входит |
| **P6S-02…-07, -46, -47, -49…-51, -55** (остаток PASS-6, вне PASS-8) | **FIXED** (проверено по коду в §3) | `5ba30ef`/`beb2d2d`/`ae99438`: `s3_connection.c:139`, `s3_event_timer.c:21/34`, `s3_select_module.c:99-102/344-346`, `s3_h3_table.c:407-409`, `s3_h3_uni.c:571-600`, `s3_ssh3_ca.c:79/82/406/740/774-780/806/867/996-1012/1188`, `s3_ssh3_auth_srv.c:789-892` |
| **T-A9 / T-B1 / T-B22 / T-B26** | **FIXED, без изменений** | их файлы в дельту не входят |
| **T-B7** | **ОТКРЫТ (descope)** | `app/` по-прежнему 0 тестов; новый `realpath`-дефект (P9A-01) им бы ловился |
| **T-B14** | **FIXED и РАБОТАЕТ** (ночной cron + dispatch, 58 бинарей; см. §5.3) | `.github/workflows/memcheck.yml`, `scripts/memcheck.sh:35` |
| **T-B15** | **НЕ ПРОВЕРЕНО здесь** (static-only) | mingw нет; `4bc3707`/`98e54fb` заявляют прогон на srv-dev-стенде (windows-core) — **owner-claimed, не верифицировано** |

---

## 7. ctest на `60d3ca9` (этот бокс, 2026-12-25)

Дерево `/home/team/p9-wt` = `60d3ca9`; OpenSSL 3.5.0 `/opt/openssl35`; Ninja + gcc; `S3_HAVE_PAM=1`, кодеки zlib/lz4/zstd; сборка off-tree `/tmp/p9/rel`, `/tmp/p9/asan`; `nproc=2`; тесты от root; `/etc/pam.d/sshd` на машине **нет** (`/etc/pam.d/other` есть).

| пресет | результат | время |
|---|---|---|
| `linux-release` | **98 % tests passed, 1 tests failed out of 58** — `#37 test_ssh3_pam` (`FAIL tests/test_ssh3_pam.c:240: cnt >= 4`) | 7.36 с |
| `linux-asan` | **98 % tests passed, 1 tests failed out of 58** — тот же `#37 test_ssh3_pam`, тот же ассерт | 8.45 с |

PASS-8 baseline был 58/58 в обоих пресетах; на `60d3ca9` — **57/58 в обоих**, причина одна и она в новом тесте дельты (P9T-01), не в продукте. Дополнительно: `S3_TEST_MEMCHECK=1 valgrind … test_ssh3_pam` → `OK` (rc=0), `S3_TEST_MEMCHECK=1 ./test_ssh3_pam` (без valgrind) → то же падение на `:240`.

---

## 8. Сводка по severity (новые находки PASS-9, дельта `fb0b2e5..60d3ca9`)

| severity | шт. | состав |
|---|---|---|
| **P0** | **0** | — |
| **P1** | **1** | **P9A-01** (`realpath` в `real[512]` → переполнение стека `app/ssh3_ca.c:215`, PoC воспроизведён под ASAN; локальный CLI) |
| **P2** | **2** | **P9S-01** (остаток P8S-03: 15 с блокировки цикла на попытку auth + блокирующий `waitpid` после SIGKILL; `session_end` 2 с не тронут), **P9T-01** (`cnt >= 4` — suite красный 57/58 в обоих пресетах; под valgrind+маркером зеленеет) |
| **obs** | **17** | P9S-02 (длина `snprintf` как длина `write` — латентный OOB-read, новый auth-ребёнок + унаследованный holder), P9S-03 (multi-prompt conv + утечка на путях ошибки + незатёртые копии), P9S-04 (cap 4096 в закрытии fd), P9S-05 (auth-ребёнок без отрыва stdio/tty), P9S-06 (частичный кадр → holder умирает без `pam_close_session`), P9S-07 (общий one-time warn utmp/wtmp, текст врёт), P9S-08 (udp buffers упираются в `rmem_max` молча), P9S-09 (win EMSGSIZE-дроп искажает `total`, static-only), P9S-10 (select: сброс процесс-глобального состояния на каждый `ctx_init`), P9S-11 (h3_uni — положительное/нейтральное), P9A-02 (маркер `line[512]` → «corrupt» для длинного пути), P9A-03 (`type=%.*s` без фильтра), P9T-02 (тавтологический ассерт `other`), P9T-03 (`pam_session = &s` фабрикация), P9T-04 (rotate-ассерт принимает оба исхода + debug-принт), P9T-05 (`mkdir(pid)` флейк), P9T-06 (`pam_echo.so` хост-зависимость) — **итого 17 записей obs** (P9S-02…-11 = 10, P9A-02/-03 = 2, P9T-02…-06 = 5) |

Итог по id: **1 P1 + 2 P2 + 17 obs = 20 новых записей** (P0 нет).

**Одним абзацем.** Дельта — это **волна закрытия остатка PASS-8 и PASS-6** (12 коммитов): P8S-01 исправлен верно и минимально; весь PAM-остаток (P8S-02…-08) закрыт по коду, P8A-01…-04 закрыты (P8A-03 проверен живьём), P6S-остаток (event/ca/h3/auth) закрыт с настоящими гардами, WIN-находки закрыты статически, ночной valgrind-свип (T-B14) реально работает и уже дал один красный прогон (тот самый `test_ssh3_pam`, который чинит `60d3ca9`). Два новых дефекта существенны: **P9A-01** — фикс P8A-02 внёс переполнение стека в `ssh3-ca` (`realpath` в 512-байтный буфер, PoC воспроизведён); **P9T-01** — новая положительная лега PAM-теста (`cnt >= 4`) неверна (holder закрывает сервис-пайп до EOF), поэтому `ctest` на `60d3ca9` — **57/58 в обоих пресетах**, а под valgrind с маркером `S3_TEST_MEMCHECK` тот же бинарь зеленеет, т.е. ночной свип пройдёт при красном обычном прогоне. P8S-03 закрыт лишь наполовину (блокирующий reap после SIGKILL и `session_end` 2 с остались), P8S-10/-11 и P8T-01/-03 остаются открытыми, T-B7 — открыт.

---

## 9. Unread note (честно)

1. **`docs/PLAN.md` (+151) и `docs/audit/pass8/*` (+544) не читались** — доки/копии отчётов PASS-8, вне скоупа.
2. **`interop/` в дельту не входит** — не читался (как в PASS-5/6/7/8).
3. **Windows — только статически:** `os/win/s3_udp_buffers.c`, `os/win/s3_udp_sendmsg_chain.c:236-286`, `s3_ca_rename_replace` (`MoveFileExA`), `_commit`, `_fullpath`, `CMakePresets.json:76` — прочитаны, но не собраны (mingw/MSVC нет). Все WIN-вердикты — static-only; заявления коммитов `4bc3707`/`98e54fb` о прогоне на srv-dev-стенде — **owner-claimed, не проверены здесь**.
4. **`app/ssh3_server.c` (~18k строк) — по хункам и целевым участкам**, не целиком; `app/ssh3_client.c` — только хунк. `app/` набором не покрыт (T-B7) — P9A-01/02/03 подтверждены чтением (P9A-01 — PoC).
5. **`fuzz_*` не запускались; `scripts/memcheck.sh` целиком по всем 58 бинарям локально не гонялся** — проверены `gh run` история и один бинарь под valgrind (`test_ssh3_pam`, rc=0).
6. **Не проверено:** фильтрует ли парсер заголовков HTTP/3 управляющие байты кроме LF (для P9A-03); поведение `pam_echo`/`sshd`-стеков на хосте без `libpam-modules`/`/etc/pam.d/sshd` (здесь `pam_echo.so` есть, `sshd` нет — лег `authenticate("sshd", …)` прошёл по причине «конфиг отсутствует → DECLINED», т.е. P8T-01 в силе).
7. **Динамических PoC, кроме P9A-01:** P9S-01/-02/-06/-09, P9A-02 выведены из кода и путей вызова.

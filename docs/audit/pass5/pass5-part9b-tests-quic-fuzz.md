# PASS-5 · часть 9b — тесты группы B (`tests/` quic/h3/core) + `tests/fuzz/` + `tests/valgrind/`

**Базлайн:** `880a48a` (v0.5.16) · **Метод:** построчное чтение, report-only — ни одного изменения кода, ни одной операции на GitHub.
**Источник чтения:** локальная копия `/home/team/ssrf-repro/ssh3-c` (не git; «чистое дерево» = отсутствие правок в файлах).
**Легенда severity** — как в ч.1–8 и 9a: P0 = эксплуатация/порча памяти на достижимом пути, P1 = серьёзный дефект, P2 = корректность/устойчивость с ограниченной достижимостью, obs = наблюдение/стиль/инвариант без прямого импакта.
**Не переоткрываю:** дефекты прод-кода ч.1–8 (SF-*, CM-*, OIDC-*, SRV-*, CLI-*, H3-*, QUIC-*) и находки группы A (`pass5-part9a-tests-ssh3.md`: T-A1…; `s3_test.h`, `test_udp.c`, `test_rbtree.c`, `test_string.c`, `test_auth_ct.c`, `test_sshfp.c` уже прочитаны там). Здесь только **качество тестов группы B**: проверки, которые не могут упасть, проглоченные `rc`, неверные ожидаемые значения, фиксированные порты/гонки, «тихие» skip'ы, fuzz-харнессы, которые разбирают вход не так, как прод-парсер (⇒ находки теряются), seeds/repro-корпус, не покрывающий задокументированные пути переполнения, и `tests/valgrind/`.

## Скоуп группы B — перечисление (`find`)

### QUIC/H3 (9 522 строк)

| файл | строк | статус |
|---|---|---|
| `tests/test_quic_transport.c` | 861 | прочитан |
| `tests/test_quic_frames.c` | 443 | прочитан |
| `tests/test_quic_protection.c` | 426 | прочитан |
| `tests/test_quic_tokens.c` | 290 | прочитан |
| `tests/test_quic_ssl.c` | 1042 | прочитан |
| `tests/test_quic_core.c` | 767 | прочитан |
| `tests/test_quic_output.c` | 583 | прочитан |
| `tests/test_quic_ack.c` | 721 | прочитан |
| `tests/test_quic_e2e.c` | 1418 | прочитан |
| `tests/test_quic_idle.c` | 156 | прочитан |
| `tests/test_h3_parse.c` | 869 | прочитан |
| `tests/test_h3_qpack.c` | 963 | прочитан |
| `tests/test_h3_uni.c` | 489 | прочитан |
| `tests/test_h3_literal_restart.c` | 179 | прочитан |
| `tests/test_h3_huffman_restart.c` | 204 | прочитан |
| `tests/s3_quic_tls_helper.h` | 414 | прочитан |

### Core (2 069 строк)

| файл | строк | статус |
|---|---|---|
| `tests/test_pool.c` | 111 | прочитан |
| `tests/test_buf.c` | 148 | прочитан |
| `tests/test_queue.c` | 131 | прочитан |
| `tests/test_log.c` | 148 | прочитан |
| `tests/test_event.c` | 296 | прочитан |
| `tests/test_cmsg.c` | 313 | прочитан |
| `tests/test_os_win.c` | 123 | прочитан |

### `tests/fuzz/` (5 313 строк) и `tests/valgrind/`

| файл | строк | статус |
|---|---|---|
| `tests/fuzz/s3_fuzz.h` | 32 | прочитан |
| `tests/fuzz/fuzz_wire.c` | 132 | прочитан |
| `tests/fuzz/fuzz_message.c` | 437 | прочитан |
| `tests/fuzz/fuzz_sftp_frame.c` | 236 | прочитан |
| `tests/fuzz/fuzz_cm_frame.c` | 178 | прочитан |
| `tests/fuzz/fuzz_forward_target.c` | 83 | прочитан |
| `tests/fuzz/fuzz_h3_parse.c` | 229 | прочитан |
| `tests/fuzz/fuzz_h3_state.c` | 850 | прочитан |
| `tests/fuzz/fuzz_quic_state.c` | 735 | прочитан |
| `tests/fuzz/fuzz_ssh3_state.c` | 863 | прочитан |
| `tests/fuzz/gen_seeds.c` | 1521 | прочитан |
| `tests/fuzz/repro/h3-parse-pool-overflow-2026-10-30.bin` | 8 байт | прочитан (hexdump) |
| `tests/fuzz/repro/h3-state-dynref-ric-2026-11-03.bin` | 276 байт | прочитан (hexdump) |
| `tests/fuzz/repro/h3-state-roundtrip-pad-2026-11-03.bin` | 8 байт | прочитан (hexdump) |
| `tests/fuzz/repro/ssh3-state-open-floor-2026-11-03.bin` | 8 байт | прочитан (hexdump) |
| `tests/valgrind/openssl.supp` | 16 | прочитан |

Итого ≈ 16 900 строк.

---

## Находки

### T-B1 · P1 · `tests/fuzz/fuzz_h3_parse.c:83-102,156-158` — «ready» выставляется до того, как сцена построена ⇒ харнесс навсегда замолкает при первом же сбое и CI этого не видит

```c
 83      s3_fuzz_h3_ready = 1;                       /* до ctx_init/socket/bind */
 85      if (s3_event_ctx_init(&s3_fuzz_h3_ctx, &s3_fuzz_h3_parse_log) != S3_OK) {
 86          return;                                  /* ready остался 1 */
...
156      if (!s3_fuzz_h3_ready || s3_fuzz_h3_conn->read == NULL) {
157          return 0;                                /* каждый вход уходит здесь */
158      }
```

### T-B2 · P2 · `tests/fuzz/fuzz_h3_parse.c:168-226` — четыре «раунда» подают в машину один и тот же буфер с обнулённым состоянием ⇒ это не «прогулка по состояниям», а четырёхкратное повторение одного вызова

```c
168      for (i = 0; i < S3_FUZZ_H3_PARSE_ROUNDS; i++) {
182          s3_memzero(&hst, sizeof(hst));
183          s3_memzero(&dst, sizeof(dst));
184          s3_memzero(&ust, sizeof(ust));
186          s3_memzero(&b, sizeof(b));
187          b.pos = buf;      b.last = buf + n;      /* тот же buf, тот же n */
```

Комментарий 170-180 утверждает, что «машина состояний проходит свои состояния» за счёт повторной подачи буфера. Но `hst`/`dst`/`ust` обнуляются на каждой итерации, `b` пересобирается на тот же `buf`, `n` не меняется — раунды 2..4 побитово идентичны раунду 1. Между раундами переносится только qpack-таблица сессии (побочный эффект, не цель). Стоимость прогона ×4 при нулевом приросте покрытия, а комментарий описывает проверку, которой нет.

### T-B3 · P2 · `tests/fuzz/fuzz_h3_parse.c:190-225` — режим «все три машины» переиспользует `rc` и `b` от разных машин, поэтому sink учитывает не то, что измерялось

```c
210              rc = s3_h3_parse_headers(...);
215              (void)s3_h3_parse_data(...);        /* rc выброшен */
220              (void)s3_h3_parse_uni(...);         /* rc выброшен */
225          s3_fuzz_sink((size_t)rc + (size_t)(b.last - b.pos));
```

В ветви `default` в `rc` остаётся результат headers, а `b` к моменту 225 — уже буфер uni-разбора. Смешение безвредно для «не свернуть вычисления», но означает, что результаты `parse_data`/`parse_uni` не попадают в аккумулятор: у `(void)`-вызовов нет наблюдаемого эффекта, и оптимизатор вправе удалить их целиком — тогда «все три машины» превращаются в одну. Тот же дефект в `fuzz_h3_parse.c:215,220`.

### T-B4 · P2 · `tests/fuzz/fuzz_quic_state.c:725` — `rc` от `s3_quic_ack_packet()` проглочен, ошибки ack-бухгалтерии невидимы

```c
725          (void)s3_quic_ack_packet(env->conn, &pkt);
```

В прод-пути ошибка `s3_quic_ack_packet()` (невозможный pn, отказ выделения под ack-диапазон) ведёт к закрытию соединения — это сигнал о нарушении инварианта. Харнесс его отбрасывает, поэтому единственный класс находок здесь — падение/ASan, а «ack-диапазон уехал» не фиксируется. Для stateful-фаззера это потеря целого класса находок — тот же приём, что «проглоченный rc» в тестах группы A, но в фаззере.

### T-B5 · P2 · `tests/fuzz/fuzz_quic_state.c:429-433` — round-trip молча пропускается на «невозможных» размерах, включая нулевой/отрицательный результат measure-режима

```c
429      len = s3_quic_create_frame(NULL, f);
431      if (len <= 0 || len > S3_FUZZ_QUIC_ENC_MAX) {
432          return;                                  /* тихий выход */
433      }
```

`s3_quic_create_frame(NULL, f)` — measure-режим: контракт требует положительный размер для любого успешно декодированного кадра. Значение `<= 0` — уже нарушение контракта (ровно то, что харнесс обязан ловить через `s3_fuzz_trap()`), но здесь оно превращается в «пропустить проверку». Аналогично `len > S3_FUZZ_QUIC_ENC_MAX` (16384) — если декодер выдал кадр, чей re-encode больше 16k, это тоже аномалия (декодер ограничен размером входа), а не повод не проверять. Итог: самый интересный класс — кадр, который measure-режим не умеет посчитать, — выпадает из проверки.

### T-B6 · P2 · `tests/fuzz/fuzz_quic_state.c:584-593` — половина типов кадров уходит в `default` и не диспатчится, хотя обработчики в библиотеке есть

```c
584      default:
585          /* the frames handled statically by s3_quic.c ... */
590          break;
```

### T-B7 · P1 · `tests/fuzz/fuzz_ssh3_state.c:160-168` + отсутствие харнесса app-слоя — задокументированный P0 (rev-pump, ч.7) не достижим ни одним фаззером

```c
162      if (wire.max_packet_size > S3_SSH3_CHANNEL_MAX_PACKET_LIMIT) {   /* 16 MiB */
163          return;
164      }
166      if (wire.max_packet_size < S3_SSH3_CHANNEL_MIN_PACKET_SIZE) {
167          wire.max_packet_size = S3_SSH3_CHANNEL_MIN_PACKET_SIZE;
168      }
```


1. `fuzz_ssh3_state` — единственный stateful-харнесс ssh3-слоя — работает только с `s3_ssh3_conversation/channel/message/dgram`, то есть с объектами реестра. Ни один его op не перекачивает данные канала в приложение: нет шага «91 пришёл → приложение строит кадр для пира». Переполнение из ч.7 (`s3_cli_rev_pump`, `frame[33000]`, chunk из `maxPacketSize` пира, `to_chan` до 256 KiB) живёт **выше** этого уровня.
2. `app/ssh3_client.c` не входит в `s3core` (`CMakeLists.txt:335-395` — только `src/…`; `app/ssh3_client.c` компилируется исключительно в exe `ssh3`, строки 226 и 507), а все фаззеры линкуются с `s3core` (`CMakeLists.txt:517-543`). Значит приложение физически недостижимо для `LLVMFuzzerTestOneInput`.

Два независимых факта. 1) `fuzz_ssh3_state` работает только с объектами реестра (`conversation/channel/message/dgram`); ни один его op не перекачивает данные канала в приложение — нет шага «91 пришёл → приложение строит кадр для пира». Переполнение из ч.7 (`s3_cli_rev_pump`, `frame[33000]`, chunk из `maxPacketSize` пира, `to_chan` до 256 KiB) живёт выше этого уровня. 2) `app/ssh3_client.c` не входит в `s3core` (`CMakeLists.txt:335-395` — только `src/…`; в exe `ssh3` он компилируется строками 226 и 507), а все фаззеры линкуются с `s3core` (`CMakeLists.txt:517-543`), то есть приложение физически недостижимо для `LLVMFuzzerTestOneInput`. Следствие: 5.3K строк фаззинга не покрывают ни одного пути переполнения из ч.5/ч.7 — разрыв в матрице покрытия, который в отчётах о фаззинге выглядит как покрытие.

### T-B8 · P2 · `tests/fuzz/fuzz_forward_target.c:48-51` — round-trip пин не сравнивает сами байты адреса

```c
 48      if (rc != S3_OK || back.family != t->family || back.ip_len != t->ip_len ||
 49          back.port != t->port || (size_t)(pos - buf) != size) {
 50          s3_fuzz_trap();
 51      }
```

### T-B9 · P2 · `tests/fuzz/fuzz_sftp_frame.c:57-118` — харнесс разбирает тела NAME/SETSTAT/FSETSTAT/MKDIR/EXTENDED/STATUS сам, вместо прод-декодеров ⇒ баги этих декодеров фаззингом не видны

```c
 66      if (s3_ssh3_sftp_parse_string(&pos, end, &a) == S3_OK &&
 67          s3_ssh3_sftp_parse_attrs(&pos, end, &attrs) == S3_OK) {   /* SETSTAT/FSETSTAT/MKDIR */
...
 96      if (count > (uint32_t)(body->len / 12)) {
 97          return;                                                   /* NAME: hostile count отброшен */
```

В библиотеке есть готовый прод-декодер `s3_ssh3_sftp_parse_setstat_body()` (`src/ssh3/s3_ssh3_sftp_codec.h:81`) — харнесс его не вызывает, а вручную собирает «строку + attrs» (66-67). То же для NAME (87-116): цикл по `count` реализован в харнессе, и вдобавок `count > body->len/12` отсекается до цикла, так что вредоносный `count` не доходит даже до харнессового цикла. У типов с циклом по счётчику (NAME — классическое место переполнения в SFTP) фаззинг проверяет только примитивы `parse_string`/`parse_attrs`, а не прод-логику. Комментарий 91-94 («the parse below would refuse anyway») относится к харнессу, а не к серверу.

### T-B10 · P2 · `tests/fuzz/fuzz_message.c:415-433` — тип сообщения (91/92/94/95/98) в фаззер не попадает ⇒ диспетчер «тип → парсер» не покрыт

```c
427      s3_fuzz_walk_open_confirmation(pos, end);
428      s3_fuzz_walk_open_failure(pos, end);
...
432      s3_fuzz_walk_request_envelope(pos, end);
```

Комментарий 423-425 верен для тел сообщений, но означает, что выбор парсера по байту типа и путь «неизвестный тип» в фаззинге отсутствуют: каждый вход прогоняется через все шесть парсеров подряд независимо от типа. Дефект в диспетчере (не тот парсер на не тот тип, проглоченный неизвестный тип) не будет найден никогда — а именно диспетчер решает, что делать с pre-auth вводом.

### T-B11 · P2 · `tests/fuzz/repro/*.bin` — три из четырёх репродьюсеров по 8 байт и не могут достичь путей, названных в их именах; CI «replay» проходит, ничего не воспроизводя

```
tests/fuzz/repro/h3-parse-pool-overflow-2026-10-30.bin     8 байт:  0c 01 ff 00 2c 00 01 3b
tests/fuzz/repro/h3-state-roundtrip-pad-2026-11-03.bin     8 байт:  03 a9 00 01 2a ff ff 00
tests/fuzz/repro/ssh3-state-open-floor-2026-11-03.bin      8 байт:  00 58 02 00 02 00 00 00
tests/fuzz/repro/h3-state-dynref-ric-2026-11-03.bin      276 байт
```


* `h3-parse-*`: первый байт `0x0c & 3 = 0` → машина заголовков, дальше **7 байт** входа. Комментарий `fuzz_h3_parse.c:32-34` фиксирует предел поля в 8 KiB, а «pool overflow» в имени требует строки заголовка порядка килобайт; 7 байт не могут дойти до этого пути ни при каком состоянии сцены. Файл не является артефактом краша — это заглушка, названная по находке.
* `ssh3-state-*`: `op=0x00` (OPEN), `len=0x58` (88) при 6 оставшихся байтах → `len` урезается до 6 (стр. 846-848), слот 2, sel 0, три varint'а `00 00 00` → `max_packet_size = 0`, который харнесс сам поднимает до `MIN_PACKET_SIZE` (стр. 166-168). То есть «open-floor» воспроизводит **кламп в харнессе**, а не путь с полу приёма; до `parse_header`-отказа по потолку (стр. 162) он не доходит.

CI-шаг `Replay the reproducers` (`.github/workflows/fuzz.yml:66-86`) прогоняет эти файлы через `fuzz_h3_parse`/`fuzz_h3_state`/`fuzz_ssh3_state` и требует «clean». Пустой прогон «clean» и есть. Это регрессионный тест, который не может упасть: имена обещают четыре задокументированные находки, содержимое не воспроизводит ни одной.

### T-B12 · obs · `.github/workflows/fuzz.yml:61-64,88-100` — сид-корпус генерируется в подкаталоги, а харнессам передаётся корень; корпус пополняется в один общий каталог

```yaml
 64            build/linux-fuzz/tests/fuzz/s3_fuzz_gen_seeds corpus
...
 96            build/linux-fuzz/tests/fuzz/$H corpus \
```

`gen_seeds` пишет **в подкаталоги** (`gen_seeds.c:1470-1512`: `corpus/sftp`, `corpus/cm`, `corpus/forward`, `corpus/wire`, `corpus/message`, `corpus/quic_state`, `corpus/h3`, `corpus/ssh3`), а каждый из девяти харнессов получает один и тот же аргумент `corpus`. Загружает ли libFuzzer подкаталоги, зависит от версии LLVM (`ReadDirToVectorOfUnits` стал рекурсивным только с `ListFilesInDirRecursive`, LLVM ≥ 13); при плоском чтении **все девять харнессов стартуют с пустым корпусом** и 60 секунд тратят на его накопление с нуля, а не на мутации. В любом случае каждый харнесс получает чужие сиды (sftp-сиды в quic-харнессе и т.п.) — соответствие «сид ↔ харнесс», заложенное в `gen_seeds`, CI теряет. Проверить динамически в этой сессии нельзя: `clang`/libFuzzer в окружении нет (см. «Не проверено динамически»).

### T-B13 · obs · `tests/fuzz/gen_seeds.c:1521` (весь файл) — сиды покрывают «хорошие» формы, но ни одного сида для путей, где были находки

`gs_*` пишут: sftp — 21 корректный кадр + multi; cm — handshake/attach/exit_status/control_op; forward — v4/v6/v6_trunc; wire — 8 varint'ов + строки; message — по одному happy-кадру каждого типа; quic_state и h3/ssh3 — последовательности шагов. Ни один сид не задаёт: `maxPacketSize` у потолка 16 MiB, `maxPacketSize` = 0 в **open step без** харнесс-клампа, длину поля заголовка у 8 KiB, `count` в NAME у предела, 256-килобайтный `to_chan`. То есть стартовый корпус систематически смещён в сторону валидных форм — ровно противоположно тому, что нужно stateful-фаззеру для достижения границ, названных в отчётах ч.5/ч.7.

### T-B14 · P1 · `tests/valgrind/` — скриптов нет вообще: есть только файл подавлений, ни один прогон в репозитории и CI не вызывает valgrind ⇒ утечки не проверяются нигде

```
tests/valgrind/openssl.supp   16 строк, единственный файл в каталоге
```

`grep -rn valgrind` по дереву даёт только: комментарий в `interop/s3cm-e2e.sh:24` («the BUILD override rides the valgrind harness (the wrapper dir)») — сам harness/wrapper в репозитории отсутствует, — и упоминания в `docs/*` и двух тестах. В `.github/workflows/` valgrind не встречается ни разу (`build-release.yml` гоняет только `ctest --preset linux-release`, `fuzz.yml` — libFuzzer+ASan). Значит:

* `openssl.supp` не подключается ни одной командой — мёртвый файл; его собственный комментарий «usage: valgrind --suppressions=tests/valgrind/openssl.supp ...» описывает ручной запуск, которого в репозитории нет;
* нигде не заданы `--leak-check=full --errors-for-leak-kinds=definite --error-exitcode=1`, то есть даже ручной прогон без них завершается кодом 0 при утечках — «скрипт, который проходит с утечками» в предельном виде: скрипта нет, и проверки нет;
* единственное подавление — `Memcheck:Cond` в `ossl_gcm_stream_final`, узкое и с обоснованием (OpenSSL 3.5 VAES/ghash), претензий к нему нет; проблема в том, что оно не используется.


## Core-тесты (`test_buf`, `test_pool`, `test_queue`, `test_log`, `test_event`, `test_cmsg`, `test_os_win`)

### T-B15 · P1 · `tests/test_os_win.c` (весь файл, 123 строки) + `CMakeLists.txt:190-215` — весь WIN32-набор тестов не собирается ни в одном CI-прогоне

`test_os_win` входит только в `S3_WIN_TESTS` (`CMakeLists.txt:190-210`, ветка `if(WIN32)`); в unix-список `S3_TESTS` (`CMakeLists.txt:559-615`) его нет. В `.github/workflows/` нет ни одного windows-джоба: `build-release.yml` — `ubuntu-24.04` и `ubuntu-24.04-arm` (строки 28-29, 89-90), `fuzz.yml` — `ubuntu-24.04`. То есть файл, который проверяет карту errno (`S3_EAGAIN == WSAEWOULDBLOCK`, `S3_ENOENT == ERROR_FILE_NOT_FOUND`), `s3_os_init()`, `s3_nonblocking()`, `s3_sock_ntop()` и `s3_strerror()` под MSVC, **никогда не компилировался** ни в одном автоматическом прогоне. Любая рассинхронизация win32-маппингов (а это весь `src/os/win32`-слой) выясняется только руками. Заодно: сами assert'ы `test_os_win.c:20-25` — сравнения констант на этапе компиляции, они не могут упасть в рантайме (если макрос не скомпилируется — падает сборка, а не тест).

### T-B16 · P2 · `tests/test_event.c:52-59` + `:209,225,233` — «ограничитель итераций» не ограничивает ничего: `s3_process_events_and_timers()` блокирует epoll_wait на `find_timer()`, поэтому потерянный таймер вешает тест вместо падения

```c
 56      for (n = 0; n < 1000 && !*flag; n++) {
 57          s3_process_events_and_timers(ctx);
 58      }
```

`s3_process_events_and_timers()` (`src/event/s3_event.c:77-90`) берёт `timer = s3_event_find_timer(ctx)` и передаёт его в `process_events(ctx, timer, ...)`, то есть в `epoll_wait` с этим таймаутом. Когда таймеров нет, `find_timer()` возвращает `S3_TIMER_INFINITE` ⇒ `epoll_wait(-1)` — вечное ожидание. Комментарий «a terminator bounds the loop if a timer is lost» (стр. 117) обещает невозможное: если таймер потерян именно так, как тест должен поймать, цикл не сделает вторую итерацию — он встанет на первой. `test_quic_idle.c:43-50` — тот же хелпер с тем же дефектом; в `test_h3_uni.c:293-305` автор это уже знает и передаёт жёсткий таймаут 1 мс с прямым комментарием про «the 2026-10-16 hang», но в `test_event`/`test_quic_idle` фикс не перенесён.

### T-B17 · P2 · `tests/test_queue.c:75-89` — «stable merge sort» проверяется на заведомо различных ключах: устойчивость не проверяется вовсе

```c
 41          int order[10] = {5, 3, 9, 1, 7, 2, 8, 6, 4, 0};
...
 77          s3_queue_sort(&q, s3_test_queue_cmp);
 84              S3_ASSERT(prev_val <= item->val);
```

### T-B18 · P2 · `tests/test_log.c:104` — тест сравнивает точный английский текст `strerror`, поэтому краснеет при любой не-C локали

```c
104      S3_ASSERT(strstr(rbuf, " (13: Permission denied)") != NULL);
```

`strerror(EACCES)` локализуется (`setlocale`/`LC_MESSAGES`); под `LANG=de_DE.UTF-8` текст будет «Keine Berechtigung», и тест упадёт, хотя библиотека работает верно. Для win32-ветки автор это понимает (комментарий 100-101: «comes back localized from FormatMessage») и проверяет только код, а для POSIX — хардкодит английскую строку. CI на ubuntu с C-локалью зелёный; разработчик с локализованной локалью получает ложное красное.

### T-B19 · P2 · `tests/test_cmsg.c:196-214` — тест «сокет на конкретном адресе не нуждается в опции» не вызывает `bind()` и не проверяет то, что заявлено

```c
201      fd = socket(AF_INET, SOCK_DGRAM, 0);
...
206      sin.sin_addr.s_addr = htonl(0x7f000001);
209      S3_ASSERT(s3_enable_pktinfo(fd, (struct sockaddr *)&sin) == S3_OK);
211      (void)close(fd);
```

### T-B20 · P2 · `tests/test_cmsg.c:137-173` — блокирующий `recvmsg` без таймаута: потерянная датаграмма вешает прогон, а не проваливает его

```c
173      n = recvmsg(fd, &msg, 0);
174      S3_ASSERT(n == 1);
```

`fd` создан без `S3_NONBLOCK`/`SO_RCVTIMEO`, а `sendto` перед ним не проверяет, что приёмник готов. На loopback потеря маловероятна, но при переполнении очереди (параллельные прогоны, малый `rmem`) `recvmsg` блокируется навсегда: ctest-таймаут вместо внятного FAIL. Тот же паттерн в `test_cmsg_send()` (стр. 291).

### T-B21 · P2 · `tests/test_buf.c:132-133` — `S3_ASSERT` не прерывает тест, поэтому разыменование без проверки на NULL превращает провал в SIGSEGV

```c
132      b2 = s3_calloc_buf(pool);
133      b2->sync = 1;
```

`b2` не проверяется вовсе; при исчерпании пула (или после `s3_destroy_pool` по ошибке) тест падает сигналом, без указания строки и без счётчика `s3_test_failures`. То же в `test_cmsg.c:137-145` (`fd = socket(...)`, `S3_ASSERT(fd != -1)` — и сразу `bind(fd, ...)`) и в `test_quic_frames.c:426-431` (`S3_ASSERT(s3_test_pool != NULL)` → `setup()` → `input_chain()` на NULL-пуле). Класс тот же, что T-A1 (группа A), здесь — конкретные экземпляры группы B.

---

## H3-тесты (`test_h3_parse`, `test_h3_qpack`, `test_h3_uni`, `test_h3_literal_restart`, `test_h3_huffman_restart`, `s3_quic_tls_helper.h`)

### T-B22 · P1 · `tests/test_h3_parse.c:6-11` — тест объявлен как «wave-1 против заглушки динамической таблицы», а таблица давно настоящая; часть ожиданий закрепляет поведение заглушки

```c
  6  * HTTP/3 parser state machine tests, P3 wave 1: the dynamic table
  7  * (s3_h3_table.c) is a stub returning S3_ERROR, so table-dependent
  8  * branches are exercised only up to the stub call; the mapped error
  9  * codes and the parser state left behind are asserted as documented
 10  * stub behavior. Full glue is on wave 2.
...
287      S3_ASSERT(rc == S3_ERROR); /* the insert buffer stub is NULL */
288      S3_ASSERT(st.u.encoder.field.name.len == 0);
```

`s3_h3_table.c` реализован (`s3_h3_get_insert_buffer()` возвращает реальный буфер — это проверяет `test_h3_qpack.c:619-627`, где `ib != NULL` и размер равен `S3_H3_MAX_TABLE_CAPACITY`), а `test_h3_parse.c:287` продолжает утверждать, что буфер — NULL, и закрепляет `S3_ERROR` на пути ILN. Два теста в одном дереве утверждают противоположное о одной и той же функции; как минимум один из них описывает не то, что происходит (в лучшем случае «S3_ERROR» приходит из другой ветки — пустой таблицы — и тогда комментарий врёт о причине). Это худший вид «зелёного» теста: он защищает мёртвое поведение и будет сопротивляться правильному фиксу.

### T-B23 · P2 · `tests/test_h3_parse.c:794` — длина кадра в фикстуре не совпадает с содержимым (14 против 13 байт)

```c
793      *p++ = 0x01; /* the HEADERS frame type */
794      *p++ = 0x0e; /* the frame length: the 14-byte section */
795      *p++ = 0x00; /* the section prefix: insert count 0 */
796      *p++ = 0x00; /* sign 0, delta base 0 */
798      *p++ = 0x23; ... 'a','b','c', 0x00          /* 5 */
809      *p++ = 0x21; 'x'; 0x03; 'y','z','w'          /* 6 */
```

### T-B24 · P2 · `tests/test_h3_parse.c:709,823,830,772` — дизъюнктивные assert'ы (`rc == S3_DONE || rc == S3_OK`) не проверяют переход состояния, который заявлен в комментарии

```c
706      /* the last field line of a section lands together with the section
707       * end (the DONE), the earlier ones answer S3_OK */
709      S3_ASSERT(rc == S3_DONE || rc == S3_OK);
```

Комментарий утверждает конкретный контракт (последняя строка секции → `S3_DONE`), а проверка принимает оба кода. Регрессия, при которой `DONE` превращается в `OK` (секция «не заканчивается», вызывающий ждёт ещё данных — реальный сценарий зависания запроса), пройдёт. Аналогично 823/830 (`zero_literal`) и 772 (`huff_empty`, где `rc != S3_DONE && rc != S3_OK` принимает любую ошибку, включая не связанную с отказом).

### T-B25 · P2 · `tests/test_h3_parse.c:23-24` — ручное объявление внутренней функции вместо заголовка: несовпадение прототипа не будет замечено ни компилятором, ни тестом

```c
 23  s3_int_t s3_h3_huff_decode(u_char *state, u_char *src, size_t len, u_char **dst, s3_uint_t last,
 24                             s3_log_t *log);
```

Прототип скопирован в тест, потому что функция «not promoted to the frozen s3_h3_parse.h yet». В C прототип в другой единице трансляции не сверяется с определением: если в `s3_h3_parse.c` поменять порядок или типы параметров, тест скомпилируется и будет вызывать функцию с неверным ABI — на x86-64 это чаще всего «работает» и тихо портит `dst`/`last`. Тест, который должен ловить регрессии декодера, сам становится источником неопределённого поведения.

### T-B26 · P1 · `tests/test_h3_qpack.c:86-90` — фейковый sink без контроля ёмкости: 64-байтный статический буфер, в который копируется произвольный вывод энкодера

```c
 85      for (cl = in; cl != NULL; cl = cl->next) {
 86          s3_memcpy(s3_test_dec_sink + s3_test_dec_sink_len, cl->buf->pos,
 87                    (size_t)(cl->buf->last - cl->buf->pos));
 88          s3_test_dec_sink_len += cl->buf->last - cl->buf->pos;
```

`s3_test_dec_sink[64]` (стр. 60) и `s3_test_dec_sink_len` — соседние статические объекты; никакой проверки `s3_test_dec_sink_len + len <= sizeof(s3_test_dec_sink)` нет. В `s3_test_enc_roundtrip()` sink наполняется энкодером (`s3_h3_enc_field`, capacity-инструкция + литерал) и затем копируется ещё раз без границы в `uni[512]` (стр. 830: `s3_memcpy(uni + 1, s3_test_dec_sink, s3_test_dec_sink_len)`). Любой рост энкодера (новая инструкция, более длинное значение, дубликат-вставка) даёт порчу памяти **в тесте**: ASan покажет стек харнесса, а не библиотеки, и находка будет выглядеть как дефект продукта — либо, без ASan, тихо испортит соседние статические переменные и «пройдёт».

### T-B27 · P2 · `tests/test_h3_qpack.c:923,946,954` — один и тот же `e.fd` закрывается трижды

```c
923      s3_test_close(e.fd);              /* конец s3_test_enc_roundtrip() */
...
946      s3_test_close(e.fd);              /* конец s3_test_h3_qpack(), тот же fd */
...
954      s3_test_close(e.fd);              /* снова */
```

### T-B28 · P2 · `tests/test_h3_qpack.c:836-845` — цикл без выхода по отсутствию прогресса: `S3_ASSERT` внутри не прерывает цикл

```c
836      while (b.pos < b.last) {
842          rc = s3_h3_parse_uni(e.c, &ust, &b);
843          S3_ASSERT(rc == S3_OK || rc == S3_AGAIN);
844          S3_ASSERT((size_t)(b.pos - uni) > prev);
845      }
```

Если `s3_h3_parse_uni()` вернёт `S3_OK`, не сдвинув `b.pos`, assert на 844 инкрементирует счётчик и цикл продолжится — вечно (`b.pos < b.last` остаётся истинным). Нужен `break` при отсутствии прогресса; сейчас зависание вместо FAIL.

### T-B29 · obs · `tests/test_h3_qpack.c:14-24`, `tests/test_quic_core.c:5-15` — дублированная вложенная `#if (S3_WIN32)`

```c
 14  #if (S3_WIN32)
 15  #include <winsock2.h>
 ...
 18  #if (S3_WIN32)
 19  #include <winsock2.h>
 ...
 21  #else
 22  #include <netinet/in.h>
 23  #endif
 24  #endif
```

Копипаст-артефакт: внешняя и внутренняя ветки проверяют одно и то же. Компилируется, но мёртвый код в шапке двух файлов — признак того, что шапки правились копированием, а не выверялись.

### T-B30 · obs · `tests/test_h3_qpack.c:649-654` — счётчик вставок гоняется через `uintptr_t`/указатель

```c
649      base = (u_char *)(uintptr_t)e->h3c->table.insert_count;
652      S3_ASSERT(e->h3c->table.insert_count == (uint64_t)(uintptr_t)base + 1);
654      S3_ASSERT(s3_h3_lookup(e->c, (uint64_t)(uintptr_t)base, &name, &value) == S3_OK);
```

Целое превращается в указатель и обратно только чтобы «сохранить» значение: это implementation-defined, а при `insert_count == 0` даёт NULL-указатель, который затем арифметикой возвращается в 0. Смысл — снимок счётчика перед вставкой; обычная переменная `uint64_t` делает то же без UB-подобной конструкции.

### T-B31 · obs · `tests/test_h3_qpack.c:901` — отладочный `fprintf(stderr, "DBG ...")` остался в тесте

```c
901      fprintf(stderr, "DBG hdr rc=%d consumed=%zu of %zu\n", ...);
```

Строка печатается на любом не-OK/не-DONE коде и попадает в вывод ctest; в остальном дереве отладочных «DBG» нет. Либо забытый отладчик, либо единственный канал диагностики вместо внятного assert'а с сообщением.

### T-B32 · P2 · `tests/test_h3_literal_restart.c:172`, `tests/test_h3_huffman_restart.c:197` — «проверка переполнения» тавтологична: курсор пула не может уехать за `d.end`

```c
172      S3_ASSERT(pool->d.last <= pool->d.end);
...
197      S3_ASSERT(pool->d.last <= pool->d.end);
```

`d.last` двигает только `s3_pnalloc()` (и `reset`), и он не выдаёт блок за пределы `d.end`; переполнение в этих пинах — это **запись мимо выданного блока** (`memcpy`/хаффман-декодер пишут по `pos`, а не двигают `d.last`). Поэтому строка 172/197 не может упасть ни при наличии дефекта, ни без него. Реально пины ловят регрессию только через ASan (`heap-buffer-overflow`) и через `rc`/`spent`; в release-сборке (без ASan) остаётся один `rc`-assert, а «страховочная» проверка курсора создаёт ложное впечатление покрытия.

### T-B33 · P2 · `tests/test_h3_literal_restart.c:147-148`, `tests/test_h3_huffman_restart.c:166-167` — предусловие «курсор припаркован ровно на N байт» проверяется через `S3_ASSERT`, то есть необязательно

```c
147      s3_test_park(pool);
148      S3_ASSERT((size_t)(pool->d.end - pool->d.last) == 1);
```

### T-B34 · P2 · `tests/test_h3_uni.c:435-446,451-462` — «GOAWAY dance» проверяется только по счётчику принятых байт: кадр GOAWAY мог быть проигнорирован, тест этого не заметит

```c
438      for (i = 0; i < S3_TEST_PUMP_LIMIT; i++) {
439          s3_test_pump(env);
441          if (h3c_srv->total_bytes > srv_total) { break; }
442      }
446      S3_ASSERT(i < S3_TEST_PUMP_LIMIT);
```

Условие выхода — «у сервера вырос `total_bytes`», то есть пришёл любой байт (SETTINGS, повтор, ack-трафик). Приём GOAWAY нигде не проверяется: `h3c_cli->goaway == 1` (436) выставлен локальным `send_goaway`, а поле на принимающей стороне не читается. Если `s3_h3_parse_uni` начнёт молча проглатывать GOAWAY, тест останется зелёным; то же для ответного GOAWAY (451-462). Содержимое SETTINGS не сверяется ни разу — проверяется только «все шесть `known_streams` непусты» (413-416), то есть существование стримов, а не их содержимое.

### T-B35 · obs · `tests/test_h3_uni.c:36` + `:293-305` — правильный жёсткий таймаут в `s3_test_pump` (1 мс) не перенесён в `test_event`/`test_quic_idle` (см. T-B16)

```c
305      (void)s3_event_actions.process_events(&env->ctx, 1, S3_UPDATE_TIME);
```


---

## QUIC-тесты (`test_quic_*`, `s3_quic_tls_helper.h`)

Комментарий 296-302 прямо описывает дефект `s3_process_events_and_timers()` («with no timer armed that is an unbounded wait … the test would park there»), и здесь он обойдён жёстким таймаутом 1 мс. Это лучший из трёх вариантов в дереве — и единственный, где проблему назвали; в `test_event`/`test_quic_idle` он не применён (см. T-B16).

### T-B36 · P1 · `tests/test_quic_output.c:391-393` — тест `test_gso_segments` на хосте без `UDP_SEGMENT` проверяет обычный путь и при этом зелёный

```c
391  #if (S3_HAVE_UDP_SEGMENT)
392      env.qc->conf->gso_enabled = 1;
393  #endif
```

### T-B37 · P2 · `tests/test_quic_output.c:411-419` — `S3_ASSERT(f != NULL)` внутри цикла на 3000 итераций, затем безусловное разыменование

```c
411      for (i = 0; i < 3000; i++) {
412          s3_quic_frame_t *f = s3_quic_alloc_frame(env.conn);
413          S3_ASSERT(f != NULL);
415          f->level = S3_QUIC_ENCRYPTION_APPLICATION;
```

Бюджет кадров (`qc->max_frames`) — ровно та защита от флуда, которую этот тест обходит; при исчерпании `alloc_frame()` вернёт NULL, assert инкрементирует счётчик, и следующая строка разыменует NULL. Тест, проверяющий flood-защиту, падает SIGSEGV'ом вместо внятного FAIL.

### T-B38 · P2 · `tests/test_quic_output.c:442` — точное равенство «байты на сокете == прирост `in_flight`» как условие успеха

```c
442      S3_ASSERT(total == (ssize_t)(env.qc->congestion.in_flight - in_flight));
```

Проверка связывает три независимых учёта (sendto-байты, `in_flight`, размеры кадров) в одно равенство. Любое законное изменение — паддинг датаграммы, коалесинг двух пакетов в один `sendmsg`, GSO-сегментация (см. T-B36, где `gso_enabled` включается) — ломает равенство, и тест краснеет на корректной реализации; диагностика при этом будет «total != in_flight» без указания, что именно из трёх сломалось.

### T-B39 · P2 · `tests/test_quic_protection.c:322-350` — негативные проверки `s3_quic_decrypt()` стартуют с другого курсора, чем позитивная, поэтому `S3_DECLINED` может приходить не от испорченного тега

```c
322      /* decrypt as the client; raw->pos points at the packet number */
327      rx.raw = &(s3_buf_t){.pos = resbuf + 22, .last = resbuf + res.len};   /* успех */
...
347      rx.raw->pos = resbuf + 1;                                            /* порча тега */
350      S3_ASSERT(s3_quic_decrypt(&rx, &largest) == S3_DECLINED);
...
359      rx.raw->pos = resbuf + 1;                                            /* порча заголовка */
362      S3_ASSERT(s3_quic_decrypt(&rx, &largest) == S3_DECLINED);
```

Успешный разбор идёт от `resbuf + 22` (за длинным заголовком), а оба негативных кейса — от `resbuf + 1` (сразу за байтом флагов). Разница нигде не объяснена. Если `s3_quic_decrypt()` на `pos = resbuf + 1` отвергает пакет из-за невозможности разобрать заголовок, оба «DECLINED» приходят до проверки AEAD/HP, и тест перестаёт проверять то, что заявлено в комментариях («tampered ciphertext is declared», «tampered header is declined»). Пин на целостность нужно ставить с тем же курсором, что и успешный кейс.

### T-B40 · P2 · `tests/test_quic_transport.c:48,63-69` — вектор с заведомо неверной ожидаемой кодировкой оставлен в таблице и исключён из проверки магическим условием

```c
 48          {15293627, 4, {0x00}},
...
 63          if (!vectors[i].enc[0] && vectors[i].value != 0) {
 64              /* roundtrip-only vector */
 65          } else {
 66              for (j = 0; j < vectors[i].len; j++) {
 67                  S3_ASSERT(buf[j] == vectors[i].enc[j]);
```

Ожидаемая кодировка `15293627` — не `{0x00}`, а `{0x80, …}`; вместо исправления вектора введена ветка, отключающая побайтовую сверку для «векторов, у которых `enc[0] == 0` и значение не 0». То есть в таблице RFC-векторов один элемент проверяется только round-trip'ом, а условие исключения подобрано под конкретную опечатку — любой другой вектор с ведущим нулём тоже молча перестанет проверяться.

### T-B41 · P2 · `tests/test_quic_transport.c:769-773` — индексация по `ssize_t` без проверки на ошибку: при отказе `create_transport_params()` читается `buf[-4]`

```c
769      len = s3_quic_create_transport_params(buf, buf + sizeof(buf), &tp, NULL);
771      S3_ASSERT(buf[len - 3] == S3_QUIC_TP_ACK_DELAY_EXPONENT);
772      S3_ASSERT(buf[len - 2] == 1);
773      S3_ASSERT(buf[len - 1] == S3_QUIC_DEFAULT_ACK_DELAY_EXPONENT);
```

`len` — `ssize_t`; ошибка кодируется отрицательным значением (`S3_ERROR`), и тогда `buf[len-3]` читает память перед массивом. Проверки `len > 0` нет (в отличие от строки 710, где она есть). Тест на «последний параметр — ack_delay_exponent» в случае регрессии энкодера уйдёт в чтение до буфера (ASan — «stack-buffer-underflow» в тесте).

`len` — `ssize_t`, ошибка кодируется отрицательным значением (`S3_ERROR`), и тогда `buf[len - 3]` читает память перед массивом. Проверки `len > 0` нет (в отличие от строки 710, где она есть). В случае регрессии энкодера тест уйдёт в чтение до буфера — ASan покажет «stack-buffer-underflow» в тесте, а не отказ кодировщика.

### T-B42 · obs · `tests/test_quic_core.c:30` — комментарий «16 bytes, no NUL» неверен: 16-й байт и есть NUL

```c
 30  static const u_char s3_test_dcid[16] = "s3-dcid-1234567"; /* 16 bytes, no NUL */
```

### T-B43 · P2 · `tests/test_quic_core.c:56-60` — обработчик датаграмм копирует цепочку в 64-байтный статический буфер без границы

```c
 56      for (cl = data; cl != NULL; cl = cl->next) {
 57          s3_memcpy(s3_test_dg_data + len, cl->buf->pos, s3_buf_size(cl->buf));
 58          len += s3_buf_size(cl->buf);
```

`s3_test_dg_data[64]` (стр. 34). Сейчас в тесте датаграмма 4 байта, но обработчик общий: любая будущая датаграмма > 64 байт — порча статики в тесте (`s3_test_dg_len`, `s3_test_dg_ptr` рядом), которую ASan припишет библиотеке.

### T-B44 · P2 · `tests/test_quic_e2e.c:954-963` (+ `:1154,1233,1352,1388`) — разыменование `env->cli->ssl` после цикла, который допускает `ssl == NULL`; сценарий из комментария («сервер отверг Initial») даёт SIGSEGV вместо FAIL

```c
 954      for (i = 0; i < 500; i++) {
 955          s3_event_process_posted(&env->ctx, &env->ctx.posted_events);
 956          s3_process_events_and_timers(&env->ctx);
 958          if (env->cli->ssl != NULL && env->cli->ssl->handshaked) { break; }
 959      }
 963      S3_ASSERT(env->cli->ssl->handshaked);
```

Цикл явно допускает `env->cli->ssl == NULL` (проверка на NULL в условии), а строка 963 разыменовывает его безусловно. Комментарий выше (940-943) описывает именно этот отказ — «the server rejects the Initial, the client times out»: в таком прогоне тест упадёт сигналом, без номера строки и без счётчика, ровно там, где должен был внятно сообщить о регрессе. Показательно, что в том же файле две проверки написаны правильно — `:1058` и `:1077`: `S3_ASSERT(env->cli->ssl != NULL && env->cli->ssl->handshaked)`, — а `:963`, `:1154`, `:1233`, `:1352`, `:1388` — без guard'а; то есть правильная форма появилась как локальный фикс, а не как правило. Плюс весь сценарий завязан на реальное время: `handshake_timeout = 2000`, `idle_timeout = 300` (945-948), до 500 + 300 итераций с блокирующим `epoll_wait` — на загруженном раннере «compressed timeouts» превращаются в гонку.

### T-B45 · obs · `tests/test_quic_e2e.c:1046,1069` + `test_quic_ack.c:401,411` — «детерминированные» сценарии потерь и таймеров строятся на реальных часах

```c
401              qf->send_time -= 60000;
411      env.qc->first_rtt = s3_current_msec - 1000;
```

`test_quic_ack.c` сдвигает `send_time` на минуту назад и берёт `first_rtt` от `s3_current_msec`, `test_quic_e2e.c` крутит до 5000 итераций с блокирующим ожиданием. Ни один из этих тестов не фиксирует виртуальное время (в `test_event.c:209` это делают вручную), поэтому поведение loss detection/PTO зависит от планировщика. Само по себе не дефект (так делают часто), но вместе с T-B16/T-B44 это три разных места, где «медленная машина» выглядит как «сломанный QUIC».

### T-B46 · obs · `tests/s3_quic_tls_helper.h:336-372` — `s3_test_drain_crypto()` копирует CRYPTO-данные в `dst->in[lvl]` без проверки ёмкости

```c
360                  s3_memcpy(dst->in[lvl] + dst->in_len[lvl], cl->buf->pos,
361                            (size_t)s3_buf_size(cl->buf));
362                  dst->in_len[lvl] += (size_t)s3_buf_size(cl->buf);
```

### T-B47 · P2 · `tests/test_quic_ssl.c:944-1000` — `fopen`/`fwrite`/`fread` под не-прерывающим `S3_ASSERT`: отказ файла даёт разыменование NULL

```c
 979      f = fopen(path, "wb");
 980      S3_ASSERT(f != NULL);
 981      fwrite("short", 1, 5, f);
```

Форма повторена в файле четыре раза (`fopen("rb")` → `fread`, `fopen("wb")` → `fwrite`). При отказе `fopen` (нет места, `/tmp` смонтирован ro, политика CI-контейнера) assert инкрементирует счётчик, и следующая строка передаёт NULL в `fwrite`/`fread` — падение сигналом вместо FAIL. Плюс `mkstemp` (стр. 943) проверяется тем же не-прерывающим assert'ом: если он не сработал, `path` остаётся литералом `/tmp/s3tkeyXXXXXX`, и следующий `s3_ssl_ticket_key_file(ssl, path)` создаёт файл с фиксированным именем — гонка между параллельными прогонами ctest.

### T-B48 · obs · `tests/test_quic_ssl.c:253-254` — длины сертификата/ключа объявлены неинициализированными, в остальных тестах — нулями

```c
253      u_char    cert[4096], key[4096];
254      size_t    cert_len, key_len;
```


---

## Уточнения к одиннадцати находкам (текст пояснений, потерянный при записи файла)

Заголовки, severity и выдержки по T-B1, T-B6, T-B8, T-B17, T-B19, T-B23, T-B27, T-B33, T-B36, T-B42, T-B46 в файле есть; ниже — их пояснения и импакт.

* **T-B1** (`fuzz_h3_parse.c:83`). Флаг `ready` — единственная защита от повторной инициализации, и он поднят **до** `ctx_init`/`socket`/`bind`/`s3_get_connection`. Любой отказ оставляет `ready = 1` и `conn == NULL`, после чего каждый вход выходит на 157, `LLVMFuzzerTestOneInput` возвращает 0, libFuzzer считает вход чистым, а CI-шаг печатает успех за 60 секунд, не прогнав ни одного мутированного байта. Достижимо в контейнере без сети, при `EMFILE`/`ENOMEM` или под `-rss_limit`. Лечение: поднимать флаг в конце `s3_fuzz_h3_scene()`, а на отказе — `s3_fuzz_trap()`.
* **T-B6** (`fuzz_quic_state.c:584`). Комментарий 15-20 перечисляет «not covered», но список неточен: NEW_CONNECTION_ID, RETIRE_CONNECTION_ID, PATH_CHALLENGE/RESPONSE, CRYPTO, HANDSHAKE_DONE меняют состояние `qc` (connid-пул, path validation, ключи), то есть это не «static handlers без состояния». Харнесс их не вызывает, поэтому stateful-фаззинг не покрывает ни connid-миграцию, ни path validation — а именно там ч.3 (QUIC) нашла дефекты.
* **T-B8** (`fuzz_forward_target.c:48`). Сравниваются `family`, `ip_len`, `port` и длина, но **не `back.ip[0..ip_len-1]`**. `build_target`/`parse_target` (`src/ssh3/s3_ssh3_forward.c:38-82`) — пара «сборка/разбор» ровно адреса цели; порча адреса (перепутанный порядок байт, запись не в тот offset, обрезка IPv6 до 4 байт при сохранении `ip_len = 16`) пройдёт мимо пина. Единственная защита — ASan, если порча выйдет за объект.
* **T-B17** (`test_queue.c:75`). Все `items[i].val = i` уникальны, а единственная проверка после `s3_queue_sort()` — `prev_val <= item->val`, то есть монотонность. Неустойчивая сортировка, переставляющая равные элементы, проходит тест целиком, хотя комментарий называет проверяемым свойством «stable merge sort». Нужны дубликаты ключей и проверка порядка внутри группы равных.
* **T-B19** (`test_cmsg.c:196`). Комментарий обещает «a socket bound to a specific address needs no option», но `bind()` не вызывается вообще — `sin` только заполняется; проверяется единственное: `s3_enable_pktinfo() == S3_OK`. Если функция начнёт возвращать `S3_OK` всегда (или `S3_DECLINED` для конкретного адреса — настоящее поведение «опция не нужна»), тест не заметит.
* **T-B23** (`test_h3_parse.c:794`). Секция после двухбайтового заголовка кадра — 2 + 5 + 6 = 13 байт, а поле длины говорит 14. Проходит только потому, что `b.last` обрезает окно раньше объявленной длины; как только парсер начнёт сверять объявленную длину с доступными байтами (обязанность по RFC 9114), фикстура станет битой и тест покраснеет на ровном месте.
* **T-B27** (`test_h3_qpack.c:923,946,954`). После первого `close()` `e.fd` не сбрасывается в `-1`; второй/третий `close()` дают `EBADF` (безвредно), **но** если между ними процесс открыл другой дескриптор с тем же номером (эполл-контекст, сокет), тест закроет чужой живой дескриптор — и следующий тест получит `EBADF` в случайном месте. Это класс «флаки, которые не воспроизводятся».
* **T-B33** (`test_h3_literal_restart.c:147-148`, `test_h3_huffman_restart.c:166-167`). Если `s3_test_park()` не добился нужного остатка, assert инкрементирует счётчик и тест продолжается: запись мимо резерва попадает в slack блока, ASan молчит, пин безопасности становится пустым. Предусловие регрессионного пина должно быть жёстким (`return fail`), иначе он деградирует в no-op на другом размере пула.
* **T-B36** (`test_quic_output.c:391-393`). Имя функции обещает покрытие GSO-батчинга, но вся GSO-специфика — под `#if (S3_HAVE_UDP_SEGMENT)`, который CMake выставляет через `check_c_source_compiles` (`CMakeLists.txt:249-257`). На хосте без этой проверки (или с устаревшим кэшем — CMakeLists:261-268 предупреждает, что результат кэшируется навсегда) тест проходит как обычный «output с 3000 PING» и никак не сообщает, что GSO не проверялся: ни `SKIP`, ни печати, ни ctest-property.
* **T-B42** (`test_quic_core.c:30`). Строковый литерал — 15 символов + NUL = ровно 16 байт, то есть NUL входит в `dcid` и уезжает в HKDF как часть connection id. Для теста безвредно, но комментарий «16 bytes, no NUL» утверждает обратное, и при копировании этого dcid в «реальный» сценарий NUL станет частью CID.
* **T-B46** (`s3_quic_tls_helper.h:336-372`). Хелпер общий для `test_quic_core`/`test_quic_ssl`/`test_quic_e2e`/`test_h3_uni`; ёмкость `dst->in[lvl]` (размер `S3_TEST_TLS_BUF`) нигде не сверяется. Рост сертификата/цепочки (или смена TLS-библиотеки) даёт переполнение статического буфера в тестовом хелпере — «находка» будет в тесте, а не в продукте. Строки 379-410 (`s3_test_feed_crypto`) корректны: буфер собирается через `s3_buf_t` с явными `pos/last`.

---

## Сводка

### По severity

| severity | кол-во | находки |
|---|---|---|
| P1 | 6 | T-B1 (фаззер замолкает при сбое сцены), T-B7 (P0 rev-pump вне досягаемости фаззинга), T-B14 (valgrind отсутствует как проверка), T-B15 (WIN32-тесты не в CI), T-B22 (тест закрепляет поведение несуществующей заглушки), T-B26 (sink фаззера/теста без ёмкости — порча памяти в тесте) |
| P2 | 32 | T-B2, T-B3, T-B4, T-B5, T-B6, T-B8, T-B9, T-B10, T-B11, T-B16, T-B17, T-B18, T-B19, T-B20, T-B21, T-B23, T-B24, T-B25, T-B27, T-B28, T-B32, T-B33, T-B34, T-B36, T-B37, T-B38, T-B39, T-B40, T-B41, T-B43, T-B44, T-B47 |
| obs | 10 | T-B12, T-B13, T-B29, T-B30, T-B31, T-B35, T-B42, T-B45, T-B46, T-B48 |
| **всего** | **48** | |

### По подсистеме

| подсистема | находки | вывод |
|---|---|---|
| `tests/fuzz/` (харнессы) | T-B1…T-B10, T-B12, T-B13 | харнессы в целом крепкие (trap-контракты, round-trip пины), но: сцена может молча не построиться (T-B1), app-слой недостижим (T-B7), половина типов кадров не диспатчится (T-B6), а часть тел SFTP/сообщений разбирается самим харнессом (T-B9, T-B10) |
| `tests/fuzz/repro/` | T-B11 | 3 из 4 репродьюсеров по 8 байт; имена обещают находки, содержимое их не воспроизводит, CI-шаг «replay» зелёный всегда |
| `tests/valgrind/` | T-B14 | скриптов нет; файл подавлений не подключён ни одной командой, valgrind нет ни в одном workflow |
| `tests/test_h3_*` | T-B22…T-B28, T-B34, T-B35 | пины FZ1/FZ2 сделаны добротно, но их «страховочные» проверки тавтологичны (T-B32/T-B33), а `test_h3_parse` закрепляет поведение удалённой заглушки (T-B22); `test_h3_uni` проверяет существование стримов, а не протокол (T-B34) |
| `tests/test_quic_*` | T-B36…T-B45, T-B46 | основная проблема — не логика проверок (они точные, с RFC-векторами), а «условное покрытие» (T-B36), разыменования после не-прерывающих assert'ов (T-B37, T-B44), тавтологичные/подогнанные проверки (T-B38, T-B40) и завязка на реальные часы (T-B45) |
| core (`buf/pool/queue/log/event/cmsg/os_win`) | T-B15…T-B21 | `test_pool`/`test_buf`/`test_queue` — плотные и полезные; дефекты: висящий epoll_wait (T-B16), непроверенная устойчивость сортировки (T-B17), локале-зависимый assert (T-B18), тест, который не делает то, что заявляет (T-B19), блокирующий recv без таймаута (T-B20) |

### Что проверено положительно (не находки, для полноты картины)

* `tests/s3_quic_tls_helper.h` в остальном корректен: сертификат генерируется EC P-256, `s3_test_feed_crypto()` собирает буфер через `s3_buf_t` с явными `pos/last`, `s3_test_tls_yield_secret()`/`got_tp` фиксируют уровень и длину TP без утечек. Единственная претензия — T-B46.
* `tests/test_h3_literal_restart.c` / `test_h3_huffman_restart.c` — редкий пример пина, который действительно падает на непропатченном дереве (через `rc`/`spent`, а не только через ASan); замечания T-B32/T-B33 касаются лишь их «страховочных» строк.
* `tests/test_quic_protection.c` и `tests/test_quic_transport.c` используют реальные RFC 9000/9001/9204 векторы (Initial secrets A.1, varint A.1/A.2, QPACK static table), а не самосогласованные значения.
* `test_quic_core.c:604-607` и `test_quic_e2e.c` действительно прогоняют `s3_quic_run()` на настоящем ClientHello от OpenSSL — это не мок.

### Не проверено динамически (и почему)


### Глубина чтения по файлам


unread: none in group B

В `test_quic_core.c:328`, `test_quic_e2e.c` и `test_h3_uni.c:145` те же переменные инициализируются (`= {0}`, `cert_len = 0`). Здесь, если `s3_test_tls_gen_cert()` вернёт ошибку, в `s3_ssl_create()` уедут мусорные длины из стека — и «неверный сертификат» будет выглядеть как дефект TLS-слоя.

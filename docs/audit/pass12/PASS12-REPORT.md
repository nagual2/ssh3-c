# PASS-12 — сводный отчёт перепроверки дельты (v0.5.32 → v0.5.33, `3953ed3..793be9d`)

Дата: 30.12.2026. Дерево: `/home/team/ssh3-c` (ветка `master`/`main` fast-forward до `origin/main` = **793be9d**, tag `v0.5.33`). Отчёт-только: код не менялся. Рабочие материалы — `pass12-part1-delta.md` (построчный разбор, номера строк от `793be9d`).

## 1. Базлайн, метод, оговорки

Дельта `3953ed3..793be9d`: 9 коммитов (`793be9d`, `5da596a`, `1085eb5`, `e89c528`, `dc59f58`, `062eba8`, `7c1b67e`, `8a3ec40`, `da009dc`), 18 файлов, +1384/−94 (только `app/ tests/ src/`; docs/packaging — `docs/PLAN.md`, `CHANGELOG.md`, `s3_ssh3_version.h` — просмотрены по заголовкам/хункам). Тема волны: **новый классификатор errqueue `s3_udp_err_parse` (`s3_cmsg.c`) и PTB-путь миграции `s3_quic_path_packet_too_big` (`s3_quic_migration.c`)** + клиентские правки (окно dial-расписания, piped stdin, ConnectTimeout, JWT keys-file ENOENT).

Метод: полное чтение `src/os/unix/s3_cmsg.c` (277 строк), `s3_cmsg.h` (86), `src/event/quic/s3_quic_migration.c` (85) и всех хунков `s3_event_udp.c`, `s3_quic.c`, `s3_quic.h`, `s3_event.h`, `s3_ssh3_pam.c`, `s3_ssh3_auth_jwt.c`, `app/ssh3_client.c`, `app/ssh3_server.c`, трёх тестов; перепроверка прежних находок по коду на `793be9d`; прогон ctest в обоих пресетах.

Оговорки: (1) e2e/живого PTB-опыта на сокете не было — находки P12S-01/-02 получены по коду; (2) `app/` ctest не покрывает (T-B7); (3) тесты запускались от root — нога P12T-01 не исполнялась.

## 2. Сводные итоги по severity

| severity | найдено | id |
|---|---|---|
| **P1** | 2 | **P12S-01** (listener-drain снимает сокет с rbtree до классификации; PTB оставляет соединение без маршрута), **P12S-02** (PTB при `mtu > ceiling`: underflow `size_t` + вечный цикл проб, `mtu` не снижается) |
| **P2** | 1 | **P12A-01** (`-o ConnectTimeout` перестал быть общим окном bring-up) |
| **obs** | 6 | P12S-03 (размер ctrl не `msg_controllen`, `ctrl` не обнулён), P12S-04 (UNKNOWN/LOCAL → DEAD-по-умолчанию, `family==0` без quote-проверки), P12S-05 (жёсткие 20/20 байт в `quote_valid`), P12S-06 (комментарии/выбор цели PTB), P12A-02 (`step==0` → дедлайн «сейчас»), P12T-01 (root-skip ноги unreadable keys) |

Проверка тестами: **оба пресета зелёные, 58/58** (см. §5); ни одна из двух P1 тестами дельты не ловится (§6). Дельта не открыла регрессий в перепроверенном остатке; P11S-02 и P11S-01 закрыты верно.

## 3. Вердикты по четырём предметам (перепроверка по коду на `793be9d`)

| предмет | вердикт | основание |
|---|---|---|
| **P11S-02** (утечка pidfd на трёх путях отказа holder'а) | **FIXED** | `s3_ssh3_pam.c:201-232`: `s3_ssh3_pam_reap_killed(pid, int *pfd)` закрывает `*pfd` и ставит `-1` на обоих выходах (`:217-218`, `:225-226`); вызовы `:898`, `:980`, `:1000`, `session_end` `:1124`; отдельных `close` не осталось, в `auth_run` `:516-519` `pfd` уже `-1`. |
| **P11S-01** (obs, отрицательный snprintf в holder'е) | **FIXED** | `:637-641`, `:664-668`, `:682-686`: `n < 0 → 0`, `n >= sizeof(err) → sizeof(err)-1`. |
| **P11S-03** (obs, `reap_killed` + EINTR) | **(а) STILL PRESENT, (б) FIXED** | `:314` — `reap_killed` по-прежнему вне `if (timed_out)`; на pre-5.3 (`pfd < 0`) это второй блокирующий `waitpid(...,0)` по уже reap'нутому pid (`:231`, немедленный ECHILD). EINTR — `:211-213` `do { poll } while (EINTR)`. |
| **P11D-01** (obs, PLAN §27.3) | **FIXED** | `docs/PLAN.md:904` §27.3 / `:923` §27.4 разделены; `:917` «гейт — `S3_HAVE_PAM`, не ОС; Linux-only — только pidfd-…»; строка P11D-01 в таблице `:968`. |
| P8S-10, P8S-11, P10T-02, P10A-01, T-B7, T-B15 | **без изменений, открыты** | их файлы (`s3_ssh3_session_srv.c`, `s3_ssh3_utmp.c`, `tests/test_ssh3_pam.c`, `app/ssh3_ca.c`) дельтой не тронуты; `app/` по-прежнему без харнесса. |

## 4. Новые находки PASS-12

**P12S-01 (P1).** `src/event/s3_event_udp.c:217-220`: в обходе `qsock->listen->rbtree` сокет удаляется из дерева и обнуляется `qsock->listen` **до** классификации записи (`:236-286`). Для PTB (`:238-256`) соединение остаётся живым (`continue`), но маршрута в дереве слушателя больше нет: `s3_quic_lookup_connection` (`s3_quic.c:2053-2108`) его не находит, `s3_quic_recvmsg` (`s3_event_udp.c:751-763`) уходит в ветку «новый клиент» и short-header датаграммы отбрасываются — сервер глохнет по соединению при `qc->closing == 0`. Фикс: снимать с дерева только в ветке закрытия. Тест `test_quic_e2e_ptb` идёт мимо drain.

**P12S-02 (P1).** `src/event/quic/s3_quic_migration.c:723-725`: `target->max_mtu = ceiling` и при `ceiling < path->mtu`, сам `path->mtu` не прижимается. `s3_quic_discover_path_mtu` (`:623`) считает `max_mtu - mtu` в `size_t` → underflow (никогда не IDLE), `mtud = (mtu + max_mtu)/2` (`:629`) > `ceiling` → проба снова больше потолка → PTB → `max_mtu` уже равен `ceiling` (`:723` ложно) → тот же `mtud` → бесконечный цикл проб, `mtu` не падает, полные датаграммы идут на старом размере. Тот же underflow в `s3_quic_expire_path_mtu_delay` (`:933`). Предусловие: `mtu` уже поднят выше нового потолка (смена стыка/маршрута посреди сессии — сценарий 1420-стыка). В тесте `tests/test_quic_e2e.c:1455-1472` взято `mtu=1200 < ceiling`, ветка не покрыта. Фикс: `if (path->mtu > ceiling) path->mtu = ceiling;` до `discover_path_mtu`.

**P12A-01 (P2).** `app/ssh3_client.c:17156-17166`: `setup` (ConnectTimeout) стал только потолком шага (`min(setup, step)`), окно расписания фиксировано 30 s (`:245`). `ConnectTimeout 60` в интерактиве → на 30-й секунде `step == 0` → «setup timed out» и выход (`:17935-17971`); `ConnectTimeout 5` → попытки до 30 s (первый шаг 1 s). Контракт `:205-216`, `:17150` («overrides the 30 s total window») нарушен.

**obs.** P12S-03: `s3_event_udp.c:144/188`, `:311/344` передают `sizeof(ctrl)` (512) вместо `msg_controllen`, `ctrl` не обнулён; `s3_cmsg.c:227-274` — границы внутри корректны (`cmsg_len >= CMSG_LEN(sizeof(sock_extended_err))`), в норме ядро кладёт RECVERR первым cmsg → латентно. P12S-04: UNKNOWN едет по DEAD-умолчанию (`:258`, `:273-285`, `:365-377`, `:392-394`), `family == 0` пропускает quote-проверку; `SO_EE_ORIGIN_LOCAL` (локальная EMSGSIZE) классифицируется DEAD и проходит quote → закрывает установленную сессию. P12S-05: `s3_quic.c:973` (20/40 байт) и `:995` (`len = S3_QUIC_SERVER_CID_LEN`) — для ssh3-c (CID ровно 20) корректно, иной длины → безопасный отказ. P12S-06: комментарии `s3_event.h:259-260`, `s3_cmsg.h:58-63`, `s3_quic_migration.c:645-647` обещают больше кода; цель PTB — первый путь в WAITING/MTUD (`:696-703`) без сверки адреса. P12A-02: `step == 0` при `setup != 0` → `s3_cli_deadline = now + 0` (`:17165`) → мгновенный таймаут-баннер (на unix достижимо через `SSH3C_RECONNECT_DIAG`). P12T-01: `tests/test_ssh3_auth_jwt.c:861-873` — нога unreadable keys под root пропускается.

**Проверено корректно:** `s3_enable_recverr` на bind- и socket-activated слушателях (`app/ssh3_server.c:9587`, `:9599`, `:9654-9668`) и на клиентском dial-сокете (`app/ssh3_client.c:16909-16919`); `s3_quic_errqueue_drain_conn` из `s3_quic_input_handler` только для клиента (`s3_quic.c:683-696`), `c->recv` установлен в `s3_quic_connect` (`:2337-2342`); отсутствие дедлоков drain (EAGAIN/`msg_namelen==0`, финализация только постит `s3_quic.c:925-941`, постинг идемпотентен `s3_event.h:199-204`); `S3_QUIC_PATH_RETRIES = 3` и размер `mtu_pnum`; расписание `s3_cli_dial_step` (`app/ssh3_client.c:154-174`), сброс `t0` в hold (`:14657`), бюджет `-n` (`:18036`, 24 повтора), `s3_cli_stdin_armed` (`:14394`, `:14404`, `:14448`) — насос переживает ре-диал (epoll-fd процессный, `s3_epoll_module.c:22-53`); `ENOENT → S3_DECLINED` (`s3_ssh3_auth_jwt.c:1094-1111`) согласован с вызывающим (`app/ssh3_server.c:2650-2667`).

## 5. ctest на новом дереве

Сборка вне дерева: `cmake -S /home/team/ssh3-c -B /tmp/p12/{rel,asan} -G Ninja` с `-DCMAKE_PREFIX_PATH=/opt/openssl35 -DOPENSSL_ROOT_DIR=/opt/openssl35` (OpenSSL 3.5.0 восстановлен `rebuild-ossl.sh`), release — `Release`, asan — `Debug` + `-fsanitize=address,undefined -fno-sanitize-recover=all` (как `linux-asan`). Зависимости: ninja-build, libpam0g-dev, libzstd-dev, liblz4-dev.

- **linux-release: 100% tests passed, 0 failed из 58**, 5.22 s (PASS-11 базлайн 58/58). `test_cmsg` 0.00 s, `test_quic_e2e` 2.79 s, `test_ssh3_pam` 0.06 s, `test_ssh3_auth_jwt` 0.05 s.
- **linux-asan (ASan+UBSan): 100% tests passed, 0 failed из 58**, 5.79 s; `test_cmsg` 0.01 s, `test_quic_e2e` 2.83 s, `test_ssh3_pam` 0.11 s, `test_ssh3_auth_jwt` 0.07 s.
- Предупреждений компиляции и строк с «error» в логе сборки — 0.

Число тестов не выросло: новые проверки добавлены внутрь существующих бинарей (`test_cmsg`, `test_quic_e2e`, `test_ssh3_auth_jwt`).

## 6. Карта покрытия PASS-12

| предмет | покрыто тестом | не покрыто |
|---|---|---|
| `s3_udp_err_parse` (v4/v6 PTB, DEAD, чужой cmsg) | `tests/test_cmsg.c:301-388` — да | короткий/усечённый cmsg; `ctrl_len` = настоящий размер (P12S-03 не воспроизводится); `SO_EE_ORIGIN_LOCAL` |
| `s3_quic_path_packet_too_big` | `tests/test_quic_e2e.c:1416-1514` — max_mtu, сброс `mtu_pnum`, state, `mtud`, игнор 1199 | `mtu > ceiling` (P12S-02); вызов идёт мимо listener-drain и quote-проверки (P12S-01); `expire_path_mtu_delay` |
| listener-drain + `s3_quic_quote_valid` | — | **нет теста** (обе ветки — только по коду) |
| `s3_quic_errqueue_drain_conn` (клиент) | — | нет теста |
| `s3_enable_recverr` на слушателях/dial | — | нет теста (e2e `test_quic_e2e` на loopback записей errqueue не даёт) |
| `ENOENT → DECLINED` в JWT | `tests/test_ssh3_auth_jwt.c:854-856` — да | unreadable-нога под root пропускается (P12T-01) |
| dial-расписание / ConnectTimeout / `stdin_armed` / `chan_out_seen` | — | **нет теста** (`app/`, T-B7); ASAN-пресет `app/` не собирает |
| PAM `reap_killed`/pidfd (P11S-02/-03) | `tests/test_ssh3_pam.c` (PID-ы живы) | утечка fd и D-state тестом не различаются — проверка по коду |

## 7. Что осталось открытым

1. **P12S-01 (P1)** — listener-drain снимает qsock с rbtree слушателя до классификации; PTB оставляет соединение без маршрута. `src/event/s3_event_udp.c:217-220`.
2. **P12S-02 (P1)** — `s3_quic_path_packet_too_big` не прижимает `path->mtu` к потолку: при `mtu > ceiling` underflow и вечный цикл проб. `src/event/quic/s3_quic_migration.c:723-725`, `:623`, `:629`, `:933`.
3. **P12A-01 (P2)** — `-o ConnectTimeout` перестал быть общим окном bring-up. `app/ssh3_client.c:17156-17166`.
4. **obs** — P12S-03, P12S-04, P12S-05, P12S-06, P12A-02, P12T-01.
5. **Унаследованные, без изменений** — P11S-03(а) (obs), P8S-10, P8S-11, P10T-02, P10A-01, T-B7 (P1, `app/` без харнесса), T-B15.

## 8. Артефакты и дата

- `pass12-part1-delta.md` — рабочий пораздельный разбор дельты с точными `файл:строка` (этот отчёт его консолидирует).
- `PASS12-REPORT.md` — этот отчёт.
- Копия в репозитории: ветка `docs/pass12-audit` от `origin/main` (793be9d), каталог `docs/audit/pass12/`, коммит `docs(audit): the pass-12 re-check report (793be9d)`.
- ctest: `/tmp/p12/build.log` (вне дерева; дерево на `main` чистое).

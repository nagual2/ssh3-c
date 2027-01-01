# PASS-13 — сводный отчёт перепроверки дельты (v0.5.33 → v0.5.34, `793be9d..1e602a2`)

Дата: 01.01.2027. Дерево: `/home/team/ssh3-c` (`origin/main` = **1e602a2**, tag `v0.5.34`). Отчёт-только: код не менялся, GitHub — только пуш ветки с этим отчётом. Рабочие материалы — `pass13-part1-delta.md` (построчный разбор, номера строк от `1e602a2`).

## 1. Базлайн, метод, оговорки

Дельта `793be9d..1e602a2`: 5 коммитов (`26358b7` v0.5.34 — фиксы PASS-12, `8068814` merge `docs/pass12-audit`, `e26579f` тихий ре-диал и teardown SSL, `1e602a2` новый win-модуль консоли, `6ebde69` отчёт PASS-12), 16 файлов, **+2135/−40**. Код: `src/os/win/s3_win_console.{c,h}` (новые, +1130/+102), `src/event/s3_event_udp.c` (+5/−8), `src/event/quic/s3_quic_migration.c` (+12), `src/event/quic/s3_ssl.c` (+13), `src/event/quic/s3_quic_ssl.c` (+9), `src/event/modules/s3_select_module.c` (+12/−2), `src/ssh3/s3_ssh3_version.h` (+2/−2), `app/ssh3_client.c` (+31/−26), `tests/test_os_win_console.c` (новый, +484), `tests/test_quic_output.c` (+67), `tests/test_quic_e2e.c` (+19), `CMakeLists.txt` (+6/−1); `docs/PLAN.md` (+104), `docs/audit/pass12/*` (слив прошлого отчёта). Interop не тронут.

Метод: построчное чтение всех хунков `src/`/`app/`/`tests/` и полное чтение новых файлов (`s3_win_console.c` 1130 строк, `.h` 102, `test_os_win_console.c` 484) и окружающих функций (`s3_quic_errqueue_drain`, `s3_quic_errqueue_drain_conn`, `s3_quic_quote_valid`, `s3_quic_path_packet_too_big`, `s3_quic_discover_path_mtu`, `s3_ssl_shutdown`, `s3_quic_close_socket`, ре-диал-цикл клиента); перепроверка прежних находок по коду на `1e602a2`; ctest в обоих пресетах.

Оговорки: (1) **win-модуль консоли — только статический разбор**: mingw/Windows в окружении нет, `s3_win_console.c` и `test_os_win_console.c` компилируются только под `WIN32` (`CMakeLists.txt:81`, `:220-224`), на Linux не собираются и не исполняются; (2) e2e/живого PTB-опыта на сокете не было — вердикты P12S-01/-02 по коду и по новой ноге `test_quic_e2e`; (3) `app/` ctest не покрывает (T-B7); (4) прогон от root — нога P12T-01 не исполнялась.

## 2. Сводные итоги по severity

| severity | найдено | id |
|---|---|---|
| **P1** | 0 | — |
| **P2** | 3 | **P13S-01** (listener-drain: DEAD-запись снимает qsock с дерева до quote-проверки — остаток P12S-01), **P13S-02** (win-консоль: смещение Unicode-base-path читается из 0x3C при header ≥ 0x44 вместо 0x1C/0x24 — ветка мертва на реальных .lnk), **P13S-03** (win-консоль: ANSI-ветка `s3_win_lnk_copy_count` игнорирует `MultiByteToWideChar` и не обнуляет приёмник — неинициализированный хвост строки на DBCS) |
| **obs** | 9 | P13S-04 (`ENABLE_EXTENDED_FLAGS` не выставлен при quick-edit/insert), P13S-05 (clamp окна при `GetLargestConsoleWindowSize == {0,0}`), P13S-06 (`STARTF_USESTDHANDLES` остаётся при обнулённых std-хендлах), P13S-07 (`GetModuleFileNameW` усечение не различается), P13S-08 (`path_join` с `dst == dir`), P13S-09 (скан ярлыков синхронно на старте, глубина 2-3), P13S-10 (`%ls` в C-локали в диаг-строке), P13S-11 (стоп в ожидании ре-диала → одна лишняя попытка dial), P13S-12 (нет проверки `props`/`cmdline` на NULL; ложное срабатывание побайтового скана) |

Проверка тестами: **оба пресета зелёные, 58/58** (§5). **P12S-01 и P12S-02 — FIXED** (по коду; P12S-02 дополнительно реально исполняется новой ногой `test_quic_e2e`, P12S-01 тестом не покрыт — §6). **P12A-01 — STILL PRESENT**. Дельта не открыла регрессий в перепроверенном остатке; новый win-модуль — три P2 в парсере/матчинге, память не нарушена.

## 3. Вердикты по предметам (перепроверка по коду на `1e602a2`)

| предмет | вердикт | основание |
|---|---|---|
| **P12S-01** (listener-drain снимает сокет с rbtree до классификации) | **FIXED**, остаток P13S-01 (P2) | `s3_event_udp.c:188` — классификация до обхода дерева (`:192-231`); снятие под условием `:214` `ei.cls != S3_UDP_ERR_PTB` → при PTB `qsock->listen` жив, соединение находится на следующей датаграмме; закрывающие записи снимаются до закрытия, `s3_quic_close_socket` (`s3_quic.c:512-515`) удаляет узел только при `listen != NULL` → двойного delete нет. Остаток: DEAD-запись снимает сокет **до** quote-проверки `:255-268`. |
| **P12S-02** (PTB при `mtu > ceiling`: underflow + вечный цикл проб) | **FIXED** | `s3_quic_migration.c:734-737` прижимает `mtu` (и `mtud`) к `ceiling` до `discover_path_mtu` (`:743`); `max_mtu` прижат `:723-725`; инвариант `mtu <= max_mtu` восстановлен и сохраняется во всех присваиваниях (`:157`, `:629`, `:943`, `:984`, `:1074`); `:623`/`:945` больше не могут уйти в underflow; равные размеры → `IDLE` (`:624-626`). Нога `test_quic_e2e.c:1491-1508` исполняет ветку (1372 → 1272, IDLE) и падала бы без фикса. |
| **Новый win-модуль консоли** (`s3_win_console.{c,h}`) | **принят статически; 2×P2 + obs** | Границы парсера MS-SHLLINK чисты: цепочка блоков `:134-149`, побайтовый скан `:151-162`, чтения `props_parse` в пределах `b+0..203` при гарантированном `b+204 <= data+len`, `lnk_props` проверяет `len`/`info_size`/строки, `base_path` ограничен `info_size` (квирк «путь без терминатора до конца структуры» реализован и границ не нарушает). Сравнение командной строки: токены с явными длинами, `%VAR%` расширяется с обеих сторон, переполнение расширения = отказ матча, внедрения нет. Применение блока: шрифт/буфер/окно/цвета/курсор в API-границах. Перезапуск: вердикт `want_relaunch` (`:900-912`), `S3_WIN_CONHOST=off` → DECLINED, `=1` → DECLINED (цикла нет; у ребёнка в классическом conhost ещё и `pseudo == 0`), env-блок и маркер в границах буфера, `CREATE_UNICODE_ENVIRONMENT` есть, хук в `main` (`app/ssh3_client.c:15202-15215`) до net-init, при отказе — мягкая деградация. Дефекты — P13S-02/-03 (P2) и obs P13S-04..-10, -12. |
| **Тихий ре-диал** (`e26579f`) | **FIXED** | `app/ssh3_client.c:16635-16643`: ожидание идёт до `s3_event_ctx_init` (`:16693`), а контекст снесён в `s3_cli_teardown_net` (`:18331`) — прежний `s3_process_events_and_timers` по мёртвому epoll и давал EBADF-шторм; срез 200 мс (`:249`), `nanosleep`/`Sleep`, спина нет; `s3_time_update()` обновляет часы; `redial_at` сбрасывается всегда; `EINTR` рвёт срез, но не цикл. EEXIST/arm-once насоса stdin (`:14448-14452`) не тронут. obs P13S-11. |
| **`no_wait_shutdown` / тихое освобождение SSL** | **FIXED** | `s3_quic_ssl.c:787` ставит флаг до `tls_init`; `s3_ssl.c:1465-1469` освобождает `SSL_free` + `c->ssl = NULL` при `!handshaked` до `SSL_shutdown`; `c->ssl` обнуляется, `client_cert_der` освобождён выше (`:1449-1452`); единственный вызов — `s3_quic.c:911-913` под `if (c->ssl)`, затем пул уничтожается (`:921`) → двойного free/UAF нет на обеих формах (сервер и клиент). Тест `test_quic_output.c:570-634` различает фикс (лог-захват `s3_test_tls_log`, `[alert]`/`SSL_shutdown() failed`). |
| **win select** (`s3_select_module.c`) | **FIXED** | `:391/:422/:455`: срез без дескрипторов помечается `no_fds`, `Sleep(INFINITE ? 500 : timer)`, при `ready == 0` и `no_fds` → `S3_OK` вместо алерта; арифметика `tv` (`:397-399`) не менялась; конечный таймер — как раньше. |
| **P12A-01** (`-o ConnectTimeout` — общее окно bring-up) | **STILL PRESENT (P2)** | `app/ssh3_client.c:17161-17171`: `setup` по-прежнему только потолок шага (`min(setup, step)`), общее окно — `s3_cli_dial_step` (`:14531-14550`, 30 s `:248`); `ConnectTimeout 60` → на 30-й секунде `step == 0` → баннер `setup timed out` (`:17937-17956`); `ConnectTimeout 5` → попытки до 30 s. Контракт `:205-216`, `:17155-17159` нарушен. Дельта `app` тронута только хук/ожидание/help. P12A-02 (`:17170`) — тоже без изменений. |
| P12S-03/-04/-05/-06 (obs), P12T-01, P11S-03(а), P8S-10/-11, P10T-02, P10A-01, T-B7, T-B15 | **без изменений, открыты** | P12S-03: `:144/:168`, `:308/:328` без изменений; P12S-04: `:255-256`, `:362-363`, `:273-283` без изменений; P12S-05: `s3_quic.c:975`, `:995` не тронут; P12S-06: `:645-647`, `:696-703` не тронуты (новый комментарий `:727-733` точен); `pam.c`, `s3_ssh3_session_srv.c`, `s3_ssh3_utmp.c`, `test_ssh3_pam.c`, `app/ssh3_ca.c` не в дельте. |

## 4. Новые находки PASS-13

**P13S-01 (P2, остаток P12S-01).** `src/event/s3_event_udp.c:214-217` против `:255-268`. Снятие с дерева слушателя под условием `ei.cls != S3_UDP_ERR_PTB` выполняется до quote-проверки DEAD-записи. Если quote не сошёлся (`s3_quic_quote_valid == S3_ERROR`, `s3_quic.c:1028-1030`), запись отбрасывается (`continue`), `s3_quic_finalize_connection` не зовётся, но `qsock` уже удалён из `ul->rbtree` и `qsock->listen == NULL` навсегда (в дерево его больше никто не вставит — `s3_quic_listen` зовётся только при создании сокета). Соединение живо, но следующая датаграмма клиента уходит в ветку «новый клиент» `s3_quic_recvmsg` (`:751-763`) и short-header датаграммы отбрасываются — форма P12S-01. Достижимо при двух qsock с одним адресом пира (переподключение с того же порта, старое соединение ещё живо), устаревшей ICMP-записи по датаграмме прежнего соединения, либо для qsock-ов сверх `S3_UDP_ERRQUEUE_VICTIMS = 8` (`:125`, `:225`). Фикс: снимать только в ветке закрытия (после quote-проверки, перед `finalize`) либо возвращать узел при отказе quote. Тестом не покрыто (`tests/` не вызывает `s3_quic_errqueue_drain`).

**P13S-02 (P2).** `src/os/win/s3_win_console.c:560-566`: `if (header_size >= 0x44) { offset = s3_win_get32(info + 0x3C); }`. По MS-SHLLINK 2.3 `LocalBasePathOffsetUnicode` лежит по 0x1C и присутствует при `LinkInfoHeaderSize >= 0x24` (0x44 в спецификации нет). Реальные файлы проводника/WScript имеют 0x24 или 0x1C → условие не срабатывает никогда, Unicode-путь цели не читается, код всегда падает на ANSI-ветку `:569-576`. На путях, не представимых в ANSI-кодовой странице, ANSI-путь содержит `?` → `s3_win_console_cmdline_match` не сходится → блок ярлыка молча не применяется. Тест не ловит: `tests/test_os_win_console.c:104-129` строит LinkInfo с `header 0x44` и кладёт «wide» в 0x18, «wide_suffix» в 0x1C (обе раскладки — теста и кода — не по спецификации), `info+0x3C` в тесте нулевой, Unicode-ветка не исполняется ни разу. `docs/PLAN.md:1210` закрепляет ту же ошибку («LinkInfo 0x1C/0x44»). Фикс: `header_size >= 0x24`, `get32(info + 0x1C)`.

**P13S-03 (P2).** `src/os/win/s3_win_console.c:422-429` (`s3_win_lnk_copy_count`, ANSI-ветка): `(void)MultiByteToWideChar(CP_ACP, 0, tmp, (int)count, dst, (int)cap);` — возврат игнорируется, `dst` (`lnk_exe`/`lnk_args`, инициализированы только `[0] = 0` в `:518-519`) не обнуляется, терминируется только `dst[count]`. На DBCS-кодовых страницах (932/936/949/950) `count` байт дают `k < count` широких символов → `dst[k..count-1]` — стековый мусор; при отказе конвертации — весь путь. Следствие: ложный отказ матча `exe` (блок не применяется) и мусор в диаг-файле `:619-624` (`exe='%s'`). На CP1251 (там, где PLAN 35 заявляет живую проверку 7 ярлыков с кириллицей) 1 байт → 1 символ, поэтому дефект не наблюдался. Фикс: `s3_memzero(dst, cap * sizeof(wchar_t))` до конвертации и проверка возврата.

**obs.** P13S-04: `s3_win_console.c:806-818` — `ENABLE_EXTENDED_FLAGS` не выставляется при установке `ENABLE_QUICK_EDIT_MODE`/`ENABLE_INSERT_MODE`, возврат `SetConsoleMode` не проверяется (в дефолтной консоли Win10/11 флаг обычно уже в режиме). P13S-05: `:770-775` — при `GetLargestConsoleWindowSize == {0,0}` `Right = -1`, окно не применится (безвредно). P13S-06: `:1026-1036` — `hStd*` обнулены, бит `STARTF_USESTDHANDLES` в `si.dwFlags` не снят. P13S-07: `:965`, `:1101` — усечение `GetModuleFileNameW` (путь ≥ 1024) не различается. P13S-08: `:718-720` — `s3_win_path_join(dir, 1024, dir, ...)` с `dst == dir` (самокопия `memcpy`, переполнения нет). P13S-09: `:697-725` — скан Desktop/Start Menu (глубина 2/3) и Quick Launch синхронно на каждом старте перезапущенного экземпляра, каждый `.lnk` читается до 64 КБ. P13S-10: `:1112` — `%ls` в C-локали искажает не-ASCII имя шрифта в диаг-строке. P13S-11: `app/ssh3_client.c:16637` рвёт ожидание по `stop`, но прогон делает ещё одну попытку `s3_quic_connect` (`:17117`) до проверки стопа `:17186`. P13S-12: `s3_win_console.c:179`, `:211` — нет проверки `props`/`cmdline` на NULL (внутренние вызовы); побайтовый скан блока `:151-162` может ложно сработать на случайном dword `0xA0000002` (эвристика).

**Проверено корректно:** порядок «классификация → дерево → действие» в `s3_quic_errqueue_drain` (`:188`/`:192-231`/`:233-283`); снятие узла в `s3_quic_close_socket` только при `listen != NULL` (`s3_quic.c:512-515`); инвариант `mtu <= max_mtu` и все его присваивания (`s3_quic_migration.c:157`, `:629`, `:723-737`, `:943`, `:984`, `:1074`); отсутствие двойного `SSL_free`/UAF в `s3_ssl_shutdown` (`s3_ssl.c:1449-1503`, `s3_quic.c:911-921`); срез 200 мс без спина и с `s3_time_update()` (`app/ssh3_client.c:16635-16643`, `:2020-2028`); границы `s3_win_console_block`/`props_parse`/`lnk_props`/`base_path`/`copy_count` (wide-ветка); env-блок и командная строка перезапуска (`s3_win_console.c:974-1018`); `undecided` по реестру `HKCU\Console\%%Startup` (`:888-895`); отсутствие цикла перезапуска (`:900-912`, `:867`); хук в `main` до net-init (`app/ssh3_client.c:15202-15215`).

## 5. ctest на новом дереве

Сборка вне дерева: `/tmp/p13/{rel,asan}`, `cmake -S /home/team/ssh3-c -B ... -G Ninja -DCMAKE_PREFIX_PATH=/opt/openssl35 -DOPENSSL_ROOT_DIR=/opt/openssl35`; rel — `Release`, asan — `Debug` + `-fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all` (как `linux-asan`). OpenSSL 3.5.0 восстановлен `/home/team/shared/rebuild-ossl.sh`; доставлены ninja-build, libpam0g-dev, libzstd-dev, liblz4-dev.

- **linux-release: 100% tests passed, 0 failed из 58**, 9.50 s. `test_quic_e2e` 2.79 s, `test_quic_output` 0.00 s, `test_cmsg` 0.00 s, `test_ssh3_pam` 0.06 s, `test_ssh3_auth_jwt` 0.06 s.
- **linux-asan (ASan+UBSan): 100% tests passed, 0 failed из 58**, 10.43 s; `test_quic_e2e` 2.85 s, `test_quic_output` 0.02 s.
- Предупреждений компиляции и строк «error» в логах сборки — 0; `ssh3` (app) собирается в обоих пресетах.
- **`test_os_win_console` в Linux-прогоне отсутствует**: тест только в `S3_WIN_TESTS` (`CMakeLists.txt:220-224`), `S3_WIN32`; 58 тестов — как в PASS-12, число не выросло. Новые проверки добавлены внутрь существующих бинарей (`test_quic_e2e`, `test_quic_output`) и в новый win-only бинарь.

## 6. Карта покрытия PASS-13

| предмет | покрыто тестом | не покрыто |
|---|---|---|
| P12S-02: PTB при `mtu > ceiling` | `tests/test_quic_e2e.c:1491-1508` — да (ветка исполняется, без фикса падает) | — |
| P12S-01: listener-drain, классификация и снятие | — | **нет теста** (обе ветки только по коду); нога PTB идёт мимо drain и quote-проверки |
| P13S-01: DEAD + отказ quote | — | нет теста |
| `s3_ssl_shutdown` при `!handshaked` | `tests/test_quic_output.c:570-634` — да (клиентская форма, лог-захват) | серверная форма |
| `s3_select_process_events` без дескрипторов | — | нет теста (win-only, Linux не собирает модуль) |
| ре-диал-ожидание / `stdin_armed` / ConnectTimeout | — | **нет теста** (`app/`, T-B7); asan-пресет теперь собирает `ssh3`, но ctest `app/` не гоняет |
| win-консоль: `props_parse`, `cmdline_tail`, `cmdline_match`, `lnk_props`, `want_relaunch`, `facts` | `tests/test_os_win_console.c` (484 строки) — да, но **только на Windows** | Unicode-base-path (P13S-02 — раскладка теста не по спецификации), ANSI-конвертация DBCS (P13S-03), `props_apply`, `relaunch`, `ensure`, скан каталогов, реестр `undecided` |
| PAM `reap_killed`/pidfd (P11S-02/-03) | `tests/test_ssh3_pam.c` | без изменений с PASS-12 |

## 7. Что осталось открытым

1. **P13S-01 (P2)** — listener-drain снимает qsock с дерева до quote-проверки DEAD-записи; при отказе quote соединение живо, но без маршрута. `src/event/s3_event_udp.c:214-217` против `:255-268`.
2. **P13S-02 (P2)** — win-консоль: Unicode-base-path читается из 0x3C при `header >= 0x44` (спека: 0x1C/0x24) — ветка мертва на реальных `.lnk`; раскладка теста тоже не по спецификации. `src/os/win/s3_win_console.c:560-566`, `tests/test_os_win_console.c:104-129`.
3. **P13S-03 (P2)** — win-консоль: ANSI-ветка `s3_win_lnk_copy_count` игнорирует `MultiByteToWideChar`, не обнуляет `dst` → неинициализированный хвост строки на DBCS. `src/os/win/s3_win_console.c:422-429`.
4. **P12A-01 (P2)** — `-o ConnectTimeout` перестал быть общим окном bring-up. `app/ssh3_client.c:17161-17171`.
5. **obs** — P13S-04..P13S-12 (win-консоль, ре-диал-стоп); P12S-03, P12S-04, P12S-05, P12S-06, P12A-02, P12T-01.
6. **Унаследованные, без изменений** — P11S-03(а) (obs), P8S-10, P8S-11, P10T-02, P10A-01, T-B7 (P1, `app/` без харнесса), T-B15; QUIC I3-5/§11.5.
7. **Закрыты в PASS-13** — P12S-01 (остаток P13S-01), P12S-02.

## 8. Артефакты и дата

- `pass13-part1-delta.md` — рабочий пораздельный разбор дельты с точными `файл:строка` (этот отчёт его консолидирует).
- `PASS13-REPORT.md` — этот отчёт.
- Копия в репозитории: ветка `docs/pass13-audit` от `origin/main` (1e602a2), каталог `docs/audit/pass13/`, коммит `docs(audit): the pass-13 re-check report (1e602a2)`; PR не открывался.
- ctest: `/tmp/p13/{rel,asan}_ctest.log`, логи сборки `/tmp/p13/{rel,asan}_build.log` (вне дерева; дерево на `main` чистое).
- Дата отчёта: 01.01.2027.

## Severity table (итог)

| severity | кол-во | id |
|---|---|---|
| P1 | 0 | — |
| P2 | 3 | P13S-01, P13S-02, P13S-03 |
| obs | 9 | P13S-04, P13S-05, P13S-06, P13S-07, P13S-08, P13S-09, P13S-10, P13S-11, P13S-12 |
| закрыто | 2 | P12S-01 (FIXED, остаток P13S-01), P12S-02 (FIXED) |
| подтверждено открытым | 1 P2 + 15 obs/P1-наследство | P12A-01 (P2); P12S-03/-04/-05/-06, P12A-02, P12T-01, P11S-03(а), P8S-10, P8S-11, P10T-02, P10A-01, T-B7, T-B15, QUIC I3-5/§11.5 |

**Непрочитанное (explicit unread note).** Полностью прочитаны: `s3_win_console.c` (1130), `s3_win_console.h` (102), `test_os_win_console.c` (484), `s3_ssl_shutdown`, `s3_quic_errqueue_drain`/`_conn`, `s3_quic_quote_valid`, `s3_quic_path_packet_too_big`/`discover_path_mtu`/`expire_path_mtu_*`/`send_path_mtu_probe`, `s3_select_process_events`, `s3_quic_close_socket`, ре-диал-цикл и `s3_cli_dial_step`/`msleep`/`teardown_net`/`reconnect_reset`, новые ноги тестов. **Не читалось целиком:** `docs/PLAN.md` (+104 строки — просмотрены только §35 и строки про LinkInfo), `docs/audit/pass12/*` (слив прошлого отчёта), `CMakeLists.txt` вне хунков, остальной `app/ssh3_client.c` (≈18 000 строк) вне хунков и окружающих функций. **Не исполнялось:** `s3_win_console.c`/`test_os_win_console.c` (нужен mingw/Windows — статика), живой PTB/errqueue-прогон на сокете, `app/`-харнесс (T-B7), нога P12T-01 (root).

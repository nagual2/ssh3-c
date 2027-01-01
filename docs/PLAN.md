# ssh3-c — план разработки клиента и сервера
> Languages: RU (this file) · [EN](PLAN.en.md) · [DE](PLAN.de.md)

Создан: 2026-10-01. Источники: [ARCHITECTURE.md](ARCHITECTURE.md) (слои, решения, zero-copy правила), [DEPS-QUIC.md](DEPS-QUIC.md) (зависимости, лицензии). Родительский трек: `project/ssh3/docs/ROADMAP.md`.

## 1. Целевая позиция: «OpenSSH среди Linux-систем»

Цель проекта: ssh3-c со временем занимает в Linux-системах место, аналогичное OpenSSH, с соответствующей лицензией. Что это означает в конкретных признаках:

| № | Признак OpenSSH | Цель ssh3-c | Статус |
|---|-----------------|-------------|--------|
| 1 | Язык — чистый C | C17 | решено (2026-10-01) |
| 2 | Лицензия — пермиссивная (OpenBSD/ISC-семейство, без copyleft) | собственный код — BSD-2; заимствованный nginx-код — BSD-2 (совместимо); `THIRD-PARTY-NOTICES.md` | решено |
| 3 | Зависимости — только системные (libcrypto, zlib) | только `libcrypto` (OpenSSL ≥3.5 QUIC API) | решено (DEPS-QUIC.md) |
| 4 | Протокольный слой — собственный код проекта | QUIC+H3 — наш исходник (адаптация nginx) | решено |
| 5 | Пакеты в дистрибутивах, man-страницы, systemd-юниты | deb/rpm/apk/ipk, man, socket-активация | фаза P7 |
| 6 | Сосуществование с предшественниками (OpenSSH заменил telnet/rsh, а не стёр их) | ssh3 — отдельный пакет рядом с OpenSSH, не замена | фаза P7–P8 |
| 7 | Качество, приемлемое для security-команд дистрибутивов | fuzzing, sanitizers, аудит (R2), интероп-матрица | фазы P6+ |

Спека протокола — `SSH 3.0 alpha-00` (первоисточник — Go-реализация francoismichel/ssh3, форк nagual2 унаследовал протокол). IETF-трек закрыт (2026-10-16, решение владельца): апстрим мёртв, draft-michel-remote-terminal-http3-00 истёк — спека становится документом проекта (rev nagual2/1, этап (0) P8 в §4).

## 2. Язык и лицензия (фиксация решений)

- **C17** (заменило прежнее «C++20»): оба референса (OpenSSH, nginx) — C; libstdc++ отсутствует в базовых системах (Alpine base, embedded/OpenWrt); C-ABI стабилен. Полиморфизм — указатели на функции (паттерн `ngx_connection_t`), не классы.
- **Windows-клиент (P9) — тоже C17** (подтверждено Пилотом 2026-10-10): переносимый код уже C17 с покрытием (ctest/fuzz/интероп), новый — только os-слой и CLI-каркас; C++ отвергнут повторно — аргумент libstdc++ для Windows неприменим, но встречного нет: все системные интерфейсы (WinSock, ConPTY, named pipes) суть C API. Модель порта — по образцу `src/os/win32/` nginx 1.31.7 (6 147 строк чистого C): платформенное целиком в `src/os/win/` (зеркало `os/unix/`), `s3_errno.h` с `S3_E*`→Win-кодами (`S3_EAGAIN=WSAEWOULDBLOCK`), I/O-таблица на указателях функций (WSARecv/WSASend поверх `s3_chain_t`, WSABUF≡iovec, склейка смежных), сигналы → named events + поток-ждатель, таймер-кап 500 мс; event-бэкенд — select/WSAPoll первым (клиенту хватает, FD_SETSIZE=64 неважен), IOCP за флагом; сокеты сразу `WSA_FLAG_OVERLAPPED`; сборка clang-cl/mingw + OpenSSL 3.5 из vcpkg (DEPS-QUIC.md §7.3). Скилл — `c-win32`.
- **Лицензия**: весь новый код — BSD 2-clause (копирайт владельца проекта); адаптированные файлы nginx сохраняют `Copyright (C) Nginx, Inc.` + наша строка; в корень репо — `LICENSE` + `THIRD-PARTY-NOTICES.md`. Это функционально тот же класс пермиссивности, что у OpenSSH (OpenBSD-лицензия ≈ ISC ≈ BSD-2).
- Каталог переименован `project/ssh3-cpp` → `project/ssh3-c` (cpp в имени более не соответствует языку).

## 3. Треки: общий каркас, сервер, клиент

Слои `core/event/os/quic/h3` — общие и симметричные для клиента и сервера. Разветвление начинается на слое `ssh3/`:

| № | Слой | Сервер | Клиент |
|---|------|--------|--------|
| 1 | Общий (P0–P3) | core/event/os/quic/h3 — один код, два бинарника | тот же |
| 2 | `ssh3/` + `app/` | accept-лупы, auth-верификаторы (`authorized_identities`, `getpwnam`/shadow, JWT/Basic), exec/shell/PTY (termios), sftp-подсистема с jail, forward-обработка, agent UDS, login banner | dial+0-RTT, known_hosts TOFU, auth-провайдеры (password/JWT-файл; JWT-агент — не имплементирован, бэклог §8.13), session pump (stdin/stdout/PTY raw+resize), forward-инициаторы, ControlMaster, sftp-клиент с resume |

Сборка: два бинарника `ssh3` и `ssh3-server` из одной кодовой базы (аналог `cmd/ssh3`, `cmd/ssh3-server` в Go).

## 4. Фазы разработки

| № | Фаза | Содержимое | Приёмка |
|---|------|-----------|---------|
| P0 | Скелет и core | CMake+presets (release/asan), `src/core`: pool/str/buf/chain/log/rbtree/queue; clang-format/tidy конфиги; LICENSE+NOTICES; тестовый каркас | юнит-тесты core зелёные; `-Wall -Wextra -Werror`; ASan/UBSan чисто |
| P1 | Event loop + UDP I/O | epoll-бэкенд, posted events, таймеры-rbtree; `udp_sendmsg_chain` + GSO (`UDP_SEGMENT`); recvmsg + rbtree псевдо-коннекций | микробенч: GSO on ≥ ×2.5 от off (loopback); event-тесты |
| P2 | QUIC транспорт | адаптация `src/event/quic/` nginx: transport/frames/ack/connid/output/protection/ssl/streams/tokens/migration; ssl-слой под OpenSSL QUIC API; **плюс DATAGRAM RFC 9221** (TP 0x0020, фреймы 0x30/0x31, очередь, flow control) — надбавка, которой нет в nginx | handshake с quic-go; bulk 1 GiB loopback ≥250 MB/s; datagram roundtrip Go↔C |
| P3 | h3-минимум + control stream | QPACK (эксперимент: static-only через SETTINGS_QPACK_MAX_TABLE_CAPACITY=0 для interop с quic-go; если не выйдет — адаптация таблицы nginx), uni-стримы, extended CONNECT; сервер: роут `/ssh3-term`, 403-версия/425-0-RTT; клиент: CONNECT+auth-заголовки | C клиент → Go сервер: 200; Go клиент → C сервер: 200 |
| P4 | ssh3-ядро | messages 91/92/94/95/98 (varint+SSHString), каналы (ChannelID=StreamID), conversation, датаграммный роутинг. **Сервер**: auth-верификаторы, exec/shell/PTY, exit-status, banner. **Клиент**: session pump, PTY raw+resize, known_hosts TOFU, password/JWT-файл; JWT-агент — не имплементирован (бэклог §8.13). **Волна 1 (2026-10-04, субагенты параллельно)**: примитивы `s3_ssh3_wire` (QUIC varint + SSHString, TDD), сообщения `s3_ssh3_message` (91/92/94/95/98-конверт, 116 assert-ов), тела channel-request `s3_ssh3_request` (9 типов, 128 assert-ов), спека жизненного цикла `docs/P4-WIRE.md` (открытие канала `0xaf3627e6`, датаграммы `controlStreamID\|channelID\|payload`, server-флоу session, карта модулей волны 2). Находки эталона: 92/93/96/97/99/100 — константы без отправителей (отказ канала = cancel+FIN, flow control целиком QUIC), wantReply парсится и игнорируется, каналы в эталоне не удаляются из карты (утечка — в C не повторять). ctest 24/24 в release+ASan/UBSan, clang-format чисто. **Волна 2 (2026-10-04, субагенты параллельно)**: контракты заголовков штабом (63bdc30), имплементация `s3_ssh3_channel` (заголовок канала `0xaf3627e6`, чанкование 94/95 — оверхед 3/4 байта: varint 94 двухбайтный), `s3_ssh3_conversation` (rbtree каналов с unlink-при-закрытии, accept-очередь, dangling-очереди 64), `s3_ssh3_dgram` (кодек `controlStreamID|channelID|payload`); UBSan поймал misalignment (pnalloc вместо palloc для узла с указателями). **E2E (5ed19f3 → интероп)**: сценарий 5 — session-канал поверх туннеля C↔C (`-3 -C`): клиент открывает bidi id=4 (заголовок + 98 shell + 94 ping), сервер парсит заголовок, отвечает 91 и эхоит 94; маркеры `INTEROP-CHANNEL-OK`/`INTEROP-CHANNEL-ACCEPT`. Находка библиотеки: `s3_ssh3_msg_parse_request` объявляет телом 98 весь остаток буфера — для mid-stream парса нужен вариант с ограниченным телом (обход в interop — ручной конверт). ctest 27/27 в release+ASan/UBSan, clang-format чисто, run-h3.sh **5/5 PASS**. **Волна 3 (2026-10-04)**: `s3_ssh3_session_srv` (LARVAL/OPEN, pty-req через openpty+TIOCSCTTY, shell/exec через $SHELL, window-change, signal, fd-насосы, неблокирующий reap; тесты с реальными процессами — exec/exit-code/pty-stty/resize/signal, 0.1 с), envelope-парс 98 без тела (`s3_ssh3_msg_parse_request_envelope` — фикс mid-stream из волны 2). Интероп: сценарий 6 (exec: вывод+exit-status 0), сценарий 7 (pty: pty-req 80x24 → shell → window-change 100x40 → `stty size` → «40 100» → KILL → exit 137). Находки: интерактивные шеллы игнорируют TERM (POSIX job control) — в матрице KILL/137; setpgid перед setsid даёт EPERM → child в сессии сервера → TIOCSCTTY EPERM → SIGTTIN-стоп (strace); двойной varint 98 в клиентском KILL-фрейме ловился дампом фрейма. ctest **28/28** в release+ASan/UBSan, clang-format чисто, run-h3.sh **7/7 PASS**. **Волна 4 (2026-10-04, субагенты параллельно)**: `s3_ssh3_auth_srv` (Basic-decode со строгим base64, username из `?user=` path, credential-file check, sshd authorized_keys-итератор; wiring: серверная `-P FILE`, клиентская `-U user:pass` с `?user=` в `:path`, маршрут сервера принимает query); `s3_ssh3_session_cli` (клиентский pump-парсер: 91-гейтинг, 94/95 через sinks, единственный 98 exit-status, pin «иное = ошибка», tty-хелперы raw/restore/winsize); Go-сторона матрицы: `-h3-session-server`/`-h3-session-client` на `NewRawServerConn` (первый bidi → HTTP/3, остальные → каналы, exec/signal/exit-status). **Интероп 11/11 PASS**: сценарии 8 (Go-клиент exec → C-сервер), 9 (C-клиент exec → Go-сервер), 10 (C-клиент KILL → Go-сервер, exit 137), 11 (Basic auth e2e). Находка: quic-go `Serve()` парсит КАЖДЫЙ bidi как HTTP — каналы возможны только через `NewRawServerConn` со своим диспетчером. ctest **30/30** в release+ASan/UBSan, clang-format/gofmt/vet чисто. **Фаза P4 закрыта**: матрица в обе стороны — exec/signal/exit-status на C↔Go, полный набор (shell/exec/pty/resize/signal/exit-status) на C↔C; pty/resize на Go-стороне ждут creack/pty-зависимости (решение — P5) | 2026-10-04 |
| P5 | Фичи паритета форка | **Сервер**: sftp-подсистема (jail $HOME), direct-tcp/direct-udp обработка, agent UDS. **Клиент**: file transfer (resume, `-r`, checksum), TCP/UDP forward-инициаторы, agent forwarding, proxy-jump, ControlMaster (S3CM). **Волна 1 (2026-10-04, субагенты параллельно)**: `s3_ssh3_forward` (расширение адреса цели: varint family + raw IP + uint16be port; TDD), C-сторона интеропа: direct-tcp (connect к цели + пайп 94↔сокет, FIN→shutdown(WR)→дренаж), direct-udp (датаграммы QUIC с префиксом controlStreamID\|channelID → sendto/recvfrom), клиент `-F tcp=@P`/`-F udp=@P` (hello+64 KiB LCG с побайтовой верификацией; 20 нумерованных датаграмм с эхо-сверкой); Go-сторона: `-h3-forward-server`/`-h3-forward-client -fwd-tcp`. **Интероп 15/15 PASS**, новые сценарии: 12 (C↔C TCP), 13 (C↔C UDP), 14 (C-клиент → Go-сервер), 15 (Go-клиент → C-сервер). Находка: half-close семантика — FIN клиента обязателен к `CloseWrite` цели с дренажом эха, жёсткий close терял хвост (RST); латентный баг харнесса — усечённый 94-кадр съедал type-варинт при компакции (откат курсора на начало сообщения). ctest 31/31 в release+ASan/UBSan, clang-format/gofmt/vet чисто. **Волна 2 (2026-10-04, субагенты параллельно)**: контракты штабом (`0d54866`: agent UDS, sftp-константы/кодек/srv/cli, env-инъекция `s3_ssh3_session_srv_env`), имплементация пятью субагентами: `s3_ssh3_agent` (mkdtemp-UDS `agent.<pid>`, accept/dial non-blocking, unlink+rmdir в cleanup пула), `s3_ssh3_sftp_codec` (SFTP v3: кадр 4B-len+type, measure-энкодеры ×20, zero-copy парсеры, 233 assert), `s3_ssh3_sftp_srv` (jail `resolveJailed`-семантики + chown-back, хэндлы 8B-счётчик, READDIR одной пачкой + EOF, MKDIR-all, 91 assert), `s3_ssh3_sftp_cli` (put/get/-r/resume/checksum sha256-EVP, асинхронная state-машина, canned-server тесты), Go-харнесс `interop/quic-go` (`-h3-sftp-server/-h3-sftp-client/-h3-agent-server/-h3-agent-client`, resolveJailed-порт). **Протокольные находки**: `CLOSE=4` (в контракте стояло 8 — коллизия с FSTAT, поймал субагент C до интеграции); pkg/sftp-диалект — **короткое чтение ≠ EOF** (только пустой DATA или STATUS EOF; C-сервер GO-клиенту отдавал 29488<32768 — драйвер завершал передачу рано); сервер-инициированный канал не получает заголовок от акцептора (91 вместо него, `confirmed=1` при открытии); forward-agent-маркер обрабатывается в LARVAL **до** первого запроса. **Интероп-интеграция штабом**: сервер — sftp-канал (`-H` jail override), forward-agent (UDS + env + accept-таймер + сервер-инициированные `agent-connection`), клиент — `-X` (мост к SSH_AUTH_SOCK), `-J put|get:local:remote` (драйвер sftp), `-e cmd` (exec-команда, agent_probe); сценарии 16–21 (sftp put/get C↔C, C↔Go, Go↔C; agent C↔C через реальный ssh-agent + agent_probe, C↔Go, Go↔C), **интероп 21/21 PASS**. Отладочные находки интеграции: компакция буферов `end - pos` а не `pos - buf` (префикс-мусор), INIT обязан быть первым пакетом (драйвер не слал — сервер отвечал BAD_MESSAGE), getopt потеря `S:` валит все -S-сценарии, дубликат SSH_AUTH_SOCK в env (унаследованный + инъекция) безвреден, сервер харнесса сбрасывает CONNECT-стейт per-connection (второй клиент в одном процессе). ctest **35/35** в release+ASan/UBSan (0 утечек), clang-format/gofmt/vet чисто. proxy-jump и ControlMaster — волна 3. **Волна 3a (2026-10-05, субагент J): proxy-jump закрыт (`a904ffa`)** — клиентский флаг `-j <jump-addr>`: фаза 1 — штатный dial jump-хоста + direct-udp канал на inner-цель (машина волны 1), мост через loopback-пару UDP-сокетов (inner fd ↔ канал, backpressure парковкой кадра), фаза 2 — обычный `s3_quic_connect` + exec поверх туннеля; inner MTU капнут на 1200 через `path->max_mtu` (DPLPMTUD не эскалирует — аналог отключения discovery в Go-форке, cmd/ssh3.go:89); guard: jump-конверсация обязана анонсировать `max_datagram_frame_size ≥ 1202`. Вердикт `INTEROP-PROXYJUMP-OK`; e2e `interop/proxyjump-e2e.sh` (позитив + чистый отказ на неверном jump-порту); **интероп 22/22 PASS** (сценарий 22: один клиент, два C-сервера), ctest 35/35 release+asan, clang-format чисто. **Волна 3b (2026-10-05, субагенты M1+M2): ControlMaster (S3CM) закрыт (`993cb14` кодек+стейт-машины TDD, `8f19c37` харнесс)**. Кодек `s3_ssh3_cm` байт-совместим с `project/ssh3/client/cm/` (magic S3CM, заголовок 10B, типы 1-12; ExitStatus — uint64 BE, как в Go; строгие декодеры, sweep-тесты усечения). Харнесс: `-3 -C -M -U <path> [-i ms]` мастер (UDS 0600, stale-детект, accept + бридж аттачей в ssh3-каналы, stderr раньше io), `-U <path> -e cmd` слейв (Call -> токен -> аттачи -> `S3CM-SLAVE-DONE exit=`), `-O check|stop|exit`; два слейва поверх одного master-соединения, слот освобождается при смерти слейва (устойчив к SIGKILL). Сценарий 23 в матрице, e2e `interop/s3cm-e2e.sh`; **интероп 23/23 PASS**, ctest **36/36** release+asan, clang-format чисто. Находки M2: слоты cm-таблицы переиспользуются без очистки флагов — приложение обязано memzero слот при освобождении; stderr-attach колбэка в M1 нет (использована публичная таблица) — кандидаты на полировку | 2026-10-05 |
| P6 | Hardening | fuzzing парсеров (varint/SSHString/h3/QUIC frames) libFuzzer/AFL, sanitizers в CI, valgrind-прогон, пути ошибок, security-аудит (R2 ROADMAP — закрытой моделью по решению владельца проекта). **Волна P6.1 закрыта (2026-10-05, `09a3c7b`+`cb71147`)**: пресет `linux-fuzz` (clang-18, fuzzer+asan+ubsan, опция `S3_BUILD_FUZZ`), 4 libFuzzer-цели на чистых кодеках (sftp-кадры, cm-кадры+декодеры, forward-target round-trip, wire varint/SSHString), сиды генерируются при сборке из публичных энкодеров; 65M+ execs — **ноль находок** (строгие TDD-декодеры выдержали). **Волна P6.2 закрыта (2026-10-05, субагенты параллельно, `d5d45ef` varint + `dd8b0bf` fuzz-message, влито в main `1227e89`+`eca3f1e`)**: (1) varint-каноничность — `s3_ssh3_parse_varint` отвергает over-long формы (пороги из существующей `s3_ssh3_varint_size`, энкодеры не тронуты), 18 векторов + усечения + SSHString-длины в `test_ssh3_wire` (red→green); RFC-нюанс: §16 требует минимальную кодировку только для Frame Type (§12.4), для прочих полей неканоническое легально и quic-go его принимает — strict-приём оставлен осознанно по решению владельца проекта, wire-совместимость полная (Go-энкодер неканоническое не порождает). (2) 5-я libFuzzer-цель `tests/fuzz/fuzz_message.c` — все 6 публичных парсеров message-модуля, инварианты: measure/write-контракт, канонический re-encode→re-parse (те же поля), побайтовый round-trip при `consumed==measure`; 11 сидов из публичных энкодеров; 1.1M execs / 120 с — **ноль находок** (ASan+UBSan). Приёмка на слитой main: ctest 36/36 release+asan, сборка linux-fuzz, контрольный прогон fuzz_message 239k execs чист. **Волна P6.3 закрыта (2026-10-06, субагенты параллельно): stateful-фаззинг ×3 + valgrind + долги**. Stateful-цели (всего 3, поверх 6 чистых декодеров P6.1/P6.2): `fuzz_quic_state` (фреймы+flow control+ack-диапазоны, 145k execs), `fuzz_h3_state` (QPACK-таблицы/uni-машины, 850k execs — **первая настоящая находка фаззинг-программы**: NULL-значение в QPACK INR/ILN → nonnull-memcpy в `s3_h3_insert`, фикс `af53902` — парсер паркует `""`, red→green на строгой UBSan-сборке), `fuzz_ssh3_state` (каналы/конверсация/датаграммы, 1.47M execs). Valgrind-волна: 38/38 юнит-тестов чисто, точечные e2e под memcheck; **7 находок с фиксами** (UBSan `NULL+16` в тесте, корень долга ASan exit-leak — **не libcrypto, а харнес: клиент не закрывал 5 стримов** — явный teardown; реальные утечки pem-буферов в демоне и interop-сервере; тайминговые фиксы тестов), libcrypto-GCM FP задавлен suppression с доказательством чистым OpenSSL-репро, backlog exit-путей задокументирован. Долги: C-клиент подписывает JWT (EdDSA/ES256/RS256, клэймы байт-в-байт по эталону) → **C↔C pubkey e2e + RSA e2e (оба клиента, против демона)**; 0-RTT: расследование — ни один клиент не шлёт early data, 425-ветка покрыта синтетической пробой (`interop/early-data-e2e.sh`), реальный транспорт early data — бэклог P7. Приёмка фазы: ctest 38/38 release+asan (`detect_leaks=1`), матрица 25/25 против демона. **Остаток P6: только security-аудит (R2) — на замороженном коде по решению владельца проекта** | 0 крашей за 24ч fuzz; аудит пройден. P6.1: 65M execs; P6.2: +1.1M; P6.3: +2.4M stateful, 1 находка (починена); valgrind: 0 our-code ошибок на юнитах |
| P6.5 | Продуктовый сервер + авторизация (добавлено 2026-10-05 из сверки «как далеко до прод-сервера») | Из `s3core`+`ssh3/` собрать бинарник **`ssh3-server`** (аналог `cmd/ssh3-server`, §3 — сейчас сервер живёт в интероп-харнесе `s3interop_server`): CLI+env-конфиг (паритет флагов Go-форка), пути ключей/сертификатов, journald-дружелюбное логирование, **SIGTERM-drain** (финиш активных каналов, настраиваемый дренаж — паритет Go `SSH3_SHUTDOWN_DRAIN`), гигиена демона. **Авторизация**: проводка серверной pubkey/JWT-верификации — клиент уже подписывает JWT, на сервере есть заготовки (`s3_ssh3_auth_authorized_keys_next`, Basic-decode, credential-file check); пароль есть; **OIDC включён в скоуп решением владельца проекта 2026-10-05** («нужный функционал, необходимо сделать»): эталон форка — `auth/oidc/openid_connect.go` (клиентский флоу: issuer URL, PKCE, nonce; токен от внешнего поставщика личности) + vendored `coreos/go-oidc` на серверной проверке подписи поставщика; в C-порте — JWKS-фETCH/кэш, проверка id_token, обновление/ротация ключей поставщика, CLI-флаги клиента. Параллелится субагентами (демон / auth-проводка / OIDC — независимые ветки) | демон (`ssh3-server`) проходит полную интероп-матрицу 25/25 (сейчас матрица гоняет харнес); pubkey-логин e2e с Go- и C-клиентами (authorized_keys); OIDC-вход e2e через тестового провайдера (контейнерный Keycloak или mock-issuer); SIGTERM завершает с дренажом активных каналов — тест; логи видны в journald под systemd run. **Закрыта 2026-10-05 ночью — одна сессия, четыре субагентские ветки** (S демон `bdfc2ed`, O OIDC `8693acf`, A auth `f8c62ac`, I daemon-auth `07ee966`; merges `0bc067c`+`c5aa32a`+`b637cbc`+`9a42207`): демон `ssh3-server` из s3core (CLI/env: `-l/-c/-k/-P/-H/-K/-L/-V` + `--oidc-issuer/--oidc-audience` + `SSH3_LOG_LEVEL/SSH3_LOG_FILE/SSH3_SHUTDOWN_DRAIN`); SIGTERM-drain двухфазный (drain → flush-grace → форс-close, e2e 9/9); auth-цепочка **Basic → Bearer-JWT → OIDC** (authorized_keys c %u и traversal-guard, клэймы форка: jti=TLS-exporter «EXPORTER-SSH3», client_id="ssh3-"+user, exp; OIDC: RS256/ES256, discovery, JWKS-кэш с ротацией kid, nonce=exporter, bootstrap до accept-лупа с fail-fast). Приёмка: **матрица 25/25 против демона**, pubkey e2e с настоящим Go-клиентом (ed25519 + негативы), OIDC e2e через mock-issuer (позитив + tamper/expiry/nonce), ctest **38/38** release+asan, clang-format чисто. Попутно: 3 инфра-бага харнеса (auth-буфер 256→4096, `server:`-заголовок 200 без которого падает настоящий Go-клиент, RSA-импорт через OSSL_PARAM_BLD), varlen-секция HEADERS. Backlog: блокирующий kid-refetch в event loop, TTL JWKS-кэша, C-клиент не подписывает JWT (pubkey с C-клиента — следующая волна), RSA e2e не прогнан, остальные флаги форка (-url-path/-gateway-ports/-max-unauth-*) не перенесены; systemd-юнит — P7 |
| P7 | Пакетирование | deb/rpm/apk (packaging/), OpenWrt ipk (целевой стек владельца), systemd units (`ssh3-server.socket` на UDP — socket-активация), man-страницы, README en/ru (R6), контрольные бенчи C vs Go vs OpenSSH по методике R3. Пакетуется продукт фазы P6.5 (`ssh3-server`). **Закрыта 2026-10-06 (3 субагентские ветки + интеграция: `c5b8e86` пакеты, `243a5fb`+`91e64dd`+`b21f8fa` юниты/доки, `930b1de` бенч, `00015d1` интеграция)**: packaging/ — build.sh собирает deb (ставится/удаляется локально), rpm-спека с авто-Requires `OPENSSL_3.5.0`, apk APKv2 (структура валидна), OpenWrt Makefile — заготовка под SDK; целевой стек Debian 13/Alpine 3.22 (OpenSSL 3.5), Fedora/Ubuntu 24.04 — нет; socket-активация в демоне (sd_listen_fds, fd 3, guards SOCK_DGRAM/AF_INET, exit 1 при чужом fd) — проверена живьём на systemd 255 (сервис поднимается по первому пакету, ноль capability); юниты **`ssh3-c-server.{socket,service}`** — переименованы на интеграции из-за файл-конфликта с установленным пакетом `ssh3-go` (принцип сосуществования P8), полный hardening легален благодаря активации; man `ssh3-server.8` (mdoc, man ⊇ usage); README en/ru; бенч `docs/BENCH-P7-2026-10-06.md` (R3, раунды по кругу, медианы ×7): **cold exec C 62.9 ms vs Go 202.8 / OpenSSH 232.1 (×3.2–3.7)**; mux warm exec Go 9.4 / OpenSSH 14.1 / C 55.8; CPU демона 0.7%; **бенч вскрыл 3 дефекта клиентского пути C** — порча данных sftp put/get на больших файлах (+64 KiB/дублирование, sha-гейт отбраковывает 28/28), незавершающийся вердикт put, ControlMaster падает после 15 сессий (похоже на непополнение MAX_STREAMS) — **волна качества P7.1, приоритет №1. Волна P7.1 закрыта (2026-10-06, `13e8718` CM-ретайр + `6f51119` sftp, запушено)**: (1) CM-фейл после 15 сессий — root cause: ретайр-механизм (`close_stream` → MAX_STREAMS) не запускался, т.к. мастер и сервер звали сырой `shutdown_stream` вместо `s3_close_connection` (cleanup → RDWR + close_stream); юнит-e2e ретайра (кредит 16→35, MAX_STREAMS 16→36), **300/300 mux-сессий**; остаток mux-латентности (~50 мс) — тик помпы сессии харнеса (polling → event-driven — отдельная задача). (2) sftp порча/вердикт/throughput — root cause: одно-запросный пайплайн с фазовыми переключениями при недренированных ответах + INIT раньше OPEN на проводе; ядро переписано на окно 32 inflight (курсоры emit_off/offset, кольцо длин, пин expect_id, drain-семантика фаз), stream-кредит 16 КиБ → 1 МиБ, насос → 2 мс парковка + write-readiness; 536 строк юнит-тестов + `interop/sftp-bigfile-repro.sh`; **512 МиБ byte-exact ×6 (put и get), throughput 56–137 MB/s** (было ~0.2; Go sftp 17–24 перекрыт в 3–7×). (3) Обнаружен pre-existing: сценарий 17 матрицы (C-клиент → Go-harness sftp) — quic-go отдаёт ~2.83/3.15 МиБ и молчит при неисчерпанном flow-control — движковый QUIC-интероп, бэклог P8-волны | пакет deb собирается, ставится/удаляется на живом systemd (roundtrip OK, юнит enabled); rpm/apk — структура валидна, установка на целевых дистрибутивах ждёт тест-хостов (Debian 13 VM / Alpine / OpenWrt SDK); бенч-отчёт в docs/ |
| P7.2 | Волна качества 2 (добавлено 2026-10-06 после P7.1) | (1) сценарий 17 матрицы; (2) сессионная помпа → event-driven; (3) exit-пути демона/cm-master. **Закрыта 2026-10-07 (3 субагентские ветки: `15fc117` s17, `f92b267` exit-paths, `e3e3fcd` pump; merges `5ec617e`+`4cc736f`; запушено до `ea7ca2d`)**: (1) сценарий 17 — root cause **не flow-control**: sftp short reads — READ-трейны по фикс. 32 768 против диалектных серверов, режущих ответы до peerMax−512; фикс: read-bound `maxPacket−512`, короткий ответ = честный `FX_FAILURE`; (2) помпа — 50 мс тик удалён из обеих копий, ядро в `s3_ssh3_session_srv` (watch-коннекты из freelist, io-синки, verdict-watchdog только на EOF-хвост); попутно закрыты гонки раннего вердикта против attach слейва (3 дыры, gdb-подтверждение) и сон drain'а в epoll мимо дедлайна (одноразовый drain-таймер); (3) exit-пути — epoll `done()`, `s3_event_ctx_shutdown()`, quic force-tail в shutdown демона, общий teardown форс-закрытого клиента (16 `exit(1)` мимо очистки). Приёмка: **матрица 25/25 ×4+ (сценарий 17 PASS), mux warm exec 13.4 мс медиана (было ~58.5, цель ≤15), 300/300 mux-сессий, valgrind 0/0/0** (drain graceful/force-close, оба клиента, cm-master stop, event ctx pool); ctest 38/38 release+asan. Остаток by-design: interop-харнес-сервер без SIGTERM-обработчика (продуктовый демон 0/0) — кандидат в backlog | матрица 25/25 ×4+; mux ≤15 мс; valgrind 0/0/0 на всех e2e-сценариях |
| P7.4 | Security-parity волна (добавлено 2026-10-07 после аудита Go-форка 0.1.27) | Апстрим `nagual2/ssh3-go` выпустил 0.1.27: аудит v0.1.26 (базы нашего порта) `docs/SECURITY_AUDIT_2026-10-06.md` (F-01…F-13) + 6 фиксов. Сверка показала: F-01/F-02/F-08/F-09 C-порту не страшны по конструкции (парсеры без аллокаций по peer-длине, без panic), deps-находки (F-07/F-10/F-11) неприменимы; применимы F-04/F-03+F-06/F-05 + хвост F-01. **Закрыта 2026-10-07 (3 субагентские ветки: `f05db4f` jail, `817e9ce` caps, `3c6c7ec`+`341173a` policy; merges `281fb4c`+`9b2200a`, ре-слив `d94ef78` с фиксом `1125167`)**: (1) **F-04** — sftp jail переведён на sshd-модель: по умолчанию (euid==0) fork-ребёнок на канал: initgroups→chroot(home сессийного юзера)→setgid/setuid до первого open, обслуживание поверх stdio-насоса (pipe'ы в event loop по образцу fwd_fd), отказ при group/world-writable джейле, fail-closed при неудаче chroot; jail = home **аутентифицированного** юзера (было — home демона!), `-H` override сохранён; `--sftp-jail chroot\|lexical` / `SSH3_SFTP_JAIL`, непривилегированный запуск фолдится в лексический (исторический, symlink-проницаемый — осознанный opt-in, задокументирован в man); движок получил special-case `home="/"`. (2) **F-03+F-06** — DoS-гарды `s3_ssh3_dos_guard`: unauth-conversation cap (слот берётся после версионной проверки, ДО user lookup/файлов/крипты; release безусловен с вердиктом; перелимит → 503; 0 = kill-switch), password lockout (book только реальным юзерам — анти user-enumeration, locked → 429 до чтения passfile, success clear, окно с ленивым expiry); `--max-unauth-conversations` (100) / `--max-password-failures` (10) / `--password-lockout-seconds` (60) + `SSH3_*`. (3) **F-05** — `s3_ssh3_forward_policy`: `--permit-open` / `SSH3_PERMIT_OPEN`, семантика PermitOpen (записи host:port, `*`/`*.suffix`/порт-wildcards, `!`-negation бьёт всегда, пустой = unrestricted), матч по каноническому литералу цели, отказ канала до `socket()` с маркерами `INTEROP-FWD-*-DENIED`, bracket-IPv6 как расширение (Go-спека IPv6 не выражает); bad spec → демон не стартует. (4) **хвост F-01** — канал с peer `max_packet_size` > 16 МиБ отказан (`S3_SSH3_CHANNEL_MAX_PACKET_LIMIT`, курсор не тронут). **Регрессия волны и её корень**: jail-диф сдвинул fd-раскладку, и стрельнула мина P7.3 — connection-fork живёт с закрытым fd 0, `openpty` отдавал мастер на fd 0,_child'овский `close(master)` после `dup2(slave,0/1/2)` убивал слейв → shell со стертой stdio молча уходил в exit 0 (setuid-e2e pty-нога). Фикс `1125167`: мастер поднимается `fcntl(F_DUPFD, 3)` при открытии + guarded close в ребёнке (по образцу pipe-ветки), регресс-тест с вакантными stdio-слотами. **Фикс закрыл и последний хвост P7.3 (pty127): реальный Go-клиент 0.1.26, интерактивная pty-сессия под root-демоном `--run-as-user on` — зелёная (стенд `temp/p73-pty/pty127-retest2.sh`), P7.3 полностью закрыта.** Нюанс паритета: Go-клиент с голым операндом `user@host:port` диалит путь `/` и получает наш 400 — интерактивный операнд требует `/ssh3-term` (проверить при миграции WSL, как подключается Pilot). Попутно: e2e permit-open получил поллинг порта (холодный drvfs-старт обгонял одношаговое чтение). Приёмка на слитой main: **ctest 41/41 release+asan, матрица 25/25, все 4 security-e2e зелёные** (setuid ×3, dos 19/19, permit-open ×3, sftp-jail), clang-format чисто | ctest 41/41 (release+asan); матрица 25/25; setuid/dos/permit-open/sftp-jail e2e PASS |
| P7.5 | Security-parity pass 2 (S2) — закрыта 2026-10-09 (`de88222` волна A + `3f25754` волна B + docs; WSL-клон `~/git/ssh3-c`, транспорт `win`, воркфлоу `docs/wsl-workflow.md`) | Pass-2 аудит Go-форка 0.1.28 (`docs/SECURITY_AUDIT_SERVER_PASS2_2026-10-07.md`, фиксы апстрима `73aecac`) отображён на C-порт по протоколу P7.4. **S2-01**: границы приёмных буферов — канал: локальный advertised maxPacket + 1 КиБ (`S3_SRV_CHANNEL_BUF_MAX`), h3-запрос 64 КиБ (`S3_SRV_H3_BUF_MAX`), переполнение без валидного сообщения → cancel «channel buffer overgrown»; peer maxPacketSize приложением отбрасывается, исходящие кадры ограничены локальной константой 30000 — кламп Go эквивалентен конструкцией; клиентские буферы харнеса ограничены (h3 response 64 КиБ, читатели каналов 64 КиБ, CM run 64 КиБ, накопитель session output 8 МиБ). **S2-03**: таблица ролей — сервер отказывает клиент-открытые forwarded-tcp/udp ДО 91-подтверждения (`CHROLE-FORWARDED-DENIED`), channel-request'ы отвечаются только на «session»-каналах (снапшот `is_session` на open). **S2-02**: бюджет sftp-каналов на аутентифицированного юзера `--max-sftp-sessions-per-user` (16, 0 = безлимит, `SSH3_MAX_SFTP_SESSIONS_PER_USER`), слот на жизнь канала, отказ до форка (`SFTP-SRV-CAP-DENIED`), CONNECT без юзера — свой счётчик; карта сессий N/A (кросс-сессионной карты в C нет), канальный бюджет = фиксированная таблица 64 с отказом переполнения. **S2-06**: `--max-connections` (0 = безлимит, `SSH3_MAX_CONNECTIONS`, `CONN-CAP-DENIED`, финализация ПОСЛЕ `s3_quic_run` по образцу drain-ветки — ранняя версия с отказом до run давала segfault, инцидент волны) + `--handshake-timeout-ms` (30000, `SSH3_HANDSHAKE_TIMEOUT_MS`); idle уже был `-i`, MAX_STREAMS 16/16 ужесточает дефолт quic-go (100/100). **S2-04** N/A — reverse-forward биндов в C нет, гейтить нечего; **S2-05** N/A/покрыто — паник-модели нет, смерть sftp-ребёнка даёт чистый teardown (EOF пайпа → free), непривилегированный запуск фолдится in-process (P7.4); **S2-07** покрыто векторами varint P6.2 (граничные значения всех классов длин; паник-путей в C-энкодере нет — контракт «биты ≥2^62 молча теряются» задокументирован, коллеры ограничены). Инструмент проб: `S3INTEROP_BAD_CHANNEL` в харнес-клиенте (forwarded-tcp/udp, overgrow — 94-кадр с заявкой 4 ГиБ; граб волны: 94 кодируется `{0x40,0x5e}` — одиночный `0x5e`/`0x80…` читается форм-маркером как 7872/6209536), e2e `interop/security-pass2-e2e.sh` (4 ноги: роли, граница буфера, кап коннектов, sftp-бюджет) | ctest 41/41 (release+asan); матрица 25/25 (1 флейк первого прогона — по форме известный «64K», два зелёных повтора); bigfile byte-exact; dos/permit-open/sftp-jail/setuid e2e PASS; PASS2-E2E OK; clang-format чисто |
| P7.6 | Security-parity pass 3 (P3) — закрыта 2026-10-09 (`1c325f9` проба+e2e + `7f5057e` фикс; WSL-клон, транспорт win) | Pass-3 аудит Go-форка (v0.1.29, `docs/SECURITY_AUDIT_PASS3_2026-10-09.md` — верификация фиксов pass-2) отображён на C-порт по протоколу P7.4/P7.5. **P3-03** — единственная кодовая находка: роль-таблица S2-03 была негативным списком (отказывали только forwarded-*), неизвестный тип канала проваливался в accept — 91 + tracked-слот на канал, который сервер не собирался обслуживать; серверный open теперь allow-list {session, direct-tcp, direct-udp, sftp}, отказ до 91 (`CHROLE-UNKNOWN-DENIED`); клиентская сторона уже была allow-list (от сервера принимается только agent-connection). Проба `S3INTEROP_BAD_CHANNEL=raw:<type>` в харнес-клиенте + e2e `interop/security-pass3-e2e.sh` (неизвестный тип умирает без 91 + санити-нога session против переблокировки), red→green. **P3-01** N/A по конструкции: слот канала освобождается в cancel→free, sftp-бюджет умирает с каналом (`channel_free`), карты сессий в C нет; **P3-02** N/A: peer maxPacketSize в арифметике не участвует (outbound-чанки от локальной константы 30000, `chunk_size` → 0 при ≤ overhead, клиентский guard ≤ RESERVE); **P3-04** уже верно в C: бюджет берётся до jail-ветки (`s3_srv_sftp_start`), непривилегированная WSL-нога pass2-e2e покрывает in-process путь; **P3-05** N/A (сессия = канал: стрим мёртв — поздний сигнал не придёт); **P3-06** N/A (пайплайн c4aea26 — Go-клиент; C-клиент свой с P7.1). Остаток pass-3 (амплификация «бюджет×коннекции») парирован конструкцией: MAX_STREAMS 16/16 на коннекцию + `--max-connections` | ctest 41/41 (release+asan); матрица 25/25 (INTEROP-MATRIX OK); PASS2-E2E OK; PASS3-E2E OK; clang-format чисто |
| P8 | Путь в базовые системы (долгий горизонт) | **(0) Спека — документ проекта (rev nagual2/1)**: решение владельца 2026-10-16 — апстрим francoismichel/ssh3 мёртв и не оживёт, стандартизация через апстрим не планируется. Пишем спеку «SSH3 wire protocol, rev nagual2/1»: остов — публичный текст истёкшего draft-michel-remote-terminal-http3-00 (с атрибуцией), выверка каждого пункта по живому коду двух реализаций (nagual2/ssh3-go 0.1.35 + ssh3-c), наши wire-надбавки из `docs/P4-WIRE.md` (DATAGRAM RFC 9221, reverse-forward, задокументированные расхождения типа v4-mapped target), базовый h3/CONNECT-слой — дописать. Легитимность для дистрибутивов: спека-документ + две независимые живые реализации + интероп-матрица + fuzzing. Фиксация версии в User-Agent/Server уже в коде (P3). **Статус 2026-10-16: draft 1 написан** (`docs/SPEC-wire.md`, 14 секций; выверка по живому коду завершена — два субагента по обоим репо + точечные greps); остаток этапа — вычитка и зеркальная строка в README форка. **Статус 2026-10-18: этап (0) закрыт** — вычитка ×3 (ru/en/de: §8 STOP_SENDING-42 только у форка / C не шлёт, §10-13 парольный дефолт и root-гейт, смешанная раскладка), зеркальная строка rev nagual2/1 в README форка ×3 (коммит `58e418d` форка). **(1) Совместимость запуска — drop-in замена (решение Пилота 2026-10-17; канон уточнён тем же числом — при совпадении функционала ключи запуска соответствуют ssh2/OpenSSH, ssh(1)/sshd(8))**: цель — один пакет заменяет другой (например, при закрытии уязвимости) без перенастройки сторонних программ, работающих через ssh3; бинарики — одинаковые имена (`ssh3`, `ssh3-server`). **Статус 2026-10-17**: упаковочная часть закрыта (`a3df83e` — юниты `ssh3-server.*` вместо `ssh3-c-server.*` при Conflicts, `Provides`/`Conflicts`/`Replaces` против ssh3-go в deb/rpm/apk, зеркальная строка в README×3, синхрон man/postinst/build.sh); сверка ключей сделана — матрица отклонений обоих проектов от ssh(1)/sshd(8) в `docs/CLI-COMPAT.md`; приведение ключей — открыто, волнами: **(1a) занятые ключи** (чужая семантика, скрипт ssh2 ломается молча) — C: `-J` (трансфер → jump), `-e` (slave-CM → escape), `-l` (уровень лога → логин), `-X` (агент → X11/изъять, агенту канонный `-A`), сервер `-h` (help → host key); Go: `-f` (передача → background/изъять); по каждому — решение Пилота; **(1b) добор отсутствующих ssh2-ключей** — C: `-D`, `-N`, `-s`, `-t`/`-T`, `-F`, `-p`, `-A`, `-q`, `-4/-6` + ssh2-ключи `-o` (ForwardAgent, Port, User, IdentityFile, LocalForward, RemoteForward, DynamicForward, ProxyJump, EscapeChar); Go: `-i`, `-V`, `-M`, `-S`, `-q`, `-4/-6` + ключи `-o`; **(1c) формы уже имеющихся** — `-L`/`-R` к ssh2-синтаксису (udp — расширение поверх базовой формы), порт сервера `-p`-алиасом (адрес остаётся проектным), host key `-h`, ctl `-S`/`-o Control*`; Go переходит на ssh2-имена (`-i/-V/-A/-J/-L` вместо `-privkey/-version/-forward-agent/-proxy-jump/-forward-tcp|udp`; сервер `-h`/`-p`), старые формы — deprecated-алиасы (живые установки форка); SSH3-специфика без ssh2-аналога (`-url-path`, TLS-пара, OIDC, `-K`/`-P`/`-H`, QUIC-окна, `--run-as-user`) — паритет не требуется; пункты Go-стороны — `CTO_TASK.md` §7c форка. **Статус 2026-10-18: волны (1a)–(1c) ssh3-c закрыты** (ветки `feat/cli-compat-*`, merges `5e43ba8`+`44d1947`): клиент — занятые разведены (`-l` логин / `--log-level`, `-e` escape с процессором `~.`/`~^Z`, `-A` агент / `-X` deprecated, `-J` jump однохоповый из харнеса, трансфер → `--sftp`/`-s sftp` с deprecated-головой `put:`/`get:` на `-J`, `-S` контрол-мастер / `-U`-путь deprecated), добор `-p -N -n -t/-tt/-T -F (ssh-config-подмножество, дефолт ~/.ssh/config) -D (socks4/5) -q -4/-6` + `-o`-переменные канона (ForwardAgent…ControlPersist; persist — warn-only, механики нет); `-L` канон (`udp://` расширение, `tcp://` deprecated), `-R` канон-подмножество; сервер — `-h` host key (help → `--help`), `-p` алиас (введён дефолт-слушатель `[::]:443`), `-o` PermitOpen/PermitListen/GatewayPorts/MaxStartups(плоский)/AuthorizedKeysFile(`%u`,`%h`)/ChrootDirectory; man/usage/packaging-deb синхрон. Приёмка: ctest **42/42** release+asan на слитой main, e2e `cli-compat-e2e.sh` (17 ног) + `cli-compat-srv-e2e.sh` (20) + s3cm/product-reverse/client-opt/idle-close/proxyjump зелёные, clang-format чисто. Лакуны: jump — один хоп (цепочка — clean error), ControlPersist без механики, `-f` background — будущий инкремент. **Статус 2026-10-18: (1d) закрыта** (ветка `feat/p8-1d-1e`, merge `9d761d9`): idle → 24h обе стороны (дефолт-выбор «большой дефолт»; зонды в духе ClientAlive/ServerAlive — будущий инкремент), handshake 30с → 120с (LoginGraceTime), client setup → канон «не задан» (дедлайн разоружён; ноль движком не принимается — conf несёт 24h, `S3_CLI_HS_CONF_TIMEOUT`), кап reverse C 0 → 10 (зеркало форка; юзер-кап поднят перед conversation-константой — без этого дефолт ненаблюдаем, инварианты S2-04 сохранены). **(1e) закрыта тем же merge**: `password_enabled`+`password_system` → дефолт on (opt-out `--enable-password-login off|false|0` / `SSH3_ENABLE_PASSWORD_LOGIN=0`, Go-зеркало; авто-opt-in system→login убран — явный off побеждает), root-гейт prohibit-password захардкожен (зеркало `server_auth/root_gate.go` форка: отказ внутри Basic-вердикта до booking, startup INFO, root по ключу/JWT не затронут). Приёмка: ctest 42/42 release+asan, e2e `p8-defaults-e2e.sh` (root-гейт / кап 10→20 / idle 24h) + обновлённые password-system/dos/gateway-ports/daemon-drain/cli-compat-srv/pubkey зелёные; хвосты: нога idle флаппует кластерами (тихая сессия отваливается вне idle-таймера, ~50% сериями — отдельная охота), pre-existing post-EOF spin клиента (TERM не читается, реп только SIGKILL) — кандидаты следующих волн. **(1d) поведенческие таймауты и капы — к ssh2-канону (решение Пилота 2026-10-17; матрица дефолтов из сверки 2026-10-17)**: таймауты — самая заметная группа расхождений с ssh2, канон «не рвать простой»: idle timeout — ssh2 ∞ (`ClientAliveInterval=0`/`ServerAliveInterval=0`, зонды — opt-in), Go 30 с (`-max-idle-timeout`/`SSH3_MAX_IDLE_TIMEOUT`; quic-go не принимает 0 — ноль замещается его дефолтом 30 с), C 60 с (`-i idle_ms`) → привести к канону: большой дефолт (порядка суток) **или** keepalive-зонды в духе `ClientAliveInterval`/`ServerAliveInterval` (интервал + счётчик, разрыв после CountMax пропущенных зондов); handshake timeout — `LoginGraceTime` 120 с против Go 5 с (дефолт quic-go) / C 30 с (`s3_srv_hs_ms`); клиентский setup timeout — `ConnectTimeout` (не задан) против Go 5 с / C 30 с (`S3_CLI_SETUP_TIMEOUT`). Кап reverse-форвардов: Go `-max-reverse-forwards` = 10 на юзера против C `0` (без капа; пер-конверсационный бюджет 10) — чей дефолт канон, решает Пилот, затем выровнять оба проекта (sshd-эквивалента нет — PermitListen только фильтрует бинды). Оба пункта на Go-стороне — дописаны в `CTO_TASK.md` §7c форка (строки 11–12). **(1e) парольный дефолт — sshd-канону (решение Пилота 2026-10-17: «как в ssh2», постура A)**: дефолт в духе `PasswordAuthentication yes` — на билдах с собранным парольным бэкендом пароль системного аккаунта работает из коробки (Go 0.1.35 уже так: `enablePasswordLogin=true`; C переводится с opt-in на дефолт-yes там, где бэкенд собран); вместе с этим — sshd-пара `PermitRootLogin prohibit-password`: root по паролю запрещён всегда, root по ключу разрешён (в обоих проектах root-гейта сейчас нет — добавить); брутфорс-барьер остаётся (`-max-password-failures` 10 / `-password-lockout-seconds` 60, оба совпадают); env-шаблон deb (`packaging/ssh3-server.env` форка) в репо верен — деплой-копия на целевом хосте приведена к нему 2026-10-17. Go-сторона — `CTO_TASK.md` §7c (строка 13). **(2) Пакеты в дистрибутивы** (packaging/ готов с P7): **Статус 2026-10-18 (Debian, ветка `pkg/debian-rfs`, `566b109`+`b982659`)**: source package собран — `packaging/debian/` (quilt 3.0, `ssh3-c 0.3.0-1`, debhelper 13, системный `libssl3t64 (>= 3.5)` вместо бандла, hardening `+all`, socket enabled/service static, env-conffile, postrm удаляет сервис-аккаунт на purge; локальный build.sh-вариант с бандлом не тронут — README §«Debian source package»); lintian 0E/0W (overrides: ITP-bug, groff-артефакт man-страницы); циклы зелёные — чистый контейнер trixie (install/configure/purge, юзер уходит на purge) и тест-VM `debian13-dev` (Hyper-V, Debian 13.7, `the debian13 test VM address (scrubbed)`, создана по решению Пилота «VM+WSL совместимы»; rollback: `Stop-VM; Remove-VM; Remove-Item C:\Git\VMs\debian13-dev -Recurse`): socket enabled+active, сервис socket-triggered, реальная сессия WSL-клиентом с Basic-паролем системного аккаунта (дефолт 1e) exit 0, purge→reinstall. Артефакты: `temp/debian-pkg/`. До mentors-upload остались: GPG-подпись `.changes`, `Closes:` ITP-bug в changelog, RFS-заявка. CI: `.github/workflows/debian-package.yml` — trixie-контейнер собирает source+binary, lintian `--fail-on error` как гейт, артефакты в upload (ран зелёный `39127326238`); ловушка исполнена: orig именуется upstream-версией без дебиан-ревизии (`ssh3-c_0.3.0.orig.tar.gz`), иначе dpkg-source не находит тарбол. Debian — RFS-подача через ментора (copyright/dep5, lintian-чистота, NEW-очередь; целевой стек Debian 13 совместим — первый кандидат); Fedora — review-заявка (rpm-спека есть; в целевом стеке Fedora нет OpenSSL 3.5 → решение на момент подачи: subpackage OpenSSL или ждать репозитарный 3.5); Alpine — aports MR (abuild, musl-сборка: проверить getpwnam/shadow-ветки и crypt_r); OpenWrt ipk — довести заготовку Makefile до install-able через SDK (целевой стек владельца). Для каждого — реальный цикл установка/удаление на тест-хосте (Debian 13 VM, Alpine 3.22 контейнер, OpenWrt sandbox) и CI-матрица сборки (docker-образы). **(3) Сосуществование** (переработано решением Пилота 2026-10-17): с OpenSSH — ssh3 отдельный пакет, не замена; с ssh3-go — взаимозаменяемость через этап (1): один пакет заменяет другой, а не соседствует; контрольная матрица совместной установки с OpenSSH + документация в README/man. **Статус 2026-10-30: закрыт** — `docs/COEXISTENCE.md` (ru/en/de): принцип (OpenSSH рядом, go-пары — замена), состав пакетов (deb/rpm/apk), матрица 7 сценариев с гарантирующими декларациями, контрольная процедура (7 проверок deb + rpm/apk-хвост); зеркала — README ×3 (строка таблицы документов + отсылка в «Совместимость запуска»), `man/ssh3-server.8` SEE ALSO. **(4) Security-контакты**: после R2-аудита (замороженный код, решение владельца) — SECURITY.md, приватные раскрытия, окно фикса, CVE-процедура через security-команды дистрибутивов (штатный шаг review). **Статус 2026-10-30: закрыт** — `SECURITY.md` (корень, EN): канал — GitHub private vulnerability reporting, ack ≤5 р.д., статусы ≤14 дней, окно раскрытия 90 дней, CVE через GitHub CNA до архивного включения и security-команды дистрибутивов после; scope/out-of-scope (бандл-пара libssl3t64 — апстрим OpenSSL/Debian), known limitations (пакеты не подписаны). **Аудит PR #1 (2026-10-17, wire-путь до auth)**: находки закрыты 2026-10-18 (ветка `fix/security-audit-1`, merge `e4b45e7`) — F-1 пол `MIN_PACKET_SIZE 4096` + клампы в parse_header/chunk_size (зеркало `minPeerMaxPacketSize` форка), I-1 length-exact контракт + pin, I-2 `s3_ssh3_env_admit` (единый allow-list гейт, враждебный корпус LD_*/BASH_ENV/GLIBC_TUNABLES в юнит-тестах), I-3 верифицирован (бюджет S2-02 до форка, маркер в e2e); секция §8 в отчёте; ctest 42/42 ×2, fuzz_wire 5.6M + fuzz_message 2.2M прогонов ноль, e2e s3cm/cli-compat/security-pass2 зелёные; покрытие §6 отчёта (h3/QPACK, QUIC-слой, JWT/OIDC) — объём R2 на замороженном коде. Порядок (приоритизация Пилота 2026-10-17): (0) → (1) совместимость → (2) пакеты по одному дистрибутиву параллельно с (3); (4) после R2; открытые пункты §8 (№4 OIDC, №6 0-RTT, хвост №7) — заморожены до закрытия P8 | пакет принят/в ревью хотя бы в одном крупном дистрибутиве |
| P9 | **Клиент под Windows — ЗАКРЫТА 2026-10-13 (разморожена Пилотом 2026-10-10; язык C17 и модель порта по образцу nginx-win32 зафиксированы — §2, скилл `c-win32`; параллельный трек поверх готовых слоёв)** | Продуктовый клиент `ssh3` для Windows поверх готовых модулей (`session_cli`, `sftp_cli`, forward-инициаторы, S3CM, auth): (0) пре-реквизит — продуктовый CLI-каркас (сейчас клиентская логика живёт в интероп-харнесе `s3interop_client`); (1) порт os-слоя: event loop epoll→IOCP/select+winsock, agent/CM-сокеты UDS→named pipes, termios→console API (pty raw/resize, escape-последовательности), пути ключей/known_hosts под `%USERPROFILE%\.ssh3`, сигнальная модель → windows-события; (2) сборочный пресет (clang-cl/mingw) + CI; (3) интерактивная сессия, sftp, forwards против C- и Go-серверов. Штатный клиент на Windows до разморозки — Go (`ssh3.exe` форка). Связь: R4 (wintun VPN-клиент, ssh3vpn — внутренний проект) строится поверх этого слоя. **Волна 1 закрыта (2026-10-10)**: `src/os/win/` — errno (`S3_E*`→Win-коды, strerror через FormatMessage), WSASocketW-шим, FIONBIO-nonblocking, sock_ntop, WSAStartup (`s3_os_init`); швы переносимого слоя под `S3_WIN32`: s3_base (типы fd/err; windows.h включается ДО CR/LF — winnt.h использует CR как идентификатор, порядок ngx_win32_config.h), s3_connection (winsock-инклуды), s3_log (`_write`/io.h), s3_palloc (pagesize из GetSystemInfo, memalign = malloc — модель ngx_win32); CMake WIN32-плацдарм (core + codecs + os/win, ws2_32; event/quic/h3_uni — волна 2) + пресет `windows-core` (mingw-w64 кросс из WSL, Ninja, `-static`; .exe гоняются ctest-ом через WSL-interop); тесты: новый `test_os_win` (errno-мэппинг, nonblocking, sock_ntop, strerror), test_log win-шов (tmpfile → именованный temp в build-дереве с «D»-флагом; errno-текст локализован — ассерт платформо-осознан), test_h3_qpack/h3_uni отложены до event-слоя. Приёмка: **ctest 20/20 windows-core, 41/41 linux-release, 41/41 linux-asan**, clang-format чисто. **Волна 2, этап A закрыт (2026-10-10)**: event-бэкенд Windows — `src/event/modules/s3_select_module.c` (level-triggered select по ngx_win32_select_module: интерес-множества + event_index со swap-remove, repair_fd_sets на WSAENOTSOCK, Sleep-фолбэк при пустых множествах, кап FD_SETSIZE=64); os/win UDP: `s3_udp_recv` (recv-цикл), `s3_udp_sendmsg_chain` (WSASendTo-цепь: склейка смежных, WSAEMSGSIZE → S3_DECLINED → поштучный фолбэк — паритет unix-семантики), `s3_udp_msg` (WSARecvFrom-шим за контрактом recvmsg); os-нейтральный `s3_udp_msg.h` в обоих os-слоях (unix: alias msghdr/iovec, win: свои типы); швы: s3_event (GetTickCount64 вместо clock_gettime), s3_connection (closesocket, fd-сравнения знаконейтральны), s3_event_udp (QUIC-ветка за `S3_HAVE_QUIC` — unix=1, win bootstrap без QUIC до этапа B); socklen_t-знаковые фиксы (mingw signed). CMake: win +6 event-источников + test_event/test_udp; unix `S3_HAVE_QUIC=1`. Приёмка этапа A: **ctest 22/22 windows-core (event+udp зелёные с первого прогона), 41/41 linux-release, 41/41 linux-asan**, clang-format чисто. **Волна 2, этап B закрыт (2026-10-10)**: QUIC/h3/ssh3-слои на mingw — CMake WIN32 +13 источников quic/h3/ssh3 + 11 тестов (33 всего), OpenSSL 3.5.9 кросс (`~/opt/openssl-3.5-mingw`, `mingw64 no-asm no-tests no-docs`; import-lib dll.a, DLL libcrypto/libssl-3-x64 в build-дереве); швы: os-нейтральный `s3_udp_msg.h`, `s3_sendmsg`→WSASendTo, winsock-init в `S3_TEST_MAIN` + `s3_test_close`, `in_addr_t`/`in_port_t` typedef (`s3_base.h` S3_WIN32), `s3_quic_output`: cmsg/GSO-пути за feature-макросами (`S3_HAVE_ADDRINFO_CMSG`/`S3_HAVE_UDP_SEGMENT`), вывод через os-нейтральный udp-слой, `socklen_t`-знаковые фиксы. **Корень падения e2e/h3_uni**: `S3_HAVE_QUIC` не был определён в WIN32-ветке CMake — `s3_event_recvmsg` компилировался без QUIC-ветки, датаграмма уходила в plain-UDP-accept с `c->buffer`=NULL, `s3_quic_run` отвечал «invalid configuration», а `s3_quic_close_connection` переинтерпретировал `c->udp` (`s3_udp_connection_t`) как `s3_quic_socket_t` → 0xC0000005 (interop RC=5, stderr-хвост терялся); фикс — `S3_HAVE_QUIC=1` в WIN32-ветке (паритет unix). Приёмка этапа B: **ctest 33/33 windows-core (test_quic_e2e: handshake+DATAGRAM+256 КиБ echo+20 ретайров, test_h3_uni — зелёные), 41/41 linux-release, 41/41 linux-asan**, clang-format чисто **Волна 3, этап A закрыт (2026-10-11)**: продуктовый CLI-клиент `ssh3.exe` — `app/ssh3_client.c` (~2.3к строк: getopt `-i/-U/-v/-L/-V/-h`, парсинг `[user@]host[:port][/path]`, дефолты 443 + `/ssh3-term`, JWT EdDSA/ES256/RS256 через `-i`, Basic через `-U`; TOFU known_hosts в `%USERPROFILE%\.ssh3\known_hosts` — формат Go-клиента, консольный вопрос, pipe-отказ, авто-accept пинов; exec и shell: ConPTY raw-mode stdin + reader-поток + ring, tick 30 мс, outbox-паркинг по окну, window-change по resize, 98→exit-код) + таргет `ssh3.exe` в WIN32-ветке CMake (`s3_ssh3_session_cli.c` в s3core). Фиксы приёмки: `_DEFAULT_SOURCE` до первого системного include (unix-сборка: `cfmakeraw` за `__USE_MISC`), pipe-shell объявляет pty-req 80x24 (RequestTTY=force — C-сервер держит bare-shell в harness echo-режиме, pty-req = wire-объявление session intent), fin-гейт по реальному stdin, а не по форме сессии. Приёмка: exec `INTEROP-CLI-OK` против C-сервера (WSL) и Go-сервера (quic-go harness session-server, `INTEROP-GO-SESSION-EXIT code=0`), JWT pubkey подтверждена сервером (`INTEROP-AUTH-OK`), shell через pipe+force-pty — реальный bash, exit-коды сквозные; **ctest 33/33 windows-core, 41/41 linux-release, 41/41 linux-asan**, clang-format чисто. **Волна 3, этап B закрыт (2026-10-11)**: фичевый паритет клиента чанками — **чанк 1 sftp (`739760c`)**: `-J put|get:local:remote` + `-r` (рекурсия), локальный файловый I/O Win32 (`CreateFileW`/`FindFirstFileW`, UTF-8→UTF-16), byte-exact 3 МиБ против C-harness и продуктового сервера (6/6); попутные фиксы этапа A: `-U user:pass` не заполнял `s3_cli_auth_value` (Basic не уходил), голый `%u` в nginx-стиль форматтере. **Чанк 2 forwards (`2ed0937`)**: `-L tcp|udp://[bind:]port/host/port` (bind по умолчанию 127.0.0.1, до 8 спек, -J и -L несовместимы), приёмка 4/4 (TCP 256 КиБ и UDP 20×1024 байт-в-байт, C-harness + продукт; echo-бэклайн в WSL, драйверы Windows-python по loopback); корневые баги: перетирание `ev->data` select-модуля индексом спеки (0xC0000005 → RC=5), TCP chan-ридер без парса фрейминга канала (переписан с аккомулятором), локальный EOF слал fin раньше парка payload (fin после слива парка). **Чанк 3 agent+CM (`3b8b31b`)**: `-X` мост канал↔локальный агент-пайп (`\\.\pipe\openssh-ssh-agent` по умолчанию, `SSH_AUTH_SOCK` если называет пайп; byte-mode, канальные 91/94 аккумулируются, reply-хвост паркуется), `-M` мастер (pipe-имя из FNV-хэша `%USERPROFILE%`, accept-поток с блокирующим `ConnectNamedPipe` + очередь хендлов, sync peek/read/write на тике 30 мс, idle-close 60 с), `-U \\.\pipe\name -e cmd` слейв (контроль-конн + stderr- и io-аттачи, stderr раньше io), `-O check|stop|exit`; приёмка **CM-ACCEPT-OK failures=0 ×2** (мастер слушает, слейв, два параллельных слейва, check под живой сессией `sessions=1`, слот освобождается после смерти слейва, стоп — мастер вышел 0); agent-приёмка: `S3CLI-AGENT-BRIDGE` + `SSH3_AGENT_PROBE_OK 1 ssh-ed25519` (stub-агент на пайпе: list+sign через мост; сервер: `INTEROP-AGENT-READY`/`INTEROP-AGENT-CONN`, exit 0). Корневые баги отладки пайпа: (1) дедлайн холодного старта — `deadline = s3_current_msec + N` при ещё не тикавших часах (0) давал мгновенный «timed out» слейва, закрывавшего пайп через ~1 мс после hello — вечный `232 (ERROR_NO_DATA)` на записи мастера был следствием; фикс `s3_time_update()` перед дедлайнами slave_run/control_op; (2) attach-чанк «ответ + хвост сессии в одном ReadFile» — строгий cli-кодек звал violation; фикс: `has_reply` приоритетнее violation (хвост остаётся в `cli.pend`), leftover аттачей + засев tin-сканера контрольного коннекта; (3) verdict-beat-bridge — мгновенный exec финализировался до attach, после bridging конны не закрывались (слейв висел без EOF); фикс close_lag-тик в `s3_cli_cm_tick`; (4) CONTROL_OP уходил без u32-префикса длины («malformed control operation») — энкод через `s3_ssh3_cm_encode_control_op`; (5) стоп-гонка reply/disconnect — вердикт мастера отложен на 4 тика (stop_lag), close_done-конна по счётчику. Приёмка этапа B: **ctest 33/33 windows-core, 41/41 linux-release, 41/41 linux-asan**, clang-format чисто | этап C: живой ConPTY-тест **PASS (2026-10-13)** — релизный ssh3.exe v0.2.0 (установлен из GitHub-release в Program Files), `-privkey` в OpenSSH-формате → JWT-pubkey против боевого сервера форка 0.1.34 (server.example.org, UDP/443, `-url-path /ssh3-term`), интерактивная shell-сессия через интернет — C-клиент ↔ Go-сервер на реальной сети; дистрибуция — release-ассет. Остаток этапа C закрыт (2026-10-13, `6bd1922`): **IOCP** — порт ngx_iocp_module на контракт `s3_event_actions` (GQCS с timeout=timer без timer-потока, один ключ `S3_IOCP_IO`, READ-kick через PostQueuedCompletionStatus, overlapped `WSARecvFrom`-шов в UDP shared-socket модели с re-arm на каждом выходе диспетча; sends синхронные в обоих бэкендах; находки волны: пост не может целиться в общие drain-буферы вызывающих — порча датаграммы в полёте, носителем стал per-event буфер 64 КиБ из пула соединения; `msg_namelen` in-out → `WSAEFAULT` при повторном посте со stale-длиной); пресет `windows-iocp`; **windows-core CI** — wine + `CMAKE_CROSSCOMPILING_EMULATOR` (binfmt на раннере не зарегистрировался), DLL OpenSSL из кэша в build-дерево; оба бэкенда тестируются в CI на каждый тег/dispatch. Приёмка этапа C: ctest **33/33 windows-core, 33/33 windows-iocp, 41/41 linux-release**, clang-format чисто. **Этап C закрыт — фаза P9 завершена (2026-10-13)** |

Порядок: P0→P8 последовательно; P6.5 (продуктовый сервер) между P6 и P7 — P7 пакует его продукт; внутри P4–P5 и P6.5 сервер и клиент/ветки двигать параллельно в одной фазе (interop требует обеих сторон). P9 (клиент под Windows) — открыта 2026-10-10 (язык и модель порта — §2), параллельный трек поверх готовых слоёв. Каждая фаза = несколько сессий; приёмка фазы фиксируется `memory_save` и дописью в этот файл (столбец статуса).

## 5. Тестирование и верификация (сквозное)

| № | Вид | Что |
|---|-----|-----|
| 1 | Юнит-тесты | каждый модуль core/ssh3; wire-векторы из Go `wire_vectors_test.go` как фикстуры |
| 2 | Sanitizers | ASan/UBSan пресет — обязателен для каждого Milestone-прогона |
| 3 | Interop | матрица направлений: C-клиент↔Go-сервер, Go-клиент↔C-сервер, C↔C; стенды S1 (WSL loopback) и S2 (выделенный Linux-хост) из методики R3 |
| 4 | Бенчмарки | методика R3: bulk/handshake/latency/CPU-RAM; сравнение против Go-форка и OpenSSH на тех же стендах |
| 5 | Fuzzing | парсеры wire/h3/QUIC — с P2 (как только появляются парсеры), непрерывно в фоне |

## 6. Риски

| № | Риск | Митигция |
|---|------|----------|
| 1 | Адаптация nginx QUIC тянет `ngx_cycle`-зависимости | послойный перенос, cycle → `s3_context`; отличия вести в docs/PORTING-nginx-quic.md |
| 2 | DATAGRAM-надбавка в P2 — наш код поверх боевого | изоляция в `quic/frames+datagram.c`, фуззинг с P2, интероп-тесты UDP-форвардинга в P3+ |
| 3 | QPACK static-only может не сработать с quic-go | запасной план — адаптация dynamic table nginx (≈готовый код) |
| 4 | OpenSSL 3.5 QUIC API молод | требование ≥3.5.8 в CMake; CI на свежем патч-релизе; резерв S3_USE_NGTCP2 (DEPS-QUIC.md) |
| 5 | Windows-порт | после P7; ConPTY, sendmsg без GSO; Linux-first |
| 6 | Спека alpha-00 нестабильна | спека — документ проекта (rev nagual2/1, P8-0); фиксировать версию протокола в User-Agent/Server, version negotiation уже в протоколе |

## 7. Статус фаз

| № | Фаза | Статус | Дата |
|---|------|--------|------|
| 1 | P0 | **готова** — core 23 файла/3.1k строк, ctest 6/6 в release+asan, 0 warnings, clang-format/tidy чисто | 2026-10-01 |
| 2 | P1 | **готова** — event loop (epoll) + таймеры + posted + UDP-псевдо-коннекции + udp_sendmsg_chain; ctest 8/8 в release+asan; GSO-бенч ×3.2–3.8 (цель ≥2.5) | 2026-10-01 |
| 3 | P2 | **D1–D4 закоммичены** (90bc3bc стримы, fbaaf7b миграция); ctest 17/17 release+asan; матрица `interop/run-quic-go.sh` 5/5 PASS; idle-timeout подтверждён (`-i`/`-hold`). **Дедлок flow-control устранён (2026-10-03)**: в `s3_quic_resend_frames` не хватало пересборки кадров `MAX_STREAM_DATA`/`STREAM` при ретрансмиссии — кадр уходил повторно со старым лимитом окна, пиер переставал его расширять, поток вставал на ~100–142 МБ. Починено по эталону nginx (`case NGX_QUIC_FT_MAX_STREAM_DATA` + освобождение `STREAM` при RESET), регресс-тест `test_max_stream_data_retransmit`. Бенч: **128 МБ — 2.1 с; 1 ГиБ — 16.5 с (C↔quic-go), 16.1 с (C↔C)** — потолок на нашей стороне, не у пиера. **MTU-discovery прорыв (2026-10-03, 0d6c17f)**: расследование cwnd/GSO показало — окно не лимитировало (in_flight < window, 289574/289585 ack'ов отсечены флагом idle), но при порте D4 в ACK-обработчике потерян вызов `s3_quic_handle_path_mtu()`: пробы никогда не подтверждались, `path->mtu` навсегда 1200, весь трафик шёл 1200-байтными пакетами (77% стенки — syscalls). Вызов восстановлен по эталону nginx + e2e-фаза DPLPMTUD (red/green). **1 ГиБ C↔C echo: 13.0–17.8 с → 4.23–4.76 с (×3.4, ~231–251 MB/s по дрейфу); паритет с OpenSSH** (та же нагрузка: 4.32/4.41/4.56 с; под strace user-CPU у нас ниже: 2.3–2.5 vs 3.6–3.8 с). Цель ≥250 MB/s — на грани, честно не закрыта (медиана дня ~237 MB/s). **Ретест `stream_buffer_size`**: 16 KiB — стабильный лучший (4.2–4.8 с); 32 KiB — бимодален (3.3/12.4/24.6 с); 64 KiB — **детлок эха 3/3** на ~660–700 МиБ (новый баг: кадр 65584 B не влезает в датаграмму ~65479 B; `split_frame` и сборка пакета сверены с nginx построчно — механизм вне сборки, подозрев: ретрансмиссия/каденция flow-control, семейная тема «гранула окна»); 1 MiB — ×2 медленнее (8 с). Датаграмма в базе ограничена буфером стрима (16432 B при MTU 65527) — буферы ≥64 KiB обещают >250 MB/s после починки детлока. **P2 закрывается после бенч-прорыва + починки детлока 64 KiB**. **Фаза закрыта с ограничением (2026-10-03)**: прорыв и паритет с OpenSSH зашиты (`0d6c17f`), дефолт (буфер 16 KiB) стабилен; детлок буферов ≥64 KiB остаётся открытым и ждёт поимки (жгуты `temp/ssh3-c/{dbg,det,stall}-wedge.sh`, протокол в EchoVault), буферы ≥64 KiB до починки не рекомендованы; попутно rbtree-ключи расширены до 64 бит (`67fd64d`), RFC 9002-сверка PTO чиста. **Детлок ≥64 KiB починен (2026-10-05, `f7641d9`+`68c6e6e`+`c329e8e`; волна A/B/C в изолированных worktrees, штаб свёл вердикты)**: три стековых бага. (1) `s3_quic_commit_send` клеймила соединение application-limited (idle), когда очередь кадров опустела к моменту коммита — а датаграмма 65 КиБ съедает весь квант записи, поэтому idle висел 1 всю передачу, cwnd не покидал ~218 КиБ, ~7 МБ/с → таймаут на ~660–700 МиБ (совпало с наблюдением P2); фикс: неотфреймленный бэклог стримов (`s3_quic_streams_pending`) трактуется как «у приложения есть данные». (2) `s3_quic_frame_sendto` (PTO-пробы, path validation) не копировал need_ack кадра в пакет и не держал минимум payload под HP-выборку (RFC 9001 5.4.2) — 3-байтовые пробы пиер молча ронял, `largest_ack` замерзал, `detect_lost` не переотправлял потерю, бэкофф PTO удваивался до минут. (3) `s3_quic_handle_max_stream_data_frame` при раннем return не флэшил байты из `qs->send`; плюс предикат остатка окна вместо `==`-грани в ACK-обработчике + регресс-тест `test_stream_ack_arms_writer` (патч волны A). Диагностика: детерминированное репро без патчей исходников `interop/wedge64k.sh` (runtime-флаги `-W`/`-L`, `f7641d9`); попутные находки: UdpRcvbufErrors=0 (теория переполнения сокетных буферов опровергнута), `path->received` шумит из-за непроинициализированного `pkt->raw->start` (без consumer-бага), `s3_rbtree_next` завершает обход NULL, не сентинелом. Приёмка: 1 ГиБ эхо 64 KiB — 6.1–6.5 с byte-exact (до фиксов — детлок 100%), 16 KiB 6.5 с (паритет), 1 MiB 10.7 с; ctest 35/35 в release+asan; clang-format на тронутых файлах, `output.c` grandfathered (363 нарушения на HEAD). Остаток: разовый флейк ~1 из 9 под back-to-back нагрузкой — **воспроизведён и ПОЧИНЕН 2026-10-05 вечером**. Охота (worktree `hunt/flake64k`): 9/9 прогонов под ambient load 2–7.7 против 1/9 на спокойной машине; картина — ползучесть 8–14 МиБ/с с полными остановками при ОТКРЫТЫХ окнах, дедлайн клиента `-t` бьёт (rc=1); 16384-арм под load 4.76 — 1 ГиБ/6с (нагрузка невинна, специфик — 65536-арм). Root cause (волна починки, worktree `fix/wakeup-64k`, `48dd74b`, merge `28f4a5a`): **не транспорт** (цепочка пробуждений ACK-path + MAX_STREAM_DATA → posted write event сверена с nginx — соответствует и будит чаще) — **O(N²) в эхо-сервере интероп-харнеса**: каждый частичный send делал memmove всего остатка хвоста; при 64к-арме квант дренажа 32 КиБ (полуоконные гранты `s3_quic_update_flow`), recv обгоняет send, хвост растёт до ~100 МиБ → каждое пробуждение = memmove ~100 МиБ → остановки на секунды (SIGALRM-watchdog: backtrace в `s3_interop_stream_write`→`memmove`). 16384-арм невиновен: кванты совпадают, хвост не растёт. Фикс: дренаж хвоста курсором на месте, компакция амортизированная; регресс-тест в `test_quic_e2e.c` (эхо 256 КиБ против окна 16 КиБ, жизнь только на posted write events, red-proof сломом источников wake). Приёмка: ctest 36/36 release+asan; idle 4.1–5.4 с; под 12 burners 8/8 rc=0 у агента (avg ~104 МиБ/с) и 4/4 rc=0 на слитой main (~80–120 МиБ/с, средняя ~89) — затык убит детерминированно, скорость под экстремальным burn'ом у планки 100 МиБ/с (тонкий запас — цена полуоконного lock-step'а flow control, семантика nginx; разгон — отдельное решение). Матрица 25/25, clang-format чисто | 2026-10-05 |
| 4 | P2-DT | **DATAGRAM переведён на zero-copy (2026-10-03)**: обработчик получал сплющенный блок — на каждую датаграмму `s3_palloc` + копирование цепочки парсера. API переведён на `s3_quic_datagram_pt(c, s3_chain_t *data)`: цепочка передаётся как есть, ни блока, ни копии. Обработчики (interop server/client, тесты) идут по ссылкам; echo на однозвенной цепочке уходит на отправку без копий. Контракт: цепочка валидна только на время вызова — она указывает на статический буфер дешифрования, как в nginx | 2026-10-03 |
| 5 | P3 | **начата 2026-10-03** — волна 1 (субагенты, параллельно): порт QPACK-таблиц и encode (`ngx_http_v3_table/encode` → `src/h3/s3_h3_table/encode`), порт парсера фреймов/стейт-машин (`ngx_http_v3_parse` → `s3_h3_parse`), H3-режимы Go-харнесса (extended CONNECT). Контракты (`s3_h3.h`, заголовки) и CMake-регистрация подготовлены штабом. **Волна 2 закрыта (2026-10-03)**: порт uni/сессии (`ngx_http_v3_uni` → `s3_h3_uni.c`: control/encoder/decoder обеих ролей, `known_streams[]`/`created_streams`, role-aware направление uni-стримов в `s3_quic_create_stream`), CONNECT-роут `/ssh3-term` + auth в сервере, extended CONNECT с `:scheme`/`:authority` в клиенте (RFC 9114 §4.4). Три bug-находки интеграции: (1) **коллизия `c->data`** — UDP-слой паркует бэклинк слушателя в `c->data` принятой коннекции, h3-сессия пишет туда же: на сервере `s3_h3_get_session()` возвращал адрес стека `main()`, `init_session` молча пропускался → «stream already created» → висячий posted-event (`qc->close`) на уничтоженном пуле → SEGV в `s3_event_process_posted`; бэклинк перенесён в `qc->listen` (поле quic-коннекции, `s3_quic_open_sockets` забирает при старте, `s3_quic_listen` читает оттуда); (2) клиент не поднимал сессию при раннем uni-стриме пиера — lazy `init_session` в stream-обработчике (симметрично серверу) + `read->active` арминг request-стрима; (3) selftest `-T` использовал длину секции (`s3_interop_h3_request_section` возвращает длину) как указатель → SEGV; плюс контракт `s3_h3_parse_headers`: последняя field-line секции приходит только с `S3_DONE`. **Волна 3 (закрытие фазы)**: переговоры версий и 0-RTT по эталону version.go/go_server — модуль `src/ssh3/s3_ssh3_version.{h,c}` (парс строки `SSH M.m impl X.Y.Z[ experimental_spec_version=V]` + вердикт IsVersionSupported: 3.0 + alpha-00, legacy francoismichel/ssh3 0.1.3–0.1.5; TDD `test_ssh3_version`, 21/21), клиент и Go-харнесс шлют `user-agent`, сервер: 403 (версия), 425 (запрос до завершения рукопожатия, RFC 8470), 400 (`:authority`/`:scheme` отсутствуют, RFC 9114 §4.4), `INTEROP-H3-REJECT code=` в stdout-протоколе; Go-харнесс получил `-bad-ua` (негативный режим) и проверку версии в h3-сервере. **Интероп: `interop/run-h3.sh` 4/4 PASS** (C→quic-go 200, quic-go→C 200, C→C 200, quic-go `-bad-ua`→C 403); ctest 21/21 в release+ASan/UBSan; clang-format, Go vet/gofmt/build чисто. **Фаза закрыта** — критерии (200 в обе стороны) и скоуп (uni, extended CONNECT, роут, 403/425) выполнены | 2026-10-04 |
| 6 | P4 | **закрыта 2026-10-04** — 4 волны: wire-слой (TDD), каналы+conversation+dgram, сессии (pty/exec/shell/signal), auth + клиентский pump; интероп 11/11 (exec/signal/exit-status C↔Go), ctest 30/30 в release+ASan/UBSan. Спека `docs/P4-WIRE.md` | 2026-10-04 |
| 7 | P5 | **волны 1–2 закрыты 2026-10-04** — волна 1: TCP/UDP форвардинг (интероп 15/15); волна 2: agent UDS + sftp (jail $HOME) + file transfer (интероп 21/21), ctest 35/35 в release+ASan/UBSan. **Волна 3a закрыта 2026-10-05**: proxy-jump (`-j`, интероп 22/22). **волна 3a закрыта 2026-10-05**: proxy-jump (`-j`, интероп 22/22); **волна 3b закрыта 2026-10-05**: ControlMaster/S3CM (`993cb14`+`8f19c37`, интероп 23/23, ctest 36/36). Фаза P5 паритета форка закрыта | 2026-10-05 |
| 8 | P6 | **закрыта** — P6.1/P6.2 (libFuzzer ×5 целей, varint-каноничность), P6.3 (stateful ×3, valgrind 0, первая находка QPACK починена); суммарно ~68M execs; R2-аудит — на замороженном коде по решению владельца | 2026-10-05 |
| 9 | P6.5 | **закрыта** — продуктовый демон `ssh3-server`, auth-цепочка Basic→Bearer-JWT→OIDC (RS256/ES256, JWKS-ротация), матрица 25/25, pubkey/OIDC e2e | 2026-10-05 |
| 10 | P7 (+P7.1–P7.6) | **закрыта** — пакеты deb/rpm/apk + OpenWrt-заготовка, systemd socket-activation, man, бенч R3 (handshake C ×3.2–3.7 быстрее обоих), волны качества (sftp 56–137 MB/s, mux 13.4 мс, 300/300 mux) и security-parity форка F-01…F-21 (jail chroot, DoS-гарды, permit-open, role-allowlist) | 2026-10-06…09 |
| 11 | P8 | **этап (0), draft 1 спеки готов 2026-10-16** — `docs/SPEC-wire.md` (rev nagual2/1): транспорт/CONNECT/версии/каналы/сообщения/запросы/датаграммы/reverse-forward/auth + таблица расхождений с draft-00; выверен по живому коду fork 0.1.35 + ssh3-c 0.3.0 (агенты + точечные greps; JWT-клеймы `sub="ssh3"`/`client_id="ssh3-<user>"` уточнены против кода). Этапы (1)–(3) — §4 (P8); **(1a)–(1c) закрыты 2026-10-18** — CLI клиента и сервера к канону ssh(1)/sshd(8) (merge `5e43ba8`+`44d1947`), ctest 42/42, e2e cli-compat ×2; **(0) вычитка спеки ×3 + README-зеркало форка и (1d)/(1e) закрыты 2026-10-18** (merge `9d761d9`: idle 24h обе стороны, handshake 120с, setup ∞, кап reverse 10, пароль on + root-гейт prohibit-password), e2e `p8-defaults` | 2026-10-16 |
| 12 | P9 | **закрыта** — Windows-клиент `ssh3.exe` (ConPTY, sftp, forwards, agent/CM на named pipes, иконка+VERSIONINFO, релиз v0.2.0, живой тест против форка 0.1.34 через интернет) + IOCP-бэкенд за `S3_USE_IOCP` + CI на оба бэкенда (wine). **Постфазная волна 2026-10-14…15**: бэклог-волны №1/2/3/5/7/9/12 + релиз v0.3.0 (`5629f9d`); фикс UAF idle-close — креш «самопроизвольно закрывшегося окна» (tick-узел в пуле соединения, `527b3f7`, red→green через `interop/idle-close-e2e.sh`); `-g` в windows-core (форензика креш-офсетов addr2line-ом). **Волна 2026-10-16**: хвост №3 — продуктовый клиент принял `-R` (`4c1a92f`, e2e `interop/product-reverse-e2e.sh`) и `-o`-опции (`4c1a92f`); серверные флаги `--gateway-ports`/`-max-reverse-forwards` (`78c4f66`); честный счёт S3_ASSERT во всех тестовых main (`c55dfe3`); SIGTERM/SIGINT-shutdown интероп-харнеса (`b56993b`); фикс закрытия fd 0 в channel free path (`cce6d85`). **Приёмка сессии 2026-10-16 (запаздывала — ночная сессия слила без suite):** ревью+ctest вскрыли hang `test_quic_e2e` — idle-close тест строил локальный env, а accept-handler читает глобальный `srv_conf` (ssl=NULL после env_done run-теста) → сервер отвергал Initial, pump-циклы блокировались в epoll_wait без таймеров (этим и «подвисали» прошлые сессии); фиксы `f07c900` (idle-close env глобальный + timer-key теста на фактические 64-битные ключи) и `946f985` (полная 12-байтная проверка v4-mapped префикса в -R match). Регресс: **ctest 42/42 linux-release, 42/42 linux-asan** | 2026-10-13…16 |

## 8. Функциональный бэклог (внесено 2026-10-13 после закрытия P9; статусы сверены с кодом 2026-10-16)

Сверка функционала с Go-форком 0.1.34 и находки P9-волн. Приоритет под целевую позицию «OpenSSH среди Linux»: сначала самодостаточность продукта (Linux-клиент, системный пароль, reverse-forwarding), затем эргономика. Пункты 6/8/11 ранее жили в бэклогах P6.3/P6.5/P7.2, остальные — новые. Волны 2026-10-14 закрыты коммитами `f964749`/`cc79e20`/`976570a`/`8d9c8d6`/`995f0f0`/`23fcb74`; релиз-контур v0.3.0 (`5629f9d`, бенч-реран `b0b4026`). Постфазный фикс клиента: UAF idle-close (`527b3f7`, red→green через `interop/idle-close-e2e.sh`). Волна 2026-10-16 (хвосты №3/7/8/10/11): коммиты `4c1a92f`/`78c4f66`/`c55dfe3`/`b56993b`, фикс fd 0 `cce6d85`; флаговые блоки слиты ветками `feat/client-opt-flags`/`feat/gateway-ports` (`78c4f66`). Приоритизация Пилота 2026-10-17: открытые пункты №4/№6/№7 (хвост) заморожены до конца P8; порядок работ — P8: (0) остаток спеки → (1) совместимость запуска → (2) пакеты.

| № | Пункт | Содержимое | Оценка |
|---|-------|-----------|--------|
| 1 | Продуктовый Linux-клиент `ssh3` | Полноценный CLI-клиент на unix-ногу: termios raw/resize (tty-хелперы `s3_ssh3_session_cli` уже были), agent/CM на UDS, таргет `ssh3` в unix-ветке CMake. До этого продукт-клиент был win-only, на Linux клиент жил только в интероп-харнесе | **ЗАКРЫТО** 2026-10-14 (f964749) |
| 2 | Системный пароль (shadow) на сервере | Паритет форка 0.1.34: аутентификация по системным аккаунтам — второй верификатор Basic-цепочки `s3_ssh3_auth_password_system_check` (getpwnam → getspnam → crypt_r; непарольные записи x/!/* — отказ). Флаг `--password-system on|off` + `SSH3_PASSWORD_SYSTEM`, дефолт **off** (решение владельца; on сам включает password login). Порядок цепочки: `-P` файл → система; lockout-booking по getpwnam (анти user-enumeration, P7.4); euid≠0 → warn при старте + fail-closed | **ЗАКРЫТО** 2026-10-14 (cc79e20); e2e `interop/password-system-e2e.sh` 11/11 |
| 3 | Reverse-forwarding `-R` (TCP+UDP) | Сервер биндит порт → канал к цели клиента. Wire-модуль `s3_ssh3_reverse` (парсер спеки `[bind:]port[/tcp\|/udp]:target:port`, кодеки запроса/ответа как channel data 94, golden-байты форка), серверные бинды TCP/UDP (тик-паттерн агента), сервер-инициированные `forwarded-tcp/udp` каналы с target-расширением заголовка, клиентские мосты к локальным целям, `--permit-listen` + `SSH3_PERMIT_LISTEN` (PermitOpen-семантика, гейт до bind), GatewayPorts=no (non-loopback форсируется на 127.0.0.1), DoS-гварты S2-04 (10 слушателей/конверсация, 64 forwarded-канала, 8 udp-пиров). WIRE-интероп с форком 0.1.35: bind + 64 КиБ byte-exact (находка: форк шлёт target как v4-mapped `::ffff:`) | **ЗАКРЫТО** 2026-10-14 (976570a). **Хвост ЗАКРЫТ** 2026-10-16: продуктовый клиент принял `-R` (`4c1a92f`, e2e `interop/product-reverse-e2e.sh`); `-max-reverse-forwards` и `--gateway-ports` (`78c4f66`) |
| 4 | OIDC-клиентский флоу | Вход через поставщика личности (Keycloak/корпоративный SSO) вместо раздачи ключей. Клиент: fetch issuer-дескриптора (discovery), генерация PKCE (code_verifier/challenge), открытие браузера, loopback-редирект (127.0.0.1:порт), обмен кода на id_token (проверка nonce), expiry/refresh, CLI-флаги (`--oidc-issuer URL`, `--oidc-client-id`). Эталон — `auth/oidc/openid_connect.go` форка. Серверная верификация готова с P6.5 (RS256/ES256, discovery, JWKS-кэш с ротацией kid, nonce=TLS-exporter) **ЗАКРЫТО 2026-12-15** (волна 0.5.28): модуль `src/ssh3/s3_ssh3_pam.{c,h}` — forked holder держит pam handle всю сессию (session scope pam_systemd берёт ребёнка и только его — демон вне session cgroups); провода: pam begin при pty-spawn (acct+open, отказ хост-политики = отказ сессии после нашей auth — канон sshd UsePAM), end в teardown/park-kill; `UsePAM on|off` (дефолт on при сборке с libpam, sshd-канон Debian), сборка без pam-хедеров — заглушка Declined; сервис-конфиг `/etc/pam.d/ssh3d` в серверных debs; приёмка: ctest 58/58 (test_ssh3_pam: arg-валидация, missing-service no-op, пустой сервис, end-парность; stub на не-PAM билде), alpine-гейт 58/58, e2e `interop/pam-e2e.sh` (loginctl-видимость ssh3d внутри pty, закрытие с сессией, UsePAM off контроль) — **PAM-E2E OK** (WSL-стенд). **Деплой-находки (igal, trixie, 0.5.28 debs)**: pam_systemd в common-session (optional) молча НЕ регистрирует logind-сессию holder'а (loginctl/w пусты, loginuid при этом ставится, verdict OK; pam_exec в session-фазе тоже молчит — сессия идёт без session-модулей; причина не найдена — журнал чист, strace на хосте нет) — **открытый диагностический хвост №17**; дефолт UsePAM переведён в off (upstream-канон; Debian поднимает в shipped-конфиге) — включать осознанно после диагностики; блокирующий read вердикта заменён на poll (10s cap) — зависший pam-модуль даёт per-session decline, не мороз демона; вне волны: pam_authenticate для системного пароля — новый пункт №19 | M — **ЗАКРЫТО** |
| 19 | системный пароль через pam_authenticate (UsePAM yes канон) | Хвост №17: при UsePAM yes Debian-sshd гонит password-аутентификацию через pam_authenticate (faillock/krb5/ldap/GPO работают для паролей), ssh3-c 0.5.28 сохраняет прямую crypt_r-проверку (крипт-путь 8.2). Объём: при UsePAM yes `s3_ssh3_pam_authenticate()` заменяет `s3_ssh3_auth_password_system_check` (PAM_CONV с реальным паролем), пароль-нога -P файла остаётся файловой; решения владельца: семантика отказа, интерактивная смена истёкшего пароля в pty | M — **ЗАКРЫТО** 2026-12-15 (решение владельца «перейти на стандартные методы»): `s3_ssh3_pam_authenticate()` (+confdir-вариант для стендов, ECHO_OFF-conv с паролем) в Basic-цепочке при `use-pam on && password-system on` заменяет crypt_r-ногу (последняя — для use-pam off); booking без изменений (`user_known` сохраняет анти-енумерацию); **fail-closed гейт пустого стека**: отсутствующий `/etc/pam.d/ssh3d` — отказ старта (пустой стек libpam отвечает no-op success на любой пароль — тихая дыра), per-auth presence-проверка тоже в модуле; `@include common-auth` добавлен в отгружаемый pam.d/ssh3d (auth-нога); `PAM_NEW_AUTHTOK_REQD` — отказ через pam_strerror (интерактивная смена — будущий инкремент); приёмка: unit permit/deny/missing-config/sshd-wrong-pw, e2e stage 6 (корректный системный пароль exec'ается через pam_unix как s3bench, неверный 401) + stage 7 (нет конфига → отказ старта) — **PASSWORD-SYSTEM-E2E OK** |
| 5 | ControlMaster auto/persist | Режимы no/yes/auto (переиспользование чужого мастера), `control-persist` (мастер живёт фоном после последней сессии), переопределение пути сокета/пайпа (раньше имя из FNV-хэша) | **ЗАКРЫТО** 2026-10-14 (8d9c8d6); persist-механика не имплементирована и **заморожена** решением владельца 2026-11-02 (PLAN-CURRENT F8) — `-o ControlPersist` остаётся warn-only |
| 6 | 0-RTT early data на реальном транспорте | Повторный коннект к знакомому серверу шлёт приложение (h3 CONNECT) в первом полёте до завершения хендшейка — минус 1 RTT на реконнекте (разогрев ControlMaster, скриптовые прогоны; cold exec уже 62.9 мс). Шаг 0 — расследование движка: что OpenSSL 3.5 QUIC API позволяет с early data (session-тикеты, окно записи до HANDSHAKE_DONE). Затем: хранение тикетов в клиенте, укладка CONNECT в 0-RTT, обработка 425 (ретрай после хендшейка). Серверная 425-ветка покрыта синтетикой (`interop/early-data-e2e.sh`) | M — открыт (сначала движковое расследование) |
| 7 | Клиентские опции форка | Остаток: `-insecure` (принять любой TLS-сертификат, тестовый режим), `-strict-host-key-checking` (yes = неизвестный хост → отказ без TOFU-вопроса). Уже закрыто: `-o Key=Value` (ssh-конфиг-совместимый проход к существующим ручкам; 2026-10-16 `4c1a92f`), `-keylog` (TLS-дебаг в Wireshark), тюнинг QUIC-окон `-stream-rx-mb`/`-conn-rx-mb`/`-packet-size` (8d9c8d6). Приёмники-гварты в коде есть (TOFU-гейт, verify callback) — работа проводочная | **частично ЗАКРЫТО** (`-o` — 2026-10-16, `4c1a92f`); остаток S — `-insecure`, `-strict-host-key-checking` |
| 8 | Серверные флаги форка: gateway-ports | `--gateway-ports yes\|no\|clientspecified` — разрешить биндить forward/reverse-слушатели на не-loopback адресах (ssh-семантика GatewayPorts); сейчас жёстко 127.0.0.1; расширить permit-listen-гварты P7.6 с осознанным opt-in + кап `-max-reverse-forwards` (хвост №3). `--url-path` в демоне уже есть (дефолт `/ssh3-term`, проверен e2e go-compat srv7) | **ЗАКРЫТО** 2026-10-16 (78c4f66); e2e `interop/gateway-ports-e2e.sh` |
| 9 | Мульти-слушатель UDP | per-event from-holder'ы вместо общего поста (раньше один пост в полёте на процесс — документировано в `s3_udp_recvmsg_o`) | **ЗАКРЫТО** 2026-10-14 (8d9c8d6) |
| 10 | S3_ASSERT-подсчёт в тестовом фреймворке | Макрос инкрементит глобальный `s3_test_failures`, а `main()` каждого теста возвращает локальный счётчик — тест может печатать FAIL и выйти 0, ctest покажет зелёный при фактическом падении. Смоук по ~40 тестовым main; закрыть ДО больших прогонов suite (предсуществующее, вскрыто IOCP-волной) | **ЗАКРЫТО** 2026-10-16 (c55dfe3): честный FAILURE-счёт во всех тестовых main (smoke ~40) |
| 11 | SIGTERM-обработчик interop-харнес-сервера | Продуктовый демон чист (двухфазный drain P6.5), а `s3interop_server` после тестов оставляет огрызки процессов/сокетов, valgrind-прогоны шумят; обработчик по образцу демона (drain → flush-grace → force-close) | **ЗАКРЫТО** 2026-10-16 (b56993b): SIGTERM/SIGINT → drain → force-close по образцу демона |
| 12 | Память sftp-сервера | Входящий файл буферизовался целиком (RSS ≈ размер payload вместо ожидаемых ~32 МиБ окна pipeline) — находка бенча 2026-10-13 (BENCH-V0.2.0 §4). Серверный read-буфер рос с файлом; READ-буферы переведены в пул, per-file pipeline put_r/get_r | **ЗАКРЫТО** 2026-10-14 (995f0f0 + 23fcb74) |
| 13 | Аутентификация клиента через SSH-агент | Подпись клиентского JWT ключом из SSH-агента (`SSH_AUTH_SOCK`) вместо ключ-файла — паритет Go (`-pubkey-for-agent`) и Rust (`--agent`/`--agent-key`, PARITY.md A2). Агент — OpenSSH-агент (протокол draft-miller-ssh-agent, экосистема ssh2); ssh3-агента не существует ни в одной из трёх реализаций: агент живёт только на клиентской машине (хранилище ключей + подписант), сервер видит обычный JWT (эталон: `agentSigningMethod implements jwt.SigningMethod`, `SignWithFlags(..., SignatureFlagRsaSha256)` — pin RSA→SHA-256 против legacy `ssh-rsa`). Внесено 2026-11-02: сверка трёх реализаций вскрыла дрейф — карта скоупа (§3) заявляла провайдер «JWT-агент», но волны P4 его не имплементировали; `s3_ssh3_agent.c` — только UDS-бридж форвардинга (listen/accept/dial/close), агент-протокола (REQUEST_IDENTITIES/SIGN_REQUEST) в дереве нет. Объём: агент-протокол клиента (list-identities/sign), выбор ключа (отпечаток → агент), конвертация SSH-подписи в JWS-форму, подпись JWT через агента, маршрут `-i` → агент, e2e-нога против живого ssh-agent в стенде. **Закрыто**: `--agent-key pubfile` (длинная форма, канон 2026-10-27) — третий провайдер auth-цепочки (NONE/BASIC/PUBKEY/AGENT/OIDC); модуль `s3_ssh3_agent_client.{h,c}` — REQUEST_IDENTITIES/SIGN_REQUEST (draft-miller-ssh-agent), выбор ключа блобом из pubkey-файла, флаг RSA-SHA2_256 для rsa (паритет SignatureFlagRsaSha256 эталона), разворот wire-сигнатуры в сырую JWS (EdDSA/RS256); JWT — тем же claim-набором (общий `s3_cli_jwt_claims_seg`), сервер видит обычный JWT; отказы: без SSH_AUTH_SOCK до диала, чужой ключ (FAILURE агента), микс с -i/--password/--oidc-*. Пины кодека в test_ssh3_agent_client; e2e `interop/agent-auth-e2e.sh` — 4 ноги против живого ssh-agent (auth-OK, чужой ключ, микс, нет сокета); ctest 49/49 release+asan; свип agent-auth/cli-compat/oidc/af-unspec/jump-chain зелёный | M–L — **ЗАКРЫТО** 2026-11-04 |
| 14 | `-f` — фон клиента (ssh2-канон) | После вердикта аутентификации — `fork()`+`setsid`: ребёнок наследует fd и QUIC/OpenSSL-стейт и продолжает event-loop (stdin/out/err → `/dev/null`), родитель выходит 0. Отказ **до диала** при конфигах с интерактивом (пароль, OIDC-браузер, ask по неизвестному хосту; CM-комбинация — как у эталона). Эталон — Go 0.1.36 `cmd/background.go` (там re-exec — ограничение Go-runtime, в C честный fork). Закрыто: гейт в родителе до диала — «nothing to keep running» (команда/-N/форварды/--sftp), OIDC-браузерный флоу (`--oidc-issuer` без сырого `--oidc-token`), CM-комбинация, ask-политика на незапиненном хосте (скан known_hosts до диала); у C нет интерактивного пароль-промпта (Basic встраивается, ключи с passphrase отказывают при загрузке) — пароль-гейта нет, отличие от эталона отмечено в коде. Детач — в главном лупе после вердикта 200 (перед блоком `-L`-листенеров): родитель печатает pid и выходит 0 без teardown, ребёнок делает setsid+redirect; **`-f` влечёт `-n`** — epoll на /dev/null-stdin даёт EPERM («the console init failed») без флага. Windows — warn+foreground (гейт обнуляет флаг; win-символы под `#if !(S3_WIN32)` — mingw `-Werror`). Wire не трогается. e2e `interop/fork-bg-e2e.sh` 6 ног (red→green): родитель 0 + байт-точный проход через `-L`-туннель детача, exec-побочный эффект (`touch`) от детача, три отказа до диала, незапиненный хост, CM-комбинация | M — **ЗАКРЫТО** 2026-11-03 (решение владельца 2026-11-02): ctest 46/46 release+asan, свип cli-compat/client-opt/early-product/s3cm/product-reverse/jump-chain зелёный, mingw windows-core чист |
| 15 | AF_UNSPEC-дефолт главного диала (ssh(1)-канон) | Главный диал дефолтил `s3_cli_family=4` (hints AF_INET): v6-литерал и AAAA-имя операнда без `-6` давали «cannot resolve» — находка живого v6-теста 2026-11-02 (Windows-клиент против ULA-демона dev-VM). Канон ssh(1): без `-4/-6` резолв обоих семейств, семейство — по результату, `-4/-6` — форс. Закрыто: дефолт `s3_cli_family=AF_UNSPEC`; незаворенный литерал диалится своим семейством (inet_pton-фаст-пат до hints, scope-id-формы — в резолвер), имя — первый ответ getaddrinfo (ssh-порядок), сокет диала — по резолвнутому семейству; `-4/-6` фильтруют на хинтах, чужой литерал отказывает чисто («cannot resolve», ssh-форма); jump-хопы симметрично (форс на все хопы, без форса каждый берёт своё); форс-путь и пин `[v6]:443` не тронуты. Клиенты Windows/Linux — общая ветка (mingw windows-core пересобран) | S–M — **ЗАКРЫТО** 2026-11-03: e2e `interop/af-unspec-e2e.sh` 4/4 (v6-литерал без `-6` против v6-only демона red→green; AAAA-имя по первому DGRAM-ответу getent — ssh-порядок; `-4` форс v4; `-4`+v6-литерал — чистый отказ); ctest 46/46 release+asan; jump-chain/cli-compat/product-reverse зелёные |
| 16 | utmp/wtmp-регистрация сессий (`w`/`who`/`last` видят ssh3) | **ЗАКРЫТО 2026-12-14** (`dc115e1`→`9e932b4` + гвард `__GLIBC__`) — находка живого деплоя (Debian 12): сессия ssh3 полноценна (journal INTEROP-цепочка, шелл — ребёнок демона на pts), но `w`/`who` её не показывали — сервер не писал utmp/wtmp (sshd пишет записи сам при pty-аллокации; QUIC — UDP, в TCP-листингах невидим; go-форк тоже молчит). Модуль `src/ssh3/s3_ssh3_utmp.{c,h}`: glibc utmpx — pututxline слот + updwtmpx история; login USER_PROCESS на хвосте pty-spawn (exec-пайпы без tty — слота нет, паритет sshd); logout/свип переписывают **копию найденной записи** (точный id чужого писца — слот на месте, не append); свип мёртвых pid-хвостов на старте демона; W_OK-проба на каждый вызов (не-root вне группы utmp → S3_DECLINED, сессия едет дальше); пути /var/run/utmp + /var/log/wtmp, хуки `S3_UTMP_PATH`/`S3_WTMP_PATH`; личность — raw CONNECT-имя (`acct` едет preauth→канал без getpwnam; run-as резолвнутый выигрывает; oidc без acct); park живёт с записью (pty открыт), `s3_park_kill_locked` закрывает. Не-glibc (musl: alpine, openwrt) — честная заглушка DECLINED. Приёмка: ctest 57/57 release+asan (test_ssh3_utmp: логин-круг полей, logout-rewrite, свип с живым соседом, отказ без права записи, skip на не-glibc), mingw windows-core чист, e2e `interop/utmp-e2e.sh` 3 ноги — **UTMP-E2E OK** (свип сида; pty-жизненный цикл: wtmp-логин client ↔ utmp-слот DEAD кроссом; exec без записи). **Живой деплой 0.5.26 (Debian 13 trixie)**: login/logout/история wtmp подтверждены (снапшот utmp внутри pty-сессии: USER_PROCESS user=max host=клиент:quic-port; logout зануляет личность; wtmp прирос записями). **Открытие деплоя (расследование 2026-12-14)**: на systemd-хостах `w`/`who` из util-linux показывают **сессии systemd-logind**, а не utmp (sshd попадает в `w` через pam_systemd); на trixie utmp выключен на уровне сборки дистрибутива — строки tmpfiles `F! /run/utmp` нет, `/run/utmp` не существовал никогда (создан вручную, сирота на tmpfs), `last`/`lastb`/`lastlog` удалены (release notes 5.1.9). utmp-записи ssh3 читаемы на legacy-носителях: glibc+sysvinit/OpenRC и Mint 22.3/Ubuntu 24.04 (`who` — coreutils без libsystemd); `w` (procps) игнорирует utmp при наличии хоть одной logind-сессии. Видимость в `w`/`who` на logind-хостах — №17; судьба utmp-модуля на «без-utmp» хостах — №18 | M — **ЗАКРЫТО** |
| 17 | logind-регистрация сессий (`w`/`who` на systemd-хостах видят ssh3) | Открыто находкой №16 на живом Debian 13 trixie: `w`/`who` из util-linux на systemd-сборках рисуют сессии systemd-logind (sshd попадает через pam_systemd), utmp-записи ssh3 не отображаются. Нюанс procps: `w` игнорирует utmp целиком при наличии хоть одной logind-сессии (`src/w.c`: `sd_get_sessions()` первыми, utmp — только фолбэк при нуле сессий), т.е. даже на utmp-носителях (Mint 22.3/Ubuntu 24.04) ssh3 виден в `who` (coreutils без libsystemd), но не в `w`. Объём: pam_open_session/pam_close_session (pam_systemd) на pty-сессиях при работающем PAM-стеке хоста (новая опциональная зависимость libpam + конфиг /etc/pam.d/ssh3d), graceful-фолбэк без PAM; границы с run-as/su-сессией ребёнка; паритет OpenSSH UsePAM | M — **ЗАКРЫТО 2026-12-15** (волна 0.5.28): модуль `src/ssh3/s3_ssh3_pam.{c,h}` — forked holder держит pam handle всю сессию (session scope pam_systemd берёт ребёнка и только его — демон вне session cgroups); провода: pam begin при pty-spawn (acct+open, отказ хост-политики = отказ сессии после нашей auth — канон sshd UsePAM), end в teardown/park-kill; `UsePAM on|off` (дефолт on при сборке с libpam, sshd-канон Debian), сборка без pam-хедеров — заглушка Declined; сервис-конфиг `/etc/pam.d/ssh3d` в серверных debs; приёмка: ctest 58/58 (test_ssh3_pam: arg-валидация, missing-service no-op, пустой сервис, end-парность; stub на не-PAM билде), alpine-гейт 58/58, e2e `interop/pam-e2e.sh` (loginctl-видимость ssh3d внутри pty, закрытие с сессией, UsePAM off контроль) — **PAM-E2E OK**; вне волны: pam_authenticate для системного пароля — новый пункт №19. **Коррекция 2026-12-15 (диагностика №17-хвоста на igal trixie)**: вчерашняя деплой-находка «pam_systemd молча не регистрирует holder» была ложной — релизный deb 0.5.28 собран **без libpam** (CI без `libpam0g-dev` → CMake тихо включил заглушку: `ldd`/maps без libpam, строки holder'а в бинарнике нет, `Depends` без `libpam0g`); «немота» pam_systemd объяснена `BUS_ERROR_SESSION_BUSY` (holder в `user.slice/session-N.scope` стенда, запущенного вручную из ssh-сессии; logind-dbus.c:981-990 — pam_systemd глотает молча без `debug`) и журналом, искомым по несуществующему ident `ssh3d` (pam пишет под именем процесса). Доказательство работы: сборка HEAD с `libpam0g-dev` (debian:13) + transient unit (`system.slice`) + `--use-pam on` → logind `New session`, `w -h` показывает max, holder в `session-N.scope` (loginuid=1001), close → `Removed session`. Исправлено: CI (обе linux-job'ы) + `libpam0g-dev`; `Depends: libpam0g` (bundle/sys/source control); гейт `--use-pam` перенесён за pre-scan (стоял до разбора argv — заглушка стартовала с on и молча роняла каждый pty; exec-нога при этом спавнилась: отказ теперь = channel cancel); заглушка заполняет errbuf; `SSH3_USE_PAM` env реализован (usage/man); pam-env (XDG_* из `pam_getenvlist`) и scope-путь едут holder→parent→сессия (allow-list I-2 расширен XDG_*, apply при совпадении run-as↔utmp-identity); loginuid ставится в ребёнке до setuid (pty+exec при run_as); ребёнок переносит себя в `session-N.scope` (cgroup.procs, best-effort); `ut_host` без порта (s3_sock_ntop flag 0). Приёмка: e2e ноги loginctl + XDG + loginuid + scope + env-форма + off-контроль. **Волна «deb UsePAM yes» (решение Пилота 2026-12-15 — канон Debian, openssh ставится с UsePAM yes)**: env-конфиг `packaging/debian/ssh3-server.env` несёт `SSH3_USE_PAM=on` (шаблон ранее вообще не ставился deb-каналами — проведён: install в `$stage/etc/ssh3/` + `EnvironmentFile=-/etc/ssh3/ssh3-server.env` в юнит + `DEBIAN/conffiles` для env+pam.d — правки админа переживают апгрейды); pam-begin на **exec-ногах** (PAM_TTY «ssh» — клудж OpenSSH, logind несёт exec как shell; гейт denial→cancel в REQ_EXEC; utmp остаётся pty-only); e2e нога exec-only (logind-сессия появляется и закрывается с командой). **Волна №19 (решение владельца «перейти на стандартные методы», 2026-12-15)**: системный пароль при `use-pam on && password-system on` идёт через `s3_ssh3_pam_authenticate()` (ECHO_OFF-conv; доменные пароли sssd/krb5/ldap — паритет Debian-sshd), crypt_r остаётся для use-pam off; fail-closed гейт пустого стека (нет `/etc/pam.d/ssh3d` → отказ старта + per-auth presence); `@include common-auth` в отгруженном pam.d/ssh3d; приёмка PASSWORD-SYSTEM-E2E OK (stage 6: pam_unix принимает верный/отказывает неверному, stage 7: нет конфига → отказ старта). **Волна Fedora (пам-хвост rpm, 2026-12-15)**: `packaging/pam.d/ssh3d.fedora` — явный стек без Debian-ских `@include common-*` (pam_unix auth/account/session + loginuid + systemd); fedora-spec: `BuildRequires: pam-devel`, `Requires: pam-libs`, install + `%config(noreplace) /etc/pam.d/ssh3d`; self-hosted spec: Source8 + install + %config + `Requires: pam-libs`; build.sh rpm: `ensure_pam` + конфиг в SOURCES; приёмка: fedora:43 контейнер — rpmbuild self-hosted спеки, install обоих rpm, pam-линковка бинарника, живая сессия pam_unix (accept верный/deny неверный 401) — **FEDORA-TEST OK** (rpm tails закрыты; apk остаётся PAM-less — конфиг не кладётся, решение владельца; openwrt N/A). **Хвост «igal loginuid/XDG» закрыт как ложная тревога (2026-12-17)**: strace живого JWT-сеанса показал полную цепочку — `write(loginuid,"1001")=4`, cgroup-переезд в session-N.scope, execve с 24 env vars (все XDG_* на месте); «unset/empty» из первых замеров — артефакт `$`-подстановок тест-харнесса через wsl.exe (клиент отослал ЛОКАЛЬНО развернутые значения WSL как литеральный текст); чистый замер через скрипт-файл: `luid=1001 sid=66 xdg=4 cgroup=session-66.scope`. **№18 ЗАКРЫТО (вариант 5 — решение владельца 2026-12-17)**: двухуровневая диагностика — «инфраструктуры нет» (оба файла отсутствуют) → тихий INFO «no utmp infrastructure on this host» (норма trixie/musl), «есть, но не пишется» → warn (реальная misconfig); явный выключатель `--utmp on|off` / `SSH3_UTMP` (дефолт on; off = без проб/writes/sweep/диагностики); блок диагностики за pre-scan (до переноса «off»-прогон печатал sweep-диагностику — та же ловушка порядка, что у PAM-гейта); api: `s3_ssh3_utmp_enabled()` + `s3_ssh3_utmp_infra_present()`; приёмка: unit (off гейтит login/logout/sweep, infra present/absent), e2e ноги 4-5 (off-контроль без записи + absent-тихая нога) — **UTMP-E2E OK** (9 PASS) | M — **ЗАКРЫТО** (хвост: apk-решение задокументировано). **FD-гигиена PASS-7 (PR 17 мерж 181b233 → 0f15df3, 2026-12-20)**: P7S-08 — park-kill вызывает новый публичный `s3_ssh3_session_srv_close_fds()` после reaping (pty/pipe fds больше не текут на каждую убитую парковку); P6S-36 — успешный https-dial отдаёт fd под `BIO_CLOSE`-socket BIO в цепочке ssl-BIO (BIO_free_all закрывает fd; раньше каждый fetch тёк на fd); P6S-37 — отказ `set1_groups_list` закрывает fd. Остаток PASS-7 бэклогом: P7S-04 (env-хуки в релизном бинаре), P7S-01/02/03 (utmp: pid-сверка, ut_id-конвенция sshd, fd-гейт вместо access()), P7S-11 (IP-литерал trust-update без SSL_set1_host), P6S-29/30 (AIA-политика), P6S-57, park P6S-14…19, P6S-01, P6A-*, 7 тестовых P1 PASS-5. **Волна ремедиации PASS-6/7 (2026-12-22, коммиты 927a2bc / 22f63fe / 83f528e / 01c60e4 + memcheck-волна)**: **P7S-01/02/03** — utmp-гигиена: slot id по канону sshd (хвост последнего компонента, «pts/7» → «7», пин P7T-01 переписан), logout сверяет `ut_pid` (чужая линия не переворачивает живую запись, sweep перепроверяет во втором проходе), гейт записи — собственный open писца вместо `access()` (нет TOCTOU и real-vs-effective раскола; permission/absence стены = DECLINED + одноразовый warn оператору); **P7S-04** — env-хуки `S3_UTMP_PATH`/`S3_WTMP_PATH` не действуют при euid==0 (привилегированный демон не берёт пути записи из окружения), слишком длинное значение отвергается целиком (молчаливая обрезка snprintf исчезла); **P7S-11** — trust-update URL проходит dial-политику chase (vet: resolve-once + диапазонные правила, приватные зеркала — через `S3_AIA_ALLOW_PRIVATE`), verified-диал пиннит IP-литерал через `SSL_set1_host` против iPAddress SAN (литеральные диалы chase принимали любой публично подписанный сертификат; попутно закрыта та же дыра в ca_file-ветке — oidc-диалы вообще без пина); **P6S-29/30** — ALLOW_PRIVATE байпас логирует warn один раз, v6-политика покрывает v4-embedded формы (NAT64 64:ff9b::/96, v4-compatible ::a.b.c.d, 6to4 2002::/16 — едут по v4-правилам); **P6S-57** — watch-рука проверяет conn до очистки closed (пул исчерпан → segfault), очистка после add_event синхронно с рукой; **P6S-14** — drain кладёт stdout в кольцо до чтения stderr (общий scratch перетирал stdout — в кольце stderr дважды, stdout никогда); **P6S-15** — строгая идентичность attach: ghost-запись (пустой user) отвечает только token-only lookup, именованный пользователь не хватает чужой slot по токену; сравнение токена — констант-тайм по фиксированным 32 hex; **P6S-16** — непредставимая идентичность отказывает запись целиком (user ≥128, token ≠ 32 hex; без ambiguity усечённого префикса; длинный agent_path — warn); **P6S-17** — отказ park настроенного лота логируется (сессия завершается — неучтённая сирота держала бы fds и reaping без хозяина); **P6S-18** — вердикт reap (код/сигнал) остаётся на записи для PARK-DIAG; **P6S-19** — re-setup называет число убитых живых записей в stderr. **T-B14 memcheck-инфраструктура**: `scripts/memcheck.sh` (valgrind memcheck против linux-release, definite/indirect = ошибки, fork-дети фикстур silent, suppression-файл `scripts/valgrind.supp` против openssl-asm GCM false-positive) + nightly-воркфлоу `memcheck.yml`; первый же прогон поймал: неинициализированный `tv.tv_usec` в select-таймауте неблокирующего connect (`s3_https_fetch_core` — uninit под select), double free leaf в фикстурах test_chase_rebind и test_fetch_auth (pop_free + лишний X509_free — один паттерн владения chase), неинициализированный `resp` в test_fetch_stall, затёртый терминатор в policy-ноге exact-boundary (strlen в uninit-хвост), poison-паттерн в agent-фикстуре parse_sign (product-оверрид читал бы guard-байты и падал ассертами вместо тихого мусора), zero-fill plaintext-буфера mint'а токена (address-hash default-ветка для экзотического family не пишет ни одного из 20 байт хэша — uninit уезжал бы в шифротекст на провод). Приёмка: ctest 58/58 release + asan (затронутые suite), UTMP-E2E OK, формат чисто. **Волна ремедиации-2 (2026-12-22, фронты 1-4, коммиты 6b6f78a / 188a561 / +4)**: **P6S-01** — CA при CN-пине чистит spki/email из копии SAN (энролльный CSR больше не приносит чужую идентичность мимо прибитого CN; dns/ip едут), **P6S-54** — маппинг идентичности читает все spki до email независимо от порядка SAN (первый email ставил успех и рвал walk против документированного «spki wins»), **P6S-48** — close сохраняет interest-флаги до обнуления (del_event читал свежие нули и не выполнялся никогда — stale SOCKET жил в winsock fd set), **P6S-45** — бюджет секций на соединение (256 секций / 1 МиБ декодированного против never-reset пула — 10000×16 КиБ = 160 МиБ до аутентификации), **P6S-20** — cap deny-списка после успешного realloc (desync давал heap overflow на OOM), **P6S-21** — deny list читает оба scope (LocalMachine\Disallowed — GPO-дистрист), **P6A-03** — TrustStore в конфиге fail-closed (типа опечатка тихо сбрасывала системные якоря), **P6A-10** — DIAG без payload/токенов (CHAN-DIAG/PARK-DIAG send+find+teardown/S3SFTPSRV hex — длины и идентичности), **P6A-11** — warn на детерминированный токен из env, **P6A-12** — проверено закрытым волнами B19b/425-retry (req_sent + детерминированный rebuild, AGAIN пере-езжает следующим проходом). **Тестовые P1**: T-A9 (пять саб-тестов agent_client возвращали 0 — файл не мог провалиться), T-B1 (fuzz ready после сборки всей сцены), T-B22 (шапка test_h3_parse против реальной таблицы F2), T-B26 (sink 8 КиБ + capacity guard — 64 байта под произвольный вывод корруптили кучу теста). **T-B15**: win-набор собран и впервые выполнен нативно (mingw windows-core) — ~30 OK и четыре новые win-находки бэклога: WIN-UNI-1 (select 10038 → каскад отказа init → segv в test_h3_uni), WIN-E2E-1 (зависание test_quic_e2e), WIN-CA-1 (segv test_ssh3_ca), WIN-UDP-1 (rc=1 test_udp); CI-нога win-тестов — в бэклоге (кросс-сборка OpenSSL на раннере). **T-B7 descope**: харнесс app-слоя требует извлечения тестируемых юнитов из app/ssh3_client.c (main/statics) — рефакторинг вне рамки аудита-фикса, решение владельца. Остаток бэклога: obs-хвосты P6S (02…07, 10…13, 22…28, 31…35, 38…44, 46, 47, 49…53, 55…70), P6A-obs (04…09, 15), P6T-03/05, WIN-UNI-1/E2E-1/CA-1 (win-рантайм, нужен win-native отладчик), флап linux test_ssh3_ca (~1/58, re-run чувствительность). **Волна-3 (2026-12-22)**: **P6A-01** — `--client-cert none` форсит выключение клиентских сертификатов поверх ca-файла (политика деградировала до optional — CertificateRequest уезжал и сертификат аутентифицировал мимо «none»; apply и auth-гейт гвардятся, ca-файл при none — warn), **P6A-02** — `ssh3-ca init <dir>` пишет маркер `~/.ssh3/ca.dir`, все команды открывают тот же корень (позиционный каталог больше не теряется), **WIN-UDP-1** — EMSGSIZE-фолбэк на win упирался в WSAEWOULDBLOCK после неудачного большого send (тест дренирует приёмник и досылает — WIN-UDP-1 закрыт). Попутно закрыты той же правкой: P6A-14 (строгий park_find), P6T-01 (exec-drain нога), P6T-02 (verified-ноги trust), P6T-04 (descope). **obs-волны 1-3 (2026-12-22, коммиты obs-1 (event) / CA-кластер / obs-3 (h3+auth))**: **P6S-49** — таймер-аудит до close/destroy пула, **P6S-50** — дамп-флаг плоским int без вызова на каждый таймер/close, **P6S-51** — select repair гвардит index-записи (NULL/stale data), **P6S-52/53** — верифицированы закрытыми (errqueue-проводка стоит с волны 18 на обоих listener-путях, ECONNREFUSED-ветка на проводённых сокетах холодна), **P6S-02…07** — CA-кластер: именованная константа в проверке dir, EXCL на корневом ключе (EEXIST честно), fsync ключа и индекса, unlink листа при провале append, гвард коротких строк парсинга, строгий 16-hex перед BN, pid tie-break ротации (пин corner-ноги обновлён), **P6S-46** — переполнение uni-хвоста флашит и роняет кадр с debug (S3_ERROR finalized всё соединение на SETTINGS+GOAWAY+ACK+INC), **P6S-47** — эвикт ограничен nelts (drift → OOB+double free), **P6S-55** — кандидаты с встроенным NUL отказываются, CN-fallback доходит до последнего CN. Остаток бэклога: obs P6S (10…13, 22…28, 31…35, 38…44, 59…70), P6A-obs (04…09, 15), P6T-03/05, WIN-UNI-1/E2E-1/CA-1 (win-рантайм, нужен win-native отладчик), флап linux test_ssh3_ca | S–M — **ЗАКРЫТО** (fd-гигиена); остаток — бэклог (obs + win-находки) |

| 19 | системный пароль через pam_authenticate (UsePAM yes канон) | Хвост №17: при UsePAM yes Debian-sshd гонит password-аутентификацию через pam_authenticate (faillock/krb5/ldap/GPO работают для паролей), ssh3-c 0.5.28 сохраняет прямую crypt_r-проверку (крипт-путь 8.2). Объём: при UsePAM yes `s3_ssh3_pam_authenticate()` заменяет `s3_ssh3_auth_password_system_check` (PAM_CONV с реальным паролем), пароль-нога -P файла остаётся файловой; решения владельца: семантика отказа, интерактивная смена истёкшего пароля в pty | M — **ЗАКРЫТО** 2026-12-15 (решение владельца «перейти на стандартные методы»): `s3_ssh3_pam_authenticate()` (+confdir-вариант для стендов, ECHO_OFF-conv с паролем) в Basic-цепочке при `use-pam on && password-system on` заменяет crypt_r-ногу (последняя — для use-pam off); booking без изменений (`user_known` сохраняет анти-енумерацию); **fail-closed гейт пустого стека**: отсутствующий `/etc/pam.d/ssh3d` — отказ старта (пустой стек libpam отвечает no-op success на любой пароль — тихая дыра), per-auth presence-проверка тоже в модуле; `@include common-auth` добавлен в отгружаемый pam.d/ssh3d (auth-нога); `PAM_NEW_AUTHTOK_REQD` — отказ через pam_strerror (интерактивная смена — будущий инкремент); приёмка: unit permit/deny/missing-config/sshd-wrong-pw, e2e stage 6 (корректный системный пароль exec'ается через pam_unix как s3bench, неверный 401) + stage 7 (нет конфига → отказ старта) — **PASSWORD-SYSTEM-E2E OK** |
| 18 | utmp-модуль на «без-utmp» хостах — судьба (пересмотрено расследованием 2026-12-14) | **O_CREAT отменён.** Отсутствие `/run/utmp` — не дефект хоста, а признак сборки дистрибутива без utmp (Debian 13, Ubuntu 25.04+; весь musl: `utmpx` в libc — заглушки, `pututxline`→NULL; Void/runit, контейнеры без init) — и там файл никто не читает: `w`/`who` = logind, `last` в trixie удалён, musl-читателей нет. Создание файла бессмысленно; текущий честный decline с warn'ом — корректное поведение. Остаточная ценность utmp-модуля — legacy glibc-хосты (sysvinit/OpenRC создают файл сами) и `who` на Mint 22.3/Ubuntu 24.04. Решение владельца: оставить как есть (рекомендуется) / убрать модуль / README-заметка. Попутно: метка igal в hosts.json поправлена (Debian 13 trixie); ручной `/run/utmp` на igal — сирота на tmpfs, исчезнет на ребуте, не восстанавливать | S — решение владельца |

## 9. Дорожная карта после v0.4.1 (внесено 2026-10-18 после закрытия P8 и pass-2 аудита)

Источник: pass-2 аудит (`SECURITY_AUDIT_PASS2_2026-10-18.md` §9 carry-forward + находки P2-1..P2-6 закрыты), релиз v0.4.1, решение о пакетном расщеплении (ssh3-client/ssh3-server/ssh3c — RFS и bundled-каналы). Приоритет — целевая позиция §1: сначала безопасность shipped-поверхности, затем дистрибутивная зрелость, затем платформы.

**Волна A — лёгкое, исполнимо сразу:**

| № | Пункт | Суть | Приёмка |
|---|-------|------|---------|
| A1 | Pass-3: lexical SFTP drop ordering | Порядок chroot/setuid в child (`app/ssh3_server.c:3943+`), symlink-атака против недропнутого child, identity lexical-режима — highest consequence аудитора | фиксы + тесты, ctest 42/42 release+asan — **ЗАКРЫТО 2026-10-21** (v0.5.2, PR #8) |
| A2 | Pass-3: password/OIDC секретные сравнения | `s3_ssh3_oidc*.c`/auth_srv — `s3_memcmp_ct` (готов с P2-2) на все секретные сравнения | grep-ревизия + пины — **ЗАКРЫТО 2026-10-21** (v0.5.2, PR #8) |
| A3 | Fuzz harness `s3_h3_parse.c` | libFuzzer-обёртка (API buffer+state, allocation-free), ASan+UBSan, corpus pass-1 | ~160k+ инпутов без репортов — **ЗАКРЫТО 2026-10-21** (v0.5.2, PR #8) |
| A4 | checksums.txt + linux-клиент в release-ассеты | `build-release.yml`: `sha256sum dist/*`, `cp build/linux-release/ssh3 dist/ssh3_linux_amd64` | ассеты v0.4.2 — **ЗАКРЫТО 2026-10-21** (v0.5.2, PR #8) |
| A5 | mentors-подготовка | source-only changes, ITP-письмо, dupload-команды (загрузка — Debian-аккаунты владельца) | пакет готов к спонсорской загрузке |

**Волна B — среднее:**

| № | Пункт | Суть | Приёмка |
|---|-------|------|---------|
| B1 | Pass-3: h3 field-value pointer lifetime | **ЗАКРЫТ 2026-10-21** — трассировка: литералы h3-полей **не виды в receive-буфер, а копии из пула соединения** (`src/h3/s3_h3_parse.c:4837` — `s3_pnalloc(c->pool, n + 1)` + копия; путь динамической таблицы — `src/h3/s3_h3_table.c:233`). Потребителей ровно два: сервер — `s3_srv_h3_capture` → `s3_srv_h3_store` (копия в снимки полей), клиент — разбор ответа CONNECT (значения читаются внутри обработчика). За границу event-handler'а указатель не уходит; риска UAF в pre-auth CONNECT нет. Побочная находка трассировки — B9 | **ЗАКРЫТ 2026-10-21**: пин в `tests/test_h3_parse.c` (разбор секции → затирание receive-буфера → значение цело), ctest 46/46 release+asan | — |
| B2 | DoS guard | **ЗАКРЫТ 2026-10-21** — трассировка проводки: слот неавторизованной сессии берётся после гейтов версии и early-data (как F-06 эталона) и освобождается **безусловно** при любом вердикте (слот не переживает успешную аутентификацию — иначе 503-кирпичили бы сервер); бронь пароля только для **известных** бэкенду пользователей (анти user-enumeration), 429 приходит до чтения бэкенда, успех чистит запись. Найдена и исправлена граница: таблица блокировок была фиксированной (256 записей) — на хосте с числом аккаунтов больше границы она переполнялась, и защита от перебора **молча переставала работать**. Теперь таблица растёт по требованию до жёсткого предела 4096 записей (~360 КиБ), память по-прежнему ограничена | **ЗАКРЫТ 2026-10-21**: тесты переполнения (kill-switch при лимите 0, кап 1, флуд выше капа, часы назад, рост таблицы за 256), ctest 46/46 release+asan, `interop/dos-e2e.sh` OK | — |
| B3 | Клиентский -R validation + UDP leg + --run-as-user | **ЗАКРЫТ 2026-10-21** (ветка `feat/b3-reverse-client`, влита + серверный гейт в этой волне). (a) Клиент принимал не-ipv4 цель: сервер биндил порт, мост отказывал → «полуоткрытый» форвард (занятый listener и слот бюджета, ни байта не идёт); имена резолвились по AF_UNSPEC (localhost мог дать v6). Теперь цель резолвится по AF_INET, не-ipv4 цель отвергается на парсе (канон `-L`), в bind-хост идут только печатные символы (иначе escape попадал в серверный лог). (b) UDP-нога: **нулевая датаграмма (RFC 768) убивала мост** — код считал это «цель закрылась»; теперь пустая датаграмма не рвёт мост. (c) `--run-as-user`: серверная часть верна (бюджет едет на аутентифицированное имя, клиент имя не выбирает). **Найденный пробел закрыт:** обратный control-канал обслуживался без проверки, что CONNECT получил 200 → пре-аутентификационный bind и бюджет в «identity демона»; теперь гейт (bind только при вердикте 200) | юниты в `tests/test_ssh3_reverse.c` (+наборы на печатные хосты и на канонический текст цели), 4 новые ноги в `interop/product-reverse-e2e.sh` (v6-цель, v6-bind, пер-юзер бюджет, run-as атрибуция), red→green проверен; ctest 46/46, продукт-ревёрс e2e OK | — |
| B4 | Client rpm/apk | **ЗАКРЫТ 2026-10-21** (ветка `feat/b4-client-packages`, влита): в rpm-спеке второй пакет `ssh3-client` (бинарь + man, без systemd-юнита), отдельный шаблон apk `PKGINFO-client.in`, сборщик различает половины и сверяет их версии. Попутно исправлены **три предсуществующих дефекта apk-канала**: apk-tools v2 отвергал наш пакет (маркер конца tar-сегмента), tar был в GNU-формате вместо POSIX ustar, `@APKARCH@` не подставлялся | rpm: сборка обоих пакетов + установка в контейнере fedora:43 (rpm -Uvh/-e чисто); apk: `apk verify`/`apk add`/`apk del` против настоящих apk-tools 2.14 в alpine:3.22 — чисто; man без предупреждений |
| B5 | go-форк: linux integration | **ЗАКРЫТ 2026-10-21** (репозиторий форка, ветка `feat/cli-parity-linux`, влита в main форка). Разбор job `build-linux`: красным был шаг «Integration tests» — обвязка звала `-f` (перенос), а `-f` после §7c = фон ssh(1). Найдено и исправлено: **`-i` был недетерминирован** (оба auth-плагина заявляли keyword `IdentityFile`, карта строилась обходом Go-map → выигрывал случайный; `-i` работал примерно в половине запусков), `-packet-size` не доходил до QUIC-конфига, **proxy-jump сломан обновлением quic-go v0.63** (туннелированные пакеты не влезали в datagram-бюджет — ломались и exec-, и forward-спеки через `-J`), `go vet` был грязным и отключён | `go build`/`go vet`/`go test` форка зелёные (13 пакетов), ginkgo 24/24 в integration_tests, новые юнит-тесты (детерминизм keyword-карты, datagram-бюджет) | — |
| B11 | go-форк: решения владельца по итогам B5 | Четыре развилки, которые субагент не мог решить: (1) **сервер отключил path-MTU discovery** — без этого туннель не влезает в datagram-бюджет quic-go, цена — payload пакета 1350 вместо 1452 б в направлении server→client (нужен пересчёт бенча); (2) **jump-host обязан иметь `-initial-packet-size` = размер внешнего соединения цепочки** (1248 для одного прыжка, 1250 округлённо) — это требование к конфигурации, **оно описано в README форка (2026-10-22)**; (3) **вердикт отказа теряется**: сервер пишет 401, но клиент видит «200 OK» и затем «channel canceled by remote» — клиент не печатает «unauthorized» (починка на стороне сервера, wire не трогать); (4) **проба совместимости с v0.1.5 удалена** (клиент ушёл от wire v0.1.5: pty с терминальными режимами RFC 4254 + детект обрезанной передачи) — это отказ от заявленной совместимости. **Уточнение по живому замеру 2026-10-22 (стенд с релеем, роняющим датаграммы выше MTU):** отключённый discovery **не ломает малые MTU** — quic-go-овский DPLPMTUD только *растит* пакеты от initial size и никогда не ужимает их ниже. Порог выживания задаёт **initial packet size** (по умолчанию 1350 у форка): путь с MTU < 1350 рвёт соединение при любой конфигурации; опустить `-packet-size`/`-initial-packet-size` до 1200 — и связь живёт на MTU 1200. Ниже 1200 (в т.ч. 1000) QUIC не работает в принципе (RFC 9000: Initial ≥ 1200, фрагментация запрещена) — это предел протокола, а не настройки. **Замер jumbo (2026-10-22, реле с лимитом 9000 и счётчиком максимального датаграмма):** ssh3-c — пакеты выросли с 1200 до **9000**, т.е. до максимума пути (42 пробы отброшены: 9600 > 9000, бинарный поиск MTUD сошёлся на 9000) → C-порт покрывает диапазон [1280…9000] из коробки; ssh3-go — максимум **1439** б (жёсткий предел quic-go 1452) → jumbo форку не даёт ничего, там верхняя граница диапазона — 1500 | решения владельца по пунктам (1) и (4); по (1) замер показал, что риск для малых MTU нулевой, цена — только потеря роста до 1452 (+7% полезной нагрузки на толстом пути) и потолок 1452. **Пункт (1) и дефолт закрыты 2026-10-22 в форке:** начальный пакет форка теперь **1200** (минимум QUIC) вместо 1350 → нижняя часть диапазона открыта (замер: сессия и форвард-путь работают на MTU 1200 и умирают на 1100 — пол протокола); цепочка proxy-jump сохраняет глубину за счёт адаптивного размера внешнего соединения (+48 б за прыжок, 1248 для одного прыжка) | владелец |
| B12 | **sftp: подсистема рвётся на полузакрытии пира** (находка кросс-прогона 2026-10-22) | Клиент go-форка против сервера C-порта: файл **доезжает** (запись и её ответы в порядке), сервер печатает `SFTP-SRV-DONE` — на полузакрытии подсистема снималась, а **недоставленный ответ ребёнка терялся**; клиент (pkg/sftp) ждёт ответы на STAT и CLOSE и виснет до своего дедлайна. Сжатие ни при чём | **ЗАКРЫТО 2026-10-22** — дренирование: EOF = «запросов больше не будет»: request-side закрывается (stdin ребёнка), насосы выносят хвост, завершение флаша отправляет fin и снимает канал; обе формы подсистемы (лексический движок и chroot-ребёнок), дедлайн 30 с ограничивает неуходящего ребёнка. Красная форма зафиксирована (fork-клиент висел до `timeout -k`, файл доезжал) | e2e `interop/sftp-halfclose-e2e.sh` (fork-клиент → C-сервер: put+get byte-exact без зависания, маркер DRAIN в логе), ctest 46/46 | — |
| B13 | **межреализационное: сервер go-форка не ассоциирует канал клиента C-порта** (находка замера B8, 2026-10-22) | **Корень уточнён трассировкой 2026-10-22: ассоциация канала при УСПЕШНОЙ аутентификации работает** (репро: put+get byte-exact). Настоящий дефект — в auth-цепочке форка: `w.(http3.HTTPStreamer).HTTPStream()` **флашит заголовки ответа (неявный 200) до вердикта**, поэтому клиент видел «успех», открывал канал, а разговор при отказе аутентификации (нет юзера / ключ не в authorized_identities / битая подпись) не регистрировался вовсе — канал висел до таймаута регистрации и умирал («could not find SSH3 conversation for new channel 4»); «аутентификация проходит» в исходном описании — это ранний 200 | **ЗАКРЫТО 2026-10-22** (форк, `1b6872a`): username/GetUser/GetAuthorizedIdentities перенесены **до** захвата стрима — отказ отвечает чистым 401 без единого байта ответа, успех регистрирует разговор как раньше. Попутная находка того же прогона — TERM-устойчивость C-клиента на диале — закрыта там же (стоп-флаг опрашивается в главном цикле) | e2e `interop/go-server-channel-e2e.sh`: валидный ключ → put+get byte-exact; неизвестный юзер → мгновенный чистый отказ без канала и без «lost conversation» в логе форка; go vet/test форка зелёные | — |
| B14 | **Фикс-волна аудита волны 21–22.10** (независимое ревью, 2026-10-22) — **ЗАКРЫТО 2026-10-22** | (1) **critical**: гейт «аутентифицированная беседа» из B3-сервера стоял только в reverse-ветке — `s3_srv_h3_channel_confirm` обслуживал session/sftp/direct-fwd каналы по факту открытия CONNECT-стрима без запроса: exec спавнился с identity демона **до аутентификации**, direct-fwd открывал цель (красная нога поймала: `BAD-CHANNEL-VERDICT confirmed=1` на старом коде); гейт перенесён в воронку `s3_srv_h3_channel_confirm`. (2) **major**: личность сессии жила в процесс-глобале `s3_srv_auth_user` — параллельный вердикт переименовывал сессии чужого соединения (хвост B9) → имя в `s3_srv_preauth_t.user`, снапшот по своему соединению, в лог канала добавлен `user=`. (3) **major**: контексты кодеков создавались на каждый кадр hot-path (`deflateInit2`/`ZSTD_compress`) → контексты на канал, reset на кадр, lz4 чист. (4) **major**: приём кадра 192 был fail-open (клиент декодировал что угодно) → fail-closed по **маске анонса получателя**: id вне анонса/без анонса = разрыв канала, чужой но анонсированный кодек декодируется one-shot (пин `-C` легален), dec-сторона клиента работает и без `-C` (конвенция выбора пира — на compress-e2e plain-ногах). Спека: SPEC-wire §15.2 дополнен правилом приёма | новая e2e `interop/preauth-channel-gate-e2e.sh` (red→green), юниты контекстов/маски в `tests/test_ssh3_compress.c`; ctest 46/46 release+asan; e2e-свип зелёный (pubkey/sftp-jail — окружение: go-клиент и юзер `s3jail`; p8-defaults idle-лег — известный флейк, соло зелёный на обоих деревьях) | — |
| B15 | **Хвосты аудита (minors, 2026-10-22)** | **ЗАКРЫТО 2026-10-22** (`4297772`), по пункту за правку: (1) huffman-энкодер — аккумулятор `uint64_t` с явными cast'ами вместо `s3_uint_t` (ILP32 больше не рассинхроняет учёт и запись; 64-битный кодеген не изменён); (2) фаззер в CI — ночной `fuzz.yml` на пресете `linux-fuzz` (clang, libFuzzer, asan+ubsan), сид-корпус генерится `s3_fuzz_gen_seeds`, каждый парсер получает лимитированное окно, репродьюсеры — в артефакты; (3) interop-харнесс включает `s3_enable_pktinfo` после bind (local-address путь больше не инертен); (4) граница lockout-имён = cap имени подключения (128, было 64 — логины 64–127 выпадали из защиты молча); printable-гейт бинда — только ASCII 0x20..0x7e (сырые 8-битные байты отказываются, юнит-ноги добавлены); (5) мёртвые хелперы удалены (`s3_ssh3_frame_data_bound`, осиротевший `s3_ssh3_compress_bound_max`); (6) bench-дока синхронизирована со скриптом (гейт `cmp`, 8 МиБ = 8 388 608 Б, раунды: план 7 против измеренных, потерянные каталоги результатов помечены), en/de синхронно; (7) TRAP stale CMake-кэша задокументирован в `CMakeLists.txt` у фичевых чеков | ctest 46/46; e2e контуров правок зелёные (reverse, compress, обе preauth, dos, aliveness) | — |
| B16 | **Кросс-ноги: стабилизация TCP-реверса в e2e** (остаток кросс-волны 2026-10-23) — **ЗАКРЫТО 2026-10-31** (`bef5098`+`0e32b6e`, тест-канон `bfe7c1b`) | TCP-кросс стоял на двух корнях сжатия (дефолт 906d73f включил 192 на forwarded-каналах обеих сторон): (1) **сервер** — `s3_srv_h3_channel_alloc` (единственная точка создания сервер-инициированных каналов: reverse forwarded-tcp/udp, forward-agent) не выбирал кодек соединения (NONE) — сжатые 192-кадры форк-клиента умирали «the payload does not decode», канал cancel, релей — тихая половина (DIAG: ch_alg=0 при pa->compress_alg=3); кодек выбирается в alloc теперь, оба вызывающих передают pc; (2) **клиент** — реверс-бридж `-R` знал только 94: сжатые кадры форк-сервера убивали бридж «the bridge unexpected message»; обе формы через `s3_ssh3_frame_data_parse`; (3) **попутный дефект хода** — декодированное тело 192 длиннее своего кадра: единый порядок перемещений затирал неразобранный хвост payload'ом (hexdump: сырые байты payload на месте заголовка следующего кадра) — порядок ходов по источнику (94-вьюха копируется до релокации хвоста, 192-скрэтч после) + рост аккумулятора как в recv-пути. **CLI-хвост**: `-R/-L`+команда — ssh(1)-канон: отказ снят (sftp/master остаются), сессия открывается при команде, вердикт завершает прогон с teardown форвардов; разбор опций останавливается на назначении (тихий обход зеркалит getopt: значимые шорты, опциональный `-C`, прекановые формы; дефис-слова команды едут дословно). Скрипт go-compat: устаревший пин версии `ssh3-c 0.1.0` и до-1e ожидание парольного дефолта приведены к канону | cross-reverse 4/4 ×5 прогонов; нога 9 PRODUCT-REVERSE-CMD-OK (релей 64 КиБ при живом `sleep`, exit 7 через вердикт; red = отказ старого бинаря); ctest 46/46 release+asan; полный e2e-свип зелёный (cli-compat, client-opt, s3cm, go-compat, pubkey, jump, compress, preauth ×2, dos, permit-open, gateway-ports, password-system, p8-defaults, conn-close, daemon-drain, idle-close, early-data, oidc, proxyjump, security-pass2/3, aliveness) | агент ✓ |
| B17 | **Клиентский `-J`: hop-хост не пинился** (находка ревью под инцидентом Tor-exit/Ebury, 2026-10-23) | **ЗАКРЫТО 2026-10-23.** `s3_cli_cert_check()` вызывался ровно один раз — для destination, а jump-хендшейк в `s3_cli_jump_dial` шёл сразу в JWT/Basic и CONNECT; TLS-слой везде `SSL_VERIFY_NONE`, так что активный MITM на первом хопе терминировал соединение и получал Basic-строку (пароль) в открытом виде — при том, что родительский Go-форк пиннит все хопы (`setupQUICConnection` для hop/proxy-jump/destination). Фикс: рефакторинг `s3_cli_cert_check` → `s3_cli_cert_check_conn(conn, hostkey)` (тело больше не привязано к `s3_cli_conn`/`s3_cli_hostkey`), вызов в `s3_cli_jump_dial` первым действием handshake-блока — до JWT/Basic/CONNECT; ключ hop = `jump_host:jump_port/ssh3-term` (port-default резолвится раньше, path = jump CONNECT target), `-o insecure`/strict-политика/TOFU действуют на hop автоматически | нога 18 `JUMP-PIN-MISMATCH-REJECT` в `interop/cli-compat-e2e.sh` (fresh home: dest-пин верен, hop-пин от чужого серта; **red на старом бинаре** — «accepted the hop certificate that misses the pin», **green rc 255** с маркером «does not match the pin»); в ноге же: jump-pin append в home перед leg 16 и перезапуск jump-демона (стенд одно-сеансовый: direct-udp биндится на lifetime демона; pid из `$(start_srv)` не переживает подкоманду — убийство по listen-форме). ctest 46/46 release+asan; client-opt/proxyjump e2e зелёные; clang-format по правкам чист | — |
| B18 | **Сервер держал закрытые клиентами соединения до idle-таймаута — «зомби» бенч-стенда** (находка bench p8, 2026-10-24) | **ЗАКРЫТО 2026-10-24.** Корень: клиентский teardown звал `s3_quic_close_connection(c, S3_ABORT)` — ветка **молчаливого** закрытия (RFC 9000 §10.1: CC-кадр не отправляется), сервер не видел ухода клиента и держал соединение (пулы, zstd-контексты) до idle (24 ч канона): микротест — 4 handshake / 0 close; утечка ~3,9 МБ на сжатое соединение (LSan чист — логическая), 63 сжатых sftp-get на одном демоне — стабильный отказ новых сессий («зомби»: listener жив, PTO-ретрансмиты без конца). Фикс: (1) teardown шлёт CC (S3_OK — immediate close NO_ERROR, финиш в posted-проходах); (2) страховка ack-слоя: dead-path guard — 7-й PTO-зонд подряд без единого ACK (backoff 64× базового RTO) закрывает соединение (покрывает пути без ICMP-фидбека; на loopback недостижим — ядро закрывает сокет клиента и ICMP unreachable убивает орфана мгновенно, это и проверяет нога 2); (3) маркер `INTEROP-CONN-CLOSE` в cleanup соединения для стендов. Эффект: RSS плоский (10,7 МБ за 40 сжатых get, +2 КБ/соединение против +3,9 МБ) | новый `interop/conn-close-e2e.sh`: 7 штатных сессий → 7 мгновенных close маркеров (red: 0 маркеров на старом коде); kill -9 клиент → орфан закрыт ≤15 с; ctest 46/46 release+asan; cli-compat/client-opt/proxyjump/compress e2e зелёные; clang-format по правкам чист | — |
| B19 | **Session-вывод не сжимался** (вскрыто bench p8, 2026-10-26) — **ЗАКРЫТО 2026-10-26** (`5529620`) | Серверный session-writer (`s3_srv_h3_channel_echo`) строил CHANNEL_DATA вручную, минуя кодек канала: сжатие по умолчанию покрывало sftp/forward, а консольный вывод (exec/pty stdout) шёл всегда plain — 108 КБ текста по проводу целиком. Клиент session-парсер не знал тип 192 — сжатый session-кадр рвал сессию («protocol violation»). Фикс: echo строит кадр через `s3_ssh3_frame_data_build` (negotiated codec + cutoff, plain-форма байт-в-байт совместима со старой), session_cli парсер выучил 192 (декод в переиспользуемый 1 МиБ scratch пула, точный packed_len), клиент биндит `compress_dec` в сессию после init. Эффект: 8 МиБ text через session — 28-31 КБ на проводе (~74×), мелкие кадры остаются plain (cutoff) | 8 МиБ session-get: wire 28-31 КБ при sha-корректности; ctest 46/46; conn-close/cli-compat/client-opt/compress/proxyjump e2e зелёные; README «Timings» секция | — |
| B19b | **Session-вывод на flow-control backpressure** (вскрыто B19, 2026-10-26; исходный диагноз «клиент не шлёт MSD» опровергнут трассировкой) — **ЗАКРЫТО 2026-10-27** (`06a0f9e` + волна 2) | **Четыре поддефекта** под одной крышкой. **(1) Сервер** (`app/ssh3_server.c`): output-sink'и считали S3_AGAIN фатальным — «session output send stalled», непосланный чанк терялся, pump рвал сессию у начального окна 1 МиБ. Фикс: pending-очередь на канал (`s3_srv_fwd_append` + `s3_srv_session_flush` + 50 мс `sess_timer` — паттерн `fwd_in`/`fwd_timer`), sink'и отвечают S3_BUSY, модульный pump (`s3_ssh3_session_srv.c`) прекращает чтение fd до опустошения очереди (pipe несёт backpressure ребёнку), fin после вердикта отложен до флеша (`s3_srv_session_finish`), busy-drain учитывает очередь. **(2) Клиент** (`s3_ssh3_session_cli.c`, кейс 192): `packed_len > end - p` → S3_ERROR вместо `goto partial` (192, разрезанный границей recv-чанка), и `p = end` после декода выбрасывал хвост чанка → protocol violation на 33–48 КиБ. Фикс: `goto partial` + `p += packed_len`; тесты 192_happy/192_split/192_multi. **(3) QUIC** (`s3_quic_streams.c`): `handle_max_stream_data_frame` дерейфил `qs->connection` (стрим ждёт ACK финального размера с `connection == NULL`) → segfault сервера. Фикс: флеш **до** close-чека — закрытый стрим с бэклогом принимает новое окно, close лишь на терминальном send-состоянии. **(4) Дедлок волны 2**: `finish` закрывал канал сразу после вердикта, пока в `qs->send` сидел хвост за окном (child outgrew окна до вердикта); MSD-продление клиента выбрасывалось в закрытом стриме → сервер ждал окна, клиент — данных. Фикс: `finish` держит канал, пока `qs->send.size > qs->send.offset`. Диагностический путь: перфрейм-lifecycle-трассировка (mk/pack/sent/free) вскрыла, что сервер отфреймил весь вывод и кадр 346 был ACKнут — «потеря» была мифом, дедлок жил в слое приложения поверх QUIC | iso-big (4 сессии по 8 МиБ на одном демоне, plain+compressed чередование): **4/4 sha=yes три прогона подряд** + чистый код после снятия DIAG; ctest 46/46 release+asan; пробы `temp/ssh3-deploy-053/b19b-*.sh` | агент |
| B6 | apt-репозиторий | reprepro на минисфоруме (хостинг — решение владельца), `Scripts/`-публикатор | чистая Mint VM: apt install |
| B7 | **arm64/arm deb+rpm (клиент+сервер)** — решение Пилота 2026-10-18: приоритет сейчас, хостинги массово внедряют arm (Graviton/Ampere) — **ЧАСТИЧНО 2026-10-21** (deb ✓, rpm: спека арх-независима и версия кросс-сборки берётся из констант источника ✓, но хост без кросс-поддержки rpmbuild чужую архитектуру не собирает — нужен arm64-хост или CI-раннер с кросс-пакетами) | кросс-тулчейн `gcc-aarch64-linux-gnu` + сборка arm64 OpenSSL 3.5 (build.sh fetch_bundle расширяется на arm64-дебы Debian), `patchelf`, deb/rpm клиента и сервера; linux-release arm64 ctest-лег | сборка зелёная, deb ставится на arm64-хост (Graviton/Ampere VM) |
| B8 | **Сжатие тела канала — «экономия трафика»** (перенос из F2; решение владельца 2026-10-21 — идёт первым в очереди работ, протокольная работа от платформы не зависит). **Ядро, формат и пути sftp + forward сделаны 2026-10-21; формат синхронизирован с go-форком 2026-10-22** (пакет `compress/` — deflate из stdlib, те же байты raw DEFLATE, что у C-порта, id lz4/zstd зарезервированы; capability в строке версии; разбор и запись кадра 192 в слое сообщений — декодер возвращает обычный кадр, потребители не тронуты; сжатие в единственной точке записи канала `channelImpl.WriteData` → покрыты sftp, сессия и форвард разом; тесты кодека, формата и пути записи; сторона сервера форка пока только **декодирует** — сжимать ей мешает отсутствие capability пира в аутентифицированном обработчике): capability-поле `compress=<список>` в строке версии (обе реализации чужие extras пропускают — переговор без нового сообщения и без таймаута), отдельный тип кадра 192 (сжатое тело, private-диапазон RFC 4253) с id алгоритма в теле, кодеки `none`/`lz4`/`deflate`/`zstd` с построчным порогом ZFS (сжал → не окупилось → шёл как есть) и пределом бомбы 16 МиБ; путь данных sftp (клиент жмёт, сервер распаковывает), e2e `interop/compress-e2e.sh` (1.44 МБ → 31 КБ на проводе, файл byte-exact). путь forward (бульк-релей) жмёт и распаковывает в обе стороны (переговор симметричен: каждая сторона жмёт то, что другая умеет декодировать). **ЗАКРЫТ 2026-10-22** — остатки сняты. Пути session/agent/CM покрыты единой точкой записи кадра `s3_ssh3_frame_data_build/parse`; формат синхронизирован с go-форком (`compress/`: deflate stdlib + lz4 через block-API pierrec + zstd через EncodeAll/single-segment; **сервер форка тоже жмёт** — неготированный кодек доезжает до аутентифицированного обработчика, `93594d3..ce072f4`); кодек lz4 в сборке (configure: zlib=1 lz4=1 zstd=1, ctest 46/46 release+asan, compress-e2e зелёный); клиент умеет принудительный кодек (`-C` авто, `-C zstd|deflate|lz4`, чужой кодек — явная ошибка без тихого отката). **Замер на реальном pcap — `docs/BENCH-COMPRESS-2026-10-22.md`**: text 8,4 МиБ → **211 КБ на проводе кодеком zstd (41×)**, deflate 39×, lz4 32×; несжимаемый payload не раздувается (cutoff, плата нулевая); переговор форк↔форк выбрал zstd. Системные зависимости сборки: libz + libzstd + liblz4 (deb Build-Depends дополнен) | спека `docs/SPEC-wire.md` §15 + синхронизация формата с go-форком; byte-exact round-trip; ctest 46/46 release+asan; замер выигрыша на реальном pcap (методика R3) — исполнен; **решение владельца: системные зависимости разрешены** (libz + libzstd, позже + liblz4) |
| B9 | **Pre-auth состояние CONNECT — процесс-глобальное** (находка трассировки B1) | Буфер приёма, состояние парсера h3 и снимки полей (`:path`, `authorization`, `user-agent`) были **статическими глобалами** `app/ssh3_server.c` (комментарий в коде: «the harness drives a single request stream at a time, so the state below is static»). Второй CONNECT обнулял глобалы → **разрушался CONNECT первого клиента, который уже летел в сеть**: запрос не доходил до вердикта, клиент висел до своего дедлайна. Подмена полей (путь одной сессии с заголовком другой) в наблюдаемом сценарии не подтвердилась: вердикт считается в том же обработчике, где разобран запрос | **ЗАКРЫТ 2026-10-21**: состояние перенесено в per-connection (структура `s3_srv_preauth_t` на соединение, своя на каждое, смерть — с пулом соединения); e2e `interop/preauth-concurrent-e2e.sh` (разрезанный CONNECT + второй клиент в паузе: без правки первый клиент вис, с правкой оба обслужены — red→green), ctest 46/46, 13 e2e зелёные | — |
| B10 | **Граница таблицы блокировок — вытеснение живой записи** (остаток B2) | На жёстком пределе (4096 записей) новая запись вытесняет первую **без активной блокировки** — в том числе запись с недобранным счётчиком (1..max−1): её счётчик обнуляется, и перебор целевого аккаунта продолжается без счётчика. В go-эталоне карта неограниченная, такой ситуации нет | решение владельца: оставить (риск смягчён ростом таблицы и правилом «бронят только известные пользователи» — флуд выдуманными именами таблицу не заполняет) / вытеснять по времени последней неудачи / неограниченная карта, как в эталоне | агент (решение владельца) |
| B20 | **RFC 9114 §6.2/§6.2.3: соединение финализируется на неизвестном uni-типе пира (grease)** — находка живого интеропа 2026-10-29 (кейс: Rust-клиент ssh3-rust v0.2.4 не подключался к демону; Go-клиент к тому же демону работает). **ЗАКРЫТО 2026-10-31 — см. PLAN-CURRENT.md Блок 2c, коммит 152ad9d** | **Норма (RFC 9114, дословно).** §6.2: «Recipients of unknown stream types MUST either abort reading of the stream or discard incoming data without further processing. If reading is aborted, the recipient SHOULD use the H3_STREAM_CREATION_ERROR error code or a reserved error code (Section 8.1). **The recipient MUST NOT consider unknown stream types to be a connection error of any kind.**» §6.2.3 (Reserved Stream Types, grease `0x1f·N+0x21`): «These streams have no semantics»; «Endpoints **MUST NOT consider these streams to have any meaning upon receipt**»; отправитель волен закрыть стрим чисто или reset'ом (H3_NO_ERROR/reserved). §6.2: «transport parameters sent by both clients and servers **MUST allow the peer to create at least three unidirectional streams**» — это минимум, не потолок. **Нарушение.** `src/h3/s3_h3_uni.c:140-146` (`s3_h3_init_uni_stream`): гейт `n = qs->id >> 2; if (n >= S3_H3_MAX_UNI_STREAMS)` стоит **до чтения типа стрима**; нарушителем оказался четвёртый uni-стрим пира (grease-тип, never read) → `s3_quic_finalize_connection(pc, S3_H3_ERR_STREAM_CREATION_ERROR, "reached maximum number of uni streams")` + `s3_close_connection(c)` — connection error на неизвестном типе = прямое нарушение §6.2 «of any kind» и §6.2.3. Константа — `src/h3/s3_h3.h:46` (`S3_H3_MAX_UNI_STREAMS 3`; сам лимит законен как политика, нарушает способ enforcement'а). **Улика в журнале демона** (journalctl -u ssh3-server, 2026-10-29 16:45:18): `http3 init uni stream` ×4 → `quic close immediate term:0 drain:0 app error:259 "reached maximum number of uni streams"`; клиент получил `ApplicationClose: H3_STREAM_CREATION_ERROR`. **Сравнение реализаций.** Go-сервер (quic-go 0.63, `vendor/github.com/quic-go/quic-go/http3/conn.go:212-215`, default-ветка `handleUnidirectionalStream`): `str.CancelRead(quic.StreamErrorCode(ErrCodeStreamCreationError))` — «abort reading» с рекомендованным кодом = разрешённый §6.2 вариант, соединение живёт (поэтому Go-клиент с grease работает). Rust-сервер (vendored h3, `vendor/h3/src/connection.rs:494`): unknown uni → `stream.stop_sending(H3_STREAM_CREATION_ERROR)` — тот же разрешённый вариант. Rust-клиент ≤ v0.2.4 отправлял grease (отступ от SHOULD — закрыто в v0.2.5 `send_grease(false)`, временный обход). **Правки.** (1) `s3_h3_init_uni_stream`: читать тип uni-стрима **до** лимит-гейта; unknown тип → abort чтения стрима (stop_sending H3_STREAM_CREATION_ERROR, quic API) + discard — соединение живёт; (2) известный дубликат (второй control/encoder/decoder) — оставить connection error (законно: RFC 9114 §6.2.1, RFC 9204 §4.2); (3) счётчик известных uni — остаётся политикой приложения, unknown в счётчик не идёт. (4) Опционально: debug-строка «http3 unknown uni stream 0x…, discarded» для диагностики | критерий приёмки: interop/e2e — клиент с reserved uni (0x21) + payload держит соединение и проходит сессию (не рвётся, маркер conn-close отсутствует); ctest 46/46 release+asan; зелёная матрица с rust-клиентом v0.2.5+ (grease-off) и v0.2.4-стилем (grease-on) | агент, S (полдня с тестом) |
| B21 | **RFC 9001 §4.5: NST `max_early_data_size` = 16384 рвёт rustls-QUIC клиентов** (находка живого интеропа 2026-10-31; кейс: Rust-клиент ssh3-rust v0.2.6 отваливается сразу после CONNECT против демона с коммитом `4e42d5b`; Go/C/OSSL-клиенты не страдают). **ЗАКРЫТО 2026-10-31, коммит f55b280 — вариант (2): реклама и enable-хуки сняты до 0-RTT-волны, тикеты/resumption остались; приёмка живым rust-клиентом v0.2.6 (AUTH-OK + exec + ноль close errors), ctest 46/46, e2e-свип зелёный** | **Цепочка.** Коммит `4e42d5b` (2026-10-30, «session resumption groundwork (0-RTT stage 1)») включил 0-RTT-заготовку: `src/event/quic/s3_ssl.c:161` — `SSL_CTX_set_max_early_data(ssl->ctx, 16384)` + `src/event/quic/s3_quic_ssl.c:665-666/711` — `SSL_set_quic_tls_early_data_enabled(connection, 1)`. OpenSSL-сервер стал вкладывать в NewSessionTicket расширение `early_data` с `max_early_data_size = 16384` (TLS-уровневое значение 0-RTT-лимита). **Контрсторона — rustls-QUIC** (`rustls 0.23.46, src/client/tls13.rs:1539-1543`, обработка NST): «if cx.is_quic() { if let Some(sz) = nst.extensions.max_early_data_size { if sz != 0 && sz != 0xffff_ffff { return Err(PeerMisbehaved::InvalidMaxEarlyDataSize) } } }» — в QUIC-режиме TLS-уровневое значение NST обязано быть 0 или 0xffffffff (реальный лимит 0-RTT в QUIC несёт транспортный параметр, RFC 9001 §4.5); произвольное число = peer misbehaved → соединение рвётся сразу после handshake. Клиентская картина: pin Matches → CONNECT ушёл (журнал демона: HANDSHAKE-OK/AUTH-OK/H3-CONNECT-OK) → NST → разрыв («Connection error: ... TLS error: peer misbehaved: InvalidMaxEarlyDataSize»; «quic no hs keys, ignoring packet» в журнале — хвост после разрыва). **Почему остальные клиенты живы:** Go crypto/tls и OpenSSL-клиент значение NST не валидируют строго; rustls строг. **Кто нарушает:** по RFC 8446 §4.6.1 сервер волен вкладывать early_data в NST; по RFC 9001 §4.5 в QUIC это значение не используется и должно быть нейтральным — OpenSSL в QUIC-режиме не должен подставлять TLS-лимит 16384. Фактически: 0-RTT-заготовка включена раньше, чем реализован сам 0-RTT (комментарий `s3_quic_ssl.c:510` — 0-RTT-стримы не стартуют, stage 1), и включение ломает легальных строгих клиентов. **Правки (варианты исполнителю).** (1) Минимальный: в QUIC-режиме `SSL_CTX_set_max_early_data(ctx, 0xffffffff)` — нейтральное значение, rustls пропускает, quic-go игнорирует; честнее (2) убрать `SSL_CTX_set_max_early_data` + `SSL_set_quic_tls_early_data_enabled` до волны 0-RTT (stage 1 функции не несёт: 0-RTT-стримы не стартуют); (3) при имплементации 0-RTT включать в паре с реальным приёмом early data и прогоном rustls/quic-go/openssl клиентов в матрице | критерий приёмки: e2e — Rust-клиент ssh3-rust v0.2.6 живёт за пределами CONNECT против демона (сессия не рвётся на NST); ctest 46/46; матрица с rust-клиентом зелёная | агент, S |

| B22 | **Win-клиент: teardown-сегфолт при exec из Git Bash** — **ЗАКРЫТО 2026-11-07** (та же сессия). Симптом: успешная exec-сессия из Git Bash падала сегфолтом на выходе (rc 139, stdout-буфер гиб до смыва — вывод сессии терялся), флаттующе (2-4 из 5 прогонов), 0.5.10 == 0.5.11 (pre-existing); PowerShell — чисто. **Диагностика:** Event Log (сбой в ntdll, 0xc0000005 — heap), трейсы teardown с unbuffered stderr (упавшие обрывались между main-enter и post-loop), unhandled-filter + CaptureStackBackTrace → RVA → `x86_64-w64-mingw32-addr2line` (ImageBase 0x140000000): `s3_cli_tick_handler` (`ssh3_client.c`, строка `EnterCriticalSection(&s3_cli_ring_cs)`). **Корень:** фикс `25c3e7a` (0.5.10) добавил в `s3_cli_console_setup` (win) ветку «exec → удалить `s3_cli_ring_cs` сразу после инициализации», а `s3_cli_tick_handler` входит в секцию по `!s3_cli_no_stdin` на каждом тике независимо от arm-состояния → `EnterCriticalSection` на удалённой секции при каждом exec-тике — UAF, классический флаттующий heap-коррапт. **Фикс:** кольцевая секция живёт от `s3_cli_console_setup` до `s3_cli_console_done` в любой форме (гейт `s3_cli_ring_ready`); Delete перенесён из setup/done-под-thread-условия в done после остановки ридера; тик входит в живую секцию всегда (для exec-консоли ринг пуст — вхолостую безопасно). **Приёмка:** Git Bash exec ×10 rc=0 с полным выводом (было 2-4 падения из 5), пайп `printf \| ssh3 exec cat` ×3 rc=0 (S3-PIPE-*), `-n` ×3 rc=0, PowerShell ×5 rc=0; ctest 51/51; clang-format чисто | закрыто агентом в сессии 2026-11-07 (коммит — по решению владельца) |

**Заморожено (не планируем; условия разморозки):**

| № | Пункт | Условие разморозки |
|---|-------|--------------------|
| F1 | ~~QUIC-стек `src/event/quic/*` (~11.7k LOC)~~ | **ЗАКРЫТО 2026-10-21** — пасс-3 аудит стека (`docs/SECURITY_AUDIT_PASS3_QUIC_2026-10-18.md`): дефектов не найдено, пробы чистые; по разбору отчёта закрыты idle-таймер и путь локального адреса (ветка `fix/pass3-quic`) |
| F2 | Huffman/QPACK encoder/eviction, `s3_h3_uni/encode` — **ЧАСТИЧНО 2026-10-21** (huffman-энкодер ✓ PR #10; динамическая таблица отправки ✗) | **разморожен 2026-10-21** — условие «после B1» выполнено (B1 закрыт: литералы h3-полей — копии из пула соединения, риска UAF нет); **уточнение 2026-10-21**: у порта нет отправляющей стороны h3 — слой только разбирает (`s3_h3_parse.c`), кодировщик (`s3_h3_encode.c`) не вызывается никем, ответа h3 пишутся рукой в ssh3-слое — поэтому это фича, а не «включить готовый код»: нужен путь ответа через кодировщик, состояние таблицы отправителя, инструкции insert/duplicate/capacity, eviction и гейт по ack'у insert count. **Плюс (2026-10-21): сжатие данных канала — «архивация трафика» — вынесено из F2 в волну B как B8** (решение владельца: две системные зависимости — libz + libzstd — разрешены; здесь остаётся только h3-часть) |
| F3 | ~~arm64/arm deb+rpm~~ | **РАЗМОРОЖЕНО 2026-10-18** — переехало в волну B7 (хостинги внедряют arm) |
| F4 | darwin клиент | macos-раннер + OpenSSL darwin, при спросе |
| F5 | windows arm64 exe | **заморожено окончательно (2026-10-18)**: windows-ноутбуки на arm — редкость; revisit только при явном запросе пользователя |
| F6 | FreeBSD порт | kqueue-модуль + vmactions-CI + pkg-OpenSSL 3.5 + crypt_r fallback — при спросе; разведка VM первой |
| F6a | OpenBSD порт | kqueue-модуль (общий с F6) + crypt_r fallback — **пакета не будет**, пока системная политика TLS не изменится: в base — LibreSSL без QUIC TLS API, QUIC только через ports-OpenSSL 3.5 (линковка против ports не даёт пакетного пути) | при изменении политики TLS OpenBSD / появлении ports-OpenSSL 3.5 в статусе base-совместимости |
| F6b | **illumos порт — наравне с F6, заморожено 2026-10-21.** Объём: event-ports backend вместо epoll-шима (в illumos epoll есть — `usr/src/lib/libc/port/sys/epoll.c`, userland-шим над `/dev/poll`; `man7/epoll.7` предупреждает о гонках в многопоточности, `EPOLLEXCLUSIVE` → `EPOLLIGNORED`) + сборка OpenSSL 3.5 из исходников в локальный префикс (в illumos OpenSSL нет ни в дереве гейта, ни в IPS-издателе: `SSL_set_quic_tls_cbs` — 0 совпадений) + gcc `illumos/gcc` master (в базе 4.4.4, C17/OpenSSL 3.5 не собрать) + SMF-манифест вместо systemd (socket activation аналога не имеет → демон биндит UDP/443 сам, нужен root/`net_privaddr`) + IPS-упаковка + fsync-op в SFTP (в SFTP-сервере fsync нет — нужен для WORM-архива). Роль в проекте «распределённый ZFS»: illumos-узел — приёмник архивов и репликация `zfs send \| ssh3 \| zfs recv`; захват трафика на illumos невозможен (`/dev/net/tun` нет, только `snoop`/`ipf`/DTrace) → перехватчик живёт на edge-узлах. Разбор и план работ: **`docs/PORTING-illumos.md`** | целевая illumos-нода/проект + подтверждённая версия OpenSSL в IPS (`pkg info -r openssl`), либо явный запрос владельца. Порядок: B8 (сжатие канала) реализуется раньше этого пункта. Открытый вопрос от 2026-10-21 (не решено): анализирует ли узел трафик — от ответа зависит выбор `compression=off` на датасете (узел только принимает и хранит) против сжатия датасетом (узел анализирует); в первом случае разжиматель на узле не нужен вовсе |
| F7 | go: darwin CM unit-тесты | macos-раннер |

**Решения по остаткам пасс-3 аудита (2026-10-21):**

| № | Пункт | Решение |
|---|-------|---------|
| 1 | Runtime-проба `EXPORTER-SSH3` (§13.1) — единственная неисполненная проба пасса | **Исполнена**: байты экспортера двух сторон совпадают, негативный контроль (другая метка) расходится — `tests/test_quic_e2e.c`, случай `s3_test_quic_e2e_exporter` |
| 2 | I3-5 `disable_active_migration` не enforced | **Оставлено как в референсе** (nginx тоже не enforce'ит) и задокументировано в коде: флаг парсится и эмитится, ни одна конфигурация его не объявляет, enforcement не делается |
| 3 | §11.5: нереентерабельный `static`-буфер GSO | **Задокументировано** в коде: ограничение однопоточного event loop, форма референса |
| 4 | §11.5: алиасы строк `qc->ctp` в буфер TLS-расширения | **Задокументировано** в коде: буфер живёт столько же, сколько соединение; параметры читаются только в этот срок |
| 5 | §11.5: неограниченный `initial_max_streams_*` | **Задокументировано**, без clamp: значение — разрешение, а не резерв; сколько потоков откроем, решаем мы, а одновременные потоки ограничены flow control и памятью |
| 6 | §13.2: спуфнутому pre-auth пути не уходит ничего (строже RFC 9000 §8.2.1) | **Зафиксировано как поведение** в README (ru/en/de): усиление нулевое, безопасно; после handshake rebinding идёт по RFC 9000 §9.3.3 (PATH_CHALLENGE прежнему пути, откат на последний валидный) |

**Решения владельца 2026-10-21 по сжатию трафика (F2 → волна B, пункт B8):**

| № | Пункт | Решение |
|---|-------|---------|
| 1 | Системные зависимости | **разрешены две** — libz (zlib) + libzstd — вместо принципа «единственная системная зависимость — libcrypto» (`DEPS-QUIC.md`) |
| 2 | Профиль по умолчанию | канал по умолчанию **без сжатия** (`none`), включение — флагом (как `-C` в ssh(1)); для архивного конвейера — `zstd-3` |
| 3 | Cutoff-механика | **да** — по модели «fast»-уровней ZFS: сжал → выигрыша нет → шёл как есть (вместо детекта по magic bytes) |
| 4 | Импорт/разбор трафика на illumos-узле | **не решено** (владелец: «непонятно») → до решения проектируем вариант «узел не анализирует»: датасет `compression=off`, вся экономия — в канале; если узел будет анализировать трафик, сжатие в канале теряет смысл и меняется на сжатие датасетом |
| 5 | Порядок работ | **B8 идёт первым**: протокольная работа от платформы не зависит и проверяется на существующих стендах; платформенные порты (F6/F6a/F6b) остаются замороженными до своих условий |

**Календарь:** Mint 23 (base Ubuntu 26.04, OpenSSL 3.5.5) — декабрь 2026: апгрейд минисфорума (не в день релиза; полный бэкап) → RFS-пакеты напрямую, бандл-необходимость отпадает. WSL recreate на Ubuntu 26.04 — опция владельца. С 2026-10-21 хосты живут на bundled-канале 0.5.2-1 (server+client): v0.5.1 — пасс-3 аудит QUIC-стека с разбором отчёта (idle-таймер, путь локального адреса) и фикс wildcard-лисенера; v0.5.2 — волна A (jail SFTP, constant-time сравнения, фаззер h3-парсера, linux-клиент и checksums в ассетах). Раскатка на WSL и минисфорум сделана, откат на 0.4.1-1 отрепетирован (apt снимает ssh3c-libssl3 сам, по Breaks).

## 10. Настоящее докачивание доверия (AIA + root program) — внесено 2026-11-08; T1+T2 в рабочем дереве 2026-11-11 (коммитов нет), T3 не начат

Зеркальный трек для C-порта: go-форк `project/ssh3/docs/ROADMAP.md` R7; якорь — `docs/CERT-VERIFICATION-CANON.md` (путь «системный CA-стор»); докачанное доверие само якорем не становится. Побудительный кейс 2026-11-08: Go-клиент на Windows строит цепочку по статичному содержимому сторов (автообновление корней SChannel не наследуется) — на серверных SKU без ISRG X1/X2 LE-цепочки не верифицируются; ssh3-c на Windows системные сторы не читает вовсе, лист сервера в QUIC-handshake ехал без цепочки (починено в s3_ssl.c в тот же день — сервер отдаёт full chain, зафиксировано до релиза).

| № | Фаза | Содержание | Кэш |
|---|------|-----------|-----|
| 1 | T1 CA-bundle bootstrap — **в рабочем дереве 2026-11-11** | зашитый PEM + файл рядом — **сделано**: `src/ssh3/s3_ssh3_trust_roots.c` (генерированный hex-массив, C17 без `#embed`) из байт-точных PEM ISRG Root X1/X2 (`scripts/trust-roots/`, DER SHA-256 сверяются генератором `scripts/gen-trust-roots.py` против published-fingerprints — те же пины, что у Go `cabundle.go`); `s3_ssh3_aia_trust_bootstrap()` (`src/ssh3/s3_ssh3_aia.c`): embedded-корни в стор CTX (`X509_STORE_add_cert`) + юзер-бандл (`SSH3_CA_BUNDLE` env > `~/.ssh3/ca-bundle.pem`) через `SSL_CTX_load_verify_locations`; вызов в обоих клиентских CTX (dest + hop) до пинов; попутно bootstrap создаёт `~/.ssh3` (первый контакт: kh-аппенд/тикеты писали в несуществующий каталог — гонка с NST-персистом, e2e-находка) | bundle в комплекте клиента |
| 2 | T2 AIA-chasing — **в рабочем дереве 2026-11-11** | недостающие intermediates по `caIssuers`-URL, рекурсивно до якоря; недоступность сети — работа на stale-кэше — **сделано**: `src/ssh3/s3_ssh3_aia.{c,h}` (порт `cmd/aia.go` на C-семантику); триггер — missing-issuer класс `chain_err` (2/20/51) при не-self-signed листе; retry-хендшейк **не нужен** (record-only волна B-вер) — чейз пост-хендшейк, точка потребления `s3_cli_cert_check_conn`; гейт — `X509_STORE_CTX`: якоря = стор CTX (system ∪ embedded ∪ bundle ∪ пины), fetched + предъявленные — untrusted, никогда в стор; кэш `~/.ssh3/aia-cache/<SHA-256(url)>.pem` (0600, DER/PEM ответы оба, кап тела 256 КиБ, глубина 8, fetch 5 с — `s3_https_fetch_to`, бюджет 20 с); pass1 cache-first (тёплый кэш — ноль сети), pass2 network-forced (stale/poisoned не клинит, перезапись за ним); rogue-ответ нейтрализует сигнатурный чек `issued_by` | `~/.ssh3/aia-cache/` |
| 3 | T3 root program | `authrootstl.cab` (ctldl.windowsupdate.com): CAB-распаковка, CTL = PKCS#7 contentType `1.3.6.1.4.1.311.10.1` (спека MS-CRTD), подпись MS CTL-signer (signer зашит в бинарник — иначе циркулярное доверие), отбор корней; рядом `disallowedcertstl.cab` | бандл-файл, refresh по `nextUpdate` (7–30 дней); между обновлениями ноль запросов |

Безопасность: докачанное не создаёт доверие само (обязано выстроиться к якорю); CTL — подпись + пин известной-good версии в бинарнике; AIA-трафик светит IP в сторону CA, но не целевой хост. Порядок T1 → T2 → T3; T3 не блокирует ни один пункт плана; вход — решение владельца о политике доверия (T1 допустимо включить сразу как запасной якорь).

**Приёмка T1+T2 (2026-11-11, рабочий дереве):** ctest **52/52** release+asan (новый `tests/test_ssh3_aia.c` — 10 ног: caIssuers-извлечение, DER/PEM-парс, гейт, кэш round-trip, чейз-проходы, кэш stale/poisoned/offline, капы глубины/бюджета, bootstrap c fingerprint-пинами ISRG, complete-триггеры против живого TLS-хендшейка; сеть в юнитах — fetch-хук `s3_ssh3_aia_set_fetch`); mingw windows-core чисто; clang-format чисто; e2e `interop/aia-chase-e2e.sh` — **AIA-CHASE-E2E OK** (6 ног: leaf-only сервер + caIssuers-stub → chase+auth+пин, stale-кэш офлайн, rogue-ответ отказ, poisoned-кэш офлайн отказ, poisoned+stub → network-forced refresh, refresh-офлайн).

## 11. Находки сессии 2026-11-08/09 (переезд host-b→host-c, deployment на реальные хосты)

### 11.1 Сервер отдаёт leaf-only цепочку в QUIC handshake — ЗАКРЫТО релизом v0.5.14 (2026-11-10)

На живом развёртывании (host-c, LE-сертификат `host-c.example.net`, HTTP-01) Go-клиент на Windows
отказал в верификации: сервер 0.5.13 кладёт в TLS-контекст только лист
(`SSL_CTX_use_certificate`, `src/event/quic/s3_ssl.c:129`), цепочка intermediates в
handshake не попадает — клиент не строит путь к якорю.

| № | Пункт | Состояние |
|---|------|-----------|
| 1 | Фикс `s3_ssl.c` — лист в `use_certificate`, остальные PEM-блоки в `SSL_CTX_add_extra_chain_cert` (владение переходит к ctx), ERR_clear_error после EOF чтения хвоста PEM | коммит `14165c2`, ctest **51/51** release+asan |
| 2 | Ручные бинарники 2026-11-09 (md5 `b1e7da41…`) заменены пакетами 0.5.14-1: `ssh3-server-bundle` + `ssh3c-libssl3` на host-c и host-b, `ssh3-client-bundle` на host-b; сервисы active | живые хосты |
| 3 | Релиз v0.5.14: коммит `25a505b` + тег, main на GitHub; приёмка выполнена — цепочка верифицируется живым клиентом **без** `-insecure` (C-клиент 0.5.14 host-b→host-c, Go-клиент host-b→host-c, Go-клиент win-host→host-c: вердикт 401 после полного TLS+H3 — auth-пины демона host-c не заведены, решение владельца; до фикса тот же клиент отказывал x509) | закрыто |

### 11.2 Клиент: литеральный IPv6 в URL (`user@[addr]:port`) не коннектится извне при работающей доменной форме — ЗАКРЫТО разбором 2026-11-10: дефект НЕ клиентский, была ошибка наблюдения в уликах

Разбор 2026-11-10 (pktmon-захваты на win-host, матрица клиентов 0.5.12/0.5.14 × доменная/литеральная,
5+5 живых диалов): парсер (`s3_cli_operand_host`, `ssh3_client.c:4169`), скобочный порт-парсинг,
резолв-фаст-пат inet_pton и сокет по резолвнутому family (`ssh3_client.c:15931`) — чисты; обе версии
клиентов на литеральной форме доезжают до вердикта 10/10. Исходная улика «доменная форма на тот же
адрес» была ошибкой наблюдения:

| № | Факт разбора | Значение |
|---|--------------|----------|
| 1 | DNS `host-c.example.net` отвечает **LAN-адресом** `2a11:6c7:1102:f000::de6` (и через локальный роутер, и через 1.1.1.1 — ipv64-домен сам указывает на LAN GUA) | доменная форма едет **по LAN** всегда (сессия 2026-11-09 «работает» — это LAN-путь) |
| 2 | Литеральная форма — точный туннельный адрес `2001:db8:f05:667::2`, путь через туннель-брокер роутера (tb62/tb64, mtu 1420) | разный путь, не «тот же адрес» |
| 3 | pktmon: лежащий туннельный путь — 126 пакетов Initial ушли на верный адрес, **ноль ответов** (hs=0, точный кейс 2026-11-09); через минуты тот же клиент — 10/10 доездов | hs=0 = дроп на туннельном пути, флаттер, не клиент |
| 4 | tcpdump 2026-11-09 «пуст» согласуется: tcpdump на host-c не установлен вовсе; захват шёл не с того конца пути | улика не опровергает клиента |
| 5 | e2e-пин литерального v6-тракта уже стоит: `interop/af-unspec-e2e.sh` (v6-литерал без `-6`, AAAA-имя, `-4` форс) | регресс парсера/тракта ловится стендом |

Следствия для владельца: (а) ipv64-домен указывает на LAN GUA — извне LAN цепочка
`host-c.example.net` может не резолвиться в туннельный адрес, проверить желаемую форму записи в
панели ipv64; (б) флаттер туннельного пути (route64, reissue 2026-10-26) — отдельная
инфраструктурная тема роутера, к клиенту отношения не имеет.

Кейс 2026-11-09: `ssh3 -insecure user@[2001:db8:f05:667::2]:443/ssh3-term` с win-host →
`hs=0` (handshake не начался, setup timed out). **Одновременно** (тот же бинарник,
md5-идентичные копии, тот же адрес, та же минута) доменная форма
`user@host-b.example.net:443` → работает (e2e OK, exec+auth). Адрес домена — тот же
AAAA. Сервер жив и SNI-без подключений не отвергает (локальный пробник с самой машины
по `[addr]:443` → 401, TLS+H3 прошли полностью).

| № | Собранные улики | Значение |
|---|-----------------|----------|
| 1 | tcpdump на `route64-xxxxx` (вход интерфейса туннеля) во время литеральной попытки — **пусто**: ни одного UDP-пакета не прибыло | пакеты от клиента не доезжают до сервера вовсе; доменная форма в тот же момент доезжает и обслуживается → путь сервер↔интернет исправен, подозрение смещается на клиент: он либо шлёт не туда, либо не шлёт |
| 2 | Парсер скобок в коде: `ssh3_client.c:4020` — это ветка **jump-host** (`-J`); основной операнд-strip — `s3_cli_operand_host` (`ssh3_client.c:4169`), скобки снимает корректно | поверхностный осмотр дефект не нашёл; надо трассировать, что попадает в QUIC-dial: host, AF, порт |
| 3 | Не-скобочная форма `user@2001:db8:…::2:443` отказывается сразу («cannot resolve 2001:db8») — парсер рвёт по первому `:` | ожидаемо; скобочная форма — канон |
| 4 | TCP/80 inbound через тот же туннель работает (certbot HTTP-01 прошёл снаружи) | v6-путь win-host→туннель для TCP жив; проверять надо именно UDP/QUIC-ногу литеральной формы |
| 5 | Контекст: клиент Windows; на Linux-клиенте литеральная форма локально прошла (401) | гипотеза: Windows-специфика — например, QUIC-сокет создаётся как v4 (v4-mapped) и Initial улетают не туда; проверить клиентский packet capture (pktmon/netsh) на win-host: куда реально уходят Initial |
| 6 | Доменная форма работает всегда | workaround есть, дефект не блокирует эксплуатацию |

Следующие шаги разбора — **выполнены 2026-11-10**: (а) pktmon-захваты win-host — Initial уходят
на верный адрес, ответы зависят от живости туннельного пути; (б) парсер трассирован
(`s3_cli_operand_host` + скобочный порт) — чист, отдельный юнит не нужен (пин уже в
af-unspec-e2e); (в) AF сокета — по резолвнутому family на обеих формах; (г) путь —
подтверждён виновником (см. сводку в заголовке 11.2). Улика «тот же AAAA» из кейса
2026-11-09 — опровергнута захватами: доменная форма ехала на LAN-адрес.

### 11.3 RPATH-трап: сборка в WSL → деплой на Mint (несовпадение версий libssl)

Бинарник, собранный в WSL (Ubuntu 24.04, libssl 3.3/3.5-символы), на Mint 22
(OpenSSL 3.0.13) падает при спавне: `version 'OPENSSL_3.5.0' not found` — systemd
гонит сервис в crash-loop, снаружи выглядит как «сервер не отвечает» (hs=0), что
маскирует настоящую причину. Стоковый bundle-бинарник работает, потому что несёт
RPATH на приватную копию libssl (`ssh3c-libssl3` → `/usr/lib/ssh3-c/lib`).

| № | Пункт | Состояние |
|---|------|-----------|
| 1 | Оперативный фикс на host-b: `patchelf --set-rpath /usr/lib/ssh3-c/lib /usr/sbin/ssh3-server` → ldd ведёт на бандловый libssl 3.5 | применён, сервер жив |
| 2 | Для будущих ручных деплоев вне репо: собранный бинарник либо линковать к той же мажорной libssl, что у цели, либо сразу RPATH на бандловый libssl; diag-первые-шаги: `journalctl -u ssh3-server` до всяких tcpdump — crash-loop виден мгновенно | заметка в план |
| 3 | Попутные клиентские UX-хвосты (релизный чеклист v0.5.14) — **ЗАКРЫТО 2026-11-10**: дефолт порта 443 подтверждён живым прогоном (голый `user@host` → честный 401 прод-демона за 0.84 с; наблюдение «таймаута» было маской падавшего host-b); не-скобочная IPv6-форма → обе ветки «bad port in» operand-парсера и «cannot resolve» при `:` в хосте несут подсказку про скобочную форму; отсутствие `-6` задокументировано в `ssh3.1` (AF по AAAA без пиков, `-4`/`-6` — форс) | закрыто без кода-№1, правками №2/№3 |

## 12. Волна: Windows-клиент — inactive-холд и Ctrl+R reconnect (2026-11-10, ЗАКРЫТО)

## 12. Волна: Windows-клиент — inactive-холд и Ctrl+R reconnect (2026-11-10, ЗАКРЫТО)

Поведение PuTTY-канона для интерактивной консоли Windows: разрыв соединения (ребут сервера,
обрыв, жёсткий kill) не закрывает окно — title несёт метку `(inactive)`, баннер называет потерю,
`Ctrl+R` пере-диалит resolved peer в том же процессе, `Ctrl+C`/крестик выходят (255). Служит
только чистой интерактивной pty-консоли (exec/sftp/форварды/-N/CM/-J — прежний single-run
контракт); юникс-ветка не менялась.

| № | Пункт | Факт |
|---|-------|------|
| 1 | Механика (`app/ssh3_client.c`) | `s3_cli_inactive_gate/wait/key`, `s3_cli_console_title` (SetConsoleTitleW, PuTTY-форма `ssh3 user@host:port (inactive)`), фаза холда держит reader/ring живыми (полный teardown разделён: `s3_cli_teardown_net()` без `console_done`), сброс статик `s3_cli_reconnect_reset()` по образцу jump-сброса, наружный reconnect-цикл main |
| 2 | Мгновенность холда | разрыв детектится по смерти **канала** (`s3_cli_chan_dead` в `s3_cli_chan_read`), а не по `qc==NULL` — finalize мёртвого conn едет на PTO-зондах минутами и держал окно-заложником |
| 3 | Транспорт-фикс (обе платформы) | `s3_quic_input_handler`: UDP-recv `S3_ERROR` (win `WSAECONNRESET`-яд после send в закрытый порт, unix ECONNRESET-эхо) закрывает conn сразу — прежде silent-keep держал win-conn зомби вечно, и dead-path-зонды не успевали |
| 4 | Re-entry консоли | повторный диал не пере-инициализирует живую консоль (гвард `ring_ready`): двойной `InitializeCriticalSection` + второй reader-поток глухили клавиатуру после reconnect |
| 5 | Приёмка на живом стенде w11-test-vm (локальная учётка, 4 vCPU, автологин) | graceful рестарт демона → баннер мгновенный; `SIGKILL` демона (host-c-стенд, порт 18446, passfile-auth) → баннер за секунды (WSAECONNRESET → close); Ctrl+R → `SESSION-REUSED 0` (fresh — тикет сгорел) → новый шелл, клавиатура живая (`ffff` дошли до bash); Ctrl+C → выход; крестик → закрытие |
| 6 | Доки | usage (win-блок), `packaging/debian/ssh3.1` §INACTIVE SESSION |

Хвост (закрыт волной 13, ниже): **0-RTT переиспользование не срабатывает** — второй диал при
живом `c`-тикете даёт `SESSION-REUSED 0` (и WSL, и win-клиент против 0.5.14); exec-прогоны
мгновенно закрытой сессии тикет вообще не собирают (NST не успевает). Попутно UX: `-o` ключи
не канонизируют дефисы (`StrictHostKeyChecking` ≠ `strict-host-key-checking`).

## 13. Волна: тёплый 0-RTT reconnect — персистентные тикет-ключи, сбор NST, `-o`-фолдинг (2026-11-11, ЗАКРЫТО)

Диагноз оказался не «клиент не предложил» и не «сериализация DER»: OpenSSL 3.5 при
вооружённом early data (`max_early_data > 0`) без `SSL_OP_NO_ANTI_REPLAY` выпускает
**stateful-тикиеты** — тело тикета есть индекс внутреннего кэша сессий сервера
(`construct_stateful_ticket`, ticket_key_cb не вызывается вовсе). Работавший «two runs
against one daemon» стадии 2а ехал на этом кэше; рестарт демона убивал кэш вместе со всеми
тикетами → честный 1-RTT. Рецепт nginx-канона: `SSL_OP_NO_ANTI_REPLAY` — тикеты становятся
stateless (полное состояние сессии в теле), ответственность за replay забирает ssh3-слой
(контракт 425/401, auth вне replay-окна — уже в коде).

| № | Пункт | Факт |
|---|-------|------|
| 1 | Сервер: персистентные ключи (`s3_ssl.c`) | `s3_ssl_ticket_key_file()` — файл формата nginx 80 байт (16 name + 32 hmac + 32 aes; legacy 48 байт = aes-128/короткий hmac); нет файла → генерация 0600, битый → регенерация с warning. Дефолт пути — рядом с приватным ключом (`session-ticket.key`), флаг `--session-ticket-key-file`; отказ пути не валит демон (warning, ключи в памяти) |
| 2 | Сервер: stateless-тикиеты | `SSL_OP_NO_ANTI_REPLAY` в `s3_ssl_create`; полёт урезан до одного тикета (`num_tickets(1)`), явный lifetime 12h (`SSL_CTX_set_timeout`) вместо молчаливого дефолта |
| 3 | Клиент: сбор NST на быстром закрытии | счётчик `tickets_n` в ssl-conf; single-run выход качает event-цикл до свежего тикета или 200 мс (обычная цена ≈0; мёртвый коннект и reconnect-холд скипают) — кэш после каждого прогона несёт возобновляемый тикет |
| 4 | Клиент: диагностика холодного диала | `-v`: `SSH3-TICKET-COLD <причина>` (файл/чужой хост/просрочен/битый) и `SSH3-TICKET-LOADED`; `s3_ssl_ticket_load` возвращает статус+причину |
| 5 | Буфер строки кэша | stateless-тикет 1162 Б (hex 2324) резал `line[2048]` пополам — d2i давил обрезанный hex («cache line is damaged»); буфер зеркалит капу персист-стороны |
| 6 | `-o`-фолдинг | ключи сворачивают регистр и `-`/`_` (`StrictHostKeyChecking` ≡ `strict-host-key-checking` ≡ `strict_host_key_checking`), длинные формы `-insecure`/`-strict-host-key-checking` тоже; леги 4b/4c client-opt-e2e |
| 7 | Приёмка | unit `test_ssl_ticket_key_file` (формы файла, рестарт-персистентность ключа, регенерация, legacy); e2e `s3_test_quic_e2e_restart` (две жизни env, тот же ключ-файл, REUSED 1 + свежий NST); `early-product-e2e.sh` лег 3 «рестарт демона → REUSED 1» + diag-маркеры; живой пробник cold-exec → restart → warm — зелёный |
| 8 | Trust model resumed-диалов | resumed-handshake не предъявляет НОВЫЙ сертификат — вердикт едет по сертификату исходной сессии из тикета (`SSL_get1_peer_certificate` возвращает peer-cert сессии): пин(a)+тикет эпохи a → тёплый диал проходит (лег 5 WARM-CONTINUITY), холодный диал ловит ротацию (лег 5b PIN-MISMATCH, дрель MITM), сессия чужой эпохи под старым пином → отказ (лег 6b RESUME-PIN-REJECT). Ранний скип проверки (нет серта pre-handshake, `s3_cli_early_init`) покрыт hs_done-вердиктом и 425/401-ретраем (B17). Механика Residence: файл тикет-ключа — тот же домен компрометации, что priv.key (0600, рядом); кандидат волны 14 — continuity-заголовок сервера; API `SSL_set_quic_tls_early_data_context` в OpenSSL 3.5 нет — TLS-слойный биндинг недоступен |

## 14. Волна 14: хранилища доверия + клиентские сертификаты (план 2026-11-12, решено владельцем)

Два хранилища на обеих платформах и на клиенте, и на сервере: **собственное** (браузер-модель:
зашитые корневые сертификаты + пользовательские файлы, допустимо решением владельца) и
**системное** (платформенный стор). Дефолт в последствии — системное; собственное — ключом
запуска или строкой конфигурации. У клиента может быть свой сертификат — сервер проверяет его
против того же якорного аппарата. Собственный центр сертификации — фаза 4, заморожено, вход —
решение владельца.

### Решения владельца (2026-11-12, зафиксировано)

| № | Решение |
|---|---------|
| 1 | Зашитые корневые сертификаты — основа собственного хранилища; браузер-модель признана допустимой |
| 2 | Состав зашитого набора — расширенный публичный набор (Mozilla CCADB, ~150 корней), поэтапно: сейчас ISRG X1/X2 (уже в бинарнике, `b0896ad`), полный набор — отдельная подзадача фазы 1 |
| 3 | Режим `system` = системное ∪ зашитые ∪ пользовательские файлы (браузер-семантика «ship + system», никогда не хуже системы). **Пины known_hosts работают при любой политике всегда** — отдельный канал доверия, вердикты 2.3–2.5 от корней не зависят |
| 4 | Обновление набора корней — задача планировщика раз в сутки: `ssh3 --trust-update` (тихий режим) кладёт файл-надстройку `~/.ssh3/trust-bundle.pem` **поверх** зашитых; скачивание верифицируется зашитыми корнями (замкнутого круга нет — первый набор приехал с программой); запись атомарная (tmp+rename) с манифестом SHA-256; офлайн — тихий пропуск |
| 5 | Дефолт переключается на `system` только когда системное хранилище полностью протестировано и признано рабочим на живых тестах **вместе с механизмом докачки недостающих корней системными средствами** (win: Crypt32 auto root update — SChannel-докачка с Windows Update; linux: штатный ca-certificates). До того дефолт — `own`, одна честная смена дефолта |

### Фазы

| № | Фаза | Содержание | Статус |
|---|------|-----------|--------|
| 1a | Собственное хранилище клиента (win+linux) | модуль `s3_trust_store` (билдер якорного стора из источников); политики `own` \| `system`; ключ запуска `-o TrustStore=…` + `--trust-store` + строка конфига `~/.ssh3/config`; own = зашитые (ISRG) ∪ `~/.ssh3/trust-bundle.pem` ∪ `~/.ssh3/ca-bundle.pem` ∪ пины (канал вне стора); юниты с fetch-хуком (сети нет) + e2e; дефолт фазы — `own` | **код в ветке feat/trust-store**: `src/ssh3/s3_trust_store.{c,h}` (parse/name/build + тест-хук пути оверлея), из AIA экспортирован `s3_ssh3_aia_state_dir`; CLI: `-o TrustStore`, `--trust-store` (pre-scan + dispatch), config `TrustStore` (молчаливая толерантность канона), оба диала (dest + hop) через `s3_trust_store_build`; юниты `tests/test_trust_store.c` (parse; own-набор; system-объединение детерминированно через SSL_CERT_FILE; оверлей-файл), e2e `interop/trust-store-e2e.sh` (4 ноги: отказ значения -o, отказ --trust-store, own-TOFU, system-диал); usage/`ssh3.1` дополнены; ctest 53/53 release+asan, mingw чисто, формат чисто |
| 1b | Расширенный зашитый набор | генератор по полному списку Mozilla CCADB (сверка DER SHA-256 каждого корня, как сейчас для ISRG), регенерация + review diff, размер бинарника в отчёте приёмки | **выполнено 2026-11-12**: `scripts/gen-trust-bundle.py` (вход — снапшот CCADB CSV, без сети: фильтр Trust Bits ∋ Websites (112), TLS-distrust строки вон (3), DER SHA-256 каждой строки сверяется с fingerprint-колонкой отчёта — жёсткий гейт; дедуп по отпечатку; ISRG X1/X2 — обязательные члены, отпечатки пинов сверены с отчётом), снапшот `scripts/trust-roots/ccadb-2026-11-12.csv` (SHA-256 файла в шапке сгенерированного .c); PEM-снапшоты isrg*.pem и старый gen-trust-roots.py сняты. Зашито **109 корней** (161 КБ PEM); клиент 586К→746К (+160К), сервер без изменений. ctest 53/53 release+asan, mingw чисто, e2e зелёные. Примечание: сверка «корень против отчёта» доверяет каналу скачивания отчёта (https + стор машины сборки) — компенсация: снапшот CSV в репо + human review diff при регенерации |
| 1c | Обновляемая надстройка + шедулер | `ssh3-cert --trust-update` (тихий/подробный режим); регистрация задачи планировщика раз в сутки: linux — systemd user timer (или crontab-строка), win — Task Scheduler; поверх зашитых, удаление файла — откат к зашитым | **выполнено 2026-11-12**: `s3_trust_update_run()` в `s3_trust_store.c` — fetch (`s3_https_fetch_to`, 30с, кап 4 МиБ, статус 200) → валидация PEM-walk (каждый блок — серт, пол 30, тест-хук) → атомарная посадка tmp+rename 0600 `~/.ssh3/trust-bundle.pem` + манифест `.pem.man` (url + sha256); любой отказ оставляет прошлую копию (офлайн-прогон шедулера — норма); CLI: **`ssh3-cert trust-update`** (exit 0 fresh / 255 stale) + `--trust-update-url` (дефолт curl.se/ca/cacert.pem — Mozilla-набор); юниты (fetch-хук, пол 2, отказ битого тела и недобора); шедулер-комплект: `packaging/systemd/ssh3-trust-update.{service,timer}` (user-юниты, OnCalendar=daily + RandomizedDelaySec, Persistent, ExecStart=ssh3-cert) + install развозит их в `usr/lib/systemd/user/` (включение — `systemctl --user enable --now ssh3-trust-update.timer`), win — строка schtasks в мане/usage при фазе 2 живой приёмки. **livetest 2026-11-14**: linux user timer (WSL, `tests/linux/livetest-timer.sh`) — enable → schedule → service run → живой fetch curl.se → bundle+manifest (sha256 match) → rollback — **OK**; win schtasks (VM, оба токена HIGHEST/LIMITED, `tests/win/livetest-schtasks.ps1`) — механика create/run/poll/delete **OK**, но `ssh3-cert --trust-update` fetch в session 0 детерминированно fail/hang — пере-классифицировано 2026-11-15: не дефект mingw-сборки — песочница агентской сессии (WFP-правила Codex Sandbox Offline, ALE_USER_ID = учётка CodexSandboxOffline) рвёт исходящий TCP не-allow-листнутых бинарей (RST после ClientHello, SSL_ERROR_SYSCALL; loopback-фетч того же бинаря здоров — прибор FETCH-DIAG); реальная верификация mingw-фетча — интерактивный прогон с десктопа владельца; **OpenWrt (dev VM, нативная сборка gcc-14.3 дистрибутива, линковка против staging dev-версий той же релизной версии 3.5.9-r1, рантайм — системные apk)**: fetch curl.se → bundle+manifest — **OK**, cron-строка /etc/crontabs/root (busybox crond) add/verify/remove — **OK** (`tests/openwrt/livetest-units.sh`, `tests/openwrt/livetest-e2e.sh`) |
| 1d | **Утилита `ssh3-cert` — разделение PKI-жизни от демона** (решение владельца 2026-11-12: OpenWrt flash/память) | новый бинарь: каркас с подкомандами — `trust-update` (перенесён с клиента: определение, pre-scan, dispatch, usage — сняты с `ssh3`), `ticket-key file` (генерация 80-байтного ключа до первого старта демона — `s3_ssl_ticket_key_file_new()` экспортирована из s3_ssl), `keygen/selfsign/csr/sign` — заглушки фаз 3/4. Аудит системных PKI-утилит: Ubuntu/Debian — openssl CLI предустановлен; **OpenWrt — openssl-util отдельный пакет, не гарантирован**; Windows — certutil/PowerShell системные (ed25519 не умеют), openssl — только с Git/vcpkg; ticket-key форма — системных утилит нет. Вывод: реализация через уже линкованную libcrypto (ни байта новых зависимостей). debian: `ssh3-cert.install` (usr/bin); man `ssh3-cert.1`; клиентский man — строка отсылает к ssh3-cert | **выполнено 2026-11-12** |
| 2 | Системное хранилище + серверные сторы | win: Crypt32-мост (сторы ROOT/CA + Disallowed как диз-фильтр + докачка недостающих корней системными средствами); linux: формализация default paths; тот же билдер на сервере (потребность — верификация клиентских сертификатов фазы 3); живая приёмка → критерий решения владельца о дефолте `system` | **код в ветке feat/trust-store**: `s3_trust_system_paths_apply()` (os-развилка): unix — `SSL_CTX_set_default_verify_paths` (distro store, SSL_CERT_FILE/DIR хуки работают); win — `src/os/win/s3_trust_paths.c`: Crypt32 `CertOpenSystemStoreW` ROOT/CA → d2i → стор, `Disallowed` — exact-DER диз-фильтр (корни, выведенные SChannel-автообновлением, не входят); builder зовёт мост по политике `system`; юнит-развилка (unix strict-part, win ≥ own). ctest 53/53 release+asan, mingw чисто (crypt32 линкуется), формат чисто. **Остаток фазы 2: живая приёмка на реальной Windows машине** (Стор ROOT/CA с SChannel-докачкой, Disallowed-поведение) — критерий решения о дефолте `system`; серверная сторона — файл якорей уже потребляется builder'ом, специфика фазы 3. **живая приёмка выполнена 2026-11-13** (VM SSH3VPN-W11, `run-acceptance-vm.ps1`: снапшот стора, Crypt32-мост, ADD-ROOT и DISALLOW мутации с guard-rollback — зелёная). **докачка корней доказана живо 2026-11-14** (`tests/win/system-auto-update.ps1` в VM: ISRG Root X1 удалён из LocalMachine\Root → schannel-триггер letsencrypt.org → корень вернулся через Windows Update root program → dual-scope мост видит refill → guard-restore без дрейфа) — входной критерий решения владельца о дефолте `system` по докачке закрыт |
| 3 | Клиентские сертификаты | TLS 1.3 client-cert в QUIC handshake; клиент `--cert/--key`; сервер: политика `ClientCert=none\|optional\|require` (дефолт none — совместимость), верификация клиентской цепочки против якорного аппарата фазы 2, маппинг SAN/CN → user как ещё один auth-backend; канон 2.x дополняется | **выполнено 2026-11-13** (`e3477ef`): сервер — `s3_ssl_server_client_cert(ssl, ca_file, require)` (CA-файл → якоря ctx + client CA list в CertificateRequest; verify `SSL_VERIFY_PEER` + `FAIL_IF_NO_PEER_CERT` при require; record-only callback → per-conn `client_cert_err`); вердикт — `s3_ssl_client_cert_verdict()` в цепочке auth (первый шаг при вооружённой политике; valid → маппинг через `s3_ssh3_auth_cert_user()` (SAN spki:/email → CN) → auth user gate → 200; absence при optional → старые бэкенды; require без CA → отказ на старте). Клиент — `--cert/--key` (пара в ctx через `use_certificate_chain_file`+`use_PrivateKey_file`+`check_private_key`, несоответствие — отказ на диале). Пер-конн re-arm — `s3_ssl_conn_verify_client()` (живые коннекты до arm). Юниты: handshake-ноги (require+leaf/require+keyless-умирает/optional+keyless-declined/foreign-err=18) в `test_quic_ssl`; маппинг spki/email/CN в `test_ssh3_auth_srv`. ctest 53/53 release+asan, mingw чисто. **выполнено 2026-11-14** (e2e + живая приёмка): interop `client-cert-e2e.sh` — 6/6 ног (добавлена нога 6: ghost-идентичность без passwd + `--run-as-user off` → 200, ловит регресс проводки); живая приёмка VM SSH3VPN-W11 → minisforum :8443 (require, run-as off, не-root демон) — **3/3 ноги зелёные**: require+alice (SAN spki) → 200, спавн под демоном (`rides: alice`); require без серта → отказ (255); foreign self-signed → 401, вердикт `err 18`. Попутно пойманы и исправлены: client-cert путь звал passwd-гейт **безусловно** (basic/jwt пути обёрнуты `s3_srv_run_as &&` — в живом не-root демоне узнаваемый по серту user без passwd-записи ложно 401) — guard поставлен; `s3_log_error` (кастомный slprintf) не знает `%ld`/`%.*s` — 3 вызова переведены на `%s`/`%d` с явными кастами, номер верификации печатается. **OpenWrt-нога 2026-11-14**: нативная сборка в OpenWrt-dev VM (gcc-14.3 дистрибутива, системные библиотеки, линковка против staging dev-версий той же релизной 3.5.9-r1) — юниты **53/53** (`tests/openwrt/livetest-units.sh`), живые dial-leg'и OpenWrt-клиент → igal (system+LE по SAN-имени, own+TOFU) и → WSL — **5/5** (`tests/openwrt/livetest-e2e.sh`: system+LE ride, own+TOFU ride, client-cert require+alice ride, отказ no-cert, отказ foreign) |
| 4 | Собственный центр сертификации | **РАЗМОРОЖЕНО 2026-11-20 (решение владельца)** — волна 19, см. §19. `ssh3-ca` (init / sign-server / sign-client / revoke / rotate): корень CA — один якорь инсталляции в trust-bundle; серверные серты от CA пинуются клиентом как обычные якоря; клиентские — верифицируются сервером механикой фазы 3 | волна 19 |

## 15. Волна: pass 5 ревью безопасности — фикс-волна (2026-11-15, af5562d + b13d259)

Сторонний агент вёл pass 5 ревью в своём окружении (v0.5.16-эпоха; части 1–2 завершены:
2×P1, 1 P0-in-waiting, ~13 P2; часть 3 QUIC-стек ~11K строк — придёт через ~3 дня).
Сверка находок с текущим деревом: 15 живы, 1 ложная (legacy 48-byte halves — совпадает
с nginx 1.31.7 дословно). Коммит af5562d — предшествующий exporter-фикс (§14 хвост),
b13d259 — фикс-волна ревью.

| № | Пункт | Факт |
|---|-------|------|
| 1 | **P1 SSRF + CRLF в AIA chase — ЗАКРЫТО** | политика `s3_ssh3_aia_url_admissible()` (aia.c): контроль-байты (<0x21/0x7f) на всей строке, scheme http/https only (case-fold), бан loopback/private/link-local — литералы (inet_pton v4/v6, v4-mapped — правила v4) и resolved-ответы (getaddrinfo walk, resolve-хук для юнитов); ULA/fe80/fc00/ff00::/мульткаст; S3_AIA_ALLOW_PRIVATE — клапан корпоративной PKI (env территории владельца, сертификат его не ставит); defense-in-depth: fetcher (`s3_https_fetch_to`) отказывает контроль-байты в host+path для всех вызывающих (OIDC чист). Гейт — в default_fetch (injected hook = контракт «нет сети», fixture-URL не диалятся). Юнит-нога test_url_policy (v4/v6 диапазоны, литералы, CRLF, схемы, хук, клапан); e2e нога 7: приватная цель без клапана → отказ + стаб несёт только curl-пробу готовности (слепой SSRF закрыт наглядно) — AIA-CHASE-E2E OK 7/7 |
| 2 | **P1 QPACK-таблица не отдавала память — ЗАКРЫТО** | записи декодера/энкодера и индексные массивы обеих таблиц — raw allocator (`s3_alloc`); evict освобождает per-entry, заменённый массив — немедленно (форма nginx ngx_alloc+ngx_free); `s3_h3_cleanup_table` освобождает остатки обеих таблиц. Пин churn (`s3_test_table_churn`): 500 циклов осцилляции capacity 4096↔64 с инсертом ~2 КиБ — инварианты bounded, ASAN чист (double-free ловится) |
| 3 | P0-in-waiting enc_insert — ЗАКРЫТО | размер инструкции через probe-форму энкодеров ДО записи в `buf[1024]` (`s3_h3_encode_insert_literal(NULL,…)` + capacity) — отказ до первого байта |
| 4 | ticket-cache unhex — ЗАКРЫТО | `s3_ssl_ticket_unhex(dst, dst_cap, …)` — ёмкость от вызывающего, oversize отказ до записи (строка кэша ~5 КиБ против `der[2048]` — ~511 Б smash невозможен) |
| 5 | req_sign контракт ёмкости — ЗАКРЫТО | `s3_ssh3_agent_cli_req_sign(p, cap, …)` — 0 при oversize до первого байта; пины границы (16/17/18/19 + blen) в test_ssh3_agent_client |
| 6 | trust-root длина — ЗАКРЫТО | массив фиксированного размера `pem[161154]`, длина через `sizeof()`; генератор пишет обе формы |
| 7 | предсказуемые .tmp — ЗАКРЫТО | `s3_ssl_tmp_open` / `s3_cli_tmp_open`: RAND-суффикс 4 байта hex + `O_CREAT\|O_EXCL` + retry на EEXIST (8 попыток); tickets (s3_ssl), known_hosts (обе платформенные ветки kh_replace); win — O_TEXT сохраняет прошлые line-endings |
| 8 | AIA-кэш: NOFOLLOW + кап — ЗАКРЫТО | store: `S3_AIA_O_NOFOLLOW` (guard `defined(O_NOFOLLOW)`) против preplanted-симлинка; кап 64 записей (`S3_AIA_CACHE_ENTRIES_MAX`, подсчёт *.pem через opendir) — свежий URL на полном кэше не хранится |
| 9 | бюджет chase — ЗАКРЫТО | `fetch_pt` несёт timeout; fetch_issuer передаёт min(остаток до deadline, 5с) — глубокие цепочки не едут 5 с/хоп мимо 20 с бюджета |
| 10 | cert-verify build-дерево | `S3CV_BUILD` оверрайд + деривация от пути скрипта (хардкод ~/git/ssh3-c снят) |
| 11 | reviewed-and-kept | flood-чек: множитель жив (`total > 8·payload + 8MiB`), control-only пол 8 МиБ на uni — KiB-масштаб легитимного трафика, без продемонстрированного обхода не трогаем; 0-RTT: auth вне early-окна — контракт 425/401-ретрая, P2 без воспроизведения state-changing фрейма |
| 12 | опровергнуто | legacy 48-byte halves — совпадает с nginx 1.31.7 (aes←buf+16, hmac←buf+32); send-хелперы и закрытое окно — send-путь изящен (`ready=0`, `len==0&&!last→S3_OK`), фатальные точки — receive-side нарушения RFC |

Приёмка: ctest **53/53** release + asan, **38/38** windows-core; AIA-CHASE-E2E OK (7 ног),
early-product OK (ticket-store tmp-путь), cli-compat OK; clang-format чисто. Свип
cert-verify при инвокации из харнесса умирает на epoll_ctl(1) EPERM (консоль-инициализация
клиентов) — контрольный прогон на stale-дереве v0.5.16 падает идентично: env-drift
инвокации, не волна; прогнать из живого WSL-шелла. Хвост ревью: часть 3 (QUIC ~11K строк)
— сверить актуальность по факту прихода pass5-part3-quic.md.

### Релиз v0.5.17 и раскатка (2026-11-15)

| № | Факт | Значение |
|---|------|----------|
| 1 | Версия 0.5.17: version.h + 4 deb-контрола + changelog + apk/rpm/openwrt (синк девяти файлов); v0.5.16-релизный коммит деб-контролы пропустил — build.sh чек отказывал; коммиты `6e870e8`, `7857d72`, `52e2a3b`, `e4edd86` | пуш ветки + тег v0.5.17 (перенос тега трижды: контролы, упаковка ssh3-cert, кавычка version.h) |
| 2 | **ssh3-cert в клиентских deb** (`52e2a3b`): bundle и sys каналы несут /usr/bin/ssh3-cert + man-страницу (упаковочный пробел фазы 1d) | CI-релиз собирает дебы с утилитой |
| 3 | Раскатка: Windows — `C:\Program Files\ssh3\{ssh3.exe,ssh3-cert.exe}` (bak `pre-0.5.17`); WSL — deb 0.5.17-1 ×3 + ssh3-cert; igal — server-bundle+libssl, socket active; minisforum — server+client+libssl + ssh3-cert, демон свежий | все четыре поверхности 0.5.17 |
| 4 | Верификация живыми диалами: WSL self-dial exec OK; Windows → igal :8444 по IP `-insecure` — exec OK (ai); версии `-V` 0.5.17 на всех | клиент и демоны 0.5.17 совместимы end-to-end |
| 5 | **Находка: SAN/пин-ландшафт DDNS-алиасов** — серты демонов покрывают ipv64 DNS-имена (minisforum.ipv64.de, igal.ipv64.net); диалы по алиасам (nim-rotator.mooo.com) и по IP честно отказывают матрицей (chain-OK + SAN-мисс → DECLINE) — старые пины маскировали алиасы; продление LE убрало маску. Решение владельца: перевыпуск сертов с нужными SAN (IP + алиасы) или смена имён диала | не дефект клиента |
| 6 | **Опровергнуто: UDP-v6 тракт жив** — hs=0 на :8444 шёл на livetest-слушатели `0.0.0.0` (v4-only); dual-stack `*:443` (systemd, BindIPv6Only=both) принимает v6 с Windows-сервера владельца — живой диал `[GUA]:443` exec OK. Livetest-серверы 8443/8444 сняты по test-lifetime; следующим livetest — dual-stack бинд | ложная находка снята |
| 7 | **Fix: per-address connect cap 5с** (`6381b32`) — общий дедлайн walk'а отдавал первому чёрнодульному адресу всё окно (SYN_SENT 30с, v4 хода не получал); капа при общем дедлайне, S3_CERT_DIAG-маркеры этапов фетча (env-гейт, шедулер-диагностика). ssh3-cert во все каналы: rpm (Source6/7 + %install/%files), apk client (data/), openwrt — отдельные пакеты `ssh3-cert`/`ssh3-cert-bundle` (обёртка LD_LIBRARY_PATH, файлы/usr/bin) (`ee60fac`); CI-матрица dispatch зелёная (43721564387, 5 джоб)
| 8 | Дифф-проверка пуша: волна несёт только doc-диапазоны IP; реальный GUA §11.2 уже на origin с прежних пушей (приватный репо) | скраб §11.2 — отдельное решение |


## 17. Реплей-нога парка: пакетный захват (2026-11-19)

Пакетный захват loopback-UDP (tcpdump, 3.4 МБ, 537 пакетов) во время session-park-e2e:

| № | Наблюдение | Значение |
|---|-----------|----------|
| 1 | run2-сокет: handshake 1200 → CONNECT/200 → **сервер шлёт датаграммы 62 347→62 149 байт** (реплей+маркеры) | сервер отправляет |
| 2 | Клиент: ноль ответов после 49.9с, сервер переходит на PTO-зонды 57 Б | клиент дропает входящие 62К дейтаграммы |
| 3 | Фикс: SO_RCVBUF/SO_SNDBUF 1 МиБ на диал-сокете клиента | не оказался достаточным — слой глубже |
| 4 | Приборы CLIENT: recv n=6 (заголовок) → -2 → -1; SERVER: out-sink rc=0 ×12 (реплей+маркеры ушли) | разрыв между QUIC-входом и клиентским парсером |

Вердикт: последняя миля (QUIC-вход → парсер 94-кадров на реаттачнутом канале). Следующий
прибор: дамп кадра на обеих сторонах (серверный frame hex vs клиентский parse hex).
Параллельно: exec-сессии паркуюсь (e1fad9f, команда один раз, stderr в дренаж),
SPEC-wire §17 (токен/парковка/реаттач/-n бюджет) + man AUTOMATIC MODE написаны.


## 18. CVE-2026-121481: EVP_EncodeBlock heap overflow (OpenSSL) — трекинг (2026-11-20)

Суть: переполнение буфера из-за целочисленного переполнения расчёта
размера при кодировании Base64 через EVP_EncodeBlock() с входом,
близким к INT_MAX (~1.5–2 ГБ одним вызовом). Исправление — OpenSSL
4.0.4+; в ветку 3.5 бэкпорта пока нет (статус: дистро-трекеры Debian,
Ubuntu, SUSE, RHEL, Gentoo, Arch).

Оценка экспуризма ssh3-c (проверено 2026-11-20):

| № | Поверхность | Вердикт |
|---|-------------|---------|
| 1 | Код ssh3-c: единственный вызов EVP_EncodeBlock — s3_ssh3_oidc.c:1684 (conversation nonce), вход `u_char raw[32]`, длина = sizeof (константа 32, ожидание n==44) | не затронут — триггер требует ~2 ГБ одним вызовом, недостижимо |
| 2 | Бандл libssl3 + Windows DLL: OpenSSL 3.5.9 (29 Sep 2026), оба дерева (unix + mingw) | уязвимый код несётся, но через ssh3-c не достижим; трекинг за бэкпортом в 3.5.x |
| 3 | Внутренние вызовы OpenSSL на пути атакующего (PEM/base64 крупного ввода) | нет — QUIC/TLS-путь base64 не использует |

Действия: следить за микрорелизами 3.5.x (бэкпорт) — при появлении
обновить оба дерева и пересобрать бандл/DLL; при апгрейде на 4.0.4+
— отдельная волна (QUIC TLS API 3.5 — текущий пол). Код ssh3-c не
меняется.

### 18.1. Анализ апгрейда 3.5 → 4.0.4+ по каналам пакетов (2026-11-20)

Факты 4.0: релиз 14.04.2026, новый ABI (soname libssl.so.4 /
libcrypto.so.4), API, помеченные deprecated с 3.0, удалены; QUIC API
стабилизирован; **4.0 — не LTS: поддержка до 14.05.2027** (4.1 вышла
10.2026); 3.5 — LTS до 2030. Сборка ssh3-c сидит на пинned-тарболлах
3.5.9 в трёх джобах CI (linux x86_64 / aarch64 / mingw64) + двух
локальных деревьях; системные каналы ездят на дистро-пакеты.

| № | Канал | Конфликт при 3.5 → 4.0.4 | Работа |
|---|-------|--------------------------|--------|
| 1 | deb bundle `ssh3c-libssl3` | внутри .so.3 → .so.4, имя пакета врёт («libssl3») | переименование пакета (ssh3c-libssl4) + Conflicts/Replaces + миграция хостов |
| 2 | deb clean | `Depends: libssl3t64 (>= 3.5)` — на дистро с 4.x пакета libssl3t64 нет | имя пакета libssl3t64 зависит от релиза Debian; условные Depends или бандл-канал (старые дистро всё равно в бандле) |
| 3 | rpm Fedora | авто-Requires по soname: so:libssl.so.3 → so:libssl.so.4 — нужен Fedora с OpenSSL 4 | сборка отложится до дистро-пакета 4.x |
| 4 | apk Alpine | makedepends openssl-dev>=3.5 + авто so:libssl.so.3 — релиз с 4.x только в edge/future | тайминг за Alpine |
| 5 | OpenWrt system | `DEPENDS:+libopenssl` — фида с 4.x может не быть | ждать фида; bundle-вариант не страдает |
| 6 | OpenWrt bundle | musl-кросс 4.0 — пересборка пакета с внутренними либами | работа, без конфликта |
| 7 | Windows | DLL имена libssl-3-x64 → libssl-4-x64 (import libs + Program Files ротация) | механика замены |
| 8 | CI | три pinned URL + cache keys + имена деревьев openssl-3.5 → openssl-4.0 | рутинная правка |
| 9 | Код ssh3-c | deprecated-since-3.0 API не используем (HMAC_Init_ex, TLS_client_method — не удалены); QUIC-входы стабилизированы | компиляция ожидаемо проходит; сверить QUIC-входы с migration guide 4.0 |
| 10 | Coexistence | бандл .so.4 в /usr/lib/ssh3-c/lib (runpath) + система .so.3 — разные soname | конфликта нет — runpath развязывает |

Стратегический конфликт: 4.0 не LTS (EOL 2027-05) — прыжок с 3.5 LTS
(2030) ради CVE-фикса покупает 13 месяцев поддержки и немедленный
чурн 4.1. Вектор: остаться на 3.5 LTS, ждать бэкпорт фикса в 3.5.x;
4.x — когда целевые дистро понесут пакет и/или выйдет 4.x LTS.
Поведенческий риск 4.0: более строгие дефолты верификации — прогоны
trust stores (волна 14) и -insecure путей перепроверить.

Быстродействие: готовых тестов версия-против-версии нет; стенд
bench/p7-compare.sh (throughput 512МиБ/8МиБ, cold handshake, mux warm
exec; медианы/p95, ротация c/go/openssh, sha256-гейт) параметризован
--c-build — A/B 3.5 против 4.0 прогоняется сборкой второго дерева
(~10–15 мин на сборку OpenSSL 4.0.4 + пересборка ssh3-c) и двумя
прогонами стенда. Публичных 4.0-vs-3.5 цифр почти нет (экосистема
измеряет rustls-vs-openssl). Рецепт A/B записан здесь.


## 19. Волна 19: ssh3-ca — собственный центр сертификации (2026-11-20, РАЗМОРОЗКА по решению владельца)

Решение владельца 2026-11-20: ssh3-ca разморозить, ssh3-cert — в
пакет (release-ассеты + Windows-канал), Windows-клиент обновляется
вместе с ssh3-cert.

### Дизайн v1

| № | Компонент | Содержание |
|---|-----------|------------|
| 1 | Бинарь `ssh3-ca` | `app/ssh3_ca.c`, ядро `src/ssh3/s3_ssh3_ca.{c,h}` — libcrypto X509-механика, ни одной новой зависимости |
| 2 | State `~/.ssh3/ca/` | `ca.key` 0600 (ed25519 корень), `ca.pem` (самоподписанный корень 10 лет, CN=ssh3-ca), `index` (плоский текст: serial \| type \| subject \| notafter \| status), `crl.pem` (после первого revoke) |
| 3 | `init` | генерация корня + индекс; существующий state — отказ (не затирать) |
| 4 | `sign-server csr.pem` | CSR → серверный серт (SAN из CSR, 825 дней), вывод cert+chain; серт пинуется клиентом как обычный якорь |
| 5 | `sign-client csr.pem user` | CSR → клиентский серт, SAN `spki:/email`/CN = user (маппинг механики фазы 3) |
| 6 | `revoke serial\|file` | отметка в index + `crl.pem` перегенерация (CRL подписан корнем); энфорсмент CRL на сервере — следующий инкремент, граница задокументирована |
| 7 | `rotate` | бэкап старого state, свежий init; старые серты требуют пере-выпуска (other-issuer) — печатается отчёт |
| 8 | ssh3-cert: `keygen`/`csr` | заглушки фаз 3/4 → код: keygen (ed25519/rsa2048, 0600), csr (subject+SAN) — клиентская сторона потока |
| 9 | Приёмка | юниты `tests/test_ssh3_ca.c` (red→green: init/sign×2/revoke/rotate/CSR-механика), e2e `interop/ca-e2e.sh` (init → sign-server → daemon с якорем → sign-client → dial --cert/--key → revoke → повторный dial отказ), ctest release+asan, mingw, man `ssh3-ca.1` |

Границы v1: CRL-энфорсмент на сервере и chain-роторация сертов —
следующие инкременты; пароль на ca.key — нет (0600 + владелец).

## 20. Волна 20: финальный отчёт pass-5 (PR #15) + nginx 1.31.9 (2026-12-05)

Источник: PR #15 `docs(audit): PASS-5 full line-by-line security review`
(report-only, дерево v0.5.16 @ 880a48a) и security-advisories nginx
1.30.7 / 1.31.9. Каждое утверждение сверено с main 303d0b1 (v0.5.22):
часть находок уже закрыта волной §15, остальное — ниже. Приёмка: ctest
56/56 в `linux-release` и `linux-asan`, clang-format — ноль новых
нарушений; e2e после правки «залипшего» ICMP-отчёта (§20.2, стр. 12):
`go-compat-e2e.sh` 20/0 в 4/4, остальные — 11/0, 7/0, 9/0, 23/0.

### 20.1. Что доказано неприменимым (код не менялся)

| № | Находка | Основание |
|---|---------|-----------|
| 1 | CVE-2026-121810 (nginx, UAF стримов HTTP/3) | триггер — `ngx_drain_connections` внутри `ngx_get_connection`; в порту `s3_get_connection` — `s3_pcalloc`, точек реентерабельности внутри `s3_quic_create_stream` нет |
| 2 | Остальные 9 CVE nginx 1.31.9 и CVE-2026-132779 | resolver, HTTP/2, mail, stream, proxy_protocol, `ssl_early_data` — этих модулей в порту нет |
| 3 | CVE-2026-121481 (OpenSSL `EVP_EncodeBlock`) | единственный вызов принимает `raw[32]` (`s3_ssh3_oidc.c`); трекинг — §18 |
| 4 | Дубли transport parameters (Q-3) | nginx 1.31.9 тоже не отвергает; значения повторно валидируются, security-эффекта нет |
| 5 | O-4 (`provider_ready` до загрузки JWKS) | fail-closed: с нулём ключей все токены получают `EKID` |

### 20.2. Исправлено (TDD, RED → GREEN в обоих пресетах)

| № | Область | Находки | Где |
|---|---------|---------|-----|
| 1 | OIDC (pre-auth P0 демона) | O-1, O-2, S-1: сегменты JWS и JSON-строки без ёмкости → переполнение стека | `src/ssh3/s3_ssh3_oidc.c`, `tests/test_ssh3_oidc.c` |
| 2 | JWT | J-1: переполнение `long long` в NumericDate — токен с 25-значным `exp` принимался | `src/ssh3/s3_ssh3_auth_jwt.c` |
| 3 | Клиент (P0) | C-45 CONNECT в `frame[1024]`; C-24, C-54 peer `maxPacketSize` → блок 33000; C-56, C-57 | `app/ssh3_client.c`, `src/ssh3/s3_ssh3_frame.{c,h}`, `tests/test_ssh3_frame.c` |
| 4 | Сервер (P1) | S5 pre-auth UDP-инъекция (гейт + привязка маршрутов к владельцу); S12 статический буфер кадра; S1, S13, S14 | `app/ssh3_server.c` |
| 5 | SFTP | SF-1 uid 0 при `-H`; SF-2 утечка fd; SF-7 path traversal; SF-4, SF-6 | `src/ssh3/s3_ssh3_sftp_{jail,srv,cli}.c`, `man/ssh3-server.8` |
| 6 | AIA / доверие | A-2 deadline чтения; A-1 DNS-rebinding (dial по vetted-адресам); F-3 TLS chase; S-1 (ч. 1) тикет-кэш; G-1 | `src/ssh3/s3_ssh3_aia.c`, `src/os/unix/s3_https_fetch.c`, `src/event/quic/s3_ssl.c` |
| 7 | H3 | 1.3 лимит секции (128 полей / 16384 байт); U-1 `payload_bytes`; U-2 `S3_AGAIN` в uni-send; B-3 | `src/h3/*` |
| 8 | H3, nginx 1.31.9 | 5 значений QPACK-статик-таблицы (RFC 9204: индексы 52, 57, 58, 62, 85) | `src/h3/s3_h3_table.c` |
| 9 | QUIC / core | Q-1 guard тега; выборка HP; Q-7 `memcmp` CID/токенов; `s3_quic_create_client_id`; K-1 `s3_create_pool`; §11.1, §11.4 | `src/event/quic/*`, `src/core/s3_palloc.c` |
| 10 | UDP | F-1 фолбэк `EMSGSIZE`: `vec.nalloc` не уменьшался за `vec.iovs`; дефолтный лимит кастовался в отрицательный `off_t` | `src/os/{unix,win}/s3_udp_sendmsg_chain.{c,h}` |
| 11 | fuzz CI | ежедневный scheduled-прогон падал с введения malloc-таблицы (20.11): харнесс раскладывает сессию руками и не отпускал её → LeakSanitizer, 430 байт | `tests/fuzz/fuzz_h3_state.c` |
| 12 | UDP, доступность (найдено при приёмке, существует до волны) | «залипший» ICMP-отчёт на общем сокете: сервер выталкивает данные ушедшему клиенту → порт закрыт → отчёт ждёт на сокете → первый `sendmsg` следующего входящего соединения возвращает `ECONNREFUSED`, датаграмма не уходит. Развилка «мягко/фатально» спрашивала только `IP_RECVERR` (IPv4), а `s3_enable_recverr` на IPv6-сокете ставит `IPV6_RECVERR` — любой IPv6- и dual-stack слушатель отвечал «фатально» и закрывал чужой хендшейк, клиент висел до ConnectTimeout. Проверка видит очередь ошибок обоих семейств (`s3_udp_errqueue_on`) | `src/os/unix/s3_udp_sendmsg_chain.c`, `tests/test_udp.c` (мёртвый порт → отчёт → невинная отправка, IPv4 и IPv6) |

### 20.3. Поведение, которое видит оператор

| № | Изменение |
|---|-----------|
| 1 | Датаграммы соединения без авторизованного CONNECT отбрасываются; маршруты обслуживает только соединение-владелец. Гейт липкий (`pa->authed`), чтобы новый CONNECT при `-M` не резал UDP-форвардинг работающих сессий |
| 2 | `-H` в chroot-режиме не авторизует идентичность без записи в passwd — канал отклоняется |
| 3 | https AIA-chase верифицируется по умолчанию; без доверия хоп падает fail-closed |
| 4 | SFTP `CREAT\|EXCL` не усекает существующий файл; рекурсивное скачивание отвергает имена с `/` |
| 5 | Лимит буквенного поля H3 8192 → 16384 (8.3-КиБ OIDC-bearer иначе не проходил); flood-check стал отношением |
| 6 | IPv6- и dual-stack слушатель: следующий клиент после ушедшего больше не висит на хендшейке — первый полёт уходит повтором push-цикла через 10 мс; мёртвое соединение закрывает drain очереди ошибок, как на IPv4 |

### 20.4. Остаток (backlog)

| № | Пункт | Почему остался |
|---|-------|----------------|
| 1 | Q-6: клиент сбрасывает Handshake-ключи до подтверждения хендшейка — клинч при потере Finished | нужен e2e с потерями пакетов; текущий порядок помечен в коде как намеренный |
| 2 | I3-5 `disable_active_migration` не энфорсится; D-1 lockout по имени; O-3 / J-2 порядок гейтов | протокольные и design-решения |
| 3 | P2 клиента и сервера: C-2, C-11, C-20, C-26, C-27, C-28, C-32, C-33, C-41, C-46–48, C-55, C-58; S6, S7, S8, S11, S15, S18, S21; SF-3, SF-8, SF-9 | ниже порога этой волны |
| 4 | Тестовая инфраструктура: app/ вне ctest (S5, S12, S1, S13, S14, C-56, C-57 проверены чтением и e2e-скриптами, юнит-сизы нет); T-A9, T-B1, T-B7, T-B14, T-B15, T-B22, T-B26 | отдельная волна |
| 5 | Кандидат (чтение кода, не воспроизводился): пул соединения растёт на каждой входящей датаграмме — `s3_palloc` в `s3_srv_datagram_echo`, а `s3_pfree` не возвращает мелкие блоки | найдено при ревью S5, в отчёте аудита отсутствует |
| 6 | Флейк `reverse-forward-e2e.sh` (19/20 датаграмм в 3/5 прогонов и на нетронутом HEAD) | существует до этой волны |
| 7 | Fast close для v4-клиентов за dual-stack слушателем: `s3_enable_recverr` ставит на AF_INET6-сокете только `IPV6_RECVERR`, поэтому ICMPv4-отчёт ушедшего v4-mapped клиента до сокета не доходит (проверено пробой) — соединение закрывается по таймауту ретрансмиссии. Правка простая: на dual-stack сокете (`IPV6_V6ONLY == 0`) ставить и `IP_RECVERR` — отчёт приходит как AF_INET6 mapped-адрес, сравнение в drain подходит без изменений | политика: расширяет fast close (обрыв по ICMP-отчёту) на v4-клиентов dual-stack слушателя — решение Пилота |
| 8 | Windows-порт: в `src/os/win/s3_udp_sendmsg_chain.c` любой отказ `WSASendTo` фатален, мягкой ветки нет; тот же сценарий (устаревший отчёт ICMP → отказ отправки → закрытие чужого соединения) не проверялся | живой прогон только в тестовой VM (`w11-test-vm`) |

## 21. Волна 21: переподключение в ту же сессию (2026-12-08)

Запрос: после `reboot` сервера клиент переподключился автоматически, но
в другую сессию. Правило: переподключение либо в ту же сессию, либо
закрытие соединения; ключ `--reconnect-new-session` разрешает входить в
новую. Дополнительно: с `-n` (командный режим MCP-драйверов) вывод — только
вывод команды, без баннера.

### 21.1. Что изменилось

| № | Область | Суть | Где |
|---|---------|------|-----|
| 1 | Сервер, ответ CONNECT | запрос с токеном получает поле `x-ssh3-session-attached`: `1` — парковка найдена, `0` — открывалась бы новая сессия; без токена поле не ходит (прежняя форма провода) | `app/ssh3_server.c`, `s3_srv_h3_send_status` |
| 2 | Клиент, вердикт | переподключение после жившей сессии: `0` → соединение закрывается, одна строка на stderr, выход 255; `--reconnect-new-session` → вход в новую; поле отсутствует (релиз ≤ 0.5.22, чужой сервер) → прежнее поведение; `-N`, control master и jump-цепочка вне вердикта; недочитанный ответ ждёт конца заголовков | `app/ssh3_client.c` |
| 3 | Клиент, аргументы | пул командной строки (текст команды, операнды sftp, заметки) умирал при первом обрыве сети — повторный exec шёл с освобождённым текстом; пул живёт весь процесс | `s3_cli_teardown_net()`, `s3_cli_teardown()` |
| 4 | Диагностика | `SSH3C_RECONNECT_DIAG=<файл>` (Linux): появление файла разово изображает потерю сессии — тот же путь, что у Windows-консоли; обычный запуск переменную не читает | `app/ssh3_client.c` |
| 5 | Тесты, Windows-кросс-сборка | волна 20 сломала полноцелевую mingw-сборку наборов (`pipe`/`fcntl` в `test_quic_ssl` и `test_ssh3_aia`, `pointer-sign` в `test_udp`); CI под Windows собирает только `ssh3` и `ssh3-cert`, поэтому видно лишь локально. POSIX-ноги ушли за ограды `S3_WIN32`, `fcntl` заменён на переносимый `s3_nonblocking()` | `tests/test_quic_ssl.c`, `tests/test_ssh3_aia.c`, `tests/test_udp.c` |

### 21.2. Поведение, которое видит оператор

| № | Изменение |
|---|-----------|
| 1 | Перезагрузка сервера во время сессии: клиент больше не входит молча в новую сессию — закрывает соединение со строкой `the session is gone on the server ...` (выход 255) |
| 2 | Скриптовый `-n`: команда после потери соединения не запускается второй раз — либо парковка прицепляется и вывод доходит, либо выход 255 с одной строкой |
| 3 | `-n`: stdout — только вывод команды, stderr пуст; сервер запускает команду как `$SHELL -c`, без login-инициализации |

### 21.3. Приёмка

`interop/session-park-e2e.sh` 20/20 (RED 6 → GREEN): парковка и прицепление
внутри одного процесса, перезапущенный сервер — выход 255 и одна строка,
то же с ключом — новая сессия, `-n` без лишних строк. ctest 56/56 в
`linux-release` и `linux-asan`.

### 21.4. Остаток (backlog)

| № | Пункт | Почему остался |
|---|-------|----------------|
| 1 | Живой прогон Windows-клиента (удержание окна, авто-ретри через 30 с, затем вердикт): общая логика проверена на Linux через диагностический крючок, сборка Windows — в CI релиза | живые прогоны транспорта только в тестовой VM |
| 2 | Резкий обрыв без переподключения в режиме `-n` печатает `[error]` и `[alert] connection already closed` ×3 | отдельная чистка пути ошибок |
| 3 | Сервер без поля (релиз ≤ 0.5.22, ssh3-go) сохраняет прежнее поведение — вход в новую сессию возможен | нужен тот же признак на той стороне |
| 4 | Windows-сборка тестов вне CI: задача `windows-client` собирает только `ssh3` и `ssh3-cert`, полноцелевая кросс-сборка проверяется вручную (`cmake --build --preset windows-core`) | отдельное решение по CI |

Приёмка Windows-кросс-сборки: 43 исполняемых файла, 0 ошибок, 0 предупреждений (mingw 13 — тот же инструментарий, что в `windows-client`).

### 21.5. Релиз 0.5.23: падение `build-release` и исправления

Первый запуск по тегу (`d14b35c`) упал в трёх задачах из пяти; задача
`publish GitHub Release` пропущена, релиза у этого тега не было.

| № | Задача | Причина | Исправление |
|---|--------|---------|-------------|
| 1 | `linux`, `linux-arm64` (шаг `Package`) | `packaging/build.sh` качал бандл `libssl3t64` по зашитым ревизиям `3.5.7-1~deb13u3/u2/u4`; Debian вытеснил их из пула — три `404`, `die`, exit 1 | список версий приведён к актуальному пулу, новая первая: `3.5.10-1~deb13u1`, затем `3.5.9-1~deb13u1`; в сообщении об ошибке — команда просмотра пула |
| 2 | `alpine` (шаг `Build and test`) | контейнерная задача идёт от root; после запрета цели `uid 0` (SF-1, pass-5) тест `test_ssh3_sftp_jail` под root просил дроп в собственный identity — то есть в `0` — и получал отказ; под обычным пользователем (стенд, раннеры VM) тот же тест зелёный | под root законная цель дропа — `nobody`: проверяется настоящий привилегированный дроп (root → 65534), запрет в продукции не тронут |

Приёмка исправлений: на стенде воспроизведено RED под root (`wsl -u root`,
строка `:323` — та же, что в CI), затем GREEN под root в `linux-release` и
`linux-asan`; под пользователем — 56/56 в обоих пресетах; `bash packaging/build.sh all`
(команда шага CI) — `rc=0`, бандл `OpenSSL 3.5.10`, 5 deb, 2 rpm, 2 apk; кандидаты пула
для amd64 и arm64 отвечают `200`.

### 21.6. Остаток релиза (backlog)

| № | Пункт | Почему остался |
|---|-------|----------------|
| 1 | Бандл `libssl3t64`: список версий в `build.sh` ведётся вручную — очередной сдвиг пула Debian снова уронит шаг `Package`. Надёжнее брать текущую версию из индекса `dists/trixie/main/binary-<arch>/Packages`, ручной список оставить запасным | отдельное изменение релизного пути, решение за Пилотом |
| 2 | Метаданные бандла: пакет `ssh3c-libssl3` заявляет `Depends: libc6`, а его `libcrypto.so.3` требует ещё `zlib1g`, `libzstd1` и `GLIBC_2.38` (`readelf -d`, `readelf -V`); правильно выводить `Depends` из самой пары библиотек при сборке | то же; найдено при сверке нового бандла, на заявленных целях (mint 22.x, ubuntu 24.04) не проявляется |
| 3 | Стенд гоняет тесты только от обычного пользователя: ветки привилегий (setuid, chroot) локально не видны, их ловит лишь контейнерная задача `alpine` — уже на теге | в чек-лист приёмки: тесты привилегий — дополнительный прогон `wsl -u root` |
| 4 | Ассеты релиза: задачи `linux` и `alpine` выпускают apk с одинаковыми именами (`ssh3-server_…_x86_64.apk`, `ssh3-client_…_x86_64.apk`) — glibc и musl; `download-artifact` с `merge-multiple` сливает их в один каталог, выживает последняя распакованная. В релизе 0.5.23 в `x86_64` apk попала glibc-сборка (`readelf -d`: `libc.so.6`), а описание релиза обещает musl; клиентский apk не разбирался | нужен выбор: единственный apk — musl (alpine), либо оба варианта под разными именами; после решения — перевыпуск |
| 5 | Задача `openwrt` завершилась `success`, но apk OpenWrt в ассетах релиза 0.5.23 нет (27 файлов: deb, rpm, apk, бандл deb, бинарники, exe/dll, контрольные суммы) | причина не разбиралась; задача негейтирующая, по комментарию workflow — «итеративная» |

## 22. Доверенный trust-update (P6S-08, pass-6) (2026-12-12)

Находка pass-6 аудита: `ssh3-cert trust-update` качал корневой набор
(`trust-bundle.pem`) через `s3_https_fetch_to` без store и ca_file —
dial уходил в ветку `SSL_VERIFY_NONE` (`s3_https_fetch.c`, ветку
«loopback test issuers»), и MITM/отравленный DNS подкладывал
произвольные корни, которые клиент дальше считал якорями всех
последующих диалов.

### 22.1. Что изменилось

| № | Область | Суть | Где |
|---|---------|------|-----|
| 1 | Transport обновления | дефолтный fetch переведён на `s3_https_fetch_chase` против клиентских якорей — стор строит `s3_ssh3_aia_chase_store` (embedded roots + user bundle + system paths, `PARTIAL_CHAIN`; скачанное доверие никогда не якорит собственную загрузку); отказ любого звена = отказ обновления (fail-closed, прежняя копия остаётся) | `src/ssh3/s3_trust_store.c` |
| 2 | Схема | plain `http://` отказывает до диала: floor и PEM-прогон — санитария тела, а не идентичность пира | `src/ssh3/s3_trust_store.c` |
| 3 | Экспорт стора | `s3_ssh3_aia_chase_store` выведен из static (контракт в `s3_ssh3_aia.h`: общий стор chase-TLS AIA и trust-update) | `src/ssh3/s3_ssh3_aia.{c,h}` |
| 4 | Тест | нога `test_update_verified` в `test_trust_store.c`: loopback HTTPS-эндпоинт с self-signed сертификатом (fork-канон `test_ssh3_aia`); бандл с посторонним доверием — отказ и бандл не приземляется; бандл с самим эндпоинтом — приземляется; `http://` отказывает. RED→GREEN подтверждены ctest | `tests/test_trust_store.c` |

### 22.2. Поведение, которое видит оператор

| № | Изменение |
|---|-----------|
| 1 | `ssh3-cert trust-update` против эндпоинта, не chained к клиентским якорям, отказывает с одной предупреждай-строкой; прежний бандл остаётся рабочим |
| 2 | Дефолтный URL (`https://curl.se/ca/cacert.pem`) и любые hostname-URL проверяются целиком (цепочка + hostname); литеральный IP — цепочка |
| 3 | Задающий `--trust-update-url http://…` получает отказ: обновление якорей не ходит по открытому тексту |

### 22.3. Приёмка

RED: нога `test_update_verified` на коде 09b9ac7 — 2 проваленные
проверки (unverified-ответ приземлялся). GREEN: `ctest -R trust_store`
чисто; полный suite 56/56 в `linux-release` и `linux-asan`;
`clang-format --dry-run -Werror` по пяти изменённым файлам — чисто.

## 23. Winsock-единицы таймаутов fetcher'а (находка раскатки 0.5.24) (2026-12-12)

Раскатка 0.5.24 на Windows-хосте владельца вскрыла: `ssh3-cert trust-update`
к curl.se отказывает на каждом адресе — TCP connect проходит, TLS
замирает и умирает с `SSL_ERROR_SYSCALL`, пустая очередь ошибок; вся
прогулка из 8 адресов занимает 1,9 с (~230 мс на попытку). schannel
curl и оба Linux-хоста (WSL, igal) с тем же кодом и той же целью —
зелёные.

### 23.1. Корень

| № | Факт | Суть |
|---|------|------|
| 1 | `s3_https_fetch.c:355` передавал `struct timeval {5,0}` в `SO_RCVTIMEO/SO_SNDTIMEO` | на unix — 5 секунд; winsock ждёт **DWORD миллисекунды**, читает первые 4 байта → little-endian `tv_sec=5` → **5 миллисекунд** |
| 2 | RTT до curl.se — 10–18 мс | TLS-ответ не приходит за 5 мс → каждый read — `WSAETIMEDOUT` → `SSL_ERROR_SYSCALL`, пустая очередь |
| 3 | Connect жил | он rides `select()` с корректным таймаутом |
| 4 | Прецедент в проекте был | `s3_ssh3_sshfp.c` делает правильно (winsock = DWORD msec, канон в комментарии) — fetcher до лечения не дошёл; `s3_ssh3_oidc_client.c` — та же болезнь (латентно) |
| 5 | Замеченность | HTTPS-fetcher на Windows обслуживает только OIDC/AIA/trust-update — потоки, гонявшиеся в гневе на Linux; Windows-клиент звонит по QUIC (другой сокетный код) |

### 23.2. Что изменилось

| № | Область | Суть | Где |
|---|---------|------|-----|
| 1 | Хелпер единиц | `s3_https_socket_timeouts(fd, sec)` — публичный, контракт в `s3_https_fetch.h` (unix timeval / winsock DWORD msec, правило SSHFP); прогулка fetch'а rides его | `src/os/unix/s3_https_fetch.c`, `src/ssh3/s3_https_fetch.h` |
| 2 | OIDC-колбэк | loopback-listener и соединение браузера — тот же хелпер вместо плоского timeval | `src/ssh3/s3_ssh3_oidc_client.c` |
| 3 | Тест-пин | `test_fetch_timeout_units` в `test_ssh3_aia.c`: loopback-пара одного процесса, `getsockopt` проверяет единицы (win: DWORD 5000; unix: timeval 5с) — RED на mingw-экзешнике под живым Windows поймал `5 ≠ 5000` (2 ассерта), GREEN после фикса | `tests/test_ssh3_aia.c` |

### 23.3. Приёмка

RED: mingw `test_ssh3_aia.exe` (кросс из WSL) на Windows-хосте — `to == 5000`
провален ×2 на до-фиксной форме хелпера. GREEN: тот же exe — `OK`;
ctest 56/56 в `linux-release` и `linux-asan`; полный `windows-core`
mingw — 0 ошибок/предупреждений; `clang-format` — чисто. Живой
trust-update на Windows-хосте — приёмка после раскатки 0.5.25 (§22.3
продолжение).

### 23.4. Остаток (backlog)

| № | Пункт | Почему остался |
|---|-------|----------------|
| 1 | Порядок прогулки resolver'а: v6-первый подряд сжигает whole-walk дедлайн на хостах с мёртвым v6 — happy-eyeballs-чередование как у curl | отдельное изменение walk'а, не мешало текущему фиксу (v4 доехал бы при живом бюджете) |
| 2 | Окна пропадания нативного v4 (наблюдение владельца): в такое окно trust-update невозможен — fail-closed держит прежний бандл | по дизайну; задокументировано в каноне владельца |

## 24. Идемпотентность `pam_begin` — pty+exec отклонялся при `--use-pam on` (P8S-01, PASS-8) (2026-12-23)

PASS-8 (сторонний аудит, отчёты — PR #29) нашёл единственный P1 в проводке PAM
(item 17/19); независимо верифицирован по коду `fb0b2e5` — call-chain
клиент→сервер→модуль воспроизведён, опровержений нет.

### 24.1. Корень

| № | Факт | Суть |
|---|------|------|
| 1 | Гейт `s3_ssh3_session_srv_pam_begin` | смешивал три отказа в одном `S3_DECLINED`: `s == NULL`, пустой `utmp_user`, **уже зарегистрированная `pam_session`** |
| 2 | Клиент шлёт pty-req, затем exec-req в одном канале (`ssh3 -t host cmd`) | pty-нога регистрирует PAM-сессию (`pam_session != NULL`); `s3_srv_session_start` (`app/ssh3_server.c`) отвечает `S3_OK` на существующую sess → exec-нога зовёт `pam_begin` второй раз |
| 3 | Вызывающие (pty- и exec-ветки `app/ssh3_server.c`) читают любой не-OK как отказ политики | второй вызов получал `S3_DECLINED` → `pam session denied`, `channel_cancel` → **детерминированный отказ `ssh3 -t host cmd` при `--use-pam on`** (deb-дефолт `SSH3_USE_PAM=on`; rpm/сборка из исходников — off); то же на повторный pty-req |
| 4 | `pam_end` — только teardown (`app:3798`) и park-kill | между pty и exec обнуления нет — отказ повторялся всегда |

### 24.2. Что изменилось

| № | Область | Суть | Где |
|---|---------|------|-----|
| 1 | Гейт регистрации | `s == NULL` / пустой `utmp_user` → `S3_DECLINED` как раньше; `pam_session != NULL` → **`S3_OK`**: pty-нога открывает регистрацию, exec-нога (и повторный pty) пере-катает её — идемпотентность в духе `pam_end`/`utmp_end` | `src/ssh3/s3_ssh3_session_srv.c` |
| 2 | Регресс-нога `s3_test_session_pam_begin_gate` | NULL → DECLINED, пустая идентичность → DECLINED, зарегистрированная → S3_OK, причём гейт ничего не трогает (`pam_session`, `pam_err` не изменены); ноги не входят в PAM-модуль — форма держится и на stub-сборке. Частично закрывает P8T-02: гейт `pam_begin` впервые покрыт юнитом (P8S-01 раньше был набору невидим) | `tests/test_ssh3_session_srv.c` |

### 24.3. Приёмка

RED: нога на `819bf04` — 1 проваленный ассерт (зарегистрированная сессия
отвечала `S3_DECLINED`, `test_ssh3_session_srv.c:1229`). GREEN: `ctest -R
ssh3_session_srv` чисто; полный suite 58/58 в `linux-release` и `linux-asan`;
`clang-format --dry-run -Werror` по двум файлам — чисто.

### 24.4. Остаток (backlog)

| № | Пункт | Почему остался |
|---|-------|----------------|
| 1 | P8S-02 (holder наследует fd демона), P8S-03 (блокировка цикла 10 с/2 с), P8A-01 (`--client-cert none`), P8A-02 (маркер `ca.dir`), obs-хвост | закрыты волной §25 (2026-12-23) |

## 25. Волна PASS-8 — весь остаток аудита (2026-12-23)

PASS-8 (сторонний аудит, PR #29) после фикса P1 (§24) оставил 4 P2 и obs-хвост
по `src/`+`app/`; волна закрывает их целиком, каждая находка — с
регресс-ногой или честной пометкой «набору невидимо».

### 25.1. Что изменилось

| № | Id | Суть | Где |
|---|----|------|-----|
| 1 | P8S-02 | holder и auth-ребёнок держат только stdio + один пайп: сервисный пайп пинуется dup2 на fd 3, остальные fd выше stdio закрываются по rlimit-границе — слушающий сокет, принятые соединения и чужие pty-master'ы больше не уезжают в детей; пин-тест читает `/proc/<holder>/fd` (32 открытых fd шума не наследуются) | `src/ssh3/s3_ssh3_pam.c` |
| 2 | P8S-03 | `pam_authenticate` уезжает в форкнутого ребёнка с ограниченным ожиданием (15 с: read + reap, дедлайн → SIGKILL + DECLINED) — сетевые acct-бэкенды (sssd) стоят вызов, а не демона; кадр вердикта session-holder'а получил общий дедлайн 12 с (пер-полловский 10 с позволял «капающему» holder'у тянуть цикл вечно) | `src/ssh3/s3_ssh3_pam.c` |
| 3 | P8S-04 | session-половина проверяет наличие конфига до fork'а (как auth): отсутствующий `/etc/pam.d/<service>` → DECLINED с именем файла — слепой `pam_start` holder'а откатывался на `/etc/pam.d/other` и «пустой стек = accept» становился регистрацией. TOCTOU пробы `access()` — задокументирован (окно требует root-гонки; проба — fail-closed гейт) | `src/ssh3/s3_ssh3_pam.c` |
| 4 | P8S-05 | хвост scope едет только за целым кадром: пустой терминатор env-блока увиден и хвост NUL-терминирован; обрезанный кадр (дедлайн mid-scope) оставляет scope пустым — незавершённая env-строка больше не уезжает в `/sys/fs/cgroup/<мусор>/cgroup.procs` | `src/ssh3/s3_ssh3_pam.c` |
| 5 | P8S-06 | conv аутентификации принимает `PAM_TEXT_INFO`/`PAM_ERROR_MSG` как NULL-ответы (faillock/pam_echo-стеки больше не PAM_CONV_ERR-ятся), echo/binary-промпты — отказ как раньше; пароль затирается в ребёнке (`explicit_bzero` COW-копии) — копии умирают с ребёнком | `src/ssh3/s3_ssh3_pam.c` |
| 6 | P8S-07 | `snprintf` путей `/etc/pam.d/<service>` и `<confdir>/<service>` проверяет усечение — «слишком длинный сервис» = отсутствующий конфиг (fail-closed), не проба усечённого пути | `src/ssh3/s3_ssh3_pam.c` |
| 7 | P8S-08 | cgroup-scope ищет строку `0::` обходом, не первой строкой — гибридные v1/v2-хосты больше не дают тихо пустой scope | `src/ssh3/s3_ssh3_pam.c` |
| 8 | P8S-11 | wtmp-вердикт: `updwtmpx` — void, открытая проба `open(O_WRONLY\|O_APPEND)` классифицирует permission-стену для однократного warn (проба не гейтит решение — P7S-03-опасность не возвращается); вердикт логина остаётся S3_OK (носитель вердикта — utmp-слот) | `src/ssh3/s3_ssh3_utmp.c` |
| 9 | P8A-01 | `--client-cert` сбрасывает **оба** флага: `none` больше не переживает следующий `--client-cert require` — require не деградирует до «выкл» молча | `app/ssh3_server.c` |
| 10 | P8A-02 | `ssh3-ca init` пишет маркер только с каноническим абсолютным путём (`realpath` после init); чтение маркера отбраковывает незавершённую строку (>511 — коррупт-маркер → warn + домашний дефолт вместо молча усечённого пути) | `app/ssh3_ca.c` |
| 11 | P8A-03 | отказ `fopen` маркера пишет оператору строку с errno — молчаливый skip убран | `app/ssh3_ca.c` |
| 12 | P8A-04 | клиентские имена в логах идут через `s3_srv_log_name` (печатный фильтр 0x20–0x7e): 6 мест `user=%s` (basic-auth отказ, PARK-DIAG ×2, SFTP/REVERSE-CAP-DENIED, INTEROP-CHANNEL-ACCEPT) — LF/управляющие байты не форжат строки лога | `app/ssh3_server.c` |
| 13 | P8T-01/02/04 | положительный путь PAM-сессии покрыт юнитом (новый `s3_ssh3_pam_session_start_confdir`: permit-стек → S3_OK, accessors, end+reap); `fopen`-ы ассертятся; ассерт `service_present("other")` условен (минимальные контейнеры); `mkdir` ассертится | `tests/test_ssh3_pam.c` |
| 14 | API | публичные `s3_ssh3_pam_session_start_confdir` (стенд-поверхность, зеркало `authenticate_confdir`) и `s3_ssh3_pam_session_pid` (diag/тесты читают fd-таблицу holder'а); stub-ветка держит те же символы | `src/ssh3/s3_ssh3_pam.{c,h}` |

### 25.2. Честные границы волны

| № | Граница | Почему |
|---|---------|--------|
| 1 | Таймаут auth-ребёнка не покрыт юнитом | замедлителя среди стандартных pam-модулей нет; 15-секундная нога в suite не кладётся; путь defensive, читан |
| 2 | P8S-05 не покрыт юнитом напрямую | усечённый кадр требует медленного holder'а; гард — код-парсер + аргумент в комментарии |
| 3 | P8A-01/02/03 без юнитов | T-B7 (descope): `app/` без харнесса; правки держатся на чтении + полном suite |
| 4 | P8T-06…08 (WIN) — вне волны | закрыты волной §26 (2026-12-23) |
| 5 | clang-format 18.1.3 | нормализация зацепила 3–4 до-существующие строки (`ssh3_server.c`, `ssh3_ca.c`, объявления в `.h`) — принятая косметика форматтера |

### 25.3. Приёмка

RED: нога P8S-04 (сессия с отсутствующим конфигом) на `5eb5d06` — провалена
(слепой `pam_start` держателя пропускал отсутствующий конфиг через fallback
`/etc/pam.d/other`). GREEN: `test_ssh3_pam`/`test_ssh3_utmp`/`test_ssh3_session_srv`
чисто; полный suite **58/58** в `linux-release` и `linux-asan`;
`clang-format --dry-run -Werror` по шести файлам — чисто.

### 25.4. Остаток (backlog)

| № | Пункт | Почему остался |
|---|-------|----------------|
| 1 | P8T-06/07/08 (WIN), T-B15 | windows-runtime: закрыты в §26 (2026-12-23), кроме T-B15 (стенд — owner-claimed) |
| 2 | T-B7 (P1 PASS-5) | app-харнесс требует вынесения тестируемых юнитов — descope задокументирован (`a194f8d`) |
| 3 | PASS-9 | аудит дельты `819bf04..` — выполнен (PR #30, §27) |

## 26. Windows-отладка в VM — WIN-UNI-1, WIN-CA-1, WIN-E2E-1, T-B15 (2026-12-23)

Директива Пилота: живые windows-прогоны — на виртуальном Windows-сервере.
Стенд: VM `srv-dev` (Windows Server 2025, Hyper-V хоста BOOK25, PowerShell
Direct `Invoke-Command -VMName`, креды `srv-dev.cred.xml`), сборка — mingw-w64
кросс из WSL (`cmake --preset windows-core`, OpenSSL 3.5.9 mingw, `-static`),
трансфер exe — чанковый base64 через PS Direct (без сетевых изменений в VM).
Откат по test-lifetime: каталог `C:\tests\ssh3c`, ключ LocalDumps, `Stop-VM srv-dev`.

### 26.1. Корни и фиксы

| № | Id | Корень | Фикс | Где |
|---|----|--------|------|-----|
| 1 | WIN-UNI-1 | select-бэкенд держал master-наборы и event-index в process globals: сокеты закрытой ноги оставались в наборах, первый `select()` следующей ноги ловил 10038 → stale-drop → ghost-счёт `1:2` → хендшейк голодал → тест дерейфил NULL (каскад). Linux-epoll строит свежий epfd на каждый ctx — потому на Linux зелено | сброс состояния безусловно в `init` (последовательные ctx — канон стендов; параллельные ctx и раньше не поддерживались globals) + каскадный guard в ноге flow теста | `src/event/modules/s3_select_module.c`, `tests/test_h3_uni.c` |
| 2 | WIN-CA-1 | (а) стек exe 2 МБ (mingw-дефолт) против 8 МБ Linux — фолт на входе `X509_CRL_get_REVOKED` (push на guard-странице) глубоко в leg'е revoke; (б) `rename()` Windows не заменяет существующий файл — `index`/`crl.pem` через tmp+rename падали на повторной записи | `-Wl,--stack,8388608` в пресете windows-core; `s3_ca_rename_replace` (MoveFileEx + REPLACE_EXISTING) для index/CRL; `_commit`-ветки fsync и `_fullpath`-ветка realpath (mingw не собирался вообще с `beb2d2d` — до-существующий разлом) | `CMakePresets.json`, `src/ssh3/s3_ssh3_ca.c`, `app/ssh3_ca.c` |
| 3 | WIN-E2E-1 (частично) | win `s3_udp_sendmsg_chain` склеивал всю цепочку QUIC-пакетов (~54 × 1200 = 64 КБ) в **один** датаграмм (WSASendTo с N WSABUF): peer парсит только ведущий пакет, хвост полёта теряет acks — симметричная PTO-смерть больших ног. Linux расщепляет UDP_SEGMENT'ом (GSO) | без GSO каждый пакет цепочки уходит отдельной датаграммой | `src/os/win/s3_udp_sendmsg_chain.c` |
| 4 | инфра | rcvbuf UDP Windows — 64 КБ без автотюнинга против ~208 КБ Linux | шов `s3_udp_buffers` (unix/win), вызов на QUIC-носителях: сервер-листенер, клиент-dial, тестовые env | `src/os/{unix,win}/s3_udp_buffers.{c,h}`, `app/ssh3_{server,client}.c`, `tests/test_h3_uni.c`, `tests/test_quic_e2e.c` |
| 5 | T-B15 свит | mkstemp-шаблоны тестов `/tmp/...` — на стенде `C:\tmp` не существует → `fd != -1` каскады (quic_ssl 29 ассертов, trust_store 15) | шов `s3_test_tmp_template` (TEMP/TMP runner'а), перенесены точки quic_ssl (×3) и trust_store (×2 + update-dir ×2) | `tests/s3_quic_tls_helper.h`, `tests/test_quic_ssl.c`, `tests/test_trust_store.c` |

### 26.2. Открытый хвост — точный корень WIN-E2E-1

После фиксов №3/№4 нога больших потоков всё ещё деградирует: DPLPMTUD
(канон ngtcp2) поднимает path MTU до ~64 КБ (loopback доставляет одиночные
гигантские датаграммы), под встречной нагрузкой IP-фрагментация 64-КБ
датаграмм (vswitch MTU 1500) коллапсирует — приёмник перестаёт читать
(в трассе rx замирает при живых tx), оба пира умирают по PTO, тест виснет
на пост-мортемном пустом select. Направление фикса — потолок discovery по
MTU интерфейса/маршрута (обзор платформенных API) — отдельное изменение,
подтверждено трассами `e2e-run2/4.err` (стенд).

### 26.3. Гигиена тестов

| № | Суть | Где |
|---|------|-----|
| 1 | `stderr` небуферизован в S3_TEST_MAIN и CA-main — mingw-редирект буферизует, крэш терял маркеры/FAIL-строки | `tests/s3_test.h`, `tests/test_ssh3_ca.c` |
| 2 | Diag-ручка `S3_TEST_LOG_LEVEL` (nginx-шкала, 152 = полный event-trace) | `tests/s3_quic_tls_helper.h` |
| 3 | Каскадный guard flow-ноги: стагнация хендшейка отвечает FAIL, а не NULL-deref | `tests/test_h3_uni.c` |
| 4 | Пин fd-гигиены holder'а (`cnt <= 5`) — только на plain-прогонах: маркер `S3_TEST_MEMCHECK` (valgrind-ребёнок несёт supervisor-fds; контракт — walk of the close, вердикт свита — память). Ночной свит `c4af85e` краснел именно на этой ноге | `tests/test_ssh3_pam.c`, `scripts/memcheck.sh` |

### 26.4. Приёмка

GREEN на стенде: `test_h3_uni` (был каскадный segfault), `test_ssh3_ca` (был
segfault в libcrypto), `test_quic_ssl` (было 29 ассертов), `test_trust_store`
(было 15) — OK; `test_udp` OK — WIN-UDP-1 (P8T-09) верифицирована живым
прогоном. Свит всех 40 тестовых exe windows-core на srv-dev — §26.4.1.
Linux-регресс: полный suite 58/58 `linux-release` (unix-ветка буферов +
CMake-включение + правки тестов), сборка без warning (`-Werror`).
`clang-format --dry-run -Werror` по изменённым файлам — чисто. CI GitHub — success.

### 26.4.1. Сводка свита srv-dev (40 тестовых exe windows-core)

| Вердикт | Тесты |
|---------|-------|
| **OK (39)** | buf, event, h3_parse, h3_qpack, **h3_uni**, log, os_win, pool, queue, quic_ack, quic_core, quic_frames, quic_output, quic_protection, **quic_ssl**, quic_tokens, quic_transport, rbtree, ssh3_aia, **ssh3_ca**, ssh3_channel, ssh3_cm, ssh3_conversation, ssh3_dgram, ssh3_dos_guard, ssh3_forward, ssh3_forward_policy, ssh3_frame, ssh3_hostkey, ssh3_message, ssh3_request, ssh3_reverse, ssh3_sftp_codec, ssh3_version, ssh3_wire, sshfp, string, **trust_store**, udp |
| **TIMEOUT (1)** | quic_e2e — открытый корень §26.2 (DPLPMTUD × фрагментация) |

### 26.5. Остаток (backlog)

| № | Пункт | Почему остался |
|---|-------|----------------|
| 1 | WIN-E2E-1 хвост: DPLPMTUD × фрагментация (§26.2) | потолок MTU по интерфейсу/маршруту — отдельное изменение с трассами стенда |
| 2 | IOCP-бэкенд (P9 backlog) | select остаётся однопоточным compat-бэкендом; многие соединения — только IOCP |

## 27. PASS-9 — разбор волны собственного кода (2026-12-25)

PASS-9 (сторонний аудит, PR #30, вершина `60d3ca9`) проверил дельту
`fb0b2e5..60d3ca9` — волну закрытия остатка PASS-8/6. Вердикты по коду:
P8S-01…-08 (кроме половины P8S-03), P8A-01…-04, WIN-находки (static-only),
T-B14 «работает» — подтверждены; **две новые находки — в коде этой волны**,
обе верифицированы независимо и закрыты (`ba7c9ce`).

### 27.1. Подтверждено и исправлено

| № | Id | Суть | Фикс |
|---|----|------|------|
| 1 | **P9A-01 (P1)** | `realpath(target, real[512])` в `app/ssh3_ca.c:215` (мой фикс P8A-02, `c4af85e`): канонический путь длинного cwd пишет без ограничения длины. Воспроизведено независимо под ASAN: cwd 610 симв. → `WRITE of size 616`, затирает кадр за `real` | `realpath(target, NULL)` / `_fullpath(NULL, target, 0)` + `free` — резолвер выделяет сам |
| 2 | **P9T-01 (P2)** | пин fd-гигиены holder'а `cnt >= 4` — хост-зависим: на libpam-сборках с audit (jammy) libaudit кладёт netlink-сокет (fd 4) после close-walk → `cnt=4` (ложно-зелёный), на noble-сборках сокета нет → `cnt=3` (красный; у аудитора 57/58 детерминированно) | floor `cnt >= 3` (stdio + cmd-пайп; сервис-пайп закрывается до EOF вердикта), tight `<= 5` остаётся на plain-прогонах |
| 3 | P9T-02 (obs) | пин `service_present("other")` стал тавтологией (мой P8T-04 «фикс») | убран: presence — свойство хоста, пинится только негативный шейп |
| 4 | P9T-04 (obs) | дебаг `fprintf("main entered")` остался в CA-тесте | убран |
| 5 | P9T-05 (obs) | `mkdir == 0` в pam-стендах — флейк на переиспользованном pid (воспроизведён: единичный красный полный suite) | `mkdir == 0 \|\| errno == EEXIST` |
| 6 | P9S-02 (obs, латентный P2 — собственный auth-child) | длина `snprintf` (would-be size) шла в write-цикл — при усечении чтение за кадром | кламп `fn >= sizeof(frame) → sizeof(frame)-1` |

### 27.2. Открытый остаток (по PASS-9, не тронут)

| № | Id | Суть |
|---|----|------|
| 1 | P9S-01 (P2) | остаток P8S-03: блокирующий `waitpid` после SIGKILL (D-state → вечная блокировка цикла), `session_end` 2 с не тронут — **закрыт pidfd-вариантом B (§27.3, 2026-12-29)** |
| 2 | P8S-10/-11, P9S-03…-11, P9A-02/-03 (obs) | волна наблюдений PASS-9 (перечень — `docs/audit/pass9/PASS9-REPORT.md` §4.3, §7) |
| 3 | P8T-01/-03 (obs) | хостовые стеки sshd-ассертов; root-skip EACCES-лега utmp |
| 4 | T-B7 | `app/` без харнесса — P9A-01 им и не ловился |
| 5 | T-B15 | srv-dev-прогон 39/40 — owner-claimed для аудитора (стенд на другом боксе) |

Закрыто follow-up'ом `7307e34` (2026-12-26): P10S-01 (кламп отрицательного
`snprintf` в auth-child), P10S-02 (клампы трёх площадок holder'а), P10T-01
(rotate-пин без дизъюнкта — тай-брейк P6S-07 держится, 58/58).

### 27.3. P9S-01 — pidfd-закрытие блокирующих waitpid (сделано, 2026-12-29, вариант B)

Точки блокировки: auth-ребёнок (`kill(SIGKILL)` + блокирующий `waitpid`) и
`session_end` (2 с WNOHANG-цикл + тот же блокирующий reap). Реализован
**pidfd** (вариант B, Linux ≥ 5.3): `pidfd_open(pid)` при создании ребёнка
(хендлер в `pam_session.pidfd` / локальный у auth-ребёнка), стабильный к
переиспользованию pid и poll-уемый как fd. Финальный reap после SIGKILL —
`poll(pidfd, 1 с)` + `waitpid(WNOHANG)` (мгновенен после сигнала pidfd);
D-state ребёнок, переживший грейс, **остаётся unreaped и именуется ALERT'ом**
вместо вечной блокировки цикла (fds/память умирают при реальном выходе).
Фоллбэк: ядро < 5.3 или отказ `pidfd_open` (ENOSYS/EPERM/EMFILE —
`pidfd = -1`) — прежняя блокирующая форма честно сохранена. `session_end`:
тот же poll после SIGKILL, грейс 2 с. PAM-модуль собирается всюду, где есть
libpam+заголовки (гейт — `S3_HAVE_PAM`, не ОС); Linux-only — только pidfd-
ветка (`#ifdef SYS_pidfd_open`), на macOS/BSD-с-PAM действует блокирующий
фоллбэк. Windows не затронут. Объём: только `s3_ssh3_pam.c`. **Приёмка:**
полный suite 58/58 (release + asan), формат чисто, зомби после прогонов — 0.
Коммит `3953ed3` (P9S-01), PLAN строка §27.2 P9S-01 — закрыт.

### 27.4. Приёмка (PASS-9 фиксы)

`60d3ca9` + фикс: ASAN-репро P9A-01 (cwd 610) — чисто, `init` пишет маркер
корректно; `test_ssh3_pam` стабильно зелёный; полный suite **58/58** в
`linux-release` и `linux-asan`; `clang-format --dry-run -Werror` — чисто;
CI GitHub — success (`ba7c9ce`).

## 28. Хвостовой слэш операнда клиента — 400 на дефолтном сервере (2026-12-29)

Живой случай на srv-стенде ZeroTier: `ssh3 max@[192.168.195.125]/` — сервер
(C ssh3d 0.5.31) отвечал `HTTP 400` до аутентификации. Корень: хвостовой слэш
операнда парсится как **raw-override CONNECT `:path`** (`/`), а шейп-гейт
сервера требует префикс настроенного url-path (`/ssh3-term`) — мимо гейта
(`ssh3_server.c:2842-2844`, 400 до auth — контракта route/pre-auth не трогаем).
Адрес и сервер здоровы (перезагрузка бокса → новый ZeroTier-lease — совпадение).

**Фикс (вариант «минимальный», выбранный Пилотом):** пустой хвост после слэша
(`user@host/`) игнорируется — дефолт `/ssh3-term` подставляется; непустой хвост
(`user@host/uptime`) сохраняет семантику raw-override (задокументированное
поведение: против дефолтного сервера даст 400 — это форма для серверов с
кастомным url-path). Вариант «пост-слэш = команда» (ssh2-привычка + флаг
`--url-path`) — кандидат на отдельную задачу.

**Изменено:** `app/ssh3_client.c` (парсинг операнда: пустой хвост → дефолт;
дефолт по `s3_cli_path[0] == '\0'` вместо `slash == NULL`).

**Приёмка:** живой прогон против C ssh3d 0.5.31 (ZeroTier): `user@host/` —
подключение и PTY-сессия (400 исчез); `user@host` — регресса нет. Полный suite
58/58 `linux-release`; `clang-format --dry-run -Werror` — чисто. Юнит-ноги нет —
парсинг в `main()` (T-B7); новый клиент развернут в `Program Files`
(предыдущий exe — из активов релиза 0.5.25).

## 29. PASS-11 — вердикты по фиксам PASS-10 и закрытие находок (2026-12-29)

PASS-11 (PR #32, `3953ed3`) перепроверил волну PASS-10: **P10S-01, P10S-02,
P10T-01, P9S-01 (pidfd) — FIXED**, клиентский фикс хвостового слэша — чисто,
58/58 в обоих пресетах. Новая находка — в самой pidfd-дельте:

### 29.1. Подтверждено и исправлено (`—` коммит закрывающий)

| № | Id | Суть | Фикс |
|---|----|------|------|
| 1 | **P11S-02 (P2)** | утечка pidfd на трёх путях отказа старта holder'а (`pam == NULL`, отказ-holder, отказ PAM-стека): `session_end` не вызывается → fd копится (подтверждено аудитом динамически: 5 отказов → +5 fd); отказ PAM-стека после пройденной аутентификации — каждый отклонённый вход | `reap_killed` централизован: закрывает pidfd и сбрасывает слот на всех путях (`int *pfd`) |
| 2 | P11S-01 (obs) | отрицательный `snprintf` в holder'е клампился в 255 байт неинициализированного `err` | ветки разделены: `n < 0 → 0` (пустой кадр — родитель отказывает fail-closed), усечение — отдельно |
| 3 | P11S-03 (obs) | `reap_killed` звался безусловно (на pre-5.3 — второй блокирующий waitpid по reap'нутому pid); `poll` EINTR трактовался как D-state | вызов только при таймауте; `poll` в EINTR-цикле |
| 4 | P11D-01 (obs) | PLAN §27.3: дубль заголовка, неверная ссылка коммита, «Linux-only» формулировка, причины `pidfd = -1` | поправлены (§27.3/§27.4/§29) |

### 29.2. Приёмка

Полный suite **58/58** в `linux-release` и `linux-asan`; зомби после прогонов — 0;
`clang-format --dry-run -Werror` — чисто. Юнит-ноги на счёт fd при отказе нет
(T-B7) — вердикт по коду + динамическая проба аудита.

### 29.3. Остаток (backlog)

| № | Пункт | Почему остался |
|---|-------|----------------|
| 1 | P9S-03…-11, P9A-02/-03, P8S-10/-11, P8T-01/-03, P10A-01, P10T-02, P11S-01/03 (obs-волна) | edge-кейсы и логи — низкая критичность (оценка 2026-12-26) |
| 2 | T-B7 (P1 PASS-5) | app-харнесс — структурная инвестиция |
| 3 | T-B15 | win-верификация — стенд srv-dev, owner-claimed |
| 4 | D-state-ветка pidfd (ALERT-путь) | не исполнялась — только чтение кода + проба аудита на мгновенный poll |


## 30. Релиз v0.5.32 и раскатка (2026-12-29)

Тег `v0.5.32` (build-release success, 11m57s, 20 ассетов: deb/rpm/apk server+
client+bundles+libssl3, windows exe+cert+DLL, checksums). Дельта релиза:
§25–29 — остаток PASS-8, PASS-9/10/11 фиксы, pidfd, win-ноги, клиентский
слэш. Changelog: `packaging/debian/changelog`.

### 30.1. Раскатка

| № | Стенд | Что | Вердикт |
|---|-------|-----|---------|
| 1 | igal (Debian, сервер) | 3 бандла 0.5.32-1 (server/client/libssl3) через curl+dpkg -i | сервис active, `ssh3-server version 0.5.32 listening on :::443`; ловушка: dpkg НЕ рестартовал сервис (socket-activation) — рестарт вручную; loopback-проба: HTTP 401 (h3 жив, auth-гейт фейл-клоузед — `trusted_keys` на igal пуст, SSH3-вход не настроен — решение владельца) |
| 2 | Windows Server BOOK25 (клиент) | `ssh3_windows_amd64.exe` 0.5.32 → `Program Files` (бэкап `.pre-0.5.32.bak`) | `-V` = 0.5.32; живой прогон против minisforum (ZeroTier) — сессия поднимается |
| 3 | minisforum | пропущен | бокс недоступен (по указанию владельца); на боксе остаётся 0.5.31 + C-бандлы 0.5.31 |

### 30.2. Остаток (backlog)

| № | Пункт | Почему остался |
|---|-------|----------------|
| 1 | igal `trusted_keys` пуст | SSH3-вход на igal не настроен — добавить ключ владельца при необходимости |
| 2 | minisforum 0.5.31 → 0.5.32 | бокс недоступен; обновить бандлы при возвращении |
| 3 | obs-волна PASS-9/10/11 | §29.3 — низкая критичность |

## 31. Волна: TOFU-промпт сертификата не принимает ввод (2026-12-30, план)

Симптом (владелец, BOOK25, клиент 0.5.32, Windows): первый вход на сервер с
self-signed сертификатом по домену (`ssh3.exe -i <ключ> root@example.alt`,
дефолт url-path `/ssh3-term`) печатает промпт «The authenticity of host …
Do you want to add this certificate to %USERPROFILE%\.ssh3\known_hosts
(yes/no)?» — и ввод с клавиатуры не принимается; сессия не продолжается ни при
yes, ни при no. Обход на месте (не фикс): пин сертификата в known_hosts
заранее (`<host>:443/ssh3-term x509-certificate <base64 DER>`) — после пина
подключение чистое.

### Работы

| № | Пункт | Что |
|---|-------|-----|
| 1 | Корень | Найти, как клиент читает ответ промпта (stdin? console input handle? /dev/tty-аналог на Win32), почему ввод не доходит: ConPTY/ReadConsole-режимы, TTY-детект, буферизация stdin |
| 2 | Фикс | Ответ «yes/no» читать из консоли владельца на всех платформах; в не-TTY — детерминированный отказ (сохранить текущее «aborting» поведение), в TTY — принять ввод, закрепить пин и продолжить сессию |
| 3 | UX | Формат промпта не менять (текст уже ок); при отказе — понятное сообщение с подсказкой пина вручную |

### 31.1. Дополнение 2026-12-30: dual-dial без Happy Eyeballs (исследовано владельцем+агентом)

Симптом владельца в той же постановке: shell-сессия БЕЗ `-4/-6` падает сразу
(`[error] the channel recv failed` → `all sessions inactive` → auto-reconnect
30s), С `-4` и с `-6` — чисто. Наблюдения: v4-путь BOOK25→сервер стабилен,
v6-путь волнами нестабилен (домашний v6-транзит), exec-сессии в живые окна
проходят даже с 80KB payload.

Корень в коде (`app/ssh3_client.c`, блок резолва ~16421-16485): unforced dial
берёт **первый** ответ `getaddrinfo(AF_UNSPEC)` — на Windows при живом v6-источнике
это почти всегда AAAA — и не перебирает остальные ответы. Комментарий в коде
это фиксирует («takes the first answer»). Happy Eyeballs (RFC 8305): нет
перебора списка addrinfo, нет фоллбэка на следующий адрес при dial-таймауте
или обрыве handshake — нестабильное v6-семейство валит сессию детерминированно.

| № | Пункт | Что |
|---|-------|-----|
| 1 | Фикс | Перебор `res`-цепочки addrinfo: dial с коротким handshake-таймаутом, при неудаче — следующий адрес (RFC 8305 canon); порядок — v6-preferred сохраняется |
| 2 | Опционально | `-4`/`-6` остаются пинами; добавить `-o AddressFamily=` канон для конфиг-файла |
| 3 | Тесты | unit: порядок перебора при mixed AAAA/A списке; integration: dual-хост с мёртвым первым адресом → авто-фоллбэк на второй, сессия поднимается |

### Тесты

| № | Тип | Что покрывает |
|---|-----|---------------|
| 1 | unit | Парсер ответа промпта: `yes/Yes/YES/y`, `no/No/N`, пустой ввод → повтор, EOF → отказ без закрепления |
| 2 | unit | Запись пина в known_hosts после «yes»: формат `<host:port/urlpath> x509-certificate <DER>`, идемпотентность (не дублировать существующий пин) |
| 3 | integration (win) | Живой self-signed сервер: TTY-сценарий — промпт → ввод «y» → пин записан → сессия поднялась; повторный вход без промпта |
| 4 | integration (win) | Не-TTY stdin (пайп) → отказ «aborting», пин НЕ записан, exit != 0 |

### Критерии приёмки

1. На BOOK25 первый вход на self-signed сервер в интерактивной консоли
   принимает «y» и закрепляет сертификат; повторный вход — без промпта.
2. Не-TTY сценарий остаётся fail-closed (никаких автоматических yes).
3. Полный suite зелёный (ctest), линкер чист.

## 32. Волна: errqueue fast close рвёт сессию по ICMP Packet Too Big (2026-12-31, закрыта)

Симптом (contabo ↔ BOOK25, клиент и сервер 0.5.32): v6-сессии умирали через
50–400 мс после старта (`the channel recv failed` → `all sessions inactive` →
auto-reconnect), v4 — стабилен; паттерн волновой (падает 1 из 3–4 сессий).
Debug-лог сервера (00:14–00:16, SSH3_LOG_LEVEL=debug через systemd drop-in,
снят по команде отката) показал точную цепочку: через ~120 мс после handshake
DPLPMTUD шлёт зонд 2400 байт → через 17–19 мс `EPOLLERR` на слушающем сокете →
`errqueue dead peer, the quic connection closes` → клиент получает
CONNECTION_CLOSE и молча рвётся. Причина: ICMPv6 Packet Too Big от узкого хопа
(v6-путь BOOK25 несёт сегмент с MTU < 1500) — штатный сигнал PMTUD, а drain
errqueue (`s3_event_udp.c`, волна 18) трактовал ЛЮБУЮ запись как смерть
пира. v4 не страдал (путь пропускает 2400). Нарушение RFC 9000 §14.3 (PTB
требует снизить MTU, не рвать соединение) и §14.2.1 (невалидированный ICMP —
off-path kill). Пинг ни при чём.

### Работы

| № | Пункт | Что |
|---|-------|-----|
| 1 | Классификатор | `s3_cmsg.{c,h}`: `s3_udp_err_parse()` — разбор `sock_extended_err` (v6 type 2 / v4 type 3 code 4 → PTB с ee_info; остальные ICMP/LOCAL → dead; мусор → unknown) |
| 2 | PTB-машина | `s3_quic_migration.c`: `s3_quic_path_packet_too_big(c, family, reported)` — floor 1200 (меньше = forgery, игнор), overhead 28/48 по семейству, ceiling → `max_mtu`, pending-зонды сбрасываются, `discover_path_mtu()` бисектирует; соединение живёт |
| 3 | Валидация цитаты | `s3_quic.c`: `s3_quic_quote_valid(c, family, data, n)` — DCID цитированного датаграммы против `client_ids`/socket `sid`; foreign-цитата отбрасывает запись (dead без валидации по-прежнему закрывает — усечение цитаты роутером) |
| 4 | Drain | `s3_event_udp.c`: PTB → path handler (без close), dead с распарсенной цитатой — только при совпадении DCID, scratch 64→128 (v6-цитата 69 байт), guard `__linux__` |
| 5 | Клиент (UX) | `s3_cli_chan_out_seen` (первый байт через sinks); `s3_cli_loss_line()` — до первого байта холд пишет «the session did not come up: the connection dropped» вместо лживого «connection is lost» (win-холд, qc==NULL-холд, linux-repro-ветка); страховочный холд перед финальным break (промах обеих держалок не убивает окно молча); сброс флага в reconnect_reset |
| 6 | Сервер (лог) | `s3_ssh3_jwt_keys_file`: ENOENT → `S3_DECLINED` (тихий пропуск цепочки), остальное — S3_ERROR; `authorized_identities unreadable` больше не пишется на каждый коннект при отсутствии файла (contabo-кейс `~/.ssh3/authorized_identities`) |

### Тесты

| № | Тип | Что покрывает |
|---|-----|---------------|
| 1 | unit (test_cmsg) | Классификатор: v6 PTB (mtu 1500), v4 frag-needed (1400), v6 no-route → dead, v4 host-unreach → dead, чужой cmsg → unknown/0 |
| 2 | e2e (test_quic_e2e `ptb`) | PTB-обработчик: ceiling = 1500-28, pending-зонды сброшены, state WAITING с бисекцией, floor-репорт 1199 не меняет состояние, пара жива после 400 циклов насоса |
| 3 | unit (test_ssh3_auth_jwt) | missing keys file → `S3_DECLINED` (было S3_ERROR), unreadable (chmod 000, вне root) → `S3_ERROR` |

### Приёмка

1. ctest linux-release + linux-asan зелёные, clang-format чист.
2. Живая верификация contabo: серия v6-сессий (exec+PTY), в журнале нет
   `errqueue dead peer`, в серверном debug виден `packet too big, the mtu
   ceiling drops to …` без закрытий.
3. Клиент BOOK25: баннер «connection is lost» не рисуется до первого байта
   сессии; Ctrl+R не завершает процесс молча.
4. Сервер contabo: строки `pubkey auth: keys file … unreadable` исчезли при
   штатном отсутствии `authorized_identities`.

## 33. Волна: невосприимчивость к дефолтам чужих ядер — errqueue клиента и RECVERR слушателя (2026-12-31, закрыта; добивка P12S-01/P12S-02 по аудиту PASS-12 в 0.5.34)

Симптом после волны 22 (трёхточечный tcpdump contabo/роутер/WSL): все tb-аплинки
prod-openwrt — WireGuard-транспорт с MTU 1420; Hyper-V vSwitch склеивает два
1200-датаграммы клиента в одну 2400 (GSO-агрегат на проводе); роутер на tb66-egress
иногда сегментирует (сессия живёт), иногда дропает и шлёт клиенту ICMPv6 PTB
(1420) — клиенты PTB не читают → handshake/сессия молча умирает (`timeout` не
убивает процесс). v4 стабилен конструктивно: IPv4-фрагментация ядра на egress
гарантирована. Решение Пилота: никакой подстройки систем — только код ssh3-c
(«ssh3 работает без особых настроек системы»).

### Работы

| № | Пункт | Что |
|---|-------|-----|
| 1 | Сервер | `s3_enable_recverr()` на **каждом** слушателе в точке сборки списка (`listen_fds[]` — и self-bind, и systemd socket-activation, один вызов на обе формы); PTB своих зондов теперь доезжает до машины волны 22 всегда (ночью 00:54 работало, утром 09:10 — fd от socket-activation остался без опции) |
| 2 | Клиент | `s3_enable_recverr()` на диал-сокете (`socket()` в run-цикле); errqueue читает сам |
| 3 | Клиент | `s3_quic_errqueue_drain_conn()` (`s3_event_udp.c`, экспорт через `s3_event.h`) — drain errqueue соединения: PTB → quote-valid → `s3_quic_path_packet_too_big()` (машина волны 22 бисектирует потолок клиента); dead → quote-valid → finalize; вызов в `s3_quic_input_handler` под `qc->client` |
| 4 | Семантика | PTB с усечённой цитатой (роутеры режут) применяется всё равно — действие ограничено (shrink ≥1200, соединение не рвётся); чужой DCID — запись игнорируется; локальный/невалидированный dead — как волна 18 |

### Тесты

| № | Тип | Что покрывает |
|---|-----|---------------|
| 1 | unit (test_cmsg) | классификатор errqueue (волна 22) — без изменений, зелёный |
| 2 | e2e (test_quic_e2e `ptb`) | PTB-машина на пути (волна 22) — без изменений, зелёная |
| 3 | живая | сервер: PTB пойман и обработан в одной секунде с `SESSION-EXIT code=0` (09:59:37); клиент WSL/BOOK25: 16/16 exec rc=0 |

### Приёмка

1. ctest linux-release + linux-asan 58/58, clang-format чист, mingw собран.
2. Деплой: сервер contabo (deb-bundle, откат `/tmp/ssh3c-pre-w23.bak.tgz`),
   клиент BOOK25 (`ssh3.exe.pre-w23.bak`), клиент WSL 0.5.25→0.5.32+23
   (откат `/tmp/ssh3.pre-w23.bak` — ставился через симлинк
   /usr/local/bin/ssh3 → /usr/bin/ssh3, бинарник deb заменён).
3. Живая серия: WSL 8/8 exec rc=0 (pty-нога из скрипта падает на
   консоль-инициализации fd1 — артефакт перенаправленного stdin, не сети),
   BOOK25 4/4 exec rc=0; сервер: `dead peer` 0, `SESSION-EXIT code=0` 12,
   `packet too big` обработан 1 с выжившей сессией.

## 34. Шум reconnect-цикла на уровне ALERT (2027-01-01, закрыта без релиза — войдёт в следующий)

Симптом (клиент Windows 0.5.34, старт с ретраями): `[alert] ssl SSL_shutdown()
failed: … shutdown while in init` на каждый неудачный диал и `[alert] select()
returned no events without timeout` каждые 500 мс ожидания. На Linux тот же
wait даёт бурю `[alert] epoll_wait() failed (9: Bad file descriptor)` — 7 млн
строк / 375 МБ за 25 с при pty-stdin. Уровень логов ни при чём: ALERT (2) выше
ERR, печатается при любом `-v`/`--log-level`/`-q`. Три корня, все в коде
клиента.

### Работы

| № | Пункт | Что |
|---|-------|-----|
| 1 | `s3_quic_ssl.c` | `s3_quic_client_init_connection()` не ставил `no_wait_shutdown` (серверная `s3_quic_init_connection()` ставит) → `s3_ssl_shutdown()` звал `SSL_shutdown()` на объекте с незавершённым handshake → отказ OpenSSL «shutdown while in init» на уровне ALERT. Флаг ставится: QUIC не ждёт close_notify (RFC 9001, 4.10) |
| 2 | `s3_ssl.c` | guard в `s3_ssl_shutdown()`: `!handshaked` → тихий `SSL_free`, `S3_OK` — общий для любого создателя соединения |
| 3 | `ssh3_client.c` | wait re-dial качал **мёртвый** event-контекст: после `s3_cli_teardown_net()` контекст разрушен, re-init стоит только перед следующим диалом → epoll мёртвого ctx отвечает EBADF на каждом проходе (busy-loop), win select без fd делает `Sleep(500)` и поднимает ALERT. Теперь wait — сон слайсами 200 мс (`S3_CLI_DIAL_WAIT_SLICE`) с `s3_time_update()`, выход по `s3_cli_stop` |
| 4 | `s3_select_module.c` | ветка «нет fd» с бесконечным таймером больше не ALERT: сон слайса и `S3_OK` — разбудить wait нечему, это не аномалия |
| 5 | `ssh3_client.c` | help `--log-level`: уточнено, что это уровень того же stderr (числовый близнец `-v`), лог-файла у клиента нет |

### Тесты

| № | Тип | Что покрывает |
|---|-----|---------------|
| 1 | unit (test_quic_output `test_shutdown_not_handshaked`) | клиентский ssl после `s3_quic_connect()`: `no_wait_shutdown == 1`, `s3_ssl_shutdown()` → `S3_OK`, `ssl == NULL`, в захваченном логе нет `SSL_shutdown() failed` и `[alert]` (red: 4 FAIL до фикса; green linux и mingw) |
| 2 | живая | клиент на blackhole (`192.0.2.1` / `0.0.0.2`, `-o ConnectTimeout=2`): Linux pty-stdin и null-stdin, Windows idle-pipe — 0 `[alert]`, штатный `the setup timed out` на 31–32 с (окно 30 с) |

### Приёмка

1. ctest linux-release 58/58, linux-asan 58/58, clang-format чист, mingw собран.
2. Закоммичено без релиза (версия 0.5.34 без бампа): клиент Windows-сервера
   обновлён локальной mingw-сборкой (конфигурация CI: preset `windows-core`),
   откат `ssh3.exe.pre-quiet.bak`; клиент WSL остаётся на релизе 0.5.34 с шумом.

### Хвост

1. Версия-ресурс `ssh3.exe` (FileVersion/ProductVersion = 0.3.0) не следует за
   `S3_SSH3_SOFTWARE_PATCH`: в `app/winres/winres.json` нет полей версии,
   `rsrc_windows_amd64.syso` не пересобирался — генерировать ресурс на бампе.

## 35. Окно клиента Windows в классическом conhost: шрифт и блок ярлыка (2027-01-01, готова без релиза — войдёт в следующий)

Симптом: в свойствах ярлыка шрифт меняется, в окне клиента — нет. Причина не в
клиенте: «Терминал по умолчанию» = «Разрешить Windows принимать решение» →
консольные процессы принимает на хостинг Windows Terminal, а WT игнорирует
вкладку «Шрифт» ярлыка (блок NT_CONSOLE_PROPS) и растровых шрифтов не несёт.
Значение возвращается к «решает Windows» чем-то внешним — не воспроизведено,
трасса остановлена. Постановка Пилота (суженная):

1. системный терминал = Windows Terminal → ничего не делать, не мигать окнами;
2. «Разрешить Windows принимать решение» → выбирать conhost, всё работает;
3. conhost → всё работает (система применяет блок сама).

### Решение

| № | Файл | Что |
|---|------|-----|
| 1 | `src/os/win/s3_win_console.{c,h}` | факты консоли (`interactive`, `pseudo` = окно `PseudoConsoleWindow`, `alone`, `spawned` = `WT_SESSION`, маркеры env) + `undecided` (реестр `HKCU\Console\%%Startup\Delegation*` отсутствует или нулевой GUID); вердикт «перезапуск» = `undecided && interactive && pseudo && alone` и без маркеров |
| 2 | — | re-launch: `conhost.exe "<exe>" <хвост командной строки>`, env-блок процесса + маркер `S3_WIN_CONHOST=1`, `CREATE_UNICODE_ENVIRONMENT` (без флага кастомный блок → 87), STARTUPINFO без блока ярлыка и std-хендлов; процесс сразу выходит — окно WT закрывается, второй экземпляр живёт в conhost (родитель `conhost.exe`) |
| 3 | — | ярлык: скан Desktop / Start Menu / Quick Launch (`*.lnk`), матч цели и аргументов по токенам (conhost пересобирает командную строку — кавычки вокруг аргументов пропадают), `%VAR%` раскрываются с обеих сторон; парсер MS-SHLLINK (IDList, LinkInfo 0x1C/0x44, строки, блок 0xA0000002 ≥ 204 байт) |
| 4 | — | apply через console API: `SetCurrentConsoleFontEx` (TrueType и растровые), буфер, окно (clamp `GetLargestConsoleWindowSize`), цвета, курсор, quick-edit/insert |
| 5 | `app/ssh3_client.c` | хук в начале `main()` (`S3_WIN32`): `S3_OK` → выйти с кодом перезапуска |

### Ловушки реальных `.lnk` (каждая молчаливо топила матч — ярлык «не находился»)

| № | Ловушка | Как чинено |
|---|---------|-----------|
| 1 | `LinkInfoSize` в файлах проводника и WScript **не включает** терминатор `LocalBasePath` (header 0x1C): следующая структура начинается сразу после последнего символа пути; поиск NUL внутри размера отклонял файл | путь = диапазон от offset до конца структуры (NUL внутри — только если writer его оставил) |
| 2 | блоки ExtraData идут с **нечётных** смещений (LinkInfo ANSI + строки с нечётным числом символов): скан по сетке 2 байта проходил мимо блока | цепочка блоков (cbSize + сигнатура) и побайтовый запасной скан (блок может лежать и после терминального) |
| 3 | диаг-строки UTF-8: `WideCharToMultiByte` без терминатора → хвосты от предыдущей строки | посимвольная конвертация с терминатором |

### Тесты

| № | Тип | Что покрывает |
|---|-----|---------------|
| 1 | unit `test_os_win_console` (mingw, `S3_WIN_TESTS`) | `props_parse` (включая блок после блоков нечётного размера), `cmdline_tail`, `cmdline_match` (кавычки, `%VAR%`, другой хост), `lnk_props` (минимальный layout и layout проводника: путь без терминатора, relative path, нечётные блоки), `want_relaunch` по фактам, `facts` по маркерам env — red 3 FAIL → green |
| 2 | живая (`conhost-e2e.ps1`) | «Пусть Windows решает» + ярлык: TrueType `Lucida Console 24x24` → `re-launch through conhost.exe`, применён `15x24`; растровый `'' 8x12` → `'Terminal' 10x20` — ровно то, что нативный conhost даёт на том же ярлыке (`native-font.ps1`); явный WT → без re-launch |
| 3 | реальные ярлыки | все 7 `.lnk` со стола Пилота парсятся чисто (кириллица пути, `%USERPROFILE%`), у каждого найден блок |

### Окружение

| № | Переменная | Что |
|---|-----------|-----|
| 1 | `S3_WIN_CONHOST=off` | не перезапускаться (остаться в делегированном терминале) |
| 2 | `S3_CONSOLE_DIAG=<file>` | дописывать факты консоли и вердикт (stderr оконного процесса = окно) |

### Приёмка

1. ctest linux-release 58/58, linux-asan 58/58, clang-format чист, mingw собран
   (windows-core).
2. Закоммичено без релиза (версия 0.5.34 без бампа): клиент Windows-сервера
   обновлён локальной mingw-сборкой (конфигурация CI: preset `windows-core`),
   откат `ssh3.exe.pre-conhost.bak`.

### Хвост

1. Кто возвращает `Delegation*` к «Пусть Windows решает» — открыто (клиент
   реестр только читает).
2. В режиме «Пусть Windows решает» первая копия обязана родиться в
   делегированном терминале → короткая вспышка окна WT до conhost.
3. Ярлыки Far под `wt.exe` не настраивались (делает Пилот).


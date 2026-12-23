# PASS-8 ч.1 — дельта `e6bd836..fb0b2e5` (v0.5.31): построчный разбор + перепроверка

**Базлайн:** `e6bd836` (v0.5.26, PASS-7) · **Голова:** `fb0b2e5` (v0.5.31, `origin/main`) · **Дельта:** 47 коммитов, 62 файла, **+4 590 / −345** · **Репозиторий:** `/home/team/ssh3-c` (клон был на `0e6cb90`, до-мотан fast-forward до `fb0b2e5`, дерево чистое; номера строк ниже — от `fb0b2e5`). **Report-only:** ни одной правки кода, ни одной операции на GitHub.

Вне скоупа (как в PASS-5/6/7): `interop/` (3 файла, +533/−8 — `pam-e2e.sh`, `password-system-e2e.sh`, `utmp-e2e.sh`), `docs/` (в т.ч. копии отчётов PASS-7), `packaging/` (кроме чтения `pam.d/ssh3d*` для оценки стека), `.github/` (кроме факта подключения valgrind), `man/`.

---

## 1. Сводка новых находок PASS-8 ч.1

| id | severity | место | суть |
|---|---|---|---|
| **P8S-01** | **P1** | `s3_ssh3_session_srv.c:1772` + `app/ssh3_server.c:7430`, `:7483` | `pam_begin` не идемпотентен: при `pam_session != NULL` отвечает `S3_DECLINED`, а вызывающий читает любой не-OK как отказ политики. Клиент шлёт PTY затем EXEC (`app/ssh3_client.c:17603`, `:17621`), сервер в exec-ветке зовёт `pam_begin` второй раз → `pam session denied` + cancel. При `--use-pam on` (дефолт deb/rpm: `packaging/debian/ssh3-server.env:101`) **каждая сессия `ssh3 -t host cmd` детерминированно отклоняется**; то же на повторный pty-req |
| **P8S-02** | **P2** | `s3_ssh3_pam.c:457-471` | holder-ребёнок наследует **все** fd демона (слушающий TCP/UDP-сокет, принятые соединения, pty-master чужих сессий, пайпы парковки): ни `close_range`, ни цикла закрытия; живёт всю сессию. После падения/рестарта демона порт остаётся занят, пока жив хоть один holder |
| **P8S-03** | **P2** | `s3_ssh3_pam.c:506-528`, `:651-661`; `app/ssh3_server.c:2323-2337` | блокировка единственного потока событий: poll вердикта с таймаутом **10 с на итерацию** и без общего дедлайна (holder, «капающий» байтами, тянет бесконечно); `session_end` — до **2 с** `waitpid`-цикла на каждый teardown и на каждое убийство парковки (`session_park.c:199`); `pam_authenticate` — блокирующий вызов на цикле (сетевой acct/sssd = стоп всему демону на длительность). Потоков в дереве нет (`pthread_create` — ноль совпадений) |
| **P8S-04** | obs | `s3_ssh3_pam.c:314` vs `:164`, `:177` | у session-старта **нет** явной проверки наличия `/etc/pam.d/<service>`, которая есть у auth. Уточнено прогоном: libpam 1.5 при отсутствии файла сервиса откатывается на `/etc/pam.d/other` (на этом хосте `sshd`-файла нет, а `test_ssh3_pam` прошёл — отказ дал `other`→`common-account`), т.е. «пустой стек = accept» из комментария `pam.c:137-140` верен только когда нет и `other` (или он `pam_permit`) — тогда сессия молча «зарегистрирована». Плюс сам гейт auth — проба `access()` перед `pam_start*` (`:164`, `:177`) → TOCTOU того же класса, что P7S-03 |
| **P8S-05** | obs (латентный P2) | `s3_ssh3_pam.c:49`, `:506`, `:616-622` | кадр вердикта ограничен 1024 байтами, env-блок — нет: обрезанный кадр оставляет `q` на **незавершённой** env-строке, и она целиком уходит в `pam->scope` (напр. `XDG_SESSION_ID=5`) → `session_srv.c:650` открывает `/sys/fs/cgroup/XDG_SESSION_ID=5/cgroup.procs` (безвредный отказ, но scope потерян); env-записи за 1023 теряются молча |
| **P8S-06** | obs | `s3_ssh3_pam.c:100-103`, `:111` | разговор auth принимает **ровно** `msgc==1` и только `PAM_PROMPT_ECHO_OFF`: стек с `PAM_TEXT_INFO`/`PAM_ERROR_MSG` (текст блокировки pam_faillock, pam_echo) или с двумя запросами получает `PAM_CONV_ERR` — отказ fail-closed, но функционально строже sshd. Копия пароля (`strdup`) не затирается — libpam освобождает без zeroing |
| **P8S-07** | obs | `s3_ssh3_pam.c:126-129`, `:757-760` | `snprintf(path, 256, "/etc/pam.d/%s", service)` — молчаливое усечение длинного имени сервиса (сервис пока константа `"ssh3d"`, достижимость = правка кода). Положительно: `%.*s` с `n` из `snprintf` (`:191-195`, `:204-208`) безопасен — `err[]` NUL-терминирован |
| **P8S-08** | obs | `s3_ssh3_pam.c:272` | `s3_ssh3_pam_cgroup_scope` читает только **первую** строку `/proc/self/cgroup`: на гибридных v1/v2 хостах строка `0::` не первая → scope пуст, тихо |
| **P8S-09** | obs (положительно) | `s3_ssh3_pam.c:68-78`, `:190-217`, `:548-560` | форма отказа auth правильная: отсутствие конфига → `S3_DECLINED` до `pam_start`; `pam_end` на всех путях; в `errbuf` — только `pam_strerror`; session-разговор всегда `PAM_CONV_ERR` (секретов не отдаёт); при отказе вердикта holder убивается и **waitpid-ится** (`:536-537`, `:556-557`) — зомби не остаётся |
| **P8S-10** | obs | `s3_ssh3_session_srv.c:1811-1813`, `:643-666` | pam env (`XDG_*`) и scope доезжают до ребёнка **только** при совпадении `run_as_name == utmp_user`: не-setuid демон (частый деплой) не получает ни scope, ни XDG (задокументировано, но означает, что logind-видимость на нём не работает); `pam_scope[168]` и путь `path[256]` в spawn могут усечься молча |
| **P8S-11** | obs | `s3_ssh3_utmp.c:285` (`updwtmpx`), `:113-125` | остаток P7S-05 усилился: проба `access(wt,W_OK)` снята, `updwtmpx` возвращает `void` → при не-writable wtmp логин отвечает `S3_OK` (utmp записан, wtmp — нет); слишком длинный `S3_UTMP_PATH` молча падает на системный путь |
| **P8A-01** | **P2** | `app/ssh3_server.c:8749-8756`, `:2871`, `:9640-9659` | `s3_srv_client_cert_none` не сбрасывается при следующих `--client-cert`: `--client-cert none --client-cert require` даёт `require=2` **и** `none=1` → и проводка (`:9657`), и auth-гейт (`:2871`) пропускают клиентские сертификаты → `require` молча деградирует до «выкл» (обратный порядок P6A-01) |
| **P8A-02** | **P2** | `app/ssh3_ca.c:170-189` + `:107-122` | маркер `~/.ssh3/ca.dir` хранит **сырой argv** `init <dir>`: относительный путь (`ssh3-ca init ./myca`) позже резолвится от другого cwd → другой корень, молча (остаток P6A-02); канонизации (`realpath`) нет; строка маркера длиннее 511 усекается молча |
| **P8A-03** | obs | `app/ssh3_ca.c:180-188` | `fopen(marker,"w")` без сообщения при отказе (нет `~/.ssh3` — `init` создаёт каталог CA, но не `~/.ssh3`); оператор не узнаёт, что маркер не записан |
| **P8A-04** | obs | `app/ssh3_server.c:2326`, `:7431`, `:7484` | в лог отказа PAM идёт клиентское имя пользователя через `%s` (`uname`) — переводы строк/управляющие байты подделывают строки лога (класс уже существующей строки `:2337`) |
| **P8T-01** | obs | `tests/test_ssh3_pam.c:146-149`, `:113-115` | ассерт `session_start("sshd", "ssh3-unittest-user-xyz", …) == S3_DECLINED` зависит от **хост-стеков** `sshd`/`other`: на этой машине `/etc/pam.d/sshd` нет, и отказ дал откат libpam на `/etc/pam.d/other`→`common-account` (тест прошёл); на хосте с `other`=`pam_permit` (минимальный контейнер) он покраснеет по чужой причине. Соседний ассерт `:113-115` (неверный пароль) не различает «отказ стека» и «конфига нет» — проходит по обеим причинам (проверено: на этом хосте `/etc/pam.d/sshd` отсутствует, ассерт зелёный) |
| **P8T-02** | obs | `tests/test_ssh3_pam.c:94-99`, весь файл | `fopen` без проверки (`fputs(NULL)` — segfault при не-writable `/tmp`); **положительный путь сессии не покрыт ничем** (только e2e-стенд) — P8S-01 (двойной `pam_begin`), P8S-05, P8S-06 набором невидимы |
| **P8T-03** | obs | `tests/test_ssh3_utmp.c:185-195` | лег «read-only база» (EACCES) пропускается при `geteuid()==0`, а ctest в CI и здесь идёт от root → гард P7T-05 **никогда не исполняется** (молчаливый skip) |
| **P8T-04** | obs | `tests/test_ssh3_pam.c:128` | `service_present("other") == 1` — хост-зависимый ассерт (нужен `/etc/pam.d/other`); на хосте без него тест краснеет по чужой причине |
| **P8T-05** | obs (положительно) | `test_session_park.c`, `test_ssh3_aia.c`, `test_ssh3_utmp.c`, `test_ssh3_agent_client.c`, `test_h3_qpack.c`, `fuzz_h3_parse.c` | новые леги — настоящие гарды: drain обоих потоков (P6S-14, `park.c`-тест `s3_test_park_exec_drain`), strict identity (P6S-15), отказ невыразимой идентичности (P6S-16), re-setup (P6S-19), v4-embedded v6 (P6S-30, 6 адресов), IP-SAN эндпоинт (P7S-11), `ut_id`=«7» и чужой pid (P7T-01/-02), capacity guard sink'а (T-B26) |
| **P8T-06** | **P2** (WIN) | `WIN-UNI-1` | `test_h3_uni` — каскадный segfault по `select` WSAEINTR/10038 на windows-core (из коммита `a194f8d`; на Linux не воспроизводится, код не читался — вне платформы) |
| **P8T-07** | **P2** (WIN) | `WIN-E2E-1` | `test_quic_e2e` — зависание (hang) на windows-core (`a194f8d`) |
| **P8T-08** | **P2** (WIN) | `WIN-CA-1` | `test_ssh3_ca` — segfault на windows-core (`a194f8d`) |
| **P8T-09** | **FIXED** (WIN) | `WIN-UDP-1` | `tests/test_udp.c:637-648`: цикл drain-повтора вместо одиночного вызова; на Linux зелено, на Windows не проверено (тулчейна нет) |

---

## 2. `src/ssh3/s3_ssh3_pam.c` (803) / `.h` (114) — полное чтение

Новый модуль из двух половин: **auth** (item 19, `pam_authenticate` в вызывающем процессе) и **session** (item 17, `pam_acct_mgmt` + `pam_open_session` в форкнутом holder-процессе, `pam_close_session` по закрытию command-пайпа). Прочитан целиком, обе ветки `#if defined(S3_HAVE_PAM)` и stub.

### 2.1. Контракт и разговор (`:68-121`)

- `s3_ssh3_pam_conv` (session): всегда `PAM_CONV_ERR` — секретов не отдаёт, «prompt в session-стеке = ошибка конфигурации» (верно).
- `s3_ssh3_pam_auth_conv` (auth, `:93-121`): принимает **только** `msgc==1 && PAM_PROMPT_ECHO_OFF`; `calloc`+`strdup(password)`; на OOM `PAM_BUF_ERR`. Копия пароля не затирается (obs, P8S-06). Строгость `msgc==1` — fail-closed, но стеки с информационными сообщениями (faillock, pam_echo) откажут; функциональная регрессия против sshd (P8S-06).
- `s3_ssh3_pam_service_present` (`:124-132`, stub `:755-763`): `access("/etc/pam.d/<svc>", R_OK)`; `path[256]` с `snprintf` — усечение (P8S-07).

### 2.2. Auth (`:142-240`)

```
151  if (service == NULL || *service == '\0' || user == NULL || *user == '\0' || password == NULL) return S3_DECLINED;
164  if (access(path, R_OK) != 0) { ...; return S3_DECLINED; }          /* confdir-форма */
177  if (s3_ssh3_pam_service_present(service) != 1) { ...; return S3_DECLINED; }
173/187  pam_start_confdir / pam_start
200  rc = pam_authenticate(pamh, 0);
210  pam_end(pamh, rc);   /* отказ */   215  pam_end(pamh, PAM_SUCCESS);   /* успех */
```
- Fail-closed до `pam_start` (положительно, P8S-09). `%.*s` с `n` от `snprintf` — безопасен (NUL внутри `err`).
- Проба `access()` + `pam_start` — TOCTOU (P8S-04, вторая половина): конфиг, исчезнувший между ними, даёт пустой стек = accept-any. Требует правки `/etc/pam.d` (root) → латентно.
- Вызывающий (`app/ssh3_server.c:2323-2337`): `use_pam && available` → `pam_authenticate(DEFAULT_SERVICE, uname, upass, perr, 256)`; `uname[256]`/`upass[512]`; при `rc != S3_OK` — лог (`%s` uname, P8A-04); `user_known`-гейт анти-энумерации остаётся ниже (`:2349`). Блокирующий вызов на цикле (P8S-03).

### 2.3. Holder (`:301-412`)

- `pam_start` (`:314`) **без** проверки наличия конфига (P8S-04) → пустой стек = acct+open SUCCESS.
- `PAM_RHOST`/`PAM_TTY` из `host`/`tty` (`:324-325`), оба клиентско-производные; `pam_set_item` без проверки — ок.
- `pre`/`post` cgroup (`:332`, `:390-398`): scope = `post`, если путь изменился и содержит `.scope`; иначе пусто. Чтение только первой строки `/proc/self/cgroup` (P8S-08).
- Вердикт: `"0"` (`:356`) → env-блок (`pam_getenvlist`, каждая строка NUL-терминированно, `:368-388`, список освобождён) → пустая строка → scope → `close(service_pipe)` → `while (read(cmd_pipe,&byte,1)==1){}` → `pam_close_session` + `pam_end` → `_exit(0)`.
- Отказы acct/open: `"1acct: …"` / `"1open: …"` + `pam_end` + `_exit(1)`.
- Ошибка любого `write` → `_exit(1)` (после вердикта это значит: сессия зарегистрирована, но `close_session` не исполнится — см. P8S-05; достижимо только при env > ёмкости пайпа, 64K).

### 2.4. `session_start` (`:414-633`)

- Валидация аргументов (`:432-435`), два `pipe` + `fork`, все ветки ошибок закрывают fd и/или `waitpid`-ят (`:437-455`, `:478-484`, `:533-544`, `:548-560`) — утечек fd/зомби на путях ошибок нет (положительно).
- Ребёнок (`:457-471`): `close(from_child[0])`, `close(to_child[1])`, `dup2(to_child[0], 0)`; **больше ничего не закрывает** → наследует весь fd-набор демона (P8S-02). `fork()` в однопоточном процессе — безопасно (потоков нет).
- Чтение вердикта (`:501-531`): `O_NONBLOCK` + цикл `poll(10 с)` / `read` до EOF или заполнения `buf[1023]`. Таймаут — на итерацию, не общий (P8S-03).
- Разбор кадра (`:570-623`): два прохода (счётчик env, затем копии в пул); `pam->env` — пул родителя (живёт с сессией). Усечённый кадр → `scope` из хвоста env (P8S-05). `buf[n]='\0'` при `n<=1023` — в границах.
- `session_end` (`:635-662`): `close(cmd)` → `waitpid(WNOHANG)` каждые 50 мс до 2 с → `SIGKILL` + блокирующий `waitpid`. Блокирует цикл (P8S-03). `waitpid != 0` включает `-1` (уже пожат) — корректно.
- Stub (`:684-803`): `S3_DECLINED` + текст причины; `available()==0`; `service_present` реальный; `authenticate*` — `S3_DECLINED` (единый символ для линковки, коммиты `44fcb74`, `a2b8ef7`).

### 2.5. Проводка (`session_srv.c:1765-1872`, `app/ssh3_server.c`)

- `pam_begin` (`:1766-1809`): гейт `utmp_user[0]=='\0' → DECLINED`; tty = `utmp_line` без `/dev/` для pty, иначе `"ssh"` (kludge OpenSSH); `session_start(pool, DEFAULT_SERVICE, utmp_user, utmp_host, tty, &s->pam_session, s->pam_err, 256)`.
- `pam_session != NULL → S3_DECLINED` (`:1772`) — **не идемпотентность**, читается вызывающим как отказ (P8S-01).
- env/scope в ребёнка (`:1811-1850`): только при `run_as_name == utmp_user`; имена через allow-list `s3_ssh3_session_srv_env` (XDG_* добавлены в `s3_ssh3_env_allow`, `session_srv.c:60-72`; `test_ssh3_session_srv.c:29` проверяет `XDG_SESSION_IDX` как hostile).
- `pam_end` (`:1862-1872`): идемпотентен по `s->pam_session = NULL`; зовётся из teardown (`app:3798`) и из park-kill (`session_park.c:202`).
- `app` pty-ветка `:7430-7436`, exec-ветка `:7483-7489`: `use_pam && pam_begin != OK` → лог + `channel_cancel` + `return`. `s3_srv_session_start` (`:3573-3575`) при существующем `ch->sess` отвечает `S3_OK` — поэтому pty→exec доходит до второго `pam_begin`.
- Ребёнок сессии (`session_srv.c:624-666`): `loginuid` = `run_as_uid` (только при `run_as_name`), затем `cgroup.procs` из `pam_scope`; оба best-effort; **до** `setuid`/`setsid`; ошибки молчат (комментарии это признают). `pam_scope` берётся из кадра holder'а (P8S-05).

---

## 3. Остальные файлы дельты

### 3.1. `s3_ssh3_session_srv.c` (+25/−?) и `.h` (+39)

- `close_fds` экспортирован (`:499-503`), `reap` зовёт его же (`:1692-1695`) — P7S-08 закрыт со стороны парковки (`park.c:194`).
- `s3_ssh3_session_srv_watch` (`:1436-1455`): обнуление `closed` у `out_watch` убрано из srv_watch; оно уже есть в `watch_conn` (`:1339-1340`) — P6S-57 закрыт (разыменование после NULL-проверки, clear внутри аллокатора). `err_watch` (`:1461-1473`) — clear после NULL-проверки.
- `pam_begin/pam_end`, env-allow-list XDG_*, spawn loginuid/cgroup — см. §2.5.
- `.h`: `void *pam_session; char pam_err[256]; char pam_scope[168];` — `void *` вместо типа pam (модуль не тянет заголовок libpam в сессию) — ок.

### 3.2. `s3_ssh3_session_park.c` (+203/−?), `.h`

- `s3_park_token_eq` (`:121-135`): сравнение 32-hex constant-time, длины сверяются до обхода — P6S-15 закрыт; `find` (`:376`) отсекает `token == NULL` до `strlen`.
- Strict identity (`:409-411`): пустой user-слот отвечает только на `user == NULL` — P6S-15 закрыт; тест `:190-195`.
- `add` (`:239-242`): отказ при `strlen(token) != 32` или `strlen(user) >= S3_PARK_USER_MAX`; `memcpy` вместо `strncpy` — P6S-16 закрыт; `agent_path` — warn + `strncpy` в zeroed calloc (NUL гарантирован).
- `s3_park_ring_append` (`:140-159`) + `drain` (`:343-376`): stdout читается и кладётся в кольцо **до** чтения stderr — P6S-14 закрыт; границы кольца корректны (`drop` до записи).
- `reaped/reap_code/reap_signal` (`:35-37`, `:412-421`): `%.*s` с ограничением 23 — P6S-18 закрыт (только diag).
- `kill_locked` (`:166-195`): `utmp_end` → `pam_end` → `kill/waitpid` → `close_fds` → destroy pool. Порядок верный; `pam_end` может блокировать до 2 с на запись (P8S-03).
- `setup` (`:79-99`): warn о числе убитых живых — P6S-19 закрыт; `park_max()` — новый аксессор (`:59-63`).
- `find` diag (`:390-402`): токены больше не печатаются (длины) — P6A-10.

### 3.3. `s3_ssh3_utmp.c` (+208/−?), `.h` (+23)

- `s3_utmp_id_of` (`:176-198`): хвост **последнего компонента** (`pts/7`→`7`) — P7S-02 закрыт; короткие линии целиком, OOB нет.
- `logout` (`:290-371`): `pid <= 0` → DECLINED; `found->ut_pid != pid` → DECLINED (`:338-341`) — P7S-01 закрыт; `dead = *found` сохраняет id/линию.
- `sweep` (`:374-485`): слоты `{line[32]; pid}` (`n < 64` сохранён, `:390`), второй проход сверяет pid (`:453-456`) — P7S-01 закрыт; `n`-границы в порядке.
- `s3_utmp_write_fail` (`:73-89`): `EACCES/EPERM/EROFS/ENOENT/ENOTDIR` → DECLINED + warn **однократно**; прочие → `S3_ERROR`. Пробы `access()` удалены — P7S-03 закрыт. Остаток: `updwtmpx` по-прежнему без вердикта (P8S-11, obs).
- env-хуки (`:113-125`, `:142-154`): только при `geteuid() != 0`; слишком длинное значение отвергается целиком — P7S-04 закрыт.
- `s3_utmp_fill` (`:213-232`): `ut_host` — только печатные 0x20..0x7e, первый непечатный байт обрывает строку (закрывает класс «незавершённые текстовые буферы os-слоя»; тест `:154-162`).
- `s3_ssh3_utmp_infra_present` (`:496-511`): `stat` любого из двух файлов; `s3_ssh3_utmp_enabled` — рубильник; stub-ветка дополнена теми же символами (`:530-540`).

### 3.4. `s3_https_fetch.c` (+50/−?) — P6S-36/37, P7S-11

- `:469-473`: отказ `SSL_CTX_set1_groups_list` теперь `s3_https_close(fd); fd = -1;` до `freeaddrinfo` — P6S-37 закрыт.
- `:578-600`: `BIO_new_socket(fd, BIO_CLOSE)` + `BIO_push(bio, sbio)` под ssl-BIO (BIO_CLOSE); `BIO_free_all` на **всех** выходах (`:822, 836, 852, 868, 875`) — P6S-36 закрыт (внутренние rbio/wbio SSL остаются NOCLOSE, fd закрывает sbio). OOM-ветка (`:594-600`) закрывает fd и ctx.
- `:541-548`: `SSL_set1_host(ssl, host)` при `store != NULL || ca_file != NULL`, и для литералов, SNI только для имён. Проверено по исходнику OpenSSL 3.5.0 (`/tmp/openssl-3.5.0/ssl/ssl_lib.c:1138-1152`): `SSL_set1_host` сам распознаёт IP-литерал и уходит в `X509_VERIFY_PARAM_set1_ip_asc` → пин по `iPAddress` SAN (а не `GEN_DNS`), так что комментарий верен — P7S-11 (а) закрыт.
- `:379`: `tv.tv_usec = 0;` — **исправлен реальный баг**: `tv` уходит в `select()` (`:405`), неинициализированный `tv_usec` давал `EINVAL` (немедленный отказ dial'а). Положительно.
- `s3_trust_store.c:190`: `s3_ssh3_aia_url_admissible(url)` до dial'а — P7S-11 (б) закрыт (`aia.c:713`).

### 3.5. `s3_ssh3_aia.c` (+36)

- `:466-486`: v4-embedded v6 — NAT64 `64:ff9b::/96`, v4-compatible `::a.b.c.d`, 6to4 `2002::/16` → правила v4 — P6S-30 закрыт (тест `test_ssh3_aia.c:107-112`).
- `:623-630`: `S3_AIA_ALLOW_PRIVATE` → warn один раз (`s3_aia_allow_warned`) — P6S-29 закрыт.

### 3.6. `s3_ssh3_ca.c` (+89/−?) — P6S-01

- `s3_ca_copy_req_san(x, req, is_client && user && *user)` (`:450-560`, вызов `:675`): при пине CN из SAN **выбрасываются** `GEN_URI` и `GEN_EMAIL`, dNS/iP сохраняются; пересборка через `X509V3_EXT_i2d`; все ветки ошибок освобождают `gns`/`keep`/`exts` (проверено). Пустой остаток → SAN не добавляется, сертификат без SAN (ок). P6S-01 закрыт.

### 3.7. `s3_ssh3_auth_srv.c` (+21/−9) — P6S-54

- `s3_ssh3_auth_cert_user` (`:785-866`): первый email запоминается указателем (жив до `GENERAL_NAMES_free`), spki-URI побеждает **после** полного обхода, email копируется после цикла до free. P6S-54 закрыт.

### 3.8. `s3_h3_parse.c` (+23) / `.h` (+19) — P6S-45

- `nsections`/`total_size` в состоянии заголовков (`h:80-81`); гейты `:4633-4638` (1 MiB) и `:4656-4660` (256 секций). Сброс: `nfields/size` — на секцию (`:4516-4517`), весь блок — `memset` на preauth сервера (`app:7831`) и на ответ в клиенте (`ssh3_client.c:3290, 11390, 16728, 17155, 17187, 17224, 18169`) → бюджет на соединение/ответ, не на процесс. P6S-45 закрыт.

### 3.9. `s3_connection.c` (+15) — P6S-48

- `:100-117`: `ra/wa` сохраняются **до** обнуления `active`, `del_event` по сохранённым. P6S-48 закрыт.

### 3.10. `os/win/s3_trust_paths.c` (+31/−18) — P6S-20/-21

- `:86-101`: `newcap` считается до `realloc`, `dis->cap` присваивается только после успеха — P6S-20 закрыт.
- `:186-200`: deny-list обходится по **обоим** scope'ам (`CertOpenStore(CERT_STORE_PROV_SYSTEM_W, …, scopes[i], L"Disallowed")`) — P6S-21 закрыт. Windows — статически (тулчейна нет).

### 3.11. `s3_quic_tokens.c` (+8)

- `:127`: `memset(in, 0, sizeof(in))` до сборки plaintext'а — закрывает чтение неинициализированного стека в AES-GCM теле (находка memcheck-свипа, не из списка PASS-7). Положительно.

### 3.12. `app/ssh3_server.c` (+336/−85)

- `--use-pam` / `--utmp` env+флаги (`:8660-8700`, `:8786-8830`), гейт сборки (`:9033-9036`) и гейт конфига item 19 (`:9047-9052`), `utmp_enabled` + двухуровневая диагностика (`:9068-9086`) — после pre-scan (закрывает «sweep до разбора флагов»).
- PAM: `pam_authenticate` в Basic-вердикте (`:2323-2337`), `pam_begin` в pty/exec (`:7430`, `:7483`) — P8S-01/P8A-04; `pam_end` в teardown (`:3798`).
- `utmp_identity` (`:3617-3640`): `s3_sock_ntop(..., 0)` — без порта; явный NUL по длине (`peer_len`), т.к. os-хелпер не терминирует. P7A-03/P7S-07 закрыты (по порту).
- `--client-cert none` (`:8749-8756`, `:9640-9659`): P6A-01 закрыт, но флаг не сбрасывается — P8A-01.
- P6S-17 warn (`:3779-3785`, `:7091-7097`); P6A-10 — дампы убраны (`:3027-3034`, `:3755-3762`, `:3930-3935`, `:4379-4386`, `:7246-7250`).
- `--utmp on|off` разбор: значение не-bool → ни одна ветка, аргумент уходит в getopt (как у `--enable-password-login`) — ок.

### 3.13. `app/ssh3_ca.c` (+126/−?) — P6A-02

- `s3_ca_home` (`:52-82`); `s3_ca_dir` (`:85-160`): env → маркер `~/.ssh3/ca.dir` → `~/.ssh3/ca`; `tail > len` проверка до `memcpy` (переполнения нет). `init` пишет маркер (`:170-189`) — P6A-02 закрыт для абсолютных путей; остаток P8A-02/P8A-03.

### 3.14. `app/ssh3_client.c` (+19/−12)

- P6A-03: `TrustStore=` неразбираемое значение → `S3_ERROR` (`:3770-3786`) — закрыт; P6A-11: note о `S3_SESSION_TOKEN` (`:3232-3235`) — закрыт; P6A-10: дампы `CHAN-DIAG` убраны (`:5851-5857`) — закрыт. P6A-12 не трогался (закрыт ранее).

### 3.15. Тесты (12 файлов, +717/−55) — линза «тесты, которые лгут»

- `test_ssh3_pam.c` (NEW, 173): P8T-01, -02, -04; остальное — валидация аргументов, NULL-аксессоры, stub-текст, `permit`/`deny`/missing confdir-стек (настоящие), уборка `system("rm -rf …")` (путь из `getpid`, безопасно).
- `test_ssh3_utmp.c` (+115): P7T-01/-02/-05 закрыты; P8T-03 (root-skip EACCES); musl-ветка теперь возвращает `s3_test_failures` (было `return 0`).
- `test_session_park.c` (+203): P8T-05; токены приведены к 32-hex; новый `s3_test_park_exec_drain` — настоящий гард P6S-14.
- `test_ssh3_agent_client.c` (+53): T-A9 — все пять под-тестов возвращают `s3_test_failures`, дрейфы исправлены (blob-length `req[5..8]`, лестница `17+blen+dlen`, длина подписи 64, код ответа 14 перед truncated-легом), poison-fill `0xA5`; драйвер суммирует (счётчик может задваиваться — не ложь).
- `test_ssh3_aia.c` (+32): двойные free убраны (memcheck), IP-SAN эндпоинт, v6-встроенные.
- `test_trust_store.c` (+90): `s3_test_tls_gen_cert_ip`, лег «10.0.0.5 отвергается», `S3_AIA_ALLOW_PRIVATE` вокруг loopback-лег с `unsetenv` после.
- `test_h3_qpack.c` (+20): T-B26 закрыт (sink 8192 + guard со `s3_test_failures++`).
- `test_h3_parse.c` (+11): T-B22 закрыт — **только комментарий** (заголовок больше не врёт про stub таблицы).
- `fuzz_h3_parse.c` (+10): T-B1 закрыт (`ready = 1` в конце сцены; вход проверяет `!ready || conn->read == NULL`).
- `test_udp.c` (+18): WIN-UDP-1 (P8T-09).
- `test_ssh3_session_srv.c` (+22), `test_ssh3_forward_policy.c` (+1: недостающий NUL после `memcpy` — реальный фикс теста).

### 3.16. Инфраструктура (вне скоупа, факт)

- `CMakeLists.txt`: `find_library(pam)` + `option(S3_WITH_PAM ON)` + `check_c_source_compiles` → `S3_HAVE_PAM=1` PUBLIC; `+ test_ssh3_pam`; `+ s3_ssh3_pam.c`.
- `scripts/memcheck.sh` (92) + `.github/workflows/memcheck.yml` (67, **только nightly cron + dispatch**, не на PR/push) + `scripts/valgrind.supp` (14) — T-B14 закрыт по инфраструктуре (valgrind в свипе вызывается, `--error-exitcode=97`); на этой машине valgrind не установлен, свип не запускался.
- `packaging/build.sh`: `ensure_pam` (grep строки «pam holder died» в бинаре) — гейт сборки пакетов; `coverage.yml`/`fuzz.yml` ставят `libpam0g-dev`.
- `packaging/pam.d/ssh3d` (Debian: `@include common-auth/common-account`, `session required pam_loginuid.so`, `@include common-session`), `ssh3d.fedora` (pam_unix ×2, pam_loginuid, pam_systemd optional). Замечание: `common-auth` на Debian 12 включает `pam_faillock` (preauth/authfail) — см. P8S-06 (текстовые сообщения/два запроса → `PAM_CONV_ERR`).

---

## 4. Перепроверка находок прошлых проходов (по коду, не по commit-месседжу)

| id | вердикт | где (fb0b2e5) |
|---|---|---|
| **P6A-01** | **FIXED** (+ остаток P8A-01) | `app:8749-8756`, `:2871`, `:9640-9659` |
| **P6A-02** | **FIXED** для абсолютных путей (+ остаток P8A-02) | `app/ssh3_ca.c:85-189` |
| **P6S-36** | **FIXED** | `s3_https_fetch.c:578-600`, `BIO_free_all` `:822/836/852/868/875` |
| **P6S-37** | **FIXED** | `s3_https_fetch.c:469-473` |
| **P7S-11** | **FIXED** | `s3_https_fetch.c:541-548` (OpenSSL 3.5 `ssl_lib.c:1138`), `s3_trust_store.c:190` |
| **P7S-01** | **FIXED** | `s3_ssh3_utmp.c:338-341`, `:453-456` |
| **P7S-02** | **FIXED** | `s3_ssh3_utmp.c:176-198` |
| **P7S-03** | **FIXED** (+ P8S-11) | `s3_ssh3_utmp.c:73-89`, пробы удалены |
| **P7S-04** | **FIXED** | `s3_ssh3_utmp.c:113-125`, `:142-154` |
| **P7S-05** | STILL PRESENT (obs) → P8S-11 | `s3_ssh3_utmp.c:285` |
| **P7S-08** | **FIXED** | `session_park.c:194`, `session_srv.c:499-503` |
| **P6S-14** | **FIXED** | `session_park.c:140-159`, `:343-376` |
| **P6S-15** | **FIXED** | `session_park.c:121-135`, `:409-411` |
| **P6S-16** | **FIXED** | `session_park.c:239-242` |
| **P6S-17** | **FIXED** | `app:3779-3785`, `:7091-7097` |
| **P6S-18** | **FIXED** | `session_park.c:35-37`, `:412-421` |
| **P6S-19** | **FIXED** | `session_park.c:91-94` |
| **P6S-29** | **FIXED** | `s3_ssh3_aia.c:623-630` |
| **P6S-30** | **FIXED** | `s3_ssh3_aia.c:466-486` |
| **P6S-57** | **FIXED** | `session_srv.c:1436-1455` + `:1339-1340` |
| **P6S-01** | **FIXED** | `s3_ssh3_ca.c:450-560`, `:675` |
| **P6S-45** | **FIXED** | `s3_h3_parse.c:4633-4660`, `.h:80-81` |
| **P6S-48** | **FIXED** | `s3_connection.c:100-117` |
| **P6S-54** | **FIXED** | `s3_ssh3_auth_srv.c:785-866` |
| **P6S-20 / P6S-21** | **FIXED** (Windows, статически) | `os/win/s3_trust_paths.c:86-101`, `:186-200` |
| **P6A-03** | **FIXED** | `app/ssh3_client.c:3770-3786` |
| **P6A-10** | **FIXED** | `app:3027-3034`, `:3755-3762`, `:3930-3935`, `:4379-4386`, `:7246-7250`; `client:5851-5857` |
| **P6A-11** | **FIXED** | `app/ssh3_client.c:3232-3235` |
| **P6A-12** | закрыт ранее, файл не тронут | — |
| **P7A-03 / P7S-07** | **FIXED** (порт снят) | `app:3632-3636` |
| **T-A9** | **FIXED** | `test_ssh3_agent_client.c` (пять под-тестов, дрейфы) |
| **T-B1** | **FIXED** | `fuzz/fuzz_h3_parse.c:126-131` |
| **T-B22** | **FIXED** (комментарий) | `test_h3_parse.c:11-22` |
| **T-B26** | **FIXED** | `test_h3_qpack.c:14`, `:37-50` |
| **T-B15** | **НЕ ПРОВЕРЕНО на Linux**; заявлено «windows-core собирается нативно, ~30 бинарей OK» (`a194f8d`); 4 WIN-находки — P8T-06…-09 | — |
| **T-B7** | **ОТКРЫТ, descope задокументирован** (`a194f8d`: харнесс app-слоя требует вынесения тестируемых юнитов из `app/ssh3_client.c`); `app/` по-прежнему 0 тестов | — |
| **T-B14** | **FIXED по инфраструктуре** (`scripts/memcheck.sh`, nightly `memcheck.yml`, `valgrind.supp`); не на PR, valgrind здесь не установлен → не запускалось | — |

**Итог:** из 26 перепроверенных пунктов закрыто 24 (два — с остатками P8A-01/P8A-02), P7S-05 остаётся obs (P8S-11), T-B7 открыт с descope, T-B15/T-B14 — вне возможностей Linux-стенда.

---

## 5. ctest на `fb0b2e5`

**5.1. Окружение.** Бокс был пересобран: OpenSSL 3.5.0 пересобран `/home/team/shared/rebuild-ossl.sh` → `/opt/openssl35` (OSSL-RESTORED); доустановлены `libpam0g-dev` 1.5.3-5ubuntu5.7 и `ninja-build` (в образе отсутствовали — без них CMake-пресеты не конфигурируются, а PAM-ветка уходит в stub). `zlib1g-dev` есть; `libzstd-dev`/`liblz4-dev` в образе **нет** (как в PASS-7: `test_ssh3_session_cli` может краснеть на compress-ассертах — это класс T-A27/T-A44 PASS-5, не дефект). `/etc/pam.d/sshd` на машине **нет** (см. P8T-01). Сборка off-tree: `/tmp/p8b/rel`, `/tmp/p8b/asan`; `nproc=2`.

**5.2. Результат (обе сборки слинкованы, 202/202 целей, с `S3_HAVE_PAM=1`).**

| пресет | результат |
|---|---|
| `linux-release` (`/tmp/p8b/rel`) | **57 passed, 1 failed из 58** — `test_ssh3_session_cli` `***Exception: SegFault` |
| `linux-asan` (`/tmp/p8b/asan`) | **57 passed, 1 failed из 58** — `test_ssh3_session_cli` `***Failed` (без ASAN-отчёта, те же `FAIL`-ассерты) |

Было 57 (PASS-7) → стало **58**: дельта добавила `test_ssh3_pam` (тест №37, `Passed` в обоих пресетах, в т.ч. с реальным libpam). Единственный красный — **`test_ssh3_session_cli`**, и он **экологический**: на пересобранном боксе нет `libzstd-dev`/`liblz4-dev` (в PASS-7 они стояли), поэтому `s3_ssh3_compress_ctx_create()` отдаёт `NULL` (`test_ssh3_session_cli.c:623 enc != NULL`, `:666 dec != NULL`), а тест вместо чистого отказа продолжает работу с `NULL`-ctx и в release падает **SegFault** — это класс T-A27/T-A44 PASS-5 (тест краснеет от отсутствия библиотеки), плюс наблюдение: отсутствие кодека роняет тест в segfault, а не в аккуратный SKIP. К дельте отношения не имеет (файл теста и компресс-код в дельту не входят). При установленных кодеках ожидается 58/58 (как 57/57 в PASS-7).

**5.3. Что это значит.** Зелёный ASAN не покрывает `app/` (T-B7) и не видит fd-утечек; новый holder-процесс и его fd-наследование (P8S-02) набором невидимы. `test_ssh3_pam` — единственный новый тест (+1 к PASS-7: 57 → 58).

---

## 6. Карта покрытия и непрочитанное

| область | файлов | как читано |
|---|---|---|
| `s3_ssh3_pam.c` (803) + `.h` (114) | 2 | **целиком, построчно** (обе ветки) |
| `session_srv.c` (+25), `.h` (+39), `session_park.c` (+203), `.h` (+5) | 4 | хунки + трассировка вызовов (`watch`, `spawn`, `pam_begin/end`, `kill_locked`) |
| `s3_ssh3_utmp.c` (+208), `.h` (+23) | 2 | хунки целиком + сверка границ sweep |
| `app/ssh3_server.c` (+336/−85), `app/ssh3_ca.c` (+126), `app/ssh3_client.c` (+19/−12) | 3 | хунки + контекст pty/exec/shell веток, pre-scan, spawn |
| `s3_https_fetch.c` (+50), `s3_ssh3_aia.c` (+36), `s3_ssh3_ca.c` (+89), `s3_ssh3_auth_srv.c` (+21), `h3_parse.c/.h`, `s3_connection.c`, `s3_quic_tokens.c`, `s3_trust_store.c`, `win/s3_trust_paths.c` | 10 | хунки + сверка с исходником OpenSSL 3.5.0 (`SSL_set1_host`) и с путями владения BIO/fd |
| `tests/` (12 файлов, +717/−55) | 12 | целиком новые/изменённые части |
| `CMakeLists.txt`, `scripts/memcheck.sh`, `memcheck.yml`, `coverage.yml`, `fuzz.yml`, `packaging/build.sh`, `pam.d/*`, `ssh3-server.env`, `ssh3-server.service` | 10 | прочитаны (вне скоупа, для суждений о сборке/стеке) |
| `interop/` (3 файла, +533/−8), `docs/`, `man/`, `packaging/{apk,deb,rpm,openwrt,debian/control*}` | ~12 | **НЕ читались** (вне согласованного скоупа) |

**Честно о непрочитанном / непроверенном:**

1. `interop/pam-e2e.sh` (+360), `password-system-e2e.sh` (+69), `utmp-e2e.sh` (+112/−?) — вне скоупа, не читались; утверждения о поведении PAM/utmp на живой системе опираются на код, не на e2e.
2. Windows-ветки — статически; `windows-core` не собирался (тулчейна нет): WIN-находки P8T-06…-08 взяты из `a194f8d` как заявленные, не перепроверены.
3. `valgrind`/`scripts/memcheck.sh` не запускались (valgrind в образе нет).
4. Динамических PoC новых находок нет: P8S-01, P8S-02, P8A-01, P8A-02 выведены из кода и пути вызова; P8S-01 подтверждается чтением клиента (`ssh3_client.c:17603/17621`) и сервера (`:3573`, `:7431`, `:7483`, `session_srv.c:1772`), но не прогоном.
5. `app/ssh3_server.c` (~18k строк) — по хункам и целевым участкам, не целиком.
6. `docs/audit/pass7/*` в дельте — копии сданных отчётов PASS-7, не аудировались.

---

## 7. Severity-сводка PASS-8 ч.1

| severity | шт. | состав |
|---|---|---|
| **P0** | **0** | — |
| **P1** | **1** | P8S-01 (двойной `pam_begin`: `ssh3 -t host cmd` отклоняется при `--use-pam on`, дефолт пакетов) |
| **P2** | **6** | P8S-02 (fd-наследование holder'а), P8S-03 (блокировка цикла 10 с/2 с), P8A-01 (`none` не сбрасывается → `require` деградирует), P8A-02 (относительный путь в маркере), P8T-06…-08 (WIN-UNI-1, WIN-E2E-1, WIN-CA-1) |
| **obs** | **16** | P8S-04…-11 (8), P8A-03/-04 (2), P8T-01…-05 (5), плюс положительный P8S-09/P8T-05 в той же нумерации; сюда же сегфолт `test_ssh3_session_cli` без кодека (§5.2) |
| **исправлено (перепроверка)** | **24** | см. §4 (плюс WIN-UDP-1 = P8T-09) |

**В одном абзаце.** Дельта v0.5.26→v0.5.31 — **волна ремедиации**: закрыто 24 из 26 перепроверенных пунктов PASS-5/6/7 (включая все P2 парковки, utmp, https-fetch, CA, h3-бюджет, win-пути) плюс два новых функционала — PAM-регистрация сессий (item 17) и PAM-аутентификация системных паролей (item 19). P0 нет. Главная находка — в новой проводке PAM: `s3_ssh3_session_srv_pam_begin` при уже открытой сессии отвечает `S3_DECLINED`, и сервер в exec-ветке читает это как отказ политики — при включённом `--use-pam` (дефолт deb/rpm-пакетов) обычная сессия `ssh3 -t host cmd` (PTY затем EXEC) детерминированно отменяется (**P8S-01, P1**). Остальные P2 — вокруг нового holder-процесса (наследует все fd демона; блокирует единственный поток событий до 10 с на вердикт и до 2 с на закрытие), плюс два остатка прошлых app-фиксов (флаг `--client-cert none` не сбрасывается → `require` молча деградирует; маркер `ssh3-ca init` хранит относительный путь как есть) и три открытые windows-находки, всплывшие вместе с T-B15.

**Дата:** сессия PASS-8 (декабрь 2026). **Дерево:** `/home/team/ssh3-c` на `main` = `fb0b2e5`, чистое. **Report-only.**

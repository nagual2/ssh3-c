# PASS-5 · часть 9a — тесты группы A (`tests/`, ssh3/auth/sftp)

**Базлайн:** `880a48a` (v0.5.16) · **Метод:** построчное чтение, report-only — ни одного изменения кода, ни одной операции на GitHub.
**Источник чтения:** локальная копия `/home/team/ssrf-repro/ssh3-c` (не git; «чистое дерево» = отсутствие правок в файлах).
**Легенда severity** — как в ч.1–8: P0 = эксплуатация/порча памяти на достижимом пути, P1 = серьёзный дефект, P2 = корректность/устойчивость с ограниченной достижимостью, obs = наблюдение/стиль/инвариант без прямого импакта.
**Не переоткрываю:** дефекты прод-кода из ч.1–8 (SF-*, CM-*, OIDC-*, SRV-*, CLI-*). Здесь только **качество тестов**: проверки, которые не могут упасть, неверные ожидаемые значения, проглоченные коды возврата, фиксированные порты/гонки, пути под флагом, и хелперы `s3_test.h`, маскирующие реальные падения.

## Скоуп группы A (32 файла, 20 190 строк) — перечисление

| файл | строк | статус |
|---|---|---|
| `s3_test.h` | 66 | прочитан |
| `test_auth_ct.c` | 135 | прочитан |
| `test_rbtree.c` | 187 | прочитан |
| `test_string.c` | 184 | прочитан |
| `test_ssh3_version.c` | 184 | прочитан |
| `test_ssh3_dgram.c` | 194 | прочитан |
| `test_ssh3_agent.c` | 212 | прочитан |
| `test_ssh3_hostkey.c` | 250 | прочитан |
| `test_ssh3_forward.c` | 269 | прочитан |
| `test_ssh3_conversation.c` | 284 | прочитан |
| `test_ssh3_forward_policy.c` | 333 | прочитан |
| `test_ssh3_sftp_jail.c` | 333 | прочитан |
| `test_ssh3_channel.c` | 365 | прочитан |
| `test_ssh3_wire.c` | 365 | прочитан |
| `test_udp.c` | 410 | прочитан |
| `test_ssh3_dos_guard.c` | 438 | прочитан |
| `test_ssh3_agent_client.c` | 465 | прочитан |
| `test_ssh3_reverse.c` | 498 | прочитан |
| `test_ssh3_message.c` | 574 | прочитан |
| `test_ssh3_auth_srv.c` | 605 | прочитан |
| `test_ssh3_request.c` | 616 | прочитан |
| `test_ssh3_compress.c` | 731 | прочитан |
| `test_ssh3_session_cli.c` | 845 | прочитан |
| `test_ssh3_auth_jwt.c` | 884 | прочитан |
| `test_ssh3_oidc.c` | 920 | прочитан |
| `test_ssh3_sftp_srv.c` | 939 | прочитан |
| `test_ssh3_sftp_codec.c` | 1138 | прочитан |
| `test_sshfp.c` | 1246 | прочитан |
| `test_ssh3_session_srv.c` | 1255 | прочитан |
| `test_ssh3_cm.c` | 1317 | прочитан |
| `test_ssh3_aia.c` | 1386 | прочитан |
| `test_ssh3_sftp_cli.c` | 2562 | прочитан |

Итого 20 190 строк. **Вне группы A (следующая сессия):** `test_quic_*`, `test_h3_*`, `test_buf`, `test_pool`, `test_queue`, `test_event`, `test_log`, `test_cmsg`, `test_os_win`, `s3_quic_tls_helper.h` (по имени — quic-группа), `fuzz/`, `valgrind/`. `interop/` вне согласованного скоупа.

---

## Находки

### T-A1 · P2 · `s3_test.h:35-43` — `S3_ASSERT` не прерывает тест ⇒ «страховочные» assert'ы ничего не страхуют

```c
static int s3_test_failures = 0;
#define S3_ASSERT(cond) do { if (!(cond)) { printf("FAIL ..."); s3_test_failures++; } } while (0)
```

`S3_ASSERT` только инкрементирует счётчик и **продолжает исполнение**. Любой тест, где assert стоит перед обращением к памяти/`memcpy`/разыменованием, после падения проверки всё равно выполняет опасную операцию — то есть падение «поймано» уже после порчи. Практические последствия в группе A: `test_ssh3_agent.c:52-54`, `test_ssh3_agent.c:60-62`, `test_ssh3_hostkey` (нет), `test_ssh3_sftp_*` (см. ниже). Также нет ни `abort()`, ни раннего `return`, ни учёта того, что часть тестов печатает десятки FAIL'ов и всё равно доходит до конца — сигнал размывается. Рекомендация (не применяю): `S3_ASSERT` под `if`-guard'ом (`S3_REQUIRE`) для предусловий, за которыми идёт разыменование.

### T-A2 · P2 · `test_ssh3_agent.c:52-54` — assert-guard перед `memcpy` в стек-буфер

```c
S3_ASSERT(path.len < sizeof(saved));      /* saved[256] */
memcpy(saved, path.data, path.len);       /* выполняется даже если assert выше упал */
saved[path.len] = '\0';
```

Если `TMPDIR`/`s3_ssh3_agent_listen` вернёт путь длиннее 255 байт, проверка печатает FAIL и **всё равно** переполняет 256-байтный стек-буфер + пишет NUL за границей. Тест — не место для порчи памяти; здесь нужен `return` после assert'а. Сейчас не срабатывает только потому, что `listen` строит путь из `getenv("TMPDIR")`/`/tmp` и имя каталога фиксированной длины.

### T-A3 · obs · `test_ssh3_agent.c:189-192` — assert, который не может упасть

```c
too_long.len = sizeof(long_path);          /* 256 */
S3_ASSERT(too_long.len >= 108);            /* всегда истина при любом коде под тестом */
```

Проверка константы, а не поведения: единственное, что она «тестирует», — что 256 ≥ 108. Задумано было, вероятно, подтвердить, что путь заведомо длиннее `sun_path`; правильная форма — `S3_ASSERT(sizeof(long_path) > sizeof(((struct sockaddr_un*)0)->sun_path))` на этапе компиляции (`_Static_assert`).

### T-A4 · P2 · `test_auth_ct.c:102-125` — «тест константного времени» — грепалка исходника, а не тест

```c
snprintf(path, sizeof(path), "%s/src/ssh3/s3_ssh3_auth_srv.c", S3_TEST_SOURCE_DIR);
(void)s3_test_pins(path, "s3_memcmp_ct(colon + 1, pass->data", "s3_memcmp(colon + 1, pass->data");
```

Три `strstr` по трём файлам. Что это **не** ловит:
1. **любой другой** обычный `memcmp`/`s3_memcmp` по секрету в тех же файлах — `must_not` задан дословной строкой с конкретными аргументами, поэтому `s3_memcmp(pass->data, x, n)` в новой ветке пройдёт молча;
2. `strstr` ищет и **в комментариях**: достаточно упомянуть вызов в комментарии, чтобы `must`-проверка прошла при отсутствии реального вызова (и наоборот — комментирование кода с сохранением текста в комментарии оставляет тест зелёным);
3. любое переформатирование (`s3_memcmp_ct(colon + 1, pass->data, ...)` → перенос строки между аргументами) даёт **ложное красное** — тест хрупок к стилю и нечувствителен к смыслу.
4. `S3_TEST_SOURCE_DIR` по умолчанию `"."`: если тест запускают из каталога сборки без `-DS3_TEST_SOURCE_DIR`, все три проверки падают с «cannot read …» — то есть при «обычном» запуске (ctest из build/) тест либо красный, либо (если CMake передаёт абсолютный путь — передаёт) зависит от исходников на диске. Для установленного/упакованного дерева тест непереносим.
   Плюс: `(void)` перед вызовом отбрасывает `rc`, но `s3_test_pins` сам инкрементирует счётчик — здесь это корректно; отбрасывание `rc` в остальных местах группы A — см. T-A… ниже.

### T-A5 · P2 · `test_rbtree.c:52-93` — 10 000 вставок без проверки баланса: вырожденное дерево проходит

```c
for (i = 0; i < S3_TEST_RBTREE_NODES; i++) { ... s3_rbtree_insert(&tree, &items[i].node); }
S3_ASSERT(tree.root != sentinel);
S3_ASSERT(tree.root->parent == NULL);
S3_ASSERT(tree.root->color == 0);
...  /* единственные содержательные проверки ниже: порядок обхода и count == NODES */
```

Проверяется **сортированность обхода** и число узлов — обе выполняются и для связного списка. Ни одного инварианта красно-чёрного дерева (`node->color == 1 ⇒ оба ребёнка чёрные`, равная чёрная высота всех путей, `root->color == 0` после каждого удаления) не проверяется. Сломанная ротация/перекраска (именно то, ради чего дерево существует) даст зелёный тест при O(n) поиске — то есть тест не может упасть на том классе дефекта, который должен ловить. Тот же пробел в блоке удалений (`:100-106`): проверяется только `root == sentinel` после удаления всех узлов.

### T-A6 · obs · `test_rbtree.c:97-98` — `container_of` проверяется тавтологией

```c
node = s3_rbtree_min(tree.root, sentinel);
S3_ASSERT(s3_rbtree_data(node, s3_test_tree_item_t, node)->val >= 0);
```

`val` заполняется как `(int)i`, `i ∈ [0,10000)`, поэтому `>= 0` истинно; при ошибке в `s3_rbtree_data` (сдвиг на 4 байта) чтение попадёт в `key`/`val` соседнего поля и с большой вероятностью останется `>= 0`. Нужно было сравнить `val` с конкретным ожидаемым значением (`items[min_index].val`).

### T-A7 · obs · `test_ssh3_hostkey.c:236-240` — ранний `return` скрывает строки 3-10 матрицы

```c
(void)s3_tf_matches_clean();
if (s3_test_failures > 0) { return s3_test_failures; }
(void)s3_tf_changed_chain_valid(); ...
```

Если падает хотя бы одна проверка первой группы (строки 1-2 канона), оставшиеся 4 группы (строки 3-10, ~40 assert'ов) **не исполняются вообще**. Тест остаётся красным (не ложнозелёным), но диагностика сужается до первой группы, и регресс в строках 3-10 невидим, пока не починят строки 1-2. Для чистой таблицы решений короткое замыкание не даёт ничего, кроме потери покрытия.

### T-A8 · obs · `test_ssh3_agent.c:163,175-176` — фиксированный путь в общем `/tmp`

```c
s3_str_t path = s3_string("/tmp/s3ssh3-agent-no-such-socket");
cfd = s3_ssh3_agent_dial(pool, &path);
S3_ASSERT(cfd == S3_ERROR);
```

Тест предполагает, что сокета нет. На машине, где параллельно (или в предыдущем прогоне, упавшем до cleanup) существует листенер с этим именем, `dial` успешно подключится и тест покраснеет по чужой причине; `cfd` при этом останется открытым (утечка fd в тесте, для одного прогона безобидно). Безопаснее — путь с `getpid()` в уникальном каталоге, как в `s3_ssh3_agent_listen`.

---

### T-A9 · **P1** · `test_ssh3_agent_client.c:61,104,171,267,444,450-463` — весь файл не может провалиться: `return 0` вместо `return s3_test_failures`

```c
static int s3_test_agent_pubkey_file(void) { ... S3_ASSERT(...); return 0; }   /* :61 */
static int s3_test_agent_req_sign(void)    { ... S3_ASSERT(...); return 0; }   /* :104 */
static int s3_test_agent_parse_identities(void) { ... return 0; }              /* :171 */
static int s3_test_agent_parse_sign(void)  { ... S3_ASSERT(...); return 0; }   /* :267 */

static int s3_test_agent_client(void)
{
    int failures = 0;
    failures += s3_test_agent_pubkey_file();     /* всегда 0 */
    ...
    return failures;                              /* всегда 0 */
}
S3_TEST_MAIN(s3_test_agent_client)
```

`S3_ASSERT` инкрементирует **глобальный** `s3_test_failures` (`s3_test.h:35-43`), а `S3_TEST_MAIN` (`s3_test.h:57-63`) читает только **возврат** `name()`. Здесь возврат жёстко 0, глобальный счётчик не читается никем ⇒ при любом сломанном assert'е тест печатает строки `FAIL …`, затем печатает `OK` и **возвращает `EXIT_SUCCESS`**. ctest/CI видит зелёный тест, в котором упало 100 % проверок. Это единственный файл группы A с такой формой (остальные возвращают `s3_test_failures`), но он покрывает: загрузчик pubkey-файла (разбор base64/типа/комментария), сборку SIGN_REQUEST (включая флаг RS256) и оба парсера ответов агента (identities/sign) — то есть целый узел агент-клиента не имеет работающего теста. Проверка: `tests/test_ssh3_agent_client.c` → заменить `return 0;` на `return s3_test_failures;` (или суммировать оба) — немедленно покажет, есть ли там реальные падения.

### T-A10 · P2 · `test_ssh3_agent_client.c:44-48` — assert-guard перед `fprintf`, фиксированный путь, утечка файла при падении

```c
snprintf(path, sizeof(path), "/tmp/s3agent-test-%d.pub", (int)getpid());
f = fopen(path, "wb");
S3_ASSERT(f != NULL);
fprintf(f, "# a comment line\n\nssh-ed25519 %s the comment\n", ED_B64);   /* f может быть NULL */
fclose(f);
```


### T-A11 · P2 · `test_ssh3_agent_client.c:429` — фиксированный `Sleep(150)` вместо синхронизации (win-ветка)

```c
thread = CreateThread(NULL, 0, s3_test_agent_pipe_server, NULL, 0, NULL);
if (thread == NULL) { return 1; }
Sleep(150); /* the pipe server binds first */
rc = s3_ssh3_agent_cli_sign(pipe_name, ...);
```


### T-A12 · P2 · `test_ssh3_sftp_jail.c:252-256,196-208` — **молчаливый** skip: под root половина файла не исполняется

```c
static int test_enter_guard(void)
{
    if (geteuid() == 0) {
        /* the guard is unreachable under root: the e2e stand rides it */
        return s3_test_failures;      /* НИ ОДНОГО сообщения о пропуске */
    }
    ...
}
```

`test_enter_guard` (три assert'а fail-closed guard'а: `S3_PERM` без привилегии, `S3_ERROR` на несуществующий корень, `S3_ERROR` на симлинк вместо каталога) **не выполняется вообще**, если тесты гоняют под root — а именно так они гоняют в нашем окружении и в большинстве CI-контейнеров. Наружу это не видно ничем: тест печатает `OK`, ctest — `Passed`. То же во втором месте: `test_resolve_home` (`:196-208`) молча выходит, если у runner'а нет passwd-записи или домашнего каталога. Правильная форма — печать `SKIP <причина>` (и, для root-случая, `exit 77`/`DISABLED_` в ctest), иначе «зелёный» набор врёт о покрытии jail-guard'а.

### T-A13 · P2 · `test_ssh3_sftp_jail.c:293-315` — «постоянный drop» не проверяется ни в одном окружении

```c
static int test_drop_and_lexical(void)
{
    uint32_t uid = (uint32_t)getuid();
    uint32_t gid = (uint32_t)getgid();
    S3_ASSERT(s3_ssh3_sftp_jail_drop(uid, gid) == S3_OK);
    S3_ASSERT((uint32_t)geteuid() == uid);      /* = geteuid() до вызова */
    S3_ASSERT((uint32_t)getegid() == gid);
    ...
}
```


### T-A14 · obs · `test_ssh3_sftp_jail.c:42-52` — очистка через `system("rm -rf …")`, код возврата проглочен

```c
snprintf(cmd, sizeof(cmd), "rm -rf '%s'", dir);
if (system(cmd) != 0) { /* the wipe rides the /tmp sweep, a failure stays silent */ }
```


### T-A15 · obs · `test_ssh3_forward_policy.c:238-268` — неинициализированный `longspec`: строка без NUL

```c
u_char longspec[S3_SSH3_FORWARD_POLICY_SPEC_MAX + 64];   /* не обнулён */
...
s3_memzero(longhost, sizeof(longhost));
memset(longhost, 'a', S3_SSH3_FORWARD_POLICY_HOST_MAX);
longhost[S3_SSH3_FORWARD_POLICY_HOST_MAX] = '\0';
s3_memcpy(longspec, longhost, S3_SSH3_FORWARD_POLICY_HOST_MAX + 1);   /* 256 байт с NUL */
s3_memcpy(longspec + S3_SSH3_FORWARD_POLICY_HOST_MAX, ":1", 2);      /* NUL перезаписан ':' '1' */
S3_ASSERT(s3_ssh3_forward_policy_parse(&p, (const char *)longspec) == S3_OK);
```


### T-A16 · obs · `test_ssh3_forward_policy.c:55-63` — assert на `parse`, затем разыменование неинициализированной `p`

```c
s3_ssh3_forward_policy_t p;                       /* не обнулён */
S3_ASSERT(s3_ssh3_forward_policy_parse(&p, "127.0.0.1:22") == S3_OK);
S3_ASSERT(p.n == 1);
S3_ASSERT(!p.entries[0].negated);                 /* читается и при провале parse */
```


### T-A17 · obs · `test_ssh3_forward_policy.c:242-253,277` — assert'ы на собственные `memset`/`strlen`

```c
memset(longhost, 'a', 300); longhost[300] = '\0';
S3_ASSERT(strlen((const char *)longhost) > S3_SSH3_FORWARD_POLICY_HOST_MAX);   /* 300 > 255 — всегда */
...
memset(longspec, 'x', sizeof(longspec) - 1); longspec[sizeof(longspec) - 1] = '\0';
S3_ASSERT(strlen((const char *)longspec) >= S3_SSH3_FORWARD_POLICY_SPEC_MAX);
```


### T-A18 · obs · `test_ssh3_channel.c:228-229` — ожидаемые размеры чанка унаследовали арифметику «пустого кадра»

```c
{S3_SSH3_CHANNEL_MAX_PACKET_LIMIT + 1, 0, S3_SSH3_CHANNEL_MAX_PACKET_LIMIT - 3},
...
{30000, 0, 29997},   /* 30000 - 3 */
```

`chunk_size` вычитает `varint(94) + varint(0) = 3` (длина *пустого* data-сообщения, как `emptyMsgLen` в reference `WriteData`), но длина самого чанка в 29997 байт кодируется varint'ом **в 4 байта**, поэтому реальный кадр — 2 + 4 + 29997 = 30 003 байта, то есть на 3 больше объявленного `maxPacketSize` пира. Тест закрепляет это как ожидаемое (значения совпадают с формулой reference, так что это не расхождение с Go, а унаследованный квирк), но стоит знать: «29997» не является безопасным чанком для пира с лимитом 30000, и тест это не помечает.

### T-A19 · obs · `test_udp.c:354-360` — сравнение содержимого под `n < 0 ||`

```c
n = c_a->recv(c_a, buf, sizeof(buf));
S3_ASSERT(n == 5);
S3_ASSERT(n < 0 || s3_memcmp(buf, "alpha", 5) == 0);
```


### T-A20 · obs · `test_ssh3_dos_guard.c:182-184` — комментарий обещает проверку, которой нет

```c
/* the success of an unknown user is a no-op */
s3_dos_pw_success(&nobody);
```


### T-A21 · obs · `test_ssh3_reverse.c:185-186` — «неизвестный хост» проходит и при полностью недоступном DNS

```c
S3_ASSERT(s3_ssh3_reverse_parse_spec("3000:no-such-host.invalid.:80", &spec) == S3_OK);
S3_ASSERT(s3_ssh3_reverse_resolve_target(&spec, &target) == S3_ERROR);
```

`S3_ERROR` одинаково возвращается и на NXDOMAIN, и на «резолвер недоступен/таймаут». В песочнице без DNS тест зелёный, ничего не проверив про путь «имя не разрешилось»; плюс это единственный блок группы A, делающий **реальный сетевой запрос** (резолв `localhost`/`.invalid`) — на машине с медленным/висящим резолвером он же становится источником таймаутов.

---

### T-A22 · P2 · `test_ssh3_auth_srv.c:372-381` — проверка privilege-gate молча пропускается под root

```c
if (geteuid() != 0) {
    user.data = (u_char *)"root"; user.len = 4;
    S3_ASSERT(s3_ssh3_auth_password_system_check(&user, &pass) == S3_DECLINED);
}
```


### T-A23 · obs · `test_ssh3_auth_srv.c:242` — фиксированный «несуществующий» путь в общем `/tmp`

```c
S3_ASSERT(s3_ssh3_auth_password_file_check("/tmp/s3auth-missing-file", &u, &p) == S3_ERROR);
```


### T-A24 · obs · `test_ssh3_request.c:546-550` — `assert` перед `s3_strlen(type.data)`

```c
type.data = (u_char *)s3_ssh3_request_type_str((s3_ssh3_request_kind_t)k);
S3_ASSERT(type.data != NULL);
type.len = s3_strlen(type.data);      /* NULL-deref, если дырка в таблице типов */
```


### T-A25 · obs · `test_ssh3_compress.c:432,601-604,674-704` — условно-пропускаемые проверки без метки о пропуске

```c
S3_ASSERT(v.compress_mask == s3_ssh3_compress_available());   /* :432 */
...
if (available == 0) { return s3_test_failures; }              /* :601 — тихий выход из половины frame_gate */
...
if (dec != NULL) { ... S3_ASSERT(... == S3_DECLINED); }        /* :696 — проверка >32-битного id тихо исчезает */
```


### T-A26 · obs · `test_ssh3_compress.c:412` — мёртвая переменная под видом использования

```c
u_char buf[256];
...
(void)buf;   /* единственное упоминание */
```


### Проверено положительно (не находка)

- `test_ssh3_auth_srv.c:250-254` — оба вектора `crypt` сверены с `openssl passwd -6/-5 -salt s3saltsalt s3testpw`: совпадают байт в байт (`$6$s3saltsalt$YbF/…h1`, `$5$s3saltsalt$sJm5…SGC`), то есть ожидаемые значения не выдуманы.
- `test_ssh3_message.c`, `test_ssh3_wire.c`, `test_ssh3_dgram.c`, `test_ssh3_forward.c`, `test_ssh3_conversation.c`, `test_ssh3_request.c` — арифметика всех golden-векторов пересчитана вручную (varint-формы, длины SSHString, границы портов/кадров): расхождений нет.

---

### T-A27 · P2 · `test_ssh3_session_cli.c:614-639,665-667,712-714,759-761` — тесты 192-кадра жёстко требуют zstd, без проверки сборки

```c
enc = s3_ssh3_compress_ctx_create(S3_SSH3_COMPRESS_ZSTD, 0);
S3_ASSERT(enc != NULL);
S3_ASSERT(s3_ssh3_compress_ctx_encode(enc, packed, ...) == S3_OK);   /* enc == NULL ⇒ сегфолт */
```


### T-A28 · obs · `test_ssh3_session_cli.c:37-44` — sink-аккумулятор без проверки ёмкости

```c
static void s3_test_sink_collect(void *arg, const s3_str_t *data)
{
    s3_test_sink_t *sink = arg;
    s3_memcpy(sink->buf + sink->len, data->data, data->len);   /* buf[16384], без bounds */
    sink->len += data->len;
}
```


### T-A29 · obs · `test_ssh3_auth_jwt.c:837` — фиксированный «несуществующий» файл (тот же класс, что T-A23)

```c
s3_tj_case("missing keys file", token, "bob", "/tmp/s3jwt-missing-file", ..., S3_ERROR);
```


### T-A30 · obs · `test_ssh3_auth_jwt.c:495,844-864` — replay-кэш проверяется только «тот же токен дважды»

`s3_ssh3_jwt_replay_reset()` перед **каждым** кейсом (`:495`) плюс единственная пара verify-вызовов в конце. Ёмкость/вытеснение кэша, поведение при разных jti и при истечении записи не проверяются вообще — а именно там живут дефекты «кэш растёт без границы» и «чужой jti вытесняет мой». Тест доказывает только «второй предъявленный тот же токен отвергнут».

### T-A31 · obs · `test_ssh3_auth_jwt.c:265,282-283` — assert-guard перед использованием результата OpenSSL

```c
S3_ASSERT(EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY, q, sizeof(q), &n) == 1);
total = 4 + 19 + 4 + 8 + 4 + n;      /* n остаётся 128 при ошибке ⇒ blob собирается из мусора */
```


---

### T-A32 · P2 · `test_ssh3_sftp_codec.c:642-646,668-669,694-696,766-768` — проверка вывода парсера в ту же переменную, что и вход

```c
S3_ASSERT(s3_ssh3_sftp_parse_open_body(&pkt.body, &path, &out_flags, &out_attrs) == S3_OK);
S3_ASSERT(path.len == sizeof("/tmp/upload.bin") - 1);      /* :643 — path уже имел эту длину до вызова */
```

`path` — это и **вход** энкодера (`:630`), и **выход** парсера (`:642`). Проверка `path.len` после вызова не отличает «парсер записал вью на тело» от «парсер ничего не записал»: входная строка уже имеет ровно ту же длину, а `memcmp` по `path.data` не делается вообще. То же в `read` (`&handle`, `:668-669`), `write` (`&data`, `:694-696`) и `rename` (`&old`/`&new`, `:766-768`) — там тоже сверяются только длины, а содержимое не проверяется. В том же файле есть **правильный** образец: `s3_test_roundtrip_string` (`:69,94-96`) принимает вывод в отдельную переменную и делает `memcmp`. Итог: содержимое path/handle/data/old/new после парса не проверяется ни одним assert'ом файла.

### T-A33 · obs · `test_ssh3_sftp_codec.c:161-1122` — заявленная строгость покрывает только тела запросов


### T-A34 · P2 · `test_sshfp.c:1038-1155` — вердикт `S3_SSHFP_MISMATCH` (fatal) не проверяется нигде

`S3_SSHFP_MISMATCH` — «records published, none matches: **fatal**» (`s3_ssh3_sshfp.h:89`), то есть единственный вердикт, который должен **заблокировать** соединение. Живой стенд проверяет только `VERIFIED` (`:1095`), `NO_RECORDS` (`:1117`) и `LOOKUP_FAILED` (`:1135,1147`). Сценарий «записи опубликованы, ни одна не совпала с ключом» через `s3_sshfp_check` не прогоняется ни разу: он покрыт только на уровне `s3_sshfp_rec_matches` (`:908-935`), где нет ни DNS-пути, ни выбора вердикта. Регресс, который превратит MISMATCH в NO_RECORDS (fail-open — соединение с подменённым ключом проходит), тест не заметит.

### T-A35 · obs · `test_sshfp.c:1120-1136` — «чужой id» может пройти по другой причине

```c
pid = s3_tf_stub_fork(sfd, answer, alen, 1);      /* ребёнок шлёт ответ с испорченным id */
status = s3_sshfp_check(...);
s3_tf_stub_join(pid);
S3_ASSERT(status == S3_SSHFP_LOOKUP_FAILED);
```


### T-A36 · obs · `test_sshfp.c:1142-1149` — assert на настенные часы

```c
start = time(NULL);
status = s3_sshfp_check(...);        /* мёртвый порт 127.0.0.1:1 */
S3_ASSERT(time(NULL) - start <= 3);
```


### T-A37 · obs · `test_sshfp.c:1157-1172` — win32: живой вердикт пропускается молча

```c
static int s3_tf_check_live(void) { return s3_test_failures; }
```


---

### T-A38 · P2 · `test_ssh3_session_srv.c:945-951` — жёсткий порог задержки 45 мс на настенных часах

```c
t0 = s3_test_now_ms();
s3_test_pump_loop(&ctx, &env, s3_test_pump_got_ev_probe, S3_TEST_DEADLINE_MS);
dt = s3_test_now_ms() - t0;
S3_ASSERT(dt < 45);        /* «ответ обязан прийти далеко под 50 мс тика» */
```


### T-A39 · P2 · `test_ssh3_session_srv.c:350` — фиксированный `sleep 300 мс` против гонки «сигнал до exec»

```c
S3_ASSERT(s3_ssh3_session_srv_exec(&s, "/bin/sh", &cmd) == S3_OK);
s3_test_sleep_ms(300); /* the valgrind child lingers pre-exec, the early TERM is swallowed */
S3_ASSERT(s3_ssh3_session_srv_signal(&s, &term) == S3_OK);
```


### T-A40 · obs · `test_ssh3_session_srv.c:394-415` — тест закрывает stdio процесса и восстанавливает его без страховки

```c
saved0 = dup(0); ... S3_ASSERT(saved0 >= 0 && ...);
S3_ASSERT(close(0) == 0); S3_ASSERT(close(1) == 0); S3_ASSERT(close(2) == 0);
rc = s3_ssh3_session_srv_pty_req(&s, &term, 80, 24, 0, 0, &modes);
...
S3_ASSERT(dup2(saved0, 0) == 0); ...
```


### T-A41 · obs · `test_ssh3_session_srv.c:1075-1133,1145-1165` — переход идентичности проверяется только «отказами»

```c
/* the suite never runs privileged, so only the refusals are proven here */
if (geteuid() != 0) { S3_ASSERT(s3_ssh3_session_srv_run_as(&s, "root") == S3_PERM); ... }
```

`run_as` — тот самый механизм, который должен опустить ребёнка в другого пользователя; в юнит-тесте покрыты только отказы (неизвестный пользователь, `../root`, отсутствие привилегии), а сам drop («ребёнок запущен как запрошенный uid») отдан «привилегированному e2e». Вместе с T-A13/T-A22 это третье место, где ключевое свойство безопасности не проверяется ни в одном прогоне, который реально исполняется в CI: тест зелёный, свойство не проверено. Блок под `if (geteuid() != 0)` тоже молчит о пропуске под root.

---

### T-A42 · obs · `test_ssh3_cm.c:1000,1265,1278` — один буфер и на вход, и на выход фида

```c
s3_memcpy(out, s3_test_hello, sizeof(s3_test_hello));
out[5] = S3_SSH3_CM_MSG_OPEN_FORWARD_TCP;
s3_test_srv_feed(&srv3, out, sizeof(s3_test_hello), out, &out_len);   /* in == out */
```

`s3_test_srv_feed`/`s3_test_cli_feed` принимают `data` и `out` — здесь это **один и тот же** буфер. Работает только потому, что `*_input()` копирует байты в свой буфер до вызова `*_output()`; стоит реализации начать хранить вью на вход (как это делает, например, `s3_ssh3_channel_parse_header`) — и тест начнёт «проверять» уже перезаписанные данные. Скрытая зависимость от внутреннего контракта, лучше два буфера.

### T-A43 · obs · `test_ssh3_cm.c:774-792` — экранирование JSON проверяется только по длине

```c
st.path = "a\"b\\c";
n = sizeof("{\"path\":\"a\\\"b\\\\c\",...}") - 1;
S3_ASSERT(s3_ssh3_cm_encode_status_json(buf, &st) == (uintptr_t)(buf + n));   /* только длина */
```


---

### T-A44 · P2 · `test_ssh3_sftp_srv.c:427-432` — `return 0` вместо счёта провалов: провал превращается в «OK»

```c
pool = s3_test_make_pool(&log);
S3_ASSERT(pool != NULL);          /* счётчик уже инкрементирован */

if (pool == NULL) {
    return 0;                      /* S3_TEST_MAIN напечатает "OK" и выйдет с EXIT_SUCCESS */
}
```

`S3_TEST_MAIN` (`s3_test.h:49-64`) смотрит **только** на возвращённое значение функции: `0` ⇒ `printf("OK")` + `EXIT_SUCCESS`. Значит при отказе пула тест печатает «OK» и зелёный в ctest, хотя `S3_ASSERT` уже насчитал провал (`s3_test_failures == 1`). Нужно `return s3_test_failures;` — как в остальных 40 местах файлов группы. Класс T-A9, но здесь одна строка и почти нулевая достижимость; тем не менее это ровно «тест, который врёт».

### T-A45 · P2 · `test_ssh3_aia.c:1263-1295` — фиксированный `/tmp/ssh3-aia-test` и подмена `HOME` без восстановления

```c
snprintf(s3_aia_work, sizeof(s3_aia_work), "%s/ssh3-aia-test", tmp);   /* TMPDIR или "." */
(void)mkdir(s3_aia_work, 0700);        /* код возврата проглочен */
s3_aia_work_reset();                   /* unlink всех не-точечных файлов в этом каталоге */
s3_aia_setenv("HOME", s3_aia_work);
s3_aia_setenv("USERPROFILE", s3_aia_work);
```

Три проблемы в одном месте: (1) имя каталога **предсказуемо и общее** — два параллельных прогона (`ctest -j`, valgrind-джоб рядом с обычным) работают в одном каталоге и затирают кэш друг друга, а предсозданный симлинк `/tmp/ssh3-aia-test` уводит и `unlink`-обход, и запись `ca-bundle.pem` в чужое место (тест пишет по пути из `HOME`, который сам же и подставил); (2) `mkdir` без проверки — если путь занят файлом, дальше всё «работает» в никуда; (3) `HOME`/`USERPROFILE`/`SSH3_CA_BUNDLE` остаются изменёнными до конца процесса, каталог не удаляется. Нужен `mkdtemp` + восстановление env + уборка (образец — `mkstemp` в `test_ssh3_auth_srv.c:162`).

### T-A46 · obs · `test_ssh3_aia.c:1299-1368` — фикстура строится «assert'ами», а падение фикстуры выглядит как падение логики

```c
S3_ASSERT(s3_aia_cert_make(&fx_root_key, &fx_root, "aia-test-root", ...) == 0);
S3_ASSERT(s3_aia_cert_make(&fx_i1_key, &fx_i1, "aia-test-i1", fx_root, fx_root_key, 1, ...) == 0);
```


---

### T-A47 · obs · `test_ssh3_sftp_cli.c:739-766,785-823` — у петли loopback нет ни счётчика итераций, ни дедлайна

```c
while (!s3_ssh3_sftp_cli_finished(cli)) {
    s3_test_cli_drain(fs, cli, carry, &carry_len, ...);
    if (rep_len > 0) { S3_ASSERT(s3_ssh3_sftp_cli_input(cli, rep, rep_len) == S3_OK); rep_len = 0; continue; }
    S3_ASSERT(!"the driver stalled with no request in flight");
    break;
}
```


### T-A48 · obs · `test_ssh3_sftp_cli.c:629` — `strrchr(...) + 1` без проверки на NULL в фейковом сервере

```c
base = strrchr(n->name, '/') + 1;
```


---

## Семейство «тихий пропуск»: сводка по группе A


| где | что исчезает | условие |
|---|---|---|
| `test_ssh3_sftp_jail.c:252-256,196-208` (T-A12) | весь jail-тест | root или нет passwd/home |
| `test_ssh3_auth_srv.c:377-381` (T-A22) | fail-closed shadow-проверка | `geteuid() == 0` |
| `test_ssh3_sftp_srv.c:578-587` | `PERMISSION_DENIED` на unreadable | `getuid() == 0` |
| `test_ssh3_session_srv.c:1129-1133` (T-A41) | отказ `run_as` без привилегий | `geteuid() == 0` |
| `test_ssh3_compress.c:601-604,674-704` (T-A25) | вторая половина `frame_gate`, >32-битный id | сборка без кодеков |
| `test_sshfp.c:1157-1172` (T-A37) | все живые вердикты | win32 |
| `test_ssh3_oidc.c:696` (внутри T-A25-класса) | >32-битный id | нет zstd в сборке |


---

## Итог по группе A

| severity | шт. | id |
|---|---|---|
| P0 | 0 | — |
| P1 | 1 | T-A9 (весь `test_ssh3_agent_client.c` всегда зелёный) |
| P2 | 16 | T-A1, T-A2, T-A4, T-A5, T-A10, T-A11, T-A12, T-A13, T-A22, T-A27, T-A32, T-A34, T-A38, T-A39, T-A44, T-A45 |
| obs | 31 | T-A3, T-A6, T-A7, T-A8, T-A14…T-A21, T-A23…T-A26, T-A28…T-A31, T-A33, T-A35…T-A37, T-A40…T-A43, T-A46…T-A48 |
| **всего** | **48** | |

**Что важнее всего починить (по импакту на доверие к набору):**
1. **T-A9** — `test_ssh3_agent_client.c` не может упасть вообще: 7 под-тестов возвращают `0`, `S3_TEST_MAIN` смотрит только на возврат ⇒ файл печатает `OK` при любых assert'ах.
2. **T-A34** — вердикт `S3_SSH3_MISMATCH` (fatal, «заблокировать соединение») не проверяется end-to-end нигде.
3. **T-A27 / T-A44** — тест падает SIGSEGV вместо FAIL без zstd; `return 0` превращает посчитанный провал в «OK».
4. **T-A38 / T-A39 / T-A36** — три теста, которые краснеют от нагрузки, а не от дефекта (45 мс, `sleep 300`, `time(NULL) <= 3`): именно они первыми дают «flaky» и обесценивают зелёный прогон.
5. **T-A1** — сам `s3_test.h`: `S3_ASSERT` без `abort`/`return` делает все «страховочные» проверки перед `memcpy`/разименованием бесполезными (повторяется в T-A2, T-A24, T-A31, T-A46).

**Проверено положительно (важно для доверия):** golden-векторы `test_ssh3_message/wire/dgram/forward/conversation/request` пересчитаны вручную — расхождений нет; `crypt`-векторы `test_ssh3_auth_srv.c:250-254` совпадают с `openssl passwd`; `S3_SSH3_SFTP_MAX_FRAME` = 0x40000 подтверждён (`s3_ssh3_sftp.h:26`), граничные длины кадра в `test_ssh3_sftp_codec.c:323-345` и `test_ssh3_cm.c:546-574` корректны; `test_ssh3_session_srv.c` реально форкает процессы и не течёт (reap с дедлайном, SIGKILL на зависание).

**unread: none in group A.** Все 32 файла (20 190 строк) прочитаны построчно; `interop/`, `fuzz/`, `valgrind/` и quic/h3/core-группа — вне скоупа части 9a.

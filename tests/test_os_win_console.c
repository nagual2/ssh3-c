/*
 * Copyright (C) 2026 the ssh3-c authors
 */

/*
 * the console host module of the Windows os layer (PLAN.md 35): the
 * console block of a shortcut, the command line match, the re-launch
 * verdict over the facts of the console
 */

#include <string.h>
#include <wchar.h>

#include <s3_core.h>
#include <s3_win_console.h>

#include "s3_test.h"

#define S3_TEST_LNK_BLOCK_SIZE 204

static void
s3_test_put16(u_char *p, unsigned v)
{
    p[0] = (u_char)v;
    p[1] = (u_char)(v >> 8);
}

static void
s3_test_put32(u_char *p, s3_uint_t v)
{
    p[0] = (u_char)v;
    p[1] = (u_char)(v >> 8);
    p[2] = (u_char)(v >> 16);
    p[3] = (u_char)(v >> 24);
}

/* the console block the shell writes into a shortcut: Lucida Console
   15x24, the window 120x30 over the 120x300 buffer, the distinct colors */

static void
s3_test_console_block(u_char *b)
{
    unsigned i;

    s3_memzero(b, S3_TEST_LNK_BLOCK_SIZE);

    s3_test_put32(b + 0, S3_TEST_LNK_BLOCK_SIZE);
    s3_test_put32(b + 4, 0xa0000002);
    s3_test_put16(b + 8, 7);
    s3_test_put16(b + 10, 245);
    s3_test_put16(b + 12, 120);
    s3_test_put16(b + 14, 300);
    s3_test_put16(b + 16, 120);
    s3_test_put16(b + 18, 30);
    s3_test_put32(b + 32, 15 | (24u << 16));
    s3_test_put32(b + 36, 0x36);
    s3_test_put32(b + 40, 400);
    memcpy(b + 44, L"Lucida Console", sizeof(L"Lucida Console"));
    s3_test_put32(b + 108, 25);
    s3_test_put32(b + 116, 1); /* the quick edit */
    s3_test_put32(b + 120, 1); /* the insert mode */

    for (i = 0; i < 16; i++) {
        s3_test_put32(b + 140 + 4 * i, 0x01010101u * (i + 1));
    }
}

/* a raster console block: the empty face, the family 0, the cell 8x12 */

static void
s3_test_console_block_raster(u_char *b)
{
    s3_test_console_block(b);

    s3_memzero(b + 44, 64);
    s3_test_put32(b + 32, 8 | (12u << 16));
    s3_test_put32(b + 36, 0);
}

/*
 * a shell shortcut file: the 0x4C header (HasLinkInfo | HasArguments |
 * IsUnicode), the LinkInfo with the ansi and the unicode base paths, the
 * arguments, the optional console block, the terminal block; the length
 */

static size_t
s3_test_lnk_build(u_char *buf, size_t cap, const char *target, const wchar_t *args, int with_block)
{
    u_char   *p, *info;
    size_t    target_len = strlen(target), args_len = wcslen(args), i;
    s3_uint_t suffix, wide, wide_suffix;

    S3_ASSERT(cap >= 0x4C + 0x44 + 2 * 1024 + S3_TEST_LNK_BLOCK_SIZE + 8);

    s3_memzero(buf, cap);
    s3_test_put32(buf + 0x14, 0x02 | 0x20 | 0x80);

    p = buf + 0x4C;

    /* the LinkInfo: the fixed head, then the ansi path, the ansi suffix,
       the unicode path, the unicode suffix */

    info = p;
    p += 0x44;

    suffix = (s3_uint_t)(0x44 + target_len + 1);
    wide = suffix + 1;
    wide_suffix = wide + (s3_uint_t)((target_len + 1) * 2);

    memcpy(p, target, target_len + 1);
    p += target_len + 1;
    *p++ = '\0';

    /* the test targets are ascii: the utf-16 copy widens each byte */

    for (i = 0; i <= target_len; i++) {
        p[2 * i] = (u_char)target[i];
        p[2 * i + 1] = 0;
    }

    p += (target_len + 1) * 2;
    p += 2;

    s3_test_put32(info + 0, (s3_uint_t)(p - info));

    /*
     * the fields ride the MS-SHLLINK 2.3 offsets: the 0x24 header
     * carries the unicode base path at 0x1C, the common-network suffix
     * offset of 0x18 stays empty (the test models no volume id and no
     * network link) - the former 0x44/0x3C pair of the code and of
     * this layout matched no writer (the P13S-02 shape)
     */

    s3_test_put32(info + 4, 0x24);
    s3_test_put32(info + 16, 0x44);
    s3_test_put32(info + 20, suffix);
    s3_test_put32(info + 24, 0);
    s3_test_put32(info + 28, wide);
    s3_test_put32(info + 32, wide_suffix);

    /* the arguments string data */

    s3_test_put16(p, (unsigned)args_len);
    p += 2;
    memcpy(p, args, args_len * 2);
    p += args_len * 2;

    if (with_block) {
        s3_test_console_block(p);
        p += S3_TEST_LNK_BLOCK_SIZE;
    }

    /* the terminal block */

    return (size_t)(p - buf) + 4;
}

/*
 * a shortcut as the shell writers leave it: the empty id list, the 0x1C
 * link info whose size stops short of the terminator of the base path, the
 * relative path string, two extra blocks of odd sizes ahead of the console
 * block; the length
 */

static size_t
s3_test_lnk_build_shell(u_char *buf, size_t cap, const char *target, const wchar_t *args)
{
    u_char *p, *info;
    size_t  target_len = strlen(target), args_len = wcslen(args);

    S3_ASSERT(cap >= 0x4C + 2 + 0x34 + 1024 + 32 + 2 * 1024 + 165 + S3_TEST_LNK_BLOCK_SIZE + 4);

    s3_memzero(buf, cap);
    s3_test_put32(buf + 0x14, 0x01 | 0x02 | 0x08 | 0x20 | 0x80);

    p = buf + 0x4C;

    s3_test_put16(p, 0);
    p += 2;

    info = p;
    p += 0x34;

    /* the base path runs to the end of the link info: no terminator inside,
       the string data starts right at its size */

    memcpy(p, target, target_len);
    p += target_len;

    s3_test_put32(info + 0, (s3_uint_t)(0x34 + target_len));
    s3_test_put32(info + 4, 0x1C);
    s3_test_put32(info + 16, 0x34);

    s3_test_put16(p, 14);
    p += 2;
    memcpy(p, L".\\w35\\ssh3.exe", 14 * 2);
    p += 14 * 2;

    s3_test_put16(p, (unsigned)args_len);
    p += 2;
    memcpy(p, args, args_len * 2);
    p += args_len * 2;

    s3_test_put32(p, 96);
    s3_test_put32(p + 4, 0xa0000003);
    p += 96;

    s3_test_put32(p, 69);
    s3_test_put32(p + 4, 0xa0000009);
    p += 69;

    s3_test_console_block(p);
    p += S3_TEST_LNK_BLOCK_SIZE;

    return (size_t)(p - buf) + 4;
}

/* the layout: 0 = the minimal one without the block, 1 = with the block,
   2 = the shell one with the block */

static void
s3_test_lnk_write(const char *name, const char *target, const wchar_t *args, int with_block)
{
    u_char buf[4096];
    size_t len;
    FILE  *f;

    if (with_block == 2) {
        len = s3_test_lnk_build_shell(buf, sizeof(buf), target, args);

    } else {
        len = s3_test_lnk_build(buf, sizeof(buf), target, args, with_block);
    }

    f = fopen(name, "wb");
    S3_ASSERT(f != NULL);

    if (f == NULL) {
        return;
    }

    S3_ASSERT(fwrite(buf, 1, len, f) == len);

    fclose(f);
}

static void
s3_test_props_parse(void)
{
    u_char                 buf[S3_TEST_LNK_BLOCK_SIZE + 8];
    u_char                 odd[69 + S3_TEST_LNK_BLOCK_SIZE];
    s3_win_console_props_t props;

    s3_memzero(buf, sizeof(buf));
    s3_test_console_block(buf);

    /* the block rides anywhere in the extra data: a lead-in before it */

    memmove(buf + 4, buf, S3_TEST_LNK_BLOCK_SIZE);

    S3_ASSERT(s3_win_console_props_parse(buf, sizeof(buf), &props) == S3_OK);
    S3_ASSERT(wcscmp(props.face, L"Lucida Console") == 0);
    S3_ASSERT(props.font_w == 15);
    S3_ASSERT(props.font_h == 24);
    S3_ASSERT(props.font_family == 0x36);
    S3_ASSERT(props.font_weight == 400);
    S3_ASSERT(props.win_cx == 120);
    S3_ASSERT(props.win_cy == 30);
    S3_ASSERT(props.buf_cx == 120);
    S3_ASSERT(props.buf_cy == 300);
    S3_ASSERT(props.fill_attr == 7);
    S3_ASSERT(props.popup_attr == 245);
    S3_ASSERT(props.cursor_size == 25);
    S3_ASSERT(props.color_table[0] == 0x01010101);
    S3_ASSERT(props.color_table[15] == 0x10101010);
    S3_ASSERT(props.quick_edit == 1);
    S3_ASSERT(props.insert_mode == 1);

    /* the raster block: the empty face, the family 0 */

    s3_memzero(buf, sizeof(buf));
    s3_test_console_block_raster(buf);

    S3_ASSERT(s3_win_console_props_parse(buf, sizeof(buf), &props) == S3_OK);
    S3_ASSERT(props.face[0] == L'\0');
    S3_ASSERT(props.font_family == 0);
    S3_ASSERT(props.font_w == 8);
    S3_ASSERT(props.font_h == 12);

    /* no block, a truncated block, a foreign signature */

    s3_memzero(buf, sizeof(buf));
    S3_ASSERT(s3_win_console_props_parse(buf, sizeof(buf), &props) == S3_DECLINED);

    s3_test_console_block(buf);
    S3_ASSERT(s3_win_console_props_parse(buf, S3_TEST_LNK_BLOCK_SIZE - 1, &props) == S3_DECLINED);

    s3_test_put32(buf + 4, 0xa0000004);
    S3_ASSERT(s3_win_console_props_parse(buf, S3_TEST_LNK_BLOCK_SIZE, &props) == S3_DECLINED);

    /* the blocks ahead of the console block run odd sizes: the block lands
       off any two-byte grid of the extra data */

    s3_memzero(odd, sizeof(odd));
    s3_test_put32(odd, 69);
    s3_test_put32(odd + 4, 0xa0000009);
    s3_test_console_block(odd + 69);

    S3_ASSERT(s3_win_console_props_parse(odd, sizeof(odd), &props) == S3_OK);
    S3_ASSERT(wcscmp(props.face, L"Lucida Console") == 0);
}

static void
s3_test_cmdline_tail(void)
{
    S3_ASSERT(wcscmp(s3_win_console_cmdline_tail(L"\"C:\\Program Files\\ssh3\\ssh3.exe\" -6 host"),
                     L"-6 host") == 0);
    S3_ASSERT(wcscmp(s3_win_console_cmdline_tail(L"ssh3.exe -6 host"), L"-6 host") == 0);
    S3_ASSERT(wcscmp(s3_win_console_cmdline_tail(L"\"C:\\p\\ssh3.exe\""), L"") == 0);
    S3_ASSERT(wcscmp(s3_win_console_cmdline_tail(L"ssh3.exe"), L"") == 0);
}

static void
s3_test_cmdline_match(void)
{
    const wchar_t *exe = L"C:\\Program Files\\ssh3\\ssh3.exe";
    const wchar_t *args = L"-6 -i \"%SystemRoot%\\.ssh\\k\" root@host";

    /* the placeholder expands, the case and the outer blanks ignore */

    S3_ASSERT(s3_win_console_cmdline_match(exe, args, exe, args) == 1);
    S3_ASSERT(s3_win_console_cmdline_match(L"c:\\program files\\ssh3\\ssh3.exe", args,
                                           L"C:\\PROGRAM FILES\\ssh3\\ssh3.exe",
                                           L"-6 -i \"C:\\WINDOWS\\.ssh\\k\" root@host") == 1);
    S3_ASSERT(s3_win_console_cmdline_match(exe, L"", exe, L"") == 1);
    S3_ASSERT(s3_win_console_cmdline_match(exe, L" -6 host ", exe, L"-6 host") == 1);

    /* the launcher drops the quotes around an argument: the tokens equal */

    S3_ASSERT(s3_win_console_cmdline_match(exe, L"-6 -i \"C:\\keys\\k\" host", exe,
                                           L"-6 -i C:\\keys\\k host") == 1);
    S3_ASSERT(s3_win_console_cmdline_match(exe, L"-6 -i C:\\keys\\k host", exe,
                                           L"-6 -i \"C:\\keys\\k\" host") == 1);
    S3_ASSERT(s3_win_console_cmdline_match(exe, L"-6 \"a b\" host", exe, L"-6 a b host") == 0);

    /* another host, another key, another exe */

    S3_ASSERT(s3_win_console_cmdline_match(exe, args, exe,
                                           L"-6 -i \"C:\\Windows\\.ssh\\k\" root@other") == 0);
    S3_ASSERT(s3_win_console_cmdline_match(exe, args, exe,
                                           L"-4 -i \"C:\\Windows\\.ssh\\k\" root@host") == 0);
    S3_ASSERT(s3_win_console_cmdline_match(L"C:\\Program Files\\ssh3-rust\\ssh3.exe", L"-6 host",
                                           exe, L"-6 host") == 0);
    S3_ASSERT(s3_win_console_cmdline_match(exe, NULL, exe, L"-6 host") == 0);
    S3_ASSERT(s3_win_console_cmdline_match(exe, L"-6 host", exe, NULL) == 0);
}

static void
s3_test_lnk_props(void)
{
    const char            *name = "s3_test_console_tmp.lnk";
    const wchar_t         *wname = L"s3_test_console_tmp.lnk";
    const wchar_t         *exe = L"C:\\Program Files\\ssh3\\ssh3.exe";
    const wchar_t         *args = L"-6 -i \"%SystemRoot%\\.ssh\\k\" root@host";
    s3_win_console_props_t props;

    /* the shortcut of this very command line carries the block */

    s3_test_lnk_write(name, "C:\\Program Files\\ssh3\\ssh3.exe", args, 1);

    S3_ASSERT(s3_win_console_lnk_props(wname, exe, args, &props) == S3_OK);
    S3_ASSERT(wcscmp(props.face, L"Lucida Console") == 0);
    S3_ASSERT(props.win_cy == 30);

    /* the same file, another command line: the block stays out */

    S3_ASSERT(s3_win_console_lnk_props(wname, exe, L"-6 root@other", &props) == S3_DECLINED);

    /* the shell layout of the same command line carries the block too */

    s3_test_lnk_write(name, "C:\\Program Files\\ssh3\\ssh3.exe", args, 2);

    S3_ASSERT(s3_win_console_lnk_props(wname, exe, args, &props) == S3_OK);
    S3_ASSERT(wcscmp(props.face, L"Lucida Console") == 0);
    S3_ASSERT(props.win_cy == 30);

    /* the shortcut without the block, the missing file */

    s3_test_lnk_write(name, "C:\\Program Files\\ssh3\\ssh3.exe", args, 0);

    S3_ASSERT(s3_win_console_lnk_props(wname, exe, args, &props) == S3_DECLINED);
    S3_ASSERT(s3_win_console_lnk_props(L"s3_test_console_missing.lnk", exe, args, &props) ==
              S3_DECLINED);

    remove(name);
}

static void
s3_test_want_relaunch(void)
{
    s3_win_console_facts_t facts;

    /* alone on a pseudo console, a real console session, the system
       default terminal at "let windows decide": the re-launch */

    s3_memzero(&facts, sizeof(facts));
    facts.interactive = 1;
    facts.pseudo = 1;
    facts.alone = 1;
    facts.undecided = 1;

    S3_ASSERT(s3_win_console_want_relaunch(&facts) == S3_OK);

    /* a shell shares the console, the classic conhost hosts, the std
       handles ride a pipe, a terminal spawned the process itself, the
       marker of the previous instance, the escape hatch */

    facts.alone = 0;
    S3_ASSERT(s3_win_console_want_relaunch(&facts) == S3_DECLINED);

    facts.alone = 1;
    facts.pseudo = 0;
    S3_ASSERT(s3_win_console_want_relaunch(&facts) == S3_DECLINED);

    facts.pseudo = 1;
    facts.interactive = 0;
    S3_ASSERT(s3_win_console_want_relaunch(&facts) == S3_DECLINED);

    facts.interactive = 1;
    facts.spawned = 1;
    S3_ASSERT(s3_win_console_want_relaunch(&facts) == S3_DECLINED);

    facts.spawned = 0;
    facts.relaunched = 1;
    S3_ASSERT(s3_win_console_want_relaunch(&facts) == S3_DECLINED);

    facts.relaunched = 0;
    facts.disabled = 1;
    S3_ASSERT(s3_win_console_want_relaunch(&facts) == S3_DECLINED);

    /* an explicit default terminal of the system (the Windows Terminal,
       the conhost): the windows stay where the system put them */

    facts.disabled = 0;
    facts.undecided = 0;
    S3_ASSERT(s3_win_console_want_relaunch(&facts) == S3_DECLINED);
}

static void
s3_test_facts(void)
{
    s3_win_console_facts_t facts;
    char                  *saved;

    /* the environment markers surface in the facts */

    saved = getenv("S3_WIN_CONHOST");
    SetEnvironmentVariableA("S3_WIN_CONHOST", "1");

    s3_win_console_facts(&facts);
    S3_ASSERT(facts.relaunched == 1);
    S3_ASSERT(facts.disabled == 0);

    SetEnvironmentVariableA("S3_WIN_CONHOST", "off");

    s3_win_console_facts(&facts);
    S3_ASSERT(facts.relaunched == 0);
    S3_ASSERT(facts.disabled == 1);

    SetEnvironmentVariableA("S3_WIN_CONHOST", NULL);

    s3_win_console_facts(&facts);
    S3_ASSERT(facts.relaunched == 0);
    S3_ASSERT(facts.disabled == 0);

    if (saved != NULL) {
        SetEnvironmentVariableA("S3_WIN_CONHOST", saved);
    }
}

static int
s3_test_os_win_console(void)
{
    s3_test_props_parse();
    s3_test_cmdline_tail();
    s3_test_cmdline_match();
    s3_test_lnk_props();
    s3_test_want_relaunch();
    s3_test_facts();

    return s3_test_failures;
}

S3_TEST_MAIN(s3_test_os_win_console)

/*
 * Copyright (C) 2026 the ssh3-c authors
 */

#include <winsock2.h>

#include <shlobj.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include <s3_win_console.h>

/* the console block of a shell shortcut (MS-SHLLINK, the extra data) */

#define S3_WIN_LNK_CONSOLE_SIG  0xa0000002
#define S3_WIN_LNK_CONSOLE_SIZE 204

/* the link flags of the shell shortcut header */

#define S3_WIN_LNK_HAS_TARGET_IDLIST 0x00000001
#define S3_WIN_LNK_HAS_LINK_INFO     0x00000002
#define S3_WIN_LNK_HAS_NAME          0x00000004
#define S3_WIN_LNK_HAS_ARGUMENTS     0x00000020
#define S3_WIN_LNK_HAS_ICON_LOCATION 0x00000040
#define S3_WIN_LNK_IS_UNICODE        0x00000080

#define S3_WIN_LNK_HEADER_SIZE 0x4C
#define S3_WIN_LNK_MAX_BYTES   65536

/* the bounds of the shortcut scan and of the command line copy */

#define S3_WIN_CONSOLE_MAX_PATH 1024
#define S3_WIN_CONSOLE_MAX_ARGS 4096

/* the environment markers */

#define S3_WIN_CONSOLE_MARKER L"S3_WIN_CONHOST"
#define S3_WIN_CONSOLE_DIAG   "S3_CONSOLE_DIAG"

/* the last error of the re-launch, the diagnostic names it */

static DWORD s3_win_console_err = 0;

/* the diagnostic line of a window-bound process: the stderr is the window */

static void
s3_win_console_diag(const char *line)
{
    char  path[MAX_PATH];
    FILE *f;
    DWORD n;

    n = GetEnvironmentVariableA(S3_WIN_CONSOLE_DIAG, path, MAX_PATH);

    if (n == 0 || n >= MAX_PATH) {
        return;
    }

    f = fopen(path, "a");

    if (f == NULL) {
        return;
    }

    fprintf(f, "%s\n", line);

    fclose(f);
}

/* the utf-8 copy of a wide text for the diagnostic: the printf %ls of the
   c locale stops at the first letter outside ascii */

static void
s3_win_console_utf8(const wchar_t *s, char *buf, size_t cap)
{
    size_t n = 0;

    /* the letter by letter conversion: the truncation keeps the utf-8
       sequences whole */

    while (*s != L'\0' && n + 4 < cap) {
        int k = WideCharToMultiByte(CP_UTF8, 0, s, 1, buf + n, 4, NULL, NULL);

        if (k <= 0) {
            break;
        }

        n += (size_t)k;
        s++;
    }

    buf[n] = '\0';
}

static s3_uint_t
s3_win_get32(const u_char *p)
{
    return (s3_uint_t)p[0] | ((s3_uint_t)p[1] << 8) | ((s3_uint_t)p[2] << 16) |
           ((s3_uint_t)p[3] << 24);
}

static unsigned
s3_win_get16(const u_char *p)
{
    return (unsigned)p[0] | ((unsigned)p[1] << 8);
}

static int
s3_win_blank(wchar_t c)
{
    return c == L' ' || c == L'\t';
}

/*
 * the console block inside the extra data of a shortcut file: the chain of
 * the blocks (the size and the signature of each) first, then the byte-wise
 * scan - the link info and the ansi strings leave the blocks off any grid,
 * and a tool may append the block past the terminal one
 */

static const u_char *
s3_win_console_block(const u_char *data, size_t len)
{
    const u_char *p, *end = data + len;
    size_t        i;
    s3_uint_t     size;

    if (len < S3_WIN_LNK_CONSOLE_SIZE + 4) {
        return NULL;
    }

    for (p = data; p + 8 <= end; p += size) {
        size = s3_win_get32(p);

        if (size == 0) {
            break;
        }

        if (size < 4 || (size_t)size > (size_t)(end - p)) {
            break;
        }

        if (s3_win_get32(p + 4) == S3_WIN_LNK_CONSOLE_SIG && size >= S3_WIN_LNK_CONSOLE_SIZE) {

            return p;
        }
    }

    for (i = 0; i + S3_WIN_LNK_CONSOLE_SIZE <= len; i++) {

        if (s3_win_get32(data + i + 4) != S3_WIN_LNK_CONSOLE_SIG) {
            continue;
        }

        size = s3_win_get32(data + i);

        if (size >= S3_WIN_LNK_CONSOLE_SIZE && (size_t)size <= len - i) {
            return data + i;
        }
    }

    return NULL;
}

s3_int_t
s3_win_console_props_parse(const u_char *data, size_t len, s3_win_console_props_t *props)
{
    const u_char *b;
    unsigned      i;

    b = s3_win_console_block(data, len);

    if (b == NULL) {
        return S3_DECLINED;
    }

    s3_memzero(props, sizeof(*props));

    for (i = 0; i < 31 && s3_win_get16(b + 44 + 2 * i) != 0; i++) {
        props->face[i] = (wchar_t)s3_win_get16(b + 44 + 2 * i);
    }

    props->font_w = (short)s3_win_get16(b + 32);
    props->font_h = (short)s3_win_get16(b + 34);
    props->font_family = s3_win_get32(b + 36);
    props->font_weight = s3_win_get32(b + 40);

    props->win_cx = (short)s3_win_get16(b + 16);
    props->win_cy = (short)s3_win_get16(b + 18);
    props->buf_cx = (short)s3_win_get16(b + 12);
    props->buf_cy = (short)s3_win_get16(b + 14);

    props->fill_attr = s3_win_get16(b + 8);
    props->popup_attr = s3_win_get16(b + 10);
    props->cursor_size = s3_win_get32(b + 108);
    props->quick_edit = (s3_win_get32(b + 116) != 0);
    props->insert_mode = (s3_win_get32(b + 120) != 0);

    for (i = 0; i < 16; i++) {
        props->color_table[i] = s3_win_get32(b + 140 + 4 * i);
    }

    return S3_OK;
}

const wchar_t *
s3_win_console_cmdline_tail(const wchar_t *cmdline)
{
    if (*cmdline == L'"') {

        /* the quoted token carries no escapes */

        cmdline++;

        while (*cmdline != L'"' && *cmdline != L'\0') {
            cmdline++;
        }

        if (*cmdline == L'"') {
            cmdline++;
        }

    } else {

        while (*cmdline != L' ' && *cmdline != L'\t' && *cmdline != L'\0') {
            cmdline++;
        }
    }

    while (s3_win_blank(*cmdline)) {
        cmdline++;
    }

    return cmdline;
}

/* the outer blanks skip, the case folds (the ordinal compare) */

static int
s3_win_trim_ieeq(const wchar_t *a, const wchar_t *b)
{
    size_t alen = wcslen(a), blen = wcslen(b);

    while (alen > 0 && s3_win_blank(a[alen - 1])) {
        alen--;
    }

    while (blen > 0 && s3_win_blank(b[blen - 1])) {
        blen--;
    }

    while (alen > 0 && s3_win_blank(*a)) {
        a++;
        alen--;
    }

    while (blen > 0 && s3_win_blank(*b)) {
        b++;
        blen--;
    }

    if (alen != blen) {
        return 0;
    }

    if (alen == 0) {
        return 1;
    }

    return CompareStringOrdinal(a, (int)alen, b, (int)blen, TRUE) == CSTR_EQUAL;
}

/* the next token of a command line: the blanks skip, the quoted token
   keeps its inner text, the cursor moves past it; NULL at the end */

static const wchar_t *
s3_win_next_token(const wchar_t **cursor, size_t *len)
{
    const wchar_t *s = *cursor, *start;
    wchar_t        quote;

    while (s3_win_blank(*s)) {
        s++;
    }

    if (*s == L'\0') {
        *cursor = s;
        return NULL;
    }

    if (*s == L'"') {
        quote = *s++;
        start = s;

        while (*s != quote && *s != L'\0') {
            s++;
        }

        *len = (size_t)(s - start);

        if (*s == quote) {
            s++;
        }

    } else {
        start = s;

        while (!s3_win_blank(*s) && *s != L'\0') {
            s++;
        }

        *len = (size_t)(s - start);
    }

    *cursor = s;

    return start;
}

/* the token sequences of two command lines equal (the case ignores): the
   launcher drops or adds the quotes around an argument */

static int
s3_win_tokens_ieeq(const wchar_t *a, const wchar_t *b)
{
    const wchar_t *ta, *tb;
    size_t         la, lb;

    for (;;) {

        ta = s3_win_next_token(&a, &la);
        tb = s3_win_next_token(&b, &lb);

        if (ta == NULL || tb == NULL) {
            return ta == tb;
        }

        if (la != lb) {
            return 0;
        }

        if (la > 0 && CompareStringOrdinal(ta, (int)la, tb, (int)lb, TRUE) != CSTR_EQUAL) {
            return 0;
        }
    }
}

/* the environment placeholders expand into the buffer, a text without
   them passes through; NULL when the expansion overflows */

static const wchar_t *
s3_win_expand(const wchar_t *s, wchar_t *buf, size_t cap)
{
    DWORD n;

    if (wcschr(s, L'%') == NULL) {
        return s;
    }

    n = ExpandEnvironmentStringsW(s, buf, (DWORD)cap);

    return (n == 0 || n > cap) ? NULL : buf;
}

int
s3_win_console_cmdline_match(const wchar_t *lnk_exe, const wchar_t *lnk_args, const wchar_t *exe,
                             const wchar_t *args)
{
    wchar_t        lnk_expanded[S3_WIN_CONSOLE_MAX_ARGS];
    wchar_t        expanded[S3_WIN_CONSOLE_MAX_ARGS];
    const wchar_t *la, *aa;

    if (lnk_exe == NULL || exe == NULL) {
        return 0;
    }

    if (lnk_args == NULL) {
        lnk_args = L"";
    }

    if (args == NULL) {
        args = L"";
    }

    /* the launcher expands the placeholders of the shortcut arguments
       before the command line builds: both sides expand, a text without
       the placeholders passes through */

    la = s3_win_expand(lnk_args, lnk_expanded, S3_WIN_CONSOLE_MAX_ARGS);
    aa = s3_win_expand(args, expanded, S3_WIN_CONSOLE_MAX_ARGS);

    if (la == NULL || aa == NULL) {
        return 0;
    }

    return s3_win_trim_ieeq(lnk_exe, exe) && s3_win_tokens_ieeq(la, aa);
}

/* the counted utf-16 or ansi string of the shortcut data, the copy to a
   wide buffer */

static s3_int_t
s3_win_lnk_copy_count(const u_char *p, const u_char *end, unsigned count, int wide, wchar_t *dst,
                      size_t cap)
{
    size_t   bytes = (size_t)count * (wide ? 2 : 1);
    char     tmp[S3_WIN_CONSOLE_MAX_ARGS];
    unsigned i;

    if (count >= cap || cap > S3_WIN_CONSOLE_MAX_ARGS || p + bytes > end) {
        return S3_DECLINED;
    }

    if (wide) {

        for (i = 0; i < count; i++) {
            dst[i] = (wchar_t)s3_win_get16(p + 2 * i);
        }

    } else {
        memcpy(tmp, p, bytes);
        tmp[bytes] = '\0';

        /*
         * the sink zeroes first: the DBCS code pages fold `count`
         * bytes into fewer wide characters, and a rejected conversion
         * (the return of 0) writes nothing at all - the tail of a
         * non-zeroed buffer would ride the string length (P13S-03)
         */

        s3_memzero(dst, cap * sizeof(wchar_t));

        if (MultiByteToWideChar(CP_ACP, 0, tmp, (int)count, dst, (int)cap) == 0) {
            dst[0] = L'\0';
            return S3_ERROR;
        }
    }

    dst[count] = L'\0';

    return S3_OK;
}

/*
 * the base path of the link info from its offset to the end of the
 * structure: the nul-terminated string (the unicode one, the suffix follows
 * it), or the whole span - the shell writers leave no terminator inside the
 * structure for the ansi one
 */

static s3_int_t
s3_win_lnk_base_path(const u_char *info, s3_uint_t info_size, s3_uint_t offset, int wide,
                     wchar_t *dst, size_t cap)
{
    const u_char *p = info + offset;
    unsigned      unit, limit, count = 0;

    if (offset < 0x1C || offset >= info_size) {
        return S3_DECLINED;
    }

    unit = wide ? 2 : 1;
    limit = (info_size - offset) / unit;

    while (count < limit && (wide ? s3_win_get16(p + 2 * count) : p[count]) != 0) {
        count++;
    }

    return s3_win_lnk_copy_count(p, info + info_size, count, wide, dst, cap);
}

static s3_int_t
s3_win_path_join(wchar_t *dst, size_t cap, const wchar_t *dir, const wchar_t *name)
{
    size_t dl = wcslen(dir), nl = wcslen(name);

    if (dl + nl + 2 > cap) {
        return S3_ERROR;
    }

    memcpy(dst, dir, dl * sizeof(wchar_t));

    if (dl > 0 && dst[dl - 1] != L'\\') {
        dst[dl++] = L'\\';
    }

    memcpy(dst + dl, name, (nl + 1) * sizeof(wchar_t));

    return S3_OK;
}

/*
 * the shell shortcut file (MS-SHLLINK): the base path of the LinkInfo
 * (the unicode one, the ansi one as the fallback), the arguments string,
 * the console block of the extra data
 */

s3_int_t
s3_win_console_lnk_props(const wchar_t *path, const wchar_t *exe, const wchar_t *args,
                         s3_win_console_props_t *props)
{
    wchar_t       lnk_exe[S3_WIN_CONSOLE_MAX_PATH];
    wchar_t       lnk_args[S3_WIN_CONSOLE_MAX_ARGS];
    FILE         *f;
    u_char       *buf;
    size_t        len;
    const u_char *p, *end, *info;
    s3_uint_t     flags, info_size, header_size, offset, name;
    int           wide;
    s3_int_t      rc = S3_DECLINED;

    f = _wfopen(path, L"rb");

    if (f == NULL) {
        return S3_DECLINED;
    }

    buf = (u_char *)malloc(S3_WIN_LNK_MAX_BYTES);

    if (buf == NULL) {
        fclose(f);
        return S3_DECLINED;
    }

    len = fread(buf, 1, S3_WIN_LNK_MAX_BYTES, f);
    fclose(f);

    lnk_exe[0] = L'\0';
    lnk_args[0] = L'\0';

    if (len < S3_WIN_LNK_HEADER_SIZE) {
        goto done;
    }

    flags = s3_win_get32(buf + 0x14);
    wide = (flags & S3_WIN_LNK_IS_UNICODE) != 0;
    p = buf + S3_WIN_LNK_HEADER_SIZE;
    end = buf + len;

    if (flags & S3_WIN_LNK_HAS_TARGET_IDLIST) {

        if (p + 2 > end) {
            goto done;
        }

        p += 2 + s3_win_get16(p);

        if (p > end) {
            goto done;
        }
    }

    if (flags & S3_WIN_LNK_HAS_LINK_INFO) {

        if (p + 0x24 > end) {
            goto done;
        }

        info = p;
        info_size = s3_win_get32(info);
        header_size = s3_win_get32(info + 4);

        if (info_size < 0x24 || info_size > (s3_uint_t)(end - p)) {
            goto done;
        }

        /* the unicode base path rides the 0x24 header at 0x1C, the
           ansi one the 0x1C header (the MS-SHLLINK 2.3 offsets) */

        if (header_size >= 0x24) {
            offset = s3_win_get32(info + 0x1C);

            if (offset != 0 && s3_win_lnk_base_path(info, info_size, offset, 1, lnk_exe,
                                                    S3_WIN_CONSOLE_MAX_PATH) != S3_OK) {
                lnk_exe[0] = L'\0';
            }
        }

        if (lnk_exe[0] == L'\0') {
            offset = s3_win_get32(info + 0x10);

            if (offset != 0 && s3_win_lnk_base_path(info, info_size, offset, 0, lnk_exe,
                                                    S3_WIN_CONSOLE_MAX_PATH) != S3_OK) {
                lnk_exe[0] = L'\0';
            }
        }

        p += info_size;
    }

    /* the string data in the fixed order: the name, the relative path,
       the working dir, the arguments, the icon location */

    name = S3_WIN_LNK_HAS_NAME;

    while (name <= S3_WIN_LNK_HAS_ICON_LOCATION && p + 2 <= end) {

        if (flags & name) {
            unsigned count = s3_win_get16(p);

            p += 2;

            if (p + (size_t)count * (wide ? 2 : 1) > end) {
                break;
            }

            if (name == S3_WIN_LNK_HAS_ARGUMENTS &&
                s3_win_lnk_copy_count(p, end, count, wide, lnk_args, S3_WIN_CONSOLE_MAX_ARGS) !=
                    S3_OK) {
                lnk_args[0] = L'\0';
            }

            p += (size_t)count * (wide ? 2 : 1);
        }

        name <<= 1;
    }

    if (lnk_exe[0] == L'\0' || p > end ||
        s3_win_console_props_parse(p, (size_t)(end - p), props) != S3_OK) {
        goto done;
    }

    if (!s3_win_console_cmdline_match(lnk_exe, lnk_args, exe, args)) {
        char a[512], b[512], e[512], line[1536];

        /* the diagnostic of the miss: the shortcut against the command line */

        s3_win_console_utf8(path, a, sizeof(a));
        s3_win_console_utf8(lnk_args, b, sizeof(b));
        s3_win_console_utf8(lnk_exe, e, sizeof(e));
        snprintf(line, sizeof(line), "console: shortcut '%s': exe='%s' exe_match=%d args='%s'", a,
                 e, s3_win_trim_ieeq(lnk_exe, exe), b);
        s3_win_console_diag(line);

        goto done;
    }

    rc = S3_OK;

done:

    free(buf);

    return rc;
}

/* the *.lnk of a folder (and of its subfolders down to the depth): the
   first shortcut of the command line with the console block wins */

static s3_int_t
s3_win_console_dir_props(const wchar_t *dir, int depth, const wchar_t *exe, const wchar_t *args,
                         s3_win_console_props_t *props)
{
    WIN32_FIND_DATAW fd;
    HANDLE           h;
    wchar_t          path[S3_WIN_CONSOLE_MAX_PATH];
    s3_int_t         rc = S3_DECLINED;

    if (s3_win_path_join(path, S3_WIN_CONSOLE_MAX_PATH, dir, L"*.lnk") != S3_OK) {
        return S3_DECLINED;
    }

    h = FindFirstFileW(path, &fd);

    if (h != INVALID_HANDLE_VALUE) {

        do {
            if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 &&
                s3_win_path_join(path, S3_WIN_CONSOLE_MAX_PATH, dir, fd.cFileName) == S3_OK &&
                s3_win_console_lnk_props(path, exe, args, props) == S3_OK) {
                rc = S3_OK;
                break;
            }

        } while (FindNextFileW(h, &fd));

        FindClose(h);
    }

    if (rc != S3_OK && depth > 0 &&
        s3_win_path_join(path, S3_WIN_CONSOLE_MAX_PATH, dir, L"*") == S3_OK) {
        h = FindFirstFileW(path, &fd);

        if (h != INVALID_HANDLE_VALUE) {

            do {
                if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
                    wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0 ||
                    s3_win_path_join(path, S3_WIN_CONSOLE_MAX_PATH, dir, fd.cFileName) != S3_OK) {
                    continue;
                }

                rc = s3_win_console_dir_props(path, depth - 1, exe, args, props);

            } while (rc != S3_OK && FindNextFileW(h, &fd));

            FindClose(h);
        }
    }

    return rc;
}

/* the desktops, the start menus, the quick launch of the user */

static s3_int_t
s3_win_console_shortcut_props(const wchar_t *exe, const wchar_t *args,
                              s3_win_console_props_t *props)
{
    static const int csidl[4] = {CSIDL_DESKTOPDIRECTORY, CSIDL_COMMON_DESKTOPDIRECTORY,
                                 CSIDL_STARTMENU, CSIDL_COMMON_STARTMENU};
    wchar_t          dir[S3_WIN_CONSOLE_MAX_PATH];
    unsigned         i;
    s3_int_t         rc;

    for (i = 0; i < 4; i++) {

        if (SHGetSpecialFolderPathW(NULL, dir, csidl[i], FALSE)) {
            rc = s3_win_console_dir_props(dir, (i < 2) ? 2 : 3, exe, args, props);

            if (rc == S3_OK) {
                return S3_OK;
            }
        }
    }

    if (SHGetSpecialFolderPathW(NULL, dir, CSIDL_APPDATA, FALSE) &&
        s3_win_path_join(dir, S3_WIN_CONSOLE_MAX_PATH, dir,
                         L"Microsoft\\Internet Explorer\\Quick Launch") == S3_OK) {
        return s3_win_console_dir_props(dir, 2, exe, args, props);
    }

    return S3_DECLINED;
}

/* the console block through the console API: the font, the sizes, the
   colors, the quick edit and the insert mode */

static void
s3_win_console_props_apply(const s3_win_console_props_t *props)
{
    HANDLE                       out, in;
    CONSOLE_FONT_INFOEX          font;
    CONSOLE_SCREEN_BUFFER_INFOEX bi;
    CONSOLE_CURSOR_INFO          cursor;
    SMALL_RECT                   rect;
    COORD                        size, largest;
    DWORD                        mode;
    unsigned                     i;

    out = CreateFileW(L"CONOUT$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                      NULL, OPEN_EXISTING, 0, NULL);

    if (out == INVALID_HANDLE_VALUE) {
        return;
    }

    /* the font first: the cell size sets the window in pixels */

    if (props->font_h > 0) {
        s3_memzero(&font, sizeof(font));
        font.cbSize = sizeof(font);
        font.dwFontSize.X = props->font_w;
        font.dwFontSize.Y = props->font_h;
        font.FontFamily = props->font_family;
        font.FontWeight = props->font_weight;
        wcsncpy(font.FaceName, props->face, 32);

        (void)SetCurrentConsoleFontEx(out, FALSE, &font);
    }

    if (props->buf_cx > 0 && props->buf_cy > 0) {
        size.X = props->buf_cx;
        size.Y = props->buf_cy;
        (void)SetConsoleScreenBufferSize(out, size);
    }

    if (props->win_cx > 0 && props->win_cy > 0) {
        largest = GetLargestConsoleWindowSize(out);
        rect.Left = 0;
        rect.Top = 0;
        rect.Right = (SHORT)((props->win_cx < largest.X) ? props->win_cx : largest.X) - 1;
        rect.Bottom = (SHORT)((props->win_cy < largest.Y) ? props->win_cy : largest.Y) - 1;
        (void)SetConsoleWindowInfo(out, TRUE, &rect);
    }

    s3_memzero(&bi, sizeof(bi));
    bi.cbSize = sizeof(bi);

    if (GetConsoleScreenBufferInfoEx(out, &bi)) {
        bi.wAttributes = (WORD)props->fill_attr;
        bi.wPopupAttributes = (WORD)props->popup_attr;

        for (i = 0; i < 16; i++) {
            bi.ColorTable[i] = props->color_table[i];
        }

        (void)SetConsoleScreenBufferInfoEx(out, &bi);
    }

    if (props->cursor_size > 0 && props->cursor_size <= 100) {
        s3_memzero(&cursor, sizeof(cursor));
        cursor.dwSize = props->cursor_size;
        cursor.bVisible = TRUE;
        (void)SetConsoleCursorInfo(out, &cursor);
    }

    CloseHandle(out);

    in = CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                     NULL, OPEN_EXISTING, 0, NULL);

    if (in != INVALID_HANDLE_VALUE) {

        if (GetConsoleMode(in, &mode)) {
            mode &= ~(DWORD)(ENABLE_QUICK_EDIT_MODE | ENABLE_INSERT_MODE);

            if (props->quick_edit) {
                mode |= ENABLE_QUICK_EDIT_MODE;
            }

            if (props->insert_mode) {
                mode |= ENABLE_INSERT_MODE;
            }

            (void)SetConsoleMode(in, mode);
        }

        CloseHandle(in);
    }
}

static int s3_win_delegation_undecided(void);

void
s3_win_console_facts(s3_win_console_facts_t *facts)
{
    wchar_t cls[64];
    wchar_t marker[8];
    DWORD   mode, list[8], n;
    HWND    wnd;

    s3_memzero(facts, sizeof(*facts));

    facts->interactive = (GetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), &mode) &&
                          GetConsoleMode(GetStdHandle(STD_OUTPUT_HANDLE), &mode))
                             ? 1u
                             : 0u;

    /* a terminal that spawned the process itself names the session in
       the environment: the user chose that terminal */

    facts->spawned = (GetEnvironmentVariableW(L"WT_SESSION", NULL, 0) > 0 ||
                      GetEnvironmentVariableW(L"TERM_PROGRAM", NULL, 0) > 0)
                         ? 1u
                         : 0u;

    n = GetEnvironmentVariableW(S3_WIN_CONSOLE_MARKER, marker, 8);

    if (n > 0 && n < 8) {

        if (wcscmp(marker, L"off") == 0) {
            facts->disabled = 1;

        } else if (wcscmp(marker, L"1") == 0) {
            facts->relaunched = 1;
        }
    }

    /* the delegated (pseudo) console carries a pseudo window: the
       classic conhost owns a real console window */

    wnd = GetConsoleWindow();

    if (wnd != NULL && GetClassNameW(wnd, cls, 64) > 0) {
        facts->pseudo = (wcscmp(cls, L"PseudoConsoleWindow") == 0) ? 1u : 0u;
    }

    n = GetConsoleProcessList(list, 8);
    facts->alone = (n == 1 && list[0] == GetCurrentProcessId()) ? 1u : 0u;

    facts->undecided = s3_win_delegation_undecided() ? 1u : 0u;
}

/* the system default terminal of the user: "let windows decide" leaves
   both delegation slots at the zero guid (or absent) */

static int
s3_win_delegation_undecided(void)
{
    static const wchar_t zero[] = L"{00000000-0000-0000-0000-000000000000}";
    wchar_t              value[64];
    DWORD                size;
    int                  console, terminal;

    size = sizeof(value);
    console = (RegGetValueW(HKEY_CURRENT_USER, L"Console\\%%Startup", L"DelegationConsole",
                            RRF_RT_REG_SZ, NULL, value, &size) != ERROR_SUCCESS) ||
              _wcsicmp(value, zero) == 0;

    size = sizeof(value);
    terminal = (RegGetValueW(HKEY_CURRENT_USER, L"Console\\%%Startup", L"DelegationTerminal",
                             RRF_RT_REG_SZ, NULL, value, &size) != ERROR_SUCCESS) ||
               _wcsicmp(value, zero) == 0;

    return console && terminal;
}

s3_int_t
s3_win_console_want_relaunch(const s3_win_console_facts_t *facts)
{
    if (facts->disabled || facts->relaunched || facts->spawned || !facts->undecided) {
        return S3_DECLINED;
    }

    if (!facts->interactive || !facts->pseudo || !facts->alone) {
        return S3_DECLINED;
    }

    return S3_OK;
}

/* the font the console settled on: the verdict of the apply */

static void
s3_win_console_font_now(wchar_t *face, COORD *size)
{
    HANDLE              out;
    CONSOLE_FONT_INFOEX cur;

    face[0] = L'\0';
    size->X = 0;
    size->Y = 0;

    out = CreateFileW(L"CONOUT$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                      NULL, OPEN_EXISTING, 0, NULL);

    if (out == INVALID_HANDLE_VALUE) {
        return;
    }

    s3_memzero(&cur, sizeof(cur));
    cur.cbSize = sizeof(cur);

    if (GetCurrentConsoleFontEx(out, FALSE, &cur)) {
        wcsncpy(face, cur.FaceName, 32);
        face[31] = L'\0';
        *size = cur.dwFontSize;
    }

    CloseHandle(out);
}

/*
 * the re-launch: conhost.exe "<the own exe>" <the command line tail>, the
 * marker rides the environment of the child; the show state of this
 * process passes through
 */

static s3_int_t
s3_win_console_relaunch(int *rc)
{
    wchar_t             exe[S3_WIN_CONSOLE_MAX_PATH], sysdir[MAX_PATH], conhost[MAX_PATH + 16];
    wchar_t             cwd[MAX_PATH * 4];
    wchar_t            *cmd, *env, *block;
    const wchar_t      *tail;
    size_t              size, len;
    DWORD               n;
    STARTUPINFOW        si;
    PROCESS_INFORMATION pi;

    *rc = 0;

    if (GetModuleFileNameW(NULL, exe, S3_WIN_CONSOLE_MAX_PATH) == 0 ||
        GetSystemDirectoryW(sysdir, MAX_PATH) == 0 ||
        s3_win_path_join(conhost, MAX_PATH + 16, sysdir, L"conhost.exe") != S3_OK ||
        GetCurrentDirectoryW(MAX_PATH * 4, cwd) == 0) {
        s3_win_console_err = GetLastError();
        return S3_DECLINED;
    }

    tail = s3_win_console_cmdline_tail(GetCommandLineW());
    len = wcslen(conhost) + wcslen(exe) + wcslen(tail) + 8;

    cmd = (wchar_t *)malloc(len * sizeof(wchar_t));

    if (cmd == NULL) {
        s3_win_console_err = ERROR_NOT_ENOUGH_MEMORY;
        return S3_DECLINED;
    }

    /* the command line as the shell builds it: the quoted image, the
       verbatim tail */

    cmd[0] = L'\0';
    wcscat(cmd, L"\"");
    wcscat(cmd, conhost);
    wcscat(cmd, L"\" \"");
    wcscat(cmd, exe);
    wcscat(cmd, L"\" ");
    wcscat(cmd, tail);

    /* the environment block of the process plus the marker */

    env = NULL;
    block = GetEnvironmentStringsW();

    if (block != NULL) {
        size = 0;

        while (block[size] != L'\0' || block[size + 1] != L'\0') {
            size++;
        }

        env = (wchar_t *)malloc((size + 1 + 32) * sizeof(wchar_t));

        if (env != NULL) {
            memcpy(env, block, (size + 1) * sizeof(wchar_t));

            /* the marker, its nul and the closing nul of the block */

            memcpy(env + size + 1, S3_WIN_CONSOLE_MARKER L"=1\0",
                   sizeof(S3_WIN_CONSOLE_MARKER L"=1\0"));
        }

        FreeEnvironmentStringsW(block);
    }

    s3_memzero(&si, sizeof(si));
    GetStartupInfoW(&si);

    /* the reserved console bytes and the standard handles stay behind:
       the child console is a new one */

    si.lpReserved = NULL;
    si.lpReserved2 = NULL;
    si.cbReserved2 = 0;
    si.hStdInput = NULL;
    si.hStdOutput = NULL;
    si.hStdError = NULL;

    if ((si.dwFlags & STARTF_USESHOWWINDOW) == 0) {
        si.dwFlags |= STARTF_USESHOWWINDOW;
        si.wShowWindow = SW_SHOWNORMAL;
    }

    /* the environment block is utf-16: without the flag the call reads it
       as ansi and refuses it (ERROR_INVALID_PARAMETER) */

    n = CreateProcessW(conhost, cmd, NULL, NULL, FALSE, CREATE_UNICODE_ENVIRONMENT, env, cwd, &si,
                       &pi)
            ? 1
            : 0;

    if (n == 0) {
        s3_win_console_err = GetLastError();
    }

    if (n) {
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }

    free(env);
    free(cmd);

    return n ? S3_OK : S3_DECLINED;
}

s3_int_t
s3_win_console_ensure(int *rc)
{
    s3_win_console_facts_t facts;
    s3_win_console_props_t props;
    wchar_t                exe[S3_WIN_CONSOLE_MAX_PATH];
    const wchar_t         *tail;
    char                   line[512];
    s3_int_t               res;

    *rc = 0;

    s3_win_console_facts(&facts);

    snprintf(line, sizeof(line),
             "console: interactive=%u pseudo=%u alone=%u spawned=%u relaunched=%u disabled=%u "
             "undecided=%u",
             facts.interactive, facts.pseudo, facts.alone, facts.spawned, facts.relaunched,
             facts.disabled, facts.undecided);
    s3_win_console_diag(line);

    if (s3_win_console_want_relaunch(&facts) == S3_OK) {
        res = s3_win_console_relaunch(rc);

        if (res == S3_OK) {
            s3_win_console_diag("console: the re-launch through conhost.exe");

        } else {
            snprintf(line, sizeof(line), "console: the re-launch through conhost.exe failed (%lu)",
                     (unsigned long)s3_win_console_err);
            s3_win_console_diag(line);
        }

        return res;
    }

    if (facts.relaunched && facts.interactive) {

        /* the console block of the shortcut this command line started from */

        if (GetModuleFileNameW(NULL, exe, S3_WIN_CONSOLE_MAX_PATH) != 0) {
            tail = s3_win_console_cmdline_tail(GetCommandLineW());

            if (s3_win_console_shortcut_props(exe, tail, &props) == S3_OK) {
                s3_win_console_props_apply(&props);

                wchar_t now_face[32];
                COORD   now_size;

                s3_win_console_font_now(now_face, &now_size);
                snprintf(line, sizeof(line),
                         "console: the shortcut block applied: '%ls' %dx%d window %dx%d -> '%ls' "
                         "%dx%d",
                         props.face, (int)props.font_w, (int)props.font_h, (int)props.win_cx,
                         (int)props.win_cy, now_face, (int)now_size.X, (int)now_size.Y);
                s3_win_console_diag(line);

            } else {
                char u8[1024];

                s3_win_console_utf8(tail, u8, sizeof(u8));
                snprintf(line, sizeof(line),
                         "console: no shortcut block for this command line: tail='%s'", u8);
                s3_win_console_diag(line);
            }
        }
    }

    return S3_DECLINED;
}

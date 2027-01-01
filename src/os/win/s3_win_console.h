/*
 * Copyright (C) 2026 the ssh3-c authors
 */

#ifndef _S3_WIN_CONSOLE_H_INCLUDED_
#define _S3_WIN_CONSOLE_H_INCLUDED_

#include <s3_core.h>

/*
 * the console host of the client (PLAN.md 35): a console process started
 * straight from a shortcut lands in the terminal the system delegates
 * to - the Windows Terminal drops the console block of the shortcut (the
 * font, the window size, the colors) and carries no raster font at all.
 * The client keeps its window in the classic conhost while the system
 * default terminal is "let windows decide" (the explicit Windows Terminal
 * default keeps its windows untouched): a process that finds itself alone
 * on a delegated (pseudo) console re-launches its own command line through
 * conhost.exe and exits; the re-launched instance reads the console block
 * of the shortcut the run started from and applies it through the console
 * API.
 *
 * the environment: S3_WIN_CONHOST=off keeps the delegated terminal (the
 * escape hatch), S3_WIN_CONHOST=1 marks the re-launched instance,
 * S3_CONSOLE_DIAG=<file> appends the facts of the console to the file
 * (a diagnostic of a window-bound process: the stderr is the window)
 */

typedef struct {
    unsigned interactive : 1; /* the stdin and the stdout are console handles */
    unsigned pseudo : 1;      /* the console window is a pseudo console window */
    unsigned alone : 1;       /* the process is the only one attached to the console */
    unsigned spawned : 1;     /* a terminal spawned the process itself (WT_SESSION) */
    unsigned relaunched : 1;  /* the marker of the previous instance rides */
    unsigned disabled : 1;    /* the escape hatch rides */
    unsigned undecided : 1;   /* the system default terminal is "let windows decide" */
} s3_win_console_facts_t;

typedef struct {
    wchar_t  face[32];
    short    font_w;
    short    font_h;
    unsigned font_family;
    unsigned font_weight;
    short    win_cx;
    short    win_cy;
    short    buf_cx;
    short    buf_cy;
    unsigned fill_attr;
    unsigned popup_attr;
    unsigned cursor_size;
    unsigned color_table[16];
    unsigned quick_edit : 1;
    unsigned insert_mode : 1;
} s3_win_console_props_t;

void s3_win_console_facts(s3_win_console_facts_t *facts);

/* S3_OK when the process must re-launch itself through conhost.exe */

s3_int_t s3_win_console_want_relaunch(const s3_win_console_facts_t *facts);

/*
 * the console block of the shell shortcut bytes (the MS-SHLLINK extra
 * data, the 0xA0000002 signature); S3_OK when the block parsed, S3_DECLINED
 * when the bytes carry none
 */

s3_int_t s3_win_console_props_parse(const u_char *data, size_t len, s3_win_console_props_t *props);

/*
 * the target and the arguments of a shortcut against the command line of
 * the run: the environment placeholders of the arguments expand, the
 * arguments compare token by token (the launcher may drop or add the
 * quotes), the case ignores; 1 on a match
 */

int s3_win_console_cmdline_match(const wchar_t *lnk_exe, const wchar_t *lnk_args,
                                 const wchar_t *exe, const wchar_t *args);

/*
 * the console block of the shortcut file when its target and arguments are
 * the command line; S3_OK when the block parsed, S3_DECLINED otherwise
 */

s3_int_t s3_win_console_lnk_props(const wchar_t *path, const wchar_t *exe, const wchar_t *args,
                                  s3_win_console_props_t *props);

/* the command line tail: the text after the first token of the command line */

const wchar_t *s3_win_console_cmdline_tail(const wchar_t *cmdline);

/*
 * the entry of the client main(): S3_OK = the process re-launched itself
 * through conhost.exe and exits with *rc; S3_DECLINED = the run continues
 * (the re-launched instance applies the console block of its shortcut
 * before the return)
 */

s3_int_t s3_win_console_ensure(int *rc);

#endif /* _S3_WIN_CONSOLE_H_INCLUDED_ */

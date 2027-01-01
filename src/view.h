/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * tam-dump viewer core: views, position, search, jumps, reload, and the
 * commands both faces run. The terminal face (src/tui.c) and the window
 * face (src/window.c) each drive a td_viewer_t and draw its state.
 */
#ifndef TAM_DUMP_VIEW_H
#define TAM_DUMP_VIEW_H

#include "tam_dump.h"

#include <tam_tui.h>

typedef enum {
    TD_VIEW_OVERVIEW = 0,
    TD_VIEW_HEX,
    TD_VIEW_DISASM,
    TD_VIEW_STRUCT
} td_view_t;

typedef enum {
    TD_SUB_SECTIONS = 0,
    TD_SUB_SEGMENTS,
    TD_SUB_SYMBOLS,
    TD_SUB_MAPPINGS,
    TD_SUB_NOTES,
    TD_SUB_STRINGS,
    TD_SUB_COUNT
} td_subtab_t;

typedef enum {
    TD_PROMPT_NONE = 0,
    TD_PROMPT_FIND,
    TD_PROMPT_GOTO,
    TD_PROMPT_OPEN
} td_prompt_t;

enum {
    TD_ROLE_OFFSET = TAM_TUI_ROLE_PROGRAM,
    TD_ROLE_NULL,
    TD_ROLE_ASCII,
    TD_ROLE_SPACE,
    TD_ROLE_CTRL,
    TD_ROLE_HIGH
};

typedef struct {
    char  **lines;
    size_t  count;
} td_lines_t;

typedef struct {
    td_view_t view;
    size_t    hex_off;
    size_t    list_cursor;
} td_hist_t;

typedef struct td_viewer td_viewer_t;
struct td_viewer {
    td_buf_t          *buf;
    td_elf_t          *elf;
    td_core_t         *core;
    td_opts_t         *opts;
    td_theme_t         plain_theme;
    bool               ascii_mode;

    td_view_t          view;
    td_subtab_t        subtab;
    bool               big_endian;

    /* List and view states shared by both faces */
    tam_tui_list_t     ov_list;
    tam_tui_list_t     dis_list;
    tam_tui_list_t     struct_list;
    tam_tui_view_t     hex_view;
    size_t             hex_cursor;

    /* Text-backed lines (plain, no raw ANSI escapes) */
    td_lines_t         ov_lines;
    td_lines_t         dis_lines;

    /* Jump history */
    td_hist_t          hist[64];
    size_t             hist_len;

    /* Prompt, search, and status */
    td_prompt_t        prompt_kind;
    char               last_query[128];
    char               status_msg[192];
    bool               status_err;

    /* Scratch buffers valid until the next model callback */
    char               row_scratch[512];
    tam_tui_span_t     hex_spans[40];

    /* Face geometry and state */
    int                cols;     /* width the face draws the views in */
    int                ov_cols;  /* cols ov_lines were built for */
    bool               no_file;  /* window started with no file loaded */

    /* Set by the terminal face; NULL in the window face */
    tam_tui_t         *tui;
    struct tam_tty    *tty;
    tam_tui_actions_t *actions; /* owned and freed by the face runner */

    void              *face_data;

    /* Face hooks (optional depending on face) */
    void (*guide)(td_viewer_t *s);
    void (*commands)(td_viewer_t *s);
    int (*prompt)(td_viewer_t *s, const tam_tui_prompt_options_t *po);
    void (*copy)(td_viewer_t *s, const char *text, size_t len);
    void (*open_external)(td_viewer_t *s, const char *path);
    void (*clear_screen)(td_viewer_t *s);
    void (*pause)(td_viewer_t *s);
};

extern const char *const td_view_tab_names[4];
extern const tam_tui_button_t td_view_subtabs[TD_SUB_COUNT];

void td_viewer_init(td_viewer_t *s, td_buf_t *b, td_elf_t *e, td_core_t *c,
                    td_opts_t *o);
void td_viewer_free(td_viewer_t *s);

void td_view_set_status(td_viewer_t *s, bool err, const char *msg);
void td_view_build_overview(td_viewer_t *s);
void td_view_build_disasm(td_viewer_t *s);
void td_view_reload(td_viewer_t *s);
bool td_view_open_in_place(td_viewer_t *s, const char *path);

bool td_view_handle_event(td_viewer_t *s, const tam_tui_event_t *ev);
bool td_view_find_step(td_viewer_t *s, const char *query, bool backward);
void td_view_scroll_active(td_viewer_t *s, long delta);
void td_view_scroll_to(td_viewer_t *s, size_t first);

/* Models (ctx is &s->ov_lines / &s->dis_lines for lines, s for the rest). */
size_t td_view_lines_count(void *ctx);
void td_view_lines_row(void *ctx, size_t index, tam_tui_row_t *out);
size_t td_view_struct_count(void *ctx);
void td_view_struct_row(void *ctx, size_t idx, tam_tui_row_t *out);
size_t td_view_hex_count(void *ctx);
void td_view_hex_line(void *ctx, size_t row_idx, tam_tui_line_t *out);

/* 256-colour style of a role, the single table both faces use. */
tam_tui_style_t td_view_role_style_256(int role);

/* Rectangle split under Hex: [0] hex view, [1] inspector (divider between). */
void td_view_hex_rects(tam_tui_rect_t body, tam_tui_rect_t rects[2]);

/* Emits one cluster (`text`, `width` columns) at screen cell (x, y) with role
 * `role`. */
typedef void (*td_view_emit_fn)(void *ctx, int x, int y, int width,
                                const char *text, int role);

/* Paint the current view's main content into area (for Structure, the list
 * area below the subtab buttons; for Hex, hex_rects[0]) and settle its scroll
 * position. Same rows, positions and roles as the terminal draw. */
bool td_view_paint_into(td_viewer_t *s, tam_tui_rect_t area,
                        td_view_emit_fn emit, void *ctx);

/* Scrollbar for atom_grid_bar_set: first line shown and last that can be. */
void td_view_bar_range(const td_viewer_t *s, size_t *first, size_t *last);

/* Cursor cell inside `area` for Hex view, or false when outside/non-hex. */
bool td_view_hex_cursor_cell(const td_viewer_t *s, tam_tui_rect_t area,
                             int *row, int *col);

/* Byte inspector lines under Hex. line1 follows "Inspector [LE]". */
void td_view_inspector_lines(const td_viewer_t *s, int cols,
                             char *line1, size_t cap1,
                             char *line2, size_t cap2);

/* Status left text: "Lcur top-bot/total  message-or-path". */
void td_view_status_state(const td_viewer_t *s, char *out, size_t cap);

/* Terminal face helpers (src/tui.c), exported for offscreen parity tests. */
void td_tui_init_styles(tam_tui_t *tui);
void td_tui_init_hooks(td_viewer_t *s);
void td_tui_render(td_viewer_t *s);

#endif

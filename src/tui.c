/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * tam-dump: interactive read-only terminal face built on the shared
 * libtam-tui interface (screen, tabs, splits, lists, views, prompts, menus,
 * help, status line, and mouse).
 */
#include "tam_dump.h"
#include "view.h"

#include <tam.h>
#include <tam_tty.h>
#include <tam_tui.h>

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void open_external_file(td_viewer_t *s, const char *path) {
    if (!path || !*path || !s->tty || !s->tui) return;
    static const char *const env[] = { "TAM_OPEN_HOLD=1", NULL };
    const tam_proc_opts_t opts = { .stdin_fd = s->tty->in_fd, .env = env };
    const char *const argv[] = { "tam-open", "--", path, NULL };
    int status = 0;
    int err = 0;

    if (tam_tui_suspend(s->tui) < 0) {
        char msg[192];
        snprintf(msg, sizeof(msg), "Cannot hand over terminal: %s", strerror(errno));
        td_view_set_status(s, true, msg);
        (void)tam_tui_resume(s->tui);
        return;
    }
    if (tam_run_foreground_opts(argv, &opts, &status) < 0) err = errno;
    if (tam_tui_resume(s->tui) < 0) {
        char msg[192];
        snprintf(msg, sizeof(msg), "Cannot restore terminal: %s", strerror(errno));
        td_view_set_status(s, true, msg);
        return;
    }
    if (err == ENOENT) {
        td_view_set_status(s, true, "Cannot open file: tam-open is not installed");
    } else if (err != 0) {
        char msg[192];
        snprintf(msg, sizeof(msg), "Cannot start tam-open: %s", strerror(err));
        td_view_set_status(s, true, msg);
    } else if (status != 0) {
        char msg[192];
        snprintf(msg, sizeof(msg), "tam-open failed (status %d)", status);
        td_view_set_status(s, true, msg);
    } else {
        td_view_set_status(s, false, "");
    }
}

static void term_guide(td_viewer_t *s) {
    if (s->tui) (void)tam_tui_help(s->tui);
}

static void term_commands(td_viewer_t *s) {
    if (s->tui) {
        tam_tui_menu_title(s->tui, "tam-dump commands");
        (void)tam_tui_menu(s->tui, true);
    }
}

static int term_prompt(td_viewer_t *s, const tam_tui_prompt_options_t *po) {
    return s->tui ? tam_tui_prompt(s->tui, po) : -1;
}

static void term_copy(td_viewer_t *s, const char *text, size_t len) {
    if (s->tty) (void)tam_tty_osc52_copy(s->tty, text, len);
}

static void term_clear_screen(td_viewer_t *s) {
    if (s->tui && s->tty) (void)tam_tui_resize(s->tui, s->tty->rows, s->tty->cols);
}

static void term_pause(td_viewer_t *s) {
    if (s->tui && s->tty) {
        (void)tam_tui_suspend(s->tui);
        (void)tam_tty_job_stop(s->tty);
        (void)tam_tui_resume(s->tui);
    }
}

void td_tui_init_hooks(td_viewer_t *s) {
    s->guide = term_guide;
    s->commands = term_commands;
    s->prompt = term_prompt;
    s->copy = term_copy;
    s->open_external = open_external_file;
    s->clear_screen = term_clear_screen;
    s->pause = term_pause;
}

static void draw_hex_pane(td_viewer_t *s, tam_tui_rect_t body) {
    const tam_tui_pane_t panes[2] = {
        { .min = 3, .weight = 100, .keep = 2 },
        { .min = 2, .weight = 0,   .keep = 1 }
    };
    tam_tui_rect_t rects[2];
    int open = tam_tui_split(s->tui, body, TAM_TUI_STACKED, panes, 2, rects);
    if (open <= 0) return;

    const tam_tui_view_model_t model = {
        .count = td_view_hex_count,
        .line = td_view_hex_line,
        .ctx = s
    };
    tam_tui_view_draw(s->tui, rects[0], &s->hex_view, &model);

    if (rects[1].rows < 2 || rects[1].cols <= 0) return;

    char line1[256], line2[256];
    td_view_inspector_lines(s, rects[1].cols, line1, sizeof(line1),
                            line2, sizeof(line2));

    int col = tam_tui_put(s->tui, rects[1], 0, 0, "Inspector ", TAM_TUI_NUL,
                          TAM_TUI_ROLE_TITLE);
    const tam_tui_button_t endian_btn = {
        .label = s->big_endian ? "BE" : "LE",
        .action = "toggle-endian"
    };
    tam_tui_rect_t btn_area = rects[1];
    btn_area.col += col;
    btn_area.cols -= col;
    if (btn_area.cols > 0) {
        col += tam_tui_buttons(s->tui, btn_area, 0, &endian_btn, 1, SIZE_MAX);
    }

    tam_tui_put(s->tui, rects[1], 0, col, line1, TAM_TUI_NUL, TAM_TUI_ROLE_TEXT);
    tam_tui_put(s->tui, rects[1], 1, 0, line2, TAM_TUI_NUL, TAM_TUI_ROLE_DIM);
}

static void draw_struct_pane(td_viewer_t *s, tam_tui_rect_t body) {
    tam_tui_buttons(s->tui, body, 0, td_view_subtabs, TD_SUB_COUNT, (size_t)s->subtab);
    if (body.rows <= 1) return;

    tam_tui_rect_t list_area = {
        .row = body.row + 1,
        .col = body.col,
        .rows = body.rows - 1,
        .cols = body.cols
    };
    const tam_tui_list_model_t model = {
        .count = td_view_struct_count,
        .row = td_view_struct_row,
        .ctx = s
    };
    tam_tui_list_draw(s->tui, list_area, &s->struct_list, &model, true);
}

void td_tui_render(td_viewer_t *s) {
    static const char *const view_tabs[4] = {
        "1:Overview", "2:Hex", "3:Disasm", "4:Structure"
    };

    tam_tui_frame_begin(s->tui);

    tam_tui_rect_t tab_area = tam_tui_title(s->tui, "tam-dump", NULL);
    tam_tui_tabs(s->tui, tab_area, view_tabs, 4, (size_t)s->view);

    tam_tui_rect_t body = tam_tui_body(s->tui);
    if (s->cols != body.cols) {
        s->cols = body.cols;
        if (s->ov_cols != body.cols) td_view_build_overview(s);
    }
    if (s->view == TD_VIEW_OVERVIEW) {
        const tam_tui_list_model_t model = {
            .count = td_view_lines_count,
            .row = td_view_lines_row,
            .ctx = &s->ov_lines
        };
        tam_tui_list_draw(s->tui, body, &s->ov_list, &model, true);
    } else if (s->view == TD_VIEW_HEX) {
        draw_hex_pane(s, body);
    } else if (s->view == TD_VIEW_DISASM) {
        const tam_tui_list_model_t model = {
            .count = td_view_lines_count,
            .row = td_view_lines_row,
            .ctx = &s->dis_lines
        };
        tam_tui_list_draw(s->tui, body, &s->dis_list, &model, true);
    } else {
        draw_struct_pane(s, body);
    }

    char state[512];
    td_view_status_state(s, state, sizeof(state));

    const tam_tui_status_t status = {
        .left = state,
        .left_role = s->status_err ? TAM_TUI_ROLE_ERROR : 0,
        .hints = tam_tui_hints(s->tui),
        .name = "tam-dump",
        .version = TAM_DUMP_VERSION
    };
    tam_tui_status(s->tui, &status);

    (void)tam_tui_frame_end(s->tui);
}

void td_tui_init_styles(tam_tui_t *tui) {
    /* 256-color palette (shared with window face) */
    for (int r = TD_ROLE_OFFSET; r <= TD_ROLE_HIGH; r++) {
        (void)tam_tui_style(tui, TAM_TUI_COLORS_256, r, td_view_role_style_256(r));
    }

    /* 8-color Linux kernel console palette */
    (void)tam_tui_style(tui, TAM_TUI_COLORS_8, TD_ROLE_OFFSET, (tam_tui_style_t){ 4, -1, 0 });
    (void)tam_tui_style(tui, TAM_TUI_COLORS_8, TD_ROLE_NULL,   (tam_tui_style_t){ 7, -1, TAM_TUI_DIM });
    (void)tam_tui_style(tui, TAM_TUI_COLORS_8, TD_ROLE_ASCII,  (tam_tui_style_t){ 6, -1, 0 });
    (void)tam_tui_style(tui, TAM_TUI_COLORS_8, TD_ROLE_SPACE,  (tam_tui_style_t){ 2, -1, 0 });
    (void)tam_tui_style(tui, TAM_TUI_COLORS_8, TD_ROLE_CTRL,   (tam_tui_style_t){ 5, -1, 0 });
    (void)tam_tui_style(tui, TAM_TUI_COLORS_8, TD_ROLE_HIGH,   (tam_tui_style_t){ 3, -1, 0 });
}

int td_tui_run(td_buf_t *b, td_elf_t *e, td_core_t *c, td_opts_t *o) {
    tam_tty_t tty;
    if (tam_tty_open(&tty, STDIN_FILENO, STDOUT_FILENO) != 0) return -1;
    (void)tam_tty_watch_resize(&tty);

    td_viewer_t s;
    td_viewer_init(&s, b, e, c, o);
    s.tty = &tty;
    s.cols = tty.cols;
    td_view_build_overview(&s);

    const char *term = getenv("TERM");
    bool linux_vt = (term != NULL && strcmp(term, "linux") == 0);
    tam_tui_colors_t colors = TAM_TUI_COLORS_AUTO;
    if (o->color_mode == TD_COLOR_NEVER) colors = TAM_TUI_COLORS_NONE;
    else if (linux_vt) colors = TAM_TUI_COLORS_8;

    tam_tui_chars_t chars = TAM_TUI_CHARS_AUTO;
    if (s.ascii_mode) chars = TAM_TUI_CHARS_ASCII;
    else if (o->border_mode == TD_BORDER_UNICODE) chars = TAM_TUI_CHARS_UNICODE;

    const tam_tui_options_t topt = {
        .tty = &tty,
        .colors = colors,
        .chars = chars
    };
    s.tui = tam_tui_open(&topt);
    if (!s.tui) {
        td_viewer_free(&s);
        tam_tty_close(&tty);
        return -1;
    }
    td_tui_init_styles(s.tui);
    td_tui_init_hooks(&s);

    char key_err[160] = "";
    s.actions = td_actions_new(true, key_err, sizeof(key_err));
    if (!s.actions) {
        tam_tui_close(s.tui);
        td_viewer_free(&s);
        return -1;
    }
    if (key_err[0]) td_view_set_status(&s, true, key_err);

    tam_tui_use(s.tui, s.actions, TD_TUI_VIEW);
    tam_tui_guide_context(s.tui, "Reading files as bytes",
        "Move through the bytes. Ctrl+E lists every command.");
    int keys_fd = tam_tui_keys_watch(s.actions);
    if (keys_fd >= 0) tam_tty_watch_fd(&tty, keys_fd);

    bool running = true;
    while (running) {
        td_tui_render(&s);
        uint8_t inbuf[64];
        int timeout = tam_tui_waiting(s.tui) ? 50 : -1;
        int n = tam_tty_read(&tty, inbuf, sizeof(inbuf), timeout);
        if (n == TAM_TTY_RESIZED) {
            (void)tam_tui_resize(s.tui, tty.rows, tty.cols);
            s.cols = tty.cols;
            td_view_build_overview(&s);
            continue;
        }
        if (n == TAM_TTY_WOKEN) {
            if (keys_fd >= 0 && tam_tui_keys_signaled(s.actions, keys_fd)) {
                char err[160] = "";
                if (tam_tui_actions_reload(s.actions, err, sizeof(err)) < 0)
                    td_view_set_status(&s, true, err[0] ? err : "Key reload failed");
            }
            continue;
        }
        if (n == TAM_TTY_EOF || n < 0) break;
        if (n == 0) {
            tam_tui_event_t ev;
            while (tam_tui_timeout(s.tui, &ev) == 1) {
                if (!td_view_handle_event(&s, &ev)) { running = false; break; }
            }
            continue;
        }
        size_t off = 0;
        while (off < (size_t)n && running) {
            int took = tam_tui_feed(s.tui, inbuf + off, (size_t)n - off);
            if (took <= 0) break;
            off += (size_t)took;
            tam_tui_event_t ev;
            while (tam_tui_next(s.tui, &ev) == 1) {
                if (!td_view_handle_event(&s, &ev)) { running = false; break; }
            }
        }
    }

    if (keys_fd >= 0) {
        tam_tty_watch_fd(&tty, -1);
        close(keys_fd);
    }
    tam_tui_actions_free(s.actions);
    tam_tui_close(s.tui);
    td_viewer_free(&s);
    return 0;
}

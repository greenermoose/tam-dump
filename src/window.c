/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * tam-dump: graphical window built on tam-atom. Shares td_viewer_t and all
 * byte/ELF/core rendering with the terminal face, adding the standard header,
 * clickable tabs, Structure subtabs, Hex byte inspector, find bar, Commands
 * menu, Guide, and status bar.
 */
#include "window.h"

#include <atom/keys.h>
#include <tam_loop.h>
#include <tam_proc.h>
#include <tam_ui.h>

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define APP_ID "org.tamlinux.Dump"
#define WIDTH 920
#define HEIGHT 740
#define COMMANDS_MAX 64
#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

static void after(struct td_window *w);

/* ---- Grid painting -------------------------------------------------- */

static struct atom_grid_style grid_style(tam_tui_style_t s) {
    return (struct atom_grid_style){ s.fg, s.bg, s.attrs };
}

static void emit_cell(void *ctx, int x, int y, int width,
                      const char *text, int role) {
    atom_widget *grid = ctx;
    tam_tui_style_t st = td_view_role_style_256(role);
    atom_grid_put(grid, y, x, width, text, strlen(text), grid_style(st));
}

static void paint(atom_widget *grid, int rows, int cols, void *data) {
    struct td_window *w = data;
    tam_tui_rect_t area = { 0, 0, rows, cols };
    (void)td_view_paint_into(&w->s, area, emit_cell, grid);
    int crow = 0, ccol = 0;
    if (td_view_hex_cursor_cell(&w->s, area, &crow, &ccol)) {
        atom_grid_cursor_set(grid, crow, ccol, ATOM_GRID_CURSOR_BLOCK);
    }
    size_t first = 0, last = 0;
    td_view_bar_range(&w->s, &first, &last);
    atom_grid_bar_set(grid, first, last);
}

/* ---- Status, header, tabs, inspector -------------------------------- */

static void make_hints(struct td_window *w) {
    static const char *const ids[] = { "execute", "find", "goto", "guidance", "quit" };
    static const char *const names[] = { "Commands", "Find", "Jump", "Guide", "Quit" };
    w->hints[0] = '\0';
    for (size_t i = 0; i < COUNT(ids); i++) {
        char key[32];
        size_t used = strlen(w->hints);
        if (w->s.actions &&
            tam_tui_actions_key(w->s.actions, TD_TUI_VIEW, ids[i], key, sizeof(key))) {
            snprintf(w->hints + used, sizeof(w->hints) - used, "%s%s %s",
                     used > 0 ? "  " : "", key, names[i]);
        }
    }
}

static void show_words(struct td_window *w) {
    td_viewer_t *s = &w->s;
    const char *path = s->no_file ? "No file"
                     : (s->buf->path && s->buf->path[0] ? s->buf->path : "<stdin>");
    const char *base = strrchr(path, '/');
    const char *name = (base && base[1]) ? base + 1 : path;

    atom_win_header_subject_set(w->header, path);
    char title[512];
    if (s->no_file) snprintf(title, sizeof(title), "tam-dump");
    else snprintf(title, sizeof(title), "%.480s - tam-dump", name);
    atom_win_title_set(w->win, title);

    for (size_t i = 0; i < 4; i++) {
        atom_style(w->tab_btns[i], (size_t)s->view == i ? "accent" : "flat");
    }

    bool show_sub = (s->view == TD_VIEW_STRUCT);
    if (atom_visible_get(w->subtabs) != show_sub)
        atom_visible_set(w->subtabs, show_sub);
    if (show_sub) {
        for (size_t i = 0; i < TD_SUB_COUNT; i++) {
            atom_style(w->sub_btns[i], (size_t)s->subtab == i ? "accent" : "flat");
        }
    }

    bool show_insp = (s->view == TD_VIEW_HEX);
    if (atom_visible_get(w->inspector) != show_insp)
        atom_visible_set(w->inspector, show_insp);
    if (show_insp) {
        int gcols = 80;
        atom_grid_size_get(w->grid, NULL, &gcols);
        if (gcols <= 0) gcols = 80;
        char line1[256], line2[256];
        td_view_inspector_lines(s, gcols, line1, sizeof(line1), line2, sizeof(line2));
        atom_button_text_set(w->endian_btn, s->big_endian ? "BE" : "LE");
        atom_label_text_set(w->insp_line1, line1);
        atom_label_text_set(w->insp_line2, line2);
    }

    char state[512];
    td_view_status_state(s, state, sizeof(state));
    const char *left = tam_tui_press_waiting(&w->press) ? w->press.first : state;
    atom_status_set(w->status, left, w->hints);
    if (atom_find_bar_is_open(w->bar))
        atom_find_bar_note_set(w->bar, s->status_msg);
}

/* ---- Face hooks & prompts ------------------------------------------- */

static void ask_guide(void *ctx) {
    struct td_window *w = ctx;
    atom_guide_open(w->grid, &(tam_guide_t){
        .program = "tam-dump",
        .version = TAM_DUMP_VERSION,
        .context = "Reading files as bytes",
        .intro = "Move through the bytes. Ctrl+E lists every command.",
        .actions = w->s.actions,
        .view = TD_TUI_VIEW
    });
}

static void win_guide(td_viewer_t *s) {
    ask_guide(s->face_data);
}

static void win_commands(td_viewer_t *s) {
    struct td_window *w = s->face_data;
    w->menu_wanted = true;
}

static int win_prompt(td_viewer_t *s, const tam_tui_prompt_options_t *po) {
    struct td_window *w = s->face_data;
    w->want_prompt = true;
    snprintf(w->prompt_label, sizeof(w->prompt_label), "%s",
             po && po->label ? po->label : "");
    snprintf(w->prompt_initial, sizeof(w->prompt_initial), "%s",
             po && po->initial ? po->initial : "");
    return 0;
}

static void win_copy(td_viewer_t *s, const char *text, size_t len) {
    struct td_window *w = s->face_data;
    if (w->test_copy) {
        w->test_copy(w->test_copy_ctx, text, len);
        return;
    }
    (void)atom_grid_copy(w->grid, text, len);
}

static void win_open_external(td_viewer_t *s, const char *path) {
    if (!path || !*path) return;
    const char *const argv[] = { "tam-open", "--", path, NULL };
    if (tam_spawn_detached(argv) == 0) {
        char msg[192];
        snprintf(msg, sizeof(msg), "Opening %s", path);
        td_view_set_status(s, false, msg);
    } else if (errno == ENOENT) {
        td_view_set_status(s, true, "Cannot open file: tam-open is not installed");
    } else {
        char msg[192];
        snprintf(msg, sizeof(msg), "Cannot start tam-open: %s", strerror(errno));
        td_view_set_status(s, true, msg);
    }
}

static void show_prompt(struct td_window *w) {
    if (!w->want_prompt) return;
    w->want_prompt = false;
    atom_find_bar_open(w->bar, w->prompt_label, w->prompt_initial,
                       w->s.prompt_kind == TD_PROMPT_FIND);
}

static void chosen(atom_widget *owner, const char *id, void *data) {
    (void)owner;
    td_window_action(data, id);
}

static void open_menu(struct td_window *w) {
    if (!w->s.actions) return;
    const tam_tui_action_t *list[COMMANDS_MAX];
    size_t n = tam_tui_actions_list(w->s.actions, TD_TUI_VIEW, list, COMMANDS_MAX);
    struct atom_command commands[COMMANDS_MAX];
    char keys[COMMANDS_MAX][32];
    size_t count = 0;

    for (size_t i = 0; i < n && count < COMMANDS_MAX; i++) {
        const char *id = list[i]->id;
        if (strcmp(id, "execute") == 0 || strcmp(id, "guidance") == 0 ||
            strcmp(id, "pause") == 0) {
            continue;
        }
        bool bound = tam_tui_actions_key(w->s.actions, TD_TUI_VIEW, id,
                                         keys[count], sizeof(keys[count]));
        commands[count] = (struct atom_command){
            .id = id,
            .label = list[i]->title,
            .keys = bound ? keys[count] : NULL
        };
        count++;
    }
    (void)atom_commands_open_for(w->grid, "tam-dump commands",
                                 commands, count, chosen, w);
}

static void bar_done(atom_widget *bar, const char *text, void *data) {
    (void)bar;
    struct td_window *w = data;
    if (text == NULL) {
        const tam_tui_event_t ev = { .type = TAM_TUI_EVENT_CANCEL };
        (void)td_view_handle_event(&w->s, &ev);
        atom_focus(w->grid);
        after(w);
        return;
    }
    bool was_no_file = w->s.no_file;
    td_prompt_t kind = w->s.prompt_kind;
    const tam_tui_event_t ev = { .type = TAM_TUI_EVENT_SUBMIT, .text = text };
    (void)td_view_handle_event(&w->s, &ev);
    if (!(was_no_file && kind == TD_PROMPT_OPEN && w->s.no_file)) {
        atom_find_bar_close(w->bar);
    }
    after(w);
}

static void bar_step(atom_widget *bar, bool back, void *data) {
    struct td_window *w = data;
    if (w->s.prompt_kind != TD_PROMPT_FIND) return;
    const char *text = atom_find_bar_text_get(bar);
    (void)td_view_find_step(&w->s, text, back);
    after(w);
}

/* ---- Actions & widget events ---------------------------------------- */

static void after(struct td_window *w) {
    if (w->over) return;
    show_prompt(w);
    if (w->menu_wanted) {
        w->menu_wanted = false;
        open_menu(w);
    }
    atom_grid_refresh(w->grid);
    show_words(w);
}

void td_window_action(struct td_window *w, const char *id) {
    if (w->over || !id) return;
    if (strcmp(id, "reload-keys") == 0 && w->s.actions) {
        char err[160] = "";
        if (tam_tui_actions_reload(w->s.actions, err, sizeof(err)) < 0) {
            td_view_set_status(&w->s, true, err[0] ? err : "Key reload failed");
        } else {
            td_view_set_status(&w->s, false, "Keys reloaded");
            make_hints(w);
            atom_guide_refresh(w->grid);
        }
        after(w);
        return;
    }
    const tam_tui_event_t ev = { .type = TAM_TUI_EVENT_ACTION, .action = id };
    if (!td_view_handle_event(&w->s, &ev)) {
        w->over = true;
        atom_quit(0);
        return;
    }
    after(w);
}

bool td_window_key(struct td_window *w, const tam_key_event_t *key) {
    if (w->over || !w->s.actions) return true;
    bool second = tam_tui_press_waiting(&w->press);
    const char *id = tam_tui_actions_press(w->s.actions, TD_TUI_VIEW, &w->press, key);
    if (id == NULL && (second || tam_tui_press_waiting(&w->press))) {
        show_words(w);
        return true;
    }
    if (id == NULL) return false;
    td_window_action(w, id);
    return true;
}

static bool on_key(atom_widget *grid, const tam_key_event_t *key, void *data) {
    (void)grid;
    return td_window_key(data, key);
}

static void on_mouse(atom_widget *grid, const tam_key_event_t *mouse, void *data) {
    (void)grid;
    struct td_window *w = data;
    td_viewer_t *s = &w->s;
    if (w->over || mouse->motion || mouse->release) return;
    if (atom_find_bar_is_open(w->bar)) atom_find_bar_close(w->bar);
    atom_focus(w->grid);

    if (mouse->button == ATOM_POINTER_RIGHT) {
        open_menu(w);
        after(w);
        return;
    }
    if (mouse->button != ATOM_POINTER_LEFT || mouse->row <= 0 || mouse->col <= 0)
        return;

    size_t row = (size_t)(mouse->row - 1);
    if (s->view == TD_VIEW_OVERVIEW) {
        size_t idx = s->ov_list.top + row;
        if (idx < s->ov_lines.count) s->ov_list.current = idx;
    } else if (s->view == TD_VIEW_DISASM) {
        size_t idx = s->dis_list.top + row;
        if (idx < s->dis_lines.count) s->dis_list.current = idx;
    } else if (s->view == TD_VIEW_STRUCT) {
        size_t idx = s->struct_list.top + row;
        size_t count = td_view_struct_count(s);
        if (idx < count) {
            if (idx == s->struct_list.current) {
                td_window_action(w, "follow");
                return;
            }
            s->struct_list.current = idx;
        }
    } else if (s->view == TD_VIEW_HEX && s->buf->len > 0) {
        size_t line_off = (s->hex_view.top + row) * 16;
        int col = mouse->col - 1 + s->hex_view.left;
        int byte_idx = -1;
        if (col >= 11 && col < 59) {
            int rel = col - 11;
            if (rel >= 24) rel--; /* extra space between bytes 7 and 8 */
            if (rel >= 0 && rel < 47 && (rel % 3) < 2) byte_idx = rel / 3;
        } else if (col >= 62 && col < 78) {
            byte_idx = col - 62;
        }
        if (byte_idx >= 0) {
            size_t off = line_off + (size_t)byte_idx;
            if (off < s->buf->len) s->hex_cursor = off;
        }
    }
    after(w);
}

static void on_wheel(atom_widget *grid, int row, int col, int lines, void *data) {
    (void)grid;
    (void)row;
    (void)col;
    struct td_window *w = data;
    if (w->over) return;
    td_view_scroll_active(&w->s, lines);
    after(w);
}

static void on_scroll(atom_widget *grid, size_t first, void *data) {
    (void)grid;
    struct td_window *w = data;
    if (w->over) return;
    td_view_scroll_to(&w->s, first);
    after(w);
}

static void on_tab(atom_widget *button, void *data) {
    struct td_window *w = data;
    if (w->over) return;
    size_t idx = (size_t)(uintptr_t)atom_data_get(button);
    if (idx < 4) w->s.view = (td_view_t)idx;
    atom_focus(w->grid);
    after(w);
}

static void on_subtab(atom_widget *button, void *data) {
    struct td_window *w = data;
    if (w->over) return;
    size_t idx = (size_t)(uintptr_t)atom_data_get(button);
    if (idx < TD_SUB_COUNT) {
        atom_focus(w->grid);
        td_window_action(w, td_view_subtabs[idx].action);
    }
}

static void on_endian(atom_widget *button, void *data) {
    (void)button;
    struct td_window *w = data;
    if (w->over) return;
    atom_focus(w->grid);
    td_window_action(w, "toggle-endian");
}

static void on_close(atom_widget *win, void *data) {
    (void)win;
    td_window_action(data, "quit");
}

static void on_signal(int signo, void *data) {
    (void)signo;
    td_window_action(data, "quit");
}

static void on_keys_file(int fd, unsigned events, void *data) {
    (void)events;
    struct td_window *w = data;
    if (w->s.actions && tam_tui_keys_signaled(w->s.actions, fd)) {
        td_window_action(w, "reload-keys");
    }
}

/* ---- Lifecycle ------------------------------------------------------ */

bool td_window_open(struct td_window *w, atom_widget *win,
                    td_buf_t *b, td_elf_t *e, td_core_t *c, td_opts_t *o,
                    bool have_file) {
    memset(w, 0, sizeof(*w));
    w->win = win;
    w->keys_fd = -1;

    td_viewer_init(&w->s, b, e, c, o);
    w->s.no_file = !have_file;
    w->s.face_data = w;
    w->s.guide = win_guide;
    w->s.commands = win_commands;
    w->s.prompt = win_prompt;
    w->s.copy = win_copy;
    w->s.open_external = win_open_external;

    char key_err[160] = "";
    w->s.actions = td_actions_new(true, key_err, sizeof(key_err));
    if (!w->s.actions) {
        td_viewer_free(&w->s);
        return false;
    }
    if (key_err[0]) td_view_set_status(&w->s, true, key_err);

    if (!have_file) {
        td_view_build_overview(&w->s);
        td_view_build_disasm(&w->s);
    }

    const struct atom_grid_model grid = {
        .paint = paint,
        .key = on_key,
        .mouse = on_mouse,
        .wheel = on_wheel,
        .scroll = on_scroll,
        .data = w
    };
    const struct atom_find_bar_model bar = {
        .done = bar_done,
        .step = bar_step,
        .data = w
    };

    atom_style(win, "flush");
    atom_widget *box = atom_box_add(win, ATOM_VERTICAL);
    atom_expand(box, 1, 1);
    atom_box_padding_set(box, 0);
    atom_box_spacing_set(box, 0);

    w->header = atom_win_header_add(box, "tam-dump", TAM_DUMP_VERSION);
    w->tabs = atom_box_add(box, ATOM_HORIZONTAL);
    w->subtabs = atom_box_add(box, ATOM_HORIZONTAL);
    w->grid = atom_grid_add(box, &grid);
    atom_guide_bind(box, ask_guide, w);
    w->inspector = atom_box_add(box, ATOM_VERTICAL);
    w->bar = atom_find_bar_add(box, &bar);
    w->status = atom_status_add(box);

    bool ok = w->header && w->tabs && w->subtabs && w->grid &&
              w->inspector && w->bar && w->status &&
              atom_on(win, ATOM_CLOSE, on_close, w) == 0;
    if (!ok) {
        tam_tui_actions_free(w->s.actions);
        w->s.actions = NULL;
        td_viewer_free(&w->s);
        return false;
    }

    atom_box_padding_set(w->tabs, 4);
    atom_box_spacing_set(w->tabs, 4);
    for (size_t i = 0; i < 4; i++) {
        w->tab_btns[i] = atom_button_add(w->tabs, td_view_tab_names[i]);
        if (!w->tab_btns[i]) ok = false;
        else {
            atom_data_set(w->tab_btns[i], (void *)(uintptr_t)i);
            if (atom_on(w->tab_btns[i], ATOM_CLICKED, on_tab, w) != 0) ok = false;
        }
    }

    atom_box_padding_set(w->subtabs, 4);
    atom_box_spacing_set(w->subtabs, 4);
    for (size_t i = 0; i < TD_SUB_COUNT; i++) {
        w->sub_btns[i] = atom_button_add(w->subtabs, td_view_subtabs[i].label);
        if (!w->sub_btns[i]) ok = false;
        else {
            atom_data_set(w->sub_btns[i], (void *)(uintptr_t)i);
            if (atom_on(w->sub_btns[i], ATOM_CLICKED, on_subtab, w) != 0) ok = false;
        }
    }

    atom_box_padding_set(w->inspector, 4);
    atom_box_spacing_set(w->inspector, 2);
    atom_widget *insp_row1 = atom_box_add(w->inspector, ATOM_HORIZONTAL);
    if (!insp_row1) ok = false;
    else {
        atom_box_spacing_set(insp_row1, 6);
        w->insp_title = atom_label_add(insp_row1, "Inspector");
        w->endian_btn = atom_button_add(insp_row1, "LE");
        w->insp_line1 = atom_label_add(insp_row1, "");
        if (!w->insp_title || !w->endian_btn || !w->insp_line1 ||
            atom_on(w->endian_btn, ATOM_CLICKED, on_endian, w) != 0) {
            ok = false;
        } else {
            atom_style(w->insp_title, "title");
            atom_expand(w->insp_line1, 1, 0);
        }
    }
    w->insp_line2 = atom_label_add(w->inspector, "");
    if (!w->insp_line2) ok = false;
    else atom_style(w->insp_line2, "muted");

    if (!ok) {
        tam_tui_actions_free(w->s.actions);
        w->s.actions = NULL;
        td_viewer_free(&w->s);
        return false;
    }

    make_hints(w);
    atom_visible_set(w->subtabs, false);
    atom_visible_set(w->inspector, false);
    atom_focus(w->grid);

    w->keys_fd = tam_tui_keys_watch(w->s.actions);
    if (w->keys_fd >= 0) {
        atom_loop_watch(atom_main_loop(), w->keys_fd, ATOM_FD_READ, on_keys_file, w);
    }

    if (!have_file) {
        w->s.prompt_kind = TD_PROMPT_OPEN;
        w->want_prompt = true;
        snprintf(w->prompt_label, sizeof(w->prompt_label), "Open file");
        w->prompt_initial[0] = '\0';
    }

    after(w);
    return true;
}

void td_window_close(struct td_window *w) {
    struct atom_loop *loop = atom_main_loop();
    w->over = true;
    if (w->keys_fd >= 0) {
        atom_loop_unwatch(loop, w->keys_fd);
        close(w->keys_fd);
        w->keys_fd = -1;
    }
    if (w->win) atom_del(w->win);
    w->win = NULL;
    if (w->s.actions) {
        tam_tui_actions_free(w->s.actions);
        w->s.actions = NULL;
    }
    td_viewer_free(&w->s);
}

int td_window_run(td_buf_t *b, td_elf_t *e, td_core_t *c, td_opts_t *o,
                  bool have_file, char *why, size_t why_cap) {
    static struct td_window w;
    atom_widget *win = atom_init() == 0
                       ? atom_win_add("tam-dump", APP_ID, WIDTH, HEIGHT)
                       : NULL;
    if (win == NULL) {
        if (why && why_cap > 0) snprintf(why, why_cap, "%s", atom_error());
        atom_shutdown();
        return TD_WINDOW_NONE;
    }

    static const int signals[] = { SIGINT, SIGHUP, SIGTERM };
    sigset_t set, old;
    sigemptyset(&set);
    for (size_t i = 0; i < COUNT(signals); i++) sigaddset(&set, signals[i]);
    sigprocmask(SIG_BLOCK, &set, &old);
    for (size_t i = 0; i < COUNT(signals); i++)
        tam_loop_add_signal(atom_main_loop(), signals[i], on_signal, &w);

    (void)tam_ui_pass_on(TAM_UI_GUI);
    int status = 1;
    if (!td_window_open(&w, win, b, e, c, o, have_file)) {
        fprintf(stderr, "tam-dump: cannot initialize window\n");
    } else {
        status = atom_run();
        if (status != 0 && !w.over) {
            fprintf(stderr, "tam-dump: %s\n", atom_error());
        }
    }
    td_window_close(&w);
    for (size_t i = 0; i < COUNT(signals); i++)
        tam_loop_remove_signal(atom_main_loop(), signals[i]);
    atom_shutdown();
    sigprocmask(SIG_SETMASK, &old, NULL);
    return status;
}

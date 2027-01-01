/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef TAM_DUMP_WINDOW_H
#define TAM_DUMP_WINDOW_H

#include "view.h"

#include <atom/bars.h>
#include <atom/grid.h>
#include <atom/ui.h>

struct td_window {
    td_viewer_t      s;
    atom_widget     *win;
    atom_widget     *header;
    atom_widget     *tabs;
    atom_widget     *tab_btns[4];
    atom_widget     *subtabs;
    atom_widget     *sub_btns[TD_SUB_COUNT];
    atom_widget     *grid;
    atom_widget     *inspector;
    atom_widget     *insp_title;
    atom_widget     *endian_btn;
    atom_widget     *insp_line1;
    atom_widget     *insp_line2;
    atom_widget     *bar;
    atom_widget     *status;

    tam_tui_press_t  press;
    int              keys_fd;
    bool             over;
    bool             want_prompt;
    bool             menu_wanted;
    char             prompt_label[96];
    char             prompt_initial[128];
    char             hints[192];
    void           (*test_copy)(void *ctx, const char *text, size_t len);
    void            *test_copy_ctx;
};

bool td_window_open(struct td_window *w, atom_widget *win,
                    td_buf_t *b, td_elf_t *e, td_core_t *c, td_opts_t *o,
                    bool have_file);
void td_window_close(struct td_window *w);
bool td_window_key(struct td_window *w, const tam_key_event_t *key);
void td_window_action(struct td_window *w, const char *id);

#endif

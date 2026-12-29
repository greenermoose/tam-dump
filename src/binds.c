/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * tam-dump: one action table for keys, hints, menus, help, key files, and
 * --binds, powered by libtam-tui.
 */
#include "tam_dump.h"

#include <tam_tui.h>

#include <stdio.h>

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

static const tam_tui_action_t builtin[] = {
    { "guidance",        "Guide",                     { "g", "Ctrl+G" },                    TAM_TUI_HINT },
    { "quit",            "Quit",                      { "q", "Ctrl+Q" },                    TAM_TUI_HINT },
    { "execute",         "Commands",                  { "Ctrl+E" },                         TAM_TUI_HINT },
    { "find",            "Find",                      { "Ctrl+F", "/" },                    TAM_TUI_HINT | TAM_TUI_MENU },
    { "goto",            "Jump to offset or symbol",  { "j" },                              TAM_TUI_HINT | TAM_TUI_MENU },
    { "open",            "Open file",                 { "Ctrl+O" },                         TAM_TUI_MENU },
    { "follow",          "Follow selection",          { "Enter" },                          TAM_TUI_MENU },
    { "jump-back",       "Back in jump history",      { "Backspace" },                      TAM_TUI_MENU },
    { "copy",            "Copy offset or line",       { "Ctrl+C" },                         TAM_TUI_MENU },
    { "update",          "Reload file",               { "Ctrl+U" },                         TAM_TUI_MENU },
    { "toggle-endian",   "Toggle LE/BE endianness",   { "e" },                              TAM_TUI_MENU },
    { "toggle-syntax",   "Toggle Intel/AT&T syntax",  { "M" },                              TAM_TUI_MENU },
    { "toggle-raw-insn", "Toggle raw instruction bytes", { "R" },                           TAM_TUI_MENU },
    { "toggle-squeeze",  "Toggle duplicate squeezing",{ "s" },                              TAM_TUI_MENU },
    { "view-overview",   "Overview view",             { "1" },                              0 },
    { "view-hex",        "Hex + Inspector view",      { "2" },                              0 },
    { "view-disasm",     "Disassembly view",          { "3" },                              0 },
    { "view-struct",     "Structure view",            { "4" },                              0 },
    { "view-next",       "Next view",                 { "Tab" },                            0 },
    { "view-prev",       "Previous view",             { "Shift+Tab" },                      0 },
    { "up",              "Move up",                   { "Up" },                             0 },
    { "down",            "Move down",                 { "Down" },                           0 },
    { "left",            "Move left / prev sub-table",{ "Left" },                           0 },
    { "right",           "Move right / next sub-table",{ "Right" },                         0 },
    { "page-up",         "Page up",                   { "PageUp", "b" },                    0 },
    { "page-down",       "Page down",                 { "PageDown", "Space" },              0 },
    { "first",           "Start of view",             { "Home", "Ctrl+Home", "Alt+<" },     0 },
    { "last",            "End of view",               { "End", "Ctrl+End", "Alt+>" },       0 },
    { "find-next",       "Next search match",         { "n" },                              0 },
    { "find-prev",       "Previous search match",     { "N" },                              0 },
    { "clear-screen",    "Redraw screen",             { "Ctrl+L" },                         0 },
    { "pause",           "Pause (suspend)",           { "Ctrl+P" },                         0 },
    { "cancel",          "Cancel",                    { "Escape" },                         0 },
    { "reload-keys",     "Reload keys",               { NULL },                             0 },
};

tam_tui_actions_t *td_actions_new(bool user, char *err, size_t cap) {
    if (err && cap > 0) err[0] = '\0';
    tam_tui_actions_t *a = tam_tui_actions_new("tam-dump");
    if (!a) {
        if (err && cap > 0) snprintf(err, cap, "out of memory");
        return NULL;
    }
    if (tam_tui_actions_add(a, TD_TUI_VIEW, builtin, COUNT(builtin)) < 0) {
        if (err && cap > 0) snprintf(err, cap, "out of memory");
        tam_tui_actions_free(a);
        return NULL;
    }
    if (tam_tui_actions_load(a, user, NULL, err, cap) < 0) {
        /* When only user key files are invalid, built-in keys stay in effect. */
        char key[64];
        if (!tam_tui_actions_key(a, TD_TUI_VIEW, "quit", key, sizeof(key))) {
            tam_tui_actions_free(a);
            return NULL;
        }
    }
    return a;
}

static int write_binds(void *ctx, const char *buf, size_t len) {
    FILE *out = ctx;
    return fwrite(buf, 1, len, out) == len ? 0 : -1;
}

int td_binds_print(FILE *out) {
    tam_tui_actions_t *a = td_actions_new(true, NULL, 0);
    if (!a) return -1;
    int rc = tam_tui_actions_binds(a, write_binds, out);
    tam_tui_actions_free(a);
    return rc;
}

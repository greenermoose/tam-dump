# tam-dump: a pure C17 binary, ELF, and core dump inspector for Tamlinux.
# Links only the installed C system libraries, libtam (static libtam.a),
# and libatom (static libatom.a, for the window).
#
#   make            build build/tam-dump
#   make test       unit tests, CLI tests, and PTY tests
#   make sanitize   the same tests built with ASan and UBSan
#   make install    install to PREFIX (default $HOME/.local)
#   make uninstall  remove what install put there
#   make clean      remove build/

LUA ?= lua5.5
TIMING ?= 1
export TIMING

# The timer needs Lua 5.5 with the bit and ffi modules that tam-moon installs.
# Without them, or with "make MAKE_TIMER=", the same stages run without
# progress lines, times, stall checks or the block on sudo and pkexec in tests.
ifneq ($(origin MAKE_TIMER),command line)
MAKE_TIMER  := $(LUA) $(CURDIR)/tools/make-timer.lua
ifneq ($(shell TAM_MAKE_STAGE_WAIT_FILE= $(MAKE_TIMER) wait true >/dev/null 2>&1 && echo yes),yes)
MAKE_TIMER  :=
ifeq ($(MAKELEVEL),0)
$(warning no timing, stall checks or root block: $(LUA) cannot load bit and ffi; install tam-moon)
endif
endif
endif
RUN_SESSION  = $(if $(MAKE_TIMER),$(MAKE_TIMER) session,sh -c 'shift; exec "$$@"' _)
RUN_STAGE    = $(if $(MAKE_TIMER),$(MAKE_TIMER) run,sh -c 'shift; exec "$$@"' _)
RUN_EACH     = $(if $(MAKE_TIMER),$(MAKE_TIMER) each,sh -c 'shift; for c; do sh -c "$$c" || exit 1; done' _)
# Build stages use every CPU, or share the jobs of an outer "make -j".
JOBS        ?= $(shell nproc)
PAR          = $(if $(findstring jobserver,$(MAKEFLAGS)),,-j$(JOBS))

PREFIX ?= $(HOME)/.local
BINDIR ?= $(PREFIX)/bin
DATADIR ?= $(PREFIX)/share
B ?= build
PKG_CONFIG ?= pkg-config
VERSION := $(shell tr -d '[:space:]' < VERSION)

LIBTAM_MIN = 0.64.1
# Where libtam is: LIBTAM_PREFIX when you name it, then PKG_CONFIG_PATH, then
# the development install in ~/.local.
ifneq ($(LIBTAM_PREFIX),)
ifeq ($(wildcard $(LIBTAM_PREFIX)/lib/pkgconfig/libtam.pc),)
$(error LIBTAM_PREFIX=$(LIBTAM_PREFIX) has no lib/pkgconfig/libtam.pc)
endif
endif
export PKG_CONFIG_PATH := $(if $(LIBTAM_PREFIX),$(LIBTAM_PREFIX)/lib/pkgconfig:)$(if $(PKG_CONFIG_PATH),$(PKG_CONFIG_PATH):)$(HOME)/.local/lib/pkgconfig
# Where tam-atom is: ATOM_PREFIX when you name it, then PKG_CONFIG_PATH, then
# the development install in ~/.local.
ifneq ($(ATOM_PREFIX),)
ifeq ($(wildcard $(ATOM_PREFIX)/include/atom/grid.h),)
$(error ATOM_PREFIX=$(ATOM_PREFIX) has no include/atom/grid.h)
endif
endif
ATOM_PREFIX ?= $(or $(shell $(PKG_CONFIG) --variable=prefix tam-atom 2>/dev/null),$(HOME)/.local)
ATOM_CFLAGS := -I$(ATOM_PREFIX)/include
LIBATOM ?= $(ATOM_PREFIX)/lib/libatom.a
ifeq ($(filter clean _clean uninstall _uninstall,$(MAKECMDGOALS)),)
LIBTAM_OK := $(shell $(PKG_CONFIG) --atleast-version=$(LIBTAM_MIN) libtam-tui 2>/dev/null && echo yes)
ifeq ($(LIBTAM_OK),)
$(error tam-dump needs libtam $(LIBTAM_MIN) or later with libtam-tui; install it, or add its pkg-config directory to PKG_CONFIG_PATH)
endif
ATOM_OK := $(shell test -f $(ATOM_PREFIX)/include/atom/grid.h && grep -q atom_guide_bind $(ATOM_PREFIX)/include/atom/bars.h 2>/dev/null && echo yes)
ifeq ($(ATOM_OK),)
$(error tam-dump needs tam-atom 0.6.41 or later; set ATOM_PREFIX to where it is installed)
endif
LIBTAM_CFLAGS := $(shell $(PKG_CONFIG) --cflags libtam-tui)
LIBTAM_LIBS := $(shell $(PKG_CONFIG) --libs libtam-tui)
# Relink when an installed static library changes.
LIBTAM_ARCHIVES := $(shell $(PKG_CONFIG) --variable=archives libtam-tui)
endif

CFLAGS ?= -O2 -g
override CFLAGS += -std=c17 -Wall -Wextra -Wpedantic -Werror -Wshadow -Wvla \
	-D_GNU_SOURCE -D_POSIX_C_SOURCE=200809L -D_FILE_OFFSET_BITS=64 \
	-DTAM_DUMP_VERSION='"$(VERSION)"' \
	-Iinclude $(LIBTAM_CFLAGS) $(ATOM_CFLAGS) -ffile-prefix-map=$(CURDIR)=. -MMD -MP

CORE_SRCS = src/io.c src/hex.c src/elf.c src/disasm.c src/disasm_aarch64.c \
	src/core.c src/dwarf.c src/diff.c src/entropy.c src/binds.c src/view.c \
	src/tui.c src/window.c
CORE_OBJS = $(patsubst src/%.c,$(B)/%.o,$(CORE_SRCS))
MAIN_OBJ = $(B)/main.o
TEST_NAMES = test_hex test_elf test_core test_diff test_entropy test_window test_dwarf test_aarch64
TEST_BINS = $(addprefix $(B)/tests/,$(TEST_NAMES))
PTY_BIN = $(B)/tests/test_pty
TAM_PANE ?= ../tam-pane/build/tam-pane
LIBS = $(LIBATOM) $(LIBTAM_LIBS) -lm

.PHONY: all _all check _check test sanitize _sanitize install _install uninstall _uninstall clean _clean

all:
	+@$(RUN_SESSION) "tam-dump: all" $(MAKE) --no-print-directory _all

_all:
	+@$(RUN_STAGE) "Build tam-dump" $(MAKE) $(PAR) --no-print-directory $(B)/tam-dump

# These print the version.
$(addprefix $(B)/,main.o tui.o window.o): VERSION

$(B)/%.o: src/%.c Makefile
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) -c -o $@ $<

$(B)/tam-dump: $(MAIN_OBJ) $(CORE_OBJS) $(LIBATOM) $(LIBTAM_ARCHIVES)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $(MAIN_OBJ) $(CORE_OBJS) $(LIBS)

$(B)/tests/%: tests/%.c $(CORE_OBJS) $(LIBATOM) $(LIBTAM_ARCHIVES)
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $< $(CORE_OBJS) $(LIBS)

$(PTY_BIN): tests/test_pty.c
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $< -lutil

check:
	+@$(RUN_SESSION) "tam-dump: check" $(MAKE) --no-print-directory _check

_check:
	+@$(RUN_STAGE) "Build tam-dump and tests" $(MAKE) $(PAR) --no-print-directory $(B)/tam-dump $(TEST_BINS) $(PTY_BIN)
	@$(RUN_EACH) "Unit tests" $(TEST_BINS)
	@$(RUN_STAGE) "PTY tests" $(PTY_BIN) "$(B)/tam-dump"
	@$(RUN_STAGE) "CLI tests" env TAM_DUMP_SANITIZE="$(TAM_DUMP_SANITIZE)" sh tests/cli.sh "$(B)/tam-dump" "$(VERSION)"
ifeq ($(TAM_DUMP_SANITIZE),)
	@$(RUN_STAGE) "Headless window check" sh tests/headless.sh "$(B)/tam-dump" "$(TAM_PANE)"
endif

test:
	+@$(RUN_SESSION) "tam-dump: test" $(MAKE) --no-print-directory _check

SAN = $(B)/sanitize
sanitize:
	+@$(RUN_SESSION) "tam-dump: sanitize" $(MAKE) --no-print-directory _sanitize

_sanitize:
	+@$(MAKE) --no-print-directory B=$(SAN) \
		CFLAGS="-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer" \
		LDFLAGS="-fsanitize=address,undefined" \
		TAM_DUMP_SANITIZE=1 _check

install:
	+@$(RUN_SESSION) "tam-dump: install" $(MAKE) --no-print-directory _install

_install:
	+@$(RUN_STAGE) "Build tam-dump" $(MAKE) $(PAR) --no-print-directory $(B)/tam-dump
	@$(RUN_STAGE) "Install tam-dump" install -Dm755 $(B)/tam-dump $(DESTDIR)$(BINDIR)/tam-dump
	@$(RUN_STAGE) "Install desktop file" install -Dm644 data/tam-dump.desktop $(DESTDIR)$(DATADIR)/applications/tam-dump.desktop

uninstall:
	+@$(RUN_SESSION) "tam-dump: uninstall" $(MAKE) --no-print-directory _uninstall

_uninstall:
	@$(RUN_STAGE) "Uninstall tam-dump" rm -f $(DESTDIR)$(BINDIR)/tam-dump $(DESTDIR)$(DATADIR)/applications/tam-dump.desktop

clean:
	+@$(RUN_SESSION) "tam-dump: clean" $(MAKE) --no-print-directory _clean

_clean:
	@$(RUN_STAGE) "Remove build output" rm -rf build

-include $(MAIN_OBJ:.o=.d) $(CORE_OBJS:.o=.d)

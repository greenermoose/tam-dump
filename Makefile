# tam-dump: a pure C17 binary, ELF, and core dump inspector for Tamlinux.
# Links only the installed C system libraries and libtam (static libtam.a).
#
#   make            build build/tam-dump
#   make test       unit tests, CLI tests, and PTY tests
#   make sanitize   the same tests built with ASan and UBSan
#   make install    install to PREFIX (default $HOME/.local)
#   make uninstall  remove what install put there
#   make clean      remove build/

PREFIX ?= $(HOME)/.local
BINDIR ?= $(PREFIX)/bin
B ?= build
PKG_CONFIG ?= pkg-config
VERSION := $(shell tr -d '[:space:]' < VERSION)

LIBTAM_MIN = 0.20.7
export PKG_CONFIG_PATH := $(HOME)/.local/lib/pkgconfig$(if $(PKG_CONFIG_PATH),:$(PKG_CONFIG_PATH))
ifeq ($(filter clean uninstall,$(MAKECMDGOALS)),)
LIBTAM_OK := $(shell $(PKG_CONFIG) --atleast-version=$(LIBTAM_MIN) libtam 2>/dev/null && echo yes)
ifeq ($(LIBTAM_OK),)
$(error tam-dump needs libtam $(LIBTAM_MIN) or later; install it, or add its pkg-config directory to PKG_CONFIG_PATH)
endif
LIBTAM_CFLAGS := $(shell $(PKG_CONFIG) --cflags libtam)
LIBTAM_LIBS := $(shell $(PKG_CONFIG) --libs libtam)
endif

CFLAGS ?= -O2 -g
override CFLAGS += -std=c17 -Wall -Wextra -Wpedantic -Werror -Wshadow -Wvla \
	-D_GNU_SOURCE -D_POSIX_C_SOURCE=200809L -D_FILE_OFFSET_BITS=64 \
	-DTAM_DUMP_VERSION='"$(VERSION)"' \
	-Iinclude $(LIBTAM_CFLAGS) -ffile-prefix-map=$(CURDIR)=. -MMD -MP

CORE_SRCS = src/io.c src/hex.c src/elf.c src/disasm.c src/core.c
CORE_OBJS = $(patsubst src/%.c,$(B)/%.o,$(CORE_SRCS))
MAIN_OBJ = $(B)/main.o
TEST_NAMES = test_hex test_elf test_core
TEST_BINS = $(addprefix $(B)/tests/,$(TEST_NAMES))

.PHONY: all check test sanitize install uninstall clean

all: $(B)/tam-dump

$(B)/%.o: src/%.c VERSION Makefile
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) -c -o $@ $<

$(B)/tam-dump: $(MAIN_OBJ) $(CORE_OBJS)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $(MAIN_OBJ) $(CORE_OBJS) $(LIBTAM_LIBS)

$(B)/tests/%: tests/%.c $(CORE_OBJS)
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $< $(CORE_OBJS) $(LIBTAM_LIBS)

check: $(B)/tam-dump $(TEST_BINS)
	@for t in $(TEST_BINS); do echo "Running $$t"; "$$t" || exit 1; done
	@TAM_DUMP_SANITIZE="$(TAM_DUMP_SANITIZE)" sh tests/cli.sh "$(B)/tam-dump" "$(VERSION)"

test: check

SAN = $(B)/sanitize
sanitize:
	$(MAKE) B=$(SAN) \
		CFLAGS="-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer" \
		LDFLAGS="-fsanitize=address,undefined" \
		TAM_DUMP_SANITIZE=1 check

install: $(B)/tam-dump
	install -Dm755 $(B)/tam-dump $(DESTDIR)$(BINDIR)/tam-dump

uninstall:
	rm -f $(DESTDIR)$(BINDIR)/tam-dump

clean:
	rm -rf build

-include $(MAIN_OBJ:.o=.d) $(CORE_OBJS:.o=.d)

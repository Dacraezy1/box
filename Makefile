# SPDX-License-Identifier: GPL-3.0-or-later

VERSION ?= 0.1.0
PREFIX ?= /usr/local
BINDIR = $(PREFIX)/bin
MANDIR = $(PREFIX)/share/man/man1
DOCDIR = $(PREFIX)/share/doc/box

CC ?= cc
CFLAGS ?= -O2
CFLAGS += -std=c11 -Wall -Wextra -Wpedantic -Wshadow -Wformat=2 -Wconversion -Werror
CPPFLAGS += -D_GNU_SOURCE -DBOX_VERSION=\"$(VERSION)\"

SRC = src/main.c src/ns.c src/fs.c src/cgroup.c src/seccomp.c src/util.c
OBJ = $(SRC:.c=.o)

all: box

box: $(OBJ)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $(OBJ)

%.o: %.c src/box.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ $<

tests/probe: tests/probe.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $<

test: box tests/probe
	BOX=$(CURDIR)/box PROBE=$(CURDIR)/tests/probe sh tests/test_sandbox.sh

static: clean
	$(MAKE) LDFLAGS="-static" box

install: box
	install -d $(DESTDIR)$(BINDIR) $(DESTDIR)$(MANDIR) $(DESTDIR)$(DOCDIR)
	install -m755 box $(DESTDIR)$(BINDIR)/box
	install -m644 man/box.1 $(DESTDIR)$(MANDIR)/box.1
	install -m644 README.md $(DESTDIR)$(DOCDIR)/README.md
	install -m644 LICENSE $(DESTDIR)$(DOCDIR)/LICENSE

clean:
	rm -f box $(OBJ) tests/probe

.PHONY: all test static install clean

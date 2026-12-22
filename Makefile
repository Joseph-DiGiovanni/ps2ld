# ps2ld: a linker for the Emotion Engine of the PlayStation 2.
#
#   make                    build ./ps2ld with the system C compiler
#   make CC=i686-w64-mingw32-gcc EXE=.exe   build ps2ld.exe for Windows
#   make check              run the tests
#   make install PREFIX=/usr/local

CC ?= cc
CFLAGS ?= -O2
WARNINGS = -std=c99 -Wall -Wextra -pedantic
EXE ?=
PREFIX ?= /usr/local
BINDIR ?= $(PREFIX)/bin
PYTHON ?= python3

PROG ?= ps2ld$(EXE)
OBJDIR ?= build/$(notdir $(CC))

SRCS = $(wildcard src/*.c)
HDRS = $(wildcard src/*.h)
OBJS = $(SRCS:src/%.c=$(OBJDIR)/%.o)

all: $(PROG)

$(PROG): $(OBJS)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $(OBJS) $(LIBS)

$(OBJDIR)/%.o: src/%.c $(HDRS) | $(OBJDIR)
	$(CC) $(CFLAGS) $(WARNINGS) -c -o $@ $<

$(OBJDIR):
	mkdir -p $@

# The tests link small objects of their own and compare the results.
check: $(PROG)
	$(PYTHON) tests/run.py --ld $(PROG) --out build/check-results

install: $(PROG)
	mkdir -p $(DESTDIR)$(BINDIR)
	cp $(PROG) $(DESTDIR)$(BINDIR)/ps2ld$(EXE)

clean:
	rm -rf build ps2ld ps2ld.exe

.PHONY: all check install clean


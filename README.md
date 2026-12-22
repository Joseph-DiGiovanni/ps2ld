# ps2ld

A linker for the Emotion Engine, the main processor of the PlayStation 2,
written in C99 with no dependencies beyond the C library.  It reads ELF
objects, archives and linker scripts and writes ELF executables and map
files, with the script language, section placement and messages of the
`ps2ld` linker of SN Systems' ProDG toolchain.

## Building

    make                       # ./ps2ld, with the system C compiler
    make CC=i686-w64-mingw32-gcc EXE=.exe   # ps2ld.exe for Windows

Objects are kept under `build/`, one directory per compiler.

## Installing

    make install PREFIX=/usr/local

installs `PREFIX/bin/ps2ld`.

## Usage

    ps2ld [options] input.o... [-o output.elf] [-T script] [-Map output.map]

`ps2ld -help` lists most options.  The main ones are:

- Output: `-o`, `-Map`, `-r`, `-Ur`, `-s`, `-S`, `-x`,
  `-retain-symbols-file`, `-S-lib`, `-s-lib`, `-comment`, `-sn-full-map`,
  `-sn-force-section`.
- Input: `-T`, `-L`, `-l`, `-Y`, `-R`, `-(` and `-)`, `-defsym`, `-e`, `-u`,
  `-whole-archive`, `@file`.
- Layout: `-G`, `-Ttext`, `-Tdata`, `-Tbss`, `-d`, `-sort-common`,
  `-collect2`, `-sn-no-dtors`.
- Messages: `-warn-common`, `-warn-once`, `-t`, `-v`, `-V`, `-verbose`,
  `-stats`, `-debug`, `-help`.
- Unused code: `-strip-unused`, which leaves out functions that nothing
  refers to, `-strip-unused-data`, which leaves out data as well, and
  `-report-unused`, which lists them in `statcov.txt`;
  `-keep` names a file of symbols to keep.

Options of other linkers that have no effect here are accepted, and those
that need something this linker cannot do are errors.

## Testing

    make check

links the objects of `tests/cases.py` (this needs Python 3).  The output,
map, list of unused functions, messages and exit status must equal those of
`tests/expected`.

## Known differences

- The log of `-debug` lacks the list of source files, the statistics of the tables
  and the traces of the evaluation, and its times vary.
- `-sn-overlays` numbers the sections of overlays from 1, in their contents and in the
  names `.mdebug.NUMBER.ADDRESS`, where the original writes addresses of its memory.
- A layout that never settles is an error, where the original does not end, and so is
  one that takes more than 4194304 passes.
- Internal errors are described in words of this program, and the figures of
  `-verbose` and `-stats` are its own.
- `-help` prints no copyright line.
- A layout at the very end of the address space, or with a section of a negative size,
  may be reported in other words and have other contents.
- Section contents of more than 1723 MB always count as too large for the memory, where
  the limit of the original depends on the system.
- A `.reginfo` section of more than 24 bytes ends in zeros, where the original adds
  unrelated bytes.
- What damaged debugging information refers to outside its section counts as zeros.
- Functions that start before their section or take more than there is of it may be an
  error or give other contents.
- Archives and objects with damaged headers may give other messages and contents.
- Damaged input on which the original crashes or uses memory that it has not written
  may be linked, be an error or give other contents.

## Version

This follows version 2.3.7.513 of `ps2ld`, tag `v2.3.7.513`.  Version
1.0.0.292 is at tag `v1.0.0.292`, whose README lists its own differences.

## Licence

MIT; see `LICENSE`.

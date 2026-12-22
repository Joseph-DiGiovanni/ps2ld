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

The main options are:

- Output: `-o`, `-Map`, `-r`, `-Ur`, `-s`, `-S`, `-x`,
  `-retain-symbols-file`.
- Input: `-T`, `-L`, `-l`, `-Y`, `-R`, `-(` and `-)`, `-defsym`, `-e`, `-u`,
  `-whole-archive`.
- Layout: `-G`, `-Ttext`, `-Tdata`, `-Tbss`, `-d`, `-sort-common`.
- Messages: `-warn-common`, `-warn-once`, `-t`, `-v`, `-V`, `-verbose`,
  `-stats`, `-help`.
- Unused code: `-strip-unused`, which leaves out functions that nothing
  refers to, and `-report-unused`, which lists them in `statcov.txt`.

Options of other linkers that have no effect here are accepted, and those
that need something this linker cannot do are errors.

## Testing

    make check

links the objects of `tests/cases.py` (this needs Python 3).  The output,
map, list of unused functions, messages and exit status must equal those of
`tests/expected`.

## Known differences

- `-debug` is accepted, but no log is written.
- With `-collect2` and several destructors the original may lose the names of the
  symbols that it adds.
- A layout that never settles is an error, where the original does not end, and so is
  one that takes more than 4194304 passes.
- Internal errors are described in words of this program, and the figures of
  `-verbose` and `-stats` are its own.
- `-help` prints no copyright line.
- Section contents that are too large to be in memory may be an error.
- A `.reginfo` section of more than 24 bytes ends in zeros, where the original adds
  unrelated bytes.
- What damaged debugging information refers to outside its section counts as zeros.
- Functions that take more than there is of their section may be an error.
- Sections that a damaged header places outside the file may have other bytes of it.
- Damaged input on which the original crashes or uses memory that it has not written
  may be linked, be an error or give other contents.

## Version

This follows version 1.0.0.292.

## Licence

MIT; see `LICENSE`.

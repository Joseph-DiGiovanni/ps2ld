/* The parts of the ELF format the linker reads and writes.

   Copyright (c) 2026 Joseph DiGiovanni
   SPDX-License-Identifier: MIT */

#ifndef ELF_H
#define ELF_H

#define ET_REL 1
#define ET_EXEC 2
#define EM_NONE 0
#define EM_MIPS 8

#define EHDR_SIZE 52
/* The byte order in the header. */
#define EI_DATA 5
#define ELFDATA2MSB 2
#define PHDR_SIZE 32
#define SHDR_SIZE 40
#define SYM_SIZE 16
#define REL_SIZE 8
#define STAB_SIZE 12
/* The header of the debugging information. */
#define MDEBUG_HEADER_SIZE 96

#define SHT_NULL 0
#define SHT_PROGBITS 1
#define SHT_SYMTAB 2
#define SHT_STRTAB 3
#define SHT_RELA 4
#define SHT_NOBITS 8
#define SHT_REL 9
/* The contents of overlays in the memory of the vector units, and the table
   of them. */
#define SHT_DVP_OVERLAY_TABLE 0x7ffff420
#define SHT_DVP_OVERLAY 0x7ffff421
#define OVERLAY_SIZE 12         /* of an entry of the table */
#define SHT_MIPS_DEBUG 0x70000005
#define SHT_MIPS_REGINFO 0x70000006
#define REGINFO_SIZE 24

#define SHF_WRITE 1
#define SHF_ALLOC 2
#define SHF_EXECINSTR 4
#define SHF_MIPS_GPREL 0x10000000
/* The flags that the output has. */
#define SHF_KNOWN (SHF_WRITE | SHF_ALLOC | SHF_EXECINSTR | SHF_MIPS_GPREL)

#define SHN_UNDEF 0
#define SHN_LORESERVE 0xff00
#define SHN_MIPS_ACOMMON 0xff00
#define SHN_MIPS_SCOMMON 0xff03
#define SHN_MIPS_SUNDEFINED 0xff04
#define SHN_ABS 0xfff1
#define SHN_COMMON 0xfff2

#define STB_LOCAL 0
#define STB_GLOBAL 1
#define STB_WEAK 2

#define STT_NOTYPE 0
#define STT_OBJECT 1
#define STT_FUNC 2
#define STT_SECTION 3
#define STT_FILE 4

#define PT_LOAD 1
#define PF_X 1
#define PF_W 2
#define PF_R 4

/* Types of stabs. */
#define N_FUN 0x24
#define N_SO 0x64
#define N_SOL 0x84
#define N_LBRAC 0xc0
#define N_RBRAC 0xe0

#define R_MIPS_NONE 0
#define R_MIPS_16 1
#define R_MIPS_32 2
#define R_MIPS_REL32 3
#define R_MIPS_26 4
#define R_MIPS_HI16 5
#define R_MIPS_LO16 6
#define R_MIPS_GPREL16 7
#define R_MIPS_LITERAL 8
#define R_MIPS_15_S3 119
#define R_MIPS_DVP_11_PCREL 120
#define R_MIPS_DVP_27_S4 121
#define R_MIPS_DVP_11_S4 122
#define R_MIPS_DVP_U15_S3 123

#endif

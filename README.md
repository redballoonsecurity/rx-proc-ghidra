# rx-proc-ghidra

This Ghidra module adds support for disassembling and decompiling Renesas RX architecture binaries.

## Languages

| Language ID      | Instruction set | Example devices                         |
|------------------|-----------------|-----------------------------------------|
| `RX:LE:32:RXv2`  | RXv1 / RXv2     | RX62T, RX63N, RX65N, RX66T, ...         |
| `RX:LE:32:RXv3`  | RXv3            | RX72N, RX72M, RX66N, RX671, ...         |
| `RX:BE:32:RXv2`  | RXv1 / RXv2, big-endian data | as above, MDE = big endian |
| `RX:BE:32:RXv3`  | RXv3, big-endian data        | as above, MDE = big endian |

RXv3 is a superset of RXv2, so ELF files with `e_machine == EM_RX` (173) are imported as
`RX:LE:32:RXv3` (or `RX:BE:32:RXv3` for big-endian ELF files) by default. Choose the RXv2
variant manually to restrict decoding to RXv2. See [Big-endian data](#big-endian-data-mde--big-endian)
for the `RX:BE` languages.

Source files (`data/languages`):

* `rx62t.slaspec` / `rx62t.sinc` - registers and the RXv1/RXv2 instruction set, including the
  DSP/accumulator instructions (`MULHI`, `MACLO`, `EMACA`, `MSBHI`, `MVFACGU`, `RACL`, ...).
* `rxv3.slaspec` / `rxv3.sinc` - RXv3 additions: the double-precision FPU (`DR0`-`DR15`,
  `DPSW`/`DCMR`/`DECNT`/`DEPC`, `DMOV`, `DADD`..`DDIV`, `DCMPcm`, `DTOI`, `ITOD`, `DPUSHM`, ...),
  three-operand `XOR`, `BFMOV`/`BFMOVZ` and `SAVE`/`RSTR`. `rxv3.slaspec` defines `RXV3` and
  includes `rx62t.slaspec`, which then pulls in `rxv3.sinc`.
* `rx62t_be.slaspec` / `rxv3_be.slaspec` - the same specifications compiled for big-endian data, for the `RX:BE` languages (see [Big-endian data](#big-endian-data-mde--big-endian)).
* `rx.dwarf` / `rxv3.dwarf` - DWARF register mappings (0 = SP, 1-15 = R1-R15, 16 = PC, and for
  RXv3 32-47 = DR0-DR15) used by Ghidra's DWARF importer for function signatures and parameters.

Java sources (`src/main/java`):

* `ghidra/app/plugin/processors/sleigh/RxWordSwapped*.java`, `RxBigEndianLanguageInitializer.java` -
  word-swapped instruction fetch for the `RX:BE` languages (see below).
* `rx/elf/RX_ElfExtension.java` - ELF loading: gives memory blocks the execute permission of their
  section (big-endian builds put `.text`, the vector table and `.rodata` in one RWX segment).
* `rx/analysis/RxVectorTableAnalyzer.java` - *RX Vector Tables* analyzer: creates functions for the
  fixed vector table (reset and exception vectors at `0xFFFFFF80`-`0xFFFFFFFF`) and for the
  relocatable interrupt vector table loaded into `INTB` by the reset code. Enabled by default for
  non-ELF programs (`.mot`, raw binaries), which have no symbols or entry point.
* `rx/analysis/RxBigEndianFetchCheckAnalyzer.java` - *RX Big-Endian Fetch Check*: reports an error on
  `RX:BE` programs if the word-swapped instruction fetch is not active.

Reference: *RX Family RXv3 Instruction Set Architecture User's Manual: Software* (R01US0316EJ).

## Big-endian data (MDE = big endian)

RX instructions are always little-endian; the MDE setting (e.g. GCC `-mbig-endian-data`) only
changes the byte order of data (RX72N hardware manual, section 2.5). The CPU fetches an aligned
32-bit word and consumes its bytes from the least significant one up, while with big-endian data
byte address A is the most significant byte of its word. So in the memory image - what is flashed,
what a debugger shows, the big-endian ELF file - each instruction word appears byte-reversed: the
instruction byte at address A is stored at address A ^ 3.

* Memory is loaded unchanged, for both ELF files and `.mot` / S-record or raw images; the `RX:BE`
  languages fetch instruction bytes through the A ^ 3 mapping. Data is read as plain big-endian, so
  no code/data boundaries are needed and *Export > Original File* reproduces the input.
* The `RX:BE` languages have their own `.sla` files, compiled with `define endian=big`; all instruction tokens are declared `endian=little`, so decoding is the same as for `RX:LE`. SLEIGH fixes the byte offset of register truncations such as `R1:1` when it compiles a `.sla`, so a little-endian `.sla` on the big-endian register file would read and write the high bytes (e.g. in `MOV.B R2,R1`). The accumulator halves `A0LO`/`A0HI` and `A1LO`/`A1HI` are defined per byte order, since register offsets are absolute.
* The listing's byte column shows the stored bytes, like IDA's `rxb` processor: e.g.
  `AC 02 73 FD FD 00 00  MVTC #0x64ac,USP` (decoded from `FD 73 02 AC 64 00 00`).
* Import `.mot` files with the *Motorola Hex* loader and language `RX:BE:32:RXv3`; the
  *RX Vector Tables* analyzer creates the entry points. Big-endian RX ELF files are imported as
  `RX:BE:32:RXv3` automatically.
* Producing `.mot` files with GNU binutils: use `objcopy -I elf32-rx-be-ns -O srec ...`. Without
  `-I elf32-rx-be-ns`, binutils converts the code to fetch order when reading the ELF, and the
  resulting `.mot` does not match the device (and does not disassemble with these languages).
* Ghidra has no supported hook for this kind of instruction fetch, so the extension installs its own
  language class at startup (`RxBigEndianLanguageInitializer`) using Ghidra internals (both the
  11.3.2 and 12.2 layouts are handled). If that
  fails, an error is shown at startup and the *RX Big-Endian Fetch Check* analyzer flags affected
  programs. Instructions restored from a saved program are also re-decoded from program memory
  through Ghidra internals (`PrototypeManager`); if that fails, "Bad Instruction Prototype" errors
  appear in the log when the program is reopened. Re-test the `RX:BE` languages after upgrading
  Ghidra, including saving, closing and reopening a program.
* Emulation (`EmulatorHelper`, `PcodeEmulator`, the Debugger's emulator): emulators decode each
  instruction without program memory, keeping only its own bytes, which is not enough for the
  word-swapped fetch. The `RX:BE` languages therefore name their own disassembler through the
  `customDisassemblerClass` language property (`RxWordSwappedDisassembler`, a public Ghidra
  extension point); it saves the stored 32-bit words each emulated instruction spans, and the
  instruction is decoded from those. This relies on Ghidra loading the class from the extension,
  which it does by default but not with `ghidra.extensions.classpath.restricted=true`.
* Ghidra 11.3.2 only: its native decompiler crashes on newlib's `_svfprintf_r` in a big-endian
  build ("Decompiler process died"); the same function decompiles in Ghidra 12.2 and in an
  equivalent little-endian image on 11.3.2. Instruction decoding is not affected.
* *Patch Instruction* writes the assembled bytes in instruction order; on `RX:BE` programs they have
  to be stored word-swapped instead, so patch bytes manually.

## DWARF notes

* Set *Analysis > DWARF > Default Calling Convention* to `__fastcall` before analyzing (CC-RX and
  GCC). Otherwise Ghidra leaves functions without parameters at an `unknown` calling convention
  (decompiler warning "Unknown calling convention -- yet parameter storage is locked").
* CC-RX: local variables are not imported from the debug info: CC-RX's location lists for locals start
  after the function prologue, and Ghidra's DWARF importer only looks up locals at the function entry
  address. Function names, signatures, parameters, types and globals are imported.

## Building

```
gradle -PGHIDRA_INSTALL_DIR=<ghidra_install_dir>
```

The same sources build for Ghidra 11.3.2 and 12.2. Ghidra only installs an extension built for its
exact version, so build once per Ghidra version, each time pointing `GHIDRA_INSTALL_DIR` at that
install:

```
gradle clean buildExtension -PGHIDRA_INSTALL_DIR=$HOME/ghidra_11.3.2_PUBLIC   # dist/ghidra_11.3.2_PUBLIC_<date>_rx-proc-ghidra.zip
gradle clean buildExtension -PGHIDRA_INSTALL_DIR=$HOME/ghidra_12.2_PUBLIC     # dist/ghidra_12.2_PUBLIC_<date>_rx-proc-ghidra.zip
```

Every build compiles `data/languages/*.slaspec` with the SLEIGH compiler of that Ghidra install
(`compileSleigh` task), so each zip contains `.sla` files built by the version it is for. The
extension zip is written to `dist/`. Tested with Ghidra 11.3.2 (JDK 21) and Ghidra 12.2 (JDK 25),
built with Gradle 9.8. Ghidra 11.3.2 cannot run Java scripts on JDK 25 (`osgi.ee=UNKNOWN` script
errors), so run it on JDK 21.

To compile the SLEIGH alone: `gradle compileSleigh -PGHIDRA_INSTALL_DIR=<ghidra_install_dir>`, or
`<ghidra_install_dir>/support/sleigh data/languages/rxv3.slaspec data/languages/rxv3.sla`.

## Testing

`test/run_tests.sh` compiles the languages and the Java sources into a private staging copy and runs two headless suites. The user's installed extensions are not touched.

* `test/ghidra_scripts/RxVectorTest.java` runs every vector in `test/vectors/*.vec` under each language in `rx62t.ldefs`: the bytes are disassembled, the listing text checked, and the instruction single-stepped in `PcodeEmulator`, comparing registers, flags and memory. For the `RX:BE` languages the code is stored word-swapped, as a big-endian RX holds it. It also checks the register layout, the accumulator halves and the calling conventions. The vector format is documented at the top of the script.
* `test/ghidra_scripts/RxBigEndianTest.java` (only when no vector files are given) checks the `RX:BE` languages end to end on synthetic images: stored code decodes in both variants, including instructions that span word boundaries; the listing and p-code are the same after saving and reopening the program; auto-analysis with the RX analyzers finds the reset and interrupt handlers; and `EmulatorHelper` and `PcodeEmulator` run the reset code.

```
GHIDRA_INSTALL_DIR=<ghidra_install_dir> test/run_tests.sh   # all vectors, all languages, then the RX:BE checks
test/run_tests.sh test/vectors/minmax.vec                   # one file; without GHIDRA_INSTALL_DIR, the Flatpak org.ghidra_sre.Ghidra
```

The run ends with `RXTEST TOTAL pass=<n> fail=<n>`. With the Flatpak, the scratch directory `STAGE` (default `$HOME/rx-proc-test`) must be under `$HOME`. Semantics are checked against the RXv1 software manual (R01US0032EJ) and encodings against binutils `opcodes/rx-decode.opc`. Tested with Ghidra 12.1.3.

## Installation

In Ghidra: *File > Install Extensions > +*, pick the zip from `dist/`, and restart Ghidra. Or unzip it
into `<user settings dir>/Extensions`.

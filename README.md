# Blackfin ADSP IDA Pro Processor Module

just a simple IDA Pro plugin for the Blackfin instruction set. i was interested in [reverse engineering the Leica M8 firmware](https://maisie.ng/blog/image-compression-of-the-leica-m8/) so i got chatgpt to slop something up for this, hopefully this can be of use to somebody else :D

based on [Andreas Schuler’s Blackfin plugin](https://github.com/krater/Blackfin-IDA-Pro-Plugin).

## Features

- Blackfin disassembly, parallel instructions, function detection, graphs and xrefs
- uncompressed BF561 boot streams, both core entry points, zero fill and I/O register names
- pseudocode for branches, loops (including hardware loops), parallel loads/stores and common DSP ops
- automatic stack variable recovery for fixed offsets, e.g. `FP - 0x10` becomes `local_10`.
- double-click a line to jump to the disassembly. press `V` to toggle stack variables.

386 instructions across the M8’s 408 IDA functions still show up as `asm(...)`.

## Install

macOS on Apple Silicon, with IDAPython. i tested 9.3 on the M8 firmware.

1. download the [zip for your version of IDA](https://github.com/rwxmai/Blackfin-ADSP-IDA-Plugin/releases/latest) and quit IDA.
2. copy the contents of `procs`, `loaders`, `cfg` and `plugins` into the matching folders in `~/.idapro/`.
3. restart IDA and open the extracted `BF.bin` as a BF561 boot stream. for raw code, pick `Blackfin` and set the load address.

press `Ctrl+Shift+F5` in a function for pseudocode.

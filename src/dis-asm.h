/*
   IDA Pro Processor Module for Blackfin Instruction Set

   Copyright (C) 2011
   Andreas Schuler <andreas@schulerdev.de>

   Based on parts of libopcodes (Free Software Foundation, Inc.) and
   Simple Python Byte Code Module (Chris Eagle <cseagle@gmail.com>)

   This program is free software; you can redistribute it and/or modify it
   under the terms of the GNU General Public License as published by the Free
   Software Foundation; either version 2 of the License, or (at your option)
   any later version.

   This program is distributed in the hope that it will be useful, but WITHOUT
   ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
   FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for
   more details.

   You should have received a copy of the GNU General Public License along with
   this program; if not, write to the Free Software Foundation, Inc., 59 Temple
   Place, Suite 330, Boston, MA 02111-1307 USA
*/


#pragma once
#include "bfin.h"

// One instance per instruction, shared by all slots in a parallel packet.
struct disassemble_info
{
  char *str = nullptr;
  ea_t caddr = BADADDR;
  blackfin_instructions itype = i_other;
  bool invalid = false;
  bool parallel = false;

  void set_target(ea_t pc, uint32_t displacement, unsigned bits)
  {
    caddr = uint32_t(pc + bfin_sign_extend(displacement, bits) * 2);
  }
};

int disasm_insn_bfin(bfd_vma pc, disassemble_info *outf);

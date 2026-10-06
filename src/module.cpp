// Modern IDA integration for Andreas Schuler's Blackfin decoder.
// GPL-2.0-or-later; see ../LICENSE.
#include "blackfin.h"
#include "dis-asm.h"
#include "registers.inc"

int data_id;
constexpr int r_cs = qnumber(register_names) - 2;
constexpr int r_ds = qnumber(register_names) - 1;

// A literal composed by two adjacent immediate-half instructions is safe to
// annotate, without retaining register values across callbacks or basic blocks.
static ea_t immediate_pair(ea_t ea)
{
  if (ea < 4 || !is_code(get_flags(ea - 4)) || get_item_size(ea - 4) != 4)
    return BADADDR;
  if (has_xref(get_flags(ea))) return BADADDR;
  uint16 lo = get_word(ea - 4), hi = get_word(ea);
  if ((lo & 0xffc0) != 0xe100 || (hi & 0xffc0) != 0xe140 || (lo & 0x3f) != (hi & 0x3f))
    return BADADDR;
  return uint32_t(get_word(ea - 2)) | (uint32_t(get_word(ea + 2)) << 16);
}

struct blackfin_t : procmod_t
{
  ssize_t idaapi on_event(ssize_t event, va_list va) override
  {
    switch (event)
    {
      case processor_t::ev_init:
        inf_set_be(false);
        return 1;
      case processor_t::ev_term:
        clr_module_data(data_id);
        return 1;
      case processor_t::ev_ana_insn:
      {
        insn_t &insn = *va_arg(va, insn_t *);
        disassemble_info d{};
        int size = disasm_insn_bfin(insn.ea, &d);
        if (size == 0) return 0;
        insn.size = size;
        insn.itype = d.itype;
        if (d.caddr != BADADDR)
        {
          insn.Op1.type = o_near;
          insn.Op1.addr = d.caddr;
          insn.Op1.dtype = dt_code;
        }
        return size;
      }
      case processor_t::ev_emu_insn:
      {
        const insn_t &insn = *va_arg(va, const insn_t *);
        // Reuse the operands and instruction class produced by ev_ana_insn.
        if (insn.Op1.type == o_near)
        {
          const cref_t type = insn.itype == i_call ? fl_CF
                            : insn.size == 4 ? fl_JF : fl_JN;
          insn.add_cref(insn.Op1.addr, 0, type);
        }
        if (insn.itype != i_stop && insn.itype != i_jump)
          insn.add_cref(insn.ea + insn.size, 0, fl_F);
        if (insn.size == 4 && insn.itype == i_other)
        {
          const ea_t literal = immediate_pair(insn.ea);
          if (literal != BADADDR && is_mapped(literal))
            insn.add_dref(literal, 0, dr_O);
        }
        return 1;
      }
      case processor_t::ev_out_insn:
      {
        outctx_t &ctx = *va_arg(va, outctx_t *);
        disassemble_info d{};
        char buffer[MAXSTR] = {};
        d.str = buffer;
        if (!disasm_insn_bfin(ctx.insn.ea, &d)) return 0;
        qstring text(buffer);
        if (d.caddr != BADADDR)
        {
          qstring name;
          if (get_colored_name(&name, d.caddr) > 0)
          {
            char number[64];
            qsnprintf(number, sizeof(number), COLSTR("0x%lx", SCOLOR_NUMBER), (unsigned long)d.caddr);
            text.replace(number, name.c_str());
          }
        }
        ctx.out_line(text.c_str());
        ctx.flush_outbuf();
        return 1;
      }
      case processor_t::ev_out_operand:
      {
        outctx_t &ctx = *va_arg(va, outctx_t *);
        const op_t &op = *va_arg(va, const op_t *);
        if (op.type != o_near) return -1;
        if (!ctx.out_name_expr(op, op.addr, BADADDR)) ctx.out_value(op, OOF_ADDR | OOFW_32);
        return 1;
      }
      case processor_t::ev_is_ret_insn:
        return va_arg(va, const insn_t *)->itype == i_stop ? 1 : -1;
      case processor_t::ev_is_call_insn:
        return va_arg(va, const insn_t *)->itype == i_call ? 1 : -1;
      case processor_t::ev_is_indirect_jump:
      {
        const insn_t &insn = *va_arg(va, const insn_t *);
        return insn.itype == i_jump && insn.Op1.type == o_void ? 2 : 1;
      }
      case processor_t::ev_out_header:
      {
        outctx_t &ctx = *va_arg(va, outctx_t *);
        ctx.gen_header(GH_PRINT_ALL);
        return 1;
      }
      case processor_t::ev_out_footer:
      case processor_t::ev_out_segstart:
      case processor_t::ev_out_segend:
        return 1;
    }
    return 0;
  }
};

static ssize_t idaapi notify(void *, int event, va_list)
{
  if (event == processor_t::ev_get_procmod)
    return size_t(SET_MODULE_DATA(blackfin_t));
  return 0;
}

static const asm_t blackfin_asm = [] {
  asm_t a{};
  a.flag = AS_COLON | AS_UDATA | ASH_HEXF3 | ASO_OCTF1;
  a.name = "Blackfin assembler";
  a.cmnt = "//";
  a.ascsep = '"'; a.accsep = '\''; a.esccodes = "\\\"'";
  a.a_ascii = ".ascii"; a.a_byte = ".byte"; a.a_word = ".short";
  a.a_dword = ".long"; a.a_qword = ".quad"; a.a_bss = ".space %s";
  a.a_equ = "="; a.a_align = ".align"; a.a_curip = ".";
  a.lbrace = '('; a.rbrace = ')';
  a.a_mod = "%"; a.a_band = "&"; a.a_bor = "|"; a.a_xor = "^";
  a.a_bnot = "~"; a.a_shl = "<<"; a.a_shr = ">>";
  return a;
}();
static const asm_t *const assemblers[] = { &blackfin_asm, nullptr };
static const char *const short_names[] = { "Blackfin", nullptr };
static const char *const long_names[] = { "Analog Devices Blackfin", nullptr };
static const uchar rts[] = { 0x10, 0x00 };
static const bytes_t returns[] = { {sizeof(rts), rts}, {0, nullptr} };
static const instruc_t instructions[] = {
  {"", 0}, {"RTS", CF_STOP}, {"CALL", CF_CALL},
  {"JUMP", CF_JUMP | CF_STOP}, {"CONDJUMP", CF_JUMP}, {"OTHER", 0}
};

processor_t LPH = {
  IDP_INTERFACE_VERSION, PLFM_BLACKFIN,
  PR_RNAMESOK | PR_DEFSEG32 | PR_USE32 | PRN_HEX,
  0, 8, 8, short_names, long_names, assemblers, notify,
  register_names, qnumber(register_names),
  r_cs, r_ds, 0, r_cs, r_ds,
  nullptr, returns, i_null, i_last, instructions, 0, {0, 7, 15, 0}, i_stop
};

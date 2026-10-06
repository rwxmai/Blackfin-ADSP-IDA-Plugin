"""Run inside IDA 9.x with the native Blackfin processor selected."""
from pathlib import Path
import json
import random
import traceback
import ida_auto
import ida_bytes
import ida_ida
import ida_idp
import ida_lines
import ida_pro
import ida_segment
import ida_ua
import idautils

OUT = Path(__file__).resolve().parent / 'ida-smoke.json'

def main():
    assert ida_ida.inf_get_procname() == 'Blackfin', ida_ida.inf_get_procname()
    seg = ida_segment.segment_t()
    seg.start_ea, seg.end_ea, seg.bitness = 0x1000, 0x3000, 1
    assert ida_segment.add_segm_ex(seg, 'TEST', 'CODE', ida_segment.ADDSEG_NOSREG)
    cases = [
        ('nop', '0000', 2, 'NOP', None),
        ('rts', '1000', 2, 'RTS', None),
        ('rti', '1100', 2, 'RTI', None),
        ('jump_backward', 'ff2f', 2, 'JUMP', -2),
        ('conditional_backward', 'ff13', 2, 'JUMP', -2),
        ('call_forward', '00e30400', 4, 'CALL', 8),
        ('call_backward', 'ffe3feff', 4, 'CALL', -4),
        ('jump_long_backward', 'ffe2feff', 4, 'JUMP.L', -4),
        ('indirect_jump', '5000', 2, 'JUMP', None),
        ('indirect_pc_jump', '8000', 2, 'JUMP', None),
        ('indirect_call', '6000', 2, 'CALL', None),
        ('half_immediate', '09e1c403', 4, 'P1.L', None),
        ('multi_issue', '03c8001800000000', 8, '||', None),
        ('reserved', 'ffff', 0, '', None),
        ('invalid_immediate_flags', 'c0e10000', 0, '', None),
        ('jump_self', '0020', 2, 'JUMP', 0),
        ('loop_unsigned_offsets', '8fe0ff03', 4, 'LSETUP(0x131e, 0x1afe)', None),
    ]
    results = []
    for i, (name, hx, size, fragment, target_delta) in enumerate(cases):
        ea = 0x1100 + i * 0x20
        ida_bytes.del_items(ea, ida_bytes.DELIT_SIMPLE, 0x10)
        ida_bytes.put_bytes(ea, bytes.fromhex(hx))
        insn = ida_ua.insn_t()
        actual = ida_ua.decode_insn(insn, ea)
        assert actual == size, (name, actual, size)
        text = ''
        if size:
            made = ida_ua.create_insn(ea)
            assert made == size, (name, made, size, hex(ida_bytes.get_flags(ea)))
            text = ida_lines.tag_remove(ida_lines.generate_disasm_line(ea, 0) or '')
            assert fragment in text, (name, text)
            if target_delta is not None:
                assert insn.Op1.addr == ea + target_delta, (name, hex(insn.Op1.addr))
            ida_auto.auto_wait()
            refs = [(x.to, x.type) for x in idautils.XrefsFrom(ea)]
            fallthrough = any(t == ea + size and typ == 21 for t, typ in refs)
            stop = name.startswith('jump_') or name in ('rts', 'rti', 'indirect_jump', 'indirect_pc_jump')
            assert fallthrough != stop, (name, refs, stop)
            if target_delta is not None:
                assert any(t == ea + target_delta and typ != 21 for t, typ in refs), (name, refs)
            if name == 'rts': assert ida_idp.is_ret_insn(insn)
            if name.startswith('call_'): assert ida_idp.is_call_insn(insn)
        results.append({'name': name, 'size': actual, 'text': text})
    # A wide opcode at a two-byte loaded boundary must fail, without inventing bytes.
    ida_bytes.put_bytes(0x2ffe, bytes.fromhex('00e1'))
    assert ida_ua.decode_insn(ida_ua.insn_t(), 0x2ffe) == 0
    ida_bytes.put_bytes(0x2ffe, bytes.fromhex('00f8'))
    assert ida_ua.decode_insn(ida_ua.insn_t(), 0x2ffe) == 2
    assert ida_ua.decode_insn(ida_ua.insn_t(), 0x1101) == 0
    # Exercise every possible first halfword, plus random complete instructions.
    insn = ida_ua.insn_t()
    for word in range(65536):
        ida_bytes.put_bytes(0x2000, word.to_bytes(2, 'little') + b'\0' * 6)
        assert ida_ua.decode_insn(insn, 0x2000) in (0, 2, 4, 8)
    rng = random.Random(0xBF561)
    for _ in range(20000):
        ida_bytes.put_bytes(0x2000, rng.randbytes(8))
        assert ida_ua.decode_insn(insn, 0x2000) in (0, 2, 4, 8)
    return {'status': 'passed', 'processor': ida_ida.inf_get_procname(),
            'cases': results, 'prefixes': 65536, 'random_sequences': 20000}

try:
    OUT.write_text(json.dumps(main(), indent=2))
    ida_pro.qexit(0)
except Exception:
    OUT.write_text(traceback.format_exc())
    ida_pro.qexit(1)

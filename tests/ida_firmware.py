"""Check the actual mapped firmware and save analysis evidence."""
from pathlib import Path
import os
import hashlib
import json
import sys
import traceback
import ida_auto
import ida_bytes
import ida_funcs
import ida_ida
import ida_lines
import ida_loader
import ida_name
import ida_pro
import ida_segment
import ida_ua
import idautils
import idc

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'loaders'))
from bf561_ldr import parse_stream

try:
    ida_auto.auto_wait()
    data = Path(os.environ['BF561_IMAGE']).read_bytes()
    blocks = parse_stream(data)
    assert ida_ida.inf_get_procname() == 'Blackfin'
    assert ida_ida.inf_get_app_bitness() == 32
    for b in blocks:
        if b['ignore']: continue
        if b['zero']:
            assert not ida_bytes.is_loaded(b['address'])
        else:
            expected = data[b['offset']:b['offset'] + b['size']]
            assert ida_bytes.get_bytes(b['address'], b['size']) == expected, hex(b['address'])
    entries = {}
    for ea in (0xFFA00000, 0xFF600000):
        insn = ida_ua.insn_t()
        assert ida_ua.decode_insn(insn, ea) == 4
        assert insn.itype == 3 and ida_bytes.is_loaded(insn.Op1.addr)
        entries[hex(ea)] = {'name': ida_name.get_name(ea), 'target': hex(insn.Op1.addr)}
    assert entries['0xffa00000']['target'] == '0xfeb16704'
    assert entries['0xff600000']['target'] == '0xfeb1e0d0'
    # Generate a browseable export of all code IDA has actually recognized.
    lines, instructions, calls = [], 0, 0
    for start in idautils.Segments():
        seg = ida_segment.getseg(start)
        for ea in idautils.Heads(start, seg.end_ea):
            if not ida_bytes.is_code(ida_bytes.get_flags(ea)): continue
            instructions += 1
            text = ida_lines.tag_remove(ida_lines.generate_disasm_line(ea, 0) or '')
            lines.append(f'{ea:08X}  {text}')
            calls += text.startswith('CALL')
    (ROOT / 'tests/firmware-disassembly.txt').write_text('\n'.join(lines) + '\n')
    report = {'status': 'passed', 'processor': ida_ida.inf_get_procname(),
              'sha256': hashlib.sha256(data).hexdigest(), 'boot_blocks': len(blocks),
              'mapped_blocks': sum(not b['ignore'] for b in blocks),
              'entries': entries, 'instructions': instructions, 'calls': calls,
              'functions': len(list(idautils.Functions())),
              'segments': [{'name': ida_segment.get_segm_name(ida_segment.getseg(ea)),
                            'start': hex(ea), 'end': hex(ida_segment.getseg(ea).end_ea)}
                           for ea in idautils.Segments()]}
    (ROOT / 'tests/firmware-check.json').write_text(json.dumps(report, indent=2))
    ida_loader.save_database(idc.get_idb_path(), ida_loader.DBFL_COMP)
    ida_pro.qexit(0)
except Exception:
    (ROOT / 'tests/firmware-check.json').write_text(traceback.format_exc())
    ida_pro.qexit(1)

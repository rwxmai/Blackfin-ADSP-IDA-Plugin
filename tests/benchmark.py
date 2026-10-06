"""Time repeated IDAPython decode passes on an already analyzed M8 database."""
import json
import statistics
import time
from pathlib import Path

import ida_auto
import ida_bytes
import ida_pro
import ida_ua
import idautils
import idc

ida_auto.auto_wait()
addresses = [ea for ea in idautils.Heads() if ida_bytes.is_code(ida_bytes.get_flags(ea))]
insn = ida_ua.insn_t()
times = []
for _ in range(12):
    start = time.perf_counter()
    size = sum(ida_ua.decode_insn(insn, ea) for ea in addresses)
    times.append(1000 * (time.perf_counter() - start))
report = dict(instructions=len(addresses), decoded_bytes=size,
              median_ms=statistics.median(times[1:]), passes_ms=times[1:])
Path(idc.get_idb_path()).with_suffix('.json').write_text(json.dumps(report, indent=2))
ida_pro.qexit(0)

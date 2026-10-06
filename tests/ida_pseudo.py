"""Run with idat on a copy of the analyzed M8 Blackfin database."""
from collections import Counter
import json
from pathlib import Path
import sys
import traceback

import ida_auto
import ida_loader
import ida_pro
import idautils

root = Path(__file__).resolve().parents[1]
out = root / 'build/results'
out.mkdir(parents=True, exist_ok=True)
sys.path.insert(0, str(root / 'plugins'))
import blackfin_pseudo as bf


def main():
    ida_auto.auto_wait()
    plugin = ida_loader.load_plugin('blackfin_pseudo')
    assert plugin, 'IDA failed to load plugin'
    stats, unknown = Counter(), Counter()
    with (out / 'm8.pseudo.txt').open('w') as f:
        for ea in idautils.Functions():
            rows, name, names = bf.read_function(ea)
            lines = bf.decompile(rows, name, names)
            stats['functions'] += 1
            stats['instructions'] += len(rows)
            slots = [line for line in lines if line.kind == "slot"]
            stats["functions_with_slots"] += bool(slots)
            stats["locals"] += sum(" local_" in line.text for line in slots)
            stats["positive_slots"] += sum(" frame_plus_" in line.text for line in slots)
            covered = []
            depth = 0
            for line in lines:
                f.write(f'{line.ea:08X}  {line.text}\n')
                depth += line.text.count('{') - line.text.count('}')
                assert depth >= 0
                if line.kind in ('header', 'brace', 'label', 'gap', 'slot'):
                    continue
                assert line.ea == rows[len(covered)].ea
                covered.append(line.ea)
                if line.kind == 'pair':
                    covered.append(rows[len(covered)].ea)
                if line.kind == 'asm':
                    unknown[rows[len(covered)-1].text] += 1
                stats[line.kind] += 1
            assert depth == 0 and covered == [r.ea for r in rows]
            f.write('\n')
    assert stats['functions'] == 408
    assert stats['instructions'] == 47322
    assert stats['asm'] <= 386
    sample = bf.decompile(*bf.read_function(0xFEB0E85A))
    by_ea = {line.ea: line.text for line in sample if line.kind == 'lifted'}
    assert 'local_10 = u32(R7);' in by_ea[0xFEB0E80A]
    assert 'R6 = local_10;' in by_ea[0xFEB0E824]
    assert 'store16(P4, R3)' in by_ea[0xFEB0E876]
    assert sum(x.kind == 'loop' for x in sample) >= 2
    client = bf.PLUGIN_ENTRY()
    client.init()
    client.show_function(0xFEB0E85A)
    assert client.view and client.view.Count() == len(sample)
    assert client.view.OnKeydown(ord('V'), 0)
    assert all(x.kind != 'slot' for x in client.view.rows)
    assert any('load32(FP - 0x10)' in x.text for x in client.view.rows)
    client.term()
    return dict(stats=stats, viewer='passed', unsupported=unknown.most_common(20))


try:
    (out / 'pseudo.json').write_text(json.dumps(main(), indent=2))
    ida_pro.qexit(0)
except Exception:
    (out / 'pseudo.json').write_text(traceback.format_exc())
    ida_pro.qexit(1)

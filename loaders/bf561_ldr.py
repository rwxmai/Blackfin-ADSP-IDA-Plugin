"""IDA 9.x loader for uncompressed BF561 boot streams, including Leica M8 BF.bin.

Format: Analog Devices EE-314, pp. 3-7:
https://www.analog.com/media/en/technical-documentation/application-notes/ee_314_rev_1.pdf
GPL-2.0-or-later. No code from a firmware image is executed.
"""
import struct

FORMAT = 'Analog Devices BF561 boot stream (dual-core capable)'
MAX_INPUT = 64 * 1024 * 1024


def parse_stream(data):
    if len(data) < 18 or len(data) > MAX_INPUT:
        raise ValueError('Invalid stream length')
    if struct.unpack_from('<I', data)[0] & 0xFFFFF800 != 0xA0000000:
        raise ValueError('Not a BF561 global header')
    pos, image_end, image_index = 4, 4, -1
    blocks, intervals = [], []
    total = 0
    while pos < len(data):
        if pos + 10 > len(data):
            raise ValueError('Truncated block header')
        header = pos
        addr, count, flags = struct.unpack_from('<IIH', data, pos)
        pos += 10
        if flags & ~(0x8000 | 0x1E0 | 0x10 | 0x01):
            raise ValueError('Unsupported init, compressed, or reserved block flags')
        zero, ignore = bool(flags & 1), bool(flags & 0x10)
        size = 0 if zero else count
        if pos + size > len(data):
            raise ValueError('Truncated block payload')
        if header == image_end:
            if flags != 0x10 or count != 4:
                raise ValueError('Expected a DXE byte-count block')
            image_index += 1
            image_end = pos + 4 + struct.unpack_from('<I', data, pos)[0]
            if image_end > len(data) or image_end <= pos + 4:
                raise ValueError('Invalid DXE byte count')
        elif ignore:
            raise ValueError('Unexpected ignored block inside DXE')
        elif not count or addr + count > 0x100000000:
            raise ValueError('Invalid address range')
        else:
            total += count
            if total > MAX_INPUT:
                raise ValueError('Excessive expanded size')
            intervals.append((addr, addr + count))
        if pos + size > image_end:
            raise ValueError('Block crosses DXE boundary')
        if flags & 0x8000 and pos + size != image_end:
            raise ValueError('FINAL flag before DXE boundary')
        blocks.append(dict(header=header, offset=pos, address=addr, size=count,
                           flags=flags, zero=zero, ignore=ignore, image=image_index))
        pos += size
    if pos != image_end or not blocks[-1]['flags'] & 0x8000:
        raise ValueError('Incomplete stream')
    ranges = sorted(intervals)
    if any(end > nxt for (_, end), (nxt, _) in zip(ranges, ranges[1:])):
        raise ValueError('Overlapping blocks require an overlay-aware loader')
    return blocks


def read_stream(li):
    li.seek(0)
    if li.size() > MAX_INPUT:
        raise ValueError('Input too large')
    return li.read(li.size())


def accept_file(li, filename):
    try:
        # IDA probes every input. Avoid reading unrelated binaries in full.
        li.seek(0)
        if li.size() < 18 or li.size() > MAX_INPUT:
            return 0
        if struct.unpack('<I', li.read(4))[0] & 0xFFFFF800 != 0xA0000000:
            return 0
        parse_stream(read_stream(li))
        return {'format': FORMAT, 'processor': 'Blackfin'}
    except (ValueError, struct.error):
        return 0


def load_file(li, neflags, format):
    import ida_bytes
    import ida_entry
    import ida_ida
    import ida_idp
    import ida_name
    import ida_segment
    import idaapi
    from pathlib import Path
    data = read_stream(li)
    blocks = parse_stream(data)  # Validate everything before changing the database.
    ida_idp.set_processor_type('Blackfin', ida_idp.SETPROC_LOADER)
    ida_ida.inf_set_be(False)
    ida_ida.inf_set_app_bitness(32)
    mapped = [b for b in blocks if not b['ignore']]
    # Coalesce adjacent blocks. L2 contains mixed code and data: let entry-point
    # analysis discover instructions, and keep zero-fill sections non-executable.
    groups = []
    for b in sorted(mapped, key=lambda b: b['address']):
        kind = 'CODE' if (0xFEB00000 <= b['address'] < 0xFEB20000 or
                          0xFFA00000 <= b['address'] < 0xFFA14000 or
                          0xFF600000 <= b['address'] < 0xFF614000) else 'DATA'
        if b['zero']:
            kind = 'BSS'
        if groups and groups[-1][1] == b['address'] and groups[-1][2] == kind:
            groups[-1][1] = b['address'] + b['size']
        else:
            groups.append([b['address'], b['address'] + b['size'], kind])
    for start, end, kind in groups:
        seg = ida_segment.segment_t()
        seg.start_ea, seg.end_ea, seg.bitness = start, end, 1
        seg.perm = ida_segment.SEGPERM_READ | ida_segment.SEGPERM_WRITE
        if kind == 'CODE': seg.perm |= ida_segment.SEGPERM_EXEC
        if not ida_segment.add_segm_ex(seg, f'BF_{start:08X}', kind, ida_segment.ADDSEG_NOSREG):
            raise RuntimeError('Cannot create segment')
    for b in mapped:
        addr, n = b['address'], b['size']
        if b['zero']:
            # Reserve zero-fill storage as BSS. Deliberately leave it uninitialized
            # in the database, so it cannot be mistaken for executable NOPs.
            ida_bytes.create_byte(addr, n)
        else:
            if not li.file2base(b['offset'], addr, addr + n, 1):
                raise RuntimeError('Cannot map block payload')
        ida_bytes.set_cmt(addr, f"Boot block at file +0x{b['header']:X}; "
                         f"DXE {b['image']}; flags 0x{b['flags']:04X}" +
                         ('; runtime zero-fill' if b['zero'] else ''), True)
    # Apply the upstream BF561 I/O register names, without claiming register widths.
    cfg = Path(idaapi.get_user_idadir()) / 'cfg' / 'blackfin.cfg'
    if not cfg.exists(): cfg = Path(__file__).resolve().parents[1] / 'cfg' / 'blackfin.cfg'
    if cfg.exists():
        active = False
        ports = []
        for line in cfg.read_text().splitlines():
            if line.startswith('.'):
                active = line.strip() == '.ADSP-BF561'
            parts = line.split()
            if active and len(parts) >= 2 and parts[1].startswith('0x'):
                ports.append((parts[0], int(parts[1], 16)))
        for base, end, name in [(0xFFC00000, 0xFFC10000, 'SMMR'),
                                (0xFFE00000, 0xFFE10000, 'CMMR')]:
            seg = ida_segment.segment_t()
            seg.start_ea, seg.end_ea, seg.bitness = base, end, 1
            seg.perm = ida_segment.SEGPERM_READ | ida_segment.SEGPERM_WRITE
            ida_segment.add_segm_ex(seg, name, 'DATA', ida_segment.ADDSEG_NOSREG)
        for name, addr in ports:
            if ida_segment.getseg(addr):
                ida_name.set_name(addr, name, ida_name.SN_CHECK | ida_name.SN_NOWARN)
    for ordinal, (ea, name) in enumerate([(0xFFA00000, 'core_A_entry'),
                                          (0xFF600000, 'core_B_entry')]):
        if ida_bytes.is_loaded(ea): ida_entry.add_entry(ordinal, ea, name, True)
    for ea in (0xFFA00000, 0xFF600000):
        if ida_bytes.is_loaded(ea):
            ida_ida.inf_set_start_ea(ea)
            ida_ida.inf_set_start_ip(ea)
            break
    idaapi.msg(f'BF561: mapped {len(mapped)} blocks from {1 + max(b["image"] for b in blocks)} DXE images.\n')
    return 1

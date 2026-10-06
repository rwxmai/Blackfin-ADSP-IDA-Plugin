"""Blackfin register-level pseudocode for IDA 9.x. GPL-2.0-or-later."""
import re
from typing import NamedTuple


class Insn(NamedTuple):
    ea: int
    size: int
    text: str
    target: int = None
    entry: bool = False


class Line(NamedTuple):
    ea: int
    text: str
    kind: str = "lifted"


REG = r"(?:R[0-7]|P[0-5]|SP|FP|I[0-3]|M[0-3]|B[0-3]|L[0-3]|L[CTB][01]|RETS|RETI|RETX|RETN|RETE|ASTAT|CC)"
DST = rf"(?:{REG})(?:\.[HL])?"
NUM = r"-?0x[0-9a-fA-F]+"
VAL = rf"(?:{DST}|{NUM})"
MEM = r"([BW]?)\[(--)?(P[0-5]|FP|SP)(?: *([+-]) *(0x[\da-fA-F]+)|(\+\+|--)| \+\+ (P[0-5]|FP|SP))?\]"
LOOP = re.compile(r"LSETUP\((0x[\da-fA-F]+), (0x[\da-fA-F]+)\) (LC[01])(?: = (P[0-5]|SP|FP))?")
HALF = re.compile(r"([RP]\d|FP|SP)\.([LH]) = (0x[\da-fA-F]+)")


def value(s):
    if s.endswith((".L", ".H")):
        return ("lo16" if s.endswith(".L") else "hi16") + f"({s[:-2]})"
    return s


def assign(dst, expr):
    if dst.endswith((".L", ".H")):
        part = "lo16" if dst.endswith(".L") else "hi16"
        return f"{dst[:-2]} = set_{part}({dst[:-2]}, {expr})"
    return f"{dst} = {expr}"


def memory(match, dst=None, src=None, ext=None):
    width, pre, ptr, sign, offset, post, index = match.groups()
    bits = {"B": 8, "W": 16, "": 32}[width]
    step = bits // 8
    if pre and (post or index or offset):
        return None
    addr = ptr
    if offset:
        addr += f" {sign} {offset}"
    if pre:
        addr += f" - {step}"
    ops = []
    if dst:
        if dst == ptr and (pre or post or index):
            return None
        expr = f"load{bits}({addr})"
        if ext == "X":
            expr = f"sign_extend{bits}({expr})"
        elif bits < 32 and not ext and "." not in dst:
            return None
        ops.append(assign(dst, expr))
    else:
        ops.append(f"store{bits}({addr}, {value(src)})")
    if index:
        ops.append(f"{ptr} = {ptr} + {index}")
    elif pre or post:
        op = "-" if pre or post == "--" else "+"
        ops.append(f"{ptr} = {ptr} {op} {step}")
    return ops


def lift(s):
    """Return simultaneous operations, or None for an unmodeled instruction."""
    s = s.replace(" + -0x", " - 0x")
    m = re.fullmatch(r"(CLI|STI) (R[0-7])", s)
    if m:
        return [f"{m[2]} = disable_interrupts()" if m[1] == "CLI"
                else f"restore_interrupts({m[2]})"]
    m = re.fullmatch(r"(R[0-7]) = (MIN|MAX) \((R[0-7]), (R[0-7])\)", s)
    if m:
        return [f"{m[1]} = {m[2].lower()}(s32({m[3]}), s32({m[4]}))"]
    m = re.fullmatch(r"(R[0-7]) = ([-~])(R[0-7])", s)
    if m:
        return [f"{m[1]} = {m[2]}{m[3]}"]
    m = re.fullmatch(rf"({REG}) = ({REG}) \+ \(({REG}) << ({NUM})\)", s)
    if m:
        return [f"{m[1]} = {m[2]} + ({m[3]} << {m[4]})"]
    m = re.fullmatch(r"(R[0-7]) = (R[0-7]\.[LH]) \* (R[0-7]\.[LH]) \(FU\)", s)
    if m:
        return [f"{m[1]} = mul_fu32({value(m[2])}, {value(m[3])})"]
    m = re.fullmatch(r"(R[0-7]) = (R[0-7])\.B \(([XZ])\)", s)
    if m:
        expr = f"lo8({m[2]})"
        return [assign(m[1], f"sign_extend8({expr})" if m[3] == "X" else expr)]
    m = re.fullmatch(rf"(R[0-7]) = ROT (R[0-7]) BY ({NUM}|R[0-7]\.L)", s)
    if m:
        if m[3] == "0x0":
            return [assign(m[1], m[2])]
        return [f"({m[1]}, CC) = rotate_through_cc({m[2]}, CC, {value(m[3])})"]
    m = re.fullmatch(rf"({REG}) = \(({REG}) \+ ({REG})\) << ({NUM})", s)
    if m:
        return [f"{m[1]} = ({m[2]} + {m[3]}) << {m[4]}"]
    m = re.fullmatch(r"(R[0-7]) = (R[0-7]) ([+-]) (R[0-7]), (R[0-7]) = (R[0-7]) ([+-]) (R[0-7]) \((NS|S)\)", s)
    if m:
        ops = [f"{m[k+1]} {m[k+2]} {m[k+3]}" for k in (1, 5)]
        if m[9] == "S":
            ops = [f"sat32({expr})" for expr in ops]
        return [assign(m[1], ops[0]), assign(m[5], ops[1])]
    if s == "A1 = A0 = 0":
        return ["A1 = 0", "A0 = 0"]
    m = re.fullmatch(r"(?:(R[0-7]) = \()?(A[01]) ([+-]?=) (R[0-7]\.[LH]) \* (R[0-7]\.[LH])(\)?) \(IS\)", s)
    if m and bool(m[1]) == bool(m[6]):
        product = f"s16({value(m[4])}) * s16({value(m[5])})"
        expr = product if m[3] == "=" else f"sat40({m[2]} {m[3][0]} {product})"
        ops = [assign(m[2], expr)]
        if m[1]:
            ops.append(assign(m[1], f"extract_is32({expr})"))
        return ops
    if s in ("NOP", "MNOP"):
        return []
    if s in ("RTS", "RTI", "RTX", "RTN", "RTE", "UNLINK", "SSYNC", "CSYNC"):
        return [{"RTS": "return", "UNLINK": "leave_frame()"}.get(s, s.lower() + "()")]
    m = re.fullmatch(r"LINK (0x[\da-fA-F]+)", s)
    if m:
        return [f"enter_frame({m[1]})"]
    m = re.fullmatch(r"\[--SP\] = \(([RP0-7:, ]+)\)|\(([RP0-7:, ]+)\) = \[SP\+\+\]", s)
    if m:
        return [f'{"push_regs" if m[1] else "pop_regs"}("{m[1] or m[2]}")']
    m = re.fullmatch(rf"IF (!?CC) ({REG}) = ({REG})", s)
    if m:
        return [f"if ({m[1]}) {m[2]} = {m[3]}"]
    m = re.fullmatch(rf"CC = \(({VAL}) (==|<|<=) ({VAL})( \(IU\))?\)", s)
    if m:
        a, op, b, unsigned = m.groups()
        cast = "u32" if unsigned else "s32"
        expr = f"{a} == {b}" if op == "==" else f"{cast}({a}) {op} {cast}({b})"
        return ["CC = " + expr]
    m = re.fullmatch(rf"CC = (!?)BITTST \(({REG}), ({NUM})\)", s)
    if m:
        return [f"CC = {m[1]}bit({m[2]}, {m[3]})"]
    m = re.fullmatch(rf"BIT(SET|CLR|TGL) \(({REG}), ({NUM})\)", s)
    if m:
        op = {"CLR": "& ~", "SET": "| ", "TGL": "^ "}[m[1]]
        return [f"{m[2]} = {m[2]} {op}(1u << {m[3]})"]
    m = re.fullmatch(rf"({DST}) = (.+?)(?: \(([XZ])\))?", s)
    if m:
        dst, rhs, ext = m.groups()
        mem = re.fullmatch(MEM, rhs)
        if mem:
            return memory(mem, dst=dst, ext=ext)
        if re.fullmatch(VAL, rhs):
            expr = value(rhs)
            if ext and rhs.endswith((".L", ".H")):
                expr = f"sign_extend16({expr})" if ext == "X" else expr
            elif ext and not re.fullmatch(NUM, rhs):
                return None
            return [assign(dst, expr)]
        if ext:
            return None
        if rhs == "!CC":
            return [assign(dst, "!CC")]
        binary = re.fullmatch(rf"({VAL}) (\+|-|\*|&|\||\^|>>>|>>|<<) ({VAL})(?: \((S|NS|IS)\))?", rhs)
        if binary:
            a, op, b, mode = binary.groups()
            bits = 16 if "." in a else 32
            a, b = value(a), value(b)
            if mode == "IS" and op == "*":
                return [assign(dst, f"s16({a}) * s16({b})")]
            if mode == "IS" or (op == "*" and bits == 16):
                return None
            if op in (">>", ">>>"):
                a = f'{"s" if op == ">>>" else "u"}{bits}({a})'
                op = ">>"
            expr = f"{a} {op} {b}"
            if mode == "S":
                if op not in ("+", "-"):
                    return None
                expr = f"sat{bits}({expr})"
            return [assign(dst, expr)]
        pack = re.fullmatch(rf"PACK \(({DST}), ({DST})\)", rhs)
        if pack:
            return [assign(dst, f"pack16({value(pack[1])}, {value(pack[2])})")]
    m = re.fullmatch(rf"(.+?) = ({DST})", s)
    if m:
        mem = re.fullmatch(MEM, m[1])
        if mem:
            return memory(mem, src=m[2])
    m = re.fullmatch(rf"({REG}) (\+|-|>>>|>>|<<|\*)= ({VAL})", s)
    if m:
        return lift(f"{m[1]} = {m[1]} {m[2]} {m[3]}")
    return None


def packet(s):
    groups = [lift(slot) for slot in s.split(" || ")]
    if any(g is None for g in groups):
        return None
    ops = [op for group in groups for op in group]
    if len(ops) > 1:
        return "parallel { " + "; ".join(ops) + "; }"
    return (ops[0] if ops else "nop()") + ";"


def label(ea):
    return f"loc_{ea:08X}"


FRAME_ACCESS = re.compile(
    r"(?P<op>load|store)(?P<bits>8|16|32)\(FP (?P<sign>[+-]) (?P<offset>0x[\da-fA-F]+)"
    r"(?:, (?P<src>[^;]+?)(?=\);))?\)"
)


def frame_state(rows, link):
    """Propagate linked/unlinked state along both branch edges and hardware loops."""
    from collections import defaultdict
    known = {r.ea: r for r in rows}
    backedges = defaultdict(list)
    for r in rows:
        m = LOOP.fullmatch(r.text)
        if m:
            backedges[int(m[2], 16)].append(int(m[1], 16))
    states = defaultdict(set)
    work = [(rows[0].ea, False)]
    while work:
        pc, active = work.pop()
        if pc not in known or active in states[pc]:
            continue
        states[pc].add(active)
        r = known[pc]
        if pc == link:
            active = True
        elif r.text == "UNLINK":
            active = False
        if r.target is not None and not r.text.startswith("CALL "):
            work.append((r.target, active))
        if not r.text.startswith(("JUMP", "RT")):
            work.append((pc + r.size, active))
        work.extend((dest, active) for dest in backedges[pc])
    return states


def recover_slots(rows, lines):
    """Alias nonoverlapping fixed storage. Never infer a source type or ABI argument."""
    links = [r for r in rows if r.text.startswith("LINK ")]
    if len(links) != 1 or not re.fullmatch(r"LINK 0x[\da-fA-F]+", links[0].text):
        return lines
    link = links[0]
    size = int(link.text.split()[1], 16)
    accesses = {}
    for line in lines:
        if line.kind in ("header", "label", "brace") or "FP" not in line.text:
            continue
        matches = list(FRAME_ACCESS.finditer(line.text))
        # Unknown frame writes, escaped pointers or unmodeled memory may alias.
        if line.kind == "asm" or re.search(r"\bFP\b", FRAME_ACCESS.sub("", line.text)):
            return lines
        for m in matches:
            if m["src"] == "FP":
                return lines
            offset = int(m["sign"] + m["offset"], 16)
            accesses.setdefault((offset, int(m["bits"])), set()).add(line.ea)
    if not accesses:
        return lines
    states = frame_state(rows, link.ea)
    aliases = {}
    declarations = []
    for (off, bits), pcs in sorted(accesses.items()):
        end = off + bits//8
        if not (-size <= off < end <= 0 or off >= 8):
            continue
        if any(states[pc] != {True} for pc in pcs):
            continue
        if any((o, b) != (off, bits) and off < o+b//8 and o < end for o, b in accesses):
            continue
        name = f"local_{-off:X}" if off < 0 else f"frame_plus_{off:X}"
        aliases[off, bits] = name
        sign = "-" if off < 0 else "+"
        declarations.append(Line(link.ea, f"    u{bits} {name};  // FP {sign} 0x{abs(off):x}", "slot"))

    def rewrite(m):
        key = int(m["sign"] + m["offset"], 16), int(m["bits"])
        if key not in aliases:
            return m[0]
        if m["op"] == "load":
            return aliases[key]
        return f'{aliases[key]} = u{key[1]}({m["src"]})'

    return [lines[0], *declarations, *(
        line._replace(text=FRAME_ACCESS.sub(rewrite, line.text))
        if line.kind == "lifted" else line for line in lines[1:]
    )]


def decompile(rows, name, names=None, recover=True):
    """Structure single-entry regions. Preserve irregular and external transfers."""
    names = names or {}
    index = {r.ea: i for i, r in enumerate(rows)}
    targets = {r.target for r in rows if r.target is not None}
    boundaries = {r.ea for r in rows if r.entry} | targets
    loops = {}
    for r in rows:
        m = LOOP.fullmatch(r.text)
        if m:
            start, end = int(m[1], 16), int(m[2], 16)
            boundaries.update((start, end))
            loops[r.ea] = (start, end, m[3], m[4])
    loop_ends = {l[1] for l in loops.values()}
    # Recover simple backward conditional branches with one entry and one exit.
    back = {}
    for end, r in enumerate(rows):
        first = index.get(r.target, -1)
        m = re.match(r"IF (!?CC) JUMP ", r.text)
        if not m or not 0 <= first < end or end-first > 64:
            continue
        if any(x.ea in loops or x.ea in loop_ends or x.target is not None
               or x.text.startswith(("JUMP", "RT")) or x.ea + x.size != rows[k+1].ea
               or (k != first and x.ea in boundaries)
               for k, x in enumerate(rows[first:end], first)):
            continue
        if r.ea not in boundaries:
            back[first] = (end, m[1])
    tails = {}
    # Do not fuse through branch destinations, loop ends or chunk boundaries.
    lines = [Line(rows[0].ea, f"function {name}() {{", "header")]
    closing = {}
    indent = 1
    i = 0
    while i < len(rows):
        r = rows[i]
        ea, s, target = r.ea, r.text, r.target
        for end in closing.pop(i, []):
            indent -= 1
            lines.append(Line(ea, "    " * indent + end, "brace"))
        if i and rows[i-1].ea + rows[i-1].size != ea:
            lines.append(Line(ea, "    // noncontiguous code", "gap"))
        if ea in targets or (r.entry and i):
            lines.append(Line(ea, f"  {label(ea)}:", "label"))
        if i in back and not any(i < stop <= back[i][0] for stop in closing):
            end, test = back[i]
            tails[end] = test
            lines.append(Line(ea, "    " * indent + "do {", "brace"))
            indent += 1
        if i in tails:
            indent -= 1
            lines.append(Line(ea, "    " * indent + "} while (" + tails[i] + ");", "while"))
            i += 1
            continue
        prefix = "    " * indent
        kind = "lifted"
        out = None
        nxt = rows[i+1] if i+1 < len(rows) else None
        half = HALF.fullmatch(s)
        if half and nxt and nxt.ea == ea+r.size and nxt.ea not in boundaries and ea not in loop_ends:
            other = HALF.fullmatch(nxt.text)
            if other and other[1] == half[1] and half[2] != other[2]:
                parts = {x[2]: int(x[3], 16) for x in (half, other)}
                out = f"{half[1]} = 0x{(parts['H'] << 16) | parts['L']:08X};"
                kind = "pair"
                i += 1
        if ea in loops:
            start, end, counter, initial = loops[ea]
            a, b = index.get(start), index.get(end)
            init = f"{counter} = {initial}; " if initial else ""
            # Inclusive last instruction. A loop intrinsic retains hardware
            # counter semantics without assuming a C zero-trip condition.
            if (a == i+1 and b is not None and b >= a and
                    all(rows[k].ea+rows[k].size == rows[k+1].ea for k in range(i,b))
                    and not any(i < stop <= b for stop in closing)
                    and not any(x.ea in targets or x.entry for x in rows[a:b+1])):
                out = init + f"hardware_loop ({counter}) {{"
                closing.setdefault(b+1, []).append("}")
                indent += 1
                kind = "loop"
            else:
                out = init + f"setup_loop({counter}, 0x{start:X}, 0x{end:X});"
                kind = "setup"
        elif target is not None:
            if s.startswith("CALL "):
                out = names.get(target) or f"sub_{target:08X}"
                out += "();"
            else:
                dest = f"goto {label(target)};" if target in index else f"jump_to(0x{target:X});"
                cond = re.match(r"IF (!?CC) JUMP ", s)
                if cond:
                    j = index.get(target, -1)
                    if (i+1 < j <= i+65 and not any(i < stop < j for stop in closing)
                            and all(x.ea not in boundaries and x.target is None
                                    and x.ea not in loops and not x.text.startswith(("JUMP", "RT"))
                                    for x in rows[i+1:j])
                            and all(rows[k].ea + rows[k].size == rows[k+1].ea for k in range(i,j))):
                        out = "if (" + ("CC" if cond[1] == "!CC" else "!CC") + ") {"
                        closing.setdefault(j, []).append("}")
                        indent += 1
                        kind = "if"
                    else:
                        out = f"if ({cond[1]}) {dest}"
                elif s.startswith("JUMP"):
                    out = dest
        elif not out:
            indirect = re.fullmatch(r"(CALL|JUMP) \((PC \+ )?(P[0-5]|SP|FP)\)", s)
            if indirect:
                addr = (f"0x{ea:X} + " if indirect[2] else "") + indirect[3]
                out = ("call_at" if indirect[1] == "CALL" else "jump_to") + f"({addr});"
            else:
                out = packet(s)
        if out is None:
            out = 'asm("' + s.replace('\\', '\\\\').replace('"', '\\"') + '");'
            kind = "asm"
        lines.append(Line(ea, prefix + out, kind))
        i += 1
    for end in closing.pop(len(rows), []):
        indent -= 1
        lines.append(Line(rows[-1].ea, "    " * indent + end, "brace"))
    lines.append(Line(rows[-1].ea, "}", "brace"))
    # Only unresolved local gotos need labels.
    used = {m[1] for line in lines if line.kind == "lifted"
            for m in re.finditer(r"goto (loc_[0-9A-F]+);", line.text)}
    lines = [line for line in lines if line.kind != "label" or label(line.ea) in used]
    return recover_slots(rows, lines) if recover else lines


def read_function(ea):
    import ida_bytes
    import ida_funcs
    import ida_ida
    import ida_lines
    import ida_ua
    import idautils

    if ida_ida.inf_get_procname() != "Blackfin":
        raise ValueError("Select a Blackfin database.")
    func = ida_funcs.get_func(ea)
    if not func:
        raise ValueError("Place the cursor inside a defined function.")
    start = func.start_ea
    rows, names = [], {}
    for pc in idautils.FuncItems(start):
        flags = ida_bytes.get_flags(pc)
        if not ida_bytes.is_code(flags):
            continue
        insn = ida_ua.insn_t()
        size = ida_ua.decode_insn(insn, pc)
        text = ida_lines.tag_remove(ida_lines.generate_disasm_line(pc, 0) or "")
        text = text.partition(";")[0].strip()
        target = insn.Op1.addr if size and insn.Op1.type == ida_ua.o_near else None
        if target is not None and text.startswith("CALL "):
            names[target] = ida_funcs.get_func_name(target)
        rows.append(Insn(pc, size, text or "<undecodable>", target, ida_bytes.has_xref(flags)))
    if not rows:
        raise ValueError("No decoded instructions in this function.")
    return rows, ida_funcs.get_func_name(start) or f"sub_{start:08X}", names


def PLUGIN_ENTRY():
    import ida_idaapi
    import ida_kernwin as ui

    class Viewer(ui.simplecustviewer_t):
        def OnKeydown(self, key, shift):
            if key in (ord("V"), ord("v")):
                self.owner.recover = not self.owner.recover
                self.owner.show_function(self.owner.current)
                return True
            return False

        def OnDblClick(self, shift):
            n = self.GetLineNo()
            return bool(0 <= n < len(self.rows) and ui.jumpto(self.rows[n].ea))

        def OnClose(self):
            self.owner.view = None

    class BlackfinPseudoPlugin(ida_idaapi.plugin_t):
        flags = ida_idaapi.PLUGIN_PROC
        wanted_name = "Blackfin pseudocode"
        wanted_hotkey = "Ctrl-Shift-F5"
        comment = "Display register-level Blackfin pseudocode"
        help = "Double-click a line to go to its source instruction."
        view = None
        recover = True

        def init(self):
            import ida_ida
            return (ida_idaapi.PLUGIN_KEEP if ida_ida.inf_get_procname() == "Blackfin"
                    else ida_idaapi.PLUGIN_SKIP)

        def run(self, arg):
            self.show_function(ui.get_screen_ea())

        def show_function(self, ea):
            try:
                lines = decompile(*read_function(ea), recover=self.recover)
                self.current = ea
            except ValueError as exc:
                ui.warning(str(exc))
                return
            if self.view is None:
                view = Viewer()
                view.owner = self
                if not view.Create("Blackfin pseudocode"):
                    ui.warning("Unable to open Blackfin pseudocode.")
                    return
                self.view = view
            view = self.view
            view.ClearLines()
            view.rows = lines
            for line in lines:
                view.AddLine(f"{line.ea:08X}  {line.text}")
            view.Show()
            view.Jump(min(range(len(lines)), key=lambda n: abs(lines[n].ea - ea)))
            view.Refresh()

        def term(self):
            if self.view:
                self.view.Close()
                self.view = None

    return BlackfinPseudoPlugin()

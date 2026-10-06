"""Standalone regression tests. No SDK, IDA installation or firmware required."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "plugins"))
from blackfin_pseudo import Insn, decompile, packet


def render(*items, recover=True):
    rows = [Insn(i*2, 2, item) if isinstance(item, str) else item
            for i, item in enumerate(items)]
    return "\n".join(line.text for line in decompile(rows, "example", recover=recover))


class PseudoTests(unittest.TestCase):
    def test_pair(self):
        pair = ("P1.L = 0x3c4", "P1.H = 0xff80")
        self.assertIn("P1 = 0xFF8003C4;", render(*pair))
        self.assertNotIn("0xFF8003C4", render(*pair, Insn(4, 2, "JUMP loc", 2)))

    def test_signed(self):
        self.assertEqual(packet("R2 = B[P0] (X)"), "R2 = sign_extend8(load8(P0));")
        self.assertEqual(packet("R2 = B[P0] (Z)"), "R2 = load8(P0);")
        self.assertEqual(packet("R1 >>>= 0x1"), "R1 = s32(R1) >> 0x1;")

    def test_parallel(self):
        self.assertEqual(packet("R3 = R4 >> 0x2 || W[P4++] = R3 || NOP"),
                         "parallel { R3 = u32(R4) >> 0x2; store16(P4, R3); P4 = P4 + 2; }")
        self.assertIsNone(packet("unknown || R1 = [P1++] || NOP"))

    def test_branch(self):
        self.assertIn("if (!CC) {", render(Insn(0, 2, "IF CC JUMP next", 4), "NOP", "RTS"))
        self.assertIn("} while (CC);", render("NOP", Insn(2, 2, "IF CC JUMP top", 0)))
        self.assertIn("jump_to(0x80)", render(Insn(0, 2, "JUMP external", 128)))

    def test_nested_loop(self):
        out = render("LSETUP(0x2, 0x6) LC0 = P1", "LSETUP(0x4, 0x4) LC1",
                     "R1 = R2", "R3 = R4", "RTS")
        self.assertEqual(out.count("hardware_loop"), 2)
        self.assertIn("R1 = R2;\n        }\n        R3 = R4;", out)

    def test_slots(self):
        items = ("LINK 0x10", "[FP -0x4] = R1", "R2 = [FP -0x4]",
                 "R3 = W[FP + 0x8] (X)", "UNLINK", "RTS")
        out = render(*items)
        self.assertIn("local_4 = u32(R1);", out)
        self.assertIn("R2 = local_4;", out)
        self.assertIn("sign_extend16(frame_plus_8)", out)
        self.assertNotIn("local_", render(*items, recover=False))

    def test_ambiguous_slot(self):
        for extra in ("R0 = W[FP -0x2] (Z)", "P1 = FP", "FP = SP",
                      "UNLINK", "UNKNOWN [FP -0x4]"):
            self.assertNotIn("local_", render("LINK 0x4", extra, "R2 = [FP -0x4]"))
        self.assertNotIn("local_", render("LINK 0x4", "R0 = [FP -0x8]"))
        self.assertNotIn("local_", render(Insn(0, 2, "IF CC JUMP skip", 4),
                                           "LINK 0x8", "R0 = [FP -0x4]"))


if __name__ == "__main__":
    unittest.main()

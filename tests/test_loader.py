"""Pure-Python validation of the boot stream, before invoking the IDA loader."""
from pathlib import Path
import os
import importlib.util
import struct
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('bf561_ldr', ROOT / 'loaders/bf561_ldr.py')
loader = importlib.util.module_from_spec(spec)
spec.loader.exec_module(loader)

def stream(payload=b'\0\0', address=0xFFA00000):
    block = struct.pack('<IIH', address, len(payload), 0x8000) + payload
    return struct.pack('<IIIHI', 0xA0000000, 0, 4, 0x10, len(block)) + block


class StreamTests(unittest.TestCase):
    def test_minimal(self):
        blocks = loader.parse_stream(stream())
        self.assertEqual(len(blocks), 2)
        self.assertEqual(blocks[-1]['address'], 0xFFA00000)

    def test_invalid_ranges_and_lengths(self):
        for data in (stream()[:-1], stream() + b'X', stream(b''), stream(address=0xFFFFFFFF)):
            with self.assertRaises(ValueError):
                loader.parse_stream(data)


@unittest.skipUnless(os.environ.get('BF561_IMAGE'), 'Set BF561_IMAGE for M8 tests')
class LoaderTests(unittest.TestCase):
    def setUp(self):
        self.data = Path(os.environ['BF561_IMAGE']).read_bytes()

    def test_real_firmware(self):
        b = loader.parse_stream(self.data)
        self.assertEqual(len(b), 45)
        self.assertEqual(sum(x['ignore'] for x in b), 2)
        self.assertEqual(max(x['image'] for x in b), 1)
        self.assertEqual(sum(x['zero'] for x in b), 20)
        self.assertEqual(b[-1]['offset'] + b[-1]['size'], len(self.data))

    def test_reject_truncation_and_bad_lengths(self):
        for data in (self.data[:3], self.data[:17], self.data[:-1], self.data + b'\0'):
            with self.assertRaises(ValueError): loader.parse_stream(data)
        for offset, value in ((0, 0), (14, 0xFFFFFFFF), (22, 0xFFFFFFFF)):
            data = bytearray(self.data)
            struct.pack_into('<I', data, offset, value)
            with self.assertRaises(ValueError): loader.parse_stream(data)

    def test_reject_unsupported_and_overlapping(self):
        data = bytearray(self.data)
        struct.pack_into('<H', data, 26, 8)
        with self.assertRaises(ValueError): loader.parse_stream(data)
        data = bytearray(self.data)
        struct.pack_into('<I', data, 0x54B8, 0xFEB0E500)
        with self.assertRaises(ValueError): loader.parse_stream(data)

if __name__ == '__main__': unittest.main()

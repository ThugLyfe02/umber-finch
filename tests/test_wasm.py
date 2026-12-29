import hashlib
import random
import unittest

from umber_finch.wasm import inspect, unsigned_leb

HEADER = b"\x00asm\x01\x00\x00\x00"


def section(kind, payload):
    return bytes((kind, len(payload))) + payload


class WasmTests(unittest.TestCase):
    def test_empty_valid(self):
        self.assertEqual(inspect(HEADER)["sections"], [])

    def test_structure(self):
        # One empty function, with a type, function and code section.
        module = HEADER + section(1, b"\x01\x60\x00\x00") + section(3, b"\x01\x00") + section(10, b"\x01\x02\x00\x0b")
        result = inspect(module)
        self.assertEqual(result["declared_counts"]["code"], 1)
        self.assertEqual(result["sha256"], hashlib.sha256(module).hexdigest())

    def test_custom_redaction(self):
        result = inspect(HEADER + section(0, b"\x06secret"))
        self.assertNotIn("secret", str(result))

    def test_truncation(self):
        with self.assertRaises(ValueError):
            inspect(HEADER + b"\x01\x02\x00")

    def test_duplicate(self):
        with self.assertRaises(ValueError):
            inspect(HEADER + section(1, b"\x00") * 2)

    def test_out_of_order(self):
        with self.assertRaises(ValueError):
            inspect(HEADER + section(7, b"\x00") + section(1, b"\x00"))

    def test_invalid_vector(self):
        with self.assertRaises(ValueError):
            inspect(HEADER + section(1, b"\x02\x00"))

    def test_overflow(self):
        with self.assertRaises(ValueError):
            unsigned_leb(b"\xff" * 5, 0, 5)

    def test_function_code_mismatch(self):
        with self.assertRaises(ValueError):
            inspect(HEADER + section(3, b"\x01\x00"))

    def test_data_count_order(self):
        self.assertEqual(inspect(HEADER + section(12, b"\x00") + section(10, b"\x00"))["declared_counts"]["data_count"], 0)

    def test_random_framing(self):
        rng = random.Random(42)
        for _ in range(500):
            data = HEADER + bytes(rng.randrange(256) for _ in range(rng.randrange(80)))
            try:
                result = inspect(data)
            except ValueError:
                continue
            self.assertEqual(result["bytes"], len(data))

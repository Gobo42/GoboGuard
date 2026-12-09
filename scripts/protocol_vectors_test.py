#!/usr/bin/env python3
import sys
sys.dont_write_bytecode = True
import copy
import subprocess
import unittest
from unittest import mock

import protocol_vectors as protocol


class TranscriptTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.transcript = protocol.vectors()

    def test_independent_transcript_and_frame_authentication(self):
        protocol.check_transcript(self.transcript)

    def test_authenticated_nonzero_padding_rejected(self):
        frame = protocol.frame
        for target in (3, 4):
            def nonzero(kind, payload, padding=b"", counter=0):
                if kind == target:
                    padding = bytes([1]) * len(padding)
                return frame(kind, payload, padding, counter)

            with self.subTest(kind=target), mock.patch.object(protocol, "frame", side_effect=nonzero):
                data = protocol.vectors()
                with self.assertRaisesRegex(AssertionError, "invalid frame padding"):
                    protocol.check_transcript(data)

    def test_optimized_python_is_rejected(self):
        result = subprocess.run([sys.executable, "-O", protocol.__file__], capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("protocol checks require Python without -O", result.stderr)

    def test_truncation_and_tampering_rejected_on_every_flight(self):
        for name in ("admission", "server_hello", "client_finish", "server_ready"):
            for truncate in (False, True):
                with self.subTest(flight=name, truncated=truncate):
                    data = copy.copy(self.transcript)
                    wire = bytes.fromhex(data[name])
                    wire = wire[:-1] if truncate else wire[:-1] + bytes([wire[-1] ^ 1])
                    data[name] = wire.hex()
                    with self.assertRaises(AssertionError):
                        protocol.check_transcript(data)

    def test_legacy_and_invalid_credentials_rejected(self):
        for name, value in (("outer_version", 1), ("bucket", -1), ("psk", "00" * 32), ("client_public", "01")):
            data = self.transcript | {name: value}
            with self.subTest(field=name), self.assertRaises(AssertionError):
                protocol.check_transcript(data)


if __name__ == "__main__":
    unittest.main()

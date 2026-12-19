import os
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "windows-miner" / "src"))

from miner.foundation import (
    CORE_POW_VECTORS,
    decode_compact_target,
    digest_meets_target,
)

NATIVE_EXECUTABLE = os.environ.get("VAQYRON_MINER_OFFLINE_EXE")


class NativeMinerParityTests(unittest.TestCase):
    def run_self_test(self):
        return subprocess.run(
            [NATIVE_EXECUTABLE, "--self-test"],
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        ).stdout

    @unittest.skipUnless(NATIVE_EXECUTABLE, "native executable is supplied only by CTest")
    def test_native_header_target_and_digest_match_python_and_core_vectors(self):
        output = self.run_self_test()
        self.assertIn("Core Yespower KATs: 2/2 PASS", output)
        self.assertIn("Offline candidate hashes: 2/2; network submissions: none", output)
        self.assertIn("Invalid identity, malformed target, and overflowing nonce: rejected", output)

        results = [
            line for line in output.splitlines()
            if line.startswith("fixture=core-kat-")
        ]
        self.assertEqual(len(results), len(CORE_POW_VECTORS))
        for line, vector in zip(results, CORE_POW_VECTORS, strict=True):
            fields = dict(part.split("=", 1) for part in line.split())
            header = bytes.fromhex(fields["header"])
            digest = bytes.fromhex(fields["digest"])
            target = int(fields["target"], 16)
            compact = int.from_bytes(header[72:76], "little")

            self.assertEqual(header.hex(), vector.header_hex)
            self.assertEqual(digest.hex(), vector.pow_digest)
            self.assertEqual(target, decode_compact_target(compact))
            self.assertEqual(fields["nonce"], str(int.from_bytes(header[76:80], "little")))
            self.assertEqual(
                fields["meets_target"] == "true",
                digest_meets_target(digest, compact),
            )

    @unittest.skipUnless(NATIVE_EXECUTABLE, "native executable is supplied only by CTest")
    def test_repeated_self_test_is_deterministic_and_bounded(self):
        first = self.run_self_test()
        second = self.run_self_test()
        self.assertEqual(first, second)


if __name__ == "__main__":
    unittest.main()

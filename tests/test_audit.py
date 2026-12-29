import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from umber_finch.asar import ArchiveError, read_index
from umber_finch.evidence import seal, load, compare, sarif
from umber_finch.indicators import Sample, version_hint
from umber_finch.scanner import Audit, artifact, history, scan_artifacts, BLOCK


def archive(root, body=b""):
    header = json.dumps(root).encode()
    padded = header + b"\0" * (-len(header) % 4)
    raw = struct.pack("<II", len(padded) + 4, len(header)) + padded
    return struct.pack("<II", 4, len(raw)) + raw + body


class Tests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def put(self, name, content):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        return path

    def scan(self, path):
        audit = Audit()
        artifact(path, "app-0", audit)
        return audit.report()

    def test_asar_payload(self):
        content = b"fixture only"
        data = archive({"files": {"resources": {"files": {"umber-finch.bin": {"size": len(content), "offset": "0"}}}}}, content)
        report = self.scan(self.put("app.asar", data))
        self.assertEqual(report["presence"], "review")
        self.assertEqual(report["findings"][0]["sha256"], hashlib.sha256(content).hexdigest())
        self.assertEqual(report["history_stage"], "no_trace")

    def test_asar_clean(self):
        report = self.scan(self.put("app.asar", archive({"files": {"index.js": {"size": 3, "offset": "0"}}}, b"foo")))
        self.assertEqual(report["presence"], "no_match")

    def test_exact_known_hash(self):
        content = b"synthetic"
        digest = hashlib.sha256(content).hexdigest()
        with patch("umber_finch.scanner.HASHES", {digest: Sample(len(content), "fixture", "encrypted")}):
            report = self.scan(self.put("renamed.bin", content))
        self.assertEqual(report["presence"], "known_hash")

    def test_marker_boundary(self):
        report = self.scan(self.put("index.js", b"x" * (BLOCK - 4) + b"umberFinch"))
        self.assertEqual(report["presence"], "review")

    def test_asar_invalid_bounds(self):
        report = self.scan(self.put("app.asar", archive({"files": {"bad.js": {"size": 100, "offset": "0"}}})))
        self.assertEqual(report["coverage"], "partial")
        self.assertEqual(report["presence"], "not_scanned")

    def test_traversal(self):
        data = archive({"files": {"../evil": {"size": 0, "offset": "0"}}})
        with self.assertRaises(ArchiveError):
            list(read_index(io.BytesIO(data), len(data)))

    def test_unpacked(self):
        content = b"fixture"
        self.put("app.asar.unpacked/resources/umber-finch.bin", content)
        path = self.put("app.asar", archive({"files": {"resources": {"files": {"umber-finch.bin": {"size": len(content), "unpacked": True}}}}}))
        self.assertEqual(self.scan(path)["presence"], "review")

    def test_unpacked_missing(self):
        path = self.put("app.asar", archive({"files": {"umber-finch.bin": {"size": 42, "unpacked": True}}}))
        self.assertEqual(self.scan(path)["coverage"], "partial")

    def test_integrity_mismatch(self):
        path = self.put("app.asar", archive({"files": {"index.js": {"size": 3, "offset": "0", "integrity": {"algorithm": "SHA256", "hash": "0"*64}}}}, b"abc"))
        self.assertEqual(self.scan(path)["coverage"], "partial")

    def test_byte_budget(self):
        audit = Audit(byte_limit=1)
        artifact(self.put("file.bin", b"abc"), "app", audit)
        self.assertEqual(audit.report()["coverage"], "partial")

    def test_compressed_installer(self):
        self.assertEqual(self.scan(self.put("installer.dmg", b"fixture"))["coverage"], "partial")

    def test_invalid_archive(self):
        self.assertEqual(self.scan(self.put("app.asar", b"broken"))["coverage"], "partial")

    def test_history_redaction(self):
        self.put("umber-finch-3.json", b'{"secret-account":"secret-value"}')
        self.put("logs/main.log", b"2026-12-26T10:00:00 [umber-finch] worker forked token=secret-password\n")
        audit = Audit()
        history(self.root, "history", audit)
        report = audit.report()
        self.assertEqual(report["history_stage"], "activated")
        self.assertTrue(any(f.get("reported_stage_hint") == "report_accepted" for f in report["findings"]))
        self.assertNotIn("secret", json.dumps(report))
        self.assertIn("2026-12-26", report["log_dates_observed"])

    def test_worker_exact(self):
        self.put("main.log", b"2026-12-26 10:00:00 [other] worker forked\n")
        audit = Audit()
        history(self.root, "history", audit)
        self.assertEqual(audit.report()["history_stage"], "no_trace")

    def test_empty_record(self):
        self.put("umber-finch-3.json", b"{}")
        audit = Audit()
        history(self.root, "history", audit)
        self.assertEqual(audit.report()["history_stage"], "record_present")

    def test_absent_root(self):
        audit = Audit()
        scan_artifacts(self.root / "missing", "app", audit)
        self.assertEqual(audit.report()["coverage"], "partial")

    def test_version_not_monotonic(self):
        self.assertEqual(version_hint("20.5529.0"), "reported_affected_build")
        self.assertEqual(version_hint("99.99999.0"), "unknown_build")

    def test_evidence_tamper(self):
        report = Audit().report()
        envelope = seal(report)
        path = self.put("evidence.json", json.dumps(envelope).encode())
        self.assertEqual(load(path), report)
        envelope["report"]["presence"] = "known_hash"
        path.write_text(json.dumps(envelope))
        with self.assertRaises(ValueError):
            load(path)

    def test_diff(self):
        first = Audit().report()
        second = self.scan(self.put("umber-finch.bin", b"fixture"))
        self.assertEqual(compare(first, second)["added"][0]["kind"], "named_payload")
        self.assertEqual(sarif(second)["version"], "2.1.0")

    def test_cli(self):
        path = self.put("app.asar", archive({"files": {"index.js": {"size": 3, "offset": "0"}}}, b"foo"))
        out = self.root / "audit.json"
        cmd = [sys.executable, "-m", "umber_finch", "scan", "--app", str(path), "--out", str(out)]
        self.assertEqual(subprocess.run(cmd, capture_output=True).returncode, 0)
        self.assertEqual(subprocess.run(cmd, capture_output=True).returncode, 4)
        self.assertEqual(subprocess.run([sys.executable, "-m", "umber_finch", "verify", str(out)], capture_output=True).returncode, 0)


if __name__ == "__main__":
    unittest.main()

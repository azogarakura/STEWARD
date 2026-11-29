"""Regression coverage for the Windows packaging exclusion boundary."""

import tempfile
import unittest
from pathlib import Path

from steward_packaging import (
    ALLOWED_DATA_ROOTS,
    assert_output_excludes_forbidden,
    is_allowed_data_path,
    is_forbidden_output_path,
)


class PackagingExclusionTests(unittest.TestCase):
    def test_every_forbidden_artifact_is_rejected(self):
        forbidden = [
            "secret.key",
            "steward.db",
            ".env",
            "steward_operations.json",
            "steward_operations.json.lock",
            "journal.jsonl",
            "steward_journal.jsonl",
            "Incoming/file.txt",
            "Sorted/file.txt",
            "rag_index/index.bin",
            "venv/pyvenv.cfg",
            "plans/plan.md",
            "patches/change.patch",
            "c3_backups/backup.db",
            "application.log",
            "database.db",
            "credential.key",
            "journal.lock",
            "test_provider.py",
            "provider_test.py",
        ]
        for relative in forbidden:
            with self.subTest(relative=relative):
                self.assertTrue(is_forbidden_output_path(relative))

    def test_allowed_package_data_paths_are_explicit(self):
        for root in ALLOWED_DATA_ROOTS:
            with self.subTest(root=root):
                self.assertTrue(is_allowed_data_path(root + "/asset.bin"))
        self.assertFalse(is_allowed_data_path("."))
        self.assertFalse(is_allowed_data_path("customtkinter/__init__.py"))
        self.assertFalse(is_allowed_data_path("chromadb/api"))

    def test_workflow_checks_exclusion_gate_before_iscc(self):
        """This is an ORDERING guard on workflow text, not an actual CI run."""
        workflow = (Path(__file__).parent / ".github" / "workflows" / "build-windows.yml").read_text(encoding="utf-8")
        gate = workflow.index("assert_output_excludes_forbidden('dist/STEWARD')")
        compile_step = workflow.index("ISCC.exe packaging\\installer.iss")
        self.assertLess(gate, compile_step)

    def test_scanner_rejects_a_credential_bearing_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "_internal").mkdir()
            (root / "_internal" / "secret.key").write_bytes(b"credential")
            with self.assertRaisesRegex(ValueError, "secret.key"):
                assert_output_excludes_forbidden(root)


if __name__ == "__main__":
    unittest.main()

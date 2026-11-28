"""Crash-recovery acceptance tests for schema-v2 ordered patch sets."""

import hashlib
import json
import os
import tempfile
import unittest
from unittest import mock

from agents import patch_applier as patch_applier_module
from agents.patch_applier import PatchApplier, admit_workspace
from agents.patch_set_transaction import (
    TargetObservation,
    reconcile_target_states,
)


def _sha256(value):
    return hashlib.sha256(value).hexdigest()


class PatchSetRecoveryTests(unittest.TestCase):
    """Exercise durable startup recovery after realistic crash states."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="steward_c3_recovery_")
        self.base = os.path.realpath(self.temp.name)
        self.workspace = os.path.join(self.base, "workspace")
        self.incoming = os.path.join(self.base, "Incoming")
        self.sorted = os.path.join(self.base, "Sorted")
        self.backups = os.path.join(self.base, "appdata", "c3_backups")
        self.journal = os.path.join(self.base, "appdata", "steward_operations.json")
        os.makedirs(self.workspace)
        os.makedirs(self.incoming)
        os.makedirs(self.sorted)
        self.sources = {
            "a.py": b"# a\ndef alpha():\n    return 1\n",
            "b.py": b"# b\ndef beta():\n    return 1\n",
            "c.py": b"# c\ndef gamma():\n    return 1\n",
        }
        self.outputs = {
            path: source.replace(b"return 1", b"return 2")
            for path, source in self.sources.items()
        }
        for path, content in self.sources.items():
            with open(os.path.join(self.workspace, path), "wb") as handle:
                handle.write(content)
        self.admission = admit_workspace(
            self.workspace, self.incoming, self.sorted
        )
        self.operation_id = "33333333-3333-4333-8333-333333333333"
        self.original_identities = {
            path: self._identity(path) for path in self.sources
        }

    def tearDown(self):
        self.temp.cleanup()

    def _path(self, relative_path):
        return os.path.join(self.workspace, relative_path)

    def _identity(self, relative_path):
        info = os.stat(self._path(relative_path))
        return {"device": info.st_dev, "inode": info.st_ino}

    def _applier(self):
        return PatchApplier(
            workspace_root=self.workspace,
            incoming_root=self.incoming,
            sorted_root=self.sorted,
            operation_log_path=self.journal,
            backup_root=self.backups,
        )

    def _entry(self, paths=("a.py", "b.py"), marked=True):
        entry = {
            "id": "crashed-set-entry",
            "timestamp": "2026-11-28T00:00:00",
            "operation": "content_edit_set",
            "source": self.admission.canonical_root,
            "destination": None,
            "result": "Intent recorded",
            "success": False,
            "undone": False,
            "state": "intent",
            "revision": 1,
            "operation_id": self.operation_id,
            "workspace_fingerprint": self.admission.fingerprint,
            "relative_paths": list(paths),
            "source_hashes": [_sha256(self.sources[path]) for path in paths],
            "output_hashes": [_sha256(self.outputs[path]) for path in paths],
            "set_hash": "a" * 64,
            "files": [
                {
                    "relative_path": path,
                    "pre_sha256": _sha256(self.sources[path]),
                    "post_sha256": _sha256(self.outputs[path]),
                    "target_identity": self.original_identities[path],
                    "state": "not_published",
                }
                for path in paths
            ],
            "backup_reference": os.path.join(self.backups, self.operation_id),
        }
        if marked:
            entry["transaction_schema_version"] = 2
        return entry

    def _write_backup(self, paths=("a.py", "b.py")):
        backup = os.path.join(self.backups, self.operation_id)
        for index, path in enumerate(paths):
            item = os.path.join(backup, f"file_{index:02d}")
            os.makedirs(item)
            with open(os.path.join(item, "pre_image.bin"), "wb") as handle:
                handle.write(self.sources[path])
            with open(os.path.join(item, "post_image.bin"), "wb") as handle:
                handle.write(self.outputs[path])
        with open(os.path.join(backup, "manifest.json"), "w", encoding="utf-8") as handle:
            json.dump({"operation_id": self.operation_id}, handle)
        return backup

    def _write_journal(self, entry):
        os.makedirs(os.path.dirname(self.journal), exist_ok=True)
        with open(self.journal, "w", encoding="utf-8") as handle:
            json.dump([entry], handle)

    def _journal_entry(self):
        with open(self.journal, "r", encoding="utf-8") as handle:
            return json.load(handle)[0]

    def _publish(self, relative_path):
        target = self._path(relative_path)
        staged = target + ".published"
        with open(staged, "wb") as handle:
            handle.write(self.outputs[relative_path])
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(staged, target)

    def _read(self, relative_path):
        with open(self._path(relative_path), "rb") as handle:
            return handle.read()

    def test_unpublished_set_fails_without_mutation(self):
        entry = self._entry()
        self._write_backup()
        self._write_journal(entry)

        self._applier()

        recovered = self._journal_entry()
        self.assertEqual("failed", recovered["state"])
        self.assertEqual(
            ["not_published", "not_published"],
            [item["state"] for item in recovered["files"]],
        )
        self.assertEqual(self.sources["a.py"], self._read("a.py"))
        self.assertEqual(self.sources["b.py"], self._read("b.py"))

    def test_fully_published_set_commits_without_rollback(self):
        entry = self._entry()
        self._write_backup()
        self._write_journal(entry)
        self._publish("a.py")
        self._publish("b.py")

        self._applier()

        recovered = self._journal_entry()
        self.assertEqual("committed", recovered["state"])
        self.assertEqual(
            ["published", "published"],
            [item["state"] for item in recovered["files"]],
        )
        self.assertEqual(self.outputs["a.py"], self._read("a.py"))
        self.assertEqual(self.outputs["b.py"], self._read("b.py"))

    def test_partial_publication_rolls_back_only_published_target(self):
        entry = self._entry()
        self._write_backup()
        self._write_journal(entry)
        self._publish("a.py")

        self._applier()

        recovered = self._journal_entry()
        self.assertEqual("failed", recovered["state"])
        self.assertEqual(
            ["rolled_back", "not_published"],
            [item["state"] for item in recovered["files"]],
        )
        self.assertEqual(self.sources["a.py"], self._read("a.py"))
        self.assertEqual(self.sources["b.py"], self._read("b.py"))

    def test_mixed_publication_rolls_back_in_reverse_target_order(self):
        entry = self._entry(paths=("a.py", "b.py", "c.py"))
        self._write_backup(paths=("a.py", "b.py", "c.py"))
        self._write_journal(entry)
        self._publish("a.py")
        self._publish("c.py")
        calls = []
        original = patch_applier_module._replace_content

        def record_replace(target, staged, expected_pre, expected_post):
            calls.append(os.path.basename(target))
            return original(target, staged, expected_pre, expected_post)

        with mock.patch.object(
            patch_applier_module, "_replace_content", side_effect=record_replace
        ):
            self._applier()

        self.assertEqual(["c.py", "a.py"], calls)
        recovered = self._journal_entry()
        self.assertEqual("failed", recovered["state"])
        self.assertEqual(
            ["rolled_back", "not_published", "rolled_back"],
            [item["state"] for item in recovered["files"]],
        )
        for path in ("a.py", "b.py", "c.py"):
            self.assertEqual(self.sources[path], self._read(path))

    def test_source_drift_is_uncertain_and_never_overwritten(self):
        entry = self._entry()
        self._write_backup()
        self._write_journal(entry)
        drift = b"# external drift\ndef alpha():\n    return 9\n"
        with open(self._path("a.py"), "wb") as handle:
            handle.write(drift)

        self._applier()

        recovered = self._journal_entry()
        self.assertEqual("uncertain", recovered["state"])
        self.assertEqual(
            ["uncertain", "not_published"],
            [item["state"] for item in recovered["files"]],
        )
        self.assertEqual(drift, self._read("a.py"))
        self.assertEqual(self.sources["b.py"], self._read("b.py"))

    def test_output_hash_with_original_identity_is_uncertain(self):
        entry = self._entry()
        self._write_backup()
        self._write_journal(entry)
        original_identity = self.original_identities["a.py"]
        with open(self._path("a.py"), "wb") as handle:
            handle.write(self.outputs["a.py"])
        self.assertEqual(original_identity, self._identity("a.py"))

        self._applier()

        recovered = self._journal_entry()
        self.assertEqual("uncertain", recovered["state"])
        self.assertEqual("uncertain", recovered["files"][0]["state"])
        self.assertEqual(self.outputs["a.py"], self._read("a.py"))

    def test_changed_identity_with_pre_image_is_rolled_back(self):
        entry = self._entry()
        self._write_backup()
        self._write_journal(entry)
        staged = self._path("a.py") + ".replacement"
        with open(staged, "wb") as handle:
            handle.write(self.sources["a.py"])
        os.replace(staged, self._path("a.py"))

        self._applier()

        recovered = self._journal_entry()
        self.assertEqual("failed", recovered["state"])
        self.assertEqual(
            ["rolled_back", "not_published"],
            [item["state"] for item in recovered["files"]],
        )
        self.assertEqual(self.sources["a.py"], self._read("a.py"))

    def test_missing_target_is_uncertain_without_mutation(self):
        entry = self._entry()
        self._write_backup()
        self._write_journal(entry)
        os.remove(self._path("a.py"))

        self._applier()

        recovered = self._journal_entry()
        self.assertEqual("uncertain", recovered["state"])
        self.assertEqual("uncertain", recovered["files"][0]["state"])
        self.assertFalse(os.path.exists(self._path("a.py")))
        self.assertEqual(self.sources["b.py"], self._read("b.py"))

    def test_fully_published_set_with_invalid_backup_stays_uncertain(self):
        entry = self._entry()
        backup = self._write_backup()
        self._write_journal(entry)
        self._publish("a.py")
        self._publish("b.py")
        with open(os.path.join(backup, "file_00", "pre_image.bin"), "wb") as handle:
            handle.write(b"tampered")

        self._applier()

        recovered = self._journal_entry()
        self.assertEqual("uncertain", recovered["state"])
        self.assertEqual(
            ["published", "published"],
            [item["state"] for item in recovered["files"]],
        )
        self.assertEqual(self.outputs["a.py"], self._read("a.py"))
        self.assertEqual(self.outputs["b.py"], self._read("b.py"))

    def test_invalid_backup_prevents_compensation_and_stays_uncertain(self):
        entry = self._entry()
        backup = self._write_backup()
        self._write_journal(entry)
        self._publish("a.py")
        with open(os.path.join(backup, "file_00", "pre_image.bin"), "wb") as handle:
            handle.write(b"tampered")

        self._applier()

        recovered = self._journal_entry()
        self.assertEqual("uncertain", recovered["state"])
        self.assertEqual(
            ["rollback_uncertain", "not_published"],
            [item["state"] for item in recovered["files"]],
        )
        self.assertEqual(self.outputs["a.py"], self._read("a.py"))

    def test_unresolved_mixed_state_compensates_published_target(self):
        entry = self._entry()
        self._write_backup()
        self._write_journal(entry)
        self._publish("a.py")
        drift = b"# external drift\ndef beta():\n    return 9\n"
        with open(self._path("b.py"), "wb") as handle:
            handle.write(drift)

        self._applier()

        recovered = self._journal_entry()
        self.assertEqual("uncertain", recovered["state"])
        self.assertEqual(
            ["rolled_back", "uncertain"],
            [item["state"] for item in recovered["files"]],
        )
        self.assertEqual(self.sources["a.py"], self._read("a.py"))
        self.assertEqual(drift, self._read("b.py"))

    def test_failed_rollback_keeps_target_uncertain(self):
        entry = self._entry()
        self._write_backup()
        self._write_journal(entry)
        self._publish("a.py")

        def fail_replace(target, staged, expected_pre, expected_post):
            raise OSError("simulated compensation failure")

        with mock.patch.object(
            patch_applier_module, "_replace_content", side_effect=fail_replace
        ):
            self._applier()

        recovered = self._journal_entry()
        self.assertEqual("uncertain", recovered["state"])
        self.assertEqual(
            ["rollback_uncertain", "not_published"],
            [item["state"] for item in recovered["files"]],
        )
        self.assertEqual(self.outputs["a.py"], self._read("a.py"))

    def test_cross_workspace_intent_is_not_recovered(self):
        entry = self._entry()
        entry["workspace_fingerprint"] = "f" * 64
        self._write_backup()
        self._write_journal(entry)
        self._publish("a.py")

        self._applier()

        recovered = self._journal_entry()
        self.assertEqual("intent", recovered["state"])
        self.assertEqual(self.outputs["a.py"], self._read("a.py"))

    def test_legacy_content_edit_set_intent_remains_uncertain(self):
        entry = self._entry(marked=False)
        self._write_backup()
        self._write_journal(entry)
        self._publish("a.py")

        applier = self._applier()

        recovered = self._journal_entry()
        self.assertEqual("intent", recovered["state"])
        self.assertEqual("uncertain", applier._operation_log[0]["state"])
        self.assertEqual(self.outputs["a.py"], self._read("a.py"))

    def test_restart_after_recovery_does_not_repeat_compensation(self):
        entry = self._entry()
        self._write_backup()
        self._write_journal(entry)
        self._publish("a.py")
        self._applier()
        first = self._journal_entry()
        calls = []
        original = patch_applier_module._replace_content

        def record_replace(target, staged, expected_pre, expected_post):
            calls.append(os.path.basename(target))
            return original(target, staged, expected_pre, expected_post)

        with mock.patch.object(
            patch_applier_module, "_replace_content", side_effect=record_replace
        ):
            self._applier()

        self.assertEqual([], calls)
        self.assertEqual(first, self._journal_entry())
        self.assertEqual(self.sources["a.py"], self._read("a.py"))

    def test_malformed_schema_v2_intent_is_uncertain_without_mutation(self):
        entry = self._entry()
        entry["files"][0]["post_sha256"] = True
        self._write_backup()
        self._write_journal(entry)
        self._publish("a.py")

        self._applier()

        recovered = self._journal_entry()
        self.assertEqual("uncertain", recovered["state"])
        self.assertEqual(
            ["uncertain", "not_published"],
            [item["state"] for item in recovered["files"]],
        )
        self.assertEqual(self.outputs["a.py"], self._read("a.py"))
        self.assertEqual(self.sources["b.py"], self._read("b.py"))



class RecoveryClassificationTests(unittest.TestCase):
    """Verify the pure conservative state machine independently of disk I/O."""

    def _record(self, pre="1" * 64, post="2" * 64, device=1, inode=2):
        return {
            "pre_sha256": pre,
            "post_sha256": post,
            "target_identity": {"device": device, "inode": inode},
        }

    def _observation(self, digest, device=1, inode=2):
        return TargetObservation(sha256=digest, device=device, inode=inode)

    def test_exact_pre_image_and_identity_is_not_published(self):
        decision = reconcile_target_states(
            [self._record()], [self._observation("1" * 64)]
        )
        self.assertEqual(("not_published",), decision.target_states)
        self.assertEqual((), decision.published_indexes)

    def test_exact_post_image_and_changed_identity_is_published(self):
        decision = reconcile_target_states(
            [self._record()], [self._observation("2" * 64, inode=3)]
        )
        self.assertEqual(("published",), decision.target_states)
        self.assertEqual((0,), decision.published_indexes)

    def test_exact_pre_image_and_changed_identity_is_rolled_back(self):
        decision = reconcile_target_states(
            [self._record()], [self._observation("1" * 64, inode=3)]
        )
        self.assertEqual(("rolled_back",), decision.target_states)

    def test_identical_pre_and_post_images_are_uncertain(self):
        digest = "3" * 64
        decision = reconcile_target_states(
            [self._record(pre=digest, post=digest)],
            [self._observation(digest)],
        )
        self.assertEqual(("uncertain",), decision.target_states)

    def test_output_hash_with_unchanged_identity_is_uncertain(self):
        decision = reconcile_target_states(
            [self._record()], [self._observation("2" * 64)]
        )
        self.assertEqual(("uncertain",), decision.target_states)

    def test_missing_or_mismatched_observation_is_uncertain(self):
        decision = reconcile_target_states(
            [self._record()], [None]
        )
        self.assertEqual(("uncertain",), decision.target_states)
        with self.assertRaises(ValueError):
            reconcile_target_states([self._record()], [])


class PatchSetLiveGuardTests(PatchSetRecoveryTests):
    """Regression coverage for live and fully-published recovery guards."""

    def _live_rollback(self, observation=None, force_reparse=False):
        applier = self._applier()
        admitted = applier.admit_target("a.py")
        backup = self._write_backup()
        entry = self._entry(paths=("a.py", "b.py"))
        metadata = {
            "relative_paths": ["a.py", "b.py"],
            "source_hashes": [_sha256(self.sources[path]) for path in ("a.py", "b.py")],
            "output_hashes": [_sha256(self.outputs[path]) for path in ("a.py", "b.py")],
        }
        with open(admitted.canonical_path, "wb") as handle:
            handle.write(self.outputs["a.py"])
        original_observe = applier._observe_recovery_target
        original_reparse = patch_applier_module._is_reparse

        def observe(relative_path):
            if relative_path == "a.py" and observation is not None:
                current = original_observe(relative_path)
                if current is None:
                    return observation
                observe.count += 1
                if observe.count >= 2:
                    return observation
                return current
            return original_observe(relative_path)

        observe.count = 0

        def is_reparse(path):
            if force_reparse and path.endswith("pre_image.bin"):
                return True
            if path.endswith("file_00"):
                return False
            return original_reparse(path)

        replacements = []

        def record_replace(*args):
            replacements.append(args[0])
            os.replace(args[1], args[0])

        def fake_stage(target, content, expected_hash):
            staged = target + ".test-staged"
            with open(staged, "wb") as handle:
                handle.write(content)
            return staged

        with mock.patch.object(applier, "_observe_recovery_target", side_effect=observe):
            with mock.patch.object(applier, "replace_content", side_effect=record_replace):
                with mock.patch.object(
                    patch_applier_module, "_stage_content", side_effect=fake_stage
                ):
                    with mock.patch.object(
                        patch_applier_module, "_is_reparse", side_effect=is_reparse
                    ):
                        uncertain = applier._rollback_set(
                            entry, [admitted], [0], backup, metadata
                        )
        return uncertain, self._read("a.py"), replacements

    def test_live_rollback_revalidates_identity_and_post_hash(self):
        drift = TargetObservation(
            sha256=_sha256(self.outputs["a.py"]),
            device=999,
            inode=999,
        )
        uncertain, content, replacements = self._live_rollback(observation=drift)
        self.assertTrue(uncertain)
        self.assertEqual(self.outputs["a.py"], content)
        self.assertEqual([], replacements)

    def test_live_rollback_rejects_reparse_pre_image_path(self):
        uncertain, content, replacements = self._live_rollback(force_reparse=True)
        self.assertTrue(uncertain)
        self.assertEqual(self.outputs["a.py"], content)
        self.assertEqual([], replacements)

    def test_tampered_post_image_blocks_only_fully_published_commit(self):
        entry = self._entry()
        backup = self._write_backup()
        self._write_journal(entry)
        self._publish("a.py")
        self._publish("b.py")
        with open(os.path.join(backup, "file_00", "post_image.bin"), "wb") as handle:
            handle.write(b"tampered")

        self._applier()

        recovered = self._journal_entry()
        self.assertEqual("uncertain", recovered["state"])

    def test_fully_published_commit_revalidates_every_target_identity(self):
        entry = self._entry()
        self._write_backup()
        self._write_journal(entry)
        self._publish("a.py")
        self._publish("b.py")
        original_observe = PatchApplier._observe_recovery_target
        calls = []

        def observe(self, relative_path):
            observation = original_observe(self, relative_path)
            calls.append(relative_path)
            if len(calls) > 2:
                return TargetObservation(
                    sha256=observation.sha256,
                    device=observation.device + 1,
                    inode=observation.inode,
                )
            return observation

        with mock.patch.object(PatchApplier, "_observe_recovery_target", observe):
            self._applier()

        recovered = self._journal_entry()
        self.assertEqual("uncertain", recovered["state"])

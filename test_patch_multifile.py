"""PATCH-M1 acceptance tests for bounded ordered multi-file patch sets."""

import ast
import copy
import hashlib
import json
import os
import tempfile
import unittest
from unittest import mock

from agents.patch_applier import PatchApplier
from agents.patch_engine import (
    PatchEngineError,
    canonical_patch_set_hash,
    stage_patch_set,
)
from agents.patch_review import PatchRefusal, PatchReviewManager


PLAN_ID = "22222222-2222-4222-8222-222222222222"
EPOCH = 7


def _sha256(value):
    return hashlib.sha256(value).hexdigest()


def _anchor(source, qualified_name="Module.alpha"):
    text = source.decode("utf-8-sig")
    tree = ast.parse(text)
    node = next(
        item for item in tree.body
        if getattr(item, "name", None) == qualified_name.rsplit(".", 1)[-1]
    )
    lines = text.splitlines(keepends=True)
    start = sum(len(line) for line in lines[: node.lineno - 1]) + node.col_offset
    end = sum(len(line) for line in lines[: node.end_lineno - 1]) + node.end_col_offset
    return {
        "node_kind": type(node).__name__,
        "qualified_name": qualified_name,
        "occurrence": 0,
        "source_start": start,
        "source_end": end,
    }


def _file_object(source, relative_path, replacement=None):
    qualified = "Module." + os.path.splitext(os.path.basename(relative_path))[0]
    source_text = source.decode("utf-8-sig")
    function_name = next(
        node.name
        for node in ast.parse(source_text).body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    )
    qualified = "Module." + function_name
    anchor = _anchor(source, qualified)
    if replacement is None:
        replacement = "def {}():\n    return 2".format(function_name)
    return {
        "relative_path": relative_path,
        "source_sha256": _sha256(source),
        "source_bytes": len(source),
        "encoding": "utf-8",
        "bom": False,
        "newline": "lf",
        "edits": [{
            "op": "replace_node",
            "anchor": anchor,
            "replacement": replacement,
            "expected_sha256": _sha256(
                source[anchor["source_start"] : anchor["source_end"]]
            ),
        }],
    }


def _patch(files, fingerprint="fingerprint", epoch=EPOCH):
    patch = {
        "schema_version": 2,
        "patch_id": "11111111-1111-4111-8111-111111111111",
        "plan_id": PLAN_ID,
        "workspace_fingerprint": fingerprint,
        "conversation_epoch": epoch,
        "files": files,
        "created_utc": "2026-11-28T00:00:00Z",
    }
    encoded = json.dumps(
        patch, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return patch, encoded

class PatchSetEngineTests(unittest.TestCase):
    def setUp(self):
        self.first = b"# first\ndef alpha():\n    return 1\n"
        self.second = b"# second\ndef beta():\n    return 1\n"
        self.files = [
            _file_object(self.first, "a.py"),
            _file_object(self.second, "b.py"),
        ]
        self.patch, self.encoded = _patch(self.files)

    def _stage(self, patch=None, encoded=None, sources=None):
        patch = self.patch if patch is None else patch
        encoded = self.encoded if encoded is None else encoded
        sources = sources or {
            "a.py": self.first,
            "b.py": self.second,
        }
        return stage_patch_set(sources, patch, encoded)

    def test_ordered_set_stages_each_exact_output_and_combined_diff(self):
        result = self._stage()
        self.assertEqual(
            ["a.py", "b.py"], [item.relative_path for item in result.files]
        )
        self.assertEqual(
            b"# first\ndef alpha():\n    return 2\n",
            result.files[0].output_bytes,
        )
        self.assertIn(b"--- a/a.py", result.unified_diff)
        self.assertIn(b"--- a/b.py", result.unified_diff)
        self.assertLess(
            result.unified_diff.index(b"--- a/a.py"),
            result.unified_diff.index(b"--- a/b.py"),
        )
        self.assertEqual(2, len(result.proof["files"]))
        self.assertTrue(result.proof["aggregate_bytes"] <= 2 * 1024 * 1024)

    def test_set_hash_is_order_sensitive_and_binds_all_review_context(self):
        result = self._stage()
        digest = canonical_patch_set_hash(
            self.patch,
            result.source_hashes,
            result.output_hashes,
            result.diff_hashes,
        )
        self.assertRegex(digest, r"^[0-9a-f]{64}$")
        reordered = copy.deepcopy(self.patch)
        reordered["files"].reverse()
        reordered_digest = canonical_patch_set_hash(
            reordered,
            tuple(reversed(result.source_hashes)),
            tuple(reversed(result.output_hashes)),
            tuple(reversed(result.diff_hashes)),
        )
        self.assertNotEqual(digest, reordered_digest)
        changed_epoch = copy.deepcopy(self.patch)
        changed_epoch["conversation_epoch"] = EPOCH + 1
        changed_epoch_digest = canonical_patch_set_hash(
            changed_epoch,
            result.source_hashes,
            result.output_hashes,
            result.diff_hashes,
        )
        self.assertNotEqual(digest, changed_epoch_digest)

    def test_duplicate_ancestor_and_over_limit_file_sets_are_rejected(self):
        duplicate = copy.deepcopy(self.files)
        duplicate[1]["relative_path"] = "a.py"
        with self.assertRaises(PatchEngineError):
            duplicate_patch, duplicate_encoded = _patch(duplicate)
            self._stage(patch=duplicate_patch, encoded=duplicate_encoded)
        ancestor = copy.deepcopy(self.files)
        ancestor[1]["relative_path"] = "a.py/child.py"
        with self.assertRaises(PatchEngineError):
            ancestor_patch, ancestor_encoded = _patch(ancestor)
            self._stage(patch=ancestor_patch, encoded=ancestor_encoded)
        too_many = []
        for index in range(6):
            source = f"def f{index}():\n    return 1\n".encode()
            too_many.append(_file_object(source, f"f{index}.py"))
        with self.assertRaises(PatchEngineError):
            many_patch, many_encoded = _patch(too_many)
            self._stage(patch=many_patch, encoded=many_encoded)

    def test_total_edit_and_aggregate_byte_limits_are_rejected(self):
        edits = copy.deepcopy(self.files[0]["edits"])
        edits.extend(copy.deepcopy(edits)[:30])
        over_edits = copy.deepcopy(self.files)
        over_edits[0]["edits"] = edits
        with self.assertRaises(PatchEngineError):
            edit_patch, edit_encoded = _patch(over_edits)
            self._stage(patch=edit_patch, encoded=edit_encoded)

        # Three individually valid files exceed the aggregate source+output
        # bound even though every file remains below the 1 MiB per-file cap.
        aggregate_files = []
        aggregate_sources = {}
        for index in range(3):
            source = (
                f"# padding {index}\n".encode()
                + b"x" * (700 * 1024)
                + f"\ndef f{index}():\n    return 1\n".encode()
            )
            relative = f"aggregate_{index}.py"
            aggregate_files.append(_file_object(source, relative))
            aggregate_sources[relative] = source
        aggregate_patch, aggregate_encoded = _patch(aggregate_files)
        with self.assertRaises(PatchEngineError):
            self._stage(
                patch=aggregate_patch,
                encoded=aggregate_encoded,
                sources=aggregate_sources,
            )



class PatchSetEndToEndTests(unittest.TestCase):
    """Exercise the complete reviewed multi-file patch-set lifecycle."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="steward_patch_e2e_")
        self.base = os.path.realpath(self.temp.name)
        self.workspace = os.path.join(self.base, "workspace")
        self.incoming = os.path.join(self.base, "Incoming")
        self.sorted = os.path.join(self.base, "Sorted")
        self.patches = os.path.join(self.base, "patches")
        self.backups = os.path.join(self.base, "backups")
        self.journal = os.path.join(self.base, "operations.json")
        os.makedirs(self.workspace)
        os.makedirs(self.incoming)
        os.makedirs(self.sorted)
        self.sources = {
            "a.py": b"# a\ndef alpha():\n    return 1\n",
            "b.py": b"# b\ndef beta():\n    return 1\n",
            "c.py": b"# c\ndef gamma():\n    return 1\n",
        }
        for relative_path, content in self.sources.items():
            with open(os.path.join(self.workspace, relative_path), "wb") as handle:
                handle.write(content)
        self.paths = list(self.sources)
        self.api_manager = mock.Mock()
        self.plan_agent = mock.Mock()
        self.plan_agent.is_reviewed_plan.return_value = True
        self.manager = PatchReviewManager(
            self.api_manager,
            self.plan_agent,
            self.incoming,
            self.sorted,
            patches_dir=self.patches,
            backup_root=self.backups,
            operation_log_path=self.journal,
        )

    def tearDown(self):
        self.temp.cleanup()

    def _proposal_json(self):
        files = []
        for relative_path in self.paths:
            item = _file_object(self.sources[relative_path], relative_path)
            files.append({
                "relative_path": relative_path,
                "edits": [{
                    "op": edit["op"],
                    "anchor": {
                        "node_kind": edit["anchor"]["node_kind"],
                        "qualified_name": edit["anchor"]["qualified_name"],
                        "occurrence": edit["anchor"]["occurrence"],
                    },
                    "replacement": edit["replacement"],
                } for edit in item["edits"]],
            })
        return json.dumps({"files": files})

    def _propose(self):
        self.api_manager.route_request.return_value = {
            "choices": [{
                "message": {"content": self._proposal_json()},
            }],
        }
        return self.manager.propose_set(
            self.workspace,
            self.paths,
            "Change all three return values",
            PLAN_ID,
            conversation_epoch=EPOCH,
        )

    def _approve(self, proposal):
        return self.manager.approve(
            proposal["patch_id"], conversation_epoch=EPOCH
        )

    def _apply(self, approval):
        return self.manager.apply(
            approval["approval_id"],
            conversation_epoch=EPOCH,
            workspace_root=self.workspace,
        )

    def _snapshot(self):
        snapshots = {}
        for path in self.paths:
            with open(os.path.join(self.workspace, path), "rb") as handle:
                snapshots[path] = _sha256(handle.read())
        return snapshots

    def _mutate_artifact(self, proposal, **changes):
        with open(proposal["artifact_path"], "r", encoding="utf-8") as handle:
            artifact = json.load(handle)
        artifact.update(changes)
        with open(proposal["artifact_path"], "w", encoding="utf-8") as handle:
            json.dump(artifact, handle)

    def test_committed_set_applies_every_output_exactly(self):
        proposal = self._propose()
        approval = self._approve(proposal)
        result = self._apply(approval)
        self.assertEqual("committed", result["state"])
        for relative_path, expected_hash in zip(
                self.paths, result["output_hashes"]):
            with open(os.path.join(self.workspace, relative_path), "rb") as handle:
                content = handle.read()
            self.assertEqual(expected_hash, _sha256(content))

    def test_external_change_after_approval_refuses_whole_set(self):
        proposal = self._propose()
        approval = self._approve(proposal)
        before = self._snapshot()
        third = os.path.join(self.workspace, self.paths[2])
        with open(third, "ab") as handle:
            handle.write(b"# external drift\n")
        with open(third, "rb") as handle:
            external_bytes = handle.read()
        result = self._apply(approval)
        after = self._snapshot()
        self.assertEqual("failed", result["state"])
        self.assertEqual(before[self.paths[0]], after[self.paths[0]])
        self.assertEqual(before[self.paths[1]], after[self.paths[1]])
        with open(third, "rb") as handle:
            self.assertEqual(external_bytes, handle.read())

    def test_rollback_refuses_to_overwrite_unrelated_external_bytes(self):
        proposal = self._propose()
        approval = self._approve(proposal)
        target_one = os.path.join(self.workspace, self.paths[0])
        target_two = os.path.join(self.workspace, self.paths[1])
        real_replace = os.replace
        external = b"# unrelated external edit\n"

        def fail_second(source, destination):
            if destination == target_two:
                with open(target_one, "ab") as handle:
                    handle.write(external)
                raise OSError("replacement primitive failed")
            return real_replace(source, destination)

        with mock.patch("agents.patch_applier.os.replace", side_effect=fail_second):
            result = self._apply(approval)
        self.assertEqual("uncertain", result["state"])
        with open(self.journal, "r", encoding="utf-8") as handle:
            journal = json.load(handle)
        self.assertEqual(
            "rollback_uncertain", journal[-1]["files"][0]["state"]
        )
        with open(target_one, "rb") as handle:
            final_bytes = handle.read()
        self.assertTrue(final_bytes.endswith(external))
        self.assertNotEqual(self.sources[self.paths[0]], final_bytes)

    def test_failed_replacement_restores_first_target_and_leaves_third(self):
        proposal = self._propose()
        approval = self._approve(proposal)
        before = self._snapshot()
        target_two = os.path.join(self.workspace, self.paths[1])
        real_replace = os.replace
        published = []

        def fail_second(source, destination):
            if destination == target_two:
                published.append(destination)
                raise OSError("replacement primitive failed")
            return real_replace(source, destination)

        with mock.patch("agents.patch_applier.os.replace", side_effect=fail_second):
            result = self._apply(approval)
        self.assertEqual("failed", result["state"])
        after = self._snapshot()
        self.assertEqual(before[self.paths[0]], after[self.paths[0]])
        self.assertEqual(before[self.paths[2]], after[self.paths[2]])

    def test_reordered_approval_paths_are_refused_without_mutation(self):
        proposal = self._propose()
        approval = self._approve(proposal)
        before = self._snapshot()
        self._mutate_artifact(
            proposal, relative_paths=[self.paths[1], self.paths[0], self.paths[2]]
        )
        with self.assertRaises(PatchRefusal):
            self._apply(approval)
        self.assertEqual(before, self._snapshot())

    def test_changed_stored_set_hash_is_refused_without_mutation(self):
        proposal = self._propose()
        approval = self._approve(proposal)
        before = self._snapshot()
        self._mutate_artifact(proposal, set_hash="0" * 64)
        with self.assertRaises(PatchRefusal):
            self._apply(approval)
        self.assertEqual(before, self._snapshot())

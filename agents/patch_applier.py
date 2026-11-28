"""C3-I2 admitted content replacement, journaling, backup, and recovery.

This component is the first source-content mutation surface outside the
Incoming/Sorted organizer sandbox. It never executes, imports, lints, or tests
admitted target content.
"""

import copy
import hashlib
import json
import os
import shutil
import stat
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone

from agent.content_replace import (
    ContentReplaceError,
    replace_content as _replace_content,
    stage_content as _stage_content,
)
from agent.journal_lock import JournalLockError, operation_journal_lock
from agents.file_agent import FileAgent
from agents.patch_engine import (
    PatchEngineError,
    canonical_patch_set_hash,
    stage_patch,
    stage_patch_set,
)
from agents.patch_set_transaction import (
    ApplySetResult,
    SET_STATES,
    SET_TRANSACTION_SCHEMA_VERSION,
    TARGET_STATES,
    TargetObservation,
    classify_barrier,
    classify_sources,
    is_sha256,
    is_target_identity,
    reconcile_target_states,
)
from core.database import APP_DATA_DIR


MAX_SOURCE_BYTES = 1024 * 1024
MAX_BACKUPS = 20
MAX_SET_FILES = 5
MAX_SET_EDITS = 50
MAX_SET_AGGREGATE_BYTES = 2 * 1024 * 1024

DENIED_DIRECTORIES = frozenset(
    {
        ".git", ".hg", ".svn", "__pycache__", "venv", ".venv", "node_modules",
        "rag_index", "media", ".tox", ".nox", ".pytest_cache", ".mypy_cache",
    }
)
DENIED_FILE_NAMES = frozenset(
    {
        ".env", "secret.key", "steward_operations.json", "credentials.json",
        ".npmrc", ".pypirc",
    }
)
DENIED_FILE_PATTERNS = (".env.*", "*.key", "*.pem", "*.p12", "*.pfx", "*.db")
RESERVED_NAMES = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{index}" for index in range(1, 10)}
    | {f"LPT{index}" for index in range(1, 10)}
)


class PatchAdmissionError(PermissionError):
    """Raised when a workspace or target fails admission."""


class PatchApplyError(RuntimeError):
    """Raised when an admitted content edit cannot be applied safely."""


class PatchRecoveryError(RuntimeError):
    """Raised when guarded content-edit recovery refuses to mutate."""


@dataclass(frozen=True)
class WorkspaceAdmission:
    canonical_root: str
    fingerprint: str
    device: int
    inode: int


@dataclass(frozen=True)
class TargetAdmission:
    relative_path: str
    canonical_path: str
    device: int
    inode: int
    size: int


@dataclass(frozen=True)
class ApplyResult:
    state: str
    operation_id: str
    relative_path: str
    pre_sha256: str
    post_sha256: str
    backup_reference: str


def _sha256(value):
    return hashlib.sha256(value).hexdigest()


def _canonical(path):
    return os.path.realpath(os.path.abspath(path))


def _same_or_ancestor(first, second):
    """Return whether first contains second (or they are equal)."""
    try:
        common = os.path.commonpath((os.path.normcase(first), os.path.normcase(second)))
    except ValueError:
        return False
    return common == os.path.normcase(first)


def _is_reparse(path):
    try:
        info = os.lstat(path)
    except OSError:
        return False
    if os.path.islink(path):
        return True
    attributes = getattr(info, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return bool(attributes & reparse_flag)


def _has_link_component(root, relative_path):
    current = root
    if _is_reparse(current):
        return True
    for component in relative_path.split("/"):
        current = os.path.join(current, component)
        if _is_reparse(current):
            return True
    return False


def _validate_relative_path(relative_path):
    if not isinstance(relative_path, str) or not relative_path:
        raise PatchAdmissionError("Target path must be a non-empty string")
    if "\x00" in relative_path or "\\" in relative_path:
        raise PatchAdmissionError("Target path must be normalized POSIX form")
    if relative_path.startswith("/") or ":" in relative_path:
        raise PatchAdmissionError("Target path must be relative")
    components = relative_path.split("/")
    if any(component in ("", ".", "..") for component in components):
        raise PatchAdmissionError("Target path must not traverse or be empty")
    for component in components:
        if component.endswith((" ", ".")):
            raise PatchAdmissionError("Target path components cannot end in space or dot")
        stem = component.split(".", 1)[0].upper()
        if stem in RESERVED_NAMES:
            raise PatchAdmissionError("Target path uses a reserved name")
    return components


def _denied_relative_path(relative_path):
    components = relative_path.split("/")
    if any(component.lower() in DENIED_DIRECTORIES for component in components[:-1]):
        return True
    name = components[-1].lower()
    if name in DENIED_FILE_NAMES:
        return True
    import fnmatch

    return any(fnmatch.fnmatchcase(name, pattern.lower()) for pattern in DENIED_FILE_PATTERNS)


def admit_workspace(workspace_root, incoming_root, sorted_root):
    """Admit one explicit code workspace disjoint from Incoming and Sorted."""
    if not isinstance(workspace_root, str) or not workspace_root.strip():
        raise PatchAdmissionError("Workspace root must be a non-empty string")
    canonical = _canonical(workspace_root)
    if not os.path.isdir(canonical):
        raise PatchAdmissionError("Workspace root must be an existing directory")
    drive, _ = os.path.splitdrive(canonical)
    if drive and os.path.normcase(canonical) == os.path.normcase(drive + os.sep):
        raise PatchAdmissionError("Workspace root cannot be a drive root")
    if os.path.normcase(canonical) == os.path.normcase(os.path.abspath(os.sep)):
        raise PatchAdmissionError("Workspace root cannot be a filesystem root")
    home = _canonical(os.path.expanduser("~"))
    if os.path.normcase(canonical) == os.path.normcase(home):
        raise PatchAdmissionError("Workspace root cannot be the user home root")
    app_data = _canonical(APP_DATA_DIR)
    app_parent = _canonical(os.path.dirname(app_data))
    for protected in (app_data, app_parent):
        if _same_or_ancestor(canonical, protected) or _same_or_ancestor(
            protected, canonical
        ):
            raise PatchAdmissionError("Workspace root cannot overlap app data")
    protected_roots = []
    for label, value in (("Incoming", incoming_root), ("Sorted", sorted_root)):
        if not isinstance(value, str) or not value.strip():
            raise PatchAdmissionError(f"{label} root must be a non-empty string")
        protected_roots.append((label, _canonical(value)))
    for label, protected in protected_roots:
        if _same_or_ancestor(canonical, protected) or _same_or_ancestor(protected, canonical):
            raise PatchAdmissionError(
                f"Workspace root overlaps the {label} organizer sandbox"
            )
    try:
        info = os.stat(canonical)
    except OSError as exc:
        raise PatchAdmissionError(f"Could not identify workspace root: {exc}") from exc
    identity = f"{os.path.normcase(canonical)}\0{info.st_dev}\0{info.st_ino}"
    fingerprint = _sha256(identity.encode("utf-8", errors="surrogatepass"))
    return WorkspaceAdmission(canonical, fingerprint, info.st_dev, info.st_ino)


def _outside_bytes(data, ranges, source_side):
    pieces = []
    cursor = 0
    for item in sorted(ranges, key=lambda entry: entry[source_side][0]):
        start, end = item[source_side]
        if start < cursor or end < start or end > len(data):
            raise PatchApplyError("Engine proof contains invalid edited ranges")
        pieces.append(data[cursor:start])
        cursor = end
    pieces.append(data[cursor:])
    return b"".join(pieces)


def _verify_engine_proof(source, output, proof):
    """Re-derive the engine's outside-range proof before any write."""
    try:
        ranges = proof["edited_ranges"]
        original_outside = _outside_bytes(source, ranges, "original")
        output_outside = _outside_bytes(output, ranges, "output")
        checks = {
            "original_sha256": _sha256(source),
            "output_sha256": _sha256(output),
            "original_bytes": len(source),
            "output_bytes": len(output),
            "original_outside_sha256": _sha256(original_outside),
            "output_outside_sha256": _sha256(output_outside),
        }
        for key, actual in checks.items():
            if proof.get(key) != actual:
                raise PatchApplyError(f"Engine proof verification failed for {key}")
        if original_outside != output_outside or not proof.get("outside_bytes_equal"):
            raise PatchApplyError("Engine outside-range byte proof is not equal")
    except (KeyError, TypeError) as exc:
        raise PatchApplyError("Engine proof is incomplete") from exc


class PatchApplier(FileAgent):
    """Apply one admitted patch and manage content-edit recovery history."""

    JOURNAL_LOCK_TIMEOUT_SECONDS = 10.0

    def __init__(
        self,
        workspace_root,
        incoming_root=None,
        sorted_root=None,
        operation_log_path=None,
        backup_root=None,
    ):
        base = os.getcwd()
        self.OPERATION_LOG_PATH = operation_log_path or self.DEFAULT_OPERATION_LOG_PATH
        super().__init__(api_manager=None, root_path=base)
        self.workspace = admit_workspace(
            workspace_root,
            incoming_root or os.path.join(base, "Incoming"),
            sorted_root or os.path.join(base, "Sorted"),
        )
        self.backup_root = _canonical(
            backup_root or os.path.join(APP_DATA_DIR, "c3_backups")
        )
        protected = (
            self.workspace.canonical_root,
            _canonical(incoming_root or os.path.join(base, "Incoming")),
            _canonical(sorted_root or os.path.join(base, "Sorted")),
        )
        for protected_root in protected:
            if _same_or_ancestor(self.backup_root, protected_root) or _same_or_ancestor(
                protected_root, self.backup_root
            ):
                raise PatchAdmissionError(
                    "Backup root must be disjoint from the workspace and organizer roots"
                )
        self._recover_interrupted_sets()

    def admit_target(self, relative_path):
        """Admit one existing regular Python file under the selected root."""
        components = _validate_relative_path(relative_path)
        if not relative_path.lower().endswith(".py"):
            raise PatchAdmissionError("Only .py targets are admitted")
        if _denied_relative_path(relative_path):
            raise PatchAdmissionError("Target path matches the C3 write denylist")
        candidate = os.path.join(self.workspace.canonical_root, *components)
        canonical = _canonical(candidate)
        try:
            common = os.path.commonpath(
                (os.path.normcase(canonical), os.path.normcase(self.workspace.canonical_root))
            )
        except ValueError as exc:
            raise PatchAdmissionError("Target is outside the selected workspace") from exc
        if common != os.path.normcase(self.workspace.canonical_root):
            raise PatchAdmissionError("Target is outside the selected workspace")
        if _has_link_component(self.workspace.canonical_root, relative_path):
            raise PatchAdmissionError("Target contains a symlink, junction, or reparse point")
        try:
            info = os.stat(canonical)
        except OSError as exc:
            raise PatchAdmissionError(f"Target does not exist: {exc}") from exc
        if not stat.S_ISREG(info.st_mode):
            raise PatchAdmissionError("Target must be an existing regular file")
        if info.st_size > MAX_SOURCE_BYTES:
            raise PatchAdmissionError("Target exceeds the 1 MiB source bound")
        return TargetAdmission(
            relative_path=relative_path,
            canonical_path=canonical,
            device=info.st_dev,
            inode=info.st_ino,
            size=info.st_size,
        )

    def read_target(self, admitted):
        """Read admitted target bytes without modifying the target."""
        try:
            with open(admitted.canonical_path, "rb") as handle:
                content = handle.read(MAX_SOURCE_BYTES + 1)
        except OSError as exc:
            raise PatchAdmissionError(f"Could not read admitted target: {exc}") from exc
        if len(content) > MAX_SOURCE_BYTES:
            raise PatchAdmissionError("Target exceeds the 1 MiB source bound")
        return content

    def stage(self, patch, encoded_artifact):
        """Call the pure C3-I1 engine for the patch's single admitted file."""
        try:
            file_object = patch["files"][0]
            relative_path = file_object["relative_path"]
        except (KeyError, IndexError, TypeError) as exc:
            raise PatchApplyError("Patch must contain exactly one file") from exc
        admitted = self.admit_target(relative_path)
        source = self.read_target(admitted)
        try:
            return stage_patch(source, patch, encoded_artifact)
        except PatchEngineError as exc:
            raise PatchApplyError(str(exc)) from exc

    def stage_set(self, patch, encoded_artifact):
        """Admit, read, and stage every target in an ordered schema-v2 set."""
        try:
            files = patch["files"]
            if not isinstance(files, list) or not 2 <= len(files) <= MAX_SET_FILES:
                raise PatchApplyError("A patch set must contain between 2 and 5 files")
            if sum(len(item["edits"]) for item in files) > MAX_SET_EDITS:
                raise PatchApplyError("A patch set exceeds the 50-edit limit")
            paths = [item["relative_path"] for item in files]
        except (KeyError, TypeError) as exc:
            raise PatchApplyError("Patch set files are malformed") from exc
        if len(set(paths)) != len(paths):
            raise PatchApplyError("Patch-set target paths must be unique")
        sources = {}
        for relative_path in paths:
            admitted = self.admit_target(relative_path)
            sources[relative_path] = self.read_target(admitted)
        try:
            return stage_patch_set(sources, patch, encoded_artifact)
        except PatchEngineError as exc:
            raise PatchApplyError(str(exc)) from exc

    def replace_content(self, target, staged, expected_pre, expected_post):
        """Invoke the dedicated overwrite-capable atomic content primitive."""
        try:
            return _replace_content(target, staged, expected_pre, expected_post)
        except ContentReplaceError as exc:
            raise PatchApplyError(str(exc)) from exc

    def begin_mutation(self, target, metadata):
        """Persist a content-edit intent before any filesystem mutation."""
        with self._lock:
            entry = self._new_operation_entry(
                "content_edit", target, target, "Intent recorded", False
            )
            entry["state"] = "intent"
            entry.update(copy.deepcopy(metadata))
            self._operation_log.append(entry)
        try:
            self._save_operation_log()
        except Exception:
            with self._lock:
                self._operation_log.pop()
            raise
        return entry

    def begin_set_mutation(self, metadata):
        """Persist one ordered set intent before any backup or publication."""
        with self._lock:
            entry = self._new_operation_entry(
                "content_edit_set",
                self.workspace.canonical_root,
                None,
                "Intent recorded",
                False,
            )
            entry["state"] = "intent"
            entry.update(copy.deepcopy(metadata))
            self._operation_log.append(entry)
        try:
            self._save_operation_log()
        except Exception:
            with self._lock:
                self._operation_log.pop()
            raise
        return entry

    def complete_mutation(self, entry, result, metadata=None):
        """Persist completion after the atomic content replacement."""
        with self._lock:
            entry["result"] = result
            entry["success"] = True
            entry["state"] = "committed"
            entry["revision"] = entry.get("revision", 0) + 1
            if metadata:
                entry.update(copy.deepcopy(metadata))
        self._save_operation_log()

    def _mark_failed(self, entry, result):
        with self._lock:
            entry["result"] = result
            entry["success"] = False
            entry["state"] = "failed"
            entry["revision"] = entry.get("revision", 0) + 1
        try:
            self._save_operation_log()
        except Exception:
            pass


    def _write_exact(self, path, content):
        with open(path, "xb") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())

    def write_backup(self, source, output, metadata):
        """Write exact pre/post images and a source-content-free manifest."""
        operation_id = metadata["operation_id"]
        backup = os.path.join(self.backup_root, operation_id)
        os.makedirs(backup, mode=0o700, exist_ok=False)
        try:
            os.chmod(backup, 0o700)
        except OSError:
            pass
        pre_path = os.path.join(backup, "pre_image.bin")
        post_path = os.path.join(backup, "post_image.bin")
        manifest_path = os.path.join(backup, "manifest.json")
        self._write_exact(pre_path, source)
        self._write_exact(post_path, output)
        with open(pre_path, "rb") as handle:
            if _sha256(handle.read()) != _sha256(source):
                raise OSError("Pre-image backup hash verification failed")
        with open(post_path, "rb") as handle:
            if _sha256(handle.read()) != _sha256(output):
                raise OSError("Post-image backup hash verification failed")
        manifest = dict(metadata)
        manifest.update(
            {
                "pre_sha256": _sha256(source),
                "post_sha256": _sha256(output),
                "pre_bytes": len(source),
                "post_bytes": len(output),
                "created_utc": datetime.now(timezone.utc).isoformat(),
            }
        )
        encoded = json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8")
        self._write_exact(manifest_path, encoded)
        return backup

    def write_set_backup(self, sources, outputs, metadata):
        """Write and verify exact pre/post images for every ordered target."""
        operation_id = metadata["operation_id"]
        backup = os.path.join(self.backup_root, operation_id)
        os.makedirs(backup, mode=0o700, exist_ok=False)
        try:
            os.chmod(backup, 0o700)
        except OSError:
            pass
        files = []
        try:
            for index, relative_path in enumerate(metadata["relative_paths"]):
                item = os.path.join(backup, f"file_{index:02d}")
                os.makedirs(item, mode=0o700, exist_ok=False)
                pre_path = os.path.join(item, "pre_image.bin")
                post_path = os.path.join(item, "post_image.bin")
                self._write_exact(pre_path, sources[index])
                self._write_exact(post_path, outputs[index])
                with open(pre_path, "rb") as handle:
                    pre_bytes = handle.read()
                with open(post_path, "rb") as handle:
                    post_bytes = handle.read()
                pre_hash = _sha256(pre_bytes)
                post_hash = _sha256(post_bytes)
                if pre_hash != metadata["source_hashes"][index]:
                    raise OSError("Set pre-image backup hash verification failed")
                if post_hash != metadata["output_hashes"][index]:
                    raise OSError("Set post-image backup hash verification failed")
                files.append({
                    "relative_path": relative_path,
                    "pre_sha256": pre_hash,
                    "post_sha256": post_hash,
                    "pre_bytes": len(pre_bytes),
                    "post_bytes": len(post_bytes),
                    "backup_directory": item,
                })
            manifest = dict(metadata)
            manifest.update({
                "files": files,
                "created_utc": datetime.now(timezone.utc).isoformat(),
            })
            encoded = json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8")
            self._write_exact(os.path.join(backup, "manifest.json"), encoded)
        except Exception:
            shutil.rmtree(backup, ignore_errors=True)
            raise
        return backup

    def _update_intent(self, entry, metadata):
        with self._lock:
            entry.update(copy.deepcopy(metadata))
            entry["revision"] = entry.get("revision", 0) + 1
        self._save_operation_log()

    def _update_intent_locked(self, entry, metadata):
        """Update one intent while the journal process lock is already held."""
        with self._lock:
            entry.update(copy.deepcopy(metadata))
            entry["revision"] = entry.get("revision", 0) + 1
            self._save_operation_log_locked()

    def _mark_uncertain(self, entry, result):
        with self._lock:
            entry["result"] = result
            entry["success"] = False
            entry["state"] = "uncertain"
            entry["revision"] = entry.get("revision", 0) + 1
        try:
            self._save_operation_log()
        except Exception:
            pass

    def _revalidate_source(self, admitted, expected_sha256):
        current = self.admit_target(admitted.relative_path)
        content = self.read_target(current)
        if current.canonical_path != admitted.canonical_path:
            raise PatchApplyError("Target identity changed after staging")
        if current.device != admitted.device or current.inode != admitted.inode:
            raise PatchApplyError("Target filesystem identity changed after staging")
        if _sha256(content) != expected_sha256:
            raise PatchApplyError("Source changed after staging")
        return content

    def _revalidate_set_sources(self, admitted_targets, sources):
        """Re-admit every set target immediately before the first mutation."""
        for index, admitted in enumerate(admitted_targets):
            self._revalidate_source(admitted, sources[index])


    def apply_patch(
        self,
        patch,
        encoded_artifact,
        expected_output_sha256=None,
        expected_unified_diff=None,
        completion_callback=None,
    ):
        """Stage and atomically apply one admitted content patch.

        When ``expected_output_sha256`` is supplied, it is the immutable
        artifact's approved output hash. The staged bytes must match it before
        replacement and the on-disk bytes must match it afterward. When
        ``expected_unified_diff`` is supplied, the exact displayed diff must
        also match the bytes staged from the approved artifact.
        """
        try:
            file_object = patch["files"][0]
            relative_path = file_object["relative_path"]
        except (KeyError, IndexError, TypeError) as exc:
            raise PatchApplyError("Patch must contain exactly one file") from exc
        if patch.get("workspace_fingerprint") != self.workspace.fingerprint:
            raise PatchApplyError("Patch workspace fingerprint does not match admission")
        admitted = self.admit_target(relative_path)
        source = self.read_target(admitted)
        pre_sha256 = _sha256(source)
        try:
            staged = self.stage(patch, encoded_artifact)
        except PatchApplyError:
            raise
        except Exception as exc:
            raise PatchApplyError(f"Patch staging failed: {exc}") from exc
        output = staged.output_bytes
        _verify_engine_proof(source, output, staged.proof)
        post_sha256 = _sha256(output)
        if staged.proof.get("output_sha256") != post_sha256:
            raise PatchApplyError("Engine output hash does not match staged bytes")
        if (
            expected_output_sha256 is not None
            and post_sha256 != expected_output_sha256
        ):
            raise PatchApplyError(
                "Staged output does not match the approved artifact output hash"
            )
        if (
            expected_unified_diff is not None
            and staged.unified_diff != expected_unified_diff
        ):
            raise PatchApplyError(
                "Staged diff does not match the approved artifact diff"
            )
        operation_id = str(uuid.uuid4())
        metadata = {
            "operation_id": operation_id,
            "patch_id": patch.get("patch_id"),
            "plan_id": patch.get("plan_id"),
            "workspace_fingerprint": self.workspace.fingerprint,
            "relative_path": relative_path,
            "target_identity": {
                "device": admitted.device,
                "inode": admitted.inode,
            },
            "pre_sha256": pre_sha256,
            "post_sha256": post_sha256,
            "pre_bytes": len(source),
            "post_bytes": len(output),
            "outside_original_sha256": staged.proof["original_outside_sha256"],
            "outside_post_sha256": staged.proof["output_outside_sha256"],
        }
        try:
            with operation_journal_lock(
                self.OPERATION_LOG_PATH, timeout=self.JOURNAL_LOCK_TIMEOUT_SECONDS
            ):
                self._refresh_operation_log_from_disk()
                self._revalidate_source(admitted, pre_sha256)
                try:
                    entry = self.begin_mutation(admitted.canonical_path, metadata)
                except Exception as exc:
                    raise PatchApplyError(
                        f"Content edit could not journal its intent: {exc}"
                    ) from exc
                backup = None
                staged_path = None
                replace_attempted = False
                try:
                    try:
                        backup = self.write_backup(source, output, metadata)
                    except Exception:
                        partial_backup = os.path.join(self.backup_root, operation_id)
                        if os.path.isdir(partial_backup):
                            shutil.rmtree(partial_backup, ignore_errors=True)
                        raise
                    metadata["backup_reference"] = backup
                    self._update_intent(entry, metadata)
                    staged_path = _stage_content(
                        admitted.canonical_path, output, post_sha256
                    )
                    self._revalidate_source(admitted, pre_sha256)
                    replace_attempted = True
                    self.replace_content(
                        admitted.canonical_path,
                        staged_path,
                        pre_sha256,
                        post_sha256,
                    )
                    staged_path = None
                except Exception as exc:
                    if staged_path:
                        try:
                            os.remove(staged_path)
                        except OSError:
                            pass
                    if replace_attempted:
                        observed = None
                        try:
                            with open(admitted.canonical_path, "rb") as handle:
                                observed = _sha256(handle.read())
                        except OSError:
                            pass
                        if observed == post_sha256:
                            try:
                                (completion_callback or self.complete_mutation)(
                                    entry,
                                    "Approved content bytes applied",
                                    {"backup_reference": backup},
                                )
                            except Exception as journal_error:
                                self._mark_uncertain(
                                    entry,
                                    "Content bytes were replaced, but completion could "
                                    f"not be journaled: {journal_error}",
                                )
                                return ApplyResult(
                                    "uncertain",
                                    operation_id,
                                    relative_path,
                                    pre_sha256,
                                    post_sha256,
                                    backup,
                                )
                            return ApplyResult(
                                "committed",
                                operation_id,
                                relative_path,
                                pre_sha256,
                                post_sha256,
                                backup,
                            )
                        if observed != pre_sha256:
                            self._mark_uncertain(
                                entry,
                                f"Replacement outcome is uncertain: {exc}",
                            )
                            return ApplyResult(
                                "uncertain",
                                operation_id,
                                relative_path,
                                pre_sha256,
                                post_sha256,
                                backup,
                            )
                    self._mark_failed(entry, f"Content edit failed: {exc}")
                    raise PatchApplyError(f"Content edit failed: {exc}") from exc
                try:
                    (completion_callback or self.complete_mutation)(
                        entry,
                        "Approved content bytes applied",
                        {"backup_reference": backup},
                    )
                except Exception as exc:
                    self._mark_uncertain(
                        entry,
                        "Content bytes were replaced, but completion could not be "
                        f"journaled: {exc}",
                    )
                    return ApplyResult(
                        "uncertain",
                        operation_id,
                        relative_path,
                        pre_sha256,
                        post_sha256,
                        backup,
                    )
                self._prune_backups()
                try:
                    with open(admitted.canonical_path, "rb") as handle:
                        on_disk_sha256 = _sha256(handle.read())
                except OSError as exc:
                    self._mark_uncertain(
                        entry,
                        "Approved bytes were applied, but the final hash could "
                        f"not be verified: {exc}",
                    )
                    return ApplyResult(
                        "uncertain",
                        operation_id,
                        relative_path,
                        pre_sha256,
                        post_sha256,
                        backup,
                    )
                if on_disk_sha256 != post_sha256:
                    self._mark_uncertain(
                        entry,
                        "Approved bytes were applied, but the final on-disk hash "
                        "did not match the approved output hash.",
                    )
                    return ApplyResult(
                        "uncertain",
                        operation_id,
                        relative_path,
                        pre_sha256,
                        post_sha256,
                        backup,
                    )
                return ApplyResult(
                    "committed",
                    operation_id,
                    relative_path,
                    pre_sha256,
                    post_sha256,
                    backup,
                )
        except JournalLockError as exc:
            raise PatchApplyError(f"Journal lock could not be acquired: {exc}") from exc


    @staticmethod
    def _observed_hash(path):
        try:
            with open(path, "rb") as handle:
                return _sha256(handle.read())
        except OSError:
            return None

    def _observe_recovery_target(self, relative_path):
        """Observe one target's bytes and identity from the same open file."""
        try:
            admitted = self.admit_target(relative_path)
            with open(admitted.canonical_path, "rb") as handle:
                content = handle.read(MAX_SOURCE_BYTES + 1)
                opened = os.fstat(handle.fileno())
            current = os.stat(admitted.canonical_path)
        except (OSError, PatchAdmissionError):
            return None
        if (
            len(content) > MAX_SOURCE_BYTES
            or not stat.S_ISREG(opened.st_mode)
            or _is_reparse(admitted.canonical_path)
            or opened.st_dev != current.st_dev
            or opened.st_ino != current.st_ino
        ):
            return None
        return TargetObservation(
            sha256=_sha256(content),
            device=current.st_dev,
            inode=current.st_ino,
        )

    def _capture_set_sources(self, paths, expected_hashes):
        """Capture and classify every source independently before publication."""
        return classify_sources(
            paths,
            expected_hashes,
            self.admit_target,
            self.read_target,
        )

    def _set_file_states(self, entry, target_states, persist=True):
        """Persist the ordered target states without conflating set state."""
        if len(target_states) != len(entry.get("files", ())):
            raise PatchApplyError("Target-state count does not match the ordered set")
        for item, state in zip(entry["files"], target_states):
            if state not in TARGET_STATES:
                raise PatchApplyError(f"Invalid patch-set target state: {state}")
            item["state"] = state
        if persist:
            self._update_intent(entry, {"files": entry["files"]})

    def _entry_target_states(self, entry):
        return tuple(item.get("state", "uncertain") for item in entry.get("files", ()))

    def _set_terminal_state(self, entry, state, result):
        """Persist one terminal set state; journal failure is surfaced."""
        if state not in SET_STATES:
            raise PatchApplyError(f"Invalid patch-set state: {state}")
        with self._lock:
            entry["result"] = result
            entry["success"] = state == "committed"
            entry["state"] = state
            entry["revision"] = entry.get("revision", 0) + 1
        self._save_operation_log()


    def _recovery_entries(self):
        """Return marked, interrupted set intents for this workspace only."""
        return [
            entry
            for entry in self._operation_log
            if entry.get("operation") == "content_edit_set"
            and entry.get("state") == "intent"
            and entry.get("workspace_fingerprint") == self.workspace.fingerprint
            and self._is_recoverable_intent(entry)
        ]

    def _persist_recovery_states_locked(self, entry, states, result=None):
        """Persist reconciled target states while the journal lock is held."""
        files = entry.get("files")
        if not isinstance(files, list) or len(states) != len(files):
            raise PatchRecoveryError("Recovery target-state count is invalid")
        with self._lock:
            for index, (item, state) in enumerate(zip(files, states)):
                if isinstance(item, dict):
                    item["state"] = state
                else:
                    # Preserve a durable per-target recovery state without
                    # retaining an arbitrary malformed record in the journal.
                    files[index] = {"state": state}
            if result is not None:
                entry["result"] = result
            entry["revision"] = entry.get("revision", 0) + 1
            self._save_operation_log_locked()

    def _persist_recovery_terminal_locked(self, entry, state, result):
        """Persist one terminal recovery state without reacquiring the lock."""
        if state not in SET_STATES:
            raise PatchRecoveryError(f"Invalid recovery state: {state}")
        with self._lock:
            entry["result"] = result
            entry["success"] = state == "committed"
            entry["state"] = state
            entry["revision"] = entry.get("revision", 0) + 1
            self._save_operation_log_locked()

    def _recovery_backup_directory(self, entry):
        """Return the one verified backup directory allowed for this intent."""
        operation_id = entry.get("operation_id")
        reference = entry.get("backup_reference")
        if (
            not isinstance(operation_id, str)
            or not operation_id
            or os.path.basename(operation_id) != operation_id
            or not isinstance(reference, str)
            or not reference
        ):
            raise PatchRecoveryError("Recovery intent has no valid backup reference")
        try:
            uuid.UUID(operation_id)
        except (ValueError, AttributeError):
            raise PatchRecoveryError("Recovery intent has an invalid operation ID")
        expected = os.path.abspath(os.path.join(self.backup_root, operation_id))
        actual = os.path.abspath(reference)
        if os.path.normcase(actual) != os.path.normcase(expected):
            raise PatchRecoveryError("Recovery backup reference is outside its set")
        if _is_reparse(actual):
            raise PatchRecoveryError("Recovery backup directory contains a link")
        canonical = _canonical(actual)
        if os.path.normcase(canonical) != os.path.normcase(_canonical(expected)):
            raise PatchRecoveryError("Recovery backup reference is outside its set")
        if not os.path.isdir(canonical):
            raise PatchRecoveryError("Recovery backup directory is unavailable")
        return canonical

    def _verify_recovery_backup(self, entry, records, indexes, verify_post=False):
        """Verify one backup image for every selected target without mutation."""
        backup = self._recovery_backup_directory(entry)
        for index in indexes:
            record = records[index]
            pre_path = os.path.join(
                backup, f"file_{index:02d}", "pre_image.bin"
            )
            item_dir = os.path.dirname(pre_path)
            if _is_reparse(item_dir) or _is_reparse(pre_path):
                raise PatchRecoveryError("Recovery backup contains a link")
            with open(pre_path, "rb") as handle:
                pre_image = handle.read()
            if _sha256(pre_image) != record["pre_sha256"]:
                raise PatchRecoveryError(
                    "Recovery backup hash verification failed"
                )
            if verify_post:
                post_path = os.path.join(
                    backup, f"file_{index:02d}", "post_image.bin"
                )
                if _is_reparse(item_dir) or _is_reparse(post_path):
                    raise PatchRecoveryError("Recovery backup contains a link")
                with open(post_path, "rb") as handle:
                    post_image = handle.read()
                if _sha256(post_image) != record["post_sha256"]:
                    raise PatchRecoveryError(
                        "Recovery backup post-image hash verification failed"
                    )
        return backup

    def _rollback_recovered_set(self, entry, records, observations, published, states):
        """Compensate proven publications in reverse target order."""
        if not published:
            return states
        try:
            backup = self._verify_recovery_backup(entry, records, published)
            preflight = []
            for index in published:
                record = records[index]
                observation = observations[index]
                pre_path = os.path.join(
                    backup, f"file_{index:02d}", "pre_image.bin"
                )
                with open(pre_path, "rb") as handle:
                    pre_image = handle.read()
                admitted = self.admit_target(record["relative_path"])
                if _sha256(self.read_target(admitted)) != record["post_sha256"]:
                    raise PatchRecoveryError(
                        "Recovery target no longer matches its applied image"
                    )
                current = self._observe_recovery_target(record["relative_path"])
                if (
                    current is None
                    or current.device != observation.device
                    or current.inode != observation.inode
                ):
                    raise PatchRecoveryError(
                        "Recovery target identity changed before compensation"
                    )
                preflight.append((index, admitted, pre_image))
        except Exception:
            for index in published:
                states[index] = "rollback_uncertain"
            self._persist_recovery_states_locked(
                entry, states, "Recovery compensation preflight failed."
            )
            return states

        for index, admitted, pre_image in reversed(preflight):
            record = records[index]
            target = admitted.canonical_path
            staged = None
            try:
                current = self._observe_recovery_target(record["relative_path"])
                if (
                    current is None
                    or current.device != observations[index].device
                    or current.inode != observations[index].inode
                    or current.sha256 != record["post_sha256"]
                ):
                    raise PatchRecoveryError(
                        "Recovery target changed before compensation"
                    )
                staged = _stage_content(
                    target, pre_image, record["pre_sha256"]
                )
                try:
                    self.replace_content(
                        target,
                        staged,
                        record["post_sha256"],
                        record["pre_sha256"],
                    )
                except Exception:
                    if self._observed_hash(target) != record["pre_sha256"]:
                        raise
                if self._observed_hash(target) != record["pre_sha256"]:
                    raise PatchRecoveryError(
                        "Recovery rollback hash verification failed"
                    )
                states[index] = "rolled_back"
            except Exception:
                states[index] = "rollback_uncertain"
            finally:
                if staged and os.path.exists(staged):
                    os.remove(staged)
            self._persist_recovery_states_locked(
                entry, states, "Recovery compensation progress recorded."
            )
        return states

    def _recovery_valid_indexes(self, entry, records):
        """Return target indexes with complete, consistent schema-v2 evidence."""
        count = len(records)
        paths = entry.get("relative_paths")
        source_hashes = entry.get("source_hashes")
        output_hashes = entry.get("output_hashes")
        if (
            not isinstance(paths, list)
            or not isinstance(source_hashes, list)
            or not isinstance(output_hashes, list)
            or len(paths) != count
            or len(source_hashes) != count
            or len(output_hashes) != count
        ):
            return set()
        valid = set(range(count))
        path_counts = {}
        for index, record in enumerate(records):
            if not isinstance(record, dict):
                valid.discard(index)
                continue
            relative_path = record.get("relative_path")
            if (
                relative_path != paths[index]
                or not isinstance(relative_path, str)
                or record.get("pre_sha256") != source_hashes[index]
                or record.get("post_sha256") != output_hashes[index]
                or not is_sha256(record.get("pre_sha256"))
                or not is_sha256(record.get("post_sha256"))
                or not is_target_identity(record.get("target_identity"))
            ):
                valid.discard(index)
                continue
            try:
                _validate_relative_path(relative_path)
            except PatchAdmissionError:
                valid.discard(index)
                continue
            path_counts[relative_path] = path_counts.get(relative_path, 0) + 1
        for index, record in enumerate(records):
            if (
                isinstance(record, dict)
                and path_counts.get(record.get("relative_path"), 0) != 1
            ):
                valid.discard(index)
        return valid

    def _recover_set_entry(self, entry):
        """Reconcile and, when necessary, compensate one interrupted set."""
        records = entry.get("files")
        operation_id = entry.get("operation_id")
        try:
            uuid.UUID(operation_id)
        except (ValueError, TypeError, AttributeError):
            operation_id = None
        if (
            not isinstance(records, list)
            or not 2 <= len(records) <= MAX_SET_FILES
            or operation_id is None
            or not is_sha256(entry.get("set_hash"))
        ):
            self._persist_recovery_terminal_locked(
                entry,
                "uncertain",
                "Interrupted patch-set intent has malformed transaction records.",
            )
            return
        valid_indexes = self._recovery_valid_indexes(entry, records)
        observations = []
        for index, record in enumerate(records):
            relative_path = (
                record.get("relative_path") if isinstance(record, dict) else None
            )
            if index not in valid_indexes or not isinstance(relative_path, str):
                observations.append(None)
                continue
            try:
                observations.append(
                    self._observe_recovery_target(relative_path)
                )
            except Exception:
                observations.append(None)
        try:
            decision = reconcile_target_states(records, observations)
        except Exception:
            states = ["uncertain"] * len(records)
            self._persist_recovery_states_locked(
                entry, states, "Recovery reconciliation failed conservatively."
            )
            self._persist_recovery_terminal_locked(
                entry,
                "uncertain",
                "Interrupted patch-set intent could not be reconciled.",
            )
            return
        states = list(decision.target_states)
        self._persist_recovery_states_locked(
            entry, states, "Interrupted patch-set targets reconciled."
        )
        published = decision.published_indexes
        unresolved = any(state == "uncertain" for state in states)
        if published and len(published) != len(states):
            states = self._rollback_recovered_set(
                entry, records, observations, published, states
            )
            unresolved = any(
                state in ("uncertain", "rollback_uncertain") for state in states
            )
        elif published and len(published) == len(states):
            try:
                self._verify_recovery_backup(
                    entry, records, published, verify_post=True
                )
            except Exception:
                self._persist_recovery_states_locked(
                    entry,
                    states,
                    "Published set backup could not be verified.",
                )
                self._persist_recovery_terminal_locked(
                    entry,
                    "uncertain",
                    "Interrupted patch-set was published but its backup is invalid.",
                )
                return
            identity_valid = True
            for index, record in enumerate(records):
                observation = self._observe_recovery_target(
                    record["relative_path"]
                )
                recovered_identity = observations[index]
                if (
                    observation is None
                    or recovered_identity is None
                    or observation.device != recovered_identity.device
                    or observation.inode != recovered_identity.inode
                    or observation.sha256 != record["post_sha256"]
                ):
                    identity_valid = False
                    break
            if not identity_valid:
                self._persist_recovery_terminal_locked(
                    entry,
                    "uncertain",
                    "Interrupted patch-set was published but a target identity changed.",
                )
                return
            self._persist_recovery_terminal_locked(
                entry,
                "committed",
                "Interrupted patch-set was reconciled as fully published.",
            )
            return
        if unresolved:
            self._persist_recovery_terminal_locked(
                entry,
                "uncertain",
                "Interrupted patch-set has unresolved target state.",
            )
            return
        if all(
            state in ("not_published", "rolled_back") for state in states
        ):
            self._persist_recovery_terminal_locked(
                entry,
                "failed",
                "Interrupted patch-set was reconciled without publication.",
            )
            return
        self._persist_recovery_terminal_locked(
            entry,
            "uncertain",
            "Interrupted patch-set reached an unrecognized terminal state.",
        )

    def _recover_interrupted_sets(self):
        """Recover marked intents for this workspace under the journal lock."""
        try:
            with operation_journal_lock(
                self.OPERATION_LOG_PATH, timeout=self.JOURNAL_LOCK_TIMEOUT_SECONDS
            ):
                self._refresh_operation_log_from_disk()
                for entry in list(self._recovery_entries()):
                    self._recover_set_entry(entry)
        except JournalLockError as exc:
            raise PatchRecoveryError(
                f"Journal lock could not be acquired for recovery: {exc}"
            ) from exc

    def _rollback_set(self, entry, admitted_targets, published, backup, metadata):
        """Restore published targets in reverse order using verified pre-images."""
        uncertain = False
        published_observations = {}
        for index in published:
            relative_path = metadata["relative_paths"][index]
            published_observations[index] = self._observe_recovery_target(
                relative_path
            )
        for index in reversed(published):
            pre_hash = metadata["source_hashes"][index]
            post_hash = metadata["output_hashes"][index]
            pre_path = os.path.join(backup, f"file_{index:02d}", "pre_image.bin")
            try:
                item_dir = os.path.dirname(pre_path)
                if _is_reparse(item_dir) or _is_reparse(pre_path):
                    raise OSError("Set pre-image backup contains a link")
                with open(pre_path, "rb") as handle:
                    pre_image = handle.read()
                if _sha256(pre_image) != pre_hash:
                    raise OSError("Set pre-image backup hash verification failed")
                target = admitted_targets[index].canonical_path
                current = self._observe_recovery_target(
                    metadata["relative_paths"][index]
                )
                expected = published_observations[index]
                if current is None or current.sha256 != post_hash:
                    raise OSError("Set target image changed before rollback")
                if (
                    expected is None
                    or current.device != expected.device
                    or current.inode != expected.inode
                ):
                    raise OSError("Set target identity changed before rollback")
                staged = _stage_content(target, pre_image, pre_hash)
                try:
                    try:
                        self.replace_content(target, staged, post_hash, pre_hash)
                    except Exception:
                        # The primitive can raise after os.replace consumed the
                        # staged file. Only the observed exact pre-image proves
                        # that compensation completed.
                        if self._observed_hash(target) != pre_hash:
                            raise
                finally:
                    if os.path.exists(staged):
                        os.remove(staged)
                if self._observed_hash(target) != pre_hash:
                    raise OSError("Set rollback hash verification failed")
                entry["files"][index]["state"] = "rolled_back"
                self._update_intent(entry, {"files": entry["files"]})
            except Exception:
                uncertain = True
                entry["files"][index]["state"] = "rollback_uncertain"
                try:
                    self._update_intent(entry, {"files": entry["files"]})
                except Exception:
                    pass
        return uncertain

    def apply_patch_set(
        self,
        patch,
        encoded_artifact,
        expected_source_hashes=None,
        expected_output_hashes=None,
        expected_unified_diff=None,
        expected_set_hash=None,
        completion_callback=None,
    ):
        """Preflight and publish one ordered schema-v2 patch set."""
        try:
            files = patch["files"]
            if patch.get("schema_version") != 2 or not isinstance(files, list):
                raise PatchApplyError("Patch set must use schema version 2")
            if not 2 <= len(files) <= MAX_SET_FILES:
                raise PatchApplyError("A patch set must contain between 2 and 5 files")
            paths = tuple(item["relative_path"] for item in files)
        except (KeyError, TypeError) as exc:
            raise PatchApplyError("Patch set files are malformed") from exc
        if len(set(paths)) != len(paths):
            raise PatchApplyError("Patch-set target paths must be unique")
        if patch.get("workspace_fingerprint") != self.workspace.fingerprint:
            raise PatchApplyError("Patch workspace fingerprint does not match admission")

        try:
            source_hashes = tuple(
                expected_source_hashes
                if expected_source_hashes is not None
                else (item["source_sha256"] for item in files)
            )
        except (KeyError, TypeError) as exc:
            raise PatchApplyError("Expected source hashes are malformed") from exc
        if len(source_hashes) != len(paths):
            raise PatchApplyError("Patch-set source-hash count does not match targets")
        for digest in source_hashes:
            if (
                not isinstance(digest, str)
                or len(digest) != 64
                or any(character not in "0123456789abcdef" for character in digest)
            ):
                raise PatchApplyError("Expected source hashes must be SHA-256 hex")
        if any(item.get("source_sha256") != digest for item, digest in zip(files, source_hashes)):
            raise PatchApplyError("Approved source hashes do not match the patch artifact")

        output_hashes = (
            tuple(expected_output_hashes)
            if expected_output_hashes is not None
            else None
        )
        if output_hashes is not None:
            if len(output_hashes) != len(paths):
                raise PatchApplyError("Patch-set output-hash count does not match targets")
            for digest in output_hashes:
                if (
                    not isinstance(digest, str)
                    or len(digest) != 64
                    or any(character not in "0123456789abcdef" for character in digest)
                ):
                    raise PatchApplyError("Expected output hashes must be SHA-256 hex")

        operation_id = str(uuid.uuid4())

        def make_result(state, target_states, backup_reference="", hashes=None):
            return ApplySetResult(
                state=state,
                operation_id=operation_id,
                relative_paths=paths,
                source_hashes=source_hashes,
                output_hashes=(
                    hashes if hashes is not None else (output_hashes or ("",) * len(paths))
                ),
                backup_reference=backup_reference,
                set_hash=expected_set_hash or "",
                target_states=tuple(target_states),
            )

        admitted_targets, source_images, target_states = self._capture_set_sources(
            paths, source_hashes
        )
        if any(state != "source" for state in target_states):
            return make_result("failed", target_states)

        try:
            staged = stage_patch_set(
                dict(zip(paths, source_images)), patch, encoded_artifact
            )
        except PatchEngineError as exc:
            raise PatchApplyError(str(exc)) from exc
        staged_outputs = tuple(staged.output_hashes)
        if output_hashes is not None and staged_outputs != output_hashes:
            raise PatchApplyError(
                "Staged outputs do not match the approved output hashes"
            )
        if (
            expected_unified_diff is not None
            and staged.unified_diff != expected_unified_diff
        ):
            raise PatchApplyError("Staged diff does not match the approved artifact diff")
        set_hash = canonical_patch_set_hash(
            patch, source_hashes, staged_outputs, staged.diff_hashes
        )
        if expected_set_hash is not None and set_hash != expected_set_hash:
            raise PatchApplyError("Staged set does not match the approved set hash")
        for source, output, proof in zip(
            source_images, staged.files, staged.proof["files"]
        ):
            _verify_engine_proof(source, output.output_bytes, proof)

        # One all-target barrier closes the admission/staging race before the
        # first target mutation. Each target is checked again at publication.
        _, _, barrier_states = classify_barrier(
            admitted_targets,
            source_hashes,
            self.admit_target,
            self.read_target,
        )
        if any(state != "source" for state in barrier_states):
            return make_result("failed", barrier_states, hashes=staged_outputs)

        metadata = {
            "operation_id": operation_id,
            "transaction_schema_version": SET_TRANSACTION_SCHEMA_VERSION,
            "patch_id": patch.get("patch_id"),
            "plan_id": patch.get("plan_id"),
            "workspace_fingerprint": self.workspace.fingerprint,
            "relative_paths": list(paths),
            "source_hashes": list(source_hashes),
            "output_hashes": list(staged_outputs),
            "set_hash": set_hash,
            "files": [
                {
                    "relative_path": path,
                    "pre_sha256": source_hashes[index],
                    "post_sha256": staged_outputs[index],
                    "target_identity": {
                        "device": admitted_targets[index].device,
                        "inode": admitted_targets[index].inode,
                    },
                    "state": "not_published",
                }
                for index, path in enumerate(paths)
            ],
        }

        try:
            with operation_journal_lock(
                self.OPERATION_LOG_PATH, timeout=self.JOURNAL_LOCK_TIMEOUT_SECONDS
            ):
                self._refresh_operation_log_from_disk()
                # Recheck every target while holding the journal lock. A source
                # drift here is a proven no-write failure.
                _, _, barrier_states = classify_barrier(
                    admitted_targets,
                    source_hashes,
                    self.admit_target,
                    self.read_target,
                )
                if any(state != "source" for state in barrier_states):
                    return make_result(
                        "failed", barrier_states, hashes=staged_outputs
                    )
                try:
                    entry = self.begin_set_mutation(metadata)
                except Exception as exc:
                    raise PatchApplyError(
                        f"Patch set could not journal its intent: {exc}"
                    ) from exc

                backup = None
                published = []
                staged_paths = {}
                try:
                    backup = self.write_set_backup(
                        source_images,
                        tuple(item.output_bytes for item in staged.files),
                        metadata,
                    )
                    metadata["backup_reference"] = backup
                    self._update_intent(entry, metadata)
                    for index, item in enumerate(staged.files):
                        staged_paths[index] = _stage_content(
                            admitted_targets[index].canonical_path,
                            item.output_bytes,
                            staged_outputs[index],
                        )
                except Exception as exc:
                    for path in staged_paths.values():
                        try:
                            os.remove(path)
                        except OSError:
                            pass
                    self._set_file_states(entry, ("not_published",) * len(paths))
                    self._set_terminal_state(
                        entry, "failed", f"Patch set preparation failed: {exc}"
                    )
                    return make_result(
                        "failed",
                        ("not_published",) * len(paths),
                        backup or "",
                        hashes=staged_outputs,
                    )

                for index, item in enumerate(staged.files):
                    staged_path = staged_paths[index]
                    try:
                        current = self.admit_target(paths[index])
                        content = self.read_target(current)
                        if (
                            current.canonical_path
                            != admitted_targets[index].canonical_path
                            or current.device != admitted_targets[index].device
                            or current.inode != admitted_targets[index].inode
                        ):
                            raise PatchApplyError("Target identity changed before publication")
                        if _sha256(content) != source_hashes[index]:
                            raise PatchApplyError("Source changed before publication")
                        self.replace_content(
                            current.canonical_path,
                            staged_path,
                            source_hashes[index],
                            staged_outputs[index],
                        )
                        staged_paths.pop(index, None)
                        published.append(index)
                        states = list(self._entry_target_states(entry))
                        states[index] = "published"
                        self._set_file_states(entry, states)
                    except Exception as exc:
                        # If replacement consumed the staged file, an observed
                        # exact output hash proves that publication happened.
                        observed = self._observed_hash(
                            admitted_targets[index].canonical_path
                        )
                        if observed == staged_outputs[index] and index not in published:
                            published.append(index)
                            states = list(self._entry_target_states(entry))
                            states[index] = "published"
                            try:
                                self._set_file_states(entry, states)
                            except Exception:
                                pass
                        for path in staged_paths.values():
                            try:
                                os.remove(path)
                            except OSError:
                                pass
                        rollback_uncertain = self._rollback_set(
                            entry,
                            admitted_targets,
                            published,
                            backup,
                            metadata,
                        )
                        states = list(self._entry_target_states(entry))
                        if observed != source_hashes[index] and observed != staged_outputs[index]:
                            states[index] = "uncertain"
                            rollback_uncertain = True
                        try:
                            self._set_file_states(entry, states)
                        except Exception:
                            rollback_uncertain = True
                        terminal = "uncertain" if rollback_uncertain else "failed"
                        message = (
                            f"Patch set publication failed: {exc}"
                            if not rollback_uncertain
                            else f"Patch set publication or rollback is uncertain: {exc}"
                        )
                        try:
                            self._set_terminal_state(entry, terminal, message)
                        except Exception:
                            terminal = "uncertain"
                        return make_result(
                            terminal,
                            states,
                            backup,
                            hashes=staged_outputs,
                        )

                for index in range(len(paths)):
                    if self._observed_hash(
                        admitted_targets[index].canonical_path
                    ) != staged_outputs[index]:
                        states = list(self._entry_target_states(entry))
                        states[index] = "uncertain"
                        try:
                            self._set_file_states(entry, states)
                        except Exception:
                            pass
                        try:
                            self._set_terminal_state(
                                entry,
                                "uncertain",
                                "Published set bytes could not be verified on every target.",
                            )
                        except Exception:
                            pass
                        return make_result(
                            "uncertain",
                            states,
                            backup,
                            hashes=staged_outputs,
                        )

                try:
                    (completion_callback or self.complete_mutation)(
                        entry,
                        "Approved patch-set bytes applied",
                        {
                            "backup_reference": backup,
                            "files": entry["files"],
                        },
                    )
                except Exception as exc:
                    states = list(self._entry_target_states(entry))
                    try:
                        self._set_terminal_state(
                            entry,
                            "uncertain",
                            "Patch-set bytes were applied, but completion could not "
                            f"be journaled: {exc}",
                        )
                    except Exception:
                        pass
                    return make_result(
                        "uncertain",
                        states,
                        backup,
                        hashes=staged_outputs,
                    )

                self._prune_backups()
                return make_result(
                    "committed",
                    ("published",) * len(paths),
                    backup,
                    hashes=staged_outputs,
                )
        except JournalLockError as exc:
            raise PatchApplyError(
                f"Journal lock could not be acquired: {exc}"
            ) from exc

    def _content_entries(self):
        return [
            entry
            for entry in self._operation_log
            if entry.get("operation") in ("content_edit", "content_edit_set")
            and entry.get("workspace_fingerprint") == self.workspace.fingerprint
        ]

    def _blocked_by_uncertain(self):
        return any(entry.get("state") == "uncertain" for entry in self._content_entries())

    def _restore_image(
        self,
        entry,
        image_name,
        expected_current,
        desired_sha256,
        mutation_started,
    ):
        backup = entry.get("backup_reference")
        if not backup:
            raise PatchRecoveryError("Content edit has no backup reference")
        image_path = os.path.join(backup, image_name)
        try:
            with open(image_path, "rb") as handle:
                image = handle.read()
        except OSError as exc:
            raise PatchRecoveryError(f"Content backup is unavailable: {exc}") from exc
        if _sha256(image) != desired_sha256:
            raise PatchRecoveryError("Content backup hash verification failed")
        admitted = self.admit_target(entry["relative_path"])
        with open(admitted.canonical_path, "rb") as handle:
            current = handle.read()
        if _sha256(current) != expected_current:
            raise PatchRecoveryError("Target no longer matches the expected recovery image")
        staged = _stage_content(admitted.canonical_path, image, desired_sha256)
        try:
            self.replace_content(
                admitted.canonical_path,
                staged,
                expected_current,
                desired_sha256,
            )
            mutation_started.append(True)
        except Exception:
            # ``os.replace`` consumes the staging file. If it disappeared, the
            # replacement primitive reached the mutation boundary even though
            # a later verification or durability step raised.
            if not os.path.exists(staged):
                mutation_started.append(True)
            try:
                os.remove(staged)
            except OSError:
                pass
            raise

    def _restore_set_images(
        self, entry, image_name, expected_hashes, desired_hashes, mutation_started
    ):
        """Restore one set from exact backups with compensating rollback."""
        backup = entry.get("backup_reference")
        paths = tuple(entry.get("relative_paths", ()))
        if not backup or len(paths) != len(expected_hashes):
            raise PatchRecoveryError("Content edit set has no complete backup reference")
        images = []
        admitted_targets = []
        for index, relative_path in enumerate(paths):
            image_path = os.path.join(backup, f"file_{index:02d}", image_name)
            try:
                with open(image_path, "rb") as handle:
                    image = handle.read()
            except OSError as exc:
                raise PatchRecoveryError(
                    f"Content set backup is unavailable: {exc}"
                ) from exc
            if _sha256(image) != desired_hashes[index]:
                raise PatchRecoveryError("Content set backup hash verification failed")
            admitted = self.admit_target(relative_path)
            current = self.read_target(admitted)
            if _sha256(current) != expected_hashes[index]:
                raise PatchRecoveryError(
                    "A set target no longer matches the expected recovery image"
                )
            images.append(image)
            admitted_targets.append(admitted)
        restored = []
        try:
            for index, admitted in enumerate(admitted_targets):
                staged = _stage_content(
                    admitted.canonical_path, images[index], desired_hashes[index]
                )
                try:
                    self.replace_content(
                        admitted.canonical_path,
                        staged,
                        expected_hashes[index],
                        desired_hashes[index],
                    )
                except Exception:
                    if not os.path.exists(staged):
                        mutation_started.append(True)
                    raise
                finally:
                    if os.path.exists(staged):
                        os.remove(staged)
                restored.append(index)
                mutation_started.append(True)
        except Exception as exc:
            if restored and self._observed_hash(
                admitted_targets[len(restored)].canonical_path
            ) == desired_hashes[len(restored)]:
                restored.append(len(restored))
                mutation_started.append(True)
            compensation_failed = False
            for index in reversed(restored):
                compensating_hash = expected_hashes[index]
                compensating_image = os.path.join(
                    backup, f"file_{index:02d}", "pre_image.bin"
                    if image_name == "post_image.bin" else "post_image.bin"
                )
                try:
                    with open(compensating_image, "rb") as handle:
                        image = handle.read()
                    if _sha256(image) != compensating_hash:
                        raise PatchRecoveryError(
                            "Set compensation backup hash verification failed"
                        )
                    admitted = admitted_targets[index]
                    if self._observed_hash(admitted.canonical_path) != desired_hashes[index]:
                        raise PatchRecoveryError(
                            "Set target changed before compensation"
                        )
                    staged = _stage_content(
                        admitted.canonical_path, image, compensating_hash
                    )
                    try:
                        self.replace_content(
                            admitted.canonical_path,
                            staged,
                            desired_hashes[index],
                            compensating_hash,
                        )
                    finally:
                        if os.path.exists(staged):
                            os.remove(staged)
                except Exception:
                    compensation_failed = True
            if compensation_failed:
                raise PatchRecoveryError(
                    "Content set recovery failed and could not be fully compensated"
                )
            try:
                exc.compensated = True
            except AttributeError:
                pass
            raise

    def _undo_candidate(self):
        return next(
            (
                item
                for item in reversed(self._content_entries())
                if item.get("state") == "committed" and not item.get("undone")
            ),
            None,
        )

    def _redo_candidate(self):
        return next(
            (
                item
                for item in self._content_entries()
                if item.get("state") == "committed" and item.get("undone")
            ),
            None,
        )


    def undo_last(self):
        """Restore the newest committed content edit's exact pre-image."""
        try:
            with operation_journal_lock(
                self.OPERATION_LOG_PATH, timeout=self.JOURNAL_LOCK_TIMEOUT_SECONDS
            ):
                changed = self._refresh_operation_log_from_disk()
                if changed:
                    raise PatchRecoveryError(
                        "Operation history changed concurrently; refusing stale undo"
                    )
                if self._blocked_by_uncertain():
                    raise PatchRecoveryError(
                        "Undo blocked by an uncertain content edit"
                    )
                entry = self._undo_candidate()
                if entry is None:
                    raise PatchRecoveryError("No content edit is available to undo")
                try:
                    self._begin_transition(entry, "undo")
                except Exception as exc:
                    raise PatchRecoveryError(
                        f"Undo could not journal its transition: {exc}"
                    ) from exc
                mutation_started = []
                try:
                    if entry.get("operation") == "content_edit_set":
                        self._restore_set_images(
                            entry,
                            "pre_image.bin",
                            tuple(item["post_sha256"] for item in entry["files"]),
                            tuple(item["pre_sha256"] for item in entry["files"]),
                            mutation_started,
                        )
                    else:
                        self._restore_image(
                            entry,
                            "pre_image.bin",
                            entry["post_sha256"],
                            entry["pre_sha256"],
                            mutation_started,
                        )
                    entry["undone"] = True
                    self._complete_transition(entry, "undo")
                except Exception as exc:
                    if getattr(exc, "compensated", False):
                        self._mark_transition_failed(entry, "undo")
                    elif mutation_started:
                        self._mark_transition_uncertain(entry, "undo")
                    else:
                        self._mark_transition_failed(entry, "undo")
                    if isinstance(exc, PatchRecoveryError):
                        raise
                    raise PatchRecoveryError(f"Undo failed: {exc}") from exc
        except JournalLockError as exc:
            raise PatchRecoveryError(f"Journal lock could not be acquired: {exc}") from exc

    def redo_last(self):
        """Restore the oldest undone content edit's exact post-image."""
        try:
            with operation_journal_lock(
                self.OPERATION_LOG_PATH, timeout=self.JOURNAL_LOCK_TIMEOUT_SECONDS
            ):
                changed = self._refresh_operation_log_from_disk()
                if changed:
                    raise PatchRecoveryError(
                        "Operation history changed concurrently; refusing stale redo"
                    )
                if self._blocked_by_uncertain():
                    raise PatchRecoveryError(
                        "Redo blocked by an uncertain content edit"
                    )
                entry = self._redo_candidate()
                if entry is None:
                    raise PatchRecoveryError("No content edit is available to redo")
                try:
                    self._begin_transition(entry, "redo")
                except Exception as exc:
                    raise PatchRecoveryError(
                        f"Redo could not journal its transition: {exc}"
                    ) from exc
                mutation_started = []
                try:
                    if entry.get("operation") == "content_edit_set":
                        self._restore_set_images(
                            entry,
                            "post_image.bin",
                            tuple(item["pre_sha256"] for item in entry["files"]),
                            tuple(item["post_sha256"] for item in entry["files"]),
                            mutation_started,
                        )
                    else:
                        self._restore_image(
                            entry,
                            "post_image.bin",
                            entry["pre_sha256"],
                            entry["post_sha256"],
                            mutation_started,
                        )
                    entry["undone"] = False
                    self._complete_transition(entry, "redo")
                except Exception as exc:
                    if getattr(exc, "compensated", False):
                        self._mark_transition_failed(entry, "redo")
                    elif mutation_started:
                        self._mark_transition_uncertain(entry, "redo")
                    else:
                        self._mark_transition_failed(entry, "redo")
                    if isinstance(exc, PatchRecoveryError):
                        raise
                    raise PatchRecoveryError(f"Redo failed: {exc}") from exc
        except JournalLockError as exc:
            raise PatchRecoveryError(f"Journal lock could not be acquired: {exc}") from exc


    def _prune_backups(self):
        """Retain the newest 20 committed edits and all undoable/uncertain ones."""
        committed = [
            entry
            for entry in self._content_entries()
            if entry.get("state") == "committed"
        ]
        protected = {entry.get("backup_reference") for entry in committed[-MAX_BACKUPS:]}
        protected.update(
            entry.get("backup_reference")
            for entry in self._content_entries()
            if entry.get("state") == "uncertain" or not entry.get("undone")
        )
        if not os.path.isdir(self.backup_root):
            return
        for name in os.listdir(self.backup_root):
            path = os.path.join(self.backup_root, name)
            if path in protected or not os.path.isdir(path):
                continue
            referenced = any(
                entry.get("backup_reference") == path
                for entry in self._operation_log
            )
            if not referenced:
                shutil.rmtree(path, ignore_errors=True)

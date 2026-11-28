"""Pure state model for ordered schema-v2 patch-set transactions.

This module contains no filesystem or journal operations. Callers inject the
admission/read functions so every target can be classified independently
before publication and after an interrupted transaction.
"""

from dataclasses import dataclass


SET_TRANSACTION_SCHEMA_VERSION = 2
SET_STATES = frozenset({"committed", "failed", "uncertain"})
TARGET_STATES = frozenset({
    "source", "source_changed", "target_changed", "unavailable",
    "not_published", "published", "rolled_back", "uncertain",
    "rollback_uncertain",
})


@dataclass(frozen=True)
class ApplySetResult:
    """One ordered schema-v2 outcome, including one state per target."""

    state: str
    operation_id: str
    relative_paths: tuple
    source_hashes: tuple
    output_hashes: tuple
    backup_reference: str
    set_hash: str
    target_states: tuple = ()

    def __post_init__(self):
        if self.state not in SET_STATES:
            raise ValueError(f"Invalid patch-set state: {self.state}")
        if len(self.target_states) != len(self.relative_paths):
            raise ValueError("A patch-set result requires one target state per path")
        invalid = set(self.target_states) - TARGET_STATES
        if invalid:
            raise ValueError(f"Invalid patch-set target states: {sorted(invalid)}")


def classify_sources(paths, expected_hashes, admit_target, read_target):
    """Classify every source independently without stopping at the first error."""
    if len(paths) != len(expected_hashes):
        raise ValueError("Each patch-set path requires one expected source hash")
    admissions = []
    images = []
    states = []
    for relative_path, expected_hash in zip(paths, expected_hashes):
        try:
            admitted = admit_target(relative_path)
            image = read_target(admitted)
        except Exception:
            admissions.append(None)
            images.append(None)
            states.append("unavailable")
            continue
        admissions.append(admitted)
        images.append(image)
        states.append("source" if _sha256(image) == expected_hash else "source_changed")
    return tuple(admissions), tuple(images), tuple(states)


def classify_barrier(admissions, expected_hashes, admit_target, read_target):
    """Apply one all-target identity/hash barrier without partial publication."""
    if len(admissions) != len(expected_hashes):
        raise ValueError("Each admitted target requires one expected source hash")
    current_admissions = []
    current_images = []
    states = []
    for previous, relative_path, expected_hash in zip(
        admissions, (item.relative_path for item in admissions), expected_hashes
    ):
        try:
            admitted = admit_target(relative_path)
            image = read_target(admitted)
        except Exception:
            current_admissions.append(None)
            current_images.append(None)
            states.append("unavailable")
            continue
        current_admissions.append(admitted)
        current_images.append(image)
        identity_changed = (
            previous is None
            or admitted.canonical_path != previous.canonical_path
            or admitted.device != previous.device
            or admitted.inode != previous.inode
        )
        if identity_changed:
            states.append("target_changed")
        elif _sha256(image) != expected_hash:
            states.append("source_changed")
        else:
            states.append("source")
    return tuple(current_admissions), tuple(current_images), tuple(states)


@dataclass(frozen=True)
class TargetObservation:
    """One target's current bytes and filesystem identity at recovery time."""

    sha256: str
    device: int
    inode: int


@dataclass(frozen=True)
class RecoveryDecision:
    """Reconciled per-target states and the indexes proven published."""

    target_states: tuple
    published_indexes: tuple


def reconcile_target_states(file_records, observations):
    """Reconcile ordered targets from recorded hashes and original identities.

    An exact post-image proves publication. An exact pre-image with the
    original identity proves the target was never published, while the same
    pre-image with a changed identity proves a completed replacement rollback.
    Missing, unsafe, ambiguous, and otherwise unmatched targets remain
    uncertain and are never mutated by this classifier.
    """
    if len(file_records) != len(observations):
        raise ValueError("Each recovery target requires one observation")
    states = []
    published = []
    for index, (record, observation) in enumerate(zip(file_records, observations)):
        if (
            observation is None
            or not isinstance(record, dict)
            or not is_sha256(observation.sha256)
            or not isinstance(observation.device, int)
            or isinstance(observation.device, bool)
            or not isinstance(observation.inode, int)
            or isinstance(observation.inode, bool)
        ):
            states.append("uncertain")
            continue
        pre_hash = record.get("pre_sha256")
        post_hash = record.get("post_sha256")
        identity = record.get("target_identity")
        if (
            not is_sha256(pre_hash)
            or not is_sha256(post_hash)
            or not is_target_identity(identity)
        ):
            states.append("uncertain")
            continue
        identity_changed = (
            observation.device != identity["device"]
            or observation.inode != identity["inode"]
        )
        if pre_hash == post_hash:
            # Identical images cannot prove whether publication or compensation
            # occurred, regardless of whether the target identity changed.
            states.append("uncertain")
        elif observation.sha256 == pre_hash and not identity_changed:
            states.append("not_published")
        elif observation.sha256 == post_hash and identity_changed:
            states.append("published")
            published.append(index)
        elif observation.sha256 == pre_hash and identity_changed:
            states.append("rolled_back")
        else:
            states.append("uncertain")
    return RecoveryDecision(tuple(states), tuple(published))


def is_sha256(value):
    """Return whether a value is a canonical lowercase SHA-256 digest."""
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(character in "0123456789abcdef" for character in value)
    )


def is_target_identity(value):
    """Return whether a value is a strict filesystem identity pair."""
    return (
        isinstance(value, dict)
        and set(value) == {"device", "inode"}
        and isinstance(value.get("device"), int)
        and not isinstance(value.get("device"), bool)
        and value.get("device") >= 0
        and isinstance(value.get("inode"), int)
        and not isinstance(value.get("inode"), bool)
        and value.get("inode") >= 0
    )


def _sha256(value):
    import hashlib

    return hashlib.sha256(value).hexdigest()

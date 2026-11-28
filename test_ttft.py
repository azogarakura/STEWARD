"""TTFT-1 tests for bounded streaming time-to-first-token measurement."""

import json
import os
import sqlite3
import tempfile
import unittest
from unittest import mock

from core import validator
from core.database import DatabaseManager


class FakeStreamResponse:
    def __init__(self, lines, status_code=200, headers=None):
        self.lines = lines
        self.status_code = status_code
        self.headers = headers or {"content-type": "text/event-stream"}
        self.text = ""

    def iter_lines(self, **kwargs):
        return iter(self.lines)


def _sse(content=None, role=None):
    delta = {}
    if role is not None:
        delta["role"] = role
    if content is not None:
        delta["content"] = content
    return "data: " + json.dumps({"choices": [{"delta": delta}]})


class StreamingTTFTTests(unittest.TestCase):
    def test_ttft_uses_first_non_empty_content_not_first_frame(self):
        response = FakeStreamResponse([
            ": keepalive", _sse(role="assistant"), _sse(content="OK"), _sse(content="!")
        ])
        times = iter([10.0, 10.0, 10.0, 10.25, 10.25, 10.25, 10.25, 10.3])
        with mock.patch.object(validator.requests, "post", return_value=response), \
             mock.patch.object(validator, "_clock", side_effect=lambda: next(times)):
            result = validator.health_check("https://provider", "key")
        self.assertTrue(result.success)
        self.assertEqual(250, result.ttft_ms)
        self.assertFalse(result.ttft_fallback)

    def test_empty_leading_frame_is_excluded(self):
        response = FakeStreamResponse([_sse(content=""), _sse(role="assistant"), _sse(content="OK")])
        with mock.patch.object(validator.requests, "post", return_value=response), \
             mock.patch.object(validator, "_clock", side_effect=[0.0, 0.0, 0.0, 0.1, 0.2, 0.2, 0.2]):
            result = validator.health_check("https://provider", "key")
        self.assertEqual(200, result.ttft_ms)

    def test_non_sse_fallback_leaves_ttft_null_and_reports_fallback(self):
        fallback = mock.Mock(status_code=200, headers={"content-type": "application/json"})
        fallback.json.return_value = {"choices": [{"message": {"content": "OK"}}]}
        fallback.text = ""
        with mock.patch.object(validator.requests, "post", side_effect=[FakeStreamResponse([], headers={"content-type": "application/json"}), fallback]):
            result = validator.health_check("https://provider", "key")
        self.assertTrue(result.success)
        self.assertIsNone(result.ttft_ms)
        self.assertTrue(result.ttft_fallback)

    def test_chunk_limit_refuses_at_limit_plus_one(self):
        response = FakeStreamResponse([_sse(role="assistant")] * (validator.HEALTH_MAX_CHUNKS + 1))
        with mock.patch.object(validator.requests, "post", return_value=response):
            result = validator.health_check("https://provider", "key")
        self.assertFalse(result.success)
        self.assertIn("chunk limit", result.error)

    def test_byte_limit_refuses_at_limit_plus_one(self):
        line = "x" * (validator.HEALTH_MAX_BYTES + 1)
        response = FakeStreamResponse([line])
        with mock.patch.object(validator.requests, "post", return_value=response):
            result = validator.health_check("https://provider", "key")
        self.assertFalse(result.success)
        self.assertIn("byte limit", result.error)

    def test_wall_clock_limit_refuses_at_limit_plus_one(self):
        response = FakeStreamResponse([_sse(role="assistant")])
        with mock.patch.object(validator.requests, "post", return_value=response), \
             mock.patch.object(validator, "_clock", side_effect=[0.0, validator.HEALTH_MAX_WALL_SECONDS + 0.001]):
            result = validator.health_check("https://provider", "key")
        self.assertFalse(result.success)
        self.assertIn("wall-clock limit", result.error)

    def test_ttft_limit_refuses_at_limit_plus_one(self):
        response = FakeStreamResponse([_sse(content="OK")])
        with mock.patch.object(validator.requests, "post", return_value=response), \
             mock.patch.object(validator, "_clock", side_effect=[0.0, 1.0, validator.HEALTH_MAX_TTFT_SECONDS + 0.001]):
            result = validator.health_check("https://provider", "key")
        self.assertFalse(result.success)
        self.assertIn("TTFT limit", result.error)


class TTFTCopyMigrationTests(unittest.TestCase):
    def test_provider_list_renders_null_ttft_as_unavailable(self):
        with open(os.path.join(os.path.dirname(__file__), "gui", "settings_tab.py"), encoding="utf-8") as handle:
            source = handle.read()
        self.assertIn('else "unavailable"', source)
        self.assertNotIn("Nonems", source)
        self.assertNotIn("time-to-first-token {p.get('ttft_ms')}ms", source)

    def test_additive_migration_is_idempotent_and_preserves_existing_data(self):
        with tempfile.TemporaryDirectory() as temporary:
            db_path = os.path.join(temporary, "copy.db")
            key_path = os.path.join(temporary, "fixture.key")
            connection = sqlite3.connect(db_path)
            connection.execute(
                "CREATE TABLE providers (id INTEGER PRIMARY KEY, name TEXT, base_url TEXT, api_key_encrypted BLOB, model_name TEXT, is_local BOOLEAN DEFAULT 0, is_active BOOLEAN DEFAULT 1, speed_score_ms INTEGER DEFAULT 9999, intelligence_tier TEXT DEFAULT 'Unknown', supports_tools BOOLEAN DEFAULT 0, assigned_agent TEXT DEFAULT 'Any', cooldown_until TEXT, failure_count INTEGER DEFAULT 0, credential_id INTEGER)"
            )
            connection.execute(
                "CREATE TABLE credentials (id INTEGER PRIMARY KEY AUTOINCREMENT, base_url_normalized TEXT NOT NULL, api_key_encrypted BLOB NOT NULL, label TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL)"
            )
            from cryptography.fernet import Fernet
            key = Fernet.generate_key()
            cipher = Fernet(key)
            ciphertext = cipher.encrypt(b"credential-secret")
            connection.execute(
                "INSERT INTO providers (id, name, base_url, api_key_encrypted, credential_id) VALUES (1, 'P', 'https://p', ?, 1)",
                (ciphertext,),
            )
            connection.execute(
                "INSERT INTO credentials (id, base_url_normalized, api_key_encrypted, created_at, updated_at) VALUES (1, 'https://p', ?, 'now', 'now')",
                (ciphertext,),
            )
            connection.commit()
            before_credentials = connection.execute("SELECT * FROM credentials").fetchall()
            connection.close()

            with open(key_path, "wb") as handle:
                handle.write(key)
            db = DatabaseManager(db_path, key_path)
            try:
                before_rows = db._conn.execute("SELECT * FROM providers").fetchall()
                first = db.migrate_to_shared_credentials()
                second = db.migrate_to_shared_credentials()
                self.assertEqual(0, first["credentials_created"])
                self.assertEqual(1, second["providers_linked"])
                after = db._conn.execute("SELECT * FROM providers").fetchall()
                self.assertEqual(len(before_rows), len(after))
                for before, current in zip(before_rows, after):
                    self.assertEqual(tuple(before), tuple(current))
                self.assertIsNone(current["ttft_ms"])
                self.assertEqual(
                    [tuple(row) for row in before_credentials],
                    [tuple(row) for row in db._conn.execute("SELECT * FROM credentials")],
                )
                self.assertEqual(ciphertext, current["api_key_encrypted"])
                self.assertEqual(
                    ciphertext,
                    db._conn.execute("SELECT api_key_encrypted FROM credentials").fetchone()[0],
                )
            finally:
                db.close()


    def test_normal_open_adds_ttft_without_rewriting_legacy_data(self):
        with tempfile.TemporaryDirectory() as temporary:
            db_path = os.path.join(temporary, "legacy.db")
            key_path = os.path.join(temporary, "legacy.key")
            from cryptography.fernet import Fernet
            key = Fernet.generate_key()
            cipher = Fernet(key)
            ciphertext = cipher.encrypt(b"legacy-credential-byte")
            with open(key_path, "wb") as handle:
                handle.write(key)

            connection = sqlite3.connect(db_path)
            connection.execute(
                "CREATE TABLE providers (id INTEGER PRIMARY KEY, name TEXT, base_url TEXT, api_key_encrypted BLOB, model_name TEXT, is_local BOOLEAN DEFAULT 0, is_active BOOLEAN DEFAULT 1, speed_score_ms INTEGER DEFAULT 9999, intelligence_tier TEXT DEFAULT 'Unknown', supports_tools BOOLEAN DEFAULT 0, assigned_agent TEXT DEFAULT 'Any', cooldown_until TEXT, failure_count INTEGER DEFAULT 0, credential_id INTEGER)"
            )
            connection.execute(
                "CREATE TABLE credentials (id INTEGER PRIMARY KEY AUTOINCREMENT, base_url_normalized TEXT NOT NULL, api_key_encrypted BLOB NOT NULL, label TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL)"
            )
            connection.execute(
                "INSERT INTO providers (id, name, base_url, api_key_encrypted, model_name, credential_id) VALUES (1, 'legacy', 'https://legacy.example/v1', ?, 'legacy-model', 1)",
                (ciphertext,),
            )
            connection.execute(
                "INSERT INTO credentials (id, base_url_normalized, api_key_encrypted, label, created_at, updated_at) VALUES (1, 'https://legacy.example/v1', ?, 'legacy', '2026-01-01', '2026-01-01')",
                (ciphertext,),
            )
            connection.commit()
            before_providers = connection.execute(
                "SELECT id, name, base_url, api_key_encrypted, model_name, is_local, is_active, speed_score_ms, intelligence_tier, supports_tools, assigned_agent, cooldown_until, failure_count, credential_id FROM providers"
            ).fetchall()
            before_credentials = connection.execute(
                "SELECT id, base_url_normalized, api_key_encrypted, label, created_at, updated_at FROM credentials"
            ).fetchall()
            connection.close()

            db = DatabaseManager(db_path, key_path)
            try:
                db.update_provider_fields("legacy", ttft_ms=123)
                columns = {
                    row["name"]
                    for row in db._conn.execute("PRAGMA table_info(providers)")
                }
                self.assertIn("ttft_ms", columns)
                after_providers = db._conn.execute(
                    "SELECT id, name, base_url, api_key_encrypted, model_name, is_local, is_active, speed_score_ms, intelligence_tier, supports_tools, assigned_agent, cooldown_until, failure_count, credential_id FROM providers"
                ).fetchall()
                self.assertEqual(len(before_providers), len(after_providers))
                for before, after in zip(before_providers, after_providers):
                    self.assertEqual(tuple(before), tuple(after))
                after_credentials = db._conn.execute(
                    "SELECT id, base_url_normalized, api_key_encrypted, label, created_at, updated_at FROM credentials"
                ).fetchall()
                self.assertEqual(
                    [tuple(row) for row in before_credentials],
                    [tuple(row) for row in after_credentials],
                )
                self.assertEqual(ciphertext, after_credentials[0]["api_key_encrypted"])
                self.assertEqual(123, db._conn.execute(
                    "SELECT ttft_ms FROM providers WHERE name = 'legacy'"
                ).fetchone()[0])
            finally:
                db.close()

            db = DatabaseManager(db_path, key_path)
            try:
                second_columns = {
                    row["name"]
                    for row in db._conn.execute("PRAGMA table_info(providers)")
                }
                self.assertEqual(columns, second_columns)
                self.assertEqual(
                    [tuple(row) for row in after_providers],
                    [tuple(row) for row in db._conn.execute(
                        "SELECT id, name, base_url, api_key_encrypted, model_name, is_local, is_active, speed_score_ms, intelligence_tier, supports_tools, assigned_agent, cooldown_until, failure_count, credential_id FROM providers"
                    )],
                )
            finally:
                db.close()



class TTFTRouterOrderingTests(unittest.TestCase):
    def test_router_ordering_remains_speed_score_only(self):
        from core.router import APIManager

        providers = [
            {"name": "slow", "speed_score_ms": 20, "ttft_ms": 1},
            {"name": "fast", "speed_score_ms": 10, "ttft_ms": 99},
        ]
        self.assertEqual(
            ["fast", "slow"],
            [provider["name"] for provider in sorted(providers, key=APIManager._speed_score)],
        )

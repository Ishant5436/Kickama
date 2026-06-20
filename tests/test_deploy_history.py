#!/usr/bin/env python3
"""Tests for deployment history export (bounty #370).

Covers text output, JSON export, service filtering, and secret redaction.
"""

import json
import sys
import unittest
from io import StringIO
from pathlib import Path
from unittest.mock import patch

# Ensure tools/ is importable.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))

from deploy import list_deployments, redact_secrets  # noqa: E402

# ---------------------------------------------------------------------------
# Fixture data
# ---------------------------------------------------------------------------

SAMPLE_HISTORY = [
    {
        "timestamp": "2024-06-01T12:00:00",
        "service": "backend",
        "version": "v3.2.0",
        "status": "success",
        "deployed_by": "alice",
    },
    {
        "timestamp": "2024-06-02T08:30:00",
        "service": "frontend",
        "version": "v3.2.1",
        "status": "success",
        "deployed_by": "bob",
    },
    {
        "timestamp": "2024-06-03T16:45:00",
        "service": "backend",
        "version": "v3.3.0",
        "status": "failed",
        "deployed_by": "alice",
    },
]

HISTORY_WITH_SECRETS = [
    {
        "timestamp": "2024-06-01T12:00:00",
        "service": "backend",
        "version": "v3.2.0",
        "status": "success",
        "deployed_by": "alice",
        "api_key": "super-secret-api-key-123",
        "auth_token": "ghp_abc123secretvalue",
    },
]


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


class TestListDeploymentsText(unittest.TestCase):
    """list_deployments(fmt='text') should print a human-readable table."""

    @patch("deploy.load_deployment_history", return_value=SAMPLE_HISTORY)
    def test_text_table_header(self, _mock):
        buf = StringIO()
        with patch("sys.stdout", buf):
            list_deployments("staging")
        output = buf.getvalue()
        self.assertIn("Deployment history for staging", output)
        self.assertIn("Timestamp", output)
        self.assertIn("Service", output)

    @patch("deploy.load_deployment_history", return_value=SAMPLE_HISTORY)
    def test_text_includes_entries(self, _mock):
        buf = StringIO()
        with patch("sys.stdout", buf):
            list_deployments("staging")
        output = buf.getvalue()
        self.assertIn("v3.2.0", output)
        self.assertIn("backend", output)


class TestListDeploymentsJSON(unittest.TestCase):
    """list_deployments(fmt='json') should emit valid JSON with all fields."""

    @patch("deploy.load_deployment_history", return_value=SAMPLE_HISTORY)
    def test_json_is_valid(self, _mock):
        buf = StringIO()
        with patch("sys.stdout", buf):
            list_deployments("staging", fmt="json")
        data = json.loads(buf.getvalue())
        self.assertIsInstance(data, list)
        self.assertEqual(len(data), 3)

    @patch("deploy.load_deployment_history", return_value=SAMPLE_HISTORY)
    def test_json_schema(self, _mock):
        """Each record must contain the required fields."""
        buf = StringIO()
        with patch("sys.stdout", buf):
            list_deployments("staging", fmt="json")
        data = json.loads(buf.getvalue())
        required = {"timestamp", "service", "version", "status",
                     "deployed_by", "environment"}
        for record in data:
            self.assertTrue(required.issubset(record.keys()),
                            f"Missing keys: {required - record.keys()}")

    @patch("deploy.load_deployment_history", return_value=SAMPLE_HISTORY)
    def test_json_contains_environment(self, _mock):
        buf = StringIO()
        with patch("sys.stdout", buf):
            list_deployments("production", fmt="json")
        data = json.loads(buf.getvalue())
        for record in data:
            self.assertEqual(record["environment"], "production")


class TestFilterByService(unittest.TestCase):
    """Filtering by service should restrict output to matching entries."""

    @patch("deploy.load_deployment_history", return_value=SAMPLE_HISTORY)
    def test_filter_json(self, _mock):
        buf = StringIO()
        with patch("sys.stdout", buf):
            list_deployments("staging", service="backend", fmt="json")
        data = json.loads(buf.getvalue())
        self.assertEqual(len(data), 2)
        for record in data:
            self.assertEqual(record["service"], "backend")

    @patch("deploy.load_deployment_history", return_value=SAMPLE_HISTORY)
    def test_filter_text(self, _mock):
        buf = StringIO()
        with patch("sys.stdout", buf):
            list_deployments("staging", service="frontend")
        output = buf.getvalue()
        self.assertIn("frontend", output)
        # Only one entry so "backend" versions should not appear in data rows.
        lines = output.strip().split("\n")
        data_lines = [l for l in lines if l.startswith("2024-")]
        self.assertEqual(len(data_lines), 1)


class TestRedactSecrets(unittest.TestCase):
    """redact_secrets() must catch secret-looking keys and values."""

    def test_redacts_secret_keys(self):
        entry = {
            "service": "backend",
            "api_key": "my-api-key-value",
            "auth_token": "tok_123",
            "password": "hunter2",
        }
        result = redact_secrets(entry)
        self.assertEqual(result["service"], "backend")
        self.assertEqual(result["api_key"], "***REDACTED***")
        self.assertEqual(result["auth_token"], "***REDACTED***")
        self.assertEqual(result["password"], "***REDACTED***")

    def test_redacts_secret_value_patterns(self):
        entry = {
            "deployed_by": "ghp_abc123",
            "version": "v1.0.0",
        }
        result = redact_secrets(entry)
        self.assertEqual(result["deployed_by"], "***REDACTED***")
        self.assertEqual(result["version"], "v1.0.0")

    def test_preserves_non_secret_values(self):
        entry = {
            "timestamp": "2024-06-01T12:00:00",
            "service": "backend",
            "status": "success",
        }
        result = redact_secrets(entry)
        self.assertEqual(result, entry)

    def test_non_string_values_pass_through(self):
        entry = {"retries": 3, "success": True}
        result = redact_secrets(entry)
        self.assertEqual(result, entry)

    @patch("deploy.load_deployment_history", return_value=HISTORY_WITH_SECRETS)
    def test_json_export_redacts(self, _mock):
        """End-to-end: JSON export must redact secrets in the output."""
        buf = StringIO()
        with patch("sys.stdout", buf):
            list_deployments("staging", fmt="json")
        data = json.loads(buf.getvalue())
        for record in data:
            self.assertEqual(record.get("api_key"), "***REDACTED***")
            self.assertEqual(record.get("auth_token"), "***REDACTED***")
            # Non-secret fields should survive.
            self.assertEqual(record["service"], "backend")


if __name__ == "__main__":
    unittest.main()

"""Pytest configuration and test isolation fixtures.

Guarantees that automated backend tests execute in strict sandbox isolation
and never pollute the analyst's persistent Threat Vault database (~/.malvim/vault.db).
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Generator

import pytest

from app.db.vault import ThreatVault


@pytest.fixture(autouse=True, scope="session")
def isolate_test_vault(tmp_path_factory: pytest.TempPathFactory) -> Generator[Path, None, None]:
    """Isolate Threat Vault database into a temporary directory for all test sessions."""
    temp_dir = tmp_path_factory.mktemp("vault_isolation")
    temp_db = temp_dir / "isolated_test_vault.db"

    # Set environment variable before any modules read config
    os.environ["MALVIM_VAULT_DB_PATH"] = str(temp_db)
    os.environ["MALVIM_TEST_AUTH_BYPASS"] = "1"

    # Force reset and initialize isolated vault
    ThreatVault.reset_instance()
    ThreatVault.get_instance(db_path=temp_db)
    from app.db.audit import AuditLogger
    AuditLogger.reset_instance()
    AuditLogger.get_instance(db_path=temp_db)

    yield temp_db

    ThreatVault.reset_instance()
    AuditLogger.reset_instance()

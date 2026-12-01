"""Pytest configuration and test isolation fixtures.

Guarantees that automated backend tests execute in strict sandbox isolation
and never pollute the analyst's persistent Threat Vault database (~/.malvim/vault.db).
"""

from __future__ import annotations

import asyncio
import gc
import inspect
import os
from pathlib import Path
from typing import AsyncGenerator, Generator

import pytest
import pytest_asyncio

from app.core.config import settings
from app.db.vault import ThreatVault


@pytest.fixture(autouse=True, scope="session")
def isolate_test_vault(tmp_path_factory: pytest.TempPathFactory) -> Generator[Path, None, None]:
    """Isolate Threat Vault, Audit, and MultiTenant key databases into a temp directory."""
    temp_dir = tmp_path_factory.mktemp("vault_isolation")
    temp_db = temp_dir / "isolated_test_vault.db"

    # Set environment variables and update settings before singleton initializations
    os.environ["MALVIM_VAULT_DB_PATH"] = str(temp_db)
    os.environ["MALVIM_TEST_AUTH_BYPASS"] = "1"
    object.__setattr__(settings, "VAULT_DB_PATH", temp_db)

    # Force reset and initialize isolated database singletons
    ThreatVault.reset_instance()
    ThreatVault.get_instance(db_path=temp_db)

    from app.db.audit import AuditLogger
    AuditLogger.reset_instance()
    AuditLogger.get_instance(db_path=temp_db)

    from app.db.multitenancy import global_multitenant_manager
    global_multitenant_manager.reconfigure(temp_db)

    yield temp_db

    ThreatVault.reset_instance()
    AuditLogger.reset_instance()


@pytest_asyncio.fixture(autouse=True)
async def cleanup_sessions_per_async_test(request: pytest.FixtureRequest) -> AsyncGenerator[None, None]:
    """Terminate active API-manager sessions before async test event loops tear down."""
    yield
    if inspect.iscoroutinefunction(request.function):
        from app.api import sessions as api_sessions

        mgr = getattr(api_sessions, "_manager", None)
        had_sessions = bool(mgr is not None and getattr(mgr, "_sessions", None))
        if mgr is not None:
            for sess in list(getattr(mgr, "_sessions", {}).values()):
                if hasattr(sess, "_close_process_transport"):
                    try:
                        sess._close_process_transport()
                    except Exception:
                        pass
            try:
                await mgr.shutdown_all()
            except Exception:
                pass
            mgr._sessions.clear()
        if had_sessions:
            await asyncio.sleep(0.05)
        else:
            await asyncio.sleep(0)
        gc.collect()

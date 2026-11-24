"""Tests for P0 Manual Stop Engine, Extended Timeout Profiles & In-Flight Warnings."""

import asyncio
import time
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest
from pydantic import ValidationError

from app.core.config import settings
from app.hypervisor.models import SessionConfig, SessionState, SessionStatus
from app.hypervisor.session_manager import HypervisorSession, SessionManager
from app.api.sessions import CreateSessionRequest, ExtendSessionRequest


def test_config_max_timeout_and_defaults():
    """Verify max session timeout is bumped to 3600s (1 hour) and default is 300s (5 min)."""
    assert settings.MAX_SESSION_TIMEOUT_SEC == 3600
    assert settings.DEFAULT_SESSION_TIMEOUT_SEC == 300


def test_create_session_request_validation():
    """Verify validation boundaries for CreateSessionRequest (0 to 3600s)."""
    # 0 = Manual Stop Mode
    req_zero = CreateSessionRequest(timeout_sec=0)
    assert req_zero.timeout_sec == 0

    # Default is 300
    req_default = CreateSessionRequest()
    assert req_default.timeout_sec == 300

    # Max 3600
    req_max = CreateSessionRequest(timeout_sec=3600)
    assert req_max.timeout_sec == 3600

    # manual_stop flag
    req_manual = CreateSessionRequest(manual_stop=True)
    assert req_manual.manual_stop is True

    # Out of range (< 0 or > 3600)
    with pytest.raises(ValidationError):
        CreateSessionRequest(timeout_sec=-1)

    with pytest.raises(ValidationError):
        CreateSessionRequest(timeout_sec=3601)


@pytest.mark.asyncio
async def test_hypervisor_session_manual_mode_initialization(tmp_path):
    """Verify manual stop session sets infinite indicators and does not terminate."""
    base_img = tmp_path / "base.qcow2"
    base_img.touch()

    config = SessionConfig(
        session_id="sess_manual_init",
        custom_base_image=base_img,
        custom_sessions_dir=tmp_path / "sessions",
        timeout_sec=0,
    )

    session = HypervisorSession(config=config, vnc_display=11, ws_port=6081)
    assert session.config.timeout_sec == 0
    assert session.status.time_remaining_sec == -1
    assert getattr(session.status, "is_manual_stop", False) is True

    # Session in manual mode does not expire in _supervise_loop
    session.status.state = SessionState.RUNNING
    session.terminate = AsyncMock()

    # Run loop for 2 fast ticks
    task = asyncio.create_task(session._supervise_loop())
    await asyncio.sleep(0.1)
    session._stop_event.set()
    await task

    # Terminate with timeout_expired should NEVER have been called
    session.terminate.assert_not_called()
    assert session.status.time_remaining_sec == -1


@pytest.mark.asyncio
async def test_hypervisor_session_timed_mode_countdown(tmp_path):
    """Verify timed session decrements countdown and terminates upon reaching 0."""
    base_img = tmp_path / "base.qcow2"
    base_img.touch()

    config = SessionConfig(
        session_id="sess_timed_test",
        custom_base_image=base_img,
        custom_sessions_dir=tmp_path / "sessions",
        timeout_sec=1,
    )

    session = HypervisorSession(config=config, vnc_display=12, ws_port=6082)
    session.status.state = SessionState.RUNNING
    session.terminate = AsyncMock()

    # In timed mode, supervise_loop decrements and calls terminate
    task = asyncio.create_task(session._supervise_loop())
    # Wait long enough for 1s ticker
    await asyncio.sleep(1.15)
    session._stop_event.set()
    await task

    session.terminate.assert_called_once_with(reason="timeout_expired")


@pytest.mark.asyncio
async def test_extend_time_and_switch_to_manual(tmp_path):
    """Verify extend_time with custom seconds and switching to manual stop mode."""
    base_img = tmp_path / "base.qcow2"
    base_img.touch()

    config = SessionConfig(
        session_id="sess_extend_unit",
        custom_base_image=base_img,
        custom_sessions_dir=tmp_path / "sessions",
        timeout_sec=120,
    )

    session = HypervisorSession(config=config, vnc_display=13, ws_port=6083)
    session.status.state = SessionState.INTERACTING

    # Extend by 120s
    rem = session.extend_time(120)
    assert rem == 240
    assert session.status.time_remaining_sec == 240

    # Extend beyond 3600 is capped at 3600
    session.extend_time(4000)
    assert session.status.time_remaining_sec == 3600

    # Switch to manual mode
    session.switch_to_manual_mode()
    assert session.config.timeout_sec == 0
    assert session.status.time_remaining_sec == -1
    assert session.status.is_manual_stop is True

    # Extending while in manual mode returns -1
    rem_manual = session.extend_time(60)
    assert rem_manual == -1

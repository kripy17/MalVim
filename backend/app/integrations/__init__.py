"""MalVim External Integrations Package (SOAR Webhooks, SIEM Alerting)."""

from .webhooks import WebhookDispatcher

__all__ = ["WebhookDispatcher"]

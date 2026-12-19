"""Agent Controls Kit: bounded, purpose-locked, human-approved controls
for AI agents that move money, with a hash-chained audit record."""

from .agent_controls import (AgentAuthorization, AuditLog,
    ProviderConfirmation, issue_provider_confirmation)

__version__ = "0.3.1"
__all__ = ["AgentAuthorization", "AuditLog", "ProviderConfirmation",
           "issue_provider_confirmation", "__version__"]

"""Agent Controls Kit: bounded, purpose-locked, human-approved controls
for AI agents that move money, with a hash-chained audit record."""

from .agent_controls import AgentAuthorization, AuditLog

__version__ = "0.1.0"
__all__ = ["AgentAuthorization", "AuditLog", "__version__"]

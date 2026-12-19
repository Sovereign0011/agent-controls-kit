"""Agent Controls Kit: bounded, purpose-locked, human-approved controls
for AI agents that move money, with a hash-chained audit record."""

from .agent_controls import (AgentAuthorization, AuditLog,
    ProviderConfirmation, SignedAnchor, ed25519_backend_name,
    issue_approval, issue_approval_ed25519, issue_provider_confirmation,
    issue_signed_anchor, issue_signed_anchor_ed25519)

__version__ = "0.3.4"
__all__ = ["AgentAuthorization", "AuditLog", "ProviderConfirmation",
           "SignedAnchor", "ed25519_backend_name", "issue_approval",
           "issue_approval_ed25519", "issue_provider_confirmation",
           "issue_signed_anchor", "issue_signed_anchor_ed25519",
           "__version__"]
